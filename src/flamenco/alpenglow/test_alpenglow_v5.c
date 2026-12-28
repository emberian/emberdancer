#include "fd_alpenglow.c"
#include "../runtime/tests/fd_svm_mini.h"

#if FD_HAS_RACESAN
#include "../../util/racesan/fd_racesan_weave.h"
#include "../../util/racesan/fd_racesan_target.h"

struct claim_test {
  fd_footer_cache_t cache;
  ulong             seen[ REWARD_SLICE_CNT ];
};

static void
claim_worker( void * arg ) {
  struct claim_test * test = arg;
  for(;;) {
    fd_racesan_hook( "reward:before_claim" );
    ulong i = reward_claim( &test->cache );
    fd_racesan_hook( "reward:after_claim" );
    if( i>=REWARD_SLICE_CNT ) return;
    FD_TEST( !test->seen[i]++ );
  }
}

static void
test_claims( void ) {
  static struct claim_test test;
  fd_racesan_weave_t weave[1];
  fd_racesan_weave_new( weave );
  fd_racesan_async_t worker[8];
  void * stack[8];
  for( ulong i=0UL; i<8UL; i++ ) {
    stack[i] = fd_racesan_stack_create( 65536UL );
    fd_racesan_async_new( worker+i, stack[i], 65536UL, claim_worker, &test );
    fd_racesan_weave_add( weave, worker+i );
  }
  for( ulong seed=0UL; seed<64UL; seed++ ) {
    test.cache.reward_next = 0UL;
    memset( test.seen, 0, sizeof(test.seen) );
    fd_racesan_weave_exec_rand( weave, seed, 512UL );
    FD_TEST( !weave->rem_cnt );
    for( ulong i=0UL; i<REWARD_SLICE_CNT; i++ ) FD_TEST( test.seen[i]==1UL );
    FD_TEST( test.cache.reward_next==REWARD_SLICE_CNT+8UL );
  }
  fd_racesan_weave_delete( weave );
  for( ulong i=0UL; i<8UL; i++ ) {
    fd_racesan_async_delete( worker+i );
    fd_racesan_stack_destroy( stack[i], 65536UL );
  }
}

struct reward_worker {
  fd_bank_t *                         bank;
  fd_accdb_t *                        db;
  fd_footer_cache_t *                 cache;
  fd_alpenglow_rewards_plan_t const * plan;
  ulong                               idx;
  fd_lthash_value_t                   delta;
  ulong                               credits;
};

static void
run_worker( void * arg ) {
  struct reward_worker * w = arg;
  FD_TEST( !fd_alpenglow_rewards_apply_worker( w->bank, w->db, w->cache, w->plan, w->idx, 4UL, &w->delta, &w->credits ) );
}

/* Interleave the production workers at claim boundaries, where no
   worker holds an open account on the shared test join.  A worker
   can still have a partially filled hash queue pointing into the
   memo when another runs. */
static void
interleave_workers( fd_bank_t *                         bank,
                    fd_accdb_t *                        db,
                    fd_footer_cache_t *                 cache,
                    fd_alpenglow_rewards_plan_t const * plan,
                    fd_lthash_value_t *                 delta,
                    ulong *                             credits,
                    int                                 sparse ) {
  fd_racesan_async_t   fiber[4];
  struct reward_worker w[4];
  void *               stack[4];
  for( ulong i=0UL; i<4UL; i++ ) {
    w[i] = (struct reward_worker){ .bank=bank, .db=db, .cache=cache, .plan=plan, .idx=i };
    stack[i] = fd_racesan_stack_create( 2UL<<20 );
    fd_racesan_async_new( fiber+i, stack[i], 2UL<<20, run_worker, w+i );
  }
  for( ulong i=0UL; i<REWARD_SLICE_CNT; i++ )
    FD_TEST( fd_racesan_async_step_until( fiber+(i%4UL), "rewards:claimed", 100000UL )==FD_RACESAN_ASYNC_RET_HOOK );
  for( ulong i=4UL; i-->0UL; ) {
    FD_TEST( fd_racesan_async_step_until( fiber+i, "rewards:claimed", 100000UL )==FD_RACESAN_ASYNC_RET_EXIT );
    if( !sparse ) FD_TEST( w[i].credits );
    *credits = fd_ulong_sat_add( *credits, w[i].credits );
    fd_lthash_add( delta, &w[i].delta );
    fd_racesan_async_delete( fiber+i );
    fd_racesan_stack_destroy( stack[i], 2UL<<20 );
  }
}
#endif

static fd_validator_location_t const LOC_FRA = { 4051542, 618526, 4870645 };

static int
random_v4( fd_vote_state_versioned_t * vsv,
           fd_rng_t *                  rng ) {
  FD_TEST( fd_vote_state_versioned_new( vsv, fd_vote_state_versioned_enum_v4 ) );
  fd_vote_state_v4_t * s = &vsv->v4;
  s->has_bls_pubkey_compressed = 1;
  s->has_root_slot             = (uchar)( fd_rng_uint( rng )&1U );
  s->root_slot                 = fd_rng_ulong_roll( rng, 1000UL );
  s->last_timestamp            = (fd_vote_block_timestamp_t){ .slot=fd_rng_ulong_roll( rng, 1000UL ), .timestamp=(long)fd_rng_ulong_roll( rng, 1000UL ) };

  ulong vote_cnt = fd_rng_ulong_roll( rng, MAX_LOCKOUT_HISTORY+1UL );
  ulong slot     = fd_rng_ulong_roll( rng, 1000UL );
  for( ulong i=0UL; i<vote_cnt; i++ ) {
    slot += 1UL+fd_rng_ulong_roll( rng, 4UL );
    deq_fd_landed_vote_t_push_tail( s->votes, (fd_landed_vote_t){ .lockout={ .slot=slot, .confirmation_count=1U } } );
  }

  ulong ec_cnt  = fd_rng_ulong_roll( rng, MAX_EPOCH_CREDITS_HISTORY+1UL );
  ulong marker  = ( fd_rng_uint( rng )&1U ) ? fd_rng_ulong_roll( rng, ec_cnt+1UL ) : ULONG_MAX;
  ulong credits = 0UL;
  for( ulong i=0UL; i<ec_cnt; i++ ) {
    if( i==marker ) {
      deq_fd_vote_epoch_credits_t_push_tail( s->epoch_credits, (fd_vote_epoch_credits_t){ .epoch=ULONG_MAX, .credits=ULONG_MAX, .prev_credits=ULONG_MAX } );
      continue;
    }
    ulong prev = credits;
    credits += 100UL*fd_rng_ulong_roll( rng, 3UL );
    deq_fd_vote_epoch_credits_t_push_tail( s->epoch_credits, (fd_vote_epoch_credits_t){ .epoch=i, .credits=credits, .prev_credits=prev } );
  }
  return marker<ec_cnt;
}

/* Exercise both the view and its refusal cases.  The reference always
   decodes the original bytes and serializes into a fresh zero buffer. */

static void
test_v4_view( fd_rng_t * rng ) {
  static fd_vote_state_versioned_t v4[1], ref[1];
  uchar data[ FD_VOTE_STATE_V4_SZ ], before[ FD_VOTE_STATE_V4_SZ ], expected[ FD_VOTE_STATE_V4_SZ ];

  for( ulong iter=0UL; iter<4096UL; iter++ ) {
    ulong mode = iter%16UL;
    ulong epoch = 100UL;
    ulong migration = mode==1UL ? epoch : 99UL;
    FD_TEST( fd_vote_state_versioned_new( v4, fd_vote_state_versioned_enum_v4 ) );
    fd_vote_state_v4_t * s = &v4->v4;
    s->has_bls_pubkey_compressed = (uchar)(fd_rng_uint( rng )&1U);
    s->has_root_slot             = (uchar)(mode!=2UL);
    s->root_slot                 = fd_rng_ulong( rng );
    s->last_timestamp            = (fd_vote_block_timestamp_t){ .slot=13UL, .timestamp=(long)fd_rng_ulong_roll( rng, 6UL )-3L };
    s->pending_delegator_rewards = fd_rng_ulong( rng );
    ulong votes = mode==3UL ? 0UL : mode==4UL ? MAX_LOCKOUT_HISTORY : 1UL;
    for( ulong i=0UL; i<votes; i++ ) {
      deq_fd_landed_vote_t_push_tail( s->votes, (fd_landed_vote_t){
        .latency=fd_rng_uchar( rng ), .lockout={ .slot=fd_rng_ulong( rng ), .confirmation_count=fd_rng_uint( rng ) } } );
    }
    ulong auth = fd_rng_ulong_roll( rng, MAX_AUTHORIZED_VOTERS+1UL );
    for( ulong i=0UL; i<auth; i++ ) {
      fd_vote_authorized_voter_t * v = fd_vote_authorized_voters_pool_ele_acquire( s->authorized_voters.pool );
      v->epoch  = i;
      v->pubkey = (fd_pubkey_t){ .ul={ fd_rng_ulong( rng ) } };
      v->prio   = v->pubkey.uc[0];
      fd_vote_authorized_voters_treap_ele_insert( s->authorized_voters.treap, v, s->authorized_voters.pool );
    }
    ulong cnt = mode==5UL ? 0UL : mode==15UL ? MAX_EPOCH_CREDITS_HISTORY : 1UL+fd_rng_ulong_roll( rng, MAX_EPOCH_CREDITS_HISTORY );
    for( ulong i=0UL; i<cnt; i++ ) {
      fd_vote_epoch_credits_t ec = { .epoch=epoch+1UL-cnt+i, .credits=i+1UL, .prev_credits=i };
      if( i+1UL==cnt ) {
        if( mode==6UL ) ec = (fd_vote_epoch_credits_t){ ULONG_MAX, ULONG_MAX, ULONG_MAX };
        if( mode==7UL || mode==8UL ) ec.epoch--;
        if( mode==8UL ) ec.credits = ec.prev_credits;
        if( mode==9UL ) ec.credits = ULONG_MAX-1UL;
      }
      deq_fd_vote_epoch_credits_t_push_tail( s->epoch_credits, ec );
    }

    fd_memset( data, (iter&16UL) ? 0 : 0xa5, sizeof(data) );
    FD_TEST( !fd_vote_state_versioned_serialize( v4, data, sizeof(data) ) );
    fd_memcpy( before, data, sizeof(data) );
    FD_TEST( fd_vote_state_versioned_deserialize( ref, before, sizeof(before) ) );
    vote_state_t state[1] = {{0}};
    int direct = vote_state_v4_view( state, data, sizeof(data), epoch, migration );
    FD_TEST( direct==(mode==0UL || mode>=8UL) );
    if( !direct ) {
      FD_TEST( fd_memeq( before, data, sizeof(data) ) );
      FD_TEST( fd_vote_state_versioned_deserialize( v4, data, sizeof(data) ) );
      state->decoded = v4;
    }
    fd_acc_t acc = { .data=data, .data_len=sizeof(data) };
    for( ulong step=0UL; step<3UL; step++ ) {
      vote_update_t upd = {
        .update_votes    = step!=2UL,
        .vote_slot       = fd_rng_ulong( rng ),
        .vote_ts_ns      = (long)fd_rng_ulong_roll( rng, 8000000001UL )-4000000000L,
        .update_root     = step==1UL,
        .root_slot       = fd_rng_ulong( rng ),
        .credits         = step==1UL || mode==10UL ? 0UL : fd_rng_ulong( rng ),
        .current_epoch   = epoch,
        .migration_epoch = migration,
      };
      vote_update_apply( state, &acc, &upd );
      vote_update_apply( &(vote_state_t){ .decoded=ref }, &acc, &upd );
      if( !direct ) {
        fd_memset( data, 0, sizeof(data) );
        FD_TEST( !fd_vote_state_versioned_serialize( v4, data, sizeof(data) ) );
      }
      fd_memset( expected, 0, sizeof(expected) );
      FD_TEST( !fd_vote_state_versioned_serialize( ref, expected, sizeof(expected) ) );
      FD_TEST( fd_memeq( data, expected, sizeof(data) ) );
    }
  }

  /* One vote, root present, no BLS key, two authorized voters. */
  fd_memset( data, 0, sizeof(data) );
  FD_STORE( uint,  data,       fd_vote_state_versioned_enum_v4 );
  FD_STORE( ulong, data+145UL, 1UL );
  data[166] = 1;
  FD_STORE( ulong, data+175UL, 2UL );
  FD_STORE( ulong, data+183UL, 2UL );
  FD_STORE( ulong, data+223UL, 3UL );
  FD_STORE( ulong, data+263UL, 1UL );
  vote_state_t view[1];
  FD_TEST( vote_state_v4_view( view, data, sizeof(data), 1UL, 0UL ) );
  FD_TEST( !vote_state_v4_view( view, data, sizeof(data)-1UL, 1UL, 0UL ) );
  FD_TEST( !vote_state_v4_view( view, data, 0UL, 1UL, 0UL ) );
  ulong const off[] = { 0UL, 144UL, 145UL, 166UL, 175UL, 223UL, 223UL, 263UL };
  uchar const bad[] = { 2,   2,     32,    2,     5,     2,     1,     65    };
  for( ulong i=0UL; i<sizeof(bad); i++ ) {
    uchar save = data[ off[i] ];
    data[ off[i] ] = bad[i];
    FD_TEST( !vote_state_v4_view( view, data, sizeof(data), 1UL, 0UL ) );
    data[ off[i] ] = save;
  }
}

/* Reuse each slot across batches, sometimes twice before a flush.
   Include cache misses, changes outside the data, and edits on both
   sides of every chunk boundary. */
static void
test_vote_queue( fd_rng_t * rng ) {
  static fd_footer_cache_memo_t memo[ 11 ];
  static uchar data[ 11 ][ FD_VOTE_STATE_V4_SZ ];
  uchar q_mem[ FD_VOTE_QUEUE_FOOTPRINT ] __attribute__((aligned(FD_VOTE_QUEUE_ALIGN)));
  ulong const offsets[] = { 0UL, 1015UL, 1016UL, 2039UL, 2040UL, 3063UL, 3064UL, FD_VOTE_STATE_V4_SZ-1UL };
  for( ulong pass=0UL; pass<128UL; pass++ ) {
    fd_lthash_value_t delta[1], h[1];
    fd_lthash_zero( delta );
    fd_vote_queue_t * q = fd_vote_queue_init( q_mem );
    for( ulong i=0UL; i<11UL+(pass&1UL); i++ ) {
      ulong idx = i==11UL ? 10UL : i;
      fd_footer_cache_memo_t * m = memo+idx;
      uchar prior[ FD_VOTE_STATE_V4_SZ ];
      fd_memcpy( prior, data[idx], sizeof(prior) );
      fd_acc_t acc = {
        .prior_data=prior, .prior_data_len=m->lamports ? m->data_len : sizeof(prior),
        .prior_lamports=m->lamports ? m->lamports : 7UL,
        .prior_executable=m->executable,
        .data=data[idx], .data_len=sizeof(prior),
      };
      fd_memcpy( acc.pubkey, m->pubkey, 32UL );
      fd_memcpy( acc.prior_owner, m->owner, 32UL );
      if( !pass ) acc.pubkey[0] = (uchar)idx;
      if( pass%19UL==5UL ) prior[33] ^= 1;
      if( pass%23UL==6UL ) acc.pubkey[31] ^= 1;
      acc.lamports   = acc.prior_lamports;
      acc.executable = acc.prior_executable;
      fd_memcpy( acc.owner, acc.prior_owner, 32UL );
      switch( pass%16UL ) {
      case  8UL: acc.lamports++; break;
      case  9UL: acc.executable ^= 1; break;
      case 10UL: acc.owner[31] ^= 1; break;
      case 11UL: break;
      case 12UL: acc.data_len = FD_VOTE_STATE_V5_SZ; break;
      default:
        acc.data[ offsets[pass%8UL] ] ^= 1;
        if( i&1UL ) acc.data[ fd_rng_ulong_roll( rng, sizeof(prior) ) ] ^= 1;
      }
      fd_hashes_account_lthash_simple( acc.pubkey, acc.prior_owner, acc.prior_lamports, acc.prior_executable, prior, acc.prior_data_len, h );
      fd_lthash_sub( delta, h );
      fd_hashes_account_lthash_simple( acc.pubkey, acc.owner, acc.lamports, acc.executable, acc.data, acc.data_len, h );
      fd_lthash_add( delta, h );
      fd_vote_queue_store( q, &acc, m );
    }
    FD_TEST( fd_lthash_eq( delta, fd_vote_queue_fini( q ) ) );
    for( ulong i=0UL; i<11UL; i++ ) {
      fd_footer_cache_memo_t * m = memo+i;
      fd_hashes_account_lthash_simple( m->pubkey, m->owner, m->lamports, m->executable, m->data, m->data_len, h );
      FD_TEST( fd_lthash_eq( h, &m->lthash ) );
    }
  }
}

static void
convert_copy( fd_vote_state_versioned_t const * src,
              fd_vote_state_versioned_t *       dst,
              uchar *                           data ) {
  FD_TEST( !fd_vote_state_versioned_serialize( src, data, FD_VOTE_STATE_V4_SZ ) );
  FD_TEST( fd_vote_state_versioned_deserialize( dst, data, FD_VOTE_STATE_V4_SZ ) );
  FD_TEST( !fd_vsv_try_convert_to_v5( dst, 0UL ) );
  dst->v5.location = LOC_FRA;
}

static void
test_v5_update_matches_v4( fd_rng_t * rng ) {
  static fd_vote_state_versioned_t v4[1], scratch[1];
  static fd_vote_state_v5_t        v5[1];
  static uchar                     data[ FD_VOTE_STATE_V4_SZ ];

  for( ulong iter=0UL; iter<2000UL; iter++ ) {
    int has_marker = random_v4( v4, rng );
    convert_copy( v4, scratch, data );
    *v5 = scratch->v5;

    ulong epoch           = fd_rng_ulong_roll( rng, 80UL );
    ulong migration_epoch = ( has_marker || ( fd_rng_uint( rng )&1U ) ) ? ULONG_MAX : epoch+fd_rng_ulong_roll( rng, 16UL );
    for( ulong step=0UL; step<32UL; step++ ) {
      epoch += fd_rng_ulong_roll( rng, 2UL );
      vote_update_t upd = {
        .update_votes    = (int)( fd_rng_uint( rng )&1U ),
        .vote_slot       = fd_rng_ulong_roll( rng, 2000UL ),
        .vote_ts_ns      = (long)fd_rng_ulong_roll( rng, 2000UL )*1000000000L,
        .update_root     = (int)( fd_rng_uint( rng )&1U ),
        .root_slot       = fd_rng_ulong_roll( rng, 2000UL ),
        .credits         = fd_rng_ulong_roll( rng, 3UL )*fd_rng_ulong_roll( rng, 1000UL ),
        .migration_epoch = migration_epoch,
        .current_epoch   = epoch,
      };
      fd_acc_t acc4 = { .data = data, .data_len = FD_VOTE_STATE_V4_SZ };
      vote_update_apply( &(vote_state_t){ .decoded=v4 }, &acc4, &upd );
      vote_update_apply_v5( v5, &upd );
      convert_copy( v4, scratch, data );
      FD_TEST( fd_memeq( &scratch->v5, v5, sizeof(fd_vote_state_v5_t) ) );
    }
  }
}

static void
put_vote_account( fd_svm_mini_t *     mini,
                  fd_pubkey_t const * pubkey,
                  uchar *             data,
                  ulong               data_len ) {
  fd_acc_t acc = { .lamports = 1000000000UL, .data = data, .data_len = (uint)data_len };
  memcpy( acc.pubkey, pubkey->uc,                   32UL );
  memcpy( acc.owner,  fd_solana_vote_program_id.uc, 32UL );
  fd_svm_mini_put_account_rooted( mini, &acc );
}

static void
modify_vote_account( fd_bank_t *           bank,
                     fd_accdb_t *          accdb,
                     fd_pubkey_t const *   pk,
                     vote_update_t const * upd,
                     fd_vote_queue_t *     q ) {
  vote_state_t vs[1];
  fd_acc_t acc;
  if( !vote_account_open( bank, accdb, pk, upd->current_epoch, upd->migration_epoch, NULL, NULL, vs, &acc ) ) return;
  vote_update_apply( vs, &acc, upd );
  vote_account_store( bank, accdb, NULL, &acc, vs, NULL, q );
}

static void
test_v5_in_place( fd_svm_mini_t * mini,
                  fd_rng_t *      rng ) {
  static fd_vote_state_versioned_t v4[1], scratch[1];
  static uchar                     tmp   [ FD_VOTE_STATE_V4_SZ ];
  static uchar                     data4 [ FD_VOTE_STATE_V4_SZ ];
  static uchar                     data5 [ FD_VOTE_STATE_V5_SZ ];
  static uchar                     bad5  [ FD_VOTE_STATE_V5_SZ ];
  static uchar                     expect[ FD_VOTE_STATE_V5_SZ ];
  static uchar                     q_mem [ FD_VOTE_QUEUE_FOOTPRINT ] __attribute__((aligned(FD_VOTE_QUEUE_ALIGN)));

  fd_svm_mini_params_t params[1];
  fd_svm_mini_params_default( params );
  ulong root_idx = fd_svm_mini_reset( mini, params );

  random_v4( v4, rng );
  FD_TEST( !fd_vote_state_versioned_serialize( v4, data4, sizeof(data4) ) );
  convert_copy( v4, scratch, tmp );
  FD_TEST( !fd_vote_state_versioned_serialize( scratch, data5, sizeof(data5) ) );
  fd_memcpy( bad5, data5, sizeof(bad5) );
  bad5[ FD_VOTE_STATE_V5_SZ-1UL ] = 1;

  fd_pubkey_t key4   = { .ul = { 4UL } };
  fd_pubkey_t key5   = { .ul = { 5UL } };
  fd_pubkey_t keybad = { .ul = { 6UL } };
  put_vote_account( mini, &key4,   data4, sizeof(data4) );
  put_vote_account( mini, &key5,   data5, sizeof(data5) );
  put_vote_account( mini, &keybad, bad5,  sizeof(bad5)  );

  fd_bank_t *  bank  = fd_svm_mini_bank( mini, fd_svm_mini_attach_child( mini, root_idx, params->root_slot+1UL ) );
  fd_accdb_t * accdb = mini->runtime->accdb;

  vote_update_t upd = {
    .update_votes    = 1, .vote_slot = 5000UL, .vote_ts_ns = 1800000000L*1000000000L,
    .update_root     = 1, .root_slot = 4000UL,
    .credits         = 500UL,
    .migration_epoch = ULONG_MAX,
    .current_epoch   = 90UL,
  };
  fd_vote_queue_t * q = fd_vote_queue_init( q_mem );
  modify_vote_account( bank, accdb, &key4,   &upd, q );
  modify_vote_account( bank, accdb, &key5,   &upd, q );
  modify_vote_account( bank, accdb, &keybad, &upd, q );
  fd_vote_queue_fini( q );

  fd_acc_t acc = fd_accdb_read_one( accdb, bank->accdb_fork_id, key4.uc );
  FD_TEST( fd_vote_state_versioned_deserialize( scratch, acc.data, acc.data_len ) );
  fd_accdb_unread_one( accdb, &acc );
  FD_TEST( !fd_vsv_try_convert_to_v5( scratch, 0UL ) );
  scratch->v5.location = LOC_FRA;
  FD_TEST( !fd_vote_state_versioned_serialize( scratch, expect, sizeof(expect) ) );
  FD_TEST( !fd_memeq( expect, data5, sizeof(expect) ) );

  acc = fd_accdb_read_one( accdb, bank->accdb_fork_id, key5.uc );
  FD_TEST( acc.data_len==FD_VOTE_STATE_V5_SZ && fd_memeq( acc.data, expect, sizeof(expect) ) );
  fd_accdb_unread_one( accdb, &acc );

  acc = fd_accdb_read_one( accdb, bank->accdb_fork_id, keybad.uc );
  FD_TEST( acc.data_len==FD_VOTE_STATE_V5_SZ && fd_memeq( acc.data, bad5, sizeof(bad5) ) );
  fd_accdb_unread_one( accdb, &acc );
}

/* Exercise the same V4 and V5 accounts repeatedly.  On a memo hit
   the immutable prior image supplies both the old hash and chunk diff.
   A second update before the batch closes must respect queued data. */

static void
test_vote_memo_write( fd_svm_mini_t * mini ) {
  fd_svm_mini_params_t params[1];
  fd_svm_mini_params_default( params );
  ulong root_idx = fd_svm_mini_reset( mini, params );
  static fd_vote_state_versioned_t v4[1], v5[1];
  FD_TEST( fd_vote_state_versioned_new( v4, fd_vote_state_versioned_enum_v4 ) );
  v4->v4.has_bls_pubkey_compressed = 1;
  v4->v4.has_root_slot = 1;
  deq_fd_landed_vote_t_push_tail( v4->v4.votes, (fd_landed_vote_t){ .lockout={ .slot=1UL, .confirmation_count=1U } } );
  deq_fd_vote_epoch_credits_t_push_tail( v4->v4.epoch_credits, (fd_vote_epoch_credits_t){ .epoch=90UL, .credits=1UL } );
  uchar tmp[ FD_VOTE_STATE_V4_SZ ] = {0};
  fd_pubkey_t key[ 2 ] = { { .ul={ 44UL } }, { .ul={ 55UL } } };
  convert_copy( v4, v5, tmp );
  put_vote_account( mini, key, tmp, FD_VOTE_STATE_V4_SZ );
  FD_TEST( !fd_vote_state_versioned_serialize( v5, tmp, FD_VOTE_STATE_V5_SZ ) );
  put_vote_account( mini, key+1, tmp, FD_VOTE_STATE_V5_SZ );
  fd_bank_t * root = fd_svm_mini_bank( mini, root_idx );
  fd_bank_t * bank = fd_svm_mini_bank( mini, fd_svm_mini_attach_child( mini, root_idx, params->root_slot+1UL ) );
  fd_accdb_t * db = mini->runtime->accdb;
  ulong sz = fd_wavestate_footprint( 256UL, 256UL, 8UL );
  void * mem = aligned_alloc( FD_WAVESTATE_ALIGN, sz );
  FD_TEST( mem && !fd_wavestate_attached( db ) );
  fd_wavestate_t * ws = fd_wavestate_join( fd_wavestate_new( mem, 256UL, 256UL, 8UL, 77UL ) );
  FD_TEST( ws );
  fd_wavestate_attach( db, ws );
  uchar stage[ FD_VOTE_STATE_V4_SZ ];
  fd_wavestate_set_stage( db, stage, 0 );
  fd_wavestate_follow( db, bank->accdb_fork_id, root->accdb_fork_id );
  for( ulong i=0UL; i<2UL; i++ ) {
    fd_footer_cache_memo_t memo[1] = {0};
    uchar q_mem[ FD_VOTE_QUEUE_FOOTPRINT ] __attribute__((aligned(FD_VOTE_QUEUE_ALIGN)));
    fd_vote_queue_t * q = fd_vote_queue_init( q_mem );
    fd_lthash_value_t delta[1], h[1];
    fd_lthash_zero( delta );
    for( ulong j=0UL; j<5UL; j++ ) {
      fd_acc_t acc;
      vote_state_t vs[1];
      if( j==4UL ) {
        /* A write outside the footer left the memo one version behind. */
        acc = fd_accdb_write_one( db, bank->accdb_fork_id, key[ i ].uc );
        acc.data[ 40 ] ^= 1;
        acc.commit = 1;
        fd_accdb_unwrite_one( db, &acc );
      }
      FD_TEST( vote_account_open( bank, db, key+i, 90UL, ULONG_MAX, NULL, memo, vs, &acc ) );
      int edit = !fd_vote_queue_verify() && j && j!=4UL && ( i || j!=2UL );
      FD_TEST( (acc.data==memo->data)==edit );
      fd_hashes_account_lthash_simple( acc.pubkey, acc.prior_owner, acc.prior_lamports, acc.prior_executable, acc.prior_data, acc.prior_data_len, h );
      fd_lthash_sub( delta, h );
      vote_update_apply( vs, &acc, &(vote_update_t){ .update_votes=1, .vote_slot=10UL+j, .credits=5UL, .current_epoch=90UL, .migration_epoch=ULONG_MAX } );
      fd_hashes_account_lthash_simple( acc.pubkey, acc.owner, acc.lamports, acc.executable, acc.data, acc.data_len, h );
      fd_lthash_add( delta, h );
      vote_account_store( bank, db, NULL, &acc, vs, memo, q );
      if( !j || j>=2UL ) {
        FD_TEST( fd_lthash_eq( delta, fd_vote_queue_fini( q ) ) );
        fd_lthash_zero( delta );
        q = fd_vote_queue_init( q_mem );
      }
    }
    fd_vote_queue_fini( q );

    /* A recreated account need not have a vote size.  Neither the
       memo nor the fallback may open a writer for that image. */
    fd_acc_t changed = fd_accdb_write_one( db, bank->accdb_fork_id, key[i].uc );
    changed.data_len = 1UL;
    changed.commit   = 1;
    fd_accdb_unwrite_one( db, &changed );
    ulong opens = fd_accdb_metrics( db )->acquire_calls;
    fd_acc_t rejected;
    vote_state_t state[1];
    FD_TEST( !vote_account_open( bank, db, key+i, 90UL, ULONG_MAX, NULL, memo, state, &rejected ) );
    FD_TEST( fd_accdb_metrics( db )->acquire_calls==opens );
  }
  fd_wavestate_settle( db, bank->accdb_fork_id );
  fd_wavestate_set_stage( db, NULL, 0 );
  fd_wavestate_attach( db, NULL );
  free( mem );
}

/* Every single mark, and runs of them, against the chunks that hold the
   bytes: the hashed image has the balance in front of the data. */

static void
test_memo_edited( void ) {
  static fd_footer_cache_memo_t memo[1];
  for( ulong n=1UL; n<=4UL; n++ ) for( ulong c=0UL; c+n<=FD_VOTE_STATE_V4_SZ/16UL; c++ ) {
    fd_acc_t acc[1] = {0};
    acc->lamports       = 7UL;
    acc->data_len       = FD_VOTE_STATE_V4_SZ;
    acc->prior_data_len = FD_VOTE_STATE_V4_SZ;
    acc->_dirty_shift   = 4U;
    for( ulong k=c; k<c+n; k++ ) acc->_dirty[ k/64UL ] |= 1UL<<( k%64UL );
    memset( memo, 0, sizeof(memo) );
    memo->lamports = 7UL;
    fd_footer_cache_memo_edited( memo, acc );
    uint want = 0U;
    for( ulong b=16UL*c; b<16UL*( c+n ); b++ ) want |= 1U<<( ( b+8UL )/FD_BLAKE3_CHUNK_SZ );
    FD_TEST( memo->dirty==want );
  }
}

/* The same updates to two accounts with the same V4 state, one through a
   memo and one without, for every length of the epoch credits, so that
   what is written crosses all of the image's chunk boundaries.  Both
   have bytes behind the state at first. */

static void
test_vote_memo_edits( fd_svm_mini_t * mini ) {
  fd_svm_mini_params_t params[1];
  fd_svm_mini_params_default( params );
  ulong root_idx = fd_svm_mini_reset( mini, params );
  static fd_vote_state_versioned_t v4[1];
  static fd_pubkey_t key[ 2 ][ MAX_EPOCH_CREDITS_HISTORY+1UL ];
  for( ulong n=1UL; n<=MAX_EPOCH_CREDITS_HISTORY; n++ ) {
    FD_TEST( fd_vote_state_versioned_new( v4, fd_vote_state_versioned_enum_v4 ) );
    v4->v4.has_bls_pubkey_compressed = (uchar)( n&1UL );
    v4->v4.has_root_slot = 1;
    deq_fd_landed_vote_t_push_tail( v4->v4.votes, (fd_landed_vote_t){ .lockout={ .slot=1UL, .confirmation_count=1U } } );
    for( ulong e=0UL; e<n; e++ ) deq_fd_vote_epoch_credits_t_push_tail( v4->v4.epoch_credits, (fd_vote_epoch_credits_t){ .epoch=91UL-n+e, .credits=5UL, .prev_credits=5UL } );
    uchar image[ FD_VOTE_STATE_V4_SZ ] = {0};
    FD_TEST( !fd_vote_state_versioned_serialize( v4, image, sizeof(image) ) );
    ulong end = sizeof(image); while( !image[ end-1UL ] ) end--;
    memset( image+fd_ulong_min( end+64UL, sizeof(image) ), 0x5a, sizeof(image)-fd_ulong_min( end+64UL, sizeof(image) ) );
    for( ulong k=0UL; k<2UL; k++ ) {
      key[ k ][ n ] = (fd_pubkey_t){ .ul={ 1000UL*( k+1UL )+n } };
      put_vote_account( mini, &key[ k ][ n ], image, sizeof(image) );
    }
  }
  fd_bank_t *  root = fd_svm_mini_bank( mini, root_idx );
  fd_bank_t *  bank = fd_svm_mini_bank( mini, fd_svm_mini_attach_child( mini, root_idx, params->root_slot+1UL ) );
  fd_accdb_t * db   = mini->runtime->accdb;
  void * mem = aligned_alloc( FD_WAVESTATE_ALIGN, fd_wavestate_footprint( 1024UL, 256UL, 8UL ) );
  fd_wavestate_t * ws = fd_wavestate_join( fd_wavestate_new( mem, 1024UL, 256UL, 8UL, 77UL ) );
  FD_TEST( ws );
  fd_wavestate_attach( db, ws );
  uchar stage[ FD_VOTE_STATE_V4_SZ ];
  fd_wavestate_set_stage( db, stage, 0 );
  fd_wavestate_follow( db, bank->accdb_fork_id, root->accdb_fork_id );
  ulong edits = 0UL, views = 0UL, older = 0UL;
  for( ulong n=1UL; n<=MAX_EPOCH_CREDITS_HISTORY; n++ ) {
    fd_footer_cache_memo_t memo[1] = {0};
    for( ulong j=0UL; j<12UL; j++ ) {
      uchar q_mem[ 2 ][ FD_VOTE_QUEUE_FOOTPRINT ] __attribute__((aligned(FD_VOTE_QUEUE_ALIGN)));
      vote_update_t upd = { .update_votes=1, .vote_slot=10UL+j, .vote_ts_ns=(long)( j*3UL )*1000000000L, .credits=( j%3UL )*7UL,
                            .update_root=!( j&1UL ), .root_slot=5UL+j, .current_epoch=91UL, .migration_epoch=3UL };
      fd_lthash_value_t want[1], got[1];
      for( ulong k=0UL; k<2UL; k++ ) {
        fd_vote_queue_t * q = fd_vote_queue_init( q_mem[ k ] );
        vote_state_t      vs[1];
        fd_acc_t          acc;
        ulong views_was = memo->view_end;
        FD_TEST( vote_account_open( bank, db, &key[ k ][ n ], upd.current_epoch, upd.migration_epoch, NULL, k ? NULL : memo, vs, &acc ) );
        if( !k ) {
          edits += acc.data==memo->data;
          views += acc.data==memo->data && views_was;
          older += acc.data==memo->data && acc._staging!=UINT_MAX;
          fd_hashes_account_lthash_simple( acc.pubkey, acc.prior_owner, acc.prior_lamports, acc.prior_executable, acc.prior_data, acc.prior_data_len, want );
          fd_lthash_zero( got ); fd_lthash_sub( got, want );
        }
        vote_update_apply( vs, &acc, &upd );
        if( !k ) {
          fd_hashes_account_lthash_simple( acc.pubkey, acc.owner, acc.lamports, acc.executable, acc.data, acc.data_len, want );
          fd_lthash_add( got, want );
        }
        vote_account_store( bank, db, NULL, &acc, vs, k ? NULL : memo, q );
        fd_lthash_value_t const * delta = fd_vote_queue_fini( q );
        if( !k ) FD_TEST( fd_lthash_eq( got, delta ) );
      }
      fd_acc_t a = fd_accdb_read_one( db, bank->accdb_fork_id, key[ 0 ][ n ].uc );
      uchar    copy[ FD_VOTE_STATE_V4_SZ ]; FD_TEST( a.data_len==sizeof(copy) ); memcpy( copy, a.data, sizeof(copy) );
      fd_accdb_unread_one( db, &a );
      a = fd_accdb_read_one( db, bank->accdb_fork_id, key[ 1 ][ n ].uc );
      FD_TEST( a.data_len==sizeof(copy) && !memcmp( a.data, copy, sizeof(copy) ) && !memcmp( memo->data, copy, sizeof(copy) ) );
      fd_accdb_unread_one( db, &a );
    }
  }
  FD_LOG_NOTICE(( "%lu edits, %lu by a known view, %lu in a line of an older version", edits, views, older ));
  if( !fd_vote_queue_verify() ) FD_TEST( edits==11UL*MAX_EPOCH_CREDITS_HISTORY && views==edits && older>edits/2UL );
  fd_wavestate_settle( db, bank->accdb_fork_id );
  fd_wavestate_set_stage( db, NULL, 0 );
  fd_wavestate_attach( db, NULL );
  free( mem );
}

/* test_rewards_slices applies one plan to the same accounts in one
   slice on one fork and in several slices on another, and expects the
   same lthash change, leader credits and account images.  The leader
   is a signer of both certs, so its own share and its signer updates
   go through the leader path. */

#define SLICE_TEST_VAL_CNT (FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS)

static void
test_rewards_slices( fd_svm_mini_t * mini,
                     fd_rng_t *      rng,
                     int             cross_epoch,
                     int             sparse ) {
  static fd_vote_state_versioned_t v4[1], v5[1];
  static uchar                     tmp [ FD_VOTE_STATE_V4_SZ ];
  static uchar                     data[ SLICE_TEST_VAL_CNT ][ FD_VOTE_STATE_V4_SZ ];
  ulong                            data_sz[ SLICE_TEST_VAL_CNT ];

  fd_svm_mini_params_t params[1];
  fd_svm_mini_params_default( params );
  params->mock_validator_cnt = 0UL;
  params->slots_per_epoch    = 64UL;
  if( cross_epoch ) params->root_slot += params->slots_per_epoch;
  ulong root_idx = fd_svm_mini_reset( mini, params );

  /* ranked validators with V4 and V5 images, in the rooted state */
  fd_pubkey_t vote[ SLICE_TEST_VAL_CNT ];
  for( ulong i=0UL; i<SLICE_TEST_VAL_CNT; i++ ) {
    vote[ i ] = (fd_pubkey_t){ .ul = { 0x5000UL+i, 7UL } };
    memset( data[ i ], 0, FD_VOTE_STATE_V4_SZ );
    random_v4( v4, rng );
    data_sz[ i ] = fd_ulong_if( i&1UL, FD_VOTE_STATE_V5_SZ, FD_VOTE_STATE_V4_SZ );
    if( i&1UL ) { convert_copy( v4, v5, tmp ); FD_TEST( !fd_vote_state_versioned_serialize( v5, data[ i ], data_sz[ i ] ) ); }
    else        {                              FD_TEST( !fd_vote_state_versioned_serialize( v4, data[ i ], data_sz[ i ] ) ); }
    put_vote_account( mini, vote+i, data[ i ], data_sz[ i ] );
  }

  fd_bank_t *        bank_a      = fd_svm_mini_bank( mini, fd_svm_mini_attach_child( mini, root_idx, params->root_slot+1UL ) );
  fd_accdb_t *       accdb       = mini->runtime->accdb;
  fd_vote_stakes_t * vote_stakes = fd_bank_vote_stakes( bank_a );
  ushort             fork_id     = bank_a->vote_stakes_fork_id;
  ulong              total_stake = 0UL;
  for( ulong i=0UL; i<SLICE_TEST_VAL_CNT; i++ ) {
    fd_pubkey_t node = { .ul = { 0x6000UL+i } };
    uchar ikm[ 32 ] = { 0 };
    FD_STORE( ulong, ikm, 0x700UL+i );
    fd_bls_sec_t sk; fd_bls_sec_derive( &sk, ikm, sizeof(ikm) );
    fd_bls_pub_t pub[1]; fd_bls_sec_to_pub( &sk, pub );
    uchar bls[ FD_BLS_PUBKEY_COMPRESSED_SZ ]; fd_bls_pub_compress( pub, bls );
    fd_vote_stakes_snap_insert_t_2( vote_stakes, fork_id, vote+i, &node, 100UL*(i+1UL), 0U, bls, FD_VOTE_DEFAULT_BLOCK_REVENUE_COMMISSION_BPS, 0UL, NULL, NULL, &LOC_FRA );
    /* Reverse the old snapshot's stake order so its ranks cannot
       stand in for current memo indices. */
    if( cross_epoch ) fd_vote_stakes_snap_insert_t_n( vote_stakes, fork_id, 3UL, vote+i, &node, 100UL*(SLICE_TEST_VAL_CNT-i), 0U, bls, FD_VOTE_DEFAULT_BLOCK_REVENUE_COMMISSION_BPS, 0UL, NULL, NULL, &LOC_FRA );
    total_stake += 100UL*(i+1UL);
  }
  fd_vote_stakes_finalize( vote_stakes, fork_id, FD_VOTE_STAKES_ITER_T_2 );
  if( cross_epoch ) fd_vote_stakes_finalize( vote_stakes, fork_id, FD_VOTE_STAKES_ITER_T_3 );

  /* Among participants, 2 signs only final, 5 only reward, and 7
     neither.  3 leads.  In sparse runs only the first nine sign. */
  ulong participants = sparse ? 9UL : SLICE_TEST_VAL_CNT;
  fd_alpenglow_rewards_plan_t plan[1];
  memset( plan, 0, sizeof(fd_alpenglow_rewards_plan_t) );
  plan->has_reward  = 1;
  plan->has_final   = 1;
  plan->reward_kind = plan->memo_kind = FD_VOTE_STAKES_ITER_T_2;
  plan->final_kind  = cross_epoch ? FD_VOTE_STAKES_ITER_T_3 : FD_VOTE_STAKES_ITER_T_2;
  fd_bls_set_null( plan->reward_set );
  fd_bls_set_null( plan->final_set );
  for( ulong i=0UL; i<participants; i++ ) {
    fd_vote_stakes_ele_t ele[1];
    FD_TEST( fd_vote_stakes_query_t_2( vote_stakes, fork_id, vote+i, ele ) && ele->rank!=FD_VOTE_STAKES_ALPENGLOW_RANK_NULL );
    if( i!=2UL && i!=7UL ) fd_bls_set_insert( plan->reward_set, ele->rank );
    if( cross_epoch ) FD_TEST( fd_vote_stakes_query_t_3( vote_stakes, fork_id, vote+i, ele ) && ele->rank!=FD_VOTE_STAKES_ALPENGLOW_RANK_NULL );
    if( i!=5UL && i!=7UL ) fd_bls_set_insert( plan->final_set,  ele->rank );
  }
  plan->reward_slot        = 1000UL;
  plan->max_reward         = 100000000000000UL;
  plan->slots_per_epoch    = 432000UL;
  plan->total_stake        = total_stake;
  plan->reward_ts_ns       = 1700000000L*1000000000L;
  plan->migration_epoch    = ULONG_MAX;
  plan->current_epoch      = fd_slot_to_epoch( &bank_a->f.epoch_schedule, bank_a->f.slot, NULL );
  plan->final_slot         = 1007UL;
  plan->final_ts_ns        = plan->reward_ts_ns+400000000L;
  plan->leader_vote_pubkey = vote[ 3 ];
  plan->slice_seed         = fd_rng_ulong( rng );

  /* For every possible tile count the slices partition all accounts.
     Rank order is reversed across epochs, ownership must not be. */
  if( cross_epoch && !sparse ) {
    for( ulong n=1UL; n<=64UL; n++ ) {
      ulong owner[ SLICE_TEST_VAL_CNT ] = {0};
      for( ulong pass=0UL; pass<2UL; pass++ ) {
        int kind = pass ? plan->final_kind : plan->reward_kind;
        for( ulong i=0UL; i<n; i++ ) {
          fd_vote_stakes_reward_t votes[ SLICE_TEST_VAL_CNT ];
          ulong cnt = fd_vote_stakes_reward_slice( vote_stakes, fork_id, kind, plan->slice_seed, i, n, votes );
          FD_TEST( cnt<=SLICE_TEST_VAL_CNT );
          for( ulong j=0UL; j<cnt; j++ ) {
            ulong v = votes[j].pubkey.ul[0]-0x5000UL;
            FD_TEST( v<SLICE_TEST_VAL_CNT && fd_pubkey_eq( &votes[j].pubkey, vote+v ) );
            FD_TEST( votes[j].rank==(pass ? v : SLICE_TEST_VAL_CNT-1UL-v) );
            FD_TEST( owner[v]==(pass ? i+1UL : 0UL) );
            owner[v] = pass ? ULONG_MAX : i+1UL;
          }
        }
      }
      for( ulong i=0UL; i<SLICE_TEST_VAL_CNT; i++ ) FD_TEST( owner[i]==ULONG_MAX );
    }
  }

  /* one slice on the first fork */
  fd_lthash_value_t delta_a[1];
  fd_lthash_zero( delta_a );
  ulong credits_a = 0UL;
  FD_TEST( !fd_alpenglow_rewards_apply_slice( bank_a, accdb, NULL, NULL, plan, 0UL, 1UL, delta_a, &credits_a ) );
  FD_TEST( credits_a );
  fd_alpenglow_rewards_apply_leader( bank_a, accdb, NULL, NULL, plan, credits_a, delta_a );
  for( ulong i=0UL; i<SLICE_TEST_VAL_CNT; i++ ) {
    fd_acc_t acc = fd_accdb_read_one( accdb, bank_a->accdb_fork_id, vote[ i ].uc );
    FD_TEST( acc.data_len==data_sz[ i ] && fd_memeq( acc.data, data[ i ], data_sz[ i ] )==( i==7UL || i>=participants ) );
    fd_accdb_unread_one( accdb, &acc );
  }

  /* Multiple slices on sibling forks.  The two-slice run has a footer
     cache with memo use off and must leave it empty.  The three-slice
     run has memo use on and must fill a slot per signer stored. */
  static fd_footer_cache_t cache_mem[ 1 ];
  fd_footer_cache_t * cache = fd_footer_cache_join( fd_footer_cache_new( cache_mem ) );
  ulong const counts[] = { 2UL, 3UL, 4UL, 8UL, 16UL };
  for( ulong k=0UL; k<sizeof(counts)/sizeof(counts[0]); k++ ) {
    ulong slice_cnt = counts[k];
    fd_bank_t * bank_b = fd_svm_mini_bank( mini, fd_svm_mini_attach_child( mini, root_idx, params->root_slot+slice_cnt ) );
    int workers = slice_cnt==2UL || slice_cnt==8UL;
    fd_footer_cache_t * run_cache = slice_cnt<=3UL || workers ? cache : NULL;
    cache->reward_next = slice_cnt==2UL ? 17UL : 0UL; /* another bank owns the memo for two tiles */
    plan->use_memo = slice_cnt!=2UL;
    fd_lthash_value_t delta_b[1];
    fd_lthash_zero( delta_b );
    ulong credits_b = 0UL;
    ulong visited = 0UL;
#if FD_HAS_RACESAN
    if( slice_cnt==4UL ) {
      workers = 1;
      run_cache = cache;
      interleave_workers( bank_b, accdb, cache, plan, delta_b, &credits_b, sparse );
    } else
#endif
    for( ulong i=0UL; i<slice_cnt; i++ ) {
      if( workers ) {
        /* The first worker can drain every claim before its peers
           start.  Delayed peers still return their own empty result. */
        fd_lthash_value_t part[1];
        fd_lthash_zero( part );
        ulong share = 0UL;
        FD_TEST( !fd_alpenglow_rewards_apply_worker( bank_b, accdb, cache, plan, i, slice_cnt, part, &share ) );
        if( plan->use_memo && i ) FD_TEST( !share && fd_lthash_eq( part, &(fd_lthash_value_t){0} ) );
        credits_b = fd_ulong_sat_add( credits_b, share );
        fd_lthash_add( delta_b, part );
        continue;
      }
      fd_vote_stakes_reward_t votes[ SLICE_TEST_VAL_CNT ];
      ulong cnt = fd_vote_stakes_reward_slice( vote_stakes, fork_id, plan->reward_kind, plan->slice_seed, i, slice_cnt, votes );
      FD_TEST( cnt<=SLICE_TEST_VAL_CNT );
      visited += cnt;
      ulong expected = credits_b;
      for( ulong j=0UL; j<cnt; j++ ) {
        if( !fd_bls_set_test( plan->reward_set, votes[j].rank ) || fd_pubkey_eq( &votes[j].pubkey, &plan->leader_vote_pubkey ) ) continue;
        ulong reward, share;
        signer_reward( plan, votes[j].stake, &reward, &share );
        expected += share;
      }
      FD_TEST( !fd_alpenglow_rewards_apply_slice( bank_b, accdb, NULL, run_cache, plan, i, slice_cnt, delta_b, &credits_b ) );
      FD_TEST( credits_b==expected );
    }
    if( !workers ) FD_TEST( visited==SLICE_TEST_VAL_CNT );
    else FD_TEST( cache->reward_next==(plan->use_memo ? REWARD_SLICE_CNT+slice_cnt : 17UL) );
    FD_TEST( credits_b==credits_a );
    fd_acc_t leader = fd_accdb_read_one( accdb, bank_b->accdb_fork_id, plan->leader_vote_pubkey.uc );
    FD_TEST( leader.data_len==data_sz[ 3 ] && fd_memeq( leader.data, data[ 3 ], leader.data_len ) );
    fd_accdb_unread_one( accdb, &leader );
    fd_alpenglow_rewards_apply_leader( bank_b, accdb, NULL, run_cache, plan, credits_b, delta_b );
    ulong memo_cnt = 0UL;
    for( ulong r=0UL; r<FD_VOTOR_VAT_MAX; r++ ) memo_cnt += !!cache->memo[ r ].lamports;
    FD_TEST( memo_cnt==( slice_cnt==2UL ? 0UL : participants-1UL ) );
    FD_TEST( fd_lthash_eq( delta_a, delta_b ) );
    for( ulong i=0UL; i<SLICE_TEST_VAL_CNT; i++ ) {
      static uchar image_a[ FD_VOTE_STATE_V4_SZ ];
      fd_acc_t acc = fd_accdb_read_one( accdb, bank_a->accdb_fork_id, vote[ i ].uc );
      ulong lamports_a = acc.lamports;
      FD_TEST( acc.data_len==data_sz[ i ] );
      fd_memcpy( image_a, acc.data, data_sz[ i ] );
      fd_accdb_unread_one( accdb, &acc );
      acc = fd_accdb_read_one( accdb, bank_b->accdb_fork_id, vote[ i ].uc );
      FD_TEST( acc.lamports==lamports_a && acc.data_len==data_sz[ i ] && fd_memeq( acc.data, image_a, data_sz[ i ] ) );
      if( slice_cnt==3UL && i<participants && i!=7UL ) {
        fd_vote_stakes_ele_t ele[1];
        FD_TEST( fd_vote_stakes_query_t_2( vote_stakes, fork_id, vote+i, ele ) );
        fd_footer_cache_memo_t const * memo = cache->memo+ele->rank;
        FD_TEST( fd_memeq( memo->pubkey, vote+i, 32UL ) && memo->lamports==lamports_a );
        FD_TEST( memo->data_len==acc.data_len && fd_memeq( memo->data, image_a, acc.data_len ) );
      }
      fd_accdb_unread_one( accdb, &acc );
    }
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_svm_mini_limits_t limits[1];
  fd_svm_mini_limits_default( limits );
  limits->max_accounts      = 16384UL;
  limits->max_vote_accounts = SLICE_TEST_VAL_CNT;
  fd_svm_mini_t * mini = fd_svm_test_boot( &argc, &argv, limits );
  FD_TEST( mini );

  fd_rng_t _rng[1];
  fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 1234U, 0UL ) );

  test_v5_update_matches_v4( rng );
  test_v4_view( rng );
  test_vote_queue( rng );
#if FD_HAS_RACESAN
  test_claims();
#endif
  for( ulong iter=0UL; iter<16UL; iter++ ) test_v5_in_place( mini, rng );
  for( ulong iter=0UL; iter<4UL;  iter++ ) test_rewards_slices( mini, rng, (int)(iter&1UL), (int)(iter>>1) );

  test_vote_memo_write( mini );
  test_memo_edited();
  test_vote_memo_edits( mini );
  fd_rng_delete( fd_rng_leave( rng ) );
  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( mini );
  return 0;
}
