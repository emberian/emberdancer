#include "fd_alpenglow.h"
#include "fd_vote_queue.h"
#include "../../util/racesan/fd_racesan_target.h"
#include "../accdb/fd_wavestate.h"
#include "../rewards/fd_epoch_inflation_account.h"
#include "../stakes/fd_stakes.h"

#include "../runtime/fd_hashes.h"
#include "../runtime/fd_exec_gpu.h"
#include "../runtime/fd_zk_sidecar.h"
#include "../runtime/fd_pubkey_utils.h"
#include "../runtime/program/vote/fd_vote_state_versioned.h"
#include "../runtime/program/vote/fd_vote_codec_tmpl.h"
#include "../runtime/sysvar/fd_sysvar_clock.h"
#include "../runtime/sysvar/fd_sysvar_epoch_schedule.h"

FD_STATIC_ASSERT( MAX_EPOCH_CREDITS_HISTORY==64UL, epoch_credits_bound );

static int
vote_stakes_iter_kind_for_epoch( fd_bank_t const * bank,
                                 ulong             epoch ) {
  ulong t_1_epoch = fd_vote_stakes_fork_epoch( fd_bank_vote_stakes( bank ), bank->vote_stakes_fork_id )+1UL;
  if( FD_UNLIKELY( epoch>t_1_epoch || t_1_epoch-epoch>(ulong)(FD_VOTE_STAKES_ITER_T_5-FD_VOTE_STAKES_ITER_T_1) ) ) return 0;
  return FD_VOTE_STAKES_ITER_T_1+(int)(t_1_epoch-epoch);
}

/* Footer cert verification */

/* TBD: this is a copy of the votor's fd_vote_signing_ser so the runtime
   does not link fd_choreo; keep the two in sync. */

#define VOTE_TAG_NOTAR (1U) /* WireConsensusMessageKind::NotarVote    */
#define VOTE_TAG_FINAL (2U) /* WireConsensusMessageKind::FinalizeVote */
#define VOTE_TAG_SKIP  (3U) /* WireConsensusMessageKind::SkipVote     */

#define VOTE_SIGNING_SER_MAX ( sizeof(uchar) + sizeof(ulong) + sizeof(fd_hash_t) + sizeof(ushort) )
FD_STATIC_ASSERT( VOTE_SIGNING_SER_MAX<=FD_FOOTER_CACHE_MSG_MAX,       footer_cache_msg_max  );
FD_STATIC_ASSERT( VOTE_SIGNING_SER_MAX==FD_ALPENGLOW_CERT_PAYLOAD_MAX, cert_payload_max      );

static ulong
vote_signing_ser( uint          tag,
                  ulong         slot,
                  uchar const * block_hash,
                  ushort        shred_version,
                  uchar         buf[ static VOTE_SIGNING_SER_MAX ] ) {
  ulong off = 0UL;
  buf[ off ] = (uchar)tag;                                                          off += sizeof(uchar);
  FD_STORE( ulong, buf+off, slot );                                                 off += sizeof(ulong);
  if( FD_LIKELY( block_hash ) ) { memcpy( buf+off, block_hash, sizeof(fd_hash_t) ); off += sizeof(fd_hash_t); }
  FD_STORE( ushort, buf+off, shred_version );                                       off += sizeof(ushort);
  return off;
}

struct validator_set {
  ulong          epoch;
  ulong          validator_cnt;                /* 0 if not built */
  ulong          total_stake;
  fd_bls_pub_t   key_sum;                      /* sum of all keys, unused for a t-1 set */
  fd_bls_pub_t   bls_keys[ FD_VOTOR_VAT_MAX ]; /* indexed by rank */
  ulong          stakes  [ FD_VOTOR_VAT_MAX ]; /* indexed by rank */
};
typedef struct validator_set validator_set_t;

/* validator_set_for_slot makes set hold the validators of slot's epoch,
   rebuilding it only when the epoch differs from the one it holds.  A
   set built from the t-1 tier is never reused and gets no key sum: t-1
   is fork specific, so two banks in the same epoch can hold different
   t-1 sets.  Returns 1 on success, 0 if the fork cannot address the
   epoch or the bank holds no ranked validators for it. */

static int
validator_set_for_slot( validator_set_t * set,
                        fd_bank_t const * bank,
                        ulong             slot ) {
  ulong  epoch     = fd_slot_to_epoch( &bank->f.epoch_schedule, slot, NULL );
  ushort fork_id   = bank->vote_stakes_fork_id;
  int    iter_kind = vote_stakes_iter_kind_for_epoch( bank, epoch );
  if( FD_UNLIKELY( !iter_kind ) ) {
    FD_LOG_WARNING(( "slot %lu: cert epoch %lu is not t-1 through t-5", bank->f.slot, epoch ));
    return 0;
  }
  if( FD_LIKELY( iter_kind!=FD_VOTE_STAKES_ITER_T_1 && set->validator_cnt && set->epoch==epoch ) ) return 1;

  set->validator_cnt = 0UL;
  fd_vote_stakes_t * vote_stakes = fd_bank_vote_stakes( bank );
  ulong cnt      = 0UL;
  ulong max_rank = 0UL;
  ulong total    = 0UL;
  uchar __attribute__((aligned(FD_VOTE_STAKES_ITER_ALIGN))) iter_mem[ FD_VOTE_STAKES_ITER_FOOTPRINT ];
  for( fd_vote_stakes_iter_t * iter = fd_vote_stakes_iter_init( vote_stakes, fork_id, iter_kind, iter_mem );
       !fd_vote_stakes_iter_done( vote_stakes, fork_id, iter_kind, iter );
       fd_vote_stakes_iter_next( vote_stakes, fork_id, iter_kind, iter ) ) {
    fd_vote_stakes_ele_t ele[1];
    fd_vote_stakes_iter_ele( vote_stakes, fork_id, iter_kind, iter, ele );
    if( FD_UNLIKELY( ele->rank==FD_VOTE_STAKES_ALPENGLOW_RANK_NULL ) ) continue;
    FD_TEST( ele->rank<FD_VOTOR_VAT_MAX );

    /* finalize subgroup-checked each ranked key while producing this
       uncompressed encoding, so do not repeat that expensive check here. */
    if( FD_UNLIKELY( fd_bls_pub_de_unchecked( set->bls_keys+ele->rank, ele->bls_key_uncompressed ) ) ) {
      FD_LOG_WARNING(( "slot %lu: rank %u of epoch %lu has a malformed BLS key", bank->f.slot, ele->rank, epoch ));
      return 0;
    }
    set->stakes[ ele->rank ] = ele->stake;
    max_rank = fd_ulong_max( max_rank, (ulong)ele->rank );
    total   += ele->stake;
    cnt++;
  }
  if( FD_UNLIKELY( !cnt || cnt!=max_rank+1UL ) ) {
    FD_LOG_WARNING(( "slot %lu: epoch %lu has %lu ranked validators, highest rank %lu", bank->f.slot, epoch, cnt, max_rank ));
    return 0;
  }
  if( FD_LIKELY( iter_kind!=FD_VOTE_STAKES_ITER_T_1 ) ) {
    fd_bls_set_t all[ fd_bls_set_word_cnt ];
    fd_bls_pub_sum( &set->key_sum, set->bls_keys, fd_bls_set_range( all, 0UL, cnt ) );
  }
  set->epoch         = iter_kind==FD_VOTE_STAKES_ITER_T_1 ? ULONG_MAX : epoch;
  set->validator_cnt = cnt;
  set->total_stake   = total;
  return 1;
}

ulong
fd_alpenglow_cert_payload( fd_block_footer_cert_t const * cert,
                           uint                           vote_tag,
                           ushort                         shred_version,
                           uchar                          payload[ static FD_ALPENGLOW_CERT_PAYLOAD_MAX ] ) {
  return vote_signing_ser( vote_tag, cert->slot, vote_tag==VOTE_TAG_NOTAR ? cert->block_id.uc : NULL, shred_version, payload );
}

int
fd_alpenglow_cert_verify( fd_bank_t const *              bank,
                          fd_block_footer_cert_t const * cert,
                          uint                           vote_tag,
                          ulong                          quorum_numer,
                          ushort                         shred_version,
                          fd_footer_cache_t *            cache,
                          fd_bls_hash_t const *         hm,
                          fd_bls_hash_t *               hm_out ) {
  ulong bank_slot = bank->f.slot;
  ulong cert_slot = cert->slot;

  if( FD_UNLIKELY( !shred_version ) ) {
    FD_LOG_WARNING(( "slot %lu: footer carries certs but the shred version is not known yet; cannot verify them", bank_slot ));
    return -1;
  }

  /* Kept across calls: consecutive blocks' certs almost
     always share a ring epoch; a fork specific t-1 set is not reused */
  static FD_TL validator_set_t set[1];

  if( FD_UNLIKELY( !validator_set_for_slot( set, bank, cert_slot ) ) ) return -1;

  ulong last_rank = fd_bls_set_last( cert->signer_set ); /* ULONG_MAX when empty */
  if( FD_UNLIKELY( cert->nbits>set->validator_cnt || last_rank>=set->validator_cnt ) ) {
    FD_LOG_WARNING(( "slot %lu: footer cert for slot %lu names %u ranks (highest signer %lu) but its epoch has %lu validators",
                     bank_slot, cert_slot, cert->nbits, last_rank, set->validator_cnt ));
    return -1;
  }

  if( quorum_numer ) {
    ulong stake = 0UL;
    for( ulong rank=fd_bls_set_const_iter_init( cert->signer_set ); !fd_bls_set_const_iter_done( rank ); rank=fd_bls_set_const_iter_next( cert->signer_set, rank ) ) {
      stake += set->stakes[ rank ];
    }
    if( FD_UNLIKELY( (uint128)stake*(uint128)FD_VOTOR_QUORUM_THRESHOLD_DENOM<(uint128)set->total_stake*(uint128)quorum_numer ) ) {
      FD_LOG_WARNING(( "slot %lu: footer cert for slot %lu has %lu of %lu stake, below %lu/%lu",
                       bank_slot, cert_slot, stake, set->total_stake, quorum_numer, FD_VOTOR_QUORUM_THRESHOLD_DENOM ));
      return -1;
    }
  }

  fd_bls_pub_t pub[1];
  fd_bls_pub_sum_cached( pub, set->bls_keys, set->validator_cnt, cert->signer_set,
                         set->epoch!=ULONG_MAX ? &set->key_sum : NULL );
  fd_bls_sig_t sig[1];
  if( FD_UNLIKELY( fd_bls_sig_de_compressed( sig, cert->sig ) ) ) { /* uncompress + g2 subgroup check */
    FD_LOG_WARNING(( "slot %lu: footer cert for slot %lu has a malformed signature", bank_slot, cert_slot ));
    return -1;
  }

  fd_bls_hash_t h[1];
  if( hm ) {
    *h = *hm;
  } else {
    uchar payload[ FD_ALPENGLOW_CERT_PAYLOAD_MAX ];
    ulong payload_sz = fd_alpenglow_cert_payload( cert, vote_tag, shred_version, payload );
    if( cache ) fd_footer_cache_hash_msg( cache, payload, payload_sz, h );
    else        fd_bls_hash_msg( payload, payload_sz, h );
    if( hm_out ) *hm_out = *h;
  }
  if( FD_UNLIKELY( !fd_bls_agg_verify_hashed( h, pub, sig ) ) ) {
    FD_LOG_WARNING(( "slot %lu: footer (is_reward %d) cert for slot %lu failed signature verification", bank_slot, !quorum_numer, cert_slot ));
    return -1;
  }
  return 0;
}

ulong
fd_alpenglow_footer_certs( fd_block_footer_t const *      footer,
                           fd_block_footer_cert_t const * cert  [ static FD_ALPENGLOW_FOOTER_CERT_MAX ],
                           uint                           tag   [ static FD_ALPENGLOW_FOOTER_CERT_MAX ],
                           ulong                          quorum[ static FD_ALPENGLOW_FOOTER_CERT_MAX ] ) {
  ulong n = 0UL;
# define PUSH(c,t,q) do { cert[ n ] = (c); tag[ n ] = (t); quorum[ n ] = (q); n++; } while(0)
  if( footer->has_fast_final_cert   ) PUSH( &footer->fast_final_cert,   VOTE_TAG_NOTAR, FD_VOTOR_STRONG_QUORUM_THRESHOLD_NUMER );
  if( footer->has_final_cert        ) {
    PUSH( &footer->final_cert, VOTE_TAG_FINAL, FD_VOTOR_QUORUM_THRESHOLD_NUMER );
    PUSH( &footer->notar_cert, VOTE_TAG_NOTAR, FD_VOTOR_QUORUM_THRESHOLD_NUMER );
  }
  if( footer->has_skip_reward_cert  ) PUSH( &footer->skip_reward_cert,  VOTE_TAG_SKIP,  0UL );
  if( footer->has_notar_reward_cert ) PUSH( &footer->notar_reward_cert, VOTE_TAG_NOTAR, 0UL );
# undef PUSH
  return n;
}

int
fd_alpenglow_footer_verify( fd_bank_t const *         bank,
                            fd_block_footer_t const * footer,
                            ushort                    shred_version,
                            fd_footer_cache_t *       cache ) {
  int has_certs = footer->has_fast_final_cert | footer->has_final_cert | footer->has_skip_reward_cert | footer->has_notar_reward_cert;
  if( FD_LIKELY( !has_certs ) ) return 0;

  fd_block_footer_cert_t const * cert  [ FD_ALPENGLOW_FOOTER_CERT_MAX ];
  uint                           tag   [ FD_ALPENGLOW_FOOTER_CERT_MAX ];
  ulong                          quorum[ FD_ALPENGLOW_FOOTER_CERT_MAX ];
  ulong                          cnt = fd_alpenglow_footer_certs( footer, cert, tag, quorum );
  for( ulong i=0UL; i<cnt; i++ ) {
    if( FD_UNLIKELY( fd_alpenglow_cert_verify( bank, cert[ i ], tag[ i ], quorum[ i ], shred_version, cache, NULL, NULL ) ) ) return -1;
  }
  return 0;
}

/* credits_increment mirrors Agave's alpenglow increment_credits
   (vote_reward.rs): accumulate credits into the tail epoch_credits
   entry, starting a new entry on epoch changes and inserting the
   tower->alpenglow migration marker in the migration epoch.  The
   deque's capacity is MAX_EPOCH_CREDITS_HISTORY+1 while Agave pushes
   into an unbounded Vec before trimming, so we drop the head early
   when full; the final trimmed state is the same. */

static void
credits_increment( fd_vote_epoch_credits_t * ec,
                   ulong                     migration_epoch,
                   ulong                     epoch,
                   ulong                     credits /* nonzero */ ) {
  if( epoch==migration_epoch ) {
    int have_marker = 0;
    for( deq_fd_vote_epoch_credits_t_iter_t iter = deq_fd_vote_epoch_credits_t_iter_init( ec );
         !deq_fd_vote_epoch_credits_t_iter_done( ec, iter );
         iter = deq_fd_vote_epoch_credits_t_iter_next( ec, iter ) ) {
      if( fd_vote_epoch_credits_is_alpenglow_marker( deq_fd_vote_epoch_credits_t_iter_ele( ec, iter ) ) ) { have_marker = 1; break; }
    }
    if( !have_marker ) {
      if( FD_UNLIKELY( deq_fd_vote_epoch_credits_t_full( ec ) ) ) deq_fd_vote_epoch_credits_t_pop_head( ec );
      deq_fd_vote_epoch_credits_t_push_tail( ec, (fd_vote_epoch_credits_t){ .epoch=ULONG_MAX, .credits=ULONG_MAX, .prev_credits=ULONG_MAX } );
    }
  }

  ulong cnt = deq_fd_vote_epoch_credits_t_cnt( ec );
  if( FD_UNLIKELY( !cnt ) ) {
    deq_fd_vote_epoch_credits_t_push_tail( ec, (fd_vote_epoch_credits_t){ .epoch=epoch, .credits=credits, .prev_credits=0UL } );
    return;
  }

  fd_vote_epoch_credits_t * last = deq_fd_vote_epoch_credits_t_peek_tail( ec );

  if( fd_vote_epoch_credits_is_alpenglow_marker( last ) ) {
    /* If there was a tower entry before the marker, its final credits
       form this entry's initial credits. */
    ulong final_tower_credits = 0UL;
    if( cnt>=2UL ) {
      ulong idx = 0UL;
      for( deq_fd_vote_epoch_credits_t_iter_t iter = deq_fd_vote_epoch_credits_t_iter_init( ec );
           !deq_fd_vote_epoch_credits_t_iter_done( ec, iter );
           iter = deq_fd_vote_epoch_credits_t_iter_next( ec, iter ) ) {
        if( idx==cnt-2UL ) { final_tower_credits = deq_fd_vote_epoch_credits_t_iter_ele( ec, iter )->credits; break; }
        idx++;
      }
    }
    if( FD_UNLIKELY( deq_fd_vote_epoch_credits_t_full( ec ) ) ) deq_fd_vote_epoch_credits_t_pop_head( ec );
    deq_fd_vote_epoch_credits_t_push_tail( ec, (fd_vote_epoch_credits_t){
      .epoch        = epoch,
      .credits      = fd_ulong_sat_add( credits, final_tower_credits ),
      .prev_credits = final_tower_credits } );
    while( deq_fd_vote_epoch_credits_t_cnt( ec )>MAX_EPOCH_CREDITS_HISTORY ) deq_fd_vote_epoch_credits_t_pop_head( ec );
    return;
  }

  if( last->epoch==epoch ) {
    last->credits = fd_ulong_sat_add( last->credits, credits );
    return;
  }

  if( last->credits==last->prev_credits ) {
    /* Different epochs but the latest epoch earned no credits, reuse
       the entry. */
    last->epoch   = epoch;
    last->credits = fd_ulong_sat_add( last->credits, credits );
    return;
  }

  ulong final_credits = last->credits;
  if( FD_UNLIKELY( deq_fd_vote_epoch_credits_t_full( ec ) ) ) deq_fd_vote_epoch_credits_t_pop_head( ec );
  deq_fd_vote_epoch_credits_t_push_tail( ec, (fd_vote_epoch_credits_t){
    .epoch        = epoch,
    .credits      = fd_ulong_sat_add( credits, final_credits ),
    .prev_credits = final_credits } );
  while( deq_fd_vote_epoch_credits_t_cnt( ec )>MAX_EPOCH_CREDITS_HISTORY ) deq_fd_vote_epoch_credits_t_pop_head( ec );
}

static void
credits_push_v5( fd_vote_state_v5_t *            v5,
                 fd_vote_epoch_credits_t const * ec ) {
  ulong cnt = v5->accumulated_lamports_len;
  if( FD_UNLIKELY( cnt==FD_VOTE_STATE_V5_ACCUMULATED_LAMPORTS_MAX ) ) {
    memmove( v5->accumulated_lamports, v5->accumulated_lamports+1UL, (cnt-1UL)*sizeof(fd_vote_epoch_credits_t) );
    cnt--;
  }
  v5->accumulated_lamports[ cnt ] = *ec;
  v5->accumulated_lamports_len    = (uint)( cnt+1UL );
}

static void
credits_increment_v5( fd_vote_state_v5_t * v5,
                      ulong                migration_epoch,
                      ulong                epoch,
                      ulong                credits ) {
  if( epoch==migration_epoch ) {
    int have_marker = 0;
    for( ulong i=0UL; i<v5->accumulated_lamports_len; i++ ) have_marker |= fd_vote_epoch_credits_is_alpenglow_marker( &v5->accumulated_lamports[ i ] );
    if( !have_marker ) credits_push_v5( v5, &(fd_vote_epoch_credits_t){ .epoch=ULONG_MAX, .credits=ULONG_MAX, .prev_credits=ULONG_MAX } );
  }

  ulong cnt = v5->accumulated_lamports_len;
  if( FD_UNLIKELY( !cnt ) ) {
    credits_push_v5( v5, &(fd_vote_epoch_credits_t){ .epoch=epoch, .credits=credits, .prev_credits=0UL } );
    return;
  }

  fd_vote_epoch_credits_t * last = &v5->accumulated_lamports[ cnt-1UL ];

  if( fd_vote_epoch_credits_is_alpenglow_marker( last ) ) {
    ulong final_tower_credits = cnt>=2UL ? v5->accumulated_lamports[ cnt-2UL ].credits : 0UL;
    credits_push_v5( v5, &(fd_vote_epoch_credits_t){
      .epoch        = epoch,
      .credits      = fd_ulong_sat_add( credits, final_tower_credits ),
      .prev_credits = final_tower_credits } );
    return;
  }

  if( last->epoch==epoch ) {
    last->credits = fd_ulong_sat_add( last->credits, credits );
    return;
  }

  if( last->credits==last->prev_credits ) {
    last->epoch   = epoch;
    last->credits = fd_ulong_sat_add( last->credits, credits );
    return;
  }

  ulong final_credits = last->credits;
  credits_push_v5( v5, &(fd_vote_epoch_credits_t){
    .epoch        = epoch,
    .credits      = fd_ulong_sat_add( credits, final_credits ),
    .prev_credits = final_credits } );
}

/* vs_maybe_update_votes mirrors VoteState::maybe_update_votes: the
   votes deque is replaced by a single landed vote on the latest voted
   slot, and last_timestamp advances to the slot's timestamp if newer. */

static void
vs_maybe_update_votes( fd_vote_state_versioned_t * vs,
                       ulong                       slot,
                       long                        slot_timestamp_ns ) {
  ulong latest = slot;
  ulong const * last_voted = fd_vsv_get_last_voted_slot( vs );
  if( last_voted && *last_voted>latest ) latest = *last_voted;
  ulong const * root = fd_vsv_get_root_slot( vs );
  if( root && *root>latest ) latest = *root;

  fd_landed_vote_t * votes = fd_vsv_get_votes_mutable( vs );
  deq_fd_landed_vote_t_remove_all( votes );
  deq_fd_landed_vote_t_push_tail( votes, (fd_landed_vote_t){ .latency=0, .lockout={ .slot=latest, .confirmation_count=1U } } );

  long timestamp = slot_timestamp_ns/1000000000L;
  if( timestamp>fd_vsv_get_last_timestamp( vs )->timestamp ) {
    fd_vsv_set_last_timestamp( vs, &(fd_vote_block_timestamp_t){ .slot=slot, .timestamp=timestamp } );
  }
}

/* vote_update describes the mutations to apply to one vote account. */

struct vote_update {
  int   update_votes; ulong vote_slot; long vote_ts_ns;
  int   update_root;  ulong root_slot;
  ulong credits;      /* 0 = none */
  ulong migration_epoch;
  ulong current_epoch;
};
typedef struct vote_update vote_update_t;

/* Only one vote account is open per thread.  decoded points to the
   scratch state for the regular codec.  A V4 view also has a decoded
   state when checking the edits against that codec. */

typedef struct {
  fd_vote_state_versioned_t * decoded;
  uchar *                     vote;
  fd_vote_epoch_credits_t *   tail;
  ulong                       end; /* of the state that a V4 view is of */
} vote_state_t;

/* Find the mutable fields of a V4 account that needs no change to any
   vector length.  See fd_vote_state_versioned_deserialize_inner.  V4
   has no prior_voters.  All offsets up to the map are bounded by the
   fixed account size and the one-byte BLS option. */

/* vote_state_v4_tail_ok returns 1 if credits of epoch may be added to
   tail, the last entry of the epoch credits */

static inline int
vote_state_v4_tail_ok( fd_vote_epoch_credits_t const * tail,
                       ulong                           epoch,
                       ulong                           migration_epoch ) {
  return epoch!=migration_epoch && epoch!=ULONG_MAX && !fd_vote_epoch_credits_is_alpenglow_marker( tail ) &&
         ( tail->epoch==epoch || tail->credits==tail->prev_credits );
}

static int
vote_state_v4_find( vote_state_t * state,
                    uchar *        data,
                    ulong          sz,
                    ulong          epoch,
                    ulong          migration_epoch ) {
  if( FD_UNLIKELY( sz!=FD_VOTE_STATE_V4_SZ || FD_LOAD( uint, data )!=fd_vote_state_versioned_enum_v4 ) ) return 0;

  /* Tag, four public keys, two commissions, pending rewards. */
  ulong bls = 4UL + 4UL*32UL + 2UL*2UL + 8UL;
  if( FD_UNLIKELY( data[ bls ]>1 ) ) return 0;
  ulong votes = bls+1UL+(ulong)data[ bls ]*FD_BLS_PUBKEY_COMPRESSED_SZ;
  ulong root  = votes+8UL+13UL; /* latency, slot, confirmation count */
  ulong auth  = root+1UL+8UL;
  if( FD_UNLIKELY( auth+8UL>sz || FD_LOAD( ulong, data+votes )!=1UL || data[ root ]!=1 ) ) return 0;

  /* A round trip through the map sorts and deduplicates epochs. */
  ulong cnt = FD_LOAD( ulong, data+auth );
  if( FD_UNLIKELY( cnt>MAX_AUTHORIZED_VOTERS ) ) return 0;
  ulong ec = auth+8UL+cnt*40UL;
  if( FD_UNLIKELY( ec+8UL>sz ) ) return 0;
  for( ulong i=1UL; i<cnt; i++ ) {
    uchar const * p = data+auth+8UL+i*40UL;
    if( FD_UNLIKELY( FD_LOAD( ulong, p )<=FD_LOAD( ulong, p-40UL ) ) ) return 0;
  }

  cnt = FD_LOAD( ulong, data+ec );
  if( FD_UNLIKELY( !cnt || cnt>MAX_EPOCH_CREDITS_HISTORY ) ) return 0;
  ulong ts  = ec+8UL+cnt*sizeof(fd_vote_epoch_credits_t);
  ulong end = ts+sizeof(fd_vote_block_timestamp_t);
  if( FD_UNLIKELY( end>sz ) ) return 0;
  fd_vote_epoch_credits_t * tail = (fd_vote_epoch_credits_t *)(data+ts-sizeof(fd_vote_epoch_credits_t));
  if( FD_UNLIKELY( !vote_state_v4_tail_ok( tail, epoch, migration_epoch ) ) ) return 0;

  state->vote = data+votes+8UL;
  state->tail = tail;
  state->end  = end;
  return 1;
}

static int
vote_state_v4_view( vote_state_t * state,
                    uchar *        data,
                    ulong          sz,
                    ulong          epoch,
                    ulong          migration_epoch ) {
  if( FD_UNLIKELY( !vote_state_v4_find( state, data, sz, epoch, migration_epoch ) ) ) return 0;
  /* The footer serializes into a zeroed account.  A prior transaction
     may have left bytes beyond the serialized timestamp. */
  fd_memset( data+state->end, 0, sz-state->end );
  return 1;
}

/* memo_open makes acc, which fd_wavestate_try_write opened with
   memo->data as its new data, ready for vote_update_apply.  The memo is
   the account's image if the account still has the name under which the
   memo was stored, so its present data need not be read. */

#define MEMO_DIRTY_SHIFT (4U)
FD_STATIC_ASSERT( FD_VOTE_STATE_V4_SZ<=(256UL<<MEMO_DIRTY_SHIFT), memo_dirty );

static int
memo_open( fd_footer_cache_memo_t * memo,
           fd_acc_t *               acc,
           ulong                    name,
           ulong                    epoch,
           ulong                    migration_epoch,
           vote_state_t *           state ) {
  int known = memo->name && memo->name==name;
  if( FD_LIKELY( known && memo->view_end ) ) {
    /* Stored through a view, and since then nothing has moved */
    fd_vote_epoch_credits_t * tail = (fd_vote_epoch_credits_t *)( acc->data+memo->view_tail );
    if( FD_UNLIKELY( !vote_state_v4_tail_ok( tail, epoch, migration_epoch ) ) ) return 0;
    *state = (vote_state_t){ .vote=acc->data+memo->view_vote, .tail=tail, .end=memo->view_end };
    acc->_dirty_shift = MEMO_DIRTY_SHIFT;
    memset( acc->_dirty, 0, sizeof(acc->_dirty) );
    return 1;
  }
  if( FD_UNLIKELY( !known && !fd_footer_cache_memo_query( memo, acc->pubkey, acc->prior_owner, acc->prior_lamports,
                                                          acc->prior_executable, acc->prior_data, acc->prior_data_len ) ) ) return 0;
  if( FD_UNLIKELY( !fd_vsv_is_correct_size_owner_and_init( acc->prior_owner, acc->data, acc->data_len ) ) ) return 0;
  if( fd_vote_account_is_valid_v5( acc->data, acc->data_len ) ) return 1;
  if( FD_UNLIKELY( !vote_state_v4_find( state, acc->data, acc->data_len, epoch, migration_epoch ) ) ) return 0;

  /* Whatever stored the memo has cleared what is behind the state */
  acc->_dirty_shift = MEMO_DIRTY_SHIFT;
  memset( acc->_dirty, 0, sizeof(acc->_dirty) );
  return 1;
}

static void
vote_update_apply_v4( vote_state_t *        state,
                      vote_update_t const * upd ) {
  uchar * vote = state->vote;
  uchar * root = vote+13UL+1UL;
  if( upd->update_votes ) {
    ulong latest = fd_ulong_max( upd->vote_slot, FD_LOAD( ulong, vote+1UL ) );
    vote[ 0 ] = 0;
    FD_STORE( ulong, vote+1UL, fd_ulong_max( latest, FD_LOAD( ulong, root ) ) );
    FD_STORE( uint,  vote+9UL, 1U );

    uchar * ts = (uchar *)(state->tail+1);
    long timestamp = upd->vote_ts_ns/1000000000L;
    if( timestamp>FD_LOAD( long, ts+8UL ) ) {
      FD_STORE( ulong, ts,     upd->vote_slot );
      FD_STORE( long,  ts+8UL, timestamp );
    }
  }
  if( upd->update_root ) FD_STORE( ulong, root, fd_ulong_max( upd->root_slot, FD_LOAD( ulong, root ) ) );
  if( upd->credits ) {
    state->tail->epoch   = upd->current_epoch;
    state->tail->credits = fd_ulong_sat_add( state->tail->credits, upd->credits );
  }
}

static int
vote_account_open( fd_bank_t *              bank,
                   fd_accdb_t *             accdb,
                   fd_pubkey_t const *      pk,
                   ulong                    epoch,
                   ulong                    migration_epoch,
                   fd_capture_ctx_t *       capture_ctx,
                   fd_footer_cache_memo_t * memo,
                   vote_state_t *           state,
                   fd_acc_t *               acc ) {
  /* A pinned WaveState line may still be a block baseline or in
     use by speculative readers.  Edit the private memo instead.  A
     dirty full-size image is still queued for hashing.  V5 hashes
     synchronously.  The direct views cannot fail after mutation. */
  ulong name = memo ? memo->name : 0UL;
  if( FD_LIKELY( memo && memo->lamports && !capture_ctx && !fd_vote_queue_verify() &&
                 !fd_zk_sidecar_active( bank ) && !fd_exec_gpu_lthash_active( bank ) &&
                 ( ( memo->data_len==FD_VOTE_STATE_V4_SZ && !memo->dirty ) || memo->data_len==FD_VOTE_STATE_V5_SZ ) &&
                 fd_wavestate_try_write( accdb, bank->accdb_fork_id, pk->uc, memo->data, memo->data_len, acc, &name ) ) ) {
    *state = (vote_state_t){0};
    if( FD_LIKELY( memo_open( memo, acc, name, epoch, migration_epoch, state ) ) ) {
      if( FD_LIKELY( acc->_dirty_shift ) ) fd_wavestate_past_open( accdb, &memo->past, acc, memo->data );
      return 1;
    }
    fd_accdb_unwrite_one( accdb, acc );
  }

  /* try_write already checked that the pinned version has exactly
     the memo's V4 or V5 size.  On a miss check before acquiring an
     account that could have been closed and recreated at any size. */
  if( FD_UNLIKELY( !fd_stakes_vote_account_sz_ok( accdb, bank->accdb_fork_id, pk ) ) ) return 0;

  *acc = fd_accdb_write_one( accdb, bank->accdb_fork_id, pk->uc );
  if( FD_UNLIKELY( !acc->prior_lamports ||
                   !fd_vsv_is_correct_size_owner_and_init( acc->prior_owner, acc->prior_data, acc->prior_data_len ) ) ) {
    fd_accdb_unwrite_one( accdb, acc );
    return 0;
  }

  *state = (vote_state_t){0};
  if( fd_vote_account_is_valid_v5( acc->data, acc->data_len ) ) return 1;
  int direct = vote_state_v4_view( state, acc->data, acc->data_len, epoch, migration_epoch );
  if( direct && !fd_vote_queue_verify() ) return 1;

  static FD_TL fd_vote_state_versioned_t vs[1];
  if( FD_UNLIKELY( !fd_vote_state_versioned_deserialize( vs, acc->prior_data, acc->prior_data_len ) ||
                   vs->kind==fd_vote_state_versioned_enum_uninitialized ) ) {
    FD_TEST( !direct );
    fd_accdb_unwrite_one( accdb, acc );
    return 0;
  }
  state->decoded = vs;
  return 1;
}

static void
vote_update_apply_v5( fd_vote_state_v5_t *  v5,
                      vote_update_t const * upd ) {
  if( upd->update_votes ) {
    v5->latest_vote = v5->latest_vote==ULONG_MAX ? upd->vote_slot : fd_ulong_max( upd->vote_slot, v5->latest_vote );
    if( v5->root_slot!=ULONG_MAX ) v5->latest_vote = fd_ulong_max( v5->latest_vote, v5->root_slot );

    long timestamp = upd->vote_ts_ns/1000000000L;
    if( timestamp>v5->last_timestamp.timestamp ) {
      v5->last_timestamp = (fd_vote_block_timestamp_t){ .slot=upd->vote_slot, .timestamp=timestamp };
    }
  }
  if( upd->update_root ) {
    v5->root_slot = v5->root_slot==ULONG_MAX ? upd->root_slot : fd_ulong_max( v5->root_slot, upd->root_slot );
  }
  if( upd->credits ) credits_increment_v5( v5, upd->migration_epoch, upd->current_epoch, upd->credits );
}

static void
vote_update_apply( vote_state_t *        state,
                   fd_acc_t *            acc,
                   vote_update_t const * upd ) {
  if( state->vote ) {
    if( FD_LIKELY( acc->_dirty_shift ) ) {
      /* all that vote_update_apply_v4 may write */
      fd_accdb_acc_own_range( acc, (ulong)( state->vote         -acc->data ), 13UL+1UL+8UL );
      fd_accdb_acc_own_range( acc, (ulong)( (uchar *)state->tail-acc->data ), sizeof(fd_vote_epoch_credits_t)+sizeof(fd_vote_block_timestamp_t) );
    }
    vote_update_apply_v4( state, upd );
  }
  else if( !state->decoded ) {
    vote_update_apply_v5( fd_vote_account_v5( acc->data ), upd );
    return;
  }

  fd_vote_state_versioned_t * vs = state->decoded;
  if( !vs ) return;
  if( upd->update_votes ) vs_maybe_update_votes( vs, upd->vote_slot, upd->vote_ts_ns );
  if( upd->update_root ) {
    ulong const * root = fd_vsv_get_root_slot( vs );
    ulong latest_root  = fd_ulong_max( root ? *root : upd->root_slot, upd->root_slot );
    fd_vsv_set_root_slot( vs, &latest_root );
  }
  if( upd->credits ) credits_increment( fd_vsv_get_epoch_credits_mutable( vs ), upd->migration_epoch, upd->current_epoch, upd->credits );
}

static void
vote_account_store( fd_bank_t *              bank,
                    fd_accdb_t *             accdb,
                    fd_capture_ctx_t *       capture_ctx,
                    fd_acc_t *               acc,
                    vote_state_t const *     state,
                    fd_footer_cache_memo_t * memo,
                    fd_vote_queue_t *        q ) {
  if( FD_UNLIKELY( state->vote && state->decoded ) ) {
    uchar expected[ FD_VOTE_STATE_V4_SZ ] = {0};
    FD_TEST( !fd_vote_state_versioned_serialize( state->decoded, expected, sizeof(expected) ) );
    FD_TEST( fd_memeq( expected, acc->data, sizeof(expected) ) );
  } else if( state->decoded ) {
    fd_memset( acc->data, 0, acc->data_len );
    if( FD_UNLIKELY( fd_vote_state_versioned_serialize( state->decoded, acc->data, acc->data_len ) ) ) {
      FD_BASE58_ENCODE_32_BYTES( acc->pubkey, pk_b58 );
      FD_LOG_WARNING(( "slot %lu: vote account %s failed to serialize; skipping", bank->f.slot, pk_b58 ));
      fd_accdb_unwrite_one( accdb, acc );
      return;
    }
  }
  acc->executable = 0;
  uchar const * image = acc->data; /* the one that state is about */

  if( FD_UNLIKELY( fd_zk_sidecar_active( bank ) ) ) {
    ulong prior_lamports = acc->prior_data ? acc->prior_lamports : 0UL;
    fd_zk_sidecar_record_pre( bank, acc->pubkey, acc->prior_owner, prior_lamports, acc->prior_executable, acc->prior_data, acc->prior_data_len );
  }
  if( fd_exec_gpu_lthash_active( bank ) ) {
    ulong prior_lamports = acc->prior_data ? acc->prior_lamports : 0UL;
    fd_exec_gpu_lthash_record_pre( bank, acc->pubkey, acc->prior_owner, prior_lamports, acc->prior_executable, acc->prior_data, acc->prior_data_len );
    if( memo ) memo->lamports = 0UL;
  } else {
    fd_vote_queue_store( q, acc, memo );
    fd_wavestate_past_fill( accdb, acc );
  }
  fd_hashes_capture_account( acc->pubkey, acc->owner, acc->lamports, acc->executable, acc->data, acc->data_len, bank, capture_ctx );

  acc->commit = 1;
  fd_accdb_unwrite_one( accdb, acc );
  if( memo ) {
    memo->name = fd_wavestate_put_name( accdb );
    fd_wavestate_past_note( accdb, &memo->past, acc );
    int view = !!state->vote;
    memo->view_vote = (ushort)( view ? (ulong)( state->vote         -image ) : 0UL );
    memo->view_tail = (ushort)( view ? (ulong)( (uchar *)state->tail-image ) : 0UL );
    memo->view_end  = (ushort)( view ? state->end : 0UL );
  }
}

void
fd_alpenglow_pda( char const *  seed,
                  fd_pubkey_t * out ) {
  /* Every block asks for the same three, and a derivation takes some 8 us */
  static FD_TL struct { char seed[ 20 ]; fd_pubkey_t key; } memo[ 3 ];
  static FD_TL ulong                                        memo_cnt;
  for( ulong i=0UL; i<memo_cnt; i++ ) {
    if( FD_LIKELY( !strcmp( memo[ i ].seed, seed ) ) ) { *out = memo[ i ].key; return; }
  }

  fd_pubkey_t const * feature_id = &ids[ offsetof( fd_features_t, alpenglow )>>3 ].id;

  uchar const * seed_   = (uchar const *)seed;
  ulong         seed_sz = strlen( seed );
  uchar         bump;
  uint          custom_err;
  FD_TEST( fd_pubkey_find_program_address( feature_id, 1UL, &seed_, &seed_sz, out, &bump, &custom_err )==FD_PUBKEY_SUCCESS );

  if( FD_LIKELY( memo_cnt<3UL && seed_sz<sizeof(memo[ 0 ].seed) ) ) {
    fd_memcpy( memo[ memo_cnt ].seed, seed, seed_sz+1UL );
    memo[ memo_cnt++ ].key = *out;
  }
}

ulong
fd_alpenglow_migration_slot( fd_bank_t *  bank,
                             fd_accdb_t * accdb ) {
  fd_pubkey_t genesis_cert_addr;
  fd_alpenglow_pda( "carlgration", &genesis_cert_addr );

  ulong    migration_slot = ULONG_MAX;
  fd_acc_t acc = fd_accdb_read_one( accdb, bank->accdb_fork_id, genesis_cert_addr.uc );
  if( FD_LIKELY( acc.lamports && acc.data_len>=8UL ) ) migration_slot = FD_LOAD( ulong, acc.data );
  fd_accdb_unread_one( accdb, &acc );
  return migration_slot;
}

void
fd_alpenglow_producer_time_bounds( fd_bank_t const * bank,
                                   fd_accdb_t *      accdb,
                                   long *            lo,
                                   long *            hi ) {
  fd_pubkey_t alpenclock_addr;
  fd_alpenglow_pda( "alpenclock", &alpenclock_addr );

  long     parent_nanos;
  fd_acc_t acc = fd_accdb_read_one( accdb, bank->accdb_fork_id, alpenclock_addr.uc );
  int      has_alpenclock = acc.lamports && acc.data_len>=sizeof(ulong);
  if( FD_LIKELY( has_alpenclock ) ) parent_nanos = (long)FD_LOAD( ulong, acc.data );
  fd_accdb_unread_one( accdb, &acc );
  if( FD_UNLIKELY( !has_alpenclock ) ) {
    fd_sol_sysvar_clock_t clock[1];
    if( FD_UNLIKELY( !fd_sysvar_clock_read( accdb, bank->accdb_fork_id, clock ) ) ) FD_LOG_ERR(( "fd_sysvar_clock_read failed" ));
    parent_nanos = fd_long_sat_mul( clock->unix_timestamp, 1000000000L );
  }

  ulong elapsed = fd_slot_params_slot_range_duration_ns( bank, bank->f.parent_slot+1UL, bank->f.slot+1UL /* inclusive */ );
  *lo = fd_long_sat_add( parent_nanos, 1L );
  *hi = fd_long_sat_add( parent_nanos, (long)fd_ulong_min( fd_ulong_sat_mul( elapsed, 2UL ), (ulong)LONG_MAX ) );
}

/* slot_timestamp backdates the footer timestamp by the duration of
   slots (slot, bank_slot], taking into account reduced slot times.

   https://github.com/anza-xyz/agave/blob/v4.3/runtime/src/block_component_processor/vote_reward.rs#L505 */
static long
slot_timestamp( fd_bank_t * bank,
                ulong       slot,
                ulong       footer_time_nanos ) {
  ulong dur = fd_slot_params_slot_range_duration_ns( bank, slot+1UL, bank->f.slot+1UL );
  return fd_long_sat_sub( (long)footer_time_nanos, (long)dur );
}

/* ranked_ele looks a validator up by pubkey in the vote stakes snapshot
   that iter_kind names and copies its entry to ele.  Returns 1 if the
   validator is there and ranked, 0 otherwise. */

static int
ranked_ele( fd_bank_t const *      bank,
            int                    iter_kind,
            fd_pubkey_t const *    pubkey,
            fd_vote_stakes_ele_t * ele ) {
  fd_vote_stakes_t * vote_stakes = fd_bank_vote_stakes( bank );
  ushort             fork_id     = bank->vote_stakes_fork_id;
  int found = 0;
  switch( iter_kind ) {
  case FD_VOTE_STAKES_ITER_T_2: found = fd_vote_stakes_query_t_2( vote_stakes, fork_id, pubkey, ele ); break;
  case FD_VOTE_STAKES_ITER_T_3: found = fd_vote_stakes_query_t_3( vote_stakes, fork_id, pubkey, ele ); break;
  default: {
    /* The older snapshots have no query.  Only a finalization cert for
       a parent several epochs back names one, so walking is fine. */
    uchar __attribute__((aligned(FD_VOTE_STAKES_ITER_ALIGN))) iter_mem[ FD_VOTE_STAKES_ITER_FOOTPRINT ];
    for( fd_vote_stakes_iter_t * iter = fd_vote_stakes_iter_init( vote_stakes, fork_id, iter_kind, iter_mem );
         !found && !fd_vote_stakes_iter_done( vote_stakes, fork_id, iter_kind, iter );
         fd_vote_stakes_iter_next( vote_stakes, fork_id, iter_kind, iter ) ) {
      fd_vote_stakes_iter_ele( vote_stakes, fork_id, iter_kind, iter, ele );
      found = fd_pubkey_eq( &ele->pubkey, pubkey );
    }
    break;
  }
  }
  if( FD_UNLIKELY( !found || ele->rank==FD_VOTE_STAKES_ALPENGLOW_RANK_NULL ) ) return 0;
  FD_TEST( ele->rank<FD_VOTOR_VAT_MAX );
  return 1;
}

static ulong
memo_rank( fd_bank_t const *   bank,
           int                 iter_kind,
           fd_pubkey_t const * pubkey ) {
  fd_vote_stakes_ele_t ele[1];
  return ranked_ele( bank, iter_kind, pubkey, ele ) ? (ulong)ele->rank : ULONG_MAX;
}

/* signer_reward splits a signer's per-slot, stake-fractional reward
   half to the signer, half (rounded up) to the leader. */

static void
signer_reward( fd_alpenglow_rewards_plan_t const * plan,
               ulong                               stake,
               ulong *                             validator_reward,
               ulong *                             leader_share ) {
  uint128 numerator   = (uint128)plan->max_reward*(uint128)stake;
  uint128 denominator = (uint128)plan->slots_per_epoch*(uint128)plan->total_stake;
  ulong   reward      = denominator ? (ulong)( numerator/denominator ) : 0UL;
  *validator_reward = reward/2UL;
  *leader_share     = reward-*validator_reward;
}

int
fd_alpenglow_rewards_plan( fd_bank_t *                   bank,
                           fd_accdb_t *                  accdb,
                           fd_block_footer_t const *     footer,
                           fd_alpenglow_rewards_plan_t * plan ) {

  ulong bank_slot         = bank->f.slot;
  ulong footer_time_nanos = footer->block_producer_time_nanos;

  memset( plan, 0, sizeof(fd_alpenglow_rewards_plan_t) );
  plan->current_epoch   = fd_slot_to_epoch( &bank->f.epoch_schedule, bank_slot, NULL );
  plan->migration_epoch = ULONG_MAX;
  plan->has_reward      = footer->has_skip_reward_cert || footer->has_notar_reward_cert;
  plan->has_final       = footer->has_fast_final_cert  || footer->has_final_cert;
  plan->memo_kind       = vote_stakes_iter_kind_for_epoch( bank, plan->current_epoch );
  plan->slice_seed      = bank->f.prev_bank_hash.ul[ 0 ];
  plan->use_memo        = 1;

  fd_pubkey_t const * leader_vote_pubkey = fd_epoch_leaders_get_vote( fd_bank_epoch_leaders_query( bank, plan->current_epoch ), bank_slot );
  FD_TEST( leader_vote_pubkey );
  plan->leader_vote_pubkey = *leader_vote_pubkey;

  /* credits for the attested voters of the reward slot */

  if( plan->has_reward ) {
    fd_bls_set_null( plan->reward_set );
    ulong skip_slot = ULONG_MAX, notar_slot = ULONG_MAX;
    if( footer->has_skip_reward_cert ) {
      skip_slot = footer->skip_reward_cert.slot;
      fd_bls_set_union( plan->reward_set, plan->reward_set, footer->skip_reward_cert.signer_set );
    }
    if( footer->has_notar_reward_cert ) {
      notar_slot = footer->notar_reward_cert.slot;
      fd_bls_set_union( plan->reward_set, plan->reward_set, footer->notar_reward_cert.signer_set );
    }
    if( FD_UNLIKELY( skip_slot!=ULONG_MAX && notar_slot!=ULONG_MAX && skip_slot!=notar_slot ) ) {
      FD_LOG_WARNING(( "slot %lu: reward cert slots differ: skip %lu, notar %lu", bank_slot, skip_slot, notar_slot ));
      return -1;
    }
    plan->reward_slot = fd_ulong_min( skip_slot, notar_slot );

    ulong migration_slot = fd_alpenglow_migration_slot( bank, accdb );
    if( FD_UNLIKELY( migration_slot==ULONG_MAX ) ) {
      FD_LOG_WARNING(( "slot %lu: reward cert but no genesis certificate account", bank_slot ));
      return -1;
    }
    plan->migration_epoch = fd_slot_to_epoch( &bank->f.epoch_schedule, migration_slot, NULL );

    if( FD_UNLIKELY( fd_ulong_sat_add( plan->reward_slot, FD_NUM_SLOTS_FOR_REWARD )!=bank_slot || plan->reward_slot<=migration_slot ) ) {
      FD_LOG_WARNING(( "slot %lu: invalid reward cert slot %lu (migration slot %lu)", bank_slot, plan->reward_slot, migration_slot ));
      return -1;
    }

    ulong reward_epoch = fd_slot_to_epoch( &bank->f.epoch_schedule, plan->reward_slot, NULL );

    /* Changed to charge rewards against the processing bank's epoch
       inflation budget, not the reward slot's epoch.  Handles rewards
       going over budget when inflation rate decreases.
       https://github.com/anza-xyz/agave/blob/386cf57c45e135d8a3a8b7d16877eb896f695c64/runtime/src/block_component_processor/vote_reward.rs#L194 */
    fd_epoch_inflation_account_state_t inflation[1];
    fd_epoch_inflation_state_t const * inflation_state = NULL;
    if( FD_LIKELY( fd_epoch_inflation_account_read( bank, accdb, inflation ) ) ) {
      if(      inflation->current.epoch==plan->current_epoch                     ) inflation_state = &inflation->current;
      else if( inflation->has_prev && inflation->prev.epoch==plan->current_epoch ) inflation_state = &inflation->prev;
    }
    if( FD_UNLIKELY( !inflation_state ) ) {
      FD_LOG_WARNING(( "slot %lu: no epoch inflation state for epoch %lu", bank_slot, plan->current_epoch ));
      return -1;
    }
    plan->max_reward      = inflation_state->max_possible_validator_reward;
    plan->slots_per_epoch = inflation_state->slots_per_epoch;

    plan->total_stake = fd_vote_stakes_total_stake( fd_bank_vote_stakes( bank ), reward_epoch );
    if( FD_UNLIKELY( !plan->total_stake ) ) {
      FD_LOG_WARNING(( "slot %lu: no epoch stakes for reward epoch %lu", bank_slot, reward_epoch ));
      return -1;
    }

    plan->reward_ts_ns = slot_timestamp( bank, plan->reward_slot, footer_time_nanos );
    plan->reward_kind  = vote_stakes_iter_kind_for_epoch( bank, reward_epoch );
    if( FD_UNLIKELY( !plan->reward_kind ) ) {
      FD_LOG_WARNING(( "slot %lu: reward epoch %lu is not t-1 through t-5", bank_slot, reward_epoch ));
      return -1;
    }
  }

  /* finalization cert: root/votes/timestamp for the signers */

  if( plan->has_final ) {
    if( footer->has_fast_final_cert ) {
      plan->final_slot = footer->fast_final_cert.slot;
      fd_bls_set_copy( plan->final_set, footer->fast_final_cert.signer_set );
    } else {
      plan->final_slot = footer->final_cert.slot;
      fd_bls_set_union( plan->final_set, footer->final_cert.signer_set, footer->notar_cert.signer_set );
    }
    ulong final_epoch = fd_slot_to_epoch( &bank->f.epoch_schedule, plan->final_slot, NULL );
    plan->final_ts_ns = slot_timestamp( bank, plan->final_slot, footer_time_nanos );
    plan->final_kind  = vote_stakes_iter_kind_for_epoch( bank, final_epoch );
    if( FD_UNLIKELY( !plan->final_kind ) ) {
      FD_LOG_WARNING(( "slot %lu: finalization epoch %lu is not t-1 through t-5", bank_slot, final_epoch ));
      return -1;
    }
  }

  return 0;
}

static int
apply_slice( fd_bank_t *                         bank,
             fd_accdb_t *                        accdb,
             fd_capture_ctx_t *                  capture_ctx,
             fd_footer_cache_t *                 cache,
             fd_alpenglow_rewards_plan_t const * plan,
             ulong                               slice_idx,
             ulong                               slice_cnt,
             fd_vote_queue_t *                   q,
             ulong *                             leader_credits ) {
  ulong bank_slot = bank->f.slot;
  /* When both certs draw on the same epoch set, one walk applies the
     reward and then the final update to each signer with a single
     store, as Agave's update_accounts does.  Otherwise the reward walk
     runs first and the final walk after it. */

  int fused = plan->has_reward && plan->has_final && plan->final_kind==plan->reward_kind;
  for( ulong pass=0UL; pass<2UL; pass++ ) {
    int rwd = !pass && plan->has_reward;
    int fin = plan->has_final && ( pass ? !fused : fused );
    if( !rwd && !fin ) continue;
    int iter_kind = rwd ? plan->reward_kind : plan->final_kind;

    fd_vote_stakes_reward_t votes[ FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS ];
    ulong cnt = fd_vote_stakes_reward_slice( fd_bank_vote_stakes( bank ), bank->vote_stakes_fork_id, iter_kind,
                                             plan->slice_seed, slice_idx, slice_cnt, votes );
    if( FD_UNLIKELY( cnt==ULONG_MAX ) ) {
      if( rwd ) FD_LOG_WARNING(( "slot %lu: no ranked validators for reward slot %lu",    bank_slot, plan->reward_slot ));
      else      FD_LOG_WARNING(( "slot %lu: no ranked validators for finalized slot %lu", bank_slot, plan->final_slot  ));
      return -1;
    }
    for( ulong i=0UL; i<cnt; i++ ) {
      fd_vote_stakes_reward_t const * ele = votes+i;
      FD_TEST( ele->rank<FD_VOTOR_VAT_MAX );
      ulong r      = (ulong)ele->rank;
      int   in_rwd = rwd && fd_bls_set_test( plan->reward_set, r );
      int   in_fin = fin && fd_bls_set_test( plan->final_set,  r );
      if( !in_rwd && !in_fin ) continue;
      /* The leader's account takes every slice's credits, so it waits
         for all of them.  See fd_alpenglow_rewards_apply_leader(). */
      if( FD_UNLIKELY( fd_pubkey_eq( &ele->pubkey, &plan->leader_vote_pubkey ) ) ) continue;

      vote_state_t vs[1];
      fd_acc_t acc;

      fd_footer_cache_memo_t * memo = NULL;
      if( cache ) {
        ulong m = iter_kind==plan->memo_kind ? r : memo_rank( bank, plan->memo_kind, &ele->pubkey );
        if( m!=ULONG_MAX ) memo = cache->memo+m;
      }
      /* Skip this node if the vote account cannot be deserialized
         https://github.com/anza-xyz/agave/blob/v4.3.0-beta.3/runtime/src/block_component_processor/vote_reward.rs#L378-L380 */
      if( FD_UNLIKELY( !vote_account_open( bank, accdb, &ele->pubkey, plan->current_epoch, plan->migration_epoch, capture_ctx, memo, vs, &acc ) ) ) continue;

      if( in_rwd ) {
        ulong validator_reward, leader_share;
        signer_reward( plan, ele->stake, &validator_reward, &leader_share );

        /* Only accumulate the leader credits if the vote account could
           be successfully read.

           https://github.com/anza-xyz/agave/blob/v4.3.0-beta.3/runtime/src/block_component_processor/vote_reward.rs#L249 */
        *leader_credits = fd_ulong_sat_add( *leader_credits, leader_share );
        vote_update_apply( vs, &acc, &(vote_update_t){
          .update_votes    = 1, .vote_slot = plan->reward_slot, .vote_ts_ns = plan->reward_ts_ns,
          .credits         = validator_reward,
          .migration_epoch = plan->migration_epoch,
          .current_epoch   = plan->current_epoch,
        } );
      }
      if( in_fin ) {
        vote_update_apply( vs, &acc, &(vote_update_t){
          .update_root  = 1, .root_slot = plan->final_slot,
          .update_votes = 1, .vote_slot = plan->final_slot, .vote_ts_ns = plan->final_ts_ns,
        } );
      }
      vote_account_store( bank, accdb, capture_ctx, &acc, vs, memo, q );
    }
  }

  return 0;
}

int
fd_alpenglow_rewards_apply_slice( fd_bank_t *                         bank,
                                  fd_accdb_t *                        accdb,
                                  fd_capture_ctx_t *                  capture_ctx,
                                  fd_footer_cache_t *                 cache,
                                  fd_alpenglow_rewards_plan_t const * plan,
                                  ulong                               slice_idx,
                                  ulong                               slice_cnt,
                                  fd_lthash_value_t *                 delta,
                                  ulong *                             leader_credits ) {

  uchar __attribute__((aligned(FD_VOTE_QUEUE_ALIGN))) q_mem[ FD_VOTE_QUEUE_FOOTPRINT ];
  fd_vote_queue_t * q = fd_vote_queue_init( q_mem );
  int err = apply_slice( bank, accdb, capture_ctx, plan->use_memo ? cache : NULL, plan, slice_idx, slice_cnt, q, leader_credits );
  fd_lthash_value_t const * sum = fd_vote_queue_fini( q );
  if( FD_LIKELY( !err ) ) fd_lthash_add( delta, sum );
  return err;
}

/* Each claim owns a partition of the pubkey chains in both snapshots,
   so even across an epoch boundary both writes to a signer stay on
   the same tile.  Keep the vote hash queue across claims.  With about
   640 signers, 64 slices give roughly a batch per claim. */

#define REWARD_SLICE_CNT (64UL)

static inline ulong
reward_claim( fd_footer_cache_t * cache ) {
  /* This must be one atomic read-modify-write.  Separate loads and
     stores let two workers take the same vote accounts. */
  return FD_ATOMIC_FETCH_AND_ADD( &cache->reward_next, 1UL );
}

int
fd_alpenglow_rewards_apply_worker( fd_bank_t *                         bank,
                                   fd_accdb_t *                        accdb,
                                   fd_footer_cache_t *                 cache,
                                   fd_alpenglow_rewards_plan_t const * plan,
                                   ulong                               worker_idx,
                                   ulong                               worker_cnt,
                                   fd_lthash_value_t *                 delta,
                                   ulong *                             leader_credits ) {
  if( FD_UNLIKELY( !plan->use_memo || !cache || worker_cnt<=1UL || worker_cnt>=REWARD_SLICE_CNT ) )
    return fd_alpenglow_rewards_apply_slice( bank, accdb, NULL, cache, plan, worker_idx, worker_cnt, delta, leader_credits );

  uchar __attribute__((aligned(FD_VOTE_QUEUE_ALIGN))) q_mem[ FD_VOTE_QUEUE_FOOTPRINT ];
  fd_vote_queue_t * q = fd_vote_queue_init( q_mem );
  for(;;) {
    ulong i = reward_claim( cache );
    if( i>=REWARD_SLICE_CNT ) break;
    fd_racesan_hook( "rewards:claimed" );
    if( FD_UNLIKELY( apply_slice( bank, accdb, NULL, cache, plan, i, REWARD_SLICE_CNT, q, leader_credits ) ) ) {
      fd_vote_queue_fini( q );
      return -1;
    }
  }
  fd_lthash_add( delta, fd_vote_queue_fini( q ) );
  return 0;
}

void
fd_alpenglow_rewards_apply_leader( fd_bank_t *                         bank,
                                   fd_accdb_t *                        accdb,
                                   fd_capture_ctx_t *                  capture_ctx,
                                   fd_footer_cache_t *                 cache,
                                   fd_alpenglow_rewards_plan_t const * plan,
                                   ulong                               leader_credits,
                                   fd_lthash_value_t *                 delta ) {
  if( FD_UNLIKELY( !plan->use_memo ) ) cache = NULL;

  /* The leader's own signer updates come first, as a slice would apply
     them.  Then its share of every reward, its own included. */

  vote_update_t        upd[ 3 ];
  ulong                upd_cnt = 0UL;
  fd_vote_stakes_ele_t ele[1];
  if( plan->has_reward && ranked_ele( bank, plan->reward_kind, &plan->leader_vote_pubkey, ele ) && fd_bls_set_test( plan->reward_set, ele->rank ) ) {
    ulong validator_reward, leader_share;
    signer_reward( plan, ele->stake, &validator_reward, &leader_share );
    leader_credits = fd_ulong_sat_add( leader_credits, leader_share );
    upd[ upd_cnt++ ] = (vote_update_t){
      .update_votes    = 1, .vote_slot = plan->reward_slot, .vote_ts_ns = plan->reward_ts_ns,
      .credits         = validator_reward,
      .migration_epoch = plan->migration_epoch,
      .current_epoch   = plan->current_epoch,
    };
  }
  if( plan->has_final && ranked_ele( bank, plan->final_kind, &plan->leader_vote_pubkey, ele ) && fd_bls_set_test( plan->final_set, ele->rank ) ) {
    upd[ upd_cnt++ ] = (vote_update_t){
      .update_root  = 1, .root_slot = plan->final_slot,
      .update_votes = 1, .vote_slot = plan->final_slot, .vote_ts_ns = plan->final_ts_ns,
    };
  }
  if( leader_credits ) {
    upd[ upd_cnt++ ] = (vote_update_t){
      .credits         = leader_credits,
      .migration_epoch = plan->migration_epoch,
      .current_epoch   = plan->current_epoch,
    };
  }
  if( !upd_cnt ) return;

  fd_footer_cache_memo_t * memo = NULL;
  if( cache ) {
    ulong m = memo_rank( bank, plan->memo_kind, &plan->leader_vote_pubkey );
    if( m!=ULONG_MAX ) memo = cache->memo+m;
  }
  vote_state_t vs[1];
  fd_acc_t acc;
  if( FD_UNLIKELY( !vote_account_open( bank, accdb, &plan->leader_vote_pubkey, plan->current_epoch, plan->migration_epoch, capture_ctx, memo, vs, &acc ) ) ) return;
  for( ulong i=0UL; i<upd_cnt; i++ ) vote_update_apply( vs, &acc, upd+i );

  uchar __attribute__((aligned(FD_VOTE_QUEUE_ALIGN))) q_mem[ FD_VOTE_QUEUE_FOOTPRINT ];
  fd_vote_queue_t * q = fd_vote_queue_init( q_mem );
  vote_account_store( bank, accdb, capture_ctx, &acc, vs, memo, q );
  fd_lthash_add( delta, fd_vote_queue_fini( q ) );
}

int
fd_alpenglow_rewards_apply( fd_bank_t *               bank,
                            fd_accdb_t *              accdb,
                            fd_capture_ctx_t *        capture_ctx,
                            fd_footer_cache_t *       cache,
                            fd_block_footer_t const * footer ) {

  fd_alpenglow_rewards_plan_t plan[1];
  if( FD_UNLIKELY( fd_alpenglow_rewards_plan( bank, accdb, footer, plan ) ) ) return -1;

  fd_lthash_value_t delta[1];
  fd_lthash_zero( delta );
  ulong leader_credits = 0UL;
  if( FD_UNLIKELY( fd_alpenglow_rewards_apply_slice( bank, accdb, capture_ctx, cache, plan, 0UL, 1UL, delta, &leader_credits ) ) ) return -1;
  fd_alpenglow_rewards_apply_leader( bank, accdb, capture_ctx, cache, plan, leader_credits, delta );

  fd_lthash_add( fd_bank_lthash_locking_modify( bank ), delta );
  fd_bank_lthash_end_locking_modify( bank );

  return 0;
}
