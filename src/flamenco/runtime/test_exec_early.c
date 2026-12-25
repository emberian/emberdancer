/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Tests of fd_exec_early in one thread: tile 0 has the turns, tile 1 runs
   ahead, and what they do between two steps of each other is chosen
   here.  The outcome is held against the runtime alone, on another fork. */
#define _GNU_SOURCE
#include "fd_exec_early.c"
#include "tests/fd_svm_mini.h"
#include "../../ballet/txn/fd_txn_build.h"
#include "program/fd_system_program.h"
#include "fd_txncache_shmem.h"
#include "fd_txncache_private.h"
#include <unistd.h>

#define FUNDS (10000000000UL)
#define ACCTS (8UL)
#define TXNS  (64UL)

static fd_svm_mini_t *        g_mini;
static fd_exec_early_t *      g_early[ 3 ];       /* by mode */
static fd_exec_early_tile_t * g_tile [ 3 ][ 2 ];
static fd_txn_out_t           g_out;
static fd_txn_p_t             g_txn[ TXNS ];

static fd_pubkey_t
key_of( ulong i ) {
  fd_pubkey_t k; memset( &k, 0, sizeof(k) );
  k.ul[ 0 ] = 0x4242UL; k.ul[ 1 ] = i+1UL;
  return k;
}

/* A transfer.  If loader is set it names the upgradeable loader as well. */
static void
transfer( fd_txn_p_t *      out,
          fd_hash_t const * blockhash,
          ulong             from,
          ulong             to,
          ulong             lamports,
          int               loader ) {
  fd_system_program_instruction_t instr = { .discriminant = FD_SYSTEM_PROGRAM_INSTR_TRANSFER, .inner.transfer = lamports };
  uchar data[ 16 ];
  ulong data_sz = 0UL;
  FD_TEST( !fd_system_program_instruction_encode( &instr, data, sizeof(data), &data_sz ) );
  fd_pubkey_t a = key_of( from ), b = key_of( to );
  fd_txn_builder_t builder[ 1 ];
  FD_TEST( fd_txn_builder_new( builder, 2UL ) );
  FD_TEST( fd_txn_builder_fee_payer_set( builder, &a ) );
  fd_txn_builder_blockhash_set( builder, blockhash );
  FD_TEST( fd_txn_builder_instr_open( builder, &fd_solana_system_program_id, data, data_sz ) );
  FD_TEST( fd_txn_builder_instr_account_push( builder, &a, FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER ) );
  FD_TEST( fd_txn_builder_instr_account_push( builder, &b, FD_TXN_ACCT_CAT_WRITABLE ) );
  if( loader ) FD_TEST( fd_txn_builder_instr_account_push( builder, &fd_solana_bpf_loader_upgradeable_program_id, 0U ) );
  fd_txn_builder_instr_close( builder );
  memset( out, 0, sizeof(fd_txn_p_t) );
  FD_TEST( fd_txn_build_p( builder, out ) );
  fd_txn_builder_delete( builder );
}

static ulong
balance( fd_bank_t const * bank,
         ulong             i ) {
  fd_pubkey_t k = key_of( i );
  return fd_accdb_lamports( g_mini->runtime->accdb, bank->accdb_fork_id, k.uc );
}

/* A block with funded accounts [0,ACCTS), and a blockhash for it */
static fd_bank_t *
bank_new( ulong       root_idx,
          ulong       slot,
          fd_hash_t * blockhash ) {
  fd_bank_t * bank = fd_svm_mini_bank( g_mini, fd_svm_mini_attach_child( g_mini, root_idx, slot ) );
  bank->lthash_mode = FD_BANK_LTHASH_MODE_OOB_SKIP;
  fd_hash_t const * last = fd_blockhash_queues_peek_last_hash( fd_bank_blockhash_queues( bank ), bank->blockhash_queues_fork_id );
  FD_TEST( last );
  *blockhash = *last;
  return bank;
}

static ulong
reset( void ) {
  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  ulong root_idx = fd_svm_mini_reset( g_mini, params );
  for( ulong i=0UL; i<ACCTS; i++ ) { fd_pubkey_t k = key_of( i ); fd_svm_mini_add_lamports_rooted( g_mini, &k, FUNDS ); }
  g_mini->runtime->status_cache = NULL;
  return root_idx;
}

/* The turn of transaction i, with or without early runs.  Returns
   whether an early result was taken. */
static int
turn( fd_exec_early_tile_t * tile,
      fd_bank_t *            bank,
      ulong                  i ) {
  fd_txn_in_t in = { .txn = &g_txn[ i ], .index_in_slot = i };
  int took = 0;
  g_out.err.is_committable = 1;
  if( tile ) took = fd_exec_early_execute( tile, g_mini->runtime, bank, &in, &g_out );
  else       fd_runtime_prepare_and_execute_txn( g_mini->runtime, bank, &in, &g_out );
  FD_TEST( g_out.err.is_committable );
  fd_runtime_commit_txn( g_mini->runtime, bank, &in, &g_out );
  if( tile ) fd_exec_early_committed( tile, g_mini->runtime );
  return took;
}

static int
poll( fd_exec_early_tile_t * tile ) {
  tile->quiet_until = 0L;
  return fd_exec_early_poll( tile, g_mini->runtime, g_mini->banks, &g_out );
}

static void
same_state( fd_bank_t const * a,
            fd_bank_t const * b ) {
  for( ulong i=0UL; i<2UL*ACCTS; i++ ) FD_TEST( balance( a, i )==balance( b, i ) );
  FD_TEST( a->f.txn_count      ==b->f.txn_count       && a->f.failed_txn_count==b->f.failed_txn_count );
  FD_TEST( a->f.execution_fees ==b->f.execution_fees  && a->f.priority_fees   ==b->f.priority_fees    );
  FD_TEST( a->f.signature_count==b->f.signature_count && a->f.total_compute_units_used==b->f.total_compute_units_used );
}

/* What each kind of transaction finds at its turn */
static void
test_turns( void ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * T     = g_tile[ FD_EXEC_EARLY_ON ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ FD_EXEC_EARLY_ON ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  fd_bank_t * ref  = bank_new( root, 2UL, &bh );
  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL,         1000000UL,  0 );
  transfer( &g_txn[ 1 ], &bh, 2UL, 1UL,         2000000UL,  0 ); /* its recipient changes */
  transfer( &g_txn[ 2 ], &bh, 3UL, 4UL,         3000000UL,  0 ); /* nothing of it does */
  transfer( &g_txn[ 3 ], &bh, 0UL, 5UL,         4000000UL,  0 ); /* its payer's balance changes */
  transfer( &g_txn[ 4 ], &bh, 6UL, ACCTS,       5000000UL,  0 ); /* the recipient is not there */
  transfer( &g_txn[ 5 ], &bh, 7UL, ACCTS,       6000000UL,  0 ); /* and then it is */
  transfer( &g_txn[ 6 ], &bh, 2UL, 3UL,         2UL*FUNDS,  0 ); /* fails, and pays */
  transfer( &g_txn[ 7 ], &bh, 3UL, 4UL,         1000000UL,  1 ); /* names a loader */
  transfer( &g_txn[ 8 ], &bh, 5UL, 4UL,         1000000UL,  0 ); /* lookup tables did not resolve */
  transfer( &g_txn[ 9 ], &bh, 6UL, 4UL,         1000000UL,  0 ); /* parsed late */

  fd_exec_early_metrics_t const m0 = T->metrics, h0 = H->metrics;
  FD_TEST( !poll( H ) ); /* no block is open */
  for( ulong i=0UL; i<9UL; i++ ) fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], i!=8UL );
  FD_TEST( !poll( H ) );
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  ulong runs = 0UL;
  while( poll( H ) ) runs++;
  FD_TEST( runs==8UL );
  FD_TEST( H->metrics.run[ FD_EXEC_EARLY_RUN_KEPT ]-h0.run[ FD_EXEC_EARLY_RUN_KEPT ]==7UL && H->metrics.run[ FD_EXEC_EARLY_RUN_LOADER ]-h0.run[ FD_EXEC_EARLY_RUN_LOADER ]==1UL );
  for( ulong i=0UL; i<2UL*ACCTS; i++ ) FD_TEST( balance( bank, i )==( i<ACCTS ? FUNDS : 0UL ) ); /* early runs change nothing */
  FD_TEST( !bank->f.txn_count );
  fd_exec_early_publish( early, bank->idx, 9UL, &g_txn[ 9 ], 1 );

  /* With overlay chaining, tx 1 (chains onto tx 0's recipient 1), tx 3
     (chains onto tx 0's payer 0), tx 5 (chains onto tx 4's newly created
     recipient ACCTS), and tx 6 (chains onto tx 1 & tx 2 and fails) all
     hold via their recorded overlay witnesses! */
  static int const want[ 10 ] = { FD_EXEC_EARLY_TURN_TAKEN, FD_EXEC_EARLY_TURN_TAKEN, FD_EXEC_EARLY_TURN_TAKEN, FD_EXEC_EARLY_TURN_TAKEN, FD_EXEC_EARLY_TURN_TAKEN,
                                  FD_EXEC_EARLY_TURN_TAKEN, FD_EXEC_EARLY_TURN_TAKEN, FD_EXEC_EARLY_TURN_REFUSED, FD_EXEC_EARLY_TURN_REFUSED, FD_EXEC_EARLY_TURN_NONE };
  for( ulong i=0UL; i<10UL; i++ ) {
    ulong before[ FD_EXEC_EARLY_TURN_CNT ];
    memcpy( before, T->metrics.turn, sizeof(before) );
    int took = turn( T, bank, i );
    FD_TEST( took==turn_takes( want[ i ] ) );
    for( int k=0; k<FD_EXEC_EARLY_TURN_CNT; k++ ) {
      FD_TEST( T->metrics.turn[ k ]-before[ k ]==(ulong)( k==want[ i ] ) );
    }
    turn( NULL, ref, i );
  }
  FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN ]-m0.turn[ FD_EXEC_EARLY_TURN_TAKEN ]==7UL );
  FD_TEST( T->metrics.overlay_taken-m0.overlay_taken>=4UL );
  FD_TEST( H->metrics.overlay_reads-h0.overlay_reads>=4UL );
  same_state( bank, ref );
  FD_TEST( !poll( H ) ); /* nothing is left */
  fd_exec_early_close( early, bank->idx );
  fd_exec_early_close( early, bank->idx ); /* twice is once */
  FD_TEST( !poll( H ) );
}

/* One payer, and everything is run before the first turn: verifies both
   un-chained payer balance bounds (tx 0 skipped so later txs run against
   pre-tx-0 balance) and overlay-chained execution in ON and VERIFY. */
static void
test_payer( int mode ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ mode ];
  fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  fd_bank_t * ref  = bank_new( root, 2UL, &bh );
  /* tx 0 is skipped by early runs so tx 1..6 run on pre-tx-0 state (no
     overlay from tx 0) and directly exercise TAKEN_MOVED and STALE_PAYER. */
  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL,     0 );
  transfer( &g_txn[ 1 ], &bh, 0UL, 2UL, FUNDS-5000UL,  0 ); /* just enough before tx 0, not after */
  transfer( &g_txn[ 2 ], &bh, 0UL, 3UL, 1000000UL,     0 ); /* holds with moved payer balance */
  transfer( &g_txn[ 3 ], &bh, 5UL, 0UL, FUNDS/2UL,     0 ); /* credits payer 0 */
  transfer( &g_txn[ 4 ], &bh, 0UL, 4UL, FUNDS+1UL,     0 ); /* chains onto tx 3's overlay of 0 */
  transfer( &g_txn[ 5 ], &bh, 0UL, 6UL, 100UL*FUNDS,   0 ); /* never enough, pays fee */
  transfer( &g_txn[ 6 ], &bh, 0UL, 7UL, FUNDS/2UL,     0 ); /* fails after tx 4 */
  fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ], -1 );
  for( ulong i=1UL; i<7UL; i++ ) fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], 1 );
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  while( poll( H ) ) {}
  ulong moved0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ];
  ulong sp0    = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE_PAYER ];
  for( ulong i=0UL; i<7UL; i++ ) {
    turn( T, bank, i );
    turn( NULL, ref, i );
    same_state( bank, ref );
  }
  FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ]>moved0 );
  FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE_PAYER ]>sp0 );
  fd_exec_early_close( early, bank->idx );
}

/* A message that comes twice in a block.  Its second transaction fails
   and changes nothing but the fee payer's balance, so its early result
   would hold if the status cache were not asked at the turn. */
static void
test_twice( void ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * T     = g_tile[ FD_EXEC_EARLY_ON ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ FD_EXEC_EARLY_ON ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );

  ulong   shsz = fd_txncache_shmem_footprint( 4UL, 256UL, 2UL*sizeof(fd_txncache_txnpage_t) );
  ulong   sz   = shsz+fd_txncache_footprint( 4UL );
  uchar * mem  = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( mem!=MAP_FAILED );
  int fd = memfd_create( "txncache", 0U );
  FD_TEST( fd>=0 );
  fd_txncache_t * tc = fd_txncache_join( fd_txncache_new( mem+shsz, fd_txncache_shmem_join( fd_txncache_shmem_new( mem, 4UL, 256UL, 2UL*sizeof(fd_txncache_txnpage_t), 0UL ) ), fd ) );
  FD_TEST( tc );
  fd_txncache_fork_id_t tc_root = fd_txncache_attach_child( tc, (fd_txncache_fork_id_t){ .val = USHORT_MAX } );
  fd_txncache_finalize_fork( tc, tc_root, 0UL, bh.uc );
  fd_txncache_fork_id_t was = bank->txncache_fork_id;
  bank->txncache_fork_id = fd_txncache_attach_child( tc, tc_root );
  g_mini->runtime->status_cache = tc;

  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 100UL*FUNDS, 0 );
  g_txn[ 1 ] = g_txn[ 0 ];
  for( ulong i=0UL; i<2UL; i++ ) fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], 1 );
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  while( poll( H ) ) {}
  FD_TEST( turn( T, bank, 0UL ) );
  early_block_t * b = &early->block[ ( early->open&255UL )-1UL ];
  FD_TEST( ENT_ST( b->ent[ 1 ].state )==ENT_DONE );
  early_out_t const * r = (early_out_t const *)( H->shm->mem+H->shm->res[ ENT_ID( b->ent[ 1 ].state )%RES_MAX ].off%RES_MEM_SZ );
  ulong room_now[ FD_EXEC_PAYER_ROOM_MAX ];
  FD_TEST( result_holds( T, g_mini->runtime->accdb, bank->accdb_fork_id, b, r, 1, room_now, NULL )==FD_EXEC_EARLY_TURN_TAKEN_MOVED );

  ulong dup0 = T->metrics.stale_dup;
  fd_txn_in_t in = { .txn = &g_txn[ 1 ], .index_in_slot = 1UL };
  g_out.err.is_committable = 1;
  FD_TEST( !fd_exec_early_execute( T, g_mini->runtime, bank, &in, &g_out ) );
  FD_TEST( T->metrics.stale_dup==dup0+1UL );
  FD_TEST( !g_out.err.is_committable && g_out.err.txn_err==FD_RUNTIME_TXN_ERR_ALREADY_PROCESSED );
  fd_runtime_cancel_txn( g_mini->runtime, bank, &in, &g_out );
  fd_exec_early_committed( T, g_mini->runtime );
  fd_exec_early_close( early, bank->idx );

  g_mini->runtime->status_cache = NULL;
  bank->txncache_fork_id = was;
  FD_TEST( !close( fd ) && !munmap( mem, sz ) );
}

/* A 16-tx write chain chains cleanly through uncommitted overlays in a
   single pass (zero re-runs!), and genuinely stale results (when an
   earlier skipped tx mutates a shared account) are re-run via suspect. */
static void
test_again( void ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * T     = g_tile[ FD_EXEC_EARLY_ON ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ FD_EXEC_EARLY_ON ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  fd_bank_t * ref  = bank_new( root, 2UL, &bh );
  for( ulong i=0UL; i<16UL; i++ ) {
    transfer( &g_txn[ i ], &bh, 0UL, 1UL, 1000000UL+i, 0 );
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], 1 );
  }
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  ulong again = H->metrics.again;
  ulong ovt0  = T->metrics.overlay_taken;
  for( ulong i=0UL; i<16UL; i++ ) {
    while( poll( H ) ) {}
    FD_TEST( turn( T, bank, i ) );
    turn( NULL, ref, i );
  }
  FD_TEST( H->metrics.again-again==0UL ); /* chained via overlays: zero quadratic re-runs! */
  FD_TEST( T->metrics.overlay_taken-ovt0==15UL );
  same_state( bank, ref );
  fd_exec_early_close( early, bank->idx );

  /* Now skip tx 0 (credits funded account 6, not yet hot in wprob):
     tx 1..3 run on pre-tx-0 state, and hold via Tier-2 generalized
     recipient balance rooms without needing any re-run! */
  memset( early->wprob, 0, sizeof(early->wprob) );
  root = reset();
  bank = bank_new( root, 3UL, &bh );
  ref  = bank_new( root, 3UL, &bh );
  for( ulong i=0UL; i<4UL; i++ ) {
    transfer( &g_txn[ i ], &bh, 2UL+i, 6UL, 1000000UL+i, 0 );
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], i==0UL ? -1 : 1 );
  }
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  while( poll( H ) ) {}
  again = H->metrics.again;
  ulong moved0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ];
  FD_TEST( !turn( T, bank, 0UL ) );
  turn( NULL, ref, 0UL );
  T->quiet_until = H->quiet_until = 0L;
  while( poll( H ) ) {}
  FD_TEST( H->metrics.again-again==0UL );
  for( ulong i=1UL; i<4UL; i++ ) {
    FD_TEST( turn( T, bank, i ) );
    turn( NULL, ref, i );
  }
  FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ]-moved0>=1UL );
  same_state( bank, ref );
  fd_exec_early_close( early, bank->idx );

  /* Now skip tx 0 creating a fresh 0-lamport account ACCTS (0 -> non-zero
     changes loaded_accounts_data_size, leaving room [0, 0]): tx 1..3
     become genuinely stale and are re-run via find_suspect. */
  memset( early->wprob, 0, sizeof(early->wprob) );
  root = reset();
  bank = bank_new( root, 4UL, &bh );
  ref  = bank_new( root, 4UL, &bh );
  for( ulong i=0UL; i<4UL; i++ ) {
    transfer( &g_txn[ i ], &bh, 2UL+i, ACCTS, 1000000UL+i, 0 );
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], i==0UL ? -1 : 1 );
  }
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  while( poll( H ) ) {}
  again = H->metrics.again;
  FD_TEST( !turn( T, bank, 0UL ) );
  turn( NULL, ref, 0UL );
  T->quiet_until = H->quiet_until = 0L;
  while( poll( H ) ) {}
  FD_TEST( H->metrics.again-again>=1UL );
  for( ulong i=1UL; i<4UL; i++ ) {
    FD_TEST( turn( T, bank, i ) );
    turn( NULL, ref, i );
  }
  same_state( bank, ref );
  fd_exec_early_close( early, bank->idx );
}

/* The turn comes while the run is under way: poll's steps by hand */
static void
test_late( void ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * T     = g_tile[ FD_EXEC_EARLY_ON ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ FD_EXEC_EARLY_ON ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL, 0 );
  fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ], 1 );
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  early_block_t * b = &early->block[ ( early->open&255UL )-1UL ];
  FD_TEST( !find_new( H, early, b ) && ENT_ST( b->ent[ 0 ].state )==ENT_RUN && ENT_TILE( b->ent[ 0 ].state )==1UL );
  FD_TEST( find_new( H, early, b )==ULONG_MAX );
  early->running = 2UL;
  H->shm->stop   = 0U;
  ulong before = T->metrics.turn[ FD_EXEC_EARLY_TURN_RUNNING ];
  FD_TEST( !turn( T, bank, 0UL ) );
  FD_TEST( H->shm->stop==1U ); /* turn arriving on ENT_RUN_AT(1) immediately stops tile 1 */
  early->running = 0UL;
  FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_RUNNING ]==before+1UL && b->ent[ 0 ].state==ENT_COMMITTED );
  FD_TEST( !poll( H ) );
  fd_exec_early_close( early, bank->idx );
}

/* Suspect checks that still hold do not skip find_new, and ENT_DONE /
   ENT_SKIP stragglers do not blind the 64-slot lookahead window. */
static void
test_window_and_suspect_fallthrough( void ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * T     = g_tile[ FD_EXEC_EARLY_ON ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ FD_EXEC_EARLY_ON ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  fd_bank_t * ref  = bank_new( root, 2UL, &bh );

  /* tx 0 moves fee payer 0 -> 1; tx 1 moves 0 -> 2 (still holds via
     payer balance move!); tx 2 moves 3 -> 4 (not yet run early).
     After tx 0 commits, tx 1 is suspect & still holds: a single poll(H)
     must BOTH re-verify tx 1 AND run tx 2 via find_new! */
  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL, 0 );
  transfer( &g_txn[ 1 ], &bh, 0UL, 2UL, 1000000UL, 0 );
  transfer( &g_txn[ 2 ], &bh, 3UL, 4UL, 1000000UL, 0 );
  fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ], -1 ); /* ready: skipped */
  fd_exec_early_publish( early, bank->idx, 1UL, &g_txn[ 1 ],  1 );
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  early_block_t * b = &early->block[ ( early->open&255UL )-1UL ];
  FD_TEST( poll( H ) ); /* runs tx 1, advances b->low past ENT_SKIP tx 0 */
  FD_TEST( b->low==1U && ENT_ST( b->ent[ 1 ].state )==ENT_DONE );

  /* Now commit tx 0 (marks tx 1 suspect) and publish tx 2 */
  FD_TEST( !turn( T, bank, 0UL ) );
  turn( NULL, ref, 0UL );
  T->quiet_until = H->quiet_until = 0L;
  fd_exec_early_publish( early, bank->idx, 2UL, &g_txn[ 2 ], 1 );
  ulong looked0 = H->metrics.looked;
  FD_TEST( poll( H ) );
  FD_TEST( H->metrics.looked==looked0+1UL && ENT_ST( b->ent[ 2 ].state )==ENT_DONE );

  FD_TEST( turn( T, bank, 1UL ) && turn( T, bank, 2UL ) );
  turn( NULL, ref, 1UL ); turn( NULL, ref, 2UL );
  same_state( bank, ref );

  /* More than FD_EXEC_EARLY_WINDOW ENT_DONE entries do not blind find_new,
     and fd_exec_early_dispatched transitions ENT_NONE -> ENT_SKIP while
     leaving ENT_DONE intact. */
  fd_exec_early_close( early, bank->idx );
  ulong const many = FD_EXEC_EARLY_WINDOW+8UL;
  static fd_txn_p_t many_txns[ FD_EXEC_EARLY_WINDOW+16UL ];
  bank = bank_new( root, 3UL, &bh );
  for( ulong i=0UL; i<many+2UL; i++ ) {
    transfer( &many_txns[ i ], &bh, i%ACCTS, (i+1UL)%ACCTS, 1000UL+i, 0 );
    fd_exec_early_publish( early, bank->idx, i, &many_txns[ i ], 1 );
  }
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  b = &early->block[ ( early->open&255UL )-1UL ];
  fd_exec_early_dispatched( early, bank->idx, many ); /* ENT_NONE -> ENT_SKIP */
  FD_TEST( ENT_ST( b->ent[ many ].state )==ENT_SKIP );
  ulong ran_cnt = 0UL;
  while( poll( H ) ) ran_cnt++;
  FD_TEST( ran_cnt==many+1UL ); /* all except the 1 ENT_SKIP entry, well past 64! */
  FD_TEST( ENT_ST( b->ent[ many+1UL ].state )==ENT_DONE );
  fd_exec_early_dispatched( early, bank->idx, many+1UL ); /* leaves ENT_DONE intact */
  FD_TEST( ENT_ST( b->ent[ many+1UL ].state )==ENT_DONE );
  fd_exec_early_close( early, bank->idx );
}

/* A tile that is given a transaction gives up its run, and only that */
static void
test_stop( void ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * T     = g_tile[ FD_EXEC_EARLY_ON ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ FD_EXEC_EARLY_ON ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL, 0 );
  fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ], 1 );
  fd_exec_early_open( early, bank->idx, bank->bank_seq );

  fd_exec_early_stop( early, 1UL ); /* not in a run */
  FD_TEST( !H->shm->stop );
  fd_txn_in_t in = { .txn = &g_txn[ 0 ], .index_in_slot = 0UL };
  int why;
  early->running = 2UL;
  fd_exec_early_stop( early, 1UL );
  FD_TEST( H->shm->stop && !T->shm->stop );
  FD_TEST( early_run( H, g_mini->runtime, bank, NULL, NULL, &in, &g_out, &why )==ULONG_MAX && why==FD_EXEC_EARLY_RUN_STOPPED );
  early->running = 0UL;
  FD_TEST( balance( bank, 0UL )==FUNDS && !g_out.accounts.is_setup );

  FD_TEST( poll( H ) ); /* the next run is not stopped by that */
  FD_TEST( turn( T, bank, 0UL ) );
  fd_exec_early_close( early, bank->idx );
}

/* Random transfers.  Between two turns the other tile gets to do a
   random amount of work. */
static void
test_random( fd_rng_t * rng,
             int        mode ) {
  fd_exec_early_t *      early = g_early[ mode ];
  fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
  ulong taken = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN ], n = 0UL;
  for( ulong rep=0UL; rep<20UL; rep++ ) {
    ulong       root = reset();
    fd_hash_t   bh;
    fd_bank_t * bank = bank_new( root, 2UL, &bh );
    fd_bank_t * ref  = bank_new( root, 2UL, &bh );
    for( ulong i=0UL; i<TXNS; i++ ) {
      ulong from = fd_rng_ulong_roll( rng, ACCTS );
      ulong to   = ( from+1UL+fd_rng_ulong_roll( rng, 2UL*ACCTS-1UL ) )%( 2UL*ACCTS );
      transfer( &g_txn[ i ], &bh, from, to, fd_rng_uint_roll( rng, 4U ) ? 1000000UL+i : FUNDS+i, 0 );
    }
    ulong published = 0UL;
    fd_exec_early_open( early, bank->idx, bank->bank_seq );
    for( ulong i=0UL; i<TXNS; i++ ) {
      while( published<TXNS && ( published<=i || fd_rng_uint_roll( rng, 3U ) ) ) { fd_exec_early_publish( early, bank->idx, published, &g_txn[ published ], 1 ); published++; }
      for( ulong k=fd_rng_ulong_roll( rng, 6UL ); k; k-- ) poll( H );
      fd_txn_in_t in = { .txn = &g_txn[ i ], .index_in_slot = i };
      g_out.err.is_committable = 1;
      fd_runtime_prepare_and_execute_txn( g_mini->runtime, ref, &in, &g_out );
      if( !g_out.err.is_committable ) { fd_runtime_cancel_txn( g_mini->runtime, ref, &in, &g_out ); break; } /* a payer without funds ends the block */
      fd_runtime_commit_txn( g_mini->runtime, ref, &in, &g_out );
      turn( T, bank, i );
      n++;
    }
    same_state( bank, ref );
    fd_exec_early_close( early, bank->idx );
  }
  taken = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN ]-taken;
  FD_LOG_NOTICE(( "mode %d: %lu of %lu transactions had an early result that held", mode, taken, n ));
  FD_TEST( mode==FD_EXEC_EARLY_SELF ? taken==n : taken>0UL && taken<=n );
}

/* A result that is not what the turn gives stops verify mode */
static void
test_differs( void ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * H     = g_tile[ FD_EXEC_EARLY_ON ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL, 0 );
  fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ], 1 );
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  FD_TEST( poll( H ) );
  early_block_t * b = &early->block[ ( early->open&255UL )-1UL ];
  FD_TEST( ENT_ST( b->ent[ 0 ].state )==ENT_DONE );
  early_out_t *   r  = (early_out_t *)( H->shm->mem+H->shm->res[ ENT_ID( b->ent[ 0 ].state )%RES_MAX ].off%RES_MEM_SZ );
  early_store_t * st = (early_store_t *)( (uchar *)r+r->store_off );

  fd_txn_in_t in = { .txn = &g_txn[ 0 ], .index_in_slot = 0UL };
  g_out.err.is_committable = 1;
  fd_runtime_prepare_and_execute_txn( g_mini->runtime, bank, &in, &g_out );
  ulong room_now[ FD_EXEC_PAYER_ROOM_MAX ] = {0};
  for( uchar m=0U; m<r->room_cnt; m++ ) room_now[ m ] = r->room[ m ].start;
  FD_TEST( !result_differs( r, room_now, &g_out ) );
# define DIFFERS( field ) do { (field)++; FD_TEST( result_differs( r, room_now, &g_out ) ); (field)--; } while(0)
  room_now[ 0 ]++;
  FD_TEST( result_differs( r, room_now, &g_out ) );
  room_now[ 0 ]--;
  DIFFERS( st[ 0 ].lamports );
  DIFFERS( st[ 1 ].lamports );
  DIFFERS( st[ 1 ].owner[ 7 ] );
  DIFFERS( st[ 1 ].data_len );
  DIFFERS( st[ 1 ].idx );
  DIFFERS( r->store_cnt );
  DIFFERS( r->details.execution_fee );
  DIFFERS( r->details.loaded_accounts_data_size );
  DIFFERS( r->details.compute_budget.compute_meter );
  DIFFERS( r->err.txn_err );
  DIFFERS( r->is_writable[ 2 ] );
# undef DIFFERS
  FD_TEST( !result_differs( r, room_now, &g_out ) );
  fd_runtime_commit_txn( g_mini->runtime, bank, &in, &g_out );
  fd_exec_early_close( early, bank->idx );
}

/* More blocks than there is room for, and blocks that never open */
static void
test_blocks( void ) {
  ulong             root  = reset();
  fd_exec_early_t * early = g_early[ FD_EXEC_EARLY_ON ];
  fd_hash_t         bh;
  fd_bank_t *       bank = bank_new( root, 2UL, &bh );
  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL, 0 );
  for( ulong k=0UL; k<FD_EXEC_EARLY_BLOCK_MAX+2UL; k++ ) fd_exec_early_publish( early, 1000UL+k, 0UL, &g_txn[ 0 ], 1 );
  FD_TEST( !block_query( early, 1000UL+FD_EXEC_EARLY_BLOCK_MAX ) );
  fd_exec_early_open( early, bank->idx, bank->bank_seq ); /* no room: runs as ever */
  FD_TEST( !early->open && !poll( g_tile[ FD_EXEC_EARLY_ON ][ 1 ] ) );
  FD_TEST( !turn( g_tile[ FD_EXEC_EARLY_ON ][ 0 ], bank, 0UL ) );
  fd_exec_early_close( early, bank->idx );
  for( ulong k=0UL; k<FD_EXEC_EARLY_BLOCK_MAX+2UL; k++ ) fd_exec_early_close( early, 1000UL+k );
  for( ulong i=0UL; i<FD_EXEC_EARLY_BLOCK_MAX; i++ ) FD_TEST( early->block[ i ].bank_idx==ULONG_MAX );

  /* One whose first transaction found no room does not start in the middle */
  fd_exec_early_publish( early, 7UL, 1UL, &g_txn[ 0 ], 1 );
  FD_TEST( !block_query( early, 7UL ) );
}

/* Wavefront overlay chaining verified in both ON and VERIFY modes */
static void
test_overlay_chain( int mode ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ mode ];
  fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  fd_bank_t * ref  = bank_new( root, 2UL, &bh );
  for( ulong i=0UL; i<16UL; i++ ) {
    transfer( &g_txn[ i ], &bh, i%2UL ? 2UL : 0UL, 1UL, 500000UL+i, 0 );
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], 1 );
  }
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  ulong ov_r0 = H->metrics.overlay_reads;
  ulong ov_t0 = T->metrics.overlay_taken;
  ulong ag0   = H->metrics.again;
  while( poll( H ) ) {}
  for( ulong i=0UL; i<16UL; i++ ) {
    int took = turn( T, bank, i );
    FD_TEST( took==( mode==FD_EXEC_EARLY_ON ) );
    turn( NULL, ref, i );
  }
  FD_TEST( H->metrics.overlay_reads-ov_r0>=15UL );
  FD_TEST( T->metrics.overlay_taken-ov_t0==15UL );
  FD_TEST( H->metrics.again-ag0==0UL );
  same_state( bank, ref );
  fd_exec_early_close( early, bank->idx );
}

/* Write-probability gating defers behind in-flight high-mutation writers
   while running false-writable (non-mutating) chains immediately, and
   unblocks as soon as the hot writer publishes ENT_DONE. */
static void
test_wprob_gating( void ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * T     = g_tile[ FD_EXEC_EARLY_ON ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ FD_EXEC_EARLY_ON ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );

  memset( early->wprob, 0, sizeof(early->wprob) );
  fd_pubkey_t hot   = key_of( 1UL );
  fd_pubkey_t false_wr = key_of( 2UL );
  for( ulong i=0UL; i<4UL; i++ ) {
    wprob_record( early, &hot,      1 ); /* 100% mutation rate */
    wprob_record( early, &false_wr, 0 ); /*   0% mutation rate */
  }
  FD_TEST(  acct_likely_writes( early, &hot      ) );
  FD_TEST( !acct_likely_writes( early, &false_wr ) );

  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 100000UL, 0 ); /* writes hot (1) */
  transfer( &g_txn[ 1 ], &bh, 3UL, 1UL, 100000UL, 0 ); /* conflicts on hot (1) */
  transfer( &g_txn[ 2 ], &bh, 4UL, 2UL, 100000UL, 0 ); /* writes false_wr (2) */
  transfer( &g_txn[ 3 ], &bh, 5UL, 2UL, 100000UL, 0 ); /* conflicts on false_wr (2) */
  for( ulong i=0UL; i<4UL; i++ ) fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], 1 );
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  early_block_t * b = &early->block[ ( early->open&255UL )-1UL ];

  /* Tile 0 claims tx 0 (hot writer -> ENT_RUN).  Tile 1 must gate tx 1
     and immediately claim tx 2 instead! */
  FD_TEST( find_new( T, early, b )==0UL );
  FD_TEST( should_wait_for( early, b, 1UL, 0UL )==1 );
  ulong gw0 = H->metrics.gated_waits;
  FD_TEST( find_new( H, early, b )==2UL );
  FD_TEST( H->metrics.gated_waits==gw0+1UL );

  /* tx 2 is ENT_RUN on false_wr (2): tx 3 must NOT be gated! */
  FD_TEST( should_wait_for( early, b, 3UL, 0UL )==0 );
  FD_TEST( find_new( H, early, b )==3UL );

  /* Once tx 0 finishes (ENT_DONE), tx 1 unblocks immediately to chain! */
  b->ent[ 0 ].state = ENT_DONE_AT( 0UL, 0UL );
  FD_TEST( should_wait_for( early, b, 1UL, 0UL )==0 );
  FD_TEST( find_new( H, early, b )==1UL );

  fd_exec_early_close( early, bank->idx );
}

/* Cross-block next-slot speculative execution (stream_guess) in ON and
   VERIFY modes, plus deliberate Clock & SlotHashes misprediction rollback. */
static void
test_cross_block_guess( int mode ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ mode ];
  fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
  fd_hash_t bh;

  /* 1. Build reference parent (slot 2) and child (slot 3) to know exact
     expected bank_hash, poh, and timestamp that parent will freeze with. */
  fd_bank_t * ref_parent = bank_new( root, 2UL, &bh );
  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL, 0 );
  transfer( &g_txn[ 1 ], &bh, 2UL, 3UL, 2000000UL, 0 );
  turn( NULL, ref_parent, 0UL );
  turn( NULL, ref_parent, 1UL );
  fd_svm_mini_freeze( g_mini, ref_parent->idx );
  fd_hash_t expected_poh       = ref_parent->f.poh;
  fd_hash_t expected_bank_hash = ref_parent->f.bank_hash;
  fd_sol_sysvar_clock_t ref_clk;
  FD_TEST( fd_sysvar_clock_read( g_mini->runtime->accdb, ref_parent->accdb_fork_id, &ref_clk ) );

  fd_bank_t * ref_child = bank_new( ref_parent->idx, 3UL, &bh );
  /* Child txs use blockhash from root (valid in both slot 2 and slot 3)
     and include both non-overlapping accounts, parent-modified accounts
     (0, 1), and a chained intra-child dependency (4 -> 5, 6 -> 5)! */
  fd_hash_t const * root_bh = fd_blockhash_queues_peek_last_hash( fd_bank_blockhash_queues( fd_svm_mini_bank( g_mini, root ) ),
                                                                  fd_svm_mini_bank( g_mini, root )->blockhash_queues_fork_id );
  FD_TEST( root_bh );
  transfer( &g_txn[ 2 ], root_bh, 4UL, 5UL, 1000000UL, 0 );
  transfer( &g_txn[ 3 ], root_bh, 6UL, 5UL, 2000000UL, 0 ); /* chains onto child tx 2 */
  transfer( &g_txn[ 4 ], root_bh, 0UL, 7UL, 3000000UL, 0 ); /* reads parent-modified account 0 */
  transfer( &g_txn[ 5 ], root_bh, 1UL, 7UL, 4000000UL, 0 ); /* reads parent-modified account 1 & chains onto tx 4 */
  for( ulong i=2UL; i<6UL; i++ ) turn( NULL, ref_child, i );

  /* 2. Now replay parent (slot 2) with early runs, arm cross-block guess
     for child (slot 3) while parent still has tx 1 remaining, run child
     txs speculatively, finish parent + BLOCK_END, then open real child! */
  fd_bank_t * parent = bank_new( root, 2UL, &bh );
  ulong predicted_child_idx = parent->idx+1UL; /* next slot allocated by fd_svm_mini_attach_child */
  fd_exec_early_publish( early, parent->idx, 0UL, &g_txn[ 0 ], 1 );
  fd_exec_early_publish( early, parent->idx, 1UL, &g_txn[ 1 ], 1 );
  for( ulong j=0UL; j<4UL; j++ ) fd_exec_early_publish( early, predicted_child_idx, j, &g_txn[ 2UL+j ], 1 );
  fd_exec_early_open( early, parent->idx, parent->bank_seq );

  /* Execute parent tx 0 (modifies 0, 1), leaving tx 1 (modifies 2, 3) */
  FD_TEST( poll( H ) );
  turn( T, parent, 0UL );
  T->quiet_until = H->quiet_until = 0L;

  /* Arm cross-block guess for child slot 3 using parent's footer & poh */
  fd_block_footer_t footer;
  memset( &footer, 0, sizeof(footer) );
  footer.bank_hash                 = expected_bank_hash;
  footer.block_producer_time_nanos = (ulong)ref_clk.unix_timestamp * 1000000000UL;
  fd_exec_early_guess_arm( early, g_mini->runtime->accdb, parent, predicted_child_idx, 3UL, &footer, &expected_poh );

  ulong cr0 = H->metrics.cross_runs;
  ulong ct0 = T->metrics.cross_taken;
  ulong mp0 = fd_exec_early_guess_mispredicts( early );

  /* Drain remaining parent early run + run child guesses while parent is open */
  while( poll( H ) ) {}
  FD_TEST( H->metrics.cross_runs-cr0==4UL );

  /* Finish parent tx 1 and close parent at BLOCK_END (guess stays armed!) */
  turn( T, parent, 1UL );
  fd_exec_early_close_block_end( early, parent->idx );
  fd_svm_mini_freeze( g_mini, parent->idx );

  /* Open real child (slot 3): predicted sysvars must verify byte-for-byte! */
  fd_bank_t * child = bank_new( parent->idx, 3UL, &bh );
  FD_TEST( child->idx==predicted_child_idx );
  fd_exec_early_open_bank( early, g_mini->runtime->accdb, child, 0 );
  FD_TEST( fd_exec_early_guess_mispredicts( early )==mp0 );

  for( ulong j=0UL; j<4UL; j++ ) {
    fd_txn_in_t in = { .txn = &g_txn[ 2UL+j ], .index_in_slot = j };
    g_out.err.is_committable = 1;
    int took = fd_exec_early_execute( T, g_mini->runtime, child, &in, &g_out );
    FD_TEST( took==( mode==FD_EXEC_EARLY_ON ) );
    FD_TEST( g_out.err.is_committable );
    fd_runtime_commit_txn( g_mini->runtime, child, &in, &g_out );
    fd_exec_early_committed( T, g_mini->runtime );
  }
  FD_TEST( T->metrics.cross_taken-ct0==4UL );
  same_state( child, ref_child );
  fd_exec_early_close( early, child->idx );
}

static void
test_cross_block_mispredict( void ) {
  for( int corrupt_kind=0; corrupt_kind<2; corrupt_kind++ ) {
    ulong                  root  = reset();
    fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
    fd_exec_early_tile_t * T     = g_tile[ FD_EXEC_EARLY_ON ][ 0 ];
    fd_exec_early_tile_t * H     = g_tile[ FD_EXEC_EARLY_ON ][ 1 ];
    fd_hash_t bh;

    fd_bank_t * ref_parent = bank_new( root, 2UL, &bh );
    transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL, 0 );
    turn( NULL, ref_parent, 0UL );
    fd_svm_mini_freeze( g_mini, ref_parent->idx );
    fd_hash_t expected_poh       = ref_parent->f.poh;
    fd_hash_t expected_bank_hash = ref_parent->f.bank_hash;
    fd_sol_sysvar_clock_t ref_clk;
    FD_TEST( fd_sysvar_clock_read( g_mini->runtime->accdb, ref_parent->accdb_fork_id, &ref_clk ) );
    fd_bank_t * ref_child = bank_new( ref_parent->idx, 3UL, &bh );
    fd_hash_t const * root_bh = fd_blockhash_queues_peek_last_hash( fd_bank_blockhash_queues( fd_svm_mini_bank( g_mini, root ) ),
                                                                    fd_svm_mini_bank( g_mini, root )->blockhash_queues_fork_id );
    transfer( &g_txn[ 1 ], root_bh, 4UL, 5UL, 1000000UL, 0 );
    turn( NULL, ref_child, 1UL );

    fd_bank_t * parent = bank_new( root, 2UL, &bh );
    ulong predicted_child_idx = parent->idx+1UL;
    fd_exec_early_publish( early, parent->idx, 0UL, &g_txn[ 0 ], 1 );
    fd_exec_early_publish( early, predicted_child_idx, 0UL, &g_txn[ 1 ], 1 );
    fd_exec_early_open( early, parent->idx, parent->bank_seq );
    turn( T, parent, 0UL );
    T->quiet_until = H->quiet_until = 0L;

    /* Deliberately corrupt Clock (kind=0) or SlotHashes bank_hash (kind=1) */
    fd_block_footer_t footer;
    memset( &footer, 0, sizeof(footer) );
    footer.bank_hash                 = expected_bank_hash;
    footer.block_producer_time_nanos = (ulong)ref_clk.unix_timestamp * 1000000000UL;
    if( corrupt_kind==0 ) footer.block_producer_time_nanos += 5000000000UL;
    else                  footer.bank_hash.uc[ 0 ] ^= 0xFFU;

    fd_exec_early_guess_arm( early, g_mini->runtime->accdb, parent, predicted_child_idx, 3UL, &footer, &expected_poh );
    while( poll( H ) ) {}

    fd_exec_early_close_block_end( early, parent->idx );
    fd_svm_mini_freeze( g_mini, parent->idx );

    fd_bank_t * child = bank_new( parent->idx, 3UL, &bh );
    FD_TEST( child->idx==predicted_child_idx );
    ulong mp0 = fd_exec_early_guess_mispredicts( early );
    ulong ct0 = T->metrics.cross_taken;
    fd_exec_early_open_bank( early, g_mini->runtime->accdb, child, 0 );
    FD_TEST( fd_exec_early_guess_mispredicts( early )==mp0+1UL );

    fd_txn_in_t in = { .txn = &g_txn[ 1 ], .index_in_slot = 0UL };
    g_out.err.is_committable = 1;
    FD_TEST( !fd_exec_early_execute( T, g_mini->runtime, child, &in, &g_out ) ); /* discarded! */
    FD_TEST( g_out.err.is_committable );
    fd_runtime_commit_txn( g_mini->runtime, child, &in, &g_out );
    fd_exec_early_committed( T, g_mini->runtime );
    FD_TEST( T->metrics.cross_taken==ct0 );
    same_state( child, ref_child );
    fd_exec_early_close( early, child->idx );
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_svm_mini_limits_t limits[ 1 ];
  fd_svm_mini_limits_default( limits );
  limits->max_live_slots   = 8UL;
  limits->max_txn_per_slot = 2UL*TXNS;
  g_mini = fd_svm_test_boot( &argc, &argv, limits );
  fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 1U, 0UL ) );

  FD_TEST( !fd_exec_early_footprint( 0UL ) && !fd_exec_early_footprint( FD_EXEC_EARLY_TILE_MAX+1UL ) );
  for( int mode=0; mode<3; mode++ ) {
    void * mem = mmap( NULL, fd_exec_early_footprint( 2UL ), PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0 );
    FD_TEST( mem!=MAP_FAILED && !fd_exec_early_join( mem ) );
    FD_TEST( (g_early[ mode ] = fd_exec_early_join( fd_exec_early_new( mem, 2UL, mode ) )) );
    for( ulong t=0UL; t<2UL; t++ ) FD_TEST( (g_tile[ mode ][ t ] = fd_exec_early_tile_new( g_early[ mode ], t )) );
    FD_TEST( !fd_exec_early_tile_new( g_early[ mode ], 2UL ) );
  }

  test_turns();
  test_payer( FD_EXEC_EARLY_ON     );
  test_payer( FD_EXEC_EARLY_VERIFY );
  test_twice();
  test_again();
  test_late();
  test_window_and_suspect_fallthrough();
  test_stop();
  test_differs();
  test_blocks();
  test_overlay_chain( FD_EXEC_EARLY_ON     );
  test_overlay_chain( FD_EXEC_EARLY_VERIFY );
  test_wprob_gating();
  test_cross_block_guess( FD_EXEC_EARLY_ON     );
  test_cross_block_guess( FD_EXEC_EARLY_VERIFY );
  test_cross_block_mispredict();
  for( int mode=0; mode<3; mode++ ) test_random( rng, mode );

  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( g_mini );
  return 0;
}
