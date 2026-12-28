/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Tests of fd_exec_early in one thread: tile 0 has the turns, tile 1 runs
   ahead, and what they do between two steps of each other is chosen
   here.  The outcome is held against the runtime alone, on another fork. */
#define _GNU_SOURCE
#include <pthread.h>
#include "fd_runtime.h"

/* What test_data_rooms adds to a transaction after the runtime ran it */
static void
exec_txn( fd_runtime_t *      runtime,
          fd_bank_t *         bank,
          fd_txn_in_t const * txn_in,
          fd_txn_out_t *      txn_out );
#define fd_runtime_prepare_and_execute_txn exec_txn
#define TRACK_CHECK 1
static void read_step( ulong const * state, int using_header );
#define FD_EARLY_READ_STEP(res,using_header) read_step( &(res)->state, (using_header) )
#include "fd_exec_early.c"
#undef FD_EARLY_READ_STEP
#undef fd_runtime_prepare_and_execute_txn
#include "fd_exec_conveyor.h"
#include "../vm/fd_vm_trjitt.h"
#include "../vm/fd_vm_private.h"
#include "test_exec_spec_util.h"
#include "test_token_txns.h"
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

/* A change to account data that a transaction makes besides its transfer,
   as the native token instructions make theirs: if there is at least ask
   in the u64 at off of account acct, delta is added to it, unless it
   would overflow.  Without delta it is only looked at.  With put, byte off is set instead.  With store, the
   transaction reads read_sz bytes at read_off and says so, and stores
   that many bytes at off: byte more than the last one it read, or, with
   same, what data_reset left there.  It says where it stores, or with
   own only that it does.  With touch it stores no bytes, as a store of
   length 0 that a program has the host make for it
   (fd_vm_find_input_mem_region): the data becomes the transaction's
   own, and no chunk of it is marked.  With resize the account gets that
   length, which has to be shorter, and with assign an owner of these
   bytes. */
struct data_op {
  ulong acct; ulong off; ulong ask; long delta; int put; uchar byte; int peek;
  ulong store; ulong read_off; ulong read_sz; int same; int own;
  int   no_rest; /* only asks, and does not read the rest */
  int   touch;
  ulong resize;
  uchar assign;
};
typedef struct data_op data_op_t;
#define OP_MAX (4UL)
static data_op_t g_op[ TXNS ][ OP_MAX ];
static int       g_op_on;
static int       g_retry_guess;
static int       g_see;         /* every transaction looks at the balance of its fee payer */
static ulong     g_saw[ TXNS ]; /* what it saw last */

static fd_pubkey_t key_of( ulong i );

/* Words in account data that only move.  MINT is 82 bytes long, with a
   supply at byte 36.  POOL is 301 bytes long and has counters at bytes 77
   and 201.  SLAB is as long as WaveState holds. */
#define MINT       (100UL)
#define POOL       (101UL)
#define SLAB       (102UL)
#define SLAB_SZ    (FD_WAVESTATE_STORE_MAX)
#define SUPPLY     (36UL)
#define COUNTER_A  (77UL)
#define COUNTER_B  (201UL)

/* Byte j of account i after data_reset, but for these words */
static uchar
data_at( ulong i,
         ulong j ) {
  return (uchar)( ( i==MINT ? 3UL : i==POOL ? 5UL : 7UL )*j );
}

static void
exec_txn( fd_runtime_t *      runtime,
          fd_bank_t *         bank,
          fd_txn_in_t const * txn_in,
          fd_txn_out_t *      txn_out ) {
  fd_runtime_prepare_and_execute_txn( runtime, bank, txn_in, txn_out );
  if( g_retry_guess && ( bank->bank_seq & GUESS_BANK_SEQ_BASE ) ) {
    FD_TEST( fd_exec_payer_tls );
    fd_exec_payer_tls->fault = 1;
    g_retry_guess = 0;
  }
  if( FD_UNLIKELY( g_see && txn_out->err.is_committable ) ) {
    fd_acc_t const * payer = txn_out->accounts.account[ FD_FEE_PAYER_TXN_IDX ];
    fd_exec_payer_see( payer );
    g_saw[ txn_in->index_in_slot ] = payer->prior_lamports;
  }
  if( FD_LIKELY( !g_op_on || !txn_out->err.is_committable || txn_out->err.txn_err ) ) return;
  for( ulong o=0UL; o<OP_MAX; o++ ) {
    data_op_t const * op = &g_op[ txn_in->index_in_slot ][ o ];
    if( !op->acct ) continue;
    fd_pubkey_t key = key_of( op->acct );
    ulong i = 0UL;
    while( i<txn_out->accounts.cnt && !fd_pubkey_eq( &txn_out->accounts.keys[ i ], &key ) ) i++;
    FD_TEST( i<txn_out->accounts.cnt && txn_out->accounts.is_writable[ i ] );
    fd_acc_t * acc = txn_out->accounts.account[ i ];
    if( op->put ) {
      fd_exec_payer_data_read_all( acc );
      txn_out->accounts.touched[ i ] = 1;
      fd_accdb_acc_own( acc );
      acc->data[ op->off ] = op->byte;
      continue;
    }
    if( op->resize ) {
      FD_TEST( op->resize<acc->data_len );
      fd_exec_payer_data_read_all( acc ); /* as fd_borrowed_account_set_data_length */
      txn_out->accounts.touched[ i ] = 1;
      acc->data_len = op->resize;
      continue;
    }
    if( op->assign ) {
      txn_out->accounts.touched[ i ] = 1;
      memset( acc->owner, op->assign, 32UL );
      continue;
    }
    if( op->touch ) {
      txn_out->accounts.touched[ i ] = 1;
      fd_accdb_acc_own_range( acc, op->off, 0UL );
      continue;
    }
    if( op->store ) {
      uchar v = op->byte;
      if( op->read_sz ) {
        fd_exec_payer_data_read_range( fd_exec_payer_tls, acc, op->read_off, op->read_sz );
        v = (uchar)( v+acc->data[ op->read_off+op->read_sz-1UL ] );
      }
      txn_out->accounts.touched[ i ] = 1;
      if( op->own ) fd_accdb_acc_own( acc );
      else          fd_accdb_acc_own_range( acc, op->off, op->store );
      for( ulong j=op->off; j<op->off+op->store; j++ ) acc->data[ j ] = op->same ? data_at( op->acct, j ) : v;
      continue;
    }
    ulong now = FD_LOAD( ulong, acc->data+op->off );
    ulong d   = (ulong)op->delta;
    fd_exec_payer_data_ask( acc, op->off, op->ask );
    if( op->delta>0L ) fd_exec_payer_data_ask( acc, op->off, 0UL-d );
    if( !op->no_rest ) fd_exec_payer_data_read_rest( acc );
    if( op->peek ) fd_exec_payer_data_read_range( fd_exec_payer_tls, acc, op->off+7UL, 1UL );
    if( !op->delta || now<op->ask || ( op->delta>0L && now+d<d ) ) continue;
    txn_out->accounts.touched[ i ] = 1;
    fd_accdb_acc_own( acc );
    fd_exec_payer_data_store( acc, op->off, now+d );
  }
}

static fd_pubkey_t
key_of( ulong i ) {
  fd_pubkey_t k; memset( &k, 0, sizeof(k) );
  k.ul[ 0 ] = 0x4242UL; k.ul[ 1 ] = i+1UL;
  if( i>=200UL ) fd_sha256_hash( &i, sizeof(ulong), k.uc ); /* no word in common with another: see conveyor_key_near */
  return k;
}

/* A transfer.  If loader is set it names the upgradeable loader as well,
   and it names the accounts more[0,more_cnt) and may write to them. */
static void
transfer_more( fd_txn_p_t *      out,
          fd_hash_t const * blockhash,
          ulong             from,
          ulong             to,
          ulong             lamports,
          int               loader,
          ulong const *     more,
          ulong             more_cnt ) {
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
  for( ulong i=0UL; i<more_cnt; i++ ) {
    fd_pubkey_t k = key_of( more[ i ] );
    FD_TEST( fd_txn_builder_instr_account_push( builder, &k, FD_TXN_ACCT_CAT_WRITABLE ) );
  }
  fd_txn_builder_instr_close( builder );
  memset( out, 0, sizeof(fd_txn_p_t) );
  FD_TEST( fd_txn_build_p( builder, out ) );
  fd_txn_builder_delete( builder );
}

static void
transfer( fd_txn_p_t *      out,
          fd_hash_t const * blockhash,
          ulong             from,
          ulong             to,
          ulong             lamports,
          int               loader ) {
  transfer_more( out, blockhash, from, to, lamports, loader, NULL, 0UL );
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

/* forget has early runs know nothing of who changes what: then nobody
   waits for another, and a planted conflict happens */
static void
forget( fd_exec_early_t * early ) {
  memset( early->wprob,  0, sizeof(early->wprob)  );
  memset( early->pwrote, 0, sizeof(early->pwrote) );
  for( ulong i=0UL; i<FD_EXEC_EARLY_BLOCK_MAX; i++ ) {
    if( early->block[ i ].bank_idx==ULONG_MAX ) continue;
    for( ulong j=0UL; j<early->block[ i ].txn_cnt; j++ ) early->block[ i ].know[ j ].has = 0UL;
  }
}

static ulong
reset( void ) {
  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  ulong root_idx = fd_svm_mini_reset( g_mini, params );
  for( ulong i=0UL; i<ACCTS; i++ ) { fd_pubkey_t k = key_of( i ); fd_svm_mini_add_lamports_rooted( g_mini, &k, FUNDS ); }
  g_mini->runtime->status_cache = NULL;
  for( ulong i=0UL; i<3UL; i++ ) if( g_early[ i ] ) {
    forget( g_early[ i ] );
    g_early[ i ]->brake = 0UL; /* one test does not hold back the next one */
    for( ulong t=0UL; t<2UL; t++ ) tile_shm( g_early[ i ], t )->took = tile_shm( g_early[ i ], t )->lost = 0UL;
    g_early[ i ]->took0 = g_early[ i ]->lost0 = g_early[ i ]->was_bad = 0UL;
  }
  return root_idx;
}

/* reset, but for what brake_next goes by */
static ulong
reset_keep_counts( void ) {
  fd_exec_early_t * early = g_early[ FD_EXEC_EARLY_ON ];
  ulong brake = early->brake, bad = early->was_bad, took0 = early->took0, lost0 = early->lost0, took[ 2 ], lost[ 2 ];
  for( ulong t=0UL; t<2UL; t++ ) { took[ t ] = tile_shm( early, t )->took; lost[ t ] = tile_shm( early, t )->lost; }
  ulong root = reset();
  for( ulong t=0UL; t<2UL; t++ ) { tile_shm( early, t )->took = took[ t ]; tile_shm( early, t )->lost = lost[ t ]; }
  early->brake = brake; early->was_bad = bad; early->took0 = took0; early->lost0 = lost0;
  return root;
}

/* The turn of transaction i, with or without early runs.  Returns
   whether an early result was taken. */
static int
turn_txn( fd_exec_early_tile_t * tile,
          fd_bank_t *            bank,
          fd_txn_p_t *           txn,
          ulong                  i ) {
  fd_txn_in_t in = { .txn = txn, .index_in_slot = i };
  int took = 0;
  g_out.err.is_committable = 1;
  if( tile ) took = fd_exec_early_execute( tile, g_mini->runtime, bank, &in, &g_out );
  else       exec_txn( g_mini->runtime, bank, &in, &g_out );
  FD_TEST( g_out.err.is_committable );
  fd_runtime_commit_txn( g_mini->runtime, bank, &in, &g_out );
  if( tile ) fd_exec_early_committed( tile, g_mini->runtime );
  return took;
}

static int
turn( fd_exec_early_tile_t * tile,
      fd_bank_t *            bank,
      ulong                  i ) {
  return turn_txn( tile, bank, &g_txn[ i ], i );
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
  transfer( &g_txn[ 1 ], &bh, 0UL, 2UL, FUNDS-10000UL, 0 ); /* just enough if tx 0 only pays its fee, and it does more */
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

/* One payer, whose transactions all look at its balance.  Those that
   fail only pay their fee, so each early run is given the balance that it
   finds at its turn, and holds.  Transaction 6 sends something away as
   well: the one behind it is wrong, and is made again once 6 is done, or
   if there is no time for that, at its turn. */
static void
test_payer_ahead( int mode,
                  int again ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ mode ];
  fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  fd_bank_t * ref  = bank_new( root, 2UL, &bh );
  for( ulong i=0UL; i<8UL; i++ ) {
    transfer( &g_txn[ i ], &bh, 0UL, 1UL+i%3UL, i==6UL ? 1000000UL : 100UL*FUNDS+i, 0 );
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], i==0UL || i==6UL ? -1 : 1 );
  }
  g_see = 1;
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  while( poll( H ) ) {}
  for( ulong i=1UL; i<8UL; i++ ) if( i!=6UL ) FD_TEST( g_saw[ i ]==FUNDS-5000UL*i );
  ulong again0 = H->metrics.again;
  for( ulong i=0UL; i<8UL; i++ ) {
    fd_exec_early_metrics_t const m0 = T->metrics;
    turn( T, bank, i );
    int want = i==0UL || i==6UL ? FD_EXEC_EARLY_TURN_NONE : i==7UL && !again ? FD_EXEC_EARLY_TURN_STALE_PAYER : FD_EXEC_EARLY_TURN_TAKEN;
    FD_TEST( T->metrics.turn[ want ]==m0.turn[ want ]+1UL );
    turn( NULL, ref, i );
    same_state( bank, ref );
    if( again || i<5UL ) while( poll( H ) ) {}
    FD_TEST( H->metrics.again==again0+(ulong)( again && i>=6UL ) ); /* a commit that was foreseen is no reason */
  }
  g_see = 0;
  fd_exec_early_close( early, bank->idx );
}

/* The same, with one that sends something away in the middle: it leaves
   an overlay, and those behind it have to count from there. */
static void
test_payer_ahead_overlay( int mode ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ mode ];
  fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  fd_bank_t * ref  = bank_new( root, 2UL, &bh );
  for( ulong i=0UL; i<6UL; i++ ) {
    transfer( &g_txn[ i ], &bh, 0UL, 1UL+i%3UL, i==2UL ? 1000000UL : 100UL*FUNDS+i, 0 );
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], 1 );
  }
  g_see = 1;
  ulong read0 = H->metrics.overlay_reads;
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  while( poll( H ) ) {}
  FD_TEST( H->metrics.overlay_reads>=read0+3UL );
  for( ulong i=0UL; i<6UL; i++ ) FD_TEST( g_saw[ i ]==FUNDS-5000UL*i-( i>2UL ? 1000000UL : 0UL ) );
  for( ulong i=0UL; i<6UL; i++ ) {
    ulong taken = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN ];
    turn( T, bank, i );
    FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN ]==taken+1UL );
    turn( NULL, ref, i );
    same_state( bank, ref );
  }
  g_see = 0;
  fd_exec_early_close( early, bank->idx );
}

/* The fee that early runs count on is the one that is paid */
static void
test_fee_ahead( void ) {
  ulong     root = reset();
  fd_hash_t bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  for( ulong i=0UL; i<8UL; i++ ) {
    fd_txn_builder_t builder[ 1 ];
    fd_pubkey_t a = key_of( 0UL ), b = key_of( 1UL );
    FD_TEST( fd_txn_builder_new( builder, 2UL ) );
    FD_TEST( fd_txn_builder_fee_payer_set( builder, &a ) );
    fd_txn_builder_blockhash_set( builder, &bh );
    uchar price[ 9 ] = { FD_COMPUTE_BUDGET_INSTR_DISC_SET_COMPUTE_UNIT_PRICE };
    uchar limit[ 5 ] = { FD_COMPUTE_BUDGET_INSTR_DISC_SET_COMPUTE_UNIT_LIMIT };
    FD_STORE( ulong, price+1, 1234567UL*i     );
    FD_STORE( uint,  limit+1, 1001U+(uint)i*300000U );
    if( i&1UL ) { FD_TEST( fd_txn_builder_instr_open( builder, &fd_solana_compute_budget_program_id, limit, 5UL ) ); fd_txn_builder_instr_close( builder ); }
    if( i&6UL ) { FD_TEST( fd_txn_builder_instr_open( builder, &fd_solana_compute_budget_program_id, price, 9UL ) ); fd_txn_builder_instr_close( builder ); }
    fd_system_program_instruction_t instr = { .discriminant = FD_SYSTEM_PROGRAM_INSTR_TRANSFER, .inner.transfer = 1000000UL };
    uchar data[ 16 ]; ulong data_sz = 0UL;
    FD_TEST( !fd_system_program_instruction_encode( &instr, data, sizeof(data), &data_sz ) );
    FD_TEST( fd_txn_builder_instr_open( builder, &fd_solana_system_program_id, data, data_sz ) );
    FD_TEST( fd_txn_builder_instr_account_push( builder, &a, FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER ) );
    FD_TEST( fd_txn_builder_instr_account_push( builder, &b, FD_TXN_ACCT_CAT_WRITABLE ) );
    fd_txn_builder_instr_close( builder );
    memset( &g_txn[ i ], 0, sizeof(fd_txn_p_t) );
    FD_TEST( fd_txn_build_p( builder, &g_txn[ i ] ) );
    fd_txn_builder_delete( builder );
    turn( NULL, bank, i );
    FD_TEST( hint_of( TXN( &g_txn[ i ] ), g_txn[ i ].payload ).fee==g_out.details.execution_fee+g_out.details.priority_fee );
  }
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
  early_now_t room_now[ 1 ];
  FD_TEST( result_holds( T, g_mini->runtime->accdb, bank->accdb_fork_id, b, r, 1, room_now, NULL )==FD_EXEC_EARLY_TURN_TAKEN ); /* the first one only paid its fee, which was foreseen */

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
  forget( early );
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
  forget( early );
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
  FD_TEST( !find_new_ex( H, early, b, 0UL , NULL, 0 ) && ENT_ST( b->ent[ 0 ].state )==ENT_RUN && ENT_TILE( b->ent[ 0 ].state )==1UL );
  FD_TEST( find_new_ex( H, early, b, 0UL , NULL, 0 )==ULONG_MAX );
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
  memset( H->look_ov, 0xA5, offsetof( early_out_t, bank_seq ) );
  FD_TEST( poll( H ) );
  FD_TEST( H->metrics.looked==looked0+1UL && ENT_ST( b->ent[ 2 ].state )==ENT_DONE );
  for( ulong j=0UL; j<offsetof( early_out_t, bank_seq ); j++ ) FD_TEST( H->look_ov[ j ]==0xA5 );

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

static void
data_put( ulong         i,
          uchar const * data,
          ulong         sz ) {
  fd_acc_t    acc[ 1 ] = {0};
  fd_pubkey_t k = key_of( i );
  memcpy( acc->pubkey, k.uc, 32UL );
  memset( acc->owner, 7, 32UL );
  acc->lamports = 100000000UL;
  acc->data     = (uchar *)data;
  acc->data_len = sz;
  fd_svm_mini_put_account_rooted( g_mini, acc );
}

static ulong
data_reset( ulong supply ) {
  ulong root = reset();
  uchar mint[ 82 ], pool[ 301 ];
  for( ulong i=0UL; i<sizeof(mint); i++ ) mint[ i ] = data_at( MINT, i );
  for( ulong i=0UL; i<sizeof(pool); i++ ) pool[ i ] = data_at( POOL, i );
  FD_STORE( ulong, mint+SUPPLY,    supply );
  FD_STORE( ulong, pool+COUNTER_A, 10UL );
  FD_STORE( ulong, pool+COUNTER_B, ULONG_MAX-1000UL );
  data_put( MINT, mint, sizeof(mint) );
  data_put( POOL, pool, sizeof(pool) );
  memset( g_op, 0, sizeof(g_op) );
  g_op_on = 1;
  return root;
}

/* All of an account that a block can change */
struct data_acct {
  ulong lamports;
  ulong data_len;
  int   executable;
  uchar owner[ 32 ];
  uchar data[ 512 ];
};
typedef struct data_acct data_acct_t;

static void
data_get( fd_bank_t const * bank,
          ulong             i,
          data_acct_t *     out ) {
  fd_pubkey_t k  = key_of( i );
  fd_acc_t    ro = fd_accdb_read_one( g_mini->runtime->accdb, bank->accdb_fork_id, k.uc );
  FD_TEST( ro.lamports && ro.data_len<=512UL );
  memset( out, 0, sizeof(data_acct_t) );
  out->lamports   = ro.lamports;
  out->data_len   = ro.data_len;
  out->executable = ro.executable;
  memcpy( out->owner, ro.owner, 32UL );
  memcpy( out->data,  ro.data,  ro.data_len );
  fd_accdb_unread_one( g_mini->runtime->accdb, &ro );
}

/* Returns the word at off of account i, which is the same in both */
static ulong
data_same( fd_bank_t const * a,
           fd_bank_t const * b,
           ulong             i,
           ulong             off ) {
  data_acct_t x[ 1 ], y[ 1 ];
  data_get( a, i, x );
  data_get( b, i, y );
  FD_TEST( x->lamports==y->lamports && x->data_len==y->data_len && x->executable==y->executable );
  FD_TEST( !memcmp( x->owner, y->owner, 32UL ) && !memcmp( x->data, y->data, x->data_len ) );
  FD_TEST( off+8UL<=x->data_len );
  return FD_LOAD( ulong, x->data+off );
}

/* Transaction 0 is not run early, so what it changes moves under all the
   others. */
static void
data_block( int                    mode,
            ulong                  supply,
            ulong                  cnt,
            fd_exec_early_tile_t * T,
            fd_bank_t **           out_bank,
            fd_bank_t **           out_ref,
            data_op_t const        ops[][ OP_MAX ] ) {
  ulong                  root  = data_reset( supply );
  fd_exec_early_t *      early = g_early[ mode ];
  fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  fd_bank_t * ref  = bank_new( root, 2UL, &bh );
  ulong const more[ 2 ] = { MINT, POOL };
  FD_TEST( cnt<=ACCTS );
  forget( early ); /* or they wait for transaction 0 */
  for( ulong i=0UL; i<cnt; i++ ) {
    memcpy( g_op[ i ], ops[ i ], sizeof(g_op[ i ]) );
    transfer_more( &g_txn[ i ], &bh, i, ACCTS+i, 1000000UL, 0, more, 2UL );
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], i ? 1 : -1 );
  }
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  while( poll( H ) ) {}
  for( ulong i=0UL; i<cnt; i++ ) {
    turn( T,    bank, i );
    turn( NULL, ref,  i );
    data_same( bank, ref, MINT, SUPPLY );
    data_same( bank, ref, POOL, COUNTER_A );
  }
  same_state( bank, ref );
  fd_exec_early_close( early, bank->idx );
  *out_bank = bank;
  *out_ref  = ref;
}

static void
test_data_rooms( int mode ) {
  fd_exec_early_tile_t * T = g_tile[ mode ][ 0 ];
  fd_bank_t * bank;
  fd_bank_t * ref;
  ulong const * moved = &T->metrics.data_moved_taken;
  ulong const * stale = &T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];

  /* Burns, mints and fees, all on the same two accounts */
  static data_op_t const all[ 6 ][ OP_MAX ] = {
    { { .acct=MINT, .off=SUPPLY, .ask=5UL,  .delta=-5L  }, { .acct=POOL, .off=COUNTER_A, .delta=100L } },
    { { .acct=MINT, .off=SUPPLY, .ask=30UL, .delta=-30L }, { .acct=POOL, .off=COUNTER_A, .delta=1L   } },
    { { .acct=MINT, .off=SUPPLY, .delta=700L            }, { .acct=POOL, .off=COUNTER_B, .delta=2L   }, { .acct=POOL, .off=COUNTER_A } },
    { { .acct=MINT, .off=SUPPLY, .ask=1UL,  .delta=-1L  }, { .acct=POOL, .off=COUNTER_A, .delta=3L   }, { .acct=POOL, .off=COUNTER_B, .ask=9UL, .delta=-9L } },
    { { .acct=POOL, .off=COUNTER_A, .delta=4L } },
    { { .acct=MINT, .off=SUPPLY } }, /* only names it */
  };
  ulong m0 = *moved, s0 = *stale, t0 = T->metrics.tier3_taken;
  data_block( mode, 1000UL, 6UL, T, &bank, &ref, all );
  FD_TEST( data_same( bank, ref, MINT, SUPPLY    )==1000UL-5UL-30UL+700UL-1UL );
  FD_TEST( data_same( bank, ref, POOL, COUNTER_A )==10UL+100UL+1UL+3UL+4UL );
  FD_TEST( data_same( bank, ref, POOL, COUNTER_B )==ULONG_MAX-1000UL+2UL-9UL );
  FD_TEST( *moved-m0==4UL && T->metrics.tier3_taken-t0==1UL && *stale==s0 ); /* to the last one it does not matter what moved */

  /* The first one leaves too little to burn, or too little room to mint */
  static data_op_t const low[ 3 ][ OP_MAX ] = {
    { { .acct=MINT, .off=SUPPLY, .ask=200UL, .delta=-200L } },
    { { .acct=MINT, .off=SUPPLY, .ask=900UL, .delta=-900L } }, /* had 1000 */
    { { .acct=MINT, .off=SUPPLY, .ask=50UL,  .delta=-50L  } },
  };
  m0 = *moved; s0 = *stale;
  data_block( mode, 1000UL, 3UL, T, &bank, &ref, low );
  FD_TEST( data_same( bank, ref, MINT, SUPPLY )==750UL );
  FD_TEST( *stale>s0 );
  static data_op_t const high[ 2 ][ OP_MAX ] = {
    { { .acct=MINT, .off=SUPPLY, .delta=200L } },
    { { .acct=MINT, .off=SUPPLY, .delta=900L } },
  };
  s0 = *stale;
  data_block( mode, ULONG_MAX-1000UL, 2UL, T, &bank, &ref, high );
  FD_TEST( data_same( bank, ref, MINT, SUPPLY )==ULONG_MAX-800UL );
  FD_TEST( *stale-s0==1UL );

  /* A byte next to the word is another one, or somebody saw the word */
  static data_op_t const byte[ 3 ][ OP_MAX ] = {
    { { .acct=MINT, .off=SUPPLY+8UL, .put=1, .byte=9 } },
    { { .acct=MINT, .off=SUPPLY, .ask=5UL, .delta=-5L } },
    { { .acct=POOL, .off=COUNTER_A, .delta=5L } }, /* names the mint, and does not look at it */
  };
  s0 = *stale;
  data_block( mode, 1000UL, 3UL, T, &bank, &ref, byte );
  FD_TEST( *stale-s0==1UL );
  static data_op_t const peek[ 2 ][ OP_MAX ] = {
    { { .acct=MINT, .off=SUPPLY, .delta=5L } },
    { { .acct=MINT, .off=SUPPLY, .delta=5L, .peek=1 } },
  };
  m0 = *moved; s0 = *stale;
  data_block( mode, 1000UL, 2UL, T, &bank, &ref, peek );
  FD_TEST( *moved==m0 && *stale-s0==1UL );
  /* A counter that it says nothing of is one it may have read */
  static data_op_t const two[ 2 ][ OP_MAX ] = {
    { { .acct=POOL, .off=COUNTER_A, .delta=100L } },
    { { .acct=POOL, .off=COUNTER_B, .delta=2L   } },
  };
  m0 = *moved; s0 = *stale;
  data_block( mode, 1000UL, 2UL, T, &bank, &ref, two );
  FD_TEST( *moved==m0 && *stale-s0==1UL );
  g_op_on = 0;
}

/* Random changes, with a random amount of early work between turns */
static void
test_data_random( fd_rng_t * rng,
                  int        mode ) {
  fd_exec_early_t *      early = g_early[ mode ];
  fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
  ulong moved = T->metrics.data_moved_taken, n = 0UL;
  for( ulong rep=0UL; rep<30UL; rep++ ) {
    ulong       root = data_reset( fd_rng_ulong_roll( rng, 2000UL ) );
    fd_hash_t   bh;
    fd_bank_t * bank = bank_new( root, 2UL, &bh );
    fd_bank_t * ref  = bank_new( root, 2UL, &bh );
    forget( early );
    static ulong const at[ 3 ][ 2 ] = { { MINT, SUPPLY }, { POOL, COUNTER_A }, { POOL, COUNTER_B } };
    for( ulong i=0UL; i<TXNS; i++ ) {
      for( ulong o=0UL; o<OP_MAX; o++ ) {
        data_op_t * op = &g_op[ i ][ o ];
        uint        k  = fd_rng_uint_roll( rng, 8U );
        if( k>=6U ) continue;
        op->acct = at[ k%3U ][ 0 ];
        op->off  = at[ k%3U ][ 1 ];
        op->ask  = fd_rng_ulong_roll( rng, 300UL );
        op->delta = fd_rng_uint_roll( rng, 2U ) ? (long)fd_rng_ulong_roll( rng, 300UL ) : -(long)op->ask;
        if( !fd_rng_uint_roll( rng, 60U ) ) { op->put = 1; op->off = fd_rng_ulong_roll( rng, 82UL ); op->byte = fd_rng_uchar( rng ); }
        op->peek = !fd_rng_uint_roll( rng, 40U );
      }
      ulong const more[ 2 ] = { MINT, POOL };
      transfer_more( &g_txn[ i ], &bh, i%ACCTS, ACCTS+i%ACCTS, 1000000UL+i, 0, more, 2UL );
    }
    ulong published = 0UL;
    fd_exec_early_open( early, bank->idx, bank->bank_seq );
    for( ulong i=0UL; i<TXNS; i++ ) {
      while( published<TXNS && ( published<=i || fd_rng_uint_roll( rng, 3U ) ) ) {
        fd_exec_early_publish( early, bank->idx, published, &g_txn[ published ], fd_rng_uint_roll( rng, 4U ) ? 1 : -1 );
        published++;
      }
      if( rep&1UL ) forget( early );
      for( ulong k=fd_rng_ulong_roll( rng, 6UL ); k; k-- ) poll( H );
      turn( T,    bank, i );
      turn( NULL, ref,  i );
      data_same( bank, ref, MINT, 0UL );
      data_same( bank, ref, POOL, 0UL );
      n++;
    }
    same_state( bank, ref );
    fd_exec_early_close( early, bank->idx );
  }
  g_op_on = 0;
  moved = T->metrics.data_moved_taken-moved;
  FD_LOG_NOTICE(( "mode %d: %lu of %lu transactions had an early result that held with other words in account data", mode, moved, n ));
  FD_TEST( mode==FD_EXEC_EARLY_SELF || moved>50UL );
}

/* Burn and TransferChecked of the deployed Token-2022, from its ELF file:
   transactions of unrelated owners on one mint, whose fees go to one
   account. */
static void
test_token22( int          mode,
              char const * path ) {
  FILE * f = fopen( path, "rb" );
  if( FD_UNLIKELY( !f ) ) FD_LOG_ERR(( "cannot read %s", path ));
  static uchar elf[ 4UL<<20 ];
  ulong elf_sz = fread( elf, 1UL, sizeof(elf), f );
  FD_TEST( elf_sz && elf_sz<sizeof(elf) && !fclose( f ) );

  fd_exec_early_t *      early = g_early[ mode ];
  fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
  fd_sha512_t _sha[ 1 ]; fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );
  fd_pubkey_t prog; FD_TEST( fd_base58_decode_32( "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", prog.uc ) );

  ulong              root      = reset();
  fd_bank_t *        root_bank = fd_svm_mini_bank( g_mini, root );
  fd_accdb_fork_id_t root_fk   = fd_svm_mini_fork_id( g_mini, root );
  fd_accdb_t *       accdb     = g_mini->runtime->accdb;
  put_acct( accdb, root_fk, root_bank, &prog, &fd_solana_bpf_loader_program_id, 10000000000UL, 1, elf, elf_sz );

  /* A mint with a supply of 1000000 and six decimals, eight
     owners with 1000 each, and one account that is paid. */
  fd_pubkey_t mint = key_of( 200UL ), vault = key_of( 201UL );
  uchar md[ 82 ] = {0};
  test_kp_t   who[ 8 ];
  for( ulong i=0UL; i<8UL; i++ ) make_kp( &who[ i ], "token22", (uint)i, sha );
  FD_STORE( uint, md, 1U ); memcpy( md+4UL, who[ 1 ].pub.uc, 32UL ); /* who may mint */
  FD_STORE( ulong, md+36UL, 1000000UL ); md[ 44 ] = 6U; md[ 45 ] = 1U;
  put_acct( accdb, root_fk, root_bank, &mint, &prog, 100000000UL, 0, md, sizeof(md) );
  fd_pubkey_t acct[ 9 ];
  for( ulong i=0UL; i<9UL; i++ ) {
    uchar ad[ 165 ] = {0};
    memcpy( ad, mint.uc, 32UL );
    memcpy( ad+32UL, i<8UL ? who[ i ].pub.uc : key_of( 202UL ).uc, 32UL );
    FD_STORE( ulong, ad+64UL, 1000UL );
    ad[ 108 ] = 1U;
    acct[ i ] = i<8UL ? key_of( 210UL+i ) : vault;
    put_acct( accdb, root_fk, root_bank, &acct[ i ], &prog, 100000000UL, 0, ad, sizeof(ad) );
    if( i<8UL ) put_acct( accdb, root_fk, root_bank, &who[ i ].pub, &fd_solana_system_program_id, FUNDS, 0, NULL, 0UL );
  }
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  fd_bank_t * ref  = bank_new( root, 2UL, &bh );
  forget( early );
  fd_exec_conveyor_set_token_fastpath( FD_EXEC_TOKEN_FASTPATH_ALL );
  fd_exec_conveyor_set_verify_token_fastpath( 1 );
  fd_exec_conveyor_stats_t st0[ 1 ], st1[ 1 ];
  fd_exec_conveyor_get_stats( st0 );
  for( ulong i=0UL; i<8UL; i++ ) {
    if( i&1UL ) { /* Burn */
      uchar data[ 9 ] = { 8U };
      FD_STORE( ulong, data+1UL, 10UL+i );
      fd_pubkey_t const keys[ 4 ] = { who[ i ].pub, acct[ i ], mint, prog };
      uchar const idxs[ 3 ] = { 1U, 2U, 0U };
      build_signed_legacy_txn( &g_txn[ i ], &who[ i ], 1U, 4U, keys, &bh, 3U, 3U, idxs, data, sizeof(data), sha );
    } else { /* TransferChecked */
      uchar data[ 10 ] = { 12U };
      FD_STORE( ulong, data+1UL, 100UL+i );
      data[ 9 ] = 6U;
      fd_pubkey_t const keys[ 5 ] = { who[ i ].pub, acct[ i ], vault, mint, prog };
      uchar const idxs[ 4 ] = { 1U, 3U, 2U, 0U };
      build_signed_legacy_txn( &g_txn[ i ], &who[ i ], 2U, 5U, keys, &bh, 4U, 4U, idxs, data, sizeof(data), sha );
    }
    /* Neither the first burn nor the first transfer is run early */
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], i<2UL ? -1 : 1 );
  }
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  while( poll( H ) ) {}
  ulong m0 = T->metrics.data_moved_taken;
  for( ulong i=0UL; i<8UL; i++ ) {
    turn( T,    bank, i ); FD_TEST( !g_out.err.txn_err );
    turn( NULL, ref,  i ); FD_TEST( !g_out.err.txn_err );
  }
  same_state( bank, ref );
  data_same( bank, ref, 200UL, 0UL );
  for( ulong i=0UL; i<8UL; i++ ) data_same( bank, ref, 210UL+i, 0UL );
  FD_TEST( data_same( bank, ref, 200UL, 36UL )==1000000UL-11UL-13UL-15UL-17UL );
  FD_TEST( data_same( bank, ref, 201UL, 64UL )==1000UL+100UL+102UL+104UL+106UL );
  fd_exec_conveyor_get_stats( st1 );
  FD_LOG_NOTICE(( "mode %d: Token-2022: %lu of 6 early results taken with another supply or amount, %lu instructions checked against the VM",
                  mode, T->metrics.data_moved_taken-m0, st1->token_fastpath_verified-st0->token_fastpath_verified ));
  FD_TEST( T->metrics.data_moved_taken-m0==6UL );
  FD_TEST( st1->token_fastpath_verified-st0->token_fastpath_verified>=16UL );
  fd_exec_early_close( early, bank->idx );

  /* Native MintTo (tag=7), MintToChecked (tag=14), Burn (tag=8), and
     BurnChecked (tag=15) on Token-2022 emit [least, most] data_rooms on
     mint supply @ 36 and token amount @ 64, so multi-ix MintTo+Burn /
     Burn+MintTo txns take early results under verify mode! */
  bank = bank_new( root, 2UL, &bh );
  ref  = bank_new( root, 2UL, &bh );
  forget( early );
  fd_exec_conveyor_get_stats( st0 );
  for( ulong i=0UL; i<3UL; i++ ) {
    ulong const w = i ? 1UL : 0UL;
    uchar burn[ 10 ] = { i==2UL ? 15U : 8U }, make[ 10 ] = { i==1UL ? 14U : 7U };
    FD_STORE( ulong, burn+1UL, 5UL+i ); burn[ 9 ] = 6U;
    FD_STORE( ulong, make+1UL, 50UL+i ); make[ 9 ] = 6U;
    fd_pubkey_t const keys[ 4 ] = { who[ w ].pub, acct[ w ], mint, prog };
    test_ix_t const b = { .prog_idx = 3U, .acct_cnt = 3U, .acct_idxs = { 1U, 2U, 0U }, .data = burn, .data_sz = i==2UL ? 10U : 9U };
    test_ix_t const m = { .prog_idx = 3U, .acct_cnt = 3U, .acct_idxs = { 2U, 1U, 0U }, .data = make, .data_sz = i==1UL ? 10U : 9U };
    test_ix_t const ixs[ 2 ] = { i==1UL ? m : b, i==1UL ? b : m };
    build_signed_legacy_txn_multi( &g_txn[ i ], &who[ w ], 1U, 4U, keys, &bh, ixs, i ? 2U : 1U, sha );
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], i ? 1 : -1 );
  }
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  while( poll( H ) ) {}
  m0 = T->metrics.data_moved_taken;
  ulong s0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];
  for( ulong i=0UL; i<3UL; i++ ) {
    turn( T,    bank, i ); FD_TEST( !g_out.err.txn_err );
    turn( NULL, ref,  i ); FD_TEST( !g_out.err.txn_err );
  }
  same_state( bank, ref );
  FD_TEST( data_same( bank, ref, 200UL, 36UL )==1000000UL-5UL-6UL-7UL+51UL+52UL );
  data_same( bank, ref, 211UL, 0UL );
  fd_exec_conveyor_get_stats( st1 );
  FD_TEST( T->metrics.data_moved_taken-m0==2UL && T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]==s0 );
  FD_TEST( st1->token_fastpath_verified-st0->token_fastpath_verified>=5UL );
  fd_exec_early_close( early, bank->idx );

  /* A VM-executed instruction touching mint (MintTo with extra 4th
     account so the native fastpath declines to the VM) reads the supply
     and could store anything there, so early results MUST go stale. */
  bank = bank_new( root, 2UL, &bh );
  ref  = bank_new( root, 2UL, &bh );
  forget( early );
  for( ulong i=0UL; i<3UL; i++ ) {
    ulong const w = i ? 1UL : 0UL;
    uchar burn[ 9 ] = { 8U }, make[ 9 ] = { 7U };
    FD_STORE( ulong, burn+1UL, 5UL+i );
    FD_STORE( ulong, make+1UL, 50UL+i );
    fd_pubkey_t const keys[ 5 ] = { who[ w ].pub, acct[ w ], mint, vault, prog };
    test_ix_t const b = { .prog_idx = 4U, .acct_cnt = 3U, .acct_idxs = { 1U, 2U, 0U }, .data = burn, .data_sz = sizeof(burn) };
    test_ix_t const m = { .prog_idx = 4U, .acct_cnt = 4U, .acct_idxs = { 2U, 1U, 0U, 3U }, .data = make, .data_sz = sizeof(make) };
    test_ix_t const ixs[ 2 ] = { i==1UL ? m : b, i==1UL ? b : m };
    build_signed_legacy_txn_multi( &g_txn[ i ], &who[ w ], 1U, 5U, keys, &bh, ixs, i ? 2U : 1U, sha );
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], i ? 1 : -1 );
  }
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  while( poll( H ) ) {}
  m0 = T->metrics.data_moved_taken;
  s0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];
  for( ulong i=0UL; i<3UL; i++ ) {
    turn( T,    bank, i ); FD_TEST( !g_out.err.txn_err );
    turn( NULL, ref,  i ); FD_TEST( !g_out.err.txn_err );
  }
  same_state( bank, ref );
  FD_TEST( data_same( bank, ref, 200UL, 36UL )==1000000UL-5UL-6UL-7UL+51UL+52UL );
  data_same( bank, ref, 211UL, 0UL );
  FD_TEST( T->metrics.data_moved_taken==m0 && T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]>s0 );
  fd_exec_early_close( early, bank->idx );

  fd_exec_conveyor_set_verify_token_fastpath( 0 );
  fd_exec_conveyor_set_token_fastpath( FD_EXEC_TOKEN_FASTPATH_OFF );
}

/* WaveState-attached zero-copy O(1) data_rooms: verifies chunk_exact==1,
   zero prior_data copies (seen_sz==0), Tier-3 validation of read-only
   ignored words (Mint supply @ 36), and O(1) fd_wavestate_read_words
   validation of mutated words (Mint supply @ 36, Token amount @ 64). */
static void
test_wavestate_data_rooms( int mode ) {
  fd_accdb_t * accdb;
  ulong        ws_sz = fd_wavestate_footprint( 4096UL, 256UL, 8UL );
  void *       ws_m  = aligned_alloc( fd_wavestate_align(), ws_sz );
  FD_TEST( ws_m );
  fd_wavestate_t * ws = fd_wavestate_join( fd_wavestate_new( ws_m, 4096UL, 256UL, 8UL, 12345UL ) );
  FD_TEST( ws );

  fd_exec_early_tile_t * T = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H = g_tile[ mode ][ 1 ];
  fd_exec_early_t *      early = g_early[ mode ];
  ulong root = data_reset( 1000UL );
  accdb = g_mini->runtime->accdb;
  uchar tok[ 165 ];
  for( ulong i=0UL; i<sizeof(tok); i++ ) tok[ i ] = (uchar)( 11UL*i );
  FD_STORE( ulong, tok+64UL, 5000UL );
  data_put( POOL, tok, sizeof(tok) ); /* 165 B aligned account @ offset 64 */

  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  fd_bank_t * ref  = bank_new( root, 2UL, &bh );
  fd_wavestate_attach( accdb, ws );
  fd_wavestate_follow( accdb, bank->accdb_fork_id, fd_svm_mini_fork_id( g_mini, root ) );

  /* Pre-fill MINT and POOL into WaveState so early runs stage them with
     WaveState names (chunk_exact == 1, seen_sz == 0). */
  fd_pubkey_t const k_mint = key_of( MINT ), k_pool = key_of( POOL );
  fd_wavestate_fill( accdb, fd_wavestate_make( ws, k_mint.uc, fd_wavestate_metrics( accdb ) ) );
  fd_wavestate_fill( accdb, fd_wavestate_make( ws, k_pool.uc, fd_wavestate_metrics( accdb ) ) );

  /* Put read-only ignored MINT @ 36 FIRST (i=1) and first writer SECOND
     (i=2) so both read MINT/POOL directly from WaveState (not overlay);
     i=3 chains onto i=2's overlay and exercises the non-exact fallback. */
  static data_op_t const ops[ 5 ][ OP_MAX ] = {
    { { .acct=MINT, .off=SUPPLY, .ask=10UL, .delta=-10L }, { .acct=POOL, .off=64UL, .delta=100L } },
    { { .acct=MINT, .off=SUPPLY                         } }, /* read-only ignored word -> Tier 3, 0 data_rooms! */
    { { .acct=MINT, .off=SUPPLY, .ask=20UL, .delta=-20L }, { .acct=POOL, .off=64UL, .delta=200L } },
    { { .acct=MINT, .off=SUPPLY, .delta=500L            }, { .acct=POOL, .off=64UL, .ask=50UL, .delta=-50L } },
    { { .acct=MINT, .off=SUPPLY+8UL, .put=1, .byte=0x77 } }, /* unrelated byte mutation -> invalidates cleanly */
  };
  ulong const more[ 2 ] = { MINT, POOL };
  forget( early );
  for( ulong i=0UL; i<4UL; i++ ) {
    memcpy( g_op[ i ], ops[ i ], sizeof(g_op[ i ]) );
    transfer_more( &g_txn[ i ], &bh, i, ACCTS+i, 1000000UL, 0, more, 2UL );
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], i ? 1 : -1 );
  }
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  while( poll( H ) ) {}

  /* Verify zero-copy: txn 1 (read-only ignored MINT @ 36) has
     data_room_cnt==0; txn 2 (WaveState-backed writer) has chunk_exact==1
     and seen_sz==0; txn 3 (overlay-backed writer) uses fallback. */
  for( ulong i=1UL; i<4UL; i++ ) {
    ulong word = FD_VOLATILE_CONST( early->block[ 0 ].ent[ i ].state );
    FD_TEST( ENT_ST( word )==ENT_DONE );
    early_tile_shm_t * shm = tile_shm( early, ENT_TILE( word ) );
    early_res_t * res = &shm->res[ ENT_ID( word )%RES_MAX ];
    early_out_t const * ro = (early_out_t const *)( shm->mem+res->off%RES_MEM_SZ );
    if( i==1UL ) {
      FD_TEST( ro->data_room_cnt==0U );
    } else if( i==2UL ) {
      FD_TEST( ro->data_room_cnt==2U );
      early_data_room_t const * dr = (early_data_room_t const *)( (uchar const *)ro+ro->data_room_off );
      FD_TEST( dr[ 0 ].chunk_exact==1U && dr[ 0 ].seen_off==0U && dr[ 0 ].non_room_chunks!=0UL );
      FD_TEST( dr[ 1 ].chunk_exact==1U && dr[ 1 ].seen_off==0U && dr[ 1 ].non_room_chunks!=0UL );
      /* Confirm seen_sz == 0: nonce_off directly follows data_room array */
      FD_TEST( ro->nonce_off==ro->data_room_off+ro->data_room_cnt*sizeof(early_data_room_t) );
    } else {
      FD_TEST( ro->data_room_cnt==2U );
    }
  }

  ulong m0  = T->metrics.data_moved_taken;
  ulong t30 = T->metrics.tier3_taken;
  ulong s0  = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];
  for( ulong i=0UL; i<4UL; i++ ) turn( T, bank, i );
  FD_TEST( T->metrics.data_moved_taken-m0==2UL );
  FD_TEST( T->metrics.tier3_taken-t30==1UL );
  FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]==s0 );
  fd_wavestate_settle( accdb, bank->accdb_fork_id );
  fd_wavestate_attach( accdb, NULL );
  for( ulong i=0UL; i<4UL; i++ ) turn( NULL, ref, i );
  same_state( bank, ref );
  FD_TEST( data_same( bank, ref, MINT, SUPPLY )==1000UL-10UL-20UL+500UL );
  FD_TEST( data_same( bank, ref, POOL, 64UL   )==5000UL+100UL+200UL-50UL );
  fd_exec_early_close( early, bank->idx );

  /* Second block: a non-room byte mutation (MINT @ SUPPLY+8 = 44, chunk
     bit 11) must invalidate BOTH read-only Tier-3 complement chunks
     (txn 1) AND chunk_exact==1 data_rooms (txn 2). */
  root = data_reset( 1000UL );
  accdb = g_mini->runtime->accdb;
  ws = fd_wavestate_join( fd_wavestate_new( ws_m, 4096UL, 256UL, 8UL, 12346UL ) );
  FD_TEST( ws );
  data_put( POOL, tok, sizeof(tok) );
  bank = bank_new( root, 2UL, &bh );
  ref  = bank_new( root, 2UL, &bh );
  fd_wavestate_attach( accdb, ws );
  fd_wavestate_follow( accdb, bank->accdb_fork_id, fd_svm_mini_fork_id( g_mini, root ) );
  fd_wavestate_fill( accdb, fd_wavestate_make( ws, k_mint.uc, fd_wavestate_metrics( accdb ) ) );
  fd_wavestate_fill( accdb, fd_wavestate_make( ws, k_pool.uc, fd_wavestate_metrics( accdb ) ) );
  forget( early );
  ulong const idx_map[ 3 ] = { 4UL, 1UL, 2UL };
  for( ulong i=0UL; i<3UL; i++ ) {
    memcpy( g_op[ i ], ops[ idx_map[ i ] ], sizeof(g_op[ i ]) );
    transfer_more( &g_txn[ i ], &bh, i, ACCTS+i, 1000000UL, 0, more, 2UL );
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], i ? 1 : -1 );
  }
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  while( poll( H ) ) {}
  m0  = T->metrics.data_moved_taken;
  t30 = T->metrics.tier3_taken;
  s0  = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];
  for( ulong i=0UL; i<3UL; i++ ) turn( T, bank, i );
  FD_TEST( T->metrics.data_moved_taken==m0 );
  FD_TEST( T->metrics.tier3_taken==t30 );
  FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]-s0==2UL );
  fd_wavestate_settle( accdb, bank->accdb_fork_id );
  fd_wavestate_attach( accdb, NULL );
  for( ulong i=0UL; i<3UL; i++ ) turn( NULL, ref, i );
  same_state( bank, ref );
  FD_TEST( data_same( bank, ref, MINT, SUPPLY )==1000UL-20UL );
  FD_TEST( data_same( bank, ref, POOL, 64UL   )==5000UL+200UL );
  fd_exec_early_close( early, bank->idx );
  free( ws_m );
  g_op_on = 0;
}

/* Reference iterator, one call to the selection kernel per chunk. */
static int
chunk_next( ulong   written_chunks,
            ulong   data_len,
            ulong * c,
            ulong * lo,
            ulong * hi ) {
  uint shift = fd_wavestate_chunk_shift( data_len );
  for( ; *c<64UL && ( *c<<shift )<data_len; ++*c ) {
    if( !trjitt_early_chunk_select( written_chunks, 1UL<<*c, 1UL, 0UL ) ) continue;
    *lo = *c<<shift;
    *hi = *c==63UL ? data_len : fd_ulong_min( *lo+( 1UL<<shift ), data_len );
    ++*c;
    return 1;
  }
  return 0;
}

static void
check_written_runs( ulong mask,
                    ulong len ) {
  uint  shift = fd_wavestate_chunk_shift( len );
  ulong bits  = mask;
  ulong lo, hi, end = 0UL, prev = 0UL;
  for( ulong c=0UL, a, b; chunk_next( mask, len, &c, &a, &b ); ) {
    if( !prev || a!=prev ) {
      FD_TEST( end==prev );
      FD_TEST( written_run_next( &bits, len, shift, &lo, &hi ) );
      FD_TEST( lo==a );
      end = hi;
    }
    FD_TEST( b<=end );
    prev = b;
  }
  FD_TEST( end==prev && !written_run_next( &bits, len, shift, &lo, &hi ) );
}

static void
test_written_runs( fd_rng_t * rng ) {
  ulong const lengths[] = { 0UL, 1UL, 253UL, 256UL, 257UL, 512UL, 513UL, 32767UL, 32768UL, (1UL<<30)+7UL };
  for( ulong i=0UL; i<sizeof(lengths)/sizeof(ulong); i++ ) {
    check_written_runs( 0UL,                  lengths[ i ] );
    check_written_runs( ~0UL,                 lengths[ i ] );
    check_written_runs( 1UL<<63,              lengths[ i ] );
    check_written_runs( 0xAAAAAAAAAAAAAAAAUL, lengths[ i ] );
  }
  for( ulong i=0UL; i<50000UL; i++ ) {
    ulong mask = fd_rng_ulong( rng );
    ulong len  = fd_rng_ulong_roll( rng, 1UL<<fd_rng_uint_roll( rng, 25U ) );
    check_written_runs( mask, len );
  }
}

static void
test_sparse_runs( void ) {
  static uchar data[ TRACK_SZ_MIN ], prior[ TRACK_SZ_MIN ];
  fd_acc_t acc[ 1 ] = {{ .lamports = 1UL, .data = data, .prior_data = prior }};
  ulong sz;
  uint  runs;
  acc->data_len = acc->prior_data_len = OVERLAY_ACCT_MAX_SZ;
  track_begin( acc );
  fd_accdb_acc_own_range( acc, 0UL, 1UL );
  FD_TEST( data_how( acc, &runs, &sz )==STORE_DATA_ALL && sz==acc->data_len && !runs );
  acc->data_len = acc->prior_data_len = TRACK_SZ_MIN-1UL;
  track_begin( acc );
  fd_accdb_acc_own_range( acc, 0UL, 1UL );
  FD_TEST( data_how( acc, &runs, &sz )==STORE_DATA_RUNS && sz==520UL && runs==1U );
  fd_accdb_acc_own_range( acc, 1024UL, 513UL );
  FD_TEST( data_how( acc, &runs, &sz )==STORE_DATA_RUNS && sz==1552UL && runs==2U );
  acc->data_len--;
  FD_TEST( data_how( acc, &runs, &sz )==STORE_DATA_ALL && sz==acc->data_len && !runs );
  acc->data_len++;
  fd_accdb_acc_own_range( acc, 0UL, acc->data_len );
  FD_TEST( data_how( acc, &runs, &sz )==STORE_DATA_ALL && sz==acc->data_len && !runs );
}

/* A block of transactions on MINT, POOL and SLAB, with WaveState */
struct chunk_env {
  void *           ws_mem;
  ulong            slab_sz;
  ulong            root;
  fd_bank_t *      bank;
  fd_bank_t *      ref;
};
typedef struct chunk_env chunk_env_t;

static void
chunk_begin( chunk_env_t *   env,
             int             mode,
             data_op_t const ops[][ OP_MAX ],
             ulong           cnt ) {
  forget( g_early[ mode ] );
  static ulong seed = 1UL;
  fd_exec_early_t * early = g_early[ mode ];
  static uchar slab[ SLAB_SZ ];
  for( ulong j=0UL; j<env->slab_sz; j++ ) slab[ j ] = data_at( SLAB, j );
  env->root = data_reset( 1000UL );
  data_put( SLAB, slab, env->slab_sz );
  fd_accdb_t *     accdb = g_mini->runtime->accdb;
  fd_wavestate_t * ws    = fd_wavestate_join( fd_wavestate_new( env->ws_mem, 4096UL, 256UL, 8UL, seed++ ) );
  FD_TEST( ws );
  fd_hash_t bh;
  env->bank = bank_new( env->root, 2UL, &bh );
  env->ref  = bank_new( env->root, 2UL, &bh );
  fd_wavestate_attach( accdb, ws );
  fd_wavestate_follow( accdb, env->bank->accdb_fork_id, fd_svm_mini_fork_id( g_mini, env->root ) );
  ulong const more[ 3 ] = { MINT, POOL, SLAB };
  for( ulong k=0UL; k<3UL; k++ ) {
    fd_pubkey_t key = key_of( more[ k ] );
    fd_wavestate_fill( accdb, fd_wavestate_make( ws, key.uc, fd_wavestate_metrics( accdb ) ) );
  }
  forget( early );
  for( ulong i=0UL; i<cnt; i++ ) {
    memcpy( g_op[ i ], ops[ i ], sizeof(g_op[ i ]) );
    transfer_more( &g_txn[ i ], &bh, i%ACCTS, ACCTS+i%ACCTS, 1000000UL+i, 0, more, 3UL );
  }
  fd_exec_early_open( early, env->bank->idx, env->bank->bank_seq );
}

/* What the block left, against the runtime alone */
static void
chunk_end( chunk_env_t * env,
           int           mode,
           ulong         cnt ) {
  fd_accdb_t * accdb = g_mini->runtime->accdb;
  fd_wavestate_settle( accdb, env->bank->accdb_fork_id );
  fd_wavestate_attach( accdb, NULL );
  for( ulong i=0UL; i<cnt; i++ ) turn( NULL, env->ref, i );
  same_state( env->bank, env->ref );
  data_same( env->bank, env->ref, MINT, 0UL );
  data_same( env->bank, env->ref, POOL, 0UL );
  static uchar x[ SLAB_SZ ];
  fd_pubkey_t key = key_of( SLAB );
  fd_acc_t    ro  = fd_accdb_read_one( accdb, env->bank->accdb_fork_id, key.uc );
  FD_TEST( ro.data_len==env->slab_sz );
  memcpy( x, ro.data, env->slab_sz );
  fd_accdb_unread_one( accdb, &ro );
  ro = fd_accdb_read_one( accdb, env->ref->accdb_fork_id, key.uc );
  FD_TEST( ro.data_len==env->slab_sz && !memcmp( x, ro.data, env->slab_sz ) );
  fd_accdb_unread_one( accdb, &ro );
  fd_exec_early_close( g_early[ mode ], env->bank->idx );
  g_op_on = 0;
}

/* Two transactions write to one account.  The second one ran before the
   first one's turn: whether its result holds depends on which chunks it
   read and stored to. */
static void
test_chunk_merge( int mode ) {
  /* Chunks have 4 bytes in MINT, 8 in POOL and 512 in SLAB, where stores
     are noted by 4096 bytes. */
  static struct { char const * name; int takes; data_op_t ops[ 2 ][ OP_MAX ]; } const c[] = {
    /* These leave the account as the run found it, and have to undo what
       the first transaction does */
    { "stores what was there", 0,
      { { { .acct=POOL, .off=64UL,  .store=8UL, .byte=0xA1 } },
        { { .acct=POOL, .off=64UL,  .store=8UL, .same=1 } } } },
    { "stores what was there, and does not say where", 0,
      { { { .acct=POOL, .off=64UL,  .store=8UL, .byte=0xA1 } },
        { { .acct=POOL, .off=64UL,  .store=8UL, .same=1, .own=1 } } } },
    { "disjoint", 1,
      { { { .acct=POOL, .off=64UL,  .store=8UL, .byte=0xA1 } },
        { { .acct=POOL, .off=192UL, .store=8UL, .byte=0xB2, .read_off=128UL, .read_sz=8UL } } } },
    { "disjoint, nothing read", 1,
      { { { .acct=POOL, .off=64UL,  .store=8UL, .byte=0xA1 } },
        { { .acct=POOL, .off=192UL, .store=8UL, .byte=0xB2 } } } },
    { "next to each other", 1,
      { { { .acct=MINT, .off=40UL,  .store=4UL, .byte=0xA1 } },
        { { .acct=MINT, .off=44UL,  .store=4UL, .byte=0xB2 } } } },
    { "the short last chunk", 1,
      { { { .acct=POOL, .off=296UL, .store=5UL, .byte=0xA1 } },
        { { .acct=POOL, .off=0UL,   .store=16UL, .byte=0xB2, .read_off=288UL, .read_sz=8UL } } } },
    { "large account", 1,
      { { { .acct=SLAB, .off=100UL,   .store=700UL, .byte=0xA1 } },
        { { .acct=SLAB, .off=20000UL, .store=9UL,   .byte=0xB2, .read_off=5000UL, .read_sz=100UL } } } },
    { "stores what was there, elsewhere", 1,
      { { { .acct=POOL, .off=64UL,  .store=8UL, .byte=0xA1 } },
        { { .acct=POOL, .off=240UL, .store=8UL, .same=1 } } } },
    { "stores what was there, and more", 1,
      { { { .acct=POOL, .off=64UL,  .store=8UL, .byte=0xA1 } },
        { { .acct=POOL, .off=240UL, .store=8UL, .same=1 }, { .acct=POOL, .off=256UL, .store=1UL, .byte=0xB2 } } } },
    { "a word that did not matter", 1,
      { { { .acct=POOL, .off=128UL, .store=8UL, .byte=0xA1 } },
        { { .acct=POOL, .off=128UL, .no_rest=1 }, { .acct=POOL, .off=192UL, .store=8UL, .byte=0xB2 } } } },
    { "same chunk", 0,
      { { { .acct=POOL, .off=64UL,  .store=8UL, .byte=0xA1 } },
        { { .acct=POOL, .off=64UL,  .store=8UL, .byte=0xB2 } } } },
    { "other bytes of one chunk", 0,
      { { { .acct=POOL, .off=65UL,  .store=1UL, .byte=0xA1 } },
        { { .acct=POOL, .off=66UL,  .store=1UL, .byte=0xB2 } } } },
    { "read", 0,
      { { { .acct=POOL, .off=64UL,  .store=8UL, .byte=0xA1 } },
        { { .acct=POOL, .off=192UL, .store=8UL, .byte=0xB2, .read_off=64UL, .read_sz=8UL } } } },
    { "read, and stores what was there elsewhere", 0,
      { { { .acct=POOL, .off=64UL,  .store=8UL, .byte=0xA1 } },
        { { .acct=POOL, .off=240UL, .store=8UL, .same=1, .read_off=64UL, .read_sz=8UL } } } },
    { "large account, stores noted as one", 0,
      { { { .acct=SLAB, .off=17000UL, .store=8UL, .byte=0xA1 } },
        { { .acct=SLAB, .off=20000UL, .store=8UL, .byte=0xB2 } } } },
    { "does not say where", 0,
      { { { .acct=POOL, .off=64UL,  .store=8UL, .byte=0xA1 } },
        { { .acct=POOL, .off=192UL, .store=8UL, .byte=0xB2, .own=1 } } } },
    /* There is as much as asked for only before the first one */
    { "a word that did matter", 0,
      { { { .acct=POOL, .off=COUNTER_A, .store=8UL, .byte=0 } },
        { { .acct=POOL, .off=COUNTER_A, .ask=5UL, .no_rest=1 }, { .acct=POOL, .off=240UL, .store=8UL, .byte=0xB2 } } } },
  };
  fd_exec_early_tile_t * T = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H = g_tile[ mode ][ 1 ];
  chunk_env_t env[ 1 ];
  FD_TEST( (env->ws_mem = aligned_alloc( fd_wavestate_align(), fd_wavestate_footprint( 4096UL, 256UL, 8UL ) )) );
  for( ulong k=0UL; k<sizeof(c)/sizeof(c[ 0 ]); k++ ) {
    env->slab_sz = SLAB_SZ;
    chunk_begin( env, mode, c[ k ].ops, 2UL );
    fd_exec_early_publish( g_early[ mode ], env->bank->idx, 0UL, &g_txn[ 0 ], -1 );
    fd_exec_early_publish( g_early[ mode ], env->bank->idx, 1UL, &g_txn[ 1 ],  1 );
    while( poll( H ) ) {}
    early_block_t * b = &g_early[ mode ]->block[ ( g_early[ mode ]->open&255UL )-1UL ];
    FD_TEST( ENT_ST( b->ent[ 1 ].state )==ENT_DONE );
    ulong stale  = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];
    ulong moved  = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ];
    ulong merged = T->metrics.merged_taken;
    turn( T, env->bank, 0UL );
    int took = turn( T, env->bank, 1UL );
    if( FD_UNLIKELY( T->metrics.merged_taken-merged!=(ulong)c[ k ].takes ) ) FD_LOG_ERR(( "mode %d: %s: expected takes %d", mode, c[ k ].name, c[ k ].takes ));
    FD_TEST( took==( c[ k ].takes && mode!=FD_EXEC_EARLY_VERIFY ) );
    FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ]-moved==(ulong)c[ k ].takes );
    FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE       ]-stale==(ulong)!c[ k ].takes );
    chunk_end( env, mode, 2UL );
  }

  /* One 512-byte run in a non-overlay account.  Preserve a concurrent
     write to its short final chunk, even in the same 4 KiB page. */
  static data_op_t const sparse[ 2 ][ OP_MAX ] = {
    { { .acct=SLAB, .off=28000UL, .store=1UL, .byte=0xA1 } },
    { { .acct=SLAB, .off=27000UL, .store=1UL, .byte=0xB2 } }
  };
  env->slab_sz = 28001UL;
  chunk_begin( env, mode, sparse, 2UL );
  fd_exec_early_publish( g_early[ mode ], env->bank->idx, 0UL, &g_txn[ 0 ], -1 );
  fd_exec_early_publish( g_early[ mode ], env->bank->idx, 1UL, &g_txn[ 1 ],  1 );
  ulong kept = H->metrics.kept_bytes;
  FD_TEST( poll( H ) && H->metrics.kept_bytes-kept==520UL );
  FD_TEST( H->bind.cnt && H->bind.acct[ 0 ].idx_in_txn>0 );
  for( uint s=0U; s<H->bind.cnt; s++ ) {
    fd_exec_spec_acct_t const * bnd = &H->bind.acct[ s ];
    FD_TEST( bnd->idx_in_txn>=0 && bnd->staged==&H->staged[ bnd->idx_in_txn ] );
    FD_TEST( bnd->staged->_own==H->own+(ulong)s*OWN_SZ );
  }
  ulong merged = T->metrics.merged_taken;
  turn( T, env->bank, 0UL );
  FD_TEST( turn( T, env->bank, 1UL )==( mode!=FD_EXEC_EARLY_VERIFY ) );
  FD_TEST( T->metrics.merged_taken==merged+1UL );
  chunk_end( env, mode, 2UL );
  free( env->ws_mem );
}

/* Lamports are sent to an account with data.  Its balance is in the
   result as a number, so the result holds only while nobody else changes
   that balance, and of its data only what the run stored may be put into
   an account that others wrote to since.  In each case transaction 0 has
   its turn after transaction 1 ran, and to[ i ] gets the lamports of
   transaction i. */
static void
test_lamports_and_data( int mode ) {
  static struct { char const * name; int takes; ulong to[ 2 ]; data_op_t ops[ 2 ][ OP_MAX ]; } const c[] = {
    { "its data was not looked at", 1, { ACCTS, POOL },
      { { { .acct=POOL, .off=64UL, .store=8UL, .byte=0xA1 } },
        { { 0 } } } },
    { "made its own, and nothing stored", 1, { ACCTS, SLAB },
      { { { .acct=SLAB, .off=64UL, .store=8UL, .byte=0xA1 } },
        { { .acct=SLAB, .off=640UL, .touch=1 } } } },
    { "made its own, nothing stored, another chunk read", 1, { ACCTS, SLAB },
      { { { .acct=SLAB, .off=64UL, .store=8UL, .byte=0xA1 } },
        { { .acct=SLAB, .off=640UL, .touch=1 }, { .acct=POOL, .off=192UL, .store=1UL, .byte=0xB2, .read_off=0UL, .read_sz=1UL } } } },
    { "made its own, nothing stored, that chunk read", 0, { ACCTS, SLAB },
      { { { .acct=SLAB, .off=64UL, .store=8UL, .byte=0xA1 } },
        { { .acct=SLAB, .off=640UL, .touch=1 }, { .acct=SLAB, .off=320UL, .store=1UL, .byte=0xB2, .read_off=70UL, .read_sz=1UL } } } },
    { "a word of it moved", 1, { ACCTS, POOL },
      { { { .acct=POOL, .off=COUNTER_A, .delta=3L } },
        { { .acct=POOL, .off=COUNTER_A, .ask=5UL, .delta=1L } } } },
    { "its balance changed under a word that moved", 0, { POOL, ACCTS+1UL },
      { { { 0 } },
        { { .acct=POOL, .off=COUNTER_A, .ask=5UL, .delta=1L } } } },
    { "its balance changed under a store", 0, { SLAB, ACCTS+1UL },
      { { { 0 } },
        { { .acct=SLAB, .off=320UL, .store=1UL, .byte=0xB2 } } } },
    { "two send it lamports", 0, { POOL, POOL },
      { { { 0 } },
        { { 0 } } } },
  };
  fd_exec_early_tile_t * T = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H = g_tile[ mode ][ 1 ];
  chunk_env_t env[ 1 ];
  FD_TEST( (env->ws_mem = aligned_alloc( fd_wavestate_align(), fd_wavestate_footprint( 4096UL, 256UL, 8UL ) )) );
  for( ulong k=0UL; k<sizeof(c)/sizeof(c[ 0 ]); k++ ) {
    env->slab_sz = 1000UL; /* chunks of 16 bytes, the smallest that a program's stores are noted by */
    chunk_begin( env, mode, c[ k ].ops, 2UL );
    fd_hash_t const * bh = fd_blockhash_queues_peek_last_hash( fd_bank_blockhash_queues( env->bank ), env->bank->blockhash_queues_fork_id );
    for( ulong i=0UL; i<2UL; i++ ) {
      ulong more[ 3 ], more_cnt = 0UL;
      for( ulong a=MINT; a<=SLAB; a++ ) if( a!=c[ k ].to[ i ] ) more[ more_cnt++ ] = a;
      transfer_more( &g_txn[ i ], bh, i, c[ k ].to[ i ], 1000000UL+i, 0, more, more_cnt );
    }
    fd_exec_early_publish( g_early[ mode ], env->bank->idx, 0UL, &g_txn[ 0 ], -1 );
    fd_exec_early_publish( g_early[ mode ], env->bank->idx, 1UL, &g_txn[ 1 ],  1 );
    while( poll( H ) ) {}
    early_block_t * b = &g_early[ mode ]->block[ ( g_early[ mode ]->open&255UL )-1UL ];
    FD_TEST( ENT_ST( b->ent[ 1 ].state )==ENT_DONE );
    ulong moved = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ];
    ulong stale = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE       ];
    turn( T, env->bank, 0UL );
    int took = turn( T, env->bank, 1UL );
    moved = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ]-moved;
    stale = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE       ]-stale;
    if( FD_UNLIKELY( moved!=(ulong)c[ k ].takes || stale!=(ulong)!c[ k ].takes ) ) FD_LOG_ERR(( "mode %d: %s: expected takes %d", mode, c[ k ].name, c[ k ].takes ));
    FD_TEST( took==( c[ k ].takes && mode!=FD_EXEC_EARLY_VERIFY ) );

    /* As chunk_end, with the name of the case and the balance of SLAB */
    fd_accdb_t * accdb = g_mini->runtime->accdb;
    fd_wavestate_settle( accdb, env->bank->accdb_fork_id );
    fd_wavestate_attach( accdb, NULL );
    for( ulong i=0UL; i<2UL; i++ ) turn( NULL, env->ref, i );
    fd_pubkey_t key = key_of( SLAB );
    static uchar x[ 1000 ];
    fd_acc_t ro = fd_accdb_read_one( accdb, env->bank->accdb_fork_id, key.uc );
    ulong    lamports = ro.lamports;
    FD_TEST( ro.data_len==sizeof(x) );
    memcpy( x, ro.data, sizeof(x) );
    fd_accdb_unread_one( accdb, &ro );
    ro = fd_accdb_read_one( accdb, env->ref->accdb_fork_id, key.uc );
    int same = ro.lamports==lamports && ro.data_len==sizeof(x) && !memcmp( x, ro.data, sizeof(x) );
    ulong at = 0UL; while( at<sizeof(x) && same==0 && x[ at ]==ro.data[ at ] ) at++;
    fd_accdb_unread_one( accdb, &ro );
    if( FD_UNLIKELY( !same ) ) FD_LOG_ERR(( "mode %d: %s: the account is not what the runtime alone leaves (first other byte %lu of %lu, balance %lu)", mode, c[ k ].name, at, sizeof(x), lamports ));
    same_state( env->bank, env->ref );
    data_same( env->bank, env->ref, MINT, 0UL );
    data_same( env->bank, env->ref, POOL, 0UL );
    fd_exec_early_close( g_early[ mode ], env->bank->idx );
    g_op_on = 0;
  }
  free( env->ws_mem );
}

/* An account is of another owner or length at the turn, or is there and
   was not, and the run did not look at its data.  Its result does not
   hold: the owner is in what it stores, the length in what the
   transaction costs, and a fee payer without lamports pays no fee. */
#define NOBODY (60UL)
static void
test_header( int mode ) {
  static struct { char const * name; ulong from1; ulong to0; data_op_t ops[ 2 ][ OP_MAX ]; } const c[] = {
    { "another owner", 1UL, ACCTS,
      { { { .acct=POOL, .assign=9 } },
        { { .acct=POOL, .off=192UL, .store=1UL, .byte=0xB2 } } } },
    { "shorter", 1UL, ACCTS,
      { { { .acct=POOL, .resize=300UL } },
        { { 0 } } } },
    { "shorter, and it stores elsewhere", 1UL, ACCTS,
      { { { .acct=SLAB, .resize=999UL } },
        { { .acct=SLAB, .off=320UL, .store=1UL, .byte=0xB2 } } } },
    { "a fee payer that was not there", NOBODY, NOBODY,
      { { { 0 } },
        { { 0 } } } },
  };
  fd_exec_early_tile_t * T = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H = g_tile[ mode ][ 1 ];
  chunk_env_t env[ 1 ];
  FD_TEST( (env->ws_mem = aligned_alloc( fd_wavestate_align(), fd_wavestate_footprint( 4096UL, 256UL, 8UL ) )) );
  for( ulong k=0UL; k<sizeof(c)/sizeof(c[ 0 ]); k++ ) {
    env->slab_sz = 1000UL;
    chunk_begin( env, mode, c[ k ].ops, 2UL );
    fd_hash_t const * bh = fd_blockhash_queues_peek_last_hash( fd_bank_blockhash_queues( env->bank ), env->bank->blockhash_queues_fork_id );
    ulong const more[ 3 ] = { MINT, POOL, SLAB };
    if( c[ k ].from1==NOBODY ) { /* such a transaction is in the block, and does nothing */
      env->bank->f.features.relax_fee_payer_constraint = 0UL;
      env->ref ->f.features.relax_fee_payer_constraint = 0UL;
    }
    transfer_more( &g_txn[ 0 ], bh, 0UL,           c[ k ].to0, 5000000UL, 0, more, 3UL );
    transfer_more( &g_txn[ 1 ], bh, c[ k ].from1, ACCTS+1UL,  1000001UL, 0, more, 3UL );
    fd_exec_early_publish( g_early[ mode ], env->bank->idx, 0UL, &g_txn[ 0 ], -1 );
    fd_exec_early_publish( g_early[ mode ], env->bank->idx, 1UL, &g_txn[ 1 ],  1 );
    while( poll( H ) ) {}
    early_block_t * b = &g_early[ mode ]->block[ ( g_early[ mode ]->open&255UL )-1UL ];
    int   kept  = ENT_ST( b->ent[ 1 ].state )==ENT_DONE;
    ulong taken = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN ]+T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ];
    FD_TEST( kept );
    turn( T, env->bank, 0UL );
    int took = turn( T, env->bank, 1UL );
    taken = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN ]+T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ]-taken;
    if( FD_UNLIKELY( took || taken ) ) FD_LOG_ERR(( "mode %d: %s: the early result was taken", mode, c[ k ].name ));

    fd_accdb_t * accdb = g_mini->runtime->accdb;
    fd_wavestate_settle( accdb, env->bank->accdb_fork_id );
    fd_wavestate_attach( accdb, NULL );
    for( ulong i=0UL; i<2UL; i++ ) turn( NULL, env->ref, i );
    same_state( env->bank, env->ref );
    FD_TEST( balance( env->bank, NOBODY )==balance( env->ref, NOBODY ) );
    data_same( env->bank, env->ref, MINT, 0UL );
    data_same( env->bank, env->ref, POOL, 0UL );
    fd_pubkey_t  key = key_of( SLAB );
    static uchar x_data[ 1000 ];
    fd_acc_t     x = fd_accdb_read_one( accdb, env->bank->accdb_fork_id, key.uc );
    FD_TEST( x.data_len<=sizeof(x_data) );
    memcpy( x_data, x.data, x.data_len );
    fd_accdb_unread_one( accdb, &x ); /* one at a time */
    fd_acc_t     y = fd_accdb_read_one( accdb, env->ref->accdb_fork_id, key.uc );
    int same = x.lamports==y.lamports && x.data_len==y.data_len && !memcmp( x.owner, y.owner, 32UL ) && !memcmp( x_data, y.data, y.data_len );
    fd_accdb_unread_one( accdb, &y );
    if( FD_UNLIKELY( !same ) ) FD_LOG_ERR(( "mode %d: %s: the account is not what the runtime alone leaves", mode, c[ k ].name ));
    fd_exec_early_close( g_early[ mode ], env->bank->idx );
    g_op_on = 0;
  }
  free( env->ws_mem );
}

/* Random transfers to accounts with and without data, between fee
   payers too, with random stores, questions and changes of words in the
   same accounts */
static void
test_lamports_random( fd_rng_t * rng,
                      int        mode ) {
  fd_exec_early_tile_t * T = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H = g_tile[ mode ][ 1 ];
  chunk_env_t env[ 1 ];
  FD_TEST( (env->ws_mem = aligned_alloc( fd_wavestate_align(), fd_wavestate_footprint( 4096UL, 256UL, 8UL ) )) );
  env->slab_sz = 1000UL;
  ulong moved = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ], stale = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ], n = 0UL;
  for( ulong rep=0UL; rep<200UL; rep++ ) {
    static data_op_t ops[ TXNS ][ OP_MAX ];
    memset( ops, 0, sizeof(ops) );
    ulong cnt = 24UL;
    for( ulong i=0UL; i<cnt; i++ ) {
      for( ulong o=0UL; o<2UL; o++ ) {
        data_op_t * op = &ops[ i ][ o ];
        uint        k  = fd_rng_uint_roll( rng, 4U );
        if( !k ) continue;
        op->acct = k==1U ? MINT : k==2U ? POOL : SLAB;
        ulong sz = k==1U ? 82UL : k==2U ? 301UL : env->slab_sz;
        uint  what = fd_rng_uint_roll( rng, 8U );
        if( what<3U ) { /* a word */
          op->off     = k==1U ? SUPPLY : k==2U ? ( fd_rng_uint_roll( rng, 2U ) ? COUNTER_A : COUNTER_B ) : 8UL*fd_rng_ulong_roll( rng, 100UL );
          op->ask     = fd_rng_uint_roll( rng, 2U ) ? 0UL : fd_rng_ulong_roll( rng, 20UL );
          op->delta   = fd_rng_uint_roll( rng, 3U ) ? (long)fd_rng_ulong_roll( rng, 7UL )-3L : 0L;
          op->no_rest = !fd_rng_uint_roll( rng, 3U );
          op->peek    = !fd_rng_uint_roll( rng, 8U );
          if( k==3U ) op->ask = 0UL, op->delta = op->delta<0L ? 0L : op->delta; /* random bytes: only up */
        } else if( what==3U ) {
          op->off   = fd_rng_ulong_roll( rng, sz );
          op->touch = 1;
        } else {
          op->off   = fd_rng_ulong_roll( rng, sz );
          op->store = 1UL+fd_rng_ulong_roll( rng, fd_ulong_min( sz-op->off, 12UL ) );
          op->byte  = fd_rng_uchar( rng );
          op->same  = !fd_rng_uint_roll( rng, 3U );
          op->own   = !fd_rng_uint_roll( rng, 12U );
          if( fd_rng_uint_roll( rng, 2U ) ) {
            op->read_off = fd_rng_ulong_roll( rng, sz );
            op->read_sz  = 1UL+fd_rng_ulong_roll( rng, fd_ulong_min( sz-op->read_off, 12UL ) );
          }
        }
      }
    }
    chunk_begin( env, mode, (data_op_t const (*)[ OP_MAX ])ops, cnt );
    fd_hash_t const * bh = fd_blockhash_queues_peek_last_hash( fd_bank_blockhash_queues( env->bank ), env->bank->blockhash_queues_fork_id );
    for( ulong i=0UL; i<cnt; i++ ) {
      uint  r  = fd_rng_uint_roll( rng, 8U );
      ulong to = r<3U ? ACCTS+i%ACCTS : r==3U ? ( i+1UL+fd_rng_ulong_roll( rng, ACCTS-1UL ) )%ACCTS : r==4U ? MINT : r==5U ? POOL : SLAB;
      ulong more[ 3 ], more_cnt = 0UL;
      for( ulong a=MINT; a<=SLAB; a++ ) if( a!=to ) more[ more_cnt++ ] = a;
      transfer_more( &g_txn[ i ], bh, i%ACCTS, to, 1000000UL+i, 0, more, more_cnt );
    }
    ulong published = 0UL;
    for( ulong i=0UL; i<cnt; i++ ) {
      while( published<cnt && ( published<=i || fd_rng_uint_roll( rng, 4U ) ) ) {
        fd_exec_early_publish( g_early[ mode ], env->bank->idx, published, &g_txn[ published ], fd_rng_uint_roll( rng, 3U ) ? 1 : -1 );
        published++;
      }
      if( rep&1UL ) forget( g_early[ mode ] );
      for( ulong k=fd_rng_ulong_roll( rng, 5UL ); k; k-- ) poll( H );
      turn( T, env->bank, i );
      n++;
    }
    fd_accdb_t * accdb = g_mini->runtime->accdb;
    fd_wavestate_settle( accdb, env->bank->accdb_fork_id );
    fd_wavestate_attach( accdb, NULL );
    for( ulong i=0UL; i<cnt; i++ ) turn( NULL, env->ref, i );
    same_state( env->bank, env->ref );
    data_same( env->bank, env->ref, MINT, 0UL );
    data_same( env->bank, env->ref, POOL, 0UL );
    fd_pubkey_t key = key_of( SLAB );
    static uchar x[ 1000 ];
    fd_acc_t ro = fd_accdb_read_one( accdb, env->bank->accdb_fork_id, key.uc );
    ulong    lamports = ro.lamports;
    FD_TEST( ro.data_len==sizeof(x) );
    memcpy( x, ro.data, sizeof(x) );
    fd_accdb_unread_one( accdb, &ro );
    ro = fd_accdb_read_one( accdb, env->ref->accdb_fork_id, key.uc );
    FD_TEST( ro.lamports==lamports && ro.data_len==sizeof(x) && !memcmp( x, ro.data, sizeof(x) ) );
    fd_accdb_unread_one( accdb, &ro );
    fd_exec_early_close( g_early[ mode ], env->bank->idx );
    g_op_on = 0;
  }
  free( env->ws_mem );
  moved = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ]-moved;
  stale = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE       ]-stale;
  FD_LOG_NOTICE(( "mode %d: of %lu transactions with lamports for accounts with data %lu had an early result that held after a change, and %lu one that was stale", mode, n, moved, stale ));
  FD_TEST( mode==FD_EXEC_EARLY_SELF || ( moved>50UL && stale>50UL ) );
}

/* A version 1 transaction names up to MAX_TX_ACCOUNT_LOCKS accounts, more
   than WaveState stages in one batch.  The one it stores to, and one that
   the transaction before it changes, are behind the first batch. */
static void
test_many_accounts( int mode ) {
  static data_op_t const ops[ 2 ][ OP_MAX ] = {
    { { .acct=POOL, .off=64UL,  .store=8UL, .byte=0xA1 } },
    { { .acct=POOL, .off=192UL, .store=8UL, .byte=0xB2, .read_off=128UL, .read_sz=8UL } }
  };
  fd_exec_early_tile_t * T = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H = g_tile[ mode ][ 1 ];
  chunk_env_t env[ 1 ];
  FD_TEST( (env->ws_mem = aligned_alloc( fd_wavestate_align(), fd_wavestate_footprint( 4096UL, 256UL, 8UL ) )) );
  ulong const cnts[] = { 64UL, 65UL, MAX_TX_ACCOUNT_LOCKS };
  for( ulong c=0UL; c<sizeof(cnts)/sizeof(ulong); c++ ) {
    ulong cnt = cnts[ c ];
    env->slab_sz = SLAB_SZ;
    chunk_begin( env, mode, ops, 2UL );
    env->bank->f.features.enable_tx_v1 = env->bank->f.features.increase_tx_v1_account_lock_limit_96 = 0UL;
    env->ref ->f.features.enable_tx_v1 = env->ref ->f.features.increase_tx_v1_account_lock_limit_96 = 0UL;

    /* Payer, who is paid, others that do not exist, POOL, the program */
    fd_txn_p_t * txn = &g_txn[ 1 ];
    uchar bh[ 32 ];
    memcpy( bh, g_txn[ 0 ].payload+TXN( &g_txn[ 0 ] )->recent_blockhash_off, 32UL );
    memset( txn, 0, sizeof(fd_txn_p_t) );
    uchar * p = txn->payload;
    ulong   i = 0UL;
    p[ i++ ] = (uchar)( 0x80U|FD_TXN_V1 );
    p[ i++ ] = 1U; /* signatures */
    p[ i++ ] = 0U;
    p[ i++ ] = 1U; /* read-only: the program */
    FD_STORE( uint, p+i, 15U );       i +=  4UL; /* fee, compute unit limit, loaded data limit */
    memcpy( p+i, bh, 32UL );          i += 32UL;
    p[ i++ ] = 1U; /* instructions */
    p[ i++ ] = (uchar)cnt;
    for( ulong j=0UL; j<cnt; j++ ) {
      fd_pubkey_t k = j==cnt-1UL ? fd_solana_system_program_id : key_of( j==0UL ? 1UL : j==1UL ? ACCTS+1UL : j==cnt-2UL ? POOL : 300UL+j );
      memcpy( p+i, k.uc, 32UL );      i += 32UL;
    }
    FD_STORE( ulong, p+i, 0UL );      i +=  8UL;
    FD_STORE( uint,  p+i, 10000U );   i +=  4UL;
    FD_STORE( uint,  p+i, 1U<<20 );   i +=  4UL;
    fd_system_program_instruction_t instr = { .discriminant = FD_SYSTEM_PROGRAM_INSTR_TRANSFER, .inner.transfer = 1000001UL };
    uchar data[ 16 ];
    ulong data_sz = 0UL;
    FD_TEST( !fd_system_program_instruction_encode( &instr, data, sizeof(data), &data_sz ) );
    p[ i++ ] = (uchar)( cnt-1UL );
    p[ i++ ] = 2U;
    FD_STORE( ushort, p+i, (ushort)data_sz ); i += 2UL;
    p[ i++ ] = 0U;
    p[ i++ ] = 1U;
    memcpy( p+i, data, data_sz );     i += data_sz+64UL; /* nobody looks at the signature */
    txn->payload_sz = (ushort)i;
    FD_TEST( fd_txn_parse( p, i, TXN( txn ), NULL )>0UL );

    fd_exec_early_publish( g_early[ mode ], env->bank->idx, 0UL, &g_txn[ 0 ], -1 );
    fd_exec_early_publish( g_early[ mode ], env->bank->idx, 1UL, txn,          1 );
    while( poll( H ) ) {}
    early_block_t * b = &g_early[ mode ]->block[ ( g_early[ mode ]->open&255UL )-1UL ];
    FD_TEST( ENT_ST( b->ent[ 1 ].state )==ENT_DONE );
    ulong merged = T->metrics.merged_taken;
    turn( T, env->bank, 0UL );
    int took = turn( T, env->bank, 1UL );
    FD_TEST( !g_out.err.txn_err && g_out.accounts.cnt==cnt && balance( env->bank, ACCTS+1UL )==1000001UL );
    /* The rest is not staged: that POOL changed has the last one run again */
    int merges = cnt-2UL<64UL;
    if( FD_UNLIKELY( T->metrics.merged_taken-merged!=(ulong)merges ) ) FD_LOG_ERR(( "mode %d: %lu accounts: expected merge %d", mode, cnt, merges ));
    FD_TEST( took==( merges && mode!=FD_EXEC_EARLY_VERIFY ) );
    chunk_end( env, mode, 2UL );
  }
  free( env->ws_mem );
}

/* Random stores to random places, some of what was there */
static void
test_chunk_random( fd_rng_t * rng,
                   int        mode ) {
  fd_exec_early_tile_t * T = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H = g_tile[ mode ][ 1 ];
  chunk_env_t env[ 1 ];
  FD_TEST( (env->ws_mem = aligned_alloc( fd_wavestate_align(), fd_wavestate_footprint( 4096UL, 256UL, 8UL ) )) );
  env->slab_sz = SLAB_SZ;
  ulong merged = T->metrics.merged_taken, stale = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ], n = 0UL;
  for( ulong rep=0UL; rep<80UL; rep++ ) {
    static data_op_t ops[ TXNS ][ OP_MAX ];
    memset( ops, 0, sizeof(ops) );
    ulong cnt = 24UL;
    for( ulong i=0UL; i<cnt; i++ ) {
      for( ulong o=0UL; o<2UL; o++ ) {
        data_op_t * op = &ops[ i ][ o ];
        uint        k  = fd_rng_uint_roll( rng, 4U );
        if( !k ) continue;
        op->acct = k==1U ? MINT : k==2U ? POOL : SLAB;
        ulong sz = k==1U ? 82UL : k==2U ? 301UL : SLAB_SZ;
        op->off   = fd_rng_ulong_roll( rng, sz );
        op->store = 1UL+fd_rng_ulong_roll( rng, fd_ulong_min( sz-op->off, 12UL ) );
        op->byte  = fd_rng_uchar( rng );
        op->same  = !fd_rng_uint_roll( rng, 3U );
        op->own   = !fd_rng_uint_roll( rng, 12U );
        if( fd_rng_uint_roll( rng, 2U ) ) {
          op->read_off = fd_rng_ulong_roll( rng, sz );
          op->read_sz  = 1UL+fd_rng_ulong_roll( rng, fd_ulong_min( sz-op->read_off, 12UL ) );
        }
      }
    }
    chunk_begin( env, mode, (data_op_t const (*)[ OP_MAX ])ops, cnt );
    ulong published = 0UL;
    for( ulong i=0UL; i<cnt; i++ ) {
      while( published<cnt && ( published<=i || fd_rng_uint_roll( rng, 4U ) ) ) {
        fd_exec_early_publish( g_early[ mode ], env->bank->idx, published, &g_txn[ published ], fd_rng_uint_roll( rng, 3U ) ? 1 : -1 );
        published++;
      }
      if( rep&1UL ) forget( g_early[ mode ] );
      for( ulong k=fd_rng_ulong_roll( rng, 5UL ); k; k-- ) poll( H );
      turn( T, env->bank, i );
      n++;
    }
    chunk_end( env, mode, cnt );
  }
  free( env->ws_mem );
  merged = T->metrics.merged_taken-merged;
  stale  = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]-stale;
  FD_LOG_NOTICE(( "mode %d: of %lu transactions %lu had an early result put into an account that others had written, and %lu one that was stale", mode, n, merged, stale ));
  FD_TEST( mode==FD_EXEC_EARLY_SELF || ( merged>20UL && stale>20UL ) );
}

/* A program that changes one word of an account of 8 KiB, as order books
   and tick arrays are: it adds to the u64 at off what is in the u64 at
   from, and add.  Runs in native code, which is shown the account chunk by
   chunk (fd_vm_trjitt.c). */
#define BOOK       (300UL)
#define BOOK_PROG  (301UL)
#define BOOK_SZ    (8192UL)

struct book_op { ulong off; ulong from; ulong add; };
typedef struct book_op book_op_t;

static uchar *
book_elf( ulong * elf_sz ) {
  static mini_sbpf_asm_t a[ 1 ];
  short const data  = 96;                             /* of the only account in the program's input */
  short const instr = (short)( 96UL+BOOK_SZ+10240UL+16UL ); /* after its rent epoch and the length of what comes here */
  memset( a, 0, sizeof(a) );
  masm_emit( a, FD_SBPF_OP_LDXDW,     2, 1, instr,                0 );
  masm_emit( a, FD_SBPF_OP_LDXDW,     3, 1, (short)( instr+8 ),   0 );
  masm_emit( a, FD_SBPF_OP_LDXDW,     4, 1, (short)( instr+16 ),  0 );
  masm_emit( a, FD_SBPF_OP_ADD64_REG, 2, 1, 0,                    0 );
  masm_emit( a, FD_SBPF_OP_ADD64_REG, 3, 1, 0,                    0 );
  masm_emit( a, FD_SBPF_OP_LDXDW,     5, 2, data,                 0 );
  masm_emit( a, FD_SBPF_OP_LDXDW,     0, 3, data,                 0 );
  masm_emit( a, FD_SBPF_OP_ADD64_REG, 5, 0, 0,                    0 );
  masm_emit( a, FD_SBPF_OP_ADD64_REG, 5, 4, 0,                    0 );
  masm_emit( a, FD_SBPF_OP_STXDW,     2, 5, data,                 0 );
  masm_emit( a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0,                    0 );
  masm_emit( a, FD_SBPF_OP_EXIT,      0, 0, 0,                    0 );
  return build_test_sbpf_elf( a, elf_sz );
}

static void
book_txn( fd_txn_p_t *      out,
          fd_hash_t const * blockhash,
          ulong             payer,
          book_op_t         op ) {
  fd_pubkey_t a = key_of( payer ), b = key_of( BOOK ), p = key_of( BOOK_PROG );
  fd_txn_builder_t builder[ 1 ];
  FD_TEST( fd_txn_builder_new( builder, 2UL ) );
  FD_TEST( fd_txn_builder_fee_payer_set( builder, &a ) );
  fd_txn_builder_blockhash_set( builder, blockhash );
  FD_TEST( fd_txn_builder_instr_open( builder, &p, (uchar const *)&op, sizeof(op) ) );
  FD_TEST( fd_txn_builder_instr_account_push( builder, &b, FD_TXN_ACCT_CAT_WRITABLE ) );
  fd_txn_builder_instr_close( builder );
  memset( out, 0, sizeof(fd_txn_p_t) );
  FD_TEST( fd_txn_build_p( builder, out ) );
  fd_txn_builder_delete( builder );
}

static void
book_get( fd_bank_t const * bank,
          uchar             out[ BOOK_SZ ] ) {
  fd_pubkey_t k  = key_of( BOOK );
  fd_acc_t    ro = fd_accdb_read_one( g_mini->runtime->accdb, bank->accdb_fork_id, k.uc );
  FD_TEST( ro.data_len==BOOK_SZ );
  memcpy( out, ro.data, BOOK_SZ );
  fd_accdb_unread_one( g_mini->runtime->accdb, &ro );
}

/* Runs cnt transactions.  All of them ran early before the first one had
   its turn, but for the first itself.  took says whose result was good,
   and dirty in which chunks the account then was not as the run saw it:
   each ran on what the one before it left, and none saw what the first
   one does. */
static void
book_block( int               mode,
            void *            ws_mem,
            uchar const *     elf,
            ulong             elf_sz,
            book_op_t const * op,
            ulong             cnt,
            int *             took,
            ulong *           dirty ) {
  static ulong seed = 1000UL;
  fd_exec_early_t *      early = g_early[ mode ];
  fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
  static uchar was[ BOOK_SZ ], book[ BOOK_SZ ], seen[ BOOK_SZ ], x[ BOOK_SZ ];
  for( ulong j=0UL; j<BOOK_SZ; j++ ) was[ j ] = (uchar)( 11UL*j+( j>>8 ) );
  ulong              root    = reset();
  fd_accdb_t *       accdb   = g_mini->runtime->accdb;
  fd_accdb_fork_id_t root_fk = fd_svm_mini_fork_id( g_mini, root );
  fd_pubkey_t key = key_of( BOOK ), prog = key_of( BOOK_PROG );
  put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &prog, &fd_solana_bpf_loader_program_id, 10000000000UL, 1, elf, elf_sz );
  put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &key,  &prog,                            10000000000UL, 0, was, BOOK_SZ );

  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  fd_bank_t * ref  = bank_new( root, 2UL, &bh );
  for( ulong i=0UL; i<cnt; i++ ) book_txn( &g_txn[ i ], &bh, i%ACCTS, op[ i ] );

  /* What the runtime makes of it alone */
  memcpy( book, was, BOOK_SZ );
  memcpy( seen, was, BOOK_SZ );
  for( ulong i=0UL; i<cnt; i++ ) {
    turn( NULL, ref, i ); FD_TEST( !g_out.err.txn_err );
    dirty[ i ] = 0UL;
    for( ulong j=0UL; j<BOOK_SZ; j++ ) dirty[ i ] |= (ulong)( seen[ j ]!=book[ j ] )<<( j>>7 );
    if( i ) FD_STORE( ulong, seen+op[ i ].off, FD_LOAD( ulong, seen+op[ i ].off )+FD_LOAD( ulong, seen+op[ i ].from )+op[ i ].add );
    FD_STORE( ulong, book+op[ i ].off, FD_LOAD( ulong, book+op[ i ].off )+FD_LOAD( ulong, book+op[ i ].from )+op[ i ].add );
  }
  book_get( ref, x ); FD_TEST( !memcmp( x, book, BOOK_SZ ) );

  /* A call that finds the compiler busy does not get the program compiled */
  fd_vm_trjitt_stats_t st0[ 1 ], st1[ 1 ];
  for( ulong k=0UL; ; k++ ) {
    FD_TEST( k<50UL );
    fd_txn_in_t in = { .txn = &g_txn[ 0 ] };
    fd_vm_trjitt_wait_idle( 60000UL );
    fd_vm_trjitt_get_stats( st0 );
    g_out.err.is_committable = 1;
    exec_txn( g_mini->runtime, bank, &in, &g_out );
    g_out.err.is_committable = 0;
    fd_runtime_cancel_txn( g_mini->runtime, bank, &in, &g_out );
    fd_vm_trjitt_get_stats( st1 );
    if( st1->native_calls!=st0->native_calls ) break;
  }

  fd_wavestate_t * ws = fd_wavestate_join( fd_wavestate_new( ws_mem, 4096UL, 256UL, 8UL, seed++ ) );
  FD_TEST( ws );
  fd_wavestate_attach( accdb, ws );
  fd_wavestate_follow( accdb, bank->accdb_fork_id, root_fk );
  fd_wavestate_fill( accdb, fd_wavestate_make( ws, key.uc, fd_wavestate_metrics( accdb ) ) );
  forget( early );
  for( ulong i=0UL; i<cnt; i++ ) fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], i ? 1 : -1 );
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  fd_vm_trjitt_get_stats( st0 );
  while( poll( H ) ) {}
  fd_vm_trjitt_get_stats( st1 );
  FD_TEST( st1->native_calls-st0->native_calls==cnt-1UL && st1->tier0_interp_calls==st0->tier0_interp_calls );
  early_block_t * b = block_query( early, bank->idx );
  for( ulong i=1UL; i<cnt; i++ ) FD_TEST( ENT_ST( b->ent[ i ].state )==ENT_DONE );
  for( ulong i=0UL; i<cnt; i++ ) {
    ulong moved = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ], stale = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ], merged = T->metrics.merged_taken;
    int   used  = turn( T, bank, i );
    FD_TEST( !g_out.err.txn_err );
    took[ i ] = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ]!=moved;
    if( !i ) continue;
    FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ]-moved+T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]-stale==1UL );
    FD_TEST( T->metrics.merged_taken-merged==(ulong)took[ i ] );
    FD_TEST( used==( took[ i ] && mode!=FD_EXEC_EARLY_VERIFY ) );
  }
  fd_wavestate_settle( accdb, bank->accdb_fork_id );
  fd_wavestate_attach( accdb, NULL );
  same_state( bank, ref );
  book_get( bank, x ); FD_TEST( !memcmp( x, book, BOOK_SZ ) );
  fd_exec_early_close( early, bank->idx );
}

static void
test_book( fd_rng_t * rng,
           int        mode ) {
  static struct { char const * name; int takes; book_op_t op[ 2 ]; } const c[] = {
    { "another chunk",                    1, { {  512UL,  512UL, 5UL }, { 6144UL, 6144UL, 7UL } } },
    { "another chunk, the other way",     1, { { 6144UL, 6144UL, 5UL }, {  512UL,  512UL, 7UL } } },
    { "the same word",                    0, { { 6144UL, 6144UL, 5UL }, { 6144UL, 6144UL, 7UL } } },
    { "the same chunk",                   0, { { 6152UL, 6152UL, 5UL }, { 6144UL, 6144UL, 7UL } } },
    { "a chunk that it read",             0, { {  512UL,  512UL, 5UL }, { 6144UL,  520UL, 7UL } } },
    { "read elsewhere",                   1, { {  512UL,  512UL, 5UL }, { 6144UL, 4096UL, 7UL } } },
    { "the chunk after its last word",    1, { { 6272UL, 6272UL, 5UL }, { 6264UL, 6264UL, 7UL } } },
    { "the chunk before its first word",  1, { { 6136UL, 6136UL, 5UL }, { 6144UL, 6144UL, 7UL } } },
    { "over the end of a chunk",          1, { {  512UL,  512UL, 5UL }, { 6268UL, 6268UL, 7UL } } },
    { "over the end of a chunk, into it", 0, { { 6272UL, 6272UL, 5UL }, { 6268UL, 6268UL, 7UL } } },
    { "the last chunk",                   1, { { 8056UL, 8056UL, 5UL }, { 8184UL, 8184UL, 7UL } } },
  };
  void * ws_mem = aligned_alloc( fd_wavestate_align(), fd_wavestate_footprint( 4096UL, 256UL, 8UL ) );
  FD_TEST( ws_mem && BOOK_SZ==8192UL && fd_wavestate_chunk_shift( BOOK_SZ )==7U );
  ulong   elf_sz;
  uchar * elf = book_elf( &elf_sz );
  int     took [ TXNS ];
  ulong   dirty[ TXNS ];
  for( ulong k=0UL; k<sizeof(c)/sizeof(c[ 0 ]); k++ ) {
    book_block( mode, ws_mem, elf, elf_sz, c[ k ].op, 2UL, took, dirty );
    if( FD_UNLIKELY( took[ 1 ]!=c[ k ].takes ) ) FD_LOG_ERR(( "mode %d: %s: expected takes %d", mode, c[ k ].name, c[ k ].takes ));
  }

  /* Blocks of them: a result is good exactly if the chunks it is about are
     as it saw them */
  ulong n = 0UL, good = 0UL;
  for( ulong rep=0UL; rep<20UL; rep++ ) {
    book_op_t op[ 24 ];
    for( ulong i=0UL; i<24UL; i++ ) {
      op[ i ].off  = fd_rng_ulong_roll( rng, BOOK_SZ-7UL );
      op[ i ].from = fd_rng_uint_roll( rng, 2U ) ? op[ i ].off : fd_rng_ulong_roll( rng, BOOK_SZ-7UL );
      op[ i ].add  = fd_rng_ulong( rng );
    }
    book_block( mode, ws_mem, elf, elf_sz, op, 24UL, took, dirty );
    for( ulong i=1UL; i<24UL; i++ ) {
      ulong stores = fd_wavestate_chunk_range_mask( op[ i ].off,  8UL, 7U );
      ulong loads  = fd_wavestate_chunk_range_mask( op[ i ].from, 8UL, 7U );
      if( FD_UNLIKELY( took[ i ]!=!( ( stores|loads )&dirty[ i ] ) ) ) FD_LOG_ERR(( "mode %d: block %lu, transaction %lu: took %d, stores %016lx loads %016lx dirty %016lx", mode, rep, i, took[ i ], stores, loads, dirty[ i ] ));
      good  += (ulong)took[ i ];
      n++;
    }
  }
  /* Selective LAZY_READ boundary & mutation-killing tests (lazy_min_shift == 13 -> 8192 B) */
  {
    /* Helper ELF builders:
       1. write_elf( off ): 1 writable account, adds 0x1234567 to u64 at [off].
       2. load_elf( src_sz, read_off ): 2 accounts (acct 0 = SRC load-only, acct 1 = DST 64 B writable),
          loads u64 at SRC[read_off], adds 1, stores to DST[0].  NEVER stores to SRC!
       3. combo_elf(): 3 accounts (acct 0 = SMALL 1024 B load-only at [0],
          acct 1 = LARGE 8192 B writable load+store at [6144], acct 2 = DST 64 B writable),
          stores SMALL[0] + (LARGE[6144] += 7) to DST[0]. */
    ulong const K_SRC   = BOOK;
    ulong const K_LARGE = BOOK+1UL;
    ulong const K_DST   = BOOK+2UL;
    ulong const P_WR    = BOOK_PROG+1UL;
    ulong const P_LD    = BOOK_PROG+2UL;
    ulong const P_COMBO = BOOK_PROG+3UL;

    /* Helper: warm native JIT for txn &g_txn[ti] until native_calls increases by >= need */
#   define WARM_NATIVE( bank_, ti_, need_ ) do {                               \
      fd_vm_trjitt_stats_t _s0[ 1 ], _s1[ 1 ];                                 \
      for( ulong _k=0UL; ; _k++ ) {                                            \
        FD_TEST( _k<50UL );                                                    \
        fd_txn_in_t _in = { .txn = &g_txn[ (ti_) ] };                          \
        fd_vm_trjitt_wait_idle( 60000UL );                                     \
        fd_vm_trjitt_get_stats( _s0 );                                         \
        g_out.err.is_committable = 1;                                          \
        exec_txn( g_mini->runtime, (bank_), &_in, &g_out );                    \
        FD_TEST( !g_out.err.txn_err );                                         \
        g_out.err.is_committable = 0;                                          \
        fd_runtime_cancel_txn( g_mini->runtime, (bank_), &_in, &g_out );       \
        fd_vm_trjitt_get_stats( _s1 );                                         \
        if( _s1->native_calls-_s0->native_calls>=(need_) ) break;              \
      }                                                                        \
    } while(0)

    /* Cases (a), (b), (d1): single SRC account (load-only in tx 1) + DST account (64 B).
       Tests:
         a1: 1,024 B READONLY,  tx0 writes [512] (same word)   -> STALE; unchanged -> TAKEN
         a2: 16,384 B READONLY, tx0 writes [512] (same word)   -> STALE; unchanged -> TAKEN
         b1: 1,024 B WRITABLE,  tx0 writes [512] (same word)   -> STALE; tx0 writes [0] (disjoint) -> STALE; unchanged -> TAKEN
         d1: 8,191 B WRITABLE,  tx0 writes [6144] (same word)  -> STALE; tx0 writes [512] (disjoint) -> STALE; unchanged -> TAKEN */
    struct {
      char const * name;
      ulong        src_sz;
      int          src_wr;    /* 0 = READONLY in tx1, 1 = WRITABLE in tx1 */
      ulong        read_off;
      ulong        wr_off;    /* ULONG_MAX = unchanged (tx0 unrelated transfer) */
      int          want_take; /* 1 = TAKEN, 0 = STALE */
    } const lr_cases[] = {
      { "ro 1024B changed",       1024UL,  0,  512UL,  512UL,     0 },
      { "ro 1024B unchanged",     1024UL,  0,  512UL,  ULONG_MAX, 1 },
      { "ro 16384B changed",      16384UL, 0,  512UL,  512UL,     0 },
      { "ro 16384B unchanged",    16384UL, 0,  512UL,  ULONG_MAX, 1 },
      { "wr 1024B same word",     1024UL,  1,  512UL,  512UL,     0 },
      { "wr 1024B disjoint",      1024UL,  1,  512UL,    0UL,     0 },
      { "wr 1024B unchanged",     1024UL,  1,  512UL,  ULONG_MAX, 1 },
      { "wr 8191B same word",     8191UL,  1, 6144UL, 6144UL,     0 },
      { "wr 8191B disjoint",      8191UL,  1, 6144UL,  512UL,     0 },
      { "wr 8191B unchanged",     8191UL,  1, 6144UL,  ULONG_MAX, 1 },
    };
    static ulong lr_seed = 90000UL;
    static uchar src_buf[ 16384UL ];
    static uchar dst_init[ 64UL ];
    memset( dst_init, 0, sizeof(dst_init) );
    for( ulong c_i=0UL; c_i<sizeof(lr_cases)/sizeof(lr_cases[ 0 ]); c_i++ ) {
      ulong const sz = lr_cases[ c_i ].src_sz;
      for( ulong j=0UL; j<sz; j++ ) src_buf[ j ] = (uchar)( 19UL*j + c_i + 5UL );
      ulong              root    = reset();
      fd_accdb_t *       accdb   = g_mini->runtime->accdb;
      fd_accdb_fork_id_t root_fk = fd_svm_mini_fork_id( g_mini, root );
      fd_pubkey_t ksrc = key_of( K_SRC ), kdst = key_of( K_DST );
      fd_pubkey_t pwr  = key_of( P_WR + 10UL + c_i*4UL ), pld = key_of( P_LD + 10UL + c_i*4UL );
      static mini_sbpf_asm_t a_ld[ 1 ], a_wr[ 1 ];
      ulong dst_off = 96UL + fd_ulong_align_up( sz, 8UL ) + 10336UL;
      FD_TEST( dst_off <= 32700UL );
      /* a_ld: loads u64 at SRC[read_off], adds 1, stores to DST[0].  NEVER stores to SRC! */
      memset( a_ld, 0, sizeof(a_ld) );
      masm_emit( a_ld, FD_SBPF_OP_LDXDW,     2, 1, (short)( 96UL+lr_cases[ c_i ].read_off ), 0 );
      masm_emit( a_ld, FD_SBPF_OP_ADD64_IMM, 2, 0, 0,                                        1 );
      masm_emit( a_ld, FD_SBPF_OP_STXDW,     1, 2, (short)dst_off,                           0 );
      masm_emit( a_ld, FD_SBPF_OP_MOV64_IMM, 0, 0, 0,                                        0 );
      masm_emit( a_ld, FD_SBPF_OP_EXIT,      0, 0, 0,                                        0 );
      ulong ld_sz = 0UL;
      uchar * ld_elf = build_test_sbpf_elf( a_ld, &ld_sz );
      FD_TEST( ld_elf && ld_sz );

      /* An account is only writable for the program that owns it.  So with
         src_wr one program owns both and does both: with one account
         (tx 0) it stores to SRC, with two (tx 1) it only loads from it.
         Else tx 0 runs a program of its own, which owns SRC. */
      ulong wr_sz = 0UL;
      uchar * wr_elf = NULL;
      if( lr_cases[ c_i ].src_wr ) {
        memset( a_ld, 0, sizeof(a_ld) );
        /* pc 0: r2 = *(u64*)(r1 + 0) (num_accounts) */
        masm_emit( a_ld, FD_SBPF_OP_LDXDW,     2, 1, 0, 0 );
        /* pc 1: if r2 == 1 goto pc 6 (off = +4) */
        masm_emit( a_ld, FD_SBPF_OP_JEQ_IMM,   2, 0, 4, 1 );
        /* pc 2..5: load-only path (2 accounts: SRC [WR], DST [WR]) */
        masm_emit( a_ld, FD_SBPF_OP_LDXDW,     3, 1, (short)( 96UL+lr_cases[ c_i ].read_off ), 0 );
        masm_emit( a_ld, FD_SBPF_OP_ADD64_IMM, 3, 0, 0,                                        1 );
        masm_emit( a_ld, FD_SBPF_OP_STXDW,     1, 3, (short)dst_off,                           0 );
        masm_emit( a_ld, FD_SBPF_OP_JA,        0, 0, 3,                                        0 ); /* -> pc 9 (MOV0+EXIT) */
        /* pc 6..8: write path (1 account: SRC [WR]) */
        ulong woff = lr_cases[ c_i ].wr_off==ULONG_MAX ? 0UL : lr_cases[ c_i ].wr_off;
        masm_emit( a_ld, FD_SBPF_OP_LDXDW,     3, 1, (short)( 96UL+woff ), 0 );
        masm_emit( a_ld, FD_SBPF_OP_ADD64_IMM, 3, 0, 0,                    0x1234567 );
        masm_emit( a_ld, FD_SBPF_OP_STXDW,     1, 3, (short)( 96UL+woff ), 0 );
        /* pc 9..10: exit 0 */
        masm_emit( a_ld, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0 );
        masm_emit( a_ld, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );
        free( ld_elf );
        ld_elf = build_test_sbpf_elf( a_ld, &ld_sz );
        FD_TEST( ld_elf && ld_sz );
        put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &pld,  &fd_solana_bpf_loader_program_id, 10000000000UL, 1, ld_elf,   ld_sz );
        put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &ksrc, &pld,                             10000000000UL, 0, src_buf,  sz );
        put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &kdst, &pld,                             10000000000UL, 0, dst_init, 64UL );
      } else {
        ulong woff = lr_cases[ c_i ].wr_off==ULONG_MAX ? 0UL : lr_cases[ c_i ].wr_off;
        memset( a_wr, 0, sizeof(a_wr) );
        masm_emit( a_wr, FD_SBPF_OP_LDXDW,     2, 1, (short)( 96UL+woff ), 0 );
        masm_emit( a_wr, FD_SBPF_OP_ADD64_IMM, 2, 0, 0,                    0x1234567 );
        masm_emit( a_wr, FD_SBPF_OP_STXDW,     1, 2, (short)( 96UL+woff ), 0 );
        masm_emit( a_wr, FD_SBPF_OP_MOV64_IMM, 0, 0, 0,                    0 );
        masm_emit( a_wr, FD_SBPF_OP_EXIT,      0, 0, 0,                    0 );
        wr_elf = build_test_sbpf_elf( a_wr, &wr_sz );
        FD_TEST( wr_elf && wr_sz );
        put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &pwr,  &fd_solana_bpf_loader_program_id, 10000000000UL, 1, wr_elf,   wr_sz );
        put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &pld,  &fd_solana_bpf_loader_program_id, 10000000000UL, 1, ld_elf,   ld_sz );
        put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &ksrc, &pwr,                             10000000000UL, 0, src_buf,  sz );
        put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &kdst, &pld,                             10000000000UL, 0, dst_init, 64UL );
      }

      fd_hash_t   bh;
      fd_bank_t * bank = bank_new( root, 2UL, &bh );
      fd_bank_t * ref  = bank_new( root, 2UL, &bh );
      /* tx 0: either mutate SRC or unrelated transfer */
      if( lr_cases[ c_i ].wr_off==ULONG_MAX ) {
        transfer( &g_txn[ 0 ], &bh, 2UL, 3UL, 1000000UL, 0 );
      } else {
        fd_pubkey_t p0 = key_of( 0UL );
        fd_pubkey_t const * wprog = lr_cases[ c_i ].src_wr ? &pld : &pwr;
        fd_txn_builder_t bld[ 1 ];
        FD_TEST( fd_txn_builder_new( bld, 1UL ) );
        FD_TEST( fd_txn_builder_fee_payer_set( bld, &p0 ) );
        fd_txn_builder_blockhash_set( bld, &bh );
        FD_TEST( fd_txn_builder_instr_open( bld, wprog, NULL, 0UL ) );
        FD_TEST( fd_txn_builder_instr_account_push( bld, &ksrc, FD_TXN_ACCT_CAT_WRITABLE ) );
        fd_txn_builder_instr_close( bld );
        memset( &g_txn[ 0 ], 0, sizeof(fd_txn_p_t) );
        FD_TEST( fd_txn_build_p( bld, &g_txn[ 0 ] ) );
        fd_txn_builder_delete( bld );
      }
      /* tx 1: load-only SRC -> DST via P_LD */
      {
        fd_pubkey_t p1 = key_of( 1UL );
        fd_txn_builder_t bld[ 1 ];
        FD_TEST( fd_txn_builder_new( bld, 1UL ) );
        FD_TEST( fd_txn_builder_fee_payer_set( bld, &p1 ) );
        fd_txn_builder_blockhash_set( bld, &bh );
        FD_TEST( fd_txn_builder_instr_open( bld, &pld, NULL, 0UL ) );
        FD_TEST( fd_txn_builder_instr_account_push( bld, &ksrc, lr_cases[ c_i ].src_wr ? FD_TXN_ACCT_CAT_WRITABLE : FD_TXN_ACCT_CAT_READONLY ) );
        FD_TEST( fd_txn_builder_instr_account_push( bld, &kdst, FD_TXN_ACCT_CAT_WRITABLE ) );
        fd_txn_builder_instr_close( bld );
        memset( &g_txn[ 1 ], 0, sizeof(fd_txn_p_t) );
        FD_TEST( fd_txn_build_p( bld, &g_txn[ 1 ] ) );
        fd_txn_builder_delete( bld );
      }
      WARM_NATIVE( bank, 1UL, 1UL );

      fd_wavestate_t * ws = fd_wavestate_join( fd_wavestate_new( ws_mem, 4096UL, 256UL, 8UL, lr_seed++ ) );
      FD_TEST( ws );
      fd_wavestate_attach( accdb, ws );
      fd_wavestate_follow( accdb, bank->accdb_fork_id, root_fk );
      fd_wavestate_fill( accdb, fd_wavestate_make( ws, ksrc.uc, fd_wavestate_metrics( accdb ) ) );

      fd_exec_early_t *      early = g_early[ mode ];
      fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
      fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
      forget( early );
      fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ], -1 );
      fd_exec_early_publish( early, bank->idx, 1UL, &g_txn[ 1 ],  1 );
      fd_exec_early_open( early, bank->idx, bank->bank_seq );
      fd_vm_trjitt_stats_t s0[ 1 ], s1[ 1 ];
      fd_vm_trjitt_get_stats( s0 );
      while( poll( H ) ) {}
      fd_vm_trjitt_get_stats( s1 );
      FD_TEST( s1->native_calls-s0->native_calls==1UL && s1->tier0_interp_calls==s0->tier0_interp_calls );
      ulong stale0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];
      ulong taken0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN ];
      turn( T, bank, 0UL ); FD_TEST( !g_out.err.txn_err );
      turn( NULL, ref, 0UL ); FD_TEST( !g_out.err.txn_err );
      int used = turn( T, bank, 1UL ); FD_TEST( !g_out.err.txn_err );
      turn( NULL, ref, 1UL ); FD_TEST( !g_out.err.txn_err );
      if( lr_cases[ c_i ].want_take ) {
        FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN ]==taken0+1UL );
        FD_TEST( used==( mode!=FD_EXEC_EARLY_VERIFY ) );
      } else {
        if( FD_UNLIKELY( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]!=stale0+1UL ) ) {
          FD_LOG_ERR(( "mode %d: lazy_read case '%s' NOT refused as STALE!", mode, lr_cases[ c_i ].name ));
        }
        FD_TEST( !used );
      }
      fd_wavestate_settle( accdb, bank->accdb_fork_id );
      fd_wavestate_attach( accdb, NULL );
      same_state( bank, ref );
      uchar dgot[ 64 ], dref[ 64 ];
      fd_acc_t ro = fd_accdb_read_one( accdb, bank->accdb_fork_id, kdst.uc );
      FD_TEST( ro.data_len==64UL ); memcpy( dgot, ro.data, 64UL ); fd_accdb_unread_one( accdb, &ro );
      ro = fd_accdb_read_one( accdb, ref->accdb_fork_id, kdst.uc );
      FD_TEST( ro.data_len==64UL ); memcpy( dref, ro.data, 64UL ); fd_accdb_unread_one( accdb, &ro );
      FD_TEST( !memcmp( dgot, dref, 64UL ) );
      fd_exec_early_close( early, bank->idx );
      free( ld_elf );
      if( wr_elf ) free( wr_elf );
    }

    /* Case (c): small 1,024 B load-only account BESIDE large 8,192 B writable
       chunk-watched account (so lazy_read stays 1!).
       Tests BOTH small-writable AND small-readonly:
         c1: small WR, tx0 writes SMALL[512] (disjoint) -> STALE (proves SMALL is read_all, not LAZY_READ!)
         c2: small WR, tx0 writes SMALL[0]   (same)     -> STALE
         c3: small WR, tx0 writes LARGE[512] (disjoint) -> TAKEN_MOVED (proves lazy_read==1 works on LARGE!)
         c4: small WR, tx0 writes LARGE[6144](overlap)  -> STALE
         c5: small RO, tx0 writes SMALL[512] (disjoint) -> STALE
         c6: small RO, tx0 writes SMALL[0]   (same)     -> STALE
         c7: small RO, tx0 writes LARGE[512] (disjoint) -> TAKEN_MOVED */
    struct {
      char const * name;
      int          small_wr;
      int          hit_large; /* 0 = tx0 mutates SMALL, 1 = tx0 mutates LARGE */
      ulong        wr_off;
      int          want_moved;
    } const combo_cases[] = {
      { "combo small_wr mut small disjoint",  1, 0,  512UL, 0 },
      { "combo small_wr mut small same",      1, 0,    0UL, 0 },
      { "combo small_wr mut large disjoint",  1, 1,  512UL, 1 },
      { "combo small_wr mut large overlap",   1, 1, 6144UL, 0 },
      { "combo small_ro mut small disjoint",  0, 0,  512UL, 0 },
      { "combo small_ro mut small same",      0, 0,    0UL, 0 },
      { "combo small_ro mut large disjoint",  0, 1,  512UL, 1 },
    };
    static uchar small_buf[ 1024UL ], large_buf[ BOOK_SZ ];
    for( ulong c_i=0UL; c_i<sizeof(combo_cases)/sizeof(combo_cases[ 0 ]); c_i++ ) {
      for( ulong j=0UL; j<1024UL;  j++ ) small_buf[ j ] = (uchar)( 13UL*j + c_i + 1UL );
      for( ulong j=0UL; j<BOOK_SZ; j++ ) large_buf[ j ] = (uchar)( 17UL*j + c_i + 3UL );
      ulong              root    = reset();
      fd_accdb_t *       accdb   = g_mini->runtime->accdb;
      fd_accdb_fork_id_t root_fk = fd_svm_mini_fork_id( g_mini, root );
      fd_pubkey_t ksmall = key_of( K_SRC ), klarge = key_of( K_LARGE ), kdst = key_of( K_DST );
      fd_pubkey_t pcombo = key_of( P_COMBO + 100UL + c_i*4UL ), pwr = key_of( P_WR + 100UL + c_i*4UL );

      /* P_COMBO:
         1 account -> write mode: *(u64*)(r1 + 96 + wr_off) += 0x1234567;
         3 accounts (SMALL 1024 B, LARGE 8192 B, DST 64 B) -> combo mode:
           r2 = SMALL[0] (load-only!), r3 = LARGE[6144] += 7 (store), DST[0] = r2 + r3. */
      static mini_sbpf_asm_t a_c[ 1 ], a_w[ 1 ];
      memset( a_c, 0, sizeof(a_c) );
      masm_emit( a_c, FD_SBPF_OP_LDXDW,     2, 1, 0, 0 );
      masm_emit( a_c, FD_SBPF_OP_JEQ_IMM,   2, 0, 7, 1 ); /* if 1 acct -> pc 9 */
      /* pc 2..8: 3-account combo */
      masm_emit( a_c, FD_SBPF_OP_LDXDW,     2, 1, 96,    0 ); /* SMALL[0] (load-only) */
      masm_emit( a_c, FD_SBPF_OP_LDXDW,     3, 1, 17600, 0 ); /* LARGE[6144] (11456+6144) */
      masm_emit( a_c, FD_SBPF_OP_ADD64_IMM, 3, 0, 0,     7 );
      masm_emit( a_c, FD_SBPF_OP_STXDW,     1, 3, 17600, 0 ); /* LARGE[6144] store */
      masm_emit( a_c, FD_SBPF_OP_ADD64_REG, 2, 3, 0,     0 );
      masm_emit( a_c, FD_SBPF_OP_STXDW,     1, 2, 29984, 0 ); /* DST[0] (11456+8192+10336) */
      masm_emit( a_c, FD_SBPF_OP_JA,        0, 0, 3,     0 ); /* -> pc 12 */
      /* pc 9..11: 1-account write */
      masm_emit( a_c, FD_SBPF_OP_LDXDW,     3, 1, (short)( 96UL+combo_cases[ c_i ].wr_off ), 0 );
      masm_emit( a_c, FD_SBPF_OP_ADD64_IMM, 3, 0, 0,                                        0x1234567 );
      masm_emit( a_c, FD_SBPF_OP_STXDW,     1, 3, (short)( 96UL+combo_cases[ c_i ].wr_off ), 0 );
      /* pc 12..13: exit 0 */
      masm_emit( a_c, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0 );
      masm_emit( a_c, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );
      ulong c_sz = 0UL;
      uchar * c_elf = build_test_sbpf_elf( a_c, &c_sz );
      FD_TEST( c_elf && c_sz );

      ulong w_sz = 0UL;
      uchar * w_elf = NULL;
      put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &pcombo, &fd_solana_bpf_loader_program_id, 10000000000UL, 1, c_elf, c_sz );
      put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &klarge, &pcombo,                          10000000000UL, 0, large_buf, BOOK_SZ );
      put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &kdst,   &pcombo,                          10000000000UL, 0, dst_init,  64UL );
      if( combo_cases[ c_i ].small_wr ) {
        put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &ksmall, &pcombo, 10000000000UL, 0, small_buf, 1024UL );
      } else {
        memset( a_w, 0, sizeof(a_w) );
        masm_emit( a_w, FD_SBPF_OP_LDXDW,     2, 1, (short)( 96UL+combo_cases[ c_i ].wr_off ), 0 );
        masm_emit( a_w, FD_SBPF_OP_ADD64_IMM, 2, 0, 0,                                        0x1234567 );
        masm_emit( a_w, FD_SBPF_OP_STXDW,     1, 2, (short)( 96UL+combo_cases[ c_i ].wr_off ), 0 );
        masm_emit( a_w, FD_SBPF_OP_MOV64_IMM, 0, 0, 0,                                        0 );
        masm_emit( a_w, FD_SBPF_OP_EXIT,      0, 0, 0,                                        0 );
        w_elf = build_test_sbpf_elf( a_w, &w_sz );
        FD_TEST( w_elf && w_sz );
        put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &pwr,    &fd_solana_bpf_loader_program_id, 10000000000UL, 1, w_elf,     w_sz );
        put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &ksmall, &pwr,                             10000000000UL, 0, small_buf, 1024UL );
      }

      fd_hash_t   bh;
      fd_bank_t * bank = bank_new( root, 2UL, &bh );
      fd_bank_t * ref  = bank_new( root, 2UL, &bh );
      /* tx 0: mutate SMALL or LARGE */
      {
        fd_pubkey_t p0 = key_of( 0UL );
        fd_pubkey_t const * tgt  = combo_cases[ c_i ].hit_large ? &klarge : &ksmall;
        fd_pubkey_t const * prog = ( !combo_cases[ c_i ].hit_large && !combo_cases[ c_i ].small_wr ) ? &pwr : &pcombo;
        fd_txn_builder_t bld[ 1 ];
        FD_TEST( fd_txn_builder_new( bld, 1UL ) );
        FD_TEST( fd_txn_builder_fee_payer_set( bld, &p0 ) );
        fd_txn_builder_blockhash_set( bld, &bh );
        FD_TEST( fd_txn_builder_instr_open( bld, prog, NULL, 0UL ) );
        FD_TEST( fd_txn_builder_instr_account_push( bld, tgt, FD_TXN_ACCT_CAT_WRITABLE ) );
        fd_txn_builder_instr_close( bld );
        memset( &g_txn[ 0 ], 0, sizeof(fd_txn_p_t) );
        FD_TEST( fd_txn_build_p( bld, &g_txn[ 0 ] ) );
        fd_txn_builder_delete( bld );
      }
      /* tx 1: 3-account combo (SMALL, LARGE [WR], DST [WR]) */
      {
        fd_pubkey_t p1 = key_of( 1UL );
        fd_txn_builder_t bld[ 1 ];
        FD_TEST( fd_txn_builder_new( bld, 1UL ) );
        FD_TEST( fd_txn_builder_fee_payer_set( bld, &p1 ) );
        fd_txn_builder_blockhash_set( bld, &bh );
        FD_TEST( fd_txn_builder_instr_open( bld, &pcombo, NULL, 0UL ) );
        FD_TEST( fd_txn_builder_instr_account_push( bld, &ksmall, combo_cases[ c_i ].small_wr ? FD_TXN_ACCT_CAT_WRITABLE : FD_TXN_ACCT_CAT_READONLY ) );
        FD_TEST( fd_txn_builder_instr_account_push( bld, &klarge, FD_TXN_ACCT_CAT_WRITABLE ) );
        FD_TEST( fd_txn_builder_instr_account_push( bld, &kdst,   FD_TXN_ACCT_CAT_WRITABLE ) );
        fd_txn_builder_instr_close( bld );
        memset( &g_txn[ 1 ], 0, sizeof(fd_txn_p_t) );
        FD_TEST( fd_txn_build_p( bld, &g_txn[ 1 ] ) );
        fd_txn_builder_delete( bld );
      }
      WARM_NATIVE( bank, 1UL, 1UL );

      fd_wavestate_t * ws = fd_wavestate_join( fd_wavestate_new( ws_mem, 4096UL, 256UL, 8UL, lr_seed++ ) );
      FD_TEST( ws );
      fd_wavestate_attach( accdb, ws );
      fd_wavestate_follow( accdb, bank->accdb_fork_id, root_fk );
      fd_wavestate_fill( accdb, fd_wavestate_make( ws, ksmall.uc, fd_wavestate_metrics( accdb ) ) );
      fd_wavestate_fill( accdb, fd_wavestate_make( ws, klarge.uc, fd_wavestate_metrics( accdb ) ) );

      fd_exec_early_t *      early = g_early[ mode ];
      fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
      fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
      forget( early );
      fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ], -1 );
      fd_exec_early_publish( early, bank->idx, 1UL, &g_txn[ 1 ],  1 );
      fd_exec_early_open( early, bank->idx, bank->bank_seq );
      fd_vm_trjitt_stats_t s0[ 1 ], s1[ 1 ];
      fd_vm_trjitt_get_stats( s0 );
      while( poll( H ) ) {}
      fd_vm_trjitt_get_stats( s1 );
      FD_TEST( s1->native_calls-s0->native_calls==1UL && s1->tier0_interp_calls==s0->tier0_interp_calls );
      ulong stale0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];
      ulong moved0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ];
      ulong merg0  = T->metrics.merged_taken;
      turn( T, bank, 0UL ); FD_TEST( !g_out.err.txn_err );
      turn( NULL, ref, 0UL ); FD_TEST( !g_out.err.txn_err );
      int used = turn( T, bank, 1UL ); FD_TEST( !g_out.err.txn_err );
      turn( NULL, ref, 1UL ); FD_TEST( !g_out.err.txn_err );
      if( combo_cases[ c_i ].want_moved ) {
        if( FD_UNLIKELY( T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ]!=moved0+1UL || T->metrics.merged_taken!=merg0+1UL ) ) {
          FD_LOG_ERR(( "mode %d: '%s' expected TAKEN_MOVED+merged!", mode, combo_cases[ c_i ].name ));
        }
        FD_TEST( used==( mode!=FD_EXEC_EARLY_VERIFY ) );
      } else {
        if( FD_UNLIKELY( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]!=stale0+1UL ) ) {
          FD_LOG_ERR(( "mode %d: '%s' NOT refused as STALE!", mode, combo_cases[ c_i ].name ));
        }
        FD_TEST( !used );
      }
      fd_wavestate_settle( accdb, bank->accdb_fork_id );
      fd_wavestate_attach( accdb, NULL );
      same_state( bank, ref );
      uchar dgot[ 64 ], dref[ 64 ];
      fd_acc_t ro = fd_accdb_read_one( accdb, bank->accdb_fork_id, kdst.uc );
      FD_TEST( ro.data_len==64UL ); memcpy( dgot, ro.data, 64UL ); fd_accdb_unread_one( accdb, &ro );
      ro = fd_accdb_read_one( accdb, ref->accdb_fork_id, kdst.uc );
      FD_TEST( ro.data_len==64UL ); memcpy( dref, ro.data, 64UL ); fd_accdb_unread_one( accdb, &ro );
      FD_TEST( !memcmp( dgot, dref, 64UL ) );
      fd_exec_early_close( early, bank->idx );
      free( c_elf );
      if( w_elf ) free( w_elf );
    }

    /* Case (d3): At 8,192 B, two instructions in one transaction — writable
       in BOOK_PROG (instr 0), then read-only in READ_PROG (instr 1).
       Read-only VM invocation must mark BOOK read-all conservatively so
       tx 0's disjoint write at 512 forces tx 1 to reject as STALE. */
    {
      static uchar bwas[ BOOK_SZ ], bgot[ BOOK_SZ ], bref[ BOOK_SZ ];
      for( ulong j=0UL; j<BOOK_SZ; j++ ) bwas[ j ] = (uchar)( 13UL*j+7UL );
      ulong root = reset();
      fd_accdb_t *       accdb   = g_mini->runtime->accdb;
      fd_accdb_fork_id_t root_fk = fd_svm_mini_fork_id( g_mini, root );
      fd_pubkey_t key = key_of( BOOK ), prog_w = key_of( BOOK_PROG ), prog_r = key_of( BOOK_PROG+1UL );
      static mini_sbpf_asm_t ra[ 1 ];
      memset( ra, 0, sizeof(ra) );
      masm_emit( ra, FD_SBPF_OP_LDXDW,     0, 1, 96+6144, 0 );
      masm_emit( ra, FD_SBPF_OP_MOV64_IMM, 0, 0, 0,       0 );
      masm_emit( ra, FD_SBPF_OP_EXIT,      0, 0, 0,       0 );
      ulong relf_sz = 0UL;
      uchar * relf  = build_test_sbpf_elf( ra, &relf_sz );
      FD_TEST( relf && relf_sz );
      put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &prog_w, &fd_solana_bpf_loader_program_id, 10000000000UL, 1, elf,  elf_sz  );
      put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &prog_r, &fd_solana_bpf_loader_program_id, 10000000000UL, 1, relf, relf_sz );
      put_acct( accdb, root_fk, fd_svm_mini_bank( g_mini, root ), &key,    &prog_w,                          10000000000UL, 0, bwas, BOOK_SZ );
      fd_hash_t   bh;
      fd_bank_t * bank = bank_new( root, 2UL, &bh );
      fd_bank_t * ref  = bank_new( root, 2UL, &bh );
      book_op_t const op0 = { 512UL,  512UL,  5UL };
      book_op_t const op1 = { 6144UL, 6144UL, 7UL };
      book_txn( &g_txn[ 0 ], &bh, 0UL, op0 );
      {
        fd_pubkey_t payer = key_of( 1UL );
        fd_txn_builder_t bld[ 1 ];
        FD_TEST( fd_txn_builder_new( bld, 2UL ) );
        FD_TEST( fd_txn_builder_fee_payer_set( bld, &payer ) );
        fd_txn_builder_blockhash_set( bld, &bh );
        FD_TEST( fd_txn_builder_instr_open( bld, &prog_w, (uchar const *)&op1, sizeof(op1) ) );
        FD_TEST( fd_txn_builder_instr_account_push( bld, &key, FD_TXN_ACCT_CAT_WRITABLE ) );
        fd_txn_builder_instr_close( bld );
        FD_TEST( fd_txn_builder_instr_open( bld, &prog_r, (uchar const *)&op1, 1UL ) );
        FD_TEST( fd_txn_builder_instr_account_push( bld, &key, FD_TXN_ACCT_CAT_READONLY ) );
        fd_txn_builder_instr_close( bld );
        memset( &g_txn[ 1 ], 0, sizeof(fd_txn_p_t) );
        FD_TEST( fd_txn_build_p( bld, &g_txn[ 1 ] ) );
        fd_txn_builder_delete( bld );
      }
      WARM_NATIVE( bank, 1UL, 2UL );
      fd_wavestate_t * ws = fd_wavestate_join( fd_wavestate_new( ws_mem, 4096UL, 256UL, 8UL, lr_seed++ ) );
      FD_TEST( ws );
      fd_wavestate_attach( accdb, ws );
      fd_wavestate_follow( accdb, bank->accdb_fork_id, root_fk );
      fd_wavestate_fill( accdb, fd_wavestate_make( ws, key.uc, fd_wavestate_metrics( accdb ) ) );
      fd_exec_early_t *      early = g_early[ mode ];
      fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
      fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
      forget( early );
      fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ], -1 );
      fd_exec_early_publish( early, bank->idx, 1UL, &g_txn[ 1 ],  1 );
      fd_exec_early_open( early, bank->idx, bank->bank_seq );
      while( poll( H ) ) {}
      ulong stale0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];
      turn( T, bank, 0UL ); turn( NULL, ref, 0UL );
      FD_TEST( !turn( T, bank, 1UL ) ); turn( NULL, ref, 1UL );
      FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]==stale0+1UL );
      fd_wavestate_settle( accdb, bank->accdb_fork_id );
      fd_wavestate_attach( accdb, NULL );
      same_state( bank, ref );
      fd_acc_t ro = fd_accdb_read_one( accdb, bank->accdb_fork_id, key.uc );
      FD_TEST( ro.data_len==BOOK_SZ ); memcpy( bgot, ro.data, BOOK_SZ ); fd_accdb_unread_one( accdb, &ro );
      ro = fd_accdb_read_one( accdb, ref->accdb_fork_id, key.uc );
      FD_TEST( ro.data_len==BOOK_SZ ); memcpy( bref, ro.data, BOOK_SZ ); fd_accdb_unread_one( accdb, &ro );
      FD_TEST( !memcmp( bgot, bref, BOOK_SZ ) );
      fd_exec_early_close( early, bank->idx );
      free( relf );
    }
#   undef WARM_NATIVE
  }

  free( elf );
  free( ws_mem );
  FD_LOG_NOTICE(( "mode %d: a program that stores to one account of %lu bytes: %lu of %lu early results were good", mode, BOOK_SZ, good, n ));
  FD_TEST( good>n/3UL && good<n );
}

/* Transactions far into a block, and some that use one bit of the tags */
static void
test_far( void ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * T     = g_tile[ FD_EXEC_EARLY_ON ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ FD_EXEC_EARLY_ON ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  fd_bank_t * ref  = bank_new( root, 2UL, &bh );
  forget( early );

  ulong const a = FD_EXEC_EARLY_TXN_MAX-TAG_SPAN-10UL, c = a+TAG_SPAN, d = c+1UL;
  FD_TEST( a>4096UL && d<FD_EXEC_EARLY_TXN_MAX );
  fd_exec_early_metrics_t m0[ 1 ], m1[ 1 ];
  fd_exec_early_stats_sum( early, m0 );
  ulong const more = 6UL; /* a names it, c does not, and d is the first that changes it */
  transfer_more( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL, 0, &more, 1UL );
  transfer( &g_txn[ 1 ], &bh, 2UL, 3UL, 2000000UL, 0 );
  transfer( &g_txn[ 2 ], &bh, 4UL, 6UL, 3000000UL, 0 );
  for( ulong i=0UL; i<FD_EXEC_EARLY_TXN_MAX+2UL; i++ ) {
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i==c ? 1UL : i==d ? 2UL : 0UL ], i==a || i==c ? 1 : -1 );
  }
  fd_exec_early_stats_sum( early, m1 );
  FD_TEST( m1->dropped-m0->dropped==2UL );
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  early_block_t * b = &early->block[ ( early->open&255UL )-1UL ];
  FD_TEST( b->txn_cnt==FD_EXEC_EARLY_TXN_MAX );

  while( poll( H ) ) {}
  FD_TEST( ENT_ST( b->ent[ a ].state )==ENT_DONE && ENT_ST( b->ent[ c ].state )==ENT_NONE ); /* c has a's bit */
  FD_TEST( turn_txn( T, bank, &g_txn[ 0 ], a ) );
  while( poll( H ) ) {}
  FD_TEST( ENT_ST( b->ent[ c ].state )==ENT_DONE );
  ulong looked = H->metrics.looked;
  FD_TEST( !turn_txn( T, bank, &g_txn[ 2 ], d ) );
  for( ulong w=0UL; w<TAG_WORD; w++ ) FD_TEST( !b->suspect[ w ] );
  while( poll( H ) ) {}
  FD_TEST( H->metrics.looked==looked );
  FD_TEST( turn_txn( T, bank, &g_txn[ 1 ], c ) );
  turn( NULL, ref, 0UL ); turn( NULL, ref, 2UL ); turn( NULL, ref, 1UL );
  same_state( bank, ref );
  fd_exec_early_close( early, bank->idx );

  /* The writer of a hot account whose bit is that of an earlier
     transaction which does not name it */
  bank = bank_new( root, 3UL, &bh );
  fd_pubkey_t hot = key_of( 1UL );
  for( ulong k=0UL; k<8UL; k++ ) wprob_record( early, &hot, 1 );
  FD_TEST( acct_likely_writes( early, &hot ) );
  transfer( &g_txn[ 0 ], &bh, 3UL, 4UL, 1000000UL, 0 );
  transfer( &g_txn[ 1 ], &bh, 2UL, 1UL, 1000000UL, 0 );
  for( ulong i=0UL; i<TAG_SPAN+16UL; i++ ) {
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i==10UL || i==12UL || i==8UL+TAG_SPAN ? 1UL : 0UL ], 1 );
  }
  b = block_query( early, bank->idx );
  FD_TEST( !should_wait_for_at( early, b, 10UL, 0UL , 0UL ) ); /* not for 8 */
  FD_TEST(  should_wait_for_at( early, b, 12UL, 0UL , 0UL ) ); /* for 10 */
  b->ent[ 8 ].state = ENT_COMMITTED;
  FD_TEST( !should_wait_for_at( early, b, 10UL, 0UL , 0UL ) );
  FD_TEST( b->wr_tag[ tag_idx_of( &hot ) ][ 0 ]>>8 & 1UL ); /* that of 8+TAG_SPAN */
  forget( early );
  fd_exec_early_close( early, bank->idx );
}

/* An instruction of program prog that asks for cu compute units */
static void
call_txn( fd_txn_p_t *      out,
          fd_hash_t const * blockhash,
          ulong             prog,
          uint              cu ) {
  uchar budget[ 5 ] = { FD_COMPUTE_BUDGET_INSTR_DISC_SET_COMPUTE_UNIT_LIMIT };
  FD_STORE( uint, budget+1UL, cu );
  fd_pubkey_t a = key_of( 0UL ), p = key_of( prog );
  fd_txn_builder_t builder[ 1 ];
  FD_TEST( fd_txn_builder_new( builder, 2UL ) );
  FD_TEST( fd_txn_builder_fee_payer_set( builder, &a ) );
  fd_txn_builder_blockhash_set( builder, blockhash );
  if( cu ) {
    FD_TEST( fd_txn_builder_instr_open( builder, &fd_solana_compute_budget_program_id, budget, sizeof(budget) ) );
    fd_txn_builder_instr_close( builder );
  }
  FD_TEST( fd_txn_builder_instr_open( builder, &p, budget, 1UL ) );
  fd_txn_builder_instr_close( builder );
  memset( out, 0, sizeof(fd_txn_p_t) );
  FD_TEST( fd_txn_build_p( builder, out ) );
  fd_txn_builder_delete( builder );
}

/* In which order transactions are run early */
static void
test_pull( void ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * H     = g_tile[ FD_EXEC_EARLY_ON ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  ulong const U = FD_EXEC_EARLY_URGENT;
  static struct { ulong prog; uint cu; } const far[ 6 ] = {
    { 300UL, 1000U }, { 301UL, 1000U }, { 300UL, 1400000U }, { 302UL, 1000U }, { 301UL, 1000U }, { 300UL, 0U } };
  for( ulong i=0UL; i<U+6UL; i++ ) {
    if( i<U ) call_txn( &g_txn[ i ], &bh, 300UL, 1000U );
    else      call_txn( &g_txn[ i ], &bh, far[ i-U ].prog, far[ i-U ].cu );
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], 1 );
  }
  early_block_t * b = block_query( early, bank->idx );
  early_hint_t const * h = b->hint;
  FD_TEST( h[ 0 ].cu==1000U && h[ U+2UL ].cu==1400000U && h[ U+5UL ].cu==200000U );
  FD_TEST( h[ 0 ].prog && h[ 0 ].prog==h[ U ].prog && h[ U+1UL ].prog==h[ U+4UL ].prog && h[ U ].prog!=h[ U+1UL ].prog && h[ U+3UL ].prog!=h[ U+1UL ].prog );

  ulong ahead = H->metrics.pull_ahead;
  H->last_prog = h[ U+1UL ].prog;
  for( ulong i=0UL; i<U; i++ ) FD_TEST( find_new_ex( H, early, b, 0UL , NULL, 0 )==i ); /* the nearest, whatever they are */
  FD_TEST( H->metrics.pull_ahead==ahead );
  static ulong const want[ 6 ] = { 2UL, 1UL, 4UL, 5UL, 0UL, 3UL }; /* long, warm, warm, less long, near, far */
  for( ulong i=0UL; i<6UL; i++ ) FD_TEST( find_new_ex( H, early, b, 0UL , NULL, 0 )==U+want[ i ] );
  FD_TEST( find_new_ex( H, early, b, 0UL , NULL, 0 )==ULONG_MAX );
  FD_TEST( H->metrics.pull_ahead-ahead==4UL );

  /* A turn moves the urgent ones on: the longest can wait no longer than
     that */
  for( ulong i=0UL; i<U+6UL; i++ ) b->ent[ i ].state = ENT_NONE;
  for( ulong i=0UL; i<4UL;   i++ ) b->ent[ i ].state = ENT_COMMITTED;
  for( ulong i=4UL; i<U+4UL; i++ ) FD_TEST( find_new_ex( H, early, b, 0UL , NULL, 0 )==i );
  fd_exec_early_close( early, bank->idx );
}

/* SPL Token Burn (8), BurnChecked (15), MintTo (7), MintToChecked (14),
   and TransferChecked (12) against the real deployed spl_token.so ELF,
   with WaveState attached and EMBERDANCER_VERIFY_TOKEN_FASTPATH=1. */
static void
test_spl_token( int          mode,
                char const * path ) {
  FILE * f = fopen( path, "rb" );
  if( FD_UNLIKELY( !f ) ) FD_LOG_ERR(( "cannot read %s", path ));
  static uchar elf[ 1UL<<20 ];
  ulong elf_sz = fread( elf, 1UL, sizeof(elf), f );
  FD_TEST( elf_sz && elf_sz<sizeof(elf) && !fclose( f ) );

  fd_accdb_t * accdb = g_mini->runtime->accdb;
  ulong        ws_sz = fd_wavestate_footprint( 4096UL, 256UL, 8UL );
  void *       ws_m  = aligned_alloc( fd_wavestate_align(), ws_sz );
  FD_TEST( ws_m );
  fd_wavestate_t * ws = fd_wavestate_join( fd_wavestate_new( ws_m, 4096UL, 256UL, 8UL, 54321UL ) );
  FD_TEST( ws );

  fd_exec_early_t *      early = g_early[ mode ];
  fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
  fd_sha512_t _sha[ 1 ]; fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );
  fd_pubkey_t prog; FD_TEST( fd_base58_decode_32( "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", prog.uc ) );

  ulong              root      = reset();
  fd_bank_t *        root_bank = fd_svm_mini_bank( g_mini, root );
  fd_accdb_fork_id_t root_fk   = fd_svm_mini_fork_id( g_mini, root );
  put_acct( accdb, root_fk, root_bank, &prog, &fd_solana_bpf_loader_program_id, 10000000000UL, 1, elf, elf_sz );

  fd_pubkey_t mint = key_of( 250UL ), vault = key_of( 251UL );
  uchar md[ 82 ] = {0};
  test_kp_t who[ 8 ];
  for( ulong i=0UL; i<8UL; i++ ) make_kp( &who[ i ], "spltok", (uint)i, sha );
  FD_STORE( uint, md, 1U ); memcpy( md+4UL, who[ 0 ].pub.uc, 32UL ); /* mint authority = who[0] */
  FD_STORE( ulong, md+36UL, 1000000UL ); md[ 44 ] = 6U; md[ 45 ] = 1U;
  put_acct( accdb, root_fk, root_bank, &mint, &prog, 100000000UL, 0, md, sizeof(md) );
  fd_pubkey_t acct[ 9 ];
  for( ulong i=0UL; i<9UL; i++ ) {
    uchar ad[ 165 ] = {0};
    memcpy( ad, mint.uc, 32UL );
    memcpy( ad+32UL, i<8UL ? who[ i ].pub.uc : key_of( 252UL ).uc, 32UL );
    FD_STORE( ulong, ad+64UL, 1000UL );
    if( i==6UL ) { FD_STORE( uint, ad+72UL, 1U ); memcpy( ad+76UL, key_of( 253UL ).uc, 32UL ); } /* delegate != owner */
    ad[ 108 ] = 1U;
    acct[ i ] = i<8UL ? key_of( 260UL+i ) : vault;
    put_acct( accdb, root_fk, root_bank, &acct[ i ], &prog, 100000000UL, 0, ad, sizeof(ad) );
    if( i<8UL ) put_acct( accdb, root_fk, root_bank, &who[ i ].pub, &fd_solana_system_program_id, FUNDS, 0, NULL, 0UL );
  }

  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  fd_bank_t * ref  = bank_new( root, 2UL, &bh );
  fd_wavestate_attach( accdb, ws );
  fd_wavestate_follow( accdb, bank->accdb_fork_id, root_fk );
  fd_wavestate_fill( accdb, fd_wavestate_make( ws, mint.uc,  fd_wavestate_metrics( accdb ) ) );
  fd_wavestate_fill( accdb, fd_wavestate_make( ws, vault.uc, fd_wavestate_metrics( accdb ) ) );
  for( ulong i=0UL; i<8UL; i++ ) {
    fd_wavestate_fill( accdb, fd_wavestate_make( ws, acct[ i ].uc,   fd_wavestate_metrics( accdb ) ) );
    fd_wavestate_fill( accdb, fd_wavestate_make( ws, who[ i ].pub.uc, fd_wavestate_metrics( accdb ) ) );
  }

  forget( early );
  fd_exec_conveyor_set_token_fastpath( FD_EXEC_TOKEN_FASTPATH_ALL );
  fd_exec_conveyor_set_verify_token_fastpath( 1 );
  fd_exec_conveyor_stats_t st0[ 1 ], st1[ 1 ];
  fd_exec_conveyor_get_stats( st0 );

  /* 0: MintTo (not early; moves mint supply + who[0] payer)
     1: TransferChecked (early, who[1] -> vault; mint supply moved -> read_except -> Tier 3!)
     2: Burn amt=0 (early, who[2]; mint supply moved -> read_except -> Tier 3!)
     3: MintToChecked amt=0 (early, who[0]; mint supply moved -> read_except -> Tier 3!)
     4: MintToChecked nonzero (early, who[0] -> acct[4]; WaveState chunk_exact==1 data_room!)
     5: Burn nonzero (early, who[5])
     6: BurnChecked nonzero with delegate (early, who[6])
     7: TransferChecked (early, who[7] -> vault) */
  for( ulong i=0UL; i<8UL; i++ ) {
    if( i==0UL || i==3UL || i==4UL ) {
      ulong amt = i==3UL ? 0UL : ( 100UL+i );
      uchar data[ 10 ] = { i==0UL ? 7U : 14U };
      FD_STORE( ulong, data+1UL, amt ); data[ 9 ] = 6U;
      fd_pubkey_t const keys[ 4 ] = { who[ 0 ].pub, mint, acct[ i ], prog };
      uchar const idxs[ 3 ] = { 1U, 2U, 0U };
      build_signed_legacy_txn( &g_txn[ i ], &who[ 0 ], 1U, 4U, keys, &bh, 3U, 3U, idxs, data, i==0UL ? 9U : 10U, sha );
    } else if( i==2UL || i==5UL || i==6UL ) {
      ulong amt = i==2UL ? 0UL : ( 10UL+i );
      uchar data[ 10 ] = { i==6UL ? 15U : 8U };
      FD_STORE( ulong, data+1UL, amt ); data[ 9 ] = 6U;
      fd_pubkey_t const keys[ 4 ] = { who[ i ].pub, acct[ i ], mint, prog };
      uchar const idxs[ 3 ] = { 1U, 2U, 0U };
      build_signed_legacy_txn( &g_txn[ i ], &who[ i ], 1U, 4U, keys, &bh, 3U, 3U, idxs, data, i==6UL ? 10U : 9U, sha );
    } else {
      uchar data[ 10 ] = { 12U };
      FD_STORE( ulong, data+1UL, 50UL+i ); data[ 9 ] = 6U;
      fd_pubkey_t const keys[ 5 ] = { who[ i ].pub, acct[ i ], vault, mint, prog };
      uchar const idxs[ 4 ] = { 1U, 3U, 2U, 0U };
      build_signed_legacy_txn( &g_txn[ i ], &who[ i ], 2U, 5U, keys, &bh, 4U, 4U, idxs, data, 10U, sha );
    }
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], i==0UL ? -1 : 1 );
  }
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  while( poll( H ) ) {}

  /* Verify txn 1 (TransferChecked), txn 2 (Burn amt=0), txn 3
     (MintToChecked amt=0) have zero data_rooms on mint, and txn 4
     (MintToChecked nonzero) has chunk_exact==1, seen_sz==0! */
  for( ulong i=1UL; i<=4UL; i++ ) {
    ulong word = FD_VOLATILE_CONST( early->block[ 0 ].ent[ i ].state );
    FD_TEST( ENT_ST( word )==ENT_DONE );
    early_tile_shm_t * shm = tile_shm( early, ENT_TILE( word ) );
    early_res_t * res = &shm->res[ ENT_ID( word )%RES_MAX ];
    early_out_t const * ro = (early_out_t const *)( shm->mem+res->off%RES_MEM_SZ );
    if( i==2UL || i==3UL ) {
      FD_TEST( ro->data_room_cnt==0U );
    } else if( i==1UL ) {
      /* TransferChecked has data_rooms for src & vault @ 64 (chunk_exact==1),
         and ZERO data_room for mint! */
      FD_TEST( ro->data_room_cnt==2U );
      early_data_room_t const * dr = (early_data_room_t const *)( (uchar const *)ro+ro->data_room_off );
      FD_TEST( dr[ 0 ].chunk_exact==1U && dr[ 1 ].chunk_exact==1U );
      FD_TEST( ro->nonce_off==ro->data_room_off+ro->data_room_cnt*sizeof(early_data_room_t) );
    } else {
      FD_TEST( ro->data_room_cnt==2U );
      early_data_room_t const * dr = (early_data_room_t const *)( (uchar const *)ro+ro->data_room_off );
      FD_TEST( dr[ 0 ].chunk_exact==1U && dr[ 1 ].chunk_exact==1U );
      FD_TEST( ro->nonce_off==ro->data_room_off+ro->data_room_cnt*sizeof(early_data_room_t) );
    }
  }

  ulong m0  = T->metrics.data_moved_taken;
  ulong t30 = T->metrics.tier3_taken;
  ulong s0  = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];
  for( ulong i=0UL; i<8UL; i++ ) {
    turn( T, bank, i ); FD_TEST( !g_out.err.txn_err );
  }
  fd_wavestate_settle( accdb, bank->accdb_fork_id );
  fd_wavestate_attach( accdb, NULL );
  for( ulong i=0UL; i<8UL; i++ ) {
    turn( NULL, ref, i ); FD_TEST( !g_out.err.txn_err );
  }
  same_state( bank, ref );
  FD_TEST( data_same( bank, ref, 250UL, 36UL )==1000000UL+100UL+104UL-15UL-16UL );
  FD_TEST( data_same( bank, ref, 251UL, 64UL )==1000UL+51UL+57UL );
  fd_exec_conveyor_get_stats( st1 );
  FD_LOG_NOTICE(( "mode %d: SPL Token + WaveState: data_moved=%lu tier3=%lu stale=%lu verified=%lu",
                  mode, T->metrics.data_moved_taken-m0, T->metrics.tier3_taken-t30,
                  T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]-s0,
                  st1->token_fastpath_verified-st0->token_fastpath_verified ));
  FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]==s0 );
  FD_TEST( T->metrics.data_moved_taken-m0==3UL );
  FD_TEST( T->metrics.tier3_taken-t30==4UL );
  FD_TEST( st1->token_fastpath_verified-st0->token_fastpath_verified>=15UL );
  fd_exec_early_close( early, bank->idx );

  fd_exec_conveyor_set_verify_token_fastpath( 0 );
  fd_exec_conveyor_set_token_fastpath( FD_EXEC_TOKEN_FASTPATH_OFF );
  free( ws_m );
}

/* Token instructions that open and close accounts, for an account that is
   a plain one before the transaction: its fee payer, or one that is
   derived from it.  The balance of such an account may be another one at
   the turn than when the transaction ran early.  Of a wrapped SOL account
   the balance goes into the data, and what a closed account has goes to
   somebody else, so there the early result must not be used.  Nothing
   but whether it is enough counts for an account of another mint.

     case 0: the fee payer becomes a wrapped SOL account
     case 1: a derived account becomes one, is closed, and is sent
             lamports again.  Without these it ends empty, for which only
             the balance that it had will do anyway.
     case 2: the same for another mint
     case 3: the fee payer becomes an account of another mint */
static void
test_spl_lifecycle( int          mode,
                    char const * path ) {
  FILE * f = fopen( path, "rb" );
  if( FD_UNLIKELY( !f ) ) FD_LOG_ERR(( "cannot read %s", path ));
  static uchar elf[ 1UL<<20 ];
  ulong elf_sz = fread( elf, 1UL, sizeof(elf), f );
  FD_TEST( elf_sz && elf_sz<sizeof(elf) && !fclose( f ) );

  fd_accdb_t *           accdb = g_mini->runtime->accdb;
  ulong        ws_sz = fd_wavestate_footprint( 4096UL, 256UL, 8UL );
  void *       ws_m  = aligned_alloc( fd_wavestate_align(), ws_sz );
  FD_TEST( ws_m );
  fd_exec_early_t *      early = g_early[ mode ];
  fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
  fd_pubkey_t prog;   FD_TEST( fd_base58_decode_32( "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", prog.uc   ) );
  fd_pubkey_t native; FD_TEST( fd_base58_decode_32( "So11111111111111111111111111111111111111112", native.uc ) );
  fd_exec_conveyor_set_token_fastpath( FD_EXEC_TOKEN_FASTPATH_ALL );

  ulong wrong = 0UL;
  for( ulong c=0UL; c<4UL; c++ ) {
    /* The direct token instructions are for a threshold of 1 */
    fd_rent_t const rent = { .lamports_per_uint8_year=6960UL, .exemption_threshold=1.0, .burn_percent=50 };
    fd_svm_mini_params_t params[ 1 ];
    fd_svm_mini_params_default( params );
    params->rent = &rent;
    ulong              root      = fd_svm_mini_reset( g_mini, params );
    g_mini->runtime->status_cache = NULL;
    fd_bank_t *        root_bank = fd_svm_mini_bank( g_mini, root );
    fd_accdb_fork_id_t root_fk   = fd_svm_mini_fork_id( g_mini, root );
    put_acct( accdb, root_fk, root_bank, &prog, &fd_solana_bpf_loader_program_id, 10000000000UL, 1, elf, elf_sz );
    fd_pubkey_t mint = c<2UL ? native : key_of( 250UL );
    uchar md[ 82 ] = {0};
    md[ 44 ] = 9U; md[ 45 ] = 1U;
    put_acct( accdb, root_fk, root_bank, &mint, &prog, 100000000UL, 0, md, sizeof(md) );

    fd_pubkey_t giver = key_of( 271UL ), payer = key_of( 272UL ), dest = key_of( 273UL ), derived;
    fd_sha256_t sha[ 1 ];
    fd_sha256_init( sha ); fd_sha256_append( sha, payer.uc, 32UL ); fd_sha256_append( sha, "x", 1UL ); fd_sha256_append( sha, prog.uc, 32UL ); fd_sha256_fini( sha, derived.uc );
    int         is_payer = c==0UL || c==3UL;
    fd_pubkey_t acct     = is_payer ? payer : derived;
    put_acct( accdb, root_fk, root_bank, &giver,   &fd_solana_system_program_id, FUNDS, 0, NULL, 0UL );
    put_acct( accdb, root_fk, root_bank, &payer,   &fd_solana_system_program_id, FUNDS, 0, NULL, 0UL );
    put_acct( accdb, root_fk, root_bank, &dest,    &fd_solana_system_program_id, FUNDS, 0, NULL, 0UL );
    put_acct( accdb, root_fk, root_bank, &derived, &fd_solana_system_program_id, FUNDS, 0, NULL, 0UL );

    fd_hash_t   bh;
    fd_bank_t * bank = bank_new( root, 2UL, &bh );
    fd_bank_t * ref  = bank_new( root, 2UL, &bh );
    /* WaveState says that nothing but the balance has changed */
    fd_wavestate_t * ws = fd_wavestate_join( fd_wavestate_new( ws_m, 4096UL, 256UL, 8UL, 54321UL ) );
    FD_TEST( ws );
    fd_wavestate_attach( accdb, ws );
    fd_wavestate_follow( accdb, bank->accdb_fork_id, root_fk );
    fd_pubkey_t const * all[ 5 ] = { &giver, &payer, &dest, &derived, &mint };
    for( ulong i=0UL; i<5UL; i++ ) fd_wavestate_fill( accdb, fd_wavestate_make( ws, all[ i ]->uc, fd_wavestate_metrics( accdb ) ) );
    uchar data[ 128 ];
    fd_txn_builder_t b[ 1 ];

    /* 0: somebody sends lamports to the account.  Not run early. */
    FD_TEST( fd_txn_builder_new( b, 2UL ) && fd_txn_builder_fee_payer_set( b, &giver ) );
    fd_txn_builder_blockhash_set( b, &bh );
    FD_STORE( uint, data, 2U ); FD_STORE( ulong, data+4UL, 1234567UL );
    FD_TEST( fd_txn_builder_instr_open( b, &fd_solana_system_program_id, data, 12UL ) );
    FD_TEST( fd_txn_builder_instr_account_push( b, &giver, FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER ) );
    FD_TEST( fd_txn_builder_instr_account_push( b, &acct,  FD_TXN_ACCT_CAT_WRITABLE ) );
    fd_txn_builder_instr_close( b );
    memset( &g_txn[ 0 ], 0, sizeof(fd_txn_p_t) );
    FD_TEST( fd_txn_build_p( b, &g_txn[ 0 ] ) );
    fd_txn_builder_delete( b );

    /* 1: the account is made one of the token program */
    FD_TEST( fd_txn_builder_new( b, 3UL ) && fd_txn_builder_fee_payer_set( b, &payer ) );
    fd_txn_builder_blockhash_set( b, &bh );
    if( is_payer ) {
      FD_STORE( uint, data, 8U ); FD_STORE( ulong, data+4UL, 165UL ); /* Allocate */
      FD_TEST( fd_txn_builder_instr_open( b, &fd_solana_system_program_id, data, 12UL ) );
      FD_TEST( fd_txn_builder_instr_account_push( b, &acct, FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER ) );
      fd_txn_builder_instr_close( b );
      FD_STORE( uint, data, 1U ); memcpy( data+4UL, prog.uc, 32UL );  /* Assign */
      FD_TEST( fd_txn_builder_instr_open( b, &fd_solana_system_program_id, data, 36UL ) );
      FD_TEST( fd_txn_builder_instr_account_push( b, &acct, FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER ) );
      fd_txn_builder_instr_close( b );
    } else {
      FD_STORE( uint, data, 9U ); memcpy( data+4UL, payer.uc, 32UL ); /* AllocateWithSeed, which assigns too */
      FD_STORE( ulong, data+36UL, 1UL ); data[ 44 ] = 'x'; FD_STORE( ulong, data+45UL, 165UL ); memcpy( data+53UL, prog.uc, 32UL );
      FD_TEST( fd_txn_builder_instr_open( b, &fd_solana_system_program_id, data, 85UL ) );
      FD_TEST( fd_txn_builder_instr_account_push( b, &acct,  FD_TXN_ACCT_CAT_WRITABLE ) );
      FD_TEST( fd_txn_builder_instr_account_push( b, &payer, FD_TXN_ACCT_CAT_SIGNER   ) );
      fd_txn_builder_instr_close( b );
    }
    data[ 0 ] = 18U; memcpy( data+1UL, payer.uc, 32UL );              /* InitializeAccount3 */
    FD_TEST( fd_txn_builder_instr_open( b, &prog, data, 33UL ) );
    FD_TEST( fd_txn_builder_instr_account_push( b, &acct, FD_TXN_ACCT_CAT_WRITABLE ) );
    FD_TEST( fd_txn_builder_instr_account_push( b, &mint, 0U ) );
    fd_txn_builder_instr_close( b );
    if( !is_payer ) {
      data[ 0 ] = 9U;                                                 /* CloseAccount */
      FD_TEST( fd_txn_builder_instr_open( b, &prog, data, 1UL ) );
      FD_TEST( fd_txn_builder_instr_account_push( b, &acct,  FD_TXN_ACCT_CAT_WRITABLE ) );
      FD_TEST( fd_txn_builder_instr_account_push( b, &dest,  FD_TXN_ACCT_CAT_WRITABLE ) );
      FD_TEST( fd_txn_builder_instr_account_push( b, &payer, FD_TXN_ACCT_CAT_SIGNER   ) );
      fd_txn_builder_instr_close( b );
      FD_STORE( uint, data, 2U ); FD_STORE( ulong, data+4UL, 5000000UL ); /* Transfer */
      FD_TEST( fd_txn_builder_instr_open( b, &fd_solana_system_program_id, data, 12UL ) );
      FD_TEST( fd_txn_builder_instr_account_push( b, &payer, FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER ) );
      FD_TEST( fd_txn_builder_instr_account_push( b, &acct,  FD_TXN_ACCT_CAT_WRITABLE ) );
      fd_txn_builder_instr_close( b );
    }
    memset( &g_txn[ 1 ], 0, sizeof(fd_txn_p_t) );
    FD_TEST( fd_txn_build_p( b, &g_txn[ 1 ] ) );
    fd_txn_builder_delete( b );

    forget( early );
    fd_exec_conveyor_stats_t st0[ 1 ], st1[ 1 ];
    fd_exec_conveyor_get_stats( st0 );
    fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ], -1 );
    fd_exec_early_publish( early, bank->idx, 1UL, &g_txn[ 1 ],  1 );
    fd_exec_early_open( early, bank->idx, bank->bank_seq );
    while( poll( H ) ) {}
    fd_exec_conveyor_get_stats( st1 );
    FD_TEST( ENT_ST( FD_VOLATILE_CONST( early->block[ 0 ].ent[ 1 ].state ) )==ENT_DONE );
    FD_TEST( st1->token_fastpath_lifecycle_hits-st0->token_fastpath_lifecycle_hits==( is_payer ? 1UL : 2UL ) );

    ulong m0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ];
    for( ulong i=0UL; i<2UL; i++ ) { turn( T,    bank, i ); FD_TEST( !g_out.err.txn_err ); }
    fd_wavestate_settle( accdb, bank->accdb_fork_id );
    fd_wavestate_attach( accdb, NULL );
    for( ulong i=0UL; i<2UL; i++ ) { turn( NULL, ref,  i ); FD_TEST( !g_out.err.txn_err ); }
    ulong moved = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ]-m0;

    for( ulong i=0UL; i<4UL; i++ ) {
      struct { ulong lamports; ulong data_len; uchar owner[ 32 ]; uchar data[ 165 ]; } x[ 2 ];
      memset( x, 0, sizeof(x) );
      for( ulong k=0UL; k<2UL; k++ ) {
        fd_acc_t acc = fd_accdb_read_one( accdb, ( k ? ref : bank )->accdb_fork_id, all[ i ]->uc );
        if( acc.lamports ) {
          FD_TEST( acc.data_len<=165UL );
          x[ k ].lamports = acc.lamports;
          x[ k ].data_len = acc.data_len;
          memcpy( x[ k ].owner, acc.owner, 32UL );
          memcpy( x[ k ].data,  acc.data,  acc.data_len );
        }
        fd_accdb_unread_one( accdb, &acc );
      }
      if( FD_UNLIKELY( memcmp( &x[ 0 ], &x[ 1 ], sizeof(x[ 0 ]) ) ) ) {
        wrong++;
        FD_LOG_WARNING(( "case %lu account %lu: %lu lamports, %lu bytes, amount %lu; expected %lu, %lu, %lu", c, i,
                         x[ 0 ].lamports, x[ 0 ].data_len, FD_LOAD( ulong, x[ 0 ].data+64UL ), x[ 1 ].lamports, x[ 1 ].data_len, FD_LOAD( ulong, x[ 1 ].data+64UL ) ));
      }
    }
    FD_LOG_NOTICE(( "mode %d: token accounts opened and closed, case %lu: early result %s", mode, c, moved ? "taken with another balance" : "not taken so" ));
    if( c==3UL ) FD_TEST( moved );
    fd_exec_early_close( early, bank->idx );
  }
  fd_exec_conveyor_set_token_fastpath( FD_EXEC_TOKEN_FASTPATH_OFF );
  free( ws_m );
  FD_TEST( !wrong );
}

/* The program treats token accounts of the system program and of the
   incinerator in its own way, and looks at the first word of the owner's
   address for that.  An owner who shares it costs other units.  What a
   burn costs is compared with what the program itself takes. */
static void
test_spl_burn_owner( char const * path ) {
  FILE * f = fopen( path, "rb" );
  if( FD_UNLIKELY( !f ) ) FD_LOG_ERR(( "cannot read %s", path ));
  static uchar elf[ 1UL<<20 ];
  ulong elf_sz = fread( elf, 1UL, sizeof(elf), f );
  FD_TEST( elf_sz && elf_sz<sizeof(elf) && !fclose( f ) );
  fd_accdb_t * accdb = g_mini->runtime->accdb;
  fd_pubkey_t prog; FD_TEST( fd_base58_decode_32( "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", prog.uc ) );

  ulong wrong = 0UL;
  ulong direct[ 2 ] = {0};
  for( ulong c=0UL; c<16UL; c++ ) {
    ulong              root      = reset();
    fd_bank_t *        root_bank = fd_svm_mini_bank( g_mini, root );
    fd_accdb_fork_id_t root_fk   = fd_svm_mini_fork_id( g_mini, root );
    put_acct( accdb, root_fk, root_bank, &prog, &fd_solana_bpf_loader_program_id, 10000000000UL, 1, elf, elf_sz );
    fd_pubkey_t mint = key_of( 250UL );
    uchar md[ 82 ] = {0};
    FD_STORE( ulong, md+36UL, 1000000UL ); md[ 44 ] = 6U; md[ 45 ] = 1U;
    put_acct( accdb, root_fk, root_bank, &mint, &prog, 100000000UL, 0, md, sizeof(md) );

    /* Owner 0 is any other, 1 has the first word of the incinerator.  Each
       has an account with a delegate, and one without. */
    fd_pubkey_t owner[ 2 ] = { key_of( 280UL ), key_of( 281UL ) };
    owner[ 1 ].ul[ 0 ] = fd_sysvar_incinerator_id.ul[ 0 ];
    for( ulong o=0UL; o<2UL; o++ ) {
      put_acct( accdb, root_fk, root_bank, &owner[ o ], &fd_solana_system_program_id, FUNDS, 0, NULL, 0UL );
      for( ulong d=0UL; d<2UL; d++ ) {
        uchar ad[ 165 ] = {0};
        memcpy( ad,       mint.uc,       32UL );
        memcpy( ad+32UL,  owner[ o ].uc, 32UL );
        FD_STORE( ulong, ad+64UL, 1000UL );
        if( d ) { FD_STORE( uint, ad+72UL, 1U ); memcpy( ad+76UL, key_of( 253UL ).uc, 32UL ); }
        ad[ 108 ] = 1U;
        fd_pubkey_t acct = key_of( 290UL+2UL*o+d );
        put_acct( accdb, root_fk, root_bank, &acct, &prog, 100000000UL, 0, ad, sizeof(ad) );
      }
    }

    ulong o = c&1UL, d = ( c>>1 )&1UL;
    int   checked = !!( c&4UL );
    fd_pubkey_t acct = key_of( 290UL+2UL*o+d );
    uchar data[ 10 ] = { checked ? 15U : 8U };
    FD_STORE( ulong, data+1UL, c&8UL ? 7UL : 0UL );
    data[ 9 ] = 6U;
    ulong left[ 2 ];
    for( int with=0; with<2; with++ ) {
      fd_hash_t   bh;
      fd_bank_t * bank = bank_new( root, 2UL, &bh );
      fd_txn_builder_t b[ 1 ];
      FD_TEST( fd_txn_builder_new( b, 2UL ) && fd_txn_builder_fee_payer_set( b, &owner[ o ] ) );
      fd_txn_builder_blockhash_set( b, &bh );
      FD_TEST( fd_txn_builder_instr_open( b, &prog, data, checked ? 10UL : 9UL ) );
      FD_TEST( fd_txn_builder_instr_account_push( b, &acct,       FD_TXN_ACCT_CAT_WRITABLE ) );
      FD_TEST( fd_txn_builder_instr_account_push( b, &mint,       FD_TXN_ACCT_CAT_WRITABLE ) );
      FD_TEST( fd_txn_builder_instr_account_push( b, &owner[ o ], FD_TXN_ACCT_CAT_SIGNER   ) );
      fd_txn_builder_instr_close( b );
      memset( &g_txn[ 0 ], 0, sizeof(fd_txn_p_t) );
      FD_TEST( fd_txn_build_p( b, &g_txn[ 0 ] ) );
      fd_txn_builder_delete( b );
      fd_exec_conveyor_set_token_fastpath( with ? FD_EXEC_TOKEN_FASTPATH_ALL : FD_EXEC_TOKEN_FASTPATH_OFF );
      fd_exec_conveyor_stats_t s0[ 1 ], s1[ 1 ];
      fd_exec_conveyor_get_stats( s0 );
      turn( NULL, bank, 0UL );
      fd_exec_conveyor_get_stats( s1 );
      FD_TEST( !g_out.err.txn_err );
      left[ with ] = g_out.details.compute_budget.compute_meter;
      if( with ) direct[ o ] += s1->token_fastpath_spl_hits-s0->token_fastpath_spl_hits;
    }
    if( FD_UNLIKELY( left[ 0 ]!=left[ 1 ] ) ) {
      wrong++;
      FD_LOG_WARNING(( "burn case %lu: %lu units left, the program leaves %lu", c, left[ 1 ], left[ 0 ] ));
    }
  }
  fd_exec_conveyor_set_token_fastpath( FD_EXEC_TOKEN_FASTPATH_OFF );
  FD_LOG_NOTICE(( "burns by owner: %lu of 8 direct for any other, %lu of 8 for one who shares a word with the incinerator; %lu cost other units", direct[ 0 ], direct[ 1 ], wrong ));
  FD_TEST( direct[ 0 ]==8UL && !wrong );
}

/* Blocks of random token transactions over a few accounts (see
   test_token_txns.h), each run early while the ones before it are not
   committed yet, or only some of them.  What a transaction then reads
   has changed by its turn more often than not: amounts, supplies, fees
   withheld, balances, accounts opened and closed.  Each direct
   instruction has to have said all it looked at, or a result is taken
   that is not what the turn gives.  With direct off the program runs in
   the VM, which says it for itself. */
static void
test_token_blocks( int          mode,
                   char const * path,
                   int          t22,
                   int          direct,
                   ulong        block_cnt ) {
  FILE * f = fopen( path, "rb" );
  if( FD_UNLIKELY( !f ) ) FD_LOG_ERR(( "cannot read %s", path ));
  static uchar elf[ 4UL<<20 ];
  ulong elf_sz = fread( elf, 1UL, sizeof(elf), f );
  FD_TEST( elf_sz && elf_sz<sizeof(elf) && !fclose( f ) );

  fd_accdb_t *           accdb = g_mini->runtime->accdb;
  ulong                  ws_sz = fd_wavestate_footprint( 4096UL, 256UL, 8UL );
  void *                 ws_m  = aligned_alloc( fd_wavestate_align(), ws_sz );
  FD_TEST( ws_m );
  fd_exec_early_t *      early = g_early[ mode ];
  fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
  fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 77U+(uint)( 4*mode+2*t22+direct ), 0UL ) );
  tt_keys( t22 );
  fd_exec_conveyor_set_token_fastpath( direct ? FD_EXEC_TOKEN_FASTPATH_ALL : FD_EXEC_TOKEN_FASTPATH_OFF );
  fd_exec_conveyor_stats_t st0[ 1 ], st1[ 1 ];
  fd_exec_conveyor_get_stats( st0 );

  ulong wrong = 0UL, txns = 0UL, ok = 0UL;
  ulong turn0[ FD_EXEC_EARLY_TURN_CNT ];
  memcpy( turn0, T->metrics.turn, sizeof(turn0) );
  for( ulong blk=0UL; blk<block_cnt; blk++ ) {
    /* The direct instructions that ask about rent are for a threshold of 1 */
    fd_rent_t const rent = { .lamports_per_uint8_year=6960UL, .exemption_threshold=1.0, .burn_percent=50 };
    fd_svm_mini_params_t params[ 1 ];
    fd_svm_mini_params_default( params );
    params->rent = &rent;
    ulong              root      = fd_svm_mini_reset( g_mini, params );
    g_mini->runtime->status_cache = NULL;
    fd_accdb_fork_id_t root_fk   = fd_svm_mini_fork_id( g_mini, root );
    tt_setup( accdb, fd_svm_mini_bank( g_mini, root ), root_fk, elf, elf_sz, 0 );

    fd_hash_t   bh;
    fd_bank_t * bank = bank_new( root, 2UL, &bh );
    fd_bank_t * ref  = bank_new( root, 2UL, &bh );
    int with_ws = !!fd_rng_uint_roll( rng, 4U );
    if( with_ws ) {
      fd_wavestate_t * ws = fd_wavestate_join( fd_wavestate_new( ws_m, 4096UL, 256UL, 8UL, 54321UL+blk ) );
      FD_TEST( ws );
      fd_wavestate_attach( accdb, ws );
      fd_wavestate_follow( accdb, bank->accdb_fork_id, root_fk );
      for( ulong k=0UL; k<K_PROG; k++ ) {
        if( k!=K_EMPTY ) fd_wavestate_fill( accdb, fd_wavestate_make( ws, tt_key[ k ].uc, fd_wavestate_metrics( accdb ) ) );
      }
    }

    ulong n = 4UL+fd_rng_ulong_roll( rng, 21UL );
    forget( early );
    if( blk ) {
      for( ulong i=0UL; i<n; i++ ) {
        uchar payer = fd_rng_uint_roll( rng, 4U ) ? K_PAYER : K_B;
        tt_mild = !!fd_rng_uint_roll( rng, 4U );
        do tt_seed = fd_rng_ulong( rng ); while( !tt_build_random( &g_txn[ i ], &bh, payer ) );
        fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], fd_rng_uint_roll( rng, 8U ) ? 1 : -1 );
      }
    } else {
      /* The first block is not random.  Its first transaction burns all
         but 50 of an account, paid for by somebody else than the owner,
         whose balance the others would otherwise find changed.  The
         others take 100 out of it and put 60 back, which the 1000 that
         their early runs find allow, and the 50 at their turn do not,
         although 40 less than 50 could be stored: an instruction asks for
         more than the transaction takes in the end. */
      n = 3UL;
      for( ulong i=0UL; i<n; i++ ) {
        static fd_txn_builder_t b[ 1 ];
        FD_TEST( fd_txn_builder_new( b, 7UL ) && fd_txn_builder_fee_payer_set( b, &tt_key[ K_B ] ) );
        fd_txn_builder_blockhash_set( b, &bh );
        if( i==0UL ) tt_burn( b, K_TA, K_MINT, K_PAYER, 950UL, -1 );
        if( i==1UL ) { tt_transfer( b, K_TA, K_MINT, K_TC, K_PAYER, 100UL, 6, TT_SG ); tt_transfer( b, K_TC, K_MINT, K_TA, K_PAYER, 60UL, 6, TT_SG ); }
        if( i==2UL ) { tt_burn( b, K_TA, K_MINT, K_PAYER, 100UL, -1 ); tt_mint_to( b, K_MINT, K_TA, K_PAYER, 60UL, -1 ); }
        memset( &g_txn[ i ], 0, sizeof(fd_txn_p_t) );
        FD_TEST( fd_txn_build_p( b, &g_txn[ i ] ) );
        fd_txn_builder_delete( b );
        fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], i ? 1 : -1 );
      }
    }
    fd_exec_early_open( early, bank->idx, bank->bank_seq );

    /* Either all of them run early before the first turn, or the early
       runs go on between the turns */
    struct { int txn_err; int exec_err; ulong left; } res[ TXNS ];
    int   all_first = !blk || !fd_rng_uint_roll( rng, 3U );
    if( all_first ) while( poll( H ) ) {}
    for( ulong i=0UL; i<n; i++ ) {
      if( !all_first ) for( ulong k=fd_rng_ulong_roll( rng, 4UL ); k; k-- ) poll( H );
      turn( T, bank, i );
      res[ i ].txn_err  = g_out.err.txn_err;
      res[ i ].exec_err = g_out.err.txn_err ? g_out.err.exec_err : 0;
      res[ i ].left     = g_out.details.compute_budget.compute_meter;
    }
    while( poll( H ) ) {}
    if( with_ws ) {
      fd_wavestate_settle( accdb, bank->accdb_fork_id );
      fd_wavestate_attach( accdb, NULL );
    }
    for( ulong i=0UL; i<n; i++ ) {
      turn( NULL, ref, i );
      int exec_err = g_out.err.txn_err ? g_out.err.exec_err : 0;
      if( FD_UNLIKELY( res[ i ].txn_err!=g_out.err.txn_err || res[ i ].exec_err!=exec_err || res[ i ].left!=g_out.details.compute_budget.compute_meter ) ) {
        wrong++;
        FD_LOG_WARNING(( "block %lu transaction %lu of %lu: err %d/%d, %lu units left; expected %d/%d, %lu", blk, i, n,
                         res[ i ].txn_err, res[ i ].exec_err, res[ i ].left, g_out.err.txn_err, exec_err, g_out.details.compute_budget.compute_meter ));
      }
      ok += (ulong)!g_out.err.txn_err;
      if( !blk ) FD_TEST( !g_out.err.txn_err==!i ); /* the two that go there and back fail */
    }
    txns += n;

    for( ulong k=0UL; k<K_PROG; k++ ) {
      struct { ulong lamports; ulong data_len; uchar owner[ 32 ]; uchar data[ 384 ]; } x[ 2 ];
      memset( x, 0, sizeof(x) );
      for( ulong j=0UL; j<2UL; j++ ) {
        fd_acc_t acc = fd_accdb_read_one( accdb, ( j ? ref : bank )->accdb_fork_id, tt_key[ k ].uc );
        if( acc.lamports ) {
          FD_TEST( acc.data_len<=sizeof(x[ j ].data) );
          x[ j ].lamports = acc.lamports;
          x[ j ].data_len = acc.data_len;
          memcpy( x[ j ].owner, acc.owner, 32UL );
          if( acc.data_len ) memcpy( x[ j ].data, acc.data, acc.data_len );
        }
        fd_accdb_unread_one( accdb, &acc );
      }
      if( FD_UNLIKELY( memcmp( &x[ 0 ], &x[ 1 ], sizeof(x[ 0 ]) ) ) ) {
        wrong++;
        ulong at = 0UL; while( at<sizeof(x[ 0 ].data) && x[ 0 ].data[ at ]==x[ 1 ].data[ at ] ) at++;
        FD_LOG_WARNING(( "block %lu of %lu transactions%s, account %lu: %lu lamports, %lu bytes; expected %lu, %lu; first other byte %lu", blk, n,
                         with_ws ? ", WaveState" : "", k, x[ 0 ].lamports, x[ 0 ].data_len, x[ 1 ].lamports, x[ 1 ].data_len, at ));
      }
    }
    FD_TEST( bank->f.txn_count==ref->f.txn_count && bank->f.failed_txn_count==ref->f.failed_txn_count );
    FD_TEST( bank->f.execution_fees==ref->f.execution_fees && bank->f.total_compute_units_used==ref->f.total_compute_units_used );
    fd_exec_early_close( early, bank->idx );
    if( FD_UNLIKELY( wrong>=8UL ) ) break;
  }
  fd_exec_conveyor_get_stats( st1 );
  ulong const * t1 = T->metrics.turn;
  FD_LOG_NOTICE(( "mode %d: %s%s, %lu blocks of %lu random token transactions, %lu succeed, %lu instructions direct: "
                  "%lu early results taken, %lu with another balance, %lu stale, %lu stale by the payer, %lu refused, %lu not run early; %lu differ",
                  mode, t22 ? "Token-2022" : "SPL Token", direct ? "" : " in the VM", block_cnt, txns, ok,
                  ( st1->token_fastpath_spl_hits-st0->token_fastpath_spl_hits )+( st1->token_fastpath_t22_hits-st0->token_fastpath_t22_hits )+
                  ( st1->token_fastpath_lifecycle_hits-st0->token_fastpath_lifecycle_hits ),
                  t1[ FD_EXEC_EARLY_TURN_TAKEN ]-turn0[ FD_EXEC_EARLY_TURN_TAKEN ], t1[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ]-turn0[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ],
                  t1[ FD_EXEC_EARLY_TURN_STALE ]-turn0[ FD_EXEC_EARLY_TURN_STALE ], t1[ FD_EXEC_EARLY_TURN_STALE_PAYER ]-turn0[ FD_EXEC_EARLY_TURN_STALE_PAYER ],
                  t1[ FD_EXEC_EARLY_TURN_REFUSED ]-turn0[ FD_EXEC_EARLY_TURN_REFUSED ],
                  ( t1[ FD_EXEC_EARLY_TURN_NONE ]-turn0[ FD_EXEC_EARLY_TURN_NONE ] )+( t1[ FD_EXEC_EARLY_TURN_RUNNING ]-turn0[ FD_EXEC_EARLY_TURN_RUNNING ] ), wrong ));
  tt_mild = 0;
  fd_exec_conveyor_set_token_fastpath( FD_EXEC_TOKEN_FASTPATH_OFF );
  free( ws_m );
  FD_TEST( !wrong );
  /* Worth nothing unless results are taken, and some of them after what they read had moved */
  if( block_cnt>=100UL ) {
    FD_TEST( t1[ FD_EXEC_EARLY_TURN_TAKEN ]-turn0[ FD_EXEC_EARLY_TURN_TAKEN ]>=block_cnt );
    FD_TEST( t1[ FD_EXEC_EARLY_TURN_STALE ]-turn0[ FD_EXEC_EARLY_TURN_STALE ]>=block_cnt/4UL );
  }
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
  early_now_t room_now[ 1 ] = {0};
  for( uchar m=0U; m<r->room_cnt; m++ ) room_now->lam[ m ] = r->room[ m ].start;
  FD_TEST( !result_differs( r, room_now, &g_out ) );
# define DIFFERS( field ) do { (field)++; FD_TEST( result_differs( r, room_now, &g_out ) ); (field)--; } while(0)
  room_now->lam[ 0 ]++;
  FD_TEST( result_differs( r, room_now, &g_out ) );
  room_now->lam[ 0 ]--;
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

/* Reuse the same block across sparse and dense tag sets.  Guess
   rejection keeps the parsed writers, block reuse keeps nothing. */
static void
test_block_reuse( void ) {
  fd_exec_early_t * early = g_early[ FD_EXEC_EARLY_ON ];
  fd_hash_t bh = {0};
  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL, 0 );
  fd_pubkey_t hot = key_of( 1UL );
  typedef struct { early_out_t out; fd_pubkey_t key; early_store_t st; } result_t;
  result_t r = {0};
  r.out.key_off   = offsetof( result_t, key );
  r.out.store_off = offsetof( result_t, st );
  r.out.store_cnt = 1U;
  r.st.how        = STORE_DATA_ALL;
  ulong const sizes[] = { 32UL, 512UL, TAG_CNT };
  for( ulong n=0UL; n<3UL; n++ ) {
    fd_exec_early_publish( early, 7UL, 0UL, &g_txn[ 0 ], 1 );
    early_block_t * b = block_query( early, 7UL );
    FD_TEST( b && b->wr_tag[ tag_idx_of( &hot ) ][ 0 ]==1UL );
    for( ulong i=0UL; i<sizes[ n ]; i++ ) {
      /* Invert the odd multiplier of pubkey_hash64 to visit each row. */
      ulong row = (173UL*i) % TAG_CNT;
      r.key.ul[ 0 ] = (row<<52)*0xf1de83e19937733dUL;
      FD_TEST( tag_idx_of( &r.key )==row );
      tags_enter( b, i+TAG_SPAN, &r.key, 1UL, 0U );
      ov_publish( b, 0UL, i, &r.out, 0 );
      FD_TEST( b->tag[ row ][ (i%TAG_SPAN)/64UL ] && b->ov[ ov_idx_of( &r.key ) ][ 0 ].seq );
    }
    set_insert( b->suspect, n );
    if( n==1UL ) {
      block_reset_guesses( b );
      FD_TEST( b->wr_tag[ tag_idx_of( &hot ) ][ 0 ]==1UL );
      FD_TEST( !b->tag[ 173 ][ 0 ] && !b->ov[ 0 ][ 0 ].seq );
    }
    fd_exec_early_close( early, 7UL );
    FD_TEST( block_new( early, 7UL )==b );
    FD_TEST( !b->suspect[ 0 ] );
    for( ulong i=0UL; i<TAG_CNT; i++ ) for( ulong j=0UL; j<TAG_WORD; j++ )
      FD_TEST( !b->tag[ i ][ j ] && !b->wr_tag[ i ][ j ] );
    for( ulong i=0UL; i<OV_DIR_CNT; i++ ) for( ulong j=0UL; j<OV_SLOTS_PER; j++ )
      FD_TEST( !b->ov[ i ][ j ].seq );
    fd_exec_early_close( early, 7UL );
  }
}

/* Change just the generation, leaving the header and account bytes
   intact.  Neither reader may use the header if the owner replaced
   the result between fetching it and checking the generation again. */
static early_res_t * observed;
static int           replace_result;
static int           headers_read;
static int           headers_used;

static void
read_step( ulong const * state,
           int           using_header ) {
  if( !observed || state!=&observed->state ) return;
  if( using_header ) {
    headers_used++;
  } else {
    headers_read++;
    if( replace_result ) observed->state += RES_MAX<<2; /* next id at the same index, also KEPT */
  }
}

static void
test_result_generation( void ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * T     = g_tile [ FD_EXEC_EARLY_ON ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile [ FD_EXEC_EARLY_ON ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  fd_bank_t * ref  = bank_new( root, 2UL, &bh );
  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 500000UL, 0 );
  fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ], 1 );
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  FD_TEST( poll( H ) );
  early_block_t * b = block_query( early, bank->idx );
  ulong word = b->ent[ 0 ].state;
  FD_TEST( ENT_ST( word )==ENT_DONE );
  ulong id = ENT_ID( word );
  early_res_t * res = &tile_shm( early, ENT_TILE( word ) )->res[ id%RES_MAX ];
  ulong kept = res->state;
  FD_TEST( kept==((id<<2)|RES_KEPT) );

  for( int replace=0; replace<2; replace++ ) {
    replace_result = replace;
    observed = res;
    fd_pubkey_t key = key_of( 1UL );
    ulong lamports, len;
    int executable;
    uchar owner[32], data[1];
    headers_read = headers_used = 0;
    int hit = ov_find_latest( early, b, &key, 1UL, bank->bank_seq, 0UL, 0,
                              data, sizeof(data), &lamports, &executable, owner, &len, NULL, NULL, NULL );
    FD_TEST( headers_read==1 && headers_used==!replace && hit==!replace );
    if( hit ) FD_TEST( lamports==FUNDS+500000UL && !len );
    res->state = kept;

    int looked;
    headers_read = headers_used = 0;
    set_insert( b->suspect, 0UL );
    FD_TEST( find_suspect( H, g_mini->runtime, bank, b, 0UL, &looked )==ULONG_MAX );
    FD_TEST( headers_read==1 && headers_used==!replace && looked==!replace );
    res->state = kept;
    observed = NULL;
  }
  FD_TEST( turn( T, bank, 0UL ) );
  turn( NULL, ref, 0UL );
  same_state( bank, ref );
  fd_exec_early_close( early, bank->idx );
  FD_LOG_NOTICE(( "PASS: test_result_generation" ));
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

/* Opens and closes a block with one transfer.  Returns whether it was run
   early, and with do_turn whether the turn took the result. */
static int
brake_block( ulong root,
             ulong slot,
             int   do_turn ) {
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * T     = g_tile[ FD_EXEC_EARLY_ON ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ FD_EXEC_EARLY_ON ][ 1 ];
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, slot, &bh );
  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL, 0 );
  fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ], 1 );
  fd_exec_early_open_bank( early, NULL, bank, 0 ); /* as the replay tile does */
  T->quiet_until = H->quiet_until = 0L;
  ulong runs = H->metrics.run[ FD_EXEC_EARLY_RUN_KEPT ];
  while( poll( H ) ) {}
  int ran = H->metrics.run[ FD_EXEC_EARLY_RUN_KEPT ]!=runs;
  if( do_turn ) FD_TEST( turn( T, bank, 0UL )==ran );
  fd_exec_early_close( early, bank->idx );
  return ran;
}

/* Blocks do without early runs for a while after too few were of use */
static void
test_brake( void ) {
  ulong              root  = reset();
  fd_exec_early_t *  early = g_early[ FD_EXEC_EARLY_ON ];
  early_tile_shm_t * a     = tile_shm( early, 0UL );
  early_tile_shm_t * b     = tile_shm( early, 1UL );
  ulong braked = early->braked_cnt;

  /* A turn counts on the tile that has it */
  FD_TEST( brake_block( root, 2UL, 1 ) && a->took==1UL && !a->lost && !b->took && !b->lost );

  /* and one that finds the run under way is for nothing */
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL, 0 );
  fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ], 1 );
  fd_exec_early_open_bank( early, NULL, bank, 0 );
  FD_TEST( !find_new_ex( g_tile[ FD_EXEC_EARLY_ON ][ 1 ], early, block_query( early, bank->idx ), 0UL, NULL, 0 ) );
  FD_TEST( !turn( g_tile[ FD_EXEC_EARLY_ON ][ 0 ], bank, 0UL ) );
  fd_exec_early_close( early, bank->idx );
  FD_TEST( a->took==1UL && a->lost==1UL && !b->took && !b->lost );

  /* Too few to judge, although all are for nothing: they add up */
  b->lost = BRAKE_MIN-3UL;
  FD_TEST( brake_block( root, 2UL, 0 ) && !early->took0 && !early->lost0 );
  /* BRAKE_NUM in BRAKE_DEN is enough, one less is not */
  ulong enough = ( BRAKE_MIN*BRAKE_NUM+BRAKE_DEN-1UL )/BRAKE_DEN;
  a->lost = 0UL; a->took = enough; b->lost = BRAKE_MIN-enough;
  FD_TEST( brake_block( root, 2UL, 0 ) && early->lost0==b->lost );
  a->took += enough-1UL; b->lost += BRAKE_MIN-enough+1UL;
  root = reset_keep_counts();
  FD_TEST( brake_block( root, 2UL, 0 ) && !early->brake ); /* once may be chance */
  b->lost += BRAKE_MIN;
  for( ulong i=0UL; i<BRAKE_BLOCKS; i++ ) {
    FD_TEST( !brake_block( root, 2UL, 0 ) );
    b->lost++; /* what was under way when the brake was set is not judged */
    if( i%4UL==3UL ) root = reset_keep_counts();
  }
  FD_TEST( early->braked_cnt-braked==BRAKE_BLOCKS );
  root = reset_keep_counts();
  FD_TEST( brake_block( root, 2UL, 1 ) ); /* tries again */
  b->lost += BRAKE_MIN;
  FD_TEST( !brake_block( root, 2UL, 1 ) ); /* to no avail */
  early->brake = 1UL;
  FD_TEST( brake_block( root, 2UL, 0 ) );
  a->took += BRAKE_MIN;
  FD_TEST( brake_block( root, 2UL, 0 ) && !early->brake );
  b->lost += BRAKE_MIN;
  FD_TEST( brake_block( root, 2UL, 0 ) && !early->brake ); /* from the start again */

  /* The mode that compares is never held back: it would compare less */
  fd_exec_early_t * check = g_early[ FD_EXEC_EARLY_VERIFY ];
  tile_shm( check, 0UL )->lost += 2UL*BRAKE_MIN;
  brake_next( check );
  tile_shm( check, 0UL )->lost += 2UL*BRAKE_MIN;
  brake_next( check );
  FD_TEST( !check->brake );
  reset();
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

  forget( early );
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
  FD_TEST( find_new_ex( T, early, b, 0UL , NULL, 0 )==0UL );
  FD_TEST( should_wait_for_at( early, b, 1UL, 0UL , 0UL )==1 );
  ulong gw0 = H->metrics.gated_waits;
  FD_TEST( find_new_ex( H, early, b, 0UL , NULL, 0 )==2UL );
  FD_TEST( H->metrics.gated_waits==gw0+1UL );

  /* tx 2 is ENT_RUN on false_wr (2): tx 3 must NOT be gated! */
  FD_TEST( should_wait_for_at( early, b, 3UL, 0UL , 0UL )==0 );
  FD_TEST( find_new_ex( H, early, b, 0UL , NULL, 0 )==3UL );

  /* Once tx 0 finishes (ENT_DONE), tx 1 unblocks immediately to chain! */
  b->ent[ 0 ].state = ENT_DONE_AT( 0UL, 0UL );
  FD_TEST( should_wait_for_at( early, b, 1UL, 0UL , 0UL )==0 );
  FD_TEST( find_new_ex( H, early, b, 0UL , NULL, 0 )==1UL );

  /* Beyond the urgent window, the best score has to wait for tx 1.
     The remaining two tie.  The earlier one is now first in line. */
  ulong const u = FD_EXEC_EARLY_URGENT;
  for( ulong j=4UL; j<u; j++ ) fd_exec_early_publish( early, bank->idx, j, &g_txn[ 2 ], -1 );
  fd_exec_early_publish( early, bank->idx, u,     &g_txn[ 1 ], 1 );
  fd_exec_early_publish( early, bank->idx, u+1UL, &g_txn[ 2 ], 1 );
  fd_exec_early_publish( early, bank->idx, u+2UL, &g_txn[ 3 ], 1 );
  b->hint[ u     ].cu = 1400000U;
  b->hint[ u+1UL ].cu = 1000U;
  b->hint[ u+2UL ].cu = 1000U+(uint)PULL_PER_TURN;
  ulong ahead = H->metrics.pull_ahead;
  gw0 = H->metrics.gated_waits;
  FD_TEST( find_new_ex( H, early, b, 0UL , NULL, 0 )==u+1UL );
  FD_TEST( H->metrics.gated_waits==gw0+1UL && H->metrics.pull_ahead==ahead );

  fd_exec_early_close( early, bank->idx );

  /* A full window of ties, all gated except its last member.  One
     urgent writer is taking its turn and the others have results,
     so all 64 bits of the candidate mask are in use. */
  ulong last = u+FD_EXEC_EARLY_WINDOW-1UL;
  for( ulong j=0UL; j<=last; j++ )
    fd_exec_early_publish( early, bank->idx, j, &g_txn[ j==last ? 2UL : 1UL ], 1 );
  b = block_query( early, bank->idx );
  for( ulong j=0UL; j<u; j++ ) b->ent[ j ].state = ENT_DONE_AT( 0UL, j );
  b->ent[ 1 ].state = ENT_TURN;
  for( ulong j=u; j<=last; j++ ) {
    b->hint[ j ].prog = 0U;
    b->hint[ j ].cu   = (uint)( (j-u)*PULL_PER_TURN ); /* equal negative scores */
  }
  gw0 = H->metrics.gated_waits;
  FD_TEST( find_new_ex( H, early, b, 0UL , NULL, 0 )==last );
  FD_TEST( H->metrics.gated_waits-gw0==FD_EXEC_EARLY_WINDOW-1UL && H->metrics.pull_ahead==ahead );

  fd_exec_early_close( early, bank->idx );
}

/* Transactions that wait for others (FD_EXEC_EARLY_PARK) */

static ulong
name_at( early_block_t const * b,
         ulong                 idx,
         ulong                 acct ) {
  fd_pubkey_t   key = key_of( acct );
  ulong         cnt;
  early_name_t const * has = names_get( b, idx, &cnt );
  for( ulong a=0UL; a<cnt; a++ ) if( ( has[ a ].name&~1UL )==name_of( &key ) ) return a;
  FD_LOG_ERR(( "transaction %lu does not name account %lu", idx, acct ));
}

/* As if transaction idx had left a result that changed acct, or not */
static void
known( early_block_t * b,
       ulong           idx,
       ulong           acct,
       int             changed,
       int             shown ) {
  ulong a = name_at( b, idx, acct );
  memset( &b->know[ idx ], 0, sizeof(early_know_t) );
  memset( b->know[ idx ].need, 0xff, sizeof(b->know[ idx ].need) );
  if( changed ) b->know[ idx ].changed[ a/64UL ] = 1UL<<( a%64UL );
  if( shown   ) b->know[ idx ].shown  [ a/64UL ] = 1UL<<( a%64UL );
  b->know[ idx ].has = 1UL;
}

/* anew forgets the ways that transaction idx found past others */
static void
anew( early_block_t * b,
      ulong           idx ) {
  ulong cnt;
  early_name_t const * name = names_get( b, idx, &cnt );
  for( ulong a=0UL; a<cnt; a++ ) ( (uint *)( name+cnt ) )[ a ] = name[ a ].before;
}

static ulong
waits( fd_exec_early_t * early,
       early_block_t *   b,
       ulong             idx ) {
  int done;
  return waits_for( early, b, idx, &done );
}

/* From now on transfers are thought to change account acct, or not to */
static void
learn( fd_exec_early_t *     early,
       early_block_t const * b,
       ulong                 acct,
       int                   changed ) {
  fd_pubkey_t key = key_of( acct );
  for( ulong k=0UL; k<8UL; k++ ) pwrote_record( early, name_of( &key ), b->hint[ 0 ].prog, changed );
}

static void
test_parked( void ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * T     = g_tile[ FD_EXEC_EARLY_ON ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ FD_EXEC_EARLY_ON ][ 1 ];
  int const              park_ = early->park;
  early->park = 1;
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );

  /* 0, 1, 3 and 4 name account 1, and all but 4 change it as far as
     anybody knows; 2 and 5 are for themselves */
  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 100000UL, 0 );
  transfer( &g_txn[ 1 ], &bh, 3UL, 1UL, 100000UL, 0 );
  transfer( &g_txn[ 2 ], &bh, 4UL, 2UL, 100000UL, 0 );
  transfer( &g_txn[ 3 ], &bh, 5UL, 1UL, 100000UL, 0 );
  transfer( &g_txn[ 4 ], &bh, 6UL, 1UL, 100000UL, 0 );
  transfer( &g_txn[ 5 ], &bh, 7UL, 9UL, 100000UL, 0 );
  for( ulong i=0UL; i<6UL; i++ ) fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], 1 );
  early_block_t * b = block_query( early, bank->idx );
  FD_TEST( b->hint[ 0 ].prog );
  FD_TEST( !waits( early, b, 1UL ) ); /* nobody knows anything */
  learn( early, b, 1UL, 1 );
  learn( early, b, 2UL, 0 );
  fd_pubkey_t other = key_of( 9UL );
  for( ulong k=0UL; k<8UL; k++ ) pwrote_record( early, name_of( &other ), b->hint[ 0 ].prog+2U, 1 );

  /* The one with the longest chain behind it first.  1 waits for 0, 3 for
     1 and 4 for 3: each for the last one. */
  ulong asked = H->metrics.asked, held = H->metrics.gated_waits, ahead = H->metrics.pull_ahead;
  FD_TEST( find_parked( T, early, b, 0UL, 0 )==0UL );
  FD_TEST( b->weight[ 0 ]>b->weight[ 1 ] && b->weight[ 1 ]>b->weight[ 3 ] && b->weight[ 3 ]>b->weight[ 4 ] && b->weight[ 4 ]==b->weight[ 2 ] );
  FD_TEST( find_parked( H, early, b, 0UL, 0 )==2UL );
  FD_TEST( find_parked( H, early, b, 0UL, 0 )==5UL );
  FD_TEST( find_parked( H, early, b, 0UL, 0 )==ULONG_MAX );
  FD_TEST( H->metrics.asked-asked==5UL && H->metrics.gated_waits-held==3UL && H->metrics.pull_ahead==ahead );
  FD_TEST( b->wait_head[ 0 ]==2U && b->wait_head[ 1 ]==4U && b->wait_head[ 3 ]==5U );
  FD_TEST( bit_test( b->parked, 1UL ) && bit_test( b->parked, 3UL ) && bit_test( b->parked, 4UL ) && !b->cand[ 0 ] );

  /* Nobody asks again, whatever else is committed */
  b->turns++; b->ov_gen++; b->ent[ 2 ].state = ENT_COMMITTED;
  wake( T, b, 2UL );
  FD_TEST( find_parked( H, early, b, 0UL, 0 )==ULONG_MAX && H->metrics.asked-asked==5UL );

  /* 0 leaves a result that shows the change: 1 reads that, 3 and 4 wait on */
  known( b, 0UL, 1UL, 1, 1 );
  b->ent[ 0 ].state = ENT_DONE_AT( 0UL, 0UL );
  ulong woken = T->metrics.woken;
  wake( T, b, 0UL );
  FD_TEST( T->metrics.woken-woken==1UL && !bit_test( b->parked, 1UL ) && bit_test( b->cand, 1UL ) && !b->wait_head[ 0 ] );
  FD_TEST( find_parked( H, early, b, 0UL, 0 )==1UL && find_parked( H, early, b, 0UL, 0 )==ULONG_MAX && H->metrics.asked-asked==6UL );

  /* What a result showed counts, and not what others did */
  known( b, 1UL, 1UL, 0, 0 ); /* 1 did not change it */
  {
    ulong a = name_at( b, 3UL, 1UL ), cnt;
    early_name_t const * name = names_get( b, 3UL, &cnt );
    uint const * way = (uint const *)( name+cnt )+a;
    FD_TEST( before_idx( *way )==1UL && *way==name[ a ].before );
    FD_TEST( !waits( early, b, 3UL ) );
    FD_TEST( before_idx( *way )==0UL && *way ); /* the next time it goes right to 0 */
  }
  bit_set( b->stale, 0UL );   /* so 3 is about what 0 left, which is going to be made again */
  FD_TEST( waits( early, b, 3UL )==1UL );
  bit_clear( b->stale, 0UL );
  known( b, 1UL, 1UL, 1, 1 );
  anew( b, 3UL );
  FD_TEST( waits( early, b, 3UL )==2UL ); /* still under way */
  b->ent[ 1 ].state = ENT_DONE_AT( 0UL, 1UL );
  FD_TEST( !waits( early, b, 3UL ) );
  learn( early, b, 1UL, 0 ); learn( early, b, 1UL, 0 );
  b->ent[ 1 ].state = ENT_TURN;
  FD_TEST( waits( early, b, 3UL )==2UL );
  known( b, 3UL, 1UL, 0, 0 );
  memset( b->know[ 3 ].need, 0, sizeof(b->know[ 3 ].need) );
  FD_TEST( !waits( early, b, 3UL ) ); /* it does not depend on the account */

  /* A large account cannot be read from a result: wait for the commit,
     unless it is about other parts of it */
  known( b, 1UL, 1UL, 1, 0 );
  b->ent[ 1 ].state = ENT_DONE_AT( 0UL, 1UL );
  known( b, 3UL, 1UL, 0, 0 );
  b->know[ 1 ].part_cnt = 1UL;
  b->know[ 1 ].part[ 0 ].idx = name_at( b, 1UL, 1UL ); b->know[ 1 ].part[ 0 ].written = 6UL;
  FD_TEST( waits( early, b, 3UL )==2UL );
  b->know[ 3 ].part_cnt = 1UL;
  b->know[ 3 ].part[ 0 ].idx = name_at( b, 3UL, 1UL );
  b->know[ 3 ].part[ 0 ].read = 9UL; b->know[ 3 ].part[ 0 ].written = 16UL;
  FD_TEST( !waits( early, b, 3UL ) );
  b->know[ 3 ].part[ 0 ].read = 2UL;
  FD_TEST( waits( early, b, 3UL )==2UL );
  b->know[ 3 ].part[ 0 ].read = 0UL; b->know[ 3 ].part[ 0 ].written = 4UL;
  FD_TEST( waits( early, b, 3UL )==2UL );
  b->know[ 3 ].has = 0UL; /* never ran: as others fared */
  FD_TEST( !waits( early, b, 3UL ) );
  learn( early, b, 1UL, 1 ); learn( early, b, 1UL, 1 ); learn( early, b, 1UL, 1 );
  int done;
  FD_TEST( waits_for( early, b, 3UL, &done )==2UL && done );

  /* It has a result already: only the commit helps, and does */
  wake( H, b, 1UL );
  FD_TEST( bit_clear( b->cand, 3UL ) );
  park( H, b, 3UL, 1UL, 1 );
  FD_TEST( b->wait_head[ 1 ]==4U && bit_test( b->parked, 3UL ) );
  park( H, b, 3UL, 0UL, 1 ); /* in one list at a time */
  FD_TEST( !b->wait_head[ 0 ] );
  b->ent[ 1 ].state = ENT_COMMITTED;
  wake( T, b, 1UL );
  FD_TEST( bit_test( b->cand, 3UL ) && !bit_test( b->parked, 3UL ) );

  /* What is over before the list is written wakes whoever wrote it */
  FD_TEST( bit_clear( b->cand, 3UL ) );
  park( H, b, 3UL, 1UL, 1 );
  FD_TEST( bit_test( b->cand, 3UL ) && !bit_test( b->parked, 3UL ) && !b->wait_head[ 1 ] );
  FD_TEST( bit_clear( b->cand, 3UL ) );
  park( H, b, 3UL, 0UL, 0 ); /* has left a result meanwhile */
  FD_TEST( bit_test( b->cand, 3UL ) && !bit_test( b->parked, 3UL ) );
  fd_exec_early_close( early, bank->idx );

  /* One that never is run early changes accounts too */
  bank = bank_new( root, 3UL, &bh );
  fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ],  0 );
  fd_exec_early_publish( early, bank->idx, 1UL, &g_txn[ 1 ],  1 );
  b = block_query( early, bank->idx );
  FD_TEST( ENT_ST( b->ent[ 0 ].state )==ENT_BAD );
  FD_TEST( find_parked( H, early, b, 0UL, 0 )==ULONG_MAX && b->wait_head[ 0 ]==2U && !b->commit_low );
  /* A guess that was wrong: all begin anew */
  block_reset_guesses( b );
  FD_TEST( !b->wait_head[ 0 ] && !b->parked[ 0 ] && b->cand[ 0 ]==3UL );
  fd_exec_early_close( early, bank->idx );

  /* Accounts from lookup tables: the first is writable, the second not */
  bank = bank_new( root, 4UL, &bh );
  fd_pubkey_t alt[ 2 ] = { key_of( 1UL ), key_of( 2UL ) };
  g_txn[ 6 ] = g_txn[ 5 ];
  TXN( &g_txn[ 6 ] )->addr_table_adtl_cnt          = 2;
  TXN( &g_txn[ 6 ] )->addr_table_adtl_writable_cnt = 1;
  fd_exec_early_publish_memo( early, bank->idx, 0UL, &g_txn[ 6 ], -1, fd_type_pun_const( alt ), 2UL, 0UL, 0UL );
  fd_exec_early_publish     ( early, bank->idx, 1UL, &g_txn[ 1 ],  1 );
  fd_exec_early_publish     ( early, bank->idx, 2UL, &g_txn[ 2 ],  1 );
  fd_exec_early_publish_memo( early, bank->idx, 3UL, &g_txn[ 6 ],  1, fd_type_pun_const( alt ), 2UL, 0UL, 0UL );
  b = block_query( early, bank->idx );
  learn( early, b, 1UL, 1 );
  for( ulong k=0UL; k<4UL; k++ ) learn( early, b, 2UL, 1 );
  FD_TEST( waits( early, b, 1UL )==1UL && !waits( early, b, 2UL ) );
  b->ent[ 1 ].state = ENT_COMMITTED; b->ent[ 0 ].state = ENT_COMMITTED;
  FD_TEST( waits( early, b, 3UL )==3UL ); /* 2 writes to what it reads */

  /* What transactions of another program do to account 9 says nothing */
  fd_exec_early_publish( early, bank->idx, 4UL, &g_txn[ 5 ], 1 );
  FD_TEST( name_at( b, 3UL, 9UL ) && !waits( early, b, 4UL ) );
  learn( early, b, 9UL, 1 );
  FD_TEST( waits( early, b, 4UL )==4UL );
  fd_exec_early_close( early, bank->idx );

  /* The last of all that it has to wait for, whichever account that is about */
  bank = bank_new( root, 5UL, &bh );
  ulong const both[ 2 ][ 2 ] = { { 1UL, 2UL }, { 2UL, 1UL } };
  for( ulong i=0UL; i<2UL; i++ ) {
    fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ i ? 2UL : 0UL ], 1 );
    fd_exec_early_publish( early, bank->idx, 1UL, &g_txn[ i ? 0UL : 2UL ], 1 );
    transfer_more( &g_txn[ 7 ], &bh, 7UL, 9UL, 1UL, 0, both[ i ], 2UL );
    fd_exec_early_publish( early, bank->idx, 2UL, &g_txn[ 7 ], 1 );
    b = block_query( early, bank->idx );
    learn( early, b, 1UL, 1 ); learn( early, b, 2UL, 1 );
    FD_TEST( waits( early, b, 2UL )==2UL );
    fd_exec_early_close( early, bank->idx );
  }

  /* Two accounts of the same row, both in the same transaction: each is
     found behind the other */
  ulong twin = 1000UL;
  fd_pubkey_t hot = key_of( 300UL ), near = key_of( twin );
  while( tag_idx_of( &near )!=tag_idx_of( &hot ) ) near = key_of( ++twin );
  ulong const pair[ 2 ] = { 300UL, twin };
  transfer_more( &g_txn[ 8 ], &bh, 0UL, 9UL, 1UL, 0, pair, 2UL );
  fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 8 ], 1 );
  for( ulong i=0UL; i<2UL; i++ ) {
    transfer_more( &g_txn[ 9+i ], &bh, 1UL+i, 10UL+i, 1UL, 0, pair+i, 1UL );
    fd_exec_early_publish( early, bank->idx, 1UL+i, &g_txn[ 9+i ], 1 );
  }
  b = block_query( early, bank->idx );
  learn( early, b, 300UL, 1 ); learn( early, b, twin, 1 );
  FD_TEST( waits( early, b, 1UL )==1UL && waits( early, b, 2UL )==1UL );
  fd_exec_early_close( early, bank->idx );

  /* One that others only read behind is ahead of one with nobody behind */
  fd_exec_early_publish     ( early, bank->idx, 0UL, &g_txn[ 1 ], 1 );
  fd_exec_early_publish     ( early, bank->idx, 1UL, &g_txn[ 2 ], 1 );
  TXN( &g_txn[ 6 ] )->addr_table_adtl_writable_cnt = 0;
  fd_exec_early_publish_memo( early, bank->idx, 2UL, &g_txn[ 6 ], 1, fd_type_pun_const( alt+1UL ), 1UL, 0UL, 0UL );
  b = block_query( early, bank->idx );
  ahead = H->metrics.pull_ahead;
  FD_TEST( find_parked( H, early, b, 0UL, 0 )==1UL && b->weight[ 1 ]>b->weight[ 0 ] && H->metrics.pull_ahead==ahead+1UL );
  fd_exec_early_close( early, bank->idx );
  early->park = park_;
}

/* The same with transactions that run: one waits for a commit, and one
   whose result went stale is made again once, not after each commit */
static void
test_parked_turns( int mode ) {
  ulong                  root  = reset();
  fd_exec_early_t *      early = g_early[ mode ];
  fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
  int const              park_ = early->park;
  early->park = 1;
  fd_hash_t bh;
  for( int blind=0; blind<2; blind++ ) {
    fd_bank_t * bank = bank_new( root, 2UL, &bh );
    fd_bank_t * ref  = bank_new( root, 2UL, &bh );
    /* 12 is made by 0, and 1 and 2 pay into it; 3 pays from it */
    ulong const N = 5UL;
    transfer( &g_txn[ 0 ], &bh, 0UL, 12UL, 3000000000UL, 0 );
    transfer( &g_txn[ 1 ], &bh, 1UL, 12UL, 1000000UL,    0 );
    transfer( &g_txn[ 2 ], &bh, 2UL, 12UL, 1000000UL,    0 );
    ulong const more = 12UL;
    transfer_more( &g_txn[ 3 ], &bh, 3UL, 4UL, 1000000UL, 0, &more, 1UL );
    transfer( &g_txn[ 4 ], &bh, 5UL, 6UL,  1000000UL,    0 );
    forget( early );
    for( ulong i=0UL; i<N; i++ ) fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], i<3UL ? -1 : 1 );
    fd_exec_early_open( early, bank->idx, bank->bank_seq );
    early_block_t * b = block_query( early, bank->idx );
    if( !blind ) learn( early, b, 12UL, 1 );
    ulong runs = H->metrics.run[ FD_EXEC_EARLY_RUN_KEPT ], again = H->metrics.again;
    while( poll( H ) ) {}
    FD_TEST( H->metrics.run[ FD_EXEC_EARLY_RUN_KEPT ]-runs==( blind ? 2UL : 1UL ) );
    FD_TEST( ENT_ST( b->ent[ 3 ].state )==( blind ? ENT_DONE : ENT_NONE ) );
    learn( early, b, 12UL, 1 );
    for( ulong i=0UL; i<3UL; i++ ) {
      turn( T, bank, i ); turn( NULL, ref, i );
      learn( early, b, 12UL, 1 );
      while( poll( H ) ) {}
      if( i<2UL ) {
        FD_TEST( H->metrics.again==again && bit_test( b->parked, 3UL ) && b->wait_head[ 2 ]==4U );
        FD_TEST( bit_test( b->stale, 3UL )==blind );
      }
    }
    FD_TEST( H->metrics.run[ FD_EXEC_EARLY_RUN_KEPT ]-runs==( blind ? 3UL : 2UL ) && H->metrics.again-again==(ulong)blind );
    FD_TEST( !bit_test( b->stale, 3UL ) && !bit_test( b->parked, 3UL ) );
    int const takes = mode!=FD_EXEC_EARLY_VERIFY;
    ulong const good = T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN ]+T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ];
    FD_TEST( turn( T, bank, 3UL )==takes && turn( T, bank, 4UL )==takes );
    FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN ]+T->metrics.turn[ FD_EXEC_EARLY_TURN_TAKEN_MOVED ]-good==2UL );
    turn( NULL, ref, 3UL ); turn( NULL, ref, 4UL );
    same_state( bank, ref );
    FD_TEST( balance( bank, 12UL )==balance( ref, 12UL ) );
    fd_exec_early_close( early, bank->idx );
  }

  /* A result wakes who waits for it, and they read it from there */
  {
    fd_bank_t * bank = bank_new( root, 2UL, &bh );
    fd_bank_t * ref  = bank_new( root, 2UL, &bh );
    transfer( &g_txn[ 0 ], &bh, 0UL, 12UL, 3000000000UL, 0 ); /* makes the account */
    transfer( &g_txn[ 1 ], &bh, 1UL, 12UL, 1000000UL,    0 );
    for( ulong i=0UL; i<2UL; i++ ) fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], 1 );
    fd_exec_early_open( early, bank->idx, bank->bank_seq );
    early_block_t * b = block_query( early, bank->idx );
    learn( early, b, 12UL, 1 );
    FD_TEST( find_parked( T, early, b, 0UL, 0 )==0UL );
    while( poll( H ) ) {}
    FD_TEST( b->wait_head[ 0 ]==2U );
    b->ent[ 0 ].state = ENT_NONE;
    run_over( T, b, 0UL, ENT_NONE );
    ulong runs = H->metrics.run[ FD_EXEC_EARLY_RUN_KEPT ], shown = H->metrics.overlay_reads;
    while( poll( H ) ) {}
    FD_TEST( H->metrics.run[ FD_EXEC_EARLY_RUN_KEPT ]-runs==2UL && H->metrics.overlay_reads>shown );
    /* The first one made the account, the second moves lamports to it */
    for( ulong i=0UL; i<2UL; i++ ) {
      ulong at = name_at( b, i, 12UL );
      FD_TEST( b->know[ i ].has && ( b->know[ i ].changed[ at/64UL ]>>( at%64UL )&1UL )==!i );
    }
    int const takes = mode!=FD_EXEC_EARLY_VERIFY;
    for( ulong i=0UL; i<2UL; i++ ) { FD_TEST( turn( T, bank, i )==takes ); turn( NULL, ref, i ); }
    same_state( bank, ref );
    FD_TEST( balance( bank, 12UL )==balance( ref, 12UL ) );
    fd_exec_early_close( early, bank->idx );
  }

  /* A run that is given up is a candidate again, and one on a kept path
     wakes as a commit does */
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  transfer( &g_txn[ 0 ], &bh, 0UL, 12UL, 3000000000UL, 0 );
  transfer( &g_txn[ 1 ], &bh, 1UL, 12UL, 1000000UL,    0 );
  for( ulong i=0UL; i<2UL; i++ ) fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], i ? 1 : -1 );
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  early_block_t * b = block_query( early, bank->idx );
  learn( early, b, 12UL, 1 );
  while( poll( H ) ) {}
  FD_TEST( b->wait_head[ 0 ]==2U );
  uint turns = b->turns;
  fd_exec_early_passed( T, bank, 0UL );
  FD_TEST( ENT_ST( b->ent[ 0 ].state )==ENT_COMMITTED && b->turns==turns+1U && bit_test( b->cand, 1UL ) );
  FD_TEST( find_parked( H, early, b, 0UL, 0 )==1UL && !bit_test( b->cand, 1UL ) );
  b->ent[ 1 ].state = ENT_NONE;
  run_over( H, b, 1UL, ENT_NONE );
  FD_TEST( bit_test( b->cand, 1UL ) );
  fd_exec_early_close( early, bank->idx );
  early->park = park_;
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

  /* Run parent tx 1 before installing a prediction.  Re-arm the same
     child with a corrected time, reusing the same guess_state address. */
  FD_TEST( poll( H ) );
  fd_runtime_t * rt = g_mini->runtime;
  early_guess_t const * g = &early->guess_state;
  fd_sol_sysvar_clock_t clk;
  fd_block_footer_t footer;
  memset( &footer, 0, sizeof(footer) );
  footer.bank_hash                 = expected_bank_hash;
  footer.block_producer_time_nanos = (ulong)ref_clk.unix_timestamp * 1000000000UL;
  footer.block_producer_time_nanos += 5000000000UL;
  fd_exec_early_guess_arm( early, rt->accdb, parent, predicted_child_idx, 3UL, &footer, &expected_poh );
  FD_TEST( early->guess );
  H->guess_bank.bank_seq = GUESS_BANK_SEQ_BASE | g->guess_seq;
  install_guess_sysvars( H, rt, &H->guess_bank, g );
  FD_TEST( fd_sysvar_cache_clock_read( rt->sysvar_cache, &clk ) && clk.unix_timestamp==ref_clk.unix_timestamp+5L );
  guess_close( early );
  footer.block_producer_time_nanos -= 5000000000UL;
  fd_exec_early_guess_arm( early, rt->accdb, parent, predicted_child_idx, 3UL, &footer, &expected_poh );
  FD_TEST( early->guess && H->sysvar_guess_seq!=g->guess_seq );

  ulong copies = H->metrics.cross_sysvar_copies;
  ulong again  = H->metrics.payer_again;
  ulong cr0 = H->metrics.cross_runs;
  ulong ct0 = T->metrics.cross_taken;
  ulong mp0 = fd_exec_early_guess_mispredicts( early );

  /* The corrected cache must be visible on the first run.  A payer
     retry and the next three transactions reuse that installation. */
  g_retry_guess = 1;
  FD_TEST( poll( H ) && !g_retry_guess && H->metrics.payer_again==again+1UL );
  FD_TEST( fd_sysvar_cache_clock_read( rt->sysvar_cache, &clk ) && clk.unix_timestamp==ref_clk.unix_timestamp );
  while( poll( H ) ) {}
  FD_TEST( H->metrics.cross_runs-cr0==4UL && H->metrics.cross_sysvar_copies==copies+1UL );

  /* An intervening ordinary runtime refresh invalidates the cache. */
  fd_runtime_sysvar_cache_refresh( rt, parent );
  FD_TEST( fd_sysvar_cache_clock_read( rt->sysvar_cache, &clk ) && clk.slot==2UL );
  install_guess_sysvars( H, rt, &H->guess_bank, g );
  FD_TEST( H->metrics.cross_sysvar_copies==copies+2UL );
  FD_TEST( fd_sysvar_cache_clock_read( rt->sysvar_cache, &clk ) && clk.slot==3UL );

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

    /* A block that starts without early runs ends the guess for it, and
       that for another child of the same parent. */
    for( ulong other=0UL; other<2UL; other++ ) {
      fd_exec_early_publish( early, child->idx, 0UL, &g_txn[ 1 ], 1 );
      fd_exec_early_guess_arm( early, g_mini->runtime->accdb, parent, child->idx, 3UL, &footer, &expected_poh );
      FD_TEST( early->guess );
      fd_exec_early_skip_bank( early, child->idx+other );
      FD_TEST( !early->guess && !early->open && !!block_query( early, child->idx )==(int)other );
      fd_exec_early_close( early, child->idx );
      while( poll( H ) ) {}
    }
  }
}

static ulong g_left;

static void *
leave_guess( void * arg ) {
  early_tile_shm_t * s = arg;
  fd_log_sleep( 50000000L );
  FD_VOLATILE( g_left ) = 1UL;
  FD_VOLATILE( s->on  ) = 0UL;
  return NULL;
}

/* What closes a guess early stops who runs under it, and who closes it
   for good waits for them.  A block is only taken to have changed a
   program if it did. */
static void
test_guess_drain( void ) {
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * T     = g_tile[ FD_EXEC_EARLY_ON ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ FD_EXEC_EARLY_ON ][ 1 ];
  fd_runtime_t *         rt    = g_mini->runtime;
  fd_hash_t              bh;
  fd_block_footer_t      footer;
  memset( &footer, 0, sizeof(footer) );
  for( ulong end=0UL; end<3UL; end++ ) {
    ulong       root   = reset();
    fd_bank_t * parent = bank_new( root, 2UL, &bh );
    ulong       child  = parent->idx+1UL;
    transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL, 1 ); /* names the loader, and changes no program */
    transfer( &g_txn[ 1 ], &bh, 4UL, 5UL, 1000000UL, 0 );
    fd_exec_early_publish( early, parent->idx, 0UL, &g_txn[ 0 ], 1 );
    fd_exec_early_publish( early, child,       0UL, &g_txn[ 1 ], 1 );
    fd_exec_early_open( early, parent->idx, parent->bank_seq );
    fd_exec_early_guess_drain_begin( early ); /* there is none */
    FD_TEST( !early->draining );
    turn( T, parent, 0UL );
    FD_TEST( !block_query( early, parent->idx )->prog_written );
    fd_exec_early_guess_arm( early, rt->accdb, parent, child, 3UL, &footer, &bh );
    FD_TEST( early->guess );

    ulong tag = early->guess | ON_GUESS_BIT;
    T->shm->stop = H->shm->stop = 0U;
    H->shm->on = tag;
    g_left = 0UL;
    fd_exec_early_guess_drain_begin( early );
    FD_TEST( !early->guess && early->draining==tag && H->shm->stop && !T->shm->stop );
    fd_exec_early_guess_drain_begin( early );
    FD_TEST( early->draining==tag );
    pthread_t t;
    FD_TEST( !pthread_create( &t, NULL, leave_guess, H->shm ) );
    if(      end==0UL ) fd_exec_early_close( early, parent->idx );
    else if( end==1UL ) fd_exec_early_skip_bank( early, child );
    else                fd_exec_early_guess_arm( early, rt->accdb, parent, child, 3UL, &footer, &bh );
    FD_TEST( FD_VOLATILE_CONST( g_left ) && !early->draining && !!early->guess==( end==2UL ) );
    FD_TEST( !pthread_join( t, NULL ) );
    fd_exec_early_close( early, parent->idx );
    fd_exec_early_close( early, child );
    FD_TEST( !early->guess && !early->open );
  }

  /* Each kind of commit that changes a program, and one that does not */
  ulong       root = reset();
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL, 0 );
  fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ], 1 );
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  early_block_t * b   = block_query( early, bank->idx );
  fd_acc_t *      acc = rt->accounts.account;
  for( ulong kind=0UL; kind<6UL; kind++ ) {
    memset( acc, 0, sizeof(fd_acc_t) );
    acc->_writable = 1;
    acc->commit    = 1;
    if( kind==1UL ) acc->pd_write         = 1;
    if( kind==2UL ) acc->executable       = 1;
    if( kind==3UL ) acc->prior_executable = 1;
    if( kind==4UL ) memcpy( acc->owner,       fd_solana_bpf_loader_v4_program_id.key, 32UL );
    if( kind==5UL ) memcpy( acc->prior_owner, fd_solana_bpf_loader_v4_program_id.key, 32UL );
    b->prog_written = 0U;
    T->turn_block   = b;
    T->turn_idx     = 0UL;
    rt->accounts.account_cnt = 1UL;
    fd_exec_early_committed( T, rt );
    FD_TEST( !!b->prog_written==!!kind );
  }
  memset( acc, 0, sizeof(fd_acc_t) );
  rt->accounts.account_cnt = 0UL;
  fd_exec_early_close( early, bank->idx );

  /* Transactions whose turn comes too soon are left alone */
  root = reset();
  bank = bank_new( root, 2UL, &bh );
  forget( early );
  for( ulong i=0UL; i<6UL; i++ ) {
    transfer( &g_txn[ i ], &bh, i, ACCTS+i, 1000000UL, 0 );
    fd_exec_early_publish( early, bank->idx, i, &g_txn[ i ], 1 );
  }
  fd_exec_early_open( early, bank->idx, bank->bank_seq );
  b = block_query( early, bank->idx );
  FD_TEST( find_new_ex( H, early, b, 4UL , NULL, 0 )==4UL && find_new_ex( H, early, b, 4UL , NULL, 0 )==5UL && find_new_ex( H, early, b, 4UL , NULL, 0 )==ULONG_MAX );
  int looked;
  b->ent[ 0 ].state = ENT_NONE;
  set_insert( b->suspect, 0UL );
  FD_TEST( find_suspect( H, rt, bank, b, 4UL, &looked )==ULONG_MAX && ( b->suspect[ 0 ]&1UL ) );
  FD_TEST( find_suspect( H, rt, bank, b, 0UL, &looked )==ULONG_MAX && !( b->suspect[ 0 ]&1UL ) );
  FD_TEST( find_new_ex( H, early, b, 0UL , NULL, 0 )==0UL );
  for( ulong i=0UL; i<6UL; i++ ) b->ent[ i ].state = ENT_NONE;
  fd_exec_early_close( early, bank->idx );
}

/* What a guess for the next block must not get past.  second_guess runs
   block 2 (g_txn[ 0 ]) and guesses for block 3 (g_txn[ 1,1+cnt )), and
   second_open ends block 2 and starts block 3.  They use tiles 0 and 1. */

struct second {
  fd_bank_t *     parent;
  ulong           child_idx;
  early_block_t * child;
};
typedef struct second second_t;

static fd_hash_t const *
root_hash( ulong root ) {
  fd_bank_t * bank = fd_svm_mini_bank( g_mini, root );
  return fd_blockhash_queues_peek_last_hash( fd_bank_blockhash_queues( bank ), bank->blockhash_queues_fork_id );
}

static second_t
second_guess( ulong root,
              ulong cnt ) {
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * T     = g_tile[ FD_EXEC_EARLY_ON ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ FD_EXEC_EARLY_ON ][ 1 ];
  fd_accdb_t *           accdb = g_mini->runtime->accdb;
  fd_hash_t              bh;

  /* What block 2 will end with.  A bank hash that is wrong would show
     when block 3 starts. */
  fd_txncache_t * status_cache = g_mini->runtime->status_cache;
  g_mini->runtime->status_cache = NULL;
  fd_bank_t * ref = bank_new( root, 2UL, &bh );
  turn( NULL, ref, 0UL );
  fd_svm_mini_freeze( g_mini, ref->idx );
  g_mini->runtime->status_cache = status_cache;
  fd_sol_sysvar_clock_t clock;
  FD_TEST( fd_sysvar_clock_read( accdb, ref->accdb_fork_id, &clock ) );
  fd_block_footer_t footer;
  memset( &footer, 0, sizeof(footer) );
  footer.bank_hash                 = ref->f.bank_hash;
  footer.block_producer_time_nanos = (ulong)clock.unix_timestamp*1000000000UL;
  fd_hash_t poh = ref->f.poh;

  second_t s = { .parent = bank_new( root, 2UL, &bh ) };
  s.child_idx = s.parent->idx+1UL;
  fd_exec_early_publish( early, s.parent->idx, 0UL, &g_txn[ 0 ], 1 );
  for( ulong i=0UL; i<cnt; i++ ) fd_exec_early_publish( early, s.child_idx, i, &g_txn[ 1UL+i ], 1 );
  fd_exec_early_open( early, s.parent->idx, s.parent->bank_seq );
  turn( T, s.parent, 0UL );
  T->quiet_until = H->quiet_until = 0L;
  fd_exec_early_guess_arm( early, accdb, s.parent, s.child_idx, 3UL, &footer, &poh );
  FD_TEST( early->guess );
  while( poll( H ) ) {}
  s.child = block_query( early, s.child_idx );
  FD_TEST( s.child );
  return s;
}

static fd_bank_t *
second_begin( second_t const * s ) {
  fd_hash_t bh;
  fd_exec_early_close_block_end( g_early[ FD_EXEC_EARLY_ON ], s->parent->idx );
  fd_svm_mini_freeze( g_mini, s->parent->idx );
  fd_bank_t * bank = bank_new( s->parent->idx, 3UL, &bh );
  FD_TEST( bank->idx==s->child_idx );
  return bank;
}

static fd_bank_t *
second_open( second_t const * s ) {
  fd_bank_t * bank = second_begin( s );
  fd_exec_early_open_bank( g_early[ FD_EXEC_EARLY_ON ], g_mini->runtime->accdb, bank, 0 );
  return bank;
}

/* As turn, for a transaction that may not be committable */
static int
turn_any( fd_exec_early_tile_t * tile,
          fd_bank_t *            bank,
          fd_txn_p_t *           txn,
          ulong                  i ) {
  fd_txn_in_t in = { .txn = txn, .index_in_slot = i };
  g_out.err.is_committable = 1;
  int took = fd_exec_early_execute( tile, g_mini->runtime, bank, &in, &g_out );
  if( g_out.err.is_committable ) fd_runtime_commit_txn( g_mini->runtime, bank, &in, &g_out );
  else                           fd_runtime_cancel_txn( g_mini->runtime, bank, &in, &g_out );
  fd_exec_early_committed( tile, g_mini->runtime );
  return took;
}

/* A transaction with one instruction: prog( dst writable, src ) */
static void
edge_txn( fd_txn_p_t *        out,
          fd_hash_t const *   blockhash,
          ulong               payer,
          fd_pubkey_t const * prog,
          fd_pubkey_t const * dst,
          fd_pubkey_t const * src ) {
  fd_pubkey_t      p = key_of( payer );
  fd_txn_builder_t b[ 1 ];
  FD_TEST( fd_txn_builder_new( b, 1UL ) );
  FD_TEST( fd_txn_builder_fee_payer_set( b, &p ) );
  fd_txn_builder_blockhash_set( b, blockhash );
  FD_TEST( fd_txn_builder_instr_open( b, prog, NULL, 0UL ) );
  FD_TEST( fd_txn_builder_instr_account_push( b, dst, FD_TXN_ACCT_CAT_WRITABLE ) );
  FD_TEST( fd_txn_builder_instr_account_push( b, src, 0U ) );
  fd_txn_builder_instr_close( b );
  memset( out, 0, sizeof(fd_txn_p_t) );
  FD_TEST( fd_txn_build_p( b, out ) );
  fd_txn_builder_delete( b );
}

static void
test_cross_block_edges( void ) {
  fd_exec_early_t *      early = g_early[ FD_EXEC_EARLY_ON ];
  fd_exec_early_tile_t * T     = g_tile[ FD_EXEC_EARLY_ON ][ 0 ];
  fd_accdb_t *           accdb = g_mini->runtime->accdb;

  /* The same guess, taken if nothing is wrong */
  enum { GOOD, HASH_NOT_RECENT, TWICE, PROGRAM_WRITTEN, FEE_RATE, KIND_CNT };
  for( int kind=0; kind<KIND_CNT; kind++ ) {
    ulong     root = reset();
    fd_hash_t hash = *root_hash( root );
    if( kind==TWICE ) g_mini->runtime->status_cache = g_mini->txncache;
    transfer( &g_txn[ 0 ], &hash, 0UL, 1UL, 1000000UL, 0 );
    if( kind==TWICE ) g_txn[ 1 ] = g_txn[ 0 ]; /* the message of block 2 again in block 3 */
    else              transfer( &g_txn[ 1 ], &hash, 4UL, 5UL, 1000000UL, 0 );
    second_t s = second_guess( root, 1UL );
    FD_TEST( ENT_ST( s.child->ent[ 0 ].state )==ENT_DONE );
    if( kind==PROGRAM_WRITTEN ) FD_VOLATILE( block_query( early, s.parent->idx )->prog_written ) = 1U;

    ulong wrong = fd_exec_early_guess_mispredicts( early );
    ulong dup   = T->metrics.stale_dup;
    ulong taken = T->metrics.cross_taken;
    fd_bank_t * bank = second_begin( &s );
    if( kind==FEE_RATE ) bank->f.fee_rate_governor.burn_percent ^= 1U;
    fd_exec_early_open_bank( early, accdb, bank, 0 );
    int thrown = kind==PROGRAM_WRITTEN || kind==FEE_RATE;
    FD_TEST( fd_exec_early_guess_mispredicts( early )==wrong+(ulong)thrown );
    FD_TEST( !!s.child->guess_verified_seq==!thrown );

    fd_txn_p_t txn[ 1 ] = { g_txn[ 1 ] };
    if( kind==HASH_NOT_RECENT ) {
      fd_hash_t old; memset( old.uc, 0x5a, 32UL );
      transfer( txn, &old, 4UL, 5UL, 1000000UL, 0 );
    }
    FD_TEST( turn_any( T, bank, txn, 0UL )==( kind==GOOD ) );
    FD_TEST( T->metrics.cross_taken==taken+(ulong)( kind==GOOD ) );
    FD_TEST( T->metrics.stale_dup==dup+(ulong)( kind==TWICE ) );
    int err = kind==TWICE           ? FD_RUNTIME_TXN_ERR_ALREADY_PROCESSED  :
              kind==HASH_NOT_RECENT ? FD_RUNTIME_TXN_ERR_BLOCKHASH_NOT_FOUND : 0;
    FD_TEST( g_out.err.txn_err==err && g_out.err.is_committable==!err );
    fd_exec_early_close( early, bank->idx );
    g_mini->runtime->status_cache = NULL;
  }

  /* A durable nonce is the hash of the block before, which a guess does
     not have.  The transaction does not name RecentBlockhashes, so it
     fails, and only its nonce account and fee payer are written. */
  {
    ulong       root  = reset();
    fd_bank_t * rbank = fd_svm_mini_bank( g_mini, root );
    fd_pubkey_t payer = key_of( 4UL );
    fd_pubkey_t nonce = key_of( 12UL );
    fd_nonce_state_versions_t state = {
      .version                = FD_NONCE_VERSION_CURRENT,
      .kind                   = FD_NONCE_STATE_INITIALIZED,
      .authority              = payer,
      .lamports_per_signature = 5000UL,
    };
    memset( state.durable_nonce.uc, 0x77, 32UL );
    uchar data[ FD_SYSTEM_PROGRAM_NONCE_DLEN+7UL ];
    ulong data_sz = 0UL;
    FD_TEST( !fd_nonce_state_versions_encode( &state, data, sizeof(data), &data_sz ) );
    put_acct( accdb, fd_svm_mini_fork_id( g_mini, root ), rbank, &nonce, &fd_solana_system_program_id, 100000000UL, 0, data, data_sz );
    transfer( &g_txn[ 0 ], root_hash( root ), 0UL, 1UL, 1000000UL, 0 );
    uchar            advance[ 4 ] = { 4 };
    fd_txn_builder_t b[ 1 ];
    FD_TEST( fd_txn_builder_new( b, 1UL ) );
    FD_TEST( fd_txn_builder_fee_payer_set( b, &payer ) );
    fd_txn_builder_blockhash_set( b, &state.durable_nonce );
    FD_TEST( fd_txn_builder_instr_open( b, &fd_solana_system_program_id, advance, sizeof(advance) ) );
    FD_TEST( fd_txn_builder_instr_account_push( b, &nonce, FD_TXN_ACCT_CAT_WRITABLE ) );
    FD_TEST( fd_txn_builder_instr_account_push( b, &payer, FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER ) );
    fd_txn_builder_instr_close( b );
    memset( &g_txn[ 1 ], 0, sizeof(fd_txn_p_t) );
    FD_TEST( fd_txn_build_p( b, &g_txn[ 1 ] ) );
    fd_txn_builder_delete( b );

    second_t s = second_guess( root, 1UL );
    FD_TEST( ENT_ST( s.child->ent[ 0 ].state )!=ENT_DONE );
    fd_bank_t * bank = second_open( &s );
    FD_TEST( !turn_any( T, bank, &g_txn[ 1 ], 0UL ) );
    FD_TEST( g_out.err.is_committable && g_out.err.txn_err && g_out.accounts.nonce_idx_in_txn!=ULONG_MAX );
    fd_exec_early_close( early, bank->idx );
  }

  /* Accounts that a guess has a copy of: one that block 2 wrote, and the
     predicted Clock.  A program copies the first 8 bytes of one to dst.
     If they change after the guess, it does not hold, whether the
     change is in the bytes or, of a sysvar, only in the balance. */
  for( ulong kind=0UL; kind<4UL; kind++ ) {
    int                clock   = !!( kind&2UL );
    int                changed = !!( kind&1UL );
    ulong              root    = reset();
    fd_accdb_fork_id_t fork    = fd_svm_mini_fork_id( g_mini, root );
    fd_bank_t *        rbank   = fd_svm_mini_bank( g_mini, root );
    fd_pubkey_t set = key_of( 13UL ), shared = key_of( 14UL ), dst = key_of( 15UL ), copy = key_of( 16UL );
    mini_sbpf_asm_t a_set[ 1 ], a_copy[ 1 ];
    memset( a_set, 0, sizeof(a_set) );
    masm_emit( a_set, FD_SBPF_OP_MOV64_IMM, 2, 0, 0,          0x11 );
    masm_emit( a_set, FD_SBPF_OP_STXDW,     1, 2, (short)96L, 0    );
    masm_emit( a_set, FD_SBPF_OP_MOV64_IMM, 0, 0, 0,          0    );
    masm_emit( a_set, FD_SBPF_OP_EXIT,      0, 0, 0,          0    );
    memset( a_copy, 0, sizeof(a_copy) );
    masm_emit( a_copy, FD_SBPF_OP_LDXDW,     2, 1, (short)( 96L+64L+10336L ), 0 ); /* data of the second account */
    masm_emit( a_copy, FD_SBPF_OP_STXDW,     1, 2, (short)96L,                0 );
    masm_emit( a_copy, FD_SBPF_OP_MOV64_IMM, 0, 0, 0,                         0 );
    masm_emit( a_copy, FD_SBPF_OP_EXIT,      0, 0, 0,                         0 );
    ulong   set_sz, copy_sz;
    uchar * set_elf  = build_test_sbpf_elf( a_set,  &set_sz  );
    uchar * copy_elf = build_test_sbpf_elf( a_copy, &copy_sz );
    uchar zero [ 64 ] = {0};
    uchar other[ 64 ] = { 0x22 };
    put_acct( accdb, fork, rbank, &set,    &fd_solana_bpf_loader_program_id, 100000000UL, 1, set_elf,  set_sz  );
    put_acct( accdb, fork, rbank, &copy,   &fd_solana_bpf_loader_program_id, 100000000UL, 1, copy_elf, copy_sz );
    put_acct( accdb, fork, rbank, &shared, &set,                             100000000UL, 0, zero,     64UL    );
    put_acct( accdb, fork, rbank, &dst,    &copy,                            100000000UL, 0, zero,     64UL    );
    edge_txn( &g_txn[ 0 ], root_hash( root ), 0UL, &set,  &shared, &copy );
    edge_txn( &g_txn[ 1 ], root_hash( root ), 2UL, &copy, &dst,    clock ? &fd_sysvar_clock_id : &shared );

    second_t s = second_guess( root, 1UL );
    FD_TEST( ENT_ST( s.child->ent[ 0 ].state )==ENT_DONE );
    fd_bank_t * bank = second_begin( &s );
    if( changed && !clock ) put_acct( accdb, bank->accdb_fork_id, bank, &shared, &set, 100000000UL, 0, other, 64UL );
    fd_exec_early_open_bank( early, accdb, bank, 0 );
    FD_TEST( s.child->guess_verified_seq );
    if( changed && clock ) fd_svm_mini_add_lamports( g_mini, bank->accdb_fork_id, &fd_sysvar_clock_id, 1UL );
    ulong stale = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];
    FD_TEST( turn_any( T, bank, &g_txn[ 1 ], 0UL )==!changed );
    FD_TEST( g_out.err.is_committable && !g_out.err.txn_err );
    FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]==stale+(ulong)changed );
    fd_acc_t ro = fd_accdb_read_one( accdb, bank->accdb_fork_id, dst.uc );
    FD_TEST( ro.data_len==64UL && FD_LOAD( ulong, ro.data )==( clock ? 3UL : changed ? 0x22UL : 0x11UL ) );
    fd_accdb_unread_one( accdb, &ro );
    fd_exec_early_close( early, bank->idx );
    free( set_elf );
    free( copy_elf );
  }
}

/* Planted-conflict correctness suite: proves that stale reads,
   write-races, overlay-chain mismatches, payer-balance violations,
   chunk collisions (read-write & write-write), and gated-memo /
   ENT_TURN transitions are always caught and rejected at turn (never
   producing a diverging bank hash). */
static void
test_planted_conflicts( int mode ) {
  fd_exec_early_t *      early = g_early[ mode ];
  fd_exec_early_tile_t * T     = g_tile[ mode ][ 0 ];
  fd_exec_early_tile_t * H     = g_tile[ mode ][ 1 ];
  chunk_env_t env[ 1 ];
  FD_TEST( (env->ws_mem = aligned_alloc( fd_wavestate_align(), fd_wavestate_footprint( 4096UL, 256UL, 8UL ) )) );
  env->slab_sz = SLAB_SZ;

  /* 1. Planted overlay-chain invalidation + stale read:
        tx 0 (skipped) puts 0xAA at POOL[10];
        tx 1 runs early on pre-tx-0 POOL, reads POOL[10], stores to POOL[10];
        tx 2 runs early chaining onto tx 1's ENT_DONE overlay of POOL,
        reads POOL[10] and writes POOL[20].
        At turn: tx 0 commits 0xAA, tx 1 is rejected (STALE) and runs on
        0xAA, then tx 2 arrives BEFORE H refreshes: tx 2's overlay witness
        MUST fail byte-for-byte check (STALE) and re-execute cleanly. */
  {
    static data_op_t const ops[ 3 ][ OP_MAX ] = {
      { { .acct=POOL, .off=10UL, .put=1, .byte=0xAA } },
      { { .acct=POOL, .off=10UL, .store=1UL, .read_off=10UL, .read_sz=1UL, .byte=0x11, .own=1 } },
      { { .acct=POOL, .off=20UL, .store=1UL, .read_off=10UL, .read_sz=1UL, .byte=0x22, .own=1 } },
    };
    chunk_begin( env, mode, ops, 3UL );
    fd_exec_early_publish( early, env->bank->idx, 0UL, &g_txn[ 0 ], -1 );
    fd_exec_early_publish( early, env->bank->idx, 1UL, &g_txn[ 1 ],  1 );
    fd_exec_early_publish( early, env->bank->idx, 2UL, &g_txn[ 2 ],  1 );
    ulong ov_r0 = H->metrics.overlay_reads;
    while( poll( H ) ) {}
    FD_TEST( H->metrics.overlay_reads>ov_r0 ); /* tx 2 chained onto tx 1 overlay */

    ulong st0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];
    turn( T, env->bank, 0UL );
    FD_TEST( !turn( T, env->bank, 1UL ) );
    FD_TEST( !turn( T, env->bank, 2UL ) );
    FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]-st0==2UL );
    chunk_end( env, mode, 3UL );
  }

  /* 2. Planted write-race & owner change (non-plain-SOL mutation):
        tx 0 (skipped) assigns a new owner to POOL; tx 1 ran early touching
        POOL -> must be rejected as STALE, never absorbed as plain-SOL. */
  {
    static data_op_t const ops[ 2 ][ OP_MAX ] = {
      { { .acct=POOL, .assign=0x5AU } },
      { { .acct=POOL, .off=16UL, .put=1, .byte=0x33 } },
    };
    chunk_begin( env, mode, ops, 2UL );
    fd_exec_early_publish( early, env->bank->idx, 0UL, &g_txn[ 0 ], -1 );
    fd_exec_early_publish( early, env->bank->idx, 1UL, &g_txn[ 1 ],  1 );
    while( poll( H ) ) {}
    ulong st0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];
    turn( T, env->bank, 0UL );
    FD_TEST( !turn( T, env->bank, 1UL ) );
    FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]-st0==1UL );
    chunk_end( env, mode, 2UL );
  }

  /* 3. Planted WaveState chunk collisions on SLAB (512 B chunks):
        (a) read-write same chunk: tx 0 stores [512..520), tx 1 reads [520..528)
            (same chunk 1) and stores [4096..4104);
        (b) write-write same chunk: tx 0 stores [1024..1032), tx 1 stores
            [1032..1040) (same chunk 2, no read).
        Both MUST be rejected as STALE, never merged! */
  {
    static data_op_t const ops[ 3 ][ OP_MAX ] = {
      { { .acct=SLAB, .off=512UL,  .store=8UL, .byte=0x77 },
        { .acct=SLAB, .off=1024UL, .store=8UL, .byte=0x88 } },
      { { .acct=SLAB, .off=4096UL, .store=8UL, .byte=0x99, .read_off=520UL, .read_sz=8UL } },
      { { .acct=SLAB, .off=1032UL, .store=8UL, .byte=0x66 } },
    };
    chunk_begin( env, mode, ops, 3UL );
    fd_exec_early_publish( early, env->bank->idx, 0UL, &g_txn[ 0 ], -1 );
    fd_exec_early_publish( early, env->bank->idx, 1UL, &g_txn[ 1 ],  1 );
    fd_exec_early_publish( early, env->bank->idx, 2UL, &g_txn[ 2 ],  1 );
    while( poll( H ) ) {}
    ulong st0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];
    ulong mg0 = T->metrics.merged_taken;
    turn( T, env->bank, 0UL );
    FD_TEST( !turn( T, env->bank, 1UL ) );
    FD_TEST( !turn( T, env->bank, 2UL ) );
    FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]-st0==2UL );
    FD_TEST( T->metrics.merged_taken==mg0 );
    chunk_end( env, mode, 3UL );
  }

  /* 4. Planted mid-account write under conservative read_all (models
        lazy_min_shift disabling VM LAZY_READ on < 8 KiB accounts):
        tx 0 (skipped) mutates byte 250 of POOL; tx 1 marks POOL read_all
        via put at byte 4 -> MUST be rejected as STALE. */
  {
    static data_op_t const ops[ 2 ][ OP_MAX ] = {
      { { .acct=POOL, .off=250UL, .put=1, .byte=0xEE } },
      { { .acct=POOL, .off=4UL,   .put=1, .byte=0xDD } },
    };
    chunk_begin( env, mode, ops, 2UL );
    fd_exec_early_publish( early, env->bank->idx, 0UL, &g_txn[ 0 ], -1 );
    fd_exec_early_publish( early, env->bank->idx, 1UL, &g_txn[ 1 ],  1 );
    while( poll( H ) ) {}
    ulong st0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];
    turn( T, env->bank, 0UL );
    FD_TEST( !turn( T, env->bank, 1UL ) );
    FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ]-st0==1UL );
    chunk_end( env, mode, 2UL );
  }

  /* 5. Planted payer-balance drain (STALE_PAYER) + gated_memo/ov_gen wakeup */
  if( mode==FD_EXEC_EARLY_ON ) {
    ulong       root = reset();
    fd_hash_t   bh;
    fd_bank_t * bank = bank_new( root, 2UL, &bh );
    fd_bank_t * ref  = bank_new( root, 2UL, &bh );
    forget( early );
    fd_pubkey_t hot = key_of( 1UL );
    for( ulong k=0UL; k<6UL; k++ ) wprob_record( early, &hot, 1 );
    transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL,    0 );
    transfer( &g_txn[ 1 ], &bh, 0UL, 1UL, FUNDS-10000UL, 0 ); /* the fee of tx 0 is foreseen, the drain is not */
    fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ], 1 );
    fd_exec_early_publish( early, bank->idx, 1UL, &g_txn[ 1 ], 1 );
    fd_exec_early_open( early, bank->idx, bank->bank_seq );
    early_block_t * b = block_query( early, bank->idx );

    /* Mark tx 0 ENT_TURN: tx 1 must stay gated AND populate gated_open memo */
    b->ent[ 0 ].state = ENT_TURN;
    H->gated_open.block = NULL;
    FD_TEST( find_new_ex( H, early, b, 0UL, &H->gated_open, 0 )==ULONG_MAX );
    FD_TEST( H->gated_open.block==b );
    /* Repeated lookup hits memo in O(1) until ov_gen/turns advances */
    ulong gw0 = H->metrics.gated_waits;
    FD_TEST( find_new_ex( H, early, b, 0UL, &H->gated_open, 0 )==ULONG_MAX );
    FD_TEST( H->metrics.gated_waits==gw0 );

    /* Reset tx 0 to skipped so tx 1 runs early on pre-drain balance */
    b->ent[ 0 ].state = ENT_SKIP;
    FD_ATOMIC_FETCH_AND_ADD( &b->ov_gen, 1U );
    while( poll( H ) ) {}
    FD_TEST( ENT_ST( b->ent[ 1 ].state )==ENT_DONE );
    ulong sp0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE_PAYER ];
    ulong st0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE ];
    turn( T, bank, 0UL ); turn( NULL, ref, 0UL );
    FD_TEST( !turn( T, bank, 1UL ) ); turn( NULL, ref, 1UL );
    FD_TEST( ( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE_PAYER ]-sp0 ) +
             ( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE       ]-st0 ) == 1UL );
    same_state( bank, ref );
    fd_exec_early_close( early, bank->idx );

    /* 6. Planted pshow predictor soundness + 1-in-64 adaptive re-probe:
          once a program has faulted on fee-payer lamports (>90% over >=16
          runs), pshow_predict sets bit 0, returns 0 on every 64th call to
          re-probe, and any payer balance change is STILL rejected as
          STALE_PAYER (never takes a stale lamport balance). */
    memset( early->pshow, 0, sizeof(early->pshow) );
    uint const prog = 0x13572468U;
    for( uint r=0U; r<20U; r++ ) pshow_record( early, prog, 1U );
    for( uint k=1U; k<64U; k++ ) FD_TEST( ( pshow_predict( early, prog ) & 1U )==1U );
    FD_TEST( pshow_predict( early, prog )==0U ); /* 64th call probes with show_mask=0 */
    FD_TEST( ( pshow_predict( early, prog ) & 1U )==1U );
    /* Extra-hole prediction triggers after >=4 runs with >50% px faults */
    uint const prog_x = 0x24681357U;
    for( uint r=0U; r<5U; r++ ) pshow_record( early, prog_x, 2U );
    FD_TEST( pshow_predict( early, prog_x )==~1U );
    /* Mixed program (60% p0 faults) must NOT force show bit 0 */
    uint const prog_mix = 0x99887766U;
    for( uint r=0U; r<20U; r++ ) pshow_record( early, prog_mix, r<12U ? 1U : 0U );
    FD_TEST( ( pshow_predict( early, prog_mix ) & 1U )==0U );

    /* End-to-end: force prog's predicted show_mask=1U on tx 1 (different
       recipient from tx 0 so ONLY payer 0 changes!), run tx 1 early, then
       commit tx 0 draining payer 0 by 1M lamports -> tx 1 MUST reject with
       STALE_PAYER because show_mask=1U collapsed payer's room to [start,start]. */
    root = reset();
    bank = bank_new( root, 2UL, &bh );
    ref  = bank_new( root, 2UL, &bh );
    transfer( &g_txn[ 0 ], &bh, 0UL, 2UL, 1000000UL, 0 );
    transfer( &g_txn[ 1 ], &bh, 0UL, 3UL, 1000000UL, 0 );
    fd_exec_early_publish( early, bank->idx, 0UL, &g_txn[ 0 ], -1 );
    fd_exec_early_publish( early, bank->idx, 1UL, &g_txn[ 1 ],  1 );
    b = block_query( early, bank->idx );
    b->hint[ 1 ].prog = prog;
    fd_exec_early_open( early, bank->idx, bank->bank_seq );
    while( poll( H ) ) {}
    FD_TEST( ENT_ST( b->ent[ 1 ].state )==ENT_DONE );
    sp0 = T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE_PAYER ];
    turn( T, bank, 0UL ); turn( NULL, ref, 0UL );
    FD_TEST( !turn( T, bank, 1UL ) ); turn( NULL, ref, 1UL );
    FD_TEST( T->metrics.turn[ FD_EXEC_EARLY_TURN_STALE_PAYER ]==sp0+1UL );
    same_state( bank, ref );
    fd_exec_early_close( early, bank->idx );
    memset( early->pshow, 0, sizeof(early->pshow) );
  }

  free( env->ws_mem );
}

/* Every system call there is, from the table that programs call them by,
   on memory that has the balance of the fee payer in the middle of the
   serialized accounts.  A call that does not say that it saw the balance
   (fd_exec_payer.c, access_hook) has to do the same with another one,
   and one that does not say that it read or stored to a chunk of an
   account's data the same with other data there.  (One that only says
   that it stores may read as well: a result does not hold if others
   changed a chunk that the run stored to.)  All that may take an address
   have to be caught looking at least once: a new call that never is has
   to be understood, and then given arguments here or a place in
   SYS_BLIND.  Those in SYS_REFUSE take no address of an account. */

#define SYS_HDR   (4096UL)
#define SYS_LAM   (2048UL)
#define SYS_DATA  (2048UL)
#define SYS_STACK (4096UL)
#define SYS_TRIES (6000UL)

static char const * const SYS_BLIND[] = { "abort", "sol_log_64_", "sol_log_compute_units_", "sol_get_stack_height", "sol_alloc_free_", "sol_multi3" };
static char const * const SYS_REFUSE[] = { "sol_get_clock_sysvar", "sol_get_epoch_schedule_sysvar", "sol_get_rent_sysvar", "sol_get_last_restart_slot", "sol_get_epoch_rewards_sysvar" };

struct sys_world {
  uchar                   hdr [ 2 ][ SYS_HDR  ] __attribute__((aligned(64)));
  uchar                   data[ 2 ][ SYS_DATA ] __attribute__((aligned(64)));
  uchar                   stack[ SYS_STACK ]    __attribute__((aligned(64)));
  uchar                   touched[ 2 ];
  fd_acc_t                acc    [ 2 ];
  fd_vm_acc_region_meta_t metas  [ 2 ];
  fd_vm_input_region_t    regions[ 4 ];
  int                     err;
  ulong                   r0;
  ulong                   cu;
  fd_txn_return_data_t    ret;
};
typedef struct sys_world sys_world_t;

/* Where the regions are in the input: header and data of two accounts */
static ulong const sys_at[ 4 ] = { 0UL, SYS_HDR, 65536UL, 65536UL+SYS_HDR };

static void
sys_run( fd_exec_instr_ctx_t *   ctx,
         fd_vm_syscall_t const * call,
         ulong const             r[ 5 ],
         sys_world_t const *     was,
         sys_world_t *           w,
         fd_exec_payer_t *       p ) {
  static fd_vm_t _vm[ 1 ];
  static ulong   prog[ 1 ];
  fd_vm_t *      vm = fd_vm_join( fd_vm_new( _vm ) );
  ulong          regs[ FD_VM_REG_CNT ] = {0};
  fd_sha256_t    sha[ 1 ];
  fd_acc_t *     accs[ 2 ];
  prog[ 0 ] = fd_vm_instr( FD_SBPF_OP_EXIT, 0UL, 0UL, 0, 0U );
  for( ulong a=0UL; a<2UL; a++ ) {
    w->touched[ a ] = 1;
    w->acc    [ a ] = (fd_acc_t){ .lamports = FD_LOAD( ulong, w->hdr[ a ]+SYS_LAM ), .data = w->data[ a ], .prior_data = (uchar *)was->data[ a ], .data_len = SYS_DATA, .prior_data_len = SYS_DATA, .prior_lamports = 1UL };
    track_begin( &w->acc[ a ] );
    w->metas  [ a ] = (fd_vm_acc_region_meta_t){ .region_idx = (uint)( 2UL*a ), .acc = &w->acc[ a ], .touched = &w->touched[ a ],
                                                 .vm_key_addr      = FD_VM_MEM_MAP_INPUT_REGION_START+sys_at[ 2UL*a ]+8UL,
                                                 .vm_lamports_addr = FD_VM_MEM_MAP_INPUT_REGION_START+sys_at[ 2UL*a ]+SYS_LAM };
    w->regions[ 2UL*a     ] = (fd_vm_input_region_t){ .vaddr_offset = sys_at[ 2UL*a     ], .haddr = (ulong)w->hdr [ a ], .region_sz = (uint)SYS_HDR,  .address_space_reserved = SYS_HDR,  .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX };
    w->regions[ 2UL*a+1UL ] = (fd_vm_input_region_t){ .vaddr_offset = sys_at[ 2UL*a+1UL ], .haddr = (ulong)w->data[ a ], .region_sz = (uint)SYS_DATA, .address_space_reserved = SYS_DATA, .is_writable = 1U, .acc_region_meta_idx = a };
    accs[ a ] = &w->acc[ a ];
  }
  fd_txn_out_t * out = ctx->txn_out;
  memset( &out->err, 0, sizeof(out->err) );
  out->accounts.cnt = 0UL;
  out->details.accounts_resize_delta = 0L;
  memset( &out->details.return_data, 0, sizeof(out->details.return_data) );
  out->details.return_data.len = 64UL;
  for( ulong i=0UL; i<64UL; i++ ) out->details.return_data.data[ i ] = (uchar)i;
  FD_TEST( fd_vm_init( vm, ctx, FD_VM_HEAP_DEFAULT, FD_VM_COMPUTE_UNIT_LIMIT, (uchar const *)prog, 8UL, prog, 1UL, 0UL, 8UL,
                       0UL, NULL, FD_SBPF_V3, NULL, fd_sha256_join( fd_sha256_new( sha ) ), w->regions, 4U, w->metas, 0, 0, regs ) );
  fd_vm_mem_init_full( vm );
  memcpy( vm->stack, w->stack, SYS_STACK );
  if( p ) {
    fd_exec_payer_begin( p, 0 );
    fd_exec_payer_track_init( p, 2UL, accs );
    fd_exec_payer_watch( &w->acc[ 0 ] );
    fd_exec_payer_vm_enter( p, vm );
  }
  w->err = call->func( vm, r[ 0 ], r[ 1 ], r[ 2 ], r[ 3 ], r[ 4 ] );
  if( p ) {
    fd_exec_payer_vm_leave( p );
    fd_exec_payer_end();
  }
  w->r0 = vm->reg[ 0 ];
  w->cu = vm->cu;
  memcpy( w->stack, vm->stack, SYS_STACK );
  w->ret = out->details.return_data;
}

/* The same outcome, but for the balance itself and data that was other */
static int
sys_same( sys_world_t const * was,   /* before a */
          sys_world_t const * a,
          sys_world_t const * other, /* before b */
          sys_world_t const * b ) {
  if( a->err!=b->err || a->r0!=b->r0 || a->cu!=b->cu || memcmp( a->stack, b->stack, SYS_STACK ) || memcmp( &a->ret, &b->ret, sizeof(a->ret) ) ) return 0;
  for( ulong i=0UL; i<sizeof(a->hdr)+sizeof(a->data); i++ ) { /* both are at the start of the struct */
    uchar x0 = ((uchar const *)was)[ i ], x = ((uchar const *)a)[ i ], y0 = ((uchar const *)other)[ i ], y = ((uchar const *)b)[ i ];
    if( FD_LIKELY( x==y ) ) continue;
    if( FD_UNLIKELY( x0==y0 || x!=x0 || y!=y0 ) ) return 0;
  }
  return 1;
}
FD_STATIC_ASSERT( offsetof(sys_world_t, data)==2UL*SYS_HDR, sys_world );

static void
test_syscalls_see( void ) {
  fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 2U, 0UL ) ); /* the tests after this one draw what they did */
  ulong       root = reset();
  fd_hash_t   bh;
  fd_bank_t * bank = bank_new( root, 2UL, &bh );
  transfer( &g_txn[ 0 ], &bh, 0UL, 1UL, 1000000UL, 0 );
  turn( NULL, bank, 0UL );
  fd_runtime_t * rt = g_mini->runtime;
  fd_runtime_sysvar_cache_refresh( rt, bank );
  static fd_exec_instr_ctx_t ctx  [ 1 ];
  static fd_instr_info_t     instr[ 1 ];
  static fd_exec_payer_t     p    [ 1 ];
  static sys_world_t         w[ 4 ], was[ 1 ];
  memset( ctx,   0, sizeof(ctx)   );
  memset( instr, 0, sizeof(instr) );
  instr->acct_cnt = 2;
  instr->accounts[ 1 ].index_in_transaction = 1;
  ctx->instr = instr; ctx->txn_out = &g_out; ctx->runtime = rt; ctx->bank = bank; ctx->sysvar_cache = rt->sysvar_cache;
  rt->instr.stack_sz          = 1;
  rt->instr.trace_length      = 2UL;
  memset( rt->instr.trace, 0, 2UL*sizeof(rt->instr.trace[ 0 ]) );
  rt->instr.trace[ 0 ].stack_height = rt->instr.trace[ 1 ].stack_height = 1;

  ulong const in  = FD_VM_MEM_MAP_INPUT_REGION_START;
  ulong const st  = FD_VM_MEM_MAP_STACK_REGION_START;
  static ulong const num[ 24 ] = { 0UL, 0UL, 1UL, 1UL, 2UL, 3UL, 4UL, 5UL, 6UL, 7UL, 8UL, 16UL, 32UL, 48UL, 64UL, 96UL, 128UL, 129UL, 130UL, 131UL, 132UL, 133UL, 134UL, 192UL };
  ulong calls = 0UL, sees = 0UL;
  for( ulong slot=0UL; slot<FD_SBPF_SYSCALL_SLOT_CNT; slot++ ) {
    fd_vm_syscall_t const * call = &fd_vm_syscall_tbl[ slot ];
    if( !call->gate ) continue;
    calls++;
    int blind = 0, refuse = 0;
    for( ulong i=0UL; i<sizeof(SYS_REFUSE)/sizeof(SYS_REFUSE[ 0 ]); i++ ) refuse |= !strcmp( SYS_REFUSE[ i ], call->name );
    for( ulong i=0UL; i<sizeof(SYS_BLIND)/sizeof(SYS_BLIND[ 0 ]); i++ ) blind |= !strcmp( SYS_BLIND[ i ], call->name );
    ulong saw = 0UL, read = 0UL, done = 0UL;
    for( ulong t=0UL; t<SYS_TRIES; t++ ) {
      memset( was, 0, sizeof(was) );
      for( ulong i=0UL; i<sizeof(was->hdr)+sizeof(was->data); i+=8UL ) FD_STORE( ulong, (uchar *)was+i, t&1UL ? fd_rng_ulong( rng ) : fd_rng_ulong_roll( rng, 4UL ) );
      for( ulong i=0UL; i<SYS_STACK;                          i+=8UL ) FD_STORE( ulong, was->stack+i,    t&1UL ? fd_rng_ulong( rng ) : fd_rng_ulong_roll( rng, 4UL ) );
      FD_STORE( ulong, was->hdr[ 0 ]+SYS_LAM, FUNDS );
      FD_STORE( ulong, was->hdr[ 1 ]+SYS_LAM, 77UL  );
      /* An address: around the balance, or not far from it, in the data, or on the stack */
#     define ADDR() (__extension__({                                                                                     \
        ulong _k = fd_rng_ulong_roll( rng, 8UL ), _o = 8UL*fd_rng_ulong_roll( rng, 24UL );                                \
        if( fd_rng_uint_roll( rng, 8U )==0U ) _o += fd_rng_ulong_roll( rng, 8UL );                                        \
        _k<4UL ? in+SYS_LAM-_o : _k==4UL ? in+SYS_LAM+8UL+_o : _k==5UL ? in+sys_at[ 1 ]+8UL*fd_rng_ulong_roll( rng, 128UL ) : \
        _k==6UL ? in+sys_at[ 3 ]+8UL*fd_rng_ulong_roll( rng, 128UL ) : st+1024UL+_o; }))
      /* Pairs of address and length at the start of the stack */
      for( ulong i=0UL; i<8UL; i++ ) {
        FD_STORE( ulong, was->stack+16UL*i,     ADDR()                               );
        FD_STORE( ulong, was->stack+16UL*i+8UL, num[ fd_rng_ulong_roll( rng, 24UL ) ] );
      }
      ulong r[ 5 ];
      for( ulong i=0UL; i<5UL; i++ ) {
        ulong k = fd_rng_ulong_roll( rng, 8UL );
        r[ i ] = k<3UL ? ADDR() : k<6UL ? num[ fd_rng_ulong_roll( rng, 24UL ) ] : k==6UL ? st : st+2048UL;
      }
#     undef ADDR
      if( !( t&3UL ) ) { /* kind, kind, list, count, where to: poseidon */
        r[ 0 ] = fd_rng_ulong_roll( rng, 2UL ); r[ 1 ] = fd_rng_ulong_roll( rng, 2UL ); r[ 2 ] = st; r[ 3 ] = 1UL+fd_rng_ulong_roll( rng, 3UL ); r[ 4 ] = st+2048UL;
        for( ulong i=0UL; i<8UL; i++ ) FD_STORE( ulong, was->stack+16UL*i+8UL, 32UL );
      }
      memcpy( &w[ 0 ], was, sizeof(was) );
      sys_run( ctx, call, r, was, &w[ 0 ], p );
      if( refuse ) FD_TEST( r[ 0 ]<in || w[ 0 ].err );
      done += (ulong)!w[ 0 ].err;
      if( p->seen ) { FD_TEST( p->least==FUNDS && p->most==FUNDS ); saw++; }
      else {
        FD_TEST( FD_LOAD( ulong, w[ 0 ].hdr[ 0 ]+SYS_LAM )==FUNDS ); /* nor did it write there */
        memcpy( &w[ 1 ], was, sizeof(was) );
        FD_STORE( ulong, w[ 1 ].hdr[ 0 ]+SYS_LAM, fd_rng_ulong( rng ) );
        w[ 2 ] = w[ 1 ];
        sys_run( ctx, call, r, &w[ 2 ], &w[ 1 ], NULL );
        if( FD_UNLIKELY( !sys_same( was, &w[ 0 ], &w[ 2 ], &w[ 1 ] ) ) ) FD_LOG_ERR(( "%s( %lx, %lx, %lx, %lx, %lx ) saw the balance and nobody noted it", call->name, r[ 0 ], r[ 1 ], r[ 2 ], r[ 3 ], r[ 4 ] ));
      }
      /* The same balance, and other data where it says that it read none */
      memcpy( &w[ 1 ], was, sizeof(was) );
      uint shift = fd_wavestate_chunk_shift( SYS_DATA );
      for( ulong a=0UL; a<2UL; a++ ) {
        ulong noted = p->track[ a ].read_chunks | written_chunks_of( &w[ 0 ].acc[ a ] );
        read += (ulong)!!noted;
        for( ulong j=0UL; j<SYS_DATA; j++ ) if( !( noted & fd_wavestate_chunk_range_mask( j, 1UL, shift ) ) ) w[ 1 ].data[ a ][ j ] ^= 0x5a;
      }
      w[ 2 ] = w[ 1 ];
      sys_run( ctx, call, r, &w[ 2 ], &w[ 1 ], NULL );
      if( FD_UNLIKELY( !sys_same( was, &w[ 0 ], &w[ 2 ], &w[ 1 ] ) ) ) FD_LOG_ERR(( "%s( %lx, %lx, %lx, %lx, %lx ) read account data and nobody noted it", call->name, r[ 0 ], r[ 1 ], r[ 2 ], r[ 3 ], r[ 4 ] ));
    }
    FD_LOG_NOTICE(( "%-40s saw the balance %4lu, read data %4lu, went well %4lu of %lu", call->name, saw, read, done, SYS_TRIES ));
    if( FD_UNLIKELY( blind|refuse ? !!( saw|read ) : !saw ) ) FD_LOG_WARNING(( "%s: %s", call->name, blind|refuse ? "is said not to look at accounts" : "never saw the balance: give it arguments with which it does" ));
    else sees++;
  }
  FD_TEST( calls>=40UL );
  FD_TEST( sees==calls );
  rt->instr.stack_sz     = 0;
  rt->instr.trace_length = 0UL;
}

int
main( int     argc,
      char ** argv ) {
  fd_svm_mini_limits_t limits[ 1 ];
  fd_svm_mini_limits_default( limits );
  limits->max_live_slots   = 8UL;
  limits->max_txn_per_slot = 2UL*TXNS;
  char const * token22 = fd_env_strip_cmdline_cstr( &argc, &argv, "--token22", NULL, NULL );
  char const * spl_elf = fd_env_strip_cmdline_cstr( &argc, &argv, "--spl",     NULL, NULL );
  int park             = fd_env_strip_cmdline_int  ( &argc, &argv, "--park",    NULL, 1    ); /* all tests with FD_EXEC_EARLY_PARK */
  ulong token_blocks   = fd_env_strip_cmdline_ulong( &argc, &argv, "--token-blocks", NULL, 300UL );
  g_mini = fd_svm_test_boot( &argc, &argv, limits );
  fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 1U, 0UL ) );

  FD_TEST( !fd_exec_early_footprint( 0UL ) && !fd_exec_early_footprint( FD_EXEC_EARLY_TILE_MAX+1UL ) );
  for( int mode=0; mode<3; mode++ ) {
    void * mem = mmap( NULL, fd_exec_early_footprint( 2UL ), PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0 );
    FD_TEST( mem!=MAP_FAILED && !fd_exec_early_join( mem ) );
    /* Whatever the memory held, a first block starts with empty tables */
    for( ulong i=0UL; i<FD_EXEC_EARLY_BLOCK_MAX; i++ ) {
      early_block_t * b = &((fd_exec_early_t *)mem)->block[ i ];
      memset( b->suspect, 0xa5, sizeof(b->suspect) );
      memset( b->tag,     0xa5, sizeof(b->tag)     );
      memset( b->wr_tag,  0xa5, sizeof(b->wr_tag)  );
      memset( b->ov,      0xa5, sizeof(b->ov)      );
      memset( b->cand,    0xa5, sizeof(b->cand)    );
      memset( b->parked,  0xa5, sizeof(b->parked)  );
      memset( b->stale,   0xa5, sizeof(b->stale)   );
      memset( b->wait_head, 0xa5, sizeof(b->wait_head) );
      memset( b->know,    0xa5, sizeof(b->know)    );
    }
    FD_TEST( (g_early[ mode ] = fd_exec_early_join( fd_exec_early_new( mem, 2UL, mode | ( park ? FD_EXEC_EARLY_PARK : 0 ) ) )) );
    for( ulong t=0UL; t<2UL; t++ ) FD_TEST( (g_tile[ mode ][ t ] = fd_exec_early_tile_new( g_early[ mode ], t )) );
    FD_TEST( !fd_exec_early_tile_new( g_early[ mode ], 2UL ) );
    for( ulong i=0UL; i<FD_EXEC_EARLY_BLOCK_MAX; i++ ) {
      early_block_t * b = block_new( g_early[ mode ], 100UL+i );
      FD_TEST( b );
      for( ulong j=0UL; j<TAG_WORD; j++ ) FD_TEST( !b->suspect[ j ] );
      for( ulong k=0UL; k<TAG_CNT; k++ ) for( ulong j=0UL; j<TAG_WORD; j++ ) FD_TEST( !b->tag[ k ][ j ] && !b->wr_tag[ k ][ j ] );
      for( ulong k=0UL; k<OV_DIR_CNT; k++ ) for( ulong j=0UL; j<OV_SLOTS_PER; j++ ) FD_TEST( !b->ov[ k ][ j ].seq );
    }
    for( ulong i=0UL; i<FD_EXEC_EARLY_BLOCK_MAX; i++ ) fd_exec_early_close( g_early[ mode ], 100UL+i );
  }

  test_turns();
  test_syscalls_see();
  test_payer( FD_EXEC_EARLY_ON     );
  test_payer( FD_EXEC_EARLY_VERIFY );
  for( int again=0; again<2; again++ ) {
    test_payer_ahead( FD_EXEC_EARLY_ON,     again );
    test_payer_ahead( FD_EXEC_EARLY_VERIFY, again );
  }
  test_payer_ahead_overlay( FD_EXEC_EARLY_ON     );
  test_payer_ahead_overlay( FD_EXEC_EARLY_VERIFY );
  test_fee_ahead();
  test_twice();
  test_again();
  test_late();
  test_window_and_suspect_fallthrough();
  test_stop();
  test_differs();
  test_blocks();
  test_block_reuse();
  test_result_generation();
  test_overlay_chain( FD_EXEC_EARLY_ON     );
  test_overlay_chain( FD_EXEC_EARLY_VERIFY );
  test_wprob_gating();
  test_parked();
  test_parked_turns( FD_EXEC_EARLY_ON     );
  test_parked_turns( FD_EXEC_EARLY_VERIFY );
  test_planted_conflicts( FD_EXEC_EARLY_ON     );
  test_planted_conflicts( FD_EXEC_EARLY_VERIFY );
  test_brake();
  test_cross_block_guess( FD_EXEC_EARLY_ON     );
  test_cross_block_guess( FD_EXEC_EARLY_VERIFY );
  test_cross_block_mispredict();
  test_guess_drain();
  test_cross_block_edges();
  for( int mode=0; mode<3; mode++ ) test_random( rng, mode );
  test_data_rooms( FD_EXEC_EARLY_ON     );
  test_data_rooms( FD_EXEC_EARLY_VERIFY );
  test_wavestate_data_rooms( FD_EXEC_EARLY_ON     );
  test_wavestate_data_rooms( FD_EXEC_EARLY_VERIFY );
  for( int mode=0; mode<3; mode++ ) test_data_random( rng, mode );
  test_sparse_runs();
  test_chunk_merge( FD_EXEC_EARLY_ON     );
  test_chunk_merge( FD_EXEC_EARLY_VERIFY );
  test_lamports_and_data( FD_EXEC_EARLY_ON     );
  test_lamports_and_data( FD_EXEC_EARLY_VERIFY );
  test_header( FD_EXEC_EARLY_ON     );
  test_header( FD_EXEC_EARLY_VERIFY );
  test_lamports_random( rng, FD_EXEC_EARLY_VERIFY );
  test_lamports_random( rng, FD_EXEC_EARLY_ON     );
  test_lamports_random( rng, FD_EXEC_EARLY_SELF   );
  test_many_accounts( FD_EXEC_EARLY_ON     );
  test_many_accounts( FD_EXEC_EARLY_VERIFY );
  for( int mode=0; mode<3; mode++ ) test_chunk_random( rng, mode );
  test_far();
  test_pull();
  if( token22 ) {
    test_token22( FD_EXEC_EARLY_ON,     token22 );
    test_token22( FD_EXEC_EARLY_VERIFY, token22 );
    for( int direct=0; direct<2; direct++ ) {
      test_token_blocks( FD_EXEC_EARLY_ON,     token22, 1, direct, token_blocks );
      test_token_blocks( FD_EXEC_EARLY_VERIFY, token22, 1, direct, token_blocks );
    }
  } else FD_LOG_NOTICE(( "skip: Token-2022 (--token22 ELF)" ));
  if( spl_elf ) {
    test_spl_token( FD_EXEC_EARLY_ON,     spl_elf );
    test_spl_token( FD_EXEC_EARLY_VERIFY, spl_elf );
    test_spl_lifecycle( FD_EXEC_EARLY_ON,     spl_elf );
    test_spl_lifecycle( FD_EXEC_EARLY_VERIFY, spl_elf );
    test_spl_burn_owner( spl_elf );
    for( int direct=0; direct<2; direct++ ) {
      test_token_blocks( FD_EXEC_EARLY_ON,     spl_elf, 0, direct, token_blocks );
      test_token_blocks( FD_EXEC_EARLY_VERIFY, spl_elf, 0, direct, token_blocks );
    }
  } else FD_LOG_NOTICE(( "skip: SPL Token (--spl ELF)" ));

  /* Last, as from here on programs run in native code */
  if( !fd_vm_trjitt_init_from_env() && fd_vm_trjitt_lib_handle() ) {
    test_book( rng, FD_EXEC_EARLY_ON     );
    test_book( rng, FD_EXEC_EARLY_VERIFY );
  } else FD_LOG_NOTICE(( "skip: programs that store to one account (no JIT library: EMBERDANCER_TRJITT_LIB)" ));

  test_written_runs( rng );
  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( g_mini );
  return 0;
}
