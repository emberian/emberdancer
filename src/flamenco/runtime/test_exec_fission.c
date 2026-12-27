#define _GNU_SOURCE
#include "fd_exec_fission.c" /* exercise the direct path_run fallback without a second library */
#include "fd_exec_conveyor.h"
#include "../vm/fd_vm_trjitt.h"
#include "../features/fd_features.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/lthash/fd_lthash.h"
#include "sysvar/fd_sysvar.h"
#include "sysvar/fd_sysvar_clock.h"
#include "test_exec_spec_util.h"

#include <sys/resource.h>

/* Blocks of trades on one pool, with everything mixed in that must not
   take a recorded path, executed by the fission engine and compared with
   sequential execution: every result, the account hash, and every count
   and sum in the bank.  Then many blocks in a row, in which only two
   makers' quotes are for the engine, among votes, transfers and
   transactions that connect the two; the paths have to last from block to
   block, and not to outlast the program they were recorded from.

   Needs a JIT library with the fission engine: EMBERDANCER_TRJITT_LIB,
   or EMBERDANCER_SIM_LIB.  Does nothing without one. */

#define BLK_CNT   (768UL)
#define POOL_SZ   (32UL)
#define USER_SZ   (16UL)
#define ERR_SLIP  (6004U)
#define TIP_KEY   "96gYZGLnJYVFmbjzopPSU6QiEV5fGqZNyN9nmNhvrZU5"

/* Trade( op, amount, least ) on [ pool, user ].  The pool holds two
   reserves and two counts, the user's account what they paid and got.
   op 0 pays into the first reserve, 1 into the second.  op 2 grows the
   user's account by a word, and does nothing else.  Fails with
   ERR_SLIP if the trader would get less than least.  The offsets are
   those of two accounts of POOL_SZ and USER_SZ bytes. */
static uchar *
build_pool_elf( ulong * out_sz ) {
  static mini_sbpf_asm_t a;
  memset( &a, 0, sizeof(a) );
  uint const user_hdr = 8U+88U+(uint)POOL_SZ+10240U+8U;
  uint const ix       = user_hdr+88U+(uint)USER_SZ+10240U+8U;
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 6, 0, 0, 96U );          /* r6 = pool data */
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 7, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 7, 0, 0, user_hdr+88U ); /* r7 = user data */
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 8, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, ix+8U );        /* r8 = instruction data */
  masm_emit( &a, FD_SBPF_OP_LDXDW, 2, 8, 0, 0 );
  uint trade = masm_emit( &a, FD_SBPF_OP_JNE_IMM, 2, 0, 0, 2U );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, (uint)USER_SZ+8U );
  masm_emit( &a, FD_SBPF_OP_STXDW, 7, 0, -8, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );
  masm_patch_jmp( &a, trade, (uint)a.insn_cnt );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 3, 8, 8, 0 );                /* r3 = amount */
  masm_emit( &a, FD_SBPF_OP_LDXDW, 4, 6, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 5, 6, 8, 0 );
  uint buy = masm_emit( &a, FD_SBPF_OP_JEQ_IMM, 2, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 4, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 4, 5, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 5, 0, 0, 0 );
  masm_patch_jmp( &a, buy, (uint)a.insn_cnt );                  /* r4 = reserve paid into, r5 = the other */
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 4, 3, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 9, 5, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MUL64_REG, 9, 3, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_DIV64_REG, 9, 4, 0, 0 );            /* r9 = what the trader gets */
  masm_emit( &a, FD_SBPF_OP_LDXDW, 0, 8, 16, 0 );
  uint ok = masm_emit( &a, FD_SBPF_OP_JGE_REG, 9, 0, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, ERR_SLIP );
  masm_emit( &a, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );
  masm_patch_jmp( &a, ok, (uint)a.insn_cnt );
  masm_emit( &a, FD_SBPF_OP_SUB64_REG, 5, 9, 0, 0 );
  uint buy2 = masm_emit( &a, FD_SBPF_OP_JEQ_IMM, 2, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 4, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 4, 5, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 5, 0, 0, 0 );
  masm_patch_jmp( &a, buy2, (uint)a.insn_cnt );
  masm_emit( &a, FD_SBPF_OP_STXDW, 6, 4, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 6, 5, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 0, 6, 16, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 1U );
  masm_emit( &a, FD_SBPF_OP_STXDW, 6, 0, 16, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 0, 7, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 0, 3, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 7, 0, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 0, 7, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 0, 9, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 7, 0, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );
  return build_test_sbpf_elf( &a, out_sz );
}

/* What a transaction of the block does */
enum {
  KIND_TRADE,       /* a trade that succeeds or fails its limit */
  KIND_TIP,         /* a trade that also tips */
  KIND_NO_BUDGET,   /* a trade with too low a compute unit limit */
  KIND_SHARED_PAYER,/* a trade paid by a wallet that pays for many, and runs dry */
  KIND_ALIAS,       /* names the pool as the trader's account */
  KIND_WRONG_OWNER, /* a trader's account that belongs to another program */
  KIND_NEIGHBOUR,   /* another trader's account */
  KIND_GROW,        /* grows an account many name.  After the first one the others read their
                       instruction from the wrong place, and most fail. */
  KIND_DUST,        /* leaves a new account below the rent-exempt minimum */
  KIND_DONATE,      /* sends lamports to the pool: like no other */
  KIND_READS_SELF,  /* names the instructions sysvar */
  KIND_BROKE,       /* cannot pay the fee */
  KIND_CNT
};

struct world {
  fd_pubkey_t prog;
  fd_pubkey_t pool[ 2 ];
  fd_pubkey_t note;
  test_kp_t   shared_payer;
  test_kp_t   payer[ BLK_CNT ];
  fd_pubkey_t user [ BLK_CNT ];
  fd_pubkey_t fresh[ BLK_CNT ];
  uchar       kind [ BLK_CNT ];
  fd_txn_p_t  txns [ BLK_CNT ];
};
typedef struct world world_t;

static void
make_world( world_t *          w,
            fd_accdb_t *       accdb,
            fd_accdb_fork_id_t fk,
            fd_bank_t *        bank,
            fd_hash_t const *  bh,
            ulong              seed,
            ulong              odd_pct,  /* share of transactions other than plain trades */
            int                broke,
            fd_sha512_t *      sha ) {
  fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, (uint)seed, 0UL ) );
  ulong   elf_sz;
  uchar * elf = build_pool_elf( &elf_sz );
  fd_pubkey_t tip;
  FD_TEST( fd_base58_decode_32( TIP_KEY, tip.uc ) );
  memset( w->prog.uc, 0x51, 32UL );
  deploy_v3_prog( accdb, fk, bank, &w->prog, elf, elf_sz, 1UL );
  free( elf );
  put_acct( accdb, fk, bank, &tip, &fd_solana_system_program_id, 5000000UL, 0, NULL, 0UL );
  for( ulong p=0UL; p<2UL; p++ ) {
    memset( w->pool[ p ].uc, 0x60+(int)p, 32UL );
    ulong data[ 4 ] = { 4000000000UL+p, 3000000000UL, 0UL, 0UL };
    put_acct( accdb, fk, bank, &w->pool[ p ], &w->prog, 10000000UL, 0, data, POOL_SZ );
  }
  memset( w->note.uc, 0x77, 32UL );
  ulong note[ 2 ] = { 0x1122334455667788UL, 0x99AABBCCDDEEFF00UL };
  put_acct( accdb, fk, bank, &w->note, &w->prog, 5000000UL, 0, note, USER_SZ );
  make_kp( &w->shared_payer, "shared-payer", (uint)seed, sha );
  /* Enough for some twenty fees above the rent-exempt minimum of 890880 */
  put_acct( accdb, fk, bank, &w->shared_payer.pub, &fd_solana_system_program_id, 1000000UL, 0, NULL, 0UL );

  for( ulong t=0UL; t<BLK_CNT; t++ ) {
    uchar kind = KIND_TRADE;
    if( fd_rng_ulong_roll( rng, 100UL )<odd_pct ) kind = (uchar)( 1UL+fd_rng_ulong_roll( rng, KIND_BROKE-1UL ) );
    if( broke && t==BLK_CNT/2UL ) kind = KIND_BROKE;
    w->kind[ t ] = kind;
    make_kp( &w->payer[ t ], "payer", (uint)(seed*10000UL+t), sha );
    fd_sha256_hash( w->payer[ t ].pub.uc, 32UL, w->user[ t ].uc );
    fd_sha256_hash( w->user [ t ].uc,     32UL, w->fresh[ t ].uc );
    ulong funds = kind==KIND_BROKE ? 10UL : 1000000000UL+fd_rng_ulong_roll( rng, 1000UL );
    put_acct( accdb, fk, bank, &w->payer[ t ].pub, &fd_solana_system_program_id, funds, 0, NULL, 0UL );
    ulong user[ 2 ] = { fd_rng_ulong_roll( rng, 1000UL ), t };
    put_acct( accdb, fk, bank, &w->user[ t ], kind==KIND_WRONG_OWNER ? &fd_solana_system_program_id : &w->prog, 5000000UL, 0, user, USER_SZ );

    test_kp_t const * payer = kind==KIND_SHARED_PAYER ? &w->shared_payer : &w->payer[ t ];
    fd_pubkey_t const * pool = &w->pool[ fd_rng_ulong_roll( rng, 8UL )==0UL ];
    ulong amt  = 1000UL + fd_rng_ulong_roll( rng, 2000000UL );
    int   sell = (int)( fd_rng_uint( rng )&1U );
    /* A third of the limits is close to the price at the start */
    ulong quote = sell ? amt*4UL/3UL : amt*3UL/4UL;
    ulong least = fd_rng_ulong_roll( rng, 3UL ) ? 0UL : quote-fd_rng_ulong_roll( rng, 1UL+quote/500UL );
    ulong trade[ 3 ] = { (ulong)sell, amt, least };
    uchar limit   [ 5 ]; limit   [ 0 ] = 2U; { uint v = kind==KIND_NO_BUDGET ? 171U : 20000U; memcpy( limit+1, &v, 4UL ); }
    uchar transfer[ 12 ]; { uint v = 2U; memcpy( transfer, &v, 4UL ); ulong l = 1000UL+t; memcpy( transfer+4, &l, 8UL ); }

    /* payer, pool, user, extra, then read only: program, compute budget, system */
    fd_pubkey_t keys[ 7 ] = { payer->pub, *pool, w->user[ t ], tip, w->prog, fd_solana_compute_budget_program_id, fd_solana_system_program_id };
    uint        key_cnt = 7U, ro = 3U;
    test_ix_t   ix[ 3 ] = {
      { .prog_idx = 5, .acct_cnt = 0, .data = limit,                 .data_sz = 5 },
      { .prog_idx = 4, .acct_cnt = 2, .acct_idxs = { 1, 2 }, .data = (uchar const *)trade, .data_sz = 24 },
      { .prog_idx = 6, .acct_cnt = 2, .acct_idxs = { 0, 3 }, .data = transfer, .data_sz = 12 } };
    uint ix_cnt = 2U;
    switch( kind ) {
    case KIND_TIP:       ix_cnt = 3U; break;
    case KIND_ALIAS:     ix[ 1 ].acct_idxs[ 1 ] = 1; break;
    case KIND_NEIGHBOUR: if( t ) keys[ 2 ] = w->user[ t-1UL ]; break;
    case KIND_GROW:      keys[ 2 ] = w->note; trade[ 0 ] = 2UL; trade[ 2 ] = ULONG_MAX>>1; break;
    case KIND_DUST:      keys[ 3 ] = w->fresh[ t ]; ix_cnt = 3U; break;
    case KIND_DONATE:    ix[ 2 ].acct_idxs[ 1 ] = 1; ix[ 1 ] = ix[ 2 ]; break;
    case KIND_READS_SELF: keys[ 3 ] = fd_sysvar_instructions_id; ro = 4U; break;
    default: break;
    }
    if( ix_cnt==2U && kind!=KIND_READS_SELF ) { /* the extra account is not needed */
      for( uint k=3U; k<6U; k++ ) keys[ k ] = keys[ k+1U ];
      key_cnt = 6U;
      for( uint k=0U; k<ix_cnt; k++ ) ix[ k ].prog_idx--;
    }
    build_signed_legacy_txn_multi( &w->txns[ t ], payer, ro, key_cnt, keys, bh, ix, ix_cnt, sha );
  }
  fd_rng_delete( fd_rng_leave( rng ) );
}

struct outcome {
  fd_lthash_value_t lthash;
  ulong             n[ 9 ];
  ulong             block_cost;
};
typedef struct outcome outcome_t;

static void
read_outcome( outcome_t *       o,
              fd_bank_t const * bank ) {
  memset( o, 0, sizeof(outcome_t) );
  o->lthash = bank->f.lthash;
  ulong n[ 9 ] = { bank->f.txn_count, bank->f.nonvote_txn_count, bank->f.failed_txn_count, bank->f.nonvote_failed_txn_count, bank->f.signature_count,
                   bank->f.execution_fees, bank->f.priority_fees, bank->f.total_compute_units_used, bank->f.tips };
  memcpy( o->n, n, sizeof(n) );
  o->block_cost = fd_cost_tracker_store_peek( fd_bank_cost_tracker( (fd_bank_t *)bank ), bank->cost_tracker_fork_id )->block_cost;
}

static fd_exec_wave_tx_summary_t ref_sums[ BLK_CNT ];
static fd_exec_wave_tx_summary_t sums    [ BLK_CNT ];

/* taken: 1 if the engine has to take the block, 0 if it must not */
static void
test_block( fd_svm_mini_t * mini,
            fd_sha512_t *   sha,
            ulong           seed,
            ulong           odd_pct,
            int             broke,
            int             broke_is_noop,
            uint            workers,
            int             mode,
            int             taken ) {
  static world_t world;
  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  params->root_slot = 100UL+seed; /* a new epoch would undo the feature set below */
  if( getenv( "EMBERDANCER_ZK_EXECWIT_DIR" ) ) {
    params->mock_validator_cnt = 2UL;
    params->slots_per_epoch = 4096UL;
  }
  ulong              root_idx  = fd_svm_mini_reset( mini, params );
  fd_bank_t *        root_bank = fd_svm_mini_bank( mini, root_idx );
  fd_accdb_fork_id_t root_fk   = fd_svm_mini_fork_id( mini, root_idx );
  fd_features_enable_cleaned_up( &root_bank->f.features );
  root_bank->f.features.relax_fee_payer_constraint = broke_is_noop ? 0UL : ULONG_MAX;
  fd_hash_t bh = root_bank->f.poh;
  make_world( &world, mini->runtime->accdb, root_fk, root_bank, &bh, seed, odd_pct, broke, sha );

  outcome_t   ref[ 1 ], got[ 1 ];
  ulong       idx  = fd_svm_mini_attach_child( mini, root_idx, params->root_slot+1UL );
  fd_bank_t * bank = fd_svm_mini_bank( mini, idx );
  run_sequential_reference( mini->runtime, bank, world.txns, BLK_CNT, ref_sums );
  read_outcome( ref, bank );
  fd_svm_mini_cancel_fork( mini, idx );
  for( ulong t=0UL; t<BLK_CNT; t++ ) {
    if( FD_UNLIKELY( !ref_sums[ t ].committable && !( broke && !broke_is_noop ) ) ) FD_LOG_ERR(( "seed %lu: transaction %lu (kind %u) cannot be committed: %d", seed, t, world.kind[ t ], ref_sums[ t ].res ));
  }

  void * frames = aligned_alloc( fd_bpf_frames_shmem_align(), fd_bpf_frames_shmem_footprint( 48UL, 6UL, 2UL ) );
  FD_TEST( frames && fd_bpf_frames_shmem_new( frames, 48UL, 6UL, 2UL ) );
  fd_exec_wave_pool_t * pool = fd_exec_wave_pool_create(
      (fd_accdb_shmem_t *)mini->accdb_shmem_mem, mini->accdb_fd, mini->progcache->join->shmem, frames,
      mini->runtime->accdb, mini->runtime, workers );
  FD_TEST( pool );

  fd_exec_fission_set_mode( mode );
  for( ulong r=0UL; r<2UL; r++ ) { /* the second time on an engine that has been used */
    fd_exec_fission_stats_t s0[ 1 ], s1[ 1 ];
    fd_exec_fission_get_stats( s0 );
    idx  = fd_svm_mini_attach_child( mini, root_idx, params->root_slot+1UL );
    bank = fd_svm_mini_bank( mini, idx );
    int all_ok = fd_exec_wave_execute_block( pool, bank, world.txns, BLK_CNT, sums, NULL );
    fd_exec_fission_get_stats( s1 );
    read_outcome( got, bank );

    if( FD_UNLIKELY( s1->blocks-s0->blocks!=(ulong)taken ) ) FD_LOG_ERR(( "seed %lu round %lu: taken %lu, expected %d", seed, r, s1->blocks-s0->blocks, taken ));
    FD_TEST( all_ok==!( broke && !broke_is_noop ) );
    for( ulong t=0UL; t<BLK_CNT; t++ ) {
      fd_exec_wave_tx_summary_t const * a = &ref_sums[ t ];
      fd_exec_wave_tx_summary_t const * b = &sums    [ t ];
      if( FD_UNLIKELY( a->res!=b->res || a->exec_err!=b->exec_err || a->custom_err!=b->custom_err || a->cu_used!=b->cu_used || a->committable!=b->committable ) ) {
        FD_LOG_ERR(( "seed %lu round %lu transaction %lu (kind %u): res %d exec_err %d custom %u cu %lu committable %d, sequentially %d %d %u %lu %d", seed, r, t, world.kind[ t ],
                     b->res, b->exec_err, b->custom_err, b->cu_used, b->committable, a->res, a->exec_err, a->custom_err, a->cu_used, a->committable ));
      }
    }
    for( ulong i=0UL; i<9UL; i++ ) if( FD_UNLIKELY( ref->n[ i ]!=got->n[ i ] ) ) FD_LOG_ERR(( "seed %lu round %lu: bank count %lu is %lu, sequentially %lu", seed, r, i, got->n[ i ], ref->n[ i ] ));
    FD_TEST( ref->block_cost==got->block_cost );
    FD_TEST( !memcmp( &ref->lthash, &got->lthash, sizeof(fd_lthash_value_t) ) );
    FD_TEST( s1->contradicted==s0->contradicted );
    if( taken ) {
      /* All messages here use the root blockhash, none a durable nonce.
         Check what commit inserted, including on reuse of the engine. */
      for( ulong t=0UL; t<BLK_CNT; t++ ) {
        fd_txn_in_t in = { .txn=&world.txns[ t ] };
        fd_hash_t   hash[ 1 ];
        fd_executor_txn_msg_hash( &in, hash );
        FD_TEST( fd_txncache_query( mini->txncache, bank->txncache_fork_id, bh.uc, hash->uc ) );
      }
      FD_TEST( s1->path_txns>s0->path_txns );
      if( odd_pct ) FD_TEST( s1->full_txns>s0->full_txns );
      if( mode==FD_EXEC_FISSION_VERIFY ) FD_TEST( s1->confirmed-s0->confirmed>=s1->path_txns-s0->path_txns );
      if( r ) {
        ulong failed = 0UL, slip = 0UL;
        for( ulong t=0UL; t<BLK_CNT; t++ ) { failed += (ulong)!!sums[ t ].res; slip += (ulong)( sums[ t ].custom_err==ERR_SLIP ); }
        FD_LOG_NOTICE(( "seed %lu, %u workers: %lu on a recorded path, %lu in full, %lu confirmed; %lu fail, %lu of them their limit; tips %lu", seed, workers,
                        s1->path_txns-s0->path_txns, s1->full_txns-s0->full_txns, s1->confirmed-s0->confirmed, failed, slip, got->n[ 8 ] ));
        FD_TEST( slip && slip<BLK_CNT/2UL );
      }
    }
    if( FD_UNLIKELY( fd_zk_execwit && all_ok ) ) {
      ulong before = fd_zk_execwit_written();
      fd_svm_mini_freeze( mini, idx );
      FD_TEST( fd_zk_execwit_flush() && fd_zk_execwit_written()==before+1UL );
    }
    fd_svm_mini_cancel_fork( mini, idx );
  }
  fd_exec_fission_set_mode( FD_EXEC_FISSION_OFF );
  fd_exec_wave_pool_destroy( pool );
  free( frames );
}

/* ============================================================================
 * Chains on kept paths, over many blocks
 * ============================================================================ */

#define RING_CNT    (64UL)
#define BOOK_TAG    (0x600DB00CUL)
#define BOOK_SZ     (32UL+32UL*RING_CNT)
#define CHAIN_BLK   (192UL)
#define CHAIN_SLOTS (18UL)
#define CHAIN_ONE_OFF_CNT (4096UL)

/* Quote( 0, price, size ), Take( 1, amount, limit ) and Move( 2, i, j ) on
   [ book, own ].
   The book is a ring of quotes: BOOK_TAG at 0, which every instruction
   asks for and none writes, a cursor at 8, volume at 16, entries of
   { price, size, slot of the clock, previous price } from 32 on.  A quote
   overwrites the entry at the cursor and moves it on; a take pays the
   last price and fails with ERR_SLIP above the limit.  Both count in the
   trader's own account.  A move stores that count to the size of entry i
   and then adds the size of entry j, which may be the same one, to what
   the trader paid; it does not ask whether there are such entries.  bias is added to every price stored: another
   bias is another program. */
static uchar *
build_book_elf( ulong * out_sz,
                uint    bias ) {
  static mini_sbpf_asm_t a;
  memset( &a, 0, sizeof(a) );
  uint const own_hdr = 8U+88U+(uint)BOOK_SZ+10240U+8U;
  uint const ix      = own_hdr+88U+(uint)USER_SZ+10240U+8U;
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 6, 0, 0, 96U );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 7, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 7, 0, 0, own_hdr+88U );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 8, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, ix+8U );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 2, 6, 0, 0 );
  uint tag = masm_emit( &a, FD_SBPF_OP_JEQ_IMM, 2, 0, 0, (uint)BOOK_TAG );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 1U );
  masm_emit( &a, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );
  masm_patch_jmp( &a, tag, (uint)a.insn_cnt );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 1, 10, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, (uint)-40 );
  masm_emit_sol_get_clock( &a );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 2, 6, 8, 0 );                /* r2 = cursor */
  for( uchar r=3; r<=4; r++ ) {                                 /* r3 = its entry, r4 = the one before */
    masm_emit( &a, FD_SBPF_OP_MOV64_REG, r, 2, 0, 0 );
    if( r==4 ) masm_emit( &a, FD_SBPF_OP_ADD64_IMM, r, 0, 0, (uint)RING_CNT-1U );
    masm_emit( &a, FD_SBPF_OP_AND64_IMM, r, 0, 0, (uint)RING_CNT-1U );
    masm_emit( &a, FD_SBPF_OP_LSH64_IMM, r, 0, 0, 5U );
    masm_emit( &a, FD_SBPF_OP_ADD64_IMM, r, 0, 0, 32U );
    masm_emit( &a, FD_SBPF_OP_ADD64_REG, r, 6, 0, 0 );
  }
  masm_emit( &a, FD_SBPF_OP_LDXDW, 0, 8, 0, 0 );
  uint take = masm_emit( &a, FD_SBPF_OP_JNE_IMM, 0, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 1, 8, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, bias );
  masm_emit( &a, FD_SBPF_OP_STXDW, 3, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 1, 8, 16, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 3, 1, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 1, 10, -40, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 3, 1, 16, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 1, 4, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 3, 1, 24, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, 1U );
  masm_emit( &a, FD_SBPF_OP_STXDW, 6, 2, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 1, 7, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 1U );
  masm_emit( &a, FD_SBPF_OP_STXDW, 7, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );
  masm_patch_jmp( &a, take, (uint)a.insn_cnt );
  uint take2 = masm_emit( &a, FD_SBPF_OP_JNE_IMM, 0, 0, 0, 2U );
  for( uchar r=2; r<=3; r++ ) { /* r2 = entry i, r3 = entry j */
    masm_emit( &a, FD_SBPF_OP_LDXDW, r, 8, (short)( 8*(r-1) ), 0 );
    masm_emit( &a, FD_SBPF_OP_LSH64_IMM, r, 0, 0, 5U );
    masm_emit( &a, FD_SBPF_OP_ADD64_REG, r, 6, 0, 0 );
  }
  masm_emit( &a, FD_SBPF_OP_LDXDW, 5, 7, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 2, 5, 40, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 1, 3, 40, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 0, 7, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 0, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 7, 0, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 5, 0, 0, 1U );
  masm_emit( &a, FD_SBPF_OP_STXDW, 7, 5, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );
  masm_patch_jmp( &a, take2, (uint)a.insn_cnt );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 1, 4, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 3, 8, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_MUL64_REG, 1, 3, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 5, 8, 16, 0 );
  uint ok = masm_emit( &a, FD_SBPF_OP_JGE_REG, 5, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, ERR_SLIP );
  masm_emit( &a, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );
  masm_patch_jmp( &a, ok, (uint)a.insn_cnt );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 0, 7, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 0, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 7, 0, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 0, 6, 16, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 0, 3, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 6, 0, 16, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );
  return build_test_sbpf_elf( &a, out_sz );
}

/* The same as a version 1 transaction, which has its limit and its fee
   in the header.  The first of the keys signs and pays. */
static void
build_signed_v1_txn( fd_txn_p_t *        out,
                     test_kp_t const *   payer,
                     uchar               ro_cnt, /* of the keys, at the end */
                     uchar               key_cnt,
                     fd_pubkey_t const * keys,
                     fd_hash_t const *   blockhash,
                     test_ix_t const *   ix,
                     uchar               ix_cnt,
                     uint                cu_limit,
                     ulong               priority_fee,
                     fd_sha512_t *       sha ) {
  uchar * p = out->payload;
  ulong   i = 0UL;
  p[ i++ ] = (uchar)( 0x80U|FD_TXN_V1 );
  p[ i++ ] = 1U;
  p[ i++ ] = 0U;
  p[ i++ ] = ro_cnt;
  FD_STORE( uint, p+i, 15U );                         i += 4UL; /* fee, compute unit limit, loaded data limit */
  memcpy( p+i, blockhash->uc, 32UL );                 i += 32UL;
  p[ i++ ] = ix_cnt;
  p[ i++ ] = key_cnt;
  memcpy( p+i, keys, 32UL*key_cnt );                  i += 32UL*key_cnt;
  FD_STORE( ulong, p+i, priority_fee );               i += 8UL;
  FD_STORE( uint,  p+i, cu_limit );                   i += 4UL;
  FD_STORE( uint,  p+i, 1U<<20 );                     i += 4UL;
  for( ulong j=0UL; j<ix_cnt; j++ ) {
    p[ i++ ] = (uchar)ix[ j ].prog_idx;
    p[ i++ ] = (uchar)ix[ j ].acct_cnt;
    FD_STORE( ushort, p+i, (ushort)ix[ j ].data_sz ); i += 2UL;
  }
  for( ulong j=0UL; j<ix_cnt; j++ ) {
    memcpy( p+i, ix[ j ].acct_idxs, ix[ j ].acct_cnt ); i += ix[ j ].acct_cnt;
    memcpy( p+i, ix[ j ].data,      ix[ j ].data_sz  ); i += ix[ j ].data_sz;
  }
  fd_ed25519_sign( p+i, p, i, payer->pub.uc, payer->priv, sha ); i += 64UL;
  out->payload_sz = (ushort)i;
  FD_TEST( fd_txn_parse( p, i, TXN( out ), NULL )>0UL );
}

struct market {
  fd_pubkey_t prog;
  fd_pubkey_t vote;
  fd_pubkey_t book [ 2 ];
  test_kp_t   maker[ 2 ];
  fd_pubkey_t maker_own[ 2 ];
  test_kp_t   user [ CHAIN_ONE_OFF_CNT ];
  fd_pubkey_t user_own[ CHAIN_ONE_OFF_CNT ];
  ulong       user_cnt;  /* used so far */
  ulong       serial;    /* no two transactions are equal */
  fd_txn_p_t  txns[ CHAIN_BLK ];
};
typedef struct market market_t;

/* A block of two makers' quotes, each a chain, among votes, transfers,
   takes and transactions that take from both books at once.
   both_pct is the share of the last. */
static void
market_block( market_t *        w,
              fd_rng_t *        rng,
              fd_hash_t const * bh,
              ulong             both_pct,
              fd_sha512_t *     sha ) {
  for( ulong t=0UL; t<CHAIN_BLK; t++ ) {
    ulong       roll = fd_rng_ulong_roll( rng, 100UL );
    ulong       m    = fd_rng_ulong_roll( rng, 4UL )==0UL;
    ulong       u    = w->user_cnt;
    ulong       now  = ++w->serial;
    uchar       limit[ 5 ]; limit[ 0 ] = 2U; { uint v = 30000U; memcpy( limit+1, &v, 4UL ); }
    if( roll<both_pct ) { /* takes from one book, then the other */
      w->user_cnt++;
      ulong       arg[ 2 ][ 3 ] = { { 1UL, 1UL+now%7UL, ULONG_MAX>>1 }, { 1UL, 1UL+now%5UL, now%4UL ? ULONG_MAX>>1 : 1UL } };
      fd_pubkey_t keys[ 6 ] = { w->user[ u ].pub, w->book[ m ], w->book[ !m ], w->user_own[ u ], w->prog, fd_solana_compute_budget_program_id };
      test_ix_t   ix[ 3 ] = { { .prog_idx=5, .data=limit, .data_sz=5 },
                              { .prog_idx=4, .acct_cnt=2, .acct_idxs={ 1, 3 }, .data=(uchar const *)arg[ 0 ], .data_sz=24 },
                              { .prog_idx=4, .acct_cnt=2, .acct_idxs={ 2, 3 }, .data=(uchar const *)arg[ 1 ], .data_sz=24 } };
      build_signed_legacy_txn_multi( &w->txns[ t ], &w->user[ u ], 2U, 6U, keys, bh, ix, 3U, sha );
    } else if( roll<70UL ) { /* a quote, now and then one that names the other maker's account and so waits for both */
      ulong       arg[ 4 ] = { 0UL, 100UL+now%50UL, now, now };
      ushort      arg_sz   = 24;
      if( roll>=50UL ) { /* or a move, some of them within one entry, some past the end of the book */
        arg[ 0 ] = 2UL;
        arg_sz   = 32;
        arg[ 1 ] = fd_rng_ulong_roll( rng, 6UL );
        arg[ 2 ] = fd_rng_ulong_roll( rng, 6UL );
        if( !fd_rng_ulong_roll( rng, 24UL ) ) arg[ 1UL+( now&1UL ) ] = RING_CNT+fd_rng_ulong_roll( rng, 3UL );
      }
      ulong       own = roll==69UL ? !m : m;
      fd_pubkey_t keys[ 5 ] = { w->maker[ m ].pub, w->book[ m ], w->maker_own[ own ], w->prog, fd_solana_compute_budget_program_id };
      uchar       price[ 9 ]; price[ 0 ] = 3U; FD_STORE( ulong, price+1, 1000UL*( now%977UL ) );
      test_ix_t   ix[ 3 ] = { { .prog_idx=4, .data=limit, .data_sz=5 },
                              { .prog_idx=3, .acct_cnt=2, .acct_idxs={ 1, 2 }, .data=(uchar const *)arg, .data_sz=arg_sz },
                              { .prog_idx=4, .data=price, .data_sz=9 } };
      /* Three ways to say it, two of them with a fee that is never the same.  Those are on common paths too. */
      switch( fd_rng_ulong_roll( rng, 3UL ) ) {
        case 0UL: build_signed_legacy_txn_multi( &w->txns[ t ], &w->maker[ m ], 2U, 5U, keys, bh, ix,   2U, sha ); break;
        case 1UL: build_signed_legacy_txn_multi( &w->txns[ t ], &w->maker[ m ], 2U, 5U, keys, bh, ix,   3U, sha ); break;
        default:  build_signed_v1_txn          ( &w->txns[ t ], &w->maker[ m ], 1U, 4U, keys, bh, ix+1, 1U, 30000U, now, sha ); break;
      }
    } else if( roll<75UL ) { /* a take, half of them over the limit */
      w->user_cnt++;
      ulong       arg[ 3 ] = { 1UL, 1UL+now%9UL, now&1UL ? 1UL : ULONG_MAX>>1 };
      fd_pubkey_t keys[ 5 ] = { w->user[ u ].pub, w->book[ m ], w->user_own[ u ], w->prog, fd_solana_compute_budget_program_id };
      test_ix_t   ix[ 2 ] = { { .prog_idx=4, .data=limit, .data_sz=5 },
                              { .prog_idx=3, .acct_cnt=2, .acct_idxs={ 1, 2 }, .data=(uchar const *)arg, .data_sz=24 } };
      build_signed_legacy_txn_multi( &w->txns[ t ], &w->user[ u ], 2U, 5U, keys, bh, ix, 2U, sha );
    } else if( roll<88UL ) { /* what the vote program makes of nonsense, on an account of its own */
      w->user_cnt++;
      fd_pubkey_t keys[ 3 ] = { w->user[ u ].pub, w->vote, fd_solana_vote_program_id };
      uchar       aidx[ 1 ] = { 1U };
      build_signed_legacy_txn( &w->txns[ t ], &w->user[ u ], 1U, 3U, keys, bh, 2U, 1U, aidx, (uchar const *)&now, 8U, sha );
    } else { /* a transfer nobody else has to do with */
      w->user_cnt++;
      uchar       transfer[ 12 ]; { uint v = 2U; memcpy( transfer, &v, 4UL ); memcpy( transfer+4, &now, 8UL ); }
      fd_pubkey_t keys[ 3 ] = { w->user[ u ].pub, w->user_own[ u ], fd_solana_system_program_id };
      uchar       aidx[ 2 ] = { 0U, 1U };
      build_signed_legacy_txn( &w->txns[ t ], &w->user[ u ], 1U, 3U, keys, bh, 2U, 2U, aidx, transfer, 12U, sha );
    }
    FD_TEST( w->user_cnt<CHAIN_ONE_OFF_CNT );
  }
}

static void
set_clock( fd_bank_t *  bank,
           fd_accdb_t * accdb,
           ulong        r ) {
  fd_sol_sysvar_clock_t clock[ 1 ];
  FD_TEST( fd_sysvar_clock_read( accdb, bank->accdb_fork_id, clock ) );
  clock->slot           = bank->f.slot;
  clock->unix_timestamp = 1000L+(long)r;
  fd_sysvar_account_update( bank, accdb, NULL, &fd_sysvar_clock_id, clock, sizeof(fd_sol_sysvar_clock_t) );
}

/* Executes w->txns as the block of slot on parent, once in order and
   once by the pool, and holds the pool's block against the other: every
   result, the account hash, and every count and sum in the bank.  The
   results are in ref_sums and sums.  Returns the pool's block. */
static ulong
chain_block( fd_svm_mini_t *       mini,
             fd_exec_wave_pool_t * pool,
             market_t const *      w,
             ulong                 parent,
             ulong                 slot,
             ulong                 seed,
             ulong                 r ) {
  fd_accdb_t * accdb = mini->runtime->accdb;
  outcome_t    ref[ 1 ], got[ 1 ];
  ulong        idx  = fd_svm_mini_attach_child( mini, parent, slot );
  fd_bank_t *  bank = fd_svm_mini_bank( mini, idx );
  set_clock( bank, accdb, r );
  run_sequential_reference( mini->runtime, bank, w->txns, CHAIN_BLK, ref_sums );
  read_outcome( ref, bank );
  fd_svm_mini_cancel_fork( mini, idx );

  idx  = fd_svm_mini_attach_child( mini, parent, slot );
  bank = fd_svm_mini_bank( mini, idx );
  set_clock( bank, accdb, r );
  fd_exec_wave_stats_t st[ 1 ];
  if( FD_UNLIKELY( !fd_exec_wave_execute_block( pool, bank, w->txns, CHAIN_BLK, sums, st ) ) ) {
    for( ulong t=0UL; t<CHAIN_BLK; t++ ) if( !sums[ t ].committable ) FD_LOG_WARNING(( "transaction %lu: res %d, sequentially %d (committable %d)", t, sums[ t ].res, ref_sums[ t ].res, ref_sums[ t ].committable ));
    FD_LOG_ERR(( "seed %lu block %lu cannot be committed", seed, r ));
  }
  read_outcome( got, bank );
  FD_TEST( !st->used_block_engine ); /* the block as a whole is not for an engine */
  for( ulong t=0UL; t<CHAIN_BLK; t++ ) {
    fd_exec_wave_tx_summary_t const * a = &ref_sums[ t ];
    fd_exec_wave_tx_summary_t const * b = &sums    [ t ];
    if( FD_UNLIKELY( a->res!=b->res || a->exec_err!=b->exec_err || a->custom_err!=b->custom_err || a->cu_used!=b->cu_used || !a->committable || !b->committable ) ) {
      FD_LOG_ERR(( "seed %lu block %lu transaction %lu: res %d exec_err %d custom %u cu %lu committable %d, sequentially %d %d %u %lu %d", seed, r, t,
                   b->res, b->exec_err, b->custom_err, b->cu_used, b->committable, a->res, a->exec_err, a->custom_err, a->cu_used, a->committable ));
    }
  }
  for( ulong i=0UL; i<9UL; i++ ) if( FD_UNLIKELY( ref->n[ i ]!=got->n[ i ] ) ) FD_LOG_ERR(( "seed %lu block %lu: bank count %lu is %lu, sequentially %lu", seed, r, i, got->n[ i ], ref->n[ i ] ));
  FD_TEST( ref->block_cost==got->block_cost );
  FD_TEST( !memcmp( &ref->lthash, &got->lthash, sizeof(fd_lthash_value_t) ) );
  return idx;
}

static void
test_chains( fd_svm_mini_t * mini,
             fd_sha512_t *   sha,
             ulong           seed,
             ulong           both_pct,
             uint            workers,
             int             mode ) {
  static market_t w[ 1 ];
  memset( w, 0, offsetof( market_t, txns ) );
  fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, (uint)seed, 7UL ) );
  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  params->slots_per_epoch    = 4096UL;
  params->root_slot          = 1000UL+seed; /* all blocks are in one epoch */
  params->mock_validator_cnt = 2UL; /* a block needs a leader to be finished */
  ulong              parent = fd_svm_mini_reset( mini, params );
  fd_bank_t *        bank   = fd_svm_mini_bank( mini, parent );
  fd_accdb_fork_id_t fk     = fd_svm_mini_fork_id( mini, parent );
  fd_accdb_t *       accdb  = mini->runtime->accdb;
  fd_features_enable_cleaned_up( &bank->f.features );
  bank->f.features.enable_tx_v1 = 0UL;
  fd_hash_t bh = bank->f.poh;

  ulong   elf_sz;
  uchar * elf = build_book_elf( &elf_sz, 0U );
  memset( w->prog.uc, 0x41, 32UL );
  deploy_v3_prog( accdb, fk, bank, &w->prog, elf, elf_sz, 1UL );
  free( elf );
  uchar zero[ BOOK_SZ ] = {0};
  memset( w->vote.uc, 0x42, 32UL );
  put_acct( accdb, fk, bank, &w->vote, &fd_solana_vote_program_id, 50000000UL, 0, zero, 200UL );
  for( ulong i=0UL; i<2UL; i++ ) {
    memset( w->book[ i ].uc, 0x43+(int)i, 32UL );
    FD_STORE( ulong, zero,   BOOK_TAG );
    FD_STORE( ulong, zero+8, 60UL*i ); /* the second one is about to wrap around */
    put_acct( accdb, fk, bank, &w->book[ i ], &w->prog, 50000000UL, 0, zero, BOOK_SZ );
    FD_STORE( ulong, zero,   0UL );
    FD_STORE( ulong, zero+8, 0UL );
    make_kp( &w->maker[ i ], "maker", (uint)i, sha );
    fd_sha256_hash( w->maker[ i ].pub.uc, 32UL, w->maker_own[ i ].uc );
    put_acct( accdb, fk, bank, &w->maker[ i ].pub, &fd_solana_system_program_id, 5000000000UL, 0, NULL, 0UL );
    put_acct( accdb, fk, bank, &w->maker_own[ i ], &w->prog, 5000000UL, 0, zero, USER_SZ );
  }
  for( ulong u=0UL; u<CHAIN_ONE_OFF_CNT; u++ ) {
    /* any address does for a signer that is never verified here */
    fd_sha256_hash( &(ulong[2]){ seed, u }, 16UL, w->user[ u ].priv );
    fd_ed25519_public_from_private( w->user[ u ].pub.uc, w->user[ u ].priv, sha );
    fd_sha256_hash( w->user[ u ].pub.uc, 32UL, w->user_own[ u ].uc );
    put_acct( accdb, fk, bank, &w->user[ u ].pub, &fd_solana_system_program_id, 1000000000UL, 0, NULL, 0UL );
    put_acct( accdb, fk, bank, &w->user_own[ u ], &w->prog, 5000000UL, 0, zero, USER_SZ );
  }

  void * frames = aligned_alloc( fd_bpf_frames_shmem_align(), fd_bpf_frames_shmem_footprint( 48UL, 6UL, 2UL ) );
  FD_TEST( frames && fd_bpf_frames_shmem_new( frames, 48UL, 6UL, 2UL ) );
  fd_exec_wave_pool_t * pool = fd_exec_wave_pool_create(
      (fd_accdb_shmem_t *)mini->accdb_shmem_mem, mini->accdb_fd, mini->progcache->join->shmem, frames,
      mini->runtime->accdb, mini->runtime, workers );
  FD_TEST( pool );
  fd_exec_fission_set_mode( mode );
  fd_exec_fission_set_tuning( 0, 1 ); /* nothing is forced */

  ulong const upgrade_at = 11UL;
  ulong held = 0UL, full = 0UL, full_late = 0UL, held_after = 0UL, chains = 0UL, refused = 0UL;
  for( ulong r=0UL; r<CHAIN_SLOTS; r++ ) {
    ulong slot = params->root_slot+1UL+r;
    if( r==upgrade_at ) {
      /* The same address runs another program from here on */
      ulong idx = fd_svm_mini_attach_child( mini, parent, slot-1UL+100UL );
      bank = fd_svm_mini_bank( mini, idx );
      elf  = build_book_elf( &elf_sz, 1000U );
      deploy_v3_prog( accdb, fd_svm_mini_fork_id( mini, idx ), bank, &w->prog, elf, elf_sz, bank->f.slot );
      free( elf );
      fd_svm_mini_freeze( mini, idx );
      fd_svm_mini_advance_root( mini, idx );
      parent = idx;
    }
    if( r>=upgrade_at ) slot += 100UL;
    market_block( w, rng, &bh, both_pct, sha );

    fd_exec_fission_stats_t s0[ 1 ], s1[ 1 ];
    fd_exec_fission_get_stats( s0 );
    ulong idx = chain_block( mini, pool, w, parent, slot, seed, r );
    fd_exec_fission_get_stats( s1 );
    /* The library's engine lets a move past the end of the book pass, the
       runtime does not: such a path is refused when it is recorded */
    refused += s1->contradicted-s0->contradicted;

    ulong h = s1->chain_held-s0->chain_held, f = s1->chain_full-s0->chain_full;
    held += h; full += f; chains += s1->chains-s0->chains;
    if( r==upgrade_at     ) FD_TEST( f || !h ); /* what the old program did is of no use */
    if( r> upgrade_at     ) held_after += h;
    if( r>=upgrade_at-3UL && r<upgrade_at ) full_late += f;
    fd_svm_mini_freeze( mini, idx );
    fd_svm_mini_advance_root( mini, idx );
    parent = idx;
  }
  FD_LOG_NOTICE(( "chains, seed %lu, %u workers, %lu%% on both books: %lu chains, %lu transactions on kept paths, %lu in full; %lu paths refused; %lu in full in the three blocks before the upgrade; %lu on paths after it",
                  seed, workers, both_pct, chains, held, full, refused, full_late, held_after ));
  FD_TEST( held>6UL*full );
  FD_TEST( held_after );
  FD_TEST( full_late*20UL<held ); /* paths outlast the blocks they were recorded in */
  fd_exec_fission_set_mode( FD_EXEC_FISSION_OFF );
  fd_exec_fission_set_tuning( 1, 1 );
  fd_exec_wave_pool_destroy( pool );
  free( frames );
  fd_rng_delete( fd_rng_leave( rng ) );
}

#define CLOSE_WARM (6UL) /* blocks before the program is closed */

/* A program that a block has upgraded, extended or closed is not
   executable for the rest of that block: every later call of it fails.
   The parent's version of its code, which is where a program is loaded
   from, is still there, and so are the paths that were recorded from it.
   Here the makers' quotes are on kept paths when a block begins by
   closing their program.  Its chains have to leave the block to the
   runtime, and so do those of the block after it. */
static void
test_chain_program_closed( fd_svm_mini_t * mini,
                           fd_sha512_t *   sha,
                           ulong           seed,
                           uint            workers,
                           int             mode ) {
  static market_t w[ 1 ];
  memset( w, 0, offsetof( market_t, txns ) );
  fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, (uint)seed, 9UL ) );
  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  params->slots_per_epoch    = 4096UL;
  params->root_slot          = 2000UL+seed;
  params->mock_validator_cnt = 2UL;
  ulong              parent = fd_svm_mini_reset( mini, params );
  fd_bank_t *        bank   = fd_svm_mini_bank( mini, parent );
  fd_accdb_fork_id_t fk     = fd_svm_mini_fork_id( mini, parent );
  fd_accdb_t *       accdb  = mini->runtime->accdb;
  fd_features_enable_cleaned_up( &bank->f.features );
  bank->f.features.enable_tx_v1 = 0UL;
  fd_hash_t bh = bank->f.poh;

  /* The program, and who may close it */
  test_kp_t   auth[ 1 ]; make_kp( auth, "closes", (uint)seed, sha );
  put_acct( accdb, fk, bank, &auth->pub, &fd_solana_system_program_id, 1000000000UL, 0, NULL, 0UL );
  ulong   elf_sz;
  uchar * elf = build_book_elf( &elf_sz, 0U );
  memset( w->prog.uc, 0x41, 32UL );
  deploy_v3_prog( accdb, fk, bank, &w->prog, elf, elf_sz, 1UL );
  fd_pubkey_t   pd_key;
  uchar const * pd_seed    = w->prog.uc;
  ulong         pd_seed_sz = 32UL;
  uchar         bump       = 0U;
  uint          cerr       = 0U;
  FD_TEST( !fd_pubkey_find_program_address( &fd_solana_bpf_loader_upgradeable_program_id, 1UL, &pd_seed, &pd_seed_sz, &pd_key, &bump, &cerr ) );
  uchar * pd = calloc( 1UL, 45UL+elf_sz );
  FD_TEST( pd );
  FD_STORE( uint,  pd,   3U  ); /* ProgramData, */
  FD_STORE( ulong, pd+4, 1UL ); /* deployed in slot 1, */
  pd[ 12 ] = 1U;                /* with an authority */
  memcpy( pd+13, auth->pub.uc, 32UL );
  memcpy( pd+45, elf, elf_sz );
  put_acct( accdb, fk, bank, &pd_key, &fd_solana_bpf_loader_upgradeable_program_id, 5000000000UL, 0, pd, 45UL+elf_sz );
  free( pd );
  free( elf );

  uchar zero[ BOOK_SZ ] = {0};
  memset( w->vote.uc, 0x42, 32UL );
  put_acct( accdb, fk, bank, &w->vote, &fd_solana_vote_program_id, 50000000UL, 0, zero, 200UL );
  for( ulong i=0UL; i<2UL; i++ ) {
    memset( w->book[ i ].uc, 0x43+(int)i, 32UL );
    FD_STORE( ulong, zero, BOOK_TAG );
    put_acct( accdb, fk, bank, &w->book[ i ], &w->prog, 50000000UL, 0, zero, BOOK_SZ );
    FD_STORE( ulong, zero, 0UL );
    make_kp( &w->maker[ i ], "maker", (uint)i, sha );
    fd_sha256_hash( w->maker[ i ].pub.uc, 32UL, w->maker_own[ i ].uc );
    put_acct( accdb, fk, bank, &w->maker[ i ].pub, &fd_solana_system_program_id, 5000000000UL, 0, NULL, 0UL );
    put_acct( accdb, fk, bank, &w->maker_own[ i ], &w->prog, 5000000UL, 0, zero, USER_SZ );
  }
  ulong const user_cnt = ( CLOSE_WARM+2UL )*CHAIN_BLK;
  FD_TEST( user_cnt<=CHAIN_ONE_OFF_CNT );
  for( ulong u=0UL; u<user_cnt; u++ ) {
    fd_sha256_hash( &(ulong[2]){ seed, u }, 16UL, w->user[ u ].priv );
    fd_ed25519_public_from_private( w->user[ u ].pub.uc, w->user[ u ].priv, sha );
    fd_sha256_hash( w->user[ u ].pub.uc, 32UL, w->user_own[ u ].uc );
    put_acct( accdb, fk, bank, &w->user[ u ].pub, &fd_solana_system_program_id, 1000000000UL, 0, NULL, 0UL );
    put_acct( accdb, fk, bank, &w->user_own[ u ], &w->prog, 5000000UL, 0, zero, USER_SZ );
  }

  void * frames = aligned_alloc( fd_bpf_frames_shmem_align(), fd_bpf_frames_shmem_footprint( 48UL, 6UL, 2UL ) );
  FD_TEST( frames && fd_bpf_frames_shmem_new( frames, 48UL, 6UL, 2UL ) );
  fd_exec_wave_pool_t * pool = fd_exec_wave_pool_create(
      (fd_accdb_shmem_t *)mini->accdb_shmem_mem, mini->accdb_fd, mini->progcache->join->shmem, frames,
      mini->runtime->accdb, mini->runtime, workers );
  FD_TEST( pool );
  fd_exec_fission_set_mode( mode );
  fd_exec_fission_set_tuning( 0, 1 );

  ulong held_warm = 0UL, held_last = 0UL, refused = 0UL, unsupported = 0UL;
  for( ulong r=0UL; r<CLOSE_WARM+2UL; r++ ) {
    market_block( w, rng, &bh, 0UL, sha );
    if( r==CLOSE_WARM ) {
      /* Close( programdata, recipient, authority, program ) */
      fd_pubkey_t keys[ 4 ] = { auth->pub, pd_key, w->prog, fd_solana_bpf_loader_upgradeable_program_id };
      uint        close     = 5U;
      test_ix_t   ix[ 1 ]   = { { .prog_idx=3, .acct_cnt=4, .acct_idxs={ 1, 0, 0, 2 }, .data=(uchar const *)&close, .data_sz=4 } };
      build_signed_legacy_txn_multi( &w->txns[ 0 ], auth, 1U, 4U, keys, &bh, ix, 1U, sha );
    }

    fd_exec_fission_stats_t s0[ 1 ], s1[ 1 ];
    fd_exec_fission_get_stats( s0 );
    ulong idx = chain_block( mini, pool, w, parent, params->root_slot+1UL+r, seed, r );
    fd_exec_fission_get_stats( s1 );
    ulong h = s1->chain_held-s0->chain_held;
    refused += s1->contradicted-s0->contradicted;
    if( r<CLOSE_WARM       ) held_warm += h;
    if( r==CLOSE_WARM-1UL  ) held_last  = h;
    if( r>=CLOSE_WARM ) {
      /* What the runtime made of the block: the program is closed, and
         from there on nothing can call it */
      if( r==CLOSE_WARM ) FD_TEST( !ref_sums[ 0 ].res );
      ulong ok = 0UL, gone = 0UL;
      for( ulong t=( r==CLOSE_WARM ); t<CHAIN_BLK; t++ ) {
        fd_txn_t const *    txn  = TXN( &w->txns[ t ] );
        fd_pubkey_t const * keys = (fd_pubkey_t const *)( w->txns[ t ].payload+txn->acct_addr_off );
        int calls = 0;
        for( ulong i=0UL; i<txn->instr_cnt; i++ ) calls |= fd_pubkey_eq( &keys[ txn->instr[ i ].program_id ], &w->prog );
        if( !calls ) continue;
        ok   += (ulong)!ref_sums[ t ].res;
        gone += (ulong)( ref_sums[ t ].exec_err==FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_PROGRAM_ID );
      }
      FD_TEST( !ok && gone>CHAIN_BLK/2UL );
      unsupported += gone;
      FD_TEST( !h ); /* and nothing was on a kept path */
    }
    fd_svm_mini_freeze( mini, idx );
    fd_svm_mini_advance_root( mini, idx );
    parent = idx;
  }
  FD_LOG_NOTICE(( "closed program, seed %lu, %u workers: %lu transactions on kept paths before, %lu of them in the last block; then %lu calls that the runtime refused, none on a kept path; %lu paths refused",
                  seed, workers, held_warm, held_last, unsupported, refused ));
  FD_TEST( held_last>CHAIN_BLK/8UL ); /* the chains were on kept paths when the program went */
  fd_exec_fission_set_mode( FD_EXEC_FISSION_OFF );
  fd_exec_fission_set_tuning( 1, 1 );
  fd_exec_wave_pool_destroy( pool );
  free( frames );
  fd_rng_delete( fd_rng_leave( rng ) );
}

/* A kind of transactions is tried in every block for as long as nobody
   has said what came of it: here there is neither a recorder nor a tile
   that could.  Blocks can go by much faster than a program is loaded. */
static void
test_admit_without_news( fd_sha512_t * sha ) {
  ulong  shm_sz = fd_ulong_align_up( fd_exec_fission_shm_footprint( 1UL ), fd_exec_fission_shm_align() );
  void * shm    = aligned_alloc( fd_exec_fission_shm_align(), shm_sz );
  void * mem    = aligned_alloc( fd_exec_fission_admit_align(), fd_ulong_align_up( fd_exec_fission_admit_footprint(), fd_exec_fission_admit_align() ) );
  FD_TEST( shm && mem && fd_exec_fission_shm_new( shm, 1UL ) );
  fd_exec_fission_admit_t * admit = fd_exec_fission_admit_new( mem, fd_exec_fission_shm_join( shm ) );

  test_kp_t   kp[ 1 ]; make_kp( kp, "admit", 0U, sha );
  fd_pubkey_t keys[ 3 ] = { kp->pub, {{0}}, {{0}} };
  memset( keys[ 1 ].uc, 0x51, 32UL );
  memset( keys[ 2 ].uc, 0x52, 32UL );
  uchar       aidx[ 1 ] = { 1U };
  fd_hash_t   bh[ 1 ] = {0};
  static fd_txn_p_t txn[ 1 ];
  build_signed_legacy_txn( txn, kp, 1U, 3U, keys, bh, 2U, 1U, aidx, aidx, 1U, sha );

  for( ulong slot=100UL; slot<300UL; slot++ ) {
    ulong class = 0UL;
    for( ulong i=0UL; i<8UL; i++ ) {
      FD_TEST( !class ); /* a block must have eight of them */
      class = fd_exec_fission_admit( admit, txn, slot );
    }
    FD_TEST( class>1UL );
    fd_exec_fission_admitted( admit, class, slot );
    FD_TEST( !fd_exec_fission_admit( admit, txn, slot ) ); /* one chain per block */
  }
  free( mem );
  free( shm );
}

/* One chain on a 4 KiB account.  Warm paths on a discarded fork, then
   check both what WaveState saw and all the bytes left after settle. */
static void
test_chain_chunks( fd_svm_mini_t * mini,
                   fd_sha512_t *   sha ) {
  /* Increment the last chunk, flip a bit in chunk 1 or transfer a
     lamport to the payer.  The first instruction word makes txns unique. */
  static mini_sbpf_asm_t a;
  short const payer = 96+4096+10240+8;
  short const op    = payer+88+10240+8+8+8;
  masm_emit( &a, FD_SBPF_OP_LDXDW,     2, 1, op, 0 );
  for( int i=0; i<2; i++ ) {
    short off = (short)(96+(i ? 64 : 4032));
    masm_emit( &a, FD_SBPF_OP_JNE_IMM, 2, 0, 5, (uint)i );
    masm_emit( &a, FD_SBPF_OP_LDXDW,   3, 1, off, 0 );
    masm_emit( &a, i ? FD_SBPF_OP_XOR64_IMM : FD_SBPF_OP_ADD64_IMM, 3, 0, 0, 1U );
    masm_emit( &a, FD_SBPF_OP_STXDW,   1, 3, off, 0 );
    masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0 );
    masm_emit( &a, FD_SBPF_OP_EXIT,    0, 0, 0, 0 );
  }
  masm_emit( &a, FD_SBPF_OP_LDXDW,     3, 1, 80, 0 );
  masm_emit( &a, FD_SBPF_OP_SUB64_IMM, 3, 0, 0, 1U );
  masm_emit( &a, FD_SBPF_OP_STXDW,     1, 3, 80, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     3, 1, payer+72, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 3, 0, 0, 1U );
  masm_emit( &a, FD_SBPF_OP_STXDW,     1, 3, payer+72, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );

  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  params->root_slot = 1000UL;
  params->slots_per_epoch = 4096UL;
  params->mock_validator_cnt = 2UL;
  ulong root = fd_svm_mini_reset( mini, params );
  fd_bank_t * bank = fd_svm_mini_bank( mini, root );
  fd_accdb_fork_id_t fk = bank->accdb_fork_id;
  fd_accdb_t * db = mini->runtime->accdb;
  fd_features_enable_cleaned_up( &bank->f.features );
  fd_hash_t bh = bank->f.poh;
  test_kp_t kp;
  make_kp( &kp, "chunks", 1U, sha );
  fd_pubkey_t keys[ 3 ] = { kp.pub, {{1}}, {{2}} };
  ulong elf_sz;
  uchar * elf = build_test_sbpf_elf( &a, &elf_sz );
  deploy_v3_prog( db, fk, bank, &keys[ 2 ], elf, elf_sz, 1UL );
  free( elf );
  uchar init[ 4096 ];
  for( ulong i=0UL; i<sizeof(init); i++ ) init[ i ] = (uchar)i;
  put_acct( db, fk, bank, keys, &fd_solana_system_program_id, 50000000UL, 0, NULL, 0UL );
  put_acct( db, fk, bank, &keys[ 1 ], &keys[ 2 ], 50000000UL, 0, init, sizeof(init) );

  fd_nonce_state_versions_t state = { .version = FD_NONCE_VERSION_CURRENT, .kind = FD_NONCE_STATE_INITIALIZED,
                                      .authority = kp.pub, .durable_nonce = { .ul = { 123UL } }, .lamports_per_signature = 5000UL };
  uchar nonce[ FD_SYSTEM_PROGRAM_NONCE_DLEN ];
  ulong written;
  FD_TEST( !fd_nonce_state_versions_encode( &state, nonce, sizeof(nonce), &written ) && written==sizeof(nonce) );
  fd_pubkey_t nonces[ 32 ];
  for( ulong t=0UL; t<32UL; t++ ) {
    nonces[ t ] = (fd_pubkey_t){ .ul = { 100UL+t } };
    put_acct( db, fk, bank, &nonces[ t ], &fd_solana_system_program_id, 50000000UL, 0, nonce, sizeof(nonce) );
  }

  void * frames = aligned_alloc( fd_bpf_frames_shmem_align(), fd_bpf_frames_shmem_footprint( 48UL, 6UL, 2UL ) );
  FD_TEST( frames && fd_bpf_frames_shmem_new( frames, 48UL, 6UL, 2UL ) );
  fd_exec_wave_pool_t * pool = fd_exec_wave_pool_create(
      (fd_accdb_shmem_t *)mini->accdb_shmem_mem, mini->accdb_fd, mini->progcache->join->shmem, frames, db, mini->runtime, 1U );
  FD_TEST( pool );
  fd_exec_fission_set_mode( FD_EXEC_FISSION_VERIFY );
  fd_exec_fission_set_tuning( 0, 1 );
  fission_t * f = fission_acquire( pool );
  FD_TEST( f && f->lib.path_run_write && f->lib.path_run );
  void * mem = aligned_alloc( fd_wavestate_align(), fd_wavestate_footprint( 4096UL, 256UL, 8UL ) );
  FD_TEST( mem );
  static fd_txn_p_t tx[ 32 ];
  enum { COLD, SINGLE, FLIP, WARM_TRANSFER, TRANSFER, NONCE, DIRECT };
  for( int round=COLD; round<=DIRECT; round++ ) {
    for( ulong t=0UL; t<32UL; t++ ) {
      ulong arg[ 2 ] = { 256UL*t, 0UL };
      if( round==COLD ) arg[ 1 ] = !!t; /* only the runtime writes chunk 63 */
      if( round==FLIP ) arg[ 1 ] = t&1UL;
      if( round==WARM_TRANSFER || round==TRANSFER ) arg[ 1 ] = 2UL;
      if( round==NONCE ) {
        fd_pubkey_t nk[] = { kp.pub, keys[ 1 ], nonces[ t ], keys[ 2 ], fd_solana_system_program_id, fd_sysvar_recent_block_hashes_id };
        uint advance = FD_SYSTEM_PROGRAM_INSTR_ADVANCE_NONCE_ACCOUNT;
        test_ix_t ix[] = { { 4, 3, {2,5,0}, (uchar const *)&advance, 4 },
                           { 3, 2, {1,0}, (uchar const *)arg, sizeof(arg) } };
        build_signed_legacy_txn_multi( &tx[ t ], &kp, 3U, 6U, nk, &state.durable_nonce, ix, 2U, sha );
      } else build_signed_legacy_txn( &tx[ t ], &kp, 1U, 3U, keys, &bh, 2U, 2U, (uchar[]){1,0}, (uchar const *)arg, sizeof(arg), sha );
    }

    ulong idx = fd_svm_mini_attach_child( mini, root, 1001UL );
    bank = fd_svm_mini_bank( mini, idx );
    run_sequential_reference( mini->runtime, bank, tx, 32UL, ref_sums );
    uchar ref[ 4096 ], advanced[ sizeof(nonce) ];
    fd_acc_t acc = fd_accdb_read_one( db, bank->accdb_fork_id, keys[ 1 ].uc );
    FD_TEST( acc.data_len==sizeof(ref) );
    memcpy( ref, acc.data, sizeof(ref) );
    ulong state_lam = acc.lamports;
    fd_accdb_unread_one( db, &acc );
    if( round==NONCE ) {
      acc = fd_accdb_read_one( db, bank->accdb_fork_id, nonces[ 0 ].uc );
      FD_TEST( acc.data_len==sizeof(nonce) && memcmp( acc.data, nonce, sizeof(nonce) ) );
      memcpy( advanced, acc.data, sizeof(nonce) );
      fd_accdb_unread_one( db, &acc );
    }
    ulong payer_lam = fd_accdb_lamports( db, bank->accdb_fork_id, kp.pub.uc );
    fd_svm_mini_cancel_fork( mini, idx );

    idx = fd_svm_mini_attach_child( mini, root, 1001UL );
    bank = fd_svm_mini_bank( mini, idx );
    fd_accdb_t * worker = fd_exec_wave_pool_worker_runtime( pool, 0U )->accdb;
    fd_wavestate_t * ws = fd_wavestate_join( fd_wavestate_new( mem, 4096UL, 256UL, 8UL, 12345UL ) );
    FD_TEST( ws );
    fd_wavestate_attach( db, ws );
    if( worker!=db ) fd_wavestate_attach( worker, ws );
    fd_wavestate_follow( db, bank->accdb_fork_id, fk );
    uint id = fd_wavestate_make( ws, keys[ 1 ].uc, fd_wavestate_metrics( db ) );
    fd_wavestate_fill( db, id );
    if( round==DIRECT ) f->lib.path_run_write = NULL; /* last round, simulate an older library */
    fd_exec_fission_stats_t before, after;
    fd_exec_fission_get_stats( &before );
    FD_TEST( fd_exec_wave_execute_block( pool, bank, tx, 32UL, sums, NULL ) );
    fd_exec_fission_get_stats( &after );
    ulong held = after.chain_held-before.chain_held;
    ulong dirty = fd_wavestate_rec( ws, id )->last_dirty_chunks;
    static char const * const label[] = { "cold", "single", "flip", "warm transfer", "transfer", "nonce", "direct" };
    FD_LOG_NOTICE(( "chunk case %s held %lu full %lu nonce %lu dirty %#lx",
                    label[ round ], held, after.chain_full-before.chain_full, after.chain_nonce-before.chain_nonce, dirty ));
    FD_TEST( held && held+after.chain_full-before.chain_full==32UL );
    if( round==COLD ) FD_TEST( held<32UL && dirty==((1UL<<63)|2UL) );
    if( round==SINGLE ) FD_TEST( held==32UL && dirty==(1UL<<63) );
    if( round==FLIP ) { /* Sixteen flips leave no diff at offset 64. */
      FD_TEST( !memcmp( ref+64, init+64, 64UL ) );
      FD_TEST( held==32UL && dirty==(1UL<<63) );
    }
    if( round==TRANSFER ) {
      FD_TEST( held==32UL && state_lam==50000000UL-32UL && !dirty && !memcmp( ref, init, sizeof(init) ) );
      chain_acct_t const * r = chain_acct_query( f, &keys[ 1 ], NULL );
      FD_TEST( r && r->dirty && !r->chunks );
    }
    if( round==DIRECT ) FD_TEST( held==32UL && dirty==(1UL<<63) );
    fd_wavestate_settle( db, bank->accdb_fork_id );
    if( worker!=db ) fd_wavestate_attach( worker, NULL );
    fd_wavestate_attach( db, NULL );
    acc = fd_accdb_read_one( db, bank->accdb_fork_id, keys[ 1 ].uc );
    FD_TEST( acc.lamports==state_lam && acc.data_len==sizeof(ref) && !memcmp( acc.data, ref, sizeof(ref) ) );
    fd_accdb_unread_one( db, &acc );
    if( round==NONCE ) {
      FD_TEST( after.chain_nonce>before.chain_nonce );
      for( ulong t=0UL; t<32UL; t++ ) {
        acc = fd_accdb_read_one( db, bank->accdb_fork_id, nonces[ t ].uc );
        FD_TEST( acc.data_len==sizeof(advanced) && !memcmp( acc.data, advanced, sizeof(advanced) ) );
        fd_accdb_unread_one( db, &acc );
      }
    }
    FD_TEST( fd_accdb_lamports( db, bank->accdb_fork_id, kp.pub.uc )==payer_lam );
    for( ulong t=0UL; t<32UL; t++ ) FD_TEST( !sums[ t ].res && sums[ t ].cu_used==ref_sums[ t ].cu_used );
    fd_svm_mini_cancel_fork( mini, idx );
  }
  free( mem );
  fd_exec_wave_pool_destroy( pool );
  free( frames );
  fd_exec_fission_set_mode( FD_EXEC_FISSION_OFF );
  fd_exec_fission_set_tuning( 1, 1 );
}

int
main( int     argc,
      char ** argv ) {
  struct rlimit rl;
  if( getrlimit( RLIMIT_NOFILE, &rl )==0 && rl.rlim_cur<262144UL ) {
    rl.rlim_cur = rl.rlim_max<262144UL ? rl.rlim_max : 262144UL;
    (void)setrlimit( RLIMIT_NOFILE, &rl );
  }
  fd_svm_mini_limits_t limits[ 1 ];
  fd_svm_mini_limits_default( limits );
  limits->accdb_joiner_cnt = 12UL;
  limits->max_accounts     = 65536UL;
  limits->max_txn_per_slot = 1024UL;
  fd_svm_mini_t * mini = fd_svm_test_boot( &argc, &argv, limits );

  fd_sha512_t _sha[ 1 ];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );
  test_admit_without_news( sha );

  char const * sim_lib = getenv( "EMBERDANCER_SIM_LIB" );
  if( FD_UNLIKELY( fd_vm_trjitt_init_from_env() || ( !fd_vm_trjitt_lib_handle() && !( sim_lib && *sim_lib ) ) ) ) {
    FD_LOG_WARNING(( "skip: no JIT library (EMBERDANCER_TRJITT_LIB)" ));
    fd_svm_test_halt( mini );
    return 77; /* skipped, see contrib/test/run_unit_tests.sh */
  }
  fd_exec_fission_set_tuning( 1, 1 );

  if( getenv( "EMBERDANCER_ZK_EXECWIT_DIR" ) ) {
    fd_zk_execwit_local();
    test_block( mini, sha, 1UL,  0UL, 0, 1, 1U, FD_EXEC_FISSION_ON,     1 );
    test_block( mini, sha, 2UL, 10UL, 0, 1, 4U, FD_EXEC_FISSION_VERIFY, 1 );
    FD_LOG_NOTICE(( "pass: fission witnesses" ));
    fd_svm_test_halt( mini );
    return 0;
  }

  test_chain_chunks( mini, sha );
  test_chain_program_closed( mini, sha, 1UL, 1U, FD_EXEC_FISSION_ON     );
  test_chain_program_closed( mini, sha, 2UL, 4U, FD_EXEC_FISSION_ON     );
  test_chain_program_closed( mini, sha, 3UL, 4U, FD_EXEC_FISSION_VERIFY );

  ulong seed = 0UL;
  for( ulong r=0UL; r<2UL; r++ ) for( uint workers=1U; workers<=4U; workers+=3U ) {
    ulong chain_seed = 10UL*r+workers;
    test_chains( mini, sha, chain_seed,     0UL, workers, FD_EXEC_FISSION_ON     );
    test_chains( mini, sha, chain_seed+1UL, 5UL, workers, FD_EXEC_FISSION_ON     );
    test_chains( mini, sha, chain_seed+2UL, 5UL, workers, FD_EXEC_FISSION_VERIFY );
  }
  for( ulong r=0UL; r<3UL; r++ ) for( uint workers=1U; workers<=4U; workers+=3U ) {
    test_block( mini, sha, ++seed,  0UL, 0, 1, workers, FD_EXEC_FISSION_ON,     1 );
    test_block( mini, sha, ++seed, 10UL, 0, 1, workers, FD_EXEC_FISSION_ON,     1 );
    test_block( mini, sha, ++seed, 30UL, 0, 1, workers, FD_EXEC_FISSION_VERIFY, 1 );
    /* A payer without funds: the transaction does nothing, or, before
       that was allowed, makes the block invalid */
    test_block( mini, sha, ++seed, 10UL, 1, 1, workers, FD_EXEC_FISSION_ON,     1 );
    test_block( mini, sha, ++seed, 10UL, 1, 0, workers, FD_EXEC_FISSION_ON,     0 );
  }

  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( mini );
  return 0;
}
