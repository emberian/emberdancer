#define _GNU_SOURCE
#include "fd_exec_fission.h"
#include "fd_exec_conveyor.h"
#include "../vm/fd_vm_trjitt.h"
#include "../features/fd_features.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/lthash/fd_lthash.h"
#include "test_exec_spec_util.h"

#include <sys/resource.h>

/* Blocks of trades on one pool, with everything mixed in that must not
   take a recorded path, executed by the fission engine and compared with
   sequential execution: every result, the account hash, and every count
   and sum in the bank.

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
    fd_svm_mini_cancel_fork( mini, idx );
  }
  fd_exec_fission_set_mode( FD_EXEC_FISSION_OFF );
  fd_exec_wave_pool_destroy( pool );
  free( frames );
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

  char const * sim_lib = getenv( "EMBERDANCER_SIM_LIB" );
  if( FD_UNLIKELY( fd_vm_trjitt_init_from_env() || ( !fd_vm_trjitt_lib_handle() && !( sim_lib && *sim_lib ) ) ) ) {
    FD_LOG_WARNING(( "skip: no JIT library (EMBERDANCER_TRJITT_LIB)" ));
    fd_svm_test_halt( mini );
    return 0;
  }
  fd_exec_fission_set_tuning( 1, 1 );

  fd_sha512_t _sha[ 1 ];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );
  ulong seed = 0UL;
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
