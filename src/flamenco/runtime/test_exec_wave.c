#define _GNU_SOURCE
#include "fd_exec_wave.h"
#include "../features/fd_features.h"
#include "../../ballet/lthash/fd_lthash.h"
#include "test_exec_spec_util.h"

#include <sys/resource.h>

/* Tests of the block executor itself: blocks at the edge of what is
   legal, run through the pool and compared with sequential execution. */

#define WIDE_TXN_CNT  (450UL)
#define WIDE_ACCT_CNT (96UL)

/* A version 1 transaction with one signer that transfers lamports from
   keys[0] to keys[1] and names WIDE_ACCT_CNT accounts, the last being
   the System program.  All but that one are writable. */
static void
build_wide_txn( fd_txn_p_t *        out,
                test_kp_t const *   payer,
                fd_pubkey_t const * keys,
                fd_hash_t const *   blockhash,
                ulong               lamports,
                fd_sha512_t *       sha ) {
  uchar * p = out->payload;
  ulong   i = 0UL;
  p[ i++ ] = (uchar)( 0x80U|FD_TXN_V1 );
  p[ i++ ] = 1U; /* signers */
  p[ i++ ] = 0U; /* read-only signers */
  p[ i++ ] = 1U; /* read-only non-signers */
  uint mask = 12U; /* config values: compute unit limit, loaded data limit (both default to 0) */
  memcpy( p+i, &mask, 4UL ); i += 4UL;
  memcpy( p+i, blockhash->uc, 32UL ); i += 32UL;
  p[ i++ ] = 1U; /* instructions */
  p[ i++ ] = (uchar)WIDE_ACCT_CNT;
  memcpy( p+i, keys, 32UL*WIDE_ACCT_CNT ); i += 32UL*WIDE_ACCT_CNT;
  uint cu_limit = 10000U;
  memcpy( p+i, &cu_limit, 4UL ); i += 4UL;
  uint loaded_limit = 1U<<20;
  memcpy( p+i, &loaded_limit, 4UL ); i += 4UL;
  p[ i++ ] = (uchar)( WIDE_ACCT_CNT-1UL );
  p[ i++ ] = 2U;
  p[ i++ ] = 12U; p[ i++ ] = 0U;
  p[ i++ ] = 0U; p[ i++ ] = 1U;
  uint tag = 2U; /* Transfer */
  memcpy( p+i, &tag, 4UL ); i += 4UL;
  memcpy( p+i, &lamports, 8UL ); i += 8UL;
  fd_ed25519_sign( p+i, p, i, payer->pub.uc, payer->priv, sha ); i += 64UL;
  FD_TEST( i<=FD_TXN_MTU );
  out->payload_sz = (ushort)i;
  FD_TEST( fd_txn_parse( p, i, TXN( out ), NULL )>0UL );
}

/* 450 transactions of 96 accounts, no two alike except the System
   program: 42,751 distinct accounts in one block. */
static void
test_wide_block( fd_svm_mini_t * mini,
                 fd_sha512_t *   sha ) {
  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  params->root_slot = 100UL;
  ulong              root_idx  = fd_svm_mini_reset( mini, params );
  fd_bank_t *        root_bank = fd_svm_mini_bank( mini, root_idx );
  fd_accdb_fork_id_t root_fk   = fd_svm_mini_fork_id( mini, root_idx );
  fd_accdb_t *       accdb     = mini->runtime->accdb;
  fd_features_enable_cleaned_up( &root_bank->f.features );
  root_bank->f.features.enable_tx_v1                         = 0UL;
  root_bank->f.features.increase_tx_v1_account_lock_limit_96 = 0UL;

  fd_txn_p_t *  txns = aligned_alloc( alignof(fd_txn_p_t), WIDE_TXN_CNT*sizeof(fd_txn_p_t) );
  fd_pubkey_t * dst  = malloc( WIDE_TXN_CNT*sizeof(fd_pubkey_t) );
  FD_TEST( txns && dst );
  fd_hash_t bh = root_bank->f.poh;
  for( ulong t=0UL; t<WIDE_TXN_CNT; t++ ) {
    test_kp_t   payer;
    fd_pubkey_t keys[ WIDE_ACCT_CNT ];
    make_kp( &payer, "wide-payer", (uint)t, sha );
    put_acct( accdb, root_fk, root_bank, &payer.pub, &fd_solana_system_program_id, 10000000000UL, 0, NULL, 0UL );
    keys[ 0 ] = payer.pub;
    for( ulong a=1UL; a<WIDE_ACCT_CNT-1UL; a++ ) {
      ulong seed[ 2 ] = { t, a };
      fd_sha256_hash( seed, sizeof(seed), keys[ a ].uc );
    }
    keys[ WIDE_ACCT_CNT-1UL ] = fd_solana_system_program_id;
    dst[ t ] = keys[ 1 ];
    build_wide_txn( &txns[ t ], &payer, keys, &bh, 5000000UL+t, sha );
  }

  static fd_exec_wave_tx_summary_t ref_sums [ WIDE_TXN_CNT ];
  static fd_exec_wave_tx_summary_t wave_sums[ WIDE_TXN_CNT ];

  ulong       ref_idx  = fd_svm_mini_attach_child( mini, root_idx, 101UL );
  fd_bank_t * ref_bank = fd_svm_mini_bank( mini, ref_idx );
  run_sequential_reference( mini->runtime, ref_bank, txns, WIDE_TXN_CNT, ref_sums );
  fd_lthash_value_t ref_lthash = ref_bank->f.lthash;
  ulong             ref_fees   = ref_bank->f.execution_fees;
  fd_svm_mini_cancel_fork( mini, ref_idx );
  for( ulong t=0UL; t<WIDE_TXN_CNT; t++ ) {
    if( FD_UNLIKELY( ref_sums[ t ].res || !ref_sums[ t ].committable ) ) FD_LOG_ERR(( "transaction %lu is not valid: res %d", t, ref_sums[ t ].res ));
  }

  void * frames = aligned_alloc( fd_bpf_frames_shmem_align(), fd_bpf_frames_shmem_footprint( 48UL, 6UL, 2UL ) );
  FD_TEST( frames && fd_bpf_frames_shmem_new( frames, 48UL, 6UL, 2UL ) );
  ulong       wave_idx  = fd_svm_mini_attach_child( mini, root_idx, 101UL );
  fd_bank_t * wave_bank = fd_svm_mini_bank( mini, wave_idx );
  fd_exec_wave_pool_t * pool = fd_exec_wave_pool_create(
      (fd_accdb_shmem_t *)mini->accdb_shmem_mem, mini->accdb_fd, mini->progcache->join->shmem, frames,
      accdb, mini->runtime, 4U );
  FD_TEST( pool );
  fd_exec_wave_stats_t st[1];
  FD_TEST( fd_exec_wave_execute_block( pool, wave_bank, txns, WIDE_TXN_CNT, wave_sums, st )==1 );
  FD_TEST( st->wave_cnt==1UL && st->max_wave_width==WIDE_TXN_CNT ); /* nothing conflicts */
  for( ulong t=0UL; t<WIDE_TXN_CNT; t++ ) {
    FD_TEST( wave_sums[ t ].res==0 && wave_sums[ t ].cu_used==ref_sums[ t ].cu_used );
    fd_acc_t ro = fd_accdb_read_one( accdb, wave_bank->accdb_fork_id, dst[ t ].uc );
    FD_TEST( ro.lamports==5000000UL+t );
    fd_accdb_unread_one( accdb, &ro );
  }
  FD_TEST( !memcmp( &ref_lthash, &wave_bank->f.lthash, sizeof(fd_lthash_value_t) ) );
  FD_TEST( ref_fees==wave_bank->f.execution_fees );
  FD_LOG_NOTICE(( "%lu transactions of %lu accounts: same result as sequential execution (DAG built in %.2f ms)", WIDE_TXN_CNT, WIDE_ACCT_CNT, st->dag_ms ));

  /* A small block after a wide one, then the wide one again: the map
     shrinks and grows */
  fd_svm_mini_cancel_fork( mini, wave_idx );
  for( ulong k=0UL; k<2UL; k++ ) {
    ulong n = k ? WIDE_TXN_CNT : 3UL;
    wave_idx  = fd_svm_mini_attach_child( mini, root_idx, 101UL );
    wave_bank = fd_svm_mini_bank( mini, wave_idx );
    FD_TEST( fd_exec_wave_execute_block( pool, wave_bank, txns, n, wave_sums, st )==1 && st->wave_cnt==1UL );
    fd_svm_mini_cancel_fork( mini, wave_idx );
  }

  fd_exec_wave_pool_destroy( pool );
  free( frames ); free( dst ); free( txns );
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
  limits->accdb_joiner_cnt = 6UL;
  limits->max_accounts     = 65536UL;
  limits->max_txn_per_slot = 1024UL;
  fd_svm_mini_t * mini = fd_svm_test_boot( &argc, &argv, limits );

  fd_sha512_t _sha[ 1 ];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );
  test_wide_block( mini, sha );

  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( mini );
  return 0;
}
