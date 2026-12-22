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

#define DUP_TXN_CNT (48UL)
#define DUP_BLK_CNT (72UL)
#define DUP_WORKERS (4U)

/* A System transfer of lamports from payer to dst. */
static void
build_transfer( fd_txn_p_t *        out,
                test_kp_t const *   payer,
                fd_pubkey_t const * dst,
                fd_hash_t const *   blockhash,
                ulong               lamports,
                fd_sha512_t *       sha ) {
  fd_pubkey_t keys[ 3 ] = { payer->pub, *dst, fd_solana_system_program_id };
  uchar       aidx[ 2 ] = { 0U, 1U };
  uchar       data[ 12 ];
  uint        tag = 2U; /* Transfer */
  memcpy( data,   &tag,      4UL );
  memcpy( data+4, &lamports, 8UL );
  build_signed_legacy_txn( out, payer, 1U, 3U, keys, blockhash, 2U, 2U, aidx, data, (ushort)sizeof(data), sha );
}

static fd_exec_wave_pool_t *
dup_pool_new( fd_svm_mini_t * mini,
              void **         out_frames ) {
  void * frames = aligned_alloc( fd_bpf_frames_shmem_align(), fd_bpf_frames_shmem_footprint( 48UL, 6UL, 2UL ) );
  FD_TEST( frames && fd_bpf_frames_shmem_new( frames, 48UL, 6UL, 2UL ) );
  *out_frames = frames;
  fd_exec_wave_pool_t * pool = fd_exec_wave_pool_create(
      (fd_accdb_shmem_t *)mini->accdb_shmem_mem, mini->accdb_fd, mini->progcache->join->shmem, frames,
      mini->runtime->accdb, mini->runtime, DUP_WORKERS );
  FD_TEST( pool );
  return pool;
}

/* Transactions that were already processed, in the same block and in an
   ancestor.  With hot set they all pay into one account, which sends the
   block to the conveyor, forced to run ahead speculatively. */
static void
test_duplicates( fd_svm_mini_t * mini,
                 fd_sha512_t *   sha,
                 ulong           root_slot,
                 int             hot ) {
  if( hot ) FD_TEST( !setenv( "EMBERDANCER_SPEC_REVERT", "1", 1 ) );
  mini->runtime->status_cache = mini->txncache;

  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  params->root_slot = root_slot;
  params->slots_per_epoch = 4096UL; /* one epoch, so that every block has a leader */
  ulong              root_idx  = fd_svm_mini_reset( mini, params );
  fd_bank_t *        root_bank = fd_svm_mini_bank( mini, root_idx );
  fd_accdb_fork_id_t root_fk   = fd_svm_mini_fork_id( mini, root_idx );
  fd_accdb_t *       accdb     = mini->runtime->accdb;
  fd_features_enable_cleaned_up( &root_bank->f.features );

  static fd_txn_p_t txns[ DUP_TXN_CNT ];
  fd_hash_t bh = root_bank->f.poh;
  test_kp_t hot_kp;
  make_kp( &hot_kp, "dup-hot", 0U, sha );
  put_acct( accdb, root_fk, root_bank, &hot_kp.pub, &fd_solana_system_program_id, 1000000000UL, 0, NULL, 0UL );
  for( ulong t=0UL; t<DUP_TXN_CNT; t++ ) {
    test_kp_t payer, dst;
    make_kp( &payer, "dup-payer", (uint)t, sha );
    make_kp( &dst,   "dup-dst",   (uint)t, sha );
    put_acct( accdb, root_fk, root_bank, &payer.pub, &fd_solana_system_program_id, 10000000000UL, 0, NULL, 0UL );
    /* Every fifth asks for more than there is: it fails, pays its fee
       and is as much processed as the others. */
    build_transfer( &txns[ t ], &payer, hot ? &hot_kp.pub : &dst.pub, &bh, t%5UL==4UL ? 20000000000UL : 5000000UL+t, sha );
  }

  /* The block has every transaction once, and after it 24 copies.  Copy
     k is of transaction 2k: right behind it for even k, near the end of
     the block for odd k.  Every third has another signature on the same
     message. */
  static fd_txn_p_t blk   [ DUP_BLK_CNT ];
  static uchar      is_dup[ DUP_BLK_CNT ];
  ulong n = 0UL;
  for( ulong t=0UL; t<DUP_TXN_CNT; t++ ) {
    is_dup[ n ] = 0; blk[ n++ ] = txns[ t ];
    if( t%4UL==0UL ) { is_dup[ n ] = 1; blk[ n++ ] = txns[ t ]; }
  }
  for( ulong t=2UL; t<DUP_TXN_CNT; t+=4UL ) { is_dup[ n ] = 1; blk[ n++ ] = txns[ t ]; }
  FD_TEST( n==DUP_BLK_CNT );
  ulong copy_cnt = 0UL;
  for( ulong i=0UL; i<n; i++ ) {
    if( is_dup[ i ] && !( copy_cnt++%3UL ) ) blk[ i ].payload[ TXN( &blk[ i ] )->signature_off+5UL ] ^= 0x40U;
  }

  static fd_exec_wave_tx_summary_t ref_sums [ DUP_BLK_CNT ];
  static fd_exec_wave_tx_summary_t wave_sums[ DUP_BLK_CNT ];
  ulong       ref_idx  = fd_svm_mini_attach_child( mini, root_idx, root_slot+1UL );
  fd_bank_t * ref_bank = fd_svm_mini_bank( mini, ref_idx );
  run_sequential_reference( mini->runtime, ref_bank, blk, n, ref_sums );
  fd_lthash_value_t ref_lthash  = ref_bank->f.lthash;
  ulong             ref_fees    = ref_bank->f.execution_fees;
  ulong             ref_txn_cnt = ref_bank->f.txn_count;
  FD_TEST( ref_txn_cnt==DUP_TXN_CNT );
  ulong failed_cnt = 0UL;
  for( ulong i=0UL; i<n; i++ ) {
    if( is_dup[ i ] ) FD_TEST( !ref_sums[ i ].committable && ref_sums[ i ].res==FD_RUNTIME_TXN_ERR_ALREADY_PROCESSED );
    else              FD_TEST(  ref_sums[ i ].committable && ref_sums[ i ].res!=FD_RUNTIME_TXN_ERR_ALREADY_PROCESSED );
    failed_cnt += (ulong)( !is_dup[ i ] && ref_sums[ i ].res );
  }
  FD_TEST( failed_cnt==DUP_TXN_CNT/5UL );
  fd_svm_mini_cancel_fork( mini, ref_idx );

  void *                frames;
  fd_exec_wave_pool_t * pool = dup_pool_new( mini, &frames );
  fd_exec_wave_stats_t  st[ 1 ];

  /* Copies in the same block.  Repeated, as a race would not show every
     time. */
  for( ulong r=0UL; r<8UL; r++ ) {
    ulong       idx  = fd_svm_mini_attach_child( mini, root_idx, root_slot+1UL );
    fd_bank_t * bank = fd_svm_mini_bank( mini, idx );
    FD_TEST( !fd_exec_wave_execute_block( pool, bank, blk, n, wave_sums, st ) );
    FD_TEST( st->used_block_engine==hot );
    for( ulong i=0UL; i<n; i++ ) {
      if( FD_UNLIKELY( wave_sums[ i ].res!=ref_sums[ i ].res || wave_sums[ i ].committable!=ref_sums[ i ].committable ) ) {
        FD_LOG_ERR(( "round %lu transaction %lu (copy %d): res %d committable %d, sequentially %d %d", r, i, (int)is_dup[ i ],
                     wave_sums[ i ].res, (int)wave_sums[ i ].committable, ref_sums[ i ].res, (int)ref_sums[ i ].committable ));
      }
    }
    FD_TEST( bank->f.txn_count==ref_txn_cnt && bank->f.execution_fees==ref_fees );
    FD_TEST( !memcmp( &ref_lthash, &bank->f.lthash, sizeof(fd_lthash_value_t) ) );
    fd_svm_mini_cancel_fork( mini, idx );
  }

  /* The parent block processes the first 32.  A child may not repeat
     any of them, a block on another fork may. */
  ulong parent_idx = fd_svm_mini_attach_child( mini, root_idx, root_slot+1UL );
  FD_TEST( fd_exec_wave_execute_block( pool, fd_svm_mini_bank( mini, parent_idx ), txns, 32UL, wave_sums, st )==1 );
  fd_svm_mini_freeze( mini, parent_idx );

  static fd_txn_p_t next[ 24UL ];
  for( ulong i=0UL; i<24UL; i++ ) next[ i ] = i%3UL==2UL ? txns[ i ] : txns[ 32UL + i/3UL*2UL + i%3UL ];
  ulong child_idx = fd_svm_mini_attach_child( mini, parent_idx, root_slot+2UL );
  FD_TEST( !fd_exec_wave_execute_block( pool, fd_svm_mini_bank( mini, child_idx ), next, 24UL, wave_sums, st ) );
  FD_TEST( st->used_block_engine==hot );
  for( ulong i=0UL; i<24UL; i++ ) {
    FD_TEST( wave_sums[ i ].committable==(uchar)( i%3UL!=2UL ) );
    FD_TEST( ( wave_sums[ i ].res==FD_RUNTIME_TXN_ERR_ALREADY_PROCESSED )==( i%3UL==2UL ) );
  }
  fd_svm_mini_cancel_fork( mini, child_idx );

  ulong other_idx = fd_svm_mini_attach_child( mini, root_idx, root_slot+3UL );
  FD_TEST( fd_exec_wave_execute_block( pool, fd_svm_mini_bank( mini, other_idx ), next, 24UL, wave_sums, st )==1 );
  fd_svm_mini_cancel_fork( mini, other_idx );
  fd_exec_wave_pool_destroy( pool );
  free( frames );

  /* It is the status cache that rejects them: without one, the same
     block goes through and pays the fees of the copies too. */
  mini->runtime->status_cache = NULL;
  pool = dup_pool_new( mini, &frames );
  ulong       idx  = fd_svm_mini_attach_child( mini, root_idx, root_slot+1UL );
  fd_bank_t * bank = fd_svm_mini_bank( mini, idx );
  FD_TEST( fd_exec_wave_execute_block( pool, bank, blk, n, wave_sums, st )==1 );
  FD_TEST( bank->f.txn_count==DUP_BLK_CNT );
  fd_exec_wave_pool_destroy( pool );
  free( frames );

  mini->runtime->status_cache = mini->txncache;
  if( hot ) FD_TEST( !unsetenv( "EMBERDANCER_SPEC_REVERT" ) );
  FD_LOG_INFO(( "%lu copies in a block of %lu and copies of an ancestor's transactions rejected (%s)", DUP_BLK_CNT-DUP_TXN_CNT, DUP_BLK_CNT, hot ? "conveyor" : "conflict DAG" ));
}

/* A block with one bad signature is rejected, wherever that signature
   is: any place in a set of eight, sets that span transactions, and the
   incomplete last set.  Versions of the block that differ in length
   move the end of the last set. */

#define SIG_TXN_CNT (99UL)

/* A transaction of signer_cnt signers without instructions */
static void
build_signers_txn( fd_txn_p_t *      out,
                   test_kp_t const * kp,
                   ulong             signer_cnt,
                   ulong             extra_acct_cnt,
                   fd_hash_t const * blockhash,
                   fd_sha512_t *     sha ) {
  uchar * p = out->payload;
  ulong   i = 0UL;
  p[ i++ ] = (uchar)signer_cnt;
  ulong sig_off = i; i += 64UL*signer_cnt;
  ulong msg_off = i;
  p[ i++ ] = (uchar)signer_cnt; p[ i++ ] = 0U; p[ i++ ] = 0U;
  p[ i++ ] = (uchar)( signer_cnt+extra_acct_cnt );
  for( ulong s=0UL; s<signer_cnt; s++ ) { memcpy( p+i, kp[ s ].pub.uc, 32UL ); i += 32UL; }
  for( ulong a=0UL; a<extra_acct_cnt; a++ ) { memset( p+i, (int)( 0x51UL+a ), 32UL ); i += 32UL; }
  memcpy( p+i, blockhash->uc, 32UL ); i += 32UL;
  p[ i++ ] = 0U; /* instructions */
  for( ulong s=0UL; s<signer_cnt; s++ ) fd_ed25519_sign( p+sig_off+64UL*s, p+msg_off, i-msg_off, kp[ s ].pub.uc, kp[ s ].priv, sha );
  out->payload_sz = (ushort)i;
  FD_TEST( fd_txn_parse( out->payload, i, TXN( out ), NULL ) );
}

static void
test_block_signatures( fd_svm_mini_t * mini,
                       fd_sha512_t *   sha ) {
  FD_TEST( !setenv( "EMBERDANCER_SIGVERIFY", "1", 1 ) );
  mini->runtime->status_cache = NULL;
  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  params->root_slot = 500UL;
  ulong              root_idx  = fd_svm_mini_reset( mini, params );
  fd_bank_t *        root_bank = fd_svm_mini_bank( mini, root_idx );
  fd_accdb_fork_id_t root_fk   = fd_svm_mini_fork_id( mini, root_idx );
  fd_accdb_t *       accdb     = mini->runtime->accdb;
  fd_features_enable_cleaned_up( &root_bank->f.features );

  static fd_txn_p_t txns[ SIG_TXN_CNT ];
  fd_hash_t bh      = root_bank->f.poh;
  ulong     sig_cnt = 0UL;
  for( ulong t=0UL; t<SIG_TXN_CNT; t++ ) {
    test_kp_t kp[ 9 ];
    ulong signers = t%7UL==3UL ? 9UL : 1UL+t%3UL; /* 9 is more than a set */
    for( ulong s=0UL; s<signers; s++ ) make_kp( &kp[ s ], "sig-signer", (uint)( 16UL*t+s ), sha );
    put_acct( accdb, root_fk, root_bank, &kp[ 0 ].pub, &fd_solana_system_program_id, 10000000000UL, 0, NULL, 0UL );
    build_signers_txn( &txns[ t ], kp, signers, t%5UL, &bh, sha );
    sig_cnt += signers;
  }

  static fd_exec_wave_tx_summary_t sums[ SIG_TXN_CNT ];
  fd_exec_wave_stats_t st[ 1 ];
  static uint const worker_cnts[ 2 ] = { 1U, 4U };
  ulong rejected = 0UL;
  for( ulong k=0UL; k<2UL; k++ ) {
    void * frames = aligned_alloc( fd_bpf_frames_shmem_align(), fd_bpf_frames_shmem_footprint( 48UL, 6UL, 2UL ) );
    FD_TEST( frames && fd_bpf_frames_shmem_new( frames, 48UL, 6UL, 2UL ) );
    fd_exec_wave_pool_t * pool = fd_exec_wave_pool_create(
        (fd_accdb_shmem_t *)mini->accdb_shmem_mem, mini->accdb_fd, mini->progcache->join->shmem, frames,
        accdb, mini->runtime, worker_cnts[ k ] );
    FD_TEST( pool );
    ulong       idx  = fd_svm_mini_attach_child( mini, root_idx, 501UL );
    fd_bank_t * bank = fd_svm_mini_bank( mini, idx );
    for( ulong n=SIG_TXN_CNT-8UL; n<=SIG_TXN_CNT; n++ ) {
      for( ulong t=0UL; t<n; t++ ) {
        fd_txn_t const * txn = TXN( &txns[ t ] );
        for( ulong s=0UL; s<txn->signature_cnt; s++ ) {
          /* R, S, the signer or the message, in turn */
          ulong off = 0UL;
          switch( ( n+t+s )&3UL ) {
          case 0UL: off = txn->signature_off +64UL*s+7UL;    break;
          case 1UL: off = txn->signature_off +64UL*s+40UL;   break;
          case 2UL: off = txn->acct_addr_off +32UL*s+3UL;    break;
          default:  off = txn->recent_blockhash_off+(s&31UL); break;
          }
          txns[ t ].payload[ off ] ^= 0x10U;
          FD_TEST( !fd_exec_wave_execute_block( pool, bank, txns, n, sums, st ) );
          FD_TEST( !st->sbpf_txn_cnt && !st->wave_cnt ); /* nothing ran */
          txns[ t ].payload[ off ] ^= 0x10U;
          rejected++;
        }
      }
    }
    fd_svm_mini_cancel_fork( mini, idx );
    for( ulong n=SIG_TXN_CNT-6UL; n<=SIG_TXN_CNT; n+=3UL ) {
      idx  = fd_svm_mini_attach_child( mini, root_idx, 501UL );
      bank = fd_svm_mini_bank( mini, idx );
      FD_TEST( fd_exec_wave_execute_block( pool, bank, txns, n, sums, st )==1 );
      FD_TEST( st->sigverify_enabled && st->sig_cnt && ( n<SIG_TXN_CNT || st->sig_cnt==sig_cnt ) );
      fd_svm_mini_cancel_fork( mini, idx );
    }
    fd_exec_wave_pool_destroy( pool );
    free( frames );
  }
  FD_TEST( !unsetenv( "EMBERDANCER_SIGVERIFY" ) );
  FD_LOG_NOTICE(( "%lu blocks with one bad signature rejected, up to %lu signatures", rejected, sig_cnt ));
}

/* Accounts of up to 300 KB, written in block after block: their hashes
   are taken from trees that the pool keeps.  Between blocks their data
   changes while their balance does not.  Before every other block the
   pool runs one that is dropped, so that the trees have seen states
   which never came to be.  The account hash has to be that of
   sequential execution, which hashes each account in full. */

#define LARGE_ACCT_CNT (6UL)
#define LARGE_SLOT_CNT (5UL)
#define LARGE_TXN_CNT  (40UL)

/* Changes a byte of each account but nothing else of it */
static void
large_change_data( fd_accdb_t *        accdb,
                   fd_bank_t *         bank,
                   fd_pubkey_t const * big,
                   ulong               salt ) {
  static uchar data[ 300000UL ];
  for( ulong a=0UL; a<LARGE_ACCT_CNT; a++ ) {
    fd_acc_t ro       = fd_accdb_read_one( accdb, bank->accdb_fork_id, big[ a ].uc );
    ulong    lamports = ro.lamports;
    ulong    sz       = ro.data_len;
    memcpy( data, ro.data, sz );
    fd_accdb_unread_one( accdb, &ro );
    data[ ( salt*7919UL+sz-1UL )%sz ]++;
    put_acct( accdb, bank->accdb_fork_id, bank, &big[ a ], &fd_solana_system_program_id, lamports, 0, data, sz );
  }
}

static void
test_large_accounts( fd_svm_mini_t * mini,
                     fd_sha512_t *   sha,
                     uint            worker_cnt ) {
  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  params->root_slot       = 400UL;
  params->slots_per_epoch = 4096UL; /* one epoch, so that every block has a leader */
  ulong              root_idx  = fd_svm_mini_reset( mini, params );
  fd_bank_t *        root_bank = fd_svm_mini_bank( mini, root_idx );
  fd_accdb_fork_id_t root_fk   = fd_svm_mini_fork_id( mini, root_idx );
  fd_accdb_t *       accdb     = mini->runtime->accdb;
  fd_features_enable_cleaned_up( &root_bank->f.features );
  root_bank->f.features.enable_tx_v1                         = 0UL;
  root_bank->f.features.increase_tx_v1_account_lock_limit_96 = 0UL;
  fd_hash_t bh = root_bank->f.poh;

  static ulong const szs[ LARGE_ACCT_CNT ] = { 200UL, 16383UL, 16384UL, 20000UL, 70001UL, 300000UL };
  static uchar data[ 300000UL ];
  fd_pubkey_t  big[ LARGE_ACCT_CNT ];
  for( ulong i=0UL; i<sizeof(data); i++ ) data[ i ] = (uchar)( i*7UL+(i>>9) );
  for( ulong a=0UL; a<LARGE_ACCT_CNT; a++ ) {
    ulong seed[ 2 ] = { 0xB16UL, a };
    fd_sha256_hash( seed, sizeof(seed), big[ a ].uc );
    put_acct( accdb, root_fk, root_bank, &big[ a ], &fd_solana_system_program_id, 10000000000UL, 0, data, szs[ a ] );
  }

  /* Block 2*s is the one of slot s, block 2*s+1 is dropped */
  ulong const  n    = 2UL*LARGE_SLOT_CNT*LARGE_TXN_CNT;
  fd_txn_p_t * txns = aligned_alloc( alignof(fd_txn_p_t), n*sizeof(fd_txn_p_t) );
  FD_TEST( txns );
  for( ulong t=0UL; t<n; t++ ) {
    test_kp_t   payer;
    fd_pubkey_t keys[ WIDE_ACCT_CNT ];
    make_kp( &payer, "large-payer", (uint)t, sha );
    put_acct( accdb, root_fk, root_bank, &payer.pub, &fd_solana_system_program_id, 10000000000UL, 0, NULL, 0UL );
    keys[ 0 ] = payer.pub;
    for( ulong a=1UL; a<WIDE_ACCT_CNT-1UL; a++ ) {
      ulong seed[ 3 ] = { 0xF1UL, t, a };
      fd_sha256_hash( seed, sizeof(seed), keys[ a ].uc );
    }
    /* Two of the accounts are left out of every block, not always the same */
    ulong pick = t%LARGE_TXN_CNT%( LARGE_ACCT_CNT-2UL );
    keys[ 1 ] = big[ ( pick+t/LARGE_TXN_CNT )%LARGE_ACCT_CNT ];
    keys[ WIDE_ACCT_CNT-1UL ] = fd_solana_system_program_id;
    build_wide_txn( &txns[ t ], &payer, keys, &bh, 1000UL+t, sha );
  }

  void * frames = aligned_alloc( fd_bpf_frames_shmem_align(), fd_bpf_frames_shmem_footprint( 48UL, 6UL, 2UL ) );
  FD_TEST( frames && fd_bpf_frames_shmem_new( frames, 48UL, 6UL, 2UL ) );
  fd_exec_wave_pool_t * pool = fd_exec_wave_pool_create(
      (fd_accdb_shmem_t *)mini->accdb_shmem_mem, mini->accdb_fd, mini->progcache->join->shmem, frames,
      accdb, mini->runtime, worker_cnt );
  FD_TEST( pool );

  static fd_exec_wave_tx_summary_t ref_sums[ LARGE_TXN_CNT ], sums[ LARGE_TXN_CNT ];
  fd_exec_wave_stats_t st[1];
  ulong tip = root_idx;
  for( ulong s=0UL; s<LARGE_SLOT_CNT; s++ ) {
    fd_txn_p_t const * blk = txns+2UL*s*LARGE_TXN_CNT;
    ulong              slot = 401UL+s;

    ulong       idx  = fd_svm_mini_attach_child( mini, tip, slot );
    fd_bank_t * bank = fd_svm_mini_bank( mini, idx );
    large_change_data( accdb, bank, big, s );
    run_sequential_reference( mini->runtime, bank, blk, LARGE_TXN_CNT, ref_sums );
    fd_lthash_value_t ref = bank->f.lthash;
    fd_svm_mini_cancel_fork( mini, idx );

    if( s&1UL ) {
      idx  = fd_svm_mini_attach_child( mini, tip, slot );
      bank = fd_svm_mini_bank( mini, idx );
      large_change_data( accdb, bank, big, 100UL+s );
      FD_TEST( fd_exec_wave_execute_block( pool, bank, blk+LARGE_TXN_CNT, LARGE_TXN_CNT, sums, st )==1 );
      fd_svm_mini_cancel_fork( mini, idx );
    }

    idx  = fd_svm_mini_attach_child( mini, tip, slot );
    bank = fd_svm_mini_bank( mini, idx );
    large_change_data( accdb, bank, big, s );
    FD_TEST( fd_exec_wave_execute_block( pool, bank, blk, LARGE_TXN_CNT, sums, st )==1 );
    for( ulong t=0UL; t<LARGE_TXN_CNT; t++ ) FD_TEST( !ref_sums[ t ].res && !sums[ t ].res );
    if( FD_UNLIKELY( memcmp( &ref, &bank->f.lthash, sizeof(fd_lthash_value_t) ) ) ) FD_LOG_ERR(( "slot %lu: account hash differs from sequential execution", slot ));
    fd_svm_mini_freeze( mini, idx );
    tip = idx;
  }

  fd_exec_wave_pool_destroy( pool );
  free( frames ); free( txns );
  FD_LOG_NOTICE(( "large accounts hashed as in sequential execution (%u workers)", worker_cnt ));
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
  test_wide_block( mini, sha );
  test_block_signatures( mini, sha );
  test_large_accounts( mini, sha, 1U );
  test_large_accounts( mini, sha, 4U );
  FD_LOG_NOTICE(( "copies of processed transactions" ));
  for( ulong r=0UL; r<8UL; r++ ) {
    test_duplicates( mini, sha, 200UL+10UL*r, 0 );
    test_duplicates( mini, sha, 300UL+10UL*r, 1 );
  }

  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( mini );
  return 0;
}
