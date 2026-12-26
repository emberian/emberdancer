#include "fd_system_program.h"
#include "../fd_exec_payer.h"
#include "../fd_system_ids.h"
#include "../tests/fd_svm_mini.h"
#include "../../../disco/fd_txn_p.h"

/* Stop at the age check.  Account loading can fail after this point,
   leaving a fees-only transaction that never executes instruction 0. */
static void
test_nonce_read( fd_bank_t * bank ) {
  static fd_txn_out_t out;
  fd_txn_p_t packet = {0};
  fd_txn_in_t in = { .txn = &packet };
  fd_txn_t * txn = TXN( &packet );
  txn->signature_cnt         = 1U;
  txn->acct_addr_cnt         = 4U;
  txn->readonly_unsigned_cnt = 2U;
  txn->recent_blockhash_off  = 128U;
  txn->instr_cnt             = 1U;
  txn->instr[0] = (fd_txn_instr_t){ .program_id=3U, .acct_cnt=3U, .acct_off=160U, .data_sz=4U, .data_off=163U };
  out.accounts.cnt = 4UL;
  out.accounts.keys[0].uc[0] = 11U;
  out.accounts.keys[1].uc[0] = 22U;
  out.accounts.keys[2] = fd_sysvar_recent_block_hashes_id;
  out.accounts.keys[3] = fd_solana_system_program_id;
  memcpy( packet.payload, out.accounts.keys, 4UL*sizeof(fd_pubkey_t) );
  memcpy( packet.payload+160UL, (uchar[]){ 1U, 2U, 0U }, 3UL );
  FD_STORE( uint, packet.payload+163UL, FD_SYSTEM_PROGRAM_INSTR_ADVANCE_NONCE_ACCOUNT );

  fd_nonce_state_versions_t state = {
    .version       = FD_NONCE_VERSION_CURRENT,
    .kind          = FD_NONCE_STATE_INITIALIZED,
    .authority     = out.accounts.keys[0],
    .durable_nonce = { .ul = { 123UL } }
  };
  uchar data[ FD_SYSTEM_PROGRAM_NONCE_DLEN ];
  ulong written;
  FD_TEST( !fd_nonce_state_versions_encode( &state, data, sizeof(data), &written ) );
  fd_acc_t payer = { .lamports=100000UL };
  fd_acc_t nonce = { .lamports=100000UL, .data=data, .data_len=written, .prior_data_len=written };
  memcpy( nonce.owner, fd_solana_system_program_id.uc, 32UL );
  out.accounts.account[0] = &payer;
  out.accounts.account[1] = &nonce;
  fd_exec_payer_t tracker;
  fd_exec_payer_begin( &tracker, 0 );
  fd_exec_payer_watch( &payer );
  for( int valid=0; valid<=1; valid++ ) {
    fd_exec_payer_track_init( &tracker, out.accounts.cnt, out.accounts.account );
    memcpy( packet.payload+txn->recent_blockhash_off, &state.durable_nonce, sizeof(fd_hash_t) );
    if( !valid ) packet.payload[ txn->recent_blockhash_off ] ^= 1U;
    int err = fd_check_transaction_age( bank, &in, &out );
    FD_TEST( err==(valid ? FD_RUNTIME_EXECUTE_SUCCESS : FD_RUNTIME_TXN_ERR_BLOCKHASH_FAIL_WRONG_NONCE) );
    FD_TEST( tracker.track[1].read_chunks==~0UL );
    FD_TEST( !tracker.track[0].read_chunks );
  }
  FD_TEST( out.accounts.nonce_idx_in_txn==1U && out.accounts.nonce_rollback_data_len==written );

  /* Even a failed decode depends on the account data. */
  fd_exec_payer_track_init( &tracker, out.accounts.cnt, out.accounts.account );
  nonce.data_len = written-1UL;
  FD_TEST( fd_check_transaction_age( bank, &in, &out )==FD_RUNTIME_TXN_ERR_BLOCKHASH_FAIL_ADVANCE_NONCE_INSTR );
  FD_TEST( tracker.track[1].read_chunks==~0UL );
  fd_exec_payer_end();
}

int
main( int argc, char ** argv ) {
  fd_svm_mini_limits_t limits[1];
  fd_svm_mini_limits_default( limits );
  fd_svm_mini_t * mini = fd_svm_test_boot( &argc, &argv, limits );
  fd_svm_mini_params_t params[1];
  fd_svm_mini_params_default( params );
  ulong root = fd_svm_mini_reset( mini, params );
  test_nonce_read( fd_svm_mini_bank( mini, root ) );
  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( mini );
  return 0;
}
