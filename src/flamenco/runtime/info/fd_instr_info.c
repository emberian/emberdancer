#include "fd_instr_info.h"
#include "../fd_runtime.h"
#include "../fd_runtime_helpers.h"
#include "../../../disco/fd_txn_p.h"
#include "../../../util/bits/fd_uwide.h"

void
fd_instr_info_init_from_txn_instr( fd_instr_info_t *      instr,
                                   fd_txn_in_t const *    txn_in,
                                   fd_txn_out_t *         txn_out,
                                   fd_txn_instr_t const * txn_instr ) {

  fd_txn_t const * txn_descriptor = TXN( txn_in->txn );
  uchar *          instr_acc_idxs = (uchar *)txn_in->txn->payload + txn_instr->acct_off;

  /* Set the stack height to 1 (since this is a top-level instruction) */
  instr->stack_height = 1;

  /* Set the program id */
  instr->program_id = txn_instr->program_id;
  instr->acct_cnt   = txn_instr->acct_cnt;
  if( FD_UNLIKELY( instr->acct_cnt > FD_TXN_INSTR_ACCT_MAX ) ) {
    FD_LOG_CRIT(( "invariant violation: Instruction has too many accounts: %d > %lu", instr->acct_cnt, FD_TXN_INSTR_ACCT_MAX ));
  }
  instr->data_sz  = txn_instr->data_sz;
  memcpy( instr->data, txn_in->txn->payload+txn_instr->data_off, instr->data_sz );

  uchar acc_idx_seen[ FD_TXN_ACCT_ADDR_MAX ] = {0};

  for( ushort i=0; i<instr->acct_cnt; i++ ) {
    ushort acc_idx = instr_acc_idxs[i];

    fd_instr_info_setup_instr_account( instr,
                                       acc_idx_seen,
                                       acc_idx,
                                       acc_idx,
                                       i,
                                       txn_out->accounts.is_writable[ acc_idx ],
                                       (uchar)fd_txn_is_signer( txn_descriptor, instr_acc_idxs[i] ) );

  }
}

int
fd_instr_info_sum_account_lamports( fd_instr_info_t const * instr,
                                    fd_txn_out_t *          txn_out,
                                    ulong *                 total_lamports_h,
                                    ulong *                 total_lamports_l ) {
  /* At most FD_TXN_INSTR_ACCT_MAX times ULONG_MAX: no overflow */
  ulong h = 0UL;
  ulong l = 0UL;
  for( ulong i=0UL; i<instr->acct_cnt; i++ ) {
    fd_acc_t const * acc = txn_out->accounts.account[ instr->accounts[ i ].index_in_transaction ];
    ulong            add = fd_ulong_if( !instr->is_duplicate[ i ], acc->lamports, 0UL );
    l += add;
    h += (ulong)( l<add );
  }
  *total_lamports_h = h;
  *total_lamports_l = l;

  return FD_EXECUTOR_INSTR_SUCCESS;
}
