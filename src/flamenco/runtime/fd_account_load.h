#ifndef HEADER_fd_src_flamenco_runtime_fd_account_load_h
#define HEADER_fd_src_flamenco_runtime_fd_account_load_h

/* Private to transaction setup and pre-execution checks. */

#include "fd_runtime.h"
#include "fd_system_ids.h"

/* Apply the message and reserved-key rules before program demotion.
   https://github.com/anza-xyz/solana-sdk/blob/message%40v6.0.0/message/src/sanitized.rs#L35-L36 */
static inline int
account_writable_candidate( fd_txn_t const *    txn,
                            fd_pubkey_t const * key,
                            ushort              idx ) {
  return fd_txn_is_writable( txn, idx ) &&
         !fd_pubkey_is_active_reserved_key( key ) &&
         !fd_pubkey_is_pending_reserved_key( key );
}

/* With find metadata, also compute the preflight lower bound.  No
   programdata, lookup-table or per-account overhead is in this sum.
   The instructions sysvar is synthesized, except that index zero is
   always treated as the payer.  The loader can be the last key, so
   program demotion must follow the walk. */
static inline ulong
fd_account_load_flags( fd_txn_t const *         txn,
                       fd_pubkey_t const *      keys,
                       ulong                    cnt,
                       uchar *                  writable,
                       fd_accdb_found_t const * found,
                       fd_acc_t * const *       staged,
                       ushort *                 instructions_idx ) {
  ulong loaded = 0UL;
  int   loader = 0;
  ulong loader0 = FD_LOAD( ulong, fd_solana_bpf_loader_upgradeable_program_id.uc );
  ulong sysvar0 = FD_LOAD( ulong, fd_sysvar_instructions_id.uc );
  ulong k      = 0UL;
  for( ushort i=0U; i<cnt; i++ ) {
    fd_pubkey_t const * key = keys+i;
    writable[i] = (uchar)account_writable_candidate( txn, key, i );
    ulong w0 = FD_LOAD( ulong, key->uc );
    if( FD_UNLIKELY( w0==loader0 ) ) loader |= fd_pubkey_eq( key, &fd_solana_bpf_loader_upgradeable_program_id );
    if( found ) {
      /* found is packed in transaction order, omitting overrides. */
      fd_acc_t const * a = staged ? staged[i] : NULL;
      ulong len = a ? ( a->prior_lamports ? a->prior_data_len : 0UL ) : found[k++].data_len;
      if( FD_UNLIKELY( w0==sysvar0 && i && fd_pubkey_eq( key, &fd_sysvar_instructions_id ) ) ) *instructions_idx = i;
      else loaded += len;
    }
  }
  if( FD_LIKELY( !loader ) ) {
    for( ushort i=0U; i<txn->instr_cnt; i++ ) {
      ushort idx = txn->instr[i].program_id;
      if( FD_LIKELY( idx<cnt ) ) writable[idx] = 0U;
    }
  }
  return loaded;
}

/* Each entry charges the ordinary accounts preceding idx, then leaves
   account idx to the ordered loader.  The last idx is the account
   count.  An empty plan selects the per-account path.  This lives only
   from acquisition through fee validation, never across transactions. */
struct fd_account_load_plan {
  ulong  seen [ 64 ]; /* duplicate-check filter, for declared programdata */
  ulong  bytes[ MAX_TX_ACCOUNT_LOCKS+1UL ];
  ushort idx  [ MAX_TX_ACCOUNT_LOCKS+1UL ];
  ushort cnt;
};
typedef struct fd_account_load_plan fd_account_load_plan_t;

FD_PROTOTYPES_BEGIN

int
fd_executor_setup_accounts_plan( fd_runtime_t *           runtime,
                                 fd_bank_t *              bank,
                                 fd_txn_in_t const *      txn_in,
                                 fd_txn_out_t *           txn_out,
                                 fd_account_load_plan_t * plan );

int
fd_executor_load_accounts_plan( fd_bank_t *                    bank,
                                fd_txn_in_t const *            txn_in,
                                fd_txn_out_t *                 txn_out,
                                fd_account_load_plan_t const * plan );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_account_load_h */
