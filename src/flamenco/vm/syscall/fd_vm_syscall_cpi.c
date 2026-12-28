#include "fd_vm_syscall.h"
#include "fd_vm_syscall_cpi_private.h"
#include "../../runtime/fd_borrowed_account.h"
#include "../../runtime/fd_system_ids.h"
#include "../../runtime/fd_executor.h"
#include "../../runtime/fd_emberdancer_cfg.h"
#include "../../runtime/fd_exec_conveyor.h"
#include "../../runtime/fd_exec_payer.h"
#include "../fd_vm_call.h"
#include "../../runtime/program/fd_bpf_loader_serialization.h"

static inline int
fd_vm_syscall_cpi_is_signer( fd_pubkey_t const * account,
                             fd_pubkey_t const * signers,
                             ulong               signers_cnt ) {
  ulong w0 = FD_LOAD( ulong, account->uc );
  for( ulong i=0UL; i<signers_cnt; i++ ) {
    if( FD_LOAD( ulong, signers[i].uc )==w0 && fd_pubkey_eq( account, &signers[i] ) ) return 1;
  }
  return 0;
}

/*
fd_vm_prepare_instruction populates instruction_accounts and instruction_accounts_cnt
with the instruction accounts ready for execution.

The majority of this logic is taken from
https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L332-L491,
and is not vm-specific, but a part of the runtime.
TODO: should we move this out of the CPI section?

The bulk of the logic is concerned with unifying the privileges for each duplicated account,
ensuring that each duplicate account referenced has the same privileges. It also performs some
privilege checks, for example ensuring the necessary signatures are present.

TODO: instruction calling convention: const parameters after non-const.

Assumptions:
- callee_instr and instr_ctx are valid.
- callee_instr->acct_cnt is at most FD_TXN_INSTR_ACCT_MAX.
- caller_map maps transaction indices to the first caller position or USHORT_MAX.
- instr_acct_keys contains keys only for missing transaction accounts.
- Account index_in_transaction values are USHORT_MAX for missing accounts
  or valid transaction indices below MAX_TX_ACCOUNT_LOCKS.
- Account index_in_caller values are USHORT_MAX for missing accounts
  or valid indices into the caller instruction.
- callee_instr->program_id is UCHAR_MAX if the program is not in the transaction.
- instruction_accounts has room for FD_TXN_INSTR_ACCT_MAX entries.

Parameters:
- callee_instr
- instr_ctx
- instruction_accounts
- instruction_accounts_cnt
- signers
- signers_cnt

Returns:
- instruction_accounts
- instruction_accounts_cnt
Populated with the instruction accounts with normalized permissions.
*/
int
fd_vm_prepare_instruction( fd_instr_info_t *        callee_instr,
                           fd_exec_instr_ctx_t *    instr_ctx,
                           ushort const             caller_map[ MAX_TX_ACCOUNT_LOCKS ],
                           fd_pubkey_t const *      callee_program_id_pubkey,
                           fd_pubkey_t const        instr_acct_keys[ FD_TXN_INSTR_ACCT_MAX ],
                           fd_instruction_account_t instruction_accounts[ FD_TXN_INSTR_ACCT_MAX ],
                           ulong *                  instruction_accounts_cnt,
                           fd_pubkey_t const *      signers,
                           ulong                    signers_cnt ) {

  /* De-duplicate the instruction accounts, using the same logic as Solana */
  ulong deduplicated_instruction_accounts_cnt = 0;
  fd_instruction_account_t deduplicated_instruction_accounts[ MAX_TX_ACCOUNT_LOCKS ];
  uchar dedup_idx[ MAX_TX_ACCOUNT_LOCKS ]; /* index_in_transaction -> deduplicated index, UCHAR_MAX if none */
  memset( dedup_idx, 0xff, sizeof(dedup_idx) );

  /* This function is either called by a true CPI or by a native cpi invocation.
     The native CPI invocation is never called with more than 3 instruction
     accounts, and the true CPI is never called with more than
     FD_TXN_INSTR_ACCT_MAX. */
  if( FD_UNLIKELY( callee_instr->acct_cnt > FD_TXN_INSTR_ACCT_MAX ) ) {
    FD_LOG_CRIT(( "invariant violation: too many accounts %u", callee_instr->acct_cnt ));
  }

  /* Normalize the privileges of each instruction account in the callee, after de-duping
     the account references.
    https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L414-L454 */
  for( ulong i=0UL; i<callee_instr->acct_cnt; i++ ) {
    ushort index_in_transaction = callee_instr->accounts[i].index_in_transaction;
    ushort index_in_caller      = callee_instr->accounts[i].index_in_caller;

    if( index_in_transaction==USHORT_MAX ) {
      /* In this case the callee instruction is referencing an unknown account not listed in the
         transactions accounts. */
      FD_BASE58_ENCODE_32_BYTES( instr_acct_keys[i].uc, id_b58 );
      fd_log_collector_msg_many( instr_ctx, 2, "Instruction references an unknown account ", 42UL, id_b58, id_b58_len );
      FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_MISSING_ACC, instr_ctx->txn_out->err.exec_err_idx );
      return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
    }

    /* If there was an instruction account before this one which referenced the same
       transaction account index, find it's index in the deduplicated_instruction_accounts
       array. */
    uchar duplicate_index = dedup_idx[ index_in_transaction ];

    /* If this was account referenced in a previous iteration, update the flags to include those set
       in this iteration. This ensures that after all the iterations, the de-duplicated account flags
       for each account are the union of all the flags in all the references to that account in this instruction. */

    /* TODO: FD_UNLIKELY? Need to check which branch is more common by running against a larger mainnet ledger */
    /* TODO: this code would maybe be easier to read if we inverted the branches */
    if( duplicate_index!=UCHAR_MAX ) {
      if ( FD_UNLIKELY( duplicate_index >= deduplicated_instruction_accounts_cnt ) ) {
        FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_MISSING_ACC, instr_ctx->txn_out->err.exec_err_idx );
        return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
      }

      fd_instruction_account_t * instruction_account = &deduplicated_instruction_accounts[duplicate_index];
      instruction_account->is_signer   = !!(instruction_account->is_signer   | callee_instr->accounts[i].is_signer);
      instruction_account->is_writable = !!(instruction_account->is_writable | callee_instr->accounts[i].is_writable);
    } else {
      /* In the case where the callee instruction is NOT a duplicate, we need to
         create the deduplicated_instruction_accounts fd_instruction_account_t object. */

      dedup_idx[ index_in_transaction ] = (uchar)deduplicated_instruction_accounts_cnt;

      /* Initialize the instruction account in the deduplicated_instruction_accounts array */
      fd_instruction_account_t * instruction_account = &deduplicated_instruction_accounts[deduplicated_instruction_accounts_cnt++];
      *instruction_account = fd_instruction_account_init( index_in_transaction,
                                                          index_in_caller,
                                                          (ushort)i,
                                                          !!(callee_instr->accounts[i].is_writable),
                                                          !!(callee_instr->accounts[i].is_signer) );
    }
  }

  /* The callee program must be one of the transaction accounts.  Agave
     checks this before the privilege checks below.
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L466-L472 */
  uchar program_idx_in_txn = callee_instr->program_id;
  if( FD_UNLIKELY( program_idx_in_txn==UCHAR_MAX || program_idx_in_txn>=instr_ctx->txn_out->accounts.cnt ) ) {
    FD_BASE58_ENCODE_32_BYTES( callee_program_id_pubkey->uc, id_b58 );
    fd_log_collector_msg_many( instr_ctx, 2, "Unknown program ", 16UL, id_b58, id_b58_len );
    FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_MISSING_ACC, instr_ctx->txn_out->err.exec_err_idx );
    return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
  }

  /* Check the normalized account permissions for privilege escalation.
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L340-L377 */
  for( ulong i = 0; i < deduplicated_instruction_accounts_cnt; i++ ) {
    fd_instruction_account_t * instruction_account = &deduplicated_instruction_accounts[i];

    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L348-L362 */
    ushort caller_idx                 = instruction_account->index_in_caller;
    fd_pubkey_t const * caller_pubkey = NULL;
    int err = fd_exec_instr_ctx_get_key_of_account_at_index( instr_ctx, caller_idx, &caller_pubkey );
    if( FD_UNLIKELY( err ) ) {
      FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_MISSING_ACC, instr_ctx->txn_out->err.exec_err_idx );
      return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
    }

    /* Check that the account is not read-only in the caller but writable in the callee */
    if( FD_UNLIKELY( instruction_account->is_writable && !fd_instr_acc_is_writable_idx( instr_ctx->instr, caller_idx ) ) ) {
      FD_BASE58_ENCODE_32_BYTES( caller_pubkey->uc, id_b58 );
      fd_log_collector_msg_many( instr_ctx, 2, id_b58, id_b58_len, "'s writable privilege escalated", 31UL );
      FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION, instr_ctx->txn_out->err.exec_err_idx );
      return FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION;
    }

    /* If the account is signed in the callee, it must be signed by the caller or the program */
    if ( FD_UNLIKELY( instruction_account->is_signer && !( fd_instr_acc_is_signer_idx( instr_ctx->instr, caller_idx, NULL ) || fd_vm_syscall_cpi_is_signer( caller_pubkey, signers, signers_cnt ) ) ) ) {
      FD_BASE58_ENCODE_32_BYTES( caller_pubkey->uc, id_b58 );
      fd_log_collector_msg_many( instr_ctx, 2, id_b58, id_b58_len, "'s signer privilege escalated", 29UL );
      FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION, instr_ctx->txn_out->err.exec_err_idx );
      return FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION;
    }
  }

  /* Copy the accounts with their normalized permissions over to the final instruction_accounts array,
     and set the callee_instr acct_flags. */
  for( ulong i=0UL; i<callee_instr->acct_cnt; i++ ) {
    uchar duplicate_index = dedup_idx[ callee_instr->accounts[i].index_in_transaction ];

    /* Failing this condition is technically impossible, but it is probably safest to keep this in
       so that we throw InstructionError::NotEnoughAccountKeys at the same point at Solana does,
       in the event any surrounding code is changed.
       https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L432-L445 */
    if ( FD_LIKELY( duplicate_index < deduplicated_instruction_accounts_cnt ) ) {
      instruction_accounts[i] = deduplicated_instruction_accounts[duplicate_index];
      callee_instr->accounts[i].is_writable = !!(instruction_accounts[i].is_writable);
      callee_instr->accounts[i].is_signer   = !!(instruction_accounts[i].is_signer);
    } else {
      FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_MISSING_ACC, instr_ctx->txn_out->err.exec_err_idx );
      return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
    }
  }

  /* The callee program must also be one of the caller instruction
     accounts.
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L379-L392 */
  if( FD_UNLIKELY( caller_map[ program_idx_in_txn ]==USHORT_MAX ) ) {
    FD_BASE58_ENCODE_32_BYTES( callee_program_id_pubkey->uc, id_b58 );
    fd_log_collector_msg_many( instr_ctx, 2, "Unknown program ", 16UL, id_b58, id_b58_len );
    FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, FD_EXECUTOR_INSTR_ERR_MISSING_ACC, instr_ctx->txn_out->err.exec_err_idx );
    return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
  }

  *instruction_accounts_cnt = callee_instr->acct_cnt;

  return 0;
}

/**********************************************************************
   CROSS PROGRAM INVOCATION (Generic logic)
 **********************************************************************/

/* FD_CPI_MAX_SIGNER_CNT is the max amount of PDA signer addresses that
   a cross-program invocation can include in an instruction.

   https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L63 */

#define FD_CPI_MAX_SIGNER_CNT              (16UL)

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L227 */
static inline ulong
get_cpi_max_account_infos( void ) {
  return FD_CPI_MAX_ACCOUNT_INFOS;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/execution_budget.rs#L20-L21 */
static inline ulong
get_cpi_invoke_unit_cost( void ) {
  return FD_VM_INVOKE_UNITS;
}

/* fd_vm_syscall_cpi_check_instruction contains common instruction acct
   count and data sz checks. */

static int
fd_vm_syscall_cpi_check_instruction( ulong           acct_cnt,
                                     ulong           data_sz ) {
  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L207-L222 */
  if( FD_UNLIKELY( acct_cnt > FD_TXN_INSTR_ACCT_MAX ) ) {
    // SyscallError::MaxInstructionAccountsExceeded
    return FD_VM_SYSCALL_ERR_MAX_INSTRUCTION_ACCOUNTS_EXCEEDED;
  }
  if( FD_UNLIKELY( data_sz>FD_RUNTIME_CPI_MAX_INSTR_DATA_LEN ) ) {
    // SyscallError::MaxInstructionDataLenExceeded
    return FD_VM_SYSCALL_ERR_MAX_INSTRUCTION_DATA_LEN_EXCEEDED;
  }

  return FD_VM_SUCCESS;
}

/* fd_vm_cpi_header_haddr returns the host address of the sz>0 bytes at
   vaddr if they lie in the region that holds the serialized key, owner
   and lamports of meta's account, else 0.  Such a region has no account
   data, so there is nothing to note about a load or a store.  0 does not
   mean that the address is bad: only fd_vm_mem_haddr can tell, and it
   also does the reporting if accesses are tracked. */
static inline ulong
fd_vm_cpi_header_haddr( fd_vm_t const *                 vm,
                        fd_vm_acc_region_meta_t const * meta,
                        ulong                           vaddr,
                        ulong                           sz ) {
  if( FD_UNLIKELY( meta->region_idx>=vm->input_mem_regions_cnt || fd_vm_mvcc_tls_access_hook ) ) return 0UL;
  fd_vm_input_region_t const * region = &vm->input_mem_regions[ meta->region_idx ];
  ulong off = vaddr - FD_VM_MEM_MAP_INPUT_REGION_START - region->vaddr_offset; /* huge if vaddr is below */
  ulong len = (ulong)region->region_sz;
  if( FD_UNLIKELY( region->acc_region_meta_idx!=ULONG_MAX || !region->is_writable || sz>len || off>len-sz ) ) return 0UL;
  return region->haddr + off;
}

/* fd_vm_cpi_key_dir_fill prepares fd_vm_cpi_key_haddr, and txn_dir */
static __attribute__((noinline)) void
fd_vm_cpi_key_dir_make( fd_vm_t * vm ) {
  fd_instr_info_t const * instr = vm->instr_ctx->instr;
  FD_STATIC_ASSERT( FD_TXN_INSTR_ACCT_MAX<=UCHAR_MAX, position_fits );
  memset( vm->txn_dir, 0xff, sizeof(vm->txn_dir) );
  for( ulong k=0UL; k<instr->acct_cnt; k++ ) {
    ulong t = instr->accounts[ k ].index_in_transaction;
    if( FD_LIKELY( t<FD_TXN_ACCT_ADDR_MAX ) && !instr->is_duplicate[ k ] ) vm->txn_dir[ t ] = (uchar)k;
    vm->key_dir[ ( vm->acc_region_metas[ k ].vm_key_addr>>13 ) & ( FD_VM_KEY_DIR_CNT-1UL ) ] = (uchar)k;
  }
  vm->last_callee = 0;
  vm->key_dir_cnt = instr->acct_cnt;
}

static inline void
fd_vm_cpi_key_dir_fill( fd_vm_t * vm ) {
  if( FD_LIKELY( vm->key_dir_cnt==vm->instr_ctx->instr->acct_cnt ) || FD_UNLIKELY( !vm->acc_region_metas ) ) return;
  fd_vm_cpi_key_dir_make( vm );
}

/* fd_vm_cpi_key_haddr returns the host address of the public key at
   vaddr if it lies in what was serialized ahead of the data of the
   account that key_dir names, else 0.  Sets *caller_idx to that account:
   most likely vaddr is its key, but it may be something else there, and
   the program can have changed it. */
static inline ulong
fd_vm_cpi_key_haddr( fd_vm_t const * vm,
                     ulong           vaddr,
                     ushort *        caller_idx ) {
  ulong k = (ulong)vm->key_dir[ ( vaddr>>13 ) & ( FD_VM_KEY_DIR_CNT-1UL ) ];
  if( FD_UNLIKELY( k>=(ulong)vm->key_dir_cnt ) ) return 0UL;
  ulong haddr = fd_vm_cpi_header_haddr( vm, &vm->acc_region_metas[ k ], vaddr, sizeof(fd_pubkey_t) );
  if( FD_LIKELY( haddr ) ) *caller_idx = (ushort)k;
  return haddr;
}

/* FD_VM_CPI_KEY_HADDR_LD is FD_VM_MEM_HADDR_LD of a public key.  Sets
   caller_idx as above if it can, and leaves it alone if not. */
#define FD_VM_CPI_KEY_HADDR_LD( vm, vaddr, caller_idx ) (__extension__({                            \
    ulong        _key_vaddr = (vaddr);                                                              \
    void const * _key       = (void const *)fd_vm_cpi_key_haddr( (vm), _key_vaddr, &(caller_idx) ); \
    if( FD_UNLIKELY( !_key ) ) _key = FD_VM_MEM_HADDR_LD( (vm), _key_vaddr, alignof(uchar), sizeof(fd_pubkey_t) ); \
    (fd_pubkey_t const *)_key;                                                                      \
  }))

/* fd_vm_cpi_txn_idx returns the index in the transaction of key, or
   ULONG_MAX.  If caller_idx is not USHORT_MAX, key is probably that of
   this account of the caller.  Fills in index when it first needs it. */
static inline ulong
fd_vm_cpi_txn_idx( fd_vm_t const *      vm,
                   fd_pubkey_t const *  key,
                   ushort               caller_idx,
                   int                  use_index,
                   int *                indexed,
                   fd_cpi_key_index_t * index ) {
  fd_txn_out_t const * txn_out = vm->instr_ctx->txn_out;
  if( FD_LIKELY( caller_idx!=USHORT_MAX ) ) {
    ulong idx = (ulong)vm->instr_ctx->instr->accounts[ caller_idx ].index_in_transaction;
    if( FD_LIKELY( idx<txn_out->accounts.cnt && fd_pubkey_eq( key, &txn_out->accounts.keys[ idx ] ) ) ) return idx;
  }
  if( !use_index ) return fd_runtime_find_index_of_account( txn_out, key );
  if( !*indexed ) {
    fd_cpi_txn_key_index( index, txn_out->accounts.keys, txn_out->accounts.cnt );
    *indexed = 1;
  }
  return fd_cpi_txn_key_find( index, txn_out->accounts.keys, key );
}

/* fd_vm_cpi_remap_moved_accounts updates the caller's regions of
   accounts whose data moved during the CPI (see fd_accdb_acc_own). */
static void
fd_vm_cpi_remap_moved_accounts( fd_vm_t * vm ) {
  for( uint i=0U; i<vm->input_mem_regions_cnt; i++ ) {
    fd_vm_input_region_t * region = &vm->input_mem_regions[ i ];
    if( region->acc_region_meta_idx==ULONG_MAX ) continue;
    fd_acc_t const * acc = vm->acc_region_metas[ region->acc_region_meta_idx ].acc;
    if( FD_LIKELY( acc->_lazy!=FD_ACCDB_LAZY_OWN || region->haddr==(ulong)acc->data ) ) continue;
    region->haddr = (ulong)acc->data;
    if( FD_LIKELY( vm->region_changed_cnt<FD_VM_REGION_CHANGED_MAX ) ) vm->region_changed[ vm->region_changed_cnt ] = i;
    vm->region_changed_cnt++;
  }
  vm->region_ld_sz[ FD_VM_INPUT_REGION ] = 0U;
  vm->region_st_sz[ FD_VM_INPUT_REGION ] = 0U;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1341-L1382 */
static inline int
fd_vm_cpi_update_caller_account_region( fd_vm_t *                              vm,
                                        fd_vm_cpi_translated_account_t const * translated_account,
                                        fd_borrowed_account_t *                borrowed_account ) {
  fd_vm_cpi_caller_account_t const * caller_account = &translated_account->caller_account;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1352-L1354 */
  ulong address_space_reserved_for_account;
  if( vm->is_deprecated ) {
    address_space_reserved_for_account = caller_account->orig_data_len;
  } else {
    address_space_reserved_for_account = fd_ulong_sat_add( caller_account->orig_data_len, MAX_PERMITTED_DATA_INCREASE );
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1356-L1379 */
  if( address_space_reserved_for_account > 0UL ) {
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1359-L1361 */
    fd_vm_acc_region_meta_t * acc_region_meta = &vm->acc_region_metas[ translated_account->index_in_caller ];
    fd_vm_input_region_t *    region          = &vm->input_mem_regions[ acc_region_meta->region_idx + 1UL ];

    /* Serialization already created a data region for every account,
       so Agave's modify_memory_region_of_account and
       create_memory_region_of_account reduce to the update below. */
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1366-L1371 */
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L23-L54 */
    uint  old_sz       = region->region_sz;
    uchar old_writable = (uchar)region->is_writable;
    region->region_sz = (uint)fd_borrowed_account_get_data_len( borrowed_account );

    int err;
    int is_writable = fd_borrowed_account_can_data_be_changed( borrowed_account, &err );

    region->is_writable = (uchar)is_writable && ( err == FD_EXECUTOR_INSTR_SUCCESS );

    if( FD_UNLIKELY( region->region_sz!=old_sz || (uchar)region->is_writable!=old_writable ) ) {
      if( FD_LIKELY( vm->region_changed_cnt<FD_VM_REGION_CHANGED_MAX ) ) vm->region_changed[ vm->region_changed_cnt ] = (uint)( region-vm->input_mem_regions );
      vm->region_changed_cnt++;
    }

    /* CPI can change cached input bounds and write permissions. */
    vm->region_ld_sz[ FD_VM_INPUT_REGION ] = 0U;
    vm->region_st_sz[ FD_VM_INPUT_REGION ] = 0U;
  }

  return FD_VM_SUCCESS;
}

/* Indexed by the position of the first meta of an account in a planned
   CPI.  Duplicates have no entry. */
struct fd_vm_cpi_back {
  ulong hdr; /* host address of its header (abiv1_acc_t), 0 for executables */
  ulong len; /* host address of the data length in its account info */
};
typedef struct fd_vm_cpi_back fd_vm_cpi_back_t;

/* fd_vm_cpi_update_caller brings the accounts of a planned CPI that
   succeeded back to the caller in one pass: lamports and owner, where the
   data is now, and whether the caller may still write it.  Only accounts
   that the call could write can have changed or moved.  Returns 0 if an
   account is borrowed or has another length than before.  The two passes
   that Agave makes have to be made then, which write what was written
   here again. */
static inline int
fd_vm_cpi_update_caller( fd_vm_t *                vm,
                         fd_instr_info_t const *  instr,
                         fd_vm_cpi_back_t const * accounts,
                         ulong                    writable ) {
  fd_exec_instr_ctx_t const * ctx     = vm->instr_ctx;
  fd_instr_info_t const *     caller  = ctx->instr;
  fd_pubkey_t const *         program = &ctx->txn_out->accounts.keys[ caller->program_id ];
  for( ; writable; writable=fd_ulong_pop_lsb( writable ) ) {
    ulong                            i = (ulong)fd_ulong_find_lsb( writable );
    fd_vm_cpi_back_t const *         b = &accounts[ i ];
    fd_instruction_account_t const * a = &instr->accounts[ i ];
    ulong            t   = (ulong)a->index_in_transaction;
    fd_acc_t const * acc = ctx->txn_out->accounts.account[ t ];
    if( FD_UNLIKELY( ctx->runtime->accounts.refcnt[ t ] || FD_LOAD( ulong, (void const *)b->len )!=acc->data_len ) ) return 0;

    abiv1_acc_t * hdr = (abiv1_acc_t *)b->hdr;
    FD_STORE( ulong, &hdr->lamports, acc->lamports );
    memcpy( &hdr->owner, acc->owner, sizeof(fd_pubkey_t) );

    /* The caller has the account as writable, or the call would not */
    uint                   j           = vm->acc_region_metas[ a->index_in_caller ].region_idx+1U;
    fd_vm_input_region_t * region      = &vm->input_mem_regions[ j ];
    uint                   region_sz   = (uint)acc->data_len;
    uchar                  is_writable = (uchar)!!fd_pubkey_eq( fd_type_pun_const( acc->owner ), program );
    if( FD_UNLIKELY( ( region->region_sz!=region_sz ) | ( region->is_writable!=is_writable ) | ( region->haddr!=(ulong)acc->data ) ) ) {
      region->haddr       = (ulong)acc->data;
      region->region_sz   = region_sz;
      region->is_writable = is_writable;
      if( FD_LIKELY( vm->region_changed_cnt<FD_VM_REGION_CHANGED_MAX ) ) vm->region_changed[ vm->region_changed_cnt ] = j;
      vm->region_changed_cnt++;
    }
  }
  /* CPI can change cached input bounds and write permissions. */
  vm->region_ld_sz[ FD_VM_INPUT_REGION ] = 0U;
  vm->region_st_sz[ FD_VM_INPUT_REGION ] = 0U;
  return 1;
}

/**********************************************************************
  CROSS PROGRAM INVOCATION HELPERS
 **********************************************************************/

static inline int
fd_vm_syscall_cpi_check_id( fd_pubkey_t const * program_id,
          uchar const * loader ) {
  return !memcmp( program_id, loader, sizeof(fd_pubkey_t) );
}

/* fd_vm_syscall_cpi_is_precompile returns true if the given program_id
   corresponds to a precompile. It does this by checking against a hardcoded
   list of known pre-compiles.

   This mirrors the behaviour in solana_sdk::precompiles::is_precompile
   https://github.com/anza-xyz/agave/blob/v4.5.0/precompiles/src/lib.rs#L75
 */
static inline int
fd_vm_syscall_cpi_is_precompile( fd_pubkey_t const * program_id ) {
  return fd_vm_syscall_cpi_check_id(program_id, fd_solana_keccak_secp_256k_program_id.key) |
         fd_vm_syscall_cpi_check_id(program_id, fd_solana_ed25519_sig_verify_program_id.key) |
         fd_vm_syscall_cpi_check_id(program_id, fd_solana_secp256r1_program_id.key);
}

/* fd_vm_syscall_cpi_check_authorized_program corresponds to
solana_bpf_loader_program::syscalls::cpi::check_authorized_program:
https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L238

It determines if the given program_id is authorized to execute a CPI call.
Returns 1 if authorized, 0 otherwise.
*/
static inline int
fd_vm_syscall_cpi_check_authorized_program( fd_pubkey_t const * program_id,
                                            uchar const *       instruction_data,
                                            ulong               instruction_data_len ) {
  /* FIXME: do this in a branchless manner? using bitwise comparison would probably be faster */
  return !( fd_vm_syscall_cpi_check_id(program_id, fd_solana_native_loader_id.key) ||
           fd_vm_syscall_cpi_check_id(program_id, fd_solana_bpf_loader_program_id.key) ||
           fd_vm_syscall_cpi_check_id(program_id, fd_solana_bpf_loader_deprecated_program_id.key) ||
           ( fd_vm_syscall_cpi_check_id(program_id, fd_solana_bpf_loader_upgradeable_program_id.key) &&
             !(( instruction_data_len != 0 && instruction_data[0] == FD_BPF_INSTR_UPGRADE ) ||
               ( instruction_data_len != 0 && instruction_data[0] == FD_BPF_INSTR_SET_AUTHORITY ) ||
               ( instruction_data_len != 0 && instruction_data[0] == FD_BPF_INSTR_SET_AUTHORITY_CHECKED ) ||
               ( instruction_data_len != 0 && instruction_data[0] == FD_BPF_INSTR_CLOSE ))) ||
           fd_vm_syscall_cpi_is_precompile( program_id ) );
}

/* fd_vm_cpi_plan_may_call returns 1 only if
   fd_vm_syscall_cpi_check_authorized_program does, whatever the data.
   It compares the first word of the address with those of the programs
   that it knows, so it can say 0 of another program too. */
static inline int
fd_vm_cpi_plan_may_call( ulong w0 ) {
  return ( w0!=fd_solana_native_loader_id                  .ul[ 0 ] ) & ( w0!=fd_solana_bpf_loader_program_id             .ul[ 0 ] ) &
         ( w0!=fd_solana_bpf_loader_deprecated_program_id  .ul[ 0 ] ) & ( w0!=fd_solana_bpf_loader_upgradeable_program_id .ul[ 0 ] ) &
         ( w0!=fd_solana_keccak_secp_256k_program_id       .ul[ 0 ] ) & ( w0!=fd_solana_ed25519_sig_verify_program_id     .ul[ 0 ] ) &
         ( w0!=fd_solana_secp256r1_program_id              .ul[ 0 ] );
}

/* The data and lamports fields are in an Rc<Refcell<T>> in the Rust ABI AccountInfo.
   These macros perform the equivalent of Rc<Refcell<T>>.as_ptr() in Agave.
   This function doesn't actually touch any memory.
   It performs pointer arithmetic.
 */
FD_FN_CONST static inline
ulong vm_syscall_cpi_acc_info_rc_refcell_as_ptr( ulong rc_refcell_vaddr ) {
  return rc_refcell_vaddr + offsetof(fd_vm_rc_refcell_t, payload);
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L529-L535
 */
FD_FN_CONST static inline
ulong vm_syscall_cpi_data_len_vaddr_c( ulong acct_info_vaddr, ulong data_len_haddr, ulong acct_info_haddr ) {
  return fd_ulong_sat_sub( fd_ulong_sat_add( acct_info_vaddr, data_len_haddr ), acct_info_haddr );
}

/**********************************************************************
  CROSS PROGRAM INVOCATION IN ONE PASS
 **********************************************************************/

/* A plan (fd_vm_syscall_cpi_plan_{rust,c}) takes calls of up to this
   many accounts and account infos */
#define FD_VM_CPI_PLAN_META_MAX (64UL)
#define FD_VM_CPI_PLAN_INFO_MAX (64UL)
FD_STATIC_ASSERT( FD_VM_CPI_PLAN_META_MAX<=8UL*sizeof(ulong),                 cpi_writable_mask_fits );
FD_STATIC_ASSERT( FD_VM_CPI_PLAN_META_MAX+FD_VM_CPI_PLAN_INFO_MAX<=UCHAR_MAX, cpi_positions_fit );

FD_TL fd_vm_cpi_plan_stat_t fd_vm_cpi_plan_stat;

static int fd_vm_cpi_plan_cfg = FD_VM_CPI_PLAN_ON;

void
fd_vm_cpi_plan_set_mode( int mode ) {
  __atomic_store_n( &fd_vm_cpi_plan_cfg, mode, __ATOMIC_RELAXED );
}

/* When the process starts: a tile in its sandbox has no environment */
static __attribute__((constructor)) void
fd_vm_cpi_plan_cfg_init( void ) {
  char const * env  = fd_ed_env_cstr( "EMBERDANCER_CPI_PLAN" );
  int          mode = !env || !*env ? FD_VM_CPI_PLAN_ON : !strcmp( env, "verify" ) ? FD_VM_CPI_PLAN_VERIFY : !strcmp( env, "0" ) ? FD_VM_CPI_PLAN_OFF : FD_VM_CPI_PLAN_ON;
  fd_vm_cpi_plan_set_mode( mode );
}

/* What EMBERDANCER_CPI_PLAN=verify keeps of a plan until the steps of
   the syscall are done */
static FD_TL struct {
  int                            pending;
  ulong                          cu; /* left after the plan's cost */
  ulong                          cnt;
  fd_instr_info_t                instr;
  fd_vm_cpi_translated_account_t acct[ FD_VM_CPI_PLAN_META_MAX ];
} fd_vm_cpi_plan_kept;

/* FD_VM_CPI_PLAN_* for a CPI of vm.  Whoever watches what a program
   reads, or runs it with accounts that are not its own, gets the steps
   of the syscall. */
static inline int
fd_vm_cpi_plan_mode( fd_vm_t const * vm ) {
  int mode = __atomic_load_n( &fd_vm_cpi_plan_cfg, __ATOMIC_RELAXED );
  if( FD_UNLIKELY( mode==FD_VM_CPI_PLAN_VERIFY && fd_vm_cpi_plan_kept.pending ) ) FD_LOG_CRIT(( "a CPI failed that had a plan" ));
  if( FD_UNLIKELY( fd_vm_mvcc_tls_access_hook || fd_exec_payer_tls || fd_exec_spec_tls_bind || vm->is_deprecated || !vm->acc_region_metas ||
                   vm->instr_ctx->runtime->instr.trace_length>=FD_MAX_INSTRUCTION_TRACE_LENGTH ) ) return FD_VM_CPI_PLAN_OFF;
  return mode;
}

static __attribute__((noinline,cold)) void
fd_vm_cpi_plan_keep( fd_vm_t const *                        vm,
                     fd_instr_info_t const *                instr,
                     fd_vm_cpi_translated_account_t const * acct,
                     ulong                                  cnt,
                     ulong                                  cu ) {
  fd_vm_cpi_plan_kept.pending = 1;
  fd_vm_cpi_plan_kept.cu      = vm->cu-cu;
  fd_vm_cpi_plan_kept.cnt     = cnt;
  fd_vm_cpi_plan_kept.instr   = *instr;
  memcpy( fd_vm_cpi_plan_kept.acct, acct, cnt*sizeof(fd_vm_cpi_translated_account_t) );
}

/* Aborts unless the steps of the syscall came to what the plan says */
static __attribute__((noinline,cold)) void
fd_vm_cpi_plan_compare( fd_vm_t const *                        vm,
                        fd_instr_info_t const *                instr,
                        fd_vm_cpi_translated_account_t const * acct,
                        ulong                                  cnt ) {
  if( !fd_vm_cpi_plan_kept.pending ) return;
  fd_vm_cpi_plan_kept.pending = 0;
  fd_instr_info_t const * p = &fd_vm_cpi_plan_kept.instr;
# define SAME( x ) do { if( FD_UNLIKELY( !(x) ) ) FD_LOG_CRIT(( "the plan of a CPI differs: not %s", #x )); } while(0)
  SAME( vm->cu==fd_vm_cpi_plan_kept.cu );
  SAME( p->program_id==instr->program_id && p->stack_height==instr->stack_height );
  SAME( p->acct_cnt==instr->acct_cnt && p->data_sz==instr->data_sz );
  SAME( !memcmp( p->data, instr->data, instr->data_sz ) );
  for( ulong i=0UL; i<instr->acct_cnt; i++ ) {
    SAME( !memcmp( &p->accounts[ i ], &instr->accounts[ i ], sizeof(fd_instruction_account_t) ) );
    SAME( !p->is_duplicate[ i ]==!instr->is_duplicate[ i ] );
  }
  SAME( cnt==fd_vm_cpi_plan_kept.cnt );
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_vm_cpi_translated_account_t const * a = &fd_vm_cpi_plan_kept.acct[ i ];
    fd_vm_cpi_translated_account_t const * b = &acct[ i ];
    SAME( a->index_in_caller                ==b->index_in_caller                 );
    SAME( a->caller_account.lamports        ==b->caller_account.lamports         );
    SAME( a->caller_account.owner           ==b->caller_account.owner            );
    SAME( a->caller_account.orig_data_len   ==b->caller_account.orig_data_len    );
    SAME( a->caller_account.vm_data_vaddr   ==b->caller_account.vm_data_vaddr    );
    SAME( a->caller_account.ref_to_len_in_vm==b->caller_account.ref_to_len_in_vm );
    SAME( a->update_caller_account_info     ==b->update_caller_account_info      );
    SAME( a->update_caller_account_region   ==b->update_caller_account_region    );
  }
# undef SAME
  if( FD_UNLIKELY( fd_ulong_is_pow2( ++fd_vm_cpi_plan_stat.verified ) ) ) {
    FD_LOG_NOTICE(( "%lu plans of CPIs verified, %lu CPIs without one", fd_vm_cpi_plan_stat.verified, fd_vm_cpi_plan_stat.stock ));
  }
}

/* Host address of a public key anywhere in VM memory, or 0 */
static inline ulong
fd_vm_cpi_plan_key( fd_vm_t * vm,
                    ulong     vaddr,
                    ushort *  caller_idx ) {
  ulong haddr = fd_vm_cpi_key_haddr( vm, vaddr, caller_idx );
  if( FD_LIKELY( haddr ) ) return haddr;
  return fd_vm_mem_haddr( vm, vaddr, sizeof(fd_pubkey_t), vm->region_haddr, vm->region_ld_sz, 0, 0UL );
}

/* Host address of the header of the caller's account that has its
   serialized key at vaddr, and *caller_idx is that account.  0 if no
   account has it exactly there or the header is not what the serializer
   for abiv1 makes. */
static inline ulong
fd_vm_cpi_plan_header( fd_vm_t const * vm,
                       ulong           vaddr,
                       ulong *         caller_idx ) {
  ulong k = (ulong)vm->key_dir[ ( vaddr>>13 ) & ( FD_VM_KEY_DIR_CNT-1UL ) ];
  if( FD_UNLIKELY( k>=(ulong)vm->key_dir_cnt ) ) return 0UL;
  fd_vm_acc_region_meta_t const * meta = &vm->acc_region_metas[ k ];
  if( FD_UNLIKELY( ( meta->vm_key_addr!=vaddr ) | ( meta->region_idx>=vm->input_mem_regions_cnt ) ) ) return 0UL;
  fd_vm_input_region_t const * region = &vm->input_mem_regions[ meta->region_idx ];
  ulong off = vaddr-offsetof(abiv1_acc_t, key)-FD_VM_MEM_MAP_INPUT_REGION_START-region->vaddr_offset; /* huge if it is below */
  if( FD_UNLIKELY( ( region->acc_region_meta_idx!=ULONG_MAX ) | !region->is_writable | ( off>=(ulong)region->region_sz ) | ( off+sizeof(abiv1_acc_t)>(ulong)region->region_sz ) ) ) return 0UL;
  *caller_idx = k;
  return region->haddr+off;
}

/* Host address of the sz bytes at vaddr if they are on the stack or the
   heap, where a program that got this far can also store them, else 0 */
static inline ulong
fd_vm_cpi_plan_own( fd_vm_t * vm,
                    ulong     vaddr,
                    ulong     sz ) {
  ulong region = vaddr>>FD_VM_MEM_MAP_REGION_VIRT_ADDR_BITS;
  if( FD_UNLIKELY( region!=FD_VM_HEAP_REGION && region!=FD_VM_STACK_REGION ) ) return 0UL;
  return fd_vm_mem_haddr( vm, vaddr, sz, vm->region_haddr, vm->region_ld_sz, 0, 0UL );
}

/* Where the program says that an account's lamports and data are, and
   the host address of the data length, NULL if it is not on the stack or
   the heap.  info_va is the address of info. */
static inline ulong const *
fd_vm_cpi_plan_info_c( fd_vm_t *                      vm FD_PARAM_UNUSED,
                       fd_vm_c_account_info_t const * info,
                       ulong                          info_va,
                       ulong *                        lamports_va,
                       ulong *                        data_va ) {
  ulong region = info_va>>FD_VM_MEM_MAP_REGION_VIRT_ADDR_BITS;
  *lamports_va = info->lamports_addr;
  *data_va     = info->data_addr;
  return region==FD_VM_HEAP_REGION || region==FD_VM_STACK_REGION ? fd_type_pun_const( &info->data_sz ) : NULL;
}

static inline ulong const *
fd_vm_cpi_plan_info_rust( fd_vm_t *                         vm,
                          fd_vm_rust_account_info_t const * info,
                          ulong                             info_va FD_PARAM_UNUSED,
                          ulong *                           lamports_va,
                          ulong *                           data_va ) {
  ulong lamports_box = vm_syscall_cpi_acc_info_rc_refcell_as_ptr( info->lamports_box_addr );
  ulong data_box     = vm_syscall_cpi_acc_info_rc_refcell_as_ptr( info->data_box_addr     );
  ulong l = fd_vm_cpi_plan_own( vm, lamports_box, sizeof(ulong)       );
  ulong d = fd_vm_cpi_plan_own( vm, data_box,     sizeof(fd_vm_vec_t) );
  if( FD_UNLIKELY( !l || !d || !fd_ulong_is_aligned( l|d, FD_VM_RC_REFCELL_ALIGN ) ) ) return NULL;
  *lamports_va = FD_LOAD( ulong, (void const *)l );
  *data_va     = ((fd_vm_vec_t const *)d)->addr;
  return (ulong const *)( d+sizeof(ulong) );
}

/* What the steps of the syscall would have made of the accounts.
   Include read-only accounts too, in first mention order. */
static ulong
fd_vm_cpi_plan_translate( fd_vm_t *                        vm,
                          fd_instr_info_t const *          instr,
                          fd_vm_cpi_back_t const *         back,
                          fd_vm_cpi_translated_account_t * out ) {
  ulong cnt = 0UL;
  for( ulong i=0UL; i<instr->acct_cnt; i++ ) {
    if( instr->is_duplicate[ i ] || !back[ i ].hdr ) continue;
    fd_instruction_account_t const * a    = &instr->accounts[ i ];
    fd_vm_acc_region_meta_t const *  meta = &vm->acc_region_metas[ a->index_in_caller ];
    abiv1_acc_t *                    hdr  = (abiv1_acc_t *)back[ i ].hdr;

    /* Have it open for stores: native code learns from that how much of
       stack and heap is not zero any more */
    for( ulong region=FD_VM_STACK_REGION; region<=FD_VM_HEAP_REGION; region++ ) {
      ulong off = back[ i ].len-vm->region_haddr[ region ];
      if( off<(ulong)vm->region_ld_sz[ region ] ) FD_TEST( fd_vm_mem_haddr( vm, ( region<<FD_VM_MEM_MAP_REGION_VIRT_ADDR_BITS )+off, sizeof(ulong), vm->region_haddr, vm->region_st_sz, 1, 0UL ) );
    }
    out[ cnt++ ] = (fd_vm_cpi_translated_account_t){
      .index_in_caller              = a->index_in_caller,
      .caller_account               = { .lamports = &hdr->lamports, .owner = &hdr->owner, .orig_data_len = meta->original_data_len,
                                        .vm_data_vaddr = meta->vm_data_addr, .ref_to_len_in_vm = (void *)back[ i ].len },
      .update_caller_account_region = a->is_writable,
      .update_caller_account_info   = a->is_writable };
  }
  return cnt;
}

/**********************************************************************
  CROSS PROGRAM INVOCATION (C ABI)
 **********************************************************************/

#define VM_SYSCALL_CPI_ABI                     c
#define VM_SYSCALL_CPI_INSTR_T                 fd_vm_c_instruction_t
#define VM_SYSCALL_CPI_INSTR_ALIGN             (FD_VM_C_INSTRUCTION_ALIGN)
#define VM_SYSCALL_CPI_INSTR_SIZE              (FD_VM_C_INSTRUCTION_SIZE)
#define VM_SYSCALL_CPI_ACC_META_T              fd_vm_c_account_meta_t
#define VM_SYSCALL_CPI_ACC_META_ALIGN          (FD_VM_C_ACCOUNT_META_ALIGN)
#define VM_SYSCALL_CPI_ACC_META_SIZE           (FD_VM_C_ACCOUNT_META_SIZE)
#define VM_SYSCALL_CPI_ACC_INFO_T              fd_vm_c_account_info_t
#define VM_SYSCALL_CPI_ACC_INFO_ALIGN          (FD_VM_C_ACCOUNT_INFO_ALIGN)
#define VM_SYSCALL_CPI_ACC_INFO_SIZE           (FD_VM_C_ACCOUNT_INFO_SIZE)

/* VM_SYSCALL_CPI_INSTR_T accessors */
#define VM_SYSCALL_CPI_INSTR_DATA_ADDR( instr ) instr->data_addr
#define VM_SYSCALL_CPI_INSTR_DATA_LEN( instr )  instr->data_len
#define VM_SYSCALL_CPI_INSTR_ACCS_ADDR( instr ) instr->accounts_addr
#define VM_SYSCALL_CPI_INSTR_ACCS_LEN( instr )  instr->accounts_len
#define VM_SYSCALL_CPI_INSTR_PROGRAM_ID( vm, instr, caller_idx ) \
  FD_VM_CPI_KEY_HADDR_LD( vm, instr->program_id_addr, caller_idx )

/* VM_SYSCALL_CPI_ACC_META_T accessors */
#define VM_SYSCALL_CPI_ACC_META_IS_WRITABLE( acc_meta ) acc_meta->is_writable
#define VM_SYSCALL_CPI_ACC_META_IS_SIGNER( acc_meta ) acc_meta->is_signer
#define VM_SYSCALL_CPI_ACC_META_PUBKEY( vm, acc_meta, caller_idx ) \
  FD_VM_CPI_KEY_HADDR_LD( vm, acc_meta->pubkey_addr, caller_idx )

/* VM_SYSCALL_CPI_ACC_INFO_T accessors */
#define VM_SYSCALL_CPI_ACC_INFO_LAMPORTS_VADDR( vm, acc_info, decl ) \
  ulong decl = acc_info->lamports_addr;
#define VM_SYSCALL_CPI_ACC_INFO_LAMPORTS( vm, acc_info, decl ) \
  void * decl = FD_VM_MEM_HADDR_ST( vm, acc_info->lamports_addr, alignof(ulong), sizeof(ulong) );

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L548 */
#define VM_SYSCALL_CPI_ACC_INFO_DATA_VADDR( vm, acc_info, decl ) \
  ulong decl = acc_info->data_addr;
#define VM_SYSCALL_CPI_ACC_INFO_METADATA( vm, acc_info, decl ) \
  ulong FD_EXPAND_THEN_CONCAT2(decl, _vm_addr) = acc_info->data_addr; \
  ulong FD_EXPAND_THEN_CONCAT2(decl, _len) = acc_info->data_sz;

/* The same without errors, for a plan */
#define VM_SYSCALL_CPI_PLAN_PROGRAM_ID( vm, instr, caller_idx )  fd_vm_cpi_plan_key( vm, instr->program_id_addr, &caller_idx )
#define VM_SYSCALL_CPI_PLAN_META_KEY( vm, acc_meta, caller_idx ) fd_vm_cpi_plan_key( vm, acc_meta->pubkey_addr, &caller_idx )
#define VM_SYSCALL_CPI_PLAN_SAME_KEY( meta, info )              ((meta)->pubkey_addr==(info)->pubkey_addr)
#define VM_SYSCALL_CPI_PLAN_INFO                                 fd_vm_cpi_plan_info_c

#include "fd_vm_syscall_cpi_common.c"

#undef VM_SYSCALL_CPI_ABI
#undef VM_SYSCALL_CPI_INSTR_T
#undef VM_SYSCALL_CPI_INSTR_ALIGN
#undef VM_SYSCALL_CPI_INSTR_SIZE
#undef VM_SYSCALL_CPI_ACC_META_T
#undef VM_SYSCALL_CPI_ACC_META_ALIGN
#undef VM_SYSCALL_CPI_ACC_META_SIZE
#undef VM_SYSCALL_CPI_ACC_INFO_T
#undef VM_SYSCALL_CPI_ACC_INFO_ALIGN
#undef VM_SYSCALL_CPI_ACC_INFO_SIZE
#undef VM_SYSCALL_CPI_INSTR_DATA_ADDR
#undef VM_SYSCALL_CPI_INSTR_DATA_LEN
#undef VM_SYSCALL_CPI_INSTR_ACCS_ADDR
#undef VM_SYSCALL_CPI_INSTR_ACCS_LEN
#undef VM_SYSCALL_CPI_INSTR_PROGRAM_ID
#undef VM_SYSCALL_CPI_ACC_META_IS_WRITABLE
#undef VM_SYSCALL_CPI_ACC_META_IS_SIGNER
#undef VM_SYSCALL_CPI_ACC_META_PUBKEY
#undef VM_SYSCALL_CPI_ACC_INFO_LAMPORTS_VADDR
#undef VM_SYSCALL_CPI_ACC_INFO_LAMPORTS
#undef VM_SYSCALL_CPI_ACC_INFO_DATA_VADDR
#undef VM_SYSCALL_CPI_ACC_INFO_METADATA
#undef VM_SYSCALL_CPI_PLAN_PROGRAM_ID
#undef VM_SYSCALL_CPI_PLAN_META_KEY
#undef VM_SYSCALL_CPI_PLAN_SAME_KEY
#undef VM_SYSCALL_CPI_PLAN_INFO

/**********************************************************************
   CROSS PROGRAM INVOCATION (Rust ABI)
 **********************************************************************/

#define VM_SYSCALL_CPI_ABI                     rust
#define VM_SYSCALL_CPI_INSTR_T                 fd_vm_rust_instruction_t
#define VM_SYSCALL_CPI_INSTR_ALIGN             (FD_VM_RUST_INSTRUCTION_ALIGN)
#define VM_SYSCALL_CPI_INSTR_SIZE              (FD_VM_RUST_INSTRUCTION_SIZE)
#define VM_SYSCALL_CPI_ACC_META_T              fd_vm_rust_account_meta_t
#define VM_SYSCALL_CPI_ACC_META_ALIGN          (FD_VM_RUST_ACCOUNT_META_ALIGN)
#define VM_SYSCALL_CPI_ACC_META_SIZE           (FD_VM_RUST_ACCOUNT_META_SIZE)
#define VM_SYSCALL_CPI_ACC_INFO_T              fd_vm_rust_account_info_t
#define VM_SYSCALL_CPI_ACC_INFO_ALIGN          (FD_VM_RUST_ACCOUNT_INFO_ALIGN)
#define VM_SYSCALL_CPI_ACC_INFO_SIZE           (FD_VM_RUST_ACCOUNT_INFO_SIZE)

/* VM_SYSCALL_CPI_INSTR_T accessors */
#define VM_SYSCALL_CPI_INSTR_DATA_ADDR( instr ) instr->data.addr
#define VM_SYSCALL_CPI_INSTR_DATA_LEN( instr )  instr->data.len
#define VM_SYSCALL_CPI_INSTR_ACCS_ADDR( instr ) instr->accounts.addr
#define VM_SYSCALL_CPI_INSTR_ACCS_LEN( instr )  instr->accounts.len
#define VM_SYSCALL_CPI_INSTR_PROGRAM_ID( vm, instr, caller_idx ) instr->pubkey

/* VM_SYSCALL_CPI_ACC_META_T accessors */
#define VM_SYSCALL_CPI_ACC_META_IS_WRITABLE( acc_meta ) acc_meta->is_writable
#define VM_SYSCALL_CPI_ACC_META_IS_SIGNER( acc_meta ) acc_meta->is_signer
#define VM_SYSCALL_CPI_ACC_META_PUBKEY( vm, acc_meta, caller_idx ) acc_meta->pubkey

/* VM_SYSCALL_CPI_ACC_INFO_T accessors */

/* The lamports and the account data are stored behind RefCells,
   so we have an additional layer of indirection to unwrap. */
#define VM_SYSCALL_CPI_ACC_INFO_LAMPORTS_VADDR( vm, acc_info, decl )                                                                             \
    void const * FD_EXPAND_THEN_CONCAT2(decl, _hptr_) =                                                                                          \
      FD_VM_MEM_HADDR_LD( vm, vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->lamports_box_addr ), FD_VM_RC_REFCELL_ALIGN, sizeof(ulong) ); \
    /* Extract the vaddr embedded in the RefCell */                                                                                              \
    ulong decl = FD_LOAD( ulong, FD_EXPAND_THEN_CONCAT2(decl, _hptr_) );

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L392-L408 */
#define VM_SYSCALL_CPI_ACC_INFO_LAMPORTS( vm, acc_info, decl )                                                                                                     \
    ulong FD_EXPAND_THEN_CONCAT2(decl, _vaddr_) =                                                                                                                  \
      FD_LOAD( ulong, FD_VM_MEM_HADDR_LD( vm, vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->lamports_box_addr ), FD_VM_RC_REFCELL_ALIGN, sizeof(ulong) ) ); \
    void * decl = FD_VM_MEM_HADDR_ST( vm, FD_EXPAND_THEN_CONCAT2(decl, _vaddr_), alignof(ulong), sizeof(ulong) );

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L416-L428 */
#define VM_SYSCALL_CPI_ACC_INFO_DATA_VADDR( vm, acc_info, decl )                                                                                   \
    if( FD_UNLIKELY( vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->data_box_addr ) >= FD_VM_MEM_MAP_INPUT_REGION_START ) ) {                \
      FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_INVALID_POINTER );                                                                          \
      return FD_VM_SYSCALL_ERR_INVALID_POINTER;                                                                                                    \
    }                                                                                                                                              \
    /* Translate the vaddr to the slice */                                                                                                         \
    fd_vm_vec_t const * FD_EXPAND_THEN_CONCAT2(decl, _hptr_) =                                                                                     \
      FD_VM_MEM_HADDR_LD( vm, vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->data_box_addr ), FD_VM_RC_REFCELL_ALIGN, sizeof(fd_vm_vec_t) ); \
    /* Extract the vaddr embedded in the slice */                                                                                                  \
    ulong decl = FD_EXPAND_THEN_CONCAT2(decl, _hptr_)->addr;

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L162-L164 */
#define VM_SYSCALL_CPI_ACC_INFO_DATA_LEN_VADDR( vm, acc_info, decl ) \
    ulong decl = fd_ulong_sat_add( vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->data_box_addr ), sizeof(ulong) );

#define VM_SYSCALL_CPI_ACC_INFO_METADATA( vm, acc_info, decl )                                                                                     \
    /* Translate the vaddr to the slice */                                                                                                         \
    fd_vm_vec_t const * FD_EXPAND_THEN_CONCAT2(decl, _hptr_) =                                                                                     \
      FD_VM_MEM_HADDR_LD( vm, vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->data_box_addr ), FD_VM_RC_REFCELL_ALIGN, sizeof(fd_vm_vec_t) ); \
    /* Declare the vaddr of the slice's underlying byte array */                                                                                   \
    ulong FD_EXPAND_THEN_CONCAT2(decl, _vm_addr) = FD_EXPAND_THEN_CONCAT2(decl, _hptr_)->addr;                                                     \
    /* Declare the size of the slice's underlying byte array */                                                                                    \
    ulong FD_EXPAND_THEN_CONCAT2(decl, _len) = FD_EXPAND_THEN_CONCAT2(decl, _hptr_)->len;

#define VM_SYSCALL_CPI_ACC_INFO_LAMPORTS_RC_REFCELL_VADDR( vm, acc_info, decl ) \
    ulong decl = vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->lamports_box_addr );

#define VM_SYSCALL_CPI_ACC_INFO_DATA_RC_REFCELL_VADDR( vm, acc_info, decl ) \
    ulong decl = vm_syscall_cpi_acc_info_rc_refcell_as_ptr( acc_info->data_box_addr );

/* The same without errors, for a plan */
#define VM_SYSCALL_CPI_PLAN_PROGRAM_ID( vm, instr, caller_idx )  (ulong)instr->pubkey
#define VM_SYSCALL_CPI_PLAN_META_KEY( vm, acc_meta, caller_idx ) (ulong)acc_meta->pubkey
#define VM_SYSCALL_CPI_PLAN_SAME_KEY( meta, info )              (0) /* inline key */
#define VM_SYSCALL_CPI_PLAN_INFO                                 fd_vm_cpi_plan_info_rust

#include "fd_vm_syscall_cpi_common.c"

#undef VM_SYSCALL_CPI_ABI
#undef VM_SYSCALL_CPI_INSTR_T
#undef VM_SYSCALL_CPI_INSTR_ALIGN
#undef VM_SYSCALL_CPI_INSTR_SIZE
#undef VM_SYSCALL_CPI_ACC_META_T
#undef VM_SYSCALL_CPI_ACC_META_ALIGN
#undef VM_SYSCALL_CPI_ACC_META_SIZE
#undef VM_SYSCALL_CPI_ACC_INFO_T
#undef VM_SYSCALL_CPI_ACC_INFO_ALIGN
#undef VM_SYSCALL_CPI_ACC_INFO_SIZE
#undef VM_SYSCALL_CPI_INSTR_DATA_ADDR
#undef VM_SYSCALL_CPI_INSTR_DATA_LEN
#undef VM_SYSCALL_CPI_INSTR_ACCS_ADDR
#undef VM_SYSCALL_CPI_INSTR_ACCS_LEN
#undef VM_SYSCALL_CPI_INSTR_PROGRAM_ID
#undef VM_SYSCALL_CPI_ACC_META_IS_WRITABLE
#undef VM_SYSCALL_CPI_ACC_META_IS_SIGNER
#undef VM_SYSCALL_CPI_ACC_META_PUBKEY
#undef VM_SYSCALL_CPI_ACC_INFO_LAMPORTS_VADDR
#undef VM_SYSCALL_CPI_ACC_INFO_LAMPORTS
#undef VM_SYSCALL_CPI_ACC_INFO_DATA_VADDR
#undef VM_SYSCALL_CPI_ACC_INFO_DATA_LEN_VADDR
#undef VM_SYSCALL_CPI_ACC_INFO_METADATA
#undef VM_SYSCALL_CPI_PLAN_PROGRAM_ID
#undef VM_SYSCALL_CPI_PLAN_META_KEY
#undef VM_SYSCALL_CPI_PLAN_SAME_KEY
#undef VM_SYSCALL_CPI_PLAN_INFO
#undef VM_SYSCALL_CPI_ACC_INFO_LAMPORTS_RC_REFCELL_VADDR
#undef VM_SYSCALL_CPI_ACC_INFO_DATA_RC_REFCELL_VADDR
