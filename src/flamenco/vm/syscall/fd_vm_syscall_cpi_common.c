#include "../../runtime/fd_zk_execwit.h"
/* This file contains all the logic that is common to both the C and Rust
   CPI syscalls (sol_invoke_signed_{rust/c}). As such, all of the functions in
   here are templated and will be instantiated for both the C and Rust CPI ABIs.

   The only difference between the C and Rust CPI syscalls is the ABI data layout
   of the parameters to these calls - all the logic is identical. As such, we have
   defined a series of macros to abstract away the ABI differences from the CPI implementation.

   The entry-point for these syscalls is VM_SYSCALL_CPI_ENTRYPOINT.

   Note that the code for these syscalls could be simplified somewhat, but we have opted to keep
   it as close to the Solana code as possible to make it easier to audit that we execute equivalently.
   Most of the top-level functions in this file correspond directly to functions in the Solana codebase
   and links to the source have been provided.
 */

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L187-L205

   This is used for checking that the account info pointers given by the
   user match up with the addresses in the serialized account metadata.

   Field name length is restricted to 54 because
   127 - (37 + 18 + 18) leaves 54 characters for the field name
 */
#define VM_SYSCALL_CPI_CHECK_ACCOUNT_INFO_POINTER_FIELD_MAX_54(vm, vm_addr, expected_vm_addr, field_name) \
  if( FD_UNLIKELY( vm_addr!=expected_vm_addr )) {                                                         \
    fd_log_collector_printf_dangerous_max_127( vm->instr_ctx,                                             \
      "Invalid account info pointer `%s': 0x%lx != 0x%lx", field_name, vm_addr, expected_vm_addr );         \
    FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_INVALID_POINTER );                                   \
    return FD_VM_SYSCALL_ERR_INVALID_POINTER;                                                             \
  }

/* fd_vm_syscall_cpi_instruction_to_instr_{c/rust} takes the translated
   CPI ABI structures (instruction and account meta list), and uses these
   to populate a fd_instr_info_t struct. This struct can then be given to the
   FD runtime for execution.

   WARNING:  out_instr will be partially filled if there are unmatched account
   metas (i.e,. no corresponding entry in the transaction accounts list). This
   is not an error condition. fd_vm_prepare_instruction has to handle that case
   in order to match Agave's behavior of checking presence in both transaction
   accounts list and caller instruction accounts list in a single loop iteration.

Parameters:
- vm: handle to the vm
- cpi_instr: instruction to execute laid out in the CPI ABI format (Rust or C)
- cpi_acc_metas: list of account metas, again in the CPI ABI format
- meta_keys: translated pubkeys of the account metas
- meta_callers: for each, the caller's account that it probably is,
  USHORT_MAX if unknown
- program_id: translated program pubkey
- program_caller: likewise for program_id
- out_instr: output instruction
- caller_map: output mapping from transaction indices to caller indices
- out_instr_acct_keys: pubkeys for missing transaction accounts only
- cpi_instr_data: instruction data in host address space

TODO: return codes/errors?
*/
#define VM_SYSCALL_CPI_INSTRUCTION_TO_INSTR_FUNC FD_EXPAND_THEN_CONCAT2(fd_vm_syscall_cpi_instruction_to_instr_, VM_SYSCALL_CPI_ABI)
static int
VM_SYSCALL_CPI_INSTRUCTION_TO_INSTR_FUNC( fd_vm_t *                         vm,
                                          ushort                            caller_map[ MAX_TX_ACCOUNT_LOCKS ],
                                          VM_SYSCALL_CPI_INSTR_T const *    cpi_instr,
                                          VM_SYSCALL_CPI_ACC_META_T const * cpi_acct_metas,
                                          fd_pubkey_t const * const *       meta_keys,
                                          ushort const *                    meta_callers,
                                          fd_pubkey_t const *               program_id,
                                          ushort                            program_caller,
                                          uchar const *                     cpi_instr_data,
                                          fd_instr_info_t *                 out_instr,
                                          fd_pubkey_t                       out_instr_acct_keys[ FD_TXN_INSTR_ACCT_MAX ] ) {

  out_instr->program_id   = UCHAR_MAX;
  out_instr->stack_height = (uchar)( vm->instr_ctx->runtime->instr.stack_sz+1 );
  out_instr->data_sz      = (ushort)VM_SYSCALL_CPI_INSTR_DATA_LEN( cpi_instr );
  out_instr->acct_cnt     = (ushort)VM_SYSCALL_CPI_INSTR_ACCS_LEN( cpi_instr );
  if( FD_LIKELY( out_instr->data_sz ) ) memcpy( out_instr->data, cpi_instr_data, out_instr->data_sz );

  fd_txn_out_t const * txn_out = vm->instr_ctx->txn_out;
  fd_cpi_key_index_t txn_index;
  int use_index = out_instr->acct_cnt>=8U && txn_out->accounts.cnt>=8U;
  int indexed   = 0;

  ulong program_id_idx = fd_vm_cpi_txn_idx( vm, program_id, program_caller, use_index, &indexed, &txn_index );
  if( FD_LIKELY( program_id_idx!=ULONG_MAX ) ) out_instr->program_id = (uchar)program_id_idx;

  uchar acc_idx_seen[ FD_TXN_ACCT_ADDR_MAX ] = {0};
  fd_exec_instr_ctx_instr_account_map( vm->instr_ctx, caller_map );

  for( ushort i=0; i<VM_SYSCALL_CPI_INSTR_ACCS_LEN( cpi_instr ); i++ ) {
    VM_SYSCALL_CPI_ACC_META_T const * cpi_acct_meta = &cpi_acct_metas[i];
    fd_pubkey_t const * pubkey = meta_keys[i];

    /* fd_vm_prepare_instruction checks privileges and reports missing keys
       after all metas have been translated. */
    ulong idx_in_txn = fd_vm_cpi_txn_idx( vm, pubkey, meta_callers[i], use_index, &indexed, &txn_index );
    if( FD_UNLIKELY( idx_in_txn==ULONG_MAX ) ) out_instr_acct_keys[i] = *pubkey;

    fd_instr_info_setup_instr_account( out_instr,
                                       acc_idx_seen,
                                       idx_in_txn!=ULONG_MAX ? (ushort)idx_in_txn : USHORT_MAX,
                                       idx_in_txn!=ULONG_MAX ? caller_map[ idx_in_txn ] : USHORT_MAX,
                                       i,
                                       VM_SYSCALL_CPI_ACC_META_IS_WRITABLE( cpi_acct_meta ),
                                       VM_SYSCALL_CPI_ACC_META_IS_SIGNER( cpi_acct_meta ) );

  }

  return FD_VM_SUCCESS;
}

/*
fd_vm_syscall_cpi_update_callee_acc_{rust/c} corresponds to solana_bpf_loader_program::syscalls::cpi::update_callee_account:
https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1265-L1339

(the copy of the account stored in the instruction context's
borrowed accounts cache)

This function should be called before the CPI instruction is executed. Its purpose is to
update the callee account's view of the given account with any changes the caller may made
to the account before the CPI instruction is executed.

The callee's view of the account is the borrowed accounts cache, so to update the
callee account we look up the account in the borrowed accounts cache and update it.

Parameters:
- vm: pointer to the virtual machine handle
- caller_account: translated caller account
- callee_acc: borrowed callee account
- out_must_update_caller: set when caller metadata must be updated after CPI
*/
/* fd_vm_syscall_cpi_translate_lamports_{abi} translates the address of
   the caller's lamports for acc_info.  Returns FD_VM_SUCCESS with the
   host address in *out_haddr, or the translation's error. */
#define VM_SYSCALL_CPI_TRANSLATE_LAMPORTS_FUNC FD_EXPAND_THEN_CONCAT2(fd_vm_syscall_cpi_translate_lamports_, VM_SYSCALL_CPI_ABI)
static int
VM_SYSCALL_CPI_TRANSLATE_LAMPORTS_FUNC( fd_vm_t *                         vm,
                                        VM_SYSCALL_CPI_ACC_INFO_T const * acc_info,
                                        void * *                          out_haddr ) {
  VM_SYSCALL_CPI_ACC_INFO_LAMPORTS( vm, acc_info, lamports_haddr );
  *out_haddr = lamports_haddr;
  return FD_VM_SUCCESS;
}

#define VM_SYCALL_CPI_UPDATE_CALLEE_ACC_FUNC FD_EXPAND_THEN_CONCAT2(fd_vm_syscall_cpi_update_callee_acc_, VM_SYSCALL_CPI_ABI)
static int
VM_SYCALL_CPI_UPDATE_CALLEE_ACC_FUNC( fd_vm_t *                          vm,
                                      fd_vm_cpi_caller_account_t const * caller_account,
                                      fd_borrowed_account_t *            callee_acc,
                                      uchar *                            out_must_update_caller ) {
  int err;
  *out_must_update_caller = 0;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1286-L1288 */
  /* A copy that the program has not touched, compared with the account:
     nothing that the fee payer's balance could decide (fd_exec_payer.h) */
  if( callee_acc->acc->lamports!=FD_LOAD( ulong, caller_account->lamports ) ) {
    err = fd_borrowed_account_set_lamports( callee_acc, FD_LOAD( ulong, caller_account->lamports ) );
    if( FD_UNLIKELY( err ) ) {
      FD_VM_ERR_FOR_LOG_INSTR( vm, err );
      return -1;
    }
  }

  /* Account data is modified in place; propagate the length.
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1290-L1319 */
  ulong prev_len = fd_borrowed_account_get_data_len( callee_acc );
  ulong post_len = FD_LOAD( ulong, caller_account->ref_to_len_in_vm );

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1293-L1316 */
  if( FD_UNLIKELY( prev_len!=post_len ) ) {
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1313 */
    err = fd_borrowed_account_set_data_length( callee_acc, post_len );
    if( FD_UNLIKELY( err ) ) {
      FD_VM_ERR_FOR_LOG_INSTR( vm, err );
      return -1;
    }
    /* Pointer to data may have changed, caller must be updated.
       https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1313-L1315 */
    *out_must_update_caller = 1;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1331-L1336 */
  if( FD_UNLIKELY( memcmp( fd_borrowed_account_get_owner( callee_acc ), caller_account->owner, sizeof(fd_pubkey_t) ) ) ) {
    err = fd_borrowed_account_set_owner( callee_acc, caller_account->owner );
    if( FD_UNLIKELY( err ) ) {
      FD_VM_ERR_FOR_LOG_INSTR( vm, err );
      return -1;
    }
    /* Caller gave ownership and thus write access away, so caller must be updated.
       https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1333-L1335 */
    *out_must_update_caller = 1;
  }

  return FD_VM_SUCCESS;
}

/*
fd_vm_syscall_cpi_translate_and_update_accounts_ mirrors the behaviour of
solana_program_runtime::cpi::SyscallInvokeSigned::translate_accounts_common:
https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1151-L1263

It translates the caller accounts to the host address space.  The
syscall entrypoint updates the callee accounts after translation.

Parameters:
- vm: pointer to the virtual machine handle
- instruction_accounts: array of instruction accounts
- instruction_accounts_cnt: length of the instruction_accounts array
- account_infos: array of account infos
- account_infos_length: length of the account_infos array

Populates:
- translated_accounts: the translated account entries
- out_len: number of translated account entries
*/
#define VM_SYSCALL_CPI_TRANSLATE_AND_UPDATE_ACCOUNTS_FUNC FD_EXPAND_THEN_CONCAT2(fd_vm_syscall_cpi_translate_and_update_accounts_, VM_SYSCALL_CPI_ABI)
static int
VM_SYSCALL_CPI_TRANSLATE_AND_UPDATE_ACCOUNTS_FUNC(
                              fd_vm_t *                         vm,
                              fd_instruction_account_t const *  instruction_accounts,
                              ulong const                       instruction_accounts_cnt,
                              ulong                             acct_infos_va,
                              fd_pubkey_t const * *             account_info_keys, /* same length as account_infos_length */
                              ulong const *                     account_info_w0,   /* first ulong of each account_info_keys[j] */
                              fd_cpi_key_index_t const *        info_index,
                              VM_SYSCALL_CPI_ACC_INFO_T const * account_infos,
                              ulong const                       account_infos_length,
                              fd_vm_cpi_translated_account_t *  translated_accounts,
                              ulong *                           out_len ) {
  for( ulong i=0UL; i<instruction_accounts_cnt; i++ ) {
    if( i!=instruction_accounts[i].index_in_callee ) {
      /* Skip duplicate accounts */
      continue;
    }

    /* `fd_vm_prepare_instruction()` will always set up a valid index for `index_in_caller`, so we can access the borrowed account directly.
       A borrowed account will always have non-NULL meta (if the account doesn't exist, `fd_executor_setup_accounts_for_txn()`
       will set its meta up) */

    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1197 */
    fd_guarded_borrowed_account_t callee_acct = {0};
    FD_TRY_BORROW_INSTR_ACCOUNT_DEFAULT_ERR_CHECK( vm->instr_ctx, instruction_accounts[i].index_in_caller, &callee_acct );

    fd_pubkey_t const *      account_key = (fd_pubkey_t*)callee_acct.acc->pubkey;

    /* If the account is known and executable, we only need to consume the compute units.
       Executable accounts can't be modified, so we don't need to update the callee account. */
    if( fd_borrowed_account_is_executable( &callee_acct ) ) {
      // FIXME: should this be FD_VM_CU_MEM_OP_UPDATE? Changing this changes the CU behaviour from main (because of the base cost)
      FD_VM_CU_UPDATE( vm, callee_acct.acc->data_len / FD_VM_CPI_BYTES_PER_UNIT );
      continue;
    }

    /* FIXME: we should not need to drop the account here to avoid a double borrow.
       Instead, we should borrow the account before entering this function. */
    fd_borrowed_account_drop( &callee_acct );

    /* Select the first matching AccountInfo, including for duplicate keys.
       https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1210 */
    ushort j = fd_cpi_info_key_find( info_index, account_info_keys, account_info_w0, account_key );
    if( FD_LIKELY( j!=USHORT_MAX ) ) {
      fd_vm_cpi_translated_account_t * translated_account = translated_accounts + *out_len;
      fd_vm_cpi_caller_account_t *     caller_account     = &translated_account->caller_account;
      ushort                           index_in_caller    = instruction_accounts[i].index_in_caller;
      translated_account->index_in_caller                 = index_in_caller;
      translated_account->update_caller_account_info      = (uchar)!!instruction_accounts[i].is_writable;

      /* Logically this check isn't ever going to fail due to how the
         account_info_keys array is set up.  We replicate the check for
         clarity and also to guard against accidental violation of the
         assumed invariant in the future.
         https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1224-L1227
       */
      if( FD_UNLIKELY( j >= account_infos_length ) ) {
        FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_INVALID_LENGTH );
        return FD_VM_SYSCALL_ERR_INVALID_LENGTH;
      }

      /* The following implements the checks in from_account_info which
         is invoked as do_translate() in translate_and_update_accounts()
         https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1229-L1239
       */
      ////// BEGIN from_account_info

      fd_vm_acc_region_meta_t const acc_region_meta = fd_vm_acc_meta( vm, index_in_caller );
      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L377-L388 */
      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L377-L382 */
      ulong expected_pubkey_vaddr = acc_region_meta.vm_key_addr;
      /* Max msg_sz: 40 + 18 + 18 = 76 < 127 */
      VM_SYSCALL_CPI_CHECK_ACCOUNT_INFO_POINTER_FIELD_MAX_54(vm, account_infos[j].pubkey_addr, expected_pubkey_vaddr, "key");

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L383-L388 */
      ulong expected_owner_vaddr = acc_region_meta.vm_owner_addr;
      /* Max msg_sz: 42 + 18 + 18 = 78 < 127 */
      VM_SYSCALL_CPI_CHECK_ACCOUNT_INFO_POINTER_FIELD_MAX_54(vm, account_infos[j].owner_addr, expected_owner_vaddr, "owner");

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L392-L408 */
      VM_SYSCALL_CPI_ACC_INFO_LAMPORTS_VADDR( vm, (account_infos + j), lamports_vaddr );
      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L396-L405  */
      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L396-L398
         Check that the account's lamports Rc<RefCell<&mut u64>> is not
         stored in the account region. Because a refcell is only present if
         the Rust SDK is used, we only need to check this for the Rust ABI. */
      #ifdef VM_SYSCALL_CPI_ACC_INFO_LAMPORTS_RC_REFCELL_VADDR
      VM_SYSCALL_CPI_ACC_INFO_LAMPORTS_RC_REFCELL_VADDR( vm, (account_infos + j), lamports_rc_vaddr )
      if ( FD_UNLIKELY( lamports_rc_vaddr >= FD_VM_MEM_MAP_INPUT_REGION_START ) ) {
        FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_INVALID_POINTER );
        return FD_VM_SYSCALL_ERR_INVALID_POINTER;
      }
      #endif

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L400-L405 */
      ulong expected_lamports_vaddr = acc_region_meta.vm_lamports_addr;
      /* Max msg_sz: 45 + 18 + 18 = 81 < 127 */
      VM_SYSCALL_CPI_CHECK_ACCOUNT_INFO_POINTER_FIELD_MAX_54(vm, lamports_vaddr, expected_lamports_vaddr, "lamports");

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L407
         The address was just checked to be this account's own
         serialized lamports.  The runtime reads it to bring the account
         up to date before the call and writes it back after; the
         program sees neither value through this translation, so an
         access tracker is told it is the runtime's. */
      void * lamports_haddr = (void *)fd_vm_cpi_header_haddr( vm, acc_region_meta.region_idx, lamports_vaddr, sizeof(ulong) );
      if( FD_UNLIKELY( !lamports_haddr || !fd_ulong_is_aligned( (ulong)lamports_haddr, alignof(ulong) ) ) ) {
        fd_vm_mvcc_tls_runtime_access = 1;
        int lamports_err = VM_SYSCALL_CPI_TRANSLATE_LAMPORTS_FUNC( vm, account_infos + j, &lamports_haddr );
        fd_vm_mvcc_tls_runtime_access = 0;
        if( FD_UNLIKELY( lamports_err ) ) return lamports_err;
      }
      caller_account->lamports = lamports_haddr;

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L410-L414
       */
      void * owner_haddr = (void *)fd_vm_cpi_header_haddr( vm, acc_region_meta.region_idx, (account_infos + j)->owner_addr, sizeof(fd_pubkey_t) );
      if( FD_UNLIKELY( !owner_haddr ) ) owner_haddr = FD_VM_MEM_HADDR_ST( vm, (account_infos + j)->owner_addr, alignof(uchar), sizeof(fd_pubkey_t) );
      caller_account->owner = owner_haddr;

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L416-L428
       */
      VM_SYSCALL_CPI_ACC_INFO_DATA_VADDR( vm, (account_infos + j), data_vaddr );

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L429-L434 */
      VM_SYSCALL_CPI_CHECK_ACCOUNT_INFO_POINTER_FIELD_MAX_54(
        vm, data_vaddr, acc_region_meta.vm_data_addr, "data");

      #ifdef VM_SYSCALL_CPI_ACC_INFO_DATA_LEN_VADDR
      /* Rust ABI
         https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L162-L164 */
      VM_SYSCALL_CPI_ACC_INFO_DATA_LEN_VADDR( vm, (account_infos + j), data_len_vaddr );
      (void)acct_infos_va;
      #else
      /* C ABI
         https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L529-L535 */
      ulong data_len_vaddr = vm_syscall_cpi_data_len_vaddr_c(
        fd_ulong_sat_add( acct_infos_va, fd_ulong_sat_mul( j, VM_SYSCALL_CPI_ACC_INFO_SIZE ) ),
        (ulong)&((account_infos + j)->data_sz),
        (ulong)(account_infos + j)
      );
      #endif

      /* Rust ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L436-L441
         C    ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L536-L541 */
      if( FD_UNLIKELY( data_len_vaddr >= FD_VM_MEM_MAP_INPUT_REGION_START ) ) {
        FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_INVALID_POINTER );
        return FD_VM_SYSCALL_ERR_INVALID_POINTER;
      }

      /* Rust ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L466
         C ABI:    https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L561 */
      caller_account->vm_data_vaddr = data_vaddr;

      /* Rust ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L442-L446
         C ABI:    https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L542-L543 */
      void * data_len = FD_VM_MEM_HADDR_ST( vm, data_len_vaddr, 1UL, sizeof(ulong) );
      caller_account->ref_to_len_in_vm = data_len;

      /* Rust ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L447-L457
         C ABI:    https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L544-L554

         Both ABIs call CallerAccount::get_serialized_data:
         https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L299-L358 */

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L319-L327 */
      ulong address_space_reserved_for_account;
      if( vm->is_deprecated ) {
        address_space_reserved_for_account = acc_region_meta.original_data_len;
      } else {
        address_space_reserved_for_account = fd_ulong_sat_add( acc_region_meta.original_data_len, MAX_PERMITTED_DATA_INCREASE );
      }
      if( FD_UNLIKELY( FD_LOAD( ulong, data_len ) > address_space_reserved_for_account ) ) {
        FD_VM_ERR_FOR_LOG_INSTR( vm, FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC );
        return -1;
      }

      /* Rust ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L464
         C ABI:    https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L559 */
      caller_account->orig_data_len = acc_region_meta.original_data_len;

      ////// END from_account_info

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1241-L1244 */
      FD_VM_CU_UPDATE( vm, FD_LOAD( ulong, data_len ) / FD_VM_CPI_BYTES_PER_UNIT );
      (*out_len)++;
    } else {
      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1253-L1258 */
      FD_BASE58_ENCODE_32_BYTES( account_key->uc, id_b58 );
      fd_log_collector_msg_many( vm->instr_ctx, 2, "Instruction references an unknown account ", 42UL, id_b58, id_b58_len );
      FD_VM_ERR_FOR_LOG_INSTR( vm, FD_EXECUTOR_INSTR_ERR_MISSING_ACC );
      return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
    }
  }

  return FD_VM_SUCCESS;
}

/* fd_vm_cpi_update_caller_acc_{rust/c} mirrors the behaviour of
solana_bpf_loader_program::syscalls::cpi::update_caller_account:
https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1384-L1474

This method should be called after a CPI instruction execution has
returned. It updates the given caller account info with any changes the callee
has made to this account during execution, so that those changes are
reflected in the rest of the caller's execution.

Those changes will be in the instructions borrowed accounts cache.

Parameters:
- vm: handle to the vm
- caller_account: translated caller account to update
- borrowed_callee_acc: already-borrowed callee account
*/
#define VM_SYSCALL_CPI_UPDATE_CALLER_ACC_FUNC FD_EXPAND_THEN_CONCAT2(fd_vm_cpi_update_caller_acc_, VM_SYSCALL_CPI_ABI)
static int
VM_SYSCALL_CPI_UPDATE_CALLER_ACC_FUNC( fd_vm_t *                          vm,
                                       fd_vm_cpi_caller_account_t *       caller_account,
                                       fd_borrowed_account_t *            borrowed_callee_acc ) {

  /* Update the caller account lamports with the value from the callee
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1400 */
  FD_STORE( ulong, caller_account->lamports, borrowed_callee_acc->acc->lamports );

  /* Update the caller account owner with the value from the callee
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1401 */
  fd_memcpy( caller_account->owner, borrowed_callee_acc->acc->owner, sizeof(fd_pubkey_t) );

  /* Update the caller account data with the value from the callee
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1403-L1404 */
  ulong prev_len = FD_LOAD( ulong, caller_account->ref_to_len_in_vm );
  ulong post_len = borrowed_callee_acc->acc->data_len;

  /* With the deprecated loader, the reserved space equals the original
     length.
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1405-L1407 */
  ulong address_space_reserved_for_account;
  if( vm->is_deprecated ) {
    address_space_reserved_for_account = caller_account->orig_data_len;
  } else {
    address_space_reserved_for_account = fd_ulong_sat_add( caller_account->orig_data_len, MAX_PERMITTED_DATA_INCREASE );
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1409-L1417 */
  if( post_len > address_space_reserved_for_account ) {
    ulong max_increase = fd_ulong_sat_sub( address_space_reserved_for_account, caller_account->orig_data_len );
    fd_log_collector_printf_dangerous_max_127( vm->instr_ctx, "Account data size realloc limited to %lu in inner instructions", max_increase );
    FD_VM_ERR_FOR_LOG_INSTR( vm, FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC );
    return FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1420-L1458 */
  if( prev_len != post_len ) {
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1446-L1447 */
    FD_STORE( ulong, caller_account->ref_to_len_in_vm, post_len );

    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1449-L1457 */
    void * caller_len = FD_VM_MEM_HADDR_ST( vm, fd_ulong_sat_sub(caller_account->vm_data_vaddr, sizeof(ulong)), alignof(ulong), sizeof(ulong) );
    FD_STORE( ulong, caller_len, post_len );
  }

  return FD_VM_SUCCESS;
}

/* fd_vm_syscall_cpi_plan_{rust/c} makes all checks of a CPI up to the call
   in one pass over its accounts.  It answers only for calls that pass
   all of them and need nothing done to an account first.  If it returns
   0, nothing has changed that a program or the runtime could tell, and
   the syscall does its steps one by one: they find which error comes
   first, what it costs and what it logs.

   On success, instr is the instruction to execute, out holds the first
   mention of each account, *out_writable selects those to bring back to
   the caller and *out_cu is the cost up to the call.  All are what the
   steps of the syscall would have made
   (EMBERDANCER_CPI_PLAN=verify compares them). */
#define VM_SYSCALL_CPI_PLAN_FUNC FD_EXPAND_THEN_CONCAT2(fd_vm_syscall_cpi_plan_, VM_SYSCALL_CPI_ABI)
static __attribute__((noinline)) int
VM_SYSCALL_CPI_PLAN_FUNC( fd_vm_t *          vm,
                          ulong              instruction_va,
                          ulong              acct_infos_va,
                          ulong              acct_info_cnt,
                          ulong              signers_seeds_va,
                          ulong              signers_seeds_cnt,
                          fd_instr_info_t *  instr,
                          fd_vm_cpi_back_t * out,
                          ulong *            out_writable,
                          ulong *            out_cu ) {
  fd_exec_instr_ctx_t const * ctx     = vm->instr_ctx;
  fd_instr_info_t const *     caller  = ctx->instr;
  fd_txn_out_t const *        txn_out = ctx->txn_out;
  fd_pubkey_t const *         keys    = txn_out->accounts.keys;

# define PROBE( va, sz )          fd_vm_mem_haddr( vm, (va), (sz), vm->region_haddr, vm->region_ld_sz, 0, 0UL )
# define PROBE_ALIGNED( T, var, va, align, sz )                             \
  T const * var = (T const *)PROBE( (va), (sz) );                           \
  if( FD_UNLIKELY( !var || !fd_ulong_is_aligned( (ulong)var, (align) ) ) ) return 0

  /* The instruction */
  PROBE_ALIGNED( VM_SYSCALL_CPI_INSTR_T, ix, instruction_va, VM_SYSCALL_CPI_INSTR_ALIGN, VM_SYSCALL_CPI_INSTR_SIZE );
  ulong const meta_cnt = VM_SYSCALL_CPI_INSTR_ACCS_LEN( ix );
  ulong const data_sz  = VM_SYSCALL_CPI_INSTR_DATA_LEN( ix );
  if( FD_UNLIKELY( !meta_cnt || meta_cnt>FD_VM_CPI_PLAN_META_MAX || data_sz>FD_RUNTIME_CPI_MAX_INSTR_DATA_LEN ||
                   !acct_info_cnt || acct_info_cnt>FD_VM_CPI_PLAN_INFO_MAX || signers_seeds_cnt>FD_CPI_MAX_SIGNER_CNT ) ) return 0;
  PROBE_ALIGNED( VM_SYSCALL_CPI_ACC_META_T, metas, VM_SYSCALL_CPI_INSTR_ACCS_ADDR( ix ), VM_SYSCALL_CPI_ACC_META_ALIGN, meta_cnt*VM_SYSCALL_CPI_ACC_META_SIZE );
  uchar const * data = NULL;
  if( FD_LIKELY( data_sz ) ) {
    data = (uchar const *)PROBE( VM_SYSCALL_CPI_INSTR_DATA_ADDR( ix ), data_sz );
    if( FD_UNLIKELY( !data ) ) return 0;
  }

  /* The account infos.  Every one points to the key of one of the
     caller's accounts, where it was serialized, and the program did not
     change it.  For transaction account t, pos[t] starts at UCHAR_MAX.
     Its first info j puts META_MAX+j there.  Its first meta i consumes
     that info and puts i there for all later mentions. */
  ulong const infos_sz = acct_info_cnt*VM_SYSCALL_CPI_ACC_INFO_SIZE;
  if( FD_UNLIKELY( fd_ulong_sat_add( acct_infos_va, infos_sz )>=FD_VM_MEM_MAP_INPUT_REGION_START ) ) return 0;
  PROBE_ALIGNED( VM_SYSCALL_CPI_ACC_INFO_T, infos, acct_infos_va, VM_SYSCALL_CPI_ACC_INFO_ALIGN, infos_sz );

  uchar pos     [ FD_TXN_ACCT_ADDR_MAX ];
  uchar info_txn[ FD_VM_CPI_PLAN_INFO_MAX ];
  ulong info_hdr[ FD_VM_CPI_PLAN_INFO_MAX ];
  memset( pos, 0xff, sizeof(pos) );
  fd_vm_cpi_key_dir_fill( vm );
  for( ulong j=0UL; j<acct_info_cnt; j++ ) {
    ulong k;
    ulong hdr = fd_vm_cpi_plan_header( vm, infos[ j ].pubkey_addr, &k );
    if( FD_UNLIKELY( !hdr ) ) return 0;
    ulong t = (ulong)caller->accounts[ k ].index_in_transaction;
    if( FD_UNLIKELY( t>=txn_out->accounts.cnt || !fd_pubkey_eq( &((abiv1_acc_t const *)hdr)->key, &keys[ t ] ) ) ) return 0;
    info_txn[ j ] = (uchar)t;
    info_hdr[ j ] = hdr;
    if( FD_LIKELY( pos[ t ]==UCHAR_MAX ) ) pos[ t ] = (uchar)( FD_VM_CPI_PLAN_META_MAX+j );
  }

  /* The program: the one that was called last, one of the infos, or any
     account of the caller */
  ushort              prog_hint = USHORT_MAX;
  fd_pubkey_t const * prog_key  = (fd_pubkey_t const *)VM_SYSCALL_CPI_PLAN_PROGRAM_ID( vm, ix, prog_hint );
  if( FD_UNLIKELY( !prog_key ) ) return 0;
  ulong const prog_w0  = FD_LOAD( ulong, prog_key->uc );
  ulong       prog_idx = (ulong)vm->last_callee;
  if( prog_hint!=USHORT_MAX ) prog_idx = (ulong)caller->accounts[ prog_hint ].index_in_transaction;
  if( FD_UNLIKELY( prog_idx>=txn_out->accounts.cnt || keys[ prog_idx ].ul[ 0 ]!=prog_w0 || !fd_pubkey_eq( prog_key, &keys[ prog_idx ] ) ) ) {
    ulong j = acct_info_cnt;
    while( j && keys[ info_txn[ j-1UL ] ].ul[ 0 ]!=prog_w0 ) j--;
    if( j ) prog_idx = info_txn[ j-1UL ];
    if( FD_UNLIKELY( !j || !fd_pubkey_eq( prog_key, &keys[ prog_idx ] ) ) ) prog_idx = fd_runtime_find_index_of_account( txn_out, prog_key );
  }
  if( FD_UNLIKELY( prog_idx>=FD_TXN_ACCT_ADDR_MAX || vm->txn_dir[ prog_idx ]==UCHAR_MAX ) ) return 0;
  if( FD_UNLIKELY( !fd_vm_cpi_plan_may_call( prog_w0 ) && !fd_vm_syscall_cpi_check_authorized_program( prog_key, data, data_sz ) ) ) return 0;
  vm->last_callee = (uchar)prog_idx;

  /* The signers */
  fd_pubkey_t signers[ FD_CPI_MAX_SIGNER_CNT ];
  if( signers_seeds_cnt ) {
    PROBE_ALIGNED( fd_vm_vec_t, lists, signers_seeds_va, FD_VM_ALIGN_RUST_SLICE_U8_REF, signers_seeds_cnt*FD_VM_VEC_SIZE );
    for( ulong q=0UL; q<signers_seeds_cnt; q++ ) {
      void const * seed   [ FD_VM_PDA_SEEDS_MAX ];
      ulong        seed_sz[ FD_VM_PDA_SEEDS_MAX ];
      ulong const  seed_cnt = lists[ q ].len;
      if( FD_UNLIKELY( !seed_cnt || seed_cnt>FD_VM_PDA_SEEDS_MAX ) ) return 0;
      PROBE_ALIGNED( fd_vm_vec_t, seeds, lists[ q ].addr, FD_VM_ALIGN_RUST_SLICE_U8_REF, seed_cnt*FD_VM_VEC_SIZE );
      for( ulong r=0UL; r<seed_cnt; r++ ) {
        seed   [ r ] = NULL;
        seed_sz[ r ] = seeds[ r ].len;
        if( FD_UNLIKELY( seed_sz[ r ]>FD_VM_PDA_SEED_MEM_MAX ) ) return 0;
        if( FD_UNLIKELY( !seed_sz[ r ] ) ) continue;
        seed[ r ] = (void const *)PROBE( seeds[ r ].addr, seed_sz[ r ] );
        if( FD_UNLIKELY( !seed[ r ] ) ) return 0;
      }
      if( FD_UNLIKELY( fd_vm_derive_pda_memo( vm, &keys[ caller->program_id ], seed, seed_sz, seed_cnt, &signers[ q ] ) ) ) return 0;
    }
  }

  ulong cu = get_cpi_invoke_unit_cost() +
             data_sz/FD_VM_CPI_BYTES_PER_UNIT +
             meta_cnt*FD_VM_RUST_ACCOUNT_META_SIZE/FD_VM_CPI_BYTES_PER_UNIT +
             acct_info_cnt*FD_VM_ACCOUNT_INFO_BYTE_SIZE/FD_VM_CPI_BYTES_PER_UNIT;

  /* The accounts of the instruction, and what each may do: all that any
     mention of it asks for.  The caller has to be allowed to do the same,
     or sign for it: so it is if each mention is allowed by itself. */
  ulong dups     = 0UL;
  ulong writable = 0UL;
  for( ulong i=0UL; i<meta_cnt; i++ ) {
    VM_SYSCALL_CPI_ACC_META_T const * meta = &metas[ i ];
    uint const is_signer   = VM_SYSCALL_CPI_ACC_META_IS_SIGNER  ( meta );
    uint const is_writable = VM_SYSCALL_CPI_ACC_META_IS_WRITABLE( meta );
    if( FD_UNLIKELY( ( is_signer|is_writable )>1U ) ) return 0;

    /* C metas often point to the very key already translated and
       compared above.  No guest memory has been written since.  A
       different address or an inline Rust key needs its own compare. */
    ulong t = i<acct_info_cnt ? (ulong)info_txn[ i ] : 0UL;
    if( FD_UNLIKELY( i>=acct_info_cnt || !VM_SYSCALL_CPI_PLAN_SAME_KEY( meta, &infos[ i ] ) ) ) {
      ushort hint = USHORT_MAX;
      fd_pubkey_t const * key = (fd_pubkey_t const *)VM_SYSCALL_CPI_PLAN_META_KEY( vm, meta, hint );
      if( FD_UNLIKELY( !key ) ) return 0;
      if( hint!=USHORT_MAX ) {
        ulong h = caller->accounts[ hint ].index_in_transaction;
        if( h<txn_out->accounts.cnt ) t = h;
      }
      if( FD_UNLIKELY( !fd_pubkey_eq( key, &keys[ t ] ) ) ) {
        ulong const w0 = FD_LOAD( ulong, key->uc );
        ulong       j  = 0UL;
        while( j<acct_info_cnt && keys[ info_txn[ j ] ].ul[ 0 ]!=w0 ) j++;
        t = j<acct_info_cnt ? (ulong)info_txn[ j ] : ULONG_MAX;
        if( FD_UNLIKELY( t==ULONG_MAX || !fd_pubkey_eq( key, &keys[ t ] ) ) ) t = fd_runtime_find_index_of_account( txn_out, key );
        if( FD_UNLIKELY( t>=FD_TXN_ACCT_ADDR_MAX ) ) return 0;
      }
    }
    ulong const c = (ulong)vm->txn_dir[ t ];
    if( FD_UNLIKELY( c==UCHAR_MAX ) ) return 0;
    fd_instruction_account_t const * ca = &caller->accounts[ c ];

    if( FD_UNLIKELY( is_writable && !ca->is_writable ) ) return 0;
    if( is_signer && !ca->is_signer && FD_UNLIKELY( !fd_vm_syscall_cpi_is_signer( &keys[ t ], signers, signers_seeds_cnt ) ) ) return 0;

    instr->accounts[ i ] = fd_instruction_account_init( (ushort)t, (ushort)c, (ushort)i, (uchar)is_writable, (uchar)is_signer );
    ulong const first = pos[ t ];
    if( FD_UNLIKELY( first<FD_VM_CPI_PLAN_META_MAX ) ) {
      fd_instruction_account_t * f = &instr->accounts[ first ];
      f->is_writable = (uchar)( f->is_writable|is_writable );
      f->is_signer   = (uchar)( f->is_signer  |is_signer   );
      writable |= (ulong)is_writable << first;
      instr->is_duplicate[ i ] = 1;
      dups |= 1UL << i;
      continue;
    }
    pos[ t ]                 = (uchar)i;
    instr->is_duplicate[ i ] = 0;

    if( FD_UNLIKELY( ctx->runtime->accounts.refcnt[ t ] ) ) return 0;
    fd_acc_t const * acc = txn_out->accounts.account[ t ];
    if( acc->executable ) {
      if( FD_UNLIKELY( ca->is_writable ) ) return 0; /* a loader could move its data: fd_vm_cpi_remap_moved_accounts */
      out[ i ].hdr = 0UL;
      cu += acc->data_len/FD_VM_CPI_BYTES_PER_UNIT;
      continue;
    }
    if( FD_UNLIKELY( first==UCHAR_MAX ) ) return 0;
    ulong const                       j        = first-FD_VM_CPI_PLAN_META_MAX;
    VM_SYSCALL_CPI_ACC_INFO_T const * info     = &infos[ j ];
    ulong const                       key_va   = info->pubkey_addr;
    fd_vm_acc_region_meta_t const     m        = fd_vm_acc_meta( vm, c );
    abiv1_acc_t const *               hdr      = (abiv1_acc_t const *)info_hdr[ j ];
    ulong                             lamports_va, data_va;
    ulong const *                     len      = VM_SYSCALL_CPI_PLAN_INFO( vm, info, acct_infos_va+j*VM_SYSCALL_CPI_ACC_INFO_SIZE, &lamports_va, &data_va );
    if( FD_UNLIKELY( !len ) ) return 0;

    /* The pointers have to be those that the serializer handed out, for
       the header's fields and what is behind it */
    if( FD_UNLIKELY( ( key_va          !=m.vm_key_addr                                                           ) |
                     ( info->owner_addr!=key_va+offsetof(abiv1_acc_t, owner   )-offsetof(abiv1_acc_t, key)       ) |
                     ( lamports_va     !=key_va+offsetof(abiv1_acc_t, lamports)-offsetof(abiv1_acc_t, key)       ) |
                     ( data_va         !=key_va+sizeof(abiv1_acc_t)            -offsetof(abiv1_acc_t, key)       ) |
                     ( info->owner_addr!=m.vm_owner_addr ) | ( lamports_va!=m.vm_lamports_addr ) | ( data_va!=m.vm_data_addr ) ) ) return 0;

    /* The account as the caller left it is the account as it is: there
       is nothing to take over before the call */
    ulong const data_len = *len;
    if( FD_UNLIKELY( ( hdr->lamports!=acc->lamports ) |
                     ( data_len     !=acc->data_len ) |
                     ( data_len>m.original_data_len+MAX_PERMITTED_DATA_INCREASE ) |
                     !fd_ulong_is_aligned( (ulong)hdr, 8UL ) ) ) return 0;
    if( FD_UNLIKELY( !fd_pubkey_eq( &hdr->owner, fd_type_pun_const( acc->owner ) ) ) ) return 0;
    cu += data_len/FD_VM_CPI_BYTES_PER_UNIT;
    out[ i ] = (fd_vm_cpi_back_t){ .hdr = (ulong)hdr, .len = (ulong)len };
    writable |= (ulong)is_writable << i;
  }
  if( FD_UNLIKELY( cu>vm->cu ) ) return 0;

  /* First mentions already hold the union.  Propagate it only to the
     later mentions, once the last of them has had its say. */
  for( ; dups; dups=fd_ulong_pop_lsb( dups ) ) {
    ulong                            i = (ulong)fd_ulong_find_lsb( dups );
    fd_instruction_account_t const * f = &instr->accounts[ pos[ instr->accounts[ i ].index_in_transaction ] ];
    instr->accounts[ i ].is_writable = f->is_writable;
    instr->accounts[ i ].is_signer   = f->is_signer;
  }

  instr->program_id   = (uchar)prog_idx;
  instr->stack_height = (uchar)( ctx->runtime->instr.stack_sz+1 );
  instr->data_sz      = (ushort)data_sz;
  instr->acct_cnt     = (ushort)meta_cnt;
  if( FD_LIKELY( data_sz ) ) fd_memcpy( instr->data, data, data_sz );
  *out_writable = writable;
  *out_cu       = cu;
  return 1;
# undef PROBE_ALIGNED
# undef PROBE
}

/* fd_vm_syscall_cpi_{rust/c} is the entrypoint for the sol_invoke_signed_{rust/c} syscalls.

The bulk of the high-level logic mirrors Solana's cpi_common entrypoint function at
https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L981-L1093

100-foot flow:
- Translate the CPI ABI structures to the FD runtime's instruction format
- Update the callee accounts with any changes made by the caller prior to this CPI instruction
- Dispatch the instruction to the FD runtime (actually making the CPI call)
- Update the caller accounts with any changes made by the callee during CPI execution

Parameters:
- vm: pointer to the virtual machine handle
- instruction_va: vm address of the instruction to execute, which will be in the language-specific ABI format.
- acct_infos_va: vm address of the account infos, which will be in the language-specific ABI format.
- acct_info_cnt: number of account infos
- signers_seeds_va: vm address of the signers seeds
- signers_seeds_cnt: number of signers seeds
*/
#define VM_SYSCALL_CPI_ENTRYPOINT FD_EXPAND_THEN_CONCAT2(fd_vm_syscall_cpi_, VM_SYSCALL_CPI_ABI)
int
VM_SYSCALL_CPI_ENTRYPOINT( void *  _vm,
                           ulong   instruction_va,
                           ulong   acct_infos_va,
                           ulong   acct_info_cnt,
                           ulong   signers_seeds_va,
                           ulong   signers_seeds_cnt ) {
  long const regime0 = fd_tickcount();

  fd_vm_t * vm = (fd_vm_t *)_vm;

  int                            err;
  int                            planned = 0;
  fd_instr_info_t *              instruction_to_execute;
  fd_vm_cpi_translated_account_t translated_accounts[ FD_TXN_INSTR_ACCT_MAX ];
  ulong                          translated_accounts_len = 0UL;
  fd_vm_cpi_back_t               back[ FD_VM_CPI_PLAN_META_MAX ];
  ulong                          writable = 0UL;
  ulong                          own_cnt;

  int const plan_mode = fd_vm_cpi_plan_mode( vm );
  if( FD_LIKELY( plan_mode ) ) {
    ulong plan_cu;
    instruction_to_execute = &vm->instr_ctx->runtime->instr.trace[ vm->instr_ctx->runtime->instr.trace_length ];
    if( FD_LIKELY( VM_SYSCALL_CPI_PLAN_FUNC( vm, instruction_va, acct_infos_va, acct_info_cnt, signers_seeds_va, signers_seeds_cnt,
                                             instruction_to_execute, back, &writable, &plan_cu ) ) ) {
      fd_vm_cpi_plan_stat.planned++;
      if( FD_LIKELY( plan_mode==FD_VM_CPI_PLAN_ON ) ) {
        vm->instr_ctx->runtime->instr.trace_length++;
        vm->cu -= plan_cu;
        own_cnt = fd_accdb_own_cnt;
        planned = 1;
        goto execute;
      }
      translated_accounts_len = fd_vm_cpi_plan_translate( vm, instruction_to_execute, back, translated_accounts );
      fd_vm_cpi_plan_keep( vm, instruction_to_execute, translated_accounts, translated_accounts_len, plan_cu );
    } else {
      fd_vm_cpi_plan_stat.stock++;
    }
    translated_accounts_len = 0UL;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L994-L995 */
  FD_VM_CU_UPDATE( vm, get_cpi_invoke_unit_cost() );

  /* Translate instruction ********************************************/
  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1002
     Rust ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L643-L704
     C    ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L780-L866 */

  /* Translating the CPI instruction
     Rust ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L649
     C    ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L791 */
  VM_SYSCALL_CPI_INSTR_T const * cpi_instruction =
    FD_VM_MEM_HADDR_LD( vm, instruction_va, VM_SYSCALL_CPI_INSTR_ALIGN, VM_SYSCALL_CPI_INSTR_SIZE );

  /* This needs to be here for the C ABI
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L793
   */
  fd_vm_cpi_key_dir_fill( vm );
  ushort program_caller = USHORT_MAX;
  fd_pubkey_t const * program_id = fd_type_pun_const( VM_SYSCALL_CPI_INSTR_PROGRAM_ID( vm, cpi_instruction, program_caller ) );

  /* Translate CPI account metas
     Rust ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L650-L655
     C    ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L794-L799 */
  VM_SYSCALL_CPI_ACC_META_T const * cpi_account_metas =
    FD_VM_MEM_SLICE_HADDR_LD( vm, VM_SYSCALL_CPI_INSTR_ACCS_ADDR( cpi_instruction ),
                              VM_SYSCALL_CPI_ACC_META_ALIGN,
                              fd_ulong_sat_mul( VM_SYSCALL_CPI_INSTR_ACCS_LEN( cpi_instruction ), VM_SYSCALL_CPI_ACC_META_SIZE ) );

  /* Translate instruction data
     Rust ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L656-L661
     C    ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L800 */

  uchar const * data = FD_VM_MEM_SLICE_HADDR_LD(
    vm, VM_SYSCALL_CPI_INSTR_DATA_ADDR( cpi_instruction ),
    FD_VM_ALIGN_RUST_U8,
    VM_SYSCALL_CPI_INSTR_DATA_LEN( cpi_instruction ));


  /* Instruction checks
     Rust ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L663
     C    ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L802 */

  err = fd_vm_syscall_cpi_check_instruction( VM_SYSCALL_CPI_INSTR_ACCS_LEN( cpi_instruction ), VM_SYSCALL_CPI_INSTR_DATA_LEN( cpi_instruction ) );
  if( FD_UNLIKELY( err ) ) {
    FD_VM_ERR_FOR_LOG_SYSCALL( vm, err );
    return err;
  }

  /* Agave consumes CU in translate_instruction
     Rust ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L665-L667
     C    ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L804-L806 */
  ulong total_cu_translation_cost = VM_SYSCALL_CPI_INSTR_DATA_LEN( cpi_instruction ) / FD_VM_CPI_BYTES_PER_UNIT;

  /* Rust ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L669-L678
     C    ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L808-L818 */
  /* Agave bills the same regardless of ABI */
  ulong account_meta_translation_cost =
    fd_ulong_sat_mul(
      VM_SYSCALL_CPI_INSTR_ACCS_LEN( cpi_instruction ),
      FD_VM_RUST_ACCOUNT_META_SIZE ) /
    FD_VM_CPI_BYTES_PER_UNIT;
  total_cu_translation_cost = fd_ulong_sat_add( total_cu_translation_cost, account_meta_translation_cost );
  FD_VM_CU_UPDATE( vm, total_cu_translation_cost );

  /* Rust ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L680-L697
     C    ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L838-L862 */
  fd_pubkey_t const * meta_keys   [ FD_TXN_INSTR_ACCT_MAX ];
  ushort              meta_callers[ FD_TXN_INSTR_ACCT_MAX ];
  for( ulong i=0UL; i<VM_SYSCALL_CPI_INSTR_ACCS_LEN( cpi_instruction ); i++ ) {
    VM_SYSCALL_CPI_ACC_META_T const * cpi_acct_meta = &cpi_account_metas[i];
    if( FD_UNLIKELY( cpi_acct_meta->is_signer > 1U || cpi_acct_meta->is_writable > 1U ) ) {
      FD_VM_ERR_FOR_LOG_INSTR( vm, FD_EXECUTOR_INSTR_ERR_INVALID_ARG );
      return FD_EXECUTOR_INSTR_ERR_INVALID_ARG;
    }
    /* Rust ABI: no-op
       C    ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L852-L856
     */
    meta_callers[i] = USHORT_MAX;
    meta_keys   [i] = fd_type_pun_const( VM_SYSCALL_CPI_ACC_META_PUBKEY( vm, cpi_acct_meta, meta_callers[i] ) );
  }

  /* Derive PDA signers
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1006-L1012
     Rust ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L734-L777
     C    ABI: https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L734-L777

     Note that we don't need any ABI-specific logic here, because the two ABIs are actually identical for the seeds.*/
  fd_pubkey_t signers[ FD_CPI_MAX_SIGNER_CNT ];
  fd_pubkey_t * caller_program_id = &vm->instr_ctx->txn_out->accounts.keys[ vm->instr_ctx->instr->program_id ];
  if( FD_LIKELY( signers_seeds_cnt > 0UL ) ) {
    fd_vm_vec_t const * signers_seeds = FD_VM_MEM_SLICE_HADDR_LD( vm, signers_seeds_va, FD_VM_ALIGN_RUST_SLICE_U8_REF, fd_ulong_sat_mul( signers_seeds_cnt, FD_VM_VEC_SIZE ) );
    if( FD_UNLIKELY( signers_seeds_cnt > FD_CPI_MAX_SIGNER_CNT ) ) {
      FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_TOO_MANY_SIGNERS );
      return FD_VM_SYSCALL_ERR_TOO_MANY_SIGNERS;
    }

    for( ulong i=0UL; i<signers_seeds_cnt; i++ ) {

      /* This function will precompute the memory translation required and do
        some preflight checks. */
      void const * signer_seed_haddrs[ FD_VM_PDA_SEEDS_MAX ];
      ulong        signer_seed_lens  [ FD_VM_PDA_SEEDS_MAX ];

      int err = fd_vm_translate_and_check_program_address_inputs( vm,
                                                                  signers_seeds[i].addr,
                                                                  signers_seeds[i].len,
                                                                  0UL,
                                                                  signer_seed_haddrs,
                                                                  signer_seed_lens ,
                                                                  NULL,
                                                                  0U );
      if( FD_UNLIKELY( err ) ) {
        return err;
      }

      err = fd_vm_derive_pda_memo( vm, caller_program_id, signer_seed_haddrs, signer_seed_lens, signers_seeds[i].len, &signers[i] );
      if( FD_UNLIKELY( err ) ) {
        FD_TXN_PREPARE_ERR_OVERWRITE( vm->instr_ctx->txn_out );
        FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_BAD_SEEDS );
        return FD_VM_SYSCALL_ERR_BAD_SEEDS;
      }
    }
  }

  /* Authorized program check
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1013 */
  if( FD_UNLIKELY( !fd_vm_syscall_cpi_check_authorized_program( program_id, data, VM_SYSCALL_CPI_INSTR_DATA_LEN( cpi_instruction ) ) ) ) {
    FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_PROGRAM_NOT_SUPPORTED );
    return FD_VM_SYSCALL_ERR_PROGRAM_NOT_SUPPORTED;
  }

  /* Create the instruction to execute (in the input format the FD runtime expects) from
     the translated CPI ABI inputs.
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1014 */
  fd_pubkey_t cpi_instr_acct_keys[ FD_TXN_INSTR_ACCT_MAX ];
  instruction_to_execute = &vm->instr_ctx->runtime->instr.trace[ vm->instr_ctx->runtime->instr.trace_length++ ];

  ushort caller_map[ MAX_TX_ACCOUNT_LOCKS ];
  err = VM_SYSCALL_CPI_INSTRUCTION_TO_INSTR_FUNC( vm, caller_map, cpi_instruction, cpi_account_metas, meta_keys, meta_callers, program_id, program_caller, data, instruction_to_execute, cpi_instr_acct_keys );
  if( FD_UNLIKELY( err ) ) {
    return err;
  }

  /* Prepare the instruction for execution in the runtime. This is required by the runtime
     before we can pass an instruction to the executor. */
  fd_instruction_account_t instruction_accounts[ FD_TXN_INSTR_ACCT_MAX ];
  ulong instruction_accounts_cnt;
  err = fd_vm_prepare_instruction( instruction_to_execute, vm->instr_ctx, caller_map, program_id, cpi_instr_acct_keys, instruction_accounts, &instruction_accounts_cnt, signers, signers_seeds_cnt );
  /* Errors are propagated in the function itself. */
  if( FD_UNLIKELY( err ) ) {
    return err;
  }

  /* Translate account infos
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1017-L1018
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1103-L1149 */

  /* Verify that the account_infos array is not inside the input
     region. This prevents programs from passing pointers to
     the serialized account data region as account_infos, which would allow them to
     bypass pointer validation checks.
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1112-L1120 */
  ulong acc_info_total_sz = fd_ulong_sat_mul( acct_info_cnt, VM_SYSCALL_CPI_ACC_INFO_SIZE );
  if( FD_UNLIKELY( fd_ulong_sat_add( acct_infos_va, acc_info_total_sz ) >= FD_VM_MEM_MAP_INPUT_REGION_START ) ) {
    FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_INVALID_POINTER );
    return FD_VM_SYSCALL_ERR_INVALID_POINTER;
  }

  /* This is the equivalent of translate_slice in translate_account_infos */
  VM_SYSCALL_CPI_ACC_INFO_T const * acc_infos = FD_VM_MEM_SLICE_HADDR_LD( vm, acct_infos_va, VM_SYSCALL_CPI_ACC_INFO_ALIGN, acc_info_total_sz );

  /* Right after translating, Agave checks the number of account infos */
  if( FD_UNLIKELY( acct_info_cnt > get_cpi_max_account_infos() ) ) {
    FD_VM_ERR_FOR_LOG_SYSCALL( vm, FD_VM_SYSCALL_ERR_MAX_INSTRUCTION_ACCOUNT_INFOS_EXCEEDED );
    return FD_VM_SYSCALL_ERR_MAX_INSTRUCTION_ACCOUNT_INFOS_EXCEEDED;
  }

  /* Consume compute units proportional to the number of account infos */
  ulong account_infos_bytes = fd_ulong_sat_mul( acct_info_cnt, FD_VM_ACCOUNT_INFO_BYTE_SIZE );
  FD_VM_CU_UPDATE( vm, account_infos_bytes / FD_VM_CPI_BYTES_PER_UNIT );

  fd_pubkey_t const * acct_info_keys[ FD_CPI_MAX_ACCOUNT_INFOS ];
  ulong               acct_info_w0  [ FD_CPI_MAX_ACCOUNT_INFOS ];
  for( ulong acct_idx = 0UL; acct_idx < acct_info_cnt; acct_idx++ ) {
    /* Translate each pubkey address specified in account_infos.
       Failed translation should lead to an access violation and
       implies that obviously bad account_info has been supplied. */
    ushort caller_idx = USHORT_MAX;
    fd_pubkey_t const * k = FD_VM_CPI_KEY_HADDR_LD( vm, acc_infos[ acct_idx ].pubkey_addr, caller_idx );
    (void)caller_idx;
    acct_info_keys[ acct_idx ] = k;
    acct_info_w0[ acct_idx ] = FD_LOAD( ulong, k->uc );
  }
  fd_cpi_key_index_t info_index;
  fd_cpi_info_key_index( &info_index, acct_info_w0, acct_info_cnt );

  /* translate_accounts_common ***************************************************************
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1151-L1263 */
  err = VM_SYSCALL_CPI_TRANSLATE_AND_UPDATE_ACCOUNTS_FUNC(
    vm,
    instruction_accounts,
    instruction_accounts_cnt,
    acct_infos_va,
    acct_info_keys,
    acct_info_w0,
    &info_index,
    acc_infos,
    acct_info_cnt,
    translated_accounts,
    &translated_accounts_len
  );
  /* errors are propagated in the function itself. */
  if( FD_UNLIKELY( err ) ) return err;

  own_cnt = fd_accdb_own_cnt;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1020-L1040 */
  for( ulong i=0UL; i<translated_accounts_len; i++ ) {
    fd_vm_cpi_translated_account_t * translated_account = &translated_accounts[i];
    fd_guarded_borrowed_account_t callee_acc = {0};
    FD_TRY_BORROW_INSTR_ACCOUNT_DEFAULT_ERR_CHECK( vm->instr_ctx, translated_account->index_in_caller, &callee_acc );
    uchar update_caller = 0;
    err = VM_SYCALL_CPI_UPDATE_CALLEE_ACC_FUNC( vm, &translated_account->caller_account, &callee_acc, &update_caller );
    if( FD_UNLIKELY( err ) ) {
      return err;
    }
    translated_account->update_caller_account_region =
        (uchar)( translated_account->update_caller_account_info || update_caller );
  }

  if( FD_UNLIKELY( plan_mode==FD_VM_CPI_PLAN_VERIFY ) ) fd_vm_cpi_plan_compare( vm, instruction_to_execute, translated_accounts, translated_accounts_len );

execute:
  /* Set the transaction compute meter to be the same as the VM's compute meter,
     so that the callee cannot use compute units that the caller has already used. */
  vm->instr_ctx->txn_out->details.compute_budget.compute_meter = vm->cu;

  /* Execute the CPI instruction in the runtime */
  ulong witness_cu = vm->cu;
  int   err_exec;
  long  regime2 = regime0; /* setup is counted from here, until it is told when the program ended */
  if( FD_UNLIKELY( !planned || !fd_vm_call( vm->instr_ctx->runtime, vm->instr_ctx->bank, vm->instr_ctx->txn_in, vm->instr_ctx->txn_out, instruction_to_execute, &regime2, &err_exec ) ) ) {
    long const regime1 = fd_tickcount();
    err_exec = fd_execute_instr( vm->instr_ctx->runtime, vm->instr_ctx->bank, vm->instr_ctx->txn_in, vm->instr_ctx->txn_out, instruction_to_execute );
    regime2  = fd_tickcount();
    vm->instr_ctx->runtime->metrics.cpi_setup_cum_ticks += (ulong)( regime1-regime0 );
  }
  ulong instr_exec_res = (ulong)err_exec;

  /* Set the CU meter to the instruction context's transaction context's compute meter,
     so that the caller can't use compute units that the callee has already used. */
  vm->cu = vm->instr_ctx->txn_out->details.compute_budget.compute_meter;

  vm->reg[0] = instr_exec_res;
  if( FD_UNLIKELY( fd_zk_execwit_cpi_enabled ) ) {
    fd_zk_execwit_cpi( vm->instr_ctx->txn_out,
                       (ulong)(vm->instr_ctx->instr-vm->instr_ctx->runtime->instr.trace),
                       vm->instr_ctx->txn_out->accounts.keys[instruction_to_execute->program_id].uc,
                       instr_exec_res, witness_cu, vm->cu );
  }

  /* Errors are propagated in fd_execute_instr. */
  if( FD_UNLIKELY( err_exec ) ) return err_exec;

  if( FD_LIKELY( planned ) ) {
    if( FD_LIKELY( fd_vm_cpi_update_caller( vm, instruction_to_execute, back, writable ) ) ) {
      vm->instr_ctx->runtime->metrics.cpi_commit_cum_ticks += (ulong)( fd_tickcount()-regime2 );
      return FD_VM_SUCCESS;
    }
    translated_accounts_len = fd_vm_cpi_plan_translate( vm, instruction_to_execute, back, translated_accounts );
  }

  if( FD_UNLIKELY( fd_accdb_own_cnt!=own_cnt ) ) fd_vm_cpi_remap_moved_accounts( vm );

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1051-L1067 */
  for( ulong i=0UL; i<translated_accounts_len; i++ ) {
    fd_vm_cpi_translated_account_t * translated_account = &translated_accounts[i];
    if( !translated_account->update_caller_account_info ) continue;
    fd_guarded_borrowed_account_t callee_acc = {0};
    FD_TRY_BORROW_INSTR_ACCOUNT_DEFAULT_ERR_CHECK( vm->instr_ctx, translated_account->index_in_caller, &callee_acc );
    err = VM_SYSCALL_CPI_UPDATE_CALLER_ACC_FUNC( vm, &translated_account->caller_account, &callee_acc );
    if( FD_UNLIKELY( err ) ) {
      return err;
    }
  }

  /* Update the caller's memory regions to reflect any changes the
     callee made to account data.
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/cpi.rs#L1069-L1090 */
  for( ulong i=0UL; i<translated_accounts_len; i++ ) {
    fd_vm_cpi_translated_account_t * translated_account = &translated_accounts[i];
    if( !translated_account->update_caller_account_region ) continue;
    fd_guarded_borrowed_account_t borrowed_callee_acc = {0};
    err = fd_exec_instr_ctx_try_borrow_instr_account( vm->instr_ctx, translated_account->index_in_caller, &borrowed_callee_acc );
    if( FD_UNLIKELY( err ) ) return err;

    err = fd_vm_cpi_update_caller_account_region( vm, translated_account, &borrowed_callee_acc );
    if( FD_UNLIKELY( err ) ) {
      return err;
    }
  }

  long const regime3 = fd_tickcount();
  vm->instr_ctx->runtime->metrics.cpi_commit_cum_ticks += (ulong)( regime3-regime2 );

  return FD_VM_SUCCESS;
}

#undef VM_SYSCALL_CPI_PLAN_FUNC
#undef VM_SYSCALL_CPI_UPDATE_CALLER_ACC_FUNC
#undef VM_SYSCALL_CPI_FROM_ACC_INFO_FUNC
#undef VM_SYSCALL_CPI_TRANSLATE_AND_UPDATE_ACCOUNTS_FUNC
#undef VM_SYSCALL_CPI_INSTRUCTION_TO_INSTR_FUNC
#undef VM_SYSCALL_CPI_FUNC
