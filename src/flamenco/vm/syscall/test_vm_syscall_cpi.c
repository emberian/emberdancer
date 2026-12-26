#include "fd_vm_syscall.h"
#include "fd_vm_syscall_cpi_private.h"

FD_STATIC_ASSERT( offsetof( fd_vm_vec_t, addr )== 0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_vec_t, len  )== 8UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_vec_t       )==16UL, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_vec_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_c_instruction_t, program_id_addr )== 0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_instruction_t, accounts_addr   )== 8UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_instruction_t, accounts_len    )==16UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_instruction_t, data_addr       )==24UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_instruction_t, data_len        )==32UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_c_instruction_t                  )==FD_VM_C_INSTRUCTION_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_c_instruction_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_c_account_meta_t, pubkey_addr )==0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_meta_t, is_writable )==8UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_meta_t, is_signer   )==9UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_meta_t, _padding_0  )==10UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_c_account_meta_t              )==FD_VM_C_ACCOUNT_META_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_c_account_meta_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, pubkey_addr   )== 0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, lamports_addr )== 8UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, data_sz       )==16UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, data_addr     )==24UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, owner_addr    )==32UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, rent_epoch    )==40UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, is_signer     )==48UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, is_writable   )==49UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, executable    )==50UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_c_account_info_t, _padding_0    )==51UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_c_account_info_t                )==FD_VM_C_ACCOUNT_INFO_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_c_account_info_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_rust_vec_t, addr )== 0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_vec_t, cap  )== 8UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_vec_t, len  )==16UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_rust_vec_t       )==FD_VM_RUST_VEC_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_rust_vec_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_rust_instruction_t, accounts )== 0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_instruction_t, data     )==24UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_instruction_t, pubkey   )==48UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_rust_instruction_t           )==FD_VM_RUST_INSTRUCTION_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_rust_instruction_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_meta_t, pubkey      )== 0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_meta_t, is_signer   )==32UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_meta_t, is_writable )==33UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_rust_account_meta_t              )==FD_VM_RUST_ACCOUNT_META_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_rust_account_meta_t )==1UL, layout );

FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, pubkey_addr       )== 0UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, lamports_box_addr )== 8UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, data_box_addr     )== 16UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, owner_addr        )==24UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, rent_epoch        )==32UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, is_signer         )==40UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, is_writable       )==41UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, executable        )==42UL, layout );
FD_STATIC_ASSERT( offsetof( fd_vm_rust_account_info_t, _padding_0        )==43UL, layout );
FD_STATIC_ASSERT( sizeof  ( fd_vm_rust_account_info_t                    )==FD_VM_RUST_ACCOUNT_INFO_SIZE, layout );
FD_STATIC_ASSERT( alignof ( fd_vm_rust_account_info_t )==1UL, layout );

static void
test_key_index( void ) {
  fd_cpi_key_index_t index;
  fd_pubkey_t         keys[ FD_CPI_MAX_ACCOUNT_INFOS ] = {0};
  fd_pubkey_t const * info[ FD_CPI_MAX_ACCOUNT_INFOS ];
  ulong               words[ FD_CPI_MAX_ACCOUNT_INFOS ];
  /* One chain, distinct full keys.  Include position 254 next to the
     byte sentinel and a duplicate that is neither head nor tail. */
  for( ulong i=0UL; i<FD_CPI_MAX_ACCOUNT_INFOS; i++ ) {
    keys[i].uc[31] = (uchar)i;
    info[i]  = &keys[i];
    words[i] = FD_LOAD( ulong, keys[i].uc );
  }
  keys[7] = keys[2];
  fd_pubkey_t missing = {0};
  missing.uc[31] = 7U;

  fd_cpi_txn_key_index( &index, keys, MAX_TX_ACCOUNT_LOCKS );
  for( ulong i=0UL; i<MAX_TX_ACCOUNT_LOCKS; i++ )
    FD_TEST( fd_cpi_txn_key_find( &index, keys, &keys[i] )==(i==2UL ? 7UL : i) );
  FD_TEST( fd_cpi_txn_key_find( &index, keys, &missing )==ULONG_MAX );

  fd_cpi_info_key_index( &index, words, FD_CPI_MAX_ACCOUNT_INFOS );
  for( ulong i=0UL; i<FD_CPI_MAX_ACCOUNT_INFOS; i++ )
    FD_TEST( fd_cpi_info_key_find( &index, info, words, &keys[i] )==(i==7UL ? 2UL : i) );
  FD_TEST( fd_cpi_info_key_find( &index, info, words, &missing )==USHORT_MAX );
  fd_cpi_info_key_index( &index, words, 0UL );
  FD_TEST( fd_cpi_info_key_find( &index, info, words, &keys[0] )==USHORT_MAX );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  test_key_index();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
