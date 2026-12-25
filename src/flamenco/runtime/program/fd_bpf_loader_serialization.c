#include "fd_bpf_loader_serialization.h"
#include "../fd_borrowed_account.h"
#include "../fd_runtime.h"
#include "../../vm/fd_vm_base.h"

/* This file is responsible for serializing and deserializing
   the input region of the BPF virtual machine. The input region contains
   instruction information, account metadata, and account data. The high level
   format is as follows:

   [ account 1 metadata, account 1 data, account 2 metadata, account 2 data, ...,
     account N metadata, account N data, instruction info. ]

  This format by no means comprehensive, but it should give an idea of how
  the input region is laid out.

  A borrowed account's data is directly mapped into the VM's virtual
  address space.  The host memory for the input region is represented by
  a list of fragmented memory regions with individual write permissions:

  - For each account:
    * Account metadata (writable), backed by the serialization buffer
    * Account data + realloc space (writable if the account data can be
      changed), backed by the account's staging area in the transaction.
      This staging area has enough space to hold the account data and
      the realloc buffer.  Changes to it are written back to the account
      database in transaction finalization.
  - Accounts serialized for the deprecated loader reserve exactly their
    data length. */

/* Add a new memory region to represent the input region. All of the memory
   regions here have sorted virtual addresses. These regions may or may not
   correspond to an account's data region. If it corresponds to metadata,
   acc_region_meta_idx is ULONG_MAX. */
static void
new_input_mem_region( fd_vm_input_region_t * input_mem_regions,
                      uint *                 input_mem_regions_cnt,
                      const uchar *          buffer,
                      ulong                  region_sz,
                      ulong                  address_space_reserved,
                      uchar                  is_writable,
                      ulong                  acc_region_meta_idx ) {

  /* The start vaddr of the new region should be equal to start of the previous
     region added to the address space reserved for the region. */
  ulong vaddr_offset = *input_mem_regions_cnt==0UL ? 0UL : input_mem_regions[ *input_mem_regions_cnt-1U ].vaddr_offset +
                                                           input_mem_regions[ *input_mem_regions_cnt-1U ].address_space_reserved;
  input_mem_regions[ *input_mem_regions_cnt ].is_writable            = is_writable;
  input_mem_regions[ *input_mem_regions_cnt ].haddr                  = (ulong)buffer;
  input_mem_regions[ *input_mem_regions_cnt ].region_sz              = (uint)region_sz;
  input_mem_regions[ *input_mem_regions_cnt ].address_space_reserved = address_space_reserved;
  input_mem_regions[ *input_mem_regions_cnt ].vaddr_offset           = vaddr_offset;
  input_mem_regions[ *input_mem_regions_cnt ].acc_region_meta_idx    = acc_region_meta_idx;
  (*input_mem_regions_cnt)++;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L146-L208 */
/* write_account pushes the metadata serialized so far as a region, then
   a region pointing directly to the account data.  For the deprecated
   loader: the region reserves exactly the data length. */
static void
write_account( fd_borrowed_account_t *   account,
               uchar                     instr_acc_idx,
               uchar * *                 serialized_params,
               uchar * *                 serialized_params_start,
               fd_vm_input_region_t *    input_mem_regions,
               uint *                    input_mem_regions_cnt,
               fd_vm_acc_region_meta_t * acc_region_metas ) {

  uchar const * data = fd_borrowed_account_get_data( account );
  ulong         dlen = fd_borrowed_account_get_data_len( account );

  acc_region_metas[instr_acc_idx].original_data_len = dlen;
  acc_region_metas[instr_acc_idx].acc               = account->acc;
  acc_region_metas[instr_acc_idx].touched           = account->touched;
  acc_region_metas[instr_acc_idx].region_idx        = *input_mem_regions_cnt;

  /* Push the region for the metadata that has just been serialized.
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L161 */
  ulong region_sz = (ulong)(*serialized_params) - (ulong)(*serialized_params_start);
  new_input_mem_region( input_mem_regions, input_mem_regions_cnt, *serialized_params_start, region_sz, region_sz, 1U, ULONG_MAX );

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L178-L188 */
  if( dlen ) {
    int err = 0;
    uchar is_writable = !!(fd_borrowed_account_can_data_be_changed( account, &err ) && !err);
    new_input_mem_region( input_mem_regions, input_mem_regions_cnt, data, dlen, dlen, is_writable, instr_acc_idx );
  }

  *serialized_params_start = *serialized_params;
}

/* What the program sees of an account before its data.  After the data
   and the space it can grow into come padding, up to a multiple of
   FD_BPF_ALIGN_OF_U128, and the rent epoch. */
struct abiv1_acc {
  uchar       dup_marker;
  uchar       is_signer;
  uchar       is_writable;
  uchar       executable;
  uint        original_data_len; /* intentionally 0 */
  fd_pubkey_t key;
  fd_pubkey_t owner;
  ulong       lamports;
  ulong       data_len;
};
typedef struct abiv1_acc abiv1_acc_t;

FD_STATIC_ASSERT( sizeof(abiv1_acc_t)==88UL, abiv1_acc );

/* The buffer has this much of an account that is not a duplicate */
#define ABIV1_ACC_SZ (sizeof(abiv1_acc_t)+FD_BPF_ALIGN_OF_U128+sizeof(ulong))

/* Bytes of an account's data to fetch before the program runs */
#define ABIV1_PREFETCH_SZ (192UL)

/* Why instruction account idx cannot be borrowed */
static __attribute__((noinline,cold)) int
borrow_error( fd_exec_instr_ctx_t const * ctx,
              ushort                      idx ) {
  fd_guarded_borrowed_account_t acc = {0};
  int err = fd_exec_instr_ctx_try_borrow_instr_account( ctx, idx, &acc );
  if( FD_UNLIKELY( !err ) ) FD_LOG_CRIT(( "instruction account %u can be borrowed", (uint)idx ));
  return err;
}

/* The account at index idx of the transaction, or NULL if there is none
   or it is borrowed */
static inline fd_acc_t *
unborrowed_account( fd_exec_instr_ctx_t const * ctx,
                    ulong                       idx ) {
  if( FD_UNLIKELY( idx>=ctx->txn_out->accounts.cnt || ctx->runtime->accounts.refcnt[ idx ] ) ) return NULL;
  return ctx->txn_out->accounts.account[ idx ];
}

/* Most programs are entered through here, many of them to run for less
   time than this takes, so it is one pass over the accounts.

   https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L510 */
static int
fd_bpf_loader_input_serialize_for_abiv1( fd_exec_instr_ctx_t *     ctx,
                                         ulong *                   pre_lens,
                                         fd_vm_input_region_t *    input_mem_regions,
                                         uint *                    input_mem_regions_cnt,
                                         fd_vm_acc_region_meta_t * acc_region_metas,
                                         int                       direct_account_pointers_in_program_input,
                                         ulong *                   instr_data_offset,
                                         ulong *                   account_pointers_offset,
                                         ulong *                   serialized_bytes_written ) {
  fd_instr_info_t const * instr    = ctx->instr;
  fd_txn_out_t *          txn_out  = ctx->txn_out;
  ulong const             acct_cnt = instr->acct_cnt;
  fd_pubkey_t const       program  = txn_out->accounts.keys[ instr->program_id ];

  /* 1 + the first position in the instruction, by index in the
     transaction */
  uchar first[ FD_TXN_ACCT_ADDR_MAX ] = {0};
  FD_STATIC_ASSERT( FD_TXN_INSTR_ACCT_MAX<=UCHAR_MAX, position_fits );

  /* 16-byte aligned buffer from runtime:
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L79 */
  uchar * const          buf    = ctx->runtime->bpf_loader_serialization.frame[ ctx->runtime->instr.stack_sz-1UL ];
  uchar *                p      = buf;
  uchar *                start  = buf; /* of the region that p is in, */
  ulong                  offset = 0UL; /* which has this offset in the input region */
  fd_vm_input_region_t * region = input_mem_regions + *input_mem_regions_cnt;
# define VADDR( ptr ) ( FD_VM_MEM_MAP_INPUT_REGION_START + offset + (ulong)( (uchar const *)(ptr)-start ) )

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L568 */
  FD_STORE( ulong, p, acct_cnt );
  p += sizeof(ulong);

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L569-L600 */
  for( ulong i=0UL; i<acct_cnt; i++ ) {
    fd_instruction_account_t const * instr_acc = &instr->accounts[ i ];
    fd_vm_acc_region_meta_t *        meta      = &acc_region_metas[ i ];
    ulong                            idx       = instr_acc->index_in_transaction;

    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L274-L287 */
    fd_acc_t * acc = unborrowed_account( ctx, idx );
    if( FD_UNLIKELY( !acc ) ) return borrow_error( ctx, (ushort)i );

    if( FD_UNLIKELY( first[ idx ] ) ) {
      /* The position, and padding to 8 bytes
         https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L594-L598 */
      ulong pos = (ulong)first[ idx ]-1UL;
      FD_STORE( ulong, p, pos );
      p += sizeof(ulong);
      *meta = acc_region_metas[ pos ];
      continue;
    }
    first[ idx ] = (uchar)( i+1UL );

    ulong const   dlen = acc->data_len;
    uchar const * data = acc->data;

    /* Other tiles wrote many of these last.  What is left to do before
       the program runs takes about as long as it takes to get them. */
    for( ulong k=0UL; k<fd_ulong_min( dlen, ABIV1_PREFETCH_SZ ); k+=64UL ) __builtin_prefetch( data+k );

    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L572-L581 */
    abiv1_acc_t * out = fd_type_pun( p );
    out->dup_marker        = FD_NON_DUP_MARKER;
    out->is_signer         = !!instr_acc->is_signer;
    out->is_writable       = !!instr_acc->is_writable;
    out->executable        = (uchar)acc->executable;
    out->original_data_len = 0U;
    out->key               = txn_out->accounts.keys[ idx ];
    memcpy( &out->owner, acc->owner, sizeof(fd_pubkey_t) );
    out->lamports          = acc->lamports;
    out->data_len          = dlen;

    p           += sizeof(abiv1_acc_t);
    pre_lens[ i ] = dlen;

    ulong hdr_sz = (ulong)( p-start );
    ulong vaddr  = VADDR( out );
    meta->region_idx        = (uint)( region-input_mem_regions );
    meta->original_data_len = dlen;
    meta->acc               = acc;
    meta->touched           = &txn_out->accounts.touched[ idx ];
    meta->vm_addr           = vaddr;
    meta->vm_key_addr       = vaddr+offsetof(abiv1_acc_t, key     );
    meta->vm_lamports_addr  = vaddr+offsetof(abiv1_acc_t, lamports);
    meta->vm_owner_addr     = vaddr+offsetof(abiv1_acc_t, owner   );
    meta->vm_data_addr      = vaddr+sizeof(abiv1_acc_t);

    /* What was serialized since the last account's data
       https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L161 */
    region[ 0 ].vaddr_offset           = offset;
    region[ 0 ].haddr                  = (ulong)start;
    region[ 0 ].region_sz              = (uint)hdr_sz;
    region[ 0 ].address_space_reserved = hdr_sz;
    region[ 0 ].is_writable            = 1;
    region[ 0 ].acc_region_meta_idx    = ULONG_MAX;

    /* The data, and room for it to grow.  It can be changed if the
       account is writable and the program owns it.
       https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L170-L188 */
    region[ 1 ].vaddr_offset           = offset+hdr_sz;
    region[ 1 ].haddr                  = (ulong)data;
    region[ 1 ].region_sz              = (uint)dlen;
    region[ 1 ].address_space_reserved = dlen+MAX_PERMITTED_DATA_INCREASE;
    region[ 1 ].is_writable            = (uchar)( (!!instr_acc->is_writable) & (!!fd_pubkey_eq( &out->owner, &program )) );
    region[ 1 ].acc_region_meta_idx    = i;
    region += 2;

    offset += hdr_sz+dlen+MAX_PERMITTED_DATA_INCREASE;

    /* The next region starts in the padding, so that the rent epoch is
       aligned for the program.
       https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L189-L205 */
    ulong pad = fd_ulong_align_up( dlen, FD_BPF_ALIGN_OF_U128 )-dlen;
    memset( p, 0, FD_BPF_ALIGN_OF_U128 );
    start = p+( FD_BPF_ALIGN_OF_U128-pad );
    p    += FD_BPF_ALIGN_OF_U128;

    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L583-L584 */
    FD_STORE( ulong, p, ULONG_MAX );
    p += sizeof(ulong);
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L601-L602 */
  ulong instr_data_len = instr->data_sz;
  FD_STORE( ulong, p, instr_data_len );
  p += sizeof(ulong);

  *instr_data_offset = VADDR( p );
  fd_memcpy( p, instr->data, instr_data_len );
  p += instr_data_len;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L606 */
  FD_STORE( fd_pubkey_t, p, program );
  p += sizeof(fd_pubkey_t);

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L603-L621 */
  *account_pointers_offset = ULONG_MAX;
  if( direct_account_pointers_in_program_input ) {
    ulong padding = FD_ULONG_ALIGN_UP( VADDR( p ), FD_BPF_ALIGN_OF_U128 )-VADDR( p );
    fd_memset( p, 0, padding );
    p += padding;
    *account_pointers_offset = VADDR( p );
    for( ulong i=0UL; i<acct_cnt; i++ ) {
      FD_STORE( ulong, p, acc_region_metas[ i ].vm_addr );
      p += sizeof(ulong);
    }
  }

  region->vaddr_offset           = offset;
  region->haddr                  = (ulong)start;
  region->region_sz              = (uint)( p-start );
  region->address_space_reserved = (ulong)( p-start );
  region->is_writable            = 1;
  region->acc_region_meta_idx    = ULONG_MAX;
  region++;
# undef VADDR

  *input_mem_regions_cnt    = (uint)( region-input_mem_regions );
  *serialized_bytes_written = (ulong)( p-buf );
  return FD_EXECUTOR_INSTR_SUCCESS;
}

/* Takes over what the program changed in in, the header of instruction
   account idx */
static __attribute__((noinline)) int
deserialize_changed( fd_exec_instr_ctx_t * ctx,
                     ushort                idx,
                     abiv1_acc_t const *   in,
                     ulong                 pre_len ) {
  fd_guarded_borrowed_account_t view_acc = {0};
  FD_TRY_BORROW_INSTR_ACCOUNT_DEFAULT_ERR_CHECK( ctx, idx, &view_acc );

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L657-L659 */
  if( in->lamports!=view_acc.acc->lamports ) { /* no question about the fee payer: see fd_exec_payer.h */
    int err = fd_borrowed_account_set_lamports( &view_acc, in->lamports );
    if( FD_UNLIKELY( err ) ) return err;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L678-L682 */
  ulong post_len = in->data_len;
  if( FD_UNLIKELY( fd_ulong_sat_sub( post_len, pre_len )>MAX_PERMITTED_DATA_INCREASE ||
                   post_len>MAX_PERMITTED_DATA_LENGTH ) ) {
    return FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L699-L701 */
  if( fd_borrowed_account_get_data_len( &view_acc )!=post_len ) {
    int err = fd_borrowed_account_set_data_length( &view_acc, post_len );
    if( FD_UNLIKELY( err ) ) return err;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L711 */
  if( !fd_pubkey_eq( fd_borrowed_account_get_owner( &view_acc ), &in->owner ) ) {
    int err = fd_borrowed_account_set_owner( &view_acc, &in->owner );
    if( FD_UNLIKELY( err ) ) return err;
  }
  return FD_EXECUTOR_INSTR_SUCCESS;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L633-L719 */
static int
fd_bpf_loader_input_deserialize_for_abiv1( fd_exec_instr_ctx_t * ctx,
                                           ulong const *         pre_lens,
                                           uchar const *         buffer ) {
  fd_instr_info_t const * instr = ctx->instr;
  uchar                   seen[ FD_TXN_ACCT_ADDR_MAX ] = {0};

  uchar const * p = buffer+sizeof(ulong); /* number of accounts */
  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L641-L717 */
  for( ulong i=0UL; i<instr->acct_cnt; i++ ) {
    ulong            idx = instr->accounts[ i ].index_in_transaction;
    fd_acc_t const * acc = unborrowed_account( ctx, idx );
    if( FD_UNLIKELY( !acc ) ) return borrow_error( ctx, (ushort)i );

    if( FD_UNLIKELY( seen[ idx ] ) ) {
      p += sizeof(ulong);
      continue;
    }
    seen[ idx ] = 1;

    abiv1_acc_t const * in = fd_type_pun_const( p );
    p += ABIV1_ACC_SZ;

    /* An account is as long as it was, or has grown within the limits
       in a program that this one called. */
    if( FD_LIKELY( in->lamports==acc->lamports                                   &&
                   in->data_len==acc->data_len                                   &&
                   in->data_len<=pre_lens[ i ]+MAX_PERMITTED_DATA_INCREASE       &&
                   in->data_len<=MAX_PERMITTED_DATA_LENGTH                       &&
                   fd_pubkey_eq( &in->owner, fd_type_pun_const( acc->owner ) ) ) ) continue;

    int err = deserialize_changed( ctx, (ushort)i, in, pre_lens[ i ] );
    if( FD_UNLIKELY( err ) ) return err;
  }

  return FD_EXECUTOR_INSTR_SUCCESS;
}

static int
fd_bpf_loader_input_serialize_for_abiv0( fd_exec_instr_ctx_t *     ctx,
                                         ulong *                   pre_lens,
                                         fd_vm_input_region_t *    input_mem_regions,
                                         uint *                    input_mem_regions_cnt,
                                         fd_vm_acc_region_meta_t * acc_region_metas,
                                         ulong *                   instr_data_offset,
                                         ulong *                   serialized_bytes_written ) {
  /* Indexed by transaction account index, not instruction account index. */
  uchar  acc_idx_seen[ FD_TXN_ACCT_ADDR_MAX ] = {0};
  ushort dup_acc_idx[ FD_TXN_ACCT_ADDR_MAX ]  = {0};

  /* 16-byte aligned buffer:
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L79 */
  uchar * serialized_params            = ctx->runtime->bpf_loader_serialization.frame[ ctx->runtime->instr.stack_sz-1UL ];
  uchar * serialized_params_start      = serialized_params;
  uchar * curr_serialized_params_start = serialized_params;
  ulong   curr_region_vaddr            = 0UL;

  FD_STORE( ulong, serialized_params, ctx->instr->acct_cnt );
  serialized_params += sizeof(ulong);

  for( ushort i=0; i<ctx->instr->acct_cnt; i++ ) {
    uchar               acc_idx = (uchar)ctx->instr->accounts[i].index_in_transaction;
    fd_pubkey_t const * acc     = &ctx->txn_out->accounts.keys[acc_idx];

    if( FD_UNLIKELY( acc_idx_seen[acc_idx] && dup_acc_idx[acc_idx] != i ) ) {
      // Duplicate
      FD_STORE( uchar, serialized_params, (uchar)dup_acc_idx[acc_idx] );
      serialized_params += sizeof(uchar);

      /* Clone the account metadata from the original account
         https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L409 */
      acc_region_metas[i] = acc_region_metas[dup_acc_idx[acc_idx]];
    } else {
      acc_idx_seen[acc_idx] = 1;
      dup_acc_idx[acc_idx]  = i;

      acc_region_metas[i].vm_addr = 0UL; /* abiv0 has no account pointer table */

      FD_STORE( uchar, serialized_params, FD_NON_DUP_MARKER );
      serialized_params += sizeof(uchar);

      /* Borrow the account
         https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L282 */
      fd_guarded_borrowed_account_t view_acc = {0};
      int err = fd_exec_instr_ctx_try_borrow_instr_account( ctx, i, &view_acc );
      if( FD_UNLIKELY( err ) ) {
        return err;
      }

      pre_lens[ i ] = view_acc.acc->data_len;

      uchar is_signer = (uchar)fd_instr_acc_is_signer_idx( ctx->instr, (uchar)i, NULL );
      FD_STORE( uchar, serialized_params, is_signer );
      serialized_params += sizeof(uchar);

      uchar is_writable = (uchar)fd_instr_acc_is_writable_idx( ctx->instr, (uchar)i );
      FD_STORE( uchar, serialized_params, is_writable );
      serialized_params += sizeof(uchar);

      fd_pubkey_t key = *acc;
      acc_region_metas[i].vm_key_addr = FD_VM_MEM_MAP_INPUT_REGION_START + curr_region_vaddr +
        (ulong)(serialized_params - curr_serialized_params_start);
      FD_STORE( fd_pubkey_t, serialized_params, key );
      serialized_params += sizeof(fd_pubkey_t);

      ulong lamports = view_acc.acc->lamports;
      acc_region_metas[i].vm_lamports_addr = FD_VM_MEM_MAP_INPUT_REGION_START + curr_region_vaddr +
        (ulong)(serialized_params - curr_serialized_params_start);
      FD_STORE( ulong, serialized_params, lamports );
      serialized_params += sizeof(ulong);

      ulong acc_data_len = view_acc.acc->data_len;
      FD_STORE( ulong, serialized_params, acc_data_len );
      serialized_params += sizeof(ulong);

      /* vm_data_addr: data is written immediately after the data_len field */
      acc_region_metas[i].vm_data_addr = FD_VM_MEM_MAP_INPUT_REGION_START + curr_region_vaddr +
        (ulong)(serialized_params - curr_serialized_params_start);

      write_account( &view_acc, (uchar)i,
        &serialized_params, &curr_serialized_params_start,
        input_mem_regions, input_mem_regions_cnt, acc_region_metas );

      /* write_account may have pushed a new region(s) */
      curr_region_vaddr = *input_mem_regions_cnt == 0U ? 0UL :
        input_mem_regions[*input_mem_regions_cnt-1U].vaddr_offset +
        input_mem_regions[*input_mem_regions_cnt-1U].address_space_reserved;

      fd_pubkey_t owner = *(fd_pubkey_t *)&view_acc.acc->owner;
      acc_region_metas[i].vm_owner_addr = FD_VM_MEM_MAP_INPUT_REGION_START + curr_region_vaddr +
        (ulong)(serialized_params - curr_serialized_params_start);
      FD_STORE( fd_pubkey_t, serialized_params, owner );
      serialized_params += sizeof(fd_pubkey_t);

      uchar is_executable = (uchar)view_acc.acc->executable;
      FD_STORE( uchar, serialized_params, is_executable );
      serialized_params += sizeof(uchar);

      FD_STORE( ulong, serialized_params, ULONG_MAX );
      serialized_params += sizeof(ulong);
    }
  }

  ulong instr_data_len = ctx->instr->data_sz;
  FD_STORE( ulong, serialized_params, instr_data_len );
  serialized_params += sizeof(ulong);

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L437 */
  *instr_data_offset = FD_VM_MEM_MAP_INPUT_REGION_START + curr_region_vaddr +
    (ulong)(serialized_params - curr_serialized_params_start);

  fd_memcpy( serialized_params, ctx->instr->data, instr_data_len );
  serialized_params += instr_data_len;

  FD_STORE( fd_pubkey_t, serialized_params, ctx->txn_out->accounts.keys[ctx->instr->program_id] );
  serialized_params += sizeof(fd_pubkey_t);

  *serialized_bytes_written = (ulong)(serialized_params - serialized_params_start);

  ulong region_sz = (ulong)(serialized_params - curr_serialized_params_start);
  new_input_mem_region( input_mem_regions, input_mem_regions_cnt, curr_serialized_params_start,
    region_sz, region_sz, 1U, ULONG_MAX );

  return FD_EXECUTOR_INSTR_SUCCESS;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L449 */
static int
fd_bpf_loader_input_deserialize_for_abiv0( fd_exec_instr_ctx_t * ctx,
                                           ulong const *         pre_lens,
                                           uchar *               input,
                                           ulong                 input_sz ) {
  uchar *       input_cursor      = input;
  uchar         acc_idx_seen[256] = {0};

  input_cursor += sizeof(ulong);

  for( ushort i=0; i<ctx->instr->acct_cnt; i++ ) {
    uchar acc_idx = (uchar)ctx->instr->accounts[i].index_in_transaction;

    input_cursor++; /* is_dup */
    if( FD_UNLIKELY( acc_idx_seen[acc_idx] ) ) {
      /* no-op */
    } else {
      acc_idx_seen[acc_idx] = 1;
      input_cursor += sizeof(uchar) +      /* is_signer */
                      sizeof(uchar) +      /* is_writable */
                      sizeof(fd_pubkey_t); /* key */

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L464-L465 */
      fd_guarded_borrowed_account_t view_acc = {0};
      FD_TRY_BORROW_INSTR_ACCOUNT_DEFAULT_ERR_CHECK( ctx, i, &view_acc );

      ulong lamports = FD_LOAD( ulong, input_cursor );
      if( FD_UNLIKELY( view_acc.acc->lamports!=lamports ) ) { /* no question about the fee payer: see fd_exec_payer.h */
        int err = fd_borrowed_account_set_lamports( &view_acc, lamports );
        if( FD_UNLIKELY( err ) ) {
          return err;
        }
      }

      input_cursor += sizeof(ulong); /* lamports */
      input_cursor += sizeof(ulong); /* data length */

      ulong pre_len = pre_lens[i];

      /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L496-L498 */
      if( fd_borrowed_account_get_data_len( &view_acc ) != pre_len ) {
        int set_data_length_err = fd_borrowed_account_set_data_length( &view_acc, pre_len );
        if( FD_UNLIKELY( set_data_length_err ) ) {
          return set_data_length_err;
        }
      }

      input_cursor += sizeof(fd_pubkey_t) + /* owner */
                      sizeof(uchar) +       /* executable */
                      sizeof(ulong);        /* rent_epoch*/
    }
  }

  if( FD_UNLIKELY( input_cursor>input+input_sz ) ) {
    return FD_EXECUTOR_INSTR_ERR_INVALID_ARG;
  }

  return 0;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L259 */
int
fd_bpf_loader_input_serialize_parameters( fd_exec_instr_ctx_t *     instr_ctx,
                                          ulong *                   pre_lens,
                                          fd_vm_input_region_t *    input_mem_regions,
                                          uint *                    input_mem_regions_cnt,
                                          fd_vm_acc_region_meta_t * acc_region_metas,
                                          int                       direct_account_pointers_in_program_input,
                                          uchar                     is_deprecated,
                                          ulong *                   instr_data_offset,
                                          ulong *                   account_pointers_offset,
                                          ulong *                   serialized_bytes_written ) {

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L265-L268 */
  ulong num_ix_accounts = instr_ctx->instr->acct_cnt;
  if( FD_UNLIKELY( num_ix_accounts>FD_TXN_INSTR_ACCT_MAX ) ) {
    return FD_EXECUTOR_INSTR_ERR_MAX_ACCS_EXCEEDED;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L294-L322 */
  if( FD_UNLIKELY( is_deprecated ) ) {
    *account_pointers_offset = ULONG_MAX;
    return fd_bpf_loader_input_serialize_for_abiv0( instr_ctx, pre_lens,
                                                    input_mem_regions, input_mem_regions_cnt,
                                                    acc_region_metas, instr_data_offset, serialized_bytes_written );
  } else {
    return fd_bpf_loader_input_serialize_for_abiv1( instr_ctx, pre_lens,
                                                    input_mem_regions, input_mem_regions_cnt,
                                                    acc_region_metas, direct_account_pointers_in_program_input,
                                                    instr_data_offset, account_pointers_offset,
                                                    serialized_bytes_written );
  }
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/serialization.rs#L325-L354 */
int
fd_bpf_loader_input_deserialize_parameters( fd_exec_instr_ctx_t * ctx,
                                            ulong const *         pre_lens,
                                            uchar *               input,
                                            ulong                 input_sz,
                                            uchar                 is_deprecated ) {
  if( FD_UNLIKELY( is_deprecated ) ) {
    return fd_bpf_loader_input_deserialize_for_abiv0( ctx, pre_lens, input, input_sz );
  } else {
    return fd_bpf_loader_input_deserialize_for_abiv1( ctx, pre_lens, input );
  }
}
