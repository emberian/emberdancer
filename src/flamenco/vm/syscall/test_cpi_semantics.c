/* Unit tests for CPI semantics. */

#include "fd_vm_syscall.h"
#include "fd_vm_syscall_cpi_private.h"
#include "../test_vm_util.h"
#include "../fd_vm_trjitt.h"
#include "../fd_vm_call.h"
#include "../../runtime/fd_executor.h"
#include "../../runtime/fd_bpf_frames.h"
#include "../../runtime/program/fd_bpf_loader_program.h"
#include "../../runtime/program/fd_bpf_loader_serialization.h"
#include "../../runtime/fd_system_ids.h"
#include "../../runtime/fd_pubkey_utils.h"
#include "../../runtime/fd_borrowed_account.h"
#include "../../runtime/context/fd_exec_instr_ctx.h"
#include "../../runtime/tests/fd_svm_mini.h"
#include "../../runtime/tests/fd_svm_elfgen.h"
#include "../../../ballet/murmur3/fd_murmur3.h"
#include "../../../ballet/sbpf/fd_sbpf_instr.h"
#include "../../../ballet/sbpf/fd_sbpf_opcodes.h"
#include "../../log_collector/fd_log_collector.h"

#include <limits.h>
#include <stdio.h> /* printf */

#define LAMPORTS    1000000UL
#define INIT_DLEN   8UL

/* ABI v1 per-account serialization layout:
   80-byte header + 8-byte data_len + data (8-aligned) + 10240 realloc + 8 rent_epoch */
#define ACCT_META_SZ       88UL
#define ACCT_DLEN_OFF      (ACCT_META_SZ - sizeof(ulong))
#define ACCT_SERIALIZED_SZ (ACCT_META_SZ + fd_ulong_align_up( INIT_DLEN, 8UL ) + 10240UL + 8UL)

#define HEAP_VA(off) (FD_VM_MEM_MAP_HEAP_REGION_START + (off))

#define MAX_CFG_ACCTS 8

static fd_pubkey_t const callee_program_pubkey = {{
  0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA, 0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,
  0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA, 0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA,0xAA }};

static fd_pubkey_t const acct1_pubkey = {{
  0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11, 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11,
  0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11, 0x11,0x11,0x11,0x11,0x11,0x11,0x11,0x11 }};

/* acct2_pubkey is reserved for multi-account tests */
static fd_pubkey_t const acct2_pubkey = {{
  0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22, 0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22,
  0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22, 0x22,0x22,0x22,0x22,0x22,0x22,0x22,0x22 }};

typedef struct {
  fd_pubkey_t const * pubkey;
  fd_pubkey_t const * owner;
  ulong               lamports;
  ulong               dlen;
  uchar               data_fill;
  uint                executable : 1;
} acct_spec_t;

typedef struct {
  uchar acct_idx;        /* index into cfg->accts[] */
  uchar is_signer  : 1;
  uchar is_writable: 1;  /* outer writability */
} outer_acct_spec_t;

/* signer_seed_group_t: one PDA signer group.  The CPI runtime derives a PDA
   from (seeds[0..num_seeds-1], caller_program_id) and grants signer privilege
   to any account whose pubkey matches. */
typedef struct {
  uchar num_seeds;          /* number of byte-slice seeds for this signer */
  uchar seed_lens[ 8 ];     /* up to 8 seeds, each up to 32 bytes */
  uchar seed_data[ 8 ][ 32 ];
} signer_seed_group_t;

typedef struct {
  uchar acct_idx;                /* index into cfg->accts[] */
  uchar omit             : 1;    /* skip this entry from account_infos */
  uchar bad_key          : 1;    /* corrupt key pointer check */
  uchar bad_owner        : 1;    /* corrupt owner pointer check */
  uchar bad_lamports     : 1;    /* corrupt lamports pointer check */
  uchar bad_data         : 1;    /* corrupt data pointer check */
  uchar dlen_override_set: 1;    /* if 1, write claimed_data_len_override; else write real dlen */
  ulong claimed_data_len_override;
} info_spec_t;

typedef struct cpi_test_cfg cpi_test_cfg_t;
typedef void (*pre_cpi_hook_t)( cpi_test_cfg_t const * cfg );

struct cpi_test_cfg {
  int is_deprecated;

  /* Callee program text (built via build_*_text helpers) */
  ulong text_buf[ 64 ];
  ulong text_sz;

  /* Accounts known to the env */
  acct_spec_t       accts[ MAX_CFG_ACCTS ]; ulong n_accts;

  /* Outer instruction's account list */
  outer_acct_spec_t outer[ MAX_CFG_ACCTS ]; ulong n_outer;

  /* CPI instruction account metas */
  info_spec_t       infos[ MAX_CFG_ACCTS ]; ulong n_infos;
  uchar             cpi_meta_writable[ MAX_CFG_ACCTS ];
  uchar             cpi_meta_signer  [ MAX_CFG_ACCTS ];

  /* Optional hook: mutate input_buf after env_build but before the CPI
     syscall.  NULL = no mutation. */
  pre_cpi_hook_t    pre_cpi_hook;

  /* PDA signer seed groups (signers_seeds argument).  n_signers=0 means no
     signer seeds (the default, equivalent to signers_seeds_len=0).  Each
     entry describes one PDA signer group; the runtime derives a PDA from
     (seed_data[0..num_seeds-1], caller_program_id) and grants signer
     privilege to matching accounts. */
  signer_seed_group_t signers[ 4 ];
  ulong               n_signers;

  /* Out: filled in by rust_cpi_build / c_cpi_build to expose the heap byte
     offset of the per-info data_len field that ref_to_len_in_vm reads/writes
     during update_caller_acc. */
  ulong               data_len_haddr_off[ MAX_CFG_ACCTS ];
};

static ulong
build_noop_text( ulong * buf ) {
  ulong ic = 0UL;
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode = {.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg = 0 } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode = {.raw=FD_SBPF_OP_EXIT} } );
  return ic * 8UL;
}

static ulong
build_set_data_len_text( ulong * buf, ulong acct_idx_in_input, ulong new_len ) {
  ulong dlen_off = 8UL + acct_idx_in_input * ACCT_SERIALIZED_SZ + ACCT_DLEN_OFF;
  FD_TEST( dlen_off <= SHRT_MAX );
  ulong ic = 0UL;
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=2, .imm=(uint)new_len } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_STXDW},     .dst_reg=1, .src_reg=2, .offset=(short)dlen_off } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=0 } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_EXIT} } );
  return ic * 8UL;
}

static ulong
build_write_data_text( ulong * buf, ulong acct_idx_in_input, uchar pat, ulong cnt ) {
  ulong data_off = 8UL + acct_idx_in_input * ACCT_SERIALIZED_SZ + ACCT_META_SZ;
  FD_TEST( data_off + cnt <= SHRT_MAX );
  FD_TEST( cnt <= 16UL ); /* keep unrolled small */
  ulong ic = 0UL;
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=2, .imm=pat } );
  for( ulong i=0UL; i<cnt; i++ ) {
    buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_STXB}, .dst_reg=1, .src_reg=2, .offset=(short)(data_off+i) } );
  }
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=0 } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_EXIT} } );
  return ic * 8UL;
}

static ulong
build_grow_then_write_text( ulong * buf, ulong acct_idx_in_input, ulong new_dlen, uchar pat, ulong cnt ) {
  ulong dlen_off = 8UL + acct_idx_in_input * ACCT_SERIALIZED_SZ + ACCT_DLEN_OFF;
  ulong data_off = 8UL + acct_idx_in_input * ACCT_SERIALIZED_SZ + ACCT_META_SZ;
  FD_TEST( data_off + cnt <= SHRT_MAX );
  FD_TEST( cnt <= 16UL );
  ulong ic = 0UL;
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=2, .imm=(uint)new_dlen } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_STXDW},     .dst_reg=1, .src_reg=2, .offset=(short)dlen_off } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=2, .imm=pat } );
  for( ulong i=0UL; i<cnt; i++ ) {
    buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_STXB}, .dst_reg=1, .src_reg=2, .offset=(short)(data_off+i) } );
  }
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=0 } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_EXIT} } );
  return ic * 8UL;
}

/* Returns a non-zero error code from the callee.  Used for testing CPI
   error propagation. */
static ulong
build_error_return_text( ulong * buf, ulong err_code ) {
  ulong ic = 0UL;
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=0, .imm=(uint)err_code } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_EXIT} } );
  return ic * 8UL;
}

#define ACCT_BUF_SZ (MAX_PERMITTED_DATA_INCREASE + 1024)

static uchar prog_data_buf[ 4096 ] __attribute__((aligned(8)));
static uchar acct_data_buf[ MAX_CFG_ACCTS ][ ACCT_BUF_SZ ] __attribute__((aligned(8)));

static void
init_entry_from_spec( fd_acc_t *          acc,
                      uchar *             data_buf,
                      ulong               data_buf_sz,
                      acct_spec_t const * spec ) {
  FD_TEST( data_buf_sz >= spec->dlen );
  memset( acc, 0, sizeof(*acc) );
  memcpy( acc->pubkey, spec->pubkey, sizeof(fd_pubkey_t) );
  memcpy( acc->owner,  spec->owner,  sizeof(fd_pubkey_t) );
  acc->lamports   = spec->lamports;
  acc->executable = (int)spec->executable;
  acc->data_len   = spec->dlen;
  acc->data       = data_buf;
  if( spec->dlen ) {
    memset( data_buf, spec->data_fill, spec->dlen );
  }
}

static fd_acc_t * g_acct_entries[ MAX_CFG_ACCTS ];

/* With --print 1 each call prints a line of what it left behind, logs
   and called instructions included.  Two builds treat programs the same
   way if they print the same lines.  --scale N makes N times as many of
   the random calls. */
static int   g_print;
static ulong g_scale = 1UL;

/* Hashes of the log and of the instructions called, of whatever ran since
   env_build */
static void
witness_hash( fd_runtime_t const * runtime,
              ulong *              log_hash,
              ulong *              call_hash ) {
  fd_log_collector_t const * log = runtime->log.log_collector;
  *log_hash = fd_hash( 1UL+(ulong)log->buf_sz, log->buf, log->buf_sz );
  ulong h = 1UL;
  for( ulong i=1UL; i<fd_ulong_min( runtime->instr.trace_length, FD_MAX_INSTRUCTION_TRACE_LENGTH ); i++ ) {
    fd_instr_info_t const * c = &runtime->instr.trace[ i ];
    h = fd_hash( h, c->data, c->data_sz );
    h = fd_ulong_hash( h ^ ( (ulong)c->program_id | (ulong)c->stack_height<<8 | (ulong)c->acct_cnt<<16 | (ulong)c->data_sz<<32 ) );
    for( ulong a=0UL; a<c->acct_cnt; a++ ) h = fd_ulong_hash( h ^ ( (ulong)c->accounts[ a ].index_in_transaction | (ulong)!!c->accounts[ a ].is_writable<<16 | (ulong)!!c->accounts[ a ].is_signer<<17 ) );
  }
  *call_hash = h;
}

static void
witness_print( fd_vm_t const * vm,
               ulong           acct_cnt,
               int             ret,
               ulong           input_hash ) {
  static ulong n;
  n++;
  if( FD_LIKELY( !g_print ) ) return;
  fd_txn_out_t const * out = vm->instr_ctx->txn_out;
  ulong log_hash, call_hash, h = 1UL;
  witness_hash( vm->instr_ctx->runtime, &log_hash, &call_hash );
  for( ulong i=0UL; i<acct_cnt; i++ ) {
    fd_acc_t const * a = g_acct_entries[ i ];
    h = fd_ulong_hash( h^a->lamports );
    h = fd_ulong_hash( h^a->data_len^(ulong)out->accounts.touched[ 1UL+i ]<<40 );
    h = fd_hash( h, a->owner, 32UL );
    h = fd_hash( h, a->data, a->data_len );
  }
  printf( "call %lu ret %d err %d %d %u cu %lu segv %lx %lu %d resize %ld accounts %016lx heap %016lx input %016lx log %u %016lx calls %lu %016lx\n",
          n, ret, out->err.exec_err_kind, out->err.exec_err, out->err.exec_err_idx, vm->cu, vm->segv_vaddr, (ulong)vm->segv_access_len, (int)vm->segv_access_type,
          (long)out->details.accounts_resize_delta, h, fd_hash( 1UL, vm->heap, 8192UL ), input_hash,
          (uint)vm->instr_ctx->runtime->log.log_collector->buf_sz, log_hash, vm->instr_ctx->runtime->instr.trace_length, call_hash );
}

static void
env_build( fd_svm_mini_t *        mini,
           cpi_test_cfg_t const * cfg ) {
  FD_TEST( cfg->n_accts >= 1UL && cfg->n_accts <= MAX_CFG_ACCTS );

  fd_runtime_t * runtime = mini->runtime;
  fd_vm_t *      vm      = mini->vm;

  /* Build callee ELF */
  ulong elf_sz = fd_svm_elfgen_sz( cfg->text_sz, 0UL );
  static uchar elf_buf[ 4096 ];
  FD_TEST( elf_sz <= sizeof(elf_buf) );
  fd_svm_elfgen( elf_buf, elf_sz, (uchar const *)cfg->text_buf, cfg->text_sz, NULL, 0UL );

  /* Reset svm_mini */
  fd_svm_mini_params_t params[1];
  fd_svm_mini_params_default( params );
  ulong root_bank_idx = fd_svm_mini_reset( mini, params );
  fd_bank_t * bank = fd_svm_mini_bank( mini, root_bank_idx );

  fd_features_disable_all( &bank->f.features );
  bank->f.features.loosen_cpi_size_restriction = 0UL;

  /* Build txn_out: index 0 is the program; indices 1.. are the cfg accounts */
  static fd_txn_out_t txn_out[1];
  memset( txn_out, 0, sizeof(fd_txn_out_t) );
  ulong txn_acc_cnt = 1UL + cfg->n_accts;
  FD_TEST( txn_acc_cnt <= FD_TXN_ACCT_ADDR_MAX );
  txn_out->accounts.cnt = (ushort)txn_acc_cnt;
  fd_memset( txn_out->accounts.keys,    0, sizeof(fd_pubkey_t)*MAX_TX_ACCOUNT_LOCKS );
  fd_memset( runtime->accounts.account, 0, sizeof(fd_acc_t)*MAX_TX_ACCOUNT_LOCKS );
  for( ulong i=0UL; i<MAX_TX_ACCOUNT_LOCKS; i++ ) {
    txn_out->accounts.account[i] = &runtime->accounts.account[ i ];
  }

  /* Program account at index 0 */
  FD_TEST( sizeof(prog_data_buf) >= elf_sz );
  fd_acc_t * prog_entry = txn_out->accounts.account[0];
  memset( prog_entry, 0, sizeof(*prog_entry) );
  memcpy( prog_entry->pubkey, &callee_program_pubkey, sizeof(fd_pubkey_t) );
  memcpy( prog_entry->owner, &fd_solana_bpf_loader_program_id, sizeof(fd_pubkey_t) );
  prog_entry->executable = 1;
  prog_entry->lamports   = LAMPORTS;
  prog_entry->data_len   = elf_sz;
  prog_entry->data       = prog_data_buf;
  memcpy( prog_data_buf, elf_buf, elf_sz );
  memcpy( &txn_out->accounts.keys[0], &callee_program_pubkey, sizeof(fd_pubkey_t) );

  /* Data accounts at indices 1..n_accts */
  for( ulong i=0UL; i<cfg->n_accts; i++ ) {
    fd_acc_t * acc = txn_out->accounts.account[1UL+i];
    init_entry_from_spec( acc, acct_data_buf[i], sizeof(acct_data_buf[i]), &cfg->accts[i] );
    g_acct_entries[i] = acc;
    memcpy( &txn_out->accounts.keys[1UL+i], cfg->accts[i].pubkey, sizeof(fd_pubkey_t) );
  }
  for( ulong i=0UL; i<txn_acc_cnt; i++ ) {
    fd_svm_mini_put_account_rooted( mini, txn_out->accounts.account[i] );
  }
  /* Reset refcnts (stale from prior env_build invocation) */
  for( ulong i=0UL; i<txn_acc_cnt; i++ ) runtime->accounts.refcnt[i] = 0UL;

  ulong exec_bank_idx = fd_svm_mini_attach_child( mini, root_bank_idx, bank->f.slot + 1UL );
  bank = fd_svm_mini_bank( mini, exec_bank_idx );

  fd_instr_info_t * instr = &runtime->instr.trace[0];
  memset( instr, 0, sizeof(fd_instr_info_t) );
  instr->program_id = 0;
  ulong outer_acct_total = 1UL + cfg->n_outer;
  FD_TEST( outer_acct_total <= FD_TXN_INSTR_ACCT_MAX );
  instr->acct_cnt = (ushort)outer_acct_total;

  uchar acc_idx_seen[ FD_TXN_ACCT_ADDR_MAX ] = {0};
  fd_instr_info_setup_instr_account( instr, acc_idx_seen, 0, 0, 0, 0, 0 );

  ulong start_lamp_lo = LAMPORTS;
  for( ulong i=0UL; i<cfg->n_outer; i++ ) {
    ushort outer_pos = (ushort)(1UL + i);
    /* txn_idx reflects the true txn position of this account (1 + acct_idx),
       enabling duplicate detection when two slots share the same acct_idx. */
    ushort txn_idx = (ushort)(1UL + cfg->outer[i].acct_idx);
    fd_instr_info_setup_instr_account( instr, acc_idx_seen,
        txn_idx, outer_pos, outer_pos,
        cfg->outer[i].is_writable,
        cfg->outer[i].is_signer );
    /* Only count unique accounts in lamport sum (skip duplicates). */
    if( !instr->is_duplicate[ outer_pos ] ) {
      start_lamp_lo += cfg->accts[ cfg->outer[i].acct_idx ].lamports;
    }
  }
  instr->starting_lamports_h = 0UL;
  instr->starting_lamports_l = start_lamp_lo;

  /* Instr exec ctx */
  fd_exec_instr_ctx_t * instr_ctx = &runtime->instr.stack[0];
  memset( instr_ctx, 0, sizeof(fd_exec_instr_ctx_t) );
  instr_ctx->instr   = instr;
  instr_ctx->runtime = runtime;
  instr_ctx->txn_out = txn_out;
  instr_ctx->bank    = bank;
  runtime->instr.stack_sz     = 1;
  runtime->instr.trace_length = 1UL;
  runtime->instr.current_idx  = 0;
  static fd_log_collector_t log[1];
  runtime->log.log_collector = log;
  fd_log_collector_init( log, 1 );

  static fd_vm_acc_region_meta_t arm[ MAX_CFG_ACCTS + 1UL ];
  memset( arm, 0, sizeof(arm) );
  for( ulong i=0UL; i<cfg->n_outer; i++ ) {
    ulong block = i*ACCT_SERIALIZED_SZ;
    arm[ 1UL + i ].acc             = g_acct_entries[ cfg->outer[i].acct_idx ];
    arm[ 1UL + i ].touched           = &txn_out->accounts.touched[ 1UL + cfg->outer[i].acct_idx ];
    arm[ 1UL + i ].original_data_len = cfg->accts[ cfg->outer[i].acct_idx ].dlen;
    arm[ 1UL + i ].vm_key_addr       = FD_VM_MEM_MAP_INPUT_REGION_START + block + 8UL;
    arm[ 1UL + i ].vm_owner_addr     = FD_VM_MEM_MAP_INPUT_REGION_START + block + 40UL;
    arm[ 1UL + i ].vm_lamports_addr  = FD_VM_MEM_MAP_INPUT_REGION_START + block + 72UL;
    arm[ 1UL + i ].vm_data_addr      = FD_VM_MEM_MAP_INPUT_REGION_START + block + ACCT_META_SZ;
  }

  static uchar rodata[ 100 ];
  memset( rodata, 0, sizeof(rodata) );
  FD_TEST( fd_vm_init(
    vm, instr_ctx,
    FD_VM_HEAP_DEFAULT, FD_VM_COMPUTE_UNIT_LIMIT,
    rodata, sizeof(rodata),
    NULL, 0UL, 0UL, 0UL, 0UL, NULL,
    TEST_VM_DEFAULT_SBPF_VERSION,
    NULL, mini->sha256, NULL, 0U,
    arm, (uchar)cfg->is_deprecated,
    0, (ulong[ FD_VM_REG_CNT ]){ 0 }
  ) );

  fd_vm_mem_init_full( vm );
}

static uchar                input_buf [ 131072 ] __attribute__((aligned(16)));
static fd_vm_input_region_t input_regs[ MAX_CFG_ACCTS + 2 ];

/* Canonical-offset helpers: vaddrs for a given outer-instr account index `i`,
   matching the layout env_build wrote into acc_region_metas. */
static inline ulong canonical_key_vaddr     ( ulong i ) { return FD_VM_MEM_MAP_INPUT_REGION_START + i*ACCT_SERIALIZED_SZ +  8UL; }
static inline ulong canonical_owner_vaddr   ( ulong i ) { return FD_VM_MEM_MAP_INPUT_REGION_START + i*ACCT_SERIALIZED_SZ + 40UL; }
static inline ulong canonical_lamports_vaddr( ulong i ) { return FD_VM_MEM_MAP_INPUT_REGION_START + i*ACCT_SERIALIZED_SZ + 72UL; }
static inline ulong canonical_data_vaddr    ( ulong i ) { return FD_VM_MEM_MAP_INPUT_REGION_START + i*ACCT_SERIALIZED_SZ + ACCT_META_SZ; }

static inline ulong canonical_key_off     ( ulong i ) { return i*ACCT_SERIALIZED_SZ +  8UL; }
static inline ulong canonical_owner_off   ( ulong i ) { return i*ACCT_SERIALIZED_SZ + 40UL; }
static inline ulong canonical_lamports_off( ulong i ) { return i*ACCT_SERIALIZED_SZ + 72UL; }
static inline ulong canonical_dlen_off    ( ulong i ) { return i*ACCT_SERIALIZED_SZ + ACCT_DLEN_OFF; }
static inline ulong canonical_data_off    ( ulong i ) { return i*ACCT_SERIALIZED_SZ + ACCT_META_SZ; }

static void
setup_input_region_for_cfg( fd_vm_t * vm, cpi_test_cfg_t const * cfg ) {
  memset( input_buf, 0, sizeof(input_buf) );

  /* Per outer account, write the canonical pubkey/owner/lamports/dlen bytes
     into input_buf so the pointer-equality checks find consistent data. */
  for( ulong i=0UL; i<cfg->n_outer; i++ ) {
    acct_spec_t const * spec = &cfg->accts[ cfg->outer[i].acct_idx ];
    memcpy( input_buf + canonical_key_off  ( i ), spec->pubkey, 32 );
    memcpy( input_buf + canonical_owner_off( i ), spec->owner,  32 );
    *(ulong *)( input_buf + canonical_lamports_off( i ) ) = spec->lamports;
    /* dlen: use info override if the explicit flag is set, else the real dlen */
    ulong stored_len = spec->dlen;
    if( i < cfg->n_infos && cfg->infos[i].dlen_override_set ) {
      stored_len = cfg->infos[i].claimed_data_len_override;
    }
    *(ulong *)( input_buf + canonical_dlen_off( i ) ) = stored_len;
    /* data: copy the real bytes too so callee reads see them */
    if( spec->dlen ) {
      memset( input_buf + canonical_data_off( i ), spec->data_fill, spec->dlen );
    }
  }

  /* Initialize all region slots to the same backing buffer.  The runtime
     writes to input_mem_regions[ region_idx + 1 ] for per-account
     region updates; sharing the buffer is harmless because each slot has
     independent {region_sz, is_writable} fields. */
  for( ulong i=0UL; i<sizeof(input_regs)/sizeof(input_regs[0]); i++ ) {
    input_regs[i] = (fd_vm_input_region_t){
      .haddr                  = (ulong)input_buf,
      .region_sz              = (uint)sizeof(input_buf),
      .address_space_reserved = sizeof(input_buf),
      .is_writable            = 1,
    };
  }
  vm->input_mem_regions     = input_regs;
  vm->input_mem_regions_cnt = (uint)( sizeof(input_regs)/sizeof(input_regs[0]) );
  vm->region_haddr[4]       = (ulong)input_buf;
  vm->region_ld_sz[4]       = (uint)sizeof(input_buf);
  vm->region_st_sz[4]       = (uint)sizeof(input_buf);
}

/* -------------------------------------------------------------------------- *
 * Rust ABI CPI memory builder                                                *
 * -------------------------------------------------------------------------- */

static void
rust_cpi_build( fd_vm_t *              vm,
                cpi_test_cfg_t const * cfg,
                ulong *                out_instr_va,
                ulong *                out_acct_infos_va,
                ulong *                out_num_infos ) {
  ulong h = 0UL;

  /* Instruction header */
  fd_vm_rust_instruction_t * instr = (fd_vm_rust_instruction_t *)&vm->heap[h];
  *out_instr_va = HEAP_VA( h );
  h += sizeof(fd_vm_rust_instruction_t);

  /* Account metas (CPI side) */
  h = fd_ulong_align_up( h, 8UL );
  ulong metas_off = h;
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    fd_vm_rust_account_meta_t * m = (fd_vm_rust_account_meta_t *)&vm->heap[h];
    h += sizeof(fd_vm_rust_account_meta_t);
    memcpy( m->pubkey, cfg->accts[ cfg->infos[i].acct_idx ].pubkey, 32 );
    m->is_signer   = cfg->cpi_meta_signer  [i];
    m->is_writable = cfg->cpi_meta_writable[i];
  }

  /* Per-info: lamports box and data box live in the heap (the user-allocated
     Rc<RefCell<...>> structures), but their `addr` payloads point at the
     canonical input-region vaddrs.  Pubkey and owner addrs are direct
     pointers into the input region (no Rc wrapper). */
  h = fd_ulong_align_up( h, 8UL );
  ulong lb_off[ MAX_CFG_ACCTS ];
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    lb_off[i] = h;
    /* fd_vm_rc_refcell_ref_t = {strong, weak, borrow, addr}; payload (addr)
       lives at offset offsetof(fd_vm_rc_refcell_t, payload) = 24.  The macro
       LAMPORTS_VADDR reads `addr` at that payload offset. */
    *(fd_vm_rc_refcell_ref_t *)&vm->heap[h] = (fd_vm_rc_refcell_ref_t){
      .strong = 1,
      .addr   = canonical_lamports_vaddr( i ),
    };
    h += sizeof(fd_vm_rc_refcell_ref_t);
  }

  h = fd_ulong_align_up( h, 8UL );
  ulong db_off[ MAX_CFG_ACCTS ];
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    db_off[i] = h;
    /* If dlen_override_set, write the lie into the RefCell vec's len field —
       this is what ref_to_len_in_vm reads for the Rust ABI (data_len_vaddr =
       data_box_addr + 24 + 8 = the `len` field of fd_vm_rc_refcell_vec_t). */
    ulong dlen = cfg->accts[ cfg->infos[i].acct_idx ].dlen;
    if( cfg->infos[i].dlen_override_set ) dlen = cfg->infos[i].claimed_data_len_override;
    *(fd_vm_rc_refcell_vec_t *)&vm->heap[h] = (fd_vm_rc_refcell_vec_t){
      .strong = 1,
      .addr   = canonical_data_vaddr( i ),
      .len    = dlen,
    };
    /* Expose the heap offset of the `len` field for tests that need to
       inspect post-CPI. */
    ((cpi_test_cfg_t *)cfg)->data_len_haddr_off[i] = h + offsetof(fd_vm_rc_refcell_vec_t, len);
    h += sizeof(fd_vm_rc_refcell_vec_t);
  }

  /* Account infos array */
  h = fd_ulong_align_up( h, 8UL );
  *out_acct_infos_va = HEAP_VA( h );
  ulong included = 0UL;
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    if( cfg->infos[i].omit ) continue;
    fd_vm_rust_account_info_t * info = (fd_vm_rust_account_info_t *)&vm->heap[h];
    h += sizeof(fd_vm_rust_account_info_t);
    *info = (fd_vm_rust_account_info_t){
      .pubkey_addr       = canonical_key_vaddr  ( i ),
      .lamports_box_addr = HEAP_VA( lb_off[i] ),
      .data_box_addr     = HEAP_VA( db_off[i] ),
      .owner_addr        = canonical_owner_vaddr( i ),
      .is_signer         = cfg->cpi_meta_signer  [i],
      .is_writable       = cfg->cpi_meta_writable[i],
    };
    /* Pointer-corruption switches: nudge to a still-8-byte-aligned but
       wrong address.  +1 would break alignment on the Rc dereference and
       trigger a VM error before the equality check fires. */
    if( cfg->infos[i].bad_key      ) info->pubkey_addr       += 8UL;
    if( cfg->infos[i].bad_owner    ) info->owner_addr        += 8UL;
    if( cfg->infos[i].bad_lamports ) info->lamports_box_addr += 8UL;
    if( cfg->infos[i].bad_data     ) info->data_box_addr     += 8UL;
    included++;
  }
  *out_num_infos = included;

  instr->accounts = (fd_vm_rust_vec_t){ .addr = HEAP_VA( metas_off ), .cap = cfg->n_infos, .len = cfg->n_infos };
  ulong data_off = fd_ulong_align_up( h, 8UL );
  vm->heap[ data_off ] = 0;
  instr->data     = (fd_vm_rust_vec_t){ .addr = HEAP_VA( data_off ), .cap = 1, .len = 1 };
  memcpy( instr->pubkey, callee_program_pubkey.uc, 32 );

  setup_input_region_for_cfg( vm, cfg );
}

/* -------------------------------------------------------------------------- *
 * C ABI CPI memory builder                                                   *
 * -------------------------------------------------------------------------- */

static void
c_cpi_build( fd_vm_t *              vm,
             cpi_test_cfg_t const * cfg,
             ulong *                out_instr_va,
             ulong *                out_acct_infos_va,
             ulong *                out_num_infos ) {
  ulong h = 0UL;

  fd_vm_c_instruction_t * instr = (fd_vm_c_instruction_t *)&vm->heap[h];
  *out_instr_va = HEAP_VA( h );
  h += sizeof(fd_vm_c_instruction_t);

  h = fd_ulong_align_up( h, 8UL );
  ulong metas_off = h;
  ulong meta_pubkey_off[ MAX_CFG_ACCTS ];
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    fd_vm_c_account_meta_t * m = (fd_vm_c_account_meta_t *)&vm->heap[h];
    h += sizeof(fd_vm_c_account_meta_t);
    /* For C ABI we still need a pubkey to point at */
    meta_pubkey_off[i] = 0UL; /* filled in below */
    (void)m;
  }

  h = fd_ulong_align_up( h, 8UL );
  ulong prog_off = h;
  memcpy( &vm->heap[h], callee_program_pubkey.uc, 32 ); h += 32;

  /* Fill in the meta pubkey_addr to point at the canonical input-region
     pubkey vaddr (same as the pointer check expects). */
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    fd_vm_c_account_meta_t * m = (fd_vm_c_account_meta_t *)( vm->heap + metas_off
        + i*sizeof(fd_vm_c_account_meta_t) );
    m->pubkey_addr = canonical_key_vaddr( i );
    m->is_signer   = cfg->cpi_meta_signer  [i];
    m->is_writable = cfg->cpi_meta_writable[i];
    meta_pubkey_off[i] = 0UL; (void)meta_pubkey_off;
  }
  (void)meta_pubkey_off;

  /* Account infos array.  All field addrs point into the canonical input-region
     layout (matching env_build's acc_region_metas). */
  h = fd_ulong_align_up( h, 8UL );
  *out_acct_infos_va = HEAP_VA( h );
  ulong included = 0UL;
  for( ulong i=0UL; i<cfg->n_infos; i++ ) {
    if( cfg->infos[i].omit ) continue;
    fd_vm_c_account_info_t * info = (fd_vm_c_account_info_t *)&vm->heap[h];
    /* Expose the heap offset of the data_sz field for tests that need to
       inspect post-CPI. */
    ((cpi_test_cfg_t *)cfg)->data_len_haddr_off[i] = h + offsetof(fd_vm_c_account_info_t, data_sz);
    h += sizeof(fd_vm_c_account_info_t);
    /* If dlen_override_set, write the lie into info->data_sz — this is what
       ref_to_len_in_vm reads for the C ABI (data_len_vaddr resolves to the
       vaddr of info->data_sz). */
    ulong dlen = cfg->accts[ cfg->infos[i].acct_idx ].dlen;
    if( cfg->infos[i].dlen_override_set ) dlen = cfg->infos[i].claimed_data_len_override;
    *info = (fd_vm_c_account_info_t){
      .pubkey_addr   = canonical_key_vaddr     ( i ),
      .lamports_addr = canonical_lamports_vaddr( i ),
      .data_sz       = dlen,
      .data_addr     = canonical_data_vaddr    ( i ),
      .owner_addr    = canonical_owner_vaddr   ( i ),
      .is_signer     = cfg->cpi_meta_signer  [i],
      .is_writable   = cfg->cpi_meta_writable[i],
    };
    /* +8 (still aligned, but wrong) — see Rust ABI counterpart for rationale. */
    if( cfg->infos[i].bad_key      ) info->pubkey_addr   += 8UL;
    if( cfg->infos[i].bad_owner    ) info->owner_addr    += 8UL;
    if( cfg->infos[i].bad_lamports ) info->lamports_addr += 8UL;
    if( cfg->infos[i].bad_data     ) info->data_addr     += 8UL;
    included++;
  }
  *out_num_infos = included;

  instr->program_id_addr = HEAP_VA( prog_off );
  instr->accounts_addr   = HEAP_VA( metas_off );
  instr->accounts_len    = cfg->n_infos;
  ulong data_off = fd_ulong_align_up( h, 8UL );
  vm->heap[ data_off ] = 0;
  instr->data_addr       = HEAP_VA( data_off );
  instr->data_len        = 1UL;

  setup_input_region_for_cfg( vm, cfg );
}

/* -------------------------------------------------------------------------- *
 * Test runners                                                               *
 * -------------------------------------------------------------------------- */

typedef int (* cpi_syscall_fn_t)( void *, ulong, ulong, ulong, ulong, ulong );

/* build_signers_in_heap: lay out the signers_seeds argument in vm->heap
   starting at `*h_inout` (heap byte offset), and return the vm vaddr of
   the outer slice.  Returns 0 if n_signers==0 (no signers).

   Memory layout (all 8-byte aligned):

     outer_array[n_signers]    : fd_vm_vec_t  — outer level
     per_signer[i][num_seeds]  : fd_vm_vec_t  — mid level (seeds list)
     seed_bytes[i][j][len]     : uchar[]      — leaf level (actual bytes)

   The signers_seeds_va argument to the CPI syscall must point at the outer
   array and signers_seeds_cnt = n_signers. */
static ulong
build_signers_in_heap( fd_vm_t *              vm,
                       cpi_test_cfg_t const * cfg,
                       ulong *                h_inout,
                       ulong *                out_cnt ) {
  *out_cnt = cfg->n_signers;
  if( cfg->n_signers == 0UL ) return 0UL;

  ulong h = *h_inout;
  h = fd_ulong_align_up( h, 8UL );

  /* Allocate the outer slice (n_signers fd_vm_vec_t entries). */
  ulong outer_off = h;
  h += cfg->n_signers * FD_VM_VEC_SIZE;

  /* For each signer group, allocate its per-seed slice and then each seed. */
  for( ulong i=0UL; i<cfg->n_signers; i++ ) {
    signer_seed_group_t const * sg = &cfg->signers[i];
    h = fd_ulong_align_up( h, 8UL );
    ulong mid_off = h;
    h += sg->num_seeds * FD_VM_VEC_SIZE;

    /* Fill in the outer entry: addr = mid slice vaddr, len = num_seeds. */
    fd_vm_vec_t * outer = (fd_vm_vec_t *)( vm->heap + outer_off + i*FD_VM_VEC_SIZE );
    outer->addr = HEAP_VA( mid_off );
    outer->len  = sg->num_seeds;

    /* Allocate and fill each seed's bytes, fill in the mid entry. */
    for( ulong j=0UL; j<sg->num_seeds; j++ ) {
      h = fd_ulong_align_up( h, 1UL );
      ulong seed_off = h;
      ulong seed_len = sg->seed_lens[j];
      memcpy( vm->heap + seed_off, sg->seed_data[j], seed_len );
      h += seed_len;

      fd_vm_vec_t * mid = (fd_vm_vec_t *)( vm->heap + mid_off + j*FD_VM_VEC_SIZE );
      mid->addr = HEAP_VA( seed_off );
      mid->len  = seed_len;
    }
  }

  *h_inout = h;
  return HEAP_VA( outer_off );
}

static int
run_one( fd_svm_mini_t *  mini,
         cpi_test_cfg_t * cfg,
         int              rust_abi ) {
  env_build( mini, cfg );

  ulong instr_va, infos_va, n_infos;
  if( rust_abi ) rust_cpi_build( mini->vm, cfg, &instr_va, &infos_va, &n_infos );
  else           c_cpi_build   ( mini->vm, cfg, &instr_va, &infos_va, &n_infos );

  fd_vm_t * vm      = mini->vm;
  ulong signers_h   = 4096UL;
  ulong signers_cnt = 0UL;
  ulong signers_va  = build_signers_in_heap( vm, cfg, &signers_h, &signers_cnt );

  if( cfg->pre_cpi_hook ) cfg->pre_cpi_hook( cfg );

  cpi_syscall_fn_t fn = rust_abi ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
  int ret = fn( mini->vm, instr_va, infos_va, n_infos, signers_va, signers_cnt );
  witness_print( vm, cfg->n_accts, ret, fd_hash( 1UL, input_buf, sizeof(input_buf) ) );
  return ret;
}

static void
run_matrix( fd_svm_mini_t *  mini,
            cpi_test_cfg_t * cfg,
            char const *     name,
            int              expected_err[2][2] ) {
  for( int dep=0; dep<2; dep++ ) {
    for( int abi=0; abi<2; abi++ ) {
      cfg->is_deprecated = dep;
      int want = expected_err[dep][abi];
      int got = run_one( mini, cfg, /*rust_abi=*/!abi );
      if( FD_UNLIKELY( got != want ) ) {
        fd_txn_out_t * txo = mini->vm->instr_ctx->txn_out;
        FD_LOG_ERR(( "%s: dep=%d abi=%s expected=%d got=%d "
                     "(txn.err.exec_err=%d idx=%u)",
                     name, dep, abi==0 ? "rust" : "c", want, got,
                     txo->err.exec_err, txo->err.exec_err_idx ));
      }
    }
  }
}

/* Fill expected_err[2][2] with a single value across every cell. */
static void
expect_all( int e[2][2], int err ) {
  for( int d=0; d<2; d++ ) for( int a=0; a<2; a++ )
    e[d][a] = err;
}

/* Initialize a single-account writable cfg: one acct (acct1, owned by callee
   program, INIT_DLEN), one outer slot (writable), one CPI info, CPI writable.
   Tests start from this and override what they need. */
static void
simple_writable_cfg( cpi_test_cfg_t * cfg ) {
  memset( cfg, 0, sizeof(*cfg) );
  cfg->text_sz = build_noop_text( cfg->text_buf );
  cfg->n_accts = 1;
  cfg->accts[0] = (acct_spec_t){
    .pubkey = &acct1_pubkey, .owner = &callee_program_pubkey,
    .lamports = LAMPORTS, .dlen = INIT_DLEN };
  cfg->n_outer = 1;
  cfg->outer[0] = (outer_acct_spec_t){ .acct_idx=0, .is_writable=1 };
  cfg->n_infos = 1;
  cfg->infos[0] = (info_spec_t){ .acct_idx=0 };
  cfg->cpi_meta_writable[0] = 1;
}

/* Pre-CPI hooks: run after env_build / setup_input_region but before the CPI
   syscall fires.  Use to mutate the serialized input region (lamports, owner,
   data_len) so that update_callee_acc sees the mutated values. */

static void
hook_lamports_plus1000( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  *(ulong *)( input_buf + canonical_lamports_off( 0UL ) ) = LAMPORTS + 1000UL;
}

static void
hook_owner_system_program( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  memcpy( input_buf + canonical_owner_off( 0UL ),
          fd_solana_system_program_id.uc, 32 );
}

static void
hook_owner_same( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  memcpy( input_buf + canonical_owner_off( 0UL ),
          callee_program_pubkey.uc, 32 );
}

static void
hook_dlen_to_100( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) = 100UL;
}

static void
hook_lamports_uint64_max( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  *(ulong *)( input_buf + canonical_lamports_off( 0UL ) ) = ULONG_MAX;
}

static void
hook_lamports_zero( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  *(ulong *)( input_buf + canonical_lamports_off( 0UL ) ) = 0UL;
}

/* Mutates BOTH lamports (LAMPORTS+500) and owner (system program). */
static void
hook_lamports_and_owner( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  *(ulong *)( input_buf + canonical_lamports_off( 0UL ) ) = LAMPORTS + 500UL;
  memcpy( input_buf + canonical_owner_off( 0UL ),
          fd_solana_system_program_id.uc, 32 );
}

static void
hook_lamports_plus777( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  *(ulong *)( input_buf + canonical_lamports_off( 0UL ) ) = LAMPORTS + 777UL;
}

/* Extra pubkeys for multi-account tests (acct3..acct7, alt owner). */
static fd_pubkey_t const acct3_pubkey = {{
  0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33, 0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33,
  0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33, 0x33,0x33,0x33,0x33,0x33,0x33,0x33,0x33 }};
static fd_pubkey_t const acct4_pubkey = {{
  0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44, 0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44,
  0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44, 0x44,0x44,0x44,0x44,0x44,0x44,0x44,0x44 }};
static fd_pubkey_t const acct5_pubkey = {{
  0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55, 0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55,
  0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55, 0x55,0x55,0x55,0x55,0x55,0x55,0x55,0x55 }};
static fd_pubkey_t const acct6_pubkey = {{
  0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66, 0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,
  0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66, 0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66 }};
static fd_pubkey_t const acct7_pubkey = {{
  0x77,0x77,0x77,0x77,0x77,0x77,0x77,0x77, 0x77,0x77,0x77,0x77,0x77,0x77,0x77,0x77,
  0x77,0x77,0x77,0x77,0x77,0x77,0x77,0x77, 0x77,0x77,0x77,0x77,0x77,0x77,0x77,0x77 }};

static fd_pubkey_t const acct1_alt_owner = {{
  0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC, 0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,
  0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC, 0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC,0xCC }};

static void
hook_owner_alt( cpi_test_cfg_t const * cfg ) {
  (void)cfg;
  memcpy( input_buf + canonical_owner_off( 0UL ), acct1_alt_owner.uc, 32 );
}

/* build_burn_cus_text: callee that issues `n_movs` MOV64_IMM then EXIT.
   Each MOV consumes 1 CU under the canonical sBPF model. */
static ulong
build_burn_cus_text( ulong * buf, ulong n_movs ) {
  if( n_movs > 60UL ) n_movs = 60UL;  /* text_buf cap */
  ulong ic = 0UL;
  for( ulong i=0UL; i<n_movs; i++ ) {
    buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){
      .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=2, .imm=(uint)i } );
  }
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){
    .opcode={.raw=FD_SBPF_OP_MOV64_IMM}, .dst_reg=0 } );
  buf[ic++] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=FD_SBPF_OP_EXIT} } );
  return ic * 8UL;
}

/* Find the smallest bump such that PDA(callee_program, [seed, bump]) is
   off-curve.  Iterates bump 255..1 and writes the result into *out_pda. */
static void
find_pda_two_seeds( uchar const * seed, ulong seed_len, fd_pubkey_t * out_pda, uchar * out_bump ) {
  uchar bump = 0;
  uchar const * sa[2] = { seed, &bump };
  ulong         sl[2] = { seed_len, 1UL };
  uint custom_err = UINT_MAX;
  for( ulong i=0UL; i<255UL; i++ ) {
    bump = (uchar)(255UL - i);
    sa[1] = &bump;
    int rc = fd_pubkey_derive_pda( &callee_program_pubkey, 2UL, sa, sl,
                                   NULL, out_pda, &custom_err );
    if( rc == FD_PUBKEY_SUCCESS ) { *out_bump = bump; return; }
    if( custom_err != FD_PUBKEY_ERR_INVALID_SEEDS ) {
      FD_LOG_ERR(( "find_pda: derive error %d custom=%u", rc, custom_err ));
    }
  }
  FD_LOG_ERR(( "find_pda: failed to find off-curve PDA" ));
}

/* -------------------------------------------------------------------------- *
 * ===== Privilege checks =====                                               *
 * -------------------------------------------------------------------------- */

static void
test_escalation_writable( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->outer[0].is_writable = 0;  /* outer readonly, CPI tries writable -> escalation */

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION );
  run_matrix( mini, cfg, "test_escalation_writable", e );
}

static void
test_signer_demotion( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->outer[0].is_signer = 1;
  /* CPI signer stays 0: legitimate demotion */

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_signer_demotion", e );
}

static void
test_cpi_demotion_input_region_not_clobbered( fd_svm_mini_t * mini ) {
  /* Outer-writable, CPI-readonly (legitimate demotion).  Smoke check that
     the exit-side data update gate is correctly off (per the bug-fix). */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->accts[0].data_fill = 0xAA;
  cfg->cpi_meta_writable[0] = 0;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_cpi_demotion_input_region_not_clobbered", e );
}

static void
test_missing_account( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->infos[0].omit = 1;  /* excluded from the user-facing account_infos */

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_MISSING_ACC );
  run_matrix( mini, cfg, "test_missing_account", e );
}

static void
test_duplicate_accounts( fd_svm_mini_t * mini ) {
  /* Two outer slots and two CPI infos at the same acct_idx; OR-merge of
     duplicate slots gives effective writability=1. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->n_outer = 2;
  cfg->outer[1] = (outer_acct_spec_t){ .acct_idx=0, .is_writable=1 };
  cfg->n_infos = 2;
  cfg->infos[1] = (info_spec_t){ .acct_idx=0 };
  cfg->cpi_meta_writable[1] = 1;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_duplicate_accounts", e );
}

/* Force indexed lookup through both ABI translations.  Every key has
   the same first word, so only full-key comparison can resolve it. */
static void
test_indexed_accounts( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1];
  simple_writable_cfg( cfg );
  fd_pubkey_t keys[8];
  cfg->n_accts = cfg->n_outer = cfg->n_infos = 8UL;
  for( uchar i=0U; i<8U; i++ ) {
    keys[i] = acct1_pubkey;
    keys[i].uc[31] = i;
    cfg->accts[i] = cfg->accts[0];
    cfg->accts[i].pubkey = &keys[i];
    cfg->outer[i] = (outer_acct_spec_t){ .acct_idx=i, .is_writable=1 };
    cfg->infos[i] = (info_spec_t){ .acct_idx=i };
    cfg->cpi_meta_writable[i] = 1;
  }

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_indexed_accounts", e );
}

/* Of several AccountInfos with one key the first one counts.  What the
   others point to is never looked at, however many there are. */
static void
test_first_account_info( fd_svm_mini_t * mini ) {
  for( ulong n=2UL; n<=MAX_CFG_ACCTS; n+=2UL ) for( ulong bad=0UL; bad<n; bad++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    cfg->n_accts = 2UL;
    cfg->accts[1] = cfg->accts[0];
    cfg->accts[1].pubkey = &acct2_pubkey;
    cfg->n_outer = cfg->n_infos = n;
    for( ulong i=0UL; i<n; i++ ) {
      uchar idx = (uchar)( i&1UL );
      cfg->outer[i] = (outer_acct_spec_t){ .acct_idx=idx, .is_writable=1 };
      cfg->infos[i] = (info_spec_t){ .acct_idx=idx, .bad_owner=i==bad };
      cfg->cpi_meta_writable[i] = 1;
    }

    int e[2][2]; expect_all( e, bad<2UL ? FD_VM_SYSCALL_ERR_INVALID_POINTER : FD_VM_SUCCESS );
    run_matrix( mini, cfg, "test_first_account_info", e );
  }
}

static void
test_executable_account( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->n_accts = 2;
  cfg->accts[1] = (acct_spec_t){
    .pubkey = &acct2_pubkey, .owner = &fd_solana_bpf_loader_program_id,
    .lamports = LAMPORTS, .dlen = INIT_DLEN, .executable = 1 };
  cfg->n_outer = 2;
  cfg->outer[1] = (outer_acct_spec_t){ .acct_idx=1, .is_writable=0 };
  cfg->n_infos = 2;
  cfg->infos[1] = (info_spec_t){ .acct_idx=1 };
  cfg->cpi_meta_writable[1] = 0;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_executable_account", e );
}

static void
test_cpi_dup_writable_or_merge( fd_svm_mini_t * mini ) {
  /* Two slots at same pubkey, one writable one readonly.  OR-merge to writable. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->n_outer = 2;
  cfg->outer[1] = (outer_acct_spec_t){ .acct_idx=0, .is_writable=0 };
  cfg->n_infos = 2;
  cfg->infos[1] = (info_spec_t){ .acct_idx=0 };
  cfg->cpi_meta_writable[1] = 0;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_cpi_dup_writable_or_merge", e );
}

static void
test_cpi_dup_signer_or_merge( fd_svm_mini_t * mini ) {
  /* Two slots at same pubkey, signer OR-merge.  Outer signer=1 so no escalation. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->cpi_meta_writable[0] = 0;
  cfg->cpi_meta_signer[0]   = 1;
  cfg->outer[0].is_writable = 0;
  cfg->outer[0].is_signer   = 1;
  cfg->n_outer = 2;
  cfg->outer[1] = (outer_acct_spec_t){ .acct_idx=0, .is_signer=1, .is_writable=0 };
  cfg->n_infos = 2;
  cfg->infos[1] = (info_spec_t){ .acct_idx=0 };
  cfg->cpi_meta_writable[1] = 0;
  cfg->cpi_meta_signer  [1] = 0;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_cpi_dup_signer_or_merge", e );
}

static void
test_empty_data_account( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->accts[0].dlen = 0UL;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_empty_data_account", e );
}

static void
test_max_data_length( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->accts[0].dlen      = 1024UL;
  cfg->accts[0].data_fill = 0x55;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_max_data_length", e );
}

static void
test_zero_account_cpi( fd_svm_mini_t * mini ) {
  /* env_build needs n_accts>=1; just don't reference it from outer/infos. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->n_outer = 0;
  cfg->n_infos = 0;
  cfg->cpi_meta_writable[0] = 0;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_zero_account_cpi", e );
}

static void
test_zero_data_cpi( fd_svm_mini_t * mini ) {
  /* data_len=0 is the default in both ABI builders. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_zero_data_cpi", e );
}

/* Pubkey set used by tests 45 and 88 (7 distinct accounts at the harness cap). */
static fd_pubkey_t const * const seven_pks[7] = {
  &acct1_pubkey, &acct2_pubkey,
  &acct3_pubkey, &acct4_pubkey, &acct5_pubkey, &acct6_pubkey, &acct7_pubkey };

static void
test_max_instruction_accounts_at_limit( fd_svm_mini_t * mini ) {
  /* 7 distinct writable accounts -- at MAX_CFG_ACCTS-1 (the framework cap). */
  cpi_test_cfg_t cfg[1]; memset( cfg, 0, sizeof(*cfg) );
  cfg->text_sz = build_noop_text( cfg->text_buf );
  ulong const N = 7UL;
  FD_TEST( N+1 <= MAX_CFG_ACCTS );
  cfg->n_accts = N; cfg->n_outer = N; cfg->n_infos = N;
  for( ulong i=0UL; i<N; i++ ) {
    cfg->accts[i] = (acct_spec_t){
      .pubkey = seven_pks[i], .owner = &callee_program_pubkey,
      .lamports = LAMPORTS, .dlen = INIT_DLEN, .data_fill = (uchar)(0xA0|(uchar)i) };
    cfg->outer[i] = (outer_acct_spec_t){ .acct_idx=(uchar)i, .is_writable=1 };
    cfg->infos[i] = (info_spec_t){ .acct_idx=(uchar)i };
    cfg->cpi_meta_writable[i] = 1;
  }

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_max_instruction_accounts_at_limit", e );
}

static void
test_exceed_max_account_infos( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;
  ulong instr_va, infos_va, n_infos;
  rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  int got = fd_vm_syscall_cpi_rust( vm, instr_va, infos_va, 256UL, 0UL, 0UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_MAX_INSTRUCTION_ACCOUNT_INFOS_EXCEEDED );

  env_build( mini, cfg );
  c_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  got = fd_vm_syscall_cpi_c( vm, instr_va, infos_va, 256UL, 0UL, 0UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_MAX_INSTRUCTION_ACCOUNT_INFOS_EXCEEDED );
}

static void
test_account_infos_at_max_limit( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; memset( cfg, 0, sizeof(*cfg) );
  cfg->text_sz = build_noop_text( cfg->text_buf );
  ulong const N = 7UL;
  cfg->n_accts = N; cfg->n_outer = N; cfg->n_infos = N;
  for( ulong i=0UL; i<N; i++ ) {
    cfg->accts[i] = (acct_spec_t){
      .pubkey = seven_pks[i], .owner = &callee_program_pubkey,
      .lamports = LAMPORTS, .dlen = INIT_DLEN, .data_fill = (uchar)(0xB0|(uchar)i) };
    cfg->outer[i] = (outer_acct_spec_t){ .acct_idx=(uchar)i, .is_writable=1 };
    cfg->infos[i] = (info_spec_t){ .acct_idx=(uchar)i };
    cfg->cpi_meta_writable[i] = 1;
  }

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_account_infos_at_max_limit", e );
}

static void
test_exceed_max_instruction_accounts( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;
  ulong instr_va, infos_va, n_infos;
  rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  ((fd_vm_rust_instruction_t *)vm->heap)->accounts.len = 256UL;
  int got = fd_vm_syscall_cpi_rust( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_MAX_INSTRUCTION_ACCOUNTS_EXCEEDED );

  env_build( mini, cfg );
  c_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  ((fd_vm_c_instruction_t *)vm->heap)->accounts_len = 256UL;
  got = fd_vm_syscall_cpi_c( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_MAX_INSTRUCTION_ACCOUNTS_EXCEEDED );
}

static void
test_carrier_overflow_max_instruction_accounts( fd_svm_mini_t * mini ) {
  ulong const N = MAX_CFG_ACCTS - 1UL;
  static fd_pubkey_t extra_pks[ MAX_CFG_ACCTS - 1UL ];
  for( ulong i=0UL; i<N; i++ ) memset( &extra_pks[i], 0x30 + (uchar)i, sizeof(fd_pubkey_t) );

  cpi_test_cfg_t cfg[1]; memset( cfg, 0, sizeof(*cfg) );
  cfg->text_sz = build_noop_text( cfg->text_buf );
  cfg->n_accts = N; cfg->n_outer = N; cfg->n_infos = N;
  for( ulong i=0UL; i<N; i++ ) {
    cfg->accts[i] = (acct_spec_t){
      .pubkey = &extra_pks[i], .owner = &callee_program_pubkey,
      .lamports = LAMPORTS, .dlen = INIT_DLEN, .data_fill = (uchar)(0xA0 + i) };
    cfg->outer[i] = (outer_acct_spec_t){ .acct_idx=(uchar)i, .is_writable=1 };
    cfg->infos[i] = (info_spec_t){ .acct_idx=(uchar)i };
    cfg->cpi_meta_writable[i] = 1;
  }

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_carrier_overflow_max_instruction_accounts", e );
}

static void
test_mixed_carrier( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->accts[0].data_fill = 0x11;
  cfg->n_accts = 2;
  cfg->accts[1] = (acct_spec_t){
    .pubkey = &acct2_pubkey, .owner = &fd_solana_bpf_loader_program_id,
    .lamports = LAMPORTS, .dlen = INIT_DLEN, .data_fill = 0x22, .executable = 1 };
  cfg->n_outer = 2;
  cfg->outer[1] = (outer_acct_spec_t){ .acct_idx=1, .is_writable=0 };
  cfg->n_infos = 2;
  cfg->infos[1] = (info_spec_t){ .acct_idx=1 };
  cfg->cpi_meta_writable[1] = 0;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_mixed_carrier", e );
}

static void
test_bad_owner_addr( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->infos[0].bad_owner = 1;

  int e[2][2];
  expect_all( e, FD_VM_SYSCALL_ERR_INVALID_POINTER );
  run_matrix( mini, cfg, "test_bad_owner_addr", e );
}

static void
test_bad_lamports_addr( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->infos[0].bad_lamports = 1;

  int e[2][2];
  expect_all( e, FD_VM_SYSCALL_ERR_INVALID_POINTER );
  run_matrix( mini, cfg, "test_bad_lamports_addr", e );
}

static void
test_bad_data_addr( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->infos[0].bad_data = 1;

  int e[2][2];
  expect_all( e, FD_VM_SYSCALL_ERR_INVALID_POINTER );
  run_matrix( mini, cfg, "test_bad_data_addr", e );
}

static void
test_account_infos_array_in_input_region( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  for( int dep=0; dep<2; dep++ ) {
    for( int abi=0; abi<2; abi++ ) {
      cfg->is_deprecated=dep;
      env_build( mini, cfg );
      fd_vm_t * vm = mini->vm;

      ulong instr_va, dummy_infos, n_infos;
      if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &dummy_infos, &n_infos );
      else         c_cpi_build   ( vm, cfg, &instr_va, &dummy_infos, &n_infos );

      ulong infos_va = FD_VM_MEM_MAP_INPUT_REGION_START;
      cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
      int got = fn( vm, instr_va, infos_va, 1UL, 0UL, 0UL );

      FD_TEST( got == FD_VM_SYSCALL_ERR_INVALID_POINTER );
    }
  }
}

static void
test_account_info_struct_in_input_region( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  for( int dep=0; dep<2; dep++ ) {
    cfg->is_deprecated=dep;
    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;

    ulong instr_va, infos_va, n_infos;
    rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );

    fd_vm_rust_account_info_t * info = (fd_vm_rust_account_info_t *)( vm->heap + (infos_va - HEAP_VA(0)) );
    info->lamports_box_addr = FD_VM_MEM_MAP_INPUT_REGION_START;

    int got = fd_vm_syscall_cpi_rust( vm, instr_va, infos_va, 1UL, 0UL, 0UL );
    FD_TEST( got == FD_VM_SYSCALL_ERR_INVALID_POINTER );
  }
}

static void
test_data_refcell_vec_in_input_region( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  for( int dep=0; dep<2; dep++ ) {
    cfg->is_deprecated=dep;
    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;

    ulong instr_va, infos_va, n_infos;
    rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );

    fd_vm_rust_account_info_t * info = (fd_vm_rust_account_info_t *)( vm->heap + (infos_va - HEAP_VA(0)) );
    info->data_box_addr = FD_VM_MEM_MAP_INPUT_REGION_START;

    int got = fd_vm_syscall_cpi_rust( vm, instr_va, infos_va, 1UL, 0UL, 0UL );
    FD_TEST( got == FD_VM_SYSCALL_ERR_INVALID_POINTER );
  }
}

static void
test_data_in_rodata( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  for( int dep=0; dep<2; dep++ ) {
    for( int abi=0; abi<2; abi++ ) {
      cfg->is_deprecated=dep;
      env_build( mini, cfg );
      fd_vm_t * vm = mini->vm;

      ulong instr_va, infos_va, n_infos;
      if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
      else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

      if( abi==0 ) {
        fd_vm_rust_account_info_t * info = (fd_vm_rust_account_info_t *)( vm->heap + (infos_va - HEAP_VA(0)) );
        fd_vm_rc_refcell_vec_t * vec = (fd_vm_rc_refcell_vec_t *)( vm->heap + (info->data_box_addr - HEAP_VA(0)) );
        vec->addr = FD_VM_MEM_MAP_RODATA_REGION_START;
      } else {
        fd_vm_c_account_info_t * info = (fd_vm_c_account_info_t *)( vm->heap + (infos_va - HEAP_VA(0)) );
        info->data_addr = FD_VM_MEM_MAP_RODATA_REGION_START;
      }

      cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
      int got = fn( vm, instr_va, infos_va, 1UL, 0UL, 0UL );
      FD_TEST( got == FD_VM_SYSCALL_ERR_INVALID_POINTER );
    }
  }
}

static void
test_length_grow_propagation( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 100UL );
  cfg->accts[0].data_fill = 0xAA;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 100UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 100UL );

  /* Deprecated: address_space_reserved = orig_data_len = 8; post=100 -> INVALID_REALLOC. */
  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_length_grow_propagation", e );
}

static void
test_length_shrink_propagation( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 4UL );
  cfg->accts[0].dlen      = 16UL;
  cfg->accts[0].data_fill = 0xBB;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 4UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 4UL );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_length_shrink_propagation", e );
}

static void
test_lamports_change( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_lamports_plus1000;

  /* set_lamports succeeds, then fd_instr_stack_push detects lamport sum
     imbalance (no balancing subtract) -> UNBALANCED_INSTR. */
  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  FD_TEST( g_acct_entries[0]->lamports == LAMPORTS + 1000UL );

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  run_matrix( mini, cfg, "test_lamports_change", e );
}

static void
test_owner_change( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_owner_system_program;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( !memcmp( g_acct_entries[0]->owner, fd_solana_system_program_id.uc, 32 ) );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_owner_change", e );
}

static void
test_region_size_update( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 100UL );

  for( int dep=0; dep<2; dep++ ) {
    for( int abi=0; abi<2; abi++ ) {
      cfg->is_deprecated=dep;
      int err = run_one( mini, cfg, /*rust_abi=*/!abi );
      if( dep ) {
        FD_TEST( err == FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC );
        continue;
      }
      FD_TEST( err == FD_VM_SUCCESS );
      FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 100UL );
    }
  }
}

static void
test_region_size_shrink( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 16UL );
  cfg->accts[0].dlen      = 64UL;
  cfg->accts[0].data_fill = 0xCC;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 16UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 16UL );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_region_size_shrink", e );
}

static void
test_region_size_unchanged_when_callee_no_modify( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->accts[0].dlen      = 32UL;
  cfg->accts[0].data_fill = 0x55;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 32UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 32UL );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_region_size_unchanged_when_callee_no_modify", e );
}

static void
test_lamports_noop( fd_svm_mini_t * mini ) {
  /* No hook: lamports already match -> early-out in update_callee_acc. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_lamports_noop", e );
}

static void
test_owner_noop( fd_svm_mini_t * mini ) {
  /* Hook writes the SAME owner -> memcmp at cpi_common.c:215 skips set_owner. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_owner_same;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_owner_noop", e );
}

static void
test_data_noop( fd_svm_mini_t * mini ) {
  /* Data bytes match (both zero) -> set_data_from_slice no-change path. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_data_noop", e );
}

static void
test_lamports_change_readonly( fd_svm_mini_t * mini ) {
  /* update_callee_acc borrows under OUTER instr_ctx (outer-writable), so
     set_lamports succeeds; lamport conservation then trips UNBALANCED_INSTR. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->cpi_meta_writable[0] = 0;
  cfg->pre_cpi_hook = hook_lamports_plus1000;

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  run_matrix( mini, cfg, "test_lamports_change_readonly", e );
}

static void
test_owner_change_readonly( fd_svm_mini_t * mini ) {
  /* Same as test_lamports_change_readonly but no lamport delta -> SUCCESS. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->cpi_meta_writable[0] = 0;
  cfg->pre_cpi_hook = hook_owner_system_program;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_owner_change_readonly", e );
}

static void
test_owner_change_to_system_program( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_owner_system_program;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_owner_change_to_system_program", e );
}

static void
test_lamports_uint64_max( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_lamports_uint64_max;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  FD_TEST( g_acct_entries[0]->lamports == ULONG_MAX );

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  run_matrix( mini, cfg, "test_lamports_uint64_max", e );
}

static void
test_lamports_drain_to_zero( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_lamports_zero;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  FD_TEST( g_acct_entries[0]->lamports == 0UL );

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  run_matrix( mini, cfg, "test_lamports_drain_to_zero", e );
}

static void
test_multi_field_update_in_cpi( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_lamports_and_owner;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  FD_TEST( g_acct_entries[0]->lamports == LAMPORTS + 500UL );
  FD_TEST( !memcmp( g_acct_entries[0]->owner, fd_solana_system_program_id.uc, 32 ) );

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  run_matrix( mini, cfg, "test_multi_field_update_in_cpi", e );
}

static void
test_owner_change_last_ordering( fd_svm_mini_t * mini ) {
  /* New owner must differ from callee_program_pubkey to keep the executor
     lookup (which keys on callee at txn idx 0) intact. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_owner_alt;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( !memcmp( g_acct_entries[0]->owner, acct1_alt_owner.uc, 32 ) );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_owner_change_last_ordering", e );
}

/* The executable byte is NOT a field copied by update_callee_acc (which only
   propagates lamports, owner, data).  Smoke-asserts the carrier never carries it. */
static void
test_executable_flag_immutable_via_cpi( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->executable == 0 );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_executable_flag_immutable_via_cpi", e );
}

static void
test_caller_view_propagated_via_update_callee_acc( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->pre_cpi_hook = hook_lamports_plus777;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  FD_TEST( g_acct_entries[0]->lamports == LAMPORTS + 777UL );

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR );
  run_matrix( mini, cfg, "test_caller_view_propagated_via_update_callee_acc", e );
}

static void
test_realloc_cap_exact_boundary( fd_svm_mini_t * mini ) {
  ulong const EXACT = INIT_DLEN + MAX_PERMITTED_DATA_INCREASE;
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, EXACT );

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == EXACT );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_realloc_cap_exact_boundary", e );
}

static void
test_realloc_to_exact_cap( fd_svm_mini_t * mini ) {
  ulong const EXACT = INIT_DLEN + MAX_PERMITTED_DATA_INCREASE;
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, EXACT );

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == EXACT );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_realloc_to_exact_cap", e );
}

static void
test_realloc_cap_exceeded( fd_svm_mini_t * mini ) {
  ulong const OVER = INIT_DLEN + MAX_PERMITTED_DATA_INCREASE + 1UL;
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, OVER );

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC );
  run_matrix( mini, cfg, "test_realloc_cap_exceeded", e );
}

static void
test_callee_modifies_outer_readonly( fd_svm_mini_t * mini ) {
  /* Outer + CPI both readonly; callee writes 1 byte -> READONLY_DATA_MODIFIED. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_write_data_text( cfg->text_buf, 0UL, 0xBB, 1UL );
  cfg->accts[0].data_fill = 0xAA;
  cfg->outer[0].is_writable = 0;
  cfg->cpi_meta_writable[0] = 0;

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_READONLY_DATA_MODIFIED );
  run_matrix( mini, cfg, "test_callee_modifies_outer_readonly", e );
}

static void
test_empty_grown_to_nonzero( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 64UL );
  cfg->accts[0].dlen = 0UL;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 64UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 64UL );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_empty_grown_to_nonzero", e );
}

static void
test_already_at_max_grow_attempt( fd_svm_mini_t * mini ) {
  /* dlen=4096; grow by MAX+1.  BPF-loader serialization rejects pre-update_caller. */
  ulong const INIT_42 = 4096UL;
  ulong const OVER    = INIT_42 + MAX_PERMITTED_DATA_INCREASE + 1UL;
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, OVER );
  cfg->accts[0].dlen = INIT_42;

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC );
  run_matrix( mini, cfg, "test_already_at_max_grow_attempt", e );
}

static void
test_callee_writes_within_data( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_write_data_text( cfg->text_buf, 0UL, 0xAB, 8UL );
  cfg->accts[0].dlen = 16UL;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  uchar * d = g_acct_entries[0]->data;
  for( ulong i=0UL; i<8UL; i++ ) FD_TEST( d[i] == 0xAB );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_callee_writes_within_data", e );
}

static void
test_callee_writes_past_dlen( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_grow_then_write_text( cfg->text_buf, 0UL, 16UL, 0xCC, 12UL );
  cfg->accts[0].dlen = 4UL;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 16UL );
  uchar * d = g_acct_entries[0]->data;
  for( ulong i=0UL; i<12UL; i++ ) FD_TEST( d[i] == 0xCC );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_callee_writes_past_dlen", e );
}

static void
test_growth_budget_exhausted( fd_svm_mini_t * mini ) {
  /* dlen=4 + MAX equals the allowed growth (delta == MAX, not strictly greater). */
  ulong const INIT_75 = 4UL;
  ulong const EXACT   = INIT_75 + MAX_PERMITTED_DATA_INCREASE;
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, EXACT );
  cfg->accts[0].dlen = INIT_75;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == EXACT );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_growth_budget_exhausted", e );
}

static void
test_multi_account_realloc_within_budget( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  /* Callee grows acct[1] (idx 1 in callee's serialized input) to 100. */
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 1UL, 100UL );
  cfg->accts[0].data_fill = 0x11;
  cfg->n_accts = 2;
  cfg->accts[1] = (acct_spec_t){
    .pubkey = &acct2_pubkey, .owner = &callee_program_pubkey,
    .lamports = LAMPORTS, .dlen = INIT_DLEN, .data_fill = 0x22 };
  cfg->n_outer = 2;
  cfg->outer[1] = (outer_acct_spec_t){ .acct_idx=1, .is_writable=1 };
  cfg->n_infos = 2;
  cfg->infos[1] = (info_spec_t){ .acct_idx=1 };
  cfg->cpi_meta_writable[1] = 1;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == INIT_DLEN );
  FD_TEST( g_acct_entries[1]->data_len == 100UL );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_multi_account_realloc_within_budget", e );
}

static void
test_shrink_to_zero( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 0UL );
  cfg->accts[0].dlen      = 64UL;
  cfg->accts[0].data_fill = 0xDD;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 0UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 0UL );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_shrink_to_zero", e );
}

static void
test_shrink_below_orig_data_len( fd_svm_mini_t * mini ) {
  /* Shrink 64 -> 32; address_space_reserved=64 still covers post=32 even when deprecated. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 32UL );
  cfg->accts[0].dlen      = 64UL;
  cfg->accts[0].data_fill = 0xEE;

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 32UL );
  FD_TEST( *(ulong *)( input_buf + canonical_dlen_off( 0UL ) ) == 32UL );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_shrink_below_orig_data_len", e );
}

static void
test_shared_account_first_write( fd_svm_mini_t * mini ) {
  /* The first write to account data lands in place. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_write_data_text( cfg->text_buf, 0UL, 0xDD, 8UL );
  cfg->accts[0].dlen = 16UL;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_shared_account_first_write", e );

  cfg->is_deprecated=0;
  int err = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err == FD_VM_SUCCESS );
  uchar * d = g_acct_entries[0]->data;
  for( ulong i=0UL; i<8UL; i++ ) FD_TEST( d[i] == 0xDD );
}

/* The callee's first write moves the account's data (see
   fd_accdb_acc_own).  The caller has the account mapped, and has used
   the mapping: after the CPI its loads see what the callee wrote, its
   stores go to the same place, and the data the account had before is
   as it was.  A callee that writes nothing moves nothing.  Both mark
   the chunks they write, if those are tracked. */
static void
test_callee_first_write_moves_data( fd_svm_mini_t * mini ) {
  static uchar own[ 65536 ] __attribute__((aligned(16)));
  for( int abi=0; abi<2; abi++ ) {
    for( int writes=0; writes<4; writes++ ) {
      int track = writes>>1;
      cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
      cfg->accts[0].dlen      = 64UL;
      cfg->accts[0].data_fill = 0x5AU;
      if( writes&1 ) cfg->text_sz = build_write_data_text( cfg->text_buf, 0UL, 0xAB, 8UL );

      env_build( mini, cfg );
      fd_vm_t * vm = mini->vm;
      ulong instr_va, infos_va, n_infos;
      if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
      else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

      fd_acc_t * acc    = g_acct_entries[0];
      acc->_dirty_shift   = track ? 4U : 0U;
      memset( acc->_dirty, 0, sizeof(acc->_dirty) );
      uchar *    before = acc->data;
      acc->prior_data     = before;
      acc->prior_data_len = acc->data_len;
      acc->_own           = own;
      acc->_lazy          = FD_ACCDB_LAZY_UNOWN;
      memset( own, 0xEE, sizeof(own) );

      vm->acc_region_metas[1].region_idx = 0U;
      input_regs[0] = (fd_vm_input_region_t){
        .vaddr_offset = 0UL,  .haddr = (ulong)input_buf, .region_sz = 88U,
        .address_space_reserved = 88UL, .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX,
      };
      input_regs[1] = (fd_vm_input_region_t){
        .vaddr_offset = 88UL, .haddr = (ulong)before,    .region_sz = 64U,
        .address_space_reserved = 64UL+MAX_PERMITTED_DATA_INCREASE, .is_writable = 1U, .acc_region_meta_idx = 1UL,
      };
      vm->input_mem_regions_cnt = 2U;
      vm->input_cur_idx         = 0U;
      vm->input_prev_idx        = 0U;
      vm->region_ld_sz[ FD_VM_INPUT_REGION ] = 0U; /* what env_build had mapped */
      vm->region_st_sz[ FD_VM_INPUT_REGION ] = 0U;

      ulong const va = FD_VM_MEM_MAP_INPUT_REGION_START+88UL;
      FD_TEST( fd_vm_mem_haddr( vm, va, 8UL, vm->region_haddr, vm->region_ld_sz, 0, 0UL )==(ulong)before );

      cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
      FD_TEST( fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL )==FD_VM_SUCCESS );

      uchar const * now = writes&1 ? own : before;
      FD_TEST( acc->data==now );
      FD_TEST( fd_vm_mem_haddr( vm, va, 8UL, vm->region_haddr, vm->region_ld_sz, 0, 0UL )==(ulong)now );
      if( track ) FD_TEST( acc->_dirty_shift==4U && acc->_dirty[ 0 ]==(ulong)( writes&1 ) );
      if( writes&1 ) {
        FD_TEST( vm->region_changed_cnt );
        FD_TEST( own[ 0 ]==0xAB && own[ 7 ]==0xAB && own[ 8 ]==0x5A && own[ 63 ]==0x5A );
      }
      /* Now the caller writes */
      FD_TEST( fd_vm_mem_haddr( vm, va+16UL, 8UL, vm->region_haddr, vm->region_st_sz, 1, 0UL )==(ulong)( own+16UL ) );
      FD_TEST( fd_vm_mem_haddr( vm, va,      8UL, vm->region_haddr, vm->region_ld_sz, 0, 0UL )==(ulong)own );
      FD_TEST( acc->data==own );
      if( track ) FD_TEST( acc->_dirty_shift==4U && acc->_dirty[ 0 ]==( 2UL|(ulong)( writes&1 ) ) );
      for( ulong i=0UL; i<64UL; i++ ) FD_TEST( before[ i ]==0x5A );
    }
  }
}

/* -------------------------------------------------------------------------- *
 * ===== Readonly account mutations (errors) =====                            *
 * -------------------------------------------------------------------------- */

static void
test_callee_readonly_with_caller_changed_dlen( fd_svm_mini_t * mini ) {
  /* CPI-readonly but update_callee_acc borrows via OUTER instr_ctx
     (outer-writable), so set_data_length(100) succeeds. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->cpi_meta_writable[0] = 0;
  cfg->pre_cpi_hook = hook_dlen_to_100;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_callee_readonly_with_caller_changed_dlen", e );
}

static void
test_callee_readonly_with_caller_changed_owner( fd_svm_mini_t * mini ) {
  /* Like test_callee_readonly_with_caller_changed_dlen for owner; data zeroed so set_owner passes its checks. */
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->cpi_meta_writable[0] = 0;
  cfg->pre_cpi_hook = hook_owner_system_program;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_callee_readonly_with_caller_changed_owner", e );
}

static void
test_pda_signer_valid( fd_svm_mini_t * mini ) {
  static const uchar seed0[] = "pda_test_21";
  fd_pubkey_t pda_pubkey = {0};
  uchar bump = 0;
  find_pda_two_seeds( seed0, sizeof(seed0)-1, &pda_pubkey, &bump );

  cpi_test_cfg_t cfg[1]; memset( cfg, 0, sizeof(*cfg) );
  cfg->text_sz = build_noop_text( cfg->text_buf );
  cfg->n_accts = 1;
  cfg->accts[0] = (acct_spec_t){
    .pubkey = &pda_pubkey, .owner = &callee_program_pubkey,
    .lamports = LAMPORTS, .dlen = INIT_DLEN };
  cfg->n_outer = 1;
  cfg->outer[0] = (outer_acct_spec_t){ .acct_idx=0, .is_signer=1, .is_writable=0 };
  cfg->n_infos = 1;
  cfg->infos[0] = (info_spec_t){ .acct_idx=0 };
  cfg->cpi_meta_signer[0] = 1;

  cfg->n_signers = 1;
  cfg->signers[0].num_seeds = 2;
  cfg->signers[0].seed_lens[0] = (uchar)(sizeof(seed0)-1);
  memcpy( cfg->signers[0].seed_data[0], seed0, sizeof(seed0)-1 );
  cfg->signers[0].seed_lens[1] = 1;
  cfg->signers[0].seed_data[1][0] = bump;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_pda_signer_valid", e );
}

static void
test_pda_signer_invalid_seeds( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->outer[0].is_writable = 0;
  cfg->cpi_meta_writable[0] = 0;
  cfg->cpi_meta_signer[0]   = 1;

  cfg->n_signers = 1;
  cfg->signers[0].num_seeds = 1;
  cfg->signers[0].seed_lens[0] = 10;
  memcpy( cfg->signers[0].seed_data[0], "wrong_seed", 10 );

  int e[2][2]; expect_all( e, FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION );
  run_matrix( mini, cfg, "test_pda_signer_invalid_seeds", e );
}

static void
test_pda_signer_multiple( fd_svm_mini_t * mini ) {
  static const uchar seed_23[] = "pda_23";
  fd_pubkey_t pda23 = {0};
  uchar bump23 = 0;
  find_pda_two_seeds( seed_23, sizeof(seed_23)-1, &pda23, &bump23 );

  cpi_test_cfg_t cfg[1]; memset( cfg, 0, sizeof(*cfg) );
  cfg->text_sz = build_noop_text( cfg->text_buf );
  cfg->n_accts = 2;
  cfg->accts[0] = (acct_spec_t){
    .pubkey = &acct1_pubkey, .owner = &callee_program_pubkey,
    .lamports = LAMPORTS, .dlen = INIT_DLEN };
  cfg->accts[1] = (acct_spec_t){
    .pubkey = &pda23, .owner = &callee_program_pubkey,
    .lamports = LAMPORTS, .dlen = INIT_DLEN };
  cfg->n_outer = 2;
  cfg->outer[0] = (outer_acct_spec_t){ .acct_idx=0, .is_signer=1, .is_writable=0 };
  cfg->outer[1] = (outer_acct_spec_t){ .acct_idx=1, .is_signer=0, .is_writable=0 };
  cfg->n_infos = 2;
  cfg->infos[0] = (info_spec_t){ .acct_idx=0 };
  cfg->infos[1] = (info_spec_t){ .acct_idx=1 };
  cfg->cpi_meta_signer[0] = 1;
  cfg->cpi_meta_signer[1] = 1;

  cfg->n_signers = 1;
  cfg->signers[0].num_seeds = 2;
  cfg->signers[0].seed_lens[0] = (uchar)(sizeof(seed_23)-1);
  memcpy( cfg->signers[0].seed_data[0], seed_23, sizeof(seed_23)-1 );
  cfg->signers[0].seed_lens[1] = 1;
  cfg->signers[0].seed_data[1][0] = bump23;

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_pda_signer_multiple", e );
}

static void
test_empty_signer_seeds( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  /* n_signers=0 is the default. */

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_empty_signer_seeds", e );
}

static void
test_too_many_signers( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;
  ulong instr_va, infos_va, n_infos;
  rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  ulong outer_off = 4096UL;
  memset( vm->heap + outer_off, 0, 17 * FD_VM_VEC_SIZE );
  int got = fd_vm_syscall_cpi_rust( vm, instr_va, infos_va, n_infos,
                                    HEAP_VA( outer_off ), 17UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_TOO_MANY_SIGNERS );

  env_build( mini, cfg );
  c_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  memset( vm->heap + outer_off, 0, 17 * FD_VM_VEC_SIZE );
  got = fd_vm_syscall_cpi_c( vm, instr_va, infos_va, n_infos,
                             HEAP_VA( outer_off ), 17UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_TOO_MANY_SIGNERS );
}

static void
test_too_many_seeds_per_signer( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;
  ulong instr_va, infos_va, n_infos;
  rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  ulong outer_off = 4096UL;
  fd_vm_vec_t * outer = (fd_vm_vec_t *)( vm->heap + outer_off );
  ulong mid_off = outer_off + FD_VM_VEC_SIZE;
  memset( vm->heap + mid_off, 0, 17 * FD_VM_VEC_SIZE );
  outer->addr = HEAP_VA( mid_off );
  outer->len  = 17UL;
  int got = fd_vm_syscall_cpi_rust( vm, instr_va, infos_va, n_infos,
                                    HEAP_VA( outer_off ), 1UL );
  FD_TEST( got == FD_EXECUTOR_INSTR_ERR_MAX_SEED_LENGTH_EXCEEDED );

  env_build( mini, cfg );
  c_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  outer = (fd_vm_vec_t *)( vm->heap + outer_off );
  memset( vm->heap + mid_off, 0, 17 * FD_VM_VEC_SIZE );
  outer->addr = HEAP_VA( mid_off );
  outer->len  = 17UL;
  got = fd_vm_syscall_cpi_c( vm, instr_va, infos_va, n_infos,
                             HEAP_VA( outer_off ), 1UL );
  FD_TEST( got == FD_EXECUTOR_INSTR_ERR_MAX_SEED_LENGTH_EXCEEDED );
}

static void
test_seed_too_long( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;
  ulong instr_va, infos_va, n_infos;
  rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  ulong outer_off = 4096UL;
  fd_vm_vec_t * outer = (fd_vm_vec_t *)( vm->heap + outer_off );
  ulong mid_off  = outer_off + FD_VM_VEC_SIZE;
  fd_vm_vec_t * mid = (fd_vm_vec_t *)( vm->heap + mid_off );
  ulong seed_off = mid_off + FD_VM_VEC_SIZE;
  memset( vm->heap + seed_off, 0xAB, 33 );
  mid->addr = HEAP_VA( seed_off );
  mid->len  = 33UL;
  outer->addr = HEAP_VA( mid_off );
  outer->len  = 1UL;
  int got = fd_vm_syscall_cpi_rust( vm, instr_va, infos_va, n_infos,
                                    HEAP_VA( outer_off ), 1UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_BAD_SEEDS );

  env_build( mini, cfg );
  c_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  outer = (fd_vm_vec_t *)( vm->heap + outer_off );
  mid   = (fd_vm_vec_t *)( vm->heap + mid_off );
  memset( vm->heap + seed_off, 0xAB, 33 );
  mid->addr = HEAP_VA( seed_off );
  mid->len  = 33UL;
  outer->addr = HEAP_VA( mid_off );
  outer->len  = 1UL;
  got = fd_vm_syscall_cpi_c( vm, instr_va, infos_va, n_infos,
                             HEAP_VA( outer_off ), 1UL );
  FD_TEST( got == FD_VM_SYSCALL_ERR_BAD_SEEDS );
}

static void
test_entry_borrow_conflict( fd_svm_mini_t * mini ) {
  for( int abi=0; abi<2; abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;

    fd_borrowed_account_t pre_borrow[1] = {0};
    int berr = fd_exec_instr_ctx_try_borrow_instr_account( vm->instr_ctx, 1,
                                                           pre_borrow );
    FD_TEST( berr == FD_EXECUTOR_INSTR_SUCCESS );

    ulong instr_va, infos_va, n_infos;
    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

    cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
    int got = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
    FD_TEST( got == FD_EXECUTOR_INSTR_ERR_ACC_BORROW_FAILED );
    fd_borrowed_account_drop( pre_borrow );
  }
}

static void
test_borrow_lifecycle( fd_svm_mini_t * mini ) {
  for( int abi=0; abi<2; abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;
    ulong instr_va, infos_va, n_infos;
    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

    cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
    int got = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
    FD_TEST( got == FD_VM_SUCCESS );

    fd_borrowed_account_t pb[1] = {0};
    int berr = fd_exec_instr_ctx_try_borrow_instr_account( vm->instr_ctx, 1, pb );
    FD_TEST( berr == FD_EXECUTOR_INSTR_SUCCESS );
    fd_borrowed_account_drop( pb );
  }
}

static void
test_callee_borrow_modify_release_lifecycle( fd_svm_mini_t * mini ) {
  for( int abi=0; abi<2; abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    cfg->text_sz = build_write_data_text( cfg->text_buf, 0UL, 0xEE, 4UL );

    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;
    ulong instr_va, infos_va, n_infos;
    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

    cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
    int got = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
    FD_TEST( got == FD_VM_SUCCESS );

    fd_borrowed_account_t pb[1] = {0};
    int berr = fd_exec_instr_ctx_try_borrow_instr_account( vm->instr_ctx, 1, pb );
    FD_TEST( berr == FD_EXECUTOR_INSTR_SUCCESS );
    uchar const * data = fd_borrowed_account_get_data( pb );
    for( ulong i=0UL; i<4UL; i++ ) FD_TEST( data[i] == 0xEE );
    fd_borrowed_account_drop( pb );
  }
}

static void
test_caller_borrow_released_before_cpi( fd_svm_mini_t * mini ) {
  for( int abi=0; abi<2; abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;

    fd_borrowed_account_t pb[1] = {0};
    int berr = fd_exec_instr_ctx_try_borrow_instr_account( vm->instr_ctx, 1, pb );
    FD_TEST( berr == FD_EXECUTOR_INSTR_SUCCESS );
    fd_borrowed_account_drop( pb );

    ulong instr_va, infos_va, n_infos;
    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

    cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
    int got = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
    FD_TEST( got == FD_VM_SUCCESS );
  }
}

static void
test_sequential_cpis_re_borrow( fd_svm_mini_t * mini ) {
  for( int abi=0; abi<2; abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;
    cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;

    ulong instr_va, infos_va, n_infos;
    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );
    FD_TEST( fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL ) == FD_VM_SUCCESS );

    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );
    FD_TEST( fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL ) == FD_VM_SUCCESS );
  }
}

static void
test_stack_depth_limit( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  /* A CPI from the limit must fail and a CPI from one below it must
     succeed, with the feature off and on. */
  for( int simd_0268=0; simd_0268<2; simd_0268++ ) {
    ulong limit = simd_0268 ? FD_MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268 : FD_MAX_INSTRUCTION_STACK_DEPTH;
    for( int at_limit=0; at_limit<2; at_limit++ ) {
      ulong depth = at_limit ? limit : limit-1UL;
      for( int dep=0; dep<2; dep++ ) {
        for( int abi=0; abi<2; abi++ ) {
          cfg->is_deprecated=dep;
          env_build( mini, cfg );
          fd_vm_t * vm = mini->vm;
          vm->instr_ctx->bank->f.features.raise_cpi_nesting_limit_to_8 = simd_0268 ? 0UL : FD_FEATURE_DISABLED;

          ulong instr_va, infos_va, n_infos;
          if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
          else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

          fd_runtime_t * rt = mini->runtime;
          for( ulong lvl=1UL; lvl<depth; lvl++ ) {
            fd_instr_info_t * fi = &rt->instr.trace[ lvl ];
            memset( fi, 0, sizeof(*fi) );
            fi->program_id = 0U;
            rt->instr.stack[ lvl ] = (fd_exec_instr_ctx_t){
              .instr   = fi,
              .runtime = rt,
              .txn_out = vm->instr_ctx->txn_out,
              .bank    = vm->instr_ctx->bank,
            };
          }
          rt->instr.trace_length = depth;
          rt->instr.stack_sz     = (uchar)depth;

          cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
          int got  = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
          int want = at_limit ? FD_EXECUTOR_INSTR_ERR_CALL_DEPTH : FD_VM_SUCCESS;
          if( FD_UNLIKELY( got!=want ) ) {
            FD_LOG_ERR(( "test_stack_depth_limit: simd_0268=%d depth=%lu dep=%d abi=%s got=%d want=%d",
                         simd_0268, depth, dep, abi==0?"rust":"c", got, want ));
          }
        }
      }
    }
  }
}

/* A program may be called by itself, but not if another one is between */
static void
test_reentrancy( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  for( uint other=0U; other<4U; other++ ) { /* the callee is at level 0, and at level 1 and 2 without a bit here */
    for( int abi=0; abi<2; abi++ ) {
      env_build( mini, cfg );
      fd_vm_t *      vm      = mini->vm;
      fd_runtime_t * rt      = mini->runtime;
      fd_txn_out_t * txn_out = vm->instr_ctx->txn_out;
      ulong instr_va, infos_va, n_infos;
      if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
      else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

      FD_TEST( !rt->instr.stack[ 0 ].instr->program_id && fd_pubkey_eq( &txn_out->accounts.keys[ 0 ], &callee_program_pubkey ) );
      for( ulong lvl=1UL; lvl<3UL; lvl++ ) {
        fd_instr_info_t * fi = &rt->instr.trace[ lvl ];
        memset( fi, 0, sizeof(*fi) );
        fi->program_id = (uchar)( ( other>>( lvl-1UL ) )&1U );
        rt->instr.stack[ lvl ] = (fd_exec_instr_ctx_t){ .instr = fi, .runtime = rt, .txn_out = txn_out, .bank = vm->instr_ctx->bank };
      }
      rt->instr.trace_length = 3UL;
      rt->instr.stack_sz     = 3;

      cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
      int got  = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
      int want = ( other&2U ) ? FD_EXECUTOR_INSTR_ERR_REENTRANCY_NOT_ALLOWED : FD_VM_SUCCESS;
      if( FD_UNLIKELY( got!=want ) ) FD_LOG_ERR(( "test_reentrancy: others %u abi=%s got=%d want=%d", other, abi==0?"rust":"c", got, want ));
    }
  }
}

/* run_trace_cpi does one CPI from top-level instruction 0 of a
   transaction with instr_cnt top-level instructions, after cpi_cnt
   earlier CPIs.  early selects the instruction trace limit rule.
   Returns the CPI result and the compute units it used in *cu_used. */

static int
run_trace_cpi( fd_svm_mini_t * mini,
               int             rust_abi,
               int             early,
               ushort          instr_cnt,
               ulong           cpi_cnt,
               ulong *         cu_used ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  env_build( mini, cfg );
  fd_vm_t *      vm = mini->vm;
  fd_runtime_t * rt = mini->runtime;

  static fd_txn_p_t  txn_p[1];
  static fd_txn_in_t txn_in[1];
  memset( txn_p,  0, sizeof(txn_p)  );
  memset( txn_in, 0, sizeof(txn_in) );
  TXN( txn_p )->instr_cnt = instr_cnt;
  txn_in->txn             = txn_p;
  rt->instr.stack[0].txn_in = txn_in;

  vm->instr_ctx->bank->f.features.early_instruction_trace_overflow_detection = early ? 0UL : FD_FEATURE_DISABLED;

  rt->instr.trace_length = 1UL + cpi_cnt;

  ulong instr_va, infos_va, n_infos;
  if( rust_abi ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  else           c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

  cpi_syscall_fn_t fn = rust_abi ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
  ulong cu0 = vm->cu;
  int   got = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
  *cu_used = cu0 - vm->cu;
  return got;
}

static void
test_trace_overflow_early( fd_svm_mini_t * mini ) {
  static const struct {
    ushort instr_cnt;
    ulong  cpi_cnt;
    int    early;
    int    want;
  } cases[] = {
    /* 64 top-level instructions leave no room for a CPI */
    { 64,  0UL, 0, FD_VM_SUCCESS                                      },
    { 64,  0UL, 1, FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED },
    /* 63 top-level instructions leave room for one CPI */
    { 63,  0UL, 1, FD_VM_SUCCESS                                      },
    { 63,  1UL, 0, FD_VM_SUCCESS                                      },
    { 63,  1UL, 1, FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED },
    /* The last top-level instruction: both rules agree */
    {  1, 62UL, 0, FD_VM_SUCCESS                                      },
    {  1, 62UL, 1, FD_VM_SUCCESS                                      },
    {  1, 63UL, 0, FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED },
    {  1, 63UL, 1, FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED },
  };

  for( int abi=0; abi<2; abi++ ) {
    for( ulong i=0UL; i<sizeof(cases)/sizeof(cases[0]); i++ ) {
      ulong cu_used;
      int got = run_trace_cpi( mini, abi==0, cases[i].early, cases[i].instr_cnt, cases[i].cpi_cnt, &cu_used );
      if( FD_UNLIKELY( got!=cases[i].want ) ) {
        FD_LOG_ERR(( "test_trace_overflow_early: case=%lu abi=%s want=%d got=%d", i, abi==0?"rust":"c", cases[i].want, got ));
      }
    }

    /* A CPI over the limit is charged the same under both rules */
    ulong cu_late;
    ulong cu_early;
    FD_TEST( run_trace_cpi( mini, abi==0, 0,  1, 63UL, &cu_late  )==FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED );
    FD_TEST( run_trace_cpi( mini, abi==0, 1, 64,  0UL, &cu_early )==FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED );
    FD_TEST( cu_late>0UL );
    FD_TEST( cu_late==cu_early );
  }
}

static void
test_sequential_cpis( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  for( int abi=0; abi<2; abi++ ) {
    FD_TEST( run_one( mini, cfg, /*rust_abi=*/abi==0 ) == FD_VM_SUCCESS );
    FD_TEST( run_one( mini, cfg, /*rust_abi=*/abi==0 ) == FD_VM_SUCCESS );
  }

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_sequential_cpis", e );
}

static void
test_sequential_cpis_state_visible( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_write_data_text( cfg->text_buf, 0UL, 0xBB, 4UL );

  FD_TEST( run_one( mini, cfg, /*rust_abi=*/1 ) == FD_VM_SUCCESS );
  uchar * d1 = g_acct_entries[0]->data;
  for( ulong i=0UL; i<4UL; i++ ) FD_TEST( d1[i] == 0xBB );

  FD_TEST( run_one( mini, cfg, /*rust_abi=*/1 ) == FD_VM_SUCCESS );
  uchar * d2 = g_acct_entries[0]->data;
  for( ulong i=0UL; i<4UL; i++ ) FD_TEST( d2[i] == 0xBB );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  run_matrix( mini, cfg, "test_sequential_cpis_state_visible", e );
}

static void
test_sequential_cpis_modify_same_account( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );

  cfg->text_sz = build_grow_then_write_text( cfg->text_buf, 0UL, 16UL, 0xAA, 8UL );
  FD_TEST( run_one( mini, cfg, /*rust_abi=*/1 ) == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 16UL );
  uchar * d1 = g_acct_entries[0]->data;
  for( ulong i=0UL; i<8UL; i++ ) FD_TEST( d1[i] == 0xAA );

  cfg->text_sz = build_grow_then_write_text( cfg->text_buf, 0UL, 16UL, 0xFF, 8UL );
  FD_TEST( run_one( mini, cfg, /*rust_abi=*/1 ) == FD_VM_SUCCESS );
  FD_TEST( g_acct_entries[0]->data_len == 16UL );
  uchar * d2 = g_acct_entries[0]->data;
  for( ulong i=0UL; i<8UL; i++ ) FD_TEST( d2[i] == 0xFF );

  int e[2][2]; expect_all( e, FD_VM_SUCCESS );
  for( int a=0; a<2; a++ ) e[1][a] = FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC;
  run_matrix( mini, cfg, "test_sequential_cpis_modify_same_account", e );
}

static void
test_callee_returns_error( fd_svm_mini_t * mini ) {
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_error_return_text( cfg->text_buf, 42UL );

  cfg->is_deprecated=0;
  int err_observed = run_one( mini, cfg, /*rust_abi=*/1 );
  FD_TEST( err_observed != FD_VM_SUCCESS );

  int e[2][2]; expect_all( e, err_observed );
  run_matrix( mini, cfg, "test_callee_returns_error", e );
}

static void
test_cpi_to_authorized_program_restricted( fd_svm_mini_t * mini ) {
  for( int abi=0; abi<2; abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    cfg->outer[0].is_writable = 0;
    cfg->cpi_meta_writable[0] = 0;

    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;
    ulong instr_va, infos_va, n_infos;
    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

    if( abi==0 ) {
      fd_vm_rust_instruction_t * instr = (fd_vm_rust_instruction_t *)
        ( vm->heap + (instr_va - HEAP_VA(0)) );
      memcpy( instr->pubkey, fd_solana_ed25519_sig_verify_program_id.uc, 32 );
    } else {
      fd_vm_c_instruction_t * instr = (fd_vm_c_instruction_t *)
        ( vm->heap + (instr_va - HEAP_VA(0)) );
      memcpy( vm->heap + (instr->program_id_addr - HEAP_VA(0)),
              fd_solana_ed25519_sig_verify_program_id.uc, 32 );
    }

    cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
    int got = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
    FD_TEST( got == FD_VM_SYSCALL_ERR_PROGRAM_NOT_SUPPORTED );
  }
}

/* CU exhaustion mid-callee-execution. */
static void
test_callee_cu_exhaustion_during( fd_svm_mini_t * mini ) {
  for( int abi=0; abi<2; abi++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    cfg->text_sz = build_burn_cus_text( cfg->text_buf, 60UL );

    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;
    ulong instr_va, infos_va, n_infos;
    if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
    else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

    vm->cu = FD_VM_INVOKE_UNITS + 30UL;

    cpi_syscall_fn_t fn = (abi==0) ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c;
    int got = fn( vm, instr_va, infos_va, n_infos, 0UL, 0UL );
    FD_TEST( got != FD_VM_SUCCESS );
  }
}

/* Verify that CPI invalidates the caller input MRU cache so post-CPI
   loads and stores use the updated bounds after a callee shrinks an
   account. */
static void
test_cpi_caller_input_bounds_after_shrink( fd_svm_mini_t * mini ) {
  uint cpi_hashes[2] = {
    fd_murmur3_32( "sol_invoke_signed_rust", 22UL, 0U ),
    fd_murmur3_32( "sol_invoke_signed_c",    19UL, 0U ),
  };

  /* split_at_dlen==0: realistic [0, 88) metadata + [88, 152) data layout.
     split_at_dlen==1: [0, 80) metadata + [80, 152) dlen+data layout so
     that update_caller_acc's write to caller_len (offset 80) caches
     input_regs[1] itself in both region_ld_sz[4] and region_st_sz[4]
     immediately before fd_vm_cpi_update_caller_account_region shrinks
     input_regs[1] and invalidates slot 4. */
  for( int abi=0; abi<2; abi++ ) {
    for( int split_at_dlen=0; split_at_dlen<2; split_at_dlen++ ) {
      for( int is_store=0; is_store<2; is_store++ ) {
        for( int oob_after_shrink=0; oob_after_shrink<2; oob_after_shrink++ ) {
          cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
          cfg->accts[0].dlen      = 64UL;
          cfg->accts[0].data_fill = 0x5AU;
          cfg->text_sz            = build_set_data_len_text( cfg->text_buf, 0UL, 16UL );

          env_build( mini, cfg );
          fd_vm_t * vm = mini->vm;
          ulong instr_va, infos_va, n_infos;
          if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
          else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

          ulong split_off = split_at_dlen ? 80UL : 88UL;
          uint  reg1_sz   = split_at_dlen ? 72U  : 64U;
          vm->acc_region_metas[1].region_idx = 0U;
          input_regs[0] = (fd_vm_input_region_t){
            .vaddr_offset = 0UL,       .haddr = (ulong)input_buf,               .region_sz = (uint)split_off,
            .address_space_reserved = split_off, .is_writable = 1U, .acc_region_meta_idx = 1UL,
          };
          input_regs[1] = (fd_vm_input_region_t){
            .vaddr_offset = split_off, .haddr = (ulong)(input_buf + split_off), .region_sz = reg1_sz,
            .address_space_reserved = (ulong)reg1_sz + MAX_PERMITTED_DATA_INCREASE, .is_writable = 1U, .acc_region_meta_idx = 1UL,
          };
          vm->input_mem_regions_cnt = 2U;

          if( is_store ) {
            /* Exhaust remaining growth budget (accounting for the 64->16
               shrink delta of -48) so an OOB store must fault rather than
               auto-resizing the account. */
            vm->instr_ctx->txn_out->details.accounts_resize_delta =
              FD_MAX_ACCOUNT_DATA_GROWTH_PER_TRANSACTION + 48L;
          }

          short post_off = split_at_dlen
            ? (short)( oob_after_shrink ? 96 : 88 )
            : (short)( 88 + (oob_after_shrink ? 16 : 8) );
          ulong post_insn = is_store
            ? fd_vm_instr( FD_SBPF_OP_STXDW, 6UL, 7UL, post_off, 0U )
            : fd_vm_instr( FD_SBPF_OP_LDXDW, 0UL, 6UL, post_off, 0U );

          ulong caller_prog[] = {
            /* 1. Pre-CPI load at data+32 caches the original region */
            fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 6UL, 0UL, 0, 4U  ),
            fd_vm_instr( FD_SBPF_OP_LSH64_IMM, 6UL, 0UL, 0, 32U ),
            fd_vm_instr( FD_SBPF_OP_LDXDW,     7UL, 6UL, 88 + 32, 0U ),
            /* 2. Invoke CPI (callee shrinks account 0 data_len from 64 -> 16) */
            fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, cpi_hashes[abi] ),
            /* 3. Post-CPI load/store at in-bounds vs out-of-bounds offset */
            post_insn,
            fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U ),
          };

          vm->text         = caller_prog;
          vm->text_cnt     = sizeof(caller_prog) / sizeof(ulong);
          vm->text_sz      = sizeof(caller_prog);
          vm->sbpf_version = FD_SBPF_V3;
          vm->syscall_set  = FD_SBPF_SYSCALL_ALL;
          vm->pc           = 0UL;
          vm->ic           = 0UL;
          vm->cu           = 200000UL;
          vm->frame_cnt    = 0UL;
          vm->reg[1]       = instr_va;
          vm->reg[2]       = infos_va;
          vm->reg[3]       = n_infos;
          vm->reg[4]       = 0UL;
          vm->reg[5]       = 0UL;
          fd_vm_mem_cfg( vm );
          vm->region_ld_sz[ FD_VM_HEAP_REGION ] = (uint)vm->heap_max;
          vm->region_st_sz[ FD_VM_HEAP_REGION ] = (uint)vm->heap_max;

          int exec_err = fd_vm_exec( vm );
          if( oob_after_shrink ) {
            FD_TEST( exec_err == FD_VM_ERR_EBPF_ACCESS_VIOLATION );
          } else {
            FD_TEST( exec_err == FD_VM_SUCCESS );
            if( !is_store ) FD_TEST( vm->reg[0] == 0x5a5a5a5a5a5a5a5aUL );
          }
        }
      }

      /* Also verify directly that slot 4 load/store sizes are zeroed on
         CPI return before any subsequent caller input access. */
      cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
      cfg->accts[0].dlen      = 64UL;
      cfg->accts[0].data_fill = 0x5AU;
      cfg->text_sz            = build_set_data_len_text( cfg->text_buf, 0UL, 16UL );

      env_build( mini, cfg );
      fd_vm_t * vm = mini->vm;
      ulong instr_va, infos_va, n_infos;
      if( abi==0 ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
      else         c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );

      ulong split_off = split_at_dlen ? 80UL : 88UL;
      uint  reg1_sz   = split_at_dlen ? 72U  : 64U;
      vm->acc_region_metas[1].region_idx = 0U;
      input_regs[0] = (fd_vm_input_region_t){
        .vaddr_offset = 0UL,       .haddr = (ulong)input_buf,               .region_sz = (uint)split_off,
        .address_space_reserved = split_off, .is_writable = 1U, .acc_region_meta_idx = 1UL,
      };
      input_regs[1] = (fd_vm_input_region_t){
        .vaddr_offset = split_off, .haddr = (ulong)(input_buf + split_off), .region_sz = reg1_sz,
        .address_space_reserved = (ulong)reg1_sz + MAX_PERMITTED_DATA_INCREASE, .is_writable = 1U, .acc_region_meta_idx = 1UL,
      };
      vm->input_mem_regions_cnt = 2U;

      ulong cpi_only_prog[] = {
        fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 6UL, 0UL, 0, 4U  ),
        fd_vm_instr( FD_SBPF_OP_LSH64_IMM, 6UL, 0UL, 0, 32U ),
        fd_vm_instr( FD_SBPF_OP_STXDW,     6UL, 6UL, 88 + 32, 0U ),
        fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, cpi_hashes[abi] ),
        fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U ),
      };
      vm->text         = cpi_only_prog;
      vm->text_cnt     = sizeof(cpi_only_prog) / sizeof(ulong);
      vm->text_sz      = sizeof(cpi_only_prog);
      vm->sbpf_version = FD_SBPF_V3;
      vm->syscall_set  = FD_SBPF_SYSCALL_ALL;
      vm->pc           = 0UL;
      vm->ic           = 0UL;
      vm->cu           = 200000UL;
      vm->frame_cnt    = 0UL;
      vm->reg[1]       = instr_va;
      vm->reg[2]       = infos_va;
      vm->reg[3]       = n_infos;
      vm->reg[4]       = 0UL;
      vm->reg[5]       = 0UL;
      fd_vm_mem_cfg( vm );
      vm->region_ld_sz[ FD_VM_HEAP_REGION ] = (uint)vm->heap_max;
      vm->region_st_sz[ FD_VM_HEAP_REGION ] = (uint)vm->heap_max;

      FD_TEST( fd_vm_exec( vm ) == FD_VM_SUCCESS );
      FD_TEST( vm->region_ld_sz[ FD_VM_INPUT_REGION ] == 0U );
      FD_TEST( vm->region_st_sz[ FD_VM_INPUT_REGION ] == 0U );
    }
  }
}

/* -------------------------------------------------------------------------- *
 * ===== Addresses known from serialization =====                             *
 *                                                                            *
 * The syscalls take the host address of an account's key, owner and lamports *
 * from where the account was serialized, if the program passes that address.  *
 * With an access hook they translate every address.  Both have to do the     *
 * same, whatever the addresses are.                                          *
 * -------------------------------------------------------------------------- */

#define KNOWN_HDR_SZ (96UL) /* 8 bytes that belong to what is before, then the account */

static uchar                known_hdr [ MAX_CFG_ACCTS+1UL ][ KNOWN_HDR_SZ ] __attribute__((aligned(16)));
static fd_vm_input_region_t known_regs[ 2UL*MAX_CFG_ACCTS+1UL ];
static ulong                known_base[ MAX_CFG_ACCTS ]; /* what canonical offset i*ACCT_SERIALIZED_SZ is moved to */

/* Early runs learn from the hook that a program looked at a balance, so
   it has to be told of each address, and of those that are known too */
static ulong known_hook_cnt;

static void
known_hook( ulong haddr, ulong sz, uchar write ) {
  (void)sz; (void)write;
  known_hook_cnt += (ulong)( haddr-(ulong)known_hdr<sizeof(known_hdr) );
}

/* Lays the input region out like fd_bpf_loader_serialization.c and makes
   everything on the heap that points to the canonical layout point to it. */
static void
known_layout( fd_vm_t *              vm,
              cpi_test_cfg_t const * cfg ) {
  ulong voff = 0UL;
  uint  r    = 0U;
  memset( known_hdr, 0, sizeof(known_hdr) );
  for( ulong i=0UL; i<cfg->n_outer; i++ ) {
    fd_vm_acc_region_meta_t * meta = &vm->acc_region_metas[ 1UL+i ];
    ulong first = 0UL;
    while( cfg->outer[ first ].acct_idx!=cfg->outer[ i ].acct_idx ) first++;
    if( first<i ) {
      *meta           = vm->acc_region_metas[ 1UL+first ];
      known_base[ i ] = known_base[ first ];
      continue;
    }
    fd_acc_t * acc = meta->acc;
    known_base[ i ] = voff;
    memcpy( known_hdr[ i ]+8UL, input_buf+i*ACCT_SERIALIZED_SZ+8UL, 80UL );
    known_regs[ r ] = (fd_vm_input_region_t){
      .vaddr_offset = voff, .haddr = (ulong)known_hdr[ i ], .region_sz = (uint)KNOWN_HDR_SZ,
      .address_space_reserved = KNOWN_HDR_SZ, .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX };
    known_regs[ r+1U ] = (fd_vm_input_region_t){
      .vaddr_offset = voff+KNOWN_HDR_SZ, .haddr = (ulong)acc->data, .region_sz = (uint)acc->data_len,
      .address_space_reserved = acc->data_len+MAX_PERMITTED_DATA_INCREASE, .is_writable = cfg->outer[ i ].is_writable, .acc_region_meta_idx = 1UL+i };
    ulong va = FD_VM_MEM_MAP_INPUT_REGION_START+voff;
    meta->region_idx       = r;
    meta->vm_key_addr      = va+ 8UL;
    meta->vm_owner_addr    = va+40UL;
    meta->vm_lamports_addr = va+72UL;
    meta->vm_data_addr     = va+88UL;
    r    += 2U;
    voff += KNOWN_HDR_SZ+acc->data_len+MAX_PERMITTED_DATA_INCREASE;
  }
  /* The instruction data, which no test passes the address of */
  known_regs[ r ] = (fd_vm_input_region_t){
    .vaddr_offset = voff, .haddr = (ulong)known_hdr[ MAX_CFG_ACCTS ], .region_sz = (uint)KNOWN_HDR_SZ,
    .address_space_reserved = KNOWN_HDR_SZ, .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX };
  vm->input_mem_regions     = known_regs;
  vm->input_mem_regions_cnt = r+1U;
  vm->input_cur_idx         = r;
  vm->input_prev_idx        = r;
  vm->region_ld_sz[ FD_VM_INPUT_REGION ] = 0U;
  vm->region_st_sz[ FD_VM_INPUT_REGION ] = 0U;

  for( ulong h=0UL; h<4096UL; h+=8UL ) {
    ulong * w   = (ulong *)( vm->heap+h );
    ulong   off = *w-FD_VM_MEM_MAP_INPUT_REGION_START;
    if( off<cfg->n_outer*ACCT_SERIALIZED_SZ ) *w = FD_VM_MEM_MAP_INPUT_REGION_START+known_base[ off/ACCT_SERIALIZED_SZ ]+off%ACCT_SERIALIZED_SZ;
  }
}

/* What a call left behind */
typedef struct {
  int                  ret;
  int                  exec_err;
  uint                 exec_err_idx;
  uint                 changed_cnt;
  ulong                cu;
  ulong                segv[ 3 ];
  long                 resize_delta;
  ulong                log_hash;
  ulong                call_hash;
  uchar                heap[ 4096 ];
  uchar                hdr [ sizeof(known_hdr)  ];
  fd_vm_input_region_t regs[ 2UL*MAX_CFG_ACCTS+1UL ];
  uchar                touched[ MAX_CFG_ACCTS+1UL ];
  struct { ulong lamports; ulong data_len; uchar owner[ 32 ]; uchar data[ 64 ]; } acct[ MAX_CFG_ACCTS ];
} known_result_t;

/* What to break before the call */
typedef struct { uint what; ulong at; ulong with; } known_fault_t;

/* What else to set up before the call, for test_cpi_plan */
static struct {
  int                 on;
  ulong               cu;       /* compute units the caller has left */
  ulong               borrowed; /* transaction index of an account that is borrowed, 0 for none */
  fd_pubkey_t const * program;  /* called instead of callee_program_pubkey, or NULL */
  ulong               owner_at; /* 1 + the info that points to a key instead of the owner, 0 for none */
  uint                twist;    /* one more thing that is not allowed, see known_twist, 0 for none */
  ulong               twist_at; /* the meta or info that has it */
} known_more;

static uchar known_far[ 1024 ] __attribute__((aligned(16))); /* the input region's end, if there is a twist */

/* Does what a program may not do, or may do only with an account that
   the call does not look at */
static void
known_twist( fd_vm_t * vm,
             int       rust_abi,
             ulong     instr_va,
             ulong *   infos_va,
             ulong     n_infos ) {
  uchar * heap = vm->heap;
  ulong   at   = known_more.twist_at%n_infos;
  fd_vm_input_region_t * far = &known_regs[ vm->input_mem_regions_cnt-1U ];
  ulong far_va = FD_VM_MEM_MAP_INPUT_REGION_START+far->vaddr_offset;
  memset( known_far, 0, sizeof(known_far) );
  far->haddr                  = (ulong)known_far;
  far->region_sz              = (uint)sizeof(known_far);
  far->address_space_reserved = sizeof(known_far);

  uchar * instr = heap+( instr_va-HEAP_VA( 0UL ) );
  uchar * infos = heap+( *infos_va-HEAP_VA( 0UL ) );
  switch( known_more.twist ) {
  case 1U: /* a flag that is neither 0 nor 1 */
  case 2U:
    if( rust_abi ) {
      fd_vm_rust_account_meta_t * m = (fd_vm_rust_account_meta_t *)( heap+( ((fd_vm_rust_instruction_t *)instr)->accounts.addr-HEAP_VA( 0UL ) ) )+at;
      if( known_more.twist==1U ) m->is_signer = 2; else m->is_writable = 2;
    } else {
      fd_vm_c_account_meta_t *    m = (fd_vm_c_account_meta_t    *)( heap+( ((fd_vm_c_instruction_t    *)instr)->accounts_addr-HEAP_VA( 0UL ) ) )+at;
      if( known_more.twist==1U ) m->is_signer = 2; else m->is_writable = 2;
    }
    break;
  case 3U: /* the program is in the transaction and not among the caller's accounts */
    vm->instr_ctx->runtime->instr.trace[ 0 ].accounts[ 0 ].index_in_transaction = USHORT_MAX;
    break;
  case 4U: { /* the infos in the input region */
    ulong sz = n_infos*( rust_abi ? sizeof(fd_vm_rust_account_info_t) : sizeof(fd_vm_c_account_info_t) );
    FD_TEST( sz<=sizeof(known_far) );
    memcpy( known_far, infos, sz );
    *infos_va = far_va;
    break;
  }
  case 9U: /* invalid key of a duplicate info */
    if( rust_abi ) ((fd_vm_rust_account_info_t *)infos)[ at ].pubkey_addr = ULONG_MAX;
    else           ((fd_vm_c_account_info_t    *)infos)[ at ].pubkey_addr = ULONG_MAX;
    break;
  case 10U: { /* infos in a different order than the metas */
    ulong sz = rust_abi ? sizeof(fd_vm_rust_account_info_t) : sizeof(fd_vm_c_account_info_t);
    uchar tmp[ sizeof(fd_vm_rust_account_info_t)+sizeof(fd_vm_c_account_info_t) ];
    memcpy( tmp,      infos,    sz );
    memcpy( infos,    infos+sz, sz );
    memcpy( infos+sz, tmp,      sz );
    break;
  }
  case 11U: { /* 63 mentions of one account, then another */
    ulong sz = rust_abi ? sizeof(fd_vm_rust_account_meta_t) : sizeof(fd_vm_c_account_meta_t);
    ulong va;
    if( rust_abi ) {
      fd_vm_rust_instruction_t * ix = (fd_vm_rust_instruction_t *)instr;
      va = ix->accounts.addr;
      ix->accounts = (fd_vm_rust_vec_t){ .addr=HEAP_VA( 1024UL ), .len=64UL, .cap=64UL };
    } else {
      fd_vm_c_instruction_t * ix = (fd_vm_c_instruction_t *)instr;
      va = ix->accounts_addr;
      ix->accounts_addr = HEAP_VA( 1024UL );
      ix->accounts_len  = 64UL;
    }
    uchar const * m = heap+( va-HEAP_VA( 0UL ) );
    for( ulong i=0UL; i<64UL; i++ ) memcpy( heap+1024UL+i*sz, i==63UL ? m+sz : m, sz );
    break;
  }
  default: { /* the box of the lamports or of the data in the input region, or not aligned */
    if( !rust_abi ) break;
    int     data = known_more.twist&1U;
    int     in   = known_more.twist<7U;
    fd_vm_rust_account_info_t * a = (fd_vm_rust_account_info_t *)infos+at;
    ulong   box  = data ? a->data_box_addr : a->lamports_box_addr;
    memcpy( in ? known_far : heap+3601UL, heap+( box-HEAP_VA( 0UL ) ), data ? sizeof(fd_vm_rc_refcell_vec_t) : sizeof(fd_vm_rc_refcell_ref_t) );
    box = in ? far_va : HEAP_VA( 3601UL );
    if( data ) a->data_box_addr = box; else a->lamports_box_addr = box;
    break;
  }
  }
}

static void
known_run( fd_svm_mini_t *       mini,
           cpi_test_cfg_t *      cfg,
           int                   rust_abi,
           known_fault_t const * fault,
           ulong                 fault_cnt,
           int                   hooked,
           known_result_t *      out ) {
  env_build( mini, cfg );
  fd_vm_t * vm = mini->vm;
  memset( vm->heap, 0, 4096UL );
  ulong instr_va, infos_va, n_infos;
  if( rust_abi ) rust_cpi_build( vm, cfg, &instr_va, &infos_va, &n_infos );
  else           c_cpi_build   ( vm, cfg, &instr_va, &infos_va, &n_infos );
  known_layout( vm, cfg );

  for( ulong f=0UL; f<fault_cnt; f++ ) {
    /* The words on the heap that point into the input region */
    ulong * ptr[ 512 ]; ulong ptr_cnt = 0UL;
    for( ulong h=0UL; h<4096UL; h+=8UL ) if( *(ulong *)( vm->heap+h )>>32==FD_VM_INPUT_REGION ) ptr[ ptr_cnt++ ] = (ulong *)( vm->heap+h );
    FD_TEST( ptr_cnt );
    ulong * w = ptr[ fault[ f ].at%ptr_cnt ];
    ulong   a = fault[ f ].with%cfg->n_outer;
    ulong   b = fault[ f ].at  %cfg->n_outer;
    switch( fault[ f ].what ) {
    case 0U: *w += 8UL;                                                                         break;
    case 1U: *w += 1UL;                                                                         break;
    case 2U: *w  = *ptr[ fault[ f ].with%ptr_cnt ];                                             break;
    case 3U: *w += 1UL<<32;                                                                     break;
    case 4U: *w  = FD_VM_MEM_MAP_INPUT_REGION_START+known_base[ a ]+KNOWN_HDR_SZ-31UL;           break; /* over the end */
    case 5U: *w  = FD_VM_MEM_MAP_INPUT_REGION_START+known_base[ a ]+KNOWN_HDR_SZ;                break; /* account data */
    case 6U: *w += FD_VM_KEY_DIR_CNT<<13;                                                        break; /* same entry of key_dir */
    case 7U: *w  = 0UL;                                                                         break;
    case 8U: memcpy( known_hdr[ b ]+8UL, cfg->accts[ cfg->outer[ a ].acct_idx ].pubkey, 32UL ); break; /* another key */
    case 9U: known_hdr[ b ][ 8UL+( fault[ f ].with&31UL ) ] ^= 0x40;                            break; /* no key       */
    case 10U: FD_STORE( ulong, known_hdr[ b ]+72UL, LAMPORTS+fault[ f ].with%3UL );             break;
    case 11U: known_hdr[ b ][ 40UL+( fault[ f ].with&31UL ) ] ^= 0x01;                          break;
    default: break;
    }
  }

  ulong seeds_va = 0UL;
  if( known_more.on ) {
    vm->cu = known_more.cu;
    if( known_more.borrowed ) vm->instr_ctx->runtime->accounts.refcnt[ known_more.borrowed ] = 1UL;
    if( known_more.program ) {
      void * at = rust_abi ? (void *)((fd_vm_rust_instruction_t *)( vm->heap+( instr_va-HEAP_VA( 0UL ) ) ))->pubkey
                           : (void *)( vm->heap+( ((fd_vm_c_instruction_t *)( vm->heap+( instr_va-HEAP_VA( 0UL ) ) ))->program_id_addr-HEAP_VA( 0UL ) ) );
      memcpy( at, known_more.program, sizeof(fd_pubkey_t) );
    }
    if( known_more.owner_at ) {
      uchar * infos = vm->heap+( infos_va-HEAP_VA( 0UL ) );
      if( rust_abi ) { fd_vm_rust_account_info_t * a = (fd_vm_rust_account_info_t *)infos+( known_more.owner_at-1UL ); a->owner_addr = a->pubkey_addr; }
      else           { fd_vm_c_account_info_t    * a = (fd_vm_c_account_info_t    *)infos+( known_more.owner_at-1UL ); a->owner_addr = a->pubkey_addr; }
    }
    ulong h = 3072UL, seeds_cnt;
    seeds_va = build_signers_in_heap( vm, cfg, &h, &seeds_cnt );
    FD_TEST( h<=3600UL );
    if( known_more.twist ) known_twist( vm, rust_abi, instr_va, &infos_va, n_infos );
  }

  fd_vm_mvcc_tls_access_hook = hooked ? known_hook : NULL;
  memset( out, 0, sizeof(known_result_t) );
  out->ret = ( rust_abi ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c )( vm, instr_va, infos_va, n_infos, seeds_va, known_more.on ? cfg->n_signers : 0UL );
  fd_vm_mvcc_tls_access_hook = NULL;

  fd_txn_out_t const * txn_out = vm->instr_ctx->txn_out;
  out->exec_err     = txn_out->err.exec_err;
  out->exec_err_idx = txn_out->err.exec_err_idx;
  out->changed_cnt  = vm->region_changed_cnt;
  out->cu           = vm->cu;
  out->segv[ 0 ]    = vm->segv_vaddr;
  out->segv[ 1 ]    = vm->segv_access_len;
  out->segv[ 2 ]    = (ulong)vm->segv_access_type;
  out->resize_delta = txn_out->details.accounts_resize_delta;
  witness_hash( vm->instr_ctx->runtime, &out->log_hash, &out->call_hash );
  ulong input_hash = fd_hash( 1UL, known_hdr, sizeof(known_hdr) );
  for( ulong i=0UL; i<vm->input_mem_regions_cnt; i++ ) {
    fd_vm_input_region_t const * g = &known_regs[ i ];
    input_hash = fd_ulong_hash( input_hash^g->vaddr_offset^(ulong)g->region_sz<<32 );
  }
  witness_print( vm, cfg->n_accts, out->ret, input_hash );
  memcpy( out->heap, vm->heap,   sizeof(out->heap) );
  memcpy( out->hdr,  known_hdr,  sizeof(out->hdr)  );
  memcpy( out->regs, known_regs, vm->input_mem_regions_cnt*sizeof(fd_vm_input_region_t) );
  for( ulong i=0UL; i<=cfg->n_accts; i++ ) out->touched[ i ] = txn_out->accounts.touched[ i ];
  for( ulong i=0UL; i<cfg->n_accts; i++ ) {
    fd_acc_t const * acc = g_acct_entries[ i ];
    out->acct[ i ].lamports = acc->lamports;
    out->acct[ i ].data_len = acc->data_len;
    memcpy( out->acct[ i ].owner, acc->owner, 32UL );
    memcpy( out->acct[ i ].data,  acc->data,  fd_ulong_min( acc->data_len, 64UL ) );
  }
}

static void
test_cpi_known_addresses( fd_svm_mini_t * mini ) {
  static fd_pubkey_t const * const keys[ MAX_CFG_ACCTS-1UL ] = { &acct1_pubkey, &acct2_pubkey, &acct3_pubkey, &acct4_pubkey, &acct5_pubkey, &acct6_pubkey, &acct7_pubkey };
  static known_result_t want[1], got[1];
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 2026U, 0UL ) );
  ulong ok_cnt = 0UL, err_cnt = 0UL;

  for( ulong iter=0UL; iter<600UL*g_scale; iter++ ) {
    cpi_test_cfg_t cfg[1]; memset( cfg, 0, sizeof(cfg) );
    cfg->is_deprecated = 0;
    cfg->n_accts       = 1UL+fd_rng_ulong_roll( rng, MAX_CFG_ACCTS-1UL );
    for( ulong i=0UL; i<cfg->n_accts; i++ ) {
      cfg->accts[ i ] = (acct_spec_t){ .pubkey = keys[ i ], .owner = &callee_program_pubkey, .lamports = LAMPORTS, .dlen = 8UL*fd_rng_ulong_roll( rng, 5UL ), .data_fill = (uchar)i };
    }
    int dup = cfg->n_accts<MAX_CFG_ACCTS-1UL && !fd_rng_uint_roll( rng, 4U );
    cfg->n_outer = cfg->n_infos = cfg->n_accts+(ulong)dup;
    for( ulong i=0UL; i<cfg->n_outer; i++ ) {
      uchar acct = (uchar)( i<cfg->n_accts ? i : fd_rng_ulong_roll( rng, cfg->n_accts ) );
      uchar w    = i<cfg->n_accts ? (uchar)( !i || fd_rng_uint_roll( rng, 2U ) ) : cfg->outer[ acct ].is_writable;
      cfg->outer            [ i ] = (outer_acct_spec_t){ .acct_idx = acct, .is_writable = w&1U };
      cfg->infos            [ i ] = (info_spec_t){ .acct_idx = acct };
      cfg->cpi_meta_writable[ i ] = w;
    }
    cfg->text_sz = iter&1UL ? build_set_data_len_text( cfg->text_buf, 0UL, 8UL*fd_rng_ulong_roll( rng, 9UL ) ) : build_noop_text( cfg->text_buf );

    known_fault_t fault[ 2 ];
    ulong fault_cnt = !( iter%3UL ) ? 0UL : 1UL+(ulong)fd_rng_uint_roll( rng, 2U );
    for( ulong f=0UL; f<2UL; f++ ) fault[ f ] = (known_fault_t){ .what = fd_rng_uint_roll( rng, 12U ), .at = (ulong)fd_rng_uint( rng ), .with = (ulong)fd_rng_uint( rng ) };

    for( int rust_abi=0; rust_abi<2; rust_abi++ ) {
      known_hook_cnt = 0UL;
      known_run( mini, cfg, rust_abi, fault, fault_cnt, 1, want );
      /* The key of each account info, the C interface also of each account
         meta, and owner and lamports of each account once */
      if( !fault_cnt ) FD_TEST( known_hook_cnt>=( rust_abi ? 1UL : 2UL )*cfg->n_outer+2UL*cfg->n_accts );
      known_run( mini, cfg, rust_abi, fault, fault_cnt, 0, got  );
      if( FD_UNLIKELY( memcmp( want, got, sizeof(known_result_t) ) ) ) {
        FD_LOG_ERR(( "iteration %lu (%s, faults %u %u of %lu): returned %i and %i, error %i and %i, cu %lu and %lu, segv %lx and %lx", iter, rust_abi ? "rust" : "c",
                     fault[ 0 ].what, fault[ 1 ].what, fault_cnt, want->ret, got->ret, want->exec_err, got->exec_err, want->cu, got->cu, want->segv[ 0 ], got->segv[ 0 ] ));
      }
      if( got->ret ) err_cnt++;
      else           ok_cnt++;
      if( !fault_cnt ) {
        FD_TEST( !got->ret );
        /* No address was looked up: that leaves the region it was in here.
           If the callee changed the length of the account, it is stored. */
        fd_vm_t const * vm = mini->vm;
        if( !( iter&1UL ) ) FD_TEST( vm->input_cur_idx==vm->input_mem_regions_cnt-1U );
      }
    }
  }
  FD_LOG_NOTICE(( "known addresses: %lu calls succeeded, %lu failed", ok_cnt, err_cnt ));
  FD_TEST( ok_cnt>=200UL && err_cnt>=200UL );
  fd_rng_delete( fd_rng_leave( rng ) );
}

/* A program that takes 5 lamports from the instruction's first account
   and gives them to the account that begins at offset to, if any, or
   that gives the first account another owner. */
static ulong
build_change_text( ulong * buf,
                   int     owner,
                   ulong   to ) {
  ulong ic = 0UL;
# define PUT( op, d, s, off, im ) buf[ ic++ ] = fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode={.raw=(op)}, .dst_reg=(d)&15U, .src_reg=(s)&15U, .offset=(short)(off), .imm=(uint)(im) } )
  if( owner ) {
    PUT( FD_SBPF_OP_MOV64_IMM, 2, 0, 0,  77       );
    PUT( FD_SBPF_OP_STXDW,     1, 2, 48, 0        );
  } else {
    PUT( FD_SBPF_OP_MOV64_IMM, 2, 0, 0,  LAMPORTS-5UL );
    PUT( FD_SBPF_OP_STXDW,     1, 2, 80, 0        );
    if( to ) {
      PUT( FD_SBPF_OP_MOV64_IMM, 2, 0, 0,     LAMPORTS+5UL );
      PUT( FD_SBPF_OP_STXDW,     1, 2, to+72, 0            );
    }
  }
  PUT( FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0 );
  PUT( FD_SBPF_OP_EXIT,      0, 0, 0, 0 );
# undef PUT
  return ic*8UL;
}

/* The keys differ only at the last byte.  The third meta grants write
   access to the first account, but only the first info may supply its
   pointers.  Compare both ways of using a plan with the watched call. */
static void
test_cpi_plan_lookup( fd_svm_mini_t * mini ) {
  static known_result_t want[1], got[1];
  fd_pubkey_t second = acct1_pubkey;
  second.uc[ 31 ] ^= 1U;
  for( int rust_abi=0; rust_abi<2; rust_abi++ ) for( uint test=0U; test<10U; test++ ) {
    cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
    cfg->n_accts = 2UL;
    cfg->n_outer = cfg->n_infos = 3UL;
    cfg->accts[ 0 ].dlen   = 256UL;
    cfg->accts[ 1 ]        = cfg->accts[ 0 ];
    cfg->accts[ 1 ].pubkey = &second;
    cfg->outer[ 1 ] = (outer_acct_spec_t){ .acct_idx=1, .is_writable=1 };
    cfg->outer[ 2 ] = cfg->outer[ 0 ];
    cfg->infos[ 1 ].acct_idx = 1;
    cfg->cpi_meta_writable[ 0 ] = 0;
    cfg->cpi_meta_writable[ 2 ] = 1;
    cfg->text_sz = build_change_text( cfg->text_buf, 1, 0UL );
    memset( &known_more, 0, sizeof(known_more) );
    known_more.on = 1;
    known_more.cu = FD_VM_COMPUTE_UNIT_LIMIT;
    known_fault_t fault = {0};
    int expected = FD_VM_SUCCESS;
    switch( test ) {
    case 0U: known_more.owner_at = 3UL; break; /* ignored */
    case 1U: known_more.owner_at = 1UL; expected = FD_VM_SYSCALL_ERR_INVALID_POINTER; break;
    case 2U: /* All key addresses are translated before checking any owner. */
      known_more.owner_at = 1UL;
      known_more.twist = 9U;
      known_more.twist_at = 2UL;
      expected = FD_VM_SYSCALL_ERR_SEGFAULT;
      break;
    case 3U: /* A serialized key changed to the other account's key. */
      fault = (known_fault_t){ .what=8U, .at=0UL, .with=1UL };
      expected = rust_abi ? FD_EXECUTOR_INSTR_ERR_MISSING_ACC : FD_VM_SYSCALL_ERR_INVALID_POINTER;
      break;
    case 4U: /* A serialized key changed to an unknown key. */
      fault = (known_fault_t){ .what=9U, .at=0UL, .with=31UL };
      expected = FD_EXECUTOR_INSTR_ERR_MISSING_ACC;
      break;
    case 5U: known_more.twist = 10U; break;
    case 6U: known_more.borrowed = 2UL; expected = FD_EXECUTOR_INSTR_ERR_ACC_BORROW_FAILED; break;
    case 7U: /* Just enough for the first account. */
      known_more.cu = FD_VM_INVOKE_UNITS+1UL;
      expected = FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED;
      break;
    case 8U: /* A resize needs the full translation after the call. */
      cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 8UL );
      break;
    case 9U: /* A writable first mention in the last slot of a plan. */
      known_more.twist = 11U;
      cfg->cpi_meta_writable[ 0 ] = cfg->cpi_meta_writable[ 1 ] = 1;
      cfg->text_sz = build_change_text( cfg->text_buf, 0, 8UL+ACCT_META_SZ+256UL+MAX_PERMITTED_DATA_INCREASE+8UL+62UL*8UL );
      break;
    }
    known_run( mini, cfg, rust_abi, &fault, !!fault.what, 1, want );
    if( FD_UNLIKELY( want->ret!=expected ) ) FD_LOG_ERR(( "lookup %u abi %i returned %i, expected %i", test, rust_abi, want->ret, expected ));
    if( test==2U ) FD_TEST( want->segv[ 0 ]==ULONG_MAX && want->segv[ 1 ]==32UL );
    if( test==7U ) FD_TEST( !want->cu );
    if( test==8U ) FD_TEST( want->acct[ 0 ].data_len==8UL );
    if( test==9U ) FD_TEST( FD_LOAD( ulong, want->hdr+KNOWN_HDR_SZ+72UL )==LAMPORTS+5UL );
    for( int mode=FD_VM_CPI_PLAN_ON; mode<=FD_VM_CPI_PLAN_VERIFY; mode++ ) {
      fd_vm_cpi_plan_set_mode( mode );
      fd_vm_cpi_plan_stat_t before = fd_vm_cpi_plan_stat;
      known_run( mini, cfg, rust_abi, &fault, !!fault.what, 0, got );
      FD_TEST( !memcmp( want, got, sizeof(known_result_t) ) );
      FD_TEST( fd_vm_cpi_plan_stat.planned -before.planned ==(ulong)( !expected ) );
      FD_TEST( fd_vm_cpi_plan_stat.verified-before.verified==(ulong)( !expected && mode==FD_VM_CPI_PLAN_VERIFY ) );
    }
  }
  known_more.on = 0;
  fd_vm_cpi_plan_set_mode( FD_VM_CPI_PLAN_ON );
}

/* A CPI that is planned in one pass has to end like one that is not, for
   all that a plan decides: what an account may do, by every mention of
   it, signers, who is called, borrowed and executable accounts, where
   the infos and what they point to may be, and compute units.  With an access hook there is no plan.  Without one,
   each call that succeeds has to have had a plan, and once more with the
   steps beside it that has to agree with them. */
static void
test_cpi_plan( fd_svm_mini_t * mini ) {
  static uchar const        seed[] = "test_cpi_plan";
  static known_result_t     want[1], got[1];
  static fd_pubkey_t        pda;
  uchar                     bump;
  find_pda_two_seeds( seed, sizeof(seed)-1UL, &pda, &bump );
  fd_pubkey_t const * const keys  [ MAX_CFG_ACCTS-1UL ] = { &acct1_pubkey, &acct2_pubkey, &acct3_pubkey, &acct4_pubkey, &pda, &acct6_pubkey, &fd_solana_bpf_loader_program_id };
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 2027U, 0UL ) );
# define ONE_IN( n ) ( !fd_rng_uint_roll( rng, (n) ) )
  ulong ok_cnt = 0UL, err_cnt = 0UL;
  ulong twist_err[ 9 ] = {0};
  known_more.on = 1;

  for( ulong iter=0UL; iter<1500UL*g_scale; iter++ ) {
    cpi_test_cfg_t cfg[1]; memset( cfg, 0, sizeof(cfg) );
    cfg->n_accts = 1UL+fd_rng_ulong_roll( rng, MAX_CFG_ACCTS-1UL );
    int const odd = ONE_IN( 2U ); /* else nothing is likely to be wrong */
    for( ulong i=0UL; i<cfg->n_accts; i++ ) {
      int exe = i && ONE_IN( 6U );
      cfg->accts[ i ] = (acct_spec_t){ .pubkey = keys[ i ], .owner = exe ? &fd_solana_bpf_loader_program_id : ONE_IN( 8U ) ? keys[ i ] : &callee_program_pubkey, .lamports = LAMPORTS,
                                       .dlen = ONE_IN( 3U ) ? fd_rng_ulong_roll( rng, 2000UL ) : 8UL*fd_rng_ulong_roll( rng, 5UL ), .data_fill = (uchar)i, .executable = (uint)exe&1U };
    }
    cfg->n_outer = cfg->n_infos = fd_ulong_min( MAX_CFG_ACCTS-1UL, cfg->n_accts+fd_rng_ulong_roll( rng, 3UL ) );
    if( ONE_IN( 2U ) ) {
      cfg->n_signers              = 1UL;
      cfg->signers[ 0 ].num_seeds = 2U;
      cfg->signers[ 0 ].seed_lens[ 0 ] = (uchar)( sizeof(seed)-1UL );
      cfg->signers[ 0 ].seed_lens[ 1 ] = 1U;
      memcpy( cfg->signers[ 0 ].seed_data[ 0 ], seed, sizeof(seed)-1UL );
      cfg->signers[ 0 ].seed_data[ 1 ][ 0 ] = bump;
    }
    for( ulong i=0UL; i<cfg->n_outer; i++ ) {
      uchar acct = (uchar)( i<cfg->n_accts ? i : fd_rng_ulong_roll( rng, cfg->n_accts ) );
      uchar w    = i<cfg->n_accts ? (uchar)( !cfg->accts[ acct ].executable && ( !i || fd_rng_uint_roll( rng, 2U ) ) ) : cfg->outer[ acct ].is_writable;
      uchar g    = i<cfg->n_accts ? (uchar)ONE_IN( 3U ) : cfg->outer[ acct ].is_signer;
      cfg->outer            [ i ] = (outer_acct_spec_t){ .acct_idx = acct, .is_writable = w&1U, .is_signer = g&1U };
      cfg->infos            [ i ] = (info_spec_t){ .acct_idx = acct };
      cfg->cpi_meta_writable[ i ] = (uchar)( ( w && ( !i || !ONE_IN( 3U ) ) )                                    || ( odd && ONE_IN( 16U ) ) );
      cfg->cpi_meta_signer  [ i ] = (uchar)( ( ( g || ( keys[ acct ]==&pda && cfg->n_signers ) ) && ONE_IN( 2U ) ) || ( odd && ONE_IN( 16U ) ) );
    }
    ulong second = cfg->n_accts>1UL && !cfg->accts[ 1 ].executable ? 8UL+88UL+cfg->accts[ 0 ].dlen+MAX_PERMITTED_DATA_INCREASE+( fd_ulong_align_up( cfg->accts[ 0 ].dlen, 16UL )-cfg->accts[ 0 ].dlen )+8UL : 0UL;
    switch( fd_rng_uint_roll( rng, 4U ) ) {
    case 0U: cfg->text_sz = build_change_text( cfg->text_buf, 0, second ); break;
    case 1U: cfg->text_sz = build_change_text( cfg->text_buf, 1, 0UL    ); break;
    case 2U: cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 8UL*fd_rng_ulong_roll( rng, 9UL ) ); break;
    default: cfg->text_sz = build_noop_text( cfg->text_buf ); break;
    }

    known_more.cu       = odd && ONE_IN( 2U ) ? FD_VM_INVOKE_UNITS-5UL+fd_rng_ulong_roll( rng, 40UL ) : FD_VM_COMPUTE_UNIT_LIMIT;
    known_more.borrowed = odd && ONE_IN( 8U ) ? 1UL+fd_rng_ulong_roll( rng, cfg->n_accts ) : 0UL;
    known_more.owner_at = ONE_IN( 8U ) ? 1UL+fd_rng_ulong_roll( rng, cfg->n_outer ) : 0UL;
    /* The last key is a loader's, which nobody may call */
    static fd_pubkey_t const nowhere = {{ 0x77, 0x01 }}; /* not in the transaction */
    known_more.program  = !odd || !ONE_IN( 4U ) ? NULL : ONE_IN( 4U ) ? &nowhere : cfg->n_accts==MAX_CFG_ACCTS-1UL && ONE_IN( 2U ) ? keys[ MAX_CFG_ACCTS-2UL ] : keys[ fd_rng_ulong_roll( rng, cfg->n_accts ) ];

    known_more.twist    = !odd && ONE_IN( 3U ) ? 1U+fd_rng_uint_roll( rng, 8U ) : 0U;
    known_more.twist_at = fd_rng_ulong_roll( rng, cfg->n_outer );

    int   rust_abi = (int)( iter&1UL );
    known_run( mini, cfg, rust_abi, NULL, 0UL, 1, want );
    for( int mode=FD_VM_CPI_PLAN_ON; mode<=FD_VM_CPI_PLAN_VERIFY; mode++ ) {
      fd_vm_cpi_plan_set_mode( mode );
      fd_vm_cpi_plan_stat_t before = fd_vm_cpi_plan_stat;
      known_run( mini, cfg, rust_abi, NULL, 0UL, 0, got );
      ulong planned  = fd_vm_cpi_plan_stat.planned -before.planned;
      ulong verified = fd_vm_cpi_plan_stat.verified-before.verified;
      if( FD_UNLIKELY( memcmp( want, got, sizeof(known_result_t) ) ) ) {
        FD_LOG_ERR(( "iteration %lu (%s, %s, mode %i): returned %i and %i, error %i and %i, cu %lu and %lu", iter, rust_abi ? "rust" : "c", planned ? "planned" : "no plan", mode,
                     want->ret, got->ret, want->exec_err, got->exec_err, want->cu, got->cu ));
      }
      if( !got->ret ) FD_TEST( planned==1UL );
      FD_TEST( verified==( mode==FD_VM_CPI_PLAN_VERIFY ? planned : 0UL ) );
    }
    if( got->ret ) { err_cnt++; twist_err[ known_more.twist ]++; }
    else           ok_cnt++;
  }
  known_more.on    = 0;
  known_more.twist = 0U;
  for( ulong i=1UL; i<9UL; i++ ) FD_TEST( twist_err[ i ] );
  fd_vm_cpi_plan_set_mode( FD_VM_CPI_PLAN_ON );
  FD_LOG_NOTICE(( "plans: %lu calls succeeded, all planned, %lu failed", ok_cnt, err_cnt ));
  FD_TEST( ok_cnt>=300UL && err_cnt>=300UL );
# undef ONE_IN
  fd_rng_delete( fd_rng_leave( rng ) );
}

/* Outermost instructions of random accounts, in many positions, are
   executed by fd_vm_call in verify mode, which aborts at any difference
   from the steps, in what the program gets to see too.  Then once more
   by the steps alone, and what they leave has to be the same. */
static void
test_call_outermost( fd_svm_mini_t * mini ) {
  static fd_pubkey_t const * const keys[ MAX_CFG_ACCTS-1UL ] = { &acct1_pubkey, &acct2_pubkey, &acct3_pubkey, &acct4_pubkey, &acct5_pubkey, &acct6_pubkey, &acct7_pubkey };
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 2028U, 0UL ) );
  static fd_txn_in_t txn_in[1];
  ulong ok_cnt = 0UL, err_cnt = 0UL, repeat_cnt = 0UL, unbalanced_cnt = 0UL, poor_cnt = 0UL;
  fd_vm_call_stat_t const start = fd_vm_call_stat;

  for( ulong iter=0UL; iter<1000UL*g_scale; iter++ ) {
    cpi_test_cfg_t cfg[1]; memset( cfg, 0, sizeof(cfg) );
    cfg->n_accts = 1UL+fd_rng_ulong_roll( rng, MAX_CFG_ACCTS-1UL );
    for( ulong i=0UL; i<cfg->n_accts; i++ ) {
      cfg->accts[ i ] = (acct_spec_t){ .pubkey = keys[ i ], .owner = !i || fd_rng_uint_roll( rng, 4U ) ? &callee_program_pubkey : keys[ i ], .lamports = LAMPORTS,
                                       .dlen = fd_rng_uint_roll( rng, 2U ) ? fd_rng_ulong_roll( rng, 9000UL ) : fd_rng_ulong_roll( rng, 20UL ), .data_fill = (uchar)( i+1UL ),
                                       .executable = (uint)( i && !fd_rng_uint_roll( rng, 8U ) )&1U };
    }
    cfg->n_outer = 1UL;
    cfg->outer[ 0 ] = (outer_acct_spec_t){ .acct_idx = 0, .is_writable = (uchar)!!fd_rng_uint_roll( rng, 8U )&1U };
    ulong second = 8UL+88UL+cfg->accts[ 0 ].dlen+MAX_PERMITTED_DATA_INCREASE+( fd_ulong_align_up( cfg->accts[ 0 ].dlen, 8UL )-cfg->accts[ 0 ].dlen )+8UL;
    int   what   = (int)fd_rng_uint_roll( rng, 5U );
    switch( what ) {
    case 0:  cfg->text_sz = build_change_text( cfg->text_buf, 0, second ); break; /* to what comes second */
    case 1:  cfg->text_sz = build_change_text( cfg->text_buf, 0, 0UL    ); break; /* lamports lost */
    case 2:  cfg->text_sz = build_change_text( cfg->text_buf, 1, 0UL    ); break;
    case 3:  cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, fd_rng_ulong_roll( rng, 20000UL ) ); break;
    default: cfg->text_sz = build_noop_text( cfg->text_buf ); break;
    }
    ulong const cnt     = 1UL+fd_rng_ulong_roll( rng, fd_rng_uint_roll( rng, 4U ) ? 12UL : 250UL );
    ulong const data_sz = fd_rng_ulong_roll( rng, fd_rng_uint_roll( rng, 4U ) ? 40UL : 9000UL );
    ulong const cu      = fd_rng_uint_roll( rng, 8U ) ? 200000UL : fd_rng_ulong_roll( rng, 8UL );
    ulong const heap_sz = fd_rng_uint_roll( rng, 4U ) ? 32768UL : 32768UL*( 1UL+fd_rng_ulong_roll( rng, 8UL ) );
    uchar pick[ 255 ], signs[ 255 ];
    for( ulong k=0UL; k<cnt; k++ ) { pick[ k ] = (uchar)( k ? fd_rng_ulong_roll( rng, 1UL+cfg->n_accts ) : 1UL ); signs[ k ] = (uchar)( fd_rng_uint( rng )&3U ); }
    if( cnt>1UL && cfg->n_accts>1UL ) pick[ 1 ] = 2;
    uint const bits = fd_rng_uint( rng );

    int   res [ 2 ]; int   exec_err[ 2 ]; ulong left[ 2 ]; ulong log_hash[ 2 ]; ulong call_hash[ 2 ]; ulong acct_hash[ 2 ];
    for( int way=0; way<2; way++ ) {
      env_build( mini, cfg );
      fd_runtime_t *    runtime = mini->runtime;
      fd_txn_out_t *    txn_out = mini->vm->instr_ctx->txn_out;
      fd_bank_t *       bank    = mini->vm->instr_ctx->bank;
      fd_instr_info_t * instr   = &runtime->instr.trace[ 0 ];
      memset( instr, 0, sizeof(fd_instr_info_t) );
      uchar seen[ FD_TXN_ACCT_ADDR_MAX ] = {0};
      uchar can [ FD_TXN_ACCT_ADDR_MAX ][ 2 ] = {{0}};
      for( ulong k=0UL; k<cnt; k++ ) {
        ulong t = pick[ k ];
        can[ t ][ 0 ] = (uchar)( t && ( t==1UL ? cfg->outer[ 0 ].is_writable : ( bits>>t )&1U ) );
        can[ t ][ 1 ] = (uchar)( signs[ t ]&1U );
        fd_instr_info_setup_instr_account( instr, seen, (ushort)t, (ushort)t, (ushort)k, can[ t ][ 0 ], can[ t ][ 1 ] );
      }
      instr->acct_cnt     = (ushort)cnt;
      instr->data_sz      = (ushort)data_sz;
      instr->stack_height = 1;
      for( ulong k=0UL; k<data_sz; k++ ) instr->data[ k ] = (uchar)( k*7UL+iter );
      runtime->instr.stack_sz            = 0;
      runtime->instr.instructions_sysvar = 0UL;
      txn_out->details.compute_budget.compute_meter = cu;
      txn_out->details.compute_budget.heap_size     = heap_sz;
      txn_out->details.return_data.len              = 3UL; /* left by an earlier instruction */
      txn_out->details.return_data.program_id       = acct1_pubkey;

      if( iter&1UL ) bank->f.features.direct_account_pointers_in_program_input = 0UL;
      fd_vm_call_set_mode( way ? FD_VM_CALL_OFF : FD_VM_CALL_VERIFY );
      res[ way ] = fd_execute_instr( runtime, bank, txn_in, txn_out, instr );
      fd_vm_call_set_mode( FD_VM_CALL_ON );

      FD_TEST( !runtime->instr.stack_sz && !txn_out->details.return_data.len && fd_pubkey_check_zero( &txn_out->details.return_data.program_id ) );
      exec_err[ way ] = txn_out->err.exec_err;
      left    [ way ] = txn_out->details.compute_budget.compute_meter;
      witness_hash( runtime, &log_hash[ way ], &call_hash[ way ] );
      ulong h = 1UL;
      for( ulong i=0UL; i<cfg->n_accts; i++ ) {
        fd_acc_t const * a = g_acct_entries[ i ];
        h = fd_ulong_hash( h^a->lamports );
        h = fd_ulong_hash( h^a->data_len^(ulong)txn_out->accounts.touched[ 1UL+i ]<<40 );
        h = fd_hash( h, a->owner, 32UL );
        h = fd_hash( h, a->data, a->data_len );
      }
      acct_hash[ way ] = h;
    }
    FD_TEST( res[ 0 ]==res[ 1 ] && exec_err[ 0 ]==exec_err[ 1 ] && left[ 0 ]==left[ 1 ] );
    FD_TEST( log_hash[ 0 ]==log_hash[ 1 ] && call_hash[ 0 ]==call_hash[ 1 ] && acct_hash[ 0 ]==acct_hash[ 1 ] );
    if( res[ 0 ] ) err_cnt++; else ok_cnt++;
    repeat_cnt     += cnt>1UL+cfg->n_accts;
    unbalanced_cnt += res[ 0 ]==FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR;
    poor_cnt       += cu<8UL;
  }
  ulong took = fd_vm_call_stat.outer-start.outer;
  FD_LOG_NOTICE(( "outermost: %lu succeeded, %lu failed (%lu unbalanced), %lu with repeated accounts; %lu taken, %lu verified, %lu inputs, %lu tables, %lu left for want of units", ok_cnt, err_cnt, unbalanced_cnt,
                  repeat_cnt, took, fd_vm_call_stat.verified-start.verified, fd_vm_call_stat.inputs-start.inputs, fd_vm_call_stat.tables-start.tables,
                  fd_vm_call_stat.left[ FD_VM_CALL_LEFT_HEAP ]-start.left[ FD_VM_CALL_LEFT_HEAP ] ));
  FD_TEST( ok_cnt>=200UL && err_cnt>=100UL && unbalanced_cnt>=20UL && repeat_cnt>=200UL && poor_cnt );
  FD_TEST( took>=800UL && took==fd_vm_call_stat.verified-start.verified && took==fd_vm_call_stat.inputs-start.inputs );
  FD_TEST( fd_vm_call_stat.left[ FD_VM_CALL_LEFT_HEAP ]>start.left[ FD_VM_CALL_LEFT_HEAP ] );
  fd_rng_delete( fd_rng_leave( rng ) );
}

/* A program of the upgradeable loader runs only if it is deployed, and not
   in this slot.  fd_vm_call has these checks once more. */
static void
test_call_deployed( fd_svm_mini_t * mini ) {
  static struct { ulong back; int parent; int written; uint kind; int listed; int in_txn; int ok; } const cases[] = {
    { .back=1UL,                        .kind=FD_BPF_STATE_PROGRAM_DATA,  .listed=1,            .ok=1 },
    { .back=0UL,                        .kind=FD_BPF_STATE_PROGRAM_DATA,  .listed=1             }, /* deployed in this slot */
    { .back=1UL,                        .kind=FD_BPF_STATE_UNINITIALIZED, .listed=1             }, /* closed */
    { .back=1UL,                        .kind=FD_BPF_STATE_PROGRAM_DATA                         }, /* no such account */
    { .back=1UL, .parent=1,             .kind=FD_BPF_STATE_PROGRAM_DATA,  .listed=1,            .ok=1 },
    { .back=1UL, .parent=1, .written=1, .kind=FD_BPF_STATE_PROGRAM_DATA,  .listed=1             }, /* a copy, and it changed in this slot */
    { .back=1UL,                        .kind=FD_BPF_STATE_PROGRAM_DATA,  .listed=1, .in_txn=1  }, /* the transaction's own account of that name counts, which is no program data */
  };
  static fd_txn_in_t txn_in[1];
  static uchar       pd_buf[ 45UL+sizeof(prog_data_buf) ] __attribute__((aligned(8)));
  static fd_acc_t    pd[1];
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_noop_text( cfg->text_buf );
  for( ulong c=0UL; c<sizeof(cases)/sizeof(cases[ 0 ]); c++ ) {
    ulong log_hash[ 2 ], call_hash[ 2 ], left[ 2 ];
    for( int way=0; way<2; way++ ) {
      env_build( mini, cfg );
      fd_runtime_t * runtime = mini->runtime;
      fd_txn_out_t * txn_out = mini->vm->instr_ctx->txn_out;
      fd_bank_t *    bank    = mini->vm->instr_ctx->bank;
      fd_acc_t *     prog    = txn_out->accounts.account[ 0 ];

      /* The same program, of the other loader */
      ulong elf_sz = prog->data_len;
      memset( pd_buf, 0, 45UL );
      FD_STORE( uint,  pd_buf,     cases[ c ].kind              );
      FD_STORE( ulong, pd_buf+4UL, bank->f.slot-cases[ c ].back );
      memcpy( pd_buf+45UL, prog_data_buf, elf_sz );
      memset( pd, 0, sizeof(pd) );
      memcpy( pd->pubkey, cases[ c ].in_txn ? &acct1_pubkey : &acct7_pubkey, 32UL );
      memcpy( pd->owner,  &fd_solana_bpf_loader_upgradeable_program_id, 32UL );
      pd->lamports = 1UL;
      pd->data     = pd_buf;
      pd->data_len = 45UL+elf_sz;
      txn_out->accounts.executable[ 0 ]             = pd;
      txn_out->accounts.executable_cnt              = (ulong)cases[ c ].listed;
      txn_out->accounts.executable_from_parent[ 0 ] = cases[ c ].parent;
      txn_out->accounts.executable_pd_write[ 0 ]    = cases[ c ].written;
      memcpy( prog->owner, &fd_solana_bpf_loader_upgradeable_program_id, 32UL );
      FD_STORE( uint, prog_data_buf, FD_BPF_STATE_PROGRAM );
      memcpy( prog_data_buf+4UL, pd->pubkey, 32UL );
      prog->data_len = SIZE_OF_PROGRAM;

      fd_instr_info_t * instr = &runtime->instr.trace[ 0 ];
      memset( instr, 0, sizeof(fd_instr_info_t) );
      instr->stack_height     = 1;
      runtime->instr.stack_sz = 0;
      txn_out->details.compute_budget.compute_meter = 200000UL;
      txn_out->details.compute_budget.heap_size     = 32768UL;

      fd_vm_call_set_mode( way ? FD_VM_CALL_OFF : FD_VM_CALL_ON );
      if( cases[ c ].kind==FD_BPF_STATE_UNINITIALIZED ) {
        /* It ran before it was closed, so the program cache has it */
        FD_STORE( uint, pd_buf, FD_BPF_STATE_PROGRAM_DATA );
        FD_TEST( !fd_execute_instr( runtime, bank, txn_in, txn_out, instr ) );
        FD_STORE( uint, pd_buf, FD_BPF_STATE_UNINITIALIZED );
      }
      ulong outer = fd_vm_call_stat.outer;
      int res = fd_execute_instr( runtime, bank, txn_in, txn_out, instr );
      fd_vm_call_set_mode( FD_VM_CALL_ON );
      if( FD_UNLIKELY( res!=( cases[ c ].ok ? FD_EXECUTOR_INSTR_SUCCESS : FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_PROGRAM_ID ) ) ) FD_LOG_ERR(( "test_call_deployed: case %lu way %i: %i", c, way, res ));
      FD_TEST( fd_vm_call_stat.outer-outer==(ulong)( !way && cases[ c ].ok ) );
      left[ way ] = txn_out->details.compute_budget.compute_meter;
      witness_hash( runtime, &log_hash[ way ], &call_hash[ way ] );
    }
    FD_TEST( left[ 0 ]==left[ 1 ] && log_hash[ 0 ]==log_hash[ 1 ] && call_hash[ 0 ]==call_hash[ 1 ] );
  }
}

/* A program that made one of its accounts longer or shorter, and then
   calls: the account has to have the new length before the call. */
static void
test_cpi_plan_length( fd_svm_mini_t * mini ) {
  static known_result_t want[1], got[1];
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 2029U, 0UL ) );
  ulong ok_cnt = 0UL;
  known_more.on       = 1;
  known_more.cu       = FD_VM_COMPUTE_UNIT_LIMIT;
  known_more.borrowed = 0UL;
  known_more.program  = NULL;
  known_more.owner_at = 0UL;
  known_more.twist    = 0U;
  for( ulong iter=0UL; iter<200UL; iter++ ) {
    cpi_test_cfg_t cfg[1]; memset( cfg, 0, sizeof(cfg) );
    cfg->n_accts = cfg->n_outer = cfg->n_infos = 2UL;
    ulong was = 8UL*fd_rng_ulong_roll( rng, 6UL );
    ulong is  = 8UL*fd_rng_ulong_roll( rng, 6UL );
    for( ulong i=0UL; i<2UL; i++ ) {
      cfg->accts            [ i ] = (acct_spec_t){ .pubkey = i ? &acct2_pubkey : &acct1_pubkey, .owner = &callee_program_pubkey, .lamports = LAMPORTS, .dlen = was, .data_fill = (uchar)( 1UL+i ) };
      cfg->outer            [ i ] = (outer_acct_spec_t){ .acct_idx = (uchar)( i&1UL ), .is_writable = 1U };
      cfg->infos            [ i ] = (info_spec_t){ .acct_idx = (uchar)( i&1UL ) };
      cfg->cpi_meta_writable[ i ] = 1;
    }
    ulong at = fd_rng_ulong_roll( rng, 2UL );
    cfg->infos[ at ].dlen_override_set         = 1;
    cfg->infos[ at ].claimed_data_len_override = is;
    cfg->text_sz = iter&2UL ? build_change_text( cfg->text_buf, 1, 0UL ) : build_noop_text( cfg->text_buf );
    int rust_abi = (int)( iter&1UL );
    known_run( mini, cfg, rust_abi, NULL, 0UL, 1, want );
    if( !want->ret ) FD_TEST( want->acct[ at ].data_len==is );
    for( int mode=FD_VM_CPI_PLAN_ON; mode<=FD_VM_CPI_PLAN_VERIFY; mode++ ) {
      fd_vm_cpi_plan_set_mode( mode );
      ulong planned = fd_vm_cpi_plan_stat.planned;
      known_run( mini, cfg, rust_abi, NULL, 0UL, 0, got );
      if( FD_UNLIKELY( memcmp( want, got, sizeof(known_result_t) ) ) ) FD_LOG_ERR(( "test_cpi_plan_length: iteration %lu mode %i, %lu bytes to %lu: returned %i and %i", iter, mode, was, is, want->ret, got->ret ));
      if( was!=is ) FD_TEST( fd_vm_cpi_plan_stat.planned==planned );
    }
    ok_cnt += (ulong)( !want->ret && was!=is );
  }
  fd_vm_cpi_plan_set_mode( FD_VM_CPI_PLAN_ON );
  known_more.on = 0;
  FD_TEST( ok_cnt>=40UL );
  fd_rng_delete( fd_rng_leave( rng ) );
}

/* An instruction with an account that somebody has borrowed is left to
   the steps, and fails */
static void
test_call_borrowed( fd_svm_mini_t * mini ) {
  static fd_txn_in_t txn_in[1];
  cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
  cfg->text_sz = build_noop_text( cfg->text_buf );
  for( int borrowed=0; borrowed<2; borrowed++ ) {
    int res[ 2 ];
    for( int way=0; way<2; way++ ) {
      env_build( mini, cfg );
      fd_runtime_t *    runtime = mini->runtime;
      fd_txn_out_t *    txn_out = mini->vm->instr_ctx->txn_out;
      fd_instr_info_t * instr   = &runtime->instr.trace[ 0 ];
      uchar seen[ FD_TXN_ACCT_ADDR_MAX ] = {0};
      memset( instr, 0, sizeof(fd_instr_info_t) );
      fd_instr_info_setup_instr_account( instr, seen, 1, 1, 0, 1, 0 );
      instr->acct_cnt         = 1;
      instr->stack_height     = 1;
      runtime->instr.stack_sz = 0;
      txn_out->details.compute_budget.compute_meter = 200000UL;
      txn_out->details.compute_budget.heap_size     = 32768UL;
      runtime->accounts.refcnt[ 1 ] = (ulong)borrowed;
      ulong outer = fd_vm_call_stat.outer;
      fd_vm_call_set_mode( way ? FD_VM_CALL_OFF : FD_VM_CALL_ON );
      res[ way ] = fd_execute_instr( runtime, mini->vm->instr_ctx->bank, txn_in, txn_out, instr );
      fd_vm_call_set_mode( FD_VM_CALL_ON );
      FD_TEST( fd_vm_call_stat.outer-outer==(ulong)( !way && !borrowed ) );
      runtime->accounts.refcnt[ 1 ] = 0UL;
    }
    FD_TEST( res[ 0 ]==res[ 1 ] && !!res[ 0 ]==borrowed );
  }
}

/* The instructions sysvar tells which instruction runs */
static void
test_call_instructions_sysvar( fd_svm_mini_t * mini ) {
  static fd_txn_in_t txn_in[1];
  cpi_test_cfg_t cfg[1]; memset( cfg, 0, sizeof(cfg) );
  cfg->n_accts      = cfg->n_outer = 2UL;
  cfg->accts[ 0 ]   = (acct_spec_t){ .pubkey = &acct1_pubkey, .owner = &callee_program_pubkey, .lamports = LAMPORTS, .dlen = 8UL };
  cfg->accts[ 1 ]   = (acct_spec_t){ .pubkey = &fd_sysvar_instructions_id, .owner = &acct2_pubkey, .lamports = LAMPORTS, .dlen = 42UL, .data_fill = 0x77 };
  cfg->outer[ 0 ]   = (outer_acct_spec_t){ .acct_idx = 0 };
  cfg->outer[ 1 ]   = (outer_acct_spec_t){ .acct_idx = 1 };
  cfg->text_sz      = build_noop_text( cfg->text_buf );
  for( int way=0; way<2; way++ ) {
    env_build( mini, cfg );
    fd_runtime_t * runtime = mini->runtime;
    fd_txn_out_t * txn_out = mini->vm->instr_ctx->txn_out;
    runtime->instr.instructions_sysvar = 0UL;
    fd_vm_call_set_mode( way ? FD_VM_CALL_OFF : FD_VM_CALL_ON );
    for( ushort idx=0; idx<3; idx++ ) {
      fd_instr_info_t * instr = &runtime->instr.trace[ idx ];
      memset( instr, 0, sizeof(fd_instr_info_t) );
      instr->stack_height        = 1;
      runtime->instr.stack_sz    = 0;
      runtime->instr.current_idx = idx;
      txn_out->details.compute_budget.compute_meter = 200000UL;
      txn_out->details.compute_budget.heap_size     = 32768UL;
      ulong outer = fd_vm_call_stat.outer;
      FD_TEST( !fd_execute_instr( runtime, mini->vm->instr_ctx->bank, txn_in, txn_out, instr ) );
      FD_TEST( fd_vm_call_stat.outer-outer==(ulong)!way );
      FD_TEST( FD_LOAD( ushort, g_acct_entries[ 1 ]->data+40UL )==idx );
    }
    fd_vm_call_set_mode( FD_VM_CALL_ON );
    runtime->instr.current_idx = 0;
  }
}

/* Use the loader's actual regions.  The second transaction account
   comes first and repeats, with a read-only account in between. */
static void
record_cfg( cpi_test_cfg_t * cfg ) {
  simple_writable_cfg( cfg );
  cfg->n_accts = 2UL;
  cfg->accts[ 1 ]        = cfg->accts[ 0 ];
  cfg->accts[ 1 ].pubkey = &acct2_pubkey;
  cfg->accts[ 1 ].dlen   = 13UL;
  cfg->n_outer = cfg->n_infos = 3UL;
  cfg->outer[ 0 ] = (outer_acct_spec_t){ .acct_idx=1, .is_writable=1 };
  cfg->outer[ 2 ] = cfg->outer[ 0 ];
  cfg->infos[ 0 ].acct_idx = 1;
  cfg->infos[ 2 ].acct_idx = 1;
  cfg->cpi_meta_writable[ 2 ] = 1;
}

static void
record_compact( fd_vm_t * vm ) {
  static fd_vm_call_input_t in[1];
  in->touched = vm->instr_ctx->txn_out->accounts.touched;
  for( uint i=0U; i<4U; i++ ) {
    fd_vm_acc_region_meta_t const * m = &vm->acc_region_metas[ i ];
    in->account[ i ] = (fd_vm_call_account_t){
      .region_idx = m->region_idx, .txn_idx = vm->instr_ctx->instr->accounts[ i ].index_in_transaction, .acc = m->acc };
  }
  vm->acc_region_metas = NULL;
  vm->call_input       = in;
}

static fd_vm_acc_region_meta_t const *
record_input( fd_vm_t * vm,
              int       compact ) {
  static fd_vm_input_region_t    region[ 9 ];
  static fd_vm_acc_region_meta_t meta  [ 4 ];
  fd_exec_instr_ctx_t * ctx = vm->instr_ctx;
  FD_TEST( ctx->instr->acct_cnt==4U && ctx->runtime->instr.stack_sz==1UL );
  ulong pre[ 4 ], data, ptr, sz;
  uint cnt = 0U;
  uchar * saved = ctx->runtime->bpf_loader_serialization.frame[ 0 ];
  ctx->runtime->bpf_loader_serialization.frame[ 0 ] = input_buf;
  FD_TEST( !fd_bpf_loader_input_serialize_parameters( ctx, pre, region, &cnt, meta, 1, vm->is_deprecated, &data, &ptr, &sz ) );
  ctx->runtime->bpf_loader_serialization.frame[ 0 ] = saved;
  FD_TEST( cnt==7U && sz<=sizeof(input_buf) && meta[ 3 ].region_idx==meta[ 1 ].region_idx );
  vm->input_mem_regions     = region;
  vm->input_mem_regions_cnt = cnt;
  vm->input_cur_idx         = 0U;
  vm->input_prev_idx        = 0U;
  vm->region_ld_sz[ FD_VM_INPUT_REGION ] = 0U;
  vm->region_st_sz[ FD_VM_INPUT_REGION ] = 0U;
  vm->acc_region_metas = meta;
  if( compact ) record_compact( vm );
  return meta;
}

/* The last reserved byte is still in the account even after it
   shrinks.  A two-byte access there crosses the boundary. */
static void
test_call_record_fault( fd_svm_mini_t * mini ) {
  for( int way=0; way<3; way++ ) for( uint k=0U; k<5U; k++ ) {
    cpi_test_cfg_t cfg[1]; record_cfg( cfg );
    cfg->is_deprecated = way==0;
    if( k==3U ) cfg->accts[ 1 ].owner = &acct1_pubkey;
    env_build( mini, cfg );
    fd_vm_t * vm = mini->vm;
    fd_vm_acc_region_meta_t const * meta = record_input( vm, way==2 );
    fd_vm_acc_region_meta_t const * m    = &meta[ k==1U || k==2U ? 2U : 3U ];
    m->acc->data_len = 1UL;
    vm->input_mem_regions[ m->region_idx+1U ].region_sz = 1U;
    vm->segv_vaddr       = m->vm_data_addr + m->original_data_len + ( way ? MAX_PERMITTED_DATA_INCREASE : 0UL ) - 1UL;
    vm->segv_access_len  = k==4U ? 2U : 1U;
    vm->segv_access_type = k==2U ? FD_VM_ACCESS_TYPE_LD : FD_VM_ACCESS_TYPE_ST;
    fd_txn_out_t * tx = vm->instr_ctx->txn_out;
    tx->details.compute_budget.compute_meter = 123UL;
    int err = fd_bpf_exec_error( vm->instr_ctx, vm, FD_VM_ERR_EBPF_ACCESS_VIOLATION );
    int const want[] = { FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC, FD_EXECUTOR_INSTR_ERR_READONLY_DATA_MODIFIED,
                         FD_EXECUTOR_INSTR_ERR_ACC_DATA_TOO_SMALL, FD_EXECUTOR_INSTR_ERR_EXTERNAL_DATA_MODIFIED,
                         FD_EXECUTOR_INSTR_ERR_PROGRAM_FAILED_TO_COMPLETE };
    FD_TEST( err==want[ k ] );
    FD_TEST( tx->err.exec_err==( k==4U ? FD_VM_ERR_EBPF_ACCESS_VIOLATION : err ) );
    FD_TEST( tx->err.exec_err_kind==( k==4U ? FD_EXECUTOR_ERR_KIND_EBPF : FD_EXECUTOR_ERR_KIND_INSTR ) );
    FD_TEST( !tx->details.compute_budget.compute_meter && tx->details.compute_budget.depleted_units==123UL );
    witness_print( vm, cfg->n_accts, err, vm->segv_vaddr );
  }
}

/* Rebase both ABI builders onto the same serialized input.  Only the
   first matching info supplies pointers.  A successful resize forces
   the planned return through the full caller view. */
static void
test_call_record_cpi( fd_svm_mini_t * mini ) {
  for( int rust=0; rust<=1; rust++ ) for( uint k=0U; k<4U; k++ ) {
    ulong expected_cu = 0UL, expected_log = 0UL, expected_call = 0UL;
    for( int way=0; way<3; way++ ) {
      cpi_test_cfg_t cfg[1]; record_cfg( cfg );
      if( k==0U ) cfg->infos[ 2 ].bad_owner = 1;
      if( k==1U ) cfg->infos[ 0 ].bad_owner = 1;
      if( k==2U ) cfg->text_sz = build_set_data_len_text( cfg->text_buf, 0UL, 8UL );
      if( k==3U ) cfg->text_sz = build_write_data_text( cfg->text_buf, 0UL, 0xB7, 1UL );
      env_build( mini, cfg );
      fd_vm_t * vm = mini->vm;
      ulong instr, infos, cnt;
      if( rust ) rust_cpi_build( vm, cfg, &instr, &infos, &cnt );
      else       c_cpi_build   ( vm, cfg, &instr, &infos, &cnt );
      fd_vm_acc_region_meta_t const * meta = record_input( vm, !!way );
      for( ulong off=0UL; off<4096UL; off+=8UL ) {
        ulong * addr = (ulong *)( vm->heap+off );
        ulong   rel  = *addr-FD_VM_MEM_MAP_INPUT_REGION_START;
        if( rel<3UL*ACCT_SERIALIZED_SZ ) *addr = meta[ 1UL+rel/ACCT_SERIALIZED_SZ ].vm_addr + rel%ACCT_SERIALIZED_SZ;
      }
      fd_vm_cpi_plan_set_mode( !way ? FD_VM_CPI_PLAN_OFF : way==1 ? FD_VM_CPI_PLAN_ON : FD_VM_CPI_PLAN_VERIFY );
      ulong planned = fd_vm_cpi_plan_stat.planned;
      int err = ( rust ? fd_vm_syscall_cpi_rust : fd_vm_syscall_cpi_c )( vm, instr, infos, cnt, 0UL, 0UL );
      FD_TEST( err==( k==1U ? FD_VM_SYSCALL_ERR_INVALID_POINTER : FD_VM_SUCCESS ) );
      FD_TEST( fd_vm_cpi_plan_stat.planned-planned==(ulong)( way && k!=1U ) );
      FD_TEST( g_acct_entries[ 1 ]->data_len==( k==2U ? 8UL : 13UL ) );
      if( k==2U ) FD_TEST( vm->input_mem_regions[ meta[ 3 ].region_idx+1U ].region_sz==8U );
      if( k==3U ) FD_TEST( g_acct_entries[ 1 ]->data[ 0 ]==0xB7 && vm->instr_ctx->txn_out->accounts.touched[ 2 ] );
      ulong log_hash, call_hash;
      witness_hash( vm->instr_ctx->runtime, &log_hash, &call_hash );
      if( !way ) { expected_cu = vm->cu; expected_log = log_hash; expected_call = call_hash; }
      FD_TEST( vm->cu==expected_cu && log_hash==expected_log && call_hash==expected_call );
      witness_print( vm, cfg->n_accts, err, fd_hash( 1UL, input_buf, sizeof(input_buf) ) );
    }
  }
  fd_vm_cpi_plan_set_mode( FD_VM_CPI_PLAN_ON );
}

/* A shared frame has a pool link in its first word as soon as it is
   returned.  Exercise both VM paths with no local frame, including
   the failure before entry when r4 has no account pointer table. */
static void
test_call_input_modes( fd_svm_mini_t * mini ) {
  static fd_txn_in_t txn_in[1];
  ulong const cnt = FD_BPF_FRAMES_HELD_CNT( 0UL );
  void * pool = aligned_alloc( fd_bpf_frames_shmem_align(), fd_bpf_frames_shmem_footprint( cnt, 1UL, 0UL ) );
  void * mem  = aligned_alloc( fd_bpf_frames_align(), fd_bpf_frames_footprint() );
  FD_TEST( pool && mem && fd_bpf_frames_shmem_new( pool, cnt, 1UL, 0UL ) );
  fd_bpf_frames_t * shared = fd_bpf_frames_join( mem, pool );
  FD_TEST( shared );
  for( uint flags=0U; flags<4U; flags++ ) {
    int const bad = flags==2U;
    ulong log = 0UL, called = 0UL, left = 0UL;
    for( int mode=FD_VM_CALL_OFF; mode<=FD_VM_CALL_VERIFY; mode++ ) {
      cpi_test_cfg_t cfg[1]; simple_writable_cfg( cfg );
      env_build( mini, cfg );
      fd_runtime_t *    rt    = mini->runtime;
      fd_txn_out_t *    tx    = mini->vm->instr_ctx->txn_out;
      fd_bank_t *       bank  = mini->vm->instr_ctx->bank;
      fd_instr_info_t * instr = &rt->instr.trace[ 0 ];
      uchar seen[ FD_TXN_ACCT_ADDR_MAX ] = {0};
      memset( instr, 0, sizeof(*instr) );
      fd_instr_info_setup_instr_account( instr, seen, 1, 1, 0, 1, 0 );
      fd_instr_info_setup_instr_account( instr, seen, 1, 1, 1, 1, 0 );
      instr->acct_cnt     = 2;
      instr->stack_height = 1;
      rt->instr.stack_sz = 0;
      rt->instr.instructions_sysvar = 0UL;
      tx->details.compute_budget.heap_size     = 2UL*FD_VM_HEAP_DEFAULT;
      tx->details.compute_budget.compute_meter = 1000UL;
      if( flags&1U ) bank->f.features.direct_account_pointers_in_program_input = 0UL;
      if( flags&2U ) bank->f.features.pass_input_metadata_in_vm_r3_r5          = 0UL;
      fd_bpf_frames_t * saved = rt->bpf_frames;
      rt->bpf_frames = shared;
      fd_vm_call_set_mode( mode );
      fd_vm_call_stat_t before = fd_vm_call_stat;
      int err = fd_execute_instr( rt, bank, txn_in, tx, instr );
      fd_vm_call_set_mode( FD_VM_CALL_ON );
      rt->bpf_frames = saved;
      FD_TEST( fd_vm_call_stat.outer-before.outer==(ulong)( mode!=FD_VM_CALL_OFF ) );
      FD_TEST( fd_vm_call_stat.verified-before.verified==(ulong)( mode==FD_VM_CALL_VERIFY ) );
      FD_TEST( !rt->instr.stack_sz && err==( bad ? FD_EXECUTOR_INSTR_ERR_PROGRAM_ENVIRONMENT_SETUP_FAILURE : FD_EXECUTOR_INSTR_SUCCESS ) );
      if( bad ) FD_TEST( tx->details.compute_budget.compute_meter==1000UL-FD_VM_HEAP_COST );
      ulong h, c;
      witness_hash( rt, &h, &c );
      if( mode==FD_VM_CALL_OFF ) { log = h; called = c; left = tx->details.compute_budget.compute_meter; }
      FD_TEST( h==log && c==called && left==tx->details.compute_budget.compute_meter );
    }
  }
  free( mem );
  free( pool );
}

int
main( int argc, char ** argv ) {
  fd_svm_mini_limits_t limits[1];
  fd_svm_mini_limits_default( limits );
  g_print = fd_env_strip_cmdline_int  ( &argc, &argv, "--print", NULL, 0   );
  g_scale = fd_env_strip_cmdline_ulong( &argc, &argv, "--scale", NULL, 1UL );
  fd_svm_mini_t * mini = fd_svm_test_boot( &argc, &argv, limits );
  FD_TEST( !fd_vm_trjitt_init_from_env() );

  test_escalation_writable                    ( mini );
  test_signer_demotion                        ( mini );
  test_cpi_demotion_input_region_not_clobbered( mini );

  /* ===== Account translation ===== */
  test_missing_account                          ( mini );
  test_duplicate_accounts                       ( mini );
  test_indexed_accounts                        ( mini );
  test_first_account_info                      ( mini );
  test_executable_account                       ( mini );
  test_cpi_dup_writable_or_merge                ( mini );
  test_cpi_dup_signer_or_merge                  ( mini );
  test_empty_data_account                       ( mini );
  test_max_data_length                          ( mini );
  test_zero_account_cpi                         ( mini );
  test_zero_data_cpi                            ( mini );
  test_max_instruction_accounts_at_limit        ( mini );
  test_exceed_max_account_infos                 ( mini );
  test_account_infos_at_max_limit               ( mini );
  test_exceed_max_instruction_accounts          ( mini );
  test_carrier_overflow_max_instruction_accounts( mini );
  test_mixed_carrier                            ( mini );

  /* ===== Pointer equality checks ===== */
  test_bad_owner_addr                     ( mini );
  test_bad_lamports_addr                  ( mini );
  test_bad_data_addr                      ( mini );
  test_account_infos_array_in_input_region( mini );
  test_account_info_struct_in_input_region( mini );
  test_data_refcell_vec_in_input_region   ( mini );
  test_data_in_rodata                     ( mini );

  /* ===== lamports / owner / data update propagation ===== */
  test_length_grow_propagation                     ( mini );
  test_length_shrink_propagation                   ( mini );
  test_lamports_change                             ( mini );
  test_owner_change                                ( mini );
  test_region_size_update                          ( mini );
  test_region_size_shrink                          ( mini );
  test_region_size_unchanged_when_callee_no_modify ( mini );
  test_lamports_noop                               ( mini );
  test_owner_noop                                  ( mini );
  test_data_noop                                   ( mini );
  test_lamports_change_readonly                    ( mini );
  test_owner_change_readonly                       ( mini );
  test_owner_change_to_system_program              ( mini );
  test_lamports_uint64_max                         ( mini );
  test_lamports_drain_to_zero                      ( mini );
  test_multi_field_update_in_cpi                   ( mini );
  test_owner_change_last_ordering                  ( mini );
  test_executable_flag_immutable_via_cpi           ( mini );
  test_caller_view_propagated_via_update_callee_acc( mini );

  /* ===== Realloc / data growth ===== */
  test_realloc_cap_exact_boundary         ( mini );
  test_realloc_to_exact_cap               ( mini );
  test_realloc_cap_exceeded               ( mini );
  test_callee_modifies_outer_readonly     ( mini );
  test_empty_grown_to_nonzero             ( mini );
  test_already_at_max_grow_attempt        ( mini );
  test_callee_writes_within_data          ( mini );
  test_callee_writes_past_dlen            ( mini );
  test_growth_budget_exhausted            ( mini );
  test_multi_account_realloc_within_budget( mini );
  test_shrink_to_zero                     ( mini );
  test_shrink_below_orig_data_len         ( mini );
  test_shared_account_first_write         ( mini );
  test_callee_first_write_moves_data      ( mini );

  /* ===== Readonly account mutations ===== */
  test_callee_readonly_with_caller_changed_dlen ( mini );
  test_callee_readonly_with_caller_changed_owner( mini );

  /* ===== PDA signers ===== */
  test_pda_signer_valid                 ( mini );
  test_pda_signer_invalid_seeds         ( mini );
  test_pda_signer_multiple              ( mini );
  test_empty_signer_seeds               ( mini );
  test_too_many_signers                 ( mini );
  test_too_many_seeds_per_signer        ( mini );
  test_seed_too_long                    ( mini );

  /* ===== Borrow lifecycle ===== */
  test_entry_borrow_conflict                   ( mini );
  test_borrow_lifecycle                        ( mini );
  test_callee_borrow_modify_release_lifecycle  ( mini );
  test_caller_borrow_released_before_cpi       ( mini );
  test_sequential_cpis_re_borrow               ( mini );

  /* ===== Stack depth / sequential ===== */
  test_stack_depth_limit                  ( mini );
  test_trace_overflow_early               ( mini );
  test_sequential_cpis                    ( mini );
  test_sequential_cpis_state_visible      ( mini );
  test_sequential_cpis_modify_same_account( mini );

  /* ===== Error propagation / restricted programs ===== */
  test_callee_returns_error                ( mini );
  test_cpi_to_authorized_program_restricted( mini );
  test_callee_cu_exhaustion_during         ( mini );
  test_cpi_caller_input_bounds_after_shrink( mini );

  /* ===== Addresses known from serialization ===== */
  test_cpi_known_addresses( mini );
  test_cpi_plan( mini );
  test_call_outermost( mini );
  test_reentrancy( mini );
  test_call_deployed( mini );
  test_cpi_plan_length( mini );
  test_call_borrowed( mini );
  test_call_instructions_sysvar( mini );
  test_cpi_plan_lookup( mini );
  test_call_record_fault( mini );
  test_call_record_cpi( mini );
  test_call_input_modes( mini );

  fd_vm_call_stat_log();
  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( mini );
  return 0;
}
