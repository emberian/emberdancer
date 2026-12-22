/* bench_single_pool.c: 4,096-Transaction Single-Pool Hammer Benchmark &
   100% Consensus Parity Suite for Emberdancer.

   Evaluates 4,096 signed Solana transactions hammering ONE SINGLE hot pool
   or shared writable orderbook/multi-bin slab account inside a single
   unmodified 400 ms Solana mainnet block (40M writable-account CU cap /
   100M block CU cap), asserting 100.000% bit-exact final 2,048-byte LtHash,
   32-byte Alpenglow bank_hash, BlockEffects protobuf SHA-256, block_cost,
   and all 4,096 per-transaction statuses & compute units against Stock
   Firedancer across three workloads:

     H1 — Pure Single-Pool Sequential Hammer:
          4,096 succeeding constant-product AMM swaps on 1 shared 256 B pool,
          each invoking 2 real inner CPIs via sol_invoke_signed_rust:
            (1) canonical mainnet spl_token.so Transfer (tag 3, 165 B), and
            (2) canonical mainnet spl_token_2022.so TransferChecked (tag 12,
                278 B TransferFeeConfig 50 bps Mint + 182 B TransferFeeAmount
                + ImmutableOwner accounts) = 8,192 Token CPIs / block.

     H2 — Realistic Mainnet MEV Volatility Hammer:
          64 price-moving AMM swaps x 63 trailing failed-slippage MEV bots
          = 4,096 transactions hammering 1 shared 256 B pool (demonstrating
          Speculative Failed-Slippage / Revert Parallel Elision collapsing
          O(K) bot chains into parallel O(1) waves).

     H3 — Shared Multi-Bin / Orderbook Slab Hammer:
          4,096 transactions updating disjoint + 10% true overlapping 64 B
          bins/order-slots inside 1 shared 64 KiB (1,024 x 64 B) writable
          slab account + spl_token.so settlement CPI (demonstrating 64 B
          Sub-Account Cache-Line Read/Write MVCC parallel speedup and exact
          conflict-retry consensus parity).

     H4 — Shared-Vault Routes:
          1,024 transactions, each three top-level canonical spl_token.so
          Transfers (trader -> shared vault, shared vault -> trader, trader
          -> shared fee account) and a System transfer to a shared tip
          account.  One in 32 leaves 7 tokens of dust in the vault and
          the transaction after it draws on that dust.

     H5 — Mixed Block:
          60% H3 slab transactions and 40% swaps on per-trader private
          pools that conflict with nothing.  Measures what the conveyor
          costs when it takes a block that is only partly about its hot
          account (hot-share gate lowered to 50%) against the DAG
          executor it defers to by default. */

#define _GNU_SOURCE
#include "../../src/flamenco/runtime/fd_exec_conveyor.h"
#include "../../src/flamenco/runtime/fd_exec_opt_vault.h"
#include "../../src/flamenco/runtime/fd_exec_wave.h"
#include "../../src/flamenco/runtime/fd_accdb_svm.h"
#include "../../src/flamenco/runtime/fd_bank.h"
#include "../../src/flamenco/runtime/fd_cost_tracker.h"
#include "../../src/flamenco/runtime/fd_cost_tracker_store.h"
#include "../../src/flamenco/runtime/fd_executor.h"
#include "../../src/flamenco/runtime/fd_pubkey_utils.h"
#include "../../src/flamenco/runtime/fd_runtime.h"
#include "../../src/flamenco/runtime/fd_system_ids.h"
#include "../../src/flamenco/runtime/tests/fd_svm_mini.h"
#include "../../src/flamenco/runtime/tests/generated/block.pb.h"
#include "../../src/flamenco/accdb/fd_accdb.h"
#include "../../src/flamenco/features/fd_features.h"
#include "../../src/flamenco/log_collector/fd_log_collector.h"
#include "../../src/flamenco/vm/fd_vm_trjitt.h"
#include "../../src/flamenco/vm/syscall/fd_vm_syscall.h"
#include "../../src/ballet/base58/fd_base58.h"
#include "../../src/ballet/ed25519/fd_ed25519.h"
#include "../../src/ballet/elf/fd_elf64.h"
#include "../../src/ballet/lthash/fd_lthash.h"
#include "../../src/ballet/pb/fd_pb_gen.h"
#include "../../src/ballet/sbpf/fd_sbpf_instr.h"
#include "../../src/ballet/sbpf/fd_sbpf_loader.h"
#include "../../src/ballet/sbpf/fd_sbpf_opcodes.h"
#include "../../src/ballet/sha256/fd_sha256.h"
#include "../../src/ballet/sha512/fd_sha512.h"
#include "../../src/ballet/txn/fd_compact_u16.h"
#include "../../src/disco/fd_txn_p.h"

#include <errno.h>
#ifdef __linux__
#include <sched.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define BENCH_TX_CNT     (4096U)
#define BENCH_TRADER_CNT (256U)
#define BENCH_MAX_REPS   (15U)

/* ============================================================================
 * Dynamic sBPF v0 ELF Assembler (Self-Verified via fd_sbpf_program_load)
 * ============================================================================ */

#define MAX_ASM_INSNS  (1024U)
#define MAX_ASM_RELOCS (16U)

typedef struct {
  ulong insns[ MAX_ASM_INSNS ];
  ulong insn_cnt;
  uint  reloc_pc [ MAX_ASM_RELOCS ];
  uint  reloc_sym[ MAX_ASM_RELOCS ];
  uint  reloc_cnt;
} bench_asm_t;

static uint
basm_emit( bench_asm_t * a, uchar op, uchar dst, uchar src, short off, uint imm ) {
  FD_TEST( a->insn_cnt < MAX_ASM_INSNS );
  fd_sbpf_instr_t ins = {
    .opcode  = { .raw = op },
    .dst_reg = dst,
    .src_reg = src,
    .offset  = off,
    .imm     = imm,
  };
  uint pc = (uint)a->insn_cnt;
  a->insns[ a->insn_cnt++ ] = fd_sbpf_ulong( ins );
  return pc;
}

static void
basm_emit_lddw( bench_asm_t * a, uchar dst, ulong val64 ) {
  (void)basm_emit( a, FD_SBPF_OP_LDDW, dst, 0, 0, (uint)(val64 & 0xFFFFFFFFUL) );
  (void)basm_emit( a, 0U,              0,   0, 0, (uint)(val64 >> 32UL)        );
}

static void
basm_emit_cpi_rust( bench_asm_t * a ) {
  FD_TEST( a->reloc_cnt < MAX_ASM_RELOCS );
  uint pc = basm_emit( a, FD_SBPF_OP_CALL_IMM, 0, 0, 0, 0xFFFFFFFFU );
  a->reloc_pc [ a->reloc_cnt ] = pc;
  a->reloc_sym[ a->reloc_cnt ] = 1U; /* sol_invoke_signed_rust */
  a->reloc_cnt++;
}

static void
basm_patch_jmp( bench_asm_t * a, uint jmp_pc, uint target_pc ) {
  long rel = (long)target_pc - (long)jmp_pc - 1L;
  FD_TEST( rel >= -32768L && rel <= 32767L );
  fd_sbpf_instr_t ins = fd_sbpf_instr( a->insns[ jmp_pc ] );
  ins.offset = (short)rel;
  a->insns[ jmp_pc ] = fd_sbpf_ulong( ins );
}

static uchar *
build_verified_elf( bench_asm_t const * a,
                    ulong *             out_elf_sz ) {
  static char const shstrtab[] =
    "\0.text\0.rodata\0.dynamic\0.dynsym\0.dynstr\0.rel.dyn\0.shstrtab\0";
  static char const dynstr[] = "\0sol_invoke_signed_rust\0";

  ulong const ehdr_sz    = sizeof(fd_elf64_ehdr);
  ulong const phdr_off   = ehdr_sz;
  ulong const phdr_cnt   = 2UL;
  ulong const text_off   = fd_ulong_align_up( phdr_off + phdr_cnt * sizeof(fd_elf64_phdr), 8UL );
  ulong const text_sz    = a->insn_cnt * 8UL;
  ulong const ro_off     = fd_ulong_align_up( text_off + text_sz, 8UL );
  ulong const ro_sz      = 8UL;
  ulong const dyn_off    = fd_ulong_align_up( ro_off + ro_sz, 8UL );
  ulong const dyn_cnt    = 8UL;
  ulong const dyn_sz     = dyn_cnt * sizeof(fd_elf64_dyn);
  ulong const dynsym_off = fd_ulong_align_up( dyn_off + dyn_sz, 8UL );
  ulong const dynsym_cnt = 2UL;
  ulong const dynsym_sz  = dynsym_cnt * sizeof(fd_elf64_sym);
  ulong const dynstr_off = dynsym_off + dynsym_sz;
  ulong const dynstr_sz  = sizeof(dynstr);
  ulong const reldyn_off = fd_ulong_align_up( dynstr_off + dynstr_sz, 8UL );
  ulong const reldyn_sz  = (ulong)a->reloc_cnt * sizeof(fd_elf64_rel);
  ulong const load_end   = fd_ulong_align_up( reldyn_off + reldyn_sz, 8UL );
  ulong const shstr_off  = load_end;
  ulong const shdr_off   = fd_ulong_align_up( shstr_off + sizeof(shstrtab), 8UL );
  ulong const shdr_cnt   = 8UL;
  ulong const total_sz   = shdr_off + shdr_cnt * sizeof(fd_elf64_shdr);

  uchar * buf = (uchar *)calloc( 1UL, total_sz );
  FD_TEST( buf );

  fd_elf64_ehdr eh = {
    .e_ident     = { 0x7f, 'E', 'L', 'F', FD_ELF_CLASS_64, FD_ELF_DATA_LE, 1, FD_ELF_OSABI_NONE },
    .e_type      = FD_ELF_ET_DYN,
    .e_machine   = FD_ELF_EM_BPF,
    .e_version   = 1,
    .e_entry     = text_off,
    .e_phoff     = phdr_off,
    .e_shoff     = shdr_off,
    .e_flags     = 0U,
    .e_ehsize    = (ushort)sizeof(fd_elf64_ehdr),
    .e_phentsize = (ushort)sizeof(fd_elf64_phdr),
    .e_phnum     = (ushort)phdr_cnt,
    .e_shentsize = (ushort)sizeof(fd_elf64_shdr),
    .e_shnum     = (ushort)shdr_cnt,
    .e_shstrndx  = 7U,
  };
  memcpy( buf, &eh, sizeof(eh) );

  fd_elf64_phdr * ph = (fd_elf64_phdr *)(buf + phdr_off);
  ph[ 0 ] = (fd_elf64_phdr){ .p_type = FD_ELF_PT_LOAD,    .p_flags = 5U, .p_offset = 0UL,     .p_vaddr = 0UL,     .p_paddr = 0UL,     .p_filesz = load_end, .p_memsz = load_end, .p_align = 8UL };
  ph[ 1 ] = (fd_elf64_phdr){ .p_type = FD_ELF_PT_DYNAMIC, .p_flags = 4U, .p_offset = dyn_off, .p_vaddr = dyn_off, .p_paddr = dyn_off, .p_filesz = dyn_sz,   .p_memsz = dyn_sz,   .p_align = 8UL };

  memcpy( buf + text_off, a->insns, text_sz );

  fd_elf64_dyn * dyn = (fd_elf64_dyn *)(buf + dyn_off);
  ulong di = 0UL;
  if( a->reloc_cnt > 0U ) {
    dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = FD_ELF_DT_REL,   .d_un = { .d_ptr = reldyn_off } };
    dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = FD_ELF_DT_RELSZ, .d_un = { .d_val = reldyn_sz  } };
    dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = FD_ELF_DT_RELENT,.d_un = { .d_val = sizeof(fd_elf64_rel) } };
  }
  dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = FD_ELF_DT_SYMTAB, .d_un = { .d_ptr = dynsym_off } };
  dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = 11 /* DT_SYMENT */, .d_un = { .d_val = sizeof(fd_elf64_sym) } };
  dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = 5  /* DT_STRTAB */, .d_un = { .d_ptr = dynstr_off } };
  dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = 10 /* DT_STRSZ  */, .d_un = { .d_val = dynstr_sz  } };
  dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = FD_ELF_DT_NULL,   .d_un = { .d_val = 0UL        } };

  fd_elf64_sym * syms = (fd_elf64_sym *)(buf + dynsym_off);
  syms[ 1 ] = (fd_elf64_sym){ .st_name = 1U, .st_info = 0x10U };

  fd_elf64_rel * rels = (fd_elf64_rel *)(buf + reldyn_off);
  for( uint i = 0U; i < a->reloc_cnt; i++ ) {
    rels[ i ] = (fd_elf64_rel){
      .r_offset = text_off + (ulong)a->reloc_pc[ i ] * 8UL,
      .r_info   = ((ulong)a->reloc_sym[ i ] << 32UL) | (ulong)FD_ELF_R_BPF_64_32,
    };
  }

  memcpy( buf + dynstr_off, dynstr,   dynstr_sz );
  memcpy( buf + shstr_off,  shstrtab, sizeof(shstrtab) );

  fd_elf64_shdr * sh = (fd_elf64_shdr *)(buf + shdr_off);
  sh[ 1 ] = (fd_elf64_shdr){ .sh_name= 1U, .sh_type=FD_ELF_SHT_PROGBITS, .sh_flags=0x6UL, .sh_addr=text_off,   .sh_offset=text_off,   .sh_size=text_sz,          .sh_addralign=8UL };
  sh[ 2 ] = (fd_elf64_shdr){ .sh_name= 7U, .sh_type=FD_ELF_SHT_PROGBITS, .sh_flags=0x2UL, .sh_addr=ro_off,     .sh_offset=ro_off,     .sh_size=ro_sz,            .sh_addralign=8UL };
  sh[ 3 ] = (fd_elf64_shdr){ .sh_name=15U, .sh_type=FD_ELF_SHT_DYNAMIC,  .sh_flags=0x2UL, .sh_addr=dyn_off,    .sh_offset=dyn_off,    .sh_size=dyn_sz,           .sh_link=5U, .sh_addralign=8UL, .sh_entsize=sizeof(fd_elf64_dyn) };
  sh[ 4 ] = (fd_elf64_shdr){ .sh_name=24U, .sh_type=FD_ELF_SHT_DYNSYM,   .sh_flags=0x2UL, .sh_addr=dynsym_off, .sh_offset=dynsym_off, .sh_size=dynsym_sz,        .sh_link=5U, .sh_addralign=8UL, .sh_entsize=sizeof(fd_elf64_sym) };
  sh[ 5 ] = (fd_elf64_shdr){ .sh_name=32U, .sh_type=FD_ELF_SHT_STRTAB,   .sh_flags=0x2UL, .sh_addr=dynstr_off, .sh_offset=dynstr_off, .sh_size=dynstr_sz,        .sh_addralign=1UL };
  sh[ 6 ] = (fd_elf64_shdr){ .sh_name=40U, .sh_type=FD_ELF_SHT_REL,      .sh_flags=0x2UL, .sh_addr=reldyn_off, .sh_offset=reldyn_off, .sh_size=reldyn_sz,        .sh_link=4U, .sh_addralign=8UL, .sh_entsize=sizeof(fd_elf64_rel) };
  sh[ 7 ] = (fd_elf64_shdr){ .sh_name=49U, .sh_type=FD_ELF_SHT_STRTAB,   .sh_flags=0x0UL, .sh_addr=0UL,        .sh_offset=shstr_off,  .sh_size=sizeof(shstrtab), .sh_addralign=1UL };

  /* Self-verify with Firedancer's real sBPF ELF loader */
  fd_sbpf_elf_info_t info;
  fd_sbpf_loader_config_t lcfg = { .elf_deploy_checks = 1, .sbpf_min_version = FD_SBPF_V0, .sbpf_max_version = FD_SBPF_V3 };
  FD_TEST( fd_sbpf_elf_peek( &info, buf, total_sz, &lcfg ) == FD_SBPF_ELF_SUCCESS );
  ulong const palign = fd_sbpf_program_align();
  ulong const pfoot  = fd_ulong_align_up( fd_sbpf_program_footprint( &info ), palign );
  ulong const robuf  = fd_ulong_align_up( fd_ulong_max( (ulong)info.load_buf_sz, total_sz ) + 4096UL, 64UL );
  void * pmem  = aligned_alloc( palign, pfoot );
  void * romem = aligned_alloc( 64UL,   robuf );
  void * sc    = aligned_alloc( 64UL,   robuf );
  FD_TEST( pmem && romem && sc );
  fd_sbpf_program_t * prog = fd_sbpf_program_new( pmem, &info, romem );
  FD_TEST( fd_sbpf_program_load( prog, buf, total_sz, FD_SBPF_SYSCALL_ALL, &lcfg, sc, robuf ) == FD_SBPF_ELF_SUCCESS );
  free( sc );
  free( romem );
  free( pmem );

  *out_elf_sz = total_sz;
  return buf;
}

/* Helper to emit Rust AccountInfo[acct_cnt] walk at heap r9 = 0x300000000:
     0x000: AccountInfo[10] (480B)
     0x200: lamports_box[10] (320B)
     0x380: data_box[10] (400B)
     0x580: hdr_vaddr[10] (80B)
   Leaves r6 = instr_data pointer (r1_after_accts + 8), r9 = 0x300000000. */
static void
emit_rust_acct_infos_walk( bench_asm_t * a, uint n_accts ) {
  basm_emit( a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  basm_emit( a, FD_SBPF_OP_ADD64_IMM, 6, 0, 0, 8U );
  basm_emit_lddw( a, 9, 0x300000000UL );
  basm_emit( a, FD_SBPF_OP_MOV64_IMM, 7, 0, 0, 0U );

  uint top = (uint)a->insn_cnt;
  basm_emit( a, FD_SBPF_OP_MOV64_REG, 2, 7, 0, 0 );
  basm_emit( a, FD_SBPF_OP_LSH64_IMM, 2, 0, 0, 3U );
  basm_emit( a, FD_SBPF_OP_ADD64_REG, 2, 9, 0, 0 );
  basm_emit( a, FD_SBPF_OP_STXDW,     2, 6, 0x580, 0 );

  basm_emit( a, FD_SBPF_OP_LDXDW,     8, 6, 80, 0 );

  basm_emit( a, FD_SBPF_OP_MOV64_REG, 3, 7, 0, 0 );
  basm_emit( a, FD_SBPF_OP_LSH64_IMM, 3, 0, 0, 5U );
  basm_emit( a, FD_SBPF_OP_ADD64_REG, 3, 9, 0, 0 );
  basm_emit( a, FD_SBPF_OP_ADD64_IMM, 3, 0, 0, 0x200U );
  basm_emit( a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 1U );
  basm_emit( a, FD_SBPF_OP_STXDW,     3, 0, 0,  0 );
  basm_emit( a, FD_SBPF_OP_STXDW,     3, 0, 8,  0 );
  basm_emit( a, FD_SBPF_OP_MOV64_REG, 0, 6, 0,  0 );
  basm_emit( a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0,  72U );
  basm_emit( a, FD_SBPF_OP_STXDW,     3, 0, 24, 0 );

  basm_emit( a, FD_SBPF_OP_MOV64_REG, 4, 7, 0, 0 );
  basm_emit( a, FD_SBPF_OP_MUL64_IMM, 4, 0, 0, 40U );
  basm_emit( a, FD_SBPF_OP_ADD64_REG, 4, 9, 0, 0 );
  basm_emit( a, FD_SBPF_OP_ADD64_IMM, 4, 0, 0, 0x380U );
  basm_emit( a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 1U );
  basm_emit( a, FD_SBPF_OP_STXDW,     4, 0, 0,  0 );
  basm_emit( a, FD_SBPF_OP_STXDW,     4, 0, 8,  0 );
  basm_emit( a, FD_SBPF_OP_MOV64_REG, 0, 6, 0,  0 );
  basm_emit( a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0,  88U );
  basm_emit( a, FD_SBPF_OP_STXDW,     4, 0, 24, 0 );
  basm_emit( a, FD_SBPF_OP_STXDW,     4, 8, 32, 0 );

  basm_emit( a, FD_SBPF_OP_MOV64_REG, 5, 7, 0, 0 );
  basm_emit( a, FD_SBPF_OP_MUL64_IMM, 5, 0, 0, 48U );
  basm_emit( a, FD_SBPF_OP_ADD64_REG, 5, 9, 0, 0 );
  basm_emit( a, FD_SBPF_OP_MOV64_REG, 0, 6, 0, 0 );
  basm_emit( a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 8U );
  basm_emit( a, FD_SBPF_OP_STXDW,     5, 0, 0,  0 );
  basm_emit( a, FD_SBPF_OP_STXDW,     5, 3, 8,  0 );
  basm_emit( a, FD_SBPF_OP_STXDW,     5, 4, 16, 0 );
  basm_emit( a, FD_SBPF_OP_MOV64_REG, 0, 6, 0,  0 );
  basm_emit( a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0,  40U );
  basm_emit( a, FD_SBPF_OP_STXDW,     5, 0, 24, 0 );
  basm_emit( a, FD_SBPF_OP_LDXB,      0, 6, 1,  0 );
  basm_emit( a, FD_SBPF_OP_STXB,      5, 0, 40, 0 );
  basm_emit( a, FD_SBPF_OP_LDXB,      0, 6, 2,  0 );
  basm_emit( a, FD_SBPF_OP_STXB,      5, 0, 41, 0 );
  basm_emit( a, FD_SBPF_OP_LDXB,      0, 6, 3,  0 );
  basm_emit( a, FD_SBPF_OP_STXB,      5, 0, 42, 0 );

  basm_emit( a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 7U );
  basm_emit( a, FD_SBPF_OP_AND64_IMM, 8, 0, 0, (uint)-8 );
  basm_emit( a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 10336U );
  basm_emit( a, FD_SBPF_OP_ADD64_REG, 6, 8, 0, 0 );

  basm_emit( a, FD_SBPF_OP_ADD64_IMM, 7, 0, 0, 1U );
  uint jb = basm_emit( a, FD_SBPF_OP_JLT_IMM, 7, 0, 0, n_accts );
  basm_patch_jmp( a, jb, top );

  basm_emit( a, FD_SBPF_OP_ADD64_IMM, 6, 0, 0, 8U ); /* r6 = instr_data */
}

/* Contract 1 (H1 & H2): SinglePoolAmmSwap (10 accounts) */
static uchar *
build_single_pool_amm_elf( ulong * out_sz ) {
  bench_asm_t a;
  memset( &a, 0, sizeof(a) );

  emit_rust_acct_infos_walk( &a, 10U );

  /* r8 = pool_state data = *(u64*)(r9 + 0x588) + 88 */
  basm_emit( &a, FD_SBPF_OP_LDXDW,     8, 9, 0x588, 0 );
  basm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 88U );

  /* Constant-product pricing loop (`u32 iters` at [r6 + 24]) */
  basm_emit( &a, FD_SBPF_OP_LDXW,      7, 6, 24, 0 );
  basm_emit( &a, FD_SBPF_OP_LDXDW,     2, 8, 0,  0 ); /* reserve_x */
  basm_emit( &a, FD_SBPF_OP_LDXDW,     3, 8, 8,  0 ); /* reserve_y */
  basm_emit( &a, FD_SBPF_OP_LDXDW,     4, 6, 0,  0 ); /* amount_in */
  basm_emit( &a, FD_SBPF_OP_OR64_IMM,  2, 0, 0,  0x100001U );
  basm_emit( &a, FD_SBPF_OP_OR64_IMM,  3, 0, 0,  0x200003U );

  uint done_pricing = basm_emit( &a, FD_SBPF_OP_JEQ_IMM, 7, 0, 0, 0U );
  uint pricing_top  = (uint)a.insn_cnt;
  basm_emit( &a, FD_SBPF_OP_MOV64_REG, 5, 2, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_MUL64_REG, 5, 3, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_ADD64_REG, 2, 4, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_OR64_IMM,  2, 0, 0, 1U );
  basm_emit( &a, FD_SBPF_OP_DIV64_REG, 5, 2, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_XOR64_REG, 3, 5, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_OR64_IMM,  3, 0, 0, 3U );
  basm_emit( &a, FD_SBPF_OP_SUB64_IMM, 7, 0, 0, 1U );
  uint jb = basm_emit( &a, FD_SBPF_OP_JNE_IMM, 7, 0, 0, 0U );
  basm_patch_jmp( &a, jb, pricing_top );
  basm_patch_jmp( &a, done_pricing, (uint)a.insn_cnt );

  /* Slippage check: cur_rate = *(u64*)(r8 + 16), min_rate = *(u64*)(r6 + 8) */
  basm_emit( &a, FD_SBPF_OP_LDXDW, 4, 8, 16, 0 );
  basm_emit( &a, FD_SBPF_OP_LDXDW, 5, 6, 8,  0 );
  uint slip_ok = basm_emit( &a, FD_SBPF_OP_JGE_REG, 4, 5, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0x1771U ); /* Custom(6001) SlippageExceeded */
  basm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );

  basm_patch_jmp( &a, slip_ok, (uint)a.insn_cnt );

  /* Commit updated reserves, cur_rate -= rate_drop, swap_seq++ into pool_state */
  basm_emit( &a, FD_SBPF_OP_STXDW,     8, 2, 0,  0 );
  basm_emit( &a, FD_SBPF_OP_STXDW,     8, 3, 8,  0 );
  basm_emit( &a, FD_SBPF_OP_LDXDW,     0, 6, 16, 0 ); /* rate_drop */
  basm_emit( &a, FD_SBPF_OP_SUB64_REG, 4, 0, 0,  0 );
  basm_emit( &a, FD_SBPF_OP_STXDW,     8, 4, 16, 0 );
  basm_emit( &a, FD_SBPF_OP_LDXDW,     0, 8, 24, 0 );
  basm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0,  1U );
  basm_emit( &a, FD_SBPF_OP_STXDW,     8, 0, 24, 0 );

  /* ---- CPI #1: canonical spl_token.so Transfer (tag=3, 9B) ----
     Metas: [spl_src=2(wr), spl_dst=3(wr), trader=0(ro,sig)] -> prog=7 */
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 3U );
  basm_emit( &a, FD_SBPF_OP_STXB,      9, 0, 0x780, 0 );
  basm_emit( &a, FD_SBPF_OP_LDXDW,     0, 6, 0, 0 ); /* amount_in */
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x781, 0 );

  uint const cpi1_accts[ 3 ] = { 2U, 3U, 0U };
  uchar const cpi1_sig [ 3 ] = { 0U, 0U, 1U };
  uchar const cpi1_wr  [ 3 ] = { 1U, 1U, 0U };
  for( uint m = 0U; m < 3U; m++ ) {
    short hslot = (short)(0x580 + cpi1_accts[ m ] * 8U);
    short moff  = (short)(0x680 + m * 34U);
    basm_emit( &a, FD_SBPF_OP_LDXDW, 3, 9, hslot, 0 );
    for( short kw = 0; kw < 32; kw = (short)(kw + 8) ) {
      basm_emit( &a, FD_SBPF_OP_LDXDW, 0, 3, (short)(8 + kw),        0 );
      basm_emit( &a, FD_SBPF_OP_STXDW, 9, 0, (short)(moff + kw),     0 );
    }
    basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, cpi1_sig[ m ] );
    basm_emit( &a, FD_SBPF_OP_STXB,      9, 0, (short)(moff + 32), 0 );
    basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, cpi1_wr[ m ] );
    basm_emit( &a, FD_SBPF_OP_STXB,      9, 0, (short)(moff + 33), 0 );
  }
  basm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 9, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 0x680U );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x600, 0 );
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 3U );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x608, 0 );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x610, 0 );
  basm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 9, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 0x780U );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x618, 0 );
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 9U );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x620, 0 );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x628, 0 );
  basm_emit( &a, FD_SBPF_OP_LDXDW,     3, 9, 0x5B8, 0 ); /* hdr[7] = spl_token_prog */
  for( short kw = 0; kw < 32; kw = (short)(kw + 8) ) {
    basm_emit( &a, FD_SBPF_OP_LDXDW, 0, 3, (short)(8 + kw),     0 );
    basm_emit( &a, FD_SBPF_OP_STXDW, 9, 0, (short)(0x630 + kw), 0 );
  }
  basm_emit( &a, FD_SBPF_OP_MOV64_REG, 1, 9, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 0x600U );
  basm_emit( &a, FD_SBPF_OP_MOV64_REG, 2, 9, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 4U ); /* AccountInfo[0..3] */
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 4, 0, 0, 0U );
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 5, 0, 0, 0U );
  basm_emit_cpi_rust( &a );
  uint cpi1_fail = basm_emit( &a, FD_SBPF_OP_JNE_IMM, 0, 0, 0, 0U );

  /* ---- CPI #2: canonical spl_token_2022.so TransferChecked (tag=12, 10B) ----
     Metas: [t22_src=4(wr), t22_mint=5(ro), t22_dst=6(wr), trader=0(ro,sig)] -> prog=8 */
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 12U );
  basm_emit( &a, FD_SBPF_OP_STXB,      9, 0, 0x780, 0 );
  basm_emit( &a, FD_SBPF_OP_LDXDW,     0, 6, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x781, 0 );
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 6U );
  basm_emit( &a, FD_SBPF_OP_STXB,      9, 0, 0x789, 0 );

  uint const cpi2_accts[ 4 ] = { 4U, 5U, 6U, 0U };
  uchar const cpi2_sig [ 4 ] = { 0U, 0U, 0U, 1U };
  uchar const cpi2_wr  [ 4 ] = { 1U, 0U, 1U, 0U };
  for( uint m = 0U; m < 4U; m++ ) {
    short hslot = (short)(0x580 + cpi2_accts[ m ] * 8U);
    short moff  = (short)(0x680 + m * 34U);
    basm_emit( &a, FD_SBPF_OP_LDXDW, 3, 9, hslot, 0 );
    for( short kw = 0; kw < 32; kw = (short)(kw + 8) ) {
      basm_emit( &a, FD_SBPF_OP_LDXDW, 0, 3, (short)(8 + kw),        0 );
      basm_emit( &a, FD_SBPF_OP_STXDW, 9, 0, (short)(moff + kw),     0 );
    }
    basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, cpi2_sig[ m ] );
    basm_emit( &a, FD_SBPF_OP_STXB,      9, 0, (short)(moff + 32), 0 );
    basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, cpi2_wr[ m ] );
    basm_emit( &a, FD_SBPF_OP_STXB,      9, 0, (short)(moff + 33), 0 );
  }
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 4U );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x608, 0 );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x610, 0 );
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 10U );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x620, 0 );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x628, 0 );
  basm_emit( &a, FD_SBPF_OP_LDXDW,     3, 9, 0x5C0, 0 ); /* hdr[8] = token_2022_prog */
  for( short kw = 0; kw < 32; kw = (short)(kw + 8) ) {
    basm_emit( &a, FD_SBPF_OP_LDXDW, 0, 3, (short)(8 + kw),     0 );
    basm_emit( &a, FD_SBPF_OP_STXDW, 9, 0, (short)(0x630 + kw), 0 );
  }
  basm_emit( &a, FD_SBPF_OP_MOV64_REG, 1, 9, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 0x600U );
  basm_emit( &a, FD_SBPF_OP_MOV64_REG, 2, 9, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 7U ); /* AccountInfo[0..6] */
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 4, 0, 0, 0U );
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 5, 0, 0, 0U );
  basm_emit_cpi_rust( &a );

  basm_patch_jmp( &a, cpi1_fail, (uint)a.insn_cnt );
  basm_emit( &a, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );

  return build_verified_elf( &a, out_sz );
}

/* Contract 2 (H3): MultiBinOrderbookSlab (6 accounts, 64 KiB = 1,024 x 64B bins) */
static uchar *
build_multibin_slab_elf( ulong * out_sz ) {
  bench_asm_t a;
  memset( &a, 0, sizeof(a) );

  emit_rust_acct_infos_walk( &a, 6U );

  /* r8 = slab_data + ((u64)bin_idx << 6) (strictly touches ONLY bin_idx's 64B cache line!) */
  basm_emit( &a, FD_SBPF_OP_LDXDW,     8, 9, 0x588, 0 ); /* hdr[1] = 64 KiB slab */
  basm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 88U );
  basm_emit( &a, FD_SBPF_OP_LDXW,      2, 6, 0, 0 );     /* bin_idx (0..1023) */
  basm_emit( &a, FD_SBPF_OP_AND64_IMM, 2, 0, 0, 1023U );
  basm_emit( &a, FD_SBPF_OP_LSH64_IMM, 2, 0, 0, 6U );
  basm_emit( &a, FD_SBPF_OP_ADD64_REG, 8, 2, 0, 0 );     /* r8 = bin_ptr */

  basm_emit( &a, FD_SBPF_OP_LDXW,      7, 6, 4,  0 );    /* match_iters */
  basm_emit( &a, FD_SBPF_OP_LDXDW,     4, 6, 8,  0 );    /* order_qty */
  basm_emit( &a, FD_SBPF_OP_LDXDW,     2, 8, 0,  0 );    /* bin_liq_x */
  basm_emit( &a, FD_SBPF_OP_LDXDW,     3, 8, 8,  0 );    /* bin_liq_y */
  basm_emit( &a, FD_SBPF_OP_OR64_IMM,  2, 0, 0,  0x40001U );
  basm_emit( &a, FD_SBPF_OP_OR64_IMM,  3, 0, 0,  0x80003U );

  uint done_match = basm_emit( &a, FD_SBPF_OP_JEQ_IMM, 7, 0, 0, 0U );
  uint match_top  = (uint)a.insn_cnt;
  basm_emit( &a, FD_SBPF_OP_MOV64_REG, 5, 2, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_MUL64_REG, 5, 3, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_ADD64_REG, 2, 4, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_OR64_IMM,  2, 0, 0, 1U );
  basm_emit( &a, FD_SBPF_OP_DIV64_REG, 5, 2, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_XOR64_REG, 3, 5, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_OR64_IMM,  3, 0, 0, 3U );
  basm_emit( &a, FD_SBPF_OP_SUB64_IMM, 7, 0, 0, 1U );
  uint jb = basm_emit( &a, FD_SBPF_OP_JNE_IMM, 7, 0, 0, 0U );
  basm_patch_jmp( &a, jb, match_top );
  basm_patch_jmp( &a, done_match, (uint)a.insn_cnt );

  /* Read old fill_cnt from [r8 + 24], compute settle_amt = order_qty + (old_fill_cnt & 0xFF) */
  basm_emit( &a, FD_SBPF_OP_LDXDW,     5, 8, 24, 0 );
  basm_emit( &a, FD_SBPF_OP_MOV64_REG, 7, 5, 0,  0 );
  basm_emit( &a, FD_SBPF_OP_AND64_IMM, 7, 0, 0,  0xFFU );
  basm_emit( &a, FD_SBPF_OP_ADD64_REG, 7, 4, 0,  0 ); /* r7 = settle_amt */

  basm_emit( &a, FD_SBPF_OP_STXDW,     8, 2, 0,  0 );
  basm_emit( &a, FD_SBPF_OP_STXDW,     8, 3, 8,  0 );
  basm_emit( &a, FD_SBPF_OP_LDXDW,     0, 8, 16, 0 );
  basm_emit( &a, FD_SBPF_OP_ADD64_REG, 0, 7, 0,  0 );
  basm_emit( &a, FD_SBPF_OP_STXDW,     8, 0, 16, 0 ); /* fee_accum += settle_amt */
  basm_emit( &a, FD_SBPF_OP_ADD64_IMM, 5, 0, 0,  1U );
  basm_emit( &a, FD_SBPF_OP_STXDW,     8, 5, 24, 0 ); /* fill_cnt++ */

  /* Settlement CPI: canonical spl_token.so Transfer(settle_amt) [2(wr), 3(wr), 0(ro,sig)] -> prog=4 */
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 3U );
  basm_emit( &a, FD_SBPF_OP_STXB,      9, 0, 0x780, 0 );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 7, 0x781, 0 );

  uint const cpi_accts[ 3 ] = { 2U, 3U, 0U };
  uchar const cpi_sig [ 3 ] = { 0U, 0U, 1U };
  uchar const cpi_wr  [ 3 ] = { 1U, 1U, 0U };
  for( uint m = 0U; m < 3U; m++ ) {
    short hslot = (short)(0x580 + cpi_accts[ m ] * 8U);
    short moff  = (short)(0x680 + m * 34U);
    basm_emit( &a, FD_SBPF_OP_LDXDW, 3, 9, hslot, 0 );
    for( short kw = 0; kw < 32; kw = (short)(kw + 8) ) {
      basm_emit( &a, FD_SBPF_OP_LDXDW, 0, 3, (short)(8 + kw),    0 );
      basm_emit( &a, FD_SBPF_OP_STXDW, 9, 0, (short)(moff + kw), 0 );
    }
    basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, cpi_sig[ m ] );
    basm_emit( &a, FD_SBPF_OP_STXB,      9, 0, (short)(moff + 32), 0 );
    basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, cpi_wr[ m ] );
    basm_emit( &a, FD_SBPF_OP_STXB,      9, 0, (short)(moff + 33), 0 );
  }
  basm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 9, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 0x680U );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x600, 0 );
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 3U );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x608, 0 );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x610, 0 );
  basm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 9, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 0x780U );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x618, 0 );
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 9U );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x620, 0 );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0,     0 ); /* harmless, overwritten next */
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x628, 0 );
  basm_emit( &a, FD_SBPF_OP_LDXDW,     3, 9, 0x5A0, 0 ); /* hdr[4] = spl_token_prog */
  for( short kw = 0; kw < 32; kw = (short)(kw + 8) ) {
    basm_emit( &a, FD_SBPF_OP_LDXDW, 0, 3, (short)(8 + kw),     0 );
    basm_emit( &a, FD_SBPF_OP_STXDW, 9, 0, (short)(0x630 + kw), 0 );
  }
  /* Note: STXDW [r9+0] above touched byte 0 of AccountInfo[0]! Restore pubkey_addr = hdr[0] + 8! */
  basm_emit( &a, FD_SBPF_OP_LDXDW,     3, 9, 0x580, 0 );
  basm_emit( &a, FD_SBPF_OP_ADD64_IMM, 3, 0, 0, 8U );
  basm_emit( &a, FD_SBPF_OP_STXDW,     9, 3, 0, 0 );

  basm_emit( &a, FD_SBPF_OP_MOV64_REG, 1, 9, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 0x600U );
  basm_emit( &a, FD_SBPF_OP_MOV64_REG, 2, 9, 0, 0 );
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 4U ); /* AccountInfo[0..3] */
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 4, 0, 0, 0U );
  basm_emit( &a, FD_SBPF_OP_MOV64_IMM, 5, 0, 0, 0U );
  basm_emit_cpi_rust( &a );
  basm_emit( &a, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );

  return build_verified_elf( &a, out_sz );
}

/* ============================================================================
 * Account & Transaction Builders
 * ============================================================================ */

typedef struct {
  uchar       priv[ 32 ];
  fd_pubkey_t pub;
} bkp_t;

static void
derive_bkp( bkp_t * out, char const * dom, uint idx, fd_sha512_t * sha ) {
  uchar buf[ 64 ] = {0};
  snprintf( (char *)buf, sizeof(buf), "emberdancer-single-pool-%s-%u", dom, idx );
  fd_sha256_hash( buf, strlen( (char const *)buf ), out->priv );
  fd_ed25519_public_from_private( out->pub.uc, out->priv, sha );
}

static uchar *
read_file_bytes( char const * path, ulong * out_sz ) {
  FILE * f = fopen( path, "rb" );
  if( !f ) { fprintf( stderr, "error: cannot open '%s': %s\n", path, strerror(errno) ); exit(1); }
  FD_TEST( fseek( f, 0L, SEEK_END ) == 0 );
  long sz = ftell( f );
  FD_TEST( sz > 0L && fseek( f, 0L, SEEK_SET ) == 0 );
  uchar * b = (uchar *)malloc( (size_t)sz );
  FD_TEST( b && fread( b, 1UL, (size_t)sz, f ) == (size_t)sz );
  fclose( f );
  *out_sz = (ulong)sz;
  return b;
}

static inline double
now_ms( void ) {
  struct timespec ts;
  clock_gettime( CLOCK_MONOTONIC, &ts );
  return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

static void
init_spl_mint_82( uchar out[ 82 ], fd_pubkey_t const * auth ) {
  memset( out, 0, 82UL );
  uint  copt_some = 1U;
  ulong supply    = 1000000000000000UL;
  memcpy( out +  0, &copt_some, 4UL  );
  memcpy( out +  4, auth->uc,   32UL );
  memcpy( out + 36, &supply,    8UL  );
  out[ 44 ] = 6U;
  out[ 45 ] = 1U;
}

static void
init_spl_acct_165( uchar out[ 165 ], fd_pubkey_t const * mint, fd_pubkey_t const * owner, ulong amt ) {
  memset( out, 0, 165UL );
  memcpy( out +  0, mint->uc,  32UL );
  memcpy( out + 32, owner->uc, 32UL );
  memcpy( out + 64, &amt,      8UL  );
  out[ 108 ] = 1U;
}

static void
init_t22_mint_278( uchar out[ 278 ], fd_pubkey_t const * auth ) {
  memset( out, 0, 278UL );
  uint  copt_some = 1U;
  ulong supply    = 1000000000000000UL;
  memcpy( out +  0, &copt_some, 4UL  );
  memcpy( out +  4, auth->uc,   32UL );
  memcpy( out + 36, &supply,    8UL  );
  out[ 44 ]  = 6U;
  out[ 45 ]  = 1U;
  out[ 165 ] = 1U;
  ushort ext_tag = 1U, ext_len = 108U;
  memcpy( out + 166, &ext_tag, 2UL );
  memcpy( out + 168, &ext_len, 2UL );
  ulong  ep0 = 0UL, max_fee = 1000000000UL;
  ushort bps = 50U; /* 0.50% transfer fee */
  memcpy( out + 242, &ep0,     8UL );
  memcpy( out + 250, &max_fee, 8UL );
  memcpy( out + 258, &bps,     2UL );
  memcpy( out + 260, &ep0,     8UL );
  memcpy( out + 268, &max_fee, 8UL );
  memcpy( out + 276, &bps,     2UL );
}

static void
init_t22_acct_182( uchar out[ 182 ], fd_pubkey_t const * mint, fd_pubkey_t const * owner, ulong amt ) {
  memset( out, 0, 182UL );
  memcpy( out +  0, mint->uc,  32UL );
  memcpy( out + 32, owner->uc, 32UL );
  memcpy( out + 64, &amt,      8UL  );
  out[ 108 ] = 1U;
  out[ 165 ] = 2U;
  ushort t_fee = 2U, l_fee = 8U, t_imm = 7U, l_imm = 0U;
  memcpy( out + 166, &t_fee, 2UL );
  memcpy( out + 168, &l_fee, 2UL );
  memcpy( out + 178, &t_imm, 2UL );
  memcpy( out + 180, &l_imm, 2UL );
}

static void
deploy_loader_v3( fd_accdb_t *        accdb,
                  fd_bank_t *         bank,
                  fd_pubkey_t const * prog_id,
                  uchar const *       elf,
                  ulong               elf_sz ) {
  fd_pubkey_t pd_id;
  uchar const * seeds[ 1 ] = { prog_id->uc };
  ulong         seed_sz    = 32UL;
  uchar         bump       = 0U;
  uint          cerr       = 0U;
  FD_TEST( fd_pubkey_find_program_address(
      &fd_solana_bpf_loader_upgradeable_program_id, 1UL, seeds, &seed_sz,
      &pd_id, &bump, &cerr ) == 0 );

  uchar pbytes[ 36 ] = {0};
  uint const d_prog = 2U;
  memcpy( pbytes + 0, &d_prog,  4UL  );
  memcpy( pbytes + 4, pd_id.uc, 32UL );
  fd_accdb_svm_write( bank, accdb, NULL, prog_id, &fd_solana_bpf_loader_upgradeable_program_id,
                      pbytes, sizeof(pbytes), 50000000UL, 1, 1 );

  ulong pd_tot = 45UL + elf_sz;
  uchar * pbuf = (uchar *)calloc( 1UL, pd_tot );
  FD_TEST( pbuf );
  uint  const d_pd  = 3U;
  ulong const dslot = 1UL;
  memcpy( pbuf + 0, &d_pd,  4UL );
  memcpy( pbuf + 4, &dslot, 8UL );
  memcpy( pbuf + 45, elf,   elf_sz );
  fd_accdb_svm_write( bank, accdb, NULL, &pd_id, &fd_solana_bpf_loader_upgradeable_program_id,
                      pbuf, pd_tot, 50000000000UL, 0, 1 );
  free( pbuf );
}

static void
sign_2ix_tx( fd_txn_p_t *        out_tx,
             bkp_t const *       payer,
             uint                num_ro_unsigned,
             uint                key_cnt,
             fd_pubkey_t const * keys,
             fd_hash_t const *   bh,
             uint                cb_prog_idx,
             uint                cu_limit,
             uint                main_prog_idx,
             uint                acct_cnt,
             uchar const *       acct_idxs,
             uchar const *       ix_data,
             ushort              ix_data_sz,
             fd_sha512_t *       sha ) {
  uchar cb_data[ 5 ];
  cb_data[ 0 ] = 2U; /* SetComputeUnitLimit */
  memcpy( cb_data + 1, &cu_limit, 4UL );

  uchar msg[ 1232 ];
  ulong moff = 0UL;
  msg[ moff++ ] = 1U;
  msg[ moff++ ] = 0U;
  msg[ moff++ ] = (uchar)num_ro_unsigned;
  moff += (ulong)fd_cu16_enc( (ushort)key_cnt, msg + moff );
  for( uint i = 0U; i < key_cnt; i++ ) {
    memcpy( msg + moff, keys[ i ].uc, 32UL );
    moff += 32UL;
  }
  memcpy( msg + moff, bh->uc, 32UL );
  moff += 32UL;
  moff += (ulong)fd_cu16_enc( 2U, msg + moff ); /* 2 instructions */

  /* ix 0: ComputeBudget::SetComputeUnitLimit */
  msg[ moff++ ] = (uchar)cb_prog_idx;
  moff += (ulong)fd_cu16_enc( 0U, msg + moff );
  moff += (ulong)fd_cu16_enc( 5U, msg + moff );
  memcpy( msg + moff, cb_data, 5UL );
  moff += 5UL;

  /* ix 1: Main AMM / Slab instruction */
  msg[ moff++ ] = (uchar)main_prog_idx;
  moff += (ulong)fd_cu16_enc( (ushort)acct_cnt, msg + moff );
  for( uint j = 0U; j < acct_cnt; j++ ) msg[ moff++ ] = acct_idxs[ j ];
  moff += (ulong)fd_cu16_enc( ix_data_sz, msg + moff );
  memcpy( msg + moff, ix_data, ix_data_sz );
  moff += ix_data_sz;

  uchar sig[ 64 ];
  fd_ed25519_sign( sig, msg, moff, payer->pub.uc, payer->priv, sha );

  ulong woff = 0UL;
  woff += (ulong)fd_cu16_enc( 1U, out_tx->payload + woff );
  memcpy( out_tx->payload + woff, sig, 64UL );
  woff += 64UL;
  memcpy( out_tx->payload + woff, msg, moff );
  woff += moff;
  out_tx->payload_sz = (ushort)woff;
  FD_TEST( fd_txn_parse( out_tx->payload, woff, TXN( out_tx ), NULL ) > 0UL );
}

typedef struct {
  uchar         prog_idx;
  uchar         acct_cnt;
  uchar         acct_idxs[ 4 ];
  uchar const * data;
  ushort        data_sz;
} bench_ix_t;

/* Legacy transaction with signer_cnt signers (keys[0..signer_cnt), the
   first being the fee payer and the only writable one) and ix_cnt
   instructions. */
static void
sign_tx_generic( fd_txn_p_t *        out_tx,
                 bkp_t const **      signers,
                 uint                signer_cnt,
                 uint                num_ro_unsigned,
                 uint                key_cnt,
                 fd_pubkey_t const * keys,
                 fd_hash_t const *   bh,
                 bench_ix_t const *  ixs,
                 uint                ix_cnt,
                 fd_sha512_t *       sha ) {
  uchar msg[ 1232 ];
  ulong moff = 0UL;
  msg[ moff++ ] = (uchar)signer_cnt;
  msg[ moff++ ] = (uchar)(signer_cnt - 1U);
  msg[ moff++ ] = (uchar)num_ro_unsigned;
  moff += (ulong)fd_cu16_enc( (ushort)key_cnt, msg + moff );
  for( uint i = 0U; i < key_cnt; i++ ) {
    memcpy( msg + moff, keys[ i ].uc, 32UL );
    moff += 32UL;
  }
  memcpy( msg + moff, bh->uc, 32UL );
  moff += 32UL;
  moff += (ulong)fd_cu16_enc( (ushort)ix_cnt, msg + moff );
  for( uint k = 0U; k < ix_cnt; k++ ) {
    msg[ moff++ ] = ixs[ k ].prog_idx;
    moff += (ulong)fd_cu16_enc( (ushort)ixs[ k ].acct_cnt, msg + moff );
    for( uint j = 0U; j < ixs[ k ].acct_cnt; j++ ) msg[ moff++ ] = ixs[ k ].acct_idxs[ j ];
    moff += (ulong)fd_cu16_enc( ixs[ k ].data_sz, msg + moff );
    memcpy( msg + moff, ixs[ k ].data, ixs[ k ].data_sz );
    moff += ixs[ k ].data_sz;
  }
  FD_TEST( moff + 1UL + 64UL * signer_cnt <= FD_TXN_MTU );

  ulong woff = 0UL;
  woff += (ulong)fd_cu16_enc( (ushort)signer_cnt, out_tx->payload + woff );
  for( uint g = 0U; g < signer_cnt; g++ ) {
    fd_ed25519_sign( out_tx->payload + woff, msg, moff, signers[ g ]->pub.uc, signers[ g ]->priv, sha );
    woff += 64UL;
  }
  memcpy( out_tx->payload + woff, msg, moff );
  woff += moff;
  out_tx->payload_sz = (ushort)woff;
  FD_TEST( fd_txn_parse( out_tx->payload, woff, TXN( out_tx ), NULL ) > 0UL );
}

/* ============================================================================
 * Shared Benchmark World & Fork-Isolated Engine Result Structure
 * ============================================================================ */

struct bench_world {
  uchar *     spl_elf;
  ulong       spl_elf_sz;
  uchar *     t22_elf;
  ulong       t22_elf_sz;
  uchar *     amm_elf;
  ulong       amm_elf_sz;
  uchar *     slab_elf;
  ulong       slab_elf_sz;

  fd_pubkey_t spl_prog_id;
  fd_pubkey_t t22_prog_id;
  fd_pubkey_t amm_prog_id;
  fd_pubkey_t slab_prog_id;
  fd_pubkey_t spl_mint_id;
  fd_pubkey_t t22_mint_id;
  fd_pubkey_t pool_id;
  fd_pubkey_t slab_id;

  bkp_t       traders[ BENCH_TRADER_CNT ];
  fd_pubkey_t spl_src[ BENCH_TRADER_CNT ];
  fd_pubkey_t spl_dst[ BENCH_TRADER_CNT ];
  fd_pubkey_t t22_src[ BENCH_TRADER_CNT ];
  fd_pubkey_t t22_dst[ BENCH_TRADER_CNT ];
  bkp_t       mint_auth;

  /* H4: shared vault (its token authority signs every route), shared
     fee account, shared System tip account */
  bkp_t       vault_auth;
  fd_pubkey_t vault_id;
  fd_pubkey_t fee_id;
  fd_pubkey_t tip_id;
  /* H5: one private pool per trader */
  fd_pubkey_t priv_pool[ BENCH_TRADER_CNT ];

  fd_hash_t   root_poh;
  fd_txn_p_t  txns_h1[ BENCH_TX_CNT ];
  fd_txn_p_t  txns_h2[ BENCH_TX_CNT ];
  fd_txn_p_t  txns_h3[ BENCH_TX_CNT ];
  fd_txn_p_t  txns_h4[ BENCH_TX_CNT ];
  fd_txn_p_t  txns_h5[ BENCH_TX_CNT ];
};
typedef struct bench_world bench_world_t;

struct bench_engine_cfg {
  char const * label;
  int          use_wave;          /* 0 = Stock sequential loop, 1 = fd_exec_wave */
  uint         workers;           /* 1 .. 16 */
  char const * vm_mode;           /* "interp", "tiered", "quick", "full" */
  int          conveyor_on;       /* EMBERDANCER_CONVEYOR */
  int          token_fastpath_on; /* fd_exec_conveyor_set_token_fastpath */
  int          verify_fastpath;   /* EMBERDANCER_VERIFY_TOKEN_FASTPATH */
  int          spec_revert_mode;  /* 0=off, 1=force, 2=auto */
  int          subacct_mvcc_on;   /* EMBERDANCER_SUBACCT_MVCC */
  int          oob_lthash_on;     /* EMBERDANCER_OOB_LTHASH */
  char const * pin_cpus;          /* CPU affinity list */
  int          opt_vault_on;      /* EMBERDANCER_OPT_VAULT */
  uint         min_hot_pct;       /* EMBERDANCER_CONVEYOR_MIN_HOT_PCT (0 = default) */
  uint         tx_cnt;            /* transactions in the block (0 = BENCH_TX_CNT) */
};
typedef struct bench_engine_cfg bench_engine_cfg_t;

struct bench_engine_res {
  int                       ok;
  char                      label[ 64 ];
  double                    rep_wall_ms [ BENCH_MAX_REPS ];
  double                    rep_block_ms[ BENCH_MAX_REPS ];
  uint                      reps;
  uint                      tx_cnt;
  double                    med_exec_ms;
  double                    min_exec_ms;
  double                    med_block_ms;
  double                    vm_cpu_ms;
  double                    lthash_ms;
  double                    swaps_per_sec;
  double                    us_per_swap;
  double                    load_avg_1m;

  /* Consensus Parity Artifacts */
  int                       all_committable;
  ulong                     slot_capitalization;
  ulong                     block_cost;
  ulong                     total_cu_used;
  ulong                     execution_fees;
  ulong                     failed_txn_count;
  uchar                     bank_hash[ 32 ];
  uchar                     lt_hash  [ sizeof(fd_lthash_value_t) ];
  uchar                     block_effects_sha256[ 32 ];
  fd_exec_conveyor_stats_t  cstats;
  fd_exec_opt_vault_stats_t ostats;
  fd_exec_wave_stats_t      wstats;
  fd_exec_wave_tx_summary_t sums[ BENCH_TX_CNT ];
};
typedef struct bench_engine_res bench_engine_res_t;

static ulong
populate_world_root( fd_svm_mini_t *       mini,
                     bench_world_t const * w ) {
  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  params->hash_seed           = 1UL;
  params->root_slot           = 100UL;
  params->slots_per_epoch     = 432000UL;
  params->mock_validator_cnt  = 1UL;

  ulong root_idx = fd_svm_mini_reset( mini, params );
  fd_bank_t * root_bank = fd_svm_mini_bank( mini, root_idx );
  fd_accdb_t * accdb    = mini->runtime->accdb;
  fd_features_enable_cleaned_up( &root_bank->f.features );
  root_bank->f.slot_params_default = FD_SLOT_PARAMS_400MS;

  deploy_loader_v3( accdb, root_bank, &w->spl_prog_id,  w->spl_elf,  w->spl_elf_sz  );
  deploy_loader_v3( accdb, root_bank, &w->t22_prog_id,  w->t22_elf,  w->t22_elf_sz  );
  deploy_loader_v3( accdb, root_bank, &w->amm_prog_id,  w->amm_elf,  w->amm_elf_sz  );
  deploy_loader_v3( accdb, root_bank, &w->slab_prog_id, w->slab_elf, w->slab_elf_sz );

  uchar spl_mint_b[ 82 ];
  init_spl_mint_82( spl_mint_b, &w->mint_auth.pub );
  fd_accdb_svm_write( root_bank, accdb, NULL, &w->spl_mint_id, &w->spl_prog_id,
                      spl_mint_b, sizeof(spl_mint_b), 50000000UL, 0, 1 );

  uchar t22_mint_b[ 278 ];
  init_t22_mint_278( t22_mint_b, &w->mint_auth.pub );
  fd_accdb_svm_write( root_bank, accdb, NULL, &w->t22_mint_id, &w->t22_prog_id,
                      t22_mint_b, sizeof(t22_mint_b), 50000000UL, 0, 1 );

  /* Single Shared 256 B Hot AMM Pool Account (H1 & H2) */
  uchar pool_b[ 256 ] = {0};
  ulong rx = 500000000000UL, ry = 500000000000UL, rate0 = 1000000UL;
  memcpy( pool_b +  0, &rx,    8UL );
  memcpy( pool_b +  8, &ry,    8UL );
  memcpy( pool_b + 16, &rate0, 8UL );
  fd_accdb_svm_write( root_bank, accdb, NULL, &w->pool_id, &w->amm_prog_id,
                      pool_b, sizeof(pool_b), 500000000UL, 0, 1 );

  /* Single Shared 64 KiB (1,024 x 64 B) Multi-Bin / Orderbook Slab Account (H3) */
  uchar * slab_b = (uchar *)calloc( 1UL, 65536UL );
  FD_TEST( slab_b );
  for( uint b = 0U; b < 1024U; b++ ) {
    ulong lx = 10000000UL + (ulong)b * 100UL;
    ulong ly = 20000000UL + (ulong)b * 100UL;
    memcpy( slab_b + (ulong)b * 64UL + 0UL, &lx, 8UL );
    memcpy( slab_b + (ulong)b * 64UL + 8UL, &ly, 8UL );
  }
  fd_accdb_svm_write( root_bank, accdb, NULL, &w->slab_id, &w->slab_prog_id,
                      slab_b, 65536UL, 1000000000UL, 0, 1 );
  free( slab_b );

  /* H4 shared vault, fee account and tip account */
  uchar vault_b[ 165 ], fee_b[ 165 ];
  init_spl_acct_165( vault_b, &w->spl_mint_id, &w->vault_auth.pub, 0UL );
  init_spl_acct_165( fee_b,   &w->spl_mint_id, &w->mint_auth.pub,  1000UL );
  fd_accdb_svm_write( root_bank, accdb, NULL, &w->vault_id, &w->spl_prog_id, vault_b, 165UL, 50000000UL, 0, 1 );
  fd_accdb_svm_write( root_bank, accdb, NULL, &w->fee_id,   &w->spl_prog_id, fee_b,   165UL, 50000000UL, 0, 1 );
  fd_accdb_svm_write( root_bank, accdb, NULL, &w->tip_id, &fd_solana_system_program_id, NULL, 0UL, 5000000UL, 0, 1 );
  fd_accdb_svm_write( root_bank, accdb, NULL, &w->vault_auth.pub, &fd_solana_system_program_id, NULL, 0UL, 5000000UL, 0, 1 );

  for( uint i = 0U; i < BENCH_TRADER_CNT; i++ ) {
    /* H5 private pool */
    fd_accdb_svm_write( root_bank, accdb, NULL, &w->priv_pool[ i ], &w->amm_prog_id,
                        pool_b, sizeof(pool_b), 500000000UL, 0, 1 );
    fd_accdb_svm_write( root_bank, accdb, NULL, &w->traders[ i ].pub, &fd_solana_system_program_id,
                        NULL, 0UL, 200000000000UL /* 200 SOL */, 0, 1 );
    uchar sa[ 165 ], sb[ 165 ];
    init_spl_acct_165( sa, &w->spl_mint_id, &w->traders[ i ].pub, 1000000000000UL );
    init_spl_acct_165( sb, &w->spl_mint_id, &w->traders[ i ].pub, 1000000000000UL );
    fd_accdb_svm_write( root_bank, accdb, NULL, &w->spl_src[ i ], &w->spl_prog_id, sa, 165UL, 50000000UL, 0, 1 );
    fd_accdb_svm_write( root_bank, accdb, NULL, &w->spl_dst[ i ], &w->spl_prog_id, sb, 165UL, 50000000UL, 0, 1 );

    uchar ta[ 182 ], tb[ 182 ];
    init_t22_acct_182( ta, &w->t22_mint_id, &w->traders[ i ].pub, 1000000000000UL );
    init_t22_acct_182( tb, &w->t22_mint_id, &w->traders[ i ].pub, 1000000000000UL );
    fd_accdb_svm_write( root_bank, accdb, NULL, &w->t22_src[ i ], &w->t22_prog_id, ta, 182UL, 50000000UL, 0, 1 );
    fd_accdb_svm_write( root_bank, accdb, NULL, &w->t22_dst[ i ], &w->t22_prog_id, tb, 182UL, 50000000UL, 0, 1 );
  }

  return root_idx;
}

static void
apply_cpu_affinity_str( char const * spec ) {
#ifdef __linux__
  if( !spec || !*spec ) return;
  cpu_set_t cs;
  CPU_ZERO( &cs );
  int any = 0;
  char const * p = spec;
  while( *p ) {
    while( *p == ',' || *p == ' ' ) p++;
    if( !*p ) break;
    char * end = NULL;
    long a = strtol( p, &end, 10 );
    if( end == p || a < 0L ) break;
    long b = a;
    p = end;
    if( *p == '-' ) {
      p++;
      b = strtol( p, &end, 10 );
      if( end == p || b < a ) break;
      p = end;
    }
    for( long c = a; c <= b && c < CPU_SETSIZE; c++ ) {
      CPU_SET( (size_t)c, &cs );
      any = 1;
    }
  }
  if( any ) (void)sched_setaffinity( 0, sizeof(cs), &cs );
#else
  (void)spec;
#endif
}

static int
cmp_double( void const * a, void const * b ) {
  double da = *(double const *)a;
  double db = *(double const *)b;
  return (da > db) - (da < db);
}

static void
encode_block_effects_sha256( fd_bank_t * bank,
                             int         all_committable,
                             uchar       out_sha256[ 32 ],
                             ulong *     out_block_cost ) {
  fd_cost_tracker_t const * ct = fd_cost_tracker_store_peek(
      fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id );
  ulong bcost = ct ? ct->block_cost : 0UL;
  *out_block_cost = bcost;

  fd_exec_test_block_effects_t eff;
  memset( &eff, 0, sizeof(eff) );
  eff.has_error           = !all_committable;
  eff.slot_capitalization = all_committable ? bank->f.capitalization : 0UL;
  if( all_committable ) {
    memcpy( eff.bank_hash, bank->f.bank_hash.hash, 32UL );
  }
  eff.has_cost_tracker       = true;
  eff.cost_tracker.block_cost = bcost;

  uchar pb_buf[ 4096 ];
  ulong enc_sz = sizeof(pb_buf);
  FD_TEST( fd_pb_encode( &fd_exec_test_block_effects_desc, &eff, pb_buf, &enc_sz ) );
  fd_sha256_hash( pb_buf, enc_sz, out_sha256 );
}

/* Child process executing one engine configuration cleanly in isolation */
static void
run_child_engine( bench_world_t const *      w,
                  fd_txn_p_t const *         txns,
                  bench_engine_cfg_t const * cfg,
                  char const *               trjitt_lib,
                  uint                       reps,
                  int                        write_fd ) {
  setenv( "EMBERDANCER_CONVEYOR",     cfg->conveyor_on       ? "1" : "0", 1 );
  setenv( "EMBERDANCER_SUBACCT_MVCC", cfg->subacct_mvcc_on   ? "1" : "0", 1 );
  setenv( "EMBERDANCER_OOB_LTHASH",   cfg->oob_lthash_on     ? "1" : "0", 1 );
  setenv( "EMBERDANCER_SIGVERIFY",    "0",                                1 );
  setenv( "EMBERDANCER_OPT_VAULT",    cfg->opt_vault_on      ? "1" : "0", 1 );
  if( cfg->min_hot_pct ) {
    char pct_buf[ 8 ];
    snprintf( pct_buf, sizeof(pct_buf), "%u", cfg->min_hot_pct );
    setenv( "EMBERDANCER_CONVEYOR_MIN_HOT_PCT", pct_buf, 1 );
  } else {
    unsetenv( "EMBERDANCER_CONVEYOR_MIN_HOT_PCT" );
  }
  uint const tx_cnt = cfg->tx_cnt ? cfg->tx_cnt : BENCH_TX_CNT;
  char rev_buf[ 8 ];
  snprintf( rev_buf, sizeof(rev_buf), "%d", cfg->spec_revert_mode );
  setenv( "EMBERDANCER_SPEC_REVERT",  rev_buf,                            1 );
  if( cfg->pin_cpus && *cfg->pin_cpus && cfg->workers > 1U ) {
    setenv( "EMBERDANCER_EXEC_CPUS", cfg->pin_cpus, 1 );
  }

  /* Exercise P1.1 pre-sandbox initialization hooks before pinning 1T caller,
     so background Tier-2 JIT compiler threads are not confined to single_cpu! */
  uint bg_jit = (!strcmp( cfg->vm_mode, "tiered" )) ? 2U : 0U;
  if( strcmp( cfg->vm_mode, "interp" ) != 0 && trjitt_lib && *trjitt_lib ) {
    FD_TEST( fd_vm_trjitt_init_pre_sandbox( trjitt_lib, cfg->vm_mode, bg_jit ) == 0 );
  } else {
    FD_TEST( fd_vm_trjitt_init_pre_sandbox( NULL, "interp", 0U ) == 0 );
  }
  if( cfg->pin_cpus && *cfg->pin_cpus && cfg->workers <= 1U ) {
    apply_cpu_affinity_str( cfg->pin_cpus );
  }
  fd_exec_conveyor_set_token_fastpath( cfg->token_fastpath_on );
  fd_exec_conveyor_set_verify_token_fastpath( cfg->verify_fastpath );

  int    fake_argc = 1;
  char   arg0[]    = "bench_single_pool_worker";
  char * fake_argv[ 2 ] = { arg0, NULL };
  char ** pargv = fake_argv;

  fd_svm_mini_limits_t limits[ 1 ];
  fd_svm_mini_limits_default( limits );
  limits->accdb_joiner_cnt        = (ulong)cfg->workers + 2UL;
  limits->max_accounts            = 8192UL;
  limits->max_account_space_bytes = 128UL << 20;
  limits->max_txn_per_slot        = 8192UL;
  limits->max_live_slots          = 32UL;

  fd_svm_mini_t * mini = fd_svm_test_boot( &fake_argc, &pargv, limits );
  ulong root_idx = populate_world_root( mini, w );

  ulong const bpf_shmem_sz = fd_bpf_frames_shmem_footprint( 96UL, (ulong)cfg->workers + 2UL, 2UL );
  void * bpf_shmem = aligned_alloc( fd_bpf_frames_shmem_align(), bpf_shmem_sz );
  FD_TEST( bpf_shmem && fd_bpf_frames_shmem_new( bpf_shmem, 96UL, (ulong)cfg->workers + 2UL, 2UL ) );

  fd_exec_wave_pool_t * pool = NULL;
  if( cfg->use_wave ) {
    pool = fd_exec_wave_pool_create(
        (fd_accdb_shmem_t *)mini->accdb_shmem_mem, mini->accdb_fd,
        mini->progcache->join->shmem, bpf_shmem,
        mini->runtime->accdb, mini->runtime, cfg->workers );
    FD_TEST( pool );
  }

  fd_txn_out_t *      seq_out = (fd_txn_out_t *)aligned_alloc( alignof(fd_txn_out_t), sizeof(fd_txn_out_t) );
  fd_log_collector_t * seq_log = (fd_log_collector_t *)calloc( 1UL, sizeof(fd_log_collector_t) );
  FD_TEST( seq_out && seq_log );
  memset( seq_out, 0, sizeof(*seq_out) );

  bench_engine_res_t res;
  memset( &res, 0, sizeof(res) );
  snprintf( res.label, sizeof(res.label), "%s", cfg->label );
  res.reps   = reps;
  res.tx_cnt = tx_cnt;

  double exec_samples [ BENCH_MAX_REPS ];
  double block_samples[ BENCH_MAX_REPS ];

  /* Run 1 untimed warm-up pass (warming progcache, trjitt Tier-1/Tier-2 & T22 CU table) + `reps` timed passes */
  uint const total_passes = 1U + reps;
  for( uint pass = 0U; pass < total_passes; pass++ ) {
    /* fd_svm_mini_attach_child already runs fd_runtime_block_execute_prepare for child_slot=200UL! */
    double t_blk0    = now_ms();
    ulong  child_idx = fd_svm_mini_attach_child( mini, root_idx, 200UL );
    fd_bank_t * bank = fd_svm_mini_bank( mini, child_idx );

    if( pass > 0U ) { fd_exec_conveyor_reset_stats(); fd_exec_opt_vault_reset_stats(); }

    double t_ex0  = now_ms();
    long   tsc0   = fd_tickcount();
    ulong  vm_t0  = mini->runtime->metrics.vm_exec_cum_ticks;
    int    all_ok = 1;

    if( cfg->use_wave ) {
      all_ok = fd_exec_wave_execute_block( pool, bank, txns, tx_cnt, res.sums, &res.wstats );
    } else {
      fd_runtime_t * rt         = mini->runtime;
      rt->log.log_collector     = seq_log;
      rt->log.enable_vm_tracing = 0;
      rt->status_cache          = NULL;
      rt->fuzz.enabled          = 1;
      rt->fuzz.reclaim_accounts = 1;
      rt->sysvar_bank_seq       = 0UL;

      for( uint i = 0U; i < tx_cnt; i++ ) {
        fd_log_collector_init( seq_log, 0 );
        fd_txn_in_t txn_in = {
          .txn           = &txns[ i ],
          .index_in_slot = (ulong)i,
          .bundle        = { .is_bundle = 0 },
        };
        seq_out->err.is_committable = 1;
        fd_runtime_prepare_and_execute_txn( rt, bank, &txn_in, seq_out );
        int r             = seq_out->err.txn_err;
        int orig_exec_err = seq_out->err.exec_err;
        seq_out->err.exec_err = r;
        uchar comm = (uchar)!!seq_out->err.is_committable;
        if( !comm ) {
          fd_runtime_cancel_txn( rt, NULL, NULL, seq_out );
          all_ok = 0;
        } else {
          fd_runtime_commit_txn( rt, bank, NULL, seq_out );
          if( !seq_out->err.is_committable ) {
            all_ok = 0;
            comm   = 0U;
          }
        }
        res.sums[ i ] = (fd_exec_wave_tx_summary_t){
          .res         = r,
          .exec_err    = orig_exec_err,
          .custom_err  = r ? seq_out->err.custom_err : 0U,
          .cu_used     = seq_out->details.compute_budget.compute_unit_limit -
                         seq_out->details.compute_budget.compute_meter,
          .committable = comm,
        };
      }
    }

    long   tsc_dt  = fd_tickcount() - tsc0;
    double exec_ms = now_ms() - t_ex0;
    ulong  vm_dt   = mini->runtime->metrics.vm_exec_cum_ticks - vm_t0;

    /* Deterministic slot PoH hash before block finalization so bank_hash is slot-independent across reps! */
    ulong poh_seed[ 2 ] = { 0x454D4244504F4F4CUL, 777UL };
    fd_sha256_hash( poh_seed, sizeof(poh_seed), bank->f.poh.uc );
    double t_fin0 = now_ms();
    fd_runtime_block_execute_finalize( bank, mini->runtime->accdb, NULL, NULL, 0U, NULL );
    double fin_ms   = now_ms() - t_fin0;
    double block_ms = now_ms() - t_blk0;

    if( pass == 0U && !strcmp( cfg->vm_mode, "tiered" ) ) {
      /* Drain background Tier-1/Tier-2 compilation (incl. 576 KiB spl_token_2022.so)
         completely so steady-state reps measure pure warm execution with zero bg load */
      fd_vm_trjitt_wait_idle( 30000UL );
    }

    if( pass > 0U ) {
      uint r_idx = pass - 1U;
      exec_samples [ r_idx ] = exec_ms;
      block_samples[ r_idx ] = block_ms;
      res.rep_wall_ms [ r_idx ] = exec_ms;
      res.rep_block_ms[ r_idx ] = block_ms;

      if( pass == total_passes - 1U ) {
        double tsc_per_ms = (exec_ms > 0.001 && tsc_dt > 0L) ? ((double)tsc_dt / exec_ms) : 2000000.0;
        res.vm_cpu_ms           = cfg->use_wave ? res.wstats.vm_cpu_cum_ms : ((double)vm_dt / tsc_per_ms);
        res.lthash_ms           = cfg->use_wave ? res.wstats.lthash_ms     : fin_ms;
        res.all_committable     = all_ok;
        res.slot_capitalization = bank->f.capitalization;
        res.total_cu_used       = bank->f.total_compute_units_used;
        res.execution_fees      = bank->f.execution_fees;
        res.failed_txn_count    = bank->f.failed_txn_count;
        memcpy( res.bank_hash, bank->f.bank_hash.hash, 32UL );
        memcpy( res.lt_hash,   &bank->f.lthash,        sizeof(fd_lthash_value_t) );
        encode_block_effects_sha256( bank, all_ok, res.block_effects_sha256, &res.block_cost );
        fd_exec_conveyor_get_stats( &res.cstats );
        fd_exec_opt_vault_get_stats( &res.ostats );
      }
    }

    /* Reclaim child fork before next repetition */
    fd_svm_mini_cancel_fork( mini, child_idx );
  }

  qsort( exec_samples,  reps, sizeof(double), cmp_double );
  qsort( block_samples, reps, sizeof(double), cmp_double );
  res.med_exec_ms   = exec_samples [ reps / 2U ];
  res.min_exec_ms   = exec_samples [ 0 ];
  res.med_block_ms  = block_samples[ reps / 2U ];
  res.swaps_per_sec = (res.med_exec_ms > 0.0) ? ((double)tx_cnt * 1000.0 / res.med_exec_ms) : 0.0;
  res.us_per_swap   = (res.med_exec_ms * 1000.0) / (double)tx_cnt;

  double lavg[ 3 ] = {0};
  if( getloadavg( lavg, 3 ) >= 1 ) res.load_avg_1m = lavg[ 0 ];
  res.ok = 1;

  uchar const * p = (uchar const *)&res;
  ulong rem = sizeof(res);
  while( rem > 0UL ) {
    ssize_t wr = write( write_fd, p, (size_t)rem );
    if( wr <= 0 ) break;
    p   += (ulong)wr;
    rem -= (ulong)wr;
  }
  close( write_fd );

  if( pool ) fd_exec_wave_pool_destroy( pool );
  free( seq_log );
  free( seq_out );
  free( bpf_shmem );
  _exit( 0 );
}

static void
exec_isolated_engine( bench_world_t const *      w,
                      fd_txn_p_t const *         txns,
                      bench_engine_cfg_t const * cfg,
                      char const *               trjitt_lib,
                      uint                       reps,
                      bench_engine_res_t *       out_res ) {
  int fds[ 2 ];
  FD_TEST( pipe( fds ) == 0 );
  fflush( NULL );
  pid_t pid = fork();
  FD_TEST( pid >= 0 );
  if( pid == 0 ) {
    close( fds[ 0 ] );
    run_child_engine( w, txns, cfg, trjitt_lib, reps, fds[ 1 ] );
  }
  close( fds[ 1 ] );
  uchar * p = (uchar *)out_res;
  ulong rem = sizeof(*out_res);
  while( rem > 0UL ) {
    ssize_t rd = read( fds[ 0 ], p, (size_t)rem );
    if( rd <= 0 ) break;
    p   += (ulong)rd;
    rem -= (ulong)rd;
  }
  close( fds[ 0 ] );
  int status = 0;
  FD_TEST( waitpid( pid, &status, 0 ) == pid );
  if( !WIFEXITED( status ) || WEXITSTATUS( status ) != 0 || rem != 0UL || !out_res->ok ) {
    fprintf( stderr, "ERROR: child engine '%s' failed (status=0x%x rem=%lu)\n",
             cfg->label, status, rem );
    exit( 1 );
  }
}

static void
hex_encode( uchar const * src, ulong n, char * dst ) {
  static char const hx[] = "0123456789abcdef";
  for( ulong i = 0UL; i < n; i++ ) {
    dst[ 2UL * i + 0UL ] = hx[ src[ i ] >> 4U ];
    dst[ 2UL * i + 1UL ] = hx[ src[ i ] & 15U ];
  }
  dst[ 2UL * n ] = '\0';
}

static void
assert_100pct_consensus_parity( char const *               workload_name,
                                bench_engine_res_t const * stock_ref,
                                bench_engine_res_t const * cand ) {
  FD_TEST( stock_ref->all_committable == 1 );
  if( cand->all_committable     != stock_ref->all_committable     ||
      cand->slot_capitalization != stock_ref->slot_capitalization ||
      cand->block_cost          != stock_ref->block_cost          ||
      cand->total_cu_used       != stock_ref->total_cu_used       ||
      cand->execution_fees      != stock_ref->execution_fees      ||
      cand->failed_txn_count    != stock_ref->failed_txn_count    ||
      memcmp( cand->bank_hash,            stock_ref->bank_hash,            32UL ) != 0 ||
      memcmp( cand->lt_hash,              stock_ref->lt_hash,              sizeof(fd_lthash_value_t) ) != 0 ||
      memcmp( cand->block_effects_sha256, stock_ref->block_effects_sha256, 32UL ) != 0 ) {
    char bh_ref[ 64 ], bh_cand[ 64 ];
    fd_base58_encode_32( stock_ref->bank_hash, NULL, bh_ref  );
    fd_base58_encode_32( cand->bank_hash,      NULL, bh_cand );
    fprintf( stderr,
             "CONSENSUS MISMATCH on %s [%s vs stock]:\n"
             "  bank_hash: %s vs %s\n"
             "  block_cost: %lu vs %lu | cu_used: %lu vs %lu | failed: %lu vs %lu\n",
             workload_name, cand->label, bh_cand, bh_ref,
             cand->block_cost, stock_ref->block_cost,
             cand->total_cu_used, stock_ref->total_cu_used,
             cand->failed_txn_count, stock_ref->failed_txn_count );
    exit( 1 );
  }

  FD_TEST( cand->tx_cnt == stock_ref->tx_cnt );
  for( uint i = 0U; i < stock_ref->tx_cnt; i++ ) {
    if( cand->sums[ i ].res         != stock_ref->sums[ i ].res         ||
        cand->sums[ i ].custom_err  != stock_ref->sums[ i ].custom_err  ||
        cand->sums[ i ].cu_used     != stock_ref->sums[ i ].cu_used     ||
        cand->sums[ i ].committable != stock_ref->sums[ i ].committable ) {
      fprintf( stderr,
               "PER-TX PARITY MISMATCH on %s [%s] at tx %u:\n"
               "  got  (res=%d custom=%u cu=%lu comm=%u)\n"
               "  want (res=%d custom=%u cu=%lu comm=%u)\n",
               workload_name, cand->label, i,
               cand->sums[ i ].res, cand->sums[ i ].custom_err, cand->sums[ i ].cu_used, cand->sums[ i ].committable,
               stock_ref->sums[ i ].res, stock_ref->sums[ i ].custom_err, stock_ref->sums[ i ].cu_used, stock_ref->sums[ i ].committable );
      exit( 1 );
    }
  }
}

static void
probe_root_poh_in_child( bench_world_t * w ) {
  int fds[ 2 ];
  FD_TEST( pipe( fds ) == 0 );
  pid_t pid = fork();
  FD_TEST( pid >= 0 );
  if( pid == 0 ) {
    close( fds[ 0 ] );
    int    fake_argc = 1;
    char   arg0[]    = "poh_probe";
    char * fake_argv[ 2 ] = { arg0, NULL };
    char ** pargv = fake_argv;
    fd_svm_mini_limits_t limits[ 1 ];
    fd_svm_mini_limits_default( limits );
    limits->max_accounts            = 4096UL;
    limits->max_account_space_bytes = 128UL << 20;
    fd_svm_mini_t * mini = fd_svm_test_boot( &fake_argc, &pargv, limits );
    ulong root_idx = populate_world_root( mini, w );
    fd_bank_t * root_bank = fd_svm_mini_bank( mini, root_idx );
    FD_TEST( write( fds[ 1 ], root_bank->f.poh.uc, 32UL ) == 32L );
    close( fds[ 1 ] );
    _exit( 0 );
  }
  close( fds[ 1 ] );
  FD_TEST( read( fds[ 0 ], w->root_poh.uc, 32UL ) == 32L );
  close( fds[ 0 ] );
  int status = 0;
  FD_TEST( waitpid( pid, &status, 0 ) == pid && WIFEXITED( status ) && WEXITSTATUS( status ) == 0 );
}

static void
print_suite_table( char const *               title,
                   bench_engine_res_t const * rows,
                   uint                       n_rows ) {
  char bh_b58[ 64 ], lt_hex[ 65 ], eff_hex[ 65 ];
  uchar lt_sha[ 32 ];
  fd_base58_encode_32( rows[ 0 ].bank_hash, NULL, bh_b58 );
  fd_sha256_hash( rows[ 0 ].lt_hash, sizeof(rows[ 0 ].lt_hash), lt_sha );
  hex_encode( lt_sha, 32UL, lt_hex );
  hex_encode( rows[ 0 ].block_effects_sha256, 32UL, eff_hex );

  printf( "\n### %s\n", title );
  printf( "- bank hash `%s`, LtHash SHA-256 `%s`, BlockEffects SHA-256 `%s`: identical for all %u engines, as are all %u per-transaction results\n",
          bh_b58, lt_hex, eff_hex, n_rows, rows[ 0 ].tx_cnt );
  printf( "- block cost `%lu`, executed CU `%lu`, failed transactions `%lu` of `%u`\n\n",
          rows[ 0 ].block_cost, rows[ 0 ].total_cu_used, rows[ 0 ].failed_txn_count, rows[ 0 ].tx_cnt );
  printf( "| engine | exec median (ms) | exec min (ms) | tx/s | vs stock 1T | vs tiered 1T | load avg | token fast path (SPL / T22) | reverts elided | MVCC merged (retried) | opt-vault accepted (serial) |\n" );
  printf( "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n" );

  double const stock_ms = rows[ 0 ].med_exec_ms;
  double const base_ms  = (n_rows > 1U) ? rows[ 1 ].med_exec_ms : stock_ms;

  for( uint i = 0U; i < n_rows; i++ ) {
    bench_engine_res_t const * r = &rows[ i ];
    printf( "| `%s` | %.2f | %.2f | %.0f | %.2fx | %.2fx | %.1f | %lu / %lu | %lu | %lu (%lu) | %lu (%lu) |\n",
            r->label, r->med_exec_ms, r->min_exec_ms, r->swaps_per_sec,
            r->med_exec_ms > 0.0 ? (stock_ms / r->med_exec_ms) : 0.0,
            r->med_exec_ms > 0.0 ? (base_ms  / r->med_exec_ms) : 0.0,
            r->load_avg_1m,
            r->cstats.token_fastpath_spl_hits, r->cstats.token_fastpath_t22_hits,
            r->cstats.spec_revert_elided_txns,
            r->cstats.mvcc_parallel_merged_txns, r->cstats.mvcc_conflict_retries,
            r->ostats.parallel_committed_txns, r->ostats.serial_txns_run );
  }
}

int
main( int     argc,
      char ** argv ) {
  struct rlimit rl;
  if( getrlimit( RLIMIT_NOFILE, &rl ) == 0 && rl.rlim_cur < 262144UL ) {
    rl.rlim_cur = rl.rlim_max < 262144UL ? rl.rlim_max : 262144UL;
    (void)setrlimit( RLIMIT_NOFILE, &rl );
  }

  /* Ensure parent process stays single-threaded before fork() */
  unsetenv( "EMBERDANCER_TRJITT_LIB" );
  unsetenv( "TRJITT_LIB" );

  char const * spl_path   = NULL;
  char const * t22_path   = NULL;
  char const * trjitt_lib = NULL;
  char const * single_cpu = "1";
  char const * exec_cpus  = "4-11";
  char const * out_json   = NULL;
  uint         workers    = 8U;
  uint         reps       = 5U;

  for( int i = 1; i < argc; i++ ) {
    if( !strcmp( argv[ i ], "--spl-token" ) && i + 1 < argc )       spl_path   = argv[ ++i ];
    else if( !strcmp( argv[ i ], "--spl-token-2022" ) && i + 1 < argc ) t22_path = argv[ ++i ];
    else if( !strcmp( argv[ i ], "--trjitt-lib" ) && i + 1 < argc ) trjitt_lib = argv[ ++i ];
    else if( !strcmp( argv[ i ], "--single-cpu" ) && i + 1 < argc ) single_cpu = argv[ ++i ];
    else if( !strcmp( argv[ i ], "--exec-cpus" ) && i + 1 < argc )  exec_cpus  = argv[ ++i ];
    else if( !strcmp( argv[ i ], "--workers" ) && i + 1 < argc )    workers    = (uint)atoi( argv[ ++i ] );
    else if( !strcmp( argv[ i ], "--reps" ) && i + 1 < argc )       reps       = (uint)atoi( argv[ ++i ] );
    else if( !strcmp( argv[ i ], "--out-json" ) && i + 1 < argc )   out_json   = argv[ ++i ];
    else {
      fprintf( stderr,
               "usage: %s --spl-token <spl_token.so> --spl-token-2022 <spl_token_2022.so> "
               "[--trjitt-lib <libleansvm_jit.so>] [--workers 8] [--single-cpu 1] [--exec-cpus 4-11] "
               "[--reps 5] [--out-json <path>]\n",
               argv[ 0 ] );
      return 1;
    }
  }
  if( !spl_path || !t22_path ) {
    fprintf( stderr, "error: --spl-token and --spl-token-2022 are required\n" );
    return 1;
  }
  if( reps < 1U ) reps = 1U;
  if( reps > BENCH_MAX_REPS ) reps = BENCH_MAX_REPS;
  if( workers < 2U ) workers = 2U;
  if( workers > 16U ) workers = 16U;

  bench_world_t * w = (bench_world_t *)calloc( 1UL, sizeof(bench_world_t) );
  FD_TEST( w );
  w->spl_elf  = read_file_bytes( spl_path, &w->spl_elf_sz );
  w->t22_elf  = read_file_bytes( t22_path, &w->t22_elf_sz );
  w->amm_elf  = build_single_pool_amm_elf( &w->amm_elf_sz  );
  w->slab_elf = build_multibin_slab_elf  ( &w->slab_elf_sz );

  FD_TEST( fd_base58_decode_32( "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", w->spl_prog_id.uc ) != NULL );
  FD_TEST( fd_base58_decode_32( "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", w->t22_prog_id.uc ) != NULL );

  fd_sha512_t _sha[ 1 ];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );

  bkp_t tmp;
  derive_bkp( &w->mint_auth, "mint-auth", 0U, sha );
  derive_bkp( &tmp, "amm-prog",  0U, sha ); w->amm_prog_id  = tmp.pub;
  derive_bkp( &tmp, "slab-prog", 0U, sha ); w->slab_prog_id = tmp.pub;
  derive_bkp( &tmp, "spl-mint",  0U, sha ); w->spl_mint_id  = tmp.pub;
  derive_bkp( &tmp, "t22-mint",  0U, sha ); w->t22_mint_id  = tmp.pub;
  derive_bkp( &tmp, "hot-pool0", 0U, sha ); w->pool_id      = tmp.pub;
  derive_bkp( &tmp, "hot-slab0", 0U, sha ); w->slab_id      = tmp.pub;
  derive_bkp( &w->vault_auth, "vault-auth", 0U, sha );
  derive_bkp( &tmp, "vault0",    0U, sha ); w->vault_id     = tmp.pub;
  derive_bkp( &tmp, "fees0",     0U, sha ); w->fee_id       = tmp.pub;
  derive_bkp( &tmp, "tip0",      0U, sha ); w->tip_id       = tmp.pub;

  for( uint i = 0U; i < BENCH_TRADER_CNT; i++ ) {
    derive_bkp( &w->traders[ i ], "trader",  i, sha );
    derive_bkp( &tmp,             "spl-src", i, sha ); w->spl_src[ i ] = tmp.pub;
    derive_bkp( &tmp,             "spl-dst", i, sha ); w->spl_dst[ i ] = tmp.pub;
    derive_bkp( &tmp,             "t22-src", i, sha ); w->t22_src[ i ] = tmp.pub;
    derive_bkp( &tmp,             "t22-dst", i, sha ); w->t22_dst[ i ] = tmp.pub;
    derive_bkp( &tmp,             "priv-pool", i, sha ); w->priv_pool[ i ] = tmp.pub;
  }

  /* Obtain deterministic frozen root_bank PoH blockhash in a probe child */
  probe_root_poh_in_child( w );

  fprintf( stderr, "[bench_single_pool] Signing transactions...\n" );

  /* 1. Build H1: 4,096 succeeding swaps on 1 pool + 2 SPL/Token-2022 CPIs each */
  for( uint i = 0U; i < BENCH_TX_CNT; i++ ) {
    uint  t = i % BENCH_TRADER_CNT;
    uchar ix[ 32 ] = {0};
    ulong amt_in    = 10000UL + (ulong)(i % 97U) * 25UL;
    ulong min_rate  = 100UL; /* always satisfied */
    ulong rate_drop = 1UL;
    uint  iters     = 48U;   /* ~6,750 CU/swap incl. SPL + Token-2022 CPIs (~39.5M < 40M block cap) */
    memcpy( ix +  0, &amt_in,    8UL );
    memcpy( ix +  8, &min_rate,  8UL );
    memcpy( ix + 16, &rate_drop, 8UL );
    memcpy( ix + 24, &iters,     4UL );

    fd_pubkey_t keys[ 11 ] = {
      w->traders[ t ].pub, w->pool_id,
      w->spl_src[ t ], w->spl_dst[ t ],
      w->t22_src[ t ], w->t22_dst[ t ],
      w->t22_mint_id, w->spl_prog_id, w->t22_prog_id, w->amm_prog_id,
      fd_solana_compute_budget_program_id
    };
    uchar aidx[ 10 ] = { 0, 1, 2, 3, 4, 6, 5, 7, 8, 9 };
    sign_2ix_tx( &w->txns_h1[ i ], &w->traders[ t ], 5U, 11U, keys, &w->root_poh,
                 10U, 20000U, 9U, 10U, aidx, ix, sizeof(ix), sha );
  }

  /* 2. Build H2: 64 price-moving swaps x 63 trailing failed-slippage bots = 4,096 txs */
  for( uint i = 0U; i < BENCH_TX_CNT; i++ ) {
    uint  t       = i % BENCH_TRADER_CNT;
    uint  step    = i / 64U; /* 0 .. 63 */
    int   is_swap = ((i % 64U) == 0U);
    uchar ix[ 32 ] = {0};
    ulong amt_in    = 15000UL + (ulong)step * 100UL;
    /* Before Swap_step: cur_rate == 1,000,000 - step * 1,000.
       Swap_step accepts min_rate == 1,000,000 - step * 1,000 and drops cur_rate by 1,000.
       All 63 trailing bots require min_rate == 1,000,000 - step * 1,000 - 500, which
       now FAILS (cur_rate == 1,000,000 - (step + 1) * 1,000) with Custom(0x1771)! */
    ulong pre_rate  = 1000000UL - (ulong)step * 1000UL;
    ulong min_rate  = is_swap ? pre_rate : (pre_rate - 500UL);
    ulong rate_drop = is_swap ? 1000UL   : 100UL;
    uint  iters     = 512U;  /* ~5,650 CU multi-hop quote/tick traversal before slippage check (~35.2M < 40M cap) */
    memcpy( ix +  0, &amt_in,    8UL );
    memcpy( ix +  8, &min_rate,  8UL );
    memcpy( ix + 16, &rate_drop, 8UL );
    memcpy( ix + 24, &iters,     4UL );

    fd_pubkey_t keys[ 11 ] = {
      w->traders[ t ].pub, w->pool_id,
      w->spl_src[ t ], w->spl_dst[ t ],
      w->t22_src[ t ], w->t22_dst[ t ],
      w->t22_mint_id, w->spl_prog_id, w->t22_prog_id, w->amm_prog_id,
      fd_solana_compute_budget_program_id
    };
    uchar aidx[ 10 ] = { 0, 1, 2, 3, 4, 6, 5, 7, 8, 9 };
    sign_2ix_tx( &w->txns_h2[ i ], &w->traders[ t ], 5U, 11U, keys, &w->root_poh,
                 10U, 20000U, 9U, 10U, aidx, ix, sizeof(ix), sha );
  }

  /* 3. Build H3: 4,096 txs on 1 shared 64 KiB (1,024-bin) slab with 10% true 64B overlaps */
  uint prev_bin = 0U;
  for( uint i = 0U; i < BENCH_TX_CNT; i++ ) {
    uint t = i % BENCH_TRADER_CNT;
    uint bin_idx;
    if( i > 0U && (i % 10U) == 3U ) {
      /* 10% true 64 B cache-line overlap with immediate predecessor inside same wave! */
      bin_idx = prev_bin;
    } else {
      bin_idx = (i * 37U + 13U) & 1023U;
    }
    prev_bin = bin_idx;

    uchar ix[ 16 ] = {0};
    uint  iters = 512U; /* ~6,500 CU multi-bin CLOB/DLMM matching + SPL settlement CPI (~34.6M < 40M cap) */
    ulong qty   = 500UL + (ulong)(i % 64U) * 10UL;
    memcpy( ix + 0, &bin_idx, 4UL );
    memcpy( ix + 4, &iters,   4UL );
    memcpy( ix + 8, &qty,     8UL );

    fd_pubkey_t keys[ 7 ] = {
      w->traders[ t ].pub, w->slab_id,
      w->spl_src[ t ], w->spl_dst[ t ],
      w->spl_prog_id, w->slab_prog_id,
      fd_solana_compute_budget_program_id
    };
    uchar aidx[ 6 ] = { 0, 1, 2, 3, 4, 5 };
    sign_2ix_tx( &w->txns_h3[ i ], &w->traders[ t ], 3U, 7U, keys, &w->root_poh,
                 6U, 20000U, 5U, 6U, aidx, ix, sizeof(ix), sha );
  }

  /* 4. Build H4: 1,024 routes through the shared vault, fee and tip accounts */
# define H4_TX_CNT (1024U)
  for( uint i = 0U; i < H4_TX_CNT; i++ ) {
    uint  t    = i % BENCH_TRADER_CNT;
    ulong x    = 20000UL + (ulong)(i % 211U) * 13UL;
    ulong out  = x;
    ulong fee  = 5UL + (ulong)(i % 7U);
    ulong tip  = 1000UL + (ulong)(i % 50U);
    uint  cu   = 40000U;
    int   dust = ((i % 32U) == 9U);   /* venue leaves 7 tokens in the vault */
    int   draw = ((i % 32U) == 10U);  /* and the next transaction takes 5 of them */
    if( dust ) out = x - 7UL;

    uchar d_cb [ 5 ];  d_cb[ 0 ] = 2U;  memcpy( d_cb + 1, &cu, 4UL );
    uchar d_in [ 9 ];  d_in [ 0 ] = 3U; memcpy( d_in  + 1, &x,   8UL );
    uchar d_out[ 9 ];  d_out[ 0 ] = 3U; memcpy( d_out + 1, &out, 8UL );
    uchar d_fee[ 9 ];  d_fee[ 0 ] = 3U; memcpy( d_fee + 1, &fee, 8UL );
    uchar d_tip[ 12 ]; uint sys_xfer = 2U; memcpy( d_tip, &sys_xfer, 4UL ); memcpy( d_tip + 4, &tip, 8UL );
    ulong five = 5UL;
    uchar d_draw[ 9 ]; d_draw[ 0 ] = 3U; memcpy( d_draw + 1, &five, 8UL );

    /* keys: 0 trader (payer), 1 vault authority (read-only signer), 2 src, 3 dst, 4 vault, 5 fees, 6 tip,
             7 spl_token, 8 system, 9 compute budget */
    fd_pubkey_t keys[ 10 ] = {
      w->traders[ t ].pub, w->vault_auth.pub,
      w->spl_src[ t ], w->spl_dst[ t ], w->vault_id, w->fee_id, w->tip_id,
      w->spl_prog_id, fd_solana_system_program_id, fd_solana_compute_budget_program_id
    };
    bkp_t const * signers[ 2 ] = { &w->traders[ t ], &w->vault_auth };
    bench_ix_t ixs[ 5 ];
    uint       ix_cnt = 0U;
    ixs[ ix_cnt++ ] = (bench_ix_t){ .prog_idx = 9U, .acct_cnt = 0U, .data = d_cb, .data_sz = 5U };
    if( draw ) {
      ixs[ ix_cnt++ ] = (bench_ix_t){ .prog_idx = 7U, .acct_cnt = 3U, .acct_idxs = { 4U, 3U, 1U }, .data = d_draw, .data_sz = 9U };
    } else {
      ixs[ ix_cnt++ ] = (bench_ix_t){ .prog_idx = 7U, .acct_cnt = 3U, .acct_idxs = { 2U, 4U, 0U }, .data = d_in,  .data_sz = 9U };
      ixs[ ix_cnt++ ] = (bench_ix_t){ .prog_idx = 7U, .acct_cnt = 3U, .acct_idxs = { 4U, 3U, 1U }, .data = d_out, .data_sz = 9U };
      ixs[ ix_cnt++ ] = (bench_ix_t){ .prog_idx = 7U, .acct_cnt = 3U, .acct_idxs = { 2U, 5U, 0U }, .data = d_fee, .data_sz = 9U };
    }
    ixs[ ix_cnt++ ] = (bench_ix_t){ .prog_idx = 8U, .acct_cnt = 2U, .acct_idxs = { 0U, 6U }, .data = d_tip, .data_sz = 12U };
    sign_tx_generic( &w->txns_h4[ i ], signers, 2U, 3U, 10U, keys, &w->root_poh, ixs, ix_cnt, sha );
  }

  /* 5. Build H5: 60% H3 slab transactions, 40% swaps on private pools */
  for( uint i = 0U; i < BENCH_TX_CNT; i++ ) {
    uint t = i % BENCH_TRADER_CNT;
    if( (i % 5U) < 3U ) {
      w->txns_h5[ i ] = w->txns_h3[ i ];
    } else {
      uchar ix[ 32 ] = {0};
      ulong amt_in    = 10000UL + (ulong)(i % 97U) * 25UL;
      ulong min_rate  = 100UL;
      ulong rate_drop = 1UL;
      uint  iters     = 48U;
      memcpy( ix +  0, &amt_in,    8UL );
      memcpy( ix +  8, &min_rate,  8UL );
      memcpy( ix + 16, &rate_drop, 8UL );
      memcpy( ix + 24, &iters,     4UL );
      fd_pubkey_t keys[ 11 ] = {
        w->traders[ t ].pub, w->priv_pool[ t ],
        w->spl_src[ t ], w->spl_dst[ t ],
        w->t22_src[ t ], w->t22_dst[ t ],
        w->t22_mint_id, w->spl_prog_id, w->t22_prog_id, w->amm_prog_id,
        fd_solana_compute_budget_program_id
      };
      uchar aidx[ 10 ] = { 0, 1, 2, 3, 4, 6, 5, 7, 8, 9 };
      sign_2ix_tx( &w->txns_h5[ i ], &w->traders[ t ], 5U, 11U, keys, &w->root_poh,
                   10U, 20000U, 9U, 10U, aidx, ix, sizeof(ix), sha );
    }
  }

  char const * vm_fast = (trjitt_lib && *trjitt_lib) ? "tiered" : "interp";

  /* ---- Execute H1 Matrix ---- */
  bench_engine_cfg_t const h1_cfgs[ 6 ] = {
    { "stock_firedancer_1t_interp",          0, 1U,      "interp", 0, 0, 0, 0, 0, 0, single_cpu },
    { "baseline_emberdancer_1t_tiered",      0, 1U,      vm_fast,  0, 0, 0, 0, 0, 0, single_cpu },
    { "baseline_emberdancer_8t_dag",         1, workers, vm_fast,  0, 0, 0, 0, 0, 1, exec_cpus  },
    { "emberdancer_conveyor_8t_l1_only",     1, workers, vm_fast,  1, 0, 0, 2, 1, 1, exec_cpus  },
    { "emberdancer_conveyor_8t_l1_fastpath", 1, workers, vm_fast,  1, 1, 0, 2, 1, 1, exec_cpus  },
    { "emberdancer_verify_fastpath_diff",    1, workers, vm_fast,  1, 1, 1, 0, 0, 1, exec_cpus  },
  };
  bench_engine_res_t h1_res[ 6 ];
  for( uint e = 0U; e < 6U; e++ ) {
    uint r = (e == 5U) ? 1U : reps;
    fprintf( stderr, "[H1] Running %s (%u reps)...\n", h1_cfgs[ e ].label, r );
    exec_isolated_engine( w, w->txns_h1, &h1_cfgs[ e ], trjitt_lib, r, &h1_res[ e ] );
    if( e > 0U ) assert_100pct_consensus_parity( "H1_PureSinglePool4096", &h1_res[ 0 ], &h1_res[ e ] );
  }
  FD_TEST( h1_res[ 5 ].cstats.token_fastpath_verified == 8192UL );

  /* ---- Execute H2 Matrix ---- */
  bench_engine_cfg_t const h2_cfgs[ 5 ] = {
    { "stock_firedancer_1t_interp",          0, 1U,      "interp", 0, 0, 0, 0, 0, 0, single_cpu },
    { "baseline_emberdancer_1t_tiered",      0, 1U,      vm_fast,  0, 0, 0, 0, 0, 0, single_cpu },
    { "baseline_emberdancer_8t_dag",         1, workers, vm_fast,  0, 0, 0, 0, 0, 1, exec_cpus  },
    { "emberdancer_conveyor_spec_revert_8t", 1, workers, vm_fast,  1, 1, 0, 2, 1, 1, exec_cpus  },
    { "conveyor_spec_revert_8t_vm_tokens",   1, workers, vm_fast,  1, 0, 0, 2, 1, 1, exec_cpus  },
  };
  bench_engine_res_t h2_res[ 5 ];
  for( uint e = 0U; e < 5U; e++ ) {
    fprintf( stderr, "[H2] Running %s (%u reps)...\n", h2_cfgs[ e ].label, reps );
    exec_isolated_engine( w, w->txns_h2, &h2_cfgs[ e ], trjitt_lib, reps, &h2_res[ e ] );
    if( e > 0U ) assert_100pct_consensus_parity( "H2_MevSlippageHammer4096", &h2_res[ 0 ], &h2_res[ e ] );
  }
  FD_TEST( h2_res[ 0 ].failed_txn_count == 4032UL );
  FD_TEST( h2_res[ 3 ].cstats.spec_revert_elided_txns > 3000UL );

  /* ---- Execute H3 Matrix ---- */
  bench_engine_cfg_t const h3_cfgs[ 5 ] = {
    { "stock_firedancer_1t_interp",       0, 1U,      "interp", 0, 0, 0, 0, 0, 0, single_cpu },
    { "baseline_emberdancer_1t_tiered",   0, 1U,      vm_fast,  0, 0, 0, 0, 0, 0, single_cpu },
    { "baseline_emberdancer_8t_dag",      1, workers, vm_fast,  0, 0, 0, 0, 0, 1, exec_cpus  },
    { "emberdancer_subacct_mvcc_8t",      1, workers, vm_fast,  1, 1, 0, 2, 1, 1, exec_cpus  },
    { "subacct_mvcc_8t_vm_tokens",        1, workers, vm_fast,  1, 0, 0, 2, 1, 1, exec_cpus  },
  };
  bench_engine_res_t h3_res[ 5 ];
  for( uint e = 0U; e < 5U; e++ ) {
    fprintf( stderr, "[H3] Running %s (%u reps)...\n", h3_cfgs[ e ].label, reps );
    exec_isolated_engine( w, w->txns_h3, &h3_cfgs[ e ], trjitt_lib, reps, &h3_res[ e ] );
    if( e > 0U ) assert_100pct_consensus_parity( "H3_Shared64KiBSlabMvcc4096", &h3_res[ 0 ], &h3_res[ e ] );
  }
  FD_TEST( h3_res[ 3 ].cstats.mvcc_parallel_merged_txns > 2500UL );
  FD_TEST( h3_res[ 3 ].cstats.mvcc_conflict_retries > 100UL );

  /* ---- Execute H4 Matrix ---- */
  bench_engine_cfg_t const h4_cfgs[ 5 ] = {
    { "stock_firedancer_1t_interp",     0, 1U,      "interp", 0, 0, 0, 0, 0, 0, single_cpu, 0, 0U, H4_TX_CNT },
    { "baseline_emberdancer_1t_tiered", 0, 1U,      vm_fast,  0, 0, 0, 0, 0, 0, single_cpu, 0, 0U, H4_TX_CNT },
    { "baseline_emberdancer_8t_dag",    1, workers, vm_fast,  0, 0, 0, 0, 0, 1, exec_cpus,  0, 0U, H4_TX_CNT },
    { "conveyor_8t_no_opt_vault",       1, workers, vm_fast,  1, 0, 0, 2, 1, 1, exec_cpus,  0, 0U, H4_TX_CNT },
    { "opt_vault_8t",                   1, workers, vm_fast,  1, 0, 0, 2, 1, 1, exec_cpus,  1, 0U, H4_TX_CNT },
  };
  bench_engine_res_t h4_res[ 5 ];
  for( uint e = 0U; e < 5U; e++ ) {
    fprintf( stderr, "[H4] Running %s (%u reps)...\n", h4_cfgs[ e ].label, reps );
    exec_isolated_engine( w, w->txns_h4, &h4_cfgs[ e ], trjitt_lib, reps, &h4_res[ e ] );
    if( e > 0U ) assert_100pct_consensus_parity( "H4_SharedVaultRoutes1024", &h4_res[ 0 ], &h4_res[ e ] );
  }
  FD_TEST( h4_res[ 4 ].ostats.opt_blocks == 1UL );
  FD_TEST( h4_res[ 4 ].ostats.parallel_committed_txns > 0UL );
  FD_TEST( h4_res[ 4 ].ostats.serial_txns_run >= 32UL ); /* the 32 draws on vault dust, at least */

  /* ---- Execute H5 Matrix ---- */
  bench_engine_cfg_t const h5_cfgs[ 5 ] = {
    { "stock_firedancer_1t_interp",      0, 1U,      "interp", 0, 0, 0, 0, 0, 0, single_cpu },
    { "baseline_emberdancer_1t_tiered",  0, 1U,      vm_fast,  0, 0, 0, 0, 0, 0, single_cpu },
    { "baseline_emberdancer_8t_dag",     1, workers, vm_fast,  0, 0, 0, 0, 0, 1, exec_cpus  },
    { "conveyor_8t_default_gate",        1, workers, vm_fast,  1, 0, 0, 2, 1, 1, exec_cpus  },
    { "conveyor_8t_takes_block_gate50",  1, workers, vm_fast,  1, 0, 0, 2, 1, 1, exec_cpus, 0, 50U },
  };
  bench_engine_res_t h5_res[ 5 ];
  for( uint e = 0U; e < 5U; e++ ) {
    fprintf( stderr, "[H5] Running %s (%u reps)...\n", h5_cfgs[ e ].label, reps );
    exec_isolated_engine( w, w->txns_h5, &h5_cfgs[ e ], trjitt_lib, reps, &h5_res[ e ] );
    if( e > 0U ) assert_100pct_consensus_parity( "H5_Mixed60Slab40Private", &h5_res[ 0 ], &h5_res[ e ] );
  }
  FD_TEST( h5_res[ 3 ].cstats.conveyor_blocks == 0UL );
  FD_TEST( h5_res[ 4 ].cstats.conveyor_blocks == 1UL );

  print_suite_table( "H1: 4,096 succeeding swaps on one pool (2 token CPIs each)", h1_res, 6U );
  print_suite_table( "H2: 64 price-moving swaps, each followed by 63 swaps that fail their slippage check", h2_res, 5U );
  print_suite_table( "H3: 4,096 transactions on one 64 KiB slab, 10% writing the bin their predecessor wrote", h3_res, 5U );
  print_suite_table( "H4: 1,024 routes through a shared vault, fee account and tip account", h4_res, 5U );
  print_suite_table( "H5: 60% slab transactions, 40% swaps on private pools", h5_res, 5U );
  printf( "\nEvery engine of every workload matched the sequential interpreter: LtHash, bank hash, BlockEffects and per-transaction results.\n" );

  if( out_json ) {
    FILE * jf = fopen( out_json, "w" );
    if( jf ) {
      fprintf( jf, "{\n  \"tx_per_block\": %u,\n  \"workers\": %u,\n  \"reps\": %u,\n", BENCH_TX_CNT, workers, reps );
      struct { char const * key; bench_engine_res_t const * arr; uint n; } suites[ 5 ] = {
        { "H1", h1_res, 6U }, { "H2", h2_res, 5U }, { "H3", h3_res, 5U }, { "H4", h4_res, 5U }, { "H5", h5_res, 5U }
      };
      for( uint s = 0U; s < 5U; s++ ) {
        char bh[ 64 ], lt_h[ 65 ], ef_h[ 65 ];
        uchar lts[ 32 ];
        fd_base58_encode_32( suites[ s ].arr[ 0 ].bank_hash, NULL, bh );
        fd_sha256_hash( suites[ s ].arr[ 0 ].lt_hash, sizeof(fd_lthash_value_t), lts );
        hex_encode( lts, 32UL, lt_h );
        hex_encode( suites[ s ].arr[ 0 ].block_effects_sha256, 32UL, ef_h );
        fprintf( jf, "  \"%s\": {\n    \"bank_hash\": \"%s\",\n    \"lthash_sha256\": \"%s\",\n    \"block_effects_sha256\": \"%s\",\n    \"block_cost\": %lu,\n    \"total_cu\": %lu,\n    \"failed_txns\": %lu,\n    \"engines\": [\n",
                 suites[ s ].key, bh, lt_h, ef_h,
                 suites[ s ].arr[ 0 ].block_cost, suites[ s ].arr[ 0 ].total_cu_used, suites[ s ].arr[ 0 ].failed_txn_count );
        for( uint e = 0U; e < suites[ s ].n; e++ ) {
          bench_engine_res_t const * r = &suites[ s ].arr[ e ];
          fprintf( jf,
                   "      {\"label\": \"%s\", \"med_exec_ms\": %.4f, \"min_exec_ms\": %.4f, \"med_block_ms\": %.4f, "
                   "\"tx_per_sec\": %.2f, \"us_per_tx\": %.3f, \"vm_cpu_ms\": %.4f, \"lthash_ms\": %.4f, \"load_1m\": %.2f, "
                   "\"spl_fast_hits\": %lu, \"t22_fast_hits\": %lu, \"fast_verified\": %lu, "
                   "\"spec_elided\": %lu, \"spec_writers\": %lu, \"spec_rollbacks\": %lu, "
                   "\"mvcc_merged\": %lu, \"mvcc_retries\": %lu, \"opt_vault_accepted\": %lu, \"opt_vault_serial\": %lu}%s\n",
                   r->label, r->med_exec_ms, r->min_exec_ms, r->med_block_ms,
                   r->swaps_per_sec, r->us_per_swap, r->vm_cpu_ms, r->lthash_ms, r->load_avg_1m,
                   r->cstats.token_fastpath_spl_hits, r->cstats.token_fastpath_t22_hits, r->cstats.token_fastpath_verified,
                   r->cstats.spec_revert_elided_txns, r->cstats.spec_revert_writer_commits, r->cstats.spec_revert_rollbacks,
                   r->cstats.mvcc_parallel_merged_txns, r->cstats.mvcc_conflict_retries,
                   r->ostats.parallel_committed_txns, r->ostats.serial_txns_run,
                   (e + 1U == suites[ s ].n) ? "" : "," );
        }
        fprintf( jf, "    ]\n  }%s\n", (s == 4U) ? "" : "," );
      }
      fprintf( jf, "}\n" );
      fclose( jf );
    }
  }

  free( w->slab_elf );
  free( w->amm_elf  );
  free( w->t22_elf  );
  free( w->spl_elf  );
  free( w );
  return 0;
}
