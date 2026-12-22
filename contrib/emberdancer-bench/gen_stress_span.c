/* gen_stress_span.c: Generates a 32-block consecutive 48M-100M CU (~2.1B CU)
   heterogeneous production stress BlockContext + SVMWIRE1 chain for
   benchmarking and differential consensus verification across:
     - Stock Firedancer (1T C interpreter)
     - Emberdancer CPU (1T zero-stall 3-tier trjitt)
     - Emberdancer Multi-Core Parallel Conflict-DAG Wave (8T P-cores)
     - Emberdancer Full Production Hybrid (8T P-cores + Discrete GPU Ed25519
       + Telescoping GPU LtHash + 2-Tier GPU/CPU Wave VM)
     - Emberdancer GPU-Forced Completeness Audit (EMBERDANCER_GPU_FORCE=1)

   Four deliberately nasty, heterogeneous production block archetypes:
     1. Wide Parallel Real-ELF DeFi / AMM + spl_token_2022.so (182B
        TransferFeeAmount + 278B TransferFeeConfig Mint) + SIMD-0268
        Depth-9 sol_invoke_signed_rust recursive CPIs (60M-96M CU/block).
     2. Contentious Hot-Pool Arbitrage + Inner-CPI Slippage Revert/Rollback
        blocks (deep multi-wave causal chains telescoping 30+ mutations per
        hot pool + 35% inner-CPI revert fee-only commits).
     3. Mid-Span Cold BPFLoaderUpgradeable Multi-Megabyte (1.6 MiB - 2.2 MiB)
        DeployWithMaxDataLen & Live Upgrade blocks, followed immediately at
        slot+1 by 96-way wide cold execution bursts (48M-88M CU/block).
     4. Variable-Size (+10 KiB) AccountInfo::realloc + Exotic Cryptographic
        Syscalls (sol_alt_bn128_group_op, sol_poseidon, sol_keccak256
        exercising GPU Continuation Yield-to-Host RPC) + VoteProgram +
        SystemProgram + Ed25519 Precompile mixed blocks (54M-92M CU/block). */

#define _GNU_SOURCE
#include "../../src/flamenco/runtime/fd_system_ids.h"
#include "../../src/flamenco/runtime/fd_pubkey_utils.h"
#include "../../src/flamenco/runtime/tests/fd_sol_compat.h"
#include "../../src/flamenco/runtime/tests/generated/block.pb.h"
#include "../../src/flamenco/features/fd_features.h"
#include "../../src/flamenco/vm/syscall/fd_vm_syscall.h"
#include "../../src/ballet/ed25519/fd_ed25519.h"
#include "../../src/ballet/elf/fd_elf64.h"
#include "../../src/ballet/sbpf/fd_sbpf_instr.h"
#include "../../src/ballet/sbpf/fd_sbpf_opcodes.h"
#include "../../src/ballet/sbpf/fd_sbpf_loader.h"
#include "../../src/ballet/sha256/fd_sha256.h"
#include "../../src/ballet/sha512/fd_sha512.h"
#include "../../src/ballet/base58/fd_base58.h"
#include "../../src/ballet/pb/fd_pb_gen.h"

#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* ============================================================================
 * Minimal Dynamic sBPF v0 ELF Builder (.text + .rodata + PT_DYNAMIC + .rel.dyn)
 * ============================================================================ */

#define MAX_ELF_SYMS   (8U)
#define MAX_ELF_RELOCS (64U)

typedef struct {
  ulong * insns;
  ulong   insn_cnt;
  ulong   insn_cap;
  uint    reloc_insn_idx[ MAX_ELF_RELOCS ];
  uint    reloc_sym_idx [ MAX_ELF_RELOCS ]; /* 1-based into syms[] */
  uint    reloc_cnt;
} sbpf_asm_t;

static char const * const g_syscall_names[ 5 ] = {
  "sol_invoke_signed_rust", /* sym 1 */
  "sol_sha256",             /* sym 2 */
  "sol_keccak256",          /* sym 3 */
  "sol_poseidon",           /* sym 4 */
  "sol_alt_bn128_group_op", /* sym 5 */
};
#define SYM_INVOKE_SIGNED_RUST (1U)
#define SYM_SHA256             (2U)
#define SYM_KECCAK256          (3U)
#define SYM_POSEIDON           (4U)
#define SYM_ALT_BN128          (5U)

static void
asm_init( sbpf_asm_t * a, ulong cap ) {
  memset( a, 0, sizeof(*a) );
  a->insn_cap = cap;
  a->insns    = (ulong *)calloc( cap, sizeof(ulong) );
  FD_TEST( a->insns );
}

static void
asm_free( sbpf_asm_t * a ) {
  free( a->insns );
  memset( a, 0, sizeof(*a) );
}

static uint
asm_emit( sbpf_asm_t * a, uchar op, uchar dst, uchar src, short off, uint imm ) {
  FD_TEST( a->insn_cnt < a->insn_cap );
  fd_sbpf_instr_t ins = {
    .opcode  = { .raw = op },
    .dst_reg = dst,
    .src_reg = src,
    .offset  = off,
    .imm     = imm,
  };
  uint idx = (uint)a->insn_cnt;
  a->insns[ a->insn_cnt++ ] = fd_sbpf_ulong( ins );
  return idx;
}

static void
asm_emit_lddw( sbpf_asm_t * a, uchar dst, ulong val64 ) {
  (void)asm_emit( a, FD_SBPF_OP_LDDW, dst, 0, 0, (uint)(val64 & 0xFFFFFFFFUL) );
  (void)asm_emit( a, 0U,              0,   0, 0, (uint)(val64 >> 32UL)        );
}

static void
asm_emit_syscall( sbpf_asm_t * a, uint sym_1based ) {
  FD_TEST( a->reloc_cnt < MAX_ELF_RELOCS );
  uint pc = asm_emit( a, FD_SBPF_OP_CALL_IMM, 0, 0, 0, 0xFFFFFFFFU );
  a->reloc_insn_idx[ a->reloc_cnt ] = pc;
  a->reloc_sym_idx [ a->reloc_cnt ] = sym_1based;
  a->reloc_cnt++;
}

static void
asm_patch_jmp( sbpf_asm_t * a, uint jmp_pc, uint target_pc ) {
  long rel = (long)target_pc - (long)jmp_pc - 1L;
  FD_TEST( rel >= -32768L && rel <= 32767L );
  fd_sbpf_instr_t ins = fd_sbpf_instr( a->insns[ jmp_pc ] );
  ins.offset = (short)rel;
  a->insns[ jmp_pc ] = fd_sbpf_ulong( ins );
}

/* Emits a complete, loader-verified sBPF v0 dynamic shared object with
   .text, .rodata, .dynamic, .dynsym, .dynstr, .rel.dyn, and .shstrtab. */
static uchar *
build_sbpf_dynamic_elf( sbpf_asm_t const * a,
                        uchar const *      rodata,
                        ulong              rodata_sz,
                        ulong *            out_elf_sz ) {
  static char const shstrtab[] =
    "\0.text\0.rodata\0.dynamic\0.dynsym\0.dynstr\0.rel.dyn\0.shstrtab\0";
  uint const sh_off_text     =  1U;
  uint const sh_off_rodata   =  7U;
  uint const sh_off_dynamic  = 15U;
  uint const sh_off_dynsym   = 24U;
  uint const sh_off_dynstr   = 32U;
  uint const sh_off_reldyn   = 40U;
  uint const sh_off_shstrtab = 49U;

  char dynstr[ 256 ];
  uint sym_name_off[ 6 ] = {0};
  ulong dynstr_sz = 1UL;
  dynstr[0] = '\0';
  for( uint i = 0U; i < 5U; i++ ) {
    sym_name_off[ i + 1U ] = (uint)dynstr_sz;
    ulong slen = strlen( g_syscall_names[i] ) + 1UL;
    memcpy( dynstr + dynstr_sz, g_syscall_names[i], slen );
    dynstr_sz += slen;
  }

  ulong const ehdr_sz    = sizeof(fd_elf64_ehdr);
  ulong const phdr_off   = ehdr_sz;
  ulong const phdr_cnt   = 2UL;
  ulong const text_off   = fd_ulong_align_up( phdr_off + phdr_cnt * sizeof(fd_elf64_phdr), 8UL );
  ulong const text_sz    = a->insn_cnt * 8UL;
  ulong const ro_off     = fd_ulong_align_up( text_off + text_sz, 8UL );
  ulong const ro_actual  = rodata_sz ? rodata_sz : 8UL;
  ulong const dyn_off    = fd_ulong_align_up( ro_off + ro_actual, 8UL );
  ulong const dyn_cnt    = 8UL;
  ulong const dyn_sz     = dyn_cnt * sizeof(fd_elf64_dyn);
  ulong const dynsym_off = fd_ulong_align_up( dyn_off + dyn_sz, 8UL );
  ulong const dynsym_cnt = 6UL; /* null + 5 syscalls */
  ulong const dynsym_sz  = dynsym_cnt * sizeof(fd_elf64_sym);
  ulong const dynstr_off = dynsym_off + dynsym_sz;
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
  ph[0] = (fd_elf64_phdr){
    .p_type   = FD_ELF_PT_LOAD,
    .p_flags  = 5U, /* PF_R | PF_X */
    .p_offset = 0UL,
    .p_vaddr  = 0UL,
    .p_paddr  = 0UL,
    .p_filesz = load_end,
    .p_memsz  = load_end,
    .p_align  = 8UL,
  };
  ph[1] = (fd_elf64_phdr){
    .p_type   = FD_ELF_PT_DYNAMIC,
    .p_flags  = 4U,
    .p_offset = dyn_off,
    .p_vaddr  = dyn_off,
    .p_paddr  = dyn_off,
    .p_filesz = dyn_sz,
    .p_memsz  = dyn_sz,
    .p_align  = 8UL,
  };

  memcpy( buf + text_off, a->insns, text_sz );
  if( rodata && rodata_sz ) {
    memcpy( buf + ro_off, rodata, rodata_sz );
  }

  fd_elf64_dyn * dyn = (fd_elf64_dyn *)(buf + dyn_off);
  ulong di = 0UL;
  if( a->reloc_cnt > 0U ) {
    dyn[di++] = (fd_elf64_dyn){ .d_tag = FD_ELF_DT_REL,    .d_un = { .d_ptr = reldyn_off } };
    dyn[di++] = (fd_elf64_dyn){ .d_tag = FD_ELF_DT_RELSZ,  .d_un = { .d_val = reldyn_sz  } };
    dyn[di++] = (fd_elf64_dyn){ .d_tag = FD_ELF_DT_RELENT, .d_un = { .d_val = sizeof(fd_elf64_rel) } };
  }
  dyn[di++] = (fd_elf64_dyn){ .d_tag = FD_ELF_DT_SYMTAB, .d_un = { .d_ptr = dynsym_off } };
  dyn[di++] = (fd_elf64_dyn){ .d_tag = 11 /* DT_SYMENT */, .d_un = { .d_val = sizeof(fd_elf64_sym) } };
  dyn[di++] = (fd_elf64_dyn){ .d_tag = 5  /* DT_STRTAB */, .d_un = { .d_ptr = dynstr_off } };
  dyn[di++] = (fd_elf64_dyn){ .d_tag = 10 /* DT_STRSZ */,  .d_un = { .d_val = dynstr_sz  } };
  dyn[di++] = (fd_elf64_dyn){ .d_tag = FD_ELF_DT_NULL,   .d_un = { .d_val = 0UL        } };

  fd_elf64_sym * syms = (fd_elf64_sym *)(buf + dynsym_off);
  for( uint i = 1U; i <= 5U; i++ ) {
    syms[i] = (fd_elf64_sym){
      .st_name  = sym_name_off[i],
      .st_info  = 0x10U, /* STB_GLOBAL | STT_NOTYPE */
      .st_other = 0U,
      .st_shndx = 0U,
      .st_value = 0UL,
      .st_size  = 0UL,
    };
  }

  fd_elf64_rel * rels = (fd_elf64_rel *)(buf + reldyn_off);
  for( uint i = 0U; i < a->reloc_cnt; i++ ) {
    rels[i] = (fd_elf64_rel){
      .r_offset = text_off + (ulong)a->reloc_insn_idx[i] * 8UL,
      .r_info   = ((ulong)a->reloc_sym_idx[i] << 32UL) | (ulong)FD_ELF_R_BPF_64_32,
    };
  }

  memcpy( buf + dynstr_off, dynstr, dynstr_sz );
  memcpy( buf + shstr_off,  shstrtab, sizeof(shstrtab) );

  fd_elf64_shdr * sh = (fd_elf64_shdr *)(buf + shdr_off);
  sh[1] = (fd_elf64_shdr){ .sh_name=sh_off_text,     .sh_type=FD_ELF_SHT_PROGBITS, .sh_flags=0x6UL, .sh_addr=text_off,   .sh_offset=text_off,   .sh_size=text_sz,          .sh_addralign=8UL };
  sh[2] = (fd_elf64_shdr){ .sh_name=sh_off_rodata,   .sh_type=FD_ELF_SHT_PROGBITS, .sh_flags=0x2UL, .sh_addr=ro_off,     .sh_offset=ro_off,     .sh_size=ro_actual,        .sh_addralign=8UL };
  sh[3] = (fd_elf64_shdr){ .sh_name=sh_off_dynamic,  .sh_type=FD_ELF_SHT_DYNAMIC,  .sh_flags=0x2UL, .sh_addr=dyn_off,    .sh_offset=dyn_off,    .sh_size=dyn_sz,           .sh_link=5U, .sh_addralign=8UL, .sh_entsize=sizeof(fd_elf64_dyn) };
  sh[4] = (fd_elf64_shdr){ .sh_name=sh_off_dynsym,   .sh_type=FD_ELF_SHT_DYNSYM,   .sh_flags=0x2UL, .sh_addr=dynsym_off, .sh_offset=dynsym_off, .sh_size=dynsym_sz,        .sh_link=5U, .sh_addralign=8UL, .sh_entsize=sizeof(fd_elf64_sym) };
  sh[5] = (fd_elf64_shdr){ .sh_name=sh_off_dynstr,   .sh_type=FD_ELF_SHT_STRTAB,   .sh_flags=0x2UL, .sh_addr=dynstr_off, .sh_offset=dynstr_off, .sh_size=dynstr_sz,        .sh_addralign=1UL };
  sh[6] = (fd_elf64_shdr){ .sh_name=sh_off_reldyn,   .sh_type=FD_ELF_SHT_REL,      .sh_flags=0x2UL, .sh_addr=reldyn_off, .sh_offset=reldyn_off, .sh_size=reldyn_sz,        .sh_link=4U, .sh_addralign=8UL, .sh_entsize=sizeof(fd_elf64_rel) };
  sh[7] = (fd_elf64_shdr){ .sh_name=sh_off_shstrtab, .sh_type=FD_ELF_SHT_STRTAB,   .sh_flags=0x0UL, .sh_addr=0UL,        .sh_offset=shstr_off,  .sh_size=sizeof(shstrtab), .sh_addralign=1UL };

  /* Self-verify via Firedancer's real sBPF ELF loader before returning! */
  fd_sbpf_elf_info_t info;
  fd_sbpf_loader_config_t lcfg = { .elf_deploy_checks = 1, .sbpf_min_version = FD_SBPF_V0, .sbpf_max_version = FD_SBPF_V3 };
  int peek_err = fd_sbpf_elf_peek( &info, buf, total_sz, &lcfg );
  if( peek_err != FD_SBPF_ELF_SUCCESS ) {
    fprintf( stderr, "fd_sbpf_elf_peek failed: %d\n", peek_err );
    FD_TEST( peek_err == FD_SBPF_ELF_SUCCESS );
  }
  void * prog_mem = aligned_alloc( fd_sbpf_program_align(), fd_sbpf_program_footprint( &info ) );
  void * scratch  = malloc( total_sz );
  fd_sbpf_program_t * prog = fd_sbpf_program_new( prog_mem, &info, aligned_alloc( 8UL, info.bin_sz ) );
  int load_err = fd_sbpf_program_load( prog, buf, total_sz, FD_SBPF_SYSCALL_ALL, &lcfg, scratch, total_sz );
  if( load_err != FD_SBPF_ELF_SUCCESS ) {
    fprintf( stderr, "fd_sbpf_program_load failed: %d\n", load_err );
    FD_TEST( load_err == FD_SBPF_ELF_SUCCESS );
  }
  free( scratch );
  free( prog->rodata );
  free( prog_mem );

  *out_elf_sz = total_sz;
  return buf;
}

/* ============================================================================
 * Production Contract 1: AmmRouter
 *   - Walks 7 non-duplicate ABI v1 accounts:
 *     [0] trader (signer, writable)
 *     [1] pool_state (256B writable AMM pool reserves & state)
 *     [2] src_token_2022 (182B writable Token-2022 account)
 *     [3] mint_token_2022 (278B readonly Token-2022 TransferFeeConfig Mint)
 *     [4] dst_token_2022 (182B writable Token-2022 account)
 *     [5] token_2022_prog (readonly executable spl_token_2022.so)
 *     [6] amm_router_prog (readonly executable self)
 *   - Runs `loop_iters` constant-product AMM swap pricing rounds + sol_sha256
 *   - Recursively invokes itself via sol_invoke_signed_rust down to SIMD-0268
 *     stack depth 8, then invokes real 1.3 MiB spl_token_2022.so TransferChecked
 *     (tag=12) at full SIMD-0268 stack depth 9 (or triggers slippage revert
 *     returning 0x1771 to exercise multi-frame CPI rollback)!
 * ============================================================================ */
static uchar *
build_amm_router_elf( ulong * out_sz ) {
  sbpf_asm_t a;
  asm_init( &a, 1024UL );

  /* r6 = input cursor (r1 + 8), r9 = heap base 0x300000000, r7 = loop idx 0..6
     Heap layout:
       0x000..0x150: fd_vm_rust_account_info_t[7] (7 * 48 = 336B)
       0x200..0x2E0: fd_vm_rc_refcell_ref_t[7]    (7 * 32 = 224B)
       0x300..0x418: fd_vm_rc_refcell_vec_t[7]    (7 * 40 = 280B)
       0x480..0x4B8: saved account header vaddr[7] (7 * 8  =  56B)
       0x500..0x550: fd_vm_rust_instruction_t     (80B)
       0x580..0x680: fd_vm_rust_account_meta_t[7] (7 * 34 = 238B)
       0x700..0x720: child CPI instruction data   (32B)
       0x740..0x780: sol_sha256 fd_vm_vec_t + digest (64B) */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 6, 0, 0, 8U );
  asm_emit_lddw( &a, 9, 0x300000000UL );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 7, 0, 0, 0U );

  uint loop_accts = (uint)a.insn_cnt;
  /* Save hdr at [r9 + 0x480 + r7*8] */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 2, 7, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_LSH64_IMM, 2, 0, 0, 3U );
  asm_emit( &a, FD_SBPF_OP_ADD64_REG, 2, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_STXDW,     2, 6, 0x480, 0 );

  /* r8 = dlen = *(u64*)(r6 + 80) */
  asm_emit( &a, FD_SBPF_OP_LDXDW,     8, 6, 80, 0 );

  /* Build lamports_box at r3 = r9 + 0x200 + r7*32 */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 3, 7, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_LSH64_IMM, 3, 0, 0, 5U );
  asm_emit( &a, FD_SBPF_OP_ADD64_REG, 3, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 3, 0, 0, 0x200U );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 1U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     3, 0, 0,  0 ); /* strong = 1 */
  asm_emit( &a, FD_SBPF_OP_STXDW,     3, 0, 8,  0 ); /* weak   = 1 */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 6, 0,  0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0,  72U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     3, 0, 24, 0 ); /* addr = hdr + 72 */

  /* Build data_box at r4 = r9 + 0x300 + r7*40 */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 4, 7, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_MUL64_IMM, 4, 0, 0, 40U );
  asm_emit( &a, FD_SBPF_OP_ADD64_REG, 4, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 4, 0, 0, 0x300U );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 1U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     4, 0, 0,  0 ); /* strong = 1 */
  asm_emit( &a, FD_SBPF_OP_STXDW,     4, 0, 8,  0 ); /* weak   = 1 */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 6, 0,  0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0,  88U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     4, 0, 24, 0 ); /* addr = hdr + 88 */
  asm_emit( &a, FD_SBPF_OP_STXDW,     4, 8, 32, 0 ); /* len  = dlen */

  /* Build AccountInfo at r5 = r9 + r7*48 */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 5, 7, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_MUL64_IMM, 5, 0, 0, 48U );
  asm_emit( &a, FD_SBPF_OP_ADD64_REG, 5, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 6, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 8U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     5, 0, 0,  0 ); /* pubkey_addr */
  asm_emit( &a, FD_SBPF_OP_STXDW,     5, 3, 8,  0 ); /* lamports_box_addr */
  asm_emit( &a, FD_SBPF_OP_STXDW,     5, 4, 16, 0 ); /* data_box_addr */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 6, 0,  0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0,  40U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     5, 0, 24, 0 ); /* owner_addr */
  asm_emit( &a, FD_SBPF_OP_LDXB,      0, 6, 1,  0 );
  asm_emit( &a, FD_SBPF_OP_STXB,      5, 0, 40, 0 ); /* is_signer */
  asm_emit( &a, FD_SBPF_OP_LDXB,      0, 6, 2,  0 );
  asm_emit( &a, FD_SBPF_OP_STXB,      5, 0, 41, 0 ); /* is_writable */
  asm_emit( &a, FD_SBPF_OP_LDXB,      0, 6, 3,  0 );
  asm_emit( &a, FD_SBPF_OP_STXB,      5, 0, 42, 0 ); /* executable */

  /* Advance r6 += ((dlen + 7) & ~7) + 10336 */
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 7U );
  asm_emit( &a, FD_SBPF_OP_AND64_IMM, 8, 0, 0, (uint)-8 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 10336U );
  asm_emit( &a, FD_SBPF_OP_ADD64_REG, 6, 8, 0, 0 );

  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 7, 0, 0, 1U );
  uint jmp_more = asm_emit( &a, FD_SBPF_OP_JLT_IMM, 7, 0, 0, 7U );
  asm_patch_jmp( &a, jmp_more, loop_accts );

  /* r6 now points to instr_data_len; set r6 = instr_data = r6 + 8.
     r8 = pool_state data pointer = *(u64*)(r9 + 0x488) + 88 */
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 6, 0, 0, 8U );
  asm_emit( &a, FD_SBPF_OP_LDXDW,     8, 9, 0x488, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 88U );

  /* Constant-product AMM swap pricing loop (`u16 loop_iters` at [r6 + 2]) */
  asm_emit( &a, FD_SBPF_OP_LDXH,      7, 6, 2,  0 );
  asm_emit( &a, FD_SBPF_OP_LDXDW,     2, 8, 0,  0 ); /* reserve_x */
  asm_emit( &a, FD_SBPF_OP_LDXDW,     3, 8, 8,  0 ); /* reserve_y */
  asm_emit( &a, FD_SBPF_OP_OR64_IMM,  2, 0, 0,  0x100001U );
  asm_emit( &a, FD_SBPF_OP_OR64_IMM,  3, 0, 0,  0x200003U );
  asm_emit( &a, FD_SBPF_OP_LDXDW,     4, 6, 8,  0 ); /* amount_in */

  uint amm_done_jmp = asm_emit( &a, FD_SBPF_OP_JEQ_IMM, 7, 0, 0, 0U );
  uint amm_loop     = (uint)a.insn_cnt;
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 5, 2, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_MUL64_REG, 5, 3, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_REG, 2, 4, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_OR64_IMM,  2, 0, 0, 1U );
  asm_emit( &a, FD_SBPF_OP_DIV64_REG, 5, 2, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_XOR64_REG, 3, 5, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_OR64_IMM,  3, 0, 0, 3U );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 4, 0, 0, 17U );
  asm_emit( &a, FD_SBPF_OP_SUB64_IMM, 7, 0, 0, 1U );
  uint amm_back = asm_emit( &a, FD_SBPF_OP_JNE_IMM, 7, 0, 0, 0U );
  asm_patch_jmp( &a, amm_back, amm_loop );
  asm_patch_jmp( &a, amm_done_jmp, (uint)a.insn_cnt );

  /* Commit updated reserves & swap counter into pool_state (dirtying account 1) */
  asm_emit( &a, FD_SBPF_OP_STXDW,     8, 2, 0,  0 );
  asm_emit( &a, FD_SBPF_OP_STXDW,     8, 3, 8,  0 );
  asm_emit( &a, FD_SBPF_OP_LDXDW,     0, 8, 16, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0,  1U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     8, 0, 16, 0 );

  /* Invoke sol_sha256 on pool_state[0..32) -> pool_state[32..64) */
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 8, 0x740, 0 );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 32U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x748, 0 );
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 1, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 0x740U );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 1U );
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 3, 8, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 3, 0, 0, 32U );
  asm_emit_syscall( &a, SYM_SHA256 );

  /* Read remaining_depth = *(u8*)(r6 + 0) */
  asm_emit( &a, FD_SBPF_OP_LDXB, 7, 6, 0, 0 );
  uint leaf_jmp = asm_emit( &a, FD_SBPF_OP_JEQ_IMM, 7, 0, 0, 0U );

  /* --- RECURSIVE BRANCH (remaining_depth > 0): sol_invoke_signed_rust into self --- */
  /* Copy 24B instr_data to [r9 + 0x700] with remaining_depth - 1 */
  asm_emit( &a, FD_SBPF_OP_LDXDW,     0, 6, 0,  0 );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x700, 0 );
  asm_emit( &a, FD_SBPF_OP_LDXDW,     0, 6, 8,  0 );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x708, 0 );
  asm_emit( &a, FD_SBPF_OP_LDXDW,     0, 6, 16, 0 );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x710, 0 );
  asm_emit( &a, FD_SBPF_OP_SUB64_IMM, 7, 0, 0, 1U );
  asm_emit( &a, FD_SBPF_OP_STXB,      9, 7, 0x700, 0 );

  /* Populate fd_vm_rust_account_meta_t[7] at [r9 + 0x580] (34 bytes each) */
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 7, 0, 0, 0U );
  uint meta_loop = (uint)a.insn_cnt;
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 2, 7, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_LSH64_IMM, 2, 0, 0, 3U );
  asm_emit( &a, FD_SBPF_OP_ADD64_REG, 2, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_LDXDW,     3, 2, 0x480, 0 ); /* hdr_i */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 4, 7, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_MUL64_IMM, 4, 0, 0, 34U );
  asm_emit( &a, FD_SBPF_OP_ADD64_REG, 4, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 4, 0, 0, 0x580U );
  for( short kw = 0; kw < 32; kw = (short)(kw + 8) ) {
    asm_emit( &a, FD_SBPF_OP_LDXDW, 0, 3, (short)(8 + kw), 0 );
    asm_emit( &a, FD_SBPF_OP_STXDW, 4, 0, kw,              0 );
  }
  asm_emit( &a, FD_SBPF_OP_LDXB, 0, 3, 1,  0 );
  asm_emit( &a, FD_SBPF_OP_STXB, 4, 0, 32, 0 ); /* is_signer */
  asm_emit( &a, FD_SBPF_OP_LDXB, 0, 3, 2,  0 );
  asm_emit( &a, FD_SBPF_OP_STXB, 4, 0, 33, 0 ); /* is_writable */
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 7, 0, 0, 1U );
  uint meta_back = asm_emit( &a, FD_SBPF_OP_JLT_IMM, 7, 0, 0, 7U );
  asm_patch_jmp( &a, meta_back, meta_loop );

  /* Populate fd_vm_rust_instruction_t at [r9 + 0x500] targeting acct 6 (self) */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 0x580U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x500, 0 ); /* accounts.addr */
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 7U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x508, 0 ); /* accounts.cap */
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x510, 0 ); /* accounts.len */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 0x700U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x518, 0 ); /* data.addr */
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 24U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x520, 0 ); /* data.cap */
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x528, 0 ); /* data.len */
  asm_emit( &a, FD_SBPF_OP_LDXDW,     3, 9, 0x4B0, 0 ); /* hdr_6 (amm_router_prog) */
  for( short kw = 0; kw < 32; kw = (short)(kw + 8) ) {
    asm_emit( &a, FD_SBPF_OP_LDXDW, 0, 3, (short)(8 + kw),       0 );
    asm_emit( &a, FD_SBPF_OP_STXDW, 9, 0, (short)(0x530 + kw),   0 );
  }
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 1, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 0x500U );
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 2, 9, 0, 0 ); /* AccountInfo[0..7] at r9 + 0 */
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 7U );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 4, 0, 0, 0U );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 5, 0, 0, 0U );
  asm_emit_syscall( &a, SYM_INVOKE_SIGNED_RUST );
  asm_emit( &a, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );

  /* --- LEAF BRANCH (remaining_depth == 0, SIMD-0268 depth 8 -> depth 9 Token-2022 CPI) --- */
  asm_patch_jmp( &a, leaf_jmp, (uint)a.insn_cnt );
  asm_emit( &a, FD_SBPF_OP_LDXB, 0, 6, 1, 0 ); /* should_revert */
  uint no_rev_jmp = asm_emit( &a, FD_SBPF_OP_JEQ_IMM, 0, 0, 0, 0U );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0x1771U ); /* Custom(6001) slippage revert! */
  asm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );

  asm_patch_jmp( &a, no_rev_jmp, (uint)a.insn_cnt );
  /* Build 10-byte SPL Token-2022 TransferChecked payload at [r9 + 0x700]:
       u8 tag = 12, u64 amount = *(u64*)(r6 + 8), u8 decimals = 6
     and 4 AccountMetas: [src=2(wr), mint=3(ro), dst=4(wr), auth=0(ro,sig)] */
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 12U );
  asm_emit( &a, FD_SBPF_OP_STXB,      9, 0, 0x700, 0 );
  asm_emit( &a, FD_SBPF_OP_LDXDW,     0, 6, 8, 0 );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x701, 0 );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 6U );
  asm_emit( &a, FD_SBPF_OP_STXB,      9, 0, 0x709, 0 );

  uint const tok_accts[4] = { 2U, 3U, 4U, 0U };
  uchar const tok_sig [4] = { 0U, 0U, 0U, 1U };
  uchar const tok_wr  [4] = { 1U, 0U, 1U, 0U };
  for( uint m = 0U; m < 4U; m++ ) {
    short hdr_slot = (short)(0x480 + tok_accts[m] * 8U);
    short meta_off = (short)(0x580 + m * 34U);
    asm_emit( &a, FD_SBPF_OP_LDXDW, 3, 9, hdr_slot, 0 );
    for( short kw = 0; kw < 32; kw = (short)(kw + 8) ) {
      asm_emit( &a, FD_SBPF_OP_LDXDW, 0, 3, (short)(8 + kw),         0 );
      asm_emit( &a, FD_SBPF_OP_STXDW, 9, 0, (short)(meta_off + kw),  0 );
    }
    asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, tok_sig[m] );
    asm_emit( &a, FD_SBPF_OP_STXB,      9, 0, (short)(meta_off + 32), 0 );
    asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, tok_wr[m] );
    asm_emit( &a, FD_SBPF_OP_STXB,      9, 0, (short)(meta_off + 33), 0 );
  }

  /* Populate fd_vm_rust_instruction_t at [r9 + 0x500] targeting acct 5 (spl_token_2022.so) */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 0x580U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x500, 0 );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 4U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x508, 0 );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x510, 0 );
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 0x700U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x518, 0 );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 10U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x520, 0 );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x528, 0 );
  asm_emit( &a, FD_SBPF_OP_LDXDW,     3, 9, 0x4A8, 0 ); /* hdr_5 (token_2022_prog) */
  for( short kw = 0; kw < 32; kw = (short)(kw + 8) ) {
    asm_emit( &a, FD_SBPF_OP_LDXDW, 0, 3, (short)(8 + kw),       0 );
    asm_emit( &a, FD_SBPF_OP_STXDW, 9, 0, (short)(0x530 + kw),   0 );
  }
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 1, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 0x500U );
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 2, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 5U ); /* infos 0..4 cover trader, src, mint, dst */
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 4, 0, 0, 0U );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 5, 0, 0, 0U );
  asm_emit_syscall( &a, SYM_INVOKE_SIGNED_RUST );
  asm_emit( &a, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );

  uchar * elf = build_sbpf_dynamic_elf( &a, NULL, 0UL, out_sz );
  asm_free( &a );
  return elf;
}

/* ============================================================================
 * Production Contract 2: ReallocExotic
 *   - Accounts: [0] payer (0B data), [1] writable state_acct (dynamic size)
 *   - Instruction data (16B): u32 realloc_add (up to 10,240B), u32 rounds, u64 seed
 *   - Grows state_acct in-VM by +realloc_add bytes (AccountInfo::realloc) and
 *     writes verifiable words across the newly grown 10 KiB region.
 *   - Runs `rounds` iterations of sol_keccak256 + sol_poseidon (Bn254X5) +
 *     sol_alt_bn128_group_op (G1_MUL_BE + G1_ADD_BE), folding all cryptographic
 *     outputs into state_acct!
 * ============================================================================ */
static uchar *
build_realloc_exotic_elf( ulong * out_sz ) {
  sbpf_asm_t a;
  asm_init( &a, 1024UL );

  /* Walk acct 0 -> acct 1 -> instr_data */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 6, 0, 0, 8U ); /* acct0 hdr */
  asm_emit( &a, FD_SBPF_OP_LDXDW,     2, 6, 80, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, 7U );
  asm_emit( &a, FD_SBPF_OP_AND64_IMM, 2, 0, 0, (uint)-8 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, 10336U );
  asm_emit( &a, FD_SBPF_OP_ADD64_REG, 6, 2, 0, 0 );  /* r6 = acct1 hdr */

  asm_emit( &a, FD_SBPF_OP_LDXDW,     7, 6, 80, 0 ); /* r7 = old_dlen */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 8, 7, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 7U );
  asm_emit( &a, FD_SBPF_OP_AND64_IMM, 8, 0, 0, (uint)-8 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 10336U );
  asm_emit( &a, FD_SBPF_OP_ADD64_REG, 8, 6, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 8U ); /* r8 = instr_data */

  /* Perform in-VM AccountInfo::realloc (+realloc_add, up to +10,240 B!) */
  asm_emit( &a, FD_SBPF_OP_LDXW,      2, 8, 0, 0 );  /* realloc_add */
  asm_emit( &a, FD_SBPF_OP_LDXDW,     3, 8, 8, 0 );  /* seed */
  uint skip_realloc = asm_emit( &a, FD_SBPF_OP_JEQ_IMM, 2, 0, 0, 0U );
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 4, 7, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_REG, 4, 2, 0, 0 );  /* new_dlen */
  asm_emit( &a, FD_SBPF_OP_STXDW,     6, 4, 80, 0 ); /* *(u64*)(acct1_hdr + 80) = new_dlen */

  /* Fill grown region in 64-byte strides so every new cache line is dirtied & hashed */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 5, 6, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 5, 0, 0, 88U );
  asm_emit( &a, FD_SBPF_OP_ADD64_REG, 5, 7, 0, 0 );  /* cursor = data + old_dlen */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 6, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 88U );
  asm_emit( &a, FD_SBPF_OP_ADD64_REG, 0, 4, 0, 0 );  /* end = data + new_dlen */
  uint fill_loop = (uint)a.insn_cnt;
  uint fill_done = asm_emit( &a, FD_SBPF_OP_JGE_REG, 5, 0, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 3, 0, 0, 0x9e3779b9U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     5, 3, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 5, 0, 0, 64U );
  uint fill_back = asm_emit( &a, FD_SBPF_OP_JA, 0, 0, 0, 0 );
  asm_patch_jmp( &a, fill_back, fill_loop );
  asm_patch_jmp( &a, fill_done, (uint)a.insn_cnt );
  asm_patch_jmp( &a, skip_realloc, (uint)a.insn_cnt );

  /* Setup heap 0x300000000 workspace for Keccak256 + Poseidon + Alt_BN128:
       0x000..0x020: fd_vm_vec_t[2] -> [0x100, 32], [0x120, 32]
       0x100..0x140: two 32-byte field inputs (byte 31 masked & 0x0F for BN254)
       0x200..0x280: BN254 G1_ADD_BE / G1_MUL_BE buffer:
                     P0 = (x=1, y=2) in 64B big-endian at [0x200..0x240),
                     P1 / scalar at [0x240..0x280)
       0x300..0x340: output scratch */
  asm_emit_lddw( &a, 9, 0x300000000UL );
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 0x100U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x00, 0 );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 32U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x08, 0 );
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 0x120U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x10, 0 );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 32U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x18, 0 );

  asm_emit( &a, FD_SBPF_OP_LDXDW,     3, 8, 8, 0 ); /* seed */
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 3, 0x100, 0 );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 3, 0x120, 0 );

  /* BN254 generator G1 = (1, 2) in 64-byte big-endian at [0x200..0x240) and [0x240..0x280) */
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 1U );
  asm_emit( &a, FD_SBPF_OP_STXB,      9, 0, 0x21F, 0 ); /* x0 = 1 */
  asm_emit( &a, FD_SBPF_OP_STXB,      9, 0, 0x25F, 0 ); /* x1 = 1 */
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 2U );
  asm_emit( &a, FD_SBPF_OP_STXB,      9, 0, 0x23F, 0 ); /* y0 = 2 */
  asm_emit( &a, FD_SBPF_OP_STXB,      9, 0, 0x27F, 0 ); /* y1 = 2 */

  asm_emit( &a, FD_SBPF_OP_LDXW,      7, 8, 4, 0 ); /* r7 = crypto_rounds */
  uint crypto_done = asm_emit( &a, FD_SBPF_OP_JEQ_IMM, 7, 0, 0, 0U );

  uint crypto_loop = (uint)a.insn_cnt;
  /* 1. sol_keccak256(r9, 2, r9 + 0x100) */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 1, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 2U );
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 3, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 3, 0, 0, 0x100U );
  asm_emit_syscall( &a, SYM_KECCAK256 );

  /* Clamp top bytes & 0x0F so inputs are < BN254 prime */
  asm_emit( &a, FD_SBPF_OP_LDXB,      0, 9, 0x11F, 0 );
  asm_emit( &a, FD_SBPF_OP_AND64_IMM, 0, 0, 0, 0x0FU );
  asm_emit( &a, FD_SBPF_OP_STXB,      9, 0, 0x11F, 0 );
  asm_emit( &a, FD_SBPF_OP_LDXB,      0, 9, 0x13F, 0 );
  asm_emit( &a, FD_SBPF_OP_AND64_IMM, 0, 0, 0, 0x0FU );
  asm_emit( &a, FD_SBPF_OP_STXB,      9, 0, 0x13F, 0 );

  /* 2. sol_poseidon(params=0, endian=1[LE], vals=r9, vals_len=2, out=r9+0x120) */
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 1, 0, 0, 0U );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 1U );
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 3, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 4, 0, 0, 2U );
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 5, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 5, 0, 0, 0x120U );
  asm_emit_syscall( &a, SYM_POSEIDON );

  /* 3. sol_alt_bn128_group_op(G1_MUL_BE=2, in=r9+0x200 [64B point + 32B scalar], sz=96, out=r9+0x300)
        Store non-zero 32B big-endian scalar from poseidon output at [0x240..0x260) */
  asm_emit( &a, FD_SBPF_OP_LDXDW,     0, 9, 0x120, 0 );
  asm_emit( &a, FD_SBPF_OP_OR64_IMM,  0, 0, 0, 3U );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 1, 0, 0, 0U );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 1, 0x240, 0 );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 1, 0x248, 0 );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 1, 0x250, 0 );
  asm_emit( &a, FD_SBPF_OP_STXDW,     9, 0, 0x258, 0 );

  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 1, 0, 0, FD_VM_SYSCALL_SOL_ALT_BN128_G1_MUL_BE );
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 2, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, 0x200U );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 96U );
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 4, 9, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 4, 0, 0, 0x300U );
  asm_emit_syscall( &a, SYM_ALT_BN128 );

  /* Feed valid curve point [0x300..0x340) back into [0x200..0x240) for next round! */
  for( short kw = 0; kw < 64; kw = (short)(kw + 8) ) {
    asm_emit( &a, FD_SBPF_OP_LDXDW, 0, 9, (short)(0x300 + kw), 0 );
    asm_emit( &a, FD_SBPF_OP_STXDW, 9, 0, (short)(0x200 + kw), 0 );
  }

  asm_emit( &a, FD_SBPF_OP_SUB64_IMM, 7, 0, 0, 1U );
  uint crypto_back = asm_emit( &a, FD_SBPF_OP_JNE_IMM, 7, 0, 0, 0U );
  asm_patch_jmp( &a, crypto_back, crypto_loop );
  asm_patch_jmp( &a, crypto_done, (uint)a.insn_cnt );

  /* Commit combined Keccak + Poseidon + BN254 G1 digest into state_acct[0..64) */
  for( short kw = 0; kw < 32; kw = (short)(kw + 8) ) {
    asm_emit( &a, FD_SBPF_OP_LDXDW,     0, 9, (short)(0x120 + kw), 0 );
    asm_emit( &a, FD_SBPF_OP_LDXDW,     1, 9, (short)(0x200 + kw), 0 );
    asm_emit( &a, FD_SBPF_OP_XOR64_REG, 0, 1, 0, 0 );
    asm_emit( &a, FD_SBPF_OP_STXDW,     6, 0, (short)(88 + kw), 0 );
  }
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U );
  asm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );

  uchar * elf = build_sbpf_dynamic_elf( &a, NULL, 0UL, out_sz );
  asm_free( &a );
  return elf;
}

/* ============================================================================
 * Production Contract 3: Multi-Megabyte (1.6 MiB - 2.2 MiB) Cold / Upgradeable
 *   - Generates a realistic multi-megabyte ELF with `code_blocks` distinct
 *     multi-instruction basic blocks (~256 KiB .text) + 1.4-1.9 MiB .rodata
 *     and version_tag embedded into state output (proving live mid-span
 *     DeployWithMaxDataLen & Upgrade cache invalidation + 0.00 ms stall!).
 * ============================================================================ */
static uchar *
build_mega_cold_elf( ulong target_bytes, uint version_tag, ulong * out_sz ) {
  sbpf_asm_t a;
  ulong const target_insns = 32768UL; /* 256 KiB of real sBPF bytecode! */
  asm_init( &a, target_insns + 512UL );

  /* Walk acct 0 (payer) -> acct 1 (128B writable state) -> instr_data */
  asm_emit( &a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 6, 0, 0, 8U );
  asm_emit( &a, FD_SBPF_OP_LDXDW,     2, 6, 80, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, 7U );
  asm_emit( &a, FD_SBPF_OP_AND64_IMM, 2, 0, 0, (uint)-8 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, 10336U );
  asm_emit( &a, FD_SBPF_OP_ADD64_REG, 6, 2, 0, 0 ); /* r6 = acct1 hdr */

  asm_emit( &a, FD_SBPF_OP_LDXDW,     8, 6, 80, 0 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 7U );
  asm_emit( &a, FD_SBPF_OP_AND64_IMM, 8, 0, 0, (uint)-8 );
  asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 10344U );
  asm_emit( &a, FD_SBPF_OP_ADD64_REG, 8, 6, 0, 0 ); /* r8 = instr_data */

  asm_emit( &a, FD_SBPF_OP_LDXW,      7, 8, 0, 0 ); /* outer loop count */
  asm_emit( &a, FD_SBPF_OP_LDXDW,     2, 8, 8, 0 ); /* seed */
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 3, 0, 0, version_tag );

  /* Hot outer loop executing 128-instruction basic-block diamond per iteration */
  uint outer_done = asm_emit( &a, FD_SBPF_OP_JEQ_IMM, 7, 0, 0, 0U );
  uint outer_top  = (uint)a.insn_cnt;
  for( uint k = 0U; k < 16U; k++ ) {
    asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, 0x9e3779b9U + k * 37U + version_tag );
    asm_emit( &a, FD_SBPF_OP_MUL64_IMM, 3, 0, 0, 0x1000193U );
    asm_emit( &a, FD_SBPF_OP_XOR64_REG, 3, 2, 0, 0 );
    asm_emit( &a, FD_SBPF_OP_RSH64_IMM, 2, 0, 0, 3U );
    asm_emit( &a, FD_SBPF_OP_XOR64_REG, 2, 3, 0, 0 );
  }
  asm_emit( &a, FD_SBPF_OP_SUB64_IMM, 7, 0, 0, 1U );
  uint outer_back = asm_emit( &a, FD_SBPF_OP_JNE_IMM, 7, 0, 0, 0U );
  asm_patch_jmp( &a, outer_back, outer_top );
  asm_patch_jmp( &a, outer_done, (uint)a.insn_cnt );

  asm_emit( &a, FD_SBPF_OP_STXDW,     6, 2, 88, 0 );
  asm_emit( &a, FD_SBPF_OP_STXDW,     6, 3, 96, 0 );
  asm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0,  0U );
  asm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0,  0 );

  /* Emit additional reachable-format multi-block functions to push .text to 256 KiB */
  uint fn_seed = version_tag * 131U + 7U;
  while( a.insn_cnt + 16UL <= target_insns ) {
    asm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, 1, 0, 0 );
    asm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, fn_seed );
    uint j = asm_emit( &a, FD_SBPF_OP_JEQ_IMM, 2, 0, 0, fn_seed & 0xFFU );
    asm_emit( &a, FD_SBPF_OP_MUL64_IMM, 0, 0, 0, 17U );
    asm_emit( &a, FD_SBPF_OP_XOR64_REG, 0, 2, 0, 0 );
    asm_patch_jmp( &a, j, (uint)a.insn_cnt );
    asm_emit( &a, FD_SBPF_OP_ADD64_REG, 0, 3, 0, 0 );
    asm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );
    fn_seed += 257U;
  }

  ulong text_bytes = a.insn_cnt * 8UL;
  ulong ro_sz      = (target_bytes > text_bytes + 4096UL) ? (target_bytes - text_bytes - 1024UL) : 65536UL;
  ro_sz            = fd_ulong_align_up( ro_sz, 8UL );
  uchar * ro       = (uchar *)malloc( ro_sz );
  FD_TEST( ro );
  for( ulong i = 0UL; i < ro_sz; i += 8UL ) {
    ulong w = (i * 0x9e3779b97f4a7c15UL) ^ ((ulong)version_tag << 32UL);
    memcpy( ro + i, &w, 8UL );
  }

  uchar * elf = build_sbpf_dynamic_elf( &a, ro, ro_sz, out_sz );
  free( ro );
  asm_free( &a );
  return elf;
}

/* ============================================================================
 * Deterministic Keypairs, Account Builders & Signed Transaction Serializer
 * ============================================================================ */

typedef struct {
  uchar       priv[ 32 ];
  fd_pubkey_t pub;
} kp_t;

static void
derive_kp( kp_t * out, char const * domain, ulong idx, fd_sha512_t * sha ) {
  uchar seed_in[ 64 ] = {0};
  snprintf( (char *)seed_in, sizeof(seed_in), "emberdancer-span3-%s-%lu", domain, idx );
  fd_sha256_hash( seed_in, strlen( (char const *)seed_in ), out->priv );
  fd_ed25519_public_from_private( out->pub.uc, out->priv, sha );
}

static fd_pb_bytes_array_t *
alloc_pb_bytes( void const * src, ulong len ) {
  fd_pb_bytes_array_t * b = (fd_pb_bytes_array_t *)malloc( FD_PB_BYTES_ARRAY_T_ALLOCSIZE( len ) );
  FD_TEST( b );
  b->size = (uint)len;
  if( len && src ) memcpy( b->bytes, src, len );
  else if( len )   memset( b->bytes, 0,   len );
  return b;
}

static void
set_acct_state( fd_exec_test_acct_state_t * dst,
                fd_pubkey_t const *         addr,
                fd_pubkey_t const *         owner,
                ulong                       lamports,
                int                         executable,
                void const *                data,
                ulong                       data_len ) {
  memset( dst, 0, sizeof(*dst) );
  memcpy( dst->address, addr->uc,  32UL );
  memcpy( dst->owner,   owner->uc, 32UL );
  dst->lamports        = lamports;
  dst->executable      = executable ? true : false;
  dst->which_data_repr = FD_EXEC_TEST_ACCT_STATE_DATA_TAG;
  dst->data_repr.data  = alloc_pb_bytes( data, data_len );
}

/* Creates BPFLoaderUpgradeable Program (36B) + ProgramData (45B + max_data_len) pair */
static void
add_upgradeable_program( fd_exec_test_acct_state_t * accts,
                         uint *                      io_cnt,
                         fd_pubkey_t const *         prog_id,
                         fd_pubkey_t const *         authority,
                         uchar const *               elf,
                         ulong                       elf_sz,
                         ulong                       max_data_len,
                         ulong                       deploy_slot,
                         fd_pubkey_t *               out_progdata_id ) {
  uchar const * seeds[1] = { prog_id->uc };
  ulong         seed_sz  = 32UL;
  uchar         bump     = 0U;
  uint          cerr     = 0U;
  FD_TEST( fd_pubkey_find_program_address(
      &fd_solana_bpf_loader_upgradeable_program_id, 1UL, seeds, &seed_sz,
      out_progdata_id, &bump, &cerr ) == 0 );

  uchar prog_bytes[ 36 ] = {0};
  uint const disc_prog = 2U; /* FD_BPF_STATE_PROGRAM */
  memcpy( prog_bytes + 0, &disc_prog,          4UL  );
  memcpy( prog_bytes + 4, out_progdata_id->uc, 32UL );
  set_acct_state( &accts[ (*io_cnt)++ ], prog_id, &fd_solana_bpf_loader_upgradeable_program_id,
                  50000000UL, 1, prog_bytes, sizeof(prog_bytes) );

  FD_TEST( max_data_len >= elf_sz );
  ulong pd_total = 45UL + max_data_len;
  uchar * pd_buf = (uchar *)calloc( 1UL, pd_total );
  FD_TEST( pd_buf );
  uint const disc_pd = 3U; /* FD_BPF_STATE_PROGRAM_DATA */
  memcpy( pd_buf + 0,  &disc_pd,     4UL );
  memcpy( pd_buf + 4,  &deploy_slot, 8UL );
  pd_buf[ 12 ] = authority ? 1U : 0U;
  if( authority ) memcpy( pd_buf + 13, authority->uc, 32UL );
  memcpy( pd_buf + 45, elf, elf_sz );
  set_acct_state( &accts[ (*io_cnt)++ ], out_progdata_id, &fd_solana_bpf_loader_upgradeable_program_id,
                  50000000000UL /* 50 SOL rent-exempt */, 0, pd_buf, pd_total );
  free( pd_buf );
}

/* Creates BPFLoaderUpgradeable Buffer account (37B + elf_sz) */
static void
add_upgradeable_buffer( fd_exec_test_acct_state_t * accts,
                        uint *                      io_cnt,
                        fd_pubkey_t const *         buf_id,
                        fd_pubkey_t const *         authority,
                        uchar const *               elf,
                        ulong                       elf_sz ) {
  ulong tot = 37UL + elf_sz;
  uchar * b = (uchar *)calloc( 1UL, tot );
  FD_TEST( b );
  uint const disc_buf = 1U; /* FD_BPF_STATE_BUFFER */
  memcpy( b + 0, &disc_buf, 4UL );
  b[ 4 ] = 1U;
  memcpy( b + 5, authority->uc, 32UL );
  memcpy( b + 37, elf, elf_sz );
  set_acct_state( &accts[ (*io_cnt)++ ], buf_id, &fd_solana_bpf_loader_upgradeable_program_id,
                  50000000000UL /* 50 SOL */, 0, b, tot );
  free( b );
}

/* Builds a 278-byte SPL Token-2022 Mint with TransferFeeConfig (50 bps = 0.50%) */
static void
init_token2022_mint_278( uchar out[ 278 ], fd_pubkey_t const * auth ) {
  memset( out, 0, 278UL );
  uint const copt_some = 1U;
  ulong const supply   = 1000000000000000UL;
  memcpy( out + 0,  &copt_some, 4UL );
  memcpy( out + 4,  auth->uc,   32UL );
  memcpy( out + 36, &supply,    8UL );
  out[ 44 ] = 6U; /* decimals = 6 */
  out[ 45 ] = 1U; /* is_initialized = true */
  out[ 165 ] = 1U; /* AccountType::Mint = 1 */
  ushort const ext_tag = 1U;   /* TransferFeeConfig */
  ushort const ext_len = 108U;
  memcpy( out + 166, &ext_tag, 2UL );
  memcpy( out + 168, &ext_len, 2UL );
  /* older_transfer_fee at 170+72 = 242, newer_transfer_fee at 170+90 = 260 */
  ulong const epoch0  = 0UL;
  ulong const max_fee = 1000000000UL;
  ushort const bps    = 50U;
  memcpy( out + 242, &epoch0,  8UL );
  memcpy( out + 250, &max_fee, 8UL );
  memcpy( out + 258, &bps,     2UL );
  memcpy( out + 260, &epoch0,  8UL );
  memcpy( out + 268, &max_fee, 8UL );
  memcpy( out + 276, &bps,     2UL );
}

/* Builds a 182-byte SPL Token-2022 Account with TransferFeeAmount + ImmutableOwner */
static void
init_token2022_acct_182( uchar out[ 182 ], fd_pubkey_t const * mint, fd_pubkey_t const * owner, ulong amount ) {
  memset( out, 0, 182UL );
  memcpy( out + 0,  mint->uc,  32UL );
  memcpy( out + 32, owner->uc, 32UL );
  memcpy( out + 64, &amount,   8UL );
  out[ 108 ] = 1U;  /* AccountState::Initialized */
  out[ 165 ] = 2U;  /* AccountType::Account = 2 */
  ushort const tag_fee = 2U, len_fee = 8U; /* TransferFeeAmount */
  ushort const tag_imm = 7U, len_imm = 0U; /* ImmutableOwner (brings total to 182B!) */
  memcpy( out + 166, &tag_fee, 2UL );
  memcpy( out + 168, &len_fee, 2UL );
  memcpy( out + 178, &tag_imm, 2UL );
  memcpy( out + 180, &len_imm, 2UL );
}

/* Serializes & genuinely Ed25519-signs a Legacy transaction, populating both
   SanitizedTransaction protobuf AND raw wire bytes for SVMWIRE1! */
typedef struct {
  uint          prog_idx;
  uint          acct_cnt;
  uint          accts[ 16 ];
  uchar const * data;
  ulong         data_len;
} tx_ix_spec_t;

static void
encode_compact_u16( uchar * dst, ulong * off, uint val ) {
  if( val < 0x80U ) {
    dst[ (*off)++ ] = (uchar)val;
  } else if( val < 0x4000U ) {
    dst[ (*off)++ ] = (uchar)((val & 0x7FU) | 0x80U);
    dst[ (*off)++ ] = (uchar)(val >> 7U);
  } else {
    dst[ (*off)++ ] = (uchar)((val & 0x7FU) | 0x80U);
    dst[ (*off)++ ] = (uchar)(((val >> 7U) & 0x7FU) | 0x80U);
    dst[ (*off)++ ] = (uchar)(val >> 14U);
  }
}

static void
build_signed_tx( fd_exec_test_sanitized_transaction_t * out_pb,
                 uchar                                  out_wire[ 1232 ],
                 ushort *                               out_wire_len,
                 uint                                   num_req_sigs,
                 uint                                   num_ro_signed,
                 uint                                   num_ro_unsigned,
                 uint                                   key_cnt,
                 fd_pubkey_t const *                    keys,
                 kp_t const * const *                   signers,
                 uchar const                            recent_blockhash[ 32 ],
                 uint                                   ix_cnt,
                 tx_ix_spec_t const *                   ixs,
                 fd_sha512_t *                          sha ) {
  /* 1. Serialize canonical Legacy message bytes for genuine Ed25519 signing */
  uchar msg[ 1232 ];
  ulong moff = 0UL;
  msg[ moff++ ] = (uchar)num_req_sigs;
  msg[ moff++ ] = (uchar)num_ro_signed;
  msg[ moff++ ] = (uchar)num_ro_unsigned;
  encode_compact_u16( msg, &moff, key_cnt );
  for( uint i = 0U; i < key_cnt; i++ ) {
    memcpy( msg + moff, keys[i].uc, 32UL );
    moff += 32UL;
  }
  memcpy( msg + moff, recent_blockhash, 32UL );
  moff += 32UL;
  encode_compact_u16( msg, &moff, ix_cnt );
  for( uint i = 0U; i < ix_cnt; i++ ) {
    msg[ moff++ ] = (uchar)ixs[i].prog_idx;
    encode_compact_u16( msg, &moff, ixs[i].acct_cnt );
    for( uint j = 0U; j < ixs[i].acct_cnt; j++ ) {
      msg[ moff++ ] = (uchar)ixs[i].accts[j];
    }
    encode_compact_u16( msg, &moff, (uint)ixs[i].data_len );
    if( ixs[i].data_len ) {
      memcpy( msg + moff, ixs[i].data, ixs[i].data_len );
      moff += ixs[i].data_len;
    }
  }

  /* 2. Sign message with every required Ed25519 signer and build raw wire tx */
  ulong woff = 0UL;
  encode_compact_u16( out_wire, &woff, num_req_sigs );
  memset( out_pb, 0, sizeof(*out_pb) );
  out_pb->has_message      = true;
  out_pb->signatures_count = num_req_sigs;
  out_pb->signatures       = (fd_pb_bytes_array_t **)calloc( num_req_sigs, sizeof(void *) );

  for( uint s = 0U; s < num_req_sigs; s++ ) {
    uchar sig[ 64 ];
    fd_ed25519_sign( sig, msg, moff, signers[s]->pub.uc, signers[s]->priv, sha );
    FD_TEST( fd_ed25519_verify( msg, moff, sig, signers[s]->pub.uc, sha ) == FD_ED25519_SUCCESS );
    out_pb->signatures[s] = alloc_pb_bytes( sig, 64UL );
    memcpy( out_wire + woff, sig, 64UL );
    woff += 64UL;
  }
  FD_TEST( woff + moff <= 1232UL );
  memcpy( out_wire + woff, msg, moff );
  woff += moff;
  *out_wire_len = (ushort)woff;

  fd_sha256_hash( msg, moff, out_pb->message_hash );

  /* 3. Populate SanitizedTransaction protobuf */
  fd_exec_test_transaction_message_t * pm = &out_pb->message;
  pm->version                             = FD_EXEC_TEST_TRANSACTION_VERSION_TRANSACTION_VERSION_LEGACY;
  pm->has_header                          = true;
  pm->header.num_required_signatures      = num_req_sigs;
  pm->header.num_readonly_signed_accounts = num_ro_signed;
  pm->header.num_readonly_unsigned_accounts = num_ro_unsigned;
  pm->account_keys_count                  = key_cnt;
  pm->account_keys                        = (fd_pb_bytes_array_t **)calloc( key_cnt, sizeof(void *) );
  for( uint i = 0U; i < key_cnt; i++ ) {
    pm->account_keys[i] = alloc_pb_bytes( keys[i].uc, 32UL );
  }
  memcpy( pm->recent_blockhash, recent_blockhash, 32UL );
  pm->instructions_count = ix_cnt;
  pm->instructions = (fd_exec_test_compiled_instruction_t *)calloc( ix_cnt, sizeof(fd_exec_test_compiled_instruction_t) );
  for( uint i = 0U; i < ix_cnt; i++ ) {
    pm->instructions[i].program_id_index = ixs[i].prog_idx;
    pm->instructions[i].accounts_count   = ixs[i].acct_cnt;
    pm->instructions[i].accounts         = (uint *)calloc( ixs[i].acct_cnt, sizeof(uint) );
    for( uint j = 0U; j < ixs[i].acct_cnt; j++ ) pm->instructions[i].accounts[j] = ixs[i].accts[j];
    pm->instructions[i].data = alloc_pb_bytes( ixs[i].data, ixs[i].data_len );
  }
}

static uchar *
read_whole_file( char const * path, ulong * out_sz ) {
  FILE * f = fopen( path, "rb" );
  if( !f ) { fprintf( stderr, "error: cannot open '%s': %s\n", path, strerror(errno) ); exit(1); }
  FD_TEST( fseek( f, 0L, SEEK_END ) == 0 );
  long sz = ftell( f );
  FD_TEST( sz > 0L && fseek( f, 0L, SEEK_SET ) == 0 );
  uchar * buf = (uchar *)malloc( (size_t)sz );
  FD_TEST( buf && fread( buf, 1UL, (size_t)sz, f ) == (size_t)sz );
  fclose( f );
  *out_sz = (ulong)sz;
  return buf;
}

static void
write_whole_file( char const * path, void const * data, ulong sz ) {
  FILE * f = fopen( path, "wb" );
  if( !f ) { fprintf( stderr, "error: cannot write '%s': %s\n", path, strerror(errno) ); exit(1); }
  FD_TEST( fwrite( data, 1UL, (size_t)sz, f ) == (size_t)sz );
  fclose( f );
}

int
main( int argc, char ** argv ) {
  char const * seed_path  = NULL;
  char const * tok22_path = NULL;
  char const * compat_so  = NULL;
  char const * out_dir    = NULL;
  uint         num_blocks = 32U;

  for( int i = 1; i < argc; i++ ) {
    if( !strcmp( argv[i], "--seed-blockctx" ) && i + 1 < argc ) seed_path  = argv[++i];
    else if( !strcmp( argv[i], "--spl-token-2022" ) && i + 1 < argc ) tok22_path = argv[++i];
    else if( !strcmp( argv[i], "--compat-so" ) && i + 1 < argc ) compat_so  = argv[++i];
    else if( !strcmp( argv[i], "--out-dir" ) && i + 1 < argc ) out_dir    = argv[++i];
    else if( !strcmp( argv[i], "--blocks" ) && i + 1 < argc ) num_blocks = (uint)atoi( argv[++i] );
    else {
      fprintf( stderr, "usage: %s --seed-blockctx <block.blockctx> --spl-token-2022 <spl_token_2022.so> --compat-so <libfd_exec_sol_compat.so> --out-dir <dir> [--blocks 32]\n", argv[0] );
      return 1;
    }
  }
  if( !seed_path || !tok22_path || !compat_so || !out_dir ) {
    fprintf( stderr, "error: --seed-blockctx, --spl-token-2022, --compat-so, and --out-dir are required\n" );
    return 1;
  }
  (void)mkdir( out_dir, 0755 );

  /* Decode seed mainnet BlockContext for real Epoch 1117 sysvars, stakes & features */
  ulong   seed_raw_sz = 0UL;
  uchar * seed_raw    = read_whole_file( seed_path, &seed_raw_sz );
  ulong   spad_cap    = 1024UL << 20; /* 1 GiB scratch for protobuf decode/encode */
  void *  spad_mem    = aligned_alloc( fd_spad_align(), fd_spad_footprint( spad_cap ) );
  FD_TEST( spad_mem );
  fd_spad_t * spad    = fd_spad_join( fd_spad_new( spad_mem, spad_cap ) );
  fd_spad_push( spad );

  fd_exec_test_block_context_t seed_ctx[1] = {0};
  FD_TEST( fd_pb_decode( &fd_exec_test_block_context_desc, seed_ctx, seed_raw, seed_raw_sz, spad ) );
  free( seed_raw );

  ulong   tok22_sz  = 0UL;
  uchar * tok22_elf = read_whole_file( tok22_path, &tok22_sz );

  /* Build custom sBPF ELFs and self-verify with fd_sbpf_program_load */
  ulong   amm_elf_sz = 0UL, real_elf_sz = 0UL, cold_a_sz = 0UL, cold_b_sz = 0UL, upg_v1_sz = 0UL, upg_v2_sz = 0UL, cold_a2_sz = 0UL;
  uchar * amm_elf     = build_amm_router_elf( &amm_elf_sz );
  uchar * real_elf    = build_realloc_exotic_elf( &real_elf_sz );
  uchar * cold_a_elf  = build_mega_cold_elf( 1680000UL /* 1.60 MiB */, 0xA1U, &cold_a_sz );
  uchar * cold_b_elf  = build_mega_cold_elf( 2250000UL /* 2.15 MiB */, 0xB2U, &cold_b_sz );
  uchar * upg_v1_elf  = build_mega_cold_elf(  524288UL /* 0.50 MiB */, 0x11U, &upg_v1_sz );
  uchar * upg_v2_elf  = build_mega_cold_elf( 2100000UL /* 2.00 MiB */, 0x22U, &upg_v2_sz );
  uchar * cold_a2_elf = build_mega_cold_elf( 1940000UL /* 1.85 MiB */, 0xA2U, &cold_a2_sz );

  fprintf( stderr, "[gen_stress_span] Verified ELFs: spl_token_2022=%luB amm_router=%luB realloc_exotic=%luB coldA=%luB coldB=%luB upgV2=%luB\n",
           tok22_sz, amm_elf_sz, real_elf_sz, cold_a_sz, cold_b_sz, upg_v2_sz );

  fd_sha512_t _sha[1];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );

  /* Deterministic keypairs & program IDs */
  #define N_TRADERS (128U)
  kp_t traders[ N_TRADERS ];
  for( uint i = 0U; i < N_TRADERS; i++ ) derive_kp( &traders[i], "trader", i, sha );
  kp_t upg_auth;
  derive_kp( &upg_auth, "upgrade-auth", 0UL, sha );

  fd_pubkey_t tok22_prog_id;
  FD_TEST( fd_base58_decode_32( "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", tok22_prog_id.uc ) );

  kp_t kp_tmp;
  derive_kp( &kp_tmp, "prog-amm",    0, sha ); fd_pubkey_t amm_prog_id    = kp_tmp.pub;
  derive_kp( &kp_tmp, "prog-real",   0, sha ); fd_pubkey_t real_prog_id   = kp_tmp.pub;
  derive_kp( &kp_tmp, "prog-cold-a", 0, sha ); fd_pubkey_t cold_a_prog_id = kp_tmp.pub;
  derive_kp( &kp_tmp, "prog-cold-b", 0, sha ); fd_pubkey_t cold_b_prog_id = kp_tmp.pub;
  derive_kp( &kp_tmp, "prog-upg",    0, sha ); fd_pubkey_t upg_prog_id    = kp_tmp.pub;
  derive_kp( &kp_tmp, "buf-cold-a",  0, sha ); fd_pubkey_t buf_cold_a_id  = kp_tmp.pub;
  derive_kp( &kp_tmp, "buf-cold-a2", 0, sha ); fd_pubkey_t buf_cold_a2_id = kp_tmp.pub;
  derive_kp( &kp_tmp, "buf-cold-b",  0, sha ); fd_pubkey_t buf_cold_b_id  = kp_tmp.pub;
  derive_kp( &kp_tmp, "buf-upg-v2",  0, sha ); fd_pubkey_t buf_upg_v2_id  = kp_tmp.pub;
  derive_kp( &kp_tmp, "tok22-mint",  0, sha ); fd_pubkey_t mint_id        = kp_tmp.pub;

  fd_pubkey_t src_tok_id[ N_TRADERS ], dst_tok_id[ N_TRADERS ];
  fd_pubkey_t pool_id[ N_TRADERS ], real_state_id[ N_TRADERS ];
  fd_pubkey_t cold_a_state[ N_TRADERS ], cold_b_state[ N_TRADERS ], upg_state[ N_TRADERS ];
  fd_pubkey_t vote_acct_id[ 16 ];
  kp_t        vote_node_kp[ 16 ];

  for( uint i = 0U; i < N_TRADERS; i++ ) {
    derive_kp( &kp_tmp, "src-tok",  i, sha ); src_tok_id[i]    = kp_tmp.pub;
    derive_kp( &kp_tmp, "dst-tok",  i, sha ); dst_tok_id[i]    = kp_tmp.pub;
    derive_kp( &kp_tmp, "amm-pool", i, sha ); pool_id[i]       = kp_tmp.pub;
    derive_kp( &kp_tmp, "real-st",  i, sha ); real_state_id[i] = kp_tmp.pub;
    derive_kp( &kp_tmp, "colda-st", i, sha ); cold_a_state[i]  = kp_tmp.pub;
    derive_kp( &kp_tmp, "coldb-st", i, sha ); cold_b_state[i]  = kp_tmp.pub;
    derive_kp( &kp_tmp, "upg-st",   i, sha ); upg_state[i]     = kp_tmp.pub;
  }
  for( uint i = 0U; i < 16U; i++ ) {
    derive_kp( &kp_tmp,          "vote-acct", i, sha ); vote_acct_id[i] = kp_tmp.pub;
    derive_kp( &vote_node_kp[i], "vote-node", i, sha );
  }

  /* Filter seed acct_states: keep all sysvars, Vote accounts, and Stake accounts */
  uint const max_slot0_accts = seed_ctx->acct_states_count + 2048U;
  fd_exec_test_acct_state_t * slot0_accts = (fd_exec_test_acct_state_t *)calloc( max_slot0_accts, sizeof(fd_exec_test_acct_state_t) );
  uint slot0_cnt = 0U;
  for( uint i = 0U; i < seed_ctx->acct_states_count; i++ ) {
    fd_exec_test_acct_state_t const * sa = &seed_ctx->acct_states[i];
    if( !memcmp( sa->owner, fd_sysvar_owner_id.uc,             32UL ) ||
        !memcmp( sa->owner, fd_solana_native_loader_id.uc,     32UL ) ||
        !memcmp( sa->owner, fd_solana_vote_program_id.uc,      32UL ) ||
        !memcmp( sa->owner, fd_solana_stake_program_id.uc,     32UL ) ||
        !memcmp( sa->owner, fd_solana_feature_program_id.uc,   32UL ) ) {
      slot0_accts[ slot0_cnt++ ] = *sa;
    }
  }

  /* Add our traders, upgrade authority, programs, buffers, Token-2022 mint/accounts, pools & states */
  for( uint i = 0U; i < N_TRADERS; i++ ) {
    set_acct_state( &slot0_accts[ slot0_cnt++ ], &traders[i].pub, &fd_solana_system_program_id,
                    200000000000UL /* 200 SOL */, 0, NULL, 0UL );
  }
  set_acct_state( &slot0_accts[ slot0_cnt++ ], &upg_auth.pub, &fd_solana_system_program_id,
                  500000000000UL /* 500 SOL */, 0, NULL, 0UL );

  fd_pubkey_t tok22_pd, amm_pd, real_pd, upg_pd, cold_a_pd, cold_b_pd;
  add_upgradeable_program( slot0_accts, &slot0_cnt, &tok22_prog_id, NULL,          tok22_elf,  tok22_sz,    tok22_sz,  1UL, &tok22_pd );
  add_upgradeable_program( slot0_accts, &slot0_cnt, &amm_prog_id,   NULL,          amm_elf,    amm_elf_sz,  amm_elf_sz,1UL, &amm_pd   );
  add_upgradeable_program( slot0_accts, &slot0_cnt, &real_prog_id,  NULL,          real_elf,   real_elf_sz, real_elf_sz,1UL,&real_pd  );
  add_upgradeable_program( slot0_accts, &slot0_cnt, &upg_prog_id,   &upg_auth.pub, upg_v1_elf, upg_v1_sz,   2400000UL, 1UL, &upg_pd   );

  /* Uninitialized 36B Program accounts + pre-staged multi-MB Buffers for live mid-span Deploy & Upgrade! */
  uchar zero_prog[ 36 ] = {0};
  set_acct_state( &slot0_accts[ slot0_cnt++ ], &cold_a_prog_id, &fd_solana_bpf_loader_upgradeable_program_id,
                  50000000UL, 0, zero_prog, sizeof(zero_prog) );
  set_acct_state( &slot0_accts[ slot0_cnt++ ], &cold_b_prog_id, &fd_solana_bpf_loader_upgradeable_program_id,
                  50000000UL, 0, zero_prog, sizeof(zero_prog) );
  {
    uchar const * s_a[1] = { cold_a_prog_id.uc };
    uchar const * s_b[1] = { cold_b_prog_id.uc };
    ulong slen = 32UL; uchar bump = 0U; uint cerr = 0U;
    FD_TEST( !fd_pubkey_find_program_address( &fd_solana_bpf_loader_upgradeable_program_id, 1UL, s_a, &slen, &cold_a_pd, &bump, &cerr ) );
    FD_TEST( !fd_pubkey_find_program_address( &fd_solana_bpf_loader_upgradeable_program_id, 1UL, s_b, &slen, &cold_b_pd, &bump, &cerr ) );
  }
  add_upgradeable_buffer( slot0_accts, &slot0_cnt, &buf_cold_a_id,  &upg_auth.pub, cold_a_elf,  cold_a_sz  );
  add_upgradeable_buffer( slot0_accts, &slot0_cnt, &buf_cold_a2_id, &upg_auth.pub, cold_a2_elf, cold_a2_sz );
  add_upgradeable_buffer( slot0_accts, &slot0_cnt, &buf_cold_b_id,  &upg_auth.pub, cold_b_elf,  cold_b_sz  );
  add_upgradeable_buffer( slot0_accts, &slot0_cnt, &buf_upg_v2_id, &upg_auth.pub, upg_v2_elf, upg_v2_sz );

  uchar mint_bytes[ 278 ];
  init_token2022_mint_278( mint_bytes, &upg_auth.pub );
  set_acct_state( &slot0_accts[ slot0_cnt++ ], &mint_id, &tok22_prog_id, 50000000UL, 0, mint_bytes, sizeof(mint_bytes) );

  uchar pool_init[ 256 ] = {0};
  ulong rx0 = 500000000000UL, ry0 = 500000000000UL;
  memcpy( pool_init + 0, &rx0, 8UL );
  memcpy( pool_init + 8, &ry0, 8UL );
  uchar st64_init[ 64 ]   = {0};
  uchar st128_init[ 128 ] = {0};

  for( uint i = 0U; i < N_TRADERS; i++ ) {
    uchar ta[ 182 ], tb[ 182 ];
    init_token2022_acct_182( ta, &mint_id, &traders[i].pub, 1000000000000UL );
    init_token2022_acct_182( tb, &mint_id, &traders[i].pub, 1000000000000UL );
    set_acct_state( &slot0_accts[ slot0_cnt++ ], &src_tok_id[i],    &tok22_prog_id,  50000000UL,   0, ta,         182UL );
    set_acct_state( &slot0_accts[ slot0_cnt++ ], &dst_tok_id[i],    &tok22_prog_id,  50000000UL,   0, tb,         182UL );
    set_acct_state( &slot0_accts[ slot0_cnt++ ], &pool_id[i],       &amm_prog_id,    50000000UL,   0, pool_init,  256UL );
    set_acct_state( &slot0_accts[ slot0_cnt++ ], &real_state_id[i], &real_prog_id,   10000000000UL,0, st64_init,   64UL );
    set_acct_state( &slot0_accts[ slot0_cnt++ ], &cold_a_state[i],  &cold_a_prog_id, 50000000UL,   0, st128_init, 128UL );
    set_acct_state( &slot0_accts[ slot0_cnt++ ], &cold_b_state[i],  &cold_b_prog_id, 50000000UL,   0, st128_init, 128UL );
    set_acct_state( &slot0_accts[ slot0_cnt++ ], &upg_state[i],     &upg_prog_id,    50000000UL,   0, st128_init, 128UL );
  }
  uchar vote_uninit[ 3762 ] = {0};
  for( uint i = 0U; i < 16U; i++ ) {
    set_acct_state( &slot0_accts[ slot0_cnt++ ], &vote_acct_id[i],     &fd_solana_vote_program_id,   5000000000UL, 0, vote_uninit, sizeof(vote_uninit) );
    set_acct_state( &slot0_accts[ slot0_cnt++ ], &vote_node_kp[i].pub, &fd_solana_system_program_id, 5000000000UL, 0, NULL,        0UL );
  }

  /* Filter features: keep mainnet features while omitting disable_sbpf_v0_v1_v2_deployment
     and reduce_slot_time_to_* so 100M CU 400ms block limits & v0/v3 deploys are active! */
  fd_features_t fbm[1];
  memset( fbm, 0xFF, sizeof(fbm) ); /* FD_FEATURE_DISABLED == ULONG_MAX */
  for( uint i = 0U; i < seed_ctx->bank.features.features_count; i++ ) {
    ulong id = seed_ctx->bank.features.features[i];
    fd_feature_id_t const * fid = fd_feature_iter_init();
    for( ; !fd_feature_iter_done( fid ); fid = fd_feature_iter_next( fid ) ) {
      ulong prefix = 0UL;
      memcpy( &prefix, fid->id.uc, 8UL );
      if( prefix == id ) {
        if( fid->index == offsetof(fd_features_t, disable_sbpf_v0_v1_v2_deployment) / sizeof(ulong) ||
            fid->index == offsetof(fd_features_t, reduce_slot_time_to_350ms) / sizeof(ulong) ||
            fid->index == offsetof(fd_features_t, reduce_slot_time_to_300ms) / sizeof(ulong) ||
            fid->index == offsetof(fd_features_t, reduce_slot_time_to_250ms) / sizeof(ulong) ||
            fid->index == offsetof(fd_features_t, reduce_slot_time_to_200ms) / sizeof(ulong) ) {
          break;
        }
        fbm->f[ fid->index ] = 0UL;
        break;
      }
    }
  }
  /* Ensure SIMD-0268 (raise_cpi_nesting_limit_to_8 -> stack depth 9!) is enabled */
  fbm->f[ offsetof(fd_features_t, raise_cpi_nesting_limit_to_8) / sizeof(ulong) ] = 0UL;
  ulong feat_ids[ 1024 ];
  uint  feat_cnt = 0U;
  for( fd_feature_id_t const * fid = fd_feature_iter_init(); !fd_feature_iter_done( fid ); fid = fd_feature_iter_next( fid ) ) {
    if( fbm->f[ fid->index ] != FD_FEATURE_DISABLED ) {
      ulong prefix = 0UL;
      memcpy( &prefix, fid->id.uc, 8UL );
      feat_ids[ feat_cnt++ ] = prefix;
    }
  }

  /* Dynamically load reference libfd_exec_sol_compat.so (1T interpreter) to verify
     every generated block live, capture exact bank_hash & BlockEffects SHA-256,
     and ensure 48M-98M executed CUs per block! */
  setenv( "EMBERDANCER_SYNTH_CHAIN", "1", 1 );
  setenv( "EMBERDANCER_VM_MODE", "interp", 1 );
  setenv( "EMBERDANCER_QUIET_TX", "1", 1 );
  unsetenv( "EMBERDANCER_EXEC_WORKERS" );
  unsetenv( "EMBERDANCER_GPU" );
  unsetenv( "EMBERDANCER_GPU_FORCE" );

  void * dl = dlopen( compat_so, RTLD_NOW | RTLD_LOCAL );
  if( !dl ) { fprintf( stderr, "dlopen(%s) failed: %s\n", compat_so, dlerror() ); return 1; }
  void (*fn_init)( int ) = NULL;
  void (*fn_fini)( void ) = NULL;
  int  (*fn_exec)( uchar *, ulong *, uchar const *, ulong ) = NULL;
  *(void **)&fn_init = dlsym( dl, "sol_compat_init" );
  *(void **)&fn_fini = dlsym( dl, "sol_compat_fini" );
  *(void **)&fn_exec = dlsym( dl, "sol_compat_block_execute_v1" );
  FD_TEST( fn_init && fn_fini && fn_exec );
  fn_init( 0 );

  ulong const start_slot = seed_ctx->bank.slot;
  uchar recent_bh[ 32 ];
  memcpy( recent_bh, seed_ctx->bank.blockhash_queue[ seed_ctx->bank.blockhash_queue_count - 1U ].blockhash, 32UL );
  uchar prev_bank_hash[ 32 ];
  memcpy( prev_bank_hash, seed_ctx->bank.parent_bank_hash, 32UL );

  uchar * pb_buf  = (uchar *)malloc( 256UL << 20 );
  uchar * out_buf = (uchar *)malloc( 64UL << 20 );
  FD_TEST( pb_buf && out_buf );

  char ev_path[ 4096 ];
  snprintf( ev_path, sizeof(ev_path), "%s/evidence.tsv", out_dir );
  FILE * ev_fp = fopen( ev_path, "w" );
  FD_TEST( ev_fp );
  fprintf( ev_fp, "slot\tarchetype\ttx\tsigs\tblock_cost_cu\tbank_hash\tblock_effects_sha256\n" );

  ulong grand_total_cu = 0UL;

  for( uint b = 0U; b < num_blocks; b++ ) {
    ulong const slot        = start_slot + (ulong)b;
    ulong const parent_slot = (b == 0U) ? seed_ctx->bank.parent_slot : (slot - 1UL);

    /* Select block archetype across the 32-block span:
         - Blocks 6, 7:   Mid-span Cold Multi-MB BPFLoaderUpgradeable DeployWithMaxDataLen + Parallel DeFi
         - Block 8:       Immediate slot+1 96-way wide cold execution burst on newly deployed 1.6 MiB & 2.15 MiB ELFs!
         - Blocks 22, 23: Mid-span Live BPFLoaderUpgradeable Upgrade (2.00 MiB v2) + Parallel DeFi
         - Block 24:      Immediate slot+1 96-way wide execution burst on freshly upgraded 2.00 MiB v2 ELF!
         - Other blocks rotate across:
             Archetype A (Wide Parallel 9-Deep SIMD-0268 sol_invoke_signed_rust AMM + Token-2022 TransferFeeConfig),
             Archetype B (Contentious Hot-Pool Arbitrage + 35% Inner-CPI Slippage Revert/Rollback),
             Archetype D (+10 KiB AccountInfo::realloc + alt_bn128/poseidon/keccak256 + Vote + System + Ed25519 Precompile). */
    char const * archetype = "wide_defi_token2022_cpi9";
    if( b == 6U || b == 7U )        archetype = "cold_megabyte_deploy";
    else if( b == 8U )              archetype = "post_deploy_cold_burst";
    else if( b == 22U || b == 23U ) archetype = "live_megabyte_upgrade";
    else if( b == 24U )             archetype = "post_upgrade_cold_burst";
    else if( (b % 3U) == 1U )       archetype = "hot_pool_arb_revert";
    else if( (b % 3U) == 2U )       archetype = "realloc10k_exotic_mixed";

    fd_exec_test_sanitized_transaction_t * txns =
      (fd_exec_test_sanitized_transaction_t *)calloc( 256UL, sizeof(fd_exec_test_sanitized_transaction_t) );
    uchar  (*wire_txs)[ 1232 ] = (uchar (*)[1232])calloc( 256UL, 1232UL );
    ushort * wire_lens         = (ushort *)calloc( 256UL, sizeof(ushort) );
    uint     tx_cnt            = 0U;
    ulong    block_sigs        = 0UL;

    /* ComputeBudget::SetComputeUnitLimit instruction payload (tag=2 + u32 units) */
    uchar cb_950k[ 5 ] = { 2U, 0x70, 0x7E, 0x0E, 0x00 }; /*   950,000 CU */
    uchar cb_800k[ 5 ] = { 2U, 0x00, 0x35, 0x0C, 0x00 }; /*   800,000 CU */
    uchar cb_1400k[5 ] = { 2U, 0x60, 0x5C, 0x15, 0x00 }; /* 1,400,000 CU */

    if( !strcmp( archetype, "cold_megabyte_deploy" ) || !strcmp( archetype, "live_megabyte_upgrade" ) ) {
      /* Transaction 0: Live multi-megabyte BPFLoaderUpgradeable DeployWithMaxDataLen or Upgrade! */
      if( b == 6U || b == 7U ) {
        fd_pubkey_t const * target_prog = (b == 6U) ? &cold_a_prog_id : &cold_b_prog_id;
        fd_pubkey_t const * target_pd   = (b == 6U) ? &cold_a_pd      : &cold_b_pd;
        fd_pubkey_t const * target_buf  = (b == 6U) ? &buf_cold_a_id  : &buf_cold_b_id;
        ulong const         max_dlen    = (b == 6U) ? 2100000UL       : cold_b_sz;

        uchar dep_data[ 12 ];
        uint const tag_deploy = 2U; /* DeployWithMaxDataLen */
        memcpy( dep_data + 0, &tag_deploy, 4UL );
        memcpy( dep_data + 4, &max_dlen,   8UL );

        fd_pubkey_t keys[ 9 ] = {
          upg_auth.pub,                             /* 0: payer + authority (signer, wr) */
          *target_pd,                               /* 1: programdata (wr) */
          *target_prog,                             /* 2: program (wr) */
          *target_buf,                              /* 3: buffer (wr) */
          fd_sysvar_rent_id,                        /* 4: rent (ro) */
          fd_sysvar_clock_id,                       /* 5: clock (ro) */
          fd_solana_system_program_id,              /* 6: system (ro) */
          fd_solana_compute_budget_program_id,      /* 7: compute_budget (ro) */
          fd_solana_bpf_loader_upgradeable_program_id, /* 8: loader_v3 (ro) */
        };
        kp_t const * sigs[1] = { &upg_auth };
        tx_ix_spec_t ixs[2] = {
          { .prog_idx = 7U, .acct_cnt = 0U, .data = cb_1400k, .data_len = 5UL },
          { .prog_idx = 8U, .acct_cnt = 8U, .accts = { 0, 1, 2, 3, 4, 5, 6, 0 }, .data = dep_data, .data_len = 12UL },
        };
        build_signed_tx( &txns[tx_cnt], wire_txs[tx_cnt], &wire_lens[tx_cnt],
                         1U, 0U, 5U, 9U, keys, sigs, recent_bh, 2U, ixs, sha );
        tx_cnt++; block_sigs++;
      } else {
        /* Live Upgrade of active UpgradeTarget (b=22) or ColdProgA (b=23) to multi-MB v2 ELF! */
        fd_pubkey_t const * u_pd   = (b == 22U) ? &upg_pd        : &cold_a_pd;
        fd_pubkey_t const * u_prog = (b == 22U) ? &upg_prog_id   : &cold_a_prog_id;
        fd_pubkey_t const * u_buf  = (b == 22U) ? &buf_upg_v2_id : &buf_cold_a2_id;
        uchar upg_data[ 4 ] = { 3U, 0U, 0U, 0U }; /* FD_BPF_INSTR_UPGRADE = 3 */
        fd_pubkey_t keys[ 7 ] = {
          upg_auth.pub,                             /* 0: payer/spill + authority (signer, wr) */
          *u_pd,                                    /* 1: programdata (wr) */
          *u_prog,                                  /* 2: program (wr) */
          *u_buf,                                   /* 3: buffer (wr) */
          fd_sysvar_rent_id,                        /* 4: rent (ro) */
          fd_sysvar_clock_id,                       /* 5: clock (ro) */
          fd_solana_bpf_loader_upgradeable_program_id, /* 6: loader_v3 (ro) */
        };
        kp_t const * sigs[1] = { &upg_auth };
        tx_ix_spec_t ixs[1] = {
          { .prog_idx = 6U, .acct_cnt = 7U, .accts = { 1, 2, 3, 0, 4, 5, 0 }, .data = upg_data, .data_len = 4UL },
        };
        build_signed_tx( &txns[tx_cnt], wire_txs[tx_cnt], &wire_lens[tx_cnt],
                         1U, 0U, 3U, 7U, keys, sigs, recent_bh, 1U, ixs, sha );
        tx_cnt++; block_sigs++;
      }

      /* Fill rest of deploy/upgrade slot with 72 parallel 9-deep AMM+Token2022 DeFi swaps (~62M CU) */
      uint const n_swaps = 72U;
      for( uint k = 0U; k < n_swaps; k++ ) {
        uint t = k % N_TRADERS;
        uchar ix_d[ 24 ] = {0};
        ix_d[0] = 7U; /* 7 recursive self-CPIs -> depth 8 -> depth 9 Token-2022 TransferChecked! */
        ix_d[1] = 0U;
        ushort iters = 8600U;
        ulong  amt   = 10000UL + (ulong)k * 100UL;
        memcpy( ix_d + 2, &iters, 2UL );
        memcpy( ix_d + 8, &amt,   8UL );

        fd_pubkey_t keys[ 8 ] = {
          traders[t].pub, pool_id[t], src_tok_id[t], dst_tok_id[t],
          mint_id, tok22_prog_id, amm_prog_id, fd_solana_compute_budget_program_id
        };
        kp_t const * sigs[1] = { &traders[t] };
        tx_ix_spec_t ixs[2] = {
          { .prog_idx = 7U, .acct_cnt = 0U, .data = cb_800k, .data_len = 5UL },
          { .prog_idx = 6U, .acct_cnt = 7U, .accts = { 0, 1, 2, 4, 3, 5, 6 }, .data = ix_d, .data_len = 24UL },
        };
        build_signed_tx( &txns[tx_cnt], wire_txs[tx_cnt], &wire_lens[tx_cnt],
                         1U, 0U, 4U, 8U, keys, sigs, recent_bh, 2U, ixs, sha );
        tx_cnt++; block_sigs++;
      }
    } else if( !strcmp( archetype, "post_deploy_cold_burst" ) || !strcmp( archetype, "post_upgrade_cold_burst" ) ) {
      /* 96 parallel ~820K CU invocations hammering the brand-new multi-MB cold/upgraded contracts (~79M CU)! */
      for( uint k = 0U; k < 96U; k++ ) {
        fd_pubkey_t const * cprog  = (b == 8U) ? ((k & 1U) ? &cold_b_prog_id : &cold_a_prog_id)
                                               : ((k & 1U) ? &cold_a_prog_id : &upg_prog_id);
        fd_pubkey_t const * cstate = (b == 8U) ? ((k & 1U) ? &cold_b_state[k] : &cold_a_state[k])
                                               : ((k & 1U) ? &cold_a_state[k] : &upg_state[k]);
        uchar ix_d[ 16 ] = {0};
        uint  loops = 9800U; /* ~800,000 executed sBPF instructions per tx! */
        ulong seed  = (slot << 16) ^ (ulong)k;
        memcpy( ix_d + 0, &loops, 4UL );
        memcpy( ix_d + 8, &seed,  8UL );

        fd_pubkey_t keys[ 4 ] = {
          traders[k].pub, *cstate, *cprog, fd_solana_compute_budget_program_id
        };
        kp_t const * sigs[1] = { &traders[k] };
        tx_ix_spec_t ixs[2] = {
          { .prog_idx = 3U, .acct_cnt = 0U, .data = cb_950k, .data_len = 5UL },
          { .prog_idx = 2U, .acct_cnt = 2U, .accts = { 0, 1 }, .data = ix_d, .data_len = 16UL },
        };
        build_signed_tx( &txns[tx_cnt], wire_txs[tx_cnt], &wire_lens[tx_cnt],
                         1U, 0U, 2U, 4U, keys, sigs, recent_bh, 2U, ixs, sha );
        tx_cnt++; block_sigs++;
      }
    } else if( !strcmp( archetype, "wide_defi_token2022_cpi9" ) ) {
      /* 88..102 wide parallel real-ELF Token-2022 (182B TransferFeeAmount) + 9-deep SIMD-0268 Rust-CPI swaps (68M-92M CU) */
      uint const n_swaps = 86U + (b % 5U) * 4U; /* 86..102 txs * ~860K CU = ~74M..92M CU! */
      for( uint k = 0U; k < n_swaps; k++ ) {
        uint t = k % N_TRADERS;
        uchar ix_d[ 24 ] = {0};
        ix_d[0] = 7U; /* full SIMD-0268 depth-9 stack! */
        ix_d[1] = 0U;
        ushort iters = (ushort)(9200U + (b % 4U) * 400U);
        ulong  amt   = 25000UL + (ulong)k * 50UL;
        memcpy( ix_d + 2, &iters, 2UL );
        memcpy( ix_d + 8, &amt,   8UL );

        fd_pubkey_t keys[ 8 ] = {
          traders[t].pub, pool_id[t], src_tok_id[t], dst_tok_id[t],
          mint_id, tok22_prog_id, amm_prog_id, fd_solana_compute_budget_program_id
        };
        kp_t const * sigs[1] = { &traders[t] };
        tx_ix_spec_t ixs[2] = {
          { .prog_idx = 7U, .acct_cnt = 0U, .data = cb_950k, .data_len = 5UL },
          { .prog_idx = 6U, .acct_cnt = 7U, .accts = { 0, 1, 2, 4, 3, 5, 6 }, .data = ix_d, .data_len = 24UL },
        };
        build_signed_tx( &txns[tx_cnt], wire_txs[tx_cnt], &wire_lens[tx_cnt],
                         1U, 0U, 4U, 8U, keys, sigs, recent_bh, 2U, ixs, sha );
        tx_cnt++; block_sigs++;
      }
    } else if( !strcmp( archetype, "hot_pool_arb_revert" ) ) {
      /* Contentious 4-Hot-Pool MEV Arbitrage (22 sequential contentions per hot pool -> telescoping 22x LtHash!)
         + 35% inner-CPI slippage reverts (depth-9 CPI rollback & fee-only commit)! (~64M-82M CU) */
      uint const n_txs = 88U;
      for( uint k = 0U; k < n_txs; k++ ) {
        uint t        = k % N_TRADERS;
        uint hot_pool = (k < 64U) ? (k & 3U) : (8U + (k % 48U)); /* 64 txs contend on pools 0..3 (16x800K = 12.8M < 40M acct cap!) */
        uchar revert  = ((k % 3U) == 1U) ? 1U : 0U;
        uchar ix_d[ 24 ] = {0};
        ix_d[0] = 7U;     /* depth-9 CPI stack even on reverted arb! */
        ix_d[1] = revert; /* 1 => inner depth-8 frame mutates hot_pool then reverts with Custom(0x1771)! */
        ushort iters = 8600U;
        ulong  amt   = 15000UL + (ulong)k * 25UL;
        memcpy( ix_d + 2, &iters, 2UL );
        memcpy( ix_d + 8, &amt,   8UL );

        fd_pubkey_t keys[ 8 ] = {
          traders[t].pub, pool_id[hot_pool], src_tok_id[t], dst_tok_id[t],
          mint_id, tok22_prog_id, amm_prog_id, fd_solana_compute_budget_program_id
        };
        kp_t const * sigs[1] = { &traders[t] };
        tx_ix_spec_t ixs[2] = {
          { .prog_idx = 7U, .acct_cnt = 0U, .data = cb_800k, .data_len = 5UL },
          { .prog_idx = 6U, .acct_cnt = 7U, .accts = { 0, 1, 2, 4, 3, 5, 6 }, .data = ix_d, .data_len = 24UL },
        };
        build_signed_tx( &txns[tx_cnt], wire_txs[tx_cnt], &wire_lens[tx_cnt],
                         1U, 0U, 4U, 8U, keys, sigs, recent_bh, 2U, ixs, sha );
        tx_cnt++; block_sigs++;
      }
    } else {
      /* Archetype D: +10 KiB AccountInfo::realloc + alt_bn128/poseidon/keccak256 (GPU Yield-to-Host RPC!)
         + VoteProgram + SystemProgram + Ed25519 Precompile mixed block (~58M-86M CU) */
      uint const n_exotic = 92U + (b % 4U) * 4U;
      for( uint k = 0U; k < n_exotic; k++ ) {
        uint  t       = k % 96U;
        uint  add_sz  = ((k % 4U) == 0U) ? 10240U : 2048U; /* +10 KiB full MAX_PERMITTED_DATA_INCREASE! */
        uint  rounds  = 128U; /* ~610K actual executed CU/tx across Keccak256 + Poseidon + Alt_BN128 */
        ulong seed    = (slot << 20) ^ (ulong)k * 0x9e3779b9UL;
        uchar ix_d[ 16 ];
        memcpy( ix_d + 0, &add_sz, 4UL );
        memcpy( ix_d + 4, &rounds, 4UL );
        memcpy( ix_d + 8, &seed,   8UL );

        fd_pubkey_t keys[ 4 ] = {
          traders[t].pub, real_state_id[t], real_prog_id, fd_solana_compute_budget_program_id
        };
        kp_t const * sigs[1] = { &traders[t] };
        tx_ix_spec_t ixs[2] = {
          { .prog_idx = 3U, .acct_cnt = 0U, .data = cb_800k, .data_len = 5UL },
          { .prog_idx = 2U, .acct_cnt = 2U, .accts = { 0, 1 }, .data = ix_d, .data_len = 16UL },
        };
        build_signed_tx( &txns[tx_cnt], wire_txs[tx_cnt], &wire_lens[tx_cnt],
                         1U, 0U, 2U, 4U, keys, sigs, recent_bh, 2U, ixs, sha );
        tx_cnt++; block_sigs++;
      }

      /* Interleave 8 Ed25519 Precompile multi-sig txs (4 verified Ed25519 tuples each) + SystemProgram::Transfer */
      for( uint k = 0U; k < 8U; k++ ) {
        uint t_from = 96U + k;
        uint t_to   = 104U + k;
        /* Ed25519 precompile payload: count=4, pad=0, 4*14B offsets = 58B header, then 4*(64B sig + 32B pk + 32B msg) */
        uchar ed_data[ 2 + 4 * 14 + 4 * 128 ];
        memset( ed_data, 0, sizeof(ed_data) );
        ed_data[0] = 4U;
        for( uint s = 0U; s < 4U; s++ ) {
          kp_t const * skp = &traders[ (k * 4U + s) % N_TRADERS ];
          ushort base      = (ushort)(58U + s * 128U);
          ushort sig_off   = base;
          ushort pk_off    = (ushort)(base + 64U);
          ushort msg_off   = (ushort)(base + 96U);
          ushort msg_sz    = 32U;
          ushort cur_ix    = 0xFFFFU;
          uchar * o        = ed_data + 2U + s * 14U;
          memcpy( o +  0, &sig_off, 2UL );
          memcpy( o +  2, &cur_ix,  2UL );
          memcpy( o +  4, &pk_off,  2UL );
          memcpy( o +  6, &cur_ix,  2UL );
          memcpy( o +  8, &msg_off, 2UL );
          memcpy( o + 10, &msg_sz,  2UL );
          memcpy( o + 12, &cur_ix,  2UL );

          ulong mword[4] = { slot, k, s, 0xCAFEBABE12345678UL };
          memcpy( ed_data + msg_off, mword,      32UL );
          memcpy( ed_data + pk_off,  skp->pub.uc, 32UL );
          fd_ed25519_sign( ed_data + sig_off, ed_data + msg_off, 32UL, skp->pub.uc, skp->priv, sha );
        }
        uchar sys_xfer[ 12 ];
        uint const sys_tag = 2U; /* SystemInstruction::Transfer */
        ulong const lamps  = 100000UL + (ulong)k * 1000UL;
        memcpy( sys_xfer + 0, &sys_tag, 4UL );
        memcpy( sys_xfer + 4, &lamps,   8UL );

        fd_pubkey_t keys[ 4 ] = {
          traders[t_from].pub, traders[t_to].pub,
          fd_solana_ed25519_sig_verify_program_id, fd_solana_system_program_id
        };
        kp_t const * sigs[1] = { &traders[t_from] };
        tx_ix_spec_t ixs[2] = {
          { .prog_idx = 2U, .acct_cnt = 0U, .data = ed_data,  .data_len = sizeof(ed_data)  },
          { .prog_idx = 3U, .acct_cnt = 2U, .accts = { 0, 1 }, .data = sys_xfer, .data_len = sizeof(sys_xfer) },
        };
        build_signed_tx( &txns[tx_cnt], wire_txs[tx_cnt], &wire_lens[tx_cnt],
                         1U, 0U, 2U, 4U, keys, sigs, recent_bh, 2U, ixs, sha );
        tx_cnt++; block_sigs += 5UL; /* 1 outer + 4 precompile sigs */
      }

      /* Interleave 8 real VoteProgram transactions (InitializeAccount on first visit, UpdateCommission thereafter) */
      static uchar vote_inited[ 16 ] = {0};
      for( uint v = 0U; v < 8U; v++ ) {
        uint vi = ((b * 8U) + v) % 16U;
        if( !vote_inited[ vi ] ) {
          vote_inited[ vi ] = 1U;
          uchar vdata[ 101 ] = {0}; /* tag=0 (InitializeAccount) + node[32] + voter[32] + withdrawer[32] + u8 commission */
          memcpy( vdata +  4, vote_node_kp[vi].pub.uc, 32UL );
          memcpy( vdata + 36, vote_node_kp[vi].pub.uc, 32UL );
          memcpy( vdata + 68, vote_node_kp[vi].pub.uc, 32UL );
          vdata[ 100 ] = (uchar)(5U + vi);
          fd_pubkey_t keys[ 5 ] = {
            vote_node_kp[vi].pub, vote_acct_id[vi],
            fd_sysvar_rent_id, fd_sysvar_clock_id, fd_solana_vote_program_id
          };
          kp_t const * sigs[1] = { &vote_node_kp[vi] };
          tx_ix_spec_t ixs[1] = {
            { .prog_idx = 4U, .acct_cnt = 4U, .accts = { 1, 2, 3, 0 }, .data = vdata, .data_len = sizeof(vdata) },
          };
          build_signed_tx( &txns[tx_cnt], wire_txs[tx_cnt], &wire_lens[tx_cnt],
                           1U, 0U, 3U, 5U, keys, sigs, recent_bh, 1U, ixs, sha );
        } else {
          uchar vdata[ 5 ] = { 5U, 0U, 0U, 0U, (uchar)((b + vi) % 100U) }; /* UpdateCommission */
          fd_pubkey_t keys[ 3 ] = {
            vote_node_kp[vi].pub, vote_acct_id[vi], fd_solana_vote_program_id
          };
          kp_t const * sigs[1] = { &vote_node_kp[vi] };
          tx_ix_spec_t ixs[1] = {
            { .prog_idx = 2U, .acct_cnt = 2U, .accts = { 1, 0 }, .data = vdata, .data_len = sizeof(vdata) },
          };
          build_signed_tx( &txns[tx_cnt], wire_txs[tx_cnt], &wire_lens[tx_cnt],
                           1U, 0U, 1U, 3U, keys, sigs, recent_bh, 1U, ixs, sha );
        }
        tx_cnt++; block_sigs++;
      }
    }

    /* Assemble BlockContext for block `b` */
    fd_exec_test_block_context_t bctx[1] = {0};
    bctx->txns_count        = tx_cnt;
    bctx->txns              = txns;
    bctx->acct_states_count = (b == 0U) ? slot0_cnt : 0U;
    bctx->acct_states       = (b == 0U) ? slot0_accts : NULL;
    bctx->has_bank          = true;
    bctx->bank              = seed_ctx->bank;
    bctx->bank.slot         = slot;
    bctx->bank.parent_slot  = parent_slot;
    bctx->bank.block_height = seed_ctx->bank.block_height + (ulong)b;
    bctx->bank.features.features_count = feat_cnt;
    bctx->bank.features.features       = feat_ids;
    memcpy( bctx->bank.parent_bank_hash, prev_bank_hash, 32UL );

    /* Deterministic distinct PoH hash per slot (rotated into blockhash_queue for slot+1!) */
    ulong poh_in[2] = { 0x5350414E33504F48UL, slot };
    fd_sha256_hash( poh_in, sizeof(poh_in), bctx->bank.poh );

    ulong enc_sz = 256UL << 20;
    FD_TEST( fd_pb_encode( &fd_exec_test_block_context_desc, bctx, pb_buf, &enc_sz ) );

    /* Write block-<slot>.blockctx and block-<slot>.wire ("SVMWIRE1") */
    char ctx_file[ 4096 ], wire_file[ 4096 ];
    snprintf( ctx_file,  sizeof(ctx_file),  "%s/block-%lu.blockctx", out_dir, slot );
    snprintf( wire_file, sizeof(wire_file), "%s/block-%lu.wire",     out_dir, slot );
    write_whole_file( ctx_file, pb_buf, enc_sz );

    FILE * wf = fopen( wire_file, "wb" );
    FD_TEST( wf && fwrite( "SVMWIRE1", 1UL, 8UL, wf ) == 8UL );
    for( uint i = 0U; i < tx_cnt; i++ ) {
      FD_TEST( fwrite( &wire_lens[i], 2UL, 1UL, wf ) == 1UL );
      FD_TEST( fwrite( wire_txs[i], 1UL, wire_lens[i], wf ) == wire_lens[i] );
    }
    fclose( wf );

    /* Execute live through reference 1T sol_compat_block_execute_v1 to verify
       exact execution, extract actual metered block_cost CUs & bank_hash! */
    ulong out_sz = 64UL << 20;
    int exec_rc = fn_exec( out_buf, &out_sz, pb_buf, enc_sz );
    FD_TEST( exec_rc == 1 && out_sz > 0UL );

    fd_spad_push( spad );
    fd_exec_test_block_effects_t eff[1] = {0};
    FD_TEST( fd_pb_decode( &fd_exec_test_block_effects_desc, eff, out_buf, out_sz, spad ) );
    FD_TEST( !eff->has_error );

    uchar eff_sha[ 32 ];
    fd_sha256_hash( out_buf, out_sz, eff_sha );
    char bh_b58[ FD_BASE58_ENCODED_32_SZ ];
    fd_base58_encode_32( eff->bank_hash, NULL, bh_b58 );
    char sha_hex[ 65 ];
    for( uint i = 0U; i < 32U; i++ ) snprintf( sha_hex + i * 2U, 3UL, "%02x", eff_sha[i] );

    ulong const bcost = eff->has_cost_tracker ? eff->cost_tracker.block_cost : 0UL;
    grand_total_cu += bcost;
    fprintf( ev_fp, "%lu\t%s\t%u\t%lu\t%lu\t%s\t%s\n",
             slot, archetype, tx_cnt, block_sigs, bcost, bh_b58, sha_hex );
    fprintf( stderr, "[block %2u/%2u slot %lu] %-24s tx=%3u sigs=%3lu block_cost=%8.3fM CU bank_hash=%s\n",
             b + 1U, num_blocks, slot, archetype, tx_cnt, block_sigs, (double)bcost / 1e6, bh_b58 );

    memcpy( prev_bank_hash, eff->bank_hash, 32UL );
    memcpy( recent_bh,      bctx->bank.poh, 32UL );
    fd_spad_pop( spad );

    free( txns );
    free( wire_txs );
    free( wire_lens );
  }

  fclose( ev_fp );
  fn_fini();
  fprintf( stderr, "[gen_stress_span] COMPLETE: %u blocks, total metered block cost = %.3f Billion CU (avg %.2fM CU/block) -> %s\n",
           num_blocks, (double)grand_total_cu / 1e9, (double)grand_total_cu / (1e6 * (double)num_blocks), ev_path );
  return 0;
}
