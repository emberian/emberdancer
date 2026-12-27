#ifndef HEADER_fd_src_flamenco_runtime_test_exec_spec_util_h
#define HEADER_fd_src_flamenco_runtime_test_exec_spec_util_h

/* Helpers shared by the differential tests of the speculative block
   engines (test_exec_conveyor, test_opt_vault): a small sBPF assembler
   and ELF writer, account and program setup on an fd_svm_mini fork,
   signed transaction construction, and the sequential executor every
   engine is compared against. */

#include "fd_exec_wave.h"
#include "fd_accdb_svm.h"
#include "fd_runtime.h"
#include "fd_executor.h"
#include "fd_bank.h"
#include "fd_pubkey_utils.h"
#include "fd_system_ids.h"
#include "tests/fd_svm_mini.h"
#include "../accdb/fd_accdb.h"
#include "../log_collector/fd_log_collector.h"
#include "../../ballet/ed25519/fd_ed25519.h"
#include "../../ballet/elf/fd_elf64.h"
#include "../../ballet/sbpf/fd_sbpf_instr.h"
#include "../../ballet/sbpf/fd_sbpf_loader.h"
#include "../../ballet/sbpf/fd_sbpf_opcodes.h"
#include "../../ballet/sha256/fd_sha256.h"
#include "../../ballet/sha512/fd_sha512.h"
#include "../../ballet/txn/fd_compact_u16.h"
#include "../../disco/fd_txn_p.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ============================================================================
 * Minimal Self-Verifying sBPF v0 Dynamic ELF Builder for End-to-End Tests
 * ============================================================================ */

typedef struct {
  ulong insns[ 512 ];
  ulong insn_cnt;
  uint  reloc_pc [ 8 ]; /* instructions that call a syscall */
  uchar reloc_sym[ 8 ]; /* which one: MASM_SYM_* */
  uint  reloc_cnt;
} mini_sbpf_asm_t;

/* Syscalls a test program can call, as dynamic symbol indices */
#define MASM_SYM_SOL_MEMCPY          (1)
#define MASM_SYM_SOL_INVOKE_SIGNED_C (2)
#define MASM_SYM_SOL_GET_CLOCK       (3)
#define MASM_SYM_SOL_SET_RETURN      (4)
#define MASM_SYM_SOL_GET_RETURN      (5)
#define MASM_SYM_SOL_GET_HEIGHT      (6)
#define MASM_SYM_CNT                 (7)

FD_FN_UNUSED static uint
masm_emit( mini_sbpf_asm_t * a, uchar op, uchar dst, uchar src, short off, uint imm ) {
  FD_TEST( a->insn_cnt < 512UL );
  fd_sbpf_instr_t ins = {
    .opcode  = { .raw = op },
    .dst_reg = dst & 0xFU,
    .src_reg = src & 0xFU,
    .offset  = off,
    .imm     = imm,
  };
  uint pc = (uint)a->insn_cnt;
  a->insns[ a->insn_cnt++ ] = fd_sbpf_ulong( ins );
  return pc;
}

FD_FN_UNUSED static void
masm_patch_jmp( mini_sbpf_asm_t * a, uint jmp_pc, uint target_pc ) {
  long rel = (long)target_pc - (long)jmp_pc - 1L;
  FD_TEST( rel >= -32768L && rel <= 32767L );
  fd_sbpf_instr_t ins = fd_sbpf_instr( a->insns[ jmp_pc ] );
  ins.offset = (short)rel;
  a->insns[ jmp_pc ] = fd_sbpf_ulong( ins );
}

/* Emits a call to a syscall.  sBPF v0 programs reach syscalls through
   a relocation against the symbol name, which the loader resolves at
   deploy time. */
FD_FN_UNUSED static void
masm_emit_syscall( mini_sbpf_asm_t * a, uchar sym ) {
  FD_TEST( a->reloc_cnt < 8U );
  a->reloc_sym[ a->reloc_cnt   ] = sym;
  a->reloc_pc [ a->reloc_cnt++ ] = masm_emit( a, FD_SBPF_OP_CALL_IMM, 0, 0, 0, 0xFFFFFFFFU );
}

/* sol_memcpy_( r1 dst, r2 src, r3 len ) */
FD_FN_UNUSED static void
masm_emit_sol_memcpy( mini_sbpf_asm_t * a ) {
  masm_emit_syscall( a, MASM_SYM_SOL_MEMCPY );
}

/* sol_invoke_signed_c( r1 instruction, r2 account infos, r3 account
   info count, r4 signer seeds, r5 signer seed count ) */
FD_FN_UNUSED static void
masm_emit_sol_invoke_signed_c( mini_sbpf_asm_t * a ) {
  masm_emit_syscall( a, MASM_SYM_SOL_INVOKE_SIGNED_C );
}

/* sol_get_clock_sysvar( r1 dst ) */
FD_FN_UNUSED static void
masm_emit_sol_get_clock( mini_sbpf_asm_t * a ) {
  masm_emit_syscall( a, MASM_SYM_SOL_GET_CLOCK );
}

FD_FN_UNUSED static uchar *
build_test_sbpf_elf( mini_sbpf_asm_t const * a,
                     ulong *                 out_elf_sz ) {
  static char const shstrtab[] =
    "\0.text\0.rodata\0.dynamic\0.dynsym\0.dynstr\0.shstrtab\0.rel.dyn\0";
  static char const dynstr[] = "\0sol_memcpy_\0sol_invoke_signed_c\0sol_get_clock_sysvar\0sol_set_return_data\0sol_get_return_data\0sol_get_stack_height\0"; /* names at 1, 13, 33, 54, 74 and 94 */
  uint const sh_text     =  1U;
  uint const sh_rodata   =  7U;
  uint const sh_dynamic  = 15U;
  uint const sh_dynsym   = 24U;
  uint const sh_dynstr   = 32U;
  uint const sh_shstrtab = 40U;
  uint const sh_reldyn   = 50U;
  int  const has_rel     = a->reloc_cnt > 0U;

  ulong const ehdr_sz    = sizeof(fd_elf64_ehdr);
  ulong const phdr_off   = ehdr_sz;
  ulong const phdr_cnt   = 2UL;
  ulong const text_off   = fd_ulong_align_up( phdr_off + phdr_cnt * sizeof(fd_elf64_phdr), 8UL );
  ulong const text_sz    = a->insn_cnt * 8UL;
  ulong const ro_off     = fd_ulong_align_up( text_off + text_sz, 8UL );
  ulong const ro_sz      = 8UL;
  ulong const dyn_off    = fd_ulong_align_up( ro_off + ro_sz, 8UL );
  ulong const dyn_cnt    = has_rel ? 8UL : 5UL;
  ulong const dyn_sz     = dyn_cnt * sizeof(fd_elf64_dyn);
  ulong const dynsym_off = fd_ulong_align_up( dyn_off + dyn_sz, 8UL );
  ulong const dynsym_sz  = (has_rel ? (ulong)MASM_SYM_CNT : 1UL) * sizeof(fd_elf64_sym);
  ulong const dynstr_off = dynsym_off + dynsym_sz;
  ulong const dynstr_sz  = has_rel ? sizeof(dynstr) : 1UL;
  ulong const reldyn_off = fd_ulong_align_up( dynstr_off + dynstr_sz, 8UL );
  ulong const reldyn_sz  = (ulong)a->reloc_cnt * sizeof(fd_elf64_rel);
  ulong const load_end   = fd_ulong_align_up( reldyn_off + reldyn_sz, 8UL );
  ulong const shstr_off  = load_end;
  ulong const shdr_off   = fd_ulong_align_up( shstr_off + sizeof(shstrtab), 8UL );
  ulong const shdr_cnt   = has_rel ? 8UL : 7UL;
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
    .e_shstrndx  = (ushort)(has_rel ? 7U : 6U), /* section headers are in file order */
  };
  memcpy( buf, &eh, sizeof(eh) );

  fd_elf64_phdr * ph = (fd_elf64_phdr *)(buf + phdr_off);
  ph[ 0 ] = (fd_elf64_phdr){ .p_type = FD_ELF_PT_LOAD,    .p_flags = 5U, .p_offset = 0UL,     .p_vaddr = 0UL,     .p_paddr = 0UL,     .p_filesz = load_end, .p_memsz = load_end, .p_align = 8UL };
  ph[ 1 ] = (fd_elf64_phdr){ .p_type = FD_ELF_PT_DYNAMIC, .p_flags = 4U, .p_offset = dyn_off, .p_vaddr = dyn_off, .p_paddr = dyn_off, .p_filesz = dyn_sz,   .p_memsz = dyn_sz,   .p_align = 8UL };

  memcpy( buf + text_off, a->insns, text_sz );

  fd_elf64_dyn * dyn = (fd_elf64_dyn *)(buf + dyn_off);
  ulong          di  = 0UL;
  if( has_rel ) {
    dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = FD_ELF_DT_REL,    .d_un = { .d_ptr = reldyn_off } };
    dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = FD_ELF_DT_RELSZ,  .d_un = { .d_val = reldyn_sz  } };
    dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = FD_ELF_DT_RELENT, .d_un = { .d_val = sizeof(fd_elf64_rel) } };
  }
  dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = FD_ELF_DT_SYMTAB, .d_un = { .d_ptr = dynsym_off } };
  dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = 11 /* DT_SYMENT */, .d_un = { .d_val = sizeof(fd_elf64_sym) } };
  dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = 5  /* DT_STRTAB */, .d_un = { .d_ptr = dynstr_off } };
  dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = 10 /* DT_STRSZ  */, .d_un = { .d_val = dynstr_sz  } };
  dyn[ di++ ] = (fd_elf64_dyn){ .d_tag = FD_ELF_DT_NULL,   .d_un = { .d_val = 0UL        } };
  FD_TEST( di == dyn_cnt );

  if( has_rel ) {
    fd_elf64_sym * syms = (fd_elf64_sym *)(buf + dynsym_off);
    syms[ MASM_SYM_SOL_MEMCPY          ] = (fd_elf64_sym){ .st_name = 1U,  .st_info = 0x10U };
    syms[ MASM_SYM_SOL_INVOKE_SIGNED_C ] = (fd_elf64_sym){ .st_name = 13U, .st_info = 0x10U };
    syms[ MASM_SYM_SOL_GET_CLOCK       ] = (fd_elf64_sym){ .st_name = 33U, .st_info = 0x10U };
    syms[ MASM_SYM_SOL_SET_RETURN      ] = (fd_elf64_sym){ .st_name = 54U, .st_info = 0x10U };
    syms[ MASM_SYM_SOL_GET_RETURN      ] = (fd_elf64_sym){ .st_name = 74U, .st_info = 0x10U };
    syms[ MASM_SYM_SOL_GET_HEIGHT      ] = (fd_elf64_sym){ .st_name = 94U, .st_info = 0x10U };
    fd_elf64_rel * rels = (fd_elf64_rel *)(buf + reldyn_off);
    for( uint i = 0U; i < a->reloc_cnt; i++ ) {
      rels[ i ] = (fd_elf64_rel){
        .r_offset = text_off + (ulong)a->reloc_pc[ i ] * 8UL,
        .r_info   = ((ulong)a->reloc_sym[ i ] << 32UL) | (ulong)FD_ELF_R_BPF_64_32,
      };
    }
    memcpy( buf + dynstr_off, dynstr, sizeof(dynstr) );
  }

  memcpy( buf + shstr_off, shstrtab, sizeof(shstrtab) );

  fd_elf64_shdr * sh = (fd_elf64_shdr *)(buf + shdr_off);
  sh[ 1 ] = (fd_elf64_shdr){ .sh_name=sh_text,     .sh_type=FD_ELF_SHT_PROGBITS, .sh_flags=0x6UL, .sh_addr=text_off,   .sh_offset=text_off,   .sh_size=text_sz,          .sh_addralign=8UL };
  sh[ 2 ] = (fd_elf64_shdr){ .sh_name=sh_rodata,   .sh_type=FD_ELF_SHT_PROGBITS, .sh_flags=0x2UL, .sh_addr=ro_off,     .sh_offset=ro_off,     .sh_size=ro_sz,            .sh_addralign=8UL };
  sh[ 3 ] = (fd_elf64_shdr){ .sh_name=sh_dynamic,  .sh_type=FD_ELF_SHT_DYNAMIC,  .sh_flags=0x2UL, .sh_addr=dyn_off,    .sh_offset=dyn_off,    .sh_size=dyn_sz,           .sh_link=5U, .sh_addralign=8UL, .sh_entsize=sizeof(fd_elf64_dyn) };
  sh[ 4 ] = (fd_elf64_shdr){ .sh_name=sh_dynsym,   .sh_type=FD_ELF_SHT_DYNSYM,   .sh_flags=0x2UL, .sh_addr=dynsym_off, .sh_offset=dynsym_off, .sh_size=dynsym_sz,        .sh_link=5U, .sh_addralign=8UL, .sh_entsize=sizeof(fd_elf64_sym) };
  sh[ 5 ] = (fd_elf64_shdr){ .sh_name=sh_dynstr,   .sh_type=FD_ELF_SHT_STRTAB,   .sh_flags=0x2UL, .sh_addr=dynstr_off, .sh_offset=dynstr_off, .sh_size=dynstr_sz,        .sh_addralign=1UL };
  if( has_rel ) {
    sh[ 6 ] = (fd_elf64_shdr){ .sh_name=sh_reldyn,   .sh_type=FD_ELF_SHT_REL,    .sh_flags=0x2UL, .sh_addr=reldyn_off, .sh_offset=reldyn_off, .sh_size=reldyn_sz,        .sh_link=4U, .sh_addralign=8UL, .sh_entsize=sizeof(fd_elf64_rel) };
    sh[ 7 ] = (fd_elf64_shdr){ .sh_name=sh_shstrtab, .sh_type=FD_ELF_SHT_STRTAB, .sh_flags=0x0UL, .sh_addr=0UL,        .sh_offset=shstr_off,  .sh_size=sizeof(shstrtab), .sh_addralign=1UL };
  } else {
    sh[ 6 ] = (fd_elf64_shdr){ .sh_name=sh_shstrtab, .sh_type=FD_ELF_SHT_STRTAB, .sh_flags=0x0UL, .sh_addr=0UL,        .sh_offset=shstr_off,  .sh_size=sizeof(shstrtab), .sh_addralign=1UL };
  }

  /* The program must load, relocations and all, exactly as a deploy
     would load it: a program that only passes the header checks fails
     every transaction at run time instead. */
  fd_sbpf_elf_info_t info;
  fd_sbpf_loader_config_t lcfg = { .elf_deploy_checks = 1, .sbpf_min_version = FD_SBPF_V0, .sbpf_max_version = FD_SBPF_V3 };
  FD_TEST( fd_sbpf_elf_peek( &info, buf, total_sz, &lcfg ) == FD_SBPF_ELF_SUCCESS );
  {
    ulong const palign = fd_sbpf_program_align();
    ulong const pfoot  = fd_ulong_align_up( fd_sbpf_program_footprint( &info ), palign );
    ulong const robuf  = fd_ulong_align_up( fd_ulong_max( (ulong)info.load_buf_sz, total_sz ) + 4096UL, 64UL );
    void * pmem  = aligned_alloc( palign, pfoot );
    void * romem = aligned_alloc( 64UL,   robuf );
    void * sc    = aligned_alloc( 64UL,   robuf );
    FD_TEST( pmem && romem && sc );
    fd_sbpf_program_t * prog = fd_sbpf_program_new( pmem, &info, romem );
    FD_TEST( prog );
    FD_TEST( fd_sbpf_program_load( prog, buf, total_sz, FD_SBPF_SYSCALL_ALL, &lcfg, sc, robuf ) == FD_SBPF_ELF_SUCCESS );
    free( sc );
    free( romem );
    free( pmem );
  }

  *out_elf_sz = total_sz;
  return buf;
}

/* ============================================================================
 * Accounts, program deployment, transactions and the sequential reference
 * ============================================================================ */

typedef struct {
  uchar       priv[ 32 ];
  fd_pubkey_t pub;
} test_kp_t;

FD_FN_UNUSED static void
make_kp( test_kp_t * out, char const * tag, uint idx, fd_sha512_t * sha ) {
  uchar buf[ 64 ] = {0};
  snprintf( (char *)buf, sizeof(buf), "test-conveyor-%s-%u", tag, idx );
  fd_sha256_hash( buf, strlen( (char const *)buf ), out->priv );
  fd_ed25519_public_from_private( out->pub.uc, out->priv, sha );
}

FD_FN_UNUSED static void
put_acct( fd_accdb_t *        accdb,
          fd_accdb_fork_id_t  fork_id,
          fd_bank_t *         bank,
          fd_pubkey_t const * pk,
          fd_pubkey_t const * owner,
          ulong               lamports,
          int                 executable,
          void const *        data,
          ulong               dlen ) {
  (void)fork_id;
  fd_accdb_svm_write( bank, accdb, NULL, pk, owner, data, dlen, lamports, executable, 1 );
}

FD_FN_UNUSED static void
deploy_v3_prog( fd_accdb_t *        accdb,
                fd_accdb_fork_id_t  fork_id,
                fd_bank_t *         bank,
                fd_pubkey_t const * prog_id,
                uchar const *       elf,
                ulong               elf_sz,
                ulong               deploy_slot ) {
  fd_pubkey_t pd_id;
  uchar const * seeds[ 1 ] = { prog_id->uc };
  ulong         seed_sz    = 32UL;
  uchar         bump       = 0U;
  uint          cerr       = 0U;
  FD_TEST( fd_pubkey_find_program_address(
      &fd_solana_bpf_loader_upgradeable_program_id, 1UL, seeds, &seed_sz,
      &pd_id, &bump, &cerr ) == 0 );

  uchar prog_bytes[ 36 ] = {0};
  uint const disc_prog = 2U;
  memcpy( prog_bytes + 0, &disc_prog, 4UL );
  memcpy( prog_bytes + 4, pd_id.uc,  32UL );
  put_acct( accdb, fork_id, bank, prog_id, &fd_solana_bpf_loader_upgradeable_program_id,
            50000000UL, 1, prog_bytes, sizeof(prog_bytes) );

  ulong pd_tot = 45UL + elf_sz;
  uchar * pd_buf = (uchar *)calloc( 1UL, pd_tot );
  FD_TEST( pd_buf );
  uint const disc_pd = 3U;
  memcpy( pd_buf + 0,  &disc_pd,     4UL );
  memcpy( pd_buf + 4,  &deploy_slot, 8UL );
  pd_buf[ 12 ] = 0U;
  memcpy( pd_buf + 45, elf, elf_sz );
  put_acct( accdb, fork_id, bank, &pd_id, &fd_solana_bpf_loader_upgradeable_program_id,
            5000000000UL, 0, pd_buf, pd_tot );
  free( pd_buf );
}

/* One instruction of a test transaction: program and accounts are
   indices into the transaction's key list. */
typedef struct {
  uchar         prog_idx;
  uchar         acct_cnt;
  uchar         acct_idxs[ 24 ];
  uchar const * data;
  ushort        data_sz;
} test_ix_t;

/* Builds and signs a legacy transaction with one signer (keys[0], the
   fee payer).  The last num_ro_unsigned keys are read-only. */
FD_FN_UNUSED static void
build_signed_legacy_txn_multi( fd_txn_p_t *        out_txn_p,
                               test_kp_t const *   payer,
                               uint                num_ro_unsigned,
                               uint                key_cnt,
                               fd_pubkey_t const * keys,
                               fd_hash_t const *   blockhash,
                               test_ix_t const *   ixs,
                               uint                ix_cnt,
                               fd_sha512_t *       sha ) {
  uchar msg[ 1100 ];
  ulong moff = 0UL;
  msg[ moff++ ] = 1U; /* 1 required signature */
  msg[ moff++ ] = 0U; /* 0 ro signed */
  msg[ moff++ ] = (uchar)num_ro_unsigned;
  moff += (ulong)fd_cu16_enc( (ushort)key_cnt, msg + moff );
  for( uint i = 0U; i < key_cnt; i++ ) {
    memcpy( msg + moff, keys[ i ].uc, 32UL );
    moff += 32UL;
  }
  memcpy( msg + moff, blockhash->uc, 32UL );
  moff += 32UL;
  moff += (ulong)fd_cu16_enc( (ushort)ix_cnt, msg + moff );
  for( uint k = 0U; k < ix_cnt; k++ ) {
    test_ix_t const * ix = &ixs[ k ];
    msg[ moff++ ] = ix->prog_idx;
    moff += (ulong)fd_cu16_enc( (ushort)ix->acct_cnt, msg + moff );
    for( uint j = 0U; j < ix->acct_cnt; j++ ) msg[ moff++ ] = ix->acct_idxs[ j ];
    moff += (ulong)fd_cu16_enc( ix->data_sz, msg + moff );
    if( ix->data_sz ) {
      memcpy( msg + moff, ix->data, ix->data_sz );
      moff += ix->data_sz;
    }
  }
  FD_TEST( moff + 65UL <= FD_TXN_MTU );

  uchar sig[ 64 ];
  fd_ed25519_sign( sig, msg, moff, payer->pub.uc, payer->priv, sha );

  ulong woff = 0UL;
  woff += (ulong)fd_cu16_enc( 1U, out_txn_p->payload + woff );
  memcpy( out_txn_p->payload + woff, sig, 64UL );
  woff += 64UL;
  memcpy( out_txn_p->payload + woff, msg, moff );
  woff += moff;
  out_txn_p->payload_sz = (ushort)woff;
  FD_TEST( fd_txn_parse( out_txn_p->payload, woff, TXN( out_txn_p ), NULL ) > 0UL );
}

FD_FN_UNUSED static void
build_signed_legacy_txn( fd_txn_p_t *        out_txn_p,
                         test_kp_t const *   payer,
                         uint                num_ro_unsigned,
                         uint                key_cnt,
                         fd_pubkey_t const * keys,
                         fd_hash_t const *   blockhash,
                         uint                prog_idx,
                         uint                acct_cnt,
                         uchar const *       acct_idxs,
                         uchar const *       ix_data,
                         ushort              ix_data_sz,
                         fd_sha512_t *       sha ) {
  test_ix_t ix = { .prog_idx = (uchar)prog_idx, .acct_cnt = (uchar)acct_cnt, .data = ix_data, .data_sz = ix_data_sz };
  FD_TEST( acct_cnt <= 8U );
  for( uint j = 0U; j < acct_cnt; j++ ) ix.acct_idxs[ j ] = acct_idxs[ j ];
  build_signed_legacy_txn_multi( out_txn_p, payer, num_ro_unsigned, key_cnt, keys, blockhash, &ix, 1U, sha );
}

/* Executes txns[0..txn_cnt) one after the other on rt, with rt's status
   cache if it has one.  While there are logs, nothing is taken from a
   kept path (fd_exec_call). */
FD_FN_UNUSED static void
run_sequential( fd_runtime_t *              rt,
                fd_bank_t *                 bank,
                fd_txn_p_t const *          txns,
                ulong                       txn_cnt,
                fd_exec_wave_tx_summary_t * out_sums,
                int                         logs ) {
  fd_txn_out_t *      txn_out = (fd_txn_out_t *)aligned_alloc( alignof(fd_txn_out_t), sizeof(fd_txn_out_t) );
  fd_log_collector_t * log    = (fd_log_collector_t *)calloc( 1UL, sizeof(fd_log_collector_t) );
  FD_TEST( txn_out && log );

  rt->log.log_collector     = log;
  int const enable_was = rt->log.enable_log_collector;
  rt->log.enable_log_collector = logs;
  rt->log.enable_vm_tracing = 0;
  rt->fuzz.enabled          = 1;
  rt->fuzz.reclaim_accounts = 1;
  rt->sysvar_bank_seq       = 0UL;

  for( ulong i = 0UL; i < txn_cnt; i++ ) {
    memset( txn_out, 0, sizeof(*txn_out) );
    fd_txn_in_t txn_in = {
      .txn           = &txns[ i ],
      .index_in_slot = i,
      .bundle        = { .is_bundle = 0 },
    };
    fd_log_collector_init( log, logs );
    fd_runtime_prepare_and_execute_txn( rt, bank, &txn_in, txn_out );
    int res           = txn_out->err.txn_err;
    int orig_exec_err = txn_out->err.exec_err;
    txn_out->err.exec_err = res;
    uchar comm = (uchar)!!txn_out->err.is_committable;
    if( !comm ) {
      fd_runtime_cancel_txn( rt, NULL, NULL, txn_out );
    } else {
      fd_runtime_commit_txn( rt, bank, &txn_in, txn_out );
      comm = (uchar)!!txn_out->err.is_committable;
    }
    out_sums[ i ] = (fd_exec_wave_tx_summary_t){
      .res         = res,
      .exec_err    = orig_exec_err,
      .custom_err  = res ? txn_out->err.custom_err : 0U,
      .cu_used     = txn_out->details.compute_budget.compute_unit_limit -
                     txn_out->details.compute_budget.compute_meter,
      .committable = comm,
    };
  }

  rt->log.enable_log_collector = enable_was;
  free( log );
  free( txn_out );
}

FD_FN_UNUSED static void
run_sequential_reference( fd_runtime_t *              rt,
                          fd_bank_t *                 bank,
                          fd_txn_p_t const *          txns,
                          ulong                       txn_cnt,
                          fd_exec_wave_tx_summary_t * out_sums ) {
  run_sequential( rt, bank, txns, txn_cnt, out_sums, 1 );
}

#endif /* HEADER_fd_src_flamenco_runtime_test_exec_spec_util_h */
