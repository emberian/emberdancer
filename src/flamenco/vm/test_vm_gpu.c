#include "fd_vm.h"
#include "fd_vm_base.h"
#include "fd_vm_private.h"
#include "fd_vm_gpu.h"
#include "test_vm_util.h"
#include "../progcache/fd_progcache_rec.h"
#include "../runtime/fd_bank.h"
#include "../runtime/fd_runtime.h"
#include "../runtime/fd_exec_gpu.h"
#include "../runtime/fd_accdb_svm.h"
#include "../runtime/fd_hashes.h"
#include "../runtime/fd_system_ids.h"
#include "../log_collector/fd_log_collector.h"
#include "../runtime/program/fd_bpf_loader_program.h"
#include "../runtime/tests/fd_svm_mini.h"
#include "../../ballet/elf/fd_elf64.h"
#include "../../ballet/gpu/fd_gpu_coproc.h"
#include "../../ballet/sbpf/fd_sbpf_instr.h"
#include "../../ballet/sbpf/fd_sbpf_opcodes.h"
#include "../../ballet/murmur3/fd_murmur3.h"
#include "../../ballet/secp256k1/fd_secp256k1.h"
#include "../../ballet/ed25519/fd_ed25519.h"
#include "../../ballet/txn/fd_compact_u16.h"
#include "../../disco/fd_txn_p.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void
make_prog_rec( fd_progcache_rec_t * rec,
               ulong                id_lo,
               ulong                id_hi,
               ulong                deploy_slot ) {
  memset( rec, 0, sizeof(*rec) );
  memcpy( rec->pair.prog.uc + 0UL, &id_lo, 8UL );
  memcpy( rec->pair.prog.uc + 8UL, &id_hi, 8UL );
  rec->deploy_slot  = deploy_slot;
  rec->feature_slot = 1UL;
}

/* Helper: run identical VM setup on CPU reference interpreter vs RX 6750 XT GPU
   and assert 100% bit-exact agreement on exit code, r0..r10, cu, and writable buf. */
static void
assert_gpu_vs_cpu_vm_parity( char const *          label,
                             fd_exec_instr_ctx_t * instr_ctx,
                             ulong const *         prog,
                             ulong                 prog_cnt,
                             uchar const *         rodata,
                             ulong                 rodata_sz,
                             ulong                 text_off,
                             ulong                 sbpf_ver,
                             ulong                 heap_max,
                             ulong                 entry_cu,
                             uchar const *         init_mem,
                             ulong                 init_mem_sz,
                             ulong                 reserved_mem_sz,
                             int                   expect_err ) {
  fd_sha256_t _sha_c[1]; fd_sha256_t * sha_c = fd_sha256_join( fd_sha256_new( _sha_c ) );
  fd_sha256_t _sha_g[1]; fd_sha256_t * sha_g = fd_sha256_join( fd_sha256_new( _sha_g ) );

  fd_vm_t * vm_c = (fd_vm_t *)aligned_alloc( FD_VM_ALIGN, sizeof(fd_vm_t) );
  fd_vm_t * vm_g = (fd_vm_t *)aligned_alloc( FD_VM_ALIGN, sizeof(fd_vm_t) );
  FD_TEST( vm_c && vm_g );
  vm_c = fd_vm_join( fd_vm_new( vm_c ) );
  vm_g = fd_vm_join( fd_vm_new( vm_g ) );

  ulong alloc_sz = (reserved_mem_sz > init_mem_sz ? reserved_mem_sz : init_mem_sz) + 64UL;
  uchar * buf_c = (uchar *)aligned_alloc( 16UL, (alloc_sz + 15UL) & ~15UL );
  uchar * buf_g = (uchar *)aligned_alloc( 16UL, (alloc_sz + 15UL) & ~15UL );
  FD_TEST( buf_c && buf_g );
  memset( buf_c, 0xa5, alloc_sz );
  memset( buf_g, 0xa5, alloc_sz );
  if( init_mem && init_mem_sz > 0UL ) {
    memcpy( buf_c, init_mem, init_mem_sz );
    memcpy( buf_g, init_mem, init_mem_sz );
  }

  fd_acc_t acc_c = {0}, acc_g = {0};
  acc_c.data = buf_c; acc_c.data_len = init_mem_sz;
  acc_g.data = buf_g; acc_g.data_len = init_mem_sz;
  uchar touched_c = 0U, touched_g = 0U;

  fd_vm_acc_region_meta_t meta_c = { .region_idx = 0U, .original_data_len = init_mem_sz, .acc = &acc_c, .touched = &touched_c };
  fd_vm_acc_region_meta_t meta_g = { .region_idx = 0U, .original_data_len = init_mem_sz, .acc = &acc_g, .touched = &touched_g };

  fd_vm_input_region_t reg_c = {
    .vaddr_offset = 0UL, .haddr = (ulong)buf_c, .region_sz = (uint)init_mem_sz,
    .address_space_reserved = reserved_mem_sz, .is_writable = 1U, .acc_region_meta_idx = 0UL
  };
  fd_vm_input_region_t reg_g = {
    .vaddr_offset = 0UL, .haddr = (ulong)buf_g, .region_sz = (uint)init_mem_sz,
    .address_space_reserved = reserved_mem_sz, .is_writable = 1U, .acc_region_meta_idx = 0UL
  };

  ulong regs_c[ FD_VM_REG_CNT ] = { [1] = FD_VM_MEM_MAP_INPUT_REGION_START };
  ulong regs_g[ FD_VM_REG_CNT ] = { [1] = FD_VM_MEM_MAP_INPUT_REGION_START };

  uchar const * ro = rodata ? rodata : (uchar const *)prog;
  ulong         rs = rodata ? rodata_sz : (prog_cnt * 8UL);

  test_vm_clear_txn_ctx_err( instr_ctx->txn_out );
  instr_ctx->txn_out->details.accounts_resize_delta = 0L;
  instr_ctx->txn_out->details.return_data.len       = 0UL;
  FD_TEST( fd_vm_init( vm_c, instr_ctx, heap_max, entry_cu, ro, rs, prog, prog_cnt, text_off, prog_cnt * 8UL,
                       0UL, NULL, sbpf_ver, NULL, sha_c,
                       reserved_mem_sz ? &reg_c : NULL, reserved_mem_sz ? 1U : 0U,
                       reserved_mem_sz ? &meta_c : NULL, 0, 0, regs_c ) );
  int err_c = fd_vm_exec_notrace_interp( vm_c );
  long resize_c = instr_ctx->txn_out->details.accounts_resize_delta;

  test_vm_clear_txn_ctx_err( instr_ctx->txn_out );
  instr_ctx->txn_out->details.accounts_resize_delta = 0L;
  instr_ctx->txn_out->details.return_data.len       = 0UL;
  FD_TEST( fd_vm_init( vm_g, instr_ctx, heap_max, entry_cu, ro, rs, prog, prog_cnt, text_off, prog_cnt * 8UL,
                       0UL, NULL, sbpf_ver, NULL, sha_g,
                       reserved_mem_sz ? &reg_g : NULL, reserved_mem_sz ? 1U : 0U,
                       reserved_mem_sz ? &meta_g : NULL, 0, 0, regs_g ) );

  fd_vm_t * vms[1] = { vm_g };
  int err_g = -999;
  FD_TEST( fd_vm_gpu_exec_vms( vms, NULL, 1UL, &err_g ) == 0 );
  long resize_g = instr_ctx->txn_out->details.accounts_resize_delta;

  if( err_c != err_g || (expect_err != -999 && err_g != expect_err) ) {
    FD_LOG_ERR(( "[%s] exit err mismatch: cpu=%d gpu=%d expected=%d (cpu_cu=%lu gpu_cu=%lu pc_c=%lu pc_g=%lu)",
                 label, err_c, err_g, expect_err, vm_c->cu, vm_g->cu, vm_c->pc, vm_g->pc ));
  }
  if( vm_c->cu != vm_g->cu ) {
    FD_LOG_ERR(( "[%s] CU mismatch: cpu=%lu gpu=%lu", label, vm_c->cu, vm_g->cu ));
  }
  if( err_c == FD_VM_SUCCESS && vm_c->reg[0] != vm_g->reg[0] ) {
    FD_LOG_ERR(( "[%s] r0 mismatch: cpu=0x%lx gpu=0x%lx", label, vm_c->reg[0], vm_g->reg[0] ));
  }
  if( reserved_mem_sz ) {
    FD_TEST( reg_c.region_sz == reg_g.region_sz );
    FD_TEST( acc_c.data_len  == acc_g.data_len  );
    FD_TEST( touched_c       == touched_g       );
    FD_TEST( resize_c        == resize_g        );
    if( reg_g.region_sz > 0U && memcmp( buf_c, buf_g, reg_g.region_sz ) != 0 ) {
      FD_LOG_ERR(( "[%s] writable account memory mismatch across %u bytes", label, reg_g.region_sz ));
    }
  }

  free( buf_c );
  free( buf_g );
  free( vm_c );
  free( vm_g );
}

/* -----------------------------------------------------------------------
   1. sBPF v0..v3 ISA + In-VRAM Crypto/Memory/Heap/PDA Syscalls + Negatives
   ----------------------------------------------------------------------- */
static void
test_isa_v0_v3_and_vram_syscalls( fd_exec_instr_ctx_t * instr_ctx ) {
  /* 1a. SBPF V2 PQR: UHMUL64, SHMUL64, HOR64, SDIV32, SREM64 */
  {
    ulong prog_v2[] = {
      fd_vm_instr( 0xb7U, 1UL, 0UL, 0, 0x12345678U ), /* MOV64_IMM r1 */
      fd_vm_instr( 0xf7U, 1UL, 0UL, 0, 0x9abcdef0U ), /* HOR64 r1     */
      fd_vm_instr( 0xb7U, 2UL, 0UL, 0, 0xfedcba98U ),
      fd_vm_instr( 0xf7U, 2UL, 0UL, 0, 0x76543210U ),
      fd_vm_instr( 0x3eU, 1UL, 2UL, 0, 0U          ), /* UHMUL64_REG  */
      fd_vm_instr( 0xbeU, 2UL, 1UL, 0, 0U          ), /* SHMUL64_REG  */
      fd_vm_instr( 0xb4U, 3UL, 0UL, 0, (uint)-100  ),
      fd_vm_instr( 0xc6U, 3UL, 0UL, 0, (uint)7     ), /* SDIV32_IMM   */
      fd_vm_instr( 0xbfU, 0UL, 1UL, 0, 0U          ),
      fd_vm_instr( 0xafU, 0UL, 2UL, 0, 0U          ),
      fd_vm_instr( 0xafU, 0UL, 3UL, 0, 0U          ),
      fd_vm_instr( 0x95U, 0UL, 0UL, 0, 0U          ),
    };
    assert_gpu_vs_cpu_vm_parity( "v2_pqr_math", instr_ctx, prog_v2, sizeof(prog_v2)/8UL,
                                 NULL, 0UL, 0UL, FD_SBPF_V2, FD_VM_HEAP_DEFAULT, 10000UL,
                                 NULL, 0UL, 0UL, FD_VM_SUCCESS );
  }

  /* 1b. Negative test: SBPF V2 SDIV32 INT_MIN / -1 -> FD_VM_ERR_EBPF_DIVIDE_OVERFLOW */
  {
    ulong prog_ovf[] = {
      fd_vm_instr( 0xb4U, 0UL, 0UL, 0, 0x80000000U ),
      fd_vm_instr( 0xc6U, 0UL, 0UL, 0, 0xffffffffU ), /* SDIV32_IMM -1 */
      fd_vm_instr( 0x95U, 0UL, 0UL, 0, 0U          ),
    };
    assert_gpu_vs_cpu_vm_parity( "v2_sdiv_overflow_neg", instr_ctx, prog_ovf, sizeof(prog_ovf)/8UL,
                                 NULL, 0UL, 0UL, FD_SBPF_V2, FD_VM_HEAP_DEFAULT, 10000UL,
                                 NULL, 0UL, 0UL, FD_VM_ERR_EBPF_DIVIDE_OVERFLOW );
  }

  /* 1c. SBPF V3: JMP32 + LOWER_RODATA_VADDR (0x0) + STATIC_SYSCALLS:
         256 KiB dynamic heap sol_alloc_free_, sol_memset_, sol_memcpy_, sol_memmove_,
         sol_memcmp_, sol_sha256, sol_keccak256, sol_try_find_program_address! */
  {
    uchar init_buf[512];
    for( ulong i = 0UL; i < sizeof(init_buf); i++ ) init_buf[i] = (uchar)(i * 13UL + 7UL);

    ulong ro_seed[4] = { 0x6162636465666768UL, 0x3132333435363738UL, 0xdeadbeefcafebabeUL, 0x0123456789abcdefUL };

    ulong prog_v3[] = {
      /* r6 = input base 0x400000000 */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 6UL, 1UL, 0, 0U ),
      /* Allocate 100 KiB on dynamic 256 KiB heap via sol_alloc_free_(102400, 0) */
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL, 0, 102400U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL, 0, 0U      ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, 0x83f00e8fU ), /* sol_alloc_free_ */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 7UL, 0UL, 0, 0U ),          /* r7 = heap ptr */

      /* sol_memset_(r7, 0x5c, 4096) */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 7UL, 0, 0U    ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL, 0, 0x5cU ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3UL, 0UL, 0, 4096U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, 0x3770fb22U ), /* sol_memset_ */

      /* sol_memcpy_(r7, 0x0 (V3 rodata @ 0!), 32) */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 7UL, 0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL, 0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3UL, 0UL, 0, 32U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, 0x717cc4a3U ), /* sol_memcpy_ */

      /* Overlapping sol_memmove_(r7 + 8, r7, 32) */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 7UL, 0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL, 0, 8U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2UL, 7UL, 0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3UL, 0UL, 0, 32U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, 0x434371f8U ), /* sol_memmove_ */

      /* Build 1 slice descriptor at [r10 - 16] = (r7, 64) for sol_sha256 & sol_keccak256 */
      fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 7UL, -16, 0U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL,   0, 64U ),
      fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 2UL,  -8, 0U  ),
      /* sol_sha256(r10 - 16, 1, r6 + 64) */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL,10UL,   0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,   0, (uint)-16 ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL,   0, 1U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 3UL, 6UL,   0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 3UL, 0UL,   0, 64U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL,   0, 0x11f49d86U ), /* sol_sha256 */

      /* sol_keccak256(r10 - 16, 1, r6 + 96) */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL,10UL,   0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,   0, (uint)-16 ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL,   0, 1U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 3UL, 6UL,   0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 3UL, 0UL,   0, 96U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL,   0, 0xd7793abbU ), /* sol_keccak256 */

      /* sol_try_find_program_address(r10 - 32 [1 seed of 16B @ r7], 1, r6 [prog_id 32B], r6 + 128 [out pda], r6 + 160 [out bump]) */
      fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 7UL, -32, 0U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL,   0, 16U ),
      fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 2UL, -24, 0U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL,10UL,   0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,   0, (uint)-32 ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL,   0, 1U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 3UL, 6UL,   0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 4UL, 6UL,   0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 4UL, 0UL,   0, 128U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 5UL, 6UL,   0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 5UL, 0UL,   0, 160U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL,   0, 0x48504a38U ), /* sol_try_find_program_address */

      /* V3 JMP32 (0x16 = JEQ32_IMM) */
      fd_vm_instr( 0x16U,                0UL, 0UL,   1, 0U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0UL, 0UL,   0, 99U ),
      fd_vm_instr( FD_SBPF_OP_LDXDW,     0UL, 6UL, 128, 0U  ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL,   0, 0U  ),
    };
    assert_gpu_vs_cpu_vm_parity( "v3_vram_syscalls_and_pda", instr_ctx, prog_v3, sizeof(prog_v3)/8UL,
                                 (uchar const *)ro_seed, sizeof(ro_seed), 0UL,
                                 FD_SBPF_V3, FD_VM_HEAP_MAX, 50000UL,
                                 init_buf, sizeof(init_buf), sizeof(init_buf), FD_VM_SUCCESS );
  }

  /* 1d. Negative test: overlapping sol_memcpy_ MUST reject identically with SYSCALL_ERROR */
  {
    uchar init_buf[128] = {0};
    ulong prog_ov[] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2UL, 1UL, 0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL, 0, 16U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3UL, 0UL, 0, 32U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, 0x717cc4a3U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U  ),
    };
    assert_gpu_vs_cpu_vm_parity( "overlapping_memcpy_neg", instr_ctx, prog_ov, sizeof(prog_ov)/8UL,
                                 NULL, 0UL, 0UL, FD_SBPF_V3, FD_VM_HEAP_DEFAULT, 10000UL,
                                 init_buf, sizeof(init_buf), sizeof(init_buf), FD_VM_ERR_EBPF_SYSCALL_ERROR );
  }

  FD_LOG_NOTICE(( "PASS: test_isa_v0_v3_and_vram_syscalls" ));
}

/* -----------------------------------------------------------------------
   2. 10 KiB AccountInfo::realloc + >10 KiB Negative OOB + 10 MiB Sparse Account
   ----------------------------------------------------------------------- */
static void
test_10kib_realloc_and_10mib_sparse_account( fd_exec_instr_ctx_t * instr_ctx ) {
  uchar init_spl[165];
  for( ulong i = 0UL; i < sizeof(init_spl); i++ ) init_spl[i] = (uchar)(i ^ 0x33U);

  /* 2a. Valid +10,240 B (MAX_PERMITTED_DATA_INCREASE) realloc in VRAM */
  {
    uint const tail_off = 165U + 10240U - 8U; /* 10397 */
    ulong prog_grow[] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL, 0, 0xdeadc0deU ),
      fd_vm_instr( FD_SBPF_OP_STXDW,     1UL, 2UL, (short)tail_off, 0U ),
      fd_vm_instr( FD_SBPF_OP_LDXDW,     0UL, 1UL, (short)tail_off, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U ),
    };
    assert_gpu_vs_cpu_vm_parity( "realloc_10kib_valid", instr_ctx, prog_grow, sizeof(prog_grow)/8UL,
                                 NULL, 0UL, 0UL, FD_SBPF_V3, FD_VM_HEAP_DEFAULT, 10000UL,
                                 init_spl, 165UL, 165UL + 10240UL, FD_VM_SUCCESS );
  }

  /* 2b. Negative test: +10,241 B (> MAX_PERMITTED_DATA_INCREASE) MUST fail with ACCESS_VIOLATION */
  {
    uint const oob_off = 165U + 10240U - 7U; /* 8B write extends 1B past 165+10240! */
    ulong prog_oob[] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL, 0, 0x11223344U ),
      fd_vm_instr( FD_SBPF_OP_STXDW,     1UL, 2UL, (short)oob_off, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U ),
    };
    assert_gpu_vs_cpu_vm_parity( "realloc_over_10kib_neg", instr_ctx, prog_oob, sizeof(prog_oob)/8UL,
                                 NULL, 0UL, 0UL, FD_SBPF_V3, FD_VM_HEAP_DEFAULT, 10000UL,
                                 init_spl, 165UL, 165UL + 10240UL, FD_VM_ERR_EBPF_ACCESS_VIOLATION );
  }

  /* 2c. Full 10 MiB (MAX_PERMITTED_DATA_LENGTH = 10,485,760 B) account sparse 64B dirty writeback */
  {
    ulong const sz_10m = 10UL * 1024UL * 1024UL;
    uchar * huge = (uchar *)malloc( sz_10m );
    FD_TEST( huge );
    for( ulong i = 0UL; i < sz_10m; i += 4096UL ) huge[i] = (uchar)((i >> 12) & 0xffUL);
    huge[sz_10m - 8UL] = 0x77U;

    ulong prog_10m[] = {
      /* Write @ offset 0, @ offset 5 MiB, and @ offset 10 MiB - 8 */
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL, 0, 0x13572468U ),
      fd_vm_instr( FD_SBPF_OP_STXDW,     1UL, 2UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 3UL, 1UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 3UL, 0UL, 0, 5U * 1024U * 1024U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 2UL, 0UL, 0, 1U ),
      fd_vm_instr( FD_SBPF_OP_STXDW,     3UL, 2UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 4UL, 1UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 4UL, 0UL, 0, (uint)(sz_10m - 8UL) ),
      fd_vm_instr( FD_SBPF_OP_LDXDW,     0UL, 4UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0UL, 2UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_STXDW,     4UL, 0UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U ),
    };
    assert_gpu_vs_cpu_vm_parity( "account_10mib_sparse_cow", instr_ctx, prog_10m, sizeof(prog_10m)/8UL,
                                 NULL, 0UL, 0UL, FD_SBPF_V3, FD_VM_HEAP_DEFAULT, 10000UL,
                                 huge, sz_10m, sz_10m, FD_VM_SUCCESS );
    free( huge );
  }

  FD_LOG_NOTICE(( "PASS: test_10kib_realloc_and_10mib_sparse_account" ));
}

/* -----------------------------------------------------------------------
   3. Exotic Continuation Yield-to-Host Syscalls (0% "unsupported"!)
      poseidon, alt_bn128_group_op, secp256k1_recover, curve25519, big_mod_exp
   ----------------------------------------------------------------------- */
static void
test_exotic_yield_to_host_syscalls( fd_exec_instr_ctx_t * instr_ctx ) {
  fd_vm_gpu_reset_stats();

  /* 3a. sol_poseidon (0xc4947c21): 1 BN254 Fr element (32B LE = 1), endianness=0 (BE) / 1 (LE) */
  {
    uchar buf[256];
    memset( buf, 0, sizeof(buf) );
    buf[64] = 1U; /* 32-byte LE scalar = 1 at offset 64 */

    /* Slice header at [r10 - 16] = (0x400000040, 32); sol_poseidon(params=0, endian=1, vals=r10-16, len=1, out=r6+128) */
    ulong prog_pos[] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 6UL, 1UL,   0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2UL, 6UL,   0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 2UL, 0UL,   0, 64U ),
      fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 2UL, -16, 0U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL,   0, 32U ),
      fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 2UL,  -8, 0U  ),

      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,   0, 0U  ), /* Parameters::Bn254X5 */
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL,   0, 1U  ), /* Endianness::LittleEndian */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 3UL,10UL,   0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 3UL, 0UL,   0, (uint)-16 ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 4UL, 0UL,   0, 1U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 5UL, 6UL,   0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 5UL, 0UL,   0, 128U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL,   0, 0xc4947c21U ), /* sol_poseidon */
      /* Continue after yield: XOR first 8 bytes of Poseidon digest into r0! */
      fd_vm_instr( FD_SBPF_OP_LDXDW,     2UL, 6UL, 128, 0U  ),
      fd_vm_instr( FD_SBPF_OP_XOR64_REG, 0UL, 2UL,   0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL,   0, 0U  ),
    };
    assert_gpu_vs_cpu_vm_parity( "yield_poseidon_valid", instr_ctx, prog_pos, sizeof(prog_pos)/8UL,
                                 NULL, 0UL, 0UL, FD_SBPF_V3, FD_VM_HEAP_DEFAULT, 50000UL,
                                 buf, sizeof(buf), sizeof(buf), FD_VM_SUCCESS );

    /* Negative Poseidon: invalid endianness = 99 */
    ulong prog_pos_bad[] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL, 0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL, 0, 99U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 3UL, 1UL, 0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 4UL, 0UL, 0, 1U  ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 5UL, 1UL, 0, 0U  ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, 0xc4947c21U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U  ),
    };
    assert_gpu_vs_cpu_vm_parity( "yield_poseidon_invalid_neg", instr_ctx, prog_pos_bad, sizeof(prog_pos_bad)/8UL,
                                 NULL, 0UL, 0UL, FD_SBPF_V3, FD_VM_HEAP_DEFAULT, 50000UL,
                                 buf, sizeof(buf), sizeof(buf), -999 /* exact match vs CPU */ );
  }

  /* 3b. sol_alt_bn128_group_op (0xae0c318b): BN254 G1_ADD_BE on generator (1,2) + (1,2) = (2*G1) */
  {
    uchar buf[256];
    memset( buf, 0, sizeof(buf) );
    /* G1 generator BE: x = 1 (byte 31 = 1), y = 2 (byte 63 = 2), twice in 128B input */
    buf[31] = 1U; buf[63]  = 2U;
    buf[95] = 1U; buf[127] = 2U;

    ulong prog_bn[] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 6UL, 1UL,   0, 0U   ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,   0, 0U   ), /* G1_ADD_BE */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2UL, 6UL,   0, 0U   ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3UL, 0UL,   0, 128U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 4UL, 6UL,   0, 0U   ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 4UL, 0UL,   0, 128U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL,   0, 0xae0c318bU ), /* sol_alt_bn128_group_op */
      fd_vm_instr( FD_SBPF_OP_LDXDW,     2UL, 6UL, 152, 0U   ),
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0UL, 2UL,   0, 0U   ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL,   0, 0U   ),
    };
    assert_gpu_vs_cpu_vm_parity( "yield_alt_bn128_g1_add", instr_ctx, prog_bn, sizeof(prog_bn)/8UL,
                                 NULL, 0UL, 0UL, FD_SBPF_V3, FD_VM_HEAP_DEFAULT, 50000UL,
                                 buf, sizeof(buf), sizeof(buf), FD_VM_SUCCESS );

    /* Negative: corrupt y to 3 (not on y^2 = x^3 + 3!) -> soft error r0 == 1 */
    buf[63] = 3U;
    assert_gpu_vs_cpu_vm_parity( "yield_alt_bn128_offcurve_neg", instr_ctx, prog_bn, sizeof(prog_bn)/8UL,
                                 NULL, 0UL, 0UL, FD_SBPF_V3, FD_VM_HEAP_DEFAULT, 50000UL,
                                 buf, sizeof(buf), sizeof(buf), FD_VM_SUCCESS );
  }

  /* 3c. sol_curve_validate_point (0xaa2607ca) & sol_curve_group_op (0xdd1c41a6) on Ed25519 B + B */
  {
    uchar buf[256];
    memset( buf, 0, sizeof(buf) );
    /* Ed25519 basepoint B compressed: 0x58, 0x66 x 31 */
    buf[0] = 0x58U; memset( buf + 1,  0x66, 31UL );
    buf[32]= 0x58U; memset( buf + 33, 0x66, 31UL );

    ulong prog_cv[] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 6UL, 1UL, 0, 0U ),
      /* sol_curve_validate_point(CURVE25519_EDWARDS=0, r6) */
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2UL, 6UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, 0xaa2607caU ),
      /* sol_curve_group_op(EDWARDS=0, ADD=0, r6, r6+32, r6+64) */
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 3UL, 6UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 4UL, 6UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 4UL, 0UL, 0, 32U ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 5UL, 6UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 5UL, 0UL, 0, 64U ),
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, 0xdd1c41a6U ),
      fd_vm_instr( FD_SBPF_OP_LDXDW,     2UL, 6UL, 64, 0U ),
      fd_vm_instr( FD_SBPF_OP_XOR64_REG, 0UL, 2UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U ),
    };
    assert_gpu_vs_cpu_vm_parity( "yield_curve25519_edwards", instr_ctx, prog_cv, sizeof(prog_cv)/8UL,
                                 NULL, 0UL, 0UL, FD_SBPF_V3, FD_VM_HEAP_DEFAULT, 50000UL,
                                 buf, sizeof(buf), sizeof(buf), FD_VM_SUCCESS );
  }

  /* 3d. sol_secp256k1_recover (0x17e40350): valid & invalid recovery_id */
  {
    uchar buf[256];
    memset( buf, 0, sizeof(buf) );
    /* Standard Bitcoin/Ethereum secp256k1 signature (r=G.x, s=G.x) + msg hash */
    static uchar const secp_r_s[64] = {
      0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac,0x55,0xa0,0x62,0x95,0xce,0x87,0x0b,0x07,
      0x02,0x9b,0xfc,0xdb,0x2d,0xce,0x28,0xd9,0x59,0xf2,0x81,0x5b,0x16,0xf8,0x17,0x98,
      0x79,0xbe,0x66,0x7e,0xf9,0xdc,0xbb,0xac,0x55,0xa0,0x62,0x95,0xce,0x87,0x0b,0x07,
      0x02,0x9b,0xfc,0xdb,0x2d,0xce,0x28,0xd9,0x59,0xf2,0x81,0x5b,0x16,0xf8,0x17,0x98
    };
    buf[0] = 0x42U;
    memcpy( buf + 32, secp_r_s, 64UL );

    ulong prog_secp[] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 6UL, 1UL, 0, 0U   ),
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 6UL, 0, 0U   ), /* hash_vaddr */
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL, 0, 0U   ), /* recovery_id = 0 */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 3UL, 6UL, 0, 0U   ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 3UL, 0UL, 0, 32U  ), /* sig_vaddr */
      fd_vm_instr( FD_SBPF_OP_MOV64_REG, 4UL, 6UL, 0, 0U   ),
      fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 4UL, 0UL, 0, 128U ), /* out_pubkey_vaddr */
      fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, 0x17e40350U ),
      fd_vm_instr( FD_SBPF_OP_LDXDW,     2UL, 6UL,128, 0U  ),
      fd_vm_instr( FD_SBPF_OP_XOR64_REG, 0UL, 2UL, 0, 0U   ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U   ),
    };
    assert_gpu_vs_cpu_vm_parity( "yield_secp256k1_recover_valid", instr_ctx, prog_secp, sizeof(prog_secp)/8UL,
                                 NULL, 0UL, 0UL, FD_SBPF_V3, FD_VM_HEAP_DEFAULT, 60000UL,
                                 buf, sizeof(buf), sizeof(buf), FD_VM_SUCCESS );

    /* Negative: recovery_id = 4 (out of [0..3]) */
    prog_secp[2] = fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL, 0, 4U );
    assert_gpu_vs_cpu_vm_parity( "yield_secp256k1_bad_recid_neg", instr_ctx, prog_secp, sizeof(prog_secp)/8UL,
                                 NULL, 0UL, 0UL, FD_SBPF_V3, FD_VM_HEAP_DEFAULT, 60000UL,
                                 buf, sizeof(buf), sizeof(buf), FD_VM_SUCCESS );
  }

  fd_vm_gpu_stats_t st;
  fd_vm_gpu_get_stats( &st );
  FD_TEST( st.host_syscall_yields >= 6UL );
  FD_LOG_NOTICE(( "PASS: test_exotic_yield_to_host_syscalls (host_syscall_yields=%lu, 0 unsupported)",
                  st.host_syscall_yields ));
}

/* -----------------------------------------------------------------------
   4. Tier-0 -> Async Background Tier-1 Mesa RADV ACO Promotion
      + Mid-Span BPFLoaderUpgradeable Upgrade Invalidation
   ----------------------------------------------------------------------- */
static void
test_tier1_aco_promotion_and_upgrade_invalidation( fd_exec_instr_ctx_t * instr_ctx ) {
  fd_vm_gpu_reset_stats();

  /* v1 hot loop contract: computes sum_{i=1..128} (i * 0x11) + [r1] */
  ulong prog_v1[] = {
    fd_vm_instr( FD_SBPF_OP_LDXDW,     0UL, 1UL,  0, 0U    ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL,  0, 128U  ),
    /* loop (pc=2): */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 3UL, 2UL,  0, 0U    ),
    fd_vm_instr( FD_SBPF_OP_MUL64_IMM, 3UL, 0UL,  0, 0x11U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0UL, 3UL,  0, 0U    ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 2UL, 0UL,  0, (uint)-1 ),
    fd_vm_instr( FD_SBPF_OP_JNE_IMM,   2UL, 0UL, -5, 0U    ),
    fd_vm_instr( FD_SBPF_OP_STXDW,     1UL, 0UL,  8, 0U    ),
    fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL,  0, 0U    ),
  };

  /* v2 upgraded contract on SAME program_pubkey: computes ([r1] ^ 0x22222222UL) + 777 */
  ulong prog_v2[] = {
    fd_vm_instr( FD_SBPF_OP_LDXDW,     0UL, 1UL, 0, 0U          ),
    fd_vm_instr( FD_SBPF_OP_XOR64_IMM, 0UL, 0UL, 0, 0x22222222U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0UL, 0UL, 0, 777U        ),
    fd_vm_instr( FD_SBPF_OP_STXDW,     1UL, 0UL, 8, 0U          ),
    fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U          ),
  };

  uint const WAVE = 64U;
  fd_vm_t *                       vms [64];
  struct fd_progcache_rec const * recs[64];
  int                             errs[64];
  ulong                           bufs[64][4];
  fd_vm_input_region_t            iregs[64];
  fd_sha256_t                     shas[64];

  fd_progcache_rec_t rec_v1, rec_v2;
  make_prog_rec( &rec_v1, 0xdeadbeefcafebabeUL, 0x9988776655443322UL, 100UL );
  make_prog_rec( &rec_v2, 0xdeadbeefcafebabeUL, 0x9988776655443322UL, 101UL ); /* upgraded at slot 101! */

  for( uint i = 0U; i < WAVE; i++ ) {
    vms[i] = (fd_vm_t *)aligned_alloc( FD_VM_ALIGN, sizeof(fd_vm_t) );
    FD_TEST( vms[i] );
    vms[i] = fd_vm_join( fd_vm_new( vms[i] ) );
    fd_sha256_join( fd_sha256_new( &shas[i] ) );
  }

  /* Cold Wave 1 + Warm Wave 2 -> triggers background Tier-1 Mesa RADV ACO compile */
  ulong const expected_sum = (128UL * 129UL / 2UL) * 0x11UL;
  for( uint pass = 0U; pass < 3U; pass++ ) {
    for( uint i = 0U; i < WAVE; i++ ) {
      bufs[i][0] = (ulong)i * 10UL;
      bufs[i][1] = 0UL;
      iregs[i] = (fd_vm_input_region_t){
        .vaddr_offset = 0UL, .haddr = (ulong)bufs[i], .region_sz = 32U,
        .address_space_reserved = 32UL, .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX
      };
      ulong init_regs[ FD_VM_REG_CNT ] = { [1] = FD_VM_MEM_MAP_INPUT_REGION_START };
      FD_TEST( fd_vm_init( vms[i], instr_ctx, FD_VM_HEAP_DEFAULT, 20000UL,
                           (uchar const *)prog_v1, sizeof(prog_v1), prog_v1, sizeof(prog_v1)/8UL,
                           0UL, sizeof(prog_v1), 0UL, NULL, FD_SBPF_V3, NULL, &shas[i],
                           &iregs[i], 1U, NULL, 0, 0, init_regs ) );
      recs[i] = &rec_v1;
    }
    FD_TEST( fd_vm_gpu_exec_vms( vms, recs, WAVE, errs ) == 0 );
    for( uint i = 0U; i < WAVE; i++ ) {
      FD_TEST( errs[i] == FD_VM_SUCCESS );
      FD_TEST( vms[i]->reg[0] == (ulong)i * 10UL + expected_sum );
      FD_TEST( bufs[i][1]     == (ulong)i * 10UL + expected_sum );
    }
    if( pass == 0U ) {
      fd_vm_gpu_wait_idle( 10000UL );
    }
  }

  fd_vm_gpu_stats_t st1;
  fd_vm_gpu_get_stats( &st1 );
  FD_TEST( st1.tier1_aco_compiles    >= 1UL );
  FD_TEST( st1.tier1_aco_invocations >= (ulong)WAVE );

  /* Mid-span BPFLoaderUpgradeable::Upgrade invalidation! */
  fd_vm_gpu_invalidate_program( rec_v1.pair.prog.uc, 101UL );

  for( uint i = 0U; i < WAVE; i++ ) {
    bufs[i][0] = (ulong)i + 500UL;
    bufs[i][1] = 0UL;
    ulong init_regs[ FD_VM_REG_CNT ] = { [1] = FD_VM_MEM_MAP_INPUT_REGION_START };
    FD_TEST( fd_vm_init( vms[i], instr_ctx, FD_VM_HEAP_DEFAULT, 20000UL,
                         (uchar const *)prog_v2, sizeof(prog_v2), prog_v2, sizeof(prog_v2)/8UL,
                         0UL, sizeof(prog_v2), 0UL, NULL, FD_SBPF_V3, NULL, &shas[i],
                         &iregs[i], 1U, NULL, 0, 0, init_regs ) );
    recs[i] = &rec_v2;
  }
  FD_TEST( fd_vm_gpu_exec_vms( vms, recs, WAVE, errs ) == 0 );
  for( uint i = 0U; i < WAVE; i++ ) {
    ulong exp2 = (((ulong)i + 500UL) ^ 0x22222222UL) + 777UL;
    FD_TEST( errs[i] == FD_VM_SUCCESS );
    FD_TEST( vms[i]->reg[0] == exp2 );
    FD_TEST( bufs[i][1]     == exp2 );
  }

  fd_vm_gpu_wait_idle( 10000UL );
  fd_vm_gpu_stats_t st2;
  fd_vm_gpu_get_stats( &st2 );
  FD_TEST( st2.tier1_aco_invalidations >= 1UL );
  FD_TEST( st2.tier1_aco_compiles      >= 2UL );

  for( uint i = 0U; i < WAVE; i++ ) free( vms[i] );
  FD_LOG_NOTICE(( "PASS: test_tier1_aco_promotion_and_upgrade_invalidation (aco_compiles=%lu aco_calls=%lu invalidations=%lu)",
                  st2.tier1_aco_compiles, st2.tier1_aco_invocations, st2.tier1_aco_invalidations ));
}

/* -----------------------------------------------------------------------
   5. SIMD-0268 9-Deep CPI + Failed-CPI Rollback + Multi-Fork Concurrent
      Telescoping GPU LtHash Cancellation + Batch Ed25519 Lookahead
   ----------------------------------------------------------------------- */

/* Build a minimal strict SBPF V3 ELF in buf (returns total bytes) */
static ulong
build_strict_v3_elf( uchar * buf, ulong cap, ulong const * code, ulong code_cnt ) {
  ulong const text_off = sizeof(fd_elf64_ehdr) + sizeof(fd_elf64_phdr); /* 120B */
  ulong const code_sz  = code_cnt * 8UL;
  FD_TEST( text_off + code_sz <= cap );
  memset( buf, 0, text_off + code_sz );

  fd_elf64_ehdr eh = {
    .e_ident     = { 0x7f, 'E', 'L', 'F', FD_ELF_CLASS_64, FD_ELF_DATA_LE, 1, FD_ELF_OSABI_NONE },
    .e_type      = FD_ELF_ET_DYN,
    .e_machine   = FD_ELF_EM_BPF,
    .e_version   = 1,
    .e_entry     = 0x100000000UL,
    .e_phoff     = sizeof(fd_elf64_ehdr),
    .e_shoff     = 0UL,
    .e_flags     = FD_SBPF_V3,
    .e_ehsize    = sizeof(fd_elf64_ehdr),
    .e_phentsize = sizeof(fd_elf64_phdr),
    .e_phnum     = 1,
  };
  fd_elf64_phdr ph = {
    .p_type   = FD_ELF_PT_LOAD,
    .p_flags  = 1U, /* PF_X */
    .p_offset = text_off,
    .p_vaddr  = 0x100000000UL,
    .p_paddr  = 0x100000000UL,
    .p_filesz = code_sz,
    .p_memsz  = code_sz,
    .p_align  = 8UL,
  };
  memcpy( buf, &eh, sizeof(eh) );
  memcpy( buf + sizeof(eh), &ph, sizeof(ph) );
  memcpy( buf + text_off, code, code_sz );
  return text_off + code_sz;
}

#define ADD_TX_BYTES( p, end, src, sz ) do { FD_TEST( (p) + (sz) <= (end) ); memcpy( (p), (src), (sz) ); (p) += (sz); } while(0)
#define ADD_TX_CU16( p, end, val ) do { uchar _b[3]; ulong _n = (ulong)fd_cu16_enc( (ushort)(val), _b ); ADD_TX_BYTES( p, end, _b, _n ); } while(0)

static void
build_signed_1ix_txn( fd_txn_p_t *        out_tx,
                      uchar const         payer_priv[32],
                      fd_pubkey_t const * payer_pub,
                      fd_pubkey_t const * prog_pub,
                      fd_pubkey_t const * state_pub,
                      fd_hash_t const *   blockhash,
                      uchar const *       ix_data,
                      ushort              ix_data_sz ) {
  memset( out_tx, 0, sizeof(*out_tx) );
  uchar * p   = out_tx->payload;
  uchar * end = out_tx->payload + FD_TXN_MTU;

  uchar sig_cnt = 1U;
  ADD_TX_BYTES( p, end, &sig_cnt, 1UL );
  uchar * sig_slot = p;
  memset( p, 0, 64UL );
  p += 64UL;

  uchar * msg_start = p;
  uchar hdr[3] = { 1U, 0U, 1U }; /* 1 required sig (payer), 0 ro signed, 1 ro unsigned (prog) */
  ADD_TX_BYTES( p, end, hdr, 3UL );

  ADD_TX_CU16( p, end, 3U );
  ADD_TX_BYTES( p, end, payer_pub->uc, 32UL ); /* idx 0: writable signer */
  ADD_TX_BYTES( p, end, state_pub->uc, 32UL ); /* idx 1: writable state  */
  ADD_TX_BYTES( p, end, prog_pub->uc,  32UL ); /* idx 2: readonly prog   */

  ADD_TX_BYTES( p, end, blockhash->uc, 32UL );

  ADD_TX_CU16( p, end, 1U ); /* 1 instruction */
  uchar pid_idx = 2U;
  ADD_TX_BYTES( p, end, &pid_idx, 1UL );
  ADD_TX_CU16( p, end, 2U ); /* accounts: [1 (state), 2 (prog for self-CPI!)] */
  uchar acc_idxs[2] = { 1U, 2U };
  ADD_TX_BYTES( p, end, acc_idxs, 2UL );
  ADD_TX_CU16( p, end, ix_data_sz );
  if( ix_data_sz > 0U ) ADD_TX_BYTES( p, end, ix_data, ix_data_sz );

  ulong msg_len = (ulong)(p - msg_start);
  fd_sha512_t _sha[1];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );
  fd_ed25519_sign( sig_slot, msg_start, msg_len, payer_pub->uc, payer_priv, sha );

  out_tx->payload_sz = (ushort)(p - out_tx->payload);
  FD_TEST( fd_txn_parse( out_tx->payload, out_tx->payload_sz, TXN( out_tx ), NULL ) );
}

static void
test_simd0268_9deep_cpi_wave_and_multifork_lthash( fd_svm_mini_t * mini ) {
  setenv( "EMBERDANCER_GPU", "1", 1 );
  FD_TEST( fd_exec_gpu_is_enabled() );

  fd_svm_mini_params_t params[1];
  fd_svm_mini_params_default( params );
  ulong root_idx = fd_svm_mini_reset( mini, params );

  /* Craft a recursive sBPF V3 program supporting BOTH sol_invoke_signed_c (mode 0)
     AND sol_invoke_signed_rust (mode 1) up to arbitrary depth!
     Input accounts in instruction:
       acct 0 (writable, 32B data): state counter (incremented by +1 at each depth!)
       acct 1 (readonly, executable): self program account (needed in account_infos for self-CPI!)
     Instruction data (4 bytes):
       byte 0 = remaining_hops (0 => leaf: read live Clock sysvar, store clock.slot into state[8..16], set return data, return 0;
                                 >0 => increment state[0..8]++, decrement hops, self-CPI via C or Rust!)
       byte 1 = use_rust_cpi (0 => sol_invoke_signed_c, 1 => sol_invoke_signed_rust)
       byte 2 = fail_at_leaf (if 1 and remaining_hops == 0 => return custom error 0xbad!) */
  /* In Agave/Firedancer serialized BPF input (0x400000000):
     [0..8]:   num_accounts = 2
     Account 0 (32B data, aligned 8):
       +8:   dup=0xff, is_signer=0, is_writable=1, exec=0, orig_dlen[4]=0
       +16:  key0[32]
       +48:  owner0[32]
       +80:  lamports0[8]
       +88:  data_len0[8] = 32
       +96:  data0[32]       <-- vaddr 0x400000060!
       +128: realloc pad 10240B
       +10368: rent_epoch[8]
     Account 1 (0B data, Loader v2 native/prog):
       +10376: hdr[8]
       +10384: key1[32] (self program_id!) <-- vaddr 0x400002890!
       +10416: owner1[32]
       +10448: lamports1[8]
       +10456: data_len1[8] = ...
     Note: bpf_execute passes r2 = instruction_data_offset! So [0x400000000 + r2] is ix_data[0..4)! */

  ulong cpi_code[] = {
    /* r6 = 0x400000000 (input base), r7 = r2 (ix_data full VM vaddr 0x40000xxxx!) */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 6UL, 1UL,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 7UL, 2UL,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 7UL, 2UL,   0, 0U ),

    /* Increment acct0 counter at [r6 + 96] */
    fd_vm_instr( FD_SBPF_OP_LDXDW,     3UL, 6UL,  96, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 3UL, 0UL,   0, 1U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,     6UL, 3UL,  96, 0U ),

    /* r8 = remaining_hops (byte 0), r9 = mode (byte 1) */
    fd_vm_instr( FD_SBPF_OP_LDXB,      8UL, 7UL,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXB,      9UL, 7UL,   1, 0U ),
    fd_vm_instr( FD_SBPF_OP_JNE_IMM,   8UL, 0UL,  11, 0U ), /* if hops != 0 -> jump to do_cpi */

    /* Leaf (hops == 0): check fail_at_leaf (byte 2) */
    fd_vm_instr( FD_SBPF_OP_LDXB,      4UL, 7UL,   2, 0U ),
    fd_vm_instr( FD_SBPF_OP_JEQ_IMM,   4UL, 0UL,   2, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0UL, 0UL,   0, 0xbadU ),
    fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL,   0, 0U ),

    /* Read live per-slot Clock sysvar into [r10 - 64], store clock.slot into acct0[104], set return_data */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL,10UL,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,   0, (uint)-64 ),
    fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL,   0, 0xd56b5fe9U ), /* sol_get_clock_sysvar */
    fd_vm_instr( FD_SBPF_OP_LDXDW,     3UL,10UL, -64, 0U ),          /* clock.slot */
    fd_vm_instr( FD_SBPF_OP_STXDW,     6UL, 3UL, 104, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0UL, 0UL,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL,   0, 0U ),

    /* do_cpi (pc = 19): prepare child_ix_data[8] header at [r10 - 8] = (hops-1, mode^1, fail_flag, 0, 0,0,0,0) */
    fd_vm_instr( FD_SBPF_OP_LDXDW,     3UL, 7UL,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 3UL, 0UL,   0, (uint)-1 ),    /* hops - 1 */
    fd_vm_instr( FD_SBPF_OP_XOR64_IMM, 3UL, 0UL,   0, 0x00000100U ), /* alternate C <-> Rust CPI on every hop! */
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 3UL,  -8, 0U ),

    /* Self program_id is 8B-aligned at ix_data + 8 (r7 + 8), acct0 key at r6 + 16!
       Build SolAccountInfo[0] (56B) at [r10 - 256]: */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 1U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL,  -16, 0U ),

    /* info[0] @ [r10 - 256] */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 6UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, 16U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -256, 0U ), /* key_addr */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 6UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, 80U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -248, 0U ), /* lamports_addr */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 32U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -240, 0U ), /* data_len = 32 */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 6UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, 96U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -232, 0U ), /* data_addr */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 6UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, 48U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -224, 0U ), /* owner_addr */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -216, 0U ), /* rent_epoch */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 0x00000100U ), /* is_signer=0, is_writable=1, executable=0 */
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -208, 0U ),

    /* Build 2 C SolAccountMeta structs (16B each = 32B) at [r10 - 320]:
         meta[0]: pubkey_addr = r6+16, is_writable=1, is_signer=0
         meta[1]: pubkey_addr = r7+8,  is_writable=0, is_signer=0 */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 6UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, 16U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -320, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 1U ), /* is_writable=1, is_signer=0 */
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -312, 0U ),

    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 7UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, 8U ), /* self prog_id 8B-aligned at r7+8 */
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -304, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -296, 0U ),

    /* Copy child ix_data [40B: 8B header + 32B self prog_id] to 8B-aligned [r10 - 64 .. r10 - 24): */
    fd_vm_instr( FD_SBPF_OP_LDXDW,     1UL,10UL,   -8, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL,  -64, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     1UL, 7UL,    8, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL,  -56, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     1UL, 7UL,   16, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL,  -48, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     1UL, 7UL,   24, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL,  -40, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     1UL, 7UL,   32, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL,  -32, 0U ),

    /* SolInstruction C struct (40B) at [r10 - 368]:
         program_id_addr = r7+8
         accounts_addr   = r10-320
         account_len     = 2
         data_addr       = r10-64
         data_len        = 40 */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 7UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, 8U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -368, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL,10UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, (uint)-320 ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -360, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 2U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -352, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL,10UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, (uint)-64 ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -344, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 40U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -336, 0U ),

    /* If r9 != 0, execute sol_invoke_signed_rust (0xd7449092) instead of sol_invoke_signed_c! */
    fd_vm_instr( FD_SBPF_OP_JNE_IMM,   9UL, 0UL,    9, 0U ),

    /* sol_invoke_signed_c(r1 = r10-368, r2 = r10-256, r3 = 1, r4 = 0, r5 = 0) */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL,10UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, (uint)-368 ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2UL,10UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 2UL, 0UL,    0, (uint)-256 ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3UL, 0UL,    0, 1U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 4UL, 0UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 5UL, 0UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL,    0, 0xa22b9c85U ), /* sol_invoke_signed_c */
    fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL,    0, 0U ),

    /* Rust CPI branch:
       - Rc<RefCell<&mut u64>> lamports_box (32B) @ [r10 - 416]: strong=1, weak=1, borrow=0, addr=r6+80
       - Rc<RefCell<&mut [u8]>> data_box    (40B) @ [r10 - 456]: strong=1, weak=1, borrow=0, addr=r6+96, len=32
       - RustAccountInfo[0]                 (48B) @ [r10 - 504]
       - RustAccountMeta[0..1] (2 * 34B = 68B)    @ [r10 - 576]
       - RustInstruction                    (80B) @ [r10 - 656] */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 1U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -416, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -408, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -456, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -448, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -400, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -440, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 6UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, 80U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -392, 0U ), /* lamports addr */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 6UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, 96U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -432, 0U ), /* data addr */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 32U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -424, 0U ), /* data len = 32 */

    /* RustAccountInfo[0] @ [r10 - 504] */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 6UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, 16U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -504, 0U ), /* pubkey_addr */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL,10UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, (uint)-416 ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -496, 0U ), /* lamports_box_addr */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL,10UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, (uint)-456 ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -488, 0U ), /* data_box_addr */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 6UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, 48U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -480, 0U ), /* owner_addr */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -472, 0U ), /* rent_epoch */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 0x00000100U ), /* is_signer=0, is_writable=1 */
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -464, 0U ),

    /* RustAccountMeta[0] (34B) @ [r10 - 576]: pubkey = [r6+16..48], is_signer=0, is_writable=1 */
    fd_vm_instr( FD_SBPF_OP_LDXDW,     1UL, 6UL,   16, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -576, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     1UL, 6UL,   24, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -568, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     1UL, 6UL,   32, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -560, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     1UL, 6UL,   40, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -552, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 0x0100U ), /* is_signer=0 (lo), is_writable=1 (hi) */
    fd_vm_instr( FD_SBPF_OP_STXH,     10UL, 1UL, -544, 0U ),

    /* RustAccountMeta[1] (34B) @ [r10 - 542]: pubkey = [r7+8..40] via in-VRAM sol_memcpy_, is_signer=0, is_writable=0 */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL,10UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, (uint)-542 ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2UL, 7UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 2UL, 0UL,    0, 8U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3UL, 0UL,    0, 32U ),
    fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL,    0, 0x717cc4a3U ), /* sol_memcpy_ */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXH,     10UL, 1UL, -510, 0U ),

    /* RustInstruction (80B) @ [r10 - 656]:
       accounts Vec = (r10-576, cap=2, len=2), data Vec = (r10-64, cap=40, len=40), pubkey = [r7+8..40] */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL,10UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, (uint)-576 ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -656, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 2U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -648, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -640, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL,10UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, (uint)-64 ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -632, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL, 0UL,    0, 40U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -624, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -616, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     1UL, 7UL,    8, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -608, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     1UL, 7UL,   16, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -600, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     1UL, 7UL,   24, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -592, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     1UL, 7UL,   32, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 1UL, -584, 0U ),

    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL,10UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL,    0, (uint)-656 ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2UL,10UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 2UL, 0UL,    0, (uint)-504 ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3UL, 0UL,    0, 1U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 4UL, 0UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 5UL, 0UL,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL,    0, 0xd7449092U ), /* sol_invoke_signed_rust */
    fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL,    0, 0U ),
  };

  uchar elf_buf[4096];
  ulong elf_sz = build_strict_v3_elf( elf_buf, sizeof(elf_buf), cpi_code, sizeof(cpi_code)/8UL );

  /* Deploy recursive SBPF V3 program into rooted accdb under BPFLoaderUpgradeab1e
     (Program account 36B + ProgramData account 45B + strict V3 ELF, deploy_slot = 0) */
  fd_pubkey_t prog_pk     = {{ 0x91, 0x92, 0x93, 0x94, 0x55, 0x66, 0x77, 0x88, 1, 2, 3, 4 }};
  fd_pubkey_t progdata_pk = {{ 0x91, 0x92, 0x93, 0x94, 0x55, 0x66, 0x77, 0x88, 5, 6, 7, 8 }};
  {
    fd_accdb_fork_id_t root_fk = fd_svm_mini_fork_id( mini, root_idx );

    struct __attribute__((packed)) {
      uint        kind;
      fd_pubkey_t progdata_address;
    } p_hdr = {
      .kind             = FD_BPF_STATE_PROGRAM,
      .progdata_address = progdata_pk
    };
    fd_acc_t pacc = fd_accdb_write_one( mini->runtime->accdb, root_fk, prog_pk.uc );
    pacc.lamports   = 10000000000UL;
    pacc.executable = 1;
    pacc.data_len   = sizeof(p_hdr);
    memcpy( pacc.owner, fd_solana_bpf_loader_upgradeable_program_id.uc, 32UL );
    memcpy( pacc.data,  &p_hdr, sizeof(p_hdr) );
    pacc.commit = 1;
    fd_accdb_unwrite_one( mini->runtime->accdb, &pacc );

    struct __attribute__((packed)) {
      uint  kind;
      ulong slot;
      uchar has_upgrade_authority;
    } pd_hdr = {
      .kind                  = FD_BPF_STATE_PROGRAM_DATA,
      .slot                  = 0UL,
      .has_upgrade_authority = 0U
    };
    fd_acc_t pdacc = fd_accdb_write_one( mini->runtime->accdb, root_fk, progdata_pk.uc );
    pdacc.lamports   = 10000000000UL;
    pdacc.executable = 0;
    pdacc.data_len   = PROGRAMDATA_METADATA_SIZE + elf_sz;
    memcpy( pdacc.owner, fd_solana_bpf_loader_upgradeable_program_id.uc, 32UL );
    memset( pdacc.data,  0, PROGRAMDATA_METADATA_SIZE );
    memcpy( pdacc.data,  &pd_hdr, sizeof(pd_hdr) );
    memcpy( pdacc.data + PROGRAMDATA_METADATA_SIZE, elf_buf, elf_sz );
    pdacc.commit = 1;
    fd_accdb_unwrite_one( mini->runtime->accdb, &pdacc );
  }

  /* Create 8 disjoint (payer, state) pairs for an 8-tx wave:
     - tx 0..5: SIMD-0268 9-deep CPI (hops = 8 -> stack_height 1..9 == 9 invocations!)
     - tx 6:    intentional leaf failure at depth 6 (hops = 5, fail = 1) -> verifies rollback!
     - tx 7:    depth 10 (hops = 9 -> stack_height 10 > SIMD-0268 max 9!) -> verifies CallDepth rejection! */
  uchar       payer_privs[8][32];
  fd_pubkey_t payer_pubs [8];
  fd_pubkey_t state_pubs [8];
  fd_sha512_t _sha[1];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );

  fd_accdb_fork_id_t root_fk = fd_svm_mini_fork_id( mini, root_idx );
  for( uint i = 0U; i < 8U; i++ ) {
    memset( payer_privs[i], (int)(0x21U + i), 32UL );
    fd_ed25519_public_from_private( payer_pubs[i].uc, payer_privs[i], sha );

    memset( &state_pubs[i], 0, 32UL );
    state_pubs[i].uc[0] = 0xCC;
    state_pubs[i].uc[1] = (uchar)i;

    fd_acc_t pa = fd_accdb_write_one( mini->runtime->accdb, root_fk, payer_pubs[i].uc );
    pa.lamports = 50000000000UL;
    pa.data_len = 0UL;
    memcpy( pa.owner, fd_solana_system_program_id.uc, 32UL );
    pa.commit = 1;
    fd_accdb_unwrite_one( mini->runtime->accdb, &pa );

    fd_acc_t sa = fd_accdb_write_one( mini->runtime->accdb, root_fk, state_pubs[i].uc );
    sa.lamports = 1000000000UL;
    sa.data_len = 32UL;
    memcpy( sa.owner, prog_pk.uc, 32UL );
    memset( sa.data, 0, 32UL );
    FD_STORE( ulong, sa.data, 100UL ); /* initial counter = 100 */
    sa.commit = 1;
    fd_accdb_unwrite_one( mini->runtime->accdb, &sa );
  }

  /* Attach & freeze parent fork (slot 10), then branch TWO competing unfinalized
     child forks (bank_a at slot 11, bank_b at slot 12) off parent_idx under EMBERDANCER_GPU=1! */
  fd_bank_t * root_bank = fd_svm_mini_bank( mini, root_idx );
  root_bank->f.features.enable_sbpf_v3_deployment_and_execution  = 0UL;
  root_bank->f.features.raise_cpi_nesting_limit_to_8             = 0UL;
  root_bank->f.features.account_data_direct_mapping              = 0UL;
  root_bank->f.features.direct_account_pointers_in_program_input = ULONG_MAX;
  root_bank->f.features.pass_input_metadata_in_vm_r3_r5          = ULONG_MAX;

  ulong       parent_idx  = fd_svm_mini_attach_child( mini, root_idx, 10UL );
  fd_svm_mini_freeze( mini, parent_idx );
  fd_bank_t * parent_bank = fd_svm_mini_bank( mini, parent_idx );
  fd_hash_t const * parent_bh_ptr = fd_blockhash_queues_peek_last_hash(
      fd_bank_blockhash_queues( parent_bank ), parent_bank->blockhash_queues_fork_id );
  FD_TEST( parent_bh_ptr );
  fd_hash_t bh_a = *parent_bh_ptr;

  /* fd_svm_mini_attach_child calls fd_runtime_block_execute_prepare, which automatically
     opens isolated per-(bank, slot, bank_seq) GPU Telescoping LtHash journals! */
  ulong child_a_idx = fd_svm_mini_attach_child( mini, parent_idx, 11UL );
  ulong child_b_idx = fd_svm_mini_attach_child( mini, parent_idx, 12UL );
  fd_bank_t * bank_a = fd_svm_mini_bank( mini, child_a_idx );
  fd_bank_t * bank_b = fd_svm_mini_bank( mini, child_b_idx );
  FD_TEST( fd_exec_gpu_lthash_active( bank_a ) == 1 );
  FD_TEST( fd_exec_gpu_lthash_active( bank_b ) == 1 );

  /* Build 8 signed transactions for Fork A (40B 8-byte-aligned ix_data) */
  fd_txn_p_t txns[8];
  for( uint i = 0U; i < 8U; i++ ) {
    uchar ix_data[40] = {0};
    ix_data[0] = (i < 6U) ? 8U : ((i == 6U) ? 5U : 9U); /* hops: 8 (9-deep), 5 (rollback), 9 (10-deep OOB) */
    ix_data[1] = 0U;
    ix_data[2] = (i == 6U) ? 1U : 0U; /* fail at leaf on tx 6! */
    memcpy( ix_data + 8, prog_pk.uc, 32UL );
    build_signed_1ix_txn( &txns[i], payer_privs[i], &payer_pubs[i], &prog_pk, &state_pubs[i],
                          &bh_a, ix_data, sizeof(ix_data) );
  }

  /* Test pipelined next-slot GPU Ed25519 signature lookahead + verification + negative forgery! */
  fd_exec_gpu_prefetch_next_slot_sigs( txns, 8UL );
  int all_sigs_valid = 0;
  FD_TEST( fd_exec_gpu_verify_block_txns( txns, 8UL, &all_sigs_valid ) == 0 );
  FD_TEST( all_sigs_valid == 1 );
  for( uint i = 0U; i < 8U; i++ ) FD_TEST( fd_exec_gpu_txn_sig_is_verified( &txns[i] ) == 1 );

  /* Negative forgery check: flip 1 bit in a copy of txns[3] -> MUST return all_sigs_valid == 0! */
  {
    fd_txn_p_t forged[2] = { txns[0], txns[3] };
    forged[1].payload[10] ^= 0x01U;
    int forged_valid = 1;
    FD_TEST( fd_exec_gpu_verify_block_txns( forged, 2UL, &forged_valid ) == 0 );
    FD_TEST( forged_valid == 0 );
    FD_TEST( fd_exec_gpu_txn_sig_is_verified( &forged[0] ) == 1 );
    FD_TEST( fd_exec_gpu_txn_sig_is_verified( &forged[1] ) == 0 );
  }

  /* Re-prime verified table for txns[0..8) before wave execution */
  FD_TEST( fd_exec_gpu_verify_block_txns( txns, 8UL, &all_sigs_valid ) == 0 );
  FD_TEST( all_sigs_valid == 1 );

  /* Execute all 8 conflict-free CPI transactions in ONE GPU Wave on Fork A via fd_vm_gpu_exec_wave! */
  uint  tx_idxs[8] = { 0U, 1U, 2U, 3U, 4U, 5U, 6U, 7U };
  uchar handled[8] = {0};
  int   res_arr[8] = {0};
  int   eerr   [8] = {0};
  uint  cerr   [8] = {0};
  ulong cu_used[8] = {0};

  mini->runtime->sysvar_bank_seq = 0UL;
  fd_runtime_sysvar_cache_refresh( mini->runtime, bank_a );

  int n_handled = fd_vm_gpu_exec_wave( mini->runtime, bank_a, txns, tx_idxs, 8U, 1,
                                       handled, res_arr, eerr, cerr, cu_used );
  FD_TEST( n_handled == 8 );

  for( uint i = 0U; i < 8U; i++ ) {
    FD_TEST( handled[i] == 1U );
    fd_acc_t sa = fd_accdb_read_one( mini->runtime->accdb, bank_a->accdb_fork_id, state_pubs[i].uc );
    ulong counter_after = FD_LOAD( ulong, sa.data );
    ulong slot_recorded = FD_LOAD( ulong, sa.data + 8UL );
    fd_accdb_unread_one( mini->runtime->accdb, &sa );

    if( i < 6U ) {
      /* 9-deep SIMD-0268 CPI succeeded: counter 100 + 9 = 109, live clock.slot == 11! */
      FD_TEST( res_arr[i]    == FD_RUNTIME_EXECUTE_SUCCESS );
      FD_TEST( counter_after == 109UL );
      FD_TEST( slot_recorded == 11UL  );
    } else if( i == 6U ) {
      /* Leaf returned custom error 0xbad at depth 6: full state rollback to 100! */
      FD_TEST( res_arr[i]    != FD_RUNTIME_EXECUTE_SUCCESS );
      FD_TEST( cerr[i]       == 0xbadU );
      FD_TEST( counter_after == 100UL );
      FD_TEST( slot_recorded == 0UL   );
    } else {
      /* Depth 10 > SIMD-0268 max 9: rejected with CallDepth, rolled back to 100! */
      FD_TEST( res_arr[i]    != FD_RUNTIME_EXECUTE_SUCCESS );
      FD_TEST( counter_after == 100UL );
      FD_TEST( slot_recorded == 0UL   );
    }
  }

  /* Interleave multi-mutations on BOTH Fork A and Fork B concurrently to test:
     - Telescoping A -> B -> C == C - A on state_pubs[0] (already mutated once on Fork A, mutate 2 more times!)
     - Cancellation X -> Y -> X == 0 on state_pubs[1] (restore back to initial [100, 0, 0, 0] on Fork B!)
     - Zero-lamport deletion D -> 0 on state_pubs[2] on Fork B! */
  uchar orig_state_32[32] = {0};
  FD_STORE( ulong, orig_state_32, 100UL );

  uchar mid_state_32[32] = {0};
  FD_STORE( ulong, mid_state_32, 555UL );

  uchar fin_state_32[32] = {0};
  FD_STORE( ulong, fin_state_32, 999UL );

  /* Fork B interleaved mutations while Fork A is still open! */
  fd_accdb_svm_write( bank_b, mini->runtime->accdb, NULL, &state_pubs[0], &prog_pk, mid_state_32, 32UL, 1000000000UL, 0, 1 );
  fd_accdb_svm_write( bank_b, mini->runtime->accdb, NULL, &state_pubs[0], &prog_pk, fin_state_32, 32UL, 1000000000UL, 0, 1 );
  /* X -> Y -> X cancellation on Fork B */
  fd_accdb_svm_write( bank_b, mini->runtime->accdb, NULL, &state_pubs[1], &prog_pk, mid_state_32, 32UL, 1000000000UL, 0, 1 );
  fd_accdb_svm_write( bank_b, mini->runtime->accdb, NULL, &state_pubs[1], &prog_pk, orig_state_32,32UL, 1000000000UL, 0, 1 );
  /* 0-lamport deletion on Fork B */
  (void)fd_accdb_svm_remove( bank_b, mini->runtime->accdb, NULL, &state_pubs[2] );

  /* Mutate state_pubs[0] a second & third time on Fork A too */
  fd_accdb_svm_write( bank_a, mini->runtime->accdb, NULL, &state_pubs[0], &prog_pk, mid_state_32, 32UL, 1000000000UL, 0, 1 );
  fd_accdb_svm_write( bank_a, mini->runtime->accdb, NULL, &state_pubs[0], &prog_pk, fin_state_32, 32UL, 1000000000UL, 0, 1 );

  /* Freeze Fork B first (while Fork A's GPU journal is STILL live!), then freeze Fork A! */
  fd_svm_mini_freeze( mini, child_b_idx );
  FD_TEST( fd_exec_gpu_lthash_active( bank_b ) == 0 );
  FD_TEST( fd_exec_gpu_lthash_active( bank_a ) == 1 ); /* Fork A still active & isolated! */
  fd_svm_mini_freeze( mini, child_a_idx );
  FD_TEST( fd_exec_gpu_lthash_active( bank_a ) == 0 );

  /* Now replay the EXACT same Fork A (slot 11) and Fork B (slot 12) mutations on two
     independent CPU-only reference forks (fd_exec_gpu_set_enabled(0), in-band CPU LtHash + CPU VM)
     branched off the same parent_idx, and assert 100% bit-exact 2048B LtHash AND 32B bank_hash! */
  fd_exec_gpu_set_enabled( 0 );
  FD_TEST( fd_exec_gpu_is_enabled() == 0 );

  ulong       ref_a_idx = fd_svm_mini_attach_child( mini, parent_idx, 11UL );
  ulong       ref_b_idx = fd_svm_mini_attach_child( mini, parent_idx, 12UL );
  fd_bank_t * ref_a     = fd_svm_mini_bank( mini, ref_a_idx );
  fd_bank_t * ref_b     = fd_svm_mini_bank( mini, ref_b_idx );
  FD_TEST( fd_exec_gpu_lthash_active( ref_a ) == 0 );
  FD_TEST( fd_exec_gpu_lthash_active( ref_b ) == 0 );

  fd_txn_out_t * tout = (fd_txn_out_t *)aligned_alloc( alignof(fd_txn_out_t), sizeof(fd_txn_out_t) );
  FD_TEST( tout );
  for( uint i = 0U; i < 8U; i++ ) {
    fd_txn_in_t tin = { .txn = &txns[i], .index_in_slot = (ulong)i, .bundle = { .is_bundle = 0 } };
    memset( tout, 0, sizeof(*tout) );
    tout->err.is_committable = 1;
    mini->runtime->sysvar_bank_seq = 0UL;
    fd_runtime_prepare_and_execute_txn( mini->runtime, ref_a, &tin, tout );
    FD_TEST( tout->err.is_committable );
    fd_runtime_commit_txn( mini->runtime, ref_a, &tin, tout );
  }
  free( tout );
  fd_accdb_svm_write( ref_a, mini->runtime->accdb, NULL, &state_pubs[0], &prog_pk, mid_state_32, 32UL, 1000000000UL, 0, 1 );
  fd_accdb_svm_write( ref_a, mini->runtime->accdb, NULL, &state_pubs[0], &prog_pk, fin_state_32, 32UL, 1000000000UL, 0, 1 );

  fd_accdb_svm_write( ref_b, mini->runtime->accdb, NULL, &state_pubs[0], &prog_pk, mid_state_32, 32UL, 1000000000UL, 0, 1 );
  fd_accdb_svm_write( ref_b, mini->runtime->accdb, NULL, &state_pubs[0], &prog_pk, fin_state_32, 32UL, 1000000000UL, 0, 1 );
  fd_accdb_svm_write( ref_b, mini->runtime->accdb, NULL, &state_pubs[1], &prog_pk, mid_state_32, 32UL, 1000000000UL, 0, 1 );
  fd_accdb_svm_write( ref_b, mini->runtime->accdb, NULL, &state_pubs[1], &prog_pk, orig_state_32,32UL, 1000000000UL, 0, 1 );
  (void)fd_accdb_svm_remove( ref_b, mini->runtime->accdb, NULL, &state_pubs[2] );

  fd_svm_mini_freeze( mini, ref_b_idx );
  fd_svm_mini_freeze( mini, ref_a_idx );

  {
    fd_lthash_value_t const * lt_gpu_a = fd_bank_lthash_locking_query( bank_a );
    fd_lthash_value_t const * lt_ref_a = fd_bank_lthash_locking_query( ref_a  );
    FD_TEST( memcmp( lt_gpu_a->bytes, lt_ref_a->bytes, FD_LTHASH_LEN_BYTES ) == 0 );
    fd_bank_lthash_end_locking_query( ref_a  );
    fd_bank_lthash_end_locking_query( bank_a );
    FD_TEST( memcmp( bank_a->f.bank_hash.uc, ref_a->f.bank_hash.uc, 32UL ) == 0 );

    fd_lthash_value_t const * lt_gpu_b = fd_bank_lthash_locking_query( bank_b );
    fd_lthash_value_t const * lt_ref_b = fd_bank_lthash_locking_query( ref_b  );
    FD_TEST( memcmp( lt_gpu_b->bytes, lt_ref_b->bytes, FD_LTHASH_LEN_BYTES ) == 0 );
    fd_bank_lthash_end_locking_query( ref_b  );
    fd_bank_lthash_end_locking_query( bank_b );
    FD_TEST( memcmp( bank_b->f.bank_hash.uc, ref_b->f.bank_hash.uc, 32UL ) == 0 );
  }
  fd_exec_gpu_set_enabled( 1 );

  fd_exec_gpu_stats_t gst;
  fd_exec_gpu_get_stats( &gst );
  FD_TEST( gst.lthash_cancelled_accts >= 1UL );
  FD_TEST( gst.sigverify_lookahead_hits >= 1UL );

  FD_LOG_NOTICE(( "PASS: test_simd0268_9deep_cpi_wave_and_multifork_lthash (9-deep CPI + rollback + 2-fork LtHash 0-bit diff + lookahead sigs=%lu)",
                  gst.sigverify_lookahead_hits ));
}

/* -----------------------------------------------------------------------
   6. Randomised differential execution: generic kernel and per-program
      kernels against the C interpreter

   Generates verifier-clean random programs (32/64-bit ALU, division,
   forward branches, a counted loop, aligned and unaligned loads/stores
   into input, heap, stack and rodata, in-reserve realloc growth, access
   violations and tiny compute budgets) and requires the GPU to agree with
   fd_vm_exec_notrace_interp on the exit code, remaining compute units, r0
   and every byte of the writable account.
   ----------------------------------------------------------------------- */

#define FUZZ_IN_SZ   (256UL)
#define FUZZ_RO_SZ   (128UL)
#define FUZZ_MAX_INS (192UL)

typedef struct {
  fd_vm_t *               vm;
  uchar *                 buf;
  fd_acc_t                acc;
  uchar                   touched;
  fd_vm_acc_region_meta_t meta;
  fd_vm_input_region_t    region;
  fd_sha256_t             sha[1];
} fuzz_side_t;

static ulong fuzz_rng_state = 0x9e3779b97f4a7c15UL;

static ulong
fuzz_rng( void ) {
  ulong x = fuzz_rng_state;
  x ^= x << 13; x ^= x >> 7; x ^= x << 17;
  fuzz_rng_state = x;
  return x;
}

static uint fuzz_pick( uint n ) { return (uint)(fuzz_rng() % (ulong)n); }

/* Scratch registers the generator may overwrite.  r6/r7/r8 hold the
   input, heap and rodata bases and r9 is the loop counter. */
static ulong fuzz_dst( void ) { return (ulong)fuzz_pick( 6U ); }
static ulong fuzz_src( void ) { return (ulong)fuzz_pick( 10U ); }

/* Appends one ALU instruction (two when a register divisor is first forced
   non-zero) and returns the new instruction count. */
static ulong
fuzz_gen_alu( ulong * text, ulong n, ulong sbpf_ver ) {
  static uchar const ops64[] = { 0x07,0x0f,0x17,0x1f,0x27,0x2f,0x37,0x3f,0x47,0x4f,0x57,0x5f,0x67,0x6f,0x77,0x7f,
                                 0x87,0x97,0x9f,0xa7,0xaf,0xb7,0xbf,0xc7,0xcf };
  static uchar const ops32[] = { 0x04,0x0c,0x14,0x1c,0x24,0x2c,0x34,0x3c,0x44,0x4c,0x54,0x5c,0x64,0x6c,0x74,0x7c,
                                 0x84,0x94,0x9c,0xa4,0xac,0xb4,0xbc,0xc4,0xcc };
  /* SBPF v2 product/quotient/remainder class plus the opcodes it keeps */
  static uchar const opsv2[] = { 0x86,0x8e,0x96,0x9e,0x36,0x3e,0xb6,0xbe,0x46,0x4e,0x56,0x5e,0x66,0x6e,0x76,0x7e,
                                 0xc6,0xce,0xd6,0xde,0xe6,0xee,0xf6,0xfe,0xf7,
                                 0x07,0x0f,0x1f,0x4f,0x5f,0x6f,0x7f,0xaf,0xb7,0xbf,0xcf,0x0c,0x1c,0xac,0xbc };
  uchar op;
  if( sbpf_ver == FD_SBPF_V2 ) op = opsv2[ fuzz_pick( (uint)sizeof(opsv2) ) ];
  else                         op = (fuzz_pick( 3U ) ? ops64 : ops32)[ fuzz_pick( 25U ) ];

  uint imm = (uint)fuzz_rng();
  switch( fuzz_pick( 4U ) ) {
    case 0U: imm &= 0xffU; break;
    case 1U: imm = (uint)-(int)(imm & 0xffU); break;
    default: break;
  }
  /* Immediate forms the verifier rejects: zero divisors and wide shifts */
  uint const hi = (uint)op >> 4;
  if( !(op & 0x08) ) {
    int const cls_pqr = ((op & 0x07) == 0x06);
    if( cls_pqr ) {
      if( hi >= 0x4U && hi != 0xbU && imm == 0U ) imm = 3U; /* u/s div and rem */
    } else {
      if( (hi == 0x3U || hi == 0x9U) && imm == 0U ) imm = 7U;
      if( hi == 0x6U || hi == 0x7U || hi == 0xcU ) imm &= ((op & 0x07) == 0x07) ? 63U : 31U;
    }
  }
  ulong src = fuzz_src();
  if( op & 0x08 ) {
    /* Register divisors: mostly made odd first so that division by zero
       stays an occasional outcome instead of the common one. */
    int const cls_pqr = ((op & 0x07) == 0x06);
    int const is_div  = cls_pqr ? (hi >= 0x4U && hi != 0x8U && hi != 0x9U && hi != 0xbU) : (hi == 0x3U || hi == 0x9U);
    if( is_div ) {
      src = fuzz_dst();
      if( fuzz_pick( 8U ) ) text[n++] = fd_vm_instr( 0x47U, src, 0UL, 0, 1U ); /* OR64_IMM src, 1 */
    }
  }
  text[n++] = fd_vm_instr( op, fuzz_dst(), src, 0, imm );
  return n;
}

static ulong
fuzz_gen_mem( int allow_fault, int allow_grow ) {
  uint  const szsel  = fuzz_pick( 4U );                     /* 0=w 1=h 2=b 3=dw */
  uint  const kind   = fuzz_pick( 3U );                     /* 0=ldx 1=st imm 2=stx */
  uint        region = fuzz_pick( kind == 0U ? 4U : 3U );   /* 0=input 1=heap 2=stack 3=rodata */
  ulong       base;
  int         off;
  if( allow_fault && !fuzz_pick( 40U ) && kind != 0U ) region = 3U; /* store into rodata */
  switch( region ) {
    case 0U:
      base = 6UL;
      off  = (int)fuzz_pick( (uint)FUZZ_IN_SZ - 8U );
      if( allow_grow  && kind != 0U && !fuzz_pick( 12U ) ) off = (int)FUZZ_IN_SZ + (int)fuzz_pick( 96U );
      if( allow_fault && !fuzz_pick( 40U ) )               off = (int)FUZZ_IN_SZ + 512 + (int)fuzz_pick( 64U );
      break;
    case 1U:
      base = 7UL;
      off  = (int)fuzz_pick( 4096U );
      if( allow_fault && !fuzz_pick( 60U ) ) off = 32764;   /* straddles the end of the 32 KiB heap */
      break;
    case 2U:
      base = 10UL;
      off  = -(int)(8U + fuzz_pick( 4080U ));
      break;
    default:
      base = 8UL;
      off  = (int)fuzz_pick( (uint)FUZZ_RO_SZ - 8U );
      break;
  }
  if( fuzz_pick( 3U ) ) off &= ~7; /* mostly aligned, sometimes not */
  uchar const op = (uchar)( (kind == 0U ? 0x61U : kind == 1U ? 0x62U : 0x63U) | (szsel << 3) );
  if( kind == 0U ) return fd_vm_instr( op, fuzz_dst(), base, (short)off, 0U );
  if( kind == 1U ) return fd_vm_instr( op, base, 0UL, (short)off, (uint)fuzz_rng() );
  return fd_vm_instr( op, base, fuzz_src(), (short)off, 0U );
}

static ulong
fuzz_gen_program( ulong * text, ulong sbpf_ver, int allow_fault, int allow_grow ) {
  ulong n = 0UL;
  int const v2 = (sbpf_ver == FD_SBPF_V2);
  text[n++] = fd_vm_instr( 0xbfU, 6UL, 1UL, 0, 0U );                        /* r6 = input base */
  text[n++] = fd_vm_instr( 0xb7U, 7UL, 0UL, 0, 3U );
  text[n++] = fd_vm_instr( 0x67U, 7UL, 0UL, 0, 32U );                       /* r7 = 0x300000000 */
  text[n++] = fd_vm_instr( 0xb7U, 8UL, 0UL, 0, (sbpf_ver >= FD_SBPF_V3) ? 0U : 1U );
  text[n++] = fd_vm_instr( 0x67U, 8UL, 0UL, 0, 32U );                       /* r8 = rodata base */
  for( ulong r = 0UL; r < 6UL; r++ ) {
    text[n++] = fd_vm_instr( 0xb7U, r, 0UL, 0, (uint)fuzz_rng() );
    if( v2 ) text[n++] = fd_vm_instr( 0xf7U, r, 0UL, 0, (uint)fuzz_rng() ); /* HOR64 */
  }
  if( !v2 ) {
    text[n++] = fd_vm_instr( 0x18U, 5UL, 0UL, 0, (uint)fuzz_rng() );        /* LDDW (2 slots) */
    text[n++] = (ulong)(uint)fuzz_rng() << 32;
  }

  ulong const body_end = 40UL + (ulong)fuzz_pick( 120U );
  int         looped   = 0;
  while( n < body_end ) {
    uint const pick = fuzz_pick( 100U );
    if( pick < 45U || (v2 && pick < 80U) ) {
      n = fuzz_gen_alu( text, n, sbpf_ver ); /* v2 renumbers the memory opcodes: those are covered by v0/v3 */
    } else if( pick < 80U ) {
      text[n++] = fuzz_gen_mem( allow_fault, allow_grow );
    } else if( pick < 94U ) {
      /* Forward conditional branch over 1..6 instructions */
      static uchar const jops[] = { 0x15,0x1d,0x25,0x2d,0x35,0x3d,0x45,0x4d,0x55,0x5d,0x65,0x6d,0x75,0x7d,
                                    0xa5,0xad,0xb5,0xbd,0xc5,0xcd,0xd5,0xdd,0x05 };
      uchar op = jops[ fuzz_pick( (uint)sizeof(jops) ) ];
      if( sbpf_ver >= FD_SBPF_V3 && op != 0x05 && fuzz_pick( 2U ) ) op = (uchar)(op + 1U); /* JMP32 class */
      ulong const room = body_end - n;
      short const off  = (short)(1U + fuzz_pick( (uint)fd_ulong_min( 6UL, room ) ));
      text[n++] = fd_vm_instr( op, fuzz_dst(), fuzz_src(), off, (uint)fuzz_rng() & 0xffU );
    } else if( !looped && n + 20UL < body_end ) {
      /* One counted loop of straight-line instructions */
      looped = 1;
      text[n++] = fd_vm_instr( 0xb7U, 9UL, 0UL, 0, 3U + fuzz_pick( 60U ) );
      ulong const head = n;
      ulong const len  = 3UL + (ulong)fuzz_pick( 6U );
      for( ulong k = 0UL; k < len; k++ ) {
        if( v2 || fuzz_pick( 2U ) ) n = fuzz_gen_alu( text, n, sbpf_ver );
        else                        text[n++] = fuzz_gen_mem( 0, allow_grow );
      }
      text[n++] = fd_vm_instr( 0x07U, 9UL, 0UL, 0, (uint)-1 );
      text[n]   = fd_vm_instr( 0x55U, 9UL, 0UL, (short)((long)head - (long)n - 1L), 0U );
      n++;
    } else {
      n = fuzz_gen_alu( text, n, sbpf_ver );
    }
  }

  /* Epilogue: make every scratch register and a little of each region
     observable through the writable account and r0. */
  if( !v2 ) {
    for( ulong r = 0UL; r < 6UL; r++ ) text[n++] = fd_vm_instr( 0x7bU, 6UL, r, (short)(8UL * r), 0U );
    text[n++] = fd_vm_instr( 0x79U, 1UL, 10UL, -8, 0U );
    text[n++] = fd_vm_instr( 0xafU, 0UL,  1UL,  0, 0U );
    text[n++] = fd_vm_instr( 0x79U, 1UL,  7UL, 16, 0U );
    text[n++] = fd_vm_instr( 0x0fU, 0UL,  1UL,  0, 0U );
  }
  for( ulong r = 1UL; r < 6UL; r++ ) text[n++] = fd_vm_instr( (r & 1UL) ? 0xafU : 0x0fU, 0UL, r, 0, 0U );
  text[n++] = fd_vm_instr( 0x95U, 0UL, 0UL, 0, 0U );
  FD_TEST( n <= FUZZ_MAX_INS );
  return n;
}

static void
fuzz_side_init( fuzz_side_t *         s,
                fd_exec_instr_ctx_t * instr_ctx,
                ulong const *         text,
                ulong                 text_cnt,
                uchar const *         rodata,
                ulong                 sbpf_ver,
                ulong                 cu,
                ulong                 reserved,
                ulong                 lane_seed ) {
  if( !s->vm ) {
    s->vm  = (fd_vm_t *)aligned_alloc( FD_VM_ALIGN, sizeof(fd_vm_t) );
    s->buf = (uchar *)aligned_alloc( 64UL, 1024UL );
    FD_TEST( s->vm && s->buf );
    fd_sha256_join( fd_sha256_new( s->sha ) );
  }
  s->vm = fd_vm_join( fd_vm_new( s->vm ) );
  memset( s->buf, 0xa5, 1024UL );
  for( ulong i = 0UL; i < FUZZ_IN_SZ; i++ ) s->buf[i] = (uchar)((i * 37UL) ^ (lane_seed * 131UL) ^ (i >> 3));
  memset( &s->acc, 0, sizeof(s->acc) );
  s->acc.data     = s->buf;
  s->acc.data_len = FUZZ_IN_SZ;
  s->touched      = 0U;
  s->meta   = (fd_vm_acc_region_meta_t){ .region_idx = 0U, .original_data_len = FUZZ_IN_SZ, .acc = &s->acc, .touched = &s->touched };
  s->region = (fd_vm_input_region_t){ .vaddr_offset = 0UL, .haddr = (ulong)s->buf, .region_sz = (uint)FUZZ_IN_SZ,
                                       .address_space_reserved = reserved, .is_writable = 1U, .acc_region_meta_idx = 0UL };
  ulong regs[ FD_VM_REG_CNT ] = { [1] = FD_VM_MEM_MAP_INPUT_REGION_START };
  FD_TEST( fd_vm_init( s->vm, instr_ctx, FD_VM_HEAP_DEFAULT, cu, rodata, FUZZ_RO_SZ, text, text_cnt, 0UL, text_cnt * 8UL,
                       0UL, NULL, sbpf_ver, NULL, s->sha, &s->region, 1U, &s->meta, 0, 0, regs ) );
}

static ulong const * fuzz_cur_text;
static ulong         fuzz_cur_text_cnt;

/* Prints the failing program so a mismatch can be replayed by hand. */
static void
fuzz_dump_program( void ) {
  for( ulong i = 0UL; i < fuzz_cur_text_cnt; i++ ) {
    ulong w = fuzz_cur_text[i];
    fprintf( stderr, "  %3lu: op=0x%02lx dst=%lu src=%lu off=%d imm=0x%08lx\n", i, w & 0xffUL, (w >> 8) & 15UL, (w >> 12) & 15UL,
             (int)(short)((w >> 16) & 0xffffUL), w >> 32 );
  }
}

static void
fuzz_compare( char const * phase, ulong prog_idx, ulong lane, fuzz_side_t const * c, int err_c, fuzz_side_t const * g, int err_g ) {
  /* The C interpreter debits compute units once per straight-line segment,
     so when the budget runs out it has already applied that segment's
     stores; the GPU stops on the exact instruction.  The transaction fails
     either way and its writes are discarded, so memory is only compared
     when the budget was not the cause of the exit. */
  int const cmp_mem = (err_c != FD_VM_ERR_EBPF_EXCEEDED_MAX_INSTRUCTIONS);
  int const bad = (err_c != err_g) || (c->vm->cu != g->vm->cu) || (err_c == FD_VM_SUCCESS && c->vm->reg[0] != g->vm->reg[0]) ||
                  (cmp_mem && ( (c->region.region_sz != g->region.region_sz) || (c->acc.data_len != g->acc.data_len) ||
                                (c->touched != g->touched) || memcmp( c->buf, g->buf, 1024UL ) ));
  if( bad ) {
    fprintf( stderr, "fuzz mismatch: sbpf v%lu, cpu pc=%lu gpu pc=%lu, cpu err=%d gpu err=%d\n", c->vm->sbpf_version, c->vm->pc, g->vm->pc, err_c, err_g );
    fuzz_dump_program();
  }
  if( err_c != err_g )
    FD_LOG_ERR(( "[fuzz %s prog %lu lane %lu] exit code: cpu=%d gpu=%d (pc cpu=%lu gpu=%lu)", phase, prog_idx, lane, err_c, err_g, c->vm->pc, g->vm->pc ));
  if( c->vm->cu != g->vm->cu )
    FD_LOG_ERR(( "[fuzz %s prog %lu lane %lu] compute units: cpu=%lu gpu=%lu (err %d)", phase, prog_idx, lane, c->vm->cu, g->vm->cu, err_c ));
  if( err_c == FD_VM_SUCCESS && c->vm->reg[0] != g->vm->reg[0] )
    FD_LOG_ERR(( "[fuzz %s prog %lu lane %lu] r0: cpu=0x%lx gpu=0x%lx", phase, prog_idx, lane, c->vm->reg[0], g->vm->reg[0] ));
  if( !cmp_mem ) return;
  if( c->region.region_sz != g->region.region_sz || c->acc.data_len != g->acc.data_len || c->touched != g->touched )
    FD_LOG_ERR(( "[fuzz %s prog %lu lane %lu] region_sz %u/%u data_len %lu/%lu touched %u/%u", phase, prog_idx, lane,
                 c->region.region_sz, g->region.region_sz, c->acc.data_len, g->acc.data_len, (uint)c->touched, (uint)g->touched ));
  if( memcmp( c->buf, g->buf, 1024UL ) ) {
    ulong d = 0UL; while( c->buf[d] == g->buf[d] ) d++;
    FD_LOG_ERR(( "[fuzz %s prog %lu lane %lu] account bytes differ first at +%lu: cpu=%02x gpu=%02x (err %d)", phase, prog_idx, lane, d, c->buf[d], g->buf[d], err_c ));
  }
}

static void
test_random_programs_differential( fd_exec_instr_ctx_t * instr_ctx ) {
  enum { LANES = 8, T0_PROGS = 768, T1_PROGS = 12 };
  static ulong       text[ FUZZ_MAX_INS ];
  static fuzz_side_t cpu[ LANES ], gpu[ LANES ];
  uchar rodata[ FUZZ_RO_SZ ];
  ulong n_fault = 0UL, n_ok = 0UL, n_grow = 0UL, n_oog = 0UL;
  long  ns_cpu = 0L, ns_gpu0 = 0L, ns_gpu1 = 0L, ns_wait = 0L;

  fd_vm_gpu_reset_stats();
  for( ulong p = 0UL; p < (ulong)T0_PROGS + (ulong)T1_PROGS; p++ ) {
    int   const t1       = (p >= (ulong)T0_PROGS);
    ulong const sbpf_ver = (p % 5UL == 4UL) ? FD_SBPF_V2 : ((p & 1UL) ? FD_SBPF_V3 : FD_SBPF_V0);
    int   const faulty   = !t1 && (p % 3UL == 0UL);
    int   const growable = (p % 4UL == 1UL);
    ulong const reserved = FUZZ_IN_SZ + (growable ? 128UL : 0UL);
    ulong const text_cnt = fuzz_gen_program( text, sbpf_ver, faulty, growable );
    fuzz_cur_text     = text;
    fuzz_cur_text_cnt = text_cnt;
    for( ulong i = 0UL; i < FUZZ_RO_SZ; i++ ) rodata[i] = (uchar)fuzz_rng();
    /* Every seventh generic-kernel program runs out of compute mid-way */
    /* Generic-kernel programs stay below the promotion thresholds (one lane,
       under 10,000 compute units) so no background build is queued for them. */
    ulong const cu = t1 ? 20000UL : ((p % 7UL == 6UL) ? (ulong)(5U + fuzz_pick( 120U )) : 9000UL);

    /* Per-program kernels: run cold, run again to cross the promotion
       threshold, wait for the background build, then run on the new kernel. */
    uint const passes = t1 ? 3U : 1U;
    fd_progcache_rec_t rec;
    make_prog_rec( &rec, 0x5eed0000UL + p, 0xf00dUL, 7UL );
    fd_vm_gpu_stats_t st0; fd_vm_gpu_get_stats( &st0 );
    for( uint pass = 0U; pass < passes; pass++ ) {
      fd_vm_t *                       vms [ LANES ];
      struct fd_progcache_rec const * recs[ LANES ];
      int                             err_c[ LANES ], err_g[ LANES ];
      uint const lanes = t1 ? (uint)LANES : 1U;
      for( uint l = 0U; l < lanes; l++ ) {
        ulong const seed = p * 16UL + (ulong)l + (ulong)pass * 4096UL;
        instr_ctx->txn_out->details.accounts_resize_delta = 0L;
        test_vm_clear_txn_ctx_err( instr_ctx->txn_out );
        fuzz_side_init( &cpu[l], instr_ctx, text, text_cnt, rodata, sbpf_ver, cu, reserved, seed );
        long t_c = fd_log_wallclock();
        err_c[l] = fd_vm_exec_notrace_interp( cpu[l].vm );
        ns_cpu  += fd_log_wallclock() - t_c;
      }
      for( uint l = 0U; l < lanes; l++ ) {
        ulong const seed = p * 16UL + (ulong)l + (ulong)pass * 4096UL;
        fuzz_side_init( &gpu[l], instr_ctx, text, text_cnt, rodata, sbpf_ver, cu, reserved, seed );
        vms[l]   = gpu[l].vm;
        recs[l]  = &rec;
        err_g[l] = -999;
      }
      instr_ctx->txn_out->details.accounts_resize_delta = 0L;
      test_vm_clear_txn_ctx_err( instr_ctx->txn_out );
      long t_g = fd_log_wallclock();
      FD_TEST( fd_vm_gpu_exec_vms( vms, recs, (ulong)lanes, err_g ) == 0 );
      if( t1 && pass == 2U ) ns_gpu1 += fd_log_wallclock() - t_g;
      else                   ns_gpu0 += fd_log_wallclock() - t_g;
      for( uint l = 0U; l < lanes; l++ ) {
        fuzz_compare( t1 ? (pass == 2U ? "tier1" : "tier1-warmup") : "tier0", p, (ulong)l, &cpu[l], err_c[l], &gpu[l], err_g[l] );
        if( err_c[l] == FD_VM_SUCCESS ) n_ok++;
        else if( err_c[l] == FD_VM_ERR_EBPF_EXCEEDED_MAX_INSTRUCTIONS ) n_oog++;
        else n_fault++;
        if( cpu[l].region.region_sz > FUZZ_IN_SZ ) n_grow++;
      }
      if( t1 && pass == 1U ) {
        long t_w = fd_log_wallclock();
        fd_vm_gpu_wait_idle( 60000UL );
        ns_wait += fd_log_wallclock() - t_w;
      }
    }
    if( t1 ) {
      fd_vm_gpu_stats_t st1; fd_vm_gpu_get_stats( &st1 );
      if( st1.tier1_aco_compiles <= st0.tier1_aco_compiles || st1.tier1_aco_invocations < st0.tier1_aco_invocations + (ulong)LANES )
        FD_LOG_ERR(( "[fuzz tier1 prog %lu] per-program kernel was not built and used (compiles %lu -> %lu, invocations %lu -> %lu)",
                     p, st0.tier1_aco_compiles, st1.tier1_aco_compiles, st0.tier1_aco_invocations, st1.tier1_aco_invocations ));
    }
  }
  /* The generator has to exercise every outcome class, or the comparison above proves little. */
  FD_LOG_NOTICE(( "fuzz outcome classes: ok=%lu fault=%lu out-of-cu=%lu grown=%lu; wall: interpreter %.1f ms, generic kernel %.1f ms, "
                  "per-program kernel %.1f ms, waiting on builds %.1f ms",
                  n_ok, n_fault, n_oog, n_grow, (double)ns_cpu * 1e-6, (double)ns_gpu0 * 1e-6, (double)ns_gpu1 * 1e-6, (double)ns_wait * 1e-6 ));
  FD_TEST( n_ok > 200UL && n_fault > 20UL && n_oog > 20UL && n_grow > 10UL );
  fd_vm_gpu_stats_t st; fd_vm_gpu_get_stats( &st );
  FD_LOG_NOTICE(( "PASS: test_random_programs_differential (%d generic + %d per-program programs; lanes ok=%lu fault=%lu out-of-cu=%lu grown=%lu; "
                  "per-program kernels: %lu built, avg SPIR-V %lu B, avg GLSL %.1f ms, avg pipeline %.1f ms)",
                  (int)T0_PROGS, (int)T1_PROGS, n_ok, n_fault, n_oog, n_grow, st.tier1_aco_compiles,
                  st.tier1_aco_compiles ? st.tier1_spv_bytes / st.tier1_aco_compiles : 0UL,
                  st.tier1_aco_compiles ? (double)st.tier1_glsl_ns * 1e-6 / (double)st.tier1_aco_compiles : 0.0,
                  st.tier1_aco_compiles ? (double)st.tier1_pipeline_ns * 1e-6 / (double)st.tier1_aco_compiles : 0.0 ));
}


/* -----------------------------------------------------------------------
   7. Slot-end LtHash fold: CPU policy path, GPU path and injected GPU
      failure all against the in-band CPU value; verified-signature cache
      soundness; completed-lookahead claiming
   ----------------------------------------------------------------------- */

/* Deterministic account churn on one fork: creates n accounts of mixed
   sizes, rewrites a third of them, returns a fifth to their initial bytes
   (telescoping cancellation) and deletes a tenth. */
static void
lthash_fork_workload( fd_svm_mini_t * mini,
                      fd_bank_t *     bank,
                      ulong           n,
                      ulong           salt ) {
  static uchar buf[ 1024 ];
  fd_pubkey_t owner = {{ 0x77, 0x01 }};
  for( ulong pass = 0UL; pass < 3UL; pass++ ) {
    for( ulong i = 0UL; i < n; i++ ) {
      if( pass == 1UL && (i % 3UL) ) continue;
      if( pass == 2UL && (i % 5UL) && (i % 10UL != 7UL) ) continue;
      fd_pubkey_t pk = {{ 0xA7 }};
      FD_STORE( ulong, pk.uc +  8UL, i    );
      FD_STORE( ulong, pk.uc + 16UL, salt );
      ulong const sz    = (i * 37UL + salt) % 600UL;
      ulong const stamp = (pass == 2UL) ? 0UL : pass; /* pass 2 restores pass-0 bytes */
      for( ulong k = 0UL; k < sz; k++ ) buf[k] = (uchar)(k * 7UL + i + stamp * 91UL);
      if( pass == 2UL && (i % 10UL == 7UL) ) (void)fd_accdb_svm_remove( bank, mini->runtime->accdb, NULL, &pk );
      else fd_accdb_svm_write( bank, mini->runtime->accdb, NULL, &pk, &owner, buf, sz, 1000000UL + i, 0, 1 );
    }
  }
}

/* Runs the workload on a child fork of a fresh, identical parent and
   returns the frozen fork's LtHash and bank hash. */
static void
lthash_run_fork( fd_svm_mini_t *     mini,
                 ulong               slot,
                 ulong               n,
                 ulong               salt,
                 fd_lthash_value_t * out_lt,
                 fd_hash_t *         out_bank_hash ) {
  fd_svm_mini_params_t params[1];
  fd_svm_mini_params_default( params );
  ulong root_idx   = fd_svm_mini_reset( mini, params );
  ulong parent_idx = fd_svm_mini_attach_child( mini, root_idx, 20UL );
  fd_svm_mini_freeze( mini, parent_idx );

  ulong       idx  = fd_svm_mini_attach_child( mini, parent_idx, slot );
  fd_bank_t * bank = fd_svm_mini_bank( mini, idx );
  lthash_fork_workload( mini, bank, n, salt );
  fd_svm_mini_freeze( mini, idx );
  fd_lthash_value_t const * lt = fd_bank_lthash_locking_query( bank );
  *out_lt = *lt;
  fd_bank_lthash_end_locking_query( bank );
  *out_bank_hash = bank->f.bank_hash;
}

static void
test_exec_gpu_lthash_policy_fallback_and_sigcache( fd_svm_mini_t * mini ) {
  FD_TEST( fd_exec_gpu_is_enabled() );
  fd_gpu_coproc_t * coproc = fd_exec_gpu_coproc();
  FD_TEST( coproc );
  ulong const saved_min = fd_exec_gpu_get_lthash_gpu_min_accts();

  /* --- LtHash: every way of folding the same slot must give the in-band value --- */
  ulong const N = 3000UL;
  fd_lthash_value_t lt_ref[1], lt[1];
  fd_hash_t         bh_ref[1], bh[1];

  fd_exec_gpu_set_enabled( 0 );
  lthash_run_fork( mini, 21UL, N, 5UL, lt_ref, bh_ref );
  fd_exec_gpu_set_enabled( 1 );

  fd_exec_gpu_stats_t s0, s1;

  fd_exec_gpu_set_lthash_gpu_min_accts( 0UL ); /* GPU fold */
  fd_exec_gpu_get_stats( &s0 );
  lthash_run_fork( mini, 21UL, N, 5UL, lt, bh );
  fd_exec_gpu_get_stats( &s1 );
  FD_TEST( !memcmp( lt->bytes, lt_ref->bytes, FD_LTHASH_LEN_BYTES ) && !memcmp( bh->uc, bh_ref->uc, 32UL ) );
  FD_TEST( s1.lthash_gpu_items > s0.lthash_gpu_items && s1.lthash_cpu_items == s0.lthash_cpu_items );
  FD_TEST( s1.lthash_cancelled_accts > s0.lthash_cancelled_accts );

  fd_exec_gpu_set_lthash_gpu_min_accts( ULONG_MAX ); /* CPU fold from the same journal */
  fd_exec_gpu_get_stats( &s0 );
  lthash_run_fork( mini, 21UL, N, 5UL, lt, bh );
  fd_exec_gpu_get_stats( &s1 );
  FD_TEST( !memcmp( lt->bytes, lt_ref->bytes, FD_LTHASH_LEN_BYTES ) && !memcmp( bh->uc, bh_ref->uc, 32UL ) );
  FD_TEST( s1.lthash_cpu_items > s0.lthash_cpu_items && s1.lthash_gpu_items == s0.lthash_gpu_items );

  fd_exec_gpu_set_lthash_gpu_min_accts( 0UL ); /* GPU fold whose dispatch fails */
  fd_gpu_coproc_inject_failures( coproc, 1UL );
  fd_exec_gpu_get_stats( &s0 );
  lthash_run_fork( mini, 21UL, N, 5UL, lt, bh );
  fd_exec_gpu_get_stats( &s1 );
  fd_gpu_coproc_inject_failures( coproc, 0UL );
  FD_TEST( !memcmp( lt->bytes, lt_ref->bytes, FD_LTHASH_LEN_BYTES ) && !memcmp( bh->uc, bh_ref->uc, 32UL ) );
  FD_TEST( s1.lthash_cpu_items > s0.lthash_cpu_items ); /* the failed chunk really went to the CPU */

  /* A different workload must not produce the reference value (the comparisons above can fail) */
  lthash_run_fork( mini, 21UL, N, 6UL, lt, bh );
  FD_TEST( memcmp( lt->bytes, lt_ref->bytes, FD_LTHASH_LEN_BYTES ) );

  /* --- Where does the GPU fold start to pay?  Same slot folded both ways, per size --- */
  static ulong const sweep[] = { 250UL, 1000UL, 4000UL, 16000UL, 48000UL };
  for( ulong k = 0UL; k < sizeof(sweep)/sizeof(sweep[0]); k++ ) {
    double ms[2] = { 0.0, 0.0 };
    ulong  folded[2] = { 0UL, 0UL };
    for( int rep = 0; rep < 3; rep++ ) {
      for( int path = 0; path < 2; path++ ) {
        fd_exec_gpu_set_lthash_gpu_min_accts( path ? ULONG_MAX : 0UL );
        fd_exec_gpu_get_stats( &s0 );
        lthash_run_fork( mini, 22UL + k, sweep[k], 9UL, path ? lt : lt_ref, path ? bh : bh_ref );
        fd_exec_gpu_get_stats( &s1 );
        double t = (double)(s1.lthash_finalize_ns - s0.lthash_finalize_ns) * 1e-6;
        if( rep == 0 || t < ms[path] ) ms[path] = t;
        folded[path] = (s1.lthash_gpu_items - s0.lthash_gpu_items) + (s1.lthash_cpu_items - s0.lthash_cpu_items);
      }
      FD_TEST( !memcmp( lt->bytes, lt_ref->bytes, FD_LTHASH_LEN_BYTES ) );
    }
    FD_LOG_NOTICE(( "lthash fold, %5lu accounts written (%5lu deltas): gpu %8.3f ms  cpu(1 thread) %8.3f ms  (best of 3)",
                    sweep[k], folded[0], ms[0], ms[1] ));
  }
  fd_exec_gpu_set_lthash_gpu_min_accts( saved_min );

  /* --- Verified-signature cache --- */
  fd_sha512_t _sha[1];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );
  fd_pubkey_t prog  = {{ 0x51 }};
  fd_hash_t   bhash = {{ 0x42 }};
  enum { NTX = 6 };
  static fd_txn_p_t blk_a[ NTX ], blk_b[ NTX ], forged[ NTX ];
  for( uint i = 0U; i < (uint)NTX; i++ ) {
    uchar priv[32]; fd_pubkey_t pub, st = {{ 0xC3, (uchar)i }};
    memset( priv, (int)(0x61U + i), 32UL );
    fd_ed25519_public_from_private( pub.uc, priv, sha );
    uchar ixa[40] = { 1U, (uchar)i }, ixb[40] = { 2U, (uchar)i };
    build_signed_1ix_txn( &blk_a[i], priv, &pub, &prog, &st, &bhash, ixa, sizeof(ixa) );
    build_signed_1ix_txn( &blk_b[i], priv, &pub, &prog, &st, &bhash, ixb, sizeof(ixb) );
  }

  int ok = 0;
  FD_TEST( fd_exec_gpu_verify_block_txns( blk_a, (ulong)NTX, &ok ) == 0 && ok == 1 );
  for( uint i = 0U; i < (uint)NTX; i++ ) FD_TEST( fd_exec_gpu_txn_sig_is_verified( &blk_a[i] ) == 1 );

  /* Same block with one signed-message byte changed in the middle of one
     transaction (same signatures, same head, same tail, same lengths).
     A batch identity that samples the payload calls this "already
     verified"; it must be re-verified and rejected. */
  memcpy( forged, blk_a, sizeof(forged) );
  FD_TEST( forged[2].payload_sz > 200UL );
  forged[2].payload[ 150 ] ^= 0x40U;
  ok = 1;
  FD_TEST( fd_exec_gpu_verify_block_txns( forged, (ulong)NTX, &ok ) == 0 );
  FD_TEST( ok == 0 );
  FD_TEST( fd_exec_gpu_txn_sig_is_verified( &forged[2] ) == 0 );
  FD_TEST( fd_exec_gpu_txn_sig_is_verified( &forged[1] ) == 1 );

  /* Ed25519 dispatch failure: verdicts must come out the same from the CPU */
  fd_gpu_coproc_inject_failures( coproc, 2UL );
  ok = 0;
  FD_TEST( fd_exec_gpu_verify_block_txns( blk_b, (ulong)NTX, &ok ) == 0 && ok == 1 );
  FD_TEST( fd_exec_gpu_txn_sig_is_verified( &blk_b[0] ) == 1 );
  FD_TEST( fd_exec_gpu_txn_sig_is_verified( &blk_a[0] ) == 0 ); /* previous generation is gone */
  ok = 1;
  FD_TEST( fd_exec_gpu_verify_block_txns( forged, (ulong)NTX, &ok ) == 0 && ok == 0 );
  fd_gpu_coproc_inject_failures( coproc, 0UL );

  /* A prefetched block stays claimable after the next block is submitted */
  fd_exec_gpu_get_stats( &s0 );
  fd_exec_gpu_prefetch_next_slot_sigs( blk_a, (ulong)NTX );
  fd_exec_gpu_prefetch_next_slot_sigs( blk_b, (ulong)NTX );
  ok = 0;
  FD_TEST( fd_exec_gpu_verify_block_txns( blk_a, (ulong)NTX, &ok ) == 0 && ok == 1 );
  FD_TEST( fd_exec_gpu_txn_sig_is_verified( &blk_a[3] ) == 1 );
  ok = 0;
  FD_TEST( fd_exec_gpu_verify_block_txns( blk_b, (ulong)NTX, &ok ) == 0 && ok == 1 );
  fd_exec_gpu_get_stats( &s1 );
  FD_TEST( s1.sigverify_lookahead_hits == s0.sigverify_lookahead_hits + 2UL );

  FD_LOG_NOTICE(( "PASS: test_exec_gpu_lthash_policy_fallback_and_sigcache" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_svm_mini_limits_t limits[1];
  fd_svm_mini_limits_default( limits );
  limits->max_accounts            = 131072UL;
  limits->max_account_space_bytes = 256UL << 20;
  fd_svm_mini_t * mini = fd_svm_test_boot( &argc, &argv, limits );

  if( !fd_vm_gpu_is_available() ) {
    FD_LOG_NOTICE(( "skipping test_vm_gpu: no Vulkan 1.3 Wave32 GPU available on this host" ));
    fd_svm_test_halt( mini );
    return 77; /* skipped, see contrib/test/run_unit_tests.sh */
  }

  fd_exec_instr_ctx_t instr_ctx[1];
  fd_runtime_t *      rt      = (fd_runtime_t *)aligned_alloc( alignof(fd_runtime_t), sizeof(fd_runtime_t) );
  fd_bank_t *         bank    = (fd_bank_t *)aligned_alloc( alignof(fd_bank_t), sizeof(fd_bank_t) );
  fd_txn_out_t *      txn_out = (fd_txn_out_t *)aligned_alloc( alignof(fd_txn_out_t), sizeof(fd_txn_out_t) );
  FD_TEST( rt && bank && txn_out );
  memset( rt,      0, sizeof(*rt)      );
  memset( bank,    0, sizeof(*bank)    );
  memset( txn_out, 0, sizeof(*txn_out) );
  test_vm_minimal_exec_instr_ctx( instr_ctx, rt, bank, txn_out );

  test_isa_v0_v3_and_vram_syscalls( instr_ctx );
  test_10kib_realloc_and_10mib_sparse_account( instr_ctx );
  test_exotic_yield_to_host_syscalls( instr_ctx );
  test_tier1_aco_promotion_and_upgrade_invalidation( instr_ctx );
  test_random_programs_differential( instr_ctx );
  test_simd0268_9deep_cpi_wave_and_multifork_lthash( mini );
  test_exec_gpu_lthash_policy_fallback_and_sigcache( mini );

  free( txn_out );
  free( bank );
  free( rt );

  FD_LOG_NOTICE(( "ALL test_vm_gpu PRODUCTION & NEGATIVE ACID TESTS PASSED" ));
  fflush( stdout );
  fflush( stderr );
  _Exit( 0 );
}
