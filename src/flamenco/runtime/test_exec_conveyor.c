#define _GNU_SOURCE
#include "fd_exec_conveyor.h"
#include "fd_exec_wave.h"
#include "fd_accdb_svm.h"
#include "fd_runtime.h"
#include "fd_executor.h"
#include "fd_bank.h"
#include "fd_cost_tracker.h"
#include "fd_cost_tracker_store.h"
#include "fd_pubkey_utils.h"
#include "fd_system_ids.h"
#include "tests/fd_svm_mini.h"
#include "../accdb/fd_accdb.h"
#include "../features/fd_features.h"
#include "../log_collector/fd_log_collector.h"
#include "../progcache/fd_progcache_admin.h"
#include "../progcache/fd_progcache_rec.h"
#include "../vm/fd_vm_trjitt.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/ed25519/fd_ed25519.h"
#include "../../ballet/elf/fd_elf64.h"
#include "../../ballet/lthash/fd_lthash.h"
#include "../../ballet/sbpf/fd_sbpf_instr.h"
#include "../../ballet/sbpf/fd_sbpf_loader.h"
#include "../../ballet/sbpf/fd_sbpf_opcodes.h"
#include "../../ballet/sha256/fd_sha256.h"
#include "../../ballet/sha512/fd_sha512.h"
#include "../../ballet/txn/fd_compact_u16.h"
#include "../../disco/fd_txn_p.h"
#include "sysvar/fd_sysvar.h"
#include "sysvar/fd_sysvar_clock.h"

#include "test_exec_spec_util.h"

#include <sys/resource.h>

/* Slab MVCC Contract:
   Accounts: [0] payer (0B), [1] writable slab (4096B = 64 x 64B bins), [2] trader_receipt (16B)
   Instruction data (33B):
     u32 read_bin  (0..63)
     u32 write_bin (0..63)
     u64 delta
     u64 revert_if_ge  (0 = never revert; >0 = revert Custom(0x2222) if slab[read_bin] >= revert_if_ge)
     u64 lamports_move (moved from the slab to the receipt, both owned by this program)
     u8  read_via_syscall (non-zero: slab[read_bin] is read with sol_memcpy_ instead of a load)
   Behavior:
     val = *(u64*)(slab_data + read_bin * 64);
     if( revert_if_ge != 0 && val >= revert_if_ge ) return 0x2222;
     new_val = *(u64*)(slab_data + write_bin * 64) + val * 3 + delta;
     *(u64*)(slab_data + write_bin * 64) = new_val;
     *(u64*)(receipt_data + 0) = new_val;
     slab.lamports -= lamports_move; receipt.lamports += lamports_move;
     return 0;
   With 8 bytes of instruction data, a u64, the slab grows by that many
   bytes instead and nothing else happens. */
#define SLAB_IX_SZ (33U)

static uchar *
build_mvcc_slab_contract( ulong * out_sz ) {
  mini_sbpf_asm_t a;
  memset( &a, 0, sizeof(a) );

  /* Walk acct 0 (0B data) -> acct 1 (slab) -> acct 2 (16B receipt) -> instr_data */
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 6, 0, 0, 8U );     /* acct0 hdr */
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 6, 0, 0, 10336U ); /* acct1 hdr (acct0 dlen==0) */
  masm_emit( &a, FD_SBPF_OP_LDXDW,     2, 6, 80, 0 );     /* slab dlen (4096) */
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 7, 6, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 7, 0, 0, 88U );    /* r7 = slab_data */

  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, 7U );
  masm_emit( &a, FD_SBPF_OP_AND64_IMM, 2, 0, 0, (uint)-8 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, 10336U );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 6, 2, 0, 0 );      /* r6 = acct2 hdr (16B receipt) */
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 8, 6, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 88U );    /* r8 = receipt_data */

  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 9, 6, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 9, 0, 0, 16U + 10336U + 8U ); /* r9 = instr_data */

  /* Grow: the length the program leaves in the header is the account's */
  masm_emit( &a, FD_SBPF_OP_LDXDW,     1, 9, -8, 0 );
  uint not_grow = masm_emit( &a, FD_SBPF_OP_JNE_IMM, 1, 0, 0, 8U );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     4, 9, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     1, 7, -8, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 1, 4, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW,     7, 1, -8, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );
  masm_patch_jmp( &a, not_grow, (uint)a.insn_cnt );

  /* r2 = slab_data + read_bin * 64; r6 = *(u64*)r2, by load or by sol_memcpy_ to the stack */
  masm_emit( &a, FD_SBPF_OP_LDXW,      2, 9, 0,  0 );
  masm_emit( &a, FD_SBPF_OP_LSH64_IMM, 2, 0, 0, 6U );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 2, 7, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXB,      3, 9, 32, 0 );
  uint direct = masm_emit( &a, FD_SBPF_OP_JEQ_IMM, 3, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 1, 10, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, (uint)-8 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 8U );
  masm_emit_sol_memcpy( &a );                                 /* sol_memcpy_( stack, slab bin, 8 ) */
  masm_emit( &a, FD_SBPF_OP_LDXDW,     6, 10, -8, 0 );
  uint join = masm_emit( &a, FD_SBPF_OP_JA, 0, 0, 0, 0U );
  masm_patch_jmp( &a, direct, (uint)a.insn_cnt );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     6, 2, 0, 0 );
  masm_patch_jmp( &a, join, (uint)a.insn_cnt );

  masm_emit( &a, FD_SBPF_OP_LDXDW,     5, 9, 16, 0 ); /* revert_if_ge */
  uint no_rev_chk = masm_emit( &a, FD_SBPF_OP_JEQ_IMM, 5, 0, 0, 0U );
  uint pass_rev   = masm_emit( &a, FD_SBPF_OP_JLT_REG, 6, 5, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0x2222U );
  masm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );

  masm_patch_jmp( &a, no_rev_chk, (uint)a.insn_cnt );
  masm_patch_jmp( &a, pass_rev,   (uint)a.insn_cnt );

  /* r3 = slab_data + write_bin * 64; new = *r3 + val * 3 + delta */
  masm_emit( &a, FD_SBPF_OP_LDXW,      3, 9, 4, 0 );
  masm_emit( &a, FD_SBPF_OP_LSH64_IMM, 3, 0, 0, 6U );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 3, 7, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     0, 3, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MUL64_IMM, 6, 0, 0, 3U );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 0, 6, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     4, 9, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 0, 4, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW,     3, 0, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW,     8, 0, 0, 0 );

  /* lamports (header + 72 = data - 16) */
  masm_emit( &a, FD_SBPF_OP_LDXDW,     4, 9, 24, 0 );
  uint no_move = masm_emit( &a, FD_SBPF_OP_JEQ_IMM, 4, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     1, 7, -16, 0 );
  masm_emit( &a, FD_SBPF_OP_SUB64_REG, 1, 4, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW,     7, 1, -16, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     1, 8, -16, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 1, 4, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW,     8, 1, -16, 0 );
  masm_patch_jmp( &a, no_move, (uint)a.insn_cnt );

  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );

  return build_test_sbpf_elf( &a, out_sz );
}

/* Hot Pool Slippage Contract (256B pool, < 512B):
   Accounts: [0] payer (0B), [1] writable pool (256B), [2] trader_receipt (16B)
   Instruction data (16B):
     u64 min_price  (reverts with Custom(0x1771) if pool.price < min_price)
     u64 price_add  (pool.price += price_add; pool.swaps += 1; receipt = pool.price) */
static uchar *
build_hot_pool_slippage_contract( ulong * out_sz ) {
  mini_sbpf_asm_t a;
  memset( &a, 0, sizeof(a) );

  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 6, 0, 0, 8U + 10336U ); /* acct1 hdr (256B pool) */
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 7, 6, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 7, 0, 0, 88U );         /* r7 = pool_data */

  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 8, 6, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 256U + 10336U + 88U ); /* r8 = receipt_data */

  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 9, 6, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 9, 0, 0, 256U + 10336U + 16U + 10336U + 8U ); /* r9 = instr_data */

  masm_emit( &a, FD_SBPF_OP_LDXDW,     2, 9, 0, 0 ); /* min_price */
  masm_emit( &a, FD_SBPF_OP_LDXDW,     3, 9, 8, 0 ); /* price_add */
  masm_emit( &a, FD_SBPF_OP_LDXDW,     4, 7, 0, 0 ); /* cur_price */

  /* Mutate receipt BEFORE checking slippage so CPI/tx rollback is also tested! */
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0xDEADU );
  masm_emit( &a, FD_SBPF_OP_STXDW,     8, 0, 0, 0 );

  uint ok_jmp = masm_emit( &a, FD_SBPF_OP_JGE_REG, 4, 2, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0x1771U ); /* SlippageExceeded */
  masm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );

  masm_patch_jmp( &a, ok_jmp, (uint)a.insn_cnt );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 4, 3, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW,     7, 4, 0, 0 ); /* pool.price = new_price */
  masm_emit( &a, FD_SBPF_OP_LDXDW,     5, 7, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 5, 0, 0, 1U );
  masm_emit( &a, FD_SBPF_OP_STXDW,     7, 5, 8, 0 ); /* pool.swaps++ */
  masm_emit( &a, FD_SBPF_OP_STXDW,     8, 4, 0, 0 ); /* receipt = new_price */
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );

  return build_test_sbpf_elf( &a, out_sz );
}

/* Spoofed Non-Canonical Token Program (deployed at Tokenkeg... in negative test):
   Writes sentinel 0xCAFEBEEF12345678UL to src_data[64..72) instead of subtracting
   transfer amount! If SHA-256 fast-path guard ever failed to reject a non-canonical
   ELF at Tokenkeg..., src_data[64..72) would get `src_amt - amount` instead of
   0xCAFEBEEF12345678UL! */
static uchar *
build_spoofed_token_contract( ulong * out_sz ) {
  mini_sbpf_asm_t a;
  memset( &a, 0, sizeof(a) );

  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 6, 0, 0, 8U + 88U ); /* acct0 data */
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 0x2AFEBEEFU );
  masm_emit( &a, FD_SBPF_OP_STXDW,     6, 2, 64, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );

  return build_test_sbpf_elf( &a, out_sz );
}

/* ============================================================================
 * Unit & Negative Tests for 64 B Sub-Account Cache-Line MVCC Primitives
 * ============================================================================ */

static void
test_subacct_mvcc_unit_and_negative( void ) {
  ulong const slab_sz = 4096UL; /* 64 cache lines of 64 B -> 1 bitmap word */
  uchar base  [ 4096 ];
  uchar cand_a[ 4096 ];
  uchar cand_b[ 4096 ];
  uchar merged[ 4096 ];

  for( ulong i = 0UL; i < slab_sz; i++ ) base[ i ] = (uchar)(i & 0xFFUL);
  memcpy( cand_a, base, slab_sz );
  memcpy( cand_b, base, slab_sz );
  memcpy( merged, base, slab_sz );

  /* 1. Positive: Disjoint 64B cache lines + shared read-only header line 0 */
  fd_subacct_mvcc_tx_set_t set_a, set_b;
  fd_subacct_mvcc_tx_set_init( &set_a, slab_sz );
  fd_subacct_mvcc_tx_set_init( &set_b, slab_sz );

  fd_subacct_mvcc_record_span( &set_a, 0UL,    8UL, slab_sz, 0U ); /* read line 0 */
  fd_subacct_mvcc_record_span( &set_a, 320UL, 16UL, slab_sz, 1U ); /* write line 5 */
  memset( cand_a + 320UL, 0xAA, 16UL );
  FD_TEST( fd_subacct_mvcc_diff_64b( base, cand_a, slab_sz, set_a.dirty_bmap, set_a.bmap_words ) == 1U );

  fd_subacct_mvcc_record_span( &set_b, 0UL,    8UL, slab_sz, 0U ); /* read line 0 */
  fd_subacct_mvcc_record_span( &set_b, 384UL, 16UL, slab_sz, 1U ); /* write line 6 (adjacent 64B line!) */
  memset( cand_b + 384UL, 0xBB, 16UL );
  FD_TEST( fd_subacct_mvcc_diff_64b( base, cand_b, slab_sz, set_b.dirty_bmap, set_b.bmap_words ) == 1U );

  ulong accum_w[ FD_SUBACCT_MVCC_BMAP_WORDS ] = {0};
  FD_TEST( fd_subacct_mvcc_has_conflict( accum_w, 0U, &set_a, 0 ) == 0 );
  fd_subacct_mvcc_merge_lines( merged, cand_a, slab_sz, &set_a, accum_w );
  FD_TEST( fd_subacct_mvcc_has_conflict( accum_w, 0U, &set_b, 0 ) == 0 );
  fd_subacct_mvcc_merge_lines( merged, cand_b, slab_sz, &set_b, accum_w );

  for( ulong i = 0UL; i < slab_sz; i++ ) {
    uchar exp = (i >= 320UL && i < 336UL) ? 0xAAU
              : (i >= 384UL && i < 400UL) ? 0xBBU
              : (uchar)(i & 0xFFUL);
    FD_TEST( merged[ i ] == exp );
  }

  /* 2. Positive WAR Anti-Dependency: A read line 10 & wrote line 5; B wrote line 10 */
  fd_subacct_mvcc_tx_set_t set_war_a, set_war_b;
  fd_subacct_mvcc_tx_set_init( &set_war_a, slab_sz );
  fd_subacct_mvcc_tx_set_init( &set_war_b, slab_sz );
  fd_subacct_mvcc_record_span( &set_war_a, 640UL, 8UL, slab_sz, 0U ); /* read line 10 */
  fd_subacct_mvcc_record_span( &set_war_a, 320UL, 8UL, slab_sz, 1U ); /* write line 5 */
  fd_subacct_mvcc_record_span( &set_war_b, 640UL, 8UL, slab_sz, 1U ); /* write line 10 */
  memset( accum_w, 0, sizeof(accum_w) );
  fd_subacct_mvcc_merge_lines( merged, cand_a, slab_sz, &set_war_a, accum_w );
  FD_TEST( fd_subacct_mvcc_has_conflict( accum_w, 0U, &set_war_b, 0 ) == 0 );

  /* 3. Negative WAW: Same 64B line (byte 128 vs byte 191 in line 2) MUST conflict! */
  fd_subacct_mvcc_tx_set_t set_waw_a, set_waw_b;
  fd_subacct_mvcc_tx_set_init( &set_waw_a, slab_sz );
  fd_subacct_mvcc_tx_set_init( &set_waw_b, slab_sz );
  fd_subacct_mvcc_record_span( &set_waw_a, 128UL, 1UL, slab_sz, 1U );
  fd_subacct_mvcc_record_span( &set_waw_b, 191UL, 1UL, slab_sz, 1U );
  memset( accum_w, 0, sizeof(accum_w) );
  fd_subacct_mvcc_merge_lines( merged, base, slab_sz, &set_waw_a, accum_w );
  FD_TEST( fd_subacct_mvcc_has_conflict( accum_w, 0U, &set_waw_b, 0 ) == 1 );

  /* 4. Negative RAW Write-Skew: A wrote line 5; B ONLY read line 5 & wrote line 20 -> MUST conflict! */
  fd_subacct_mvcc_tx_set_t set_raw_b;
  fd_subacct_mvcc_tx_set_init( &set_raw_b, slab_sz );
  fd_subacct_mvcc_record_span( &set_raw_b, 350UL, 4UL, slab_sz, 0U );  /* read line 5 */
  fd_subacct_mvcc_record_span( &set_raw_b, 1280UL, 8UL, slab_sz, 1U ); /* write line 20 */
  memset( accum_w, 0, sizeof(accum_w) );
  fd_subacct_mvcc_merge_lines( merged, cand_a, slab_sz, &set_a, accum_w ); /* accum_w = {line 5} */
  FD_TEST( fd_subacct_mvcc_has_conflict( accum_w, 0U, &set_raw_b, 0 ) == 1 );

  /* 5. Negative Straddling Unaligned Write (bytes 60..68 straddles line 0 and line 1) */
  fd_subacct_mvcc_tx_set_t set_strad_a, set_strad_b;
  fd_subacct_mvcc_tx_set_init( &set_strad_a, slab_sz );
  fd_subacct_mvcc_tx_set_init( &set_strad_b, slab_sz );
  fd_subacct_mvcc_record_span( &set_strad_a, 60UL, 8UL, slab_sz, 1U );
  fd_subacct_mvcc_record_span( &set_strad_b, 64UL, 1UL, slab_sz, 0U );
  memset( accum_w, 0, sizeof(accum_w) );
  fd_subacct_mvcc_merge_lines( merged, base, slab_sz, &set_strad_a, accum_w );
  FD_TEST( fd_subacct_mvcc_has_conflict( accum_w, 0U, &set_strad_b, 0 ) == 1 );

  /* 6. Negative Metadata Conflict & Reverted-Reader Conflict vs Disjoint Reverted-Reader */
  FD_TEST( fd_subacct_mvcc_has_conflict( accum_w, 1U /* meta_written */, &set_b, 0 ) == 1 );
  /* Reverted tx reading ONLY clean line 6 while lines 0..1 are dirty -> NO conflict (0)! */
  fd_subacct_mvcc_tx_set_t set_clean_rev;
  fd_subacct_mvcc_tx_set_init( &set_clean_rev, slab_sz );
  fd_subacct_mvcc_record_span( &set_clean_rev, 384UL, 8UL, slab_sz, 0U );
  FD_TEST( fd_subacct_mvcc_has_conflict( accum_w, 0U, &set_clean_rev, 1 /* reverted */ ) == 0 );
  /* Reverted tx reading dirty line 0 or line 1 -> MUST conflict (1) so it re-runs serially! */
  FD_TEST( fd_subacct_mvcc_has_conflict( accum_w, 0U, &set_b,       1 /* reverted */ ) == 1 );
  FD_TEST( fd_subacct_mvcc_has_conflict( accum_w, 0U, &set_strad_b, 1 /* reverted */ ) == 1 );
}

/* ============================================================================
 * End-to-End Differential Runtime Tests (4-Worker Conveyor/MVCC vs 1T Stock)
 * ============================================================================ */

/* The slab fixture has four keys and names the payer first in its
   instruction.  Override all four so that even the failure path has
   to open and release an empty accdb acquisition. */
static void
test_spec_bindings( fd_runtime_t *     rt,
                    fd_bank_t *        bank,
                    fd_txn_p_t const * tp ) {
  static fd_txn_out_t out[ 1 ];
  fd_txn_in_t         in        = { .txn=tp };
  fd_exec_spec_bind_t bind      = { .cnt=5U };
  fd_acc_t            staged[ 5 ] = {0};
  /* Receipt appears twice.  The first override must win even though
     the second one is at the receipt's own transaction index. */
  uint const order[ 5 ] = { 0U, 2U, 2U, 1U, 3U };
  for( uint s=0U; s<5U; s++ ) {
    memcpy( bind.acct[ s ].key.uc, tp->payload+TXN( tp )->acct_addr_off+32U*order[ s ], 32UL );
    bind.acct[ s ].staged = &staged[ s ];
  }
  staged[ 0 ].prior_lamports = 10000000UL;
  staged[ 1 ].prior_data_len = 128UL; /* contributes only if live */
  out->details.execution_fee = 5000UL;
  out->details.compute_budget.loaded_accounts_data_size_limit = 64UL;
  for( uint live=0U; live<2U; live++ ) {
    staged[ 1 ].prior_lamports = live;
    fd_exec_spec_tls_bind = &bind;
    FD_TEST( !fd_executor_setup_accounts_for_txn( rt, bank, &in, out ) );
    fd_exec_spec_tls_bind = NULL;
    FD_TEST( !rt->accounts.account_cnt && !rt->accounts.executable_cnt );
    FD_TEST( bind.bound_cnt==(live ? 1U : 4U) && bind.acct[ 0 ].idx_in_txn==0 );
    FD_TEST( bind.acct[ 2 ].idx_in_txn==-1 );
    if( live ) {
      for( uint s=1U; s<5U; s++ ) FD_TEST( bind.acct[ s ].idx_in_txn==-1 );
    } else {
      FD_TEST( bind.acct[ 1 ].idx_in_txn==2 && out->accounts.account[ 2 ]==&staged[ 1 ] );
      FD_TEST( bind.acct[ 3 ].idx_in_txn==1 && bind.acct[ 4 ].idx_in_txn==3 );
    }
    fd_runtime_cancel_txn( rt, bank, &in, out );
  }
}

static void
test_end_to_end_runtime( fd_svm_mini_t * mini ) {
  fd_sha512_t _sha[ 1 ];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );

  ulong mvcc_elf_sz = 0UL, pool_elf_sz = 0UL, spoof_elf_sz = 0UL;
  uchar * mvcc_elf  = build_mvcc_slab_contract        ( &mvcc_elf_sz  );
  uchar * pool_elf  = build_hot_pool_slippage_contract( &pool_elf_sz  );
  uchar * spoof_elf = build_spoofed_token_contract    ( &spoof_elf_sz );

  /* Shared bpf_frames_shmem supporting mini + 4 wave workers (6 joiners) */
  ulong const bpf_shmem_sz = fd_bpf_frames_shmem_footprint( 48UL, 6UL, 2UL );
  void * bpf_shmem = aligned_alloc( fd_bpf_frames_shmem_align(), bpf_shmem_sz );
  FD_TEST( bpf_shmem && fd_bpf_frames_shmem_new( bpf_shmem, 48UL, 6UL, 2UL ) );

  #define N_TEST_TXS (32U)
  test_kp_t   payers  [ N_TEST_TXS ];
  fd_pubkey_t receipts[ N_TEST_TXS ];
  for( uint i = 0U; i < N_TEST_TXS; i++ ) {
    make_kp( &payers[ i ], "payer", i, sha );
    test_kp_t rkp;
    make_kp( &rkp, "receipt", i, sha );
    receipts[ i ] = rkp.pub;
  }
  test_kp_t tmp_kp;
  make_kp( &tmp_kp, "mvcc-prog", 0U, sha ); fd_pubkey_t mvcc_prog_id = tmp_kp.pub;
  make_kp( &tmp_kp, "pool-prog", 0U, sha ); fd_pubkey_t pool_prog_id = tmp_kp.pub;
  make_kp( &tmp_kp, "slab-acct", 0U, sha ); fd_pubkey_t slab_id      = tmp_kp.pub;
  make_kp( &tmp_kp, "pool-acct", 0U, sha ); fd_pubkey_t pool_id      = tmp_kp.pub;

  /* ------------------------------------------------------------------------
     Test A: 4,096 B Slab 64 B Sub-Account MVCC (Disjoint + WAW + RAW Write-Skew + Reverts)
     ------------------------------------------------------------------------ */
  {
    fd_svm_mini_params_t params[ 1 ];
    fd_svm_mini_params_default( params );
    params->root_slot = 10UL;
    ulong root_idx = fd_svm_mini_reset( mini, params );
    fd_bank_t * root_bank = fd_svm_mini_bank( mini, root_idx );
    fd_accdb_fork_id_t root_fk = fd_svm_mini_fork_id( mini, root_idx );
    fd_features_enable_cleaned_up( &root_bank->f.features );

    deploy_v3_prog( mini->runtime->accdb, root_fk, root_bank, &mvcc_prog_id, mvcc_elf, mvcc_elf_sz, 1UL );

    uchar init_slab[ 4096 ];
    memset( init_slab, 0, sizeof(init_slab) );
    for( uint b = 0U; b < 64U; b++ ) {
      ulong v = 10UL + (ulong)b;
      memcpy( init_slab + (ulong)b * 64UL, &v, 8UL );
    }
    put_acct( mini->runtime->accdb, root_fk, root_bank, &slab_id, &mvcc_prog_id,
              500000000UL, 0, init_slab, sizeof(init_slab) );
    uchar zero16[ 16 ] = {0};
    for( uint i = 0U; i < N_TEST_TXS; i++ ) {
      put_acct( mini->runtime->accdb, root_fk, root_bank, &payers[ i ].pub, &fd_solana_system_program_id,
                10000000000UL, 0, NULL, 0UL );
      put_acct( mini->runtime->accdb, root_fk, root_bank, &receipts[ i ], &mvcc_prog_id,
                50000000UL, 0, zero16, sizeof(zero16) );
    }
    fd_hash_t bh = root_bank->f.poh;

    /* Run 1T Stock Reference at slot 11, capture exact state & 2,048B LtHash, then run 4T MVCC at the SAME slot 11! */
    fd_txn_p_t txns[ N_TEST_TXS ];
    for( uint i = 0U; i < N_TEST_TXS; i++ ) {
      uint  rbin = i % 64U;
      uint  wbin = (i + 32U) % 64U;
      ulong delt = 100UL + (ulong)i * 7UL;
      ulong rev  = 0UL;

      if( i == 2U ) { rbin = 7U;  wbin = 7U;  delt = 500UL; } /* writes Bin 7 */
      if( i == 3U ) { rbin = 7U;  wbin = 19U; delt = 11UL;  } /* RAW WRITE-SKEW: reads Bin 7, writes Bin 19! */
      if( i == 5U ) { rbin = 19U; wbin = 19U; delt = 33UL;  } /* WAW collision on Bin 19! */
      if( i == 6U ) { rbin = 25U; wbin = 26U; delt = 1UL; rev = 1UL; } /* Reverts reading clean Bin 25! */
      if( i == 9U ) { rbin = 7U;  wbin = 28U; delt = 9UL;   }
      if( i == 10U) { rbin = 7U;  wbin = 29U; delt = 5UL; rev = 400UL; } /* Reverts AFTER Bin 7 bumped >= 400! */

      uchar ix[ SLAB_IX_SZ ] = {0};
      memcpy( ix +  0, &rbin, 4UL );
      memcpy( ix +  4, &wbin, 4UL );
      memcpy( ix +  8, &delt, 8UL );
      memcpy( ix + 16, &rev,  8UL );

      fd_pubkey_t keys[ 4 ] = { payers[ i ].pub, slab_id, receipts[ i ], mvcc_prog_id };
      uchar       aidx[ 3 ] = { 0U, 1U, 2U };
      build_signed_legacy_txn( &txns[ i ], &payers[ i ], 1U, 4U, keys, &bh,
                               3U, 3U, aidx, ix, sizeof(ix), sha );
    }

    ulong ref_idx = fd_svm_mini_attach_child( mini, root_idx, 11UL );
    fd_bank_t * ref_bank = fd_svm_mini_bank( mini, ref_idx );
    fd_exec_wave_tx_summary_t ref_sums [ N_TEST_TXS ];
    fd_exec_wave_tx_summary_t wave_sums[ N_TEST_TXS ];
    test_spec_bindings( mini->runtime, ref_bank, txns );
    run_sequential_reference( mini->runtime, ref_bank, txns, N_TEST_TXS, ref_sums );

    uchar             ref_slab_copy[ 4096 ];
    fd_acc_t          ref_slab = fd_accdb_read_one( mini->runtime->accdb, ref_bank->accdb_fork_id, slab_id.uc );
    FD_TEST( ref_slab.data_len == 4096UL );
    memcpy( ref_slab_copy, ref_slab.data, 4096UL );
    fd_accdb_unread_one( mini->runtime->accdb, &ref_slab );
    ulong             ref_exec_fees = ref_bank->f.execution_fees;
    ulong             ref_failed    = ref_bank->f.failed_txn_count;
    ulong             ref_total_cu  = ref_bank->f.total_compute_units_used;
    fd_lthash_value_t ref_lthash    = ref_bank->f.lthash;
    fd_svm_mini_cancel_fork( mini, ref_idx );

    ulong wave_idx = fd_svm_mini_attach_child( mini, root_idx, 11UL );
    fd_bank_t * wave_bank = fd_svm_mini_bank( mini, wave_idx );

    fd_exec_conveyor_reset_stats();
    fd_exec_wave_pool_t * pool = fd_exec_wave_pool_create(
        (fd_accdb_shmem_t *)mini->accdb_shmem_mem, mini->accdb_fd,
        mini->progcache->join->shmem, bpf_shmem,
        mini->runtime->accdb, mini->runtime, 4U );
    FD_TEST( pool );

    fd_exec_wave_stats_t wstats;
    int all_ok = fd_exec_wave_execute_block( pool, wave_bank, txns, N_TEST_TXS, wave_sums, &wstats );
    FD_TEST( all_ok == 1 );

    fd_exec_conveyor_stats_t cstats;
    fd_exec_conveyor_get_stats( &cstats );
    {
      uint ok_cnt = 0U;
      for( uint i = 0U; i < N_TEST_TXS; i++ ) ok_cnt += (ref_sums[ i ].res == 0);
      FD_TEST( ok_cnt >= N_TEST_TXS - 2U ); /* all but the two planted reverts */
    }
    FD_TEST( cstats.conveyor_blocks == 1UL );
    FD_TEST( cstats.mvcc_batches > 0UL );
    FD_TEST( cstats.mvcc_parallel_merged_txns > 0UL );
    FD_TEST( cstats.mvcc_conflict_retries > 0UL );

    /* Verify 100% exact per-tx status/CU, 4,096 B slab bytes, fees, and 2048B LtHash! */
    for( uint i = 0U; i < N_TEST_TXS; i++ ) {
      FD_TEST( ref_sums[ i ].res         == wave_sums[ i ].res         );
      FD_TEST( ref_sums[ i ].custom_err  == wave_sums[ i ].custom_err  );
      FD_TEST( ref_sums[ i ].cu_used     == wave_sums[ i ].cu_used     );
      FD_TEST( ref_sums[ i ].committable == wave_sums[ i ].committable );
    }

    fd_acc_t wave_slab = fd_accdb_read_one( mini->runtime->accdb, wave_bank->accdb_fork_id, slab_id.uc );
    FD_TEST( wave_slab.data_len == 4096UL );
    FD_TEST( !memcmp( ref_slab_copy, wave_slab.data, 4096UL ) );
    fd_accdb_unread_one( mini->runtime->accdb, &wave_slab );

    FD_TEST( ref_exec_fees == wave_bank->f.execution_fees           );
    FD_TEST( ref_failed    == wave_bank->f.failed_txn_count         );
    FD_TEST( ref_total_cu  == wave_bank->f.total_compute_units_used );
    FD_TEST( !memcmp( &ref_lthash, &wave_bank->f.lthash, sizeof(fd_lthash_value_t) ) );

    fd_exec_wave_pool_destroy( pool );
  }

  /* ------------------------------------------------------------------------
     Test B: Speculative Failed-Slippage Revert Elision + Planted Price-Jump Recovery!
     ------------------------------------------------------------------------ */
  {
    fd_svm_mini_params_t params[ 1 ];
    fd_svm_mini_params_default( params );
    params->root_slot = 20UL;
    ulong root_idx = fd_svm_mini_reset( mini, params );
    fd_bank_t * root_bank = fd_svm_mini_bank( mini, root_idx );
    fd_accdb_fork_id_t root_fk = fd_svm_mini_fork_id( mini, root_idx );
    fd_features_enable_cleaned_up( &root_bank->f.features );

    deploy_v3_prog( mini->runtime->accdb, root_fk, root_bank, &pool_prog_id, pool_elf, pool_elf_sz, 1UL );

    uchar init_pool[ 256 ] = {0};
    ulong p0 = 100UL;
    memcpy( init_pool, &p0, 8UL );
    put_acct( mini->runtime->accdb, root_fk, root_bank, &pool_id, &pool_prog_id,
              500000000UL, 0, init_pool, sizeof(init_pool) );
    uchar zero16[ 16 ] = {0};
    for( uint i = 0U; i < N_TEST_TXS; i++ ) {
      put_acct( mini->runtime->accdb, root_fk, root_bank, &payers[ i ].pub, &fd_solana_system_program_id,
                10000000000UL, 0, NULL, 0UL );
      put_acct( mini->runtime->accdb, root_fk, root_bank, &receipts[ i ], &pool_prog_id,
                50000000UL, 0, zero16, sizeof(zero16) );
    }
    fd_hash_t bh = root_bank->f.poh;

    fd_txn_p_t txns[ N_TEST_TXS ];
    for( uint i = 0U; i < N_TEST_TXS; i++ ) {
      ulong min_price = 200UL; /* fails while price == 100 */
      ulong price_add = 10UL;

      if( i == 0U )  { min_price = 100UL; price_add = 0UL;   } /* succeeds, keeps price=100 */
      if( i == 13U ) { min_price = 100UL; price_add = 150UL; } /* succeeds! bumps price 100 -> 250 mid-wave! */
      /* Notice tx 14 & 15 have min_price = 200UL: against stale price=100 they speculatively
         revert, MUST be discarded after tx 13 mutates pool to 250, and MUST SUCCEED on re-run! */
      if( i >= 16U && i < 31U ) { min_price = 999UL; price_add = 5UL; } /* 15 more elided reverts! */
      if( i == 31U ) { min_price = 250UL; price_add = 25UL; } /* final succeeding swap! */

      uchar ix[ 16 ];
      memcpy( ix + 0, &min_price, 8UL );
      memcpy( ix + 8, &price_add, 8UL );

      fd_pubkey_t keys[ 4 ] = { payers[ i ].pub, pool_id, receipts[ i ], pool_prog_id };
      uchar       aidx[ 3 ] = { 0U, 1U, 2U };
      build_signed_legacy_txn( &txns[ i ], &payers[ i ], 1U, 4U, keys, &bh,
                               3U, 3U, aidx, ix, sizeof(ix), sha );
    }

    ulong ref_idx = fd_svm_mini_attach_child( mini, root_idx, 21UL );
    fd_bank_t * ref_bank = fd_svm_mini_bank( mini, ref_idx );
    fd_exec_wave_tx_summary_t ref_sums [ N_TEST_TXS ];
    fd_exec_wave_tx_summary_t wave_sums[ N_TEST_TXS ];
    run_sequential_reference( mini->runtime, ref_bank, txns, N_TEST_TXS, ref_sums );
    ulong             ref_exec_fees = ref_bank->f.execution_fees;
    ulong             ref_failed    = ref_bank->f.failed_txn_count;
    ulong             ref_total_cu  = ref_bank->f.total_compute_units_used;
    fd_lthash_value_t ref_lthash    = ref_bank->f.lthash;
    fd_svm_mini_cancel_fork( mini, ref_idx );

    ulong wave_idx = fd_svm_mini_attach_child( mini, root_idx, 21UL );
    fd_bank_t * wave_bank = fd_svm_mini_bank( mini, wave_idx );

    fd_exec_conveyor_reset_stats();
    fd_exec_wave_pool_t * pool = fd_exec_wave_pool_create(
        (fd_accdb_shmem_t *)mini->accdb_shmem_mem, mini->accdb_fd,
        mini->progcache->join->shmem, bpf_shmem,
        mini->runtime->accdb, mini->runtime, 4U );
    FD_TEST( pool );

    int all_ok = fd_exec_wave_execute_block( pool, wave_bank, txns, N_TEST_TXS, wave_sums, NULL );
    FD_TEST( all_ok == 1 );

    fd_exec_conveyor_stats_t cstats;
    fd_exec_conveyor_get_stats( &cstats );
    FD_TEST( cstats.spec_revert_batches > 0UL );
    FD_TEST( cstats.spec_revert_elided_txns >= 15UL );
    FD_TEST( cstats.spec_revert_rollbacks > 0UL );
    /* Crucial negative-test assertion: tx 14 & 15 MUST have succeeded after tx 13 bumped price! */
    FD_TEST( wave_sums[ 14 ].res == 0 && wave_sums[ 15 ].res == 0 );

    for( uint i = 0U; i < N_TEST_TXS; i++ ) {
      FD_TEST( ref_sums[ i ].res        == wave_sums[ i ].res        );
      FD_TEST( ref_sums[ i ].custom_err == wave_sums[ i ].custom_err );
      FD_TEST( ref_sums[ i ].cu_used    == wave_sums[ i ].cu_used    );
    }
    FD_TEST( ref_exec_fees == wave_bank->f.execution_fees           );
    FD_TEST( ref_failed    == wave_bank->f.failed_txn_count         );
    FD_TEST( ref_total_cu  == wave_bank->f.total_compute_units_used );
    FD_TEST( !memcmp( &ref_lthash, &wave_bank->f.lthash, sizeof(fd_lthash_value_t) ) );

    fd_exec_wave_pool_destroy( pool );
  }

  /* ------------------------------------------------------------------------
     Test C: Negative Spoofed-SPL-Token SHA-256 Guard Rejection + P1.1 Config Smoke
     ------------------------------------------------------------------------ */
  {
    FD_TEST( fd_vm_trjitt_init( NULL, "interp", 0U ) == 0 );
    fd_exec_conveyor_set_token_fastpath( 1 );
    FD_TEST( fd_exec_conveyor_get_token_fastpath() == 1 );
    fd_exec_conveyor_set_strict_vm_cpi( 1 );
    FD_TEST( fd_exec_conveyor_get_token_fastpath() == 0 );
    fd_exec_conveyor_set_strict_vm_cpi( 0 );
    FD_TEST( fd_exec_conveyor_get_token_fastpath() == 1 );

    fd_pubkey_t spl_tok_id;
    FD_TEST( fd_base58_decode_32( "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", spl_tok_id.uc ) != NULL );

    fd_svm_mini_params_t params[ 1 ];
    fd_svm_mini_params_default( params );
    params->root_slot = 30UL;
    ulong root_idx = fd_svm_mini_reset( mini, params );
    fd_bank_t * root_bank = fd_svm_mini_bank( mini, root_idx );
    fd_accdb_fork_id_t root_fk = fd_svm_mini_fork_id( mini, root_idx );
    fd_features_enable_cleaned_up( &root_bank->f.features );

    /* Deploy spoofed ELF at the REAL Tokenkeg... pubkey! */
    deploy_v3_prog( mini->runtime->accdb, root_fk, root_bank, &spl_tok_id, spoof_elf, spoof_elf_sz, 1UL );

    fd_pubkey_t src_id = receipts[ 0 ], dst_id = receipts[ 1 ], mint_fake = receipts[ 2 ];
    uchar tok165[ 165 ] = {0};
    memcpy( tok165 +  0, mint_fake.uc,    32UL );
    memcpy( tok165 + 32, payers[ 0 ].pub.uc, 32UL );
    ulong init_bal = 1000UL;
    memcpy( tok165 + 64, &init_bal, 8UL );
    tok165[ 108 ] = 1U;

    put_acct( mini->runtime->accdb, root_fk, root_bank, &payers[ 0 ].pub, &fd_solana_system_program_id,
              10000000000UL, 0, NULL, 0UL );
    put_acct( mini->runtime->accdb, root_fk, root_bank, &src_id, &spl_tok_id,
              50000000UL, 0, tok165, sizeof(tok165) );
    put_acct( mini->runtime->accdb, root_fk, root_bank, &dst_id, &spl_tok_id,
              50000000UL, 0, tok165, sizeof(tok165) );
    fd_hash_t bh = root_bank->f.poh;

    ulong child_idx = fd_svm_mini_attach_child( mini, root_idx, 31UL );
    fd_bank_t * child_bank = fd_svm_mini_bank( mini, child_idx );

    uchar ix_xfer[ 9 ] = { 3U, 100U, 0, 0, 0, 0, 0, 0, 0 }; /* SPL Transfer(100) */
    fd_pubkey_t keys[ 4 ] = { payers[ 0 ].pub, src_id, dst_id, spl_tok_id };
    uchar       aidx[ 3 ] = { 1U, 2U, 0U };
    fd_txn_p_t  tx[ 1 ];
    build_signed_legacy_txn( tx, &payers[ 0 ], 1U, 4U, keys, &bh,
                             3U, 3U, aidx, ix_xfer, sizeof(ix_xfer), sha );

    fd_exec_conveyor_reset_stats();
    fd_exec_wave_tx_summary_t sum[ 1 ];
    run_sequential_reference( mini->runtime, child_bank, tx, 1UL, sum );
    FD_TEST( sum[ 0 ].res == 0 );

    fd_exec_conveyor_stats_t cstats;
    fd_exec_conveyor_get_stats( &cstats );
    /* MUST have rejected fast-path via relocated rodata SHA-256 mismatch! */
    FD_TEST( cstats.token_fastpath_spl_hits  == 0UL );
    FD_TEST( cstats.token_fastpath_fallbacks == 1UL );

    fd_acc_t post_src = fd_accdb_read_one( mini->runtime->accdb, child_bank->accdb_fork_id, src_id.uc );
    ulong sentinel = 0UL;
    memcpy( &sentinel, post_src.data + 64UL, 8UL );
    FD_TEST( sentinel == 0x2AFEBEEFUL );
    fd_accdb_unread_one( mini->runtime->accdb, &post_src );

    /* Same-slot DelayVisibility (deploy_slot >= bank->f.slot) MUST also
       bypass any hoisted fast-path and fail with UNSUPPORTED_PROGRAM_ID! */
    ulong dv_idx = fd_svm_mini_attach_child( mini, root_idx, 32UL );
    fd_bank_t * dv_bank = fd_svm_mini_bank( mini, dv_idx );
    deploy_v3_prog( mini->runtime->accdb, dv_bank->accdb_fork_id, dv_bank, &spl_tok_id, spoof_elf, spoof_elf_sz, 32UL );
    fd_pubkey_t pd_id;
    uchar const * pd_seeds[ 1 ] = { spl_tok_id.uc };
    ulong pd_seed_sz = 32UL; uchar pd_bump = 0U; uint pd_cerr = 0U;
    FD_TEST( !fd_pubkey_find_program_address( &fd_solana_bpf_loader_upgradeable_program_id, 1UL, pd_seeds, &pd_seed_sz, &pd_id, &pd_bump, &pd_cerr ) );
    fd_pubkey_t dv_keys[ 5 ] = { payers[ 0 ].pub, src_id, dst_id, spl_tok_id, pd_id };
    fd_txn_p_t  dv_tx[ 1 ];
    build_signed_legacy_txn( dv_tx, &payers[ 0 ], 2U, 5U, dv_keys, &bh,
                             3U, 3U, aidx, ix_xfer, sizeof(ix_xfer), sha );
    fd_exec_conveyor_reset_stats();
    run_sequential_reference( mini->runtime, dv_bank, dv_tx, 1UL, sum );
    FD_TEST( sum[ 0 ].res != 0 || sum[ 0 ].exec_err == FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_PROGRAM_ID );
    fd_exec_conveyor_get_stats( &cstats );
    FD_TEST( cstats.token_fastpath_spl_hits == 0UL );

    fd_exec_conveyor_set_token_fastpath( 0 );
  }

  free( bpf_shmem );
  free( spoof_elf );
  free( pool_elf  );
  free( mvcc_elf  );
}

/* ============================================================================
 * Differential cases: constructed counterexamples and random blocks
 * ============================================================================ */

/* Each case runs one block twice from the same parent, sequentially and
   through fd_exec_wave_execute_block (4 workers, conveyor enabled), and
   requires the per-transaction results, the bank LtHash and counters,
   and the bytes of the hot account, of every receipt and of every
   private pool to be identical. */

#define DIFF_MAX_TXS (64U)

#define DK_SLAB    (0) /* slab contract on the shared 4096 byte slab */
#define DK_POOL    (1) /* pool contract on the shared 256 byte pool */
#define DK_PRIVATE (2) /* pool contract on this transaction's own pool: touches nothing shared */
#define DK_GROW    (3) /* slab contract: rbin instructions, each of which makes the shared slab delta bytes longer */

#define DIFF_GROW_IX_MAX (32U)

typedef struct {
  int   kind;
  uint  rbin, wbin;       /* DK_SLAB */
  ulong delta, rev, lam;
  uchar sysrd;
  ulong min_price, add;   /* DK_POOL, DK_PRIVATE */
} diff_spec_t;

typedef struct {
  fd_svm_mini_t * mini;
  fd_sha512_t *   sha;
  void *          bpf_shmem;
  uchar *         slab_elf; ulong slab_elf_sz;
  uchar *         pool_elf; ulong pool_elf_sz;
  fd_pubkey_t     slab_prog, pool_prog, slab, pool;
  test_kp_t       payers [ DIFF_MAX_TXS ];
  fd_pubkey_t     receipt[ DIFF_MAX_TXS ]; /* owned by the program the transaction calls */
  fd_pubkey_t     priv   [ DIFF_MAX_TXS ];
} diff_env_t;

/* data holds the first bytes of an account that has grown.  The rest is
   in the bank's LtHash, which is compared too. */
typedef struct {
  ulong lamports;
  ulong data_len;
  uchar data[ 4096 ];
} diff_img_t;

/* How long the last case left the slab */
static ulong diff_slab_len;

static void
diff_env_init( diff_env_t *    env,
               fd_svm_mini_t * mini,
               fd_sha512_t *   sha ) {
  memset( env, 0, sizeof(*env) );
  env->mini = mini;
  env->sha  = sha;
  env->slab_elf = build_mvcc_slab_contract        ( &env->slab_elf_sz );
  env->pool_elf = build_hot_pool_slippage_contract( &env->pool_elf_sz );
  env->bpf_shmem = aligned_alloc( fd_bpf_frames_shmem_align(), fd_bpf_frames_shmem_footprint( 48UL, 6UL, 2UL ) );
  FD_TEST( env->bpf_shmem );
  test_kp_t kp;
  make_kp( &kp, "diff-slab-prog", 0U, sha ); env->slab_prog = kp.pub;
  make_kp( &kp, "diff-pool-prog", 0U, sha ); env->pool_prog = kp.pub;
  make_kp( &kp, "diff-slab",      0U, sha ); env->slab      = kp.pub;
  make_kp( &kp, "diff-pool",      0U, sha ); env->pool      = kp.pub;
  for( uint i = 0U; i < DIFF_MAX_TXS; i++ ) {
    make_kp( &env->payers[ i ], "diff-payer", i, sha );
    make_kp( &kp, "diff-receipt", i, sha ); env->receipt[ i ] = kp.pub;
    make_kp( &kp, "diff-priv",    i, sha ); env->priv   [ i ] = kp.pub;
  }
}

static void
diff_snap( fd_accdb_t *        accdb,
           fd_bank_t const *   bank,
           fd_pubkey_t const * pk,
           diff_img_t *        out ) {
  memset( out, 0, sizeof(*out) );
  fd_acc_t ro = fd_accdb_read_one( accdb, bank->accdb_fork_id, pk->uc );
  out->lamports = ro.lamports;
  if( ro.lamports ) {
    out->data_len = ro.data_len;
    if( ro.data_len ) memcpy( out->data, ro.data, fd_ulong_min( ro.data_len, sizeof(out->data) ) );
  }
  fd_accdb_unread_one( accdb, &ro );
}

static ulong
diff_snap_all( diff_env_t *      env,
               fd_bank_t const * bank,
               uint              n,
               diff_img_t *      out ) {
  fd_accdb_t * accdb = env->mini->runtime->accdb;
  ulong cnt = 0UL;
  diff_snap( accdb, bank, &env->slab, &out[ cnt++ ] );
  diff_snap( accdb, bank, &env->pool, &out[ cnt++ ] );
  for( uint i = 0U; i < n; i++ ) {
    diff_snap( accdb, bank, &env->payers[ i ].pub, &out[ cnt++ ] );
    diff_snap( accdb, bank, &env->receipt[ i ],    &out[ cnt++ ] );
    diff_snap( accdb, bank, &env->priv   [ i ],    &out[ cnt++ ] );
  }
  return cnt;
}

static void
diff_run_case( diff_env_t *                env,
               ulong                       root_slot,
               diff_spec_t const *         specs,
               uint                        n,
               ulong                       pool_price0,
               fd_exec_wave_tx_summary_t * out_ref_sums,
               fd_exec_conveyor_stats_t *  out_stats ) {
  fd_svm_mini_t * mini = env->mini;
  FD_TEST( n <= DIFF_MAX_TXS );

  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  params->root_slot = root_slot;
  ulong              root_idx  = fd_svm_mini_reset( mini, params );
  fd_bank_t *        root_bank = fd_svm_mini_bank( mini, root_idx );
  fd_accdb_fork_id_t root_fk   = fd_svm_mini_fork_id( mini, root_idx );
  fd_accdb_t *       accdb     = mini->runtime->accdb;
  fd_features_enable_cleaned_up( &root_bank->f.features );

  deploy_v3_prog( accdb, root_fk, root_bank, &env->slab_prog, env->slab_elf, env->slab_elf_sz, 1UL );
  deploy_v3_prog( accdb, root_fk, root_bank, &env->pool_prog, env->pool_elf, env->pool_elf_sz, 1UL );

  uchar init_slab[ 4096 ];
  memset( init_slab, 0, sizeof(init_slab) );
  for( uint b = 0U; b < 64U; b++ ) {
    ulong v = 10UL + (ulong)b;
    memcpy( init_slab + (ulong)b * 64UL, &v, 8UL );
  }
  put_acct( accdb, root_fk, root_bank, &env->slab, &env->slab_prog, 5000000000UL, 0, init_slab, sizeof(init_slab) ); /* rent for any length here */
  uchar init_pool[ 256 ] = {0};
  memcpy( init_pool, &pool_price0, 8UL );
  put_acct( accdb, root_fk, root_bank, &env->pool, &env->pool_prog, 500000000UL, 0, init_pool, sizeof(init_pool) );

  uchar zero16[ 16 ] = {0};
  for( uint i = 0U; i < n; i++ ) {
    fd_pubkey_t const * owner = ( specs[ i ].kind == DK_SLAB || specs[ i ].kind == DK_GROW ) ? &env->slab_prog : &env->pool_prog;
    put_acct( accdb, root_fk, root_bank, &env->payers[ i ].pub, &fd_solana_system_program_id, 10000000000UL, 0, NULL, 0UL );
    put_acct( accdb, root_fk, root_bank, &env->receipt[ i ], owner, 50000000UL, 0, zero16, sizeof(zero16) );
    if( specs[ i ].kind == DK_PRIVATE ) {
      put_acct( accdb, root_fk, root_bank, &env->priv[ i ], &env->pool_prog, 500000000UL, 0, init_pool, sizeof(init_pool) );
    }
  }
  fd_hash_t bh = root_bank->f.poh;

  static fd_txn_p_t txns[ DIFF_MAX_TXS ];
  for( uint i = 0U; i < n; i++ ) {
    diff_spec_t const * sp = &specs[ i ];
    uchar aidx[ 3 ] = { 0U, 1U, 2U };
    if( sp->kind == DK_GROW ) {
      test_ix_t ixs[ DIFF_GROW_IX_MAX ];
      FD_TEST( sp->rbin && sp->rbin <= DIFF_GROW_IX_MAX );
      for( uint k = 0U; k < sp->rbin; k++ ) {
        ixs[ k ] = (test_ix_t){ .prog_idx = 3U, .acct_cnt = 3U, .acct_idxs = { 0U, 1U, 2U }, .data = (uchar const *)&sp->delta, .data_sz = 8U };
      }
      fd_pubkey_t keys[ 4 ] = { env->payers[ i ].pub, env->slab, env->receipt[ i ], env->slab_prog };
      build_signed_legacy_txn_multi( &txns[ i ], &env->payers[ i ], 1U, 4U, keys, &bh, ixs, sp->rbin, env->sha );
    } else if( sp->kind == DK_SLAB ) {
      uchar ix[ SLAB_IX_SZ ] = {0};
      memcpy( ix +  0, &sp->rbin,  4UL );
      memcpy( ix +  4, &sp->wbin,  4UL );
      memcpy( ix +  8, &sp->delta, 8UL );
      memcpy( ix + 16, &sp->rev,   8UL );
      memcpy( ix + 24, &sp->lam,   8UL );
      ix[ 32 ] = sp->sysrd;
      fd_pubkey_t keys[ 4 ] = { env->payers[ i ].pub, env->slab, env->receipt[ i ], env->slab_prog };
      build_signed_legacy_txn( &txns[ i ], &env->payers[ i ], 1U, 4U, keys, &bh, 3U, 3U, aidx, ix, sizeof(ix), env->sha );
    } else {
      uchar ix[ 16 ];
      memcpy( ix + 0, &sp->min_price, 8UL );
      memcpy( ix + 8, &sp->add,       8UL );
      fd_pubkey_t keys[ 4 ] = { env->payers[ i ].pub, sp->kind == DK_POOL ? env->pool : env->priv[ i ],
                                env->receipt[ i ], env->pool_prog };
      build_signed_legacy_txn( &txns[ i ], &env->payers[ i ], 1U, 4U, keys, &bh, 3U, 3U, aidx, ix, sizeof(ix), env->sha );
    }
  }

  static diff_img_t ref_img [ 2U + 3U*DIFF_MAX_TXS ];
  static diff_img_t wave_img[ 2U + 3U*DIFF_MAX_TXS ];
  fd_exec_wave_tx_summary_t ref_sums [ DIFF_MAX_TXS ];
  fd_exec_wave_tx_summary_t wave_sums[ DIFF_MAX_TXS ];

  ulong       ref_idx  = fd_svm_mini_attach_child( mini, root_idx, root_slot + 1UL );
  fd_bank_t * ref_bank = fd_svm_mini_bank( mini, ref_idx );
  run_sequential_reference( mini->runtime, ref_bank, txns, n, ref_sums );
  ulong             img_cnt       = diff_snap_all( env, ref_bank, n, ref_img );
  ulong             ref_exec_fees = ref_bank->f.execution_fees;
  ulong             ref_failed    = ref_bank->f.failed_txn_count;
  ulong             ref_total_cu  = ref_bank->f.total_compute_units_used;
  fd_lthash_value_t ref_lthash    = ref_bank->f.lthash;
  fd_svm_mini_cancel_fork( mini, ref_idx );

  ulong       wave_idx  = fd_svm_mini_attach_child( mini, root_idx, root_slot + 1UL );
  fd_bank_t * wave_bank = fd_svm_mini_bank( mini, wave_idx );

  fd_exec_conveyor_reset_stats();
  FD_TEST( fd_bpf_frames_shmem_new( env->bpf_shmem, 48UL, 6UL, 2UL ) );
  fd_exec_wave_pool_t * pool = fd_exec_wave_pool_create(
      (fd_accdb_shmem_t *)mini->accdb_shmem_mem, mini->accdb_fd,
      mini->progcache->join->shmem, env->bpf_shmem,
      mini->runtime->accdb, mini->runtime, 4U );
  FD_TEST( pool );
  FD_TEST( fd_exec_wave_execute_block( pool, wave_bank, txns, n, wave_sums, NULL ) == 1 );
  fd_exec_conveyor_get_stats( out_stats );

  for( uint i = 0U; i < n; i++ ) {
    if( FD_UNLIKELY( ref_sums[ i ].res        != wave_sums[ i ].res        ||
                     ref_sums[ i ].custom_err != wave_sums[ i ].custom_err ||
                     ref_sums[ i ].cu_used    != wave_sums[ i ].cu_used    ) ) {
      FD_LOG_ERR(( "slot %lu txn %u: sequential res %d custom %u cu %lu, conveyor res %d custom %u cu %lu",
                   root_slot, i, ref_sums[ i ].res, ref_sums[ i ].custom_err, ref_sums[ i ].cu_used,
                   wave_sums[ i ].res, wave_sums[ i ].custom_err, wave_sums[ i ].cu_used ));
    }
  }
  FD_TEST( diff_snap_all( env, wave_bank, n, wave_img ) == img_cnt );
  diff_slab_len = wave_img[ 0 ].data_len;
  for( ulong k = 0UL; k < img_cnt; k++ ) {
    if( FD_UNLIKELY( memcmp( &ref_img[ k ], &wave_img[ k ], sizeof(diff_img_t) ) ) ) {
      ulong off = 0UL;
      while( off < 4096UL && ref_img[ k ].data[ off ] == wave_img[ k ].data[ off ] ) off++;
      FD_LOG_ERR(( "slot %lu account image %lu differs (0 slab, 1 pool, then payer/receipt/private per txn): "
                   "sequential lamports %lu, conveyor lamports %lu, first differing data byte %lu",
                   root_slot, k, ref_img[ k ].lamports, wave_img[ k ].lamports, off ));
    }
  }
  FD_TEST( ref_exec_fees == wave_bank->f.execution_fees           );
  FD_TEST( ref_failed    == wave_bank->f.failed_txn_count         );
  FD_TEST( ref_total_cu  == wave_bank->f.total_compute_units_used );
  FD_TEST( !memcmp( &ref_lthash, &wave_bank->f.lthash, sizeof(fd_lthash_value_t) ) );

  fd_exec_wave_pool_destroy( pool );
  if( out_ref_sums ) memcpy( out_ref_sums, ref_sums, n * sizeof(fd_exec_wave_tx_summary_t) );
}

static diff_spec_t
slab_tx( uint rbin, uint wbin, ulong delta ) {
  diff_spec_t s; memset( &s, 0, sizeof(s) );
  s.kind = DK_SLAB; s.rbin = rbin; s.wbin = wbin; s.delta = delta;
  return s;
}

/* A batch member other than the head moves lamports out of the slab.
   Its whole private image must not replace what earlier members of the
   batch already merged: tx0's write to bin 3 has to survive tx1. */
static void
test_meta_write_keeps_earlier_merges( diff_env_t * env ) {
  diff_spec_t specs[ 16 ];
  for( uint i = 0U; i < 16U; i++ ) specs[ i ] = slab_tx( 40U + i, 40U + i, 5UL + i );
  specs[ 0 ] = slab_tx( 3U, 3U, 1000UL );
  specs[ 1 ] = slab_tx( 9U, 9U, 7UL );   specs[ 1 ].lam = 12345UL;
  specs[ 2 ] = slab_tx( 3U, 20U, 1UL );                               /* reads tx0's bin */
  specs[ 5 ] = slab_tx( 9U, 21U, 2UL );  specs[ 5 ].lam = 1UL;        /* reads tx1's bin */
  specs[ 6 ] = slab_tx( 22U, 22U, 3UL ); specs[ 6 ].rev = 1UL;        /* reverts */
  specs[ 9 ] = slab_tx( 23U, 23U, 3UL ); specs[ 9 ].lam = 77UL;
  fd_exec_conveyor_stats_t st;
  diff_run_case( env, 400UL, specs, 16U, 100UL, NULL, &st );
  FD_TEST( st.conveyor_blocks == 1UL && st.mvcc_batches > 0UL );
  FD_TEST( st.mvcc_conflict_retries >= 3UL ); /* tx1, tx5, tx9 */
}

/* The only read of the bin an earlier batch member wrote goes through a
   syscall, not through a load. */
static void
test_syscall_read_is_tracked( diff_env_t * env ) {
  diff_spec_t specs[ 16 ];
  for( uint i = 0U; i < 16U; i++ ) specs[ i ] = slab_tx( 40U + i, 40U + i, 5UL + i );
  specs[ 0 ] = slab_tx( 7U, 7U, 500UL );
  specs[ 1 ] = slab_tx( 7U, 19U, 11UL ); specs[ 1 ].sysrd = 1U;
  specs[ 2 ] = slab_tx( 30U, 31U, 1UL ); specs[ 2 ].sysrd = 1U;       /* disjoint: may merge */
  specs[ 3 ] = slab_tx( 7U, 28U, 9UL );  specs[ 3 ].sysrd = 1U; specs[ 3 ].rev = 400UL; /* reverts only on the new value */
  fd_exec_wave_tx_summary_t ref[ 16 ];
  fd_exec_conveyor_stats_t  st;
  diff_run_case( env, 500UL, specs, 16U, 100UL, ref, &st );
  FD_TEST( ref[ 3 ].res != 0 ); /* sequentially bin 7 is 531 >= 400 */
  FD_TEST( st.conveyor_blocks == 1UL && st.mvcc_batches > 0UL );
  FD_TEST( st.mvcc_conflict_retries >= 2UL ); /* tx1, tx3 */
}

/* Transactions that touch nothing shared ride in the conveyor's batches. */
static void
test_unrelated_txns_in_batches( diff_env_t * env ) {
  diff_spec_t specs[ 32 ];
  for( uint i = 0U; i < 32U; i++ ) specs[ i ] = slab_tx( i, 32U + i, 5UL + i );
  for( uint i = 3U; i < 32U; i += 9U ) {
    memset( &specs[ i ], 0, sizeof(specs[ i ]) );
    specs[ i ].kind = DK_PRIVATE; specs[ i ].min_price = (i & 1U) ? 100UL : 200UL; specs[ i ].add = i;
  }
  fd_exec_conveyor_stats_t st;
  diff_run_case( env, 600UL, specs, 32U, 100UL, NULL, &st );
  FD_TEST( st.conveyor_blocks == 1UL && st.mvcc_parallel_merged_txns > 0UL );
}

static diff_spec_t
grow_tx( uint ix_cnt ) {
  diff_spec_t s; memset( &s, 0, sizeof(s) );
  s.kind = DK_GROW; s.rbin = ix_cnt; s.delta = 10240UL;
  return s;
}

/* A batch member other than the head makes the slab longer.  It is run
   again, alone, and so is every member after it.  What those leave is
   not to be folded into the image of the batch, which has the length
   the slab had before: tx 2 writes a bin of the longer slab with tx 3
   still to come. */
static void
test_slab_grows_in_a_batch( diff_env_t * env ) {
  diff_spec_t specs[ 8 ];
  fd_exec_wave_tx_summary_t ref[ 8 ];
  fd_exec_conveyor_stats_t  st;

  for( uint i = 0U; i < 8U; i++ ) specs[ i ] = slab_tx( 40U + i, 40U + i, 5UL + i );
  specs[ 1 ] = grow_tx( 1U );
  diff_run_case( env, 700UL, specs, 8U, 100UL, ref, &st );
  for( uint i = 0U; i < 8U; i++ ) FD_TEST( !ref[ i ].res );
  FD_TEST( diff_slab_len == 4096UL + 10240UL );
  FD_TEST( st.conveyor_blocks == 1UL && st.mvcc_conflict_retries >= 3UL ); /* tx1 and the rest of its batch */

  /* Longer than a slab may be to have its lines merged: more words than
     the line sets have */
  specs[ 1 ] = grow_tx( 26U );
  diff_run_case( env, 710UL, specs, 8U, 100UL, ref, &st );
  for( uint i = 0U; i < 8U; i++ ) FD_TEST( !ref[ i ].res );
  FD_TEST( diff_slab_len == 4096UL + 26UL*10240UL );
  FD_TEST( 4096UL + 26UL*10240UL > FD_SUBACCT_MVCC_MAX_SLAB_BYTES );
  FD_TEST( st.conveyor_blocks == 1UL && st.mvcc_conflict_retries >= 3UL );
}

/* One transaction makes the slab longer than any length a batch starts
   from, in as many instructions as it takes.  The member that does it
   writes its own copy of the slab, in place. */
static void
test_slab_outgrows_the_batch( diff_env_t * env ) {
  diff_spec_t specs[ 8 ];
  fd_exec_wave_tx_summary_t ref[ 8 ];
  fd_exec_conveyor_stats_t  st;
  for( uint i = 0U; i < 8U; i++ ) specs[ i ] = slab_tx( 40U + i, 40U + i, 5UL + i );
  specs[ 7 ] = grow_tx( 30U );
  diff_run_case( env, 720UL, specs, 8U, 100UL, ref, &st );
  for( uint i = 0U; i < 8U; i++ ) FD_TEST( !ref[ i ].res );
  FD_TEST( diff_slab_len == 4096UL + 30UL*10240UL );
  FD_TEST( st.conveyor_blocks == 1UL && st.mvcc_batches >= 2UL );
}

/* Stamp( bin ) on [ slab, receipt ]: adds the clock's slot, asked for by
   system call, to a line of the slab, and leaves it in the receipt. */
static uchar *
build_clock_contract( ulong * out_sz ) {
  mini_sbpf_asm_t a;
  memset( &a, 0, sizeof(a) );
  uint const receipt_hdr = 8U + 88U + 4096U + 10240U + 8U;
  uint const ix          = receipt_hdr + 88U + 16U + 10240U + 8U;
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 1, 10, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, (uint)-40 );
  masm_emit_sol_get_clock( &a );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 2, 10, -40, 0 );                 /* r2 = slot */
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 3, 6, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 3, 0, 0, receipt_hdr + 88U );
  masm_emit( &a, FD_SBPF_OP_STXDW, 3, 2, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 3, 0, 0, ix + 8U - receipt_hdr - 88U );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 4, 3, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LSH64_IMM, 4, 0, 0, 6U );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 4, 6, 0, 0 );                /* r4 + 96 = line */
  masm_emit( &a, FD_SBPF_OP_LDXDW, 5, 4, 96, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 5, 2, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 4, 5, 96, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );
  return build_test_sbpf_elf( &a, out_sz );
}

/* The original pairwise rule, independent of table probes and tags. */
static int
batch_admit_ref( fd_exec_wave_txn_t const * const * prior,
                 uint                               cnt,
                 fd_exec_wave_txn_t const *         cand,
                 fd_pubkey_t const *                hot ) {
  if( cand->is_barrier || !cand->acct_cnt || fd_pubkey_eq( &cand->keys[ 0 ], hot ) ) return 0;
  for( uint i=0U; i<cnt; i++ ) {
    fd_exec_wave_txn_t const * m = prior[ i ];
    for( ushort j=0U; j<cand->acct_cnt; j++ ) {
      if( fd_pubkey_eq( &cand->keys[ j ], hot ) ) continue;
      for( ushort k=0U; k<m->acct_cnt; k++ )
        if( (!j || !k || cand->is_writable[ j ] || m->is_writable[ k ]) &&
            fd_pubkey_eq( &cand->keys[ j ], &m->keys[ k ] ) ) return 0;
    }
  }
  return 1;
}

static void
test_batch_admission( void ) {
  static fd_conveyor_batch_t batch;
  static fd_exec_wave_txn_t  meta[ FD_CONVEYOR_MAX_WORKERS ];
  fd_exec_wave_txn_t const * prior[ FD_CONVEYOR_MAX_WORKERS ];
  fd_pubkey_t hot = {0};
  fd_rng_t _rng[ 1 ];
  fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 68U, 0UL ) );
  for( uint r=0U; r<2048U; r++ ) {
    if( r==1U ) batch.gen = UINT_MAX; /* old generation 1 must disappear */
    fd_conveyor_batch_begin( &batch );
    uint cnt = 0U;
    for( uint i=0U; i<FD_CONVEYOR_MAX_WORKERS; i++ ) {
      fd_exec_wave_txn_t * m = &meta[ i ];
      /* First two rounds fill the table to maximum load with keys
         differing only in the last word.  Others mix shared readers,
         writers, fee payers, repeated keys and exclusions. */
      m->is_barrier = (uchar)( r>=2U && !fd_rng_uint_roll( rng, 32U ) );
      m->acct_cnt   = (ushort)( r<2U ? FD_TXN_ACCT_ADDR_MAX : fd_rng_uint_roll( rng, 17U ) );
      for( ushort j=0U; j<m->acct_cnt; j++ ) {
        uint  group = r==1U ? FD_CONVEYOR_MAX_WORKERS-1U-i : i;
        ulong id    = 1UL+group*FD_TXN_ACCT_ADDR_MAX+j;
        if( r>=2U ) {
          uint choice = fd_rng_uint_roll( rng, 8U );
          if( choice==0U ) id = 0UL; /* hot */
          else if( choice<4U ) id = 1UL+fd_rng_ulong_roll( rng, 32UL );
        }
        m->keys[ j ].ul[ 3 ] = id;
        m->is_writable[ j ] = (uchar)fd_rng_uint_roll( rng, 2U );
      }
      int want = batch_admit_ref( prior, cnt, m, &hot );
      FD_TEST( fd_conveyor_batch_admit( &batch, m, &hot )==want );
      /* Keep trying after rejection to detect leaked entries. */
      if( want ) prior[ cnt++ ] = m;
      FD_TEST( batch.cnt==cnt );
    }
  }
  fd_rng_delete( fd_rng_leave( rng ) );
}

/* One pool executes blocks of banks that carry the same sequence number,
   as happens after fd_banks_clear, with another clock each.  Whatever a
   worker remembers of the sysvars must not outlast the block. */
static void
test_sysvars_do_not_outlast_the_block( diff_env_t * env ) {
  fd_svm_mini_t * mini = env->mini;
  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  params->root_slot = 700UL;
  ulong              root_idx  = fd_svm_mini_reset( mini, params );
  fd_bank_t *        root_bank = fd_svm_mini_bank( mini, root_idx );
  fd_accdb_fork_id_t root_fk   = fd_svm_mini_fork_id( mini, root_idx );
  fd_accdb_t *       accdb     = mini->runtime->accdb;
  fd_features_enable_cleaned_up( &root_bank->f.features );

  ulong   elf_sz;
  uchar * elf = build_clock_contract( &elf_sz );
  deploy_v3_prog( accdb, root_fk, root_bank, &env->slab_prog, elf, elf_sz, 1UL );
  free( elf );
  uchar zero[ 4096 ] = {0};
  put_acct( accdb, root_fk, root_bank, &env->slab, &env->slab_prog, 500000000UL, 0, zero, sizeof(zero) );
  uint const n  = 32U;
  fd_hash_t  bh = root_bank->f.poh;
  static fd_txn_p_t txns[ DIFF_MAX_TXS ];
  for( uint i = 0U; i < n; i++ ) {
    put_acct( accdb, root_fk, root_bank, &env->payers[ i ].pub, &fd_solana_system_program_id, 10000000000UL, 0, NULL, 0UL );
    put_acct( accdb, root_fk, root_bank, &env->receipt[ i ], &env->slab_prog, 50000000UL, 0, zero, 16UL );
    ulong       bin       = i;
    uchar       aidx[ 2 ] = { 1U, 2U };
    fd_pubkey_t keys[ 4 ] = { env->payers[ i ].pub, env->slab, env->receipt[ i ], env->slab_prog };
    build_signed_legacy_txn( &txns[ i ], &env->payers[ i ], 1U, 4U, keys, &bh, 3U, 2U, aidx, (uchar const *)&bin, 8U, env->sha );
  }

  FD_TEST( fd_bpf_frames_shmem_new( env->bpf_shmem, 48UL, 6UL, 2UL ) );
  fd_exec_wave_pool_t * pool = fd_exec_wave_pool_create(
      (fd_accdb_shmem_t *)mini->accdb_shmem_mem, mini->accdb_fd,
      mini->progcache->join->shmem, env->bpf_shmem,
      mini->runtime->accdb, mini->runtime, 4U );
  FD_TEST( pool );

  ulong seq = 0UL;
  for( ulong r = 0UL; r < 3UL; r++ ) {
    ulong       idx  = fd_svm_mini_attach_child( mini, root_idx, 701UL );
    fd_bank_t * bank = fd_svm_mini_bank( mini, idx );
    if( !r ) seq = bank->bank_seq;
    bank->bank_seq = seq;
    ulong stamp = 5000UL + 1000UL*r;
    fd_sol_sysvar_clock_t clock[ 1 ];
    FD_TEST( fd_sysvar_clock_read( accdb, bank->accdb_fork_id, clock ) );
    clock->slot = stamp;
    fd_sysvar_account_update( bank, accdb, NULL, &fd_sysvar_clock_id, clock, sizeof(fd_sol_sysvar_clock_t) );

    fd_exec_conveyor_stats_t  st;
    fd_exec_wave_tx_summary_t sums[ DIFF_MAX_TXS ];
    ulong switches[ 4 ];
    for( uint w=0U; w<4U; w++ ) switches[ w ] = fd_exec_wave_pool_worker_runtime( pool, w )->metrics.bank_switch_cnt;
    fd_exec_conveyor_reset_stats();
    FD_TEST( fd_exec_wave_execute_block( pool, bank, txns, n, sums, NULL ) == 1 );
    /* All four workers participate.  Worker zero also refreshed the
       clock once before admission to resolve the block's DAG. */
    for( uint w=0U; w<4U; w++ ) {
      ulong delta = fd_exec_wave_pool_worker_runtime( pool, w )->metrics.bank_switch_cnt - switches[ w ];
      FD_TEST( delta==1UL+(ulong)(w==0U) );
    }
    fd_exec_conveyor_get_stats( &st );
    FD_TEST( st.conveyor_blocks == 1UL && st.mvcc_batches > 0UL );
    static diff_img_t img;
    for( uint i = 0U; i < n; i++ ) {
      FD_TEST( !sums[ i ].res );
      diff_snap( accdb, bank, &env->receipt[ i ], &img );
      ulong got = FD_LOAD( ulong, img.data );
      if( FD_UNLIKELY( got != stamp ) ) FD_LOG_ERR(( "block %lu transaction %u saw the clock of slot %lu, not %lu", r, i, got, stamp ));
      diff_snap( accdb, bank, &env->slab, &img );
      FD_TEST( FD_LOAD( ulong, img.data + 64UL*i ) == stamp );
    }
    fd_svm_mini_cancel_fork( mini, idx );
  }
  fd_exec_wave_pool_destroy( pool );
}

static void
test_random_blocks( diff_env_t * env,
                    ulong        seed_cnt ) {
  ulong mvcc_merged = 0UL, mvcc_retry = 0UL, spec_elided = 0UL, spec_rollback = 0UL, blocks = 0UL;
  for( ulong seed = 1UL; seed <= seed_cnt; seed++ ) {
    fd_rng_t _rng[ 1 ];
    fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, (uint)(seed + 77UL), 0UL ) );
    uint const n        = 24U + fd_rng_uint_roll( rng, 33U );
    int  const slab_blk = (int)(seed & 1UL);
    uint const bins     = 4U + fd_rng_uint_roll( rng, 60U ); /* few bins: dense conflicts; many: sparse */
    diff_spec_t specs[ DIFF_MAX_TXS ];
    for( uint i = 0U; i < n; i++ ) {
      diff_spec_t * sp = &specs[ i ];
      memset( sp, 0, sizeof(*sp) );
      uint r = fd_rng_uint_roll( rng, 100U );
      if( r < 5U ) {
        sp->kind = DK_PRIVATE; sp->min_price = fd_rng_uint_roll( rng, 2U ) ? 100UL : 150UL; sp->add = fd_rng_uint_roll( rng, 50U );
      } else if( slab_blk ) {
        sp->kind  = DK_SLAB;
        sp->rbin  = fd_rng_uint_roll( rng, bins );
        sp->wbin  = fd_rng_uint_roll( rng, bins );
        sp->delta = 1UL + fd_rng_uint_roll( rng, 1000U );
        sp->sysrd = (uchar)(fd_rng_uint_roll( rng, 4U ) == 0U);
        if( fd_rng_uint_roll( rng, 5U ) == 0U ) sp->rev = 20UL + fd_rng_uint_roll( rng, 3000U );
        if( fd_rng_uint_roll( rng, 12U ) == 0U ) sp->lam = 1UL + fd_rng_uint_roll( rng, 5000U );
      } else {
        sp->kind      = DK_POOL;
        sp->min_price = 60UL + fd_rng_uint_roll( rng, 400U );
        sp->add       = fd_rng_uint_roll( rng, 3U ) ? fd_rng_uint_roll( rng, 40U ) : 0UL;
      }
    }
    fd_exec_conveyor_stats_t st;
    diff_run_case( env, 2000UL + 10UL*seed, specs, n, 100UL, NULL, &st );
    blocks        += st.conveyor_blocks;
    mvcc_merged   += st.mvcc_parallel_merged_txns;
    mvcc_retry    += st.mvcc_conflict_retries;
    spec_elided   += st.spec_revert_elided_txns;
    spec_rollback += st.spec_revert_rollbacks;
    fd_rng_delete( fd_rng_leave( rng ) );
  }
  FD_LOG_NOTICE(( "random: %lu of %lu blocks through the conveyor; MVCC merged %lu, retried %lu; "
                  "speculative reverts elided %lu, rolled back %lu",
                  blocks, seed_cnt, mvcc_merged, mvcc_retry, spec_elided, spec_rollback ));
  FD_TEST( blocks*4UL >= seed_cnt*3UL ); /* the rest fell under the hot-share gate */
  FD_TEST( mvcc_merged > 0UL && mvcc_retry > 0UL && spec_elided > 0UL && spec_rollback > 0UL );
}

/* Program images are hashed once however their records are placed.  The
   records here have the dimensions of the canonical programs but not
   their contents; that answer is remembered like the other. */

static ulong
prog_hash_cnt( void ) {
  fd_exec_conveyor_stats_t stats;
  fd_exec_conveyor_get_stats( &stats );
  return stats.token_fastpath_prog_hashes;
}

static void
prog_rec_init( fd_progcache_rec_t * rec,
               int                  kind,
               ulong                data_gaddr,
               ulong                xid ) {
  int spl = kind==FD_EXEC_TOKEN_KIND_SPL;
  memset( rec, 0, sizeof(fd_progcache_rec_t) );
  rec->pair.xid   = xid;
  rec->data_gaddr = data_gaddr;
  rec->entry_pc   = spl ?    225U :  39404U;
  rec->text_cnt   = spl ?  12826U :  66455U;
  rec->rodata_sz  = spl ? 105744U : 576816U;
}

static void
test_prog_memo( void ) {
  ulong const image_max = 576816UL;
  ulong const slack     = 1UL<<16;
  uchar * mem = aligned_alloc( 4096UL, fd_ulong_align_up( 4096UL+image_max+slack, 4096UL ) );
  FD_TEST( mem );
  for( ulong i=0UL; i<4096UL+image_max+slack; i++ ) mem[ i ] = (uchar)( i*31UL+(i>>9) );
  fd_wksp_t * wksp = (fd_wksp_t *)mem; /* data_gaddr is relative to it */

  static fd_progcache_rec_t rec[ 8 ];
  static int const          kinds[ 8 ] = {
    FD_EXEC_TOKEN_KIND_SPL, FD_EXEC_TOKEN_KIND_TOKEN2022, FD_EXEC_TOKEN_KIND_SPL, FD_EXEC_TOKEN_KIND_TOKEN2022,
    FD_EXEC_TOKEN_KIND_SPL, FD_EXEC_TOKEN_KIND_TOKEN2022, FD_EXEC_TOKEN_KIND_SPL, FD_EXEC_TOKEN_KIND_TOKEN2022
  };

  /* Both programs with address, data and fork chosen so that they xor
     to the same value */
  prog_rec_init( rec+0, kinds[ 0 ], 4096UL, 7UL );
  prog_rec_init( rec+1, kinds[ 1 ], 8192UL, 0UL );
  rec[ 1 ].pair.xid = ((ulong)(rec+0)>>6) ^ rec[ 0 ].data_gaddr ^ rec[ 0 ].pair.xid ^ ((ulong)(rec+1)>>6) ^ rec[ 1 ].data_gaddr;
  ulong h0 = prog_hash_cnt();
  for( ulong i=0UL; i<10000UL; i++ ) FD_TEST( fd_exec_conveyor_prog_kind( wksp, rec+(i&1UL), kinds[ i&1UL ] )<0 );
  FD_TEST( prog_hash_cnt()-h0==2UL );

  /* Four records of the two programs that all go to one set */
  for( ulong j=0UL; j<8UL; j++ ) {
    prog_rec_init( rec+j, kinds[ j ], 4096UL+64UL*j, 1000UL );
    while( fd_exec_conveyor_prog_memo_set( rec+j, kinds[ j ] )!=5UL ) rec[ j ].pair.xid++;
  }
  h0 = prog_hash_cnt();
  for( ulong i=0UL; i<10000UL; i++ ) FD_TEST( fd_exec_conveyor_prog_kind( wksp, rec+(i&3UL), kinds[ i&3UL ] )<0 );
  FD_TEST( prog_hash_cnt()-h0==4UL );

  /* Records that come and go do not push out the two in use */
  h0 = prog_hash_cnt();
  for( ulong i=0UL; i<60UL; i++ ) {
    FD_TEST( fd_exec_conveyor_prog_kind( wksp, rec+0, kinds[ 0 ] )<0 );
    FD_TEST( fd_exec_conveyor_prog_kind( wksp, rec+1, kinds[ 1 ] )<0 );
    FD_TEST( fd_exec_conveyor_prog_kind( wksp, rec+2UL+i%6UL, kinds[ 2UL+i%6UL ] )<0 );
  }
  ulong churn = prog_hash_cnt()-h0;
  FD_TEST( churn>=56UL && churn<=60UL ); /* only the ones that come and go; two were there at the start */

  /* An answer is not reused for a record that changed */
  FD_TEST( fd_exec_conveyor_prog_kind( wksp, rec+0, kinds[ 0 ] )<0 );
  h0 = prog_hash_cnt();
  rec[ 0 ].deploy_slot++;            FD_TEST( fd_exec_conveyor_prog_kind( wksp, rec+0, kinds[ 0 ] )<0 ); FD_TEST( prog_hash_cnt()-h0==1UL );
  rec[ 0 ].feature_slot++;           FD_TEST( fd_exec_conveyor_prog_kind( wksp, rec+0, kinds[ 0 ] )<0 ); FD_TEST( prog_hash_cnt()-h0==2UL );
  mem[ rec[ 0 ].data_gaddr ] ^= 1U;  FD_TEST( fd_exec_conveyor_prog_kind( wksp, rec+0, kinds[ 0 ] )<0 ); FD_TEST( prog_hash_cnt()-h0==3UL );
  /* and none is needed for one that cannot be the program asked for */
  FD_TEST( fd_exec_conveyor_prog_kind( wksp, rec+0, kinds[ 1 ] )<0 ); FD_TEST( prog_hash_cnt()-h0==3UL );
  free( mem );
}

int
main( int     argc,
      char ** argv ) {
  struct rlimit rl;
  if( getrlimit( RLIMIT_NOFILE, &rl ) == 0 && rl.rlim_cur < 262144UL ) {
    rl.rlim_cur = rl.rlim_max < 262144UL ? rl.rlim_max : 262144UL;
    (void)setrlimit( RLIMIT_NOFILE, &rl );
  }

  fd_svm_mini_limits_t limits[ 1 ];
  fd_svm_mini_limits_default( limits );
  limits->accdb_joiner_cnt = 6UL;
  limits->max_accounts     = 2048UL;
  limits->max_txn_per_slot = 256UL;

  fd_svm_mini_t * mini = fd_svm_test_boot( &argc, &argv, limits );

  FD_LOG_NOTICE(( "Running fd_subacct_mvcc 64B cache-line unit & negative tests..." ));
  test_subacct_mvcc_unit_and_negative();

  FD_LOG_NOTICE(( "program images are hashed once" ));
  test_prog_memo();

  FD_LOG_NOTICE(( "Running end-to-end conveyor, speculative revert, MVCC & SHA-256 guard tests..." ));
  test_end_to_end_runtime( mini );

  ulong seed_cnt = fd_env_strip_cmdline_ulong( &argc, &argv, "--seeds", NULL, 32UL );
  fd_sha512_t _sha[ 1 ];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );
  static diff_env_t env[ 1 ];
  diff_env_init( env, mini, sha );
  FD_LOG_NOTICE(( "a lamport-moving batch member must not erase earlier merges" ));
  test_meta_write_keeps_earlier_merges( env );
  FD_LOG_NOTICE(( "a read through a syscall is a read" ));
  test_syscall_read_is_tracked( env );
  FD_LOG_NOTICE(( "unrelated transactions inside conveyor batches" ));
  test_unrelated_txns_in_batches( env );
  FD_LOG_NOTICE(( "the slab grows in the middle of a batch" ));
  test_slab_grows_in_a_batch( env );
  FD_LOG_NOTICE(( "the slab grows past every limit in one transaction" ));
  test_slab_outgrows_the_batch( env );
  FD_LOG_NOTICE(( "batch admission agrees with pairwise conflicts" ));
  test_batch_admission();
  FD_LOG_NOTICE(( "another block, another clock" ));
  test_sysvars_do_not_outlast_the_block( env );
  FD_LOG_NOTICE(( "random blocks" ));
  test_random_blocks( env, seed_cnt );
  free( env->bpf_shmem ); free( env->slab_elf ); free( env->pool_elf );

  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( mini );
  return 0;
}
