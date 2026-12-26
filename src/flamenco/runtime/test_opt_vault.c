#define _GNU_SOURCE
#include "fd_exec_opt_vault.h"
#include "fd_exec_conveyor.h"
#include "../features/fd_features.h"
#include "../progcache/fd_progcache_admin.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/lthash/fd_lthash.h"

#include "test_exec_spec_util.h"

#include <sys/resource.h>

/* test_opt_vault checks the shared-vault engine against the sequential
   executor.  Every end-to-end case runs the same block twice from the
   same parent, once sequentially and once through
   fd_exec_wave_execute_block with the engine enabled, and requires the
   per-transaction results, the bank LtHash, the fee and failure
   counters and the final bytes of every account the block could touch
   to be identical.  The engine counters are asserted only to show that
   the case went through the path it was written for. */

/* ============================================================================
 * Test programs
 * ============================================================================ */

/* Emits code that advances r6 from an account header to the next one
   (or, after the last account, to the instruction data length word),
   given the account's data length in the register dlen_reg. */
static void
masm_next_acct( mini_sbpf_asm_t * a,
                uchar             dlen_reg ) {
  masm_emit( a, FD_SBPF_OP_ADD64_IMM, dlen_reg, 0, 0, 7U );
  masm_emit( a, FD_SBPF_OP_AND64_IMM, dlen_reg, 0, 0, (uint)-8 );
  masm_emit( a, FD_SBPF_OP_ADD64_IMM, dlen_reg, 0, 0, 10336U ); /* 88 header + 10240 realloc + 8 rent epoch */
  masm_emit( a, FD_SBPF_OP_ADD64_REG, 6, dlen_reg, 0, 0 );
}

/* Stand-in token program, deployed at the SPL Token and the Token-2022
   addresses.
   Accounts: [0] source, [1] destination, [2] authority.
   Data: u8 tag (3), u64 amount [, u64 fee, u64 withheld_off ].
     if( source.amount < amount ) return Custom(1);
     source.amount -= amount; destination.amount += amount - fee;
     if( withheld_off ) destination.data[ withheld_off .. +8 ) += fee;
   (amount lives at byte 64 of the account data, as in SPL Token; the
   long form is a transfer of a mint with a transfer fee into an
   account with a TransferFeeAmount extension.) */
static uchar *
build_token_standin( ulong * out_sz ) {
  mini_sbpf_asm_t a;
  memset( &a, 0, sizeof(a) );

  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 6, 0, 0, 8U );   /* r6 = source header */
  masm_emit( &a, FD_SBPF_OP_LDXDW,     2, 6, 80, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 7, 6, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 7, 0, 0, 88U );  /* r7 = source data */
  masm_next_acct( &a, 2 );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     3, 6, 80, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 8, 6, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 88U );  /* r8 = destination data */
  masm_next_acct( &a, 3 );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     4, 6, 80, 0 );
  masm_next_acct( &a, 4 );                              /* r6 = &instr_data_len */

  masm_emit( &a, FD_SBPF_OP_LDXDW,     2, 6, 9, 0 );    /* amount (data + 1) */
  masm_emit( &a, FD_SBPF_OP_LDXDW,     3, 7, 64, 0 );   /* source.amount */
  uint ok = masm_emit( &a, FD_SBPF_OP_JGE_REG, 3, 2, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 1U );
  masm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );
  masm_patch_jmp( &a, ok, (uint)a.insn_cnt );
  masm_emit( &a, FD_SBPF_OP_SUB64_REG, 3, 2, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW,     7, 3, 64, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     4, 8, 64, 0 );   /* destination.amount */
  masm_emit( &a, FD_SBPF_OP_LDXDW,     5, 6, 0, 0 );    /* instruction data length */
  uint shortf = masm_emit( &a, FD_SBPF_OP_JLT_IMM, 5, 0, 0, 25U );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     9, 6, 17, 0 );   /* fee */
  masm_emit( &a, FD_SBPF_OP_LDXDW,     0, 6, 25, 0 );   /* withheld_off */
  masm_emit( &a, FD_SBPF_OP_SUB64_REG, 2, 9, 0, 0 );
  uint nofee = masm_emit( &a, FD_SBPF_OP_JEQ_IMM, 0, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 0, 8, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     3, 0, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 3, 9, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW,     0, 3, 0, 0 );
  masm_patch_jmp( &a, shortf, (uint)a.insn_cnt );
  masm_patch_jmp( &a, nofee,  (uint)a.insn_cnt );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 4, 2, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW,     8, 4, 64, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );

  return build_test_sbpf_elf( &a, out_sz );
}

/* Balance reader: an ordinary program that looks at a balance.
   Accounts: [0] watched account, [1] receipt (16 bytes, owned by it).
   Data: u64 threshold, u8 mode, u64 off.
     v = mode ? watched.lamports : watched.data[off..off+8);
     if( v < threshold ) return Custom(0x33);
     receipt.data[0..8) = v; */
static uchar *
build_balance_reader( ulong * out_sz ) {
  mini_sbpf_asm_t a;
  memset( &a, 0, sizeof(a) );

  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 6, 0, 0, 8U );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 7, 6, 0, 0 );    /* r7 = watched header */
  masm_emit( &a, FD_SBPF_OP_LDXDW,     2, 6, 80, 0 );
  masm_next_acct( &a, 2 );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     3, 6, 80, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 8, 6, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 88U );  /* r8 = receipt data */
  masm_next_acct( &a, 3 );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     2, 6, 8,  0 );   /* threshold */
  masm_emit( &a, FD_SBPF_OP_LDXB,      5, 6, 16, 0 );   /* mode */
  uint lamp = masm_emit( &a, FD_SBPF_OP_JNE_IMM, 5, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     4, 6, 17, 0 );   /* off */
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 4, 7, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     9, 4, 88, 0 );
  uint join = masm_emit( &a, FD_SBPF_OP_JA, 0, 0, 0, 0U );
  masm_patch_jmp( &a, lamp, (uint)a.insn_cnt );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     9, 7, 72, 0 );
  masm_patch_jmp( &a, join, (uint)a.insn_cnt );
  uint ok = masm_emit( &a, FD_SBPF_OP_JGE_REG, 9, 2, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0x33U );
  masm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );
  masm_patch_jmp( &a, ok, (uint)a.insn_cnt );
  masm_emit( &a, FD_SBPF_OP_STXDW,     8, 9, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );

  return build_test_sbpf_elf( &a, out_sz );
}

/* Fee forwarder: a program that is handed a fee recipient only to pass
   it on, as a venue does with its protocol fee account.
   Accounts: [0] payer (signer), [1] recipient, [2] System program.
   Data: u64 amount, u8 mode, u64 k.
     mode 1: read recipient.lamports first
     mode 2: store k over recipient.lamports first, without reading
     invoke System Transfer( payer -> recipient, amount )
   The serialized lamports of an account sit 72 bytes into its header,
   its key 8 and its owner 40. */
static uchar *
build_fee_forwarder( ulong * out_sz ) {
  mini_sbpf_asm_t a;
  memset( &a, 0, sizeof(a) );

  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 6, 0, 0, 8U );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 7, 6, 0, 0 );    /* r7 = payer header */
  masm_emit( &a, FD_SBPF_OP_LDXDW,     2, 6, 80, 0 );
  masm_next_acct( &a, 2 );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 8, 6, 0, 0 );    /* r8 = recipient header */
  masm_emit( &a, FD_SBPF_OP_LDXDW,     3, 6, 80, 0 );
  masm_next_acct( &a, 3 );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 9, 6, 0, 0 );    /* r9 = System program header */
  masm_emit( &a, FD_SBPF_OP_LDXDW,     4, 6, 80, 0 );
  masm_next_acct( &a, 4 );                              /* r6 = &instr_data_len */

  masm_emit( &a, FD_SBPF_OP_LDXB,      2, 6, 16, 0 );   /* mode */
  uint not1 = masm_emit( &a, FD_SBPF_OP_JNE_IMM, 2, 0, 0, 1U );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     0, 8, 72, 0 );   /* read recipient.lamports */
  masm_patch_jmp( &a, not1, (uint)a.insn_cnt );
  uint not2 = masm_emit( &a, FD_SBPF_OP_JNE_IMM, 2, 0, 0, 2U );
  masm_emit( &a, FD_SBPF_OP_LDXDW,     0, 6, 17, 0 );   /* k */
  masm_emit( &a, FD_SBPF_OP_STXDW,     8, 0, 72, 0 );   /* recipient.lamports = k */
  masm_patch_jmp( &a, not2, (uint)a.insn_cnt );

  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 5, 0, 0, 3U );
  masm_emit( &a, FD_SBPF_OP_LSH64_IMM, 5, 0, 0, 32U );  /* r5 = heap */

# define PUT_PTR( hdr_reg, hdr_off, heap_off ) do {                              \
    masm_emit( &a, FD_SBPF_OP_MOV64_REG, 0, (hdr_reg), 0, 0 );                   \
    masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 0, 0, 0, (uint)(hdr_off) );             \
    masm_emit( &a, FD_SBPF_OP_STXDW,     5, 0, (short)(heap_off), 0 );           \
  } while(0)
# define PUT_U64( val, heap_off ) do {                                           \
    masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, (uint)(val) );                 \
    masm_emit( &a, FD_SBPF_OP_STXDW,     5, 0, (short)(heap_off), 0 );           \
  } while(0)
# define PUT_U8( val, heap_off ) masm_emit( &a, FD_SBPF_OP_STB, 5, 0, (short)(heap_off), (uint)(val) )

  /* fd_vm_c_instruction_t at heap+0 */
  PUT_PTR( 9, 8, 0 );                                   /* program id */
  PUT_PTR( 5, 64, 8 );                                  /* account metas */
  PUT_U64( 2, 16 );
  PUT_PTR( 5, 128, 24 );                                /* data */
  PUT_U64( 12, 32 );
  /* fd_vm_c_account_meta_t[2] at heap+64 */
  PUT_PTR( 7, 8, 64 ); PUT_U8( 1, 72 ); PUT_U8( 1, 73 );
  PUT_PTR( 8, 8, 80 ); PUT_U8( 1, 88 );
  /* SystemInstruction::Transfer at heap+128 */
  masm_emit( &a, FD_SBPF_OP_STW,   5, 0, 128, 2U );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 0, 6, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 5, 0, 132, 0 );
  /* fd_vm_c_account_info_t[2] at heap+160 */
  PUT_PTR( 7, 8, 160 ); PUT_PTR( 7, 72, 168 ); PUT_PTR( 7, 88, 184 ); PUT_PTR( 7, 40, 192 ); PUT_U8( 1, 208 ); PUT_U8( 1, 209 );
  PUT_PTR( 8, 8, 216 ); PUT_PTR( 8, 72, 224 ); PUT_PTR( 8, 88, 240 ); PUT_PTR( 8, 40, 248 );                   PUT_U8( 1, 265 );
# undef PUT_PTR
# undef PUT_U64
# undef PUT_U8

  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 1, 5, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 2, 5, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, 160U );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 2U );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 4, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 5, 0, 0, 0U );
  masm_emit_sol_invoke_signed_c( &a );
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U );
  masm_emit( &a, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );

  return build_test_sbpf_elf( &a, out_sz );
}

/* ============================================================================
 * The acceptance rule, case by case
 * ============================================================================ */

#define RENT_MIN_T (890880UL) /* any value works for the rule; this is mainnet's */

/* Judges with the view of an ordinary reference: not the fee payer, no
   instruction-level lamport movement below the snapshot. */
static int
judge( fd_opt_vault_spec_slot_t const * sl,
       int                              state,
       int                              failed,
       int                              touched,
       ulong                            cur0,
       ulong *                          out_delta ) {
  fd_opt_vault_tx_view_t view = {
    .state       = state,
    .failed      = failed,
    .touched     = touched,
    .named       = 1,
    .lamports_lo = sl->base_lamports,
    .rent_min    = RENT_MIN_T,
    .cur         = { cur0, 0UL },
  };
  ulong delta[ 2 ];
  int rc = fd_opt_vault_validate_account( sl, &view, delta );
  *out_delta = delta[ 0 ];
  return rc;
}

static void
test_validate_rule( void ) {
  uchar base[ 165 ]; memset( base, 0, sizeof(base) );
  uchar priv[ 165 ];
  ulong b0 = 1000UL;
  memcpy( base + 64, &b0, 8UL );
  base[ 108 ] = 1U;
  uchar owner[ 32 ]; memset( owner, 7, 32UL );

  fd_opt_vault_spec_slot_t sl;
  memset( &sl, 0, sizeof(sl) );
  sl.acct_kind     = FD_OPT_VAULT_KIND_TOKEN;
  sl.base_data     = base;
  sl.base_data_len = 165UL;
  sl.base_lamports = 5UL;
  memcpy( sl.base_owner, owner, 32UL );
  sl.priv_buf            = priv;
  sl.staged_acc.data     = priv;
  sl.staged_acc.data_len = 165UL;
  sl.staged_acc.lamports = 5UL;
  memcpy( sl.staged_acc.owner, owner, 32UL );

# define SET_AMT(v) do { memcpy( priv, base, 165UL ); ulong _v = (v); memcpy( priv + 64, &_v, 8UL ); } while(0)
  ulong credit;

  /* unchanged, credited, debited */
  SET_AMT( 1000UL );
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CLEAN, 0, 1, 1000UL, &credit )==FD_OPT_VAULT_VALID_UNCHANGED && credit==0UL );
  SET_AMT( 1007UL );
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CLEAN, 0, 1, 1000UL, &credit )==FD_OPT_VAULT_VALID_CREDIT && credit==7UL );
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CREDITED, 0, 1, 1040UL, &credit )==FD_OPT_VAULT_VALID_CREDIT && credit==7UL );
  SET_AMT( 993UL );
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CLEAN,    0, 1, 1000UL, &credit )==FD_OPT_VAULT_REJECT_DEBIT );
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CREDITED, 0, 1, 1040UL, &credit )==FD_OPT_VAULT_REJECT_DEBIT );

  /* a failed transaction is exact on a clean account, and never
     trusted on a credited one: more balance can make it succeed */
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CLEAN,    1, 1, 1000UL, &credit )==FD_OPT_VAULT_VALID_UNCHANGED );
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CREDITED, 1, 1, 1040UL, &credit )==FD_OPT_VAULT_REJECT_FAILED_STALE );
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CREDITED, 1, 0, 1040UL, &credit )==FD_OPT_VAULT_REJECT_FAILED_STALE );

  /* a balance read is harmless on a clean account, fatal on a credited one */
  SET_AMT( 1000UL );
  sl.balance_observed = 1U;
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CLEAN,    0, 0, 1000UL, &credit )==FD_OPT_VAULT_VALID_UNCHANGED );
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CREDITED, 0, 0, 1040UL, &credit )==FD_OPT_VAULT_REJECT_BALANCE_READ );
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CREDITED, 0, 1, 1040UL, &credit )==FD_OPT_VAULT_REJECT_BALANCE_READ );
  sl.balance_observed = 0U;

  /* dirty is always stale */
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_DIRTY, 0, 0, 1000UL, &credit )==FD_OPT_VAULT_REJECT_STALE );
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_DIRTY, 1, 0, 1000UL, &credit )==FD_OPT_VAULT_REJECT_STALE );

  /* any byte outside the amount, the lamports, the owner or the length */
  SET_AMT( 1007UL ); priv[ 0 ] ^= 1U;
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CLEAN, 0, 1, 1000UL, &credit )==FD_OPT_VAULT_REJECT_CHANGED );
  SET_AMT( 1007UL ); priv[ 72 ] ^= 1U;
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CLEAN, 0, 1, 1000UL, &credit )==FD_OPT_VAULT_REJECT_CHANGED );
  SET_AMT( 1007UL ); priv[ 164 ] ^= 1U;
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CLEAN, 0, 1, 1000UL, &credit )==FD_OPT_VAULT_REJECT_CHANGED );
  SET_AMT( 1007UL ); sl.staged_acc.lamports = 6UL;
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CLEAN, 0, 1, 1000UL, &credit )==FD_OPT_VAULT_REJECT_CHANGED );
  sl.staged_acc.lamports = 5UL; sl.staged_acc.owner[ 3 ] ^= 1U;
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CLEAN, 0, 1, 1000UL, &credit )==FD_OPT_VAULT_REJECT_CHANGED );
  sl.staged_acc.owner[ 3 ] ^= 1U; sl.staged_acc.data_len = 164UL;
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CLEAN, 0, 1, 1000UL, &credit )==FD_OPT_VAULT_REJECT_CHANGED );
  sl.staged_acc.data_len = 165UL;

  /* an exact-kind account takes no credit */
  sl.acct_kind = FD_OPT_VAULT_KIND_EXACT;
  SET_AMT( 1007UL );
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CLEAN, 0, 1, 1000UL, &credit )==FD_OPT_VAULT_REJECT_CHANGED );
  SET_AMT( 1000UL );
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CLEAN, 0, 1, 1000UL, &credit )==FD_OPT_VAULT_VALID_UNCHANGED );
  sl.acct_kind = FD_OPT_VAULT_KIND_TOKEN;

  /* summed credits may not wrap */
  SET_AMT( 1007UL );
  FD_TEST( judge( &sl, FD_OPT_VAULT_STATE_CREDITED, 0, 1, ULONG_MAX-3UL, &credit )==FD_OPT_VAULT_REJECT_U64_OVERFLOW );
# undef SET_AMT

  /* Token-2022 account with a withheld fee: 165 base bytes, the account
     type, ImmutableOwner, TransferFeeAmount with its u64 at 174 */
  {
    uchar b2[ 182 ]; uchar p2[ 182 ];
    memset( b2, 0, sizeof(b2) );
    ulong amt0 = 500UL, fee0 = 40UL;
    memcpy( b2 + 64, &amt0, 8UL ); b2[ 108 ] = 1U; b2[ 165 ] = 2U;
    b2[ 166 ] = 7U;                               /* ImmutableOwner, length 0 */
    b2[ 170 ] = 2U; b2[ 172 ] = 8U;               /* TransferFeeAmount, length 8 */
    memcpy( b2 + 174, &fee0, 8UL );

    fd_opt_vault_spec_slot_t t2;
    memset( &t2, 0, sizeof(t2) );
    t2.acct_kind     = FD_OPT_VAULT_KIND_TOKEN;
    t2.withheld_off  = 174UL;
    t2.base_data     = b2;
    t2.base_data_len = 182UL;
    t2.base_lamports = 9UL;
    t2.priv_buf            = p2;
    t2.staged_acc.data     = p2;
    t2.staged_acc.data_len = 182UL;
    t2.staged_acc.lamports = 9UL;

#   define SET2( amt, fee ) do { memcpy( p2, b2, 182UL ); ulong _a = (amt), _f = (fee); memcpy( p2 + 64, &_a, 8UL ); memcpy( p2 + 174, &_f, 8UL ); } while(0)
    fd_opt_vault_tx_view_t v = { .state = FD_OPT_VAULT_STATE_CREDITED, .touched = 1, .named = 1, .lamports_lo = 9UL,
                                 .rent_min = RENT_MIN_T, .cur = { 800UL, 90UL } };
    ulong d[ 2 ];
    SET2( 593UL, 47UL ); /* +93 tokens, +7 withheld */
    FD_TEST( fd_opt_vault_validate_account( &t2, &v, d )==FD_OPT_VAULT_VALID_CREDIT && d[ 0 ]==93UL && d[ 1 ]==7UL );
    SET2( 500UL, 47UL ); /* the withheld fee alone */
    FD_TEST( fd_opt_vault_validate_account( &t2, &v, d )==FD_OPT_VAULT_VALID_CREDIT && d[ 0 ]==0UL && d[ 1 ]==7UL );
    SET2( 593UL, 39UL ); /* withheld fee harvested */
    FD_TEST( fd_opt_vault_validate_account( &t2, &v, d )==FD_OPT_VAULT_REJECT_DEBIT );
    SET2( 499UL, 47UL );
    FD_TEST( fd_opt_vault_validate_account( &t2, &v, d )==FD_OPT_VAULT_REJECT_DEBIT );
    SET2( 593UL, 47UL ); p2[ 173 ] ^= 1U; /* the extension header between the counters */
    FD_TEST( fd_opt_vault_validate_account( &t2, &v, d )==FD_OPT_VAULT_REJECT_CHANGED );
    SET2( 593UL, 47UL ); p2[ 166 ] ^= 1U;
    FD_TEST( fd_opt_vault_validate_account( &t2, &v, d )==FD_OPT_VAULT_REJECT_CHANGED );
    SET2( 593UL, 47UL ); p2[ 100 ] ^= 1U;
    FD_TEST( fd_opt_vault_validate_account( &t2, &v, d )==FD_OPT_VAULT_REJECT_CHANGED );
    SET2( 593UL, 47UL ); v.cur[ 1 ] = ULONG_MAX - 3UL;
    FD_TEST( fd_opt_vault_validate_account( &t2, &v, d )==FD_OPT_VAULT_REJECT_U64_OVERFLOW );
    v.cur[ 1 ] = 90UL; t2.balance_observed = 1U;
    FD_TEST( fd_opt_vault_validate_account( &t2, &v, d )==FD_OPT_VAULT_REJECT_BALANCE_READ );
#   undef SET2
  }

  /* System account without data */
  fd_opt_vault_spec_slot_t sy;
  memset( &sy, 0, sizeof(sy) );
  ulong const B = RENT_MIN_T + 100000UL;
  sy.acct_kind           = FD_OPT_VAULT_KIND_SYSTEM_LAMPORTS;
  sy.base_data           = base;
  sy.base_lamports       = B;
  sy.staged_acc.data     = priv;
  sy.staged_acc.lamports = B + 50UL;
  FD_TEST( judge( &sy, FD_OPT_VAULT_STATE_CLEAN,    0, 1, B,        &credit )==FD_OPT_VAULT_VALID_CREDIT && credit==50UL );
  FD_TEST( judge( &sy, FD_OPT_VAULT_STATE_CREDITED, 0, 1, B+9UL,    &credit )==FD_OPT_VAULT_VALID_CREDIT && credit==50UL );
  /* credits and debits do not mix within a wave */
  FD_TEST( judge( &sy, FD_OPT_VAULT_STATE_DEBITED,  0, 1, B-9UL,    &credit )==FD_OPT_VAULT_REJECT_CREDIT );
  sy.staged_acc.lamports = B - 1UL;
  FD_TEST( judge( &sy, FD_OPT_VAULT_STATE_CREDITED, 0, 1, B+9UL,    &credit )==FD_OPT_VAULT_REJECT_DEBIT );
  FD_TEST( judge( &sy, FD_OPT_VAULT_STATE_CLEAN,    0, 1, B,        &credit )==FD_OPT_VAULT_VALID_DEBIT && credit==1UL );
  sy.staged_acc.lamports = B + 50UL; sy.staged_acc.data_len = 1UL;
  FD_TEST( judge( &sy, FD_OPT_VAULT_STATE_CLEAN,    0, 1, B,        &credit )==FD_OPT_VAULT_REJECT_CHANGED );
  sy.staged_acc.data_len = 0UL;

  /* Debits.  The transaction ran at B; what matters is whether the
     committed balance covers the deepest it went, above the rent
     minimum. */
  {
    ulong d[ 2 ];
    fd_opt_vault_tx_view_t v = { .state = FD_OPT_VAULT_STATE_DEBITED, .touched = 1, .named = 1,
                                 .lamports_lo = B - 5000UL, .rent_min = RENT_MIN_T, .cur = { B - 20000UL, 0UL } };
    sy.staged_acc.lamports = B - 5000UL;
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_VALID_DEBIT && d[ 0 ]==5000UL );
    v.cur[ 0 ] = RENT_MIN_T + 5000UL; /* exactly enough */
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_VALID_DEBIT && d[ 0 ]==5000UL );
    v.cur[ 0 ] = RENT_MIN_T + 4999UL; /* one lamport short of rent exemption */
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_REJECT_FUNDS );
    v.cur[ 0 ] = 4000UL;              /* less than the debit itself */
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_REJECT_FUNDS );

    /* The balance dipped 60000 below the snapshot and came back to
       5000 below: the dip is what has to be covered */
    v.lamports_lo = B - 60000UL;
    v.cur[ 0 ]    = RENT_MIN_T + 59999UL;
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_REJECT_FUNDS );
    v.cur[ 0 ]    = RENT_MIN_T + 60000UL;
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_VALID_DEBIT && d[ 0 ]==5000UL );
    /* ... even when it came all the way back */
    sy.staged_acc.lamports = B;
    v.cur[ 0 ]    = RENT_MIN_T + 59999UL;
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_REJECT_FUNDS );
    v.cur[ 0 ]    = RENT_MIN_T + 60000UL;
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_VALID_UNCHANGED );
    v.lamports_lo = B;
    v.cur[ 0 ]    = 1UL;              /* never moved: nothing to cover */
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_VALID_UNCHANGED );

    /* observed lamports, failed transactions */
    sy.staged_acc.lamports = B - 5000UL;
    v.lamports_lo = B - 5000UL; v.cur[ 0 ] = B - 20000UL;
    sy.balance_observed = 1U;
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_REJECT_BALANCE_READ );
    v.state = FD_OPT_VAULT_STATE_CLEAN;
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_VALID_DEBIT && d[ 0 ]==5000UL );
    sy.balance_observed = 0U;
    v.state = FD_OPT_VAULT_STATE_DEBITED; v.failed = 1;
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_REJECT_FAILED_STALE );

    /* The fee payer of a failed transaction is charged the fee and
       nothing else.  If an instruction names it, the failure may have
       depended on its balance; if none does, it cannot have. */
    v.fee_payer = 1; v.fee_lamports = B - 5000UL;
    sy.staged_acc.lamports = B - 77777UL; /* what the failed instructions left: rolled back */
    v.lamports_lo = B - 77777UL;
    v.named = 1;
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_REJECT_FAILED_STALE );
    v.named = 0;
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_VALID_DEBIT && d[ 0 ]==5000UL );
    v.cur[ 0 ] = RENT_MIN_T + 4999UL;
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_REJECT_FUNDS );
    v.cur[ 0 ] = B - 20000UL;
    v.state = FD_OPT_VAULT_STATE_CREDITED; /* a debit of a credited account goes serial */
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_REJECT_FAILED_STALE );
    v.failed = 0; sy.staged_acc.lamports = B - 5000UL; v.lamports_lo = B - 5000UL;
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_REJECT_DEBIT );
    v.state = FD_OPT_VAULT_STATE_CLEAN; v.failed = 1; v.named = 1; /* exact on a clean account either way */
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_VALID_DEBIT && d[ 0 ]==5000UL );

    /* A clean account is not left below the rent minimum by the fast path */
    v.failed = 0; v.fee_lamports = RENT_MIN_T - 1UL;
    sy.staged_acc.lamports = RENT_MIN_T - 1UL; v.lamports_lo = RENT_MIN_T - 1UL;
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_REJECT_FUNDS );
    sy.staged_acc.lamports = 0UL; v.fee_lamports = 0UL; v.lamports_lo = 0UL;
    FD_TEST( fd_opt_vault_validate_account( &sy, &v, d )==FD_OPT_VAULT_REJECT_FUNDS );
  }

  /* classification */
  fd_pubkey_t tok, t22;
  FD_TEST( fd_base58_decode_32( "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", tok.uc ) );
  FD_TEST( fd_base58_decode_32( "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", t22.uc ) );
  ulong woff = 99UL;
  uchar big[ 512 ];
# define EXT_RESET()      do { memset( big, 0, sizeof(big) ); big[ 108 ] = 1U; big[ 165 ] = 2U; } while(0)
# define EXT_PUT( at, type, len ) do { big[ (at) ] = (uchar)(type); big[ (at)+2 ] = (uchar)(len); } while(0)
# define KIND( own, len ) fd_opt_vault_classify_account( (own), 1UL, 0, big, (len), &woff )

  FD_TEST( fd_opt_vault_classify_account( tok.uc, 1UL, 0, base, 165UL, &woff )==FD_OPT_VAULT_KIND_TOKEN && woff==0UL );
  FD_TEST( fd_opt_vault_classify_account( t22.uc, 1UL, 0, base, 165UL, &woff )==FD_OPT_VAULT_KIND_TOKEN && woff==0UL );
  FD_TEST( fd_opt_vault_classify_account( owner,  1UL, 0, base, 165UL, &woff )==FD_OPT_VAULT_KIND_EXACT );
  FD_TEST( fd_opt_vault_classify_account( fd_solana_system_program_id.uc, 1UL, 0, NULL, 0UL, &woff )==FD_OPT_VAULT_KIND_SYSTEM_LAMPORTS );
  FD_TEST( fd_opt_vault_classify_account( fd_solana_system_program_id.uc, 1UL, 0, base, 8UL, &woff )==FD_OPT_VAULT_KIND_EXACT );
  FD_TEST( fd_opt_vault_classify_account( fd_solana_system_program_id.uc, 0UL, 0, NULL, 0UL, &woff )==FD_OPT_VAULT_KIND_EXACT );
  FD_TEST( fd_opt_vault_classify_account( fd_solana_system_program_id.uc, 1UL, 1, NULL, 0UL, &woff )==FD_OPT_VAULT_KIND_EXACT );
  FD_TEST( fd_opt_vault_classify_account( owner, 1UL, 0, NULL, 0UL, &woff )==FD_OPT_VAULT_KIND_EXACT );

  /* ImmutableOwner alone: what every associated token account of a
     Token-2022 mint looks like */
  EXT_RESET(); EXT_PUT( 166, 7, 0 );
  FD_TEST( KIND( t22.uc, 170UL )==FD_OPT_VAULT_KIND_TOKEN && woff==0UL );
  FD_TEST( KIND( tok.uc, 170UL )==FD_OPT_VAULT_KIND_EXACT ); /* extensions belong to Token-2022 */
  big[ 108 ] = 2U;                                            /* frozen */
  FD_TEST( KIND( t22.uc, 170UL )==FD_OPT_VAULT_KIND_EXACT );
  big[ 108 ] = 1U; big[ 165 ] = 1U;                           /* a mint */
  FD_TEST( KIND( t22.uc, 170UL )==FD_OPT_VAULT_KIND_EXACT );

  /* ImmutableOwner then TransferFeeAmount, and the other way round */
  EXT_RESET(); EXT_PUT( 166, 7, 0 ); EXT_PUT( 170, 2, 8 );
  FD_TEST( KIND( t22.uc, 182UL )==FD_OPT_VAULT_KIND_TOKEN && woff==174UL );
  EXT_RESET(); EXT_PUT( 166, 2, 8 ); EXT_PUT( 178, 7, 0 );
  FD_TEST( KIND( t22.uc, 182UL )==FD_OPT_VAULT_KIND_TOKEN && woff==170UL );
  EXT_RESET(); EXT_PUT( 166, 2, 8 ); EXT_PUT( 178, 2, 8 );    /* twice */
  FD_TEST( KIND( t22.uc, 190UL )==FD_OPT_VAULT_KIND_EXACT && woff==0UL );
  EXT_RESET(); EXT_PUT( 166, 2, 4 );                          /* wrong length */
  FD_TEST( KIND( t22.uc, 174UL )==FD_OPT_VAULT_KIND_EXACT );
  EXT_RESET(); EXT_PUT( 166, 2, 8 );                          /* runs past the end */
  FD_TEST( KIND( t22.uc, 176UL )==FD_OPT_VAULT_KIND_EXACT );

  /* MemoTransfer (8) and CpiGuard (11) while switched off */
  EXT_RESET(); EXT_PUT( 166, 7, 0 ); EXT_PUT( 170, 8, 1 ); EXT_PUT( 175, 11, 1 );
  FD_TEST( KIND( t22.uc, 180UL )==FD_OPT_VAULT_KIND_TOKEN && woff==0UL );
  big[ 174 ] = 1U;                                            /* incoming memos required */
  FD_TEST( KIND( t22.uc, 180UL )==FD_OPT_VAULT_KIND_EXACT );
  big[ 174 ] = 0U; big[ 179 ] = 1U;                           /* CPI locked */
  FD_TEST( KIND( t22.uc, 180UL )==FD_OPT_VAULT_KIND_EXACT );

  /* Padding after the last extension */
  EXT_RESET(); EXT_PUT( 166, 7, 0 ); big[ 177 ] = 0xffU;
  FD_TEST( KIND( t22.uc, 200UL )==FD_OPT_VAULT_KIND_TOKEN );

  /* Everything else is refused: TransferHookAccount (15),
     ConfidentialTransferAccount (5), NonTransferableAccount (13),
     InterestBearingConfig (10), a type from the future */
  static uint const refused[ 5 ] = { 15U, 5U, 13U, 10U, 77U };
  for( uint i = 0U; i < 5U; i++ ) {
    EXT_RESET(); EXT_PUT( 166, 7, 0 ); EXT_PUT( 170, refused[ i ], 1 );
    FD_TEST( KIND( t22.uc, 175UL )==FD_OPT_VAULT_KIND_EXACT );
    EXT_RESET(); EXT_PUT( 166, refused[ i ], 1 ); EXT_PUT( 171, 2, 8 );
    FD_TEST( KIND( t22.uc, 183UL )==FD_OPT_VAULT_KIND_EXACT && woff==0UL );
  }
  EXT_RESET(); EXT_PUT( 166, 7, 0 );
  FD_TEST( KIND( t22.uc, 513UL )==FD_OPT_VAULT_KIND_EXACT );  /* over the size limit */
# undef EXT_RESET
# undef EXT_PUT
# undef KIND
}

/* ============================================================================
 * End-to-end differential harness
 * ============================================================================ */

#define MAX_TXS  (64U)
#define MAX_OPS  (5U)

#define OP_XFER      (1) /* SPL Token transfer a -> b of amt */
#define OP_READ      (2) /* reader: a.data[fee..fee+8) (the amount if fee is 0) at least amt */
#define OP_READ_LAMP (3) /* reader: a.lamports at least amt */
#define OP_TIP       (4) /* System transfer payer -> a of amt */
#define OP_XFER22    (5) /* Token-2022 transfer a -> b of amt, of which fee is withheld at b */
#define OP_FORWARD   (6) /* fee forwarder: System transfer payer -> a of amt by CPI; b is the mode, fee the stored value */
#define OP_ALLOC     (7) /* System allocate of amt bytes to a, which signs */

/* Account roles a transaction's operations name */
#define K_SRC      (0)  /* this transaction's own token account */
#define K_DST      (1)  /* this transaction's own second token account */
#define K_VAULT    (2)  /* shared 165 byte token account */
#define K_FEES     (3)  /* shared 165 byte token account */
#define K_EXACT    (4)  /* shared 170 byte account owned by SPL Token */
#define K_TIP      (5)  /* shared System account */
#define K_SRC22    (6)  /* this transaction's own Token-2022 account (ImmutableOwner) */
#define K_IO22     (7)  /* shared Token-2022 account, 170 bytes: ImmutableOwner */
#define K_FEE22    (8)  /* shared Token-2022 account, 182 bytes: ImmutableOwner, TransferFeeAmount */
#define K_HOOK22   (9)  /* shared Token-2022 account with a TransferHookAccount extension */
#define K_PAYER    (10) /* the transaction's fee payer */
#define K_BOT      (11) /* the shared wallet, in a transaction that it does not pay for */
#define K_ROLE_CNT (12)

#define FEE22_WITHHELD_OFF (174UL)

typedef struct { int kind; int a; int b; ulong amt; ulong fee; } op_t;
typedef struct {
  uint op_cnt;
  op_t ops[ MAX_OPS ];
  int  shared_payer; /* fees come from the one wallet every such transaction shares */
  int  own_auth;     /* token transfers name the transaction's receipt account, not the fee payer, as authority */
} tx_spec_t;

typedef struct {
  fd_svm_mini_t * mini;
  fd_sha512_t *   sha;
  void *          bpf_shmem;

  uchar * tok_elf;   ulong tok_elf_sz;
  uchar * rd_elf;    ulong rd_elf_sz;
  uchar * fw_elf;    ulong fw_elf_sz;

  fd_pubkey_t tok_id, t22_id, rd_id, fw_id;
  fd_pubkey_t vault, fees, exact, tip, io22, fee22, hook22;
  test_kp_t   bot;                 /* the shared fee payer */
  test_kp_t   payers  [ MAX_TXS ];
  fd_pubkey_t src     [ MAX_TXS ];
  fd_pubkey_t dst     [ MAX_TXS ];
  fd_pubkey_t src22   [ MAX_TXS ];
  fd_pubkey_t receipt [ MAX_TXS ];

  /* Per-case knobs, restored to these defaults by run_case */
  ulong bot_lamports;
  ulong tip_lamports;
  uint  workers;
} env_t;

/* Frames for up to 8 wave workers.  A pool's workers join the frame
   memory for good, so run_case formats it afresh for each pool. */
#define BPF_FRAME_CNT  (48UL)
#define BPF_JOINER_MAX (10UL)

#define BOT_LAMPORTS_DEFAULT (10000000000UL)
#define TIP_LAMPORTS_DEFAULT (5000000UL)

/* data holds the first bytes of an account that is longer.  The rest
   is in the bank's LtHash, which is compared too. */
typedef struct {
  ulong lamports;
  ulong data_len;
  uchar owner[ 32 ];
  uchar data [ 512 ];
} acct_img_t;

static void
env_init( env_t *         env,
          fd_svm_mini_t * mini,
          fd_sha512_t *   sha ) {
  memset( env, 0, sizeof(*env) );
  env->mini = mini;
  env->sha  = sha;
  env->tok_elf = build_token_standin ( &env->tok_elf_sz );
  env->rd_elf  = build_balance_reader( &env->rd_elf_sz );
  env->fw_elf  = build_fee_forwarder ( &env->fw_elf_sz );

  env->bpf_shmem = aligned_alloc( fd_bpf_frames_shmem_align(), fd_bpf_frames_shmem_footprint( BPF_FRAME_CNT, BPF_JOINER_MAX, 2UL ) );
  FD_TEST( env->bpf_shmem );

  FD_TEST( fd_base58_decode_32( "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", env->tok_id.uc ) );
  FD_TEST( fd_base58_decode_32( "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", env->t22_id.uc ) );
  test_kp_t kp;
  make_kp( &kp, "reader",      0U, sha ); env->rd_id  = kp.pub;
  make_kp( &kp, "forwarder",   0U, sha ); env->fw_id  = kp.pub;
  make_kp( &kp, "vault",       0U, sha ); env->vault  = kp.pub;
  make_kp( &kp, "fees",        0U, sha ); env->fees   = kp.pub;
  make_kp( &kp, "exact",       0U, sha ); env->exact  = kp.pub;
  make_kp( &kp, "tip",         0U, sha ); env->tip    = kp.pub;
  make_kp( &kp, "io22",        0U, sha ); env->io22   = kp.pub;
  make_kp( &kp, "fee22",       0U, sha ); env->fee22  = kp.pub;
  make_kp( &kp, "hook22",      0U, sha ); env->hook22 = kp.pub;
  make_kp( &env->bot, "bot", 0U, sha );
  for( uint i = 0U; i < MAX_TXS; i++ ) {
    make_kp( &env->payers[ i ], "payer", i, sha );
    make_kp( &kp, "src",     i, sha ); env->src    [ i ] = kp.pub;
    make_kp( &kp, "dst",     i, sha ); env->dst    [ i ] = kp.pub;
    make_kp( &kp, "src22",   i, sha ); env->src22  [ i ] = kp.pub;
    make_kp( &kp, "receipt", i, sha ); env->receipt[ i ] = kp.pub;
  }
  env->bot_lamports = BOT_LAMPORTS_DEFAULT;
  env->tip_lamports = TIP_LAMPORTS_DEFAULT;
  env->workers      = 4U;
}

static fd_pubkey_t const *
env_role_key( env_t const * env,
              uint          tx,
              int           role ) {
  switch( role ) {
    case K_SRC:    return &env->src[ tx ];
    case K_DST:    return &env->dst[ tx ];
    case K_VAULT:  return &env->vault;
    case K_FEES:   return &env->fees;
    case K_EXACT:  return &env->exact;
    case K_TIP:    return &env->tip;
    case K_SRC22:  return &env->src22[ tx ];
    case K_IO22:   return &env->io22;
    case K_FEE22:  return &env->fee22;
    case K_HOOK22: return &env->hook22;
    case K_BOT:    return &env->bot.pub;
    default:       FD_LOG_ERR(( "bad role" ));
  }
}

static void
put_token_acct( env_t *             env,
                fd_bank_t *         bank,
                fd_pubkey_t const * pk,
                ulong               amount,
                ulong               data_len ) {
  uchar d[ 512 ];
  memset( d, 0, sizeof(d) );
  memcpy( d + 64, &amount, 8UL );
  d[ 108 ] = 1U; /* initialized */
  if( data_len > 165UL ) d[ 165 ] = 2U; /* account type byte of an extended account */
  put_acct( env->mini->runtime->accdb, (fd_accdb_fork_id_t){0}, bank, pk, &env->tok_id, 2039280UL, 0, d, data_len );
}

/* A Token-2022 token account with ImmutableOwner and one more
   extension: none (170 bytes), TransferFeeAmount (182 bytes, withheld
   fee at FEE22_WITHHELD_OFF) or TransferHookAccount (175 bytes). */
static void
put_t22_acct( env_t *             env,
              fd_bank_t *         bank,
              fd_pubkey_t const * pk,
              ulong               amount,
              ulong               withheld,
              uint                second_ext ) {
  uchar d[ 512 ];
  memset( d, 0, sizeof(d) );
  memcpy( d + 64, &amount, 8UL );
  d[ 108 ] = 1U;
  d[ 165 ] = 2U;
  d[ 166 ] = 7U;
  ulong data_len = 170UL;
  if( second_ext == 2U ) {
    d[ 170 ] = 2U; d[ 172 ] = 8U;
    memcpy( d + FEE22_WITHHELD_OFF, &withheld, 8UL );
    data_len = 182UL;
  } else if( second_ext == 15U ) {
    d[ 170 ] = 15U; d[ 172 ] = 1U;
    data_len = 175UL;
  }
  put_acct( env->mini->runtime->accdb, (fd_accdb_fork_id_t){0}, bank, pk, &env->t22_id, 2074080UL, 0, d, data_len );
}

static void
build_tx( env_t *           env,
          uint              i,
          tx_spec_t const * spec,
          fd_hash_t const * bh,
          fd_txn_p_t *      out ) {
  /* Writable keys first (payer, then every account role and the
     receipt this transaction uses), then the read-only programs. */
  fd_pubkey_t       keys[ 16 ];
  uint              key_cnt = 0U;
  int               role_idx[ K_ROLE_CNT ];
  int               receipt_idx = -1;
  test_kp_t const * payer = spec->shared_payer ? &env->bot : &env->payers[ i ];
  for( int r = 0; r < K_ROLE_CNT; r++ ) role_idx[ r ] = -1;
  keys[ key_cnt++ ]   = payer->pub;
  role_idx[ K_PAYER ] = 0;

  int need_tok = 0, need_t22 = 0, need_rd = 0, need_fw = 0, need_sys = 0;
  for( uint k = 0U; k < spec->op_cnt; k++ ) {
    op_t const * op = &spec->ops[ k ];
    int roles[ 2 ]; int nroles = 0;
    switch( op->kind ) {
      case OP_XFER:      roles[ nroles++ ] = op->a; roles[ nroles++ ] = op->b; need_tok = 1; break;
      case OP_XFER22:    roles[ nroles++ ] = op->a; roles[ nroles++ ] = op->b; need_t22 = 1; break;
      case OP_READ:
      case OP_READ_LAMP: roles[ nroles++ ] = op->a; need_rd = 1; break;
      case OP_TIP:       roles[ nroles++ ] = op->a; need_sys = 1; break;
      case OP_FORWARD:   roles[ nroles++ ] = op->a; need_fw = 1; need_sys = 1; break;
      case OP_ALLOC:     roles[ nroles++ ] = op->a; need_sys = 1; break;
      default:           FD_LOG_ERR(( "bad op" ));
    }
    for( int n = 0; n < nroles; n++ ) {
      if( role_idx[ roles[ n ] ] < 0 ) {
        role_idx[ roles[ n ] ] = (int)key_cnt;
        keys[ key_cnt++ ] = *env_role_key( env, i, roles[ n ] );
      }
    }
    int const wants_receipt = ( op->kind == OP_READ || op->kind == OP_READ_LAMP ||
                                ( spec->own_auth && ( op->kind == OP_XFER || op->kind == OP_XFER22 ) ) );
    if( wants_receipt && receipt_idx < 0 ) {
      receipt_idx = (int)key_cnt;
      keys[ key_cnt++ ] = env->receipt[ i ];
    }
  }
  uint ro_cnt = 0U;
  int  tok_idx = -1, t22_idx = -1, rd_idx = -1, fw_idx = -1, sys_idx = -1;
  if( need_tok ) { tok_idx = (int)key_cnt; keys[ key_cnt++ ] = env->tok_id; ro_cnt++; }
  if( need_t22 ) { t22_idx = (int)key_cnt; keys[ key_cnt++ ] = env->t22_id; ro_cnt++; }
  if( need_rd  ) { rd_idx  = (int)key_cnt; keys[ key_cnt++ ] = env->rd_id;  ro_cnt++; }
  if( need_fw  ) { fw_idx  = (int)key_cnt; keys[ key_cnt++ ] = env->fw_id;  ro_cnt++; }
  if( need_sys ) { sys_idx = (int)key_cnt; keys[ key_cnt++ ] = fd_solana_system_program_id; ro_cnt++; }
  FD_TEST( key_cnt <= 16U );

  test_ix_t ixs [ MAX_OPS ];
  uchar     data[ MAX_OPS ][ 32 ];
  for( uint k = 0U; k < spec->op_cnt; k++ ) {
    op_t const * op = &spec->ops[ k ];
    test_ix_t *  ix = &ixs[ k ];
    memset( ix, 0, sizeof(*ix) );
    memset( data[ k ], 0, sizeof(data[ k ]) );
    ix->data = data[ k ];
    switch( op->kind ) {
      case OP_XFER:
      case OP_XFER22:
        ix->prog_idx = (uchar)( op->kind == OP_XFER ? tok_idx : t22_idx );
        ix->acct_cnt = 3U;
        ix->acct_idxs[ 0 ] = (uchar)role_idx[ op->a ];
        ix->acct_idxs[ 1 ] = (uchar)role_idx[ op->b ];
        ix->acct_idxs[ 2 ] = (uchar)( spec->own_auth ? receipt_idx : 0 );
        data[ k ][ 0 ] = 3U;
        memcpy( data[ k ] + 1, &op->amt, 8UL );
        ix->data_sz = 9U;
        if( op->kind == OP_XFER22 ) {
          ulong woff = ( op->b == K_FEE22 ) ? FEE22_WITHHELD_OFF : 0UL;
          memcpy( data[ k ] + 9,  &op->fee, 8UL );
          memcpy( data[ k ] + 17, &woff,    8UL );
          ix->data_sz = 25U;
        }
        break;
      case OP_READ:
      case OP_READ_LAMP: {
        ulong off = op->fee ? op->fee : 64UL;
        ix->prog_idx = (uchar)rd_idx;
        ix->acct_cnt = 2U;
        ix->acct_idxs[ 0 ] = (uchar)role_idx[ op->a ];
        ix->acct_idxs[ 1 ] = (uchar)receipt_idx;
        memcpy( data[ k ], &op->amt, 8UL );
        data[ k ][ 8 ] = (uchar)(op->kind == OP_READ_LAMP);
        memcpy( data[ k ] + 9, &off, 8UL );
        ix->data_sz = 17U;
        break;
      }
      case OP_TIP: {
        ix->prog_idx = (uchar)sys_idx;
        ix->acct_cnt = 2U;
        ix->acct_idxs[ 0 ] = 0U;
        ix->acct_idxs[ 1 ] = (uchar)role_idx[ op->a ];
        uint disc = 2U; /* SystemInstruction::Transfer */
        memcpy( data[ k ],     &disc,    4UL );
        memcpy( data[ k ] + 4, &op->amt, 8UL );
        ix->data_sz = 12U;
        break;
      }
      case OP_FORWARD:
        ix->prog_idx = (uchar)fw_idx;
        ix->acct_cnt = 3U;
        ix->acct_idxs[ 0 ] = 0U;
        ix->acct_idxs[ 1 ] = (uchar)role_idx[ op->a ];
        ix->acct_idxs[ 2 ] = (uchar)sys_idx;
        memcpy( data[ k ], &op->amt, 8UL );
        data[ k ][ 8 ] = (uchar)op->b;
        memcpy( data[ k ] + 9, &op->fee, 8UL );
        ix->data_sz = 17U;
        break;
      case OP_ALLOC: {
        FD_TEST( op->a == K_PAYER ); /* the one signer */
        ix->prog_idx = (uchar)sys_idx;
        ix->acct_cnt = 1U;
        ix->acct_idxs[ 0 ] = 0U;
        uint disc = 8U; /* SystemInstruction::Allocate */
        memcpy( data[ k ],     &disc,    4UL );
        memcpy( data[ k ] + 4, &op->amt, 8UL );
        ix->data_sz = 12U;
        break;
      }
      default: FD_LOG_ERR(( "bad op" ));
    }
  }
  build_signed_legacy_txn_multi( out, payer, ro_cnt, key_cnt, keys, bh, ixs, spec->op_cnt, env->sha );
}

static void
snap_acct( fd_accdb_t *        accdb,
           fd_bank_t const *   bank,
           fd_pubkey_t const * pk,
           acct_img_t *        out ) {
  memset( out, 0, sizeof(*out) );
  fd_acc_t ro = fd_accdb_read_one( accdb, bank->accdb_fork_id, pk->uc );
  out->lamports = ro.lamports;
  if( ro.lamports ) {
    out->data_len = ro.data_len;
    memcpy( out->owner, ro.owner, 32UL );
    if( ro.data_len ) memcpy( out->data, ro.data, fd_ulong_min( ro.data_len, sizeof(out->data) ) );
  }
  fd_accdb_unread_one( accdb, &ro );
}

#define IMG_SHARED_CNT  (8U)
#define IMG_PER_TX_CNT  (5U)

/* Every account a block of n transactions could have touched */
static ulong
snap_all( env_t *           env,
          fd_bank_t const * bank,
          uint              n,
          acct_img_t *      out ) {
  fd_accdb_t * accdb = env->mini->runtime->accdb;
  ulong cnt = 0UL;
  snap_acct( accdb, bank, &env->vault,   &out[ cnt++ ] );
  snap_acct( accdb, bank, &env->fees,    &out[ cnt++ ] );
  snap_acct( accdb, bank, &env->exact,   &out[ cnt++ ] );
  snap_acct( accdb, bank, &env->tip,     &out[ cnt++ ] );
  snap_acct( accdb, bank, &env->io22,    &out[ cnt++ ] );
  snap_acct( accdb, bank, &env->fee22,   &out[ cnt++ ] );
  snap_acct( accdb, bank, &env->hook22,  &out[ cnt++ ] );
  snap_acct( accdb, bank, &env->bot.pub, &out[ cnt++ ] );
  for( uint i = 0U; i < n; i++ ) {
    snap_acct( accdb, bank, &env->payers[ i ].pub, &out[ cnt++ ] );
    snap_acct( accdb, bank, &env->src    [ i ],    &out[ cnt++ ] );
    snap_acct( accdb, bank, &env->dst    [ i ],    &out[ cnt++ ] );
    snap_acct( accdb, bank, &env->src22  [ i ],    &out[ cnt++ ] );
    snap_acct( accdb, bank, &env->receipt[ i ],    &out[ cnt++ ] );
  }
  return cnt;
}

/* Runs specs[0..n) sequentially and through the engine from the same
   parent state and requires identical results.  The engine counters of
   the run are returned in *out_stats. */
static void
run_case( env_t *                     env,
          ulong                       root_slot,
          tx_spec_t const *           specs,
          uint                        n,
          ulong                       vault0,
          ulong                       fees0,
          ulong                       exact0,
          fd_exec_wave_tx_summary_t * out_ref_sums,
          fd_exec_opt_vault_stats_t * out_stats ) {
  fd_svm_mini_t * mini = env->mini;
  FD_TEST( n <= MAX_TXS );

  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  params->root_slot = root_slot;
  ulong               root_idx  = fd_svm_mini_reset( mini, params );
  fd_bank_t *         root_bank = fd_svm_mini_bank( mini, root_idx );
  fd_accdb_fork_id_t  root_fk   = fd_svm_mini_fork_id( mini, root_idx );
  fd_accdb_t *        accdb     = mini->runtime->accdb;
  fd_features_enable_cleaned_up( &root_bank->f.features );

  deploy_v3_prog( accdb, root_fk, root_bank, &env->tok_id, env->tok_elf, env->tok_elf_sz, 1UL );
  deploy_v3_prog( accdb, root_fk, root_bank, &env->t22_id, env->tok_elf, env->tok_elf_sz, 1UL );
  deploy_v3_prog( accdb, root_fk, root_bank, &env->rd_id,  env->rd_elf,  env->rd_elf_sz,  1UL );
  deploy_v3_prog( accdb, root_fk, root_bank, &env->fw_id,  env->fw_elf,  env->fw_elf_sz,  1UL );

  put_token_acct( env, root_bank, &env->vault, vault0, 165UL );
  put_token_acct( env, root_bank, &env->fees,  fees0,  165UL );
  put_token_acct( env, root_bank, &env->exact, exact0, 170UL );
  put_t22_acct  ( env, root_bank, &env->io22,   11UL, 0UL,  0U  );
  put_t22_acct  ( env, root_bank, &env->fee22,  13UL, 17UL, 2U  );
  put_t22_acct  ( env, root_bank, &env->hook22, 0UL,  0UL,  15U );
  put_acct( accdb, root_fk, root_bank, &env->tip, &fd_solana_system_program_id, env->tip_lamports, 0, NULL, 0UL );
  if( env->bot_lamports ) {
    put_acct( accdb, root_fk, root_bank, &env->bot.pub, &fd_solana_system_program_id, env->bot_lamports, 0, NULL, 0UL );
  }
  uchar zero16[ 16 ] = {0};
  for( uint i = 0U; i < n; i++ ) {
    put_acct( accdb, root_fk, root_bank, &env->payers[ i ].pub, &fd_solana_system_program_id, 10000000000UL, 0, NULL, 0UL );
    put_token_acct( env, root_bank, &env->src[ i ], 1000000UL, 165UL );
    put_token_acct( env, root_bank, &env->dst[ i ], 0UL,       165UL );
    put_t22_acct  ( env, root_bank, &env->src22[ i ], 1000000UL, 0UL, 0U );
    put_acct( accdb, root_fk, root_bank, &env->receipt[ i ], &env->rd_id, 50000000UL, 0, zero16, sizeof(zero16) );
  }
  fd_hash_t bh = root_bank->f.poh;

  static fd_txn_p_t txns[ MAX_TXS ];
  for( uint i = 0U; i < n; i++ ) build_tx( env, i, &specs[ i ], &bh, &txns[ i ] );

  /* Sequential reference */
  static acct_img_t ref_img [ IMG_SHARED_CNT + IMG_PER_TX_CNT*MAX_TXS ];
  static acct_img_t wave_img[ IMG_SHARED_CNT + IMG_PER_TX_CNT*MAX_TXS ];
  fd_exec_wave_tx_summary_t ref_sums [ MAX_TXS ];
  fd_exec_wave_tx_summary_t wave_sums[ MAX_TXS ];

  ulong       ref_idx  = fd_svm_mini_attach_child( mini, root_idx, root_slot + 1UL );
  fd_bank_t * ref_bank = fd_svm_mini_bank( mini, ref_idx );
  run_sequential_reference( mini->runtime, ref_bank, txns, n, ref_sums );
  ulong             img_cnt       = snap_all( env, ref_bank, n, ref_img );
  ulong             ref_exec_fees = ref_bank->f.execution_fees;
  ulong             ref_failed    = ref_bank->f.failed_txn_count;
  ulong             ref_total_cu  = ref_bank->f.total_compute_units_used;
  ulong             ref_txn_cnt   = ref_bank->f.txn_count;
  fd_lthash_value_t ref_lthash    = ref_bank->f.lthash;
  fd_svm_mini_cancel_fork( mini, ref_idx );
  int ref_all_ok = 1;
  for( uint i = 0U; i < n; i++ ) ref_all_ok &= (int)ref_sums[ i ].committable;

  /* Engine */
  ulong       wave_idx  = fd_svm_mini_attach_child( mini, root_idx, root_slot + 1UL );
  fd_bank_t * wave_bank = fd_svm_mini_bank( mini, wave_idx );

  fd_exec_opt_vault_reset_stats();
  FD_TEST( fd_bpf_frames_shmem_new( env->bpf_shmem, BPF_FRAME_CNT, BPF_JOINER_MAX, 2UL ) );
  fd_exec_wave_pool_t * pool = fd_exec_wave_pool_create(
      (fd_accdb_shmem_t *)mini->accdb_shmem_mem, mini->accdb_fd,
      mini->progcache->join->shmem, env->bpf_shmem,
      mini->runtime->accdb, mini->runtime, env->workers );
  FD_TEST( pool );
  int all_ok = fd_exec_wave_execute_block( pool, wave_bank, txns, n, wave_sums, NULL );
  FD_TEST( all_ok == ref_all_ok );
  fd_exec_opt_vault_get_stats( out_stats );

  for( uint i = 0U; i < n; i++ ) {
    if( FD_UNLIKELY( ref_sums[ i ].res         != wave_sums[ i ].res         ||
                     ref_sums[ i ].custom_err  != wave_sums[ i ].custom_err  ||
                     ref_sums[ i ].cu_used     != wave_sums[ i ].cu_used     ||
                     ref_sums[ i ].committable != wave_sums[ i ].committable ) ) {
      FD_LOG_ERR(( "slot %lu txn %u: sequential res %d custom %u cu %lu comm %d, engine res %d custom %u cu %lu comm %d",
                   root_slot, i, ref_sums[ i ].res, ref_sums[ i ].custom_err, ref_sums[ i ].cu_used, (int)ref_sums[ i ].committable,
                   wave_sums[ i ].res, wave_sums[ i ].custom_err, wave_sums[ i ].cu_used, (int)wave_sums[ i ].committable ));
    }
  }
  FD_TEST( snap_all( env, wave_bank, n, wave_img ) == img_cnt );
  for( ulong k = 0UL; k < img_cnt; k++ ) {
    if( FD_UNLIKELY( memcmp( &ref_img[ k ], &wave_img[ k ], sizeof(acct_img_t) ) ) ) {
      FD_LOG_ERR(( "slot %lu account image %lu differs: sequential lamports %lu amount %lu, engine lamports %lu amount %lu",
                   root_slot, k, ref_img[ k ].lamports, FD_LOAD( ulong, ref_img[ k ].data + 64 ),
                   wave_img[ k ].lamports, FD_LOAD( ulong, wave_img[ k ].data + 64 ) ));
    }
  }
  FD_TEST( ref_exec_fees == wave_bank->f.execution_fees           );
  FD_TEST( ref_failed    == wave_bank->f.failed_txn_count         );
  FD_TEST( ref_total_cu  == wave_bank->f.total_compute_units_used );
  FD_TEST( ref_txn_cnt   == wave_bank->f.txn_count                );
  FD_TEST( !memcmp( &ref_lthash, &wave_bank->f.lthash, sizeof(fd_lthash_value_t) ) );

  fd_exec_wave_pool_destroy( pool );
  if( out_ref_sums ) memcpy( out_ref_sums, ref_sums, n * sizeof(fd_exec_wave_tx_summary_t) );

  env->bot_lamports = BOT_LAMPORTS_DEFAULT;
  env->tip_lamports = TIP_LAMPORTS_DEFAULT;
  env->workers      = 4U;
}

/* Transaction shapes */

static tx_spec_t
spec_route( int vault_role, ulong x, ulong out, ulong fee, ulong tip ) {
  tx_spec_t s; memset( &s, 0, sizeof(s) );
  s.ops[ s.op_cnt++ ] = (op_t){ OP_XFER, K_SRC, vault_role, x, 0UL };
  s.ops[ s.op_cnt++ ] = (op_t){ OP_XFER, vault_role, K_DST, out, 0UL };
  if( fee ) s.ops[ s.op_cnt++ ] = (op_t){ OP_XFER, K_SRC, K_FEES, fee, 0UL };
  if( tip ) s.ops[ s.op_cnt++ ] = (op_t){ OP_TIP, K_TIP, 0, tip, 0UL };
  return s;
}

static tx_spec_t
spec_one( int kind, int a, int b, ulong amt ) {
  tx_spec_t s; memset( &s, 0, sizeof(s) );
  s.ops[ s.op_cnt++ ] = (op_t){ kind, a, b, amt, 0UL };
  return s;
}

static tx_spec_t
spec_op( op_t op ) {
  tx_spec_t s; memset( &s, 0, sizeof(s) );
  s.ops[ s.op_cnt++ ] = op;
  return s;
}

/* Case 1: the pattern the engine exists for.  Every transaction passes
   tokens through the shared vault, pays the shared fee account and tips
   the shared System account.  Nothing but the shared accounts
   conflicts, so every transaction must be accepted as executed. */
static void
test_routes( env_t * env ) {
  tx_spec_t specs[ 32 ];
  for( uint i = 0U; i < 32U; i++ ) specs[ i ] = spec_route( K_VAULT, 1000UL + i, 1000UL + i, 3UL + (i % 5U), 100UL + i );
  fd_exec_opt_vault_stats_t st;
  run_case( env, 100UL, specs, 32U, 0UL, 10UL, 0UL, NULL, &st );
  FD_TEST( st.opt_blocks              == 1UL  );
  FD_TEST( st.parallel_committed_txns == 32UL );
  FD_TEST( st.serial_txns_run         == 0UL  );
  FD_TEST( st.credit_merges           >= 62UL ); /* fees + tip, 32 transactions, less the wave heads */
}

/* Case 2: a venue leaves 7 tokens behind in the vault, and later
   transactions of the same wave depend on that.  Sequentially:
     tx1 leaves the vault at 7,
     tx2 draws 5 from the vault and succeeds (speculatively the vault
         was empty and it failed),
     tx3 reads the vault with threshold 1 and succeeds with 2
         (speculatively 0, failed),
     tx5 reads the fee account after tx4 credited it,
     tx6 reads the tip account's lamports after tx4 tipped. */
static void
test_dust_and_dependents( env_t * env ) {
  tx_spec_t specs[ 16 ];
  specs[ 0 ] = spec_route( K_VAULT, 500UL, 500UL, 4UL, 50UL );
  specs[ 1 ] = spec_route( K_VAULT, 100UL, 93UL,  0UL, 0UL  );
  specs[ 2 ] = spec_one( OP_XFER, K_VAULT, K_DST, 5UL );
  specs[ 3 ] = spec_one( OP_READ, K_VAULT, 0, 1UL );
  specs[ 4 ] = spec_route( K_VAULT, 300UL, 300UL, 9UL, 70UL );
  specs[ 5 ] = spec_one( OP_READ,      K_FEES, 0, 0UL );
  specs[ 6 ] = spec_one( OP_READ_LAMP, K_TIP,  0, 0UL );
  specs[ 7 ] = spec_route( K_VAULT, 200UL, 200UL, 1UL, 10UL );
  for( uint i = 8U; i < 16U; i++ ) specs[ i ] = spec_route( K_VAULT, 10UL + i, 10UL + i, 2UL, 20UL );

  fd_exec_wave_tx_summary_t ref[ 16 ];
  fd_exec_opt_vault_stats_t st;
  run_case( env, 200UL, specs, 16U, 0UL, 10UL, 0UL, ref, &st );

  /* The scenario is what it claims to be: in sequential order the two
     vault-dependent transactions succeed. */
  FD_TEST( ref[ 2 ].res == 0 );
  FD_TEST( ref[ 3 ].res == 0 );
  FD_TEST( st.opt_blocks      == 1UL );
  FD_TEST( st.stale_fallbacks >= 4UL ); /* tx2, tx3, tx5, tx6 */
  FD_TEST( st.serial_txns_run >= 4UL );
}

/* Case 3: accounts that stop behaving.  The 170 byte token-owned vault
   takes no credit, so dust left in it forces the serial path and makes
   it stale for the rest of its wave; the fee account is debited. */
static void
test_dirty_and_debit( env_t * env ) {
  tx_spec_t specs[ 24 ];
  for( uint i = 0U; i < 24U; i++ ) specs[ i ] = spec_route( K_EXACT, 50UL + i, 50UL + i, 2UL, 0UL );
  specs[ 5 ]  = spec_route( K_EXACT, 100UL, 93UL, 2UL, 0UL );       /* dust in the exact vault */
  specs[ 6 ]  = spec_one( OP_XFER, K_EXACT, K_DST, 3UL );           /* draws on the dust */
  specs[ 7 ]  = spec_one( OP_READ, K_EXACT, 0, 4UL );               /* 4 left */
  specs[ 13 ] = spec_one( OP_XFER, K_FEES, K_DST, 6UL );            /* debit of the fee account */
  specs[ 14 ] = spec_one( OP_READ, K_FEES, 0, 0UL );
  specs[ 15 ] = spec_one( OP_XFER, K_FEES, K_DST, 1000000UL );      /* more than it holds: fails */

  fd_exec_wave_tx_summary_t ref[ 24 ];
  fd_exec_opt_vault_stats_t st;
  run_case( env, 300UL, specs, 24U, 0UL, 10UL, 0UL, ref, &st );
  FD_TEST( ref[ 6 ].res  == 0 );
  FD_TEST( ref[ 7 ].res  == 0 );
  FD_TEST( ref[ 15 ].res != 0 );
  FD_TEST( st.opt_blocks        == 1UL );
  FD_TEST( st.changed_fallbacks >= 2UL ); /* tx5 (dust), tx13 (debit) */
  FD_TEST( st.stale_fallbacks   >= 2UL );
}

/* Case 4: Token-2022 collectors.  Every transaction pays a fee into the
   shared 170 byte account and makes a fee-bearing transfer into the
   shared 182 byte account, whose amount and withheld fee both grow.
   All of it must be accepted as executed. */
static void
test_t22_collectors( env_t * env ) {
  tx_spec_t specs[ 32 ];
  for( uint i = 0U; i < 32U; i++ ) {
    memset( &specs[ i ], 0, sizeof(tx_spec_t) );
    specs[ i ].ops[ specs[ i ].op_cnt++ ] = (op_t){ OP_XFER22, K_SRC22, K_IO22,  5UL + i,    0UL          };
    specs[ i ].ops[ specs[ i ].op_cnt++ ] = (op_t){ OP_XFER22, K_SRC22, K_FEE22, 1000UL + i, 7UL + (i%3U) };
  }
  fd_exec_opt_vault_stats_t st;
  run_case( env, 400UL, specs, 32U, 0UL, 10UL, 0UL, NULL, &st );
  FD_TEST( st.opt_blocks              == 1UL  );
  FD_TEST( st.parallel_committed_txns == 32UL );
  FD_TEST( st.serial_txns_run         == 0UL  );
  FD_TEST( st.credit_merges           == 64UL );
  FD_TEST( st.tracked_vms             == 0UL  ); /* transfers of the token program run untracked */
}

/* Case 5: Token-2022 accounts that must not be merged.
     - a transfer into the account with a TransferHookAccount extension
       is never taken as a credit (tx 1, 17, 21), and the account is
       stale for the transfer that follows in the same wave (tx 2, 18,
       22);
     - a program that reads the withheld fee (tx 6) or the amount
       (tx 10) of the 182 byte account after it was credited in the
       same wave is re-executed;
     - a debit of the credited 170 byte account is re-executed (tx 14),
       as is the read that follows it (tx 15). */
static void
test_t22_refusals( env_t * env ) {
  tx_spec_t specs[ 24 ];
  for( uint i = 0U; i < 24U; i++ ) {
    memset( &specs[ i ], 0, sizeof(tx_spec_t) );
    specs[ i ].ops[ specs[ i ].op_cnt++ ] = (op_t){ OP_XFER22, K_SRC22, K_IO22,  3UL,   0UL };
    specs[ i ].ops[ specs[ i ].op_cnt++ ] = (op_t){ OP_XFER22, K_SRC22, K_FEE22, 100UL, 9UL };
  }
  /* waves of 4: 0..3, 4..7, ... */
  static uint const hook_txs[ 6 ] = { 1U, 2U, 17U, 18U, 21U, 22U };
  for( uint k = 0U; k < 6U; k++ ) specs[ hook_txs[ k ] ] = spec_op( (op_t){ OP_XFER22, K_SRC22, K_HOOK22, 50UL + k, 0UL } );
  specs[ 6 ]  = spec_op( (op_t){ OP_READ, K_FEE22, 0, 18UL,  FEE22_WITHHELD_OFF } ); /* withheld started at 17 */
  specs[ 10 ] = spec_op( (op_t){ OP_READ, K_FEE22, 0, 200UL, 0UL } );                 /* amount started at 13 */
  specs[ 14 ] = spec_op( (op_t){ OP_XFER22, K_IO22, K_SRC22, 2UL, 0UL } );            /* debit */
  specs[ 15 ] = spec_op( (op_t){ OP_READ, K_IO22, 0, 1UL, 0UL } );

  fd_exec_wave_tx_summary_t ref[ 24 ];
  fd_exec_opt_vault_stats_t st;
  run_case( env, 500UL, specs, 24U, 0UL, 10UL, 0UL, ref, &st );
  FD_TEST( ref[ 6 ].res == 0 && ref[ 10 ].res == 0 && ref[ 14 ].res == 0 && ref[ 15 ].res == 0 );
  FD_TEST( st.opt_blocks        == 1UL );
  FD_TEST( st.changed_fallbacks == 4UL ); /* tx 1, 17, 21 (hook account), tx 14 (debit) */
  FD_TEST( st.stale_fallbacks   == 6UL ); /* tx 2, 18, 22, tx 6, 10, 15 */
  FD_TEST( st.serial_txns_run   == 10UL );
}

/* Case 6: one wallet pays the fees of 32 otherwise unrelated
   transactions.  No instruction names the wallet, so nothing runs
   tracked, and every transaction is accepted as executed, the failing
   ones included (tx 9 and tx 20 overdraw their own token account). */
static void
test_shared_fee_payer( env_t * env ) {
  tx_spec_t specs[ 32 ];
  for( uint i = 0U; i < 32U; i++ ) {
    specs[ i ] = spec_one( OP_XFER, K_SRC, K_DST, 10UL + i );
    specs[ i ].shared_payer = 1;
    specs[ i ].own_auth    = 1;
  }
  specs[ 9  ].ops[ 0 ].amt = 5000000UL;
  specs[ 20 ].ops[ 0 ].amt = 5000000UL;

  fd_exec_wave_tx_summary_t ref[ 32 ];
  fd_exec_opt_vault_stats_t st;
  env->workers = 8U;
  run_case( env, 600UL, specs, 32U, 0UL, 10UL, 0UL, ref, &st );
  FD_TEST( ref[ 9 ].res != 0 && ref[ 20 ].res != 0 && ref[ 10 ].res == 0 );
  FD_TEST( st.opt_blocks              == 1UL  );
  FD_TEST( st.opt_waves               == 4UL  ); /* 32 transactions, 8 at a time */
  FD_TEST( st.parallel_committed_txns == 32UL );
  FD_TEST( st.serial_txns_run         == 0UL  );
  FD_TEST( st.debit_merges            == 32UL );
  FD_TEST( st.tracked_vms             == 0UL  );
}

/* Case 7: the shared wallet is also named by the instructions: it tips
   (a System transfer out of it), signs for token transfers, and is
   handed to a program that passes it to the System program.  Programs
   that are handed it run tracked; none reads its lamports, so all are
   accepted.  tx 13 then fails with the wallet named, and tx 21 reads
   the wallet's lamports: both are re-executed. */
static void
test_shared_fee_payer_named( env_t * env ) {
  tx_spec_t specs[ 32 ];
  for( uint i = 0U; i < 32U; i++ ) {
    switch( i % 3U ) {
      case 0:  specs[ i ] = spec_one( OP_TIP,  K_TIP, 0,     1000UL + i ); break;
      case 1:  specs[ i ] = spec_one( OP_XFER, K_SRC, K_DST, 10UL + i   ); break;
      default: specs[ i ] = spec_op( (op_t){ OP_FORWARD, K_TIP, 0, 700UL + i, 0UL } ); break;
    }
    specs[ i ].shared_payer = 1;
  }
  specs[ 13 ].ops[ 0 ].amt = 5000000UL;                                     /* overdraws its token account */
  specs[ 21 ] = spec_op( (op_t){ OP_READ_LAMP, K_PAYER, 0, 1UL, 0UL } );
  specs[ 21 ].shared_payer = 1;

  fd_exec_wave_tx_summary_t ref[ 32 ];
  fd_exec_opt_vault_stats_t st;
  env->workers = 8U;
  run_case( env, 700UL, specs, 32U, 0UL, 10UL, 0UL, ref, &st );
  FD_TEST( ref[ 13 ].res != 0 && ref[ 21 ].res == 0 );
  FD_TEST( st.opt_blocks              == 1UL  );
  FD_TEST( st.parallel_committed_txns == 30UL );
  FD_TEST( st.serial_txns_run         == 2UL  );
  FD_TEST( st.debit_merges            == 30UL );
  FD_TEST( st.tracked_vms             >= 20UL ); /* token transfers and forwarders that were handed the wallet */
}

/* Case 8: the shared wallet runs dry in the middle of a wave.
   Speculatively every transaction saw the full balance; sequentially
   the first ones leave too little for the rest.  Two variants: the
   wallet ends just under the rent-exempt minimum (later fee payments
   fail the rent check), and the wallet starts under it and is drained
   to nothing. */
static void
test_shared_fee_payer_depleted( env_t * env,
                                ulong   rent_min ) {
  tx_spec_t specs[ 24 ];
  fd_exec_wave_tx_summary_t ref[ 24 ];
  fd_exec_opt_vault_stats_t st;

  for( uint i = 0U; i < 24U; i++ ) {
    specs[ i ] = spec_one( OP_XFER, K_SRC, K_DST, 10UL + i );
    specs[ i ].shared_payer = 1;
    specs[ i ].own_auth    = 1;
  }
  env->workers      = 8U;
  env->bot_lamports = rent_min + 5UL*5000UL + 2500UL; /* five fees and a bit */
  run_case( env, 800UL, specs, 24U, 0UL, 10UL, 0UL, ref, &st );
  for( uint i = 0U; i < 5U;  i++ ) FD_TEST( ref[ i ].res == 0 );
  for( uint i = 5U; i < 24U; i++ ) FD_TEST( ref[ i ].res != 0 );
  FD_TEST( st.opt_blocks        == 1UL );
  FD_TEST( st.debit_merges      == 5UL ); /* the five the wallet could pay for */
  FD_TEST( st.changed_fallbacks >= 3UL ); /* the rest of the first wave of 8 */
  FD_TEST( st.serial_txns_run   >= 3UL );

  /* A System transfer from the wallet to itself nets to the fee alone,
     but needs the amount to be there when it runs.  tx 12 is the fifth
     transaction of the second wave of 8: against the wave snapshot
     (8 transactions of 105000 each gone) the wallet holds the amount
     with 100000 to spare; sequentially tx 8..11 have taken another
     420000 and it does not.  (The amounts differ, in pairs that sum to
     200000: the status cache rejects a copy.) */
  for( uint i = 0U; i < 24U; i++ ) {
    specs[ i ] = spec_one( OP_TIP, K_TIP, 0, (i & 1U) ? 100000UL - i : 100001UL + i );
    specs[ i ].shared_payer = 1;
  }
  ulong const start = rent_min + 24UL*105000UL + 1000000UL;
  specs[ 12 ] = spec_one( OP_TIP, K_PAYER, 0, start - 9UL*105000UL ); /* to itself */
  specs[ 12 ].shared_payer = 1;
  env->workers      = 8U;
  env->bot_lamports = start;
  run_case( env, 810UL, specs, 24U, 0UL, 10UL, 0UL, ref, &st );
  FD_TEST( ref[ 12 ].res != 0 );
  FD_TEST( ref[ 11 ].res == 0 && ref[ 13 ].res == 0 );
  FD_TEST( st.opt_blocks        == 1UL );
  FD_TEST( st.opt_waves         == 3UL );
  FD_TEST( st.changed_fallbacks == 1UL ); /* the committed balance did not cover the dip */
  FD_TEST( st.serial_txns_run   == 1UL );
  FD_TEST( st.debit_merges      == 23UL );

  /* Drained to nothing */
  for( uint i = 0U; i < 24U; i++ ) {
    specs[ i ] = spec_one( OP_XFER, K_SRC, K_DST, 10UL + i );
    specs[ i ].shared_payer = 1;
    specs[ i ].own_auth    = 1;
  }
  env->workers      = 8U;
  env->bot_lamports = 3UL*5000UL;
  run_case( env, 820UL, specs, 24U, 0UL, 10UL, 0UL, ref, &st );
  FD_TEST( ref[ 23 ].res != 0 );
}

/* The wallet is empty when a wave ends, and the next transactions pay
   into it.  It was shared when the block began; now it is an account
   like any other, of which two transactions that write it are not to
   run side by side, each on what it finds: the lamports of all but one
   of them would be gone.  (tx 0..3 pay the wallet's last four fees and
   run one after the other, as it holds less than the rent-exempt
   minimum.  tx 4..7 would be the next wave.) */
static void
test_shared_wallet_empty_between_waves( env_t * env ) {
  tx_spec_t specs[ 8 ];
  for( uint i = 0U; i < 4U; i++ ) {
    specs[ i ] = spec_one( OP_XFER, K_SRC, K_DST, 10UL + i );
    specs[ i ].shared_payer = 1;
    specs[ i ].own_auth     = 1;
  }
  for( uint i = 4U; i < 8U; i++ ) specs[ i ] = spec_one( OP_TIP, K_BOT, 0, 2000000UL + i );

  fd_exec_wave_tx_summary_t ref[ 8 ];
  fd_exec_opt_vault_stats_t st;
  env->workers      = 4U;
  env->bot_lamports = 4UL*5000UL;
  run_case( env, 830UL, specs, 8U, 0UL, 10UL, 0UL, ref, &st );
  for( uint i = 0U; i < 8U; i++ ) FD_TEST( ref[ i ].res == 0 );
  FD_TEST( st.opt_blocks == 1UL && st.opt_waves == 1UL );
  FD_TEST( st.serial_txns_run == 8UL );
}

/* The wallet signs for its own allocation.  The transaction that does
   it runs on a private copy of the wallet, like every other one of its
   wave, and the copy becomes as long as the instruction says: in a
   transaction that fails afterwards (tx 5 then overdraws its token
   account), and in one that succeeds (tx 7, the last, after which the
   wallet pays no more fees). */
static void
test_shared_wallet_allocated( env_t * env ) {
  tx_spec_t specs[ 8 ];
  fd_exec_wave_tx_summary_t ref[ 8 ];
  fd_exec_opt_vault_stats_t st;

  for( uint i = 0U; i < 8U; i++ ) {
    specs[ i ] = spec_one( OP_XFER, K_SRC, K_DST, 10UL + i );
    specs[ i ].shared_payer = 1;
    specs[ i ].own_auth     = 1;
  }
  memset( &specs[ 5 ], 0, sizeof(specs[ 5 ]) );
  specs[ 5 ].ops[ specs[ 5 ].op_cnt++ ] = (op_t){ OP_ALLOC, K_PAYER, 0, 1UL<<20, 0UL };
  specs[ 5 ].ops[ specs[ 5 ].op_cnt++ ] = (op_t){ OP_XFER, K_SRC, K_DST, 5000000UL, 0UL };
  specs[ 5 ].shared_payer = 1;
  specs[ 5 ].own_auth     = 1;
  env->workers = 4U;
  run_case( env, 840UL, specs, 8U, 0UL, 10UL, 0UL, ref, &st );
  for( uint i = 0U; i < 8U; i++ ) FD_TEST( ( ref[ i ].res != 0 ) == ( i == 5U ) );
  FD_TEST( st.opt_blocks == 1UL );

  specs[ 5 ] = specs[ 4 ];
  specs[ 5 ].ops[ 0 ].amt = 15UL;
  specs[ 7 ] = spec_one( OP_ALLOC, K_PAYER, 0, 1UL<<20 );
  specs[ 7 ].shared_payer = 1;
  env->workers = 4U;
  run_case( env, 850UL, specs, 8U, 0UL, 10UL, 0UL, ref, &st );
  for( uint i = 0U; i < 8U; i++ ) FD_TEST( ref[ i ].res == 0 );
  FD_TEST( st.opt_blocks == 1UL && st.changed_fallbacks >= 1UL );
}

/* Case 9: a program that is handed the shared fee recipient only to
   pass it to the System program.  It never looks at the recipient's
   lamports, so its transactions are accepted as executed.  Then:
     tx 17 reads the recipient's lamports before forwarding;
     tx 22 stores, without reading, the balance the recipient had when
           tx 22's wave of 4 began over the serialized lamports.
           Against the wave snapshot that is the value already there
           and nothing happens; sequentially tx 20 and tx 21 have
           credited the recipient since, the store is an attempt to
           take lamports from an account the program does not own, and
           the transaction fails. */
static void
test_fee_forwarder( env_t * env ) {
  tx_spec_t specs[ 32 ];
  for( uint i = 0U; i < 32U; i++ ) specs[ i ] = spec_op( (op_t){ OP_FORWARD, K_TIP, 0, 900UL + i, 0UL } );
  specs[ 17 ] = spec_op( (op_t){ OP_FORWARD, K_TIP, 1, 1UL, 0UL } );
  ulong at_wave_start = TIP_LAMPORTS_DEFAULT;
  for( uint i = 0U; i < 20U; i++ ) at_wave_start += specs[ i ].ops[ 0 ].amt;
  specs[ 22 ] = spec_op( (op_t){ OP_FORWARD, K_TIP, 2, 1UL, at_wave_start } );

  fd_exec_wave_tx_summary_t ref[ 32 ];
  fd_exec_opt_vault_stats_t st;
  run_case( env, 900UL, specs, 32U, 0UL, 10UL, 0UL, ref, &st );
  FD_TEST( ref[ 17 ].res == 0 );
  FD_TEST( ref[ 22 ].res != 0 );
  FD_TEST( st.opt_blocks              == 1UL  );
  FD_TEST( st.parallel_committed_txns == 30UL );
  FD_TEST( st.serial_txns_run         == 2UL  );
  FD_TEST( st.stale_fallbacks         == 2UL  );
  FD_TEST( st.credit_merges           == 30UL );
  FD_TEST( st.tracked_vms             >= 30UL );

  /* The same store at the head of the block, where the value stored is
     the balance in both executions, succeeds in both. */
  for( uint i = 0U; i < 8U; i++ ) specs[ i ] = spec_op( (op_t){ OP_FORWARD, K_TIP, 0, 900UL + i, 0UL } );
  specs[ 0 ] = spec_op( (op_t){ OP_FORWARD, K_TIP, 2, 1UL, TIP_LAMPORTS_DEFAULT } );
  run_case( env, 910UL, specs, 8U, 0UL, 10UL, 0UL, ref, &st );
  FD_TEST( ref[ 0 ].res == 0 );
  FD_TEST( st.parallel_committed_txns == 8UL );
}

/* Case 10: random blocks.  Every shape above in random order and with
   random amounts, small starting balances so that draws and thresholds
   land on both sides. */
static void
test_random( env_t * env,
             ulong   seed_cnt,
             ulong   rent_min ) {
  ulong spec_total = 0UL, serial_total = 0UL, par_total = 0UL, blocks = 0UL, debit_total = 0UL, credit_total = 0UL;
  for( ulong seed = 1UL; seed <= seed_cnt; seed++ ) {
    fd_rng_t _rng[ 1 ];
    fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, (uint)seed, 0UL ) );
    uint const n = 24U + fd_rng_uint_roll( rng, 25U );
    tx_spec_t specs[ MAX_TXS ];
    for( uint i = 0U; i < n; i++ ) {
      uint  r     = fd_rng_uint_roll( rng, 150U );
      int   vault = fd_rng_uint_roll( rng, 4U ) ? K_VAULT : K_EXACT;
      ulong x     = 1UL + fd_rng_uint_roll( rng, 400U );
      if(      r < 40U  ) specs[ i ] = spec_route( vault, x, x, fd_rng_uint_roll( rng, 6U ), fd_rng_uint_roll( rng, 3U ) ? 10UL + x : 0UL );
      else if( r < 48U  ) specs[ i ] = spec_route( vault, x, x - fd_ulong_min( x, 1UL + fd_rng_uint_roll( rng, 9U ) ), 1UL, 0UL );
      else if( r < 56U  ) specs[ i ] = spec_one( OP_XFER, vault,  K_DST, 1UL + fd_rng_uint_roll( rng, 12U ) );
      else if( r < 62U  ) specs[ i ] = spec_one( OP_XFER, K_FEES, K_DST, 1UL + fd_rng_uint_roll( rng, 30U ) );
      else if( r < 68U  ) specs[ i ] = spec_one( OP_READ, vault,  0, fd_rng_uint_roll( rng, 12U ) );
      else if( r < 73U  ) specs[ i ] = spec_one( OP_READ, K_FEES, 0, fd_rng_uint_roll( rng, 40U ) );
      else if( r < 78U  ) specs[ i ] = spec_one( OP_READ_LAMP, K_TIP, 0, TIP_LAMPORTS_DEFAULT + fd_rng_uint_roll( rng, 900U ) );
      else if( r < 84U  ) specs[ i ] = spec_one( OP_TIP, K_TIP, 0, 1UL + fd_rng_uint_roll( rng, 500U ) );
      else if( r < 88U  ) specs[ i ] = spec_one( OP_XFER, K_SRC, K_FEES, 1UL + fd_rng_uint_roll( rng, 50U ) );
      else if( r < 100U ) specs[ i ] = spec_op( (op_t){ OP_XFER22, K_SRC22, K_FEE22, 20UL + x, fd_rng_uint_roll( rng, 9U ) } );
      else if( r < 106U ) specs[ i ] = spec_op( (op_t){ OP_XFER22, K_SRC22, fd_rng_uint_roll( rng, 3U ) ? K_IO22 : K_HOOK22, x, 0UL } );
      else if( r < 110U ) specs[ i ] = spec_op( (op_t){ OP_XFER22, fd_rng_uint_roll( rng, 2U ) ? K_IO22 : K_FEE22, K_SRC22, 1UL + fd_rng_uint_roll( rng, 20U ), 0UL } );
      else if( r < 115U ) specs[ i ] = spec_op( (op_t){ OP_READ, K_FEE22, 0, 17UL + fd_rng_uint_roll( rng, 30U ), FEE22_WITHHELD_OFF } );
      else if( r < 119U ) specs[ i ] = spec_op( (op_t){ OP_READ, fd_rng_uint_roll( rng, 2U ) ? K_IO22 : K_FEE22, 0, 11UL + fd_rng_uint_roll( rng, 60U ), 0UL } );
      else if( r < 132U ) specs[ i ] = spec_op( (op_t){ OP_FORWARD, K_TIP, 0, 1UL + fd_rng_uint_roll( rng, 900U ), 0UL } );
      else if( r < 136U ) specs[ i ] = spec_op( (op_t){ OP_FORWARD, K_TIP, 1, 1UL + fd_rng_uint_roll( rng, 900U ), 0UL } );
      else if( r < 141U ) specs[ i ] = spec_op( (op_t){ OP_FORWARD, K_TIP, 2, 1UL + fd_rng_uint_roll( rng, 900U ),
                                                         TIP_LAMPORTS_DEFAULT + ( fd_rng_uint_roll( rng, 2U ) ? 0UL : 1UL + fd_rng_uint_roll( rng, 2000U ) ) } );
      else if( r < 145U ) specs[ i ] = spec_one( OP_READ_LAMP, K_PAYER, 0, 1UL );
      else                specs[ i ] = spec_one( OP_TIP, K_PAYER, 0, 1UL + fd_rng_uint_roll( rng, 2000000U ) ); /* to itself */

      /* About a third of the transactions are paid for by the shared
         wallet, some without naming it */
      uint p = fd_rng_uint_roll( rng, 6U );
      if( p < 2U ) {
        specs[ i ].shared_payer = 1;
        specs[ i ].own_auth    = (int)(p & 1U);
      }
    }
    /* The shared wallet is usually rich; sometimes it holds only a few
       fees over the rent minimum, sometimes less than the minimum */
    uint w = fd_rng_uint_roll( rng, 8U );
    if(      w == 0U ) env->bot_lamports = rent_min + 5000UL * (ulong)fd_rng_uint_roll( rng, 12U ) + (ulong)fd_rng_uint_roll( rng, 5000U );
    else if( w == 1U ) env->bot_lamports = 5000UL * (ulong)fd_rng_uint_roll( rng, 6U ) + (ulong)fd_rng_uint_roll( rng, 3U ) * 2500UL;
    else if( w == 2U ) env->bot_lamports = rent_min + 2000000UL + (ulong)fd_rng_uint_roll( rng, 1000000U );
    env->workers = 2U + fd_rng_uint_roll( rng, 7U );

    fd_exec_opt_vault_stats_t st;
    run_case( env, 1000UL + 10UL*seed, specs, n, fd_rng_uint_roll( rng, 8U ), fd_rng_uint_roll( rng, 20U ), fd_rng_uint_roll( rng, 8U ), NULL, &st );
    blocks       += st.opt_blocks;
    spec_total   += st.speculative_txns_run;
    par_total    += st.parallel_committed_txns;
    serial_total += st.serial_txns_run;
    debit_total  += st.debit_merges;
    credit_total += st.credit_merges;
    fd_rng_delete( fd_rng_leave( rng ) );
  }
  FD_LOG_NOTICE(( "random: %lu blocks of %lu through the engine, %lu speculative runs, %lu accepted (%lu credits, %lu debits merged), %lu serial",
                  blocks, seed_cnt, spec_total, par_total, credit_total, debit_total, serial_total ));
  /* The generator must exercise both outcomes or it is not testing the rule */
  FD_TEST( blocks > seed_cnt/2UL );
  FD_TEST( par_total > 0UL && serial_total > 0UL );
  FD_TEST( debit_total > 0UL && credit_total > 0UL );
}

/* Copies of a transaction whose only writable accounts are shared: the
   wallet that pays the fee and the tip account.  Nothing conflicts, so
   the engine must keep a copy out of the original's wave for the status
   cache to see it.  The copies are next to the original, and a wave
   later. */
static void
test_duplicates( env_t * env ) {
  tx_spec_t specs[ 24 ];
  for( uint i = 0U; i < 24U; i++ ) {
    specs[ i ] = spec_one( OP_XFER, K_SRC, K_DST, 10UL + i );
    specs[ i ].shared_payer = 1;
    specs[ i ].own_auth     = 1;
  }
  tx_spec_t tip = spec_one( OP_TIP, K_TIP, 0, 77UL );
  tip.shared_payer = 1;
  specs[ 4 ] = specs[ 5 ] = specs[ 7 ] = specs[ 16 ] = tip;

  fd_exec_wave_tx_summary_t ref[ 24 ];
  fd_exec_opt_vault_stats_t st;
  run_case( env, 1000UL, specs, 24U, 0UL, 10UL, 0UL, ref, &st );
  for( uint i = 0U; i < 24U; i++ ) {
    int const copy = ( i == 5U || i == 7U || i == 16U );
    FD_TEST( ( ref[ i ].res == FD_RUNTIME_TXN_ERR_ALREADY_PROCESSED ) == copy );
    FD_TEST( ref[ i ].committable == (uchar)!copy );
  }
  FD_TEST( st.opt_blocks == 1UL && st.parallel_committed_txns >= 16UL );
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
  limits->accdb_joiner_cnt = 12UL;
  limits->max_accounts     = 2048UL;
  limits->max_txn_per_slot = 256UL;

  fd_svm_mini_t * mini = fd_svm_test_boot( &argc, &argv, limits );
  ulong seed_cnt = fd_env_strip_cmdline_ulong( &argc, &argv, "--seeds", NULL, 24UL );

  fd_sha512_t _sha[ 1 ];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );

  FD_LOG_NOTICE(( "acceptance rule" ));
  test_validate_rule();

  static env_t env[ 1 ];
  env_init( env, mini, sha );

  /* The rent-exempt minimum of an account without data, as the bank
     the cases run on has it */
  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  ulong const rent_min = fd_rent_exempt_minimum_balance( &fd_svm_mini_bank( mini, fd_svm_mini_reset( mini, params ) )->f.rent, 0UL );
  FD_TEST( rent_min > 100000UL );

  fd_exec_opt_vault_set_enabled( 1 );
  fd_exec_opt_vault_set_trust_test_token_elf( 1 );

  FD_LOG_NOTICE(( "routes through a shared vault, fee account and tip account" ));
  test_routes( env );
  FD_LOG_NOTICE(( "dust in the vault and transactions that depend on it" ));
  test_dust_and_dependents( env );
  FD_LOG_NOTICE(( "exact-kind vault and debited fee account" ));
  test_dirty_and_debit( env );
  FD_LOG_NOTICE(( "Token-2022 collectors: ImmutableOwner, TransferFeeAmount" ));
  test_t22_collectors( env );
  FD_LOG_NOTICE(( "Token-2022 refusals: hook account, counters read, debit of a credited account" ));
  test_t22_refusals( env );
  FD_LOG_NOTICE(( "one wallet paying the fees of unrelated transactions" ));
  test_shared_fee_payer( env );
  FD_LOG_NOTICE(( "the shared wallet named by instructions" ));
  test_shared_fee_payer_named( env );
  FD_LOG_NOTICE(( "the shared wallet running dry mid-wave" ));
  test_shared_fee_payer_depleted( env, rent_min );
  FD_LOG_NOTICE(( "the shared wallet empty between two waves" ));
  test_shared_wallet_empty_between_waves( env );
  FD_LOG_NOTICE(( "the shared wallet allocated by a transaction of a wave" ));
  test_shared_wallet_allocated( env );
  FD_LOG_NOTICE(( "a program forwarding a shared fee recipient to the System program" ));
  test_fee_forwarder( env );
  FD_LOG_NOTICE(( "copies of a transaction paid by the shared wallet" ));
  test_duplicates( env );
  FD_LOG_NOTICE(( "random blocks" ));
  test_random( env, seed_cnt, rent_min );

  fd_exec_opt_vault_set_enabled( 0 );
  fd_exec_opt_vault_set_trust_test_token_elf( 0 );

  free( env->bpf_shmem );
  free( env->tok_elf ); free( env->rd_elf ); free( env->fw_elf );

  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( mini );
  return 0;
}
