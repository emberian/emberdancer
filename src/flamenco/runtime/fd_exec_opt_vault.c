#define _GNU_SOURCE
#include "fd_exec_opt_vault.h"
#include "fd_emberdancer_cfg.h"
#include "fd_accdb_svm.h"
#include "fd_exec_gpu.h"
#include "fd_executor.h"
#include "fd_hashes.h"
#include "fd_system_ids.h"
#include "../log_collector/fd_log_collector.h"
#include "../vm/fd_vm_private.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/sha256/fd_sha256.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <time.h>

/* ============================================================================
 * Configuration and telemetry
 * ============================================================================ */

static pthread_once_t g_opt_vault_once = PTHREAD_ONCE_INIT;
static fd_pubkey_t    g_opt_spl_token_id;
static fd_pubkey_t    g_opt_token_2022_id;

static int                       g_opt_vault_enabled_cfg = -1; /* -1 = EMBERDANCER_OPT_VAULT (default 0) */
static int                       g_opt_vault_env_enabled = 0;
static ulong                     g_opt_min_share_pct     = 25UL; /* EMBERDANCER_OPT_VAULT_MIN_SHARE_PCT */
static int                       g_opt_census            = 0;    /* EMBERDANCER_OPT_VAULT_CENSUS */
static int                       g_opt_trace             = 0;    /* EMBERDANCER_OPT_VAULT_TRACE */
static int                       g_opt_share_tok         = 1;    /* EMBERDANCER_OPT_VAULT_KINDS: "tok", "sys" or both (default) */
static int                       g_opt_share_sys         = 1;
static int                       g_opt_trust_test_token  = 0;
static fd_exec_opt_vault_stats_t g_opt_vault_stats;

static fd_opt_vault_tx_log_t *   g_opt_log_capture_buf   = NULL;
static ulong                     g_opt_log_capture_cap   = 0UL;

static void
opt_vault_init_once( void ) {
  FD_TEST( fd_base58_decode_32( "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", g_opt_spl_token_id.uc  ) != NULL );
  FD_TEST( fd_base58_decode_32( "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", g_opt_token_2022_id.uc ) != NULL );
  g_opt_vault_env_enabled = fd_ed_env_bool( "EMBERDANCER_OPT_VAULT", 0 );
  g_opt_min_share_pct     = fd_ed_env_ulong( "EMBERDANCER_OPT_VAULT_MIN_SHARE_PCT", 25UL, 0UL, 100UL );
  g_opt_census            = fd_ed_env_bool( "EMBERDANCER_OPT_VAULT_CENSUS", 0 );
  g_opt_trace             = fd_ed_env_bool( "EMBERDANCER_OPT_VAULT_TRACE",  0 );
  char const * kinds      = fd_ed_env_cstr( "EMBERDANCER_OPT_VAULT_KINDS" );
  if( kinds && !strcmp( kinds, "tok" ) ) g_opt_share_sys = 0;
  if( kinds && !strcmp( kinds, "sys" ) ) g_opt_share_tok = 0;
}

static inline void
opt_vault_ensure_init( void ) {
  pthread_once( &g_opt_vault_once, opt_vault_init_once );
}

static inline ulong
opt_vault_now_ns( void ) {
  struct timespec ts;
  clock_gettime( CLOCK_MONOTONIC, &ts );
  return (ulong)ts.tv_sec * 1000000000UL + (ulong)ts.tv_nsec;
}

void
fd_exec_opt_vault_set_enabled( int enabled ) {
  opt_vault_ensure_init();
  __atomic_store_n( &g_opt_vault_enabled_cfg, enabled ? 1 : 0, __ATOMIC_RELEASE );
}

int
fd_exec_opt_vault_get_enabled( void ) {
  opt_vault_ensure_init();
  int cfg = __atomic_load_n( &g_opt_vault_enabled_cfg, __ATOMIC_ACQUIRE );
  if( cfg >= 0 ) return cfg;
  return g_opt_vault_env_enabled;
}

void
fd_exec_opt_vault_set_trust_test_token_elf( int trust ) {
  opt_vault_ensure_init();
  __atomic_store_n( &g_opt_trust_test_token, trust ? 1 : 0, __ATOMIC_RELEASE );
}

void
fd_exec_opt_vault_get_stats( fd_exec_opt_vault_stats_t * out ) {
  if( !out ) return;
  out->opt_blocks              = __atomic_load_n( &g_opt_vault_stats.opt_blocks,              __ATOMIC_RELAXED );
  out->opt_waves               = __atomic_load_n( &g_opt_vault_stats.opt_waves,               __ATOMIC_RELAXED );
  out->shared_accts_detected   = __atomic_load_n( &g_opt_vault_stats.shared_accts_detected,   __ATOMIC_RELAXED );
  out->speculative_txns_run    = __atomic_load_n( &g_opt_vault_stats.speculative_txns_run,    __ATOMIC_RELAXED );
  out->parallel_committed_txns = __atomic_load_n( &g_opt_vault_stats.parallel_committed_txns, __ATOMIC_RELAXED );
  out->unchanged_checks_ok     = __atomic_load_n( &g_opt_vault_stats.unchanged_checks_ok,     __ATOMIC_RELAXED );
  out->credit_merges           = __atomic_load_n( &g_opt_vault_stats.credit_merges,           __ATOMIC_RELAXED );
  out->debit_merges            = __atomic_load_n( &g_opt_vault_stats.debit_merges,            __ATOMIC_RELAXED );
  out->tracked_vms             = __atomic_load_n( &g_opt_vault_stats.tracked_vms,             __ATOMIC_RELAXED );
  out->changed_fallbacks       = __atomic_load_n( &g_opt_vault_stats.changed_fallbacks,       __ATOMIC_RELAXED );
  out->stale_fallbacks         = __atomic_load_n( &g_opt_vault_stats.stale_fallbacks,         __ATOMIC_RELAXED );
  out->serial_txns_run         = __atomic_load_n( &g_opt_vault_stats.serial_txns_run,         __ATOMIC_RELAXED );
  out->validator_cum_ns        = __atomic_load_n( &g_opt_vault_stats.validator_cum_ns,        __ATOMIC_RELAXED );
}

void
fd_exec_opt_vault_reset_stats( void ) {
  memset( &g_opt_vault_stats, 0, sizeof(g_opt_vault_stats) );
}

void
fd_exec_opt_vault_bind_log_capture( fd_opt_vault_tx_log_t * log_out,
                                    ulong                   log_cap ) {
  g_opt_log_capture_buf = log_out;
  g_opt_log_capture_cap = log_out ? log_cap : 0UL;
}

static inline void
opt_vault_capture_tx_log( ulong                      tx_idx,
                          fd_log_collector_t const * log ) {
  if( FD_LIKELY( !g_opt_log_capture_buf || tx_idx >= g_opt_log_capture_cap ) ) return;
  fd_opt_vault_tx_log_t * dst = &g_opt_log_capture_buf[ tx_idx ];
  dst->buf_sz = log->buf_sz;
  dst->log_sz = log->log_sz;
  dst->warn   = log->warn;
  fd_sha256_hash( log->buf, (ulong)log->buf_sz, dst->sha256 );
}

/* ============================================================================
 * Account classification and the acceptance rule
 * ============================================================================ */

/* Walks the extensions of a Token-2022 token account longer than the
   base layout.  Returns 1 if every extension is one a shared account
   may carry, with the offset of the withheld fee (0 if none) in
   *out_withheld_off. */
static int
opt_vault_t22_extensions_ok( uchar const * data,
                             ulong         data_len,
                             ulong *       out_withheld_off ) {
  *out_withheld_off = 0UL;
  if( FD_UNLIKELY( data[ FD_OPT_VAULT_T22_TYPE_OFF ] != 2U ) ) return 0; /* AccountType::Account */

  ulong off = FD_OPT_VAULT_T22_TLV_OFF;
  while( off + 4UL <= data_len ) {
    uint  const type = (uint)FD_LOAD( ushort, data + off );
    ulong const len  = (ulong)FD_LOAD( ushort, data + off + 2UL );
    if( type == FD_OPT_VAULT_T22_EXT_UNINITIALIZED ) break; /* the rest is padding */
    off += 4UL;
    if( FD_UNLIKELY( len > data_len - off ) ) return 0;
    switch( type ) {
      case FD_OPT_VAULT_T22_EXT_IMMUTABLE_OWNER:
        if( FD_UNLIKELY( len != 0UL ) ) return 0;
        break;
      case FD_OPT_VAULT_T22_EXT_TRANSFER_FEE_AMOUNT:
        if( FD_UNLIKELY( len != 8UL || *out_withheld_off ) ) return 0;
        *out_withheld_off = off;
        break;
      case FD_OPT_VAULT_T22_EXT_MEMO_TRANSFER:
      case FD_OPT_VAULT_T22_EXT_CPI_GUARD:
        if( FD_UNLIKELY( len != 1UL || data[ off ] != 0U ) ) return 0;
        break;
      default:
        return 0;
    }
    off += len;
  }
  return 1;
}

uint
fd_opt_vault_classify_account( uchar const   owner[ static 32 ],
                               ulong         lamports,
                               int           executable,
                               uchar const * data,
                               ulong         data_len,
                               ulong *       out_withheld_off ) {
  opt_vault_ensure_init();
  *out_withheld_off = 0UL;
  if( FD_UNLIKELY( lamports == 0UL || executable ) ) return FD_OPT_VAULT_KIND_EXACT;

  if( data_len == 0UL ) {
    return memcmp( owner, fd_solana_system_program_id.uc, 32UL ) ? FD_OPT_VAULT_KIND_EXACT : FD_OPT_VAULT_KIND_SYSTEM_LAMPORTS;
  }

  if( data == NULL || data_len < FD_OPT_VAULT_SPL_TOKEN_LEN || data_len > FD_OPT_VAULT_MAX_ACCT_BYTES ||
      data[ FD_OPT_VAULT_SPL_STATE_OFF ] != 1U ) {
    return FD_OPT_VAULT_KIND_EXACT;
  }
  int const is_t22 = !memcmp( owner, g_opt_token_2022_id.uc, 32UL );
  if( !is_t22 && memcmp( owner, g_opt_spl_token_id.uc, 32UL ) ) return FD_OPT_VAULT_KIND_EXACT;

  if( data_len == FD_OPT_VAULT_SPL_TOKEN_LEN ) return FD_OPT_VAULT_KIND_TOKEN;
  if( is_t22 && opt_vault_t22_extensions_ok( data, data_len, out_withheld_off ) ) return FD_OPT_VAULT_KIND_TOKEN;
  *out_withheld_off = 0UL;
  return FD_OPT_VAULT_KIND_EXACT;
}

int
fd_opt_vault_validate_account( fd_opt_vault_spec_slot_t const * slot,
                               fd_opt_vault_tx_view_t const *   tx,
                               ulong                            out_delta[ static 2 ] ) {
  out_delta[ 0 ] = 0UL;
  out_delta[ 1 ] = 0UL;

  int const state = tx->state;
  if( FD_UNLIKELY( state == FD_OPT_VAULT_STATE_DIRTY ) ) return FD_OPT_VAULT_REJECT_STALE;

  /* A fee payer no instruction names: the fee is the transaction's
     whole dealing with the account, succeed or fail. */
  int const fee_only = ( tx->fee_payer && !tx->named );

  if( state != FD_OPT_VAULT_STATE_CLEAN ) {
    if( FD_UNLIKELY( tx->failed && !( fee_only && state == FD_OPT_VAULT_STATE_DEBITED ) ) ) return FD_OPT_VAULT_REJECT_FAILED_STALE;
    if( FD_UNLIKELY( slot->balance_observed ) )                                             return FD_OPT_VAULT_REJECT_BALANCE_READ;
  }

  /* What the transaction leaves of the account.  A failed transaction
     is rolled back except for the fee; one that neither paid from the
     account nor wrote it left it as it found it. */
  fd_acc_t const * post = &slot->staged_acc;
  ulong            post_lamports;
  int              data_same;
  if( tx->failed ) {
    if( !tx->fee_payer ) return FD_OPT_VAULT_VALID_UNCHANGED;
    post_lamports = tx->fee_lamports;
    data_same     = 1;
  } else {
    if( !tx->touched && !tx->fee_payer ) return FD_OPT_VAULT_VALID_UNCHANGED;
    if( FD_UNLIKELY( post->data_len != slot->base_data_len ||
                     (!!post->executable) != (!!slot->base_executable) ||
                     memcmp( post->owner, slot->base_owner, 32UL ) ) ) {
      return FD_OPT_VAULT_REJECT_CHANGED;
    }
    post_lamports = post->lamports;
    data_same     = ( slot->base_data_len == 0UL || !memcmp( post->data, slot->base_data, slot->base_data_len ) );
  }

  if( slot->acct_kind == FD_OPT_VAULT_KIND_TOKEN ) {
    if( FD_UNLIKELY( post_lamports != slot->base_lamports ) ) return FD_OPT_VAULT_REJECT_CHANGED;
    if( data_same )                                           return FD_OPT_VAULT_VALID_UNCHANGED;

    /* Every byte but the counters must be as in the snapshot */
    ulong const ctr_off[ 2 ] = { FD_OPT_VAULT_SPL_AMT_OFF, slot->withheld_off };
    ulong       prev         = 0UL;
    for( uint c = 0U; c < 2U; c++ ) {
      if( !ctr_off[ c ] ) continue;
      if( FD_UNLIKELY( memcmp( post->data + prev, slot->base_data + prev, ctr_off[ c ] - prev ) ) ) return FD_OPT_VAULT_REJECT_CHANGED;
      prev = ctr_off[ c ] + 8UL;
    }
    if( FD_UNLIKELY( memcmp( post->data + prev, slot->base_data + prev, slot->base_data_len - prev ) ) ) return FD_OPT_VAULT_REJECT_CHANGED;

    for( uint c = 0U; c < 2U; c++ ) {
      if( !ctr_off[ c ] ) continue;
      ulong const pre_ctr  = FD_LOAD( ulong, slot->base_data + ctr_off[ c ] );
      ulong const post_ctr = FD_LOAD( ulong, post->data      + ctr_off[ c ] );
      if( FD_UNLIKELY( post_ctr < pre_ctr ) ) return FD_OPT_VAULT_REJECT_DEBIT;
      ulong sum;
      if( FD_UNLIKELY( __builtin_uaddl_overflow( tx->cur[ c ], post_ctr - pre_ctr, &sum ) ) ) return FD_OPT_VAULT_REJECT_U64_OVERFLOW;
      out_delta[ c ] = post_ctr - pre_ctr;
    }
    return FD_OPT_VAULT_VALID_CREDIT;
  }

  if( slot->acct_kind != FD_OPT_VAULT_KIND_SYSTEM_LAMPORTS ) {
    return ( post_lamports == slot->base_lamports && data_same ) ? FD_OPT_VAULT_VALID_UNCHANGED : FD_OPT_VAULT_REJECT_CHANGED;
  }

  /* A System account without data: owner, length and executable flag
     are as in the snapshot, only the lamports can differ. */
  ulong const base = slot->base_lamports;

  if( post_lamports > base ) {
    if( FD_UNLIKELY( state == FD_OPT_VAULT_STATE_DEBITED ) ) return FD_OPT_VAULT_REJECT_CREDIT;
    ulong sum;
    if( FD_UNLIKELY( __builtin_uaddl_overflow( tx->cur[ 0 ], post_lamports - base, &sum ) ) ) return FD_OPT_VAULT_REJECT_U64_OVERFLOW;
    out_delta[ 0 ] = post_lamports - base;
    return FD_OPT_VAULT_VALID_CREDIT;
  }

  ulong const debit = base - post_lamports;

  if( state == FD_OPT_VAULT_STATE_CREDITED ) {
    return debit ? FD_OPT_VAULT_REJECT_DEBIT : FD_OPT_VAULT_VALID_UNCHANGED;
  }

  if( state == FD_OPT_VAULT_STATE_CLEAN ) {
    if( !debit ) return FD_OPT_VAULT_VALID_UNCHANGED;
    /* Exact, but an account drained or left below the rent-exempt
       minimum is committed by the stock path. */
    if( FD_UNLIKELY( post_lamports < tx->rent_min ) ) return FD_OPT_VAULT_REJECT_FUNDS;
    out_delta[ 0 ] = debit;
    return FD_OPT_VAULT_VALID_DEBIT;
  }

  /* DEBITED.  The deepest the transaction took the lamports below the
     snapshot must be available on top of the rent-exempt minimum in
     the committed balance.  (A failed transaction got here as a fee
     payer no instruction names: the fee is all that moved.) */
  ulong lo = tx->failed ? post_lamports : fd_ulong_min( fd_ulong_min( tx->lamports_lo, post_lamports ), base );
  if( tx->fee_payer ) lo = fd_ulong_min( lo, tx->fee_lamports );
  ulong const dip = base - lo;
  if( dip ) {
    if( FD_UNLIKELY( tx->cur[ 0 ] < dip || tx->cur[ 0 ] - dip < tx->rent_min ) ) return FD_OPT_VAULT_REJECT_FUNDS;
  }
  if( !debit ) return FD_OPT_VAULT_VALID_UNCHANGED;
  out_delta[ 0 ] = debit;
  return FD_OPT_VAULT_VALID_DEBIT;
}

/* ============================================================================
 * Per-worker speculative context and VM hooks
 * ============================================================================ */

/* Host address of the serialized lamports of a shared System account
   in the input of one live VM.  Unlike account data, which is mapped
   in place, the eight bytes sit in each VM's own serialization buffer
   (one buffer per instruction stack depth). */
struct fd_opt_vault_lamp_span {
  ulong haddr;
  uint  slot;   /* index into slots[] */
  uint  depth;  /* instruction stack depth of the VM */
};
typedef struct fd_opt_vault_lamp_span fd_opt_vault_lamp_span_t;

#define FD_OPT_VAULT_LAMP_SPAN_MAX (32U)

struct fd_opt_vault_spec_ctx {
  uint                     slot_cnt;
  fd_opt_vault_spec_slot_t slots[ FD_OPT_VAULT_MAX_SHARED_ACCTS ];
  fd_exec_spec_bind_t      bind;  /* bind.acct[ s ] <-> slots[ s ] */

  uint                     lamp_span_cnt;
  fd_opt_vault_lamp_span_t lamp_span[ FD_OPT_VAULT_LAMP_SPAN_MAX ];

  fd_runtime_t const *     rt;           /* runtime executing the transaction */
  ulong                    canon_depths; /* bit d: the VM at instruction stack depth d is a canonical token transfer */
};
typedef struct fd_opt_vault_spec_ctx fd_opt_vault_spec_ctx_t;

static FD_TL fd_opt_vault_spec_ctx_t * t_opt_ctx = NULL;

/* Every input-region load and store of a tracked VM, and every address
   a syscall translates in any VM, comes through here.

   A read that overlaps a counter of a token-kind shared account is
   recorded, unless the VM running is a canonical token transfer.
   (Account data is mapped in place, so the field sits at the same
   host address in every VM of the transaction.)

   A read or a write that overlaps the serialized lamports of a
   System-kind shared account is recorded, unless the runtime is
   translating the address for its own CPI bookkeeping. */
static void
opt_vault_vm_access_cb( ulong haddr,
                        ulong sz,
                        uchar is_write ) {
  fd_opt_vault_spec_ctx_t * sc = t_opt_ctx;
  if( FD_UNLIKELY( !sc || !sz ) ) return;

  if( !fd_vm_mvcc_tls_runtime_access ) {
    for( uint i = 0U; i < sc->lamp_span_cnt; i++ ) {
      ulong const lo = sc->lamp_span[ i ].haddr;
      if( haddr < lo + 8UL && haddr + sz > lo ) sc->slots[ sc->lamp_span[ i ].slot ].balance_observed = 1U;
    }
  }

  if( is_write ) return;
  ulong const depth = (ulong)sc->rt->instr.stack_sz;
  if( depth < 64UL && ( (sc->canon_depths >> depth) & 1UL ) ) return;
  for( uint s = 0U; s < sc->slot_cnt; s++ ) {
    fd_opt_vault_spec_slot_t * sl = &sc->slots[ s ];
    if( sl->acct_kind != FD_OPT_VAULT_KIND_TOKEN ) continue;
    ulong const amt = (ulong)sl->priv_buf + FD_OPT_VAULT_SPL_AMT_OFF;
    if( haddr < amt + 8UL && haddr + sz > amt ) sl->balance_observed = 1U;
    if( sl->withheld_off ) {
      ulong const fee = (ulong)sl->priv_buf + sl->withheld_off;
      if( haddr < fee + 8UL && haddr + sz > fee ) sl->balance_observed = 1U;
    }
  }
}

/* Host address of the eight bytes at input region address vaddr of vm,
   0 if they are not inside one region. */
static ulong
opt_vault_input_haddr( fd_vm_t const * vm,
                       ulong           vaddr ) {
  if( FD_UNLIKELY( vaddr < FD_VM_MEM_MAP_INPUT_REGION_START || !vm->input_mem_regions ) ) return 0UL;
  ulong const off = vaddr - FD_VM_MEM_MAP_INPUT_REGION_START;
  for( uint r = 0U; r < vm->input_mem_regions_cnt; r++ ) {
    fd_vm_input_region_t const * reg = &vm->input_mem_regions[ r ];
    if( off >= reg->vaddr_offset && off + 8UL <= reg->vaddr_offset + (ulong)reg->region_sz ) {
      return reg->haddr + (off - reg->vaddr_offset);
    }
  }
  return 0UL;
}

/* Called as each sBPF VM starts.  Returns 1 if the VM must run under
   the tracking interpreter. */
static int
opt_vault_vm_filter_cb( fd_vm_t const * vm ) {
  fd_opt_vault_spec_ctx_t * sc = t_opt_ctx;
  if( FD_UNLIKELY( !sc ) ) return 0;
  if( FD_UNLIKELY( !vm || !vm->instr_ctx || !vm->acc_region_metas ) ) return 1;

  /* The VMs that ran at this depth and deeper are gone, and their
     serialization buffers are being reused */
  uint const depth = (uint)vm->instr_ctx->runtime->instr.stack_sz;
  uint       kept  = 0U;
  for( uint i = 0U; i < sc->lamp_span_cnt; i++ ) {
    if( sc->lamp_span[ i ].depth < depth ) sc->lamp_span[ kept++ ] = sc->lamp_span[ i ];
  }
  sc->lamp_span_cnt = kept;
  sc->canon_depths &= ( depth < 64U ) ? fd_ulong_mask_lsb( (int)depth ) : ULONG_MAX;

  fd_instr_info_t const * instr    = vm->instr_ctx->instr;
  int                     maps_tok = 0;
  int                     maps_sys = 0;
  for( ushort i = 0U; i < instr->acct_cnt; i++ ) {
    fd_acc_t const * acc = vm->acc_region_metas[ i ].acc;
    if( !acc ) continue;
    for( uint s = 0U; s < sc->slot_cnt; s++ ) {
      if( acc != &sc->slots[ s ].staged_acc ) continue;
      if(      sc->slots[ s ].acct_kind == FD_OPT_VAULT_KIND_TOKEN           ) maps_tok = 1;
      else if( sc->slots[ s ].acct_kind == FD_OPT_VAULT_KIND_SYSTEM_LAMPORTS ) maps_sys = 1;
    }
  }
  /* Transfer and TransferChecked of the canonical token programs are
     the one piece of code allowed to look at a credited counter. */
  fd_pubkey_t const * prog_id = NULL;
  int const at_token_id = ( fd_exec_instr_ctx_get_last_program_key( vm->instr_ctx, &prog_id ) == 0 && prog_id &&
                            ( fd_pubkey_eq( prog_id, &g_opt_spl_token_id ) || fd_pubkey_eq( prog_id, &g_opt_token_2022_id ) ) );
  int const canonical   = at_token_id && ( sc->bind.instr_token_kind != FD_EXEC_TOKEN_KIND_NONE ||
                                           __atomic_load_n( &g_opt_trust_test_token, __ATOMIC_RELAXED ) );
  int const transfer    = canonical && depth < 64U && instr->data_sz >= 9U && ( instr->data[ 0 ] == 3U || instr->data[ 0 ] == 12U );
  if( transfer ) sc->canon_depths |= 1UL << depth;

  if( !maps_tok && !maps_sys ) return 0;

  /* A transfer that maps no System-kind shared account has nothing
     left to watch and runs untracked.  Any other VM that maps a shared
     account runs under the tracking interpreter, with the serialized
     lamports of each System-kind shared account on the watch list. */
  if( transfer && !maps_sys ) return 0;

  for( ushort i = 0U; maps_sys && i < instr->acct_cnt; i++ ) {
    fd_acc_t const * acc = vm->acc_region_metas[ i ].acc;
    if( !acc ) continue;
    for( uint s = 0U; s < sc->slot_cnt; s++ ) {
      fd_opt_vault_spec_slot_t * sl = &sc->slots[ s ];
      if( acc != &sl->staged_acc || sl->acct_kind != FD_OPT_VAULT_KIND_SYSTEM_LAMPORTS ) continue;
      ulong const haddr = opt_vault_input_haddr( vm, vm->acc_region_metas[ i ].vm_lamports_addr );
      if( FD_UNLIKELY( !haddr || sc->lamp_span_cnt >= FD_OPT_VAULT_LAMP_SPAN_MAX ) ) {
        sl->balance_observed = 1U; /* cannot watch the field in this VM */
        continue;
      }
      sc->lamp_span[ sc->lamp_span_cnt++ ] = (fd_opt_vault_lamp_span_t){ .haddr = haddr, .slot = s, .depth = depth };
    }
  }

  __atomic_fetch_add( &g_opt_vault_stats.tracked_vms, 1UL, __ATOMIC_RELAXED );
  return 1;
}

/* ============================================================================
 * Cohort (one per wave pool, kept for the pool's lifetime)
 * ============================================================================ */

/* A transaction may make a shared account as long as an account can
   be: a wallet that signs can be allocated in one instruction, and a
   program can grow its account in every instruction.  Its private image
   is written in place, so each has room for that.  It is address space,
   and hardly any of it is ever touched. */
#define FD_OPT_VAULT_PRIV_CAP   (FD_ULONG_ALIGN_UP( FD_RUNTIME_ACC_SZ_MAX + MAX_PERMITTED_DATA_INCREASE + 4096UL, 4096UL ))
#define FD_OPT_VAULT_LA48_LIMIT (1UL << 47)

struct fd_opt_shared_master {
  fd_pubkey_t pubkey;
  uint        acct_kind;
  int         demoted;      /* no longer speculated on in this block */
  uint        dirty_waves;  /* consecutive waves that left it DIRTY */

  /* Wave snapshot */
  uchar       snap_data[ FD_OPT_VAULT_MAX_ACCT_BYTES ];
  ulong       snap_data_len;
  ulong       snap_lamports;
  uchar       snap_owner[ 32 ];
  int         snap_executable;
  ulong       withheld_off; /* TOKEN: offset of the withheld fee, 0 if none */
  ulong       snap_ctr[ 2 ];

  /* Wave progress */
  int         state;        /* FD_OPT_VAULT_STATE_* at the transaction being judged */
  ulong       cur_ctr[ 2 ]; /* committed counters including what the wave has accepted */
  ulong       db_ctr [ 2 ]; /* counters currently in accdb */
};
typedef struct fd_opt_shared_master fd_opt_shared_master_t;

struct __attribute__((aligned(64))) fd_opt_vault_cohort {
  fd_exec_wave_pool_t *        pool;
  fd_bank_t *                  bank;
  fd_txn_p_t const *           txns;
  ulong                        txn_cnt;
  fd_exec_wave_txn_t const *   txn_meta;
  fd_exec_wave_tx_summary_t *  summaries;

  uint                         num_workers;
  int                          workers_woken;
  uint                         shared_cnt;
  fd_opt_shared_master_t       shared[ FD_OPT_VAULT_MAX_SHARED_ACCTS ];

  /* Shared accounts speculated on in the current wave: act_idx[ a ] is
     the index into shared[] of worker slot a. */
  uint                         act_cnt;
  uint                         act_idx[ FD_OPT_VAULT_MAX_SHARED_ACCTS ];
  ulong                        rent_min; /* rent-exempt minimum of an account without data */

  uint                         batch_cnt;
  uint                         batch_txs[ FD_OPT_VAULT_MAX_WORKERS ];
  fd_exec_spec_crew_t          crew;

  fd_opt_vault_spec_ctx_t      worker_ctxs[ FD_OPT_VAULT_MAX_WORKERS ];
  uchar *                      priv_base[ FD_OPT_VAULT_MAX_WORKERS ];
  int                          worker_orig_exec_err[ FD_OPT_VAULT_MAX_WORKERS ];
  ulong                        worker_vm_ticks[ FD_OPT_VAULT_MAX_WORKERS ];
};
typedef struct fd_opt_vault_cohort fd_opt_vault_cohort_t;

#define FD_OPT_VAULT_WORKER_PRIV_SZ (FD_OPT_VAULT_PRIV_CAP * (ulong)FD_OPT_VAULT_MAX_SHARED_ACCTS)

/* Zeroed address space below 2^47 (native code takes account data
   there only), or NULL. */
static uchar *
opt_vault_alloc_la48( ulong sz,
                      uint  slot_hint ) {
  void * hint = (void *)( 0x0000220000000000UL + (ulong)slot_hint * 0x0000000100000000UL );
  for( int tries = 0; tries < 2; tries++ ) {
    void * p = mmap( tries ? NULL : hint, (size_t)sz, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0 );
    if( p == MAP_FAILED ) continue;
    if( (ulong)p + sz <= FD_OPT_VAULT_LA48_LIMIT ) return (uchar *)p;
    munmap( p, (size_t)sz );
  }
  return NULL;
}

static void
opt_vault_cohort_delete( void * _cohort ) {
  fd_opt_vault_cohort_t * cohort = (fd_opt_vault_cohort_t *)_cohort;
  for( uint w = 0U; w < FD_OPT_VAULT_MAX_WORKERS; w++ ) {
    if( cohort->priv_base[ w ] ) munmap( cohort->priv_base[ w ], (size_t)FD_OPT_VAULT_WORKER_PRIV_SZ );
  }
  fd_exec_spec_crew_fini( &cohort->crew );
  free( cohort );
}

static fd_opt_vault_cohort_t *
opt_vault_cohort_acquire( fd_exec_wave_pool_t * pool,
                          uint                  num_workers ) {
  fd_opt_vault_cohort_t * cohort =
      (fd_opt_vault_cohort_t *)fd_exec_wave_pool_ext( pool, FD_EXEC_WAVE_EXT_OPT_VAULT );
  if( FD_UNLIKELY( !cohort ) ) {
    void * mem = NULL;
    if( posix_memalign( &mem, 64UL, sizeof(fd_opt_vault_cohort_t) ) != 0 || !mem ) return NULL;
    memset( mem, 0, sizeof(fd_opt_vault_cohort_t) );
    cohort       = (fd_opt_vault_cohort_t *)mem;
    cohort->pool = pool;
    fd_exec_spec_crew_init( &cohort->crew );
    fd_exec_wave_pool_ext_set( pool, FD_EXEC_WAVE_EXT_OPT_VAULT, cohort, opt_vault_cohort_delete );
  }
  for( uint w = 0U; w < num_workers; w++ ) {
    if( cohort->priv_base[ w ] ) continue;
    uchar * pb = opt_vault_alloc_la48( FD_OPT_VAULT_WORKER_PRIV_SZ, w );
    if( FD_UNLIKELY( !pb ) ) return NULL;
    cohort->priv_base[ w ] = pb;
    for( uint s = 0U; s < FD_OPT_VAULT_MAX_SHARED_ACCTS; s++ ) {
      cohort->worker_ctxs[ w ].slots[ s ].priv_buf     = pb + (ulong)s * FD_OPT_VAULT_PRIV_CAP;
      cohort->worker_ctxs[ w ].slots[ s ].priv_buf_cap = FD_OPT_VAULT_PRIV_CAP;
    }
  }
  return cohort;
}

static inline void
opt_vault_prepare_worker_rt( fd_exec_wave_pool_t * pool,
                             fd_runtime_t *        rt,
                             fd_log_collector_t *  log ) {
  fd_runtime_t const * main_rt = fd_exec_wave_pool_worker_runtime( pool, 0U );
  rt->log.log_collector        = log;
  rt->log.enable_log_collector = main_rt->log.enable_log_collector;
  rt->log.enable_vm_tracing    = 0;
  rt->log.tracing_mem          = NULL;
  rt->log.dumping_mem          = NULL;
  rt->log.capture_ctx          = NULL;
  rt->log.dump_proto_ctx       = NULL;
  rt->log.txn_dump_ctx         = NULL;
  rt->fuzz.enabled             = 1;
  rt->fuzz.reclaim_accounts    = 1;
}

/* Executes batch slot w_idx against private copies of the wave's
   shared accounts. */
static void
opt_vault_exec_spec_slot( void * _cohort,
                          uint   w_idx ) {
  fd_opt_vault_cohort_t *   cohort = (fd_opt_vault_cohort_t *)_cohort;
  uint const                tx_idx = cohort->batch_txs[ w_idx ];
  fd_runtime_t *            rt     = fd_exec_wave_pool_worker_runtime( cohort->pool, w_idx );
  fd_txn_out_t *            out    = fd_exec_wave_pool_worker_txn_out( cohort->pool, w_idx );
  fd_log_collector_t *      log    = fd_exec_wave_pool_worker_log    ( cohort->pool, w_idx );
  fd_opt_vault_spec_ctx_t * sc     = &cohort->worker_ctxs[ w_idx ];

  opt_vault_prepare_worker_rt( cohort->pool, rt, log );

  sc->slot_cnt              = cohort->act_cnt;
  sc->lamp_span_cnt         = 0U;
  sc->canon_depths          = 0UL;
  sc->rt                    = rt;
  sc->bind.cnt              = cohort->act_cnt;
  sc->bind.bound_cnt        = 0U;
  sc->bind.vm_only          = 1;
  sc->bind.instr_token_kind = FD_EXEC_TOKEN_KIND_NONE;

  for( uint a = 0U; a < cohort->act_cnt; a++ ) {
    fd_opt_shared_master_t const * m  = &cohort->shared[ cohort->act_idx[ a ] ];
    fd_opt_vault_spec_slot_t *     sl = &sc->slots[ a ];

    sl->acct_kind        = m->acct_kind;
    sl->idx_in_txn       = -1;
    sl->withheld_off     = m->withheld_off;
    sl->base_data        = m->snap_data;
    sl->base_data_len    = m->snap_data_len;
    sl->base_lamports    = m->snap_lamports;
    memcpy( sl->base_owner, m->snap_owner, 32UL );
    sl->base_executable  = m->snap_executable;
    sl->balance_observed = 0U;

    if( m->snap_data_len > 0UL ) {
      memcpy( sl->priv_buf, m->snap_data, (size_t)m->snap_data_len );
    }
    if( FD_UNLIKELY( sl->priv_dirty_tail > m->snap_data_len ) ) {
      memset( sl->priv_buf + m->snap_data_len, 0, (size_t)(sl->priv_dirty_tail - m->snap_data_len) );
    }
    sl->priv_dirty_tail = m->snap_data_len;

    memset( &sl->staged_acc, 0, sizeof(sl->staged_acc) );
    memcpy( sl->staged_acc.pubkey, m->pubkey.uc,  32UL );
    memcpy( sl->staged_acc.owner,  m->snap_owner, 32UL );
    sl->staged_acc.lamports         = m->snap_lamports;
    sl->staged_acc.executable       = m->snap_executable;
    sl->staged_acc.data_len         = m->snap_data_len;
    sl->staged_acc.data             = sl->priv_buf;
    memcpy( sl->staged_acc.prior_owner, m->snap_owner, 32UL );
    sl->staged_acc.prior_lamports   = m->snap_lamports;
    sl->staged_acc.prior_executable = m->snap_executable;
    sl->staged_acc.prior_data_len   = m->snap_data_len;
    sl->staged_acc.prior_data       = (uchar *)(uintptr_t)m->snap_data;
    sl->staged_acc._writable        = 1;

    sc->bind.acct[ a ].key         = m->pubkey;
    sc->bind.acct[ a ].staged      = &sl->staged_acc;
    sc->bind.acct[ a ].idx_in_txn  = -1;
    sc->bind.acct[ a ].lamports_lo = m->snap_lamports;
  }

  t_opt_ctx                     = sc;
  fd_exec_spec_tls_bind         = &sc->bind;
  fd_vm_mvcc_tls_runtime_access = 0;
  fd_vm_mvcc_tls_access_hook = opt_vault_vm_access_cb;
  fd_vm_mvcc_tls_filter_hook = opt_vault_vm_filter_cb;

  ulong ticks0 = rt->metrics.vm_exec_cum_ticks;
  fd_txn_in_t txn_in = {
    .txn           = &cohort->txns[ tx_idx ],
    .index_in_slot = (ulong)tx_idx,
    .bundle        = { .is_bundle = 0 },
  };
  out->err.is_committable = 1;
  fd_runtime_prepare_and_execute_txn( rt, cohort->bank, &txn_in, out );
  cohort->worker_orig_exec_err[ w_idx ] = out->err.exec_err;
  out->err.exec_err = out->err.txn_err;
  cohort->worker_vm_ticks[ w_idx ] += (rt->metrics.vm_exec_cum_ticks - ticks0);

  fd_vm_mvcc_tls_access_hook = NULL;
  fd_vm_mvcc_tls_filter_hook = NULL;
  fd_exec_spec_tls_bind      = NULL;
  t_opt_ctx                  = NULL;

  for( uint a = 0U; a < cohort->act_cnt; a++ ) {
    fd_opt_vault_spec_slot_t * sl = &sc->slots[ a ];
    sl->idx_in_txn = sc->bind.acct[ a ].idx_in_txn;
    if( sl->staged_acc.data_len > sl->priv_dirty_tail ) sl->priv_dirty_tail = sl->staged_acc.data_len;
  }
}

static void
opt_vault_discard_spec_slot( fd_runtime_t * rt,
                             fd_txn_out_t * out ) {
  if( out->accounts.is_setup && !out->accounts.is_bundle ) {
    fd_accdb_release_ab( rt->accdb,
                         rt->accounts.account_cnt,    rt->accounts.account,
                         rt->accounts.executable_cnt, rt->accounts.executable );
  }
  rt->accounts.account_cnt    = 0UL;
  rt->accounts.executable_cnt = 0UL;
  out->accounts.is_setup      = 0;
}

/* Reads the counters of an account image of the given kind */
static inline void
opt_vault_counters_of( uint          acct_kind,
                       ulong         withheld_off,
                       ulong         lamports,
                       uchar const * data,
                       ulong         out_ctr[ static 2 ] ) {
  out_ctr[ 0 ] = 0UL;
  out_ctr[ 1 ] = 0UL;
  if( acct_kind == FD_OPT_VAULT_KIND_TOKEN ) {
    out_ctr[ 0 ] = FD_LOAD( ulong, data + FD_OPT_VAULT_SPL_AMT_OFF );
    if( withheld_off ) out_ctr[ 1 ] = FD_LOAD( ulong, data + withheld_off );
  } else if( acct_kind == FD_OPT_VAULT_KIND_SYSTEM_LAMPORTS ) {
    out_ctr[ 0 ] = lamports;
  }
}

/* Writes the counter changes accepted so far to accdb, so that accdb
   holds the committed state of every shared account. */
static void
opt_vault_flush_counters( fd_opt_vault_cohort_t * cohort,
                          fd_accdb_t *            accdb,
                          fd_runtime_t *          main_rt ) {
  fd_bank_t * bank = cohort->bank;
  for( uint s = 0U; s < cohort->shared_cnt; s++ ) {
    fd_opt_shared_master_t * m = &cohort->shared[ s ];
    if( m->cur_ctr[ 0 ] == m->db_ctr[ 0 ] && m->cur_ctr[ 1 ] == m->db_ctr[ 1 ] ) continue;

    uchar const * pk_ptr = m->pubkey.uc;
    int           wr_flg = 1;
    fd_acc_t      rw[ 1 ];
    fd_accdb_acquire( accdb, bank->accdb_fork_id, 1UL, &pk_ptr, &wr_flg, rw );

    if( fd_exec_wave_pool_oob_lthash_active( cohort->pool ) ) {
      fd_exec_wave_pool_record_prestate( cohort->pool, &m->pubkey, &rw[ 0 ] );
    }

    if( m->acct_kind == FD_OPT_VAULT_KIND_TOKEN ) {
      FD_TEST( rw[ 0 ].data_len == m->snap_data_len );
      FD_STORE( ulong, rw[ 0 ].data + FD_OPT_VAULT_SPL_AMT_OFF, m->cur_ctr[ 0 ] );
      if( m->withheld_off ) FD_STORE( ulong, rw[ 0 ].data + m->withheld_off, m->cur_ctr[ 1 ] );
    } else {
      FD_TEST( m->acct_kind == FD_OPT_VAULT_KIND_SYSTEM_LAMPORTS );
      rw[ 0 ].lamports = m->cur_ctr[ 0 ];
    }
    rw[ 0 ].commit = 1;

    if( bank->lthash_mode == FD_BANK_LTHASH_MODE_INBAND ) {
      ulong prior_lamports = rw[ 0 ].prior_data ? rw[ 0 ].prior_lamports : 0UL;
      fd_hashes_update_pair( m->pubkey.uc,
                             rw[ 0 ].prior_owner, prior_lamports,   rw[ 0 ].prior_executable, rw[ 0 ].prior_data, rw[ 0 ].prior_data_len,
                             rw[ 0 ].owner,       rw[ 0 ].lamports, rw[ 0 ].executable,       rw[ 0 ].data,       rw[ 0 ].data_len,
                             bank, main_rt->log.capture_ctx );
    } else if( fd_exec_gpu_lthash_active( bank ) ) {
      ulong prior_lamports = rw[ 0 ].prior_data ? rw[ 0 ].prior_lamports : 0UL;
      fd_exec_gpu_lthash_record_pre( bank, m->pubkey.uc, rw[ 0 ].prior_owner, prior_lamports,
                                     rw[ 0 ].prior_executable, rw[ 0 ].prior_data, rw[ 0 ].prior_data_len );
    }

    fd_accdb_release( accdb, 1UL, rw );
    m->db_ctr[ 0 ] = m->cur_ctr[ 0 ];
    m->db_ctr[ 1 ] = m->cur_ctr[ 1 ];
  }
}

/* Takes the wave snapshot of every shared account that is still
   speculated on, and lists them in act_idx.  An account that can no
   longer be speculated on (closed, grown past the limit) is demoted.
   Returns how many were: the wave was put together as if nothing but
   their users' order kept those users apart, and has to be put together
   again. */
static uint
opt_vault_begin_wave( fd_opt_vault_cohort_t * cohort,
                      fd_accdb_t *            accdb ) {
  uint demoted = 0U;
  cohort->act_cnt = 0U;
  for( uint s = 0U; s < cohort->shared_cnt; s++ ) {
    fd_opt_shared_master_t * m = &cohort->shared[ s ];
    if( m->demoted ) continue;
    fd_acc_t ro = fd_accdb_read_one( accdb, cohort->bank->accdb_fork_id, m->pubkey.uc );
    if( FD_UNLIKELY( !ro.lamports || ro.executable || ro.data_len > FD_OPT_VAULT_MAX_ACCT_BYTES ) ) {
      fd_accdb_unread_one( accdb, &ro );
      m->demoted = 1;
      demoted++;
      continue;
    }
    m->snap_lamports   = ro.lamports;
    m->snap_data_len   = ro.data_len;
    m->snap_executable = 0;
    memcpy( m->snap_owner, ro.owner, 32UL );
    if( ro.data_len ) memcpy( m->snap_data, ro.data, (size_t)ro.data_len );
    fd_accdb_unread_one( accdb, &ro );

    m->acct_kind = fd_opt_vault_classify_account( m->snap_owner, m->snap_lamports, 0, m->snap_data, m->snap_data_len, &m->withheld_off );
    opt_vault_counters_of( m->acct_kind, m->withheld_off, m->snap_lamports, m->snap_data, m->snap_ctr );
    for( uint c = 0U; c < 2U; c++ ) {
      m->cur_ctr[ c ] = m->snap_ctr[ c ];
      m->db_ctr [ c ] = m->snap_ctr[ c ];
    }
    m->state = FD_OPT_VAULT_STATE_CLEAN;

    cohort->act_idx[ cohort->act_cnt++ ] = s;
  }
  return demoted;
}

/* After a serial transaction, accdb is the truth: re-derive the state
   of every shared account of the wave from it.  The states say how the
   committed account relates to the snapshot, whatever the order of the
   changes that led there. */
static void
opt_vault_resync_after_serial( fd_opt_vault_cohort_t * cohort,
                               fd_accdb_t *            accdb ) {
  for( uint a = 0U; a < cohort->act_cnt; a++ ) {
    fd_opt_shared_master_t * m = &cohort->shared[ cohort->act_idx[ a ] ];
    if( m->state == FD_OPT_VAULT_STATE_DIRTY ) continue;

    fd_acc_t post = fd_accdb_read_one( accdb, cohort->bank->accdb_fork_id, m->pubkey.uc );
    int state = FD_OPT_VAULT_STATE_DIRTY;
    if( post.lamports &&
        post.data_len == m->snap_data_len &&
        !post.executable &&
        !memcmp( post.owner, m->snap_owner, 32UL ) ) {
      ulong ctr[ 2 ];
      opt_vault_counters_of( m->acct_kind, m->withheld_off, post.lamports, post.data, ctr );
      int const data_same = ( !post.data_len || !memcmp( post.data, m->snap_data, (size_t)post.data_len ) );
      if( post.lamports == m->snap_lamports && data_same ) {
        state = FD_OPT_VAULT_STATE_CLEAN;
      } else if( m->acct_kind == FD_OPT_VAULT_KIND_TOKEN && post.lamports == m->snap_lamports ) {
        /* Equal outside the counters, and no counter lower? */
        ulong const ctr_off[ 2 ] = { FD_OPT_VAULT_SPL_AMT_OFF, m->withheld_off };
        ulong       prev         = 0UL;
        int         rest_same    = 1;
        for( uint c = 0U; c < 2U; c++ ) {
          if( !ctr_off[ c ] ) continue;
          rest_same &= !memcmp( post.data + prev, m->snap_data + prev, ctr_off[ c ] - prev );
          prev = ctr_off[ c ] + 8UL;
        }
        rest_same &= !memcmp( post.data + prev, m->snap_data + prev, m->snap_data_len - prev );
        if( rest_same && ctr[ 0 ] >= m->snap_ctr[ 0 ] && ctr[ 1 ] >= m->snap_ctr[ 1 ] ) state = FD_OPT_VAULT_STATE_CREDITED;
      } else if( m->acct_kind == FD_OPT_VAULT_KIND_SYSTEM_LAMPORTS ) {
        state = ( post.lamports > m->snap_lamports ) ? FD_OPT_VAULT_STATE_CREDITED : FD_OPT_VAULT_STATE_DEBITED;
      }
      if( state != FD_OPT_VAULT_STATE_DIRTY ) {
        m->cur_ctr[ 0 ] = ctr[ 0 ];
        m->cur_ctr[ 1 ] = ctr[ 1 ];
      }
    }
    fd_accdb_unread_one( accdb, &post );
    m->state       = state;
    m->db_ctr[ 0 ] = m->cur_ctr[ 0 ];
    m->db_ctr[ 1 ] = m->cur_ctr[ 1 ];
  }
}

/* Stock serial execution of one transaction on Worker 0 */
static void
opt_vault_exec_serial_w0( fd_opt_vault_cohort_t * cohort,
                          uint                    tx_idx,
                          ulong *                 io_cpu_txns,
                          ulong *                 io_failed_arb,
                          ulong *                 io_vm_ticks,
                          int *                   io_has_err ) {
  fd_runtime_t *       rt   = fd_exec_wave_pool_worker_runtime( cohort->pool, 0U );
  fd_txn_out_t *       out  = fd_exec_wave_pool_worker_txn_out( cohort->pool, 0U );
  fd_log_collector_t * log  = fd_exec_wave_pool_worker_log    ( cohort->pool, 0U );
  fd_bank_t *          bank = cohort->bank;

  opt_vault_prepare_worker_rt( cohort->pool, rt, log );
  ulong ticks0 = rt->metrics.vm_exec_cum_ticks;

  fd_txn_in_t txn_in = {
    .txn           = &cohort->txns[ tx_idx ],
    .index_in_slot = (ulong)tx_idx,
    .bundle        = { .is_bundle = 0 },
  };
  out->err.is_committable = 1;
  fd_runtime_prepare_and_execute_txn( rt, bank, &txn_in, out );
  int res           = out->err.txn_err;
  int orig_exec_err = out->err.exec_err;
  out->err.exec_err = res;
  *io_vm_ticks += (rt->metrics.vm_exec_cum_ticks - ticks0);

  uchar committable = (uchar)!!out->err.is_committable;
  if( FD_UNLIKELY( !committable ) ) {
    fd_runtime_cancel_txn( rt, NULL, NULL, out );
    *io_has_err = 1;
  } else {
    if( fd_exec_wave_pool_oob_lthash_active( cohort->pool ) ) {
      fd_exec_wave_pool_capture_txn_prestates( cohort->pool, out );
    }
    if( FD_UNLIKELY( res != 0 && !out->err.is_noop ) ) {
      for( ushort j = 1U; j < out->accounts.cnt; j++ ) {
        if( out->accounts.is_writable[ j ] && j != out->accounts.nonce_idx_in_txn ) {
          (*io_failed_arb)++;
        }
      }
    }
    fd_runtime_commit_txn( rt, bank, &txn_in, out );
    if( FD_UNLIKELY( !out->err.is_committable ) ) {
      *io_has_err = 1;
      committable = 0U;
    }
  }

  opt_vault_capture_tx_log( (ulong)tx_idx, log );

  cohort->summaries[ tx_idx ] = (fd_exec_wave_tx_summary_t){
    .res         = res,
    .exec_err    = orig_exec_err,
    .custom_err  = res ? out->err.custom_err : 0U,
    .cu_used     = out->details.compute_budget.compute_unit_limit -
                   out->details.compute_budget.compute_meter,
    .committable = committable,
  };
  (*io_cpu_txns)++;
  __atomic_fetch_add( &g_opt_vault_stats.serial_txns_run, 1UL, __ATOMIC_RELAXED );
}

static inline int
opt_vault_is_shared_key( fd_opt_vault_cohort_t const * cohort,
                         fd_pubkey_t const *           pk ) {
  for( uint s = 0U; s < cohort->shared_cnt; s++ ) {
    if( !cohort->shared[ s ].demoted && fd_pubkey_eq( &cohort->shared[ s ].pubkey, pk ) ) return 1;
  }
  return 0;
}

/* Do two transactions carry the same message?  The signatures may
   differ: the status cache goes by the message. */
static inline int
opt_vault_same_msg( fd_txn_p_t const * a,
                    fd_txn_p_t const * b ) {
  fd_txn_t const * ta = TXN( a );
  fd_txn_t const * tb = TXN( b );
  ulong const      sz = fd_txn_msg_sz( ta, a->payload_sz );
  return sz == fd_txn_msg_sz( tb, b->payload_sz ) && !memcmp( a->payload + ta->message_off, b->payload + tb->message_off, sz );
}

/* Can cand_tx join the wave batch[0..cur_k)?  It must not be a barrier,
   must have no read/write conflict with the wave on any account outside
   the shared set, and must not be a copy of a transaction in the wave:
   if their fee payer is shared nothing else keeps the two apart, and
   both would find the status cache without the other. */
static int
opt_vault_can_admit_to_wave( fd_opt_vault_cohort_t const * cohort,
                             uint const *                  batch,
                             uint                          cur_k,
                             uint                          cand_tx ) {
  fd_exec_wave_txn_t const * cm = &cohort->txn_meta[ cand_tx ];
  if( FD_UNLIKELY( cm->is_barrier || cm->acct_cnt == 0U ) ) return 0;

  ulong c_w0[ FD_TXN_ACCT_ADDR_MAX ];
  uchar c_sh[ FD_TXN_ACCT_ADDR_MAX ];
  for( ushort j = 0U; j < cm->acct_cnt; j++ ) {
    memcpy( &c_w0[ j ], cm->keys[ j ].uc, 8UL );
    c_sh[ j ] = (uchar)opt_vault_is_shared_key( cohort, &cm->keys[ j ] );
  }

  for( uint b = 0U; b < cur_k; b++ ) {
    fd_exec_wave_txn_t const * bm = &cohort->txn_meta[ batch[ b ] ];
    if( FD_UNLIKELY( c_sh[ 0 ] && fd_pubkey_eq( &cm->keys[ 0 ], &bm->keys[ 0 ] ) &&
                     opt_vault_same_msg( &cohort->txns[ cand_tx ], &cohort->txns[ batch[ b ] ] ) ) ) return 0;
    for( ushort j = 0U; j < cm->acct_cnt; j++ ) {
      if( c_sh[ j ] ) continue;
      int const c_wr = (j == 0U) || (cm->is_writable[ j ] != 0U);
      ulong const cw = c_w0[ j ];
      for( ushort m = 0U; m < bm->acct_cnt; m++ ) {
        ulong bw = 0UL;
        memcpy( &bw, bm->keys[ m ].uc, 8UL );
        if( cw != bw ) continue;
        int const b_wr = (m == 0U) || (bm->is_writable[ m ] != 0U);
        if( (c_wr || b_wr) && fd_pubkey_eq( &cm->keys[ j ], &bm->keys[ m ] ) ) return 0;
      }
    }
  }
  return 1;
}

/* Finds up to FD_OPT_VAULT_MAX_SHARED_ACCTS hot shared accounts: write
   locked (the fee payer included) by at least 4 transactions, owned by
   the SPL Token, Token-2022 or System program, non-executable and at
   most 512 bytes.  Returns 0 unless the hottest of them is write
   locked by at least a quarter of the block.  For measuring the engine
   on blocks it would decline, EMBERDANCER_OPT_VAULT_MIN_SHARE_PCT sets
   that share and EMBERDANCER_OPT_VAULT_KINDS ("tok" or "sys") limits
   the shared set to token or to System accounts. */
static uint
opt_vault_discover_shared_accts( fd_accdb_t *               accdb,
                                 fd_bank_t const *          bank,
                                 fd_exec_wave_txn_t const * txn_meta,
                                 ulong                      txn_cnt,
                                 fd_pubkey_t                out_keys[ static FD_OPT_VAULT_MAX_SHARED_ACCTS ] ) {
  if( txn_cnt < 4UL ) return 0U;

  #define OPT_SCAN_CAP  (2048U)
  #define OPT_SCAN_MASK (OPT_SCAN_CAP - 1U)
  struct {
    uint        used;
    uint        wr_cnt;
    fd_pubkey_t key;
  } tab[ OPT_SCAN_CAP ];
  memset( tab, 0, sizeof(tab) );

  uint max_any = 0U;
  for( ulong i = 0UL; i < txn_cnt; i++ ) {
    fd_exec_wave_txn_t const * m = &txn_meta[ i ];
    if( FD_UNLIKELY( m->is_barrier ) ) return 0U;
    for( ushort j = 0U; j < m->acct_cnt; j++ ) {
      if( j && !m->is_writable[ j ] ) continue;
      fd_pubkey_t const * pk = &m->keys[ j ];
      ulong w0 = 0UL, w1 = 0UL;
      memcpy( &w0, pk->uc,        8UL );
      memcpy( &w1, pk->uc + 16UL, 8UL );
      uint idx = (uint)((w0 ^ (w1 * 0x9e3779b97f4a7c15UL)) >> 32U) & OPT_SCAN_MASK;
      for( uint p = 0U; p < 16U; p++ ) {
        uint s = (idx + p) & OPT_SCAN_MASK;
        if( !tab[ s ].used ) {
          tab[ s ].used   = 1U;
          tab[ s ].wr_cnt = 1U;
          tab[ s ].key    = *pk;
          if( !max_any ) max_any = 1U;
          break;
        }
        if( fd_pubkey_eq( &tab[ s ].key, pk ) ) {
          if( ++tab[ s ].wr_cnt > max_any ) max_any = tab[ s ].wr_cnt;
          break;
        }
      }
    }
  }
  if( (ulong)max_any * 100UL < txn_cnt * g_opt_min_share_pct ) return 0U;

  fd_pubkey_t cand_keys[ FD_OPT_VAULT_MAX_SHARED_ACCTS ];
  uint        cand_cnts[ FD_OPT_VAULT_MAX_SHARED_ACCTS ];
  uint        found    = 0U;
  uint        max_freq = 0U;

  for( uint s = 0U; s < OPT_SCAN_CAP; s++ ) {
    if( !tab[ s ].used || tab[ s ].wr_cnt < 4U ) continue;

    fd_acc_t ro = fd_accdb_read_one( accdb, bank->accdb_fork_id, tab[ s ].key.uc );
    int eligible = 0;
    if( ro.lamports > 0UL && !ro.executable && ro.data_len <= FD_OPT_VAULT_MAX_ACCT_BYTES ) {
      int is_tok = !memcmp( ro.owner, g_opt_spl_token_id.uc,  32UL ) ||
                   !memcmp( ro.owner, g_opt_token_2022_id.uc, 32UL );
      if( is_tok ) {
        eligible = ( g_opt_share_tok && ro.data_len >= FD_OPT_VAULT_SPL_TOKEN_LEN && ro.data &&
                     ro.data[ FD_OPT_VAULT_SPL_STATE_OFF ] == 1U );
      } else {
        eligible = ( g_opt_share_sys && ro.data_len == 0UL && !memcmp( ro.owner, fd_solana_system_program_id.uc, 32UL ) );
      }
    }
    fd_accdb_unread_one( accdb, &ro );
    if( !eligible ) continue;

    if( tab[ s ].wr_cnt > max_freq ) max_freq = tab[ s ].wr_cnt;

    if( found < FD_OPT_VAULT_MAX_SHARED_ACCTS ) {
      cand_keys[ found ] = tab[ s ].key;
      cand_cnts[ found ] = tab[ s ].wr_cnt;
      found++;
    } else {
      uint min_pos = 0U;
      for( uint k = 1U; k < FD_OPT_VAULT_MAX_SHARED_ACCTS; k++ ) {
        if( cand_cnts[ k ] < cand_cnts[ min_pos ] ) min_pos = k;
      }
      if( tab[ s ].wr_cnt > cand_cnts[ min_pos ] ) {
        cand_keys[ min_pos ] = tab[ s ].key;
        cand_cnts[ min_pos ] = tab[ s ].wr_cnt;
      }
    }
  }
  #undef OPT_SCAN_CAP
  #undef OPT_SCAN_MASK

  if( found == 0U || (ulong)max_freq * 100UL < txn_cnt * g_opt_min_share_pct ) return 0U;

  for( uint i = 0U; i < found; i++ ) out_keys[ i ] = cand_keys[ i ];
  return found;
}

/* ============================================================================
 * Block census (diagnostic)
 * ============================================================================ */

/* With EMBERDANCER_OPT_VAULT_CENSUS=1, prints for each block how long
   its longest chain of conflicting transactions is, and how long it
   would be if the accounts this engine can absorb did not conflict:
   every account that at least two transactions write lock (the fee
   payer included) and that is, at the start of the block, a System
   account without data (sys), a token account (tok), or either (both).
   Accounts are read as the scheduler sees them, lookup tables
   resolved.  Nothing is executed. */

#define OPT_CENSUS_TAB_CAP (1UL << 17)

struct fd_opt_census_ent {
  fd_pubkey_t key;
  uint        used;
  uint        wr_cnt;
  uint        kind;       /* FD_OPT_VAULT_KIND_*, valid once classed */
  uint        classed;
  uint        has_fee;    /* TOKEN with a withheld fee */
  uint        ext;        /* TOKEN longer than the base layout */
  uint        tok_owned;  /* owned by a token program */
  uint        w_lvl[ 4 ]; /* level of the last writer, per variant, plus 1 (0: none) */
  uint        r_lvl[ 4 ]; /* highest level of a reader since, plus 1 */
};
typedef struct fd_opt_census_ent fd_opt_census_ent_t;

static fd_opt_census_ent_t *
opt_census_find( fd_opt_census_ent_t * tab,
                 fd_pubkey_t const *   pk ) {
  ulong h = fd_hash( 0UL, pk->uc, 32UL ) & (OPT_CENSUS_TAB_CAP - 1UL);
  for(;;) {
    fd_opt_census_ent_t * e = &tab[ h ];
    if( !e->used ) { e->used = 1U; e->key = *pk; return e; }
    if( fd_pubkey_eq( &e->key, pk ) ) return e;
    h = (h + 1UL) & (OPT_CENSUS_TAB_CAP - 1UL);
  }
}

static void
opt_vault_census( fd_accdb_t *               accdb,
                  fd_bank_t const *          bank,
                  fd_exec_wave_txn_t const * txn_meta,
                  ulong                      txn_cnt ) {
  fd_opt_census_ent_t * tab = (fd_opt_census_ent_t *)calloc( OPT_CENSUS_TAB_CAP, sizeof(fd_opt_census_ent_t) );
  if( FD_UNLIKELY( !tab ) ) return;

  ulong key_cnt = 0UL;
  for( ulong i = 0UL; i < txn_cnt; i++ ) {
    fd_exec_wave_txn_t const * m = &txn_meta[ i ];
    if( m->is_barrier ) continue;
    for( ushort j = 0U; j < m->acct_cnt; j++ ) {
      if( FD_UNLIKELY( key_cnt * 2UL >= OPT_CENSUS_TAB_CAP ) ) { free( tab ); return; }
      fd_opt_census_ent_t * e = opt_census_find( tab, &m->keys[ j ] );
      if( !e->wr_cnt && !e->classed ) { e->classed = 2U; key_cnt++; } /* seen */
      if( !j || m->is_writable[ j ] ) e->wr_cnt++;
    }
  }

  /* Class every account at least two transactions write lock */
  ulong n_sys = 0UL, n_tok = 0UL, n_tok_ext = 0UL, n_tok_fee = 0UL, n_tok_refused = 0UL, n_other = 0UL;
  for( ulong h = 0UL; h < OPT_CENSUS_TAB_CAP; h++ ) {
    fd_opt_census_ent_t * e = &tab[ h ];
    e->classed = 0U;
    if( !e->used || e->wr_cnt < 2U ) continue;
    fd_acc_t ro = fd_accdb_read_one( accdb, bank->accdb_fork_id, e->key.uc );
    ulong woff = 0UL;
    e->kind      = ( ro.lamports && ro.data_len <= FD_OPT_VAULT_MAX_ACCT_BYTES )
                 ? fd_opt_vault_classify_account( ro.owner, ro.lamports, ro.executable, ro.data, ro.data_len, &woff )
                 : FD_OPT_VAULT_KIND_EXACT;
    e->has_fee   = (uint)!!woff;
    e->ext       = (uint)( e->kind == FD_OPT_VAULT_KIND_TOKEN && ro.data_len > FD_OPT_VAULT_SPL_TOKEN_LEN );
    e->tok_owned = (uint)( ro.lamports && ( !memcmp( ro.owner, g_opt_spl_token_id.uc, 32UL ) || !memcmp( ro.owner, g_opt_token_2022_id.uc, 32UL ) ) );
    fd_accdb_unread_one( accdb, &ro );
    e->classed = 1U;
    if(      e->kind == FD_OPT_VAULT_KIND_SYSTEM_LAMPORTS ) n_sys++;
    else if( e->kind == FD_OPT_VAULT_KIND_TOKEN ) { n_tok++; n_tok_ext += e->ext; n_tok_fee += e->has_fee; }
    else if( e->tok_owned ) n_tok_refused++;
    else                    n_other++;
  }

  /* Longest conflict chain: variant 0 as is, 1 without sys, 2 without
     tok, 3 without either */
  uint  depth[ 4 ] = {0};
  uint  floor[ 4 ] = {0};
  ulong touch_sys = 0UL, touch_tok = 0UL;
  for( ulong i = 0UL; i < txn_cnt; i++ ) {
    fd_exec_wave_txn_t const * m = &txn_meta[ i ];
    if( FD_UNLIKELY( m->is_barrier ) ) {
      for( uint v = 0U; v < 4U; v++ ) { depth[ v ]++; floor[ v ] = depth[ v ]; }
      continue;
    }
    uint lvl[ 4 ] = { floor[ 0 ], floor[ 1 ], floor[ 2 ], floor[ 3 ] };
    int  t_sys = 0, t_tok = 0;
    fd_opt_census_ent_t * ents[ FD_TXN_ACCT_ADDR_MAX ];
    for( ushort j = 0U; j < m->acct_cnt; j++ ) {
      fd_opt_census_ent_t * e = opt_census_find( tab, &m->keys[ j ] );
      ents[ j ] = e;
      int const wr  = ( !j || m->is_writable[ j ] );
      int const sys = ( e->classed && e->kind == FD_OPT_VAULT_KIND_SYSTEM_LAMPORTS );
      int const tok = ( e->classed && e->kind == FD_OPT_VAULT_KIND_TOKEN );
      t_sys |= sys; t_tok |= tok;
      for( uint v = 0U; v < 4U; v++ ) {
        if( ( sys && (v & 1U) ) || ( tok && (v & 2U) ) ) continue;
        lvl[ v ] = fd_uint_max( lvl[ v ], e->w_lvl[ v ] );
        if( wr ) lvl[ v ] = fd_uint_max( lvl[ v ], e->r_lvl[ v ] );
      }
    }
    touch_sys += (ulong)t_sys; touch_tok += (ulong)t_tok;
    for( ushort j = 0U; j < m->acct_cnt; j++ ) {
      fd_opt_census_ent_t * e = ents[ j ];
      int const wr = ( !j || m->is_writable[ j ] );
      for( uint v = 0U; v < 4U; v++ ) {
        if( wr ) { e->w_lvl[ v ] = lvl[ v ] + 1U; e->r_lvl[ v ] = 0U; }
        else     e->r_lvl[ v ] = fd_uint_max( e->r_lvl[ v ], lvl[ v ] + 1U );
      }
    }
    for( uint v = 0U; v < 4U; v++ ) depth[ v ] = fd_uint_max( depth[ v ], lvl[ v ] + 1U );
  }

  fprintf( stderr,
           "optv_census slot %lu tx %lu shared_sys %lu shared_tok %lu tok_ext %lu tok_fee %lu tok_refused %lu shared_other %lu "
           "tx_on_sys %lu tx_on_tok %lu depth %u depth_no_sys %u depth_no_tok %u depth_no_both %u\n",
           bank->f.slot, txn_cnt, n_sys, n_tok, n_tok_ext, n_tok_fee, n_tok_refused, n_other,
           touch_sys, touch_tok, depth[ 0 ], depth[ 1 ], depth[ 2 ], depth[ 3 ] );
  free( tab );
}

/* ============================================================================
 * Block executor
 * ============================================================================ */

int
fd_exec_opt_vault_try_execute_block( fd_exec_wave_pool_t *        pool,
                                     fd_bank_t *                  bank,
                                     fd_txn_p_t const *           txn_ptrs,
                                     ulong                        txn_cnt,
                                     fd_exec_wave_txn_t const *   txn_meta,
                                     fd_exec_wave_tx_summary_t *  summaries,
                                     ulong *                      out_cpu_txns_done,
                                     ulong *                      out_failed_arb_demoted,
                                     ulong *                      out_vm_cpu_ticks,
                                     int *                        out_all_committable ) {
  opt_vault_ensure_init();
  if( FD_UNLIKELY( g_opt_census ) ) opt_vault_census( fd_exec_wave_pool_main_accdb( pool ), bank, txn_meta, txn_cnt );
  if( !fd_exec_opt_vault_get_enabled() ) return 0;

  uint num_workers = fd_exec_wave_pool_worker_cnt( pool );
  if( num_workers <= 1U ) return 0;
  if( num_workers > FD_OPT_VAULT_MAX_WORKERS ) num_workers = FD_OPT_VAULT_MAX_WORKERS;

  fd_accdb_t * accdb = fd_exec_wave_pool_main_accdb( pool );
  fd_pubkey_t  shared_keys[ FD_OPT_VAULT_MAX_SHARED_ACCTS ];
  uint const   shared_cnt = opt_vault_discover_shared_accts( accdb, bank, txn_meta, txn_cnt, shared_keys );
  if( shared_cnt == 0U ) return 0;

  fd_opt_vault_cohort_t * cohort = opt_vault_cohort_acquire( pool, num_workers );
  if( FD_UNLIKELY( !cohort ) ) return 0;

  cohort->bank          = bank;
  cohort->txns          = txn_ptrs;
  cohort->txn_cnt       = txn_cnt;
  cohort->txn_meta      = txn_meta;
  cohort->summaries     = summaries;
  cohort->num_workers   = num_workers;
  cohort->workers_woken = 0;
  cohort->shared_cnt    = shared_cnt;
  cohort->rent_min      = fd_rent_exempt_minimum_balance( &bank->f.rent, 0UL );
  memset( cohort->shared, 0, sizeof(cohort->shared) );
  for( uint s = 0U; s < shared_cnt; s++ ) cohort->shared[ s ].pubkey = shared_keys[ s ];
  memset( cohort->worker_vm_ticks, 0, sizeof(cohort->worker_vm_ticks) );

  /* Decline unless the block opens with a wave at least two wide: if
     the transactions also conflict on something outside the shared
     set, another executor does better. */
  {
    uint probe[ 2 ];
    uint probe_cnt = 0U;
    for( uint i = 0U; i < (uint)txn_cnt && i < 16U && probe_cnt < 2U; i++ ) {
      if( opt_vault_can_admit_to_wave( cohort, probe, probe_cnt, i ) ) probe[ probe_cnt++ ] = i;
      else                                                           probe_cnt = 0U;
    }
    if( probe_cnt < 2U ) return 0;
  }

  if( FD_UNLIKELY( g_opt_trace ) ) {
    for( uint s = 0U; s < shared_cnt; s++ ) {
      FD_BASE58_ENCODE_32_BYTES( shared_keys[ s ].uc, key_b58 );
      fprintf( stderr, "optv_shared slot %lu idx %u key %s\n", bank->f.slot, s, key_b58 );
    }
  }

  __atomic_fetch_add( &g_opt_vault_stats.opt_blocks,            1UL,               __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_opt_vault_stats.shared_accts_detected, (ulong)shared_cnt, __ATOMIC_RELAXED );

  /* A runtime keeps the sysvars of the bank it last executed for, by
     bank sequence number.  This block's sysvars were written after the
     bank got its number (and a replay harness reuses numbers), so every
     worker reloads them at its first transaction of the block. */
  for( uint w = 0U; w < num_workers; w++ ) fd_exec_wave_pool_worker_runtime( pool, w )->sysvar_bank_seq = 0UL;

  ulong          cpu_txns   = 0UL;
  ulong          failed_arb = 0UL;
  ulong          vm_ticks   = 0UL;
  int            has_err    = 0;
  fd_runtime_t * main_rt    = fd_exec_wave_pool_worker_runtime( pool, 0U );

  uint cursor = 0U;
  while( (ulong)cursor < txn_cnt ) {
    /* Transactions of a wave may meet on shared accounts only.  Which
       accounts those are is known once their snapshots are taken: one
       that an earlier transaction closed or grew is an ordinary account
       from here on, and two of its writers do not belong in one wave. */
    uint bcnt;
    do {
      bcnt = 0U;
      while( bcnt < num_workers && (ulong)(cursor + bcnt) < txn_cnt ) {
        uint cand = cursor + bcnt;
        if( !opt_vault_can_admit_to_wave( cohort, cohort->batch_txs, bcnt, cand ) ) break;
        cohort->batch_txs[ bcnt++ ] = cand;
      }
    } while( bcnt >= 2U && opt_vault_begin_wave( cohort, accdb ) );

    if( bcnt < 2U ) {
      opt_vault_exec_serial_w0( cohort, cursor, &cpu_txns, &failed_arb, &vm_ticks, &has_err );
      cursor++;
      continue;
    }

    if( !cohort->workers_woken ) {
      fd_exec_spec_crew_begin( &cohort->crew, opt_vault_exec_spec_slot, cohort );
      fd_exec_wave_pool_wake_spec( pool, fd_exec_spec_crew_worker_main, &cohort->crew );
      cohort->workers_woken = 1;
    }
    cohort->batch_cnt = bcnt;
    fd_exec_spec_crew_dispatch( &cohort->crew, bcnt );
    if( FD_UNLIKELY( g_opt_trace ) ) {
      fprintf( stderr, "optv_wave slot %lu first %u cnt %u act", bank->f.slot, cursor, bcnt );
      for( uint a = 0U; a < cohort->act_cnt; a++ ) fprintf( stderr, " %u:%u", cohort->act_idx[ a ], cohort->shared[ cohort->act_idx[ a ] ].acct_kind );
      fprintf( stderr, "\n" );
    }

    __atomic_fetch_add( &g_opt_vault_stats.opt_waves,            1UL,         __ATOMIC_RELAXED );
    __atomic_fetch_add( &g_opt_vault_stats.speculative_txns_run, (ulong)bcnt, __ATOMIC_RELAXED );

    /* ---- Accept or reject, strictly in transaction order ---- */
    ulong const val_t0         = opt_vault_now_ns();
    ulong       wave_unchanged = 0UL;
    ulong       wave_credits   = 0UL;
    ulong       wave_debits    = 0UL;
    ulong       wave_accepted  = 0UL;

    for( uint w = 0U; w < bcnt; w++ ) {
      uint const                tidx = cohort->batch_txs[ w ];
      fd_runtime_t *            wrt  = fd_exec_wave_pool_worker_runtime( pool, w );
      fd_txn_out_t *            wout = fd_exec_wave_pool_worker_txn_out( pool, w );
      fd_log_collector_t *      wlog = fd_exec_wave_pool_worker_log    ( pool, w );
      fd_opt_vault_spec_ctx_t * sc   = &cohort->worker_ctxs[ w ];

      uchar committable = (uchar)!!wout->err.is_committable;
      int   res         = wout->err.txn_err;
      int   reject      = 0;

      ulong delta[ FD_OPT_VAULT_MAX_SHARED_ACCTS ][ 2 ];
      int   verdict[ FD_OPT_VAULT_MAX_SHARED_ACCTS ];
      uint  tx_unchanged = 0U;
      uint  tx_credits   = 0U;
      uint  tx_debits    = 0U;
      for( uint a = 0U; a < cohort->act_cnt; a++ ) verdict[ a ] = FD_OPT_VAULT_VALID_UNCHANGED;

      /* The fee payer paid if the transaction got as far as executing
         or failing to load; a no-op charges nothing.  Does any
         instruction name the fee payer? */
      int const fee_paid    = ( committable && !wout->err.is_noop );
      int       payer_named = 0;
      {
        fd_txn_t const * txn     = TXN( &txn_ptrs[ tidx ] );
        uchar const *    payload = txn_ptrs[ tidx ].payload;
        for( ushort k = 0U; k < txn->instr_cnt && !payer_named; k++ ) {
          if( txn->instr[ k ].program_id == FD_FEE_PAYER_TXN_IDX ) payer_named = 1;
          uchar const * ix_accts = fd_txn_get_instr_accts( &txn->instr[ k ], payload );
          for( ushort j = 0U; j < txn->instr[ k ].acct_cnt; j++ ) {
            if( ix_accts[ j ] == FD_FEE_PAYER_TXN_IDX ) { payer_named = 1; break; }
          }
        }
      }

      /* An uncommittable transaction that is not at the head of the
         wave is judged again by the serial path, as is any transaction
         that needs the stock commit path on a shared account (durable
         nonce rollback, vote/stake cache). */
      if( FD_UNLIKELY( !committable && w > 0U ) ) reject = FD_OPT_VAULT_REJECT_STALE;

      for( uint a = 0U; a < cohort->act_cnt && !reject; a++ ) {
        fd_opt_shared_master_t const * m   = &cohort->shared[ cohort->act_idx[ a ] ];
        fd_opt_vault_spec_slot_t const * sl = &sc->slots[ a ];
        int const idx = sl->idx_in_txn;
        if( idx < 0 ) {
          /* Not bound: either the transaction does not name the account,
             or it failed at load time, where it still weighed the
             account's length and lamports as the snapshot had them. */
          if( FD_UNLIKELY( m->state == FD_OPT_VAULT_STATE_DIRTY ) ) {
            fd_exec_wave_txn_t const * tm = &txn_meta[ tidx ];
            for( ushort j = 0U; j < tm->acct_cnt; j++ ) {
              if( fd_pubkey_eq( &tm->keys[ j ], &m->pubkey ) ) { reject = FD_OPT_VAULT_REJECT_STALE; break; }
            }
          }
          continue;
        }
        if( FD_UNLIKELY( wout->accounts.nonce_idx_in_txn == (ulong)idx ||
                         wout->accounts.stake_update[ idx ] ||
                         wout->accounts.vote_update [ idx ] ) ) {
          reject = FD_OPT_VAULT_REJECT_CHANGED;
          break;
        }
        if( FD_UNLIKELY( !committable ) ) continue; /* head of wave: cancelled below, nothing to judge */

        int const is_payer = ( idx == (int)FD_FEE_PAYER_TXN_IDX );
        fd_opt_vault_tx_view_t view = {
          .state        = m->state,
          .failed       = ( res != 0 ),
          .touched      = ( wout->accounts.is_writable[ idx ] && wout->accounts.touched[ idx ] ),
          .fee_payer    = ( is_payer && fee_paid ),
          .named        = ( !is_payer || payer_named ),
          .fee_lamports = wout->accounts.fee_payer_rollback_lamports,
          .lamports_lo  = sc->bind.acct[ a ].lamports_lo,
          .rent_min     = cohort->rent_min,
          .cur          = { m->cur_ctr[ 0 ], m->cur_ctr[ 1 ] },
        };
        int vrc = fd_opt_vault_validate_account( sl, &view, delta[ a ] );
        verdict[ a ] = vrc;
        if( FD_UNLIKELY( vrc < 0 ) )                reject = vrc;
        else if( vrc == FD_OPT_VAULT_VALID_CREDIT ) tx_credits++;
        else if( vrc == FD_OPT_VAULT_VALID_DEBIT  ) tx_debits++;
        else                                        tx_unchanged++;
      }

      if( FD_UNLIKELY( g_opt_trace ) ) {
        fprintf( stderr, "optv_tx slot %lu tx %u res %d reject %d verdicts", bank->f.slot, tidx, res, reject );
        for( uint a = 0U; a < cohort->act_cnt; a++ ) {
          fprintf( stderr, " %u:%d:%d:%u", cohort->act_idx[ a ], sc->slots[ a ].idx_in_txn, verdict[ a ], (uint)sc->slots[ a ].balance_observed );
        }
        fprintf( stderr, "\n" );
      }

      if( FD_LIKELY( !reject ) ) {
        if( FD_UNLIKELY( !committable ) ) {
          fd_runtime_cancel_txn( wrt, NULL, NULL, wout );
          has_err = 1;
        } else {
          if( fd_exec_wave_pool_oob_lthash_active( pool ) ) {
            fd_exec_wave_pool_capture_txn_prestates( pool, wout );
          }
          if( res != 0 && !wout->err.is_noop ) {
            for( ushort j = 1U; j < wout->accounts.cnt; j++ ) {
              if( wout->accounts.is_writable[ j ] && j != wout->accounts.nonce_idx_in_txn ) failed_arb++;
            }
          }
          fd_runtime_commit_txn( wrt, bank, &(fd_txn_in_t){ .txn=&txn_ptrs[tidx], .index_in_slot=tidx }, wout );
          if( FD_UNLIKELY( !wout->err.is_committable ) ) {
            has_err     = 1;
            committable = 0U;
          } else {
            for( uint a = 0U; a < cohort->act_cnt; a++ ) {
              fd_opt_shared_master_t * m = &cohort->shared[ cohort->act_idx[ a ] ];
              if( verdict[ a ] == FD_OPT_VAULT_VALID_CREDIT ) {
                m->cur_ctr[ 0 ] += delta[ a ][ 0 ];
                m->cur_ctr[ 1 ] += delta[ a ][ 1 ];
                if( delta[ a ][ 0 ] | delta[ a ][ 1 ] ) m->state = FD_OPT_VAULT_STATE_CREDITED;
              } else if( verdict[ a ] == FD_OPT_VAULT_VALID_DEBIT ) {
                m->cur_ctr[ 0 ] -= delta[ a ][ 0 ];
                m->state         = FD_OPT_VAULT_STATE_DEBITED;
              }
            }
            wave_unchanged += (ulong)tx_unchanged;
            wave_credits   += (ulong)tx_credits;
            wave_debits    += (ulong)tx_debits;
          }
        }

        opt_vault_capture_tx_log( (ulong)tidx, wlog );

        summaries[ tidx ] = (fd_exec_wave_tx_summary_t){
          .res         = res,
          .exec_err    = cohort->worker_orig_exec_err[ w ],
          .custom_err  = res ? wout->err.custom_err : 0U,
          .cu_used     = wout->details.compute_budget.compute_unit_limit -
                         wout->details.compute_budget.compute_meter,
          .committable = committable,
        };
        cpu_txns++;
        wave_accepted++;
      } else {
        /* Discard, write pending credits back so accdb is the committed
           state, re-execute serially, and re-derive the shared states. */
        opt_vault_discard_spec_slot( wrt, wout );

        if( reject == FD_OPT_VAULT_REJECT_CHANGED || reject == FD_OPT_VAULT_REJECT_DEBIT ||
            reject == FD_OPT_VAULT_REJECT_CREDIT  || reject == FD_OPT_VAULT_REJECT_U64_OVERFLOW ||
            reject == FD_OPT_VAULT_REJECT_FUNDS ) {
          __atomic_fetch_add( &g_opt_vault_stats.changed_fallbacks, 1UL, __ATOMIC_RELAXED );
        } else {
          __atomic_fetch_add( &g_opt_vault_stats.stale_fallbacks, 1UL, __ATOMIC_RELAXED );
        }

        opt_vault_flush_counters( cohort, accdb, main_rt );
        opt_vault_exec_serial_w0( cohort, tidx, &cpu_txns, &failed_arb, &vm_ticks, &has_err );
        opt_vault_resync_after_serial( cohort, accdb );
      }
    }

    opt_vault_flush_counters( cohort, accdb, main_rt );

    /* A shared account that keeps ending waves DIRTY is not behaving
       like a vault or a collector in this block: stop speculating on
       it, so that its users queue behind each other instead. */
    for( uint a = 0U; a < cohort->act_cnt; a++ ) {
      fd_opt_shared_master_t * m = &cohort->shared[ cohort->act_idx[ a ] ];
      if( m->state == FD_OPT_VAULT_STATE_DIRTY ) {
        if( ++m->dirty_waves >= 3U ) m->demoted = 1;
      } else {
        m->dirty_waves = 0U;
      }
    }

    ulong const val_dt = opt_vault_now_ns() - val_t0;
    __atomic_fetch_add( &g_opt_vault_stats.parallel_committed_txns, wave_accepted,  __ATOMIC_RELAXED );
    __atomic_fetch_add( &g_opt_vault_stats.unchanged_checks_ok,     wave_unchanged, __ATOMIC_RELAXED );
    __atomic_fetch_add( &g_opt_vault_stats.credit_merges,           wave_credits,   __ATOMIC_RELAXED );
    __atomic_fetch_add( &g_opt_vault_stats.debit_merges,            wave_debits,    __ATOMIC_RELAXED );
    __atomic_fetch_add( &g_opt_vault_stats.validator_cum_ns,        val_dt,         __ATOMIC_RELAXED );

    cursor += bcnt;
  }

  for( uint w = 0U; w < num_workers; w++ ) vm_ticks += cohort->worker_vm_ticks[ w ];

  if( cohort->workers_woken ) {
    fd_exec_spec_crew_stop( &cohort->crew );
    fd_exec_wave_pool_join_spec( pool );
  }

  *out_cpu_txns_done      = cpu_txns;
  *out_failed_arb_demoted = failed_arb;
  *out_vm_cpu_ticks       = vm_ticks;
  *out_all_committable    = !has_err;
  return 1;
}
