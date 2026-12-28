#define _GNU_SOURCE
#include "fd_exec_conveyor.h"
#include "fd_emberdancer_cfg.h"
#include "fd_accdb_svm.h"
#include "trjitt_token.h"
#include "fd_borrowed_account.h"
#include "fd_exec_gpu.h"
#include "fd_executor.h"
#include "fd_hashes.h"
#include "fd_runtime_helpers.h"
#include "fd_system_ids.h"
#include "program/fd_bpf_loader_program.h"
#include "sysvar/fd_sysvar_cache.h"
#include "sysvar/fd_sysvar_epoch_schedule.h"
#include "../progcache/fd_progcache_rec.h"
#include "../progcache/fd_progcache_user.h"
#include "../log_collector/fd_log_collector.h"
#include "../vm/fd_vm_private.h"
#include "tests/fd_dump_pb.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/sha256/fd_sha256.h"

#ifdef __AVX2__
#include <immintrin.h>
#endif

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

/* ============================================================================
 * Global Configuration, Canonical Program Identities & Atomic Telemetry
 * ============================================================================ */

FD_TL fd_exec_spec_bind_t * fd_exec_spec_tls_bind = NULL;

/* Conveyor state of the speculative transaction running on this thread
   (NULL outside conveyor speculation). */
static FD_TL fd_conveyor_spec_ctx_t * t_conveyor_spec_ctx = NULL;

static pthread_once_t g_conveyor_once   = PTHREAD_ONCE_INIT;
static int            g_conveyor_inited = 0;

static fd_pubkey_t g_spl_token_id;
static fd_pubkey_t g_token_2022_id;
static fd_pubkey_t g_spl_native_mint;
static fd_pubkey_t g_t22_native_mint;
static ulong       g_spl_token_w0  = 0UL;
static ulong       g_token_2022_w0 = 0UL;

/* Exact relocated progcache rodata SHA-256 digests of canonical mainnet
   spl_token.so (entry_pc=225, rodata_sz=105744, sbpf_v0) and
   spl_token_2022.so (entry_pc=39404, rodata_sz=576816, sbpf_v0). */
static uchar const g_canonical_spl_token_reloc_sha256[ 32 ] = {
  0xf4U,0x8cU,0xbeU,0xa7U,0xf4U,0x83U,0xa2U,0xe2U,
  0x51U,0xcaU,0x2aU,0xdcU,0x0eU,0xc7U,0x26U,0xffU,
  0xa6U,0xd9U,0xacU,0xacU,0x69U,0x2bU,0x4bU,0xf4U,
  0x72U,0x3eU,0x16U,0x3dU,0xd9U,0x2aU,0x14U,0xe9U
};

static uchar const g_canonical_token_2022_reloc_sha256[ 32 ] = {
  0x20U,0xf3U,0xdcU,0xb0U,0x08U,0xc2U,0x31U,0x02U,
  0xdbU,0x6eU,0xe4U,0x29U,0xfeU,0x49U,0xa9U,0x8fU,
  0xefU,0x4fU,0xcbU,0x23U,0xf6U,0x38U,0xccU,0x6bU,
  0x6fU,0xecU,0x08U,0x5bU,0x7fU,0x28U,0x95U,0x83U
};

static int g_token_fastpath_cfg = -1; /* FD_EXEC_TOKEN_FASTPATH_*, -1 = defer to env (default 0) */
static int g_strict_vm_cpi_cfg  = -1;
static int g_verify_fastpath_cfg = -1;

static int g_env_token_fastpath  = 0;
static int g_env_strict_vm_cpi   = 0;
static int g_env_verify_fastpath = 0;

static fd_exec_conveyor_stats_t g_conveyor_stats;

/* Compute units an instruction costs in the canonical program images.
   They are properties of those images, whose hashes are checked before
   they are used; token_fastpath_fuzz.py (contrib/emberdancer-bench)
   checks them against the VM.  An instruction whose cost is not known
   exactly runs in the VM: a cost learned from whichever transaction
   came first would let two validators charge the same transaction
   differently.

   Transfers of SPL Token between different accounts, signed by the
   owner, are the exception: trjitt_token.h decides about them and says
   what they cost, and that is proved in Lean against the bytecode of
   spl_token.so.  In the mode FD_EXEC_TOKEN_FASTPATH_PROVED they are all
   that runs directly. */

/* spl_token_2022.so finds an extension by walking the list from the
   start, at a fixed cost per entry it passes.  So the cost of an
   instruction depends on the extension lists only through the position
   of the few types it looks for, with one constant for each of them
   that is present. */
#define FD_T22_CU_STEP (54UL)

static void
conveyor_init_once( void ) {
  FD_TEST( fd_base58_decode_32( "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", g_spl_token_id.uc  ) != NULL );
  FD_TEST( fd_base58_decode_32( "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb", g_token_2022_id.uc ) != NULL );
  FD_TEST( fd_base58_decode_32( "So11111111111111111111111111111111111111112", g_spl_native_mint.uc ) != NULL );
  FD_TEST( fd_base58_decode_32( "9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP", g_t22_native_mint.uc ) != NULL );
  memcpy( &g_spl_token_w0,  g_spl_token_id.uc,  8UL );
  memcpy( &g_token_2022_w0, g_token_2022_id.uc, 8UL );

  g_env_strict_vm_cpi   = fd_ed_env_bool( "EMBERDANCER_STRICT_VM_CPI", 0 );
  g_env_verify_fastpath = fd_ed_env_verify( "EMBERDANCER_VERIFY_TOKEN_FASTPATH" );
  char const * mode     = fd_ed_env_cstr( "EMBERDANCER_TOKEN_FASTPATH" );
  g_env_token_fastpath  = mode && !strcasecmp( mode, "proved" ) ? FD_EXEC_TOKEN_FASTPATH_PROVED
                        : fd_ed_env_bool( "EMBERDANCER_TOKEN_FASTPATH", 1 ) ? FD_EXEC_TOKEN_FASTPATH_ALL
                        : FD_EXEC_TOKEN_FASTPATH_OFF;
  __atomic_store_n( &g_conveyor_inited, 1, __ATOMIC_RELEASE );
}

static inline void
conveyor_ensure_init( void ) {
  if( FD_UNLIKELY( !__atomic_load_n( &g_conveyor_inited, __ATOMIC_ACQUIRE ) ) ) {
    pthread_once( &g_conveyor_once, conveyor_init_once );
  }
}

void
fd_exec_conveyor_set_token_fastpath( int mode ) {
  FD_TEST( mode==FD_EXEC_TOKEN_FASTPATH_OFF || mode==FD_EXEC_TOKEN_FASTPATH_ALL || mode==FD_EXEC_TOKEN_FASTPATH_PROVED );
  conveyor_ensure_init();
  __atomic_store_n( &g_token_fastpath_cfg, mode, __ATOMIC_RELEASE );
}

int
fd_exec_conveyor_get_token_fastpath( void ) {
  conveyor_ensure_init();
  int strict = __atomic_load_n( &g_strict_vm_cpi_cfg, __ATOMIC_ACQUIRE );
  if( strict < 0 ) strict = g_env_strict_vm_cpi;
  if( strict ) return FD_EXEC_TOKEN_FASTPATH_OFF;

  int cfg = __atomic_load_n( &g_token_fastpath_cfg, __ATOMIC_ACQUIRE );
  if( cfg < 0 ) cfg = g_env_token_fastpath;

  int verify = __atomic_load_n( &g_verify_fastpath_cfg, __ATOMIC_ACQUIRE );
  if( verify < 0 ) verify = g_env_verify_fastpath;
  return verify && cfg==FD_EXEC_TOKEN_FASTPATH_OFF ? FD_EXEC_TOKEN_FASTPATH_ALL : cfg;
}

void
fd_exec_conveyor_set_strict_vm_cpi( int strict_vm ) {
  conveyor_ensure_init();
  __atomic_store_n( &g_strict_vm_cpi_cfg, strict_vm ? 1 : 0, __ATOMIC_RELEASE );
}

void
fd_exec_conveyor_set_verify_token_fastpath( int verify ) {
  conveyor_ensure_init();
  __atomic_store_n( &g_verify_fastpath_cfg, verify ? 1 : 0, __ATOMIC_RELEASE );
}

/* Both run on every sBPF program invocation: the environment is read
   once in conveyor_init_once, never here. */
static inline int
conveyor_verify_fastpath_active( void ) {
  int verify = __atomic_load_n( &g_verify_fastpath_cfg, __ATOMIC_RELAXED );
  if( verify >= 0 ) return verify;
  return g_env_verify_fastpath;
}

static inline int
conveyor_strict_vm_cpi_active( void ) {
  int strict = __atomic_load_n( &g_strict_vm_cpi_cfg, __ATOMIC_RELAXED );
  if( strict >= 0 ) return strict;
  return g_env_strict_vm_cpi;
}

void
fd_exec_conveyor_get_stats( fd_exec_conveyor_stats_t * out ) {
  if( !out ) return;
  out->conveyor_blocks            = __atomic_load_n( &g_conveyor_stats.conveyor_blocks,            __ATOMIC_RELAXED );
  out->conveyor_chains            = __atomic_load_n( &g_conveyor_stats.conveyor_chains,            __ATOMIC_RELAXED );
  out->conveyor_pinned_txns       = __atomic_load_n( &g_conveyor_stats.conveyor_pinned_txns,       __ATOMIC_RELAXED );
  out->l1_affinity_handoffs       = __atomic_load_n( &g_conveyor_stats.l1_affinity_handoffs,       __ATOMIC_RELAXED );
  out->token_fastpath_spl_hits    = __atomic_load_n( &g_conveyor_stats.token_fastpath_spl_hits,    __ATOMIC_RELAXED );
  out->token_fastpath_proved      = __atomic_load_n( &g_conveyor_stats.token_fastpath_proved,      __ATOMIC_RELAXED );
  out->token_fastpath_lifecycle_hits = __atomic_load_n( &g_conveyor_stats.token_fastpath_lifecycle_hits, __ATOMIC_RELAXED );
  out->token_fastpath_t22_hits    = __atomic_load_n( &g_conveyor_stats.token_fastpath_t22_hits,    __ATOMIC_RELAXED );
  out->token_fastpath_fallbacks   = __atomic_load_n( &g_conveyor_stats.token_fastpath_fallbacks,   __ATOMIC_RELAXED );
  out->token_fastpath_verified    = __atomic_load_n( &g_conveyor_stats.token_fastpath_verified,    __ATOMIC_RELAXED );
  out->token_fastpath_prog_hashes = __atomic_load_n( &g_conveyor_stats.token_fastpath_prog_hashes, __ATOMIC_RELAXED );
  out->spec_revert_batches        = __atomic_load_n( &g_conveyor_stats.spec_revert_batches,        __ATOMIC_RELAXED );
  out->spec_revert_candidates     = __atomic_load_n( &g_conveyor_stats.spec_revert_candidates,     __ATOMIC_RELAXED );
  out->spec_revert_elided_txns    = __atomic_load_n( &g_conveyor_stats.spec_revert_elided_txns,    __ATOMIC_RELAXED );
  out->spec_revert_writer_commits = __atomic_load_n( &g_conveyor_stats.spec_revert_writer_commits, __ATOMIC_RELAXED );
  out->spec_revert_rollbacks      = __atomic_load_n( &g_conveyor_stats.spec_revert_rollbacks,      __ATOMIC_RELAXED );
  out->mvcc_batches               = __atomic_load_n( &g_conveyor_stats.mvcc_batches,               __ATOMIC_RELAXED );
  out->mvcc_candidates            = __atomic_load_n( &g_conveyor_stats.mvcc_candidates,            __ATOMIC_RELAXED );
  out->mvcc_parallel_merged_txns  = __atomic_load_n( &g_conveyor_stats.mvcc_parallel_merged_txns,  __ATOMIC_RELAXED );
  out->mvcc_conflict_retries      = __atomic_load_n( &g_conveyor_stats.mvcc_conflict_retries,      __ATOMIC_RELAXED );
}

void
fd_exec_conveyor_reset_stats( void ) {
  memset( &g_conveyor_stats, 0, sizeof(g_conveyor_stats) );
}

void
fd_exec_conveyor_note_l1_handoff( void ) {
  __atomic_fetch_add( &g_conveyor_stats.l1_affinity_handoffs, 1UL, __ATOMIC_RELAXED );
}

/* ============================================================================
 * Pillar 1B: Guard-Checked Canonical SPL Token & Token-2022 Native Fast-Path
 * ============================================================================ */

#define FD_TOKEN_KIND_NONE      FD_EXEC_TOKEN_KIND_NONE
#define FD_TOKEN_KIND_SPL       FD_EXEC_TOKEN_KIND_SPL
#define FD_TOKEN_KIND_TOKEN2022 FD_EXEC_TOKEN_KIND_TOKEN2022
#define FD_TOKEN_KIND_REJECTED  (-1)

/* What this thread knows about the program images it was asked about:
   whether an image is the canonical one, which takes a hash over up to
   577 KB to find out.  Set associative, replacing the way used longest
   ago, so an image in use stays however its record and data happen to
   be placed. */
#define FD_CONVEYOR_PROG_MEMO_SET_LG (6)
#define FD_CONVEYOR_PROG_MEMO_SETS   (1UL<<FD_CONVEYOR_PROG_MEMO_SET_LG)
#define FD_CONVEYOR_PROG_MEMO_WAYS   (4UL)

struct fd_conveyor_prog_memo {
  struct fd_progcache_rec const * rec; /* NULL if unused */
  fd_progcache_fork_id_t          xid;
  ulong                           deploy_slot;
  ulong                           feature_slot;
  ulong                           data_gaddr;
  uchar const *                   rodata_ptr;
  uint                            rodata_sz;
  int                             expected_kind;
  int                             verified_kind;
  ulong                           canary0;
  ulong                           canary1;
  ulong                           used; /* t_prog_memo_tick at the last use */
};
typedef struct fd_conveyor_prog_memo fd_conveyor_prog_memo_t;

static FD_TL fd_conveyor_prog_memo_t t_prog_memo[ FD_CONVEYOR_PROG_MEMO_SETS ][ FD_CONVEYOR_PROG_MEMO_WAYS ];
static FD_TL ulong                   t_prog_memo_tick = 0UL;
static FD_TL int                     t_in_fastpath_verify = 0;

/* The token programs compare two keys by words, not always from the
   first one, and stop at the first difference, so what a comparison
   costs depends on which words agree.  The costs below are for keys
   that are equal or have no word in common.  Anyone can make others: an
   owner or a permanent delegate is any 32 bytes, and two addresses with
   a common word take 2^32 tries.  conveyor_key_near is 1 for those, and
   for equal keys; what it finds near but not equal runs in the VM. */
static inline int
conveyor_key_near( void const * a,
                   void const * b ) {
  uchar const * x = a;
  uchar const * y = b;
  return ( FD_LOAD( ulong, x        )==FD_LOAD( ulong, y        ) ) | ( FD_LOAD( ulong, x+ 8UL )==FD_LOAD( ulong, y+ 8UL ) ) |
         ( FD_LOAD( ulong, x+16UL )==FD_LOAD( ulong, y+16UL ) ) | ( FD_LOAD( ulong, x+24UL )==FD_LOAD( ulong, y+24UL ) );
}

static inline ulong
conveyor_calculate_heap_cost( ulong heap_size,
                              ulong heap_cost ) {
  ulong const kib_pages     = 1024UL * 32UL;
  ulong const kib_pages_m1  = kib_pages - 1UL;
  heap_size = fd_ulong_sat_add( heap_size, kib_pages_m1 );
  return fd_ulong_sat_mul( fd_ulong_sat_sub( heap_size / kib_pages, 1UL ), heap_cost );
}

/* Says once per process and upgrade that a token program is not the
   binary the direct instructions are for.  Whoever holds the upgrade
   authority decides when that happens, and all it does here is to make
   token instructions as slow as any other. */
static void
conveyor_warn_prog( struct fd_progcache_rec const * rec,
                    int                             kind ) {
  static ulong warned[ 2 ]; /* deploy_slot+1 of the latest one */
  if( FD_UNLIKELY( !rec || !rec->data_gaddr ) ) return; /* not loaded */
  ulong * w   = &warned[ kind==FD_TOKEN_KIND_TOKEN2022 ];
  ulong   now = rec->deploy_slot+1UL;
  ulong   old = __atomic_load_n( w, __ATOMIC_RELAXED );
  if( FD_LIKELY( old>=now ) ) return;
  if( FD_UNLIKELY( !__atomic_compare_exchange_n( w, &old, now, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED ) ) ) return;
  FD_LOG_WARNING(( "%s, deployed in slot %lu, is not the binary that token_cpi_fastpath knows (%u instructions, %u bytes): "
                   "its instructions run in the VM, with the same result but slower, until a build knows the new one",
                   kind==FD_TOKEN_KIND_TOKEN2022 ? "Token-2022" : "SPL Token", rec->deploy_slot, rec->text_cnt, rec->rodata_sz ));
}

ulong
fd_exec_conveyor_prog_memo_set( struct fd_progcache_rec const * rec,
                                int                             expected_kind ) {
  ulong h = ((ulong)(uintptr_t)rec >> 6) ^ rec->data_gaddr ^ (ulong)rec->pair.xid ^ ((ulong)(uint)expected_kind << 32);
  return ( h * 0x9E3779B97F4A7C15UL ) >> ( 64-FD_CONVEYOR_PROG_MEMO_SET_LG );
}

int
fd_exec_conveyor_prog_kind( fd_wksp_t *                     wksp,
                            struct fd_progcache_rec const * rec,
                            int                             expected_kind ) {
  if( FD_UNLIKELY( !rec || !rec->data_gaddr || rec->sbpf_version != 0U ) ) return FD_TOKEN_KIND_REJECTED;

  if( expected_kind == FD_TOKEN_KIND_SPL ) {
    if( rec->entry_pc != 225U || rec->text_cnt != 12826U || rec->rodata_sz != 105744U ) {
      return FD_TOKEN_KIND_REJECTED;
    }
  } else {
    if( rec->entry_pc != 39404U || rec->text_cnt != 66455U || rec->rodata_sz != 576816U ) {
      return FD_TOKEN_KIND_REJECTED;
    }
  }

  uchar const * rodata = fd_progcache_rec_rodata( rec, wksp );
  if( FD_UNLIKELY( !rodata ) ) return FD_TOKEN_KIND_REJECTED;

  ulong c0 = 0UL, c1 = 0UL;
  memcpy( &c0, rodata + (ulong)rec->text_off, 8UL );
  memcpy( &c1, rodata + (ulong)rec->rodata_sz - 8UL, 8UL );

  fd_conveyor_prog_memo_t * way = t_prog_memo[ fd_exec_conveyor_prog_memo_set( rec, expected_kind ) ];
  fd_conveyor_prog_memo_t * m   = way;
  ulong const               now = ++t_prog_memo_tick;
  for( ulong i=0UL; i<FD_CONVEYOR_PROG_MEMO_WAYS; i++ ) {
    fd_conveyor_prog_memo_t * w = &way[ i ];
    if( FD_LIKELY( w->rec           == rec               &&
                   w->expected_kind == expected_kind     &&
                   w->xid           == rec->pair.xid     &&
                   w->deploy_slot   == rec->deploy_slot  &&
                   w->feature_slot  == rec->feature_slot &&
                   w->data_gaddr    == rec->data_gaddr   &&
                   w->rodata_ptr    == rodata            &&
                   w->rodata_sz     == rec->rodata_sz    &&
                   w->canary0       == c0                &&
                   w->canary1       == c1 ) ) {
      w->used = now;
      return w->verified_kind;
    }
    if( w->used<m->used ) m = w; /* an unused way has used 0 */
  }

  uchar sha[ 32 ];
  fd_sha256_hash( rodata, (ulong)rec->rodata_sz, sha );
  __atomic_fetch_add( &g_conveyor_stats.token_fastpath_prog_hashes, 1UL, __ATOMIC_RELAXED );
  int kind = FD_TOKEN_KIND_REJECTED;
  if( expected_kind == FD_TOKEN_KIND_SPL &&
      !memcmp( sha, g_canonical_spl_token_reloc_sha256, 32UL ) ) {
    kind = FD_TOKEN_KIND_SPL;
  } else if( expected_kind == FD_TOKEN_KIND_TOKEN2022 &&
             !memcmp( sha, g_canonical_token_2022_reloc_sha256, 32UL ) ) {
    kind = FD_TOKEN_KIND_TOKEN2022;
  }

  m->rec           = rec;
  m->xid           = rec->pair.xid;
  m->deploy_slot   = rec->deploy_slot;
  m->feature_slot  = rec->feature_slot;
  m->data_gaddr    = rec->data_gaddr;
  m->rodata_ptr    = rodata;
  m->rodata_sz     = rec->rodata_sz;
  m->canary0       = c0;
  m->canary1       = c1;
  m->expected_kind = expected_kind;
  m->verified_kind = kind;
  m->used          = now;
  return kind;
}

#define FD_T22_EXT_FEE_CONFIG       ( 1U)
#define FD_T22_EXT_FEE_AMOUNT       ( 2U)
#define FD_T22_EXT_MINT_CLOSE_AUTH  ( 3U)
#define FD_T22_EXT_CONF_MINT        ( 4U)
#define FD_T22_EXT_DEFAULT_STATE    ( 6U)
#define FD_T22_EXT_IMMUTABLE_OWNER  ( 7U)
#define FD_T22_EXT_MEMO_TRANSFER    ( 8U)
#define FD_T22_EXT_NON_TRANSFERABLE ( 9U)
#define FD_T22_EXT_INTEREST         (10U)
#define FD_T22_EXT_CPI_GUARD        (11U)
#define FD_T22_EXT_PERM_DELEGATE    (12U)
#define FD_T22_EXT_HOOK             (14U)
#define FD_T22_EXT_HOOK_ACCOUNT     (15U)
#define FD_T22_EXT_CONF_FEE_CONFIG  (16U)
#define FD_T22_EXT_METADATA_POINTER (18U)
#define FD_T22_EXT_TOKEN_METADATA   (19U)
#define FD_T22_EXT_GROUP_POINTER    (20U)
#define FD_T22_EXT_GROUP            (21U)
#define FD_T22_EXT_MEMBER_POINTER   (22U)
#define FD_T22_EXT_MEMBER           (23U)
#define FD_T22_EXT_SCALED_AMOUNT    (25U)
#define FD_T22_EXT_PAUSABLE         (26U)
#define FD_T22_EXT_PAUSABLE_ACCOUNT (27U)
#define FD_T22_EXT_CNT              (28U)

/* Size of each extension on a mint and on a token account, -1 for a
   type that is not expected there or that the fast path leaves to the
   VM, -2 for any size. */
static short const t22_mint_ext_sz[ FD_T22_EXT_CNT ] = {
  -1, 108, -1, 32, 65, -1, 1, -1, -1, 0, 52, -1, 32, -1, 64, -1, 129, -1, 64, -2, 64, 80, 64, 72, -1, 56, 33, -1
};
static short const t22_acct_ext_sz[ FD_T22_EXT_CNT ] = {
  -1, -1, 8, -1, -1, -1, -1, 0, 1, -1, -1, 1, -1, -1, -1, 1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0
};

struct t22_tlv {
  uchar const * data;
  uint          cnt;                   /* extensions in the list */
  uint          types;                 /* bit per type present */
  uchar         pos[ FD_T22_EXT_CNT ]; /* place in the list, if present */
  uint          off[ FD_T22_EXT_CNT ]; /* offset of the contents, if present */
};
typedef struct t22_tlv t22_tlv_t;

/* t22_tlv_parse reads the extension list of a Token-2022 mint (is_mint)
   or token account.  Returns 0 if the VM has to look at the account: it
   is no such account, or holds something not in the table above. */
static inline int
t22_tlv_parse( t22_tlv_t *   tlv,
               uchar const * data,
               ulong         len,
               int           is_mint ) {
  static uchar const zero[ 83 ] = {0};
  tlv->data  = data;
  tlv->cnt   = 0U;
  tlv->types = 0U;
  if( len==( is_mint ? 82UL : 165UL ) ) return 1;
  if( FD_UNLIKELY( len<170UL || len==355UL /* a multisig */ || data[ 165 ]!=( is_mint ? 1U : 2U ) ) ) return 0;
  if( FD_UNLIKELY( is_mint && memcmp( data+82UL, zero, 83UL ) ) ) return 0;

  short const * sz  = is_mint ? t22_mint_ext_sz : t22_acct_ext_sz;
  ulong         off = 166UL;
  while( off<len ) {
    if( FD_UNLIKELY( len-off<4UL ) ) return 0;
    uint  type = FD_LOAD( ushort, data+off );
    ulong n    = FD_LOAD( ushort, data+off+2UL );
    off += 4UL;
    if( FD_UNLIKELY( type>=FD_T22_EXT_CNT || n>len-off || sz[ type ]==-1 || ( sz[ type ]>=0 && n!=(ulong)sz[ type ] ) ||
                     ( tlv->types>>type )&1U ) ) return 0;
    tlv->types      |= 1U<<type;
    tlv->pos[ type ] = (uchar)tlv->cnt++;
    tlv->off[ type ] = (uint)off;
    off += n;
  }
  return 1;
}

/* t22_ext returns the contents of an extension, or NULL. */
static inline uchar const *
t22_ext( t22_tlv_t const * tlv,
         uint              type ) {
  return ( tlv->types>>type )&1U ? tlv->data+tlv->off[ type ] : NULL;
}

/* t22_look is what looking for type costs; found is the constant for
   finding it. */
static inline ulong
t22_look( t22_tlv_t const * tlv,
          uint              type,
          ulong             found ) {
  return ( tlv->types>>type )&1U ? FD_T22_CU_STEP*(ulong)tlv->pos[ type ]+found : FD_T22_CU_STEP*(ulong)tlv->cnt;
}

/* t22_authority checks that auth may move or burn the tokens of an
   account.  Returns 0 if it is the owner, 1 if it is the permanent
   delegate of the mint, -1 if neither, or if telling them apart costs
   something else. */
static inline int
t22_authority( uchar const *     src_data,
               t22_tlv_t const * mint,
               uchar const *     auth ) {
  int           owner = !memcmp( src_data+32UL, auth, 32UL );
  uchar const * perm  = t22_ext( mint, FD_T22_EXT_PERM_DELEGATE );
  if( perm ) {
    if( FD_UNLIKELY( conveyor_key_near( perm, &fd_solana_system_program_id /* zero */ ) || conveyor_key_near( perm, src_data+32UL ) ) ) return -1;
    if( !owner ) return memcmp( perm, auth, 32UL ) ? -1 : 1;
  }
  return owner ? 0 : -1;
}

/* t22_fee computes the fee on a transfer of amount under a mint with a
   transfer fee, and adds what computing it and withholding it at dst
   costs to *cu.  Returns 0 if the VM has to do it: dividends beyond 64
   bits are divided by a routine whose cost varies with the quotient. */
static int
t22_fee( uchar const *     cfg,
         t22_tlv_t const * dst,
         ulong             epoch,
         ulong             amount,
         ulong *           fee,
         ulong *           cu ) {
  int           newer = epoch>=FD_LOAD( ulong, cfg+90UL );
  uchar const * sched = cfg+( newer ? 90UL : 72UL ); /* epoch, maximum, basis points */
  ulong         max   = FD_LOAD( ulong,  sched+ 8UL );
  ulong         bps   = FD_LOAD( ushort, sched+16UL );
  *fee = 0UL;
  if( !bps || !amount ) {
    if( !amount ) *cu -= newer ? 1UL : 2UL;
    return 1;
  }
  if( FD_UNLIKELY( bps>10000UL || amount>( ULONG_MAX-9999UL )/bps ) ) return 0;
  ulong dividend = amount*bps+9999UL;
  ulong raw      = dividend/10000UL;
  *fee = fd_ulong_min( raw, max );
  *cu += 192UL-(ulong)( raw>max )+( dividend<(1UL<<14) ? 8UL : 0UL ); /* 8 more if no longer than the divisor */
  if( *fee ) {
    uchar const * withheld = t22_ext( dst, FD_T22_EXT_FEE_AMOUNT );
    if( FD_UNLIKELY( !withheld || FD_LOAD( ulong, withheld )+*fee<*fee ) ) return 0;
    *cu += t22_look( dst, FD_T22_EXT_FEE_AMOUNT, 111UL );
  }
  return 1;
}

/* What the token accounts of a mint must have room for besides
   ImmutableOwner: bytes for each extension on the mint that asks for
   one on the account. */
#define FD_T22_EXT_REQUIRE ( (1U<<FD_T22_EXT_FEE_CONFIG) | (1U<<FD_T22_EXT_HOOK) | (1U<<FD_T22_EXT_PAUSABLE) )

static inline ulong
t22_required_sz( t22_tlv_t const * mint ) {
  return ( ( mint->types>>FD_T22_EXT_FEE_CONFIG )&1U ? 12UL : 0UL ) +
         ( ( mint->types>>FD_T22_EXT_HOOK       )&1U ?  5UL : 0UL ) +
         ( ( mint->types>>FD_T22_EXT_PAUSABLE   )&1U ?  4UL : 0UL );
}

/* An account owned by a token program, or as long as a multisig, could
   be one. */
static inline int
conveyor_maybe_multisig( fd_acc_t const * acc ) {
  return acc->data_len==355UL || conveyor_key_near( acc->owner, &g_spl_token_id ) || conveyor_key_near( acc->owner, &g_token_2022_id );
}

static inline int
conveyor_ownerless( uchar const * key ) {
  return conveyor_key_near( key, &fd_solana_system_program_id ) || conveyor_key_near( key, &fd_sysvar_incinerator_id );
}

/* The programs multiply by the rent exemption threshold in software
   floating point, unless it is one they know, each at its own cost. */
static inline int
conveyor_rent_known( fd_rent_t const * rent ) {
  return rent->exemption_threshold==1.0;
}

/* Burn, FreezeAccount and ThawAccount of Token-2022: a token account,
   its mint and an authority.  Returns 1 if handled, 0 with nothing
   changed if not. */
/* conveyor_tell tells fd_exec_payer.h that a token instruction read all
   of acc but the u64 at off: the supply of a mint, or the amount of a
   token account.  Of that word it asked whether there is at least x.
   Called before the word is changed. */
#define FD_TOKEN_SUPPLY_OFF (36UL)
#define FD_TOKEN_AMOUNT_OFF (64UL)

static inline void
conveyor_tell( fd_acc_t const * acc,
               ulong            off,
               ulong            x ) {
  if( FD_LIKELY( !fd_exec_payer_tls ) ) return;
  fd_exec_payer_data_ask( acc, off, x );
  fd_exec_payer_data_read_rest( acc );
}

static int
conveyor_try_t22_burn_thaw( fd_exec_instr_ctx_t * instr_ctx,
                            int *                 out_instr_err ) {
  fd_instr_info_t const * instr   = instr_ctx->instr;
  fd_txn_out_t *          txn_out = instr_ctx->txn_out;
  uchar const             tag     = instr->data[ 0 ];
  int const               burn    = tag==8U || tag==15U;
  int const               checked = tag==15U;
  ushort const            want_sz = checked ? 10U : burn ? 9U : 1U;
  if( FD_UNLIKELY( instr->acct_cnt!=3U || instr->data_sz!=want_sz ) ) return 0;

  ulong const heap_size = txn_out->details.compute_budget.heap_size;
  if( FD_UNLIKELY( heap_size>FD_VM_HEAP_MAX ) ) return 0;
  ulong const pre_insn_cus = txn_out->details.compute_budget.compute_meter;
  ulong const heap_cost    = conveyor_calculate_heap_cost( heap_size, FD_VM_HEAP_COST );

  ushort const t0 = instr->accounts[ 0 ].index_in_transaction;
  ushort const t1 = instr->accounts[ 1 ].index_in_transaction;
  ushort const t2 = instr->accounts[ 2 ].index_in_transaction;
  if( FD_UNLIKELY( t0==t1 || t0==t2 || t1==t2 ) ) return 0;
  if( FD_UNLIKELY( fd_instr_acc_is_signer_idx( instr, 0U, NULL ) || fd_instr_acc_is_signer_idx( instr, 1U, NULL ) ||
                   !fd_instr_acc_is_signer_idx( instr, 2U, NULL ) ) ) return 0;

  fd_guarded_borrowed_account_t acct = {0};
  fd_guarded_borrowed_account_t mint = {0};
  fd_guarded_borrowed_account_t auth = {0};
  if( FD_UNLIKELY( fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, 0U, &acct ) ||
                   fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, 1U, &mint ) ||
                   fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, 2U, &auth ) ) ) return 0;
  if( FD_UNLIKELY( acct.acc->executable || mint.acc->executable || auth.acc->executable || conveyor_maybe_multisig( auth.acc ) ) ) return 0;

  uchar const * ad   = acct.acc->data;
  uchar const * md   = mint.acc->data;
  int           werr = 0;
  t22_tlv_t     at[1], mt[1];
  if( FD_UNLIKELY( !fd_borrowed_account_can_data_be_changed( &acct, &werr ) || werr ||
                   !fd_pubkey_eq( fd_type_pun_const( mint.acc->owner ), &g_token_2022_id ) ||
                   !t22_tlv_parse( at, ad, acct.acc->data_len, 0 ) || !t22_tlv_parse( mt, md, mint.acc->data_len, 1 ) ) ) return 0;
  if( FD_UNLIKELY( md[ 45 ]!=1U || memcmp( ad, mint.acc->pubkey, 32UL ) || FD_LOAD( uint, ad+109UL ) ||
                   ad[ 108 ]!=( tag==11U ? 2U : 1U ) ) ) return 0;

  ulong        cu     = 0UL;
  ulong        amount = 0UL;
  char const * name   = NULL;
  if( burn ) {
    amount = FD_LOAD( ulong, instr->data+1UL );
    if( FD_UNLIKELY( checked && md[ 44 ]!=instr->data[ 9 ] ) ) return 0;
    if( FD_UNLIKELY( !fd_borrowed_account_can_data_be_changed( &mint, &werr ) || werr ) ) return 0;
    if( FD_UNLIKELY( FD_LOAD( uint, ad+72UL ) || conveyor_ownerless( ad+32UL ) || FD_LOAD( ulong, ad+64UL )<amount || FD_LOAD( ulong, md+36UL )<amount ) ) return 0;
    uchar const * paused = t22_ext( mt, FD_T22_EXT_PAUSABLE  );
    uchar const * guard  = t22_ext( at, FD_T22_EXT_CPI_GUARD );
    int           perm   = t22_authority( ad, mt, auth.acc->pubkey );
    if( FD_UNLIKELY( perm<0 || ( paused && paused[ 32 ] ) || ( guard && guard[ 0 ] ) ) ) return 0;
    cu = ( checked ? 1392UL : 1385UL )+7UL*(ulong)perm;
    if( mt->cnt ) cu += 517UL+2UL*FD_T22_CU_STEP*(ulong)mt->cnt+t22_look( mt, FD_T22_EXT_PAUSABLE, 68UL )+t22_look( mt, FD_T22_EXT_PERM_DELEGATE, 80UL );
    if( at->cnt ) cu += 9UL+t22_look( at, FD_T22_EXT_CPI_GUARD, perm ? 71UL : 86UL );
    name = checked ? "Instruction: BurnChecked" : "Instruction: Burn";
  } else {
    if( FD_UNLIKELY( FD_LOAD( uint, md+46UL )!=1U || memcmp( md+50UL, auth.acc->pubkey, 32UL ) ) ) return 0;
    cu   = ( mt->cnt ? 1663UL : 1157UL )+( at->cnt ? 2UL : 0UL );
    name = tag==11U ? "Instruction: ThawAccount" : "Instruction: FreezeAccount";
  }
  cu -= (ulong)!!fd_instr_acc_is_writable_idx( instr, 2U );
  if( FD_UNLIKELY( pre_insn_cus<heap_cost+cu ) ) return 0;

  uchar * out = NULL; ulong out_len = 0UL;
  if( burn ) {
    conveyor_tell( mint.acc, FD_TOKEN_SUPPLY_OFF, amount );
    conveyor_tell( acct.acc, FD_TOKEN_AMOUNT_OFF, amount );
  } else {
    fd_exec_payer_data_read_except( mint.acc, FD_TOKEN_SUPPLY_OFF, 8UL );
    fd_exec_payer_data_read_all( acct.acc );
  }
  FD_TEST( !fd_borrowed_account_get_data_mut_told( &acct, &out, &out_len ) );
  if( burn ) {
    uchar * mout = NULL;
    FD_TEST( !fd_borrowed_account_get_data_mut_told( &mint, &mout, &out_len ) );
    fd_exec_payer_data_store( acct.acc, FD_TOKEN_AMOUNT_OFF, FD_LOAD( ulong, out +64UL )-amount );
    fd_exec_payer_data_store( mint.acc, FD_TOKEN_SUPPLY_OFF, FD_LOAD( ulong, mout+36UL )-amount );
    if( FD_UNLIKELY( fd_vm_mvcc_tls_access_hook ) ) {
      fd_vm_mvcc_tls_access_hook( (ulong)( out +64UL ), 8UL, 1U );
      fd_vm_mvcc_tls_access_hook( (ulong)( mout+36UL ), 8UL, 1U );
    }
  } else {
    out[ 108 ] = tag==11U ? 1U : 2U;
    if( FD_UNLIKELY( fd_vm_mvcc_tls_access_hook ) ) fd_vm_mvcc_tls_access_hook( (ulong)( out+108UL ), 1UL, 1U );
  }
  fd_borrowed_account_drop( &auth );
  fd_borrowed_account_drop( &mint );
  fd_borrowed_account_drop( &acct );

  FD_TEST( !fd_executor_consume_cus( txn_out, heap_cost+cu ) );
  fd_log_collector_program_log( instr_ctx, name, strlen( name ) );
  fd_log_collector_program_consumed( instr_ctx, cu, pre_insn_cus );
  __atomic_fetch_add( &g_conveyor_stats.token_fastpath_lifecycle_hits, 1UL, __ATOMIC_RELAXED );
  *out_instr_err = FD_EXECUTOR_INSTR_SUCCESS;
  return 1;
}

/* MintTo (tag=7) and MintToChecked (tag=14) of Token-2022: a mint, a
   destination token account, and the mint authority.  Returns 1 if
   handled, 0 with nothing changed if not. */
static int
conveyor_try_t22_mint_to( fd_exec_instr_ctx_t * instr_ctx,
                          int *                 out_instr_err ) {
  fd_instr_info_t const * instr   = instr_ctx->instr;
  fd_txn_out_t *          txn_out = instr_ctx->txn_out;
  uchar const             tag     = instr->data[ 0 ];
  int const               checked = tag==14U;
  if( FD_UNLIKELY( instr->acct_cnt!=3U || instr->data_sz!=( checked ? 10U : 9U ) ) ) return 0;

  ulong const heap_size = txn_out->details.compute_budget.heap_size;
  if( FD_UNLIKELY( heap_size>FD_VM_HEAP_MAX ) ) return 0;
  ulong const pre_insn_cus = txn_out->details.compute_budget.compute_meter;
  ulong const heap_cost    = conveyor_calculate_heap_cost( heap_size, FD_VM_HEAP_COST );

  ushort const t0 = instr->accounts[ 0 ].index_in_transaction;
  ushort const t1 = instr->accounts[ 1 ].index_in_transaction;
  ushort const t2 = instr->accounts[ 2 ].index_in_transaction;
  if( FD_UNLIKELY( t0==t1 || t0==t2 || t1==t2 ) ) return 0;
  if( FD_UNLIKELY( fd_instr_acc_is_signer_idx( instr, 0U, NULL ) || fd_instr_acc_is_signer_idx( instr, 1U, NULL ) ||
                   !fd_instr_acc_is_signer_idx( instr, 2U, NULL ) ) ) return 0;

  fd_guarded_borrowed_account_t mint = {0};
  fd_guarded_borrowed_account_t acct = {0};
  fd_guarded_borrowed_account_t auth = {0};
  if( FD_UNLIKELY( fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, 0U, &mint ) ||
                   fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, 1U, &acct ) ||
                   fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, 2U, &auth ) ) ) return 0;
  if( FD_UNLIKELY( mint.acc->executable || acct.acc->executable || auth.acc->executable || conveyor_maybe_multisig( auth.acc ) ) ) return 0;

  uchar const * md   = mint.acc->data;
  uchar const * ad   = acct.acc->data;
  int           werr = 0;
  t22_tlv_t     mt[1], at[1];
  if( FD_UNLIKELY( !fd_borrowed_account_can_data_be_changed( &mint, &werr ) || werr ||
                   !fd_borrowed_account_can_data_be_changed( &acct, &werr ) || werr ||
                   !t22_tlv_parse( mt, md, mint.acc->data_len, 1 ) || !t22_tlv_parse( at, ad, acct.acc->data_len, 0 ) ) ) return 0;
  if( FD_UNLIKELY( md[ 45 ]!=1U || FD_LOAD( uint, md )!=1U || memcmp( md+4UL, auth.acc->pubkey, 32UL ) ||
                   ad[ 108 ]!=1U || FD_LOAD( uint, ad+109UL ) || memcmp( ad, mint.acc->pubkey, 32UL ) ) ) return 0;
  if( FD_UNLIKELY( checked && md[ 44 ]!=instr->data[ 9 ] ) ) return 0;
  if( FD_UNLIKELY( t22_ext( mt, FD_T22_EXT_NON_TRANSFERABLE ) ) ) return 0;
  uchar const * paused = t22_ext( mt, FD_T22_EXT_PAUSABLE );
  if( FD_UNLIKELY( paused && paused[ 32 ] ) ) return 0;

  ulong const amount   = FD_LOAD( ulong, instr->data+1UL );
  ulong const supply   = FD_LOAD( ulong, md+36UL );
  ulong const dest_amt = FD_LOAD( ulong, ad+64UL );
  if( FD_UNLIKELY( supply+amount<supply || dest_amt+amount<dest_amt ) ) return 0;

  ulong cu = ( checked ? 1289UL : 1282UL )-(ulong)!!fd_instr_acc_is_writable_idx( instr, 2U );
  if( mt->cnt ) cu += 513UL+2UL*FD_T22_CU_STEP*(ulong)mt->cnt+t22_look( mt, FD_T22_EXT_PAUSABLE, 68UL );
  if( at->cnt ) cu += 7UL;
  if( FD_UNLIKELY( pre_insn_cus<heap_cost+cu ) ) return 0;

  conveyor_tell( mint.acc, FD_TOKEN_SUPPLY_OFF, amount ? 0UL-amount : 0UL );
  conveyor_tell( acct.acc, FD_TOKEN_AMOUNT_OFF, amount ? 0UL-amount : 0UL );
  uchar * mout = NULL; ulong mout_len = 0UL;
  uchar * aout = NULL; ulong aout_len = 0UL;
  FD_TEST( !fd_borrowed_account_get_data_mut_told( &mint, &mout, &mout_len ) );
  FD_TEST( !fd_borrowed_account_get_data_mut_told( &acct, &aout, &aout_len ) );
  fd_exec_payer_data_store( mint.acc, FD_TOKEN_SUPPLY_OFF, supply  +amount );
  fd_exec_payer_data_store( acct.acc, FD_TOKEN_AMOUNT_OFF, dest_amt+amount );
  if( FD_UNLIKELY( fd_vm_mvcc_tls_access_hook ) ) {
    fd_vm_mvcc_tls_access_hook( (ulong)( mout+36UL ), 8UL, 1U );
    fd_vm_mvcc_tls_access_hook( (ulong)( aout+64UL ), 8UL, 1U );
  }
  fd_borrowed_account_drop( &auth );
  fd_borrowed_account_drop( &acct );
  fd_borrowed_account_drop( &mint );

  char const * name = checked ? "Instruction: MintToChecked" : "Instruction: MintTo";
  FD_TEST( !fd_executor_consume_cus( txn_out, heap_cost+cu ) );
  fd_log_collector_program_log( instr_ctx, name, strlen( name ) );
  fd_log_collector_program_consumed( instr_ctx, cu, pre_insn_cus );
  __atomic_fetch_add( &g_conveyor_stats.token_fastpath_lifecycle_hits, 1UL, __ATOMIC_RELAXED );
  *out_instr_err = FD_EXECUTOR_INSTR_SUCCESS;
  return 1;
}

/* SPL Token Burn (tag=8), BurnChecked (tag=15), MintTo (tag=7), and
   MintToChecked (tag=14) via the Lean-AST-proved decision kernels in
   trjitt_token_kernel.h.  Returns 1 if handled, 0 with nothing changed. */
static int
conveyor_try_spl_burn_mint( fd_exec_instr_ctx_t * instr_ctx,
                            int *                 out_instr_err ) {
  fd_instr_info_t const * instr   = instr_ctx->instr;
  fd_txn_out_t *          txn_out = instr_ctx->txn_out;
  uchar const             tag     = instr->data[ 0 ];
  int const               is_burn = tag==8U || tag==15U;
  int const               checked = tag==14U || tag==15U;
  if( FD_UNLIKELY( instr->acct_cnt!=3U || instr->data_sz<( checked ? 10U : 9U ) ) ) return 0;

  ulong const heap_size = txn_out->details.compute_budget.heap_size;
  if( FD_UNLIKELY( heap_size>FD_VM_HEAP_MAX ) ) return 0;
  ulong const pre_insn_cus = txn_out->details.compute_budget.compute_meter;
  ulong const heap_cost    = conveyor_calculate_heap_cost( heap_size, FD_VM_HEAP_COST );

  ushort const t0 = instr->accounts[ 0 ].index_in_transaction;
  ushort const t1 = instr->accounts[ 1 ].index_in_transaction;
  ushort const t2 = instr->accounts[ 2 ].index_in_transaction;
  if( FD_UNLIKELY( t0==t1 || t0==t2 || t1==t2 ) ) return 0;

  fd_guarded_borrowed_account_t b0 = {0};
  fd_guarded_borrowed_account_t b1 = {0};
  fd_guarded_borrowed_account_t b2 = {0};
  if( FD_UNLIKELY( fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, 0U, &b0 ) ||
                   fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, 1U, &b1 ) ||
                   fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, 2U, &b2 ) ) ) return 0;
  if( FD_UNLIKELY( b0.acc->executable || b1.acc->executable || b2.acc->executable ) ) return 0;

  int werr0 = 0, werr1 = 0;
  if( FD_UNLIKELY( !fd_borrowed_account_can_data_be_changed( &b0, &werr0 ) || werr0 ||
                   !fd_borrowed_account_can_data_be_changed( &b1, &werr1 ) || werr1 ) ) return 0;

  TrjittTokenAccount t[ 3 ];
  fd_acc_t const *   a[ 3 ] = { b0.acc, b1.acc, b2.acc };
  for( ushort i=0U; i<3U; i++ ) {
    t[ i ] = (TrjittTokenAccount){ .key         = a[ i ]->pubkey,
                                   .owner       = a[ i ]->owner,
                                   .data        = a[ i ]->data,
                                   .data_len    = a[ i ]->data_len,
                                   .lamports    = a[ i ]->lamports,
                                   .is_signer   = (uchar)!!fd_instr_acc_is_signer_idx  ( instr, i, NULL ),
                                   .is_writable = (uchar)!!fd_instr_acc_is_writable_idx( instr, i ) };
  }
  ulong vm_cus = is_burn
               ? trjitt_token_burn_answer   ( t, 3U, instr->data, instr->data_sz )
               : trjitt_token_mint_to_answer( t, 3U, instr->data, instr->data_sz );
  if( FD_UNLIKELY( !vm_cus || pre_insn_cus<heap_cost+vm_cus ) ) return 0;

  ulong const amount = FD_LOAD( ulong, instr->data+1UL );
  fd_borrowed_account_t * acct_b = is_burn ? &b0 : &b1;
  fd_borrowed_account_t * mint_b = is_burn ? &b1 : &b0;
  uchar * aout = NULL; ulong alen = 0UL;
  uchar * mout = NULL; ulong mlen = 0UL;

  if( amount ) {
    if( is_burn ) {
      conveyor_tell( acct_b->acc, FD_TOKEN_AMOUNT_OFF, amount );
      conveyor_tell( mint_b->acc, FD_TOKEN_SUPPLY_OFF, amount );
    } else {
      conveyor_tell( mint_b->acc, FD_TOKEN_SUPPLY_OFF, 0UL-amount );
      conveyor_tell( acct_b->acc, FD_TOKEN_AMOUNT_OFF, 0UL ); /* p-token wraps dest.amount mod 2^64 */
    }
    FD_TEST( !fd_borrowed_account_get_data_mut_told( acct_b, &aout, &alen ) );
    FD_TEST( !fd_borrowed_account_get_data_mut_told( mint_b, &mout, &mlen ) );
    ulong cur_amt = FD_LOAD( ulong, aout+64UL );
    ulong cur_sup = FD_LOAD( ulong, mout+36UL );
    fd_exec_payer_data_store( acct_b->acc, FD_TOKEN_AMOUNT_OFF, is_burn ? cur_amt-amount : cur_amt+amount );
    fd_exec_payer_data_store( mint_b->acc, FD_TOKEN_SUPPLY_OFF, is_burn ? cur_sup-amount : cur_sup+amount );
    if( FD_UNLIKELY( fd_vm_mvcc_tls_access_hook ) ) {
      fd_vm_mvcc_tls_access_hook( (ulong)( aout+64UL ), 8UL, 1U );
      fd_vm_mvcc_tls_access_hook( (ulong)( mout+36UL ), 8UL, 1U );
    }
  } else {
    fd_exec_payer_data_read_except( acct_b->acc, FD_TOKEN_AMOUNT_OFF, 8UL );
    fd_exec_payer_data_read_except( mint_b->acc, FD_TOKEN_SUPPLY_OFF, 8UL );
  }

  fd_borrowed_account_drop( &b2 );
  fd_borrowed_account_drop( &b1 );
  fd_borrowed_account_drop( &b0 );

  FD_TEST( !fd_executor_consume_cus( txn_out, heap_cost+vm_cus ) );
  fd_log_collector_program_consumed( instr_ctx, vm_cus, pre_insn_cus );
  __atomic_fetch_add( &g_conveyor_stats.token_fastpath_spl_hits, 1UL, __ATOMIC_RELAXED );
  *out_instr_err = FD_EXECUTOR_INSTR_SUCCESS;
  return 1;
}

/* The instructions around the life of a token account: SyncNative,
   GetAccountDataSize, InitializeImmutableOwner, InitializeAccount3 and
   CloseAccount.  As with transfers, only shapes whose cost is known are
   handled, and only if the instruction is certain to succeed; the VM
   runs the rest.  Returns 1 if handled, 0 with nothing changed if not. */

static int
conveyor_try_token_lifecycle( fd_exec_instr_ctx_t * instr_ctx,
                              int                   prog_kind,
                              int *                 out_instr_err ) {
  fd_instr_info_t const * instr   = instr_ctx->instr;
  fd_txn_out_t *          txn_out = instr_ctx->txn_out;
  fd_bank_t const *       bank    = instr_ctx->bank;
  uchar const             tag     = instr->data[ 0 ];
  int const               spl     = prog_kind == FD_TOKEN_KIND_SPL;
  fd_pubkey_t const *     prog_id = spl ? &g_spl_token_id : &g_token_2022_id;

  ushort const want = tag==9U ? 3U : tag==18U ? 2U : 1U;
  if( FD_UNLIKELY( instr->acct_cnt != want || instr->data_sz != ( tag==18U ? 33U : tag==21U ? instr->data_sz : 1U ) ) ) return 0;

  ulong const heap_size = txn_out->details.compute_budget.heap_size;
  if( FD_UNLIKELY( heap_size > FD_VM_HEAP_MAX ) ) return 0;
  ulong const pre_insn_cus = txn_out->details.compute_budget.compute_meter;
  ulong const heap_cost    = conveyor_calculate_heap_cost( heap_size, FD_VM_HEAP_COST );

  /* In a close, the destination may be the owner. */
  ushort const t0  = instr->accounts[ 0 ].index_in_transaction;
  ushort const t1  = want>1U ? instr->accounts[ 1 ].index_in_transaction : USHORT_MAX;
  ushort const t2  = want>2U ? instr->accounts[ 2 ].index_in_transaction : USHORT_MAX;
  int    const dup = want>2U && t1==t2;
  if( FD_UNLIKELY( want>1U && ( t0==t1 || t0==t2 ) ) ) return 0;

  fd_guarded_borrowed_account_t b0 = {0};
  fd_guarded_borrowed_account_t b1 = {0};
  fd_guarded_borrowed_account_t b2 = {0};
  if( FD_UNLIKELY( fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, 0U, &b0 ) ) ) return 0;
  if( want>1U && FD_UNLIKELY( fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, 1U, &b1 ) ) ) return 0;
  if( want>2U && !dup && FD_UNLIKELY( fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, 2U, &b2 ) ) ) return 0;
  if( FD_UNLIKELY( b0.acc->executable || ( want>1U && b1.acc->executable ) || ( want>2U && !dup && b2.acc->executable ) ) ) return 0;

  fd_acc_t *    acc  = b0.acc;
  uchar const * data = acc->data;
  ulong const   len  = acc->data_len;
  if( FD_UNLIKELY( !fd_pubkey_eq( fd_type_pun_const( acc->owner ), prog_id ) ) ) return 0;
  int   const   signs  = fd_instr_acc_is_signer_idx( instr, 0U, NULL );
  int           werr   = 0;
  if( FD_UNLIKELY( tag!=21U && ( !fd_borrowed_account_can_data_be_changed( &b0, &werr ) || werr ) ) ) return 0;

  static uchar const zero[ 170+12+5+4 ] = {0}; /* with room for all t22_required_sz counts */
  ulong        cu  = 0UL;
  ulong        ret = 0UL; /* data size to return */
  char const * name = NULL;
  char const * warn = NULL;
  t22_tlv_t    tlv[1] = {0}; /* of the mint, or of the account to close */

  switch( tag ) {

  case 17U: { /* SyncNative.  The reserve is what rent asks for now, whatever the account says. */
    ulong reserve = fd_rent_exempt_minimum_balance( &bank->f.rent, 165UL );
    if( FD_UNLIKELY( !spl || len!=165UL || data[ 108 ]!=1U || FD_LOAD( uint, data+109UL )!=1U || !conveyor_rent_known( &bank->f.rent ) ) ) return 0;
    if( FD_UNLIKELY( acc->lamports<reserve || acc->lamports-reserve<FD_LOAD( ulong, data+64UL ) ) ) return 0;
    cu = 201UL;
    break;
  }

  case 21U: { /* GetAccountDataSize */
    int ext = instr->data_sz==3U && instr->data[ 1 ]==7U && !instr->data[ 2 ];
    if( FD_UNLIKELY( instr->data_sz!=1U && !ext ) ) return 0;
    if( FD_UNLIKELY( signs || len<82UL || data[ 45 ]!=1U ) ) return 0;
    if( spl ) {
      if( FD_UNLIKELY( len!=82UL ) ) return 0;
      cu  = 179UL;
      ret = 165UL;
    } else {
      if( FD_UNLIKELY( !t22_tlv_parse( tlv, data, len, 1 ) || t22_ext( tlv, FD_T22_EXT_NON_TRANSFERABLE ) ) ) return 0;
      int fee   = !!t22_ext( tlv, FD_T22_EXT_FEE_CONFIG );
      int hook  = !!t22_ext( tlv, FD_T22_EXT_HOOK       );
      int pause = !!t22_ext( tlv, FD_T22_EXT_PAUSABLE   );
      int need  = fee+hook+pause;
      cu = ext ? 845UL : 718UL;
      if( tlv->cnt ) cu += 581UL+69UL*( (ulong)tlv->cnt-1UL )+(ulong)( ext ? 43*fee+45*hook+47*pause : 55*fee+57*hook+59*pause-12*( need-!!need ) );
      ret = 165UL+( ext || need ? 1UL : 0UL )+( ext ? 4UL : 0UL )+t22_required_sz( tlv );
      name = "Instruction: GetAccountDataSize";
    }
    break;
  }

  case 22U: /* InitializeImmutableOwner */
    if( FD_UNLIKELY( spl ? len!=165UL : ( len<170UL || len>sizeof(zero) ) ) ) return 0;
    if( FD_UNLIKELY( memcmp( data, zero, len ) ) ) return 0;
    cu   = spl ? 37UL : 734UL-2UL*(ulong)signs;
    name = spl ? NULL : "Instruction: InitializeImmutableOwner";
    break;

  case 18U: { /* InitializeAccount3 */
    uchar const * mint = b1.acc->data;
    ulong         mlen = b1.acc->data_len;
    if( FD_UNLIKELY( fd_instr_acc_is_signer_idx( instr, 1U, NULL ) || !fd_pubkey_eq( fd_type_pun_const( b1.acc->owner ), prog_id ) ||
                     mlen<82UL || mint[ 45 ]!=1U || !conveyor_rent_known( &bank->f.rent ) ) ) return 0;
    if( FD_UNLIKELY( len<165UL || memcmp( data, zero, 165UL ) || acc->lamports<fd_rent_exempt_minimum_balance( &bank->f.rent, len ) ) ) return 0;
    if( spl ) {
      if( FD_UNLIKELY( len!=165UL || mlen!=82UL ) ) return 0;
      int wsol = fd_pubkey_eq( fd_type_pun_const( b1.acc->pubkey ), &g_spl_native_mint );
      if( FD_UNLIKELY( !wsol && conveyor_key_near( b1.acc->pubkey, &g_spl_native_mint ) ) ) return 0;
      cu = wsol ? 229UL : 233UL;
    } else {
      static uchar const imm[ 5 ] = { 0U, 7U, 0U, 0U, 0U };
      if( FD_UNLIKELY( !t22_tlv_parse( tlv, mint, mlen, 1 ) || t22_ext( tlv, FD_T22_EXT_NON_TRANSFERABLE ) ||
                       conveyor_key_near( b1.acc->pubkey, &g_t22_native_mint ) ) ) return 0;
      if( FD_UNLIKELY( len!=170UL+t22_required_sz( tlv ) || memcmp( data+165UL, imm, 5UL ) || memcmp( data+170UL, zero, len-170UL ) ) ) return 0;
      uchar const * state = t22_ext( tlv, FD_T22_EXT_DEFAULT_STATE );
      if( FD_UNLIKELY( state && state[ 0 ]!=1U ) ) return 0;
      uchar const * perm = t22_ext( tlv, FD_T22_EXT_PERM_DELEGATE );
      if( perm ) {
        if( FD_UNLIKELY( conveyor_key_near( perm, &fd_solana_system_program_id /* zero */ ) ) ) return 0;
        warn = "Warning: Mint has a permanent delegate, so tokens in this account may be seized at any time";
      }
      cu = 1566UL-2UL*(ulong)signs;
      if( tlv->cnt ) {
        /* Two lookups, a pass over all entries, and one more extension
           added to the account for each that asks for it, each time past
           those added before. */
        ulong need = (ulong)fd_uint_popcnt( tlv->types & FD_T22_EXT_REQUIRE );
        cu += 1286UL+147UL*( (ulong)tlv->cnt-1UL )-2UL*FD_T22_CU_STEP+t22_look( tlv, FD_T22_EXT_DEFAULT_STATE, 68UL )+t22_look( tlv, FD_T22_EXT_PERM_DELEGATE, 171UL );
        cu += ( t22_ext( tlv, FD_T22_EXT_FEE_CONFIG ) ? 260UL : 0UL )+( t22_ext( tlv, FD_T22_EXT_HOOK ) ? 263UL : 0UL )+( t22_ext( tlv, FD_T22_EXT_PAUSABLE ) ? 253UL : 0UL );
        if( need ) cu += 42UL*( need-1UL )+FD_T22_CU_STEP*( need-1UL )*( need-2UL )/2UL;
      }
      name = "Instruction: InitializeAccount3";
    }
    break;
  }

  case 9U: { /* CloseAccount */
    fd_acc_t const * owner = dup ? b1.acc : b2.acc;
    if( FD_UNLIKELY( signs || !fd_instr_acc_is_signer_idx( instr, 2U, NULL ) || !fd_instr_acc_is_writable_idx( instr, 1U ) || b1.acc->data_len ||
                     ( !dup && fd_instr_acc_is_signer_idx( instr, 1U, NULL ) ) ) ) return 0;
    uint         other = FD_LOAD( uint, data+129UL ); /* someone else may close it */
    if( FD_UNLIKELY( ( spl ? len!=165UL : !t22_tlv_parse( tlv, data, len, 0 ) ) || data[ 108 ]!=1U || other>1U ||
                     memcmp( data+( other ? 133UL : 32UL ), owner->pubkey, 32UL ) ) ) return 0;
    if( FD_UNLIKELY( conveyor_ownerless( data+32UL ) || conveyor_maybe_multisig( owner ) || conveyor_key_near( acc->pubkey, b1.acc->pubkey ) ) ) return 0;
    uint native = FD_LOAD( uint, data+109UL );
    if( FD_UNLIKELY( native>1U || ( !native && FD_LOAD( ulong, data+64UL ) ) || b1.acc->lamports+acc->lamports<acc->lamports ) ) return 0;
    if( spl ) cu = ( dup ? 120UL : 118UL )-( native ? 2UL : 0UL )-(ulong)other;
    else {
      uchar const * withheld = t22_ext( tlv, FD_T22_EXT_FEE_AMOUNT );
      uchar const * guard    = t22_ext( tlv, FD_T22_EXT_CPI_GUARD  );
      if( FD_UNLIKELY( ( withheld && FD_LOAD( ulong, withheld ) ) || ( guard && guard[ 0 ] ) ) ) return 0;
      cu = ( dup ? 1240UL : fd_instr_acc_is_writable_idx( instr, 2U ) ? 1370UL : 1371UL )-( native ? 3UL : 0UL )+2UL*(ulong)other;
      if( tlv->cnt ) cu += 10UL+2UL*FD_T22_CU_STEP*(ulong)tlv->cnt+t22_look( tlv, FD_T22_EXT_FEE_AMOUNT, 77UL )+t22_look( tlv, FD_T22_EXT_CPI_GUARD, 69UL );
      name = "Instruction: CloseAccount";
    }
    break;
  }

  default: return 0;
  }

  if( FD_UNLIKELY( pre_insn_cus<heap_cost+cu ) ) return 0;

  /* Certain to succeed from here on */

  /* What is read matters only if the instruction is handled: the VM says
     itself what it reads.  The two that name a mint do not care for its
     supply.  The balance goes into the data of a wrapped SOL account, and
     to the destination of a close.  Else it only has to be enough. */
  if( FD_UNLIKELY( fd_exec_payer_tls ) ) {
    ushort const mint_at = tag==18U ? 1U : tag==21U ? 0U : USHORT_MAX;
    for( ushort i=0U; i<instr->acct_cnt; i++ ) {
      ushort ti = instr->accounts[ i ].index_in_transaction;
      if( FD_UNLIKELY( ti>=txn_out->accounts.cnt || !txn_out->accounts.account[ ti ] ) ) continue;
      if( i==mint_at ) fd_exec_payer_data_read_except( txn_out->accounts.account[ ti ], FD_TOKEN_SUPPLY_OFF, 8UL );
      else             fd_exec_payer_data_read_all( txn_out->accounts.account[ ti ] );
    }
    if( tag==9U || tag==17U || ( tag==18U && spl && fd_pubkey_eq( fd_type_pun_const( b1.acc->pubkey ), &g_spl_native_mint ) ) ) {
      fd_exec_payer_see( acc );
    } else if( tag==18U ) {
      fd_exec_payer_ask( acc, acc->lamports, fd_rent_exempt_minimum_balance( &bank->f.rent, len ) );
    }
  }

  if( tag!=21U && !( tag==22U && spl ) ) {
    uchar * out = NULL; ulong out_len = 0UL;
    FD_TEST( !fd_borrowed_account_get_data_mut( &b0, &out, &out_len ) );
    if( tag==17U ) {
      ulong reserve = fd_rent_exempt_minimum_balance( &bank->f.rent, 165UL );
      FD_STORE( ulong, out+113UL, reserve );
      FD_STORE( ulong, out+ 64UL, acc->lamports-reserve );
    } else if( tag==22U ) {
      out[ 166 ] = 7U;
    } else if( tag==18U ) {
      memcpy( out,       b1.acc->pubkey, 32UL );
      memcpy( out+32UL,  instr->data+1UL, 32UL );
      out[ 108 ] = 1U;
      if( !spl ) {
        /* The extensions the mint asks for, in the order it has them */
        ulong off = 170UL;
        out[ 165 ] = 2U;
        for( uint i=0U; i<tlv->cnt; i++ ) {
          uint add = ( tlv->types>>FD_T22_EXT_FEE_CONFIG )&1U && tlv->pos[ FD_T22_EXT_FEE_CONFIG ]==i ? FD_T22_EXT_FEE_AMOUNT
                   : ( tlv->types>>FD_T22_EXT_HOOK       )&1U && tlv->pos[ FD_T22_EXT_HOOK       ]==i ? FD_T22_EXT_HOOK_ACCOUNT
                   : ( tlv->types>>FD_T22_EXT_PAUSABLE   )&1U && tlv->pos[ FD_T22_EXT_PAUSABLE   ]==i ? FD_T22_EXT_PAUSABLE_ACCOUNT : 0U;
          if( !add ) continue;
          FD_STORE( ushort, out+off,     (ushort)add );
          FD_STORE( ushort, out+off+2UL, (ushort)t22_acct_ext_sz[ add ] );
          off += 4UL+(ulong)t22_acct_ext_sz[ add ];
        }
      }
      else if( fd_pubkey_eq( fd_type_pun_const( b1.acc->pubkey ), &g_spl_native_mint ) ) {
        ulong reserve = fd_rent_exempt_minimum_balance( &bank->f.rent, 165UL );
        out[ 109 ] = 1U;
        FD_STORE( ulong, out+113UL, reserve );
        FD_STORE( ulong, out+ 64UL, acc->lamports-reserve );
      }
    } else {
      ulong lamports = acc->lamports;
      memset( out, 0, out_len );
      FD_TEST( !fd_borrowed_account_checked_add_lamports( &b1, lamports ) );
      FD_TEST( !fd_borrowed_account_set_lamports( &b0, 0UL ) );
      FD_TEST( !fd_borrowed_account_set_data_length( &b0, 0UL ) );
      FD_TEST( !fd_borrowed_account_set_owner( &b0, &fd_solana_system_program_id ) );
    }
  }
  if( want>2U && !dup ) fd_borrowed_account_drop( &b2 );
  if( want>1U )         fd_borrowed_account_drop( &b1 );
  fd_borrowed_account_drop( &b0 );

  FD_TEST( !fd_executor_consume_cus( txn_out, heap_cost+cu ) );
  if( name ) fd_log_collector_program_log( instr_ctx, name, strlen( name ) );
  if( warn ) fd_log_collector_program_log( instr_ctx, warn, strlen( warn ) );
  fd_log_collector_program_consumed( instr_ctx, cu, pre_insn_cus );
  if( tag==21U ) {
    txn_out->details.return_data.len        = 8UL;
    txn_out->details.return_data.program_id = *prog_id;
    FD_STORE( ulong, txn_out->details.return_data.data, ret );
    fd_log_collector_program_return( instr_ctx );
  }
  __atomic_fetch_add( &g_conveyor_stats.token_fastpath_lifecycle_hits, 1UL, __ATOMIC_RELAXED );
  *out_instr_err = FD_EXECUTOR_INSTR_SUCCESS;
  return 1;
}

/* Execute the guard-checked native fast-path without modifying state if any
   precondition fails (returns 0 on fallthrough, 1 if handled). */
static int
conveyor_try_token_fastpath_core( fd_exec_instr_ctx_t *           instr_ctx,
                                  uchar                           is_deprecated,
                                  int                             prog_kind,
                                  int                             proved_only,
                                  int *                           out_instr_err ) {
  fd_instr_info_t const * instr   = instr_ctx->instr;
  fd_txn_out_t *          txn_out = instr_ctx->txn_out;

  if( FD_UNLIKELY( is_deprecated || !instr->data_sz ) ) return 0;
  uchar const tag = instr->data[ 0 ];
  if( proved_only && ( prog_kind!=FD_TOKEN_KIND_SPL || ( tag!=3U && tag!=12U ) ) ) return 0;

  if( tag == 9U || tag == 17U || tag == 18U || tag == 21U || tag == 22U ) return conveyor_try_token_lifecycle( instr_ctx, prog_kind, out_instr_err );
  if( prog_kind == FD_TOKEN_KIND_SPL && ( tag == 7U || tag == 8U || tag == 14U || tag == 15U ) ) return conveyor_try_spl_burn_mint( instr_ctx, out_instr_err );
  if( prog_kind == FD_TOKEN_KIND_TOKEN2022 && ( tag == 8U || tag == 10U || tag == 11U || tag == 15U ) ) return conveyor_try_t22_burn_thaw( instr_ctx, out_instr_err );
  if( prog_kind == FD_TOKEN_KIND_TOKEN2022 && ( tag == 7U || tag == 14U ) ) return conveyor_try_t22_mint_to( instr_ctx, out_instr_err );
  if( FD_UNLIKELY( instr->data_sz < 9U ) ) return 0;
  if( tag != 3U && tag != 12U ) return 0;

  ushort const req_accts = (tag == 12U) ? 4U : 3U;
  int const    extra     = instr->acct_cnt == req_accts + 1U; /* SPL Token accepts an account it does not need */
  if( FD_UNLIKELY( instr->acct_cnt != req_accts && !( extra && prog_kind == FD_TOKEN_KIND_SPL ) ) ) return 0;
  if( tag == 12U && instr->data_sz < 10U ) return 0;
  if( prog_kind == FD_TOKEN_KIND_TOKEN2022 && ( tag != 12U || instr->data_sz != 10U ) ) return 0;

  ulong const heap_size = txn_out->details.compute_budget.heap_size;
  if( FD_UNLIKELY( heap_size > FD_VM_HEAP_MAX ) ) return 0;
  ulong const pre_insn_cus = txn_out->details.compute_budget.compute_meter;
  ulong const heap_cost    = conveyor_calculate_heap_cost( heap_size, FD_VM_HEAP_COST );

  ushort const src_idx  = 0U;
  ushort const mint_idx = (tag == 12U) ? 1U : USHORT_MAX;
  ushort const dst_idx  = (tag == 12U) ? 2U : 1U;
  ushort const auth_idx = (tag == 12U) ? 3U : 2U;

  /* Transfers to the same account run in the VM.  The authority may be
     one of the two token accounts (a program's vault that owns itself). */
  ushort const t_src  = instr->accounts[ src_idx  ].index_in_transaction;
  ushort const t_dst  = instr->accounts[ dst_idx  ].index_in_transaction;
  ushort const t_auth = instr->accounts[ auth_idx ].index_in_transaction;
  ushort const t_mint = (tag == 12U) ? instr->accounts[ mint_idx ].index_in_transaction : USHORT_MAX;
  if( FD_UNLIKELY( t_src == t_dst || t_mint == t_src || t_mint == t_dst || t_mint == t_auth ) ) return 0;
  int const auth_dup = t_auth == t_src || t_auth == t_dst;
  int const proved   = prog_kind==FD_TOKEN_KIND_SPL && !auth_dup && !extra; /* what trjitt_token.h knows */
  if( proved_only && !proved ) return 0;
  if( FD_UNLIKELY( auth_dup && prog_kind != FD_TOKEN_KIND_SPL ) ) return 0;
  int extra_dup = 0;
  if( extra ) {
    ushort t_extra = instr->accounts[ req_accts ].index_in_transaction;
    extra_dup = t_extra == t_src || t_extra == t_dst || t_extra == t_mint || t_extra == t_auth;
  }

  /* Authority must be a signer */
  if( FD_UNLIKELY( !fd_instr_acc_is_signer_idx( instr, (uchar)auth_idx, NULL ) ) ) return 0;

  ulong amount = 0UL;
  memcpy( &amount, instr->data + 1UL, 8UL );

  /* Borrow instruction accounts (auto-dropped on scope exit) */
  fd_guarded_borrowed_account_t src_b  = {0};
  fd_guarded_borrowed_account_t mint_b = {0};
  fd_guarded_borrowed_account_t dst_b  = {0};
  fd_guarded_borrowed_account_t auth_b = {0};
  fd_guarded_borrowed_account_t extra_b = {0};

  if( FD_UNLIKELY( fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, src_idx,  &src_b  ) ) ) return 0;
  if( tag == 12U &&
      FD_UNLIKELY( fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, mint_idx, &mint_b ) ) ) return 0;
  if( FD_UNLIKELY( fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, dst_idx,  &dst_b  ) ) ) return 0;
  if( !auth_dup &&
      FD_UNLIKELY( fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, auth_idx, &auth_b ) ) ) return 0;
  if( extra && !extra_dup &&
      FD_UNLIKELY( fd_exec_instr_ctx_try_borrow_instr_account( instr_ctx, req_accts, &extra_b ) ) ) return 0;
  fd_acc_t const * auth_acc = auth_dup ? ( t_auth == t_src ? src_b.acc : dst_b.acc ) : auth_b.acc;

  /* None of the instruction accounts may be executable (serialization CU rule) */
  if( FD_UNLIKELY( src_b.acc->executable || dst_b.acc->executable || auth_acc->executable ||
                   (extra && !extra_dup && extra_b.acc->executable) ||
                   (tag == 12U && mint_b.acc->executable) ) ) {
    return 0;
  }

  /* Verify writable & owned-by-current-program on src and dst without setting touched yet */
  int berr0 = 0, berr1 = 0;
  if( FD_UNLIKELY( !fd_borrowed_account_can_data_be_changed( &src_b, &berr0 ) || berr0 != 0 ||
                   !fd_borrowed_account_can_data_be_changed( &dst_b, &berr1 ) || berr1 != 0 ) ) {
    return 0;
  }

  uchar const * src_data = src_b.acc->data; /* conveyor_tell, once it is handled */
  ulong const   src_len  = fd_borrowed_account_get_data_len( &src_b );
  uchar const * dst_data = dst_b.acc->data;
  ulong const   dst_len  = fd_borrowed_account_get_data_len( &dst_b );
  ulong const   auth_len = auth_acc->data_len;

  /* ---- Case 1: canonical SPL Token ---- */
  if( prog_kind == FD_TOKEN_KIND_SPL ) {
    if( FD_UNLIKELY( src_len != 165UL || dst_len != 165UL ) ) return 0;
    uint const  src_native = src_data[ 109 ]==1U;
    ulong const src_amt    = FD_LOAD( ulong, src_data + 64UL );
    ulong const dst_amt    = FD_LOAD( ulong, dst_data + 64UL );
    ulong       vm_cus     = 0UL;

    if( proved ) {
      /* No two accounts are the same and none is executable, by the
         checks above; the program is the known one. */
      TrjittTokenAccount t[ 4 ];
      fd_acc_t const *   a[ 4 ] = { src_b.acc, mint_b.acc, dst_b.acc, auth_acc };
      if( tag==3U ) { a[ 1 ] = dst_b.acc; a[ 2 ] = auth_acc; }
      for( ushort i=0U; i<req_accts; i++ ) {
        t[ i ] = (TrjittTokenAccount){ .key         = a[ i ]->pubkey,
                                       .owner       = a[ i ]->owner,
                                       .data        = a[ i ]->data,
                                       .data_len    = a[ i ]->data_len,
                                       .lamports    = a[ i ]->lamports,
                                       .is_signer   = (uchar)!!fd_instr_acc_is_signer_idx  ( instr, i, NULL ),
                                       .is_writable = (uchar)!!fd_instr_acc_is_writable_idx( instr, i ) };
      }
      vm_cus = trjitt_token_answer( t, req_accts, instr->data, instr->data_sz );
      if( FD_UNLIKELY( !vm_cus ) ) return 0;
    } else {
      /* The authority is one of the token accounts, or there is one
         account too many: another path of the program. */
      if( FD_UNLIKELY( auth_len == 355UL || src_data[ 108 ] != 1U || dst_data[ 108 ] != 1U ) ) return 0;

      /* A delegate that is, or shares a word with, the authority costs a
         different amount. */
      uint const src_delegate = FD_LOAD( uint, src_data + 72UL );
      if( FD_UNLIKELY( src_delegate > 1U || FD_LOAD( uint, src_data + 109UL ) > 1U || src_native != FD_LOAD( uint, dst_data + 109UL ) ) ) return 0;
      if( FD_UNLIKELY( src_delegate && conveyor_key_near( src_data + 76UL, auth_acc->pubkey ) ) ) return 0;
      if( src_native && FD_UNLIKELY( src_b.acc->lamports < amount || dst_b.acc->lamports + amount < amount ) ) return 0;
      if( FD_UNLIKELY( src_amt < amount || memcmp( src_data + 32UL, auth_acc->pubkey, 32UL ) || memcmp( src_data, dst_data, 32UL ) ) ) return 0;
      if( tag == 12U ) {
        uchar const * mint_data = mint_b.acc->data;
        ulong const   mint_len  = fd_borrowed_account_get_data_len( &mint_b );
        if( FD_UNLIKELY( mint_len != 82UL || mint_data[ 45 ] != 1U || mint_data[ 44 ] != instr->data[ 9 ] ||
                         memcmp( src_data, mint_b.acc->pubkey, 32UL ) ) ) return 0;
      }
      ulong const checked = (ulong)( tag == 12U );
      if( extra ) vm_cus = checked ? 180UL+2UL*(ulong)auth_dup : 143UL+2UL*(ulong)auth_dup;
      else        vm_cus = checked ? 187UL : 138UL;
      vm_cus += 2UL*(ulong)extra_dup;
      vm_cus += amount ? ( 7UL+checked )*src_native : 11UL+2UL*checked;
      vm_cus += ( 2UL+checked )*src_delegate;
    }

    if( FD_UNLIKELY( pre_insn_cus < heap_cost + vm_cus ) ) return 0;

    /* All guards satisfied: apply balance update, mark touched, bill exact CUs & log! */
    if( amount ) {
      conveyor_tell( src_b.acc, FD_TOKEN_AMOUNT_OFF, amount );
      conveyor_tell( dst_b.acc, FD_TOKEN_AMOUNT_OFF, 0UL    ); /* the sum wraps */
    } else {
      fd_exec_payer_data_read_except( src_b.acc, FD_TOKEN_AMOUNT_OFF, 8UL );
      fd_exec_payer_data_read_except( dst_b.acc, FD_TOKEN_AMOUNT_OFF, 8UL );
    }
    if( tag == 12U )           fd_exec_payer_data_read_except( mint_b.acc, FD_TOKEN_SUPPLY_OFF, 8UL );
    if( !auth_dup )            fd_exec_payer_data_read_all( auth_b.acc  );
    if( extra && !extra_dup )  fd_exec_payer_data_read_all( extra_b.acc );
    uchar * src_mut = NULL; ulong slen_mut = 0UL;
    uchar * dst_mut = NULL; ulong dlen_mut = 0UL;
    if( amount ) { /* otherwise the program returns without a write */
      if( FD_UNLIKELY( fd_borrowed_account_get_data_mut_told( &src_b, &src_mut, &slen_mut ) ||
                       fd_borrowed_account_get_data_mut_told( &dst_b, &dst_mut, &dlen_mut ) ) ) {
        return 0;
      }
      ulong new_src = src_amt - amount;
      ulong new_dst = dst_amt + amount; /* modulo 2^64, as the program does */
      fd_exec_payer_data_store( src_b.acc, FD_TOKEN_AMOUNT_OFF, new_src );
      fd_exec_payer_data_store( dst_b.acc, FD_TOKEN_AMOUNT_OFF, new_dst );
      if( src_native ) {
        FD_TEST( !fd_borrowed_account_checked_sub_lamports( &src_b, amount ) );
        FD_TEST( !fd_borrowed_account_checked_add_lamports( &dst_b, amount ) );
      }
    }

    if( extra && !extra_dup ) fd_borrowed_account_drop( &extra_b );
    if( !auth_dup ) fd_borrowed_account_drop( &auth_b );
    fd_borrowed_account_drop( &dst_b  );
    if( tag == 12U ) fd_borrowed_account_drop( &mint_b );
    fd_borrowed_account_drop( &src_b  );

    FD_TEST( fd_executor_consume_cus( txn_out, heap_cost + vm_cus ) == 0 );
    fd_log_collector_program_consumed( instr_ctx, vm_cus, pre_insn_cus );

    /* If MVCC tracking is active on this thread, record 64B accesses on src/dst */
    if( FD_UNLIKELY( amount && fd_vm_mvcc_tls_access_hook != NULL ) ) {
      fd_vm_mvcc_tls_access_hook( (ulong)(src_mut + 64UL), 8UL, 1U );
      fd_vm_mvcc_tls_access_hook( (ulong)(dst_mut + 64UL), 8UL, 1U );
    }

    __atomic_fetch_add( &g_conveyor_stats.token_fastpath_spl_hits, 1UL, __ATOMIC_RELAXED );
    if( proved ) __atomic_fetch_add( &g_conveyor_stats.token_fastpath_proved, 1UL, __ATOMIC_RELAXED );
    *out_instr_err = FD_EXECUTOR_INSTR_SUCCESS;
    return 1;
  }

  /* ---- Case 2: canonical Token-2022 TransferChecked (tag 12 was
     checked above) ---- */
  if( FD_UNLIKELY( fd_instr_acc_is_signer_idx( instr, (uchar)src_idx,  NULL ) ||
                   fd_instr_acc_is_signer_idx( instr, (uchar)dst_idx,  NULL ) ||
                   fd_instr_acc_is_signer_idx( instr, (uchar)mint_idx, NULL ) ) ) {
    return 0;
  }

  if( FD_UNLIKELY( conveyor_maybe_multisig( auth_b.acc ) ) ) return 0;

  /* The program compares the two addresses to find a transfer to itself */
  if( FD_UNLIKELY( conveyor_key_near( src_b.acc->pubkey, dst_b.acc->pubkey ) ) ) return 0;

  t22_tlv_t src_tlv[1], dst_tlv[1], mint_tlv[1];
  if( FD_UNLIKELY( !t22_tlv_parse( src_tlv, src_data, src_len, 0 ) || !t22_tlv_parse( dst_tlv, dst_data, dst_len, 0 ) ) ) return 0;

  if( FD_UNLIKELY( src_data[ 108 ] != 1U || dst_data[ 108 ] != 1U ) ) return 0;
  uint src_del_tag = 0U, src_nat_tag = 0U, dst_nat_tag = 0U;
  memcpy( &src_del_tag, src_data +  72UL, 4UL );
  memcpy( &src_nat_tag, src_data + 109UL, 4UL );
  memcpy( &dst_nat_tag, dst_data + 109UL, 4UL );
  if( FD_UNLIKELY( src_del_tag != 0U || src_nat_tag != 0U || dst_nat_tag != 0U ) ) return 0;

  ulong src_amt = 0UL, dst_amt = 0UL;
  memcpy( &src_amt, src_data + 64UL, 8UL );
  memcpy( &dst_amt, dst_data + 64UL, 8UL );
  if( FD_UNLIKELY( src_amt < amount ) ) return 0;

  if( FD_UNLIKELY( memcmp( mint_b.acc->owner, g_token_2022_id.uc, 32UL ) != 0 ) ) return 0;
  uchar const * mint_data = mint_b.acc->data;
  ulong const   mint_len  = fd_borrowed_account_get_data_len( &mint_b );
  if( FD_UNLIKELY( mint_len < 82UL || mint_data[ 45 ] != 1U || mint_data[ 44 ] != instr->data[ 9 ] ) ) return 0;
  if( FD_UNLIKELY( !t22_tlv_parse( mint_tlv, mint_data, mint_len, 1 ) ) ) return 0;

  /* A pause switch that is off, a hook without a program, a memo
     requirement or CPI guard that is not set: extensions that cost their
     lookup and do nothing else. */
  static uchar const no_program[ 32 ] = {0};
  uchar const * paused = t22_ext( mint_tlv, FD_T22_EXT_PAUSABLE      );
  uchar const * hook   = t22_ext( mint_tlv, FD_T22_EXT_HOOK          );
  uchar const * guard  = t22_ext( src_tlv,  FD_T22_EXT_CPI_GUARD     );
  uchar const * memo   = t22_ext( dst_tlv,  FD_T22_EXT_MEMO_TRANSFER );
  if( FD_UNLIKELY( ( paused && paused[ 32 ] ) || ( hook && memcmp( hook + 32UL, no_program, 32UL ) ) || ( guard && guard[ 0 ] ) || ( memo && memo[ 0 ] ) ) ) return 0;
  int const perm = t22_authority( src_data, mint_tlv, auth_b.acc->pubkey );
  if( FD_UNLIKELY( perm < 0 ) ) return 0;

  ulong vm_cus = 1791UL + 8UL*(ulong)perm - ( fd_instr_acc_is_writable_idx( instr, (uchar)auth_idx ) ? 1UL : 0UL );
  if( mint_tlv->cnt ) vm_cus += 514UL + t22_look( mint_tlv, FD_T22_EXT_FEE_CONFIG,    260UL ) + t22_look( mint_tlv, FD_T22_EXT_PAUSABLE, 68UL )
                                      + t22_look( mint_tlv, FD_T22_EXT_PERM_DELEGATE,  80UL ) + t22_look( mint_tlv, FD_T22_EXT_HOOK,     73UL );
  if( src_tlv->cnt )  vm_cus += 12UL + FD_T22_CU_STEP*(ulong)src_tlv->cnt + t22_look( src_tlv, FD_T22_EXT_CPI_GUARD,     perm ? 71UL : 86UL );
  if( dst_tlv->cnt )  vm_cus += 12UL + FD_T22_CU_STEP*(ulong)dst_tlv->cnt + t22_look( dst_tlv, FD_T22_EXT_MEMO_TRANSFER, 68UL );
  ulong         fee     = 0UL;
  uchar const * fee_cfg = t22_ext( mint_tlv, FD_T22_EXT_FEE_CONFIG );
  if( fee_cfg ) {
    if( FD_UNLIKELY( !fd_sysvar_cache_clock_is_valid( instr_ctx->sysvar_cache ) ) ) return 0;
    ulong epoch = fd_sysvar_cache_clock_read_nofail( instr_ctx->sysvar_cache ).epoch;
    if( FD_UNLIKELY( !t22_fee( fee_cfg, dst_tlv, epoch, amount, &fee, &vm_cus ) ) ) return 0;
  }
  if( FD_UNLIKELY( memcmp( src_data, mint_b.acc->pubkey, 32UL ) != 0 ||
                   memcmp( dst_data, mint_b.acc->pubkey, 32UL ) != 0 ) ) {
    return 0;
  }

  if( FD_UNLIKELY( dst_amt + amount < dst_amt ) ) return 0;
  if( FD_UNLIKELY( pre_insn_cus < heap_cost + vm_cus ) ) return 0;

  ulong const withheld_off = fee ? (ulong)dst_tlv->off[ FD_T22_EXT_FEE_AMOUNT ] : 0UL;
  conveyor_tell( src_b.acc,  FD_TOKEN_AMOUNT_OFF, amount );
  conveyor_tell( dst_b.acc,  FD_TOKEN_AMOUNT_OFF, amount ? 0UL-amount : 0UL ); /* with that much it overflows */
  if( fee ) conveyor_tell( dst_b.acc, withheld_off, 0UL-fee );
  fd_exec_payer_data_read_except( mint_b.acc, FD_TOKEN_SUPPLY_OFF, 8UL );
  fd_exec_payer_data_read_all( auth_b.acc );
  uchar * src_mut = NULL; ulong slen_mut = 0UL;
  uchar * dst_mut = NULL; ulong dlen_mut = 0UL;
  if( FD_UNLIKELY( fd_borrowed_account_get_data_mut_told( &src_b, &src_mut, &slen_mut ) ||
                   fd_borrowed_account_get_data_mut_told( &dst_b, &dst_mut, &dlen_mut ) ) ) {
    return 0;
  }

  ulong new_src = src_amt - amount;
  ulong new_dst = dst_amt + amount - fee;
  fd_exec_payer_data_store( src_b.acc, FD_TOKEN_AMOUNT_OFF, new_src );
  fd_exec_payer_data_store( dst_b.acc, FD_TOKEN_AMOUNT_OFF, new_dst );
  if( fee ) {
    uchar * withheld = dst_mut + withheld_off;
    fd_exec_payer_data_store( dst_b.acc, withheld_off, FD_LOAD( ulong, withheld ) + fee );
    if( FD_UNLIKELY( fd_vm_mvcc_tls_access_hook != NULL ) ) fd_vm_mvcc_tls_access_hook( (ulong)withheld, 8UL, 1U );
  }

  fd_borrowed_account_drop( &auth_b );
  fd_borrowed_account_drop( &dst_b  );
  fd_borrowed_account_drop( &mint_b );
  fd_borrowed_account_drop( &src_b  );

  FD_TEST( fd_executor_consume_cus( txn_out, heap_cost + vm_cus ) == 0 );
  fd_log_collector_program_log( instr_ctx, "Instruction: TransferChecked", 28UL );
  fd_log_collector_program_consumed( instr_ctx, vm_cus, pre_insn_cus );

  if( FD_UNLIKELY( fd_vm_mvcc_tls_access_hook != NULL ) ) {
    fd_vm_mvcc_tls_access_hook( (ulong)(src_mut + 64UL), 8UL, 1U );
    fd_vm_mvcc_tls_access_hook( (ulong)(dst_mut + 64UL), 8UL, 1U );
  }

  __atomic_fetch_add( &g_conveyor_stats.token_fastpath_t22_hits, 1UL, __ATOMIC_RELAXED );
  *out_instr_err = FD_EXECUTOR_INSTR_SUCCESS;
  return 1;
}

/* Differential verification snapshot for EMBERDANCER_VERIFY_TOKEN_FASTPATH=1.
   data holds the first bytes of the account.  The two token accounts fit
   whole; a longer mint or authority is one the program cannot write. */
struct fd_fastpath_verify_acc_snap {
  ushort idx_in_txn;
  ulong  lamports;
  ulong  data_len;
  uchar  owner[ 32 ];
  uchar  touched;
  uchar  is_writable;
  uchar  data[ 1024 ];
};
typedef struct fd_fastpath_verify_acc_snap fd_fastpath_verify_acc_snap_t;

int
fd_exec_conveyor_is_token( fd_pubkey_t const * program_id ) {
  conveyor_ensure_init();
  ulong w0 = FD_LOAD( ulong, program_id->uc );
  return ( w0==g_spl_token_w0 && fd_pubkey_eq( program_id, &g_spl_token_id ) ) || ( w0==g_token_2022_w0 && fd_pubkey_eq( program_id, &g_token_2022_id ) );
}

int
fd_exec_conveyor_try_token_fastpath_loader( fd_exec_instr_ctx_t *   instr_ctx,
                                            fd_pubkey_t const *     program_id,
                                            fd_borrowed_account_t * program_account,
                                            int *                   out_instr_err ) {
  conveyor_ensure_init();

  /* Fast 64-bit word-0 reject (~1 ns for non-Token programs) */
  ulong prog_w0 = FD_LOAD( ulong, program_id->uc );
  int expected_kind;
  if( prog_w0 == g_spl_token_w0 && fd_pubkey_eq( program_id, &g_spl_token_id ) ) {
    expected_kind = FD_TOKEN_KIND_SPL;
  } else if( prog_w0 == g_token_2022_w0 && fd_pubkey_eq( program_id, &g_token_2022_id ) ) {
    expected_kind = FD_TOKEN_KIND_TOKEN2022;
  } else {
    return 0;
  }

  if( FD_UNLIKELY( t_in_fastpath_verify || conveyor_strict_vm_cpi_active() || conveyor_verify_fastpath_active() ) ) return 0;
  int const mode = fd_exec_conveyor_get_token_fastpath();
  if( mode==FD_EXEC_TOKEN_FASTPATH_OFF ) return 0;
  int const proved_only = mode==FD_EXEC_TOKEN_FASTPATH_PROVED;

  fd_runtime_t * runtime = instr_ctx->runtime;
  if( FD_UNLIKELY( runtime->log.enable_vm_tracing ) ) return 0;
  if( FD_UNLIKELY( runtime->log.dump_proto_ctx &&
                   instr_ctx->bank->f.slot >= runtime->log.dump_proto_ctx->dump_proto_start_slot &&
                   runtime->log.dump_proto_ctx->dump_syscall_to_pb ) ) {
    return 0;
  }

  fd_exec_spec_bind_t * bind = fd_exec_spec_tls_bind;
  if( FD_UNLIKELY( bind && bind->vm_only ) ) {
    fd_instr_info_t const * ins = instr_ctx->instr;
    for( ushort a = 0U; a < ins->acct_cnt; a++ ) {
      for( uint s = 0U; s < bind->cnt; s++ ) {
        if( (int)ins->accounts[ a ].index_in_transaction == bind->acct[ s ].idx_in_txn ) return 0;
      }
    }
  }

  /* Verify loader ownership and upgradeable ProgramData / DelayVisibility
     gates before consulting the tile's held program record. */
  fd_acc_t const * prog_acc    = program_account->acc;
  ulong            deploy_slot = 0UL;
  if( fd_pubkey_eq( fd_type_pun_const( prog_acc->owner ), &fd_solana_bpf_loader_program_id ) ) {
    deploy_slot = 0UL;
  } else if( fd_pubkey_eq( fd_type_pun_const( prog_acc->owner ), &fd_solana_bpf_loader_upgradeable_program_id ) ) {
    if( FD_UNLIKELY( prog_acc->data_len < SIZE_OF_PROGRAM ||
                     FD_LOAD( uint, prog_acc->data ) != FD_BPF_STATE_PROGRAM ) ) {
      return 0;
    }
    fd_pubkey_t const * programdata_pubkey = (fd_pubkey_t const *)( prog_acc->data + 4UL );
    int from_parent_copy   = 0;
    int pd_write_this_slot = 0;
    fd_acc_t const * progdata_ro = fd_runtime_get_executable_account(
        instr_ctx->txn_out, programdata_pubkey, &from_parent_copy, &pd_write_this_slot );
    if( FD_UNLIKELY( !progdata_ro ||
                     progdata_ro->data_len < PROGRAMDATA_METADATA_SIZE ||
                     FD_LOAD( uint, progdata_ro->data ) != FD_BPF_STATE_PROGRAM_DATA ||
                     progdata_ro->data[ 12 ] > 1U ) ) {
      return 0;
    }
    deploy_slot = FD_LOAD( ulong, progdata_ro->data + 4UL );
    if( FD_LIKELY( !from_parent_copy ) ) {
      if( FD_UNLIKELY( deploy_slot >= instr_ctx->bank->f.slot ) ) return 0;
    } else {
      if( FD_UNLIKELY( pd_write_this_slot ) ) return 0;
    }
  } else {
    return 0;
  }

  fd_progcache_rec_t const * rec = fd_progcache_peek_held(
      runtime->progcache, instr_ctx->bank->progcache_fork_id, program_id, deploy_slot );
  if( FD_UNLIKELY( !rec ) ) return 0;

  int prog_kind = fd_exec_conveyor_prog_kind( runtime->progcache->join->data_base, rec, expected_kind );
  if( FD_UNLIKELY( prog_kind <= 0 ) ) return 0;

  if( FD_UNLIKELY( bind ) ) {
    bind->instr_token_kind = (prog_kind == FD_TOKEN_KIND_SPL) ? FD_EXEC_TOKEN_KIND_SPL : FD_EXEC_TOKEN_KIND_TOKEN2022;
  }

  fd_borrowed_account_drop( program_account );
  int handled = conveyor_try_token_fastpath_core( instr_ctx, 0U, prog_kind, proved_only, out_instr_err );
  if( FD_LIKELY( handled ) ) return 1;

  __atomic_fetch_add( &g_conveyor_stats.token_fastpath_fallbacks, 1UL, __ATOMIC_RELAXED );
  FD_TEST( !fd_exec_instr_ctx_try_borrow_last_program_account( instr_ctx, program_account ) );
  return -1;
}

int
fd_exec_conveyor_try_token_fastpath( fd_exec_instr_ctx_t *           instr_ctx,
                                     struct fd_progcache_rec const * cache_entry,
                                     uchar                           is_deprecated,
                                     int *                           out_instr_err ) {
  if( FD_UNLIKELY( t_in_fastpath_verify ) ) return 0;
  conveyor_ensure_init();

  /* Tell a speculative engine which program this instruction runs
     before any path below returns. */
  if( FD_UNLIKELY( fd_exec_spec_tls_bind ) ) {
    int kind = FD_EXEC_TOKEN_KIND_NONE;
    fd_pubkey_t const * pid = NULL;
    if( fd_exec_instr_ctx_get_last_program_key( instr_ctx, &pid ) == 0 && pid ) {
      int want = fd_pubkey_eq( pid, &g_spl_token_id )  ? FD_TOKEN_KIND_SPL
               : fd_pubkey_eq( pid, &g_token_2022_id ) ? FD_TOKEN_KIND_TOKEN2022
               : FD_TOKEN_KIND_NONE;
      if( want != FD_TOKEN_KIND_NONE &&
          fd_exec_conveyor_prog_kind( instr_ctx->runtime->progcache->join->data_base, cache_entry, want ) == want ) {
        kind = (want == FD_TOKEN_KIND_SPL) ? FD_EXEC_TOKEN_KIND_SPL : FD_EXEC_TOKEN_KIND_TOKEN2022;
      }
    }
    fd_exec_spec_tls_bind->instr_token_kind = kind;
  }

  if( FD_UNLIKELY( conveyor_strict_vm_cpi_active() ) ) return 0;
  int const verify_mode = conveyor_verify_fastpath_active();
  int const mode        = fd_exec_conveyor_get_token_fastpath();
  if( mode==FD_EXEC_TOKEN_FASTPATH_OFF ) return 0;
  int const proved_only = mode==FD_EXEC_TOKEN_FASTPATH_PROVED;

  /* A speculative engine that tracks VM accesses to an override cannot
     see what the native path reads: such instructions stay in the VM. */
  fd_exec_spec_bind_t const * bind = fd_exec_spec_tls_bind;
  if( FD_UNLIKELY( bind && bind->vm_only ) ) {
    fd_instr_info_t const * ins = instr_ctx->instr;
    for( ushort a = 0U; a < ins->acct_cnt; a++ ) {
      for( uint s = 0U; s < bind->cnt; s++ ) {
        if( (int)ins->accounts[ a ].index_in_transaction == bind->acct[ s ].idx_in_txn ) return 0;
      }
    }
  }

  fd_runtime_t * runtime = instr_ctx->runtime;
  if( FD_UNLIKELY( runtime->log.enable_vm_tracing ) ) return 0;
  if( FD_UNLIKELY( runtime->log.dump_proto_ctx &&
                   instr_ctx->bank->f.slot >= runtime->log.dump_proto_ctx->dump_proto_start_slot &&
                   runtime->log.dump_proto_ctx->dump_syscall_to_pb ) ) {
    return 0;
  }

  /* Fast 64-bit word-0 reject (~2 ns for non-Token contracts) */
  fd_pubkey_t const * prog_id = NULL;
  if( FD_UNLIKELY( fd_exec_instr_ctx_get_last_program_key( instr_ctx, &prog_id ) != 0 || !prog_id ) ) {
    return 0;
  }
  ulong prog_w0 = 0UL;
  memcpy( &prog_w0, prog_id->uc, 8UL );

  int expected_kind = FD_TOKEN_KIND_NONE;
  if( prog_w0 == g_spl_token_w0 && fd_pubkey_eq( prog_id, &g_spl_token_id ) ) {
    expected_kind = FD_TOKEN_KIND_SPL;
  } else if( prog_w0 == g_token_2022_w0 && fd_pubkey_eq( prog_id, &g_token_2022_id ) ) {
    expected_kind = FD_TOKEN_KIND_TOKEN2022;
  } else {
    return 0;
  }

  /* Cryptographic relocated-rodata SHA-256 verification against canonical ELF */
  int prog_kind = fd_exec_conveyor_prog_kind( instr_ctx->runtime->progcache->join->data_base, cache_entry, expected_kind );
  if( FD_UNLIKELY( prog_kind <= 0 ) ) {
    conveyor_warn_prog( cache_entry, expected_kind );
    __atomic_fetch_add( &g_conveyor_stats.token_fastpath_fallbacks, 1UL, __ATOMIC_RELAXED );
    return 0;
  }

  if( FD_LIKELY( !verify_mode ) ) {
    int handled = conveyor_try_token_fastpath_core(
        instr_ctx, is_deprecated, prog_kind, proved_only, out_instr_err );
    if( !handled ) {
      __atomic_fetch_add( &g_conveyor_stats.token_fastpath_fallbacks, 1UL, __ATOMIC_RELAXED );
    }
    return handled;
  }

  /* ---- Differential Verification Mode (EMBERDANCER_VERIFY_TOKEN_FASTPATH=1) ----
     Snapshot complete pre-state, run native fast-path, capture post-state,
     restore pre-state, run full sBPF VM, and assert 100% byte-for-byte parity! */
  fd_instr_info_t const * instr   = instr_ctx->instr;
  fd_txn_out_t *          txn_out = instr_ctx->txn_out;
  fd_log_collector_t *    log     = runtime->log.log_collector;

  if( instr->acct_cnt > 5U ) {
    __atomic_fetch_add( &g_conveyor_stats.token_fastpath_fallbacks, 1UL, __ATOMIC_RELAXED );
    return 0;
  }

  fd_fastpath_verify_acc_snap_t pre_acc [ 5 ];
  fd_fastpath_verify_acc_snap_t fast_acc[ 5 ];
  for( ushort k = 0U; k < instr->acct_cnt; k++ ) {
    ushort tidx = instr->accounts[ k ].index_in_transaction;
    if( tidx >= txn_out->accounts.cnt || !txn_out->accounts.account[ tidx ] ) return 0;
    fd_acc_t const * a = txn_out->accounts.account[ tidx ];
    uchar const writable = (uchar)fd_instr_acc_is_writable_idx( instr, k );
    if( FD_UNLIKELY( writable && a->data_len > sizeof(pre_acc[ k ].data) ) ) {
      __atomic_fetch_add( &g_conveyor_stats.token_fastpath_fallbacks, 1UL, __ATOMIC_RELAXED );
      return 0;
    }
    pre_acc[ k ].idx_in_txn  = tidx;
    pre_acc[ k ].lamports    = a->lamports;
    pre_acc[ k ].data_len    = a->data_len;
    memcpy( pre_acc[ k ].owner, a->owner, 32UL );
    pre_acc[ k ].touched     = txn_out->accounts.touched[ tidx ];
    pre_acc[ k ].is_writable = writable;
    if( a->data_len > 0UL && a->data ) {
      memcpy( pre_acc[ k ].data, a->data, fd_ulong_min( a->data_len, sizeof(pre_acc[ k ].data) ) );
    }
  }

  ulong const          pre_cu       = txn_out->details.compute_budget.compute_meter;
  ulong const          pre_depleted = txn_out->details.compute_budget.depleted_units;
  long const           pre_resize   = txn_out->details.accounts_resize_delta;
  __typeof__(txn_out->err) pre_err      = txn_out->err;
  fd_txn_return_data_t pre_ret      = txn_out->details.return_data;
  ushort const         pre_log_bsz  = log ? log->buf_sz : 0U;
  ushort const         pre_log_lsz  = log ? log->log_sz : 0U;
  uchar const          pre_log_warn = log ? log->warn   : 0U;

  int fast_rc = FD_EXECUTOR_INSTR_SUCCESS;
  int handled = conveyor_try_token_fastpath_core( instr_ctx, is_deprecated, prog_kind, proved_only, &fast_rc );

  if( !handled ) {
    __atomic_fetch_add( &g_conveyor_stats.token_fastpath_fallbacks, 1UL, __ATOMIC_RELAXED );
    return 0;
  }

  /* Capture fast-path post-state */
  ulong const          fast_cu       = txn_out->details.compute_budget.compute_meter;
  ulong const          fast_depleted = txn_out->details.compute_budget.depleted_units;
  long const           fast_resize   = txn_out->details.accounts_resize_delta;
  __typeof__(txn_out->err) fast_err      = txn_out->err;
  fd_txn_return_data_t fast_ret      = txn_out->details.return_data;
  ushort const         fast_log_bsz  = log ? log->buf_sz : 0U;
  ushort const         fast_log_lsz  = log ? log->log_sz : 0U;
  uchar const          fast_log_warn = log ? log->warn   : 0U;
  uchar                fast_log_tail[ 512 ];
  ulong const          fast_log_delta = (log && fast_log_bsz >= pre_log_bsz)
                                          ? (ulong)(fast_log_bsz - pre_log_bsz)
                                          : 0UL;
  FD_TEST( fast_log_delta <= sizeof(fast_log_tail) );
  if( fast_log_delta > 0UL ) {
    memcpy( fast_log_tail, log->buf + pre_log_bsz, fast_log_delta );
  }
  for( ushort k = 0U; k < instr->acct_cnt; k++ ) {
    ushort tidx = pre_acc[ k ].idx_in_txn;
    fd_acc_t const * a = txn_out->accounts.account[ tidx ];
    fast_acc[ k ].idx_in_txn = tidx;
    fast_acc[ k ].lamports   = a->lamports;
    fast_acc[ k ].data_len   = a->data_len;
    memcpy( fast_acc[ k ].owner, a->owner, 32UL );
    fast_acc[ k ].touched    = txn_out->accounts.touched[ tidx ];
    if( a->data_len > 0UL && a->data ) {
      memcpy( fast_acc[ k ].data, a->data, fd_ulong_min( a->data_len, sizeof(fast_acc[ k ].data) ) );
    }
  }

  /* Restore exact pre-state for writable accounts and execute the full
     unmodified sBPF VM as a reference oracle.  Never write back into
     read-only or unowned shared-cache account buffers, and suspend
     speculative early-run payer fault injection (fd_exec_payer_tls) so
     hidden-lamport traps do not abort the reference VM run. */
  for( ushort k = 0U; k < instr->acct_cnt; k++ ) {
    if( !pre_acc[ k ].is_writable ) continue;
    ushort tidx = pre_acc[ k ].idx_in_txn;
    fd_acc_t * a = txn_out->accounts.account[ tidx ];
    a->lamports  = pre_acc[ k ].lamports;
    a->data_len  = pre_acc[ k ].data_len;
    memcpy( a->owner, pre_acc[ k ].owner, 32UL );
    txn_out->accounts.touched[ tidx ] = pre_acc[ k ].touched;
    if( pre_acc[ k ].data_len > 0UL && a->data && a->_lazy != FD_ACCDB_LAZY_UNOWN ) {
      memcpy( a->data, pre_acc[ k ].data, pre_acc[ k ].data_len );
    }
  }
  txn_out->details.compute_budget.compute_meter  = pre_cu;
  txn_out->details.compute_budget.depleted_units = pre_depleted;
  txn_out->details.accounts_resize_delta         = pre_resize;
  txn_out->err                                   = pre_err;
  txn_out->details.return_data                   = pre_ret;
  if( log ) {
    log->buf_sz = pre_log_bsz;
    log->log_sz = pre_log_lsz;
    log->warn   = pre_log_warn;
  }

  fd_exec_payer_t * saved_payer = fd_exec_payer_tls;
  fd_exec_payer_tls             = NULL;
  t_in_fastpath_verify          = 1;
  int vm_rc = fd_bpf_execute_vm_only( instr_ctx, cache_entry, is_deprecated );
  t_in_fastpath_verify          = 0;
  fd_exec_payer_tls             = saved_payer;

  /* 100% Exact Differential Parity Assertions (Return, CU, Accounts, Logs) */
  if( FD_UNLIKELY( fast_rc != vm_rc ||
                   fast_cu != txn_out->details.compute_budget.compute_meter ||
                   fast_depleted != txn_out->details.compute_budget.depleted_units ||
                   fast_resize != txn_out->details.accounts_resize_delta ||
                   fast_err.custom_err != txn_out->err.custom_err ||
                   fast_ret.len != txn_out->details.return_data.len ) ) {
    FD_LOG_CRIT(( "EMBERDANCER_VERIFY_TOKEN_FASTPATH mismatch: tag=%u kind=%d fast_rc=%d vm_rc=%d fast_cu=%lu vm_cu=%lu (diff=%ld)",
                 (uint)instr->data[ 0 ], prog_kind, fast_rc, vm_rc, fast_cu, txn_out->details.compute_budget.compute_meter,
                 (long)fast_cu - (long)txn_out->details.compute_budget.compute_meter ));
  }
  if( fast_ret.len > 0UL ) {
    FD_TEST( fd_pubkey_eq( &fast_ret.program_id, &txn_out->details.return_data.program_id ) );
    FD_TEST( !memcmp( fast_ret.data, txn_out->details.return_data.data, fast_ret.len ) );
  }
  for( ushort k = 0U; k < instr->acct_cnt; k++ ) {
    ushort tidx = pre_acc[ k ].idx_in_txn;
    fd_acc_t const * a = txn_out->accounts.account[ tidx ];
    if( FD_UNLIKELY( fast_acc[ k ].lamports!=a->lamports || fast_acc[ k ].data_len!=a->data_len || memcmp( fast_acc[ k ].owner, a->owner, 32UL ) ||
                     fast_acc[ k ].touched!=txn_out->accounts.touched[ tidx ] ) ) {
      FD_LOG_CRIT(( "EMBERDANCER_VERIFY_TOKEN_FASTPATH mismatch: tag=%u kind=%d account %u of %u: lamports %lu, size %lu, written %u, in the VM %lu, %lu, %u",
                    (uint)instr->data[ 0 ], prog_kind, (uint)k, (uint)instr->acct_cnt, fast_acc[ k ].lamports, fast_acc[ k ].data_len, (uint)fast_acc[ k ].touched,
                    a->lamports, a->data_len, (uint)txn_out->accounts.touched[ tidx ] ));
    }
    if( a->data_len > 0UL ) {
      for( ulong i=0UL; i<fd_ulong_min( a->data_len, sizeof(fast_acc[ k ].data) ); i++ ) {
        if( FD_UNLIKELY( fast_acc[ k ].data[ i ]!=a->data[ i ] ) ) {
          FD_LOG_CRIT(( "EMBERDANCER_VERIFY_TOKEN_FASTPATH mismatch: tag=%u kind=%d account %u byte %lu of %lu: %02x, in the VM %02x",
                        (uint)instr->data[ 0 ], prog_kind, (uint)k, i, a->data_len, fast_acc[ k ].data[ i ], a->data[ i ] ));
        }
      }
    }
  }
  if( log && !log->disabled &&
      FD_UNLIKELY( fast_log_bsz!=log->buf_sz || fast_log_lsz!=log->log_sz || fast_log_warn!=log->warn ||
                   memcmp( fast_log_tail, log->buf+pre_log_bsz, fast_log_delta ) ) ) {
    FD_LOG_CRIT(( "EMBERDANCER_VERIFY_TOKEN_FASTPATH mismatch: tag=%u kind=%d logs %lu bytes, in the VM %lu, or different ones",
                  (uint)instr->data[ 0 ], prog_kind, fast_log_delta, (ulong)log->buf_sz-(ulong)pre_log_bsz ));
  }

  __atomic_fetch_add( &g_conveyor_stats.token_fastpath_verified, 1UL, __ATOMIC_RELAXED );
  *out_instr_err = vm_rc;
  return 1;
}

/* ============================================================================
 * Pillar 3: Fine-Grained 64 B Sub-Account Cache-Line Read/Write MVCC
 * ============================================================================ */

void
fd_subacct_mvcc_tx_set_init( fd_subacct_mvcc_tx_set_t * set,
                             ulong                      slab_len ) {
  uint lines = (uint)((slab_len + FD_SUBACCT_MVCC_LINE_BYTES - 1UL) >> FD_SUBACCT_MVCC_LINE_SHIFT);
  if( lines > FD_SUBACCT_MVCC_MAX_LINES ) lines = (uint)FD_SUBACCT_MVCC_MAX_LINES;
  uint words = (lines + 63U) >> 6U;
  if( words == 0U ) words = 1U;
  if( words > FD_SUBACCT_MVCC_BMAP_WORDS ) words = (uint)FD_SUBACCT_MVCC_BMAP_WORDS;

  memset( set->read_bmap,  0, (size_t)words * sizeof(ulong) );
  memset( set->write_bmap, 0, (size_t)words * sizeof(ulong) );
  memset( set->dirty_bmap, 0, (size_t)words * sizeof(ulong) );
  set->line_cnt      = lines;
  set->bmap_words    = words;
  set->meta_written  = 0U;
  set->full_conflict = (uchar)(slab_len > FD_SUBACCT_MVCC_MAX_SLAB_BYTES);
}

void
fd_subacct_mvcc_record_span( fd_subacct_mvcc_tx_set_t * set,
                             ulong                      off,
                             ulong                      sz,
                             ulong                      slab_cap,
                             uchar                      is_write ) {
  if( FD_UNLIKELY( !sz || off >= slab_cap ) ) return;
  if( FD_UNLIKELY( off >= FD_SUBACCT_MVCC_MAX_SLAB_BYTES ) ) {
    set->full_conflict = 1U;
    return;
  }
  ulong end_off = off + (sz - 1UL);
  if( end_off >= slab_cap ) end_off = slab_cap - 1UL;
  if( FD_UNLIKELY( end_off >= FD_SUBACCT_MVCC_MAX_SLAB_BYTES ) ) {
    set->full_conflict = 1U;
    end_off = FD_SUBACCT_MVCC_MAX_SLAB_BYTES - 1UL;
  }

  uint l0 = (uint)(off     >> FD_SUBACCT_MVCC_LINE_SHIFT);
  uint l1 = (uint)(end_off >> FD_SUBACCT_MVCC_LINE_SHIFT);
  uint w0 = l0 >> 6U;
  uint w1 = l1 >> 6U;
  if( w1 >= set->bmap_words && w1 < FD_SUBACCT_MVCC_BMAP_WORDS ) {
    for( uint w = set->bmap_words; w <= w1; w++ ) {
      set->read_bmap [ w ] = 0UL;
      set->write_bmap[ w ] = 0UL;
      set->dirty_bmap[ w ] = 0UL;
    }
    set->bmap_words = w1 + 1U;
  }

  if( FD_LIKELY( w0 == w1 ) ) {
    uint b0   = l0 & 63U;
    uint b1   = l1 & 63U;
    ulong msk = ((b1 - b0) == 63U) ? ~0UL : (((1UL << (b1 - b0 + 1U)) - 1UL) << b0);
    set->read_bmap[ w0 ] |= msk;
    if( is_write ) set->write_bmap[ w0 ] |= msk;
  } else {
    ulong m0 = ~0UL << (l0 & 63U);
    ulong m1 = ((l1 & 63U) == 63U) ? ~0UL : ((1UL << ((l1 & 63U) + 1U)) - 1UL);
    set->read_bmap[ w0 ] |= m0;
    if( is_write ) set->write_bmap[ w0 ] |= m0;
    for( uint w = w0 + 1U; w < w1; w++ ) {
      set->read_bmap[ w ] = ~0UL;
      if( is_write ) set->write_bmap[ w ] = ~0UL;
    }
    set->read_bmap[ w1 ] |= m1;
    if( is_write ) set->write_bmap[ w1 ] |= m1;
  }
}

static void
conveyor_mvcc_tls_access_cb( ulong haddr,
                             ulong sz,
                             uchar is_write ) {
  fd_conveyor_spec_ctx_t * sc = t_conveyor_spec_ctx;
  if( FD_UNLIKELY( !sc || !sc->track_mvcc || !sc->priv_buf ) ) return;
  ulong base = (ulong)sc->priv_buf;
  if( haddr >= base ) {
    ulong off = haddr - base;
    if( off < sc->priv_buf_cap ) {
      fd_subacct_mvcc_record_span( &sc->mvcc_set, off, sz, sc->priv_buf_cap, is_write );
    }
  }
}

int
fd_subacct_mvcc_should_track_vm( fd_vm_t const * vm ) {
  fd_conveyor_spec_ctx_t const * sc = t_conveyor_spec_ctx;
  if( FD_LIKELY( !sc || !sc->track_mvcc ) ) return 0;
  if( !vm || !vm->instr_ctx || !vm->acc_region_metas ) return 1;
  ushort const acct_cnt = vm->instr_ctx->instr->acct_cnt;
  fd_acc_t const * target = &sc->staged_acc;
  for( ushort i = 0U; i < acct_cnt; i++ ) {
    if( vm->acc_region_metas[ i ].acc == target ) return 1;
  }
  return 0;
}

static inline int
mvcc_line64_differs( uchar const * a,
                     uchar const * b ) {
#ifdef __AVX2__
  __m256i a0 = _mm256_loadu_si256( (__m256i const *)(a +  0UL) );
  __m256i b0 = _mm256_loadu_si256( (__m256i const *)(b +  0UL) );
  __m256i a1 = _mm256_loadu_si256( (__m256i const *)(a + 32UL) );
  __m256i b1 = _mm256_loadu_si256( (__m256i const *)(b + 32UL) );
  __m256i d0 = _mm256_xor_si256( a0, b0 );
  __m256i d1 = _mm256_xor_si256( a1, b1 );
  __m256i d  = _mm256_or_si256( d0, d1 );
  return !_mm256_testz_si256( d, d );
#else
  ulong acc = 0UL;
  for( ulong off = 0UL; off < 64UL; off += 8UL ) {
    ulong wa = 0UL, wb = 0UL;
    memcpy( &wa, a + off, 8UL );
    memcpy( &wb, b + off, 8UL );
    acc |= (wa ^ wb);
  }
  return acc != 0UL;
#endif
}

uint
fd_subacct_mvcc_diff_64b( uchar const * base,
                          uchar const * post,
                          ulong         slab_len,
                          ulong *       out_dirty_bmap,
                          uint          bmap_words ) {
  memset( out_dirty_bmap, 0, (size_t)bmap_words * sizeof(ulong) );
  if( !base || !post || !slab_len ) return 0U;

  ulong const max_bytes = (ulong)bmap_words * 64UL * FD_SUBACCT_MVCC_LINE_BYTES;
  ulong const lim       = slab_len <= max_bytes ? slab_len : max_bytes;
  ulong const full_end  = lim & ~63UL;
  uint        dirty_cnt = 0U;

  for( ulong off = 0UL; off < full_end; off += 64UL ) {
    if( FD_UNLIKELY( mvcc_line64_differs( base + off, post + off ) ) ) {
      uint ln = (uint)(off >> 6U);
      out_dirty_bmap[ ln >> 6U ] |= (1UL << (ln & 63U));
      dirty_cnt++;
    }
  }
  if( full_end < lim ) {
    if( memcmp( base + full_end, post + full_end, (size_t)(lim - full_end) ) != 0 ) {
      uint ln = (uint)(full_end >> 6U);
      out_dirty_bmap[ ln >> 6U ] |= (1UL << (ln & 63U));
      dirty_cnt++;
    }
  }
  return dirty_cnt;
}

int
fd_subacct_mvcc_has_conflict( ulong const *                    accum_write_bmap,
                              uchar                            accum_meta_written,
                              fd_subacct_mvcc_tx_set_t const * cand,
                              int                              cand_reverted ) {
  /* A candidate that changed lamports, length, owner or the executable
     flag cannot be merged line by line. */
  if( FD_UNLIKELY( accum_meta_written || cand->full_conflict || cand->meta_written ) ) return 1;
  uint const words = cand->bmap_words;
  if( cand_reverted ) {
    for( uint w = 0U; w < words; w++ ) {
      if( accum_write_bmap[ w ] & cand->read_bmap[ w ] ) return 1;
    }
    return 0;
  }
  for( uint w = 0U; w < words; w++ ) {
    ulong cand_rw = cand->read_bmap[ w ] | cand->write_bmap[ w ] | cand->dirty_bmap[ w ];
    if( accum_write_bmap[ w ] & cand_rw ) return 1;
  }
  return 0;
}

void
fd_subacct_mvcc_merge_lines( uchar *                          merged_slab,
                             uchar const *                    cand_slab,
                             ulong                            slab_len,
                             fd_subacct_mvcc_tx_set_t const * cand,
                             ulong *                          inout_accum_write_bmap ) {
  uint const words = cand->bmap_words;
  for( uint w = 0U; w < words; w++ ) {
    ulong dmask = cand->dirty_bmap[ w ];
    inout_accum_write_bmap[ w ] |= (cand->write_bmap[ w ] | dmask);
    while( dmask ) {
      uint  bit = (uint)__builtin_ctzl( dmask );
      uint  ln  = (w << 6U) + bit;
      ulong off = (ulong)ln << FD_SUBACCT_MVCC_LINE_SHIFT;
      if( FD_LIKELY( off < slab_len ) ) {
        ulong n = (off + 64UL <= slab_len) ? 64UL : (slab_len - off);
        memcpy( merged_slab + off, cand_slab + off, (size_t)n );
      }
      dmask &= (dmask - 1UL);
    }
  }
}

/* ============================================================================
 * Speculative Crew: spin-then-sleep batch dispatch across the wave workers
 * ============================================================================ */

/* A worker spins this many pause iterations for the next batch before
   it sleeps (tens of microseconds: about one transaction). */
#define FD_EXEC_SPEC_CREW_SPIN (4096U)

static inline void
conveyor_spin_pause( void ) {
#if defined(__x86_64__)
  __builtin_ia32_pause();
#elif defined(__aarch64__)
  __asm__ volatile( "yield" ::: "memory" );
#else
  FD_COMPILER_MFENCE();
#endif
}

void
fd_exec_spec_crew_init( fd_exec_spec_crew_t * crew ) {
  memset( crew, 0, sizeof(*crew) );
  pthread_mutex_init( &crew->lock, NULL );
  pthread_cond_init ( &crew->cv,   NULL );
}

void
fd_exec_spec_crew_fini( fd_exec_spec_crew_t * crew ) {
  pthread_cond_destroy ( &crew->cv   );
  pthread_mutex_destroy( &crew->lock );
}

void
fd_exec_spec_crew_begin( fd_exec_spec_crew_t * crew,
                         void               (* slot_fn)( void * arg, uint worker_id ),
                         void *                arg ) {
  crew->slot_fn = slot_fn;
  crew->arg     = arg;
  __atomic_store_n( &crew->pending, 0U, __ATOMIC_SEQ_CST );
  __atomic_store_n( &crew->stop,    0,  __ATOMIC_SEQ_CST );
  /* Keep the epoch monotonic across blocks and clear the batch count,
     so a worker entering the next block sees no batch to run. */
  ulong ctl = __atomic_load_n( &crew->ctl, __ATOMIC_SEQ_CST );
  __atomic_store_n( &crew->ctl, ((ctl >> 8) + 1UL) << 8, __ATOMIC_SEQ_CST );
}

void
fd_exec_spec_crew_worker_main( void * _crew,
                               uint   worker_id ) {
  fd_exec_spec_crew_t * crew = (fd_exec_spec_crew_t *)_crew;
  ulong seen = __atomic_load_n( &crew->ctl, __ATOMIC_SEQ_CST );
  /* The batch live at entry, if any, was dispatched before this worker
     was told about the block, and is one it must run. */
  int   fresh = 1;
  for(;;) {
    ulong ctl  = __atomic_load_n( &crew->ctl, __ATOMIC_SEQ_CST );
    uint  spin = 0U;
    while( ctl == seen && !fresh ) {
      if( __atomic_load_n( &crew->stop, __ATOMIC_SEQ_CST ) ) return;
      if( FD_LIKELY( spin < FD_EXEC_SPEC_CREW_SPIN ) ) {
        spin++;
        conveyor_spin_pause();
      } else {
        pthread_mutex_lock( &crew->lock );
        __atomic_fetch_add( &crew->sleepers, 1U, __ATOMIC_SEQ_CST );
        while( __atomic_load_n( &crew->ctl, __ATOMIC_SEQ_CST ) == seen &&
               !__atomic_load_n( &crew->stop, __ATOMIC_SEQ_CST ) ) {
          pthread_cond_wait( &crew->cv, &crew->lock );
        }
        __atomic_fetch_sub( &crew->sleepers, 1U, __ATOMIC_SEQ_CST );
        pthread_mutex_unlock( &crew->lock );
        spin = 0U;
      }
      ctl = __atomic_load_n( &crew->ctl, __ATOMIC_SEQ_CST );
    }
    fresh = 0;
    seen  = ctl;
    if( worker_id < (uint)(ctl & 0xFFUL) ) {
      crew->slot_fn( crew->arg, worker_id );
      __atomic_fetch_sub( &crew->pending, 1U, __ATOMIC_SEQ_CST );
    }
    if( __atomic_load_n( &crew->stop, __ATOMIC_SEQ_CST ) ) return;
  }
}

static inline void
crew_wake_sleepers( fd_exec_spec_crew_t * crew ) {
  if( __atomic_load_n( &crew->sleepers, __ATOMIC_SEQ_CST ) ) {
    pthread_mutex_lock( &crew->lock );
    pthread_cond_broadcast( &crew->cv );
    pthread_mutex_unlock( &crew->lock );
  }
}

void
fd_exec_spec_crew_dispatch( fd_exec_spec_crew_t * crew,
                            uint                  batch_cnt ) {
  ulong ctl = __atomic_load_n( &crew->ctl, __ATOMIC_SEQ_CST );
  __atomic_store_n( &crew->pending, batch_cnt - 1U, __ATOMIC_SEQ_CST );
  __atomic_store_n( &crew->ctl, (((ctl >> 8) + 1UL) << 8) | (ulong)batch_cnt, __ATOMIC_SEQ_CST );
  crew_wake_sleepers( crew );

  crew->slot_fn( crew->arg, 0U );

  while( __atomic_load_n( &crew->pending, __ATOMIC_SEQ_CST ) != 0U ) conveyor_spin_pause();
}

void
fd_exec_spec_crew_stop( fd_exec_spec_crew_t * crew ) {
  __atomic_store_n( &crew->stop, 1, __ATOMIC_SEQ_CST );
  crew_wake_sleepers( crew );
}

/* ============================================================================
 * Pillars 1A, 2 & 3: L1-Pinned Conveyor + Speculative Revert + MVCC Cohort Engine
 * ============================================================================ */

/* A transaction may make the hot account as long as an account can be
   (a program grows its account in every instruction, a wallet that
   signs is allocated in one), and its private image is written in
   place.  This is address space: what is touched is what is used. */
#define FD_CONVEYOR_PRIV_CAP    (FD_RUNTIME_ACC_SZ_MAX + MAX_PERMITTED_DATA_INCREASE + 4096UL)
#define FD_CONVEYOR_LA48_LIMIT  (1UL << 47)

/* The conveyor takes a block only when at least this share of its
   transactions reference the hot account.  Below it the general DAG
   executor is the better engine: it already keeps the hot chain on one
   worker (state-affinity handoff) while the unrelated transactions run
   on the others, and the conveyor would run those serially.
   EMBERDANCER_CONVEYOR_MIN_HOT_PCT overrides it for measurement. */
#define FD_CONVEYOR_MIN_HOT_PCT (85UL)

/* One cohort per wave pool, kept for the pool's lifetime: the snapshot,
   merge and per-worker private slab buffers are reused across blocks. */
struct __attribute__((aligned(64))) fd_exec_conveyor_cohort {
  fd_exec_wave_pool_t *        pool;
  fd_bank_t *                  bank;
  fd_txn_p_t const *           txns;
  ulong                        txn_cnt;
  fd_exec_wave_txn_t const *   txn_meta;
  fd_exec_wave_tx_summary_t *  summaries;

  uint                         num_workers;
  int                          workers_woken;
  int                          track_mvcc;
  fd_pubkey_t                  hot_pubkey;

  /* Hot account image the current batch speculates against */
  uchar *                      snap_buf;
  ulong                        snap_cap;
  ulong                        snap_data_len;
  ulong                        snap_lamports;
  uchar                        snap_owner[ 32 ];
  int                          snap_executable;

  /* Merged MVCC slab working image */
  uchar *                      merged_buf;
  ulong                        merged_cap;

  fd_conveyor_batch_t          batch;
  uint                         batch_first;
  fd_exec_spec_crew_t          crew;

  fd_conveyor_spec_ctx_t       spec_ctxs[ FD_CONVEYOR_MAX_WORKERS ];
  int                          priv_mmap[ FD_CONVEYOR_MAX_WORKERS ];
  int                          worker_orig_exec_err[ FD_CONVEYOR_MAX_WORKERS ];
  ulong                        worker_vm_ticks[ FD_CONVEYOR_MAX_WORKERS ];
};
typedef struct fd_exec_conveyor_cohort fd_exec_conveyor_cohort_t;

static uchar *
conveyor_alloc_la48( ulong sz,
                     uint  slot_hint,
                     int * out_used_mmap ) {
  *out_used_mmap = 0;
  ulong const map_sz = (sz + 4095UL) & ~4095UL;
#ifdef MAP_ANONYMOUS
  ulong hint = 0x0000180000000000UL + (ulong)slot_hint * 0x0000000800000000UL;
  for( int tries = 0; tries < 2; tries++ ) {
    void * p = mmap( tries ? NULL : (void *)hint, (size_t)map_sz, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0 );
    if( p == MAP_FAILED ) continue;
    if( (ulong)p + map_sz <= FD_CONVEYOR_LA48_LIMIT ) {
      *out_used_mmap = 1;
      return (uchar *)p;
    }
    munmap( p, (size_t)map_sz );
  }
#endif
  void * hp = NULL;
  if( posix_memalign( &hp, 64UL, (size_t)map_sz ) != 0 || !hp ) return NULL;
  memset( hp, 0, (size_t)map_sz );
  return (uchar *)hp;
}

static void
conveyor_free_la48( uchar * ptr,
                    ulong   sz,
                    int     used_mmap ) {
  if( !ptr ) return;
  if( used_mmap ) {
    ulong const map_sz = (sz + 4095UL) & ~4095UL;
    munmap( ptr, (size_t)map_sz );
  } else {
    free( ptr );
  }
}

static void
conveyor_cohort_delete( void * _cohort ) {
  fd_exec_conveyor_cohort_t * cohort = (fd_exec_conveyor_cohort_t *)_cohort;
  for( uint w = 0U; w < FD_CONVEYOR_MAX_WORKERS; w++ ) {
    conveyor_free_la48( cohort->spec_ctxs[ w ].priv_buf, FD_CONVEYOR_PRIV_CAP, cohort->priv_mmap[ w ] );
  }
  free( cohort->snap_buf );
  free( cohort->merged_buf );
  fd_exec_spec_crew_fini( &cohort->crew );
  free( cohort );
}

static fd_exec_conveyor_cohort_t *
conveyor_cohort_acquire( fd_exec_wave_pool_t * pool ) {
  fd_exec_conveyor_cohort_t * cohort =
      (fd_exec_conveyor_cohort_t *)fd_exec_wave_pool_ext( pool, FD_EXEC_WAVE_EXT_CONVEYOR );
  if( FD_LIKELY( cohort ) ) return cohort;

  void * mem = NULL;
  if( posix_memalign( &mem, 64UL, sizeof(fd_exec_conveyor_cohort_t) ) != 0 || !mem ) return NULL;
  memset( mem, 0, sizeof(fd_exec_conveyor_cohort_t) );
  cohort       = (fd_exec_conveyor_cohort_t *)mem;
  cohort->pool = pool;
  fd_exec_spec_crew_init( &cohort->crew );
  fd_exec_wave_pool_ext_set( pool, FD_EXEC_WAVE_EXT_CONVEYOR, cohort, conveyor_cohort_delete );
  return cohort;
}

static int
conveyor_ensure_priv_bufs( fd_exec_conveyor_cohort_t * cohort ) {
  for( uint w = 0U; w < cohort->num_workers; w++ ) {
    if( cohort->spec_ctxs[ w ].priv_buf ) continue;
    uchar * pb = conveyor_alloc_la48( FD_CONVEYOR_PRIV_CAP, w, &cohort->priv_mmap[ w ] );
    if( FD_UNLIKELY( !pb ) ) return 0;
    cohort->spec_ctxs[ w ].priv_buf     = pb;
    cohort->spec_ctxs[ w ].priv_buf_cap = FD_CONVEYOR_PRIV_CAP;
  }
  return 1;
}

static inline void
conveyor_prepare_worker_rt( fd_runtime_t *       rt,
                            fd_log_collector_t * log ) {
  rt->log.log_collector      = log;
  rt->log.enable_vm_tracing  = 0;
  rt->log.tracing_mem        = NULL;
  rt->log.dumping_mem        = NULL;
  rt->log.capture_ctx        = NULL;
  rt->log.dump_proto_ctx     = NULL;
  rt->log.txn_dump_ctx       = NULL;
  rt->fuzz.enabled           = 1;
  rt->fuzz.reclaim_accounts  = 1;
}

/* Returns 1 if an instruction of the transaction just executed on rt
   referenced transaction account hidx from native code (a builtin
   program, invoked directly or by CPI).  Native code reads and writes
   account data without passing through the VM access hook, so the
   MVCC read/write sets of such a transaction are not complete. */
static int
conveyor_native_touched_hot( fd_runtime_t const * rt,
                             fd_txn_out_t const * out,
                             int                  hidx ) {
  ulong const trace_len = fd_ulong_min( rt->instr.trace_length, FD_MAX_INSTRUCTION_TRACE_LENGTH );
  for( ulong t = 0UL; t < trace_len; t++ ) {
    fd_instr_info_t const * ins = &rt->instr.trace[ t ];
    int refs = 0;
    for( ushort a = 0U; a < ins->acct_cnt; a++ ) {
      if( (int)ins->accounts[ a ].index_in_transaction == hidx ) { refs = 1; break; }
    }
    if( !refs ) continue;
    if( FD_UNLIKELY( (ushort)ins->program_id >= out->accounts.cnt ) ) return 1;
    fd_acc_t const * prog = out->accounts.account[ ins->program_id ];
    if( FD_UNLIKELY( !prog ) ) return 1;
    if( !memcmp( prog->owner, fd_solana_native_loader_id.uc, 32UL ) ) return 1;
  }
  return 0;
}

static void
conveyor_exec_spec_slot( void * _cohort,
                         uint   w_idx ) {
  fd_exec_conveyor_cohort_t * cohort = (fd_exec_conveyor_cohort_t *)_cohort;
  uint const             tx_idx = cohort->batch_first + w_idx;
  fd_runtime_t *         rt     = fd_exec_wave_pool_worker_runtime( cohort->pool, w_idx );
  fd_txn_out_t *         out    = fd_exec_wave_pool_worker_txn_out( cohort->pool, w_idx );
  fd_log_collector_t *   log    = fd_exec_wave_pool_worker_log    ( cohort->pool, w_idx );
  fd_conveyor_spec_ctx_t * sc   = &cohort->spec_ctxs[ w_idx ];

  conveyor_prepare_worker_rt( rt, log );

  sc->track_mvcc     = cohort->track_mvcc;
  sc->hot_idx_in_txn = -1;

  if( cohort->snap_data_len > 0UL ) {
    memcpy( sc->priv_buf, cohort->snap_buf, (size_t)cohort->snap_data_len );
  }
  if( FD_UNLIKELY( sc->priv_dirty_tail > cohort->snap_data_len ) ) {
    memset( sc->priv_buf + cohort->snap_data_len, 0,
            (size_t)(sc->priv_dirty_tail - cohort->snap_data_len) );
  }
  sc->priv_dirty_tail = cohort->snap_data_len;

  memset( &sc->staged_acc, 0, sizeof(sc->staged_acc) );
  memcpy( sc->staged_acc.pubkey, cohort->hot_pubkey.uc, 32UL );
  memcpy( sc->staged_acc.owner,  cohort->snap_owner,    32UL );
  sc->staged_acc.lamports         = cohort->snap_lamports;
  sc->staged_acc.executable       = cohort->snap_executable;
  sc->staged_acc.data_len         = cohort->snap_data_len;
  sc->staged_acc.data             = sc->priv_buf;
  memcpy( sc->staged_acc.prior_owner, cohort->snap_owner, 32UL );
  sc->staged_acc.prior_lamports   = cohort->snap_lamports;
  sc->staged_acc.prior_executable = cohort->snap_executable;
  sc->staged_acc.prior_data_len   = cohort->snap_data_len;
  sc->staged_acc.prior_data       = cohort->snap_buf;
  sc->staged_acc._writable        = 1;

  sc->bind.cnt                = 1U;
  sc->bind.bound_cnt          = 0U;
  sc->bind.vm_only            = cohort->track_mvcc;
  sc->bind.acct[ 0 ].key      = cohort->hot_pubkey;
  sc->bind.acct[ 0 ].staged   = &sc->staged_acc;
  sc->bind.acct[ 0 ].idx_in_txn = -1;

  if( cohort->track_mvcc ) {
    fd_subacct_mvcc_tx_set_init( &sc->mvcc_set, cohort->snap_data_len );
    fd_vm_mvcc_tls_access_hook = conveyor_mvcc_tls_access_cb;
    fd_vm_mvcc_tls_filter_hook = fd_subacct_mvcc_should_track_vm;
  }

  t_conveyor_spec_ctx   = sc;
  fd_exec_spec_tls_bind = &sc->bind;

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

  fd_exec_spec_tls_bind      = NULL;
  t_conveyor_spec_ctx        = NULL;
  fd_vm_mvcc_tls_access_hook = NULL;
  fd_vm_mvcc_tls_filter_hook = NULL;

  sc->hot_idx_in_txn = sc->bind.acct[ 0 ].idx_in_txn;

  if( sc->staged_acc.data_len > sc->priv_dirty_tail ) {
    sc->priv_dirty_tail = sc->staged_acc.data_len;
  }

  if( cohort->track_mvcc ) {
    /* Reads matter for every outcome (a reverted transaction still
       decided to revert on what it read). */
    if( sc->hot_idx_in_txn >= 0 && conveyor_native_touched_hot( rt, out, sc->hot_idx_in_txn ) ) {
      sc->mvcc_set.full_conflict = 1U;
    }
    if( out->err.is_committable && out->err.txn_err == 0 ) {
      if( sc->staged_acc.lamports   != cohort->snap_lamports   ||
          sc->staged_acc.data_len   != cohort->snap_data_len   ||
          sc->staged_acc.executable != cohort->snap_executable ||
          memcmp( sc->staged_acc.owner, cohort->snap_owner, 32UL ) != 0 ) {
        sc->mvcc_set.meta_written = 1U;
        if( sc->staged_acc.data_len > FD_SUBACCT_MVCC_MAX_SLAB_BYTES ) {
          sc->mvcc_set.full_conflict = 1U;
        }
      }
      ulong cmp_len = sc->staged_acc.data_len < cohort->snap_data_len
                        ? sc->staged_acc.data_len
                        : cohort->snap_data_len;
      (void)fd_subacct_mvcc_diff_64b( cohort->snap_buf, sc->priv_buf, cmp_len,
                                      sc->mvcc_set.dirty_bmap, sc->mvcc_set.bmap_words );
      /* A line that changed without a tracked VM write was written by
         something the tracker cannot see: keep serial order. */
      for( uint w = 0U; w < sc->mvcc_set.bmap_words; w++ ) {
        if( FD_UNLIKELY( sc->mvcc_set.dirty_bmap[ w ] & ~sc->mvcc_set.write_bmap[ w ] ) ) {
          sc->mvcc_set.full_conflict = 1U;
          break;
        }
      }
    }
  }
}

static void
conveyor_discard_spec_slot( fd_runtime_t * rt,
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

static void
conveyor_flush_hot_to_accdb( fd_exec_wave_pool_t * pool,
                             fd_accdb_t *          accdb,
                             fd_runtime_t *        main_rt,
                             fd_bank_t *           bank,
                             fd_pubkey_t const *   hot_pubkey,
                             uchar const *         new_owner,
                             ulong                 new_lamports,
                             int                   new_executable,
                             int                   new_pd_write,
                             uchar const *         new_data,
                             ulong                 new_data_len ) {
  uchar const * pk_ptr = hot_pubkey->uc;
  int           wr_flg = 1;
  fd_acc_t      rw[ 1 ];
  fd_accdb_acquire( accdb, bank->accdb_fork_id, 1UL, &pk_ptr, &wr_flg, rw );

  if( fd_exec_wave_pool_oob_lthash_active( pool ) ) {
    fd_exec_wave_pool_record_prestate( pool, hot_pubkey, &rw[ 0 ] );
  }

  if( FD_UNLIKELY( !new_lamports ) ) {
    rw[ 0 ].lamports   = 0UL;
    rw[ 0 ].data_len   = 0UL;
    rw[ 0 ].executable = 0;
    memset( rw[ 0 ].owner, 0, 32UL );
  } else {
    rw[ 0 ].lamports   = new_lamports;
    rw[ 0 ].data_len   = new_data_len;
    rw[ 0 ].executable = new_executable;
    memcpy( rw[ 0 ].owner, new_owner, 32UL );
    if( new_data_len > 0UL && new_data ) {
      memcpy( rw[ 0 ].data, new_data, (size_t)new_data_len );
    }
  }
  rw[ 0 ].pd_write = new_pd_write;
  rw[ 0 ].commit   = 1;

  if( bank->lthash_mode == FD_BANK_LTHASH_MODE_INBAND ) {
    if( rw[ 0 ].prior_lamports || rw[ 0 ].lamports ) {
      ulong prior_lamports = rw[ 0 ].prior_data ? rw[ 0 ].prior_lamports : 0UL;
      fd_hashes_update_pair( hot_pubkey->uc,
                             rw[ 0 ].prior_owner, prior_lamports, rw[ 0 ].prior_executable, rw[ 0 ].prior_data, rw[ 0 ].prior_data_len,
                             rw[ 0 ].owner,       rw[ 0 ].lamports, rw[ 0 ].executable,     rw[ 0 ].data,       rw[ 0 ].data_len,
                             bank, main_rt->log.capture_ctx );
    }
  } else if( fd_exec_gpu_lthash_active( bank ) ) {
    if( rw[ 0 ].prior_lamports || rw[ 0 ].lamports ) {
      ulong prior_lamports = rw[ 0 ].prior_data ? rw[ 0 ].prior_lamports : 0UL;
      fd_exec_gpu_lthash_record_pre( bank, hot_pubkey->uc, rw[ 0 ].prior_owner, prior_lamports,
                                     rw[ 0 ].prior_executable, rw[ 0 ].prior_data, rw[ 0 ].prior_data_len );
    }
  }

  fd_accdb_release( accdb, 1UL, rw );
}

static int
conveyor_grow_buf( uchar ** buf,
                   ulong *  cap,
                   ulong    need ) {
  if( FD_LIKELY( need <= *cap ) ) return 1;
  ulong   ncap = need < 4096UL ? 4096UL : need;
  uchar * nb   = (uchar *)realloc( *buf, (size_t)ncap );
  if( FD_UNLIKELY( !nb ) ) return 0;
  *buf = nb;
  *cap = ncap;
  return 1;
}

/* Is the hot account, in the state the next batch would speculate
   against, one the speculative paths may override?  Vote and stake
   accounts feed the bank's vote/stake caches at commit, sysvars are
   read behind the executor's back, and a closed account has no image
   to hand out. */
static inline int
conveyor_hot_state_eligible( uchar const owner[ static 32 ],
                             ulong       lamports,
                             int         executable,
                             ulong       data_len ) {
  return lamports > 0UL &&
         !executable &&
         data_len <= FD_SUBACCT_MVCC_MAX_SLAB_BYTES &&
         memcmp( owner, fd_solana_vote_program_id.uc,  32UL ) != 0 &&
         memcmp( owner, fd_solana_stake_program_id.uc, 32UL ) != 0 &&
         memcmp( owner, fd_sysvar_owner_id.uc,         32UL ) != 0;
}

/* Snapshot hot_pubkey's latest committed state from accdb into
   cohort->snap_*.  Returns 0 if that state may not be speculated on. */
static int
conveyor_refresh_hot_snapshot( fd_exec_conveyor_cohort_t * cohort,
                               fd_accdb_t *                accdb ) {
  fd_acc_t ro = fd_accdb_read_one( accdb, cohort->bank->accdb_fork_id, cohort->hot_pubkey.uc );
  ulong lamports = ro.lamports;
  ulong dlen     = lamports ? ro.data_len : 0UL;
  if( FD_UNLIKELY( !conveyor_hot_state_eligible( ro.owner, lamports, !!ro.executable, dlen ) ||
                   !conveyor_grow_buf( &cohort->snap_buf,   &cohort->snap_cap,   fd_ulong_max( dlen, 1UL ) ) ||
                   !conveyor_grow_buf( &cohort->merged_buf, &cohort->merged_cap, fd_ulong_max( dlen, 1UL ) ) ) ) {
    fd_accdb_unread_one( accdb, &ro );
    return 0;
  }

  cohort->snap_lamports   = lamports;
  cohort->snap_data_len   = dlen;
  cohort->snap_executable = !!ro.executable;
  memcpy( cohort->snap_owner, ro.owner, 32UL );
  if( dlen > 0UL && ro.data ) {
    memcpy( cohort->snap_buf, ro.data, (size_t)dlen );
  }
  fd_accdb_unread_one( accdb, &ro );
  return 1;
}

/* Execute & commit a single transaction serially on Worker 0 (L1-pinned). */
static void
conveyor_exec_serial_w0( fd_exec_wave_pool_t *       pool,
                         fd_bank_t *                 bank,
                         fd_txn_p_t const *          txns,
                         uint                        tx_idx,
                         fd_exec_wave_tx_summary_t * summaries,
                         ulong *                     io_cpu_txns,
                         ulong *                     io_failed_arb,
                         ulong *                     io_vm_ticks,
                         int *                       io_has_err,
                         int *                       out_res,
                         uchar *                     out_committable ) {
  fd_runtime_t *       rt  = fd_exec_wave_pool_worker_runtime( pool, 0U );
  fd_txn_out_t *       out = fd_exec_wave_pool_worker_txn_out( pool, 0U );
  fd_log_collector_t * log = fd_exec_wave_pool_worker_log    ( pool, 0U );

  conveyor_prepare_worker_rt( rt, log );
  ulong ticks0 = rt->metrics.vm_exec_cum_ticks;

  fd_txn_in_t txn_in = {
    .txn           = &txns[ tx_idx ],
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
    if( fd_exec_wave_pool_oob_lthash_active( pool ) ) {
      fd_exec_wave_pool_capture_txn_prestates( pool, out );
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

  summaries[ tx_idx ] = (fd_exec_wave_tx_summary_t){
    .res         = res,
    .exec_err    = orig_exec_err,
    .custom_err  = res ? out->err.custom_err : 0U,
    .cu_used     = out->details.compute_budget.compute_unit_limit -
                   out->details.compute_budget.compute_meter,
    .committable = committable,
  };
  (*io_cpu_txns)++;
  if( out_res )         *out_res         = res;
  if( out_committable ) *out_committable = committable;
}

/* Even a full batch of disjoint accounts leaves the probe table at
   most half full.  No allocation or clearing on the ordinary path. */
FD_STATIC_ASSERT( !(FD_CONVEYOR_BATCH_CAP & (FD_CONVEYOR_BATCH_CAP-1U)), batch_cap_pow2 );
FD_STATIC_ASSERT( FD_CONVEYOR_BATCH_CAP>=2UL*FD_CONVEYOR_MAX_WORKERS*FD_TXN_ACCT_ADDR_MAX, batch_cap );
FD_STATIC_ASSERT( FD_CONVEYOR_BATCH_CAP<=USHORT_MAX && FD_CONVEYOR_MAX_WORKERS<=UCHAR_MAX, batch_index );

void
fd_conveyor_batch_begin( fd_conveyor_batch_t * batch ) {
  batch->cnt = 0U;
  if( FD_UNLIKELY( !++batch->gen ) ) {
    memset( batch->tab, 0, sizeof(batch->tab) );
    batch->gen = 1U;
  }
}

int
fd_conveyor_batch_admit( fd_conveyor_batch_t *      batch,
                         fd_exec_wave_txn_t const * cand,
                         fd_pubkey_t const *        hot ) {
  if( FD_UNLIKELY( cand->is_barrier || !cand->acct_cnt || cand->acct_cnt>FD_TXN_ACCT_ADDR_MAX ||
                   batch->cnt>=FD_CONVEYOR_MAX_WORKERS || fd_pubkey_eq( &cand->keys[ 0 ], hot ) ) ) return 0;

  ushort inserted[ FD_TXN_ACCT_ADDR_MAX ];
  uint   n = 0U;
  for( ushort j=0U; j<cand->acct_cnt; j++ ) {
    fd_pubkey_t const * key = &cand->keys[ j ];
    if( fd_pubkey_eq( key, hot ) ) continue;
    uchar wr = (uchar)( !j || cand->is_writable[ j ] );
    uint  s  = (uint)fd_hash( 0UL, key, sizeof(fd_pubkey_t) ) & (FD_CONVEYOR_BATCH_CAP-1U);
    while( batch->tab[ s ].gen==batch->gen && !fd_pubkey_eq( batch->tab[ s ].key, key ) )
      s = (s+1U) & (FD_CONVEYOR_BATCH_CAP-1U);

    if( batch->tab[ s ].gen!=batch->gen ) {
      inserted[ n++ ] = (ushort)s;
      batch->tab[ s ].key      = key;
      batch->tab[ s ].gen      = batch->gen;
      batch->tab[ s ].txn      = (uchar)batch->cnt;
      batch->tab[ s ].writable = wr;
    } else if( batch->tab[ s ].txn==batch->cnt ) {
      batch->tab[ s ].writable |= wr; /* repeats within cand are not inter-transaction conflicts */
    } else if( wr || batch->tab[ s ].writable ) {
      /* Only slots empty before this candidate were modified. */
      while( n ) batch->tab[ inserted[ --n ] ].gen = 0U;
      return 0;
    }
  }
  batch->cnt++;
  return 1;
}

/* Detect dominant single-hot-account contention in `txn_meta[0..txn_cnt)`. */
static int
conveyor_detect_dominant_hot_acct( fd_accdb_t *               accdb,
                                   fd_bank_t const *          bank,
                                   fd_exec_wave_txn_t const * txn_meta,
                                   ulong                      txn_cnt,
                                   ulong                      min_hot_pct,
                                   fd_pubkey_t *              out_hot_pk,
                                   ulong *                    out_hot_dlen ) {
  if( txn_cnt < 4UL ) return 0;

  /* 1024-slot open-addressed frequency counter over writable non-payer keys */
  #define HOT_SCAN_CAP  (1024U)
  #define HOT_SCAN_MASK (HOT_SCAN_CAP - 1U)
  struct {
    uint        used;
    uint        cnt;
    fd_pubkey_t key;
  } tab[ HOT_SCAN_CAP ];
  memset( tab, 0, sizeof(tab) );

  uint        best_cnt = 0U;
  fd_pubkey_t best_key = {{0}};

  for( ulong i = 0UL; i < txn_cnt; i++ ) {
    fd_exec_wave_txn_t const * m = &txn_meta[ i ];
    if( FD_UNLIKELY( m->is_barrier ) ) return 0;
    for( ushort j = 1U; j < m->acct_cnt; j++ ) {
      if( !m->is_writable[ j ] ) continue;
      fd_pubkey_t const * pk = &m->keys[ j ];
      ulong w0 = 0UL, w1 = 0UL;
      memcpy( &w0, pk->uc,       8UL );
      memcpy( &w1, pk->uc + 16U, 8UL );
      uint idx = (uint)((w0 ^ (w1 * 0x9e3779b97f4a7c15UL)) >> 32U) & HOT_SCAN_MASK;
      for( uint p = 0U; p < 16U; p++ ) {
        uint s = (idx + p) & HOT_SCAN_MASK;
        if( !tab[ s ].used ) {
          tab[ s ].used = 1U;
          tab[ s ].cnt  = 1U;
          tab[ s ].key  = *pk;
          if( 1U > best_cnt ) { best_cnt = 1U; best_key = *pk; }
          break;
        }
        if( fd_pubkey_eq( &tab[ s ].key, pk ) ) {
          uint c = ++tab[ s ].cnt;
          if( c > best_cnt ) { best_cnt = c; best_key = *pk; }
          break;
        }
      }
    }
  }
  #undef HOT_SCAN_CAP
  #undef HOT_SCAN_MASK

  if( best_cnt < 4U || (ulong)best_cnt * 100UL < txn_cnt * min_hot_pct ) return 0;

  fd_acc_t ro = fd_accdb_read_one( accdb, bank->accdb_fork_id, best_key.uc );
  int   eligible = conveyor_hot_state_eligible( ro.owner, ro.lamports, !!ro.executable, ro.data_len );
  ulong dlen     = eligible ? ro.data_len : 0UL;
  fd_accdb_unread_one( accdb, &ro );
  if( !eligible ) return 0;

  *out_hot_pk   = best_key;
  *out_hot_dlen = dlen;
  return 1;
}

int
fd_exec_conveyor_try_execute_block( fd_exec_wave_pool_t *        pool,
                                    fd_bank_t *                  bank,
                                    fd_txn_p_t const *           txn_ptrs,
                                    ulong                        txn_cnt,
                                    fd_exec_wave_txn_t const *   txn_meta,
                                    fd_exec_wave_tx_summary_t *  summaries,
                                    ulong *                      out_cpu_txns_done,
                                    ulong *                      out_failed_arb_demoted,
                                    ulong *                      out_vm_cpu_ticks,
                                    int *                        out_all_committable ) {
  conveyor_ensure_init();
  if( !fd_ed_env_bool( "EMBERDANCER_CONVEYOR", 1 ) ) return 0;

  fd_accdb_t * accdb = fd_exec_wave_pool_main_accdb( pool );
  fd_pubkey_t  hot_pk;
  ulong        hot_dlen = 0UL;
  ulong const min_hot_pct = fd_ed_env_ulong( "EMBERDANCER_CONVEYOR_MIN_HOT_PCT", FD_CONVEYOR_MIN_HOT_PCT, 1UL, 100UL );
  if( !conveyor_detect_dominant_hot_acct( accdb, bank, txn_meta, txn_cnt, min_hot_pct, &hot_pk, &hot_dlen ) ) {
    return 0;
  }

  uint num_workers = fd_exec_wave_pool_worker_cnt( pool );
  if( num_workers > FD_CONVEYOR_MAX_WORKERS ) num_workers = FD_CONVEYOR_MAX_WORKERS;

  int const mvcc_cfg     = fd_ed_env_bool( "EMBERDANCER_SUBACCT_MVCC", 1 );
  int const spec_rev_cfg = (int)fd_ed_env_ulong( "EMBERDANCER_SPEC_REVERT", 2UL /* 2=auto */, 0UL, 2UL );
  int const is_mvcc_slab = mvcc_cfg && (num_workers > 1U) && (hot_dlen >= FD_SUBACCT_MVCC_MIN_SLAB_BYTES);

  fd_exec_conveyor_cohort_t * cohort = conveyor_cohort_acquire( pool );
  if( FD_UNLIKELY( !cohort ) ) return 0;

  cohort->bank          = bank;
  cohort->txns          = txn_ptrs;
  cohort->txn_cnt       = txn_cnt;
  cohort->txn_meta      = txn_meta;
  cohort->summaries     = summaries;
  cohort->num_workers   = num_workers;
  cohort->workers_woken = 0;
  cohort->track_mvcc    = is_mvcc_slab;
  cohort->hot_pubkey    = hot_pk;
  memset( cohort->worker_vm_ticks, 0, sizeof(cohort->worker_vm_ticks) );
  /* A bank sequence can recur after a reset.  Refresh lazily at each
     worker's first attempt, then reuse the sysvars for this block. */
  for( uint w=0U; w<num_workers; w++ ) fd_exec_wave_pool_worker_runtime( pool, w )->sysvar_bank_seq = 0UL;

  __atomic_fetch_add( &g_conveyor_stats.conveyor_blocks, 1UL, __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_conveyor_stats.conveyor_chains, 1UL, __ATOMIC_RELAXED );

  ulong cpu_txns   = 0UL;
  ulong failed_arb = 0UL;
  ulong vm_ticks   = 0UL;
  int   has_err    = 0;

  /* Adaptive speculative revert state for < 512 B hot AMM pools:
       spec_rev_cfg == 0 : disabled (pure L1-pinned solo conveyor)
       spec_rev_cfg == 1 : forced parallel speculative lookahead
       spec_rev_cfg == 2 : auto (runs the L1-pinned solo conveyor while
                           swaps succeed; bursts across all N cores as
                           soon as a slippage revert is observed, and
                           returns to solo if 2 consecutive batches have
                           0 reverts) */
  int  spec_revert_active       = (num_workers > 1U && !is_mvcc_slab && spec_rev_cfg == 1);
  uint zero_revert_batch_streak = 0U;

  fd_runtime_t * main_rt = fd_exec_wave_pool_worker_runtime( pool, 0U );

  uint cursor = 0U;
  while( (ulong)cursor < txn_cnt ) {
    int want_parallel = (num_workers > 1U) && (is_mvcc_slab || spec_revert_active);

    if( want_parallel ) {
      /* Build conflict-free (other than on the hot account) prefix batch [cursor .. cursor + K - 1] */
      fd_conveyor_batch_begin( &cohort->batch );
      while( cohort->batch.cnt<num_workers && (ulong)cursor+cohort->batch.cnt<txn_cnt ) {
        uint cand = cursor + cohort->batch.cnt;
        if( !fd_conveyor_batch_admit( &cohort->batch, &txn_meta[ cand ], &hot_pk ) ) break;
      }
      uint bcnt = cohort->batch.cnt;

      if( bcnt >= 2U && conveyor_refresh_hot_snapshot( cohort, accdb ) && conveyor_ensure_priv_bufs( cohort ) ) {
        if( !cohort->workers_woken ) {
          fd_exec_spec_crew_begin( &cohort->crew, conveyor_exec_spec_slot, cohort );
          fd_exec_wave_pool_wake_spec( pool, fd_exec_spec_crew_worker_main, &cohort->crew );
          cohort->workers_woken = 1;
        }

        cohort->batch_first = cursor;
        fd_exec_spec_crew_dispatch( &cohort->crew, bcnt );

        if( !is_mvcc_slab ) {
          /* ---- Pillar 2: Speculative Failed-Slippage / Revert Parallel Elision ---- */
          __atomic_fetch_add( &g_conveyor_stats.spec_revert_batches,    1UL,          __ATOMIC_RELAXED );
          __atomic_fetch_add( &g_conveyor_stats.spec_revert_candidates, (ulong)bcnt,  __ATOMIC_RELAXED );

          uint retired          = 0U;
          uint reverts_in_batch = 0U;
          int  hot_mutated      = 0;

          for( uint s = 0U; s < bcnt; s++ ) {
            uint                   tidx = cohort->batch_first + s;
            fd_runtime_t *         wrt  = fd_exec_wave_pool_worker_runtime( pool, s );
            fd_txn_out_t *         wout = fd_exec_wave_pool_worker_txn_out( pool, s );
            fd_conveyor_spec_ctx_t * sc = &cohort->spec_ctxs[ s ];
            int                    hidx = sc->hot_idx_in_txn;

            if( hot_mutated ) {
              conveyor_discard_spec_slot( wrt, wout );
              __atomic_fetch_add( &g_conveyor_stats.spec_revert_rollbacks, 1UL, __ATOMIC_RELAXED );
              continue;
            }

            /* The stock commit path owns durable-nonce rollback and the
               vote/stake cache updates; a transaction that would need
               either on the hot account is not committed from here.  It
               and everything after it are discarded, and the cursor
               re-runs them on the serial path. */
            if( FD_UNLIKELY( hidx >= 0 &&
                             ( wout->accounts.nonce_idx_in_txn == (ulong)hidx ||
                               wout->accounts.stake_update[ hidx ] ||
                               wout->accounts.vote_update [ hidx ] ) ) ) {
              for( uint r = s; r < bcnt; r++ ) {
                conveyor_discard_spec_slot( fd_exec_wave_pool_worker_runtime( pool, r ),
                                            fd_exec_wave_pool_worker_txn_out( pool, r ) );
              }
              hot_mutated = 1;
              break;
            }

            uchar committable = (uchar)!!wout->err.is_committable;
            int   res         = wout->err.txn_err;

            if( FD_UNLIKELY( !committable ) ) {
              fd_runtime_cancel_txn( wrt, NULL, NULL, wout );
              has_err = 1;
            } else if( res != 0 ) {
              /* Reverted committable transaction (e.g. a failed slippage
                 check): no mutation of the hot account, fee-only commit. */
              if( fd_exec_wave_pool_oob_lthash_active( pool ) ) {
                fd_exec_wave_pool_capture_txn_prestates( pool, wout );
              }
              if( !wout->err.is_noop ) {
                for( ushort j = 1U; j < wout->accounts.cnt; j++ ) {
                  if( wout->accounts.is_writable[ j ] && j != wout->accounts.nonce_idx_in_txn ) {
                    failed_arb++;
                  }
                }
              }
              fd_runtime_commit_txn( wrt, bank, &(fd_txn_in_t){ .txn=&txn_ptrs[tidx], .index_in_slot=tidx }, wout );
              if( FD_UNLIKELY( !wout->err.is_committable ) ) {
                has_err     = 1;
                committable = 0U;
              }
              reverts_in_batch++;
              if( s > 0U ) {
                __atomic_fetch_add( &g_conveyor_stats.spec_revert_elided_txns, 1UL, __ATOMIC_RELAXED );
              }
            } else {
              /* Succeeded against an image no earlier transaction of
                 the batch has changed: its result stands as executed. */
              int touched_hot = (hidx >= 0 && wout->accounts.is_writable[ hidx ] &&
                                 wout->accounts.touched[ hidx ]);
              if( fd_exec_wave_pool_oob_lthash_active( pool ) ) {
                fd_exec_wave_pool_capture_txn_prestates( pool, wout );
              }
              fd_runtime_commit_txn( wrt, bank, &(fd_txn_in_t){ .txn=&txn_ptrs[tidx], .index_in_slot=tidx }, wout );
              if( FD_UNLIKELY( !wout->err.is_committable ) ) {
                has_err     = 1;
                committable = 0U;
                hot_mutated = 1;
              } else if( touched_hot ) {
                conveyor_flush_hot_to_accdb( pool, accdb, main_rt, bank, &hot_pk,
                                             sc->staged_acc.owner, sc->staged_acc.lamports,
                                             sc->staged_acc.executable, sc->staged_acc.pd_write,
                                             sc->staged_acc.data, sc->staged_acc.data_len );
                hot_mutated = 1;
                __atomic_fetch_add( &g_conveyor_stats.spec_revert_writer_commits, 1UL, __ATOMIC_RELAXED );
              }
            }

            summaries[ tidx ] = (fd_exec_wave_tx_summary_t){
              .res         = res,
              .exec_err    = cohort->worker_orig_exec_err[ s ],
              .custom_err  = res ? wout->err.custom_err : 0U,
              .cu_used     = wout->details.compute_budget.compute_unit_limit -
                             wout->details.compute_budget.compute_meter,
              .committable = committable,
            };
            cpu_txns++;
            retired++;
          }

          if( spec_rev_cfg == 2 ) {
            if( reverts_in_batch == 0U ) {
              zero_revert_batch_streak++;
              if( zero_revert_batch_streak >= 2U ) {
                spec_revert_active = 0;
              }
            } else {
              zero_revert_batch_streak = 0U;
            }
          }

          if( retired > 0U ) {
            cursor += retired;
            continue;
          }
          /* Nothing retired: the head transaction needs the serial path. */
        } else {
          /* ---- Pillar 3: 64 B Sub-Account Cache-Line Read/Write MVCC ---- */
          __atomic_fetch_add( &g_conveyor_stats.mvcc_batches,    1UL,         __ATOMIC_RELAXED );
          __atomic_fetch_add( &g_conveyor_stats.mvcc_candidates, (ulong)bcnt, __ATOMIC_RELAXED );

          ulong accum_write_bmap[ FD_SUBACCT_MVCC_BMAP_WORDS ];
          memset( accum_write_bmap, 0, sizeof(accum_write_bmap) );
          uchar accum_meta_written = 0U;

          ulong merged_lamports   = cohort->snap_lamports;
          ulong merged_data_len   = cohort->snap_data_len;
          int   merged_executable = cohort->snap_executable;
          int   merged_pd_write   = 0;
          uchar merged_owner[ 32 ];
          memcpy( merged_owner, cohort->snap_owner, 32UL );
          if( merged_data_len > 0UL ) {
            memcpy( cohort->merged_buf, cohort->snap_buf, (size_t)merged_data_len );
          }
          int merged_unflushed = 0;

          for( uint s = 0U; s < bcnt; s++ ) {
            uint                   tidx = cohort->batch_first + s;
            fd_runtime_t *         wrt  = fd_exec_wave_pool_worker_runtime( pool, s );
            fd_txn_out_t *         wout = fd_exec_wave_pool_worker_txn_out( pool, s );
            fd_conveyor_spec_ctx_t * sc = &cohort->spec_ctxs[ s ];
            int                    hidx = sc->hot_idx_in_txn;

            uchar committable = (uchar)!!wout->err.is_committable;
            int   res         = wout->err.txn_err;
            int   need_retry  = 0;

            if( FD_UNLIKELY( hidx >= 0 &&
                             ( wout->accounts.nonce_idx_in_txn == (ulong)hidx ||
                               wout->accounts.stake_update[ hidx ] ||
                               wout->accounts.vote_update [ hidx ] ) ) ) {
              need_retry = 1;
            } else if( FD_UNLIKELY( !committable && s > 0U ) ) {
              need_retry = 1;
            } else if( s > 0U ) {
              /* A transaction that never bound the hot account still
                 saw its lamports and length at load time. */
              need_retry = (hidx >= 0)
                ? fd_subacct_mvcc_has_conflict( accum_write_bmap, accum_meta_written, &sc->mvcc_set, (res != 0) )
                : (int)accum_meta_written;
            }

            if( FD_LIKELY( !need_retry ) ) {
              if( FD_UNLIKELY( !committable ) ) {
                fd_runtime_cancel_txn( wrt, NULL, NULL, wout );
                has_err = 1;
              } else {
                if( fd_exec_wave_pool_oob_lthash_active( pool ) ) {
                  fd_exec_wave_pool_capture_txn_prestates( pool, wout );
                }
                if( res != 0 && !wout->err.is_noop ) {
                  for( ushort j = 1U; j < wout->accounts.cnt; j++ ) {
                    if( wout->accounts.is_writable[ j ] && j != wout->accounts.nonce_idx_in_txn ) {
                      failed_arb++;
                    }
                  }
                }
                fd_runtime_commit_txn( wrt, bank, &(fd_txn_in_t){ .txn=&txn_ptrs[tidx], .index_in_slot=tidx }, wout );
                if( FD_UNLIKELY( !wout->err.is_committable ) ) {
                  has_err     = 1;
                  committable = 0U;
                } else if( res == 0 && hidx >= 0 &&
                           wout->accounts.is_writable[ hidx ] &&
                           wout->accounts.touched[ hidx ] ) {
                  if( FD_UNLIKELY( sc->mvcc_set.meta_written ) ) {
                    /* Only the head of a batch gets here (a later
                       member that changes lamports, length or owner is
                       a conflict), so nothing has been merged yet and
                       its whole image becomes the merged image. */
                    FD_TEST( s == 0U );
                    accum_meta_written = 1U;
                    merged_lamports    = sc->staged_acc.lamports;
                    merged_data_len    = sc->staged_acc.data_len;
                    merged_executable  = sc->staged_acc.executable;
                    merged_pd_write   |= sc->staged_acc.pd_write;
                    memcpy( merged_owner, sc->staged_acc.owner, 32UL );
                    FD_TEST( conveyor_grow_buf( &cohort->merged_buf, &cohort->merged_cap, merged_data_len ) );
                    if( merged_data_len > 0UL ) {
                      memcpy( cohort->merged_buf, sc->staged_acc.data, (size_t)merged_data_len );
                    }
                  } else {
                    fd_subacct_mvcc_merge_lines( cohort->merged_buf, sc->priv_buf, merged_data_len,
                                                 &sc->mvcc_set, accum_write_bmap );
                  }
                  merged_unflushed = 1;
                  if( s > 0U ) {
                    __atomic_fetch_add( &g_conveyor_stats.mvcc_parallel_merged_txns, 1UL, __ATOMIC_RELAXED );
                  }
                } else if( s > 0U ) {
                  __atomic_fetch_add( &g_conveyor_stats.mvcc_parallel_merged_txns, 1UL, __ATOMIC_RELAXED );
                }
              }

              summaries[ tidx ] = (fd_exec_wave_tx_summary_t){
                .res         = res,
                .exec_err    = cohort->worker_orig_exec_err[ s ],
                .custom_err  = res ? wout->err.custom_err : 0U,
                .cu_used     = wout->details.compute_budget.compute_unit_limit -
                               wout->details.compute_budget.compute_meter,
                .committable = committable,
              };
              cpu_txns++;
            } else {
              /* Conflict: discard the stale speculative run, flush the
                 merged slab so far, and re-run tidx serially on Worker 0
                 against the exact state. */
              conveyor_discard_spec_slot( wrt, wout );
              __atomic_fetch_add( &g_conveyor_stats.mvcc_conflict_retries, 1UL, __ATOMIC_RELAXED );

              if( merged_unflushed ) {
                conveyor_flush_hot_to_accdb( pool, accdb, main_rt, bank, &hot_pk,
                                             merged_owner, merged_lamports, merged_executable,
                                             merged_pd_write, cohort->merged_buf, merged_data_len );
                merged_unflushed = 0;
              }

              conveyor_exec_serial_w0( pool, bank, txn_ptrs, tidx, summaries,
                                       &cpu_txns, &failed_arb, &vm_ticks, &has_err,
                                       NULL, NULL );

              /* Fold what the serial run did to the hot account into
                 the merged image and the accumulated write set, so the
                 later slots of this batch are judged against it.  Once
                 lamports, length or owner have changed every later slot
                 is retried against accdb, and the merged image, which
                 may be shorter than the account by now, is done with. */
              if( (s + 1U) < bcnt && !accum_meta_written ) {
                fd_acc_t post = fd_accdb_read_one( accdb, bank->accdb_fork_id, hot_pk.uc );
                ulong post_lamp = post.lamports;
                ulong post_dlen = post_lamp ? post.data_len : 0UL;
                int   post_exec = post_lamp ? !!post.executable : 0;
                if( post_lamp != merged_lamports   ||
                    post_dlen != merged_data_len   ||
                    post_exec != merged_executable ||
                    (post_lamp && memcmp( post.owner, merged_owner, 32UL ) != 0) ) {
                  accum_meta_written = 1U;
                } else if( post_dlen > 0UL && post.data ) {
                  ulong serial_dirty[ FD_SUBACCT_MVCC_BMAP_WORDS ];
                  uint  bw = (uint)((((post_dlen + 63UL) >> 6) + 63UL) >> 6);
                  if( bw == 0U ) bw = 1U;
                  (void)fd_subacct_mvcc_diff_64b( cohort->merged_buf, post.data, post_dlen,
                                                  serial_dirty, bw );
                  for( uint w = 0U; w < bw; w++ ) {
                    ulong dm = serial_dirty[ w ];
                    accum_write_bmap[ w ] |= dm;
                    while( dm ) {
                      uint  bit = (uint)__builtin_ctzl( dm );
                      ulong off = ((ulong)((w << 6U) + bit)) << FD_SUBACCT_MVCC_LINE_SHIFT;
                      if( off < post_dlen ) {
                        ulong n = (off + 64UL <= post_dlen) ? 64UL : (post_dlen - off);
                        memcpy( cohort->merged_buf + off, post.data + off, (size_t)n );
                      }
                      dm &= (dm - 1UL);
                    }
                  }
                }
                fd_accdb_unread_one( accdb, &post );
              }
            }
          }

          if( merged_unflushed ) {
            conveyor_flush_hot_to_accdb( pool, accdb, main_rt, bank, &hot_pk,
                                         merged_owner, merged_lamports, merged_executable,
                                         merged_pd_write, cohort->merged_buf, merged_data_len );
          }

          cursor += bcnt;
          continue;
        }
      }
    }

    /* ---- Pillar 1A: Pure L1-Pinned Solo Conveyor Execution on Worker 0 ---- */
    int   s_res  = 0;
    uchar s_comm = 0U;
    conveyor_exec_serial_w0( pool, bank, txn_ptrs, cursor, summaries,
                             &cpu_txns, &failed_arb, &vm_ticks, &has_err,
                             &s_res, &s_comm );
    __atomic_fetch_add( &g_conveyor_stats.conveyor_pinned_txns, 1UL, __ATOMIC_RELAXED );

    /* If a slippage revert occurs on the hot pool in auto mode, activate
       multi-core speculative revert lookahead. */
    if( num_workers > 1U && !is_mvcc_slab && spec_rev_cfg == 2 &&
        s_comm && s_res != 0 ) {
      spec_revert_active       = 1;
      zero_revert_batch_streak = 0U;
    }
    cursor++;
  }

  for( uint w = 0U; w < num_workers; w++ ) {
    vm_ticks += cohort->worker_vm_ticks[ w ];
  }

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
