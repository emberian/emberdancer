#define _GNU_SOURCE
#include "../runtime/fd_exec_payer.h"
#include "fd_vm_trjitt.h"
#include "fd_vm_jitcode.h"
#include "fd_vm_private.h"
#include "syscall/fd_vm_syscall.h"
#include "../progcache/fd_progcache_user.h"
#include "../runtime/fd_exec_workload.h"
#include "../runtime/tests/fd_dump_pb.h"
#include "../../ballet/murmur3/fd_murmur3.h"
#include "../../ballet/sbpf/fd_sbpf_instr.h"
#include "../../ballet/sbpf/fd_sbpf_opcodes.h"
#include "../../ballet/sha256/fd_sha256.h"

#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#ifdef __linux__
#include <sched.h>
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#if defined(__x86_64__) && (defined(__AVX2__) || defined(__AVX512F__))
#include <immintrin.h>
#endif
#if defined(__x86_64__)
#include <cpuid.h>
#endif

/* ============================================================================
 * Self-contained Trjitt Host C ABI declarations (matching trjitt_host.h 0x918)
 * Loaded dynamically via dlopen so emberdancer compiles cleanly without Lean.
 * ============================================================================ */

#define TRJITT_HOST_EXIT_OK              (0U)
#define TRJITT_HOST_EXIT_OOC             (1U)
#define TRJITT_HOST_EXIT_DIV_ZERO        (2U)
#define TRJITT_HOST_EXIT_ACCESS_VIOL     (3U)
#define TRJITT_HOST_EXIT_CALL_DEPTH      (4U)
#define TRJITT_HOST_EXIT_INVALID_CALL    (5U)
#define TRJITT_HOST_EXIT_OVERRUN         (6U)
#define TRJITT_HOST_EXIT_SYSCALL_ABORT   (7U)

#define TRJITT_FAULT_NONE                (0U)
#define TRJITT_FAULT_LOAD_AV             (1U)
#define TRJITT_FAULT_STORE_AV            (2U)
#define TRJITT_FAULT_STACK_GAP_AV        (3U)
#define TRJITT_FAULT_DIV_BY_ZERO         (4U)
#define TRJITT_FAULT_DIV_OVERFLOW        (5U)
#define TRJITT_FAULT_UNSUPPORTED_INSN    (6U)

#define TRJITT_EXT_REGION_WRITABLE       (1U << 0)
#define TRJITT_EXT_REGION_COW            (1U << 1)
#define TRJITT_EXT_REGION_GROWABLE       (1U << 2)
#define TRJITT_EXT_REGION_LAZY_READ      (1U << 3)

#define TRJITT_HOST_FLAG_EXEC_SEMANTICS  (1U << 0)
#define TRJITT_HOST_FLAG_QUICK           (1U << 1)
#define TRJITT_HOST_FLAG_TIERED          (1U << 2)
#define TRJITT_HOST_FLAG_LAZY            (1U << 3)
#define TRJITT_HOST_FLAG_COMPACT         (1U << 4)

#define TRJITT_HOST_REGIONS_UNCHANGED    (0x80000000U)

#define FD_SYSCALL_HASH_MEMCPY           (0x717cc4a3U)
#define FD_SYSCALL_HASH_MEMMOVE          (0x434371f8U)
#define FD_SYSCALL_HASH_MEMCMP           (0x5fdcde31U)
#define FD_SYSCALL_HASH_MEMSET           (0x3770fb22U)
#define FD_SYSCALL_HASH_INVOKE_C         (0xa22b9c85U)
#define FD_SYSCALL_HASH_INVOKE_RUST      (0xd7449092U)
#define FD_SYSCALL_HASH_MULTI3           (0xdb0f6d13U)

typedef struct TrjittExtRegion {
  uint64_t vm_addr;
  uint64_t len;
  uint8_t * host_ptr;
  uint32_t flags;
  uint32_t region_index;
} TrjittExtRegion;

typedef struct TrjittHostConfig {
  uint64_t text_vaddr;
  uint32_t max_call_depth;
  uint32_t stack_frame_size;
  uint32_t enable_stack_frame_gaps;
  uint32_t flags;
  struct { uint32_t const * starts; uint64_t count; } const * order; /* blocks to place first, or NULL */
} TrjittHostConfig;

typedef struct TrjittNativeCtx TrjittNativeCtx;
typedef int64_t (*trjitt_host_syscall_cb_t)( TrjittNativeCtx * );

struct TrjittNativeCtx {
  uint64_t                 regs[11];           /* 0x00 */
  int64_t                  cu;                 /* 0x58 */
  uint32_t                 exit_code;          /* 0x60 */
  uint32_t                 syscall_id;         /* 0x64 */
  uint8_t *                rodata_ptr;         /* 0x68 */
  uint64_t                 rodata_len;         /* 0x70 */
  uint8_t *                stack_ptr;          /* 0x78 */
  uint64_t                 stack_len;          /* 0x80 */
  uint8_t *                heap_ptr;           /* 0x88 */
  uint64_t                 heap_len;           /* 0x90 */
  uint8_t *                input_ptr;          /* 0x98 */
  uint64_t                 input_len;          /* 0xA0 */
  uint64_t                 rodata_vaddr;       /* 0xA8 */
  trjitt_host_syscall_cb_t syscall_trampoline; /* 0xB0 */
  void *                   user_data;          /* 0xB8 */
  uint64_t                 halt_pc;            /* 0xC0 */
  uint8_t *                stack_wptr;         /* 0xC8 */
  uint64_t                 stack_wlen;         /* 0xD0 */
  uint8_t *                heap_wptr;          /* 0xD8 */
  uint64_t                 heap_wlen;          /* 0xE0 */
  uint8_t *                input_wptr;         /* 0xE8 */
  uint64_t                 input_wlen;         /* 0xF0 */
  uint64_t                 fault_vaddr;        /* 0xF8 */
  uint32_t                 fault_len;          /* 0x100 */
  uint32_t                 fault_kind;         /* 0x104 */
  TrjittExtRegion const *  ext_regions_ptr;    /* 0x108 */
  uint64_t                 ext_regions_count;  /* 0x110 */
  uint32_t                 region_guess[ 512 ]; /* 0x118: entry to try first, by address: see trjitt_guess_regions */
};

FD_STATIC_ASSERT( sizeof(TrjittNativeCtx)==0x918UL, trjitt_ctx_size );
FD_STATIC_ASSERT( offsetof(TrjittNativeCtx, syscall_trampoline)==0xB0UL, trjitt_ctx_tramp );
FD_STATIC_ASSERT( offsetof(TrjittNativeCtx, fault_kind)==0x104UL, trjitt_ctx_fault_kind );
FD_STATIC_ASSERT( offsetof(TrjittNativeCtx, ext_regions_ptr)==0x108UL, trjitt_ctx_ext_ptr );
FD_STATIC_ASSERT( sizeof(TrjittExtRegion)==0x20UL, trjitt_ext_region_size );
FD_STATIC_ASSERT( sizeof(TrjittHostConfig)==0x20UL, trjitt_host_cfg_size );

typedef struct TrjittHostProgram TrjittHostProgram;
typedef void (*trjitt_fn_t)( TrjittNativeCtx * );

typedef uint64_t    (*fn_trjitt_ctx_size_t)( void );
typedef int64_t     (*fn_trjitt_compile_reg_t)( uint8_t const *          code,
                                                uint64_t                 code_len,
                                                uint64_t                 entry_pc,
                                                uint32_t                 sbpf_ver,
                                                TrjittHostConfig const * cfg,
                                                uint32_t const *         syscall_keys,
                                                uint64_t                 syscall_keys_cnt,
                                                uint32_t const *         func_keys_and_pcs,
                                                uint64_t                 func_pairs_cnt,
                                                TrjittHostProgram **     out );
typedef int64_t     (*fn_trjitt_exec_t)( TrjittHostProgram const * prog, TrjittNativeCtx * ctx );
typedef trjitt_fn_t (*fn_trjitt_fn_ptr_t)( TrjittHostProgram const * prog );
typedef void        (*fn_trjitt_free_t)( TrjittHostProgram * prog );
typedef uint64_t (*fn_trjitt_code_len_t)( TrjittHostProgram const * prog );
typedef uint64_t (*fn_trjitt_live_code_len_t)( TrjittHostProgram const * prog );
typedef uint8_t const * (*fn_trjitt_code_ptr_t)( TrjittHostProgram const * prog );
typedef int32_t  (*fn_trjitt_active_preset_t)( TrjittHostProgram const * prog );
typedef int      (*fn_trjitt_enable_inline_mem_t)( TrjittNativeCtx * ctx );
typedef void     (*fn_lean_init_thread_t)( void );
typedef void     (*fn_lean_fini_thread_t)( void );
typedef uint64_t (*fn_lean_abi_ver_t)( void );

static inline void
trjitt_mark_regions_unchanged( TrjittNativeCtx * ctx ) {
#if defined(__x86_64__) || defined(_M_X64)
  ctx->fault_kind = TRJITT_HOST_REGIONS_UNCHANGED;
#else
  (void)ctx;
#endif
}

/* ============================================================================
 * Per-Thread Dynamic CPI-Depth Pre-Zeroed Scratch Pool & Lock-Free RCU Epoch
 *
 * Eliminates the 1.51 GiB/block fd_vm_mem_init_full memset tax:
 * - Each CPI recursion level d (0 .. max_cpi_depth, scaling dynamically past
 *   SIMD-0268 depth 9 up to EMBERDANCER_MAX_CPI_DEPTH, default 64+) owns a
 *   persistent LA48-canonical (< 2^47), 64-byte-aligned pre-zeroed
 *   (stack_buf, heap_buf) pair.
 * - On exit, 256-byte unrolled AVX-512 / AVX2 dirty-cacheline skip-zeroing
 *   reads L1/L2-hot cache lines and ONLY writes to lines that became non-zero,
 *   avoiding 97%+ of MESI RFO cache-line dirtying and DRAM writebacks.
 * - Also carries a lock-free quiescent-state sequence counter (qs_seq: odd when
 *   executing at depth 0, even when idle) so background Tier-1 -> Tier-2
 *   promotions retire old Quick W^X mappings with ZERO atomics/locks on exec!
 * ============================================================================ */

struct fd_vm_trjitt_scratch {
  uchar * stack;
  ulong   stack_cap;
  uchar * heap;
  ulong   heap_cap;
  uchar * jstack;    /* native stack the program runs on */
  ulong   jstack_sz;
};
typedef struct fd_vm_trjitt_scratch fd_vm_trjitt_scratch_t;

/* Native code runs on a stack of its own, so that what it leaves there
   tells how deep the program's calls went.  The top WINDOW bytes, more
   than FD_VM_MAX_CALL_DEPTH frames take, are zero before every run.

   Lazy and compact code has no entry point of its own to call, only the
   library's exec function, and calls the library's compiler from where
   it is when it needs more code.  That takes the same kind of stack, but
   as large as a compiler thread's.  What the library leaves there only
   makes a program look deeper than it went. */
#define FD_TRJITT_JSTACK_SZ     (65536UL)
#define FD_TRJITT_JSTACK_LIB_SZ (8UL<<20)
#define FD_TRJITT_JSTACK_WINDOW (8192UL)

/* What a run left there is looked for from the top down.  Every guest
   call leaves a return address at most 112 bytes below the one before,
   and a stub that runs later, at a smaller depth, can cover some of them
   with registers that are zero, but not more than about 200 bytes under
   a return address of its own.  So the first GAP bytes that are zero are
   below all of it.  A single zero word shows nothing. */
#define FD_TRJITT_JSTACK_GAP    (512UL)

/* Stack and heap bytes open to stores when a program starts, unless an
   earlier run says otherwise (see trjitt_open_memo), and the step in
   which that changes. */
#define FD_TRJITT_STORE_OPEN    (32768UL)
#define FD_TRJITT_STORE_STEP    (4096UL)

/* How much of its stack and heap a program used the last time it ran an
   instruction of the same kind (the first byte of the data), by the
   address of its rodata.  A hint: a wrong one costs a callback, or zeroing more
   than necessary. */
struct fd_vm_trjitt_open_memo {
  ulong         key;  /* trjitt_open_key */
  uint          stack_open;
  uint          heap_open;
};
typedef struct fd_vm_trjitt_open_memo fd_vm_trjitt_open_memo_t;

#define FD_TRJITT_OPEN_MEMO_CNT (1024UL) /* power of 2 */

#define FD_TRJITT_DIGEST_MEMO_SETS (512U)
#define FD_TRJITT_DIGEST_MEMO_MASK (FD_TRJITT_DIGEST_MEMO_SETS - 1U)
#define FD_TRJITT_DIGEST_MEMO_WAYS (4U)

/* Per-tile (per-TLS) CabiLazy cache for mega-ELFs (>= lazy_slot_threshold
   sBPF slots).  Each executor tile owns its own CabiLazy instances so cold
   fragment traps compile on-demand with zero cross-tile lock contention,
   zero cross-tile data/instruction races, and L2-hot code locality. */
#define FD_TRJITT_TLS_LAZY_CAP     (16U)
#define FD_TRJITT_LAZY_SLOTS_DEF   (500000UL)

struct fd_vm_trjitt_tls_lazy {
  uchar               code_sha256[ 32 ];
  ulong               text_sz;
  ulong               text_off;
  ulong               entry_pc;
  ulong               sbpf_version;
  uint                syscall_set;
  uint                max_call_depth;
  uchar               check_align;
  uchar               check_size;
  uchar               valid;
  uchar               rejected;
  uint                in_use;
  ulong               last_use;
  TrjittHostProgram * prog;
};
typedef struct fd_vm_trjitt_tls_lazy fd_vm_trjitt_tls_lazy_t;

struct fd_vm_trjitt_entry;

struct fd_vm_trjitt_digest_memo {
  struct fd_progcache_rec const * rec;
  fd_progcache_fork_id_t          xid;
  fd_pubkey_t                     prog;
  ulong                           deploy_slot;
  ulong                           feature_slot;
  ulong                           data_gaddr;
  uchar const *                   rodata_ptr;
  ulong                           rodata_sz;
  ulong const *                   text_ptr;
  ulong                           text_sz;
  ulong                           text_off;
  ulong                           entry_pc;
  ulong                           sbpf_version;
  uint                            syscall_set;
  uint                            max_call_depth;
  uchar                           check_align;
  uchar                           check_size;
  ulong                           canary0;
  ulong                           canary1;
  struct fd_vm_trjitt_entry *     cached_entry;
  ulong                           cached_gen;
  uchar                           sha256[ 32 ];
};
typedef struct fd_vm_trjitt_digest_memo fd_vm_trjitt_digest_memo_t;

struct fd_vm_trjitt_tls {
  ulong                       qs_seq;        /* even = quiescent, odd = active RCU reader */
  ulong                       rcu_depth;     /* outermost RCU reader guard nesting */
  ulong                       depth;         /* current nested trjitt CPI scratch depth */
  ulong                       frames_cap;    /* allocated pointer slots */
  fd_vm_trjitt_scratch_t **   frames;        /* independent per-depth frames */
  fd_vm_jitcode_exec_t        jitcode[1];    /* reader slot in the shared code region, if attached */
  int                         jitcode_state; /* 0: not joined yet, 1: joined, -1: no slot left   */
  int                         run_busy;      /* a call whose blocks are noted is on the stack, and run is its */
  ulong                       callee_cu;     /* units of the programs that the current one has called */
  fd_vm_jitcode_run_t         run[1];
  struct fd_vm_trjitt_tls *   rcu_next;      /* append-only global intrusive list for RCU */
  struct fd_vm_trjitt_tls *   free_next;     /* recycled TLS pool link on thread exit */

  /* Per-invocation counters live here, not in g_trjitt: a shared counter
     bumped by every executor thread on every VM invocation keeps its
     cache line bouncing between all of their cores.  Written only by
     the owning thread; fd_vm_trjitt_get_stats sums them over tls_head. */
  ulong                       stat_total_calls;
  ulong                       stat_tier0_interp_calls;
  ulong                       stat_native_calls;
  ulong                       stat_lazy_calls;
  ulong                       stat_scratch_clean_ticks; /* re-zeroing scratch stack/heap after native calls */
  ulong                       stat_digest_ticks;        /* SHA-256 of program code on a digest-memo miss    */
  ulong                       stat_scratch_bytes;       /* scratch bytes looked at by the re-zeroing        */
  ulong                       stat_store_extends;       /* times a store went past the open part            */
  ulong                       stat_mem_verified;        /* memory syscalls checked by trjitt_mem_verify     */
  ulong                       stat_mem_refused;         /* and those that were not eligible for the short path */
  ulong                       lazy_clock;
  fd_vm_trjitt_tls_lazy_t     lazy_cache[ FD_TRJITT_TLS_LAZY_CAP ];
  fd_vm_trjitt_open_memo_t    open_memo[ FD_TRJITT_OPEN_MEMO_CNT ];
  uchar                       memo_hand[ FD_TRJITT_DIGEST_MEMO_SETS ];
  fd_vm_trjitt_digest_memo_t  digest_memo[ FD_TRJITT_DIGEST_MEMO_SETS ][ FD_TRJITT_DIGEST_MEMO_WAYS ];
};
typedef struct fd_vm_trjitt_tls fd_vm_trjitt_tls_t;

#define FD_TRJITT_LA48_LIMIT (1UL << 47)

static uchar *
trjitt_mmap_zero_la48( ulong sz ) {
  ulong page_sz = 4096UL;
  ulong map_sz  = (sz + page_sz - 1UL) & ~(page_sz - 1UL);
  void * p = mmap( NULL, (size_t)map_sz, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
  if( FD_UNLIKELY( p == MAP_FAILED ) ) return NULL;
  if( FD_UNLIKELY( (ulong)p + map_sz > FD_TRJITT_LA48_LIMIT ) ) {
    munmap( p, (size_t)map_sz );
    /* Retry with a low LA48 hint in case a 5-level paging kernel handed back a high vaddr. */
    p = mmap( (void *)0x10000000000UL, (size_t)map_sz, PROT_READ | PROT_WRITE,
              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
    if( p == MAP_FAILED ) return NULL;
    if( (ulong)p + map_sz > FD_TRJITT_LA48_LIMIT ) {
      munmap( p, (size_t)map_sz );
      return NULL;
    }
  }
  return (uchar *)p;
}

static void
trjitt_munmap_la48( uchar * p, ulong sz ) {
  if( !p ) return;
  ulong page_sz = 4096UL;
  ulong map_sz  = (sz + page_sz - 1UL) & ~(page_sz - 1UL);
  munmap( p, (size_t)map_sz );
}

/* Restore all-zero invariant on 64B-aligned scratch buffer [0 .. len) by
   skipping clean zero cache lines (read-only in L1/L2 under MESI).
   Returns an offset, less than 256 too high, at and past which it was
   all zero already. */
static inline ulong
trjitt_clean_zero_aligned( uchar * restrict buf,
                           ulong            len ) {
  if( FD_UNLIKELY( !len ) ) return 0UL;
  ulong n64  = (len + 63UL) & ~63UL;
  ulong n256 = n64 & ~255UL;
  ulong off  = 0UL;
  ulong used = 0UL;

#if defined(__x86_64__) && defined(__AVX512F__)
  __m512i const z = _mm512_setzero_si512();
  for( ; off < n256; off += 256UL ) {
    __m512i const * p = (__m512i const *)(buf + off);
    __m512i v0  = _mm512_load_si512( p + 0 );
    __m512i v1  = _mm512_load_si512( p + 1 );
    __m512i v2  = _mm512_load_si512( p + 2 );
    __m512i v3  = _mm512_load_si512( p + 3 );
    __m512i vor = _mm512_or_si512( _mm512_or_si512( v0, v1 ), _mm512_or_si512( v2, v3 ) );
    if( FD_UNLIKELY( _mm512_test_epi64_mask( vor, vor ) != 0U ) ) {
      used = off + 256UL;
      __m512i * wp = (__m512i *)(buf + off);
      if( _mm512_test_epi64_mask( v0, v0 ) != 0U ) _mm512_store_si512( wp + 0, z );
      if( _mm512_test_epi64_mask( v1, v1 ) != 0U ) _mm512_store_si512( wp + 1, z );
      if( _mm512_test_epi64_mask( v2, v2 ) != 0U ) _mm512_store_si512( wp + 2, z );
      if( _mm512_test_epi64_mask( v3, v3 ) != 0U ) _mm512_store_si512( wp + 3, z );
    }
  }
  for( ; off < n64; off += 64UL ) {
    __m512i v = _mm512_load_si512( (__m512i const *)(buf + off) );
    if( FD_UNLIKELY( _mm512_test_epi64_mask( v, v ) != 0U ) ) {
      used = off + 64UL;
      _mm512_store_si512( (__m512i *)(buf + off), z );
    }
  }
#elif defined(__x86_64__) && defined(__AVX2__)
  __m256i const z = _mm256_setzero_si256();
  for( ; off < n256; off += 256UL ) {
    __m256i const * p = (__m256i const *)(buf + off);
    __m256i v0 = _mm256_load_si256( p + 0 );
    __m256i v1 = _mm256_load_si256( p + 1 );
    __m256i v2 = _mm256_load_si256( p + 2 );
    __m256i v3 = _mm256_load_si256( p + 3 );
    __m256i v4 = _mm256_load_si256( p + 4 );
    __m256i v5 = _mm256_load_si256( p + 5 );
    __m256i v6 = _mm256_load_si256( p + 6 );
    __m256i v7 = _mm256_load_si256( p + 7 );
    __m256i a  = _mm256_or_si256( _mm256_or_si256( v0, v1 ), _mm256_or_si256( v2, v3 ) );
    __m256i b  = _mm256_or_si256( _mm256_or_si256( v4, v5 ), _mm256_or_si256( v6, v7 ) );
    __m256i ab = _mm256_or_si256( a, b );
    if( FD_UNLIKELY( !_mm256_testz_si256( ab, ab ) ) ) {
      used = off + 256UL;
      __m256i * wp = (__m256i *)(buf + off);
      __m256i c0 = _mm256_or_si256( v0, v1 );
      __m256i c1 = _mm256_or_si256( v2, v3 );
      __m256i c2 = _mm256_or_si256( v4, v5 );
      __m256i c3 = _mm256_or_si256( v6, v7 );
      if( !_mm256_testz_si256( c0, c0 ) ) { _mm256_store_si256( wp + 0, z ); _mm256_store_si256( wp + 1, z ); }
      if( !_mm256_testz_si256( c1, c1 ) ) { _mm256_store_si256( wp + 2, z ); _mm256_store_si256( wp + 3, z ); }
      if( !_mm256_testz_si256( c2, c2 ) ) { _mm256_store_si256( wp + 4, z ); _mm256_store_si256( wp + 5, z ); }
      if( !_mm256_testz_si256( c3, c3 ) ) { _mm256_store_si256( wp + 6, z ); _mm256_store_si256( wp + 7, z ); }
    }
  }
  for( ; off < n64; off += 64UL ) {
    __m256i v0  = _mm256_load_si256( (__m256i const *)(buf + off) );
    __m256i v1  = _mm256_load_si256( (__m256i const *)(buf + off + 32UL) );
    __m256i vor = _mm256_or_si256( v0, v1 );
    if( FD_UNLIKELY( !_mm256_testz_si256( vor, vor ) ) ) {
      used = off + 64UL;
      _mm256_store_si256( (__m256i *)(buf + off),        z );
      _mm256_store_si256( (__m256i *)(buf + off + 32UL), z );
    }
  }
#else
  for( ; off < n64; off += 64UL ) {
    ulong w0, w1, w2, w3, w4, w5, w6, w7;
    memcpy( &w0, buf + off +  0UL, 8UL );
    memcpy( &w1, buf + off +  8UL, 8UL );
    memcpy( &w2, buf + off + 16UL, 8UL );
    memcpy( &w3, buf + off + 24UL, 8UL );
    memcpy( &w4, buf + off + 32UL, 8UL );
    memcpy( &w5, buf + off + 40UL, 8UL );
    memcpy( &w6, buf + off + 48UL, 8UL );
    memcpy( &w7, buf + off + 56UL, 8UL );
    if( FD_UNLIKELY( (w0 | w1 | w2 | w3 | w4 | w5 | w6 | w7) != 0UL ) ) {
      used = off + 64UL;
      memset( buf + off, 0, 64UL );
    }
  }
#endif
  return used;
}

/* ============================================================================
 * Lock-Free Open-Addressed Program Table & Heat-Ordered Background JIT Pool
 * ============================================================================ */

#define FD_TRJITT_TABLE_BITS       (13U)
#define FD_TRJITT_TABLE_CAP        (1U << FD_TRJITT_TABLE_BITS) /* 8192 entries */
#define FD_TRJITT_TABLE_MASK       (FD_TRJITT_TABLE_CAP - 1U)

#define FD_TRJITT_SLOT_EMPTY       (0U)
#define FD_TRJITT_SLOT_CLAIMING    (1U)
#define FD_TRJITT_SLOT_READY       (2U)
#define FD_TRJITT_SLOT_TOMBSTONE   (3U)

#define FD_TRJITT_CSTATE_UNQUEUED     (0U)
#define FD_TRJITT_CSTATE_QUEUED_QUICK (1U)
#define FD_TRJITT_CSTATE_QUICK_READY  (2U)
#define FD_TRJITT_CSTATE_QUEUED_FULL  (3U)
#define FD_TRJITT_CSTATE_FULL_READY   (4U)
#define FD_TRJITT_CSTATE_REJECTED     (5U)

struct __attribute__((aligned(64))) fd_vm_trjitt_entry {
  uint                slot_state;
  uint                compile_state;
  uchar               clock_ref;
  uchar               check_align;
  uchar               check_size;
  uchar               _pad0;
  ulong               generation;

  /* Full cryptographic & protocol identity once slot_state == READY */
  fd_pubkey_t         prog;
  uchar               code_sha256[ 32 ];
  ulong               deploy_slot;
  ulong               feature_slot;
  ulong               rodata_sz;
  ulong               text_sz;
  ulong               text_off;
  ulong               entry_pc;
  ulong               sbpf_version;
  uint                syscall_set;
  uint                max_call_depth;

  /* Hot lock-free execution pointer and profiling counters */
  TrjittHostProgram * active_prog;
  ulong               cum_cu;
  ulong               call_cnt;

  /* Self-contained bytecode & registry snapshot owned for async background JIT */
  pthread_mutex_t     snap_lock;
  uchar *             snap_text;
  uint *              snap_func_pairs;
  ulong               snap_func_pairs_cnt;
  uint                snap_syscall_keys[ FD_SBPF_SYSCALL_SLOT_CNT ];
  uint                snap_syscall_keys_cnt;
};
typedef struct fd_vm_trjitt_entry fd_vm_trjitt_entry_t;

struct fd_vm_trjitt_job {
  fd_vm_trjitt_entry_t * entry;
  ulong                  generation;
  int                    is_full_promo; /* 0 = Tier-1 Quick, 1 = Tier-2 Full */
};
typedef struct fd_vm_trjitt_job fd_vm_trjitt_job_t;

struct fd_vm_trjitt_retired {
  TrjittHostProgram *           prog;
  struct fd_vm_trjitt_retired * next;
};
typedef struct fd_vm_trjitt_retired fd_vm_trjitt_retired_t;

#define FD_TRJITT_MAX_WORKERS (32U)

struct fd_vm_trjitt_global {
  int                           mode;
  int                           lib_loaded;
  int                           shutting_down;
  int                           sealed;        /* set by fd_vm_trjitt_seal_for_sandbox: no further compilation */
  int                           exec_cpu;
  int                           scratch_check; /* EMBERDANCER_JIT_SCRATCH_CHECK: verify that the re-zeroing missed nothing */
  int                           mem_check;     /* EMBERDANCER_VERIFY_REGION_MEM: see trjitt_mem_verify */
  FILE *                        layout_log;    /* EMBERDANCER_LAYOUT_LOG: see trjitt_log_layout */
  uint                          frame_base;    /* fd_vm_jitcode_t::frame_{base,sz} of the library in this process */
  uint                          frame_sz;
  uint                          has_lazy_read; /* 1 iff library supports TRJITT_EXT_REGION_LAZY_READ load retry */
  uint                          lazy_frame_base; /* probed call-frame geometry for CabiLazy / Compact execution */
  uint                          lazy_frame_sz;
  ulong                         lazy_slot_threshold; /* EMBERDANCER_LAZY_SLOTS: mega-ELF auto-tier threshold (0 = off) */
  ulong                         max_cpi_depth;
  ulong                         tier2_cu_threshold;
  ulong                         tier2_calls_threshold;

  /* Shared code region (fd_vm_jitcode.h).  When attached, programs with
     a program cache record run from it and nothing below is used. */
  fd_vm_jitcode_t const *       shared_code;
  fd_vm_jitcode_ctl_t *         shared_ctl;

  void *                        dl_handle;
  fn_trjitt_ctx_size_t          fn_ctx_size;
  fn_trjitt_compile_reg_t       fn_compile_reg;
  fn_trjitt_exec_t              fn_exec;
  fn_trjitt_fn_ptr_t            fn_fn_ptr;
  fn_trjitt_free_t              fn_free;
  fn_trjitt_code_len_t          fn_code_len;
  fn_trjitt_live_code_len_t     fn_live_code_len;
  fn_trjitt_code_ptr_t          fn_code_ptr;
  fn_trjitt_active_preset_t     fn_active_preset;
  fn_trjitt_enable_inline_mem_t fn_enable_inline_mem;
  fn_lean_init_thread_t         fn_lean_init_thread;
  fn_lean_fini_thread_t         fn_lean_fini_thread;
  fn_lean_abi_ver_t             fn_lean_abi_ver;

  /* Open-addressed lock-free program table + Clock eviction & RCU retirement */
  fd_vm_trjitt_entry_t          table[ FD_TRJITT_TABLE_CAP ];
  uint                          clock_hand;
  pthread_mutex_t               evict_lock;
  pthread_mutex_t               retire_lock;
  fd_vm_trjitt_retired_t *      retired_head;
  pthread_mutex_t               sync_compile_lock;

  /* Background compiler queue (never blocks the executor thread!) */
  pthread_mutex_t               q_lock;
  pthread_cond_t                q_cv;
  pthread_cond_t                q_idle_cv;
  fd_vm_trjitt_job_t *          q_buf;
  uint                          q_cap;
  uint                          q_cnt;
  uint                          in_flight;
  uint                          num_workers;
  pthread_t                     workers[ FD_TRJITT_MAX_WORKERS ];

  /* Intrusive TLS list for lock-free quiescent-state RCU & thread-churn recycling */
  pthread_key_t                 tls_key;
  int                           tls_key_ok;
  fd_vm_trjitt_tls_t *          tls_head;
  pthread_mutex_t               tls_pool_lock;
  fd_vm_trjitt_tls_t *          free_tls_head;
  ulong                         free_tls_cnt;

  /* Atomic telemetry */
  ulong                         stat_total_calls;
  ulong                         stat_tier0_interp_calls;
  ulong                         stat_native_calls;
  ulong                         stat_lazy_calls;
  ulong                         stat_scratch_clean_ticks; /* always 0: kept per thread, summed by TRJITT_STAT_SUM */
  ulong                         stat_digest_ticks;        /* likewise */
  ulong                         stat_scratch_bytes;       /* likewise */
  ulong                         stat_store_extends;       /* likewise */
  ulong                         stat_mem_verified;        /* likewise */
  ulong                         stat_mem_refused;         /* likewise */
  ulong                         stat_quick_compiles;
  ulong                         stat_full_compiles;
  ulong                         stat_lazy_compiles;
  ulong                         stat_other_compiles;
  ulong                         stat_tier2_promotions;
  ulong                         stat_queue_drops;
  ulong                         stat_evictions;
  ulong                         stat_tls_recycled;
  ulong                         stat_code_bytes;
  ulong                         stat_max_exec_stall_ns;
};
typedef struct fd_vm_trjitt_global fd_vm_trjitt_global_t;

static fd_vm_trjitt_global_t g_trjitt;
static pthread_once_t        g_trjitt_once = PTHREAD_ONCE_INIT;
static __thread fd_vm_trjitt_tls_t * t_trjitt_tls = NULL;

/* ============================================================================
 * Helpers: Environment Parsing, ISO C17 dlsym, TLS Management & RCU Drain
 * ============================================================================ */

static ulong
trjitt_env_ulong( char const * name,
                  ulong        def_val,
                  ulong        min_val,
                  ulong        max_val ) {
  char const * s = getenv( name );
  if( !s || !*s ) return def_val;
  char * end = NULL;
  errno = 0;
  unsigned long long v = strtoull( s, &end, 10 );
  if( errno != 0 || end == s || *end != '\0' ) return def_val;
  ulong res = (ulong)v;
  if( res < min_val ) res = min_val;
  if( res > max_val ) res = max_val;
  return res;
}

static int
trjitt_load_sym( void *       dst_fn_ptr,
                 size_t       fn_ptr_sz,
                 void *       handle,
                 char const * sym_name ) {
  void * sym = dlsym( handle, sym_name );
  if( !sym ) return 0;
  memcpy( dst_fn_ptr, &sym, fn_ptr_sz );
  return 1;
}

static inline ulong
trjitt_wall_ns( void ) {
  struct timespec ts;
  clock_gettime( CLOCK_MONOTONIC, &ts );
  return (ulong)ts.tv_sec * 1000000000UL + (ulong)ts.tv_nsec;
}

static inline void
trjitt_atomic_max( ulong * dst,
                   ulong   val ) {
  ulong cur = __atomic_load_n( dst, __ATOMIC_RELAXED );
  while( val > cur ) {
    if( __atomic_compare_exchange_n( dst, &cur, val, 1, __ATOMIC_RELAXED, __ATOMIC_RELAXED ) ) break;
  }
}

/* Bumps a per-invocation counter.  tls is NULL only when its allocation
   failed, in which case the shared counter is the fallback. */
#define TRJITT_COUNT( tls, field ) do {                                                    \
    fd_vm_trjitt_tls_t * _tls = (tls);                                                     \
    if( FD_LIKELY( _tls ) ) __atomic_store_n( &_tls->field, _tls->field + 1UL, __ATOMIC_RELAXED ); \
    else                    __atomic_fetch_add( &g_trjitt.field, 1UL, __ATOMIC_RELAXED );  \
  } while(0)

/* Shared fallback counter plus every thread's own. */
#define TRJITT_STAT_SUM( field ) __extension__({                                           \
    ulong _sum = __atomic_load_n( &g_trjitt.field, __ATOMIC_RELAXED );                     \
    for( fd_vm_trjitt_tls_t * _t = __atomic_load_n( &g_trjitt.tls_head, __ATOMIC_ACQUIRE ); \
         _t; _t = _t->rcu_next ) _sum += __atomic_load_n( &_t->field, __ATOMIC_RELAXED );  \
    _sum; })

static inline void
trjitt_rcu_read_enter( fd_vm_trjitt_tls_t * tls ) {
  if( FD_LIKELY( tls != NULL ) ) {
    if( tls->rcu_depth == 0UL ) {
      ulong s = __atomic_load_n( &tls->qs_seq, __ATOMIC_RELAXED );
      __atomic_store_n( &tls->qs_seq, s + 1UL, __ATOMIC_SEQ_CST );
    }
    tls->rcu_depth++;
  }
}

static inline void
trjitt_rcu_read_leave( fd_vm_trjitt_tls_t * tls ) {
  if( FD_LIKELY( tls != NULL ) ) {
    tls->rcu_depth--;
    if( tls->rcu_depth == 0UL ) {
      ulong s = __atomic_load_n( &tls->qs_seq, __ATOMIC_RELAXED );
      __atomic_store_n( &tls->qs_seq, s + 1UL, __ATOMIC_RELEASE );
    }
  }
}

static void
trjitt_tls_destructor( void * ptr ) {
  /* TLS nodes remain linked in g_trjitt.tls_head (via rcu_next) so lock-free RCU
     traversal is never invalidated; on thread exit we mark quiescence, release
     deep or excess mmap scratch frames back to the OS, and recycle the TLS node
     onto g_trjitt.free_tls_head so dynamic thread churn leaks 0 bytes! */
  fd_vm_trjitt_tls_t * tls = (fd_vm_trjitt_tls_t *)ptr;
  if( !tls ) return;
  t_trjitt_tls   = NULL;
  tls->rcu_depth = 0UL;
  tls->depth     = 0UL;
  memset( tls->digest_memo, 0, sizeof(tls->digest_memo) );
  for( uint i = 0U; i < FD_TRJITT_TLS_LAZY_CAP; i++ ) {
    if( tls->lazy_cache[ i ].prog && g_trjitt.fn_free ) {
      g_trjitt.fn_free( tls->lazy_cache[ i ].prog );
    }
    tls->lazy_cache[ i ].prog  = NULL;
    tls->lazy_cache[ i ].valid = 0U;
  }
  ulong s = __atomic_load_n( &tls->qs_seq, __ATOMIC_RELAXED );
  if( s & 1UL ) __atomic_store_n( &tls->qs_seq, s + 1UL, __ATOMIC_RELEASE );

  pthread_mutex_lock( &g_trjitt.tls_pool_lock );
  int const keep_warm = (g_trjitt.free_tls_cnt < 16UL);
  for( ulong d = 0UL; d < tls->frames_cap; d++ ) {
    fd_vm_trjitt_scratch_t * sc = tls->frames[ d ];
    if( !sc ) continue;
    if( !keep_warm || d >= 2UL ) {
      trjitt_munmap_la48( sc->stack, sc->stack_cap );
      trjitt_munmap_la48( sc->heap,  sc->heap_cap  );
      trjitt_munmap_la48( sc->jstack, sc->jstack_sz );
      free( sc );
      tls->frames[ d ] = NULL;
    } else {
      if( sc->stack && sc->stack_cap ) trjitt_clean_zero_aligned( sc->stack, sc->stack_cap );
      if( sc->heap  && sc->heap_cap  ) trjitt_clean_zero_aligned( sc->heap,  sc->heap_cap  );
    }
  }
  tls->free_next         = g_trjitt.free_tls_head;
  g_trjitt.free_tls_head = tls;
  g_trjitt.free_tls_cnt++;
  pthread_mutex_unlock( &g_trjitt.tls_pool_lock );
}

static fd_vm_trjitt_tls_t *
trjitt_get_tls( void ) {
  fd_vm_trjitt_tls_t * tls = t_trjitt_tls;
  if( FD_LIKELY( tls != NULL ) ) return tls;

  pthread_mutex_lock( &g_trjitt.tls_pool_lock );
  if( g_trjitt.free_tls_head != NULL ) {
    tls                    = g_trjitt.free_tls_head;
    g_trjitt.free_tls_head = tls->free_next;
    tls->free_next         = NULL;
    if( g_trjitt.free_tls_cnt > 0UL ) g_trjitt.free_tls_cnt--;
    pthread_mutex_unlock( &g_trjitt.tls_pool_lock );

    tls->rcu_depth = 0UL;
    tls->depth     = 0UL;
    if( g_trjitt.tls_key_ok ) {
      (void)pthread_setspecific( g_trjitt.tls_key, tls );
    }
    __atomic_fetch_add( &g_trjitt.stat_tls_recycled, 1UL, __ATOMIC_RELAXED );
    t_trjitt_tls = tls;
    return tls;
  }
  pthread_mutex_unlock( &g_trjitt.tls_pool_lock );

  tls = (fd_vm_trjitt_tls_t *)calloc( 1UL, sizeof(fd_vm_trjitt_tls_t) );
  if( FD_UNLIKELY( !tls ) ) return NULL;

  ulong init_cap = 4UL; /* Grows dynamically 4 -> 8 -> 16 -> 64+ up to max_cpi_depth */
  if( init_cap > g_trjitt.max_cpi_depth ) init_cap = g_trjitt.max_cpi_depth;
  tls->frames = (fd_vm_trjitt_scratch_t **)calloc( init_cap, sizeof(fd_vm_trjitt_scratch_t *) );
  if( FD_UNLIKELY( !tls->frames ) ) {
    free( tls );
    return NULL;
  }
  tls->frames_cap = init_cap;

  if( g_trjitt.tls_key_ok ) {
    (void)pthread_setspecific( g_trjitt.tls_key, tls );
  }

  /* Lock-free prepend to g_trjitt.tls_head for quiescent-state RCU */
  fd_vm_trjitt_tls_t * head = __atomic_load_n( &g_trjitt.tls_head, __ATOMIC_RELAXED );
  do {
    tls->rcu_next = head;
  } while( !__atomic_compare_exchange_n( &g_trjitt.tls_head, &head, tls, 1,
                                         __ATOMIC_RELEASE, __ATOMIC_RELAXED ) );

  t_trjitt_tls = tls;
  return tls;
}

/* A native stack of sz bytes, the lowest page of which is a guard */
static uchar *
trjitt_mmap_jstack( ulong sz ) {
  uchar * jstack = trjitt_mmap_zero_la48( sz );
  if( FD_UNLIKELY( jstack && mprotect( jstack, 4096UL, PROT_NONE ) ) ) {
    trjitt_munmap_la48( jstack, sz );
    return NULL;
  }
  return jstack;
}

static fd_vm_trjitt_scratch_t *
trjitt_acquire_scratch( fd_vm_trjitt_tls_t * tls,
                        ulong                depth,
                        ulong                req_stack_sz,
                        ulong                req_heap_sz,
                        ulong                req_jstack_sz ) {
  if( FD_UNLIKELY( !tls || depth >= g_trjitt.max_cpi_depth ) ) return NULL;

  if( FD_UNLIKELY( depth >= tls->frames_cap ) ) {
    ulong new_cap = tls->frames_cap ? (tls->frames_cap * 2UL) : 16UL;
    while( new_cap <= depth ) new_cap *= 2UL;
    if( new_cap > g_trjitt.max_cpi_depth ) new_cap = g_trjitt.max_cpi_depth;
    /* Outer frames hold pointers to individual fd_vm_trjitt_scratch_t structs,
       NEVER into the tls->frames pointer array itself, so realloc is 100% safe! */
    fd_vm_trjitt_scratch_t ** grown = (fd_vm_trjitt_scratch_t **)realloc(
        tls->frames, new_cap * sizeof(fd_vm_trjitt_scratch_t *) );
    if( FD_UNLIKELY( !grown ) ) return NULL;
    memset( grown + tls->frames_cap, 0, (new_cap - tls->frames_cap) * sizeof(fd_vm_trjitt_scratch_t *) );
    tls->frames     = grown;
    tls->frames_cap = new_cap;
  }

  ulong min_stack = req_stack_sz > FD_VM_STACK_MAX ? req_stack_sz : FD_VM_STACK_MAX;
  ulong min_heap  = req_heap_sz  > FD_VM_HEAP_MAX  ? req_heap_sz  : FD_VM_HEAP_MAX;
  min_stack = (min_stack + 63UL) & ~63UL;
  min_heap  = (min_heap  + 63UL) & ~63UL;

  fd_vm_trjitt_scratch_t * sc = tls->frames[ depth ];
  if( FD_UNLIKELY( !sc ) ) {
    sc = (fd_vm_trjitt_scratch_t *)calloc( 1UL, sizeof(fd_vm_trjitt_scratch_t) );
    if( FD_UNLIKELY( !sc ) ) return NULL;
    tls->frames[ depth ] = sc;
  }

  if( FD_UNLIKELY( sc->jstack_sz < req_jstack_sz ) ) {
    trjitt_munmap_la48( sc->jstack, sc->jstack_sz );
    sc->jstack    = trjitt_mmap_jstack( req_jstack_sz );
    sc->jstack_sz = sc->jstack ? req_jstack_sz : 0UL;
    if( FD_UNLIKELY( !sc->jstack ) ) return NULL;
  }

  if( FD_UNLIKELY( sc->stack_cap < min_stack ) ) {
    trjitt_munmap_la48( sc->stack, sc->stack_cap );
    sc->stack     = trjitt_mmap_zero_la48( min_stack );
    sc->stack_cap = sc->stack ? min_stack : 0UL;
    if( FD_UNLIKELY( !sc->stack ) ) return NULL;
  }

  if( FD_UNLIKELY( sc->heap_cap < min_heap ) ) {
    trjitt_munmap_la48( sc->heap, sc->heap_cap );
    sc->heap     = trjitt_mmap_zero_la48( min_heap );
    sc->heap_cap = sc->heap ? min_heap : 0UL;
    if( FD_UNLIKELY( !sc->heap ) ) return NULL;
  }

  return sc;
}

/* Wait for all threads that were executing native code at snapshot time to
   pass a quiescent boundary before freeing a retired Tier-1 Quick mapping. */
static void
trjitt_rcu_synchronize( void ) {
  __atomic_thread_fence( __ATOMIC_SEQ_CST );
  for( fd_vm_trjitt_tls_t * t = __atomic_load_n( &g_trjitt.tls_head, __ATOMIC_ACQUIRE );
       t != NULL;
       t = t->rcu_next ) {
    ulong s0 = __atomic_load_n( &t->qs_seq, __ATOMIC_ACQUIRE );
    if( !(s0 & 1UL) ) continue; /* already quiescent */
    while( __atomic_load_n( &t->qs_seq, __ATOMIC_ACQUIRE ) == s0 ) {
      struct timespec ts = { .tv_sec = 0, .tv_nsec = 50000L }; /* 50 us */
      nanosleep( &ts, NULL );
    }
  }
}

static void
trjitt_retire_prog_rcu( TrjittHostProgram * old_prog ) {
  if( !old_prog || !g_trjitt.fn_free ) return;
  fd_vm_trjitt_retired_t * node = (fd_vm_trjitt_retired_t *)malloc( sizeof(fd_vm_trjitt_retired_t) );
  if( FD_UNLIKELY( !node ) ) return;
  node->prog = old_prog;
  pthread_mutex_lock( &g_trjitt.retire_lock );
  node->next            = g_trjitt.retired_head;
  g_trjitt.retired_head = node;
  pthread_mutex_unlock( &g_trjitt.retire_lock );
}

static void
trjitt_reap_retired_rcu( void ) {
  pthread_mutex_lock( &g_trjitt.retire_lock );
  fd_vm_trjitt_retired_t * list = g_trjitt.retired_head;
  g_trjitt.retired_head         = NULL;
  pthread_mutex_unlock( &g_trjitt.retire_lock );
  if( !list ) return;

  trjitt_rcu_synchronize();
  while( list ) {
    fd_vm_trjitt_retired_t * nxt = list->next;
    if( list->prog && g_trjitt.fn_free ) {
      g_trjitt.fn_free( list->prog );
    }
    free( list );
    list = nxt;
  }
}

/* ============================================================================
 * Bytecode Snapshot & Compilation Driver
 * ============================================================================ */

static void
trjitt_free_entry_snapshot( fd_vm_trjitt_entry_t * e ) {
  pthread_mutex_lock( &e->snap_lock );
  free( e->snap_text );
  free( e->snap_func_pairs );
  e->snap_text           = NULL;
  e->snap_func_pairs     = NULL;
  e->snap_func_pairs_cnt = 0UL;
  pthread_mutex_unlock( &e->snap_lock );
}

static int
trjitt_capture_entry_snapshot( fd_vm_trjitt_entry_t * e,
                               fd_vm_t const *        v ) {
  pthread_mutex_lock( &e->snap_lock );
  if( e->snap_text != NULL ) {
    pthread_mutex_unlock( &e->snap_lock );
    return 1;
  }
  if( FD_UNLIKELY( !v->text || !v->text_sz || (v->text_sz & 7UL) != 0UL ) ) {
    pthread_mutex_unlock( &e->snap_lock );
    return 0;
  }

  uchar * text_copy = (uchar *)malloc( (size_t)v->text_sz );
  if( FD_UNLIKELY( !text_copy ) ) {
    pthread_mutex_unlock( &e->snap_lock );
    return 0;
  }
  memcpy( text_copy, v->text, (size_t)v->text_sz );

  uint sys_cnt = 0U;
  for( uint k = 0U; k < (uint)FD_SBPF_SYSCALL_SLOT_CNT; k++ ) {
    fd_vm_syscall_t const * s = fd_vm_syscall_tbl + k;
    if( s->gate & v->syscall_set ) {
      e->snap_syscall_keys[ sys_cnt++ ] = s->key;
    }
  }
  e->snap_syscall_keys_cnt = sys_cnt;

  uint * pairs     = NULL;
  ulong  pairs_cnt = 0UL;
  if( v->sbpf_version < 3UL ) {
    ulong cap_pairs = 1UL + (v->calldests ? fd_sbpf_calldests_cnt( v->calldests ) : 0UL);
    pairs = (uint *)malloc( (size_t)(2UL * cap_pairs * sizeof(uint)) );
    if( FD_UNLIKELY( !pairs ) ) {
      free( text_copy );
      pthread_mutex_unlock( &e->snap_lock );
      return 0;
    }
    ulong m = 0UL;
    pairs[ m++ ] = FD_SBPF_ENTRYPOINT_HASH;
    pairs[ m++ ] = (uint)v->entry_pc;
    if( v->calldests ) {
      for( ulong pc = fd_sbpf_calldests_const_iter_init( v->calldests );
           !fd_sbpf_calldests_const_iter_done( pc );
           pc = fd_sbpf_calldests_const_iter_next( v->calldests, pc ) ) {
        if( FD_LIKELY( pc < v->text_cnt && (m / 2UL) < cap_pairs ) ) {
          pairs[ m++ ] = fd_pchash( (uint)pc );
          pairs[ m++ ] = (uint)pc;
        }
      }
    }
    pairs_cnt = m / 2UL;
  }

  e->snap_text           = text_copy;
  e->snap_func_pairs     = pairs;
  e->snap_func_pairs_cnt = pairs_cnt;
  pthread_mutex_unlock( &e->snap_lock );
  return 1;
}

static TrjittHostProgram *
trjitt_compile_from_snapshot( fd_vm_trjitt_entry_t * e,
                              uint32_t               cfg_flags ) {
  pthread_mutex_lock( &e->snap_lock );
  if( FD_UNLIKELY( !e->snap_text ) ) {
    pthread_mutex_unlock( &e->snap_lock );
    return NULL;
  }
  /* Copy pointers/metadata while holding snap_lock, or keep copy for call */
  ulong  code_len   = e->text_sz;
  uchar * code_tmp  = (uchar *)malloc( (size_t)code_len );
  if( FD_UNLIKELY( !code_tmp ) ) {
    pthread_mutex_unlock( &e->snap_lock );
    return NULL;
  }
  memcpy( code_tmp, e->snap_text, (size_t)code_len );

  ulong  fp_cnt     = e->snap_func_pairs_cnt;
  uint * fp_tmp     = NULL;
  if( fp_cnt > 0UL ) {
    fp_tmp = (uint *)malloc( (size_t)(2UL * fp_cnt * sizeof(uint)) );
    if( FD_UNLIKELY( !fp_tmp ) ) {
      free( code_tmp );
      pthread_mutex_unlock( &e->snap_lock );
      return NULL;
    }
    memcpy( fp_tmp, e->snap_func_pairs, (size_t)(2UL * fp_cnt * sizeof(uint)) );
  }
  uint sys_keys[ FD_SBPF_SYSCALL_SLOT_CNT ];
  uint sys_cnt = e->snap_syscall_keys_cnt;
  memcpy( sys_keys, e->snap_syscall_keys, (size_t)sys_cnt * sizeof(uint) );
  pthread_mutex_unlock( &e->snap_lock );

  TrjittHostConfig cfg = {
    .text_vaddr              = FD_VM_MEM_MAP_PROGRAM_REGION_START + e->text_off,
    .max_call_depth          = e->max_call_depth,
    .stack_frame_size        = (uint32_t)FD_VM_STACK_FRAME_SZ,
    .enable_stack_frame_gaps = 0U,
    .flags                   = cfg_flags,
    .order                   = NULL,
  };

  TrjittHostProgram * prog = NULL;
  int64_t rc = g_trjitt.fn_compile_reg(
      code_tmp,
      code_len,
      e->entry_pc,
      (uint32_t)e->sbpf_version,
      &cfg,
      sys_cnt ? sys_keys : NULL,
      (uint64_t)sys_cnt,
      fp_cnt ? fp_tmp : NULL,
      (uint64_t)fp_cnt,
      &prog );

  free( fp_tmp );
  free( code_tmp );

  if( FD_UNLIKELY( rc != 0 || !prog ) ) {
    return NULL;
  }
  return prog;
}

/* ============================================================================
 * Background JIT Worker Pool (Heat-Ordered Quick First -> Full Promotion)
 *
 * Strictly non-blocking enqueue on the validator execution path:
 * - pthread_mutex_trylock (or bounded O(1) push); if contended or full under
 *   an adversarial compile-bomb burst, drops the hint immediately (0.00 us stall!).
 * - Background worker threads pin themselves OFF the main validator execution
 *   CPU before initializing Lean's runtime task pool so neither worker threads
 *   nor Lean's internal Task.spawn threads ever preempt the validator core.
 * ============================================================================ */

static void
trjitt_enqueue_bg_nonblocking( fd_vm_trjitt_entry_t * e,
                               ulong                  generation,
                               int                    is_full_promo ) {
  /* Use trylock so an executor thread NEVER waits on a background worker! */
  if( pthread_mutex_trylock( &g_trjitt.q_lock ) != 0 ) {
    uint revert = is_full_promo ? FD_TRJITT_CSTATE_QUICK_READY : FD_TRJITT_CSTATE_UNQUEUED;
    __atomic_store_n( &e->compile_state, revert, __ATOMIC_RELEASE );
    __atomic_fetch_add( &g_trjitt.stat_queue_drops, 1UL, __ATOMIC_RELAXED );
    return;
  }

  if( FD_UNLIKELY( g_trjitt.shutting_down || g_trjitt.q_cnt >= g_trjitt.q_cap ) ) {
    pthread_mutex_unlock( &g_trjitt.q_lock );
    uint revert = is_full_promo ? FD_TRJITT_CSTATE_QUICK_READY : FD_TRJITT_CSTATE_UNQUEUED;
    __atomic_store_n( &e->compile_state, revert, __ATOMIC_RELEASE );
    __atomic_fetch_add( &g_trjitt.stat_queue_drops, 1UL, __ATOMIC_RELAXED );
    return;
  }

  g_trjitt.q_buf[ g_trjitt.q_cnt++ ] = (fd_vm_trjitt_job_t){
    .entry         = e,
    .generation    = generation, /* the one the caller validated, so a recycled entry drops the job */
    .is_full_promo = is_full_promo,
  };
  /* Broadcast so non-fast-lane workers wake when worker 0 skips a Full promo job! */
  pthread_cond_broadcast( &g_trjitt.q_cv );
  pthread_mutex_unlock( &g_trjitt.q_lock );
}

#ifdef __linux__
static int
trjitt_parse_cpulist( char const * spec,
                      cpu_set_t *  out ) {
  CPU_ZERO( out );
  if( !spec || !*spec ) return 0;
  int added = 0;
  char const * p = spec;
  while( *p ) {
    while( *p == ',' || *p == ' ' ) p++;
    if( !*p ) break;
    char * end = NULL;
    long a = strtol( p, &end, 10 );
    if( end == p || a < 0L || a >= CPU_SETSIZE ) return 0;
    long b = a;
    p = end;
    if( *p == '-' ) {
      p++;
      b = strtol( p, &end, 10 );
      if( end == p || b < a || b >= CPU_SETSIZE ) return 0;
      p = end;
    }
    for( long c = a; c <= b; c++ ) {
      CPU_SET( (size_t)c, out );
      added++;
    }
  }
  return added > 0;
}

static void
trjitt_pin_bg_worker_off_exec_cpu( ulong worker_idx ) {
  cpu_set_t desired;
  char const * env_cpus = getenv( "EMBERDANCER_JIT_CPUS" );
  int allowed[ 64 ];
  int found = 0;

  if( env_cpus && *env_cpus && trjitt_parse_cpulist( env_cpus, &desired ) ) {
    for( int c = 0; c < 64 && c < CPU_SETSIZE; c++ ) {
      if( CPU_ISSET( (size_t)c, &desired ) ) allowed[ found++ ] = c;
    }
  } else {
    /* Probe all CPUs allowed in our cgroup cpuset excluding exec_cpu. */
    int exec_cpu = g_trjitt.exec_cpu;
    for( int c = 0; c < 64 && c < CPU_SETSIZE; c++ ) {
      if( c == exec_cpu ) continue;
      cpu_set_t probe;
      CPU_ZERO( &probe );
      CPU_SET( (size_t)c, &probe );
      if( sched_setaffinity( 0, sizeof(probe), &probe ) == 0 ) {
        allowed[ found++ ] = c;
      }
    }
  }

  if( found > 0 ) {
    CPU_ZERO( &desired );
    /* On domain-isolated cpusets (e.g. isolcpus=domain,1-3 where SMP load
       balancing is disabled across small reserved core sets), pinning each
       worker thread round-robin to its own dedicated core prevents all workers
       from piling onto the lowest-numbered core in the mask! */
    if( found <= (int)g_trjitt.num_workers || found <= 4 ) {
      int target_cpu = allowed[ worker_idx % (ulong)found ];
      CPU_SET( (size_t)target_cpu, &desired );
    } else {
      for( int i = 0; i < found; i++ ) CPU_SET( (size_t)allowed[i], &desired );
    }
    (void)sched_setaffinity( 0, sizeof(desired), &desired );
  } else if( g_trjitt.exec_cpu >= 0 && g_trjitt.exec_cpu < CPU_SETSIZE ) {
    CPU_ZERO( &desired );
    CPU_SET( (size_t)g_trjitt.exec_cpu, &desired );
    (void)sched_setaffinity( 0, sizeof(desired), &desired );
  }
}
#endif

static void *
trjitt_bg_worker_main( void * arg ) {
  ulong worker_idx = (ulong)(uintptr_t)arg;

#ifdef __linux__
  trjitt_pin_bg_worker_off_exec_cpu( worker_idx );
#endif

  g_trjitt.fn_lean_init_thread();
  /* Worker 0 warms Lean's runtime & internal Task Manager pool AFTER moving off
     the validator's execution CPU so Lean's worker threads inherit the background
     CPU affinity mask! */
  if( worker_idx == 0UL ) {
    (void)g_trjitt.fn_lean_abi_ver();
  }

  int const quick_only_lane = (worker_idx == 0UL && g_trjitt.num_workers >= 2U);

  for(;;) {
    pthread_mutex_lock( &g_trjitt.q_lock );
    uint pick_idx = UINT_MAX;
    while( !g_trjitt.shutting_down ) {
      /* Select highest-priority eligible job:
         - Worker 0 (when num_workers >= 2) stays reserved as an instant-response
           Tier-1 Quick fast lane so in-flight Tier-2 Full promotions never block
           newly arriving contracts on later slots!
         - Tier-1 Quick jobs always preempt Tier-2 Full promotions.
         - Within a tier, pick highest heat = cum_cu + call_cnt * 8192. */
      int   best_quick = -1;
      ulong best_heat  = 0UL;
      pick_idx         = UINT_MAX;
      for( uint i = 0U; i < g_trjitt.q_cnt; i++ ) {
        int is_q = !g_trjitt.q_buf[i].is_full_promo;
        if( quick_only_lane && !is_q ) continue;
        if( is_q < best_quick ) continue;
        ulong heat = __atomic_load_n( &g_trjitt.q_buf[i].entry->cum_cu,   __ATOMIC_RELAXED ) +
                     __atomic_load_n( &g_trjitt.q_buf[i].entry->call_cnt, __ATOMIC_RELAXED ) * 8192UL;
        if( pick_idx == UINT_MAX || is_q > best_quick || heat > best_heat ) {
          pick_idx   = i;
          best_quick = is_q;
          best_heat  = heat;
        }
      }
      if( pick_idx != UINT_MAX ) break;
      pthread_cond_wait( &g_trjitt.q_cv, &g_trjitt.q_lock );
    }
    if( g_trjitt.shutting_down ) {
      pthread_mutex_unlock( &g_trjitt.q_lock );
      break;
    }

    fd_vm_trjitt_job_t job = g_trjitt.q_buf[ pick_idx ];
    g_trjitt.q_buf[ pick_idx ] = g_trjitt.q_buf[ --g_trjitt.q_cnt ];
    g_trjitt.in_flight++;
    pthread_mutex_unlock( &g_trjitt.q_lock );

    fd_vm_trjitt_entry_t * e = job.entry;
    if( FD_UNLIKELY( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) != job.generation ||
                     __atomic_load_n( &e->slot_state, __ATOMIC_ACQUIRE ) != FD_TRJITT_SLOT_READY ) ) {
      trjitt_reap_retired_rcu();
      pthread_mutex_lock( &g_trjitt.q_lock );
      g_trjitt.in_flight--;
      if( g_trjitt.q_cnt == 0U && g_trjitt.in_flight == 0U ) {
        pthread_cond_broadcast( &g_trjitt.q_idle_cv );
      }
      pthread_mutex_unlock( &g_trjitt.q_lock );
      continue;
    }
    if( !job.is_full_promo ) {
      TrjittHostProgram * quick_prog = trjitt_compile_from_snapshot( e, TRJITT_HOST_FLAG_QUICK );
      if( FD_LIKELY( quick_prog != NULL ) ) {
        if( FD_UNLIKELY( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) != job.generation ||
                         __atomic_load_n( &e->slot_state, __ATOMIC_ACQUIRE ) != FD_TRJITT_SLOT_READY ) ) {
          if( g_trjitt.fn_free ) g_trjitt.fn_free( quick_prog );
        } else {
          ulong clen = g_trjitt.fn_code_len ? g_trjitt.fn_code_len( quick_prog ) : 0UL;
          __atomic_store_n( &e->active_prog, quick_prog, __ATOMIC_RELEASE );
          __atomic_store_n( &e->compile_state, FD_TRJITT_CSTATE_QUICK_READY, __ATOMIC_RELEASE );
          __atomic_fetch_add( &g_trjitt.stat_quick_compiles, 1UL,  __ATOMIC_RELAXED );
          __atomic_fetch_add( &g_trjitt.stat_code_bytes,     clen, __ATOMIC_RELAXED );
        }
      } else {
        if( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) == job.generation ) {
          __atomic_store_n( &e->compile_state, FD_TRJITT_CSTATE_REJECTED, __ATOMIC_RELEASE );
          trjitt_free_entry_snapshot( e );
        }
      }
    } else {
      TrjittHostProgram * full_prog = trjitt_compile_from_snapshot( e, 0U /* FULL */ );
      if( FD_LIKELY( full_prog != NULL ) ) {
        if( FD_UNLIKELY( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) != job.generation ||
                         __atomic_load_n( &e->slot_state, __ATOMIC_ACQUIRE ) != FD_TRJITT_SLOT_READY ) ) {
          if( g_trjitt.fn_free ) g_trjitt.fn_free( full_prog );
        } else {
          TrjittHostProgram * old_prog = __atomic_load_n( &e->active_prog, __ATOMIC_RELAXED );
          ulong old_len = (old_prog && g_trjitt.fn_code_len) ? g_trjitt.fn_code_len( old_prog ) : 0UL;
          ulong new_len = g_trjitt.fn_code_len ? g_trjitt.fn_code_len( full_prog ) : 0UL;

          __atomic_store_n( &e->active_prog, full_prog, __ATOMIC_RELEASE );
          __atomic_store_n( &e->compile_state, FD_TRJITT_CSTATE_FULL_READY, __ATOMIC_RELEASE );
          __atomic_fetch_add( &g_trjitt.stat_full_compiles,    1UL, __ATOMIC_RELAXED );
          __atomic_fetch_add( &g_trjitt.stat_tier2_promotions, 1UL, __ATOMIC_RELAXED );
          if( new_len >= old_len ) {
            __atomic_fetch_add( &g_trjitt.stat_code_bytes, new_len - old_len, __ATOMIC_RELAXED );
          } else {
            __atomic_fetch_sub( &g_trjitt.stat_code_bytes, old_len - new_len, __ATOMIC_RELAXED );
          }

          /* Free snapshot memory immediately, drain quiescent readers, and release Quick W^X map! */
          trjitt_free_entry_snapshot( e );
          if( old_prog ) {
            trjitt_retire_prog_rcu( old_prog );
          }
        }
      } else {
        /* Keep running existing Quick program if Full promotion failed */
        if( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) == job.generation ) {
          __atomic_store_n( &e->compile_state, FD_TRJITT_CSTATE_FULL_READY, __ATOMIC_RELEASE );
          trjitt_free_entry_snapshot( e );
        }
      }
    }
    trjitt_reap_retired_rcu();

    pthread_mutex_lock( &g_trjitt.q_lock );
    g_trjitt.in_flight--;
    if( g_trjitt.q_cnt == 0U && g_trjitt.in_flight == 0U ) {
      pthread_cond_broadcast( &g_trjitt.q_idle_cv );
    }
    pthread_mutex_unlock( &g_trjitt.q_lock );
  }

  g_trjitt.fn_lean_fini_thread();
  return NULL;
}

/* ============================================================================
 * One-Time Initialization & Graceful Teardown
 * ============================================================================ */

static int
trjitt_parse_mode_str( char const * s,
                       int          def_mode ) {
  if( !s || !*s ) return def_mode;
  if( !strcmp( s, "tiered"  ) || !strcmp( s, "auto" ) ) return FD_VM_TRJITT_MODE_TIERED;
  if( !strcmp( s, "quick"   ) )                         return FD_VM_TRJITT_MODE_QUICK;
  if( !strcmp( s, "compact" ) )                         return FD_VM_TRJITT_MODE_COMPACT;
  if( !strcmp( s, "lazy"    ) || !strcmp( s, "on-the-fly" ) ) return FD_VM_TRJITT_MODE_LAZY;
  if( !strcmp( s, "full"    ) )                         return FD_VM_TRJITT_MODE_FULL;
  if( !strcmp( s, "interp"  ) || !strcmp( s, "stock" ) ) return FD_VM_TRJITT_MODE_INTERP;
  return def_mode;
}

static void
trjitt_init_once( void ) {
  pthread_mutex_init( &g_trjitt.evict_lock, NULL );
  pthread_mutex_init( &g_trjitt.retire_lock, NULL );
  pthread_mutex_init( &g_trjitt.tls_pool_lock, NULL );
  pthread_mutex_init( &g_trjitt.sync_compile_lock, NULL );
  pthread_mutex_init( &g_trjitt.q_lock, NULL );
  pthread_cond_init(  &g_trjitt.q_cv, NULL );
  pthread_cond_init(  &g_trjitt.q_idle_cv, NULL );
  for( uint i = 0U; i < FD_TRJITT_TABLE_CAP; i++ ) {
    pthread_mutex_init( &g_trjitt.table[i].snap_lock, NULL );
  }
  if( pthread_key_create( &g_trjitt.tls_key, trjitt_tls_destructor ) == 0 ) {
    g_trjitt.tls_key_ok = 1;
  }

  g_trjitt.exec_cpu = -1;
#ifdef __linux__
  g_trjitt.exec_cpu = sched_getcpu();
#endif

  g_trjitt.scratch_check         = (int)trjitt_env_ulong( "EMBERDANCER_JIT_SCRATCH_CHECK", 0UL, 0UL, 1UL );
  g_trjitt.mem_check             = (int)trjitt_env_ulong( "EMBERDANCER_VERIFY_REGION_MEM", 0UL, 0UL, 1UL );
  char const * layout_log = getenv( "EMBERDANCER_LAYOUT_LOG" );
  if( FD_UNLIKELY( layout_log && *layout_log ) ) {
    g_trjitt.layout_log = fopen( layout_log, "w" );
    if( FD_UNLIKELY( !g_trjitt.layout_log ) ) FD_LOG_ERR(( "EMBERDANCER_LAYOUT_LOG: cannot write %s", layout_log ));
  }
  g_trjitt.max_cpi_depth         = trjitt_env_ulong( "EMBERDANCER_MAX_CPI_DEPTH",  64UL, 9UL, 1024UL );
  g_trjitt.tier2_cu_threshold    = trjitt_env_ulong( "EMBERDANCER_TIER2_CU",       2000000UL, 1UL, ULONG_MAX );
  g_trjitt.tier2_calls_threshold = trjitt_env_ulong( "EMBERDANCER_TIER2_CALLS",    64UL, 1UL, ULONG_MAX );
  g_trjitt.lazy_slot_threshold   = trjitt_env_ulong( "EMBERDANCER_LAZY_SLOTS",     FD_TRJITT_LAZY_SLOTS_DEF, 0UL, ULONG_MAX );
}

/* Loads the JIT library (or finds it linked into the process) and
   resolves its interface.  Only for who asked for native code: a library
   that is not there or does not fit ends the process, which would
   otherwise go on as something else than what was asked for. */
static void
trjitt_load_lib( char const * lib_path ) {
  if( g_trjitt.lib_loaded ) return;

  char const * name   = lib_path && *lib_path ? lib_path : "(linked in)";
  void *       handle = RTLD_DEFAULT;
  if( lib_path && *lib_path ) {
    handle = dlopen( lib_path, RTLD_NOW | RTLD_LOCAL );
    if( FD_UNLIKELY( !handle ) ) FD_LOG_ERR(( "cannot load the trjitt library: dlopen(%s) failed (%s)", lib_path, dlerror() ));
  } else if( FD_UNLIKELY( !dlsym( RTLD_DEFAULT, "trjitt_host_exec" ) ) ) {
    FD_LOG_ERR(( "native code was asked for, and there is no trjitt library" ));
  }

#define LOAD( field, sym ) do {                                                                                                     \
    if( FD_UNLIKELY( !trjitt_load_sym( &g_trjitt.field, sizeof(g_trjitt.field), handle, (sym) ) ) )                                 \
      FD_LOG_ERR(( "this program needs another trjitt library: %s has no %s", name, (sym) ));                                       \
  } while(0)
  LOAD( fn_ctx_size,          "trjitt_host_ctx_size"                );
  LOAD( fn_compile_reg,       "trjitt_host_compile_with_registries" );
  LOAD( fn_exec,              "trjitt_host_exec"                    );
  LOAD( fn_free,              "trjitt_host_free"                    );
  LOAD( fn_code_len,          "trjitt_host_code_len"                );
  (void)trjitt_load_sym( &g_trjitt.fn_live_code_len, sizeof(g_trjitt.fn_live_code_len), handle, "trjitt_host_live_code_len" );
  LOAD( fn_code_ptr,          "trjitt_host_code_ptr"                );
  LOAD( fn_active_preset,     "trjitt_host_active_preset"           );
  LOAD( fn_enable_inline_mem, "trjitt_host_enable_inline_mem"       );
  LOAD( fn_fn_ptr,            "trjitt_host_fn_ptr"                  );
  LOAD( fn_lean_init_thread,  "lean_initialize_thread"              );
  LOAD( fn_lean_fini_thread,  "lean_finalize_thread"                );
  LOAD( fn_lean_abi_ver,      "lean_svm_jit_abi_version"            );
#undef LOAD
  if( FD_UNLIKELY( g_trjitt.fn_ctx_size()!=sizeof(TrjittNativeCtx) ) )
    FD_LOG_ERR(( "this program needs another trjitt library: the context of %s has %lu bytes, here it has %lu", name, (ulong)g_trjitt.fn_ctx_size(), sizeof(TrjittNativeCtx) ));

  g_trjitt.dl_handle = handle;
  __atomic_store_n( &g_trjitt.lib_loaded, 1, __ATOMIC_RELEASE );
}

static void
trjitt_start_workers( uint workers ) {
  if( g_trjitt.num_workers || !workers ) return;
  if( !g_trjitt.q_buf ) {
    uint q_cap = (uint)trjitt_env_ulong( "EMBERDANCER_JIT_QUEUE_CAP", 2048UL, 16UL, 65536UL );
    g_trjitt.q_buf = (fd_vm_trjitt_job_t *)calloc( (size_t)q_cap, sizeof(fd_vm_trjitt_job_t) );
    if( FD_UNLIKELY( !g_trjitt.q_buf ) ) return;
    g_trjitt.q_cap = q_cap;
  }
  uint n_w     = workers > FD_TRJITT_MAX_WORKERS ? FD_TRJITT_MAX_WORKERS : workers;
  uint spawned = 0U;
  for( uint w = 0U; w < n_w; w++ ) {
    if( pthread_create( &g_trjitt.workers[ spawned ], NULL, trjitt_bg_worker_main,
                        (void *)(uintptr_t)spawned ) == 0 ) {
      spawned++;
    }
  }
  g_trjitt.num_workers = spawned;
}

/* Until one of the explicit initializers ran, the mode is INTERP and
   nothing has been loaded or started. */
static inline int
trjitt_mode( void ) {
  return __atomic_load_n( &g_trjitt.mode, __ATOMIC_ACQUIRE );
}

/* Allocates the calling thread's state and its stack and heap buffers
   for every CPI depth, so that running native code later needs no
   system call. */
static void
trjitt_prealloc_thread( ulong jstack_sz ) {
  fd_vm_trjitt_tls_t * tls = trjitt_get_tls();
  if( FD_UNLIKELY( !tls ) ) return;
  ulong depths = fd_ulong_min( 10UL, g_trjitt.max_cpi_depth );
  for( ulong d = 0UL; d < depths; d++ ) {
    (void)trjitt_acquire_scratch( tls, d, FD_VM_STACK_MAX, FD_VM_HEAP_MAX, jstack_sz );
  }
}

__attribute__((destructor))
static void
trjitt_teardown( void ) {
  if( !g_trjitt.lib_loaded ) return;

  if( g_trjitt.num_workers > 0U ) {
    pthread_mutex_lock( &g_trjitt.q_lock );
    g_trjitt.shutting_down = 1;
    pthread_cond_broadcast( &g_trjitt.q_cv );
    pthread_mutex_unlock( &g_trjitt.q_lock );
    for( uint w = 0U; w < g_trjitt.num_workers; w++ ) {
      (void)pthread_join( g_trjitt.workers[w], NULL );
    }
  }

  if( getenv( "EMBERDANCER_VM_REPORT" ) != NULL ) {
    ulong compiles = __atomic_load_n( &g_trjitt.stat_quick_compiles, __ATOMIC_RELAXED ) +
                     __atomic_load_n( &g_trjitt.stat_full_compiles,  __ATOMIC_RELAXED ) +
                     __atomic_load_n( &g_trjitt.stat_lazy_compiles,  __ATOMIC_RELAXED ) +
                     __atomic_load_n( &g_trjitt.stat_other_compiles, __ATOMIC_RELAXED );
    fprintf( stderr,
             "native calls %lu (lazy %lu) interp_tier0 %lu scratch_clean_ticks %lu digest_ticks %lu "
             "compiles %lu (quick %lu full %lu lazy %lu promo %lu drops %lu) bytes %lu\n",
             TRJITT_STAT_SUM( stat_native_calls ),
             TRJITT_STAT_SUM( stat_lazy_calls ),
             TRJITT_STAT_SUM( stat_tier0_interp_calls ),
             TRJITT_STAT_SUM( stat_scratch_clean_ticks ),
             TRJITT_STAT_SUM( stat_digest_ticks ),
             compiles,
             __atomic_load_n( &g_trjitt.stat_quick_compiles,     __ATOMIC_RELAXED ),
             __atomic_load_n( &g_trjitt.stat_full_compiles,      __ATOMIC_RELAXED ),
             __atomic_load_n( &g_trjitt.stat_lazy_compiles,      __ATOMIC_RELAXED ),
             __atomic_load_n( &g_trjitt.stat_tier2_promotions,   __ATOMIC_RELAXED ),
             __atomic_load_n( &g_trjitt.stat_queue_drops,        __ATOMIC_RELAXED ),
             __atomic_load_n( &g_trjitt.stat_code_bytes,         __ATOMIC_RELAXED ) );
  }

  trjitt_reap_retired_rcu();
  for( fd_vm_trjitt_tls_t * t = __atomic_load_n( &g_trjitt.tls_head, __ATOMIC_ACQUIRE );
       t != NULL; t = t->rcu_next ) {
    for( uint i = 0U; i < FD_TRJITT_TLS_LAZY_CAP; i++ ) {
      if( t->lazy_cache[ i ].prog && g_trjitt.fn_free ) {
        g_trjitt.fn_free( t->lazy_cache[ i ].prog );
        t->lazy_cache[ i ].prog  = NULL;
        t->lazy_cache[ i ].valid = 0U;
      }
    }
  }
  for( uint i = 0U; i < FD_TRJITT_TABLE_CAP; i++ ) {
    fd_vm_trjitt_entry_t * e = &g_trjitt.table[i];
    if( e->active_prog && g_trjitt.fn_free ) {
      g_trjitt.fn_free( e->active_prog );
      e->active_prog = NULL;
    }
    trjitt_free_entry_snapshot( e );
  }

  free( g_trjitt.q_buf );
  g_trjitt.q_buf = NULL;
}

/* ============================================================================
 * Lock-Free Program Table Lookup & Insertion
 * ============================================================================ */

static inline ulong
trjitt_mix64( ulong x ) {
  x ^= x >> 30;
  x *= 0xbf58476d1ce4e5b9UL;
  x ^= x >> 27;
  x *= 0x94d049bb133111ebUL;
  return x ^ (x >> 31);
}

/* Full 256-bit SHA-256 identity over 100% of relocated .rodata + .text +
   sBPF v0..v2 calldests bitmap (zero sampled-word holes!).
   When `rec != NULL` (live progcache record), memoizes per-TLS keyed on the
   immutable progcache record revision & arena address + spot canary words. */
static inline void
trjitt_spot_canaries( fd_vm_t const * v,
                      ulong *         out_c0,
                      ulong *         out_c1 ) {
  ulong c0 = v->text_cnt ? v->text[0] : 0UL;
  ulong c1 = v->text_cnt ? (v->text[ v->text_cnt >> 1 ] ^ v->text[ v->text_cnt - 1UL ]) : 0UL;
  if( v->rodata && v->rodata_sz >= 8UL ) {
    ulong r0 = 0UL, r1 = 0UL;
    memcpy( &r0, v->rodata, 8UL );
    memcpy( &r1, v->rodata + (v->rodata_sz - 8UL), 8UL );
    c0 ^= r0;
    c1 ^= r1;
  }
  *out_c0 = c0;
  *out_c1 = c1;
}

static fd_vm_trjitt_digest_memo_t *
trjitt_compute_code_sha256( fd_vm_t const *                 v,
                            struct fd_progcache_rec const * rec,
                            fd_vm_trjitt_tls_t *            tls,
                            uint                            max_call_depth,
                            uchar                           out_sha256[ static 32 ],
                            fd_vm_trjitt_entry_t **         out_fast_entry,
                            ulong *                         out_fast_gen ) {
  *out_fast_entry = NULL;
  *out_fast_gen   = 0UL;
  ulong can0 = 0UL, can1 = 0UL;
  trjitt_spot_canaries( v, &can0, &can1 );
  uchar const chk_align = (uchar)!v->is_deprecated;
  uchar const chk_size  = (uchar)!v->is_deprecated;

  fd_vm_trjitt_digest_memo_t * memo = NULL;
  if( FD_LIKELY( rec != NULL && tls != NULL ) ) {
    ulong mh  = trjitt_mix64( (ulong)(uintptr_t)rec ^ rec->data_gaddr ^ rec->deploy_slot );
    uint  set = (uint)mh & FD_TRJITT_DIGEST_MEMO_MASK;
    for( uint w = 0U; w < FD_TRJITT_DIGEST_MEMO_WAYS; w++ ) {
      fd_vm_trjitt_digest_memo_t * m = &tls->digest_memo[ set ][ w ];
      if( m->rec          == rec             &&
          m->xid          == rec->pair.xid   &&
          m->deploy_slot  == rec->deploy_slot &&
          m->feature_slot == rec->feature_slot &&
          m->data_gaddr   == rec->data_gaddr &&
          m->rodata_ptr   == v->rodata       &&
          m->rodata_sz    == v->rodata_sz    &&
          m->text_ptr     == v->text         &&
          m->text_sz      == v->text_sz      &&
          m->canary0      == can0            &&
          m->canary1      == can1            &&
          fd_pubkey_eq( &m->prog, &rec->pair.prog ) ) {
        memcpy( out_sha256, m->sha256, 32UL );
        fd_vm_trjitt_entry_t * ce = m->cached_entry;
        if( FD_LIKELY( ce != NULL &&
                       m->text_off       == v->text_off     &&
                       m->entry_pc       == v->entry_pc     &&
                       m->sbpf_version   == v->sbpf_version &&
                       m->syscall_set    == v->syscall_set  &&
                       m->max_call_depth == max_call_depth  &&
                       m->check_align    == chk_align       &&
                       m->check_size     == chk_size        &&
                       __atomic_load_n( &ce->slot_state, __ATOMIC_ACQUIRE ) == FD_TRJITT_SLOT_READY &&
                       __atomic_load_n( &ce->generation, __ATOMIC_ACQUIRE ) == m->cached_gen ) ) {
          if( FD_UNLIKELY( !__atomic_load_n( &ce->clock_ref, __ATOMIC_RELAXED ) ) ) {
            __atomic_store_n( &ce->clock_ref, 1U, __ATOMIC_RELAXED );
          }
          *out_fast_entry = ce;
          *out_fast_gen   = m->cached_gen;
        }
        return m;
      }
    }
    uint victim = tls->memo_hand[ set ] & (FD_TRJITT_DIGEST_MEMO_WAYS - 1U);
    tls->memo_hand[ set ] = (uchar)((victim + 1U) & (FD_TRJITT_DIGEST_MEMO_WAYS - 1U));
    memo = &tls->digest_memo[ set ][ victim ];
  }

  long digest_t0 = fd_tickcount();
  fd_sha256_t sha[1];
  fd_sha256_init( sha );
  if( v->rodata && v->rodata_sz ) {
    fd_sha256_append( sha, v->rodata, v->rodata_sz );
  }
  /* Also hash v->text whenever v->text lies outside [v->rodata, v->rodata + v->rodata_sz) */
  int text_in_rodata = (v->rodata != NULL && v->text != NULL &&
                        (uchar const *)v->text >= v->rodata &&
                        (uchar const *)v->text + v->text_sz <= v->rodata + v->rodata_sz);
  if( !text_in_rodata && v->text && v->text_sz ) {
    fd_sha256_append( sha, v->text, v->text_sz );
  }
  if( v->sbpf_version < 3UL && v->calldests ) {
    for( ulong pc = fd_sbpf_calldests_const_iter_init( v->calldests );
         !fd_sbpf_calldests_const_iter_done( pc );
         pc = fd_sbpf_calldests_const_iter_next( v->calldests, pc ) ) {
      fd_sha256_append( sha, &pc, sizeof(pc) );
    }
  }
  fd_sha256_fini( sha, out_sha256 );
  if( FD_LIKELY( tls ) ) tls->stat_digest_ticks += (ulong)(fd_tickcount() - digest_t0);

  if( memo != NULL ) {
    memo->rec            = rec;
    memo->xid            = rec->pair.xid;
    memo->prog           = rec->pair.prog;
    memo->deploy_slot    = rec->deploy_slot;
    memo->feature_slot   = rec->feature_slot;
    memo->data_gaddr     = rec->data_gaddr;
    memo->rodata_ptr     = v->rodata;
    memo->rodata_sz      = v->rodata_sz;
    memo->text_ptr       = v->text;
    memo->text_sz        = v->text_sz;
    memo->text_off       = v->text_off;
    memo->entry_pc       = v->entry_pc;
    memo->sbpf_version   = v->sbpf_version;
    memo->syscall_set    = v->syscall_set;
    memo->max_call_depth = max_call_depth;
    memo->check_align    = chk_align;
    memo->check_size     = chk_size;
    memo->canary0        = can0;
    memo->canary1        = can1;
    memo->cached_entry   = NULL;
    memo->cached_gen     = 0UL;
    memcpy( memo->sha256, out_sha256, 32UL );
  }
  return memo;
}

static inline ulong
trjitt_hash_key( fd_pubkey_t const * prog,
                 uchar const         code_sha256[ static 32 ],
                 ulong               deploy_slot,
                 ulong               feature_slot,
                 ulong               rodata_sz,
                 ulong               text_sz,
                 ulong               text_off,
                 ulong               entry_pc,
                 ulong               sbpf_version,
                 uint                syscall_set,
                 uint                max_call_depth,
                 uchar               check_align,
                 uchar               check_size ) {
  ulong w0, w1, c0, c1, c2, c3;
  memcpy( &w0, prog->uc    +  0UL, 8UL );
  memcpy( &w1, prog->uc    + 16UL, 8UL );
  memcpy( &c0, code_sha256 +  0UL, 8UL );
  memcpy( &c1, code_sha256 +  8UL, 8UL );
  memcpy( &c2, code_sha256 + 16UL, 8UL );
  memcpy( &c3, code_sha256 + 24UL, 8UL );
  ulong h = trjitt_mix64( w0 ^ c0 ) ^ trjitt_mix64( w1 ^ c1 ) ^
            trjitt_mix64( c2 ^ deploy_slot ) ^ trjitt_mix64( c3 ^ feature_slot );
  h ^= trjitt_mix64( rodata_sz ^ (text_sz << 11) ^ (text_off << 23) ^ (entry_pc << 35) );
  h ^= trjitt_mix64( sbpf_version ^ ((ulong)syscall_set << 8) ^
                     ((ulong)max_call_depth << 24) ^ ((ulong)check_align << 40) ^ ((ulong)check_size << 41) );
  return h;
}

/* Initializes an entry the caller holds in CLAIMING and publishes it.
   Returns the entry's generation for this identity.  Nobody else can
   change the generation while the caller holds the claim. */
static inline ulong
trjitt_init_claimed_entry( fd_vm_trjitt_entry_t * e,
                           fd_pubkey_t const *    prog,
                           uchar const            code_sha256[ static 32 ],
                           ulong                  deploy_slot,
                           ulong                  feature_slot,
                           fd_vm_t const *        v,
                           uint                   max_call_depth ) {
  ulong const gen = __atomic_add_fetch( &e->generation, 1UL, __ATOMIC_ACQ_REL );
  e->prog           = *prog;
  memcpy( e->code_sha256, code_sha256, 32UL );
  e->deploy_slot    = deploy_slot;
  e->feature_slot   = feature_slot;
  e->rodata_sz      = v->rodata_sz;
  e->text_sz        = v->text_sz;
  e->text_off       = v->text_off;
  e->entry_pc       = v->entry_pc;
  e->sbpf_version   = v->sbpf_version;
  e->syscall_set    = v->syscall_set;
  e->max_call_depth = max_call_depth;
  e->check_align    = (uchar)!v->is_deprecated;
  e->check_size     = (uchar)!v->is_deprecated;
  e->clock_ref      = 1U;
  e->active_prog    = NULL;
  e->cum_cu         = 0UL;
  e->call_cnt       = 0UL;
  __atomic_store_n( &e->compile_state, FD_TRJITT_CSTATE_UNQUEUED, __ATOMIC_RELEASE );
  __atomic_store_n( &e->slot_state,    FD_TRJITT_SLOT_READY,      __ATOMIC_RELEASE );
  return gen;
}

/* Second-chance Clock eviction when all 8,192 slots are occupied:
   evicts a cold terminal entry, pushes its native mapping onto the
   RCU-deferred retirement list (0.00 us reader/eviction stall!), and
   leaves a TOMBSTONE slot ready for immediate probe-chain reuse. */
static int
trjitt_table_evict_one_clock( void ) {
  pthread_mutex_lock( &g_trjitt.evict_lock );
  /* Two sweeps max: first sweep clears clock_ref bits, second sweep evicts */
  uint const max_steps = 2U * FD_TRJITT_TABLE_CAP;
  for( uint step = 0U; step < max_steps; step++ ) {
    uint idx = g_trjitt.clock_hand & FD_TRJITT_TABLE_MASK;
    g_trjitt.clock_hand = (idx + 1U) & FD_TRJITT_TABLE_MASK;
    fd_vm_trjitt_entry_t * e = &g_trjitt.table[ idx ];

    uint st = __atomic_load_n( &e->slot_state, __ATOMIC_ACQUIRE );
    if( st == FD_TRJITT_SLOT_EMPTY || st == FD_TRJITT_SLOT_TOMBSTONE ) {
      pthread_mutex_unlock( &g_trjitt.evict_lock );
      return 1;
    }
    if( st != FD_TRJITT_SLOT_READY ) continue;

    /* Never evict an entry currently queued/compiling on a background worker */
    uint cst = __atomic_load_n( &e->compile_state, __ATOMIC_ACQUIRE );
    if( cst == FD_TRJITT_CSTATE_QUEUED_QUICK || cst == FD_TRJITT_CSTATE_QUEUED_FULL ) {
      continue;
    }

    if( __atomic_load_n( &e->clock_ref, __ATOMIC_RELAXED ) != 0U ) {
      __atomic_store_n( &e->clock_ref, 0U, __ATOMIC_RELAXED );
      continue;
    }

    uint expected = FD_TRJITT_SLOT_READY;
    if( __atomic_compare_exchange_n( &e->slot_state, &expected, FD_TRJITT_SLOT_CLAIMING, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE ) ) {
      __atomic_fetch_add( &e->generation, 1UL, __ATOMIC_ACQ_REL );
      TrjittHostProgram * old_prog = __atomic_exchange_n( &e->active_prog, NULL, __ATOMIC_ACQ_REL );
      trjitt_free_entry_snapshot( e );
      if( old_prog ) {
        ulong old_len = g_trjitt.fn_code_len ? g_trjitt.fn_code_len( old_prog ) : 0UL;
        if( old_len ) __atomic_fetch_sub( &g_trjitt.stat_code_bytes, old_len, __ATOMIC_RELAXED );
        trjitt_retire_prog_rcu( old_prog );
      }
      __atomic_store_n( &e->compile_state, FD_TRJITT_CSTATE_UNQUEUED,  __ATOMIC_RELEASE );
      __atomic_store_n( &e->slot_state,    FD_TRJITT_SLOT_TOMBSTONE, __ATOMIC_RELEASE );
      __atomic_fetch_add( &g_trjitt.stat_evictions, 1UL, __ATOMIC_RELAXED );
      pthread_mutex_unlock( &g_trjitt.evict_lock );
      return 1;
    }
  }
  pthread_mutex_unlock( &g_trjitt.evict_lock );
  return 0;
}

static inline void
trjitt_bind_memo_entry( fd_vm_trjitt_digest_memo_t * memo,
                        fd_vm_trjitt_entry_t *       e,
                        ulong                        gen,
                        fd_vm_t const *              v,
                        uint                         max_call_depth,
                        uchar                        chk_align,
                        uchar                        chk_size ) {
  if( memo != NULL && e != NULL ) {
    memo->text_off       = v->text_off;
    memo->entry_pc       = v->entry_pc;
    memo->sbpf_version   = v->sbpf_version;
    memo->syscall_set    = v->syscall_set;
    memo->max_call_depth = max_call_depth;
    memo->check_align    = chk_align;
    memo->check_size     = chk_size;
    memo->cached_gen     = gen; /* never a fresh read: the entry may already belong to another program */
    memo->cached_entry   = e;
  }
}

static fd_vm_trjitt_entry_t *
trjitt_table_find_or_insert( fd_pubkey_t const *             prog,
                             struct fd_progcache_rec const * rec,
                             fd_vm_trjitt_tls_t *            tls,
                             ulong                           deploy_slot,
                             ulong                           feature_slot,
                             fd_vm_t const *                 v,
                             uint                            max_call_depth,
                             ulong *                         out_gen ) {
  /* *out_gen is the generation under which the returned entry was seen
     to hold this program's identity.  The entry can be evicted and
     claimed for another program at any moment after that, which bumps
     the generation, so every later use of the entry that matters
     (loading active_prog, queueing a compile) re-checks it. */
  uchar code_sha256[ 32 ];
  fd_vm_trjitt_entry_t * fast_entry = NULL;
  fd_vm_trjitt_digest_memo_t * memo =
      trjitt_compute_code_sha256( v, rec, tls, max_call_depth, code_sha256, &fast_entry, out_gen );
  if( FD_LIKELY( fast_entry != NULL ) ) return fast_entry;

  uchar const chk_align = (uchar)!v->is_deprecated;
  uchar const chk_size  = (uchar)!v->is_deprecated;

  ulong h = trjitt_hash_key( prog, code_sha256, deploy_slot, feature_slot,
                             v->rodata_sz, v->text_sz, v->text_off, v->entry_pc,
                             v->sbpf_version, v->syscall_set, max_call_depth,
                             chk_align, chk_size );

  for( uint attempt = 0U; attempt < 2U; attempt++ ) {
    uint idx        = (uint)h & FD_TRJITT_TABLE_MASK;
    uint first_tomb = UINT_MAX;

    for( uint probe = 0U; probe < FD_TRJITT_TABLE_CAP; probe++ ) {
      fd_vm_trjitt_entry_t * e = &g_trjitt.table[ idx ];
      ulong gen = __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE );
      uint  st  = __atomic_load_n( &e->slot_state, __ATOMIC_ACQUIRE );

      if( FD_LIKELY( st == FD_TRJITT_SLOT_READY ) ) {
        if( e->deploy_slot    == deploy_slot    &&
            e->feature_slot   == feature_slot   &&
            e->rodata_sz      == v->rodata_sz   &&
            e->text_sz        == v->text_sz     &&
            e->text_off       == v->text_off    &&
            e->entry_pc       == v->entry_pc    &&
            e->sbpf_version   == v->sbpf_version &&
            e->syscall_set    == v->syscall_set &&
            e->max_call_depth == max_call_depth &&
            e->check_align    == chk_align      &&
            e->check_size     == chk_size       &&
            fd_pubkey_eq( &e->prog, prog )      &&
            !memcmp( e->code_sha256, code_sha256, 32UL ) ) {
          /* The identity fields were read without a lock.  They are this
             program's only if the entry was not recycled meanwhile. */
          if( FD_UNLIKELY( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) != gen ) ) {
            if( probe > 0U ) probe--;
            continue; /* look at the same slot again */
          }
          if( FD_UNLIKELY( !__atomic_load_n( &e->clock_ref, __ATOMIC_RELAXED ) ) ) {
            __atomic_store_n( &e->clock_ref, 1U, __ATOMIC_RELAXED );
          }
          trjitt_bind_memo_entry( memo, e, gen, v, max_call_depth, chk_align, chk_size );
          *out_gen = gen;
          return e;
        }
        idx = (idx + 1U) & FD_TRJITT_TABLE_MASK;
        continue;
      }

      if( st == FD_TRJITT_SLOT_TOMBSTONE ) {
        if( first_tomb == UINT_MAX ) first_tomb = idx;
        idx = (idx + 1U) & FD_TRJITT_TABLE_MASK;
        continue;
      }

      if( st == FD_TRJITT_SLOT_EMPTY ) {
        if( first_tomb != UINT_MAX ) {
          fd_vm_trjitt_entry_t * te = &g_trjitt.table[ first_tomb ];
          uint exp_t = FD_TRJITT_SLOT_TOMBSTONE;
          if( __atomic_compare_exchange_n( &te->slot_state, &exp_t, FD_TRJITT_SLOT_CLAIMING, 0,
                                           __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE ) ) {
            *out_gen = trjitt_init_claimed_entry( te, prog, code_sha256, deploy_slot, feature_slot, v, max_call_depth );
            trjitt_bind_memo_entry( memo, te, *out_gen, v, max_call_depth, chk_align, chk_size );
            return te;
          }
          first_tomb = UINT_MAX;
        }
        uint expected = FD_TRJITT_SLOT_EMPTY;
        if( __atomic_compare_exchange_n( &e->slot_state, &expected, FD_TRJITT_SLOT_CLAIMING, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE ) ) {
          *out_gen = trjitt_init_claimed_entry( e, prog, code_sha256, deploy_slot, feature_slot, v, max_call_depth );
          trjitt_bind_memo_entry( memo, e, *out_gen, v, max_call_depth, chk_align, chk_size );
          return e;
        }
        continue; /* Lost CAS race on this slot: re-check the same idx! */
      }

      /* st == FD_TRJITT_SLOT_CLAIMING: brief ~10 ns spin until publisher finishes */
      while( __atomic_load_n( &e->slot_state, __ATOMIC_ACQUIRE ) == FD_TRJITT_SLOT_CLAIMING ) {
#if defined(__x86_64__)
        __builtin_ia32_pause();
#endif
      }
      /* Re-evaluate same slot (do not advance idx/probe mismatch — decrement probe) */
      if( probe > 0U ) probe--;
    }

    if( first_tomb != UINT_MAX ) {
      fd_vm_trjitt_entry_t * te = &g_trjitt.table[ first_tomb ];
      uint exp_t = FD_TRJITT_SLOT_TOMBSTONE;
      if( __atomic_compare_exchange_n( &te->slot_state, &exp_t, FD_TRJITT_SLOT_CLAIMING, 0,
                                       __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE ) ) {
        *out_gen = trjitt_init_claimed_entry( te, prog, code_sha256, deploy_slot, feature_slot, v, max_call_depth );
        trjitt_bind_memo_entry( memo, te, *out_gen, v, max_call_depth, chk_align, chk_size );
        return te;
      }
    }

    /* All 8,192 slots are occupied: evict a cold entry via Clock and retry once! */
    if( attempt == 0U && !trjitt_table_evict_one_clock() ) break;
  }

  return NULL; /* Only reachable if all 8,192 slots are actively compiling simultaneously */
}

/* Content hash key used only when fd_vm_exec_notrace(vm) is called directly
   without a progcache record (e.g., standalone unit tests). */
static void
trjitt_synthetic_key( fd_vm_t const * v,
                      fd_pubkey_t *   out_pk ) {
  ulong h0 = 0x9e3779b97f4a7c15UL ^ v->text_sz;
  ulong h1 = 0x517cc1b727220a95UL ^ (v->entry_pc * 0x9e3779b97f4a7c15UL);
  ulong h2 = 0xc2b2ae3d27d4eb4fUL ^ v->sbpf_version ^ ((ulong)v->syscall_set << 16);
  ulong h3 = 0x165667b19e3779f9UL ^ v->text_off;

  ulong n = v->text_cnt;
  for( ulong i = 0UL; i < n; i++ ) {
    ulong w = v->text[i];
    h0 = trjitt_mix64( h0 ^ w );
    h1 = h1 * 0x9e3779b185ebca87UL + w;
  }
  if( v->sbpf_version < 3UL && v->calldests ) {
    for( ulong pc = fd_sbpf_calldests_const_iter_init( v->calldests );
         !fd_sbpf_calldests_const_iter_done( pc );
         pc = fd_sbpf_calldests_const_iter_next( v->calldests, pc ) ) {
      h2 = trjitt_mix64( h2 ^ pc );
      h3 ^= pc * 0x94d049bb133111ebUL;
    }
  }
  h1 = trjitt_mix64( h1 );
  h3 = trjitt_mix64( h3 );
  memcpy( out_pk->uc +  0UL, &h0, 8UL );
  memcpy( out_pk->uc +  8UL, &h1, 8UL );
  memcpy( out_pk->uc + 16UL, &h2, 8UL );
  memcpy( out_pk->uc + 24UL, &h3, 8UL );
}

/* ============================================================================
 * Region Refresh, O(1) COW Update & Fast Syscall Callback
 *
 * Notice `ctx` is placed at offset 0 of `fd_vm_trjitt_inv_t` so `ctx.user_data`
 * remains completely free for `trjitt_host_enable_inline_mem(&inv.ctx)`!
 * ============================================================================ */

#define FD_TRJITT_INLINE_REGIONS_MAX (1024U)

/* Region table entries ahead of the input regions: stack and heap */
#define FD_TRJITT_REGION_LEAD (2U)

/* Entries of the table that has large accounts in pieces */
#define FD_TRJITT_SPLIT_MAX (256U)

/* Whether accounts may be in pieces, which overlap (trjitt_split_region).
   Native code must serve a store by the last entry that starts at or
   below its address: trjitt_probe_overlap refuses a library that does
   not.  With 0, the first store opens all of an account. */
#ifndef FD_TRJITT_SPLIT
#define FD_TRJITT_SPLIT 1
#endif

struct fd_vm_trjitt_inv {
  TrjittNativeCtx   ctx; /* MUST stay at offset 0! */
  void *            host_sp; /* stack of the caller of native code, for its callbacks */
  fd_vm_t *         vm;
  TrjittHostProgram const * prog;   /* what trjitt_exec_prog runs, and */
  int64_t                   prog_rc; /* what came of it */
  ulong             syscall_cu_spent;
  uint              cow_cnt;
  uint              region0_in_ext;
  uint              la48_ok;
  uint              bounded;  /* stores to stack and heap are tracked: see trjitt_exec_native_prog */
  uint              lazy_read; /* 1 iff region[1] account.data uses TRJITT_EXT_REGION_LAZY_READ */
  uint              mem_direct;    /* memory syscalls may be answered from the region table: see trjitt_mem_syscall */
  uint              mem_hint[ 3 ]; /* input region each operand of the last memory syscall was in */
  uint              has_split;     /* an account may be in pieces: see trjitt_publish_regions */
  uint              hole_cnt;      /* number of hidden lamport balance holes (see fd_exec_payer.h) */
  uint              hole_region[ FD_EXEC_PAYER_ROOM_MAX ];
  uint              hole_slot  [ FD_EXEC_PAYER_ROOM_MAX ];
  ulong             hole_vaddr [ FD_EXEC_PAYER_ROOM_MAX ];
  TrjittExtRegion * regions;  /* regions[i] describes input region i; FD_TRJITT_REGION_LEAD entries precede it */
  TrjittExtRegion   inline_regions[ FD_TRJITT_REGION_LEAD + FD_TRJITT_INLINE_REGIONS_MAX ];
  TrjittExtRegion   split[ FD_TRJITT_SPLIT_MAX ];
};
typedef struct fd_vm_trjitt_inv fd_vm_trjitt_inv_t;

/* In halt_pc when native code starts: it may answer the four memory
   syscalls itself, without this file (TRJITT_HOST_ANSWER_MEM in
   trjitt_host.h).  A library without that ignores it.  What these
   calls cost then counts as instructions in fd_vm_t::ic. */
#define FD_TRJITT_ANSWER_MEM (ULONG_MAX-1UL)

FD_STATIC_ASSERT( offsetof(fd_vm_trjitt_inv_t, ctx)==0UL, inv_ctx_at_offset_0 );

#if defined(__x86_64__)
#define FD_TRJITT_HOST_SP_OFF (0x918)
FD_STATIC_ASSERT( offsetof(fd_vm_trjitt_inv_t, host_sp)==FD_TRJITT_HOST_SP_OFF, inv_host_sp );

/* trjitt_call_on_stack( fn, ctx, top ) calls fn( ctx ) with the stack
   pointer at top (16-byte aligned), leaving its own in ctx's host_sp.
   trjitt_callback_on_host_stack is what native code calls back into: it
   goes to trjitt_syscall_callback on the stack host_sp points to, so
   that nothing but native code ever writes the native stack. */
void
trjitt_call_on_stack( trjitt_fn_t       fn,
                      TrjittNativeCtx * ctx,
                      void *            top );

int64_t
trjitt_callback_on_host_stack( TrjittNativeCtx * ctx );

__asm__(
  ".text\n"
  ".p2align 4\n"
  ".local trjitt_call_on_stack\n"
  ".type trjitt_call_on_stack,@function\n"
  "trjitt_call_on_stack:\n"
  ".cfi_startproc\n"
  "  push %rbp\n"
  "  .cfi_adjust_cfa_offset 8\n"
  "  .cfi_offset %rbp,-16\n"
  "  mov  %rsp, %rbp\n"
  "  .cfi_def_cfa_register %rbp\n"
  "  mov  %rsp, " FD_EXPAND_THEN_STRINGIFY( FD_TRJITT_HOST_SP_OFF ) "(%rsi)\n"
  "  mov  %rdx, %rsp\n"
  "  mov  %rdi, %rax\n"
  "  mov  %rsi, %rdi\n"
  "  call *%rax\n"
  "  mov  %rbp, %rsp\n"
  "  pop  %rbp\n"
  "  .cfi_def_cfa %rsp,8\n"
  "  ret\n"
  ".cfi_endproc\n"
  ".size trjitt_call_on_stack,.-trjitt_call_on_stack\n"
  ".p2align 4\n"
  ".local trjitt_callback_on_host_stack\n"
  ".type trjitt_callback_on_host_stack,@function\n"
  "trjitt_callback_on_host_stack:\n"
  ".cfi_startproc\n"
  "  push %rbp\n"
  "  .cfi_adjust_cfa_offset 8\n"
  "  .cfi_offset %rbp,-16\n"
  "  mov  %rsp, %rbp\n"
  "  .cfi_def_cfa_register %rbp\n"
  "  mov  " FD_EXPAND_THEN_STRINGIFY( FD_TRJITT_HOST_SP_OFF ) "(%rdi), %rsp\n"
  "  call trjitt_syscall_callback\n"
  "  mov  %rbp, %rsp\n"
  "  pop  %rbp\n"
  "  .cfi_def_cfa %rsp,8\n"
  "  ret\n"
  ".cfi_endproc\n"
  ".size trjitt_callback_on_host_stack,.-trjitt_callback_on_host_stack\n"
);

/* Index of the first byte of buf[ [lo,hi) ] that is not zero, or hi */
static ulong
trjitt_find_nonzero( uchar const * buf,
                     ulong         lo,
                     ulong         hi ) {
  while( hi-lo >= 512UL ) {
    ulong any = 0UL;
    for( ulong k = 0UL; k < 512UL; k += 8UL ) any |= FD_LOAD( ulong, buf + lo + k );
    if( FD_UNLIKELY( any ) ) break;
    lo += 512UL;
  }
  while( lo < hi && !buf[ lo ] ) lo++;
  return lo;
}

/* Runs a program that has no entry point through the library, to be
   called on a stack of FD_TRJITT_JSTACK_LIB_SZ bytes */
static void
trjitt_exec_prog( TrjittNativeCtx * ctx ) {
  fd_vm_trjitt_inv_t * inv = (fd_vm_trjitt_inv_t *)ctx;
  inv->prog_rc = g_trjitt.fn_exec( inv->prog, ctx );
}

/* Bytes written below top, the upper end of a native stack (aligned to
   64 bytes).  Zeroes them again.  Looks no further down than the first
   gap bytes that are zero, a multiple of 256; with the whole window as
   gap, it finds the lowest byte whatever wrote it.  ULONG_MAX if they
   may reach past the window. */
static ulong
trjitt_jstack_used( uchar * top,
                    ulong   gap ) {
  ulong line = 0UL; /* from the lowest chunk that is not zero up to top */
  for( ulong at = 256UL; at <= FD_TRJITT_JSTACK_WINDOW && at - line <= gap; at += 256UL ) {
    ulong const * w   = (ulong const *)( top - at );
    ulong         any = 0UL;
    for( ulong k = 0UL; k < 32UL; k++ ) any |= w[ k ];
    if( any ) line = at;
  }
  if( FD_UNLIKELY( !line ) ) return 0UL;
  ulong const * p = (ulong const *)( top - line );
  while( !*p ) p++;
  ulong used = (ulong)( top - (uchar const *)p );
  memset( top - line, 0, line );
  return line == FD_TRJITT_JSTACK_WINDOW ? ULONG_MAX : used;
}
#endif

static inline int
trjitt_ptr_below_la48( void const * ptr,
                       ulong        len ) {
  if( len == 0UL ) return 1;
  if( FD_UNLIKELY( !ptr ) ) return 0;
  ulong addr = (ulong)ptr;
  ulong end  = addr + len;
  return (end >= addr) && (end <= FD_TRJITT_LA48_LIMIT);
}

static inline TrjittExtRegion
trjitt_make_ext_region( fd_vm_t const *              v,
                        fd_vm_input_region_t const * r,
                        uint                         idx,
                        uint                         lazy_read,
                        uint *                       inout_cow_cnt,
                        uint *                       inout_la48_ok ) {
  uint flags = r->is_writable ? TRJITT_EXT_REGION_WRITABLE : 0U;
  if( flags && r->address_space_reserved > (ulong)r->region_sz ) {
    flags |= TRJITT_EXT_REGION_GROWABLE;
  }
  if( flags && v->acc_region_metas && r->acc_region_meta_idx != ULONG_MAX ) {
    if( fd_vm_acc_store_traps( &v->acc_region_metas[ r->acc_region_meta_idx ] ) ) {
      flags = TRJITT_EXT_REGION_COW;
      (*inout_cow_cnt)++;
    }
  }
  /* Arm TRJITT_EXT_REGION_LAZY_READ exclusively on region[1]
     (account.data, acc_region_meta_idx != ULONG_MAX), never on
     region[0] header, so entrypoint::deserialize pays 0 traps.
     Per the trjitt LAZY_READ contract, len starts at 0 so the first
     load traps with TRJITT_FAULT_LOAD_AV; if the region is writable,
     keep COW armed so a store before any load also traps cleanly. */
  uint64_t reg_len = (uint64_t)r->region_sz;
  if( FD_UNLIKELY( lazy_read && r->region_sz > 0U && v->acc_region_metas && r->acc_region_meta_idx != ULONG_MAX ) ) {
    fd_acc_t const * acc = v->acc_region_metas[ r->acc_region_meta_idx ].acc;
    if( fd_exec_payer_data_is_lazy( fd_exec_payer_tls, acc ) ) {
      if( flags & TRJITT_EXT_REGION_WRITABLE ) {
        if( !( flags & TRJITT_EXT_REGION_COW ) ) (*inout_cow_cnt)++;
        flags = ( flags & ~TRJITT_EXT_REGION_WRITABLE ) | TRJITT_EXT_REGION_COW;
      }
      flags  |= TRJITT_EXT_REGION_LAZY_READ;
      reg_len = 0UL;
    }
  }
  if( FD_UNLIKELY( !trjitt_ptr_below_la48( (void const *)r->haddr, (ulong)r->region_sz ) ) ) {
    *inout_la48_ok = 0U;
  }
  return (TrjittExtRegion){
    .vm_addr      = FD_VM_MEM_MAP_INPUT_REGION_START + r->vaddr_offset,
    .len          = reg_len,
    .host_ptr     = (uint8_t *)r->haddr,
    .flags        = flags,
    .region_index = idx,
  };
}

/* The account of input region j if the chunks written in it are tracked
   (fd_accdb_acc_own_range) and it may be stored to, else NULL */
static inline fd_acc_t *
trjitt_tracked_acc( fd_vm_t const * v,
                    uint            j ) {
  fd_vm_input_region_t const * r = &v->input_mem_regions[ j ];
  if( !r->is_writable || !v->acc_region_metas || r->acc_region_meta_idx == ULONG_MAX ) return NULL;
  fd_vm_acc_region_meta_t const * meta = &v->acc_region_metas[ r->acc_region_meta_idx ];
  if( FD_LIKELY( !meta->acc || !meta->acc->_dirty_shift ) ) return NULL;
  return meta->touched && *meta->touched && meta->acc->_lazy != FD_ACCDB_LAZY_UNOWN ? meta->acc : NULL;
}

/* A load or store native code makes at once has at most 8 bytes */
#define FD_TRJITT_ACCESS_OVER (7UL)

/* Writes the entries of input region j, whose account is acc, to out,
   which has room for max.  Returns how many, or 0 if there are more.

   inv->regions has a tracked account in one entry that sends every store
   to the host.  Here each run of chunks that are marked already gets an
   entry that can be stored to directly, so that only the first store to
   a chunk goes to the host.  Native code uses the last entry that starts
   at or below an address, and needs all of the access to be inside it.
   There is no callback for a load that is not, so no load may cross the
   end of its entry:

     - Entries that cannot be stored to go on to the end of the account,
       over what follows.  All entries map an address to the same place.

     - The last bytes of a run, where an access may cross its end, are in
       an entry that cannot be stored to.  A store there marks the next
       chunk too (trjitt_callback_general), which moves the end. */
static uint
trjitt_split_region( fd_vm_trjitt_inv_t const * inv,
                     uint                       j,
                     fd_acc_t const *           acc,
                     TrjittExtRegion *          out,
                     uint                       max ) {
  fd_vm_input_region_t const * in  = &inv->vm->input_mem_regions[ j ];
  TrjittExtRegion const *      r   = &inv->regions[ j ];
  ulong const                  len = r->len;
  if( FD_UNLIKELY( !len && ( r->flags & TRJITT_EXT_REGION_LAZY_READ ) ) ) {
    if( FD_UNLIKELY( !max ) ) return 0U;
    out[ 0 ] = *r;
    return 1U;
  }
  uint const                   lz  = r->flags & TRJITT_EXT_REGION_LAZY_READ;
  uint const                   wr  = lz | TRJITT_EXT_REGION_WRITABLE | ( in->address_space_reserved > len ? TRJITT_EXT_REGION_GROWABLE : 0U );
  uint                         n   = 0U;
# define PUT( at, end, fl ) do {                                                                                                    \
    if( FD_UNLIKELY( n >= max ) ) return 0U;                                                                                        \
    out[ n++ ] = (TrjittExtRegion){ .vm_addr = r->vm_addr + (at), .len = (end) - (at), .host_ptr = r->host_ptr + (at), .flags = (fl), .region_index = j }; \
  } while(0)
  ulong at = 0UL; /* where the next entry that cannot be stored to starts */
  for( ulong lo, hi = 0UL; fd_accdb_acc_dirty_next( acc, &lo, &hi ) && lo < len; ) {
    ulong end = fd_ulong_min( hi, len );
    if( lo > at ) PUT( at, len, TRJITT_EXT_REGION_COW | lz );
    PUT( lo, end, end == len ? wr : ( TRJITT_EXT_REGION_WRITABLE | lz ) );
    at = end == len ? len : end - FD_TRJITT_ACCESS_OVER;
  }
  if( at < len ) PUT( at, len, TRJITT_EXT_REGION_COW | lz );
# undef PUT
  return n;
}

/* Native code looks up an address by trying the entry region_guess names
   for its 8 KiB page (modulo 512 pages) and searches only if the access
   is not inside that entry; it then writes what it found.  Any content
   is safe.  This fills in the first pages of every entry of a new table:
   more would cost large accounts more than the searches it saves, and
   take words from other accounts.  An empty entry is no exception: the
   word it writes is wrong, or belongs to the entry before it, which is
   written after.  Where entries share a page, the one
   that starts there first is kept: a program reads an account's header
   before its data.  The first skip entries, the whole stack and heap,
   are left out: stack, heap and input all start at a multiple of 512
   pages, so they would take the words of the first accounts, and native
   code only looks there for a store to a part that is not open yet. */
static inline void
trjitt_guess_regions( TrjittNativeCtx * c,
                      ulong             skip ) {
  TrjittExtRegion const * r = c->ext_regions_ptr;
  for( ulong i=c->ext_regions_count; i-- > skip; ) {
    ulong at  = r[ i ].vm_addr >> 13;
    ulong end = fd_ulong_min( ( r[ i ].vm_addr + ( r[ i ].len ? r[ i ].len - 1UL : 0UL ) ) >> 13, at + 1UL );
    c->region_guess[ end & 511UL ] = (uint)i;
    c->region_guess[ at  & 511UL ] = (uint)i;
  }
}

/* Writes what native code is told about memory as a line of numbers in
   hex: the context, the flat regions, the accounts as the VM has them,
   and the region table.  The compiler library has a proved check for
   these lines (tests/HostLayout.lean there): its theorems about compiled
   programs hold of every run whose tables pass, and in which no store
   and no memory system call makes an account longer (a line that starts
   with G). */
static __attribute__((noinline,cold)) void
trjitt_log_layout( fd_vm_trjitt_inv_t const * inv ) {
  TrjittNativeCtx const * c     = &inv->ctx;
  fd_vm_t const *         v     = inv->vm;
  FILE *                  f     = g_trjitt.layout_log;
  uint                    n     = v->input_mem_regions_cnt;
  uint                    first = inv->region0_in_ext ? 0U : 1U; /* region 0 is the flat input region, or an account like the others */
  uint                    lead  = inv->bounded ? FD_TRJITT_REGION_LEAD : 0U;
  flockfile( f );
  fprintf( f, "T %lx %lx", (ulong)c, (ulong)c->halt_pc );
  fprintf( f, " %lx %lx %lx",     (ulong)c->rodata_vaddr, (ulong)c->rodata_ptr, (ulong)c->rodata_len );
  fprintf( f, " %lx %lx %lx %lx", (ulong)c->stack_ptr, (ulong)c->stack_wptr, (ulong)c->stack_len, (ulong)c->stack_wlen );
  fprintf( f, " %lx %lx %lx %lx", (ulong)c->heap_ptr,  (ulong)c->heap_wptr,  (ulong)c->heap_len,  (ulong)c->heap_wlen  );
  fprintf( f, " %lx %lx %lx %lx", (ulong)c->input_ptr, (ulong)c->input_wptr, (ulong)c->input_len, (ulong)c->input_wlen );
  fprintf( f, " %x", n && !inv->region0_in_ext ? (uint)!!v->input_mem_regions[ 0 ].is_writable : 1U );
  fprintf( f, " A %x", n > first ? n - first : 0U );
  for( uint j = first; j < n; j++ ) {
    fd_vm_input_region_t const * r = &v->input_mem_regions[ j ];
    fprintf( f, " %lx %lx %x %lx", FD_VM_MEM_MAP_INPUT_REGION_START + r->vaddr_offset, (ulong)r->region_sz, (uint)!!r->is_writable, (ulong)r->haddr );
  }
  fprintf( f, " E %lx %lx", (ulong)c->ext_regions_ptr, (ulong)c->ext_regions_count );
  for( ulong i = 0UL; i < c->ext_regions_count; i++ ) {
    TrjittExtRegion const * r = &c->ext_regions_ptr[ i ];
    fprintf( f, " %lx %lx %lx %x ", (ulong)r->vm_addr, (ulong)r->len, (ulong)r->host_ptr, r->flags );
    if(      i < lead                 ) fputs( i ? "h" : "s", f );
    else if( r->region_index < first  ) fputs( "i", f );
    else                                fprintf( f, "%x", r->region_index - first );
  }
  fputc( '\n', f );
  funlockfile( f );
}

static inline int
trjitt_has_hole_in_region( fd_vm_trjitt_inv_t const * inv,
                           uint                       region ) {
  for( uint h = 0U; h < inv->hole_cnt; h++ ) {
    if( inv->hole_region[ h ] == region ) return 1;
  }
  return 0;
}

static inline uint
trjitt_find_hole_hit( fd_vm_trjitt_inv_t const * inv,
                      ulong                      vaddr,
                      ulong                      len ) {
  for( uint h = 0U; h < inv->hole_cnt; h++ ) {
    if( inv->hole_region[ h ] != UINT_MAX &&
        vaddr < inv->hole_vaddr[ h ] + 8UL &&
        inv->hole_vaddr[ h ] < vaddr + len ) {
      return h;
    }
  }
  return UINT_MAX;
}

/* Points native code at the region table: inv->regions, or a copy of it
   that has accounts of which some chunks can be stored to in pieces */
static void
trjitt_publish_regions( fd_vm_trjitt_inv_t * inv ) {
  TrjittNativeCtx * c    = &inv->ctx;
  fd_vm_t const *   v    = inv->vm;
  uint              n    = v->input_mem_regions_cnt;
  uint              lead = inv->bounded ? FD_TRJITT_REGION_LEAD : 0U;
  uint              skip = inv->bounded || inv->region0_in_ext ? 0U : 1U;

  if( FD_UNLIKELY( inv->has_split ) ) {
    inv->has_split = 0U;
    uint cnt  = 0U;
    int  fits = lead + n <= FD_TRJITT_SPLIT_MAX;
    if( FD_LIKELY( fits ) ) {
      for( uint i = 0U; i < lead; i++ ) inv->split[ cnt++ ] = inv->regions[ (int)i - (int)lead ];
    }
    for( uint j = skip; j < n; j++ ) {
      if( FD_UNLIKELY( inv->hole_cnt && trjitt_has_hole_in_region( inv, j ) ) ) {
        TrjittExtRegion const * r = &inv->regions[ j ];
        uint h_idx[ FD_EXEC_PAYER_ROOM_MAX ];
        uint h_cnt = 0U;
        for( uint h = 0U; h < inv->hole_cnt; h++ ) {
          if( inv->hole_region[ h ] == j ) h_idx[ h_cnt++ ] = h;
        }
        int ok = fits && cnt + h_cnt + 1U + ( n - j - 1U ) <= FD_TRJITT_SPLIT_MAX;
        ulong prev_end = 0UL;
        for( uint k = 0U; k < h_cnt && ok; k++ ) {
          ulong off = inv->hole_vaddr[ h_idx[ k ] ] - r->vm_addr;
          if( inv->hole_vaddr[ h_idx[ k ] ] < r->vm_addr || off <= prev_end || off + 8UL >= r->len ) ok = 0;
          prev_end = off + 8UL;
        }
        if( FD_LIKELY( ok ) ) {
          ulong at = 0UL;
          for( uint k = 0U; k < h_cnt; k++ ) {
            ulong off = inv->hole_vaddr[ h_idx[ k ] ] - r->vm_addr;
            TrjittExtRegion * piece = &inv->split[ cnt++ ];
            *piece           = *r;
            piece->vm_addr  += at;
            piece->host_ptr += at;
            piece->len       = off - at;
            at               = off + 8UL;
          }
          TrjittExtRegion * tail = &inv->split[ cnt++ ];
          *tail           = *r;
          tail->vm_addr  += at;
          tail->host_ptr += at;
          tail->len       = r->len - at;
          inv->has_split  = 1U;
          continue;
        }
        /* No room: it may see the balances in this region */
        for( uint k = 0U; k < h_cnt; k++ ) {
          uint h = h_idx[ k ];
          fd_exec_payer_saw_slot( fd_exec_payer_tls, inv->hole_slot[ h ], FD_EXEC_PAYER_SEEN_RUNTIME );
          inv->hole_region[ h ] = UINT_MAX;
        }
      }
      fd_acc_t * acc = trjitt_tracked_acc( v, j );
      if( FD_LIKELY( !acc ) ) {
        if( FD_LIKELY( fits ) ) inv->split[ cnt++ ] = inv->regions[ j ];
        continue;
      }
      uint k = 0U;
      if( FD_LIKELY( fits ) ) k = trjitt_split_region( inv, j, acc, inv->split + cnt, FD_TRJITT_SPLIT_MAX - cnt - ( n - j - 1U ) );
      if( FD_UNLIKELY( !k ) ) {
        /* No room: give up on tracking it */
        fd_accdb_acc_own( acc );
        uint cow = 0U;
        inv->regions[ j ] = trjitt_make_ext_region( v, &v->input_mem_regions[ j ], j, inv->lazy_read, &cow, &inv->la48_ok );
        if( FD_LIKELY( inv->cow_cnt ) ) inv->cow_cnt--;
        if( FD_LIKELY( fits ) ) inv->split[ cnt++ ] = inv->regions[ j ];
        continue;
      }
      cnt += k;
      inv->has_split = 1U;
    }
    if( FD_LIKELY( inv->has_split ) ) {
      c->ext_regions_ptr   = inv->split;
      c->ext_regions_count = cnt;
      trjitt_guess_regions( c, lead );
      return;
    }
  }

  c->ext_regions_count = lead ? (uint64_t)n + lead : (uint64_t)( n > skip ? n - skip : 0U );
  c->ext_regions_ptr   = c->ext_regions_count ? inv->regions + skip - lead : NULL;
  trjitt_guess_regions( c, lead );
}

static void
trjitt_refresh_all_regions( fd_vm_trjitt_inv_t * inv ) {
  TrjittNativeCtx * c = &inv->ctx;
  fd_vm_t const *   v = inv->vm;
  uint              n = v->input_mem_regions_cnt;
  inv->cow_cnt        = 0U;
  inv->region0_in_ext = 0U;
  inv->has_split      = 0U;

  for( uint j = 0U; j < n; j++ ) {
    inv->regions[ j ] = trjitt_make_ext_region(
        v, &v->input_mem_regions[ j ], j, inv->lazy_read, &inv->cow_cnt, &inv->la48_ok );
    if( FD_UNLIKELY( FD_TRJITT_SPLIT && (inv->regions[ j ].flags & TRJITT_EXT_REGION_COW) && trjitt_tracked_acc( v, j ) ) ) inv->has_split = 1U;
  }

  if( FD_UNLIKELY( inv->hole_cnt ) ) inv->has_split = 1U;

  c->input_ptr  = NULL;
  c->input_wptr = NULL;
  c->input_len  = 0UL;
  c->input_wlen = 0UL;

  /* Put region 0 in the fast flat [roTbl, wrTbl] slot 4 whenever it starts at
     0x400000000 and does not require COW, GROWABLE, or LAZY_READ interception. */
  if( FD_LIKELY( n ) ) {
    TrjittExtRegion const * r0 = &inv->regions[ 0 ];
    if( FD_LIKELY( r0->vm_addr == FD_VM_MEM_MAP_INPUT_REGION_START &&
                   !(r0->flags & (TRJITT_EXT_REGION_COW | TRJITT_EXT_REGION_GROWABLE | TRJITT_EXT_REGION_LAZY_READ)) && !trjitt_has_hole_in_region( inv, 0U ) ) ) {
      c->input_ptr  = r0->host_ptr;
      c->input_wptr = r0->host_ptr;
      c->input_len  = r0->len;
      c->input_wlen = (r0->flags & TRJITT_EXT_REGION_WRITABLE) ? r0->len : 0UL;
    } else {
      inv->region0_in_ext = 1U;
    }
  }

  if( FD_LIKELY( inv->bounded ) ) {
    /* The whole stack and heap, marked for a callback on the first store
       that the open part ({stack,heap}_wlen) does not cover.  The table
       is sorted by address, so they come before the input regions;
       region 0 may be listed too, as the flat slots are tried first. */
    TrjittExtRegion * lead = inv->regions - FD_TRJITT_REGION_LEAD;
    lead[ 0 ] = (TrjittExtRegion){ .vm_addr = FD_VM_MEM_MAP_STACK_REGION_START, .len = c->stack_len, .host_ptr = c->stack_ptr, .flags = TRJITT_EXT_REGION_COW, .region_index = UINT_MAX };
    lead[ 1 ] = (TrjittExtRegion){ .vm_addr = FD_VM_MEM_MAP_HEAP_REGION_START,  .len = c->heap_len,  .host_ptr = c->heap_ptr,  .flags = TRJITT_EXT_REGION_COW, .region_index = UINT_MAX };
  }
  trjitt_publish_regions( inv );
}

/* O(1) single-region refresh after a COW or account-growth fault on input region j! */
static inline void
trjitt_refresh_one_region( fd_vm_trjitt_inv_t * inv,
                           uint                 j ) {
  fd_vm_t const * v = inv->vm;
  if( FD_UNLIKELY( j >= v->input_mem_regions_cnt ) ) {
    trjitt_refresh_all_regions( inv );
    return;
  }
  uint was_cow = (inv->regions[ j ].flags & TRJITT_EXT_REGION_COW) != 0U;
  uint new_cow = 0U;
  inv->regions[ j ] = trjitt_make_ext_region(
      v, &v->input_mem_regions[ j ], j, inv->lazy_read, &new_cow, &inv->la48_ok );
  if( was_cow && !new_cow && inv->cow_cnt > 0U ) inv->cow_cnt--;
  else if( !was_cow && new_cow )                 inv->cow_cnt++;
  if( FD_UNLIKELY( FD_TRJITT_SPLIT && new_cow && trjitt_tracked_acc( v, j ) ) ) inv->has_split = 1U;
  if( FD_UNLIKELY( inv->has_split ) ) trjitt_publish_regions( inv );

  if( FD_UNLIKELY( j == 0U && !inv->region0_in_ext ) ) {
    TrjittExtRegion const * r0 = &inv->regions[ 0 ];
    inv->ctx.input_ptr  = r0->host_ptr;
    inv->ctx.input_wptr = r0->host_ptr;
    inv->ctx.input_len  = r0->len;
    inv->ctx.input_wlen = (r0->flags & TRJITT_EXT_REGION_WRITABLE) ? r0->len : 0UL;
  }
}

/* ============================================================================
 * Memory syscalls against the region table
 *
 * sol_memcpy_, sol_memmove_, sol_memset_ and sol_memcmp_ are most of the
 * callbacks a program makes.  They are answered here, without the
 * syscall's own address translation, when every slice lies in one
 * region, every written slice is one that native code may store to
 * directly, and the compute budget covers the charge.  Anything else
 * changes nothing here and goes to fd_vm_syscall_util.c, which also
 * raises the errors: overlapping sol_memcpy_, exhausted budget, access
 * violations, account growth, the first write to an account.
 * ============================================================================ */

/* The program and the kind of instruction v is about to run.  User
   addresses are below 2^47. */
static inline ulong
trjitt_open_key( fd_vm_t const * v ) {
  fd_instr_info_t const * instr = v->instr_ctx ? v->instr_ctx->instr : NULL;
  return (ulong)v->rodata ^ ( ( instr && instr->data_sz ? (ulong)instr->data[ 0 ] + 1UL : 0UL )<<48 );
}

/* Finds the calling thread's memo for key */
static inline fd_vm_trjitt_open_memo_t *
trjitt_open_memo( fd_vm_trjitt_tls_t * tls,
                  ulong                key ) {
  fd_vm_trjitt_open_memo_t * m = &tls->open_memo[ fd_ulong_hash( key ) & ( FD_TRJITT_OPEN_MEMO_CNT-1UL ) ];
  if( FD_UNLIKELY( m->key != key ) ) {
    m->key        = key;
    m->stack_open = (uint)FD_TRJITT_STORE_OPEN;
    m->heap_open  = (uint)FD_TRJITT_STORE_OPEN;
  }
  return m;
}

/* What to open next time: used is the end of what this run left nonzero,
   opened what it extended the open part to, or 0.  A callback costs
   about as much as looking at one step too many after every run. */
static inline uint
trjitt_open_next( ulong used,
                  ulong opened ) {
  return (uint)fd_ulong_align_up( fd_ulong_max( used, opened ), FD_TRJITT_STORE_STEP );
}

/* Marks stack or heap bytes below end as open to stores (see
   trjitt_exec_native_prog).  Returns 0 if end is outside. */
static int
trjitt_open_store( TrjittNativeCtx * c,
                   int               heap,
                   ulong             end ) {
  ulong cap = heap ? c->heap_len : c->stack_len;
  if( FD_UNLIKELY( end > cap ) ) return 0;
  uint64_t * open = heap ? &c->heap_wlen : &c->stack_wlen;
  *open = fd_ulong_min( cap, fd_ulong_max( fd_ulong_align_up( end, FD_TRJITT_STORE_STEP ), 2UL * *open ) );
  fd_vm_trjitt_tls_t * tls = trjitt_get_tls();
  if( FD_LIKELY( tls ) ) tls->stat_store_extends++;
  return 1;
}

/* Host address of [va,va+sz), sz>0, or NULL if it is not inside one
   region that can be read, or with store set stored to, as it is.
   hint is the input region to try first. */
static inline __attribute__((always_inline)) uchar *
trjitt_mem_at( fd_vm_trjitt_inv_t * inv,
               uint *               hint,
               ulong                va,
               ulong                sz,
               int                  store ) {
  TrjittNativeCtx * c   = &inv->ctx;
  ulong             off = va & FD_VM_OFFSET_MASK;
  switch( va >> 32 ) {
  case FD_VM_STACK_REGION:
  case FD_VM_HEAP_REGION: {
    int   heap = (va >> 32) == FD_VM_HEAP_REGION;
    ulong len  = store ? ( heap ? c->heap_wlen : c->stack_wlen ) : ( heap ? c->heap_len : c->stack_len );
    if( FD_UNLIKELY( sz > len || off > len - sz ) ) {
      if( !store || !inv->bounded || sz > FD_VM_OFFSET_MASK || !trjitt_open_store( c, heap, off + sz ) ) return NULL;
    }
    return ( heap ? c->heap_ptr : c->stack_ptr ) + off;
  }
  case FD_VM_INPUT_REGION: {
    uint cnt = inv->vm->input_mem_regions_cnt;
    if( FD_UNLIKELY( !cnt ) ) return NULL;
    TrjittExtRegion const * r    = &inv->regions[ *hint ];
    ulong                   rlen = ( r->flags & TRJITT_EXT_REGION_LAZY_READ ) ? (ulong)inv->vm->input_mem_regions[ *hint ].region_sz : (ulong)r->len;
    if( FD_UNLIKELY( va < r->vm_addr || va - r->vm_addr >= rlen ) ) {
      /* What native code last found there (see trjitt_guess_regions).
         It names an entry of the published table, not of inv->regions. */
      uint                    at = 0U;
      ulong                   g  = c->region_guess[ (va >> 13) & 511UL ];
      TrjittExtRegion const * e  = g < c->ext_regions_count ? c->ext_regions_ptr + g : NULL;
      if( FD_LIKELY( e && va - e->vm_addr < e->len && e->region_index < cnt ) ) {
        at = e->region_index;
      } else {
        /* The last region that starts at or below va */
        for( uint n = cnt; n > 1U; ) {
          uint half = n >> 1;
          at  = inv->regions[ at + half ].vm_addr <= va ? at + half : at;
          n  -= half;
        }
      }
      r     = &inv->regions[ at ];
      rlen  = ( r->flags & TRJITT_EXT_REGION_LAZY_READ ) ? (ulong)inv->vm->input_mem_regions[ at ].region_sz : (ulong)r->len;
      *hint = at;
    }
    ulong rel = va - r->vm_addr;
    if( FD_UNLIKELY( va < r->vm_addr || sz > rlen || rel > rlen - sz ) ) return NULL;
    if( FD_UNLIKELY( inv->hole_cnt ) ) {
      for( uint h = 0U; h < inv->hole_cnt; h++ ) {
        if( inv->hole_region[ h ] == r->region_index && va < inv->hole_vaddr[ h ] + 8UL && inv->hole_vaddr[ h ] < va + sz ) {
          fd_exec_payer_saw_slot( fd_exec_payer_tls, inv->hole_slot[ h ], FD_EXEC_PAYER_SEEN_SYSCALL );
        }
      }
    }
    if( !store && FD_UNLIKELY( r->flags & TRJITT_EXT_REGION_LAZY_READ ) ) {
      fd_vm_t const * v = inv->vm;
      ulong           m = v->input_mem_regions[ r->region_index ].acc_region_meta_idx;
      if( FD_LIKELY( v->acc_region_metas && m != ULONG_MAX ) ) {
        fd_exec_payer_data_read_range( fd_exec_payer_tls, v->acc_region_metas[ m ].acc, rel, sz );
      }
    }
    if( store && FD_UNLIKELY( (r->flags & (TRJITT_EXT_REGION_WRITABLE | TRJITT_EXT_REGION_COW)) != TRJITT_EXT_REGION_WRITABLE ) ) {
      fd_acc_t * acc = trjitt_tracked_acc( inv->vm, r->region_index );
      if( !acc ) return NULL;
      fd_accdb_acc_own_range( acc, rel, sz );
    }
    return r->host_ptr + rel;
  }
  default:
    off = va - c->rodata_vaddr;
    if( store || FD_UNLIKELY( sz > c->rodata_len || off > c->rodata_len - sz ) ) return NULL;
    return c->rodata_ptr + off;
  }
}

/* memmove, with the sizes programs use spelled out.  Everything is
   loaded before anything is stored. */
static inline __attribute__((always_inline)) void
trjitt_mem_move( uchar *       d,
                 uchar const * s,
                 ulong         n ) {
  struct b32 { uchar b[ 32 ]; } x32, y32;
  struct b16 { uchar b[ 16 ]; } x16, y16;
  if( FD_LIKELY( n >= 32UL && n <= 64UL ) ) {
    __builtin_memcpy( &x32, s, 32UL ); __builtin_memcpy( &y32, s + n - 32UL, 32UL );
    __builtin_memcpy( d, &x32, 32UL ); __builtin_memcpy( d + n - 32UL, &y32, 32UL );
  } else if( n > 64UL ) {
    memmove( d, s, n );
  } else if( n >= 16UL ) {
    __builtin_memcpy( &x16, s, 16UL ); __builtin_memcpy( &y16, s + n - 16UL, 16UL );
    __builtin_memcpy( d, &x16, 16UL ); __builtin_memcpy( d + n - 16UL, &y16, 16UL );
  } else if( n >= 8UL ) {
    ulong x = FD_LOAD( ulong, s ), y = FD_LOAD( ulong, s + n - 8UL );
    FD_STORE( ulong, d, x ); FD_STORE( ulong, d + n - 8UL, y );
  } else if( n >= 4UL ) {
    uint x = FD_LOAD( uint, s ), y = FD_LOAD( uint, s + n - 4UL );
    FD_STORE( uint, d, x ); FD_STORE( uint, d + n - 4UL, y );
  } else if( n ) {
    uchar x = s[ 0 ], y = s[ n >> 1 ], z = s[ n - 1UL ];
    d[ 0 ] = x; d[ n >> 1 ] = y; d[ n - 1UL ] = z;
  }
}

/* Difference of the first pair of bytes that are not equal, or 0 */
static inline int
trjitt_mem_diff( uchar const * a,
                 uchar const * b,
                 ulong         n ) {
  ulong i = 0UL;
  for( ; n - i >= 8UL; i += 8UL ) {
    ulong x = FD_LOAD( ulong, a + i ) ^ FD_LOAD( ulong, b + i );
    if( x ) {
      i += (ulong)fd_ulong_find_lsb( x ) >> 3;
      return (int)a[ i ] - (int)b[ i ];
    }
  }
  for( ; i < n; i++ ) if( a[ i ] != b[ i ] ) return (int)a[ i ] - (int)b[ i ];
  return 0;
}

static inline int
trjitt_is_mem_syscall( uint id ) {
  return id == FD_SYSCALL_HASH_MEMCPY || id == FD_SYSCALL_HASH_MEMCMP || id == FD_SYSCALL_HASH_MEMMOVE || id == FD_SYSCALL_HASH_MEMSET;
}

/* Runs the pending memory syscall and returns 1, or returns 0 having
   changed neither registers nor memory. */
static inline __attribute__((always_inline)) int
trjitt_mem_syscall( fd_vm_trjitt_inv_t * inv ) {
  TrjittNativeCtx * c    = &inv->ctx;
  uint              id   = c->syscall_id;
  ulong             a    = c->regs[ 1 ];
  ulong             b    = c->regs[ 2 ];
  ulong             n    = c->regs[ 3 ];
  ulong             cost = fd_ulong_max( FD_VM_MEM_OP_BASE_COST, n / FD_VM_CPI_BYTES_PER_UNIT );
  if( FD_UNLIKELY( c->cu < 0L || cost > (ulong)c->cu ) ) return 0;

  if( id == FD_SYSCALL_HASH_MEMCMP ) {
    ulong         out_va = c->regs[ 4 ];
    uchar const * x      = NULL;
    uchar const * y      = NULL;
    if( FD_LIKELY( n ) ) {
      x = trjitt_mem_at( inv, &inv->mem_hint[ 0 ], a, n, 0 ); if( FD_UNLIKELY( !x ) ) return 0;
      y = trjitt_mem_at( inv, &inv->mem_hint[ 1 ], b, n, 0 ); if( FD_UNLIKELY( !y ) ) return 0;
    }
    uchar * out = trjitt_mem_at( inv, &inv->mem_hint[ 2 ], out_va, 4UL, 1 );
    if( FD_UNLIKELY( !out || ((out_va | (ulong)out) & 3UL) ) ) return 0;
    FD_STORE( int, out, trjitt_mem_diff( x, y, n ) );
  } else if( FD_LIKELY( n ) ) {
    if( id == FD_SYSCALL_HASH_MEMCPY && FD_UNLIKELY( ( a > b ? a - b : b - a ) < n ) ) return 0;
    uchar * dst = trjitt_mem_at( inv, &inv->mem_hint[ 0 ], a, n, 1 );
    if( FD_UNLIKELY( !dst ) ) return 0;
    if( id == FD_SYSCALL_HASH_MEMSET ) {
      memset( dst, (int)(b & 0xffUL), n );
    } else {
      uchar const * src = trjitt_mem_at( inv, &inv->mem_hint[ 1 ], b, n, 0 );
      if( FD_UNLIKELY( !src ) ) return 0;
      trjitt_mem_move( dst, src, n ); /* two regions may share memory */
    }
  }
  c->regs[ 0 ]           = 0UL;
  c->cu                 -= (int64_t)cost;
  inv->syscall_cu_spent += cost;
  trjitt_mark_regions_unchanged( c );
  return 1;
}

static int64_t
trjitt_callback_slow( TrjittNativeCtx * c );

/* What native code calls: a syscall, or a store that needs the host. */
static __attribute__((used)) int64_t
trjitt_syscall_callback( TrjittNativeCtx * c ) {
  fd_vm_trjitt_inv_t * inv  = (fd_vm_trjitt_inv_t *)c;
  ulong const          open = c->stack_wlen + c->heap_wlen; /* either only grows */
  int64_t              rc   = 0L;
  /* A store fault leaves the syscall_id of the syscall before it */
  if( FD_UNLIKELY( !( c->fault_kind == TRJITT_FAULT_NONE && inv->mem_direct && trjitt_is_mem_syscall( c->syscall_id ) &&
                      trjitt_mem_syscall( inv ) ) ) ) {
    rc = trjitt_callback_slow( c );
    if( FD_UNLIKELY( g_trjitt.layout_log && !c->exit_code ) ) trjitt_log_layout( inv );
  }
  /* Native code has the lengths of the store views in its frame.  A
     memory syscall may have opened more (trjitt_mem_at), also one that
     then went the slow way: native code has to read them again. */
  if( FD_UNLIKELY( c->stack_wlen + c->heap_wlen != open && c->fault_kind == TRJITT_HOST_REGIONS_UNCHANGED ) ) {
    c->fault_kind = TRJITT_FAULT_NONE;
  }
  return rc;
}

static int64_t
trjitt_callback_general( TrjittNativeCtx * c ) {
  fd_vm_trjitt_inv_t * inv = (fd_vm_trjitt_inv_t *)c;
  fd_vm_t *            v   = inv->vm;

  /* 0. A store past the open part of the stack or heap */
  if( FD_UNLIKELY( c->fault_kind == TRJITT_FAULT_STORE_AV && inv->bounded && (c->fault_vaddr >> 33) == 1UL ) ) {
    if( FD_LIKELY( trjitt_open_store( c, (c->fault_vaddr >> 32) == FD_VM_HEAP_REGION, (ulong)(uint)c->fault_vaddr + (ulong)c->fault_len ) ) ) {
      c->fault_vaddr = 0UL;
      c->fault_len   = 0U;
      c->fault_kind  = 0U;
      c->exit_code   = 0U;
      return 0;
    }
    c->exit_code = TRJITT_HOST_EXIT_ACCESS_VIOL;
    return (int64_t)TRJITT_HOST_EXIT_ACCESS_VIOL;
  }

  /* 1. Handle COW / direct-mapping account growth traps in O(1) */
  if( FD_UNLIKELY( c->fault_kind == TRJITT_FAULT_STORE_AV ||
                   c->fault_kind == TRJITT_FAULT_LOAD_AV ) ) {
    v->cu = (ulong)c->cu;
    if( (c->fault_vaddr >> 32) != FD_VM_INPUT_REGION ||
        trjitt_find_hole_hit( inv, c->fault_vaddr, (ulong)c->fault_len ) != UINT_MAX ||
        !fd_vm_find_input_mem_region(
            v, (ulong)(uint)c->fault_vaddr, (ulong)c->fault_len,
            (uchar)(c->fault_kind == TRJITT_FAULT_STORE_AV), 0UL ) ) {
      c->exit_code = TRJITT_HOST_EXIT_ACCESS_VIOL;
      return (int64_t)TRJITT_HOST_EXIT_ACCESS_VIOL;
    }
    if( FD_UNLIKELY( c->fault_kind == TRJITT_FAULT_LOAD_AV ) ) {
      uint j = v->input_cur_idx;
      if( FD_UNLIKELY( !(inv->regions[ j ].flags & TRJITT_EXT_REGION_LAZY_READ) ) ) {
        c->exit_code = TRJITT_HOST_EXIT_ACCESS_VIOL;
        return (int64_t)TRJITT_HOST_EXIT_ACCESS_VIOL;
      }
      ulong m = v->input_mem_regions[ j ].acc_region_meta_idx;
      if( FD_LIKELY( v->acc_region_metas && m != ULONG_MAX ) ) {
        fd_exec_payer_data_lazy_open( fd_exec_payer_tls, v->acc_region_metas[ m ].acc );
      }
    } else {
      /* See trjitt_split_region for the bytes past the store */
      uint       j   = v->input_cur_idx;
      if( FD_UNLIKELY( inv->regions[ j ].flags & TRJITT_EXT_REGION_LAZY_READ ) ) {
        /* Opening len for a store also enables untracked loads on this region */
        ulong m = v->input_mem_regions[ j ].acc_region_meta_idx;
        if( FD_LIKELY( v->acc_region_metas && m != ULONG_MAX ) ) {
          fd_exec_payer_data_lazy_open( fd_exec_payer_tls, v->acc_region_metas[ m ].acc );
        }
      }
      fd_acc_t * acc = trjitt_tracked_acc( v, j );
      if( FD_UNLIKELY( acc ) ) {
        ulong off = (ulong)(uint)c->fault_vaddr - v->input_mem_regions[ j ].vaddr_offset;
        if( FD_TRJITT_SPLIT ) fd_accdb_acc_own_range( acc, off, fd_ulong_min( (ulong)c->fault_len + FD_TRJITT_ACCESS_OVER, (ulong)v->input_mem_regions[ j ].region_sz - off ) );
        else                  fd_accdb_acc_own( acc );
      }
    }
    if( FD_UNLIKELY( g_trjitt.layout_log ) ) {
      /* The store made the account longer: a run that those theorems do not speak of */
      uint j = v->input_cur_idx;
      if( v->input_mem_regions[ j ].region_sz != inv->regions[ j ].len ) {
        fprintf( g_trjitt.layout_log, "G %lx store %lx %lx\n", (ulong)c, (ulong)inv->regions[ j ].len, (ulong)v->input_mem_regions[ j ].region_sz );
      }
    }
    trjitt_refresh_one_region( inv, v->input_cur_idx );
    c->fault_vaddr = 0UL;
    c->fault_len   = 0U;
    c->fault_kind  = 0U;
    c->exit_code   = 0U;
    return 0;
  }

  uint const sys_id = c->syscall_id;

  /* 2. The syscall itself */
  fd_vm_syscall_t const * s = fd_vm_syscall_query( sys_id, v->syscall_set );
  if( FD_UNLIKELY( !s ) ) {
    c->exit_code = TRJITT_HOST_EXIT_INVALID_CALL;
    return (int64_t)TRJITT_HOST_EXIT_INVALID_CALL;
  }

  ulong const cu_before = (ulong)c->cu;
  v->cu = cu_before;

  if( FD_UNLIKELY( v->dump_syscall_to_pb & FD_VM_SYSCALL_DUMP ) ) {
    memcpy( v->reg, c->regs, sizeof(c->regs) );
    fd_dump_vm_syscall_to_protobuf( v, s->name );
  } else {
    v->reg[0] = c->regs[0];
    if( FD_UNLIKELY( sys_id == FD_SYSCALL_HASH_MULTI3 ) ) {
      v->reg[2] = c->regs[2];
    }
  }

  int const is_cpi = (sys_id == FD_SYSCALL_HASH_INVOKE_C || sys_id == FD_SYSCALL_HASH_INVOKE_RUST);
  long const resize_before = (v->instr_ctx && v->instr_ctx->txn_out)
                               ? v->instr_ctx->txn_out->details.accounts_resize_delta
                               : 0L;
  ulong const own_before = fd_accdb_own_cnt;

  int err = s->func( v, c->regs[1], c->regs[2], c->regs[3], c->regs[4], c->regs[5] );

  ulong const cu_after = (err == FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED)
                           ? 0UL
                           : fd_ulong_min( v->cu, cu_before );
  inv->syscall_cu_spent += (cu_before - cu_after);
  c->cu = (int64_t)cu_after;

  if( FD_UNLIKELY( err ) ) {
    memcpy( v->reg, c->regs, sizeof(c->regs) );
    c->exit_code = TRJITT_HOST_EXIT_SYSCALL_ABORT;
    return (int64_t)TRJITT_HOST_EXIT_SYSCALL_ABORT;
  }

  c->regs[0] = v->reg[0];
  if( FD_UNLIKELY( sys_id == FD_SYSCALL_HASH_MULTI3 ) ) {
    c->regs[2] = v->reg[2];
  }

  /* 3. Zero-allocation region refresh skip:
        Only CPIs, or a non-CPI syscall that actually resized an account or
        could have touched a pending COW input account, can alter region metadata. */
  if( is_cpi ) {
    /* A CPI changes only regions of accounts it was given, and reports
       which.  An account it wrote for the first time in the transaction
       may still be marked copy-on-write here: harmless, the next store
       to it takes the callback once. */
    uint const changed = v->region_changed_cnt;
    v->region_changed_cnt = 0U;
    if( FD_LIKELY( !changed ) ) {
      trjitt_mark_regions_unchanged( c );
      return 0;
    }
    if( FD_UNLIKELY( changed > FD_VM_REGION_CHANGED_MAX ) ) trjitt_refresh_all_regions( inv );
    else for( uint k = 0U; k < changed; k++ ) trjitt_refresh_one_region( inv, v->region_changed[ k ] );
    return 0;
  }

  long const resize_after = (v->instr_ctx && v->instr_ctx->txn_out)
                              ? v->instr_ctx->txn_out->details.accounts_resize_delta
                              : 0L;
  if( FD_UNLIKELY( resize_after != resize_before || fd_accdb_own_cnt != own_before ) ) {
    /* An account grew, or its data moved to where it can be written */
    if( FD_UNLIKELY( g_trjitt.layout_log && resize_after != resize_before ) ) {
      fprintf( g_trjitt.layout_log, "G %lx call %x %lx\n", (ulong)c, sys_id, (ulong)( resize_after - resize_before ) );
    }
    trjitt_refresh_all_regions( inv );
    return 0;
  }

  if( FD_UNLIKELY( inv->cow_cnt > 0U ) ) {
    /* Only check the cached MRU input region if a syscall wrote to region 4 */
    uint cur = v->input_cur_idx;
    if( cur < v->input_mem_regions_cnt && (inv->regions[ cur ].flags & TRJITT_EXT_REGION_COW) ) {
      fd_vm_input_region_t const * r = &v->input_mem_regions[ cur ];
      if( v->acc_region_metas && r->acc_region_meta_idx != ULONG_MAX ) {
        if( !fd_vm_acc_store_traps( &v->acc_region_metas[ r->acc_region_meta_idx ] ) ) {
          trjitt_refresh_one_region( inv, cur );
          if( cur == 0U && !inv->region0_in_ext ) return 0;
        }
      }
    }
  }

  trjitt_mark_regions_unchanged( c );
  return 0;
}

/* EMBERDANCER_VERIFY_REGION_MEM=1: runs a memory syscall both ways, from
   the region table and through the syscall itself, and aborts unless
   result, budget and every byte written are the same.  Also checks what
   leaving the region table alone rests on: that no entry claims more
   than the VM's own region. */
static int64_t
trjitt_mem_verify( fd_vm_trjitt_inv_t * inv ) {
  TrjittNativeCtx *    c      = &inv->ctx;
  fd_vm_t const *      v      = inv->vm;
  fd_vm_trjitt_tls_t * tls    = trjitt_get_tls();
  uint const           id     = c->syscall_id;
  int const            is_cmp = id == FD_SYSCALL_HASH_MEMCMP;
  ulong const          n      = c->regs[ 3 ];
  ulong const          dst_sz = is_cmp ? 4UL : n;
  uint                 hint   = 0U;
  uchar *              dst    = dst_sz ? trjitt_mem_at( inv, &hint, c->regs[ is_cmp ? 4 : 1 ], dst_sz, 1 ) : NULL;
  uchar *              pre    = dst ? malloc( 2UL * dst_sz ) : NULL;
  uchar *              post   = pre + dst_sz;
  if( FD_UNLIKELY( dst && !pre ) ) FD_LOG_ERR(( "out of memory" ));
  if( dst ) memcpy( pre, dst, dst_sz );

  uint64_t const r0    = c->regs[ 0 ];
  int64_t  const cu    = c->cu;
  ulong    const spent = inv->syscall_cu_spent;
  if( !trjitt_mem_syscall( inv ) ) {
    if( FD_UNLIKELY( c->regs[ 0 ] != r0 || c->cu != cu || inv->syscall_cu_spent != spent || c->fault_kind || ( dst && memcmp( dst, pre, dst_sz ) ) ) ) {
      FD_LOG_CRIT(( "syscall %08x was left to the VM with something changed", id ));
    }
    free( pre );
    TRJITT_COUNT( tls, stat_mem_refused );
    return trjitt_callback_general( c );
  }
  uint64_t const got_r0    = c->regs[ 0 ];
  int64_t  const got_cu    = c->cu;
  ulong    const got_spent = inv->syscall_cu_spent;
  if( dst ) {
    memcpy( post, dst, dst_sz );
    memcpy( dst,  pre, dst_sz );
    /* If no operand is in the way, make sure that the syscall has to
       write every byte to get the same result */
    int clear = 1;
    for( ulong k = 0UL; k < 2UL; k++ ) {
      if( !n || ( k == 0UL && !is_cmp ) || ( k == 1UL && id == FD_SYSCALL_HASH_MEMSET ) ) continue;
      uchar const * op = trjitt_mem_at( inv, &hint, c->regs[ 1UL + k ], n, 0 );
      if( !op || ( op < dst + dst_sz && dst < op + n ) ) clear = 0;
    }
    if( clear ) for( ulong i = 0UL; i < dst_sz; i++ ) dst[ i ] = (uchar)~post[ i ];
  }
  c->regs[ 0 ]          = r0;
  c->cu                 = cu;
  c->fault_kind         = TRJITT_FAULT_NONE;
  inv->syscall_cu_spent = spent;

  int64_t rc = trjitt_callback_general( c );
  if( FD_UNLIKELY( rc || c->regs[ 0 ] != got_r0 || c->cu != got_cu || inv->syscall_cu_spent != got_spent || ( dst && memcmp( dst, post, dst_sz ) ) ) ) {
    FD_LOG_CRIT(( "syscall %08x( %lx, %lx, %lu, %lx ) differs: rc %ld, r0 %lu and %lu, budget %ld and %ld", id,
                  c->regs[ 1 ], c->regs[ 2 ], n, c->regs[ 4 ], (long)rc, got_r0, c->regs[ 0 ], (long)got_cu, (long)c->cu ));
  }
  for( uint j = 0U; j < v->input_mem_regions_cnt; j++ ) {
    uint cow = 0U, la48 = 1U;
    TrjittExtRegion const * have = &inv->regions[ j ];
    TrjittExtRegion         want = trjitt_make_ext_region( v, &v->input_mem_regions[ j ], j, inv->lazy_read, &cow, &la48 );
    /* An entry may still ask for a callback that is no longer needed */
    if( FD_UNLIKELY( have->vm_addr != want.vm_addr || have->len != want.len || have->host_ptr != want.host_ptr ||
                     ( !(have->flags & TRJITT_EXT_REGION_COW) && have->flags != want.flags ) ) ) {
      FD_LOG_CRIT(( "entry %u of the region table is out of date", j ));
    }
  }
  free( pre );
  TRJITT_COUNT( tls, stat_mem_verified );
  return rc;
}

/* Runs the pending syscall and reports it to the workload census */
static int64_t
trjitt_syscall_counted( fd_vm_trjitt_inv_t * inv ) {
  uint const id = inv->ctx.syscall_id;
  long const t0 = fd_exec_workload_syscall_begin();
  int const  direct = trjitt_is_mem_syscall( id ) && ( inv->vm->syscall_set & FD_SBPF_SYSCALL_BASE ) && trjitt_mem_syscall( inv );
  int64_t    rc     = direct ? 0L : trjitt_callback_general( &inv->ctx );
  fd_exec_workload_syscall_end( id, t0, direct );
  return rc;
}

static __attribute__((noinline)) int64_t
trjitt_callback_slow( TrjittNativeCtx * c ) {
  fd_vm_trjitt_inv_t * inv = (fd_vm_trjitt_inv_t *)c;
  if( FD_LIKELY( c->fault_kind == TRJITT_FAULT_NONE ) ) {
    if( FD_UNLIKELY( g_trjitt.mem_check && !inv->vm->dump_syscall_to_pb && trjitt_is_mem_syscall( c->syscall_id ) ) ) return trjitt_mem_verify( inv );
    if( FD_UNLIKELY( inv->vm->dump_syscall_to_pb & FD_VM_SYSCALL_COUNT                                             ) ) return trjitt_syscall_counted( inv );
  }
  return trjitt_callback_general( c );
}

/* ============================================================================
 * Native Program Execution Against Per-Depth Pre-Zeroed Scratch Buffers
 *
 * Runs either prog, a handle of the library loaded into this process, or
 * direct_fn, an entry point in the shared code region (prog NULL).
 * ============================================================================ */

/* Guard for synthetic unit-test fixtures (e.g. test_vm_instr load.instr) that
   overwrite vm->reg[10] to a non-stack address after fd_vm_init. Real sBPF
   executions ALWAYS satisfy canonical_r10 in 1 predicted comparison! */
static inline int
trjitt_can_run_native( fd_vm_t const * v ) {
  if( FD_UNLIKELY( v->pc != v->entry_pc ) ) return 0;
  ulong canonical_r10 = FD_VM_MEM_MAP_STACK_REGION_START +
    ( FD_VM_SBPF_MANUAL_STACK_FRAME_BUMP( v->sbpf_version ) ? FD_VM_STACK_MAX : v->stack_frame_sz );
  if( FD_LIKELY( v->reg[10] == canonical_r10 ) ) return 1;

  /* Non-canonical r10 from a synthetic unit test: safe in trjitt iff no
     instruction uses r10 as a memory base pointer or makes a call. */
  for( ulong i = 0UL; i < v->text_cnt; i++ ) {
    fd_sbpf_instr_t ins = fd_sbpf_instr( v->text[i] );
    uchar op  = ins.opcode.raw;
    uchar cls = op & 7U;
    if( op == 0x85U || op == 0x8dU ) return 0;
    if( ins.src_reg == 10U || ins.dst_reg == 10U ) {
      if( cls == 0U || cls == 1U || cls == 2U || cls == 3U ) return 0;
      /* sBPF V2 moved memory instruction classes (0x?c, 0x?7, 0x?f) */
      if( FD_VM_SBPF_MOVE_MEMORY_IX_CLASSES( v->sbpf_version ) ) return 0;
    }
  }
  return 1;
}

static int
trjitt_exec_native_prog( fd_vm_t *                 v,
                         TrjittHostProgram const * prog,
                         trjitt_fn_t               direct_fn,
                         fd_vm_trjitt_tls_t *      tls ) {
  ulong const entry_cu = v->cu;
  ulong const stack_sz = FD_VM_STACK_MAX;
  ulong const heap_sz  = v->heap_max;

  int const use_scratch = (v->stack_clean == 0UL && v->heap_clean == 0UL);
  fd_vm_trjitt_scratch_t * sc = NULL;
  uchar * stack_ptr = v->stack;
  uchar * heap_ptr  = v->heap;

  /* NULL for lazy and compact code: see trjitt_exec_prog */
  if( !direct_fn ) direct_fn = g_trjitt.fn_fn_ptr( prog );
  ulong const jstack_sz = direct_fn ? FD_TRJITT_JSTACK_SZ : FD_TRJITT_JSTACK_LIB_SZ;

  ulong const saved_stack_haddr = v->region_haddr[ FD_VM_STACK_REGION ];
  ulong const saved_heap_haddr  = v->region_haddr[ FD_VM_HEAP_REGION  ];

  if( FD_LIKELY( use_scratch ) ) {
    sc = trjitt_acquire_scratch( tls, tls ? tls->depth : 0UL, stack_sz, heap_sz, jstack_sz );
    if( FD_LIKELY( sc != NULL ) ) {
      stack_ptr = sc->stack;
      heap_ptr  = sc->heap;
      v->region_haddr[ FD_VM_STACK_REGION ] = (ulong)stack_ptr;
      v->region_ld_sz[ FD_VM_STACK_REGION ] = (uint)stack_sz;
      v->region_st_sz[ FD_VM_STACK_REGION ] = (uint)stack_sz;
      v->stack_clean                        = stack_sz;

      v->region_haddr[ FD_VM_HEAP_REGION  ] = (ulong)heap_ptr;
      v->region_ld_sz[ FD_VM_HEAP_REGION  ] = (uint)heap_sz;
      v->region_st_sz[ FD_VM_HEAP_REGION  ] = (uint)heap_sz;
      v->heap_clean                         = heap_sz;
    } else {
      fd_vm_mem_init_full( v );
    }
  } else {
    /* Unit test pre-populated vm->stack or vm->heap: grow remaining tail in place */
    fd_vm_stack_grow( v, stack_sz );
    fd_vm_heap_grow ( v, heap_sz  );
  }

  /* Everything the program dirties has to be zero again before the next
     one runs.  Looking at all of the stack and heap for that costs more
     than most programs do, so the dirty part is bounded instead:

       - The stack and heap are open to stores only up to a limit that
         starts at what the program needed lately.  A store past it extends it,
         through a callback if native code made it, through
         fd_vm_mem_haddr_slow if a syscall did.

       - The one kind of store native code does not check against the
         limit is to the current function's own stack frame, at a fixed
         offset from r10.  How many frames there were shows in what the
         calls left on the native stack.

     Not for bytecode that moves r10 itself (sBPF v1 and v2), where a
     frame is not at a fixed place, or if the layout of native call
     frames is not known. */
#if defined(__x86_64__)
  uint const frame_sz   = direct_fn
                            ? (prog ? g_trjitt.frame_sz   : __atomic_load_n( &g_trjitt.shared_code->frame_sz, __ATOMIC_ACQUIRE ))
                            : __atomic_load_n( &g_trjitt.lazy_frame_sz, __ATOMIC_ACQUIRE );
  uint const frame_base = direct_fn
                            ? (prog ? g_trjitt.frame_base : g_trjitt.shared_code->frame_base)
                            : g_trjitt.lazy_frame_base;
  int  const bounded    = sc && frame_sz && !FD_VM_SBPF_MANUAL_STACK_FRAME_BUMP( v->sbpf_version );
#else
  int  const bounded    = 0;
#endif
  ulong const open_key = trjitt_open_key( v );
  fd_vm_trjitt_open_memo_t * memo = bounded ? trjitt_open_memo( tls, open_key ) : NULL;
  ulong const stack_open = bounded ? fd_ulong_min( memo->stack_open, stack_sz ) : stack_sz;
  ulong const heap_open  = bounded ? fd_ulong_min( memo->heap_open,  heap_sz  ) : heap_sz;
  if( FD_LIKELY( bounded ) ) {
    v->region_st_sz[ FD_VM_STACK_REGION ] = (uint)stack_open;
    v->region_st_sz[ FD_VM_HEAP_REGION  ] = (uint)heap_open;
  }

  fd_exec_payer_t * const payer_tls = fd_exec_payer_tls;
  uint const has_lazy_read = direct_fn
                               ? (prog ? g_trjitt.has_lazy_read : (g_trjitt.shared_code ? g_trjitt.shared_code->has_lazy_read : 0U))
                               : 0U;
  uint const lazy_read = ( payer_tls && has_lazy_read ) ? 1U : 0U;
  if( FD_UNLIKELY( payer_tls && !lazy_read && v->acc_region_metas ) ) {
    /* Older JIT library (or CabiLazy) without EXT_REGION_LAZY_READ:
       conservatively mark all region[1] accounts passed to this VM as
       read so Tier-1/Tier-3 validation never produces a false positive. */
    for( uint j = 0U; j < v->input_mem_regions_cnt; j++ ) {
      ulong m = v->input_mem_regions[ j ].acc_region_meta_idx;
      if( m != ULONG_MAX && v->input_mem_regions[ j ].region_sz > 0U ) {
        fd_exec_payer_data_read_all( v->acc_region_metas[ m ].acc );
      }
    }
  }

  fd_vm_trjitt_inv_t inv;
  inv.vm               = v;
  inv.bounded          = (uint)bounded;
  inv.lazy_read        = lazy_read;
  inv.syscall_cu_spent = 0UL;
  inv.cow_cnt          = 0U;
  inv.region0_in_ext   = 0U;
  inv.la48_ok          = 1U;
  inv.mem_direct       = (v->syscall_set & FD_SBPF_SYSCALL_BASE) && !v->dump_syscall_to_pb && !g_trjitt.mem_check;
  inv.mem_hint[ 0 ]    = inv.mem_hint[ 1 ] = inv.mem_hint[ 2 ] = 0U;

  uint const n_reg = v->input_mem_regions_cnt;
  TrjittExtRegion * region_mem = inv.inline_regions;
  if( FD_UNLIKELY( n_reg > FD_TRJITT_INLINE_REGIONS_MAX ) ) {
    region_mem = (TrjittExtRegion *)malloc( ((size_t)n_reg + FD_TRJITT_REGION_LEAD) * sizeof(TrjittExtRegion) );
    if( FD_UNLIKELY( !region_mem ) ) {
      if( sc ) {
        v->region_haddr[ FD_VM_STACK_REGION ] = saved_stack_haddr;
        v->region_haddr[ FD_VM_HEAP_REGION  ] = saved_heap_haddr;
        v->region_ld_sz[ FD_VM_STACK_REGION ] = 0U; v->region_st_sz[ FD_VM_STACK_REGION ] = 0U; v->stack_clean = 0UL;
        v->region_ld_sz[ FD_VM_HEAP_REGION  ] = 0U; v->region_st_sz[ FD_VM_HEAP_REGION  ] = 0U; v->heap_clean  = 0UL;
      }
      return fd_vm_exec_notrace_interp( v );
    }
  }
  inv.regions = region_mem + FD_TRJITT_REGION_LEAD;

  memcpy( inv.ctx.regs, v->reg, FD_VM_REG_CNT * sizeof(uint64_t) );
  inv.ctx.cu                 = (int64_t)v->cu;
  inv.ctx.exit_code          = 0U;
  inv.ctx.syscall_id         = 0U;
  inv.ctx.rodata_ptr         = (uint8_t *)(uintptr_t)v->rodata;
  inv.ctx.rodata_len         = v->rodata_sz;
  inv.ctx.stack_ptr          = stack_ptr;
  inv.ctx.stack_len          = stack_sz;
  inv.ctx.heap_ptr           = heap_ptr;
  inv.ctx.heap_len           = heap_sz;
  inv.ctx.rodata_vaddr       = (v->sbpf_version >= 3UL) ? 0UL : FD_VM_MEM_MAP_PROGRAM_REGION_START;
  inv.ctx.syscall_trampoline = trjitt_syscall_callback;
  inv.ctx.user_data          = NULL; /* Reserved for trjitt_host_enable_inline_mem! */
  inv.ctx.halt_pc            = ( inv.mem_direct && !inv.lazy_read ) ? FD_TRJITT_ANSWER_MEM : 0UL;
  inv.ctx.stack_wptr         = stack_ptr;
  inv.ctx.stack_wlen         = stack_open;
  inv.ctx.heap_wptr          = heap_ptr;
  inv.ctx.heap_wlen          = heap_open;
  inv.ctx.fault_vaddr        = 0UL;
  inv.ctx.fault_len          = 0U;
  inv.ctx.fault_kind         = TRJITT_FAULT_NONE;

  inv.hole_cnt = fd_exec_payer_hidden_all( fd_exec_payer_tls, inv.hole_region, inv.hole_vaddr, inv.hole_slot );
  trjitt_refresh_all_regions( &inv );
  if( FD_UNLIKELY( g_trjitt.layout_log ) ) trjitt_log_layout( &inv );

  /* Direct unchecked native entry dispatch when all buffers lie inside LA48 (< 2^47),
     bypassing trjitt_host_exec's duplicate O(N) ext_regions validation scan! */
  if( direct_fn != NULL ) {
    if( FD_UNLIKELY( !inv.la48_ok ||
                     !trjitt_ptr_below_la48( &inv.ctx, sizeof(inv.ctx) ) ||
                     !trjitt_ptr_below_la48( inv.ctx.rodata_ptr, inv.ctx.rodata_len ) ||
                     !trjitt_ptr_below_la48( stack_ptr, stack_sz ) ||
                     !trjitt_ptr_below_la48( heap_ptr,  heap_sz  ) ||
                     (inv.ctx.ext_regions_count > 0UL &&
                      !trjitt_ptr_below_la48( inv.ctx.ext_regions_ptr,
                                              inv.ctx.ext_regions_count * sizeof(TrjittExtRegion) )) ) ) {
      direct_fn = NULL;
    }
  }

  /* Activate 5.31 ns inline assembly memory leaf whenever context has flat regions */
  if( inv.ctx.ext_regions_count == 0UL && prog &&
      !v->dump_syscall_to_pb &&
      (v->syscall_set & FD_SBPF_SYSCALL_BASE) ) {
    (void)g_trjitt.fn_enable_inline_mem( &inv.ctx );
  }

  /* RCU reader guard is already held across handle lookup + invocation by
     trjitt_dispatch_keyed (P0.3); tls->depth tracks CPI scratch frame index. */
  if( FD_LIKELY( tls != NULL ) ) {
    tls->depth++;
  }

  int64_t rc;
  if( FD_LIKELY( direct_fn != NULL ) ) {
#if defined(__x86_64__)
    if( FD_LIKELY( bounded ) ) {
      inv.ctx.syscall_trampoline = trjitt_callback_on_host_stack;
      trjitt_call_on_stack( direct_fn, &inv.ctx, sc->jstack + sc->jstack_sz );
    } else
#endif
    direct_fn( &inv.ctx );
    rc = (int64_t)inv.ctx.exit_code;
  } else if( prog ) {
#if defined(__x86_64__)
    if( FD_LIKELY( bounded ) ) {
      inv.prog                   = prog;
      inv.ctx.syscall_trampoline = trjitt_callback_on_host_stack;
      trjitt_call_on_stack( trjitt_exec_prog, &inv.ctx, sc->jstack + sc->jstack_sz );
      rc = inv.prog_rc;
    } else
#endif
    rc = g_trjitt.fn_exec( prog, &inv.ctx );
    /* It stopped for want of memory for more code, in the middle: what
       it wrote is not undone, so nothing else can take over */
    if( FD_UNLIKELY( rc < 0L && inv.ctx.exit_code == UINT_MAX ) ) FD_LOG_ERR(( "out of memory for native code" ));
  } else {
    rc = -1L;
  }

  if( FD_LIKELY( tls != NULL ) ) {
    tls->depth--;
  }

  if( FD_UNLIKELY( region_mem != inv.inline_regions ) ) free( region_mem );

  if( FD_LIKELY( sc != NULL ) ) {
    long  clean_t0    = fd_tickcount();
    ulong stack_dirty = stack_sz;
    ulong heap_dirty  = heap_sz;
#if defined(__x86_64__)
    if( FD_LIKELY( bounded ) ) {
      /* The library's own C frames can have larger holes */
      uchar * jtop = sc->jstack + sc->jstack_sz;
      ulong   used = trjitt_jstack_used( jtop, direct_fn ? FD_TRJITT_JSTACK_GAP : FD_TRJITT_JSTACK_WINDOW );
      ulong frames = used == ULONG_MAX ? FD_VM_MAX_CALL_DEPTH : 1UL + fd_ulong_sat_sub( used, frame_base ) / frame_sz;
      stack_dirty = fd_ulong_max( frames * FD_VM_STACK_FRAME_SZ, fd_ulong_max( inv.ctx.stack_wlen, v->region_st_sz[ FD_VM_STACK_REGION ] ) );
      stack_dirty = fd_ulong_min( stack_dirty, stack_sz );
      heap_dirty  = fd_ulong_max( inv.ctx.heap_wlen, v->region_st_sz[ FD_VM_HEAP_REGION ] );
      if( FD_UNLIKELY( g_trjitt.scratch_check ) ) {
        ulong jstack_at = trjitt_find_nonzero( jtop - FD_TRJITT_JSTACK_WINDOW, 0UL, FD_TRJITT_JSTACK_WINDOW );
        if( FD_UNLIKELY( jstack_at < FD_TRJITT_JSTACK_WINDOW ) ) FD_LOG_CRIT(( "native stack written %lu bytes down, %lu found", FD_TRJITT_JSTACK_WINDOW - jstack_at, used ));
        ulong stack_at = trjitt_find_nonzero( sc->stack, stack_dirty, stack_sz );
        ulong heap_at  = trjitt_find_nonzero( sc->heap,  heap_dirty,  heap_sz  );
        if( FD_UNLIKELY( stack_at < stack_sz ) ) FD_LOG_CRIT(( "stack byte %lu dirty, bound %lu (%lu frames)", stack_at, stack_dirty, frames ));
        if( FD_UNLIKELY( heap_at  < heap_sz  ) ) FD_LOG_CRIT(( "heap byte %lu dirty, bound %lu", heap_at, heap_dirty ));
      }
    }
#endif
    ulong stack_used = trjitt_clean_zero_aligned( sc->stack, stack_dirty );
    ulong heap_used  = trjitt_clean_zero_aligned( sc->heap,  heap_dirty  );
    if( FD_LIKELY( bounded && memo->key == open_key ) ) { /* a program it invoked may have taken the entry */
      ulong stack_ext = fd_ulong_max( inv.ctx.stack_wlen, v->region_st_sz[ FD_VM_STACK_REGION ] );
      ulong heap_ext  = fd_ulong_max( inv.ctx.heap_wlen,  v->region_st_sz[ FD_VM_HEAP_REGION  ] );
      memo->stack_open = trjitt_open_next( stack_used, stack_ext > stack_open ? stack_ext : 0UL );
      memo->heap_open  = trjitt_open_next( heap_used,  heap_ext  > heap_open  ? heap_ext  : 0UL );
    }
#if defined(__x86_64__)
    if( FD_UNLIKELY( g_trjitt.scratch_check ) ) {
      ulong stack_at = trjitt_find_nonzero( sc->stack, 0UL, sc->stack_cap );
      ulong heap_at  = trjitt_find_nonzero( sc->heap,  0UL, sc->heap_cap  );
      if( FD_UNLIKELY( stack_at < sc->stack_cap || heap_at < sc->heap_cap ) ) FD_LOG_CRIT(( "not zero after clearing: stack byte %lu of %lu, heap byte %lu of %lu", stack_at, sc->stack_cap, heap_at, sc->heap_cap ));
    }
#endif
    tls->stat_scratch_clean_ticks += (ulong)(fd_tickcount() - clean_t0);
    tls->stat_scratch_bytes       += stack_dirty + heap_dirty;
    v->region_haddr[ FD_VM_STACK_REGION ] = saved_stack_haddr;
    v->region_ld_sz[ FD_VM_STACK_REGION ] = 0U;
    v->region_st_sz[ FD_VM_STACK_REGION ] = 0U;
    v->stack_clean                        = 0UL;

    v->region_haddr[ FD_VM_HEAP_REGION  ] = saved_heap_haddr;
    v->region_ld_sz[ FD_VM_HEAP_REGION  ] = 0U;
    v->region_st_sz[ FD_VM_HEAP_REGION  ] = 0U;
    v->heap_clean                         = 0UL;
  }

  /* Fallback cleanly to C interpreter if host mapping lay outside LA48 (< 2^47) */
  if( FD_UNLIKELY( rc < 0 ) ) {
    return fd_vm_exec_notrace_interp( v );
  }

  TRJITT_COUNT( tls, stat_native_calls );

  memcpy( v->reg, inv.ctx.regs, FD_VM_REG_CNT * sizeof(ulong) );
  v->cu = inv.ctx.cu > 0 ? (ulong)inv.ctx.cu : 0UL;
  v->pc = inv.ctx.halt_pc;

  ulong const spent_non_sys = (entry_cu >= v->cu + inv.syscall_cu_spent)
                                ? (entry_cu - v->cu - inv.syscall_cu_spent)
                                : 0UL;

  switch( (uint)rc ) {
  case TRJITT_HOST_EXIT_OK:
    v->ic = spent_non_sys;
    return FD_VM_SUCCESS;
  case TRJITT_HOST_EXIT_OOC:
    v->cu = 0UL;
    v->ic = (entry_cu >= inv.syscall_cu_spent) ? (entry_cu - inv.syscall_cu_spent) : 0UL;
    return FD_VM_ERR_EBPF_EXCEEDED_MAX_INSTRUCTIONS;
  case TRJITT_HOST_EXIT_DIV_ZERO:
    v->ic = spent_non_sys;
    return (inv.ctx.fault_kind == TRJITT_FAULT_DIV_OVERFLOW)
             ? FD_VM_ERR_EBPF_DIVIDE_OVERFLOW
             : FD_VM_ERR_EBPF_DIVIDE_BY_ZERO;
  case TRJITT_HOST_EXIT_ACCESS_VIOL:
    v->ic               = spent_non_sys;
    v->segv_vaddr       = inv.ctx.fault_vaddr;
    v->segv_access_len  = inv.ctx.fault_len;
    v->segv_access_type = (inv.ctx.fault_kind == TRJITT_FAULT_STORE_AV)
                            ? FD_VM_ACCESS_TYPE_ST
                            : FD_VM_ACCESS_TYPE_LD;
    if( FD_UNLIKELY( inv.hole_cnt ) ) {
      uint h = trjitt_find_hole_hit( &inv, v->segv_vaddr, v->segv_access_len );
      if( FD_UNLIKELY( h != UINT_MAX ) ) {
        fd_exec_payer_tls->fault_mask |= 1U << inv.hole_slot[ h ];
        fd_exec_payer_tls->fault       = 1;
      }
    }
    return fd_vm_generate_access_violation( v->segv_vaddr, v->sbpf_version );
  case TRJITT_HOST_EXIT_CALL_DEPTH:
    v->ic = spent_non_sys;
    return FD_VM_ERR_EBPF_CALL_DEPTH_EXCEEDED;
  case TRJITT_HOST_EXIT_INVALID_CALL:
    v->ic = spent_non_sys;
    if( v->pc < v->text_cnt && (v->text[ v->pc ] & 0xFFUL) == 0x8dUL ) {
      return FD_VM_ERR_EBPF_CALL_OUTSIDE_TEXT_SEGMENT;
    }
    return FD_VM_ERR_EBPF_UNSUPPORTED_INSTRUCTION;
  case TRJITT_HOST_EXIT_OVERRUN:
    v->ic = spent_non_sys;
    return FD_VM_ERR_EBPF_EXECUTION_OVERRUN;
  case TRJITT_HOST_EXIT_SYSCALL_ABORT:
    v->ic = spent_non_sys;
    return FD_VM_ERR_EBPF_SYSCALL_ERROR;
  default:
    return FD_VM_ERR_EBPF_VERIFIER_ERROR;
  }
}

/* ============================================================================
 * Unified Tiered & Synchronous Execution Dispatcher
 * ============================================================================ */

static uint32_t
trjitt_mode_to_flags( int mode ) {
  switch( mode ) {
  case FD_VM_TRJITT_MODE_QUICK:   return TRJITT_HOST_FLAG_QUICK;
  case FD_VM_TRJITT_MODE_COMPACT: return TRJITT_HOST_FLAG_COMPACT;
  case FD_VM_TRJITT_MODE_LAZY:    return TRJITT_HOST_FLAG_LAZY;
  case FD_VM_TRJITT_MODE_FULL:    default: return 0U;
  }
}

static inline void
trjitt_rcu_leave_and_maybe_reap( fd_vm_trjitt_tls_t * tls ) {
  trjitt_rcu_read_leave( tls );
  if( FD_UNLIKELY( g_trjitt.num_workers == 0U &&
                   (!tls || tls->rcu_depth == 0UL) &&
                   __atomic_load_n( &g_trjitt.retired_head, __ATOMIC_RELAXED ) != NULL ) ) {
    trjitt_reap_retired_rcu();
  }
}

static TrjittHostProgram *
trjitt_compile_vm_lazy( fd_vm_t const * v,
                        uint            max_call_depth ) {
  if( FD_UNLIKELY( !v->text || !v->text_sz || (v->text_sz & 7UL) != 0UL ) ) return NULL;

  uint sys_keys[ FD_SBPF_SYSCALL_SLOT_CNT ];
  uint sys_cnt = 0U;
  for( uint k = 0U; k < (uint)FD_SBPF_SYSCALL_SLOT_CNT; k++ ) {
    fd_vm_syscall_t const * s = fd_vm_syscall_tbl + k;
    if( s->gate & v->syscall_set ) sys_keys[ sys_cnt++ ] = s->key;
  }

  uint * fp_tmp = NULL;
  ulong  fp_cnt = 0UL;
  if( v->sbpf_version < 3UL ) {
    ulong cap_pairs = 1UL + (v->calldests ? fd_sbpf_calldests_cnt( v->calldests ) : 0UL);
    fp_tmp = (uint *)malloc( (size_t)(2UL * cap_pairs * sizeof(uint)) );
    if( FD_UNLIKELY( !fp_tmp ) ) return NULL;
    ulong m = 0UL;
    fp_tmp[ m++ ] = FD_SBPF_ENTRYPOINT_HASH;
    fp_tmp[ m++ ] = (uint)v->entry_pc;
    if( v->calldests ) {
      for( ulong pc = fd_sbpf_calldests_const_iter_init( v->calldests );
           !fd_sbpf_calldests_const_iter_done( pc );
           pc = fd_sbpf_calldests_const_iter_next( v->calldests, pc ) ) {
        if( FD_LIKELY( pc < v->text_cnt && (m / 2UL) < cap_pairs ) ) {
          fp_tmp[ m++ ] = fd_pchash( (uint)pc );
          fp_tmp[ m++ ] = (uint)pc;
        }
      }
    }
    fp_cnt = m / 2UL;
  }

  TrjittHostConfig cfg = {
    .text_vaddr              = FD_VM_MEM_MAP_PROGRAM_REGION_START + v->text_off,
    .max_call_depth          = max_call_depth,
    .stack_frame_size        = (uint32_t)FD_VM_STACK_FRAME_SZ,
    .enable_stack_frame_gaps = 0U,
    .flags                   = TRJITT_HOST_FLAG_LAZY,
    .order                   = NULL,
  };

  TrjittHostProgram * prog = NULL;
  int64_t rc = g_trjitt.fn_compile_reg(
      (uchar const *)v->text,
      v->text_sz,
      v->entry_pc,
      (uint32_t)v->sbpf_version,
      &cfg,
      sys_cnt ? sys_keys : NULL,
      (uint64_t)sys_cnt,
      fp_cnt ? fp_tmp : NULL,
      (uint64_t)fp_cnt,
      &prog );
  free( fp_tmp );
  return (rc == 0 && prog != NULL) ? prog : NULL;
}

/* Executes a mega-ELF (>= lazy_slot_threshold sBPF slots) using a strictly
   thread-private CabiLazy handle cached in tls->lazy_cache.  Zero cross-tile
   locks, zero cross-tile data/instruction races, and zero monolithic 20+ MB
   Quick/Full compiles.  Returns 1 if handled (result in *out_err), 0 to fall
   back to the normal path. */
static int
trjitt_tls_lazy_exec( fd_vm_trjitt_tls_t * tls,
                      fd_vm_t *            v,
                      uchar const          code_sha256[ static 32 ],
                      uint                 max_call_depth,
                      int *                out_err ) {
  if( FD_UNLIKELY( !tls || !__atomic_load_n( &g_trjitt.lib_loaded, __ATOMIC_ACQUIRE ) ||
                   g_trjitt.sealed || !g_trjitt.fn_compile_reg || !g_trjitt.fn_exec ) ) {
    return 0;
  }

  uchar const chk_align = (uchar)!v->is_deprecated;
  uchar const chk_size  = (uchar)!v->is_deprecated;
  fd_vm_trjitt_tls_lazy_t * hit = NULL;
  fd_vm_trjitt_tls_lazy_t * victim = NULL;
  ulong victim_age = ULONG_MAX;

  for( uint i = 0U; i < FD_TRJITT_TLS_LAZY_CAP; i++ ) {
    fd_vm_trjitt_tls_lazy_t * slot = &tls->lazy_cache[ i ];
    if( slot->valid &&
        slot->text_sz        == v->text_sz      &&
        slot->text_off       == v->text_off     &&
        slot->entry_pc       == v->entry_pc     &&
        slot->sbpf_version   == v->sbpf_version &&
        slot->syscall_set    == v->syscall_set  &&
        slot->max_call_depth == max_call_depth  &&
        slot->check_align    == chk_align       &&
        slot->check_size     == chk_size        &&
        !memcmp( slot->code_sha256, code_sha256, 32UL ) ) {
      hit = slot;
      break;
    }
    if( !slot->valid ) {
      if( !victim || victim->valid ) victim = slot;
    } else if( slot->in_use == 0U && slot->last_use < victim_age ) {
      if( !victim || victim->valid ) {
        victim     = slot;
        victim_age = slot->last_use;
      }
    }
  }

  if( FD_UNLIKELY( !hit ) ) {
    if( FD_UNLIKELY( !victim ) ) return 0; /* all 16 slots actively on CPI stack */
    if( victim->valid && victim->prog && g_trjitt.fn_free ) {
      g_trjitt.fn_free( victim->prog );
    }
    memset( victim, 0, sizeof(*victim) );
    memcpy( victim->code_sha256, code_sha256, 32UL );
    victim->text_sz        = v->text_sz;
    victim->text_off       = v->text_off;
    victim->entry_pc       = v->entry_pc;
    victim->sbpf_version   = v->sbpf_version;
    victim->syscall_set    = v->syscall_set;
    victim->max_call_depth = max_call_depth;
    victim->check_align    = chk_align;
    victim->check_size     = chk_size;
    victim->valid          = 1U;

    TrjittHostProgram * prog = trjitt_compile_vm_lazy( v, max_call_depth );
    if( FD_LIKELY( prog != NULL ) ) {
      victim->prog = prog;
      __atomic_fetch_add( &g_trjitt.stat_lazy_compiles, 1UL, __ATOMIC_RELAXED );
    } else {
      victim->rejected = 1U;
    }
    hit = victim;
  }

  hit->last_use = ++tls->lazy_clock;
  if( FD_UNLIKELY( hit->rejected || !hit->prog ) ) {
    TRJITT_COUNT( tls, stat_tier0_interp_calls );
    *out_err = fd_vm_exec_notrace_interp( v );
    return 1;
  }

  ulong before_bytes = g_trjitt.fn_live_code_len ? g_trjitt.fn_live_code_len( hit->prog ) : 0UL;
  hit->in_use++;
  int err = trjitt_exec_native_prog( v, hit->prog, NULL, tls );
  hit->in_use--;
  ulong after_bytes  = g_trjitt.fn_live_code_len ? g_trjitt.fn_live_code_len( hit->prog ) : 0UL;
  if( after_bytes > before_bytes ) {
    __atomic_fetch_add( &g_trjitt.stat_code_bytes, after_bytes - before_bytes, __ATOMIC_RELAXED );
  }
  TRJITT_COUNT( tls, stat_lazy_calls );
  *out_err = err;
  return 1;
}

static int
trjitt_dispatch_keyed( fd_vm_t *                       v,
                       struct fd_progcache_rec const * rec,
                       fd_pubkey_t const *             prog_key,
                       ulong                           deploy_slot,
                       ulong                           feature_slot ) {
  int const mode = trjitt_mode();
  if( mode == FD_VM_TRJITT_MODE_INTERP ) {
    return fd_vm_exec_notrace_interp( v );
  }

  fd_vm_trjitt_tls_t * tls = trjitt_get_tls();
  TRJITT_COUNT( tls, stat_total_calls );

  if( FD_UNLIKELY( !trjitt_can_run_native( v ) ) ) {
    TRJITT_COUNT( tls, stat_tier0_interp_calls );
    return fd_vm_exec_notrace_interp( v );
  }

  /* Mega-ELF auto-tiering (>= EMBERDANCER_LAZY_SLOTS, default 500k slots):
     bypass monolithic Quick/Full compilation and run via a thread-private
     CabiLazy instance (zero cross-tile lock contention or I-cache races). */
  uint const max_call_depth = (uint)FD_VM_MAX_CALL_DEPTH;
  if( FD_UNLIKELY( mode == FD_VM_TRJITT_MODE_TIERED &&
                   g_trjitt.lazy_slot_threshold > 0UL &&
                   v->text_cnt >= g_trjitt.lazy_slot_threshold &&
                   !g_trjitt.sealed && tls != NULL ) ) {
    uchar code_sha256[ 32 ];
    fd_vm_trjitt_entry_t * dummy_entry = NULL;
    ulong                  dummy_gen   = 0UL;
    (void)trjitt_compute_code_sha256( v, rec, tls, max_call_depth, code_sha256, &dummy_entry, &dummy_gen );
    int lazy_err = FD_VM_SUCCESS;
    if( FD_LIKELY( trjitt_tls_lazy_exec( tls, v, code_sha256, max_call_depth, &lazy_err ) ) ) {
      return lazy_err;
    }
  }

  /* The RCU reader epoch is entered before the table lookup and before
     e->active_prog is read, and left only after native execution
     returns, so a retired mapping cannot be freed under a running call. */
  trjitt_rcu_read_enter( tls );

  ulong                  e_gen = 0UL;
  fd_vm_trjitt_entry_t * e     = trjitt_table_find_or_insert(
      prog_key, rec, tls, deploy_slot, feature_slot, v, max_call_depth, &e_gen );
  if( FD_UNLIKELY( !e ) ) {
    trjitt_rcu_leave_and_maybe_reap( tls );
    TRJITT_COUNT( tls, stat_tier0_interp_calls );
    return fd_vm_exec_notrace_interp( v );
  }

  ulong const entry_cu = v->cu;

  /* ---- ZERO-STALL 3-TIER MODE (PRODUCTION DEFAULT) ---- */
  if( FD_LIKELY( mode == FD_VM_TRJITT_MODE_TIERED ) ) {
    TrjittHostProgram * prog = __atomic_load_n( &e->active_prog, __ATOMIC_ACQUIRE );
    /* prog is this program's code only if the entry still carries the
       generation the lookup validated.  Eviction bumps the generation
       before it detaches active_prog, so an unchanged generation here
       means prog was loaded before any recycling began, and the RCU
       guard keeps it mapped until this call returns. */
    if( FD_UNLIKELY( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) != e_gen ) ) {
      trjitt_rcu_leave_and_maybe_reap( tls );
      TRJITT_COUNT( tls, stat_tier0_interp_calls );
      return fd_vm_exec_notrace_interp( v );
    }
    if( FD_LIKELY( prog != NULL ) ) {
      int err = trjitt_exec_native_prog( v, prog, NULL, tls );

      /* Once promoted to Tier-2 FULL_READY, keep the entry cache line 100%
         MESI-Shared across all worker cores with zero atomic RMW writes! */
      if( FD_UNLIKELY( __atomic_load_n( &e->compile_state, __ATOMIC_RELAXED ) == FD_TRJITT_CSTATE_QUICK_READY ) ) {
        ulong used_cu = (entry_cu >= v->cu) ? (entry_cu - v->cu) : entry_cu;
        ulong tot_cu  = __atomic_add_fetch( &e->cum_cu,   used_cu, __ATOMIC_RELAXED );
        ulong calls   = __atomic_add_fetch( &e->call_cnt, 1UL,     __ATOMIC_RELAXED );
        if( g_trjitt.num_workers > 0U &&
            (tot_cu >= g_trjitt.tier2_cu_threshold ||
             calls  >= g_trjitt.tier2_calls_threshold) ) {
          uint expected = FD_TRJITT_CSTATE_QUICK_READY;
          if( __atomic_compare_exchange_n( &e->compile_state, &expected, FD_TRJITT_CSTATE_QUEUED_FULL, 0,
                                           __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
            trjitt_enqueue_bg_nonblocking( e, e_gen, 1 /* is_full_promo */ );
          }
        }
      }
      trjitt_rcu_leave_and_maybe_reap( tls );
      return err;
    }

    /* Cold Tier-0 hit: enqueue non-blocking background Quick compile (0.00 us stall!)
       and execute immediately on Firedancer's C interpreter! */
    uint cstate = __atomic_load_n( &e->compile_state, __ATOMIC_ACQUIRE );
    if( g_trjitt.num_workers > 0U && cstate == FD_TRJITT_CSTATE_UNQUEUED ) {
      ulong t0 = trjitt_wall_ns();
      uint expected = FD_TRJITT_CSTATE_UNQUEUED;
      if( __atomic_compare_exchange_n( &e->compile_state, &expected, FD_TRJITT_CSTATE_QUEUED_QUICK, 0,
                                       __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
        /* Capture this VM's bytecode into the entry only while the entry
           is still this program's: a recycled entry would otherwise get
           another program's code compiled under its name. */
        if( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) == e_gen &&
            trjitt_capture_entry_snapshot( e, v ) ) {
          trjitt_enqueue_bg_nonblocking( e, e_gen, 0 /* Quick */ );
        } else {
          __atomic_store_n( &e->compile_state, FD_TRJITT_CSTATE_UNQUEUED, __ATOMIC_RELEASE );
        }
      }
      ulong stall_ns = trjitt_wall_ns() - t0;
      trjitt_atomic_max( &g_trjitt.stat_max_exec_stall_ns, stall_ns );
    }

    trjitt_rcu_leave_and_maybe_reap( tls );
    TRJITT_COUNT( tls, stat_tier0_interp_calls );
    int err = fd_vm_exec_notrace_interp( v );
    ulong used_cu = (entry_cu >= v->cu) ? (entry_cu - v->cu) : entry_cu;
    __atomic_fetch_add( &e->cum_cu,   used_cu, __ATOMIC_RELAXED );
    __atomic_fetch_add( &e->call_cnt, 1UL,     __ATOMIC_RELAXED );
    return err;
  }

  /* ---- SYNCHRONOUS BENCHMARK MODES (quick / compact / lazy / full) ---- */
  TrjittHostProgram * prog = __atomic_load_n( &e->active_prog, __ATOMIC_ACQUIRE );
  if( FD_UNLIKELY( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) != e_gen ) ) {
    trjitt_rcu_leave_and_maybe_reap( tls );
    TRJITT_COUNT( tls, stat_tier0_interp_calls );
    return fd_vm_exec_notrace_interp( v );
  }
  if( FD_UNLIKELY( !prog ) ) {
    if( __atomic_load_n( &e->compile_state, __ATOMIC_ACQUIRE ) == FD_TRJITT_CSTATE_REJECTED ||
        FD_UNLIKELY( g_trjitt.sealed ) ) {
      trjitt_rcu_leave_and_maybe_reap( tls );
      TRJITT_COUNT( tls, stat_tier0_interp_calls );
      return fd_vm_exec_notrace_interp( v );
    }
    ulong const entry_gen = e_gen;
    pthread_mutex_lock( &g_trjitt.sync_compile_lock );
    prog = __atomic_load_n( &e->active_prog, __ATOMIC_ACQUIRE );
    if( !prog &&
        __atomic_load_n( &e->generation,    __ATOMIC_ACQUIRE ) == entry_gen &&
        __atomic_load_n( &e->compile_state, __ATOMIC_ACQUIRE ) != FD_TRJITT_CSTATE_REJECTED ) {
      ulong t0 = trjitt_wall_ns();
      if( trjitt_capture_entry_snapshot( e, v ) ) {
        prog = trjitt_compile_from_snapshot( e, trjitt_mode_to_flags( mode ) );
        trjitt_free_entry_snapshot( e );
      }
      ulong stall_ns = trjitt_wall_ns() - t0;
      trjitt_atomic_max( &g_trjitt.stat_max_exec_stall_ns, stall_ns );

      if( prog ) {
        ulong clen = g_trjitt.fn_code_len ? g_trjitt.fn_code_len( prog ) : 0UL;
        __atomic_store_n( &e->active_prog, prog, __ATOMIC_RELEASE );
        __atomic_store_n( &e->compile_state, FD_TRJITT_CSTATE_FULL_READY, __ATOMIC_RELEASE );
        if( mode == FD_VM_TRJITT_MODE_QUICK ) {
          __atomic_fetch_add( &g_trjitt.stat_quick_compiles, 1UL, __ATOMIC_RELAXED );
        } else if( mode == FD_VM_TRJITT_MODE_FULL ) {
          __atomic_fetch_add( &g_trjitt.stat_full_compiles,  1UL, __ATOMIC_RELAXED );
        } else {
          __atomic_fetch_add( &g_trjitt.stat_other_compiles, 1UL, __ATOMIC_RELAXED );
        }
        __atomic_fetch_add( &g_trjitt.stat_code_bytes, clen, __ATOMIC_RELAXED );
      } else {
        __atomic_store_n( &e->compile_state, FD_TRJITT_CSTATE_REJECTED, __ATOMIC_RELEASE );
      }
    }
    pthread_mutex_unlock( &g_trjitt.sync_compile_lock );

    if( FD_UNLIKELY( !prog ) ) {
      trjitt_rcu_leave_and_maybe_reap( tls );
      TRJITT_COUNT( tls, stat_tier0_interp_calls );
      return fd_vm_exec_notrace_interp( v );
    }
  }

  int err = trjitt_exec_native_prog( v, prog, NULL, tls );
  ulong used_cu = (entry_cu >= v->cu) ? (entry_cu - v->cu) : entry_cu;
  __atomic_fetch_add( &e->cum_cu,   used_cu, __ATOMIC_RELAXED );
  __atomic_fetch_add( &e->call_cnt, 1UL,     __ATOMIC_RELAXED );
  trjitt_rcu_leave_and_maybe_reap( tls );
  return err;
}

/* ============================================================================
 * Public Entrypoints
 * ============================================================================ */

/* Gives the thread a reader slot in the shared code region.  Returns 0
   if there is none. */
static int
trjitt_join_shared( fd_vm_trjitt_tls_t * tls ) {
  if( FD_UNLIKELY( !tls->jitcode_state ) ) {
    tls->jitcode_state = fd_vm_jitcode_exec_join( tls->jitcode, g_trjitt.shared_code, g_trjitt.shared_ctl ) ? 1 : -1;
  }
  return tls->jitcode_state > 0;
}

/* Interprets a call and notes the blocks it enters in tls->run */
static int
trjitt_exec_noted( fd_vm_t *            v,
                   fd_vm_trjitt_tls_t * tls ) {
  fd_instr_info_t const * instr = v->instr_ctx->instr;
  tls->run->kind = instr && instr->data_sz ? (uint)instr->data[ 0 ] : 256U;
  tls->run_busy  = 1; /* calls from inside this one, by CPI, are not noted */
  int err = fd_vm_exec_blocks_interp( v, tls->run );
  tls->run_busy  = 0;
  return err;
}

/* Compute units of a call that began with cu0, without those of the
   programs it called.  Its caller's callees now include it: outer is
   what they had used before. */
static inline ulong
trjitt_own_cu( fd_vm_t const *      v,
               fd_vm_trjitt_tls_t * tls,
               ulong                cu0,
               ulong                outer ) {
  ulong cu  = cu0 - fd_ulong_min( cu0, v->cu );
  ulong own = cu  - fd_ulong_min( cu, tls->callee_cu );
  tls->callee_cu = outer + cu;
  return own;
}

/* Runs a program from the shared code region, or interprets it if it
   has no native code there yet. */
static int
trjitt_exec_shared( fd_vm_t *                  v,
                    fd_progcache_rec_t const * rec ) {
  fd_vm_trjitt_tls_t * tls = trjitt_get_tls();
  TRJITT_COUNT( tls, stat_total_calls );

  /* A spilled program's record is not part of the record array: its slot
     is refilled on every use, so it is not worth compiling. */
  fd_progcache_join_t const * pc      = v->instr_ctx->runtime->progcache->join;
  ulong                       rec_idx = (ulong)( rec - pc->rec.ele );
  if( FD_UNLIKELY( !tls || !trjitt_join_shared( tls ) || rec_idx >= pc->rec.max || !trjitt_can_run_native( v ) ) ) {
    TRJITT_COUNT( tls, stat_tier0_interp_calls );
    return fd_vm_exec_notrace_interp( v );
  }

  /* In multi-tile unsandboxed / threaded mode where the JIT library is
     loaded in-process, mega-ELFs (>= lazy_slot_threshold slots) auto-tier
     to per-tile CabiLazy instances rather than stalling jit tiles on a
     20+ MB monolithic Quick compile in the shared code arena.  In sandboxed
     multi-process execrp tiles g_trjitt.lib_loaded is 0, preserving the
     strict seccomp boundary untouched. */
  if( FD_UNLIKELY( g_trjitt.lazy_slot_threshold > 0UL &&
                   v->text_cnt >= g_trjitt.lazy_slot_threshold &&
                   __atomic_load_n( &g_trjitt.lib_loaded, __ATOMIC_ACQUIRE ) &&
                   !g_trjitt.sealed ) ) {
    uint const max_call_depth = (uint)FD_VM_MAX_CALL_DEPTH;
    uchar code_sha256[ 32 ];
    fd_vm_trjitt_entry_t * dummy_entry = NULL;
    ulong                  dummy_gen   = 0UL;
    (void)trjitt_compute_code_sha256( v, rec, tls, max_call_depth, code_sha256, &dummy_entry, &dummy_gen );
    int lazy_err = FD_VM_SUCCESS;
    if( FD_LIKELY( trjitt_tls_lazy_exec( tls, v, code_sha256, max_call_depth, &lazy_err ) ) ) {
      return lazy_err;
    }
  }

  fd_vm_jitcode_exec_t * jc    = tls->jitcode;
  ulong const            cu0   = v->cu;
  ulong const            outer = tls->callee_cu;
  ulong                  idx;
  int                    err;
  tls->callee_cu = 0UL;
  fd_vm_jitcode_enter( jc );
  void const * entry = fd_vm_jitcode_lookup( jc, pc->rec.ele + rec_idx, rec_idx, v->syscall_set, &idx );
  if( FD_UNLIKELY( !entry ) ) {
    fd_vm_jitcode_leave( jc );
    TRJITT_COUNT( tls, stat_tier0_interp_calls );
    if( !tls->run_busy && fd_vm_jitcode_want_noted( jc, idx ) ) {
      err = trjitt_exec_noted( v, tls );
      fd_vm_jitcode_want_run( jc, rec, idx, tls->run );
    } else {
      err = fd_vm_exec_notrace_interp( v );
    }
    fd_vm_jitcode_interpreted( jc, rec, idx, trjitt_own_cu( v, tls, cu0, outer ) );
    return err;
  }
  if( FD_UNLIKELY( fd_vm_jitcode_sample( jc, idx ) && !tls->run_busy ) ) {
    err = trjitt_exec_noted( v, tls );
    fd_vm_jitcode_sampled( jc, rec, rec_idx, v->syscall_set, idx, trjitt_own_cu( v, tls, cu0, outer ), tls->run );
    fd_vm_jitcode_leave( jc );
    TRJITT_COUNT( tls, stat_tier0_interp_calls );
    return err;
  }
  trjitt_fn_t fn;
  memcpy( &fn, &entry, sizeof(fn) );
  err = trjitt_exec_native_prog( v, NULL, fn, tls );
  fd_vm_jitcode_ran( jc, idx, trjitt_own_cu( v, tls, cu0, outer ) );
  fd_vm_jitcode_leave( jc );
  return err;
}

int
fd_vm_trjitt_exec_progcache( fd_vm_t *                       vm,
                             struct fd_progcache_rec const * rec ) {
  if( FD_UNLIKELY( !rec ) ) return fd_vm_trjitt_exec_notrace( vm );
  if( FD_LIKELY( g_trjitt.shared_code ) ) return trjitt_exec_shared( vm, rec );
  return trjitt_dispatch_keyed( vm, rec, &rec->pair.prog, rec->deploy_slot, rec->feature_slot );
}

/* Code lines to fetch before a program is entered.  The blocks that most
   calls run come first in its code. */
#define FD_TRJITT_PREFETCH_LINES (16UL)

void
fd_vm_trjitt_prefetch( struct fd_progcache_rec const * rec ) {
  fd_vm_jitcode_t const * code = g_trjitt.shared_code;
  if( FD_UNLIKELY( !code ) ) return;
  uchar const * entry = fd_vm_jitcode_peek( code, rec );
  if( FD_UNLIKELY( !entry ) ) return;
  for( ulong k=0UL; k<FD_TRJITT_PREFETCH_LINES; k++ ) __builtin_prefetch( entry+64UL*k, 0, 2 );
}

void
fd_vm_trjitt_prewarm( struct fd_progcache const *     progcache,
                      struct fd_progcache_rec const * rec,
                      uint                            syscall_set ) {
  if( FD_UNLIKELY( !g_trjitt.shared_code || !progcache || !rec || !rec->data_gaddr || !rec->text_cnt ) ) return;
  if( FD_UNLIKELY( g_trjitt.lazy_slot_threshold > 0UL && rec->text_cnt >= g_trjitt.lazy_slot_threshold ) ) return;
  fd_progcache_join_t const * pc      = progcache->join;
  ulong                       rec_idx = (ulong)( rec - pc->rec.ele );
  if( FD_UNLIKELY( rec_idx >= pc->rec.max ) ) return;
  fd_vm_trjitt_tls_t * tls = trjitt_get_tls();
  if( FD_UNLIKELY( !tls || !trjitt_join_shared( tls ) ) ) return;
  fd_vm_jitcode_prewarm( tls->jitcode, pc->rec.ele + rec_idx, rec_idx, syscall_set );
}

void
fd_vm_trjitt_flush( void ) {
  fd_vm_trjitt_tls_t * tls = t_trjitt_tls;
  if( FD_LIKELY( tls && tls->jitcode_state==1 ) ) fd_vm_jitcode_flush( tls->jitcode );
}

int
fd_vm_trjitt_exec_notrace( fd_vm_t * vm ) {
  if( trjitt_mode() == FD_VM_TRJITT_MODE_INTERP ) {
    return fd_vm_exec_notrace_interp( vm );
  }
  fd_pubkey_t syn_key;
  trjitt_synthetic_key( vm, &syn_key );
  return trjitt_dispatch_keyed( vm, NULL, &syn_key, ULONG_MAX, ULONG_MAX );
}

int
fd_vm_trjitt_init_from_env( void ) {
  char const * lib_path = getenv( "EMBERDANCER_TRJITT_LIB" );
  if( !lib_path || !*lib_path ) lib_path = getenv( "TRJITT_LIB" );
  char const * mode_env = getenv( "EMBERDANCER_VM_MODE" );
  if( !mode_env || !*mode_env ) mode_env = getenv( "TRJITT_OPT_PRESET" );
  if( !lib_path || !*lib_path ) return 0;
  return fd_vm_trjitt_init( lib_path, mode_env,
                            (uint)trjitt_env_ulong( "EMBERDANCER_JIT_WORKERS", 3UL, 1UL, (ulong)FD_TRJITT_MAX_WORKERS ) );
}

int
fd_vm_trjitt_attach( fd_vm_jitcode_t const * code,
                     fd_vm_jitcode_ctl_t *   ctl ) {
  pthread_once( &g_trjitt_once, trjitt_init_once );
  g_trjitt.shared_code = code;
  g_trjitt.shared_ctl  = ctl;
  trjitt_prealloc_thread( FD_TRJITT_JSTACK_SZ );
  fd_vm_trjitt_tls_t * tls = trjitt_get_tls();
  if( FD_UNLIKELY( !tls || !trjitt_join_shared( tls ) ) ) {
    g_trjitt.shared_code = NULL;
    g_trjitt.shared_ctl  = NULL;
    return -1;
  }
  __atomic_store_n( &g_trjitt.mode, FD_VM_TRJITT_MODE_TIERED, __ATOMIC_RELEASE );
  return 0;
}

/* Compiler for the shared code region ********************************/

static TrjittHostProgram *
trjitt_compile_prog( fd_vm_jitcode_prog_t const * prog,
                     uint32_t                     flags ) {
  __typeof__( *((TrjittHostConfig *)NULL)->order ) order = { .starts = prog->order, .count = prog->order_cnt };
  uint keys[ FD_SBPF_SYSCALL_SLOT_CNT ];
  uint key_cnt = 0U;
  for( uint k = 0U; k < (uint)FD_SBPF_SYSCALL_SLOT_CNT; k++ ) {
    fd_vm_syscall_t const * s = fd_vm_syscall_tbl + k;
    if( s->gate & prog->syscall_set ) keys[ key_cnt++ ] = s->key;
  }
  TrjittHostConfig cfg = {
    .text_vaddr       = FD_VM_MEM_MAP_PROGRAM_REGION_START + prog->text_off,
    .max_call_depth   = (uint32_t)FD_VM_MAX_CALL_DEPTH,
    .stack_frame_size = (uint32_t)FD_VM_STACK_FRAME_SZ,
    .flags            = flags,
    .order            = prog->order_cnt ? &order : NULL,
  };
  TrjittHostProgram * out = NULL;
  int64_t rc = g_trjitt.fn_compile_reg( prog->text, prog->text_sz, prog->entry_pc, (uint32_t)prog->sbpf_version, &cfg,
                                        key_cnt ? keys : NULL, key_cnt,
                                        prog->func_pairs, prog->func_pairs_cnt, &out );
  return rc ? NULL : out;
}

static void *
trjitt_compiler_compile( void *                       ctx,
                         fd_vm_jitcode_prog_t const * prog,
                         uint                         tier,
                         uchar const **               code,
                         ulong *                      code_sz ) {
  (void)ctx;
  TrjittHostProgram * out = trjitt_compile_prog( prog, tier == FD_VM_JITCODE_TIER_FULL ? 0U : TRJITT_HOST_FLAG_QUICK );
  if( FD_UNLIKELY( !out ) ) return NULL;
  *code_sz = g_trjitt.fn_code_len( out );
  *code    = g_trjitt.fn_code_ptr( out );
  if( FD_UNLIKELY( !*code || !*code_sz ) ) {
    g_trjitt.fn_free( out );
    return NULL;
  }
  return out;
}

static void
trjitt_compiler_free( void * ctx,
                      void * handle ) {
  (void)ctx;
  g_trjitt.fn_free( (TrjittHostProgram *)handle );
}

/* Checks of a compiler library when it is loaded, by running small
   programs.  What they cover is not visible in the library's interface
   and differs between versions of it. */

#define INS( op, dst, src, off, imm ) ( (ulong)(op) | ((ulong)(dst)<<8) | ((ulong)(src)<<12) | ((ulong)(ushort)(short)(off)<<16) | ((ulong)(uint)(imm)<<32) )

/* A context for a program without account data, run by a probe */
static void
trjitt_probe_ctx( TrjittNativeCtx *            ctx,
                  fd_vm_jitcode_prog_t const * p,
                  uchar *                      stack ) {
  memset( ctx, 0, sizeof(TrjittNativeCtx) );
  ctx->regs[ 10 ]   = FD_VM_MEM_MAP_STACK_REGION_START + FD_VM_STACK_FRAME_SZ;
  ctx->cu           = 100000L;
  ctx->rodata_ptr   = (uint8_t *)(uintptr_t)p->text;
  ctx->rodata_len   = p->text_sz;
  ctx->rodata_vaddr = p->sbpf_version >= 3UL ? 0UL : FD_VM_MEM_MAP_PROGRAM_REGION_START;
  ctx->stack_ptr    = stack; ctx->stack_len  = FD_VM_STACK_MAX;
  ctx->stack_wptr   = stack; ctx->stack_wlen = FD_VM_STACK_MAX;
}

static TrjittExtRegion g_probe_region;
static uint            g_probe_callbacks;

static int64_t
trjitt_probe_callback( TrjittNativeCtx * ctx ) {
  g_probe_callbacks++;
  if( ctx->fault_kind != TRJITT_FAULT_STORE_AV ) { ctx->exit_code = TRJITT_HOST_EXIT_SYSCALL_ABORT; return 1L; }
  g_probe_region.len   = 64UL;
  g_probe_region.flags = TRJITT_EXT_REGION_WRITABLE;
  ctx->fault_vaddr = 0UL;
  ctx->fault_len   = 0U;
  ctx->fault_kind  = 0U;
  ctx->exit_code   = 0U;
  return 0L;
}

/* A store to a copy-on-write region, and one past the end of a growable
   or copy-on-write region, must ask the host and then go ahead: that is
   how a program resizes an account.  Libraries exist that report an
   access violation for the latter instead, with which a valid
   transaction fails.  Returns 1 if the library does it right. */
static int
trjitt_probe_growth( fd_vm_jitcode_compiler_t const * compiler ) {
  uchar * stack = trjitt_mmap_zero_la48( FD_VM_STACK_MAX );
  int     ok    = !!stack;
  for( uint variant = 0U; ok && variant < 12U; variant++ ) {
    uint const  tier  = (variant & 1U) ? FD_VM_JITCODE_TIER_FULL : FD_VM_JITCODE_TIER_QUICK;
    int  const  v3    = !!(variant & 2U);
    uint const  kind  = variant >> 2; /* 0: within copy-on-write, 1: past growable, 2: past copy-on-write */
    ulong const text[ 4 ] = {
      INS( FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 77 ),
      INS( FD_SBPF_OP_STXDW,     1, 2, kind ? 40 : 0, 0 ),
      INS( FD_SBPF_OP_LDXDW,     0, 1, kind ? 40 : 0, 0 ),
      INS( FD_SBPF_OP_EXIT,      0, 0, 0, 0 ),
    };
    fd_vm_jitcode_prog_t p = { .text = (uchar const *)text, .text_sz = sizeof(text), .sbpf_version = v3 ? 3UL : 0UL };
    uchar const *       code;
    ulong               code_sz;
    TrjittHostProgram * h = trjitt_compiler_compile( compiler->ctx, &p, tier, &code, &code_sz );
    if( FD_UNLIKELY( !h ) ) { ok = 0; break; }
    static uchar data[ 64 ] __attribute__((aligned(16)));
    memset( data, 0, sizeof(data) );
    g_probe_callbacks = 0U;
    g_probe_region    = (TrjittExtRegion){
      .vm_addr = FD_VM_MEM_MAP_INPUT_REGION_START, .len = 16UL, .host_ptr = data,
      .flags   = kind == 1U ? (TRJITT_EXT_REGION_WRITABLE | TRJITT_EXT_REGION_GROWABLE) : TRJITT_EXT_REGION_COW
    };
    TrjittNativeCtx ctx;
    trjitt_probe_ctx( &ctx, &p, stack );
    ctx.regs[ 1 ]          = FD_VM_MEM_MAP_INPUT_REGION_START;
    ctx.syscall_trampoline = trjitt_probe_callback;
    ctx.ext_regions_ptr    = &g_probe_region;
    ctx.ext_regions_count  = 1UL;
    int64_t rc = g_trjitt.fn_exec( h, &ctx );
    ok = rc == TRJITT_HOST_EXIT_OK && ctx.regs[ 0 ] == 77UL && g_probe_callbacks == 1U && data[ kind ? 40 : 0 ] == 77U;
    if( FD_UNLIKELY( !ok ) ) FD_LOG_WARNING(( "the JIT library does not support resizing accounts in place (variant %u: exit %ld, %u callbacks); it is too old", variant, (long)rc, g_probe_callbacks ));
    g_trjitt.fn_free( h );
  }
  if( stack ) trjitt_munmap_la48( stack, FD_VM_STACK_MAX );
  return ok;
}

static TrjittExtRegion g_probe_pieces[ 3 ];

static int64_t
trjitt_probe_overlap_callback( TrjittNativeCtx * ctx ) {
  g_probe_callbacks++;
  ctx->exit_code = TRJITT_HOST_EXIT_ACCESS_VIOL;
  return (int64_t)TRJITT_HOST_EXIT_ACCESS_VIOL;
}

/* An account of three chunks whose middle one is marked, in the pieces
   of trjitt_split_region.  A store to the marked chunk lies in the entry
   before it too, which sends stores to the host.  It must go through
   without a callback, and loads across both ends of the chunk must find
   an entry.  Libraries for ARM64 exist that take the first entry that
   holds a store, with which a valid transaction fails.  Returns 1 if the
   library does it right. */
static int
trjitt_probe_overlap( fd_vm_jitcode_compiler_t const * compiler ) {
  static uchar data[ 3UL*4096UL ] __attribute__((aligned(16)));
  uchar * stack = trjitt_mmap_zero_la48( FD_VM_STACK_MAX );
  int     ok    = !!stack;
  for( uint variant = 0U; ok && variant < 8U; variant++ ) {
    uint  const tier = (variant & 1U) ? FD_VM_JITCODE_TIER_FULL : FD_VM_JITCODE_TIER_QUICK;
    int   const v3   = !!(variant & 2U);
    short const off  = (short)( (variant & 4U) ? 8177-4096 : 0 ); /* the last store no byte of which is in the third entry, or the first */
    ulong const text[ 7 ] = {
      INS( FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 77 ),
      INS( FD_SBPF_OP_STXDW,     1, 2, off, 0 ),
      INS( FD_SBPF_OP_LDXDW,     0, 1, off, 0 ),
      INS( FD_SBPF_OP_LDXDW,     3, 1, -4, 0 ),
      INS( FD_SBPF_OP_LDXDW,     4, 1, 4092, 0 ),
      INS( FD_SBPF_OP_ADD64_REG, 0, 4, 0, 0 ),
      INS( FD_SBPF_OP_EXIT,      0, 0, 0, 0 ),
    };
    fd_vm_jitcode_prog_t p = { .text = (uchar const *)text, .text_sz = sizeof(text), .sbpf_version = v3 ? 3UL : 0UL };
    uchar const *       code;
    ulong               code_sz;
    TrjittHostProgram * h = trjitt_compiler_compile( compiler->ctx, &p, tier, &code, &code_sz );
    if( FD_UNLIKELY( !h ) ) { ok = 0; break; }
    memset( data, 0, sizeof(data) );
    data[ 8192 ] = 1; /* the fifth byte of the load across the end */
    ulong const at      = FD_VM_MEM_MAP_INPUT_REGION_START;
    g_probe_callbacks   = 0U;
    g_probe_pieces[ 0 ] = (TrjittExtRegion){ .vm_addr = at,        .len = 12288UL, .host_ptr = data,        .flags = TRJITT_EXT_REGION_COW      };
    g_probe_pieces[ 1 ] = (TrjittExtRegion){ .vm_addr = at+4096UL, .len = 4096UL,  .host_ptr = data+4096UL, .flags = TRJITT_EXT_REGION_WRITABLE };
    g_probe_pieces[ 2 ] = (TrjittExtRegion){ .vm_addr = at+8185UL, .len = 4103UL,  .host_ptr = data+8185UL, .flags = TRJITT_EXT_REGION_COW      };
    TrjittNativeCtx ctx;
    trjitt_probe_ctx( &ctx, &p, stack );
    ctx.regs[ 1 ]          = at+4096UL;
    ctx.syscall_trampoline = trjitt_probe_overlap_callback;
    ctx.ext_regions_ptr    = g_probe_pieces;
    ctx.ext_regions_count  = 3UL;
    int64_t rc = g_trjitt.fn_exec( h, &ctx );
    ok = rc == TRJITT_HOST_EXIT_OK && ctx.regs[ 0 ] == 77UL + (1UL<<32) && !g_probe_callbacks && data[ 4096+off ] == 77U;
    if( FD_UNLIKELY( !ok ) ) FD_LOG_WARNING(( "the JIT library does not support accounts in overlapping pieces (variant %u: exit %ld, %u callbacks); it is too old", variant, (long)rc, g_probe_callbacks ));
    g_trjitt.fn_free( h );
  }
  if( stack ) trjitt_munmap_la48( stack, FD_VM_STACK_MAX );
  return ok;
}

static TrjittExtRegion g_probe_lazy_reg[ 1 ];

static int64_t
trjitt_probe_lazy_read_callback( TrjittNativeCtx * ctx ) {
  if( ctx->fault_kind == TRJITT_FAULT_LOAD_AV &&
      ctx->fault_vaddr == FD_VM_MEM_MAP_INPUT_REGION_START &&
      ctx->fault_len == 8U &&
      (g_probe_lazy_reg[ 0 ].flags & TRJITT_EXT_REGION_LAZY_READ) ) {
    g_probe_callbacks++;
    g_probe_lazy_reg[ 0 ].len    = 16UL;
    g_probe_lazy_reg[ 0 ].flags &= ~TRJITT_EXT_REGION_LAZY_READ;
    ctx->fault_vaddr = 0UL;
    ctx->fault_len   = 0U;
    ctx->fault_kind  = TRJITT_FAULT_NONE;
    ctx->exit_code   = TRJITT_HOST_EXIT_OK;
    return 0;
  }
  ctx->exit_code = TRJITT_HOST_EXIT_ACCESS_VIOL;
  return (int64_t)TRJITT_HOST_EXIT_ACCESS_VIOL;
}

/* Probes whether the loaded JIT library traps loads on regions tagged
   with TRJITT_EXT_REGION_LAZY_READ (0x8U) via TRJITT_FAULT_LOAD_AV and
   retries the load once the host clears the flag.  Returns 1 if both
   Quick and Full tiers (v0 and v3) support it. */
static int
trjitt_probe_lazy_read( fd_vm_jitcode_compiler_t const * compiler ) {
  char const * env = getenv( "EMBERDANCER_LAZY_READ" );
  if( env && env[ 0 ] == '0' && env[ 1 ] == '\0' ) return 0;
  static ulong data[ 2 ] __attribute__((aligned(16))) = { 0x1122334455667788ULL, 0ULL };
  uchar * stack = trjitt_mmap_zero_la48( FD_VM_STACK_MAX );
  int     ok    = !!stack;
  for( uint variant = 0U; ok && variant < 4U; variant++ ) {
    uint const tier = (variant & 1U) ? FD_VM_JITCODE_TIER_FULL : FD_VM_JITCODE_TIER_QUICK;
    int  const v3   = !!(variant & 2U);
    ulong const text[ 2 ] = {
      INS( FD_SBPF_OP_LDXDW, 0, 1, 0, 0 ),
      INS( FD_SBPF_OP_EXIT,  0, 0, 0, 0 ),
    };
    fd_vm_jitcode_prog_t p = { .text = (uchar const *)text, .text_sz = sizeof(text), .sbpf_version = v3 ? 3UL : 0UL };
    uchar const *       code;
    ulong               code_sz;
    TrjittHostProgram * h = trjitt_compiler_compile( compiler->ctx, &p, tier, &code, &code_sz );
    if( FD_UNLIKELY( !h ) ) { ok = 0; break; }
    g_probe_callbacks     = 0U;
    g_probe_lazy_reg[ 0 ] = (TrjittExtRegion){
      .vm_addr      = FD_VM_MEM_MAP_INPUT_REGION_START,
      .len          = 0UL,
      .host_ptr     = (uint8_t *)data,
      .flags        = TRJITT_EXT_REGION_LAZY_READ,
      .region_index = 0U,
    };
    TrjittNativeCtx ctx;
    trjitt_probe_ctx( &ctx, &p, stack );
    ctx.regs[ 1 ]          = FD_VM_MEM_MAP_INPUT_REGION_START;
    ctx.syscall_trampoline = trjitt_probe_lazy_read_callback;
    ctx.ext_regions_ptr    = g_probe_lazy_reg;
    ctx.ext_regions_count  = 1UL;
    int64_t rc = g_trjitt.fn_exec( h, &ctx );
    ok = ( rc == TRJITT_HOST_EXIT_OK && ctx.regs[ 0 ] == 0x1122334455667788ULL && g_probe_callbacks == 1U );
    g_trjitt.fn_free( h );
  }
  if( stack ) trjitt_munmap_la48( stack, FD_VM_STACK_MAX );
  return ok;
}

#if defined(__x86_64__)

/* Measures what a call between guest functions leaves on the native
   stack, by running a program that calls itself n times, directly or
   through a register, for various n, compiled with each of the two flags.
   On success every program that went n calls deep has written at least
   *out_base+n*(*out_sz) bytes. */
static int
trjitt_probe_frames( uint32_t flags0,
                     uint32_t flags1,
                     uint *   out_base,
                     uint *   out_sz ) {
  uchar * jstack = trjitt_mmap_jstack( FD_TRJITT_JSTACK_LIB_SZ );
  uchar * top    = jstack + FD_TRJITT_JSTACK_LIB_SZ;
  uchar * stack  = trjitt_mmap_zero_la48( FD_VM_STACK_MAX );
  int     ok     = jstack && stack;
  ulong   used[ 8 ][ FD_VM_MAX_CALL_DEPTH ];
  ulong const n_max = FD_VM_MAX_CALL_DEPTH - 1UL;
  for( uint variant = 0U; ok && variant < 8U; variant++ ) {
    int  const  v3      = !!(variant & 2U);
    int  const  by_reg  = !!(variant & 4U);
    ulong const text[ 9 ] = {
      INS( FD_SBPF_OP_STXDW,    10, 1, -8, 0 ),      /* f: a store to this frame */
      INS( FD_SBPF_OP_JEQ_IMM,   1, 0,  6, 0 ),
      INS( FD_SBPF_OP_ADD64_IMM, 1, 0,  0, -1 ),
      INS( FD_SBPF_OP_MOV64_IMM, 7, 0,  0, 1 ),      /* r7 = address of f */
      INS( FD_SBPF_OP_LSH64_IMM, 7, 0,  0, 32 ),
      by_reg ? INS( FD_SBPF_OP_CALL_REG, v3 ? 7 : 0, 0, 0, v3 ? 0 : 7 )
             : INS( FD_SBPF_OP_CALL_IMM, 0, 1, 0, v3 ? -6 : (int)fd_pchash( 0U ) ),
      INS( FD_SBPF_OP_MOV64_IMM, 0, 0,  0, 0 ),
      INS( FD_SBPF_OP_EXIT,      0, 0,  0, 0 ),
      INS( FD_SBPF_OP_EXIT,      0, 0,  0, 0 ),
    };
    uint const pairs[ 2 ] = { fd_pchash( 0U ), 0U };
    fd_vm_jitcode_prog_t p = {
      .text = (uchar const *)text, .text_sz = sizeof(text), .sbpf_version = v3 ? 3UL : 0UL,
      .func_pairs = v3 ? NULL : pairs, .func_pairs_cnt = v3 ? 0UL : 1UL
    };
    TrjittHostProgram * h  = trjitt_compile_prog( &p, (variant & 1U) ? flags1 : flags0 );
    trjitt_fn_t         fn = h ? g_trjitt.fn_fn_ptr( h ) : NULL;
    ok = !!h;
    /* The first run is not counted: lazy code compiles itself in it */
    for( ulong i = 0UL; ok && i <= n_max; i++ ) {
      ulong n = i ? i - 1UL : n_max - 1UL;
      fd_vm_trjitt_inv_t inv;
      memset( &inv, 0, offsetof(fd_vm_trjitt_inv_t, inline_regions) );
      trjitt_probe_ctx( &inv.ctx, &p, stack );
      inv.ctx.regs[ 1 ] = n;
      inv.prog          = h;
      trjitt_call_on_stack( fn ? fn : trjitt_exec_prog, &inv.ctx, top );
      used[ variant ][ n ] = trjitt_jstack_used( top, FD_TRJITT_JSTACK_WINDOW );
      ok = !inv.prog_rc && inv.ctx.exit_code == TRJITT_HOST_EXIT_OK &&
           ( !i || ( used[ variant ][ n ] != ULONG_MAX && ( !n || used[ variant ][ n ] >= used[ variant ][ n-1UL ] ) ) );
    }
    if( h ) g_trjitt.fn_free( h );
  }
  /* What the library itself writes on the way in can hide the first few
     calls, so the size of a frame is taken from the deeper ones */
  ulong base = ULONG_MAX, sz = ULONG_MAX;
  for( uint variant = 0U; ok && variant < 8U; variant++ ) {
    for( ulong n = n_max/2UL; n < n_max; n++ ) sz = fd_ulong_min( sz, used[ variant ][ n ] - used[ variant ][ n-1UL ] );
  }
  ok = ok && sz;
  for( uint variant = 0U; ok && variant < 8U; variant++ ) {
    for( ulong n = 0UL; n < n_max; n++ ) base = fd_ulong_min( base, fd_ulong_sat_sub( used[ variant ][ n ], n * sz ) );
  }
  ok = ok && base;
  if( jstack ) trjitt_munmap_la48( jstack, FD_TRJITT_JSTACK_LIB_SZ );
  if( stack  ) trjitt_munmap_la48( stack,  FD_VM_STACK_MAX );
  if( FD_UNLIKELY( !ok ) ) {
    FD_LOG_WARNING(( "native call frames do not show how deep a program went: all of its stack and heap will be cleaned after each run" ));
    return 0;
  }
  *out_base = (uint)base;
  *out_sz   = (uint)sz;
  return 1;
}

#endif

#undef INS

int
fd_vm_trjitt_compiler_warm( fd_vm_jitcode_compiler_t * compiler ) {
  ulong const text[ 2 ] = { 0xb7UL, 0x95UL }; /* mov64 r0, 0; exit */
  fd_vm_jitcode_prog_t prog = {
    .text = (uchar const *)text, .text_sz = sizeof(text), .sbpf_version = FD_SBPF_V0
  };
  for( uint tier = FD_VM_JITCODE_TIER_QUICK; tier <= FD_VM_JITCODE_TIER_FULL; tier++ ) {
    uchar const * code;
    ulong         code_sz;
    void * h = compiler->compile( compiler->ctx, &prog, tier, &code, &code_sz );
    if( FD_UNLIKELY( !h ) ) return 0;
    compiler->free( compiler->ctx, h );
  }
  if( FD_UNLIKELY( !trjitt_probe_growth( compiler ) ) ) return 0;
  if( FD_UNLIKELY( FD_TRJITT_SPLIT && !trjitt_probe_overlap( compiler ) ) ) return 0;
  compiler->has_lazy_read = (uint)trjitt_probe_lazy_read( compiler );
#if defined(__x86_64__)
  uint base, sz;
  if( FD_LIKELY( trjitt_probe_frames( TRJITT_HOST_FLAG_QUICK, 0U, &base, &sz ) ) ) {
    compiler->frame_base = base;
    compiler->frame_sz   = sz;
  }
  uint lbase = 0U, lsz = 0U;
  if( FD_LIKELY( trjitt_probe_frames( TRJITT_HOST_FLAG_LAZY, TRJITT_HOST_FLAG_LAZY, &lbase, &lsz ) ) ) {
    g_trjitt.lazy_frame_base = lbase;
    __atomic_store_n( &g_trjitt.lazy_frame_sz, lsz, __ATOMIC_RELEASE );
  }
#endif
  return 1;
}

fd_vm_jitcode_compiler_t *
fd_vm_trjitt_compiler( fd_vm_jitcode_compiler_t * out,
                       char const *               lib_path ) {
  pthread_once( &g_trjitt_once, trjitt_init_once );
  trjitt_load_lib( lib_path );

  /* Native code is a function of the program, this library build and,
     potentially, the features of the CPU it was compiled on. */
  FILE * f = fopen( lib_path, "rb" );
  if( FD_UNLIKELY( !f ) ) {
    FD_LOG_WARNING(( "fopen(%s) failed (%i-%s)", lib_path, errno, fd_io_strerror( errno ) ));
    return NULL;
  }
  fd_sha256_t _sha[1];
  fd_sha256_t * sha = fd_sha256_init( fd_sha256_join( fd_sha256_new( _sha ) ) );
  static uchar buf[ 1UL<<16 ];
  for(;;) {
    ulong n = fread( buf, 1UL, sizeof(buf), f );
    if( !n ) break;
    fd_sha256_append( sha, buf, n );
  }
  int read_err = ferror( f );
  fclose( f );
  if( FD_UNLIKELY( read_err ) ) {
    FD_LOG_WARNING(( "reading %s failed", lib_path ));
    return NULL;
  }
#if defined(__x86_64__)
  uint r[ 12 ] = {0};
  __cpuid      ( 1U,     r[ 0 ], r[ 1 ], r[ 2 ],  r[ 3 ]  );
  r[ 1 ] &= 0xffffU; /* the high half names the core cpuid ran on */
  r[ 2 ] &= ~(1U<<27); /* OSXSAVE */
  __cpuid_count( 7U, 0U, r[ 4 ], r[ 5 ], r[ 6 ],  r[ 7 ]  );
  __cpuid_count( 7U, 1U, r[ 8 ], r[ 9 ], r[ 10 ], r[ 11 ] );
  fd_sha256_append( sha, r, sizeof(r) );
#endif
  fd_sha256_fini( sha, out->id );
  out->frame_base    = 0U;
  out->frame_sz      = 0U;
  out->has_lazy_read = 0U;
  out->compile = trjitt_compiler_compile;
  out->free    = trjitt_compiler_free;
  out->ctx     = NULL;
#define LOAD( field, sym ) do {                                                                         \
    if( FD_UNLIKELY( !trjitt_load_sym( &out->field, sizeof(out->field), g_trjitt.dl_handle, (sym) ) ) ) \
      FD_LOG_ERR(( "this program needs another trjitt library: %s has no %s", lib_path, (sym) ));       \
  } while(0)
  LOAD( profile_new,     "trjitt_profile_new"     );
  LOAD( profile_free,    "trjitt_profile_free"    );
  LOAD( profile_program, "trjitt_profile_program" );
  LOAD( profile_add_run, "trjitt_profile_add_run" );
  LOAD( profile_runs,    "trjitt_profile_runs"    );
  LOAD( profile_order,   "trjitt_profile_order"   );
  LOAD( profile_write,   "trjitt_profile_write"   );
  LOAD( profile_read,    "trjitt_profile_read"    );
#undef LOAD
  return out;
}

int
fd_vm_trjitt_init( char const * lib_path,
                   char const * mode_str,
                   uint         workers ) {
  pthread_once( &g_trjitt_once, trjitt_init_once );

  int mode = trjitt_parse_mode_str(
      mode_str, (lib_path && *lib_path) ? FD_VM_TRJITT_MODE_TIERED : FD_VM_TRJITT_MODE_INTERP );

  int err = 0;
  pthread_mutex_lock( &g_trjitt.sync_compile_lock );
  if( mode != FD_VM_TRJITT_MODE_INTERP ) {
    trjitt_load_lib( lib_path );
    fd_vm_jitcode_compiler_t c = { .compile = trjitt_compiler_compile, .free = trjitt_compiler_free };
    if( FD_LIKELY( fd_vm_trjitt_compiler_warm( &c ) ) ) {
      g_trjitt.frame_base    = c.frame_base;
      g_trjitt.frame_sz      = c.frame_sz;
      g_trjitt.has_lazy_read = c.has_lazy_read;
      int const by_lib = mode == FD_VM_TRJITT_MODE_LAZY || mode == FD_VM_TRJITT_MODE_COMPACT;
#if defined(__x86_64__)
      if( by_lib ) {
        uint lbase = 0U, lsz = 0U;
        if( trjitt_probe_frames( trjitt_mode_to_flags( mode ), trjitt_mode_to_flags( mode ), &lbase, &lsz ) ) {
          g_trjitt.lazy_frame_base = lbase;
          __atomic_store_n( &g_trjitt.lazy_frame_sz, lsz, __ATOMIC_RELEASE );
        } else {
          __atomic_store_n( &g_trjitt.lazy_frame_sz, 0U, __ATOMIC_RELEASE );
        }
      }
#endif
      if( mode == FD_VM_TRJITT_MODE_TIERED ) trjitt_start_workers( workers );
      trjitt_prealloc_thread( by_lib ? FD_TRJITT_JSTACK_LIB_SZ : FD_TRJITT_JSTACK_SZ );
    } else {
      mode = FD_VM_TRJITT_MODE_INTERP;
      err  = -1;
    }
  }
  __atomic_store_n( &g_trjitt.mode, mode, __ATOMIC_RELEASE );
  pthread_mutex_unlock( &g_trjitt.sync_compile_lock );
  return err;
}

void *
fd_vm_trjitt_lib_handle( void ) {
  return g_trjitt.lib_loaded ? g_trjitt.dl_handle : NULL;
}

int
fd_vm_trjitt_mode( void ) {
  return trjitt_mode();
}

void
fd_vm_trjitt_get_stats( fd_vm_trjitt_stats_t * out ) {
  if( !out ) return;
  out->mode               = g_trjitt.mode;
  out->lib_loaded         = g_trjitt.lib_loaded;
  out->bg_workers         = g_trjitt.num_workers;
  out->total_calls        = TRJITT_STAT_SUM( stat_total_calls );
  out->tier0_interp_calls = TRJITT_STAT_SUM( stat_tier0_interp_calls );
  out->native_calls       = TRJITT_STAT_SUM( stat_native_calls );
  out->quick_compiles     = __atomic_load_n( &g_trjitt.stat_quick_compiles,     __ATOMIC_RELAXED );
  out->full_compiles      = __atomic_load_n( &g_trjitt.stat_full_compiles,      __ATOMIC_RELAXED );
  out->lazy_compiles      = __atomic_load_n( &g_trjitt.stat_lazy_compiles,      __ATOMIC_RELAXED );
  out->other_compiles     = __atomic_load_n( &g_trjitt.stat_other_compiles,     __ATOMIC_RELAXED );
  out->lazy_calls         = TRJITT_STAT_SUM( stat_lazy_calls );
  out->tier2_promotions   = __atomic_load_n( &g_trjitt.stat_tier2_promotions,   __ATOMIC_RELAXED );
  out->queue_drops        = __atomic_load_n( &g_trjitt.stat_queue_drops,        __ATOMIC_RELAXED );
  out->evictions          = __atomic_load_n( &g_trjitt.stat_evictions,          __ATOMIC_RELAXED );
  out->tls_recycled       = __atomic_load_n( &g_trjitt.stat_tls_recycled,       __ATOMIC_RELAXED );
  out->code_bytes         = __atomic_load_n( &g_trjitt.stat_code_bytes,         __ATOMIC_RELAXED );
  out->max_exec_stall_ns  = __atomic_load_n( &g_trjitt.stat_max_exec_stall_ns,  __ATOMIC_RELAXED );
  out->scratch_clean_ticks = TRJITT_STAT_SUM( stat_scratch_clean_ticks );
  out->digest_ticks        = TRJITT_STAT_SUM( stat_digest_ticks );
  out->scratch_bytes       = TRJITT_STAT_SUM( stat_scratch_bytes );
  out->store_extends       = TRJITT_STAT_SUM( stat_store_extends );
  out->mem_verified        = TRJITT_STAT_SUM( stat_mem_verified );
  out->mem_refused         = TRJITT_STAT_SUM( stat_mem_refused );
}

void
fd_vm_trjitt_reset_stats( void ) {
  __atomic_store_n( &g_trjitt.stat_total_calls,        0UL, __ATOMIC_RELAXED );
  __atomic_store_n( &g_trjitt.stat_tier0_interp_calls, 0UL, __ATOMIC_RELAXED );
  __atomic_store_n( &g_trjitt.stat_native_calls,       0UL, __ATOMIC_RELAXED );
  __atomic_store_n( &g_trjitt.stat_lazy_calls,         0UL, __ATOMIC_RELAXED );
  __atomic_store_n( &g_trjitt.stat_max_exec_stall_ns,  0UL, __ATOMIC_RELAXED );
  /* Racy against a thread that is executing right now, like every other
     reset of a live counter: call it between runs. */
  for( fd_vm_trjitt_tls_t * t = __atomic_load_n( &g_trjitt.tls_head, __ATOMIC_ACQUIRE ); t; t = t->rcu_next ) {
    __atomic_store_n( &t->stat_total_calls,        0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_tier0_interp_calls, 0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_native_calls,       0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_lazy_calls,         0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_scratch_clean_ticks, 0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_digest_ticks,        0UL, __ATOMIC_RELAXED );
  }
}

void
fd_vm_trjitt_seal_for_sandbox( ulong drain_timeout_ms ) {
  if( trjitt_mode() == FD_VM_TRJITT_MODE_INTERP ) return;

  fd_vm_trjitt_wait_idle( drain_timeout_ms );

  if( g_trjitt.num_workers > 0U ) {
    pthread_mutex_lock( &g_trjitt.q_lock );
    g_trjitt.shutting_down = 1;
    g_trjitt.q_cnt         = 0U; /* anything still queued stays on the interpreter */
    pthread_cond_broadcast( &g_trjitt.q_cv );
    pthread_mutex_unlock( &g_trjitt.q_lock );
    for( uint w = 0U; w < g_trjitt.num_workers; w++ ) {
      (void)pthread_join( g_trjitt.workers[ w ], NULL );
    }
    g_trjitt.num_workers = 0U;
  }
  g_trjitt.sealed = 1;
}

void
fd_vm_trjitt_wait_idle( ulong timeout_ms ) {
  if( trjitt_mode() != FD_VM_TRJITT_MODE_TIERED || g_trjitt.num_workers == 0U ) return;
  struct timespec deadline;
  clock_gettime( CLOCK_REALTIME, &deadline );
  deadline.tv_sec  += (time_t)(timeout_ms / 1000UL);
  deadline.tv_nsec += (long)((timeout_ms % 1000UL) * 1000000UL);
  if( deadline.tv_nsec >= 1000000000L ) {
    deadline.tv_sec++;
    deadline.tv_nsec -= 1000000000L;
  }

  pthread_mutex_lock( &g_trjitt.q_lock );
  while( g_trjitt.q_cnt > 0U || g_trjitt.in_flight > 0U ) {
    if( pthread_cond_timedwait( &g_trjitt.q_idle_cv, &g_trjitt.q_lock, &deadline ) == ETIMEDOUT ) {
      break;
    }
  }
  pthread_mutex_unlock( &g_trjitt.q_lock );
}
