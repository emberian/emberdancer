#define _GNU_SOURCE
#include "../runtime/fd_emberdancer_cfg.h"
#include "../runtime/fd_exec_payer.h"
#include "fd_vm_trjitt.h"
#include "fd_vm_call.h"
#include "fd_vm_jitcode.h"
#include "fd_vm_private.h"
#include "syscall/fd_vm_syscall.h"
#include "../progcache/fd_progcache_user.h"
#include "../runtime/fd_exec_workload.h"
#include "../runtime/fd_system_ids.h"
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
#define FD_SYSCALL_HASH_ABORT            (0xb6fc1a11U)
#define FD_SYSCALL_HASH_PANIC            (0x686093bbU)
#define FD_SYSCALL_HASH_LOG              (0x207559bdU)
#define FD_SYSCALL_HASH_LOG_64           (0x5c2a3178U)
#define FD_SYSCALL_HASH_LOG_CU           (0x52ba5096U)
#define FD_SYSCALL_HASH_LOG_PUBKEY       (0x7ef088caU)
#define FD_SYSCALL_HASH_LOG_DATA         (0x7317b434U)
#define FD_SYSCALL_HASH_GET_CLOCK        (0xd56b5fe9U)
#define FD_SYSCALL_HASH_GET_RENT         (0xbf7188f6U)
#define FD_SYSCALL_HASH_GET_SYSVAR       (0x13c1b505U)
#define FD_SYSCALL_HASH_SHA256           (0x11f49d86U)
#define FD_SYSCALL_HASH_SET_RETURN_DATA  (0xa226d3ebU)
#define FD_SYSCALL_HASH_GET_RETURN_DATA  (0x5d2245e4U)
#define FD_SYSCALL_HASH_GET_STACK_HEIGHT (0x85532d94U)
#define FD_SYSCALL_HASH_CREATE_PDA       (0x9377323cU)
#define FD_SYSCALL_HASH_TRY_FIND_PDA     (0x48504a38U)

#define FD_TRJITT_LAZY_READ_LDX          (1U)
#define FD_TRJITT_LAZY_READ_ANSWER_MEM   (2U)

#define TRJITT_SLOT_SPEC_STD_MEM_SYSCALLS (1U << 0)
#define TRJITT_SLOT_SPEC_STD_SYSCALLS     (1U << 1)
#define TRJITT_SLOT_SPEC_CALLS_LAND       (1U << 2)
#define TRJITT_SLOT_SPEC_SKIP_SYSCALLS    (1U << 4)
#define TRJITT_SLOT_SPEC_PATCHES_ONLY     (1U << 6)
#define TRJITT_SLOT_SPEC_PREFER_LEADER    (1U << 7)
#define TRJITT_SLOT_MAX_LOG               (2048U)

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
typedef uint32_t    (*fn_trjitt_resume_index_t)( uint8_t const * image, uint64_t len, uint32_t pc );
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

typedef struct TrjittSlotProg   TrjittSlotProg;
typedef struct TrjittFastPrefix TrjittFastPrefix;
typedef struct TrjittKind       TrjittKind;

typedef struct TrjittSlotSysvar {
  uint8_t         id[ 32 ];
  uint8_t const * data;
  uint64_t        data_len;
} TrjittSlotSysvar;

typedef struct TrjittSlotSpecConfig {
  uint32_t                struct_size;
  uint32_t                flags;
  uint32_t                max_prefix_steps;
  uint32_t                max_forks;
  TrjittSlotSysvar const * sysvars;
  uint32_t                n_sysvars;
  uint32_t                reserved;
  uint8_t const *         cpi_write_mask;
} TrjittSlotSpecConfig;

typedef struct TrjittFastPrefixInfo {
  uint32_t ok;
  uint32_t skipped_steps;
  uint32_t resume_pc;
  uint32_t total_slots;
  uint64_t cu_cost;
  uint32_t n_skipped_syscalls;
  uint32_t n_reg_patches;
  uint32_t n_mem_patches;
  uint32_t patch_bytes;
  uint32_t skipped_log_len;
  uint8_t  skipped_log[ TRJITT_SLOT_MAX_LOG ];
} TrjittFastPrefixInfo;

typedef struct TrjittFastRegPatch {
  uint8_t  reg;
  uint8_t  byte;
  uint16_t pad;
  uint32_t src_tag;
  uint64_t src_off;
} TrjittFastRegPatch;

typedef struct TrjittFastMemPatch {
  uint8_t  kind;
  uint8_t  pad[ 3 ];
  uint32_t dst_tag;
  uint64_t dst_off;
  uint32_t src_tag;
  uint32_t len;
  uint64_t src_or_const_off;
} TrjittFastMemPatch;

static inline int
trjitt_patch_needs_stage( uchar kind,
                          uint  dst_tag ) {
  return kind==2U && dst_tag!=0xFFFFFFFDU && dst_tag!=0xFFFFFFFEU;
}

typedef struct TrjittKindExport {
  uint8_t const * code_ptr;
  uint64_t        code_len;
  uint64_t        ret_off;
  uint64_t        units_off;
  uint64_t        jnl_vaddr;
  uint64_t        jnl_end_vaddr;
  uint64_t        fp;
  uint64_t        stack_reach;
  uint64_t        heap_reach;
  uint64_t        lines[ 64 ];
  uint8_t const * facts_ptr;
  uint64_t        facts_bytes;
  uint64_t        n_facts;
  int             copy;
  int             solid;
} TrjittKindExport;

FD_STATIC_ASSERT( sizeof(TrjittFastRegPatch)==sizeof(fd_vm_jitspec_rpatch_t), jitspec_rpatch_abi );
FD_STATIC_ASSERT( sizeof(TrjittFastMemPatch)==sizeof(fd_vm_jitspec_mpatch_t), jitspec_mpatch_abi );

typedef int64_t         (*fn_trjitt_slot_prog_prepare_reg_t)( uint8_t const *          code,
                                                              uint64_t                 code_len,
                                                              uint64_t                 entry_pc,
                                                              uint32_t                 sbpf_ver,
                                                              TrjittHostConfig const * cfg,
                                                              uint32_t const *         syscall_keys,
                                                              uint64_t                 syscall_keys_cnt,
                                                              uint32_t const *         func_keys_and_pcs,
                                                              uint64_t                 func_pairs_cnt,
                                                              TrjittSlotProg **        out );
typedef void            (*fn_trjitt_slot_prog_free_t)( TrjittSlotProg * prog );
typedef int64_t         (*fn_trjitt_slot_prog_fast_prefix_t)( TrjittSlotProg const *       prog,
                                                              TrjittNativeCtx const *      template_ctx,
                                                              uint8_t const *              unknown_input_mask,
                                                              uint8_t const * const *      unknown_ext_masks,
                                                              TrjittSlotSpecConfig const * spec,
                                                              TrjittFastPrefixInfo *       info,
                                                              TrjittFastPrefix **          out );
typedef uint8_t const * (*fn_trjitt_fast_prefix_compile_resume_t)( TrjittSlotProg const * sprog,
                                                                   TrjittFastPrefix *     fp,
                                                                   uint8_t                quick,
                                                                   uint64_t *             out_code_len );
typedef int             (*fn_trjitt_fast_prefix_export_patches_t)( TrjittFastPrefix const *    fp,
                                                                   uint64_t                    out_base_regs[ 11 ],
                                                                   TrjittFastRegPatch const ** out_reg_patches,
                                                                   uint32_t *                  out_n_reg_patches,
                                                                   TrjittFastMemPatch const ** out_mem_patches,
                                                                   uint32_t *                  out_n_mem_patches,
                                                                   uint8_t const **            out_const_pool,
                                                                   uint64_t *                  out_const_pool_len );
typedef void            (*fn_trjitt_fast_prefix_free_t)( TrjittFastPrefix * fp );
typedef int64_t         (*fn_trjitt_kind_build_reg_t)( uint8_t const *          code,
                                                       uint64_t                 code_len,
                                                       uint8_t const *          rodata,
                                                       uint64_t                 rodata_len,
                                                       uint64_t                 rodata_vaddr,
                                                       uint64_t                 entry_pc,
                                                       uint32_t                 sbpf_ver,
                                                       TrjittHostConfig const * cfg,
                                                       uint32_t const *         syscall_keys,
                                                       uint64_t                 syscall_keys_cnt,
                                                       uint32_t const *         func_keys_and_pcs,
                                                       uint64_t                 func_pairs_cnt,
                                                       uint64_t const *         job,
                                                       uint64_t                 n_job,
                                                       TrjittKind **            out,
                                                       char *                   why,
                                                       uint64_t                 n_why );
typedef int64_t         (*fn_trjitt_kind_forward_t)( uint8_t const *          code,
                                                       uint64_t                 code_len,
                                                       uint8_t const *          rodata,
                                                       uint64_t                 rodata_len,
                                                       uint64_t                 rodata_vaddr,
                                                       uint64_t                 entry_pc,
                                                       uint32_t                 sbpf_ver,
                                                       TrjittHostConfig const * cfg,
                                                       uint32_t const *         syscall_keys,
                                                       uint64_t                 syscall_keys_cnt,
                                                       uint32_t const *         func_keys_and_pcs,
                                                       uint64_t                 func_pairs_cnt,
                                                       uint64_t const *         job,
                                                       uint64_t                 n_job,
                                                       TrjittKind **            out,
                                                       char *                   why,
                                                       uint64_t                 n_why,
                                                       uint64_t                 cut[ 2 ] );
typedef int             (*fn_trjitt_kind_export_t)( TrjittKind const * kind, TrjittKindExport * out );
typedef void            (*fn_trjitt_kind_free_t)( TrjittKind * kind );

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
#define FD_TRJITT_KIND_MEMO_SETS (128UL) /* power of 2 */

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
  ulong                       stat_spec_fast_hits;
  ulong                       stat_spec_kind_hits;
  ulong                       stat_spec_kind_handovers;
  ulong                       stat_spec_kind_forward;
  ulong                       stat_spec_fast_direct;
  ulong                       stat_spec_guard_misses;
  ulong                       stat_spec_verified;
  uint                        saw_nonquiet;
  uint                        in_spec_verify;
  ulong                       lazy_clock;
  fd_vm_trjitt_tls_lazy_t     lazy_cache[ FD_TRJITT_TLS_LAZY_CAP ];
  fd_vm_trjitt_open_memo_t    open_memo[ FD_TRJITT_OPEN_MEMO_CNT ];
  fd_vm_trjitt_open_memo_t    kind_memo[ FD_TRJITT_KIND_MEMO_SETS ][ 2 ]; /* checked stores only, independent of the base image */
  uchar                       memo_hand[ FD_TRJITT_DIGEST_MEMO_SETS ];
  fd_vm_trjitt_digest_memo_t  digest_memo[ FD_TRJITT_DIGEST_MEMO_SETS ][ FD_TRJITT_DIGEST_MEMO_WAYS ];
  /* What trjitt_try_jitspec compares under --verify: writable regions
     before and after, and the log.  Here because a tile in its sandbox
     cannot grow the heap.  Not touched without --verify. */
  uchar                       verify_pre[ FD_VM_JITSPEC_SAMPLE_BYTES ];
  uchar                       verify_post[ FD_VM_JITSPEC_SAMPLE_BYTES ];
  uchar                       verify_log[ FD_LOG_COLLECTOR_MAX+FD_LOG_COLLECTOR_EXTRA ];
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
  TrjittHostProgram *     active_prog;
  ulong                   cum_cu;
  ulong                   call_cnt;
  uint                    spec_armed;
  uint                    _pad_spec;
  fd_vm_jitspec_t const * active_specs[ FD_VM_JITSPEC_WAYS ];
  ulong                   spec_map_sz [ FD_VM_JITSPEC_WAYS ];
  ulong                   spec_keys   [ FD_VM_JITSPEC_WAYS ];
  uint                    spec_states [ FD_VM_JITSPEC_WAYS ];
  uint                    spec_qslot  [ FD_VM_JITSPEC_WAYS ];
  uint                    spec_tries  [ FD_VM_JITSPEC_WAYS ];

  /* Self-contained bytecode & registry snapshot owned for async background JIT */
  pthread_mutex_t     snap_lock;
  uchar *             snap_text;
  uchar *             snap_rodata;
  ulong               snap_rodata_vaddr;
  uint *              snap_func_pairs;
  ulong               snap_func_pairs_cnt;
  uint                snap_syscall_keys[ FD_SBPF_SYSCALL_SLOT_CNT ];
  uint                snap_syscall_keys_cnt;
};
typedef struct fd_vm_trjitt_entry fd_vm_trjitt_entry_t;

struct fd_vm_trjitt_job {
  fd_vm_trjitt_entry_t * entry;
  ulong                  generation;
  int                    is_full_promo; /* 0 = Tier-1 Quick, 1 = Tier-2 Full, 2 = Online Hot-Venue Spec */
  uint                   spec_way;
  uint                   spec_qslot;
};
typedef struct fd_vm_trjitt_job fd_vm_trjitt_job_t;

struct fd_vm_trjitt_retired {
  TrjittHostProgram *           prog;
  uchar *                       rx_spec;
  ulong                         rx_spec_sz;
  struct fd_vm_trjitt_retired * next;
};
typedef struct fd_vm_trjitt_retired fd_vm_trjitt_retired_t;

#define FD_TRJITT_MAX_WORKERS         (32U)
#define FD_TRJITT_SLOT_PROG_CACHE_CAP (32U)

struct fd_vm_trjitt_sprog_ref {
  TrjittSlotProg * sprog;
  uint             refcnt; /* protected by g_trjitt.slot_prog_lock */
};
typedef struct fd_vm_trjitt_sprog_ref fd_vm_trjitt_sprog_ref_t;

struct fd_vm_trjitt_sprog_slot {
  fd_vm_trjitt_sprog_ref_t * ref;
  ulong                      lru_tick;
  ulong                      text_sz;
  ulong                      text_off;
  ulong                      entry_pc;
  ulong                      sbpf_version;
  uint                       syscall_set;
  ulong                      func_pairs_cnt;
  uchar                      digest[ 32 ];
};
typedef struct fd_vm_trjitt_sprog_slot fd_vm_trjitt_sprog_slot_t;

struct fd_vm_trjitt_global {
  int                           mode;
  int                           lib_loaded;
  int                           shutting_down;
  int                           sealed;        /* set by fd_vm_trjitt_seal_for_sandbox: no further compilation */
  int                           exec_cpu;
  int                           scratch_check; /* EMBERDANCER_JIT_SCRATCH_CHECK: verify that the re-zeroing missed nothing */
  int                           mem_check;     /* EMBERDANCER_VERIFY_REGION_MEM: see trjitt_mem_verify */
  int                           spec_enable;   /* automatic hot-venue specialization (default on; disabled via --baseline / API) */
  int                           spec_verify;   /* EMBERDANCER_VERIFY / --verify: lockstep differential check */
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
  fn_trjitt_compile_reg_t       fn_compile_resumable;
  fn_trjitt_resume_index_t      fn_resume_index;
  fn_trjitt_kind_forward_t      fn_kind_forward;
  fn_trjitt_exec_t              fn_exec;
  fn_trjitt_fn_ptr_t            fn_fn_ptr;
  fn_trjitt_free_t              fn_free;
  fn_trjitt_code_len_t          fn_code_len;
  fn_trjitt_live_code_len_t     fn_live_code_len;
  fn_trjitt_code_ptr_t          fn_code_ptr;
  fn_trjitt_active_preset_t     fn_active_preset;
  fn_trjitt_enable_inline_mem_t          fn_enable_inline_mem;
  fn_lean_init_thread_t                  fn_lean_init_thread;
  fn_lean_fini_thread_t                  fn_lean_fini_thread;
  fn_lean_abi_ver_t                      fn_lean_abi_ver;
  fn_trjitt_slot_prog_prepare_reg_t      fn_slot_prog_prepare_reg;
  fn_trjitt_slot_prog_free_t             fn_slot_prog_free;
  fn_trjitt_slot_prog_fast_prefix_t      fn_slot_prog_fast_prefix;
  fn_trjitt_fast_prefix_compile_resume_t fn_fast_prefix_compile_resume;
  fn_trjitt_fast_prefix_export_patches_t fn_fast_prefix_export_patches;
  fn_trjitt_fast_prefix_free_t           fn_fast_prefix_free;
  fn_trjitt_kind_build_reg_t             fn_kind_build_reg;
  fn_trjitt_kind_export_t                fn_kind_export;
  fn_trjitt_kind_free_t                  fn_kind_free;

  fd_vm_jitspec_job_t                    priv_spec_job[ FD_VM_JITSPEC_QUEUE_CNT ];

  /* Per-compiler refcounted LRU cache of prepared TrjittSlotProg handles so
     multiple shape specializations of the same program reuse verified/lifted IR */
  pthread_mutex_t               slot_prog_lock;
  ulong                         slot_prog_clock;
  fd_vm_trjitt_sprog_slot_t     slot_prog_cache[ FD_TRJITT_SLOT_PROG_CACHE_CAP ];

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
  ulong                         stat_spec_fast_hits;      /* likewise */
  ulong                         stat_spec_kind_hits;      /* likewise */
  ulong                         stat_spec_kind_handovers; /* likewise */
  ulong                         stat_spec_kind_forward;   /* likewise */
  ulong                         stat_spec_fast_direct;    /* likewise */
  ulong                         stat_spec_guard_misses;   /* likewise */
  ulong                         stat_spec_verified;       /* likewise */
  ulong                         stat_spec_compiles;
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
 * Helpers: ISO C17 dlsym, TLS Management & RCU Drain
 * ============================================================================ */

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
  fd_vm_trjitt_retired_t * node = (fd_vm_trjitt_retired_t *)calloc( 1UL, sizeof(fd_vm_trjitt_retired_t) );
  if( FD_UNLIKELY( !node ) ) return;
  node->prog = old_prog;
  pthread_mutex_lock( &g_trjitt.retire_lock );
  node->next            = g_trjitt.retired_head;
  g_trjitt.retired_head = node;
  pthread_mutex_unlock( &g_trjitt.retire_lock );
}

static void
trjitt_retire_spec_rcu( uchar * rx_spec,
                        ulong   rx_spec_sz ) {
  if( !rx_spec || !rx_spec_sz ) return;
  fd_vm_trjitt_retired_t * node = (fd_vm_trjitt_retired_t *)calloc( 1UL, sizeof(fd_vm_trjitt_retired_t) );
  if( FD_UNLIKELY( !node ) ) return;
  node->rx_spec    = rx_spec;
  node->rx_spec_sz = rx_spec_sz;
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
    if( list->rx_spec && list->rx_spec_sz ) {
      trjitt_munmap_la48( list->rx_spec, list->rx_spec_sz );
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
  free( e->snap_rodata );
  free( e->snap_func_pairs );
  e->snap_text           = NULL;
  e->snap_rodata         = NULL;
  e->snap_rodata_vaddr   = 0UL;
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

  uchar * ro_copy = NULL;
  if( v->rodata && v->rodata_sz ) {
    ro_copy = (uchar *)malloc( (size_t)v->rodata_sz );
    if( FD_UNLIKELY( !ro_copy ) ) {
      free( text_copy );
      pthread_mutex_unlock( &e->snap_lock );
      return 0;
    }
    memcpy( ro_copy, v->rodata, (size_t)v->rodata_sz );
  }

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
      free( ro_copy );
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
  e->snap_rodata         = ro_copy;
  e->snap_rodata_vaddr   = (v->sbpf_version >= 3UL) ? 0UL : FD_VM_MEM_MAP_PROGRAM_REGION_START;
  e->snap_func_pairs     = pairs;
  e->snap_func_pairs_cnt = pairs_cnt;
  pthread_mutex_unlock( &e->snap_lock );
  return 1;
}

/* Only a specialization needs to resume in the ordinary program.
   Lazy images cannot serve as resume targets. */
static fn_trjitt_compile_reg_t
trjitt_base_compiler( int  resumable,
                      uint flags ) {
  if( resumable && g_trjitt.fn_compile_resumable && g_trjitt.fn_resume_index &&
      !(flags & ~TRJITT_HOST_FLAG_QUICK) ) return g_trjitt.fn_compile_resumable;
  return g_trjitt.fn_compile_reg;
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
  int resumable = __atomic_load_n( &g_trjitt.spec_enable, __ATOMIC_RELAXED ) &&
                  !FD_VM_SBPF_MANUAL_STACK_FRAME_BUMP( e->sbpf_version ) &&
                  code_len>=16UL*8UL && code_len<=250000UL*8UL;
  int64_t rc = trjitt_base_compiler( resumable, cfg_flags )(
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

static fd_vm_jitspec_t *
trjitt_build_jitspec( fd_vm_jitcode_prog_t const * prog,
                      uchar const *                rodata,
                      ulong                        rodata_sz,
                      uint                         tier,
                      fd_vm_jitspec_job_t const *  job );

static void
trjitt_free_jitspec( fd_vm_jitspec_t * spec );

static void
trjitt_enqueue_spec_nonblocking( fd_vm_trjitt_entry_t * e,
                                 ulong                  generation,
                                 uint                   way,
                                 uint                   qslot ) {
  if( pthread_mutex_trylock( &g_trjitt.q_lock ) != 0 ) {
    __atomic_store_n( &g_trjitt.priv_spec_job[ qslot ].state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
    if( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) == generation ) {
      __atomic_store_n( &e->spec_states[ way ], FD_VM_JITSPEC_WAY_WANT_S0, __ATOMIC_RELEASE );
    }
    __atomic_fetch_add( &g_trjitt.stat_queue_drops, 1UL, __ATOMIC_RELAXED );
    return;
  }
  if( FD_UNLIKELY( g_trjitt.shutting_down || g_trjitt.q_cnt >= g_trjitt.q_cap ) ) {
    pthread_mutex_unlock( &g_trjitt.q_lock );
    __atomic_store_n( &g_trjitt.priv_spec_job[ qslot ].state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
    if( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) == generation ) {
      __atomic_store_n( &e->spec_states[ way ], FD_VM_JITSPEC_WAY_WANT_S0, __ATOMIC_RELEASE );
    }
    __atomic_fetch_add( &g_trjitt.stat_queue_drops, 1UL, __ATOMIC_RELAXED );
    return;
  }
  g_trjitt.q_buf[ g_trjitt.q_cnt++ ] = (fd_vm_trjitt_job_t){
    .entry         = e,
    .generation    = generation,
    .is_full_promo = 2,
    .spec_way      = way,
    .spec_qslot    = qslot,
  };
  pthread_cond_broadcast( &g_trjitt.q_cv );
  pthread_mutex_unlock( &g_trjitt.q_lock );
}

static void
trjitt_build_entry_spec_bg( fd_vm_trjitt_entry_t * e,
                            ulong                  generation,
                            uint                   way,
                            uint                   qslot ) {
  if( FD_UNLIKELY( way >= FD_VM_JITSPEC_WAYS || qslot >= FD_VM_JITSPEC_QUEUE_CNT ) ) return;
  fd_vm_jitspec_job_t * sjob = &g_trjitt.priv_spec_job[ qslot ];

  pthread_mutex_lock( &e->snap_lock );
  if( FD_UNLIKELY( !e->snap_text || __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) != generation ) ) {
    pthread_mutex_unlock( &e->snap_lock );
    if( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) == generation ) {
      __atomic_store_n( &e->spec_states[ way ], FD_VM_JITSPEC_WAY_DONE, __ATOMIC_RELEASE );
    }
    __atomic_store_n( &sjob->state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
    return;
  }
  ulong   text_sz = e->text_sz;
  ulong   ro_sz   = e->snap_rodata ? e->rodata_sz : 0UL;
  ulong   fp_cnt  = e->snap_func_pairs_cnt;
  uchar * text_cp = (uchar *)malloc( (size_t)text_sz );
  uchar * ro_cp   = ro_sz  ? (uchar *)malloc( (size_t)ro_sz ) : NULL;
  uint *  fp_cp   = fp_cnt ? (uint *)malloc( (size_t)(2UL * fp_cnt * sizeof(uint)) ) : NULL;
  if( FD_UNLIKELY( !text_cp || (ro_sz && !ro_cp) || (fp_cnt && !fp_cp) ) ) {
    free( text_cp ); free( ro_cp ); free( fp_cp );
    pthread_mutex_unlock( &e->snap_lock );
    if( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) == generation ) {
      __atomic_store_n( &e->spec_states[ way ], FD_VM_JITSPEC_WAY_DONE, __ATOMIC_RELEASE );
    }
    __atomic_store_n( &sjob->state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
    return;
  }
  memcpy( text_cp, e->snap_text, (size_t)text_sz );
  if( ro_sz  ) memcpy( ro_cp, e->snap_rodata, (size_t)ro_sz );
  if( fp_cnt ) memcpy( fp_cp, e->snap_func_pairs, (size_t)(2UL * fp_cnt * sizeof(uint)) );
  fd_vm_jitcode_prog_t jprog = {
    .text           = text_cp,
    .text_sz        = text_sz,
    .text_off       = e->text_off,
    .entry_pc       = e->entry_pc,
    .sbpf_version   = e->sbpf_version,
    .syscall_set    = e->syscall_set,
    .func_pairs     = fp_cp,
    .func_pairs_cnt = fp_cnt,
  };
  pthread_mutex_unlock( &e->snap_lock );

  fd_vm_jitspec_t * built = trjitt_build_jitspec(
      &jprog, ro_cp ? ro_cp : text_cp, ro_cp ? ro_sz : text_sz, FD_VM_JITCODE_TIER_FULL, sjob );
  free( text_cp );
  free( ro_cp );
  free( fp_cp );

  if( built && built->total_sz >= sizeof(fd_vm_jitspec_t) &&
      __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) == generation &&
      __atomic_load_n( &e->slot_state, __ATOMIC_ACQUIRE ) == FD_TRJITT_SLOT_READY ) {
    int dup = 0;
    for( uint d = 0U; d < FD_VM_JITSPEC_WAYS; d++ ) {
      if( d != way && __atomic_load_n( &e->active_specs[ d ], __ATOMIC_ACQUIRE ) != NULL &&
          e->spec_keys[ d ] == built->shape_key ) {
        dup = 1;
        break;
      }
    }
    if( !dup ) {
      ulong map_sz = fd_ulong_align_up( built->total_sz, 4096UL );
      uchar * rx = trjitt_mmap_zero_la48( map_sz );
      if( FD_LIKELY( rx != NULL ) ) {
        memcpy( rx, built, (size_t)built->total_sz );
        if( map_sz > built->total_sz ) memset( rx + built->total_sz, 0xCC, (size_t)(map_sz - built->total_sz) );
        if( FD_LIKELY( mprotect( rx, (size_t)map_sz, PROT_READ | PROT_EXEC ) == 0 &&
                       __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) == generation &&
                       __atomic_load_n( &e->slot_state, __ATOMIC_ACQUIRE ) == FD_TRJITT_SLOT_READY ) ) {
          e->spec_map_sz[ way ] = map_sz;
          e->spec_keys  [ way ] = built->shape_key;
          __atomic_store_n( &e->active_specs[ way ], (fd_vm_jitspec_t const *)rx, __ATOMIC_RELEASE );
          __atomic_fetch_add( &g_trjitt.stat_spec_compiles, 1UL,            __ATOMIC_RELAXED );
          __atomic_fetch_add( &g_trjitt.stat_code_bytes,   built->total_sz, __ATOMIC_RELAXED );
        } else {
          trjitt_munmap_la48( rx, map_sz );
        }
      }
    }
  }
  if( built ) trjitt_free_jitspec( built );
  if( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) == generation ) {
    __atomic_store_n( &e->spec_states[ way ], FD_VM_JITSPEC_WAY_DONE, __ATOMIC_RELEASE );
  }
  __atomic_store_n( &sjob->state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
}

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
  char const * env_cpus = fd_ed_env_cstr( "EMBERDANCER_JIT_CPUS" );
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
      if( job.is_full_promo == 2 && job.spec_qslot < FD_VM_JITSPEC_QUEUE_CNT ) {
        __atomic_store_n( &g_trjitt.priv_spec_job[ job.spec_qslot ].state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
      }
      trjitt_reap_retired_rcu();
      pthread_mutex_lock( &g_trjitt.q_lock );
      g_trjitt.in_flight--;
      if( g_trjitt.q_cnt == 0U && g_trjitt.in_flight == 0U ) {
        pthread_cond_broadcast( &g_trjitt.q_idle_cv );
      }
      pthread_mutex_unlock( &g_trjitt.q_lock );
      continue;
    }
    if( job.is_full_promo == 2 ) {
      trjitt_build_entry_spec_bg( e, job.generation, job.spec_way, job.spec_qslot );
    } else if( !job.is_full_promo ) {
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

          /* Keep snapshot when online specialization is active for this hot program;
             otherwise release immediately, drain quiescent readers, and release Quick W^X map! */
          if( !__atomic_load_n( &g_trjitt.spec_enable, __ATOMIC_RELAXED ) ||
              e->text_sz < 16UL * 8UL || e->text_sz > 250000UL * 8UL ) {
            trjitt_free_entry_snapshot( e );
          }
          if( old_prog ) {
            trjitt_retire_prog_rcu( old_prog );
          }
        }
      } else {
        /* Keep running existing Quick program if Full promotion failed */
        if( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) == job.generation ) {
          __atomic_store_n( &e->compile_state, FD_TRJITT_CSTATE_FULL_READY, __ATOMIC_RELEASE );
          if( !__atomic_load_n( &g_trjitt.spec_enable, __ATOMIC_RELAXED ) ) {
            trjitt_free_entry_snapshot( e );
          }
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
  pthread_mutex_init( &g_trjitt.slot_prog_lock, NULL );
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

  g_trjitt.scratch_check         = fd_ed_env_bool( "EMBERDANCER_JIT_SCRATCH_CHECK", 0 );
  g_trjitt.mem_check             = fd_ed_env_verify( "EMBERDANCER_VERIFY_REGION_MEM" );
  g_trjitt.spec_enable           = 1;
  g_trjitt.spec_verify           = fd_ed_env_verify( NULL );
  char const * layout_log = fd_ed_env_cstr( "EMBERDANCER_LAYOUT_LOG" );
  if( FD_UNLIKELY( layout_log ) ) {
    g_trjitt.layout_log = fopen( layout_log, "w" );
    if( FD_UNLIKELY( !g_trjitt.layout_log ) ) FD_LOG_ERR(( "EMBERDANCER_LAYOUT_LOG: cannot write %s", layout_log ));
  }
  g_trjitt.max_cpi_depth         = fd_ed_env_ulong( "EMBERDANCER_MAX_CPI_DEPTH",  64UL, 9UL, 1024UL );
  g_trjitt.tier2_cu_threshold    = fd_ed_env_ulong( "EMBERDANCER_TIER2_CU",       2000000UL, 1UL, ULONG_MAX );
  g_trjitt.tier2_calls_threshold = fd_ed_env_ulong( "EMBERDANCER_TIER2_CALLS",    64UL, 1UL, ULONG_MAX );
  g_trjitt.lazy_slot_threshold   = fd_ed_env_ulong( "EMBERDANCER_LAZY_SLOTS",     FD_TRJITT_LAZY_SLOTS_DEF, 0UL, ULONG_MAX );
}

void
fd_vm_trjitt_set_verify_region_mem( int verify ) {
  pthread_once( &g_trjitt_once, trjitt_init_once );
  __atomic_store_n( &g_trjitt.mem_check, verify ? 1 : 0, __ATOMIC_RELEASE );
}

void
fd_vm_trjitt_set_online_specialize( int enable ) {
  pthread_once( &g_trjitt_once, trjitt_init_once );
  __atomic_store_n( &g_trjitt.spec_enable, enable ? 1 : 0, __ATOMIC_RELEASE );
  if( g_trjitt.shared_ctl ) {
    __atomic_store_n( &g_trjitt.shared_ctl->spec_disabled, enable ? 0U : 1U, __ATOMIC_RELEASE );
  }
}

void
fd_vm_trjitt_set_verify_specialize( int verify ) {
  pthread_once( &g_trjitt_once, trjitt_init_once );
  __atomic_store_n( &g_trjitt.spec_verify, verify ? 1 : 0, __ATOMIC_RELEASE );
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
  (void)trjitt_load_sym( &g_trjitt.fn_resume_index, sizeof(g_trjitt.fn_resume_index), handle, "trjitt_host_resume_index" );
  (void)trjitt_load_sym( &g_trjitt.fn_compile_resumable, sizeof(g_trjitt.fn_compile_resumable), handle, "trjitt_host_compile_resumable_with_registries" );
  (void)trjitt_load_sym( &g_trjitt.fn_kind_forward,      sizeof(g_trjitt.fn_kind_forward),      handle, "trjitt_kind_build_forward_with_registries"   );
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
  (void)trjitt_load_sym( &g_trjitt.fn_slot_prog_prepare_reg,      sizeof(g_trjitt.fn_slot_prog_prepare_reg),      handle, "trjitt_slot_prog_prepare_with_registries" );
  (void)trjitt_load_sym( &g_trjitt.fn_slot_prog_free,             sizeof(g_trjitt.fn_slot_prog_free),             handle, "trjitt_slot_prog_free"                    );
  (void)trjitt_load_sym( &g_trjitt.fn_slot_prog_fast_prefix,      sizeof(g_trjitt.fn_slot_prog_fast_prefix),      handle, "trjitt_slot_prog_fast_prefix"             );
  (void)trjitt_load_sym( &g_trjitt.fn_fast_prefix_compile_resume, sizeof(g_trjitt.fn_fast_prefix_compile_resume), handle, "trjitt_fast_prefix_compile_resume"        );
  (void)trjitt_load_sym( &g_trjitt.fn_fast_prefix_export_patches, sizeof(g_trjitt.fn_fast_prefix_export_patches), handle, "trjitt_fast_prefix_export_patches"        );
  (void)trjitt_load_sym( &g_trjitt.fn_fast_prefix_free,           sizeof(g_trjitt.fn_fast_prefix_free),           handle, "trjitt_fast_prefix_free"                  );
  (void)trjitt_load_sym( &g_trjitt.fn_kind_build_reg,             sizeof(g_trjitt.fn_kind_build_reg),             handle, "trjitt_kind_build_with_registries"        );
  (void)trjitt_load_sym( &g_trjitt.fn_kind_export,                sizeof(g_trjitt.fn_kind_export),                handle, "trjitt_kind_export"                       );
  (void)trjitt_load_sym( &g_trjitt.fn_kind_free,                  sizeof(g_trjitt.fn_kind_free),                  handle, "trjitt_kind_free"                         );
  if( FD_UNLIKELY( g_trjitt.fn_ctx_size()!=sizeof(TrjittNativeCtx) ) )
    FD_LOG_ERR(( "this program needs another trjitt library: the context of %s has %lu bytes, here it has %lu", name, (ulong)g_trjitt.fn_ctx_size(), sizeof(TrjittNativeCtx) ));

  g_trjitt.dl_handle = handle;
  __atomic_store_n( &g_trjitt.lib_loaded, 1, __ATOMIC_RELEASE );
}

static void
trjitt_start_workers( uint workers ) {
  if( g_trjitt.num_workers || !workers ) return;
  if( !g_trjitt.q_buf ) {
    uint q_cap = (uint)fd_ed_env_ulong( "EMBERDANCER_JIT_QUEUE_CAP", 2048UL, 16UL, 65536UL );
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

  if( fd_ed_env_cstr( "EMBERDANCER_VM_REPORT" ) != NULL ) {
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
    for( uint w = 0U; w < FD_VM_JITSPEC_WAYS; w++ ) {
      if( e->active_specs[ w ] && e->spec_map_sz[ w ] ) {
        trjitt_munmap_la48( (uchar *)(uintptr_t)e->active_specs[ w ], e->spec_map_sz[ w ] );
        e->active_specs[ w ] = NULL;
        e->spec_map_sz [ w ] = 0UL;
      }
    }
    trjitt_free_entry_snapshot( e );
  }

  pthread_mutex_lock( &g_trjitt.slot_prog_lock );
  for( uint i = 0U; i < FD_TRJITT_SLOT_PROG_CACHE_CAP; i++ ) {
    fd_vm_trjitt_sprog_ref_t * ref = g_trjitt.slot_prog_cache[ i ].ref;
    g_trjitt.slot_prog_cache[ i ].ref = NULL;
    if( ref && --ref->refcnt == 0U ) {
      if( ref->sprog && g_trjitt.fn_slot_prog_free ) g_trjitt.fn_slot_prog_free( ref->sprog );
      free( ref );
    }
  }
  pthread_mutex_unlock( &g_trjitt.slot_prog_lock );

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
  e->spec_armed     = 0U;
  for( uint w = 0U; w < FD_VM_JITSPEC_WAYS; w++ ) {
    e->active_specs[ w ] = NULL;
    e->spec_map_sz [ w ] = 0UL;
    e->spec_keys   [ w ] = 0UL;
    e->spec_states [ w ] = FD_VM_JITSPEC_WAY_FREE;
    e->spec_qslot  [ w ] = 0U;
    e->spec_tries  [ w ] = 0U;
  }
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
    int spec_busy = 0;
    for( uint w = 0U; w < FD_VM_JITSPEC_WAYS; w++ ) {
      uint sst = __atomic_load_n( &e->spec_states[ w ], __ATOMIC_ACQUIRE );
      if( sst == FD_VM_JITSPEC_WAY_BUSY_S0 || sst == FD_VM_JITSPEC_WAY_BUSY_S1 || sst == FD_VM_JITSPEC_WAY_QUEUED ) {
        spec_busy = 1;
        break;
      }
    }
    if( spec_busy ) continue;

    if( __atomic_load_n( &e->clock_ref, __ATOMIC_RELAXED ) != 0U ) {
      __atomic_store_n( &e->clock_ref, 0U, __ATOMIC_RELAXED );
      continue;
    }

    uint expected = FD_TRJITT_SLOT_READY;
    if( __atomic_compare_exchange_n( &e->slot_state, &expected, FD_TRJITT_SLOT_CLAIMING, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE ) ) {
      __atomic_fetch_add( &e->generation, 1UL, __ATOMIC_ACQ_REL );
      TrjittHostProgram * old_prog = __atomic_exchange_n( &e->active_prog, NULL, __ATOMIC_ACQ_REL );
      for( uint w = 0U; w < FD_VM_JITSPEC_WAYS; w++ ) {
        uint exp_s1 = FD_VM_JITSPEC_WAY_WANT_S1;
        if( __atomic_compare_exchange_n( &e->spec_states[ w ], &exp_s1, FD_VM_JITSPEC_WAY_FREE,
                                         0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
          uint q = e->spec_qslot[ w ];
          if( q < FD_VM_JITSPEC_QUEUE_CNT &&
              g_trjitt.priv_spec_job[ q ].entry_idx == idx &&
              g_trjitt.priv_spec_job[ q ].way       == w ) {
            uint exp_f = FD_VM_JITSPEC_JOB_FILLING;
            (void)__atomic_compare_exchange_n( &g_trjitt.priv_spec_job[ q ].state, &exp_f, FD_VM_JITSPEC_JOB_FREE,
                                               0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED );
          }
        }
        fd_vm_jitspec_t const * old_sp = __atomic_exchange_n( &e->active_specs[ w ], NULL, __ATOMIC_ACQ_REL );
        if( old_sp && e->spec_map_sz[ w ] ) {
          if( old_sp->total_sz ) __atomic_fetch_sub( &g_trjitt.stat_code_bytes, old_sp->total_sz, __ATOMIC_RELAXED );
          trjitt_retire_spec_rcu( (uchar *)(uintptr_t)old_sp, e->spec_map_sz[ w ] );
          e->spec_map_sz[ w ] = 0UL;
        }
        __atomic_store_n( &e->spec_states[ w ], FD_VM_JITSPEC_WAY_FREE, __ATOMIC_RELEASE );
      }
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
  fd_vm_jitspec_t const *   kind_spec; /* non-NULL while Stage 2 KindSynth code runs */
  ulong             kind_orig_stack_wlen;
  ulong             kind_orig_heap_wlen;
  ulong             kind_stack_reach;
  ulong             kind_stack_lo;
  ulong             kind_stack_hi;
  ulong             kind_heap_reach;
  ulong             kind_heap_lo;
  ulong             kind_heap_hi;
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
  uint              hole_resume;   /* native code asks the host at a hole and goes on, else it ends there */
  uint              split_cnt;     /* entries of split that trjitt_refresh_holes made */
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

/* The guest frames below the deepest one that the native stack tells of,
   which native code may have written too.  A helper that it runs without
   a native call (the certified __multi3) leaves its frame there.  It
   writes no further: Trjitt.Backend.X64FundedMulti3Window.  A helper
   that calls others has to mark how deep it went on the native stack. */
#define TRJITT_FRAMES_UNSEEN (1UL)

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

/* Account metadata is indexed by instruction position, tracking by
   transaction position.  Standalone VMs can have a different layout. */
static inline ulong
trjitt_region_track_idx( fd_vm_t const * v,
                         ulong           m ) {
  fd_instr_info_t const * instr = v->instr_ctx ? v->instr_ctx->instr : NULL;
  ulong ti = FD_LIKELY( instr && m<instr->acct_cnt ) ? instr->accounts[ m ].index_in_transaction : ULONG_MAX;
  return fd_exec_payer_track_idx_hint( fd_exec_payer_tls, fd_vm_account( v, m ), ti );
}

static inline void
trjitt_region_read( fd_vm_t const * v,
                    ulong           m,
                    ulong           off,
                    ulong           sz ) {
  ulong ti = trjitt_region_track_idx( v, m );
  if( FD_LIKELY( ti!=ULONG_MAX && sz ) ) fd_exec_payer_track_range( fd_exec_payer_tls, ti, off, sz );
}

static inline void
trjitt_region_read_all( fd_vm_t const * v,
                        ulong           m ) {
  ulong ti = trjitt_region_track_idx( v, m );
  if( FD_LIKELY( ti!=ULONG_MAX ) ) fd_exec_payer_track_opaque( fd_exec_payer_tls, ti );
}

/* What native code may do itself in input region r, with all of it open */
static inline uint
trjitt_region_flags( fd_vm_t const *              v,
                     fd_vm_input_region_t const * r,
                     uint *                       inout_cow_cnt ) {
  if( !r->is_writable ) return 0U;
  if( fd_vm_has_accounts( v ) && r->acc_region_meta_idx != ULONG_MAX &&
      fd_vm_acc_store_traps( v, r->acc_region_meta_idx ) ) {
    (*inout_cow_cnt)++;
    return TRJITT_EXT_REGION_COW;
  }
  return TRJITT_EXT_REGION_WRITABLE | ( r->address_space_reserved > (ulong)r->region_sz ? TRJITT_EXT_REGION_GROWABLE : 0U );
}

static inline TrjittExtRegion
trjitt_make_ext_region( fd_vm_t const *              v,
                        fd_vm_input_region_t const * r,
                        uint                         idx,
                        uint                         lazy_read,
                        uint *                       inout_cow_cnt,
                        uint *                       inout_la48_ok ) {
  uint flags = trjitt_region_flags( v, r, inout_cow_cnt );
  /* Arm TRJITT_EXT_REGION_LAZY_READ exclusively on region[1]
     (account.data, acc_region_meta_idx != ULONG_MAX), never on
     region[0] header, so entrypoint::deserialize pays 0 traps.
     Per the trjitt LAZY_READ contract, len starts at lazy_open_len
     (< region_sz) so any load past the already-opened prefix traps
     with TRJITT_FAULT_LOAD_AV; if the region is writable, keep COW
     armed so a store before full open also traps cleanly. */
  uint64_t reg_len = (uint64_t)r->region_sz;
  if( FD_UNLIKELY( lazy_read && r->region_sz > 0U && fd_vm_has_accounts( v ) && r->acc_region_meta_idx != ULONG_MAX ) ) {
    ulong ti   = trjitt_region_track_idx( v, r->acc_region_meta_idx );
    uint  llen = fd_exec_payer_data_lazy_len_idx( fd_exec_payer_tls, ti, r->region_sz );
    if( llen < r->region_sz ) {
      if( flags & TRJITT_EXT_REGION_WRITABLE ) {
        if( !( flags & TRJITT_EXT_REGION_COW ) ) (*inout_cow_cnt)++;
        flags = ( flags & ~TRJITT_EXT_REGION_WRITABLE ) | TRJITT_EXT_REGION_COW;
      }
      flags  |= TRJITT_EXT_REGION_LAZY_READ;
      reg_len = (uint64_t)llen;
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
  if( !r->is_writable || !fd_vm_has_accounts( v ) || r->acc_region_meta_idx == ULONG_MAX ) return NULL;
  fd_acc_t * acc = fd_vm_account( v, r->acc_region_meta_idx );
  if( FD_LIKELY( !acc || !acc->_dirty_shift ) ) return NULL;
  uchar const * touched = fd_vm_acc_touched( v, r->acc_region_meta_idx );
  return touched && *touched && acc->_lazy != FD_ACCDB_LAZY_UNOWN ? acc : NULL;
}

/* A load or store native code makes at once has at most 8 bytes */
#define FD_TRJITT_ACCESS_OVER (7UL)

/* The size of the chunks that fd_accdb.c marks.  Only early runs mark
   smaller ones (fd_exec_early.c). */
#define FD_TRJITT_TRACK_SHIFT_MIN (12U)

/* If input region j is an account that is opened for loads chunk by chunk
   (fd_exec_payer_data_lazy_load) and is not all open, sets *open to the
   chunks that are and *shift to their size, and returns 1. */
static inline int
trjitt_open_chunks( fd_vm_trjitt_inv_t const * inv,
                    uint                       j,
                    ulong *                    open,
                    uint *                     shift ) {
  if( FD_LIKELY( !FD_TRJITT_SPLIT || !(inv->regions[ j ].flags & TRJITT_EXT_REGION_LAZY_READ) ) ) return 0;
  fd_vm_t const * v = inv->vm;
  ulong ti = trjitt_region_track_idx( v, v->input_mem_regions[ j ].acc_region_meta_idx );
  if( FD_UNLIKELY( ti==ULONG_MAX ) ) return 0;
  fd_exec_read_track_t const * t = &fd_exec_payer_tls->track[ ti ];
  if( FD_UNLIKELY( !fd_exec_payer_data_chunked( t ) ) ) return 0;
  *open  = t->open_chunks;
  *shift = (uint)t->chunk_shift;
  return 1;
}

/* Whether one entry is not enough for input region j */
static inline int
trjitt_in_pieces( fd_vm_trjitt_inv_t const * inv,
                  uint                       j ) {
  if( !FD_TRJITT_SPLIT ) return 0;
  ulong open;
  uint  shift;
  if( inv->regions[ j ].flags & TRJITT_EXT_REGION_COW ) {
    /* Chunks have to be longer than what an access may reach over an end.
       An early run does not track smaller ones (fd_exec_payer_vm_enter).
       If somebody does, all stores go to the host until the first one it
       gets (trjitt_open_store_at). */
    fd_acc_t const * acc = trjitt_tracked_acc( inv->vm, j );
    if( acc ) return acc->_dirty_shift >= FD_EXEC_PAYER_VM_SHIFT_MIN;
  }
  return trjitt_open_chunks( inv, j, &open, &shift ) && ( open & ( open+1UL ) ); /* more than a prefix */
}

/* Writes the entries of input region j to out, which has room for max.
   Returns how many, or 0 if there are more.  acc is its account if the
   stores to it are tracked, else NULL.

   inv->regions has a tracked account in one entry that sends every store
   to the host.  Here each run of chunks that are marked already gets an
   entry that can be stored to directly, so that only the first store to
   a chunk goes to the host.  Likewise only what is open of an account
   with LAZY_READ is in an entry, so that a load from anywhere else goes
   to the host.

   Native code uses the last entry that starts at or below an address, and
   needs all of the access to be inside it (or any other entry that holds
   the access: all of them map an address to the same place, and none has
   bytes that are not open).  If it is not, a load goes to the host if the
   entry has LAZY_READ, and a store if it has COW or GROWABLE.  So:

     - What is not open needs no entry.  It is behind an open run, or
       behind the empty entry that the account starts with, and these have
       LAZY_READ.

     - Within an open run no load may cross the end of its entry, unless
       it crosses the end of the run.  So entries that cannot be stored to
       go on to the end of the run, over what follows.  And if the chunks
       that can be stored to end within the run, their last bytes, where
       an access may cross the end, are in an entry that cannot be stored
       to.  A store there marks the next chunk too (trjitt_open_store_at),
       which moves the end. */
static uint
trjitt_split_region( fd_vm_trjitt_inv_t const * inv,
                     uint                       j,
                     fd_acc_t const *           acc,
                     TrjittExtRegion *          out,
                     uint                       max ) {
  fd_vm_input_region_t const * in    = &inv->vm->input_mem_regions[ j ];
  TrjittExtRegion const *      r     = &inv->regions[ j ];
  ulong const                  len   = (ulong)in->region_sz;
  uint const                   trap  = in->is_writable ? TRJITT_EXT_REGION_COW : 0U;
  uint const                   grow  = in->address_space_reserved > len ? TRJITT_EXT_REGION_GROWABLE : 0U;
  uint                         n     = 0U;
  ulong                        open  = ~0UL;
  uint                         shift = 63U; /* all is one chunk */
  if( FD_UNLIKELY( !trjitt_open_chunks( inv, j, &open, &shift ) && (r->flags & TRJITT_EXT_REGION_LAZY_READ) ) ) {
    if( FD_UNLIKELY( !max ) ) return 0U;
    out[ 0 ] = *r;
    return 1U;
  }
# define PUT( at, end, fl ) do {                                                                                                    \
    if( FD_UNLIKELY( n >= max ) ) return 0U;                                                                                        \
    out[ n++ ] = (TrjittExtRegion){ .vm_addr = r->vm_addr + (at), .len = (end) - (at), .host_ptr = r->host_ptr + (at), .flags = (fl), .region_index = j }; \
  } while(0)
  if( !( open & 1UL ) ) PUT( 0UL, 0UL, trap | TRJITT_EXT_REGION_LAZY_READ );
  for( ulong c = 0UL; c < 64UL && ( open >> c ); ) {
    c += (ulong)fd_ulong_find_lsb( open >> c );
    ulong run  = ~( open >> c );
    ulong next = run ? c + (ulong)fd_ulong_find_lsb( run ) : 64UL;
    ulong lo   = shift == 63U ? 0UL : c << shift; /* the run is [lo,hi) */
    ulong hi   = next >= 64UL ? len : fd_ulong_min( next << shift, len );
    c = next;
    if( FD_UNLIKELY( lo >= len ) ) break;
    uint  lazy = hi < len ? TRJITT_EXT_REGION_LAZY_READ : 0U;
    ulong at   = lo; /* where the next entry that cannot be stored to starts */
    if( acc ) {
      ulong w1 = lo & ~( ( 1UL << acc->_dirty_shift ) - 1UL );
      for( ulong w0; fd_accdb_acc_dirty_next( acc, &w0, &w1 ) && w0 < hi; ) {
        ulong beg = fd_ulong_max( w0, lo );
        ulong end = fd_ulong_min( w1, hi );
        if( beg > at ) PUT( at, hi, trap | lazy );
        PUT( beg, end, TRJITT_EXT_REGION_WRITABLE | ( end < hi ? 0U : lazy ? lazy | TRJITT_EXT_REGION_GROWABLE : grow ) );
        at = end == hi ? hi : end - FD_TRJITT_ACCESS_OVER;
      }
    }
    if( at < hi ) PUT( at, hi, trap | lazy );
  }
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
   that starts there first is kept in the low 16 bits (row0) and the next
   region sharing that 8 KiB page in the high 16 bits (row1), so interleaved
   account header and account data accesses both hit without binary search.
   The first skip entries, the whole stack and heap,
   are left out: stack, heap and input all start at a multiple of 512
   pages, so they would take the words of the first accounts, and native
   code only looks there for a store to a part that is not open yet. */
static inline void
trjitt_guess_regions( TrjittNativeCtx * c,
                      ulong             skip ) {
  TrjittExtRegion const * r = c->ext_regions_ptr;
  ulong                   seen[ 8 ] = {0};
  for( ulong i=c->ext_regions_count; i-- > skip; ) {
    if( FD_UNLIKELY( i >= 65536UL ) ) continue;
    if( !r[ i ].len && !( r[ i ].flags & TRJITT_EXT_REGION_LAZY_READ ) ) continue;
    ulong at    = r[ i ].vm_addr >> 13;
    ulong end   = fd_ulong_min( ( r[ i ].vm_addr + ( r[ i ].len ? r[ i ].len - 1UL : 0UL ) ) >> 13, at + 1UL );
    ulong s_end = end & 511UL;
    ulong s_at  = at  & 511UL;
    if( s_end != s_at ) {
      ulong m_end  = 1UL << ( s_end & 63UL );
      uint  hi_end = ( seen[ s_end >> 6 ] & m_end ) ? ( c->region_guess[ s_end ] & 0xFFFFU ) : 0xFFFFU;
      c->region_guess[ s_end ] = ( hi_end << 16 ) | (uint)i;
      seen[ s_end >> 6 ] |= m_end;
    }
    ulong m_at  = 1UL << ( s_at & 63UL );
    uint  hi_at = ( seen[ s_at >> 6 ] & m_at ) ? ( c->region_guess[ s_at ] & 0xFFFFU ) : 0xFFFFU;
    c->region_guess[ s_at ] = ( hi_at << 16 ) | (uint)i;
    seen[ s_at >> 6 ] |= m_at;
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

/* Makes the entry of input region j again */
static inline void
trjitt_remake_region( fd_vm_trjitt_inv_t * inv,
                      uint                 j ) {
  fd_vm_t const * v = inv->vm;
  uint was_cow = (inv->regions[ j ].flags & TRJITT_EXT_REGION_COW) != 0U;
  uint new_cow = 0U;
  inv->regions[ j ] = trjitt_make_ext_region(
      v, &v->input_mem_regions[ j ], j, inv->lazy_read, &new_cow, &inv->la48_ok );
  if( was_cow && !new_cow && inv->cow_cnt > 0U ) inv->cow_cnt--;
  else if( !was_cow && new_cow )                 inv->cow_cnt++;
}

/* EMBERDANCER_JIT_SCRATCH_CHECK=1: aborts unless the table that was just
   published is one that native code can work with.  These are the
   conditions of entryB in the compiler library's RegionTableCheck.lean,
   but that an access may leave its entry if the entry sends it to the
   host.  And no entry may have bytes that are not open, or that can be
   stored to without a mark. */
static __attribute__((noinline,cold)) void
trjitt_check_table( fd_vm_trjitt_inv_t const * inv ) {
  TrjittNativeCtx const * c    = &inv->ctx;
  fd_vm_t const *         v    = inv->vm;
  uint                    lead = inv->bounded ? FD_TRJITT_REGION_LEAD : 0U;
  uint                    prev = UINT_MAX;
# define CHECK( x ) do {                                                                                                           \
    if( FD_UNLIKELY( !(x) ) ) FD_LOG_CRIT(( "entry %lu of the region table (region %u, at %lx, %lu bytes, flags %x): not %s", i, j, r->vm_addr, r->len, r->flags, #x )); \
  } while(0)
  for( ulong i = lead; i < c->ext_regions_count; i++ ) {
    TrjittExtRegion const *      r    = &c->ext_regions_ptr[ i ];
    uint                         j    = r->region_index;
    CHECK( j < v->input_mem_regions_cnt && ( prev == UINT_MAX || j == prev || j == prev + 1U ) );
    fd_vm_input_region_t const * in   = &v->input_mem_regions[ j ];
    ulong                        base = FD_VM_MEM_MAP_INPUT_REGION_START + in->vaddr_offset;
    ulong                        stop = base + (ulong)in->region_sz;
    ulong                        end  = r->vm_addr + r->len;
    ulong                        next = i + 1UL < c->ext_regions_count ? c->ext_regions_ptr[ i + 1UL ].vm_addr : ULONG_MAX - 7UL;
    CHECK( j == prev ? r->vm_addr >= base : r->vm_addr == base );
    CHECK( end <= stop && r->vm_addr <= next );
    CHECK( r->host_ptr == (uint8_t *)in->haddr + ( r->vm_addr - base ) );
    CHECK( ( r->flags & 3U ) == TRJITT_EXT_REGION_WRITABLE || ( r->flags & 3U ) == TRJITT_EXT_REGION_COW ? in->is_writable : !( r->flags & 3U ) && !in->is_writable );
    prev = j;
    for( uint h = 0U; h < inv->hole_cnt; h++ ) { /* nor a balance that is hidden */
      CHECK( inv->hole_region[ h ] != j || end <= inv->hole_vaddr[ h ] || r->vm_addr >= inv->hole_vaddr[ h ] + 8UL );
    }
    if( FD_UNLIKELY( trjitt_has_hole_in_region( inv, j ) ) ) continue;
    if( r->vm_addr < next && end < fd_ulong_min( stop, next + FD_TRJITT_ACCESS_OVER ) ) {
      CHECK( r->flags & TRJITT_EXT_REGION_LAZY_READ );
      CHECK( !in->is_writable || ( r->flags & ( TRJITT_EXT_REGION_COW | TRJITT_EXT_REGION_GROWABLE ) ) );
    }
    ulong open;
    uint  shift;
    if( r->len && trjitt_open_chunks( inv, j, &open, &shift ) ) {
      CHECK( !( fd_wavestate_chunk_range_mask( r->vm_addr - base, r->len, shift ) & ~open ) );
    }
    fd_acc_t const * acc = trjitt_tracked_acc( v, j );
    if( acc && r->len && ( r->flags & TRJITT_EXT_REGION_WRITABLE ) ) {
      for( ulong k = ( r->vm_addr - base ) >> acc->_dirty_shift; k <= ( end - 1UL - base ) >> acc->_dirty_shift; k++ ) {
        CHECK( ( acc->_dirty[ k >> 6 ] >> ( k & 63UL ) ) & 1UL );
      }
    }
  }
# undef CHECK
}

/* A hidden balance is an eight-byte gap between two pieces of one
   header.  Keep the left address and the right end (including the flags
   for an access past that end).  The rows following the pair change
   number, but every cached window still names the same bytes with the
   same rights.  This is HostLayout.joinAt in the compiler.  Keep
   has_split set even at the last gap: the active table is still split[]
   and has to follow the next change to regions[]. */
static inline int
trjitt_join_balance( fd_vm_trjitt_inv_t * inv,
                     uint                 j,
                     ulong                addr ) {
  TrjittNativeCtx * c = &inv->ctx;
  if( FD_UNLIKELY( c->ext_regions_ptr!=inv->split ) ) return 0;
  ulong n = c->ext_regions_count;
  for( ulong i=1UL; i<n; i++ ) {
    TrjittExtRegion * right = inv->split + i;
    if( right->vm_addr!=addr+8UL || right->region_index!=j ) continue;
    TrjittExtRegion * left = right-1;
    if( FD_UNLIKELY( left->region_index!=j || left->vm_addr+left->len!=addr ||
                     left->host_ptr+left->len+8UL!=right->host_ptr ||
                     ((left->flags ^ right->flags) & (TRJITT_EXT_REGION_WRITABLE | TRJITT_EXT_REGION_COW)) ) ) return 0;
    left->len   = right->vm_addr - left->vm_addr + right->len;
    left->flags = right->flags;
    memmove( right, right+1, (n-i-1UL)*sizeof(TrjittExtRegion) );
    c->ext_regions_count = n-1UL;
    return 1;
  }
  return 0;
}

/* Points native code at the region table: inv->regions, or a copy of it
   that has accounts of which some chunks are open or can be stored to in
   pieces */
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
            if( FD_LIKELY( inv->hole_resume ) ) { /* what is not inside goes to the host */
              piece->flags |= TRJITT_EXT_REGION_LAZY_READ | ( (r->flags & TRJITT_EXT_REGION_WRITABLE) ? TRJITT_EXT_REGION_GROWABLE : 0U );
            }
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
      if( FD_LIKELY( !trjitt_in_pieces( inv, j ) ) ) {
        if( FD_LIKELY( fits ) ) inv->split[ cnt++ ] = inv->regions[ j ];
        continue;
      }
      fd_acc_t * acc = trjitt_tracked_acc( v, j );
      uint k = 0U;
      if( FD_LIKELY( fits ) ) k = trjitt_split_region( inv, j, acc, inv->split + cnt, FD_TRJITT_SPLIT_MAX - cnt - ( n - j - 1U ) );
      if( FD_UNLIKELY( !k ) ) {
        /* No room: open all of it, and give up on tracking it */
        if( inv->regions[ j ].flags & TRJITT_EXT_REGION_LAZY_READ ) {
          trjitt_region_read_all( v, v->input_mem_regions[ j ].acc_region_meta_idx );
        }
        if( acc ) fd_accdb_acc_own( acc );
        trjitt_remake_region( inv, j );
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
      if( FD_UNLIKELY( g_trjitt.scratch_check ) ) trjitt_check_table( inv );
      return;
    }
  }

  c->ext_regions_count = lead ? (uint64_t)n + lead : (uint64_t)( n > skip ? n - skip : 0U );
  c->ext_regions_ptr   = c->ext_regions_count ? inv->regions + skip - lead : NULL;
  trjitt_guess_regions( c, lead );
  if( FD_UNLIKELY( g_trjitt.scratch_check ) ) trjitt_check_table( inv );
}

/* trjitt_refresh_all_regions for a table with an entry for each input
   region, as nearly all are: writes the entries, and notes in the same
   pass which of them come first in each 8 KiB (trjitt_guess_regions).
   Returns 0 if a region needs more than one entry or the notes have to
   be made the other way.  The entries are right in any case. */
static inline int
trjitt_refresh_plain( fd_vm_trjitt_inv_t * inv ) {
  TrjittNativeCtx *            c     = &inv->ctx;
  fd_vm_t const *              v     = inv->vm;
  fd_vm_input_region_t const * in    = v->input_mem_regions;
  TrjittExtRegion *            out   = inv->regions;
  uint                         n     = v->input_mem_regions_cnt;
  uint                         cow   = 0U;
  uint                         split = 0U;
  ulong                        high  = 0UL;       /* has bit 47 or a higher one if a region is not below 2^47 */
  int                          plain = 1;
  ulong                        first = ULONG_MAX; /* 8 KiB page of the first region that is not empty */
  ulong                        page  = ULONG_MAX; /* the one that guess is for */
  uint                         guess = 0U;

  for( uint j = 0U; j < n; j++ ) {
    ulong haddr = in[ j ].haddr;
    ulong sz    = (ulong)in[ j ].region_sz;
    ulong va    = FD_VM_MEM_MAP_INPUT_REGION_START + in[ j ].vaddr_offset;
    uint  flags = trjitt_region_flags( v, &in[ j ], &cow );
    out[ j ].vm_addr      = va;
    out[ j ].len          = sz;
    out[ j ].host_ptr     = (uint8_t *)haddr;
    out[ j ].flags        = flags;
    out[ j ].region_index = j;
    if( flags & TRJITT_EXT_REGION_COW ) split |= (uint)trjitt_in_pieces( inv, j );
    if( FD_UNLIKELY( !sz ) ) continue;
    high |= ( haddr - 1UL ) | ( haddr + sz - 1UL );

    uint  i   = j + FD_TRJITT_REGION_LEAD;
    ulong at  = va >> 13;
    ulong end = fd_ulong_min( ( va + sz - 1UL ) >> 13, at + 1UL );
    if( at != page ) {
      if( page != ULONG_MAX ) c->region_guess[ page & 511UL ] = guess;
      else                    first = at;
      plain &= page == ULONG_MAX || at > page;
      page   = at;
      guess  = ( 0xFFFFU << 16 ) | i;
    } else if( ( guess >> 16 ) == 0xFFFFU ) {
      guess  = ( i << 16 ) | ( guess & 0xFFFFU );
    }
    if( end != at ) {
      c->region_guess[ page & 511UL ] = guess;
      page  = end;
      guess = ( 0xFFFFU << 16 ) | i;
    }
  }
  if( FD_LIKELY( page != ULONG_MAX ) ) c->region_guess[ page & 511UL ] = guess;

  inv->cow_cnt   = cow;
  inv->has_split = split;
  if( FD_UNLIKELY( high >> 47 ) ) inv->la48_ok = 0U;
  return plain && !split && ( page == ULONG_MAX || page - first < 512UL );
}

/* trjitt_refresh_holes is the same for a table that needs more than one
   entry only where a balance is hidden, which is what early runs mostly
   have: it writes inv->regions, and behind room for the first
   FD_TRJITT_REGION_LEAD entries the pieces in inv->split. */
static inline int
trjitt_refresh_holes( fd_vm_trjitt_inv_t * inv ) {
  TrjittNativeCtx *            c     = &inv->ctx;
  fd_vm_t const *              v     = inv->vm;
  fd_vm_input_region_t const * in    = v->input_mem_regions;
  uint                         n     = v->input_mem_regions_cnt;
  uint                         cow   = 0U;
  uint                         h     = 0U; /* holes are in the order of their addresses */
  uint                         cnt   = FD_TRJITT_REGION_LEAD;
  ulong                        high  = 0UL;
  ulong                        first = ULONG_MAX;
  ulong                        page  = ULONG_MAX;
  uint                         guess = 0U;
  if( FD_UNLIKELY( cnt + n + inv->hole_cnt > FD_TRJITT_SPLIT_MAX ) ) return 0;

  for( uint j = 0U; j < n; j++ ) {
    TrjittExtRegion r = {
      .vm_addr      = FD_VM_MEM_MAP_INPUT_REGION_START + in[ j ].vaddr_offset,
      .len          = (ulong)in[ j ].region_sz,
      .host_ptr     = (uint8_t *)in[ j ].haddr,
      .flags        = trjitt_region_flags( v, &in[ j ], &cow ),
      .region_index = j };
    inv->regions[ j ] = r;
    if( FD_UNLIKELY( (r.flags & TRJITT_EXT_REGION_COW) && trjitt_in_pieces( inv, j ) ) ) return 0;
    if( FD_LIKELY( r.len ) ) high |= ( in[ j ].haddr - 1UL ) | ( in[ j ].haddr + r.len - 1UL );

    for( int more = 1; more; ) {
      TrjittExtRegion * e = &inv->split[ cnt ];
      *e = r;
      while( h < inv->hole_cnt && inv->hole_region[ h ] == UINT_MAX ) h++;
      more = h < inv->hole_cnt && inv->hole_region[ h ] == j;
      if( more ) {
        ulong off = inv->hole_vaddr[ h++ ] - r.vm_addr;
        if( FD_UNLIKELY( !off || off >= r.len || off + 8UL >= r.len ) ) return 0;
        e->len       = off;
        if( FD_LIKELY( inv->hole_resume ) ) {
          e->flags |= TRJITT_EXT_REGION_LAZY_READ | ( (r.flags & TRJITT_EXT_REGION_WRITABLE) ? TRJITT_EXT_REGION_GROWABLE : 0U );
        }
        r.vm_addr  += off + 8UL;
        r.host_ptr += off + 8UL;
        r.len      -= off + 8UL;
      }
      uint i = cnt++;
      if( FD_UNLIKELY( !e->len ) ) continue;
      ulong at  = e->vm_addr >> 13;
      ulong end = fd_ulong_min( ( e->vm_addr + e->len - 1UL ) >> 13, at + 1UL );
      if( at != page ) {
        if( page == ULONG_MAX )            first = at;
        else if( FD_UNLIKELY( at < page ) ) return 0;
        else                               c->region_guess[ page & 511UL ] = guess;
        page  = at;
        guess = ( 0xFFFFU << 16 ) | i;
      } else if( ( guess >> 16 ) == 0xFFFFU ) {
        guess = ( i << 16 ) | ( guess & 0xFFFFU );
      }
      if( end != at ) {
        c->region_guess[ page & 511UL ] = guess;
        page  = end;
        guess = ( 0xFFFFU << 16 ) | i;
      }
    }
  }
  if( FD_UNLIKELY( h < inv->hole_cnt ) ) return 0;
  if( FD_LIKELY( page != ULONG_MAX ) ) c->region_guess[ page & 511UL ] = guess;

  inv->cow_cnt = cow;
  if( FD_UNLIKELY( high >> 47 ) ) inv->la48_ok = 0U;
  if( FD_UNLIKELY( page != ULONG_MAX && page - first >= 512UL ) ) return 0;
  inv->split_cnt = cnt;
  return 1;
}

/* What is left to do once inv->regions has an entry for each region.
   plain is what trjitt_refresh_plain returned, or 0, and holes the same
   of trjitt_refresh_holes. */
static inline void
trjitt_finish_regions( fd_vm_trjitt_inv_t * inv,
                       int                  plain,
                       int                  holes ) {
  TrjittNativeCtx * c = &inv->ctx;
  uint              n = inv->vm->input_mem_regions_cnt;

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
    if( FD_LIKELY( holes ) ) {
      for( uint i = 0U; i < FD_TRJITT_REGION_LEAD; i++ ) inv->split[ i ] = lead[ i ];
      c->ext_regions_count = inv->split_cnt;
      c->ext_regions_ptr   = inv->split;
      if( FD_UNLIKELY( g_trjitt.scratch_check ) ) trjitt_check_table( inv );
      return;
    }
    if( FD_LIKELY( plain ) ) {
      c->ext_regions_count = (uint64_t)n + FD_TRJITT_REGION_LEAD;
      c->ext_regions_ptr   = lead;
      if( FD_UNLIKELY( g_trjitt.scratch_check ) ) trjitt_check_table( inv );
      return;
    }
  }
  trjitt_publish_regions( inv );
}

static void
trjitt_refresh_all_regions( fd_vm_trjitt_inv_t * inv ) {
  fd_vm_t const *   v = inv->vm;
  uint              n = v->input_mem_regions_cnt;
  inv->cow_cnt        = 0U;
  inv->region0_in_ext = 0U;
  inv->has_split      = 0U;

  int plain = 0;
  int holes = inv->bounded && !inv->lazy_read && inv->hole_cnt && trjitt_refresh_holes( inv );
  if( FD_LIKELY( holes ) ) {
  } else if( FD_LIKELY( inv->bounded && !inv->lazy_read && !inv->hole_cnt && n < 65536U - FD_TRJITT_REGION_LEAD ) ) {
    plain = trjitt_refresh_plain( inv );
  } else for( uint j = 0U; j < n; j++ ) {
    inv->regions[ j ] = trjitt_make_ext_region(
        v, &v->input_mem_regions[ j ], j, inv->lazy_read, &inv->cow_cnt, &inv->la48_ok );
    if( FD_UNLIKELY( trjitt_in_pieces( inv, j ) ) ) inv->has_split = 1U;
  }

  if( FD_UNLIKELY( inv->hole_cnt ) ) inv->has_split = 1U;
  trjitt_finish_regions( inv, plain, holes );
}

/* The table as fd_vm_call writes it while it makes the regions: what
   trjitt_refresh_plain would make of them.  The notes are a list, as the
   place for them is in the context, which is not there yet. */
#define TRJITT_ROWS_MAX (2U*(uint)FD_TXN_INSTR_ACCT_MAX+1U)
struct trjitt_rows {
  uint            cow_cnt;
  uint            has_split;
  int             plain;
  int             check;   /* make the table the other way too, and abort if it is another one */
  ulong           high;
  uint            note_cnt;
  struct { uint page; uint guess; } note[ 3UL*FD_TXN_INSTR_ACCT_MAX+2UL ];
  TrjittExtRegion row[ FD_TRJITT_REGION_LEAD + TRJITT_ROWS_MAX ];
};
typedef struct trjitt_rows trjitt_rows_t;

/* Aborts unless trjitt_refresh_plain makes the same table as rows */
static __attribute__((noinline,cold)) void
trjitt_check_rows( fd_vm_trjitt_inv_t *  inv,
                   trjitt_rows_t const * rows ) {
  uint const n = inv->vm->input_mem_regions_cnt;
  memset( inv->ctx.region_guess, 0xff, sizeof(inv->ctx.region_guess) );
  int  const plain = trjitt_refresh_plain( inv );
  for( uint j = 0U; j < n; j++ ) {
    TrjittExtRegion const * x = &rows->row[ FD_TRJITT_REGION_LEAD + j ];
    TrjittExtRegion const * y = &inv->regions[ j ];
    if( FD_UNLIKELY( x->vm_addr != y->vm_addr || x->len != y->len || x->host_ptr != y->host_ptr || x->flags != y->flags || x->region_index != y->region_index ) ) {
      FD_LOG_CRIT(( "row %u of %u differs: %lx %lx %x, not %lx %lx %x", j, n, (ulong)x->vm_addr, (ulong)x->len, x->flags, (ulong)y->vm_addr, (ulong)y->len, y->flags ));
    }
  }
  if( FD_UNLIKELY( rows->cow_cnt != inv->cow_cnt || !rows->has_split != !inv->has_split || ( rows->plain && !plain ) ) ) FD_LOG_CRIT(( "table differs: %u %u %i, not %u %u %i", rows->cow_cnt, rows->has_split, rows->plain, inv->cow_cnt, inv->has_split, plain ));
  if( plain && rows->plain ) {
    uint found = 0U;
    for( uint p = 0U; p < 512U; p++ ) found += inv->ctx.region_guess[ p ] != UINT_MAX;
    for( uint k = 0U; k < rows->note_cnt; k++ ) {
      if( FD_UNLIKELY( rows->note[ k ].guess != inv->ctx.region_guess[ rows->note[ k ].page ] ) ) FD_LOG_CRIT(( "note for page %u differs: %x, not %x", rows->note[ k ].page, rows->note[ k ].guess, inv->ctx.region_guess[ rows->note[ k ].page ] ));
    }
    if( FD_UNLIKELY( found != rows->note_cnt ) ) FD_LOG_CRIT(( "%u notes, not %u", rows->note_cnt, found ));
  }
  fd_vm_call_stat.tables++;
}

/* Has inv use rows, instead of trjitt_refresh_all_regions */
static inline void
trjitt_take_rows( fd_vm_trjitt_inv_t * inv,
                  trjitt_rows_t *      rows ) {
  if( FD_UNLIKELY( rows->check ) ) trjitt_check_rows( inv, rows );
  for( uint k = 0U; k < rows->note_cnt; k++ ) inv->ctx.region_guess[ rows->note[ k ].page ] = rows->note[ k ].guess;
  inv->regions        = rows->row + FD_TRJITT_REGION_LEAD;
  inv->cow_cnt        = rows->cow_cnt;
  inv->has_split      = rows->has_split;
  inv->region0_in_ext = 0U;
  if( FD_UNLIKELY( rows->high >> 47 ) ) inv->la48_ok = 0U;
  trjitt_finish_regions( inv, rows->plain, 0 );
}

/* Update the canonical descriptor and flat mirror.  Publish the split
   view once after the last change, before returning to native code. */
static inline void
trjitt_update_region( fd_vm_trjitt_inv_t * inv,
                      uint                 j ) {
  trjitt_remake_region( inv, j );
  if( !inv->has_split && trjitt_in_pieces( inv, j ) ) inv->has_split = 1U;

  if( FD_UNLIKELY( j == 0U && !inv->region0_in_ext ) ) {
    TrjittExtRegion const * r0 = &inv->regions[ 0 ];
    inv->ctx.input_ptr  = r0->host_ptr;
    inv->ctx.input_wptr = r0->host_ptr;
    inv->ctx.input_len  = r0->len;
    inv->ctx.input_wlen = (r0->flags & TRJITT_EXT_REGION_WRITABLE) ? r0->len : 0UL;
  }
}

static inline void
trjitt_refresh_one_region( fd_vm_trjitt_inv_t * inv,
                           uint                 j ) {
  if( FD_UNLIKELY( j>=inv->vm->input_mem_regions_cnt ) ) {
    trjitt_refresh_all_regions( inv );
    return;
  }
  trjitt_update_region( inv, j );
  if( FD_UNLIKELY( inv->has_split ) ) trjitt_publish_regions( inv );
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
         Each word packs two 16-bit indices (row0 in low 16, row1 in high 16)
         into the published table, not inv->regions. */
      uint                    at = 0U;
      uint                    gw = c->region_guess[ (va >> 13) & 511UL ];
      ulong                   g0 = gw & 0xFFFFU;
      ulong                   g1 = gw >> 16;
      TrjittExtRegion const * e0 = g0 < c->ext_regions_count ? c->ext_regions_ptr + g0 : NULL;
      TrjittExtRegion const * e1 = g1 < c->ext_regions_count ? c->ext_regions_ptr + g1 : NULL;
      if( FD_LIKELY( e0 && va >= e0->vm_addr && va - e0->vm_addr < e0->len && e0->region_index < cnt ) ) {
        at = e0->region_index;
      } else if( FD_LIKELY( e1 && va >= e1->vm_addr && va - e1->vm_addr < e1->len && e1->region_index < cnt ) ) {
        at = e1->region_index;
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
      if( FD_LIKELY( fd_vm_has_accounts( v ) && m != ULONG_MAX ) ) {
        trjitt_region_read( v, m, rel, sz );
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

static inline ulong
trjitt_builtin_kind_effect( uint id ) {
# define K_FIXED( r, n ) ( (ulong)(r) | ( (ulong)(n) << 4 ) )
# define K_UPTO( r, l )  ( (ulong)(r) | 8UL | ( (ulong)(l) << 4 ) )
# define K_TWO( a, b )   ( 3UL | ( (ulong)(a) << 4 ) | ( (ulong)(b) << 16 ) )
  switch( id ) {
  case FD_SYSCALL_HASH_MEMCPY:
  case FD_SYSCALL_HASH_MEMMOVE:
  case FD_SYSCALL_HASH_MEMSET:           return K_TWO( K_UPTO( 1, 3 ), 0UL );
  case FD_SYSCALL_HASH_MEMCMP:           return K_TWO( K_FIXED( 4, 4 ), 0UL );
  case FD_SYSCALL_HASH_SHA256:           return K_TWO( K_FIXED( 3, 32 ), 0UL );
  case FD_SYSCALL_HASH_CREATE_PDA:       return K_TWO( K_FIXED( 4, 32 ), 0UL );
  case FD_SYSCALL_HASH_TRY_FIND_PDA:     return K_TWO( K_FIXED( 4, 32 ), K_FIXED( 5, 1 ) );
  case FD_SYSCALL_HASH_GET_CLOCK:        return K_TWO( K_FIXED( 1, 40 ), 0UL );
  case FD_SYSCALL_HASH_GET_RENT:         return K_TWO( K_FIXED( 1, 24 ), 0UL );
  case FD_SYSCALL_HASH_GET_SYSVAR:       return K_TWO( K_UPTO( 2, 4 ), 0UL );
  case FD_SYSCALL_HASH_GET_RETURN_DATA:  return K_TWO( K_UPTO( 1, 2 ), K_FIXED( 3, 32 ) );
  case FD_SYSCALL_HASH_GET_STACK_HEIGHT: return 3UL;
  case FD_SYSCALL_HASH_INVOKE_C:
  case FD_SYSCALL_HASH_INVOKE_RUST:      return 4UL;
  case FD_SYSCALL_HASH_ABORT:
  case FD_SYSCALL_HASH_PANIC:
  case FD_SYSCALL_HASH_LOG:
  case FD_SYSCALL_HASH_LOG_64:
  case FD_SYSCALL_HASH_LOG_CU:
  case FD_SYSCALL_HASH_LOG_PUBKEY:
  case FD_SYSCALL_HASH_LOG_DATA:
  case FD_SYSCALL_HASH_SET_RETURN_DATA:  return 1UL;
  default:                               return 0UL;
  }
# undef K_TWO
# undef K_UPTO
# undef K_FIXED
}

static int64_t
trjitt_callback_slow( TrjittNativeCtx * c );

static int64_t
trjitt_callback_general( TrjittNativeCtx * c );

static int64_t
trjitt_kind_syscall_cb( fd_vm_trjitt_inv_t * inv ) {
  TrjittNativeCtx *       c  = &inv->ctx;
  fd_vm_jitspec_t const * sp = inv->kind_spec;

  if( FD_UNLIKELY( c->fault_kind != TRJITT_FAULT_NONE ) ) {
    if( c->fault_kind == TRJITT_FAULT_STORE_AV && (c->fault_vaddr >> 33) == 1UL ) {
      int   is_heap = ( (c->fault_vaddr >> 32) == FD_VM_HEAP_REGION );
      ulong cap     = is_heap ? inv->kind_orig_heap_wlen : inv->kind_orig_stack_wlen;
      ulong end     = (ulong)(uint)c->fault_vaddr + (ulong)c->fault_len;
      if( FD_LIKELY( end <= cap ) ) {
        TRJITT_COUNT( t_trjitt_tls, stat_store_extends );
        ulong next = fd_ulong_min( cap, fd_ulong_align_up( end, FD_TRJITT_STORE_STEP ) );
        if( is_heap ) {
          if( next > inv->kind_heap_reach ) inv->kind_heap_reach = next;
          c->heap_wlen = inv->kind_heap_reach;
        } else {
          if( next > inv->kind_stack_reach ) inv->kind_stack_reach = next;
          c->stack_wlen = inv->kind_stack_reach;
        }
        c->fault_vaddr = 0UL;
        c->fault_len   = 0U;
        c->fault_kind  = TRJITT_FAULT_NONE;
        c->exit_code   = TRJITT_HOST_EXIT_OK;
        return 0L;
      }
      c->exit_code = TRJITT_HOST_EXIT_ACCESS_VIOL;
      return (int64_t)TRJITT_HOST_EXIT_ACCESS_VIOL;
    }
    if( (c->fault_kind == TRJITT_FAULT_LOAD_AV || c->fault_kind == TRJITT_FAULT_STORE_AV) &&
        (c->fault_vaddr >> 32) == FD_VM_INPUT_REGION ) {
      int64_t own_cu   = c->cu;
      int64_t guest_cu = 0L;
      memcpy( &guest_cu, c->stack_ptr + sp->kind_units_off, 8UL );
      if( FD_UNLIKELY( guest_cu < 0L ) ) {
        c->exit_code = TRJITT_HOST_EXIT_SYSCALL_ABORT;
        return (int64_t)TRJITT_HOST_EXIT_SYSCALL_ABORT;
      }
      c->cu         = guest_cu;
      c->stack_wlen = inv->kind_orig_stack_wlen;
      c->heap_wlen  = inv->kind_orig_heap_wlen;
      int64_t rc    = trjitt_callback_general( c );
      c->cu         = own_cu;
      c->stack_wlen = fd_ulong_min( inv->kind_orig_stack_wlen, inv->kind_stack_reach );
      c->heap_wlen  = fd_ulong_min( inv->kind_orig_heap_wlen,  inv->kind_heap_reach  );
      return rc;
    }
    c->exit_code = TRJITT_HOST_EXIT_ACCESS_VIOL;
    return (int64_t)TRJITT_HOST_EXIT_ACCESS_VIOL;
  }

  ulong const effect = trjitt_builtin_kind_effect( c->syscall_id );
  if( FD_UNLIKELY( !(effect & 2UL) ) ) {
    /* Non-quiet syscall reached on an unseen branch: abort kind cleanly before
       emitting any external side effect so kind_undo rolls back and Stage 1 / base runs. */
    c->exit_code = TRJITT_HOST_EXIT_SYSCALL_ABORT;
    return (int64_t)TRJITT_HOST_EXIT_SYSCALL_ABORT;
  }

  for( ulong e = effect >> 4; e & 7UL; e >>= 12 ) {
    ulong rlen = (e >> 4) & 255UL;
    ulong va   = c->regs[ e & 7UL ];
    ulong n    = (e & 8UL) ? c->regs[ rlen ] : rlen;
    ulong off  = va & FD_VM_OFFSET_MASK;
    if( (va >> 32) == FD_VM_STACK_REGION && n && off < inv->kind_orig_stack_wlen ) {
      ulong hi = fd_ulong_min( inv->kind_orig_stack_wlen, off + fd_ulong_min( n, inv->kind_orig_stack_wlen - off ) );
      if( off < inv->kind_stack_lo ) inv->kind_stack_lo = off;
      if( hi  > inv->kind_stack_hi ) inv->kind_stack_hi = hi;
    } else if( (va >> 32) == FD_VM_HEAP_REGION && n && off < inv->kind_orig_heap_wlen ) {
      ulong hi = fd_ulong_min( inv->kind_orig_heap_wlen, off + fd_ulong_min( n, inv->kind_orig_heap_wlen - off ) );
      if( off < inv->kind_heap_lo ) inv->kind_heap_lo = off;
      if( hi  > inv->kind_heap_hi ) inv->kind_heap_hi = hi;
    }
  }

  int64_t guest_cu = 0L;
  memcpy( &guest_cu, c->stack_ptr + sp->kind_units_off, 8UL );
  if( FD_UNLIKELY( guest_cu < 0L ) ) {
    c->exit_code = TRJITT_HOST_EXIT_SYSCALL_ABORT;
    return (int64_t)TRJITT_HOST_EXIT_SYSCALL_ABORT;
  }

  uint64_t const prev_stack_wlen = c->stack_wlen;
  uint64_t const prev_heap_wlen  = c->heap_wlen;
  int64_t  const own_cu          = c->cu;
  c->cu         = guest_cu;
  c->stack_wlen = inv->kind_orig_stack_wlen;
  c->heap_wlen  = inv->kind_orig_heap_wlen;

  int64_t rc = 0L;
  if( !( inv->mem_direct && trjitt_is_mem_syscall( c->syscall_id ) && trjitt_mem_syscall( inv ) ) ) {
    rc = trjitt_callback_slow( c );
  }

  inv->kind_orig_stack_wlen = c->stack_wlen;
  inv->kind_orig_heap_wlen  = c->heap_wlen;
  guest_cu                  = c->cu;
  memcpy( c->stack_ptr + sp->kind_units_off, &guest_cu, 8UL );
  c->cu         = own_cu;
  c->stack_wlen = fd_ulong_min( inv->kind_orig_stack_wlen, inv->kind_stack_reach );
  c->heap_wlen  = fd_ulong_min( inv->kind_orig_heap_wlen,  inv->kind_heap_reach  );
  if( (c->stack_wlen != prev_stack_wlen || c->heap_wlen != prev_heap_wlen) &&
      c->fault_kind == TRJITT_HOST_REGIONS_UNCHANGED ) {
    c->fault_kind = TRJITT_FAULT_NONE;
  }
  return rc;
}

/* What native code calls: a syscall, or a store that needs the host. */
static __attribute__((used)) int64_t
trjitt_syscall_callback( TrjittNativeCtx * c ) {
  fd_vm_trjitt_inv_t * inv  = (fd_vm_trjitt_inv_t *)c;
  if( FD_UNLIKELY( inv->kind_spec != NULL ) ) return trjitt_kind_syscall_cb( inv );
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

/* Opens the sz bytes at off of input region j for loads.  They are inside
   of it, and it has LAZY_READ. */
static void
trjitt_open_load_at( fd_vm_trjitt_inv_t * inv,
                     uint                 j,
                     ulong                off,
                     ulong                sz ) {
  fd_vm_t const * v = inv->vm;
  ulong           m = v->input_mem_regions[ j ].acc_region_meta_idx;
  if( FD_UNLIKELY( !fd_vm_has_accounts( v ) || m == ULONG_MAX ) ) return;
  if( FD_TRJITT_SPLIT ) fd_exec_payer_data_lazy_load_idx( fd_exec_payer_tls, trjitt_region_track_idx( v, m ), off, sz );
  else                  trjitt_region_read_all( v, m );
}

/* Makes the sz bytes at off of input region j ones that native code can
   store to directly, once fd_vm_find_input_mem_region has found them for
   a write.  An entry that can be stored to can be loaded from, so the
   chunks count as read, but no others do.  The region's entry has to be
   made again after this. */
static void
trjitt_open_store_at( fd_vm_trjitt_inv_t * inv,
                      uint                 j,
                      ulong                off,
                      ulong                sz ) {
  fd_vm_t const * v    = inv->vm;
  ulong           len  = (ulong)v->input_mem_regions[ j ].region_sz;
  ulong           m    = v->input_mem_regions[ j ].acc_region_meta_idx;
  fd_acc_t *      acc  = trjitt_tracked_acc( v, j );
  ulong           end  = fd_ulong_min( off + sz + FD_TRJITT_ACCESS_OVER, len ); /* see trjitt_split_region */
  ulong           open = 0UL;
  uint            shift;
  if( FD_UNLIKELY( inv->regions[ j ].flags & TRJITT_EXT_REGION_LAZY_READ ) ) {
    if( FD_LIKELY( acc && trjitt_open_chunks( inv, j, &open, &shift ) ) ) {
      /* All of a chunk that is stored to: whether others wrote elsewhere
         in it matters already */
      ulong chunk = 1UL << acc->_dirty_shift;
      ulong lo    = fd_ulong_align_dn( off, chunk );
      ulong hi    = fd_ulong_min( fd_ulong_align_up( off + sz, chunk ), len );
      fd_exec_payer_data_lazy_load_idx( fd_exec_payer_tls, trjitt_region_track_idx( v, m ), lo, hi - lo );
      if( trjitt_open_chunks( inv, j, &open, &shift ) ) {
        /* The next chunk is only in the way of this store if it is open */
        if( end > hi && !( open & fd_wavestate_chunk_range_mask( hi, 1UL, shift ) ) ) end = hi;
        fd_accdb_acc_own_range( acc, off, end - off );
        return;
      }
    } else if( FD_LIKELY( fd_vm_has_accounts( v ) && m != ULONG_MAX ) ) {
      trjitt_region_read_all( v, m );
    }
  }
  if( FD_LIKELY( !acc ) ) return;
  /* If all of it counts as read, it does not matter to an early run which
     chunks it stores to.  With small ones it would only ask often. */
  if( !FD_TRJITT_SPLIT || acc->_dirty_shift < ( fd_exec_payer_tls ? FD_TRJITT_TRACK_SHIFT_MIN : FD_EXEC_PAYER_VM_SHIFT_MIN ) ) fd_accdb_acc_own( acc );
  else                                                                                                                        fd_accdb_acc_own_range( acc, off, end - off );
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
    uint const hole = trjitt_find_hole_hit( inv, c->fault_vaddr, (ulong)c->fault_len );
    if( FD_UNLIKELY( inv->hole_cnt && inv->hole_resume && (c->fault_vaddr >> 32) == FD_VM_INPUT_REGION ) ) {
      /* The program sees a balance that was hidden, or replaces it.  From
         here on it is in the table.  A memory syscall that native code
         answers itself may name only the first bytes of what it copies:
         if these are in the region and miss the holes in it, some of the
         rest does not, as nothing else ends an entry there. */
      if( FD_UNLIKELY( !fd_vm_find_input_mem_region(
              v, (ulong)(uint)c->fault_vaddr, (ulong)c->fault_len,
              (uchar)(c->fault_kind == TRJITT_FAULT_STORE_AV), 0UL ) ) ) {
        c->exit_code = TRJITT_HOST_EXIT_ACCESS_VIOL;
        return (int64_t)TRJITT_HOST_EXIT_ACCESS_VIOL;
      }
      uint const j   = v->input_cur_idx;
      int        any = 0;
      int        joined = 1;
      for( uint h = 0U; h < inv->hole_cnt; h++ ) {
        if( inv->hole_region[ h ] != j || ( hole != UINT_MAX && hole != h ) ) continue;
        fd_exec_payer_saw_slot( fd_exec_payer_tls, inv->hole_slot[ h ], FD_EXEC_PAYER_SEEN_PROGRAM );
        fd_exec_payer_tls->fault_mask |= 1U << inv->hole_slot[ h ];
        joined = joined && trjitt_join_balance( inv, j, inv->hole_vaddr[ h ] );
        inv->hole_region[ h ] = UINT_MAX;
        any = 1;
      }
      if( FD_LIKELY( any ) ) {
        inv->has_split = 1U;
        if( FD_LIKELY( joined ) ) {
          trjitt_guess_regions( c, inv->bounded ? FD_TRJITT_REGION_LEAD : 0U );
          if( FD_UNLIKELY( g_trjitt.scratch_check ) ) trjitt_check_table( inv );
        } else {
          trjitt_publish_regions( inv );
        }
        c->fault_vaddr = 0UL;
        c->fault_len   = 0U;
        c->fault_kind  = 0U;
        c->exit_code   = 0U;
        return 0;
      }
    }
    if( (c->fault_vaddr >> 32) != FD_VM_INPUT_REGION ||
        hole != UINT_MAX ||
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
      trjitt_open_load_at( inv, j, (ulong)(uint)c->fault_vaddr - v->input_mem_regions[ j ].vaddr_offset, (ulong)c->fault_len );
    } else {
      uint j = v->input_cur_idx;
      trjitt_open_store_at( inv, j, (ulong)(uint)c->fault_vaddr - v->input_mem_regions[ j ].vaddr_offset, (ulong)c->fault_len );
    }
    if( FD_UNLIKELY( g_trjitt.layout_log ) ) {
      /* The store made the account longer: a run that those theorems do not speak of */
      uint j = v->input_cur_idx;
      if( !(inv->regions[ j ].flags & TRJITT_EXT_REGION_LAZY_READ) && v->input_mem_regions[ j ].region_sz != inv->regions[ j ].len ) {
        fprintf( g_trjitt.layout_log, "G %lx store %lx %lx\n", (ulong)c, (ulong)inv->regions[ j ].len, (ulong)v->input_mem_regions[ j ].region_sz );
      }
    }
    trjitt_refresh_one_region( inv, v->input_cur_idx );
    v->region_changed_cnt = 0U;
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
  if( is_cpi || !(trjitt_builtin_kind_effect( sys_id ) & 2UL) ) {
    if( t_trjitt_tls ) t_trjitt_tls->saw_nonquiet = 1U;
  }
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
  long const resize_after = (v->instr_ctx && v->instr_ctx->txn_out)
                              ? v->instr_ctx->txn_out->details.accounts_resize_delta
                              : 0L;
  int const moved = fd_accdb_own_cnt != own_before && resize_after == resize_before && v->region_changed_cnt;
  if( is_cpi || moved ) {
    /* A CPI changes only regions of accounts it was given, and reports
       which.  So does a system call that has the data of an account moved
       to where it can be written.  An account it wrote for the first time in the transaction
       may still be marked copy-on-write here: harmless, the next store
       to it takes the callback once. */
    uint const changed = v->region_changed_cnt;
    v->region_changed_cnt = 0U;
    if( FD_LIKELY( !changed ) ) {
      trjitt_mark_regions_unchanged( c );
      return 0;
    }
    if( FD_UNLIKELY( changed>FD_VM_REGION_CHANGED_MAX ) ) {
      trjitt_refresh_all_regions( inv );
      return 0;
    }
    for( uint k=0U; k<changed; k++ ) {
      uint j = v->region_changed[ k ];
      if( FD_UNLIKELY( j>=v->input_mem_regions_cnt ) ) {
        trjitt_refresh_all_regions( inv );
        return 0;
      }
      /* A move and resize can report the same region twice. */
      uint i = 0U;
      while( i<k && v->region_changed[ i ]!=j ) i++;
      if( i==k ) trjitt_update_region( inv, j );
    }
    if( FD_UNLIKELY( inv->has_split ) ) trjitt_publish_regions( inv );
    return 0;
  }

  v->region_changed_cnt = 0U;
  if( FD_UNLIKELY( resize_after != resize_before ) && t_trjitt_tls ) {
    t_trjitt_tls->saw_nonquiet = 1U;
  }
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
      if( fd_vm_has_accounts( v ) && r->acc_region_meta_idx != ULONG_MAX ) {
        if( !fd_vm_acc_store_traps( v, r->acc_region_meta_idx ) ) {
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
    /* An entry may still ask for a callback (COW or LAZY_READ) that is no longer needed,
       provided it never grants a longer readable window or direct writes want lacks. */
    int const len_ok   = ( have->len == want.len ) ||
                         ( (have->flags & TRJITT_EXT_REGION_LAZY_READ) && have->len <= want.len );
    int const flags_ok = ( have->flags == want.flags ) ||
                         ( (have->flags & (TRJITT_EXT_REGION_COW | TRJITT_EXT_REGION_LAZY_READ)) &&
                           !( (have->flags & TRJITT_EXT_REGION_WRITABLE) && !(want.flags & TRJITT_EXT_REGION_WRITABLE) ) );
    if( FD_UNLIKELY( have->vm_addr != want.vm_addr || !len_ok || have->host_ptr != want.host_ptr || !flags_ok ) ) {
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

/* Determines whether EXT_REGION_LAZY_READ should be armed for this VM
   invocation and conservatively marks any non-lazy account.data regions
   as read-all up front so Tier-1/Tier-3 validation never produces a
   false positive.  Used by both base native and specialized entries. */
static inline uint
trjitt_prepare_lazy_read( fd_vm_t *               v,
                          fd_exec_payer_t const * payer_tls,
                          uint                    has_lazy_read ) {
  if( FD_LIKELY( !payer_tls ) ) return 0U;
  uint lazy_read = ( has_lazy_read && payer_tls->lazy_min_shift < 64U ) ? 1U : 0U;
  if( FD_LIKELY( fd_vm_has_accounts( v ) ) ) {
    if( !lazy_read ) {
      for( uint j = 0U; j < v->input_mem_regions_cnt; j++ ) {
        ulong m = v->input_mem_regions[ j ].acc_region_meta_idx;
        if( m != ULONG_MAX && v->input_mem_regions[ j ].region_sz > 0U ) {
          trjitt_region_read_all( v, m );
        }
      }
    } else if( payer_tls->lazy_min_shift ) {
      /* Selective LAZY_READ: only arm chunk-by-chunk load traps on large
         writable accounts (>= 1<<lazy_min_shift) where disjoint chunk
         merging pays off; mark smaller and read-only regions read-all up
         front so they incur zero LAZY_READ VM exits. */
      ulong min_sz   = 1UL << payer_tls->lazy_min_shift;
      uint  any_lazy = 0U;
      for( uint j = 0U; j < v->input_mem_regions_cnt; j++ ) {
        fd_vm_input_region_t const * ir = &v->input_mem_regions[ j ];
        ulong m = ir->acc_region_meta_idx;
        if( m != ULONG_MAX && ir->region_sz > 0U ) {
          if( ir->is_writable && (ulong)ir->region_sz >= min_sz ) any_lazy = 1U;
          else                                                    trjitt_region_read_all( v, m );
        }
      }
      if( !any_lazy ) lazy_read = 0U;
    }
  }
  return lazy_read;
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
  uint const lazy_read = trjitt_prepare_lazy_read( v, payer_tls, has_lazy_read );

  fd_vm_trjitt_inv_t inv;
  inv.vm               = v;
  inv.kind_spec        = NULL;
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
  inv.hole_cnt               = fd_exec_payer_hidden_all( fd_exec_payer_tls, inv.hole_region, inv.hole_vaddr, inv.hole_slot );
  inv.hole_resume            = has_lazy_read;
  uint const answer_mem_ok   = !( inv.lazy_read || inv.hole_cnt ) || !!(has_lazy_read & FD_TRJITT_LAZY_READ_ANSWER_MEM);
  inv.ctx.halt_pc            = ( inv.mem_direct && answer_mem_ok ) ? FD_TRJITT_ANSWER_MEM : 0UL;
  inv.ctx.stack_wptr         = stack_ptr;
  inv.ctx.stack_wlen         = stack_open;
  inv.ctx.heap_wptr          = heap_ptr;
  inv.ctx.heap_wlen          = heap_open;
  inv.ctx.fault_vaddr        = 0UL;
  inv.ctx.fault_len          = 0U;
  inv.ctx.fault_kind         = TRJITT_FAULT_NONE;

  trjitt_rows_t * const rows = v->call_input ? v->call_input->region_rows : NULL;
  if( v->call_input ) v->call_input->region_rows = NULL;
  if( FD_LIKELY( rows && bounded && !lazy_read && !inv.hole_cnt ) ) trjitt_take_rows( &inv, rows );
  else                                                              trjitt_refresh_all_regions( &inv );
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
      ulong frames = used == ULONG_MAX ? FD_VM_MAX_CALL_DEPTH : 1UL + TRJITT_FRAMES_UNSEEN + fd_ulong_sat_sub( used, frame_base ) / frame_sz;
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
 * Two-Stage Online Hot-Venue Specializer (Stage 1 SlotSpecFast + Stage 2 KindSynth)
 * ============================================================================ */

static inline int
trjitt_has_online_spec_lib( void ) {
  return g_trjitt.fn_slot_prog_prepare_reg      != NULL &&
         g_trjitt.fn_slot_prog_free             != NULL &&
         g_trjitt.fn_slot_prog_fast_prefix      != NULL &&
         g_trjitt.fn_fast_prefix_compile_resume != NULL &&
         g_trjitt.fn_fast_prefix_export_patches != NULL &&
         g_trjitt.fn_fast_prefix_free           != NULL;
}

static inline int
trjitt_has_kind_spec_lib( void ) {
  return g_trjitt.fn_kind_build_reg != NULL &&
         g_trjitt.fn_kind_export    != NULL &&
         g_trjitt.fn_kind_free      != NULL;
}

static ulong
trjitt_compute_shape_key( fd_vm_t const * v ) {
  if( FD_UNLIKELY( v->trace || v->dump_syscall_to_pb || v->is_deprecated ) ) return 0UL;
  uint const rcnt = v->input_mem_regions_cnt;
  if( FD_UNLIKELY( !rcnt || rcnt > FD_VM_JITSPEC_REGION_MAX ) ) return 0UL;
  if( FD_UNLIKELY( v->reg[ 1 ] != FD_VM_MEM_MAP_INPUT_REGION_START ||
                   (v->reg[ 0 ] | v->reg[ 6 ] | v->reg[ 7 ] | v->reg[ 8 ] | v->reg[ 9 ]) != 0UL ) ) {
    return 0UL;
  }

  fd_exec_instr_ctx_t const * ictx  = v->instr_ctx;
  fd_instr_info_t const *     instr = ictx ? ictx->instr : NULL;
  if( instr != NULL ) {
    if( FD_UNLIKELY( !ictx->txn_out || !fd_vm_has_accounts( v ) || instr->acct_cnt > FD_VM_JITSPEC_ACCT_MAX ) ) return 0UL;
    uint const acnt = instr->acct_cnt;
    uint const dsz  = instr->data_sz;
    ulong      disc = 0UL;
    uint const dlen = fd_uint_min( dsz, 8U );
    if( dlen ) memcpy( &disc, instr->data, dlen );

    ulong h = trjitt_mix64( 0x5350454356454e55UL ^ ((ulong)acnt << 32) ^ (ulong)rcnt );
    h ^= trjitt_mix64( ((ulong)dsz << 16) ^ disc ^ v->heap_max );
    h ^= trjitt_mix64( v->reg[ 2 ] ^ (v->reg[ 3 ] << 7) ^ (v->reg[ 4 ] << 13) ^ (v->reg[ 5 ] << 19) ^ v->reg[ 10 ] );

    uchar first[ FD_TXN_ACCT_ADDR_MAX ];
    memset( first, 0, sizeof(first) );
    for( uint i = 0U; i < acnt; i++ ) {
      ushort idx = instr->accounts[ i ].index_in_transaction;
      if( FD_UNLIKELY( idx >= FD_TXN_ACCT_ADDR_MAX ) ) return 0UL;
      if( first[ idx ] ) {
        h = trjitt_mix64( h ^ (0xDUL << 56) ^ ((ulong)i << 8) ^ (ulong)(first[ idx ] - 1U) );
      } else {
        first[ idx ] = (uchar)(i + 1U);
        fd_acc_t const * acc = fd_vm_account( v, i );
        if( FD_UNLIKELY( !acc ) ) return 0UL;
        ulong flags = ((ulong)!!instr->accounts[ i ].is_signer) |
                      ((ulong)!!instr->accounts[ i ].is_writable << 1) |
                      ((ulong)!!acc->executable << 2);
        h = trjitt_mix64( h ^ ((ulong)i << 48) ^ (flags << 40) ^ acc->data_len );
      }
    }
    return h ? h : 1UL;
  }

  /* Standalone VM invocation (no instr_ctx): key on region geometry + discriminator at r2 or region[0]+0 */
  fd_vm_input_region_t const * r0 = &v->input_mem_regions[ 0 ];
  ulong r2_rel = 0UL;
  if( v->reg[ 2 ] >= FD_VM_MEM_MAP_INPUT_REGION_START + r0->vaddr_offset &&
      v->reg[ 2 ] - (FD_VM_MEM_MAP_INPUT_REGION_START + r0->vaddr_offset) < (ulong)r0->region_sz ) {
    r2_rel = v->reg[ 2 ] - (FD_VM_MEM_MAP_INPUT_REGION_START + r0->vaddr_offset);
  } else if( r0->vaddr_offset != 0UL ) {
    return 0UL;
  }
  uint  rem  = r0->region_sz > (uint)r2_rel ? (r0->region_sz - (uint)r2_rel) : 0U;
  uint  dlen = fd_uint_min( rem, 8U );
  ulong disc = 0UL;
  if( dlen && r0->haddr ) memcpy( &disc, (uchar const *)r0->haddr + r2_rel, dlen );

  ulong h = trjitt_mix64( 0x5354414e44414c4eUL ^ (ulong)rcnt ^ (r2_rel << 16) ^ disc );
  h ^= trjitt_mix64( v->reg[ 2 ] ^ (v->reg[ 3 ] << 7) ^ (v->reg[ 4 ] << 13) ^ (v->reg[ 5 ] << 19) ^ v->reg[ 10 ] ^ v->heap_max );
  for( uint j = 0U; j < rcnt; j++ ) {
    fd_vm_input_region_t const * r = &v->input_mem_regions[ j ];
    h = trjitt_mix64( h ^ r->vaddr_offset ^ ((ulong)r->region_sz << 32) ^ ((ulong)!!r->is_writable << 62) );
  }
  return h ? h : 1UL;
}

/* Input bytes that Stage 1 copies aside, on the stack: a tile in its
   sandbox cannot grow the heap.  A prefix that needs more is not made. */
#define FD_TRJITT_STAGE_MAX (4096UL)

/* Check before claiming either sample.  An oversized invocation must
   leave the way available for a later, smaller one. */
static inline int
trjitt_can_sample( fd_vm_t const * v ) {
  uint const rcnt = v->input_mem_regions_cnt;
  if( FD_UNLIKELY( !rcnt || rcnt > FD_VM_JITSPEC_REGION_MAX ) ) return 0;

  ulong total_bytes = 0UL;
  for( uint j = 0U; j < rcnt; j++ ) {
    fd_vm_input_region_t const * r = &v->input_mem_regions[ j ];
    if( FD_UNLIKELY( r->region_sz && !r->haddr ) ) return 0;
    total_bytes += (ulong)r->region_sz;
    if( FD_UNLIKELY( total_bytes > FD_VM_JITSPEC_SAMPLE_BYTES ) ) return 0;
  }

  return 1;
}

static int
trjitt_capture_jitspec_sample( fd_vm_t const *          v,
                               fd_vm_jitspec_sample_t * out ) {
  uint const rcnt = v->input_mem_regions_cnt;
  memset( out, 0, offsetof(fd_vm_jitspec_sample_t, data) );
  out->region_cnt   = rcnt;
  out->cu_entry     = v->cu;
  out->heap_max     = v->heap_max;
  out->rodata_vaddr = (v->sbpf_version >= 3UL) ? 0UL : FD_VM_MEM_MAP_PROGRAM_REGION_START;
  memcpy( out->regs, v->reg, 11UL * sizeof(ulong) );

  uint used = 0U;
  for( uint j = 0U; j < rcnt; j++ ) {
    fd_vm_input_region_t const * r = &v->input_mem_regions[ j ];
    out->reg[ j ] = (fd_vm_jitspec_reg_t){
      .vaddr_offset = r->vaddr_offset,
      .region_sz    = r->region_sz,
      .is_writable  = (uchar)!!r->is_writable,
    };
    out->reg_off[ j ] = used;
    if( r->region_sz ) {
      memcpy( out->data + used, (uchar const *)r->haddr, r->region_sz );
      used += r->region_sz;
    }
  }
  out->data_used = used;

  fd_exec_instr_ctx_t const * ictx  = v->instr_ctx;
  fd_instr_info_t const *     instr = ictx ? ictx->instr : NULL;
  if( instr != NULL ) {
    if( FD_UNLIKELY( !ictx->txn_out || !fd_vm_has_accounts( v ) || instr->acct_cnt > FD_VM_JITSPEC_ACCT_MAX ) ) return 0;
    out->acct_cnt       = instr->acct_cnt;
    out->instr_data_sz  = instr->data_sz;
    out->reg0_instr_off = UINT_MAX;
    if( instr->program_id < ictx->txn_out->accounts.cnt ) {
      out->has_program_id = 1U;
      memcpy( out->program_id, ictx->txn_out->accounts.keys[ instr->program_id ].uc, 32UL );
    }
    if( ictx->sysvar_cache &&
        (ictx->sysvar_cache->desc[ FD_SYSVAR_clock_IDX ].flags & FD_SYSVAR_FLAG_VALID) &&
        ictx->sysvar_cache->desc[ FD_SYSVAR_clock_IDX ].data_sz >= 40U ) {
      out->has_clock = 1U;
      memcpy( out->clock, ictx->sysvar_cache->bin_clock, 40UL );
    }
    uchar first[ FD_TXN_ACCT_ADDR_MAX ];
    memset( first, 0, sizeof(first) );
    uint cur_reg = 0U;
    for( uint i = 0U; i < instr->acct_cnt; i++ ) {
      ushort idx = instr->accounts[ i ].index_in_transaction;
      if( FD_UNLIKELY( idx >= FD_TXN_ACCT_ADDR_MAX ) ) return 0;
      fd_vm_jitspec_acct_t * a = &out->acct[ i ];
      if( first[ idx ] ) {
        a->is_dup          = 1U;
        a->dup_of          = (uchar)(first[ idx ] - 1U);
        a->data_region_idx = UINT_MAX;
      } else {
        first[ idx ] = (uchar)(i + 1U);
        fd_acc_t const * acc = fd_vm_account( v, i );
        if( FD_UNLIKELY( !acc || cur_reg + 2U >= rcnt ) ) return 0;
        uint data_reg = cur_reg + 1U;
        if( FD_UNLIKELY( out->reg[ data_reg ].region_sz != acc->data_len ) ) return 0;
        a->is_dup          = 0U;
        a->is_signer       = (uchar)!!instr->accounts[ i ].is_signer;
        a->is_writable     = (uchar)!!instr->accounts[ i ].is_writable;
        a->executable      = (uchar)!!acc->executable;
        a->data_writable   = out->reg[ data_reg ].is_writable;
        a->data_region_idx = data_reg;
        a->data_len        = acc->data_len;
        memcpy( a->expected_key,   ictx->txn_out->accounts.keys[ idx ].uc, 32UL );
        memcpy( a->expected_owner, acc->owner,                             32UL );
        if( acc->data_len >= 8UL && acc->data ) {
          memcpy( &a->expected_data_disc, acc->data, 8UL );
        }
        cur_reg += 2U;
      }
    }
    if( FD_UNLIKELY( cur_reg + 1U != rcnt ) ) return 0;
  } else {
    out->acct_cnt = 0U;
    fd_vm_input_region_t const * r0 = &v->input_mem_regions[ 0 ];
    uint r2_rel = 0U;
    if( v->reg[ 2 ] >= FD_VM_MEM_MAP_INPUT_REGION_START + r0->vaddr_offset &&
        v->reg[ 2 ] - (FD_VM_MEM_MAP_INPUT_REGION_START + r0->vaddr_offset) < (ulong)r0->region_sz ) {
      r2_rel = (uint)(v->reg[ 2 ] - (FD_VM_MEM_MAP_INPUT_REGION_START + r0->vaddr_offset));
    }
    out->reg0_instr_off = r2_rel;
    out->instr_data_sz  = r0->region_sz > r2_rel ? fd_uint_min( r0->region_sz - r2_rel, 8U ) : 0U;
  }
  return 1;
}

static inline void
trjitt_jitspec_push_u64( uint64_t ** buf,
                         ulong *     len,
                         ulong *     cap,
                         uint64_t    v ) {
  if( FD_UNLIKELY( *len >= *cap ) ) {
    ulong ncap = (*cap) ? (*cap * 2UL) : 4096UL;
    uint64_t * nbuf = (uint64_t *)realloc( *buf, ncap * sizeof(uint64_t) );
    if( FD_UNLIKELY( !nbuf ) ) return;
    *buf = nbuf;
    *cap = ncap;
  }
  (*buf)[ (*len)++ ] = v;
}

static inline void
trjitt_jitspec_push_bytes( uint64_t **   buf,
                           ulong *       len,
                           ulong *       cap,
                           uchar const * src,
                           ulong         n ) {
  ulong words = (n + 7UL) >> 3;
  for( ulong w = 0UL; w < words; w++ ) {
    uint64_t val = 0UL;
    ulong    rem = fd_ulong_min( 8UL, n - 8UL * w );
    if( rem && src ) memcpy( &val, src + 8UL * w, rem );
    trjitt_jitspec_push_u64( buf, len, cap, val );
  }
}

static void
trjitt_slot_prog_release( fd_vm_trjitt_sprog_ref_t * ref ) {
  if( !ref ) return;
  TrjittSlotProg * dead = NULL;
  pthread_mutex_lock( &g_trjitt.slot_prog_lock );
  if( FD_UNLIKELY( --ref->refcnt == 0U ) ) {
    dead = ref->sprog;
    free( ref );
  }
  pthread_mutex_unlock( &g_trjitt.slot_prog_lock );
  if( dead && g_trjitt.fn_slot_prog_free ) g_trjitt.fn_slot_prog_free( dead );
}

static fd_vm_trjitt_sprog_ref_t *
trjitt_slot_prog_acquire( fd_vm_jitcode_prog_t const * prog,
                          TrjittHostConfig const *     cfg,
                          uint const *                 keys,
                          uint                         key_cnt ) {
  uchar digest[ 32 ];
  fd_sha256_t sha[ 1 ];
  fd_sha256_init( sha );
  if( prog->text && prog->text_sz ) {
    fd_sha256_append( sha, prog->text, prog->text_sz );
  }
  if( prog->func_pairs && prog->func_pairs_cnt ) {
    fd_sha256_append( sha, prog->func_pairs, prog->func_pairs_cnt * 2UL * sizeof(uint) );
  }
  fd_sha256_fini( sha, digest );

  pthread_mutex_lock( &g_trjitt.slot_prog_lock );
  for( uint i = 0U; i < FD_TRJITT_SLOT_PROG_CACHE_CAP; i++ ) {
    fd_vm_trjitt_sprog_slot_t * sl = &g_trjitt.slot_prog_cache[ i ];
    if( sl->ref != NULL &&
        sl->text_sz        == prog->text_sz        &&
        sl->text_off       == prog->text_off       &&
        sl->entry_pc       == prog->entry_pc       &&
        sl->sbpf_version   == prog->sbpf_version   &&
        sl->syscall_set    == prog->syscall_set    &&
        sl->func_pairs_cnt == prog->func_pairs_cnt &&
        memcmp( sl->digest, digest, 32UL ) == 0 ) {
      sl->lru_tick = ++g_trjitt.slot_prog_clock;
      sl->ref->refcnt++;
      fd_vm_trjitt_sprog_ref_t * hit = sl->ref;
      pthread_mutex_unlock( &g_trjitt.slot_prog_lock );
      return hit;
    }
  }
  pthread_mutex_unlock( &g_trjitt.slot_prog_lock );

  TrjittSlotProg * sprog = NULL;
  if( g_trjitt.fn_slot_prog_prepare_reg(
          prog->text, prog->text_sz, prog->entry_pc, (uint32_t)prog->sbpf_version, cfg,
          key_cnt ? keys : NULL, key_cnt,
          prog->func_pairs, prog->func_pairs_cnt, &sprog ) != 0 || sprog == NULL ) {
    return NULL;
  }

  fd_vm_trjitt_sprog_ref_t * ref = (fd_vm_trjitt_sprog_ref_t *)calloc( 1UL, sizeof(*ref) );
  if( FD_UNLIKELY( !ref ) ) {
    g_trjitt.fn_slot_prog_free( sprog );
    return NULL;
  }
  ref->sprog  = sprog;
  ref->refcnt = 2U; /* 1 for cache slot + 1 for caller */

  TrjittSlotProg * dead = NULL;
  pthread_mutex_lock( &g_trjitt.slot_prog_lock );
  for( uint i = 0U; i < FD_TRJITT_SLOT_PROG_CACHE_CAP; i++ ) {
    fd_vm_trjitt_sprog_slot_t * sl = &g_trjitt.slot_prog_cache[ i ];
    if( sl->ref != NULL &&
        sl->text_sz        == prog->text_sz        &&
        sl->text_off       == prog->text_off       &&
        sl->entry_pc       == prog->entry_pc       &&
        sl->sbpf_version   == prog->sbpf_version   &&
        sl->syscall_set    == prog->syscall_set    &&
        sl->func_pairs_cnt == prog->func_pairs_cnt &&
        memcmp( sl->digest, digest, 32UL ) == 0 ) {
      sl->lru_tick = ++g_trjitt.slot_prog_clock;
      sl->ref->refcnt++;
      fd_vm_trjitt_sprog_ref_t * winner = sl->ref;
      pthread_mutex_unlock( &g_trjitt.slot_prog_lock );
      g_trjitt.fn_slot_prog_free( sprog );
      free( ref );
      return winner;
    }
  }
  uint  victim    = 0U;
  ulong best_tick = ULONG_MAX;
  for( uint i = 0U; i < FD_TRJITT_SLOT_PROG_CACHE_CAP; i++ ) {
    fd_vm_trjitt_sprog_slot_t * sl = &g_trjitt.slot_prog_cache[ i ];
    if( sl->ref == NULL ) {
      victim = i;
      break;
    }
    if( sl->lru_tick < best_tick ) {
      best_tick = sl->lru_tick;
      victim    = i;
    }
  }
  fd_vm_trjitt_sprog_slot_t * dst = &g_trjitt.slot_prog_cache[ victim ];
  fd_vm_trjitt_sprog_ref_t *  ev  = dst->ref;
  dst->ref            = ref;
  dst->lru_tick       = ++g_trjitt.slot_prog_clock;
  dst->text_sz        = prog->text_sz;
  dst->text_off       = prog->text_off;
  dst->entry_pc       = prog->entry_pc;
  dst->sbpf_version   = prog->sbpf_version;
  dst->syscall_set    = prog->syscall_set;
  dst->func_pairs_cnt = prog->func_pairs_cnt;
  memcpy( dst->digest, digest, 32UL );
  if( ev != NULL && --ev->refcnt == 0U ) {
    dead = ev->sprog;
    free( ev );
  }
  pthread_mutex_unlock( &g_trjitt.slot_prog_lock );

  if( dead && g_trjitt.fn_slot_prog_free ) g_trjitt.fn_slot_prog_free( dead );
  return ref;
}

/* trjitt_host_compile_resumable_with_registries. The descriptor and
   sorted leader table are immutable parts of the position-independent
   image. Re-resolve against the *executing* image. A profile can change
   block order and meter potential without changing the entry generation.
   Never cache a native address in an fd_vm_jitspec_t. */
typedef struct {
  uchar const * gate;
  uchar const * label;
  int           phi;
} trjitt_resume_t;

static int
trjitt_resume_at( uchar const *     image,
                  uint              idx,
                  uint              pc,
                  trjitt_resume_t * out ) {
  /* The compiler checked the table bounds against the image size.
     A new layout has its own trusted descriptor. The cached index
     can select only a row still naming this guest pc. */
  if( FD_UNLIKELY( !idx || FD_LOAD( uint, image )!=0x31520eebU || idx>FD_LOAD( uint, image+12 ) ) ) return 0;
  ulong gate = FD_LOAD( uint, image+4 );
  ulong off  = FD_LOAD( uint, image+8 );
  uchar const * row = image + off + 12UL*(idx-1U);
  ulong label = FD_LOAD( uint, row+4 );
  if( FD_UNLIKELY( FD_LOAD( uint, row )!=pc || label<=16UL || label>=gate || gate>=off ) ) return 0;
  *out = (trjitt_resume_t){ image+gate, image+label, FD_LOAD( int, row+8 ) };
  return 1;
}

/* Only the compiler asks this question. Hold the read lock / RCU
   epoch for the lookup, never for synthesis or compilation. */
static uint
trjitt_base_index( fd_vm_jitcode_prog_t const * prog,
                    fd_vm_jitspec_job_t const *  job,
                    uint                         pc ) {
  if( !g_trjitt.fn_resume_index ) return 0U;
  fd_vm_jitcode_t * pool = prog->base_pool;
  if( pool ) {
    if( job->entry_idx>=FD_VM_JITCODE_ENTRY_MAX ) return 0;
    fd_rwlock_read( &pool->lock );
    fd_vm_jitcode_entry_t const * e = pool->entry + job->entry_idx;
    uint idx = e->live && e->gen==job->entry_gen && e->code_off
                 ? g_trjitt.fn_resume_index( (uchar const *)pool+e->code_off, e->code_sz, pc ) : 0U;
    fd_rwlock_unread( &pool->lock );
    return idx;
  }
  fd_vm_trjitt_tls_t * tls = trjitt_get_tls();
  if( !tls || job->entry_idx>=FD_TRJITT_TABLE_CAP ) return 0;
  trjitt_rcu_read_enter( tls );
  fd_vm_trjitt_entry_t const * e = g_trjitt.table+job->entry_idx;
  TrjittHostProgram * base = __atomic_load_n( &e->active_prog, __ATOMIC_ACQUIRE );
  uint idx = base && (uint)__atomic_load_n( &e->generation, __ATOMIC_ACQUIRE )==job->entry_gen
               ? g_trjitt.fn_resume_index( g_trjitt.fn_code_ptr( base ), g_trjitt.fn_code_len( base ), pc ) : 0U;
  trjitt_rcu_read_leave( tls );
  return idx;
}

static trjitt_fn_t
trjitt_resume_fn( trjitt_resume_t const * dst,
                  TrjittNativeCtx *       ctx ) {
  ctx->cu = (int64_t)((ulong)ctx->cu + (ulong)(long)dst->phi);
  ctx->fault_vaddr = (ulong)dst->label;
  trjitt_fn_t fn;
  memcpy( &fn, &dst->gate, sizeof(fn) );
  return fn;
}

static fd_vm_jitspec_t *
trjitt_build_jitspec( fd_vm_jitcode_prog_t const * prog,
                      uchar const *                rodata,
                      ulong                        rodata_sz,
                      uint                         tier,
                      fd_vm_jitspec_job_t const *  job ) {
  if( FD_UNLIKELY( !prog || !job || !trjitt_has_online_spec_lib() ) ) return NULL;
  fd_vm_jitspec_sample_t const * s0 = &job->sample[ 0 ];
  fd_vm_jitspec_sample_t const * s1 = &job->sample[ 1 ];

  if( FD_UNLIKELY( !s0->region_cnt || s0->region_cnt > FD_VM_JITSPEC_REGION_MAX ||
                   s0->region_cnt    != s1->region_cnt    ||
                   s0->acct_cnt      != s1->acct_cnt      ||
                   s0->instr_data_sz != s1->instr_data_sz ||
                   s0->heap_max      != s1->heap_max      ||
                   s0->rodata_vaddr  != s1->rodata_vaddr  ||
                   s0->reg0_instr_off != s1->reg0_instr_off ||
                   memcmp( s0->regs, s1->regs, 11UL * sizeof(ulong) ) != 0 ||
                   s0->regs[ 1 ] != FD_VM_MEM_MAP_INPUT_REGION_START ) ) {
    return NULL;
  }

  uint const rcnt = s0->region_cnt;
  uint const acnt = s0->acct_cnt;
  for( uint j = 0U; j < rcnt; j++ ) {
    if( FD_UNLIKELY( s0->reg[ j ].vaddr_offset != s1->reg[ j ].vaddr_offset ||
                     s0->reg[ j ].region_sz    != s1->reg[ j ].region_sz    ||
                     s0->reg[ j ].is_writable  != s1->reg[ j ].is_writable  ||
                     (ulong)s0->reg_off[ j ] + (ulong)s0->reg[ j ].region_sz > FD_VM_JITSPEC_SAMPLE_BYTES ||
                     (ulong)s1->reg_off[ j ] + (ulong)s1->reg[ j ].region_sz > FD_VM_JITSPEC_SAMPLE_BYTES ) ) {
      return NULL;
    }
  }

  /* Allocate per-region masks initialized to ALL 1s (unknown), then clear
     ONLY the exact bytes guaranteed by the ABI v1 serializer + verified by
     our zero-copy runtime pre-guard! */
  uchar * mask_slab = (uchar *)malloc( (size_t)s0->data_used + 16UL );
  if( FD_UNLIKELY( !mask_slab ) ) return NULL;
  memset( mask_slab, 1, (size_t)s0->data_used + 16UL );

  uchar const * ext_masks[ FD_VM_JITSPEC_REGION_MAX ];
  uchar *       mut_masks[ FD_VM_JITSPEC_REGION_MAX ];
  for( uint j = 0U; j < rcnt; j++ ) {
    mut_masks[ j ] = mask_slab + s0->reg_off[ j ];
    ext_masks[ j ] = mut_masks[ j ];
  }

  fd_vm_jitspec_t hdr;
  memset( &hdr, 0, sizeof(hdr) );
  hdr.shape_key      = job->shape_key;
  hdr.acct_cnt       = acnt;
  hdr.region_cnt     = rcnt;
  hdr.instr_data_sz  = s0->instr_data_sz;
  hdr.reg_r2         = s0->regs[ 2 ];
  hdr.reg_r3         = s0->regs[ 3 ];
  hdr.reg_r4         = s0->regs[ 4 ];
  hdr.reg_r5         = s0->regs[ 5 ];
  hdr.reg_r10        = s0->regs[ 10 ];
  hdr.rodata_vaddr   = s0->rodata_vaddr;
  hdr.heap_max       = s0->heap_max;
  hdr.reg0_instr_off = s0->reg0_instr_off;
  memcpy( hdr.reg, s0->reg, rcnt * sizeof(fd_vm_jitspec_reg_t) );

  if( acnt > 0U ) {
    uint cur_reg = 0U;
    uint off     = 0U;
    /* [0..8) in region 0: acct_cnt */
    if( FD_UNLIKELY( s0->reg[ 0 ].region_sz < 8U ||
                     memcmp( s0->data + s0->reg_off[ 0 ], s1->data + s1->reg_off[ 0 ], 8UL ) != 0 ) ) {
      free( mask_slab );
      return NULL;
    }
    memset( mut_masks[ 0 ], 0, 8UL );
    off = 8U;

    for( uint i = 0U; i < acnt; i++ ) {
      fd_vm_jitspec_acct_t const * a0 = &s0->acct[ i ];
      fd_vm_jitspec_acct_t const * a1 = &s1->acct[ i ];
      if( FD_UNLIKELY( a0->is_dup != a1->is_dup || a0->dup_of != a1->dup_of ) ) {
        free( mask_slab );
        return NULL;
      }
      hdr.acct[ i ] = *a0;
      hdr.acct[ i ].check_key       = 0U;
      hdr.acct[ i ].check_owner     = 0U;
      hdr.acct[ i ].check_data_disc = 0U;

      uchar const * r0p = s0->data + s0->reg_off[ cur_reg ];
      uchar const * r1p = s1->data + s1->reg_off[ cur_reg ];
      uint const    rsz = s0->reg[ cur_reg ].region_sz;

      if( a0->is_dup ) {
        if( FD_UNLIKELY( off + 8U > rsz || memcmp( r0p + off, r1p + off, 8UL ) != 0 ) ) {
          free( mask_slab );
          return NULL;
        }
        memset( mut_masks[ cur_reg ] + off, 0, 8UL );
        off += 8U;
        continue;
      }

      if( FD_UNLIKELY( a0->is_signer       != a1->is_signer       ||
                       a0->is_writable     != a1->is_writable     ||
                       a0->executable      != a1->executable      ||
                       a0->data_writable   != a1->data_writable   ||
                       a0->data_region_idx != a1->data_region_idx ||
                       a0->data_len        != a1->data_len        ||
                       a0->data_region_idx != cur_reg + 1U        ||
                       cur_reg + 2U        >= rcnt                ||
                       off + 88U           != rsz ) ) {
        free( mask_slab );
        return NULL;
      }

      /* +0..8: dup_marker(0xFF), is_signer, is_writable, executable, original_data_len(0) */
      if( FD_LIKELY( memcmp( r0p + off, r1p + off, 8UL ) == 0 ) ) {
        memset( mut_masks[ cur_reg ] + off, 0, 8UL );
      }
      /* +8..40: pubkey — freeze ONLY for non-signer accounts whose key matched across S0 and S1! */
      if( !a0->is_signer && memcmp( a0->expected_key, a1->expected_key, 32UL ) == 0 &&
          memcmp( r0p + off + 8U, r1p + off + 8U, 32UL ) == 0 ) {
        hdr.acct[ i ].check_key = 1U;
        memset( mut_masks[ cur_reg ] + off + 8U, 0, 32UL );
      }
      /* +40..72: owner — freeze when owner matched across S0 and S1 */
      if( memcmp( a0->expected_owner, a1->expected_owner, 32UL ) == 0 &&
          memcmp( r0p + off + 40U, r1p + off + 40U, 32UL ) == 0 ) {
        hdr.acct[ i ].check_owner = 1U;
        memset( mut_masks[ cur_reg ] + off + 40U, 0, 32UL );
      }
      /* +72..80: lamports — ALWAYS left unknown (mask = 1) */
      /* +80..88: data_len — verified by pre-guard */
      if( FD_LIKELY( memcmp( r0p + off + 80U, r1p + off + 80U, 8UL ) == 0 ) ) {
        memset( mut_masks[ cur_reg ] + off + 80U, 0, 8UL );
      }

      /* Account data region (cur_reg + 1): freeze 8-byte Anchor/SPL state discriminator when identical */
      uint const dreg = cur_reg + 1U;
      if( !a0->executable && a0->data_len >= 8UL && s0->reg[ dreg ].region_sz >= 8U &&
          a0->expected_data_disc == a1->expected_data_disc &&
          memcmp( s0->data + s0->reg_off[ dreg ], s1->data + s1->reg_off[ dreg ], 8UL ) == 0 ) {
        hdr.acct[ i ].check_data_disc = 1U;
        memset( mut_masks[ dreg ], 0, 8UL );
      }

      /* Next metadata region (cur_reg + 2) begins with align_up(dlen,8)-dlen zero padding + 8B rent_epoch */
      cur_reg += 2U;
      uint pad = (uint)(fd_ulong_align_up( a0->data_len, 8UL ) - a0->data_len);
      if( FD_UNLIKELY( pad + 8U > s0->reg[ cur_reg ].region_sz ||
                       memcmp( s0->data + s0->reg_off[ cur_reg ], s1->data + s1->reg_off[ cur_reg ], pad + 8U ) != 0 ) ) {
        free( mask_slab );
        return NULL;
      }
      memset( mut_masks[ cur_reg ], 0, pad + 8U );
      off = pad + 8U;
    }

    /* Trailer in final region: [instr_data_len: 8B][instr_data: dsz][program_id: 32B][optional acct_ptrs] */
    if( FD_UNLIKELY( cur_reg + 1U != rcnt ) ) {
      free( mask_slab );
      return NULL;
    }
    uchar const * t0  = s0->data + s0->reg_off[ cur_reg ];
    uchar const * t1  = s1->data + s1->reg_off[ cur_reg ];
    uint const    tsz = s0->reg[ cur_reg ].region_sz;
    uint const    dsz = s0->instr_data_sz;
    if( FD_UNLIKELY( off + 8U + dsz + 32U > tsz ||
                     memcmp( t0 + off, t1 + off, 8UL ) != 0 ) ) {
      free( mask_slab );
      return NULL;
    }
    memset( mut_masks[ cur_reg ] + off, 0, 8UL );
    off += 8U;

    uint const dlen = fd_uint_min( dsz, 8U );
    hdr.disc_len    = dlen;
    hdr.disc_val    = 0UL;
    hdr.disc_mask   = 0UL;
    for( uint b = 0U; b < dlen; b++ ) {
      if( t0[ off + b ] == t1[ off + b ] ) {
        hdr.disc_mask |= (0xFFUL << (8U * b));
        hdr.disc_val  |= ((ulong)t0[ off + b ] << (8U * b));
        mut_masks[ cur_reg ][ off + b ] = 0U;
      }
    }
    off += dsz;

    if( s0->has_program_id && s1->has_program_id &&
        memcmp( s0->program_id, s1->program_id, 32UL ) == 0 &&
        memcmp( t0 + off, s0->program_id, 32UL ) == 0 &&
        memcmp( t1 + off, s1->program_id, 32UL ) == 0 ) {
      hdr.check_program_id = 1U;
      memcpy( hdr.program_id, s0->program_id, 32UL );
      memset( mut_masks[ cur_reg ] + off, 0, 32UL );
    }
    off += 32U;

    /* Optional direct_account_pointers_in_program_input (deterministic from verified account lengths) */
    if( off < tsz && memcmp( t0 + off, t1 + off, tsz - off ) == 0 ) {
      memset( mut_masks[ cur_reg ] + off, 0, tsz - off );
    }
  } else {
    /* Standalone VM without ABI v1 account headers */
    uint const off  = s0->reg0_instr_off;
    uint const r0sz = s0->reg[ 0 ].region_sz;
    uint const dlen = (off < r0sz) ? fd_uint_min( fd_uint_min( r0sz - off, s0->instr_data_sz ), 8U ) : 0U;
    uchar const * p0 = s0->data + s0->reg_off[ 0 ];
    uchar const * p1 = s1->data + s1->reg_off[ 0 ];
    hdr.disc_len  = dlen;
    hdr.disc_val  = 0UL;
    hdr.disc_mask = 0UL;
    for( uint b = 0U; b < dlen; b++ ) {
      if( p0[ off + b ] == p1[ off + b ] ) {
        hdr.disc_mask |= (0xFFUL << (8U * b));
        hdr.disc_val  |= ((ulong)p0[ off + b ] << (8U * b));
        mut_masks[ 0 ][ off + b ] = 0U;
      }
    }
  }

  uint keys[ FD_SBPF_SYSCALL_SLOT_CNT ];
  uint key_cnt = 0U;
  for( uint k = 0U; k < (uint)FD_SBPF_SYSCALL_SLOT_CNT; k++ ) {
    fd_vm_syscall_t const * s = fd_vm_syscall_tbl + k;
    if( s->gate & prog->syscall_set ) keys[ key_cnt++ ] = s->key;
  }
  TrjittHostConfig cfg = {
    .text_vaddr              = FD_VM_MEM_MAP_PROGRAM_REGION_START + prog->text_off,
    .max_call_depth          = (uint32_t)FD_VM_MAX_CALL_DEPTH,
    .stack_frame_size        = (uint32_t)FD_VM_STACK_FRAME_SZ,
    .enable_stack_frame_gaps = 0U,
    .flags                   = 0U,
    .order                   = NULL,
  };

  /* ---- Stage 1: SlotSpecFast (Sub-ms pool- & user-general sparse prefix) ---- */
  fd_vm_trjitt_sprog_ref_t * sprog_ref      = NULL;
  TrjittFastPrefix *         fp             = NULL;
  uint8_t const *            resume_code    = NULL;
  uint64_t                   resume_code_sz = 0UL;
  TrjittFastRegPatch const * reg_patches    = NULL;
  uint32_t                   n_reg_patches  = 0U;
  TrjittFastMemPatch const * mem_patches    = NULL;
  uint32_t                   n_mem_patches  = 0U;
  uint8_t const *            const_pool     = NULL;
  uint64_t                   const_pool_len = 0UL;
  TrjittFastPrefixInfo       fp_info;
  memset( &fp_info, 0, sizeof(fp_info) );

  ulong const zero_sz  = FD_VM_STACK_MAX + s0->heap_max + 64UL;
  uchar *     zero_buf = (uchar *)calloc( 1UL, (size_t)zero_sz );
  if( FD_LIKELY( zero_buf != NULL ) ) {
    TrjittExtRegion tmpl_ext[ FD_VM_JITSPEC_REGION_MAX ];
    for( uint j = 0U; j < rcnt; j++ ) {
      tmpl_ext[ j ] = (TrjittExtRegion){
        .vm_addr      = FD_VM_MEM_MAP_INPUT_REGION_START + s0->reg[ j ].vaddr_offset,
        .len          = s0->reg[ j ].region_sz,
        .host_ptr     = (uint8_t *)(uintptr_t)(s0->data + s0->reg_off[ j ]),
        .flags        = s0->reg[ j ].is_writable ? TRJITT_EXT_REGION_WRITABLE : 0U,
        .region_index = j,
      };
    }
    TrjittNativeCtx tctx;
    memset( &tctx, 0, sizeof(tctx) );
    memcpy( tctx.regs, s0->regs, 11UL * sizeof(uint64_t) );
    tctx.cu                = 1400000L;
    tctx.rodata_ptr        = (uint8_t *)(uintptr_t)rodata;
    tctx.rodata_len        = rodata_sz;
    tctx.rodata_vaddr      = s0->rodata_vaddr;
    tctx.stack_ptr         = zero_buf;
    tctx.stack_len         = FD_VM_STACK_MAX;
    tctx.stack_wptr        = zero_buf;
    tctx.stack_wlen        = FD_VM_STACK_MAX;
    tctx.heap_ptr          = zero_buf + FD_VM_STACK_MAX;
    tctx.heap_len          = s0->heap_max;
    tctx.heap_wptr         = zero_buf + FD_VM_STACK_MAX;
    tctx.heap_wlen         = s0->heap_max;
    tctx.ext_regions_ptr   = tmpl_ext;
    tctx.ext_regions_count = rcnt;

    sprog_ref = trjitt_slot_prog_acquire( prog, &cfg, key_cnt ? keys : NULL, key_cnt );
    if( sprog_ref != NULL ) {
      TrjittSlotProg const * sprog = sprog_ref->sprog;
      TrjittSlotSpecConfig scfg = {
        .struct_size      = sizeof(TrjittSlotSpecConfig),
        .flags            = TRJITT_SLOT_SPEC_STD_MEM_SYSCALLS | TRJITT_SLOT_SPEC_STD_SYSCALLS | TRJITT_SLOT_SPEC_SKIP_SYSCALLS |
                            (g_trjitt.fn_compile_resumable ? TRJITT_SLOT_SPEC_PATCHES_ONLY : 0U),
        .max_prefix_steps = 50000U,
        .max_forks        = 0U,
        .sysvars          = NULL,
        .n_sysvars        = 0U, /* Slot-independent across blocks */
        .reserved         = 0U,
        .cpi_write_mask   = NULL,
      };
      if( g_trjitt.fn_resume_index ) scfg.flags |= TRJITT_SLOT_SPEC_PREFER_LEADER;
      int64_t prc = g_trjitt.fn_slot_prog_fast_prefix( sprog, &tctx, NULL, ext_masks, &scfg, &fp_info, &fp );
      if( prc==-1L && !fp && (scfg.flags & TRJITT_SLOT_SPEC_PREFER_LEADER) ) {
        /* An older resumable compiler rejects unknown flags. */
        scfg.flags &= ~TRJITT_SLOT_SPEC_PREFER_LEADER;
        prc = g_trjitt.fn_slot_prog_fast_prefix( sprog, &tctx, NULL, ext_masks, &scfg, &fp_info, &fp );
      }
      if( !prc && fp && fp_info.ok && fp_info.skipped_steps >= FD_VM_JITSPEC_MIN_STEPS ) {
        uint8_t quick = (tier != FD_VM_JITCODE_TIER_FULL) ? 1U : 0U;
        hdr.resume_idx = trjitt_base_index( prog, job, fp_info.resume_pc );
        if( !hdr.resume_idx ) resume_code = g_trjitt.fn_fast_prefix_compile_resume( sprog, fp, quick, &resume_code_sz );
        if( (hdr.resume_idx || (resume_code && resume_code_sz)) &&
            g_trjitt.fn_fast_prefix_export_patches(
                fp, hdr.base_regs, &reg_patches, &n_reg_patches,
                &mem_patches, &n_mem_patches, &const_pool, &const_pool_len ) == 0 ) {
          ulong stage_bytes = 0UL;
          for( uint i=0U; i<n_mem_patches; i++ ) {
            TrjittFastMemPatch const * mp = &mem_patches[ i ];
            if( trjitt_patch_needs_stage( mp->kind, mp->dst_tag ) ) stage_bytes += mp->len;
          }
          hdr.has_fast_prefix = (uint)(stage_bytes<=FD_TRJITT_STAGE_MAX);
          hdr.stage_bytes     = (uint)stage_bytes;
          hdr.skipped_steps   = fp_info.skipped_steps;
          hdr.resume_pc       = fp_info.resume_pc;
          hdr.cu_cost         = fp_info.cu_cost;
          hdr.skipped_log_len = fp_info.skipped_log_len;
          hdr.n_reg_patches   = n_reg_patches;
          hdr.n_mem_patches   = n_mem_patches;
          hdr.const_pool_len  = (uint)const_pool_len;
        }
      }
    }
    free( zero_buf );
  }

  /* ---- Stage 2: KindSynth (Zero-copy stack-journaled trace graph for quiet leaf venues) ---- */
  TrjittKind *     kind = NULL;
  TrjittKindExport kexp;
  memset( &kexp, 0, sizeof(kexp) );
  if( trjitt_has_kind_spec_lib() &&
      s0->quiet && s1->quiet &&
      s0->regs[ 0 ] == 0UL &&
      (s0->regs[ 3 ] | s0->regs[ 4 ] | s0->regs[ 5 ] | s0->regs[ 6 ] | s0->regs[ 7 ] | s0->regs[ 8 ] | s0->regs[ 9 ]) == 0UL &&
      s0->regs[ 10 ] == (FD_VM_MEM_MAP_STACK_REGION_START + FD_VM_STACK_FRAME_SZ) ) {
    uint64_t * jwords = NULL;
    ulong      jlen   = 0UL;
    ulong      jcap   = 0UL;
    /* Version 3 KindJob header: [3, stack_len, heap_len, n_sysvars=0, n_runs=2] */
    trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, 3UL );
    trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, FD_VM_STACK_MAX );
    trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, s0->heap_max );
    trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, 0UL );
    trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, 2UL );

    for( uint r = 0U; r < 2U; r++ ) {
      fd_vm_jitspec_sample_t const * sr = &job->sample[ r ];
      trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, sr->regs[ 2 ] );
      trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, sr->cu_entry ? sr->cu_entry : 1400000UL );
      trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, sr->region_cnt );
      trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, 0UL ); /* input_len = 0 (all regions in exts) */
      for( uint j = 0U; j < sr->region_cnt; j++ ) {
        trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, FD_VM_MEM_MAP_INPUT_REGION_START + sr->reg[ j ].vaddr_offset );
        trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, sr->reg[ j ].region_sz );
        trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, sr->reg[ j ].is_writable ? 1UL : 0UL );
        trjitt_jitspec_push_bytes( &jwords, &jlen, &jcap, sr->data + sr->reg_off[ j ], sr->reg[ j ].region_sz );
      }
      trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, 0UL ); /* 0 inner CPI calls */
      if( sr->has_clock ) {
        trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, 1UL );
        trjitt_jitspec_push_bytes( &jwords, &jlen, &jcap, fd_sysvar_clock_id.uc, 32UL );
        trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, 40UL );
        trjitt_jitspec_push_bytes( &jwords, &jlen, &jcap, sr->clock, 40UL );
      } else {
        trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, 0UL );
      }
    }
    /* Facts = 0 (read-only trace guards are embedded directly inside synthesized kind_code),
       changes = [(0x400000000, 2^64 - 0x400000000)] */
    trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, 0UL );
    trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, 1UL );
    trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, FD_VM_MEM_MAP_INPUT_REGION_START );
    trjitt_jitspec_push_u64( &jwords, &jlen, &jcap, 0UL - FD_VM_MEM_MAP_INPUT_REGION_START );

    if( FD_LIKELY( jwords != NULL ) ) {
      char why[ 96 ] = {0};
      uint64_t cut[ 2 ] = {0};
      int64_t krc = -1L;
      int try_forward = g_trjitt.fn_kind_forward && g_trjitt.fn_compile_resumable && g_trjitt.fn_resume_index;
      if( try_forward ) {
        krc = g_trjitt.fn_kind_forward(
          prog->text, prog->text_sz,
          rodata, rodata_sz, s0->rodata_vaddr,
          prog->entry_pc, (uint32_t)prog->sbpf_version, &cfg,
          key_cnt ? keys : NULL, key_cnt,
          prog->func_pairs, prog->func_pairs_cnt,
          jwords, jlen, &kind, why, sizeof(why), cut );
        if( !krc && cut[1] && cut[0]<prog->text_sz/8UL ) hdr.kind_cut_idx = trjitt_base_index( prog, job, (uint)cut[0] );
        if( !krc && cut[1] && (cut[1]>FD_VM_STACK_MAX-96UL || (cut[1]&63UL) || !hdr.kind_cut_idx) ) {
          g_trjitt.fn_kind_free( kind );
          kind = NULL;
          try_forward = 0;
        }
      }
      if( !try_forward ) {
        cut[0] = cut[1] = 0UL;
        krc = g_trjitt.fn_kind_build_reg(
          prog->text, prog->text_sz,
          rodata, rodata_sz, s0->rodata_vaddr,
          prog->entry_pc, (uint32_t)prog->sbpf_version, &cfg,
          key_cnt ? keys : NULL, key_cnt,
          prog->func_pairs, prog->func_pairs_cnt,
          jwords, jlen, &kind, why, sizeof(why) );
      }
      free( jwords );
      if( krc == 0 && kind != NULL &&
          g_trjitt.fn_kind_export( kind, &kexp ) == 0 &&
          kexp.copy == 0 && kexp.code_ptr != NULL && kexp.code_len > 0UL ) {
        hdr.has_kind           = 1U;
        hdr.kind_cut_pc        = (uint)cut[0];
        hdr.kind_cut_off       = (uint)cut[1];
        hdr.kind_solid         = (uint)!!kexp.solid;
        hdr.kind_code_sz       = kexp.code_len;
        hdr.kind_ret_off       = kexp.ret_off;
        hdr.kind_units_off     = kexp.units_off;
        hdr.kind_jnl_vaddr     = kexp.jnl_vaddr;
        hdr.kind_jnl_end_vaddr = kexp.jnl_end_vaddr;
        hdr.kind_fp            = kexp.fp;
        hdr.kind_stack_reach   = kexp.stack_reach;
        hdr.kind_heap_reach    = kexp.heap_reach;
        memcpy( hdr.kind_lines, kexp.lines, sizeof(hdr.kind_lines) );
        hdr.kind_n_facts       = (uint)kexp.n_facts;
        hdr.kind_facts_bytes   = (uint)kexp.facts_bytes;
      }
    }
  }

  free( mask_slab );

  if( !hdr.has_fast_prefix && !hdr.has_kind ) {
    if( kind ) g_trjitt.fn_kind_free( kind );
    if( fp   ) g_trjitt.fn_fast_prefix_free( fp );
    trjitt_slot_prog_release( sprog_ref );
    return NULL;
  }

  /* Pack contiguous position-independent fd_vm_jitspec_t bundle */
  ulong cur = fd_ulong_align_up( sizeof(fd_vm_jitspec_t), 64UL );
  if( hdr.has_kind ) {
    hdr.kind_code_off = cur;
    cur = fd_ulong_align_up( cur + hdr.kind_code_sz, 16UL );
    if( hdr.kind_facts_bytes ) {
      hdr.kind_facts_off = (uint)cur;
      cur = fd_ulong_align_up( cur + hdr.kind_facts_bytes, 16UL );
    }
  }
  if( hdr.has_fast_prefix ) {
    cur = fd_ulong_align_up( cur, 64UL );
    hdr.resume_code_off = cur;
    cur = fd_ulong_align_up( cur + resume_code_sz, 16UL );
    hdr.resume_code_sz  = resume_code_sz;
    if( n_reg_patches ) {
      hdr.reg_patches_off = (uint)cur;
      cur = fd_ulong_align_up( cur + (ulong)n_reg_patches * sizeof(fd_vm_jitspec_rpatch_t), 16UL );
    }
    if( n_mem_patches ) {
      hdr.mem_patches_off = (uint)cur;
      cur = fd_ulong_align_up( cur + (ulong)n_mem_patches * sizeof(fd_vm_jitspec_mpatch_t), 16UL );
    }
    if( const_pool_len ) {
      hdr.const_pool_off = (uint)cur;
      cur = fd_ulong_align_up( cur + const_pool_len, 8UL );
    }
    if( hdr.skipped_log_len ) {
      hdr.skipped_log_off = (uint)cur;
      cur = fd_ulong_align_up( cur + hdr.skipped_log_len, 8UL );
    }
  }
  hdr.total_sz = fd_ulong_align_up( cur, 64UL );

  uchar * out_mem = (uchar *)calloc( 1UL, (size_t)hdr.total_sz );
  if( FD_LIKELY( out_mem != NULL ) ) {
    memcpy( out_mem, &hdr, sizeof(hdr) );
    if( hdr.has_kind ) {
      memcpy( out_mem + hdr.kind_code_off, kexp.code_ptr, (size_t)hdr.kind_code_sz );
      if( hdr.kind_facts_bytes && kexp.facts_ptr ) {
        memcpy( out_mem + hdr.kind_facts_off, kexp.facts_ptr, (size_t)hdr.kind_facts_bytes );
      }
    }
    if( hdr.has_fast_prefix ) {
      if( resume_code_sz ) memcpy( out_mem + hdr.resume_code_off, resume_code, (size_t)resume_code_sz );
      if( n_reg_patches ) {
        memcpy( out_mem + hdr.reg_patches_off, reg_patches, (size_t)n_reg_patches * sizeof(fd_vm_jitspec_rpatch_t) );
      }
      if( n_mem_patches ) {
        memcpy( out_mem + hdr.mem_patches_off, mem_patches, (size_t)n_mem_patches * sizeof(fd_vm_jitspec_mpatch_t) );
      }
      if( const_pool_len && const_pool ) {
        memcpy( out_mem + hdr.const_pool_off, const_pool, (size_t)const_pool_len );
      }
      if( hdr.skipped_log_len ) {
        memcpy( out_mem + hdr.skipped_log_off, fp_info.skipped_log, (size_t)hdr.skipped_log_len );
      }
    }
  }

  if( kind ) g_trjitt.fn_kind_free( kind );
  if( fp   ) g_trjitt.fn_fast_prefix_free( fp );
  trjitt_slot_prog_release( sprog_ref );
  return (fd_vm_jitspec_t *)out_mem;
}

static void
trjitt_free_jitspec( fd_vm_jitspec_t * spec ) {
  free( spec );
}

static fd_vm_jitspec_t *
trjitt_compiler_specialize( void *                       ctx,
                            fd_vm_jitcode_prog_t const * prog,
                            uchar const *                rodata,
                            ulong                        rodata_sz,
                            uint                         tier,
                            fd_vm_jitspec_job_t const *  job ) {
  (void)ctx;
  return trjitt_build_jitspec( prog, rodata, rodata_sz, tier, job );
}

static void
trjitt_compiler_free_spec( void *            ctx,
                           fd_vm_jitspec_t * spec ) {
  (void)ctx;
  trjitt_free_jitspec( spec );
}

/* Zero-copy < 35 ns read-only pre-guard matching v against spec.
   Returns 1 iff every frozen (mask == 0) byte of SlotSpecFast's template
   is guaranteed to match v's input regions. */
static inline int
trjitt_jitspec_guard_matches( fd_vm_t const *         v,
                              fd_vm_jitspec_t const * spec ) {
  if( FD_UNLIKELY( v->trace || v->dump_syscall_to_pb || v->is_deprecated ) ) return 0;
  if( FD_UNLIKELY( v->input_mem_regions_cnt != spec->region_cnt ||
                   v->heap_max != spec->heap_max ) ) return 0;
  ulong const ro_va = (v->sbpf_version >= 3UL) ? 0UL : FD_VM_MEM_MAP_PROGRAM_REGION_START;
  if( FD_UNLIKELY( ro_va != spec->rodata_vaddr ) ) return 0;
  if( FD_UNLIKELY( v->reg[ 1 ]  != FD_VM_MEM_MAP_INPUT_REGION_START ||
                   v->reg[ 2 ]  != spec->reg_r2  ||
                   v->reg[ 3 ]  != spec->reg_r3  ||
                   v->reg[ 4 ]  != spec->reg_r4  ||
                   v->reg[ 5 ]  != spec->reg_r5  ||
                   v->reg[ 10 ] != spec->reg_r10 ||
                   (v->reg[ 0 ] | v->reg[ 6 ] | v->reg[ 7 ] | v->reg[ 8 ] | v->reg[ 9 ]) != 0UL ) ) {
    return 0;
  }

  uint const rcnt = spec->region_cnt;
  for( uint j = 0U; j < rcnt; j++ ) {
    fd_vm_input_region_t const * r  = &v->input_mem_regions[ j ];
    fd_vm_jitspec_reg_t const *  sr = &spec->reg[ j ];
    if( FD_UNLIKELY( r->vaddr_offset     != sr->vaddr_offset ||
                     r->region_sz        != sr->region_sz    ||
                     (uchar)!!r->is_writable != sr->is_writable ||
                     (r->region_sz && !r->haddr) ) ) {
      return 0;
    }
  }

  if( spec->acct_cnt > 0U ) {
    fd_exec_instr_ctx_t const * ictx  = v->instr_ctx;
    fd_instr_info_t const *     instr = ictx ? ictx->instr : NULL;
    if( FD_UNLIKELY( !instr || !ictx->txn_out || !fd_vm_has_accounts( v ) ||
                     instr->acct_cnt != spec->acct_cnt ||
                     instr->data_sz  != spec->instr_data_sz ) ) {
      return 0;
    }
    if( spec->disc_len ) {
      ulong d = 0UL;
      memcpy( &d, instr->data, spec->disc_len );
      if( FD_UNLIKELY( (d & spec->disc_mask) != spec->disc_val ) ) return 0;
    }
    if( spec->check_program_id ) {
      if( FD_UNLIKELY( instr->program_id >= ictx->txn_out->accounts.cnt ||
                       memcmp( ictx->txn_out->accounts.keys[ instr->program_id ].uc, spec->program_id, 32UL ) != 0 ) ) {
        return 0;
      }
    }
    uchar first[ FD_TXN_ACCT_ADDR_MAX ];
    memset( first, 0, sizeof(first) );
    for( uint i = 0U; i < spec->acct_cnt; i++ ) {
      fd_vm_jitspec_acct_t const * sa  = &spec->acct[ i ];
      ushort                       idx = instr->accounts[ i ].index_in_transaction;
      if( FD_UNLIKELY( idx >= FD_TXN_ACCT_ADDR_MAX ) ) return 0;
      if( first[ idx ] ) {
        if( FD_UNLIKELY( !sa->is_dup || sa->dup_of != (uchar)(first[ idx ] - 1U) ) ) return 0;
        continue;
      }
      if( FD_UNLIKELY( sa->is_dup ) ) return 0;
      first[ idx ] = (uchar)(i + 1U);
      fd_acc_t const * acc = fd_vm_account( v, i );
      if( FD_UNLIKELY( !acc ||
                       (uchar)!!instr->accounts[ i ].is_signer   != sa->is_signer   ||
                       (uchar)!!instr->accounts[ i ].is_writable != sa->is_writable ||
                       (uchar)!!acc->executable                  != sa->executable  ||
                       acc->data_len                             != sa->data_len ) ) {
        return 0;
      }
      if( sa->check_owner && FD_UNLIKELY( memcmp( acc->owner, sa->expected_owner, 32UL ) != 0 ) ) {
        return 0;
      }
      if( sa->check_key && FD_UNLIKELY( memcmp( ictx->txn_out->accounts.keys[ idx ].uc, sa->expected_key, 32UL ) != 0 ) ) {
        return 0;
      }
      if( sa->check_data_disc ) {
        if( FD_UNLIKELY( !acc->data || acc->data_len < 8UL ) ) return 0;
        if( FD_UNLIKELY( fd_exec_payer_tls != NULL ) ) {
          trjitt_region_read( v, i, 0UL, 8UL );
        }
        if( FD_UNLIKELY( FD_LOAD( ulong, acc->data ) != sa->expected_data_disc ) ) return 0;
      }
    }
    return 1;
  }

  /* Standalone VM check */
  if( FD_UNLIKELY( v->instr_ctx && v->instr_ctx->instr && v->instr_ctx->instr->acct_cnt != 0U ) ) return 0;
  if( spec->disc_len ) {
    fd_vm_input_region_t const * r0 = &v->input_mem_regions[ 0 ];
    if( FD_UNLIKELY( (ulong)spec->reg0_instr_off + (ulong)spec->disc_len > (ulong)r0->region_sz ) ) return 0;
    ulong d = 0UL;
    memcpy( &d, (uchar const *)r0->haddr + spec->reg0_instr_off, spec->disc_len );
    if( FD_UNLIKELY( (d & spec->disc_mask) != spec->disc_val ) ) return 0;
  }
  return 1;
}

static inline uchar const *
trjitt_jitspec_src_ptr( fd_vm_trjitt_inv_t const * inv,
                        uint                       src_tag,
                        ulong                      src_off,
                        ulong                      len ) {
  fd_vm_t const * v = inv->vm;
  uint idx = (src_tag == 0xFFFFFFFFU) ? 0U : src_tag;
  if( FD_UNLIKELY( idx >= v->input_mem_regions_cnt ) ) return NULL;
  fd_vm_input_region_t const * r = &v->input_mem_regions[ idx ];
  if( FD_UNLIKELY( src_off > (ulong)r->region_sz || len > (ulong)r->region_sz - src_off ) ) return NULL;
  if( FD_UNLIKELY( inv->regions[ idx ].flags & TRJITT_EXT_REGION_LAZY_READ ) ) {
    ulong m = r->acc_region_meta_idx;
    if( FD_LIKELY( fd_vm_has_accounts( v ) && m != ULONG_MAX ) ) {
      trjitt_region_read( v, m, src_off, len );
    }
  }
  return (uchar const *)r->haddr + src_off;
}

static int
trjitt_jitspec_kind_facts_hold( fd_vm_jitspec_t const *    spec,
                                fd_vm_trjitt_inv_t const * inv ) {
  if( !spec->kind_n_facts ) return 1;
  fd_vm_t const * v   = inv->vm;
  uchar const *   p   = (uchar const *)spec + spec->kind_facts_off;
  uchar const *   end = p + spec->kind_facts_bytes;
  uint            r   = 0U;
  ulong           prev = 0UL;
  for( uint i = 0U; i < spec->kind_n_facts; i++ ) {
    if( FD_UNLIKELY( (ulong)(end - p) < 16UL ) ) return 0;
    ulong f_va  = FD_LOAD( ulong, p );
    ulong f_len = FD_LOAD( ulong, p + 8UL );
    p += 16UL;
    if( FD_UNLIKELY( (ulong)(end - p) < f_len || f_va < FD_VM_MEM_MAP_INPUT_REGION_START ) ) return 0;
    if( f_va < prev ) r = 0U;
    prev = f_va;
    ulong rel_in = f_va - FD_VM_MEM_MAP_INPUT_REGION_START;
    uchar const * host = NULL;
    for( ; r < v->input_mem_regions_cnt; r++ ) {
      fd_vm_input_region_t const * reg = &v->input_mem_regions[ r ];
      if( rel_in >= reg->vaddr_offset &&
          rel_in - reg->vaddr_offset <= (ulong)reg->region_sz &&
          f_len <= (ulong)reg->region_sz - (rel_in - reg->vaddr_offset) ) {
        ulong off = rel_in - reg->vaddr_offset;
        if( FD_UNLIKELY( inv->regions[ r ].flags & TRJITT_EXT_REGION_LAZY_READ ) ) {
          ulong m = reg->acc_region_meta_idx;
          if( FD_LIKELY( fd_vm_has_accounts( v ) && m != ULONG_MAX ) ) {
            trjitt_region_read( v, m, off, f_len );
          }
        }
        host = (uchar const *)reg->haddr + off;
        break;
      }
      if( reg->vaddr_offset > rel_in ) break;
    }
    if( FD_UNLIKELY( !host || (f_len && memcmp( host, p, (size_t)f_len ) != 0) ) ) return 0;
    p += f_len;
  }
  return 1;
}

static int
trjitt_jitspec_kind_solid_ok( fd_vm_t const * v ) {
  ulong prev_end = 0UL;
  for( uint j = 0U; j < v->input_mem_regions_cnt; j++ ) {
    fd_vm_input_region_t const * r = &v->input_mem_regions[ j ];
    if( !r->region_sz ) continue;
    ulong va = FD_VM_MEM_MAP_INPUT_REGION_START + r->vaddr_offset;
    if( FD_UNLIKELY( va <= prev_end ) ) return 0;
    prev_end = va + (ulong)r->region_sz;
  }
  return 1;
}

static int
trjitt_jitspec_kind_undo( fd_vm_jitspec_t const * spec,
                          fd_vm_trjitt_inv_t *    inv ) {
  fd_vm_t *     v   = inv->vm;
  uchar const * jnl = inv->ctx.stack_ptr + (spec->kind_jnl_vaddr - FD_VM_MEM_MAP_STACK_REGION_START);
  for( ulong at = spec->kind_jnl_end_vaddr - spec->kind_jnl_vaddr; at != 0UL; ) {
    at -= 16UL;
    ulong va = FD_LOAD( ulong, jnl + at );
    if( !va ) continue;
    if( FD_UNLIKELY( va < FD_VM_MEM_MAP_INPUT_REGION_START ) ) {
      /* Where code of a kind does not know which region a store goes to,
         or fills or copies bytes itself, it notes words of the stack and
         the heap too.  Both were zero, and trjitt_jitspec_kind_clean,
         which is next, zeroes all that was written there. */
      ulong region = va >> 32;
      if( region == FD_VM_STACK_REGION || region == FD_VM_HEAP_REGION ) {
        ulong cap = region == FD_VM_STACK_REGION ? inv->ctx.stack_len : inv->ctx.heap_len;
        if( FD_UNLIKELY( (va & FD_VM_OFFSET_MASK) + 8UL > cap ) ) return 0;
        continue;
      }
      /* Before a system call that may write, the code notes the words
         that it names, wherever they are: also in the read-only data,
         where the call then writes nothing or is refused.  Such a word
         is still what was noted.  The proved program that takes a
         journal back loads it, finds it the same and goes on; so does
         this. */
      ulong ro = va - inv->ctx.rodata_vaddr;
      if( FD_UNLIKELY( va < inv->ctx.rodata_vaddr || ro > inv->ctx.rodata_len || inv->ctx.rodata_len - ro < 8UL ||
                       memcmp( inv->ctx.rodata_ptr + ro, jnl + at + 8UL, 8UL ) ) ) return 0;
      continue;
    }
    ulong rel = va - FD_VM_MEM_MAP_INPUT_REGION_START;
    int   ok  = 0;
    for( uint j = 0U; j < v->input_mem_regions_cnt; j++ ) {
      fd_vm_input_region_t const * r = &v->input_mem_regions[ j ];
      if( rel >= r->vaddr_offset && rel - r->vaddr_offset <= (ulong)r->region_sz &&
          (ulong)r->region_sz - (rel - r->vaddr_offset) >= 8UL ) {
        uchar * dst = (uchar *)r->haddr + (rel - r->vaddr_offset);
        if( memcmp( dst, jnl + at + 8UL, 8UL ) != 0 ) {
          if( FD_UNLIKELY( !r->is_writable ) ) return 0;
          memcpy( dst, jnl + at + 8UL, 8UL );
        }
        ok = 1;
        break;
      }
    }
    if( FD_UNLIKELY( !ok ) ) return 0;
  }
  return 1;
}

/* A specialization can leave its checked-store prefixes closed even
   when its fixed-frame stores touch many lines.  Only learn a prefix
   after an actual store fault.  For later runs use the high water
   mark from cleaning that prefix, so a rare large reach can shrink.
   Keep the first learned page even if a program stores only zeroes:
   otherwise those stores fault again every other call.
   The exported reach is always a floor and the backing size a cap. */
static inline uint
trjitt_kind_next( ulong reach, ulong initial, ulong used ) {
  return (uint)fd_ulong_min( reach, trjitt_open_next( used, reach>initial ? reach : FD_TRJITT_STORE_STEP ) );
}

static void
trjitt_kind_clear_lines( fd_vm_jitspec_t const * spec,
                         uchar *                 stack_ptr,
                         ulong                   stack_sz,
                         ulong                   s_reach,
                         ulong                   s_lo,
                         ulong                   s_hi ) {
  if( s_reach < stack_sz ) {
    for( ulong i = s_reach>>12; i < 64UL; i++ ) {
      for( ulong l = fd_vm_jitspec_kind_lines( spec, i, s_reach, s_lo, s_hi ); l; l &= l - 1UL ) {
        ulong off = 64UL * (64UL * i + (ulong)__builtin_ctzll( l ));
        if( off + 64UL <= stack_sz ) memset( stack_ptr + off, 0, 64UL );
      }
    }
  }
}

static void
trjitt_jitspec_kind_clean( fd_vm_jitspec_t const *    spec,
                           fd_vm_trjitt_inv_t const * inv,
                           uchar *                    stack_ptr,
                           ulong                      stack_sz,
                           uchar *                    heap_ptr,
                           ulong                      heap_sz,
                           fd_vm_trjitt_open_memo_t * memo ) {
  ulong s_reach = fd_ulong_min( stack_sz, fd_ulong_align_up( inv->kind_stack_reach, 64UL ) );
  ulong stack_used = trjitt_clean_zero_aligned( stack_ptr, s_reach );
  ulong heap_used  = 0UL;
  ulong s_lo = fd_ulong_max( s_reach, inv->kind_stack_lo & ~63UL );
  ulong s_hi = fd_ulong_min( stack_sz, fd_ulong_align_up( inv->kind_stack_hi, 64UL ) );
  if( s_hi > s_lo ) (void)trjitt_clean_zero_aligned( stack_ptr + s_lo, s_hi - s_lo );
  trjitt_kind_clear_lines( spec, stack_ptr, stack_sz, s_reach, s_lo, s_hi );
  if( heap_sz ) {
    ulong h_reach = fd_ulong_min( heap_sz, fd_ulong_align_up( inv->kind_heap_reach, 64UL ) );
    heap_used = trjitt_clean_zero_aligned( heap_ptr, h_reach );
    if( inv->kind_heap_lo < inv->kind_heap_hi && inv->kind_heap_lo < heap_sz ) {
      ulong lo = fd_ulong_max( h_reach, inv->kind_heap_lo & ~63UL );
      ulong hi = fd_ulong_min( heap_sz, fd_ulong_align_up( inv->kind_heap_hi, 64UL ) );
      if( hi > lo ) (void)trjitt_clean_zero_aligned( heap_ptr + lo, hi - lo );
    }
  }

  if( inv->kind_stack_reach>spec->kind_stack_reach || inv->kind_heap_reach>spec->kind_heap_reach ) {
    ulong key = (ulong)spec ^ spec->shape_key;
    ulong prev_stack = memo->key==key ? memo->stack_open : 0UL;
    ulong prev_heap  = memo->key==key ? memo->heap_open  : 0UL;
    memo->key        = key;
    memo->stack_open = trjitt_kind_next( inv->kind_stack_reach, prev_stack, stack_used );
    memo->heap_open  = trjitt_kind_next( inv->kind_heap_reach,  prev_heap,  heap_used  );
  }
}

/* Executes spec (Stage 2 KindSynth -> Stage 1 SlotSpecFast -> 1-to-1 base_fn).
   Returns 1 when handled (VM outcome stored in *out_err), 0 to run base_fn normally. */
static int
trjitt_exec_jitspec_once( fd_vm_t *                 v,
                          fd_vm_jitspec_t const *   spec,
                          TrjittHostProgram const * base_prog,
                          trjitt_fn_t               base_fn,
                          fd_vm_trjitt_tls_t *      tls,
                          int *                     out_err ) {
#if !defined(__x86_64__)
  (void)v; (void)spec; (void)base_prog; (void)base_fn; (void)tls; (void)out_err;
  return 0;
#else
  if( FD_UNLIKELY( v->stack_clean != 0UL || v->heap_clean != 0UL ) ) return 0;
  if( FD_UNLIKELY( !base_fn && base_prog && g_trjitt.fn_fn_ptr ) ) {
    base_fn = g_trjitt.fn_fn_ptr( base_prog );
  }
  if( FD_UNLIKELY( !base_fn ) ) return 0;

  /* Conservatively delegate fee-payer hidden-lamport-hole runs to 1-to-1 base_fn */
  if( FD_UNLIKELY( fd_exec_payer_tls != NULL ) ) {
    uint  h_reg[ FD_EXEC_PAYER_ROOM_MAX ];
    ulong h_va [ FD_EXEC_PAYER_ROOM_MAX ];
    uint  h_sl [ FD_EXEC_PAYER_ROOM_MAX ];
    if( FD_UNLIKELY( fd_exec_payer_hidden_all( fd_exec_payer_tls, h_reg, h_va, h_sl ) > 0U ) ) {
      return 0;
    }
  }

  if( !trjitt_jitspec_guard_matches( v, spec ) ) {
    TRJITT_COUNT( tls, stat_spec_guard_misses );
    return 0;
  }

  ulong const entry_cu = v->cu;
  if( !spec->has_kind && (!spec->has_fast_prefix || entry_cu < spec->cu_cost) ) {
    return 0;
  }

  uint const frame_sz   = base_prog
                            ? g_trjitt.frame_sz
                            : (g_trjitt.shared_code ? __atomic_load_n( &g_trjitt.shared_code->frame_sz, __ATOMIC_ACQUIRE ) : 0U);
  uint const frame_base = base_prog
                            ? g_trjitt.frame_base
                            : (g_trjitt.shared_code ? g_trjitt.shared_code->frame_base : 0U);
  if( FD_UNLIKELY( !frame_sz || FD_VM_SBPF_MANUAL_STACK_FRAME_BUMP( v->sbpf_version ) ) ) return 0;

  ulong const stack_sz = FD_VM_STACK_MAX;
  ulong const heap_sz  = v->heap_max;
  fd_vm_trjitt_scratch_t * sc = trjitt_acquire_scratch(
      tls, tls ? tls->depth : 0UL, stack_sz, heap_sz, FD_TRJITT_JSTACK_SZ );
  if( FD_UNLIKELY( !sc ) ) return 0;

  uchar * const stack_ptr         = sc->stack;
  uchar * const heap_ptr          = sc->heap;
  ulong const   saved_stack_haddr = v->region_haddr[ FD_VM_STACK_REGION ];
  ulong const   saved_heap_haddr  = v->region_haddr[ FD_VM_HEAP_REGION  ];

  v->region_haddr[ FD_VM_STACK_REGION ] = (ulong)stack_ptr;
  v->region_ld_sz[ FD_VM_STACK_REGION ] = (uint)stack_sz;
  v->region_st_sz[ FD_VM_STACK_REGION ] = (uint)stack_sz;
  v->stack_clean                        = stack_sz;

  v->region_haddr[ FD_VM_HEAP_REGION  ] = (ulong)heap_ptr;
  v->region_ld_sz[ FD_VM_HEAP_REGION  ] = (uint)heap_sz;
  v->region_st_sz[ FD_VM_HEAP_REGION  ] = (uint)heap_sz;
  v->heap_clean                         = heap_sz;

  ulong const                open_key   = trjitt_open_key( v );
  fd_vm_trjitt_open_memo_t * memo       = trjitt_open_memo( tls, open_key );
  ulong const                stack_open = fd_ulong_min( memo->stack_open, stack_sz );
  ulong const                heap_open  = fd_ulong_min( memo->heap_open,  heap_sz  );
  v->region_st_sz[ FD_VM_STACK_REGION ] = (uint)stack_open;
  v->region_st_sz[ FD_VM_HEAP_REGION  ] = (uint)heap_open;

  fd_exec_payer_t * const payer_tls     = fd_exec_payer_tls;
  uint const              has_lazy_read = base_prog
                                            ? g_trjitt.has_lazy_read
                                            : (g_trjitt.shared_code ? g_trjitt.shared_code->has_lazy_read : 0U);
  uint const              lazy_read     = trjitt_prepare_lazy_read( v, payer_tls, has_lazy_read );

  fd_vm_trjitt_inv_t inv;
  inv.vm               = v;
  inv.kind_spec        = NULL;
  inv.bounded          = 1U;
  inv.lazy_read        = lazy_read;
  inv.syscall_cu_spent = 0UL;
  inv.cow_cnt          = 0U;
  inv.region0_in_ext   = 0U;
  inv.la48_ok          = 1U;
  inv.mem_direct       = (v->syscall_set & FD_SBPF_SYSCALL_BASE) && !v->dump_syscall_to_pb && !g_trjitt.mem_check;
  inv.mem_hint[ 0 ]    = inv.mem_hint[ 1 ] = inv.mem_hint[ 2 ] = 0U;
  inv.hole_cnt         = 0U;
  inv.hole_resume      = 0U;
  inv.regions          = inv.inline_regions + FD_TRJITT_REGION_LEAD;

  ulong entry_reg[ FD_VM_REG_CNT ]; /* system calls change v->reg */
  memcpy( entry_reg, v->reg, sizeof(entry_reg) );
  memcpy( inv.ctx.regs, entry_reg, sizeof(entry_reg) );
  inv.ctx.cu                 = (int64_t)entry_cu;
  inv.ctx.exit_code          = 0U;
  inv.ctx.syscall_id         = 0U;
  inv.ctx.rodata_ptr         = (uint8_t *)(uintptr_t)v->rodata;
  inv.ctx.rodata_len         = v->rodata_sz;
  inv.ctx.stack_ptr          = stack_ptr;
  inv.ctx.stack_len          = stack_sz;
  inv.ctx.heap_ptr           = heap_ptr;
  inv.ctx.heap_len           = heap_sz;
  inv.ctx.rodata_vaddr       = spec->rodata_vaddr;
  inv.ctx.syscall_trampoline = trjitt_callback_on_host_stack;
  inv.ctx.user_data          = NULL;
  inv.ctx.halt_pc            = 0UL;
  inv.ctx.stack_wptr         = stack_ptr;
  inv.ctx.stack_wlen         = stack_open;
  inv.ctx.heap_wptr          = heap_ptr;
  inv.ctx.heap_wlen          = heap_open;
  inv.ctx.fault_vaddr        = 0UL;
  inv.ctx.fault_len          = 0U;
  inv.ctx.fault_kind         = TRJITT_FAULT_NONE;

  trjitt_refresh_all_regions( &inv );

  if( FD_UNLIKELY( !inv.la48_ok ||
                   !trjitt_ptr_below_la48( &inv.ctx, sizeof(inv.ctx) ) ||
                   !trjitt_ptr_below_la48( inv.ctx.rodata_ptr, inv.ctx.rodata_len ) ||
                   !trjitt_ptr_below_la48( stack_ptr, stack_sz ) ||
                   !trjitt_ptr_below_la48( heap_ptr,  heap_sz  ) ||
                   (inv.ctx.ext_regions_count > 0UL &&
                    !trjitt_ptr_below_la48( inv.ctx.ext_regions_ptr,
                                            inv.ctx.ext_regions_count * sizeof(TrjittExtRegion) )) ) ) {
    v->region_haddr[ FD_VM_STACK_REGION ] = saved_stack_haddr;
    v->region_ld_sz[ FD_VM_STACK_REGION ] = 0U; v->region_st_sz[ FD_VM_STACK_REGION ] = 0U; v->stack_clean = 0UL;
    v->region_haddr[ FD_VM_HEAP_REGION  ] = saved_heap_haddr;
    v->region_ld_sz[ FD_VM_HEAP_REGION  ] = 0U; v->region_st_sz[ FD_VM_HEAP_REGION  ] = 0U; v->heap_clean  = 0UL;
    return 0;
  }

  /* The image is pinned by the caller's reader epoch. Shared images
     can be replaced concurrently, so only consult this immutable mapping. */
  uchar const * image;
  memcpy( &image, &base_fn, sizeof(image) );
  trjitt_fn_t run_fn = base_fn;
  trjitt_resume_t dst = {0};

  /* ---- Stage 2: Zero-Copy Stack-Journaled KindSynth Trace Graph ---- */
  if( spec->has_kind &&
      (!spec->kind_solid || trjitt_jitspec_kind_solid_ok( v )) &&
      trjitt_jitspec_kind_facts_hold( spec, &inv ) ) {
    uchar const * kind_entry = (uchar const *)spec + spec->kind_code_off;
    trjitt_fn_t   kind_fn;
    memcpy( &kind_fn, &kind_entry, sizeof(kind_fn) );

    /* A recycled code address or a hash collision can only change the
       hint.  Every byte opened here is covered by kind_clean on both
       success and handover.  Do not evict another hint on a miss until
       a store actually asks for more. */
    ulong kind_key = (ulong)spec ^ spec->shape_key;
    fd_vm_trjitt_open_memo_t * km = tls->kind_memo[ fd_ulong_hash( kind_key ) & (FD_TRJITT_KIND_MEMO_SETS-1UL) ];
    if( km->key!=kind_key && (km->stack_open | km->heap_open) ) km++;
    ulong stack_hint = km->key==kind_key ? km->stack_open : 0UL;
    ulong heap_hint  = km->key==kind_key ? km->heap_open  : 0UL;

    inv.kind_spec            = spec;
    inv.kind_orig_stack_wlen = stack_sz;
    inv.kind_orig_heap_wlen  = heap_sz;
    inv.kind_stack_reach     = fd_ulong_min( stack_sz, fd_ulong_max( spec->kind_stack_reach, stack_hint ) );
    inv.kind_stack_lo        = ULONG_MAX;
    inv.kind_stack_hi        = 0UL;
    inv.kind_heap_reach      = fd_ulong_min( heap_sz, fd_ulong_max( spec->kind_heap_reach, heap_hint ) );
    inv.kind_heap_lo         = ULONG_MAX;
    inv.kind_heap_hi         = 0UL;

    inv.ctx.stack_wlen = inv.kind_stack_reach;
    inv.ctx.heap_wlen  = inv.kind_heap_reach;
    inv.ctx.halt_pc    = 0UL;
    inv.ctx.regs[ 3 ]  = entry_cu;
    inv.ctx.regs[ 10 ] = spec->kind_fp;
    int64_t const k_lim = (1L << 32);
    inv.ctx.cu = (int64_t)entry_cu < (k_lim - 65536L) / 8L ? (int64_t)entry_cu * 8L + 65536L : k_lim;

    if( FD_LIKELY( tls != NULL ) ) tls->depth++;
    trjitt_call_on_stack( kind_fn, &inv.ctx, sc->jstack + sc->jstack_sz );
    if( FD_LIKELY( tls != NULL ) ) tls->depth--;

    (void)trjitt_jstack_used( sc->jstack + sc->jstack_sz, FD_TRJITT_JSTACK_GAP );
    inv.kind_spec = NULL;

    if( FD_LIKELY( inv.ctx.exit_code == TRJITT_HOST_EXIT_OK && inv.ctx.regs[ 0 ] == 1UL ) ) {
      uint64_t final_r0 = 0UL;
      int64_t  final_cu = 0L;
      memcpy( &final_r0, stack_ptr + spec->kind_ret_off,   8UL );
      memcpy( &final_cu, stack_ptr + spec->kind_units_off, 8UL );

      ulong cut = spec->kind_cut_off;
      ulong tag = cut ? FD_LOAD( ulong, stack_ptr+cut+88UL ) : 0UL;
      if( tag ) {
        /* Only a successful SynthCut exit can commit. The stack from
           cut up was zero in the guest (HandoverMem.zeroAbove).
           Clear just the dirty part of that tail. Guest stack below
           it and heap are live until the ordinary image returns. */
        if( tag==0x484f4e444f564552UL && final_cu>=0L && (ulong)final_cu<=entry_cu &&
            trjitt_resume_at( image, spec->kind_cut_idx, spec->kind_cut_pc, &dst ) ) {
          memcpy( inv.ctx.regs, stack_ptr+cut, sizeof(inv.ctx.regs) );
          ulong reach = fd_ulong_max( cut, fd_ulong_max( inv.kind_stack_hi, inv.kind_stack_reach ) );
          reach = fd_ulong_min( stack_sz, fd_ulong_align_up( reach, 64UL ) );
          memset( stack_ptr+cut, 0, reach-cut );
          trjitt_kind_clear_lines( spec, stack_ptr, stack_sz, reach, 0UL, 0UL );
          inv.ctx.cu = final_cu;
          inv.ctx.syscall_id = 0U;
          inv.ctx.fault_len = 0U;
          inv.ctx.fault_kind = TRJITT_FAULT_NONE;
          inv.ctx.stack_wlen = fd_ulong_max( stack_open, cut );
          inv.ctx.heap_wlen = fd_ulong_max( heap_open, fd_ulong_max( inv.kind_heap_hi, inv.kind_heap_reach ) );
          v->region_st_sz[ FD_VM_STACK_REGION ] = (uint)inv.ctx.stack_wlen;
          v->region_st_sz[ FD_VM_HEAP_REGION  ] = (uint)inv.ctx.heap_wlen;
          run_fn = trjitt_resume_fn( &dst, &inv.ctx );
          TRJITT_COUNT( tls, stat_spec_kind_handovers );
          TRJITT_COUNT( tls, stat_spec_kind_forward );
          goto run_base;
        }
        goto undo_kind;
      }

      long clean_t0 = fd_tickcount();
      trjitt_jitspec_kind_clean( spec, &inv, stack_ptr, stack_sz, heap_ptr, heap_sz, km );
      if( FD_UNLIKELY( g_trjitt.scratch_check ) ) {
        ulong stack_at = trjitt_find_nonzero( sc->stack, 0UL, sc->stack_cap );
        ulong heap_at  = trjitt_find_nonzero( sc->heap,  0UL, sc->heap_cap  );
        if( FD_UNLIKELY( stack_at < sc->stack_cap || heap_at < sc->heap_cap ) ) {
          FD_LOG_CRIT(( "kind scratch not zero after clearing: stack %lu/%lu, heap %lu/%lu",
                        stack_at, sc->stack_cap, heap_at, sc->heap_cap ));
        }
      }
      if( FD_LIKELY( tls != NULL ) ) {
        tls->stat_scratch_clean_ticks += (ulong)(fd_tickcount() - clean_t0);
      }

      v->region_haddr[ FD_VM_STACK_REGION ] = saved_stack_haddr;
      v->region_ld_sz[ FD_VM_STACK_REGION ] = 0U; v->region_st_sz[ FD_VM_STACK_REGION ] = 0U; v->stack_clean = 0UL;
      v->region_haddr[ FD_VM_HEAP_REGION  ] = saved_heap_haddr;
      v->region_ld_sz[ FD_VM_HEAP_REGION  ] = 0U; v->region_st_sz[ FD_VM_HEAP_REGION  ] = 0U; v->heap_clean  = 0UL;

      TRJITT_COUNT( tls, stat_native_calls );
      TRJITT_COUNT( tls, stat_spec_kind_hits );

      v->reg[ 0 ] = final_r0;
      v->cu       = final_cu > 0L ? (ulong)final_cu : 0UL;
      v->ic       = (entry_cu >= v->cu + inv.syscall_cu_spent)
                      ? (entry_cu - v->cu - inv.syscall_cu_spent)
                      : 0UL;
      *out_err = FD_VM_SUCCESS;
      return 1;
    }

    /* No certificate or no matching destination. Roll back as before. */
  undo_kind: ;
    int undone = trjitt_jitspec_kind_undo( spec, &inv );
    trjitt_jitspec_kind_clean( spec, &inv, stack_ptr, stack_sz, heap_ptr, heap_sz, km );
    if( FD_UNLIKELY( !undone ) ) FD_LOG_CRIT(( "kind journal rollback failed" ));
    TRJITT_COUNT( tls, stat_spec_kind_handovers );

    memcpy( v->reg,       entry_reg, sizeof(entry_reg) );
    memcpy( inv.ctx.regs, entry_reg, sizeof(entry_reg) );
    inv.ctx.cu          = (int64_t)entry_cu;
    inv.syscall_cu_spent = 0UL;
    inv.ctx.exit_code   = 0U;
    inv.ctx.syscall_id  = 0U;
    inv.ctx.fault_vaddr = 0UL;
    inv.ctx.fault_len   = 0U;
    inv.ctx.fault_kind  = TRJITT_FAULT_NONE;
    inv.ctx.stack_wlen  = stack_open;
    inv.ctx.heap_wlen   = heap_open;
    v->region_st_sz[ FD_VM_STACK_REGION ] = (uint)stack_open;
    v->region_st_sz[ FD_VM_HEAP_REGION  ] = (uint)heap_open;
  }

  /* ---- Stage 1: SlotSpecFast Sparse Prefix + Native Resume at resume_pc ---- */
  int const has_resume_code = !!spec->resume_code_sz;
  if( spec->has_fast_prefix && entry_cu >= spec->cu_cost &&
      (has_resume_code || trjitt_resume_at( image, spec->resume_idx, spec->resume_pc, &dst )) ) {
    fd_vm_jitspec_rpatch_t const * rps = (fd_vm_jitspec_rpatch_t const *)((uchar const *)spec + spec->reg_patches_off);
    fd_vm_jitspec_mpatch_t const * mps = (fd_vm_jitspec_mpatch_t const *)((uchar const *)spec + spec->mem_patches_off);
    uchar const *                  cp  = (uchar const *)spec + spec->const_pool_off;

    uint64_t regs[ 11 ];
    memcpy( regs, spec->base_regs, sizeof(regs) );
    int patch_ok = 1;
    for( uint i = 0U; i < spec->n_reg_patches; i++ ) {
      uchar const * sp = trjitt_jitspec_src_ptr( &inv, rps[ i ].src_tag, rps[ i ].src_off, 1UL );
      if( FD_UNLIKELY( !sp || rps[ i ].reg >= 11U || rps[ i ].byte >= 8U ) ) { patch_ok = 0; break; }
      uint sh = (uint)rps[ i ].byte * 8U;
      regs[ rps[ i ].reg ] = (regs[ rps[ i ].reg ] & ~(0xFFUL << sh)) | ((uint64_t)(*sp) << sh);
    }

    uchar stage[ FD_TRJITT_STAGE_MAX ];
    if( FD_UNLIKELY( spec->stage_bytes>sizeof(stage) ) ) patch_ok = 0;

    /* Validate destinations and save input-to-input copies from the
       initial memory image before applying any patch. */
    ulong soff = 0UL;
    for( uint i = 0U; patch_ok && i < spec->n_mem_patches; i++ ) {
      fd_vm_jitspec_mpatch_t const * mp = &mps[ i ];
      if( FD_UNLIKELY( mp->kind!=1U && mp->kind!=2U ) ) { patch_ok = 0; break; }
      if( trjitt_patch_needs_stage( mp->kind, mp->dst_tag ) ) {
        if( FD_UNLIKELY( mp->len>spec->stage_bytes-soff ) ) { patch_ok = 0; break; }
        uchar const * sp = trjitt_jitspec_src_ptr( &inv, mp->src_tag, mp->src_or_const_off, mp->len );
        if( FD_UNLIKELY( !sp ) ) { patch_ok = 0; break; }
        if( mp->len ) memcpy( stage + soff, sp, mp->len );
        soff += (ulong)mp->len;
      }
      if( mp->kind == 1U && (mp->src_or_const_off>spec->const_pool_len || mp->len>spec->const_pool_len-mp->src_or_const_off) ) {
        patch_ok = 0;
        break;
      }
      if( mp->dst_tag == 0xFFFFFFFDU ) {
        if( mp->dst_off > stack_sz || (ulong)mp->len > stack_sz - mp->dst_off ) patch_ok = 0;
      } else if( mp->dst_tag == 0xFFFFFFFEU ) {
        if( mp->dst_off > heap_sz || (ulong)mp->len > heap_sz - mp->dst_off ) patch_ok = 0;
      } else {
        uint j = (mp->dst_tag == 0xFFFFFFFFU) ? 0U : mp->dst_tag;
        if( j >= v->input_mem_regions_cnt || !v->input_mem_regions[ j ].is_writable ||
            mp->dst_off > (ulong)v->input_mem_regions[ j ].region_sz ||
            (ulong)mp->len > (ulong)v->input_mem_regions[ j ].region_sz - mp->dst_off ) {
          patch_ok = 0;
        }
      }
    }

    if( FD_LIKELY( patch_ok ) ) {
      ulong max_stack_patch = 0UL;
      ulong max_heap_patch  = 0UL;
      int   input_changed   = 0;
      soff = 0UL;
      for( uint i = 0U; i < spec->n_mem_patches; i++ ) {
        fd_vm_jitspec_mpatch_t const * mp = &mps[ i ];
        uchar const * src_bytes = NULL;
        if( mp->kind == 1U ) {
          src_bytes = cp + mp->src_or_const_off;
        } else if( mp->dst_tag == 0xFFFFFFFDU || mp->dst_tag == 0xFFFFFFFEU ) {
          src_bytes = trjitt_jitspec_src_ptr( &inv, mp->src_tag, mp->src_or_const_off, mp->len );
        } else {
          src_bytes = stage + soff;
          soff += (ulong)mp->len;
        }

        if( mp->dst_tag == 0xFFFFFFFDU ) {
          if( mp->len && src_bytes ) memcpy( stack_ptr + mp->dst_off, src_bytes, mp->len );
          if( mp->dst_off + mp->len > max_stack_patch ) max_stack_patch = mp->dst_off + mp->len;
        } else if( mp->dst_tag == 0xFFFFFFFEU ) {
          if( mp->len && src_bytes ) memcpy( heap_ptr + mp->dst_off, src_bytes, mp->len );
          if( mp->dst_off + mp->len > max_heap_patch ) max_heap_patch = mp->dst_off + mp->len;
        } else if( mp->len ) {
          uint j = (mp->dst_tag == 0xFFFFFFFFU) ? 0U : mp->dst_tag;
          ulong vaddr_rel = v->input_mem_regions[ j ].vaddr_offset + mp->dst_off;
          (void)fd_vm_find_input_mem_region( v, vaddr_rel, mp->len, 1U, 0UL );
          trjitt_open_store_at( &inv, j, mp->dst_off, (ulong)mp->len );
          trjitt_update_region( &inv, j );
          input_changed = 1;
          if( src_bytes ) memcpy( (uchar *)v->input_mem_regions[ j ].haddr + mp->dst_off, src_bytes, mp->len );
        }
      }

      if( FD_UNLIKELY( input_changed && inv.has_split ) ) trjitt_publish_regions( &inv );

      if( max_stack_patch ) {
        ulong req = fd_ulong_min( stack_sz, fd_ulong_align_up( max_stack_patch, 64UL ) );
        if( req > inv.ctx.stack_wlen ) inv.ctx.stack_wlen = req;
      }
      if( max_heap_patch ) {
        ulong req = fd_ulong_min( heap_sz, fd_ulong_align_up( max_heap_patch, 64UL ) );
        if( req > inv.ctx.heap_wlen ) inv.ctx.heap_wlen = req;
      }

      if( spec->skipped_log_len && v->instr_ctx && v->instr_ctx->runtime &&
          v->instr_ctx->runtime->log.log_collector ) {
        uchar const * lp   = (uchar const *)spec + spec->skipped_log_off;
        uchar const * lend = lp + spec->skipped_log_len;
        while( (ulong)(lend - lp) >= 4UL ) {
          uint msz = FD_LOAD( uint, lp );
          lp += 4UL;
          if( FD_UNLIKELY( (ulong)(lend - lp) < (ulong)msz ) ) break;
          fd_log_collector_program_log( v->instr_ctx, (char const *)lp, (ulong)msz );
          lp += msz;
        }
      }

      memcpy( inv.ctx.regs, regs, sizeof(regs) );
      inv.ctx.cu = (int64_t)(entry_cu - spec->cu_cost);
      if( has_resume_code ) {
        uchar const * resume_entry = (uchar const *)spec + spec->resume_code_off;
        memcpy( &run_fn, &resume_entry, sizeof(run_fn) );
      } else {
        run_fn = trjitt_resume_fn( &dst, &inv.ctx );
        TRJITT_COUNT( tls, stat_spec_fast_direct );
      }
      TRJITT_COUNT( tls, stat_spec_fast_hits );
    }
  }

run_base: ;
  uint const answer_mem_ok = !inv.lazy_read || !!(has_lazy_read & FD_TRJITT_LAZY_READ_ANSWER_MEM);
  inv.ctx.halt_pc = (inv.mem_direct && answer_mem_ok) ? FD_TRJITT_ANSWER_MEM : 0UL;

  if( FD_LIKELY( tls != NULL ) ) tls->depth++;
  trjitt_call_on_stack( run_fn, &inv.ctx, sc->jstack + sc->jstack_sz );
  if( FD_LIKELY( tls != NULL ) ) tls->depth--;

  uint const rc = inv.ctx.exit_code;

  long  clean_t0    = fd_tickcount();
  uchar * jtop      = sc->jstack + sc->jstack_sz;
  ulong   used      = trjitt_jstack_used( jtop, FD_TRJITT_JSTACK_GAP );
  ulong   frames    = used == ULONG_MAX ? FD_VM_MAX_CALL_DEPTH : 1UL + TRJITT_FRAMES_UNSEEN + fd_ulong_sat_sub( used, frame_base ) / frame_sz;
  ulong stack_dirty = fd_ulong_max( frames * FD_VM_STACK_FRAME_SZ, fd_ulong_max( inv.ctx.stack_wlen, v->region_st_sz[ FD_VM_STACK_REGION ] ) );
  stack_dirty       = fd_ulong_min( stack_dirty, stack_sz );
  ulong heap_dirty  = fd_ulong_max( inv.ctx.heap_wlen, v->region_st_sz[ FD_VM_HEAP_REGION ] );
  if( FD_UNLIKELY( g_trjitt.scratch_check ) ) {
    ulong jstack_at = trjitt_find_nonzero( jtop - FD_TRJITT_JSTACK_WINDOW, 0UL, FD_TRJITT_JSTACK_WINDOW );
    if( FD_UNLIKELY( jstack_at < FD_TRJITT_JSTACK_WINDOW ) ) FD_LOG_CRIT(( "native stack written %lu bytes down, %lu found", FD_TRJITT_JSTACK_WINDOW - jstack_at, used ));
    ulong stack_at = trjitt_find_nonzero( sc->stack, stack_dirty, stack_sz );
    ulong heap_at  = trjitt_find_nonzero( sc->heap,  heap_dirty,  heap_sz  );
    if( FD_UNLIKELY( stack_at < stack_sz ) ) FD_LOG_CRIT(( "stack byte %lu dirty, bound %lu (%lu frames)", stack_at, stack_dirty, frames ));
    if( FD_UNLIKELY( heap_at  < heap_sz  ) ) FD_LOG_CRIT(( "heap byte %lu dirty, bound %lu", heap_at, heap_dirty ));
  }
  ulong stack_used = trjitt_clean_zero_aligned( sc->stack, stack_dirty );
  ulong heap_used  = trjitt_clean_zero_aligned( sc->heap,  heap_dirty  );
  if( FD_LIKELY( memo->key == open_key ) ) {
    ulong stack_ext = fd_ulong_max( inv.ctx.stack_wlen, v->region_st_sz[ FD_VM_STACK_REGION ] );
    ulong heap_ext  = fd_ulong_max( inv.ctx.heap_wlen,  v->region_st_sz[ FD_VM_HEAP_REGION  ] );
    memo->stack_open = trjitt_open_next( stack_used, stack_ext > stack_open ? stack_ext : 0UL );
    memo->heap_open  = trjitt_open_next( heap_used,  heap_ext  > heap_open  ? heap_ext  : 0UL );
  }
  if( FD_UNLIKELY( g_trjitt.scratch_check ) ) {
    ulong stack_at = trjitt_find_nonzero( sc->stack, 0UL, sc->stack_cap );
    ulong heap_at  = trjitt_find_nonzero( sc->heap,  0UL, sc->heap_cap  );
    if( FD_UNLIKELY( stack_at < sc->stack_cap || heap_at < sc->heap_cap ) ) {
      FD_LOG_CRIT(( "not zero after clearing: stack byte %lu of %lu, heap byte %lu of %lu",
                    stack_at, sc->stack_cap, heap_at, sc->heap_cap ));
    }
  }
  if( FD_LIKELY( tls != NULL ) ) {
    tls->stat_scratch_clean_ticks += (ulong)(fd_tickcount() - clean_t0);
    tls->stat_scratch_bytes       += stack_dirty + heap_dirty;
  }

  v->region_haddr[ FD_VM_STACK_REGION ] = saved_stack_haddr;
  v->region_ld_sz[ FD_VM_STACK_REGION ] = 0U; v->region_st_sz[ FD_VM_STACK_REGION ] = 0U; v->stack_clean = 0UL;
  v->region_haddr[ FD_VM_HEAP_REGION  ] = saved_heap_haddr;
  v->region_ld_sz[ FD_VM_HEAP_REGION  ] = 0U; v->region_st_sz[ FD_VM_HEAP_REGION  ] = 0U; v->heap_clean  = 0UL;

  TRJITT_COUNT( tls, stat_native_calls );

  memcpy( v->reg, inv.ctx.regs, FD_VM_REG_CNT * sizeof(ulong) );
  v->cu = inv.ctx.cu > 0L ? (ulong)inv.ctx.cu : 0UL;
  v->pc = inv.ctx.halt_pc;

  ulong const spent_non_sys = (entry_cu >= v->cu + inv.syscall_cu_spent)
                                ? (entry_cu - v->cu - inv.syscall_cu_spent)
                                : 0UL;

  switch( rc ) {
  case TRJITT_HOST_EXIT_OK:
    v->ic    = spent_non_sys;
    *out_err = FD_VM_SUCCESS;
    return 1;
  case TRJITT_HOST_EXIT_OOC:
    v->cu    = 0UL;
    v->ic    = (entry_cu >= inv.syscall_cu_spent) ? (entry_cu - inv.syscall_cu_spent) : 0UL;
    *out_err = FD_VM_ERR_EBPF_EXCEEDED_MAX_INSTRUCTIONS;
    return 1;
  case TRJITT_HOST_EXIT_DIV_ZERO:
    v->ic    = spent_non_sys;
    *out_err = (inv.ctx.fault_kind == TRJITT_FAULT_DIV_OVERFLOW)
                 ? FD_VM_ERR_EBPF_DIVIDE_OVERFLOW
                 : FD_VM_ERR_EBPF_DIVIDE_BY_ZERO;
    return 1;
  case TRJITT_HOST_EXIT_ACCESS_VIOL:
    v->ic               = spent_non_sys;
    v->segv_vaddr       = inv.ctx.fault_vaddr;
    v->segv_access_len  = inv.ctx.fault_len;
    v->segv_access_type = (inv.ctx.fault_kind == TRJITT_FAULT_STORE_AV)
                            ? FD_VM_ACCESS_TYPE_ST
                            : FD_VM_ACCESS_TYPE_LD;
    *out_err = fd_vm_generate_access_violation( v->segv_vaddr, v->sbpf_version );
    return 1;
  case TRJITT_HOST_EXIT_CALL_DEPTH:
    v->ic    = spent_non_sys;
    *out_err = FD_VM_ERR_EBPF_CALL_DEPTH_EXCEEDED;
    return 1;
  case TRJITT_HOST_EXIT_INVALID_CALL:
    v->ic = spent_non_sys;
    *out_err = (v->pc < v->text_cnt && (v->text[ v->pc ] & 0xFFUL) == 0x8dUL)
                 ? FD_VM_ERR_EBPF_CALL_OUTSIDE_TEXT_SEGMENT
                 : FD_VM_ERR_EBPF_UNSUPPORTED_INSTRUCTION;
    return 1;
  case TRJITT_HOST_EXIT_OVERRUN:
    v->ic    = spent_non_sys;
    *out_err = FD_VM_ERR_EBPF_EXECUTION_OVERRUN;
    return 1;
  case TRJITT_HOST_EXIT_SYSCALL_ABORT:
    v->ic    = spent_non_sys;
    *out_err = FD_VM_ERR_EBPF_SYSCALL_ERROR;
    return 1;
  default:
    *out_err = FD_VM_ERR_EBPF_VERIFIER_ERROR;
    return 1;
  }
#endif
}

/* Runs spec, and when --verify (g_trjitt.spec_verify) is active on a non-CPI,
   non-resizing call outside speculative early mode, re-runs 1-to-1 base_fn
   from the exact pre-call state and aborts on any divergence. */
static int
trjitt_try_jitspec( fd_vm_t *                 v,
                    fd_vm_jitspec_t const *   spec,
                    TrjittHostProgram const * base_prog,
                    trjitt_fn_t               base_fn,
                    fd_vm_trjitt_tls_t *      tls,
                    int *                     out_err ) {
  if( v->call_input ) v->call_input->region_rows = NULL; /* the prefix changes what the rows are made from */
  if( FD_LIKELY( !__atomic_load_n( &g_trjitt.spec_verify, __ATOMIC_RELAXED ) ||
                 fd_exec_payer_tls != NULL || !tls || tls->in_spec_verify ) ) {
    return trjitt_exec_jitspec_once( v, spec, base_prog, base_fn, tls, out_err );
  }

  /* Pre-check guard before allocating any verification snapshot */
  if( !trjitt_jitspec_guard_matches( v, spec ) ) {
    TRJITT_COUNT( tls, stat_spec_guard_misses );
    return 0;
  }
  if( !spec->has_kind && (!spec->has_fast_prefix || v->cu < spec->cu_cost) ) {
    return 0;
  }

  uint const rcnt = v->input_mem_regions_cnt;
  ulong      w_sz = 0UL;
  for( uint j = 0U; j < rcnt; j++ ) {
    if( v->input_mem_regions[ j ].is_writable ) w_sz += (ulong)v->input_mem_regions[ j ].region_sz;
  }
  FD_TEST( w_sz <= FD_VM_JITSPEC_SAMPLE_BYTES ); /* the regions are those of a sample */
  uchar * pre_w  = tls->verify_pre;
  uchar * spec_w = tls->verify_post;

  ulong saved_regs[ FD_VM_REG_CNT ];
  memcpy( saved_regs, v->reg, sizeof(saved_regs) );
  ulong const saved_cu = v->cu;
  ulong const saved_pc = v->pc;
  ulong const saved_callee_cu = tls->callee_cu;

  ulong pre_haddr[ FD_VM_JITSPEC_REGION_MAX ];
  FD_TEST( rcnt <= FD_VM_JITSPEC_REGION_MAX );
  ulong w_off = 0UL;
  for( uint j = 0U; j < rcnt; j++ ) {
    fd_vm_input_region_t const * r = &v->input_mem_regions[ j ];
    pre_haddr[ j ] = r->haddr;
    if( r->is_writable && r->region_sz ) {
      memcpy( pre_w + w_off, (uchar const *)r->haddr, r->region_sz );
      w_off += (ulong)r->region_sz;
    }
  }

  fd_log_collector_t * logc = (v->instr_ctx && v->instr_ctx->runtime) ? v->instr_ctx->runtime->log.log_collector : NULL;
  ushort const pre_log_buf_sz = logc ? logc->buf_sz : 0U;
  ushort const pre_log_sz     = logc ? logc->log_sz : 0U;
  uchar  const pre_log_warn   = logc ? logc->warn   : 0U;

  fd_txn_return_data_t pre_ret;
  int const has_txn_out = (v->instr_ctx && v->instr_ctx->txn_out);
  if( has_txn_out ) pre_ret = v->instr_ctx->txn_out->details.return_data;
  else              memset( &pre_ret, 0, sizeof(pre_ret) );

  long  const pre_resize = has_txn_out ? v->instr_ctx->txn_out->details.accounts_resize_delta : 0L;
  ulong const pre_meter  = has_txn_out ? v->instr_ctx->txn_out->details.compute_budget.compute_meter : 0UL;
  ulong const pre_cpi    = (v->instr_ctx && v->instr_ctx->runtime) ? v->instr_ctx->runtime->metrics.cpi_cum : 0UL;

  tls->in_spec_verify = 1U;
  int spec_err = FD_VM_SUCCESS;
  int ran = trjitt_exec_jitspec_once( v, spec, base_prog, base_fn, tls, &spec_err );
  if( !ran ) {
    tls->in_spec_verify = 0U;
    return 0;
  }

  long  const post_resize = has_txn_out ? v->instr_ctx->txn_out->details.accounts_resize_delta : 0L;
  ulong const post_cpi    = (v->instr_ctx && v->instr_ctx->runtime) ? v->instr_ctx->runtime->metrics.cpi_cum : 0UL;
  if( post_cpi != pre_cpi || post_resize != pre_resize ) {
    /* Call executed child CPIs or resized accounts: transaction-level --early 2 verifies it */
    tls->in_spec_verify = 0U;
    *out_err = spec_err;
    return 1;
  }

  ulong const spec_r0 = v->reg[ 0 ];
  ulong const spec_cu = v->cu;
  w_off = 0UL;
  for( uint j = 0U; j < rcnt; j++ ) {
    fd_vm_input_region_t const * r = &v->input_mem_regions[ j ];
    if( r->is_writable && r->region_sz ) {
      memcpy( spec_w + w_off, (uchar const *)r->haddr, r->region_sz );
      /* If the region moved to a copy of its own, others may be reading
         what it was copied from (see fd_accdb_acc_own) */
      if( FD_UNLIKELY( r->haddr != pre_haddr[ j ] && memcmp( (uchar const *)pre_haddr[ j ], pre_w + w_off, r->region_sz ) ) ) {
        FD_LOG_CRIT(( "online venue specialization wrote to the shared version of region %u (shape=%016lx)", j, spec->shape_key ));
      }
      if( memcmp( (uchar const *)r->haddr, pre_w + w_off, r->region_sz ) != 0 ) {
        if( FD_UNLIKELY( fd_vm_has_accounts( v ) && r->acc_region_meta_idx != ULONG_MAX &&
                         !fd_vm_acc_stores_noted( &(fd_vm_acc_region_meta_t){
                           .acc     = fd_vm_account( v, r->acc_region_meta_idx ),
                           .touched = fd_vm_acc_touched( v, r->acc_region_meta_idx ) }, r, pre_w + w_off ) ) ) {
          FD_LOG_CRIT(( "online venue specialization mutated unowned CoW region %u (shape=%016lx)", j, spec->shape_key ));
        }
        memcpy( (uchar *)r->haddr, pre_w + w_off, r->region_sz );
      }
      w_off += (ulong)r->region_sz;
    }
  }

  ushort const spec_log_buf_sz = logc ? logc->buf_sz : 0U;
  ushort const spec_log_sz     = logc ? logc->log_sz : 0U;
  uchar  const spec_log_warn   = logc ? logc->warn   : 0U;
  uchar *      spec_log_delta  = NULL;
  ulong const  log_delta_len   = (logc && spec_log_buf_sz >= pre_log_buf_sz) ? (ulong)(spec_log_buf_sz - pre_log_buf_sz) : 0UL;
  if( log_delta_len ) {
    FD_TEST( log_delta_len <= sizeof(tls->verify_log) );
    spec_log_delta = tls->verify_log;
    memcpy( spec_log_delta, logc->buf + pre_log_buf_sz, (size_t)log_delta_len );
  }
  if( logc ) {
    logc->buf_sz = pre_log_buf_sz;
    logc->log_sz = pre_log_sz;
    logc->warn   = pre_log_warn;
  }

  fd_txn_return_data_t spec_ret;
  if( has_txn_out ) {
    spec_ret = v->instr_ctx->txn_out->details.return_data;
    v->instr_ctx->txn_out->details.return_data                  = pre_ret;
    v->instr_ctx->txn_out->details.compute_budget.compute_meter = pre_meter;
  } else {
    memset( &spec_ret, 0, sizeof(spec_ret) );
  }

  memcpy( v->reg, saved_regs, sizeof(saved_regs) );
  v->cu          = saved_cu;
  v->pc          = saved_pc;
  tls->callee_cu = saved_callee_cu;

  int base_err = trjitt_exec_native_prog( v, base_prog, base_fn, tls );
  tls->in_spec_verify = 0U;

  if( FD_UNLIKELY( spec_err != base_err ) ) {
    FD_LOG_CRIT(( "online venue specialization err mismatch: spec=%d base=%d (shape=%016lx kind=%u fast=%u)",
                  spec_err, base_err, spec->shape_key, spec->has_kind, spec->has_fast_prefix ));
  }
  if( FD_UNLIKELY( v->cu != spec_cu ) ) {
    FD_LOG_CRIT(( "online venue specialization CU mismatch: spec=%lu base=%lu (err=%d shape=%016lx kind=%u fast=%u)",
                  spec_cu, v->cu, spec_err, spec->shape_key, spec->has_kind, spec->has_fast_prefix ));
  }
  if( spec_err == FD_VM_SUCCESS && FD_UNLIKELY( v->reg[ 0 ] != spec_r0 ) ) {
    FD_LOG_CRIT(( "online venue specialization r0 mismatch: spec=%lu base=%lu (shape=%016lx kind=%u fast=%u)",
                  spec_r0, v->reg[ 0 ], spec->shape_key, spec->has_kind, spec->has_fast_prefix ));
  }
  w_off = 0UL;
  for( uint j = 0U; j < rcnt; j++ ) {
    fd_vm_input_region_t const * r = &v->input_mem_regions[ j ];
    if( r->is_writable && r->region_sz ) {
      if( spec_err == FD_VM_SUCCESS &&
          FD_UNLIKELY( memcmp( (uchar const *)r->haddr, spec_w + w_off, r->region_sz ) != 0 ) ) {
        FD_LOG_CRIT(( "online venue specialization writable region %u byte mismatch (sz=%u shape=%016lx kind=%u fast=%u)",
                      j, r->region_sz, spec->shape_key, spec->has_kind, spec->has_fast_prefix ));
      }
      w_off += (ulong)r->region_sz;
    }
  }
  if( logc ) {
    if( FD_UNLIKELY( logc->buf_sz != spec_log_buf_sz || logc->log_sz != spec_log_sz || logc->warn != spec_log_warn ||
                     (spec_log_delta && memcmp( logc->buf + pre_log_buf_sz, spec_log_delta, (size_t)log_delta_len ) != 0) ) ) {
      FD_LOG_CRIT(( "online venue specialization log mismatch: spec_sz=%u base_sz=%u (shape=%016lx)",
                    (uint)spec_log_buf_sz, (uint)logc->buf_sz, spec->shape_key ));
    }
  }
  if( has_txn_out && spec_err == FD_VM_SUCCESS ) {
    fd_txn_return_data_t const * bret = &v->instr_ctx->txn_out->details.return_data;
    if( FD_UNLIKELY( bret->len != spec_ret.len ||
                     (bret->len && (memcmp( bret->program_id.uc, spec_ret.program_id.uc, 32UL ) != 0 ||
                                    memcmp( bret->data, spec_ret.data, bret->len ) != 0)) ) ) {
      FD_LOG_CRIT(( "online venue specialization return_data mismatch: spec_len=%lu base_len=%lu",
                    spec_ret.len, bret->len ));
    }
  }

  TRJITT_COUNT( tls, stat_spec_verified );
  *out_err = base_err;
  return 1;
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
      int const spec_on = __atomic_load_n( &g_trjitt.spec_enable, __ATOMIC_RELAXED ) &&
                          g_trjitt.num_workers > 0U &&
                          !g_trjitt.sealed && g_trjitt.frame_sz &&
                          !FD_VM_SBPF_MANUAL_STACK_FRAME_BUMP( v->sbpf_version ) &&
                          e->text_sz >= 16UL * 8UL && e->text_sz <= 250000UL * 8UL &&
                          trjitt_has_online_spec_lib();
      if( spec_on && __atomic_load_n( &e->spec_armed, __ATOMIC_ACQUIRE ) == 1U ) {
        ulong skey = trjitt_compute_shape_key( v );
        if( FD_LIKELY( skey != 0UL ) ) {
          int matched_way = 0;
          for( uint w = 0U; w < FD_VM_JITSPEC_WAYS; w++ ) {
            fd_vm_jitspec_t const * sp = __atomic_load_n( &e->active_specs[ w ], __ATOMIC_ACQUIRE );
            /* RCU keeps both images mapped, but recycling can publish a
               new spec after this reader acquired the old base. */
            if( sp && sp->shape_key==skey && __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE )==e_gen ) {
              matched_way = 1;
              int spec_err = FD_VM_SUCCESS;
              if( FD_LIKELY( trjitt_try_jitspec( v, sp, prog, NULL, tls, &spec_err ) ) ) {
                trjitt_rcu_leave_and_maybe_reap( tls );
                return spec_err;
              }
              break;
            }
            if( __atomic_load_n( &e->spec_states[ w ], __ATOMIC_ACQUIRE ) != FD_VM_JITSPEC_WAY_FREE &&
                e->spec_keys[ w ] == skey ) {
              matched_way = 1;
            }
          }

          /* Opportunistic 2-sample capture for hot venue shapes in Private tiered mode */
          if( fd_exec_payer_tls == NULL ) {
            uint const e_idx      = (uint)(e - g_trjitt.table);
            uint       cap_way    = UINT_MAX;
            int        cap_idx    = -1;
            int        from_free  = 0;
            uint       first_free = UINT_MAX;
            for( uint w = 0U; w < FD_VM_JITSPEC_WAYS; w++ ) {
              uint st = __atomic_load_n( &e->spec_states[ w ], __ATOMIC_ACQUIRE );
              if( st != FD_VM_JITSPEC_WAY_FREE && e->spec_keys[ w ] == skey ) {
                matched_way = 1;
                if( (st==FD_VM_JITSPEC_WAY_WANT_S1 || st==FD_VM_JITSPEC_WAY_WANT_S0) && !trjitt_can_sample( v ) ) break;
                if( st == FD_VM_JITSPEC_WAY_WANT_S1 ) {
                  if( __atomic_compare_exchange_n( &e->spec_states[ w ], &st, FD_VM_JITSPEC_WAY_BUSY_S1, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
                    cap_way = w; cap_idx = 1;
                  }
                } else if( st == FD_VM_JITSPEC_WAY_WANT_S0 ) {
                  /* Read-only pre-check: avoid CAS thrash when all job slots are READY/TAKEN */
                  int avail = 0;
                  for( uint q = 0U; q < FD_VM_JITSPEC_QUEUE_CNT; q++ ) {
                    uint qst = __atomic_load_n( &g_trjitt.priv_spec_job[ q ].state, __ATOMIC_RELAXED );
                    if( qst == FD_VM_JITSPEC_JOB_FREE || qst == FD_VM_JITSPEC_JOB_FILLING ) { avail = 1; break; }
                  }
                  if( avail &&
                      __atomic_compare_exchange_n( &e->spec_states[ w ], &st, FD_VM_JITSPEC_WAY_BUSY_S0, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
                    cap_way = w; cap_idx = 0;
                  }
                }
                break;
              }
              if( first_free == UINT_MAX && st == FD_VM_JITSPEC_WAY_FREE ) first_free = w;
            }
            if( !matched_way && first_free != UINT_MAX && trjitt_can_sample( v ) ) {
              int avail = 0;
              for( uint q = 0U; q < FD_VM_JITSPEC_QUEUE_CNT; q++ ) {
                uint qst = __atomic_load_n( &g_trjitt.priv_spec_job[ q ].state, __ATOMIC_RELAXED );
                if( qst == FD_VM_JITSPEC_JOB_FREE || qst == FD_VM_JITSPEC_JOB_FILLING ) { avail = 1; break; }
              }
              uint exp_free_w = FD_VM_JITSPEC_WAY_FREE;
              if( avail &&
                  __atomic_compare_exchange_n( &e->spec_states[ first_free ], &exp_free_w, FD_VM_JITSPEC_WAY_BUSY_S0, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
                e->spec_keys [ first_free ] = skey;
                e->spec_tries[ first_free ] = 0U;
                cap_way   = first_free;
                cap_idx   = 0;
                from_free = 1;
              }
            }
            if( cap_way != UINT_MAX ) {
              uint qslot = UINT_MAX;
              if( cap_idx == 0 ) {
                for( uint q = 0U; q < FD_VM_JITSPEC_QUEUE_CNT; q++ ) {
                  uint exp_free = FD_VM_JITSPEC_JOB_FREE;
                  if( __atomic_load_n( &g_trjitt.priv_spec_job[ q ].state, __ATOMIC_RELAXED ) == FD_VM_JITSPEC_JOB_FREE &&
                      __atomic_compare_exchange_n( &g_trjitt.priv_spec_job[ q ].state, &exp_free, FD_VM_JITSPEC_JOB_FILLING, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
                    qslot = q;
                    break;
                  }
                }
                /* Pass 2: reclaim an idle WANT_S1 FILLING slot from a one-hit-wonder shape so
                   priv_spec_job[16] can never permanently exhaust. */
                if( qslot == UINT_MAX ) {
                  for( uint q = 0U; q < FD_VM_JITSPEC_QUEUE_CNT; q++ ) {
                    fd_vm_jitspec_job_t * oj = &g_trjitt.priv_spec_job[ q ];
                    if( __atomic_load_n( &oj->state, __ATOMIC_ACQUIRE ) != FD_VM_JITSPEC_JOB_FILLING ) continue;
                    uint oidx = oj->entry_idx;
                    uint ogen = oj->entry_gen;
                    uint oway = oj->way;
                    if( oidx >= FD_TRJITT_TABLE_CAP || oway >= FD_VM_JITSPEC_WAYS ) continue;
                    if( oidx == e_idx && oway == cap_way ) continue;
                    fd_vm_trjitt_entry_t * oe = &g_trjitt.table[ oidx ];
                    if( (uint)__atomic_load_n( &oe->generation, __ATOMIC_ACQUIRE ) != ogen ) continue;
                    uint exp_s1 = FD_VM_JITSPEC_WAY_WANT_S1;
                    if( __atomic_load_n( &oe->spec_states[ oway ], __ATOMIC_ACQUIRE ) != FD_VM_JITSPEC_WAY_WANT_S1 ) continue;
                    if( __atomic_add_fetch( &oj->_pad, 1U, __ATOMIC_RELAXED ) < 4U ) continue;
                    if( __atomic_compare_exchange_n( &oe->spec_states[ oway ], &exp_s1, FD_VM_JITSPEC_WAY_BUSY_S1, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
                      if( (uint)__atomic_load_n( &oe->generation, __ATOMIC_ACQUIRE ) == ogen &&
                          __atomic_load_n( &oj->state, __ATOMIC_ACQUIRE ) == FD_VM_JITSPEC_JOB_FILLING &&
                          oe->spec_qslot[ oway ] == q && oj->entry_idx == oidx && oj->entry_gen == ogen && oj->way == oway ) {
                        oj->entry_idx = UINT_MAX;
                        __atomic_store_n( &oj->_pad, 0U, __ATOMIC_RELEASE );
                        __atomic_store_n( &oe->spec_states[ oway ], FD_VM_JITSPEC_WAY_FREE, __ATOMIC_RELEASE );
                        qslot = q;
                        break;
                      }
                      if( (uint)__atomic_load_n( &oe->generation, __ATOMIC_ACQUIRE ) == ogen ) {
                        __atomic_store_n( &oe->spec_states[ oway ], FD_VM_JITSPEC_WAY_WANT_S1, __ATOMIC_RELEASE );
                      }
                    }
                  }
                }
                if( qslot == UINT_MAX ) {
                  if( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) == e_gen ) {
                    __atomic_store_n( &e->spec_states[ cap_way ],
                                      from_free ? FD_VM_JITSPEC_WAY_FREE : FD_VM_JITSPEC_WAY_WANT_S0, __ATOMIC_RELEASE );
                  }
                  cap_way = UINT_MAX;
                } else {
                  e->spec_qslot[ cap_way ] = qslot;
                  fd_vm_jitspec_job_t * pjob = &g_trjitt.priv_spec_job[ qslot ];
                  pjob->entry_idx = e_idx;
                  pjob->entry_gen = (uint)e_gen;
                  pjob->way       = cap_way;
                  pjob->shape_key = skey;
                  __atomic_store_n( &pjob->_pad, 0U, __ATOMIC_RELAXED );
                }
              } else {
                qslot = e->spec_qslot[ cap_way ];
                if( qslot >= FD_VM_JITSPEC_QUEUE_CNT ||
                    g_trjitt.priv_spec_job[ qslot ].entry_idx != e_idx ||
                    g_trjitt.priv_spec_job[ qslot ].entry_gen != (uint)e_gen ||
                    g_trjitt.priv_spec_job[ qslot ].way       != cap_way ) {
                  if( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) == e_gen ) {
                    __atomic_store_n( &e->spec_states[ cap_way ], FD_VM_JITSPEC_WAY_DONE, __ATOMIC_RELEASE );
                  }
                  cap_way = UINT_MAX;
                }
              }

              if( cap_way != UINT_MAX ) {
                fd_vm_jitspec_sample_t * smp = &g_trjitt.priv_spec_job[ qslot ].sample[ cap_idx ];
                if( !trjitt_capture_jitspec_sample( v, smp ) ) {
                  __atomic_store_n( &g_trjitt.priv_spec_job[ qslot ].state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
                  if( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) == e_gen ) {
                    __atomic_store_n( &e->spec_states[ cap_way ], FD_VM_JITSPEC_WAY_DONE, __ATOMIC_RELEASE );
                  }
                } else {
                  /* A program that this one calls may be sampled too */
                  uint const outer_nonquiet = tls ? tls->saw_nonquiet : 0U;
                  if( tls ) tls->saw_nonquiet = 0U;
                  int err = trjitt_exec_native_prog( v, prog, NULL, tls );
                  uint const nonquiet = tls ? tls->saw_nonquiet : 0U;
                  if( tls ) tls->saw_nonquiet = nonquiet | outer_nonquiet;
                  if( __atomic_load_n( &e->generation, __ATOMIC_ACQUIRE ) != e_gen ) {
                    /* Entry evicted/recycled mid-call: free job slot without touching recycled e->spec_*! */
                    __atomic_store_n( &g_trjitt.priv_spec_job[ qslot ].state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
                  } else if( err == FD_VM_SUCCESS && v->reg[ 0 ] == 0UL ) {
                    /* Only calls that succeed are sampled, also because the library
                       leaves out system calls of a prefix that the host would refuse:
                       it does not know how regions are aligned. */
                    smp->quiet = !nonquiet;
                    if( cap_idx == 0 ) {
                      __atomic_store_n( &e->spec_states[ cap_way ], FD_VM_JITSPEC_WAY_WANT_S1, __ATOMIC_RELEASE );
                    } else {
                      __atomic_store_n( &g_trjitt.priv_spec_job[ qslot ].state, FD_VM_JITSPEC_JOB_READY, __ATOMIC_RELEASE );
                      __atomic_store_n( &e->spec_states[ cap_way ], FD_VM_JITSPEC_WAY_QUEUED, __ATOMIC_RELEASE );
                      trjitt_enqueue_spec_nonblocking( e, e_gen, cap_way, qslot );
                    }
                  } else {
                    uint tries = ++e->spec_tries[ cap_way ];
                    if( cap_idx == 0 ) {
                      __atomic_store_n( &g_trjitt.priv_spec_job[ qslot ].state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
                      __atomic_store_n( &e->spec_states[ cap_way ], tries < 8U ? FD_VM_JITSPEC_WAY_WANT_S0 : FD_VM_JITSPEC_WAY_DONE, __ATOMIC_RELEASE );
                    } else if( tries >= 8U ) {
                      __atomic_store_n( &g_trjitt.priv_spec_job[ qslot ].state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
                      __atomic_store_n( &e->spec_states[ cap_way ], FD_VM_JITSPEC_WAY_DONE, __ATOMIC_RELEASE );
                    } else {
                      __atomic_store_n( &e->spec_states[ cap_way ], FD_VM_JITSPEC_WAY_WANT_S1, __ATOMIC_RELEASE );
                    }
                  }
                  trjitt_rcu_leave_and_maybe_reap( tls );
                  return err;
                }
              }
            }
          }
        }
      }

      int err = trjitt_exec_native_prog( v, prog, NULL, tls );

      /* Once promoted to Tier-2 FULL_READY and online specialization is armed, keep
         the entry cache line 100% MESI-Shared across all worker cores with zero atomic RMW writes! */
      uint const cstate_now = __atomic_load_n( &e->compile_state, __ATOMIC_RELAXED );
      int const  need_heat  = (cstate_now == FD_TRJITT_CSTATE_QUICK_READY) ||
                              (spec_on && cstate_now == FD_TRJITT_CSTATE_FULL_READY && !__atomic_load_n( &e->spec_armed, __ATOMIC_RELAXED ));
      if( FD_UNLIKELY( need_heat ) ) {
        ulong used_cu = (entry_cu >= v->cu) ? (entry_cu - v->cu) : entry_cu;
        ulong tot_cu  = __atomic_add_fetch( &e->cum_cu,   used_cu, __ATOMIC_RELAXED );
        ulong calls   = __atomic_add_fetch( &e->call_cnt, 1UL,     __ATOMIC_RELAXED );
        if( g_trjitt.num_workers > 0U &&
            (tot_cu >= g_trjitt.tier2_cu_threshold ||
             calls  >= g_trjitt.tier2_calls_threshold) ) {
          if( cstate_now == FD_TRJITT_CSTATE_QUICK_READY ) {
            uint expected = FD_TRJITT_CSTATE_QUICK_READY;
            if( __atomic_compare_exchange_n( &e->compile_state, &expected, FD_TRJITT_CSTATE_QUEUED_FULL, 0,
                                             __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
              trjitt_enqueue_bg_nonblocking( e, e_gen, 1 /* is_full_promo */ );
            }
          }
          if( spec_on && (calls >= FD_VM_JITSPEC_HEAT_CALLS || tot_cu >= FD_VM_JITSPEC_HEAT_CU) ) {
            __atomic_store_n( &e->spec_armed, 1U, __ATOMIC_RELEASE );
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
    int const   noted = !tls->run_busy && fd_vm_jitcode_want_noted( jc, idx );
    err               = noted ? trjitt_exec_noted( v, tls ) : fd_vm_exec_notrace_interp( v );
    ulong const own   = trjitt_own_cu( v, tls, cu0, outer );
    if( noted ) fd_vm_jitcode_want_run( jc, rec, idx, own, tls->run );
    fd_vm_jitcode_interpreted( jc, rec, idx, own );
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

  if( FD_LIKELY( __atomic_load_n( &g_trjitt.spec_enable, __ATOMIC_RELAXED ) && !jc->ctl->spec_disabled ) ) {
    fd_vm_jitspec_dir_t const * sdir = fd_vm_jitcode_lookup_spec( jc, idx );
    ulong                       skey = 0UL;
    int                         way_known = 0;
    if( sdir != NULL ) {
      skey = trjitt_compute_shape_key( v );
      if( FD_LIKELY( skey != 0UL ) ) {
        uint const cnt = fd_uint_min( sdir->cnt, FD_VM_JITSPEC_WAYS );
        for( uint w = 0U; w < cnt; w++ ) {
          if( sdir->shape_key[ w ] == skey && sdir->spec_off[ w ] ) {
            way_known = 1;
            fd_vm_jitspec_t const * sp = (fd_vm_jitspec_t const *)((uchar const *)jc->code + sdir->spec_off[ w ]);
            int spec_err = FD_VM_SUCCESS;
            if( FD_LIKELY( trjitt_try_jitspec( v, sp, NULL, fn, tls, &spec_err ) ) ) {
              fd_vm_jitcode_ran( jc, idx, trjitt_own_cu( v, tls, cu0, outer ) );
              fd_vm_jitcode_leave( jc );
              return spec_err;
            }
            break;
          }
        }
      }
    }

    fd_vm_jitcode_heat_t * h = &jc->ctl->heat[ idx ];
    if( FD_UNLIKELY( !way_known &&
                     __atomic_load_n( &h->spec_armed, __ATOMIC_ACQUIRE ) == 1U &&
                     fd_exec_payer_tls == NULL ) ) {
      if( !skey ) skey = trjitt_compute_shape_key( v );
      if( FD_LIKELY( skey != 0UL ) ) {
        uint const e_gen      = __atomic_load_n( &jc->code->entry[ idx ].gen, __ATOMIC_ACQUIRE );
        uint const rec_nat    = __atomic_load_n( &rec->native, __ATOMIC_ACQUIRE );
        uint       cap_way    = UINT_MAX;
        int        cap_idx    = -1;
        int        from_free  = 0;
        uint       first_free = UINT_MAX;
        for( uint w = 0U; w < FD_VM_JITSPEC_WAYS; w++ ) {
          uint st = __atomic_load_n( &h->spec_state[ w ], __ATOMIC_ACQUIRE );
          if( st != FD_VM_JITSPEC_WAY_FREE && __atomic_load_n( &h->spec_key[ w ], __ATOMIC_RELAXED ) == skey ) {
            way_known = 1;
            if( (st==FD_VM_JITSPEC_WAY_WANT_S1 || st==FD_VM_JITSPEC_WAY_WANT_S0) && !trjitt_can_sample( v ) ) break;
            if( st == FD_VM_JITSPEC_WAY_WANT_S1 ) {
              if( __atomic_compare_exchange_n( &h->spec_state[ w ], &st, FD_VM_JITSPEC_WAY_BUSY_S1, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
                cap_way = w; cap_idx = 1;
              }
            } else if( st == FD_VM_JITSPEC_WAY_WANT_S0 ) {
              int avail = 0;
              for( uint q = 0U; q < FD_VM_JITSPEC_QUEUE_CNT; q++ ) {
                uint qst = __atomic_load_n( &jc->ctl->spec_job[ q ].state, __ATOMIC_RELAXED );
                if( qst == FD_VM_JITSPEC_JOB_FREE || qst == FD_VM_JITSPEC_JOB_FILLING ) { avail = 1; break; }
              }
              if( avail &&
                  __atomic_compare_exchange_n( &h->spec_state[ w ], &st, FD_VM_JITSPEC_WAY_BUSY_S0, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
                cap_way = w; cap_idx = 0;
              }
            }
            break;
          }
          if( first_free == UINT_MAX && st == FD_VM_JITSPEC_WAY_FREE ) first_free = w;
        }
        if( !way_known && first_free != UINT_MAX && trjitt_can_sample( v ) ) {
          int avail = 0;
          for( uint q = 0U; q < FD_VM_JITSPEC_QUEUE_CNT; q++ ) {
            uint qst = __atomic_load_n( &jc->ctl->spec_job[ q ].state, __ATOMIC_RELAXED );
            if( qst == FD_VM_JITSPEC_JOB_FREE || qst == FD_VM_JITSPEC_JOB_FILLING ) { avail = 1; break; }
          }
          uint exp_free_w = FD_VM_JITSPEC_WAY_FREE;
          if( avail &&
              __atomic_compare_exchange_n( &h->spec_state[ first_free ], &exp_free_w, FD_VM_JITSPEC_WAY_BUSY_S0, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
            __atomic_store_n( &h->spec_key[ first_free ], skey, __ATOMIC_RELAXED );
            h->spec_tries[ first_free ] = 0U;
            cap_way   = first_free;
            cap_idx   = 0;
            from_free = 1;
          }
        }

        if( cap_way != UINT_MAX ) {
          uint qslot = UINT_MAX;
          if( cap_idx == 0 ) {
            for( uint q = 0U; q < FD_VM_JITSPEC_QUEUE_CNT; q++ ) {
              uint exp_free = FD_VM_JITSPEC_JOB_FREE;
              if( __atomic_load_n( &jc->ctl->spec_job[ q ].state, __ATOMIC_RELAXED ) == FD_VM_JITSPEC_JOB_FREE &&
                  __atomic_compare_exchange_n( &jc->ctl->spec_job[ q ].state, &exp_free, FD_VM_JITSPEC_JOB_FILLING, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
                qslot = q;
                break;
              }
            }
            /* Pass 2: reclaim an idle WANT_S1 FILLING slot from a one-hit-wonder shape so
               ctl->spec_job[16] can never permanently exhaust. */
            if( qslot == UINT_MAX ) {
              for( uint q = 0U; q < FD_VM_JITSPEC_QUEUE_CNT; q++ ) {
                fd_vm_jitspec_job_t * oj = &jc->ctl->spec_job[ q ];
                if( __atomic_load_n( &oj->state, __ATOMIC_ACQUIRE ) != FD_VM_JITSPEC_JOB_FILLING ) continue;
                uint oidx = oj->entry_idx;
                uint ogen = oj->entry_gen;
                uint oway = oj->way;
                if( oidx >= FD_VM_JITCODE_ENTRY_MAX || oway >= FD_VM_JITSPEC_WAYS ) continue;
                if( oidx == (uint)idx && oway == cap_way ) continue;
                if( __atomic_load_n( &jc->code->entry[ oidx ].gen, __ATOMIC_ACQUIRE ) != ogen ) continue;
                fd_vm_jitcode_heat_t * oh = &jc->ctl->heat[ oidx ];
                uint exp_s1 = FD_VM_JITSPEC_WAY_WANT_S1;
                if( __atomic_load_n( &oh->spec_state[ oway ], __ATOMIC_ACQUIRE ) != FD_VM_JITSPEC_WAY_WANT_S1 ) continue;
                if( __atomic_add_fetch( &oj->_pad, 1U, __ATOMIC_RELAXED ) < 4U ) continue;
                if( __atomic_compare_exchange_n( &oh->spec_state[ oway ], &exp_s1, FD_VM_JITSPEC_WAY_BUSY_S1, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) {
                  if( __atomic_load_n( &jc->code->entry[ oidx ].gen, __ATOMIC_ACQUIRE ) == ogen &&
                      __atomic_load_n( &oj->state, __ATOMIC_ACQUIRE ) == FD_VM_JITSPEC_JOB_FILLING &&
                      oh->spec_qslot[ oway ] == q && oj->entry_idx == oidx && oj->entry_gen == ogen && oj->way == oway ) {
                    oj->entry_idx = UINT_MAX;
                    __atomic_store_n( &oj->_pad, 0U, __ATOMIC_RELEASE );
                    __atomic_store_n( &oh->spec_state[ oway ], FD_VM_JITSPEC_WAY_FREE, __ATOMIC_RELEASE );
                    qslot = q;
                    break;
                  }
                  if( __atomic_load_n( &jc->code->entry[ oidx ].gen, __ATOMIC_ACQUIRE ) == ogen ) {
                    __atomic_store_n( &oh->spec_state[ oway ], FD_VM_JITSPEC_WAY_WANT_S1, __ATOMIC_RELEASE );
                  }
                }
              }
            }
            if( qslot == UINT_MAX ) {
              if( __atomic_load_n( &jc->code->entry[ idx ].gen, __ATOMIC_ACQUIRE ) == e_gen ) {
                __atomic_store_n( &h->spec_state[ cap_way ],
                                  from_free ? FD_VM_JITSPEC_WAY_FREE : FD_VM_JITSPEC_WAY_WANT_S0, __ATOMIC_RELEASE );
              }
              cap_way = UINT_MAX;
            } else {
              h->spec_qslot[ cap_way ] = qslot;
              fd_vm_jitspec_job_t * job = &jc->ctl->spec_job[ qslot ];
              job->entry_idx   = (uint)idx;
              job->entry_gen   = e_gen;
              job->way         = cap_way;
              job->native      = rec_nat;
              job->rec_idx     = (uint)rec_idx;
              job->syscall_set = v->syscall_set;
              job->shape_key   = skey;
              __atomic_store_n( &job->_pad, 0U, __ATOMIC_RELAXED );
            }
          } else {
            qslot = h->spec_qslot[ cap_way ];
            if( qslot >= FD_VM_JITSPEC_QUEUE_CNT || jc->ctl->spec_job[ qslot ].entry_idx != (uint)idx ||
                jc->ctl->spec_job[ qslot ].entry_gen != e_gen || jc->ctl->spec_job[ qslot ].way != cap_way ) {
              if( __atomic_load_n( &jc->code->entry[ idx ].gen, __ATOMIC_ACQUIRE ) == e_gen ) {
                __atomic_store_n( &h->spec_state[ cap_way ], FD_VM_JITSPEC_WAY_DONE, __ATOMIC_RELEASE );
              }
              cap_way = UINT_MAX;
            }
          }

          if( cap_way != UINT_MAX ) {
            fd_vm_jitspec_sample_t * smp = &jc->ctl->spec_job[ qslot ].sample[ cap_idx ];
            if( !trjitt_capture_jitspec_sample( v, smp ) ) {
              __atomic_store_n( &jc->ctl->spec_job[ qslot ].state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
              if( __atomic_load_n( &jc->code->entry[ idx ].gen, __ATOMIC_ACQUIRE ) == e_gen ) {
                __atomic_store_n( &h->spec_state[ cap_way ], FD_VM_JITSPEC_WAY_DONE, __ATOMIC_RELEASE );
              }
            } else {
              /* A program that this one calls may be sampled too */
              uint const outer_nonquiet = tls->saw_nonquiet;
              tls->saw_nonquiet = 0U;
              err = trjitt_exec_native_prog( v, NULL, fn, tls );
              uint const nonquiet = tls->saw_nonquiet;
              tls->saw_nonquiet = nonquiet | outer_nonquiet;
              if( __atomic_load_n( &jc->code->entry[ idx ].gen, __ATOMIC_ACQUIRE ) != e_gen ) {
                /* Entry evicted/recycled mid-call: free job slot without corrupting recycled heat[idx]! */
                __atomic_store_n( &jc->ctl->spec_job[ qslot ].state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
              } else if( err == FD_VM_SUCCESS && v->reg[ 0 ] == 0UL ) {
                /* Only calls that succeed are sampled, also because the library
                   leaves out system calls of a prefix that the host would refuse:
                   it does not know how regions are aligned. */
                smp->quiet = !nonquiet;
                if( cap_idx == 0 ) {
                  __atomic_store_n( &h->spec_state[ cap_way ], FD_VM_JITSPEC_WAY_WANT_S1, __ATOMIC_RELEASE );
                } else {
                  __atomic_store_n( &h->spec_state[ cap_way ], FD_VM_JITSPEC_WAY_QUEUED, __ATOMIC_RELEASE );
                  fd_vm_jitcode_spec_notify( jc, qslot );
                }
              } else {
                uint tries = ++h->spec_tries[ cap_way ];
                if( cap_idx == 0 ) {
                  __atomic_store_n( &jc->ctl->spec_job[ qslot ].state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
                  __atomic_store_n( &h->spec_state[ cap_way ], tries < 8U ? FD_VM_JITSPEC_WAY_WANT_S0 : FD_VM_JITSPEC_WAY_DONE, __ATOMIC_RELEASE );
                } else if( tries >= 8U ) {
                  __atomic_store_n( &jc->ctl->spec_job[ qslot ].state, FD_VM_JITSPEC_JOB_FREE, __ATOMIC_RELEASE );
                  __atomic_store_n( &h->spec_state[ cap_way ], FD_VM_JITSPEC_WAY_DONE, __ATOMIC_RELEASE );
                } else {
                  __atomic_store_n( &h->spec_state[ cap_way ], FD_VM_JITSPEC_WAY_WANT_S1, __ATOMIC_RELEASE );
                }
              }
              fd_vm_jitcode_ran( jc, idx, trjitt_own_cu( v, tls, cu0, outer ) );
              fd_vm_jitcode_leave( jc );
              return err;
            }
          }
        }
      }
    }
  }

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

/* Code lines to fetch before a program is entered.  They hold the
   prologue and, once the program has been laid out by its recorded calls,
   the blocks that most calls run.  Without a layout the blocks are in
   program order, and only the first lines are sure to be of use.  What
   the 16 lines gain has not been timed against none. */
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
  char lib_buf[ PATH_MAX ];
  char const * lib_path = fd_trjitt_default_lib_path( lib_buf, sizeof(lib_buf) );
  char const * mode_env = fd_ed_env_vm_mode();
  if( !lib_path || !*lib_path ) return 0;
  return fd_vm_trjitt_init( lib_path, mode_env,
                            (uint)fd_ed_env_ulong( "EMBERDANCER_JIT_WORKERS", 3UL, 1UL, (ulong)FD_TRJITT_MAX_WORKERS ) );
}

int
fd_vm_trjitt_attach( fd_vm_jitcode_t const * code,
                     fd_vm_jitcode_ctl_t *   ctl ) {
  pthread_once( &g_trjitt_once, trjitt_init_once );
  if( !code || !ctl ) {
    g_trjitt.shared_code = NULL;
    g_trjitt.shared_ctl  = NULL;
    for( fd_vm_trjitt_tls_t * t = __atomic_load_n( &g_trjitt.tls_head, __ATOMIC_ACQUIRE ); t; t = t->rcu_next ) {
      t->jitcode_state = 0;
      memset( t->jitcode, 0, sizeof(t->jitcode) );
    }
    return 0;
  }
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
  int64_t rc = trjitt_base_compiler( prog->resumable, flags )( prog->text, prog->text_sz, prog->entry_pc, (uint32_t)prog->sbpf_version, &cfg,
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
      ctx->fault_len >= 1U && ctx->fault_len <= 16U &&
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
   retries the load once the host clears the flag.  Returns bitmask:
   FD_TRJITT_LAZY_READ_LDX (1U) when direct LDX loads support it across
   Quick/Full (v0 and v3), ORed with FD_TRJITT_LAZY_READ_ANSWER_MEM (2U)
   when in-image FD_TRJITT_ANSWER_MEM memory routines also support it. */
static uint
trjitt_probe_lazy_read( fd_vm_jitcode_compiler_t const * compiler ) {
  if( !fd_ed_env_bool( "EMBERDANCER_LAZY_READ", 1 ) ) return 0U;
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
  uint res = ok ? FD_TRJITT_LAZY_READ_LDX : 0U;
  if( ok ) {
    int mem_ok = 1;
    for( uint variant = 0U; mem_ok && variant < 4U; variant++ ) {
      uint const tier = (variant & 1U) ? FD_VM_JITCODE_TIER_FULL : FD_VM_JITCODE_TIER_QUICK;
      int  const v3   = !!(variant & 2U);
      ulong const text[ 7 ] = {
        INS( FD_SBPF_OP_MOV64_REG, 2, 1,   0, 0 ),
        INS( FD_SBPF_OP_MOV64_REG, 1, 10,  0, 0 ),
        INS( FD_SBPF_OP_ADD64_IMM, 1, 0,   0, -16 ),
        INS( FD_SBPF_OP_MOV64_IMM, 3, 0,   0, 8 ),
        INS( FD_SBPF_OP_CALL_IMM,  0, 0,   0, (int)FD_SYSCALL_HASH_MEMCPY ),
        INS( FD_SBPF_OP_LDXDW,     0, 10, -16, 0 ),
        INS( FD_SBPF_OP_EXIT,      0, 0,   0, 0 ),
      };
      fd_vm_jitcode_prog_t p = {
        .text         = (uchar const *)text,
        .text_sz      = sizeof(text),
        .sbpf_version = v3 ? 3UL : 0UL,
        .syscall_set  = FD_SBPF_SYSCALL_BASE,
      };
      uchar const *       code;
      ulong               code_sz;
      TrjittHostProgram * h = trjitt_compiler_compile( compiler->ctx, &p, tier, &code, &code_sz );
      if( FD_UNLIKELY( !h ) ) { mem_ok = 0; break; }
      memset( stack, 0, FD_VM_STACK_FRAME_SZ );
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
      ctx.halt_pc            = FD_TRJITT_ANSWER_MEM;
      ctx.syscall_trampoline = trjitt_probe_lazy_read_callback;
      ctx.ext_regions_ptr    = g_probe_lazy_reg;
      ctx.ext_regions_count  = 1UL;
      int64_t rc = g_trjitt.fn_exec( h, &ctx );
      mem_ok = ( rc == TRJITT_HOST_EXIT_OK && ctx.regs[ 0 ] == 0x1122334455667788ULL && g_probe_callbacks == 1U );
      g_trjitt.fn_free( h );
    }
    if( mem_ok ) res |= FD_TRJITT_LAZY_READ_ANSWER_MEM;
  }
  if( stack ) trjitt_munmap_la48( stack, FD_VM_STACK_MAX );
  return res;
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
  uchar buf[ 8192 ];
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
  out->compile    = trjitt_compiler_compile;
  out->free       = trjitt_compiler_free;
  out->specialize = trjitt_has_online_spec_lib() ? trjitt_compiler_specialize : NULL;
  out->free_spec  = trjitt_has_online_spec_lib() ? trjitt_compiler_free_spec  : NULL;
  out->ctx        = NULL;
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
  out->spec_compiles       = __atomic_load_n( &g_trjitt.stat_spec_compiles, __ATOMIC_RELAXED ) +
                             (g_trjitt.shared_code ? __atomic_load_n( &g_trjitt.shared_code->stats.spec_compiles, __ATOMIC_RELAXED ) : 0UL);
  out->spec_fast_hits      = TRJITT_STAT_SUM( stat_spec_fast_hits );
  out->spec_kind_hits      = TRJITT_STAT_SUM( stat_spec_kind_hits );
  out->spec_kind_handovers = TRJITT_STAT_SUM( stat_spec_kind_handovers );
  out->spec_kind_forward   = TRJITT_STAT_SUM( stat_spec_kind_forward );
  out->spec_fast_direct    = TRJITT_STAT_SUM( stat_spec_fast_direct );
  out->spec_guard_misses   = TRJITT_STAT_SUM( stat_spec_guard_misses );
  out->spec_verified       = TRJITT_STAT_SUM( stat_spec_verified );
}

void
fd_vm_trjitt_reset_stats( void ) {
  __atomic_store_n( &g_trjitt.stat_total_calls,         0UL, __ATOMIC_RELAXED );
  __atomic_store_n( &g_trjitt.stat_tier0_interp_calls,  0UL, __ATOMIC_RELAXED );
  __atomic_store_n( &g_trjitt.stat_native_calls,        0UL, __ATOMIC_RELAXED );
  __atomic_store_n( &g_trjitt.stat_lazy_calls,          0UL, __ATOMIC_RELAXED );
  __atomic_store_n( &g_trjitt.stat_max_exec_stall_ns,   0UL, __ATOMIC_RELAXED );
  __atomic_store_n( &g_trjitt.stat_spec_fast_hits,      0UL, __ATOMIC_RELAXED );
  __atomic_store_n( &g_trjitt.stat_spec_kind_hits,      0UL, __ATOMIC_RELAXED );
  __atomic_store_n( &g_trjitt.stat_spec_kind_handovers, 0UL, __ATOMIC_RELAXED );
  __atomic_store_n( &g_trjitt.stat_spec_kind_forward, 0UL, __ATOMIC_RELAXED );
  __atomic_store_n( &g_trjitt.stat_spec_fast_direct, 0UL, __ATOMIC_RELAXED );
  __atomic_store_n( &g_trjitt.stat_spec_guard_misses,   0UL, __ATOMIC_RELAXED );
  __atomic_store_n( &g_trjitt.stat_spec_verified,       0UL, __ATOMIC_RELAXED );
  /* Racy against a thread that is executing right now, like every other
     reset of a live counter: call it between runs. */
  for( fd_vm_trjitt_tls_t * t = __atomic_load_n( &g_trjitt.tls_head, __ATOMIC_ACQUIRE ); t; t = t->rcu_next ) {
    __atomic_store_n( &t->stat_total_calls,         0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_tier0_interp_calls,  0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_native_calls,        0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_lazy_calls,          0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_scratch_clean_ticks, 0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_digest_ticks,        0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_spec_fast_hits,      0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_spec_kind_hits,      0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_spec_kind_handovers, 0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_spec_kind_forward, 0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_spec_fast_direct, 0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_spec_guard_misses,   0UL, __ATOMIC_RELAXED );
    __atomic_store_n( &t->stat_spec_verified,       0UL, __ATOMIC_RELAXED );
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

int
fd_vm_trjitt_wait_idle( ulong timeout_ms ) {
  if( trjitt_mode() != FD_VM_TRJITT_MODE_TIERED || g_trjitt.num_workers == 0U ) return 1;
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
  int idle = !g_trjitt.q_cnt && !g_trjitt.in_flight;
  pthread_mutex_unlock( &g_trjitt.q_lock );
  return idle;
}

#include "fd_vm_call.c"
