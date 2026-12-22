#define _GNU_SOURCE
#include "fd_vm_gpu.h"
#include "fd_vm_private.h"
#include "syscall/fd_vm_syscall.h"
#include "../runtime/fd_runtime.h"
#include "../runtime/fd_executor.h"
#include "../runtime/fd_system_ids.h"
#include "../runtime/sysvar/fd_sysvar_cache.h"
#include "../progcache/fd_progcache_rec.h"
#include "../progcache/fd_progcache_user.h"
#include "../../ballet/murmur3/fd_murmur3.h"
#include "../../ballet/gpu/fd_vk_dyn.h"
#include "../../ballet/gpu/fd_vm_gpu_abi.h"

#include <inttypes.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/mman.h>
#include <time.h>
#ifdef __linux__
#include <ucontext.h>
#endif

/* Thread-local hook checked by fd_vm_exec_cached / fd_vm_exec_notrace:
   NULL on normal CPU threads (0 ns overhead), non-NULL inside a GPU wave
   coroutine fiber so sBPF invocations (including nested SIMD-0268 CPIs!)
   multiplex together into batched GPU Wave32 dispatches. */
FD_TL int (*fd_vm_gpu_tls_exec_hook)( fd_vm_t * vm, struct fd_progcache_rec const * rec ) = NULL;

/* Thread-local post-pre_execute_check hook used by wave fibers to detach
   acquired accounts from accdb staging lines before suspending across
   other fibers in the wave. */
FD_TL void (*fd_vm_gpu_tls_detach_hook)( fd_runtime_t * rt, fd_bank_t * bank, fd_txn_out_t * txn_out ) = NULL;

#if FD_HAS_VULKAN_HEADERS

#include "../../ballet/gpu/fd_gpu_shaders_glsl.h"

/* -----------------------------------------------------------------------
   Persistent Buffer & Program Cache Constants
   ----------------------------------------------------------------------- */

#define VM_GPU_PROG_ARENA_INSNS   (16777216UL)             /* 16M decoded insns (256 MiB) */
#define VM_GPU_RODATA_ARENA_BYTES (256UL << 20)            /* 256 MiB rodata              */
#define VM_GPU_INPUT_ARENA_BYTES  (256UL << 20)            /* 256 MiB input/account BAR   */
#define VM_GPU_DIRTY_BMAP_BYTES   (VM_GPU_INPUT_ARENA_BYTES / (64UL * 8UL)) /* 512 KiB  */
#define VM_GPU_SEG_TABLE_SEGS     ((ulong)FD_VM_GPU_MAX_LANES * (ulong)FD_VM_GPU_MAX_SEGS_PER_LANE)
#define VM_GPU_SCRATCH_WORDS      ((ulong)FD_VM_GPU_MAX_LANES * (ulong)FD_VM_GPU_SCRATCH_LANE_WORDS)
#define VM_GPU_LANE_TABLE_WORDS   ((ulong)FD_VM_GPU_SYSVAR_AREA_WORDS + (ulong)FD_VM_GPU_MAX_LANES * (ulong)FD_VM_GPU_LANE_WORDS)

#define VM_GPU_PROGCACHE_CAP      (2048UL)
#define VM_GPU_WAVE_MAX_FIBERS    (64U)
#define VM_GPU_FIBER_STACK_SZ     (8UL << 20) /* 8 MiB virtual MAP_NORESERVE for 9-deep CPI */

typedef struct {
  VkBuffer       handle;
  VkDeviceMemory memory;
  VkDeviceSize   size;
  void *         map;
} vm_vk_buf_t;

typedef struct {
  int                 used;
  int                 invalidated;
  uchar               prog_pubkey[32];
  ulong               deploy_slot;
  ulong               bytecode_hash;
  uint                sbpf_version;
  uint                syscall_set;
  uint                entry_pc;
  uint                text_cnt;
  uint                text_off;
  uint                rodata_sz;
  uint                insn_base;
  uint                ro_woff;

  /* Owned copy of raw text & calldests bitmap for background Tier-1 ACO emitter */
  ulong *             raw_text;
  uchar *             calldest_bits; /* [ (text_cnt + 7) / 8 ] */

  ulong               call_cnt;
  ulong               cum_cu;
  int                 tier1_state;   /* 0 = cold, 1 = queued/compiling, 2 = ready, -1 = skip */
  VkPipeline          tier1_pipe;    /* Atomically published Mesa RADV ACO pipeline */
} vm_gpu_prog_entry_t;

typedef struct {
  char * buf;
  size_t len;
  size_t cap;
  int    oom;
} glsl_sb_t;

typedef struct {
  pthread_once_t      once;
  int                 avail;
  fd_vk_api_t         vk;
  pthread_mutex_t     exec_mu;

  VkInstance                 instance;
  VkPhysicalDevice           phys_dev;
  VkPhysicalDeviceProperties props;
  VkDevice                   device;
  VkQueue                    queue;
  VkCommandPool              cmd_pool;
  VkCommandBuffer            cmd;
  VkQueryPool                query_pool;
  VkPipelineCache            pipe_cache;
  fd_vk_caps_t               caps;
  ulong                      ts_mask;
  int                        use_bar;

  VkDescriptorSetLayout      set_layout;
  VkPipelineLayout           pipe_layout;
  VkDescriptorPool           desc_pool;
  VkDescriptorSet            desc_set;
  VkPipeline                 tier0_pipe;

  vm_vk_buf_t                prog_dev;
  vm_vk_buf_t                rodata_dev;
  vm_vk_buf_t                input_dev;
  vm_vk_buf_t                dirty_dev;
  vm_vk_buf_t                dirty_rb;
  vm_vk_buf_t                seg_dev;
  vm_vk_buf_t                seg_rb;
  vm_vk_buf_t                scratch_dev;
  vm_vk_buf_t                scratch_stg; /* 16 MiB HOST_CACHED staging for yield stack/heap sync */
  vm_vk_buf_t                lane_dev;
  vm_vk_buf_t                lane_rb;

  /* Program Arena bump cursors & cache */
  pthread_mutex_t            prog_mu;
  pthread_cond_t             prog_cv;
  pthread_cond_t             prog_idle_cv;
  uint                       prog_insn_used;
  uint                       prog_ro_wused;
  vm_gpu_prog_entry_t        progs[ VM_GPU_PROGCACHE_CAP ];
  ulong                      tier1_min_calls;
  int                        tier1_enabled;
  int                        tier1_worker_started;
  int                        tier1_busy;
  uint                       tier1_queued_cnt;
  pthread_t                  tier1_thread;

  /* Cached sysvar slot stamp */
  ulong                      cached_sysvar_slot;
  ulong                      cached_sysvar_bank_seq;

  fd_vm_gpu_stats_t          stats;
} fd_vm_gpu_ctx_t;

static fd_vm_gpu_ctx_t g_vm_gpu = {
  .once         = PTHREAD_ONCE_INIT,
  .exec_mu      = PTHREAD_MUTEX_INITIALIZER,
  .prog_mu      = PTHREAD_MUTEX_INITIALIZER,
  .prog_cv      = PTHREAD_COND_INITIALIZER,
  .prog_idle_cv = PTHREAD_COND_INITIALIZER,
  .cached_sysvar_slot     = ULONG_MAX,
  .cached_sysvar_bank_seq = ULONG_MAX,
};

static inline ulong
vm_gpu_now_ns( void ) {
  struct timespec ts;
  clock_gettime( CLOCK_MONOTONIC, &ts );
  return (ulong)ts.tv_sec * 1000000000UL + (ulong)ts.tv_nsec;
}

static inline ulong
vm_fnv1a64( void const * data, ulong len, ulong seed ) {
  uchar const * p = (uchar const *)data;
  ulong h = seed ? seed : 14695981039346656037UL;
  ulong i = 0UL;
  while( i + 8UL <= len ) {
    ulong w;
    memcpy( &w, p + i, 8UL );
    h ^= w;
    h *= 1099511628211UL;
    i += 8UL;
  }
  for( ; i < len; i++ ) {
    h ^= (ulong)p[i];
    h *= 1099511628211UL;
  }
  return h ? h : 1UL;
}

/* -----------------------------------------------------------------------
   String Builder for Tier-1 Mesa RADV ACO GLSL 460 Emitter
   ----------------------------------------------------------------------- */

static void
sb_appendf( glsl_sb_t * sb, char const * fmt, ... ) __attribute__((format(printf, 2, 3)));

static void
sb_append_raw( glsl_sb_t * sb, char const * s, size_t n ) {
  if( sb->oom || !n ) return;
  if( sb->len + n + 1UL > sb->cap ) {
    size_t ncap = sb->cap ? sb->cap * 2UL : 262144UL;
    while( ncap < sb->len + n + 1UL ) ncap *= 2UL;
    char * nb = (char *)realloc( sb->buf, ncap );
    if( !nb ) { sb->oom = 1; return; }
    sb->buf = nb;
    sb->cap = ncap;
  }
  memcpy( sb->buf + sb->len, s, n );
  sb->len += n;
  sb->buf[sb->len] = '\0';
}

static void
sb_appendf( glsl_sb_t * sb, char const * fmt, ... ) {
  if( sb->oom ) return;
  char stack_tmp[512];
  va_list ap;
  va_start( ap, fmt );
  int n = vsnprintf( stack_tmp, sizeof(stack_tmp), fmt, ap );
  va_end( ap );
  if( n <= 0 ) return;
  if( (size_t)n < sizeof(stack_tmp) ) {
    sb_append_raw( sb, stack_tmp, (size_t)n );
    return;
  }
  char * dyn = (char *)malloc( (size_t)n + 1UL );
  if( !dyn ) { sb->oom = 1; return; }
  va_start( ap, fmt );
  vsnprintf( dyn, (size_t)n + 1UL, fmt, ap );
  va_end( ap );
  sb_append_raw( sb, dyn, (size_t)n );
  free( dyn );
}

/* -----------------------------------------------------------------------
   Exact sBPF v0..v3 -> Canonical fd_vm_gpu_insn_t Pre-Decoder
   ----------------------------------------------------------------------- */

static uint
classify_gpu_syscall( uint imm ) {
  switch( imm ) {
    case 0xa22b9c85U: return FD_GPU_SYS_CPI_C;
    case 0xd7449092U: return FD_GPU_SYS_CPI_RUST;
    case 0x717cc4a3U: return FD_GPU_SYS_MEMCPY;
    case 0x434371f8U: return FD_GPU_SYS_MEMMOVE;
    case 0x3770fb22U: return FD_GPU_SYS_MEMSET;
    case 0x5fdcde31U: return FD_GPU_SYS_MEMCMP;
    case 0x83f00e8fU: return FD_GPU_SYS_ALLOC_FREE;
    case 0xdb0f6d13U: return FD_GPU_SYS_MULTI3;
    case 0x11f49d86U: return FD_GPU_SYS_SHA256;
    case 0xd7793abbU: return FD_GPU_SYS_KECCAK256;
    case 0x9377323cU: return FD_GPU_SYS_CREATE_PDA;
    case 0x48504a38U: return FD_GPU_SYS_TRY_FIND_PDA;
    case 0xd56b5fe9U: return FD_GPU_SYS_GET_CLOCK;
    case 0xbf7188f6U: return FD_GPU_SYS_GET_RENT;
    case 0x23a29a61U: return FD_GPU_SYS_GET_EPOCH_SCHED;
    case 0xfdba2b3bU: return FD_GPU_SYS_GET_EPOCH_REWARDS;
    case 0x188a0031U: return FD_GPU_SYS_GET_LAST_RESTART;
    case 0x13c1b505U: return FD_GPU_SYS_GET_SYSVAR;
    case 0xa226d3ebU: return FD_GPU_SYS_SET_RETURN_DATA;
    case 0x5d2245e4U: return FD_GPU_SYS_GET_RETURN_DATA;
    case 0x85532d94U: return FD_GPU_SYS_GET_STACK_HEIGHT;
    case 0x207559bdU: return FD_GPU_SYS_LOG;
    case 0x5c2a3178U: return FD_GPU_SYS_LOG_64;
    case 0x7ef088caU: return FD_GPU_SYS_LOG_PUBKEY;
    case 0x52ba5096U: return FD_GPU_SYS_LOG_CU;
    case 0x7317b434U: return FD_GPU_SYS_LOG_DATA;
    default:          return FD_GPU_SYS_HOST_RPC;
  }
}

static void
predecode_program_insns( ulong const *       text,
                         uint                text_cnt,
                         uint                entry_pc,
                         uint                sbpf_ver,
                         uint                syscall_set,
                         ulong const *       calldests,
                         fd_vm_gpu_insn_t *  out ) {
  int const is_v2      = (sbpf_ver == FD_SBPF_V2);
  int const has_jmp32  = FD_VM_SBPF_ENABLE_JMP32( sbpf_ver );
  int const has_static = FD_VM_SBPF_STATIC_SYSCALLS( sbpf_ver );

  for( uint pc = 0U; pc < text_cnt; pc++ ) {
    ulong instr = text[pc];
    uint  raw   = (uint)(instr & 0xffUL);
    uint  dst   = (uint)((instr >>  8) & 15UL);
    uint  src   = (uint)((instr >> 12) & 15UL);
    short off   = (short)((instr >> 16) & 0xffffUL);
    uint  imm   = (uint)(instr >> 32);

    uint gop = FD_GPU_OP_SIGILL;
    uint imh = 0U;
    uint tgt = 0U;

    if( dst >= 11U || src >= 11U ) {
      /* Invalid register index faults if executed */
      gop = FD_GPU_OP_SIGILL;
      out[pc] = (fd_vm_gpu_insn_t){ .w0 = gop, .w1 = imm, .w2 = 0U, .w3 = 0U };
      continue;
    }

    long j_tgt_l = (long)pc + 1L + (long)off;
    uint j_tgt   = (j_tgt_l < 0L || (ulong)j_tgt_l >= (ulong)text_cnt) ? text_cnt : (uint)j_tgt_l;

    switch( raw ) {
      case 0x04U: gop = is_v2 ? FD_GPU_OP_ADD32_IMM_SEXT : FD_GPU_OP_ADD32_IMM_DEPR; break;
      case 0x05U: gop = FD_GPU_OP_JA; tgt = j_tgt; break;
      case 0x07U: gop = FD_GPU_OP_ADD64_IMM; break;
      case 0x0cU: gop = is_v2 ? FD_GPU_OP_ADD32_REG_SEXT : FD_GPU_OP_ADD32_REG_DEPR; break;
      case 0x0fU: gop = FD_GPU_OP_ADD64_REG; break;

      case 0x14U: gop = is_v2 ? FD_GPU_OP_SUB32_IMM_SWAP : FD_GPU_OP_SUB32_IMM_DEPR; break;
      case 0x15U: gop = FD_GPU_OP_JEQ64_IMM; tgt = j_tgt; break;
      case 0x16U: if( has_jmp32 ) { gop = FD_GPU_OP_JEQ32_IMM; tgt = j_tgt; } break;
      case 0x17U: gop = is_v2 ? FD_GPU_OP_SUB64_IMM_SWAP : FD_GPU_OP_SUB64_IMM_DEPR; break;
      case 0x18U:
        if( !is_v2 && pc + 1U < text_cnt ) {
          gop = FD_GPU_OP_LDDW;
          imh = (uint)(text[pc + 1U] >> 32);
          out[pc] = (fd_vm_gpu_insn_t){
            .w0 = gop | (dst << 8) | (src << 12) | ((uint)(ushort)off << 16),
            .w1 = imm, .w2 = imh, .w3 = 0U
          };
          pc++;
          out[pc] = (fd_vm_gpu_insn_t){ .w0 = FD_GPU_OP_LDDW_HI, .w1 = 0U, .w2 = 0U, .w3 = 0U };
          continue;
        }
        break;
      case 0x1cU: gop = is_v2 ? FD_GPU_OP_SUB32_REG_ZEXT : FD_GPU_OP_SUB32_REG_DEPR; break;
      case 0x1dU: gop = FD_GPU_OP_JEQ64_REG; tgt = j_tgt; break;
      case 0x1eU: if( has_jmp32 ) { gop = FD_GPU_OP_JEQ32_REG; tgt = j_tgt; } break;
      case 0x1fU: gop = FD_GPU_OP_SUB64_REG; break;

      case 0x24U: if( !is_v2 ) gop = FD_GPU_OP_MUL32_IMM; break;
      case 0x25U: gop = FD_GPU_OP_JGT64_IMM; tgt = j_tgt; break;
      case 0x26U: if( has_jmp32 ) { gop = FD_GPU_OP_JGT32_IMM; tgt = j_tgt; } break;
      case 0x27U: gop = is_v2 ? FD_GPU_OP_STB  : FD_GPU_OP_MUL64_IMM; break;
      case 0x2cU: gop = is_v2 ? FD_GPU_OP_LDXB : FD_GPU_OP_MUL32_REG; break;
      case 0x2dU: gop = FD_GPU_OP_JGT64_REG; tgt = j_tgt; break;
      case 0x2eU: if( has_jmp32 ) { gop = FD_GPU_OP_JGT32_REG; tgt = j_tgt; } break;
      case 0x2fU: gop = is_v2 ? FD_GPU_OP_STXB : FD_GPU_OP_MUL64_REG; break;

      case 0x34U: if( !is_v2 && imm != 0U ) gop = FD_GPU_OP_DIV32_IMM; else if( !is_v2 ) gop = FD_GPU_OP_DIV32_IMM; break;
      case 0x35U: gop = FD_GPU_OP_JGE64_IMM; tgt = j_tgt; break;
      case 0x36U:
        if( has_jmp32 )  { gop = FD_GPU_OP_JGE32_IMM; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_UHMUL64_IMM; }
        break;
      case 0x37U:
        if( is_v2 ) { gop = FD_GPU_OP_STH; }
        else        { gop = FD_GPU_OP_DIV64_IMM; imh = ((int)imm < 0) ? 0xffffffffU : 0U; }
        break;
      case 0x3cU: gop = is_v2 ? FD_GPU_OP_LDXH : FD_GPU_OP_DIV32_REG; break;
      case 0x3dU: gop = FD_GPU_OP_JGE64_REG; tgt = j_tgt; break;
      case 0x3eU:
        if( has_jmp32 )  { gop = FD_GPU_OP_JGE32_REG; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_UHMUL64_REG; }
        break;
      case 0x3fU: gop = is_v2 ? FD_GPU_OP_STXH : FD_GPU_OP_DIV64_REG; break;

      case 0x44U: gop = FD_GPU_OP_OR32_IMM; break;
      case 0x45U: gop = FD_GPU_OP_JSET64_IMM; tgt = j_tgt; break;
      case 0x46U:
        if( has_jmp32 )  { gop = FD_GPU_OP_JSET32_IMM; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_DIV32_IMM; }
        break;
      case 0x47U: gop = FD_GPU_OP_OR64_IMM; break;
      case 0x4cU: gop = FD_GPU_OP_OR32_REG; break;
      case 0x4dU: gop = FD_GPU_OP_JSET64_REG; tgt = j_tgt; break;
      case 0x4eU:
        if( has_jmp32 )  { gop = FD_GPU_OP_JSET32_REG; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_DIV32_REG; }
        break;
      case 0x4fU: gop = FD_GPU_OP_OR64_REG; break;

      case 0x54U: gop = FD_GPU_OP_AND32_IMM; break;
      case 0x55U: gop = FD_GPU_OP_JNE64_IMM; tgt = j_tgt; break;
      case 0x56U:
        if( has_jmp32 )  { gop = FD_GPU_OP_JNE32_IMM; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_DIV64_IMM; imh = 0U; }
        break;
      case 0x57U: gop = FD_GPU_OP_AND64_IMM; break;
      case 0x5cU: gop = FD_GPU_OP_AND32_REG; break;
      case 0x5dU: gop = FD_GPU_OP_JNE64_REG; tgt = j_tgt; break;
      case 0x5eU:
        if( has_jmp32 )  { gop = FD_GPU_OP_JNE32_REG; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_DIV64_REG; }
        break;
      case 0x5fU: gop = FD_GPU_OP_AND64_REG; break;

      case 0x61U: if( !is_v2 ) gop = FD_GPU_OP_LDXW; break;
      case 0x62U: if( !is_v2 ) gop = FD_GPU_OP_STW;  break;
      case 0x63U: if( !is_v2 ) gop = FD_GPU_OP_STXW; break;
      case 0x64U: gop = FD_GPU_OP_LSH32_IMM; break;
      case 0x65U: gop = FD_GPU_OP_JSGT64_IMM; tgt = j_tgt; break;
      case 0x66U:
        if( has_jmp32 )  { gop = FD_GPU_OP_JSGT32_IMM; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_MOD32_IMM; }
        break;
      case 0x67U: gop = FD_GPU_OP_LSH64_IMM; break;
      case 0x69U: if( !is_v2 ) gop = FD_GPU_OP_LDXH; break;
      case 0x6aU: if( !is_v2 ) gop = FD_GPU_OP_STH;  break;
      case 0x6bU: if( !is_v2 ) gop = FD_GPU_OP_STXH; break;
      case 0x6cU: gop = FD_GPU_OP_LSH32_REG; break;
      case 0x6dU: gop = FD_GPU_OP_JSGT64_REG; tgt = j_tgt; break;
      case 0x6eU:
        if( has_jmp32 )  { gop = FD_GPU_OP_JSGT32_REG; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_MOD32_REG; }
        break;
      case 0x6fU: gop = FD_GPU_OP_LSH64_REG; break;

      case 0x71U: if( !is_v2 ) gop = FD_GPU_OP_LDXB; break;
      case 0x72U: if( !is_v2 ) gop = FD_GPU_OP_STB;  break;
      case 0x73U: if( !is_v2 ) gop = FD_GPU_OP_STXB; break;
      case 0x74U: gop = FD_GPU_OP_RSH32_IMM; break;
      case 0x75U: gop = FD_GPU_OP_JSGE64_IMM; tgt = j_tgt; break;
      case 0x76U:
        if( has_jmp32 )  { gop = FD_GPU_OP_JSGE32_IMM; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_MOD64_IMM; imh = 0U; }
        break;
      case 0x77U: gop = FD_GPU_OP_RSH64_IMM; break;
      case 0x79U: if( !is_v2 ) gop = FD_GPU_OP_LDXQ; break;
      case 0x7aU: if( !is_v2 ) gop = FD_GPU_OP_STQ;  break;
      case 0x7bU: if( !is_v2 ) gop = FD_GPU_OP_STXQ; break;
      case 0x7cU: gop = FD_GPU_OP_RSH32_REG; break;
      case 0x7dU: gop = FD_GPU_OP_JSGE64_REG; tgt = j_tgt; break;
      case 0x7eU:
        if( has_jmp32 )  { gop = FD_GPU_OP_JSGE32_REG; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_MOD64_REG; }
        break;
      case 0x7fU: gop = FD_GPU_OP_RSH64_REG; break;

      case 0x84U: if( !is_v2 ) gop = FD_GPU_OP_NEG32; break;
      case 0x85U:
        if( has_static ) {
          if( src == 1U ) {
            long rel_l = (long)pc + 1L + (long)(int)imm;
            if( rel_l >= 0L && (ulong)rel_l < (ulong)text_cnt ) {
              gop = FD_GPU_OP_CALL_LOCAL;
              tgt = (uint)rel_l;
            } else {
              gop = FD_GPU_OP_SIGILL_BR;
            }
          } else if( src == 0U ) {
            fd_vm_syscall_t const * sc = fd_vm_syscall_query( imm, syscall_set );
            if( sc ) {
              gop = FD_GPU_OP_CALL_SYSCALL;
              tgt = classify_gpu_syscall( imm );
            } else {
              gop = FD_GPU_OP_SIGILL_BR;
            }
          } else {
            gop = FD_GPU_OP_SIGILL_BR;
          }
        } else {
          fd_vm_syscall_t const * sc = fd_vm_syscall_query( imm, syscall_set );
          if( sc ) {
            gop = FD_GPU_OP_CALL_SYSCALL;
            tgt = classify_gpu_syscall( imm );
          } else if( imm == 0x71e3cf81U ) {
            gop = FD_GPU_OP_CALL_LOCAL;
            tgt = entry_pc;
          } else {
            ulong cpc = (ulong)fd_pchash_inverse( imm );
            if( cpc < (ulong)text_cnt && calldests && fd_sbpf_calldests_test( calldests, cpc ) ) {
              gop = FD_GPU_OP_CALL_LOCAL;
              tgt = (uint)cpc;
            } else {
              gop = FD_GPU_OP_SIGILL_BR;
            }
          }
        }
        break;
      case 0x86U: if( is_v2 ) gop = FD_GPU_OP_LMUL32_IMM; break;
      case 0x87U: gop = is_v2 ? FD_GPU_OP_STW : FD_GPU_OP_NEG64; break;
      case 0x8cU: if( is_v2 ) gop = FD_GPU_OP_LDXW; break;
      case 0x8dU:
        gop = FD_VM_SBPF_CALLX_USES_SRC_REG( sbpf_ver ) ? FD_GPU_OP_CALLX_SRC
            : FD_VM_SBPF_CALLX_USES_DST_REG( sbpf_ver ) ? FD_GPU_OP_CALLX_DST
            : FD_GPU_OP_CALLX_IMM;
        break;
      case 0x8eU: if( is_v2 ) gop = FD_GPU_OP_LMUL32_REG; break;
      case 0x8fU: if( is_v2 ) gop = FD_GPU_OP_STXW; break;

      case 0x94U: if( !is_v2 ) gop = FD_GPU_OP_MOD32_IMM; break;
      case 0x95U: gop = FD_GPU_OP_EXIT; break;
      case 0x96U: if( is_v2 ) gop = FD_GPU_OP_MUL64_IMM; break;
      case 0x97U:
        if( is_v2 ) { gop = FD_GPU_OP_STQ; }
        else        { gop = FD_GPU_OP_MOD64_IMM; imh = ((int)imm < 0) ? 0xffffffffU : 0U; }
        break;
      case 0x9cU: gop = is_v2 ? FD_GPU_OP_LDXQ : FD_GPU_OP_MOD32_REG; break;
      case 0x9eU: if( is_v2 ) gop = FD_GPU_OP_MUL64_REG; break;
      case 0x9fU: gop = is_v2 ? FD_GPU_OP_STXQ : FD_GPU_OP_MOD64_REG; break;

      case 0xa4U: gop = FD_GPU_OP_XOR32_IMM; break;
      case 0xa5U: gop = FD_GPU_OP_JLT64_IMM; tgt = j_tgt; break;
      case 0xa6U: if( has_jmp32 ) { gop = FD_GPU_OP_JLT32_IMM; tgt = j_tgt; } break;
      case 0xa7U: gop = FD_GPU_OP_XOR64_IMM; break;
      case 0xacU: gop = FD_GPU_OP_XOR32_REG; break;
      case 0xadU: gop = FD_GPU_OP_JLT64_REG; tgt = j_tgt; break;
      case 0xaeU: if( has_jmp32 ) { gop = FD_GPU_OP_JLT32_REG; tgt = j_tgt; } break;
      case 0xafU: gop = FD_GPU_OP_XOR64_REG; break;

      case 0xb4U: gop = FD_GPU_OP_MOV32_IMM; break;
      case 0xb5U: gop = FD_GPU_OP_JLE64_IMM; tgt = j_tgt; break;
      case 0xb6U:
        if( has_jmp32 )  { gop = FD_GPU_OP_JLE32_IMM; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_SHMUL64_IMM; }
        break;
      case 0xb7U: gop = FD_GPU_OP_MOV64_IMM; break;
      case 0xbcU: gop = is_v2 ? FD_GPU_OP_MOV32_REG_SEXT : FD_GPU_OP_MOV32_REG_ZEXT; break;
      case 0xbdU: gop = FD_GPU_OP_JLE64_REG; tgt = j_tgt; break;
      case 0xbeU:
        if( has_jmp32 )  { gop = FD_GPU_OP_JLE32_REG; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_SHMUL64_REG; }
        break;
      case 0xbfU: gop = FD_GPU_OP_MOV64_REG; break;

      case 0xc4U: gop = FD_GPU_OP_ARSH32_IMM; break;
      case 0xc5U: gop = FD_GPU_OP_JSLT64_IMM; tgt = j_tgt; break;
      case 0xc6U:
        if( has_jmp32 )  { gop = FD_GPU_OP_JSLT32_IMM; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_SDIV32_IMM; }
        break;
      case 0xc7U: gop = FD_GPU_OP_ARSH64_IMM; break;
      case 0xccU: gop = FD_GPU_OP_ARSH32_REG; break;
      case 0xcdU: gop = FD_GPU_OP_JSLT64_REG; tgt = j_tgt; break;
      case 0xceU:
        if( has_jmp32 )  { gop = FD_GPU_OP_JSLT32_REG; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_SDIV32_REG; }
        break;
      case 0xcfU: gop = FD_GPU_OP_ARSH64_REG; break;

      case 0xd4U: if( !is_v2 ) gop = FD_GPU_OP_END_LE; break;
      case 0xd5U: gop = FD_GPU_OP_JSLE64_IMM; tgt = j_tgt; break;
      case 0xd6U:
        if( has_jmp32 )  { gop = FD_GPU_OP_JSLE32_IMM; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_SDIV64_IMM; }
        break;
      case 0xdcU: gop = FD_GPU_OP_END_BE; break;
      case 0xddU: gop = FD_GPU_OP_JSLE64_REG; tgt = j_tgt; break;
      case 0xdeU:
        if( has_jmp32 )  { gop = FD_GPU_OP_JSLE32_REG; tgt = j_tgt; }
        else if( is_v2 ) { gop = FD_GPU_OP_SDIV64_REG; }
        break;

      case 0xe6U: if( is_v2 ) gop = FD_GPU_OP_SREM32_IMM; break;
      case 0xeeU: if( is_v2 ) gop = FD_GPU_OP_SREM32_REG; break;
      case 0xf6U: if( is_v2 ) gop = FD_GPU_OP_SREM64_IMM; break;
      case 0xf7U: if( is_v2 ) gop = FD_GPU_OP_HOR64;      break;
      case 0xfeU: if( is_v2 ) gop = FD_GPU_OP_SREM64_REG; break;
      default: break;
    }

    out[pc] = (fd_vm_gpu_insn_t){
      .w0 = gop | (dst << 8) | (src << 12) | ((uint)(ushort)off << 16),
      .w1 = imm,
      .w2 = imh,
      .w3 = tgt
    };
  }
}

/* -----------------------------------------------------------------------
   GPU Tier 1: Async Background sBPF -> GLSL 460 -> SPIR-V -> Mesa RADV ACO
   Hot-Contract Native VGPR Pipeline Emitter
   ----------------------------------------------------------------------- */

/* -----------------------------------------------------------------------
   Tier-1 per-program shader emitter

   GLSL has no out-of-line calls once Mesa lowers SPIR-V to NIR: every call
   site of a helper is a full copy of it in the compiled kernel.  The
   emitter therefore keeps exactly one site of each heavy helper per
   shader: specialised blocks only contain straight-line register code,
   and anything that needs address translation, a syscall, a call frame or
   an uncommon opcode ends its block and is finished by the shared
   exec_mem_uop() / exec_tier0_insn() sites after the block dispatch tree.
   ----------------------------------------------------------------------- */

#define T1_INLINE (0) /* straight-line statement over reg[]                      */
#define T1_MEM    (1) /* load/store queued for exec_mem_uop(); ends its block    */
#define T1_BRANCH (2) /* ja / conditional jump; ends its block                   */
#define T1_STEP   (3) /* run by exec_tier0_insn(); never part of a block         */

#define T1_MAX_BLOCK_INSNS (48U)
#define T1_MAX_HOT_INSNS   (2048U)
#define T1_MAX_HOT_BLOCKS  (1024U)

typedef struct {
  fd_vm_gpu_insn_t const * insns;
  uint                     text_cnt;
  int                      fixed_frame;
  uchar *                  leader;
} t1_ctx_t;

typedef struct {
  uint pcs[ T1_MAX_BLOCK_INSNS ];
  uint n;       /* instructions executed (and charged) by the block           */
  int  term;    /* 0 = falls through to next_pc, else T1_MEM/T1_BRANCH/T1_STEP */
  uint next_pc; /* fallthrough pc, or the pc of the T1_STEP instruction        */
} t1_block_t;

/* r10-relative aligned 4/8-byte stack access inside the current fixed-size
   frame: always in bounds, so it is emitted as a direct scratch access. */
static int
t1_is_stack_fast( fd_vm_gpu_insn_t in, int fixed_frame ) {
  uint op  = in.w0 & 0xffU;
  uint dst = (in.w0 >>  8) & 15U;
  uint src = (in.w0 >> 12) & 15U;
  int  off = (int)in.w0 >> 16;
  if( !fixed_frame ) return 0;
  uint sz, base;
  switch( op ) {
    case FD_GPU_OP_LDXW: sz = 4U; base = src; break;
    case FD_GPU_OP_LDXQ: sz = 8U; base = src; break;
    case FD_GPU_OP_STXW: sz = 4U; base = dst; break;
    case FD_GPU_OP_STXQ: sz = 8U; base = dst; break;
    default: return 0;
  }
  return base == 10U && off >= -4096 && off <= -(int)sz && ((off & 3) == 0);
}

static int
t1_class( fd_vm_gpu_insn_t in, int fixed_frame ) {
  uint op = in.w0 & 0xffU;
  if( op >= FD_GPU_OP_LDXB && op <= FD_GPU_OP_STXQ ) {
    return t1_is_stack_fast( in, fixed_frame ) ? T1_INLINE : T1_MEM;
  }
  if( op >= FD_GPU_OP_JA && op <= FD_GPU_OP_JSLE32_REG ) return T1_BRANCH;
  switch( op ) {
    case FD_GPU_OP_ADD32_IMM_DEPR: case FD_GPU_OP_ADD32_IMM_SEXT:
    case FD_GPU_OP_ADD32_REG_DEPR: case FD_GPU_OP_ADD32_REG_SEXT:
    case FD_GPU_OP_SUB32_IMM_DEPR: case FD_GPU_OP_SUB32_IMM_SWAP:
    case FD_GPU_OP_SUB32_REG_DEPR: case FD_GPU_OP_SUB32_REG_ZEXT:
    case FD_GPU_OP_MUL32_IMM:      case FD_GPU_OP_MUL32_REG:
    case FD_GPU_OP_OR32_IMM:       case FD_GPU_OP_OR32_REG:
    case FD_GPU_OP_AND32_IMM:      case FD_GPU_OP_AND32_REG:
    case FD_GPU_OP_LSH32_IMM:      case FD_GPU_OP_LSH32_REG:
    case FD_GPU_OP_RSH32_IMM:      case FD_GPU_OP_RSH32_REG:
    case FD_GPU_OP_NEG32:
    case FD_GPU_OP_XOR32_IMM:      case FD_GPU_OP_XOR32_REG:
    case FD_GPU_OP_MOV32_IMM:      case FD_GPU_OP_MOV32_REG_ZEXT:
    case FD_GPU_OP_MOV32_REG_SEXT:
    case FD_GPU_OP_ARSH32_IMM:     case FD_GPU_OP_ARSH32_REG:
    case FD_GPU_OP_ADD64_IMM:      case FD_GPU_OP_ADD64_REG:
    case FD_GPU_OP_SUB64_IMM_DEPR: case FD_GPU_OP_SUB64_IMM_SWAP:
    case FD_GPU_OP_SUB64_REG:
    case FD_GPU_OP_MUL64_IMM:      case FD_GPU_OP_MUL64_REG:
    case FD_GPU_OP_OR64_IMM:       case FD_GPU_OP_OR64_REG:
    case FD_GPU_OP_AND64_IMM:      case FD_GPU_OP_AND64_REG:
    case FD_GPU_OP_LSH64_IMM:      case FD_GPU_OP_LSH64_REG:
    case FD_GPU_OP_RSH64_IMM:      case FD_GPU_OP_RSH64_REG:
    case FD_GPU_OP_NEG64:
    case FD_GPU_OP_XOR64_IMM:      case FD_GPU_OP_XOR64_REG:
    case FD_GPU_OP_MOV64_IMM:      case FD_GPU_OP_MOV64_REG:
    case FD_GPU_OP_ARSH64_IMM:     case FD_GPU_OP_ARSH64_REG:
    case FD_GPU_OP_LDDW:           case FD_GPU_OP_HOR64:
    case FD_GPU_OP_LMUL32_IMM:     case FD_GPU_OP_LMUL32_REG:
      return T1_INLINE;
    default:
      return T1_STEP;
  }
}

/* Collects the block starting at bstart: straight-line instructions up to
   the next leader, the per-block cap, a terminal load/store or branch
   (included), or an instruction the generic site must run (excluded). */
static void
t1_walk_block( t1_ctx_t const * c, uint bstart, t1_block_t * b ) {
  b->n    = 0U;
  b->term = 0;
  uint cur = bstart;
  while( cur < c->text_cnt && b->n < T1_MAX_BLOCK_INSNS ) {
    if( cur > bstart && c->leader[cur] ) break;
    int cls = t1_class( c->insns[cur], c->fixed_frame );
    if( cls == T1_STEP ) { b->term = T1_STEP; break; }
    b->pcs[ b->n++ ] = cur;
    if( cls != T1_INLINE ) { b->term = cls; cur++; break; }
    cur += ((c->insns[cur].w0 & 0xffU) == FD_GPU_OP_LDDW) ? 2U : 1U;
  }
  b->next_pc = cur;
}

static void
t1_emit_inline( glsl_sb_t * sb, fd_vm_gpu_insn_t in ) {
  uint op  = in.w0 & 0xffU;
  uint dst = (in.w0 >>  8) & 15U;
  uint src = (in.w0 >> 12) & 15U;
  int  off = (int)in.w0 >> 16;
  uint imm = in.w1;
  uint imh = in.w2;
  uint64_t simm = (uint64_t)(int64_t)(int)imm;
# define S( ... ) sb_appendf( sb, "                " __VA_ARGS__ )
  switch( op ) {
    case FD_GPU_OP_ADD32_IMM_DEPR: S( "reg[%u] = uint64_t(int64_t(int(uint(reg[%u]) + 0x%xu)));\n", dst, dst, imm ); break;
    case FD_GPU_OP_ADD32_IMM_SEXT: S( "reg[%u] = uint64_t(uint(reg[%u]) + 0x%xu);\n", dst, dst, imm ); break;
    case FD_GPU_OP_ADD32_REG_DEPR: S( "reg[%u] = uint64_t(int64_t(int(uint(reg[%u]) + uint(reg[%u]))));\n", dst, dst, src ); break;
    case FD_GPU_OP_ADD32_REG_SEXT: S( "reg[%u] = uint64_t(uint(reg[%u]) + uint(reg[%u]));\n", dst, dst, src ); break;
    case FD_GPU_OP_SUB32_IMM_DEPR: S( "reg[%u] = uint64_t(int64_t(int(uint(reg[%u]) - 0x%xu)));\n", dst, dst, imm ); break;
    case FD_GPU_OP_SUB32_IMM_SWAP: S( "reg[%u] = uint64_t(0x%xu - uint(reg[%u]));\n", dst, imm, dst ); break;
    case FD_GPU_OP_SUB32_REG_DEPR: S( "reg[%u] = uint64_t(int64_t(int(uint(reg[%u]) - uint(reg[%u]))));\n", dst, dst, src ); break;
    case FD_GPU_OP_SUB32_REG_ZEXT: S( "reg[%u] = uint64_t(uint(reg[%u]) - uint(reg[%u]));\n", dst, dst, src ); break;
    case FD_GPU_OP_MUL32_IMM:      S( "reg[%u] = uint64_t(int64_t(int(uint(reg[%u]) * 0x%xu)));\n", dst, dst, imm ); break;
    case FD_GPU_OP_MUL32_REG:      S( "reg[%u] = uint64_t(int64_t(int(uint(reg[%u]) * uint(reg[%u]))));\n", dst, dst, src ); break;
    case FD_GPU_OP_OR32_IMM:       S( "reg[%u] = uint64_t(uint(reg[%u]) | 0x%xu);\n", dst, dst, imm ); break;
    case FD_GPU_OP_OR32_REG:       S( "reg[%u] = uint64_t(uint(reg[%u]) | uint(reg[%u]));\n", dst, dst, src ); break;
    case FD_GPU_OP_AND32_IMM:      S( "reg[%u] = uint64_t(uint(reg[%u]) & 0x%xu);\n", dst, dst, imm ); break;
    case FD_GPU_OP_AND32_REG:      S( "reg[%u] = uint64_t(uint(reg[%u]) & uint(reg[%u]));\n", dst, dst, src ); break;
    case FD_GPU_OP_LSH32_IMM:      S( "reg[%u] = uint64_t(uint(reg[%u]) << %uu);\n", dst, dst, imm & 31U ); break;
    case FD_GPU_OP_LSH32_REG:      S( "reg[%u] = uint64_t(uint(reg[%u]) << (uint(reg[%u]) & 31u));\n", dst, dst, src ); break;
    case FD_GPU_OP_RSH32_IMM:      S( "reg[%u] = uint64_t(uint(reg[%u]) >> %uu);\n", dst, dst, imm & 31U ); break;
    case FD_GPU_OP_RSH32_REG:      S( "reg[%u] = uint64_t(uint(reg[%u]) >> (uint(reg[%u]) & 31u));\n", dst, dst, src ); break;
    case FD_GPU_OP_NEG32:          S( "reg[%u] = uint64_t(0u - uint(reg[%u]));\n", dst, dst ); break;
    case FD_GPU_OP_XOR32_IMM:      S( "reg[%u] = uint64_t(uint(reg[%u]) ^ 0x%xu);\n", dst, dst, imm ); break;
    case FD_GPU_OP_XOR32_REG:      S( "reg[%u] = uint64_t(uint(reg[%u]) ^ uint(reg[%u]));\n", dst, dst, src ); break;
    case FD_GPU_OP_MOV32_IMM:      S( "reg[%u] = 0x%xul;\n", dst, imm ); break;
    case FD_GPU_OP_MOV32_REG_ZEXT: S( "reg[%u] = uint64_t(uint(reg[%u]));\n", dst, src ); break;
    case FD_GPU_OP_MOV32_REG_SEXT: S( "reg[%u] = uint64_t(int64_t(int(uint(reg[%u]))));\n", dst, src ); break;
    case FD_GPU_OP_ARSH32_IMM:     S( "reg[%u] = uint64_t(uint(int(uint(reg[%u])) >> %uu));\n", dst, dst, imm & 31U ); break;
    case FD_GPU_OP_ARSH32_REG:     S( "reg[%u] = uint64_t(uint(int(uint(reg[%u])) >> (uint(reg[%u]) & 31u)));\n", dst, dst, src ); break;
    case FD_GPU_OP_ADD64_IMM:      S( "reg[%u] += 0x%016" PRIx64 "ul;\n", dst, simm ); break;
    case FD_GPU_OP_ADD64_REG:      S( "reg[%u] += reg[%u];\n", dst, src ); break;
    case FD_GPU_OP_SUB64_IMM_DEPR: S( "reg[%u] -= 0x%016" PRIx64 "ul;\n", dst, simm ); break;
    case FD_GPU_OP_SUB64_IMM_SWAP: S( "reg[%u] = 0x%016" PRIx64 "ul - reg[%u];\n", dst, simm, dst ); break;
    case FD_GPU_OP_SUB64_REG:      S( "reg[%u] -= reg[%u];\n", dst, src ); break;
    case FD_GPU_OP_MUL64_IMM:      S( "reg[%u] *= 0x%016" PRIx64 "ul;\n", dst, simm ); break;
    case FD_GPU_OP_MUL64_REG:      S( "reg[%u] *= reg[%u];\n", dst, src ); break;
    case FD_GPU_OP_OR64_IMM:       S( "reg[%u] |= 0x%016" PRIx64 "ul;\n", dst, simm ); break;
    case FD_GPU_OP_OR64_REG:       S( "reg[%u] |= reg[%u];\n", dst, src ); break;
    case FD_GPU_OP_AND64_IMM:      S( "reg[%u] &= 0x%016" PRIx64 "ul;\n", dst, simm ); break;
    case FD_GPU_OP_AND64_REG:      S( "reg[%u] &= reg[%u];\n", dst, src ); break;
    case FD_GPU_OP_LSH64_IMM:      S( "reg[%u] <<= %uu;\n", dst, imm & 63U ); break;
    case FD_GPU_OP_LSH64_REG:      S( "reg[%u] <<= (uint(reg[%u]) & 63u);\n", dst, src ); break;
    case FD_GPU_OP_RSH64_IMM:      S( "reg[%u] >>= %uu;\n", dst, imm & 63U ); break;
    case FD_GPU_OP_RSH64_REG:      S( "reg[%u] >>= (uint(reg[%u]) & 63u);\n", dst, src ); break;
    case FD_GPU_OP_NEG64:          S( "reg[%u] = 0ul - reg[%u];\n", dst, dst ); break;
    case FD_GPU_OP_XOR64_IMM:      S( "reg[%u] ^= 0x%016" PRIx64 "ul;\n", dst, simm ); break;
    case FD_GPU_OP_XOR64_REG:      S( "reg[%u] ^= reg[%u];\n", dst, src ); break;
    case FD_GPU_OP_MOV64_IMM:      S( "reg[%u] = 0x%016" PRIx64 "ul;\n", dst, simm ); break;
    case FD_GPU_OP_MOV64_REG:      S( "reg[%u] = reg[%u];\n", dst, src ); break;
    case FD_GPU_OP_ARSH64_IMM:     S( "reg[%u] = uint64_t(int64_t(reg[%u]) >> %uu);\n", dst, dst, imm & 63U ); break;
    case FD_GPU_OP_ARSH64_REG:     S( "reg[%u] = uint64_t(int64_t(reg[%u]) >> (uint(reg[%u]) & 63u));\n", dst, dst, src ); break;
    case FD_GPU_OP_LDDW:           S( "reg[%u] = 0x%016" PRIx64 "ul;\n", dst, ((uint64_t)imh << 32) | (uint64_t)imm ); break;
    case FD_GPU_OP_HOR64:          S( "reg[%u] |= 0x%016" PRIx64 "ul;\n", dst, (uint64_t)imm << 32 ); break;
    case FD_GPU_OP_LMUL32_IMM:     S( "reg[%u] = uint64_t(uint(reg[%u]) * 0x%xu);\n", dst, dst, imm ); break;
    case FD_GPU_OP_LMUL32_REG:     S( "reg[%u] = uint64_t(uint(reg[%u]) * uint(reg[%u]));\n", dst, dst, src ); break;

    /* r10-relative stack fast path (t1_is_stack_fast) */
    case FD_GPU_OP_LDXW:
      S( "reg[%u] = uint64_t(scratch_words[scratch_base + ((uint(reg[10]) - %uu) >> 2)]);\n", dst, (uint)(-off) );
      break;
    case FD_GPU_OP_LDXQ:
      S( "{ uint wi = scratch_base + ((uint(reg[10]) - %uu) >> 2); reg[%u] = u64_pair(scratch_words[wi], scratch_words[wi + 1u]); }\n", (uint)(-off), dst );
      break;
    case FD_GPU_OP_STXW:
      S( "scratch_words[scratch_base + ((uint(reg[10]) - %uu) >> 2)] = uint(reg[%u]);\n", (uint)(-off), src );
      break;
    case FD_GPU_OP_STXQ:
      S( "{ uint wi = scratch_base + ((uint(reg[10]) - %uu) >> 2); scratch_words[wi] = uint(reg[%u]); scratch_words[wi + 1u] = uint(reg[%u] >> 32); }\n", (uint)(-off), src, src );
      break;
    default: break; /* unreachable: t1_class admits only the opcodes above */
  }
# undef S
}

/* Queues a load/store for exec_mem_uop().  pc stays on the instruction so
   an access violation is attributed to it; mnext is taken on success. */
static void
t1_emit_mem( glsl_sb_t * sb, fd_vm_gpu_insn_t in, uint ipc ) {
  uint op  = in.w0 & 0xffU;
  uint dst = (in.w0 >>  8) & 15U;
  uint src = (in.w0 >> 12) & 15U;
  uint64_t soff = (uint64_t)(int64_t)((int)in.w0 >> 16);
  uint64_t simm = (uint64_t)(int64_t)(int)in.w1;
  if( op <= FD_GPU_OP_LDXQ ) {
    sb_appendf( sb, "                mop = 1u; msz = %uu; mreg = %uu; mva = reg[%u] + 0x%016" PRIx64 "ul; mnext = %uu; pc = %uu;\n",
                1U << (op - FD_GPU_OP_LDXB), dst, src, soff, ipc + 1U, ipc );
  } else if( op <= FD_GPU_OP_STQ ) {
    sb_appendf( sb, "                mop = 2u; msz = %uu; mval = 0x%016" PRIx64 "ul; mva = reg[%u] + 0x%016" PRIx64 "ul; mnext = %uu; pc = %uu;\n",
                1U << (op - FD_GPU_OP_STB), simm, dst, soff, ipc + 1U, ipc );
  } else {
    sb_appendf( sb, "                mop = 2u; msz = %uu; mval = reg[%u]; mva = reg[%u] + 0x%016" PRIx64 "ul; mnext = %uu; pc = %uu;\n",
                1U << (op - FD_GPU_OP_STXB), src, dst, soff, ipc + 1U, ipc );
  }
}

static void
t1_emit_branch( glsl_sb_t * sb, fd_vm_gpu_insn_t in, uint ipc ) {
  uint op  = in.w0 & 0xffU;
  uint dst = (in.w0 >>  8) & 15U;
  uint src = (in.w0 >> 12) & 15U;
  uint imm = in.w1;
  uint tgt = in.w3;
  if( op == FD_GPU_OP_JA ) {
    sb_appendf( sb, "                pc = %uu;\n", tgt );
    return;
  }
  /* Opcodes come in (imm, reg) pairs in this order for both widths. */
  static char const * const cmp[11]      = { "==", ">", ">=", "&", "!=", ">", ">=", "<", "<=", "<", "<=" };
  static uchar const        is_signed[11] = {  0,   0,   0,    0,   0,    1,   1,    0,   0,    1,   1   };
  int  const is32   = (op >= FD_GPU_OP_JEQ32_IMM);
  uint const rel    = op - (is32 ? (uint)FD_GPU_OP_JEQ32_IMM : (uint)FD_GPU_OP_JEQ64_IMM);
  uint const kind   = rel >> 1;
  int  const is_reg = (int)(rel & 1U);

  char a[64], b[64];
  if( is32 ) {
    snprintf( a, sizeof(a), "uint(reg[%u])", dst );
    if( is_reg ) snprintf( b, sizeof(b), "uint(reg[%u])", src );
    else         snprintf( b, sizeof(b), "0x%xu", imm );
  } else {
    snprintf( a, sizeof(a), "reg[%u]", dst );
    if( is_reg ) snprintf( b, sizeof(b), "reg[%u]", src );
    else         snprintf( b, sizeof(b), "0x%016" PRIx64 "ul", (uint64_t)(int64_t)(int)imm );
  }
  char const * scast = is32 ? "int" : "int64_t";
  char const * zero  = is32 ? "0u"  : "0ul";
  if( kind == 3U ) {
    sb_appendf( sb, "                pc = ((%s & %s) != %s) ? %uu : %uu;\n", a, b, zero, tgt, ipc + 1U );
  } else if( is_signed[kind] ) {
    sb_appendf( sb, "                pc = (%s(%s) %s %s(%s)) ? %uu : %uu;\n", scast, a, cmp[kind], scast, b, tgt, ipc + 1U );
  } else {
    sb_appendf( sb, "                pc = (%s %s %s) ? %uu : %uu;\n", a, cmp[kind], b, tgt, ipc + 1U );
  }
}

static void
t1_emit_block( glsl_sb_t * sb, t1_ctx_t const * c, uint bstart ) {
  t1_block_t b;
  t1_walk_block( c, bstart, &b );
  /* The block debits its whole length up front.  With fewer units left it
     defers to single-stepping so the out-of-budget fault lands on the
     exact instruction. */
  sb_appendf( sb, "            if (cu < %uul) { step1 = true; } else {\n", b.n );
  sb_appendf( sb, "                cu -= %uul; ic += %uul;\n", b.n, b.n );
  for( uint k = 0U; k < b.n; k++ ) {
    uint             ipc = b.pcs[k];
    fd_vm_gpu_insn_t in  = c->insns[ipc];
    switch( t1_class( in, c->fixed_frame ) ) {
      case T1_INLINE: t1_emit_inline( sb, in );      break;
      case T1_MEM:    t1_emit_mem   ( sb, in, ipc ); break;
      default:        t1_emit_branch( sb, in, ipc ); break;
    }
  }
  if( b.term == 0 )            sb_appendf( sb, "                pc = %uu;\n", b.next_pc );
  else if( b.term == T1_STEP ) sb_appendf( sb, "                pc = %uu; step1 = true;\n", b.next_pc );
  sb_appendf( sb, "            }\n" );
}

/* Balanced comparison tree over the sorted block entry pcs. */
static void
t1_emit_tree( glsl_sb_t * sb, t1_ctx_t const * c, uint const * starts, uint lo, uint hi ) {
  if( hi - lo == 1U ) {
    sb_appendf( sb, "        if (pc == %uu) {\n", starts[lo] );
    t1_emit_block( sb, c, starts[lo] );
    sb_appendf( sb, "        } else { step1 = true; }\n" );
    return;
  }
  uint mid = lo + (hi - lo) / 2U;
  sb_appendf( sb, "        if (pc < %uu) {\n", starts[mid] );
  t1_emit_tree( sb, c, starts, lo, mid );
  sb_appendf( sb, "        } else {\n" );
  t1_emit_tree( sb, c, starts, mid, hi );
  sb_appendf( sb, "        }\n" );
}

/* Emits the specialised compute shader of one program: the shared VM body
   plus a main() whose dispatch loop runs hot basic blocks as straight-line
   register code with one compute-unit debit per block. */
static int
emit_tier1_aco_glsl( fd_vm_gpu_insn_t const * insns,
                     uint                     text_cnt,
                     uint                     entry_pc,
                     uint                     sbpf_ver,
                     char **                  out_glsl,
                     ulong *                  out_len ) {
  if( !insns || !text_cnt || entry_pc >= text_cnt ) return -1;

  uchar * leader = (uchar *)calloc( text_cnt + 1U, 1UL );
  uchar * queued = (uchar *)calloc( text_cnt + 1U, 1UL );
  uchar * emit   = (uchar *)calloc( text_cnt + 1U, 1UL );
  uint *  bfs_q  = (uint *)malloc( (text_cnt + 1U) * sizeof(uint) );
  uint *  starts = (uint *)malloc( T1_MAX_HOT_BLOCKS * sizeof(uint) );
  if( !leader || !queued || !emit || !bfs_q || !starts ) {
    free( leader ); free( queued ); free( emit ); free( bfs_q ); free( starts );
    return -1;
  }

  t1_ctx_t c = {
    .insns       = insns,
    .text_cnt    = text_cnt,
    .fixed_frame = (sbpf_ver == FD_SBPF_V0 || sbpf_ver >= FD_SBPF_V3),
    .leader      = leader
  };

  /* Static leaders: entry, jump/call targets, and the instruction after
     every control transfer. */
  leader[0]        = 1U;
  leader[entry_pc] = 1U;
  int uses_vram_crypto = 0;
  for( uint pc = 0U; pc < text_cnt; pc++ ) {
    uint op  = insns[pc].w0 & 0xffU;
    uint tgt = insns[pc].w3;
    if( op == FD_GPU_OP_LDDW ) { pc++; continue; }
    if( (op >= FD_GPU_OP_JA && op <= FD_GPU_OP_JSLE32_REG) || op == FD_GPU_OP_CALL_LOCAL ) {
      if( tgt < text_cnt ) leader[tgt] = 1U;
    }
    if( op >= FD_GPU_OP_JA && op <= FD_GPU_OP_EXIT ) {
      if( pc + 1U < text_cnt ) leader[pc + 1U] = 1U;
    }
    if( op == FD_GPU_OP_CALL_SYSCALL && tgt >= FD_GPU_SYS_SHA256 && tgt <= FD_GPU_SYS_TRY_FIND_PDA ) {
      uses_vram_crypto = 1;
    }
  }

  /* Breadth-first hot-region discovery from the entry point, bounded so
     that compile cost stays bounded on very large programs.  Anything not
     covered is single-stepped by the generic site in the same shader. */
  uint q_head = 0U, q_tail = 0U, hot_insns = 0U, n_starts = 0U;
# define T1_PUSH( p ) do {                                               \
    uint _p = (p);                                                       \
    if( _p < text_cnt ) {                                                \
      leader[_p] = 1U;                                                   \
      if( !queued[_p] ) { queued[_p] = 1U; bfs_q[q_tail++] = _p; }       \
    }                                                                    \
  } while(0)
  T1_PUSH( entry_pc );
  while( q_head < q_tail && hot_insns < T1_MAX_HOT_INSNS && n_starts < T1_MAX_HOT_BLOCKS ) {
    uint bstart = bfs_q[q_head++];
    t1_block_t b;
    t1_walk_block( &c, bstart, &b );
    if( b.n ) { emit[bstart] = 1U; n_starts++; hot_insns += b.n; }

    if( b.term == T1_BRANCH ) {
      fd_vm_gpu_insn_t in = insns[ b.pcs[ b.n - 1U ] ];
      T1_PUSH( in.w3 );
      if( (in.w0 & 0xffU) != FD_GPU_OP_JA ) T1_PUSH( b.next_pc );
    } else if( b.term == T1_STEP ) {
      fd_vm_gpu_insn_t in = insns[ b.next_pc ];
      uint op = in.w0 & 0xffU;
      if( op == FD_GPU_OP_CALL_LOCAL ) T1_PUSH( in.w3 );
      if( op != FD_GPU_OP_EXIT && op != FD_GPU_OP_SIGILL && op != FD_GPU_OP_SIGILL_BR && op != FD_GPU_OP_LDDW_HI ) {
        T1_PUSH( b.next_pc + 1U );
      }
    } else {
      T1_PUSH( b.next_pc );
    }
  }
# undef T1_PUSH

  n_starts = 0U;
  for( uint pc = 0U; pc < text_cnt && n_starts < T1_MAX_HOT_BLOCKS; pc++ ) {
    if( emit[pc] ) starts[ n_starts++ ] = pc;
  }

  glsl_sb_t sb = {0};
  sb_appendf( &sb, "#version 460\n#define FD_GPU_TIER1_HOT_MAIN 1\n" );
  if( !uses_vram_crypto ) sb_appendf( &sb, "#define FD_GPU_OMIT_CRYPTO 1\n" );
  sb_append_raw( &sb, fd_gpu_sbpf_vm_body_glsl, sizeof(fd_gpu_sbpf_vm_body_glsl) - 1UL );

  sb_appendf( &sb, "\nvoid main() {\n" );
  sb_appendf( &sb, "    uint gid = push_cfg.lane_first + gl_GlobalInvocationID.x;\n" );
  sb_appendf( &sb, "    if (gid >= push_cfg.lane_cnt) return;\n" );
  sb_appendf( &sb, "    load_lane_state(gid);\n" );
  sb_appendf( &sb, "    if (status != STATUS_RUNNING) return;\n" );
  sb_appendf( &sb, "    [[dont_unroll]] for (uint step = 0u; step < 50000000u; step++) {\n" );
  sb_appendf( &sb, "        if (status != STATUS_RUNNING) break;\n" );
  sb_appendf( &sb, "        if (pc >= prog_text_cnt) {\n" );
  sb_appendf( &sb, "            if (cu == 0ul) { ic += 1ul; status = STATUS_ERR_OUT_OF_CU; }\n" );
  sb_appendf( &sb, "            else           { cu -= 1ul; ic += 1ul; status = STATUS_ERR_CALLX_TARGET + 100u; }\n" );
  sb_appendf( &sb, "            break;\n" );
  sb_appendf( &sb, "        }\n" );
  sb_appendf( &sb, "        bool step1 = false;\n" );
  if( n_starts ) t1_emit_tree( &sb, &c, starts, 0U, n_starts );
  else           sb_appendf( &sb, "        step1 = true;\n" );
  sb_appendf( &sb, "        if (step1) exec_tier0_insn(prog_insns[prog_insn_base + pc]);\n" );
  sb_appendf( &sb, "        if (mop != 0u) exec_mem_uop();\n" );
  sb_appendf( &sb, "    }\n" );
  sb_appendf( &sb, "    save_lane_state();\n" );
  sb_appendf( &sb, "}\n" );

  free( leader );
  free( queued );
  free( emit );
  free( bfs_q );
  free( starts );

  if( sb.oom ) {
    free( sb.buf );
    return -1;
  }
  *out_glsl = sb.buf;
  *out_len  = (ulong)sb.len;
  return 0;
}

/* -----------------------------------------------------------------------
   Vulkan Buffer & Wave32 Pipeline Helpers
   ----------------------------------------------------------------------- */

static int
vm_alloc_vk_buf( VkDeviceSize          bytes,
                 VkBufferUsageFlags    usage,
                 VkMemoryPropertyFlags req_flags,
                 vm_vk_buf_t *         out ) {
  memset( out, 0, sizeof(*out) );
  VkDeviceSize alloc_sz = (bytes < 64U) ? 64U : ((bytes + 63U) & ~(VkDeviceSize)63U);

  VkBufferCreateInfo bci = {
    .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
    .size  = alloc_sz,
    .usage = usage
  };
  if( g_vm_gpu.vk.CreateBuffer( g_vm_gpu.device, &bci, NULL, &out->handle ) != VK_SUCCESS ) {
    return -1;
  }

  VkMemoryRequirements mreq;
  g_vm_gpu.vk.GetBufferMemoryRequirements( g_vm_gpu.device, out->handle, &mreq );

  VkPhysicalDeviceMemoryProperties mprops;
  g_vm_gpu.vk.GetPhysicalDeviceMemoryProperties( g_vm_gpu.phys_dev, &mprops );

  uint mem_idx = UINT32_MAX;
  for( uint i = 0U; i < mprops.memoryTypeCount; i++ ) {
    if( (mreq.memoryTypeBits & (1U << i)) &&
        (mprops.memoryTypes[i].propertyFlags & req_flags) == req_flags ) {
      mem_idx = i;
      break;
    }
  }
  if( mem_idx == UINT32_MAX && (req_flags & VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT) &&
      (req_flags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT) ) {
    /* Fallback to HOST_VISIBLE | HOST_COHERENT when BAR heap is exhausted */
    VkMemoryPropertyFlags fb = req_flags & ~(VkMemoryPropertyFlags)VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
    for( uint i = 0U; i < mprops.memoryTypeCount; i++ ) {
      if( (mreq.memoryTypeBits & (1U << i)) &&
          (mprops.memoryTypes[i].propertyFlags & fb) == fb ) {
        mem_idx = i;
        break;
      }
    }
  }
  if( mem_idx == UINT32_MAX ) {
    g_vm_gpu.vk.DestroyBuffer( g_vm_gpu.device, out->handle, NULL );
    out->handle = VK_NULL_HANDLE;
    return -1;
  }

  VkMemoryAllocateInfo mai = {
    .sType           = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
    .allocationSize  = mreq.size,
    .memoryTypeIndex = mem_idx
  };
  if( g_vm_gpu.vk.AllocateMemory( g_vm_gpu.device, &mai, NULL, &out->memory ) != VK_SUCCESS ) {
    g_vm_gpu.vk.DestroyBuffer( g_vm_gpu.device, out->handle, NULL );
    out->handle = VK_NULL_HANDLE;
    return -1;
  }

  if( g_vm_gpu.vk.BindBufferMemory( g_vm_gpu.device, out->handle, out->memory, 0U ) != VK_SUCCESS ) {
    g_vm_gpu.vk.FreeMemory( g_vm_gpu.device, out->memory, NULL );
    g_vm_gpu.vk.DestroyBuffer( g_vm_gpu.device, out->handle, NULL );
    memset( out, 0, sizeof(*out) );
    return -1;
  }

  if( req_flags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT ) {
    if( g_vm_gpu.vk.MapMemory( g_vm_gpu.device, out->memory, 0U, alloc_sz, 0U, &out->map ) != VK_SUCCESS ) {
      g_vm_gpu.vk.FreeMemory( g_vm_gpu.device, out->memory, NULL );
      g_vm_gpu.vk.DestroyBuffer( g_vm_gpu.device, out->handle, NULL );
      memset( out, 0, sizeof(*out) );
      return -1;
    }
  }
  out->size = alloc_sz;
  return 0;
}

static int
vm_create_wave32_pipe( uint const * spv_words, ulong spv_bytes, VkPipeline * out_pipe ) {
  VkShaderModuleCreateInfo smci = {
    .sType    = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
    .codeSize = (size_t)spv_bytes,
    .pCode    = spv_words
  };
  VkShaderModule mod = VK_NULL_HANDLE;
  if( g_vm_gpu.vk.CreateShaderModule( g_vm_gpu.device, &smci, NULL, &mod ) != VK_SUCCESS ) {
    return -1;
  }

  VkPipelineShaderStageRequiredSubgroupSizeCreateInfo sg_req = {
    .sType                = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_REQUIRED_SUBGROUP_SIZE_CREATE_INFO,
    .requiredSubgroupSize = g_vm_gpu.caps.subgroup_size ? g_vm_gpu.caps.subgroup_size : 32U
  };
  VkComputePipelineCreateInfo cpci = {
    .sType  = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
    .stage  = {
      .sType  = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
      .pNext  = g_vm_gpu.caps.use_sg_size_control ? &sg_req : NULL,
      .flags  = g_vm_gpu.caps.use_full_subgroups  ? VK_PIPELINE_SHADER_STAGE_CREATE_REQUIRE_FULL_SUBGROUPS_BIT : 0U,
      .stage  = VK_SHADER_STAGE_COMPUTE_BIT,
      .module = mod,
      .pName  = "main"
    },
    .layout = g_vm_gpu.pipe_layout
  };
  VkResult rc = g_vm_gpu.vk.CreateComputePipelines( g_vm_gpu.device, g_vm_gpu.pipe_cache, 1U, &cpci, NULL, out_pipe );
  g_vm_gpu.vk.DestroyShaderModule( g_vm_gpu.device, mod, NULL );
  return (rc == VK_SUCCESS) ? 0 : -1;
}

static void
vm_bind_ssbo( uint binding, vm_vk_buf_t const * b ) {
  VkDescriptorBufferInfo dbi = { .buffer = b->handle, .offset = 0U, .range = b->size };
  VkWriteDescriptorSet w = {
    .sType           = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
    .dstSet          = g_vm_gpu.desc_set,
    .dstBinding      = binding,
    .descriptorCount = 1U,
    .descriptorType  = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
    .pBufferInfo     = &dbi
  };
  g_vm_gpu.vk.UpdateDescriptorSets( g_vm_gpu.device, 1U, &w, 0U, NULL );
}

/* -----------------------------------------------------------------------
   Background Tier-1 Mesa RADV ACO Hot-Contract Compilation Thread
   ----------------------------------------------------------------------- */

static void *
tier1_worker_main( void * arg ) {
  (void)arg;
  for(;;) {
    pthread_mutex_lock( &g_vm_gpu.prog_mu );
    vm_gpu_prog_entry_t * best = NULL;
    for(;;) {
      ulong best_score = 0UL;
      best = NULL;
      for( ulong i = 0UL; i < VM_GPU_PROGCACHE_CAP; i++ ) {
        vm_gpu_prog_entry_t * e = &g_vm_gpu.progs[i];
        if( e->used && !e->invalidated && e->tier1_state == 1 ) {
          ulong score = e->cum_cu + e->call_cnt * 8192UL + 1UL;
          if( score > best_score ) {
            best_score = score;
            best       = e;
          }
        }
      }
      if( best ) break;
      pthread_cond_wait( &g_vm_gpu.prog_cv, &g_vm_gpu.prog_mu );
    }

    g_vm_gpu.tier1_busy = 1;
    uint const insn_base = best->insn_base;
    uint const text_cnt  = best->text_cnt;
    uint const entry_pc  = best->entry_pc;
    uint const sbpf_ver  = best->sbpf_version;

    fd_vm_gpu_insn_t * insns_copy = (fd_vm_gpu_insn_t *)malloc( text_cnt * sizeof(fd_vm_gpu_insn_t) );
    if( insns_copy ) {
      memcpy( insns_copy, (fd_vm_gpu_insn_t const *)g_vm_gpu.prog_dev.map + insn_base,
              text_cnt * sizeof(fd_vm_gpu_insn_t) );
    }
    pthread_mutex_unlock( &g_vm_gpu.prog_mu );

    VkPipeline built_pipe = VK_NULL_HANDLE;
    if( insns_copy ) {
      char * glsl_src = NULL;
      ulong  glsl_len = 0UL;
      if( emit_tier1_aco_glsl( insns_copy, text_cnt, entry_pc, sbpf_ver, &glsl_src, &glsl_len ) == 0 ) {
        uint * spv_words = NULL;
        ulong  spv_bytes = 0UL;
        ulong  t1_t0     = vm_gpu_now_ns();
        if( fd_vk_compile_glsl_to_spv( glsl_src, glsl_len, "tier1", &spv_words, &spv_bytes ) == 0 ) {
          ulong t1_t1 = vm_gpu_now_ns();
          (void)vm_create_wave32_pipe( spv_words, spv_bytes, &built_pipe );
          free( spv_words );
          __atomic_fetch_add( &g_vm_gpu.stats.tier1_spv_bytes,   spv_bytes,                __ATOMIC_RELAXED );
          __atomic_fetch_add( &g_vm_gpu.stats.tier1_glsl_ns,     t1_t1 - t1_t0,            __ATOMIC_RELAXED );
          __atomic_fetch_add( &g_vm_gpu.stats.tier1_pipeline_ns, vm_gpu_now_ns() - t1_t1,  __ATOMIC_RELAXED );
        }
        free( glsl_src );
      }
      free( insns_copy );
    }

    pthread_mutex_lock( &g_vm_gpu.prog_mu );
    if( g_vm_gpu.tier1_queued_cnt > 0U ) g_vm_gpu.tier1_queued_cnt--;
    g_vm_gpu.tier1_busy = 0;

    if( built_pipe != VK_NULL_HANDLE && best->used && !best->invalidated && best->insn_base == insn_base ) {
      __atomic_store_n( &best->tier1_pipe, built_pipe, __ATOMIC_RELEASE );
      best->tier1_state = 2;
      __atomic_fetch_add( &g_vm_gpu.stats.tier1_aco_compiles, 1UL, __ATOMIC_RELAXED );
    } else {
      if( built_pipe != VK_NULL_HANDLE ) {
        /* Program was upgraded/invalidated while compiling: wait for exec lock before destroying */
        pthread_mutex_unlock( &g_vm_gpu.prog_mu );
        pthread_mutex_lock( &g_vm_gpu.exec_mu );
        g_vm_gpu.vk.DestroyPipeline( g_vm_gpu.device, built_pipe, NULL );
        pthread_mutex_unlock( &g_vm_gpu.exec_mu );
        pthread_mutex_lock( &g_vm_gpu.prog_mu );
      }
      best->tier1_state = -1;
    }
    if( g_vm_gpu.tier1_queued_cnt == 0U && !g_vm_gpu.tier1_busy ) {
      pthread_cond_broadcast( &g_vm_gpu.prog_idle_cv );
    }
    pthread_mutex_unlock( &g_vm_gpu.prog_mu );
  }
  return NULL;
}

/* EMBERDANCER_GPU_STATS=1: one line of cumulative telemetry at process exit. */
static void
vm_gpu_dump_stats_atexit( void ) {
  fd_vm_gpu_stats_t const * st = &g_vm_gpu.stats;
  fprintf( stderr,
           "vm_gpu_stats waves %lu declined %lu wave_txns %lu dispatches %lu submits %lu "
           "tier0_inv %lu tier1_inv %lu tier1_compiles %lu sys_yields %lu cpi_yields %lu "
           "kernel_ms %.1f wall_ms %.1f setup_ms %.1f yield_ms %.1f sync_ms %.1f "
           "t0_spv %lu t0_glsl_ms %.1f t0_pipe_ms %.1f t1_spv %lu t1_glsl_ms %.1f t1_pipe_ms %.1f\n",
           st->waves_dispatched, st->waves_declined, st->wave_txns_executed, st->gpu_dispatches, st->queue_submits,
           st->tier0_invocations, st->tier1_aco_invocations, st->tier1_aco_compiles,
           st->host_syscall_yields, st->host_cpi_yields,
           (double)st->gpu_kernel_ns * 1e-6, (double)st->gpu_wall_ns * 1e-6,
           (double)st->host_setup_ns * 1e-6, (double)st->host_yield_ns * 1e-6, (double)st->host_sync_ns * 1e-6,
           st->tier0_spv_bytes, (double)st->tier0_glsl_ns * 1e-6, (double)st->tier0_pipeline_ns * 1e-6,
           st->tier1_spv_bytes, (double)st->tier1_glsl_ns * 1e-6, (double)st->tier1_pipeline_ns * 1e-6 );
}

static void
fd_vm_gpu_init_once( void ) {
  if( fd_vk_load_global( &g_vm_gpu.vk ) != 0 ) return;

  VkApplicationInfo app = {
    .sType            = VK_STRUCTURE_TYPE_APPLICATION_INFO,
    .pApplicationName = "emberdancer_vm_gpu",
    .apiVersion       = VK_API_VERSION_1_3
  };
  VkInstanceCreateInfo ici = {
    .sType            = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
    .pApplicationInfo = &app
  };
  if( g_vm_gpu.vk.CreateInstance( &ici, NULL, &g_vm_gpu.instance ) != VK_SUCCESS ||
      fd_vk_load_instance( &g_vm_gpu.vk, g_vm_gpu.instance ) != 0 ) {
    return;
  }

  uint const req_sg = VK_SUBGROUP_FEATURE_BASIC_BIT |
                      VK_SUBGROUP_FEATURE_BALLOT_BIT |
                      VK_SUBGROUP_FEATURE_SHUFFLE_BIT |
                      VK_SUBGROUP_FEATURE_ARITHMETIC_BIT |
                      VK_SUBGROUP_FEATURE_VOTE_BIT;
  if( fd_vk_select_and_create_device( &g_vm_gpu.vk, g_vm_gpu.instance, req_sg,
                                      /*req_int64=*/1, /*force_wave64=*/0,
                                      &g_vm_gpu.caps, &g_vm_gpu.device, &g_vm_gpu.queue ) != 0 ||
      g_vm_gpu.caps.subgroup_size != 32U ) {
    return;
  }
  g_vm_gpu.phys_dev = g_vm_gpu.caps.phys_dev;
  g_vm_gpu.props    = g_vm_gpu.caps.props;
  g_vm_gpu.ts_mask  = (ulong)g_vm_gpu.caps.ts_mask;
  uint const qfam   = g_vm_gpu.caps.queue_family;

  VkCommandPoolCreateInfo cpci = {
    .sType            = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
    .flags            = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT,
    .queueFamilyIndex = qfam
  };
  if( g_vm_gpu.vk.CreateCommandPool( g_vm_gpu.device, &cpci, NULL, &g_vm_gpu.cmd_pool ) != VK_SUCCESS ) return;

  VkCommandBufferAllocateInfo cbai = {
    .sType              = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
    .commandPool        = g_vm_gpu.cmd_pool,
    .level              = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
    .commandBufferCount = 1U
  };
  if( g_vm_gpu.vk.AllocateCommandBuffers( g_vm_gpu.device, &cbai, &g_vm_gpu.cmd ) != VK_SUCCESS ) return;

  VkQueryPoolCreateInfo qpci = {
    .sType      = VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO,
    .queryType  = VK_QUERY_TYPE_TIMESTAMP,
    .queryCount = 4U
  };
  if( g_vm_gpu.vk.CreateQueryPool( g_vm_gpu.device, &qpci, NULL, &g_vm_gpu.query_pool ) != VK_SUCCESS ) return;

  VkPipelineCacheCreateInfo pcci = { .sType = VK_STRUCTURE_TYPE_PIPELINE_CACHE_CREATE_INFO };
  (void)g_vm_gpu.vk.CreatePipelineCache( g_vm_gpu.device, &pcci, NULL, &g_vm_gpu.pipe_cache );

  VkDescriptorSetLayoutBinding bindings[7];
  for( uint i = 0U; i < 7U; i++ ) {
    bindings[i] = (VkDescriptorSetLayoutBinding){
      .binding         = i,
      .descriptorType  = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
      .descriptorCount = 1U,
      .stageFlags      = VK_SHADER_STAGE_COMPUTE_BIT
    };
  }
  VkDescriptorSetLayoutCreateInfo dslci = {
    .sType        = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
    .bindingCount = 7U,
    .pBindings    = bindings
  };
  if( g_vm_gpu.vk.CreateDescriptorSetLayout( g_vm_gpu.device, &dslci, NULL, &g_vm_gpu.set_layout ) != VK_SUCCESS ) return;

  VkPushConstantRange pcr = {
    .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
    .offset     = 0U,
    .size       = sizeof(fd_vm_gpu_push_t)
  };
  VkPipelineLayoutCreateInfo plci = {
    .sType                  = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
    .setLayoutCount         = 1U,
    .pSetLayouts            = &g_vm_gpu.set_layout,
    .pushConstantRangeCount = 1U,
    .pPushConstantRanges    = &pcr
  };
  if( g_vm_gpu.vk.CreatePipelineLayout( g_vm_gpu.device, &plci, NULL, &g_vm_gpu.pipe_layout ) != VK_SUCCESS ) return;

  VkDescriptorPoolSize psz = { VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 7U };
  VkDescriptorPoolCreateInfo dpci = {
    .sType         = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
    .maxSets       = 1U,
    .poolSizeCount = 1U,
    .pPoolSizes    = &psz
  };
  if( g_vm_gpu.vk.CreateDescriptorPool( g_vm_gpu.device, &dpci, NULL, &g_vm_gpu.desc_pool ) != VK_SUCCESS ) return;

  VkDescriptorSetAllocateInfo dsai = {
    .sType              = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
    .descriptorPool     = g_vm_gpu.desc_pool,
    .descriptorSetCount = 1U,
    .pSetLayouts        = &g_vm_gpu.set_layout
  };
  if( g_vm_gpu.vk.AllocateDescriptorSets( g_vm_gpu.device, &dsai, &g_vm_gpu.desc_set ) != VK_SUCCESS ) return;

  /* Compile & create Tier-0 Pre-Decoded Wave32 sBPF v0..v3 pipeline */
  uint * t0_spv   = NULL;
  ulong  t0_bytes = 0UL;
  ulong  t0_slen  = sizeof(fd_gpu_sbpf_vm_glsl) - 1UL;
  ulong  t0_t0    = vm_gpu_now_ns();
  int    t0_rc    = fd_vk_compile_glsl_to_spv( fd_gpu_sbpf_vm_glsl, t0_slen,
                                               "sbpf_vm_tier0", &t0_spv, &t0_bytes );
  ulong  t0_t1    = vm_gpu_now_ns();
  if( t0_rc != 0 ) {
    return;
  }
  int p_ok = vm_create_wave32_pipe( t0_spv, t0_bytes, &g_vm_gpu.tier0_pipe );
  free( t0_spv );
  if( p_ok != 0 ) return;
  g_vm_gpu.stats.tier0_spv_bytes   = t0_bytes;
  g_vm_gpu.stats.tier0_glsl_ns     = t0_t1 - t0_t0;
  g_vm_gpu.stats.tier0_pipeline_ns = vm_gpu_now_ns() - t0_t1;

  VkBufferUsageFlags const ssbo_rw = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT |
                                     VK_BUFFER_USAGE_TRANSFER_SRC_BIT   |
                                     VK_BUFFER_USAGE_TRANSFER_DST_BIT;
  VkMemoryPropertyFlags const bar_mem = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT |
                                        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                        VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
  VkMemoryPropertyFlags const dev_mem = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
  VkMemoryPropertyFlags const hc_mem  = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                        VK_MEMORY_PROPERTY_HOST_COHERENT_BIT |
                                        VK_MEMORY_PROPERTY_HOST_CACHED_BIT;

  if( vm_alloc_vk_buf( VM_GPU_PROG_ARENA_INSNS   * sizeof(fd_vm_gpu_insn_t), ssbo_rw, bar_mem, &g_vm_gpu.prog_dev    ) != 0 ||
      vm_alloc_vk_buf( VM_GPU_RODATA_ARENA_BYTES,                            ssbo_rw, bar_mem, &g_vm_gpu.rodata_dev  ) != 0 ||
      vm_alloc_vk_buf( VM_GPU_INPUT_ARENA_BYTES,                             ssbo_rw, bar_mem, &g_vm_gpu.input_dev   ) != 0 ||
      vm_alloc_vk_buf( VM_GPU_DIRTY_BMAP_BYTES,                              ssbo_rw, dev_mem, &g_vm_gpu.dirty_dev   ) != 0 ||
      vm_alloc_vk_buf( VM_GPU_DIRTY_BMAP_BYTES,   VK_BUFFER_USAGE_TRANSFER_DST_BIT,  hc_mem,  &g_vm_gpu.dirty_rb    ) != 0 ||
      vm_alloc_vk_buf( VM_GPU_SEG_TABLE_SEGS     * sizeof(fd_vm_gpu_seg_t),  ssbo_rw, bar_mem, &g_vm_gpu.seg_dev     ) != 0 ||
      vm_alloc_vk_buf( VM_GPU_SEG_TABLE_SEGS     * sizeof(fd_vm_gpu_seg_t),  VK_BUFFER_USAGE_TRANSFER_DST_BIT, hc_mem, &g_vm_gpu.seg_rb ) != 0 ||
      vm_alloc_vk_buf( VM_GPU_SCRATCH_WORDS      * sizeof(uint),             ssbo_rw, dev_mem, &g_vm_gpu.scratch_dev ) != 0 ||
      vm_alloc_vk_buf( 16UL << 20, VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT, hc_mem, &g_vm_gpu.scratch_stg ) != 0 ||
      vm_alloc_vk_buf( VM_GPU_LANE_TABLE_WORDS   * sizeof(uint),             ssbo_rw, bar_mem, &g_vm_gpu.lane_dev    ) != 0 ||
      vm_alloc_vk_buf( VM_GPU_LANE_TABLE_WORDS   * sizeof(uint),             VK_BUFFER_USAGE_TRANSFER_DST_BIT, hc_mem, &g_vm_gpu.lane_rb ) != 0 ) {
    return;
  }

  vm_bind_ssbo( 0U, &g_vm_gpu.prog_dev    );
  vm_bind_ssbo( 1U, &g_vm_gpu.rodata_dev  );
  vm_bind_ssbo( 2U, &g_vm_gpu.input_dev   );
  vm_bind_ssbo( 3U, &g_vm_gpu.dirty_dev   );
  vm_bind_ssbo( 4U, &g_vm_gpu.seg_dev     );
  vm_bind_ssbo( 5U, &g_vm_gpu.scratch_dev );
  vm_bind_ssbo( 6U, &g_vm_gpu.lane_dev    );

  char const * env_min = getenv( "EMBERDANCER_GPU_ACO_MIN_CALLS" );
  g_vm_gpu.tier1_min_calls = (env_min && atoi( env_min ) > 0) ? (ulong)atoi( env_min ) : 2UL;
  char const * env_t1  = getenv( "EMBERDANCER_GPU_TIER1" );
  g_vm_gpu.tier1_enabled = (!env_t1 || strcmp( env_t1, "0" ) != 0) ? 1 : 0;

  if( g_vm_gpu.tier1_enabled ) {
    if( pthread_create( &g_vm_gpu.tier1_thread, NULL, tier1_worker_main, NULL ) == 0 ) {
      pthread_detach( g_vm_gpu.tier1_thread );
      g_vm_gpu.tier1_worker_started = 1;
    }
  }

  g_vm_gpu.avail           = 1;
  g_vm_gpu.stats.available = 1;

  char const * env_st = getenv( "EMBERDANCER_GPU_STATS" );
  if( env_st && env_st[0] && strcmp( env_st, "0" ) ) atexit( vm_gpu_dump_stats_atexit );
}

int
fd_vm_gpu_is_available( void ) {
  pthread_once( &g_vm_gpu.once, fd_vm_gpu_init_once );
  return g_vm_gpu.avail;
}

/* -----------------------------------------------------------------------
   Program Cache Lookup, Pre-Decode Upload & Upgrade Invalidation
   ----------------------------------------------------------------------- */

static vm_gpu_prog_entry_t *
ensure_gpu_program( fd_vm_t const *                 vm,
                    struct fd_progcache_rec const * rec,
                    int                             allow_arena_reset ) {
  uchar pubkey[32] = {0};
  ulong deploy_slot = ULONG_MAX;
  if( rec ) {
    memcpy( pubkey, rec->pair.prog.uc, 32UL );
    deploy_slot = rec->deploy_slot;
  } else if( vm->instr_ctx && vm->instr_ctx->instr && vm->instr_ctx->txn_out ) {
    fd_pubkey_t const * pk = NULL;
    if( fd_exec_instr_ctx_get_last_program_key( vm->instr_ctx, &pk ) == 0 && pk ) {
      memcpy( pubkey, pk->uc, 32UL );
    }
  }
  ulong bc_hash = vm_fnv1a64( vm->text, vm->text_cnt * sizeof(ulong), (ulong)vm->entry_pc ^ ((ulong)vm->sbpf_version << 32) );
  if( vm->rodata && vm->rodata_sz > 0UL ) {
    ulong sample = vm->rodata_sz < 256UL ? vm->rodata_sz : 256UL;
    bc_hash = vm_fnv1a64( vm->rodata, sample, bc_hash ^ vm->rodata_sz );
  }

  pthread_mutex_lock( &g_vm_gpu.prog_mu );
  ulong free_slot = ULONG_MAX;
  for( ulong i = 0UL; i < VM_GPU_PROGCACHE_CAP; i++ ) {
    vm_gpu_prog_entry_t * e = &g_vm_gpu.progs[i];
    if( !e->used ) {
      if( free_slot == ULONG_MAX ) free_slot = i;
      continue;
    }
    if( !e->invalidated &&
        e->bytecode_hash == bc_hash &&
        e->deploy_slot   == deploy_slot &&
        e->sbpf_version  == (uint)vm->sbpf_version &&
        e->syscall_set   == vm->syscall_set &&
        e->text_cnt      == (uint)vm->text_cnt &&
        e->entry_pc      == (uint)vm->entry_pc &&
        !memcmp( e->prog_pubkey, pubkey, 32UL ) ) {
      pthread_mutex_unlock( &g_vm_gpu.prog_mu );
      return e;
    }
    if( e->invalidated && free_slot == ULONG_MAX && e->tier1_state != 1 ) {
      free_slot = i;
    }
  }

  /* If prog arena or rodata arena is near full, reset arena cleanly ONLY at batch start (allow_arena_reset) */
  uint const ro_words = (uint)((vm->rodata_sz + 3UL) >> 2);
  if( free_slot == ULONG_MAX ||
      (ulong)g_vm_gpu.prog_insn_used + vm->text_cnt > VM_GPU_PROG_ARENA_INSNS ||
      ((ulong)g_vm_gpu.prog_ro_wused + (ulong)ro_words) * 4UL > VM_GPU_RODATA_ARENA_BYTES ) {
    if( !allow_arena_reset ) {
      pthread_mutex_unlock( &g_vm_gpu.prog_mu );
      return NULL;
    }
    /* Reclaim first non-compiling cold entry or reset bump arena if needed */
    for( ulong i = 0UL; i < VM_GPU_PROGCACHE_CAP; i++ ) {
      if( g_vm_gpu.progs[i].tier1_state != 1 ) { free_slot = i; break; }
    }
    if( (ulong)g_vm_gpu.prog_insn_used + vm->text_cnt > VM_GPU_PROG_ARENA_INSNS ||
        ((ulong)g_vm_gpu.prog_ro_wused + (ulong)ro_words) * 4UL > VM_GPU_RODATA_ARENA_BYTES ) {
      for( ulong i = 0UL; i < VM_GPU_PROGCACHE_CAP; i++ ) {
        if( g_vm_gpu.progs[i].tier1_state != 1 ) g_vm_gpu.progs[i].invalidated = 1;
      }
      g_vm_gpu.prog_insn_used = 0U;
      g_vm_gpu.prog_ro_wused  = 0U;
    }
  }
  if( free_slot == ULONG_MAX ) {
    pthread_mutex_unlock( &g_vm_gpu.prog_mu );
    return NULL;
  }

  vm_gpu_prog_entry_t * e = &g_vm_gpu.progs[free_slot];
  if( e->used && e->tier1_pipe != VK_NULL_HANDLE ) {
    g_vm_gpu.vk.DestroyPipeline( g_vm_gpu.device, e->tier1_pipe, NULL );
  }
  free( e->raw_text );
  free( e->calldest_bits );
  memset( e, 0, sizeof(*e) );

  uint const insn_base = g_vm_gpu.prog_insn_used;
  uint const ro_base   = (g_vm_gpu.prog_ro_wused + 3U) & ~3U;
  g_vm_gpu.prog_insn_used = insn_base + (uint)vm->text_cnt;
  g_vm_gpu.prog_ro_wused  = ro_base   + ro_words;

  predecode_program_insns( vm->text, (uint)vm->text_cnt, (uint)vm->entry_pc,
                           (uint)vm->sbpf_version, vm->syscall_set, vm->calldests,
                           (fd_vm_gpu_insn_t *)g_vm_gpu.prog_dev.map + insn_base );

  if( vm->rodata && vm->rodata_sz > 0UL ) {
    uint * ro_dst = (uint *)g_vm_gpu.rodata_dev.map + ro_base;
    ro_dst[ ro_words - 1U ] = 0U;
    memcpy( ro_dst, vm->rodata, vm->rodata_sz );
  }

  e->used          = 1;
  e->invalidated   = 0;
  memcpy( e->prog_pubkey, pubkey, 32UL );
  e->deploy_slot   = deploy_slot;
  e->bytecode_hash = bc_hash;
  e->sbpf_version  = (uint)vm->sbpf_version;
  e->syscall_set   = vm->syscall_set;
  e->entry_pc      = (uint)vm->entry_pc;
  e->text_cnt      = (uint)vm->text_cnt;
  e->text_off      = (uint)vm->text_off;
  e->rodata_sz     = (uint)vm->rodata_sz;
  e->insn_base     = insn_base;
  e->ro_woff       = ro_base;
  e->tier1_state   = 0;
  e->tier1_pipe    = VK_NULL_HANDLE;

  pthread_mutex_unlock( &g_vm_gpu.prog_mu );
  return e;
}

static void
record_program_heat( vm_gpu_prog_entry_t * e, ulong cu_used ) {
  if( !e ) return;
  ulong calls = __atomic_add_fetch( &e->call_cnt, 1UL,     __ATOMIC_RELAXED );
  ulong cum   = __atomic_add_fetch( &e->cum_cu,   cu_used, __ATOMIC_RELAXED );
  if( !g_vm_gpu.tier1_enabled || !g_vm_gpu.tier1_worker_started ) return;

  if( e->tier1_state == 0 && (calls >= g_vm_gpu.tier1_min_calls || cum >= 10000UL) ) {
    pthread_mutex_lock( &g_vm_gpu.prog_mu );
    if( e->used && !e->invalidated && e->tier1_state == 0 ) {
      e->tier1_state = 1;
      g_vm_gpu.tier1_queued_cnt++;
      pthread_cond_signal( &g_vm_gpu.prog_cv );
    }
    pthread_mutex_unlock( &g_vm_gpu.prog_mu );
  }
}

void
fd_vm_gpu_invalidate_program( uchar const program_pubkey[ static 32 ],
                              ulong       slot ) {
  (void)slot;
  if( !g_vm_gpu.avail ) return;

  pthread_mutex_lock( &g_vm_gpu.prog_mu );
  for( ulong i = 0UL; i < VM_GPU_PROGCACHE_CAP; i++ ) {
    vm_gpu_prog_entry_t * e = &g_vm_gpu.progs[i];
    if( e->used && !e->invalidated && !memcmp( e->prog_pubkey, program_pubkey, 32UL ) ) {
      e->invalidated = 1;
      __atomic_store_n( &e->tier1_pipe, VK_NULL_HANDLE, __ATOMIC_RELEASE );
      __atomic_fetch_add( &g_vm_gpu.stats.tier1_aco_invalidations, 1UL, __ATOMIC_RELAXED );
    }
  }
  pthread_mutex_unlock( &g_vm_gpu.prog_mu );
}

void
fd_vm_gpu_wait_idle( ulong timeout_ms ) {
  if( !g_vm_gpu.avail || !g_vm_gpu.tier1_worker_started ) return;

  ulong deadline_ns = vm_gpu_now_ns() + timeout_ms * 1000000UL;
  pthread_mutex_lock( &g_vm_gpu.prog_mu );
  while( g_vm_gpu.tier1_queued_cnt > 0U || g_vm_gpu.tier1_busy ) {
    ulong now = vm_gpu_now_ns();
    if( now >= deadline_ns ) break;
    ulong rem_ns = deadline_ns - now;
    struct timespec ts;
    clock_gettime( CLOCK_REALTIME, &ts );
    ts.tv_sec  += (time_t)(rem_ns / 1000000000UL);
    ts.tv_nsec += (long)(rem_ns % 1000000000UL);
    if( ts.tv_nsec >= 1000000000L ) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    if( pthread_cond_timedwait( &g_vm_gpu.prog_idle_cv, &g_vm_gpu.prog_mu, &ts ) != 0 ) break;
  }
  pthread_mutex_unlock( &g_vm_gpu.prog_mu );
}

/* -----------------------------------------------------------------------
   Live Per-Slot Bank Sysvar Snapshot Uploader (LaneTable[0..16384))
   ----------------------------------------------------------------------- */

static void
upload_live_sysvars_for_batch( fd_vm_t * const * vms, ulong vm_cnt ) {
  fd_exec_instr_ctx_t const * ctx = NULL;
  for( ulong i = 0UL; i < vm_cnt; i++ ) {
    if( vms[i] && vms[i]->instr_ctx && vms[i]->instr_ctx->sysvar_cache ) {
      ctx = vms[i]->instr_ctx;
      break;
    }
  }
  uint * lt = (uint *)g_vm_gpu.lane_dev.map;
  if( !ctx ) {
    lt[0] = 0U; /* valid_mask = 0 for standalone unit tests without instr_ctx */
    g_vm_gpu.cached_sysvar_slot     = ULONG_MAX;
    g_vm_gpu.cached_sysvar_bank_seq = ULONG_MAX;
    return;
  }

  ulong const slot     = ctx->bank ? ctx->bank->f.slot     : ULONG_MAX;
  ulong const bank_seq = ctx->bank ? ctx->bank->bank_seq   : ULONG_MAX;
  /* Note: clock/sysvars only change per slot (or footer); refresh on every slot/bank_seq change */
  if( slot != ULONG_MAX && slot == g_vm_gpu.cached_sysvar_slot &&
      bank_seq == g_vm_gpu.cached_sysvar_bank_seq ) {
    return;
  }

  fd_sysvar_cache_t const * sc = ctx->sysvar_cache;
  memset( lt, 0, 256UL * sizeof(uint) );

  /* Store the 7 canonical sysvar pubkeys at lt[72 .. 72 + 56) for sol_get_sysvar */
  fd_pubkey_t const * const sv_ids[7] = {
    &fd_sysvar_clock_id,
    &fd_sysvar_rent_id,
    &fd_sysvar_epoch_schedule_id,
    &fd_sysvar_epoch_rewards_id,
    &fd_sysvar_last_restart_slot_id,
    &fd_sysvar_slot_hashes_id,
    &fd_sysvar_stake_history_id
  };
  for( uint k = 0U; k < 7U; k++ ) {
    memcpy( &lt[72U + k * 8U], sv_ids[k]->uc, 32UL );
  }

  uint valid_mask = 0U;

  /* 0: Clock (40B at word 16) */
  {
    fd_sol_sysvar_clock_t clk_;
    if( fd_sysvar_cache_clock_read( sc, &clk_ ) ) {
      memcpy( &lt[16], &clk_, 40UL );
      valid_mask |= (1U << 0);
    }
  }
  /* 1: Rent (24B at word 26) */
  {
    fd_rent_t r_;
    if( fd_sysvar_cache_rent_read( sc, &r_ ) ) {
      struct { ulong l; double e; uchar b; uchar pad[7]; } vm_r;
      memset( &vm_r, 0, sizeof(vm_r) );
      vm_r.l = r_.lamports_per_uint8_year;
      vm_r.e = r_.exemption_threshold;
      vm_r.b = r_.burn_percent;
      memcpy( &lt[26], &vm_r, 24UL );
      valid_mask |= (1U << 1);
    }
  }
  /* 2: EpochSchedule (40B at word 32) */
  {
    fd_epoch_schedule_t es_;
    if( fd_sysvar_cache_epoch_schedule_read( sc, &es_ ) ) {
      struct { ulong s; ulong l; uchar w; uchar pad[7]; ulong e0; ulong s0; } vm_es;
      memset( &vm_es, 0, sizeof(vm_es) );
      vm_es.s  = es_.slots_per_epoch;
      vm_es.l  = es_.leader_schedule_slot_offset;
      vm_es.w  = es_.warmup;
      vm_es.e0 = es_.first_normal_epoch;
      vm_es.s0 = es_.first_normal_slot;
      memcpy( &lt[32], &vm_es, 40UL );
      valid_mask |= (1U << 2);
    }
  }
  /* 3: EpochRewards (96B at word 42) */
  {
    fd_sysvar_epoch_rewards_t er_;
    if( fd_sysvar_cache_epoch_rewards_read( sc, &er_ ) ) {
      struct __attribute__((aligned(16))) {
        ulong h; ulong n; fd_hash_t bh; fd_w_u128_t pts; ulong tr; ulong dr; uchar act; uchar pad[15];
      } vm_er;
      memset( &vm_er, 0, sizeof(vm_er) );
      vm_er.h   = er_.distribution_starting_block_height;
      vm_er.n   = er_.num_partitions;
      vm_er.bh  = er_.parent_blockhash;
      vm_er.pts = er_.total_points;
      vm_er.tr  = er_.total_rewards;
      vm_er.dr  = er_.distributed_rewards;
      vm_er.act = er_.active;
      memcpy( &lt[42], &vm_er, 96UL );
      valid_mask |= (1U << 3);
    }
  }
  /* 4: LastRestartSlot (8B at word 66) */
  {
    ulong const * lrs = fd_sysvar_cache_last_restart_slot_read( sc );
    if( lrs ) {
      memcpy( &lt[66], lrs, 8UL );
      valid_mask |= (1U << 4);
    }
  }

  /* Raw bincode byte slices for sol_get_sysvar across all 7 sysvars (words 140 .. 16384) */
  uint raw_cursor = 140U;
  for( uint k = 0U; k < 7U; k++ ) {
    ulong raw_sz = 0UL;
    uchar const * raw_ptr = fd_sysvar_cache_data_query( sc, sv_ids[k], &raw_sz );
    if( raw_ptr ) {
      uint nwords = (uint)((raw_sz + 3UL) >> 2);
      if( raw_cursor + nwords <= FD_VM_GPU_SYSVAR_AREA_WORDS ) {
        if( nwords > 0U ) lt[raw_cursor + nwords - 1U] = 0U;
        if( raw_sz > 0UL ) memcpy( &lt[raw_cursor], raw_ptr, raw_sz );
        lt[1U + k] = (uint)raw_sz;
        lt[8U + k] = raw_cursor;
        raw_cursor += nwords;
        valid_mask |= (1U << k);
      }
    }
  }
  lt[0] = valid_mask;
  g_vm_gpu.cached_sysvar_slot     = slot;
  g_vm_gpu.cached_sysvar_bank_seq = bank_seq;
}

/* -----------------------------------------------------------------------
   Multi-VM Parallel GPU Batch Executor + Continuation Yield-to-Host RPC
   ----------------------------------------------------------------------- */

/* Optional coroutine CPI callback when running inside fd_vm_gpu_exec_wave */
static int
map_gpu_status_to_vm_err( fd_vm_t * vm, fd_vm_gpu_lane_t const * ln ) {
  switch( ln->status ) {
    case FD_VM_GPU_STATUS_OK:
      return FD_VM_SUCCESS;
    case FD_VM_GPU_STATUS_ERR_OUT_OF_CU:
      vm->cu = 0UL;
      return FD_VM_ERR_EBPF_EXCEEDED_MAX_INSTRUCTIONS;
    case FD_VM_GPU_STATUS_ERR_DIV_ZERO:
      return FD_VM_ERR_EBPF_DIVIDE_BY_ZERO;
    case FD_VM_GPU_STATUS_ERR_DIV_OVERFLOW:
      return FD_VM_ERR_EBPF_DIVIDE_OVERFLOW;
    case FD_VM_GPU_STATUS_ERR_ACCESS_VIOL:
      vm->segv_vaddr       = ln->segv_vaddr;
      vm->segv_access_len  = (ulong)ln->segv_access_len;
      vm->segv_access_type = (uchar)ln->segv_access_type;
      return fd_vm_generate_access_violation( ln->segv_vaddr, vm->sbpf_version );
    case FD_VM_GPU_STATUS_ERR_CALL_DEPTH:
      return FD_VM_ERR_EBPF_CALL_DEPTH_EXCEEDED;
    case FD_VM_GPU_STATUS_ERR_INVALID_INSN:
      return FD_VM_ERR_EBPF_INVALID_INSTRUCTION;
    case FD_VM_GPU_STATUS_ERR_CALLX_TARGET:
      return FD_VM_ERR_EBPF_CALL_OUTSIDE_TEXT_SEGMENT;
    case FD_VM_GPU_STATUS_ERR_CALLX_TARGET + 100U:
      return FD_VM_ERR_EBPF_EXECUTION_OVERRUN;
    case FD_VM_GPU_STATUS_ERR_ABORT:
      return FD_VM_ERR_EBPF_UNSUPPORTED_INSTRUCTION;
    case FD_VM_GPU_STATUS_ERR_SYSCALL:
      return FD_VM_ERR_EBPF_SYSCALL_ERROR;
    default:
      return FD_VM_ERR_EBPF_UNSUPPORTED_INSTRUCTION;
  }
}

/* DMA helper to transfer stack/heap/shadow/retdata slices between ScratchArena and host */
static int
sync_lane_scratch_dma_raw( uint lane_idx, int to_device, ulong stack_bytes, ulong heap_bytes, ulong frame_cnt, int sync_ret );

static int
sync_lane_scratch_dma( uint lane_idx, int to_device, ulong stack_bytes, ulong heap_bytes, ulong frame_cnt, int sync_ret ) {
  ulong t0 = vm_gpu_now_ns();
  int   rc = sync_lane_scratch_dma_raw( lane_idx, to_device, stack_bytes, heap_bytes, frame_cnt, sync_ret );
  __atomic_fetch_add( &g_vm_gpu.stats.host_sync_ns, vm_gpu_now_ns() - t0, __ATOMIC_RELAXED );
  return rc;
}

static int
sync_lane_scratch_dma_raw( uint lane_idx, int to_device, ulong stack_bytes, ulong heap_bytes, ulong frame_cnt, int sync_ret ) {
  ulong const st_aligned = (stack_bytes + 3UL) & ~3UL;
  ulong const hp_aligned = (heap_bytes  + 3UL) & ~3UL;
  ulong const sh_bytes   = (ulong)frame_cnt * 12UL * sizeof(uint);
  ulong const rd_bytes   = sync_ret ? (264UL * sizeof(uint)) : 0UL;
  if( !st_aligned && !hp_aligned && !sh_bytes && !rd_bytes ) return 0;

  VkDeviceSize const lane_dev_boff = (VkDeviceSize)lane_idx * (VkDeviceSize)FD_VM_GPU_SCRATCH_LANE_WORDS * 4U;

  VkCommandBufferBeginInfo bi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
  if( g_vm_gpu.vk.BeginCommandBuffer( g_vm_gpu.cmd, &bi ) != VK_SUCCESS ) return -1;

  VkBufferCopy copies[4];
  uint n_cp = 0U;
  VkDeviceSize stg_cur = 0U;
  if( st_aligned ) {
    copies[n_cp++] = (VkBufferCopy){
      .srcOffset = to_device ? stg_cur : (lane_dev_boff + (VkDeviceSize)FD_VM_GPU_SCRATCH_STACK_WOFF * 4U),
      .dstOffset = to_device ? (lane_dev_boff + (VkDeviceSize)FD_VM_GPU_SCRATCH_STACK_WOFF * 4U) : stg_cur,
      .size      = st_aligned
    };
    stg_cur += st_aligned;
  }
  if( hp_aligned ) {
    copies[n_cp++] = (VkBufferCopy){
      .srcOffset = to_device ? stg_cur : (lane_dev_boff + (VkDeviceSize)FD_VM_GPU_SCRATCH_HEAP_WOFF * 4U),
      .dstOffset = to_device ? (lane_dev_boff + (VkDeviceSize)FD_VM_GPU_SCRATCH_HEAP_WOFF * 4U) : stg_cur,
      .size      = hp_aligned
    };
    stg_cur += hp_aligned;
  }
  if( sh_bytes ) {
    copies[n_cp++] = (VkBufferCopy){
      .srcOffset = to_device ? stg_cur : (lane_dev_boff + (VkDeviceSize)FD_VM_GPU_SCRATCH_SHADOW_WOFF * 4U),
      .dstOffset = to_device ? (lane_dev_boff + (VkDeviceSize)FD_VM_GPU_SCRATCH_SHADOW_WOFF * 4U) : stg_cur,
      .size      = sh_bytes
    };
    stg_cur += sh_bytes;
  }
  if( rd_bytes ) {
    copies[n_cp++] = (VkBufferCopy){
      .srcOffset = to_device ? stg_cur : (lane_dev_boff + (VkDeviceSize)FD_VM_GPU_SCRATCH_RETDAT_WOFF * 4U),
      .dstOffset = to_device ? (lane_dev_boff + (VkDeviceSize)FD_VM_GPU_SCRATCH_RETDAT_WOFF * 4U) : stg_cur,
      .size      = rd_bytes
    };
  }

  if( to_device ) {
    g_vm_gpu.vk.CmdCopyBuffer( g_vm_gpu.cmd, g_vm_gpu.scratch_stg.handle, g_vm_gpu.scratch_dev.handle, n_cp, copies );
    VkMemoryBarrier mb = {
      .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT
    };
    g_vm_gpu.vk.CmdPipelineBarrier( g_vm_gpu.cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                    VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, 0U, 1U, &mb, 0U, NULL, 0U, NULL );
  } else {
    g_vm_gpu.vk.CmdCopyBuffer( g_vm_gpu.cmd, g_vm_gpu.scratch_dev.handle, g_vm_gpu.scratch_stg.handle, n_cp, copies );
    VkMemoryBarrier mb = {
      .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_HOST_READ_BIT
    };
    g_vm_gpu.vk.CmdPipelineBarrier( g_vm_gpu.cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                    VK_PIPELINE_STAGE_HOST_BIT, 0U, 1U, &mb, 0U, NULL, 0U, NULL );
  }

  if( g_vm_gpu.vk.EndCommandBuffer( g_vm_gpu.cmd ) != VK_SUCCESS ) return -1;
  VkSubmitInfo si = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1U, .pCommandBuffers = &g_vm_gpu.cmd };
  __atomic_fetch_add( &g_vm_gpu.stats.queue_submits, 1UL, __ATOMIC_RELAXED );
  if( g_vm_gpu.vk.QueueSubmit( g_vm_gpu.queue, 1U, &si, VK_NULL_HANDLE ) != VK_SUCCESS ||
      g_vm_gpu.vk.QueueWaitIdle( g_vm_gpu.queue ) != VK_SUCCESS ) {
    return -1;
  }
  return 0;
}

typedef struct {
  vm_gpu_prog_entry_t * prog;
  ulong                 entry_cu;
  uint                  seg_base;
  uint                  seg_cnt;
  uint                  arena_wr_start;
  uint                  arena_wr_end;
  int                   terminal;
} vm_lane_host_t;

static void
flush_dirty_input_to_vm( fd_vm_t *                vm,
                         vm_lane_host_t const *   lh,
                         fd_vm_gpu_lane_t const * ln,
                         fd_vm_gpu_seg_t const *  rb_segs,
                         uint const *             dirty_bmap,
                         uchar const *            input_arena ) {
  /* 1. Apply any in-VRAM AccountInfo::realloc region_sz growth first */
  if( ln->resize_delta_added > 0UL && vm->instr_ctx && vm->instr_ctx->txn_out ) {
    vm->instr_ctx->txn_out->details.accounts_resize_delta =
      fd_long_sat_add( vm->instr_ctx->txn_out->details.accounts_resize_delta, (long)ln->resize_delta_added );
  }

  for( uint r = 0U; r < lh->seg_cnt; r++ ) {
    fd_vm_input_region_t * hreg = &vm->input_mem_regions[r];
    if( !hreg->is_writable ) continue;

    fd_vm_gpu_seg_t const * gseg = &rb_segs[ lh->seg_base + r ];
    uint const cur_sz  = gseg->cur_region_sz;
    uint const abase   = gseg->arena_byte_off;
    int        any_wr  = 0;
    if( vm->acc_region_metas && hreg->acc_region_meta_idx != ULONG_MAX && vm->acc_region_metas[ hreg->acc_region_meta_idx ].acc ) {
      fd_vm_input_region_own( hreg, vm->acc_region_metas[ hreg->acc_region_meta_idx ].acc );
    }

    if( cur_sz > hreg->region_sz ) {
      hreg->region_sz = cur_sz;
      if( vm->acc_region_metas && hreg->acc_region_meta_idx != ULONG_MAX ) {
        fd_vm_acc_region_meta_t * meta = &vm->acc_region_metas[ hreg->acc_region_meta_idx ];
        if( meta->acc )     meta->acc->data_len = (ulong)cur_sz;
        if( meta->touched ) *meta->touched = 1U;
      }
      any_wr = 1;
    }

    if( cur_sz > 0U ) {
      uint first_ln = abase >> 6;
      uint last_ln  = (abase + cur_sz - 1U) >> 6;
      uint w_lo     = first_ln >> 5;
      uint w_hi     = last_ln  >> 5;
      for( uint wi = w_lo; wi <= w_hi; wi++ ) {
        uint word = dirty_bmap[wi];
        if( !word ) continue;
        while( word ) {
          uint bit = (uint)__builtin_ctz( word );
          word &= (word - 1U);
          uint ln_idx = (wi << 5) + bit;
          if( ln_idx < first_ln || ln_idx > last_ln ) continue;

          uint line_boff = ln_idx << 6;
          uint copy_lo   = (line_boff > abase) ? line_boff : abase;
          uint copy_hi   = line_boff + 64U;
          if( copy_hi > abase + cur_sz ) copy_hi = abase + cur_sz;
          if( copy_hi > copy_lo ) {
            ulong rel = (ulong)(copy_lo - abase);
            memcpy( (void *)(hreg->haddr + rel), input_arena + copy_lo, (size_t)(copy_hi - copy_lo) );
            any_wr = 1;
          }
        }
      }
    }

    if( any_wr && vm->acc_region_metas && hreg->acc_region_meta_idx != ULONG_MAX ) {
      uchar * touched = vm->acc_region_metas[ hreg->acc_region_meta_idx ].touched;
      if( touched ) *touched = 1U;
    }
  }
}

int
fd_vm_gpu_exec_vms( fd_vm_t * const *               vms,
                    struct fd_progcache_rec const ** recs,
                    ulong                           vm_cnt,
                    int *                           out_vm_errs ) {
  if( !vm_cnt ) return 0;
  if( !vms || !out_vm_errs || !fd_vm_gpu_is_available() ) return -1;

  ulong const t_wall0 = vm_gpu_now_ns();

  /* Process batches larger than FD_VM_GPU_MAX_LANES (256) in clean slices */
  if( vm_cnt > (ulong)FD_VM_GPU_MAX_LANES ) {
    ulong off = 0UL;
    while( off < vm_cnt ) {
      ulong step = vm_cnt - off;
      if( step > (ulong)FD_VM_GPU_MAX_LANES ) step = (ulong)FD_VM_GPU_MAX_LANES;
      int rc = fd_vm_gpu_exec_vms( vms + off, recs ? (recs + off) : NULL, step, out_vm_errs + off );
      if( rc != 0 ) return rc;
      off += step;
    }
    return 0;
  }

  pthread_mutex_lock( &g_vm_gpu.exec_mu );

  /* Zero per-lane 256 KiB stack + 256 KiB heap + shadow frames + return data in VRAM
     once upfront across [0 .. vm_cnt) so every contract starts with clean zero memory! */
  {
    VkCommandBufferBeginInfo zbi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
    if( g_vm_gpu.vk.BeginCommandBuffer( g_vm_gpu.cmd, &zbi ) != VK_SUCCESS ) {
      pthread_mutex_unlock( &g_vm_gpu.exec_mu );
      return -1;
    }
    VkDeviceSize const zero_bytes = (VkDeviceSize)vm_cnt * (VkDeviceSize)FD_VM_GPU_SCRATCH_LANE_WORDS * 4U;
    g_vm_gpu.vk.CmdFillBuffer( g_vm_gpu.cmd, g_vm_gpu.scratch_dev.handle, 0U, zero_bytes, 0U );
    VkMemoryBarrier zmb = {
      .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT | VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT
    };
    g_vm_gpu.vk.CmdPipelineBarrier( g_vm_gpu.cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                    VK_PIPELINE_STAGE_TRANSFER_BIT | VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                                    0U, 1U, &zmb, 0U, NULL, 0U, NULL );
    if( g_vm_gpu.vk.EndCommandBuffer( g_vm_gpu.cmd ) != VK_SUCCESS ) {
      pthread_mutex_unlock( &g_vm_gpu.exec_mu );
      return -1;
    }
    VkSubmitInfo zsi = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1U, .pCommandBuffers = &g_vm_gpu.cmd };
    __atomic_fetch_add( &g_vm_gpu.stats.queue_submits, 1UL, __ATOMIC_RELAXED );
    if( g_vm_gpu.vk.QueueSubmit( g_vm_gpu.queue, 1U, &zsi, VK_NULL_HANDLE ) != VK_SUCCESS ||
        g_vm_gpu.vk.QueueWaitIdle( g_vm_gpu.queue ) != VK_SUCCESS ) {
      pthread_mutex_unlock( &g_vm_gpu.exec_mu );
      return -1;
    }
  }

  upload_live_sysvars_for_batch( vms, vm_cnt );

  uchar *            input_arena = (uchar *)g_vm_gpu.input_dev.map;
  fd_vm_gpu_seg_t *  seg_table   = (fd_vm_gpu_seg_t *)g_vm_gpu.seg_dev.map;
  fd_vm_gpu_lane_t * lane_table  = (fd_vm_gpu_lane_t *)((uint *)g_vm_gpu.lane_dev.map + FD_VM_GPU_SYSVAR_AREA_WORDS);

  /* Small open-addressed table deduplicating read-only input regions across lanes by (haddr, sz) */
  struct { ulong haddr; uint sz; uint arena_off; } ro_dedup[2048];
  memset( ro_dedup, 0, sizeof(ro_dedup) );

  vm_lane_host_t lh[ FD_VM_GPU_MAX_LANES ];
  memset( lh, 0, sizeof(lh) );

  ulong arena_cursor = 0UL;
  uint  seg_cursor   = 0U;

  for( uint i = 0U; i < (uint)vm_cnt; i++ ) {
    fd_vm_t * vm = vms[i];
    struct fd_progcache_rec const * rec = recs ? recs[i] : NULL;

    vm_gpu_prog_entry_t * pe = ensure_gpu_program( vm, rec, (i == 0U) );
    if( FD_UNLIKELY( !pe || vm->input_mem_regions_cnt > FD_VM_GPU_MAX_SEGS_PER_LANE ) ) {
      /* Graceful zero-omission host execution if single VM exceeds segment cap */
      out_vm_errs[i] = fd_vm_exec_notrace_interp( vm );
      lh[i].terminal = 1;
      continue;
    }

    lh[i].prog     = pe;
    lh[i].entry_cu = vm->cu;
    lh[i].seg_base = seg_cursor;
    lh[i].seg_cnt  = vm->input_mem_regions_cnt;
    seg_cursor    += vm->input_mem_regions_cnt;

    uint wr_lo = UINT32_MAX, wr_hi = 0U;
    int  arena_fit = 1;

    for( uint r = 0U; r < vm->input_mem_regions_cnt; r++ ) {
      fd_vm_input_region_t const * hreg = &vm->input_mem_regions[r];
      uint const cur_sz = hreg->region_sz;
      ulong res_ul      = hreg->address_space_reserved > (ulong)cur_sz ? hreg->address_space_reserved : (ulong)cur_sz;
      if( res_ul > (ulong)FD_RUNTIME_ACC_SZ_MAX + 16384UL ) res_ul = (ulong)FD_RUNTIME_ACC_SZ_MAX + 16384UL;
      uint const res_sz = hreg->is_writable ? (uint)res_ul : cur_sz;

      uint aoff = 0U;
      if( !hreg->is_writable && cur_sz > 0U ) {
        ulong slot = ((hreg->haddr >> 4) ^ ((ulong)cur_sz * 0x9e3779b1UL)) & 2047UL;
        int found = 0;
        for( uint pr = 0U; pr < 8U; pr++ ) {
          ulong idx = (slot + pr) & 2047UL;
          if( ro_dedup[idx].haddr == hreg->haddr && ro_dedup[idx].sz >= cur_sz ) {
            aoff  = ro_dedup[idx].arena_off;
            found = 1;
            break;
          }
          if( ro_dedup[idx].haddr == 0UL ) {
            arena_cursor = (arena_cursor + 15UL) & ~15UL;
            if( arena_cursor + cur_sz > VM_GPU_INPUT_ARENA_BYTES ) { arena_fit = 0; break; }
            aoff = (uint)arena_cursor;
            memcpy( input_arena + aoff, (void const *)hreg->haddr, cur_sz );
            arena_cursor += cur_sz;
            ro_dedup[idx].haddr     = hreg->haddr;
            ro_dedup[idx].sz        = cur_sz;
            ro_dedup[idx].arena_off = aoff;
            found = 1;
            break;
          }
        }
        if( !arena_fit ) break;
        if( !found ) {
          arena_cursor = (arena_cursor + 15UL) & ~15UL;
          if( arena_cursor + cur_sz > VM_GPU_INPUT_ARENA_BYTES ) { arena_fit = 0; break; }
          aoff = (uint)arena_cursor;
          memcpy( input_arena + aoff, (void const *)hreg->haddr, cur_sz );
          arena_cursor += cur_sz;
        }
      } else if( hreg->is_writable ) {
        /* 64-byte align every writable region so zero words or dirty bits are shared across lanes! */
        arena_cursor = (arena_cursor + 63UL) & ~63UL;
        uint alloc_bytes = ((res_sz + 63U) & ~63U);
        if( alloc_bytes < 64U ) alloc_bytes = 64U;
        if( arena_cursor + alloc_bytes > VM_GPU_INPUT_ARENA_BYTES ) { arena_fit = 0; break; }
        aoff = (uint)arena_cursor;
        if( cur_sz > 0U ) memcpy( input_arena + aoff, (void const *)hreg->haddr, cur_sz );
        arena_cursor += alloc_bytes;
        if( aoff < wr_lo ) wr_lo = aoff;
        if( aoff + alloc_bytes > wr_hi ) wr_hi = aoff + alloc_bytes;
      }

      seg_table[ lh[i].seg_base + r ] = (fd_vm_gpu_seg_t){
        .vaddr_offset   = (uint)hreg->vaddr_offset,
        .cur_region_sz  = cur_sz,
        .arena_byte_off = aoff,
        .flags_res_sz   = (hreg->is_writable ? 0x80000000U : 0U) | (res_sz & 0x7fffffffU)
      };
    }

    if( FD_UNLIKELY( !arena_fit ) ) {
      out_vm_errs[i] = fd_vm_exec_notrace_interp( vm );
      lh[i].terminal = 1;
      continue;
    }

    lh[i].arena_wr_start = (wr_lo == UINT32_MAX) ? 0U : wr_lo;
    lh[i].arena_wr_end   = wr_hi;

    fd_vm_gpu_lane_t * ln = &lane_table[i];
    memset( ln, 0, sizeof(*ln) );
    for( uint k = 0U; k < 11U; k++ ) ln->reg[k] = vm->reg[k];
    ln->pc                 = (uint)vm->pc;
    ln->status             = FD_VM_GPU_STATUS_RUNNING;
    ln->ic                 = vm->ic;
    ln->cu                 = vm->cu;
    ln->frame_cnt          = (uint)vm->frame_cnt;
    ln->frame_max          = (uint)FD_VM_STACK_FRAME_MAX;
    ln->stack_frame_sz     = (uint)vm->stack_frame_sz;
    ln->heap_sz            = (uint)vm->heap_sz;
    ln->heap_max           = (uint)vm->heap_max;
    ln->prog_insn_base     = pe->insn_base;
    ln->prog_text_cnt      = pe->text_cnt;
    ln->prog_text_off      = pe->text_off;
    ln->prog_entry_pc      = pe->entry_pc;
    ln->prog_ro_woff       = pe->ro_woff;
    ln->prog_ro_len        = pe->rodata_sz;
    ln->sbpf_version       = pe->sbpf_version;
    ln->seg_base           = lh[i].seg_base;
    ln->seg_cnt            = lh[i].seg_cnt;

    uint lflags = 0U;
    if( vm->is_deprecated )               lflags |= FD_VM_GPU_LANE_FLAG_DEPRECATED;
    if( fd_vm_is_check_align_enabled(vm) ) lflags |= FD_VM_GPU_LANE_FLAG_CHECK_ALIGN;
    if( vm->instr_ctx ) {
      lflags |= FD_VM_GPU_LANE_FLAG_HAS_CTX;
      if( vm->instr_ctx->runtime ) {
        ln->instr_stack_height = (uint)vm->instr_ctx->runtime->instr.stack_sz;
        if( vm->instr_ctx->runtime->log.log_collector &&
            !vm->instr_ctx->runtime->log.log_collector->disabled ) {
          lflags |= FD_VM_GPU_LANE_FLAG_LOG_ENABLED;
        }
      }
      if( vm->instr_ctx->txn_out ) {
        long rem_g = fd_long_sat_sub( FD_MAX_ACCOUNT_DATA_GROWTH_PER_TRANSACTION,
                                      vm->instr_ctx->txn_out->details.accounts_resize_delta );
        ln->rem_resize_growth = rem_g > 0L ? (ulong)rem_g : 0UL;
        ln->return_data_len   = (uint)vm->instr_ctx->txn_out->details.return_data.len;
      }
      memcpy( ln->self_prog_id, pe->prog_pubkey, 32UL );
    } else {
      ln->rem_resize_growth = (ulong)FD_MAX_ACCOUNT_DATA_GROWTH_PER_TRANSACTION;
    }
    ln->flags = lflags;

    /* Upload any non-zero initial stack/heap/return_data (e.g. unit tests or post-CPI return data) */
    int has_init_rd = (ln->return_data_len > 0U && vm->instr_ctx && vm->instr_ctx->txn_out);
    if( vm->stack_clean > 0UL || vm->heap_clean > 0UL || vm->frame_cnt > 0UL || has_init_rd ) {
      uchar * stg = (uchar *)g_vm_gpu.scratch_stg.map;
      ulong   cur = 0UL;
      ulong const st_sz = (vm->stack_clean + 3UL) & ~3UL;
      ulong const hp_sz = (vm->heap_clean  + 3UL) & ~3UL;
      if( st_sz ) { memcpy( stg + cur, vm->stack, st_sz ); cur += st_sz; }
      if( hp_sz ) { memcpy( stg + cur, vm->heap,  hp_sz ); cur += hp_sz; }
      if( vm->frame_cnt > 0UL ) {
        uint * sh_dst = (uint *)(stg + cur);
        for( ulong f = 0UL; f < vm->frame_cnt; f++ ) {
          memcpy( &sh_dst[f * 12UL + 0UL], &vm->shadow[f].r6,  8UL );
          memcpy( &sh_dst[f * 12UL + 2UL], &vm->shadow[f].r7,  8UL );
          memcpy( &sh_dst[f * 12UL + 4UL], &vm->shadow[f].r8,  8UL );
          memcpy( &sh_dst[f * 12UL + 6UL], &vm->shadow[f].r9,  8UL );
          memcpy( &sh_dst[f * 12UL + 8UL], &vm->shadow[f].r10, 8UL );
          sh_dst[f * 12UL + 10UL] = (uint)vm->shadow[f].pc;
          sh_dst[f * 12UL + 11UL] = 0U;
        }
        cur += vm->frame_cnt * 12UL * sizeof(uint);
      }
      if( has_init_rd ) {
        uchar * rd_dst = stg + cur;
        memcpy( rd_dst,      vm->instr_ctx->txn_out->details.return_data.program_id.uc, 32UL );
        memcpy( rd_dst + 32, vm->instr_ctx->txn_out->details.return_data.data,          1024UL );
      }
      (void)sync_lane_scratch_dma( i, 1, st_sz, hp_sz, vm->frame_cnt, has_init_rd );
    }
  }

  __atomic_fetch_add( &g_vm_gpu.stats.host_setup_ns, vm_gpu_now_ns() - t_wall0, __ATOMIC_RELAXED );

  /* Continuation loop: runs GPU Wave32 dispatches + Yield-to-Host RPC until all lanes halt */
  for(;;) {
    ulong const dirty_bmap_bytes = (((arena_cursor + 63UL) >> 6) + 31UL) / 32UL * 4UL;
    ulong const dirty_fill_bytes = dirty_bmap_bytes ? ((dirty_bmap_bytes + 3UL) & ~3UL) : 4UL;

    uint active_cnt = 0U;
    for( uint i = 0U; i < (uint)vm_cnt; i++ ) {
      if( !lh[i].terminal && lane_table[i].status == FD_VM_GPU_STATUS_RUNNING ) active_cnt++;
    }
    if( !active_cnt ) break;

    VkCommandBufferBeginInfo bi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO };
    if( g_vm_gpu.vk.BeginCommandBuffer( g_vm_gpu.cmd, &bi ) != VK_SUCCESS ) {
      pthread_mutex_unlock( &g_vm_gpu.exec_mu );
      return -1;
    }

    g_vm_gpu.vk.CmdResetQueryPool( g_vm_gpu.cmd, g_vm_gpu.query_pool, 0U, 2U );
    g_vm_gpu.vk.CmdFillBuffer( g_vm_gpu.cmd, g_vm_gpu.dirty_dev.handle, 0U, dirty_fill_bytes, 0U );

    VkMemoryBarrier mb_in = {
      .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_HOST_WRITE_BIT | VK_ACCESS_TRANSFER_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_SHADER_READ_BIT | VK_ACCESS_SHADER_WRITE_BIT
    };
    g_vm_gpu.vk.CmdPipelineBarrier( g_vm_gpu.cmd,
                                    VK_PIPELINE_STAGE_HOST_BIT | VK_PIPELINE_STAGE_TRANSFER_BIT,
                                    VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                                    0U, 1U, &mb_in, 0U, NULL, 0U, NULL );

    g_vm_gpu.vk.CmdWriteTimestamp( g_vm_gpu.cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT, g_vm_gpu.query_pool, 0U );
    g_vm_gpu.vk.CmdBindDescriptorSets( g_vm_gpu.cmd, VK_PIPELINE_BIND_POINT_COMPUTE,
                                       g_vm_gpu.pipe_layout, 0U, 1U, &g_vm_gpu.desc_set, 0U, NULL );

    /* Dispatch contiguous Wave32 spans on Tier-1 Mesa RADV ACO pipeline when hot,
       or Tier-0 pre-decoded Wave32 sbpf_vm.comp when cold/mixed! */
    uint w_base = 0U;
    while( w_base < (uint)vm_cnt ) {
      uint w_end = w_base + 32U;
      if( w_end > (uint)vm_cnt ) w_end = (uint)vm_cnt;

      VkPipeline hot_pipe = VK_NULL_HANDLE;
      int all_same_hot = 1;
      int any_running  = 0;
      for( uint k = w_base; k < w_end; k++ ) {
        if( lh[k].terminal || lane_table[k].status != FD_VM_GPU_STATUS_RUNNING ) continue;
        any_running = 1;
        VkPipeline p = lh[k].prog ? __atomic_load_n( &lh[k].prog->tier1_pipe, __ATOMIC_ACQUIRE ) : VK_NULL_HANDLE;
        if( p == VK_NULL_HANDLE ) { all_same_hot = 0; break; }
        if( hot_pipe == VK_NULL_HANDLE ) hot_pipe = p;
        else if( hot_pipe != p )         { all_same_hot = 0; break; }
      }

      if( any_running ) {
        VkPipeline chosen = (all_same_hot && hot_pipe != VK_NULL_HANDLE) ? hot_pipe : g_vm_gpu.tier0_pipe;
        /* Coalesce consecutive Wave32s sharing the same chosen VkPipeline */
        uint span_end = w_end;
        while( span_end < (uint)vm_cnt ) {
          uint nw_end = span_end + 32U;
          if( nw_end > (uint)vm_cnt ) nw_end = (uint)vm_cnt;
          VkPipeline np = VK_NULL_HANDLE;
          int nsame = 1, nrun = 0;
          for( uint k = span_end; k < nw_end; k++ ) {
            if( lh[k].terminal || lane_table[k].status != FD_VM_GPU_STATUS_RUNNING ) continue;
            nrun = 1;
            VkPipeline p = lh[k].prog ? __atomic_load_n( &lh[k].prog->tier1_pipe, __ATOMIC_ACQUIRE ) : VK_NULL_HANDLE;
            if( p == VK_NULL_HANDLE ) { nsame = 0; break; }
            if( np == VK_NULL_HANDLE ) np = p;
            else if( np != p )         { nsame = 0; break; }
          }
          VkPipeline nchosen = !nrun ? chosen : ((nsame && np != VK_NULL_HANDLE) ? np : g_vm_gpu.tier0_pipe);
          if( nchosen != chosen ) break;
          span_end = nw_end;
        }

        uint n_wgs = (span_end - w_base + 31U) / 32U;
        g_vm_gpu.vk.CmdBindPipeline( g_vm_gpu.cmd, VK_PIPELINE_BIND_POINT_COMPUTE, chosen );
        fd_vm_gpu_push_t pc = { .lane_cnt = span_end, .lane_first = w_base, .max_steps = 0U, .flags = 0U };
        g_vm_gpu.vk.CmdPushConstants( g_vm_gpu.cmd, g_vm_gpu.pipe_layout, VK_SHADER_STAGE_COMPUTE_BIT, 0U, sizeof(pc), &pc );
        g_vm_gpu.vk.CmdDispatch( g_vm_gpu.cmd, n_wgs, 1U, 1U );

        ulong ran_in_span = 0UL;
        for( uint k = w_base; k < span_end; k++ ) {
          if( !lh[k].terminal && lane_table[k].status == FD_VM_GPU_STATUS_RUNNING ) ran_in_span++;
        }
        if( chosen != g_vm_gpu.tier0_pipe ) {
          __atomic_fetch_add( &g_vm_gpu.stats.tier1_aco_invocations, ran_in_span, __ATOMIC_RELAXED );
        } else {
          __atomic_fetch_add( &g_vm_gpu.stats.tier0_invocations,     ran_in_span, __ATOMIC_RELAXED );
        }
        w_base = span_end;
      } else {
        w_base = w_end;
      }
    }

    g_vm_gpu.vk.CmdWriteTimestamp( g_vm_gpu.cmd, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, g_vm_gpu.query_pool, 1U );

    VkMemoryBarrier mb_out = {
      .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT | VK_ACCESS_HOST_READ_BIT
    };
    g_vm_gpu.vk.CmdPipelineBarrier( g_vm_gpu.cmd, VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
                                    VK_PIPELINE_STAGE_TRANSFER_BIT | VK_PIPELINE_STAGE_HOST_BIT,
                                    0U, 1U, &mb_out, 0U, NULL, 0U, NULL );

    VkBufferCopy cp_dirty = { 0U, 0U, dirty_fill_bytes };
    g_vm_gpu.vk.CmdCopyBuffer( g_vm_gpu.cmd, g_vm_gpu.dirty_dev.handle, g_vm_gpu.dirty_rb.handle, 1U, &cp_dirty );

    VkBufferCopy cp_lanes = {
      .srcOffset = (VkDeviceSize)FD_VM_GPU_SYSVAR_AREA_WORDS * 4U,
      .dstOffset = (VkDeviceSize)FD_VM_GPU_SYSVAR_AREA_WORDS * 4U,
      .size      = (VkDeviceSize)vm_cnt * sizeof(fd_vm_gpu_lane_t)
    };
    g_vm_gpu.vk.CmdCopyBuffer( g_vm_gpu.cmd, g_vm_gpu.lane_dev.handle, g_vm_gpu.lane_rb.handle, 1U, &cp_lanes );

    if( seg_cursor > 0U ) {
      VkBufferCopy cp_segs = { 0U, 0U, (VkDeviceSize)seg_cursor * sizeof(fd_vm_gpu_seg_t) };
      g_vm_gpu.vk.CmdCopyBuffer( g_vm_gpu.cmd, g_vm_gpu.seg_dev.handle, g_vm_gpu.seg_rb.handle, 1U, &cp_segs );
    }

    VkMemoryBarrier mb_host = {
      .sType         = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
      .srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
      .dstAccessMask = VK_ACCESS_HOST_READ_BIT
    };
    g_vm_gpu.vk.CmdPipelineBarrier( g_vm_gpu.cmd, VK_PIPELINE_STAGE_TRANSFER_BIT,
                                    VK_PIPELINE_STAGE_HOST_BIT, 0U, 1U, &mb_host, 0U, NULL, 0U, NULL );

    if( g_vm_gpu.vk.EndCommandBuffer( g_vm_gpu.cmd ) != VK_SUCCESS ) {
      pthread_mutex_unlock( &g_vm_gpu.exec_mu );
      return -1;
    }

    VkSubmitInfo si = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1U, .pCommandBuffers = &g_vm_gpu.cmd };
    __atomic_fetch_add( &g_vm_gpu.stats.queue_submits, 1UL, __ATOMIC_RELAXED );
    if( g_vm_gpu.vk.QueueSubmit( g_vm_gpu.queue, 1U, &si, VK_NULL_HANDLE ) != VK_SUCCESS ||
        g_vm_gpu.vk.QueueWaitIdle( g_vm_gpu.queue ) != VK_SUCCESS ) {
      pthread_mutex_unlock( &g_vm_gpu.exec_mu );
      return -1;
    }

    ulong ts[2] = {0UL, 0UL};
    g_vm_gpu.vk.GetQueryPoolResults( g_vm_gpu.device, g_vm_gpu.query_pool, 0U, 2U, sizeof(ts), ts, sizeof(ulong),
                                     VK_QUERY_RESULT_64_BIT | VK_QUERY_RESULT_WAIT_BIT );
    ulong ker_ns = (ulong)((double)((ts[1] - ts[0]) & g_vm_gpu.ts_mask) * (double)g_vm_gpu.props.limits.timestampPeriod);
    __atomic_fetch_add( &g_vm_gpu.stats.gpu_dispatches, 1UL,    __ATOMIC_RELAXED );
    __atomic_fetch_add( &g_vm_gpu.stats.gpu_kernel_ns,  ker_ns, __ATOMIC_RELAXED );

    fd_vm_gpu_lane_t const * rb_lanes = (fd_vm_gpu_lane_t const *)((uint const *)g_vm_gpu.lane_rb.map + FD_VM_GPU_SYSVAR_AREA_WORDS);
    fd_vm_gpu_seg_t const *  rb_segs  = (fd_vm_gpu_seg_t const *)g_vm_gpu.seg_rb.map;
    uint const *             rb_dirty = (uint const *)g_vm_gpu.dirty_rb.map;

    /* Process completed & yielded lanes */
    for( uint i = 0U; i < (uint)vm_cnt; i++ ) {
      if( lh[i].terminal ) continue;

      fd_vm_t *          vm = vms[i];
      fd_vm_gpu_lane_t   ln = rb_lanes[i];
      lane_table[i]         = ln;

      /* Flush dirty 64B input cache lines & any in-VRAM AccountInfo::realloc */
      flush_dirty_input_to_vm( vm, &lh[i], &ln, rb_segs, rb_dirty, input_arena );
      ln.resize_delta_added = 0UL;
      lane_table[i].resize_delta_added = 0UL;

      /* Sync registers & core VM counters */
      for( uint k = 0U; k < 11U; k++ ) vm->reg[k] = ln.reg[k];
      vm->pc        = (ulong)ln.pc;
      vm->ic        = ln.ic;
      vm->cu        = ln.cu;
      vm->frame_cnt = (ulong)ln.frame_cnt;
      vm->heap_sz   = (ulong)ln.heap_sz;

      /* Sync return_data if modified in VRAM */
      if( ln.return_data_dirty && vm->instr_ctx && vm->instr_ctx->txn_out ) {
        if( sync_lane_scratch_dma( i, 0, 0UL, 0UL, 0UL, 1 ) == 0 ) {
          uchar const * rd_src = (uchar const *)g_vm_gpu.scratch_stg.map;
          memcpy( vm->instr_ctx->txn_out->details.return_data.program_id.uc, rd_src, 32UL );
          if( ln.return_data_len > 0U && ln.return_data_len <= 1024U ) {
            memcpy( vm->instr_ctx->txn_out->details.return_data.data, rd_src + 32UL, ln.return_data_len );
          }
          vm->instr_ctx->txn_out->details.return_data.len = (ulong)ln.return_data_len;
        }
        lane_table[i].return_data_dirty = 0U;
      }

      if( ln.status == FD_VM_GPU_STATUS_YIELD_SYSCALL ||
          ln.status == FD_VM_GPU_STATUS_YIELD_CPI ) {
        /* First-Class Continuation Yield-to-Host RPC:
           DMA active stack, heap, and shadow call frames to fd_vm_t, run
           Firedancer's real C syscall / CPI handler, re-sync modified state,
           and resume GPU execution at pc + 1! */
        ulong const st_sync = FD_VM_SBPF_MANUAL_STACK_FRAME_BUMP( vm->sbpf_version )
          ? FD_VM_STACK_MAX
          : fd_ulong_min( FD_VM_STACK_MAX, ((ulong)ln.frame_cnt + 2UL) * 4096UL );
        ulong const hp_sync = fd_ulong_min( vm->heap_max, FD_VM_HEAP_MAX );
        fd_vm_stack_grow( vm, FD_VM_STACK_MAX );
        if( vm->heap_max > 0UL ) fd_vm_heap_grow( vm, vm->heap_max );

        if( sync_lane_scratch_dma( i, 0, st_sync, hp_sync, ln.frame_cnt, 0 ) == 0 ) {
          uchar const * stg = (uchar const *)g_vm_gpu.scratch_stg.map;
          ulong cur = 0UL;
          ulong const st_al = (st_sync + 3UL) & ~3UL;
          ulong const hp_al = (hp_sync + 3UL) & ~3UL;
          if( st_al ) { memcpy( vm->stack, stg + cur, st_al ); cur += st_al; }
          if( hp_al ) { memcpy( vm->heap,  stg + cur, hp_al ); cur += hp_al; }
          if( ln.frame_cnt > 0U ) {
            uint const * sh_src = (uint const *)(stg + cur);
            for( uint f = 0U; f < ln.frame_cnt; f++ ) {
              memcpy( &vm->shadow[f].r6,  &sh_src[f * 12U + 0U], 8UL );
              memcpy( &vm->shadow[f].r7,  &sh_src[f * 12U + 2U], 8UL );
              memcpy( &vm->shadow[f].r8,  &sh_src[f * 12U + 4U], 8UL );
              memcpy( &vm->shadow[f].r9,  &sh_src[f * 12U + 6U], 8UL );
              memcpy( &vm->shadow[f].r10, &sh_src[f * 12U + 8U], 8UL );
              vm->shadow[f].pc = (ulong)sh_src[f * 12U + 10U];
            }
          }
        }
        fd_vm_mem_cfg( vm );

        if( ln.status == FD_VM_GPU_STATUS_YIELD_CPI ) {
          __atomic_fetch_add( &g_vm_gpu.stats.host_cpi_yields, 1UL, __ATOMIC_RELAXED );
        } else {
          __atomic_fetch_add( &g_vm_gpu.stats.host_syscall_yields, 1UL, __ATOMIC_RELAXED );
        }

        fd_vm_syscall_t const * sc = fd_vm_syscall_query( ln.yield_sys_imm, vm->syscall_set );
        if( FD_UNLIKELY( !sc ) ) {
          out_vm_errs[i] = FD_VM_ERR_EBPF_UNSUPPORTED_INSTRUCTION;
          lh[i].terminal = 1;
          record_program_heat( lh[i].prog, lh[i].entry_cu >= vm->cu ? (lh[i].entry_cu - vm->cu) : lh[i].entry_cu );
          continue;
        }

        ulong const ic_save = vm->ic;
        ulong const fc_save = vm->frame_cnt;
        ulong const pre_cu  = vm->cu;

        int   serr;
        ulong t_y0 = vm_gpu_now_ns();
        /* Host C handler.  A CPI runs its callee on the CPU backend: the
           GPU batch is suspended here, so nested programs never re-enter it. */
        serr = sc->func( vm, vm->reg[1], vm->reg[2], vm->reg[3], vm->reg[4], vm->reg[5] );
        __atomic_fetch_add( &g_vm_gpu.stats.host_yield_ns, vm_gpu_now_ns() - t_y0, __ATOMIC_RELAXED );

        vm->ic        = ic_save;
        vm->frame_cnt = fc_save;
        vm->cu        = fd_ulong_min( vm->cu, pre_cu );

        if( FD_UNLIKELY( serr != 0 ) ) {
          if( serr == FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED ) vm->cu = 0UL;
          out_vm_errs[i] = FD_VM_ERR_EBPF_SYSCALL_ERROR;
          lh[i].terminal = 1;
          record_program_heat( lh[i].prog, lh[i].entry_cu >= vm->cu ? (lh[i].entry_cu - vm->cu) : lh[i].entry_cu );
          continue;
        }

        /* Re-sync updated registers, stack, heap, return_data, and writable accounts back into BAR */
        ulong const st_up = st_sync;
        ulong const hp_up = hp_sync;
        int const   rd_up = (vm->instr_ctx && vm->instr_ctx->txn_out && vm->instr_ctx->txn_out->details.return_data.len > 0UL);
        {
          uchar * stg = (uchar *)g_vm_gpu.scratch_stg.map;
          ulong   cur = 0UL;
          ulong const st_al = (st_up + 3UL) & ~3UL;
          ulong const hp_al = (hp_up + 3UL) & ~3UL;
          if( st_al ) { memcpy( stg + cur, vm->stack, st_al ); cur += st_al; }
          if( hp_al ) { memcpy( stg + cur, vm->heap,  hp_al ); cur += hp_al; }
          if( rd_up ) {
            uchar * rd_dst = stg + cur;
            memcpy( rd_dst,      vm->instr_ctx->txn_out->details.return_data.program_id.uc, 32UL );
            memcpy( rd_dst + 32, vm->instr_ctx->txn_out->details.return_data.data,          1024UL );
          }
          (void)sync_lane_scratch_dma( i, 1, st_up, hp_up, 0UL, rd_up );
        }

        /* Refresh ALL input regions in BAR (including non-caller-owned Token/ATA/System
           accounts mutated, resized 0->N, or Assigned to caller during a CPI!) */
        for( uint r = 0U; r < lh[i].seg_cnt; r++ ) {
          fd_vm_input_region_t const * hreg = &vm->input_mem_regions[r];
          fd_vm_gpu_seg_t *            gseg = &seg_table[ lh[i].seg_base + r ];
          uint const was_wr  = (gseg->flags_res_sz & 0x80000000U) != 0U;
          uint const res_cap = gseg->flags_res_sz & 0x7fffffffU;
          uint const cur_sz  = hreg->region_sz;

          if( was_wr && hreg->is_writable && cur_sz <= res_cap ) {
            gseg->cur_region_sz = cur_sz;
            if( cur_sz > 0U ) {
              memcpy( input_arena + gseg->arena_byte_off, (void const *)hreg->haddr, cur_sz );
            }
          } else if( ln.status == FD_VM_GPU_STATUS_YIELD_CPI ) {
            int const size_or_perm_changed = (cur_sz != gseg->cur_region_sz) ||
                                             ((uint)!!hreg->is_writable != (uint)was_wr);
            int const bytes_changed = (!size_or_perm_changed && cur_sz > 0U)
              ? (memcmp( input_arena + gseg->arena_byte_off, (void const *)hreg->haddr, cur_sz ) != 0)
              : 0;
            if( size_or_perm_changed || bytes_changed ) {
              ulong res_ul = hreg->address_space_reserved > (ulong)cur_sz ? hreg->address_space_reserved : (ulong)cur_sz;
              if( res_ul > (ulong)FD_RUNTIME_ACC_SZ_MAX + 16384UL ) res_ul = (ulong)FD_RUNTIME_ACC_SZ_MAX + 16384UL;
              uint const new_res     = hreg->is_writable ? (uint)res_ul : cur_sz;
              uint const alloc_bytes = (((new_res ? new_res : 64U) + 63U) & ~63U);
              arena_cursor = (arena_cursor + 63UL) & ~63UL;
              if( FD_LIKELY( arena_cursor + alloc_bytes <= VM_GPU_INPUT_ARENA_BYTES ) ) {
                uint const aoff = (uint)arena_cursor;
                if( cur_sz > 0U ) memcpy( input_arena + aoff, (void const *)hreg->haddr, cur_sz );
                arena_cursor += alloc_bytes;
                gseg->cur_region_sz  = cur_sz;
                gseg->arena_byte_off = aoff;
                gseg->flags_res_sz   = (hreg->is_writable ? 0x80000000U : 0U) | (new_res & 0x7fffffffU);
              }
            }
          }
        }

        fd_vm_gpu_lane_t * dst_ln = &lane_table[i];
        for( uint k = 0U; k < 11U; k++ ) dst_ln->reg[k] = vm->reg[k];
        dst_ln->pc      = ln.pc + 1U;
        dst_ln->cu      = vm->cu;
        dst_ln->heap_sz = (uint)vm->heap_sz;
        if( vm->instr_ctx && vm->instr_ctx->txn_out ) {
          long rem_g = fd_long_sat_sub( FD_MAX_ACCOUNT_DATA_GROWTH_PER_TRANSACTION,
                                        vm->instr_ctx->txn_out->details.accounts_resize_delta );
          dst_ln->rem_resize_growth = rem_g > 0L ? (ulong)rem_g : 0UL;
          dst_ln->return_data_len   = (uint)vm->instr_ctx->txn_out->details.return_data.len;
        }
        dst_ln->status = FD_VM_GPU_STATUS_RUNNING;
        continue;
      }

      if( ln.status == FD_VM_GPU_STATUS_RUNNING ) {
        /* Exceeded single-dispatch step quantum; resume seamlessly in next quantum! */
        continue;
      }

      /* Terminal halt or fault */
      if( FD_UNLIKELY( ln.status != FD_VM_GPU_STATUS_OK && getenv( "EMBERDANCER_GPU_DEBUG" ) ) ) {
        ulong raw_ins = (ln.pc < vm->text_cnt && vm->text) ? vm->text[ ln.pc ] : 0UL;
        fprintf( stderr, "gpu_fault lane=%u status=%u pc=%u/%lu ic=%lu cu=%lu ver=%lu toff=%lu ro_sz=%lu segv=0x%lx len=%u type=%u ins=0x%016lx r0=0x%lx r1=0x%lx r10=0x%lx\n",
                 i, ln.status, ln.pc, vm->text_cnt, ln.ic, ln.cu, vm->sbpf_version, vm->text_off, vm->rodata_sz,
                 ln.segv_vaddr, ln.segv_access_len, ln.segv_access_type, raw_ins, ln.reg[0], ln.reg[1], ln.reg[10] );
      }
      out_vm_errs[i] = map_gpu_status_to_vm_err( vm, &ln );
      lh[i].terminal = 1;
      record_program_heat( lh[i].prog, lh[i].entry_cu >= vm->cu ? (lh[i].entry_cu - vm->cu) : lh[i].entry_cu );
    }
  }

  __atomic_fetch_add( &g_vm_gpu.stats.gpu_wall_ns, vm_gpu_now_ns() - t_wall0, __ATOMIC_RELAXED );
  pthread_mutex_unlock( &g_vm_gpu.exec_mu );
  return 0;
}

/* -----------------------------------------------------------------------
   Coroutine-Multiplexed Conflict-Free Wave Executor (fd_vm_gpu_exec_wave)
   ----------------------------------------------------------------------- */

typedef struct {
  int                             initialized;
  ucontext_t                      uctx;
  void *                          stack_mem;
  fd_runtime_t *                  rt;
  fd_txn_out_t *                  txn_out;
  fd_log_collector_t *            log;
  void *                          bpf_join_mem;
  fd_bpf_frames_t *               bpf_frames;

  /* Active wave assignment */
  fd_bank_t *                     bank;
  fd_txn_in_t                     txn_in;
  int                             done;
  int                             detached;
  int                             uncommittable_bail;

  /* Detached writable/readonly account data buffer for this fiber */
  uchar *                         acct_buf;
  ulong                           acct_buf_cap;
  ulong                           acct_buf_used;

  /* Pending VM GPU invocation when paused inside fd_vm_exec_cached */
  int                             waiting_vm;
  fd_vm_t *                       pending_vm;
  struct fd_progcache_rec const * pending_rec;
  int                             vm_result;
} vm_wave_fiber_t;

static struct {
  pthread_mutex_t mu;
  int             pool_ready;
  void *          bpf_shmem;
  ulong           bpf_shmem_sz;
  ucontext_t      sched_ctx;
  vm_wave_fiber_t fibers[ VM_GPU_WAVE_MAX_FIBERS ];
  uint            cur_fiber_idx;
} g_wave_mux = {
  .mu = PTHREAD_MUTEX_INITIALIZER
};

static uchar *
fiber_arena_alloc( vm_wave_fiber_t * f, ulong sz ) {
  ulong aligned = (f->acct_buf_used + 15UL) & ~15UL;
  ulong need    = aligned + (sz ? sz : 16UL);
  if( need > f->acct_buf_cap ) {
    ulong ncap = f->acct_buf_cap ? f->acct_buf_cap * 2UL : (256UL << 10);
    while( ncap < need ) ncap *= 2UL;
    uchar * nb = (uchar *)malloc( ncap );
    if( !nb ) {
      FD_LOG_WARNING(( "fiber_arena_alloc: OOM (%lu bytes); deferring tx to CPU fallback", ncap ));
      return NULL;
    }
    /* Note: only grow BEFORE any pointers into acct_buf are taken, or pre-size! */
    free( f->acct_buf );
    f->acct_buf     = nb;
    f->acct_buf_cap = ncap;
  }
  uchar * p = f->acct_buf + aligned;
  f->acct_buf_used = aligned + sz;
  return p;
}

/* Called right after fd_runtime_pre_execute_check inside a wave fiber:
   snapshots acquired accounts into the fiber's detached buffer and immediately
   releases main_runtime->accdb back to IDLE so all 64 fibers in the sub-wave
   can execute concurrently without holding accdb staging lines! */
static void
wave_fiber_detach_accounts( fd_runtime_t * rt, fd_bank_t * bank, fd_txn_out_t * txn_out ) {
  (void)bank;
  vm_wave_fiber_t * f = &g_wave_mux.fibers[ g_wave_mux.cur_fiber_idx ];
  if( !txn_out->accounts.is_setup ) return;

  if( !txn_out->err.is_committable ) {
    /* Let caller/CPU pool handle uncommittable edge cases cleanly */
    fd_accdb_release_ab( rt->accdb,
                         rt->accounts.account_cnt,    rt->accounts.account,
                         rt->accounts.executable_cnt, rt->accounts.executable );
    rt->accounts.account_cnt    = 0UL;
    rt->accounts.executable_cnt = 0UL;
    txn_out->accounts.is_setup  = 0;
    f->uncommittable_bail       = 1;
    return;
  }

  /* Compute total bytes needed once so f->acct_buf never reallocs mid-copy */
  ulong total_need = 64UL;
  for( ulong i = 0UL; i < rt->accounts.account_cnt; i++ ) {
    fd_acc_t const * a = &rt->accounts.account[i];
    ulong cap = a->_writable ? fd_ulong_max( a->data_len + 8UL * MAX_PERMITTED_DATA_INCREASE, 262144UL ) + 64UL
                             : (a->data_len + 16UL);
    total_need += ((cap + 15UL) & ~15UL);
    if( a->prior_data && a->prior_data_len > 0UL ) {
      total_need += ((a->prior_data_len + 15UL) & ~15UL);
    }
  }
  for( ulong i = 0UL; i < rt->accounts.executable_cnt; i++ ) {
    fd_acc_t const * a = &rt->accounts.executable[i];
    total_need += ((a->data_len + 16UL + 15UL) & ~15UL);
  }

  f->acct_buf_used = 0UL;
  if( total_need > f->acct_buf_cap ) {
    ulong ncap = total_need * 2UL;
    uchar * nb = (uchar *)malloc( ncap );
    if( !nb ) {
      FD_LOG_WARNING(( "wave_fiber_detach_accounts: OOM (%lu); releasing accdb and deferring tx to CPU", ncap ));
      fd_accdb_release_ab( rt->accdb,
                           rt->accounts.account_cnt,    rt->accounts.account,
                           rt->accounts.executable_cnt, rt->accounts.executable );
      rt->accounts.account_cnt    = 0UL;
      rt->accounts.executable_cnt = 0UL;
      txn_out->accounts.is_setup  = 0;
      f->uncommittable_bail       = 1;
      return;
    }
    free( f->acct_buf );
    f->acct_buf     = nb;
    f->acct_buf_cap = ncap;
  }

  /* Save detached copies and release accdb immediately */
  fd_acc_t saved_acc[ MAX_TX_ACCOUNT_LOCKS ];
  fd_acc_t saved_exe[ MAX_TX_ACCOUNT_LOCKS ];
  ulong const acc_cnt = rt->accounts.account_cnt;
  ulong const exe_cnt = rt->accounts.executable_cnt;

  for( ulong i = 0UL; i < acc_cnt; i++ ) {
    fd_acc_t * a = &rt->accounts.account[i];
    saved_acc[i] = *a;
    ulong cap = a->_writable ? fd_ulong_max( a->data_len + 8UL * MAX_PERMITTED_DATA_INCREASE, 262144UL )
                             : a->data_len;
    uchar * dcopy = fiber_arena_alloc( f, cap ? cap : 16UL );
    if( a->data && a->data_len > 0UL ) memcpy( dcopy, a->data, a->data_len );
    if( cap > a->data_len ) memset( dcopy + a->data_len, 0, cap - a->data_len );
    saved_acc[i].data  = dcopy;
    saved_acc[i]._lazy = FD_ACCDB_LAZY_NONE; /* dcopy is ours to write */
    saved_acc[i]._dirty_shift = 0U;

    if( a->prior_data ) {
      uchar * pcopy = fiber_arena_alloc( f, a->prior_data_len ? a->prior_data_len : 16UL );
      if( a->prior_data_len > 0UL ) memcpy( pcopy, a->prior_data, a->prior_data_len );
      saved_acc[i].prior_data = pcopy;
    }
    a->commit = 0;
  }

  for( ulong i = 0UL; i < exe_cnt; i++ ) {
    fd_acc_t * a = &rt->accounts.executable[i];
    saved_exe[i] = *a;
    uchar * dcopy = fiber_arena_alloc( f, a->data_len ? a->data_len : 16UL );
    if( a->data && a->data_len > 0UL ) memcpy( dcopy, a->data, a->data_len );
    saved_exe[i].data = dcopy;
    saved_exe[i].prior_data = dcopy;
    a->commit = 0;
  }

  fd_accdb_release_ab( rt->accdb, acc_cnt, rt->accounts.account, exe_cnt, rt->accounts.executable );

  for( ulong i = 0UL; i < acc_cnt; i++ ) rt->accounts.account[i]    = saved_acc[i];
  for( ulong i = 0UL; i < exe_cnt; i++ ) rt->accounts.executable[i] = saved_exe[i];
  f->detached = 1;
}

static int
wave_fiber_vm_exec_hook( fd_vm_t *                       vm,
                         struct fd_progcache_rec const * rec ) {
  vm_wave_fiber_t * f = &g_wave_mux.fibers[ g_wave_mux.cur_fiber_idx ];
  f->pending_vm  = vm;
  f->pending_rec = rec;
  f->waiting_vm  = 1;
  swapcontext( &f->uctx, &g_wave_mux.sched_ctx );
  return f->vm_result;
}

static void
wave_fiber_entry( uint slot_idx ) {
  vm_wave_fiber_t * f = &g_wave_mux.fibers[ slot_idx ];
  f->txn_out->err.is_committable = 1;
  f->rt->sysvar_bank_seq         = 0UL;
  fd_runtime_prepare_and_execute_txn( f->rt, f->bank, &f->txn_in, f->txn_out );
  f->done = 1;
  setcontext( &g_wave_mux.sched_ctx );
}

static int
ensure_wave_fiber_pool( fd_runtime_t * main_runtime ) {
  if( g_wave_mux.pool_ready ) {
    for( uint i = 0U; i < VM_GPU_WAVE_MAX_FIBERS; i++ ) {
      g_wave_mux.fibers[i].rt->accdb     = main_runtime->accdb;
      g_wave_mux.fibers[i].rt->progcache = main_runtime->progcache;
    }
    return 0;
  }

  ulong const local_cnt  = 1UL;
  ulong const shared_cnt = fd_ulong_max( 528UL, FD_BPF_FRAMES_HELD_CNT( local_cnt ) );
  ulong const shmem_sz   = fd_bpf_frames_shmem_footprint( shared_cnt, VM_GPU_WAVE_MAX_FIBERS, local_cnt );
  if( !shmem_sz ) return -1;

  void * shmem = mmap( NULL, shmem_sz, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0 );
  if( shmem == MAP_FAILED ) return -1;
  if( !fd_bpf_frames_shmem_new( shmem, shared_cnt, VM_GPU_WAVE_MAX_FIBERS, local_cnt ) ) {
    munmap( shmem, shmem_sz );
    return -1;
  }
  g_wave_mux.bpf_shmem    = shmem;
  g_wave_mux.bpf_shmem_sz = shmem_sz;

  for( uint i = 0U; i < VM_GPU_WAVE_MAX_FIBERS; i++ ) {
    vm_wave_fiber_t * f = &g_wave_mux.fibers[i];
    f->stack_mem = mmap( NULL, VM_GPU_FIBER_STACK_SZ, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0 );
    if( f->stack_mem == MAP_FAILED ) { f->stack_mem = NULL; return -1; }

    ulong const rt_map_sz = (sizeof(fd_runtime_t) + 4095UL) & ~4095UL;
    void * rt_m  = mmap( NULL, rt_map_sz, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0 );
    void * out_m = NULL;
    void * log_m = NULL;
    void * bpf_m = NULL;
    if( rt_m == MAP_FAILED ||
        posix_memalign( &out_m, fd_ulong_max( alignof(fd_txn_out_t),       64UL ), sizeof(fd_txn_out_t)       ) != 0 ||
        posix_memalign( &log_m, fd_ulong_max( alignof(fd_log_collector_t), 64UL ), sizeof(fd_log_collector_t) ) != 0 ||
        posix_memalign( &bpf_m, fd_ulong_max( fd_bpf_frames_align(),       64UL ), fd_bpf_frames_footprint()  ) != 0 ) {
      return -1;
    }
    memset( out_m, 0, sizeof(fd_txn_out_t)       );
    memset( log_m, 0, sizeof(fd_log_collector_t) );
    memset( bpf_m, 0, fd_bpf_frames_footprint()  );

    f->bpf_join_mem = bpf_m;
    f->bpf_frames   = fd_bpf_frames_join( bpf_m, shmem );
    if( !f->bpf_frames ) return -1;

    f->rt      = (fd_runtime_t *)rt_m;
    f->txn_out = (fd_txn_out_t *)out_m;
    f->log     = (fd_log_collector_t *)log_m;

    f->rt->accdb          = main_runtime->accdb;
    f->rt->progcache      = main_runtime->progcache;
    f->rt->bpf_frames     = f->bpf_frames;
    f->rt->fuzz.enabled   = 1;
    f->rt->fuzz.reclaim_accounts = 1;
    f->initialized        = 1;
  }
  g_wave_mux.pool_ready = 1;
  return 0;
}

static void
commit_detached_fiber_txn( vm_wave_fiber_t * f ) {
  fd_runtime_t * rt   = f->rt;
  fd_bank_t *    bank = f->bank;
  fd_txn_out_t * out  = f->txn_out;

  /* Re-acquire ONLY the dirty writable accounts (or rollback fee-payer / nonce)
     into accdb right before calling fd_runtime_commit_txn! */
  uchar const * wr_pks[ MAX_TX_ACCOUNT_LOCKS ];
  int           wr_flg[ MAX_TX_ACCOUNT_LOCKS ];
  ushort        tx_idx[ MAX_TX_ACCOUNT_LOCKS ];
  ulong         wr_cnt = 0UL;

  if( !out->err.txn_err ) {
    for( ushort j = 0U; j < out->accounts.cnt; j++ ) {
      if( !out->accounts.is_writable[j] || !out->accounts.touched[j] || !out->accounts.account_acquired[j] ) {
        out->accounts.account_acquired[j] = 0U;
        continue;
      }
      wr_pks[wr_cnt] = out->accounts.keys[j].uc;
      wr_flg[wr_cnt] = 1;
      tx_idx[wr_cnt] = j;
      wr_cnt++;
    }
  } else if( !out->err.is_noop ) {
    for( ushort j = 0U; j < out->accounts.cnt; j++ ) out->accounts.account_acquired[j] = 0U;
    if( out->accounts.nonce_idx_in_txn != ULONG_MAX ) {
      ushort nj = (ushort)out->accounts.nonce_idx_in_txn;
      wr_pks[wr_cnt] = out->accounts.keys[nj].uc;
      wr_flg[wr_cnt] = 1;
      tx_idx[wr_cnt] = nj;
      out->accounts.account_acquired[nj] = 1U;
      wr_cnt++;
    }
    if( out->accounts.nonce_idx_in_txn != FD_FEE_PAYER_TXN_IDX ) {
      wr_pks[wr_cnt] = out->accounts.keys[FD_FEE_PAYER_TXN_IDX].uc;
      wr_flg[wr_cnt] = 1;
      tx_idx[wr_cnt] = FD_FEE_PAYER_TXN_IDX;
      out->accounts.account_acquired[FD_FEE_PAYER_TXN_IDX] = 1U;
      wr_cnt++;
    }
  } else {
    for( ushort j = 0U; j < out->accounts.cnt; j++ ) out->accounts.account_acquired[j] = 0U;
  }

  fd_acc_t staged[ MAX_TX_ACCOUNT_LOCKS ];
  if( wr_cnt > 0UL ) {
    fd_accdb_acquire( rt->accdb, bank->accdb_fork_id, wr_cnt, wr_pks, wr_flg, staged );
    for( ulong d = 0UL; d < wr_cnt; d++ ) {
      ushort j = tx_idx[d];
      fd_acc_t const * det = out->accounts.account[j];
      staged[d].lamports   = det->lamports;
      staged[d].executable = det->executable;
      staged[d].data_len   = det->data_len;
      staged[d].pd_write   = det->pd_write;
      memcpy( staged[d].owner, det->owner, 32UL );
      if( det->data && det->data_len > 0UL ) {
        memcpy( staged[d].data, det->data, det->data_len );
      }
      rt->accounts.account[d]   = staged[d];
      out->accounts.account[j]  = &rt->accounts.account[d];
    }
  }
  rt->accounts.account_cnt    = wr_cnt;
  rt->accounts.executable_cnt = 0UL;
  out->accounts.is_bundle     = 0;

  fd_runtime_commit_txn( rt, bank, &f->txn_in, out );
}

int
fd_vm_gpu_exec_wave( fd_runtime_t *     main_runtime,
                     fd_bank_t *        bank,
                     fd_txn_p_t const * block_txns,
                     uint const *       tx_indices,
                     uint               wave_cnt,
                     int                force_gpu,
                     uchar *            out_handled,
                     int *              out_res,
                     int *              out_exec_err,
                     uint *             out_custom_err,
                     ulong *            out_cu_used ) {
  if( !wave_cnt || !main_runtime || !bank || !block_txns || !tx_indices || !out_handled ) return 0;
  memset( out_handled, 0, (size_t)wave_cnt );

  /* Policy gate, before any GPU state is touched: a non-forced caller only
     gets GPU sBPF execution when it has been opted in explicitly. */
  if( !force_gpu ) {
    static int s_opt_in = -1;
    int opt_in = __atomic_load_n( &s_opt_in, __ATOMIC_RELAXED );
    if( FD_UNLIKELY( opt_in < 0 ) ) {
      char const * e = getenv( "EMBERDANCER_GPU_VM" );
      opt_in = (e && e[0] && strcmp( e, "0" )) ? 1 : 0;
      __atomic_store_n( &s_opt_in, opt_in, __ATOMIC_RELAXED );
    }
    if( !opt_in ) {
      __atomic_fetch_add( &g_vm_gpu.stats.waves_declined, 1UL, __ATOMIC_RELAXED );
      return 0;
    }
  }
  if( !fd_vm_gpu_is_available() ) return 0;

  pthread_mutex_lock( &g_wave_mux.mu );
  if( ensure_wave_fiber_pool( main_runtime ) != 0 ) {
    pthread_mutex_unlock( &g_wave_mux.mu );
    return 0;
  }

  __atomic_fetch_add( &g_vm_gpu.stats.waves_dispatched, 1UL, __ATOMIC_RELAXED );

  int total_handled = 0;
  uint sub_off = 0U;

  while( sub_off < wave_cnt ) {
    uint sub_cnt = wave_cnt - sub_off;
    if( sub_cnt > VM_GPU_WAVE_MAX_FIBERS ) sub_cnt = VM_GPU_WAVE_MAX_FIBERS;

    fd_vm_gpu_tls_exec_hook   = wave_fiber_vm_exec_hook;
    fd_vm_gpu_tls_detach_hook = wave_fiber_detach_accounts;

    for( uint s = 0U; s < sub_cnt; s++ ) {
      vm_wave_fiber_t * f = &g_wave_mux.fibers[s];
      uint tidx = tx_indices[ sub_off + s ];

      f->bank               = bank;
      f->txn_in             = (fd_txn_in_t){ .txn = &block_txns[tidx], .index_in_slot = (ulong)tidx, .bundle = { .is_bundle = 0 } };
      f->done               = 0;
      f->detached           = 0;
      f->uncommittable_bail = 0;
      f->waiting_vm         = 0;
      f->pending_vm         = NULL;
      f->pending_rec        = NULL;

      f->rt->log.log_collector      = f->log;
      f->rt->log.enable_vm_tracing  = 0;
      f->rt->log.tracing_mem        = NULL;
      f->rt->log.dumping_mem        = NULL;
      f->rt->log.capture_ctx        = main_runtime->log.capture_ctx;
      f->rt->log.dump_proto_ctx     = NULL;
      f->rt->log.txn_dump_ctx       = NULL;
      f->rt->status_cache           = main_runtime->status_cache;
      f->rt->metrics.vm_exec_cum_ticks = 0UL;

      getcontext( &f->uctx );
      f->uctx.uc_stack.ss_sp   = f->stack_mem;
      f->uctx.uc_stack.ss_size = VM_GPU_FIBER_STACK_SZ;
      f->uctx.uc_link          = &g_wave_mux.sched_ctx;
      makecontext( &f->uctx, (void (*)(void))wave_fiber_entry, 1, s );

      g_wave_mux.cur_fiber_idx = s;
      swapcontext( &g_wave_mux.sched_ctx, &f->uctx );
    }

    /* Multiplexed GPU Wave32 execution loop across all active fibers (including nested CPIs!) */
    for(;;) {
      fd_vm_t *                       batch_vms [ VM_GPU_WAVE_MAX_FIBERS ];
      struct fd_progcache_rec const * batch_recs[ VM_GPU_WAVE_MAX_FIBERS ];
      int                             batch_errs[ VM_GPU_WAVE_MAX_FIBERS ];
      uint                            batch_fibs[ VM_GPU_WAVE_MAX_FIBERS ];
      ulong                           batch_n = 0UL;

      for( uint s = 0U; s < sub_cnt; s++ ) {
        vm_wave_fiber_t * f = &g_wave_mux.fibers[s];
        if( !f->done && f->waiting_vm ) {
          batch_vms [batch_n] = f->pending_vm;
          batch_recs[batch_n] = f->pending_rec;
          batch_fibs[batch_n] = s;
          batch_n++;
        }
      }
      if( batch_n == 0UL ) break;

      /* Execute all ready sBPF invocations together on the RX 6750 XT! */
      fd_vm_gpu_tls_exec_hook = NULL;
      int gpu_rc = fd_vm_gpu_exec_vms( batch_vms, batch_recs, batch_n, batch_errs );
      fd_vm_gpu_tls_exec_hook = wave_fiber_vm_exec_hook;

      if( FD_UNLIKELY( gpu_rc != 0 ) ) {
        for( ulong b = 0UL; b < batch_n; b++ ) {
          batch_errs[b] = fd_vm_exec_notrace_interp( batch_vms[b] );
        }
      }

      /* Resume each fiber from its completed fd_vm_exec_cached call (if it
         invokes a subsequent top-level instruction or CPI into another sBPF
         program, it will pause again and join the next GPU batch!) */
      for( ulong b = 0UL; b < batch_n; b++ ) {
        uint s = batch_fibs[b];
        vm_wave_fiber_t * f = &g_wave_mux.fibers[s];
        f->waiting_vm = 0;
        f->vm_result  = batch_errs[b];
        g_wave_mux.cur_fiber_idx = s;
        swapcontext( &g_wave_mux.sched_ctx, &f->uctx );
      }
    }

    fd_vm_gpu_tls_exec_hook   = NULL;
    fd_vm_gpu_tls_detach_hook = NULL;

    /* Commit committable transactions in deterministic canonical sub-wave order */
    for( uint s = 0U; s < sub_cnt; s++ ) {
      vm_wave_fiber_t * f = &g_wave_mux.fibers[s];
      uint k = sub_off + s;
      if( f->uncommittable_bail || !f->txn_out->err.is_committable ) {
        if( !f->detached && !f->uncommittable_bail ) {
          fd_runtime_cancel_txn( f->rt, NULL, NULL, f->txn_out );
        }
        out_handled[k] = 0U;
        continue;
      }

      int res           = f->txn_out->err.txn_err;
      int orig_exec_err = f->txn_out->err.exec_err;
      f->txn_out->err.exec_err = res;

      if( f->detached ) {
        commit_detached_fiber_txn( f );
      } else {
        fd_runtime_commit_txn( f->rt, bank, &f->txn_in, f->txn_out );
      }

      if( FD_UNLIKELY( !f->txn_out->err.is_committable ) ) {
        /* Cost-tracker block overflow: handled, uncommittable */
        out_handled[k] = 0U;
        continue;
      }

      out_handled[k] = 1U;
      if( out_res        ) out_res[k]        = res;
      if( out_exec_err   ) out_exec_err[k]   = orig_exec_err;
      if( out_custom_err ) out_custom_err[k] = res ? f->txn_out->err.custom_err : 0U;
      if( out_cu_used    ) {
        out_cu_used[k] = f->txn_out->details.compute_budget.compute_unit_limit -
                         f->txn_out->details.compute_budget.compute_meter;
      }
      total_handled++;
      __atomic_fetch_add( &g_vm_gpu.stats.wave_txns_executed, 1UL, __ATOMIC_RELAXED );
    }

    sub_off += sub_cnt;
  }

  pthread_mutex_unlock( &g_wave_mux.mu );
  return total_handled;
}

void
fd_vm_gpu_get_stats( fd_vm_gpu_stats_t * out_stats ) {
  if( !out_stats ) return;
  (void)fd_vm_gpu_is_available();
  *out_stats = g_vm_gpu.stats;
}

void
fd_vm_gpu_reset_stats( void ) {
  /* Availability and the one-time generic-kernel build cost survive a reset. */
  fd_vm_gpu_stats_t keep = g_vm_gpu.stats;
  memset( &g_vm_gpu.stats, 0, sizeof(g_vm_gpu.stats) );
  g_vm_gpu.stats.available         = keep.available;
  g_vm_gpu.stats.tier0_spv_bytes   = keep.tier0_spv_bytes;
  g_vm_gpu.stats.tier0_glsl_ns     = keep.tier0_glsl_ns;
  g_vm_gpu.stats.tier0_pipeline_ns = keep.tier0_pipeline_ns;
}

#else /* !FD_HAS_VULKAN_HEADERS */

int  fd_vm_gpu_is_available( void ) { return 0; }
int  fd_vm_gpu_exec_wave( fd_runtime_t * main_runtime, fd_bank_t * bank, fd_txn_p_t const * block_txns, uint const * tx_indices, uint wave_cnt, int force_gpu, uchar * out_handled, int * out_res, int * out_exec_err, uint * out_custom_err, ulong * out_cu_used ) {
  (void)main_runtime; (void)bank; (void)block_txns; (void)tx_indices; (void)wave_cnt; (void)force_gpu;
  (void)out_handled; (void)out_res; (void)out_exec_err; (void)out_custom_err; (void)out_cu_used;
  return 0;
}
int  fd_vm_gpu_exec_vms( fd_vm_t * const * vms, struct fd_progcache_rec const ** recs, ulong vm_cnt, int * out_vm_errs ) {
  (void)vms; (void)recs; (void)vm_cnt; (void)out_vm_errs; return -1;
}
void fd_vm_gpu_invalidate_program( uchar const program_pubkey[ static 32 ], ulong slot ) {
  (void)program_pubkey; (void)slot;
}
void fd_vm_gpu_wait_idle( ulong timeout_ms ) { (void)timeout_ms; }
void fd_vm_gpu_get_stats( fd_vm_gpu_stats_t * out_stats ) {
  if( out_stats ) memset( out_stats, 0, sizeof(*out_stats) );
}
void fd_vm_gpu_reset_stats( void ) {}

#endif /* FD_HAS_VULKAN_HEADERS */
