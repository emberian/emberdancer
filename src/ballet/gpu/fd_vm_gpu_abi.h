#ifndef HEADER_fd_src_ballet_gpu_fd_vm_gpu_abi_h
#define HEADER_fd_src_ballet_gpu_fd_vm_gpu_abi_h

/* Shared C17 <-> GLSL 460 std430 ABI between fd_vm_gpu.c, Tier-0
   sbpf_vm.comp, and Tier-1 Mesa RADV ACO hot-contract shaders. */

#include "../fd_ballet_base.h"

#define FD_VM_GPU_MAX_LANES         (256U)
#define FD_VM_GPU_MAX_SEGS_PER_LANE (1024U)
#define FD_VM_GPU_STACK_BYTES       (256U * 1024U) /* 64 frames x 4 KiB */
#define FD_VM_GPU_HEAP_BYTES        (256U * 1024U) /* dynamic up to 256 KiB */
#define FD_VM_GPU_MAX_FRAMES        (128U)         /* supports 64+ dynamic call depth */
#define FD_VM_GPU_RET_DATA_MAX      (1024U)

/* ScratchArena per-lane layout in 32-bit words (147,456 words = 576 KiB/lane) */
#define FD_VM_GPU_SCRATCH_STACK_WOFF  (     0U) /* 65,536 words (256 KiB) */
#define FD_VM_GPU_SCRATCH_HEAP_WOFF   ( 65536U) /* 65,536 words (256 KiB) */
#define FD_VM_GPU_SCRATCH_SHADOW_WOFF (131072U) /*  1,536 words (128 x 12w) */
#define FD_VM_GPU_SCRATCH_RETDAT_WOFF (132608U) /*    264 words (32B pubkey + 1024B data) */
#define FD_VM_GPU_SCRATCH_LANE_WORDS  (133120U) /* 520 KiB/lane (64-word aligned) */

/* LaneTable layout:
   - Words [0 .. 16384): Live per-slot SysvarHeader & raw bincode sysvar slices (64 KiB)
   - Words [16384 + lane*64 .. ): Per-lane 256-byte (64 x uint32) fd_vm_gpu_lane_t */
#define FD_VM_GPU_SYSVAR_AREA_WORDS   (16384U)
#define FD_VM_GPU_LANE_WORDS          (   64U)

/* Lane flags */
#define FD_VM_GPU_LANE_FLAG_DEPRECATED  (1U << 0)
#define FD_VM_GPU_LANE_FLAG_CHECK_ALIGN (1U << 1)
#define FD_VM_GPU_LANE_FLAG_LOG_ENABLED (1U << 2)
#define FD_VM_GPU_LANE_FLAG_HAS_CTX     (1U << 3)

/* Canonical version-normalized pre-decoded GPU opcodes (w0 & 0xff) */
enum {
  FD_GPU_OP_SIGILL      =  0U,
  FD_GPU_OP_SIGILL_BR   =  1U,

  /* 32-bit ALU (depr = v0/v1/v3 semantics, sext = v2 sign-ext / sub-swap) */
  FD_GPU_OP_ADD32_IMM_DEPR =  2U,
  FD_GPU_OP_ADD32_IMM_SEXT =  3U,
  FD_GPU_OP_ADD32_REG_DEPR =  4U,
  FD_GPU_OP_ADD32_REG_SEXT =  5U,
  FD_GPU_OP_SUB32_IMM_DEPR =  6U,
  FD_GPU_OP_SUB32_IMM_SWAP =  7U,
  FD_GPU_OP_SUB32_REG_DEPR =  8U,
  FD_GPU_OP_SUB32_REG_ZEXT =  9U,
  FD_GPU_OP_MUL32_IMM      = 10U,
  FD_GPU_OP_MUL32_REG      = 11U,
  FD_GPU_OP_DIV32_IMM      = 12U,
  FD_GPU_OP_DIV32_REG      = 13U,
  FD_GPU_OP_OR32_IMM       = 14U,
  FD_GPU_OP_OR32_REG       = 15U,
  FD_GPU_OP_AND32_IMM      = 16U,
  FD_GPU_OP_AND32_REG      = 17U,
  FD_GPU_OP_LSH32_IMM      = 18U,
  FD_GPU_OP_LSH32_REG      = 19U,
  FD_GPU_OP_RSH32_IMM      = 20U,
  FD_GPU_OP_RSH32_REG      = 21U,
  FD_GPU_OP_NEG32          = 22U,
  FD_GPU_OP_MOD32_IMM      = 23U,
  FD_GPU_OP_MOD32_REG      = 24U,
  FD_GPU_OP_XOR32_IMM      = 25U,
  FD_GPU_OP_XOR32_REG      = 26U,
  FD_GPU_OP_MOV32_IMM      = 27U,
  FD_GPU_OP_MOV32_REG_ZEXT = 28U,
  FD_GPU_OP_MOV32_REG_SEXT = 29U,
  FD_GPU_OP_ARSH32_IMM     = 30U,
  FD_GPU_OP_ARSH32_REG     = 31U,
  FD_GPU_OP_END_LE         = 32U,
  FD_GPU_OP_END_BE         = 33U,

  /* 64-bit ALU */
  FD_GPU_OP_ADD64_IMM      = 34U,
  FD_GPU_OP_ADD64_REG      = 35U,
  FD_GPU_OP_SUB64_IMM_DEPR = 36U,
  FD_GPU_OP_SUB64_IMM_SWAP = 37U,
  FD_GPU_OP_SUB64_REG      = 38U,
  FD_GPU_OP_MUL64_IMM      = 39U,
  FD_GPU_OP_MUL64_REG      = 40U,
  FD_GPU_OP_DIV64_IMM      = 41U,
  FD_GPU_OP_DIV64_REG      = 42U,
  FD_GPU_OP_OR64_IMM       = 43U,
  FD_GPU_OP_OR64_REG       = 44U,
  FD_GPU_OP_AND64_IMM      = 45U,
  FD_GPU_OP_AND64_REG      = 46U,
  FD_GPU_OP_LSH64_IMM      = 47U,
  FD_GPU_OP_LSH64_REG      = 48U,
  FD_GPU_OP_RSH64_IMM      = 49U,
  FD_GPU_OP_RSH64_REG      = 50U,
  FD_GPU_OP_NEG64          = 51U,
  FD_GPU_OP_MOD64_IMM      = 52U,
  FD_GPU_OP_MOD64_REG      = 53U,
  FD_GPU_OP_XOR64_IMM      = 54U,
  FD_GPU_OP_XOR64_REG      = 55U,
  FD_GPU_OP_MOV64_IMM      = 56U,
  FD_GPU_OP_MOV64_REG      = 57U,
  FD_GPU_OP_ARSH64_IMM     = 58U,
  FD_GPU_OP_ARSH64_REG     = 59U,
  FD_GPU_OP_LDDW           = 60U,
  FD_GPU_OP_LDDW_HI        = 61U, /* 2nd slot of LDDW (sigill if branched into directly) */
  FD_GPU_OP_HOR64          = 62U,

  /* SBPF V2 PQR (SIMD-0174) */
  FD_GPU_OP_LMUL32_IMM     = 63U,
  FD_GPU_OP_LMUL32_REG     = 64U,
  FD_GPU_OP_UHMUL64_IMM    = 65U,
  FD_GPU_OP_UHMUL64_REG    = 66U,
  FD_GPU_OP_SHMUL64_IMM    = 67U,
  FD_GPU_OP_SHMUL64_REG    = 68U,
  FD_GPU_OP_SDIV32_IMM     = 69U,
  FD_GPU_OP_SDIV32_REG     = 70U,
  FD_GPU_OP_SDIV64_IMM     = 71U,
  FD_GPU_OP_SDIV64_REG     = 72U,
  FD_GPU_OP_SREM32_IMM     = 73U,
  FD_GPU_OP_SREM32_REG     = 74U,
  FD_GPU_OP_SREM64_IMM     = 75U,
  FD_GPU_OP_SREM64_REG     = 76U,

  /* Memory Loads & Stores (unified across V0..V3) */
  FD_GPU_OP_LDXB           = 77U,
  FD_GPU_OP_LDXH           = 78U,
  FD_GPU_OP_LDXW           = 79U,
  FD_GPU_OP_LDXQ           = 80U,
  FD_GPU_OP_STB            = 81U,
  FD_GPU_OP_STH            = 82U,
  FD_GPU_OP_STW            = 83U,
  FD_GPU_OP_STQ            = 84U,
  FD_GPU_OP_STXB           = 85U,
  FD_GPU_OP_STXH           = 86U,
  FD_GPU_OP_STXW           = 87U,
  FD_GPU_OP_STXQ           = 88U,

  /* 64-bit Branches */
  FD_GPU_OP_JA             = 89U,
  FD_GPU_OP_JEQ64_IMM      = 90U,
  FD_GPU_OP_JEQ64_REG      = 91U,
  FD_GPU_OP_JGT64_IMM      = 92U,
  FD_GPU_OP_JGT64_REG      = 93U,
  FD_GPU_OP_JGE64_IMM      = 94U,
  FD_GPU_OP_JGE64_REG      = 95U,
  FD_GPU_OP_JSET64_IMM     = 96U,
  FD_GPU_OP_JSET64_REG     = 97U,
  FD_GPU_OP_JNE64_IMM      = 98U,
  FD_GPU_OP_JNE64_REG      = 99U,
  FD_GPU_OP_JSGT64_IMM     =100U,
  FD_GPU_OP_JSGT64_REG     =101U,
  FD_GPU_OP_JSGE64_IMM     =102U,
  FD_GPU_OP_JSGE64_REG     =103U,
  FD_GPU_OP_JLT64_IMM      =104U,
  FD_GPU_OP_JLT64_REG      =105U,
  FD_GPU_OP_JLE64_IMM      =106U,
  FD_GPU_OP_JLE64_REG      =107U,
  FD_GPU_OP_JSLT64_IMM     =108U,
  FD_GPU_OP_JSLT64_REG     =109U,
  FD_GPU_OP_JSLE64_IMM     =110U,
  FD_GPU_OP_JSLE64_REG     =111U,

  /* 32-bit Branches (SIMD-0377 JMP32 in SBPF V3+) */
  FD_GPU_OP_JEQ32_IMM      =112U,
  FD_GPU_OP_JEQ32_REG      =113U,
  FD_GPU_OP_JGT32_IMM      =114U,
  FD_GPU_OP_JGT32_REG      =115U,
  FD_GPU_OP_JGE32_IMM      =116U,
  FD_GPU_OP_JGE32_REG      =117U,
  FD_GPU_OP_JSET32_IMM     =118U,
  FD_GPU_OP_JSET32_REG     =119U,
  FD_GPU_OP_JNE32_IMM      =120U,
  FD_GPU_OP_JNE32_REG      =121U,
  FD_GPU_OP_JSGT32_IMM     =122U,
  FD_GPU_OP_JSGT32_REG     =123U,
  FD_GPU_OP_JSGE32_IMM     =124U,
  FD_GPU_OP_JSGE32_REG     =125U,
  FD_GPU_OP_JLT32_IMM      =126U,
  FD_GPU_OP_JLT32_REG      =127U,
  FD_GPU_OP_JLE32_IMM      =128U,
  FD_GPU_OP_JLE32_REG      =129U,
  FD_GPU_OP_JSLT32_IMM     =130U,
  FD_GPU_OP_JSLT32_REG     =131U,
  FD_GPU_OP_JSLE32_IMM     =132U,
  FD_GPU_OP_JSLE32_REG     =133U,

  /* Calls & Exit */
  FD_GPU_OP_CALL_LOCAL     =134U, /* Pre-validated target_pc in w3 */
  FD_GPU_OP_CALL_SYSCALL   =135U, /* Canonical FD_GPU_SYS_* in w3, murmur hash in w1 */
  FD_GPU_OP_CALLX_IMM      =136U, /* V0/V1: reg[imm & 15] */
  FD_GPU_OP_CALLX_SRC      =137U, /* V2:    reg[src]      */
  FD_GPU_OP_CALLX_DST      =138U, /* V3:    reg[dst]      */
  FD_GPU_OP_EXIT           =139U
};

/* Canonical GPU syscall IDs stored in fd_vm_gpu_insn_t.target */
enum {
  FD_GPU_SYS_HOST_RPC            =  0U, /* Yield-to-Host continuation RPC (exotic crypto, epoch_stake, etc.) */
  FD_GPU_SYS_CPI_C               =  1U, /* Yield-to-Host / Coroutine Wave CPI (sol_invoke_signed_c) */
  FD_GPU_SYS_CPI_RUST            =  2U, /* Yield-to-Host / Coroutine Wave CPI (sol_invoke_signed_rust) */
  FD_GPU_SYS_MEMCPY              =  3U,
  FD_GPU_SYS_MEMMOVE             =  4U,
  FD_GPU_SYS_MEMSET              =  5U,
  FD_GPU_SYS_MEMCMP              =  6U,
  FD_GPU_SYS_ALLOC_FREE          =  7U,
  FD_GPU_SYS_MULTI3              =  8U,
  FD_GPU_SYS_SHA256              =  9U,
  FD_GPU_SYS_KECCAK256           = 10U,
  FD_GPU_SYS_CREATE_PDA          = 11U,
  FD_GPU_SYS_TRY_FIND_PDA        = 12U,
  FD_GPU_SYS_GET_CLOCK           = 13U,
  FD_GPU_SYS_GET_RENT            = 14U,
  FD_GPU_SYS_GET_EPOCH_SCHED     = 15U,
  FD_GPU_SYS_GET_EPOCH_REWARDS   = 16U,
  FD_GPU_SYS_GET_LAST_RESTART    = 17U,
  FD_GPU_SYS_GET_SYSVAR          = 18U,
  FD_GPU_SYS_SET_RETURN_DATA     = 19U,
  FD_GPU_SYS_GET_RETURN_DATA     = 20U,
  FD_GPU_SYS_GET_STACK_HEIGHT    = 21U,
  FD_GPU_SYS_LOG                 = 22U,
  FD_GPU_SYS_LOG_64              = 23U,
  FD_GPU_SYS_LOG_PUBKEY          = 24U,
  FD_GPU_SYS_LOG_CU              = 25U,
  FD_GPU_SYS_LOG_DATA            = 26U
};

struct __attribute__((aligned(16))) fd_vm_gpu_insn {
  uint w0; /* op | (dst<<8) | (src<<12) | ((uint)(ushort)off << 16) */
  uint w1; /* imm_lo (or raw syscall murmur3 hash) */
  uint w2; /* imm_hi (LDDW / HOR64 / sign-ext hi) */
  uint w3; /* pre-resolved target_pc or FD_GPU_SYS_* */
};
typedef struct fd_vm_gpu_insn fd_vm_gpu_insn_t;

FD_STATIC_ASSERT( sizeof(fd_vm_gpu_insn_t) == 16UL, fd_vm_gpu_insn_layout );

struct __attribute__((aligned(16))) fd_vm_gpu_seg {
  uint vaddr_offset;   /* Offset within 0x400000000 input region */
  uint cur_region_sz;  /* Current mapped size (grows in-VRAM on realloc) */
  uint arena_byte_off; /* Byte offset in InputArena (64B aligned for writable) */
  uint flags_res_sz;   /* bit 31 = is_writable, bits 0..30 = address_space_reserved */
};
typedef struct fd_vm_gpu_seg fd_vm_gpu_seg_t;

FD_STATIC_ASSERT( sizeof(fd_vm_gpu_seg_t) == 16UL, fd_vm_gpu_seg_layout );

/* Live per-slot sysvar snapshot stored at word 0 of LaneTable (64 KiB budget) */
struct __attribute__((aligned(16))) fd_vm_gpu_sysvars {
  uint  valid_mask;      /* bit0=clock, bit1=rent, bit2=sched, bit3=rewards, bit4=restart, bit5=slothashes, bit6=stakehist */
  uint  raw_len[7];      /* byte lengths of raw bincode sysvar accounts 0..6 */
  uint  raw_woff[7];     /* word offsets inside LaneTable[0..16384) of raw bincode data 0..6 */
  uint  _pad0;

  /* Formatted VM-struct representations matching fd_vm_syscall_runtime.c */
  uchar vm_clock[40];          /* 5 x u64 */
  uchar vm_rent[24];           /* u64, f64, u8, pad[7] */
  uchar vm_epoch_sched[40];    /* u64, u64, u8, pad[7], u64, u64 */
  uchar vm_epoch_rewards[96];  /* 96B 16-aligned struct */
  ulong vm_last_restart_slot;
  ulong _pad1;
};
typedef struct fd_vm_gpu_sysvars fd_vm_gpu_sysvars_t;

FD_STATIC_ASSERT( sizeof(fd_vm_gpu_sysvars_t) == 288UL, fd_vm_gpu_sysvars_layout );

/* Per-lane 256-byte (64 x uint32) continuation record at LaneTable[16384 + lane*64] */
struct __attribute__((aligned(16))) fd_vm_gpu_lane {
  ulong reg[11];            /* words  0..21: sBPF r0..r10 */
  uint  pc;                 /* word  22 */
  uint  status;             /* word  23: FD_VM_GPU_STATUS_* */
  ulong ic;                 /* words 24..25 */
  ulong cu;                 /* words 26..27 */
  uint  frame_cnt;          /* word  28 */
  uint  frame_max;          /* word  29 */
  uint  stack_frame_sz;     /* word  30: 4096 (v0/v3) or 0 (v1/v2) */
  uint  heap_sz;            /* word  31 */
  uint  heap_max;           /* word  32 */
  uint  prog_insn_base;     /* word  33 */
  uint  prog_text_cnt;      /* word  34 */
  uint  prog_text_off;      /* word  35 */
  uint  prog_entry_pc;      /* word  36 */
  uint  prog_ro_woff;       /* word  37 */
  uint  prog_ro_len;        /* word  38 */
  uint  sbpf_version;       /* word  39 */
  uint  flags;              /* word  40: FD_VM_GPU_LANE_FLAG_* */
  uint  seg_base;           /* word  41 */
  uint  seg_cnt;            /* word  42 */
  uint  instr_stack_height; /* word  43 */
  ulong rem_resize_growth;  /* words 44..45: remaining per-tx realloc growth budget */
  ulong resize_delta_added; /* words 46..47: bytes of realloc growth added in this run */
  uint  return_data_len;    /* word  48 */
  uint  yield_sys_imm;      /* word  49: syscall murmur3 hash on YIELD_SYSCALL/YIELD_CPI */
  ulong segv_vaddr;         /* words 50..51 */
  uint  segv_access_len;    /* word  52 */
  uint  segv_access_type;   /* word  53 */
  uint  self_prog_id[8];    /* words 54..61: 32-byte current program pubkey */
  uint  return_data_dirty;  /* word  62: 1 if sol_set_return_data ran in VRAM */
  uint  _pad;               /* word  63 */
};
typedef struct fd_vm_gpu_lane fd_vm_gpu_lane_t;

FD_STATIC_ASSERT( sizeof(fd_vm_gpu_lane_t) == 256UL, fd_vm_gpu_lane_layout );

struct fd_vm_gpu_push {
  uint lane_cnt;
  uint lane_first;
  uint max_steps;
  uint flags;
};
typedef struct fd_vm_gpu_push fd_vm_gpu_push_t;

FD_STATIC_ASSERT( sizeof(fd_vm_gpu_push_t) == 16UL, fd_vm_gpu_push_layout );

#endif /* HEADER_fd_src_ballet_gpu_fd_vm_gpu_abi_h */
