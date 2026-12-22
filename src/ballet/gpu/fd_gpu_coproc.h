#ifndef HEADER_fd_src_ballet_gpu_fd_gpu_coproc_h
#define HEADER_fd_src_ballet_gpu_fd_gpu_coproc_h

/* fd_gpu_coproc provides persistent Vulkan 1.3 RDNA 2 Wave32 GPU
   co-processor acceleration for Firedancer / Emberdancer's two primary
   cryptographic walls outside sBPF VM execution:

     1. Out-of-band slot-end Solana Account LtHash accumulation:
        Wave32 parallel BLAKE3-2048B XOF (32 x 64B root counter blocks
        expanded in one Wave32 pass, plus parallel 32 KiB/pass multi-chunk
        Merkle reduction) fused with homomorphic u16x1024 delta reduction.

     2. Upstream batch Ed25519 transaction signature verification:
        Strict Solana / Firedancer fd_ed25519_verify acceptance semantics
        (S < L, small-order torsion rejection, GF(2^255-19) decompression,
        SHA-512(R || A || msg) mod L, precomputed fixed-base comb + LDS
        variable-base double scalar multiplication). */

#include "../lthash/fd_lthash.h"
#include "../ed25519/fd_ed25519.h"

#define FD_GPU_COPROC_SUCCESS      ( 0)
#define FD_GPU_COPROC_ERR_ARGS     (-1)
#define FD_GPU_COPROC_ERR_VULKAN   (-2)
#define FD_GPU_COPROC_ERR_OVERFLOW (-3)

/* Flags for fd_gpu_acct_delta_t.flags */
#define FD_GPU_ACCT_DELTA_POST (1u << 0) /* Add +LtHash(post) mod 2^16 */
#define FD_GPU_ACCT_DELTA_PREV (1u << 1) /* Sub -LtHash(prev) mod 2^16 */

/* Account state modification descriptor (144 bytes = 36 x uint32, 16B aligned).
   Matches the exact std430 layout read by blake3_lthash.comp.
   Accounts with lamports == 0 automatically evaluate to the all-zero
   2048-byte LtHash per Solana's zero-lamport account deletion rule. */
struct __attribute__((aligned(16))) fd_gpu_acct_delta {
  uchar pubkey[32];      /* words  0.. 7 */
  uchar post_owner[32];  /* words  8..15 */
  uchar prev_owner[32];  /* words 16..23 */
  ulong post_lamports;   /* words 24..25 */
  ulong prev_lamports;   /* words 26..27 */
  uint  post_data_off;   /* word  28: byte offset in bound account data arena */
  uint  post_data_len;   /* word  29: byte length of post account data        */
  uint  prev_data_off;   /* word  30: byte offset in bound account data arena */
  uint  prev_data_len;   /* word  31: byte length of prev account data        */
  uint  flags;           /* word  32: FD_GPU_ACCT_DELTA_{POST,PREV}           */
  uchar post_executable; /* word  33 byte 0: normalized via !!post_executable */
  uchar prev_executable; /* word  33 byte 1: normalized via !!prev_executable */
  uchar _pad0[2];        /* word  33 bytes 2..3                               */
  uint  _pad1[2];        /* words 34..35                                      */
};
typedef struct fd_gpu_acct_delta fd_gpu_acct_delta_t;

FD_STATIC_ASSERT( sizeof(fd_gpu_acct_delta_t) == 144UL, fd_gpu_acct_delta_layout );

/* Batch Ed25519 signature verification descriptor (104 bytes = 26 x uint32).
   Matches the exact std430 layout read by ed25519_verify.comp. */
struct __attribute__((aligned(8))) fd_gpu_ed25519_item {
  uchar sig[64];     /* words  0..15: R[32] || S[32] */
  uchar pubkey[32];  /* words 16..23: A[32]          */
  uint  msg_off;     /* word  24: byte offset in msg_arena */
  uint  msg_len;     /* word  25: byte length of message   */
};
typedef struct fd_gpu_ed25519_item fd_gpu_ed25519_item_t;

FD_STATIC_ASSERT( sizeof(fd_gpu_ed25519_item_t) == 104UL, fd_gpu_ed25519_item_layout );

struct fd_gpu_coproc_cfg {
  ulong max_acct_items;      /* Default: 32768  */
  ulong max_acct_arena_sz;   /* Default: 128 MiB */
  ulong max_ed25519_items;   /* Default: 65536  */
  ulong max_msg_arena_sz;    /* Default: 64 MiB */
  int   force_staging;       /* If non-zero, force HOST_CACHED staging -> DEVICE_LOCAL copy even when BAR is available */
  int   force_wave64;        /* If non-zero, select Wave64 (gl_SubgroupSize == 64) when supported by hardware */
  char const * lthash_spv_path;  /* Optional override path to blake3_lthash.spv  */
  char const * ed25519_spv_path; /* Optional override path to ed25519_verify.spv */
};
typedef struct fd_gpu_coproc_cfg fd_gpu_coproc_cfg_t;

struct fd_gpu_coproc_stats {
  double host_upload_ms;   /* Host memcpy into BAR or staging buffer */
  double gpu_upload_ms;    /* GPU DMA transfer time (0 when BAR-resident) */
  double gpu_kernel_ms;    /* Hardware timestamped compute shader time */
  double gpu_readback_ms;  /* GPU DMA readback to HOST_CACHED buffer */
  double gpu_total_ms;     /* Total GPU command buffer time */
  double wall_ms;          /* End-to-end wall clock latency */
};
typedef struct fd_gpu_coproc_stats fd_gpu_coproc_stats_t;

struct fd_gpu_coproc;
typedef struct fd_gpu_coproc fd_gpu_coproc_t;

FD_PROTOTYPES_BEGIN

/* Lifecycle: creates persistent Vulkan 1.3 compute context, Wave32 pipelines,
   precomputed Ed25519 base-point comb tables, and persistent Resizable-BAR
   (or staging-backed) buffers.  Zero allocations occur during batch calls. */
fd_gpu_coproc_t *
fd_gpu_coproc_init( fd_gpu_coproc_cfg_t const * cfg );

void
fd_gpu_coproc_destroy( fd_gpu_coproc_t * gpu );

/* Device capabilities & last-call hardware telemetry */
char const *
fd_gpu_coproc_device_name( fd_gpu_coproc_t const * gpu );

int
fd_gpu_coproc_has_resizable_bar( fd_gpu_coproc_t const * gpu );

uint
fd_gpu_coproc_subgroup_size( fd_gpu_coproc_t const * gpu );

void
fd_gpu_coproc_last_stats( fd_gpu_coproc_t const * gpu,
                          fd_gpu_coproc_stats_t * out_stats );

/* Direct persistent BAR/mapped buffer accessors for zero-copy OOB slot recording.
   When callers populate these mapped regions directly and pass the returned
   pointers into fd_gpu_lthash_accumulate_deltas / fd_gpu_ed25519_verify_batch,
   host->VRAM upload memcpy is automatically skipped (0-copy BAR-resident execution). */
fd_gpu_acct_delta_t *
fd_gpu_coproc_acct_items_map( fd_gpu_coproc_t * gpu,
                              ulong *           out_max_items );

uchar *
fd_gpu_coproc_acct_arena_map( fd_gpu_coproc_t * gpu,
                              ulong *           out_max_bytes );

fd_gpu_ed25519_item_t *
fd_gpu_coproc_ed25519_items_map( fd_gpu_coproc_t * gpu,
                                 ulong *           out_max_items );

uchar *
fd_gpu_coproc_msg_arena_map( fd_gpu_coproc_t * gpu,
                             ulong *           out_max_bytes );

/* Testing hook: makes the next n LtHash / Ed25519 dispatches return
   FD_GPU_COPROC_ERR_VULKAN without touching the device, so callers' CPU
   fallback paths can be exercised on a healthy GPU. */
void
fd_gpu_coproc_inject_failures( fd_gpu_coproc_t * gpu,
                               ulong             n );

/* Bind the flat account byte arena referenced by fd_gpu_acct_delta_t.{post,prev}_data_off.
   If arena points to fd_gpu_coproc_acct_arena_map(gpu), zero bytes are copied on dispatch. */
void
fd_gpu_coproc_bind_acct_arena( fd_gpu_coproc_t * gpu,
                               uchar const *     arena,
                               ulong             arena_sz );

/* API 1: Wave32 BLAKE3-2048B XOF + Homomorphic u16x1024 LtHash Delta Reducer.
   Computes sum_{i=0..n_items-1} (+LtHash(post_i) - LtHash(prev_i)) mod 2^16
   and adds the reduced 2048-byte slot delta into inout_bank_lthash. */
int
fd_gpu_lthash_accumulate_deltas( fd_gpu_coproc_t *           gpu,
                                 fd_gpu_acct_delta_t const * items,
                                 ulong                       n_items,
                                 fd_lthash_value_t *         inout_bank_lthash );

/* API 2: Batch Ed25519 Signature Verifier.
   Verifies n_items (msg, msg_len, sig[64], pubkey[32]) tuples with exact
   fd_ed25519_verify acceptance semantics, writing 1 (valid) or 0 (invalid)
   to out_valid_flags[0..n_items-1]. */
int
fd_gpu_ed25519_verify_batch( fd_gpu_coproc_t *             gpu,
                             fd_gpu_ed25519_item_t const * items,
                             uchar const *                 msg_arena,
                             ulong                         n_items,
                             uchar *                       out_valid_flags );

/* Optional hint for msg_arena byte length when known ahead of time
   (avoids scanning items[0..n_items-1] to compute max(msg_off + msg_len)). */
int
fd_gpu_ed25519_verify_batch_ex( fd_gpu_coproc_t *             gpu,
                                fd_gpu_ed25519_item_t const * items,
                                uchar const *                 msg_arena,
                                ulong                         msg_arena_sz,
                                ulong                         n_items,
                                uchar *                       out_valid_flags );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_gpu_fd_gpu_coproc_h */
