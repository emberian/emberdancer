#ifndef HEADER_fd_src_ballet_gpu_fd_gpu_reedsol_h
#define HEADER_fd_src_ballet_gpu_fd_gpu_reedsol_h

/* fd_gpu_reedsol: Persistent Resizable-BAR Vulkan GPU Solana Turbine Shred
   Reed-Solomon GF(2^8) Erasure Encoder & Erasure Recovery Co-Processor.

   Produces parity shreds and recovers erased data/parity shreds 100.000%
   bit-for-bit identical to Firedancer's CPU fd_reedsol_encode_* and
   fd_reedsol_recover_* across:
     - 32:32 (canonical Solana Turbine FEC set, 160 u8x4 Cantor butterflies)
     - 64:64 (wide Turbine FEC set, 384 u8x4 Cantor butterflies)
     - Arbitrary variable (data_shred_cnt, parity_shred_cnt) in [1..67] x [1..67]
       (up to 134 shreds/set, arbitrary shred_sz >= 32, default 1,228 B Solana shreds),
       including exact FD_REEDSOL_ERR_PARTIAL and FD_REEDSOL_ERR_CORRUPT detection.

   Vendor- & subgroup-general across AMD RDNA Wave32, AMD CDNA/RDNA Wave64,
   and NVIDIA Warp32 (L4, L40S, A100, H100, RTX 3080/4090/5090). */

#include "../reedsol/fd_reedsol.h"
#include "fd_gpu_coproc.h"

#define FD_GPU_REEDSOL_MAX_SHREDS_PER_SET (FD_REEDSOL_DATA_SHREDS_MAX + FD_REEDSOL_PARITY_SHREDS_MAX) /* 134 */
#define FD_GPU_REEDSOL_DEFAULT_SHRED_SZ   (1228UL)

/* On-device std430 FEC set descriptor (88 uint32 words = 352 bytes).
   Matches reedsol_turbine.comp SetDescs binding layout. */
struct __attribute__((aligned(16))) fd_gpu_reedsol_set_desc {
  uint  mode;              /* 0 = fast pow2 32:32/64:64 encode; 1 = general Cantor Pi/FDERIV */
  uint  data_cnt;          /* 1..67 */
  uint  parity_cnt;        /* 1..67 */
  uint  fft_n;             /* 16, 32, 64, 128, or 256 */
  uint  shred_sz;          /* Byte size per shred (>= 32) */
  uint  shred_word_stride; /* 32-word (128B) aligned uint32 stride between shreds in arena */
  uint  base_word_off;     /* Starting uint32 offset of shred 0 in arena */
  uint  lg_n;              /* log2(fft_n) in 4..8 */
  uint  erased_bits[8];    /* 256-bit output erasure mask */
  uint  eff_erased_bits[8];/* 256-bit interpolator exclusion mask (_erased) */
  uchar pi[256];           /* Pi(i) for !_erased[i], 1/Pi'(i) for _erased[i] */
};
typedef struct fd_gpu_reedsol_set_desc fd_gpu_reedsol_set_desc_t;

FD_STATIC_ASSERT( sizeof(fd_gpu_reedsol_set_desc_t) == 352UL, fd_gpu_reedsol_set_desc_layout );

/* Host batch request item for pointer-table encode/recover calls */
struct fd_gpu_reedsol_job {
  ulong         shred_sz;
  ulong         data_shred_cnt;
  ulong         parity_shred_cnt;
  /* For encode: data_shreds[0..data_shred_cnt-1] read, parity_shreds[0..parity_shred_cnt-1] written. */
  uchar const * const * data_shreds;
  uchar       * const * parity_shreds;
  /* For recover: shreds[0..data+parity-1] read/written in place where erased[i] != 0. */
  uchar       * const * shreds;
  uchar const *         erased;
};
typedef struct fd_gpu_reedsol_job fd_gpu_reedsol_job_t;

struct fd_gpu_reedsol_cfg {
  ulong        max_fec_sets;     /* Default: 2048 FEC sets per batch */
  ulong        max_arena_bytes;  /* Default: 256 MiB persistent BAR/staging shred arena */
  int          force_staging;    /* Force HOST_CACHED staging -> DEVICE_LOCAL DMA */
  int          force_wave64;     /* Force requiredSubgroupSize = 64 when hardware supports Wave64 */
  char const * spv_path;         /* Optional override path to reedsol_turbine.spv */
};
typedef struct fd_gpu_reedsol_cfg fd_gpu_reedsol_cfg_t;

struct fd_gpu_reedsol;
typedef struct fd_gpu_reedsol fd_gpu_reedsol_t;

FD_PROTOTYPES_BEGIN

fd_gpu_reedsol_t *
fd_gpu_reedsol_init( fd_gpu_reedsol_cfg_t const * cfg );

void
fd_gpu_reedsol_destroy( fd_gpu_reedsol_t * rs );

char const *
fd_gpu_reedsol_device_name( fd_gpu_reedsol_t const * rs );

int
fd_gpu_reedsol_has_resizable_bar( fd_gpu_reedsol_t const * rs );

uint
fd_gpu_reedsol_subgroup_size( fd_gpu_reedsol_t const * rs );

void
fd_gpu_reedsol_last_stats( fd_gpu_reedsol_t const * rs,
                           fd_gpu_coproc_stats_t *  out_stats );

/* Direct zero-copy BAR / mapped shred arena accessors for in-place Turbine pipelines.
   Caller packs each FEC set s at uint32 word offset base_word_off, with consecutive
   shreds separated by shred_word_stride (multiple of 32 words = 128B cache line),
   populates fd_gpu_reedsol_prepare_encode_desc / fd_gpu_reedsol_prepare_recover_desc
   directly into fd_gpu_reedsol_descs_map(rs), and invokes fd_gpu_reedsol_dispatch_arena
   for zero-memcpy BAR-resident execution. */
fd_gpu_reedsol_set_desc_t *
fd_gpu_reedsol_descs_map( fd_gpu_reedsol_t * rs,
                          ulong *            out_max_sets );

uchar *
fd_gpu_reedsol_arena_map( fd_gpu_reedsol_t * rs,
                          ulong *            out_max_bytes );

int
fd_gpu_reedsol_prepare_encode_desc( fd_gpu_reedsol_set_desc_t * out_desc,
                                    ulong                       data_shred_cnt,
                                    ulong                       parity_shred_cnt,
                                    ulong                       shred_sz,
                                    uint                        shred_word_stride,
                                    uint                        base_word_off );

int
fd_gpu_reedsol_prepare_recover_desc( fd_gpu_reedsol_set_desc_t * out_desc,
                                     ulong                       data_shred_cnt,
                                     ulong                       parity_shred_cnt,
                                     ulong                       shred_sz,
                                     uchar const *               erased,
                                     uint                        shred_word_stride,
                                     uint                        base_word_off );

int
fd_gpu_reedsol_dispatch_arena( fd_gpu_reedsol_t *                rs,
                               fd_gpu_reedsol_set_desc_t const * descs,
                               ulong                             n_sets,
                               ulong                             arena_bytes_used,
                               uint                              max_shred_words,
                               int                               readback_arena,
                               int *                             opt_out_results );

/* High-level batch APIs accepting standard host shred pointer arrays:
   - fd_gpu_reedsol_encode_batch encodes n_sets FEC sets and writes parity_shreds.
   - fd_gpu_reedsol_recover_batch recovers erased shreds across n_sets FEC sets
     and writes per-set FD_REEDSOL_SUCCESS / FD_REEDSOL_ERR_{PARTIAL,CORRUPT} into out_results. */
int
fd_gpu_reedsol_encode_batch( fd_gpu_reedsol_t *          rs,
                             fd_gpu_reedsol_job_t const *jobs,
                             ulong                       n_sets );

int
fd_gpu_reedsol_recover_batch( fd_gpu_reedsol_t *          rs,
                              fd_gpu_reedsol_job_t const *jobs,
                              ulong                       n_sets,
                              int *                       out_results );

/* Precompute the 2,560-byte (640 x uint32) GF(2^8) Cantor basis constant table
   (sbar[8][256], B[256], invB[256]) consumed at binding 0 by reedsol_turbine.comp. */
void
fd_gpu_reedsol_build_const_table( uint out_words[640] );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_gpu_fd_gpu_reedsol_h */
