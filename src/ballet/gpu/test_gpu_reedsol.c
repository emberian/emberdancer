#define _POSIX_C_SOURCE 200809L
#include "fd_gpu_reedsol.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK( cond ) do {                                                      \
  if( !(cond) ) {                                                               \
    fprintf( stderr, "CHECK FAILED at %s:%d: %s\n", __FILE__, __LINE__, #cond );\
    exit( 1 );                                                                  \
  }                                                                             \
} while(0)

static double
now_ms( void ) {
  struct timespec ts;
  clock_gettime( CLOCK_MONOTONIC, &ts );
  return 1000.0 * (double)ts.tv_sec + 1e-6 * (double)ts.tv_nsec;
}

static int
cmp_double( void const * a, void const * b ) {
  double x = *(double const *)a;
  double y = *(double const *)b;
  return (x > y) - (x < y);
}

static double
median_ms( double * arr, uint n ) {
  qsort( arr, n, sizeof(double), cmp_double );
  return arr[n / 2U];
}

static inline ulong
xorshift64( ulong * s ) {
  ulong x = *s;
  x ^= x << 13;
  x ^= x >> 7;
  x ^= x << 17;
  *s = x;
  return x;
}

static void
rng_fill( ulong * s, uchar * dst, ulong len ) {
  ulong i = 0UL;
  for( ; i + 8UL <= len; i += 8UL ) {
    ulong v = xorshift64( s );
    memcpy( dst + i, &v, 8UL );
  }
  if( i < len ) {
    ulong v = xorshift64( s );
    memcpy( dst + i, &v, len - i );
  }
}

static void
cpu_encode_one( ulong                 shred_sz,
                ulong                 K,
                ulong                 M,
                uchar const * const * data_ptrs,
                uchar       * const * parity_ptrs ) {
  uchar __attribute__((aligned(FD_REEDSOL_ALIGN))) rs_mem[ FD_REEDSOL_FOOTPRINT ];
  fd_reedsol_t * rs = fd_reedsol_encode_init( rs_mem, shred_sz );
  CHECK( rs != NULL );
  for( ulong d = 0UL; d < K; d++ ) fd_reedsol_encode_add_data_shred( rs, data_ptrs[d] );
  for( ulong p = 0UL; p < M; p++ ) fd_reedsol_encode_add_parity_shred( rs, parity_ptrs[p] );
  fd_reedsol_encode_fini( rs );
}

static int
cpu_recover_one( ulong           shred_sz,
                 ulong           K,
                 ulong           M,
                 uchar * const * shred_ptrs,
                 uchar const *   erased ) {
  uchar __attribute__((aligned(FD_REEDSOL_ALIGN))) rs_mem[ FD_REEDSOL_FOOTPRINT ];
  fd_reedsol_t * rs = fd_reedsol_recover_init( rs_mem, shred_sz );
  CHECK( rs != NULL );
  for( ulong i = 0UL; i < K + M; i++ ) {
    int is_data = (i < K);
    if( erased[i] ) fd_reedsol_recover_add_erased_shred( rs, is_data, shred_ptrs[i] );
    else            fd_reedsol_recover_add_rcvd_shred  ( rs, is_data, shred_ptrs[i] );
  }
  return fd_reedsol_recover_fini( rs );
}

/* ============================================================================
 * Differential Acid Suite vs Firedancer libfd_ballet.a (`fd_reedsol`)
 * ============================================================================ */

static void
run_differential_acid_suite( fd_gpu_reedsol_t * gpu_rs, char const * tag ) {
  ulong rng = 0x501A4A702B14EFECULL;

  /* 1. Matrix of (K, M, shred_sz) encoding + randomized up-to-M erasure recovery */
  struct {
    ulong K;
    ulong M;
    ulong shred_sz;
    ulong n_sets;
  } const cases[] = {
    { 32UL, 32UL, 1228UL, 32UL }, /* Canonical Solana 32:32 Turbine FEC set */
    { 64UL, 64UL, 1228UL, 16UL }, /* Wide 64:64 Turbine FEC set */
    {  1UL,  1UL,   32UL,  8UL }, /* Minimum boundary */
    {  7UL,  9UL,   67UL,  8UL }, /* Odd K, M and non-multiple-of-4 shred_sz */
    { 16UL, 16UL, 1203UL,  8UL }, /* Power-of-2 16:16 with non-word-aligned tail */
    { 19UL, 27UL, 1228UL, 12UL }, /* Arbitrary non-power-of-2 variable (K, M) */
    { 31UL, 33UL, 1228UL,  8UL }, /* Straddling N=32 -> N=64 boundary */
    { 32UL, 64UL, 1228UL,  8UL }, /* Multi-chunk parity continuation (total=96 > N=32) */
    { 50UL, 50UL, 1203UL,  8UL }, /* N=64 + continuation chunk [64..100) + tail bytes */
    { 67UL, 67UL, 1228UL,  8UL }, /* Max Firedancer 67:67 = 134 shreds (N=128..256!) */
  };

  for( ulong c = 0UL; c < sizeof(cases)/sizeof(cases[0]); c++ ) {
    ulong const K        = cases[c].K;
    ulong const M        = cases[c].M;
    ulong const tot      = K + M;
    ulong const shred_sz = cases[c].shred_sz;
    ulong const n_sets   = cases[c].n_sets;

    uchar * cpu_slab = (uchar *)malloc( n_sets * tot * shred_sz );
    uchar * gpu_slab = (uchar *)malloc( n_sets * tot * shred_sz );
    uchar * er_masks = (uchar *)calloc( n_sets * tot, 1UL );
    CHECK( cpu_slab && gpu_slab && er_masks );

    rng_fill( &rng, cpu_slab, n_sets * tot * shred_sz );
    memcpy( gpu_slab, cpu_slab, n_sets * tot * shred_sz );

    uchar const ** data_ptrs_all = (uchar const **)malloc( n_sets * K * sizeof(uchar *) );
    uchar **       par_cpu_all   = (uchar **)malloc( n_sets * M * sizeof(uchar *) );
    uchar **       par_gpu_all   = (uchar **)malloc( n_sets * M * sizeof(uchar *) );
    fd_gpu_reedsol_job_t * jobs  = (fd_gpu_reedsol_job_t *)calloc( n_sets, sizeof(*jobs) );
    CHECK( data_ptrs_all && par_cpu_all && par_gpu_all && jobs );

    for( ulong s = 0UL; s < n_sets; s++ ) {
      uchar * cbase = cpu_slab + s * tot * shred_sz;
      uchar * gbase = gpu_slab + s * tot * shred_sz;
      for( ulong d = 0UL; d < K; d++ ) data_ptrs_all[s * K + d] = cbase + d * shred_sz;
      for( ulong p = 0UL; p < M; p++ ) {
        par_cpu_all[s * M + p] = cbase + (K + p) * shred_sz;
        par_gpu_all[s * M + p] = gbase + (K + p) * shred_sz;
        memset( par_cpu_all[s * M + p], 0xAA, shred_sz );
        memset( par_gpu_all[s * M + p], 0x55, shred_sz );
      }
      cpu_encode_one( shred_sz, K, M, &data_ptrs_all[s * K], &par_cpu_all[s * M] );

      jobs[s] = (fd_gpu_reedsol_job_t){
        .shred_sz         = shred_sz,
        .data_shred_cnt   = K,
        .parity_shred_cnt = M,
        .data_shreds      = &data_ptrs_all[s * K],
        .parity_shreds    = &par_gpu_all[s * M]
      };
    }

    CHECK( fd_gpu_reedsol_encode_batch( gpu_rs, jobs, n_sets ) == FD_GPU_COPROC_SUCCESS );
    CHECK( memcmp( cpu_slab, gpu_slab, n_sets * tot * shred_sz ) == 0 );

    /* Now plant diverse erasure patterns across the n_sets FEC sets and recover! */
    uchar ** rec_cpu_ptrs = (uchar **)malloc( n_sets * tot * sizeof(uchar *) );
    uchar ** rec_gpu_ptrs = (uchar **)malloc( n_sets * tot * sizeof(uchar *) );
    int *    gpu_res      = (int *)calloc( n_sets, sizeof(int) );
    CHECK( rec_cpu_ptrs && rec_gpu_ptrs && gpu_res );

    uchar * ref_truth = (uchar *)malloc( n_sets * tot * shred_sz );
    CHECK( ref_truth != NULL );
    memcpy( ref_truth, cpu_slab, n_sets * tot * shred_sz );

    for( ulong s = 0UL; s < n_sets; s++ ) {
      uchar * er = er_masks + s * tot;
      ulong target_er = 0UL;
      if( s == 0UL ) {
        /* Erase first min(K, M) data shreds */
        target_er = (K < M) ? K : M;
        for( ulong i = 0UL; i < target_er; i++ ) er[i] = 1U;
      } else if( s == 1UL ) {
        /* Erase all M parity shreds */
        for( ulong i = 0UL; i < M; i++ ) er[K + i] = 1U;
      } else if( s == 2UL ) {
        /* Erase maximum M shreds from the front (forces N=256 when K=M=67!) */
        for( ulong i = 0UL; i < M; i++ ) er[i] = 1U;
      } else if( s == 3UL ) {
        /* Zero erasures (pure polynomial consistency check across all K+M shreds) */
      } else {
        /* Random 1..M mixed data + parity erasures */
        target_er = 1UL + (xorshift64( &rng ) % M);
        ulong placed = 0UL;
        while( placed < target_er ) {
          ulong idx = xorshift64( &rng ) % tot;
          if( !er[idx] ) { er[idx] = 1U; placed++; }
        }
      }

      for( ulong i = 0UL; i < tot; i++ ) {
        rec_cpu_ptrs[s * tot + i] = cpu_slab + (s * tot + i) * shred_sz;
        rec_gpu_ptrs[s * tot + i] = gpu_slab + (s * tot + i) * shred_sz;
        if( er[i] ) {
          memset( rec_cpu_ptrs[s * tot + i], 0xDE, shred_sz );
          memset( rec_gpu_ptrs[s * tot + i], 0xAD, shred_sz );
        }
      }

      int crc = cpu_recover_one( shred_sz, K, M, &rec_cpu_ptrs[s * tot], er );
      CHECK( crc == FD_REEDSOL_SUCCESS );

      jobs[s] = (fd_gpu_reedsol_job_t){
        .shred_sz         = shred_sz,
        .data_shred_cnt   = K,
        .parity_shred_cnt = M,
        .shreds           = &rec_gpu_ptrs[s * tot],
        .erased           = er
      };
    }

    CHECK( fd_gpu_reedsol_recover_batch( gpu_rs, jobs, n_sets, gpu_res ) == FD_GPU_COPROC_SUCCESS );
    for( ulong s = 0UL; s < n_sets; s++ ) CHECK( gpu_res[s] == FD_REEDSOL_SUCCESS );
    CHECK( memcmp( cpu_slab, ref_truth, n_sets * tot * shred_sz ) == 0 );
    CHECK( memcmp( gpu_slab, ref_truth, n_sets * tot * shred_sz ) == 0 );

    free( ref_truth );
    free( gpu_res );
    free( rec_gpu_ptrs );
    free( rec_cpu_ptrs );
    free( jobs );
    free( par_gpu_all );
    free( par_cpu_all );
    free( data_ptrs_all );
    free( er_masks );
    free( gpu_slab );
    free( cpu_slab );
  }

  /* 2. Negative / Adversarial Controls:
        - Set 0: M+1 erasures -> FD_REEDSOL_ERR_PARTIAL
        - Set 1: Valid 32:32 set -> FD_REEDSOL_SUCCESS
        - Set 2: 1-bit flip in extra parity shred (1203B tail byte!) -> FD_REEDSOL_ERR_CORRUPT */
  {
    ulong const K = 32UL, M = 32UL, tot = 64UL, sz = 1203UL;
    uchar * slab = (uchar *)malloc( 3UL * tot * sz );
    uchar * er   = (uchar *)calloc( 3UL * tot, 1UL );
    uchar ** ptrs = (uchar **)malloc( 3UL * tot * sizeof(uchar *) );
    CHECK( slab && er && ptrs );
    rng_fill( &rng, slab, 3UL * tot * sz );

    for( ulong s = 0UL; s < 3UL; s++ ) {
      uchar const * dptrs[32];
      uchar *       pptrs[32];
      for( ulong i = 0UL; i < 32UL; i++ ) {
        dptrs[i] = slab + (s * tot + i) * sz;
        pptrs[i] = slab + (s * tot + 32UL + i) * sz;
        ptrs[s * tot + i]        = slab + (s * tot + i) * sz;
        ptrs[s * tot + 32UL + i] = slab + (s * tot + 32UL + i) * sz;
      }
      cpu_encode_one( sz, K, M, dptrs, pptrs );
    }

    /* Set 0: 33 erasures (> 32 parity shreds!) */
    for( ulong i = 0UL; i < 33UL; i++ ) er[0UL * tot + i] = 1U;
    /* Set 1: 16 erasures, clean */
    for( ulong i = 0UL; i < 16UL; i++ ) er[1UL * tot + i * 2UL] = 1U;
    /* Set 2: 10 erasures, plus 1-bit flip in the VERY LAST TAIL BYTE (sz-1 = 1202) of shred 63! */
    for( ulong i = 0UL; i < 10UL; i++ ) er[2UL * tot + i] = 1U;
    ptrs[2UL * tot + 63UL][sz - 1UL] ^= 0x80U;

    fd_gpu_reedsol_job_t jobs[3];
    for( ulong s = 0UL; s < 3UL; s++ ) {
      jobs[s] = (fd_gpu_reedsol_job_t){
        .shred_sz         = sz,
        .data_shred_cnt   = K,
        .parity_shred_cnt = M,
        .shreds           = &ptrs[s * tot],
        .erased           = &er[s * tot]
      };
    }

    int cpu_r0 = cpu_recover_one( sz, K, M, &ptrs[0UL * tot], &er[0UL * tot] );
    int cpu_r2 = cpu_recover_one( sz, K, M, &ptrs[2UL * tot], &er[2UL * tot] );
    CHECK( cpu_r0 == FD_REEDSOL_ERR_PARTIAL );
    CHECK( cpu_r2 == FD_REEDSOL_ERR_CORRUPT );

    int gpu_r[3] = { 99, 99, 99 };
    CHECK( fd_gpu_reedsol_recover_batch( gpu_rs, jobs, 3UL, gpu_r ) == FD_GPU_COPROC_SUCCESS );
    CHECK( gpu_r[0] == FD_REEDSOL_ERR_PARTIAL );
    CHECK( gpu_r[1] == FD_REEDSOL_SUCCESS );
    CHECK( gpu_r[2] == FD_REEDSOL_ERR_CORRUPT );

    free( ptrs );
    free( er );
    free( slab );
  }

  printf( "  [PASS] %s: 10/10 (32:32, 64:64, variable 1:1..67:67, non-aligned 67B/1203B) encode+recover + PARTIAL/CORRUPT negative controls 100.000%% bit-exact with fd_reedsol!\n",
          tag );
}

/* ============================================================================
 * 8-Thread CPU Worker Pool for Apples-to-Apples GFNI/AVX2 Reference Benchmarks
 * ============================================================================ */

typedef struct {
  pthread_barrier_t            bar_start;
  pthread_barrier_t            bar_done;
  int                          shutdown;
  int                          is_recover;
  ulong                        n_sets;
  fd_gpu_reedsol_job_t const * jobs;
} rs_cpu_pool_t;

typedef struct {
  rs_cpu_pool_t * pool;
  uint            tid;
} rs_worker_arg_t;

static void *
rs_cpu_worker_main( void * arg ) {
  rs_worker_arg_t * wa   = (rs_worker_arg_t *)arg;
  rs_cpu_pool_t *   pool = wa->pool;
  uint const        tid  = wa->tid;

  for( ;; ) {
    pthread_barrier_wait( &pool->bar_start );
    if( pool->shutdown ) break;

    ulong const n   = pool->n_sets;
    ulong const beg = (n * (ulong)tid) / 8UL;
    ulong const end = (n * (ulong)(tid + 1U)) / 8UL;

    if( !pool->is_recover ) {
      for( ulong s = beg; s < end; s++ ) {
        fd_gpu_reedsol_job_t const * j = &pool->jobs[s];
        cpu_encode_one( j->shred_sz, j->data_shred_cnt, j->parity_shred_cnt,
                        j->data_shreds, j->parity_shreds );
      }
    } else {
      for( ulong s = beg; s < end; s++ ) {
        fd_gpu_reedsol_job_t const * j = &pool->jobs[s];
        int r = cpu_recover_one( j->shred_sz, j->data_shred_cnt, j->parity_shred_cnt,
                                 j->shreds, j->erased );
        CHECK( r == FD_REEDSOL_SUCCESS );
      }
    }
    pthread_barrier_wait( &pool->bar_done );
  }
  return NULL;
}

static void
run_throughput_benchmarks( fd_gpu_reedsol_t * gpu_rs,
                           rs_cpu_pool_t *    pool,
                           uint               reps ) {
  struct {
    char const * label;
    ulong        K;
    ulong        M;
    ulong        n_sets;
    int          is_recover;
  } const benches[] = {
    { "32:32 Encode",   32UL, 32UL,  256UL, 0 },
    { "32:32 Encode",   32UL, 32UL, 1024UL, 0 },
    { "64:64 Encode",   64UL, 64UL,  256UL, 0 },
    { "32:32 Recover",  32UL, 32UL,  256UL, 1 },
    { "32:32 Recover",  32UL, 32UL, 1024UL, 1 },
    { "64:64 Recover",  64UL, 64UL,  256UL, 1 },
  };

  ulong const shred_sz   = FD_GPU_REEDSOL_DEFAULT_SHRED_SZ; /* 1,228 B Solana Turbine shred */
  uint  const words      = (uint)((shred_sz + 3UL) >> 2);
  uint  const wstride    = (words + 31U) & ~31U;            /* 320 words = 1,280 B (128B aligned) */

  printf( "\n=== Benchmark: Solana Turbine Reed-Solomon GF(2^8) FEC (1,228 B shreds, median of %u) ===\n", reps );
  printf( "%-14s | %5s | %8s | %8s | %8s | %8s | %7s | %8s | %9s | %9s\n",
          "Workload", "Sets", "CPU 1T", "CPU 8T", "GPU BAR", "GPU Full",
          "BAR Gbps", "FullGbps", "BAR Sh/s", "Eq.SolTPS" );
  printf( "---------------+-------+----------+----------+----------+----------+---------+----------+-----------+----------\n" );

  ulong rng = 0xBEEFCAFE12345678ULL;

  for( ulong b = 0UL; b < sizeof(benches)/sizeof(benches[0]); b++ ) {
    ulong const K      = benches[b].K;
    ulong const M      = benches[b].M;
    ulong const tot    = K + M;
    ulong const n_sets = benches[b].n_sets;
    int   const is_rec = benches[b].is_recover;

    uchar * host_slab = (uchar *)aligned_alloc( 64UL, ((n_sets * tot * shred_sz) + 63UL) & ~63UL );
    uchar * ref_slab  = (uchar *)aligned_alloc( 64UL, ((n_sets * tot * shred_sz) + 63UL) & ~63UL );
    uchar * er_masks  = (uchar *)calloc( n_sets * tot, 1UL );
    CHECK( host_slab && ref_slab && er_masks );
    rng_fill( &rng, host_slab, n_sets * tot * shred_sz );

    uchar const ** dptrs = (uchar const **)malloc( n_sets * K * sizeof(uchar *) );
    uchar **       pptrs = (uchar **)malloc( n_sets * M * sizeof(uchar *) );
    uchar **       sptrs = (uchar **)malloc( n_sets * tot * sizeof(uchar *) );
    uchar **       rptrs = (uchar **)malloc( n_sets * tot * sizeof(uchar *) );
    int *          res_arr = (int *)calloc( n_sets, sizeof(int) );
    fd_gpu_reedsol_job_t * jobs     = (fd_gpu_reedsol_job_t *)calloc( n_sets, sizeof(*jobs) );
    fd_gpu_reedsol_job_t * ref_jobs = (fd_gpu_reedsol_job_t *)calloc( n_sets, sizeof(*ref_jobs) );
    CHECK( dptrs && pptrs && sptrs && rptrs && res_arr && jobs && ref_jobs );

    for( ulong s = 0UL; s < n_sets; s++ ) {
      for( ulong d = 0UL; d < K; d++ ) dptrs[s * K + d] = host_slab + (s * tot + d) * shred_sz;
      for( ulong p = 0UL; p < M; p++ ) pptrs[s * M + p] = host_slab + (s * tot + K + p) * shred_sz;
      cpu_encode_one( shred_sz, K, M, &dptrs[s * K], &pptrs[s * M] );

      /* Half of data shreds + half of parity shreds erased on Recover benchmarks (M total erasures!) */
      for( ulong i = 0UL; i < M; i++ ) {
        er_masks[s * tot + (i * 2UL) % tot] = 1U;
      }
      for( ulong i = 0UL; i < tot; i++ ) {
        sptrs[s * tot + i] = host_slab + (s * tot + i) * shred_sz;
        rptrs[s * tot + i] = ref_slab  + (s * tot + i) * shred_sz;
      }

      jobs[s] = (fd_gpu_reedsol_job_t){
        .shred_sz         = shred_sz,
        .data_shred_cnt   = K,
        .parity_shred_cnt = M,
        .data_shreds      = &dptrs[s * K],
        .parity_shreds    = &pptrs[s * M],
        .shreds           = &sptrs[s * tot],
        .erased           = &er_masks[s * tot]
      };
      ref_jobs[s] = jobs[s];
      ref_jobs[s].shreds = &rptrs[s * tot];
    }
    memcpy( ref_slab, host_slab, n_sets * tot * shred_sz );

    /* Also pre-populate BAR-resident arena for zero-copy BAR benchmark */
    fd_gpu_reedsol_set_desc_t * bar_descs = fd_gpu_reedsol_descs_map( gpu_rs, NULL );
    uchar *                     bar_arena = fd_gpu_reedsol_arena_map( gpu_rs, NULL );
    ulong cur_off = 0UL;
    for( ulong s = 0UL; s < n_sets; s++ ) {
      if( !is_rec ) {
        CHECK( fd_gpu_reedsol_prepare_encode_desc( &bar_descs[s], K, M, shred_sz, wstride, (uint)cur_off ) == 0 );
      } else {
        CHECK( fd_gpu_reedsol_prepare_recover_desc( &bar_descs[s], K, M, shred_sz, &er_masks[s * tot], wstride, (uint)cur_off ) == 0 );
      }
      for( ulong i = 0UL; i < tot; i++ ) {
        memcpy( bar_arena + (cur_off + i * (ulong)wstride) * sizeof(uint),
                host_slab + (s * tot + i) * shred_sz, shred_sz );
      }
      cur_off += tot * (ulong)wstride;
    }
    ulong const bar_bytes = cur_off * sizeof(uint);

    double t_c1[32], t_c8[32], t_gbar[32], t_gful[32];

    for( uint r = 0U; r <= reps; r++ ) {
      /* 1. 1-Thread CPU fd_reedsol */
      double t0 = now_ms();
      if( !is_rec ) {
        for( ulong s = 0UL; s < n_sets; s++ ) {
          cpu_encode_one( shred_sz, K, M, ref_jobs[s].data_shreds, &rptrs[s * tot + K] );
        }
      } else {
        for( ulong s = 0UL; s < n_sets; s++ ) {
          CHECK( cpu_recover_one( shred_sz, K, M, ref_jobs[s].shreds, ref_jobs[s].erased ) == 0 );
        }
      }
      double dt1 = now_ms() - t0;

      /* 2. 8-Thread CPU fd_reedsol */
      pool->is_recover = is_rec;
      pool->n_sets     = n_sets;
      pool->jobs       = ref_jobs;
      t0 = now_ms();
      pthread_barrier_wait( &pool->bar_start );
      pthread_barrier_wait( &pool->bar_done );
      double dt8 = now_ms() - t0;

      /* 3. GPU Full Host -> VRAM + DMA Readback */
      t0 = now_ms();
      if( !is_rec ) {
        CHECK( fd_gpu_reedsol_encode_batch( gpu_rs, jobs, n_sets ) == 0 );
      } else {
        CHECK( fd_gpu_reedsol_recover_batch( gpu_rs, jobs, n_sets, res_arr ) == 0 );
      }
      double dtf = now_ms() - t0;

      /* 4. GPU BAR-Resident In-Place Pipeline */
      t0 = now_ms();
      CHECK( fd_gpu_reedsol_dispatch_arena( gpu_rs, bar_descs, n_sets, bar_bytes, words,
                                            /*readback_arena=*/0, is_rec ? res_arr : NULL ) == 0 );
      double dtb = now_ms() - t0;

      if( r == 0U ) {
        CHECK( memcmp( host_slab, ref_slab, n_sets * tot * shred_sz ) == 0 );
      } else {
        t_c1[r - 1U]   = dt1;
        t_c8[r - 1U]   = dt8;
        t_gful[r - 1U] = dtf;
        t_gbar[r - 1U] = dtb;
      }
    }

    double m1   = median_ms( t_c1,   reps );
    double m8   = median_ms( t_c8,   reps );
    double mbar = median_ms( t_gbar, reps );
    double mful = median_ms( t_gful, reps );

    /* Total FEC stream processed = n_sets * (K + M) * shred_sz bytes */
    double const stream_bits = (double)(n_sets * tot * shred_sz) * 8.0;
    double const tot_shreds  = (double)(n_sets * tot);
    double const data_bytes  = (double)(n_sets * K * shred_sz);
    /* Canonical Solana avg serialized tx ~250 B -> data_bytes / 250.0 equiv txs */
    double const bar_gbps    = (stream_bits / (mbar * 1e-3)) * 1e-9;
    double const ful_gbps    = (stream_bits / (mful * 1e-3)) * 1e-9;
    double const bar_shreds_m = (tot_shreds / (mbar * 1e-3)) * 1e-6;
    double const bar_eq_tps_m = ((data_bytes / 250.0) / (mbar * 1e-3)) * 1e-6;

    printf( "%-14s | %5lu | %6.3fms | %6.3fms | %6.3fms | %6.3fms | %6.2fG | %7.2fG | %7.2fM/s | %7.2fM/s\n",
            benches[b].label, n_sets, m1, m8, mbar, mful,
            bar_gbps, ful_gbps, bar_shreds_m, bar_eq_tps_m );
    printf( "  (CPU 1T=%.2f Gbps, CPU 8T=%.2f Gbps; GPU Full=%.2fM shreds/s [%.2fM eq.TPS], BAR=%.2fx vs 1T, Full=%.2fx vs 1T)\n",
            (stream_bits / (m1 * 1e-3)) * 1e-9,
            (stream_bits / (m8 * 1e-3)) * 1e-9,
            (tot_shreds / (mful * 1e-3)) * 1e-6,
            ((data_bytes / 250.0) / (mful * 1e-3)) * 1e-6,
            m1 / mbar, m1 / mful );

    free( ref_jobs );
    free( jobs );
    free( res_arr );
    free( rptrs );
    free( sptrs );
    free( pptrs );
    free( dptrs );
    free( er_masks );
    free( ref_slab );
    free( host_slab );
  }
}

int
main( int argc, char ** argv ) {
  setbuf( stdout, NULL );

  uint reps       = 11U;
  int  skip_bench = 0;
  for( int a = 1; a < argc; a++ ) {
    if( strcmp( argv[a], "--test-only" ) == 0 ) skip_bench = 1;
    else if( strncmp( argv[a], "--reps=", 7UL ) == 0 ) reps = (uint)atoi( argv[a] + 7 );
  }
  if( reps < 1U ) reps = 1U;
  if( reps > 31U ) reps = 31U;
  if( (reps & 1U) == 0U ) reps++;

  fd_gpu_reedsol_t * gpu_rs = fd_gpu_reedsol_init( NULL );
  CHECK( gpu_rs != NULL );
  printf( "Emberdancer Vulkan GPU Reed-Solomon Turbine FEC Co-Processor initialized:\n"
          "  Device        : %s\n"
          "  Subgroup Size : %u\n"
          "  Resizable BAR : %s\n\n",
          fd_gpu_reedsol_device_name( gpu_rs ),
          fd_gpu_reedsol_subgroup_size( gpu_rs ),
          fd_gpu_reedsol_has_resizable_bar( gpu_rs ) ? "YES (DEVICE_LOCAL | HOST_VISIBLE)" : "NO (HOST_CACHED staging)" );

  run_differential_acid_suite( gpu_rs, "Default Subgroup Mode" );

  /* Verify HOST_CACHED staging fallback path */
  {
    fd_gpu_reedsol_cfg_t stg_cfg = {
      .max_fec_sets    = 128UL,
      .max_arena_bytes = 32UL << 20,
      .force_staging   = 1
    };
    fd_gpu_reedsol_t * rs_stg = fd_gpu_reedsol_init( &stg_cfg );
    CHECK( rs_stg != NULL && fd_gpu_reedsol_has_resizable_bar( rs_stg ) == 0 );
    run_differential_acid_suite( rs_stg, "HOST_CACHED Staging DMA Mode" );
    fd_gpu_reedsol_destroy( rs_stg );
  }

  /* Verify Wave64 (gl_SubgroupSize == 64) fallback path when hardware supports Wave64 */
  {
    fd_gpu_reedsol_cfg_t w64_cfg = {
      .max_fec_sets    = 128UL,
      .max_arena_bytes = 32UL << 20,
      .force_wave64    = 1
    };
    fd_gpu_reedsol_t * rs_w64 = fd_gpu_reedsol_init( &w64_cfg );
    if( rs_w64 ) {
      CHECK( fd_gpu_reedsol_subgroup_size( rs_w64 ) == 64U );
      run_differential_acid_suite( rs_w64, "Hardware Wave64 (gl_SubgroupSize == 64) Mode" );
      fd_gpu_reedsol_destroy( rs_w64 );
    } else {
      printf( "  [INFO] Hardware is fixed Warp32-only (Wave64 unsupported on this GPU); Wave64 test skipped.\n" );
    }
  }

  if( !skip_bench ) {
    rs_cpu_pool_t pool;
    memset( &pool, 0, sizeof(pool) );
    pthread_barrier_init( &pool.bar_start, NULL, 9U );
    pthread_barrier_init( &pool.bar_done,  NULL, 9U );

    pthread_t       th[8];
    rs_worker_arg_t wargs[8];
    for( uint t = 0U; t < 8U; t++ ) {
      wargs[t].pool = &pool;
      wargs[t].tid  = t;
      CHECK( pthread_create( &th[t], NULL, rs_cpu_worker_main, &wargs[t] ) == 0 );
    }

    run_throughput_benchmarks( gpu_rs, &pool, reps );

    pool.shutdown = 1;
    pthread_barrier_wait( &pool.bar_start );
    for( uint t = 0U; t < 8U; t++ ) pthread_join( th[t], NULL );
    pthread_barrier_destroy( &pool.bar_start );
    pthread_barrier_destroy( &pool.bar_done );
  }

  fd_gpu_reedsol_destroy( gpu_rs );
  printf( "\nALL GPU REED-SOLOMON TURBINE SHRED FEC ACID TESTS & BENCHMARKS PASSED!\n" );
  return 0;
}
