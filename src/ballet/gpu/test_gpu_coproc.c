#define _GNU_SOURCE
#include "fd_gpu_coproc.h"
#include "../fd_ballet.h"
#include "../ed25519/fd_curve25519.h"
#include "../../flamenco/runtime/fd_hashes.h"

#include "../ed25519/test_ed25519_wycheproof.c"
#include "../ed25519/test_ed25519_cctv.c"

#include <pthread.h>
#ifdef __linux__
#include <sched.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK( cond )                                                          \
  do {                                                                         \
    if( !(cond) ) {                                                            \
      fprintf( stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond );     \
      exit( 1 );                                                               \
    }                                                                          \
  } while( 0 )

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
median_ms( double * v, uint n ) {
  qsort( v, (size_t)n, sizeof(double), cmp_double );
  return v[n / 2U];
}

/* Deterministic SplitMix64 PRNG so tests & benchmarks are 100% reproducible */
static ulong
rng_next( ulong * state ) {
  ulong z = (*state += 0x9e3779b97f4a7c15UL);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9UL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebUL;
  return z ^ (z >> 31);
}

static void
rng_fill( ulong * state, void * dst, ulong sz ) {
  uchar * p = (uchar *)dst;
  ulong i = 0UL;
  for( ; i + 8UL <= sz; i += 8UL ) {
    ulong v = rng_next( state );
    memcpy( p + i, &v, 8UL );
  }
  if( i < sz ) {
    ulong v = rng_next( state );
    memcpy( p + i, &v, sz - i );
  }
}

/* Reference CPU LtHash accumulation over fd_gpu_acct_delta_t slice using
   Firedancer's real fd_hashes_account_lthash_xn + fd_lthash_{add,sub}. */
static void
cpu_lthash_slice( fd_gpu_acct_delta_t const * items,
                  uchar const *               arena,
                  ulong                       lo,
                  ulong                       hi,
                  fd_lthash_value_t *         out_delta ) {
  fd_lthash_zero( out_delta );

  uchar const *       pk[4];
  uchar const *       ow[4];
  ulong               la[4];
  int                 ex[4];
  uchar const *       da[4];
  ulong               dl[4];
  int                 sg[4];
  fd_lthash_value_t   tmp[4];
  fd_lthash_value_t * out_ptrs[4] = { &tmp[0], &tmp[1], &tmp[2], &tmp[3] };
  ulong               m = 0UL;

  for( ulong i = lo; i < hi; i++ ) {
    fd_gpu_acct_delta_t const * it = &items[i];
    if( (it->flags & FD_GPU_ACCT_DELTA_POST) && it->post_lamports != 0UL ) {
      pk[m] = it->pubkey;
      ow[m] = it->post_owner;
      la[m] = it->post_lamports;
      ex[m] = (int)it->post_executable;
      da[m] = arena + it->post_data_off;
      dl[m] = (ulong)it->post_data_len;
      sg[m] = +1;
      m++;
      if( m == 4UL ) {
        fd_hashes_account_lthash_xn( 4UL, pk, ow, la, ex, da, dl, out_ptrs );
        for( ulong k = 0UL; k < 4UL; k++ ) {
          if( sg[k] > 0 ) fd_lthash_add( out_delta, &tmp[k] );
          else            fd_lthash_sub( out_delta, &tmp[k] );
        }
        m = 0UL;
      }
    }
    if( (it->flags & FD_GPU_ACCT_DELTA_PREV) && it->prev_lamports != 0UL ) {
      pk[m] = it->pubkey;
      ow[m] = it->prev_owner;
      la[m] = it->prev_lamports;
      ex[m] = (int)it->prev_executable;
      da[m] = arena + it->prev_data_off;
      dl[m] = (ulong)it->prev_data_len;
      sg[m] = -1;
      m++;
      if( m == 4UL ) {
        fd_hashes_account_lthash_xn( 4UL, pk, ow, la, ex, da, dl, out_ptrs );
        for( ulong k = 0UL; k < 4UL; k++ ) {
          if( sg[k] > 0 ) fd_lthash_add( out_delta, &tmp[k] );
          else            fd_lthash_sub( out_delta, &tmp[k] );
        }
        m = 0UL;
      }
    }
  }
  if( m > 0UL ) {
    fd_hashes_account_lthash_xn( m, pk, ow, la, ex, da, dl, out_ptrs );
    for( ulong k = 0UL; k < m; k++ ) {
      if( sg[k] > 0 ) fd_lthash_add( out_delta, &tmp[k] );
      else            fd_lthash_sub( out_delta, &tmp[k] );
    }
  }
}

/* Exact single-account reference check against fd_hashes_account_lthash_simple */
static void
cpu_lthash_simple_ref( fd_gpu_acct_delta_t const * items,
                       uchar const *               arena,
                       ulong                       n_items,
                       fd_lthash_value_t *         inout_bank ) {
  fd_lthash_value_t h[1];
  for( ulong i = 0UL; i < n_items; i++ ) {
    fd_gpu_acct_delta_t const * it = &items[i];
    if( it->flags & FD_GPU_ACCT_DELTA_POST ) {
      fd_hashes_account_lthash_simple(
          it->pubkey, it->post_owner, it->post_lamports, (int)it->post_executable,
          arena + it->post_data_off, (ulong)it->post_data_len, h );
      fd_lthash_add( inout_bank, h );
    }
    if( it->flags & FD_GPU_ACCT_DELTA_PREV ) {
      fd_hashes_account_lthash_simple(
          it->pubkey, it->prev_owner, it->prev_lamports, (int)it->prev_executable,
          arena + it->prev_data_off, (ulong)it->prev_data_len, h );
      fd_lthash_sub( inout_bank, h );
    }
  }
}

/* Reference CPU batch Ed25519 verification using Firedancer's real fd_ed25519_verify_batch8 */
static void
cpu_ed25519_slice( fd_gpu_ed25519_item_t const * items,
                   uchar const *                 msg_arena,
                   ulong                         lo,
                   ulong                         hi,
                   uchar *                       out_valid,
                   fd_sha512_t *                 shas[8] ) {
  uchar const * msgs[8];
  ulong         szs[8];
  uchar const * sigs[8];
  uchar const * pks[8];
  int           res[8];

  for( ulong i = lo; i < hi; i += 8UL ) {
    ulong n = (hi - i < 8UL) ? (hi - i) : 8UL;
    for( ulong k = 0UL; k < n; k++ ) {
      msgs[k] = msg_arena + items[i + k].msg_off;
      szs[k]  = (ulong)items[i + k].msg_len;
      sigs[k] = items[i + k].sig;
      pks[k]  = items[i + k].pubkey;
    }
    fd_ed25519_verify_batch8( msgs, szs, sigs, pks, shas, res, n );
    for( ulong k = 0UL; k < n; k++ ) {
      out_valid[i + k] = (uchar)(res[k] == FD_ED25519_SUCCESS ? 1U : 0U);
    }
  }
}

static void
assert_lthash_bit_exact( char const *              label,
                         fd_lthash_value_t const * got,
                         fd_lthash_value_t const * exp ) {
  if( !fd_lthash_eq( got, exp ) ) {
    for( ulong w = 0UL; w < FD_LTHASH_LEN_ELEMS; w++ ) {
      if( got->words[w] != exp->words[w] ) {
        fprintf( stderr, "LTHASH MISMATCH [%s] at word %lu (lane=%lu subword=%lu): got=0x%04x exp=0x%04x\n",
                 label, w, w / 32UL, w % 32UL, (uint)got->words[w], (uint)exp->words[w] );
        exit( 2 );
      }
    }
  }
}

/* ============================================================================
   1. Acid Tests: LtHash Edge Sizes, Chunk Boundaries & 4k/16k Mixed Deltas
   ============================================================================ */
static void
run_lthash_acid_tests( fd_gpu_coproc_t * gpu ) {
  printf( "=== [1/4] Running LtHash Differential Acid Tests (fd_hashes_account_lthash_simple) ===\n" );

  /* Every required edge size plus power-of-two chunk boundaries:
     951 -> 1024B (1 chunk), 952 -> 1025B (2 chunks), 32695 -> 32768B (32 chunks),
     32768 -> 32841B (33 chunks), 65463 -> 65536B (64 chunks), 65536 -> 65609B (65 chunks) */
  static uint const edge_lens[] = {
    0U, 1U, 55U, 56U, 63U, 64U, 165U, 170U, 182U,
    951U, 952U, 2048U, 3500U, 8192U, 32695U, 32768U, 65463U, 65536U
  };
  ulong const n_edges = sizeof(edge_lens) / sizeof(edge_lens[0]);

  ulong const arena_cap = 16UL << 20;
  uchar * arena = (uchar *)malloc( arena_cap );
  CHECK( arena != NULL );
  ulong seed = 0xD1CEB1A4E32048UL;
  rng_fill( &seed, arena, arena_cap );

  /* Test A: Every edge size individually across unaligned data offsets (0..3),
     executable flags (0, 1, 7 -> !!exec), +post, -prev, post-prev pair, and lamports==0! */
  ulong cursor = 16UL;
  ulong indiv_checks = 0UL;
  for( ulong ei = 0UL; ei < n_edges; ei++ ) {
    uint dlen = edge_lens[ei];
    for( uint align_off = 0U; align_off < 4U; align_off++ ) {
      for( uint mode = 0U; mode < 4U; mode++ ) {
        fd_gpu_acct_delta_t item;
        memset( &item, 0, sizeof(item) );
        rng_fill( &seed, item.pubkey, 32UL );
        rng_fill( &seed, item.post_owner, 32UL );
        rng_fill( &seed, item.prev_owner, 32UL );

        if( cursor + 2UL * (ulong)dlen + 64UL > arena_cap ) cursor = 16UL;
        item.post_data_off   = (uint)(cursor + align_off);
        item.post_data_len   = dlen;
        item.prev_data_off   = (uint)(cursor + (ulong)dlen + 16UL + ((align_off + 1U) & 3U));
        item.prev_data_len   = dlen;
        item.post_executable = (uchar)((ei + align_off) % 3U == 0U ? 0U : ((ei & 1U) ? 1U : 7U));
        item.prev_executable = (uchar)((ei + mode) & 1U);

        if( mode == 0U ) {
          item.flags         = FD_GPU_ACCT_DELTA_POST;
          item.post_lamports = 1000000UL + rng_next( &seed ) % 1000000000UL;
        } else if( mode == 1U ) {
          item.flags         = FD_GPU_ACCT_DELTA_PREV;
          item.prev_lamports = 500000UL + rng_next( &seed ) % 1000000000UL;
        } else if( mode == 2U ) {
          item.flags         = FD_GPU_ACCT_DELTA_POST | FD_GPU_ACCT_DELTA_PREV;
          item.post_lamports = 1UL + rng_next( &seed ) % 1000000000UL;
          item.prev_lamports = 1UL + rng_next( &seed ) % 1000000000UL;
        } else {
          /* Solana zero-lamport deletion rule: post_lamports == 0 => all-zero 2048B post hash! */
          item.flags         = FD_GPU_ACCT_DELTA_POST | FD_GPU_ACCT_DELTA_PREV;
          item.post_lamports = 0UL;
          item.prev_lamports = (align_off & 1U) ? (1UL + rng_next( &seed ) % 5000000UL) : 0UL;
        }

        fd_lthash_value_t ref_bank[1], gpu_bank[1];
        rng_fill( &seed, ref_bank->bytes, FD_LTHASH_LEN_BYTES );
        *gpu_bank = *ref_bank;

        cpu_lthash_simple_ref( &item, arena, 1UL, ref_bank );
        fd_gpu_coproc_bind_acct_arena( gpu, arena, arena_cap );
        CHECK( fd_gpu_lthash_accumulate_deltas( gpu, &item, 1UL, gpu_bank ) == FD_GPU_COPROC_SUCCESS );

        char lbl[128];
        snprintf( lbl, sizeof(lbl), "indiv len=%u align=%u mode=%u", dlen, align_off, mode );
        assert_lthash_bit_exact( lbl, gpu_bank, ref_bank );
        indiv_checks++;
      }
    }
  }
  printf( "  [PASS] %lu individual edge-size & boundary acid tests (0..65536 B, 1024B/1025B, lamports==0): 0 bit mismatches!\n",
          indiv_checks );

  /* Test B: Mixed 4,096 and 16,384 heterogeneous account batches (both Host->VRAM and BAR-resident, plus forced staging!) */
  ulong const batch_counts[2] = { 4096UL, 16384UL };
  ulong const big_arena_sz    = 96UL << 20;
  uchar * big_arena = (uchar *)malloc( big_arena_sz );
  CHECK( big_arena != NULL );
  rng_fill( &seed, big_arena, big_arena_sz );

  for( int bi = 0; bi < 2; bi++ ) {
    ulong n = batch_counts[bi];
    fd_gpu_acct_delta_t * items = (fd_gpu_acct_delta_t *)calloc( n, sizeof(fd_gpu_acct_delta_t) );
    CHECK( items != NULL );

    ulong off = 0UL;
    for( ulong i = 0UL; i < n; i++ ) {
      /* Mix all edge sizes: small token accounts, 951/952 boundaries, 2K/8K/32K/64K DeFi pools */
      uint dlen_post, dlen_prev;
      if( i % 64UL == 0UL ) {
        dlen_post = edge_lens[14UL + (i / 64UL) % 4UL]; /* 32695, 32768, 65463, 65536 */
        dlen_prev = edge_lens[(i * 7UL) % n_edges];
      } else if( i % 8UL == 0UL ) {
        dlen_post = edge_lens[9UL + (i / 8UL) % 5UL];   /* 951, 952, 2048, 3500, 8192 */
        dlen_prev = edge_lens[9UL + ((i / 8UL + 2UL) % 5UL)];
      } else {
        dlen_post = edge_lens[i % 11UL];                /* 0..952 */
        dlen_prev = edge_lens[(i + 3UL) % 11UL];
      }

      if( off + (ulong)dlen_post + (ulong)dlen_prev + 64UL > big_arena_sz ) off = (i & 3UL);
      uint post_off = (uint)off;
      off += (ulong)dlen_post + 1UL + (i & 3UL);
      uint prev_off = (uint)off;
      off += (ulong)dlen_prev + 1UL + ((i >> 1) & 3UL);

      rng_fill( &seed, items[i].pubkey, 32UL );
      rng_fill( &seed, items[i].post_owner, 32UL );
      rng_fill( &seed, items[i].prev_owner, 32UL );
      items[i].post_data_off   = post_off;
      items[i].post_data_len   = dlen_post;
      items[i].prev_data_off   = prev_off;
      items[i].prev_data_len   = dlen_prev;
      items[i].post_executable = (uchar)(i % 5UL == 0UL ? 3U : (i & 1UL));
      items[i].prev_executable = (uchar)((i >> 1) & 1UL);

      switch( i % 10UL ) {
      case 0UL: /* Account deletion: post lamports == 0 */
        items[i].flags         = FD_GPU_ACCT_DELTA_POST | FD_GPU_ACCT_DELTA_PREV;
        items[i].post_lamports = 0UL;
        items[i].prev_lamports = 10000UL + (rng_next( &seed ) & 0xFFFFFFUL);
        break;
      case 1UL: /* Account creation: prev lamports == 0 */
        items[i].flags         = FD_GPU_ACCT_DELTA_POST | FD_GPU_ACCT_DELTA_PREV;
        items[i].post_lamports = 10000UL + (rng_next( &seed ) & 0xFFFFFFUL);
        items[i].prev_lamports = 0UL;
        break;
      case 2UL: /* Post-only flag */
        items[i].flags         = FD_GPU_ACCT_DELTA_POST;
        items[i].post_lamports = 1UL + rng_next( &seed );
        break;
      case 3UL: /* Prev-only flag */
        items[i].flags         = FD_GPU_ACCT_DELTA_PREV;
        items[i].prev_lamports = 1UL + rng_next( &seed );
        break;
      default:  /* Standard slot account modification (+post -prev) */
        items[i].flags         = FD_GPU_ACCT_DELTA_POST | FD_GPU_ACCT_DELTA_PREV;
        items[i].post_lamports = 1UL + rng_next( &seed );
        items[i].prev_lamports = 1UL + rng_next( &seed );
        break;
      }
    }

    fd_lthash_value_t init_bank[1], ref_bank[1], gpu_host_bank[1], gpu_bar_bank[1];
    rng_fill( &seed, init_bank->bytes, FD_LTHASH_LEN_BYTES );
    *ref_bank      = *init_bank;
    *gpu_host_bank = *init_bank;
    *gpu_bar_bank  = *init_bank;

    cpu_lthash_simple_ref( items, big_arena, n, ref_bank );

    /* 1. Host -> VRAM + Readback */
    fd_gpu_coproc_bind_acct_arena( gpu, big_arena, big_arena_sz );
    CHECK( fd_gpu_lthash_accumulate_deltas( gpu, items, n, gpu_host_bank ) == FD_GPU_COPROC_SUCCESS );
    assert_lthash_bit_exact( "mixed_batch_host_upload", gpu_host_bank, ref_bank );

    /* 2. BAR-Resident zero-copy */
    fd_gpu_acct_delta_t * bar_items = fd_gpu_coproc_acct_items_map( gpu, NULL );
    uchar *               bar_arena = fd_gpu_coproc_acct_arena_map( gpu, NULL );
    memcpy( bar_items, items, n * sizeof(fd_gpu_acct_delta_t) );
    memcpy( bar_arena, big_arena, big_arena_sz );
    fd_gpu_coproc_bind_acct_arena( gpu, bar_arena, big_arena_sz );
    CHECK( fd_gpu_lthash_accumulate_deltas( gpu, bar_items, n, gpu_bar_bank ) == FD_GPU_COPROC_SUCCESS );
    assert_lthash_bit_exact( "mixed_batch_bar_resident", gpu_bar_bank, ref_bank );

    printf( "  [PASS] Mixed %5lu-account delta batch (0..64 KiB + deletions, Host & BAR-resident): 1024/1024 u16 bit-exact!\n", n );
    free( items );
  }

  free( big_arena );
  free( arena );
}

/* Synthesize a realistic 150..450 byte Solana wire transaction message */
static uint
synth_solana_tx_msg( ulong * seed, uchar * dst ) {
  uint n_accts = 4U + (uint)(rng_next( seed ) % 7U); /* 4..10 accounts (128..320B) */
  uint data_sz = 12U + (uint)(rng_next( seed ) % 64U); /* 12..75B ix data */
  uint p = 0U;
  dst[p++] = 1U;                    /* num_required_signatures */
  dst[p++] = 0U;                    /* num_readonly_signed_accounts */
  dst[p++] = (uchar)(n_accts / 2U); /* num_readonly_unsigned_accounts */
  dst[p++] = (uchar)n_accts;        /* compact-u16 account keys len */
  rng_fill( seed, dst + p, (ulong)n_accts * 32UL );
  p += n_accts * 32U;
  rng_fill( seed, dst + p, 32UL );  /* recent_blockhash */
  p += 32U;
  dst[p++] = 1U;                    /* 1 compiled instruction */
  dst[p++] = (uchar)(n_accts - 1U); /* program_id_index */
  dst[p++] = 3U;                    /* 3 instruction accounts */
  dst[p++] = 0U; dst[p++] = 1U; dst[p++] = 2U;
  dst[p++] = (uchar)data_sz;
  rng_fill( seed, dst + p, (ulong)data_sz );
  p += data_sz;
  return p; /* strictly in [183..438] bytes (inside 150..450 B) */
}

/* ============================================================================
   2. Acid Tests: Ed25519 16,384 Valid Txs + Planted Attacks + CCTV/Wycheproof
   ============================================================================ */
static void
run_ed25519_acid_tests( fd_gpu_coproc_t * gpu ) {
  printf( "=== [2/4] Running Ed25519 Differential & Planted Negative Acid Tests (fd_ed25519_verify) ===\n" );

  fd_sha512_t _sha[1];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );
  CHECK( sha != NULL );

  /* Keyring of 512 realistic Solana signer identities */
  enum { N_KEYS = 512 };
  uchar (*prv)[32] = malloc( N_KEYS * 32UL );
  uchar (*pub)[32] = malloc( N_KEYS * 32UL );
  CHECK( prv && pub );
  ulong seed = 0xED25519501A4A01UL;
  for( uint k = 0U; k < N_KEYS; k++ ) {
    rng_fill( &seed, prv[k], 32UL );
    fd_ed25519_public_from_private( pub[k], prv[k], sha );
  }

  /* Part A: 16,384 valid signed Solana wire transaction messages (150..450 B) */
  ulong const n_valid = 16384UL;
  fd_gpu_ed25519_item_t * valid_items = calloc( n_valid, sizeof(fd_gpu_ed25519_item_t) );
  uchar * valid_arena = malloc( n_valid * 512UL );
  uchar * gpu_flags   = malloc( n_valid );
  uchar * cpu_flags   = malloc( n_valid );
  CHECK( valid_items && valid_arena && gpu_flags && cpu_flags );

  ulong moff = 0UL;
  for( ulong i = 0UL; i < n_valid; i++ ) {
    uint ki  = (uint)(i % N_KEYS);
    uint msz = synth_solana_tx_msg( &seed, valid_arena + moff );
    CHECK( msz >= 150U && msz <= 450U );
    fd_ed25519_sign( valid_items[i].sig, valid_arena + moff, (ulong)msz, pub[ki], prv[ki], sha );
    memcpy( valid_items[i].pubkey, pub[ki], 32UL );
    valid_items[i].msg_off = (uint)moff;
    valid_items[i].msg_len = msz;
    cpu_flags[i] = (uchar)(fd_ed25519_verify( valid_arena + moff, (ulong)msz,
                                              valid_items[i].sig, valid_items[i].pubkey, sha ) == FD_ED25519_SUCCESS);
    CHECK( cpu_flags[i] == 1U );
    moff += (ulong)msz + (i & 3UL); /* exercise all 0..3 byte alignments */
  }

  memset( gpu_flags, 0xAA, n_valid );
  CHECK( fd_gpu_ed25519_verify_batch( gpu, valid_items, valid_arena, n_valid, gpu_flags ) == FD_GPU_COPROC_SUCCESS );
  for( ulong i = 0UL; i < n_valid; i++ ) {
    if( gpu_flags[i] != 1U ) {
      fprintf( stderr, "ED25519 VALID MISMATCH at %lu: got=%u expected=1\n", i, (uint)gpu_flags[i] );
      exit( 2 );
    }
  }
  printf( "  [PASS] 16,384 valid signed Solana wire transactions (150-450 B, all alignments): 16384/16384 accepted!\n" );

  /* Part B: Planted Negative-Test & Differential Adversarial Suite (4,096 items) */
  static uchar const L_bytes[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
  };
  /* All 8 small-order torsion points + 6 non-canonical encodings (y=p, y=p+1, sign=1 on x=0) */
  static uchar const small_order_pts[14][32] = {
    {1,0},                                                                                          /* order 1: (0, 1) */
    {0xec,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
     0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},              /* order 2: (0, -1) */
    {0},                                                                                            /* order 4: (+x, 0) */
    {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x80},                           /* order 4: (-x, 0) */
    {0x26,0xe8,0x95,0x8f,0xc2,0xb2,0x27,0xb0,0x45,0xc3,0xf4,0x89,0xf2,0xef,0x98,0xf0,
     0xd5,0xdf,0xac,0x05,0xd3,0xc6,0x33,0x39,0xb1,0x38,0x02,0x88,0x6d,0x53,0xfc,0x05},              /* order 8 */
    {0x26,0xe8,0x95,0x8f,0xc2,0xb2,0x27,0xb0,0x45,0xc3,0xf4,0x89,0xf2,0xef,0x98,0xf0,
     0xd5,0xdf,0xac,0x05,0xd3,0xc6,0x33,0x39,0xb1,0x38,0x02,0x88,0x6d,0x53,0xfc,0x85},              /* order 8 */
    {0xc7,0x17,0x6a,0x70,0x3d,0x4d,0xd8,0x4f,0xba,0x3c,0x0b,0x76,0x0d,0x10,0x67,0x0f,
     0x2a,0x20,0x53,0xfa,0x2c,0x39,0xcc,0xc6,0x4e,0xc7,0xfd,0x77,0x92,0xac,0x03,0x7a},              /* order 8 */
    {0xc7,0x17,0x6a,0x70,0x3d,0x4d,0xd8,0x4f,0xba,0x3c,0x0b,0x76,0x0d,0x10,0x67,0x0f,
     0x2a,0x20,0x53,0xfa,0x2c,0x39,0xcc,0xc6,0x4e,0xc7,0xfd,0x77,0x92,0xac,0x03,0xfa},              /* order 8 */
    {1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x80},                           /* y=1, sign=1 */
    {0xed,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
     0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},              /* y = p (non-canonical!) */
    {0xed,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
     0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff},              /* y = p, sign=1 */
    {0xee,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
     0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f},              /* y = p+1 (non-canonical!) */
    {0xee,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
     0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff},              /* y = p+1, sign=1 */
    {0xec,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
     0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff}               /* y = p-1, sign=1 */
  };

  ulong const n_adv = 4096UL;
  fd_gpu_ed25519_item_t * adv_items = calloc( n_adv, sizeof(fd_gpu_ed25519_item_t) );
  uchar * adv_arena = malloc( n_adv * 512UL );
  uchar * adv_gpu   = malloc( n_adv );
  uchar * adv_cpu   = malloc( n_adv );
  CHECK( adv_items && adv_arena && adv_gpu && adv_cpu );

  ulong aoff = 0UL;
  ulong class_rejected[8] = {0};
  for( ulong i = 0UL; i < n_adv; i++ ) {
    uint ki  = (uint)((i * 13UL) % N_KEYS);
    uint msz = (i % 64UL == 63UL) ? 0U : synth_solana_tx_msg( &seed, adv_arena + aoff );
    fd_ed25519_sign( adv_items[i].sig, adv_arena + aoff, (ulong)msz, pub[ki], prv[ki], sha );
    memcpy( adv_items[i].pubkey, pub[ki], 32UL );
    adv_items[i].msg_off = (uint)aoff;
    adv_items[i].msg_len = msz;

    ulong cls = i % 8UL;
    switch( cls ) {
    case 0UL: /* Valid control (must pass!) */
      break;

    case 1UL: { /* Non-canonical S >= L: S + L, S = L, S = L + k, high bits set */
      uint sub = (uint)((i / 8UL) % 4UL);
      if( sub == 0U ) { /* Malleable S + L */
        uint c = 0U;
        for( ulong b = 0UL; b < 32UL; b++ ) {
          c += (uint)adv_items[i].sig[32UL + b] + (uint)L_bytes[b];
          adv_items[i].sig[32UL + b] = (uchar)c;
          c >>= 8;
        }
      } else if( sub == 1U ) { /* Exact S == L */
        memcpy( adv_items[i].sig + 32, L_bytes, 32UL );
      } else if( sub == 2U ) { /* S == L + 1 + (i>>5) */
        memcpy( adv_items[i].sig + 32, L_bytes, 32UL );
        adv_items[i].sig[32] = (uchar)(L_bytes[0] + 1U);
      } else { /* High bit 253..255 set */
        adv_items[i].sig[63] |= (uchar)(0x20U << ((i / 32UL) % 3UL));
      }
      break;
    }

    case 2UL: { /* Flipped message bit (or append 1 byte if msz == 0) */
      if( msz == 0U ) {
        adv_arena[aoff] = 0x01U;
        adv_items[i].msg_len = 1U;
        msz = 1U;
      } else {
        ulong pos = (i / 8UL) % (ulong)msz;
        uchar bit = (uchar)(1U << ((i / 13UL) & 7UL));
        adv_arena[aoff + pos] ^= bit;
      }
      break;
    }

    case 3UL: { /* Flipped pubkey bit (interior y bit or x-sign bit 255) */
      if( (i / 8UL) % 4UL == 0UL ) {
        adv_items[i].pubkey[31] ^= 0x80U;
      } else {
        ulong pos = (i / 8UL) % 32UL;
        uchar bit = (uchar)(1U << ((i / 17UL) & 7UL));
        adv_items[i].pubkey[pos] ^= bit;
      }
      break;
    }

    case 4UL: { /* Flipped signature R bit (interior R.y bit or R.x-sign bit 255) */
      if( (i / 8UL) % 4UL == 0UL ) {
        adv_items[i].sig[31] ^= 0x80U;
      } else {
        ulong pos = (i / 8UL) % 32UL;
        uchar bit = (uchar)(1U << ((i / 19UL) & 7UL));
        adv_items[i].sig[pos] ^= bit;
      }
      break;
    }

    case 5UL: { /* Non-canonical y >= p encoding in A or R (y = p + d, d in 0..18) */
      uchar nc[32];
      memset( nc, 0xff, 32UL );
      uchar d = (uchar)((i / 8UL) % 19UL); /* 0xed + 0..18 = 0xed..0xff => y = p .. 2^255-1 */
      nc[0]  = (uchar)(0xedU + d);
      nc[31] = (uchar)(((i / 8UL) & 1UL) ? 0xffU : 0x7fU);
      if( (i / 16UL) & 1UL ) memcpy( adv_items[i].pubkey, nc, 32UL );
      else                   memcpy( adv_items[i].sig,    nc, 32UL );
      break;
    }

    case 6UL: { /* Off-curve A or R where (y^2 - 1)/(d y^2 + 1) is a non-square mod 2^255-19 */
      uchar bad_pt[32];
      do {
        rng_fill( &seed, bad_pt, 32UL );
      } while( fd_ed25519_point_validate( bad_pt ) != 0 );
      if( (i / 8UL) & 1UL ) memcpy( adv_items[i].pubkey, bad_pt, 32UL );
      else                  memcpy( adv_items[i].sig,    bad_pt, 32UL );
      break;
    }

    case 7UL: { /* Small-order torsion points (order 1, 2, 4, 8) in A or R */
      ulong idx = (i / 8UL) % 14UL;
      if( (i / 8UL) & 1UL ) memcpy( adv_items[i].pubkey, small_order_pts[idx], 32UL );
      else                  memcpy( adv_items[i].sig,    small_order_pts[idx], 32UL );
      break;
    }
    }

    int fd_rc = fd_ed25519_verify( adv_arena + aoff, (ulong)msz,
                                   adv_items[i].sig, adv_items[i].pubkey, sha );
    adv_cpu[i] = (uchar)(fd_rc == FD_ED25519_SUCCESS ? 1U : 0U);
    if( cls == 0UL ) {
      CHECK( adv_cpu[i] == 1U );
    } else {
      CHECK( adv_cpu[i] == 0U ); /* every planted attack MUST be rejected! */
      class_rejected[cls]++;
    }
    aoff += (ulong)msz + 1UL + (i & 3UL);
  }

  memset( adv_gpu, 0x55, n_adv );
  CHECK( fd_gpu_ed25519_verify_batch( gpu, adv_items, adv_arena, n_adv, adv_gpu ) == FD_GPU_COPROC_SUCCESS );
  for( ulong i = 0UL; i < n_adv; i++ ) {
    if( adv_gpu[i] != adv_cpu[i] ) {
      fprintf( stderr, "ED25519 ADVERSARIAL MISMATCH at i=%lu (class=%lu): gpu=%u cpu=%u\n",
               i, i % 8UL, (uint)adv_gpu[i], (uint)adv_cpu[i] );
      exit( 2 );
    }
  }
  printf( "  [PASS] 4,096 adversarial differential tests: 100%% agreement with fd_ed25519_verify!\n"
          "         Rejected: S>=L=%lu, msg_bit=%lu, pub_bit=%lu, R_bit=%lu, y>=p=%lu, off_curve=%lu, torsion=%lu\n",
          class_rejected[1], class_rejected[2], class_rejected[3], class_rejected[4],
          class_rejected[5], class_rejected[6], class_rejected[7] );

  /* Part C: Full CCTV + Google Wycheproof edge-case test vector suites on GPU! */
  ulong n_cctv = 0UL;
  while( ed25519_verify_cctvs[n_cctv].msg ) n_cctv++;
  ulong n_wych = 0UL;
  while( ed25519_verify_wycheproofs[n_wych].msg ) n_wych++;
  ulong n_std  = n_cctv + n_wych;

  fd_gpu_ed25519_item_t * std_items = calloc( n_std, sizeof(fd_gpu_ed25519_item_t) );
  uchar * std_arena = malloc( 4UL << 20 );
  uchar * std_gpu   = malloc( n_std );
  uchar * std_cpu   = malloc( n_std );
  CHECK( std_items && std_arena && std_gpu && std_cpu );

  ulong soff = 0UL;
  for( ulong i = 0UL; i < n_cctv; i++ ) {
    fd_ed25519_verify_cctv_t const * v = &ed25519_verify_cctvs[i];
    CHECK( soff + v->msg_sz + 8UL <= (4UL << 20) );
    if( v->msg_sz ) memcpy( std_arena + soff, v->msg, v->msg_sz );
    memcpy( std_items[i].sig,    v->sig, 64UL );
    memcpy( std_items[i].pubkey, v->pub, 32UL );
    std_items[i].msg_off = (uint)soff;
    std_items[i].msg_len = (uint)v->msg_sz;
    std_cpu[i] = (uchar)(fd_ed25519_verify( v->msg, v->msg_sz, v->sig, v->pub, sha ) == FD_ED25519_SUCCESS);
    CHECK( (int)std_cpu[i] == v->ok );
    soff += v->msg_sz + 1UL;
  }
  for( ulong i = 0UL; i < n_wych; i++ ) {
    fd_ed25519_verify_wycheproof_t const * v = &ed25519_verify_wycheproofs[i];
    ulong idx = n_cctv + i;
    CHECK( soff + v->msg_sz + 8UL <= (4UL << 20) );
    if( v->msg_sz ) memcpy( std_arena + soff, v->msg, v->msg_sz );
    memcpy( std_items[idx].sig,    v->sig, 64UL );
    memcpy( std_items[idx].pubkey, v->pub, 32UL );
    std_items[idx].msg_off = (uint)soff;
    std_items[idx].msg_len = (uint)v->msg_sz;
    std_cpu[idx] = (uchar)(fd_ed25519_verify( v->msg, v->msg_sz, v->sig, v->pub, sha ) == FD_ED25519_SUCCESS);
    soff += v->msg_sz + 1UL;
  }

  CHECK( fd_gpu_ed25519_verify_batch( gpu, std_items, std_arena, n_std, std_gpu ) == FD_GPU_COPROC_SUCCESS );
  for( ulong i = 0UL; i < n_std; i++ ) {
    if( std_gpu[i] != std_cpu[i] ) {
      fprintf( stderr, "STD VECTOR MISMATCH at %lu (%s tc_id=%u): gpu=%u cpu=%u\n",
               i, (i < n_cctv) ? "CCTV" : "Wycheproof",
               (i < n_cctv) ? ed25519_verify_cctvs[i].tc_id : ed25519_verify_wycheproofs[i - n_cctv].tc_id,
               (uint)std_gpu[i], (uint)std_cpu[i] );
      exit( 2 );
    }
  }
  printf( "  [PASS] %lu CCTV + %lu Wycheproof standard edge-case vectors: 100.000%% exact parity with fd_ed25519_verify!\n",
          n_cctv, n_wych );

  /* Part D: Zcash / Dalek signature malleability binary test suites (should_fail.bin & should_pass.bin) */
  {
    typedef struct { uchar sig[64]; uchar pub[32]; } mal_vec_t;
    char const * paths[2] = {
      "src/ballet/ed25519/test_ed25519_signature_malleability_should_fail.bin",
      "src/ballet/ed25519/test_ed25519_signature_malleability_should_pass.bin"
    };
    uchar const zcash_msg[5] = { 'Z', 'c', 'a', 's', 'h' };
    for( int kind = 0; kind < 2; kind++ ) {
      FILE * f = fopen( paths[kind], "rb" );
      if( f ) {
        fseek( f, 0L, SEEK_END );
        long fsz = ftell( f );
        rewind( f );
        CHECK( fsz > 0L && ((ulong)fsz % sizeof(mal_vec_t)) == 0UL );
        ulong cnt = (ulong)fsz / sizeof(mal_vec_t);
        mal_vec_t * vecs = (mal_vec_t *)malloc( (size_t)fsz );
        CHECK( vecs && fread( vecs, 1UL, (size_t)fsz, f ) == (size_t)fsz );
        fclose( f );

        fd_gpu_ed25519_item_t * m_items = calloc( cnt, sizeof(fd_gpu_ed25519_item_t) );
        uchar * m_gpu = malloc( cnt );
        CHECK( m_items && m_gpu );
        for( ulong i = 0UL; i < cnt; i++ ) {
          memcpy( m_items[i].sig,    vecs[i].sig, 64UL );
          memcpy( m_items[i].pubkey, vecs[i].pub, 32UL );
          m_items[i].msg_off = 0U;
          m_items[i].msg_len = 5U;
          int exp = (fd_ed25519_verify( zcash_msg, 5UL, vecs[i].sig, vecs[i].pub, sha ) == FD_ED25519_SUCCESS);
          CHECK( exp == kind );
        }
        CHECK( fd_gpu_ed25519_verify_batch( gpu, m_items, zcash_msg, cnt, m_gpu ) == FD_GPU_COPROC_SUCCESS );
        for( ulong i = 0UL; i < cnt; i++ ) {
          CHECK( (int)m_gpu[i] == kind );
        }
        printf( "  [PASS] %lu signature malleability %s vectors: 100%% parity!\n",
                cnt, kind ? "should_pass" : "should_fail" );
        free( m_gpu );
        free( m_items );
        free( vecs );
      }
    }
  }

  free( std_cpu );
  free( std_gpu );
  free( std_arena );
  free( std_items );
  free( adv_cpu );
  free( adv_gpu );
  free( adv_arena );
  free( adv_items );
  free( cpu_flags );
  free( gpu_flags );
  free( valid_arena );
  free( valid_items );
  free( pub );
  free( prv );
  fd_sha512_delete( fd_sha512_leave( sha ) );
}

/* ============================================================================
   Persistent 8-Thread CPU Benchmark Worker Pool (zero pthread spawn jitter)
   ============================================================================ */
enum {
  POOL_OP_NONE    = 0,
  POOL_OP_LTHASH  = 1,
  POOL_OP_ED25519 = 2,
  POOL_OP_QUIT    = 3
};

typedef struct {
  pthread_barrier_t             bar_start;
  pthread_barrier_t             bar_done;
  int                           op;
  uint                          n_threads;
  ulong                         n_items;
  fd_gpu_acct_delta_t const *   lt_items;
  uchar const *                 lt_arena;
  fd_lthash_value_t             lt_partials[8];
  fd_gpu_ed25519_item_t const * ed_items;
  uchar const *                 ed_arena;
  uchar *                       ed_out;
} cpu_pool_t;

typedef struct {
  cpu_pool_t * pool;
  uint         tid;
} worker_arg_t;

static void *
cpu_worker_main( void * _arg ) {
  worker_arg_t * wa   = (worker_arg_t *)_arg;
  cpu_pool_t *   pool = wa->pool;
  uint const     tid  = wa->tid;

#ifdef __linux__
  /* Pin 1T..8T workers onto distinct physical P-cores (0,2,4,6,8,10,12,14) when available */
  cpu_set_t allowed;
  if( sched_getaffinity( 0, sizeof(allowed), &allowed ) == 0 && CPU_ISSET( (int)(2U * tid), &allowed ) ) {
    cpu_set_t pin;
    CPU_ZERO( &pin );
    CPU_SET( (int)(2U * tid), &pin );
    (void)pthread_setaffinity_np( pthread_self(), sizeof(pin), &pin );
  }
#endif

  fd_sha512_t * sha_mem = (fd_sha512_t *)aligned_alloc( FD_SHA512_ALIGN, 8UL * sizeof(fd_sha512_t) );
  CHECK( sha_mem != NULL );
  fd_sha512_t * shas[8];
  for( uint j = 0U; j < 8U; j++ ) {
    shas[j] = fd_sha512_join( fd_sha512_new( &sha_mem[j] ) );
  }

  for( ;; ) {
    pthread_barrier_wait( &pool->bar_start );
    if( pool->op == POOL_OP_QUIT ) break;

    if( tid < pool->n_threads ) {
      ulong chunk = (pool->n_items + pool->n_threads - 1UL) / pool->n_threads;
      ulong lo    = (ulong)tid * chunk;
      ulong hi    = lo + chunk;
      if( lo > pool->n_items ) lo = pool->n_items;
      if( hi > pool->n_items ) hi = pool->n_items;

      if( pool->op == POOL_OP_LTHASH ) {
        if( lo < hi ) cpu_lthash_slice( pool->lt_items, pool->lt_arena, lo, hi, &pool->lt_partials[tid] );
        else          fd_lthash_zero( &pool->lt_partials[tid] );
      } else if( pool->op == POOL_OP_ED25519 ) {
        if( lo < hi ) cpu_ed25519_slice( pool->ed_items, pool->ed_arena, lo, hi, pool->ed_out, shas );
      }
    }

    pthread_barrier_wait( &pool->bar_done );
  }

  for( uint j = 0U; j < 8U; j++ ) {
    fd_sha512_delete( fd_sha512_leave( shas[j] ) );
  }
  free( sha_mem );
  return NULL;
}

/* ============================================================================
   3. Benchmark: CPU (1T & 8T) vs RX 6750 XT GPU (BAR-Resident & Full Host->VRAM)
   ============================================================================ */
static void
run_lthash_benchmarks( fd_gpu_coproc_t * gpu, cpu_pool_t * pool, uint reps ) {
  printf( "\n=== [3/4] Benchmark: Out-of-Band Slot Account LtHash Accumulation (CPU 1T/8T vs GPU) ===\n" );
  printf( "%-14s | %6s | %9s | %9s | %9s | %9s | %9s | %11s | %7s | %7s\n",
          "Account Mix", "Accts", "CPU 1T ms", "CPU 8T ms", "GPU BARms", "GPU Fulms", "Kernel ms",
          "GPU BAR A/s", "vs 1T", "vs 8T" );
  printf( "---------------+--------+-----------+-----------+-----------+-----------+-----------+-------------+---------+--------\n" );

  static uint const  mix_lens[2]  = { 165U, 2048U };
  static char const * mix_names[2] = { "165B SPL Token", "2KiB DeFi Pool" };
  static ulong const counts[3]    = { 1024UL, 4096UL, 16384UL };

  ulong const max_n     = 16384UL;
  ulong const max_arena = max_n * 2UL * 2112UL; /* ~69 MiB for 16,384 x (post+prev) x 2 KiB */
  fd_gpu_acct_delta_t * host_items = calloc( max_n, sizeof(fd_gpu_acct_delta_t) );
  uchar *               host_arena = malloc( max_arena );
  CHECK( host_items && host_arena );

  ulong seed = 0xB34C4174A54001UL;
  rng_fill( &seed, host_arena, max_arena );

  for( int mi = 0; mi < 2; mi++ ) {
    uint const dlen   = mix_lens[mi];
    uint const stride = (dlen + 63U) & ~63U;

    for( ulong i = 0UL; i < max_n; i++ ) {
      rng_fill( &seed, host_items[i].pubkey, 32UL );
      rng_fill( &seed, host_items[i].post_owner, 32UL );
      memcpy( host_items[i].prev_owner, host_items[i].post_owner, 32UL );
      host_items[i].post_lamports   = 2039280UL + i * 100UL;
      host_items[i].prev_lamports   = 2039280UL + i * 50UL;
      host_items[i].post_data_off   = (uint)((2UL * i)     * (ulong)stride);
      host_items[i].post_data_len   = dlen;
      host_items[i].prev_data_off   = (uint)((2UL * i + 1UL) * (ulong)stride);
      host_items[i].prev_data_len   = dlen;
      host_items[i].flags           = FD_GPU_ACCT_DELTA_POST | FD_GPU_ACCT_DELTA_PREV;
      host_items[i].post_executable = 0U;
      host_items[i].prev_executable = 0U;
    }

    for( int ci = 0; ci < 3; ci++ ) {
      ulong const n          = counts[ci];
      ulong const used_arena = 2UL * n * (ulong)stride;

      double t_cpu1[31], t_cpu8[31], t_gbar[31], t_gful[31], t_gkern[31];
      fd_lthash_value_t ref1[1], ref8[1], gbar[1], gful[1];

      /* CPU 1T */
      pool->op        = POOL_OP_LTHASH;
      pool->n_threads = 1U;
      pool->n_items   = n;
      pool->lt_items  = host_items;
      pool->lt_arena  = host_arena;
      for( uint r = 0U; r <= reps; r++ ) {
        double s = now_ms();
        pthread_barrier_wait( &pool->bar_start );
        pthread_barrier_wait( &pool->bar_done );
        *ref1 = pool->lt_partials[0];
        if( r > 0U ) t_cpu1[r - 1U] = now_ms() - s;
      }

      /* CPU 8T */
      pool->n_threads = 8U;
      for( uint r = 0U; r <= reps; r++ ) {
        double s = now_ms();
        pthread_barrier_wait( &pool->bar_start );
        pthread_barrier_wait( &pool->bar_done );
        *ref8 = pool->lt_partials[0];
        for( uint t = 1U; t < 8U; t++ ) fd_lthash_add( ref8, &pool->lt_partials[t] );
        if( r > 0U ) t_cpu8[r - 1U] = now_ms() - s;
      }
      assert_lthash_bit_exact( "bench_cpu8_vs_cpu1", ref8, ref1 );

      /* GPU Full Host -> VRAM + Readback */
      fd_gpu_coproc_bind_acct_arena( gpu, host_arena, used_arena );
      for( uint r = 0U; r <= reps; r++ ) {
        fd_lthash_zero( gful );
        double s = now_ms();
        CHECK( fd_gpu_lthash_accumulate_deltas( gpu, host_items, n, gful ) == FD_GPU_COPROC_SUCCESS );
        double dt = now_ms() - s;
        if( r == 0U ) assert_lthash_bit_exact( "bench_gpu_full_vs_cpu1", gful, ref1 );
        else          t_gful[r - 1U] = dt;
      }

      /* GPU BAR-Resident (zero-copy pre-recorded in BAR VRAM) */
      fd_gpu_acct_delta_t * bar_items = fd_gpu_coproc_acct_items_map( gpu, NULL );
      uchar *               bar_arena = fd_gpu_coproc_acct_arena_map( gpu, NULL );
      memcpy( bar_items, host_items, n * sizeof(fd_gpu_acct_delta_t) );
      memcpy( bar_arena, host_arena, used_arena );
      fd_gpu_coproc_bind_acct_arena( gpu, bar_arena, used_arena );
      for( uint r = 0U; r <= reps; r++ ) {
        fd_lthash_zero( gbar );
        double s = now_ms();
        CHECK( fd_gpu_lthash_accumulate_deltas( gpu, bar_items, n, gbar ) == FD_GPU_COPROC_SUCCESS );
        double dt = now_ms() - s;
        fd_gpu_coproc_stats_t st;
        fd_gpu_coproc_last_stats( gpu, &st );
        if( r == 0U ) assert_lthash_bit_exact( "bench_gpu_bar_vs_cpu1", gbar, ref1 );
        else {
          t_gbar[r - 1U]  = dt;
          t_gkern[r - 1U] = st.gpu_kernel_ms;
        }
      }

      double m1   = median_ms( t_cpu1,  reps );
      double m8   = median_ms( t_cpu8,  reps );
      double mbar = median_ms( t_gbar,  reps );
      double mful = median_ms( t_gful,  reps );
      double mker = median_ms( t_gkern, reps );

      printf( "%-14s | %6lu | %9.3f | %9.3f | %9.3f | %9.3f | %9.3f | %9.2fM | %6.1fx | %6.1fx\n",
              mix_names[mi], n, m1, m8, mbar, mful, mker,
              ((double)n / (mbar * 1e-3)) * 1e-6,
              m1 / mbar, m8 / mbar );
      printf( "  (Full Host->VRAM+Readback: %.2fM accts/s, %.1fx vs 1T CPU, %.1fx vs 8T CPU)\n",
              ((double)n / (mful * 1e-3)) * 1e-6, m1 / mful, m8 / mful );
    }
  }

  free( host_arena );
  free( host_items );
}

static void
run_ed25519_benchmarks( fd_gpu_coproc_t * gpu, cpu_pool_t * pool, uint reps ) {
  printf( "\n=== [4/4] Benchmark: Batch Ed25519 Signature Verification (~250B Solana Tx, CPU 1T/8T vs GPU) ===\n" );
  printf( "%-14s | %6s | %9s | %9s | %9s | %9s | %9s | %11s | %7s | %7s\n",
          "Workload", "Sigs", "CPU 1T ms", "CPU 8T ms", "GPU BARms", "GPU Fulms", "Kernel ms",
          "GPU BAR S/s", "vs 1T", "vs 8T" );
  printf( "---------------+--------+-----------+-----------+-----------+-----------+-----------+-------------+---------+--------\n" );

  static ulong const counts[3] = { 4096UL, 16384UL, 65536UL };
  ulong const max_n     = 65536UL;
  ulong const stride    = 256UL;
  ulong const arena_cap = max_n * stride;

  fd_gpu_ed25519_item_t * host_items = calloc( max_n, sizeof(fd_gpu_ed25519_item_t) );
  uchar *                 host_arena = malloc( arena_cap );
  uchar *                 out_cpu1   = malloc( max_n );
  uchar *                 out_cpu8   = malloc( max_n );
  uchar *                 out_gbar   = malloc( max_n );
  uchar *                 out_gful   = malloc( max_n );
  CHECK( host_items && host_arena && out_cpu1 && out_cpu8 && out_gbar && out_gful );

  fd_sha512_t _sha[1];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );

  enum { BENCH_KEYS = 2048 };
  uchar (*prv)[32] = malloc( BENCH_KEYS * 32UL );
  uchar (*pub)[32] = malloc( BENCH_KEYS * 32UL );
  CHECK( prv && pub );

  ulong seed = 0xED25519BE4C4001UL;
  rng_fill( &seed, host_arena, arena_cap );
  for( uint k = 0U; k < BENCH_KEYS; k++ ) {
    rng_fill( &seed, prv[k], 32UL );
    fd_ed25519_public_from_private( pub[k], prv[k], sha );
  }
  for( ulong i = 0UL; i < max_n; i++ ) {
    /* Unique keys / low repeat rate so CPU benchmark measures real fd_ed25519_verify_batch8 */
    uint ki  = (uint)(i % BENCH_KEYS);
    uint off = (uint)(i * stride);
    /* Vary message size uniformly in [220..280] with exact mean 250 B */
    uint msz = (uint)(220UL + (i % 61UL));
    fd_ed25519_sign( host_items[i].sig, host_arena + off, (ulong)msz, pub[ki], prv[ki], sha );
    memcpy( host_items[i].pubkey, pub[ki], 32UL );
    host_items[i].msg_off = off;
    host_items[i].msg_len = msz;
  }

  for( int ci = 0; ci < 3; ci++ ) {
    ulong const n          = counts[ci];
    ulong const used_arena = n * stride;

    double t_cpu1[31], t_cpu8[31], t_gbar[31], t_gful[31], t_gkern[31];

    /* CPU 1T (fd_ed25519_verify_batch8) */
    pool->op        = POOL_OP_ED25519;
    pool->n_threads = 1U;
    pool->n_items   = n;
    pool->ed_items  = host_items;
    pool->ed_arena  = host_arena;
    pool->ed_out    = out_cpu1;
    for( uint r = 0U; r <= reps; r++ ) {
      double s = now_ms();
      pthread_barrier_wait( &pool->bar_start );
      pthread_barrier_wait( &pool->bar_done );
      if( r > 0U ) t_cpu1[r - 1U] = now_ms() - s;
    }

    /* CPU 8T (fd_ed25519_verify_batch8) */
    pool->n_threads = 8U;
    pool->ed_out    = out_cpu8;
    for( uint r = 0U; r <= reps; r++ ) {
      double s = now_ms();
      pthread_barrier_wait( &pool->bar_start );
      pthread_barrier_wait( &pool->bar_done );
      if( r > 0U ) t_cpu8[r - 1U] = now_ms() - s;
    }
    CHECK( memcmp( out_cpu1, out_cpu8, n ) == 0 );

    /* GPU Full Host -> VRAM + Readback */
    for( uint r = 0U; r <= reps; r++ ) {
      double s = now_ms();
      CHECK( fd_gpu_ed25519_verify_batch_ex( gpu, host_items, host_arena, used_arena, n, out_gful ) == FD_GPU_COPROC_SUCCESS );
      double dt = now_ms() - s;
      if( r == 0U ) CHECK( memcmp( out_cpu1, out_gful, n ) == 0 );
      else          t_gful[r - 1U] = dt;
    }

    /* GPU BAR-Resident */
    fd_gpu_ed25519_item_t * bar_items = fd_gpu_coproc_ed25519_items_map( gpu, NULL );
    uchar *                 bar_arena = fd_gpu_coproc_msg_arena_map( gpu, NULL );
    memcpy( bar_items, host_items, n * sizeof(fd_gpu_ed25519_item_t) );
    memcpy( bar_arena, host_arena, used_arena );
    for( uint r = 0U; r <= reps; r++ ) {
      double s = now_ms();
      CHECK( fd_gpu_ed25519_verify_batch_ex( gpu, bar_items, bar_arena, used_arena, n, out_gbar ) == FD_GPU_COPROC_SUCCESS );
      double dt = now_ms() - s;
      fd_gpu_coproc_stats_t st;
      fd_gpu_coproc_last_stats( gpu, &st );
      if( r == 0U ) CHECK( memcmp( out_cpu1, out_gbar, n ) == 0 );
      else {
        t_gbar[r - 1U]  = dt;
        t_gkern[r - 1U] = st.gpu_kernel_ms;
      }
    }

    double m1   = median_ms( t_cpu1,  reps );
    double m8   = median_ms( t_cpu8,  reps );
    double mbar = median_ms( t_gbar,  reps );
    double mful = median_ms( t_gful,  reps );
    double mker = median_ms( t_gkern, reps );

    printf( "%-14s | %6lu | %9.3f | %9.3f | %9.3f | %9.3f | %9.3f | %9.2fM | %6.1fx | %6.1fx\n",
            "~250B Tx Sig", n, m1, m8, mbar, mful, mker,
            ((double)n / (mbar * 1e-3)) * 1e-6,
            m1 / mbar, m8 / mbar );
    printf( "  (Full Host->VRAM+Readback: %.2fM sigs/s, %.1fx vs 1T CPU, %.1fx vs 8T CPU; 1T=%.1fk/s, 8T=%.1fk/s)\n",
            ((double)n / (mful * 1e-3)) * 1e-6, m1 / mful, m8 / mful,
            (double)n / m1, (double)n / m8 );
  }

  fd_sha512_delete( fd_sha512_leave( sha ) );
  free( pub );
  free( prv );
  free( out_gful );
  free( out_gbar );
  free( out_cpu8 );
  free( out_cpu1 );
  free( host_arena );
  free( host_items );
}

int
main( int argc, char ** argv ) {
  setbuf( stdout, NULL );

  uint reps = 11U;
  int  skip_bench = 0;
  for( int a = 1; a < argc; a++ ) {
    if( strcmp( argv[a], "--test-only" ) == 0 ) skip_bench = 1;
    else if( strncmp( argv[a], "--reps=", 7UL ) == 0 ) reps = (uint)atoi( argv[a] + 7 );
  }
  if( reps < 1U )  reps = 1U;
  if( reps > 31U ) reps = 31U;
  if( (reps & 1U) == 0U ) reps++;

  fd_gpu_coproc_t * gpu = fd_gpu_coproc_init( NULL );
  CHECK( gpu != NULL );
  printf( "Emberdancer Vulkan GPU Co-Processor initialized:\n"
          "  Device        : %s\n"
          "  Subgroup Size : %u\n"
          "  Resizable BAR : %s\n"
          "  Bench samples : %u (median)\n\n",
          fd_gpu_coproc_device_name( gpu ),
          fd_gpu_coproc_subgroup_size( gpu ),
          fd_gpu_coproc_has_resizable_bar( gpu ) ? "YES (DEVICE_LOCAL | HOST_VISIBLE)" : "NO (HOST_CACHED staging)",
          reps );

  run_lthash_acid_tests( gpu );
  printf( "\n" );
  run_ed25519_acid_tests( gpu );

  /* Verify HOST_CACHED staging fallback path (force_staging = 1) produces identical results */
  {
    fd_gpu_coproc_cfg_t stg_cfg = {
      .max_acct_items    = 1024UL,
      .max_acct_arena_sz = 4UL << 20,
      .max_ed25519_items = 1024UL,
      .max_msg_arena_sz  = 2UL << 20,
      .force_staging     = 1
    };
    fd_gpu_coproc_t * gpu_stg = fd_gpu_coproc_init( &stg_cfg );
    CHECK( gpu_stg != NULL && fd_gpu_coproc_has_resizable_bar( gpu_stg ) == 0 );
    uchar arena[4096];
    ulong s = 0x57A6146FULL;
    rng_fill( &s, arena, sizeof(arena) );
    fd_gpu_acct_delta_t it = {0};
    rng_fill( &s, it.pubkey, 32UL );
    rng_fill( &s, it.post_owner, 32UL );
    it.post_lamports = 42UL;
    it.post_data_off = 0U;
    it.post_data_len = 2048U;
    it.flags         = FD_GPU_ACCT_DELTA_POST;
    fd_lthash_value_t b_bar[1], b_stg[1];
    fd_lthash_zero( b_bar );
    fd_lthash_zero( b_stg );
    fd_gpu_coproc_bind_acct_arena( gpu,     arena, sizeof(arena) );
    fd_gpu_coproc_bind_acct_arena( gpu_stg, arena, sizeof(arena) );
    CHECK( fd_gpu_lthash_accumulate_deltas( gpu,     &it, 1UL, b_bar ) == FD_GPU_COPROC_SUCCESS );
    CHECK( fd_gpu_lthash_accumulate_deltas( gpu_stg, &it, 1UL, b_stg ) == FD_GPU_COPROC_SUCCESS );
    assert_lthash_bit_exact( "staging_fallback_lthash", b_stg, b_bar );
    fd_gpu_coproc_destroy( gpu_stg );
    printf( "  [PASS] Automatic HOST_CACHED staging fallback path verified bit-exact with BAR path!\n" );
  }

  /* Verify dual-32-lane Wave64 (gl_SubgroupSize == 64) fallback path when hardware supports Wave64 */
  {
    fd_gpu_coproc_cfg_t w64_cfg = {
      .force_wave64 = 1
    };
    fd_gpu_coproc_t * gpu_w64 = fd_gpu_coproc_init( &w64_cfg );
    if( gpu_w64 ) {
      CHECK( fd_gpu_coproc_subgroup_size( gpu_w64 ) == 64U );
      printf( "\n=== Qualifying Hardware Wave64 (gl_SubgroupSize == 64) Dual-Half-Wave Fallback ===\n" );
      run_lthash_acid_tests( gpu_w64 );
      run_ed25519_acid_tests( gpu_w64 );
      fd_gpu_coproc_destroy( gpu_w64 );
      printf( "  [PASS] Hardware Wave64 (gl_SubgroupSize == 64) LtHash + Ed25519 acid suites 100%% bit-exact!\n" );
    } else {
      printf( "  [INFO] Hardware is fixed Warp32-only (Wave64 unsupported on this GPU); Wave64 test skipped.\n" );
    }
  }

  if( !skip_bench ) {
    ulong pool_alloc_sz = (sizeof(cpu_pool_t) + 127UL) & ~127UL;
    cpu_pool_t * pool = (cpu_pool_t *)aligned_alloc( 128UL, pool_alloc_sz );
    CHECK( pool != NULL );
    memset( pool, 0, pool_alloc_sz );
    pthread_barrier_init( &pool->bar_start, NULL, 9U );
    pthread_barrier_init( &pool->bar_done,  NULL, 9U );

    pthread_attr_t attr;
    CHECK( pthread_attr_init( &attr ) == 0 );
    CHECK( pthread_attr_setstacksize( &attr, 8UL << 20 ) == 0 );

    pthread_t    th[8];
    worker_arg_t args[8];
    for( uint t = 0U; t < 8U; t++ ) {
      args[t].pool = pool;
      args[t].tid  = t;
      CHECK( pthread_create( &th[t], &attr, cpu_worker_main, &args[t] ) == 0 );
    }
    pthread_attr_destroy( &attr );

    run_lthash_benchmarks( gpu, pool, reps );
    run_ed25519_benchmarks( gpu, pool, reps );

    pool->op = POOL_OP_QUIT;
    pthread_barrier_wait( &pool->bar_start );
    for( uint t = 0U; t < 8U; t++ ) pthread_join( th[t], NULL );
    pthread_barrier_destroy( &pool->bar_start );
    pthread_barrier_destroy( &pool->bar_done );
    free( pool );
  }

  fd_gpu_coproc_destroy( gpu );
  printf( "\nALL ACID TESTS AND BENCHMARKS PASSED CLEANLY.\n" );
  return 0;
}
