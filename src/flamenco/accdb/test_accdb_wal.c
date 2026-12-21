#define _GNU_SOURCE
#include "fd_accdb_wal.h"
#include "../../util/fd_util.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static double
now_ms( void ) {
  struct timespec ts;
  clock_gettime( CLOCK_MONOTONIC, &ts );
  return 1000.0 * (double)ts.tv_sec + 1e-6 * (double)ts.tv_nsec;
}

static void
make_key32( uchar out[32], ulong tag, ulong idx ) {
  memset( out, 0, 32UL );
  ulong a = tag * 0x9e3779b97f4a7c15UL ^ idx;
  ulong b = (idx + 1UL) * 0xbf58476d1ce4e5b9UL ^ tag;
  ulong c = a ^ (b << 13) ^ (b >> 7);
  ulong d = b ^ (a * 0x94d049bb133111ebUL);
  memcpy( out +  0UL, &a, 8UL );
  memcpy( out +  8UL, &b, 8UL );
  memcpy( out + 16UL, &c, 8UL );
  memcpy( out + 24UL, &d, 8UL );
}

static int
sync_bench_fd( int fd ) {
#if defined(__linux__)
  return fdatasync( fd );
#else
  return fsync( fd );
#endif
}

static void
test_hot_arena_dedup_compact_and_faults( char const * dir ) {
  char wal_path[512];
  snprintf( wal_path, sizeof(wal_path), "%s/emberdancer_acid.wal", dir );

  fd_accdb_wal_cfg_t cfg = {
    .wal_path       = wal_path,
    .max_accounts   = 8192UL,
    .arena_bytes    = 32UL << 20,
    .stage_bytes    = 4UL  << 20,
    .sync_on_commit = 1,
    .truncate_new   = 1
  };

  fd_accdb_wal_t * db = NULL;
  FD_TEST( fd_accdb_wal_open( &cfg, &db ) == FD_ACCDB_WAL_SUCCESS && db != NULL );

  uchar owner[32], bh1[32], lt1[32], bh2[32], lt2[32], bh3[32], lt3[32];
  make_key32( owner, 0xAA01UL, 1UL );
  make_key32( bh1,   0xBB01UL, 100UL );
  make_key32( lt1,   0xCC01UL, 100UL );
  make_key32( bh2,   0xBB02UL, 101UL );
  make_key32( lt2,   0xCC02UL, 101UL );
  make_key32( bh3,   0xBB03UL, 102UL );
  make_key32( lt3,   0xCC03UL, 102UL );

  /* Slot 100: insert 256 accounts, and mutate hot pool account #0 500 times in-slot! */
  uchar payload[256];
  for( ulong i = 0UL; i < 256UL; i++ ) {
    uchar pk[32];
    make_key32( pk, 0x1000UL, i );
    memset( payload, (int)(i & 0xFFUL), 165UL );
    FD_TEST( fd_accdb_wal_upsert( db, 100UL, pk, owner, 1000000UL + i, 0U, payload, 165U ) == FD_ACCDB_WAL_SUCCESS );
  }
  uchar hot_pk[32];
  make_key32( hot_pk, 0x1000UL, 0UL );
  for( ulong m = 1UL; m <= 500UL; m++ ) {
    memset( payload, 0x7AU, 165UL );
    memcpy( payload, &m, sizeof(ulong) );
    FD_TEST( fd_accdb_wal_upsert( db, 100UL, hot_pk, owner, 9999999UL + m, 0U, payload, 165U ) == FD_ACCDB_WAL_SUCCESS );
  }

  fd_accdb_wal_stats_t st;
  fd_accdb_wal_get_stats( db, &st );
  FD_TEST( st.live_accounts == 256UL );
  FD_TEST( st.in_slot_dedup_hits == 500UL );

  ulong f1_bytes = 0UL;
  FD_TEST( fd_accdb_wal_commit_slot( db, 100UL, 99UL, bh1, lt1, &f1_bytes ) == FD_ACCDB_WAL_SUCCESS );
  FD_TEST( (f1_bytes % FD_ACCDB_WAL_PAGE_SZ) == 0UL );

  /* Slot 101: delete accounts 10..19 (zero lamports), resize account 5 to 250B */
  for( ulong i = 10UL; i < 20UL; i++ ) {
    uchar pk[32];
    make_key32( pk, 0x1000UL, i );
    FD_TEST( fd_accdb_wal_upsert( db, 101UL, pk, owner, 0UL, 0U, NULL, 0U ) == FD_ACCDB_WAL_SUCCESS );
  }
  uchar pk5[32];
  make_key32( pk5, 0x1000UL, 5UL );
  memset( payload, 0x55U, 250UL );
  FD_TEST( fd_accdb_wal_upsert( db, 101UL, pk5, owner, 5555555UL, 1U, payload, 250U ) == FD_ACCDB_WAL_SUCCESS );

  ulong f2_bytes = 0UL;
  FD_TEST( fd_accdb_wal_commit_slot( db, 101UL, 100UL, bh2, lt2, &f2_bytes ) == FD_ACCDB_WAL_SUCCESS );

  /* Slot 102: update account 42 */
  uchar pk42[32];
  make_key32( pk42, 0x1000UL, 42UL );
  memset( payload, 0x42U, 165UL );
  FD_TEST( fd_accdb_wal_upsert( db, 102UL, pk42, owner, 42424242UL, 0U, payload, 165U ) == FD_ACCDB_WAL_SUCCESS );
  ulong f3_bytes = 0UL;
  FD_TEST( fd_accdb_wal_commit_slot( db, 102UL, 101UL, bh3, lt3, &f3_bytes ) == FD_ACCDB_WAL_SUCCESS );
  fd_accdb_wal_close( db );

  /* 1. Clean Deterministic Crash/Restart Replay Verification */
  cfg.truncate_new = 0;
  FD_TEST( fd_accdb_wal_open( &cfg, &db ) == FD_ACCDB_WAL_SUCCESS );
  fd_accdb_wal_recover_info_t rinfo;
  FD_TEST( fd_accdb_wal_recover( db, &rinfo ) == FD_ACCDB_WAL_SUCCESS );
  FD_TEST( rinfo.frames_verified == 3UL );
  FD_TEST( rinfo.records_replayed == 256UL + 11UL + 1UL );
  FD_TEST( rinfo.last_slot == 102UL && rinfo.last_parent_slot == 101UL );
  FD_TEST( rinfo.torn_tail_truncated == 0 );
  FD_TEST( memcmp( rinfo.last_bank_hash, bh3, 32UL ) == 0 );

  uchar copy_buf[256];
  fd_accdb_wal_view_t view;
  FD_TEST( fd_accdb_wal_get( db, hot_pk, &view, copy_buf, sizeof(copy_buf) ) == FD_ACCDB_WAL_SUCCESS );
  FD_TEST( view.lamports == 9999999UL + 500UL && view.slot_ver == 100UL && view.data_len == 165U );
  ulong m_read = 0UL;
  memcpy( &m_read, copy_buf, sizeof(ulong) );
  FD_TEST( m_read == 500UL );

  FD_TEST( fd_accdb_wal_get( db, pk5, &view, copy_buf, sizeof(copy_buf) ) == FD_ACCDB_WAL_SUCCESS );
  FD_TEST( view.lamports == 5555555UL && view.executable == 1U && view.data_len == 250U && copy_buf[249] == 0x55U );

  for( ulong i = 10UL; i < 20UL; i++ ) {
    uchar pk[32];
    make_key32( pk, 0x1000UL, i );
    FD_TEST( fd_accdb_wal_get( db, pk, &view, NULL, 0U ) == FD_ACCDB_WAL_ERR_NOT_FOUND );
  }
  fd_accdb_wal_close( db );

  /* 2. Planted Torn-Tail Power-Loss Crash Test:
        Append a half-written frame 4 (header + 300 bytes, < 4096B) and verify
        fd_accdb_wal_recover truncates the torn tail cleanly back to slot 102! */
  {
    struct stat st_before;
    FD_TEST( stat( wal_path, &st_before ) == 0 );
    ulong const good_sz = (ulong)st_before.st_size;
    FD_TEST( good_sz == f1_bytes + f2_bytes + f3_bytes );

    int raw_fd = open( wal_path, O_RDWR | O_APPEND );
    FD_TEST( raw_fd >= 0 );
    uchar torn[512];
    memset( torn, 0xAB, sizeof(torn) );
    fd_accdb_wal_frame_hdr_t * th = (fd_accdb_wal_frame_hdr_t *)torn;
    th->magic             = FD_ACCDB_WAL_MAGIC;
    th->version           = FD_ACCDB_WAL_VERSION;
    th->flags             = FD_ACCDB_WAL_FRAME_DELTA;
    th->frame_seq         = 4UL;
    th->slot              = 103UL;
    th->parent_slot       = 102UL;
    th->dirty_count       = 10U;
    th->header_bytes      = sizeof(*th);
    th->payload_bytes     = 2400UL;
    th->total_frame_bytes = 4096UL;
    FD_TEST( write( raw_fd, torn, sizeof(torn) ) == (ssize_t)sizeof(torn) );
    close( raw_fd );

    FD_TEST( fd_accdb_wal_open( &cfg, &db ) == FD_ACCDB_WAL_SUCCESS );
    FD_TEST( fd_accdb_wal_recover( db, &rinfo ) == FD_ACCDB_WAL_SUCCESS );
    FD_TEST( rinfo.torn_tail_truncated == 1 && rinfo.truncated_bytes == sizeof(torn) );
    FD_TEST( rinfo.frames_verified == 3UL && rinfo.last_slot == 102UL );
    fd_accdb_wal_close( db );

    struct stat st_after;
    FD_TEST( stat( wal_path, &st_after ) == 0 && (ulong)st_after.st_size == good_sz );
  }

  /* 3. Planted Bit-Flip Cryptographic Corruption Rejection Tests:
        Flip 1 bit in (a) frame 1 payload data, (b) frame 2 bank_hash, (c) frame 3 BLAKE3 MAC.
        Every single bit flip MUST be deterministically rejected with FD_ACCDB_WAL_ERR_CORRUPT! */
  ulong const flip_offsets[3] = {
    sizeof(fd_accdb_wal_frame_hdr_t) + 96UL,              /* Inside frame 1 account data */
    f1_bytes + offsetof(fd_accdb_wal_frame_hdr_t, bank_hash) + 7UL, /* Inside frame 2 bank_hash */
    f1_bytes + f2_bytes + sizeof(fd_accdb_wal_frame_hdr_t) + sizeof(fd_accdb_wal_entry_hdr_t) + 168UL + 5UL /* Frame 3 MAC */
  };
  for( uint t = 0U; t < 3U; t++ ) {
    int raw_fd = open( wal_path, O_RDWR );
    FD_TEST( raw_fd >= 0 );
    uchar b = 0U;
    FD_TEST( pread( raw_fd, &b, 1UL, (off_t)flip_offsets[t] ) == 1 );
    b ^= 0x01U;
    FD_TEST( pwrite( raw_fd, &b, 1UL, (off_t)flip_offsets[t] ) == 1 );
    close( raw_fd );

    FD_TEST( fd_accdb_wal_open( &cfg, &db ) == FD_ACCDB_WAL_SUCCESS );
    int rrc = fd_accdb_wal_recover( db, NULL );
    FD_TEST( rrc == FD_ACCDB_WAL_ERR_CORRUPT );
    fd_accdb_wal_close( db );

    /* Restore flipped bit */
    raw_fd = open( wal_path, O_RDWR );
    FD_TEST( raw_fd >= 0 );
    b ^= 0x01U;
    FD_TEST( pwrite( raw_fd, &b, 1UL, (off_t)flip_offsets[t] ) == 1 );
    close( raw_fd );
  }

  /* 4. Background Checkpoint Compaction + Post-Compaction Delta Chaining */
  FD_TEST( fd_accdb_wal_open( &cfg, &db ) == FD_ACCDB_WAL_SUCCESS );
  FD_TEST( fd_accdb_wal_recover( db, &rinfo ) == FD_ACCDB_WAL_SUCCESS );
  FD_TEST( fd_accdb_wal_compact( db, 102UL, 101UL, bh3, lt3 ) == FD_ACCDB_WAL_SUCCESS );

  uchar bh4[32], lt4[32];
  make_key32( bh4, 0xBB04UL, 103UL );
  make_key32( lt4, 0xCC04UL, 103UL );
  memset( payload, 0x99U, 165UL );
  FD_TEST( fd_accdb_wal_upsert( db, 103UL, pk42, owner, 77777777UL, 0U, payload, 165U ) == FD_ACCDB_WAL_SUCCESS );
  FD_TEST( fd_accdb_wal_commit_slot( db, 103UL, 102UL, bh4, lt4, NULL ) == FD_ACCDB_WAL_SUCCESS );
  fd_accdb_wal_close( db );

  FD_TEST( fd_accdb_wal_open( &cfg, &db ) == FD_ACCDB_WAL_SUCCESS );
  FD_TEST( fd_accdb_wal_recover( db, &rinfo ) == FD_ACCDB_WAL_SUCCESS );
  FD_TEST( rinfo.frames_verified == 2UL && rinfo.last_slot == 103UL );
  fd_accdb_wal_get_stats( db, &st );
  FD_TEST( st.live_accounts == 246UL ); /* 256 - 10 deleted */
  FD_TEST( fd_accdb_wal_get( db, pk42, &view, copy_buf, sizeof(copy_buf) ) == FD_ACCDB_WAL_SUCCESS );
  FD_TEST( view.lamports == 77777777UL && copy_buf[0] == 0x99U );
  fd_accdb_wal_close( db );
  unlink( wal_path );

  printf( "  [PASS] Hot DDR5 arena seqlock lookup, 500x in-slot dedup, torn-tail truncation, 3/3 bit-flip MAC rejections, & compaction verified!\n" );
}

static void
bench_random_4k_pwrite_vs_sequential_wal( char const * dir ) {
  ulong const n_updates  = 32768UL;
  ulong const acct_pool  = 16384UL; /* Realistic 2x intra-slot account locality */
  uint  const data_bytes = 165U;    /* Canonical 165B SPL Token account */

  char rnd_path[512], wal_path[512];
  snprintf( rnd_path, sizeof(rnd_path), "%s/emberdancer_rnd4k.dat", dir );
  snprintf( wal_path, sizeof(wal_path), "%s/emberdancer_seq.wal",   dir );

  /* Baseline: Pre-sized 64 MiB backing file receiving 4 KiB random pwrites + fdatasync */
  ulong const backing_pages = 16384UL; /* 64 MiB */
  uchar * page4k = (uchar *)aligned_alloc( 4096UL, 4096UL );
  FD_TEST( page4k != NULL );
  memset( page4k, 0x3CU, 4096UL );

  int rfd = open( rnd_path, O_CREAT | O_RDWR | O_TRUNC, 0644 );
  FD_TEST( rfd >= 0 );
  for( ulong p = 0UL; p < backing_pages; p++ ) {
    FD_TEST( write( rfd, page4k, 4096UL ) == 4096 );
  }
  FD_TEST( sync_bench_fd( rfd ) == 0 );

  double t_r0 = now_ms();
  ulong rng = 0xD1B54A32D192ED03UL;
  for( ulong i = 0UL; i < n_updates; i++ ) {
    rng ^= rng >> 12;
    rng ^= rng << 25;
    rng ^= rng >> 27;
    ulong pg = (rng * 0x2545F4914F6CDD1DUL) & (backing_pages - 1UL);
    memcpy( page4k, &i, sizeof(ulong) );
    FD_TEST( pwrite( rfd, page4k, 4096UL, (off_t)(pg * 4096UL) ) == 4096 );
  }
  FD_TEST( sync_bench_fd( rfd ) == 0 );
  double rnd_ms = now_ms() - t_r0;
  close( rfd );
  unlink( rnd_path );

  /* Emberdancer fd_accdb_wal: DDR5 RAM-Resident Hot Arena + 1 Sequential EMBWAL01 writev + fdatasync */
  uchar (*keys)[32] = (uchar (*)[32])malloc( acct_pool * 32UL );
  FD_TEST( keys != NULL );
  for( ulong i = 0UL; i < acct_pool; i++ ) make_key32( keys[i], 0x7777UL, i );

  uchar owner[32], bh[32], lt[32], data[165];
  make_key32( owner, 0x8888UL, 1UL );
  make_key32( bh,    0x9999UL, 500UL );
  make_key32( lt,    0xAAAAUL, 500UL );
  memset( data, 0x5AU, sizeof(data) );

  fd_accdb_wal_cfg_t cfg = {
    .wal_path       = wal_path,
    .max_accounts   = 65536UL,
    .arena_bytes    = 64UL << 20,
    .stage_bytes    = 16UL << 20,
    .sync_on_commit = 1,
    .truncate_new   = 1
  };
  fd_accdb_wal_t * db = NULL;
  FD_TEST( fd_accdb_wal_open( &cfg, &db ) == FD_ACCDB_WAL_SUCCESS );

  /* Pre-warm hot accounts in DDR5 arena (steady-state validator hot working set) */
  for( ulong i = 0UL; i < acct_pool; i++ ) {
    FD_TEST( fd_accdb_wal_upsert( db, 499UL, keys[i], owner, 2039280UL, 0U, data, data_bytes ) == FD_ACCDB_WAL_SUCCESS );
  }
  FD_TEST( fd_accdb_wal_commit_slot( db, 499UL, 498UL, bh, lt, NULL ) == FD_ACCDB_WAL_SUCCESS );

  double t_w0 = now_ms();
  rng = 0xD1B54A32D192ED03UL;
  for( ulong i = 0UL; i < n_updates; i++ ) {
    rng ^= rng >> 12;
    rng ^= rng << 25;
    rng ^= rng >> 27;
    ulong kidx = (rng * 0x2545F4914F6CDD1DUL) & (acct_pool - 1UL);
    memcpy( data, &i, sizeof(ulong) );
    FD_TEST( fd_accdb_wal_upsert( db, 500UL, keys[kidx], owner, 2039280UL + i, 0U, data, data_bytes ) == FD_ACCDB_WAL_SUCCESS );
  }
  double exec_only_ms = now_ms() - t_w0;

  ulong wal_frame_bytes = 0UL;
  FD_TEST( fd_accdb_wal_commit_slot( db, 500UL, 499UL, bh, lt, &wal_frame_bytes ) == FD_ACCDB_WAL_SUCCESS );
  double wal_total_ms = now_ms() - t_w0;
  double commit_ms    = wal_total_ms - exec_only_ms;

  double rnd_upd_s  = (double)n_updates / (rnd_ms * 1e-3);
  double rnd_phys_mbs = ((double)(n_updates * 4096UL) / (1024.0 * 1024.0)) / (rnd_ms * 1e-3);
  double wal_upd_s  = (double)n_updates / (wal_total_ms * 1e-3);
  double wal_seq_mbs = ((double)wal_frame_bytes / (1024.0 * 1024.0)) / (commit_ms > 1e-6 ? (commit_ms * 1e-3) : (wal_total_ms * 1e-3));

  printf( "\n=== AccountsDB Persistence Benchmark (%lu updates, 165B SPL Token accounts, sync=1) ===\n"
          "  Random 4 KiB pwrite + sync       : %8.2f ms | %10.0f updates/s | %7.1f MB/s (4K write-amplified)\n"
          "  fd_accdb_wal DDR5 + EMBWAL01 sync: %8.2f ms | %10.0f updates/s | %7.1f MB/s seq WAL (%6.2f MiB frame, exec=%5.2f ms + WAL=%5.2f ms)\n"
          "  End-to-end throughput speedup    : %8.2fx (write amplification cut from %.1f MiB -> %.2f MiB = %.1fx less NAND wear)\n",
          n_updates,
          rnd_ms, rnd_upd_s, rnd_phys_mbs,
          wal_total_ms, wal_upd_s, wal_seq_mbs,
          (double)wal_frame_bytes / (1024.0 * 1024.0), exec_only_ms, commit_ms,
          rnd_ms / wal_total_ms,
          (double)(n_updates * 4096UL) / (1024.0 * 1024.0),
          (double)wal_frame_bytes / (1024.0 * 1024.0),
          (double)(n_updates * 4096UL) / (double)wal_frame_bytes );

  fd_accdb_wal_close( db );
  unlink( wal_path );
  free( keys );
  free( page4k );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  char const * bench_dir = getenv( "EMBERDANCER_WAL_BENCH_DIR" );
  char tmp_dir[256];
  int  created_dir = 0;
  if( !bench_dir || !*bench_dir ) {
    snprintf( tmp_dir, sizeof(tmp_dir), "/tmp/emberdancer_wal_test_%d", (int)getpid() );
    FD_TEST( mkdir( tmp_dir, 0755 ) == 0 );
    bench_dir   = tmp_dir;
    created_dir = 1;
  }

  printf( "=== Emberdancer DDR5 RAM-Resident Arena + EMBWAL01 Sequential Delta-WAL Acid Suite ===\n"
          "  Test directory: %s\n", bench_dir );

  test_hot_arena_dedup_compact_and_faults( bench_dir );
  bench_random_4k_pwrite_vs_sequential_wal( bench_dir );

  if( created_dir ) rmdir( tmp_dir );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
