#define _POSIX_C_SOURCE 200809L
#include "fd_zk_sidecar.h"
#include "fd_bank.h"
#include "fd_hashes.h"
#include "fd_fork_journal.h"
#include "../accdb/fd_accdb.h"
#include "../../ballet/sha256/fd_sha256.h"
#include "../../ballet/txn/fd_txn.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define FD_ZK_SIDECAR_RING_CAP      (8UL)
#define FD_ZK_SIDECAR_INIT_ENTRIES  (16384UL)
#define FD_ZK_SIDECAR_INIT_ARENA    (32UL << 20)
#define FD_ZK_SIDECAR_INIT_WIRE     ( 2UL << 20)

/* Default journal region (see fd_exec_gpu.c for the entry count) */
#define FD_ZK_SIDECAR_JOURNAL_CNT   (16UL)
#define FD_ZK_SIDECAR_JOURNAL_ENTRY (1UL << 19)
#define FD_ZK_SIDECAR_JOURNAL_ARENA (1UL << 30)

/* Flags of fd_zk_wit_hdr_t */
#define FD_ZK_WIT_PARENT_INNER  (1U) /* parent_inner_hash is known */
#define FD_ZK_WIT_HASHES_OK     (2U) /* bank hashes follow from the packet's contents */
#define FD_ZK_WIT_HAS_WIRE      (4U)
#define FD_ZK_WIT_CHANGES_OK    (8U) /* the change table accounts for all of child_lthash - parent_lthash */

/* Mainnet SPL Token & Token-2022 program IDs for fast sidecar token census */
static uchar const SPL_TOKEN_ID[32] = {
  0x06,0xdd,0xf6,0xe1,0xd7,0x65,0xa1,0x93,0xd9,0xcb,0xe1,0x46,0xce,0xeb,0x79,0xac,
  0x1c,0xb4,0x85,0xed,0x5f,0x5b,0x37,0x91,0x3a,0x8c,0xf5,0x85,0x7e,0xff,0x00,0xa9
};
static uchar const TOKEN_2022_ID[32] = {
  0x06,0xdd,0xf6,0xe1,0xee,0x75,0x8f,0xde,0x18,0x42,0x5d,0xbc,0xe4,0x6c,0xcd,0xda,
  0xb6,0x1a,0xfc,0x4d,0x83,0xb9,0x0d,0x27,0xfe,0xbd,0xf9,0x28,0xd8,0xa1,0x8b,0xfc
};

/* What a journal keeps about its block in fd_fork_journal_t user */
typedef struct {
  ulong parent_slot;
  uchar parent_bank_hash[32];
  uchar parent_lthash[2048];
} fd_zk_block_t;

FD_STATIC_ASSERT( sizeof(fd_zk_block_t)<=FD_FORK_JOURNAL_USER_SZ, fd_zk_block_sz );

/* Inner hashes of the most recently finalized blocks, by bank hash, in
   fd_fork_journal_region_t user.  A block's packet needs that of its
   parent, which can be on any fork and may have been finalized by
   another process. */
#define FD_ZK_INNER_CNT (64UL)

typedef struct {
  ulong seq; /* odd while being written */
  uchar bank_hash[32];
  uchar inner_hash[32];
} fd_zk_inner_t;

typedef struct {
  ulong         cnt;
  fd_zk_inner_t ele[ FD_ZK_INNER_CNT ];
} fd_zk_inner_tab_t;

FD_STATIC_ASSERT( sizeof(fd_zk_inner_tab_t)<=FD_FORK_JOURNAL_REGION_USER_SZ, fd_zk_inner_tab_sz );

/* Header of `<dir>/block-<slot>.zkwit` (`EMBDZK01`, 176 bytes little-endian) */
typedef struct __attribute__((packed)) {
  char  magic[8];              /* "EMBDZK01" */
  uint  version;               /* 1 */
  uint  flags;                 /* FD_ZK_WIT_* */
  ulong slot;
  ulong parent_slot;
  ulong signature_count;
  ulong txn_count;
  ulong changed_account_count;
  ulong spl_token_deltas;
  ulong token2022_deltas;
  ulong handoff_ns;
  uchar parent_bank_hash[32];
  uchar parent_inner_hash[32];
  uchar last_blockhash[32];
  uchar bank_hash[32];
} fd_zk_wit_hdr_t;

typedef struct {
  int                   enabled;
  char                  out_dir[ 1024 ];

  /* Prior states of the accounts of every block in progress.  In shared
     memory; the rest of this struct is private to the process. */
  fd_fork_journal_region_t * journal;
  int                        journal_attached; /* provided by fd_zk_sidecar_journal_attach */

  int                   have_env_parent_inner;
  uchar                 env_parent_inner[32];

  /* Export ring, filled by slot_finalize and emptied by a detached writer
     thread.  Exists in each process that finalizes blocks. */
  pthread_mutex_t       produce_mu; /* one slot_finalize at a time */
  pthread_t             bg_thread;
  int                   bg_started;
  pthread_mutex_t       ring_mu;
  pthread_cond_t        ring_not_empty;
  pthread_cond_t        ring_drained;
  ulong                 ring_head; /* producer writes ring[ring_head % CAP] */
  ulong                 ring_tail; /* consumer reads  ring[ring_tail % CAP] */
  int                   bg_writing;
  fd_zk_ring_item_t     ring[ FD_ZK_SIDECAR_RING_CAP ];

  fd_zk_sidecar_stats_t stats;
} fd_zk_sidecar_state_t;

static fd_zk_sidecar_state_t g_zk = {
  .produce_mu     = PTHREAD_MUTEX_INITIALIZER,
  .ring_mu        = PTHREAD_MUTEX_INITIALIZER,
  .ring_not_empty = PTHREAD_COND_INITIALIZER,
  .ring_drained   = PTHREAD_COND_INITIALIZER,
};

static inline ulong
zk_now_ns( void ) {
  struct timespec ts;
  clock_gettime( CLOCK_MONOTONIC, &ts );
  return (ulong)ts.tv_sec * 1000000000UL + (ulong)ts.tv_nsec;
}

static int
parse_hex32( char const * hex, uchar out[32] ) {
  if( !hex || strlen( hex ) != 64UL ) return -1;
  for( ulong i = 0UL; i < 32UL; i++ ) {
    uint hi, lo;
    char c0 = hex[2UL*i], c1 = hex[2UL*i + 1UL];
    if     ( c0 >= '0' && c0 <= '9' ) hi = (uint)(c0 - '0');
    else if( c0 >= 'a' && c0 <= 'f' ) hi = (uint)(c0 - 'a' + 10);
    else if( c0 >= 'A' && c0 <= 'F' ) hi = (uint)(c0 - 'A' + 10);
    else return -1;
    if     ( c1 >= '0' && c1 <= '9' ) lo = (uint)(c1 - '0');
    else if( c1 >= 'a' && c1 <= 'f' ) lo = (uint)(c1 - 'a' + 10);
    else if( c1 >= 'A' && c1 <= 'F' ) lo = (uint)(c1 - 'A' + 10);
    else return -1;
    out[i] = (uchar)((hi << 4) | lo);
  }
  return 0;
}

static int
cmp_change_rec( void const * a, void const * b ) {
  fd_zk_change_rec_t const * x = (fd_zk_change_rec_t const *)a;
  fd_zk_change_rec_t const * y = (fd_zk_change_rec_t const *)b;
  return memcmp( x->pubkey, y->pubkey, 32UL );
}

static int
write_all_fd( int fd, void const * buf, ulong len ) {
  uchar const * p = (uchar const *)buf;
  ulong rem = len;
  while( rem > 0UL ) {
    ssize_t n = write( fd, p, rem );
    if( n < 0 ) {
      if( errno == EINTR ) continue;
      return -1;
    }
    p   += (ulong)n;
    rem -= (ulong)n;
  }
  return 0;
}

/* Many deployments reserve 10 MiB for a much smaller ELF. Preserve
   the entire account, including its padding, with sparse zero runs. */
static int
write_image( int fd, uchar const * buf, ulong len ) {
  static uchar const zeros[65536];
  ulong start = 0UL;
  for( ulong at=0UL; at+sizeof(zeros)<=len; at+=sizeof(zeros) ) {
    if( memcmp( buf+at, zeros, sizeof(zeros) ) ) continue;
    if( at>start && write_all_fd( fd, buf+start, at-start ) ) return -1;
    while( at+2UL*sizeof(zeros)<=len && !memcmp( buf+at+sizeof(zeros), zeros, sizeof(zeros) ) ) at += sizeof(zeros);
    start = at+sizeof(zeros);
    if( lseek( fd, (off_t)start, SEEK_SET )<0 ) return -1;
  }
  if( start<len ) return write_all_fd( fd, buf+start, len-start );
  return ftruncate( fd, (off_t)len );
}

static void
compute_inner_hash( uchar const prev_bank_hash[32],
                    ulong       sig_count,
                    uchar const last_blockhash[32],
                    uchar       out[32] ) {
  fd_sha256_t sha;
  fd_sha256_init( &sha );
  fd_sha256_append( &sha, prev_bank_hash, 32UL );
  fd_sha256_append( &sha, &sig_count, sizeof(ulong) );
  fd_sha256_append( &sha, last_blockhash, 32UL );
  fd_sha256_fini( &sha, out );
}

/* changes_ok returns 1 if the change table explains the whole difference
   between the two LtHashes.  0 means that a write was not recorded. */

static int
changes_ok( fd_zk_ring_item_t const * it ) {
  fd_lthash_value_t sum[1], want[1], h[2];
  fd_lthash_zero( sum );
  for( ulong i=0UL; i<it->change_cnt; i++ ) {
    fd_zk_change_rec_t const * c = &it->changes[i];
    uchar const *       pk [2] = { c->pubkey,                         c->pubkey                         };
    uchar const *       ow [2] = { c->prev_owner,                     c->post_owner                     };
    ulong               la [2] = { c->prev_lamports,                  c->post_lamports                  };
    int                 ex [2] = { c->prev_executable,                c->post_executable                };
    uchar const *       da [2] = { it->data_arena + c->prev_data_off, it->data_arena + c->post_data_off };
    ulong               dl [2] = { c->prev_data_len,                  c->post_data_len                  };
    fd_lthash_value_t * out[2] = { h,                                 h+1                               };
    fd_hashes_account_lthash_xn( 2UL, pk, ow, la, ex, da, dl, out );
    fd_lthash_sub( sum, h   );
    fd_lthash_add( sum, h+1 );
  }
  memcpy( want->bytes, it->parent_lthash, 2048UL );
  fd_lthash_add( want, sum );
  return !memcmp( want->bytes, it->child_lthash, 2048UL );
}

/* block_name writes the common part of the names of a block's files.
   The first block exported for a slot gets block-<slot>.  A competing
   block for the same slot gets the start of its bank hash appended, so
   that neither overwrites the other. */

static void
block_name( char const * dir, fd_zk_ring_item_t const * it,
            char                      out[ static 64 ] ) {
  snprintf( out, 64UL, "block-%lu", it->slot );
  char path[ 1280 ];
  snprintf( path, sizeof(path), "%s/%s.zkwit", dir, out );
  int fd = open( path, O_RDONLY );
  if( fd < 0 ) return;
  fd_zk_wit_hdr_t wh;
  int competing = read( fd, &wh, sizeof(wh) ) == (ssize_t)sizeof(wh) && memcmp( wh.bank_hash, it->bank_hash, 32UL );
  close( fd );
  if( competing ) {
    uchar const * h = it->bank_hash;
    snprintf( out, 64UL, "block-%lu-%02x%02x%02x%02x%02x%02x%02x%02x", it->slot, h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7] );
  }
}

static int
zk_export_item( fd_zk_ring_item_t * it, char const * dir, void const * image, ulong image_sz ) {
  ulong const t0 = zk_now_ns();

  if( it->change_cnt > 1UL ) {
    qsort( it->changes, it->change_cnt, sizeof(fd_zk_change_rec_t), cmp_change_rec );
  }

  /* Count SPL Token & Token-2022 deltas and verify SBNK v2 hash invariants */
  ulong spl_deltas = 0UL;
  ulong t22_deltas = 0UL;
  for( ulong i = 0UL; i < it->change_cnt; i++ ) {
    fd_zk_change_rec_t const * c = &it->changes[i];
    uchar const * ow = c->post_present ? c->post_owner : c->prev_owner;
    if     ( !memcmp( ow, SPL_TOKEN_ID, 32UL ) ) spl_deltas++;
    else if( !memcmp( ow, TOKEN_2022_ID, 32UL ) ) t22_deltas++;
  }

  int sbnk_ok = 1;
  if( it->has_parent_inner ) {
    uchar check_parent[32];
    fd_sha256_t sha;
    fd_sha256_init( &sha );
    fd_sha256_append( &sha, it->parent_inner_hash, 32UL );
    fd_sha256_append( &sha, it->parent_lthash, 2048UL );
    fd_sha256_fini( &sha, check_parent );
    if( memcmp( check_parent, it->parent_bank_hash, 32UL ) != 0 ) sbnk_ok = 0;
  }
  {
    uchar inner[32], check_bank[32];
    compute_inner_hash( it->parent_bank_hash, it->signature_count, it->last_blockhash, inner );
    fd_sha256_t sha;
    fd_sha256_init( &sha );
    fd_sha256_append( &sha, inner, 32UL );
    fd_sha256_append( &sha, it->child_lthash, 2048UL );
    fd_sha256_fini( &sha, check_bank );
    if( memcmp( check_bank, it->bank_hash, 32UL ) != 0 ) sbnk_ok = 0;
  }

  int const complete = changes_ok( it );
  if( FD_UNLIKELY( !complete ) ) {
    FD_LOG_WARNING(( "fd_zk_sidecar: the change table of slot %lu does not account for the change of its LtHash", it->slot ));
  }

  if( image && (!complete || !sbnk_ok) ) return 0;

  char name[ 64 ];
  block_name( dir, it, name );

  /* 1. Write `SBNK` v2 `block-<slot>.bank` atomically */
  char tmp_path[ 1280 ], dst_path[ 1280 ];
  snprintf( tmp_path, sizeof(tmp_path), "%s/.%s.bank.tmp.%d", dir, name, (int)getpid() );
  snprintf( dst_path, sizeof(dst_path), "%s/%s.bank", dir, name );

  int fd = open( tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644 );
  if( fd >= 0 ) {
    uchar hdr[ 8 + 24 + 128 + 8 + 4096 + 8 ];
    ulong o = 0UL;
    uint const ver = 2U;
    ulong const crossed = 0UL;
    memcpy( hdr + o, "SBNK", 4UL );                 o += 4UL;
    memcpy( hdr + o, &ver, 4UL );                   o += 4UL;
    memcpy( hdr + o, &it->slot, 8UL );              o += 8UL;
    memcpy( hdr + o, &it->parent_slot, 8UL );       o += 8UL;
    memcpy( hdr + o, &crossed, 8UL );               o += 8UL;
    memcpy( hdr + o, it->parent_bank_hash, 32UL );  o += 32UL;
    memcpy( hdr + o, it->parent_inner_hash, 32UL ); o += 32UL;
    memcpy( hdr + o, it->last_blockhash, 32UL );    o += 32UL;
    memcpy( hdr + o, it->bank_hash, 32UL );         o += 32UL;
    memcpy( hdr + o, &it->signature_count, 8UL );   o += 8UL;
    memcpy( hdr + o, it->parent_lthash, 2048UL );   o += 2048UL;
    memcpy( hdr + o, it->child_lthash, 2048UL );    o += 2048UL;
    memcpy( hdr + o, &it->change_cnt, 8UL );        o += 8UL;

    int ok = (write_all_fd( fd, hdr, o ) == 0);
    for( ulong i = 0UL; ok && i < it->change_cnt; i++ ) {
      fd_zk_change_rec_t const * c = &it->changes[i];
      if( write_all_fd( fd, c->pubkey, 32UL ) != 0 ) { ok = 0; break; }
      if( !c->prev_present ) {
        uchar z = 0U;
        if( write_all_fd( fd, &z, 1UL ) != 0 ) { ok = 0; break; }
      } else {
        uchar side_hdr[ 1 + 8 + 32 + 1 + 8 ];
        side_hdr[0] = 1U;
        memcpy( side_hdr +  1, &c->prev_lamports, 8UL );
        memcpy( side_hdr +  9, c->prev_owner, 32UL );
        side_hdr[41] = c->prev_executable;
        memcpy( side_hdr + 42, &c->prev_data_len, 8UL );
        if( write_all_fd( fd, side_hdr, sizeof(side_hdr) ) != 0 ) { ok = 0; break; }
        if( c->prev_data_len && write_all_fd( fd, it->data_arena + c->prev_data_off, c->prev_data_len ) != 0 ) { ok = 0; break; }
      }
      if( !c->post_present ) {
        uchar z = 0U;
        if( write_all_fd( fd, &z, 1UL ) != 0 ) { ok = 0; break; }
      } else {
        uchar side_hdr[ 1 + 8 + 32 + 1 + 8 ];
        side_hdr[0] = 1U;
        memcpy( side_hdr +  1, &c->post_lamports, 8UL );
        memcpy( side_hdr +  9, c->post_owner, 32UL );
        side_hdr[41] = c->post_executable;
        memcpy( side_hdr + 42, &c->post_data_len, 8UL );
        if( write_all_fd( fd, side_hdr, sizeof(side_hdr) ) != 0 ) { ok = 0; break; }
        if( c->post_data_len && write_all_fd( fd, it->data_arena + c->post_data_off, c->post_data_len ) != 0 ) { ok = 0; break; }
      }
    }
    if( close( fd ) || !ok || rename( tmp_path, dst_path ) ) {
      (void)unlink( tmp_path );
      return 0;
    }
  } else return 0;

  /* 2. Write `SVMWIRE1` `block-<slot>.wire` atomically when present */
  int wrote_wire = 0;
  if( it->wire_used >= 8UL ) {
    snprintf( tmp_path, sizeof(tmp_path), "%s/.%s.wire.tmp.%d", dir, name, (int)getpid() );
    snprintf( dst_path, sizeof(dst_path), "%s/%s.wire", dir, name );
    int wfd = open( tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644 );
    if( wfd >= 0 ) {
      int ok = (write_all_fd( wfd, it->wire_buf, it->wire_used ) == 0);
      if( !close( wfd ) && ok && rename( tmp_path, dst_path ) == 0 ) wrote_wire = 1;
      else (void)unlink( tmp_path );
    }
  }

  if( it->wire_used && !wrote_wire ) return 0;
  if( image ) {
    snprintf( tmp_path, sizeof(tmp_path), "%s/.%s.execwit.tmp.%d", dir, name, (int)getpid() );
    snprintf( dst_path, sizeof(dst_path), "%s/%s.execwit", dir, name );
    int efd = open( tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644 );
    if( efd<0 ) return 0;
    int ok = !write_image( efd, image, image_sz );
    if( close( efd ) || !ok || rename( tmp_path, dst_path ) ) {
      (void)unlink( tmp_path );
      return 0;
    }
  }

  /* 3. Write `EMBDZK01` `block-<slot>.zkwit` last as the atomic ready-signal for `slot-receipt stream` */
  fd_zk_wit_hdr_t wh;
  memset( &wh, 0, sizeof(wh) );
  memcpy( wh.magic, "EMBDZK01", 8UL );
  wh.version               = 1U;
  wh.flags                 = (it->has_parent_inner ? FD_ZK_WIT_PARENT_INNER : 0U) | (sbnk_ok    ? FD_ZK_WIT_HASHES_OK  : 0U) |
                             (wrote_wire           ? FD_ZK_WIT_HAS_WIRE     : 0U) | (complete   ? FD_ZK_WIT_CHANGES_OK : 0U);
  wh.slot                  = it->slot;
  wh.parent_slot           = it->parent_slot;
  wh.signature_count       = it->signature_count;
  wh.txn_count             = it->txn_count;
  wh.changed_account_count = it->change_cnt;
  wh.spl_token_deltas      = spl_deltas;
  wh.token2022_deltas      = t22_deltas;
  wh.handoff_ns            = it->handoff_ns;
  memcpy( wh.parent_bank_hash,  it->parent_bank_hash,  32UL );
  memcpy( wh.parent_inner_hash, it->parent_inner_hash, 32UL );
  memcpy( wh.last_blockhash,    it->last_blockhash,    32UL );
  memcpy( wh.bank_hash,         it->bank_hash,         32UL );

  snprintf( tmp_path, sizeof(tmp_path), "%s/.%s.zkwit.tmp.%d", dir, name, (int)getpid() );
  snprintf( dst_path, sizeof(dst_path), "%s/%s.zkwit", dir, name );
  int zfd = open( tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644 );
  if( zfd >= 0 ) {
    int ok = (write_all_fd( zfd, &wh, sizeof(wh) ) == 0);
    if( close( zfd ) || !ok || rename( tmp_path, dst_path ) ) {
      (void)unlink( tmp_path );
      return 0;
    }
  } else return 0;

  ulong const dt = zk_now_ns() - t0;
  __atomic_fetch_add( &g_zk.stats.slots_written,       1UL,            __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_zk.stats.slots_changes_ok,    (ulong)complete, __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_zk.stats.total_bg_write_ns,   dt,             __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_zk.stats.total_changed_accts, it->change_cnt, __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_zk.stats.total_spl_deltas,    spl_deltas,     __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_zk.stats.total_t22_deltas,    t22_deltas,     __ATOMIC_RELAXED );
  return 1;
}

int
fd_zk_sidecar_export( fd_zk_ring_item_t * it, char const * dir, void const * image, ulong image_sz ) {
  /* Sole exporter. Keep only the inner hashes, without a fork journal. */
  static fd_zk_inner_tab_t history;
  for( ulong i=0UL; i<fd_ulong_min( history.cnt, FD_ZK_INNER_CNT ); i++ ) {
    if( memcmp( history.ele[i].bank_hash, it->parent_bank_hash, 32UL ) ) continue;
    memcpy( it->parent_inner_hash, history.ele[i].inner_hash, 32UL );
    it->has_parent_inner = 1;
    break;
  }
  if( !it->has_parent_inner )
    it->has_parent_inner = !parse_hex32( getenv( "EMBERDANCER_ZK_PARENT_INNER_HEX" ), it->parent_inner_hash );
  if( !zk_export_item( it, dir, image, image_sz ) ) return 0;
  fd_zk_inner_t * e = &history.ele[ history.cnt++ % FD_ZK_INNER_CNT ];
  memcpy( e->bank_hash, it->bank_hash, 32UL );
  compute_inner_hash( it->parent_bank_hash, it->signature_count, it->last_blockhash, e->inner_hash );
  return 1;
}

static void *
zk_sidecar_bg_main( void * arg ) {
  (void)arg;
  for( ;; ) {
    pthread_mutex_lock( &g_zk.ring_mu );
    while( g_zk.ring_tail == g_zk.ring_head ) {
      pthread_cond_broadcast( &g_zk.ring_drained );
      pthread_cond_wait( &g_zk.ring_not_empty, &g_zk.ring_mu );
    }
    ulong const idx = g_zk.ring_tail % FD_ZK_SIDECAR_RING_CAP;
    g_zk.bg_writing = 1;
    pthread_mutex_unlock( &g_zk.ring_mu );

    if( !zk_export_item( &g_zk.ring[ idx ], g_zk.out_dir, NULL, 0UL ) ) FD_LOG_WARNING(( "sidecar export failed" ));

    pthread_mutex_lock( &g_zk.ring_mu );
    g_zk.ring_tail++;
    g_zk.bg_writing = 0;
    if( g_zk.ring_tail == g_zk.ring_head ) {
      pthread_cond_broadcast( &g_zk.ring_drained );
    }
    pthread_mutex_unlock( &g_zk.ring_mu );
  }
  return NULL;
}

/* A forked child records into the parent's journals but has no writer
   thread.  It starts its own if it finalizes a block. */

static void
zk_sidecar_atfork_child( void ) {
  g_zk.bg_started = 0;
  g_zk.bg_writing = 0;
  g_zk.ring_head  = 0UL;
  g_zk.ring_tail  = 0UL;
  pthread_mutex_init( &g_zk.produce_mu,     NULL );
  pthread_mutex_init( &g_zk.ring_mu,        NULL );
  pthread_cond_init ( &g_zk.ring_not_empty, NULL );
  pthread_cond_init ( &g_zk.ring_drained,   NULL );
}

static void
zk_sidecar_init_once( void ) {
  char const * native = getenv( "EMBERDANCER_ZK_EXECWIT_DIR" );
  if( native && *native ) return; /* native writer already produces all three files */
  char const * dir = getenv( "EMBERDANCER_ZK_SIDECAR_DIR" );
  if( !dir || !dir[0] ) {
    g_zk.enabled = 0;
    return;
  }
  ulong dlen = strlen( dir );
  if( dlen >= sizeof(g_zk.out_dir) ) {
    g_zk.enabled = 0;
    return;
  }
  memcpy( g_zk.out_dir, dir, dlen + 1UL );
  (void)mkdir( g_zk.out_dir, 0755 );

  char const * p_hex = getenv( "EMBERDANCER_ZK_PARENT_INNER_HEX" );
  if( p_hex && parse_hex32( p_hex, g_zk.env_parent_inner ) == 0 ) {
    g_zk.have_env_parent_inner = 1;
  }

  if( !g_zk.journal ) {
    g_zk.journal = fd_fork_journal_new_anon( FD_ZK_SIDECAR_JOURNAL_CNT, FD_ZK_SIDECAR_JOURNAL_ENTRY, FD_ZK_SIDECAR_JOURNAL_ARENA );
    if( !g_zk.journal ) return;
  }

  for( ulong i = 0UL; i < FD_ZK_SIDECAR_RING_CAP; i++ ) {
    fd_zk_ring_item_t * it = &g_zk.ring[i];
    it->change_cap = FD_ZK_SIDECAR_INIT_ENTRIES;
    it->changes    = (fd_zk_change_rec_t *)malloc( it->change_cap * sizeof(fd_zk_change_rec_t) );
    it->data_cap   = FD_ZK_SIDECAR_INIT_ARENA;
    it->data_arena = (uchar *)malloc( it->data_cap );
    it->wire_cap   = FD_ZK_SIDECAR_INIT_WIRE;
    it->wire_buf   = (uchar *)malloc( it->wire_cap );
    if( !it->changes || !it->data_arena || !it->wire_buf ) {
      g_zk.enabled = 0;
      return;
    }
  }

  pthread_atfork( NULL, NULL, zk_sidecar_atfork_child );
  g_zk.enabled = 1;
}

/* The runtime gets here in the validator's tiles too, after they entered
   their sandbox.  pthread_once always makes a system call when it is
   done, which their policies forbid.  FD_ONCE makes none. */

static void
zk_sidecar_ensure_init( void ) {
  FD_ONCE_BEGIN { zk_sidecar_init_once(); } FD_ONCE_END;
}

int
fd_zk_sidecar_is_enabled( void ) {
  zk_sidecar_ensure_init();
  return g_zk.enabled;
}

void
fd_zk_sidecar_journal_attach( fd_fork_journal_region_t * region ) {
  zk_sidecar_ensure_init();
  if( g_zk.journal && !g_zk.journal_attached ) fd_fork_journal_delete_anon( g_zk.journal );
  g_zk.journal          = region;
  g_zk.journal_attached = !!region;
}

/* See bank_key in fd_exec_gpu.c */

static inline fd_fork_journal_key_t
zk_bank_key( fd_bank_t const * bank ) {
  fd_fork_journal_key_t key = {
    .site = { g_zk.journal_attached ? 0UL : (ulong)bank, bank->idx },
    .seq  = bank->bank_seq,
    .slot = bank->f.slot
  };
  return key;
}

static inline fd_fork_journal_t *
zk_find_journal( fd_bank_t const * bank ) {
  if( FD_LIKELY( !g_zk.journal || !bank ) ) return NULL;
  if( FD_LIKELY( !__atomic_load_n( &g_zk.journal->active, __ATOMIC_ACQUIRE ) ) ) return NULL;
  fd_fork_journal_key_t key = zk_bank_key( bank );
  return fd_fork_journal_query( g_zk.journal, &key );
}

int
fd_zk_sidecar_active( fd_bank_t const * bank ) {
  return zk_find_journal( bank ) != NULL;
}

void
fd_zk_sidecar_slot_begin( fd_bank_t * bank ) {
  if( FD_LIKELY( !fd_zk_sidecar_is_enabled() ) || !g_zk.journal || !bank || bank->f.slot == 0UL ) return;

  /* The block harness and fd_runtime_block_execute_prepare both call this.
     An open journal with entries is this block's; one without has nothing
     to lose by being opened again (it may be left over from a bank that
     was reset). */
  fd_fork_journal_t * j = zk_find_journal( bank );
  if( j && __atomic_load_n( &j->entry_cnt, __ATOMIC_RELAXED ) &&
      !memcmp( ((fd_zk_block_t const *)j->user)->parent_bank_hash, bank->f.prev_bank_hash.hash, 32UL ) ) return;

  fd_fork_journal_key_t key = zk_bank_key( bank );
  j = fd_fork_journal_open( g_zk.journal, &key );
  if( FD_UNLIKELY( !j ) ) {
    FD_LOG_WARNING(( "fd_zk_sidecar: all %lu journals busy; not capturing slot %lu", g_zk.journal->journal_cnt, bank->f.slot ));
    __atomic_fetch_add( &g_zk.stats.slots_dropped_no_journal, 1UL, __ATOMIC_RELAXED );
    return;
  }
  fd_zk_block_t * block = (fd_zk_block_t *)j->user;
  block->parent_slot = bank->f.parent_slot;
  memcpy( block->parent_bank_hash, bank->f.prev_bank_hash.hash, 32UL );
  memcpy( block->parent_lthash,    bank->f.lthash.bytes,        2048UL );
  fd_fork_journal_activate( g_zk.journal, j );
}

void
fd_zk_sidecar_record_pre( fd_bank_t *   bank,
                          uchar const   pubkey[ static 32 ],
                          uchar const   prev_owner[ static 32 ],
                          ulong         prev_lamports,
                          int           prev_executable,
                          uchar const * prev_data,
                          ulong         prev_data_len ) {
  fd_fork_journal_t * j = zk_find_journal( bank );
  if( FD_LIKELY( !j ) ) return;
  int rc = fd_fork_journal_record( g_zk.journal, j, pubkey, prev_owner, prev_lamports, prev_executable, prev_data, prev_data_len );
  /* The packet needs the bytes themselves, so there is no way around a
     full arena.  slot_finalize drops the block. */
  if( FD_UNLIKELY( rc==FD_FORK_JOURNAL_NO_DATA ) ) __atomic_store_n( &j->incomplete, 1UL, __ATOMIC_RELAXED );
}

static void
inner_insert( uchar const bank_hash[ static 32 ],
              uchar const inner_hash[ static 32 ] ) {
  fd_zk_inner_tab_t * tab = (fd_zk_inner_tab_t *)g_zk.journal->user;
  fd_zk_inner_t *     ele = &tab->ele[ __atomic_fetch_add( &tab->cnt, 1UL, __ATOMIC_RELAXED ) % FD_ZK_INNER_CNT ];
  __atomic_fetch_add( &ele->seq, 1UL, __ATOMIC_ACQ_REL );
  __atomic_thread_fence( __ATOMIC_SEQ_CST );
  memcpy( ele->bank_hash,  bank_hash,  32UL );
  memcpy( ele->inner_hash, inner_hash, 32UL );
  __atomic_fetch_add( &ele->seq, 1UL, __ATOMIC_RELEASE );
}

static int
inner_query( uchar const bank_hash[ static 32 ],
             uchar       out_inner_hash[ static 32 ] ) {
  fd_zk_inner_tab_t const * tab = (fd_zk_inner_tab_t const *)g_zk.journal->user;
  for( ulong i=0UL; i<FD_ZK_INNER_CNT; i++ ) {
    fd_zk_inner_t const * ele = &tab->ele[ i ];
    ulong seq = __atomic_load_n( &ele->seq, __ATOMIC_ACQUIRE );
    if( !seq || (seq & 1UL) ) continue;
    int match = !memcmp( ele->bank_hash, bank_hash, 32UL );
    if( match ) memcpy( out_inner_hash, ele->inner_hash, 32UL );
    __atomic_thread_fence( __ATOMIC_ACQUIRE );
    if( match && __atomic_load_n( &ele->seq, __ATOMIC_RELAXED ) == seq ) return 1;
  }
  return 0;
}

void
fd_zk_sidecar_slot_finalize( fd_bank_t *        bank,
                             fd_accdb_t *       accdb,
                             fd_txn_p_t const * txns,
                             ulong              txn_cnt ) {
  if( FD_LIKELY( !zk_find_journal( bank ) ) || !accdb || !fd_zk_sidecar_is_enabled() ) return;

  ulong const t0 = zk_now_ns();
  fd_fork_journal_region_t * region = g_zk.journal;
  fd_fork_journal_key_t      key    = zk_bank_key( bank );
  ulong                      entry_cnt;
  fd_fork_journal_t *        j      = fd_fork_journal_claim( region, &key, &entry_cnt );
  if( FD_UNLIKELY( !j ) ) return;
  fd_zk_block_t const *           block   = (fd_zk_block_t const *)j->user;
  fd_fork_journal_entry_t const * entries = fd_fork_journal_entries( region, j );
  uchar const *                   arena   = fd_fork_journal_arena  ( region, j );

  /* The children of this block need its inner hash even if the block
     itself ends up not being exported. */
  uchar inner_hash[32];
  compute_inner_hash( block->parent_bank_hash, bank->f.signature_count, bank->f.poh.hash, inner_hash );
  inner_insert( bank->f.bank_hash.hash, inner_hash );

  if( FD_UNLIKELY( __atomic_load_n( &j->incomplete, __ATOMIC_ACQUIRE ) ) ) {
    FD_LOG_WARNING(( "fd_zk_sidecar: slot %lu modified more account data than a journal holds; not exporting it", bank->f.slot ));
    __atomic_fetch_add( &g_zk.stats.slots_dropped_incomplete, 1UL, __ATOMIC_RELAXED );
    fd_fork_journal_release( region, j );
    return;
  }

  pthread_mutex_lock( &g_zk.produce_mu );
  if( FD_UNLIKELY( !g_zk.bg_started ) ) {
    if( FD_UNLIKELY( pthread_create( &g_zk.bg_thread, NULL, zk_sidecar_bg_main, NULL ) ) ) {
      FD_LOG_WARNING(( "fd_zk_sidecar: could not start the writer thread; not exporting slot %lu", bank->f.slot ));
      goto drop;
    }
    pthread_detach( g_zk.bg_thread );
    g_zk.bg_started = 1;
  }

  /* Acquire the next ring slot.  If the writer is behind the block is
     dropped, or with EMBERDANCER_ZK_LOSSLESS this waits (for batch
     export). */
  int const lossless = (getenv( "EMBERDANCER_ZK_LOSSLESS" ) != NULL);
  pthread_mutex_lock( &g_zk.ring_mu );
  while( g_zk.ring_head - g_zk.ring_tail >= FD_ZK_SIDECAR_RING_CAP ) {
    if( !lossless ) {
      pthread_mutex_unlock( &g_zk.ring_mu );
      __atomic_fetch_add( &g_zk.stats.slots_dropped_ring_full, 1UL, __ATOMIC_RELAXED );
      goto drop;
    }
    pthread_cond_wait( &g_zk.ring_drained, &g_zk.ring_mu );
  }
  ulong const r_idx = g_zk.ring_head % FD_ZK_SIDECAR_RING_CAP;
  pthread_mutex_unlock( &g_zk.ring_mu );

  fd_zk_ring_item_t * it = &g_zk.ring[ r_idx ];
  it->slot            = bank->f.slot;
  it->parent_slot     = block->parent_slot;
  it->signature_count = bank->f.signature_count;
  it->txn_count       = txn_cnt;
  memcpy( it->parent_bank_hash, block->parent_bank_hash, 32UL );
  memcpy( it->last_blockhash,   bank->f.poh.hash,        32UL );
  memcpy( it->bank_hash,        bank->f.bank_hash.hash,  32UL );
  memcpy( it->parent_lthash,    block->parent_lthash,    2048UL );
  memcpy( it->child_lthash,     bank->f.lthash.bytes,    2048UL );

  /* The parent's inner hash, from when it was finalized or, for the first
     block, from the environment. */
  it->has_parent_inner = 0;
  memset( it->parent_inner_hash, 0, 32UL );
  if( inner_query( it->parent_bank_hash, it->parent_inner_hash ) ) {
    it->has_parent_inner = 1;
  } else if( g_zk.have_env_parent_inner ) {
    uchar chk[32];
    fd_sha256_t sha;
    fd_sha256_init( &sha );
    fd_sha256_append( &sha, g_zk.env_parent_inner, 32UL );
    fd_sha256_append( &sha, it->parent_lthash,     2048UL );
    fd_sha256_fini( &sha, chk );
    if( !memcmp( chk, it->parent_bank_hash, 32UL ) ) {
      memcpy( it->parent_inner_hash, g_zk.env_parent_inner, 32UL );
      it->has_parent_inner = 1;
    }
  }

  /* Package changed accounts (eliding A -> B -> A net-zero writes) */
  if( entry_cnt > it->change_cap ) {
    ulong ncap = it->change_cap * 2UL;
    while( ncap < entry_cnt ) ncap *= 2UL;
    fd_zk_change_rec_t * nc = (fd_zk_change_rec_t *)realloc( it->changes, ncap * sizeof(fd_zk_change_rec_t) );
    if( FD_UNLIKELY( !nc ) ) goto drop_incomplete;
    it->changes    = nc;
    it->change_cap = ncap;
  }

  it->change_cnt = 0UL;
  it->data_used  = 0UL;

  for( ulong i = 0UL; i < entry_cnt; i++ ) {
    fd_fork_journal_entry_t const * pre = &entries[i];
    if( FD_UNLIKELY( pre->dropped ) ) continue;
    uchar const * pre_data = arena + pre->data_off;
    fd_acc_t post = fd_accdb_read_one( accdb, bank->accdb_fork_id, pre->pubkey );

    int const pre_live  = (pre->lamports != 0UL);
    int const post_live = (post.lamports != 0UL);

    if( !pre_live && !post_live ) {
      fd_accdb_unread_one( accdb, &post );
      continue;
    }
    if( pre_live && post_live &&
        pre->lamports == post.lamports &&
        pre->data_len == post.data_len &&
        pre->executable == (uchar)(!!post.executable) &&
        !memcmp( pre->owner, post.owner, 32UL ) &&
        (pre->data_len == 0UL ||
         !memcmp( pre_data, post.data, pre->data_len )) ) {
      fd_accdb_unread_one( accdb, &post );
      continue; /* Net-zero intra-slot cancellation! */
    }

    ulong const need = (pre_live ? pre->data_len : 0UL) + (post_live ? post.data_len : 0UL) + 16UL;
    if( FD_UNLIKELY( it->data_used + need > it->data_cap ) ) {
      ulong ncap = it->data_cap * 2UL;
      while( ncap < it->data_used + need ) ncap *= 2UL;
      uchar * na = (uchar *)realloc( it->data_arena, ncap );
      if( !na ) {
        fd_accdb_unread_one( accdb, &post );
        goto drop_incomplete;
      }
      it->data_arena = na;
      it->data_cap   = ncap;
    }

    fd_zk_change_rec_t * c = &it->changes[ it->change_cnt++ ];
    memcpy( c->pubkey, pre->pubkey, 32UL );
    c->prev_present    = (uchar)pre_live;
    c->prev_executable = pre_live ? pre->executable : 0U;
    c->prev_lamports   = pre_live ? pre->lamports   : 0UL;
    c->prev_data_len   = pre_live ? pre->data_len   : 0UL;
    c->prev_data_off   = 0UL;
    if( pre_live ) {
      memcpy( c->prev_owner, pre->owner, 32UL );
      if( pre->data_len ) {
        c->prev_data_off = it->data_used;
        memcpy( it->data_arena + c->prev_data_off, pre_data, pre->data_len );
        it->data_used += pre->data_len;
      }
    } else {
      memset( c->prev_owner, 0, 32UL );
    }

    c->post_present    = (uchar)post_live;
    c->post_executable = post_live ? (uchar)(!!post.executable) : 0U;
    c->post_lamports   = post_live ? post.lamports              : 0UL;
    c->post_data_len   = post_live ? post.data_len              : 0UL;
    c->post_data_off   = 0UL;
    if( post_live ) {
      memcpy( c->post_owner, post.owner, 32UL );
      if( post.data_len ) {
        c->post_data_off = it->data_used;
        memcpy( it->data_arena + c->post_data_off, post.data, post.data_len );
        it->data_used += post.data_len;
      }
    } else {
      memset( c->post_owner, 0, 32UL );
    }

    fd_accdb_unread_one( accdb, &post );
  }

  /* Package `SVMWIRE1` raw transactions if provided */
  it->wire_used = 0UL;
  if( txns && txn_cnt > 0UL ) {
    ulong wire_need = 8UL;
    for( ulong i = 0UL; i < txn_cnt; i++ ) wire_need += 2UL + txns[i].payload_sz;
    if( wire_need > it->wire_cap ) {
      ulong ncap = it->wire_cap * 2UL;
      while( ncap < wire_need ) ncap *= 2UL;
      uchar * nw = (uchar *)realloc( it->wire_buf, ncap );
      if( nw ) { it->wire_buf = nw; it->wire_cap = ncap; }
    }
    if( wire_need <= it->wire_cap ) {
      memcpy( it->wire_buf, "SVMWIRE1", 8UL );
      ulong wo = 8UL;
      for( ulong i = 0UL; i < txn_cnt; i++ ) {
        ushort sz16 = (ushort)txns[i].payload_sz;
        memcpy( it->wire_buf + wo, &sz16, 2UL );
        wo += 2UL;
        memcpy( it->wire_buf + wo, txns[i].payload, (ulong)sz16 );
        wo += (ulong)sz16;
      }
      it->wire_used = wo;
    }
  }

  ulong const handoff_ns = zk_now_ns() - t0;
  it->handoff_ns = handoff_ns;
  __atomic_fetch_add( &g_zk.stats.slots_captured,   1UL,        __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_zk.stats.total_handoff_ns, handoff_ns, __ATOMIC_RELAXED );
  if( handoff_ns > g_zk.stats.max_handoff_ns ) g_zk.stats.max_handoff_ns = handoff_ns;

  pthread_mutex_lock( &g_zk.ring_mu );
  g_zk.ring_head++;
  pthread_cond_signal( &g_zk.ring_not_empty );
  pthread_mutex_unlock( &g_zk.ring_mu );
  pthread_mutex_unlock( &g_zk.produce_mu );
  fd_fork_journal_release( region, j );
  return;

drop_incomplete:
  FD_LOG_WARNING(( "fd_zk_sidecar: out of memory; not exporting slot %lu", bank->f.slot ));
  __atomic_fetch_add( &g_zk.stats.slots_dropped_incomplete, 1UL, __ATOMIC_RELAXED );
drop:
  pthread_mutex_unlock( &g_zk.produce_mu );
  fd_fork_journal_release( region, j );
}

void
fd_zk_sidecar_flush( void ) {
  if( !g_zk.enabled || !g_zk.bg_started ) return;
  pthread_mutex_lock( &g_zk.ring_mu );
  while( g_zk.ring_tail < g_zk.ring_head || g_zk.bg_writing ) {
    pthread_cond_wait( &g_zk.ring_drained, &g_zk.ring_mu );
  }
  pthread_mutex_unlock( &g_zk.ring_mu );
}

void
fd_zk_sidecar_get_stats( fd_zk_sidecar_stats_t * out ) {
  if( !out ) return;
  *out = g_zk.stats;
}

static FD_TL fd_txn_p_t const * wire_txns;
static FD_TL ulong wire_cnt;

void
fd_zk_sidecar_set_txns( fd_txn_p_t const * txns, ulong cnt ) {
  wire_txns = txns;
  wire_cnt  = cnt;
}

void
fd_zk_sidecar_finish( fd_bank_t * bank, fd_accdb_t * accdb ) {
  fd_zk_sidecar_slot_finalize( bank, accdb, wire_txns, wire_cnt );
  fd_zk_sidecar_set_txns( NULL, 0UL );
}
