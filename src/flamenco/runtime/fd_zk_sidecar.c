#define _POSIX_C_SOURCE 200809L
#include "fd_zk_sidecar.h"
#include "fd_bank.h"
#include "fd_hashes.h"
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
#define FD_ZK_SIDECAR_INIT_BUCKETS  (65536UL)
#define FD_ZK_SIDECAR_INIT_ENTRIES  (16384UL)
#define FD_ZK_SIDECAR_INIT_ARENA    (32UL << 20)
#define FD_ZK_SIDECAR_INIT_WIRE     ( 2UL << 20)

/* Mainnet SPL Token & Token-2022 program IDs for fast sidecar token census */
static uchar const SPL_TOKEN_ID[32] = {
  0x06,0xdd,0xf6,0xe1,0xd7,0x65,0xa1,0x93,0xd9,0xcb,0xe1,0x46,0xce,0xeb,0x79,0xac,
  0x1c,0xb4,0x85,0xed,0x5f,0x5b,0x37,0x91,0x3a,0x8c,0xf5,0x85,0x7e,0xff,0x00,0xa9
};
static uchar const TOKEN_2022_ID[32] = {
  0x06,0xdd,0xf6,0xe1,0xee,0x75,0x8f,0xde,0x18,0x42,0x5d,0xbc,0xe4,0x6c,0xcd,0xda,
  0xb6,0x1a,0xfc,0x4d,0x83,0xb9,0x0d,0x27,0xfe,0xbd,0xf9,0x28,0xd8,0xa1,0x8b,0xfc
};

typedef struct {
  uchar pubkey[32];
  uchar prev_owner[32];
  ulong prev_lamports;
  ulong prev_data_off;
  ulong prev_data_len;
  uchar prev_executable;
} fd_zk_pre_entry_t;

typedef struct {
  uchar pubkey[32];
  uchar prev_present;
  uchar prev_executable;
  uchar post_present;
  uchar post_executable;
  uchar prev_owner[32];
  uchar post_owner[32];
  ulong prev_lamports;
  ulong post_lamports;
  ulong prev_data_off;
  ulong prev_data_len;
  ulong post_data_off;
  ulong post_data_len;
} fd_zk_change_rec_t;

/* Pre-allocated SPSC ring slot handed from consensus thread to bg writer */
typedef struct {
  ulong               slot;
  ulong               parent_slot;
  ulong               signature_count;
  ulong               txn_count;
  ulong               handoff_ns;
  int                 has_parent_inner;
  uchar               parent_bank_hash[32];
  uchar               parent_inner_hash[32];
  uchar               last_blockhash[32];
  uchar               bank_hash[32];
  uchar               parent_lthash[2048];
  uchar               child_lthash[2048];

  fd_zk_change_rec_t * changes;
  ulong                change_cnt;
  ulong                change_cap;

  uchar *              data_arena;
  ulong                data_used;
  ulong                data_cap;

  uchar *              wire_buf;
  ulong                wire_used;
  ulong                wire_cap;
} fd_zk_ring_item_t;

/* Header of `<dir>/block-<slot>.zkwit` (`EMBDZK01`, 176 bytes little-endian) */
typedef struct __attribute__((packed)) {
  char  magic[8];              /* "EMBDZK01" */
  uint  version;               /* 1 */
  uint  flags;                 /* bit 0: has_parent_inner, bit 1: sbnk_verified, bit 2: has_wire */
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
  pthread_once_t        once;
  int                   enabled;
  char                  out_dir[ 1024 ];

  /* Active slot pre-image journal */
  pthread_mutex_t       j_mu;
  int                   j_active;
  fd_bank_t const *     j_bank;
  ulong                 j_slot;
  ulong                 j_parent_slot;
  uchar                 j_parent_bank_hash[32];
  uchar                 j_parent_lthash[2048];
  uint                  j_gen;
  ulong                 j_bucket_cnt;
  uint *                j_bucket_gen;
  uint *                j_bucket_idx;
  fd_zk_pre_entry_t *   j_entries;
  ulong                 j_entry_cnt;
  ulong                 j_entry_cap;
  uchar *               j_arena;
  ulong                 j_arena_used;
  ulong                 j_arena_cap;

  /* Chained parent inner hash cache: slot -> SHA256(prev_bank_hash || sigs || poh) */
  int                   have_last_inner;
  ulong                 last_inner_slot;
  uchar                 last_inner_bank_hash[32];
  uchar                 last_inner_hash[32];
  int                   have_env_parent_inner;
  uchar                 env_parent_inner[32];

  /* SPSC ring & detached background writer thread */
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
  .once           = PTHREAD_ONCE_INIT,
  .j_mu           = PTHREAD_MUTEX_INITIALIZER,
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

static inline ulong
zk_pubkey_hash64( uchar const pk[32] ) {
  ulong a, b, c, d;
  memcpy( &a, pk +  0, 8UL );
  memcpy( &b, pk +  8, 8UL );
  memcpy( &c, pk + 16, 8UL );
  memcpy( &d, pk + 24, 8UL );
  ulong h = a ^ (b * 0x9e3779b97f4a7c15UL) ^ (c * 0xbf58476d1ce4e5b9UL) ^ (d * 0x94d049bb133111ebUL);
  h ^= h >> 30;
  h *= 0xbf58476d1ce4e5b9UL;
  h ^= h >> 27;
  return h;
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

static void
zk_export_item( fd_zk_ring_item_t * it ) {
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

  /* 1. Write `SBNK` v2 `block-<slot>.bank` atomically */
  char tmp_path[ 1280 ], dst_path[ 1280 ];
  snprintf( tmp_path, sizeof(tmp_path), "%s/.block-%lu.bank.tmp.%d", g_zk.out_dir, it->slot, (int)getpid() );
  snprintf( dst_path, sizeof(dst_path), "%s/block-%lu.bank",         g_zk.out_dir, it->slot );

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
    close( fd );
    if( ok ) (void)rename( tmp_path, dst_path );
    else     (void)unlink( tmp_path );
  }

  /* 2. Write `SVMWIRE1` `block-<slot>.wire` atomically when present */
  int wrote_wire = 0;
  if( it->wire_used >= 8UL ) {
    snprintf( tmp_path, sizeof(tmp_path), "%s/.block-%lu.wire.tmp.%d", g_zk.out_dir, it->slot, (int)getpid() );
    snprintf( dst_path, sizeof(dst_path), "%s/block-%lu.wire",         g_zk.out_dir, it->slot );
    int wfd = open( tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644 );
    if( wfd >= 0 ) {
      int ok = (write_all_fd( wfd, it->wire_buf, it->wire_used ) == 0);
      close( wfd );
      if( ok && rename( tmp_path, dst_path ) == 0 ) wrote_wire = 1;
      else (void)unlink( tmp_path );
    }
  }

  /* 3. Write `EMBDZK01` `block-<slot>.zkwit` last as the atomic ready-signal for `slot-receipt stream` */
  fd_zk_wit_hdr_t wh;
  memset( &wh, 0, sizeof(wh) );
  memcpy( wh.magic, "EMBDZK01", 8UL );
  wh.version               = 1U;
  wh.flags                 = (it->has_parent_inner ? 1U : 0U) | (sbnk_ok ? 2U : 0U) | (wrote_wire ? 4U : 0U);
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

  snprintf( tmp_path, sizeof(tmp_path), "%s/.block-%lu.zkwit.tmp.%d", g_zk.out_dir, it->slot, (int)getpid() );
  snprintf( dst_path, sizeof(dst_path), "%s/block-%lu.zkwit",         g_zk.out_dir, it->slot );
  int zfd = open( tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644 );
  if( zfd >= 0 ) {
    int ok = (write_all_fd( zfd, &wh, sizeof(wh) ) == 0);
    close( zfd );
    if( ok ) (void)rename( tmp_path, dst_path );
    else     (void)unlink( tmp_path );
  }

  ulong const dt = zk_now_ns() - t0;
  __atomic_fetch_add( &g_zk.stats.slots_written,       1UL,            __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_zk.stats.total_bg_write_ns,   dt,             __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_zk.stats.total_changed_accts, it->change_cnt, __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_zk.stats.total_spl_deltas,    spl_deltas,     __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_zk.stats.total_t22_deltas,    t22_deltas,     __ATOMIC_RELAXED );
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

    zk_export_item( &g_zk.ring[ idx ] );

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

static void
zk_sidecar_init_once( void ) {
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

  g_zk.j_bucket_cnt = FD_ZK_SIDECAR_INIT_BUCKETS;
  g_zk.j_bucket_gen = (uint *)calloc( g_zk.j_bucket_cnt, sizeof(uint) );
  g_zk.j_bucket_idx = (uint *)calloc( g_zk.j_bucket_cnt, sizeof(uint) );
  g_zk.j_entry_cap  = FD_ZK_SIDECAR_INIT_ENTRIES;
  g_zk.j_entries    = (fd_zk_pre_entry_t *)malloc( g_zk.j_entry_cap * sizeof(fd_zk_pre_entry_t) );
  g_zk.j_arena_cap  = FD_ZK_SIDECAR_INIT_ARENA;
  g_zk.j_arena      = (uchar *)malloc( g_zk.j_arena_cap );

  if( !g_zk.j_bucket_gen || !g_zk.j_bucket_idx || !g_zk.j_entries || !g_zk.j_arena ) {
    g_zk.enabled = 0;
    return;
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

  if( pthread_create( &g_zk.bg_thread, NULL, zk_sidecar_bg_main, NULL ) == 0 ) {
    pthread_detach( g_zk.bg_thread );
    g_zk.bg_started = 1;
    g_zk.enabled    = 1;
  }
}

int
fd_zk_sidecar_is_enabled( void ) {
  pthread_once( &g_zk.once, zk_sidecar_init_once );
  return g_zk.enabled;
}

int
fd_zk_sidecar_active( fd_bank_t const * bank ) {
  if( FD_LIKELY( !g_zk.enabled ) ) return 0;
  return __atomic_load_n( &g_zk.j_active, __ATOMIC_ACQUIRE ) && g_zk.j_bank == bank;
}

void
fd_zk_sidecar_slot_begin( fd_bank_t * bank ) {
  if( FD_LIKELY( !fd_zk_sidecar_is_enabled() ) || !bank || bank->f.slot == 0UL ) return;

  pthread_mutex_lock( &g_zk.j_mu );
  if( g_zk.j_active && g_zk.j_bank == bank && g_zk.j_slot == bank->f.slot ) {
    pthread_mutex_unlock( &g_zk.j_mu );
    return;
  }

  g_zk.j_gen++;
  if( FD_UNLIKELY( g_zk.j_gen == 0U ) ) {
    memset( g_zk.j_bucket_gen, 0, g_zk.j_bucket_cnt * sizeof(uint) );
    g_zk.j_gen = 1U;
  }
  g_zk.j_bank        = bank;
  g_zk.j_slot        = bank->f.slot;
  g_zk.j_parent_slot = bank->f.parent_slot;
  g_zk.j_entry_cnt   = 0UL;
  g_zk.j_arena_used  = 0UL;
  memcpy( g_zk.j_parent_bank_hash, bank->f.prev_bank_hash.hash, 32UL );
  memcpy( g_zk.j_parent_lthash,    bank->f.lthash.bytes,        2048UL );
  __atomic_store_n( &g_zk.j_active, 1, __ATOMIC_RELEASE );
  pthread_mutex_unlock( &g_zk.j_mu );
}

static void
zk_rehash_locked( void ) {
  ulong ncnt = g_zk.j_bucket_cnt * 2UL;
  uint * ngen = (uint *)calloc( ncnt, sizeof(uint) );
  uint * nidx = (uint *)calloc( ncnt, sizeof(uint) );
  if( !ngen || !nidx ) {
    free( ngen );
    free( nidx );
    return;
  }
  ulong const nmask = ncnt - 1UL;
  for( ulong i = 0UL; i < g_zk.j_entry_cnt; i++ ) {
    ulong b = zk_pubkey_hash64( g_zk.j_entries[i].pubkey ) & nmask;
    while( ngen[b] == g_zk.j_gen ) b = (b + 1UL) & nmask;
    ngen[b] = g_zk.j_gen;
    nidx[b] = (uint)i;
  }
  free( g_zk.j_bucket_gen );
  free( g_zk.j_bucket_idx );
  g_zk.j_bucket_gen = ngen;
  g_zk.j_bucket_idx = nidx;
  g_zk.j_bucket_cnt = ncnt;
}

void
fd_zk_sidecar_record_pre( fd_bank_t *   bank,
                          uchar const   pubkey[ static 32 ],
                          uchar const   prev_owner[ static 32 ],
                          ulong         prev_lamports,
                          int           prev_executable,
                          uchar const * prev_data,
                          ulong         prev_data_len ) {
  if( FD_LIKELY( !fd_zk_sidecar_active( bank ) ) ) return;

  pthread_mutex_lock( &g_zk.j_mu );
  if( FD_UNLIKELY( !g_zk.j_active || g_zk.j_bank != bank ) ) {
    pthread_mutex_unlock( &g_zk.j_mu );
    return;
  }

  uint const  gen  = g_zk.j_gen;
  ulong const mask = g_zk.j_bucket_cnt - 1UL;
  ulong       b    = zk_pubkey_hash64( pubkey ) & mask;

  for( ulong step = 0UL; step < g_zk.j_bucket_cnt; step++ ) {
    if( g_zk.j_bucket_gen[b] == gen ) {
      uint idx = g_zk.j_bucket_idx[b];
      if( FD_LIKELY( !memcmp( g_zk.j_entries[idx].pubkey, pubkey, 32UL ) ) ) {
        pthread_mutex_unlock( &g_zk.j_mu );
        return; /* Already recorded pre-slot image on first touch! */
      }
      b = (b + 1UL) & mask;
      continue;
    }

    if( FD_UNLIKELY( (g_zk.j_entry_cnt + 1UL) * 4UL >= g_zk.j_bucket_cnt * 3UL ) ) {
      zk_rehash_locked();
      ulong const nmask = g_zk.j_bucket_cnt - 1UL;
      b = zk_pubkey_hash64( pubkey ) & nmask;
      while( g_zk.j_bucket_gen[b] == g_zk.j_gen ) b = (b + 1UL) & nmask;
    }

    if( FD_UNLIKELY( g_zk.j_entry_cnt >= g_zk.j_entry_cap ) ) {
      ulong ncap = g_zk.j_entry_cap * 2UL;
      fd_zk_pre_entry_t * ne = (fd_zk_pre_entry_t *)realloc( g_zk.j_entries, ncap * sizeof(fd_zk_pre_entry_t) );
      if( !ne ) {
        pthread_mutex_unlock( &g_zk.j_mu );
        return;
      }
      g_zk.j_entries   = ne;
      g_zk.j_entry_cap = ncap;
    }

    ulong copy_len = (prev_lamports != 0UL && prev_data != NULL) ? prev_data_len : 0UL;
    ulong data_off = 0UL;
    if( copy_len > 0UL ) {
      ulong aligned = (g_zk.j_arena_used + 7UL) & ~7UL;
      if( FD_UNLIKELY( aligned + copy_len > g_zk.j_arena_cap ) ) {
        ulong ncap = g_zk.j_arena_cap * 2UL;
        while( ncap < aligned + copy_len ) ncap *= 2UL;
        uchar * na = (uchar *)realloc( g_zk.j_arena, ncap );
        if( !na ) {
          pthread_mutex_unlock( &g_zk.j_mu );
          return;
        }
        g_zk.j_arena     = na;
        g_zk.j_arena_cap = ncap;
      }
      data_off = aligned;
      memcpy( g_zk.j_arena + data_off, prev_data, copy_len );
      g_zk.j_arena_used = data_off + copy_len;
    }

    uint const eidx = (uint)g_zk.j_entry_cnt++;
    fd_zk_pre_entry_t * e = &g_zk.j_entries[ eidx ];
    memcpy( e->pubkey, pubkey, 32UL );
    if( prev_lamports != 0UL ) {
      memcpy( e->prev_owner, prev_owner, 32UL );
      e->prev_lamports   = prev_lamports;
      e->prev_data_off   = data_off;
      e->prev_data_len   = copy_len;
      e->prev_executable = (uchar)(!!prev_executable);
    } else {
      memset( e->prev_owner, 0, 32UL );
      e->prev_lamports   = 0UL;
      e->prev_data_off   = 0UL;
      e->prev_data_len   = 0UL;
      e->prev_executable = 0U;
    }
    g_zk.j_bucket_idx[b] = eidx;
    g_zk.j_bucket_gen[b] = g_zk.j_gen;
    pthread_mutex_unlock( &g_zk.j_mu );
    return;
  }
  pthread_mutex_unlock( &g_zk.j_mu );
}

void
fd_zk_sidecar_slot_finalize( fd_bank_t *        bank,
                             fd_accdb_t *       accdb,
                             fd_txn_p_t const * txns,
                             ulong              txn_cnt ) {
  if( FD_LIKELY( !fd_zk_sidecar_active( bank ) ) || !accdb ) return;

  ulong const t0 = zk_now_ns();
  pthread_mutex_lock( &g_zk.j_mu );
  if( !g_zk.j_active || g_zk.j_bank != bank ) {
    pthread_mutex_unlock( &g_zk.j_mu );
    return;
  }
  __atomic_store_n( &g_zk.j_active, 0, __ATOMIC_RELEASE );

  /* Acquire next SPSC ring slot without blocking consensus if full (unless
     EMBERDANCER_ZK_LOSSLESS=1 requests backpressure for deterministic batch export). */
  int const lossless = (getenv( "EMBERDANCER_ZK_LOSSLESS" ) != NULL);
  pthread_mutex_lock( &g_zk.ring_mu );
  while( g_zk.ring_head - g_zk.ring_tail >= FD_ZK_SIDECAR_RING_CAP ) {
    if( !lossless ) {
      pthread_mutex_unlock( &g_zk.ring_mu );
      __atomic_fetch_add( &g_zk.stats.slots_dropped_ring_full, 1UL, __ATOMIC_RELAXED );
      pthread_mutex_unlock( &g_zk.j_mu );
      return;
    }
    pthread_cond_wait( &g_zk.ring_drained, &g_zk.ring_mu );
  }
  ulong const r_idx = g_zk.ring_head % FD_ZK_SIDECAR_RING_CAP;
  pthread_mutex_unlock( &g_zk.ring_mu );

  fd_zk_ring_item_t * it = &g_zk.ring[ r_idx ];
  it->slot            = bank->f.slot;
  it->parent_slot     = g_zk.j_parent_slot;
  it->signature_count = bank->f.signature_count;
  it->txn_count       = txn_cnt;
  memcpy( it->parent_bank_hash, g_zk.j_parent_bank_hash, 32UL );
  memcpy( it->last_blockhash,   bank->f.poh.hash,        32UL );
  memcpy( it->bank_hash,        bank->f.bank_hash.hash,  32UL );
  memcpy( it->parent_lthash,    g_zk.j_parent_lthash,    2048UL );
  memcpy( it->child_lthash,     bank->f.lthash.bytes,    2048UL );

  /* Resolve chained `parent_inner_hash` automatically across consecutive slots */
  it->has_parent_inner = 0;
  memset( it->parent_inner_hash, 0, 32UL );
  if( g_zk.have_last_inner &&
      !memcmp( g_zk.last_inner_bank_hash, it->parent_bank_hash, 32UL ) ) {
    memcpy( it->parent_inner_hash, g_zk.last_inner_hash, 32UL );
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

  /* Record this slot's inner hash to chain directly into child slot s+1 */
  compute_inner_hash( it->parent_bank_hash, it->signature_count, it->last_blockhash, g_zk.last_inner_hash );
  memcpy( g_zk.last_inner_bank_hash, it->bank_hash, 32UL );
  g_zk.last_inner_slot = it->slot;
  g_zk.have_last_inner = 1;

  /* Package changed accounts (eliding A -> B -> A net-zero writes) */
  if( g_zk.j_entry_cnt > it->change_cap ) {
    ulong ncap = it->change_cap * 2UL;
    while( ncap < g_zk.j_entry_cnt ) ncap *= 2UL;
    fd_zk_change_rec_t * nc = (fd_zk_change_rec_t *)realloc( it->changes, ncap * sizeof(fd_zk_change_rec_t) );
    if( nc ) { it->changes = nc; it->change_cap = ncap; }
  }

  it->change_cnt = 0UL;
  it->data_used  = 0UL;

  for( ulong i = 0UL; i < g_zk.j_entry_cnt && it->change_cnt < it->change_cap; i++ ) {
    fd_zk_pre_entry_t const * pre = &g_zk.j_entries[i];
    fd_acc_t post = fd_accdb_read_one( accdb, bank->accdb_fork_id, pre->pubkey );

    int const pre_live  = (pre->prev_lamports != 0UL);
    int const post_live = (post.lamports != 0UL);

    if( !pre_live && !post_live ) {
      fd_accdb_unread_one( accdb, &post );
      continue;
    }
    if( pre_live && post_live &&
        pre->prev_lamports == post.lamports &&
        pre->prev_data_len == post.data_len &&
        pre->prev_executable == (uchar)(!!post.executable) &&
        !memcmp( pre->prev_owner, post.owner, 32UL ) &&
        (pre->prev_data_len == 0UL ||
         !memcmp( g_zk.j_arena + pre->prev_data_off, post.data, pre->prev_data_len )) ) {
      fd_accdb_unread_one( accdb, &post );
      continue; /* Net-zero intra-slot cancellation! */
    }

    ulong const need = (pre_live ? pre->prev_data_len : 0UL) + (post_live ? post.data_len : 0UL) + 16UL;
    if( FD_UNLIKELY( it->data_used + need > it->data_cap ) ) {
      ulong ncap = it->data_cap * 2UL;
      while( ncap < it->data_used + need ) ncap *= 2UL;
      uchar * na = (uchar *)realloc( it->data_arena, ncap );
      if( !na ) {
        fd_accdb_unread_one( accdb, &post );
        break;
      }
      it->data_arena = na;
      it->data_cap   = ncap;
    }

    fd_zk_change_rec_t * c = &it->changes[ it->change_cnt++ ];
    memcpy( c->pubkey, pre->pubkey, 32UL );
    c->prev_present    = (uchar)pre_live;
    c->prev_executable = pre_live ? pre->prev_executable : 0U;
    c->prev_lamports   = pre_live ? pre->prev_lamports   : 0UL;
    c->prev_data_len   = pre_live ? pre->prev_data_len   : 0UL;
    c->prev_data_off   = 0UL;
    if( pre_live ) {
      memcpy( c->prev_owner, pre->prev_owner, 32UL );
      if( pre->prev_data_len ) {
        c->prev_data_off = it->data_used;
        memcpy( it->data_arena + c->prev_data_off, g_zk.j_arena + pre->prev_data_off, pre->prev_data_len );
        it->data_used += pre->prev_data_len;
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

  pthread_mutex_unlock( &g_zk.j_mu );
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
