#define _GNU_SOURCE
#include "fd_accdb_wal.h"
#include "../../ballet/blake3/fd_blake3.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

#define FD_ACCDB_WAL_DEF_MAX_ACCTS   (262144UL)
#define FD_ACCDB_WAL_DEF_ARENA_BYTES (256UL << 20) /* 256 MiB */
#define FD_ACCDB_WAL_DEF_STAGE_BYTES (32UL  << 20) /*  32 MiB */
#define FD_ACCDB_WAL_MAC_SZ          (32UL)

static char const FD_ACCDB_WAL_MAC_DOMAIN[24] = "EMBWAL01-FRAME-MAC-v0001";

/* 128-byte cache-line-aligned hot account index record */
struct __attribute__((aligned(128))) fd_accdb_wal_rec {
  ulong ver_seq;       /* Optimistic seqlock: even = consistent, odd = mutating */
  uchar occupied;      /* 1 = active slot */
  uchar executable;    /* 0 or 1 */
  uchar _pad0[2];
  uint  dirty_epoch;   /* Equals db->cur_dirty_epoch when already queued in dirty_list */
  uchar pubkey[32];
  uchar owner[32];
  ulong lamports;
  ulong slot_ver;
  ulong data_off;      /* Byte offset inside hugepage DDR5 arena */
  uint  data_cap;      /* Allocated capacity in arena (in-place reuse if len <= cap) */
  uint  data_len;      /* Current logical data byte length */
  ulong _pad1[2];
};
typedef struct fd_accdb_wal_rec fd_accdb_wal_rec_t;

FD_STATIC_ASSERT( sizeof(fd_accdb_wal_rec_t) == 128UL, fd_accdb_wal_rec_sz );

struct fd_accdb_wal {
  char                 wal_path[512];
  int                  wal_fd;
  int                  sync_on_commit;

  /* Open-addressed power-of-2 hot index */
  ulong                table_cap;
  ulong                table_mask;
  fd_accdb_wal_rec_t * table;
  ulong                occupied_cnt;
  ulong                live_cnt;

  /* Hugepage-friendly flat DDR5 account data arena */
  uchar *              arena;
  ulong                arena_cap;
  ulong                arena_used;

  /* O(1) deduplicated per-slot dirty index list + sequential WAL staging slab */
  uint                 cur_dirty_epoch;
  uint *               dirty_idxs;
  uint                 dirty_cnt;
  uchar *              stage_buf;
  ulong                stage_cap;

  /* Chained cryptographic WAL state */
  ulong                next_frame_seq;
  uchar                chain_mac[32];

  fd_accdb_wal_stats_t stats;
};

static inline ulong
hash_pubkey32( uchar const pk[32] ) {
  ulong w0, w1, w2, w3;
  memcpy( &w0, pk +  0UL, 8UL );
  memcpy( &w1, pk +  8UL, 8UL );
  memcpy( &w2, pk + 16UL, 8UL );
  memcpy( &w3, pk + 24UL, 8UL );
  ulong h = w0 ^ (w1 * 0x9e3779b97f4a7c15UL) ^ (w2 * 0xbf58476d1ce4e5b9UL) ^ (w3 * 0x94d049bb133111ebUL);
  h ^= (h >> 30);
  h *= 0xbf58476d1ce4e5b9UL;
  h ^= (h >> 27);
  h *= 0x94d049bb133111ebUL;
  h ^= (h >> 31);
  return h;
}

static void *
mmap_huge_arena( ulong bytes, ulong * out_mapped ) {
  ulong align = 2UL << 20; /* 2 MiB hugepage granularity */
  ulong sz    = (bytes + align - 1UL) & ~(align - 1UL);
  void * p = mmap( NULL, (size_t)sz, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
  if( p == MAP_FAILED ) return NULL;
#ifdef MADV_HUGEPAGE
  (void)madvise( p, (size_t)sz, MADV_HUGEPAGE );
#endif
  *out_mapped = sz;
  return p;
}

static void
compute_frame_mac( uchar const                     prev_mac[32],
                   fd_accdb_wal_frame_hdr_t const *hdr,
                   uchar const *                   payload,
                   ulong                           payload_bytes,
                   uchar                           out_mac[32] ) {
  fd_blake3_t b3[1];
  fd_blake3_init( b3 );
  fd_blake3_append( b3, FD_ACCDB_WAL_MAC_DOMAIN, sizeof(FD_ACCDB_WAL_MAC_DOMAIN) );
  fd_blake3_append( b3, prev_mac, 32UL );
  fd_blake3_append( b3, hdr, sizeof(*hdr) );
  if( payload_bytes > 0UL ) {
    fd_blake3_append( b3, payload, payload_bytes );
  }
  fd_blake3_fini( b3, out_mac );
}

static int
sync_wal_fd( int fd ) {
#if defined(__linux__)
  return fdatasync( fd );
#elif defined(F_FULLFSYNC)
  if( fcntl( fd, F_FULLFSYNC ) == 0 ) return 0;
  return fsync( fd );
#else
  return fsync( fd );
#endif
}

static int
writev_all( int fd, struct iovec * iov, int iovcnt ) {
  int cur = 0;
  while( cur < iovcnt ) {
    while( cur < iovcnt && iov[cur].iov_len == 0U ) cur++;
    if( cur >= iovcnt ) break;
    ssize_t n = writev( fd, iov + cur, iovcnt - cur );
    if( n < 0 ) {
      if( errno == EINTR ) continue;
      return -1;
    }
    size_t rem = (size_t)n;
    while( cur < iovcnt && rem > 0U ) {
      if( rem >= iov[cur].iov_len ) {
        rem -= iov[cur].iov_len;
        iov[cur].iov_len = 0U;
        cur++;
      } else {
        iov[cur].iov_base = ((uchar *)iov[cur].iov_base) + rem;
        iov[cur].iov_len -= rem;
        rem = 0U;
      }
    }
  }
  return 0;
}

static int
pread_all( int fd, void * buf, ulong len, off_t off ) {
  uchar * p = (uchar *)buf;
  ulong rem = len;
  while( rem > 0UL ) {
    ssize_t n = pread( fd, p, (size_t)rem, off );
    if( n < 0 ) {
      if( errno == EINTR ) continue;
      return -1;
    }
    if( n == 0 ) return 1; /* Unexpected EOF */
    p   += (ulong)n;
    rem -= (ulong)n;
    off += (off_t)n;
  }
  return 0;
}

int
fd_accdb_wal_open( fd_accdb_wal_cfg_t const * cfg,
                   fd_accdb_wal_t **          out_db ) {
  if( !cfg || !cfg->wal_path || !*cfg->wal_path || !out_db ) {
    return FD_ACCDB_WAL_ERR_ARGS;
  }
  *out_db = NULL;

  if( strlen( cfg->wal_path ) >= 500UL ) return FD_ACCDB_WAL_ERR_ARGS;

  ulong req_accts = cfg->max_accounts ? cfg->max_accounts : FD_ACCDB_WAL_DEF_MAX_ACCTS;
  ulong tcap = 64UL;
  while( tcap < req_accts ) {
    if( tcap > (1UL << 30) ) return FD_ACCDB_WAL_ERR_ARGS;
    tcap <<= 1;
  }

  ulong req_arena = cfg->arena_bytes ? cfg->arena_bytes : FD_ACCDB_WAL_DEF_ARENA_BYTES;
  ulong req_stage = cfg->stage_bytes ? cfg->stage_bytes : FD_ACCDB_WAL_DEF_STAGE_BYTES;
  if( req_stage < (2UL * FD_ACCDB_WAL_PAGE_SZ) ) req_stage = 2UL * FD_ACCDB_WAL_PAGE_SZ;

  fd_accdb_wal_t * db = (fd_accdb_wal_t *)calloc( 1UL, sizeof(*db) );
  if( !db ) return FD_ACCDB_WAL_ERR_NOMEM;
  db->wal_fd = -1;

  snprintf( db->wal_path, sizeof(db->wal_path), "%s", cfg->wal_path );
  db->sync_on_commit  = cfg->sync_on_commit ? 1 : 0;
  db->table_cap       = tcap;
  db->table_mask      = tcap - 1UL;
  db->cur_dirty_epoch = 1U;
  db->next_frame_seq  = 1UL;

  ulong table_mapped = 0UL;
  db->table = (fd_accdb_wal_rec_t *)mmap_huge_arena( tcap * sizeof(fd_accdb_wal_rec_t), &table_mapped );
  (void)table_mapped;
  db->arena = (uchar *)mmap_huge_arena( req_arena, &db->arena_cap );
  db->stage_buf = (uchar *)mmap_huge_arena( req_stage, &db->stage_cap );
  db->dirty_idxs = (uint *)calloc( tcap, sizeof(uint) );

  if( !db->table || !db->arena || !db->stage_buf || !db->dirty_idxs ) {
    fd_accdb_wal_close( db );
    return FD_ACCDB_WAL_ERR_NOMEM;
  }

  int oflags = O_CREAT | O_RDWR | O_APPEND | (cfg->truncate_new ? O_TRUNC : 0);
#ifdef O_CLOEXEC
  oflags |= O_CLOEXEC;
#endif
  db->wal_fd = open( db->wal_path, oflags, 0644 );
  if( db->wal_fd < 0 ) {
    fd_accdb_wal_close( db );
    return FD_ACCDB_WAL_ERR_IO;
  }

  db->stats.arena_cap_bytes = db->arena_cap;
  *out_db = db;
  return FD_ACCDB_WAL_SUCCESS;
}

void
fd_accdb_wal_close( fd_accdb_wal_t * db ) {
  if( !db ) return;
  if( db->wal_fd >= 0 ) close( db->wal_fd );
  if( db->table ) {
    ulong align = 2UL << 20;
    ulong sz = (db->table_cap * sizeof(fd_accdb_wal_rec_t) + align - 1UL) & ~(align - 1UL);
    munmap( db->table, (size_t)sz );
  }
  if( db->arena )     munmap( db->arena,     (size_t)db->arena_cap );
  if( db->stage_buf ) munmap( db->stage_buf, (size_t)db->stage_cap );
  free( db->dirty_idxs );
  free( db );
}

static int
apply_upsert_internal( fd_accdb_wal_t * db,
                       ulong            slot,
                       uchar const      pubkey[32],
                       uchar const      owner[32],
                       ulong            lamports,
                       uchar            executable,
                       uchar const *    data,
                       uint             data_len,
                       int              mark_dirty ) {
  if( data_len > 0U && !data ) return FD_ACCDB_WAL_ERR_ARGS;

  /* Keep load factor <= 75% for fast O(1) linear probing */
  ulong const max_occ = (db->table_cap * 3UL) >> 2;

  ulong idx = hash_pubkey32( pubkey ) & db->table_mask;
  fd_accdb_wal_rec_t * rec = NULL;
  ulong rec_idx = 0UL;

  for( ulong step = 0UL; step < db->table_cap; step++ ) {
    fd_accdb_wal_rec_t * cand = &db->table[idx];
    if( !cand->occupied ) {
      if( db->occupied_cnt >= max_occ ) return FD_ACCDB_WAL_ERR_FULL;
      rec     = cand;
      rec_idx = idx;
      break;
    }
    if( memcmp( cand->pubkey, pubkey, 32UL ) == 0 ) {
      rec     = cand;
      rec_idx = idx;
      break;
    }
    idx = (idx + 1UL) & db->table_mask;
  }
  if( !rec ) return FD_ACCDB_WAL_ERR_FULL;

  uint const eff_len = (lamports == 0UL) ? 0U : data_len;
  ulong new_off = rec->data_off;
  uint  new_cap = rec->data_cap;

  if( eff_len > new_cap ) {
    /* Round capacity to 64B cache-line multiple (+25% headroom for growing accounts) */
    ulong alloc_cap = ((ulong)eff_len + ((ulong)eff_len >> 2) + 63UL) & ~63UL;
    if( alloc_cap < 64UL ) alloc_cap = 64UL;
    if( alloc_cap > (ulong)UINT32_MAX || db->arena_used + alloc_cap > db->arena_cap ) {
      /* Try exact 64B-rounded fit if headroom exceeded remaining arena */
      alloc_cap = ((ulong)eff_len + 63UL) & ~63UL;
      if( alloc_cap > (ulong)UINT32_MAX || db->arena_used + alloc_cap > db->arena_cap ) {
        return FD_ACCDB_WAL_ERR_FULL;
      }
    }
    new_off = db->arena_used;
    new_cap = (uint)alloc_cap;
    db->arena_used += alloc_cap;
    db->stats.arena_used_bytes = db->arena_used;
  }

  int const was_live = (rec->occupied && rec->lamports > 0UL);
  int const now_live = (lamports > 0UL);

  /* Enter optimistic seqlock write section (odd sequence) */
  ulong seq = __atomic_load_n( &rec->ver_seq, __ATOMIC_RELAXED );
  __atomic_store_n( &rec->ver_seq, seq + 1UL, __ATOMIC_RELEASE );
  __atomic_thread_fence( __ATOMIC_SEQ_CST );

  if( !rec->occupied ) {
    memcpy( rec->pubkey, pubkey, 32UL );
    rec->occupied = 1U;
    db->occupied_cnt++;
  }
  if( now_live ) {
    memcpy( rec->owner, owner, 32UL );
    if( eff_len > 0U ) memcpy( db->arena + new_off, data, eff_len );
  } else {
    memset( rec->owner, 0, 32UL );
  }
  rec->lamports   = lamports;
  rec->slot_ver   = slot;
  rec->executable = now_live ? (uchar)(!!executable) : 0U;
  rec->data_off   = new_off;
  rec->data_cap   = new_cap;
  rec->data_len   = eff_len;

  /* Exit optimistic seqlock write section (even sequence) */
  __atomic_store_n( &rec->ver_seq, seq + 2UL, __ATOMIC_RELEASE );

  if( !was_live && now_live ) db->live_cnt++;
  else if( was_live && !now_live && db->live_cnt > 0UL ) db->live_cnt--;
  db->stats.live_accounts = db->live_cnt;

  if( mark_dirty ) {
    db->stats.total_upserts++;
    if( rec->dirty_epoch == db->cur_dirty_epoch ) {
      db->stats.in_slot_dedup_hits++;
    } else {
      rec->dirty_epoch = db->cur_dirty_epoch;
      db->dirty_idxs[ db->dirty_cnt++ ] = (uint)rec_idx;
    }
  }
  return FD_ACCDB_WAL_SUCCESS;
}

int
fd_accdb_wal_upsert( fd_accdb_wal_t * db,
                     ulong            slot,
                     void const *     pubkey32,
                     void const *     owner32,
                     ulong            lamports,
                     uchar            executable,
                     void const *     data,
                     uint             data_len ) {
  if( !db || !pubkey32 || (lamports > 0UL && !owner32) ) return FD_ACCDB_WAL_ERR_ARGS;
  static uchar const zero_owner[32] = {0};
  return apply_upsert_internal( db, slot,
                                (uchar const *)pubkey32,
                                owner32 ? (uchar const *)owner32 : zero_owner,
                                lamports, executable,
                                (uchar const *)data, data_len, /*mark_dirty=*/1 );
}

int
fd_accdb_wal_get( fd_accdb_wal_t const * db,
                  void const *           pubkey32,
                  fd_accdb_wal_view_t *  out_view,
                  void *                 opt_data_buf,
                  uint                   data_buf_cap ) {
  if( !db || !pubkey32 || !out_view ) return FD_ACCDB_WAL_ERR_ARGS;

  uchar const * pk  = (uchar const *)pubkey32;
  ulong         idx = hash_pubkey32( pk ) & db->table_mask;

  for( ulong step = 0UL; step < db->table_cap; step++ ) {
    fd_accdb_wal_rec_t const * rec = &db->table[idx];
    for( ;; ) {
      ulong s0 = __atomic_load_n( &rec->ver_seq, __ATOMIC_ACQUIRE );
      if( FD_UNLIKELY( s0 & 1UL ) ) continue; /* Writer active; spin briefly */

      uchar occ = rec->occupied;
      if( !occ ) {
        __atomic_thread_fence( __ATOMIC_ACQUIRE );
        ulong s1 = __atomic_load_n( &rec->ver_seq, __ATOMIC_ACQUIRE );
        if( s0 != s1 ) continue;
        return FD_ACCDB_WAL_ERR_NOT_FOUND;
      }

      int match = (memcmp( rec->pubkey, pk, 32UL ) == 0);
      if( !match ) {
        __atomic_thread_fence( __ATOMIC_ACQUIRE );
        ulong s1 = __atomic_load_n( &rec->ver_seq, __ATOMIC_ACQUIRE );
        if( s0 != s1 ) continue;
        break; /* Advance probe */
      }

      fd_accdb_wal_view_t v;
      memcpy( v.owner, rec->owner, 32UL );
      v.lamports   = rec->lamports;
      v.slot_ver   = rec->slot_ver;
      v.data_len   = rec->data_len;
      v.executable = rec->executable;
      ulong doff   = rec->data_off;

      if( v.lamports > 0UL && opt_data_buf && v.data_len > 0U ) {
        uint cpy = (v.data_len <= data_buf_cap) ? v.data_len : data_buf_cap;
        memcpy( opt_data_buf, db->arena + doff, cpy );
        v.data = (uchar const *)opt_data_buf;
      } else {
        v.data = (v.lamports > 0UL) ? (db->arena + doff) : NULL;
      }

      __atomic_thread_fence( __ATOMIC_ACQUIRE );
      ulong s1 = __atomic_load_n( &rec->ver_seq, __ATOMIC_ACQUIRE );
      if( FD_UNLIKELY( s0 != s1 ) ) continue;

      if( v.lamports == 0UL ) return FD_ACCDB_WAL_ERR_NOT_FOUND;
      *out_view = v;
      return FD_ACCDB_WAL_SUCCESS;
    }
    idx = (idx + 1UL) & db->table_mask;
  }
  return FD_ACCDB_WAL_ERR_NOT_FOUND;
}

static int
build_and_stream_frame( fd_accdb_wal_t * db,
                        int              dst_fd,
                        uint             frame_flags,
                        ulong            frame_seq,
                        uchar const      prev_mac[32],
                        ulong            slot,
                        ulong            parent_slot,
                        uchar const      bank_hash[32],
                        uchar const      lthash_tag[32],
                        uint const *     rec_idxs,
                        uint             rec_cnt,
                        uchar            out_mac[32],
                        ulong *          out_total_bytes ) {
  /* Compute exact packed payload size */
  ulong payload_sz = 0UL;
  for( uint i = 0U; i < rec_cnt; i++ ) {
    fd_accdb_wal_rec_t const * r = &db->table[ rec_idxs[i] ];
    ulong aligned_dlen = ((ulong)r->data_len + 7UL) & ~7UL;
    payload_sz += sizeof(fd_accdb_wal_entry_hdr_t) + aligned_dlen;
  }

  ulong const unpadded_sz = sizeof(fd_accdb_wal_frame_hdr_t) + payload_sz + FD_ACCDB_WAL_MAC_SZ;
  ulong const total_sz    = (unpadded_sz + FD_ACCDB_WAL_PAGE_SZ - 1UL) & ~(FD_ACCDB_WAL_PAGE_SZ - 1UL);

  uchar * buf     = db->stage_buf;
  int     dyn_buf = 0;
  if( total_sz > db->stage_cap ) {
    buf = (uchar *)aligned_alloc( FD_ACCDB_WAL_PAGE_SZ, (size_t)total_sz );
    if( !buf ) return FD_ACCDB_WAL_ERR_NOMEM;
    dyn_buf = 1;
  }

  fd_accdb_wal_frame_hdr_t * hdr = (fd_accdb_wal_frame_hdr_t *)buf;
  memset( hdr, 0, sizeof(*hdr) );
  hdr->magic             = FD_ACCDB_WAL_MAGIC;
  hdr->version           = FD_ACCDB_WAL_VERSION;
  hdr->flags             = frame_flags;
  hdr->frame_seq         = frame_seq;
  hdr->slot              = slot;
  hdr->parent_slot       = parent_slot;
  hdr->dirty_count       = rec_cnt;
  hdr->header_bytes      = (uint)sizeof(fd_accdb_wal_frame_hdr_t);
  hdr->payload_bytes     = payload_sz;
  hdr->total_frame_bytes = total_sz;
  memcpy( hdr->bank_hash,        bank_hash,  32UL );
  memcpy( hdr->lthash_delta_tag, lthash_tag, 32UL );

  uchar * p = buf + sizeof(fd_accdb_wal_frame_hdr_t);
  for( uint i = 0U; i < rec_cnt; i++ ) {
    fd_accdb_wal_rec_t const * r = &db->table[ rec_idxs[i] ];
    fd_accdb_wal_entry_hdr_t * eh = (fd_accdb_wal_entry_hdr_t *)p;
    memcpy( eh->pubkey, r->pubkey, 32UL );
    memcpy( eh->owner,  r->owner,  32UL );
    eh->lamports   = r->lamports;
    eh->slot_ver   = r->slot_ver;
    eh->data_len   = r->data_len;
    eh->executable = r->executable;
    eh->_pad[0]    = 0U;
    eh->_pad[1]    = 0U;
    eh->_pad[2]    = 0U;
    p += sizeof(*eh);

    if( r->data_len > 0U ) {
      memcpy( p, db->arena + r->data_off, r->data_len );
    }
    ulong aligned_dlen = ((ulong)r->data_len + 7UL) & ~7UL;
    if( aligned_dlen > (ulong)r->data_len ) {
      memset( p + r->data_len, 0, aligned_dlen - (ulong)r->data_len );
    }
    p += aligned_dlen;
  }

  /* Compute chained cryptographic BLAKE3-256 frame MAC */
  compute_frame_mac( prev_mac, hdr, buf + sizeof(*hdr), payload_sz, out_mac );
  memcpy( p, out_mac, FD_ACCDB_WAL_MAC_SZ );
  p += FD_ACCDB_WAL_MAC_SZ;

  /* Zero-fill 4096B page alignment tail */
  ulong pad_bytes = total_sz - unpadded_sz;
  if( pad_bytes > 0UL ) memset( p, 0, pad_bytes );

  /* Stream sequential page-aligned WAL frame via writev */
  struct iovec iov[1] = {{
    .iov_base = buf,
    .iov_len  = (size_t)total_sz
  }};
  int wrc = writev_all( dst_fd, iov, 1 );
  if( dyn_buf ) free( buf );
  if( wrc != 0 ) return FD_ACCDB_WAL_ERR_IO;

  if( db->sync_on_commit && sync_wal_fd( dst_fd ) != 0 ) {
    return FD_ACCDB_WAL_ERR_IO;
  }

  if( out_total_bytes ) *out_total_bytes = total_sz;
  return FD_ACCDB_WAL_SUCCESS;
}

int
fd_accdb_wal_commit_slot( fd_accdb_wal_t * db,
                          ulong            slot,
                          ulong            parent_slot,
                          void const *     bank_hash32,
                          void const *     lthash_delta_tag32,
                          ulong *          opt_out_frame_bytes ) {
  if( !db ) return FD_ACCDB_WAL_ERR_ARGS;
  static uchar const zero32[32] = {0};
  uchar const * bh = bank_hash32        ? (uchar const *)bank_hash32        : zero32;
  uchar const * lt = lthash_delta_tag32 ? (uchar const *)lthash_delta_tag32 : zero32;

  uchar new_mac[32];
  ulong written = 0UL;
  int rc = build_and_stream_frame( db, db->wal_fd, FD_ACCDB_WAL_FRAME_DELTA,
                                   db->next_frame_seq, db->chain_mac,
                                   slot, parent_slot, bh, lt,
                                   db->dirty_idxs, db->dirty_cnt,
                                   new_mac, &written );
  if( rc != FD_ACCDB_WAL_SUCCESS ) return rc;

  memcpy( db->chain_mac, new_mac, 32UL );
  db->next_frame_seq++;

  /* O(1) dirty-list reset by advancing dirty_epoch */
  db->dirty_cnt = 0U;
  db->cur_dirty_epoch++;
  if( FD_UNLIKELY( db->cur_dirty_epoch == 0U ) ) {
    for( ulong i = 0UL; i < db->table_cap; i++ ) db->table[i].dirty_epoch = 0U;
    db->cur_dirty_epoch = 1U;
  }

  db->stats.frames_committed++;
  db->stats.wal_bytes_written += written;
  if( opt_out_frame_bytes ) *opt_out_frame_bytes = written;
  return FD_ACCDB_WAL_SUCCESS;
}

int
fd_accdb_wal_recover( fd_accdb_wal_t *              db,
                      fd_accdb_wal_recover_info_t * opt_info ) {
  if( !db || db->wal_fd < 0 ) return FD_ACCDB_WAL_ERR_ARGS;

  fd_accdb_wal_recover_info_t info;
  memset( &info, 0, sizeof(info) );

  struct stat st;
  if( fstat( db->wal_fd, &st ) != 0 ) return FD_ACCDB_WAL_ERR_IO;
  ulong const file_sz = (ulong)st.st_size;

  /* Reset RAM arena and chain state before deterministic replay */
  memset( db->table, 0, db->table_cap * sizeof(fd_accdb_wal_rec_t) );
  db->occupied_cnt          = 0UL;
  db->live_cnt              = 0UL;
  db->arena_used            = 0UL;
  db->dirty_cnt             = 0U;
  db->cur_dirty_epoch       = 1U;
  db->next_frame_seq        = 1UL;
  memset( db->chain_mac, 0, 32UL );
  db->stats.live_accounts    = 0UL;
  db->stats.arena_used_bytes = 0UL;

  ulong off = 0UL;
  while( off < file_sz ) {
    ulong rem = file_sz - off;

    /* Case 1: Fewer than header bytes remain at EOF -> power-loss torn tail */
    if( rem < sizeof(fd_accdb_wal_frame_hdr_t) ) {
      if( ftruncate( db->wal_fd, (off_t)off ) != 0 ) return FD_ACCDB_WAL_ERR_IO;
      info.torn_tail_truncated = 1;
      info.truncated_bytes     = rem;
      break;
    }

    fd_accdb_wal_frame_hdr_t hdr;
    if( pread_all( db->wal_fd, &hdr, sizeof(hdr), (off_t)off ) != 0 ) {
      return FD_ACCDB_WAL_ERR_IO;
    }

    /* Validate header invariants: corruption in magic/version/seq/sizes is HARD CORRUPT */
    if( hdr.magic        != FD_ACCDB_WAL_MAGIC ||
        hdr.version      != FD_ACCDB_WAL_VERSION ||
        hdr.header_bytes != sizeof(fd_accdb_wal_frame_hdr_t) ||
        (hdr.total_frame_bytes & (FD_ACCDB_WAL_PAGE_SZ - 1UL)) != 0UL ) {
      return FD_ACCDB_WAL_ERR_CORRUPT;
    }

    ulong const min_need = sizeof(fd_accdb_wal_frame_hdr_t) + hdr.payload_bytes + FD_ACCDB_WAL_MAC_SZ;
    ulong const exp_tot  = (min_need + FD_ACCDB_WAL_PAGE_SZ - 1UL) & ~(FD_ACCDB_WAL_PAGE_SZ - 1UL);
    if( hdr.total_frame_bytes != exp_tot ) {
      return FD_ACCDB_WAL_ERR_CORRUPT;
    }

    /* Checkpoint frame resets sequence chain to 1; delta frame must follow monotonically */
    if( hdr.flags & FD_ACCDB_WAL_FRAME_CHECKPOINT ) {
      if( hdr.frame_seq != 1UL ) return FD_ACCDB_WAL_ERR_CORRUPT;
    } else if( hdr.flags & FD_ACCDB_WAL_FRAME_DELTA ) {
      if( hdr.frame_seq != db->next_frame_seq ) return FD_ACCDB_WAL_ERR_CORRUPT;
    } else {
      return FD_ACCDB_WAL_ERR_CORRUPT;
    }

    /* Case 2: Valid header, but EOF arrived before full total_frame_bytes -> torn tail! */
    if( rem < hdr.total_frame_bytes ) {
      if( ftruncate( db->wal_fd, (off_t)off ) != 0 ) return FD_ACCDB_WAL_ERR_IO;
      info.torn_tail_truncated = 1;
      info.truncated_bytes     = rem;
      break;
    }

    /* Read complete frame body and verify chained BLAKE3-256 MAC BEFORE mutating RAM */
    uchar * fbuf    = db->stage_buf;
    int     dyn_buf = 0;
    if( hdr.total_frame_bytes > db->stage_cap ) {
      fbuf = (uchar *)malloc( (size_t)hdr.total_frame_bytes );
      if( !fbuf ) return FD_ACCDB_WAL_ERR_NOMEM;
      dyn_buf = 1;
    }
    if( pread_all( db->wal_fd, fbuf, hdr.total_frame_bytes, (off_t)off ) != 0 ) {
      if( dyn_buf ) free( fbuf );
      return FD_ACCDB_WAL_ERR_IO;
    }

    uchar prev_mac[32];
    if( hdr.flags & FD_ACCDB_WAL_FRAME_CHECKPOINT ) {
      memset( prev_mac, 0, 32UL );
    } else {
      memcpy( prev_mac, db->chain_mac, 32UL );
    }

    uchar calc_mac[32];
    uchar const * payload_ptr = fbuf + sizeof(fd_accdb_wal_frame_hdr_t);
    uchar const * stored_mac  = payload_ptr + hdr.payload_bytes;
    compute_frame_mac( prev_mac, (fd_accdb_wal_frame_hdr_t const *)fbuf,
                       payload_ptr, hdr.payload_bytes, calc_mac );
    if( memcmp( calc_mac, stored_mac, 32UL ) != 0 ) {
      if( dyn_buf ) free( fbuf );
      return FD_ACCDB_WAL_ERR_CORRUPT;
    }

    /* Verify zero padding tail wasn't corrupted either */
    uchar const * pad_ptr = stored_mac + FD_ACCDB_WAL_MAC_SZ;
    ulong const   pad_len = hdr.total_frame_bytes - min_need;
    for( ulong z = 0UL; z < pad_len; z++ ) {
      if( pad_ptr[z] != 0U ) {
        if( dyn_buf ) free( fbuf );
        return FD_ACCDB_WAL_ERR_CORRUPT;
      }
    }

    /* Validate all record boundaries inside payload before applying */
    ulong pos = 0UL;
    for( uint r = 0U; r < hdr.dirty_count; r++ ) {
      if( pos + sizeof(fd_accdb_wal_entry_hdr_t) > hdr.payload_bytes ) {
        if( dyn_buf ) free( fbuf );
        return FD_ACCDB_WAL_ERR_CORRUPT;
      }
      fd_accdb_wal_entry_hdr_t eh;
      memcpy( &eh, payload_ptr + pos, sizeof(eh) );
      ulong aligned_dlen = ((ulong)eh.data_len + 7UL) & ~7UL;
      if( pos + sizeof(eh) + aligned_dlen > hdr.payload_bytes ) {
        if( dyn_buf ) free( fbuf );
        return FD_ACCDB_WAL_ERR_CORRUPT;
      }
      pos += sizeof(eh) + aligned_dlen;
    }
    if( pos != hdr.payload_bytes ) {
      if( dyn_buf ) free( fbuf );
      return FD_ACCDB_WAL_ERR_CORRUPT;
    }

    if( hdr.flags & FD_ACCDB_WAL_FRAME_CHECKPOINT ) {
      memset( db->table, 0, db->table_cap * sizeof(fd_accdb_wal_rec_t) );
      db->occupied_cnt = 0UL;
      db->live_cnt     = 0UL;
      db->arena_used   = 0UL;
    }

    /* Apply verified records into DDR5 hot arena */
    pos = 0UL;
    for( uint r = 0U; r < hdr.dirty_count; r++ ) {
      fd_accdb_wal_entry_hdr_t eh;
      memcpy( &eh, payload_ptr + pos, sizeof(eh) );
      uchar const * dptr = payload_ptr + pos + sizeof(eh);
      int urc = apply_upsert_internal( db, eh.slot_ver, eh.pubkey, eh.owner,
                                       eh.lamports, eh.executable,
                                       dptr, eh.data_len, /*mark_dirty=*/0 );
      if( urc != FD_ACCDB_WAL_SUCCESS ) {
        if( dyn_buf ) free( fbuf );
        return urc;
      }
      pos += sizeof(eh) + (((ulong)eh.data_len + 7UL) & ~7UL);
    }

    if( dyn_buf ) free( fbuf );

    memcpy( db->chain_mac, calc_mac, 32UL );
    db->next_frame_seq = hdr.frame_seq + 1UL;

    info.frames_verified++;
    info.records_replayed += hdr.dirty_count;
    info.last_slot        = hdr.slot;
    info.last_parent_slot = hdr.parent_slot;
    memcpy( info.last_bank_hash,  hdr.bank_hash,        32UL );
    memcpy( info.last_lthash_tag, hdr.lthash_delta_tag, 32UL );
    memcpy( info.tip_frame_mac,   calc_mac,             32UL );

    off += hdr.total_frame_bytes;
  }

  if( opt_info ) *opt_info = info;
  return FD_ACCDB_WAL_SUCCESS;
}

int
fd_accdb_wal_compact( fd_accdb_wal_t * db,
                      ulong            checkpoint_slot,
                      ulong            parent_slot,
                      void const *     bank_hash32,
                      void const *     lthash_delta_tag32 ) {
  if( !db || db->dirty_cnt > 0U ) return FD_ACCDB_WAL_ERR_ARGS;

  uint * live_idxs = (uint *)malloc( (db->live_cnt + 1UL) * sizeof(uint) );
  if( !live_idxs ) return FD_ACCDB_WAL_ERR_NOMEM;

  uint n_live = 0U;
  for( ulong i = 0UL; i < db->table_cap; i++ ) {
    if( db->table[i].occupied && db->table[i].lamports > 0UL ) {
      live_idxs[n_live++] = (uint)i;
    }
  }

  char tmp_path[544];
  snprintf( tmp_path, sizeof(tmp_path), "%s.ckpt.tmp", db->wal_path );

  int oflags = O_CREAT | O_RDWR | O_TRUNC | O_APPEND;
#ifdef O_CLOEXEC
  oflags |= O_CLOEXEC;
#endif
  int tmp_fd = open( tmp_path, oflags, 0644 );
  if( tmp_fd < 0 ) {
    free( live_idxs );
    return FD_ACCDB_WAL_ERR_IO;
  }

  static uchar const zero32[32] = {0};
  uchar const * bh = bank_hash32        ? (uchar const *)bank_hash32        : zero32;
  uchar const * lt = lthash_delta_tag32 ? (uchar const *)lthash_delta_tag32 : zero32;

  uchar ckpt_mac[32];
  ulong ckpt_bytes = 0UL;
  int rc = build_and_stream_frame( db, tmp_fd, FD_ACCDB_WAL_FRAME_CHECKPOINT,
                                   /*frame_seq=*/1UL, zero32,
                                   checkpoint_slot, parent_slot, bh, lt,
                                   live_idxs, n_live, ckpt_mac, &ckpt_bytes );
  free( live_idxs );

  if( rc != FD_ACCDB_WAL_SUCCESS || sync_wal_fd( tmp_fd ) != 0 ) {
    close( tmp_fd );
    unlink( tmp_path );
    return FD_ACCDB_WAL_ERR_IO;
  }

  if( rename( tmp_path, db->wal_path ) != 0 ) {
    close( tmp_fd );
    unlink( tmp_path );
    return FD_ACCDB_WAL_ERR_IO;
  }

  close( db->wal_fd );
  db->wal_fd         = tmp_fd;
  db->next_frame_seq = 2UL;
  memcpy( db->chain_mac, ckpt_mac, 32UL );
  db->stats.compactions++;
  db->stats.wal_bytes_written += ckpt_bytes;
  return FD_ACCDB_WAL_SUCCESS;
}

void
fd_accdb_wal_get_stats( fd_accdb_wal_t const * db,
                        fd_accdb_wal_stats_t * out_stats ) {
  if( !out_stats ) return;
  if( !db ) {
    memset( out_stats, 0, sizeof(*out_stats) );
    return;
  }
  *out_stats = db->stats;
}
