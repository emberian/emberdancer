#define _GNU_SOURCE
#include "fd_accdb_wal.h"
#include "../../ballet/blake3/fd_blake3.h"
#include "../../util/fd_util.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define DEF_MAX_ACCTS   (262144UL)
#define DEF_MAX_FORKS   (512UL)
#define DEF_ARENA_BYTES (256UL<<20)
#define DEF_STAGE_BYTES ( 32UL<<20)
#define MAC_SZ          (32UL)
#define HUGE_SZ         (2UL<<20)

/* Index 0 of the version pool is reserved as "none", index 0 of the fork
   pool is the rooted state. */

#define NIL       (0U)
#define FORK_BITS (16)
#define FORK_CAP  (65535UL)

#define FORK_FREE      (0U)
#define FORK_OPEN      (1U)
#define FORK_COMMITTED (2U)

/* Free blocks of the data arena are kept in one list per size class.
   Sizes are 1 to 4 times 64 bytes and then four steps per doubling. */

#define ARENA_UNIT      (64UL)
#define ARENA_CLASS_CNT (112UL)

static char const mac_domain  [] = "EMBWAL01-FRAME-MAC-v0002";
static char const check_domain[] = "EMBWAL01-CHECK-v0002";

struct bucket {
  uint seq;  /* odd while the writer changes a version on this chain */
  uint head;
};
typedef struct bucket bucket_t;

struct __attribute__((aligned(128))) version {
  uchar pubkey[32];
  uchar owner[32];
  ulong lamports;
  ulong slot_ver;
  ulong data_off;
  uint  data_cap;   /* 0 if there is no block at data_off */
  uint  data_len;
  uint  next;       /* on the bucket's chain, or the free list */
  uint  fork_next;  /* on the fork's list, in order of first write */
  uint  fork;
  uchar executable;
};
typedef struct version version_t;

FD_STATIC_ASSERT( sizeof(version_t)==128UL, version_sz );

struct fork {
  uint  state;
  uint  gen;
  uint  parent;     /* 0 if the parent is the rooted state */
  uint  depth;      /* > depth of parent */
  uint  head;
  uint  tail;
  uint  cnt;
  ulong payload_bytes;
  ulong slot;
  ulong seq;        /* frame, if committed */
  ulong parent_slot;
  uchar bank_hash[32];
  uchar lthash_tag[32];
};
typedef struct fork fork_t;

struct fd_accdb_wal {
  char  path[512];
  int   fd;
  int   sync_on_commit;
  int   needs_recover;      /* the log has frames that are not in memory, or the last append failed badly */

  ulong tail_off;           /* where the next frame goes */
  ulong next_seq;
  uchar chain_mac[32];
  uchar log_id[16];

  ulong root_seq;
  ulong root_slot;
  uchar root_bank_hash[32];
  uchar root_lthash_tag[32];

  ulong       bucket_cnt;   /* power of 2 */
  bucket_t *  bucket;
  ulong       ver_max;
  ulong       ver_hi;       /* versions [1,ver_hi] were handed out at least once */
  uint        ver_free;
  version_t * ver;

  ulong    fork_max;        /* forks are [1,fork_max] */
  fork_t * fork;
  ulong    anc_words;
  ulong *  anc;             /* anc[ f*anc_words ] is the set of f, its ancestors and the root */
  uint     topo_seq;        /* odd while fork indices are being retired */

  uchar *  arena;
  ulong    arena_cap;
  ulong    arena_hi;
  ulong    arena_free[ ARENA_CLASS_CNT ]; /* offset+1 */

  uchar *  stage;
  ulong    stage_cap;

  ulong    bucket_map_sz;
  ulong    ver_map_sz;

  fd_accdb_wal_stats_t stats;
};

/* Hashing ***********************************************************/

static inline ulong
hash_pubkey( uchar const pk[ static 32 ] ) {
  ulong h = FD_LOAD( ulong, pk )
          ^ (FD_LOAD( ulong, pk+ 8 ) * 0x9e3779b97f4a7c15UL)
          ^ (FD_LOAD( ulong, pk+16 ) * 0xbf58476d1ce4e5b9UL)
          ^ (FD_LOAD( ulong, pk+24 ) * 0x94d049bb133111ebUL);
  return fd_ulong_hash( h );
}

static void
check_hash( void const * mem,
            ulong        sz,
            uchar        out[ static 16 ] ) {
  uchar       h[32];
  fd_blake3_t b3[1];
  fd_blake3_init( b3 );
  fd_blake3_append( b3, check_domain, sizeof(check_domain) );
  fd_blake3_append( b3, mem, sz );
  fd_blake3_fini( b3, h );
  memcpy( out, h, 16UL );
}

static void
frame_check( fd_accdb_wal_frame_hdr_t const * hdr,
             uchar                            out[ static 16 ] ) {
  fd_accdb_wal_frame_hdr_t h = *hdr;
  memset( h.check, 0, sizeof(h.check) );
  check_hash( &h, sizeof(h), out );
}

static void
frame_mac( uchar const                      prev[ static 32 ],
           fd_accdb_wal_frame_hdr_t const * hdr,
           uchar const *                    payload,
           uchar                            out[ static 32 ] ) {
  fd_blake3_t b3[1];
  fd_blake3_init( b3 );
  fd_blake3_append( b3, mac_domain, sizeof(mac_domain) );
  fd_blake3_append( b3, prev, 32UL );
  fd_blake3_append( b3, hdr, sizeof(*hdr) );
  if( hdr->payload_bytes ) fd_blake3_append( b3, payload, hdr->payload_bytes );
  fd_blake3_fini( b3, out );
}

/* hdr_ok returns 1 if hdr is the undamaged header of a frame of this
   log (as opposed to bytes that merely look like one). */

static int
hdr_ok( fd_accdb_wal_t const *           db,
        fd_accdb_wal_frame_hdr_t const * hdr ) {
  if( hdr->magic!=FD_ACCDB_WAL_MAGIC || hdr->version!=FD_ACCDB_WAL_VERSION ) return 0;
  if( memcmp( hdr->log_id, db->log_id, sizeof(db->log_id) ) ) return 0;
  uchar check[16];
  frame_check( hdr, check );
  return !memcmp( hdr->check, check, sizeof(check) );
}

/* File I/O **********************************************************/

static int
sync_fd( int fd ) {
#if defined(__linux__)
  return fdatasync( fd );
#else
  return fsync( fd );
#endif
}

/* sync_dir makes the directory entry of path durable. */

static int
sync_dir( char const * path ) {
  char dir[ 512 ];
  char const * slash = strrchr( path, '/' );
  if( !slash )            { dir[0] = '.'; dir[1] = '\0'; }
  else if( slash==path )  { dir[0] = '/'; dir[1] = '\0'; }
  else {
    ulong n = (ulong)(slash-path);
    memcpy( dir, path, n );
    dir[n] = '\0';
  }
  int fd = open( dir, O_RDONLY|O_DIRECTORY|O_CLOEXEC );
  if( fd<0 ) return -1;
  int rc = fsync( fd );
  close( fd );
  return rc;
}

static int
pwrite_all( int           fd,
            uchar const * buf,
            ulong         sz,
            ulong         off ) {
  while( sz ) {
    long n = pwrite( fd, buf, sz, (off_t)off );
    if( n<0L && errno==EINTR ) continue;
    if( n<=0L ) return -1;
    buf += n; off += (ulong)n; sz -= (ulong)n;
  }
  return 0;
}

static int
pread_all( int     fd,
           uchar * buf,
           ulong   sz,
           ulong   off ) {
  while( sz ) {
    long n = pread( fd, buf, sz, (off_t)off );
    if( n<0L && errno==EINTR ) continue;
    if( n<=0L ) return -1;
    buf += n; off += (ulong)n; sz -= (ulong)n;
  }
  return 0;
}

/* tmp_create creates the file a new log is prepared in before it takes
   the place of the current one, and writes its superblock. */

static int
tmp_create( fd_accdb_wal_t const * db,
            char                   tmp_path[ static 544 ],
            uchar                  log_id[ static 16 ] ) {
  snprintf( tmp_path, 544UL, "%s.tmp", db->path );
  if( FD_UNLIKELY( !fd_rng_secure( log_id, 16UL ) ) ) return -1;
  int fd = open( tmp_path, O_CREAT|O_RDWR|O_TRUNC|O_CLOEXEC, 0644 );
  if( FD_UNLIKELY( fd<0 ) ) return -1;

  uchar page[ FD_ACCDB_WAL_PAGE_SZ ] = {0};
  fd_accdb_wal_super_t super = { .magic = FD_ACCDB_WAL_SUPER_MAGIC, .version = FD_ACCDB_WAL_VERSION };
  memcpy( super.log_id, log_id, 16UL );
  check_hash( &super, offsetof(fd_accdb_wal_super_t, check), super.check );
  memcpy( page, &super, sizeof(super) );
  if( FD_UNLIKELY( pwrite_all( fd, page, sizeof(page), 0UL ) ) ) {
    close( fd );
    unlink( tmp_path );
    return -1;
  }
  return fd;
}

/* tmp_publish makes the prepared log durable and renames it into place.
   Returns -1 with the current log untouched on failure, and -2 if the
   new log is in place but its directory entry might not be durable. */

static int
tmp_publish( fd_accdb_wal_t const * db,
             char const *           tmp_path,
             int                    fd ) {
  if( FD_UNLIKELY( fsync( fd ) || rename( tmp_path, db->path ) ) ) {
    unlink( tmp_path );
    return -1;
  }
  return sync_dir( db->path ) ? -2 : 0;
}

/* Data arena ********************************************************/

static inline ulong
arena_class( ulong   sz,
             ulong * out_sz ) {
  ulong units = (sz+ARENA_UNIT-1UL)/ARENA_UNIT;
  if( units<=4UL ) {
    units   = fd_ulong_max( units, 1UL );
    *out_sz = units*ARENA_UNIT;
    return units-1UL;
  }
  int   p    = fd_ulong_find_msb( units-1UL );
  ulong step = 1UL<<(p-2);
  ulong mul  = (units-1UL)/step+1UL; /* in [5,8] */
  *out_sz = mul*step*ARENA_UNIT;
  return 4UL + 4UL*(ulong)(p-2) + (mul-5UL);
}

/* arena_alloc returns ULONG_MAX if the arena is full. */

static ulong
arena_alloc( fd_accdb_wal_t * db,
             ulong            sz,
             uint *           out_cap ) {
  ulong cap;
  ulong cls = arena_class( sz, &cap );
  ulong off;
  if( db->arena_free[ cls ] ) {
    off = db->arena_free[ cls ]-1UL;
    db->arena_free[ cls ] = FD_LOAD( ulong, db->arena+off );
  } else {
    if( FD_UNLIKELY( cap>db->arena_cap-db->arena_hi ) ) return ULONG_MAX;
    off = db->arena_hi;
    db->arena_hi += cap;
  }
  db->stats.arena_used_bytes += cap;
  *out_cap = (uint)cap;
  return off;
}

static void
arena_release( fd_accdb_wal_t * db,
               ulong            off,
               uint             cap ) {
  if( !cap ) return;
  ulong sz;
  ulong cls = arena_class( cap, &sz );
  FD_STORE( ulong, db->arena+off, db->arena_free[ cls ] );
  db->arena_free[ cls ] = off+1UL;
  db->stats.arena_used_bytes -= cap;
}

/* Versions **********************************************************/

static inline void
seq_begin( uint * seq ) {
  __atomic_store_n( seq, *seq+1U, __ATOMIC_RELAXED );
  __atomic_thread_fence( __ATOMIC_SEQ_CST );
}

static inline void
seq_end( uint * seq ) {
  __atomic_store_n( seq, *seq+1U, __ATOMIC_RELEASE );
}

static inline bucket_t *
bucket_of( fd_accdb_wal_t const * db,
           uchar const *          pubkey ) {
  return db->bucket + (hash_pubkey( pubkey ) & (db->bucket_cnt-1UL));
}

static uint
version_find( fd_accdb_wal_t const * db,
              bucket_t const *       b,
              uchar const *          pubkey,
              uint                   fork ) {
  uint v = b->head;
  while( v!=NIL && !( db->ver[ v ].fork==fork && !memcmp( db->ver[ v ].pubkey, pubkey, 32UL ) ) ) v = db->ver[ v ].next;
  return v;
}

/* version_remove unlinks and frees v.  The bucket's seq must be odd. */

static void
version_remove( fd_accdb_wal_t * db,
                bucket_t *       b,
                uint             v ) {
  uint * link = &b->head;
  while( *link!=v ) link = &db->ver[ *link ].next;
  *link = db->ver[ v ].next;
  arena_release( db, db->ver[ v ].data_off, db->ver[ v ].data_cap );
  db->ver[ v ].data_cap = 0U;
  db->ver[ v ].next     = db->ver_free;
  db->ver_free          = v;
  db->stats.versions_used--;
}

/* version_put writes an account version on a fork, or the rooted state
   if fork is 0. */

static int
version_put( fd_accdb_wal_t * db,
             uint             fork,
             ulong            slot,
             uchar const *    pubkey,
             uchar const *    owner,
             ulong            lamports,
             uchar            executable,
             uchar const *    data,
             uint             data_len ) {
  bucket_t * b = bucket_of( db, pubkey );
  uint       v = version_find( db, b, pubkey, fork );

  if( !lamports ) {
    data_len = 0U;
    if( !fork ) {
      /* Nothing is below the root, so a deletion needs no record. */
      if( v!=NIL ) {
        seq_begin( &b->seq );
        version_remove( db, b, v );
        seq_end( &b->seq );
        db->stats.live_accounts--;
      }
      return FD_ACCDB_WAL_SUCCESS;
    }
  }

  int const is_new = v==NIL;
  if( is_new && FD_UNLIKELY( db->ver_free==NIL && db->ver_hi==db->ver_max ) ) return FD_ACCDB_WAL_ERR_FULL;

  ulong new_off = 0UL;
  uint  new_cap = 0U;
  int   grow    = data_len>( is_new ? 0U : db->ver[ v ].data_cap );
  if( grow ) {
    new_off = arena_alloc( db, data_len, &new_cap );
    if( FD_UNLIKELY( new_off==ULONG_MAX ) ) return FD_ACCDB_WAL_ERR_FULL;
  }

  if( is_new ) {
    if( db->ver_free!=NIL ) { v = db->ver_free; db->ver_free = db->ver[ v ].next; }
    else                    { v = (uint)++db->ver_hi; }
    db->stats.versions_used++;
  }

  version_t * ver = db->ver+v;
  seq_begin( &b->seq );
  ulong old_off = ver->data_off;
  uint  old_cap = is_new ? 0U : ver->data_cap;
  if( is_new ) {
    memcpy( ver->pubkey, pubkey, 32UL );
    ver->fork      = fork;
    ver->fork_next = NIL;
    ver->data_cap  = 0U;
    ver->data_len  = 0U;
    ver->next      = b->head;
    b->head        = v;
  } else if( fork ) {
    db->fork[ fork ].payload_bytes -= sizeof(fd_accdb_wal_entry_hdr_t) + fd_ulong_align_up( ver->data_len, 8UL );
  }
  if( grow ) { ver->data_off = new_off; ver->data_cap = new_cap; }
  if( data_len ) memmove( db->arena+ver->data_off, data, data_len ); /* data may be a view of this account */
  if( grow ) arena_release( db, old_off, old_cap );
  if( lamports ) memmove( ver->owner, owner, 32UL );
  else           memset ( ver->owner, 0,     32UL );
  ver->lamports   = lamports;
  ver->slot_ver   = slot;
  ver->executable = (uchar)( lamports && executable );
  ver->data_len   = data_len;
  seq_end( &b->seq );

  if( fork ) {
    fork_t * f = db->fork+fork;
    f->payload_bytes += sizeof(fd_accdb_wal_entry_hdr_t) + fd_ulong_align_up( data_len, 8UL );
    if( is_new ) {
      if( f->tail==NIL ) f->head = v;
      else               db->ver[ f->tail ].fork_next = v;
      f->tail = v;
      f->cnt++;
    }
  } else if( is_new ) {
    db->stats.live_accounts++;
  }
  return FD_ACCDB_WAL_SUCCESS;
}

/* Forks *************************************************************/

static inline fd_accdb_wal_fork_t
fork_handle( fd_accdb_wal_t const * db,
             uint                   f ) {
  return f ? ((ulong)db->fork[ f ].gen<<FORK_BITS) | f : FD_ACCDB_WAL_FORK_ROOT;
}

/* fork_resolve returns UINT_MAX if the handle is stale or invalid. */

static inline uint
fork_resolve( fd_accdb_wal_t const * db,
              fd_accdb_wal_fork_t    handle ) {
  if( handle==FD_ACCDB_WAL_FORK_ROOT ) return 0U;
  ulong f = handle & ((1UL<<FORK_BITS)-1UL);
  if( FD_UNLIKELY( !f || f>db->fork_max ) ) return UINT_MAX;
  if( FD_UNLIKELY( db->fork[ f ].state==FORK_FREE || (ulong)db->fork[ f ].gen!=handle>>FORK_BITS ) ) return UINT_MAX;
  return (uint)f;
}

static inline int
anc_test( ulong const * set,
          uint          f ) {
  return (int)( (set[ f>>6 ]>>(f&63U)) & 1UL );
}

static uint
fork_new( fd_accdb_wal_t * db,
          uint             parent,
          ulong            slot ) {
  uint f = 1U;
  while( f<=db->fork_max && db->fork[ f ].state!=FORK_FREE ) f++;
  if( FD_UNLIKELY( f>db->fork_max ) ) return 0U;

  ulong * set = db->anc + f*db->anc_words;
  memcpy( set, db->anc + parent*db->anc_words, db->anc_words*sizeof(ulong) );
  set[ f>>6 ] |= 1UL<<(f&63U);

  fork_t * fork = db->fork+f;
  uint gen = fork->gen;
  memset( fork, 0, sizeof(fork_t) );
  fork->gen         = gen ? gen : 1U;
  fork->parent      = parent;
  fork->depth       = parent ? db->fork[ parent ].depth+1U   : 1U;
  fork->parent_slot = parent ? db->fork[ parent ].slot : db->root_slot;
  fork->slot        = slot;
  __atomic_store_n( &fork->state, FORK_OPEN, __ATOMIC_RELEASE );
  db->stats.forks_used++;
  return f;
}

/* fork_drop_versions frees everything written on f. */

static void
fork_drop_versions( fd_accdb_wal_t * db,
                    uint             f ) {
  for( uint v = db->fork[ f ].head; v!=NIL; ) {
    uint       next = db->ver[ v ].fork_next;
    bucket_t * b    = bucket_of( db, db->ver[ v ].pubkey );
    seq_begin( &b->seq );
    version_remove( db, b, v );
    seq_end( &b->seq );
    v = next;
  }
  db->fork[ f ].head = db->fork[ f ].tail = NIL;
}

/* fork_retire frees the index of f.  topo_seq must be odd. */

static void
fork_retire( fd_accdb_wal_t * db,
             uint             f ) {
  db->fork[ f ].state = FORK_FREE;
  db->fork[ f ].gen++;
  if( FD_UNLIKELY( !db->fork[ f ].gen ) ) db->fork[ f ].gen = 1U;
  db->stats.forks_used--;
}

/* fork_root folds r and its ancestors into the rooted state and drops
   every fork that does not descend from r. */

static void
fork_root( fd_accdb_wal_t * db,
           uint             r ) {
  /* Turn the parent links on the path around to walk it from the root
     down, so that newer versions replace older ones. */
  uint path = 0U;
  for( uint f=r; f; ) {
    uint parent = db->fork[ f ].parent;
    db->fork[ f ].parent = path;
    path = f;
    f    = parent;
  }

  for( uint f=path; f; f=db->fork[ f ].parent ) {
    for( uint v = db->fork[ f ].head; v!=NIL; ) {
      version_t * ver  = db->ver+v;
      uint        next = ver->fork_next;
      bucket_t *  b    = bucket_of( db, ver->pubkey );
      uint        old  = version_find( db, b, ver->pubkey, 0U );
      seq_begin( &b->seq );
      if( old!=NIL ) { version_remove( db, b, old ); db->stats.live_accounts--; }
      if( ver->lamports ) { ver->fork = 0U; db->stats.live_accounts++; }
      else                version_remove( db, b, v );
      seq_end( &b->seq );
      v = next;
    }
  }

  ulong const * r_set = db->anc + r*db->anc_words;
  for( uint f=1U; f<=db->fork_max; f++ ) {
    if( db->fork[ f ].state==FORK_FREE || anc_test( r_set, f ) || anc_test( db->anc+f*db->anc_words, r ) ) continue;
    fork_drop_versions( db, f );
  }

  /* Lookups on surviving forks no longer need the bits of the rooted
     ones.  They must be gone before those indices are handed out again. */
  seq_begin( &db->topo_seq );
  for( uint f=1U; f<=db->fork_max; f++ ) {
    ulong * set = db->anc+f*db->anc_words;
    if( db->fork[ f ].state==FORK_FREE || anc_test( r_set, f ) ) continue;
    if( !anc_test( set, r ) ) {
      fork_retire( db, f );
      db->stats.forks_pruned++;
      continue;
    }
    for( uint p=path; p; p=db->fork[ p ].parent ) set[ p>>6 ] &= ~(1UL<<(p&63U));
    if( db->fork[ f ].parent==r ) db->fork[ f ].parent = 0U;
  }
  db->root_seq  = db->fork[ r ].seq;
  db->root_slot = db->fork[ r ].slot;
  memcpy( db->root_bank_hash,  db->fork[ r ].bank_hash,  32UL );
  memcpy( db->root_lthash_tag, db->fork[ r ].lthash_tag, 32UL );
  for( uint p=path; p; ) {
    uint next = db->fork[ p ].parent;
    fork_retire( db, p );
    p = next;
  }
  seq_end( &db->topo_seq );
}

/* mem_reset empties the store. */

static void
mem_reset( fd_accdb_wal_t * db ) {
  if( db->ver_hi ) memset( db->bucket, 0, db->bucket_cnt*sizeof(bucket_t) );
  db->ver_hi   = 0UL;
  db->ver_free = NIL;
  db->arena_hi = 0UL;
  memset( db->arena_free, 0, sizeof(db->arena_free) );
  for( ulong f=1UL; f<=db->fork_max; f++ ) if( db->fork[ f ].state!=FORK_FREE ) fork_retire( db, (uint)f );
  db->anc[ 0 ]  = 1UL;
  db->root_seq  = 0UL;
  db->root_slot = 0UL;
  memset( db->root_bank_hash,  0, 32UL );
  memset( db->root_lthash_tag, 0, 32UL );
  db->next_seq  = 1UL;
  db->tail_off  = FD_ACCDB_WAL_PAGE_SZ;
  memset( db->chain_mac, 0, 32UL );
  db->stats.live_accounts    = 0UL;
  db->stats.versions_used    = 0UL;
  db->stats.arena_used_bytes = 0UL;
}

/* Open and close ****************************************************/

static void *
map_mem( ulong   sz,
         ulong * out_sz ) {
  sz = fd_ulong_align_up( sz, HUGE_SZ );
  void * p = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0 );
  if( FD_UNLIKELY( p==MAP_FAILED ) ) return NULL;
#ifdef MADV_HUGEPAGE
  (void)madvise( p, sz, MADV_HUGEPAGE );
#endif
  *out_sz = sz;
  return p;
}

static int
log_create( fd_accdb_wal_t * db ) {
  char tmp_path[544];
  int  fd = tmp_create( db, tmp_path, db->log_id );
  if( FD_UNLIKELY( fd<0 ) ) return FD_ACCDB_WAL_ERR_IO;
  db->fd = fd;
  return tmp_publish( db, tmp_path, fd ) ? FD_ACCDB_WAL_ERR_IO : FD_ACCDB_WAL_SUCCESS;
}

static int
log_open( fd_accdb_wal_t * db,
          int              truncate_new ) {
  if( truncate_new ) return log_create( db );

  int fd = open( db->path, O_RDWR|O_CLOEXEC );
  if( fd<0 ) return errno==ENOENT ? log_create( db ) : FD_ACCDB_WAL_ERR_IO;
  struct stat st;
  if( FD_UNLIKELY( fstat( fd, &st ) ) ) { close( fd ); return FD_ACCDB_WAL_ERR_IO; }
  if( !st.st_size ) { close( fd ); return log_create( db ); }

  /* The superblock is durable before the file gets its name, so a crash
     never leaves a partial one. */
  db->fd = fd;
  uchar page[ FD_ACCDB_WAL_PAGE_SZ ];
  if( FD_UNLIKELY( (ulong)st.st_size<sizeof(page) ) ) return FD_ACCDB_WAL_ERR_CORRUPT;
  if( FD_UNLIKELY( pread_all( fd, page, sizeof(page), 0UL ) ) ) return FD_ACCDB_WAL_ERR_IO;
  fd_accdb_wal_super_t super;
  memcpy( &super, page, sizeof(super) );
  uchar check[16];
  check_hash( &super, offsetof(fd_accdb_wal_super_t, check), check );
  if( FD_UNLIKELY( super.magic!=FD_ACCDB_WAL_SUPER_MAGIC || super.version!=FD_ACCDB_WAL_VERSION ||
                   memcmp( super.check, check, sizeof(check) ) ) ) return FD_ACCDB_WAL_ERR_CORRUPT;
  memcpy( db->log_id, super.log_id, sizeof(db->log_id) );
  db->needs_recover = (ulong)st.st_size>sizeof(page);
  return FD_ACCDB_WAL_SUCCESS;
}

int
fd_accdb_wal_open( fd_accdb_wal_cfg_t const * cfg,
                   fd_accdb_wal_t **          out_db ) {
  if( FD_UNLIKELY( !cfg || !cfg->wal_path || !cfg->wal_path[0] || !out_db ) ) return FD_ACCDB_WAL_ERR_ARGS;
  *out_db = NULL;

  ulong ver_max  = cfg->max_accounts ? cfg->max_accounts : DEF_MAX_ACCTS;
  ulong fork_max = cfg->max_forks    ? cfg->max_forks    : DEF_MAX_FORKS;
  if( FD_UNLIKELY( strlen( cfg->wal_path )>=sizeof(((fd_accdb_wal_t *)0)->path) || ver_max>(1UL<<30) || fork_max>FORK_CAP ) ) {
    return FD_ACCDB_WAL_ERR_ARGS;
  }

  fd_accdb_wal_t * db = calloc( 1UL, sizeof(fd_accdb_wal_t) );
  if( FD_UNLIKELY( !db ) ) return FD_ACCDB_WAL_ERR_NOMEM;
  strcpy( db->path, cfg->wal_path );
  db->fd             = -1;
  db->sync_on_commit = !!cfg->sync_on_commit;
  db->bucket_cnt     = fd_ulong_pow2_up( fd_ulong_max( ver_max, 64UL ) );
  db->ver_max        = ver_max;
  db->fork_max       = fork_max;
  db->anc_words      = (fork_max>>6)+1UL;

  db->bucket = map_mem( db->bucket_cnt*sizeof(bucket_t),    &db->bucket_map_sz );
  db->ver    = map_mem( (ver_max+1UL)*sizeof(version_t),    &db->ver_map_sz    );
  db->arena  = map_mem( cfg->arena_bytes ? cfg->arena_bytes : DEF_ARENA_BYTES, &db->arena_cap );
  db->stage  = map_mem( cfg->stage_bytes ? cfg->stage_bytes : DEF_STAGE_BYTES, &db->stage_cap );
  db->fork   = calloc( fork_max+1UL, sizeof(fork_t) );
  db->anc    = calloc( (fork_max+1UL)*db->anc_words, sizeof(ulong) );
  if( FD_UNLIKELY( !db->bucket || !db->ver || !db->arena || !db->stage || !db->fork || !db->anc ) ) {
    fd_accdb_wal_close( db );
    return FD_ACCDB_WAL_ERR_NOMEM;
  }
  mem_reset( db );

  int rc = log_open( db, cfg->truncate_new );
  if( FD_UNLIKELY( rc ) ) {
    fd_accdb_wal_close( db );
    return rc;
  }

  db->stats.arena_cap_bytes = db->arena_cap;
  *out_db = db;
  return FD_ACCDB_WAL_SUCCESS;
}

void
fd_accdb_wal_close( fd_accdb_wal_t * db ) {
  if( !db ) return;
  if( db->fd>=0  ) close( db->fd );
  if( db->bucket ) munmap( db->bucket, db->bucket_map_sz );
  if( db->ver    ) munmap( db->ver,    db->ver_map_sz    );
  if( db->arena  ) munmap( db->arena,  db->arena_cap     );
  if( db->stage  ) munmap( db->stage,  db->stage_cap     );
  free( db->fork );
  free( db->anc  );
  free( db );
}

/* Blocks ************************************************************/

int
fd_accdb_wal_fork_open( fd_accdb_wal_t *      db,
                        fd_accdb_wal_fork_t   parent,
                        ulong                 slot,
                        fd_accdb_wal_fork_t * out_fork ) {
  if( FD_UNLIKELY( !db || !out_fork || db->needs_recover ) ) return FD_ACCDB_WAL_ERR_ARGS;
  uint p = fork_resolve( db, parent );
  if( FD_UNLIKELY( p==UINT_MAX ) ) return FD_ACCDB_WAL_ERR_ARGS;
  if( p ) {
    if( FD_UNLIKELY( db->fork[ p ].state!=FORK_COMMITTED || slot<=db->fork[ p ].slot ) ) return FD_ACCDB_WAL_ERR_ARGS;
  } else {
    if( FD_UNLIKELY( db->root_slot && slot<=db->root_slot ) ) return FD_ACCDB_WAL_ERR_ARGS;
  }
  uint f = fork_new( db, p, slot );
  if( FD_UNLIKELY( !f ) ) return FD_ACCDB_WAL_ERR_FULL;
  *out_fork = fork_handle( db, f );
  return FD_ACCDB_WAL_SUCCESS;
}

int
fd_accdb_wal_fork_discard( fd_accdb_wal_t *    db,
                           fd_accdb_wal_fork_t fork ) {
  if( FD_UNLIKELY( !db ) ) return FD_ACCDB_WAL_ERR_ARGS;
  uint f = fork_resolve( db, fork );
  if( FD_UNLIKELY( !f || f==UINT_MAX || db->fork[ f ].state!=FORK_OPEN ) ) return FD_ACCDB_WAL_ERR_ARGS;
  fork_drop_versions( db, f );
  seq_begin( &db->topo_seq );
  fork_retire( db, f );
  seq_end( &db->topo_seq );
  return FD_ACCDB_WAL_SUCCESS;
}

/* same_block returns 1 if two frames for one slot record the same block.
   A caller that does not provide bank hashes leaves them zero, which
   identifies nothing. */

static int
same_block( uchar const a[ static 32 ],
            uchar const b[ static 32 ] ) {
  static uchar const zero[32] = {0};
  return !memcmp( a, b, 32UL ) && memcmp( a, zero, 32UL );
}

int
fd_accdb_wal_fork_query( fd_accdb_wal_t const * db,
                         ulong                  slot,
                         void const *           opt_bank_hash,
                         fd_accdb_wal_fork_t *  out_fork ) {
  if( FD_UNLIKELY( !db || !out_fork || db->needs_recover ) ) return FD_ACCDB_WAL_ERR_ARGS;
  uint best = 0U;
  for( uint f=1U; f<=db->fork_max; f++ ) {
    fork_t const * fork = db->fork+f;
    if( fork->state!=FORK_COMMITTED || fork->slot!=slot ) continue;
    if( opt_bank_hash && memcmp( fork->bank_hash, opt_bank_hash, 32UL ) ) continue;
    if( best ) {
      /* A block replayed again after a restart is in the log twice */
      if( FD_UNLIKELY( !same_block( fork->bank_hash, db->fork[ best ].bank_hash ) ) ) return FD_ACCDB_WAL_ERR_AMBIGUOUS;
      if( fork->seq<db->fork[ best ].seq ) continue;
    }
    best = f;
  }
  if( FD_UNLIKELY( !best ) ) return FD_ACCDB_WAL_ERR_NOT_FOUND;
  *out_fork = fork_handle( db, best );
  return FD_ACCDB_WAL_SUCCESS;
}

int
fd_accdb_wal_upsert( fd_accdb_wal_t *    db,
                     fd_accdb_wal_fork_t fork,
                     void const *        pubkey32,
                     void const *        owner32,
                     ulong               lamports,
                     uchar               executable,
                     void const *        data,
                     uint                data_len ) {
  if( FD_UNLIKELY( !db || !pubkey32 || ( lamports && !owner32 ) || ( lamports && data_len && !data ) ||
                   (ulong)data_len>FD_ACCDB_WAL_DATA_MAX ) ) return FD_ACCDB_WAL_ERR_ARGS;
  uint f = fork_resolve( db, fork );
  if( FD_UNLIKELY( !f || f==UINT_MAX || db->fork[ f ].state!=FORK_OPEN ) ) return FD_ACCDB_WAL_ERR_ARGS;

  uint cnt = db->fork[ f ].cnt;
  int  rc  = version_put( db, f, db->fork[ f ].slot, pubkey32, owner32, lamports, executable, data, data_len );
  if( FD_UNLIKELY( rc ) ) return rc;
  db->stats.total_upserts++;
  db->stats.in_slot_dedup_hits += (ulong)( cnt==db->fork[ f ].cnt );
  return FD_ACCDB_WAL_SUCCESS;
}

int
fd_accdb_wal_get( fd_accdb_wal_t const * db,
                  fd_accdb_wal_fork_t    fork,
                  void const *           pubkey32,
                  fd_accdb_wal_view_t *  out_view,
                  void *                 opt_data_buf,
                  uint                   data_buf_cap ) {
  if( FD_UNLIKELY( !db || !pubkey32 || !out_view ) ) return FD_ACCDB_WAL_ERR_ARGS;
  bucket_t const * b = bucket_of( db, pubkey32 );

  for(;; FD_SPIN_PAUSE() ) {
    uint topo = __atomic_load_n( &db->topo_seq, __ATOMIC_ACQUIRE );
    uint seq  = __atomic_load_n( &b->seq,       __ATOMIC_ACQUIRE );
    if( FD_UNLIKELY( (topo|seq) & 1U ) ) continue;

    /* Everything read from here on may be torn until the sequence numbers
       are checked again, so every index is bounded before use. */
    int                 rc   = FD_ACCDB_WAL_ERR_NOT_FOUND;
    fd_accdb_wal_view_t view = {0};
    uint                f    = fork_resolve( db, fork );
    if( FD_UNLIKELY( f==UINT_MAX ) ) {
      rc = FD_ACCDB_WAL_ERR_ARGS;
    } else {
      ulong const * set        = db->anc+f*db->anc_words;
      uint          best       = NIL;
      uint          best_depth = 0U;
      uint          v          = __atomic_load_n( &b->head, __ATOMIC_RELAXED );
      for( ulong step=0UL; v!=NIL && v<=db->ver_max && step<=db->ver_max; step++ ) {
        version_t const * ver = db->ver+v;
        uint              vf  = __atomic_load_n( &ver->fork, __ATOMIC_RELAXED );
        if( !memcmp( ver->pubkey, pubkey32, 32UL ) && vf<=db->fork_max && anc_test( set, vf ) ) {
          uint depth = vf ? db->fork[ vf ].depth : 0U;
          if( best==NIL || depth>best_depth ) { best = v; best_depth = depth; }
        }
        v = __atomic_load_n( &ver->next, __ATOMIC_RELAXED );
        if( FD_UNLIKELY( step>64UL && __atomic_load_n( &b->seq, __ATOMIC_RELAXED )!=seq ) ) break;
      }
      if( best!=NIL ) {
        version_t const * ver = db->ver+best;
        memcpy( view.owner, ver->owner, 32UL );
        view.lamports   = ver->lamports;
        view.slot_ver   = ver->slot_ver;
        view.data_len   = __atomic_load_n( &ver->data_len, __ATOMIC_RELAXED );
        view.executable = ver->executable;
        ulong off = __atomic_load_n( &ver->data_off, __ATOMIC_RELAXED );
        if( view.lamports ) {
          rc = FD_ACCDB_WAL_SUCCESS;
          view.data = db->arena+off;
          if( opt_data_buf ) {
            if( FD_UNLIKELY( off>db->arena_cap || (ulong)view.data_len>db->arena_cap-off ) ) continue;
            memcpy( opt_data_buf, view.data, fd_uint_min( view.data_len, data_buf_cap ) );
            view.data = opt_data_buf;
          }
        }
      }
    }

    __atomic_thread_fence( __ATOMIC_ACQUIRE );
    if( FD_UNLIKELY( __atomic_load_n( &b->seq,       __ATOMIC_RELAXED )!=seq  ||
                     __atomic_load_n( &db->topo_seq, __ATOMIC_RELAXED )!=topo ) ) continue;
    if( FD_LIKELY( !rc ) ) *out_view = view;
    return rc;
  }
}

/* Writing frames ****************************************************/

/* version_iter walks the versions of a fork in order of first write, or
   those of the rooted state if fork is 0.  Start with v==NIL and
   *bucket==0. */

static uint
version_iter( fd_accdb_wal_t const * db,
              uint                   fork,
              uint                   v,
              ulong *                bucket ) {
  if( fork ) return v==NIL ? db->fork[ fork ].head : db->ver[ v ].fork_next;
  for(;;) {
    if( v!=NIL ) v = db->ver[ v ].next;
    else {
      if( *bucket==db->bucket_cnt ) return NIL;
      v = db->bucket[ (*bucket)++ ].head;
    }
    if( v!=NIL && !db->ver[ v ].fork ) return v;
  }
}

/* frame_write writes one frame to fd at *off and advances *off and
   chain_mac.  hdr has type, frame_seq, parent_seq, slot, parent_slot,
   log_id and the two hashes filled in.  has_payload selects whether the
   versions of fork are included. */

static int
frame_write( fd_accdb_wal_t *           db,
             int                        fd,
             ulong *                    off,
             uchar                      chain_mac[ static 32 ],
             fd_accdb_wal_frame_hdr_t * hdr,
             int                        has_payload,
             uint                       fork ) {
  ulong payload_sz = 0UL;
  ulong rec_cnt    = 0UL;
  if( has_payload ) {
    if( fork ) {
      payload_sz = db->fork[ fork ].payload_bytes;
      rec_cnt    = db->fork[ fork ].cnt;
    } else {
      ulong bucket = 0UL;
      for( uint v=version_iter( db, 0U, NIL, &bucket ); v!=NIL; v=version_iter( db, 0U, v, &bucket ) ) {
        payload_sz += sizeof(fd_accdb_wal_entry_hdr_t) + fd_ulong_align_up( db->ver[ v ].data_len, 8UL );
        rec_cnt++;
      }
    }
  }
  ulong total_sz = fd_ulong_align_up( sizeof(*hdr)+payload_sz+MAC_SZ, FD_ACCDB_WAL_PAGE_SZ );

  uchar * buf = db->stage;
  if( FD_UNLIKELY( total_sz>db->stage_cap ) ) {
    buf = aligned_alloc( FD_ACCDB_WAL_PAGE_SZ, total_sz );
    if( FD_UNLIKELY( !buf ) ) return FD_ACCDB_WAL_ERR_NOMEM;
  }

  hdr->magic             = FD_ACCDB_WAL_MAGIC;
  hdr->version           = FD_ACCDB_WAL_VERSION;
  hdr->dirty_count       = (uint)rec_cnt;
  hdr->header_bytes      = (uint)sizeof(*hdr);
  hdr->payload_bytes     = payload_sz;
  hdr->total_frame_bytes = total_sz;
  frame_check( hdr, hdr->check );

  uchar * p = buf;
  memcpy( p, hdr, sizeof(*hdr) ); p += sizeof(*hdr);
  if( rec_cnt ) {
    ulong bucket = 0UL;
    for( uint v=version_iter( db, fork, NIL, &bucket ); v!=NIL; v=version_iter( db, fork, v, &bucket ) ) {
      version_t const * ver = db->ver+v;
      fd_accdb_wal_entry_hdr_t e = {
        .lamports   = ver->lamports,
        .slot_ver   = ver->slot_ver,
        .data_len   = ver->data_len,
        .executable = ver->executable
      };
      memcpy( e.pubkey, ver->pubkey, 32UL );
      memcpy( e.owner,  ver->owner,  32UL );
      memcpy( p, &e, sizeof(e) ); p += sizeof(e);
      ulong pad = fd_ulong_align_up( ver->data_len, 8UL ) - ver->data_len;
      if( ver->data_len ) memcpy( p, db->arena+ver->data_off, ver->data_len );
      p += ver->data_len;
      memset( p, 0, pad ); p += pad;
    }
  }
  uchar mac[32];
  frame_mac( chain_mac, hdr, buf+sizeof(*hdr), mac );
  memcpy( p, mac, MAC_SZ ); p += MAC_SZ;
  memset( p, 0, total_sz-(ulong)(p-buf) );

  int err = pwrite_all( fd, buf, total_sz, *off );
  if( FD_UNLIKELY( buf!=db->stage ) ) free( buf );
  if( FD_UNLIKELY( err ) ) return FD_ACCDB_WAL_ERR_IO;

  memcpy( chain_mac, mac, 32UL );
  *off += total_sz;
  db->stats.wal_bytes_written += total_sz;
  return FD_ACCDB_WAL_SUCCESS;
}

/* log_append appends one frame to the log.  On failure the log is as it
   was before, or no longer accepts appends. */

static int
log_append( fd_accdb_wal_t *           db,
            fd_accdb_wal_frame_hdr_t * hdr,
            int                        has_payload,
            uint                       fork ) {
  uchar mac[32];
  memcpy( mac, db->chain_mac, 32UL );
  ulong off = db->tail_off;

  hdr->frame_seq = db->next_seq;
  memcpy( hdr->log_id, db->log_id, sizeof(db->log_id) );

  int rc = frame_write( db, db->fd, &off, mac, hdr, has_payload, fork );
  if( FD_UNLIKELY( rc==FD_ACCDB_WAL_ERR_IO ) ) {
    int err = errno;
    if( FD_UNLIKELY( ftruncate( db->fd, (off_t)db->tail_off ) ) ) db->needs_recover = 1;
    FD_LOG_WARNING(( "%s: appending frame %lu failed (%i-%s); %s", db->path, hdr->frame_seq, err, fd_io_strerror( err ),
                     db->needs_recover ? "the partial frame could not be removed either" : "removed the partial frame" ));
  }
  if( FD_UNLIKELY( rc ) ) return rc;

  if( db->sync_on_commit && FD_UNLIKELY( sync_fd( db->fd ) ) ) {
    /* The kernel may have dropped the dirty pages, so what is on disk is
       unknown until it is read back. */
    FD_LOG_WARNING(( "%s: syncing frame %lu failed (%i-%s)", db->path, hdr->frame_seq, errno, fd_io_strerror( errno ) ));
    db->needs_recover = 1;
    return FD_ACCDB_WAL_ERR_IO;
  }

  memcpy( db->chain_mac, mac, 32UL );
  db->tail_off = off;
  db->next_seq++;
  return FD_ACCDB_WAL_SUCCESS;
}

int
fd_accdb_wal_commit( fd_accdb_wal_t *    db,
                     fd_accdb_wal_fork_t fork,
                     void const *        bank_hash32,
                     void const *        lthash_delta_tag32,
                     ulong *             opt_out_frame_bytes ) {
  if( FD_UNLIKELY( !db || db->needs_recover ) ) return FD_ACCDB_WAL_ERR_ARGS;
  uint i = fork_resolve( db, fork );
  if( FD_UNLIKELY( !i || i==UINT_MAX || db->fork[ i ].state!=FORK_OPEN ) ) return FD_ACCDB_WAL_ERR_ARGS;
  fork_t * f = db->fork+i;

  fd_accdb_wal_frame_hdr_t hdr;
  memset( &hdr, 0, sizeof(hdr) );
  hdr.type        = FD_ACCDB_WAL_FRAME_DELTA;
  hdr.parent_seq  = f->parent ? db->fork[ f->parent ].seq : db->root_seq;
  hdr.slot        = f->slot;
  hdr.parent_slot = f->parent_slot;
  if( bank_hash32        ) memcpy( hdr.bank_hash,        bank_hash32,        32UL );
  if( lthash_delta_tag32 ) memcpy( hdr.lthash_delta_tag, lthash_delta_tag32, 32UL );

  int rc = log_append( db, &hdr, 1, i );
  if( FD_UNLIKELY( rc ) ) return rc;

  f->seq = hdr.frame_seq;
  memcpy( f->bank_hash,  hdr.bank_hash,        32UL );
  memcpy( f->lthash_tag, hdr.lthash_delta_tag, 32UL );
  f->state = FORK_COMMITTED;
  db->stats.frames_committed++;
  if( opt_out_frame_bytes ) *opt_out_frame_bytes = hdr.total_frame_bytes;
  return FD_ACCDB_WAL_SUCCESS;
}

int
fd_accdb_wal_commit_root( fd_accdb_wal_t * db,
                          ulong            rooted_slot,
                          void const *     opt_bank_hash ) {
  fd_accdb_wal_fork_t fork;
  int rc = fd_accdb_wal_fork_query( db, rooted_slot, opt_bank_hash, &fork );
  if( FD_UNLIKELY( rc ) ) return rc;
  uint r = fork_resolve( db, fork );

  fd_accdb_wal_frame_hdr_t hdr;
  memset( &hdr, 0, sizeof(hdr) );
  hdr.type        = FD_ACCDB_WAL_FRAME_ROOT;
  hdr.parent_seq  = db->fork[ r ].seq;
  hdr.slot        = db->fork[ r ].slot;
  hdr.parent_slot = db->fork[ r ].parent_slot;
  memcpy( hdr.bank_hash,        db->fork[ r ].bank_hash,  32UL );
  memcpy( hdr.lthash_delta_tag, db->fork[ r ].lthash_tag, 32UL );
  rc = log_append( db, &hdr, 0, 0U );
  if( FD_UNLIKELY( rc ) ) return rc;

  fork_root( db, r );
  db->stats.roots++;
  return FD_ACCDB_WAL_SUCCESS;
}

struct seq_idx { ulong seq; uint idx; };
typedef struct seq_idx seq_idx_t;

static int
seq_idx_cmp( void const * a,
             void const * b ) {
  ulong x = ((seq_idx_t const *)a)->seq;
  ulong y = ((seq_idx_t const *)b)->seq;
  return (x>y)-(x<y);
}

int
fd_accdb_wal_compact( fd_accdb_wal_t * db ) {
  if( FD_UNLIKELY( !db || db->needs_recover ) ) return FD_ACCDB_WAL_ERR_ARGS;

  seq_idx_t * order   = malloc( (db->fork_max+1UL)*sizeof(seq_idx_t) );
  ulong *     new_seq = calloc( db->fork_max+1UL, sizeof(ulong) );
  char        tmp_path[544];
  uchar       log_id[16];
  int         fd = -1;
  int         rc = FD_ACCDB_WAL_ERR_NOMEM;
  if( FD_UNLIKELY( !order || !new_seq ) ) goto done;
  rc = FD_ACCDB_WAL_ERR_IO;
  fd = tmp_create( db, tmp_path, log_id );
  if( FD_UNLIKELY( fd<0 ) ) goto done;

  uchar mac[32] = {0};
  ulong off     = FD_ACCDB_WAL_PAGE_SZ;
  ulong seq     = 1UL;

  fd_accdb_wal_frame_hdr_t hdr;
  memset( &hdr, 0, sizeof(hdr) );
  hdr.type      = FD_ACCDB_WAL_FRAME_CHECKPOINT;
  hdr.frame_seq = seq++;
  hdr.slot      = db->root_slot;
  memcpy( hdr.log_id,           log_id,              16UL );
  memcpy( hdr.bank_hash,        db->root_bank_hash,  32UL );
  memcpy( hdr.lthash_delta_tag, db->root_lthash_tag, 32UL );
  rc = frame_write( db, fd, &off, mac, &hdr, 1, 0U );

  /* Parents were committed before their children */
  ulong cnt = 0UL;
  for( uint f=1U; f<=db->fork_max; f++ ) if( db->fork[ f ].state==FORK_COMMITTED ) order[ cnt++ ] = (seq_idx_t){ db->fork[ f ].seq, f };
  qsort( order, cnt, sizeof(seq_idx_t), seq_idx_cmp );
  for( ulong i=0UL; !rc && i<cnt; i++ ) {
    uint           f    = order[ i ].idx;
    fork_t const * fork = db->fork+f;
    new_seq[ f ] = seq;
    memset( &hdr, 0, sizeof(hdr) );
    hdr.type        = FD_ACCDB_WAL_FRAME_DELTA;
    hdr.frame_seq   = seq++;
    hdr.parent_seq  = fork->parent ? new_seq[ fork->parent ] : 1UL;
    hdr.slot        = fork->slot;
    hdr.parent_slot = fork->parent_slot;
    memcpy( hdr.log_id,           log_id,           16UL );
    memcpy( hdr.bank_hash,        fork->bank_hash,  32UL );
    memcpy( hdr.lthash_delta_tag, fork->lthash_tag, 32UL );
    rc = frame_write( db, fd, &off, mac, &hdr, 1, f );
  }
  if( FD_UNLIKELY( rc ) ) { unlink( tmp_path ); goto done; }

  int prc = tmp_publish( db, tmp_path, fd );
  if( FD_UNLIKELY( prc==-1 ) ) { rc = FD_ACCDB_WAL_ERR_IO; goto done; }

  close( db->fd );
  db->fd       = fd;
  fd           = -1;
  db->tail_off = off;
  db->next_seq = seq;
  db->root_seq = 1UL;
  memcpy( db->chain_mac, mac,    32UL );
  memcpy( db->log_id,    log_id, 16UL );
  for( ulong i=0UL; i<cnt; i++ ) db->fork[ order[ i ].idx ].seq = new_seq[ order[ i ].idx ];
  db->stats.compactions++;
  if( FD_UNLIKELY( prc ) ) {
    /* After a power loss the old log might be back, without the frames
       that would be appended to the new one from here on. */
    db->needs_recover = 1;
    rc = FD_ACCDB_WAL_ERR_IO;
  }

done:
  if( fd>=0 ) close( fd );
  free( order );
  free( new_seq );
  return rc;
}

/* Recovery **********************************************************/

/* node is what the first pass over the log keeps of a frame. */

struct node {
  ulong off;
  ulong total_bytes;
  ulong payload_bytes;
  ulong parent_seq;
  ulong slot;
  ulong parent_slot;
  uint  type;
  uint  rec_cnt;
  uint  load;        /* second pass: LOAD_* */
  uint  fork;        /* second pass: index of the fork it was loaded into */
  uchar bank_hash[32];
  uchar lthash_tag[32];
};
typedef struct node node_t;

#define LOAD_NO   (0U)
#define LOAD_ROOT (1U) /* into the rooted state */
#define LOAD_FORK (2U) /* as a block that is not rooted */

struct scan {
  node_t * node;     /* node[ frame_seq ]; node[0] is the empty state a log starts from */
  ulong    cnt;      /* frames */
  ulong    cap;
  ulong    root;     /* frame_seq of the rooted block */
  ulong    end_off;  /* end of the last intact frame */
  int      torn;
  ulong    torn_slot;
  uchar    mac[32];
};
typedef struct scan scan_t;

/* later_frame returns 1 if there is an intact header of a frame of this
   log, numbered above seq, somewhere after off.  0 if not, -1 on I/O
   error. */

static int
later_frame( fd_accdb_wal_t * db,
             ulong            off,
             ulong            file_sz,
             ulong            seq ) {
  ulong const chunk = fd_ulong_align_dn( db->stage_cap, FD_ACCDB_WAL_PAGE_SZ );
  for( off+=FD_ACCDB_WAL_PAGE_SZ; off+sizeof(fd_accdb_wal_frame_hdr_t)<=file_sz; ) {
    ulong sz = fd_ulong_min( chunk, file_sz-off );
    if( FD_UNLIKELY( pread_all( db->fd, db->stage, sz, off ) ) ) return -1;
    for( ulong p=0UL; p+sizeof(fd_accdb_wal_frame_hdr_t)<=sz; p+=FD_ACCDB_WAL_PAGE_SZ ) {
      fd_accdb_wal_frame_hdr_t hdr;
      memcpy( &hdr, db->stage+p, sizeof(hdr) );
      if( FD_UNLIKELY( hdr_ok( db, &hdr ) && hdr.frame_seq>seq ) ) return 1;
    }
    off += sz;
  }
  return 0;
}

/* frame_intact returns 1 if the frame in buf is as it was written. */

static int
frame_intact( fd_accdb_wal_frame_hdr_t const * hdr,
              uchar const *                    buf,
              uchar const                      prev_mac[ static 32 ],
              uchar                            out_mac[ static 32 ] ) {
  uchar const * payload = buf+sizeof(*hdr);
  frame_mac( prev_mac, hdr, payload, out_mac );
  uchar const * p = payload+hdr->payload_bytes;
  if( FD_UNLIKELY( memcmp( p, out_mac, MAC_SZ ) ) ) return 0;
  for( p+=MAC_SZ; p<buf+hdr->total_frame_bytes; p++ ) if( FD_UNLIKELY( *p ) ) return 0;
  return 1;
}

/* records_ok returns 1 if the payload is exactly cnt records. */

static int
records_ok( uchar const * payload,
            ulong         sz,
            uint          cnt ) {
  ulong pos = 0UL;
  for( uint i=0U; i<cnt; i++ ) {
    if( FD_UNLIKELY( sz-pos<sizeof(fd_accdb_wal_entry_hdr_t) ) ) return 0;
    fd_accdb_wal_entry_hdr_t e;
    memcpy( &e, payload+pos, sizeof(e) );
    pos += sizeof(e);
    ulong len = fd_ulong_align_up( e.data_len, 8UL );
    if( FD_UNLIKELY( (ulong)e.data_len>FD_ACCDB_WAL_DATA_MAX || sz-pos<len ) ) return 0;
    pos += len;
  }
  return pos==sz;
}

/* lineage_ok returns 1 if hdr fits the frames before it. */

static int
lineage_ok( scan_t const *                   s,
            fd_accdb_wal_frame_hdr_t const * hdr ) {
  if( hdr->type==FD_ACCDB_WAL_FRAME_CHECKPOINT ) return hdr->frame_seq==1UL && !hdr->parent_seq;
  if( FD_UNLIKELY( hdr->parent_seq>=hdr->frame_seq ) ) return 0;
  node_t const * p = s->node+hdr->parent_seq;
  if( hdr->type==FD_ACCDB_WAL_FRAME_DELTA ) {
    int from_empty = !p->slot && p->type!=FD_ACCDB_WAL_FRAME_DELTA; /* nothing was rooted yet; slot 0 is fine */
    return p->type!=FD_ACCDB_WAL_FRAME_ROOT && hdr->parent_slot==p->slot && ( from_empty || hdr->slot>p->slot );
  }
  if( hdr->type==FD_ACCDB_WAL_FRAME_ROOT ) {
    if( FD_UNLIKELY( p->type!=FD_ACCDB_WAL_FRAME_DELTA || hdr->slot!=p->slot || hdr->payload_bytes ) ) return 0;
    ulong n = hdr->parent_seq;
    while( n>s->root ) n = s->node[ n ].parent_seq;
    return n==s->root && hdr->parent_seq!=s->root;
  }
  return 0;
}

/* scan_log verifies the whole log and builds the tree of its frames.
   Changes neither file nor store. */

static int
scan_log( fd_accdb_wal_t * db,
          ulong            file_sz,
          scan_t *         s ) {
  memset( s, 0, sizeof(*s) );
  s->end_off = FD_ACCDB_WAL_PAGE_SZ;
  s->cap     = 1024UL;
  s->node    = calloc( s->cap, sizeof(node_t) );
  if( FD_UNLIKELY( !s->node ) ) return FD_ACCDB_WAL_ERR_NOMEM;

  while( s->end_off<file_sz ) {
    ulong const off = s->end_off;
    ulong const rem = file_sz-off;
    ulong const seq = s->cnt+1UL;

    fd_accdb_wal_frame_hdr_t hdr;
    int intact = 0;
    int known  = 0; /* header is intact */
    uchar mac[32];
    uchar * buf = db->stage;
    if( FD_LIKELY( rem>=sizeof(hdr) ) ) {
      if( FD_UNLIKELY( pread_all( db->fd, (uchar *)&hdr, sizeof(hdr), off ) ) ) return FD_ACCDB_WAL_ERR_IO;
      known = hdr_ok( db, &hdr );
    }
    if( FD_LIKELY( known ) ) {
      /* The header is what was written, so a crash does not explain
         anything wrong with its contents. */
      if( FD_UNLIKELY( hdr.frame_seq!=seq || hdr.header_bytes!=sizeof(hdr) || hdr.payload_bytes>(1UL<<62) ||
                       hdr.total_frame_bytes!=fd_ulong_align_up( sizeof(hdr)+hdr.payload_bytes+MAC_SZ, FD_ACCDB_WAL_PAGE_SZ ) ||
                       !lineage_ok( s, &hdr ) ) ) {
        FD_LOG_WARNING(( "%s: frame %lu at offset %lu does not belong there", db->path, seq, off ));
        return FD_ACCDB_WAL_ERR_CORRUPT;
      }
      if( FD_LIKELY( hdr.total_frame_bytes<=rem ) ) {
        if( FD_UNLIKELY( hdr.total_frame_bytes>db->stage_cap ) ) {
          buf = malloc( hdr.total_frame_bytes );
          if( FD_UNLIKELY( !buf ) ) return FD_ACCDB_WAL_ERR_NOMEM;
        }
        int err = pread_all( db->fd, buf, hdr.total_frame_bytes, off );
        intact  = !err && frame_intact( &hdr, buf, s->mac, mac );
        int bad = intact && !records_ok( buf+sizeof(hdr), hdr.payload_bytes, hdr.dirty_count );
        if( FD_UNLIKELY( buf!=db->stage ) ) free( buf );
        if( FD_UNLIKELY( err ) ) return FD_ACCDB_WAL_ERR_IO;
        if( FD_UNLIKELY( bad ) ) return FD_ACCDB_WAL_ERR_CORRUPT;
      }
    }

    if( FD_UNLIKELY( !intact ) ) {
      int later = later_frame( db, off, file_sz, seq );
      if( FD_UNLIKELY( later<0 ) ) return FD_ACCDB_WAL_ERR_IO;
      if( FD_UNLIKELY( later ) ) {
        FD_LOG_WARNING(( "%s: frame %lu at offset %lu is damaged but is not the last one; refusing the log", db->path, seq, off ));
        return FD_ACCDB_WAL_ERR_CORRUPT;
      }
      s->torn      = 1;
      s->torn_slot = known ? hdr.slot : 0UL;
      break;
    }

    if( FD_UNLIKELY( seq==s->cap ) ) {
      node_t * node = realloc( s->node, 2UL*s->cap*sizeof(node_t) );
      if( FD_UNLIKELY( !node ) ) return FD_ACCDB_WAL_ERR_NOMEM;
      s->node = node;
      s->cap *= 2UL;
    }
    node_t * n = s->node+seq;
    memset( n, 0, sizeof(node_t) );
    n->off           = off;
    n->total_bytes   = hdr.total_frame_bytes;
    n->payload_bytes = hdr.payload_bytes;
    n->parent_seq    = hdr.parent_seq;
    n->slot          = hdr.slot;
    n->parent_slot   = hdr.parent_slot;
    n->type          = hdr.type;
    n->rec_cnt       = hdr.dirty_count;
    memcpy( n->bank_hash,  hdr.bank_hash,        32UL );
    memcpy( n->lthash_tag, hdr.lthash_delta_tag, 32UL );
    if(      hdr.type==FD_ACCDB_WAL_FRAME_ROOT       ) s->root = hdr.parent_seq;
    else if( hdr.type==FD_ACCDB_WAL_FRAME_CHECKPOINT ) s->root = seq;

    memcpy( s->mac, mac, 32UL );
    s->cnt     = seq;
    s->end_off = off+hdr.total_frame_bytes;
  }
  return FD_ACCDB_WAL_SUCCESS;
}

/* scan_select decides which frames to load.  If want_tip, *out_tip is
   the frame of the requested block. */

static int
scan_select( scan_t *     s,
             int          want_tip,
             ulong        tip_slot,
             void const * opt_tip_bank_hash,
             ulong *      out_tip ) {
  node_t * node = s->node;
  for( ulong n=s->root; n; n=node[ n ].parent_seq ) node[ n ].load = LOAD_ROOT;
  for( ulong n=s->root+1UL; n<=s->cnt; n++ ) {
    if( node[ n ].type!=FD_ACCDB_WAL_FRAME_DELTA ) continue;
    ulong p = node[ n ].parent_seq;
    if( p==s->root || node[ p ].load==LOAD_FORK ) node[ n ].load = LOAD_FORK;
  }
  if( !want_tip ) return FD_ACCDB_WAL_SUCCESS;

  ulong tip = 0UL;
  for( ulong n=1UL; n<=s->cnt; n++ ) {
    if( node[ n ].load!=LOAD_FORK && n!=s->root ) continue;
    if( node[ n ].slot!=tip_slot ) continue;
    if( opt_tip_bank_hash && memcmp( node[ n ].bank_hash, opt_tip_bank_hash, 32UL ) ) continue;
    if( FD_UNLIKELY( tip && !same_block( node[ n ].bank_hash, node[ tip ].bank_hash ) ) ) return FD_ACCDB_WAL_ERR_AMBIGUOUS;
    tip = n;
  }
  if( FD_UNLIKELY( !tip ) ) return FD_ACCDB_WAL_ERR_NOT_FOUND;

  ulong keep = tip;
  for( ulong n=s->cnt; n>s->root; n-- ) {
    if( node[ n ].load!=LOAD_FORK ) continue;
    if( n==keep ) keep = node[ n ].parent_seq;
    else          node[ n ].load = LOAD_NO;
  }
  *out_tip = tip;
  return FD_ACCDB_WAL_SUCCESS;
}

/* node_load loads the accounts of a frame. */

static int
node_load( fd_accdb_wal_t * db,
           scan_t *         s,
           ulong            seq ) {
  node_t * n = s->node+seq;
  uint     f = 0U;
  if( n->load==LOAD_FORK ) {
    ulong p = n->parent_seq;
    f = fork_new( db, p==s->root ? 0U : s->node[ p ].fork, n->slot );
    if( FD_UNLIKELY( !f ) ) return FD_ACCDB_WAL_ERR_FULL;
    n->fork = f;
  }

  uchar * buf = db->stage;
  if( FD_UNLIKELY( n->payload_bytes>db->stage_cap ) ) {
    buf = malloc( n->payload_bytes );
    if( FD_UNLIKELY( !buf ) ) return FD_ACCDB_WAL_ERR_NOMEM;
  }
  int rc = pread_all( db->fd, buf, n->payload_bytes, n->off+sizeof(fd_accdb_wal_frame_hdr_t) ) ? FD_ACCDB_WAL_ERR_IO
                                                                                              : FD_ACCDB_WAL_SUCCESS;
  uchar const * p = buf;
  for( uint i=0U; !rc && i<n->rec_cnt; i++ ) {
    fd_accdb_wal_entry_hdr_t e;
    memcpy( &e, p, sizeof(e) ); p += sizeof(e);
    rc = version_put( db, f, e.slot_ver, e.pubkey, e.owner, e.lamports, e.executable, p, e.data_len );
    p += fd_ulong_align_up( e.data_len, 8UL );
  }
  if( FD_UNLIKELY( buf!=db->stage ) ) free( buf );
  if( FD_UNLIKELY( rc ) ) return rc;

  if( f ) {
    db->fork[ f ].seq   = seq;
    db->fork[ f ].state = FORK_COMMITTED;
    memcpy( db->fork[ f ].bank_hash,  n->bank_hash,  32UL );
    memcpy( db->fork[ f ].lthash_tag, n->lthash_tag, 32UL );
  }
  return FD_ACCDB_WAL_SUCCESS;
}

static int
replay( fd_accdb_wal_t *              db,
        int                           want_tip,
        ulong                         tip_slot,
        void const *                  opt_tip_bank_hash,
        fd_accdb_wal_fork_t *         opt_out_tip,
        fd_accdb_wal_recover_info_t * opt_info ) {
  if( FD_UNLIKELY( !db ) ) return FD_ACCDB_WAL_ERR_ARGS;
  struct stat st;
  if( FD_UNLIKELY( fstat( db->fd, &st ) ) ) return FD_ACCDB_WAL_ERR_IO;

  scan_t s[1];
  ulong  tip = 0UL;
  int rc = scan_log( db, (ulong)st.st_size, s );
  if( FD_LIKELY( !rc ) ) rc = scan_select( s, want_tip, tip_slot, opt_tip_bank_hash, &tip );
  if( FD_UNLIKELY( rc ) ) { free( s->node ); return rc; }

  fd_accdb_wal_recover_info_t info = {0};
  info.frames_verified = s->cnt;
  if( FD_UNLIKELY( s->torn ) ) {
    info.torn_tail_truncated = 1;
    info.truncated_bytes     = (ulong)st.st_size-s->end_off;
    info.truncated_slot      = s->torn_slot;
    db->stats.torn_tails++;
    FD_LOG_WARNING(( "%s: dropping incomplete frame %lu (slot %lu, %lu bytes) at the end of the log",
                     db->path, s->cnt+1UL, s->torn_slot, info.truncated_bytes ));
    if( FD_UNLIKELY( ftruncate( db->fd, (off_t)s->end_off ) || sync_fd( db->fd ) ) ) { free( s->node ); return FD_ACCDB_WAL_ERR_IO; }
  }

  db->needs_recover = 1; /* until everything is loaded */
  mem_reset( db );
  node_t const * r = s->node+s->root;
  db->root_seq  = s->root;
  db->root_slot = r->slot;
  memcpy( db->root_bank_hash,  r->bank_hash,  32UL );
  memcpy( db->root_lthash_tag, r->lthash_tag, 32UL );
  info.root_slot = r->slot;
  memcpy( info.root_bank_hash, r->bank_hash, 32UL );

  for( ulong seq=1UL; seq<=s->cnt; seq++ ) {
    node_t const * n = s->node+seq;
    if( n->type==FD_ACCDB_WAL_FRAME_ROOT ) continue;
    if( n->load==LOAD_NO ) {
      info.frames_skipped++;
      info.records_skipped += n->rec_cnt;
      continue;
    }
    rc = node_load( db, s, seq );
    if( FD_UNLIKELY( rc ) ) { free( s->node ); return rc; }
    info.frames_replayed++;
    info.records_replayed += n->rec_cnt;
    info.last_slot         = n->slot;
    info.last_parent_slot  = n->parent_slot;
    memcpy( info.last_bank_hash,  n->bank_hash,  32UL );
    memcpy( info.last_lthash_tag, n->lthash_tag, 32UL );
  }

  db->next_seq = s->cnt+1UL;
  db->tail_off = s->end_off;
  memcpy( db->chain_mac,      s->mac, 32UL );
  memcpy( info.tip_frame_mac, s->mac, 32UL );
  db->needs_recover = 0;

  if( opt_out_tip ) *opt_out_tip = fork_handle( db, s->node[ tip ].fork );
  if( opt_info    ) *opt_info    = info;
  free( s->node );
  return FD_ACCDB_WAL_SUCCESS;
}

int
fd_accdb_wal_recover( fd_accdb_wal_t *              db,
                      fd_accdb_wal_recover_info_t * opt_info ) {
  return replay( db, 0, 0UL, NULL, NULL, opt_info );
}

int
fd_accdb_wal_replay_fork( fd_accdb_wal_t *              db,
                          ulong                         tip_slot,
                          void const *                  opt_tip_bank_hash,
                          fd_accdb_wal_fork_t *         opt_out_tip,
                          fd_accdb_wal_recover_info_t * opt_info ) {
  return replay( db, 1, tip_slot, opt_tip_bank_hash, opt_out_tip, opt_info );
}

void
fd_accdb_wal_get_stats( fd_accdb_wal_t const * db,
                        fd_accdb_wal_stats_t * out_stats ) {
  *out_stats           = db->stats;
  out_stats->wal_bytes = db->tail_off;
}
