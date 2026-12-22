#define _GNU_SOURCE
#include "fd_accdb_wal.h"
#include "../../util/fd_util.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define OK (FD_ACCDB_WAL_SUCCESS)

/* REPORT prints regardless of the log level */
#define REPORT(args) do { printf args; putchar( '\n' ); fflush( stdout ); } while(0)

static char g_path[512];

/* all_bytes returns 1 if buf is sz times x */

static int
all_bytes( uchar const * buf,
           ulong         sz,
           uchar         x ) {
  return !sz || ( buf[0]==x && !memcmp( buf, buf+1, sz-1UL ) );
}

static ulong
mix( ulong a,
     ulong b ) {
  return fd_ulong_hash( fd_ulong_hash( a )+b );
}

static void
make_key( uchar out[ static 32 ],
          ulong tag,
          ulong idx ) {
  for( ulong i=0UL; i<4UL; i++ ) FD_STORE( ulong, out+8UL*i, mix( tag, 4UL*idx+i ) );
}

static fd_accdb_wal_t *
wal_open( int   truncate_new,
          ulong max_forks ) {
  fd_accdb_wal_cfg_t cfg = {
    .wal_path       = g_path,
    .max_accounts   = 8192UL,
    .max_forks      = max_forks,
    .arena_bytes    = 32UL<<20,
    .stage_bytes    = 64UL<<10, /* larger frames take the temporary buffer path */
    .sync_on_commit = 0,
    .truncate_new   = truncate_new
  };
  fd_accdb_wal_t * db = NULL;
  FD_TEST( fd_accdb_wal_open( &cfg, &db )==OK );
  return db;
}

static uchar *
file_read( ulong * out_sz ) {
  int fd = open( g_path, O_RDONLY );
  FD_TEST( fd>=0 );
  struct stat st;
  FD_TEST( !fstat( fd, &st ) );
  uchar * buf = malloc( (ulong)st.st_size+1UL );
  FD_TEST( buf && read( fd, buf, (ulong)st.st_size )==st.st_size );
  close( fd );
  *out_sz = (ulong)st.st_size;
  return buf;
}

static void
file_write( uchar const * buf,
            ulong         sz ) {
  int fd = open( g_path, O_WRONLY|O_CREAT|O_TRUNC, 0644 );
  FD_TEST( fd>=0 && write( fd, buf, sz )==(long)sz );
  close( fd );
}

/* Randomized comparison with a trivially correct model **************/

/* Every fork of the model holds a full copy of the state. */

#define MKEYS  (48UL)
#define MFORKS (12UL)

typedef struct { ulong lamports; ulong slot; uint len; uchar fill; uchar exec; } macct_t;
typedef struct {
  int                 used;     /* 0 free, 1 open, 2 committed */
  int                 lost;     /* committed, in the log, but not in memory (replay_fork) */
  ulong               slot;
  ulong               parent;   /* id, 0 is the root */
  ulong               id;
  uchar               hash[32];
  fd_accdb_wal_fork_t h;
  macct_t             acct[ MKEYS ];
} mfork_t;

static mfork_t m_root;
static mfork_t m_fork[ MFORKS ];

static mfork_t *
m_find( ulong id ) {
  for( ulong i=0UL; i<MFORKS; i++ ) if( m_fork[ i ].used && m_fork[ i ].id==id ) return &m_fork[ i ];
  return NULL;
}

static int
m_descends( mfork_t const * f,
            ulong           id ) {
  while( f ) {
    if( f->id==id ) return 1;
    f = m_find( f->parent );
  }
  return 0;
}

static void
m_check_fork( fd_accdb_wal_t const * db,
              mfork_t const *        f,
              fd_accdb_wal_fork_t    h ) {
  static uchar buf[ 4096 ];
  uchar owner[32];
  make_key( owner, 7UL, 7UL );
  for( ulong k=0UL; k<MKEYS; k++ ) {
    uchar pk[32];
    make_key( pk, 1UL, k );
    macct_t const * a = &f->acct[ k ];
    fd_accdb_wal_view_t v;
    int rc = fd_accdb_wal_get( db, h, pk, &v, buf, sizeof(buf) );
    if( !a->lamports ) { FD_TEST( rc==FD_ACCDB_WAL_ERR_NOT_FOUND ); continue; }
    FD_TEST( rc==OK && v.lamports==a->lamports && v.slot_ver==a->slot && v.data_len==a->len && v.executable==a->exec );
    FD_TEST( !memcmp( v.owner, owner, 32UL ) );
    FD_TEST( all_bytes( buf, a->len, a->fill ) );
  }
}

static void
m_check( fd_accdb_wal_t const * db ) {
  m_check_fork( db, &m_root, FD_ACCDB_WAL_FORK_ROOT );
  ulong live = 0UL;
  for( ulong k=0UL; k<MKEYS; k++ ) live += !!m_root.acct[ k ].lamports;
  ulong forks = 0UL;
  for( ulong i=0UL; i<MFORKS; i++ ) {
    if( !m_fork[ i ].used || m_fork[ i ].lost ) continue;
    m_check_fork( db, &m_fork[ i ], m_fork[ i ].h );
    forks++;
  }
  fd_accdb_wal_stats_t st;
  fd_accdb_wal_get_stats( db, &st );
  FD_TEST( st.live_accounts==live && st.forks_used==forks );
}

static void
m_requery( fd_accdb_wal_t const * db ) {
  for( ulong i=0UL; i<MFORKS; i++ ) {
    if( m_fork[ i ].used==1 ) m_fork[ i ].used = 0; /* open blocks do not survive a restart */
    if( !m_fork[ i ].used ) continue;
    int rc = fd_accdb_wal_fork_query( db, m_fork[ i ].slot, m_fork[ i ].hash, &m_fork[ i ].h );
    FD_TEST( rc==( m_fork[ i ].lost ? FD_ACCDB_WAL_ERR_NOT_FOUND : OK ) );
  }
}

static void
test_model( ulong seed,
            ulong steps ) {
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, (uint)seed, 0UL ) );
  memset( &m_root, 0, sizeof(m_root) );
  memset( m_fork,  0, sizeof(m_fork) );
  uchar owner[32];
  make_key( owner, 7UL, 7UL );
  static uchar data[ 4096 ];

  fd_accdb_wal_t * db = wal_open( 1, MFORKS );
  ulong next_id = 1UL;
  ulong cnt[ 8 ] = {0};
  ulong pruned = 0UL;

  for( ulong s=0UL; s<steps; s++ ) {
    ulong     r = fd_rng_ulong_roll( rng, 100UL );
    mfork_t * f = &m_fork[ fd_rng_ulong_roll( rng, MFORKS ) ];

    if( r<20UL ) { /* start a block on the root or a committed one */
      mfork_t * p = fd_rng_ulong_roll( rng, 4UL ) ? &m_fork[ fd_rng_ulong_roll( rng, MFORKS ) ] : &m_root;
      if( p!=&m_root && ( p->used!=2 || p->lost ) ) continue;
      ulong slot = p->slot+1UL+fd_rng_ulong_roll( rng, 2UL ); /* small steps, so that slots collide */
      fd_accdb_wal_fork_t h;
      int rc = fd_accdb_wal_fork_open( db, p==&m_root ? FD_ACCDB_WAL_FORK_ROOT : p->h, slot, &h );
      if( f->used ) { /* the model has no room.  The store may (lost forks do not take any there). */
        if( rc==OK ) FD_TEST( fd_accdb_wal_fork_discard( db, h )==OK );
        else         FD_TEST( rc==FD_ACCDB_WAL_ERR_FULL );
        continue;
      }
      FD_TEST( rc==OK );
      ulong parent = p==&m_root ? 0UL : p->id;
      memcpy( f->acct, p->acct, sizeof(f->acct) );
      f->used = 1; f->lost = 0; f->slot = slot; f->parent = parent; f->id = next_id++; f->h = h;
      make_key( f->hash, 3UL, f->id );
      cnt[0]++;
    } else if( r<70UL ) { /* write */
      if( !f->used || f->lost ) continue;
      ulong   k = fd_rng_ulong_roll( rng, MKEYS );
      uchar   pk[32]; make_key( pk, 1UL, k );
      macct_t a = {0};
      if( fd_rng_ulong_roll( rng, 5UL ) ) {
        a.lamports = 1UL+fd_rng_ulong( rng )/2UL;
        a.len      = (uint)fd_rng_ulong_roll( rng, fd_rng_ulong_roll( rng, 4UL ) ? 200UL : sizeof(data) );
        a.fill     = fd_rng_uchar( rng );
        a.exec     = (uchar)fd_rng_ulong_roll( rng, 2UL );
      }
      a.slot = f->slot;
      memset( data, a.fill, a.len );
      int rc = fd_accdb_wal_upsert( db, f->h, pk, owner, a.lamports, a.exec, data, a.len );
      if( f->used==2 ) { FD_TEST( rc==FD_ACCDB_WAL_ERR_ARGS ); continue; } /* frozen */
      FD_TEST( rc==OK );
      f->acct[ k ] = a;
      cnt[1]++;
    } else if( r<85UL ) { /* commit */
      if( f->used!=1 ) continue;
      FD_TEST( fd_accdb_wal_commit( db, f->h, f->hash, NULL, NULL )==OK );
      f->used = 2;
      cnt[2]++;
    } else if( r<87UL ) { /* discard */
      if( f->used!=1 ) continue;
      fd_accdb_wal_fork_t h = f->h;
      FD_TEST( fd_accdb_wal_fork_discard( db, h )==OK );
      fd_accdb_wal_view_t v; uchar pk[32]; make_key( pk, 1UL, 0UL );
      FD_TEST( fd_accdb_wal_get( db, h, pk, &v, NULL, 0U )==FD_ACCDB_WAL_ERR_ARGS ); /* stale handle */
      f->used = 0;
      cnt[3]++;
    } else if( r<91UL ) { /* root */
      if( f->used!=2 || f->lost ) continue;
      FD_TEST( fd_accdb_wal_commit_root( db, f->slot, f->hash )==OK );
      ulong   id = f->id;
      int     keep[ MFORKS ];
      for( ulong i=0UL; i<MFORKS; i++ ) keep[ i ] = m_fork[ i ].used && m_fork[ i ].id!=id && m_descends( &m_fork[ i ], id );
      m_root = *f;
      for( ulong i=0UL; i<MFORKS; i++ ) {
        if( !m_fork[ i ].used ) continue;
        if( !keep[ i ] ) { pruned += !m_descends( &m_root, m_fork[ i ].id ); m_fork[ i ].used = 0; }
        else if( m_fork[ i ].parent==id ) m_fork[ i ].parent = 0UL;
      }
      m_root.parent = 0UL;
      cnt[4]++;
    } else if( r<94UL ) { /* compact.  Lost forks are not in memory and so are gone for good. */
      FD_TEST( fd_accdb_wal_compact( db )==OK );
      for( ulong i=0UL; i<MFORKS; i++ ) if( m_fork[ i ].lost ) m_fork[ i ].used = m_fork[ i ].lost = 0;
      cnt[5]++;
    } else if( r<97UL ) { /* restart */
      fd_accdb_wal_close( db );
      db = wal_open( 0, MFORKS );
      fd_accdb_wal_recover_info_t info;
      FD_TEST( fd_accdb_wal_recover( db, &info )==OK && !info.torn_tail_truncated );
      FD_TEST( info.root_slot==m_root.slot );
      for( ulong i=0UL; i<MFORKS; i++ ) m_fork[ i ].lost = 0;
      m_requery( db );
      cnt[6]++;
    } else { /* restart on one fork */
      if( f->used!=2 ) continue;
      fd_accdb_wal_close( db );
      db = wal_open( 0, MFORKS );
      fd_accdb_wal_fork_t tip;
      FD_TEST( fd_accdb_wal_replay_fork( db, f->slot, f->hash, &tip, NULL )==OK );
      for( ulong i=0UL; i<MFORKS; i++ ) m_fork[ i ].lost = !m_descends( f, m_fork[ i ].id );
      m_requery( db );
      FD_TEST( tip==f->h );
      cnt[7]++;
    }
    m_check( db );
  }
  for( ulong i=0UL; i<8UL; i++ ) FD_TEST( cnt[ i ] );
  FD_TEST( pruned );
  fd_accdb_wal_close( db );
  fd_rng_delete( fd_rng_leave( rng ) );
}

/* Competing forks ***************************************************/

static void
put( fd_accdb_wal_t *    db,
     fd_accdb_wal_fork_t f,
     ulong               key,
     ulong               lamports ) {
  uchar pk[32], owner[32], data[165];
  make_key( pk, 1UL, key );
  make_key( owner, 7UL, 7UL );
  memset( data, (int)(lamports&0xffUL), sizeof(data) );
  FD_TEST( fd_accdb_wal_upsert( db, f, pk, owner, lamports, 0, data, (uint)sizeof(data) )==OK );
}

static ulong
lamports_of( fd_accdb_wal_t const * db,
             fd_accdb_wal_fork_t    f,
             ulong                  key ) {
  uchar pk[32];
  make_key( pk, 1UL, key );
  fd_accdb_wal_view_t v;
  int rc = fd_accdb_wal_get( db, f, pk, &v, NULL, 0U );
  if( rc==FD_ACCDB_WAL_ERR_NOT_FOUND ) return 0UL;
  FD_TEST( rc==OK );
  return v.lamports;
}

static fd_accdb_wal_fork_t
block( fd_accdb_wal_t *    db,
       fd_accdb_wal_fork_t parent,
       ulong               slot,
       ulong               hash_id,
       ulong               key0,
       ulong               val0,
       ulong               key1,
       ulong               val1 ) {
  uchar hash[32];
  make_key( hash, 3UL, hash_id );
  fd_accdb_wal_fork_t f;
  FD_TEST( fd_accdb_wal_fork_open( db, parent, slot, &f )==OK );
  put( db, f, key0, val0 );
  put( db, f, key1, val1 );
  FD_TEST( fd_accdb_wal_commit( db, f, hash, NULL, NULL )==OK );
  return f;
}

/*  root 100 --- 101a --- 103a
             \-- 101b --- 102b --- 104b
             \-- 102c

    101a and 101b are different blocks for the same slot. */

static void
test_three_forks( void ) {
  uchar ha[32], hb[32];
  make_key( ha, 3UL, 11UL );
  make_key( hb, 3UL, 12UL );

  fd_accdb_wal_t * db = wal_open( 1, 16UL );
  block( db, FD_ACCDB_WAL_FORK_ROOT, 100UL, 10UL, 1UL, 1000UL, 2UL, 2000UL );
  FD_TEST( fd_accdb_wal_commit_root( db, 100UL, NULL )==OK );
  fd_accdb_wal_fork_t a1 = block( db, FD_ACCDB_WAL_FORK_ROOT, 101UL, 11UL, 1UL, 1001UL, 3UL, 3001UL );
  fd_accdb_wal_fork_t b1 = block( db, FD_ACCDB_WAL_FORK_ROOT, 101UL, 12UL, 1UL, 1002UL, 4UL, 4002UL );
  fd_accdb_wal_fork_t c  = block( db, FD_ACCDB_WAL_FORK_ROOT, 102UL, 13UL, 2UL, 2003UL, 5UL, 5003UL );
  fd_accdb_wal_fork_t a2 = block( db, a1, 103UL, 14UL, 3UL, 3004UL, 6UL, 6004UL );
  fd_accdb_wal_fork_t b2 = block( db, b1, 102UL, 15UL, 1UL, 1005UL, 2UL,    0UL );
  fd_accdb_wal_fork_t b3 = block( db, b2, 104UL, 16UL, 4UL,    0UL, 7UL, 7006UL );

  /*                          key:      1       2       3       4       5       6       7   */
  static ulong const want_a2[8] = { 0, 1001UL, 2000UL, 3004UL,    0UL,    0UL, 6004UL,    0UL };
  static ulong const want_b3[8] = { 0, 1005UL,    0UL,    0UL,    0UL,    0UL,    0UL, 7006UL };
  static ulong const want_c [8] = { 0, 1000UL, 2003UL,    0UL,    0UL, 5003UL,    0UL,    0UL };
  static ulong const want_r [8] = { 0, 1000UL, 2000UL,    0UL,    0UL,    0UL,    0UL,    0UL };
# define CHECK(f,want) do { for( ulong _k=1UL; _k<8UL; _k++ ) FD_TEST( lamports_of( db, (f), _k )==(want)[_k] ); } while(0)
  CHECK( a2, want_a2 ); CHECK( b3, want_b3 ); CHECK( c, want_c ); CHECK( FD_ACCDB_WAL_FORK_ROOT, want_r );

  /* A block needs a frozen parent and a later slot */
  fd_accdb_wal_fork_t x, y;
  FD_TEST( fd_accdb_wal_fork_open( db, a2, 103UL, &x )==FD_ACCDB_WAL_ERR_ARGS );
  FD_TEST( fd_accdb_wal_fork_open( db, a2, 105UL, &x )==OK );
  FD_TEST( fd_accdb_wal_fork_open( db, x,  106UL, &y )==FD_ACCDB_WAL_ERR_ARGS );
  put( db, x, 1UL, 9999UL ); /* never committed */
  FD_TEST( fd_accdb_wal_fork_query( db, 101UL, NULL, &y )==FD_ACCDB_WAL_ERR_AMBIGUOUS );
  FD_TEST( fd_accdb_wal_fork_query( db, 101UL, hb,   &y )==OK && y==b1 );
  FD_TEST( fd_accdb_wal_commit_root( db, 101UL, NULL )==FD_ACCDB_WAL_ERR_AMBIGUOUS );
  fd_accdb_wal_close( db );

  fd_accdb_wal_recover_info_t info;
  fd_accdb_wal_fork_t tip;

  /* Nothing may be appended before the log was read */
  db = wal_open( 0, 16UL );
  FD_TEST( fd_accdb_wal_fork_open( db, FD_ACCDB_WAL_FORK_ROOT, 200UL, &x )==FD_ACCDB_WAL_ERR_ARGS );
  FD_TEST( fd_accdb_wal_compact( db )==FD_ACCDB_WAL_ERR_ARGS );

  /* Everything above the root comes back */
  FD_TEST( fd_accdb_wal_recover( db, &info )==OK );
  FD_TEST( info.frames_verified==8UL && info.frames_replayed==7UL && !info.frames_skipped && info.root_slot==100UL );
  FD_TEST( fd_accdb_wal_fork_query( db, 103UL, NULL, &a2 )==OK ); CHECK( a2, want_a2 );
  FD_TEST( fd_accdb_wal_fork_query( db, 104UL, NULL, &b3 )==OK ); CHECK( b3, want_b3 );
  CHECK( FD_ACCDB_WAL_FORK_ROOT, want_r );

  /* Continuing from one tip loads only its ancestors */
  FD_TEST( fd_accdb_wal_replay_fork( db, 104UL, NULL, &tip, &info )==OK );
  CHECK( tip, want_b3 );
  FD_TEST( info.frames_replayed==4UL && info.frames_skipped==3UL && info.records_skipped==6UL && info.last_slot==104UL );
  FD_TEST( fd_accdb_wal_fork_query( db, 103UL, NULL, &x )==FD_ACCDB_WAL_ERR_NOT_FOUND );
  FD_TEST( fd_accdb_wal_replay_fork( db, 103UL, NULL, &tip, &info )==OK ); CHECK( tip, want_a2 );
  FD_TEST( fd_accdb_wal_replay_fork( db, 101UL, NULL, &tip, &info )==FD_ACCDB_WAL_ERR_AMBIGUOUS );
  FD_TEST( fd_accdb_wal_replay_fork( db, 101UL, ha,   &tip, &info )==OK && info.frames_skipped==5UL );
  FD_TEST( lamports_of( db, tip, 1UL )==1001UL && lamports_of( db, tip, 4UL )==0UL );
  FD_TEST( fd_accdb_wal_replay_fork( db, 105UL, NULL, &tip, &info )==FD_ACCDB_WAL_ERR_NOT_FOUND );
  FD_TEST( fd_accdb_wal_replay_fork( db, 100UL, NULL, &tip, &info )==OK && tip==FD_ACCDB_WAL_FORK_ROOT );
  CHECK( FD_ACCDB_WAL_FORK_ROOT, want_r );

  /* Root b2: a and c lose, b3 survives */
  FD_TEST( fd_accdb_wal_recover( db, NULL )==OK );
  FD_TEST( fd_accdb_wal_fork_query( db, 103UL, NULL, &a2 )==OK );
  uchar hb2[32]; make_key( hb2, 3UL, 15UL );
  FD_TEST( fd_accdb_wal_commit_root( db, 102UL, hb2 )==OK );
  static ulong const want_r2[8] = { 0, 1005UL, 0UL, 0UL, 4002UL, 0UL, 0UL, 0UL };
  for( int pass=0; pass<3; pass++ ) {
    CHECK( FD_ACCDB_WAL_FORK_ROOT, want_r2 );
    FD_TEST( fd_accdb_wal_fork_query( db, 104UL, NULL, &b3 )==OK ); CHECK( b3, want_b3 );
    FD_TEST( fd_accdb_wal_fork_query( db, 103UL, NULL, &x )==FD_ACCDB_WAL_ERR_NOT_FOUND );
    FD_TEST( fd_accdb_wal_fork_query( db, 102UL, NULL, &x )==FD_ACCDB_WAL_ERR_NOT_FOUND );
    if( pass==0 ) {
      fd_accdb_wal_view_t v; uchar pk[32]; make_key( pk, 1UL, 1UL );
      FD_TEST( fd_accdb_wal_get( db, a2, pk, &v, NULL, 0U )==FD_ACCDB_WAL_ERR_ARGS );
      FD_TEST( fd_accdb_wal_fork_open( db, FD_ACCDB_WAL_FORK_ROOT, 102UL, &x )==FD_ACCDB_WAL_ERR_ARGS );
      fd_accdb_wal_close( db ); db = wal_open( 0, 16UL );
      FD_TEST( fd_accdb_wal_recover( db, &info )==OK );
      /* loaded: 100, 101b, 102b (rooted) and 104b.  skipped: 101a, 102c, 103a */
      FD_TEST( info.root_slot==102UL && info.frames_replayed==4UL && info.frames_skipped==3UL );
      FD_TEST( fd_accdb_wal_replay_fork( db, 103UL, NULL, &tip, &info )==FD_ACCDB_WAL_ERR_NOT_FOUND );
      FD_TEST( fd_accdb_wal_recover( db, &info )==OK );
    } else if( pass==1 ) {
      fd_accdb_wal_stats_t s0, s1;
      fd_accdb_wal_get_stats( db, &s0 );
      FD_TEST( fd_accdb_wal_compact( db )==OK );
      fd_accdb_wal_get_stats( db, &s1 );
      FD_TEST( s1.wal_bytes<s0.wal_bytes );
      block( db, b3, 106UL, 17UL, 1UL, 1007UL, 2UL, 2007UL ); /* the new log can be appended to */
      fd_accdb_wal_close( db ); db = wal_open( 0, 16UL );
      FD_TEST( fd_accdb_wal_recover( db, &info )==OK );
      FD_TEST( info.frames_verified==3UL && !info.frames_skipped && info.root_slot==102UL && info.last_slot==106UL );
    }
  }
# undef CHECK
  fd_accdb_wal_close( db );
}

/* Damaged logs ******************************************************/

/* Writes a log of four blocks in a row, the last of which spans several
   pages.  off[i] is where frame i+1 starts, off[4] the end. */

static uchar *
damage_log( ulong off[ static 5 ] ) {
  fd_accdb_wal_t *     db = wal_open( 1, 16UL );
  fd_accdb_wal_fork_t  f  = FD_ACCDB_WAL_FORK_ROOT;
  off[0] = FD_ACCDB_WAL_PAGE_SZ;
  for( ulong i=0UL; i<4UL; i++ ) {
    ulong sz;
    fd_accdb_wal_fork_t n;
    uchar hash[32]; make_key( hash, 3UL, i );
    FD_TEST( fd_accdb_wal_fork_open( db, f, 100UL+i, &n )==OK );
    for( ulong k=0UL; k<( i==3UL ? 80UL : 6UL ); k++ ) put( db, n, k, 1000UL*(i+1UL)+k );
    FD_TEST( fd_accdb_wal_commit( db, n, hash, NULL, &sz )==OK );
    off[ i+1UL ] = off[ i ]+sz;
    f = n;
  }
  fd_accdb_wal_close( db );
  ulong   sz;
  uchar * log = file_read( &sz );
  FD_TEST( sz==off[4] && off[4]-off[3]>=5UL*FD_ACCDB_WAL_PAGE_SZ );
  return log;
}

/* Recovers the file, which must succeed with the first blocks blocks,
   and checks that the log is usable afterwards. */

static void
expect_prefix( ulong         blocks,
               ulong const * off,
               ulong         file_sz ) {
  fd_accdb_wal_t *            db = wal_open( 0, 16UL );
  fd_accdb_wal_recover_info_t info;
  FD_TEST( fd_accdb_wal_recover( db, &info )==OK );
  FD_TEST( info.frames_verified==blocks );
  FD_TEST( info.torn_tail_truncated==( file_sz!=off[ blocks ] ) && info.truncated_bytes==file_sz-off[ blocks ] );
  struct stat st;
  FD_TEST( !stat( g_path, &st ) && (ulong)st.st_size==off[ blocks ] );
  fd_accdb_wal_fork_t f = FD_ACCDB_WAL_FORK_ROOT;
  if( blocks ) {
    FD_TEST( info.last_slot==99UL+blocks );
    FD_TEST( fd_accdb_wal_fork_query( db, info.last_slot, NULL, &f )==OK );
    for( ulong k=0UL; k<6UL; k++ ) FD_TEST( lamports_of( db, f, k )==1000UL*blocks+k );
    FD_TEST( lamports_of( db, f, 50UL )==( blocks==4UL ? 4050UL : 0UL ) );
  }
  fd_accdb_wal_stats_t stats;
  fd_accdb_wal_get_stats( db, &stats );
  FD_TEST( stats.torn_tails==(ulong)info.torn_tail_truncated );
  block( db, f, 150UL, 50UL, 1UL, 77UL, 2UL, 78UL );
  FD_TEST( fd_accdb_wal_recover( db, &info )==OK && info.frames_verified==blocks+1UL && !info.torn_tail_truncated );
  fd_accdb_wal_close( db );
}

static void
expect_corrupt( void ) {
  ulong   sz0, sz1;
  uchar * before = file_read( &sz0 );
  fd_accdb_wal_t *   db  = NULL;
  fd_accdb_wal_cfg_t cfg = { .wal_path=g_path, .max_accounts=1024UL, .max_forks=16UL, .arena_bytes=1UL<<20, .stage_bytes=64UL<<10 };
  int rc = fd_accdb_wal_open( &cfg, &db );
  if( rc==OK ) {
    rc = fd_accdb_wal_recover( db, NULL );
    fd_accdb_wal_fork_t f;
    FD_TEST( fd_accdb_wal_fork_open( db, FD_ACCDB_WAL_FORK_ROOT, 500UL, &f )==FD_ACCDB_WAL_ERR_ARGS );
    fd_accdb_wal_close( db );
  }
  FD_TEST( rc==FD_ACCDB_WAL_ERR_CORRUPT );
  uchar * after = file_read( &sz1 );
  FD_TEST( sz0==sz1 && !memcmp( before, after, sz0 ) ); /* evidence is preserved */
  free( before );
  free( after );
}

/* test_damage covers the bit flips of positions congruent to shard modulo
   shard_cnt, and everything else in shard 0. */

static void
test_damage( ulong shard,
             ulong shard_cnt ) {
  ulong   off[5];
  uchar * log = damage_log( off );
  ulong   sz  = off[4];
  uchar * bad = malloc( sz+FD_ACCDB_WAL_PAGE_SZ );
  FD_TEST( bad );
  ulong cuts = 0UL, holes = 0UL, flips = 0UL;

  /* The file ends anywhere */
  for( ulong cut=off[0]; !shard && cut<=sz; cut += ( cut%512UL<2UL || cut%512UL>=510UL || cut-off[3]<256UL ) ? 1UL : 37UL ) {
    ulong blocks = 0UL;
    while( blocks<4UL && off[ blocks+1UL ]<=cut ) blocks++;
    file_write( log, cut );
    expect_prefix( blocks, off, cut );
    cuts++;
  }

  /* The file has its full length but some of the last frame's sectors
     were not written */
  ulong last_sec = (off[4]-off[3])/512UL;
  for( ulong i=0UL; !shard && i<600UL; i++ ) {
    memcpy( bad, log, sz );
    if( i<last_sec ) memset( bad+off[3]+512UL*i, 0, 512UL );       /* one missing */
    else if( i<2UL*last_sec ) memset( bad+off[3]+512UL*(i-last_sec), 0, sz-off[3]-512UL*(i-last_sec) ); /* a prefix written */
    else for( ulong s=0UL; s<last_sec; s++ ) if( mix( i, s )&1UL ) memset( bad+off[3]+512UL*s, 0, 512UL );
    int same = !memcmp( bad, log, sz );
    file_write( bad, sz );
    expect_prefix( same ? 4UL : 3UL, off, sz );
    holes += (ulong)!same;
  }
  FD_TEST( shard || holes>500UL );

  /* Garbage after the last frame */
  memcpy( bad, log, sz );
  memset( bad+sz, 0xab, 700UL );
  file_write( bad, sz+700UL );
  expect_prefix( 4UL, off, sz+700UL );

  /* A flipped bit anywhere before the last frame is never taken for a
     crash.  All bits of the superblock and headers, one per byte of the
     rest. */
  for( ulong pos=shard; pos<off[3]; pos+=shard_cnt ) {
    ulong in_page = pos % FD_ACCDB_WAL_PAGE_SZ;
    int   hdr     = pos<off[0] ? in_page<sizeof(fd_accdb_wal_super_t) : in_page<sizeof(fd_accdb_wal_frame_hdr_t);
    if( pos>=sizeof(fd_accdb_wal_super_t) && pos<off[0] ) continue; /* unused rest of the superblock's page */
    for( int bit = hdr ? 0 : (int)( mix( 5UL, pos )&7UL ), end = hdr ? 8 : bit+1; bit<end; bit++ ) {
      memcpy( bad, log, sz );
      bad[ pos ] = (uchar)( bad[ pos ] ^ (1U<<bit) );
      file_write( bad, sz );
      expect_corrupt();
      flips++;
    }
  }

  /* A whole frame missing, duplicated, or swapped */
  memcpy( bad, log, off[1] ); memcpy( bad+off[1], log+off[2], sz-off[2] );
  file_write( bad, sz-(off[2]-off[1]) ); expect_corrupt();
  FD_TEST( off[2]-off[1]==off[3]-off[2] );
  memcpy( bad, log, sz ); memcpy( bad+off[1], log+off[2], off[3]-off[2] ); memcpy( bad+off[2], log+off[1], off[2]-off[1] );
  file_write( bad, sz ); expect_corrupt();

  /* In the last frame a flipped bit looks like a crash */
  for( ulong i=0UL; i<300UL; i++ ) {
    ulong pos = off[3]+mix( 6UL, i )%(sz-off[3]);
    memcpy( bad, log, sz );
    bad[ pos ] = (uchar)( bad[ pos ] ^ 0x10U );
    file_write( bad, sz );
    expect_prefix( 3UL, off, sz );
  }

  REPORT(( "damage: %lu cuts and %lu frames with holes recovered, %lu interior bit flips refused", cuts, holes, flips ));
  free( bad );
  free( log );
}

/* An account whose data looks like a frame must not turn the loss of the
   last frame into corruption. */

static void
test_forged_frame( void ) {
  for( int leaked_id=0; leaked_id<2; leaked_id++ ) {
    fd_accdb_wal_t * db = wal_open( 1, 16UL );
    block( db, FD_ACCDB_WAL_FORK_ROOT, 100UL, 1UL, 1UL, 1UL, 2UL, 2UL );
    ulong   sz;
    uchar * log = file_read( &sz );
    FD_TEST( sz==2UL*FD_ACCDB_WAL_PAGE_SZ );
    fd_accdb_wal_frame_hdr_t good;
    memcpy( &good, log+FD_ACCDB_WAL_PAGE_SZ, sizeof(good) );
    free( log );

    /* The forger copies a real frame of a high number.  With leaked_id it
       is one of this very log, which shows that the check bites. */
    fd_accdb_wal_t * victim = db;
    if( !leaked_id ) {
      strcat( g_path, ".other" );
      db = wal_open( 1, 16UL );
    }
    for( ulong i=0UL; i<4UL; i++ ) {
      fd_accdb_wal_fork_t f;
      FD_TEST( fd_accdb_wal_fork_open( db, FD_ACCDB_WAL_FORK_ROOT, 101UL+i, &f )==OK );
      FD_TEST( fd_accdb_wal_commit( db, f, NULL, NULL, NULL )==OK );
    }
    log = file_read( &sz );
    memcpy( &good, log+sz-FD_ACCDB_WAL_PAGE_SZ, sizeof(good) );
    FD_TEST( good.magic==FD_ACCDB_WAL_MAGIC && good.frame_seq>=4UL );
    free( log );
    if( !leaked_id ) {
      fd_accdb_wal_close( db );
      unlink( g_path );
      g_path[ strlen( g_path )-6UL ] = '\0';
      db = victim;
    } else {
      /* back to one block */
      FD_TEST( !truncate( g_path, (long)(2UL*FD_ACCDB_WAL_PAGE_SZ) ) );
      FD_TEST( fd_accdb_wal_recover( db, NULL )==OK );
    }

    /* The header lands at every alignment that matters, repeatedly */
    static uchar data[ 1<<16 ];
    ulong lead = sizeof(fd_accdb_wal_frame_hdr_t)+sizeof(fd_accdb_wal_entry_hdr_t);
    for( ulong p=FD_ACCDB_WAL_PAGE_SZ-lead; p+sizeof(good)<=sizeof(data); p+=FD_ACCDB_WAL_PAGE_SZ ) memcpy( data+p, &good, sizeof(good) );
    uchar pk[32]; make_key( pk, 1UL, 9UL );
    fd_accdb_wal_fork_t f;
    FD_TEST( fd_accdb_wal_fork_open( db, FD_ACCDB_WAL_FORK_ROOT, 101UL, &f )==OK );
    FD_TEST( fd_accdb_wal_upsert( db, f, pk, pk, 1UL, 0, data, sizeof(data) )==OK );
    FD_TEST( fd_accdb_wal_commit( db, f, NULL, NULL, NULL )==OK );
    fd_accdb_wal_close( db );

    log = file_read( &sz );
    file_write( log, sz-FD_ACCDB_WAL_PAGE_SZ ); /* crash */
    free( log );
    if( leaked_id ) expect_corrupt();
    else {
      db = wal_open( 0, 16UL );
      fd_accdb_wal_recover_info_t info;
      FD_TEST( fd_accdb_wal_recover( db, &info )==OK && info.torn_tail_truncated && info.last_slot==100UL );
      FD_TEST( info.truncated_slot==101UL );
      fd_accdb_wal_close( db );
    }
  }
}

/* A failed append leaves the log as it was. */

static void
test_failed_append( void ) {
  fd_accdb_wal_t *    db = wal_open( 1, 16UL );
  fd_accdb_wal_fork_t a  = block( db, FD_ACCDB_WAL_FORK_ROOT, 100UL, 1UL, 1UL, 11UL, 2UL, 12UL );
  ulong sz0; free( file_read( &sz0 ) );

  fd_accdb_wal_fork_t b;
  FD_TEST( fd_accdb_wal_fork_open( db, a, 101UL, &b )==OK );
  for( ulong k=0UL; k<200UL; k++ ) put( db, b, k, 500UL+k );

  struct rlimit old, lim;
  FD_TEST( !getrlimit( RLIMIT_FSIZE, &old ) );
  lim = old;
  lim.rlim_cur = sz0+10000UL; /* room for part of the frame */
  void (* old_handler)( int ) = signal( SIGXFSZ, SIG_IGN );
  FD_TEST( !setrlimit( RLIMIT_FSIZE, &lim ) );
  int rc = fd_accdb_wal_commit( db, b, NULL, NULL, NULL );
  FD_TEST( !setrlimit( RLIMIT_FSIZE, &old ) );
  signal( SIGXFSZ, old_handler );
  FD_TEST( rc==FD_ACCDB_WAL_ERR_IO );
  ulong sz1; free( file_read( &sz1 ) );
  FD_TEST( sz0==sz1 );

  /* The block is still open and can be committed once there is space */
  put( db, b, 3UL, 999UL );
  FD_TEST( fd_accdb_wal_commit( db, b, NULL, NULL, NULL )==OK );
  fd_accdb_wal_recover_info_t info;
  FD_TEST( fd_accdb_wal_recover( db, &info )==OK && info.frames_verified==2UL && !info.torn_tail_truncated );
  FD_TEST( fd_accdb_wal_fork_query( db, 101UL, NULL, &b )==OK && lamports_of( db, b, 3UL )==999UL && lamports_of( db, b, 199UL )==699UL );
  fd_accdb_wal_close( db );
}

/* SIGKILL at a random time ******************************************/

/* Operation n of an endless script.  Round r is operations 4r to 4r+3:
   commit A_r on the root, commit the competing B_r for the same slot,
   commit C_r on A_r, root C_r.  Every eighth round ends in a compaction.
   Everything about an operation follows from n, so a run can be resumed
   after a crash and its result predicted. */

#define KKEYS   (64UL)
#define KWRITES (40UL)

static ulong kill_slot( ulong n ) { return 100UL+4UL*(n/4UL)+( (n&3UL)>=2UL ); }
static ulong kill_key ( ulong n, ulong i ) { return mix( 1000UL+n, i )%KKEYS; }
static uint  kill_len ( ulong n, ulong i ) { return (uint)( mix( 2000UL+n, i )%20000UL ); }
static ulong kill_lam ( ulong n, ulong i ) { return mix( 3000UL+n, i )%8UL ? 1UL+( n<<8 )+i : 0UL; }

static void
kill_op( fd_accdb_wal_t * db,
         ulong            n ) {
  uchar hash[32];
  if( (n&3UL)==3UL ) {
    make_key( hash, 3UL, n-1UL );
    FD_TEST( fd_accdb_wal_commit_root( db, kill_slot( n ), hash )==OK );
    return;
  }
  fd_accdb_wal_fork_t parent = FD_ACCDB_WAL_FORK_ROOT, f;
  if( (n&3UL)==2UL ) {
    make_key( hash, 3UL, n-2UL );
    FD_TEST( fd_accdb_wal_fork_query( db, kill_slot( n-2UL ), hash, &parent )==OK );
  }
  FD_TEST( fd_accdb_wal_fork_open( db, parent, kill_slot( n ), &f )==OK );
  static uchar data[ 20000 ];
  uchar pk[32], owner[32];
  make_key( owner, 7UL, 7UL );
  for( ulong i=0UL; i<KWRITES; i++ ) {
    make_key( pk, 1UL, kill_key( n, i ) );
    memset( data, (int)( ( n+i )&0xffUL ), sizeof(data) );
    FD_TEST( fd_accdb_wal_upsert( db, f, pk, owner, kill_lam( n, i ), 0, data, kill_len( n, i ) )==OK );
  }
  make_key( hash, 3UL, n );
  FD_TEST( fd_accdb_wal_commit( db, f, hash, NULL, NULL )==OK );
}

/* kill_check verifies the state seen from the block of operation tip
   (or from the root, if root) after n operations. */

static void
kill_check( fd_accdb_wal_t const * db,
            fd_accdb_wal_fork_t    f,
            ulong                  tip ) {
  static uchar buf[ 20000 ];
  for( ulong k=0UL; k<KKEYS; k++ ) {
    /* the last write to k in tip or one of its ancestors */
    ulong wn = ULONG_MAX, wi = 0UL;
    for( ulong n=tip; n!=ULONG_MAX && wn==ULONG_MAX; ) {
      for( ulong i=KWRITES; i--; ) if( kill_key( n, i )==k ) { wn = n; wi = i; break; }
      ulong r = n/4UL;
      n = (n&3UL)==2UL ? n-2UL : ( r ? 4UL*(r-1UL)+2UL : ULONG_MAX );
    }
    uchar pk[32]; make_key( pk, 1UL, k );
    fd_accdb_wal_view_t v;
    int rc = fd_accdb_wal_get( db, f, pk, &v, buf, sizeof(buf) );
    if( wn==ULONG_MAX || !kill_lam( wn, wi ) ) { FD_TEST( rc==FD_ACCDB_WAL_ERR_NOT_FOUND ); continue; }
    FD_TEST( rc==OK && v.lamports==kill_lam( wn, wi ) && v.data_len==kill_len( wn, wi ) && v.slot_ver==kill_slot( wn ) );
    FD_TEST( all_bytes( buf, v.data_len, (uchar)( wn+wi ) ) );
  }
}

/* kill_ops_done returns how many operations the store reflects. */

static ulong
kill_ops_done( fd_accdb_wal_t const *              db,
               fd_accdb_wal_recover_info_t const * info ) {
  ulong r = info->root_slot ? ( info->root_slot-100UL )/4UL+1UL : 0UL;
  ulong n = 4UL*r;
  for( ulong i=0UL; i<3UL; i++ ) {
    uchar hash[32]; make_key( hash, 3UL, n );
    fd_accdb_wal_fork_t f;
    if( fd_accdb_wal_fork_query( db, kill_slot( n ), hash, &f )!=OK ) break;
    kill_check( db, f, n );
    n++;
  }
  if( r ) kill_check( db, FD_ACCDB_WAL_FORK_ROOT, 4UL*(r-1UL)+2UL );
  return n;
}

static void
test_sigkill( ulong iters ) {
  ulong * acked = mmap( NULL, 4096UL, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( acked!=MAP_FAILED );
  fd_accdb_wal_close( wal_open( 1, 16UL ) );
  ulong torn = 0UL, unacked = 0UL;
  *acked = 0UL;
  ulong * ready = acked+64;

  for( ulong it=0UL; it<iters; it++ ) {
    *ready = 0UL;
    pid_t pid = fork();
    FD_TEST( pid>=0 );
    if( !pid ) {
      fd_accdb_wal_t * db = wal_open( 0, 16UL );
      FD_TEST( fd_accdb_wal_recover( db, NULL )==OK );
      __atomic_store_n( ready, 1UL, __ATOMIC_RELEASE );
      for( ulong n=*acked;; n++ ) {
        kill_op( db, n );
        __atomic_store_n( acked, n+1UL, __ATOMIC_RELEASE );
        if( (n&31UL)==31UL ) FD_TEST( fd_accdb_wal_compact( db )==OK );
      }
    }
    while( !__atomic_load_n( ready, __ATOMIC_ACQUIRE ) && !waitpid( pid, NULL, WNOHANG ) ) FD_YIELD();
    struct timespec ts = { .tv_nsec = (long)( mix( 9UL, it )%8000000UL ) };
    nanosleep( &ts, NULL );
    FD_TEST( !kill( pid, SIGKILL ) );
    int status;
    FD_TEST( waitpid( pid, &status, 0 )==pid && WIFSIGNALED( status ) && WTERMSIG( status )==SIGKILL );

    fd_accdb_wal_t *            db = wal_open( 0, 16UL );
    fd_accdb_wal_recover_info_t info;
    FD_TEST( fd_accdb_wal_recover( db, &info )==OK );
    ulong done = kill_ops_done( db, &info );
    /* No acknowledged operation is lost.  The one in flight either
       happened or did not. */
    FD_TEST( done==*acked || done==*acked+1UL );
    torn    += (ulong)info.torn_tail_truncated;
    unacked += done-*acked;
    *acked = done;
    fd_accdb_wal_close( db );
  }
  REPORT(( "sigkill: %lu crashes, %lu operations, %lu torn tails dropped, %lu frames landed unacknowledged",
                  iters, *acked, torn, unacked ));
  FD_TEST( *acked>iters ); /* it is appends that were interrupted, not startup */
  munmap( acked, 4096UL );
}

/* Concurrent lookups ************************************************/

static fd_accdb_wal_t *    rd_db;
static fd_accdb_wal_fork_t rd_fork;
static int                 rd_stop;

static void *
reader_main( void * arg ) {
  ulong  salt = (ulong)arg;
  uchar  buf[ 4096 ];
  ulong  hits = 0UL;
  for( ulong i=0UL; !__atomic_load_n( &rd_stop, __ATOMIC_RELAXED ); i++ ) {
    fd_accdb_wal_fork_t f = __atomic_load_n( &rd_fork, __ATOMIC_ACQUIRE );
    ulong k = mix( salt, i )%32UL;
    uchar pk[32]; make_key( pk, 1UL, k );
    fd_accdb_wal_view_t v;
    int rc = fd_accdb_wal_get( rd_db, f, pk, &v, buf, sizeof(buf) );
    if( rc==FD_ACCDB_WAL_ERR_ARGS ) continue; /* rooted in the meantime */
    FD_TEST( rc==OK ); /* no account is ever deleted */
    /* lamports, slot, length and contents must be from one write */
    FD_TEST( v.lamports%32UL==k && v.data_len==(uint)( mix( v.lamports, 0UL )%sizeof(buf) ) && v.slot_ver==v.lamports>>32 );
    for( uint j=0U; j<v.data_len; j++ ) FD_TEST( buf[ j ]==(uchar)( v.lamports>>5 ) );
    hits++;
  }
  return (void *)hits;
}

static void
test_concurrent_get( void ) {
  fd_accdb_wal_t *    db = wal_open( 1, 16UL );
  fd_accdb_wal_fork_t parent = FD_ACCDB_WAL_FORK_ROOT;
  pthread_t th[4];
  static uchar data[ 4096 ];
  uchar owner[32]; make_key( owner, 7UL, 7UL );
  ulong ctr = 1UL;
  long  t_end = fd_log_wallclock()+(long)2e9;
  ulong slot = 1UL;
  for( ; slot<200UL || fd_log_wallclock()<t_end; slot++ ) {
    fd_accdb_wal_fork_t f;
    FD_TEST( fd_accdb_wal_fork_open( db, parent, slot, &f )==OK );
    for( ulong i=0UL; i<64UL; i++ ) {
      ulong k   = slot==1UL ? i%32UL : mix( slot, i )%32UL;
      ulong lam = (slot<<32) | (( ctr++ & 0x3ffffffUL )<<5) | k;
      uchar pk[32]; make_key( pk, 1UL, k );
      uint  len = (uint)( mix( lam, 0UL )%sizeof(data) );
      memset( data, (int)(uchar)( lam>>5 ), len );
      FD_TEST( fd_accdb_wal_upsert( db, f, pk, owner, lam, 0, data, len )==OK );
    }
    FD_TEST( fd_accdb_wal_commit( db, f, NULL, NULL, NULL )==OK );
    if( slot==1UL ) {
      rd_db = db; rd_fork = f; rd_stop = 0;
      for( ulong t=0UL; t<4UL; t++ ) FD_TEST( !pthread_create( &th[ t ], NULL, reader_main, (void *)(t+1UL) ) );
    }
    __atomic_store_n( &rd_fork, f, __ATOMIC_RELEASE );
    if( slot>6UL ) FD_TEST( fd_accdb_wal_commit_root( db, slot-5UL, NULL )==OK );
    if( slot%64UL==0UL ) FD_TEST( fd_accdb_wal_compact( db )==OK );
    parent = f;
  }
  rd_stop = 1;
  ulong hits = 0UL;
  for( ulong t=0UL; t<4UL; t++ ) { void * h; FD_TEST( !pthread_join( th[ t ], &h ) ); hits += (ulong)h; }
  fd_accdb_wal_stats_t st;
  fd_accdb_wal_get_stats( db, &st );
  REPORT(( "concurrent: %lu lookups by 4 threads during %lu blocks; %lu KiB of account data held", hits, slot-1UL, st.arena_used_bytes>>10 ));
  FD_TEST( hits>1000UL );
  FD_TEST( st.versions_used<=32UL*7UL && st.arena_used_bytes<=32UL*7UL*5120UL ); /* superseded versions were reclaimed */
  fd_accdb_wal_close( db );
}

/* Throughput ********************************************************/

static void
bench( void ) {
  ulong const accts = 16384UL, updates = 32768UL;
  fd_accdb_wal_cfg_t cfg = { .wal_path=g_path, .max_accounts=65536UL, .arena_bytes=64UL<<20, .sync_on_commit=1, .truncate_new=1 };
  fd_accdb_wal_t * db = NULL;
  FD_TEST( fd_accdb_wal_open( &cfg, &db )==OK );
  uchar owner[32], data[165] = {0};
  make_key( owner, 7UL, 7UL );
  fd_accdb_wal_fork_t f, g;
  FD_TEST( fd_accdb_wal_fork_open( db, FD_ACCDB_WAL_FORK_ROOT, 1UL, &f )==OK );
  for( ulong i=0UL; i<accts; i++ ) put( db, f, i, 1UL+i );
  FD_TEST( fd_accdb_wal_commit( db, f, NULL, NULL, NULL )==OK );
  FD_TEST( fd_accdb_wal_commit_root( db, 1UL, NULL )==OK );

  FD_TEST( fd_accdb_wal_fork_open( db, FD_ACCDB_WAL_FORK_ROOT, 2UL, &g )==OK );
  long t0 = fd_log_wallclock();
  for( ulong i=0UL; i<updates; i++ ) {
    uchar pk[32]; make_key( pk, 1UL, mix( 4UL, i )%accts );
    FD_TEST( fd_accdb_wal_upsert( db, g, pk, owner, 1UL+i, 0, data, sizeof(data) )==OK );
  }
  long t1 = fd_log_wallclock();
  ulong sz;
  FD_TEST( fd_accdb_wal_commit( db, g, NULL, NULL, &sz )==OK );
  long t2 = fd_log_wallclock();
  FD_TEST( fd_accdb_wal_commit_root( db, 2UL, NULL )==OK );
  long t3 = fd_log_wallclock();
  FD_TEST( fd_accdb_wal_recover( db, NULL )==OK );
  long t4 = fd_log_wallclock();
  REPORT(( "bench: %lu updates %.2f ms, commit+sync of a %.2f MiB frame %.2f ms, root+sync %.2f ms, recover %.2f ms",
                  updates, (double)(t1-t0)*1e-6, (double)sz/1048576.0, (double)(t2-t1)*1e-6, (double)(t3-t2)*1e-6, (double)(t4-t3)*1e-6 ));
  fd_accdb_wal_close( db );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  char const * dir       = fd_env_strip_cmdline_cstr ( &argc, &argv, "--dir",       NULL, "/tmp" );
  char const * only      = fd_env_strip_cmdline_cstr ( &argc, &argv, "--only",      NULL, NULL   ); /* one of the names below */
  ulong        kills     = fd_env_strip_cmdline_ulong( &argc, &argv, "--kill-iter", NULL, 50UL   );
  ulong        shard     = fd_env_strip_cmdline_ulong( &argc, &argv, "--shard",     NULL, 0UL    ); /* of "damage" and "model" */
  ulong        shard_cnt = fd_env_strip_cmdline_ulong( &argc, &argv, "--shard-cnt", NULL, 16UL   ); /* 1 for all of it */
  FD_TEST( shard<shard_cnt );

  char tmp[256];
  snprintf( tmp, sizeof(tmp), "%s/test_accdb_wal.%d", dir, (int)getpid() );
  FD_TEST( !mkdir( tmp, 0700 ) );
  snprintf( g_path, sizeof(g_path), "%s/wal", tmp );

  /* Damaged logs are reported once each, and there are many here */
  fd_log_level_logfile_set( 4 );

  ulong ran = 0UL;
# define RUN(name,call) do {                                            \
    if( !only || !strcmp( only, name ) ) {                              \
      long _t0 = fd_log_wallclock();                                    \
      int  _lv = fd_log_level_stderr();                                 \
      fd_log_level_stderr_set( 4 );                                     \
      call;                                                             \
      fd_log_level_stderr_set( _lv );                                   \
      REPORT(( "%s ok (%.1f s)", name, (double)( fd_log_wallclock()-_t0 )*1e-9 )); \
      ran++;                                                            \
    }                                                                   \
  } while(0)
  RUN( "forks",      test_three_forks()              );
  RUN( "model",      for( ulong seed=shard; seed<20UL; seed+=shard_cnt ) test_model( seed, 4000UL ) );
  RUN( "concurrent", test_concurrent_get()           );
  RUN( "forged",     test_forged_frame()             );
  RUN( "append",     test_failed_append()            );
  RUN( "damage",     test_damage( shard, shard_cnt ) );
  RUN( "sigkill",    test_sigkill( kills )           );
  RUN( "bench",      bench()                         );
# undef RUN
  FD_TEST( ran );

  unlink( g_path );
  strcat( g_path, ".tmp" );
  unlink( g_path );
  FD_TEST( !rmdir( tmp ) );

  REPORT(( "pass" ));
  fd_halt();
  return 0;
}
