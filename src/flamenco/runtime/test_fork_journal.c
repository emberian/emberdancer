#define _GNU_SOURCE
#include "fd_fork_journal.h"

#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

/* Recorders are separate processes that map the region at different
   addresses. */

#define PROC_MAX (8UL)

typedef struct {
  ulong ready;
  ulong go;
  ulong rc_cnt[ PROC_MAX ][ 4 ]; /* by return code, FULL last */
  long  ns    [ PROC_MAX ];
} shared_t;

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

static fd_fork_journal_key_t
bank_key( ulong idx,
          ulong slot ) {
  return (fd_fork_journal_key_t){ .site={ 0UL, idx }, .seq=1000UL+idx, .slot=slot };
}

static ulong
key_len( ulong k ) {
  return k%5UL ? mix( 77UL, k )%300UL : 0UL;
}

static int
region_fd( ulong journal_cnt,
           ulong entry_max,
           ulong arena_sz ) {
  int   fd = memfd_create( "fork_journal", 0U );
  ulong sz = fd_fork_journal_footprint( journal_cnt, entry_max, arena_sz );
  FD_TEST( fd>=0 && sz && !ftruncate( fd, (long)sz ) );
  void * mem = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0 );
  FD_TEST( mem!=MAP_FAILED && fd_fork_journal_new( mem, journal_cnt, entry_max, arena_sz ) );
  FD_TEST( !munmap( mem, sz ) );
  return fd;
}

static fd_fork_journal_region_t *
region_map( int   fd,
            ulong sz ) {
  void * mem = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0 );
  FD_TEST( mem!=MAP_FAILED );
  fd_fork_journal_region_t * region = fd_fork_journal_join( mem );
  FD_TEST( region );
  return region;
}

/* record k as written first by whoever gets there.  The owner names the
   recorder and block so that torn or mixed up entries are detected. */

static int
record( fd_fork_journal_region_t * region,
        fd_fork_journal_t *        j,
        ulong                      block,
        ulong                      proc,
        ulong                      k ) {
  uchar pk[32], owner[32], data[300];
  ulong len = key_len( k );
  make_key( pk, 1UL, k );
  make_key( owner, 100UL*block+proc, k );
  memset( data, (int)( ( block*31UL+proc*7UL+k )&0xffUL ), len );
  return fd_fork_journal_record( region, j, pk, owner, k%7UL ? 1UL+k : 0UL, (int)( k&1UL ), data, len );
}

/* Every process records the same keys in both blocks, in an order of its
   own, so nearly every insert is contended. */

static void
test_race( ulong procs,
           ulong keys,
           ulong arena_sz ) {
  ulong sz = fd_fork_journal_footprint( 4UL, keys*2UL, arena_sz ); /* races can waste entries */
  int   fd = region_fd( 4UL, keys*2UL, arena_sz );
  fd_fork_journal_region_t * region = region_map( fd, sz );
  shared_t * sh = mmap( NULL, sizeof(shared_t), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( sh!=MAP_FAILED );

  for( ulong round=0UL; round<4UL; round++ ) { /* journals are reused */
    memset( sh, 0, sizeof(shared_t) );
    fd_fork_journal_key_t key[2] = { bank_key( 3UL, 100UL ), bank_key( 4UL, 100UL ) }; /* two blocks, one slot */
    key[0].seq += round; key[1].seq += round;
    for( ulong b=0UL; b<2UL; b++ ) {
      fd_fork_journal_t * j = fd_fork_journal_open( region, key+b );
      FD_TEST( j && !fd_fork_journal_query( region, key+b ) );
      fd_fork_journal_activate( region, j );
      FD_TEST( fd_fork_journal_query( region, key+b )==j );
    }

    pid_t pid[ PROC_MAX ];
    for( ulong p=0UL; p<procs; p++ ) {
      pid[ p ] = fork();
      FD_TEST( pid[ p ]>=0 );
      if( pid[ p ] ) continue;
      fd_fork_journal_region_t * r = region_map( fd, sz ); /* elsewhere: the parent's mapping is still there */
      FD_TEST( r!=region );
      __atomic_fetch_add( &sh->ready, 1UL, __ATOMIC_RELEASE );
      while( !__atomic_load_n( &sh->go, __ATOMIC_ACQUIRE ) ) FD_SPIN_PAUSE();
      long t0 = fd_log_wallclock();
      for( ulong i=0UL; i<2UL*keys; i++ ) {
        ulong k = ( i*( 2UL*( p%3UL )+1UL )+p/3UL )%keys; /* several orders, some of them shared */
        for( ulong b=0UL; b<2UL; b++ ) {
          fd_fork_journal_t * j = fd_fork_journal_query( r, key+b );
          FD_TEST( j );
          int rc = record( r, j, b, p, k );
          sh->rc_cnt[ p ][ rc<0 ? 3 : rc ]++;
        }
      }
      sh->ns[ p ] = fd_log_wallclock()-t0;
      _exit( 0 );
    }
    while( __atomic_load_n( &sh->ready, __ATOMIC_ACQUIRE )<procs ) FD_SPIN_PAUSE();
    __atomic_store_n( &sh->go, 1UL, __ATOMIC_RELEASE );
    long ns = 0L;
    ulong rc_cnt[4] = {0};
    for( ulong p=0UL; p<procs; p++ ) {
      int status;
      FD_TEST( waitpid( pid[ p ], &status, 0 )==pid[ p ] && WIFEXITED( status ) && !WEXITSTATUS( status ) );
      ns += sh->ns[ p ];
      for( ulong i=0UL; i<4UL; i++ ) rc_cnt[ i ] += sh->rc_cnt[ p ][ i ];
    }

    ulong dropped = 0UL, no_data = 0UL;
    for( ulong b=0UL; b<2UL; b++ ) {
      ulong cnt;
      fd_fork_journal_t * j = fd_fork_journal_claim( region, key+b, &cnt );
      FD_TEST( j && !fd_fork_journal_query( region, key+b ) && !fd_fork_journal_claim( region, key+b, &cnt ) );
      FD_TEST( fd_fork_journal_touch_cnt( j )==2UL*keys*procs );
      fd_fork_journal_entry_t const * entry = fd_fork_journal_entries( region, j );
      uchar const *                   arena = fd_fork_journal_arena( region, j );
      uchar * seen = calloc( keys, 1UL );
      ulong uniq = 0UL;
      for( ulong i=0UL; i<cnt; i++ ) {
        if( entry[ i ].dropped ) { dropped++; continue; }
        /* identify the key */
        static uchar ( * pks )[32];
        static ulong pks_cnt;
        if( pks_cnt!=keys ) {
          free( pks );
          pks = malloc( 32UL*keys );
          FD_TEST( pks );
          pks_cnt = keys;
          for( ulong k=0UL; k<keys; k++ ) make_key( pks[ k ], 1UL, k );
        }
        ulong k = 0UL;
        while( k<keys && memcmp( pks[ k ], entry[ i ].pubkey, 32UL ) ) k++;
        FD_TEST( k<keys && !seen[ k ] );
        seen[ k ] = 1;
        uniq++;
        if( entry[ i ].no_data ) { no_data++; FD_TEST( !entry[ i ].lamports ); continue; }
        FD_TEST( entry[ i ].lamports==( k%7UL ? 1UL+k : 0UL ) );
        if( !entry[ i ].lamports ) continue;
        FD_TEST( entry[ i ].data_len==key_len( k ) && entry[ i ].executable==( k&1UL ) );
        /* one recorder of this block provided all of it */
        ulong p = 0UL;
        for( ; p<procs; p++ ) {
          uchar owner[32];
          make_key( owner, 100UL*b+p, k );
          if( !memcmp( owner, entry[ i ].owner, 32UL ) ) break;
        }
        FD_TEST( p<procs );
        for( ulong x=0UL; x<entry[ i ].data_len; x++ ) FD_TEST( arena[ entry[ i ].data_off+x ]==(uchar)( b*31UL+p*7UL+k ) );
      }
      FD_TEST( uniq==keys );
      free( seen );
      FD_TEST( !j->incomplete );
      fd_fork_journal_release( region, j );
    }
    FD_TEST( rc_cnt[1]+rc_cnt[2]==2UL*keys && rc_cnt[2]==no_data && !rc_cnt[3] );
    FD_TEST( !!no_data==( arena_sz<(1UL<<20) ) );
    if( round==3UL ) FD_LOG_NOTICE(( "%lu processes, %lu accounts: %lu lost races, %lu without data, %.0f ns per record call",
                                     procs, keys, dropped, no_data, (double)ns/(double)( 4UL*keys*procs ) ));
  }
  munmap( sh, sizeof(shared_t) );
  munmap( region, sz );
  close( fd );
}

static void
test_lifecycle( void ) {
  fd_fork_journal_region_t * region = fd_fork_journal_new_anon( 3UL, 8UL, 4096UL );
  FD_TEST( region );
  uchar pk[32], owner[32], data[64];
  memset( owner, 1, 32UL );
  memset( data,  2, 64UL );

  /* All journals busy */
  fd_fork_journal_t * j[3];
  for( ulong i=0UL; i<3UL; i++ ) {
    fd_fork_journal_key_t key = bank_key( i, 5UL );
    j[ i ] = fd_fork_journal_open( region, &key );
    FD_TEST( j[ i ] );
    fd_fork_journal_activate( region, j[ i ] );
  }
  fd_fork_journal_key_t key = bank_key( 9UL, 5UL );
  FD_TEST( !fd_fork_journal_open( region, &key ) );

  /* A new block at the site of an abandoned one takes its journal, and
     starts out empty */
  make_key( pk, 1UL, 1UL );
  FD_TEST( fd_fork_journal_record( region, j[1], pk, owner, 1UL, 0, data, 64UL )==FD_FORK_JOURNAL_NEW  );
  FD_TEST( fd_fork_journal_record( region, j[1], pk, owner, 2UL, 0, data, 64UL )==FD_FORK_JOURNAL_SEEN );
  fd_fork_journal_key_t old = bank_key( 1UL, 5UL );
  key = old; key.seq += 50UL; key.slot = 6UL;
  fd_fork_journal_t * n = fd_fork_journal_open( region, &key );
  FD_TEST( n==j[1] );
  fd_fork_journal_activate( region, n );
  FD_TEST( !fd_fork_journal_query( region, &old ) && fd_fork_journal_query( region, &key )==n );
  FD_TEST( fd_fork_journal_record( region, n, pk, owner, 3UL, 0, data, 64UL )==FD_FORK_JOURNAL_NEW );

  /* Full */
  for( ulong i=2UL; i<9UL; i++ ) {
    make_key( pk, 1UL, i );
    FD_TEST( fd_fork_journal_record( region, n, pk, owner, 3UL, 0, data, 64UL )==FD_FORK_JOURNAL_NEW );
  }
  FD_TEST( !n->incomplete );
  make_key( pk, 1UL, 99UL );
  FD_TEST( fd_fork_journal_record( region, n, pk, owner, 3UL, 0, data, 64UL )==FD_FORK_JOURNAL_FULL && n->incomplete );
  make_key( pk, 1UL, 8UL );
  FD_TEST( fd_fork_journal_record( region, n, pk, owner, 3UL, 0, data, 64UL )==FD_FORK_JOURNAL_SEEN );
  ulong cnt;
  FD_TEST( fd_fork_journal_claim( region, &key, &cnt )==n && cnt==8UL );
  fd_fork_journal_release( region, n );

  /* Generation wrap: entries from the previous life must not reappear */
  n->gen = UINT_MAX;
  key.seq++;
  n = fd_fork_journal_open( region, &key );
  FD_TEST( n==j[1] && n->gen==1U );
  fd_fork_journal_activate( region, n );
  FD_TEST( fd_fork_journal_record( region, n, pk, owner, 3UL, 0, data, 64UL )==FD_FORK_JOURNAL_NEW );

  /* A recorder that dies half way must not go unnoticed */
  n->entry_cnt++;
  pid_t pid = fork();
  FD_TEST( pid>=0 );
  if( !pid ) {
    fd_log_level_stderr_set( 6 );
    fd_log_level_core_set( 6 );
    fd_fork_journal_claim( region, &key, &cnt );
    _exit( 0 );
  }
  int status;
  FD_TEST( waitpid( pid, &status, 0 )==pid && !( WIFEXITED( status ) && !WEXITSTATUS( status ) ) );
  fd_fork_journal_delete_anon( region );

  FD_TEST( !fd_fork_journal_footprint( 0UL, 1UL, 1UL ) && !fd_fork_journal_footprint( FD_FORK_JOURNAL_MAX+1UL, 1UL, 1UL ) );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_lifecycle();
  test_race( 1UL, 3000UL, 4UL<<20 );
  test_race( 4UL, 3000UL, 4UL<<20 );
  test_race( 8UL, 3000UL, 4UL<<20 );
  test_race( 4UL, 3000UL, 64UL<<10 ); /* the arena runs out */
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
