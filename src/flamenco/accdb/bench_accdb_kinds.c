/* SPDX-License-Identifier: AGPL-3.0-or-later */
#define _GNU_SOURCE

/* bench_accdb_kinds: what one more account costs a transaction, by what
   the transaction does with it.

   A transaction is fd_accdb_find, fd_accdb_peek at every account,
   fd_accdb_acquire_ab and fd_accdb_release_ab, as the executor calls
   them.  It is timed with SMALL and with LARGE accounts of one kind.
   The slope is the cost of an account, the rest that of a transaction.
   Near: the same accounts every time, so everything is in the core's
   own cache.  Far: accounts drawn from all, so every look at one is a
   cache miss.  One thread: lines that another core has written are not
   in here. */

#include "fd_accdb.h"
#include "fd_accdb_cache.h"
#include "../../util/fd_util.h"
#include "../../tango/tempo/fd_tempo.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>

#define SMALL   (8UL)
#define LARGE   (40UL)
#define ACC_MAX (400000UL)
#define ACC_MIN (60000UL)  /* 34 MiB of lines alone: more than the last level cache of a core complex */
#define ROUNDS  (11UL)

enum { KIND_READ, KIND_UNTOUCHED, KIND_WRITTEN, KIND_CNT };
static char const * const kind_name[ KIND_CNT ] = { "read-only", "write-locked, untouched", "written" };

static ulong acc_cnt; /* half of what the size class holds, so that all stay in the cache */
static uchar (* keys)[ 32 ];
static uchar owner [ 32 ] = { 0xEE };
static uchar loader[ 32 ] = { 0x11 };

static int cmp( void const * a, void const * b ) { double x = *(double const *)a, y = *(double const *)b; return ( x>y )-( x<y ); }

/* run times txns transactions of cnt accounts, returns ns for one:
   part 0 find and peek, 1 acquire, 2 release */
static void
run( fd_accdb_t * accdb, fd_accdb_fork_id_t f, fd_rng_t * rng, int kind, int far, ulong cnt, ulong txns, double tick_per_ns, double part[ 3 ] ) {
  static fd_acc_t  acc[ LARGE ];
  fd_acc_t         none[ 1 ];
  fd_accdb_found_t found[ LARGE ];
  uchar const *    pk[ LARGE ];
  int              wr[ LARGE ];
  uchar            got[ 36 ];
  long             t[ 3 ] = {0};
  for( ulong i=0UL; i<cnt; i++ ) wr[ i ] = kind!=KIND_READ;
  for( ulong r=0UL; r<txns; r++ ) {
    /* distinct: one of each of LARGE parts */
    for( ulong i=0UL; i<cnt; i++ ) pk[ i ] = keys[ i*( acc_cnt/LARGE ) + ( far ? fd_rng_ulong_roll( rng, acc_cnt/LARGE ) : 0UL ) ];
    long t0 = fd_tickcount();
    fd_accdb_find( accdb, f, cnt, pk, found );
    for( ulong i=0UL; i<cnt; i++ ) FD_TEST( !fd_accdb_peek( accdb, &found[ i ], loader, 36UL, got ) );
    long t1 = fd_tickcount();
    fd_accdb_acquire_ab( accdb, f, cnt, pk, wr, found, acc, 0UL, NULL, NULL, none );
    long t2 = fd_tickcount();
    for( ulong i=0UL; i<cnt; i++ ) {
      if( kind!=KIND_WRITTEN ) { FD_COMPILER_FORGET( acc[ i ].data ); continue; }
      fd_accdb_acc_own( &acc[ i ] );
      acc[ i ].data[ 64 ]++;
      acc[ i ].commit = 1;
    }
    long t3 = fd_tickcount();
    fd_accdb_release_ab( accdb, cnt, acc, 0UL, none );
    long t4 = fd_tickcount();
    t[ 0 ] += t1-t0; t[ 1 ] += t2-t1; t[ 2 ] += t4-t3;
  }
  for( ulong p=0UL; p<3UL; p++ ) part[ p ] = (double)t[ p ]/( tick_per_ns*(double)txns );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  double tick_per_ns = fd_tempo_tick_per_ns( NULL );

  int   fd = memfd_create( "bench_accdb_kinds", 0 );
  FD_TEST( fd>=0 );
  ulong cache_fp = 8UL<<30, max_acc = 2UL*ACC_MAX, live = 16UL, writes = 2UL*ACC_MAX, parts = 64UL, joins = 1UL;
  ulong fp    = fd_accdb_shmem_footprint( max_acc, live, writes, parts, cache_fp, LARGE, joins, 0UL );
  FD_TEST( fp );
  void * mem  = mmap( NULL, fp+(2UL<<20), PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0 );
  FD_TEST( mem!=MAP_FAILED );
  mem = (void *)fd_ulong_align_up( (ulong)mem, 2UL<<20 );
  madvise( mem, fp, MADV_HUGEPAGE );
  fd_accdb_shmem_t * shmem = fd_accdb_shmem_join( fd_accdb_shmem_new( mem, max_acc, live, writes, parts, 1UL<<30, cache_fp, LARGE, 0, 42UL, joins, 0UL ) );
  FD_TEST( shmem );
  void * local = aligned_alloc( fd_accdb_align(), fd_ulong_align_up( fd_accdb_footprint( live, 0 ), fd_accdb_align() ) );
  fd_accdb_t * accdb = fd_accdb_join( fd_accdb_new( local, shmem, fd, 0UL, NULL, NULL, 0UL, 0 ) );
  FD_TEST( accdb );

  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 7U, 0UL ) );
  ulong used[ FD_ACCDB_CACHE_CLASS_CNT ], room[ FD_ACCDB_CACHE_CLASS_CNT ], res[ FD_ACCDB_CACHE_CLASS_CNT ];
  fd_accdb_cache_class_occupancy( accdb, used, room, res );
  acc_cnt = fd_ulong_min( ACC_MAX, room[ fd_accdb_cache_class( 165UL ) ]/2UL );
  if( FD_UNLIKELY( acc_cnt<ACC_MIN ) ) FD_LOG_ERR(( "only %lu lines of the class", room[ fd_accdb_cache_class( 165UL ) ] ));
  keys = malloc( acc_cnt*32UL );
  FD_TEST( keys );
  fd_accdb_fork_id_t f = fd_accdb_attach_child( accdb, (fd_accdb_fork_id_t){ .val = USHORT_MAX } );
  for( ulong i=0UL; i<acc_cnt; i++ ) {
    for( ulong k=0UL; k<4UL; k++ ) FD_STORE( ulong, keys[ i ]+8UL*k, fd_rng_ulong( rng ) );
    fd_acc_t a = fd_accdb_write_one( accdb, f, keys[ i ] );
    a.lamports = 2039280UL; a.data_len = 165UL; a.commit = 1;
    memset( a.data, (int)( i&255UL ), 165UL );
    memcpy( a.owner, owner, 32UL );
    fd_accdb_unwrite_one( accdb, &a );
  }

  ulong reads0 = fd_accdb_metrics( accdb )->read_ops;
  FD_LOG_NOTICE(( "ns, accounts of 165 bytes that are in the cache, written ones over a version of the same block; median of %lu rounds; far: %lu accounts", ROUNDS, acc_cnt ));
  FD_LOG_NOTICE(( "%-4s %-24s | an account: %8s %8s %8s %8s | a transaction besides: %8s", "", "", "find", "acquire", "release", "sum", "sum" ));
  for( int far=0; far<2; far++ ) for( int kind=0; kind<KIND_CNT; kind++ ) {
    double slope[ 4 ][ ROUNDS ], rest[ ROUNDS ];
    ulong  txns = 4000UL;
    for( ulong r=0UL; r<ROUNDS; r++ ) {
      double s[ 3 ], l[ 3 ], sum = 0., all = 0.;
      run( accdb, f, rng, kind, far, SMALL, txns, tick_per_ns, s );
      run( accdb, f, rng, kind, far, LARGE, txns, tick_per_ns, l );
      for( ulong p=0UL; p<3UL; p++ ) { slope[ p ][ r ] = ( l[ p ]-s[ p ] )/(double)( LARGE-SMALL ); sum += slope[ p ][ r ]; all += s[ p ]; }
      slope[ 3 ][ r ] = sum; rest[ r ] = all-sum*(double)SMALL;
    }
    for( ulong p=0UL; p<4UL; p++ ) qsort( slope[ p ], ROUNDS, sizeof(double), cmp );
    qsort( rest, ROUNDS, sizeof(double), cmp );
    FD_LOG_NOTICE(( "%-4s %-24s |             %8.1f %8.1f %8.1f %8.1f |                        %8.1f", far ? "far" : "near", kind_name[ kind ],
                    slope[ 0 ][ ROUNDS/2 ], slope[ 1 ][ ROUNDS/2 ], slope[ 2 ][ ROUNDS/2 ], slope[ 3 ][ ROUNDS/2 ], rest[ ROUNDS/2 ] ));
  }
  FD_TEST( fd_accdb_metrics( accdb )->read_ops==reads0 );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
