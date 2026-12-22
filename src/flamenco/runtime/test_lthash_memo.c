#define _GNU_SOURCE
#include "fd_lthash_memo.h"
#include "fd_hashes.h"
#include "../accdb/fd_accdb_private.h"

#include <pthread.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

/* Whatever the table answers has to be the hash of the account as it is.
   The reference is always computed from the account's bytes. */

#define THREAD_CNT (4UL)
#define BIG_SZ     (516UL*1024UL+13UL)

static fd_accdb_shmem_t * shmem;
static int                accdb_fd;

static fd_accdb_t *
join( void ) {
  void *       mem   = aligned_alloc( fd_accdb_align(), fd_ulong_align_up( fd_accdb_footprint( 64UL, 1 ), fd_accdb_align() ) );
  fd_accdb_t * accdb = fd_accdb_join( fd_accdb_new( mem, shmem, accdb_fd, 0UL, NULL, NULL, 0UL, 1 ) );
  FD_TEST( accdb );
  fd_accdb_set_preevict_interval( accdb, 0L );
  return accdb;
}

static fd_accdb_t *
setup( ulong line_cnt ) {
  /* line_cnt lines of each class more than the least possible */
  ulong cache_fp = 0UL;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    cache_fp += ( fd_accdb_cache_class_min_reserved( THREAD_CNT+1UL, c )+( c<FD_ACCDB_CACHE_CLASS_CNT-1UL ? line_cnt : 0UL ) )*fd_accdb_cache_slot_sz[ c ];
  }
  FD_TEST( (accdb_fd=memfd_create( "lthash_memo", 0 ))>=0 );
  ulong fp = fd_accdb_shmem_footprint( 4096UL, 64UL, 8192UL, 1024UL, cache_fp, 4UL, THREAD_CNT+1UL, 0UL );
  FD_TEST( fp );
  void * mem = aligned_alloc( fd_accdb_shmem_align(), fd_ulong_align_up( fp, fd_accdb_shmem_align() ) );
  shmem = fd_accdb_shmem_join( fd_accdb_shmem_new( mem, 4096UL, 64UL, 8192UL, 1024UL, 1UL<<30, cache_fp, 4UL, 0, 42UL, THREAD_CNT+1UL, 0UL ) );
  FD_TEST( shmem );
  return join();
}

static fd_lthash_memo_t *
memo_new( ulong ent_cnt ) {
  void * mem = aligned_alloc( fd_lthash_memo_align(), fd_lthash_memo_footprint( ent_cnt ) );
  fd_lthash_memo_t * memo = fd_lthash_memo_join( fd_lthash_memo_new( mem, ent_cnt ) );
  FD_TEST( memo );
  return memo;
}

/* Hashes pubkey on the fork the way a tile does and checks the answer.
   Returns 1 if the table had it. */
static int
check( fd_lthash_memo_t * memo,
       fd_accdb_t *       accdb,
       fd_accdb_fork_id_t fork,
       uchar const *      pubkey ) {
  fd_acc_t acc = fd_accdb_read_one( accdb, fork, pubkey );
  int hit = 0;
  if( acc.lamports ) {
    fd_lthash_value_t ref[1], got[1];
    fd_hashes_account_lthash_simple( acc.pubkey, acc.owner, acc.lamports, acc.executable, acc.data, acc.data_len, ref );
    hit = fd_lthash_memo_query( memo, accdb, &acc, got );
    if( hit ) FD_TEST( fd_lthash_eq( ref, got ) );
    else      fd_lthash_memo_insert( memo, accdb, &acc, ref );
  } else {
    fd_lthash_value_t got[1];
    FD_TEST( !fd_lthash_memo_query( memo, accdb, &acc, got ) );
  }
  fd_accdb_unread_one( accdb, &acc );
  return hit;
}

/* The ways to change an account */
#define CHANGE_NONE       (0) /* committed as it was */
#define CHANGE_LAST_BYTE  (1)
#define CHANGE_FIRST_BYTE (2)
#define CHANGE_LAMPORTS   (3)
#define CHANGE_OWNER      (4)
#define CHANGE_EXECUTABLE (5)
#define CHANGE_SIZE       (6)
#define CHANGE_CLOSE      (7)
#define CHANGE_CNT        (8)

static void
change( fd_accdb_t *       accdb,
        fd_accdb_fork_id_t fork,
        uchar const *      pubkey,
        int                how ) {
  fd_acc_t acc = fd_accdb_write_one( accdb, fork, pubkey );
  if( !acc.lamports ) how = how==CHANGE_CLOSE ? CHANGE_NONE : CHANGE_LAMPORTS;
  switch( how ) {
  case CHANGE_LAST_BYTE:  if( acc.data_len ) acc.data[ acc.data_len-1UL ]++; break;
  case CHANGE_FIRST_BYTE: if( acc.data_len ) acc.data[ 0 ]++;                break;
  case CHANGE_LAMPORTS:   acc.lamports++;                                    break;
  case CHANGE_OWNER:      acc.owner[ 31 ]++;                                 break;
  case CHANGE_EXECUTABLE: acc.executable = !acc.executable;                  break;
  case CHANGE_SIZE:       if( acc.data_len ) acc.data_len--;                 break;
  case CHANGE_CLOSE:      acc.lamports = 0UL; acc.data_len = 0UL;            break;
  default: break;
  }
  acc.commit = 1;
  fd_accdb_unwrite_one( accdb, &acc );
}

static void
create( fd_accdb_t *       accdb,
        fd_accdb_fork_id_t fork,
        uchar const *      pubkey,
        ulong              data_len ) {
  fd_acc_t acc = fd_accdb_write_one( accdb, fork, pubkey );
  acc.lamports = 1UL+data_len;
  acc.data_len = data_len;
  memset( acc.owner, 0x11, 32UL );
  for( ulong i=0UL; i<data_len; i++ ) acc.data[ i ] = (uchar)( i*7UL+pubkey[ 0 ] );
  acc.commit = 1;
  fd_accdb_unwrite_one( accdb, &acc );
}

/* Every kind of change to a small and to a large account, on the same
   fork and on a child fork. */
static void
test_changes( void ) {
  fd_accdb_t *       accdb = setup( 64UL );
  fd_lthash_memo_t * memo  = memo_new( 64UL );
  fd_accdb_fork_id_t fork  = fd_accdb_attach_child( accdb, (fd_accdb_fork_id_t){ .val=USHORT_MAX } );

  ulong const sz[ 3 ] = { 0UL, 165UL, BIG_SZ };
  for( ulong s=0UL; s<3UL; s++ ) {
    uchar pubkey[ 32 ] = { (uchar)( 1UL+s ) };
    for( int child=0; child<2; child++ ) {
      for( int how=0; how<CHANGE_CNT; how++ ) {
        create( accdb, fork, pubkey, sz[ s ] );
        FD_TEST( !check( memo, accdb, fork, pubkey ) );
        FD_TEST(  check( memo, accdb, fork, pubkey ) );
        fd_accdb_fork_id_t next = child ? fd_accdb_attach_child( accdb, fork ) : fork;
        if( child ) FD_TEST( check( memo, accdb, next, pubkey ) ); /* inherited: the same version */
        change( accdb, next, pubkey, how );
        FD_TEST( !check( memo, accdb, next, pubkey ) );
        FD_TEST(  check( memo, accdb, next, pubkey )==( how!=CHANGE_CLOSE ) );
        fork = next;
      }
    }
  }
  uchar missing[ 32 ] = { 0xff };
  FD_TEST( !check( memo, accdb, fork, missing ) );
}

/* A block may hash the version it leaves before the one it found.  Both
   are remembered, whatever else is in the set. */
static void
test_two_versions( void ) {
  fd_accdb_t *       accdb = setup( 64UL );
  fd_lthash_memo_t * memo  = memo_new( 4UL );
  fd_accdb_fork_id_t fork  = fd_accdb_attach_child( accdb, (fd_accdb_fork_id_t){ .val=USHORT_MAX } );
  uchar pubkey[ 32 ] = { 1 };
  create( accdb, fork, pubkey, 5000UL );
  FD_TEST( !check( memo, accdb, fork, pubkey ) );
  for( ulong i=0UL; i<16UL; i++ ) {
    fd_accdb_fork_id_t child = fd_accdb_attach_child( accdb, fork );
    change( accdb, child, pubkey, CHANGE_LAST_BYTE );
    FD_TEST( !check( memo, accdb, child, pubkey ) );
    FD_TEST(  check( memo, accdb, fork,  pubkey ) );
    FD_TEST(  check( memo, accdb, child, pubkey ) );
    fork = child;
  }
}

/* Random writes, reads and forks with a cache so small that accounts
   keep moving between lines and the disk, and a table so small that
   entries keep getting replaced. */
static void
test_random( fd_rng_t * rng ) {
  fd_accdb_t *       accdb = setup( 8UL );
  fd_lthash_memo_t * memo  = memo_new( 16UL );
  fd_accdb_fork_id_t fork[ 2 ];
  fork[ 0 ] = fd_accdb_attach_child( accdb, (fd_accdb_fork_id_t){ .val=USHORT_MAX } );

# define ACC_CNT (48UL)
  uchar pubkey[ ACC_CNT ][ 32 ];
  for( ulong i=0UL; i<ACC_CNT; i++ ) {
    for( ulong j=0UL; j<32UL; j++ ) pubkey[ i ][ j ] = fd_rng_uchar( rng );
    create( accdb, fork[ 0 ], pubkey[ i ], i%8UL ? fd_rng_ulong_roll( rng, 3000UL ) : fd_rng_ulong_roll( rng, 200000UL ) );
  }
  /* Two sibling blocks, each written while the other one is */
  fd_accdb_fork_id_t root = fork[ 0 ];
  fork[ 0 ] = fd_accdb_attach_child( accdb, root );
  fork[ 1 ] = fd_accdb_attach_child( accdb, root );
  ulong hit = 0UL, miss = 0UL;
  for( ulong iter=0UL; iter<100000UL; iter++ ) {
    fd_accdb_fork_id_t f = fork[ fd_rng_uint( rng )&1U ];
    ulong              i = fd_rng_ulong_roll( rng, ACC_CNT );
    if( !( fd_rng_uint( rng )&3U ) ) {
      change( accdb, f, pubkey[ i ], (int)fd_rng_uint_roll( rng, CHANGE_CNT ) );
    } else {
      /* prefer few accounts, so that there is something to be found */
      if( fd_rng_uint( rng )&1U ) i &= 3UL;
      if( check( memo, accdb, f, pubkey[ i ] ) ) hit++; else miss++;
    }
    if( !( iter&63UL ) ) { int busy = 0; fd_accdb_background( accdb, &busy ); }
  }
  FD_LOG_NOTICE(( "random: %lu found, %lu not", hit, miss ));
  FD_TEST( hit>1000UL && miss>1000UL );
# undef ACC_CNT
}

struct thread_arg {
  fd_accdb_t *       accdb;
  fd_lthash_memo_t * memo;
  fd_accdb_fork_id_t fork;
  ulong              seed;
  ulong              hit;
};
typedef struct thread_arg thread_arg_t;

#define SHARED_ACC_CNT (6UL)
#define THREAD_ITER    (200000UL)

static void
shared_pubkey( uchar pubkey[ static 32 ],
               ulong i ) {
  memset( pubkey, 0, 32UL );
  pubkey[ 0 ] = (uchar)( 1UL+i );
}

static void *
thread_main( void * _arg ) {
  thread_arg_t * arg = _arg;
  fd_rng_t rng[1]; fd_rng_join( fd_rng_new( rng, (uint)arg->seed, 0UL ) );
  for( ulong iter=0UL; iter<THREAD_ITER; iter++ ) {
    uchar pubkey[ 32 ];
    shared_pubkey( pubkey, fd_rng_ulong_roll( rng, SHARED_ACC_CNT ) );
    arg->hit += (ulong)check( arg->memo, arg->accdb, arg->fork, pubkey );
  }
  return NULL;
}

/* More accounts than the one set of the table has entries: all threads
   replace the same entries while others copy from them. */
static void
test_threads( void ) {
  fd_accdb_t *       accdb = setup( 64UL );
  fd_lthash_memo_t * memo  = memo_new( 4UL );
  fd_accdb_fork_id_t root  = fd_accdb_attach_child( accdb, (fd_accdb_fork_id_t){ .val=USHORT_MAX } );
  for( ulong i=0UL; i<SHARED_ACC_CNT; i++ ) {
    uchar pubkey[ 32 ];
    shared_pubkey( pubkey, i );
    create( accdb, root, pubkey, 100UL*i );
  }
  pthread_t    thread[ THREAD_CNT ];
  thread_arg_t arg   [ THREAD_CNT ];
  for( ulong t=0UL; t<THREAD_CNT; t++ ) {
    arg[ t ] = (thread_arg_t){ .accdb=join(), .memo=memo, .fork=root, .seed=t };
    FD_TEST( !pthread_create( &thread[ t ], NULL, thread_main, &arg[ t ] ) );
  }
  ulong hit = 0UL;
  for( ulong t=0UL; t<THREAD_CNT; t++ ) { FD_TEST( !pthread_join( thread[ t ], NULL ) ); hit += arg[ t ].hit; }
  FD_LOG_NOTICE(( "threads: %lu of %lu found", hit, THREAD_CNT*THREAD_ITER ));
  FD_TEST( hit && hit<THREAD_CNT*THREAD_ITER );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_rng_t rng[1]; fd_rng_join( fd_rng_new( rng, 0U, 0UL ) );

  FD_TEST( !fd_lthash_memo_footprint( 0UL ) );
  FD_TEST( !fd_lthash_memo_footprint( 2UL ) );
  FD_TEST( !fd_lthash_memo_footprint( 12UL ) );
  FD_TEST( !fd_lthash_memo_new ( NULL, 4UL ) );
  FD_TEST( !fd_lthash_memo_join( NULL ) );

  test_changes();
  test_two_versions();
  test_random ( rng );
  test_threads();

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
