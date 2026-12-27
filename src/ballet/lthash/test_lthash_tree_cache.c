#include "fd_lthash_tree_cache.h"
#include "../blake3/fd_blake3.h"

#include <pthread.h>
#include <stdlib.h>

/* Whatever the trees went through, the hash has to be the one of the
   account as it is.  The reference is computed from all of it. */

#define THREAD_CNT (4UL)
#define RING_SZ    (516UL<<10)

struct acct {
  ulong   lamports;
  int     executable;
  uchar   owner [ 32 ];
  uchar   pubkey[ 32 ];
  ulong   data_len;
  uchar * data;
};
typedef struct acct acct_t;

static fd_lthash_tree_cache_t * cache;

static void
ref_hash( acct_t const *      a,
          fd_lthash_value_t * out ) {
  uchar       flag = (uchar)!!a->executable;
  fd_blake3_t b3[1];
  fd_blake3_init( b3 );
  fd_blake3_append( b3, &a->lamports, 8UL );
  fd_blake3_append( b3, a->data, a->data_len );
  fd_blake3_append( b3, &flag, 1UL );
  fd_blake3_append( b3, a->owner,  32UL );
  fd_blake3_append( b3, a->pubkey, 32UL );
  fd_blake3_fini_2048( b3, out->bytes );
}

static void
acct_init( acct_t *   a,
           fd_rng_t * rng,
           ulong      data_max,
           ulong      data_len ) {
  a->lamports   = 1UL+fd_rng_ulong_roll( rng, 1000UL );
  a->executable = 0;
  for( ulong i=0UL; i<32UL; i++ ) { a->owner[ i ] = fd_rng_uchar( rng ); a->pubkey[ i ] = fd_rng_uchar( rng ); }
  a->data_len = data_len;
  FD_TEST( (a->data = malloc( data_max )) );
  for( ulong i=0UL; i<data_max; i++ ) a->data[ i ] = fd_rng_uchar( rng );
}

/* Hashes a with its tree and returns how many KiB that took, or
   ULONG_MAX if there was no tree to be had */
static ulong
check( acct_t const * a ) {
  fd_lthash_value_t got[1], ref[1];
  ulong             cnt;
  if( !fd_lthash_tree_cache_hash( cache, a->pubkey, a->owner, a->lamports, a->executable, a->data, a->data_len, got, &cnt ) ) return ULONG_MAX;
  ref_hash( a, ref );
  if( FD_UNLIKELY( memcmp( got, ref, sizeof(fd_lthash_value_t) ) ) ) FD_LOG_ERR(( "wrong hash (data_len %lu, %lu KiB hashed)", a->data_len, cnt ));
  return cnt;
}

static ulong
chunk_cnt( ulong data_len ) {
  return ( data_len+73UL+1023UL )/1024UL;
}

static void
test_ring( fd_rng_t * rng ) {
  acct_t a[1];
  acct_init( a, rng, 3UL<<20, RING_SZ );
  FD_TEST( check( a )==chunk_cnt( RING_SZ ) );
  FD_TEST( check( a )==0UL );

  /* One byte at each end, and on both sides of the ends of chunks */
  ulong off[ 8 ] = { 0UL, 1015UL, 1016UL, 4095UL, 4096UL, RING_SZ-1024UL, RING_SZ-2UL, RING_SZ-1UL };
  for( ulong i=0UL; i<8UL; i++ ) {
    a->data[ off[ i ] ]++;
    FD_TEST( check( a )==1UL );
    a->data[ off[ i ] ]--; /* back to what it was, as on another fork */
    FD_TEST( check( a )==1UL );
  }
  a->lamports++;      FD_TEST( check( a )==1UL );
  a->owner[ 31 ]++;   FD_TEST( check( a )==1UL );
  a->executable = 1;  FD_TEST( check( a )==1UL );

  /* Another size of the same class, of another class, and back.  The
     tree of the first class still has the account as it was. */
  a->data_len = RING_SZ+1UL;  FD_TEST( check( a )==chunk_cnt( RING_SZ+1UL ) );
  a->data_len = RING_SZ-1UL;  FD_TEST( check( a )==chunk_cnt( RING_SZ-1UL ) );
  a->data_len = 3UL<<19;      FD_TEST( check( a )==chunk_cnt( 3UL<<19     ) );
  a->data[ 5000 ]++;
  a->data_len = RING_SZ-1UL;  FD_TEST( check( a )==1UL );

  /* Sizes at the limits */
  a->data_len = FD_LTHASH_TREE_CACHE_DATA_MIN-1UL; FD_TEST( check( a )==ULONG_MAX );
  a->data_len = FD_LTHASH_TREE_CACHE_DATA_MIN;     FD_TEST( check( a )==33UL );
  a->data_len = 256UL<<10;                         FD_TEST( check( a )==257UL );
  a->data_len = (256UL<<10)+1UL;                   FD_TEST( check( a )==257UL );
  free( a->data );

  acct_init( a, rng, FD_LTHASH_TREE_CACHE_DATA_MAX+1UL, FD_LTHASH_TREE_CACHE_DATA_MAX );
  FD_TEST( check( a )==chunk_cnt( FD_LTHASH_TREE_CACHE_DATA_MAX ) );
  a->data[ FD_LTHASH_TREE_CACHE_DATA_MAX-1UL ]++;
  FD_TEST( check( a )==1UL );
  a->data_len++;
  FD_TEST( check( a )==ULONG_MAX );
  free( a->data );
}

/* More accounts than trees, in turn: the least recently used is lost,
   and one that is used in between never is. */
static void
test_evict( fd_rng_t * rng ) {
  acct_t keep[1], a[1];
  acct_init( keep, rng, 40000UL, 40000UL );
  acct_init( a,    rng, 40000UL, 40000UL );
  FD_TEST( check( keep )==chunk_cnt( 40000UL ) );
  for( ulong i=0UL; i<200UL; i++ ) {
    a->pubkey[ 0 ] = (uchar)i;
    for( ulong j=0UL; j<40000UL; j+=512UL ) a->data[ j ]++;
    FD_TEST( check( a )==chunk_cnt( 40000UL ) ); /* whichever it replaces has other data everywhere */
    keep->data[ i ]++;
    FD_TEST( check( keep )==1UL );
  }
  free( keep->data );
  free( a->data );
}

/* Threads that hash different versions of the same accounts, more of
   them than there are trees of 10 MiB, and small ones. */

#define SHARED_CNT (8UL)
static acct_t shared[ SHARED_CNT ];

struct thread_arg {
  uint  seed;
  ulong iter_cnt;
  ulong hit;
  ulong busy;
};
typedef struct thread_arg thread_arg_t;

static void *
thread_main( void * _arg ) {
  thread_arg_t * arg = _arg;
  fd_rng_t rng[1]; fd_rng_join( fd_rng_new( rng, arg->seed, 0UL ) );
  acct_t a[ SHARED_CNT ];
  for( ulong i=0UL; i<SHARED_CNT; i++ ) {
    a[ i ] = shared[ i ];
    FD_TEST( (a[ i ].data = malloc( a[ i ].data_len )) );
    memcpy( a[ i ].data, shared[ i ].data, a[ i ].data_len );
  }
  for( ulong iter=0UL; iter<arg->iter_cnt; iter++ ) {
    acct_t * v = &a[ fd_rng_uint( rng )&1U ? 0UL : fd_rng_ulong_roll( rng, SHARED_CNT ) ];
    v->data[ fd_rng_ulong_roll( rng, v->data_len ) ]++;
    ulong cnt = check( v );
    if(      cnt==ULONG_MAX                  ) arg->busy++;
    else if( cnt<chunk_cnt( v->data_len )/2UL ) arg->hit++;
  }
  for( ulong i=0UL; i<SHARED_CNT; i++ ) free( a[ i ].data );
  return NULL;
}

static void
test_threads( fd_rng_t * rng,
              ulong      iter_cnt ) {
  for( ulong i=0UL; i<SHARED_CNT; i++ ) acct_init( &shared[ i ], rng, 3UL<<20, i<2UL ? 33000UL : (2UL<<20)+1UL+i );
  pthread_t    thread[ THREAD_CNT ];
  thread_arg_t arg   [ THREAD_CNT ];
  for( ulong t=0UL; t<THREAD_CNT; t++ ) {
    arg[ t ] = (thread_arg_t){ .seed = (uint)t, .iter_cnt = iter_cnt };
    FD_TEST( !pthread_create( &thread[ t ], NULL, thread_main, &arg[ t ] ) );
  }
  ulong hit = 0UL, busy = 0UL;
  for( ulong t=0UL; t<THREAD_CNT; t++ ) { FD_TEST( !pthread_join( thread[ t ], NULL ) ); hit += arg[ t ].hit; busy += arg[ t ].busy; }
  FD_LOG_NOTICE(( "threads: %lu of %lu with a tree that was close, %lu found it in use", hit, THREAD_CNT*iter_cnt, busy ));
  FD_TEST( hit && busy );
  for( ulong i=0UL; i<SHARED_CNT; i++ ) free( shared[ i ].data );
}

static void
test_cv_delta( fd_rng_t * rng ) {
  /* Verify CV-only delta across all 5 size classes, chunk boundaries,
     zero-pre-read warm hits, cold shared-CV diffs, opaque writes,
     lamports/owner/exec-only mutations, fork switches, create/close,
     grow/shrink, and dense (>256 dirty chunks) updates. */
  ulong const sizes[] = {
    FD_LTHASH_TREE_CACHE_CV_DATA_MIN,
    FD_LTHASH_TREE_CACHE_CV_DATA_MIN + 73UL,
    16384UL,
    32768UL,
    65536UL + 17UL,
    256UL<<10,
    (256UL<<10) + 1UL,
    516UL<<10,
    (1UL<<20) + 33UL,
    (2UL<<20) + 1017UL,
  };
  ulong const n_sizes = sizeof(sizes)/sizeof(sizes[0]);

  acct_t pre[1], post[1];
  acct_init( pre,  rng, (2UL<<20) + 4096UL, sizes[0] );
  acct_init( post, rng, (2UL<<20) + 4096UL, sizes[0] );

  ulong seq_gen = 2UL;
  for( ulong si=0UL; si<n_sizes; si++ ) {
    ulong dlen = sizes[ si ];
    pre->data_len  = dlen;
    post->data_len = dlen;
    pre->pubkey[ 0 ]  = (uchar)( si + 100U );
    post->pubkey[ 0 ] = pre->pubkey[ 0 ];
    memcpy( post->pubkey, pre->pubkey, 32UL );
    memcpy( post->owner,  pre->owner,  32UL );
    post->lamports   = pre->lamports;
    post->executable = pre->executable;
    memcpy( post->data, pre->data, dlen );

    uint  line_pre  = (uint)( 1000UL + si*2UL );
    uint  line_post = (uint)( 1001UL + si*2UL );
    ulong seq_pre   = ( seq_gen += 2UL );
    ulong seq_post  = ( seq_gen += 2UL );

    /* Mutate 1 byte near chunk boundary -> cold miss should hash N+1 chunks */
    ulong mut_off = dlen/2UL + 7UL;
    post->data[ mut_off ] ^= 0x5AU;
    uint shift = 12U;
    while( ( dlen-1UL )>>shift >= 256UL ) shift++;
    ulong dirty[ 4 ] = { 0UL, 0UL, 0UL, 0UL };
    ulong dc = mut_off >> shift;
    dirty[ dc>>6 ] |= 1UL<<( dc&63UL );

    fd_lthash_tree_acct_t pre_a  = { .pubkey=pre->pubkey,  .owner=pre->owner,  .data=pre->data,  .data_len=dlen, .lamports=pre->lamports,  .executable=pre->executable,  .line=line_pre,  .line_seq=seq_pre  };
    fd_lthash_tree_acct_t post_a = { .pubkey=post->pubkey, .owner=post->owner, .data=post->data, .data_len=dlen, .lamports=post->lamports, .executable=post->executable, .line=line_post, .line_seq=seq_post };
    fd_lthash_value_t got_pre[1], got_post[1], ref_pre[1], ref_post[1];
    ulong chunks = 0UL;

    FD_TEST( fd_lthash_tree_cache_cv_delta( cache, &pre_a, &post_a, dirty, shift, NULL, got_pre, got_post, &chunks ) );
    ref_hash( pre,  ref_pre  );
    ref_hash( post, ref_post );
    FD_TEST( fd_lthash_eq( got_pre,  ref_pre  ) );
    FD_TEST( fd_lthash_eq( got_post, ref_post ) );
    FD_TEST( chunks == chunk_cnt( dlen ) + 1UL );

    /* Next block: warm hit with pre->data == NULL (zero-pre-read!) */
    memcpy( pre->data, post->data, dlen );
    pre_a.line = line_post; pre_a.line_seq = seq_post; pre_a.data = NULL;
    FD_TEST( fd_lthash_tree_cache_cv_match( cache, &pre_a ) );

    ulong mut2 = dlen - 1UL;
    post->data[ mut2 ] ^= 0xA5U;
    post->lamports += 17UL;
    memset( dirty, 0, sizeof(dirty) );
    ulong dc2 = mut2 >> shift;
    dirty[ dc2>>6 ] |= 1UL<<( dc2&63UL );
    post_a.lamports = post->lamports;
    post_a.line     = line_pre;
    post_a.line_seq = ( seq_gen += 2UL );

    FD_TEST( fd_lthash_tree_cache_cv_delta( cache, &pre_a, &post_a, dirty, shift, NULL, got_pre, got_post, &chunks ) );
    ref_hash( pre,  ref_pre  );
    ref_hash( post, ref_post );
    FD_TEST( fd_lthash_eq( got_pre,  ref_pre  ) );
    FD_TEST( fd_lthash_eq( got_post, ref_post ) );
    /* Chunk 0 (lamports) + chunks covering dirty bit dc2 */
    FD_TEST( chunks <= 1UL + ( 1UL<<( shift-10U ) ) + 2UL );

    /* Lamports-only / owner-only / executable-only on warm hit with dirty=0 */
    memcpy( pre->data, post->data, dlen );
    pre->lamports = post->lamports;
    pre_a.lamports = pre->lamports; pre_a.line = post_a.line; pre_a.line_seq = post_a.line_seq; pre_a.data = NULL;
    memset( dirty, 0, sizeof(dirty) );
    post->owner[ 13 ] ^= 1U;
    post->executable  ^= 1;
    post_a.owner      = post->owner;
    post_a.executable = post->executable;
    post_a.line_seq   = ( seq_gen += 2UL );
    FD_TEST( fd_lthash_tree_cache_cv_delta( cache, &pre_a, &post_a, dirty, shift, NULL, got_pre, got_post, &chunks ) );
    ref_hash( pre,  ref_pre  );
    ref_hash( post, ref_post );
    FD_TEST( fd_lthash_eq( got_pre,  ref_pre  ) );
    FD_TEST( fd_lthash_eq( got_post, ref_post ) );
    FD_TEST( chunks >= 1UL && chunks <= 2UL );

    /* Fork switch: pre has an older (line, seq) that does NOT match cached slot.
       With pre->data==NULL it must refuse (return 0); with pre->data!=NULL it must
       recompute accurately! */
    pre_a.line_seq = seq_pre; /* stale/forked seq */
    pre_a.data     = NULL;
    FD_TEST( !fd_lthash_tree_cache_cv_match( cache, &pre_a ) );
    FD_TEST( !fd_lthash_tree_cache_cv_delta( cache, &pre_a, &post_a, dirty, shift, NULL, got_pre, got_post, &chunks ) );
    pre_a.data = pre->data;
    FD_TEST( fd_lthash_tree_cache_cv_delta( cache, &pre_a, &post_a, dirty, shift, NULL, got_pre, got_post, &chunks ) );
    FD_TEST( fd_lthash_eq( got_pre,  ref_pre  ) );
    FD_TEST( fd_lthash_eq( got_post, ref_post ) );

    /* The same line, account and metadata, but other bytes: only the
       sequence number tells that the tree is not theirs */
    memcpy( pre->data, post->data, dlen );
    pre->data[ dlen/3UL ] ^= 0x42U;
    memcpy( pre->owner, post->owner, 32UL );
    pre->lamports = post->lamports; pre->executable = post->executable;
    pre_a = post_a;
    pre_a.owner = pre->owner; pre_a.pubkey = pre->pubkey; pre_a.data = NULL;
    FD_TEST( fd_lthash_tree_cache_cv_match( cache, &pre_a ) );
    pre_a.line_seq = ( seq_gen += 2UL );
    post_a.line_seq = ( seq_gen += 2UL );
    memset( dirty, 0, sizeof(dirty) );
    dirty[ ( ( dlen/3UL )>>shift )>>6 ] |= 1UL<<( ( ( dlen/3UL )>>shift )&63UL );
    FD_TEST( !fd_lthash_tree_cache_cv_match( cache, &pre_a ) );
    FD_TEST( !fd_lthash_tree_cache_cv_delta( cache, &pre_a, &post_a, dirty, shift, NULL, got_pre, got_post, &chunks ) );
    pre_a.data = pre->data;
    ref_hash( pre, ref_pre );
    FD_TEST( fd_lthash_tree_cache_cv_seed( cache, &pre_a, got_pre, &chunks ) && chunks==chunk_cnt( dlen ) && fd_lthash_eq( got_pre, ref_pre ) );
    pre_a.line_seq = ( seq_gen += 2UL );
    FD_TEST( fd_lthash_tree_cache_cv_delta( cache, &pre_a, &post_a, dirty, shift, NULL, got_pre, got_post, &chunks ) );
    ref_hash( post, ref_post );
    FD_TEST( fd_lthash_eq( got_pre, ref_pre ) && fd_lthash_eq( got_post, ref_post ) );
  }

  /* Dense (>256 dirty chunks) + opaque (dirty_shift==0) + two-bracket cv_seed + cv_delta */
  ulong big = 516UL<<10;
  pre->data_len = post->data_len = big;
  pre->pubkey[ 0 ] = post->pubkey[ 0 ] = 250U;
  memcpy( post->pubkey, pre->pubkey, 32UL );
  memcpy( post->owner,  pre->owner,  32UL );
  post->lamports = pre->lamports;
  post->executable = pre->executable;
  memcpy( post->data, pre->data, big );
  fd_lthash_tree_acct_t pre_a  = { .pubkey=pre->pubkey,  .owner=pre->owner,  .data=pre->data,  .data_len=big, .lamports=pre->lamports,  .executable=pre->executable,  .line=5000U, .line_seq=(seq_gen+=2UL) };
  fd_lthash_value_t seed_h[1], ref_pre[1], got_post[1], ref_post[1];
  ulong c_seed = 0UL, c_delta = 0UL;
  FD_TEST( fd_lthash_tree_cache_cv_seed( cache, &pre_a, seed_h, &c_seed ) && c_seed==chunk_cnt( big ) );
  ref_hash( pre, ref_pre );
  FD_TEST( fd_lthash_eq( seed_h, ref_pre ) );

  /* Mutate 300 distinct 1 KiB chunks (triggers dense bitset path >256) */
  ulong dense_dirty[ 4 ] = { 0UL, 0UL, 0UL, 0UL };
  for( ulong i=0UL; i<300UL; i++ ) {
    ulong off = i * 1536UL;
    post->data[ off ] ^= 0x33U;
    ulong dc = off >> 12;
    dense_dirty[ dc>>6 ] |= 1UL<<( dc&63UL );
  }
  fd_lthash_tree_acct_t post_a = { .pubkey=post->pubkey, .owner=post->owner, .data=post->data, .data_len=big, .lamports=post->lamports, .executable=post->executable, .line=5001U, .line_seq=(seq_gen+=2UL) };
  pre_a.data = NULL;
  FD_TEST( fd_lthash_tree_cache_cv_delta( cache, &pre_a, &post_a, dense_dirty, 12U, seed_h, NULL, got_post, &c_delta ) );
  ref_hash( post, ref_post );
  FD_TEST( fd_lthash_eq( got_post, ref_post ) );
  FD_TEST( c_delta >= 300UL && c_delta <= chunk_cnt( big ) );

  /* Asymmetric cases: create (0 -> 64K), grow (64K -> 128K), shrink (128K -> 100B), close (64K -> 0) */
  fd_lthash_tree_acct_t empty_a = { .pubkey=post->pubkey, .owner=post->owner, .data=NULL, .data_len=0UL, .lamports=0UL, .executable=0, .line=UINT_MAX, .line_seq=0UL };
  post->data_len = 65536UL; post_a.data_len = 65536UL; post_a.line = 6000U; post_a.line_seq = (seq_gen+=2UL);
  fd_lthash_value_t h0[1], h1[1];
  FD_TEST( fd_lthash_tree_cache_cv_delta( cache, &empty_a, &post_a, NULL, 0U, NULL, h0, h1, &c_delta ) );
  ref_hash( post, ref_post );
  FD_TEST( fd_lthash_is_zero( h0 ) && fd_lthash_eq( h1, ref_post ) );

  /* Grow 64K -> 128K: pre is warm hit -> 0 chunks hashed for pre! */
  pre_a = post_a; pre_a.data = NULL;
  post->data_len = 131072UL; post_a.data_len = 131072UL; post_a.line = 6001U; post_a.line_seq = (seq_gen+=2UL);
  FD_TEST( fd_lthash_tree_cache_cv_delta( cache, &pre_a, &post_a, NULL, 0U, NULL, h0, h1, &c_delta ) );
  ref_hash( post, ref_post );
  FD_TEST( fd_lthash_eq( h0, h1 ) == 0 && fd_lthash_eq( h1, ref_post ) && c_delta == chunk_cnt( 131072UL ) );

  /* Close 128K -> 0: pre is warm hit -> 0 chunks hashed! */
  pre_a = post_a; pre_a.data = NULL;
  FD_TEST( fd_lthash_tree_cache_cv_delta( cache, &pre_a, &empty_a, NULL, 0U, NULL, h0, h1, &c_delta ) );
  FD_TEST( fd_lthash_eq( h0, ref_post ) && fd_lthash_is_zero( h1 ) && c_delta == 0UL );

  /* Shrink 128K -> 100 B (below CV_DATA_MIN) */
  post->data_len = 100UL; post_a.data_len = 100UL; post_a.line = 6002U; post_a.line_seq = (seq_gen+=2UL);
  FD_TEST( fd_lthash_tree_cache_cv_delta( cache, &pre_a, &post_a, NULL, 0U, NULL, h0, h1, &c_delta ) );
  ref_hash( post, ref_post );
  FD_TEST( fd_lthash_eq( h1, ref_post ) );

  free( pre->data );
  free( post->data );
  FD_LOG_NOTICE(( "test_cv_delta passed" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  ulong iter_cnt = fd_env_strip_cmdline_ulong( &argc, &argv, "--iter", NULL, 2000UL );
  fd_rng_t rng[1]; fd_rng_join( fd_rng_new( rng, 0U, 0UL ) );

  void * mem = aligned_alloc( fd_lthash_tree_cache_align(), fd_lthash_tree_cache_footprint() );
  FD_TEST( mem );
  memset( mem, 0xff, fd_lthash_tree_cache_footprint() );
  FD_TEST( !fd_lthash_tree_cache_new ( NULL ) );
  FD_TEST( !fd_lthash_tree_cache_join( NULL ) );
  FD_TEST( !fd_lthash_tree_cache_join( mem  ) );
  FD_TEST( (cache = fd_lthash_tree_cache_join( fd_lthash_tree_cache_new( mem ) )) );

  test_ring    ( rng );
  test_evict   ( rng );
  test_threads ( rng, iter_cnt );
  test_cv_delta( rng );

  /* Speed, for the ring that most transactions of a mainnet block write */
  acct_t a[1];
  acct_init( a, rng, RING_SZ, RING_SZ );
  check( a );
  fd_lthash_value_t h[1];
  ulong cnt;
  long dt = -fd_log_wallclock();
  for( ulong i=0UL; i<2000UL; i++ ) { a->data[ ( i*4096UL )%RING_SZ ]++; ref_hash( a, h ); }
  dt += fd_log_wallclock();
  check( a );
  long dt2 = -fd_log_wallclock();
  for( ulong i=0UL; i<2000UL; i++ ) { a->data[ ( i*4096UL )%RING_SZ ]++; FD_TEST( fd_lthash_tree_cache_hash( cache, a->pubkey, a->owner, a->lamports, a->executable, a->data, a->data_len, h, &cnt ) && cnt==1UL ); }
  dt2 += fd_log_wallclock();

  fd_lthash_tree_acct_t cur_a = { .pubkey=a->pubkey, .owner=a->owner, .data=a->data, .data_len=a->data_len, .lamports=a->lamports, .executable=a->executable, .line=777U, .line_seq=2UL };
  FD_TEST( fd_lthash_tree_cache_cv_seed( cache, &cur_a, h, &cnt ) );
  fd_lthash_value_t hpre[1];
  long dt3 = -fd_log_wallclock();
  for( ulong i=0UL; i<2000UL; i++ ) {
    ulong off = ( i*4096UL )%RING_SZ;
    a->data[ off ]++;
    ulong dirty[ 4 ] = { 0UL, 0UL, 0UL, 0UL };
    ulong dc = off >> 12;
    dirty[ dc>>6 ] |= 1UL<<( dc&63UL );
    fd_lthash_tree_acct_t pre_a  = { .pubkey=a->pubkey, .owner=a->owner, .data=NULL,    .data_len=a->data_len, .lamports=a->lamports, .executable=a->executable, .line=777U, .line_seq=2UL+2UL*i };
    fd_lthash_tree_acct_t post_a = { .pubkey=a->pubkey, .owner=a->owner, .data=a->data, .data_len=a->data_len, .lamports=a->lamports, .executable=a->executable, .line=777U, .line_seq=4UL+2UL*i };
    FD_TEST( fd_lthash_tree_cache_cv_delta( cache, &pre_a, &post_a, dirty, 12U, NULL, hpre, h, &cnt ) && cnt<=5UL );
  }
  dt3 += fd_log_wallclock();
  FD_LOG_NOTICE(( "%lu bytes, one 4KiB dirty chunk: %.1f us from scratch, %.1f us msg-tree, %.1f us cv-delta (zero-pre-read)", RING_SZ, (double)dt/2e6, (double)dt2/2e6, (double)dt3/2e6 ));
  free( a->data );
  free( mem );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
