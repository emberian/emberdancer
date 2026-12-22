#include "fd_lthash_tree.h"
#include "../blake3/fd_blake3.h"

#define DATA_MAX (300000UL)

static uchar mem[ 700000UL ] __attribute__((aligned(FD_LTHASH_TREE_ALIGN)));

struct acct {
  ulong lamports;
  int   executable;
  uchar owner [ 32 ];
  uchar pubkey[ 32 ];
  ulong data_len;
  uchar data[ DATA_MAX ];
};
typedef struct acct acct_t;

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

/* Hashes a and returns how many KiB that took */
static ulong
check( fd_lthash_tree_t * tree,
       acct_t const *     a ) {
  fd_lthash_value_t ref[1];
  ulong             cnt;
  ref_hash( a, ref );
  fd_lthash_value_t const * got = fd_lthash_tree_hash( tree, a->pubkey, a->owner, a->lamports, a->executable, a->data, a->data_len, &cnt );
  if( FD_UNLIKELY( memcmp( got, ref, sizeof(fd_lthash_value_t) ) ) ) FD_LOG_ERR(( "wrong hash (data_len %lu, %lu KiB hashed)", a->data_len, cnt ));
  FD_TEST( fd_lthash_tree_last( tree, a->pubkey, a->owner, a->lamports,      a->executable, a->data_len     )==got  );
  FD_TEST( fd_lthash_tree_last( tree, a->pubkey, a->owner, a->lamports+1UL,  a->executable, a->data_len     )==NULL );
  FD_TEST( fd_lthash_tree_last( tree, a->pubkey, a->owner, a->lamports,     !a->executable, a->data_len     )==NULL );
  FD_TEST( fd_lthash_tree_last( tree, a->pubkey, a->owner, a->lamports,      a->executable, a->data_len-1UL )==NULL );
  return cnt;
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 42U, 0UL ) );

  FD_TEST( fd_lthash_tree_footprint( DATA_MAX )<=sizeof(mem) );
  fd_lthash_tree_t * tree = fd_lthash_tree_new( mem, DATA_MAX );
  FD_TEST( tree && fd_lthash_tree_data_max( tree )==DATA_MAX );

  static acct_t a[1];
  a->lamports = 1UL;
  for( ulong i=0UL; i<32UL;     i++ ) { a->owner[ i ] = fd_rng_uchar( rng ); a->pubkey[ i ] = fd_rng_uchar( rng ); }
  for( ulong i=0UL; i<DATA_MAX; i++ ) a->data[ i ] = fd_rng_uchar( rng );
  a->data_len = 1024UL;
  FD_TEST( !fd_lthash_tree_last( tree, a->pubkey, a->owner, a->lamports, a->executable, a->data_len ) );

  /* Every number of chunks up to 67, and each way the footer can lie
     across the end of one */
  for( ulong n=2UL; n<=67UL; n++ ) {
    for( long d=-2L; d<=66L; d++ ) {
      ulong len = (ulong)( (long)( n*1024UL )-73L+d );
      if( FD_UNLIKELY( len<1024UL ) ) continue;
      a->data_len = len;
      ulong chunks = ( len+73UL+1023UL )/1024UL;
      FD_TEST( check( tree, a )==chunks ); /* another size: from scratch */
      FD_TEST( check( tree, a )==0UL    );
      a->data[ fd_rng_ulong_roll( rng, len ) ]++;
      FD_TEST( check( tree, a )==1UL );
      a->lamports++;
      FD_TEST( check( tree, a )==1UL );
      a->owner[ 0 ]++; a->pubkey[ 31 ]++;
      ulong cnt = check( tree, a );
      FD_TEST( cnt>=1UL && cnt<=2UL );
      a->executable ^= 1;
      FD_TEST( check( tree, a )==1UL );
    }
  }

  /* Random writes, sizes and accounts */
  for( ulong iter=0UL; iter<20000UL; iter++ ) {
    uint r = fd_rng_uint_roll( rng, 100U );
    if( r<2U ) a->data_len = 1024UL+fd_rng_ulong_roll( rng, DATA_MAX-1023UL );
    if( r>97U ) a->pubkey[ 0 ]++;
    if( r&1U  ) a->lamports = 1UL+fd_rng_ulong_roll( rng, 1000UL );
    ulong writes = fd_rng_ulong_roll( rng, 4UL );
    for( ulong w=0UL; w<writes; w++ ) {
      ulong off = fd_rng_ulong_roll( rng, a->data_len );
      ulong sz  = fd_ulong_min( fd_rng_ulong_roll( rng, 5000UL ), a->data_len-off );
      for( ulong i=0UL; i<sz; i++ ) a->data[ off+i ] = fd_rng_uchar( rng );
    }
    check( tree, a );
  }

  /* Speed, for an account of which a few KiB change */
  a->data_len = DATA_MAX;
  check( tree, a );
  fd_lthash_value_t ref[1];
  long dt = -fd_log_wallclock();
  for( ulong i=0UL; i<2000UL; i++ ) { a->data[ ( i*4096UL )%DATA_MAX ]++; ref_hash( a, ref ); }
  dt += fd_log_wallclock();
  long dt2 = -fd_log_wallclock();
  for( ulong i=0UL; i<2000UL; i++ ) { a->data[ ( i*4096UL )%DATA_MAX ]++; fd_lthash_tree_hash( tree, a->pubkey, a->owner, a->lamports, a->executable, a->data, a->data_len, NULL ); }
  dt2 += fd_log_wallclock();
  FD_LOG_NOTICE(( "%lu bytes, one KiB changed: %.1f us from scratch, %.1f us with the tree", DATA_MAX, (double)dt/2e6, (double)dt2/2e6 ));

  fd_rng_delete( fd_rng_leave( rng ) );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
