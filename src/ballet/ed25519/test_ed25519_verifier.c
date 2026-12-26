#include "../fd_ballet.h"
#include "fd_ed25519_verifier.h"
#include "fd_ed25519_lane_cache.h"
#include "fd_curve25519.h"
#include "fd_curve25519_scalar.h"
#include "../hex/fd_hex.h"
#include "test_ed25519_cctv.c"
#include "test_ed25519_wycheproof.c"
#include <stdlib.h>
#include <pthread.h>

/* fd_ed25519_verify is the oracle for every form; the signer cache
   does not change results, so each verifier form is checked with the
   default cache, with the cache off and with a small cache that
   thrashes, against the same inputs. */

#define KEY_CNT   (16UL)
#define ITEM_CNT  (64UL)
#define MSG_MAX   (300UL)

static uchar  pub [ KEY_CNT ][ 32 ];
static uchar  priv[ KEY_CNT ][ 32 ];

/* a signed item: a message, a signature and a public key, possibly
   corrupted so that the oracle returns each error code */

struct item {
  uchar msg[ MSG_MAX ];
  ulong msg_sz;
  uchar sig[ 64 ];
  uchar pub[ 32 ];
};
typedef struct item item_t;

static item_t items[ ITEM_CNT ];

static fd_sha512_t _sha[ 1 ];
static fd_sha512_t * sha;

static void
corrupt( fd_rng_t * rng,
         uchar      sig[ 64 ],
         uchar      pubkey[ 32 ],
         uchar      msg[],
         ulong      msg_sz ) {
  switch( fd_rng_uint( rng ) % 8U ) {
  case 0: sig[ 63 ] |= 0x80; break;                                 /* S out of range */
  case 1: memset( pubkey, 0xff, 32UL ); break;                        /* A does not decode */
  case 2: sig[ fd_rng_ulong_roll( rng, 32UL ) ] ^= (uchar)(1U<<(fd_rng_uint( rng )&7U)); break; /* R */
  case 3: if( msg_sz ) msg[ fd_rng_ulong_roll( rng, msg_sz ) ]++; break;
  default: break;                                                   /* valid */
  }
}

static void
make_items( fd_rng_t * rng ) {
  for( ulong i=0UL; i<ITEM_CNT; i++ ) {
    item_t * it = items+i;
    ulong k = fd_rng_ulong_roll( rng, KEY_CNT );
    it->msg_sz = fd_rng_ulong_roll( rng, MSG_MAX+1UL );
    for( ulong b=0UL; b<it->msg_sz; b++ ) it->msg[ b ] = fd_rng_uchar( rng );
    memcpy( it->pub, pub[ k ], 32UL );
    fd_ed25519_sign( it->sig, it->msg, it->msg_sz, pub[ k ], priv[ k ], sha );
    corrupt( rng, it->sig, it->pub, it->msg, it->msg_sz );
  }
}

static void
test_verifier( fd_rng_t * rng,
               ulong      cache_ent_cnt,
               void *     lanes ) {
  ulong fp = fd_ed25519_verifier_footprint( cache_ent_cnt );
  FD_TEST( fp );
  void * mem = aligned_alloc( fd_ed25519_verifier_align(), fp );
  FD_TEST( mem );
  fd_ed25519_verifier_t * v = fd_ed25519_verifier_join( fd_ed25519_verifier_new( mem, cache_ent_cnt, fd_rng_ulong( rng ) ) );
  FD_TEST( v );
  if( lanes ) FD_TEST( fd_ed25519_verifier_attach_lanes( v, lanes )==v );

  /* single */
  for( ulong rep=0UL; rep<4UL; rep++ ) {
    for( ulong i=0UL; i<ITEM_CNT; i++ ) {
      item_t * it = items+i;
      int expected = fd_ed25519_verify( it->msg, it->msg_sz, it->sig, it->pub, sha );
      FD_TEST( fd_ed25519_verifier_verify( v, it->msg, it->msg_sz, it->sig, it->pub )==expected );
    }
  }

  /* sets of random size, mixing keys so that both hits and misses land
     in the same call */
  for( ulong rep=0UL; rep<64UL; rep++ ) {
    ulong cnt = 1UL + fd_rng_ulong_roll( rng, FD_ED25519_VERIFIER_SIG_MAX );
    uchar const * msgs[ FD_ED25519_VERIFIER_SIG_MAX ]; ulong msg_szs[ FD_ED25519_VERIFIER_SIG_MAX ];
    uchar const * sigs[ FD_ED25519_VERIFIER_SIG_MAX ]; uchar const * pubs[ FD_ED25519_VERIFIER_SIG_MAX ];
    int results[ FD_ED25519_VERIFIER_SIG_MAX ];
    for( ulong j=0UL; j<cnt; j++ ) {
      item_t * it = items + fd_rng_ulong_roll( rng, ITEM_CNT );
      msgs[ j ] = it->msg; msg_szs[ j ] = it->msg_sz; sigs[ j ] = it->sig; pubs[ j ] = it->pub;
      results[ j ] = 12345;
    }
    fd_ed25519_verifier_verify_sigs( v, msgs, msg_szs, sigs, pubs, results, cnt );
    for( ulong j=0UL; j<cnt; j++ ) FD_TEST( results[ j ]==fd_ed25519_verify( msgs[ j ], msg_szs[ j ], sigs[ j ], pubs[ j ], sha ) );
  }

  /* every fixture in every position of a call of each size, the
     calls of a size covering a window of consecutive fixtures, so warm
     and cold keys and every error code meet in one call; results past
     sig_cnt are never written */
#define TEST_CORPUS( corpus ) do {                                                        \
    ulong n = sizeof(corpus)/sizeof((corpus)[0])-1UL;                                    \
    for( ulong cnt=1UL; cnt<=FD_ED25519_VERIFIER_SIG_MAX; cnt++ ) {                      \
      for( ulong start=0UL; start<n; start++ ) {                                         \
        uchar const * msgs[ FD_ED25519_VERIFIER_SIG_MAX ]; ulong msg_szs[ FD_ED25519_VERIFIER_SIG_MAX ];   \
        uchar const * sigs[ FD_ED25519_VERIFIER_SIG_MAX ]; uchar const * pubs[ FD_ED25519_VERIFIER_SIG_MAX ]; \
        int results[ FD_ED25519_VERIFIER_SIG_MAX+1UL ];                                  \
        for( ulong j=0UL; j<cnt; j++ ) {                                                 \
          ulong idx = (start+j)%n;                                                       \
          msgs[ j ] = (corpus)[ idx ].msg; msg_szs[ j ] = (corpus)[ idx ].msg_sz;        \
          sigs[ j ] = (corpus)[ idx ].sig; pubs   [ j ] = (corpus)[ idx ].pub;           \
        }                                                                                \
        for( ulong j=0UL; j<=FD_ED25519_VERIFIER_SIG_MAX; j++ ) results[ j ] = 12345;   \
        fd_ed25519_verifier_verify_sigs( v, msgs, msg_szs, sigs, pubs, results, cnt );   \
        for( ulong j=0UL; j<cnt; j++ ) FD_TEST( results[ j ]==fd_ed25519_verify( msgs[ j ], msg_szs[ j ], sigs[ j ], pubs[ j ], sha ) ); \
        for( ulong j=cnt; j<=FD_ED25519_VERIFIER_SIG_MAX; j++ ) FD_TEST( results[ j ]==12345 ); \
      }                                                                                  \
    }                                                                                    \
  } while(0)
  TEST_CORPUS( ed25519_verify_cctvs );
  TEST_CORPUS( ed25519_verify_wycheproofs );
#undef TEST_CORPUS

  if( cache_ent_cnt==FD_ED25519_VERIFIER_CACHE_OFF ) {
    FD_TEST( !fd_ed25519_verifier_hit_cnt( v ) && !fd_ed25519_verifier_miss_cnt( v ) && !fd_ed25519_verifier_insert_cnt( v ) );
  } else {
    FD_TEST( fd_ed25519_verifier_hit_cnt( v )+fd_ed25519_verifier_miss_cnt( v ) );
    FD_LOG_NOTICE(( "cache %lu: hit %lu miss %lu insert %lu", cache_ent_cnt,
                    fd_ed25519_verifier_hit_cnt( v ), fd_ed25519_verifier_miss_cnt( v ), fd_ed25519_verifier_insert_cnt( v ) ));
  }

  FD_TEST( fd_ed25519_verifier_delete( fd_ed25519_verifier_leave( v ) )==mem );
  free( mem );
}

/* Many keys, some of which sign most of the time, as on mainnet, so
   that keys enter and leave the caches all along.  Every way to break a
   signature by a key that is known.

   Every fourth key has a point of small order added to it.  Signatures
   by it are made so that 8 times the equation holds.  The equation
   itself holds for some messages only, and the tables of such a key have
   to keep its small part to tell. */

#define MANY_KEY_CNT (400UL)
#define IS_MIXED( k ) ( ( (k)&3UL )==3UL )

static void
key_add_small( uchar pubkey[ 32 ],
               ulong n ) {
  uchar t8[ 32 ];
  fd_hex_decode( t8, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", 32UL );
  fd_ed25519_point_t T[ 1 ], P[ 1 ];
  FD_TEST( fd_ed25519_point_frombytes( T, t8 ) && fd_ed25519_point_frombytes( P, pubkey ) );
  for( ulong i=0UL; i<n; i++ ) fd_ed25519_point_add( P, P, T );
  fd_ed25519_point_tobytes( pubkey, P );
}

/* lanes_new returns a cache of tables for ent_cnt keys, NULL for 0 */
static void *
lanes_new( ulong ent_cnt ) {
  if( !ent_cnt ) return NULL;
  void * mem = aligned_alloc( FD_ED25519_LANE_CACHE_ALIGN, fd_ed25519_lane_cache_footprint( ent_cnt ) );
  FD_TEST( mem && fd_ed25519_lane_cache_new( mem, ent_cnt, 1234UL ) );
  return mem;
}

#if defined(FD_ED25519_CRC_IMPL_AVX512)
/* Eight signers with the same primary set.  With just one choice
   four of them would have displaced the other four.  Check each
   warmed key from another join, including all three error codes in
   the same group as the hits. */
static void
test_lane_placement( void ) {
  void * lanes = lanes_new( 8UL );
  fd_ed25519_lane_join_t writer[1];
  FD_TEST( fd_ed25519_lane_cache_join( writer, lanes ) );
  ulong fp = fd_ed25519_verifier_footprint( FD_ED25519_VERIFIER_CACHE_OFF );
  void * mem = aligned_alloc( fd_ed25519_verifier_align(), fp );
  FD_TEST( mem );
  fd_ed25519_verifier_t * v = fd_ed25519_verifier_join( fd_ed25519_verifier_new( mem, FD_ED25519_VERIFIER_CACHE_OFF, 0UL ) );
  FD_TEST( v && fd_ed25519_verifier_attach_lanes( v, lanes ) );

  uchar keys[8][32], signatures[8][64], secret[32] = {0};
  uchar const * msgs[8];
  uchar const * sigs[8];
  uchar const * pubs[8];
  ulong sizes[8];
  ulong n = 0UL;
  for( ulong k=0UL; k<256UL && n<8UL; k++ ) {
    secret[0] = (uchar)k;
    fd_ed25519_public_from_private( keys[n], secret, sha );
    ulong hash = fd_hash( 1234UL, keys[n], 32UL );
    if( (hash&1UL) || !(hash&(1UL<<16)) ) continue;
    msgs[n] = keys[n];
    sizes[n] = 32UL;
    pubs[n] = keys[n];
    sigs[n] = fd_ed25519_sign( signatures[n], msgs[n], sizes[n], pubs[n], secret, sha );
    FD_TEST( fd_ed25519_verify( msgs[n], sizes[n], sigs[n], pubs[n], sha )==FD_ED25519_SUCCESS );
    fd_ed25519_lane_cache_offer( writer, pubs[n] );
    FD_TEST( !fd_ed25519_verifier_has_lanes( v, pubs[n] ) );
    fd_ed25519_lane_cache_offer( writer, pubs[n] );
    n++;
  }
  FD_TEST( n==8UL && !writer->wait_cnt );
  for( ulong j=0UL; j<n; j++ ) FD_TEST( fd_ed25519_verifier_has_lanes( v, pubs[j] ) );

  int results[8];
  fd_ed25519_verifier_verify_sigs( v, msgs, sizes, sigs, pubs, results, n );
  for( ulong j=0UL; j<n; j++ ) FD_TEST( results[j]==FD_ED25519_SUCCESS );
  uchar small[32] = {1};
  pubs[0] = small;
  signatures[1][63] |= 0x80;
  sizes[2]--;
  fd_ed25519_verifier_verify_sigs( v, msgs, sizes, sigs, pubs, results, n );
  FD_TEST( results[0]==FD_ED25519_ERR_PUBKEY && results[1]==FD_ED25519_ERR_SIG && results[2]==FD_ED25519_ERR_MSG );
  for( ulong j=0UL; j<n; j++ ) FD_TEST( results[j]==fd_ed25519_verify( msgs[j], sizes[j], sigs[j], pubs[j], sha ) );
  FD_TEST( fd_ed25519_verifier_delete( fd_ed25519_verifier_leave( v ) )==mem );
  free( mem );
  free( lanes );
}
#endif

/* fd_ed25519_sign with a public key that is not [a]B */
static void
sign_for( fd_sha512_t * sha,
          uchar       sig[ 64 ],
          uchar const msg[],
          ulong       msg_sz,
          uchar const pubkey[ 32 ],
          uchar const secret[ 32 ] ) {
  uchar az[ 64 ], a[ 32 ], k[ 64 ], r[ 64 ];
  fd_ed25519_sign( sig, msg, msg_sz, pubkey, secret, sha ); /* R depends on secret and msg only */
  fd_sha512_hash( secret, 32UL, az );
  memcpy( a, az, 32UL ); a[ 0 ] &= 0xf8U; a[ 31 ] = (uchar)( ( a[ 31 ]&0x7fU )|0x40U );
  fd_sha512_fini( fd_sha512_append( fd_sha512_append( fd_sha512_init( sha ), az+32, 32UL ), msg, msg_sz ), r );
  fd_sha512_fini( fd_sha512_append( fd_sha512_append( fd_sha512_append( fd_sha512_init( sha ), sig, 32UL ), pubkey, 32UL ), msg, msg_sz ), k );
  fd_curve25519_scalar_reduce( r, r );
  fd_curve25519_scalar_reduce( k, k );
  fd_curve25519_scalar_muladd( sig+32, k, a, r );
}

static uchar many_pub [ MANY_KEY_CNT ][ 32 ];
static uchar many_priv[ MANY_KEY_CNT ][ 32 ];

static void
make_many( fd_rng_t * rng ) {
  for( ulong k=0UL; k<MANY_KEY_CNT; k++ ) {
    for( ulong b=0UL; b<32UL; b++ ) many_priv[ k ][ b ] = fd_rng_uchar( rng );
    fd_ed25519_public_from_private( many_pub[ k ], many_priv[ k ], sha );
    if( IS_MIXED( k ) ) key_add_small( many_pub[ k ], 1UL+(k>>2)%7UL );
  }
}

struct repeated_arg {
  ulong  seed;
  ulong  iter;
  void * lanes;
  ulong  cache_ent_cnt;
};
typedef struct repeated_arg repeated_arg_t;

static void *
run_repeated( void * _arg ) {
  repeated_arg_t const * arg = _arg;
  ulong cache_ent_cnt = arg->cache_ent_cnt;
  fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, (uint)arg->seed, 0UL ) );
  fd_sha512_t _sha2[ 1 ]; fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha2 ) );
  void * mem = aligned_alloc( fd_ed25519_verifier_align(), fd_ed25519_verifier_footprint( cache_ent_cnt ) );
  fd_ed25519_verifier_t * v = fd_ed25519_verifier_join( fd_ed25519_verifier_new( mem, cache_ent_cnt, fd_rng_ulong( rng ) ) );
  FD_TEST( v );
  if( arg->lanes ) FD_TEST( fd_ed25519_verifier_attach_lanes( v, arg->lanes )==v );

  ulong code_cnt[ 4 ] = {0};
  ulong mixed_cnt[ 2 ] = {0};
  for( ulong rep=0UL; rep<arg->iter; rep++ ) {
    ulong cnt = 1UL+fd_rng_ulong_roll( rng, 8UL );
    item_t it[ 8 ];
    uchar const * msgs[ 8 ]; ulong msg_szs[ 8 ]; uchar const * sigs[ 8 ]; uchar const * pubs[ 8 ];
    int results[ 8 ], mixed[ 8 ];
    for( ulong j=0UL; j<cnt; j++ ) {
      ulong k = fd_rng_uint( rng )&7U ? fd_rng_ulong_roll( rng, 24UL ) : fd_rng_ulong_roll( rng, MANY_KEY_CNT );
      it[ j ].msg_sz = fd_rng_ulong_roll( rng, MSG_MAX+1UL );
      for( ulong b=0UL; b<it[ j ].msg_sz; b++ ) it[ j ].msg[ b ] = fd_rng_uchar( rng );
      memcpy( it[ j ].pub, many_pub[ k ], 32UL );
      sign_for( sha, it[ j ].sig, it[ j ].msg, it[ j ].msg_sz, many_pub[ k ], many_priv[ k ] );
      mixed[ j ] = IS_MIXED( k );
      switch( fd_rng_uint( rng )&31U ) {
      case 0U: corrupt( rng, it[ j ].sig, it[ j ].pub, it[ j ].msg, it[ j ].msg_sz );       break;
      case 1U: it[ j ].sig[ fd_rng_ulong_roll( rng, 64UL ) ] ^= (uchar)( 1U<<( fd_rng_uint( rng )&7U ) ); break; /* any bit of R or S */
      case 2U: memset( it[ j ].sig, 0, 32UL ); it[ j ].sig[ 0 ] = 1;                        break; /* R is the identity */
      case 3U: memcpy( it[ j ].pub, many_pub[ (k+1UL)%MANY_KEY_CNT ], 32UL );               break; /* signed by another key */
      case 4U: memset( it[ j ].sig+32, 0, 32UL );                                           break; /* S is zero */
      case 5U: memset( it[ j ].pub, 0, 32UL );                                              break; /* A is of small order */
      default: break;
      }
      msgs[ j ] = it[ j ].msg; msg_szs[ j ] = it[ j ].msg_sz; sigs[ j ] = it[ j ].sig; pubs[ j ] = it[ j ].pub;
    }
    fd_ed25519_verifier_verify_sigs( v, msgs, msg_szs, sigs, pubs, results, cnt );
    for( ulong j=0UL; j<cnt; j++ ) {
      int expected = fd_ed25519_verify( msgs[ j ], msg_szs[ j ], sigs[ j ], pubs[ j ], sha );
      FD_TEST( results[ j ]==expected );
      code_cnt[ -expected ]++;
      if( mixed[ j ] ) mixed_cnt[ !expected ]++;
    }
  }
  FD_LOG_NOTICE(( "repeated keys, thread %lu: %lu valid, %lu bad signature, %lu bad key, %lu other message; mixed order %lu valid, %lu not", arg->seed,
                  code_cnt[ -FD_ED25519_SUCCESS ], code_cnt[ -FD_ED25519_ERR_SIG ], code_cnt[ -FD_ED25519_ERR_PUBKEY ], code_cnt[ -FD_ED25519_ERR_MSG ],
                  mixed_cnt[ 1 ], mixed_cnt[ 0 ] ));
  FD_TEST( mixed_cnt[ 0 ]>100UL && mixed_cnt[ 1 ]>100UL );
  for( ulong c=0UL; c<4UL; c++ ) FD_TEST( code_cnt[ c ] );
  free( mem );
  return NULL;
}

/* thread_cnt threads share a table for lane_ent_cnt keys.  If it is
   small, tables are replaced all the time while others use them. */
static void
test_repeated( ulong thread_cnt,
               ulong lane_ent_cnt,
               ulong cache_ent_cnt ) {
  FD_LOG_NOTICE(( "repeated keys: %lu threads, tables for %lu keys, cache %ld", thread_cnt, lane_ent_cnt, (long)cache_ent_cnt ));
  void * lanes = lanes_new( lane_ent_cnt );
  pthread_t      thread[ 8 ];
  repeated_arg_t arg   [ 8 ];
  for( ulong t=0UL; t<thread_cnt; t++ ) {
    arg[ t ] = (repeated_arg_t){ .seed = t, .iter = 8000UL, .lanes = lanes, .cache_ent_cnt = cache_ent_cnt };
    FD_TEST( !pthread_create( &thread[ t ], NULL, run_repeated, &arg[ t ] ) );
  }
  for( ulong t=0UL; t<thread_cnt; t++ ) FD_TEST( !pthread_join( thread[ t ], NULL ) );
  free( lanes );
}


/* key_cnt keys that sign in turn, eight at a time */
static void
bench_repeated( fd_rng_t * rng,
                ulong      key_cnt,
                ulong      lane_ent_cnt ) {
  item_t * it = malloc( key_cnt*sizeof(item_t) );
  for( ulong j=0UL; j<key_cnt; j++ ) {
    it[ j ].msg_sz = MSG_MAX;
    for( ulong b=0UL; b<MSG_MAX; b++ ) it[ j ].msg[ b ] = fd_rng_uchar( rng );
    uchar secret[ 32 ];
    for( ulong b=0UL; b<32UL; b++ ) secret[ b ] = fd_rng_uchar( rng );
    fd_ed25519_public_from_private( it[ j ].pub, secret, sha );
    fd_ed25519_sign( it[ j ].sig, it[ j ].msg, MSG_MAX, it[ j ].pub, secret, sha );
  }
  void * mem = aligned_alloc( fd_ed25519_verifier_align(), fd_ed25519_verifier_footprint( FD_ED25519_VERIFIER_CACHE_DEFAULT ) );
  fd_ed25519_verifier_t * v = fd_ed25519_verifier_join( fd_ed25519_verifier_new( mem, FD_ED25519_VERIFIER_CACHE_DEFAULT, 0UL ) );
  void * lanes = lanes_new( lane_ent_cnt );
  if( lanes ) FD_TEST( fd_ed25519_verifier_attach_lanes( v, lanes ) );
  ulong iter = 0UL;
  long  dt   = 0L;
  for( ulong rep=0UL; iter<16000UL; rep++ ) {
    if( rep==8UL ) { iter = 0UL; dt = -fd_log_wallclock(); }
    for( ulong i=0UL; i<key_cnt; i+=8UL ) {
      uchar const * msgs[ 8 ]; ulong msg_szs[ 8 ]; uchar const * sigs[ 8 ]; uchar const * pubs[ 8 ]; int results[ 8 ];
      for( ulong j=0UL; j<8UL; j++ ) { msgs[ j ] = it[ i+j ].msg; msg_szs[ j ] = MSG_MAX; sigs[ j ] = it[ i+j ].sig; pubs[ j ] = it[ i+j ].pub; }
      fd_ed25519_verifier_verify_sigs( v, msgs, msg_szs, sigs, pubs, results, 8UL );
      for( ulong j=0UL; j<8UL; j++ ) FD_TEST( results[ j ]==FD_ED25519_SUCCESS );
    }
    iter += rep>=8UL ? key_cnt : 0UL;
  }
  dt += fd_log_wallclock();
  FD_LOG_NOTICE(( "%4lu keys in turn, %s tables: %5.2f us per signature", key_cnt, lane_ent_cnt ? "with" : "without", (double)dt/1e3/(double)iter ));
  free( lanes );
  free( mem );
  free( it );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0U, 0UL ) );
  sha = fd_sha512_join( fd_sha512_new( _sha ) );

  for( ulong k=0UL; k<KEY_CNT; k++ ) {
    for( ulong b=0UL; b<32UL; b++ ) priv[ k ][ b ] = fd_rng_uchar( rng );
    fd_ed25519_public_from_private( pub[ k ], priv[ k ], sha );
  }
  make_items( rng );

  FD_TEST( !fd_ed25519_verifier_footprint( 3UL ) );
  FD_TEST( !fd_ed25519_verifier_footprint( 1000UL ) );
  FD_TEST( fd_ed25519_verifier_footprint( FD_ED25519_VERIFIER_CACHE_OFF )<fd_ed25519_verifier_footprint( FD_ED25519_VERIFIER_CACHE_DEFAULT ) );

  test_verifier( rng, FD_ED25519_VERIFIER_CACHE_DEFAULT, NULL );
  test_verifier( rng, FD_ED25519_VERIFIER_CACHE_OFF,     NULL );
  test_verifier( rng, 16UL,                              NULL );
  void * lanes = lanes_new( 1024UL );
  test_verifier( rng, FD_ED25519_VERIFIER_CACHE_DEFAULT, lanes );
  free( lanes );
#if defined(FD_ED25519_CRC_IMPL_AVX512)
  test_lane_placement();
#endif
  make_many( rng );
  test_repeated( 1UL, 2048UL, FD_ED25519_VERIFIER_CACHE_DEFAULT );
  test_repeated( 1UL, 0UL,    FD_ED25519_VERIFIER_CACHE_OFF     );
  test_repeated( 4UL, 2048UL, FD_ED25519_VERIFIER_CACHE_DEFAULT );
  test_repeated( 4UL, 16UL,   FD_ED25519_VERIFIER_CACHE_OFF     );
  test_repeated( 4UL, 4UL,    16UL                              );
  bench_repeated( rng, 64UL,  0UL    );
  bench_repeated( rng, 8UL,   2048UL );
  bench_repeated( rng, 64UL,  2048UL );
  bench_repeated( rng, 512UL, 2048UL );

  fd_sha512_delete( fd_sha512_leave( sha ) );
  fd_rng_delete( fd_rng_leave( rng ) );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
