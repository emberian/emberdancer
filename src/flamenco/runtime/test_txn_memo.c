/* What tiles know of a transaction before its turn: that it is the same
   as what the runtime works out, and that nobody gets anything else
   while indices are used again. */

#include "fd_runtime.h"
#include "fd_executor.h"
#include "fd_alut.h"
#include "../../ballet/blake3/fd_blake3.h"
#include <pthread.h>

/* The message hash as it was computed before there were batches */
static void
hash_ref( fd_txn_p_t const * txn_p,
          fd_hash_t *        out ) {
  static fd_blake3_t b3[ 1 ];
  fd_blake3_init( b3 );
  fd_blake3_append( b3, "solana-tx-message-v1", 20UL );
  fd_blake3_append( b3, txn_p->payload+TXN( txn_p )->message_off, fd_txn_msg_sz( TXN( txn_p ), (ulong)txn_p->payload_sz ) );
  fd_blake3_fini( b3, out );
}

#define TXNS (17UL)
static fd_txn_p_t g_txn[ TXNS ];

/* Not a transaction, but what the hash looks at: msg_sz bytes behind
   one signature */
static void
txn_make( fd_txn_p_t * txn_p,
          ulong        msg_sz,
          fd_rng_t *   rng ) {
  FD_TEST( 65UL+msg_sz<=FD_TXN_MTU );
  fd_txn_t * txn = TXN( txn_p );
  memset( txn, 0, sizeof(fd_txn_t) );
  txn->transaction_version = FD_TXN_V0;
  txn->signature_cnt       = 1;
  txn->signature_off       = 1;
  txn->message_off         = 65;
  txn_p->payload_sz        = (ushort)( 65UL+msg_sz );
  for( ulong i=0UL; i<65UL+msg_sz; i++ ) txn_p->payload[ i ] = fd_rng_uchar( rng );
}

static void
test_msg_hash( fd_rng_t * rng ) {
  /* With the prefix of 20 bytes these are around all edges of blocks and
     chunks, up to four chunks */
  static ulong const edge[] = { 0UL, 1UL, 43UL, 44UL, 45UL, 107UL, 108UL, 109UL, 1003UL, 1004UL, 1005UL, 1067UL, 1068UL, 1069UL, 1167UL, 2027UL, 2028UL, 2029UL, 3052UL, 3053UL, 4031UL };
# define EDGES (sizeof(edge)/sizeof(edge[0]))
  fd_txn_p_t const * txn [ TXNS ];
  fd_hash_t          want[ TXNS ];
  fd_hash_t          got [ TXNS ];
  ulong              all = 0UL;
  for( ulong round=0UL; round<400UL; round++ ) {
    ulong cnt = 1UL+fd_rng_ulong_roll( rng, TXNS );
    for( ulong i=0UL; i<cnt; i++ ) {
      ulong n  = all++;
      ulong sz = n<=1232UL ? n : fd_rng_uint_roll( rng, 2U ) ? edge[ fd_rng_ulong_roll( rng, EDGES ) ] : fd_rng_ulong_roll( rng, 1232UL );
      txn_make( &g_txn[ i ], sz, rng );
      txn[ i ] = &g_txn[ i ];
      hash_ref( txn[ i ], &want[ i ] );
    }
    memset( got, 0, sizeof(got) );
    fd_executor_txn_msg_hash_batch( txn, cnt, got );
    for( ulong i=0UL; i<cnt; i++ ) {
      FD_TEST( fd_hash_eq( &got[ i ], &want[ i ] ) );
      fd_txn_in_t in = { .txn = txn[ i ] };
      fd_hash_t   one[ 1 ];
      FD_TEST( !fd_executor_txn_msg_hash( &in, one ) );
      FD_TEST( fd_hash_eq( one, &want[ i ] ) );
    }
  }
  FD_TEST( all>1233UL ); /* every size of a message of 1232 bytes and less was there */
}

static void
test_uses( fd_rng_t * rng ) {
  static fd_txn_memo_t memo[ 3 ];
  fd_acct_addr_t alt[ FD_TXN_ALT_ADDR_MAX+1UL ];
  fd_acct_addr_t got[ FD_TXN_ALT_ADDR_MAX+1UL ];
  for( ulong i=0UL; i<sizeof(alt); i++ ) ((uchar *)alt)[ i ] = fd_rng_uchar( rng );
  fd_hash_t h[ 3 ], g[ 1 ];

  /* Nothing is known of nothing */
  fd_txn_memo_ref_t none = {0};
  fd_txn_memo_ref_t zero = { .memo=memo };
  FD_TEST( !fd_txn_memo_hash_wanted( none ) && !fd_txn_memo_hash_get( none, g ) && !fd_txn_memo_alt_get( none, 1UL, 1UL, got ) );
  FD_TEST( !fd_txn_memo_hash_wanted( zero ) && !fd_txn_memo_hash_get( zero, g ) && !fd_txn_memo_alt_get( zero, 0UL, 1UL, got ) );
  fd_txn_memo_hash_put( none, h ); fd_txn_memo_hash_put( zero, h );
  FD_TEST( !memo->hash_tag );

  /* A batch fills those that are wanted, and no others */
  fd_txn_p_t const * txn[ 3 ];
  fd_txn_memo_ref_t  ref[ 3 ];
  for( ulong i=0UL; i<3UL; i++ ) {
    txn_make( &g_txn[ i ], 100UL+600UL*i, rng );
    txn[ i ] = &g_txn[ i ];
    hash_ref( txn[ i ], &h[ i ] );
    ref[ i ] = (fd_txn_memo_ref_t){ .memo=memo+i, .seq=10UL+i };
    fd_txn_memo_begin( memo+i, 10UL+i, alt, i*( FD_TXN_ALT_ADDR_MAX/2UL ), 1000UL );
    FD_TEST( fd_txn_memo_hash_wanted( ref[ i ] ) && !fd_txn_memo_hash_get( ref[ i ], g ) );
  }
  ref[ 1 ].seq--; /* an earlier use */
  fd_executor_txn_memo_hash( txn, ref, 3UL );
  FD_TEST( !fd_txn_memo_hash_get( ref[ 1 ], g ) );
  ref[ 1 ].seq++;
  FD_TEST( fd_txn_memo_hash_wanted( ref[ 1 ] ) );
  for( ulong i=0UL; i<3UL; i+=2UL ) {
    FD_TEST( !fd_txn_memo_hash_wanted( ref[ i ] ) && fd_txn_memo_hash_get( ref[ i ], g ) && fd_hash_eq( g, &h[ i ] ) );
    fd_txn_memo_hash_put( ref[ i ], &h[ 1 ] ); /* there is one */
    fd_txn_in_t in = { .txn=txn[ i ], .memo=ref[ i ] };
    memset( g, 0, sizeof(g) );
    FD_TEST( fd_executor_txn_msg_hash( &in, g ) && fd_hash_eq( g, &h[ i ] ) );
  }

  /* Addresses: the right number of them, up to the right slot */
  ulong half = FD_TXN_ALT_ADDR_MAX/2UL;
  FD_TEST( !fd_txn_memo_alt_get( ref[ 0 ], 1UL, 0UL, got ) );
  FD_TEST(  fd_txn_memo_alt_get( ref[ 1 ], 1000UL, half, got ) && !memcmp( got, alt, half*32UL ) );
  FD_TEST( !fd_txn_memo_alt_get( ref[ 1 ], 1001UL, half,     got ) );
  FD_TEST( !fd_txn_memo_alt_get( ref[ 1 ], 1000UL, half-1UL, got ) );
  ref[ 1 ].seq++;
  FD_TEST( !fd_txn_memo_alt_get( ref[ 1 ], 1000UL, half,     got ) );
  fd_txn_memo_begin( memo, 20UL, alt, FD_TXN_ALT_ADDR_MAX, 5UL );
  ref[ 0 ].seq = 20UL;
  FD_TEST( fd_txn_memo_alt_get( ref[ 0 ], 5UL, FD_TXN_ALT_ADDR_MAX, got ) && !memcmp( got, alt, FD_TXN_ALT_ADDR_MAX*32UL ) );
  FD_TEST( fd_txn_memo_hash_wanted( ref[ 0 ] ) );

  /* A tile that is still writing the hash of an earlier use: the next
     one has addresses but no hash, and the one after it has both */
  memo->hash_tag = FD_TXN_MEMO_HASH_TAG( 20UL, FD_TXN_MEMO_HASH_BUSY );
  fd_txn_memo_begin( memo, 21UL, alt+1, 7UL, 5UL );
  ref[ 0 ].seq = 21UL;
  FD_TEST( !fd_txn_memo_hash_wanted( ref[ 0 ] ) );
  fd_txn_memo_hash_put( ref[ 0 ], &h[ 0 ] );
  FD_TEST( !fd_txn_memo_hash_get( ref[ 0 ], g ) );
  FD_TEST( fd_txn_memo_alt_get( ref[ 0 ], 5UL, 7UL, got ) && !memcmp( got, alt+1, 7UL*32UL ) );
  FD_TEST( memo->hash_tag==FD_TXN_MEMO_HASH_TAG( 20UL, FD_TXN_MEMO_HASH_BUSY ) );
  memo->hash_tag = FD_TXN_MEMO_HASH_TAG( 20UL, FD_TXN_MEMO_HASH_READY );
  FD_TEST( !fd_txn_memo_hash_get( ref[ 0 ], g ) );
  fd_txn_memo_begin( memo, 22UL, NULL, 0UL, 0UL );
  ref[ 0 ].seq = 22UL;
  fd_txn_memo_hash_put( ref[ 0 ], &h[ 2 ] );
  FD_TEST( fd_txn_memo_hash_get( ref[ 0 ], g ) && fd_hash_eq( g, &h[ 2 ] ) );

  /* ULONG_MAX would have the same tag as the last valid generation. */
  fd_txn_memo_ref_t last  = { memo, FD_TXN_MEMO_SEQ_MAX };
  fd_txn_memo_ref_t alias = { memo, ULONG_MAX };
  fd_txn_memo_begin( memo, last.seq, alt, 1UL, 5UL );
  FD_TEST( fd_txn_memo_hash_wanted( last ) && !fd_txn_memo_hash_wanted( alias ) );
  fd_txn_memo_hash_put( alias, h+1 );
  FD_TEST( fd_txn_memo_hash_wanted( last ) );
  fd_txn_memo_hash_put( last, h );
  FD_TEST( fd_txn_memo_hash_get( last, g ) && fd_hash_eq( g, h ) );
  FD_TEST( !fd_txn_memo_hash_get( alias, g ) );
  FD_TEST( fd_txn_memo_alt_get( last, 5UL, 1UL, got ) && !memcmp( got, alt, sizeof(*alt) ) );
  memo->alt_cnt = FD_TXN_ALT_ADDR_MAX+1UL;
  FD_TEST( !fd_txn_memo_alt_get( last, 5UL, memo->alt_cnt, got ) );
  memo->alt_cnt = 1UL;
  memo->seq     = alias.seq;
  FD_TEST( !fd_txn_memo_alt_get( alias, 5UL, 1UL, got ) );
  fd_txn_memo_begin( memo, FD_TXN_MEMO_SEQ_MAX+1UL, alt, 1UL, 5UL );
  FD_TEST( !memo->seq && !fd_txn_memo_hash_get( last, g ) );
  fd_txn_memo_begin( memo, alias.seq, alt, 1UL, 5UL );
  FD_TEST( !memo->seq && !fd_txn_memo_hash_wanted( last ) );
}

/* One thread uses a memo again and again, and the others put and get for
   the use that they last heard of, which may be long over.  What belongs
   to a use follows from its seq, so that a mix of two would show. */

#define RACE_THREADS (4UL)
static fd_txn_memo_t race_memo[ 1 ];
static ulong         race_seq __attribute__((aligned(128)));
static int           race_stop;
static ulong         race_hash_cnt, race_alt_cnt;

static ulong race_word( ulong seq, ulong i ) { return fd_ulong_hash( 64UL*seq+i ); }

static void *
race_thread( void * arg ) {
  (void)arg;
  ulong hash_cnt = 0UL, alt_cnt = 0UL;
  while( !__atomic_load_n( &race_stop, __ATOMIC_RELAXED ) ) {
    ulong seq = __atomic_load_n( &race_seq, __ATOMIC_ACQUIRE );
    if( FD_UNLIKELY( !seq ) ) continue;
    fd_txn_memo_ref_t ref = { .memo=race_memo, .seq=seq };
    for( ulong k=0UL; k<4UL; k++ ) {
      fd_hash_t h[ 1 ];
      if( fd_txn_memo_hash_get( ref, h ) ) {
        for( ulong i=0UL; i<4UL; i++ ) FD_TEST( h->ul[ i ]==race_word( seq, i ) );
        hash_cnt++;
      } else {
        for( ulong i=0UL; i<4UL; i++ ) h->ul[ i ] = race_word( seq, i );
        fd_txn_memo_hash_put( ref, h );
      }
      fd_acct_addr_t a[ 8 ];
      ulong cnt = 1UL+(seq&7UL);
      if( fd_txn_memo_alt_get( ref, seq, cnt, a ) ) {
        for( ulong i=0UL; i<4UL*cnt; i++ ) FD_TEST( FD_LOAD( ulong, (uchar const *)a+8UL*i )==race_word( seq, 8UL+i ) );
        alt_cnt++;
      }
    }
  }
  FD_ATOMIC_FETCH_AND_ADD( &race_hash_cnt, hash_cnt );
  FD_ATOMIC_FETCH_AND_ADD( &race_alt_cnt,  alt_cnt  );
  return NULL;
}

static void
test_race( fd_rng_t * rng ) {
  pthread_t thread[ RACE_THREADS ];
  for( ulong t=0UL; t<RACE_THREADS; t++ ) FD_TEST( !pthread_create( &thread[ t ], NULL, race_thread, NULL ) );
  ulong seq = 0UL, given_up = 0UL;
  long  end = fd_log_wallclock()+(long)2e9;
  while( fd_log_wallclock()<end ) {
    seq++;
    ulong w[ 32 ];
    for( ulong i=0UL; i<32UL; i++ ) w[ i ] = race_word( seq, 8UL+i );
    fd_txn_memo_begin( race_memo, seq, fd_type_pun( w ), 1UL+(seq&7UL), seq );
    given_up += (ulong)( __atomic_load_n( &race_memo->hash_tag, __ATOMIC_RELAXED )>>2!=seq );
    __atomic_store_n( &race_seq, seq, __ATOMIC_RELEASE );
    for( ulong n=fd_rng_ulong_roll( rng, 300UL ); n; n-- ) FD_SPIN_PAUSE();
  }
  __atomic_store_n( &race_stop, 1, __ATOMIC_RELAXED );
  for( ulong t=0UL; t<RACE_THREADS; t++ ) FD_TEST( !pthread_join( thread[ t ], NULL ) );
  FD_LOG_NOTICE(( "%lu uses, %lu without a hash because of a late tile; %lu hashes and %lu times addresses read", seq, given_up, race_hash_cnt, race_alt_cnt ));
  FD_TEST( seq>1000UL && race_hash_cnt>1000UL && race_alt_cnt>1000UL );
}

/* fd_alut_slot_max: a table that is active as of the end of block root
   and is deactivated in any block, before or after root, is active in
   every block up to that slot, and cannot be closed there.  Without
   skipped slots it is over right after. */

#define CHAIN_MAX (2048UL)

static void
slot_hashes_at( ulong const *      chain, /* ascending */
                ulong              at,    /* the block, at index at */
                fd_slot_hash_t *   elems,
                fd_slot_hashes_t * view ) {
  view->cnt   = fd_ulong_min( at, FD_SYSVAR_SLOT_HASHES_CAP );
  view->elems = elems;
  for( ulong i=0UL; i<view->cnt; i++ ) elems[ i ].slot = chain[ at-1UL-i ];
}

static void
test_slot_max( fd_rng_t * rng ) {
  static ulong          chain[ CHAIN_MAX ];
  static fd_slot_hash_t elems[ FD_SYSVAR_SLOT_HASHES_CAP ];
  ulong checked = 0UL, over = 0UL;
  for( ulong round=0UL; round<400UL; round++ ) {
    uint skip = (uint)( round&3UL ); /* 0: every slot has a block */
    chain[ 0 ] = 1000UL;
    for( ulong i=1UL; i<CHAIN_MAX; i++ ) chain[ i ] = chain[ i-1UL ]+1UL+( skip && !fd_rng_uint_roll( rng, 4U ) ? fd_rng_ulong_roll( rng, 4UL*skip ) : 0UL );

    ulong root   = 600UL+fd_rng_ulong_roll( rng, 700UL );
    ulong deact  = root-FD_SYSVAR_SLOT_HASHES_CAP+fd_rng_ulong_roll( rng, 700UL );
    ulong d_slot = chain[ deact ];

    /* The table at root */
    uchar data[ FD_LOOKUP_TABLE_META_SIZE ];
    fd_alut_meta_t meta = { .discriminant=FD_ALUT_STATE_DISC_LOOKUP_TABLE, .deactivation_slot=deact<=root ? d_slot : ULONG_MAX };
    FD_TEST( !fd_alut_state_encode( &meta, data, sizeof(data) ) );
    fd_slot_hashes_t view[ 1 ];
    slot_hashes_at( chain, root, elems, view );
    FD_TEST( fd_alut_is_active( &meta, chain[ root ], view ) );
    ulong slot_max = fd_alut_slot_max( data, chain[ root ] );
    FD_TEST( slot_max>=chain[ root ] || deact<root );

    for( ulong b=root+1UL; b<CHAIN_MAX && chain[ b ]<=slot_max+1UL; b++ ) {
      /* As its transactions find it, that is, at the end of the parent */
      meta.deactivation_slot = deact<b ? d_slot : ULONG_MAX;
      slot_hashes_at( chain, b, elems, view );
      int active = fd_alut_is_active( &meta, chain[ b ], view );
      if( FD_LIKELY( chain[ b ]<=slot_max ) ) { FD_TEST( active ); checked++; }
      else if( !skip && deact<=root )         { FD_TEST( !active ); over++; }
    }
  }
  FD_TEST( checked>10000UL && over>10UL );
}

static void
bench_msg_hash( fd_rng_t * rng ) {
  static ulong const size[] = { 200UL, 400UL, 700UL, 1000UL, 1160UL };
  for( ulong s=0UL; s<sizeof(size)/sizeof(size[0]); s++ ) {
    fd_txn_p_t const * txn[ 8 ];
    fd_hash_t          out[ 8 ];
    for( ulong i=0UL; i<8UL; i++ ) { txn_make( &g_txn[ i ], size[ s ], rng ); txn[ i ] = &g_txn[ i ]; }
    ulong iter = 20000UL;
    double ns[ 3 ];
    for( ulong how=0UL; how<3UL; how++ ) {
      double best = 1e30;
      for( ulong rep=0UL; rep<5UL; rep++ ) {
        long dt = -fd_log_wallclock();
        for( ulong n=0UL; n<iter; n++ ) {
          if(      how==0UL ) for( ulong i=0UL; i<8UL; i++ ) hash_ref( txn[ i ], out+i );
          else if( how==1UL ) for( ulong i=0UL; i<8UL; i++ ) fd_executor_txn_msg_hash_batch( txn+i, 1UL, out+i );
          else                fd_executor_txn_msg_hash_batch( txn, 8UL, out );
          FD_COMPILER_UNPREDICTABLE( n );
        }
        dt += fd_log_wallclock();
        best = fd_double_if( (double)dt<best, (double)dt, best );
      }
      ns[ how ] = best/(double)( 8UL*iter );
    }
    FD_LOG_NOTICE(( "message of %4lu bytes: %.0f ns as it was, %.0f ns one by one, %.0f ns in a group of 8", size[ s ], ns[ 0 ], ns[ 1 ], ns[ 2 ] ));
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  int bench = fd_env_strip_cmdline_contains( &argc, &argv, "--bench" );
  fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 7U, 0UL ) );
  test_msg_hash( rng ); FD_LOG_NOTICE(( "OK: msg_hash" ));
  test_uses    ( rng ); FD_LOG_NOTICE(( "OK: uses"     ));
  test_slot_max( rng ); FD_LOG_NOTICE(( "OK: slot_max" ));
  test_race    ( rng ); FD_LOG_NOTICE(( "OK: race"     ));
  if( bench ) bench_msg_hash( rng );
  fd_rng_delete( fd_rng_leave( rng ) );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
