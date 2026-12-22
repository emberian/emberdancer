#define _GNU_SOURCE
#include "fd_exec_par_dag.h"
#include "../../ballet/sha256/fd_sha256.h"

#include <pthread.h>
#include <sched.h>
#include <stdlib.h>
#include <unistd.h>

/* Blocks are generated over integer account ids, so the reference below
   knows which accounts are the same without hashing or comparing
   addresses.  Two transactions conflict if they name a common account
   and at least one of them writes it, or if either is a barrier. */

#define TXN_MAX (16384UL)
#define THR_MAX (16UL)
#define REF_MAX FD_TXN_ACCT_ADDR_MAX
#define CREDIT  (2) /* wr: neither read nor written, only credited */

struct gen_txn {
  uint  acct[ REF_MAX ];
  uchar wr  [ REF_MAX ];
  ulong cnt;
  int   barrier;
};
typedef struct gen_txn gen_txn_t;

static gen_txn_t *          gen;      /* indexed [0,TXN_MAX) */
static fd_exec_wave_txn_t * txns;     /* indexed [0,TXN_MAX) */
static fd_pubkey_t *        key_tab;  /* indexed [0,KEY_MAX) */
#define KEY_MAX (TXN_MAX*REF_MAX)

static void
resolve( void *               ctx,
         ulong                thr_idx,
         ulong                txn_idx,
         fd_exec_wave_txn_t * txn ) {
  (void)ctx; (void)thr_idx;
  gen_txn_t const * g = &gen[ txn_idx ];
  txn->is_barrier = (uchar)g->barrier;
  txn->acct_cnt   = (ushort)g->cnt;
  for( ulong j=0UL; j<g->cnt; j++ ) {
    txn->keys       [ j ] = key_tab[ g->acct[ j ] ];
    txn->is_writable[ j ] = !!g->wr[ j ];
  }
  txn->credit_sync = 0U;
  txn->credit_cnt  = 0U;
  for( ulong j=1UL; j<g->cnt && txn->credit_cnt<FD_EXEC_CREDIT_TXN_MAX; j++ ) {
    if( g->wr[ j ]==CREDIT ) txn->credit[ txn->credit_cnt++ ].acct_idx = (uchar)j;
  }
}

/* Leaves the transactions as the last build filled them, to time the
   DAG alone. */
static void
resolve_nop( void *               ctx,
             ulong                thr_idx,
             ulong                txn_idx,
             fd_exec_wave_txn_t * txn ) {
  (void)ctx; (void)thr_idx; (void)txn_idx; (void)txn;
}

/* Threads ************************************************************/

/* Each helper waits on its own epoch, so that a build on few threads
   leaves the others asleep. */

struct __attribute__((aligned(128))) helper {
  pthread_t thread;
  ulong     epoch __attribute__((aligned(128)));
};
static struct helper       helper[ THR_MAX ];
static fd_exec_par_dag_t * crew_dag; /* NULL to stop */
static ulong               crew_running;

static void *
crew_main( void * arg ) {
  ulong idx  = (ulong)arg;
  ulong seen = 0UL;
  for(;;) {
    for( ulong spin=0UL; __atomic_load_n( &helper[ idx ].epoch, __ATOMIC_ACQUIRE )==seen; spin++ ) {
      if(      spin< 4096UL ) FD_SPIN_PAUSE();
      else if( spin<16384UL ) sched_yield();
      else                    usleep( 50U );
    }
    seen++;
    fd_exec_par_dag_t * dag = crew_dag;
    if( !dag ) return NULL;
    fd_exec_par_dag_work( dag, idx );
    __atomic_fetch_sub( &crew_running, 1UL, __ATOMIC_RELEASE );
  }
}

static void
crew_run( fd_exec_par_dag_t * dag,
          ulong               thr_cnt ) {
  crew_dag     = dag;
  crew_running = thr_cnt-1UL;
  for( ulong i=1UL; i<thr_cnt; i++ ) __atomic_fetch_add( &helper[ i ].epoch, 1UL, __ATOMIC_RELEASE );
  fd_exec_par_dag_work( dag, 0UL );
  while( __atomic_load_n( &crew_running, __ATOMIC_ACQUIRE ) ) sched_yield();
}

/* Reference **********************************************************/

static uint   ref_level[ TXN_MAX ];
static uint * ref_mw; /* highest level+1 of a writer of each account */
static uint * ref_mr; /* and of a reader */

static void
reference_levels( ulong txn_cnt,
                  int   dup_is_barrier ) {
  uint floor_ = 0U; /* highest level+1 of the last barrier */
  uint top    = 0U; /* highest level+1 so far */
  for( ulong t=0UL; t<txn_cnt; t++ ) {
    gen_txn_t const * g = &gen[ t ];
    int barrier = g->barrier;
    if( !barrier && dup_is_barrier ) {
      for( ulong i=0UL; i<g->cnt; i++ ) for( ulong j=0UL; j<i; j++ ) barrier |= g->acct[ i ]==g->acct[ j ];
    }
    uint lvl = floor_;
    if( barrier ) {
      lvl    = top;
      floor_ = lvl+1U;
    } else {
      for( ulong j=0UL; j<g->cnt; j++ ) {
        uint a = g->acct[ j ];
        lvl = fd_uint_max( lvl, ref_mw[ a ] );
        if( !j || g->wr[ j ] ) lvl = fd_uint_max( lvl, ref_mr[ a ] );
      }
      for( ulong j=0UL; j<g->cnt; j++ ) {
        uint a = g->acct[ j ];
        if( !j || g->wr[ j ] ) ref_mw[ a ] = fd_uint_max( ref_mw[ a ], lvl+1U );
        else                   ref_mr[ a ] = fd_uint_max( ref_mr[ a ], lvl+1U );
      }
    }
    ref_level[ t ] = lvl;
    top = fd_uint_max( top, lvl+1U );
  }
  for( ulong t=0UL; t<txn_cnt; t++ ) for( ulong j=0UL; j<gen[ t ].cnt; j++ ) ref_mw[ gen[ t ].acct[ j ] ] = ref_mr[ gen[ t ].acct[ j ] ] = 0U;
}

static int
is_barrier( gen_txn_t const * g,
            int               dup_is_barrier ) {
  if( g->barrier ) return 1;
  if( dup_is_barrier ) for( ulong i=0UL; i<g->cnt; i++ ) for( ulong j=0UL; j<i; j++ ) if( g->acct[ i ]==g->acct[ j ] ) return 1;
  return 0;
}

static int
conflicts( gen_txn_t const * a,
           gen_txn_t const * b ) {
  for( ulong i=0UL; i<a->cnt; i++ ) for( ulong j=0UL; j<b->cnt; j++ ) {
    if( a->acct[ i ]==b->acct[ j ] && ( !i || !j || a->wr[ i ] || b->wr[ j ] ) ) return 1;
  }
  return 0;
}

/* check_dag returns NULL if view is right for the generated block, else
   what is wrong with it.  Small blocks also get their reachability
   compared, pair by pair, with that of the full conflict relation. */

#define CLOSURE_MAX (256UL)

static char const *
check_dag( fd_exec_par_dag_view_t const * view,
           ulong                          txn_cnt,
           int                            dup_is_barrier ) {
  static uint  deg [ TXN_MAX ];
  static uint  last[ TXN_MAX ];
  if( view->txn_cnt!=txn_cnt ) return "txn_cnt";
  memset( deg, 0, txn_cnt*sizeof(uint) );
  ulong edges = 0UL;
  for( ulong p=0UL; p<txn_cnt; p++ ) {
    uint prev = UINT_MAX;
    for( uint e=view->succ_head[ p ]; e!=UINT_MAX; e=view->edge_next[ e ] ) {
      uint s = view->edge_to[ e ];
      if( s<=p || s>=txn_cnt ) return "edge direction";
      if( s>=prev            ) return "edge order or repeat";
      prev = s;
      deg[ s ]++;
      edges++;
      if( !is_barrier( &gen[ p ], dup_is_barrier ) && !is_barrier( &gen[ s ], dup_is_barrier ) && !conflicts( &gen[ p ], &gen[ s ] ) ) return "edge without conflict";
    }
  }
  if( edges!=view->edge_cnt ) return "edge_cnt";
  if( memcmp( deg, view->in_degree, txn_cnt*sizeof(uint) ) ) return "in_degree";

  reference_levels( txn_cnt, dup_is_barrier );
  if( memcmp( ref_level, view->level, txn_cnt*sizeof(uint) ) ) return "level";
  memset( last, 0, txn_cnt*sizeof(uint) );
  ulong level_cnt = 0UL, width = 0UL;
  for( ulong t=0UL; t<txn_cnt; t++ ) {
    level_cnt = fd_ulong_max( level_cnt, ref_level[ t ]+1UL );
    width     = fd_ulong_max( width, ++last[ ref_level[ t ] ] );
  }
  if( level_cnt!=view->level_cnt || width!=view->level_width ) return "level_cnt or level_width";

  if( txn_cnt<=CLOSURE_MAX ) {
    static ulong want[ CLOSURE_MAX ][ CLOSURE_MAX/64UL ];
    static ulong have[ CLOSURE_MAX ][ CLOSURE_MAX/64UL ];
    memset( want, 0, sizeof(want) );
    memset( have, 0, sizeof(have) );
    /* x[ t ] is the set of transactions that t reaches */
    for( ulong t=txn_cnt; t-->0UL; ) {
      int bt = is_barrier( &gen[ t ], dup_is_barrier );
      for( ulong s=t+1UL; s<txn_cnt; s++ ) {
        if( !( bt || is_barrier( &gen[ s ], dup_is_barrier ) || conflicts( &gen[ t ], &gen[ s ] ) ) ) continue;
        want[ t ][ s>>6 ] |= 1UL<<(s&63UL);
        for( ulong w=0UL; w<CLOSURE_MAX/64UL; w++ ) want[ t ][ w ] |= want[ s ][ w ];
      }
      for( uint e=view->succ_head[ t ]; e!=UINT_MAX; e=view->edge_next[ e ] ) {
        uint s = view->edge_to[ e ];
        have[ t ][ s>>6 ] |= 1UL<<(s&63UL);
        for( ulong w=0UL; w<CLOSURE_MAX/64UL; w++ ) have[ t ][ w ] |= have[ s ][ w ];
      }
    }
    if( memcmp( want, have, sizeof(want) ) ) return "reachability";
  }
  return NULL;
}

/* Blocks *************************************************************/

static double zipf_cdf[ 65536 ];

static void
zipf_init( ulong  cnt,
           double s ) {
  double sum = 0.0;
  for( ulong i=0UL; i<cnt; i++ ) { sum += __builtin_pow( (double)(i+1UL), -s ); zipf_cdf[ i ] = sum; }
  for( ulong i=0UL; i<cnt; i++ ) zipf_cdf[ i ] /= sum;
}

static uint
zipf_draw( fd_rng_t * rng,
           ulong      cnt ) {
  double u  = (double)fd_rng_uint( rng )/4294967296.0;
  ulong  lo = 0UL, hi = cnt-1UL;
  while( lo<hi ) { ulong m = (lo+hi)/2UL; if( zipf_cdf[ m ]<u ) lo = m+1UL; else hi = m; }
  return (uint)lo;
}

static ulong
gen_random( fd_rng_t * rng ) {
  /* A third of the blocks are small enough for the reachability check. */
  ulong txn_cnt  = fd_rng_uint_roll( rng, 3U )==0U ? 1UL+fd_rng_uint_roll( rng, 256U ) : 1UL+fd_rng_uint_roll( rng, 1500U );
  ulong acct_cnt = 1UL<<(1U+fd_rng_uint_roll( rng, 15U ));
  ulong ref_max  = 1UL<<fd_rng_uint_roll( rng, 7U );
  if( ref_max>REF_MAX ) ref_max = REF_MAX;
  uint  wr_pct   = fd_rng_uint_roll( rng, 101U );
  uint  bar_ppm  = fd_rng_uint_roll( rng, 4U )==0U ? 1U<<fd_rng_uint_roll( rng, 20U ) : 0U;
  int   allow_dup = fd_rng_uint_roll( rng, 4U )==0U;
  zipf_init( acct_cnt, 0.5+(double)fd_rng_uint_roll( rng, 100U )/60.0 );
  for( ulong t=0UL; t<txn_cnt; t++ ) {
    gen_txn_t * g = &gen[ t ];
    ulong want = 1UL+fd_rng_uint_roll( rng, (uint)ref_max );
    g->cnt     = 0UL;
    g->barrier = fd_rng_uint_roll( rng, 1000000U )<bar_ppm;
    for( ulong j=0UL; j<want; j++ ) {
      uint a = zipf_draw( rng, acct_cnt );
      if( !allow_dup ) {
        int seen = 0;
        for( ulong k=0UL; k<g->cnt; k++ ) seen |= g->acct[ k ]==a;
        if( seen ) continue;
      }
      g->acct[ g->cnt ] = a;
      g->wr  [ g->cnt ] = (uchar)( fd_rng_uint_roll( rng, 100U )<wr_pct );
      g->cnt++;
    }
  }
  return txn_cnt;
}

/* gen_mainnet draws blocks shaped like the replayed mainnet ones: about
   25 accounts of which 9 are written, a few programs and sysvars that
   everybody reads, and hot pools. */

static ulong
gen_mainnet( fd_rng_t * rng,
             ulong      txn_cnt ) {
  ulong acct_cnt = 32768UL;
  zipf_init( acct_cnt, 0.9 );
  for( ulong t=0UL; t<txn_cnt; t++ ) {
    gen_txn_t * g = &gen[ t ];
    g->barrier = 0;
    g->cnt     = 0UL;
    ulong want = 15UL+fd_rng_uint_roll( rng, 21U );
    for( ulong j=0UL; j<want; j++ ) {
      uint a;
      if(      !j                   ) a = (uint)(100000UL+fd_rng_uint_roll( rng, 4U*(uint)txn_cnt ));
      else if( j<6UL                ) a = (uint)(200000UL+fd_rng_uint_roll( rng, 12U ));
      else if( j<want-(want-6UL)/2UL ) a = (uint)(300000UL+t*REF_MAX+j)%(uint)KEY_MAX;
      else                            a = zipf_draw( rng, acct_cnt );
      int seen = 0;
      for( ulong k=0UL; k<g->cnt; k++ ) seen |= g->acct[ k ]==a;
      if( seen ) continue;
      g->acct[ g->cnt ] = a;
      g->wr  [ g->cnt ] = (uchar)( !j || ( j>=6UL && fd_rng_uint_roll( rng, 100U )<45U ) );
      g->cnt++;
    }
  }
  return txn_cnt;
}

static fd_exec_par_dag_view_t *
build( fd_exec_par_dag_t *      dag,
       fd_exec_par_dag_view_t * view,
       ulong                    txn_cnt,
       ulong                    thr_cnt,
       int                      dup_is_barrier ) {
  FD_TEST( fd_exec_par_dag_begin( dag, txns, txn_cnt, dup_is_barrier, resolve, NULL ) );
  crew_run( dag, thr_cnt );
  FD_TEST( fd_exec_par_dag_result( dag, view ) );
  return view;
}

static void
build_and_check( fd_exec_par_dag_t ** dags,
                 ulong                dag_cnt,
                 ulong                txn_cnt,
                 int                  dup_is_barrier,
                 char const *         what ) {
  for( ulong i=0UL; i<dag_cnt; i++ ) {
    ulong                  thr_cnt = 1UL<<i;
    fd_exec_par_dag_view_t view[1];
    char const *           err = check_dag( build( dags[ i ], view, txn_cnt, thr_cnt, dup_is_barrier ), txn_cnt, dup_is_barrier );
    if( FD_UNLIKELY( err ) ) FD_LOG_ERR(( "%s: %lu txns, %lu threads: wrong %s", what, txn_cnt, thr_cnt, err ));
  }
}

static void
set_txn( ulong t,
         ulong cnt ) {
  gen[ t ].cnt     = cnt;
  gen[ t ].barrier = 0;
}

static void
set_ref( ulong t,
         ulong j,
         uint  acct,
         int   wr ) {
  gen[ t ].acct[ j ] = acct;
  gen[ t ].wr  [ j ] = (uchar)wr;
}

static void
test_shapes( fd_exec_par_dag_t ** dags,
             ulong                dag_cnt ) {
  fd_exec_par_dag_view_t view[1];

  build_and_check( dags, dag_cnt, 0UL, 0, "empty" );

  /* 450 transactions of 96 accounts, all different */
  for( ulong t=0UL; t<450UL; t++ ) { set_txn( t, 96UL ); for( ulong j=0UL; j<96UL; j++ ) set_ref( t, j, (uint)(t*96UL+j), 1 ); }
  build_and_check( dags, dag_cnt, 450UL, 1, "wide" );
  build( dags[ 0 ], view, 450UL, 1UL, 1 );
  FD_TEST( view->ref_cnt==43200UL && !view->edge_cnt && view->level_cnt==1UL && view->level_width==450UL );

  /* As many transactions, one account */
  for( ulong t=0UL; t<TXN_MAX; t++ ) { set_txn( t, 1UL ); set_ref( t, 0UL, 7U, 1 ); }
  build( dags[ dag_cnt-1UL ], view, TXN_MAX, 1UL<<(dag_cnt-1UL), 1 );
  FD_TEST( view->level_cnt==TXN_MAX && view->edge_cnt==TXN_MAX-1UL && view->level_width==1UL );
  build_and_check( dags, dag_cnt, 1500UL, 1, "chain" );

  /* A writer, 1000 readers, a writer, 1000 readers, a writer */
  for( ulong t=0UL; t<2003UL; t++ ) { set_txn( t, 2UL ); set_ref( t, 0UL, (uint)(1000UL+t), 1 ); set_ref( t, 1UL, 7U, t%1001UL==0UL ); }
  build_and_check( dags, dag_cnt, 2003UL, 1, "fan" );
  build( dags[ 0 ], view, 2003UL, 1UL, 1 );
  FD_TEST( view->level_cnt==5UL && view->edge_cnt==4000UL && view->in_degree[ 1001 ]==1000U && view->in_degree[ 2002 ]==1000U );

  /* Two transactions that share many accounts have one edge */
  for( ulong t=0UL; t<100UL; t++ ) { set_txn( t, 96UL ); for( ulong j=0UL; j<96UL; j++ ) set_ref( t, j, (uint)j, 1 ); }
  build_and_check( dags, dag_cnt, 100UL, 1, "same accounts" );
  build( dags[ 0 ], view, 100UL, 1UL, 1 );
  FD_TEST( view->edge_cnt==99UL );

  /* Every way for a transaction to name an account twice, between a
     writer, a reader and a writer of that account */
  for( uint m=0U; m<4U; m++ ) {
    for( ulong t=0UL; t<5UL; t++ ) { set_txn( t, 2UL ); set_ref( t, 0UL, (uint)(1000UL+t), 1 ); set_ref( t, 1UL, 7U, t==0UL || t==4UL ); }
    set_txn( 2UL, 3UL );
    set_ref( 2UL, 1UL, 7U, (int)(m&1U) );
    set_ref( 2UL, 2UL, 7U, (int)(m>>1) );
    build_and_check( dags, dag_cnt, 5UL, 0, "repeat merged" );
    build( dags[ 0 ], view, 5UL, 1UL, 0 );
    FD_TEST( view->dup_cnt==1UL && view->ref_cnt==10UL && view->level[ 2 ]==( m ? 2U : 1U ) );
    build_and_check( dags, dag_cnt, 5UL, 1, "repeat as barrier" );
    build( dags[ 0 ], view, 5UL, 1UL, 1 );
    FD_TEST( txns[ 2 ].is_barrier && view->level[ 2 ]==2U );
  }

  /* Barriers first, last and next to each other */
  for( ulong t=0UL; t<200UL; t++ ) { set_txn( t, 2UL ); set_ref( t, 0UL, (uint)(1000UL+t), 1 ); set_ref( t, 1UL, (uint)(t%5UL), t%3UL==0UL ); }
  gen[ 0 ].barrier = gen[ 63 ].barrier = gen[ 64 ].barrier = gen[ 65 ].barrier = gen[ 130 ].barrier = gen[ 199 ].barrier = 1;
  build_and_check( dags, dag_cnt, 200UL, 1, "barriers" );
  for( ulong t=0UL; t<200UL; t++ ) gen[ t ].barrier = 1;
  build_and_check( dags, dag_cnt, 200UL, 1, "only barriers" );
}

/* Credits of an account do not conflict with each other and do with any
   other use.  The builder may order more pairs than that, so this checks
   that every conflicting pair is ordered, that creditors alone are not,
   and that whoever uses an account otherwise after a credit is told. */

static void
test_credit( fd_exec_par_dag_t ** dags,
             ulong                dag_cnt,
             fd_rng_t *           rng ) {
  fd_exec_par_dag_view_t view[1];

  for( ulong t=0UL; t<1000UL; t++ ) { set_txn( t, 3UL ); set_ref( t, 0UL, (uint)(1000UL+t), 1 ); set_ref( t, 1UL, (uint)(t%8UL), CREDIT ); set_ref( t, 2UL, (uint)(8UL+t%8UL), CREDIT ); }
  for( ulong i=0UL; i<dag_cnt; i++ ) {
    build( dags[ i ], view, 1000UL, 1UL<<i, 1 );
    FD_TEST( view->level_cnt==1UL && !view->edge_cnt && view->level_width==1000UL );
  }

  /* 100 credits, a reader, 100 credits, a writer, 100 credits */
  for( ulong t=0UL; t<302UL; t++ ) { set_txn( t, 2UL ); set_ref( t, 0UL, (uint)(1000UL+t), 1 ); set_ref( t, 1UL, 7U, t==100UL ? 0 : t==201UL ? 1 : CREDIT ); }
  for( ulong i=0UL; i<dag_cnt; i++ ) {
    build( dags[ i ], view, 302UL, 1UL<<i, 1 );
    FD_TEST( view->level_cnt==5UL && view->edge_cnt==400UL && view->level_width==100UL );
    for( ulong t=0UL; t<302UL; t++ ) FD_TEST( txns[ t ].credit_sync==( t==100UL || t==201UL ) );
  }

  ulong pairs = 0UL, free_pairs = 0UL;
  for( ulong iter=0UL; iter<400UL; iter++ ) {
    ulong txn_cnt = 2UL+fd_rng_ulong_roll( rng, 255UL );
    uint  credit  = fd_rng_uint_roll( rng, 101U );
    for( ulong t=0UL; t<txn_cnt; t++ ) {
      set_txn( t, 1UL+fd_rng_ulong_roll( rng, 4UL ) );
      gen[ t ].barrier = fd_rng_uint_roll( rng, 100U )==0U;
      set_ref( t, 0UL, (uint)(1000UL+t), 1 );
      for( ulong j=1UL; j<gen[ t ].cnt; j++ ) set_ref( t, j, (uint)(10UL*j+fd_rng_ulong_roll( rng, 10UL )), fd_rng_uint_roll( rng, 100U )<credit ? CREDIT : (int)fd_rng_uint_roll( rng, 2U ) );
    }
    build( dags[ iter%dag_cnt ], view, txn_cnt, 1UL<<(iter%dag_cnt), 1 );
    static ulong have[ CLOSURE_MAX ][ CLOSURE_MAX/64UL ];
    memset( have, 0, sizeof(have) );
    for( ulong t=txn_cnt; t-->0UL; ) {
      for( uint e=view->succ_head[ t ]; e!=UINT_MAX; e=view->edge_next[ e ] ) {
        uint s = view->edge_to[ e ];
        FD_TEST( s>t );
        have[ t ][ s>>6 ] |= 1UL<<(s&63UL);
        for( ulong w=0UL; w<CLOSURE_MAX/64UL; w++ ) have[ t ][ w ] |= have[ s ][ w ];
      }
      int sync = 0;
      for( ulong s=0UL; s<txn_cnt; s++ ) {
        if( s==t ) continue;
        int clash = gen[ t ].barrier || gen[ s ].barrier;
        for( ulong i=1UL; i<gen[ t ].cnt; i++ ) for( ulong j=1UL; j<gen[ s ].cnt; j++ ) {
          if( gen[ t ].acct[ i ]!=gen[ s ].acct[ j ] ) continue;
          int a = gen[ t ].wr[ i ], b = gen[ s ].wr[ j ];
          clash |= a!=b || a==1;
          sync  |= s<t && b==CREDIT && a!=CREDIT && !gen[ s ].barrier;
        }
        if( s<t ) continue;
        pairs++;
        int ordered = (int)( ( have[ t ][ s>>6 ]>>(s&63UL) ) & 1UL );
        if( clash ) FD_TEST( ordered );
        else        free_pairs += !ordered;
      }
      if( !gen[ t ].barrier ) FD_TEST( txns[ t ].credit_sync==sync );
    }
  }
  FD_TEST( free_pairs );
  FD_LOG_NOTICE(( "credits: %lu pairs checked, %lu free to run side by side", pairs, free_pairs ));
}

/* The checks above are worth something only if they notice a wrong DAG. */

static void
test_checker( fd_exec_par_dag_t * dag,
              fd_rng_t *          rng ) {
  ulong caught = 0UL, tried = 0UL;
  while( tried<200UL ) {
    ulong                  txn_cnt = fd_ulong_min( gen_random( rng ), CLOSURE_MAX );
    fd_exec_par_dag_view_t view[1];
    build( dag, view, txn_cnt, 1UL, 0 );
    if( !view->edge_cnt ) continue;
    tried++;
    /* Drop one edge, with its in_degree, so only level or reachability
       can tell.  Not every edge is needed for either. */
    ulong p;
    do p = fd_rng_ulong_roll( rng, txn_cnt ); while( view->succ_head[ p ]==UINT_MAX );
    uint e = view->succ_head[ p ];
    view->succ_head[ p ] = view->edge_next[ e ];
    view->in_degree[ view->edge_to[ e ] ]--;
    view->edge_cnt--;
    caught += !!check_dag( view, txn_cnt, 0 );
  }
  FD_LOG_NOTICE(( "checker rejects %lu of %lu DAGs with one edge removed", caught, tried ));
  FD_TEST( caught>tried/2UL );
}

static void
test_cpi_scan( fd_exec_par_dag_t * dag ) {
  static fd_txn_p_t ptx[ 3 ];
  memset( ptx, 0, sizeof(ptx) );
  /* Accounts 1 and 2 are top-level programs, 3 and 4 are only read, 5 is
     written here and read there, 6 only written. */
  for( ulong t=0UL; t<3UL; t++ ) { TXN( &ptx[ t ] )->instr_cnt = 1; TXN( &ptx[ t ] )->instr[ 0 ].program_id = 1; }
  set_txn( 0UL, 5UL ); set_ref( 0UL, 0UL, 10U, 1 ); set_ref( 0UL, 1UL, 1U, 0 ); set_ref( 0UL, 2UL, 3U, 0 ); set_ref( 0UL, 3UL, 5U, 1 ); set_ref( 0UL, 4UL, 2U, 0 );
  set_txn( 1UL, 4UL ); set_ref( 1UL, 0UL, 11U, 1 ); set_ref( 1UL, 1UL, 2U, 0 ); set_ref( 1UL, 2UL, 3U, 0 ); set_ref( 1UL, 3UL, 4U, 0 );
  set_txn( 2UL, 4UL ); set_ref( 2UL, 0UL, 12U, 1 ); set_ref( 2UL, 1UL, 1U, 0 ); set_ref( 2UL, 2UL, 5U, 0 ); set_ref( 2UL, 3UL, 6U, 1 );
  fd_exec_cpi_scan_t *   scan = fd_exec_cpi_scan_new();
  fd_exec_par_dag_ro_t   out[ 16 ];
  fd_exec_par_dag_view_t view[1];
  FD_TEST( scan );
  build( dag, view, 3UL, 1UL, 1 );
  ulong cnt = fd_exec_scan_cpi_callees( scan, dag, ptx, out, 16UL );
  FD_TEST( cnt==3UL );
  uint got = 0U;
  for( ulong i=0UL; i<cnt; i++ ) got |= 1U<<gen[ out[ i ].txn_idx ].acct[ out[ i ].key_idx ];
  FD_TEST( got==((1U<<3)|(1U<<4)|(1U<<5)) );
  build( dag, view, 3UL, 1UL, 1 );
  FD_TEST( !fd_exec_scan_cpi_callees( scan, dag, ptx, out, 16UL ) ); /* remembered */
  for( ulong i=0UL; i<64UL; i++ ) cnt = fd_exec_scan_cpi_callees( scan, dag, ptx, out, 16UL )|(i ? cnt : 0UL);
  FD_TEST( cnt==3UL ); /* and forgotten after a while */
  fd_exec_cpi_scan_delete( scan );
}

/* Best and median time of a build, per transaction.  The best is what
   the threads achieve when none of them loses its CPU. */

static int
cmp_long( void const * a,
          void const * b ) {
  long x = *(long const *)a, y = *(long const *)b;
  return (x>y)-(x<y);
}

static void
bench( fd_exec_par_dag_t ** dags,
       ulong                dag_cnt,
       fd_rng_t *           rng,
       ulong                txn_cnt ) {
  gen_mainnet( rng, txn_cnt );
  for( ulong i=0UL; i<dag_cnt; i++ ) {
    ulong                  thr_cnt = 1UL<<i;
    fd_exec_par_dag_view_t view[1];
    char const *           err = check_dag( build( dags[ i ], view, txn_cnt, thr_cnt, 1 ), txn_cnt, 1 );
    if( FD_UNLIKELY( err ) ) FD_LOG_ERR(( "bench block: wrong %s", err ));
    static long dt[ 501 ];
    for( ulong r=0UL; r<501UL; r++ ) {
      long t0 = fd_log_wallclock();
      FD_TEST( fd_exec_par_dag_begin( dags[ i ], txns, txn_cnt, 1, resolve_nop, NULL ) );
      crew_run( dags[ i ], thr_cnt );
      dt[ r ] = fd_log_wallclock()-t0;
    }
    qsort( dt, 501UL, sizeof(long), cmp_long );
    FD_LOG_NOTICE(( "bench: %5lu txns %6.1f refs/txn %5.2f edges/txn %4lu levels, %2lu threads: best %6.1f ns/txn, median %6.1f ns/txn",
                    txn_cnt, (double)view->ref_cnt/(double)txn_cnt, (double)view->edge_cnt/(double)txn_cnt, view->level_cnt, thr_cnt,
                    (double)dt[ 0 ]/(double)txn_cnt, (double)dt[ 250 ]/(double)txn_cnt ));
  }
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  ulong block_cnt = fd_env_strip_cmdline_ulong( &argc, &argv, "--blocks",  NULL, 5000UL );
  uint  seed      = fd_env_strip_cmdline_uint ( &argc, &argv, "--seed",    NULL, 0U     );
  int   do_bench  = fd_env_strip_cmdline_int  ( &argc, &argv, "--bench",   NULL, 1      );
  ulong dag_cnt   = 1UL+(ulong)fd_ulong_find_msb( fd_env_strip_cmdline_ulong( &argc, &argv, "--threads", NULL, 16UL ) );
  FD_TEST( (1UL<<(dag_cnt-1UL))<=THR_MAX );

  gen     = calloc( TXN_MAX, sizeof(gen_txn_t)          );
  txns    = calloc( TXN_MAX, sizeof(fd_exec_wave_txn_t) );
  key_tab = calloc( KEY_MAX, sizeof(fd_pubkey_t)        );
  ref_mw  = calloc( KEY_MAX, sizeof(uint)               );
  ref_mr  = calloc( KEY_MAX, sizeof(uint)               );
  FD_TEST( gen && txns && key_tab && ref_mw && ref_mr );
  for( ulong i=0UL; i<KEY_MAX; i++ ) fd_sha256_hash( &i, sizeof(ulong), key_tab[ i ].uc );

  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, seed, 0UL ) );

  /* One builder per thread count, reused for every block.  Shard counts
     differ too: the default for each. */
  fd_exec_par_dag_t * dags[ 5 ];
  for( ulong i=0UL; i<dag_cnt; i++ ) FD_TEST( (dags[ i ] = fd_exec_par_dag_new( 1UL<<i, 0UL )) );
  for( ulong i=1UL; i<THR_MAX; i++ ) FD_TEST( !pthread_create( &helper[ i ].thread, NULL, crew_main, (void *)i ) );

  test_shapes( dags, dag_cnt );
  test_credit( dags, dag_cnt, rng );
  test_cpi_scan( dags[ 0 ] );
  test_checker( dags[ 0 ], rng );

  ulong small = 0UL, edges = 0UL, barriers = 0UL, dups = 0UL;
  for( ulong b=0UL; b<block_cnt; b++ ) {
    ulong                  txn_cnt = gen_random( rng );
    int                    dup     = (int)( fd_rng_uint( rng )&1U );
    ulong                  i       = b%dag_cnt;
    fd_exec_par_dag_view_t view[1];
    char const *           err = check_dag( build( dags[ i ], view, txn_cnt, 1UL<<i, dup ), txn_cnt, dup );
    if( FD_UNLIKELY( err ) ) FD_LOG_ERR(( "random block %lu: %lu txns, %lu threads: wrong %s", b, txn_cnt, 1UL<<i, err ));
    small += txn_cnt<=CLOSURE_MAX;
    edges += view->edge_cnt;
    dups  += view->dup_cnt;
    for( ulong t=0UL; t<txn_cnt; t++ ) barriers += txns[ t ].is_barrier;
  }
  FD_LOG_NOTICE(( "%lu random blocks match (%lu with reachability compared): %lu edges, %lu barriers, %lu transactions with repeated accounts",
                  block_cnt, small, edges, barriers, dups ));

  /* Every shard count, including one shard on many threads */
  for( ulong s=1UL; s<=FD_EXEC_PAR_DAG_SHARD_MAX; s*=2UL ) {
    fd_exec_par_dag_t * dag = fd_exec_par_dag_new( 1UL<<(dag_cnt-1UL), s );
    FD_TEST( dag );
    for( ulong r=0UL; r<20UL; r++ ) {
      ulong                  txn_cnt = gen_random( rng );
      fd_exec_par_dag_view_t view[1];
      char const *           err = check_dag( build( dag, view, txn_cnt, 1UL<<(dag_cnt-1UL), 1 ), txn_cnt, 1 );
      if( FD_UNLIKELY( err ) ) FD_LOG_ERR(( "%lu shards: wrong %s", s, err ));
    }
    fd_exec_par_dag_delete( dag );
  }

  if( do_bench ) {
    bench( dags, dag_cnt, rng,   660UL );
    bench( dags, dag_cnt, rng, TXN_MAX );
  }

  crew_dag = NULL;
  for( ulong i=1UL; i<THR_MAX; i++ ) __atomic_fetch_add( &helper[ i ].epoch, 1UL, __ATOMIC_RELEASE );
  for( ulong i=1UL; i<THR_MAX; i++ ) FD_TEST( !pthread_join( helper[ i ].thread, NULL ) );
  for( ulong i=0UL; i<dag_cnt; i++ ) fd_exec_par_dag_delete( dags[ i ] );
  free( gen ); free( txns ); free( key_tab ); free( ref_mw ); free( ref_mr );
  fd_rng_delete( fd_rng_leave( rng ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
