/* A stem with STEM_POLL_READY and more ins than have frags.  A frag is
   consumed in every iteration as long as any in has one, however many
   ins are empty.  Ins that have frags are taken in turn, except that one
   that returns its frag gets it back only after as many iterations as
   there are ins, busy or not.  Nothing is lost when all ins were empty
   for a while. */

#include "fd_stem.h"
#include "../metrics/fd_metrics.h"

#define LINK_CNT (9UL)
#define DEPTH    (128UL)
#define FRAG_CNT (40UL)
#define HOLD     (12UL) /* times link 7 returns its first frag, some of them after 2 and 5 are done */
#define IDLE     (50UL) /* iterations with nothing to do before the last frag */

struct test_ctx {
  fd_frag_meta_t * late;       /* link 4 */
  ulong            iter;
  ulong            idle_iter;
  ulong            consumed;
  ulong            held;
  ulong            polls;      /* frags seen, consumed or not */
  ulong            last_held;  /* iteration */
  int              last_busy;  /* were 2 or 5 not done then? */
  ulong            next[ LINK_CNT ];
  uchar            order[ 4UL*FRAG_CNT ];
};
typedef struct test_ctx test_ctx_t;

#define TOTAL (2UL*FRAG_CNT+2UL)

static int
should_shutdown( test_ctx_t * ctx ) {
  return ctx->consumed==TOTAL;
}

static void
after_credit( test_ctx_t *        ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in,
              int *               charge_busy ) {
  (void)stem; (void)opt_poll_in; (void)charge_busy;
  if( ctx->consumed<2UL*FRAG_CNT ) FD_TEST( ctx->polls==ctx->iter ); /* every iteration so far found a frag */
  else if( ctx->consumed==TOTAL-1UL && ctx->idle_iter++==IDLE ) fd_mcache_publish( ctx->late, DEPTH, 0UL, 4UL, 0UL, 0UL, 0UL, 0UL, 0UL );
  ctx->iter++;
}

static int
returnable_frag( test_ctx_t *        ctx,
                 ulong               in_idx,
                 ulong               seq,
                 ulong               sig,
                 ulong               chunk,
                 ulong               sz,
                 ulong               ctl,
                 ulong               tsorig,
                 ulong               tspub,
                 fd_stem_context_t * stem ) {
  (void)chunk; (void)sz; (void)ctl; (void)tsorig; (void)tspub; (void)stem;
  FD_TEST( sig==in_idx && seq==ctx->next[ in_idx ] );
  FD_TEST( ctx->polls<sizeof(ctx->order) );
  ctx->order[ ctx->polls++ ] = (uchar)in_idx;
  if( in_idx==7UL ) {
    /* 2 and 5 may be in front of it when its turn comes */
    ulong gap = ctx->iter-ctx->last_held;
    if( ctx->held ) FD_TEST( gap>=LINK_CNT && gap<=LINK_CNT+fd_ulong_if( ctx->last_busy, 2UL, 0UL ) );
    ctx->last_busy = ctx->consumed<2UL*FRAG_CNT;
    ctx->last_held = ctx->iter;
    if( ctx->held<HOLD ) { ctx->held++; return 1; }
  }
  ctx->next[ in_idx ]++;
  ctx->consumed++;
  return 0;
}

#define STEM_BURST                    (1UL)
#define STEM_LAZY                     ((long)1e9) /* the maximum: no housekeeping after the first iteration */
#define STEM_POLL_READY
#define STEM_CALLBACK_CONTEXT_TYPE    test_ctx_t
#define STEM_CALLBACK_CONTEXT_ALIGN   alignof(test_ctx_t)
#define STEM_CALLBACK_SHOULD_SHUTDOWN should_shutdown
#define STEM_CALLBACK_AFTER_CREDIT    after_credit
#define STEM_CALLBACK_RETURNABLE_FRAG returnable_frag
#include "fd_stem.c"

static uchar mcache_mem [ LINK_CNT ][ FD_MCACHE_FOOTPRINT( DEPTH, 0UL ) ] __attribute__((aligned(FD_MCACHE_ALIGN)));
static uchar fseq_mem   [ LINK_CNT ][ FD_FSEQ_FOOTPRINT ]                 __attribute__((aligned(FD_FSEQ_ALIGN)));
static uchar metrics_mem[ FD_METRICS_FOOTPRINT( LINK_CNT ) ]              __attribute__((aligned(FD_METRICS_ALIGN)));
static uchar scratch    [ 1UL<<16 ]                                       __attribute__((aligned(128UL)));

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_metrics_register( fd_metrics_join( fd_metrics_new( metrics_mem, LINK_CNT ) ) );

  /* Links 2 and 5 are full, 7 has one frag, 4 gets one late */
  static test_ctx_t      ctx[ 1 ];
  fd_frag_meta_t const * in_mcache[ LINK_CNT ];
  ulong *                in_fseq  [ LINK_CNT ];
  for( ulong i=0UL; i<LINK_CNT; i++ ) {
    fd_frag_meta_t * mcache = fd_mcache_join( fd_mcache_new( mcache_mem[ i ], DEPTH, 0UL, 0UL ) );
    FD_TEST( mcache );
    ulong cnt = fd_ulong_if( (i==2UL) | (i==5UL), FRAG_CNT, (ulong)(i==7UL) );
    for( ulong seq=0UL; seq<cnt; seq++ ) fd_mcache_publish( mcache, DEPTH, seq, i, 0UL, 0UL, 0UL, 0UL, 0UL );
    if( i==4UL ) ctx->late = mcache;
    in_mcache[ i ] = mcache;
    in_fseq  [ i ] = fd_fseq_join( fd_fseq_new( fseq_mem[ i ], 0UL ) );
    FD_TEST( in_fseq[ i ] );
  }

  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0U, 0UL ) );
  FD_TEST( stem_scratch_footprint( LINK_CNT, 0UL, 0UL )<=sizeof(scratch) );
  fd_stem_sleep_t sleep[ 1 ] = {{ .shmem = NULL }}; /* no sleep object: spin */
  stem_run1( LINK_CNT, in_mcache, in_fseq, 0UL, NULL, 0UL, NULL, NULL, NULL, 1UL, (long)1e9, rng, scratch, ctx, sleep );

  FD_TEST( ctx->consumed==TOTAL && ctx->held==HOLD );
  FD_TEST( ctx->next[ 2 ]==FRAG_CNT && ctx->next[ 5 ]==FRAG_CNT && ctx->next[ 7 ]==1UL && ctx->next[ 4 ]==1UL );
  FD_TEST( ctx->idle_iter>IDLE );

  /* 2 and 5 take turns */
  ulong run = 0UL;
  for( ulong k=0UL, last=0UL; k<ctx->polls; k++ ) {
    ulong i = ctx->order[ k ];
    if( i!=2UL && i!=5UL ) continue;
    if( i==last ) run++;
    last = i;
  }
  FD_TEST( run<=2UL ); /* twice in a row where 7 was in between, the last few alone */

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
