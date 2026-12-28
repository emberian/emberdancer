#include "fd_wavestate.h"
#if FD_HAS_AVX
#include <immintrin.h>
#endif
#include "../../util/fd_hash32.h"
#include "../../util/racesan/fd_racesan_target.h"

/* Lock-free hash index for active account records across live blocks.
   Each bucket head packs (removal_seq << 32) | first_rec_id.  Inserts
   CAS onto the head; removals (single sweeper at a time) bump
   removal_seq after splicing out while keeping the removed record's
   key and next intact until after the head count changes. */

struct ws_layout {
  ulong rec, chain, use, queued, ring, txn, block, dirty, stamp, schema, fold, origin, fine, fine_idx, footprint, chain_cnt;
};
typedef struct ws_layout ws_layout_t;

static int
ws_layout( ws_layout_t * out,
           ulong         rec_max,
           ulong         txn_max,
           ulong         block_max ) {
  if( FD_UNLIKELY( !fd_ulong_is_pow2( rec_max ) || rec_max<2UL || rec_max>(1UL<<30) ||
                   !txn_max || txn_max>(1UL<<30) || !block_max || block_max>(1UL<<30) ) ) return 0;
  out->chain_cnt = rec_max;
  ulong l = fd_ulong_align_up( sizeof(fd_wavestate_t), FD_WAVESTATE_ALIGN );
# define PUT( name, cnt, type ) do { out->name = l; l = fd_ulong_align_up( l+(cnt)*sizeof(type), FD_WAVESTATE_ALIGN ); } while(0)
  PUT( rec,    rec_max,                 fd_wavestate_rec_t    );
  PUT( chain,  out->chain_cnt,          ulong                 );
  PUT( use,    rec_max,                 uint                  );
  PUT( queued, rec_max,                 uint                  );
  PUT( ring,   rec_max,                 uint                  );
  PUT( txn,    txn_max,                 fd_wavestate_txn_t    );
  PUT( block,  block_max,               uint                  );
  PUT( dirty,  FD_WAVESTATE_DIRTY_MAX,  fd_wavestate_dirty_t  );
  PUT( stamp,  rec_max,                 fd_wavestate_stamp_t  );
  PUT( schema, FD_WAVESTATE_SCHEMA_MAX, fd_wavestate_schema_t );
  PUT( fold,     FD_WAVESTATE_JOIN_MAX,   fd_wavestate_fold_sum_t );
  PUT( origin,   rec_max,                 fd_wavestate_origin_t   );
  PUT( fine,     FD_WAVESTATE_FINE_MAX,   fd_wavestate_fine_t     );
  PUT( fine_idx, FD_WAVESTATE_DIRTY_MAX,  ushort                  );
# undef PUT
  out->footprint = l;
  return 1;
}

/* diff_line returns the mask of the bytes in which the sz<=64 bytes at a
   and at b differ */

static inline ulong
diff_line( uchar const * a,
           uchar const * b,
           ulong         sz ) {
#if FD_HAS_AVX512
  __mmask64 m = fd_ulong_mask_lsb( (int)sz );
  return _mm512_mask_cmpneq_epu8_mask( m, _mm512_maskz_loadu_epi8( m, a ), _mm512_maskz_loadu_epi8( m, b ) );
#else
  uchar _a[ 64 ];
  uchar _b[ 64 ];
  if( FD_UNLIKELY( sz<64UL ) ) {
    memset( _a, 0, 64UL ); fd_memcpy( _a, a, sz ); a = _a;
    memset( _b, 0, 64UL ); fd_memcpy( _b, b, sz ); b = _b;
  }
#if FD_HAS_AVX
  ulong lo = (ulong)(uint)_mm256_movemask_epi8( _mm256_cmpeq_epi8( _mm256_loadu_si256( (__m256i const *)( a       ) ), _mm256_loadu_si256( (__m256i const *)( b       ) ) ) );
  ulong hi = (ulong)(uint)_mm256_movemask_epi8( _mm256_cmpeq_epi8( _mm256_loadu_si256( (__m256i const *)( a+32UL ) ), _mm256_loadu_si256( (__m256i const *)( b+32UL ) ) ) );
  return ~( lo | ( hi<<32 ) );
#else
  ulong m = 0UL;
  for( ulong i=0UL; i<64UL; i++ ) m |= (ulong)( a[ i ]!=b[ i ] )<<i;
  return m;
#endif
#endif
}

ulong
fd_wavestate_diff_chunks( uchar const * a,
                          uchar const * b,
                          ulong         len ) {
  uint  shift = fd_wavestate_chunk_shift( len );
  ulong mask  = 0UL;
  for( ulong off=0UL; off<len; off+=64UL ) {
    ulong m = diff_line( a+off, b+off, fd_ulong_min( 64UL, len-off ) );
    while( FD_UNLIKELY( m ) ) {
      ulong at = (ulong)fd_ulong_find_lsb( m );
      ulong c  = fd_ulong_min( ( off+at )>>shift, 63UL );
      mask |= 1UL<<c;
      /* on to the first byte of the next chunk */
      ulong next = ( ( ( off+at )>>shift )+1UL )<<shift;
      if( next>=off+64UL ) break;
      m &= ~0UL<<( next-off );
    }
  }
  return mask;
}

ulong
fd_wavestate_align( void ) {
  return FD_WAVESTATE_ALIGN;
}

ulong
fd_wavestate_footprint( ulong rec_max,
                        ulong txn_max,
                        ulong block_max ) {
  ws_layout_t l[ 1 ];
  return ws_layout( l, rec_max, txn_max, block_max ) ? l->footprint : 0UL;
}

void *
fd_wavestate_new( void * shmem,
                  ulong  rec_max,
                  ulong  txn_max,
                  ulong  block_max,
                  ulong  seed ) {
  if( FD_UNLIKELY( !shmem || !fd_ulong_is_aligned( (ulong)shmem, FD_WAVESTATE_ALIGN ) ) ) {
    FD_LOG_WARNING(( "NULL or misaligned shmem" ));
    return NULL;
  }
  ws_layout_t l[ 1 ];
  if( FD_UNLIKELY( !ws_layout( l, rec_max, txn_max, block_max ) ) ) {
    FD_LOG_WARNING(( "invalid wavestate size (%lu records, %lu transactions, %lu blocks)", rec_max, txn_max, block_max ));
    return NULL;
  }

  fd_wavestate_t * ws = shmem;
  memset( ws, 0, l->footprint );
  ws->rec_max    = rec_max;
  ws->txn_max    = txn_max;
  ws->block_max  = block_max;
  ws->chain_cnt  = l->chain_cnt;
  ws->seed       = seed;
  ws->rec_off    = l->rec;
  ws->chain_off  = l->chain;
  ws->use_off    = l->use;
  ws->queued_off = l->queued;
  ws->ring_off   = l->ring;
  ws->txn_off    = l->txn;
  ws->block_off  = l->block;
  ws->dirty_off  = l->dirty;
  ws->stamp_off  = l->stamp;
  ws->schema_off = l->schema;
  ws->fold_off     = l->fold;
  ws->origin_off   = l->origin;
  ws->fine_off     = l->fine;
  ws->fine_idx_off = l->fine_idx;
  ws->cur        = ( (fd_wavestate_cur_t){ .step = 0U, .era = 1U, .fork = USHORT_MAX } ).u;
  ws->free       = (ulong)FD_WAVESTATE_REC_NULL;

  ulong * chain = (ulong *)( (ulong)ws + ws->chain_off );
  for( ulong i=0UL; i<ws->chain_cnt; i++ ) chain[ i ] = (ulong)FD_WAVESTATE_REC_NULL;
  memset( (uchar *)ws + ws->use_off,      0xFF, rec_max               *sizeof(uint)   ); /* GONE */
  memset( (uchar *)ws + ws->block_off,    0xFF, block_max             *sizeof(uint)   ); /* closed */
  memset( (uchar *)ws + ws->fine_idx_off, 0xFF, FD_WAVESTATE_DIRTY_MAX*sizeof(ushort) ); /* NONE */
  for( uint r=0U; r<(uint)rec_max; r++ ) {
    fd_wavestate_rec_t * rec = fd_wavestate_rec( ws, r );
    rec->line       = FD_WAVESTATE_REC_NOLINE;
    rec->pd         = FD_WAVESTATE_REC_NULL;
    rec->dirty_idx  = UINT_MAX;
    rec->dirty_step = 0U;
    fd_wavestate_origin( ws, r )->acc = UINT_MAX;
  }

  FD_COMPILER_MFENCE();
  FD_VOLATILE( ws->magic ) = FD_WAVESTATE_MAGIC;
  FD_COMPILER_MFENCE();
  return shmem;
}

fd_wavestate_t *
fd_wavestate_join( void * shws ) {
  if( FD_UNLIKELY( !shws || !fd_ulong_is_aligned( (ulong)shws, FD_WAVESTATE_ALIGN ) ) ) {
    FD_LOG_WARNING(( "NULL or misaligned shws" ));
    return NULL;
  }
  fd_wavestate_t * ws = shws;
  if( FD_UNLIKELY( ws->magic!=FD_WAVESTATE_MAGIC ) ) {
    FD_LOG_WARNING(( "bad magic" ));
    return NULL;
  }
  return ws;
}

static inline ulong *
ws_chain_of( fd_wavestate_t * ws,
             uchar const *    key ) {
  return (ulong *)( (ulong)ws + ws->chain_off ) + ( fd_hash32( key, ws->seed ) & ( ws->chain_cnt-1UL ) );
}

static inline uint
ws_walk( fd_wavestate_t * ws,
         ulong const *    chain,
         uchar const *    key,
         ulong *          out_head ) {
  for(;;) {
    ulong head = FD_VOLATILE_CONST( *chain );
    FD_COMPILER_MFENCE();  /* head before records */
    uint r = (uint)head;
    for(;;) {
      uint next  = FD_WAVESTATE_REC_NULL;
      int  found = r==FD_WAVESTATE_REC_NULL;
      if( FD_LIKELY( !found ) ) {
        fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, r );
        found = !memcmp( rec->key, key, 32UL );
        next  = FD_VOLATILE_CONST( rec->next );
      }
      fd_racesan_hook( "wavestate_walk:next" );
      FD_COMPILER_MFENCE();  /* key and link before removal count */
      if( FD_UNLIKELY( ( FD_VOLATILE_CONST( *chain )^head )>>32 ) ) break;
      if( FD_LIKELY( found ) ) {
        *out_head = head;
        return r;
      }
      r = next;
    }
    FD_SPIN_PAUSE();
  }
}

uint
fd_wavestate_find( fd_wavestate_t * ws,
                   uchar const *    key ) {
  ulong head;
  uint  r = ws_walk( ws, ws_chain_of( ws, key ), key, &head );
  fd_racesan_hook( "wavestate_find:post" );
  return r;
}

static uint
ws_rec_alloc( fd_wavestate_t * ws ) {
  if( FD_LIKELY( FD_VOLATILE_CONST( ws->rec_init )<ws->rec_max ) ) {
    ulong r = FD_ATOMIC_FETCH_AND_ADD( &ws->rec_init, 1UL );
    if( FD_LIKELY( r<ws->rec_max ) ) {
      if( FD_UNLIKELY( r+1UL>=ws->rec_max/2UL && !FD_VOLATILE_CONST( ws->sweep_armed ) ) ) {
        FD_VOLATILE( ws->sweep_armed ) = 1U;
      }
      return (uint)r;
    }
    FD_ATOMIC_FETCH_AND_SUB( &ws->rec_init, 1UL );
  }
  for(;;) {
    ulong head = FD_VOLATILE_CONST( ws->free );
    uint  r    = (uint)head;
    if( FD_UNLIKELY( r==FD_WAVESTATE_REC_NULL ) ) return r;
    FD_COMPILER_MFENCE();
    uint next = FD_VOLATILE_CONST( fd_wavestate_rec( ws, r )->next );
    if( FD_LIKELY( FD_ATOMIC_CAS( &ws->free, head, ( ( ( head>>32 )+1UL )<<32 ) | (ulong)next )==head ) ) {
      FD_ATOMIC_FETCH_AND_SUB( &ws->free_cnt, 1UL );
      return r;
    }
    FD_SPIN_PAUSE();
  }
}

static void
ws_rec_free( fd_wavestate_t * ws,
             uint             r ) {
  for(;;) {
    ulong head = FD_VOLATILE_CONST( ws->free );
    FD_VOLATILE( fd_wavestate_rec( ws, r )->next ) = (uint)head;
    FD_COMPILER_MFENCE();
    if( FD_LIKELY( FD_ATOMIC_CAS( &ws->free, head, ( ( ( head>>32 )+1UL )<<32 ) | (ulong)r )==head ) ) break;
    FD_SPIN_PAUSE();
  }
  FD_ATOMIC_FETCH_AND_ADD( &ws->free_cnt, 1UL );
}

/* ws_use_raise keeps record r in the table until the horizon is past
   until.  Returns 0 if ws_sweep has taken it. */

static inline int
ws_use_raise( fd_wavestate_t * ws,
              uint             r,
              uint             until ) {
  uint * use = fd_wavestate_use( ws ) + r;
  for(;;) {
    uint u = FD_VOLATILE_CONST( *use );
    if( FD_UNLIKELY( u==FD_WAVESTATE_USE_GONE ) ) return 0;
    if( FD_LIKELY( (int)( u-until )>=0 ) ) return 1;
    if( FD_LIKELY( FD_ATOMIC_CAS( use, u, until )==u ) ) return 1;
  }
}

int
fd_wavestate_keep( fd_wavestate_t * ws,
                   uint             r,
                   uchar const *    key ) {
  /* The horizon gets past now+1 only once a block is done that is opened
     from now on.  The children of the active block do not begin before it
     and its footer are done, and only one block executes at a time. */
  if( FD_UNLIKELY( !ws_use_raise( ws, r, FD_VOLATILE_CONST( ws->now )+1U ) ) ) return 0;
  FD_COMPILER_MFENCE();
  return !memcmp( fd_wavestate_rec( ws, r )->key, key, 32UL );
}

uint
fd_wavestate_make( fd_wavestate_t *         ws,
                   uchar const *            key,
                   fd_wavestate_metrics_t * metrics ) {
  ulong * chain = ws_chain_of( ws, key );
  uint    mine  = FD_WAVESTATE_REC_NULL;
  for(;;) {
    ulong head;
    uint  r = ws_walk( ws, chain, key, &head );
    if( FD_LIKELY( r!=FD_WAVESTATE_REC_NULL ) ) {
      fd_racesan_hook( "wavestate_make:pre_use" );
      if( FD_UNLIKELY( !ws_use_raise( ws, r, FD_VOLATILE_CONST( ws->now ) ) ) ) { FD_SPIN_PAUSE(); continue; }
      FD_COMPILER_MFENCE();
      if( FD_UNLIKELY( memcmp( fd_wavestate_rec( ws, r )->key, key, 32UL ) ) ) continue;
      if( FD_UNLIKELY( mine!=FD_WAVESTATE_REC_NULL ) ) ws_rec_free( ws, mine );
      return r;
    }
    if( mine==FD_WAVESTATE_REC_NULL ) {
      mine = ws_rec_alloc( ws );
      if( FD_UNLIKELY( mine==FD_WAVESTATE_REC_NULL ) ) { metrics->full++; return mine; }
      fd_wavestate_rec_t * rec = fd_wavestate_rec( ws, mine );
      memcpy( rec->key, key, 32UL );
      rec->pd         = FD_WAVESTATE_REC_NULL;
      rec->dirty_step = 0U;
      rec->dirty_idx  = UINT_MAX;
    }
    FD_VOLATILE( fd_wavestate_rec( ws, mine )->next ) = (uint)head;
    FD_COMPILER_MFENCE();
    fd_racesan_hook( "wavestate_make:pre_cas" );
    if( FD_LIKELY( FD_ATOMIC_CAS( chain, head, ( head & ~(ulong)UINT_MAX ) | (ulong)mine )==head ) ) {
      FD_VOLATILE( fd_wavestate_use( ws )[ mine ] ) = FD_VOLATILE_CONST( ws->now );
      metrics->made++;
      return mine;
    }
  }
}

void
fd_wavestate_unlink( fd_wavestate_t * ws,
                     uint             r,
                     ulong            ver ) {
  fd_wavestate_rec_t * rec   = fd_wavestate_rec( ws, r );
  ulong *              chain = ws_chain_of( ws, rec->key );
  uint                 next  = FD_VOLATILE_CONST( rec->next );
  for(;;) {
    ulong head = FD_VOLATILE_CONST( *chain );
    if( (uint)head==r ) {
      if( FD_LIKELY( FD_ATOMIC_CAS( chain, head, ( ( ( head>>32 )+1UL )<<32 ) | (ulong)next )==head ) ) break;
      continue;
    }
    uint prev = (uint)head;
    for( uint n; (n=FD_VOLATILE_CONST( fd_wavestate_rec( ws, prev )->next ))!=r; ) {
      FD_TEST( n!=FD_WAVESTATE_REC_NULL );
      prev = n;
    }
    FD_VOLATILE( fd_wavestate_rec( ws, prev )->next ) = next;
    FD_COMPILER_MFENCE();
    for(;;) {
      head = FD_VOLATILE_CONST( *chain );
      if( FD_LIKELY( FD_ATOMIC_CAS( chain, head, head+(1UL<<32) )==head ) ) break;
    }
    break;
  }
  fd_racesan_hook( "wavestate_unlink:post" );
  FD_COMPILER_MFENCE();
  FD_ATOMIC_XCHG( &rec->ver, ( ver & ~(FD_WAVESTATE_VER_LOCK | FD_WAVESTATE_VER_REDO) ) + FD_WAVESTATE_VER_ONE );
  ws_rec_free( ws, r );
}

static void
ws_horizon_update( fd_wavestate_t * ws ) {
  uint const * block = (uint const *)( (ulong)ws + ws->block_off );
  uint         min   = ws->now + 1U;
  for( ulong i=0UL; i<ws->block_max; i++ ) min = fd_uint_min( min, block[ i ] );
  FD_VOLATILE( ws->horizon ) = min;
}

void
fd_wavestate_block_open( fd_wavestate_t * ws,
                         ulong            block_idx ) {
  FD_TEST( block_idx<ws->block_max );
  uint now = ws->now + 1U;
  FD_TEST( now<FD_WAVESTATE_USE_GONE-1U );
  ( (uint *)( (ulong)ws + ws->block_off ) )[ block_idx ] = now;
  FD_VOLATILE( ws->now ) = now;
}

void
fd_wavestate_block_close( fd_wavestate_t * ws,
                          ulong            block_idx ) {
  FD_TEST( block_idx<ws->block_max );
  uint * block = (uint *)( (ulong)ws + ws->block_off ) + block_idx;
  if( FD_UNLIKELY( *block==UINT_MAX ) ) return;
  *block = UINT_MAX;
  ws_horizon_update( ws );
}

ulong
fd_wavestate_intern_txn_cold( fd_wavestate_t *         ws,
                              ulong                    txn_idx,
                              fd_acct_addr_t const *   imms,
                              ulong                    imm_cnt,
                              fd_acct_addr_t const *   alts,
                              ulong                    alt_cnt,
                              fd_wavestate_metrics_t * metrics,
                              fd_pubkey_t *            out_cold ) {
  FD_TEST( txn_idx<ws->txn_max );
  fd_wavestate_txn_t * out = fd_wavestate_txn( ws, txn_idx );
  imm_cnt = fd_ulong_min( imm_cnt, MAX_TX_ACCOUNT_LOCKS );
  alt_cnt = fd_ulong_min( alt_cnt, MAX_TX_ACCOUNT_LOCKS-imm_cnt );
  ulong cnt = imm_cnt + alt_cnt;

  uchar const * key  [ MAX_TX_ACCOUNT_LOCKS ];
  ulong *       chain[ MAX_TX_ACCOUNT_LOCKS ];
  for( ulong i=0UL; i<cnt; i++ ) {
    key  [ i ] = i<imm_cnt ? imms[ i ].b : alts[ i-imm_cnt ].b;
    chain[ i ] = ws_chain_of( ws, key[ i ] );
    __builtin_prefetch( chain[ i ], 0, 3 );
  }
  for( ulong i=0UL; i<cnt; i++ ) {
    uint r = (uint)FD_VOLATILE_CONST( *chain[ i ] );
    if( FD_LIKELY( r!=FD_WAVESTATE_REC_NULL ) ) {
      __builtin_prefetch( fd_wavestate_rec( ws, r )->key, 0, 3 );
      __builtin_prefetch( fd_wavestate_use( ws ) + r, 1, 3 );
    }
  }

  uint   era      = fd_wavestate_cur( ws ).era;
  uint * queued   = (uint *)( (ulong)ws + ws->queued_off );
  uint * ring     = (uint *)( (ulong)ws + ws->ring_off );
  ulong  prod     = ws->ring_prod;
  ulong  cold_cnt = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    ulong made = metrics->made;
    uint  r    = fd_wavestate_make( ws, key[ i ], metrics );
    out->rec[ i ] = r;
    if( FD_UNLIKELY( r==FD_WAVESTATE_REC_NULL ) ) {
      if( out_cold ) fd_memcpy( out_cold[ cold_cnt++ ].uc, key[ i ], 32UL );
      continue;
    }
    if( FD_LIKELY( queued[ r ]==era && metrics->made==made ) ) {
      if( FD_UNLIKELY( out_cold ) ) {
        fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, r );
        if( rec->era==era && rec->data_len && rec->line==FD_WAVESTATE_REC_NOLINE ) {
          fd_memcpy( out_cold[ cold_cnt++ ].uc, key[ i ], 32UL );
        }
      }
      continue;
    }
    queued[ r ] = era;
    if( out_cold ) fd_memcpy( out_cold[ cold_cnt++ ].uc, key[ i ], 32UL );
    if( FD_UNLIKELY( prod - FD_VOLATILE_CONST( ws->ring_cons ) >= ws->rec_max ) ) continue;
    FD_VOLATILE( ring[ prod & ( ws->rec_max-1UL ) ] ) = r;
    FD_COMPILER_MFENCE();
    FD_VOLATILE( ws->ring_prod ) = ++prod;
  }
  out->cnt = (uint)cnt;
  return cold_cnt;
}

void
fd_wavestate_intern_txn( fd_wavestate_t *         ws,
                         ulong                    txn_idx,
                         fd_acct_addr_t const *   imms,
                         ulong                    imm_cnt,
                         fd_acct_addr_t const *   alts,
                         ulong                    alt_cnt,
                         fd_wavestate_metrics_t * metrics ) {
  (void)fd_wavestate_intern_txn_cold( ws, txn_idx, imms, imm_cnt, alts, alt_cnt, metrics, NULL );
}

uint
fd_wavestate_asked( fd_wavestate_t * ws ) {
  uint const * ring = (uint const *)( (ulong)ws + ws->ring_off );
  for(;;) {
    ulong cons = FD_VOLATILE_CONST( ws->ring_cons );
    if( FD_LIKELY( cons==FD_VOLATILE_CONST( ws->ring_prod ) ) ) return FD_WAVESTATE_REC_NULL;
    FD_COMPILER_MFENCE();
    uint r = FD_VOLATILE_CONST( ring[ cons & ( ws->rec_max-1UL ) ] );
    if( FD_LIKELY( FD_ATOMIC_CAS( &ws->ring_cons, cons, cons+1UL )==cons ) ) return r;
    FD_SPIN_PAUSE();
  }
}

/* ---- guard schemas ---- */

static int
ws_guard_valid( fd_wavestate_guard_t const * g ) {
  if( FD_UNLIKELY( g->src>FD_WAVESTATE_GUARD_DATA || g->test>FD_WAVESTATE_GUARD_GE || !g->sz || g->sz>32U ) ) return 0;
  if( FD_UNLIKELY( g->test>=FD_WAVESTATE_GUARD_LE && g->sz>8U ) ) return 0;
  if( g->src==FD_WAVESTATE_GUARD_EXEC || g->src==FD_WAVESTATE_GUARD_LEN ) { if( FD_UNLIKELY( g->off || g->sz!=8U ) ) return 0; }
  if( g->src==FD_WAVESTATE_GUARD_OWNER && FD_UNLIKELY( (ulong)g->off+g->sz>32UL ) ) return 0;
  for( ulong i=g->sz; i<32UL; i++ ) if( FD_UNLIKELY( g->val[ i ] ) ) return 0;
  return 1;
}

ulong
fd_wavestate_schema_intern( fd_wavestate_t *             ws,
                            fd_wavestate_guard_t const * guard,
                            ulong                        cnt ) {
  if( FD_UNLIKELY( cnt>FD_WAVESTATE_GUARD_MAX ) ) return 0UL;
  for( ulong i=0UL; i<cnt; i++ ) if( FD_UNLIKELY( !ws_guard_valid( &guard[ i ] ) ) ) return 0UL;

  fd_wavestate_schema_t * tab = (fd_wavestate_schema_t *)( (ulong)ws + ws->schema_off );
  ulong                   sz  = cnt*sizeof(fd_wavestate_guard_t);
  uchar const             empty = 0;
  ulong                   h   = fd_hash( ws->seed, sz ? (void const *)guard : (void const *)&empty, sz );
  for( ulong probe=0UL; probe<FD_WAVESTATE_SCHEMA_MAX; probe++ ) {
    ulong                   idx = ( h+probe ) & ( FD_WAVESTATE_SCHEMA_MAX-1UL );
    fd_wavestate_schema_t * s   = &tab[ idx ];
    uint state = FD_VOLATILE_CONST( s->state );
    if( !state && FD_ATOMIC_CAS( &s->state, 0U, 1U )==0U ) {
      s->cnt = (uint)cnt;
      if( cnt ) fd_memcpy( s->guard, guard, sz );
      FD_COMPILER_MFENCE();
      FD_VOLATILE( s->state ) = 2U;
      return idx+1UL;
    }
    while( FD_VOLATILE_CONST( s->state )!=2U ) FD_SPIN_PAUSE();
    FD_COMPILER_MFENCE();
    if( s->cnt==cnt && ( !cnt || !memcmp( s->guard, guard, sz ) ) ) return idx+1UL;
  }
  return 0UL;
}

fd_wavestate_schema_t const *
fd_wavestate_schema_query( fd_wavestate_t const * ws,
                           ulong                  schema ) {
  if( FD_UNLIKELY( !schema || schema>FD_WAVESTATE_SCHEMA_MAX ) ) return NULL;
  fd_wavestate_schema_t const * s = (fd_wavestate_schema_t const *)( (ulong)ws + ws->schema_off ) + ( schema-1UL );
  if( FD_UNLIKELY( FD_VOLATILE_CONST( s->state )!=2U ) ) return NULL;
  FD_COMPILER_MFENCE();
  return s;
}

int
fd_wavestate_schema_eval( fd_wavestate_schema_t const * s,
                          uchar const *                 owner,
                          int                           executable,
                          uchar const *                 data,
                          ulong                         data_len ) {
  for( ulong i=0UL; i<s->cnt; i++ ) {
    fd_wavestate_guard_t const * g = &s->guard[ i ];
    ulong         word;
    uchar const * at;
    switch( g->src ) {
    case FD_WAVESTATE_GUARD_OWNER: at = owner+g->off;                                        break;
    case FD_WAVESTATE_GUARD_EXEC:  word = (ulong)!!executable; at = (uchar const *)&word;    break;
    case FD_WAVESTATE_GUARD_LEN:   word = data_len;            at = (uchar const *)&word;    break;
    default:
      if( (ulong)g->off+g->sz>data_len ) return 0;
      at = data+g->off;
      break;
    }
    int ok;
    if( g->test<=FD_WAVESTATE_GUARD_NE ) {
      ok = !memcmp( at, g->val, g->sz ) ^ ( g->test==FD_WAVESTATE_GUARD_NE );
    } else {
      ulong x = 0UL;
      memcpy( &x, at, g->sz );
      ulong v = FD_LOAD( ulong, g->val );
      ok = g->test==FD_WAVESTATE_GUARD_LE ? x<=v : x>=v;
    }
    if( !ok ) return 0;
  }
  return 1;
}

ulong
fd_wavestate_schema_chunks( fd_wavestate_schema_t const * s,
                            ulong                         data_len ) {
  uint  shift = fd_wavestate_chunk_shift( data_len );
  ulong mask  = 0UL;
  for( ulong i=0UL; i<s->cnt; i++ ) {
    fd_wavestate_guard_t const * g = &s->guard[ i ];
    if( g->src==FD_WAVESTATE_GUARD_DATA ) mask |= fd_wavestate_chunk_range_mask( g->off, g->sz, shift );
  }
  return mask;
}

ulong
fd_wavestate_dirty_cnt( fd_wavestate_t const * ws ) {
  if( FD_UNLIKELY( FD_VOLATILE_CONST( ws->dirty_overflow ) ) ) return ULONG_MAX;
  return fd_ulong_min( FD_VOLATILE_CONST( ws->dirty_cnt ), FD_WAVESTATE_DIRTY_MAX );
}
