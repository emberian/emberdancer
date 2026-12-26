#include "fd_ed25519_lane_cache.h"

#if !defined(FD_ED25519_CRC_IMPL_AVX512)

/* Nothing would use it */

ulong fd_ed25519_lane_cache_footprint( ulong ent_cnt ) { (void)ent_cnt; return FD_ED25519_LANE_CACHE_ALIGN; }

void *
fd_ed25519_lane_cache_new( void * mem,
                           ulong  ent_cnt,
                           ulong  seed ) {
  (void)ent_cnt; (void)seed;
  return mem;
}

fd_ed25519_lane_join_t *
fd_ed25519_lane_cache_join( fd_ed25519_lane_join_t * join,
                            void *                   shcache ) {
  (void)shcache;
  memset( join, 0, sizeof(fd_ed25519_lane_join_t) );
  return join;
}

#else

#include "crc/avx512/fd_ed25519_avx512_impl.h"

#define SEG_CNT     (4UL)   /* a scalar is sum_g 2^(64 g) times a part of 64 bits */
#define K_ENT_CNT   ((ulong)FD_ED25519_LANE_K_CNT+1UL) /* [0..8] for radix-16 digits */
#define S_ENT_CNT   ((ulong)FD_ED25519_LANE_S_CNT+1UL) /* [0..128] for radix-256 digits */

#define WAY_CNT      (4UL)
#define FILTER_RATIO (4UL)
#define WAIT_MAX     FD_ED25519_LANE_CACHE_WAIT_MAX /* keys that a build makes tables for */
#define WAIT_SIG_MAX (16UL)  /* signatures by waiting keys after which a build is worth it for fewer */
#define KEY_COST     (4UL)   /* verified signatures that pay for a key's tables */
#define CREDIT_MAX   (512UL)

#define LANE_CACHE_MAGIC (0xfd1a5eca25519000UL) /* fd lane cache ver 0 */

struct __attribute__((aligned(64))) fd_ed25519_lane_key {
  fd_ed25519_lane_base_entry_t ent[ SEG_CNT ][ K_ENT_CNT ]; /* ent[g][i] is [i 2^(64 g)](-A) */
};

struct __attribute__((aligned(64))) set {
  uchar key[ WAY_CNT ][ 32 ];
  ulong ver[ WAY_CNT ]; /* odd while key and tables are written, 0 if there never was a key */
  ulong use[ WAY_CNT ]; /* when it was used last.  Only decides who has to go, so races do not matter. */
};
typedef struct set set_t;

struct __attribute__((aligned(FD_ED25519_LANE_CACHE_ALIGN))) fd_ed25519_lane_cache {
  ulong magic;
  ulong set_cnt;    /* power of 2 */
  ulong filter_cnt; /* power of 2 */
  ulong seed;
  ulong set_off;    /* offsets from the cache, which is mapped at different addresses */
  ulong filter_off; /* hashes of keys that were offered once */
  ulong key_off;    /* WAY_CNT per set */

  fd_ed25519_lane_base_entry_t base[ SEG_CNT ][ S_ENT_CNT ] __attribute__((aligned(64))); /* base[g][i] is [i 2^(64 g)]B */
};

/* p = [2^n]p */
static void
dbl_n( fd_ed25519_lane_point_t * p,
       ulong                     n ) {
  for( ulong i=1UL; i<n; i++ ) fd_ed25519_lane_point_dbl_nt( &p->X, &p->Y, &p->Z, &p->X, &p->Y, &p->Z, &p->T );
  fd_ed25519_lane_point_dbl( &p->X, &p->Y, &p->Z, &p->T, &p->X, &p->Y, &p->Z, &p->T );
}

static inline void
ent_copy( fd_ed25519_lane_base_entry_t *  dst,
          fd_ed25519_lane_entry_t const * src,
          ulong                           lane ) {
  for( ulong c=0UL; c<20UL; c++ ) dst->v[ c ] = src->v[ c ][ lane ];
}

/* base_init computes the tables of B: the points of segment g in lane
   g, eight multiples at a time. */

static void
base_init( fd_ed25519_lane_cache_t * cache ) {
  static uchar const b_enc[ 32 ] = { 0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
                                     0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66 };
  uchar const * enc[ 8 ];
  for( ulong l=0UL; l<8UL; l++ ) enc[ l ] = b_enc;
  fd_ed25519_lane_point_t p, q;
  int ok;
  fd_ed25519_lane_decode( &q, enc, &ok );
  FD_TEST( ok==0xff );
  p = q;
  for( ulong g=1UL; g<SEG_CNT; g++ ) {
    dbl_n( &q, 64UL );
    int up = 0xff & ~( ( 1<<g )-1 ); /* lanes g and up go on */
    for( ulong i=0UL; i<5UL; i++ ) {
      p.X.limb[ i ] = wwl_if( up, q.X.limb[ i ], p.X.limb[ i ] );
      p.Y.limb[ i ] = wwl_if( up, q.Y.limb[ i ], p.Y.limb[ i ] );
      p.Z.limb[ i ] = wwl_if( up, q.Z.limb[ i ], p.Z.limb[ i ] );
      p.T.limb[ i ] = wwl_if( up, q.T.limb[ i ], p.T.limb[ i ] );
    }
  }

  fd_ed25519_lane_entry_t zero[ 1 ];
  memset( zero, 0, sizeof(zero) );
  for( ulong l=0UL; l<8UL; l++ ) zero->v[ 0 ][ l ] = zero->v[ 5 ][ l ] = 1UL;
  for( ulong g=0UL; g<SEG_CNT; g++ ) ent_copy( &cache->base[ g ][ 0 ], zero, g );

  fd_ed25519_lane_point_t acc = p; /* the next multiple */
  for( ulong i=1UL; i<S_ENT_CNT; i+=8UL ) {
    fd_ed25519_lane_point_t m[ 8 ];
    for( ulong j=0UL; j<8UL; j++ ) {
      m[ j ] = acc;
      fd_ed25519_lane_point_add( &acc.X, &acc.Y, &acc.Z, &acc.T, &m[ j ].X, &m[ j ].Y, &m[ j ].Z, &m[ j ].T, &p.X, &p.Y, &p.Z, &p.T );
    }
    fd_ed25519_lane_normalize_n( m, 8 );
    for( ulong j=0UL; j<8UL; j++ ) {
      fd_ed25519_lane_entry_t e[ 1 ];
      fd_ed25519_lane_entry_st( e, &m[ j ] );
      for( ulong g=0UL; g<SEG_CNT; g++ ) ent_copy( &cache->base[ g ][ i+j ], e, g );
    }
  }
}

ulong
fd_ed25519_lane_cache_footprint( ulong ent_cnt ) {
  if( FD_UNLIKELY( ent_cnt<WAY_CNT || ent_cnt>(1UL<<20) || !fd_ulong_is_pow2( ent_cnt ) ) ) return 0UL;
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND( l, alignof(fd_ed25519_lane_cache_t), sizeof(fd_ed25519_lane_cache_t)       );
  l = FD_LAYOUT_APPEND( l, alignof(set_t),                   ent_cnt/WAY_CNT*sizeof(set_t)         );
  l = FD_LAYOUT_APPEND( l, alignof(ulong),                   ent_cnt*FILTER_RATIO*sizeof(ulong)    );
  l = FD_LAYOUT_APPEND( l, alignof(fd_ed25519_lane_key_t),   ent_cnt*sizeof(fd_ed25519_lane_key_t) );
  return FD_LAYOUT_FINI( l, FD_ED25519_LANE_CACHE_ALIGN );
}

void *
fd_ed25519_lane_cache_new( void * mem,
                           ulong  ent_cnt,
                           ulong  seed ) {
  if( FD_UNLIKELY( !mem || !fd_ulong_is_aligned( (ulong)mem, FD_ED25519_LANE_CACHE_ALIGN ) || !fd_ed25519_lane_cache_footprint( ent_cnt ) ) ) {
    FD_LOG_WARNING(( "bad mem or ent_cnt" ));
    return NULL;
  }
  FD_SCRATCH_ALLOC_INIT( l, mem );
  fd_ed25519_lane_cache_t * cache = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_ed25519_lane_cache_t), sizeof(fd_ed25519_lane_cache_t)       );
  void *                    set   = FD_SCRATCH_ALLOC_APPEND( l, alignof(set_t),                   ent_cnt/WAY_CNT*sizeof(set_t)         );
  void *                    filt  = FD_SCRATCH_ALLOC_APPEND( l, alignof(ulong),                   ent_cnt*FILTER_RATIO*sizeof(ulong)    );
  void *                    key   = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_ed25519_lane_key_t),   ent_cnt*sizeof(fd_ed25519_lane_key_t) );
  memset( cache, 0, sizeof(fd_ed25519_lane_cache_t) );
  memset( set,   0, ent_cnt/WAY_CNT*sizeof(set_t) );
  memset( filt,  0, ent_cnt*FILTER_RATIO*sizeof(ulong) );
  cache->set_cnt    = ent_cnt/WAY_CNT;
  cache->filter_cnt = ent_cnt*FILTER_RATIO;
  cache->seed       = seed;
  cache->set_off    = (ulong)set -(ulong)mem;
  cache->filter_off = (ulong)filt-(ulong)mem;
  cache->key_off    = (ulong)key -(ulong)mem;
  base_init( cache );
  FD_COMPILER_MFENCE();
  FD_VOLATILE( cache->magic ) = LANE_CACHE_MAGIC;
  FD_COMPILER_MFENCE();
  return mem;
}

fd_ed25519_lane_join_t *
fd_ed25519_lane_cache_join( fd_ed25519_lane_join_t * join,
                            void *                   shcache ) {
  fd_ed25519_lane_cache_t * cache = shcache;
  if( FD_UNLIKELY( !cache || cache->magic!=LANE_CACHE_MAGIC ) ) { FD_LOG_WARNING(( "not a lane cache" )); return NULL; }
  memset( join, 0, sizeof(fd_ed25519_lane_join_t) );
  join->cache  = cache;
  join->credit = CREDIT_MAX;
  return join;
}

static inline set_t *                 cache_set   ( fd_ed25519_lane_cache_t * c ) { return (set_t *                )( (uchar *)c+c->set_off    ); }
static inline ulong *                 cache_filter( fd_ed25519_lane_cache_t * c ) { return (ulong *                )( (uchar *)c+c->filter_off ); }
static inline fd_ed25519_lane_key_t * cache_key   ( fd_ed25519_lane_cache_t * c ) { return (fd_ed25519_lane_key_t *)( (uchar *)c+c->key_off    ); }

static inline ulong
key_hash( fd_ed25519_lane_cache_t const * cache,
          uchar const                     public_key[ static 32 ] ) {
  return fd_hash( cache->seed, public_key, 32UL );
}

/* A busy set need not evict a signer while another set has room.
   Take four choices from the same hash.  A repeated choice (e.g. a
   one-set cache) is harmless.  No table moves after publication. */

#define CHOICE_CNT (4UL)

static inline ulong
key_set( fd_ed25519_lane_cache_t const * cache,
         ulong                           hash,
         ulong                           choice ) {
  return fd_ulong_rotate_right( hash, (int)(16UL*choice) ) & ( cache->set_cnt-1UL );
}

int
fd_ed25519_lane_cache_query( fd_ed25519_lane_join_t * join,
                             uchar const              public_key[ 32 ],
                             fd_ed25519_lane_ref_t *  ref ) {
  fd_ed25519_lane_cache_t * cache = join->cache;
  ulong hash = key_hash( cache, public_key );
  for( ulong i=0UL; i<CHOICE_CNT; i++ ) {
    ulong   idx = key_set( cache, hash, i );
    set_t * set = cache_set( cache )+idx;
    for( ulong w=0UL; w<WAY_CNT; w++ ) {
      ulong ver = FD_VOLATILE_CONST( set->ver[ w ] );
      FD_COMPILER_MFENCE(); /* the version before the key */
      if( !ver || ( ver&1UL ) || !fd_memeq( set->key[ w ], public_key, 32UL ) ) continue;
      FD_VOLATILE( set->use[ w ] ) = (ulong)fd_tickcount();
      fd_ed25519_lane_key_t const * key = cache_key( cache ) + idx*WAY_CNT + w;
      /* A signature reads most of the tables, in an order that nobody can
         foresee.  Fetch them while the messages are hashed. */
      for( ulong off=0UL; off<sizeof(fd_ed25519_lane_key_t); off+=64UL ) __builtin_prefetch( (uchar const *)key+off, 0, 2 );
      *ref = (fd_ed25519_lane_ref_t){ .key = key, .ver = &set->ver[ w ], .ver_seen = ver };
      return 1;
    }
  }
  return 0;
}

/* build makes the tables of the waiting keys, one per lane, and puts
   each in the emptiest of its sets, breaking ties in query order.
   If all are full, replace the least recently used of their entries. */

static void
build( fd_ed25519_lane_join_t * join ) {
  static uchar const identity_enc[ 32 ] = { 1 };
  fd_ed25519_lane_cache_t * cache = join->cache;
  ulong                     cnt   = join->wait_cnt;
  uchar const *             enc[ 8 ];
  for( ulong j=0UL; j<8UL; j++ ) enc[ j ] = j<cnt ? join->wait[ j ] : identity_enc;
  fd_ed25519_lane_point_t p;
  int ok;
  fd_ed25519_lane_decode( &p, enc, &ok );
  FD_TEST( ok==0xff ); /* the keys have verified signatures */
  fd_ed25519_lane_neg( &p.X, &p.X );
  fd_ed25519_lane_neg( &p.T, &p.T );

  /* Compute first, so that an entry is not odd for long */
  fd_ed25519_lane_entry_t t[ SEG_CNT ][ K_ENT_CNT ];
  for( ulong g=0UL; g<SEG_CNT; g++ ) {
    if( g ) dbl_n( &p, 64UL );
    fd_ed25519_lane_table( t[ g ], &p, FD_ED25519_LANE_K_CNT );
  }

  for( ulong j=0UL; j<cnt; j++ ) {
    ulong hash = key_hash( cache, join->wait[ j ] );
    ulong idx = 0UL, w = ULONG_MAX, ver = 0UL;
    ulong most_free = 0UL, oldest = ULONG_MAX;
    int   has = 0; /* another join may have been faster */
    for( ulong i=0UL; i<CHOICE_CNT; i++ ) {
      ulong   k   = key_set( cache, hash, i );
      set_t * cur = cache_set( cache )+k;
      ulong   free_cnt = 0UL;
      for( ulong v=0UL; v<WAY_CNT; v++ ) {
        ulong seen = FD_VOLATILE_CONST( cur->ver[ v ] );
        if( seen&1UL ) continue;
        if( !seen ) {
          if( ++free_cnt>most_free ) {
            most_free = free_cnt;
            idx = k; w = v; ver = seen;
          }
          continue;
        }
        has |= fd_memeq( cur->key[ v ], join->wait[ j ], 32UL );
        ulong use = FD_VOLATILE_CONST( cur->use[ v ] );
        if( !most_free && use<oldest ) {
          oldest = use;
          idx = k; w = v; ver = seen;
        }
      }
    }
    if( FD_UNLIKELY( has || w==ULONG_MAX ) ) continue;
    set_t * set = cache_set( cache )+idx;
    if( FD_UNLIKELY( FD_ATOMIC_CAS( &set->ver[ w ], ver, ver+1UL )!=ver ) ) continue;
    FD_COMPILER_MFENCE(); /* odd before the entry */
    memcpy( set->key[ w ], join->wait[ j ], 32UL );
    fd_ed25519_lane_key_t * key = cache_key( cache ) + idx*WAY_CNT + w;
    for( ulong g=0UL; g<SEG_CNT; g++ ) for( ulong i=0UL; i<K_ENT_CNT; i++ ) ent_copy( &key->ent[ g ][ i ], &t[ g ][ i ], j );
    FD_VOLATILE( set->use[ w ] ) = (ulong)fd_tickcount();
    FD_COMPILER_MFENCE(); /* the entry before even */
    FD_VOLATILE( set->ver[ w ] ) = ver+2UL;
  }
  join->wait_cnt     = 0UL;
  join->wait_sig_cnt = 0UL;
}

void
fd_ed25519_lane_cache_offer( fd_ed25519_lane_join_t * join,
                             uchar const              public_key[ 32 ] ) {
  fd_ed25519_lane_cache_t * cache = join->cache;
  join->credit = fd_ulong_min( join->credit+1UL, CREDIT_MAX );

  ulong   h    = key_hash( cache, public_key );
  ulong * slot = cache_filter( cache ) + ( fd_ulong_hash( h ) & ( cache->filter_cnt-1UL ) );
  if( FD_LIKELY( FD_VOLATILE_CONST( *slot )!=h ) ) { FD_VOLATILE( *slot ) = h; return; }

  int waits = 0;
  for( ulong j=0UL; j<join->wait_cnt; j++ ) waits |= fd_memeq( join->wait[ j ], public_key, 32UL );
  if( !waits ) {
    fd_ed25519_lane_ref_t ref[ 1 ];
    if( fd_ed25519_lane_cache_query( join, public_key, ref ) ) return; /* since the caller looked */
    if( FD_UNLIKELY( join->credit<KEY_COST ) ) return;
    join->credit -= KEY_COST;
    memcpy( join->wait[ join->wait_cnt++ ], public_key, 32UL );
  }
  join->wait_sig_cnt++;
  if( join->wait_cnt==WAIT_MAX || join->wait_sig_cnt>=WAIT_SIG_MAX ) build( join );
}

/* The additions of dsm in order.  Those of one of the eight steps j are
   the digits 2j+1 of k and, after four doublings, the digits 2j of k
   and j of s, always for all segments. */

#define STEP_CNT    (8UL)
#define STEP_ADDS   (3UL*SEG_CNT)
#define ADD_CNT     (STEP_CNT*STEP_ADDS)

struct digits {
  schar k[ 8 ][ 64 ]; /* radix 16, in [-8,7] */
  short s[ 8 ][ 32 ]; /* radix 256, in [-128,127] */
};
typedef struct digits digits_t;

static inline __attribute__((always_inline)) void
add_src( ulong const *                       src[ static 8 ],
         int                                 neg[ static 8 ],
         fd_ed25519_lane_cache_t const *     cache,
         fd_ed25519_lane_key_t const * const keys[ static 8 ],
         digits_t const *                    d,
         ulong                               n ) {
  ulong j = STEP_CNT-1UL-n/STEP_ADDS;
  ulong p = n%STEP_ADDS;
  ulong g = p%SEG_CNT;
  if( p<2UL*SEG_CNT ) {
    ulong i = 16UL*g + 2UL*j + (ulong)( p<SEG_CNT );
    for( ulong l=0UL; l<8UL; l++ ) {
      int v = d->k[ l ][ i ];
      neg[ l ] = v<0;
      src[ l ] = keys[ l ]->ent[ g ][ fd_int_abs( v ) ].v;
    }
  } else {
    ulong i = 8UL*g + j;
    for( ulong l=0UL; l<8UL; l++ ) {
      int v = d->s[ l ][ i ];
      neg[ l ] = v<0;
      src[ l ] = cache->base[ g ][ fd_int_abs( v ) ].v;
    }
  }
}

/* r = [k]a + [s]B in every lane, a being the point of the lane's tables
   (T of r unspecified).  The entries of an addition are gathered during
   the one before. */

struct __attribute__((aligned(4096))) dsm {
  fd_ed25519_lane_point_t acc;
  fd_ed25519_lane_sel_t   sel[ 2 ];
  ulong const *           src[ 8 ];
  int                     neg[ 8 ];
};
typedef struct dsm dsm_t;

static void
dsm( fd_ed25519_lane_point_t *           r,
     fd_ed25519_lane_cache_t const *     cache,
     uchar const                         k[ static 8 ][ 32 ],
     fd_ed25519_lane_key_t const * const keys[ static 8 ],
     uchar const                         s[ static 8 ][ 32 ] ) {
  digits_t d[ 1 ];
  for( ulong l=0UL; l<8UL; l++ ) {
    fd_ed25519_lane_recode16 ( d->k[ l ], k[ l ] );
    fd_ed25519_lane_recode256( d->s[ l ], s[ l ] );
  }
  dsm_t   L[ 1 ];
  fd_ed25519_lane_point_t * a = &L->acc;
  for( ulong i=0UL; i<5UL; i++ ) {
    a->X.limb[ i ] = a->T.limb[ i ] = wwl_zero();
    a->Y.limb[ i ] = a->Z.limb[ i ] = wwl_bcast( i==0UL );
  }
  add_src( L->src, L->neg, cache, keys, d, 0UL );
  fd_ed25519_lane_sel_gather( &L->sel[ 0 ], L->src, L->neg, 1UL );
  for( ulong n=0UL; n<ADD_CNT; n++ ) {
    ulong p = n%STEP_ADDS;
    if( ( p==0UL && n ) || p==SEG_CNT ) dbl_n( a, 4UL );
    fd_ed25519_lane_sel_t const * q   = &L->sel[  n     &1UL ];
    fd_ed25519_lane_sel_t *       nxt = &L->sel[ (n+1UL)&1UL ];
    add_src( L->src, L->neg, cache, keys, d, fd_ulong_min( n+1UL, ADD_CNT-1UL ) );
    if( p==SEG_CNT-1UL || p==STEP_ADDS-1UL ) { /* doublings do not read T */
      fd_ed25519_lane_point_add_affine_nt_pf( &a->X, &a->Y, &a->Z, &a->X, &a->Y, &a->Z, &a->T, &q->YpX, &q->YmX, &q->T2d, L->src, L->neg, 1UL, nxt );
    } else {
      fd_ed25519_lane_point_add_affine_pf( &a->X, &a->Y, &a->Z, &a->T, &a->X, &a->Y, &a->Z, &a->T, &q->YpX, &q->YmX, &q->T2d, L->src, L->neg, 1UL, nxt );
    }
  }
  *r = *a;
}

/* This is fd_r52x5_lane_verify_x8 for keys that are known to decode and
   not to be of small order: what is left to go wrong are S, R and the
   equation, in this order. */

int
fd_ed25519_lane_cache_verify( fd_ed25519_lane_join_t *      join,
                              uchar const * const           msgs[],
                              ulong const                   msg_szs[],
                              uchar const * const           sigs[],
                              uchar const * const           public_keys[],
                              fd_ed25519_lane_ref_t const   ref[],
                              fd_sha512_t *                 shas[],
                              int                           results[],
                              ulong                         cnt ) {
  FD_TEST( 0UL<cnt && cnt<=8UL );
  join->credit = fd_ulong_min( join->credit+cnt, CREDIT_MAX );

  uchar rc[ 8 ][ 32 ];
  int   live = 0;
  for( ulong j=0UL; j<cnt; j++ ) {
    results[ j ] = FD_ED25519_ERR_SIG;
    if( FD_UNLIKELY( !fd_curve25519_scalar_validate( sigs[ j ]+32 ) ) ) continue;
    if( FD_UNLIKELY( fd_ed25519_lane_r_canon( rc[ j ], sigs[ j ] ) ) ) continue; /* small order */
    live |= 1<<j;
  }
  if( FD_UNLIKELY( !live ) ) return 1; /* no table was needed to tell */

  /* k = SHA-512( R || A || msg ) mod L */
  uchar hash_in[ 8 ][ 64UL+FD_ED25519_LANE_HASH_COPY_MAX ];
  uchar hash   [ 8 ][ 64 ];
  fd_sha512_batch_t batch[ 1 ];
  fd_sha512_batch_init( batch );
  for( uint m=(uint)live; m; m&=m-1U ) {
    int j = fd_uint_find_lsb( m );
    if( FD_LIKELY( msg_szs[ j ]<=FD_ED25519_LANE_HASH_COPY_MAX ) ) {
      fd_memcpy( hash_in[ j ],    sigs[ j ],        32UL );
      fd_memcpy( hash_in[ j ]+32, public_keys[ j ], 32UL );
      if( msg_szs[ j ] ) fd_memcpy( hash_in[ j ]+64, msgs[ j ], msg_szs[ j ] );
      fd_sha512_batch_add( batch, hash_in[ j ], 64UL+msg_szs[ j ], hash[ j ] );
    } else {
      fd_sha512_fini( fd_sha512_append( fd_sha512_append( fd_sha512_append( fd_sha512_init( shas[ j ] ),
                      sigs[ j ], 32UL ), public_keys[ j ], 32UL ), msgs[ j ], msg_szs[ j ] ), hash[ j ] );
    }
  }
  fd_sha512_batch_fini( batch );

  /* Lanes without work compute zero times some key */
  uchar k[ 8 ][ 32 ] = {{0}};
  uchar s[ 8 ][ 32 ] = {{0}};
  fd_ed25519_lane_key_t const * lane_key[ 8 ];
  for( ulong j=0UL; j<8UL; j++ ) lane_key[ j ] = ref[ j<cnt ? j : 0UL ].key;
  for( uint m=(uint)live; m; m&=m-1U ) {
    int j = fd_uint_find_lsb( m );
    fd_curve25519_scalar_reduce( k[ j ], hash[ j ] );
    fd_memcpy( s[ j ], sigs[ j ]+32, 32UL );
  }

  fd_ed25519_lane_point_t R[ 1 ];
  dsm( R, join->cache, (uchar const (*)[ 32 ])k, lane_key, (uchar const (*)[ 32 ])s );
  FD_COMPILER_MFENCE(); /* the tables before the versions */
  for( ulong j=0UL; j<cnt; j++ ) if( FD_UNLIKELY( FD_VOLATILE_CONST( *ref[ j ].ver )!=ref[ j ].ver_seen ) ) return 0;

  ulong cx[ 8 ][ 5 ], cy[ 8 ][ 5 ];
  fd_ed25519_lane_affine_canon8( cx, cy, R );
  int bad = 0;
  for( uint m=(uint)live; m; m&=m-1U ) {
    int j = fd_uint_find_lsb( m );
    if( FD_LIKELY( fd_ed25519_lane_r_match( rc[ j ], cx[ j ], cy[ j ] ) ) ) results[ j ] = FD_ED25519_SUCCESS;
    else                                                                    bad |= 1<<j;
  }

  /* A signature that fails is one for another message if R decodes */
  for( uint m=(uint)bad; m; m&=m-1U ) {
    int j = fd_uint_find_lsb( m );
    fd_ed25519_crc_pt_t p;
    results[ j ] = fd_ed25519_crc_decode1( &p, sigs[ j ] ) ? FD_ED25519_ERR_MSG : FD_ED25519_ERR_SIG;
  }
  return 1;
}

#endif
