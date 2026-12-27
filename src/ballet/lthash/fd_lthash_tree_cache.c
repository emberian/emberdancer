#include "fd_lthash_tree_cache.h"
#include "../blake3/fd_blake3_private.h"
#include <stddef.h>

#define FD_LTHASH_TREE_CACHE_MAGIC (0xfd17a57ee3c00001UL) /* fd lthash tree cache ver 1 (with CV pool) */

/* Single-image fallback trees (carry shadow msg[] copy for callers
   that pass only a single account image without version/dirty info). */
#define CLASS_CNT (4UL)
#define SLOT_CNT  (24UL)
static ulong const class_data_max[ CLASS_CNT ] = { 256UL<<10, 1UL<<20, 2UL<<20, FD_LTHASH_TREE_CACHE_DATA_MAX };
static ulong const class_slot_cnt[ CLASS_CNT ] = {       8UL,     8UL,     4UL,                          4UL };

/* Versioned CV-only Merkle trees (no shadow msg[] copy: ~16x denser,
   8-way set-associative O(1) lookup, covering 4 KiB..10 MiB). */
#define CV_CLASS_CNT (5UL)
#define CV_WAYS      (8UL)
#define CV_SLOT_CNT  (1168UL) /* (64+32+32+16+2)*8 */
#define CV_HEAD_SZ   (8UL)
#define CV_FOOT_SZ   (65UL)
#define CV_CHUNK_SZ  (1024UL)
#define CV_SZ        (32UL)
#define CV_LEVEL_MAX (32UL)
#define CV_MAX_CHUNKS ((CV_HEAD_SZ+FD_LTHASH_TREE_CACHE_CV_DATA_MAX+CV_FOOT_SZ+CV_CHUNK_SZ-1UL)/CV_CHUNK_SZ)
#define CV_BM_WORDS   ((CV_MAX_CHUNKS+63UL)/64UL)
#define CV_SPARSE_MAX (256UL)

static ulong const cv_class_data_max[ CV_CLASS_CNT ] = { 32UL<<10, 256UL<<10, 1UL<<20, 2UL<<20, FD_LTHASH_TREE_CACHE_CV_DATA_MAX };
static ulong const cv_class_set_cnt [ CV_CLASS_CNT ] = {     64UL,      32UL,    32UL,    16UL,                                2UL };

struct __attribute__((aligned(64))) slot {
  ulong lock;  /* 1 while a join uses the tree and this struct */
  ulong stamp; /* order of the last use */
  ulong off;   /* of the tree, from the start of the cache.  Never changes. */
  uchar pubkey[ 32 ];
};
typedef struct slot slot_t;

struct __attribute__((aligned(64))) cv_slot {
  /* Cache line 0: hot 8-way scan & lock */
  ulong lock;      /* 1 while a join uses the tree and this struct */
  ulong stamp;     /* LRU order */
  ulong cv_off;    /* offset of cv_tree_t from cache base (immutable) */
  uint  line;      /* accdb cache line cidx, or UINT_MAX if empty/unversioned */
  uint  data_len;
  uchar pubkey[ 32 ];

  /* Cache line 1: exact version verification */
  ulong line_seq;
  ulong lamports;
  int   executable;
  uint  _pad;
  uchar owner[ 32 ];
};
typedef struct cv_slot cv_slot_t;

FD_STATIC_ASSERT( sizeof(cv_slot_t)==128UL, cv_slot_layout );
FD_STATIC_ASSERT( offsetof(cv_slot_t, line_seq)==64UL, cv_slot_split );

struct __attribute__((aligned(64))) cv_tree {
  fd_lthash_value_t hash;
  ulong             msg_sz;
  ulong             level_cnt;
  ulong             level_off[ CV_LEVEL_MAX ];
  ulong             node_cnt [ CV_LEVEL_MAX ];
  /* Followed by cv[ node_max * 32 ] (32B-aligned). */
};
typedef struct cv_tree cv_tree_t;

FD_STATIC_ASSERT( (sizeof(cv_tree_t) & 63UL)==0UL, cv_tree_align );

struct __attribute__((aligned(FD_LTHASH_TREE_CACHE_ALIGN))) fd_lthash_tree_cache {
  ulong     magic;
  ulong     stamp     __attribute__((aligned(64)));
  ulong     cv_stamp  __attribute__((aligned(64)));
  slot_t    slot   [ SLOT_CNT    ];
  cv_slot_t cv_slot[ CV_SLOT_CNT ];
};

static inline ulong
cv_chunk_max( ulong data_max ) {
  return ( CV_HEAD_SZ+data_max+CV_FOOT_SZ+CV_CHUNK_SZ-1UL )/CV_CHUNK_SZ;
}

static inline ulong
cv_node_max( ulong n ) {
  return 2UL*n+CV_LEVEL_MAX;
}

static inline ulong
cv_tree_footprint( ulong data_max ) {
  ulong n = cv_chunk_max( data_max );
  return fd_ulong_align_up( sizeof(cv_tree_t) + cv_node_max( n )*CV_SZ, 64UL );
}

ulong
fd_lthash_tree_cache_align( void ) {
  return FD_LTHASH_TREE_CACHE_ALIGN;
}

ulong
fd_lthash_tree_cache_footprint( void ) {
  ulong sz = sizeof(fd_lthash_tree_cache_t);
  for( ulong c=0UL; c<CLASS_CNT; c++ ) {
    sz += class_slot_cnt[ c ]*fd_lthash_tree_footprint( class_data_max[ c ] );
  }
  sz = fd_ulong_align_up( sz, 64UL );
  for( ulong c=0UL; c<CV_CLASS_CNT; c++ ) {
    sz += cv_class_set_cnt[ c ]*CV_WAYS*cv_tree_footprint( cv_class_data_max[ c ] );
  }
  return fd_ulong_align_up( sz, FD_LTHASH_TREE_CACHE_ALIGN );
}

void *
fd_lthash_tree_cache_new( void * shmem ) {
  if( FD_UNLIKELY( !shmem ) ) { FD_LOG_WARNING(( "NULL shmem" )); return NULL; }
  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, FD_LTHASH_TREE_CACHE_ALIGN ) ) ) { FD_LOG_WARNING(( "misaligned shmem" )); return NULL; }

  fd_lthash_tree_cache_t * cache = shmem;
  memset( cache, 0, fd_lthash_tree_cache_footprint() ); /* prefault every page up front */
  ulong    off  = sizeof(fd_lthash_tree_cache_t);
  slot_t * slot = cache->slot;
  for( ulong c=0UL; c<CLASS_CNT; c++ ) {
    for( ulong i=0UL; i<class_slot_cnt[ c ]; i++, slot++ ) {
      slot->off = off;
      fd_lthash_tree_new( (uchar *)cache+off, class_data_max[ c ] );
      off += fd_lthash_tree_footprint( class_data_max[ c ] );
    }
  }
  FD_TEST( slot==cache->slot+SLOT_CNT );

  off = fd_ulong_align_up( off, 64UL );
  cv_slot_t * cs = cache->cv_slot;
  for( ulong c=0UL; c<CV_CLASS_CNT; c++ ) {
    ulong fp  = cv_tree_footprint( cv_class_data_max[ c ] );
    ulong cnt = cv_class_set_cnt[ c ]*CV_WAYS;
    for( ulong i=0UL; i<cnt; i++, cs++ ) {
      cs->cv_off = off;
      cs->line   = UINT_MAX;
      off += fp;
    }
  }
  FD_TEST( cs==cache->cv_slot+CV_SLOT_CNT );

  FD_COMPILER_MFENCE();
  FD_VOLATILE( cache->magic ) = FD_LTHASH_TREE_CACHE_MAGIC;
  FD_COMPILER_MFENCE();
  return shmem;
}

fd_lthash_tree_cache_t *
fd_lthash_tree_cache_join( void * shcache ) {
  if( FD_UNLIKELY( !shcache ) ) { FD_LOG_WARNING(( "NULL shcache" )); return NULL; }
  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shcache, FD_LTHASH_TREE_CACHE_ALIGN ) ) ) { FD_LOG_WARNING(( "misaligned shcache" )); return NULL; }
  fd_lthash_tree_cache_t * cache = shcache;
  if( FD_UNLIKELY( cache->magic!=FD_LTHASH_TREE_CACHE_MAGIC ) ) { FD_LOG_WARNING(( "bad magic" )); return NULL; }
  return cache;
}

int
fd_lthash_tree_cache_hash( fd_lthash_tree_cache_t * cache,
                           uchar const              pubkey[ static 32 ],
                           uchar const              owner [ static 32 ],
                           ulong                    lamports,
                           int                      executable,
                           uchar const *            data,
                           ulong                    data_len,
                           fd_lthash_value_t *      out,
                           ulong *                  chunk_cnt ) {
  if( FD_UNLIKELY( data_len<FD_LTHASH_TREE_CACHE_DATA_MIN || data_len>FD_LTHASH_TREE_CACHE_DATA_MAX ) ) return 0;
  slot_t * set = cache->slot;
  ulong    c   = 0UL;
  while( data_len>class_data_max[ c ] ) set += class_slot_cnt[ c++ ];

  /* Reads without the lock: they only decide which tree is asked for.
     The wrong one costs time but gives the same hash. */
  slot_t * use = NULL;
  slot_t * old = NULL;
  for( ulong i=0UL; i<class_slot_cnt[ c ]; i++ ) {
    slot_t * s = set+i;
    if( !memcmp( s->pubkey, pubkey, 32UL ) ) { use = s; break; }
    if( FD_VOLATILE_CONST( s->lock ) ) continue;
    if( !old || FD_VOLATILE_CONST( s->stamp )<FD_VOLATILE_CONST( old->stamp ) ) old = s;
  }
  if( !use ) use = old;
  if( FD_UNLIKELY( !use || FD_ATOMIC_CAS( &use->lock, 0UL, 1UL ) ) ) return 0;
  FD_COMPILER_MFENCE();

  memcpy( use->pubkey, pubkey, 32UL );
  use->stamp = 1UL+FD_ATOMIC_FETCH_AND_ADD( &cache->stamp, 1UL );
  *out = *fd_lthash_tree_hash( (fd_lthash_tree_t *)( (uchar *)cache+use->off ), pubkey, owner, lamports, executable, data, data_len, chunk_cnt );

  FD_COMPILER_MFENCE();
  FD_VOLATILE( use->lock ) = 0UL;
  return 1;
}

/* =====================================================================
   Versioned CV-Only BLAKE3 Merkle Tree Engine
   ===================================================================== */

static inline ulong
cv_class_of( ulong data_len ) {
  ulong c = 0UL;
  while( c<CV_CLASS_CNT-1UL && data_len>cv_class_data_max[ c ] ) c++;
  return c;
}

static inline cv_slot_t *
cv_set_of( fd_lthash_tree_cache_t * cache,
           ulong                    c,
           uchar const              pubkey[ static 32 ] ) {
  cv_slot_t * base = cache->cv_slot;
  for( ulong i=0UL; i<c; i++ ) base += cv_class_set_cnt[ i ]*CV_WAYS;
  ulong h = fd_ulong_hash( FD_LOAD( ulong, pubkey ) ^ FD_LOAD( ulong, pubkey+8UL ) );
  return base + ( h & ( cv_class_set_cnt[ c ]-1UL ) )*CV_WAYS;
}

static inline cv_slot_t const *
cv_set_of_const( fd_lthash_tree_cache_t const * cache,
                 ulong                          c,
                 uchar const                    pubkey[ static 32 ] ) {
  cv_slot_t const * base = cache->cv_slot;
  for( ulong i=0UL; i<c; i++ ) base += cv_class_set_cnt[ i ]*CV_WAYS;
  ulong h = fd_ulong_hash( FD_LOAD( ulong, pubkey ) ^ FD_LOAD( ulong, pubkey+8UL ) );
  return base + ( h & ( cv_class_set_cnt[ c ]-1UL ) )*CV_WAYS;
}

static inline int
cv_slot_matches( cv_slot_t const *             s,
                 fd_lthash_tree_acct_t const * a ) {
  return a->line!=UINT_MAX               &&
         s->line      ==a->line          &&
         s->line_seq  ==a->line_seq      &&
         s->data_len  ==(uint)a->data_len &&
         s->lamports  ==a->lamports      &&
         s->executable==!!a->executable  &&
         !memcmp( s->pubkey, a->pubkey, 32UL ) &&
         !memcmp( s->owner,  a->owner,  32UL );
}

static inline void
cv_slot_store_meta( cv_slot_t *                   s,
                    fd_lthash_tree_acct_t const * a ) {
  memcpy( s->pubkey, a->pubkey, 32UL );
  memcpy( s->owner,  a->owner,  32UL );
  s->line       = a->line;
  s->line_seq   = a->line_seq;
  s->data_len   = (uint)a->data_len;
  s->lamports   = a->lamports;
  s->executable = !!a->executable;
}

static inline void
cv_make_foot( fd_lthash_tree_acct_t const * a,
              uchar                         foot[ static CV_FOOT_SZ ] ) {
  foot[ 0 ] = (uchar)!!a->executable;
  memcpy( foot+ 1UL, a->owner,  32UL );
  memcpy( foot+33UL, a->pubkey, 32UL );
}

/* Returns pointer to the bytes of BLAKE3 leaf chunk c (0..chunk_cnt-1).
   Interior chunks point directly into a->data (zero copy); only the
   first chunk (c==0) and tail 1..2 chunks touching the 65B footer are
   assembled in scratch[0..2]. */
static inline uchar const *
cv_chunk_msg( ulong                         c,
              ulong                         chunk_cnt,
              fd_lthash_tree_acct_t const * a,
              uchar const                   foot[ static CV_FOOT_SZ ],
              uchar                         edge[ 3 ][ CV_CHUNK_SZ ],
              ushort *                      out_sz ) {
  ulong const data_len = a->data_len;
  ulong const msg_sz   = CV_HEAD_SZ+data_len+CV_FOOT_SZ;
  ulong const start    = c<<10;
  ulong const sz       = fd_ulong_min( msg_sz-start, CV_CHUNK_SZ );
  *out_sz = (ushort)sz;
  if( FD_LIKELY( start>=CV_HEAD_SZ && start+sz<=CV_HEAD_SZ+data_len ) ) {
    return a->data + ( start-CV_HEAD_SZ );
  }
  uchar * scratch = edge[ c==0UL ? 0UL : ( c==chunk_cnt-1UL ? 2UL : 1UL ) ];
  ulong   pos     = 0UL;
  if( start<CV_HEAD_SZ ) {
    ulong h_len = fd_ulong_min( CV_HEAD_SZ-start, sz );
    uchar hdr[ 8 ];
    FD_STORE( ulong, hdr, a->lamports );
    memcpy( scratch, hdr+start, h_len );
    pos += h_len;
  }
  ulong cur = start+pos;
  if( pos<sz && cur<CV_HEAD_SZ+data_len ) {
    ulong d_off = cur-CV_HEAD_SZ;
    ulong d_len = fd_ulong_min( data_len-d_off, sz-pos );
    memcpy( scratch+pos, a->data+d_off, d_len );
    pos += d_len;
  }
  cur = start+pos;
  if( pos<sz ) {
    ulong f_off = cur-( CV_HEAD_SZ+data_len );
    ulong f_len = sz-pos;
    memcpy( scratch+pos, foot+f_off, f_len );
  }
  return scratch;
}

static inline void
cv_tree_init_levels( cv_tree_t * t,
                     ulong       msg_sz ) {
  ulong chunk_cnt = ( msg_sz+CV_CHUNK_SZ-1UL )>>10;
  t->msg_sz    = msg_sz;
  t->level_cnt = 0UL;
  for( ulong n=chunk_cnt, off=0UL;; n=( n+1UL )>>1 ) {
    t->level_off[ t->level_cnt ] = off;
    t->node_cnt [ t->level_cnt ] = n;
    t->level_cnt++;
    off += n;
    if( n==2UL ) break;
  }
}

static inline void
cv_tree_fini_root( cv_tree_t * t,
                   uchar const * cv ) {
  uchar root_msg[ 64 ] __attribute__((aligned(64)));
  uchar root_cv [ 32 ] __attribute__((aligned(32)));
  memcpy( root_msg, cv + CV_SZ*t->level_off[ t->level_cnt-1UL ], 64UL );
  memcpy( root_cv,  FD_BLAKE3_IV, 32UL );
  fd_blake3_xof_2048( root_msg, root_cv, 0UL, 64U, FD_BLAKE3_FLAG_ROOT|FD_BLAKE3_FLAG_PARENT, t->hash.bytes );
}

/* Builds the entire CV tree and 2048-byte LtHash for account a from
   scratch.  Returns chunk_cnt. */
static ulong
cv_tree_build_full( cv_tree_t *                   t,
                    fd_lthash_tree_acct_t const * a ) {
  ulong const msg_sz    = CV_HEAD_SZ+a->data_len+CV_FOOT_SZ;
  ulong const chunk_cnt = ( msg_sz+CV_CHUNK_SZ-1UL )>>10;
  cv_tree_init_levels( t, msg_sz );

  uchar * cv = (uchar *)( t+1UL );
  uchar foot[ CV_FOOT_SZ ];
  cv_make_foot( a, foot );
  uchar edge[ 3 ][ CV_CHUNK_SZ ] __attribute__((aligned(64)));

  fd_blake3_op_t ops[ FD_BLAKE3_PARA_MAX ];
  ulong          op_cnt = 0UL;

  /* Level 0: all leaf chunks */
  for( ulong c=0UL; c<chunk_cnt; c++ ) {
    ushort sz;
    uchar const * msg = cv_chunk_msg( c, chunk_cnt, a, foot, edge, &sz );
    ops[ op_cnt++ ] = (fd_blake3_op_t){ .msg=msg, .out=cv+c*CV_SZ, .counter=c, .sz=sz, .flags=0 };
    if( op_cnt==FD_BLAKE3_PARA_MAX ) { fd_blake3_batch_hash( ops, op_cnt ); op_cnt = 0UL; }
  }
  if( op_cnt ) { fd_blake3_batch_hash( ops, op_cnt ); op_cnt = 0UL; }

  /* Levels 1..level_cnt-1: all parent nodes */
  for( ulong l=1UL; l<t->level_cnt; l++ ) {
    uchar * lv_cv   = cv + CV_SZ*t->level_off[ l ];
    uchar * sub_cv  = cv + CV_SZ*t->level_off[ l-1UL ];
    ulong   sub_cnt = t->node_cnt[ l-1UL ];
    ulong   cnt     = t->node_cnt[ l ];
    for( ulong i=0UL; i<cnt; i++ ) {
      if( FD_UNLIKELY( 2UL*i+1UL>=sub_cnt ) ) {
        memcpy( lv_cv+i*CV_SZ, sub_cv+2UL*i*CV_SZ, CV_SZ );
        continue;
      }
      ops[ op_cnt++ ] = (fd_blake3_op_t){ .msg=sub_cv+2UL*i*CV_SZ, .out=lv_cv+i*CV_SZ, .counter=0UL, .sz=64, .flags=FD_BLAKE3_FLAG_PARENT };
      if( op_cnt==FD_BLAKE3_PARA_MAX ) { fd_blake3_batch_hash( ops, op_cnt ); op_cnt = 0UL; }
    }
    if( op_cnt ) { fd_blake3_batch_hash( ops, op_cnt ); op_cnt = 0UL; }
  }

  cv_tree_fini_root( t, cv );
  return chunk_cnt;
}

/* Recomputes only the leaf chunks marked in leaf_bits[0..nwords-1] and
   their ancestor internal nodes up to the root, updating t->hash. */
static ulong
cv_tree_update_dirty( cv_tree_t *                   t,
                      fd_lthash_tree_acct_t const * a,
                      ulong const *                 leaf_bits,
                      ulong                         nwords,
                      ulong                         dirty_leaf_cnt ) {
  if( FD_UNLIKELY( !dirty_leaf_cnt ) ) return 0UL;

  ulong const msg_sz    = CV_HEAD_SZ+a->data_len+CV_FOOT_SZ;
  ulong const chunk_cnt = ( msg_sz+CV_CHUNK_SZ-1UL )>>10;
  uchar *     cv        = (uchar *)( t+1UL );
  uchar       foot[ CV_FOOT_SZ ];
  cv_make_foot( a, foot );
  uchar edge[ 3 ][ CV_CHUNK_SZ ] __attribute__((aligned(64)));

  fd_blake3_op_t ops[ FD_BLAKE3_PARA_MAX ];
  ulong          op_cnt = 0UL;

  if( FD_LIKELY( dirty_leaf_cnt<=CV_SPARSE_MAX ) ) {
    /* O(k log N) sparse path: zero scanning of clean nodes. */
    uint  idx_buf[ 2 ][ CV_SPARSE_MAX ];
    ulong cur_cnt = 0UL;
    for( ulong w=0UL; w<nwords; w++ ) {
      for( ulong m=leaf_bits[ w ]; m; m=fd_ulong_pop_lsb( m ) ) {
        uint c = (uint)( ( w<<6 ) + (ulong)fd_ulong_find_lsb( m ) );
        idx_buf[ 0 ][ cur_cnt++ ] = c;
        ushort sz;
        uchar const * msg = cv_chunk_msg( (ulong)c, chunk_cnt, a, foot, edge, &sz );
        ops[ op_cnt++ ] = (fd_blake3_op_t){ .msg=msg, .out=cv+(ulong)c*CV_SZ, .counter=(ulong)c, .sz=sz, .flags=0 };
        if( op_cnt==FD_BLAKE3_PARA_MAX ) { fd_blake3_batch_hash( ops, op_cnt ); op_cnt = 0UL; }
      }
    }
    if( op_cnt ) { fd_blake3_batch_hash( ops, op_cnt ); op_cnt = 0UL; }

    ulong sel = 0UL;
    for( ulong l=1UL; l<t->level_cnt; l++ ) {
      uint const * src     = idx_buf[ sel ];
      uint *       dst     = idx_buf[ sel^1UL ];
      ulong        nxt_cnt = 0UL;
      uchar *      lv_cv   = cv + CV_SZ*t->level_off[ l ];
      uchar *      sub_cv  = cv + CV_SZ*t->level_off[ l-1UL ];
      ulong        sub_cnt = t->node_cnt[ l-1UL ];
      for( ulong k=0UL; k<cur_cnt; k++ ) {
        uint p = src[ k ]>>1;
        if( nxt_cnt && dst[ nxt_cnt-1UL ]==p ) continue;
        dst[ nxt_cnt++ ] = p;
        if( FD_UNLIKELY( 2UL*(ulong)p+1UL>=sub_cnt ) ) {
          memcpy( lv_cv+(ulong)p*CV_SZ, sub_cv+2UL*(ulong)p*CV_SZ, CV_SZ );
          continue;
        }
        ops[ op_cnt++ ] = (fd_blake3_op_t){ .msg=sub_cv+2UL*(ulong)p*CV_SZ, .out=lv_cv+(ulong)p*CV_SZ, .counter=0UL, .sz=64, .flags=FD_BLAKE3_FLAG_PARENT };
        if( op_cnt==FD_BLAKE3_PARA_MAX ) { fd_blake3_batch_hash( ops, op_cnt ); op_cnt = 0UL; }
      }
      if( op_cnt ) { fd_blake3_batch_hash( ops, op_cnt ); op_cnt = 0UL; }
      cur_cnt = nxt_cnt;
      sel    ^= 1UL;
    }
  } else {
    /* Dense bitset path for > 256 dirty chunks. */
    ulong bm[ 2 ][ CV_BM_WORDS ];
    ulong nxt_words = ( t->node_cnt[ 1 ]+63UL )>>6;
    memset( bm[ 1 ], 0, nxt_words*sizeof(ulong) );

    for( ulong w=0UL; w<nwords; w++ ) {
      for( ulong m=leaf_bits[ w ]; m; m=fd_ulong_pop_lsb( m ) ) {
        ulong c = ( w<<6 ) + (ulong)fd_ulong_find_lsb( m );
        ushort sz;
        uchar const * msg = cv_chunk_msg( c, chunk_cnt, a, foot, edge, &sz );
        ops[ op_cnt++ ] = (fd_blake3_op_t){ .msg=msg, .out=cv+c*CV_SZ, .counter=c, .sz=sz, .flags=0 };
        if( op_cnt==FD_BLAKE3_PARA_MAX ) { fd_blake3_batch_hash( ops, op_cnt ); op_cnt = 0UL; }
        ulong p = c>>1;
        bm[ 1 ][ p>>6 ] |= 1UL<<( p&63UL );
      }
    }
    if( op_cnt ) { fd_blake3_batch_hash( ops, op_cnt ); op_cnt = 0UL; }

    ulong sel = 1UL;
    for( ulong l=1UL; l<t->level_cnt; l++ ) {
      ulong   cur_words = ( t->node_cnt[ l ]+63UL )>>6;
      ulong   has_next  = l+1UL<t->level_cnt;
      if( has_next ) {
        ulong nw = ( t->node_cnt[ l+1UL ]+63UL )>>6;
        memset( bm[ sel^1UL ], 0, nw*sizeof(ulong) );
      }
      uchar * lv_cv   = cv + CV_SZ*t->level_off[ l ];
      uchar * sub_cv  = cv + CV_SZ*t->level_off[ l-1UL ];
      ulong   sub_cnt = t->node_cnt[ l-1UL ];
      for( ulong w=0UL; w<cur_words; w++ ) {
        for( ulong m=bm[ sel ][ w ]; m; m=fd_ulong_pop_lsb( m ) ) {
          ulong p = ( w<<6 ) + (ulong)fd_ulong_find_lsb( m );
          if( has_next ) {
            ulong gp = p>>1;
            bm[ sel^1UL ][ gp>>6 ] |= 1UL<<( gp&63UL );
          }
          if( FD_UNLIKELY( 2UL*p+1UL>=sub_cnt ) ) {
            memcpy( lv_cv+p*CV_SZ, sub_cv+2UL*p*CV_SZ, CV_SZ );
            continue;
          }
          ops[ op_cnt++ ] = (fd_blake3_op_t){ .msg=sub_cv+2UL*p*CV_SZ, .out=lv_cv+p*CV_SZ, .counter=0UL, .sz=64, .flags=FD_BLAKE3_FLAG_PARENT };
          if( op_cnt==FD_BLAKE3_PARA_MAX ) { fd_blake3_batch_hash( ops, op_cnt ); op_cnt = 0UL; }
        }
      }
      if( op_cnt ) { fd_blake3_batch_hash( ops, op_cnt ); op_cnt = 0UL; }
      sel ^= 1UL;
    }
  }

  cv_tree_fini_root( t, cv );
  return dirty_leaf_cnt;
}

static inline void
cv_mark_leaf( ulong * leaf_bits,
              ulong   c,
              ulong * cnt ) {
  ulong bit = 1UL<<( c&63UL );
  if( !( leaf_bits[ c>>6 ] & bit ) ) {
    leaf_bits[ c>>6 ] |= bit;
    (*cnt)++;
  }
}

/* Computes exact 1 KiB BLAKE3 leaf bitmask of chunks that may differ
   between pre and post (both live with equal data_len).  Returns number
   of set bits. */
static ulong
cv_diff_leaves( fd_lthash_tree_acct_t const * pre,
                fd_lthash_tree_acct_t const * post,
                ulong const                   dirty_bits[ 4 ],
                uint                          dirty_shift,
                ulong *                       leaf_bits,
                ulong                         nwords ) {
  ulong const dlen      = post->data_len;
  ulong const msg_sz    = CV_HEAD_SZ+dlen+CV_FOOT_SZ;
  ulong const chunk_cnt = ( msg_sz+CV_CHUNK_SZ-1UL )>>10;
  ulong       dirty_cnt = 0UL;

  memset( leaf_bits, 0, nwords*sizeof(ulong) );

  if( post->lamports!=pre->lamports ) cv_mark_leaf( leaf_bits, 0UL, &dirty_cnt );
  if( !!post->executable!=!!pre->executable || memcmp( post->owner, pre->owner, 32UL ) ) {
    ulong f0 = ( CV_HEAD_SZ+dlen )>>10;
    ulong f1 = ( CV_HEAD_SZ+dlen+CV_FOOT_SZ-1UL )>>10;
    for( ulong c=f0; c<=f1; c++ ) cv_mark_leaf( leaf_bits, c, &dirty_cnt );
  }

  if( dirty_shift && dirty_bits ) {
    ulong mask = ( 1UL<<dirty_shift )-1UL;
    ulong cnt  = ( dlen+mask )>>dirty_shift;
    if( cnt>256UL ) cnt = 256UL;
    ulong c = 0UL;
    while( c<cnt ) {
      ulong w    = c>>6;
      ulong word = dirty_bits[ w ] & ( ~0UL<<( c&63UL ) );
      if( !word ) { c = ( w+1UL )<<6; continue; }
      ulong c0 = ( w<<6 ) + (ulong)fd_ulong_find_lsb( word );
      if( c0>=cnt ) break;
      /* Extend contiguous run across word boundaries */
      ulong c1 = c0+1UL;
      while( c1<cnt && ( ( dirty_bits[ c1>>6 ]>>( c1&63UL ) ) & 1UL ) ) c1++;
      ulong lo = c0<<dirty_shift;
      ulong hi = fd_ulong_min( c1<<dirty_shift, dlen );
      if( lo<hi ) {
        ulong l0 = ( CV_HEAD_SZ+lo      )>>10;
        ulong l1 = ( CV_HEAD_SZ+hi-1UL  )>>10;
        if( pre->data && l1>l0 ) {
          /* Narrow coarse dirty ranges to only 1 KiB chunks that changed */
          for( ulong lc=l0; lc<=l1; lc++ ) {
            ulong d_lo = lc ? ( lc<<10 )-CV_HEAD_SZ : 0UL;
            if( d_lo>=dlen ) break;
            ulong d_hi = fd_ulong_min( ( ( lc+1UL )<<10 )-CV_HEAD_SZ, dlen );
            if( memcmp( post->data+d_lo, pre->data+d_lo, d_hi-d_lo ) ) {
              cv_mark_leaf( leaf_bits, lc, &dirty_cnt );
            }
          }
        } else {
          for( ulong lc=l0; lc<=l1; lc++ ) cv_mark_leaf( leaf_bits, lc, &dirty_cnt );
        }
      }
      c = c1;
    }
  } else {
    /* Opaque write: compare post->data vs pre->data per 1 KiB BLAKE3 chunk */
    for( ulong lc=0UL; lc<chunk_cnt; lc++ ) {
      ulong d_lo = lc ? ( lc<<10 )-CV_HEAD_SZ : 0UL;
      if( d_lo>=dlen ) break;
      ulong d_hi = fd_ulong_min( ( ( lc+1UL )<<10 )-CV_HEAD_SZ, dlen );
      if( memcmp( post->data+d_lo, pre->data+d_lo, d_hi-d_lo ) ) {
        cv_mark_leaf( leaf_bits, lc, &dirty_cnt );
      }
    }
  }

  return dirty_cnt;
}

static void
cv_hash_simple( fd_lthash_tree_acct_t const * a,
                fd_lthash_value_t *           out ) {
  if( FD_UNLIKELY( !a || !a->lamports ) ) { fd_lthash_zero( out ); return; }
  uchar foot[ CV_FOOT_SZ ];
  cv_make_foot( a, foot );
  fd_blake3_t b3[ 1 ];
  fd_blake3_init( b3 );
  fd_blake3_append( b3, &a->lamports, CV_HEAD_SZ );
  if( a->data_len ) fd_blake3_append( b3, a->data, a->data_len );
  fd_blake3_append( b3, foot, CV_FOOT_SZ );
  fd_blake3_fini_2048( b3, out->bytes );
}

static inline cv_slot_t *
cv_slot_acquire( fd_lthash_tree_cache_t * cache,
                 ulong                    c,
                 uchar const              pubkey[ static 32 ] ) {
  cv_slot_t * set = cv_set_of( cache, c, pubkey );
  cv_slot_t * use = NULL;
  cv_slot_t * old = NULL;
  for( ulong i=0UL; i<CV_WAYS; i++ ) {
    cv_slot_t * s = set+i;
    if( s->line!=UINT_MAX && !memcmp( s->pubkey, pubkey, 32UL ) ) { use = s; break; }
    if( FD_VOLATILE_CONST( s->lock ) ) continue;
    if( !old || FD_VOLATILE_CONST( s->stamp )<FD_VOLATILE_CONST( old->stamp ) ) old = s;
  }
  if( !use ) use = old;
  if( FD_UNLIKELY( !use || FD_ATOMIC_CAS( &use->lock, 0UL, 1UL ) ) ) return NULL;
  FD_COMPILER_MFENCE();
  return use;
}

static inline void
cv_slot_release( cv_slot_t * s ) {
  FD_COMPILER_MFENCE();
  FD_VOLATILE( s->lock ) = 0UL;
}

int
fd_lthash_tree_cache_cv_match( fd_lthash_tree_cache_t const * cache,
                               fd_lthash_tree_acct_t const *  pre ) {
  if( FD_UNLIKELY( !cache || !pre || !pre->lamports || pre->line==UINT_MAX ||
                   pre->data_len<FD_LTHASH_TREE_CACHE_CV_DATA_MIN ||
                   pre->data_len>FD_LTHASH_TREE_CACHE_CV_DATA_MAX ) ) return 0;
  ulong             c   = cv_class_of( pre->data_len );
  cv_slot_t const * set = cv_set_of_const( cache, c, pre->pubkey );
  for( ulong i=0UL; i<CV_WAYS; i++ ) {
    cv_slot_t const * s = set+i;
    if( FD_VOLATILE_CONST( s->lock ) ) continue;
    if( FD_UNLIKELY( s->line==pre->line &&
                     s->data_len==(uint)pre->data_len &&
                     !memcmp( s->pubkey, pre->pubkey, 32UL ) &&
                     s->line_seq==pre->line_seq &&
                     s->lamports==pre->lamports &&
                     s->executable==!!pre->executable &&
                     !memcmp( s->owner, pre->owner, 32UL ) ) ) return 1;
  }
  return 0;
}

int
fd_lthash_tree_cache_cv_seed( fd_lthash_tree_cache_t *       cache,
                              fd_lthash_tree_acct_t const *  acct,
                              fd_lthash_value_t *            out_hash,
                              ulong *                        out_chunks_hashed ) {
  if( FD_UNLIKELY( !cache || !acct || !acct->lamports || !acct->data ||
                   acct->data_len<FD_LTHASH_TREE_CACHE_CV_DATA_MIN ||
                   acct->data_len>FD_LTHASH_TREE_CACHE_CV_DATA_MAX ) ) return 0;
  ulong       c   = cv_class_of( acct->data_len );
  cv_slot_t * use = cv_slot_acquire( cache, c, acct->pubkey );
  if( FD_UNLIKELY( !use ) ) return 0;
  cv_tree_t * tree   = (cv_tree_t *)( (uchar *)cache + use->cv_off );
  ulong const msg_sz = CV_HEAD_SZ+acct->data_len+CV_FOOT_SZ;
  ulong       chunks = 0UL;
  if( FD_UNLIKELY( !cv_slot_matches( use, acct ) || tree->msg_sz!=msg_sz ) ) {
    chunks = cv_tree_build_full( tree, acct );
    cv_slot_store_meta( use, acct );
  }
  use->stamp = 1UL+FD_ATOMIC_FETCH_AND_ADD( &cache->cv_stamp, 1UL );
  if( out_hash ) *out_hash = tree->hash;
  cv_slot_release( use );
  if( out_chunks_hashed ) *out_chunks_hashed = chunks;
  return 1;
}

int
fd_lthash_tree_cache_cv_delta( fd_lthash_tree_cache_t *       cache,
                               fd_lthash_tree_acct_t const *  pre,
                               fd_lthash_tree_acct_t const *  post,
                               ulong const                    dirty_bits[ 4 ],
                               uint                           dirty_shift,
                               fd_lthash_value_t const *      pre_known_hash,
                               fd_lthash_value_t *            out_pre,
                               fd_lthash_value_t *            out_post,
                               ulong *                        out_chunks_hashed ) {
  if( FD_UNLIKELY( !cache ) ) return 0;

  int pre_live  = pre  && pre->lamports;
  int post_live = post && post->lamports;
  int pre_cv    = pre_live  && pre->data_len >=FD_LTHASH_TREE_CACHE_CV_DATA_MIN && pre->data_len <=FD_LTHASH_TREE_CACHE_CV_DATA_MAX;
  int post_cv   = post_live && post->data_len>=FD_LTHASH_TREE_CACHE_CV_DATA_MIN && post->data_len<=FD_LTHASH_TREE_CACHE_CV_DATA_MAX;
  if( FD_UNLIKELY( !pre_cv && !post_cv ) ) return 0;

  ulong chunks = 0UL;

  /* Common case: both live, same size, in CV range. */
  if( FD_LIKELY( pre_cv && post_cv && pre->data_len==post->data_len ) ) {
    ulong       c   = cv_class_of( post->data_len );
    cv_slot_t * use = cv_slot_acquire( cache, c, post->pubkey );
    if( FD_UNLIKELY( !use ) ) return 0;
    cv_tree_t * tree = (cv_tree_t *)( (uchar *)cache + use->cv_off );

    ulong const msg_sz    = CV_HEAD_SZ+post->data_len+CV_FOOT_SZ;
    ulong const chunk_cnt = ( msg_sz+CV_CHUNK_SZ-1UL )>>10;
    ulong const nwords    = ( chunk_cnt+63UL )>>6;
    ulong       leaf_bits[ CV_BM_WORDS ];

    if( FD_LIKELY( cv_slot_matches( use, pre ) && tree->msg_sz==msg_sz ) ) {
      if( FD_UNLIKELY( !dirty_shift && !pre->data ) ) {
        cv_slot_release( use );
        return 0;
      }
      if( out_pre ) *out_pre = tree->hash;
      ulong dirty_cnt = cv_diff_leaves( pre, post, dirty_bits, dirty_shift, leaf_bits, nwords );
      chunks = cv_tree_update_dirty( tree, post, leaf_bits, nwords, dirty_cnt );
      cv_slot_store_meta( use, post );
      use->stamp = 1UL+FD_ATOMIC_FETCH_AND_ADD( &cache->cv_stamp, 1UL );
      if( out_post ) *out_post = tree->hash;
      cv_slot_release( use );
      if( out_chunks_hashed ) *out_chunks_hashed = chunks;
      return 1;
    }

    if( pre_known_hash ) {
      if( out_pre ) *out_pre = *pre_known_hash;
      chunks = cv_tree_build_full( tree, post );
      cv_slot_store_meta( use, post );
      use->stamp = 1UL+FD_ATOMIC_FETCH_AND_ADD( &cache->cv_stamp, 1UL );
      if( out_post ) *out_post = tree->hash;
      cv_slot_release( use );
      if( out_chunks_hashed ) *out_chunks_hashed = chunks;
      return 1;
    }

    if( FD_UNLIKELY( !pre->data ) ) {
      cv_slot_release( use );
      return 0;
    }

    /* Cold miss, need both pre and post: build pre once, then apply
       incremental dirty delta to post (N+k chunks instead of 2N). */
    ulong c_pre = cv_tree_build_full( tree, pre );
    if( out_pre ) *out_pre = tree->hash;
    ulong dirty_cnt = cv_diff_leaves( pre, post, dirty_bits, dirty_shift, leaf_bits, nwords );
    ulong c_post    = cv_tree_update_dirty( tree, post, leaf_bits, nwords, dirty_cnt );
    cv_slot_store_meta( use, post );
    use->stamp = 1UL+FD_ATOMIC_FETCH_AND_ADD( &cache->cv_stamp, 1UL );
    if( out_post ) *out_post = tree->hash;
    cv_slot_release( use );
    if( out_chunks_hashed ) *out_chunks_hashed = c_pre + c_post;
    return 1;
  }

  /* Asymmetric cases: create, close, or resize. */
  if( !pre_live ) {
    if( out_pre ) fd_lthash_zero( out_pre );
  } else if( pre_known_hash ) {
    if( out_pre ) *out_pre = *pre_known_hash;
  } else if( pre_cv ) {
    ulong       c   = cv_class_of( pre->data_len );
    cv_slot_t * use = cv_slot_acquire( cache, c, pre->pubkey );
    int         hit = 0;
    if( FD_LIKELY( use ) ) {
      cv_tree_t * tree = (cv_tree_t *)( (uchar *)cache + use->cv_off );
      ulong const msg_sz = CV_HEAD_SZ+pre->data_len+CV_FOOT_SZ;
      if( cv_slot_matches( use, pre ) && tree->msg_sz==msg_sz ) {
        if( out_pre ) *out_pre = tree->hash;
        use->stamp = 1UL+FD_ATOMIC_FETCH_AND_ADD( &cache->cv_stamp, 1UL );
        hit = 1;
      }
      cv_slot_release( use );
    }
    if( !hit ) {
      if( FD_UNLIKELY( !pre->data ) ) return 0;
      if( out_pre ) cv_hash_simple( pre, out_pre );
      chunks += ( CV_HEAD_SZ+pre->data_len+CV_FOOT_SZ+CV_CHUNK_SZ-1UL )>>10;
    }
  } else {
    if( FD_UNLIKELY( !pre->data && pre->data_len ) ) return 0;
    if( out_pre ) cv_hash_simple( pre, out_pre );
    chunks += ( CV_HEAD_SZ+pre->data_len+CV_FOOT_SZ+CV_CHUNK_SZ-1UL )>>10;
  }

  if( !post_live ) {
    if( out_post ) fd_lthash_zero( out_post );
  } else if( post_cv ) {
    ulong       c   = cv_class_of( post->data_len );
    cv_slot_t * use = cv_slot_acquire( cache, c, post->pubkey );
    if( FD_LIKELY( use ) ) {
      cv_tree_t * tree = (cv_tree_t *)( (uchar *)cache + use->cv_off );
      chunks += cv_tree_build_full( tree, post );
      cv_slot_store_meta( use, post );
      use->stamp = 1UL+FD_ATOMIC_FETCH_AND_ADD( &cache->cv_stamp, 1UL );
      if( out_post ) *out_post = tree->hash;
      cv_slot_release( use );
    } else {
      if( out_post ) cv_hash_simple( post, out_post );
      chunks += ( CV_HEAD_SZ+post->data_len+CV_FOOT_SZ+CV_CHUNK_SZ-1UL )>>10;
    }
  } else {
    if( out_post ) cv_hash_simple( post, out_post );
    chunks += ( CV_HEAD_SZ+post->data_len+CV_FOOT_SZ+CV_CHUNK_SZ-1UL )>>10;
  }

  if( out_chunks_hashed ) *out_chunks_hashed = chunks;
  return 1;
}
