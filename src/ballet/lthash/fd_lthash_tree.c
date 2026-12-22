#include "fd_lthash_tree.h"
#include "../blake3/fd_blake3_private.h"

/* What is hashed: lamports, data, then a footer of the executable flag,
   the owner and the address */
#define HEAD_SZ   (8UL)
#define FOOT_SZ   (65UL)
#define CHUNK_SZ  (1024UL)
#define CV_SZ     (32UL)
#define LEVEL_MAX (32UL)

struct __attribute__((aligned(FD_LTHASH_TREE_ALIGN))) fd_lthash_tree_private {
  fd_lthash_value_t hash;
  ulong data_max;
  ulong msg_sz;     /* 0 if the tree has seen no account */
  ulong level_cnt;  /* levels below the root.  The last one has 2 nodes. */
  ulong level_off[ LEVEL_MAX ]; /* index of the first node of each */
  ulong node_cnt [ LEVEL_MAX ];
  ulong msg_off;    /* from the start of the struct */
  ulong cv_off;
  ulong dirty_off;  /* a byte for each node, all 0 between calls */
};

static inline ulong
chunk_max( ulong data_max ) {
  return ( HEAD_SZ+data_max+FOOT_SZ+CHUNK_SZ-1UL )/CHUNK_SZ;
}

/* Nodes of a tree with n leaves: n + n/2 + ..., rounded up each time */
static inline ulong
node_max( ulong n ) {
  return 2UL*n+LEVEL_MAX;
}

ulong
fd_lthash_tree_footprint( ulong data_max ) {
  ulong n = chunk_max( data_max );
  return fd_ulong_align_up( sizeof(fd_lthash_tree_t) + n*CHUNK_SZ + node_max( n )*( CV_SZ+1UL ), FD_LTHASH_TREE_ALIGN );
}

fd_lthash_tree_t *
fd_lthash_tree_new( void * mem,
                    ulong  data_max ) {
  fd_lthash_tree_t * t = mem;
  ulong              n = chunk_max( data_max );
  t->data_max  = data_max;
  t->msg_sz    = 0UL;
  t->msg_off   = sizeof(fd_lthash_tree_t);
  t->cv_off    = t->msg_off + n*CHUNK_SZ;
  t->dirty_off = t->cv_off  + node_max( n )*CV_SZ;
  memset( (uchar *)t+t->dirty_off, 0, node_max( n ) );
  return t;
}

ulong
fd_lthash_tree_data_max( fd_lthash_tree_t const * t ) {
  return t->data_max;
}

/* Copies src over dst and marks each chunk of msg this changes.  dst is
   at offset off of msg. */
static void
tree_put( uchar *       msg,
          uchar *       dirty,
          ulong         off,
          uchar const * src,
          ulong         sz ) {
  while( sz ) {
    ulong n = fd_ulong_min( sz, CHUNK_SZ-( off&( CHUNK_SZ-1UL ) ) );
    if( FD_UNLIKELY( memcmp( msg+off, src, n ) ) ) {
      memcpy( msg+off, src, n );
      dirty[ off/CHUNK_SZ ] = 1;
    }
    off += n;
    src += n;
    sz  -= n;
  }
}

fd_lthash_value_t const *
fd_lthash_tree_hash( fd_lthash_tree_t * t,
                     uchar const        pubkey[ static 32 ],
                     uchar const        owner [ static 32 ],
                     ulong              lamports,
                     int                executable,
                     uchar const *      data,
                     ulong              data_len,
                     ulong *            opt_chunk_cnt ) {
  FD_TEST( lamports && data_len>=CHUNK_SZ && data_len<=t->data_max );
  uchar * msg   = (uchar *)t+t->msg_off;
  uchar * cv    = (uchar *)t+t->cv_off;
  uchar * dirty = (uchar *)t+t->dirty_off;

  uchar foot[ FOOT_SZ ];
  foot[ 0 ] = (uchar)!!executable;
  memcpy( foot+ 1UL, owner,  32UL );
  memcpy( foot+33UL, pubkey, 32UL );

  ulong msg_sz    = HEAD_SZ+data_len+FOOT_SZ;
  ulong chunk_cnt = ( msg_sz+CHUNK_SZ-1UL )/CHUNK_SZ;
  if( FD_LIKELY( msg_sz==t->msg_sz ) ) {
    tree_put( msg, dirty, 0UL,              (uchar const *)&lamports, HEAD_SZ  );
    tree_put( msg, dirty, HEAD_SZ,          data,                     data_len );
    tree_put( msg, dirty, HEAD_SZ+data_len, foot,                     FOOT_SZ  );
  } else {
    memcpy( msg,                  &lamports, HEAD_SZ  );
    memcpy( msg+HEAD_SZ,          data,      data_len );
    memcpy( msg+HEAD_SZ+data_len, foot,      FOOT_SZ  );
    memset( dirty, 1, chunk_cnt );
    t->msg_sz    = msg_sz;
    t->level_cnt = 0UL;
    for( ulong n=chunk_cnt, off=0UL;; n=( n+1UL )/2UL ) {
      t->level_off[ t->level_cnt ] = off;
      t->node_cnt [ t->level_cnt ] = n;
      t->level_cnt++;
      off += n;
      if( n==2UL ) break;
    }
  }

  ulong hashed = 0UL;
  for( ulong l=0UL; l<t->level_cnt; l++ ) {
    uchar * lv_cv     = cv   +CV_SZ*t->level_off[ l ];
    uchar * lv_dirty  = dirty+      t->level_off[ l ];
    uchar * sub_cv    = l ? cv   +CV_SZ*t->level_off[ l-1UL ] : NULL;
    uchar * sub_dirty = l ? dirty+      t->level_off[ l-1UL ] : NULL;
    ulong   sub_cnt   = l ? t->node_cnt[ l-1UL ] : 0UL;

    fd_blake3_op_t ops[ FD_BLAKE3_PARA_MAX ];
    ulong          op_cnt = 0UL;
    for( ulong i=0UL; i<t->node_cnt[ l ]; i++ ) {
      if( !l ) {
        if( FD_LIKELY( !lv_dirty[ i ] ) ) continue;
        ops[ op_cnt++ ] = (fd_blake3_op_t){ .msg = msg+i*CHUNK_SZ, .out = lv_cv+i*CV_SZ, .counter = i, .sz = (ushort)fd_ulong_min( msg_sz-i*CHUNK_SZ, CHUNK_SZ ), .flags = 0 };
        hashed++;
      } else {
        int pair = 2UL*i+1UL<sub_cnt;
        if( FD_LIKELY( !( sub_dirty[ 2UL*i ] | ( pair && sub_dirty[ 2UL*i+1UL ] ) ) ) ) continue;
        lv_dirty[ i ] = 1;
        if( FD_UNLIKELY( !pair ) ) { memcpy( lv_cv+i*CV_SZ, sub_cv+2UL*i*CV_SZ, CV_SZ ); continue; } /* an odd one moves up as it is */
        ops[ op_cnt++ ] = (fd_blake3_op_t){ .msg = sub_cv+2UL*i*CV_SZ, .out = lv_cv+i*CV_SZ, .counter = 0UL, .sz = 64, .flags = FD_BLAKE3_FLAG_PARENT };
      }
      if( op_cnt==FD_BLAKE3_PARA_MAX ) { fd_blake3_batch_hash( ops, op_cnt ); op_cnt = 0UL; }
    }
    if( op_cnt ) fd_blake3_batch_hash( ops, op_cnt );
  }
  for( ulong l=0UL; l<t->level_cnt; l++ ) if( hashed ) memset( dirty+t->level_off[ l ], 0, t->node_cnt[ l ] );

  if( FD_LIKELY( hashed ) ) {
    uchar root_msg[ 64 ] __attribute__((aligned(64)));
    uchar root_cv [ 32 ] __attribute__((aligned(32)));
    memcpy( root_msg, cv+CV_SZ*t->level_off[ t->level_cnt-1UL ], 64UL );
    memcpy( root_cv,  FD_BLAKE3_IV, 32UL );
    fd_blake3_xof_2048( root_msg, root_cv, 0UL, 64U, FD_BLAKE3_FLAG_ROOT|FD_BLAKE3_FLAG_PARENT, t->hash.bytes );
  }
  if( opt_chunk_cnt ) *opt_chunk_cnt = hashed;
  return &t->hash;
}

fd_lthash_value_t const *
fd_lthash_tree_last( fd_lthash_tree_t const * t,
                     uchar const              pubkey[ static 32 ],
                     uchar const              owner [ static 32 ],
                     ulong                    lamports,
                     int                      executable,
                     ulong                    data_len ) {
  uchar const * msg  = (uchar const *)t+t->msg_off;
  uchar const * foot = msg+HEAD_SZ+data_len;
  if( t->msg_sz!=HEAD_SZ+data_len+FOOT_SZ || FD_LOAD( ulong, msg )!=lamports || foot[ 0 ]!=(uchar)!!executable ||
      memcmp( foot+1UL, owner, 32UL ) || memcmp( foot+33UL, pubkey, 32UL ) ) return NULL;
  return &t->hash;
}
