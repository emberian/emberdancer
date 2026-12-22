#include "fd_lthash_tree_cache.h"

#define FD_LTHASH_TREE_CACHE_MAGIC (0xfd17a57ee3c00000UL) /* fd lthash tree cache ver 0 */

/* Trees by size of account.  Twice as many of each size would avoid
   another 5% of the bytes hashed for mainnet blocks. */
#define CLASS_CNT (4UL)
#define SLOT_CNT  (84UL)
static ulong const class_data_max[ CLASS_CNT ] = { 256UL<<10, 1UL<<20, 2UL<<20, FD_LTHASH_TREE_CACHE_DATA_MAX };
static ulong const class_slot_cnt[ CLASS_CNT ] = {      32UL,    32UL,    16UL,                          4UL };

struct __attribute__((aligned(64))) slot {
  ulong lock;  /* 1 while a join uses the tree and this struct */
  ulong stamp; /* order of the last use */
  ulong off;   /* of the tree, from the start of the cache.  Never changes. */
  uchar pubkey[ 32 ];
};
typedef struct slot slot_t;

struct __attribute__((aligned(FD_LTHASH_TREE_CACHE_ALIGN))) fd_lthash_tree_cache {
  ulong  magic;
  ulong  stamp __attribute__((aligned(64)));
  slot_t slot[ SLOT_CNT ];
};

ulong
fd_lthash_tree_cache_align( void ) {
  return FD_LTHASH_TREE_CACHE_ALIGN;
}

ulong
fd_lthash_tree_cache_footprint( void ) {
  ulong sz = sizeof(fd_lthash_tree_cache_t);
  for( ulong c=0UL; c<CLASS_CNT; c++ ) sz += class_slot_cnt[ c ]*fd_lthash_tree_footprint( class_data_max[ c ] );
  return fd_ulong_align_up( sz, FD_LTHASH_TREE_CACHE_ALIGN );
}

void *
fd_lthash_tree_cache_new( void * shmem ) {
  if( FD_UNLIKELY( !shmem ) ) { FD_LOG_WARNING(( "NULL shmem" )); return NULL; }
  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, FD_LTHASH_TREE_CACHE_ALIGN ) ) ) { FD_LOG_WARNING(( "misaligned shmem" )); return NULL; }

  fd_lthash_tree_cache_t * cache = shmem;
  memset( cache, 0, fd_lthash_tree_cache_footprint() ); /* all of it, so that no page is touched for the first time while replaying */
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
