#include "fd_footer_cache.h"

ulong
fd_footer_cache_align( void ) {
  return FD_FOOTER_CACHE_ALIGN;
}

ulong
fd_footer_cache_footprint( void ) {
  return sizeof(fd_footer_cache_t);
}

void *
fd_footer_cache_new( void * shmem ) {
  if( FD_UNLIKELY( !shmem ) ) {
    FD_LOG_WARNING(( "NULL shmem" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shmem, fd_footer_cache_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shmem" ));
    return NULL;
  }

  fd_footer_cache_t * cache = (fd_footer_cache_t *)shmem;
  fd_memset( cache, 0, sizeof(fd_footer_cache_t) );

  FD_COMPILER_MFENCE();
  FD_VOLATILE( cache->magic ) = FD_FOOTER_CACHE_MAGIC;
  FD_COMPILER_MFENCE();

  return shmem;
}

fd_footer_cache_t *
fd_footer_cache_join( void * shcache ) {
  if( FD_UNLIKELY( !shcache ) ) {
    FD_LOG_WARNING(( "NULL shcache" ));
    return NULL;
  }

  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)shcache, fd_footer_cache_align() ) ) ) {
    FD_LOG_WARNING(( "misaligned shcache" ));
    return NULL;
  }

  fd_footer_cache_t * cache = (fd_footer_cache_t *)shcache;

  if( FD_UNLIKELY( cache->magic!=FD_FOOTER_CACHE_MAGIC ) ) {
    FD_LOG_WARNING(( "bad magic" ));
    return NULL;
  }

  return cache;
}

void
fd_footer_cache_hash_msg( fd_footer_cache_t * cache,
                          uchar const *       msg,
                          ulong               msg_sz,
                          fd_bls_hash_t *    h ) {
  fd_bls_hash_t const * hit = fd_footer_cache_hash_query( cache, msg, msg_sz );
  if( hit ) { *h = *hit; return; }
  fd_bls_hash_msg( msg, msg_sz, h );
  fd_footer_cache_hash_insert( cache, msg, msg_sz, h );
}

void
fd_footer_cache_hash_insert( fd_footer_cache_t *    cache,
                             uchar const *          msg,
                             ulong                  msg_sz,
                             fd_bls_hash_t const * h ) {
  FD_TEST( msg_sz && msg_sz<=FD_FOOTER_CACHE_MSG_MAX );
  ulong i = cache->next++ % FD_FOOTER_CACHE_MSG_CNT;
  cache->e[ i ].sz = msg_sz;
  memcpy( cache->e[ i ].msg, msg, msg_sz );
  cache->e[ i ].h  = *h;
}

fd_lthash_value_t const *
fd_footer_cache_memo_query( fd_footer_cache_memo_t const * memo,
                            uchar const                    pubkey[ static FD_HASH_FOOTPRINT ],
                            uchar const                    owner[ static FD_HASH_FOOTPRINT ],
                            ulong                          lamports,
                            int                            executable,
                            uchar const *                  data,
                            ulong                          data_len ) {
  int hit = lamports && memo->lamports==lamports && memo->data_len==data_len && memo->executable==!!executable &&
            fd_memeq( memo->pubkey, pubkey, 32UL ) && fd_memeq( memo->owner, owner, 32UL ) &&
            fd_memeq( memo->data, data, data_len );
  return hit ? &memo->lthash : NULL;
}

int
fd_footer_cache_memo_insert( fd_footer_cache_memo_t * memo,
                             uchar const              pubkey[ static FD_HASH_FOOTPRINT ],
                             uchar const              owner[ static FD_HASH_FOOTPRINT ],
                             ulong                    lamports,
                             int                      executable,
                             uchar const *            data,
                             ulong                    data_len,
                             uchar const *            old_data ) {
  if( FD_UNLIKELY( !lamports || data_len>FD_FOOTER_CACHE_MEMO_DATA_MAX ) ) {
    memo->lamports = 0UL;
    return 0;
  }
  /* Only the full-sized image has four cached chunks.  Compare the
     entire input of each before reusing its chaining value. */
  if( memo->lamports && memo->data_len==FD_FOOTER_CACHE_MEMO_DATA_MAX && data_len==memo->data_len ) {
    ulong const first = FD_BLAKE3_CHUNK_SZ-sizeof(ulong);
    ulong const last  = first+2UL*FD_BLAKE3_CHUNK_SZ;
    if( memo->lamports!=lamports || !fd_memeq( old_data, data, first ) ) memo->dirty |= 1U;
    for( ulong i=1UL; i<3UL; i++ ) {
      ulong off = i*FD_BLAKE3_CHUNK_SZ-sizeof(ulong);
      if( !fd_memeq( old_data+off, data+off, FD_BLAKE3_CHUNK_SZ ) ) memo->dirty |= 1U<<i;
    }
    if( memo->executable!=!!executable || !fd_memeq( memo->owner, owner, 32UL ) ||
        !fd_memeq( memo->pubkey, pubkey, 32UL ) || !fd_memeq( old_data+last, data+last, data_len-last ) ) memo->dirty |= 8U;
  } else {
    memo->dirty = 15U;
  }

  fd_memcpy( memo->pubkey, pubkey, 32UL );
  fd_memcpy( memo->owner,  owner,  32UL );
  memo->lamports   = lamports;
  memo->data_len   = data_len;
  memo->executable = !!executable;
  if( data!=memo->data ) fd_memcpy( memo->data, data, data_len );
  return 1;
}

void
fd_footer_cache_memo_edited( fd_footer_cache_memo_t * memo,
                             fd_acc_t const *         acc ) {
  /* The hashed image begins with the balance, eight bytes before the
     data, and ends with the executable flag and the keys in its last
     chunk. */
  if( FD_UNLIKELY( memo->lamports!=acc->lamports       ) ) memo->dirty |= 1U;
  if( FD_UNLIKELY( memo->executable!=!!acc->executable ) ) memo->dirty |= 8U;
  for( ulong lo, hi=0UL; fd_accdb_acc_dirty_next( acc, &lo, &hi ); ) {
    for( ulong i=( lo+8UL )/FD_BLAKE3_CHUNK_SZ; i<=( hi+7UL )/FD_BLAKE3_CHUNK_SZ; i++ ) memo->dirty |= 1U<<i;
  }
  memo->lamports   = acc->lamports;
  memo->executable = !!acc->executable;
}

fd_bls_hash_t const *
fd_footer_cache_hash_query( fd_footer_cache_t const * cache,
                            uchar const *             msg,
                            ulong                     msg_sz ) {
  FD_TEST( msg_sz && msg_sz<=FD_FOOTER_CACHE_MSG_MAX );
  for( ulong i=0UL; i<FD_FOOTER_CACHE_MSG_CNT; i++ ) {
    if( cache->e[ i ].sz==msg_sz && !memcmp( cache->e[ i ].msg, msg, msg_sz ) ) return &cache->e[ i ].h;
  }
  return NULL;
}
