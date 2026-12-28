#include "fd_vote_queue.h"
#include "../../ballet/blake3/fd_blake3_private.h"
#include "../runtime/fd_hashes.h"
#include "../runtime/fd_emberdancer_cfg.h"

int
fd_vote_queue_verify( void ) {
  static FD_TL int verify = -1;
  if( FD_UNLIKELY( verify<0 ) ) {
    verify = fd_ed_env_verify( "EMBERDANCER_VERIFY_VOTE_FOOTER" );
    if( verify ) FD_LOG_NOTICE(( "checking footer vote account bytes and LtHash" ));
  }
  return verify;
}

/* Two chunks per account usually change.  Eight accounts give one
   batch of sixteen chunks, then sixteen pairs of chaining values. */

#define VOTE_BATCH (8UL)
#define IMAGE_SZ   (8UL+FD_FOOTER_CACHE_MEMO_DATA_MAX+65UL)
#define CHUNK_SZ   FD_BLAKE3_CHUNK_SZ

FD_STATIC_ASSERT( 3UL*CHUNK_SZ<IMAGE_SZ && IMAGE_SZ<=4UL*CHUNK_SZ, vote_chunk_count );
FD_STATIC_ASSERT( offsetof(fd_footer_cache_memo_t,pubkey)+32UL-offsetof(fd_footer_cache_memo_t,lamports)==IMAGE_SZ, vote_image_layout );

struct __attribute__((aligned(FD_VOTE_QUEUE_ALIGN))) fd_vote_queue {
  fd_lthash_value_t        delta[ 1 ];
  fd_lthash_value_t        reference[ 1 ];
  fd_footer_cache_memo_t * memo[ VOTE_BATCH ];
  ulong                    cnt;
  int                      verify;
};

FD_STATIC_ASSERT( sizeof (fd_vote_queue_t)==FD_VOTE_QUEUE_FOOTPRINT, vote_queue_footprint );
FD_STATIC_ASSERT( alignof(fd_vote_queue_t)==FD_VOTE_QUEUE_ALIGN,     vote_queue_align     );

fd_vote_queue_t *
fd_vote_queue_init( void * mem ) {
  fd_vote_queue_t * q = (fd_vote_queue_t *)mem;
  q->cnt    = 0UL;
  q->verify = fd_vote_queue_verify();
  fd_lthash_zero( q->delta );
  if( FD_UNLIKELY( q->verify ) ) fd_lthash_zero( q->reference );
  return q;
}

static void
compress_batch( fd_blake3_op_t * ops,
                ulong            cnt ) {
  for( ulong i=0UL; i<cnt; i+=FD_BLAKE3_PARA_MAX )
    fd_blake3_batch_hash( ops+i, fd_ulong_min( cnt-i, FD_BLAKE3_PARA_MAX ) );
}

static void
hash( fd_vote_queue_t * q ) {
  fd_blake3_op_t ops[ 4UL*VOTE_BATCH ];
  ulong cnt = 0UL;
  for( ulong i=0UL; i<q->cnt; i++ ) {
    fd_footer_cache_memo_t * m = q->memo[ i ];
    uchar const * msg = (uchar const *)m+offsetof(fd_footer_cache_memo_t,lamports);
    for( ulong j=0UL; j<4UL; j++ ) {
      if( !(m->dirty & (1U<<j)) ) continue;
      ops[ cnt++ ] = (fd_blake3_op_t){ .msg=msg+j*CHUNK_SZ, .out=m->cv[j], .counter=j,
                                       .sz=(ushort)fd_ulong_min( CHUNK_SZ, IMAGE_SZ-j*CHUNK_SZ ) };
    }
  }
  compress_batch( ops, cnt );

  uchar root[ VOTE_BATCH ][ 64 ] __attribute__((aligned(64)));
  cnt = 0UL;
  for( ulong i=0UL; i<q->cnt; i++ ) {
    for( ulong j=0UL; j<2UL; j++ ) {
      ops[ cnt++ ] = (fd_blake3_op_t){ .msg=q->memo[i]->cv[2UL*j], .out=root[i]+32UL*j,
                                       .sz=64, .flags=FD_BLAKE3_FLAG_PARENT };
    }
  }
  compress_batch( ops, cnt );

  uchar iv[ 32 ] __attribute__((aligned(32)));
  fd_memcpy( iv, FD_BLAKE3_IV, sizeof(iv) );
  for( ulong i=0UL; i<q->cnt; i++ ) {
    fd_footer_cache_memo_t * m = q->memo[ i ];
    fd_blake3_xof_2048( root[i], iv, 0UL, 64U, FD_BLAKE3_FLAG_ROOT|FD_BLAKE3_FLAG_PARENT, m->lthash.bytes );
    if( FD_UNLIKELY( q->verify ) ) {
      fd_lthash_value_t h[1];
      fd_hashes_account_lthash_simple( m->pubkey, m->owner, m->lamports, m->executable, m->data, m->data_len, h );
      FD_TEST( fd_lthash_eq( h, &m->lthash ) );
    }
    m->dirty = 0U;
    fd_lthash_add( q->delta, &m->lthash );
  }
  q->cnt = 0UL;
}

/* Uncached images have to be hashed before the account is released.
   Hash both versions together when the prior image missed. */
static void
hash_uncached( fd_vote_queue_t *         q,
               fd_acc_t const *          acc,
               fd_footer_cache_memo_t *  memo,
               fd_lthash_value_t const * pre ) {
  fd_lthash_value_t tmp[ 2 ];
  fd_lthash_value_t * post = memo ? &memo->lthash : tmp+1;
  if( pre ) {
    fd_hashes_account_lthash_simple( acc->pubkey, acc->owner, acc->lamports, acc->executable, acc->data, acc->data_len, post );
  } else {
    uchar const * pk[] = { acc->pubkey,           acc->pubkey     };
    uchar const * ow[] = { acc->prior_owner,      acc->owner      };
    ulong         la[] = { acc->prior_lamports,   acc->lamports   };
    int           ex[] = { acc->prior_executable, acc->executable };
    uchar const * da[] = { acc->prior_data,       acc->data       };
    ulong         dl[] = { acc->prior_data_len,   acc->data_len   };
    fd_lthash_value_t * out[] = { tmp, post };
    fd_hashes_account_lthash_xn( 2UL, pk, ow, la, ex, da, dl, out );
    fd_lthash_sub( q->delta, tmp );
  }
  fd_lthash_add( q->delta, post );
}

void
fd_vote_queue_store( fd_vote_queue_t *        q,
                     fd_acc_t const *         acc,
                     fd_footer_cache_memo_t * memo ) {
  int edited = memo && acc->data==memo->data;
  fd_lthash_value_t const * pre = NULL;
  if( edited ) {
    /* The prior image was checked before editing.  No batch may
       still need the bytes, but its completed hash is still here. */
    FD_TEST( !q->verify && ( memo->data_len!=FD_FOOTER_CACHE_MEMO_DATA_MAX || !memo->dirty ) );
    pre = &memo->lthash;
  } else if( memo ) {
    for( ulong i=0UL; i<q->cnt; i++ ) {
      if( FD_UNLIKELY( q->memo[ i ]==memo ) ) { hash( q ); break; }
    }
    pre = fd_footer_cache_memo_query( memo, acc->pubkey, acc->prior_owner, acc->prior_lamports, acc->prior_executable, acc->prior_data, acc->prior_data_len );
  }
  if( FD_UNLIKELY( q->verify ) ) {
    fd_lthash_value_t h[1];
    fd_hashes_account_lthash_simple( acc->pubkey, acc->prior_owner, acc->prior_lamports, acc->prior_executable, acc->prior_data, acc->prior_data_len, h );
    FD_TEST( !pre || fd_lthash_eq( h, pre ) );
    fd_lthash_sub( q->reference, h );
    fd_hashes_account_lthash_simple( acc->pubkey, acc->owner, acc->lamports, acc->executable, acc->data, acc->data_len, h );
    fd_lthash_add( q->reference, h );
  }

  int kept = 1;
  if( edited && acc->_dirty_shift ) fd_footer_cache_memo_edited( memo, acc );
  else kept = memo && fd_footer_cache_memo_insert( memo, acc->pubkey, acc->owner, acc->lamports, acc->executable, acc->data, acc->data_len,
                                                    edited ? acc->prior_data : memo->data );
  if( pre ) fd_lthash_sub( q->delta, pre ); /* before overwriting the hash */
  if( FD_UNLIKELY( !kept || acc->data_len!=FD_FOOTER_CACHE_MEMO_DATA_MAX ) ) {
    hash_uncached( q, acc, kept ? memo : NULL, pre );
    return;
  }
  if( FD_UNLIKELY( !pre ) ) {
    fd_lthash_value_t h[1];
    fd_hashes_account_lthash_simple( acc->pubkey, acc->prior_owner, acc->prior_lamports, acc->prior_executable, acc->prior_data, acc->prior_data_len, h );
    fd_lthash_sub( q->delta, h );
  }
  if( !memo->dirty ) {
    fd_lthash_add( q->delta, &memo->lthash );
    return;
  }
  q->memo[ q->cnt++ ] = memo;
  if( q->cnt==VOTE_BATCH ) hash( q );
}

fd_lthash_value_t const *
fd_vote_queue_fini( fd_vote_queue_t * q ) {
  if( q->cnt ) hash( q );
  if( FD_UNLIKELY( q->verify ) ) FD_TEST( fd_lthash_eq( q->delta, q->reference ) );
  return q->delta;
}
