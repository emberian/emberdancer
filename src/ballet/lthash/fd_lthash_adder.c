#include "fd_lthash_adder.h"

fd_lthash_adder_t *
fd_lthash_adder_new( fd_lthash_adder_t * adder ) {
  if( FD_UNLIKELY( !adder ) ) {
    FD_LOG_WARNING(( "NULL lthash_adder" ));
    return NULL;
  }
  if( FD_UNLIKELY( !fd_ulong_is_aligned( (ulong)adder, FD_LTHASH_ADDER_ALIGN ) ) ) {
    FD_LOG_WARNING(( "misaligned lthash_adder" ));
    return NULL;
  }
  /* Push initializes live lanes and padded flush sets unused lengths to zero. */
  adder->batch_cnt = 0U;
#if FD_LTHASH_ADDER_PARA_CNT>1
  for( ulong i=0UL; i<FD_LTHASH_ADDER_PARA_CNT; i++ ) {
    adder->batch_ptrs[ i ] = (ulong)( adder->batch_data + i*FD_BLAKE3_CHUNK_SZ );
  }
#endif
  return adder;
}

void *
fd_lthash_adder_delete( fd_lthash_adder_t * adder ) {
  (void)adder;
  return NULL;
}

#if FD_LTHASH_ADDER_PARA_CNT>1

/* From this many inputs on, it is faster to hash a full batch than to
   hash them one by one.  A batch takes the same time whatever is in it:
   on Zen 4 5.8 us for 16 inputs, against 0.59 us for a single one.  See
   the benchmark in test_lthash_adder.c. */

#define PAD_MIN ((FD_LTHASH_ADDER_PARA_CNT*5U)/8U)

/* flush_padded hashes the batch filled up with empty inputs, and takes
   their hashes out of the sum again. */

static void
flush_padded( fd_lthash_adder_t * adder,
              fd_lthash_value_t * sum ) {
  static FD_TL fd_lthash_value_t empty[1];
  static FD_TL int               empty_ready;
  if( FD_UNLIKELY( !empty_ready ) ) {
    fd_blake3_t blake[1];
    fd_blake3_fini_2048( fd_blake3_init( blake ), empty->bytes );
    empty_ready = 1;
  }

  uint batch_cnt = adder->batch_cnt;
  for( uint i=batch_cnt; i<FD_LTHASH_ADDER_PARA_CNT; i++ ) adder->batch_sz[ i ] = 0U;

  fd_lthash_value_t value[1];
# if FD_HAS_AVX512
  fd_blake3_lthash_batch16( (void const **)fd_type_pun_const( adder->batch_ptrs ), adder->batch_sz, value->words );
# else
  fd_blake3_lthash_batch8 ( (void const **)fd_type_pun_const( adder->batch_ptrs ), adder->batch_sz, value->words );
# endif
  uint pad_cnt = FD_LTHASH_ADDER_PARA_CNT-batch_cnt;
  for( ulong i=0UL; i<FD_LTHASH_LEN_ELEMS; i++ ) sum->words[ i ] = (ushort)( sum->words[ i ] + value->words[ i ] - pad_cnt*empty->words[ i ] );
}

#endif

void
fd_lthash_adder_flush( fd_lthash_adder_t * adder,
                       fd_lthash_value_t * sum ) {
#if FD_LTHASH_ADDER_PARA_CNT>1
  uint batch_cnt = adder->batch_cnt;
  if( FD_LIKELY( batch_cnt>=PAD_MIN ) ) {
    flush_padded( adder, sum );
    batch_cnt = 0U;
  }
  for( uint i=0U; i<batch_cnt; i++ ) {
    fd_lthash_value_t value[1];
    fd_blake3_t blake[1];
    fd_blake3_init( blake );
    fd_blake3_append( blake, (void const *)adder->batch_ptrs[ i ], adder->batch_sz[ i ] );
    fd_blake3_fini_2048( blake, value->bytes );
    fd_lthash_add( sum, value );
  }
  adder->batch_cnt = 0U;
#else
  (void)adder; (void)sum;
#endif
}
