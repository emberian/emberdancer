#ifndef HEADER_fd_src_flamenco_runtime_fd_txn_memo_h
#define HEADER_fd_src_flamenco_runtime_fd_txn_memo_h

/* fd_txn_memo_t is what is known of a transaction before its turn, so
   that the tile that has its turn does not work it out again: the
   addresses that its lookup tables resolve to, from the scheduler, and
   the hash of its message for the status cache, from the tile that
   checks its signatures or runs it early.

   There is one for each of the scheduler's transaction indices, in
   memory that the replay tile and the execution tiles share.  Indices
   are used again, so every use has a number of its own, its seq, which
   goes to the tiles along with the index.  Who asks with the seq of an
   earlier use, or asks before there is an answer, gets none, and works
   it out itself: a memo is never waited for.

   Only the replay tile writes seq and the addresses.  Any tile may
   write the hash, but only once per use: it claims hash_tag first.  A
   tile can be late, and be in the middle of writing the hash of an
   earlier use when the index is used again.  Then the hash of the new
   use is given up, and what the late tile writes is read by nobody. */

#include "../fd_flamenco_base.h"
#include "../../ballet/txn/fd_txn.h"

/* States of the hash, in the low bits of hash_tag, below the seq of the
   use that they are about */
#define FD_TXN_MEMO_SEQ_MAX    (ULONG_MAX>>2)
#define FD_TXN_MEMO_HASH_NONE  (0UL)
#define FD_TXN_MEMO_HASH_BUSY  (1UL)
#define FD_TXN_MEMO_HASH_READY (2UL)
#define FD_TXN_MEMO_HASH_TAG( seq, st ) ( ( (seq)<<2 )|(st) )

FD_STATIC_ASSERT( sizeof(fd_acct_addr_t)==4UL*sizeof(ulong), memo_alt_words );

struct __attribute__((aligned(64))) fd_txn_memo {
  ulong          seq;          /* 0 if there is nothing */
  ulong          hash_tag;
  ulong          hash[ 4 ];
  ulong          alt_cnt;      /* 0 if the lookup tables did not resolve, or there are none */
  ulong          alt_slot_max; /* the last slot that alt holds for, see fd_alut_slot_max */
  ulong          alt[ FD_TXN_ALT_ADDR_MAX ][ 4 ]; /* writable ones first */
};
typedef struct fd_txn_memo fd_txn_memo_t;

/* One use of a memo.  All zero for none. */

struct fd_txn_memo_ref {
  fd_txn_memo_t * memo;
  ulong           seq;
};
typedef struct fd_txn_memo_ref fd_txn_memo_ref_t;

FD_PROTOTYPES_BEGIN

/* fd_txn_memo_begin is for the replay tile, when the index is given to
   a new transaction and before anybody is told seq, which must be
   greater than those before it.  Above FD_TXN_MEMO_SEQ_MAX the memo
   is disabled for that use.  alt are the alt_cnt addresses that its
   lookup tables resolved to, for blocks up to alt_slot_max. */

static inline void
fd_txn_memo_begin( fd_txn_memo_t *        memo,
                   ulong                  seq,
                   fd_acct_addr_t const * alt,
                   ulong                  alt_cnt,
                   ulong                  alt_slot_max ) {
  __atomic_store_n( &memo->seq, 0UL, __ATOMIC_RELAXED );
  __atomic_thread_fence( __ATOMIC_RELEASE ); /* no seq before the addresses change */

  /* An out-of-domain seq must never publish a tag for an earlier use. */
  if( FD_UNLIKELY( seq>FD_TXN_MEMO_SEQ_MAX ) ) seq = 0UL;
  if( FD_UNLIKELY( alt_cnt>FD_TXN_ALT_ADDR_MAX ) ) alt_cnt = 0UL;
  __atomic_store_n( &memo->alt_cnt,      alt_cnt,      __ATOMIC_RELAXED );
  __atomic_store_n( &memo->alt_slot_max, alt_slot_max, __ATOMIC_RELAXED );
  /* The caller's addresses need not be aligned. */
  for( ulong i=0UL; i<alt_cnt; i++ )
    for( ulong j=0UL; j<4UL; j++ )
      __atomic_store_n( &memo->alt[ i ][ j ], FD_LOAD( ulong, alt[ i ].b+8UL*j ), __ATOMIC_RELAXED );

  /* If this fails, a late tile has claimed the hash just now */
  ulong tag = __atomic_load_n( &memo->hash_tag, __ATOMIC_RELAXED );
  if( FD_LIKELY( ( tag&3UL )!=FD_TXN_MEMO_HASH_BUSY ) ) {
    __atomic_compare_exchange_n( &memo->hash_tag, &tag, FD_TXN_MEMO_HASH_TAG( seq, FD_TXN_MEMO_HASH_NONE ), 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED );
  }

  __atomic_store_n( &memo->seq, seq, __ATOMIC_RELEASE );
}

/* fd_txn_memo_hash_wanted returns 1 if the hash is not there and can
   still be put. */

static inline int
fd_txn_memo_hash_wanted( fd_txn_memo_ref_t ref ) {
  return ref.memo && ref.seq && ref.seq<=FD_TXN_MEMO_SEQ_MAX &&
         __atomic_load_n( &ref.memo->hash_tag, __ATOMIC_RELAXED )==FD_TXN_MEMO_HASH_TAG( ref.seq, FD_TXN_MEMO_HASH_NONE );
}

/* fd_txn_memo_hash_put leaves the hash for others.  Does nothing if
   somebody else has or does, or if it is too late. */

static inline void
fd_txn_memo_hash_put( fd_txn_memo_ref_t ref,
                      fd_hash_t const * hash ) {
  if( FD_UNLIKELY( !fd_txn_memo_hash_wanted( ref ) ) ) return;
  fd_txn_memo_t * memo = ref.memo;
  ulong           tag  = FD_TXN_MEMO_HASH_TAG( ref.seq, FD_TXN_MEMO_HASH_NONE );
  if( FD_UNLIKELY( !__atomic_compare_exchange_n( &memo->hash_tag, &tag, FD_TXN_MEMO_HASH_TAG( ref.seq, FD_TXN_MEMO_HASH_BUSY ), 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) ) return;
  __atomic_thread_fence( __ATOMIC_RELEASE ); /* the claim before the hash changes */
  for( ulong i=0UL; i<4UL; i++ ) __atomic_store_n( &memo->hash[ i ], hash->ul[ i ], __ATOMIC_RELAXED );
  __atomic_store_n( &memo->hash_tag, FD_TXN_MEMO_HASH_TAG( ref.seq, FD_TXN_MEMO_HASH_READY ), __ATOMIC_RELEASE );
}

/* fd_txn_memo_hash_get returns 1 and the hash if it is there.  If it
   returns 0, hash is undefined. */

static inline int
fd_txn_memo_hash_get( fd_txn_memo_ref_t ref,
                      fd_hash_t *       hash ) {
  if( FD_UNLIKELY( !ref.memo || !ref.seq || ref.seq>FD_TXN_MEMO_SEQ_MAX ) ) return 0;
  fd_txn_memo_t const * memo = ref.memo;
  ulong                 tag  = FD_TXN_MEMO_HASH_TAG( ref.seq, FD_TXN_MEMO_HASH_READY );
  if( FD_UNLIKELY( __atomic_load_n( &memo->hash_tag, __ATOMIC_ACQUIRE )!=tag ) ) return 0;
  for( ulong i=0UL; i<4UL; i++ ) hash->ul[ i ] = __atomic_load_n( &memo->hash[ i ], __ATOMIC_RELAXED );
  __atomic_thread_fence( __ATOMIC_ACQUIRE );
  return __atomic_load_n( &memo->hash_tag, __ATOMIC_RELAXED )==tag;
}

/* fd_txn_memo_alt_get returns 1 and the alt_cnt addresses that the
   transaction's lookup tables resolve to in a block at slot, if they
   are known.  If it returns 0, alt is undefined. */

static inline int
fd_txn_memo_alt_get( fd_txn_memo_ref_t ref,
                     ulong             slot,
                     ulong             alt_cnt,
                     fd_acct_addr_t *  alt ) {
  if( FD_UNLIKELY( !ref.memo || !ref.seq || ref.seq>FD_TXN_MEMO_SEQ_MAX || !alt_cnt || alt_cnt>FD_TXN_ALT_ADDR_MAX ) ) return 0;
  fd_txn_memo_t const * memo = ref.memo;
  if( FD_UNLIKELY( __atomic_load_n( &memo->seq, __ATOMIC_ACQUIRE )!=ref.seq ) ) return 0;
  if( FD_UNLIKELY( __atomic_load_n( &memo->alt_cnt, __ATOMIC_RELAXED )!=alt_cnt ||
                   slot>__atomic_load_n( &memo->alt_slot_max, __ATOMIC_RELAXED ) ) ) return 0;
  for( ulong i=0UL; i<alt_cnt; i++ )
    for( ulong j=0UL; j<4UL; j++ )
      FD_STORE( ulong, alt[ i ].b+8UL*j, __atomic_load_n( &memo->alt[ i ][ j ], __ATOMIC_RELAXED ) );
  __atomic_thread_fence( __ATOMIC_ACQUIRE );
  return __atomic_load_n( &memo->seq, __ATOMIC_RELAXED )==ref.seq;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_txn_memo_h */
