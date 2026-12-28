#ifndef HEADER_fd_src_flamenco_alpenglow_fd_footer_cache_h
#define HEADER_fd_src_flamenco_alpenglow_fd_footer_cache_h

/* fd_footer_cache is replay's footer verify cache, kept across footers:
   a memo of recent footer cert H(m)s keyed by the signing payload,
   evicting oldest first, and one vote lthash memo slot per rank: the
   vote account image replay last stored for that rank and its lthash. */

#include "../fd_flamenco_base.h"
#include "../../ballet/bls/fd_bls.h"
#include "../../ballet/lthash/fd_lthash.h"
#include "../../choreo/votor/fd_votor_base.h"
#include "../runtime/program/vote/fd_vote_codec.h"
#include "../accdb/fd_wavestate.h"

#define FD_FOOTER_CACHE_ALIGN   (64UL)
#define FD_FOOTER_CACHE_MAGIC   (0xf17eda2cef0c0001UL) /* firedancer footer cache ver 1 */

#define FD_FOOTER_CACHE_MSG_MAX (64UL)
#define FD_FOOTER_CACHE_MSG_CNT (64UL)

#define FD_FOOTER_CACHE_MEMO_DATA_MAX FD_VOTE_STATE_V4_SZ

struct __attribute__((aligned(64))) fd_footer_cache_memo {
  fd_lthash_value_t lthash;

  /* What it takes to edit the image, in one line.  The offsets are those
     of a V4 state (see vote_state_t), and do not move as long as only
     the footer writes the account; view_end is 0 if they are not known. */
  ulong             name __attribute__((aligned(64))); /* the name that WaveState had for the image when it was stored, 0 if none */
  ulong             data_len;
  uint              dirty;    /* bit i if cv[i] needs computing */
  ushort            view_vote;
  ushort            view_tail;
  ushort            view_end;

  fd_wavestate_past_t past; /* the versions stored through a view */

  uchar             cv[ 4 ][ FD_BLAKE3_OUTCHAIN_SZ ] __attribute__((aligned(64)));
  /* From lamports through pubkey this is the BLAKE3 input for a
     full-sized vote account, including its serialized padding. */
  ulong             lamports; /* 0 if empty */
  uchar             data[ FD_FOOTER_CACHE_MEMO_DATA_MAX ];
  uchar             executable;
  uchar             owner [ 32 ];
  uchar             pubkey[ 32 ];
};
typedef struct fd_footer_cache_memo fd_footer_cache_memo_t;

struct __attribute__((aligned(FD_FOOTER_CACHE_ALIGN))) fd_footer_cache {
  ulong magic; /* ==FD_FOOTER_CACHE_MAGIC */
  ulong next;

  struct {
    ulong sz; /* 0 if empty */
    uchar msg[ FD_FOOTER_CACHE_MSG_MAX ];
    fd_bls_hash_t h;
  } e[ FD_FOOTER_CACHE_MSG_CNT ];

  fd_footer_cache_memo_t memo[ FD_VOTOR_VAT_MAX ];

  /* Owned by the same bank as the memo.  Replay resets it before
     dispatch, then only that bank's reward workers may claim slices. */
  ulong reward_next;
};
typedef struct fd_footer_cache fd_footer_cache_t;

FD_PROTOTYPES_BEGIN

FD_FN_CONST ulong
fd_footer_cache_align( void );

FD_FN_CONST ulong
fd_footer_cache_footprint( void );

void *
fd_footer_cache_new( void * shmem );

fd_footer_cache_t *
fd_footer_cache_join( void * shcache );

/* fd_footer_cache_hash_msg sets h to H(msg), from the cache if there,
   otherwise computed and inserted.  msg_sz must be in
   [1,FD_FOOTER_CACHE_MSG_MAX]. */

void
fd_footer_cache_hash_msg( fd_footer_cache_t * cache,
                          uchar const *       msg,
                          ulong               msg_sz,
                          fd_bls_hash_t *    h );

fd_bls_hash_t const *
fd_footer_cache_hash_query( fd_footer_cache_t const * cache,
                            uchar const *             msg,
                            ulong                     msg_sz );

void
fd_footer_cache_hash_insert( fd_footer_cache_t *    cache,
                             uchar const *          msg,
                             ulong                  msg_sz,
                             fd_bls_hash_t const * h );

fd_lthash_value_t const *
fd_footer_cache_memo_query( fd_footer_cache_memo_t const * memo,
                            uchar const                    pubkey[ static FD_HASH_FOOTPRINT ],
                            uchar const                    owner[ static FD_HASH_FOOTPRINT ],
                            ulong                          lamports,
                            int                            executable,
                            uchar const *                  data,
                            ulong                          data_len );

/* old_data is memo->data unless the caller edited a matching image
   in place.  In that case pass the original bytes for the chunk diff. */
int
fd_footer_cache_memo_insert( fd_footer_cache_memo_t * memo,
                             uchar const              pubkey[ static FD_HASH_FOOTPRINT ],
                             uchar const              owner[ static FD_HASH_FOOTPRINT ],
                             ulong                    lamports,
                             int                      executable,
                             uchar const *            data,
                             ulong                    data_len,
                             uchar const *            old_data );

/* fd_footer_cache_memo_edited is fd_footer_cache_memo_insert for an
   image that was edited in place, which had not to be hashed before.
   acc->_dirty tells where: nothing else is read of it, and nothing at
   all of the prior data. */
void
fd_footer_cache_memo_edited( fd_footer_cache_memo_t * memo,
                             fd_acc_t const *         acc );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_alpenglow_fd_footer_cache_h */
