#ifndef HEADER_fd_src_ballet_lthash_fd_lthash_tree_cache_h
#define HEADER_fd_src_ballet_lthash_fd_lthash_tree_cache_h

/* fd_lthash_tree_cache keeps an fd_lthash_tree for each of the large
   accounts hashed last, for any number of threads or tiles.  Most bytes
   hashed for a mainnet block are of accounts of 128 KiB and more that
   were hashed a few blocks before and have changed in a few places.

   Whoever hashes an account has its tree alone meanwhile.  Nobody waits
   for a tree: if another join is using it, the caller is told to hash
   the account in the usual way.  A tree gives the right hash whatever
   it saw before, so it does not matter which version of an account, or
   which fork, it was used for last. */

#include "fd_lthash_tree.h"

#define FD_LTHASH_TREE_CACHE_ALIGN (128UL)

/* Data sizes of accounts that get a single-image tree */
#define FD_LTHASH_TREE_CACHE_DATA_MIN (32UL<<10)
#define FD_LTHASH_TREE_CACHE_DATA_MAX (10UL<<20)

/* Data sizes of accounts that get a versioned CV-only Merkle tree
   (stores 32-byte BLAKE3 chaining values only, with no shadow copy of
   account bytes; ~16x denser than fd_lthash_tree_t). */
#define FD_LTHASH_TREE_CACHE_CV_DATA_MIN (4UL<<10)
#define FD_LTHASH_TREE_CACHE_CV_DATA_MAX (10UL<<20)

struct fd_lthash_tree_acct {
  uchar const * pubkey;      /* 32 B */
  uchar const * owner;       /* 32 B */
  uchar const * data;        /* NULL allowed on warm CV hit for pre when dirty_shift!=0 */
  ulong         data_len;
  ulong         lamports;
  int           executable;
  uint          line;        /* accdb cache line cidx, or UINT_MAX if unknown */
  ulong         line_seq;    /* accdb cache line seq (with reset_cnt) */
};
typedef struct fd_lthash_tree_acct fd_lthash_tree_acct_t;

struct fd_lthash_tree_cache;
typedef struct fd_lthash_tree_cache fd_lthash_tree_cache_t;

FD_PROTOTYPES_BEGIN

FD_FN_CONST ulong
fd_lthash_tree_cache_align( void );

/* About 113 MiB (includes 1,168 versioned CV-only trees for 4 KiB..10 MiB
   plus single-image fallback trees). */
FD_FN_CONST ulong
fd_lthash_tree_cache_footprint( void );

void *
fd_lthash_tree_cache_new( void * shmem );

fd_lthash_tree_cache_t *
fd_lthash_tree_cache_join( void * shcache );

/* fd_lthash_tree_cache_hash sets out to the LtHash of the account and
   returns 1, or returns 0 if it has no tree to do that with now or the
   size is out of range.  lamports is not 0.  data does not change
   during the call.  On success *chunk_cnt is how many KiB were
   hashed. */

int
fd_lthash_tree_cache_hash( fd_lthash_tree_cache_t * cache,
                           uchar const              pubkey[ static 32 ],
                           uchar const              owner [ static 32 ],
                           ulong                    lamports,
                           int                      executable,
                           uchar const *            data,
                           ulong                    data_len,
                           fd_lthash_value_t *      out,
                           ulong *                  chunk_cnt );

/* fd_lthash_tree_cache_cv_match returns 1 if the CV-only pool currently
   holds a tree matching pre's exact version (line, line_seq, metadata)
   without reading pre->data.  Pure non-blocking hint. */

int
fd_lthash_tree_cache_cv_match( fd_lthash_tree_cache_t const * cache,
                               fd_lthash_tree_acct_t const *  pre );

/* fd_lthash_tree_cache_cv_seed populates a CV-only tree slot for acct
   (must have acct->data != NULL and data_len in [CV_DATA_MIN,
   CV_DATA_MAX]), storing its LtHash in *out_hash (if non-NULL) and
   setting *out_chunks_hashed (0 on exact version hit, else chunk_cnt).
   Returns 1 on success, 0 if out of range or slot busy. */

int
fd_lthash_tree_cache_cv_seed( fd_lthash_tree_cache_t *       cache,
                              fd_lthash_tree_acct_t const *  acct,
                              fd_lthash_value_t *            out_hash,
                              ulong *                        out_chunks_hashed );

/* fd_lthash_tree_cache_cv_delta computes LtHash(pre) into *out_pre (if
   non-NULL) and LtHash(post) into *out_post (if non-NULL), updating the
   versioned CV-only BLAKE3 tree to post.

   When dirty_shift!=0, dirty_bits[0..3] (up to 256 chunks of
   1<<dirty_shift bytes) is a sound superset of data ranges in
   [0, post->data_len) that may differ from pre.  On a warm CV hit with
   dirty_shift!=0, pre->data may be NULL (zero-pre-read path) and only
   the dirty 1 KiB BLAKE3 leaves plus O(k log N) internal nodes are
   recomputed.  On a cold miss with pre_known_hash==NULL and equal
   sizes, pre and post share one pass of unchanged leaf CVs (N+k chunks
   instead of 2N).

   Returns 1 on success and sets *out_chunks_hashed (if non-NULL) to
   total 1 KiB leaf chunks hashed.  Returns 0 if neither size is in
   [CV_DATA_MIN, CV_DATA_MAX], the slot was busy, or pre->data was NULL
   when required (cold miss or opaque write). */

int
fd_lthash_tree_cache_cv_delta( fd_lthash_tree_cache_t *       cache,
                               fd_lthash_tree_acct_t const *  pre,
                               fd_lthash_tree_acct_t const *  post,
                               ulong const                    dirty_bits[ 4 ],
                               uint                           dirty_shift,
                               fd_lthash_value_t const *      pre_known_hash,
                               fd_lthash_value_t *            out_pre,
                               fd_lthash_value_t *            out_post,
                               ulong *                        out_chunks_hashed );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_lthash_fd_lthash_tree_cache_h */
