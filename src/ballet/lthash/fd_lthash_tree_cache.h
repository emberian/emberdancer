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

/* Data sizes of accounts that get a tree */
#define FD_LTHASH_TREE_CACHE_DATA_MIN (32UL<<10)
#define FD_LTHASH_TREE_CACHE_DATA_MAX (10UL<<20)

struct fd_lthash_tree_cache;
typedef struct fd_lthash_tree_cache fd_lthash_tree_cache_t;

FD_PROTOTYPES_BEGIN

FD_FN_CONST ulong
fd_lthash_tree_cache_align( void );

/* About 120 MiB */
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

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_lthash_fd_lthash_tree_cache_h */
