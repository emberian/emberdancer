#ifndef HEADER_fd_src_ballet_lthash_fd_lthash_tree_h
#define HEADER_fd_src_ballet_lthash_fd_lthash_tree_h

/* fd_lthash_tree.h computes the LtHash of a large Solana account again
   and again as the account changes.

   The LtHash of an account is the BLAKE3 hash, extended to 2048 bytes,
   of its lamports, data, executable flag, owner and address.  BLAKE3
   hashes each KiB of that by itself and then combines pairs in a tree.
   An fd_lthash_tree_t keeps a copy of the hashed bytes and the whole
   tree, so the hash of the next version costs a comparison with that
   copy, a hash of each KiB that differs, and the tree above those.

   The result depends on the arguments alone, not on what the tree has
   seen before. */

#include "fd_lthash.h"

#define FD_LTHASH_TREE_ALIGN (64UL)

struct fd_lthash_tree_private;
typedef struct fd_lthash_tree_private fd_lthash_tree_t;

FD_PROTOTYPES_BEGIN

/* fd_lthash_tree_footprint returns the footprint of a tree for accounts
   of up to data_max bytes of data. */

FD_FN_CONST ulong
fd_lthash_tree_footprint( ulong data_max );

/* fd_lthash_tree_new formats mem, which is aligned to
   FD_LTHASH_TREE_ALIGN, as a tree that has seen no account yet. */

fd_lthash_tree_t *
fd_lthash_tree_new( void * mem,
                    ulong  data_max );

FD_FN_PURE ulong
fd_lthash_tree_data_max( fd_lthash_tree_t const * tree );

/* fd_lthash_tree_hash returns the LtHash of the account, and makes the
   tree one of it.  1<=lamports and 1024<=data_len<=data_max.  The
   return value points into the tree and is good until the next call.
   If opt_chunk_cnt is not NULL, it is set to how many KiB were
   hashed. */

fd_lthash_value_t const *
fd_lthash_tree_hash( fd_lthash_tree_t * tree,
                     uchar const        pubkey[ static 32 ],
                     uchar const        owner [ static 32 ],
                     ulong              lamports,
                     int                executable,
                     uchar const *      data,
                     ulong              data_len,
                     ulong *            opt_chunk_cnt );

/* fd_lthash_tree_last returns what the last fd_lthash_tree_hash did if
   that was for an account with this address, owner, balance, flag and
   size, else NULL.  The caller knows that the data is the same too. */

FD_FN_PURE fd_lthash_value_t const *
fd_lthash_tree_last( fd_lthash_tree_t const * tree,
                     uchar const              pubkey[ static 32 ],
                     uchar const              owner [ static 32 ],
                     ulong                    lamports,
                     int                      executable,
                     ulong                    data_len );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_ballet_lthash_fd_lthash_tree_h */
