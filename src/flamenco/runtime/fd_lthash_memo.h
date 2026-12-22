#ifndef HEADER_fd_src_flamenco_runtime_fd_lthash_memo_h
#define HEADER_fd_src_flamenco_runtime_fd_lthash_memo_h

/* fd_lthash_memo remembers the LtHash of account versions, for all the
   tiles that hash accounts.  A block's delta takes the hash of every
   account it writes twice: of the version it leaves, and of the version
   it found.  The second is the first of an earlier block, so for an
   account that is written often it is still here.  An account that was
   written without a change is found here for the same reason.

   A hash is found only for the very bytes it was computed from.  Those
   are named by the cache line that holds them and the line's seq, which
   moves on before any byte of the line does (see
   fd_accdb_acc_version).  What the line does not hold (address,
   lamports, executable, size) is compared, as is the owner.

   The table is set associative and only a cache: a version that has
   moved to another line is not found, and an insert may be dropped.
   Any number of joins may query and insert at the same time.  Each entry
   has a lock word that is odd while the entry is written, and a query
   copies the hash and then checks that the word did not move. */

#include "../accdb/fd_accdb.h"
#include "../../ballet/lthash/fd_lthash.h"

#define FD_LTHASH_MEMO_ALIGN (128UL)

/* Enough for the accounts that mainnet blocks write again and again */
#define FD_LTHASH_MEMO_ENT_CNT_DEFAULT (32768UL)

struct fd_lthash_memo;
typedef struct fd_lthash_memo fd_lthash_memo_t;

FD_PROTOTYPES_BEGIN

FD_FN_CONST ulong
fd_lthash_memo_align( void );

/* ent_cnt is a power of 2, at least 4.  Returns 0 if it is not. */
FD_FN_CONST ulong
fd_lthash_memo_footprint( ulong ent_cnt );

void *
fd_lthash_memo_new( void * shmem,
                    ulong  ent_cnt );

fd_lthash_memo_t *
fd_lthash_memo_join( void * shmemo );

/* fd_lthash_memo_query copies the hash of the version that acc holds to
   out and returns 1, or returns 0 if it is not known.  acc is acquired
   for reading and not released yet, in both this and insert.  Then
   nobody writes the version, by the rules of fd_accdb_acquire. */

int
fd_lthash_memo_query( fd_lthash_memo_t const * memo,
                      fd_accdb_t *             accdb,
                      fd_acc_t const *         acc,
                      fd_lthash_value_t *      out );

/* fd_lthash_memo_insert remembers hash as the one of the version that
   acc holds.  Two versions of an account are kept: a block may hash the
   one it leaves before the one it found.  A third replaces the older of
   them.  Else the entry of the set that was inserted first is lost. */

void
fd_lthash_memo_insert( fd_lthash_memo_t *        memo,
                       fd_accdb_t *              accdb,
                       fd_acc_t const *          acc,
                       fd_lthash_value_t const * hash );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_lthash_memo_h */
