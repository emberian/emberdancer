#ifndef HEADER_fd_src_flamenco_runtime_fd_fork_journal_h
#define HEADER_fd_src_flamenco_runtime_fd_fork_journal_h

/* fd_fork_journal records what every account that a block modifies
   looked like before the block, for consumers that need the block's net
   change once it is done: fd_exec_gpu (account LtHash) and fd_zk_sidecar
   (change table of the block).

   A journal region lives in shared memory (a wksp or any MAP_SHARED
   mapping) and holds a fixed number of journals, one per block being
   executed.  The process that starts a block opens a journal for it.
   Any thread of any process that has joined the region then records
   accounts into it.  Once all of the block's writes are done one process
   claims the journal, reads it and releases it.

   Recording takes no locks.  A journal is an array of entries, an arena
   for account data and an open addressed hash index:

     - an account already in the index costs one probe,
     - otherwise the recorder reserves an entry and arena space with one
       fetch-and-add each, fills them in, and publishes the entry by
       compare-and-swap on an index slot.

   Two transactions of one block that write the same account never run at
   the same time, and the first of them to commit records the account, so
   what is recorded is the state before the block.  If two threads do
   race on an account exactly one entry results.

   Index slots carry the generation of the journal they belong to, so
   opening a journal does not clear the index. */

#include "../fd_flamenco_base.h"

#define FD_FORK_JOURNAL_ALIGN     (4096UL)
#define FD_FORK_JOURNAL_MAX       (32UL)   /* journals per region */
#define FD_FORK_JOURNAL_USER_SZ   (2176UL) /* per journal */
#define FD_FORK_JOURNAL_REGION_USER_SZ (8192UL)

/* A key identifies a block being executed.  site names the bank that
   holds it: a second block at the same site means that the first was
   abandoned. */

struct fd_fork_journal_key {
  ulong site[2];
  ulong seq;
  ulong slot;
};
typedef struct fd_fork_journal_key fd_fork_journal_key_t;

struct __attribute__((aligned(64))) fd_fork_journal_entry {
  uchar pubkey[32];
  uchar owner[32];
  ulong lamports;     /* 0 if the account did not exist */
  ulong data_off;
  ulong data_len;
  uint  stamp;        /* generation, once the entry is filled in */
  uchar executable;
  uchar no_data;      /* the arena was full: only pubkey is valid */
  uchar dropped;      /* lost a race against an entry for the same account */
};
typedef struct fd_fork_journal_entry fd_fork_journal_entry_t;

struct __attribute__((aligned(64))) fd_fork_journal {
  uint                  state;        /* FREE, OPENING, ACTIVE, CLAIMED */
  uint                  gen;
  fd_fork_journal_key_t key;
  ulong                 incomplete;   /* an account could not be recorded */

  ulong entry_cnt __attribute__((aligned(64))); /* reserved, can exceed entry_max */
  ulong arena_used __attribute__((aligned(64))); /* reserved, can exceed arena_sz */

  struct __attribute__((aligned(64))) { ulong cnt; } touch[ 16 ]; /* record calls */

  uchar user[ FD_FORK_JOURNAL_USER_SZ ] __attribute__((aligned(64))); /* for the owner of the region */

  ulong idx_off;      /* rel to the region */
  ulong entry_off;
  ulong arena_off;
};
typedef struct fd_fork_journal fd_fork_journal_t;

struct fd_fork_journal_region {
  ulong magic;
  ulong footprint;
  ulong journal_cnt;
  ulong entry_max;
  ulong arena_sz;     /* per journal */
  ulong idx_cnt;      /* power of 2, at least 2*entry_max */
  int   lazy;         /* backed by memory that can be handed back page by page */
  uint  active __attribute__((aligned(64))); /* bit set of the journals open for recording */
  uchar user[ FD_FORK_JOURNAL_REGION_USER_SZ ] __attribute__((aligned(64)));
  fd_fork_journal_t journal[ FD_FORK_JOURNAL_MAX ];
};
typedef struct fd_fork_journal_region fd_fork_journal_region_t;

#define FD_FORK_JOURNAL_SEEN    (0)  /* already recorded */
#define FD_FORK_JOURNAL_NEW     (1)
#define FD_FORK_JOURNAL_NO_DATA (2)  /* new, but the arena is full.  The caller has the only copy of the prior state. */
#define FD_FORK_JOURNAL_FULL    (-1) /* not recorded.  The journal is marked incomplete. */

FD_PROTOTYPES_BEGIN

/* fd_fork_journal_footprint returns 0 if the parameters are invalid. */

FD_FN_CONST ulong
fd_fork_journal_footprint( ulong journal_cnt,
                           ulong entry_max,
                           ulong arena_sz );

/* fd_fork_journal_new formats a region.  mem must be zeroed unless it
   held a region before. */

void *
fd_fork_journal_new( void * mem,
                     ulong  journal_cnt,
                     ulong  entry_max,
                     ulong  arena_sz );

fd_fork_journal_region_t *
fd_fork_journal_join( void * mem );

/* fd_fork_journal_new_anon returns a join to a new region in anonymous
   shared memory, which processes forked from the caller share with it.
   Memory is only used as it is touched.  NULL on failure. */

fd_fork_journal_region_t *
fd_fork_journal_new_anon( ulong journal_cnt,
                          ulong entry_max,
                          ulong arena_sz );

void
fd_fork_journal_delete_anon( fd_fork_journal_region_t * region );

/* fd_fork_journal_open starts a journal.  A journal left over from an
   earlier block at the same site is dropped.  The journal is not visible
   to fd_fork_journal_query until fd_fork_journal_activate, so that the
   caller can fill in user.  Returns NULL if all journals are in use. */

fd_fork_journal_t *
fd_fork_journal_open( fd_fork_journal_region_t *    region,
                      fd_fork_journal_key_t const * key );

void
fd_fork_journal_activate( fd_fork_journal_region_t * region,
                          fd_fork_journal_t *        j );

/* fd_fork_journal_record records an account's prior state unless there
   is one already.  lamports==0 means that the account did not exist.
   Lock free.  Returns a FD_FORK_JOURNAL_* code. */

int
fd_fork_journal_record( fd_fork_journal_region_t * region,
                        fd_fork_journal_t *        j,
                        uchar const                pubkey[ static 32 ],
                        uchar const                owner[ static 32 ],
                        ulong                      lamports,
                        int                        executable,
                        uchar const *              data,
                        ulong                      data_len );

/* fd_fork_journal_claim ends recording and gives the journal to the
   caller, who must fd_fork_journal_release it.  All record calls for the
   block must have returned.  *out_entry_cnt is the number of entries.
   Returns NULL if no journal is active for key.  Aborts if an entry was
   reserved and never filled in, which means that a recorder died or that
   the block's writes are not done. */

fd_fork_journal_t *
fd_fork_journal_claim( fd_fork_journal_region_t *    region,
                       fd_fork_journal_key_t const * key,
                       ulong *                       out_entry_cnt );

void
fd_fork_journal_release( fd_fork_journal_region_t * region,
                         fd_fork_journal_t *        j );

static inline fd_fork_journal_entry_t *
fd_fork_journal_entries( fd_fork_journal_region_t * region,
                         fd_fork_journal_t const *  j ) {
  return (fd_fork_journal_entry_t *)( (ulong)region + j->entry_off );
}

static inline uchar *
fd_fork_journal_arena( fd_fork_journal_region_t * region,
                       fd_fork_journal_t const *  j ) {
  return (uchar *)( (ulong)region + j->arena_off );
}

static inline ulong
fd_fork_journal_touch_cnt( fd_fork_journal_t const * j ) {
  ulong cnt = 0UL;
  for( ulong i=0UL; i<16UL; i++ ) cnt += j->touch[ i ].cnt;
  return cnt;
}

/* fd_fork_journal_query returns the journal open for key, or NULL.
   Called for every account write, usually with no journal active. */

static inline fd_fork_journal_t *
fd_fork_journal_query( fd_fork_journal_region_t *    region,
                       fd_fork_journal_key_t const * key ) {
  uint active = __atomic_load_n( &region->active, __ATOMIC_ACQUIRE );
  for( ; active; active&=active-1U ) {
    fd_fork_journal_t * j = region->journal + __builtin_ctz( active );
    if( j->key.seq==key->seq && j->key.slot==key->slot && j->key.site[0]==key->site[0] && j->key.site[1]==key->site[1] ) return j;
  }
  return NULL;
}

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_fork_journal_h */
