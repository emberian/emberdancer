#ifndef HEADER_fd_src_flamenco_accdb_fd_accdb_h
#define HEADER_fd_src_flamenco_accdb_fd_accdb_h

#include "fd_accdb_base.h"
#include "fd_accdb_shmem.h"
#include "../fd_flamenco_base.h" /* fd_pubkey_t */

/* The accdb is a fork aware database that can be queried to get the
   current state of any accounts as-of a given fork, and update them. */

#define FD_ACCDB_ALIGN (128UL)

/* Well-known file descriptor numbers for the accounts database backing
   file.  Tiles inherit these from the parent process which dups the
   accounts file to these fds before fork+exec, so seccomp filters can
   pin syscalls to a fixed fd.  fd 123462 is reserved by XDP. */

#define FD_ACCDB_FD_RW (123461)
#define FD_ACCDB_FD_RO (123460)

struct fd_accdb_entry {
  uchar   pubkey[ 32UL ];
  uchar   owner[ 32UL ];
  ulong   lamports;
  int     executable;

  ulong   data_len;
  uchar * data;

  uchar   prior_owner[ 32UL ];
  ulong   prior_lamports;
  int     prior_executable;
  ulong   prior_data_len;
  uchar * prior_data;

  int     commit;
  int     same;       /* only if commit is 0: data and data_len are what was acquired */
  int     pd_write;

  int     _writable;
  int     _overwrite;

  ushort  _fork_id;
  uint    _generation;
  uint    _acc_map_idx;

  /* _acc is the version acquired (UINT_MAX if none), _cidx the line
     held for it, and _staging (writable only) the 10 MiB line the
     account is written in.  Lines are packed cidx (class, index).  In an
     account of WaveState, _staging is a line to commit (see
     fd_wavestate_past_t), if any. */
  uint    _acc;
  uint    _cidx;
  uint    _staging;

  /* WaveState record ID if acquired from fd_wavestate, else UINT_MAX. */
  uint    _rec;

  /* FD_ACCDB_LAZY_*, and where the copy goes that fd_accdb_acc_own
     makes */
  int     _lazy;
  uchar * _own;

  /* Which chunks of a large account's data may differ from prior_data
     (see fd_accdb_acc_own_range): bit i for the bytes from
     i<<_dirty_shift.  Not known if _dirty_shift is 0. */
  uint    _dirty_shift;
  ulong   _dirty[ 4 ];
};

typedef struct fd_accdb_entry fd_acc_t;

#define FD_ACCDB_LAZY_NONE  (0) /* data has been the caller's own from the start */
#define FD_ACCDB_LAZY_UNOWN (1) /* data==prior_data, not to be written */
#define FD_ACCDB_LAZY_OWN   (2) /* copied since */

/* fd_accdb_own_cnt counts moves to writable staging on this thread.
   Whoever keeps pointers to account data across a call can tell from
   it whether any moved. */

extern FD_TL ulong fd_accdb_own_cnt;

FD_PROTOTYPES_BEGIN

void
fd_accdb_acc_own_private( fd_acc_t * acc );

/* fd_accdb_acc_own makes the data of a writable account the caller's to
   write.  fd_accdb_acquire_ab hands out larger accounts without copying
   them: data then points to the version in the cache, which others may
   be reading, and most accounts that are locked for writing are never
   written.  To be called before each write of or past data, by whoever
   writes.  Changes acc->data if it copies.  Pointers into the old data
   stay readable until release, and do not see what is written.

   fd_accdb_acc_own_range does the same for a caller that is only going
   to write the sz bytes at off.  If all writers of a large account say
   so, release copies the chunks written instead of the whole account.
   After fd_accdb_acc_own any byte may be written until release.  Every
   change of data_len other than to a smaller value needs that one. */

static inline void
fd_accdb_acc_own( fd_acc_t * acc ) {
  if( FD_UNLIKELY( acc->_lazy==FD_ACCDB_LAZY_UNOWN ) ) fd_accdb_acc_own_private( acc );
  acc->_dirty_shift = 0U;
}

/* Replace the entire payload of a writable account from a separate
   buffer.  Leave prior_data intact for prestate readers.  Even on a
   shrink or close, release must not use the old dirty map. */
static inline void
fd_accdb_acc_replace_data( fd_acc_t *    acc,
                           uchar const * data,
                           ulong         data_len ) {
  if( acc->_lazy==FD_ACCDB_LAZY_UNOWN ) {
    acc->data  = acc->_own;
    acc->_lazy = FD_ACCDB_LAZY_NONE;
    fd_accdb_own_cnt++;
  }
  acc->_dirty_shift = 0U;
  acc->data_len     = data_len;
  if( data_len ) fd_memcpy( acc->data, data, data_len );
}

static inline void
fd_accdb_acc_own_range( fd_acc_t * acc,
                        ulong      off,
                        ulong      sz ) {
  if( FD_UNLIKELY( acc->_lazy==FD_ACCDB_LAZY_UNOWN ) ) fd_accdb_acc_own_private( acc );
  uint shift = acc->_dirty_shift;
  if( FD_LIKELY( !shift || !sz ) ) return;
  if( FD_UNLIKELY( off>acc->prior_data_len || sz>acc->prior_data_len-off ) ) { acc->_dirty_shift = 0U; return; }
  for( ulong c=off>>shift; c<=( off+sz-1UL )>>shift; c++ ) acc->_dirty[ c>>6 ] |= 1UL<<( c&63UL );
}

/* Find the first chunk with the requested dirty bit in [c,cnt).
   Ignore padding bits in the last word. */

static inline ulong
fd_accdb_acc_dirty_find( fd_acc_t const * acc,
                         ulong            c,
                         ulong            cnt,
                         int              want ) {
  while( c<cnt ) {
    ulong base = c & ~63UL;
    ulong word = want ? acc->_dirty[ c>>6 ] : ~acc->_dirty[ c>>6 ];
    word &= ~0UL << ( c&63UL );
    if( word ) return fd_ulong_min( cnt, base+(ulong)fd_ulong_find_lsb( word ) );
    c = base+64UL;
  }
  return cnt;
}

/* fd_accdb_acc_dirty_next finds the next run of data that may differ
   from prior_data in an account with _dirty_shift not 0, at or after
   *hi.  Sets [*lo,*hi) to it and returns 1, or returns 0 if there is
   none.  Start with *hi 0.  Everything outside of the runs is equal, up
   to the smaller of data_len and prior_data_len. */

static inline int
fd_accdb_acc_dirty_next( fd_acc_t const * acc,
                         ulong *          lo,
                         ulong *          hi ) {
  uint  shift = acc->_dirty_shift;
  ulong mask  = ( 1UL<<shift )-1UL;
  ulong cnt   = ( acc->prior_data_len+mask )>>shift;
  ulong c     = fd_accdb_acc_dirty_find( acc, ( *hi+mask )>>shift, cnt, 1 );
  if( c==cnt ) return 0;
  *lo = c<<shift;
  c = fd_accdb_acc_dirty_find( acc, c, cnt, 0 );
  *hi = fd_ulong_min( c<<shift, acc->prior_data_len );
  return 1;
}

FD_FN_CONST ulong
fd_accdb_align( void );

FD_FN_CONST ulong
fd_accdb_footprint( ulong max_live_slots,
                    int   compaction );

/* fd_accdb_new constructs the local joiner state for an accdb writer
   (or compaction tile).  fd is an O_RDWR fd of the on-disk file.

   external_epoch_cnt and external_epoch_slots provide a list of
   additional epoch publish slots to scan during compaction's
   deferred-free reclamation.  These point at memory owned by other
   processes (typically the per-tile fseq of read-only consumers like
   the rpc tile), mapped read-only into this joiner's address space.
   Each *external_epoch_slots[i] is updated by the owning RO joiner
   on each epoch-protected operation (and reset to ULONG_MAX when
   idle), and is used by this joiner's compaction scan to determine
   when on-disk partitions can be safely reclaimed.

   For joiners that do not need to track external RO consumers (i.e.
   any joiner that is not the compaction tile, or a writer-only
   topology), pass external_epoch_cnt=0 and external_epoch_slots=NULL.
   The pointer array is borrowed and must remain valid for the
   lifetime of the join.

   sleep, if non-NULL, is the sleep object the accdb tile parks on and
   sleep_tile_id its tile id there.  The join rings it whenever it hands
   the tile work (a command, or a size class running out of free line
   hints for this join).  NULL when the accdb tile spins.

   compaction must match the value given to fd_accdb_footprint. */

struct fd_sleep_private;

void *
fd_accdb_new( void *                    ljoin,
              fd_accdb_shmem_t *        shmem,
              int                       fd,
              ulong                     external_epoch_cnt,
              ulong const **            external_epoch_slots,
              struct fd_sleep_private * sleep,
              ulong                     sleep_tile_id,
              int                       compaction );

fd_accdb_t *
fd_accdb_join( void * shaccdb );

/* fd_accdb_join_readonly is the read-only counterpart of fd_accdb_new +
   fd_accdb_join.  shmem_ro may point into a read-only mapping of the
   shmem region; the function will not write to it.  my_epoch_slot_rw
   must point at a ulong owned by this joiner that it can write to
   (typically a private per-tile fseq that the accdb tile maps read-only
   and passes through external_epoch_slots[] in fd_accdb_new).  fd_ro
   must be opened O_RDONLY on the same file the writer joiner opened RW.

   The joiner publishes its current epoch into *my_epoch_slot_rw on
   entry to each epoch-protected operation (and resets to ULONG_MAX on
   exit).  The accdb tile's compaction scan observes this slot via its
   external_epoch_slots[] pointer and defers partition reclamation
   accordingly, the same way it does for in-shmem joiner_epochs[].

   Only fd_accdb_read_one_nocache, fd_accdb_read_one_meta,
   fd_accdb_read_batch_meta, fd_accdb_exists, fd_accdb_lamports,
   fd_accdb_data_len, and fd_accdb_metrics are supported on a readonly
   join; any other API is undefined behavior. */

fd_accdb_t *
fd_accdb_join_readonly( void *             ljoin,
                        fd_accdb_shmem_t * shmem_ro,
                        ulong *            my_epoch_slot_rw,
                        int                fd_ro );

/* fd_accdb_snapshot_load_{begin,end} suspend compaction while snapshot
   writers build the index.  New layer-0 partitions are tagged Cold;
   load_end waits for any pending root / purge requests to complete and
   opens a fresh Hot partition for runtime writes.  Call begin before
   any writer starts and end after all writers stop. */

void
fd_accdb_snapshot_load_begin( fd_accdb_t * accdb );

void
fd_accdb_snapshot_load_end( fd_accdb_t * accdb );

/* fd_accdb_snapshot_recover_delta appends into the accdb delta set the
   accounts modified at fork_id.

   This is intended to be used after booting off an incremental snapshot
   and allows the validator to create additional incremental snaps.

   Not thread safe: assumes no one but the calling thread is accessing
   accdb deltas.  Returns 0 on success, -1 if the delta map is too small. */

int
fd_accdb_snapshot_recover_delta( fd_accdb_t *       accdb,
                                 fd_accdb_fork_id_t fork_id );

/* fd_accdb_snapshot_recovery_t captures layer-0 write head metadata.
   Used by fd_accdb_snapshot_{save,revert}_whead to save and restore
   accdb state across an incremental snapshot attempt. */

struct fd_accdb_snapshot_recovery {
  ulong whead_val;             /* whead[0].val */
  int   has_partition;         /* has_partition[0] */
  ulong partition_max;         /* partition_max */
  ulong disk_current_bytes;    /* disk_current_bytes metric */
  ulong savepoint_bytes_freed; /* bytes_freed of the save-point partition */
};

typedef struct fd_accdb_snapshot_recovery fd_accdb_snapshot_recovery_t;

/* fd_accdb_snapshot_save_whead captures the current layer-0 write head,
   partition state, and disk_current_bytes metric into the provided
   recovery struct.  Also captures the save-point partition's
   bytes_freed. */

void
fd_accdb_snapshot_save_whead( fd_accdb_t *                   accdb,
                              fd_accdb_snapshot_recovery_t * out );

/* fd_accdb_snapshot_revert_whead restores the layer-0 write head to a
   previously saved position.

   It waits for the accdb tile to apply pending root / purge requests
   (including the purge of the incremental fork) and release what they
   retired before releasing partitions.

   Previously allocated partitions (with indices in the range
   [saved_partition_max, current partition_max)) are released back
   to the partition pool.  disk_current_bytes is restored to the saved
   value rather than computed per-partition, and the save-point
   partition's bytes_freed and write_offset are reset. */

void
fd_accdb_snapshot_revert_whead( fd_accdb_t *                         accdb,
                                fd_accdb_snapshot_recovery_t const * recover );

/* fd_accdb_attach_child allocates a new fork as a child of
   parent_fork_id and returns the new fork's id.  This must be done
   any time a new fork is being inserted into the accounts database,
   so that the accounts database can maintain ancestry information
   in order to support queries correctly.

   To create the initial root fork, pass a sentinel value with
   val==USHORT_MAX as parent_fork_id.  This must be done exactly
   once, before any other fork operations.

   For non-root forks, parent_fork_id must refer to a fork that has
   already been attached.  The ancestry must form a tree and it is
   undefined behavior to create cycles.

   Forks removed by advance_root or purge hold their pool slot until
   the accdb tile has applied the request and concurrent readers have
   drained.  If the pool is full, this call blocks until the accdb tile
   has applied all pending requests and released retired slots (which
   waits on concurrent readers).  It is a fatal error if the pool is
   still full afterwards. */

fd_accdb_fork_id_t
fd_accdb_attach_child( fd_accdb_t *       accdb,
                       fd_accdb_fork_id_t parent_fork_id );

/* fd_accdb_advance_root advances the root of the accounts database to
   the given fork_id.  fork_id must be a direct child of the root most
   recently passed to advance_root (or the initial root).

   Any competing sibling forks (and their entire subtrees) are removed.
   For accounts updated on the newly rooted fork, any older versions on
   ancestor forks are tombstoned for later compaction.

   Does not block.  The fork tree is updated immediately (fork_id may
   be advanced past right away); the index work is done asynchronously
   by the accdb tile.  Reads on fork_id and its descendants are correct
   before that work completes.  The old root fork slot is recycled
   after the accdb tile applies the request and reader epochs drain.

   IMPORTANT: The caller must guarantee that all outstanding
   acquire/release pairs on every sibling of fork_id (and their entire
   subtrees) have completed before calling advance_root.  advance_root
   implicitly purges those sibling subtrees, which frees their fork pool
   slots for recycling.  Acquires on any ancestor of fork_id must also
   have completed: rooting fork_id unlinks the ancestor versions it
   replaces from the index.  Read-only acquires on fork_id and its
   descendants may continue.

   Once a fork is rooted, its generation becomes the new
   root_generation.  Concurrent acquires that observe the new root will
   use the generation fast path (generation <= root_generation) for all
   accounts from that fork and its ancestors, bypassing descends_set
   entirely.  This is what makes fork pool slot recycling safe: by the
   time a slot is freed and reusable, no reader will ever consult
   descends_set for the old fork_id. */

void
fd_accdb_advance_root( fd_accdb_t *       accdb,
                       fd_accdb_fork_id_t fork_id );

/* fd_accdb_requests_pending returns 1 if the accdb tile has not yet
   applied every advance_root / purge request and released the
   accounts and fork slots they retired, 0 otherwise. */

int
fd_accdb_requests_pending( fd_accdb_t const * accdb );

/* fd_accdb_purge removes the provided fork and all of its descendants
   from the accounts database.

   All accounts written on the purged fork and any child or
   grandchild forks are removed from the index, and their disk
   space is freed for compaction.  The ancestry information for all
   purged forks is also removed.

   Does not block; like advance_root, the index work is done
   asynchronously by the accdb tile.  fork_id must not be the root or
   one of its ancestors, and no fork may be attached under a purged
   fork afterwards.

   IMPORTANT: The caller must guarantee that all outstanding
   acquire/release pairs on the purged fork and every descendant
   have completed before calling purge.  The same fork pool slot
   recycling hazard described for advance_root applies here. */

void
fd_accdb_purge( fd_accdb_t *       accdb,
                fd_accdb_fork_id_t fork_id );

/* fd_accdb_acquire brings all of the requested accounts as-of the given
   fork_idx into the cache, and holds their cache lines (in this join's
   hazard list) so they cannot be evicted until later released.

   fork_idx is the fork index from replay to query as-of.  The caller
   must keep the fork live until every acquired account is released.
   Holds prevent eviction; they do not prevent fork recycling.
   advance_root(fork_idx) may run concurrently with read-only acquires
   on that fork, but advancing past it or purging it is forbidden while
   any acquire on it is outstanding.

   pubkeys_cnt is the number of accounts to acquire, at most
   FD_ACCDB_MAX_TX_ACCOUNT_LOCKS for fd_accdb_acquire, and pubkeys is an
   array of pointers to the 32-byte pubkeys of the accounts to acquire.
   writable is an array of flags indicating whether each corresponding
   account in pubkeys is being acquired for read (0) or write (1).
   Writes provide a temporary buffer of 10MiB in all cases, which the
   caller can use for staging changes to the data, and this allows
   account resizing, or cancelling of any data written (for example if a
   transaction fails) without needing to restore it.  If an account is
   acquired for write, the caller must set the commit bit on the acc
   to non-zero to have the changes written back to the database on
   release, or leave it at zero to discard the changes.  The commit bit
   must be set even if only the metadata has changed.

   IMPORTANT: The caller must guarantee that for any given (pubkey,
   fork) pair, there is no concurrent acquire that holds a writable
   acc while another acquire for the same account on the same fork is
   outstanding (whether readable or writable).  Specifically:

     - Multiple concurrent read-only acquires of the same account on the
       same fork are permitted.
     - A writable acquire of an account on a given fork must not overlap
       with any other acquire (read or write) of that same account on
       that same fork.
     - Acquires of the same account on _different_ forks are always safe
       and may overlap freely, provided that all releases on an ancestor
       fork have completed before any acquire on a descendant fork
       begins.  In particular, a fork must finish all of its transaction
       execution (including committing or cancelling every writable
       account) before a child fork is attached and begins acquiring.
       This is naturally guaranteed by the replay scheduler, which does
       not activate a child block until the parent block is fully done.
       Concurrent acquires across unrelated sibling forks have no
       ordering requirement.
     - A read-only acquire on a frozen ancestor fork may begin after
       descendant-fork acquires (read or write) have already begun.  The
       executor relies on this: while a child bank executes (writably
       acquiring its own-fork accounts), it also read-only acquires the
       program's implicit programdata on the frozen parent fork.  This
       is safe because the parent is frozen, no writer ever commits to
       it so the read-only acquire cannot overlap any same-fork write,
       and read-only acquires do not change account contents or fork state
       (they may bind a cache line in the account metadata).

   Violating this contract is undefined behavior: readers may see torn
   account state.  In practice, these constraints are naturally
   satisfied by the Solana execution model: each transaction has
   exclusive write locks on its
   writable accounts within a slot, the scheduler ensures no two
   concurrent transactions write to the same account on the same fork,
   and the replay scheduler serializes parent block completion before
   child block activation on the same fork chain.

   When a writable account is committed as an "overwrite" (same
   fork), the acc pool element's metadata fields (size, lamports,
   offset) are mutated in place, and the cache line's owner field is
   updated.  This is safe because these mutations
   only happen on the acc element whose generation matches the
   committing fork.  A concurrent acquire on a different fork cannot
   observe an in-place mutation of the same acc element for a child fork
   to even exist, the parent must be frozen and no longer undergoing
   modifications.  All acc pool fields are effectively immutable from
   the perspective of any concurrent cross-fork reader.

   out_accs is an array of pubkeys_cnt cache accs to be filled in
   with the acquired accounts.  The cache will fill the owner, lamports,
   data_len, executable, and data fields of each acc.  A missing or
   zero-lamport account is returned as the default account.  data is
   NULL for a read-only acquire of a missing account. */

void
fd_accdb_acquire( fd_accdb_t *          accdb,
                  fd_accdb_fork_id_t    fork_id,
                  ulong                 pubkeys_cnt,
                  uchar const * const * pubkeys,
                  int *                 writable,
                  fd_acc_t *            out_accs );

/* fd_accdb_find looks cnt accounts up in the index, as fork_id sees
   them, without reading or holding them: what the caller has to know
   before it can say what it wants to acquire, and what the acquire
   would look up again.  An account that does not exist has no lamports
   and no data.

   It opens a bracket, which lasts until the fd_accdb_acquire_ab that
   uses what was found, or fd_accdb_find_end if there is none.  Until
   then only fd_accdb_peek and fd_accdb_find_programdata may be called
   on this join. */

struct fd_accdb_found {
  uint  _acc;      /* the version (UINT_MAX if none) */
  uint  _map_idx;
  uint  _rec;      /* WaveState record ID if found in WaveState, else UINT_MAX */
  ulong _rec_ver;  /* WaveState version snapshot when found on parent fork */
  ulong lamports;
  ulong data_len;
};

typedef struct fd_accdb_found fd_accdb_found_t;

void
fd_accdb_find( fd_accdb_t *          accdb,
               fd_accdb_fork_id_t    fork_id,
               ulong                 cnt,
               uchar const * const * pubkeys,
               fd_accdb_found_t *    out );

void
fd_accdb_find_end( fd_accdb_t * accdb );

/* fd_accdb_peek copies the first sz bytes (at most FD_ACCDB_PEEK_MAX) of
   the data of an account that was found to out, if it has that many and
   belongs to owner, without holding it.  Returns 1 if it did, else 0.
   An account that is not in the cache is loaded into it.
   As for an acquire, nobody may be writing the account on this fork. */

#define FD_ACCDB_PEEK_MAX (64UL)

int
fd_accdb_peek( fd_accdb_t *             accdb,
               fd_accdb_found_t const * found,
               uchar const *            owner,
               ulong                    sz,
               uchar *                  out );

/* fd_accdb_find_programdata looks up an account that is going to be
   acquired on the parent of the fork that the other accounts of the
   bracket are acquired on.  *out_parent is the version that parent_id
   sees.  The rest is what fd_accdb_probe_pd_this_fork says of fork_id:
   returns 1 if the account has a version of that fork's own, and only
   then sets *out_data_len and *out_lamports.  parent_id is the parent of
   fork_id, or fork_id itself. */

int
fd_accdb_find_programdata( fd_accdb_t *       accdb,
                           fd_accdb_fork_id_t fork_id,
                           fd_accdb_fork_id_t parent_id,
                           uchar const *      pubkey,
                           fd_accdb_found_t * out_parent,
                           int *              out_pd_write,
                           ulong *            out_data_len,
                           ulong *            out_lamports );

/* fd_accdb_acquire_ab acquires a transaction's accounts on fork_id and,
   for reading, the programdata of its programs on that fork's parent,
   all at once.  found and exec_found are what fd_accdb_find and
   fd_accdb_find_programdata said of them; together they are at most
   fd_accdb_largest_class_acct_max accounts of the largest cache class.
   Unlike with fd_accdb_acquire, the data of an account acquired for
   writing may only be written after fd_accdb_acc_own.  Its other fields
   can be changed right away.  Goes with fd_accdb_release_ab. */

void
fd_accdb_acquire_ab( fd_accdb_t *             accdb,
                     fd_accdb_fork_id_t       fork_id,
                     ulong                    accs_cnt,
                     uchar const * const *    pubkeys,
                     int const *              writable,
                     fd_accdb_found_t const * found,
                     fd_acc_t *               out_accs,
                     ulong                    execs_cnt,
                     uchar const * const *    exec_pubkeys,
                     fd_accdb_found_t const * exec_found,
                     fd_acc_t *               out_execs );

/* fd_accdb_prior_version names the prior_owner and prior_data of an
   acquired account that exists: the cache line they are in and the
   line's seq, with the number of resets of the database in the high
   bits.  A line's bytes only change after its seq has, and seq only
   goes back in a reset, so whoever finds the same two values for the
   account later finds the same bytes.  accdb is any join of the
   database.  Returns 0 if acc did not come from a line. */

int
fd_accdb_prior_version( fd_accdb_t *     accdb,
                        fd_acc_t const * acc,
                        uint *           line,
                        ulong *          line_seq );

/* fd_accdb_release releases previously acquired accounts back to the
   cache, and if any of the released writable accounts have their commit
   bit set, the cache will write the changes back to the database.  An
   account that is not committed but still has the data it was acquired
   with should have its same bit set: this join may then acquire it for
   writing again without a copy.  The
   caller must guarantee that the accs being released were previously
   acquired and not yet released, and that the pubkeys in the accs
   match the pubkeys of the acquired accounts.  Release the complete set
   from one acquire on the same joiner; do not split or combine sets.
   Use fd_accdb_release_ab after fd_accdb_acquire_ab.  The fork that each
   acc refers to must still exist (not yet purged or advanced past) at
   the time of release.  This
   includes forks that would be implicitly purged by a concurrent
   advance_root on a sibling — the caller must ensure advance_root
   is not called until all releases on affected forks have completed.
   Releasing accounts for a fork that has been purged or recycled is
   undefined behavior. */

void
fd_accdb_release( fd_accdb_t * accdb,
                  ulong        accs_cnt,
                  fd_acc_t *   accs );

/* fd_accdb_largest_class_acct_max returns the most accounts of the
   largest cache class that one fd_accdb_acquire_ab may hold.  The cache
   may not have more, so the caller must not exceed it. */

ulong
fd_accdb_largest_class_acct_max( fd_accdb_t const * accdb );

void
fd_accdb_release_ab( fd_accdb_t * accdb,
                     ulong        accs_cnt,
                     fd_acc_t *   accs,
                     ulong        execs_cnt,
                     fd_acc_t *   execs );

fd_acc_t
fd_accdb_read_one( fd_accdb_t *       accdb,
                   fd_accdb_fork_id_t fork_id,
                   uchar const *      pubkey );

fd_acc_t
fd_accdb_write_one( fd_accdb_t *       accdb,
                    fd_accdb_fork_id_t fork_id,
                    uchar const *      pubkey );

void
fd_accdb_unwrite_one( fd_accdb_t * accdb,
                      fd_acc_t *   acc );

void
fd_accdb_unread_one( fd_accdb_t * accdb,
                     fd_acc_t *   acc );

int
fd_accdb_exists( fd_accdb_t *       accdb,
                 fd_accdb_fork_id_t fork_id,
                 uchar const *      pubkey );

/* fd_accdb_probe_pd_this_fork checks whether the newest version of
   pubkey visible on fork_id was committed on fork_id itself.  If so,
   returns 1 and sets *out_pd_write to that version's pd_write flag,
   *out_data_len to its data length, and *out_lamports to its lamport
   balance.  Otherwise returns 0, sets *out_pd_write to 0, and leaves
   *out_data_len and *out_lamports untouched.

   Reads only metadata, not account data.  out_pd_write deliberately
   ignores lamports: a programdata closed this slot is a lamports==0
   tombstone that must still report pd_write=1 so the loader's
   DelayVisibility gate fires.  out_lamports is reported separately so
   that callers doing account deadness checks have the current fork's
   deadness.

   Note that out_lamports and out_data_len are not read atomically.
   Caller is responsible for ensuring ordering if racing is not
   acceptable.

   Full join only. */

int
fd_accdb_probe_pd_this_fork( fd_accdb_t *       accdb,
                             fd_accdb_fork_id_t fork_id,
                             uchar const *      pubkey,
                             int *              out_pd_write,
                             ulong *            out_data_len,
                             ulong *            out_lamports );

/* fd_accdb_read_one_nocache reads one account at fork_id into
   caller-provided output buffers.  Suitable for processes that mmap the
   accdb data region read-only: it never mutates any cache line, index
   entry, or record.  It publishes this joiner's epoch to hold off
   compaction for the duration of the read.  Read-only joiners publish
   to a separate writable fseq supplied at join time and scanned via
   external_epoch_slots.

   out_owner must point at a 32-byte buffer.  If non-NULL, out_data must
   point at a buffer of at least FD_RUNTIME_ACC_SZ_MAX (10 MiB) bytes,
   the maximum account data size; the function does not bound-check
   against the account's actual length.  On a cache hit the bytes are
   memcpy'd from the cache line without holding it, and the copy is
   kept only if the account stayed bound to the line and the line's seq
   was even and unchanged across it; otherwise the owner and data are
   preadv2'd from the disk fd passed at join time (looping on short
   reads).  A version whose only copy is in the cache (not yet written
   back) and whose copy failed is retried until one of the two works.

   If out_data is NULL, only account metadata is read: no account data
   is copied or read from disk.  out_data_len still reports the full
   account data length.  This permits bounded owner checks on accounts
   that are too large to load.

   If the account does not exist, *out_lamports is set to zero and the
   other outputs are undefined; otherwise *out_lamports is non-zero and
   out_executable, out_owner, out_data, and out_data_len are all filled
   in.

   Returns FD_ACCDB_READ_ONE_NOCACHE_MISS when the account does not
   exist, FD_ACCDB_READ_ONE_NOCACHE_CACHE when read from cache, or
   FD_ACCDB_READ_ONE_NOCACHE_DISK when read from disk.

   The function takes no reference; nothing needs to be released. */

#define FD_ACCDB_READ_ONE_NOCACHE_MISS  (0)
#define FD_ACCDB_READ_ONE_NOCACHE_CACHE (1)
#define FD_ACCDB_READ_ONE_NOCACHE_DISK  (2)

int
fd_accdb_read_one_nocache( fd_accdb_t *       accdb,
                           fd_accdb_fork_id_t fork_id,
                           uchar const *      pubkey,
                           ulong *            out_lamports,
                           int *              out_executable,
                           uchar *            out_owner,
                           uchar *            out_data,
                           ulong *            out_data_len );

/* Reads owner (32 bytes) and data length without acquiring account data.
   Uses cache when available, otherwise reads only the owner from disk.
   Returns FD_ACCDB_READ_ONE_NOCACHE_*; outputs are undefined on MISS. */

int
fd_accdb_read_one_meta( fd_accdb_t *       accdb,
                        fd_accdb_fork_id_t fork_id,
                        uchar const *      pubkey,
                        uchar *            out_owner,
                        ulong *            out_data_len );

/* fd_accdb_lamports returns the lamports of the account at fork_id, or
   zero if the account does not exist. */

ulong
fd_accdb_lamports( fd_accdb_t *       accdb,
                   fd_accdb_fork_id_t fork_id,
                   uchar const *      pubkey );

/* fd_accdb_data_len returns the data length of the account at fork_id,
   or zero if the account does not exist.  Reads only metadata, not
   account data. */

ulong
fd_accdb_data_len( fd_accdb_t *       accdb,
                   fd_accdb_fork_id_t fork_id,
                   uchar const *      pubkey );

/* fd_accdb_read_batch_meta is fd_accdb_lamports and fd_accdb_data_len
   for cnt accounts at once under a single epoch bracket with prefetched
   acc_map and acc_pool lookups, matching Phase 1 of fd_accdb_acquire.
   For account i (pubkeys[i]), out_lamports[i] is its lamports and
   out_data_len[i] its data length, both zero if it does not exist
   (missing or a tombstone).  Reads only in-memory index metadata, never
   account data or disk.  Note that lamports and data_len are not read
   atomically together if a concurrent writer is overwriting the same
   fork.  Supported on readonly joins. */

void
fd_accdb_read_batch_meta( fd_accdb_t *        accdb,
                          fd_accdb_fork_id_t  fork_id,
                          ulong               cnt,
                          fd_pubkey_t const * pubkeys,
                          ulong *             out_lamports,
                          uint *              out_data_len );

/* fd_accdb_names names the versions of cnt accounts that fork_id sees.
   If an account has the same name on the same fork later, it has the
   same contents then: lamports, owner, executable flag, data length,
   data, and what fd_accdb_probe_pd_this_fork says of it.  A name can
   change without the contents, but only by a commit that changes
   nothing, or if WaveState leaves the fork and comes back.  Reads, cache
   and WaveState fills, eviction, compaction and rooting change none.  An account that is not in the index has
   the name FD_ACCDB_NAME_NONE.

   out_own[i] is set to 1 if the version was committed on fork_id
   itself.  One that was not is what the parent fork sees and keeps
   seeing, and can be acquired there for reading at any time (or for
   writing, if it is never committed) whatever happens on fork_id.

   Reads only metadata.  Takes no reference, and may run while other
   joins write the same accounts on the same fork. */

#define FD_ACCDB_NAME_NONE (ULONG_MAX)

void
fd_accdb_names( fd_accdb_t *        accdb,
                fd_accdb_fork_id_t  fork_id,
                ulong               cnt,
                fd_pubkey_t const * pubkeys,
                ulong *             out_name,
                uchar *             out_own );

/* fd_accdb_read_named copies an account as fork_id sees it, with the
   name of that version, while other joins may be writing it on the same
   fork.  If the account still has this name later, it is byte for byte
   what was copied.  Of a copy whose name is not the account's any more
   nothing can be said, not even that it ever was the account.  An account
   that does not exist or has no lamports is copied as the default
   account.

   Returns 1 if it did.  Returns 0 if the account has more than data_max
   bytes, or if a commit kept getting in the way.  out_owner and out_data
   may have been written to then. */

int
fd_accdb_read_named( fd_accdb_t *       accdb,
                     fd_accdb_fork_id_t fork_id,
                     uchar const *      pubkey,
                     ulong              data_max,
                     ulong *            out_name,
                     ulong *            out_lamports,
                     int *              out_executable,
                     uchar *            out_owner,
                     uchar *            out_data,
                     ulong *            out_data_len );

/* fd_accdb_read_meta_tier reads account metadata (zero data bytes
   copied) together with a conservative 64-bit mask of data chunks
   dirtied since seen_name (exact for a single WaveState commit, block
   union for multiple commits, and ~0UL outside WaveState). */

int
fd_accdb_read_meta_tier( fd_accdb_t *       accdb,
                         fd_accdb_fork_id_t fork_id,
                         uchar const *      pubkey,
                         ulong              seen_name,
                         ulong *            out_name,
                         ulong *            out_lamports,
                         int *              out_executable,
                         uchar *            out_owner,
                         ulong *            out_data_len,
                         ulong *            out_dirty_chunks_since );

/* fd_accdb_prefetch hints that cnt accounts are about to be acquired at
   fork_id: it brings their index entries and the first bytes of those
   that are in the cache closer to this core.  It takes no reference,
   reads nothing from disk, and may run while other joins write the same
   accounts on the same fork. */

void
fd_accdb_prefetch( fd_accdb_t *        accdb,
                   fd_accdb_fork_id_t  fork_id,
                   ulong               cnt,
                   fd_pubkey_t const * pubkeys );

/* fd_accdb_prefetch_cold looks up cnt pubkeys in the rooted index
   without blocking or reading from disk, and enqueues any existing
   unbound on-disk rooted accounts into the shared off-thread prefetch
   queue drained by fd_accdb_background (fd_accdb_tile).  Returns the
   number of cold accounts newly enqueued. */

ulong
fd_accdb_prefetch_cold( fd_accdb_t *        accdb,
                        fd_accdb_fork_id_t  fork_id,
                        ulong               cnt,
                        fd_pubkey_t const * pubkeys );

/* fd_accdb_reset clears in-memory index state and re-establishes pool
   joins.  Generation and request/completion counters are preserved.
   The on-disk file is not truncated.

   Waits for the accdb tile to apply pending root / purge requests and
   release what they retired.  The caller must guarantee that no other
   thread is concurrently accessing the accdb (no outstanding
   acquires) and that WaveState holds no live records or pins.  It is a
   fatal error to reset while partitions are queued for compaction; they
   are only queued once a snapshot load has ended. */

void
fd_accdb_reset( fd_accdb_t * accdb );

/* Reserves one contiguous range of sz bytes in the layer-0 account
   log.  The last dead_tail_sz bytes are padding with no live record
   and are counted as freed. */

ulong
fd_accdb_snapshot_reserve_write( fd_accdb_t * accdb,
                                 ulong        sz,
                                 ulong        dead_tail_sz );

/* Maximum number of accounts passed to a single
   fd_accdb_snapshot_write_batch call. */
#define FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX (32UL)

/* fd_accdb_snapshot_write_batch processes up to
   FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX accounts at once, using software
   prefetching to overlap hash chain memory latency with useful work.
   It is thread safe across distinct joins and locks each
   pubkey's hash chain across lookup and commit.  Snapshot loading
   excludes non-snapshot accdb operations while these locks are held.
   Each pubkey[i] points to a 32-byte public key.
   *out_replaced_lamports is set to the sum of the lamports of all
   accounts replaced by this batch (i.e. the previous lamports value
   of each account whose acc was overwritten).  *out_ignored_lamports
   is set to the sum of the lamports of all accounts ignored by this
   batch (i.e. the lamports of each input account whose write was
   dropped because an acc with a higher slot already exists).
   Returns 0 on success, -1 if a pubkey appears more than once at the
   same slot, either in this batch or an earlier one (a corrupt-snapshot
   signal — the caller should flag the snapshot malformed).  Output
   counters are not meaningful when -1 is returned.

   Each slots[i] must be <= UINT_MAX.  Slots are held in a 32-bit
   scratch field during snapshot loading; the accdb format must be
   widened before Solana reaches slot 2^32.  Passing a larger slot
   crashes the process.

   file_offsets[i] is the pre-reserved on-disk location for pubkeys[i].

   results receives one FD_ACCDB_SNAPSHOT_WRITE_* code per account.
   Not meaningful when -1 is returned.

   fork_id controls recovery behavior:

     USHORT_MAX, full-snapshot mode.  Existing entries with the same
                 pubkey are replaced in-place.  No fork list entries
                 are created.

     other,      incremental-snapshot mode.  Cross-snapshot overrides
                 insert a new acc_pool entry alongside the old one and
                 add it to fork_id's list, so fd_accdb_purge can
                 revert the incremental writes on failure.  Intra-fork
                 duplicates are replaced in-place. */

#define FD_ACCDB_SNAPSHOT_WRITE_IGNORED        (0) /* a newer version existed, write dropped */
#define FD_ACCDB_SNAPSHOT_WRITE_LOADED         (1) /* no prior funded version */
#define FD_ACCDB_SNAPSHOT_WRITE_REPLACED       (2) /* superseded a funded version from this load */
#define FD_ACCDB_SNAPSHOT_WRITE_REPLACED_CROSS (3) /* superseded a funded version from an earlier snapshot */

int
fd_accdb_snapshot_write_batch( fd_accdb_t *        accdb,
                               fd_accdb_fork_id_t  fork_id,
                               ulong               cnt,
                               uchar const * const pubkeys[],
                               ulong  const        slots[],
                               ulong  const        lamports[],
                               ulong  const        data_lens[],
                               int    const        executables[],
                               ulong const         file_offsets[],
                               ulong *             accounts_ignored,
                               ulong *             accounts_replaced,
                               ulong *             accounts_loaded,
                               ulong *             out_replaced_lamports,
                               ulong *             out_ignored_lamports,
                               uchar *             results );

/* fd_accdb_background performs one unit of background work.

   THREADING MODEL

   The accdb API is split across three thread roles:

     T1 (replay): calls attach_child, advance_root, purge, acquire, and
         release.  T1 alone updates the fork tree.  advance_root and
         purge update it, publish a request and return immediately; the
         index work is deferred to T2.

     T2 (accdb tile / background): calls fd_accdb_background repeatedly.
         This is the only function T2 should call.

     T3 (executor tiles, 1..N): call acquire and release.

   acquire and release may be called concurrently from T1 and any number
   of T3 threads.

   Read-only acquire/release on a fork F or its descendants may run
   concurrently with advance_root(F) and with T2 applying it, but not
   acquires on an ancestor of F.

   fd_accdb_background must be called from exactly one thread (T2). It
   must not be called concurrently with itself.

   BEHAVIOR

   Applies pending root / purge requests and snapshot state changes
   first.  During
   snapshot production, pre-evicts cache lines without compacting.  Otherwise
   pre-evicts, grows the file if needed, and attempts compaction at each
   layer.  Sets *charge_busy when work is done. */

void
fd_accdb_background( fd_accdb_t * accdb,
                     int *        charge_busy );

/* fd_accdb_shmetrics returns a pointer to the shared metrics counters
   for the given accdb instance.  The returned pointer remains valid
   for the lifetime of the underlying shmem. */

fd_accdb_shmem_metrics_t const *
fd_accdb_shmetrics( fd_accdb_t * accdb );

/* fd_accdb_metrics returns a pointer to the per-thread metrics counters
   for the given accdb instance.  The returned pointer remains valid
   for the lifetime of the underlying shmem. */

fd_accdb_metrics_t const *
fd_accdb_metrics( fd_accdb_t * accdb );

/* fd_accdb_flush_metrics publishes this joiner's pending layer-0 write
   metrics.  Normal layer-0 writes defer these metrics by default.

   NOTE: A flush delayed past partition reuse can credit old counters
   to the new partition.  The impact on metrics accuracy is expected
   to be rare and small because partitions are rarely reused and
   metrics flush often. */

void
fd_accdb_flush_metrics( fd_accdb_t * accdb );

/* fd_accdb_cache_class_occupancy snapshots the current per-size-class
   cache occupancy and capacity into the caller-provided arrays, each
   of which must have FD_ACCDB_CACHE_CLASS_CNT entries.  used[c] is the
   number of lazily allocated slots minus known free slots in class c,
   an upper bound on the number holding cached accounts.  max[c] is the
   total slot capacity of class c.
   reserved[c] is the slots reserved by in-flight acquires, ULONG_MAX
   when reservation tracking is disabled for the class.  Reads
   are done with relaxed (volatile) loads and may be momentarily
   inconsistent with each other under contention. */

void
fd_accdb_cache_class_occupancy( fd_accdb_t * accdb,
                                ulong *      used,
                                ulong *      max,
                                ulong *      reserved );

/* fd_accdb_cache_census reads the header of every cache line that was
   ever used and counts by size class what the lines hold: live, an
   account version that is in the index; dead, one that is not (it was
   removed, or the account moved to another line).  free counts the
   lines anyone may take, never used ones included.  Lines that change
   hands meanwhile are in none of the three.  For tests and measuring:
   it takes a cache miss or two per line. */

struct fd_accdb_census {
  ulong live[ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong dead[ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong free[ FD_ACCDB_CACHE_CLASS_CNT ];
};

typedef struct fd_accdb_census fd_accdb_census_t;

void
fd_accdb_cache_census( fd_accdb_t *        accdb,
                       fd_accdb_census_t * out );

/* fd_accdb_cache_class_thresholds returns the per-size-class preeviction
   thresholds as free-slot counts.  Each output array must have
   FD_ACCDB_CACHE_CLASS_CNT entries.  free_target[c] is the free count
   the background preevict pass tries to restore.  free_low_water[c] is
   the free count below which the preevict pass starts.  Both are set
   once at init and are stable for the lifetime of the cache. */

void
fd_accdb_cache_class_thresholds( fd_accdb_t * accdb,
                                 ulong *      free_target,
                                 ulong *      free_low_water );

/* FD_ACCDB_METRICS_WRITE publishes the per-joiner accdb runtime metrics
   for tile prefix TILE.  TILE must be a tile that declares the
   AccdbAccountReadonlyAcquired/... counters in metrics.xml (e.g. EXECLE,
   EXECRP, REPLAY).  m must be a fd_accdb_metrics_t const *
   for the joiner whose counters should be published. */

#define FD_ACCDB_METRICS_WRITE( TILE, m ) do {                                              \
    fd_accdb_metrics_t const * _m = (m);                                                    \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_READONLY_ACQUIRED, _m->accounts_acquired_per_class          ); \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_WRITABLE_ACQUIRED, _m->writable_accounts_acquired_per_class ); \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_EVICTED,             _m->accounts_evicted_per_class             ); \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_CACHE_LINE_REUSED,           _m->lines_reused_per_class                 ); \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_CACHE_LINE_RECLAIMED,        _m->lines_reclaimed_per_class              ); \
    FD_MCNT_SET      ( TILE, ACCDB_CACHE_LINE_ORPHANED,         _m->lines_orphaned                         ); \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_NEW_COMMITTED,       _m->accounts_committed_new_per_class       ); \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_OVERWRITE_COMMITTED, _m->accounts_committed_overwrite_per_class ); \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_CACHE_MISSED,        _m->accounts_not_found_per_class           ); \
    FD_MCNT_SET      ( TILE, ACCDB_ACCOUNT_WAITED,              _m->accounts_waited                        ); \
    FD_MCNT_SET      ( TILE, ACCDB_BATCH_ACQUIRED,              _m->acquire_calls                          ); \
    FD_MCNT_SET      ( TILE, ACCDB_CACHE_RESERVE_RETRIED,       _m->acquire_failed                         ); \
    FD_MCNT_SET      ( TILE, ACCDB_DISK_READ_BYTES,             _m->bytes_read                             ); \
    FD_MCNT_SET      ( TILE, ACCDB_DISK_READ,                   _m->read_ops                               ); \
    FD_MCNT_SET      ( TILE, ACCDB_DISK_WRITTEN_BYTES,          _m->bytes_written                          ); \
    FD_MCNT_SET      ( TILE, ACCDB_DISK_WRITTEN,                _m->write_ops                              ); \
    FD_MHIST_COPY    ( TILE, ACCDB_DISK_READ_DURATION_NANOS,    _m->disk_read_duration                     ); \
    FD_MHIST_COPY    ( TILE, ACCDB_DISK_WRITE_DURATION_NANOS,   _m->disk_write_duration                    ); \
    FD_MCNT_SET      ( TILE, ACCDB_COPIED_BYTES,                _m->bytes_copied                           ); \
  } while(0)

/* FD_ACCDB_METRICS_WRITE_RO is the read-only joiner subset of
   FD_ACCDB_METRICS_WRITE.  It only emits the counters that
   fd_accdb_read_one_nocache touches; tiles that join readonly
   (e.g. RPC) declare only this subset of counters in metrics.xml. */

#define FD_ACCDB_METRICS_WRITE_RO( TILE, m ) do {                                                 \
    fd_accdb_metrics_t const * _m = (m);                                                          \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_READONLY_ACQUIRED, _m->accounts_acquired_per_class  ); \
    FD_MCNT_ENUM_COPY( TILE, ACCDB_ACCOUNT_CACHE_MISSED,      _m->accounts_not_found_per_class ); \
    FD_MCNT_SET      ( TILE, ACCDB_ACCOUNT_WAITED,            _m->accounts_waited              ); \
    FD_MCNT_SET      ( TILE, ACCDB_DISK_READ_BYTES,           _m->bytes_read                   ); \
    FD_MCNT_SET      ( TILE, ACCDB_DISK_READ,                 _m->read_ops                     ); \
    FD_MHIST_COPY    ( TILE, ACCDB_DISK_READ_DURATION_NANOS,  _m->disk_read_duration           ); \
    FD_MCNT_SET      ( TILE, ACCDB_COPIED_BYTES,              _m->bytes_copied                 ); \
  } while(0)

/* fd_accdb_acc_version names the bytes of an account that is acquired
   for reading: the cache line that holds its owner and data, and the
   line's seq with the number of resets in the high bits.  A line's
   bytes only change after its seq has, and seq never goes back except
   in fd_accdb_reset, so whoever finds an account with the same two
   values later finds the same owner and data.
   The values are good until acc is released, given that no one writes
   the account on its fork meanwhile (see fd_accdb_acquire).  Returns 1
   and sets both, or 0 if acc is held in no line (there is no such
   account). */

#define FD_ACCDB_ACC_VERSION_LINE_NULL (UINT_MAX)

int
fd_accdb_acc_version( fd_accdb_t *     accdb,
                      fd_acc_t const * acc,
                      uint *           line,
                      ulong *          line_seq );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_accdb_fd_accdb_h */
