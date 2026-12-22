#ifndef HEADER_fd_src_flamenco_accdb_fd_accdb_wal_h
#define HEADER_fd_src_flamenco_accdb_fd_accdb_wal_h

/* fd_accdb_wal is a RAM resident, fork aware account store whose
   changes are made durable by appending one frame per block to a
   sequential write-ahead log ("EMBWAL01").

   In memory

     Accounts are versioned by fork.  A fork is one block being, or done
     being, executed on top of a parent block.  A lookup on a fork sees
     the newest version written by the fork itself or by one of its
     ancestors, down to the rooted state.  Writing an account any number
     of times within a block keeps one version and logs one record.

     One thread writes (every function below except fd_accdb_wal_get).
     Any number of threads may call fd_accdb_wal_get concurrently.

   On disk

     The file is a 4096 byte superblock followed by frames, each a
     multiple of 4096 bytes:

       DELTA       the accounts written by one block.  Names the frame of
                   its parent block, so that competing blocks form a tree.
       ROOT        a block became rooted.  Every frame that is neither an
                   ancestor nor a descendant of it is dead from here on.
       CHECKPOINT  the whole rooted state, only ever the first frame.

     Frames are numbered consecutively and carry a BLAKE3 MAC chained
     over the previous frame's.  The MAC is unkeyed and detects damage,
     not an adversary with write access to the file.

   Crash recovery

     A crash can leave the last frame of the log half written: cut short,
     or full length with some of its pages missing.  Recovery drops such
     a frame and truncates the log to the end of the frame before it.  A
     damaged frame that is followed by a later frame of the same log
     cannot be the result of a crash and is refused as corruption, with
     the file left untouched.

     "A later frame" is recognized by a random id drawn when the file was
     created.  The id is needed because a frame's payload is account data
     and a program could store bytes there that look like a frame.

     Damage to the very last frame cannot be told apart from a crash
     during its write.  It is dropped, and reported in
     fd_accdb_wal_recover_info_t. */

#include "fd_accdb_base.h"

#define FD_ACCDB_WAL_MAGIC             (0x31304c4157424d45UL) /* "EMBWAL01" LE */
#define FD_ACCDB_WAL_SUPER_MAGIC       (0x42534c4157424d45UL) /* "EMBWALSB" LE */
#define FD_ACCDB_WAL_VERSION           (2U)
#define FD_ACCDB_WAL_PAGE_SZ           (4096UL)

#define FD_ACCDB_WAL_FRAME_DELTA       (1U)
#define FD_ACCDB_WAL_FRAME_CHECKPOINT  (2U)
#define FD_ACCDB_WAL_FRAME_ROOT        (3U)

#define FD_ACCDB_WAL_SUCCESS           ( 0)
#define FD_ACCDB_WAL_ERR_ARGS          (-1)
#define FD_ACCDB_WAL_ERR_NOMEM         (-2)
#define FD_ACCDB_WAL_ERR_FULL          (-3)
#define FD_ACCDB_WAL_ERR_NOT_FOUND     (-4)
#define FD_ACCDB_WAL_ERR_IO            (-5)
#define FD_ACCDB_WAL_ERR_CORRUPT       (-6)
#define FD_ACCDB_WAL_ERR_AMBIGUOUS     (-7) /* several blocks at this slot; name one by bank hash */

#define FD_ACCDB_WAL_DATA_MAX          (1UL<<30)

/* First page of the file (rest of the page is zero) */

struct fd_accdb_wal_super {
  ulong magic;       /* FD_ACCDB_WAL_SUPER_MAGIC */
  uint  version;
  uint  _pad;
  uchar log_id[16];  /* random, drawn when the file was created */
  uchar check[16];   /* BLAKE3 of the above */
};
typedef struct fd_accdb_wal_super fd_accdb_wal_super_t;

/* Frame header.  Followed by payload_bytes of records, the 32 byte frame
   MAC, and zeros up to total_frame_bytes. */

struct __attribute__((aligned(64))) fd_accdb_wal_frame_hdr {
  ulong magic;                /* FD_ACCDB_WAL_MAGIC */
  uint  version;
  uint  type;                 /* FD_ACCDB_WAL_FRAME_* */
  ulong frame_seq;            /* 1, 2, 3, ... */
  ulong parent_seq;           /* DELTA: frame of the parent block, 0 if the log started empty and nothing was rooted yet
                                 ROOT:  frame of the block that became rooted
                                 CHECKPOINT: 0 */
  ulong slot;
  ulong parent_slot;
  uint  dirty_count;          /* records in the payload */
  uint  header_bytes;         /* sizeof(fd_accdb_wal_frame_hdr_t) */
  ulong payload_bytes;
  ulong total_frame_bytes;
  uchar log_id[16];
  uchar check[16];            /* BLAKE3 of this header with check zeroed */
  ulong _rsvd[3];
  uchar bank_hash[32];
  uchar lthash_delta_tag[32];
};
typedef struct fd_accdb_wal_frame_hdr fd_accdb_wal_frame_hdr_t;

FD_STATIC_ASSERT( sizeof(fd_accdb_wal_frame_hdr_t)==192UL, fd_accdb_wal_frame_hdr_sz );

/* Account record, followed by data_len bytes and 0 to 7 bytes of zeros.
   lamports==0 records a deletion. */

struct fd_accdb_wal_entry_hdr {
  uchar pubkey[32];
  uchar owner[32];
  ulong lamports;
  ulong slot_ver;             /* slot of the block that wrote this version */
  uint  data_len;
  uchar executable;
  uchar _pad[3];
};
typedef struct fd_accdb_wal_entry_hdr fd_accdb_wal_entry_hdr_t;

FD_STATIC_ASSERT( sizeof(fd_accdb_wal_entry_hdr_t)==88UL, fd_accdb_wal_entry_hdr_sz );

struct fd_accdb_wal_cfg {
  char const * wal_path;
  ulong        max_accounts;   /* account versions held in memory, over all forks (default 262144) */
  ulong        max_forks;      /* blocks held that are not rooted (default 512) */
  ulong        arena_bytes;    /* account data held in memory (default 256 MiB) */
  ulong        stage_bytes;    /* frame staging buffer; larger frames are staged in temporary memory (default 32 MiB) */
  int          sync_on_commit; /* make every appended frame durable before returning.  Without it a power loss may keep a
                                  later frame and lose an earlier one, which recovery refuses as corruption. */
  int          truncate_new;   /* discard an existing log */
};
typedef struct fd_accdb_wal_cfg fd_accdb_wal_cfg_t;

/* fd_accdb_wal_fork_t is a handle to a block that is not rooted, or
   FD_ACCDB_WAL_FORK_ROOT for the rooted state.  Handles go stale when
   the block is rooted or discarded; using one then fails with
   FD_ACCDB_WAL_ERR_ARGS. */

typedef ulong fd_accdb_wal_fork_t;

#define FD_ACCDB_WAL_FORK_ROOT (0UL)

struct fd_accdb_wal_view {
  uchar         owner[32];
  ulong         lamports;
  ulong         slot_ver;
  uchar const * data;
  uint          data_len;
  uchar         executable;
};
typedef struct fd_accdb_wal_view fd_accdb_wal_view_t;

struct fd_accdb_wal_recover_info {
  ulong frames_verified;       /* intact frames in the log, of any type */
  ulong frames_replayed;       /* DELTA and CHECKPOINT frames loaded */
  ulong frames_skipped;        /* DELTA frames of blocks not on a surviving (or the requested) fork */
  ulong records_replayed;
  ulong records_skipped;
  ulong root_slot;             /* 0 if nothing was ever rooted */
  uchar root_bank_hash[32];
  ulong last_slot;             /* newest DELTA or CHECKPOINT frame loaded */
  ulong last_parent_slot;
  uchar last_bank_hash[32];
  uchar last_lthash_tag[32];
  uchar tip_frame_mac[32];     /* of the last intact frame */
  int   torn_tail_truncated;   /* 1 if a damaged last frame was dropped */
  ulong truncated_bytes;
  ulong truncated_slot;        /* slot of the dropped frame if its header was intact, else 0 */
};
typedef struct fd_accdb_wal_recover_info fd_accdb_wal_recover_info_t;

struct fd_accdb_wal_stats {
  ulong live_accounts;         /* accounts that exist in the rooted state */
  ulong versions_used;         /* account versions held, over all forks */
  ulong forks_used;
  ulong arena_used_bytes;      /* allocated to account versions */
  ulong arena_cap_bytes;
  ulong total_upserts;
  ulong in_slot_dedup_hits;
  ulong frames_committed;
  ulong wal_bytes;             /* current length of the log */
  ulong wal_bytes_written;
  ulong roots;
  ulong forks_pruned;          /* blocks discarded because a competing block was rooted */
  ulong compactions;
  ulong torn_tails;            /* damaged last frames dropped by recovery */
};
typedef struct fd_accdb_wal_stats fd_accdb_wal_stats_t;

struct fd_accdb_wal;
typedef struct fd_accdb_wal fd_accdb_wal_t;

FD_PROTOTYPES_BEGIN

/* fd_accdb_wal_open opens or creates the log at cfg->wal_path.  If the
   log holds frames, one of the two recovery functions must be called
   before anything else is. */

int
fd_accdb_wal_open( fd_accdb_wal_cfg_t const * cfg,
                   fd_accdb_wal_t **          out_db );

void
fd_accdb_wal_close( fd_accdb_wal_t * db );

/* fd_accdb_wal_recover replaces the state in memory by that of the log:
   the rooted state, and every block that descends from it.  Blocks on
   forks that lost to a rooted block are verified but not loaded.

   Returns FD_ACCDB_WAL_ERR_CORRUPT if a frame other than the last is
   damaged, in which case neither file nor memory is usable or changed. */

int
fd_accdb_wal_recover( fd_accdb_wal_t *              db,
                      fd_accdb_wal_recover_info_t * opt_info );

/* fd_accdb_wal_replay_fork is fd_accdb_wal_recover for a caller that
   knows which block it continues from: of the blocks that are not rooted
   only the one at tip_slot and its ancestors are loaded.
   opt_tip_bank_hash is needed only if there are competing blocks at
   tip_slot.  *opt_out_tip is set to the block's handle.  Fails with
   FD_ACCDB_WAL_ERR_NOT_FOUND if the block is not in the log or is on a
   fork that lost to a rooted block. */

int
fd_accdb_wal_replay_fork( fd_accdb_wal_t *              db,
                          ulong                         tip_slot,
                          void const *                  opt_tip_bank_hash,
                          fd_accdb_wal_fork_t *         opt_out_tip,
                          fd_accdb_wal_recover_info_t * opt_info );

/* fd_accdb_wal_fork_open starts a block at slot on top of parent, which
   must be committed (or the root).  Any number of blocks may be open at
   a time, including several at the same slot. */

int
fd_accdb_wal_fork_open( fd_accdb_wal_t *      db,
                        fd_accdb_wal_fork_t   parent,
                        ulong                 slot,
                        fd_accdb_wal_fork_t * out_fork );

/* fd_accdb_wal_fork_discard drops an open block without logging it. */

int
fd_accdb_wal_fork_discard( fd_accdb_wal_t *    db,
                           fd_accdb_wal_fork_t fork );

/* fd_accdb_wal_fork_query finds the committed block at slot.
   opt_bank_hash selects among competing blocks. */

int
fd_accdb_wal_fork_query( fd_accdb_wal_t const * db,
                         ulong                  slot,
                         void const *           opt_bank_hash,
                         fd_accdb_wal_fork_t *  out_fork );

/* fd_accdb_wal_upsert writes an account in an open block, in memory
   only.  lamports==0 deletes it. */

int
fd_accdb_wal_upsert( fd_accdb_wal_t *    db,
                     fd_accdb_wal_fork_t fork,
                     void const *        pubkey32,
                     void const *        owner32,
                     ulong               lamports,
                     uchar               executable,
                     void const *        data,
                     uint                data_len );

/* fd_accdb_wal_get looks up an account as of fork.  Lock free; retries
   while the writer is changing the same hash bucket.  With opt_data_buf
   up to data_buf_cap bytes of data are copied there consistently.
   Without it out_view->data points into the store and is only stable for
   as long as the writer leaves this account alone.  Returns
   FD_ACCDB_WAL_ERR_NOT_FOUND if the account does not exist. */

int
fd_accdb_wal_get( fd_accdb_wal_t const * db,
                  fd_accdb_wal_fork_t    fork,
                  void const *           pubkey32,
                  fd_accdb_wal_view_t *  out_view,
                  void *                 opt_data_buf,
                  uint                   data_buf_cap );

/* fd_accdb_wal_commit freezes an open block and appends its accounts to
   the log.  If the append fails the block stays open and the log is cut
   back to where it was; if that fails too, or if the data could not be
   synced, every later append fails until the log is recovered. */

int
fd_accdb_wal_commit( fd_accdb_wal_t *    db,
                     fd_accdb_wal_fork_t fork,
                     void const *        bank_hash32,
                     void const *        lthash_delta_tag32,
                     ulong *             opt_out_frame_bytes );

/* fd_accdb_wal_commit_root roots the committed block at rooted_slot
   (opt_bank_hash selects among competing blocks) and logs that.  Its
   changes and those of its ancestors are folded into the rooted state.
   Blocks, open or committed, that do not descend from it are
   discarded. */

int
fd_accdb_wal_commit_root( fd_accdb_wal_t * db,
                          ulong            rooted_slot,
                          void const *     opt_bank_hash );

/* fd_accdb_wal_compact replaces the log by an equivalent one made of a
   checkpoint of the rooted state and the committed blocks on top of it.
   This is what reclaims the space of superseded versions and of blocks
   on losing forks.  Atomic: a crash leaves the old log or the new one. */

int
fd_accdb_wal_compact( fd_accdb_wal_t * db );

void
fd_accdb_wal_get_stats( fd_accdb_wal_t const * db,
                        fd_accdb_wal_stats_t * out_stats );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_accdb_fd_accdb_wal_h */
