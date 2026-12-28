#ifndef HEADER_fd_src_flamenco_accdb_fd_wavestate_h
#define HEADER_fd_src_flamenco_accdb_fd_wavestate_h

/* fd_wavestate is a shared-memory per-block account state substrate for
   speculative and in-turn transaction execution.

   One flat table of 128-byte records (fd_wavestate_rec_t) maps active
   account pubkeys across a sliding window of live blocks (N..N+3) to
   dense 32-bit record IDs (rec_id), interned once at parse time.

   Core invariants:

     1. Immutable data lines: every cache line referenced by a record's
        rec->line (or a block's pre-block dirty baseline) carries a
        non-zero pin_cnt on fd_accdb_cache_line_t, forbidding both
        eviction and in-place overwrites.  Commits always allocate a
        fresh line and retire the previous line through fd_accdb's
        hazard-scanned orphan path.  Speculative runs therefore bind
        account data zero-copy directly to rec->line (protected by one
        batched cache_hazard fence) with CoW-on-first-store
        (FD_ACCDB_LAZY_UNOWN).

     2. Exact monotonic versions: rec->ver (62-bit counter in bits
        [63:2], with LOCK/REDO in bits [1:0]) increments on every fill,
        commit, and unlink and never resets or aliases across accounts.
        They name the versions that the active fork committed.  A
        version that WaveState only took over from fd_accdb keeps the
        name that fd_accdb has for it (fd_wavestate_origin_t), so an
        account has the same name whether a record holds it or not.
        fd_accdb_names and fd_accdb_read_named read WaveState directly
        with zero flush.

     3. Block-delta LtHash & deferred db writeback: on the first write
        to a record in block step S, the pre-block state (and a pin on
        its baseline cache line) is captured in ws->dirty[].  At block
        end, parallel tiles hash only records whose end-of-block state
        differs from their pre-block baseline and adopt each modified
        record's final cache line into fd_accdb once.

     4. Early folding: tiles with nothing else to do hash dirty records
        while the block still executes (fd_wavestate_fold_take).  Every
        hash goes into the tile's own partial sum, and the entry's
        baseline moves to the state that the sums now account for:

          delta = [hash(state)-hash(baseline)] + sum of the tiles

        holds after each step.  So the end of the block needs no notion
        of what was hashed early.  A record that has not changed since
        equals its baseline and is skipped, and one that was written
        again is corrected by the ordinary delta. */

#include "fd_accdb_base.h"
#include "fd_accdb_shmem.h"
#include "fd_accdb.h"
#include "../fd_flamenco_base.h"
#include "../runtime/fd_runtime_const.h"
#include "../../ballet/txn/fd_txn.h"
#include "../../ballet/lthash/fd_lthash.h"

#define FD_WAVESTATE_ALIGN (128UL)
#define FD_WAVESTATE_MAGIC (0xf17eda2ce7a7e502UL)

#define FD_WAVESTATE_REC_NULL   (UINT_MAX)
#define FD_WAVESTATE_REC_NOLINE (UINT_MAX)

/* fd_wavestate_rec_t.flags */
#define FD_WAVESTATE_REC_EXECUTABLE ((uchar)1)
#define FD_WAVESTATE_REC_DIRTY      ((uchar)2) /* fd_accdb index does not have this version yet */
#define FD_WAVESTATE_REC_PD_WRITE   ((uchar)4)  /* sticky within block step; see fd_acc_t.pd_write */
#define FD_WAVESTATE_REC_STAMPED    ((uchar)8)  /* the record's fd_wavestate_stamp_t way[] counts */
#define FD_WAVESTATE_REC_BASE_DIRTY ((uchar)16) /* fd_wavestate_stamp_t.base_dirty != 0 */

/* Accounts below this size commit to WaveState and flush once at block
   end (or on demand); larger writable accounts commit directly to
   fd_accdb to preserve partial dirty-chunk writes. */
#define FD_WAVESTATE_STORE_MAX (32768UL)

/* Per-tile virtual staging space for writable accounts acquired through
   WaveState (backed lazily on first store; +1 slot for verify mode). */
#define FD_WAVESTATE_STAGE_CNT    (MAX_TX_ACCOUNT_LOCKS)
#define FD_WAVESTATE_STAGE_STRIDE ((10UL<<20)+4096UL+17UL*64UL)
#define FD_WAVESTATE_STAGE_SZ     ((FD_WAVESTATE_STAGE_CNT+1UL)*FD_WAVESTATE_STAGE_STRIDE)

/* Maximum unique modified accounts tracked per block for block-delta
   LtHash: all that a block can write.  An account that got no record
   because the table is full is not in the list either.  In both cases
   dirty_overflow is set, and the block's delta comes from
   fd_wavestate_settle_delta. */
#define FD_WAVESTATE_DIRTY_MAX (FD_RUNTIME_MAX_ACC_WRITES_PER_SLOT)

/* Fine-grained 256-bit per-block dirty chunk tracking + pre-block
   (line, seq) version stamp for large accounts (>= 32 KiB) modified in
   the current block step. */
#define FD_WAVESTATE_FINE_MAX  (4096UL)
#define FD_WAVESTATE_FINE_NONE (USHORT_MAX)

/* fd_wavestate_rec_t.ver: upper 62 bits are monotonic version */
#define FD_WAVESTATE_VER_LOCK (1UL)
#define FD_WAVESTATE_VER_REDO (2UL) /* only with LOCK: concurrent db commit invalidated in-progress fill */
#define FD_WAVESTATE_VER_ONE  (4UL)

/* Account kind classification (computed once on fill/commit). */
#define FD_WAVESTATE_KIND_NONE        ((uchar)0)
#define FD_WAVESTATE_KIND_PLAIN       ((uchar)1)
#define FD_WAVESTATE_KIND_PROGRAM     ((uchar)2)
#define FD_WAVESTATE_KIND_PROGRAMDATA ((uchar)3)
#define FD_WAVESTATE_KIND_LOADER      ((uchar)4)
#define FD_WAVESTATE_KIND_NATIVE      ((uchar)5)
#define FD_WAVESTATE_KIND_SYSVAR      ((uchar)6)
#define FD_WAVESTATE_KIND_VOTE        ((uchar)7)
#define FD_WAVESTATE_KIND_STAKE       ((uchar)8)

/* Two cache lines per interned account:
   Line 0 holds every hot read/speculation/acquire field.
   Line 1 holds identity, hash chain link, and per-block delta metadata. */

struct __attribute__((aligned(128))) fd_wavestate_rec {
  /* Cache line 0 (bytes 0..63) */
  ulong  ver;
  ulong  lamports;
  uint   data_len;
  uint   line;        /* pinned fd_accdb cache line cidx, or FD_WAVESTATE_REC_NOLINE */
  uint   step;        /* 32-bit block step when last written */
  ushort era;         /* == ws->cur.era iff filled; 0 when unfilled */
  uchar  kind;        /* FD_WAVESTATE_KIND_* */
  uchar  flags;       /* FD_WAVESTATE_REC_* */
  uchar  owner[ 32 ];

  /* Cache line 1 (bytes 64..127) */
  uchar  key[ 32 ];
  ulong  dirty_chunks;      /* 64-bit union of data chunks modified during current block step */
  uint   next;              /* hash chain link or free-stack link */
  uint   pd;                /* ProgramData rec_id if kind==PROGRAM, else REC_NULL */
  uint   dirty_step;        /* == ws->cur.step iff captured in ws->dirty[] */
  uint   dirty_idx;         /* index in ws->dirty[] when dirty_step==ws->cur.step */
  ulong  last_dirty_chunks; /* 64-bit mask of data chunks modified by the latest commit */
};
typedef struct fd_wavestate_rec fd_wavestate_rec_t;

FD_STATIC_ASSERT( sizeof(fd_wavestate_rec_t)==128UL, wavestate_rec_layout );
FD_STATIC_ASSERT( offsetof(fd_wavestate_rec_t, key)==64UL, wavestate_rec_split );

/* What a guard of an account asks.  A schema is a list of guards that
   all have to hold.  Tiles name schemas by their index in a table that
   holds the guards themselves, so two schemas never share a name, which
   a hash of them could not promise.  The balance is not among the
   sources: a commit that only changes the balance dirties no chunk. */

#define FD_WAVESTATE_GUARD_OWNER ((uchar)0) /* off, sz: bytes of the owner */
#define FD_WAVESTATE_GUARD_EXEC  ((uchar)1) /* 0 or 1, as a ulong */
#define FD_WAVESTATE_GUARD_LEN   ((uchar)2) /* data_len, as a ulong */
#define FD_WAVESTATE_GUARD_DATA  ((uchar)3) /* off, sz: bytes of the data, which have to exist */

#define FD_WAVESTATE_GUARD_EQ    ((uchar)0)
#define FD_WAVESTATE_GUARD_NE    ((uchar)1)
#define FD_WAVESTATE_GUARD_LE    ((uchar)2) /* what is there <= val, sz<=8 */
#define FD_WAVESTATE_GUARD_GE    ((uchar)3) /* what is there >= val, sz<=8 */

struct fd_wavestate_guard {
  uchar  src;       /* FD_WAVESTATE_GUARD_{OWNER,EXEC,LEN,DATA} */
  uchar  test;      /* FD_WAVESTATE_GUARD_{EQ,NE,LE,GE} */
  ushort sz;        /* bytes compared, in [1,32]; 8 for EXEC and LEN */
  uint   off;
  uchar  val[ 32 ]; /* little-endian; zero from sz on */
};
typedef struct fd_wavestate_guard fd_wavestate_guard_t;

FD_STATIC_ASSERT( sizeof(fd_wavestate_guard_t)==40UL, wavestate_guard_layout );

#define FD_WAVESTATE_GUARD_MAX  (25UL)
#define FD_WAVESTATE_SCHEMA_MAX (4096UL) /* power of 2 */

struct __attribute__((aligned(64))) fd_wavestate_schema {
  uint                 state; /* 0 free, 1 being written, 2 there for good */
  uint                 cnt;
  fd_wavestate_guard_t guard[ FD_WAVESTATE_GUARD_MAX ];
};
typedef struct fd_wavestate_schema fd_wavestate_schema_t;

/* One cache line per record: base_ver/base_dirty track the lock-free
   account base for external memos (updated on fill/commit under rec->ver
   LOCK, valid whenever rec->era==cur.era); way[] holds guard stamps
   valid iff the record is REC_STAMPED (which schemas held on it, whether
   any commit happened since, which data chunks their guards read, and
   which were written since).  Written under rec->ver LOCK and read
   inside the rec->ver seqlock.  A stamp makes no new version, so a way's
   schema is taken away before its other words change.  See Rec in trjitt's
   Trjitt/Decompile/VersionGuardMemo.lean for why a hit means that the
   guards hold for the account as it is now. */

#define FD_WAVESTATE_STAMP_WAYS (2UL)

struct __attribute__((aligned(64))) fd_wavestate_stamp {
  ulong base_ver;   /* version at which base_dirty was reset (0 until filled/committed) */
  ulong base_dirty; /* union of data chunks modified since base_ver (same owner/len/exec/era) */
  struct {
    uint  schema;   /* 0 if none (1..FD_WAVESTATE_SCHEMA_MAX) */
    uint  same_ver; /* 1 iff stamped at current rec->ver; cleared to 0 on every commit */
    ulong guard_chunks;
    ulong dirty_since;
  } way[ FD_WAVESTATE_STAMP_WAYS ];
};
typedef struct fd_wavestate_stamp fd_wavestate_stamp_t;

FD_STATIC_ASSERT( sizeof(fd_wavestate_stamp_t)==64UL, wavestate_stamp_layout );

/* Where fd_accdb has the version of a record.  Written under rec->ver
   LOCK, read inside the rec->ver seqlock.  ws_flush writes acc without a
   new version, but the name of a dirty record does not depend on it. */

struct fd_wavestate_origin {
  uint acc;     /* accmeta index, UINT_MAX if the account is not in the index.
                   Not up to date while the record is dirty. */
  uint own_cnt; /* low half of the version's fd_accdb name if the record was
                   filled with a version of the active fork itself, 0 from
                   the next commit on */
};
typedef struct fd_wavestate_origin fd_wavestate_origin_t;

/* Interned record IDs for a transaction in scheduler slot txn_idx. */

struct fd_wavestate_txn {
  uint cnt;
  uint rec[ MAX_TX_ACCOUNT_LOCKS ];
};
typedef struct fd_wavestate_txn fd_wavestate_txn_t;

/* Pre-block baseline snapshot captured on the first write to a record
   within the current block step, used for block-delta LtHash. */

struct __attribute__((aligned(64))) fd_wavestate_dirty {
  uint  rec;
  uint  base_data_len;
  uint  base_line;       /* pinned pre-block cache line (owns 1 pin_cnt), or NOLINE */
  uchar base_executable;
  uchar settled;         /* 1 once base_line pin has been released */
  uchar folded;          /* 1 once the baseline is not the parent fork's version any more, see fd_wavestate_fold_take */
  uchar fold_cnt;        /* how often the current state was hashed early */
  ulong base_lamports;
  uchar base_owner[ 32 ];

  /* When a tile first saw the record at its present version.  Only a
     hint, written without the record's lock. */
  uint  seen_ver;
  uint  seen_tick;
};
typedef struct fd_wavestate_dirty fd_wavestate_dirty_t;

FD_STATIC_ASSERT( sizeof(fd_wavestate_dirty_t)==64UL, wavestate_dirty_layout );

struct __attribute__((aligned(64))) fd_wavestate_fine {
  uint  pre_line;    /* parent fork's accdb cache line cidx, or UINT_MAX */
  uint  dirty_shift; /* 0 if opaque/all-dirty, else chunk shift (<= 256 chunks) */
  ulong pre_seq;     /* parent fork's accdb line seq (with reset_cnt) */
  ulong dirty[ 4 ];  /* 256-bit union of data chunks modified during current block step */
  ulong _pad;
};
typedef struct fd_wavestate_fine fd_wavestate_fine_t;

FD_STATIC_ASSERT( sizeof(fd_wavestate_fine_t)==64UL, wavestate_fine_layout );

/* Active fork, 32-bit block step, and 16-bit era packed in one atomic word. */

union fd_wavestate_cur {
  struct {
    uint   step; /* monotonic block step within era (never wraps in normal runs) */
    ushort era;  /* non-zero */
    ushort fork; /* active accdb fork_id, or USHORT_MAX if none */
  };
  ulong u;
};
typedef union fd_wavestate_cur fd_wavestate_cur_t;

FD_STATIC_ASSERT( sizeof(fd_wavestate_cur_t)==sizeof(ulong), wavestate_cur_layout );

#define FD_WAVESTATE_USE_GONE (UINT_MAX)
#define FD_WAVESTATE_JOIN_MAX (256UL)

struct __attribute__((aligned(128))) fd_wavestate {
  ulong magic;
  ulong rec_max;    /* power of 2 */
  ulong txn_max;
  ulong block_max;
  ulong chain_cnt;  /* power of 2 */
  ulong seed;
  ulong rec_off;
  ulong chain_off;
  ulong use_off;
  ulong queued_off;
  ulong ring_off;
  ulong txn_off;
  ulong block_off;
  ulong dirty_off;
  ulong stamp_off;
  ulong schema_off;
  ulong fold_off;
  ulong origin_off;
  ulong fine_off;
  ulong fine_idx_off;

  /* Replay-tile controlled active fork/era/step and block horizon */
  ulong cur __attribute__((aligned(128))); /* fd_wavestate_cur_t */
  uint  horizon;

  uint  now __attribute__((aligned(128)));

  ulong ring_prod __attribute__((aligned(128)));
  ulong ring_cons __attribute__((aligned(128)));

  /* Record pool allocation and free stack (ABA-tagged) */
  ulong rec_init __attribute__((aligned(128)));
  ulong free     __attribute__((aligned(128)));
  ulong free_cnt;
  uint  sweeping __attribute__((aligned(128)));
  ulong sweep_at;
  uint  sweep_armed __attribute__((aligned(128))); /* set once when rec_init reaches rec_max/2 */

  /* Per-block dirty baseline list for block-delta LtHash */
  ulong dirty_cnt      __attribute__((aligned(128)));
  uint  dirty_overflow;
  ulong fine_cnt       __attribute__((aligned(64)));

  /* Pinned cache lines per fd_accdb size class (unique pinned lines, not refcount) */
  struct __attribute__((aligned(64))) { ulong val; } pin[ FD_ACCDB_CACHE_CLASS_CNT ];

  /* Per-join active cur word and deferred dirty/stored counts */
  struct __attribute__((aligned(64))) {
    ulong val;
    ulong dirtied;
    ulong stored;
    ulong folding; /* non-zero from a fd_wavestate_fold_take that found something to its put */
  } going[ FD_WAVESTATE_JOIN_MAX ];

  /* Early folding: the fd_wavestate_cur_t it is open for, 0 if closed,
     and where the next look at ws->dirty[] starts */
  ulong fold_cur __attribute__((aligned(64)));
  ulong fold_at  __attribute__((aligned(64)));

  /* First entry of ws->dirty[] that no tile has claimed at the block
     end, see fd_wavestate_dirty_claim */
  ulong claim_at __attribute__((aligned(64)));

  /* Non-zero: commits flush immediately to fd_accdb (e.g. in-band blocks
     or post-settle end-of-block rewards/sysvars). */
  int write_through __attribute__((aligned(64)));
};
typedef struct fd_wavestate fd_wavestate_t;

/* What one join has hashed early for the block step cur (a
   fd_wavestate_cur_t).  Written by its join alone while that has
   going[].folding set. */

struct __attribute__((aligned(128))) fd_wavestate_fold_sum {
  fd_lthash_value_t sum;
  ulong             cur;
};
typedef struct fd_wavestate_fold_sum fd_wavestate_fold_sum_t;

/* One account state to hash.  data stays valid until fold_put. */

struct fd_wavestate_fold {
  uchar const * key;
  uchar const * data;
  ulong         data_len;
  ulong         lamports;
  int           executable;
  uint          line;        /* carries one pin of the caller's, or NOLINE */
  uchar         owner[ 32 ];
};
typedef struct fd_wavestate_fold fd_wavestate_fold_t;

#define FD_WAVESTATE_FOLD_MAX (16UL) /* the width of a batch of small hashes */

struct fd_wavestate_metrics {
  ulong made;
  ulong full;
  ulong dropped;
  ulong filled;
  ulong filled_nodata;
  ulong fill_read;
  ulong fill_redone;
  ulong fill_given_up;
  ulong commit_kept;
  ulong commit_redo;
  ulong era;
  ulong acquired;
  ulong acquired_parent;
  ulong acquired_db;
  ulong turn_fill;
  ulong staged_zero_copy;
  ulong commit;
  ulong commit_db;
  ulong store;
  ulong store_copied;
  ulong store_late;
  ulong delta_skipped;
  ulong delta_hashed;
  ulong guard_hit;       /* schemas answered without reading the account */
  ulong guard_eval;      /* schemas evaluated */
  ulong guard_stamped;   /* and stamped */
  ulong fold_sub;
  ulong fold_add;
  ulong fold_undone; /* of fold_sub, those that take back a fold_add */
};
typedef struct fd_wavestate_metrics fd_wavestate_metrics_t;

FD_PROTOTYPES_BEGIN

FD_FN_CONST ulong
fd_wavestate_align( void );

FD_FN_CONST ulong
fd_wavestate_footprint( ulong rec_max,
                        ulong txn_max,
                        ulong block_max );

void *
fd_wavestate_new( void * shmem,
                  ulong  rec_max,
                  ulong  txn_max,
                  ulong  block_max,
                  ulong  seed );

fd_wavestate_t *
fd_wavestate_join( void * shws );

static inline fd_wavestate_rec_t *
fd_wavestate_rec( fd_wavestate_t * ws,
                  uint             r ) {
  return (fd_wavestate_rec_t *)( (ulong)ws + ws->rec_off ) + r;
}

static inline fd_wavestate_txn_t *
fd_wavestate_txn( fd_wavestate_t * ws,
                  ulong            txn_idx ) {
  return (fd_wavestate_txn_t *)( (ulong)ws + ws->txn_off ) + txn_idx;
}

static inline fd_wavestate_dirty_t *
fd_wavestate_dirty( fd_wavestate_t * ws ) {
  return (fd_wavestate_dirty_t *)( (ulong)ws + ws->dirty_off );
}

static inline fd_wavestate_fine_t *
fd_wavestate_fine( fd_wavestate_t * ws ) {
  return (fd_wavestate_fine_t *)( (ulong)ws + ws->fine_off );
}

static inline ushort *
fd_wavestate_fine_idx( fd_wavestate_t * ws ) {
  return (ushort *)( (ulong)ws + ws->fine_idx_off );
}

static inline fd_wavestate_stamp_t *
fd_wavestate_stamp( fd_wavestate_t * ws,
                    uint             r ) {
  return (fd_wavestate_stamp_t *)( (ulong)ws + ws->stamp_off ) + r;
}

static inline fd_wavestate_origin_t *
fd_wavestate_origin( fd_wavestate_t * ws,
                     uint             r ) {
  return (fd_wavestate_origin_t *)( (ulong)ws + ws->origin_off ) + r;
}

static inline fd_wavestate_fold_sum_t *
fd_wavestate_fold_sum( fd_wavestate_t * ws ) {
  return (fd_wavestate_fold_sum_t *)( (ulong)ws + ws->fold_off );
}

static inline uint *
fd_wavestate_use( fd_wavestate_t * ws ) {
  return (uint *)( (ulong)ws + ws->use_off );
}

static inline fd_wavestate_cur_t
fd_wavestate_cur( fd_wavestate_t const * ws ) {
  return (fd_wavestate_cur_t){ .u = FD_VOLATILE_CONST( ws->cur ) };
}

/* Disjoint name encoding for WaveState records:
   Every fd_accdb index name has either (low32 == 0) [inherited] or
   (bit 31 == 1) [own]; FD_ACCDB_NAME_NONE has all bits 1 (bit 31 == 1).
   WaveState names set bit 31 == 0 and low 31 bits in [1, 2^31-1], so
   they can never collide with any fd_accdb name or FD_ACCDB_NAME_NONE.
   Where the low 31 bits of the version are 0, they are 1 in the name and
   bit 63 is set, which no record index reaches (r<2^30): the next
   version has another name. */
static inline ulong
fd_wavestate_name_of( uint  r,
                      ulong ver ) {
  ulong v = (ver>>2) & 0x7FFFFFFFUL;
  return ( (ulong)r<<32 ) | ( v ? v : ( (1UL<<63) | 1UL ) );
}

/* fd_wavestate_name_rec returns the record of a WaveState name. */
static inline uint
fd_wavestate_name_rec( ulong name ) {
  return (uint)( (name>>32) & 0x3FFFFFFFUL );
}

static inline int
fd_wavestate_is_name( ulong name ) {
  return ( (name & 0x80000000UL)==0UL ) && ( (name & 0x7FFFFFFFUL)!=0UL );
}

/* fd_wavestate_name_follows returns 1 if fd_accdb_read_meta_tier can tell
   which chunks were written since the version with this name, once the
   active fork has written the account: it is a version of WaveState's, or
   one of an older fork, since which the record counts all of the block. */
static inline int
fd_wavestate_name_follows( ulong name ) {
  return fd_wavestate_is_name( name ) || !(uint)name;
}

/* Lock-free hash index operations (fd_wavestate.c). */

uint
fd_wavestate_find( fd_wavestate_t * ws,
                   uchar const *    key );

/* fd_wavestate_find does not keep the record that it returns: ws_sweep
   may take it at once, unless a transaction that names the account was
   interned (fd_wavestate_intern_txn) and its block is not done.  The
   record may then be another account's.  Whoever only reads it between
   two looks at rec->ver has to compare rec->key there as well.  Whoever
   uses the index for more, above all to commit to it, calls
   fd_wavestate_keep first.  It returns 1 if r is the
   record of key, which it then stays until the active block and what its
   footer writes are done, or 0 if r was taken: look again. */

int
fd_wavestate_keep( fd_wavestate_t * ws,
                   uint             r,
                   uchar const *    key );

uint
fd_wavestate_make( fd_wavestate_t *         ws,
                   uchar const *            key,
                   fd_wavestate_metrics_t * metrics );

void
fd_wavestate_block_open( fd_wavestate_t * ws,
                         ulong            block_idx );

void
fd_wavestate_block_close( fd_wavestate_t * ws,
                          ulong            block_idx );

void
fd_wavestate_intern_txn( fd_wavestate_t *         ws,
                         ulong                    txn_idx,
                         fd_acct_addr_t const *   imms,
                         ulong                    imm_cnt,
                         fd_acct_addr_t const *   alts,
                         ulong                    alt_cnt,
                         fd_wavestate_metrics_t * metrics );

/* Like fd_wavestate_intern_txn, and also writes into out_cold (when
   non-NULL, capacity MAX_TX_ACCOUNT_LOCKS) every pubkey that is not
   currently resident in WaveState for the active era (newly queued or
   unbacked by a pinned cache line), returning how many were written. */

ulong
fd_wavestate_intern_txn_cold( fd_wavestate_t *         ws,
                              ulong                    txn_idx,
                              fd_acct_addr_t const *   imms,
                              ulong                    imm_cnt,
                              fd_acct_addr_t const *   alts,
                              ulong                    alt_cnt,
                              fd_wavestate_metrics_t * metrics,
                              fd_pubkey_t *            out_cold );

uint
fd_wavestate_asked( fd_wavestate_t * ws );

void
fd_wavestate_unlink( fd_wavestate_t * ws,
                     uint             r,
                     ulong            ver );

/* fd_wavestate_schema_intern returns the name of the schema with these
   guards, the same for every tile and for the life of ws.  Returns 0,
   which no stamp ever answers to, if the table is full or a guard is
   malformed.  Costs a hash of the guards: call it once per schema. */

ulong
fd_wavestate_schema_intern( fd_wavestate_t *             ws,
                            fd_wavestate_guard_t const * guard,
                            ulong                        cnt );

/* fd_wavestate_schema_query returns the guards of a name from
   fd_wavestate_schema_intern, or NULL. */

fd_wavestate_schema_t const *
fd_wavestate_schema_query( fd_wavestate_t const * ws,
                           ulong                  schema );

/* fd_wavestate_schema_eval evaluates every guard on the given account.
   Returns 1 if all hold. */

int
fd_wavestate_schema_eval( fd_wavestate_schema_t const * s,
                          uchar const *                 owner,
                          int                           executable,
                          uchar const *                 data,
                          ulong                         data_len );

/* fd_wavestate_schema_chunks returns the data chunks (as in
   rec->dirty_chunks) that the guards read in an account of data_len
   bytes. */

ulong
fd_wavestate_schema_chunks( fd_wavestate_schema_t const * s,
                            ulong                         data_len );

/* Operations requiring an fd_accdb_t join (implemented in fd_accdb.c). */

void
fd_wavestate_attach( fd_accdb_t *     accdb,
                     fd_wavestate_t * ws );

fd_wavestate_t *
fd_wavestate_attached( fd_accdb_t * accdb );

fd_wavestate_metrics_t *
fd_wavestate_metrics( fd_accdb_t * accdb );

/* fd_wavestate_follow makes fork_id the active fork.  If it is a child of
   the active fork, the records stay: nobody may have written to fork_id
   before.  Else all are filled anew. */

void
fd_wavestate_follow( fd_accdb_t *       accdb,
                     fd_accdb_fork_id_t fork_id,
                     fd_accdb_fork_id_t parent_id );

int
fd_wavestate_fill( fd_accdb_t * accdb,
                   uint         r );

int
fd_wavestate_work( fd_accdb_t * accdb );

int
fd_wavestate_read( fd_accdb_t *         accdb,
                   uint                 r,
                   fd_wavestate_rec_t * out,
                   uchar const **       out_data );

int
fd_wavestate_check( fd_accdb_t *     accdb,
                    uint             r,
                    fd_acc_t const * acc );

/* fd_wavestate_guards_hold tells whether the guards of schema hold for
   acc, which was read through WaveState under the version name `name`
   (fd_wavestate_stage_batch's out_names).  If they held before and
   neither the account's owner, flags or length nor a chunk that they
   read was written since, the answer comes from the record's stamp and
   acc->data is not touched.  Otherwise they are evaluated on acc, and
   stamped if they hold.  Any acc is fine: one that is not in WaveState,
   or has moved on from `name`, is just evaluated.  acc must not have
   been written to.  *opt_hit is 1 if the stamp answered. */

int
fd_wavestate_guards_hold( fd_accdb_t *     accdb,
                          fd_acc_t const * acc,
                          ulong            name,
                          ulong            schema,
                          int *            opt_hit );

/* fd_wavestate_acc_base gives the owner of a memo of its own what it has
   to know of acc, which was read through WaveState and is still held:
   *out_base names an earlier version of the account, and *out_dirty has
   the data chunks written since.  Owner, flags and length are those of
   that version; the balance may be another.  Pure lock-free seqlock
   read (zero atomics, zero VER_LOCK CAS, zero writes).  Returns 0 if
   acc is not the record's current version, or a writer holds LOCK. */

int
fd_wavestate_acc_base( fd_accdb_t *     accdb,
                       fd_acc_t const * acc,
                       ulong *          out_base,
                       ulong *          out_dirty );

/* fd_wavestate_read_words reads word_cnt 8-byte little-endian words at
   byte offsets offs[0..word_cnt-1] directly from the pinned cache line
   of the WaveState record named by expected_name (returned by
   fd_accdb_read_meta_tier), using a pure lock-free seqlock without
   copying the account.  Returns 1 iff the record is still at
   expected_name with matching data_len and a pinned cache line. */

int
fd_wavestate_read_words( fd_accdb_t *       accdb,
                         fd_accdb_fork_id_t fork_id,
                         ulong              expected_name,
                         ulong              data_len,
                         uint const *       offs,
                         ulong *            out_vals,
                         ulong              word_cnt );

/* Try a fixed-size write on the active fork with caller-supplied
   staging.  On success prior_data still points to the pinned image,
   data points to buf (untouched), and the caller must initialize
   all len bytes before committing and call fd_accdb_unwrite_one.
   *name is the name (fd_wavestate_name_of) of the prior image.  Before
   the call it is a name that the account had before, whose record is
   looked at first, or 0.
   On failure no bracket is open.  Same exclusion as write_one. */

int
fd_wavestate_try_write( fd_accdb_t *       accdb,
                        fd_accdb_fork_id_t fork_id,
                        uchar const *      key,
                        uchar *            buf,
                        ulong              len,
                        fd_acc_t *         out ,
                        ulong *            name );

/* fd_wavestate_put_name returns the name that the version has which the
   last release of this join put into WaveState (the last one of them if
   it was several), or 0 if it put none there.  A record's version only
   grows, whatever happens to it, so an image that was stored under a
   name is the account's image as long as the account has that name. */

ulong
fd_wavestate_put_name( fd_accdb_t const * accdb );

/* fd_wavestate_past_t remembers the lines of the last versions of an
   account whose one writer stores it again and again and changes little
   (at most FD_WAVESTATE_PAST_SZ bytes of data).  A version's line is
   freed soon after a newer version is rooted, and its bytes stay until
   somebody takes it.  Then the writer can take it, bring it up to date,
   and commit it as the next version, instead of a line that it has to
   fill.  All zero is empty.

   fd_wavestate_past_open looks for such a line for acc, which
   fd_wavestate_try_write opened.  image is acc's prior data, or already
   has some of the changes that acc->_dirty tells.  If there is none, or
   past is not about the present version, acc stays as it is.

   fd_wavestate_past_fill completes the line with the changes that
   acc->_dirty tells, all by then, and makes it acc->data.  Does nothing
   if there is no line.

   fd_wavestate_past_note is to be called after acc was committed and
   released. */

#define FD_WAVESTATE_PAST_SZ  (4096UL)
#define FD_WAVESTATE_PAST_MAX (6UL)

struct fd_wavestate_past {
  ulong cnt;
  ulong seq  [ FD_WAVESTATE_PAST_MAX ]; /* newest first */
  ulong dirty[ FD_WAVESTATE_PAST_MAX ]; /* the 64 byte pieces in which version i may differ from version i-1 */
  uint  cidx [ FD_WAVESTATE_PAST_MAX ];
};
typedef struct fd_wavestate_past fd_wavestate_past_t;

void
fd_wavestate_past_open( fd_accdb_t *          accdb,
                        fd_wavestate_past_t * past,
                        fd_acc_t *            acc,
                        uchar const *         image );

void
fd_wavestate_past_fill( fd_accdb_t * accdb,
                        fd_acc_t *   acc );

void
fd_wavestate_past_note( fd_accdb_t *          accdb,
                        fd_wavestate_past_t * past,
                        fd_acc_t const *      acc );

void
fd_wavestate_set_stage( fd_accdb_t * accdb,
                        void *       stage,
                        int          verify );

void
fd_wavestate_expect( fd_accdb_t *               accdb,
                     fd_wavestate_txn_t const * txn );

/* fd_wavestate_stage_batch binds up to cnt<=64 accounts from WaveState
   zero-copy into out_accs[] (pointing data/prior_data directly at each
   record's immutable pinned cache line, with _lazy=FD_ACCDB_LAZY_UNOWN
   and _own=own_base + i*own_stride), protected by one batched
   cache_hazard fence on accdb.  Sets bit i of *out_staged_mask for each
   account bound; sets out_names[i] and out_own[i] for bound accounts.
   Caller must release hazard holds either via fd_accdb_release_ab (when
   execution completes) or fd_wavestate_unstage (on early abort). */

ulong
fd_wavestate_stage_batch( fd_accdb_t *               accdb,
                          fd_accdb_fork_id_t         fork_id,
                          ulong                      cnt,
                          fd_pubkey_t const *        keys,
                          fd_wavestate_txn_t const * hint,
                          ulong *                    out_names,
                          uchar *                    out_own,
                          fd_acc_t *                 out_accs,
                          uchar *                    own_base,
                          ulong                      own_stride );

void
fd_wavestate_unstage( fd_accdb_t * accdb );

void
fd_wavestate_store( fd_accdb_t *           accdb,
                    fd_accdb_fork_id_t     fork_id,
                    fd_acct_addr_t const * keys,
                    ulong                  cnt );

/* fd_wavestate_settle flushes all remaining dirty records of fork_id to
   fd_accdb, releases all pre-block baseline pins in ws->dirty[], and
   sets write_through=1 for end-of-block writers. */

void
fd_wavestate_settle( fd_accdb_t *       accdb,
                     fd_accdb_fork_id_t fork_id );

/* fd_wavestate_settle_released is fd_wavestate_settle for a caller that
   knows that fd_wavestate_dirty_store or fd_wavestate_dirty_entry_release
   has been called for every entry of ws->dirty[], so that it need not
   fetch the list from the tiles that did. */

void
fd_wavestate_settle_released( fd_accdb_t *       accdb,
                              fd_accdb_fork_id_t fork_id );

/* fd_wavestate_settle_delta settles the active fork fork_id and sets
   delta to the LtHash of all accounts written on it less that of the
   same accounts on its parent.  It goes by fd_accdb's list of the
   fork's versions and not by ws->dirty[], so it is for a block with
   dirty_overflow.  The delta is the whole one: what tiles have hashed
   early (see fd_wavestate_fold_close) must not be added to it.  No
   transaction of the fork may be in flight. */

void
fd_wavestate_settle_delta( fd_accdb_t *        accdb,
                           fd_accdb_fork_id_t  fork_id,
                           fd_accdb_fork_id_t  parent_id,
                           fd_lthash_value_t * delta );

/* Block-delta inspection / settlement helpers for parallel block-end
   LtHash: returns the count of dirty baseline entries (or ULONG_MAX if
   dirty_overflow occurred and caller must use
   fd_wavestate_settle_delta). */

ulong
fd_wavestate_dirty_cnt( fd_wavestate_t const * ws );

/* fd_wavestate_dirty_entry_is_unchanged returns 1 if record d->rec's
   current state equals its pre-block baseline d (same lamports,
   executable, owner, data_len, and data bytes).  Caller must ensure no
   concurrent writes to fork_id are in flight. */

int
fd_wavestate_dirty_entry_is_unchanged( fd_accdb_t *                 accdb,
                                       fd_wavestate_dirty_t const * d );

/* fd_wavestate_dirty_entry_release releases d->base_line's pin (if any)
   and marks d->settled = 1.  Safe to call once per entry from parallel
   block-end workers. */

void
fd_wavestate_dirty_entry_release( fd_accdb_t *           accdb,
                                  fd_wavestate_dirty_t * d );

/* fd_wavestate_dirty_entry_flush flushes record d->rec to fd_accdb on
   fork_id if it is still REC_DIRTY (adopting its WaveState cache line
   zero-copy when possible).  Safe to call in parallel across disjoint
   dirty entries at block end. */

void
fd_wavestate_dirty_entry_flush( fd_accdb_t *                 accdb,
                                fd_accdb_fork_id_t           fork_id,
                                fd_wavestate_dirty_t const * d );

/* fd_wavestate_dirty_prefetch fetches what the functions above need for
   the entries [lo,hi), at most FD_WAVESTATE_BATCH_MAX.
   fd_wavestate_dirty_store is fd_wavestate_dirty_entry_flush and
   fd_wavestate_dirty_entry_release for the cnt entries idx, and enters
   the fork once for all of them. */

#define FD_WAVESTATE_BATCH_MAX (64UL)

/* fd_wavestate_dirty_claim hands out the entries [0,cnt) to any number
   of tiles, FD_WAVESTATE_CLAIM_CNT at a time, each to one of them.  Sets
   [*lo,*hi) and returns 1, or returns 0 when all are taken.  The work is
   uneven: accounts that were written all along are next to each other in
   the list, and are what early hashing leaves to the end.  The replay
   tile calls fd_wavestate_dirty_claim_open before it asks the tiles. */

#define FD_WAVESTATE_CLAIM_CNT (16UL)

static inline void
fd_wavestate_dirty_claim_open( fd_wavestate_t * ws ) {
  FD_VOLATILE( ws->claim_at ) = 0UL;
}

static inline int
fd_wavestate_dirty_claim( fd_wavestate_t * ws,
                          ulong            cnt,
                          ulong *          lo,
                          ulong *          hi ) {
  ulong at = FD_ATOMIC_FETCH_AND_ADD( &ws->claim_at, FD_WAVESTATE_CLAIM_CNT );
  if( FD_UNLIKELY( at>=cnt ) ) return 0;
  *lo = at;
  *hi = fd_ulong_min( at+FD_WAVESTATE_CLAIM_CNT, cnt );
  return 1;
}

void
fd_wavestate_dirty_prefetch( fd_accdb_t * accdb,
                             ulong        lo,
                             ulong        hi );

void
fd_wavestate_dirty_store( fd_accdb_t *       accdb,
                          fd_accdb_fork_id_t fork_id,
                          ulong const *      idx,
                          ulong              cnt );

/* Hashing dirty records before the end of the block.

   fd_wavestate_fold_open allows it for the active fork.  Only the tile
   that calls fd_wavestate_follow may open and close.  To be opened only
   for a block whose delta comes from ws->dirty[].

   fd_wavestate_fold_take hands out up to FD_WAVESTATE_FOLD_MAX account
   states and returns their number.  All of a call have one sign, in
   *out_sign:

     -1: baselines of records that have changed since.  These have to be
         taken out of the block's hash whatever comes next.  The entry's
         baseline is "no account" from here on.
     +1: states of records that nobody has written for quiet ticks,
         twice as long after every time that this turned out too early.
         The state is the entry's baseline from here on, and the
         record has been stored in fd_accdb, so that nothing is left to
         do for it at the block end unless it is written again.

   A state is handed out to one caller.  If the return value is not zero
   the caller has to pass the sum of the hashes to fd_wavestate_fold_put
   before it calls anything else here, and soon: closing waits for it.
   Records whose bytes are not in a pinned line (above
   FD_WAVESTATE_STORE_MAX) are left to the end of the block.

   fd_wavestate_fold_close ends it, waits for the callers of take that
   have not put yet, and if delta is not NULL sets it to the sum of what
   all joins have hashed for the active fork.  Returns 1 if any of them
   has.  After this ws->dirty[] is at rest.  follow and settle
   close as well, and drop the sums. */

void
fd_wavestate_fold_open( fd_accdb_t *       accdb,
                        fd_accdb_fork_id_t fork_id );

ulong
fd_wavestate_fold_take( fd_accdb_t *        accdb,
                        long                now,
                        long                quiet,
                        fd_wavestate_fold_t out[ static FD_WAVESTATE_FOLD_MAX ],
                        int *               out_sign );

void
fd_wavestate_fold_put( fd_accdb_t *                accdb,
                       fd_wavestate_fold_t const * fold,
                       ulong                       cnt,
                       int                         sign,
                       fd_lthash_value_t const *   sum );

int
fd_wavestate_fold_close( fd_accdb_t *        accdb,
                         fd_lthash_value_t * delta );

/* fd_wavestate_line_data returns the data bytes of pinned line cidx
   (NULL when cidx==FD_WAVESTATE_REC_NOLINE). */

/* Canonical power-of-two chunk shift mapping [0, data_len) across 64
   chunks (minimum 4 B per chunk for data_len <= 256 B; 8 B for <= 512 B;
   16 B for <= 1024 B; 32 B for <= 2048 B; 64 B for <= 4096 B; ...). */

static inline uint
fd_wavestate_chunk_shift( ulong data_len ) {
  uint shift = 2U;
  while( data_len > ( 64UL << shift ) && shift < 24U ) shift++;
  return shift;
}

static inline ulong
fd_wavestate_chunk_range_mask( ulong off,
                               ulong sz,
                               uint  shift ) {
  if( FD_UNLIKELY( !sz ) ) return 0UL;
  ulong c0 = off >> ( shift & 63U );
  if( FD_UNLIKELY( c0 >= 63UL ) ) return ( 1UL << 63 );
  ulong end = off + sz - 1UL;
  ulong c1  = end >> ( shift & 63U );
  if( c1 > 63UL ) c1 = 63UL;
  ulong cnt = c1 - c0 + 1UL;
  return ( cnt >= 64UL ? ULONG_MAX : ( ( 1UL << cnt ) - 1UL ) ) << c0;
}

/* fd_wavestate_diff_chunks returns the mask of the chunks (of
   fd_wavestate_chunk_shift( len ) bytes, the last one with all that is
   left) in which the len bytes at a and at b differ. */

FD_FN_PURE ulong
fd_wavestate_diff_chunks( uchar const * a,
                          uchar const * b,
                          ulong         len );

uchar const *
fd_wavestate_line_data( fd_accdb_t * accdb,
                        uint         cidx );

/* Call with the transaction's account locks held. Returns 1 for a
   snapshot owning one extra pin if it has data. A different join may
   release that pin, even after settlement or sweep. Returns -1 for a
   version without a line (caller copies the data) and 0 for no record. */
int
fd_wavestate_export_pin( fd_accdb_t * accdb, fd_accdb_fork_id_t fork_id,
                         uchar const * key, uint * id, fd_wavestate_rec_t * snap );
void
fd_wavestate_export_unpin( fd_accdb_t * accdb, uint line );

/* Optional observer for block preparation and footer writes. */
typedef void (*fd_accdb_write_observer_t)( fd_acc_t const * acc );
void fd_accdb_observe_writes( fd_accdb_write_observer_t fn );

/* fd_wavestate_line_version returns 1 and sets *out_seq to the even
   sequence number (with cache_reset_cnt in high bits) of pinned cache
   line cidx, matching fd_accdb_acc_version's encoding, or 0 if cidx is
   NOLINE or unstable. */

int
fd_wavestate_line_version( fd_accdb_t * accdb,
                           uint         cidx,
                           ulong *      out_seq );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_accdb_fd_wavestate_h */
