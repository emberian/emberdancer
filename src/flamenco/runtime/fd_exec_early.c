/* SPDX-License-Identifier: AGPL-3.0-or-later */
#define _GNU_SOURCE
#include "fd_zk_execwit.h"
#include "fd_exec_early.h"
#include "../accdb/fd_wavestate.h"
#include "fd_exec_conveyor.h"
#include "fd_executor.h"
#include "fd_exec_payer.h"
#include "fd_system_ids.h"
#include "../progcache/fd_progcache_user.h"
#include "program/fd_bpf_loader_program.h"
#include "program/fd_compute_budget_program.h"
#include "program/fd_system_program.h"
#include "sysvar/fd_sysvar_cache.h"
#include "sysvar/fd_sysvar_clock.h"
#include "sysvar/fd_sysvar_epoch_schedule.h"
#include "sysvar/fd_sysvar_recent_hashes.h"
#include "sysvar/fd_sysvar_slot_hashes.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../tango/tempo/fd_tempo.h"

#include <sys/mman.h>

#define EARLY_MAGIC (0xF17EDA2CE7EA7110UL)

/* Transactions of one block, packed */
#define TXN_MEM_SZ  (8UL<<20)

/* Results of one tile: how many, and memory for all of them.  One result
   takes at most a quarter of it. */
#define RES_MAX     (1024UL)
#define RES_MEM_SZ  (32UL<<20)

/* Results mostly are taken or given up soon.  While few are kept they
   stay in the first part of the memory, which is in the cache then. */
#define RES_WARM_SZ (512UL<<10)

/* Accounts that a run copies, all together */
#define COPY_SZ     (16UL<<20)

/* How long a tile waits for its next transaction before it runs ahead */
#define QUIET_NS    (8000UL)

/* Address space for one account that a run writes.  Programs may grow an
   account up to 10 MiB. */
#define OWN_SZ      (12UL<<20)

#define ACCT_MAX    (FD_EXEC_SPEC_BIND_MAX)
FD_STATIC_ASSERT( MAX_TX_ACCOUNT_LOCKS<=ACCT_MAX, bind );

/* All non-empty writable accounts are copied on first write rather than
   eagerly on staging, matching fd_accdb_acquire_ab. */
#define LAZY_SZ_MIN (1UL)

/* As in fd_accdb.c: from this size on, writers say which chunks they
   write */
#define TRACK_SZ_MIN    (32768UL)
#define TRACK_SHIFT_MIN (12U)
FD_STATIC_ASSERT( TRACK_SHIFT_MIN>=FD_EXEC_PAYER_VM_SHIFT_MIN, track );
#ifndef TRACK_CHECK
#define TRACK_CHECK FD_TMPL_USE_HANDHOLDING
#endif

/* Overlay chaining & cross-block sysvar bounds.  NAME_OVERLAY matches
   EarlyKernel.overlay_ in Trjitt/Decompile/EarlyKernel.lean. */
#define NAME_OVERLAY          (0xFFFFFFFFFFFFFFFEUL)
#define OVERLAY_ACCT_MAX_SZ   (24576UL) /* covers Clock(40B), RBH(6KB), SlotHashes(20.5KB), token(165B), pools */
#define SPEC_COPY_ACCT_MAX_SZ (24576UL) /* match overlay cap so medium pools can stage on speculative runs */
#define OVERLAY_SMALL_ALL_MAX (4096UL)  /* keep full post-state bytes for small modified accounts so overlays chain */
#define OVERLAY_IN_MAX        (32UL)    /* max overlay-fed inputs per transaction */
#define OV_IN_PAYER           (2U)      /* in early_ov_in.is_sysvar: see payer_after */
#define PAYER_STEP_MAX        (256UL)   /* transactions that payer_fees looks at */
#define LOOK_OV_SZ            (512UL<<10)

/* Per-block uncommitted overlay directory (direct-mapped hash with 4
   recent uncommitted versions per bucket, seqlock-protected). */
#define OV_DIR_CNT            (1024UL)
#define OV_SLOTS_PER          (4UL)

/* Persistent cross-block account write-probability table (writes*4 >
   runs*3 with exponential halving at 256 observations). */
#define WPROB_CNT             (4096UL)
#define PSHOW_CNT             (4096UL)

/* An early run is not free: it takes cache and memory bandwidth from the
   tiles that execute transactions at their turn.  Where nearly all of a
   block's transactions change what the next ones read, most results are
   stale and most runs still under way when their turn comes.  So once
   the turns of at least BRAKE_MIN transactions that were begun early are
   known, and fewer than BRAKE_NUM in BRAKE_DEN took a result, twice in a row,
   the next BRAKE_BLOCKS blocks do without, also without guesses for the
   block after them: what these read is no more likely to stay.  (Once
   may be chance: on mainnet, where three in four are taken, it happened
   in one of five runs of 200 blocks.)  Then a block tries again, and if
   it is no better, once is enough. */
#define BRAKE_MIN    (256UL)
#define BRAKE_NUM    (2UL)
#define BRAKE_DEN    (5UL)
#define BRAKE_BLOCKS (15UL)

/* Parked transactions (FD_EXEC_EARLY_PARK).  An early run is for nothing
   if a transaction before it still changes what it reads.  So before a
   transaction is run it asks for the last one before it that will do so
   (waits_for), and if there is one it is put into that one's list and out
   of the set of candidates.  Whoever leaves a result of that one, or
   commits it, puts those in the list back into the set (wake).  A
   transaction whose result went stale does the same before it is run
   again.  So each asks once for every transaction that it waited for,
   however many commit meanwhile.

   What a transaction will change is known once it has run, even if the
   result did not hold (early_know): mostly it does the same again.
   Before that it is guessed from what transactions with the same first
   program did to the account (acct_changed_by).

   All of this only decides what is run and when.  Who is forgotten in a
   list, or woken too early, costs time and nothing else: the turn comes
   without it, and compares as ever. */
#define PWROTE_CNT (16384UL)
#define COST_CNT   (4096UL)
#define COST_INIT  (200U)    /* of a program that is not known yet */
#define COST_MAX   (1U<<17)
#define ROW_MAX    (1UL<<18) /* accounts that the transactions of a block name.  Those beyond count for no chain. */
#define ROW_WRITES (1U<<15)
#define SET_WORD   (FD_EXEC_EARLY_TXN_MAX/64UL)

/* Tag bit distinguishing cross-block guess handles in tile->shm->on */
#define ON_GUESS_BIT          (1UL<<63)
#define GUESS_BANK_SEQ_BASE   (1UL<<62)

/* A transaction's state, in the low bits of ent.state.  With RUN, the
   tile running it is at tile<<3; with DONE, where the result is:
   ( id<<8 | tile )<<3.
   NONE -> RUN -> DONE -> RUN ... by execution tiles that are ahead,
   NONE -> SKIP when already ready or dispatched, from any state to
   TURN by the tile that has the transaction's turn, and TURN ->
   COMMITTED once fd_exec_early_committed finishes. */
#define ENT_NONE      (0UL) /* nobody has run it */
#define ENT_RUN       (1UL) /* somebody is */
#define ENT_DONE      (2UL) /* there is a result */
#define ENT_BAD       (3UL) /* not to be run (again) */
#define ENT_TURN      (4UL) /* its turn has come */
#define ENT_SKIP      (5UL) /* already ready or dispatched; never run early */
#define ENT_COMMITTED (6UL) /* its turn has committed (or canceled) */
#define ENT_ST( w )             ( (w)&7UL )
#define ENT_RUN_AT( tile )      ( ( (tile)<<3 ) | ENT_RUN )
#define ENT_DONE_AT( tile, id ) ( ( ( (id)<<8 ) | (tile) )<<3 | ENT_DONE )
#define ENT_TILE( w )           ( ( (w)>>3 )&255UL )
#define ENT_ID( w )             ( (w)>>11 )

/* Who read an account: TAG_CNT sets of transactions, chosen by the
   account's address.  Transaction i is bit i%TAG_SPAN, so only that many
   from the first one whose turn has not come can be told apart, and no
   others are run.  A transaction that had its turn is taken out before
   the bit is used again (tags_leave).  Writers are entered in wr_tag
   when they are parsed, which can be further ahead than TAG_SPAN: there
   a bit only says where to look (names_writable). */
#define TAG_CNT  (4096UL)
#define TAG_SPAN (1024UL)
#define TAG_WORD (TAG_SPAN/64UL)
FD_STATIC_ASSERT( FD_EXEC_EARLY_WINDOW<=TAG_SPAN, tag );

/* Results that one poll looks at */
#define LOOK_MAX (4UL)

struct early_ent {
  ulong state;
  uint  off;    /* where the packed transaction is in the block's memory */
  uint  tries;  /* runs that ended without a result */
};
typedef struct early_ent early_ent_t;

/* What find_new goes by */
struct early_hint {
  uint prog;   /* of the first instruction's program that is not ComputeBudget: a hash, or 0 */
  uint cu;     /* compute units it asked for */
  uint fee;    /* lamports it most likely pays, see payer_after */
  uint payer;  /* the last transaction before it with a payer of the same row in payer_last, plus one, or 0 */
};
typedef struct early_hint early_hint_t;

/* A lock-free seqlock-protected reference to an uncommitted account
   post-state stored inside tile_idx's shm result res_id at store[store_k]. */
struct early_ov_ref {
  ulong seq;      /* 0 = empty, odd = writing, even > 0 = valid */
  ulong res_id;
  ulong key_hash;
  ulong bank_seq; /* expected r->bank_seq of producer */
  uint  tile_idx;
  uint  store_k;
  uint  idx;      /* producer index_in_slot */
  uint  is_guess; /* 1 if producer was a cross-block guess run */
};
typedef struct early_ov_ref early_ov_ref_t;

struct early_wprob {
  ulong tag;    /* key->ul[0] ^ key->ul[1] */
  uint  runs;   /* write-locked commits & turn validations observed */
  uint  writes; /* of those, mutations that would invalidate readers */
};
typedef struct early_wprob early_wprob_t;

/* How long transactions that begin with a program take at their turn, a
   running mean in units of 256 ticks */
struct early_cost {
  uint prog;
  uint cost;
};
typedef struct early_cost early_cost_t;

/* What the last early run of a transaction showed, a bit for each of its
   accounts, in the order of its names */
#define KNOW_PART_MAX (4UL)
#define KNOW_WORD ((MAX_TX_ACCOUNT_LOCKS+63UL)/64UL)
struct early_know {
  ulong has;                  /* there was one */
  ulong need   [ KNOW_WORD ]; /* the result depends on more than that the account is there */
  ulong changed[ KNOW_WORD ]; /* changed, and by more than a move of lamports */
  ulong shown  [ KNOW_WORD ]; /* others can read what it became before the commit, see ov_publish */
  /* Of accounts too large to be shown: the chunks that the result depends
     on, and those that it stored to, as in early_acct_meta */
  ulong part_cnt;
  struct { ulong idx; ulong read; ulong written; } part[ KNOW_PART_MAX ];
} __attribute__((aligned(64)));
typedef struct early_know early_know_t;

/* Per-program predictor for native hidden-lamport-hole faults: avoids
   aborting and re-running programs that consistently read the fee payer
   or extra plain accounts' lamports.  Every 64th predicted run probes
   with show_mask=0 so behavior shifts are re-observed. */
struct early_pshow {
  uint prog;
  uint runs;
  uint p0_faults;
  uint px_faults;
  uint probes;
};
typedef struct early_pshow early_pshow_t;

/* Predicted deterministic state of the next block (slot N+1) derived
   from parent_bank (slot N) + its parsed footer & final PoH hash. */
struct early_guess {
  ulong             guess_seq;
  ulong             parent_bank_idx;
  ulong             parent_bank_seq;
  ulong             child_bank_idx;
  ulong                  slot;
  ulong                  parent_slot;
  ulong                  epoch;
  ulong                  rbh_lamports_per_sig;
  fd_fee_rate_governor_t fee_rate_governor;
  int                    parent_prog_written;
  ulong             sysvar_lamports[ 3 ]; /* 0=Clock, 1=SlotHashes, 2=RecentBlockhashes */
  int               sysvar_exec    [ 3 ];
  uchar             sysvar_owner   [ 3 ][ 32UL ];
  fd_sysvar_cache_t sysvar_cache;
};
typedef struct early_guess early_guess_t;

/* Coming-block program prewarm queue (progcache + jitcode lookahead). */
#define PREWARM_PROG_MAX      (64UL)
#define PREWARM_BLOOM_WORDS   (32UL) /* 2048-bit seen-program filter */

struct __attribute__((aligned(128))) early_block {
  ulong bank_idx;          /* ULONG_MAX if free */
  uint  txn_cnt;           /* transactions that can be looked at */
  uint  mem_used;
  uint  prewarm_cnt;       /* unique programs queued for off-thread progcache/jit prewarm */
  uint  prewarm_cursor;    /* next index in prewarm_prog to prewarm */
  uint  low __attribute__((aligned(128)));        /* every transaction before is settled.  A hint, may be too low. */
  uint  commit_low;        /* every transaction before has committed or is BAD */
  uint  guess_low;         /* first entry in a guessed block not yet ENT_DONE/ENT_BAD/settled */
  uint  turns;             /* transactions that had their turn and are committed */
  uint  ov_gen;            /* bumped atomically when an overlay publishes, a run releases, or a dispatch skips */
  uint  prog_written;      /* non-zero if a loader/program write was seen in this block */
  ulong guess_seq;         /* guess_seq this block was pre-run under, or 0 */
  ulong guess_verified_seq;/* == guess_seq once verified byte-for-byte at block open */
  fd_pubkey_t    prewarm_prog[ PREWARM_PROG_MAX ];
  ulong          suspect[ TAG_WORD ] __attribute__((aligned(128))); /* a set as in tag: something they read was changed */
  early_ent_t    ent    [ FD_EXEC_EARLY_TXN_MAX ] __attribute__((aligned(128)));
  early_hint_t   hint   [ FD_EXEC_EARLY_TXN_MAX ] __attribute__((aligned(128)));
  uint           payer_last[ TAG_CNT ]; /* replay tile's: see early_hint.payer */
  uchar          tag_used[ TAG_CNT ] __attribute__((aligned(128)));
  uchar          wr_used [ TAG_CNT ];
  uchar          ov_used [ OV_DIR_CNT ];
  ulong          tag    [ TAG_CNT ][ TAG_WORD ] __attribute__((aligned(128)));
  ulong          wr_tag [ TAG_CNT ][ TAG_WORD ] __attribute__((aligned(128))); /* static writable-lock writers */
  early_ov_ref_t ov     [ OV_DIR_CNT ][ OV_SLOTS_PER ] __attribute__((aligned(128)));
  /* Parked transactions.  Sets of transactions by index; lists by index
     plus one, 0 is the end.  One is in at most one list: who sets its bit
     in parked puts it there. */
  ulong          cand     [ SET_WORD ] __attribute__((aligned(128))); /* to be run, if in ENT_NONE */
  ulong          parked   [ SET_WORD ] __attribute__((aligned(128)));
  ulong          stale    [ SET_WORD ] __attribute__((aligned(128))); /* ENT_DONE, but does not hold, and waits */
  uint           wait_head[ FD_EXEC_EARLY_TXN_MAX ] __attribute__((aligned(128)));
  uint           wait_next[ FD_EXEC_EARLY_TXN_MAX ];
  uint           write_last[ TAG_CNT ];              /* replay tile's: see early_name.before */
  uint           row_end  [ FD_EXEC_EARLY_TXN_MAX+1UL ]; /* rows of transaction i are [ row_end[ i ], row_end[ i+1 ] ) */
  ushort         row      [ ROW_MAX ];               /* name_row of each account, plus ROW_WRITES if it may be written to */
  uint           weight   [ FD_EXEC_EARLY_TXN_MAX ]; /* see weight_update */
  uint           weight_cnt;                         /* of the first so many */
  uint           weight_busy;
  early_know_t   know     [ FD_EXEC_EARLY_TXN_MAX ] __attribute__((aligned(128)));
  uchar          mem    [ TXN_MEM_SZ ];
};
typedef struct early_block early_block_t;

/* An account that a transaction names, for whoever only needs to know
   which transactions have one in common.  before leads to the last
   account of the same row that a transaction before may write to: the
   transaction's index in the high NAME_IDX_BITS, and where its early_name
   is in the block's memory, in units of 16 bytes, or 0.  One with the
   same row, but another name, is another account: follow its before. */
struct early_name {
  ulong name;   /* see name_of.  The lowest bit is set if the transaction may write to it */
  uint  before;
  uint  at;     /* which of the transaction's accounts this is */
};
typedef struct early_name early_name_t;
#define NAME_IDX_BITS (13)
FD_STATIC_ASSERT( FD_EXEC_EARLY_TXN_MAX<=(1UL<<NAME_IDX_BITS) && TXN_MEM_SZ<=(16UL<<(32-NAME_IDX_BITS)) && sizeof(early_name_t)==16UL, name );
FD_STATIC_ASSERT( TAG_CNT<=ROW_WRITES, row );

/* A packed transaction: this, the payload, the parsed transaction, the
   names of its accounts */
struct early_txn {
  ulong  memo_idx; /* see fd_exec_early_publish_memo */
  ulong  memo_seq;
  ushort payload_sz;
  ushort desc_sz;
  uint   name_off; /* from this, to the names of all accounts, see name_of */
  uint   name_cnt;
  uchar  meta[ offsetof(fd_txn_p_t, _)-offsetof(fd_txn_p_t, payload_sz) ];
};
typedef struct early_txn early_txn_t;

/* Who may use the memory of result i, in the low bits of res.state, with
   the result's id above.  Ids of a tile only grow, and result id is at
   index id%RES_MAX.  KEPT -> TAKEN by the tile with the turn, TAKEN ->
   FREE when it is done with it, KEPT -> FREE by the tile that owns it. */
#define RES_FREE  (0UL)
#define RES_KEPT  (1UL)
#define RES_TAKEN (2UL)

struct early_res {
  ulong state;
  ulong off;
};
typedef struct early_res early_res_t;

/* test_exec_early interleaves a release with each reader in one thread. */
#ifndef FD_EARLY_READ_STEP
#define FD_EARLY_READ_STEP(res,using_header) ((void)0)
#endif

/* Expected pre-state witness for an account read from an uncommitted
   predecessor overlay, a predicted cross-block sysvar, or a parent-fork
   account during cross-block execution. */
struct early_ov_in {
  ushort idx;        /* account index in [0, acct_cnt) */
  uchar  executable;
  uchar  is_sysvar;  /* 1: a predicted sysvar, 2: the fee payer with a predicted balance (payer_after) */
  uint   data_off;   /* offset from early_out_t to expected data bytes */
  uint   pred_idx;   /* producer index_in_slot, or UINT_MAX if none */
  uint   pred_tile;  /* producer tile_idx when pred_idx!=UINT_MAX */
  ulong  pred_res_id;/* producer res_id when pred_idx!=UINT_MAX */
  ulong  data_len;
  ulong  lamports;
  uchar  owner[ 32UL ];
};
typedef struct early_ov_in early_ov_in_t;

/* Generalized Tier-2 balance room for a plain zero-data account (slot 0
   is always the fee payer; slots 1..room_cnt-1 are non-payer accounts
   such as tip accounts, SOL fee vaults, or signers). */
struct early_room {
  ushort idx;
  uchar  executable;
  uchar  pad_[ 5 ];
  ulong  start;
  ulong  least;
  ulong  most;
  uchar  owner[ 32UL ];
};
typedef struct early_room early_room_t;

/* Per-account header & data-read witness for Tier-1 unread-data
   severing and Tier-3 64-bit read_chunks validation via
   trjitt_early_account_tier.  Chunks are those of
   fd_wavestate_chunk_shift( data_len ), as in fd_accdb_read_meta_tier. */
struct early_acct_meta {
  ulong read_chunks;
  ulong written_chunks; /* chunks the run stored to, whatever it stored, see written_chunks_of */
  ulong lamports;
  uint  data_len;
  uchar executable;
  uchar data_read_touched;
  uchar pad_[ 2 ];
  uchar owner[ 32UL ];
};
typedef struct early_acct_meta early_acct_meta_t;

/* The same for a u64 at byte offset off of the data of account idx.
   When chunk_exact==1, every kept room on account idx is aligned to
   WaveState's chunk grid with data_len <= (64<<shift), so
   non_room_chunks covers every byte outside the room(s) with zero
   overlap: 0 bytes of prior_data are copied (seen_off==0), and
   data_rooms_hold validates in O(1) via WaveState dirty_chunks_since +
   fd_wavestate_read_words.  When chunk_exact==0, seen_off points to the
   account's prior_data copy inside early_out_t (zero-padded to 8 B) for
   byte-level trjitt_early_differ_rest fallback. */
struct early_data_room {
  ushort idx;
  uchar  chunk_exact;
  uchar  pad_;
  uint   off;
  uint   seen_off;
  uint   data_len;
  ulong  non_room_chunks;
  ulong  start;
  ulong  least;
  ulong  most;
  ulong  left;
};
typedef struct early_data_room early_data_room_t;

/* What result_holds found in the words that have a room, and the set of
   accounts whose data was written by others since: of these only
   written_chunks may be stored. */
struct early_now {
  ulong lam   [ FD_EXEC_PAYER_ROOM_MAX      ];
  ulong data  [ FD_EXEC_PAYER_DATA_ROOM_MAX ];
  ulong merged[ (ACCT_MAX+63UL)/64UL ];
};
typedef struct early_now early_now_t;

struct __attribute__((aligned(128))) early_out {
  __typeof__(((fd_txn_out_t *)0)->err)     err;
  __typeof__(((fd_txn_out_t *)0)->details) details;
  ulong  bank_seq;
  ulong  guess_seq;
  ulong  ticks;         /* that the run took */
  uint   index_in_slot;
  uint   acct_cnt;
  uint   pd_cnt;    /* programdata accounts behind the named ones in key and name */
  uint   store_cnt;
  ushort ov_in_cnt; /* overlay-fed inputs verified by trjitt_early_changed_ov */
  uchar  is_guess;  /* 1 if produced by a cross-block guess run */
  uchar  room_cnt;  /* 1..FD_EXEC_PAYER_ROOM_MAX (room[0] is fee payer) */
  uint   data_room_cnt; /* rooms of one account are next to each other */
  uint   data_room_off;
  ulong  nonce_idx;
  ulong  nonce_rollback_data_len;
  ulong  fee_payer_rollback_lamports;
  early_room_t room[ FD_EXEC_PAYER_ROOM_MAX ];
  uint   key_off;   /* offsets from this struct.  result_holds uses [bank_seq, nonce_off). */
  uint   name_off;
  uint   meta_off;
  uint   ov_in_off;
  uint   store_off;
  uint   nonce_off;
  uchar  is_writable [ ACCT_MAX ];
  uchar  stake_update[ ACCT_MAX ];
  uchar  vote_update [ ACCT_MAX ];
};
typedef struct early_out early_out_t;

/* An account to store.  Of one that the transaction failed on (fee payer
   and nonce) only idx is used. */
#define STORE_DATA_SAME    (0) /* the data did not change, but for data_len */
#define STORE_DATA_ALL     (1) /* data_len bytes at data_off (written) */
#define STORE_DATA_RUNS    (2) /* run_cnt times a { uint lo, sz } and the bytes, aligned 8 */
#define STORE_DATA_SAME_OV (3) /* data unchanged; inline copy at data_off is for ov_publish only */
struct early_store {
  ushort idx;
  uchar  executable;
  uchar  how;
  uint   run_cnt;
  uint   data_off;
  ulong  data_len;
  ulong  lamports;
  uchar  owner[ 32UL ];
};
typedef struct early_store early_store_t;

struct __attribute__((aligned(4096))) early_tile_shm {
  ulong                   on __attribute__((aligned(128))); /* what the tile found in open/guess and works on, or 0 */
  ulong                   took __attribute__((aligned(128))); /* turns that took a result of a run for their own block */
  ulong                   lost;                               /* turns for which one was begun, for nothing */
  uint                    stop __attribute__((aligned(128))); /* set to end a run, see fd_exec_early_stop.  The tile clears it before each. */
  fd_exec_early_metrics_t shm_metrics __attribute__((aligned(128)));
  early_res_t             res[ RES_MAX ] __attribute__((aligned(128)));
  uchar                   mem[ RES_MEM_SZ ] __attribute__((aligned(4096)));
};
typedef struct early_tile_shm early_tile_shm_t;

struct __attribute__((aligned(FD_EXEC_EARLY_ALIGN))) fd_exec_early_private {
  ulong magic;
  ulong tile_cnt;
  int   mode;
  int   park; /* see waits_for */

  /* The block being executed: bank_seq<<8 | its index in block + 1, or 0.
     A tile stores what it found here in its on, and goes on only if it
     finds the same again after a fence.  Who closes the block clears
     open, and waits after a fence until no tile has it in on. */
  ulong open __attribute__((aligned(128)));
  ulong brake; /* blocks left without early runs, this one included, see BRAKE_MIN */

  /* Armed cross-block guess: (guess_seq<<8) | (child_block_slot + 1),
     or 0.  Tiles tag t->on with ON_GUESS_BIT when running under guess. */
  ulong guess __attribute__((aligned(128)));
  ulong draining; /* what tiles on a guess that guess_drain_begin has closed have in on, until guess_close has waited for them, or 0 */
  ulong next_guess_seq;
  ulong guess_mispredict_cnt;
  ulong dropped_cnt; /* see fd_exec_early_metrics_t */
  ulong braked_cnt;
  ulong took0;       /* sums of early_tile_shm.took and lost when they were last judged */
  ulong lost0;
  ulong was_bad;     /* too few results were taken when last judged */

  ulong idle    __attribute__((aligned(128))); /* see fd_exec_early_idle */
  ulong running __attribute__((aligned(128))); /* see fd_exec_early_running */
  long  since[ FD_EXEC_EARLY_TILE_MAX ] __attribute__((aligned(128))); /* see fd_exec_early_since */
  ulong running_max;  /* tiles that may be in a run at a time */
  ulong frontier_cnt; /* low-numbered tiles reserved strictly for in-turn frontier work */
  ulong quiet_ns;     /* see QUIET_NS */
  uint  prewarm_pending; /* approximate count of un-prewarmed coming-block programs */
  ulong prewarm_seen[ PREWARM_BLOOM_WORDS ];

  early_wprob_t wprob[ WPROB_CNT ] __attribute__((aligned(128)));
  early_wprob_t pwrote[ PWROTE_CNT ] __attribute__((aligned(128))); /* see acct_changed_by */
  early_cost_t  cost[ COST_CNT ] __attribute__((aligned(128)));
  early_pshow_t pshow[ PSHOW_CNT ] __attribute__((aligned(128)));
  early_guess_t guess_state __attribute__((aligned(128)));

  early_block_t block[ FD_EXEC_EARLY_BLOCK_MAX ];

  /* early_tile_shm_t [ tile_cnt ] */
};

struct early_gated_memo {
  early_block_t const * block;
  uint                  turns;
  uint                  ov_gen;
  uint                  txn_cnt;
  ulong                 lead;
};
typedef struct early_gated_memo early_gated_memo_t;

struct __attribute__((aligned(128))) fd_exec_early_tile_private {
  fd_exec_early_t *  early;
  early_tile_shm_t * shm;
  ulong              tile_idx;
  fd_txn_memo_t *    memo;     /* see fd_exec_early_tile_set_memo */
  ulong              memo_cnt;

  /* Results [ tail, head ) are KEPT or TAKEN, or FREE and not collected.
     Their memory is [ mem_tail, mem_head ) modulo RES_MEM_SZ. */
  ulong res_head;
  ulong res_tail;
  ulong mem_head;
  ulong mem_tail;

  /* The next transaction of a chain is on its way soon after the last one
     is done, and must not find the tile in an early run. */
  long  quiet_until;
  long  quiet_ticks;
  ulong last_open;
  uint  last_prog; /* early_hint.prog of the transaction the tile ran last */

  early_block_t * turn_block;  /* of the transaction whose turn it is, NULL if not known */
  ulong           turn_idx;

  /* O(1) memos of blocks where find_new_ex saw nothing runnable */
  early_gated_memo_t gated_open;
  early_gated_memo_t gated_guess;

  fd_txn_in_t         txn_in;
  fd_txn_p_t          txn;
  fd_exec_spec_bind_t bind;
  fd_exec_payer_t     payer;
  fd_acc_t            staged[ ACCT_MAX ]; /* transaction index, unlike bind.acct and own */
  uchar *             copy;       /* COPY_SZ */
  uchar *             own;        /* ACCT_MAX times OWN_SZ */
  uchar *             look_ov;    /* LOOK_OV_SZ: snapshot of another tile's result header + ov_in */
  uchar *             ov_cmp_buf; /* OVERLAY_ACCT_MAX_SZ: scratch for exact byte compare */

  /* What a run read: the accounts it names, then programdata */
  fd_pubkey_t         key   [ 2UL*ACCT_MAX ];
  ulong               name  [ 2UL*ACCT_MAX ];
  uchar               is_own[ 2UL*ACCT_MAX ];
  uint                turns; /* early_block.turns before that */

  /* Overlay-fed inputs captured during early_run_once */
  uint                ov_in_cnt;
  early_ov_in_t       ov_in     [ OVERLAY_IN_MAX ];
  uchar const *       ov_in_data[ OVERLAY_IN_MAX ];

  /* Synthetic shadow bank for cross-block guess execution */
  fd_bank_t           guess_bank;
  ulong               sysvar_guess_seq; /* valid only with matching runtime sysvar_bank_seq */

  uint later_w[ TAG_CNT ]; /* see weight_update */
  uint later_r[ TAG_CNT ];

  fd_exec_early_metrics_t metrics;
};

static inline early_tile_shm_t *
tile_shm( fd_exec_early_t * early,
          ulong             tile_idx ) {
  return (early_tile_shm_t *)( early+1 )+tile_idx;
}

static inline ulong
pubkey_hash64( fd_pubkey_t const * key ) {
  return ( key->ul[ 0 ]^key->ul[ 1 ]^key->ul[ 2 ]^key->ul[ 3 ] )*0x9E3779B97F4A7C15UL;
}

static inline ulong
tag_idx_of( fd_pubkey_t const * key ) {
  return pubkey_hash64( key )>>52;
}

/* name_of returns 63 bits that stand for an account where a mistake only
   costs time.  In a transaction's list of names the lowest bit is set if
   it may write to the account. */
static inline ulong
name_of( fd_pubkey_t const * key ) {
  return pubkey_hash64( key )&~1UL;
}

static inline ulong
name_row( ulong name ) { /* that of tag_idx_of */
  return name>>52;
}
FD_STATIC_ASSERT( TAG_CNT==1UL<<12, tag );

static inline ulong
ov_idx_of( fd_pubkey_t const * key ) {
  return pubkey_hash64( key )>>54;
}
FD_STATIC_ASSERT( OV_DIR_CNT==1UL<<10, ov_dir );

static inline ulong
wprob_idx_of( fd_pubkey_t const * key ) {
  return pubkey_hash64( key )>>52;
}
FD_STATIC_ASSERT( WPROB_CNT==1UL<<12, wprob );

static inline ulong
wprob_tag_of( fd_pubkey_t const * key ) {
  return key->ul[ 0 ]^key->ul[ 1 ];
}

/* Persistent cross-block account write-interference table.
   Each entry tracks (runs, writes) with exponential halving at 256.
   An observation counts as a "write" (1) when an account mutates in a
   way that invalidates speculative readers:
     - at commit: non-plain-SOL mutation (plain SOL lamport transfers
       are absorbed by Tier-2 balance rooms without invalidating reads);
     - at turn (result_holds): an account that caused STALE (1), or a
       modified account absorbed by Tier-1/2/3/data_room (0).
   acct_likely_writes triggers gating once runs >= 4 and writes/runs > 3/4. */
static inline int
acct_likely_writes( fd_exec_early_t const * early,
                    fd_pubkey_t const *     key ) {
  early_wprob_t const * w = &early->wprob[ wprob_idx_of( key ) ];
  if( FD_LIKELY( FD_VOLATILE_CONST( w->tag )!=wprob_tag_of( key ) ) ) return 0;
  uint runs   = FD_VOLATILE_CONST( w->runs );
  uint writes = FD_VOLATILE_CONST( w->writes );
  return runs>=4U && writes*4U>runs*3U;
}

static inline uint
pshow_predict( fd_exec_early_t * early,
               uint              prog ) {
  if( FD_UNLIKELY( !prog ) ) return 0U;
  early_pshow_t * ps = &early->pshow[ fd_uint_hash( prog ) & ( PSHOW_CNT-1U ) ];
  if( FD_LIKELY( FD_VOLATILE_CONST( ps->prog )!=prog ) ) return 0U;
  uint runs = FD_VOLATILE_CONST( ps->runs );
  if( FD_UNLIKELY( runs<4U ) ) return 0U;
  uint mask = 0U;
  if( runs>=16U && FD_VOLATILE_CONST( ps->p0_faults )*10U > runs*9U ) mask |= 1U;
  if( FD_VOLATILE_CONST( ps->px_faults )*2U > runs )                  mask |= ~1U;
  if( FD_UNLIKELY( !mask ) ) return 0U;
  uint probes = FD_VOLATILE_CONST( ps->probes ) + 1U;
  FD_VOLATILE( ps->probes ) = probes;
  if( FD_UNLIKELY( !( probes & 63U ) ) ) return 0U; /* 1-in-64 adaptive re-probe */
  return mask;
}

static inline void
pshow_record( fd_exec_early_t * early,
              uint              prog,
              uint              fault_mask ) {
  if( FD_UNLIKELY( !prog ) ) return;
  early_pshow_t * ps = &early->pshow[ fd_uint_hash( prog ) & ( PSHOW_CNT-1U ) ];
  if( FD_UNLIKELY( FD_VOLATILE_CONST( ps->prog )!=prog ) ) {
    FD_VOLATILE( ps->prog      ) = prog;
    FD_VOLATILE( ps->runs      ) = 1U;
    FD_VOLATILE( ps->p0_faults ) = (uint)!!( fault_mask & 1U );
    FD_VOLATILE( ps->px_faults ) = (uint)!!( fault_mask & ~1U );
    FD_VOLATILE( ps->probes    ) = 0U;
    return;
  }
  uint r  = FD_VOLATILE_CONST( ps->runs ) + 1U;
  uint p0 = FD_VOLATILE_CONST( ps->p0_faults ) + (uint)!!( fault_mask & 1U );
  uint px = FD_VOLATILE_CONST( ps->px_faults ) + (uint)!!( fault_mask & ~1U );
  if( FD_UNLIKELY( r>=256U ) ) { r >>= 1; p0 >>= 1; px >>= 1; }
  FD_VOLATILE( ps->runs      ) = r;
  FD_VOLATILE( ps->p0_faults ) = p0;
  FD_VOLATILE( ps->px_faults ) = px;
}

static inline void
wprob_record( fd_exec_early_t *   early,
              fd_pubkey_t const * key,
              int                 wrote ) {
  early_wprob_t * w   = &early->wprob[ wprob_idx_of( key ) ];
  ulong           tag = wprob_tag_of( key );
  if( FD_LIKELY( FD_VOLATILE_CONST( w->tag )==tag ) ) {
    uint runs   = FD_VOLATILE_CONST( w->runs ) + 1U;
    uint writes = FD_VOLATILE_CONST( w->writes ) + (uint)!!wrote;
    if( FD_UNLIKELY( runs>=256U ) ) { runs >>= 1; writes >>= 1; }
    FD_VOLATILE( w->runs   ) = runs;
    FD_VOLATILE( w->writes ) = writes;
  } else {
    FD_VOLATILE( w->tag    ) = tag;
    FD_VOLATILE( w->runs   ) = 1U;
    FD_VOLATILE( w->writes ) = (uint)!!wrote;
  }
}

/* acct_changed_by returns whether transactions that begin with program
   prog and name an account as writable mostly change it, so that an early
   run behind them does not hold.  Counted
     at commit: whether the account changed.  A mere move of lamports does
                not count, results mostly hold through that.
     at a turn: whether such a change made the result stale or not.
   Two accounts or programs may share an entry. */
static inline early_wprob_t *
pwrote_of( fd_exec_early_t const * early,
           ulong                   name,
           uint                    prog,
           ulong *                 tag ) {
  *tag = ( name|1UL )^( (ulong)prog*0xD6E8FEB86659FD93UL );
  return (early_wprob_t *)&early->pwrote[ ( *tag*0x9E3779B97F4A7C15UL )>>50 ];
}
FD_STATIC_ASSERT( PWROTE_CNT==1UL<<14, pwrote );

static inline int
acct_changed_by( fd_exec_early_t const * early,
                 ulong                   name,
                 uint                    prog ) {
  ulong                 tag;
  early_wprob_t const * w = pwrote_of( early, name, prog, &tag );
  if( FD_LIKELY( FD_VOLATILE_CONST( w->tag )!=tag ) ) return 0;
  uint runs   = FD_VOLATILE_CONST( w->runs );
  uint writes = FD_VOLATILE_CONST( w->writes );
  return runs>=4U && writes*2U>runs;
}

static inline void
pwrote_record( fd_exec_early_t * early,
               ulong             name,
               uint              prog,
               int               changed ) {
  ulong           tag;
  early_wprob_t * w = pwrote_of( early, name, prog, &tag );
  uint runs   = 1U;
  uint writes = (uint)!!changed;
  if( FD_LIKELY( FD_VOLATILE_CONST( w->tag )==tag ) ) {
    runs   += FD_VOLATILE_CONST( w->runs );
    writes += FD_VOLATILE_CONST( w->writes );
    if( FD_UNLIKELY( runs>=256U ) ) { runs >>= 1; writes >>= 1; }
  } else {
    FD_VOLATILE( w->tag ) = tag;
  }
  FD_VOLATILE( w->runs   ) = runs;
  FD_VOLATILE( w->writes ) = writes;
}

static inline uint
cost_of( fd_exec_early_t const * early,
         uint                    prog ) {
  early_cost_t const * c = &early->cost[ fd_uint_hash( prog )&( COST_CNT-1U ) ];
  return prog && FD_VOLATILE_CONST( c->prog )==prog ? fd_uint_min( FD_VOLATILE_CONST( c->cost ), COST_MAX ) : COST_INIT;
}

static inline void
cost_record( fd_exec_early_t * early,
             uint              prog,
             long              ticks ) {
  early_cost_t * c    = &early->cost[ fd_uint_hash( prog )&( COST_CNT-1U ) ];
  uint           cost = (uint)fd_ulong_min( (ulong)fd_long_max( ticks, 0L )>>8, COST_MAX );
  if( FD_LIKELY( FD_VOLATILE_CONST( c->prog )==prog ) ) cost = ( 7U*fd_uint_min( FD_VOLATILE_CONST( c->cost ), COST_MAX )+cost )/8U;
  FD_VOLATILE( c->cost ) = cost;
  FD_VOLATILE( c->prog ) = prog;
}

FD_FN_CONST ulong
fd_exec_early_footprint( ulong tile_cnt ) {
  if( FD_UNLIKELY( !tile_cnt || tile_cnt>FD_EXEC_EARLY_TILE_MAX ) ) return 0UL;
  return sizeof(fd_exec_early_t)+tile_cnt*sizeof(early_tile_shm_t);
}

void *
fd_exec_early_new( void * mem,
                   ulong  tile_cnt,
                   int    mode ) {
  if( FD_UNLIKELY( !mem || !fd_ulong_is_aligned( (ulong)mem, FD_EXEC_EARLY_ALIGN ) || !fd_exec_early_footprint( tile_cnt ) ) ) return NULL;
  fd_exec_early_t * early = mem;
  early->tile_cnt             = tile_cnt;
  early->mode                 = mode&~FD_EXEC_EARLY_PARK;
  early->park                 = !!( mode&FD_EXEC_EARLY_PARK );
  early->open                 = 0UL;
  early->guess                = 0UL;
  early->draining             = 0UL;
  early->next_guess_seq       = 0UL;
  early->guess_mispredict_cnt = 0UL;
  early->dropped_cnt          = 0UL;
  early->brake                = 0UL;
  early->braked_cnt           = 0UL;
  early->took0                = 0UL;
  early->lost0                = 0UL;
  early->was_bad              = 0UL;
  early->idle                 = tile_cnt==64UL ? ULONG_MAX : ( 1UL<<tile_cnt )-1UL;
  early->running              = 0UL;
  memset( early->since, 0, sizeof(early->since) );
  early->frontier_cnt         = tile_cnt>=4UL ? 1UL : 0UL;
  early->running_max          = tile_cnt>early->frontier_cnt ? tile_cnt-early->frontier_cnt : 1UL;
  early->quiet_ns             = QUIET_NS;
  early->prewarm_pending      = 0U;
  memset( early->prewarm_seen, 0, sizeof(early->prewarm_seen) );
  memset( early->wprob,        0, sizeof(early->wprob)       );
  memset( early->pwrote,       0, sizeof(early->pwrote)      );
  memset( early->cost,         0, sizeof(early->cost)        );
  memset( early->pshow,        0, sizeof(early->pshow)       );
  memset( &early->guess_state, 0, sizeof(early->guess_state) );
  early->guess_state.parent_bank_idx = ULONG_MAX;
  early->guess_state.child_bank_idx  = ULONG_MAX;
  for( ulong i=0UL; i<FD_EXEC_EARLY_BLOCK_MAX; i++ ) {
    early->block[ i ].bank_idx = ULONG_MAX;
    early->block[ i ].txn_cnt  = 0U;
    early->block[ i ].turns    = 0U;
    /* The first use must clear every row, even on nonzero memory. */
    memset( early->block[ i ].tag_used, 1, TAG_CNT );
    memset( early->block[ i ].wr_used,  1, TAG_CNT );
    memset( early->block[ i ].ov_used,  1, OV_DIR_CNT );
  }
  for( ulong i=0UL; i<tile_cnt; i++ ) {
    early_tile_shm_t * t = tile_shm( early, i );
    t->on   = 0UL;
    t->took = 0UL;
    t->lost = 0UL;
    t->stop = 0U;
    memset( &t->shm_metrics, 0, sizeof(t->shm_metrics) );
    memset( t->res, 0, sizeof(t->res) );
  }
  FD_VOLATILE( early->magic ) = EARLY_MAGIC;
  return early;
}

fd_exec_early_t *
fd_exec_early_join( void * mem ) {
  fd_exec_early_t * early = mem;
  if( FD_UNLIKELY( !early || early->magic!=EARLY_MAGIC ) ) return NULL;
  return early;
}

ulong const *
fd_exec_early_running( fd_exec_early_t const * early ) {
  return &early->running;
}

long const *
fd_exec_early_since( fd_exec_early_t const * early ) {
  return early->park ? early->since : NULL;
}

ulong *
fd_exec_early_idle( fd_exec_early_t * early ) {
  return &early->idle;
}

ulong
fd_exec_early_open_bank_idx( fd_exec_early_t const * early ) {
  ulong open = FD_VOLATILE_CONST( early->open );
  if( FD_UNLIKELY( !open ) ) return ULONG_MAX;
  return FD_VOLATILE_CONST( early->block[ ( open&255UL )-1UL ].bank_idx );
}

ulong
fd_exec_early_guess_mispredicts( fd_exec_early_t const * early ) {
  return FD_VOLATILE_CONST( early->guess_mispredict_cnt );
}

void
fd_exec_early_stop( fd_exec_early_t * early,
                    ulong             tile_idx ) {
  if( FD_LIKELY( !( FD_VOLATILE_CONST( early->running )>>tile_idx & 1UL ) ) ) return;
  FD_VOLATILE( tile_shm( early, tile_idx )->stop ) = 1U;
}

/* ============================================================================
 * Replay tile
 * ============================================================================ */

static early_block_t *
block_query( fd_exec_early_t * early,
             ulong             bank_idx ) {
  for( ulong i=0UL; i<FD_EXEC_EARLY_BLOCK_MAX; i++ ) if( FD_VOLATILE_CONST( early->block[ i ].bank_idx )==bank_idx ) return &early->block[ i ];
  return NULL;
}

/* Readers and overlay publishers can mark the same row.  A byte
   per row lets all of them store 1 without a locked read-modify-write.
   Only replay clears rows, after the tiles have left the block or
   guess.  No generation to wrap. */
static inline void
mark_row( uchar * used ) {
  if( !__atomic_load_n( used, __ATOMIC_RELAXED ) ) __atomic_store_n( used, (uchar)1, __ATOMIC_RELAXED );
}

FD_STATIC_ASSERT( !(TAG_CNT%8UL) && !(OV_DIR_CNT%8UL), row_groups );

static inline void
clear_rows( void *  rows,
            ulong   stride,
            uchar * used,
            ulong   cnt ) {
  for( ulong i=0UL; i<cnt; i+=8UL ) {
    ulong bits = FD_LOAD( ulong, used+i );
    if( FD_UNLIKELY( bits==0x0101010101010101UL ) ) {
      memset( (uchar *)rows+i*stride, 0, 8UL*stride );
      continue;
    }
    for( ; bits; bits &= bits-1UL ) {
      ulong j = i+(ulong)fd_ulong_find_lsb( bits )/8UL;
      memset( (uchar *)rows+j*stride, 0, stride );
    }
  }
  memset( used, 0, cnt );
}

static inline void
clear_guesses( early_block_t * b ) {
  memset( b->suspect, 0, sizeof(b->suspect) );
  clear_rows( b->tag, sizeof(b->tag[ 0 ]), b->tag_used, TAG_CNT );
  clear_rows( b->ov,  sizeof(b->ov [ 0 ]), b->ov_used,  OV_DIR_CNT );
}

static inline void
bit_set( ulong * set,
         ulong   i ) {
  FD_ATOMIC_FETCH_AND_OR( &set[ i/64UL ], 1UL<<( i%64UL ) );
}

/* bit_clear returns whether it was the caller who took i out of the set */
static inline int
bit_clear( ulong * set,
           ulong   i ) {
  ulong bit = 1UL<<( i%64UL );
  if( !( FD_VOLATILE_CONST( set[ i/64UL ] )&bit ) ) return 0;
  return !!( FD_ATOMIC_FETCH_AND_AND( &set[ i/64UL ], ~bit )&bit );
}

static inline int
bit_test( ulong const * set,
          ulong         i ) {
  return (int)( FD_VOLATILE_CONST( set[ i/64UL ] )>>( i%64UL )&1UL );
}

/* unpark_all empties all lists and makes a candidate of whatever has not
   run.  No tile may be on the block. */
static void
unpark_all( early_block_t * b ) {
  ulong cnt = b->txn_cnt;
  memset( b->cand,   0, sizeof(b->cand)   );
  memset( b->parked, 0, sizeof(b->parked) );
  memset( b->stale,  0, sizeof(b->stale)  );
  memset( b->wait_head, 0, cnt*sizeof(uint) );
  for( ulong i=0UL; i<cnt; i++ ) if( ENT_ST( b->ent[ i ].state )==ENT_NONE ) b->cand[ i/64UL ] |= 1UL<<( i%64UL );
}

static early_block_t *
block_new( fd_exec_early_t * early,
           ulong             bank_idx ) {
  early_block_t * b = block_query( early, ULONG_MAX );
  if( FD_UNLIKELY( !b ) ) return NULL;
  b->txn_cnt            = 0U;
  b->mem_used           = 0U;
  b->prewarm_cnt        = 0U;
  b->prewarm_cursor     = 0U;
  b->low                = 0U;
  b->commit_low         = 0U;
  b->guess_low          = 0U;
  b->turns              = 0U;
  FD_ATOMIC_FETCH_AND_ADD( &b->ov_gen, 1U );
  b->prog_written       = 0U;
  b->guess_seq          = 0UL;
  b->guess_verified_seq = 0UL;
  b->weight_cnt         = 0U;
  b->weight_busy        = 0U;
  unpark_all( b );
  if( FD_LIKELY( early->park ) ) memset( b->write_last, 0, sizeof(b->write_last) );
  memset( b->payer_last, 0, sizeof(b->payer_last) );
  clear_guesses( b );
  clear_rows( b->wr_tag, sizeof(b->wr_tag[ 0 ]), b->wr_used, TAG_CNT );
  FD_VOLATILE( b->bank_idx ) = bank_idx;
  return b;
}

static inline void
set_insert( ulong * set,
            ulong   i ) {
  ulong * w   = &set[ ( i%TAG_SPAN )/64UL ];
  ulong   bit = 1UL<<( i%64UL );
  if( !( FD_VOLATILE_CONST( *w )&bit ) ) FD_ATOMIC_FETCH_AND_OR( w, bit );
}

static early_hint_t
hint_of( fd_txn_t const * desc,
         uchar const *    payload ) {
  fd_pubkey_t const * accts = (fd_pubkey_t const *)( payload+desc->acct_addr_off );
  uint                prog  = 0U;
  ulong               cu    = 0UL; /* asked for, or by default */
  ulong               limit = 0UL; /* the same as the runtime has it, for the fee */
  ulong               price = 0UL;
  ulong               sigs  = desc->signature_cnt;
  int                 asked = 0;
  for( ulong k=0UL; k<desc->instr_cnt; k++ ) {
    fd_txn_instr_t const * instr = &desc->instr[ k ];
    if( FD_UNLIKELY( instr->program_id>=desc->acct_addr_cnt ) ) continue;
    fd_pubkey_t const * pk = &accts[ instr->program_id ];
    if( fd_pubkey_eq( pk, &fd_solana_compute_budget_program_id ) ) {
      uchar const * data = payload+instr->data_off;
      if( instr->data_sz>=5U && data[ 0 ]==FD_COMPUTE_BUDGET_INSTR_DISC_SET_COMPUTE_UNIT_LIMIT ) { cu = limit = FD_LOAD( uint, data+1UL ); asked = 1; }
      if( instr->data_sz>=9U && data[ 0 ]==FD_COMPUTE_BUDGET_INSTR_DISC_SET_COMPUTE_UNIT_PRICE ) price = FD_LOAD( ulong, data+1UL );
      if( !asked ) limit += 3000UL;
      continue;
    }
    if( !prog  ) prog   = (uint)( pubkey_hash64( pk )>>32 ) | 1U;
    if( !asked ) cu    += 200000UL;
    if( !asked ) limit += fd_pubkey_eq( pk, &fd_solana_system_program_id ) ? 3000UL : 200000UL;
    if( FD_UNLIKELY( instr->data_sz && ( fd_pubkey_eq( pk, &fd_solana_ed25519_sig_verify_program_id ) ||
                                         fd_pubkey_eq( pk, &fd_solana_keccak_secp_256k_program_id   ) ||
                                         fd_pubkey_eq( pk, &fd_solana_secp256r1_program_id          ) ) ) ) sigs += payload[ instr->data_off ];
  }
  /* As fd_executor_calculate_fee, where it matters: this only predicts.
     UINT_MAX is a fee that is not known. */
  uint128 paid = ( (uint128)price*fd_ulong_min( limit, FD_MAX_COMPUTE_UNIT_LIMIT )+999999UL )/1000000UL + 5000UL*sigs;
  if( FD_UNLIKELY( desc->transaction_version==FD_TXN_V1 || paid>UINT_MAX ) ) paid = UINT_MAX;
  return (early_hint_t){ .prog = prog, .cu = (uint)fd_ulong_min( cu, FD_MAX_COMPUTE_UNIT_LIMIT ), .fee = (uint)paid };
}

void
fd_exec_early_publish( fd_exec_early_t *  early,
                       ulong              bank_idx,
                       ulong              index_in_slot,
                       fd_txn_p_t const * txn,
                       int                able ) {
  fd_exec_early_publish_memo( early, bank_idx, index_in_slot, txn, able, NULL, 0UL, 0UL, 0UL );
}

void
fd_exec_early_publish_memo( fd_exec_early_t *  early,
                            ulong              bank_idx,
                            ulong              index_in_slot,
                            fd_txn_p_t const * txn,
                            int                able,
                            ulong const        alt[][ 4 ],
                            ulong              alt_cnt,
                            ulong              memo_idx,
                            ulong              memo_seq ) {
  early_block_t * b = block_query( early, bank_idx );
  if( FD_UNLIKELY( !b ) ) {
    if( FD_UNLIKELY( index_in_slot ) ) return; /* there was no room when it began */
    b = block_new( early, bank_idx );
    if( FD_UNLIKELY( !b ) ) return;
  }
  if( FD_UNLIKELY( index_in_slot!=b->txn_cnt || index_in_slot>=FD_EXEC_EARLY_TXN_MAX ) ) {
    FD_VOLATILE( early->dropped_cnt ) = early->dropped_cnt+1UL;
    return;
  }

  fd_txn_t const * desc    = TXN( txn );
  ulong            desc_sz = fd_txn_footprint( desc->instr_cnt, desc->addr_table_lookup_cnt );
  ulong            desc_at = fd_ulong_align_up( sizeof(early_txn_t)+txn->payload_sz, alignof(fd_txn_t) );
  ulong            name_at = fd_ulong_align_up( desc_at+desc_sz, 16UL );
  ulong            imm_cnt = desc->acct_addr_cnt;
  ulong            all_cnt = fd_ulong_min( imm_cnt+alt_cnt, MAX_TX_ACCOUNT_LOCKS );
  ulong            sz      = fd_ulong_align_up( name_at+( early->park ? all_cnt*( sizeof(early_name_t)+sizeof(uint) ) : 0UL ), 64UL );
  if( FD_UNLIKELY( b->mem_used+sz>TXN_MEM_SZ ) ) {
    FD_VOLATILE( early->dropped_cnt ) = early->dropped_cnt+1UL;
    return;
  }

  early_txn_t * p = (early_txn_t *)( b->mem+b->mem_used );
  p->memo_idx   = memo_idx;
  p->memo_seq   = memo_seq;
  p->payload_sz = txn->payload_sz;
  p->desc_sz    = (ushort)desc_sz;
  p->name_off   = (uint)name_at;
  p->name_cnt   = early->park ? (uint)all_cnt : 0U;
  memcpy( p->meta, &txn->payload_sz, sizeof(p->meta) );
  memcpy( p+1, txn->payload, txn->payload_sz );
  memcpy( (uchar *)p+desc_at, desc, desc_sz );

  /* Record static writable accounts for write-probability gating.  That
     a program changed is seen at the commit. */
  fd_pubkey_t const * accts = (fd_pubkey_t const *)( txn->payload+desc->acct_addr_off );
  for( ushort a=0; a<desc->acct_addr_cnt; a++ ) {
    if( fd_txn_is_writable( desc, a ) ) { /* the fee payer too: see moves_before */
      ulong row = tag_idx_of( &accts[ a ] );
      b->wr_used[ row ] = 1;
      set_insert( b->wr_tag[ row ], index_in_slot );
    }
  }

  if( FD_LIKELY( early->park ) ) {
    early_name_t * name   = (early_name_t *)( (uchar *)p+name_at );
    uint *         before = (uint *)( name+all_cnt ); /* once more, close together: mostly this is all that waits_for looks at */
    uint           row_at = index_in_slot ? b->row_end[ index_in_slot ] : 0U;
    int            fits   = row_at+all_cnt<=ROW_MAX;
    b->row_end[ index_in_slot     ] = row_at;
    b->row_end[ index_in_slot+1UL ] = row_at+( fits ? (uint)all_cnt : 0U );
    for( ulong a=0UL;     a<imm_cnt; a++ ) name[ a ].name = name_of( &accts[ a ] ) | (ulong)!!fd_txn_is_writable( desc, (ushort)a );
    for( ulong a=imm_cnt; a<all_cnt; a++ ) name[ a ].name = name_of( fd_type_pun_const( alt[ a-imm_cnt ] ) ) | (ulong)( a-imm_cnt<desc->addr_table_adtl_writable_cnt );
    for( ulong a=0UL; a<all_cnt; a++ ) { /* one by one: two of them may have the same row */
      uint * last = &b->write_last[ name_row( name[ a ].name ) ];
      name[ a ].before = *last;
      name[ a ].at     = (uint)a;
      before[ a ]      = *last;
      if( FD_LIKELY( fits ) ) b->row[ row_at+a ] = (ushort)( name_row( name[ a ].name ) | ( name[ a ].name&1UL ? ROW_WRITES : 0U ) );
      if( name[ a ].name&1UL ) *last = (uint)index_in_slot<<(32-NAME_IDX_BITS) | (uint)( ( b->mem_used+name_at )/16UL+a );
    }
    b->know     [ index_in_slot ].has = 0UL;
    b->wait_head[ index_in_slot ]     = 0U;
    b->weight   [ index_in_slot ]     = 0U;
  }

  /* Record newly seen non-native static instruction programs for
     off-thread progcache + jitcode pre-compile lookahead across N..N+3. */
  if( FD_LIKELY( early->frontier_cnt && b->prewarm_cnt<PREWARM_PROG_MAX ) ) {
    for( ushort k=0; k<desc->instr_cnt && b->prewarm_cnt<PREWARM_PROG_MAX; k++ ) {
      uchar pid = desc->instr[ k ].program_id;
      if( FD_UNLIKELY( pid>=desc->acct_addr_cnt ) ) continue;
      fd_pubkey_t const * pk = &accts[ pid ];
      if( FD_LIKELY( fd_pubkey_eq( pk, &fd_solana_system_program_id ) ||
                     fd_pubkey_eq( pk, &fd_solana_compute_budget_program_id ) ||
                     fd_pubkey_eq( pk, &fd_solana_vote_program_id ) ||
                     fd_pubkey_eq( pk, &fd_solana_stake_program_id ) ||
                     fd_pubkey_eq( pk, &fd_solana_ed25519_sig_verify_program_id ) ||
                     fd_pubkey_eq( pk, &fd_solana_keccak_secp_256k_program_id ) ||
                     fd_pubkey_eq( pk, &fd_solana_secp256r1_program_id ) ||
                     fd_pubkey_eq( pk, &fd_solana_bpf_loader_upgradeable_program_id ) ||
                     fd_pubkey_eq( pk, &fd_solana_bpf_loader_v4_program_id ) ) ) continue;
      ulong h = pubkey_hash64( pk )>>53; /* 11 bits: 0..2047 */
      ulong w = h>>6, bit = 1UL<<( h&63UL );
      if( FD_LIKELY( early->prewarm_seen[ w ] & bit ) ) continue;
      early->prewarm_seen[ w ] |= bit;
      b->prewarm_prog[ b->prewarm_cnt ] = *pk;
      FD_COMPILER_MFENCE();
      FD_VOLATILE( b->prewarm_cnt ) = b->prewarm_cnt+1U;
      FD_ATOMIC_FETCH_AND_ADD( &early->prewarm_pending, 1U );
    }
  }

  early_ent_t * e = &b->ent[ index_in_slot ];
  e->state = !able ? ENT_BAD : able<0 ? ENT_SKIP : ENT_NONE;
  e->off   = b->mem_used;
  e->tries = 0U;
  b->hint[ index_in_slot ] = hint_of( desc, txn->payload );
  uint * last = &b->payer_last[ tag_idx_of( &accts[ 0 ] ) ];
  b->hint[ index_in_slot ].payer = *last;
  *last = (uint)index_in_slot+1U;
  b->mem_used += (uint)sz;
  if( FD_LIKELY( able>0 ) ) bit_set( b->cand, index_in_slot ); /* looked at below txn_cnt only */
  FD_COMPILER_MFENCE();  /* the transaction before its count */
  FD_VOLATILE( b->txn_cnt ) = (uint)index_in_slot+1U;
}

void
fd_exec_early_dispatched( fd_exec_early_t * early,
                          ulong             bank_idx,
                          ulong             index_in_slot ) {
  if( FD_UNLIKELY( index_in_slot>=FD_EXEC_EARLY_TXN_MAX ) ) return;
  early_block_t * b = block_query( early, bank_idx );
  if( FD_UNLIKELY( !b || index_in_slot>=FD_VOLATILE_CONST( b->txn_cnt ) ) ) return;
  early_ent_t * e = &b->ent[ index_in_slot ];
  if( FD_VOLATILE_CONST( e->state )==ENT_NONE &&
      FD_ATOMIC_CAS( &e->state, ENT_NONE, ENT_SKIP )==ENT_NONE ) {
    FD_ATOMIC_FETCH_AND_ADD( &b->ov_gen, 1U );
  }
}

void
fd_exec_early_guess_drain_begin( fd_exec_early_t * early ) {
  ulong guess = FD_VOLATILE_CONST( early->guess );
  if( FD_LIKELY( !guess ) ) return;
  ulong tag = guess | ON_GUESS_BIT;
  early->draining = tag;
  FD_VOLATILE( early->guess ) = 0UL;
  FD_HW_MFENCE(); /* StoreLoad: closed before we look who is on it */
  for( ulong i=0UL; i<early->tile_cnt; i++ ) {
    early_tile_shm_t * t = tile_shm( early, i );
    if( FD_UNLIKELY( FD_VOLATILE_CONST( t->on )==tag ) ) FD_VOLATILE( t->stop ) = 1U;
  }
}

/* Drains any active cross-block guess window and waits until no tile
   is executing under it. */
static ulong
guess_close( fd_exec_early_t * early ) {
  fd_exec_early_guess_drain_begin( early );
  ulong tag = early->draining;
  if( FD_LIKELY( !tag ) ) return 0UL;
  long t0 = fd_tickcount();
  for( ulong i=0UL; i<early->tile_cnt; i++ ) {
    early_tile_shm_t const * t = tile_shm( early, i );
    while( FD_VOLATILE_CONST( t->on )==tag ) FD_SPIN_PAUSE();
  }
  FD_COMPILER_MFENCE();
  early->draining = 0UL;
  return (ulong)( fd_tickcount()-t0 );
}

static int
sysvar_cache_eq( fd_sysvar_cache_t const * a,
                 fd_sysvar_cache_t const * b ) {
  static fd_pubkey_t const * const keys[ FD_SYSVAR_CACHE_ENTRY_CNT ] = {
    &fd_sysvar_clock_id,
    &fd_sysvar_epoch_rewards_id,
    &fd_sysvar_epoch_schedule_id,
    &fd_sysvar_last_restart_slot_id,
    &fd_sysvar_recent_block_hashes_id,
    &fd_sysvar_rent_id,
    &fd_sysvar_slot_hashes_id,
    &fd_sysvar_stake_history_id,
  };
  for( ulong i=0UL; i<FD_SYSVAR_CACHE_ENTRY_CNT; i++ ) {
    if( a->desc[ i ].flags!=b->desc[ i ].flags || a->desc[ i ].data_sz!=b->desc[ i ].data_sz ) return 0;
    if( !( a->desc[ i ].flags & FD_SYSVAR_FLAG_VALID ) ) continue;
    ulong sz_a = 0UL, sz_b = 0UL;
    uchar const * da = fd_sysvar_cache_data_query( a, keys[ i ]->uc, &sz_a );
    uchar const * db = fd_sysvar_cache_data_query( b, keys[ i ]->uc, &sz_b );
    if( !da || !db || sz_a!=sz_b || memcmp( da, db, sz_a ) ) return 0;
  }
  return 1;
}

static void
block_reset_guesses( early_block_t * b ) {
  ulong cnt = FD_VOLATILE_CONST( b->txn_cnt );
  for( ulong i=0UL; i<cnt; i++ ) {
    ulong st = ENT_ST( b->ent[ i ].state );
    if( st==ENT_DONE || st==ENT_BAD ) {
      b->ent[ i ].state = ENT_NONE;
      b->ent[ i ].tries = 0U;
    }
  }
  b->low                = 0U;
  b->commit_low         = 0U;
  b->guess_low          = 0U;
  b->guess_verified_seq = 0UL;
  FD_ATOMIC_FETCH_AND_ADD( &b->ov_gen, 1U );
  clear_guesses( b ); /* static writers still belong to this block */
  unpark_all( b );
}

void
fd_exec_early_guess_arm( fd_exec_early_t *         early,
                         fd_accdb_t *              accdb,
                         fd_bank_t const *         parent_bank,
                         ulong                     child_bank_idx,
                         ulong                     child_slot,
                         fd_block_footer_t const * parent_footer,
                         fd_hash_t const *         parent_poh ) {
  if( FD_UNLIKELY( !early || !accdb || !parent_bank || !parent_footer || !parent_poh ) ) return;
  if( FD_UNLIKELY( early->mode==FD_EXEC_EARLY_SELF ) ) return;
  if( FD_UNLIKELY( parent_bank->parent_accdb_fork_id.val==USHORT_MAX ) ) return;

  /* Never guess across an epoch boundary */
  ulong child_epoch = fd_slot_to_epoch( &parent_bank->f.epoch_schedule, child_slot, NULL );
  if( FD_UNLIKELY( child_epoch!=parent_bank->f.epoch ) ) return;

  early_block_t * b_child = block_query( early, child_bank_idx );
  if( FD_UNLIKELY( !b_child || !FD_VOLATILE_CONST( b_child->txn_cnt ) ) ) return;

  /* Already armed for this child & parent */
  early_guess_t * g = &early->guess_state;
  if( FD_LIKELY( FD_VOLATILE_CONST( early->guess ) && g->child_bank_idx==child_bank_idx && g->parent_bank_seq==parent_bank->bank_seq ) ) return;

  /* If parent already saw a program/loader write, do not guess across it */
  early_block_t * b_parent = block_query( early, parent_bank->idx );
  if( FD_UNLIKELY( b_parent && FD_VOLATILE_CONST( b_parent->prog_written ) ) ) return;

  /* Drain any prior guess before overwriting guess_state */
  guess_close( early );

  /* Restore parent's sysvars and check no partitioned epoch rewards active */
  memset( g, 0, sizeof(*g) );
  if( FD_UNLIKELY( !fd_sysvar_cache_restore( &g->sysvar_cache, accdb, parent_bank->accdb_fork_id ) ) ) return;
  if( FD_UNLIKELY( !fd_sysvar_cache_clock_is_valid( &g->sysvar_cache ) ||
                   !fd_sysvar_cache_slot_hashes_is_valid( &g->sysvar_cache ) ||
                   !fd_sysvar_cache_recent_hashes_is_valid( &g->sysvar_cache ) ) ) return;
  fd_sysvar_epoch_rewards_t er[ 1 ];
  if( fd_sysvar_cache_epoch_rewards_read( &g->sysvar_cache, er ) && er->active ) return;

  /* Snapshot metadata of Clock, SlotHashes, RecentBlockhashes accounts
     so explicitly-named sysvar accounts can be staged as overlays too. */
  static fd_pubkey_t const * const pred_keys[ 3 ] = {
    &fd_sysvar_clock_id,
    &fd_sysvar_slot_hashes_id,
    &fd_sysvar_recent_block_hashes_id,
  };
  for( ulong k=0UL; k<3UL; k++ ) {
    fd_acc_t ro = fd_accdb_read_one( accdb, parent_bank->accdb_fork_id, pred_keys[ k ]->uc );
    if( FD_UNLIKELY( !ro.lamports ) ) { fd_accdb_unread_one( accdb, &ro ); return; }
    g->sysvar_lamports[ k ] = ro.lamports;
    g->sysvar_exec    [ k ] = ro.executable;
    memcpy( g->sysvar_owner[ k ], ro.owner, 32UL );
    fd_accdb_unread_one( accdb, &ro );
  }

  /* 1. Predict Clock for child_slot (apply_footer_clock + fd_sysvar_clock_update_slot) */
  fd_sol_sysvar_clock_t clk;
  if( FD_UNLIKELY( !fd_sysvar_cache_clock_read( &g->sysvar_cache, &clk ) ) ) return;
  long  ts                  = (long)( parent_footer->block_producer_time_nanos / 1000000000UL );
  ulong parent_parent_epoch = fd_slot_to_epoch( &parent_bank->f.epoch_schedule, parent_bank->f.parent_slot, NULL );
  if( FD_UNLIKELY( parent_bank->f.slot && parent_parent_epoch!=parent_bank->f.epoch ) ) clk.epoch_start_timestamp = ts;
  clk.slot                  = child_slot;
  clk.epoch                 = child_epoch;
  clk.leader_schedule_epoch = fd_slot_to_leader_schedule_epoch( &parent_bank->f.epoch_schedule, child_slot );
  clk.unix_timestamp        = ts;
  fd_sysvar_cache_restore_one( &g->sysvar_cache, &fd_sysvar_clock_id, g->sysvar_lamports[ 0 ], (uchar const *)&clk, sizeof(clk) );

  /* 2. Predict SlotHashes for child_slot (fd_sysvar_slot_hashes_update) */
  uchar sh_buf[ FD_SYSVAR_SLOT_HASHES_BINCODE_SZ ];
  memset( sh_buf, 0, sizeof(sh_buf) );
  ulong sh_sz = 0UL;
  uchar const * sh_cur = fd_sysvar_cache_data_query( &g->sysvar_cache, fd_sysvar_slot_hashes_id.uc, &sh_sz );
  if( FD_UNLIKELY( !sh_cur || sh_sz<sizeof(ulong) || sh_sz>sizeof(sh_buf) ) ) return;
  memcpy( sh_buf, sh_cur, sh_sz );
  ulong sh_cnt = FD_LOAD( ulong, sh_buf );
  if( FD_UNLIKELY( sh_cnt>FD_SYSVAR_SLOT_HASHES_CAP ) ) return;
  fd_slot_hash_t * entries = (fd_slot_hash_t *)( sh_buf+sizeof(ulong) );
  int found = 0;
  for( ulong i=0UL; i<sh_cnt; i++ ) {
    if( entries[ i ].slot==parent_bank->f.slot ) {
      memcpy( &entries[ i ].hash, &parent_footer->bank_hash, sizeof(fd_hash_t) );
      found = 1;
      break;
    }
  }
  if( !found ) {
    ulong keep = fd_ulong_min( sh_cnt, FD_SYSVAR_SLOT_HASHES_CAP-1UL );
    memmove( &entries[ 1 ], &entries[ 0 ], keep*sizeof(fd_slot_hash_t) );
    entries[ 0 ].slot = parent_bank->f.slot;
    memcpy( &entries[ 0 ].hash, &parent_footer->bank_hash, sizeof(fd_hash_t) );
    FD_STORE( ulong, sh_buf, keep+1UL );
  }
  fd_sysvar_cache_restore_one( &g->sysvar_cache, &fd_sysvar_slot_hashes_id, g->sysvar_lamports[ 1 ], sh_buf, sizeof(sh_buf) );

  /* 3. Predict RecentBlockhashes for child_slot (fd_sysvar_recent_hashes_update) */
  uchar rbh_buf[ FD_SYSVAR_RECENT_HASHES_BINCODE_SZ ];
  memset( rbh_buf, 0, sizeof(rbh_buf) );
  ulong rbh_sz = 0UL;
  uchar const * rbh_cur = fd_sysvar_cache_data_query( &g->sysvar_cache, fd_sysvar_recent_block_hashes_id.uc, &rbh_sz );
  if( FD_UNLIKELY( !rbh_cur || rbh_sz<sizeof(ulong) || rbh_sz>sizeof(rbh_buf) ) ) return;
  ulong rbh_cnt = FD_LOAD( ulong, rbh_cur );
  if( FD_UNLIKELY( rbh_cnt>FD_SYSVAR_RECENT_HASHES_CAP ) ) return;
  if( FD_UNLIKELY( rbh_cnt>0UL && rbh_sz>=sizeof(ulong)+32UL && !memcmp( rbh_cur+sizeof(ulong), parent_poh->uc, 32UL ) ) ) {
    /* parent_bank already ran fd_runtime_freeze_sysvars */
    memcpy( rbh_buf, rbh_cur, rbh_sz );
  } else {
    ulong rbh_keep = fd_ulong_min( rbh_cnt, FD_SYSVAR_RECENT_HASHES_CAP-1UL );
    ulong rbh_new  = rbh_keep+1UL;
    FD_STORE( ulong, rbh_buf, rbh_new );
    memcpy( rbh_buf+sizeof(ulong), parent_poh->uc, 32UL );
    FD_STORE( ulong, rbh_buf+sizeof(ulong)+32UL, parent_bank->f.rbh_lamports_per_sig );
    if( rbh_keep ) memcpy( rbh_buf+sizeof(ulong)+40UL, rbh_cur+sizeof(ulong), rbh_keep*40UL );
  }
  fd_sysvar_cache_restore_one( &g->sysvar_cache, &fd_sysvar_recent_block_hashes_id, g->sysvar_lamports[ 2 ], rbh_buf, sizeof(rbh_buf) );

  if( FD_UNLIKELY( !fd_sysvar_cache_clock_is_valid( &g->sysvar_cache ) ||
                   !fd_sysvar_cache_slot_hashes_is_valid( &g->sysvar_cache ) ||
                   !fd_sysvar_cache_recent_hashes_is_valid( &g->sysvar_cache ) ) ) return;

  ulong gseq = ++early->next_guess_seq;
  g->guess_seq            = gseq;
  g->parent_bank_idx      = parent_bank->idx;
  g->parent_bank_seq      = parent_bank->bank_seq;
  g->child_bank_idx       = child_bank_idx;
  g->slot                 = child_slot;
  g->parent_slot          = parent_bank->f.slot;
  g->epoch                = child_epoch;
  g->rbh_lamports_per_sig = parent_bank->f.rbh_lamports_per_sig;
  g->fee_rate_governor    = parent_bank->f.fee_rate_governor;
  g->parent_prog_written  = 0;

  b_child->guess_seq          = gseq;
  b_child->guess_verified_seq = 0UL;

  FD_COMPILER_MFENCE(); /* guess_state before publishing early->guess */
  FD_VOLATILE( early->guess ) = ( gseq<<8 ) | ( (ulong)( b_child-early->block )+1UL );
}

/* brake_next decides whether the block that is about to open runs its
   transactions early, see BRAKE_MIN */
static void
brake_next( fd_exec_early_t * early ) {
  if( FD_UNLIKELY( early->mode!=FD_EXEC_EARLY_ON ) ) return;
  ulong took = 0UL;
  ulong lost = 0UL;
  for( ulong t=0UL; t<early->tile_cnt; t++ ) {
    early_tile_shm_t const * shm = tile_shm( early, t );
    took += FD_VOLATILE_CONST( shm->took );
    lost += FD_VOLATILE_CONST( shm->lost );
  }
  ulong brake = early->brake;
  ulong t     = took-early->took0;
  ulong n     = t+lost-early->lost0;
  if( brake ) brake--; /* what comes from blocks that were braked is not judged */
  else if( n<BRAKE_MIN ) return;
  else {
    ulong bad = (ulong)( t*BRAKE_DEN<n*BRAKE_NUM );
    if( bad & early->was_bad ) brake = BRAKE_BLOCKS;
    early->was_bad = bad;
  }
  early->took0       = took;
  early->lost0       = lost;
  early->braked_cnt += (ulong)!!brake;
  FD_VOLATILE( early->brake ) = brake;
}

void
fd_exec_early_open( fd_exec_early_t * early,
                    ulong             bank_idx,
                    ulong             bank_seq ) {
  FD_TEST( !early->open );
  guess_close( early );
  early_block_t * b = block_query( early, bank_idx );
  if( FD_UNLIKELY( !b ) ) {
    /* No transaction has been parsed yet, or there was no room when the
       first one was.  Then the next one will not be the first and is
       refused. */
    b = block_new( early, bank_idx );
    if( FD_UNLIKELY( !b ) ) return;
  }
  if( FD_UNLIKELY( b->guess_seq ) ) {
    /* Opened without verification: discard any unverified cross-block guesses */
    block_reset_guesses( b );
    b->guess_seq = 0UL;
  }
  brake_next( early );
  FD_COMPILER_MFENCE();  /* the bank before open */
  FD_VOLATILE( early->open ) = ( bank_seq<<8 ) | ( (ulong)( b-early->block )+1UL );
}

void
fd_exec_early_open_bank( fd_exec_early_t * early,
                         fd_accdb_t *      accdb,
                         fd_bank_t const * bank,
                         int               is_epoch_boundary ) {
  FD_TEST( !early->open );
  guess_close( early );
  early_block_t * b = block_query( early, bank->idx );
  if( FD_UNLIKELY( !b ) ) {
    b = block_new( early, bank->idx );
    if( FD_UNLIKELY( !b ) ) return;
  }
  if( b->guess_seq ) {
    early_guess_t const * g = &early->guess_state;
    int ok = !is_epoch_boundary &&
             !g->parent_prog_written &&
             g->child_bank_idx==bank->idx &&
             g->guess_seq==b->guess_seq &&
             g->slot==bank->f.slot &&
             g->parent_slot==bank->f.parent_slot &&
             g->epoch==bank->f.epoch &&
             g->rbh_lamports_per_sig==bank->f.rbh_lamports_per_sig &&
             !memcmp( &g->fee_rate_governor, &bank->f.fee_rate_governor, sizeof(fd_fee_rate_governor_t) );
    if( FD_LIKELY( ok && accdb ) ) {
      fd_sysvar_cache_t real_sc;
      memset( &real_sc, 0, sizeof(real_sc) );
      ok = fd_sysvar_cache_restore( &real_sc, accdb, bank->accdb_fork_id ) &&
           sysvar_cache_eq( &real_sc, &g->sysvar_cache );
    } else {
      ok = 0;
    }
    if( FD_LIKELY( ok ) ) {
      b->guess_verified_seq = b->guess_seq;
      /* Reset b->low to 0 so turns start cleanly from index 0, and clear
         any guess-only ENT_BAD entries so they can still run intra-block. */
      ulong cnt = FD_VOLATILE_CONST( b->txn_cnt );
      for( ulong i=0UL; i<cnt; i++ ) {
        if( ENT_ST( b->ent[ i ].state )==ENT_BAD ) {
          b->ent[ i ].state = ENT_NONE;
          b->ent[ i ].tries = 0U;
          bit_set( b->cand, i );
        }
      }
      b->low        = 0U;
      b->commit_low = 0U;
      b->guess_low  = 0U;
      FD_ATOMIC_FETCH_AND_ADD( &b->ov_gen, 1U );
    } else {
      early->guess_mispredict_cnt++;
      block_reset_guesses( b );
      b->guess_seq = 0UL;
    }
  }
  brake_next( early );
  FD_COMPILER_MFENCE();  /* the bank & verification before open */
  FD_VOLATILE( early->open ) = ( bank->bank_seq<<8 ) | ( (ulong)( b-early->block )+1UL );
}

ulong
fd_exec_early_skip_bank( fd_exec_early_t * early,
                         ulong             bank_idx ) {
  ulong ticks = guess_close( early );
  return ticks+fd_exec_early_close_block_end( early, bank_idx );
}

ulong
fd_exec_early_close_block_end( fd_exec_early_t * early,
                               ulong             bank_idx ) {
  early_block_t * b = block_query( early, bank_idx );
  if( FD_UNLIKELY( !b ) ) return 0UL;
  ulong ticks = 0UL;
  /* Propagate parent_prog_written to any armed child guess before freeing b */
  if( FD_UNLIKELY( FD_VOLATILE_CONST( b->prog_written ) ) ) {
    memset( early->prewarm_seen, 0, sizeof(early->prewarm_seen) );
    if( early->guess_state.parent_bank_idx==bank_idx ) {
      early->guess_state.parent_prog_written = 1;
      ticks += guess_close( early );
    }
  }
  if( FD_LIKELY( early->open && ( early->open&255UL )==(ulong)( b-early->block )+1UL ) ) {
    ulong open = early->open;
    FD_VOLATILE( early->open ) = 0UL;
    FD_HW_MFENCE();  /* StoreLoad: closed before we look who is on it */
    long t0 = fd_tickcount();
    for( ulong i=0UL; i<early->tile_cnt; i++ ) {
      early_tile_shm_t * t = tile_shm( early, i );
      if( FD_UNLIKELY( FD_VOLATILE_CONST( t->on )==open ) ) FD_VOLATILE( t->stop ) = 1U;
    }
    for( ulong i=0UL; i<early->tile_cnt; i++ ) {
      early_tile_shm_t const * t = tile_shm( early, i );
      while( FD_VOLATILE_CONST( t->on )==open ) FD_SPIN_PAUSE();
    }
    FD_COMPILER_MFENCE();
    ticks += (ulong)( fd_tickcount()-t0 );
  }
  uint pw_cnt = FD_VOLATILE_CONST( b->prewarm_cnt );
  uint pw_cur = FD_VOLATILE_CONST( b->prewarm_cursor );
  if( pw_cur<pw_cnt ) {
    uint rem = pw_cnt - pw_cur;
    uint p   = FD_VOLATILE_CONST( early->prewarm_pending );
    while( p ) {
      uint next = p>rem ? p-rem : 0U;
      if( FD_LIKELY( FD_ATOMIC_CAS( &early->prewarm_pending, p, next )==p ) ) break;
      p = FD_VOLATILE_CONST( early->prewarm_pending );
    }
  }
  FD_VOLATILE( b->bank_idx ) = ULONG_MAX;
  return ticks;
}

ulong
fd_exec_early_close( fd_exec_early_t * early,
                     ulong             bank_idx ) {
  ulong ticks = 0UL;
  if( FD_UNLIKELY( ( FD_VOLATILE_CONST( early->guess ) || early->draining ) &&
                   ( early->guess_state.child_bank_idx==bank_idx || early->guess_state.parent_bank_idx==bank_idx ) ) ) {
    ticks += guess_close( early );
    early->guess_state.child_bank_idx  = ULONG_MAX;
    early->guess_state.parent_bank_idx = ULONG_MAX;
  }
  ticks += fd_exec_early_close_block_end( early, bank_idx );
  return ticks;
}

/* ============================================================================
 * Execution tile: running ahead
 * ============================================================================ */

fd_exec_early_tile_t *
fd_exec_early_tile_new( fd_exec_early_t * early,
                        ulong             tile_idx ) {
  if( FD_UNLIKELY( !early || tile_idx>=early->tile_cnt ) ) return NULL;
  /* Native code takes 47-bit addresses.  Pages are only backed once
     touched. */
  ulong  head_sz = fd_ulong_align_up( sizeof(fd_exec_early_tile_t), 4096UL );
  ulong  cmp_sz  = fd_ulong_align_up( OVERLAY_ACCT_MAX_SZ, 4096UL );
  ulong  sz      = head_sz+LOOK_OV_SZ+cmp_sz+COPY_SZ+ACCT_MAX*OWN_SZ;
  void * p       = mmap( (void *)( 0x0000280000000000UL+tile_idx*0x0000000100000000UL ), sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0 );
  if( FD_UNLIKELY( p==MAP_FAILED ) ) return NULL;
  if( FD_UNLIKELY( (ulong)p+sz>(1UL<<47) ) ) { munmap( p, sz ); return NULL; }
  fd_exec_early_tile_t * tile = p; /* all zero */
  tile->early       = early;
  tile->shm         = tile_shm( early, tile_idx );
  tile->tile_idx    = tile_idx;
  tile->look_ov     = (uchar *)p+head_sz;
  tile->ov_cmp_buf  = tile->look_ov+LOOK_OV_SZ;
  tile->copy        = tile->ov_cmp_buf+cmp_sz;
  tile->own         = tile->copy+COPY_SZ;
  tile->quiet_ticks = (long)( (double)early->quiet_ns*fd_tempo_tick_per_ns( NULL ) );
  return tile;
}

void
fd_exec_early_tile_set_memo( fd_exec_early_tile_t * tile,
                             fd_txn_memo_t *        memo,
                             ulong                  memo_cnt ) {
  tile->memo     = memo;
  tile->memo_cnt = memo_cnt;
}

fd_exec_early_metrics_t const *
fd_exec_early_metrics( fd_exec_early_tile_t const * tile ) {
  tile->shm->shm_metrics = tile->metrics;
  return &tile->metrics;
}

void
fd_exec_early_stats_sum( fd_exec_early_t const *   early,
                         fd_exec_early_metrics_t * out ) {
  memset( out, 0, sizeof(*out) );
  if( FD_UNLIKELY( !early ) ) return;
  for( ulong t=0UL; t<early->tile_cnt; t++ ) {
    early_tile_shm_t const * shm = (early_tile_shm_t const *)( early+1 )+t;
    fd_exec_early_metrics_t const * m = &shm->shm_metrics;
    for( ulong i=0UL; i<FD_EXEC_EARLY_RUN_CNT;   i++ ) out->run  [ i ] += m->run  [ i ];
    for( ulong i=0UL; i<FD_EXEC_EARLY_TURN_CNT;  i++ ) out->turn [ i ] += m->turn [ i ];
    for( ulong i=0UL; i<FD_EXEC_EARLY_SPENT_CNT; i++ ) out->spent[ i ] += m->spent[ i ];
    for( ulong i=0UL; i<FD_EXEC_EARLY_PAYER_CNT; i++ ) out->payer[ i ] += m->payer[ i ];
    out->payer_again      += m->payer_again;
    out->again            += m->again;
    out->looked           += m->looked;
    out->run_ticks        += m->run_ticks;
    out->check_ticks      += m->check_ticks;
    out->copied_bytes     += m->copied_bytes;
    out->kept_bytes       += m->kept_bytes;
    out->stale_dup        += m->stale_dup;
    out->overlay_reads    += m->overlay_reads;
    out->overlay_taken    += m->overlay_taken;
    out->gated_waits      += m->gated_waits;
    out->cross_runs       += m->cross_runs;
    out->cross_sysvar_copies += m->cross_sysvar_copies;
    out->cross_taken      += m->cross_taken;
    out->tier1_taken      += m->tier1_taken;
    out->tier3_taken      += m->tier3_taken;
    out->data_moved_taken += m->data_moved_taken;
    out->merged_taken     += m->merged_taken;
    out->pull_ahead       += m->pull_ahead;
    out->asked            += m->asked;
    out->woken            += m->woken;
  }
  out->cross_mispredict = FD_VOLATILE_CONST( early->guess_mispredict_cnt );
  out->dropped          = FD_VOLATILE_CONST( early->dropped_cnt );
  out->braked           = FD_VOLATILE_CONST( early->braked_cnt );
}

/* res_reserve returns memory for a result of sz bytes, after it has
   given up older ones as needed, or NULL. */
static early_out_t *
res_reserve( fd_exec_early_tile_t * tile,
             ulong                  sz ) {
  sz = fd_ulong_align_up( sz, 128UL );
  if( FD_UNLIKELY( sz>RES_MEM_SZ/4UL ) ) return NULL;
  /* In one piece */
  ulong at   = tile->mem_head%RES_MEM_SZ;
  int   warm = at>=RES_WARM_SZ && tile->mem_head-tile->mem_tail+sz<=at/2UL; /* there is room before the oldest */
  if( at+sz>RES_MEM_SZ || warm ) { tile->mem_head += RES_MEM_SZ-at; at = 0UL; }
  while( tile->res_head-tile->res_tail>=RES_MAX || tile->mem_head+sz-tile->mem_tail>RES_MEM_SZ ) {
    if( FD_UNLIKELY( tile->res_tail==tile->res_head ) ) { tile->mem_tail = tile->mem_head; break; }
    early_res_t * r    = &tile->shm->res[ tile->res_tail%RES_MAX ];
    ulong         kept = ( tile->res_tail<<2 ) | RES_KEPT;
    ulong         was  = FD_VOLATILE_CONST( r->state );
    if( was==kept ) was = FD_ATOMIC_CAS( &r->state, kept, ( tile->res_tail<<2 ) | RES_FREE );
    if( FD_UNLIKELY( ( was&3UL )==RES_TAKEN ) ) return NULL; /* it is being read */
    tile->res_tail++;
    tile->mem_tail = tile->res_tail<tile->res_head ? tile->shm->res[ tile->res_tail%RES_MAX ].off : tile->mem_head;
  }
  FD_COMPILER_MFENCE();
  return (early_out_t *)( tile->shm->mem+at );
}

/* track_begin has the stores to a staged account noted that has data, by
   writers that say where they store (fd_accdb_acc_own_range).  Chunks of
   small accounts are the ones of WaveState. */
static void
track_begin( fd_acc_t * acc ) {
  memset( acc->_dirty, 0, sizeof(acc->_dirty) );
  if( acc->data_len>=TRACK_SZ_MIN ) {
    acc->_dirty_shift = TRACK_SHIFT_MIN;
    while( ( acc->data_len-1UL )>>acc->_dirty_shift>=256UL ) acc->_dirty_shift++;
  } else {
    acc->_dirty_shift = fd_wavestate_chunk_shift( acc->data_len );
  }
}

/* written_chunks_of returns the chunks of an account's data that were
   stored to.  Comparing with prior_data does not tell: a store of what
   was there already has to overwrite what others write in between.  If
   it is not known, or the length changed, these are all. */
static ulong
written_chunks_of( fd_acc_t const * acc ) {
  if( !acc->data_len && !acc->prior_data_len ) return 0UL;
  if( FD_UNLIKELY( !acc->lamports || acc->data_len!=acc->prior_data_len ) ) return ~0UL;
  if( acc->data==acc->prior_data ) return 0UL;
  if( !acc->_dirty_shift ) return ~0UL;
  uint  shift = fd_wavestate_chunk_shift( acc->data_len );
  ulong mask  = 0UL;
  ulong at    = 0UL; /* where the last run ended */
  for( ulong lo, hi=0UL; fd_accdb_acc_dirty_next( acc, &lo, &hi ); ) {
    mask |= fd_wavestate_chunk_range_mask( lo, hi-lo, shift );
#if TRACK_CHECK
    FD_TEST( !memcmp( acc->data+at, acc->prior_data+at, lo-at ) );
#endif
    at = hi;
  }
#if TRACK_CHECK
  FD_TEST( !memcmp( acc->data+at, acc->prior_data+at, acc->data_len-at ) );
#else
  (void)at;
#endif
  return mask;
}

/* WaveState fills descriptors by transaction index.  Only bound accounts
   need a private write buffer, so those and bind.acct stay dense. */
static void
acct_bind( fd_exec_early_tile_t * tile,
           ulong                  i ) {
  uint       s   = tile->bind.cnt;
  fd_acc_t * acc = &tile->staged[ i ];
  acc->_writable = 1;
  acc->_own      = tile->own+(ulong)s*OWN_SZ;
  if( acc->data_len && acc->prior_data ) {
    acc->data  = acc->prior_data;
    acc->_lazy = FD_ACCDB_LAZY_UNOWN;
    track_begin( acc );
  } else {
    acc->data  = acc->_own;
    acc->_lazy = FD_ACCDB_LAZY_NONE;
  }

  fd_exec_spec_acct_t * bnd = &tile->bind.acct[ s ];
  bnd->key         = tile->key[ i ];
  bnd->staged      = acc;
  bnd->idx_in_txn  = -1;
  bnd->lamports_lo = acc->lamports;
  tile->bind.cnt = s+1U;
}

/* Binds an already-populated copy buffer was[0..data_len) into tile->bind. */
static void
acct_stage_bind( fd_exec_early_tile_t * tile,
                 ulong                  i,
                 uchar *                was,
                 ulong                  lamports,
                 int                    executable,
                 uchar const            owner[ 32UL ],
                 ulong                  data_len ) {
  fd_acc_t * acc = &tile->staged[ i ];
  memset( acc, 0, sizeof(fd_acc_t) );
  acc->lamports         = lamports;
  acc->executable       = executable;
  acc->data_len         = lamports ? data_len : 0UL;
  if( lamports ) memcpy( acc->owner, owner, 32UL );
  memcpy( acc->pubkey,      tile->key[ i ].uc, 32UL );
  memcpy( acc->prior_owner, acc->owner,        32UL );
  acc->prior_lamports   = acc->lamports;
  acc->prior_executable = acc->executable;
  acc->prior_data_len   = acc->data_len;
  acc->prior_data       = acc->lamports ? was : NULL;
  acc->_acc             = UINT_MAX;
  acc->_cidx            = UINT_MAX;
  acc->_staging         = UINT_MAX;
  acc->_rec             = FD_WAVESTATE_REC_NULL;
  acct_bind( tile, i );
}

/* acct_stage gives the run account i as it is on the bank's fork, in
   copies.  Returns the bytes copied, or ULONG_MAX if it cannot be had. */
static ulong
acct_stage( fd_exec_early_tile_t * tile,
            fd_accdb_t *           accdb,
            fd_accdb_fork_id_t     fork_id,
            ulong                  i,
            ulong                  used,
            ulong                  acct_max_sz ) {
  uchar * was = tile->copy+used;
  ulong   lamports, data_len;
  int     executable;
  uchar   owner[ 32UL ];
  ulong   lim = fd_ulong_min( acct_max_sz, COPY_SZ-used );
  if( FD_UNLIKELY( !fd_accdb_read_named( accdb, fork_id, tile->key[ i ].uc, lim, &tile->name[ i ], &lamports, &executable, owner, was, &data_len ) ) ) return ULONG_MAX;
  acct_stage_bind( tile, i, was, lamports, executable, owner, data_len );
  return lamports ? data_len : 0UL;
}

/* Records an overlay-fed account i (whose exact pre-state bytes live at
   was[0..data_len)) so result_keep saves the exact witness and
   trjitt_early_changed_ov verifies it at the turn. */
static int
ov_in_record( fd_exec_early_tile_t * tile,
              ulong                  i,
              uchar const *          was,
              ulong                  lamports,
              int                    executable,
              uchar const            owner[ 32UL ],
              ulong                  data_len,
              uchar                  is_sysvar,
              uint                   pred_idx,
              uint                   pred_tile,
              ulong                  pred_res_id ) {
  if( FD_UNLIKELY( tile->ov_in_cnt>=OVERLAY_IN_MAX ) ) return 0;
  ulong dlen = lamports ? data_len : 0UL;
  if( FD_UNLIKELY( dlen>OVERLAY_ACCT_MAX_SZ ) ) return 0;
  early_ov_in_t * ov = &tile->ov_in[ tile->ov_in_cnt ];
  ov->idx         = (ushort)i;
  ov->executable  = (uchar)( lamports ? !!executable : 0 );
  ov->is_sysvar   = is_sysvar;
  ov->data_off    = 0U;
  ov->pred_idx    = pred_idx;
  ov->pred_tile   = pred_tile;
  ov->pred_res_id = pred_res_id;
  ov->data_len    = dlen;
  ov->lamports    = lamports;
  if( lamports ) memcpy( ov->owner, owner, 32UL );
  else           memset( ov->owner, 0,     32UL );
  tile->ov_in_data[ tile->ov_in_cnt ] = dlen ? was : NULL;
  tile->ov_in_cnt++;
  tile->name[ i ] = NAME_OVERLAY;
  return 1;
}

/* Lock-free lookup of the newest uncommitted ENT_DONE predecessor
   overlay (< max_idx) for key in block b.  Copies its exact post-state
   into out_* and returns 1 on clean hit, 0 otherwise. */
static int
ov_find_latest( fd_exec_early_t *   early,
                early_block_t *     b,
                fd_pubkey_t const * key,
                ulong               max_idx,
                ulong               bank_seq,
                ulong               guess_seq,
                int                 is_guess,
                uchar *             out_data,
                ulong               data_max,
                ulong *             out_lamports,
                int *               out_executable,
                uchar               out_owner[ 32UL ],
                ulong *             out_data_len,
                uint *              out_pred_idx,
                uint *              out_pred_tile,
                ulong *             out_pred_res_id ) {
  ulong            kh   = pubkey_hash64( key );
  early_ov_ref_t * dir  = b->ov[ ov_idx_of( key ) ];
  int              have = 0;
  early_ov_ref_t   best = {0};

  for( ulong s=0UL; s<OV_SLOTS_PER; s++ ) {
    ulong seq1 = FD_VOLATILE_CONST( dir[ s ].seq );
    if( !seq1 || ( seq1&1UL ) ) continue;
    FD_COMPILER_MFENCE();
    early_ov_ref_t cand = dir[ s ];
    FD_COMPILER_MFENCE();
    if( FD_VOLATILE_CONST( dir[ s ].seq )!=seq1 ) continue;
    if( cand.key_hash!=kh || cand.idx>=max_idx ) continue;
    if( have && cand.idx<=best.idx ) continue;
    if( !is_guess && cand.is_guess && cand.bank_seq!=bank_seq ) {
      /* Cross-block guess promoted into open block: accept if verified */
      if( !b->guess_verified_seq ) continue;
    } else if( is_guess && ( !cand.is_guess || cand.bank_seq!=bank_seq ) ) {
      continue;
    } else if( !is_guess && !cand.is_guess && cand.bank_seq!=bank_seq ) {
      continue;
    }
    ulong est = FD_VOLATILE_CONST( b->ent[ cand.idx ].state );
    if( ENT_ST( est )!=ENT_DONE || ENT_TILE( est )!=cand.tile_idx || ENT_ID( est )!=cand.res_id ) continue;
    best = cand;
    have = 1;
  }
  if( !have ) return 0;

  early_tile_shm_t *  shm  = tile_shm( early, best.tile_idx );
  ulong               id   = best.res_id;
  early_res_t const * res  = &shm->res[ id%RES_MAX ];
  ulong               kept = ( id<<2 )|RES_KEPT;
  if( FD_UNLIKELY( FD_VOLATILE_CONST( res->state )!=kept ) ) return 0;
  FD_COMPILER_MFENCE();
  early_out_t const * r = (early_out_t const *)( shm->mem+FD_VOLATILE_CONST( res->off )%RES_MEM_SZ );
  ulong r_bank_seq  = FD_VOLATILE_CONST( r->bank_seq );
  ulong r_guess_seq = FD_VOLATILE_CONST( r->guess_seq );
  uchar r_is_guess  = FD_VOLATILE_CONST( r->is_guess );
  uint  r_idx       = FD_VOLATILE_CONST( r->index_in_slot );
  uint  r_store_cnt = FD_VOLATILE_CONST( r->store_cnt );
  uint  r_acct_cnt  = FD_VOLATILE_CONST( r->acct_cnt );
  uint  r_key_off   = FD_VOLATILE_CONST( r->key_off );
  uint  r_store_off = FD_VOLATILE_CONST( r->store_off );
  int   r_txn_err   = FD_VOLATILE_CONST( r->err.txn_err );
  FD_EARLY_READ_STEP( res, 0 );
  /* Its memory is used again soon after it was given up: no offset is to
     be followed that was not the result's */
  FD_COMPILER_MFENCE();
  if( FD_UNLIKELY( FD_VOLATILE_CONST( res->state )!=kept ) ) return 0;
  if( FD_UNLIKELY( r_idx!=best.idx || r_txn_err || best.store_k>=r_store_cnt ) ) return 0;
  if( is_guess ) {
    if( FD_UNLIKELY( !r_is_guess || r_guess_seq!=guess_seq ) ) return 0;
  } else {
    if( FD_UNLIKELY( (!r_is_guess && r_bank_seq!=bank_seq) || (r_is_guess && (!b->guess_verified_seq || r_guess_seq!=b->guess_verified_seq)) ) ) return 0;
  }
  uchar const * base = (uchar const *)r;
  FD_EARLY_READ_STEP( res, 1 );
  early_store_t st = *(early_store_t const *)( base+r_store_off+best.store_k*sizeof(early_store_t) );
  FD_COMPILER_MFENCE();
  if( FD_UNLIKELY( FD_VOLATILE_CONST( res->state )!=kept ) ) return 0;
  if( FD_UNLIKELY( st.idx>=r_acct_cnt || ( st.how!=STORE_DATA_ALL && st.how!=STORE_DATA_SAME_OV ) || st.data_len>OVERLAY_ACCT_MAX_SZ || st.data_len>data_max ) ) return 0;
  fd_pubkey_t const * keys = (fd_pubkey_t const *)( base+r_key_off );
  if( FD_UNLIKELY( !fd_pubkey_eq( &keys[ st.idx ], key ) ) ) return 0;

  ulong dlen = st.lamports ? st.data_len : 0UL;
  if( dlen ) memcpy( out_data, base+st.data_off, dlen );
  if( st.lamports ) memcpy( out_owner, st.owner, 32UL );
  else              memset( out_owner, 0,        32UL );
  *out_lamports   = st.lamports;
  *out_executable = st.lamports ? (int)!!st.executable : 0;
  *out_data_len   = dlen;
  if( out_pred_idx    ) *out_pred_idx    = best.idx;
  if( out_pred_tile   ) *out_pred_tile   = best.tile_idx;
  if( out_pred_res_id ) *out_pred_res_id = best.res_id;

  FD_COMPILER_MFENCE();
  if( FD_UNLIKELY( FD_VOLATILE_CONST( res->state )!=kept ) ) return 0;
  return 1;
}

/* Publishes all full-image modified accounts of result r into block b's
   uncommitted overlay directory.  If wake_later is set (after a re-run),
   marks later transactions in b->tag[acct] as suspect so chained
   dependents refresh. */
static void
ov_publish( early_block_t *     b,
            ulong               tile_idx,
            ulong               res_id,
            early_out_t const * r,
            int                 wake_later ) {
  if( FD_UNLIKELY( r->err.txn_err ) ) {
    FD_ATOMIC_FETCH_AND_ADD( &b->ov_gen, 1U );
    return;
  }
  uchar const *         base   = (uchar const *)r;
  fd_pubkey_t const *   keys   = (fd_pubkey_t const *)( base+r->key_off );
  early_store_t const * stores = (early_store_t const *)( base+r->store_off );
  uint                  my_idx = r->index_in_slot;
  ulong                 low    = FD_VOLATILE_CONST( b->low );

  for( uint k=0U; k<r->store_cnt; k++ ) {
    early_store_t const * st = &stores[ k ];
    if( ( st->how!=STORE_DATA_ALL && st->how!=STORE_DATA_SAME_OV ) || st->data_len>OVERLAY_ACCT_MAX_SZ ) continue;
    fd_pubkey_t const * key = &keys[ st->idx ];
    ulong               kh  = pubkey_hash64( key );
    early_ov_ref_t *    dir = b->ov[ ov_idx_of( key ) ];

    /* Pick a slot: own previous entry > empty/settled > oldest */
    ulong pick = ULONG_MAX;
    uint  oldest_idx = UINT_MAX;
    for( ulong s=0UL; s<OV_SLOTS_PER; s++ ) {
      ulong seq = FD_VOLATILE_CONST( dir[ s ].seq );
      if( seq&1UL ) continue;
      if( !seq ) { pick = s; break; }
      if( dir[ s ].idx==my_idx && dir[ s ].key_hash==kh ) { pick = s; break; }
      ulong est = dir[ s ].idx<FD_EXEC_EARLY_TXN_MAX ? ENT_ST( FD_VOLATILE_CONST( b->ent[ dir[ s ].idx ].state ) ) : ENT_COMMITTED;
      if( dir[ s ].idx<low || est==ENT_COMMITTED || est==ENT_TURN ) { pick = s; break; }
      if( dir[ s ].idx<oldest_idx ) { oldest_idx = dir[ s ].idx; pick = s; }
    }
    if( pick!=ULONG_MAX ) {
      ulong seq = FD_VOLATILE_CONST( dir[ pick ].seq );
      if( !( seq&1UL ) && FD_ATOMIC_CAS( &dir[ pick ].seq, seq, seq+1UL )==seq ) {
        FD_COMPILER_MFENCE();
        mark_row( &b->ov_used[ ov_idx_of( key ) ] );
        dir[ pick ].res_id   = res_id;
        dir[ pick ].key_hash = kh;
        dir[ pick ].bank_seq = r->bank_seq;
        dir[ pick ].tile_idx = (uint)tile_idx;
        dir[ pick ].store_k  = k;
        dir[ pick ].idx      = my_idx;
        dir[ pick ].is_guess = r->is_guess;
        FD_COMPILER_MFENCE();
        FD_VOLATILE( dir[ pick ].seq ) = seq+2UL;
      }
    }

    if( FD_UNLIKELY( wake_later ) ) {
      ulong * tag = b->tag[ tag_idx_of( key ) ];
      ulong   hi  = fd_ulong_min( FD_VOLATILE_CONST( b->txn_cnt ), low+TAG_SPAN );
      for( ulong j=(ulong)my_idx+1UL; j<hi; j++ ) {
        ulong w   = ( j%TAG_SPAN )/64UL;
        ulong bit = 1UL<<( j%64UL );
        if( FD_VOLATILE_CONST( tag[ w ] )&bit ) set_insert( b->suspect, j );
      }
    }
  }
  FD_ATOMIC_FETCH_AND_ADD( &b->ov_gen, 1U );
}

/* programdata_names appends the programdata accounts of the programs that
   the transaction names to key and name, as setup found them.  Returns
   how many, or ULONG_MAX if one has a version of the block's own fork:
   there is no telling which version the run saw.  If there is none now,
   there was none during the run. */
static ulong
programdata_names( fd_exec_early_tile_t * tile,
                   fd_accdb_t *           accdb,
                   fd_accdb_fork_id_t     fork_id,
                   fd_txn_out_t const *   txn_out ) {
  ulong         cnt = 0UL;
  fd_pubkey_t * key = tile->key+txn_out->accounts.cnt;
  for( ulong i=0UL; i<txn_out->accounts.cnt; i++ ) {
    fd_acc_t const * acc = txn_out->accounts.account[ i ];
    if( FD_LIKELY( !acc || !acc->prior_data || memcmp( acc->prior_owner, fd_solana_bpf_loader_upgradeable_program_id.key, 32UL ) ) ) continue;
    fd_bpf_state_t state[ 1 ];
    if( FD_UNLIKELY( fd_bpf_loader_program_get_state2( acc->prior_data, acc->prior_data_len, state )!=FD_EXECUTOR_INSTR_SUCCESS ||
                     state->discriminant!=FD_BPF_STATE_PROGRAM ) ) continue;
    key[ cnt++ ] = state->inner.program.programdata_address;
  }
  if( !cnt ) return 0UL;
  fd_accdb_names( accdb, fork_id, cnt, key, tile->name+txn_out->accounts.cnt, tile->is_own+txn_out->accounts.cnt );
  for( ulong i=0UL; i<cnt; i++ ) if( FD_UNLIKELY( tile->is_own[ txn_out->accounts.cnt+i ] ) ) return ULONG_MAX;
  return cnt;
}

/* data_stored returns whether the run may have stored to the data of
   acc.  A copy alone is not a store: fd_accdb_acc_own_range makes one
   for a store of no bytes, and marks nothing. */
static inline int
data_stored( fd_acc_t const * acc ) {
  if( acc->data==acc->prior_data ) return 0;
  if( !acc->_dirty_shift ) return 1;
  ulong lo, hi = 0UL;
  return fd_accdb_acc_dirty_next( acc, &lo, &hi );
}

/* data_how decides how the data of a changed account is kept, and sets sz
   to the bytes that takes.  Data that was not stored to is never kept as
   STORE_DATA_ALL: such a result may be taken after others wrote to the
   account (written_chunks_of names no chunk then), and all of the data
   would go over what they wrote. */
static int
data_how( fd_acc_t const * acc,
          uint *           run_cnt,
          ulong *          sz ) {
  *run_cnt = 0U;
  *sz      = 0UL;
  if( FD_UNLIKELY( !acc->lamports || !acc->data_len ) ) return STORE_DATA_ALL;
  if( !data_stored( acc ) ) {
    if( acc->data_len<=OVERLAY_SMALL_ALL_MAX ) { *sz = acc->data_len; return STORE_DATA_SAME_OV; }
    return STORE_DATA_SAME;
  }
  /* Keep overlay candidates whole.  Between the overlay and large
     account thresholds, count the run headers and padding too. */
  int large = acc->_dirty_shift>=TRACK_SHIFT_MIN && acc->data_len<=acc->prior_data_len;
  if( large || ( acc->_dirty_shift && acc->data_len>OVERLAY_ACCT_MAX_SZ && acc->data_len==acc->prior_data_len ) ) {
    for( ulong lo, hi=0UL; fd_accdb_acc_dirty_next( acc, &lo, &hi ); ) { ++*run_cnt; *sz += 8UL+fd_ulong_align_up( hi-lo, 8UL ); }
    if( large || *sz<acc->data_len ) return STORE_DATA_RUNS;
    *run_cnt = 0U;
  }
  *sz = acc->data_len;
  return STORE_DATA_ALL;
}

/* data_rooms_of finds the words of account data that may be other than
   they were when the run began, and returns how many.  seen_sz is set to
   the bytes needed for non-chunk-exact accounts (0 for WaveState-backed
   chunk-aligned accounts). */
static uint
data_rooms_of( fd_exec_early_tile_t const * tile,
               fd_accdb_t *                 accdb,
               fd_txn_out_t const *         out,
               int                          is_guess,
               early_data_room_t            room[ FD_EXEC_PAYER_DATA_ROOM_MAX ],
               ulong *                      seen_sz ) {
  fd_exec_payer_t const * p   = &tile->payer;
  uint                    cnt = 0U;
  *seen_sz = 0UL;
  if( FD_LIKELY( !p->data_room_cnt || p->track_cnt!=out->accounts.cnt ) ) return 0U;
  int const ws_on = !is_guess && fd_wavestate_attached( accdb )!=NULL;
  for( ulong i=0UL; i<p->track_cnt; i++ ) {
    uint             first = cnt;
    fd_acc_t const * acc   = p->track[ i ].acc;
    if( !p->room_bits[ i ] || i==out->accounts.nonce_idx_in_txn || out->accounts.account[ i ]!=acc ) continue;
    for( uint bits=p->room_bits[ i ]; bits; bits &= bits-1U ) {
      uint e = (uint)fd_uint_find_lsb( bits );
      fd_exec_payer_data_room_t const * r = &p->data_room[ e ];
      if( r->seen ) continue;
      if( FD_UNLIKELY( !acc->lamports || !acc->prior_lamports || !acc->prior_data || acc->data_len!=acc->prior_data_len ||
                       acc->executable!=acc->prior_executable || memcmp( acc->owner, acc->prior_owner, 32UL ) ||
                       FD_LOAD( ulong, acc->data+r->off )!=r->left ) ) continue;
      ulong left = out->err.txn_err ? r->start : r->left;
      ulong lo   = trjitt_early_least_end( r->least, r->start, left );
      ulong hi   = trjitt_early_most_end ( r->most,  r->start, left );
      if( FD_UNLIKELY( lo>hi || ( lo==r->start && hi==r->start ) ) ) continue;
      room[ cnt++ ] = (early_data_room_t){ .idx = (ushort)i, .chunk_exact = 0U, .off = r->off, .seen_off = 0U,
                                           .data_len = (uint)acc->data_len, .non_room_chunks = 0UL,
                                           .start = r->start, .least = lo, .most = hi, .left = left };
    }
    if( cnt==first ) continue;

    ulong dlen  = acc->data_len;
    uint  shift = (uint)p->track[ i ].chunk_shift;
    ulong cmask = ( 1UL << shift ) - 1UL;
    int   exact = ws_on && fd_wavestate_name_follows( tile->name[ i ] ) &&
                  dlen>0UL && dlen<=( 64UL << shift );
    ulong rooms_chunks = 0UL;
    if( exact ) {
      for( uint m=first; m<cnt; m++ ) {
        ulong off = room[ m ].off;
        if( ( off & cmask ) || ( ( off+8UL ) & cmask ) ) { exact = 0; break; }
        rooms_chunks |= fd_wavestate_chunk_range_mask( off, 8UL, shift );
      }
    }
    if( exact ) {
      ulong all_chunks = fd_wavestate_chunk_range_mask( 0UL, dlen, shift );
      ulong non_room   = all_chunks & ~rooms_chunks;
      /* Pure read-only unconstrained rooms on an unwritten account are
         validated directly by Tier 3 ((read_chunks & dirty) == 0) with
         zero early_data_room_t entries and zero prior_data bytes. */
      int ro_only = ( acc->data==acc->prior_data || !memcmp( acc->data, acc->prior_data, dlen ) );
      if( ro_only ) {
        for( uint m=first; m<cnt; m++ ) {
          if( room[ m ].least!=0UL || room[ m ].most!=ULONG_MAX || room[ m ].left!=room[ m ].start ) {
            ro_only = 0;
            break;
          }
        }
      }
      if( ro_only ) {
        cnt = first;
        continue;
      }
      for( uint m=first; m<cnt; m++ ) {
        room[ m ].chunk_exact     = 1U;
        room[ m ].non_room_chunks = non_room;
      }
    } else {
      for( uint m=first; m<cnt; m++ ) room[ m ].seen_off = (uint)*seen_sz;
      *seen_sz += fd_ulong_align_up( dlen, 8UL );
    }
  }
  return cnt;
}

/* data_moved sets the words with a room in data, which is what the run
   left of account i, to what they come to with what is there now. */
static void
data_moved( early_out_t const * r,
            early_now_t const * now,
            ulong               i,
            uchar *             data ) {
  early_data_room_t const * room = (early_data_room_t const *)( (uchar const *)r+r->data_room_off );
  for( uint m=0U; m<r->data_room_cnt; m++ ) {
    if( FD_LIKELY( room[ m ].idx!=(ushort)i ) ) continue;
    FD_STORE( ulong, data+room[ m ].off, trjitt_early_balance( room[ m ].start, room[ m ].left, now->data[ m ] ) );
  }
}

/* result_keep puts what the run left into a result.  Returns its id, or
   ULONG_MAX and a reason.  The accounts are still held. */
static ulong
result_keep( fd_exec_early_tile_t * tile,
             fd_accdb_t *           accdb,
             fd_bank_t const *      bank,
             ulong                  index_in_slot,
             fd_txn_out_t *         out,
             ulong                  pd_cnt,
             int                    is_guess,
             ulong                  guess_seq,
             int *                  why ) {
  ulong const cnt = out->accounts.cnt;

  /* Durable nonce transactions depend on the exact parent PoH as
     last_blockhash, so do not keep them from cross-block guess runs. */
  if( FD_UNLIKELY( is_guess && out->accounts.nonce_idx_in_txn!=ULONG_MAX ) ) {
    *why = FD_EXEC_EARLY_RUN_UNCOMMITTABLE;
    return ULONG_MAX;
  }

  /* Which accounts to store, and how much there is to keep */
  ushort idx [ ACCT_MAX ];
  uchar  how [ ACCT_MAX ];
  uint   runs[ ACCT_MAX ];
  ulong  store_cnt = 0UL;
  ulong  sz        = fd_ulong_align_up( sizeof(early_out_t), 8UL );
  ulong  cpi_off   = sz;
  if( FD_UNLIKELY( fd_zk_execwit_cpi_enabled ) ) sz += fd_zk_execwit_cpi_save( out, NULL );
  ulong  key_off   = sz; sz += ( cnt+pd_cnt )*sizeof(fd_pubkey_t);
  ulong  name_off  = sz; sz += ( cnt+pd_cnt )*sizeof(ulong);
  ulong  meta_off  = sz; sz += cnt*sizeof(early_acct_meta_t);
  ulong  ov_in_off = sz; sz += (ulong)tile->ov_in_cnt*sizeof(early_ov_in_t);
  ulong  ov_data_off = sz;
  for( uint m=0U; m<tile->ov_in_cnt; m++ ) sz += fd_ulong_align_up( tile->ov_in[ m ].data_len, 8UL );
  early_data_room_t data_room[ FD_EXEC_PAYER_DATA_ROOM_MAX ];
  ulong  seen_sz;
  uint   data_room_cnt = data_rooms_of( tile, accdb, out, is_guess, data_room, &seen_sz );
  ulong  data_room_off = sz; sz += data_room_cnt*sizeof(early_data_room_t);
  ulong  seen_off      = sz; sz += seen_sz;
  ulong  nonce_off = sz; sz += fd_ulong_align_up( out->accounts.nonce_rollback_data_len, 8UL );
  ulong  data_sz   = 0UL;
  if( FD_LIKELY( !out->err.txn_err ) ) {
    for( ulong i=0UL; i<cnt; i++ ) {
      if( !out->accounts.is_writable[ i ] || !out->accounts.touched[ i ] ) continue;
      fd_acc_t * acc = out->accounts.account[ i ];
      if( FD_UNLIKELY( acc->pd_write ) ) { *why = FD_EXEC_EARLY_RUN_LOADER; return ULONG_MAX; }
      if( FD_UNLIKELY( !acc->lamports ) ) { /* as fd_runtime_commit_txn */
        acc->data_len   = 0UL;
        acc->executable = 0;
        memset( acc->owner, 0, 32UL );
      }
      if( !fd_runtime_account_changed( acc ) && !out->accounts.stake_update[ i ] && !out->accounts.vote_update[ i ] ) continue;
      ulong bytes;
      idx[ store_cnt ] = (ushort)i;
      how[ store_cnt ] = (uchar)data_how( acc, &runs[ store_cnt ], &bytes );
      store_cnt++;
      data_sz += fd_ulong_align_up( bytes, 8UL );
    }
  } else if( !out->err.is_noop ) {
    ulong nonce_idx = out->accounts.nonce_idx_in_txn;
    idx[ store_cnt++ ] = (ushort)FD_FEE_PAYER_TXN_IDX;
    if( FD_UNLIKELY( nonce_idx!=ULONG_MAX && nonce_idx!=FD_FEE_PAYER_TXN_IDX ) ) idx[ store_cnt++ ] = (ushort)nonce_idx;
  }
  ulong store_off = sz; sz += store_cnt*sizeof(early_store_t);
  ulong data_off  = sz; sz += data_sz;

  ulong         id = tile->res_head;
  early_out_t * r  = res_reserve( tile, sz );
  if( FD_UNLIKELY( !r ) ) { *why = FD_EXEC_EARLY_RUN_FULL; return ULONG_MAX; }

  r->err     = out->err;
  r->details = out->details;
  r->bank_seq                    = bank->bank_seq;
  r->guess_seq                   = guess_seq;
  r->ticks                       = 0UL; /* the caller knows */
  r->index_in_slot               = (uint)index_in_slot;
  r->acct_cnt                    = (uint)cnt;
  r->pd_cnt                      = (uint)pd_cnt;
  r->store_cnt                   = (uint)store_cnt;
  r->ov_in_cnt                   = (ushort)tile->ov_in_cnt;
  r->is_guess                    = (uchar)!!is_guess;
  r->nonce_idx                   = out->accounts.nonce_idx_in_txn;
  r->nonce_rollback_data_len     = out->accounts.nonce_rollback_data_len;
  r->fee_payer_rollback_lamports = out->accounts.fee_payer_rollback_lamports;

  /* Room 0: fee payer (always present, closed against underflow/overflow). */
  fd_acc_t const * payer = out->accounts.account[ FD_FEE_PAYER_TXN_IDX ];
  int              plain = payer && !payer->prior_data_len; /* one with data is a nonce account, and has to stay as it was */
  ulong payer_post = out->err.txn_err ? out->accounts.fee_payer_rollback_lamports : ( payer ? payer->lamports : 0UL );
  r->room[ 0 ].idx        = (ushort)FD_FEE_PAYER_TXN_IDX;
  r->room[ 0 ].executable = (uchar)( plain && payer->prior_executable );
  r->room[ 0 ].start      = plain ? tile->payer.start : 0UL;
  r->room[ 0 ].least      = plain ? trjitt_early_least_end( tile->payer.least, tile->payer.start, payer_post ) : 1UL;
  r->room[ 0 ].most       = plain ? trjitt_early_most_end ( tile->payer.most,  tile->payer.start, payer_post ) : 0UL;
  memset( r->room[ 0 ].owner, 0, 32UL );
  if( FD_LIKELY( plain ) ) memcpy( r->room[ 0 ].owner, payer->prior_owner, 32UL );

  /* Rooms 1..room_cnt-1: generalized Tier-2 balance rooms for plain
     zero-data non-payer accounts (tip accounts, fee vaults, signers). */
  uchar room_cnt = 1U;
  for( ulong e=0UL; e<tile->payer.extra_cnt && room_cnt<FD_EXEC_PAYER_ROOM_MAX; e++ ) {
    fd_exec_payer_room_t const * er = &tile->payer.extra[ e ];
    if( er->txn_idx>=cnt || (ulong)er->txn_idx==out->accounts.nonce_idx_in_txn ) continue;
    fd_acc_t const * acc = out->accounts.account[ er->txn_idx ];
    if( !acc || acc->prior_data_len || acc->data_len || acc->prior_executable || acc->executable ) continue;
    ulong post = out->err.txn_err ? er->start : acc->lamports;
    ulong lo   = trjitt_early_least_end( er->least, er->start, post );
    ulong hi   = trjitt_early_most_end ( er->most,  er->start, post );
    if( lo>hi || ( lo==er->start && hi==er->start ) ) continue;
    early_room_t * dst = &r->room[ room_cnt++ ];
    dst->idx        = er->txn_idx;
    dst->executable = 0U;
    dst->start      = er->start;
    dst->least      = lo;
    dst->most       = hi;
    memcpy( dst->owner, acc->prior_owner, 32UL );
  }
  r->room_cnt = room_cnt;
  r->key_off                     = (uint)key_off;
  if( FD_UNLIKELY( key_off>cpi_off ) ) fd_zk_execwit_cpi_save( out, (uchar *)r+cpi_off );
  r->name_off                    = (uint)name_off;
  r->meta_off                    = (uint)meta_off;
  r->ov_in_off                   = (uint)ov_in_off;
  r->store_off                   = (uint)store_off;
  r->nonce_off                   = (uint)nonce_off;
  memcpy( r->is_writable,  out->accounts.is_writable,  cnt );
  memcpy( r->stake_update, out->accounts.stake_update, cnt );
  memcpy( r->vote_update,  out->accounts.vote_update,  cnt );
  uchar * base = (uchar *)r;
  memcpy( base+key_off,  tile->key,  ( cnt+pd_cnt )*sizeof(fd_pubkey_t) );
  memcpy( base+name_off, tile->name, ( cnt+pd_cnt )*sizeof(ulong)       );

  early_acct_meta_t * meta = (early_acct_meta_t *)( base+meta_off );
  int track_ok = ( tile->payer.track_cnt==cnt );
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_acc_t const * acc = out->accounts.account[ i ];
    ulong            lam = acc ? acc->prior_lamports : 0UL;
    meta[ i ].lamports     = lam;
    meta[ i ].data_len     = ( acc && lam ) ? (uint)acc->prior_data_len : 0U;
    meta[ i ].executable   = (uchar)( acc && lam && acc->prior_executable );
    meta[ i ].written_chunks = ( acc && !out->err.txn_err && out->accounts.is_writable[ i ] && out->accounts.touched[ i ] ) ? written_chunks_of( acc ) : 0UL; /* also if it left the account as it was */
    memset( meta[ i ].pad_, 0, sizeof(meta[ i ].pad_) );
    if( acc && lam ) memcpy( meta[ i ].owner, acc->prior_owner, 32UL );
    else             memset( meta[ i ].owner, 0,                32UL );
    if( FD_LIKELY( track_ok && acc && tile->payer.track[ i ].acc==acc ) ) {
      fd_exec_read_track_t const * trk = &tile->payer.track[ i ];
      meta[ i ].data_read_touched = trk->data_read_touched;
      if( FD_LIKELY( !trk->read_rest ) ) {
        /* A word it asked about has to be as it was, unless the answer
           never mattered: a room is only looked at in data_rooms_hold. */
        ulong asked = 0UL;
        for( uint bits=tile->payer.room_bits[ i ]; bits; bits &= bits-1U ) {
          uint e = (uint)fd_uint_find_lsb( bits );
          fd_exec_payer_data_room_t const * dr = &tile->payer.data_room[ e ];
          if( !dr->seen && !dr->least && dr->most==ULONG_MAX && dr->left==dr->start ) continue;
          asked |= fd_wavestate_chunk_range_mask( dr->off, 8UL, (uint)trk->chunk_shift );
        }
        meta[ i ].read_chunks = trk->read_chunks | asked;
        if( asked ) meta[ i ].data_read_touched = 1U;
      } else {
        ulong dlen  = trk->data_len;
        uint  shift = (uint)trk->chunk_shift;
        ulong cmask = ( 1UL << shift ) - 1UL;
        ulong rmask = 0UL;
        int   exact = ( dlen>0UL && dlen<=( 64UL << shift ) );
        int   any   = 0;
        for( uint bits=tile->payer.room_bits[ i ]; exact && bits; bits &= bits-1U ) {
          uint e = (uint)fd_uint_find_lsb( bits );
          fd_exec_payer_data_room_t const * dr = &tile->payer.data_room[ e ];
          if( dr->seen ) continue;
          /* Only unconstrained read-only rooms may be excluded from
             read_chunks for Tier 3; bounded or mutated rooms MUST be
             validated in data_rooms_hold. */
          ulong left = out->err.txn_err ? dr->start : dr->left;
          ulong lo   = trjitt_early_least_end( dr->least, dr->start, left );
          ulong hi   = trjitt_early_most_end ( dr->most,  dr->start, left );
          if( lo!=0UL || hi!=ULONG_MAX || left!=dr->start ) { exact = 0; break; }
          if( ( (ulong)dr->off & cmask ) || ( ( (ulong)dr->off+8UL ) & cmask ) ) { exact = 0; break; }
          any = 1;
          rmask |= fd_wavestate_chunk_range_mask( dr->off, 8UL, shift );
        }
        ulong all_chunks = dlen ? fd_wavestate_chunk_range_mask( 0UL, dlen, shift ) : 0UL;
        meta[ i ].read_chunks = ( exact && any ) ? ( trk->read_chunks | ( all_chunks & ~rmask ) )
                              : ( dlen ? ( trk->read_chunks | all_chunks ) : ~0UL );
      }
    } else {
      meta[ i ].data_read_touched = (uchar)( meta[ i ].data_len>0U );
      meta[ i ].read_chunks       = meta[ i ].data_len>0U ? ~0UL : 0UL;
    }
  }

  early_ov_in_t * ov_dst = (early_ov_in_t *)( base+ov_in_off );
  ulong ov_cur = ov_data_off;
  for( uint m=0U; m<tile->ov_in_cnt; m++ ) {
    ov_dst[ m ]          = tile->ov_in[ m ];
    ov_dst[ m ].data_off = (uint)ov_cur;
    if( ov_dst[ m ].data_len ) {
      memcpy( base+ov_cur, tile->ov_in_data[ m ], ov_dst[ m ].data_len );
      ov_cur += fd_ulong_align_up( ov_dst[ m ].data_len, 8UL );
    }
  }
  FD_TEST( ov_cur==data_room_off );

  r->data_room_cnt = data_room_cnt;
  r->data_room_off = (uint)data_room_off;
  for( uint m=0U; m<data_room_cnt; m++ ) {
    early_data_room_t * d = &data_room[ m ];
    if( d->chunk_exact ) continue;
    d->seen_off += (uint)seen_off;
    if( !m || d->idx!=data_room[ m-1U ].idx ) {
      ulong pad_at = fd_ulong_align_dn( (ulong)d->data_len, 8UL );
      if( pad_at!=d->data_len ) FD_STORE( ulong, base+d->seen_off+pad_at, 0UL );
      memcpy( base+d->seen_off, out->accounts.account[ d->idx ]->prior_data, d->data_len );
    }
  }
  if( data_room_cnt ) memcpy( base+data_room_off, data_room, data_room_cnt*sizeof(early_data_room_t) );

  memcpy( base+nonce_off, out->accounts.nonce_rollback_data, r->nonce_rollback_data_len );

  early_store_t * st = (early_store_t *)( base+store_off );
  for( ulong k=0UL; k<store_cnt; k++ ) {
    st[ k ].idx = idx[ k ];
    if( FD_UNLIKELY( out->err.txn_err ) ) continue;
    fd_acc_t const * acc = out->accounts.account[ idx[ k ] ];
    st[ k ].executable = (uchar)!!acc->executable;
    st[ k ].how        = how [ k ];
    st[ k ].run_cnt    = runs[ k ];
    st[ k ].data_off   = (uint)data_off;
    st[ k ].data_len   = acc->data_len;
    st[ k ].lamports   = acc->lamports;
    memcpy( st[ k ].owner, acc->owner, 32UL );
    if( how[ k ]==STORE_DATA_ALL || how[ k ]==STORE_DATA_SAME_OV ) {
      memcpy( base+data_off, acc->data, acc->data_len );
      data_off += fd_ulong_align_up( acc->data_len, 8UL );
    } else if( how[ k ]==STORE_DATA_RUNS ) {
      for( ulong lo, hi=0UL; fd_accdb_acc_dirty_next( acc, &lo, &hi ); ) {
        FD_STORE( uint, base+data_off,     (uint)lo      );
        FD_STORE( uint, base+data_off+4UL, (uint)(hi-lo) );
        memcpy( base+data_off+8UL, acc->data+lo, hi-lo );
        data_off += 8UL+fd_ulong_align_up( hi-lo, 8UL );
      }
    }
  }
  FD_TEST( data_off==sz );
  tile->metrics.kept_bytes += data_sz;

  early_res_t * res = &tile->shm->res[ id%RES_MAX ];
  res->off = tile->mem_head;
  tile->mem_head += fd_ulong_align_up( sz, 128UL );
  tile->res_head  = id+1UL;
  FD_COMPILER_MFENCE();  /* the result before its state */
  FD_VOLATILE( res->state ) = ( id<<2 ) | RES_KEPT;
  return id;
}

/* Returns 0=Clock, 1=SlotHashes, 2=RecentBlockhashes, or -1 otherwise. */
static inline int
pred_sysvar_idx( fd_pubkey_t const * key ) {
  if( FD_UNLIKELY( fd_pubkey_eq( key, &fd_sysvar_clock_id ) ) )               return 0;
  if( FD_UNLIKELY( fd_pubkey_eq( key, &fd_sysvar_slot_hashes_id ) ) )         return 1;
  if( FD_UNLIKELY( fd_pubkey_eq( key, &fd_sysvar_recent_block_hashes_id ) ) ) return 2;
  return -1;
}

/* Each arming publishes one immutable cache under a fresh guess_seq.
   A turn or ordinary execution can replace the runtime cache between
   polls, invalidating its synthetic bank tag even on the same tile. */
static inline void
install_guess_sysvars( fd_exec_early_tile_t * tile,
                       fd_runtime_t *         rt,
                       fd_bank_t const *      bank,
                       early_guess_t const *  guess ) {
  if( FD_LIKELY( rt->sysvar_bank_seq==bank->bank_seq && tile->sysvar_guess_seq==guess->guess_seq ) ) return;
  memcpy( rt->sysvar_cache, &guess->sysvar_cache, sizeof(fd_sysvar_cache_t) );
  rt->sysvar_bank_seq    = bank->bank_seq;
  tile->sysvar_guess_seq = guess->guess_seq;
  tile->metrics.cross_sysvar_copies++;
}

/* names_writable returns whether transaction idx itself names key as an
   account it may write to, from its account number a on, and not through
   a lookup table */
static int
names_writable( early_block_t const * b,
                ulong                 idx,
                fd_pubkey_t const *   key,
                ushort                a ) {
  early_txn_t const * p       = (early_txn_t const *)( b->mem+b->ent[ idx ].off );
  ulong               desc_at = fd_ulong_align_up( sizeof(early_txn_t)+p->payload_sz, alignof(fd_txn_t) );
  fd_txn_t const *    desc    = (fd_txn_t const *)( (uchar const *)p+desc_at );
  fd_pubkey_t const * accts   = (fd_pubkey_t const *)( (uchar const *)( p+1 )+desc->acct_addr_off );
  for( ; a<desc->acct_addr_cnt; a++ ) if( fd_pubkey_eq( &accts[ a ], key ) ) return fd_txn_is_writable( desc, a );
  return 0;
}

/* moves_before returns whether a transaction before idx that has not
   committed names key as an account it may write to */
static int
moves_before( early_block_t const * b,
              ulong                 idx,
              fd_pubkey_t const *   key ) {
  ulong const * wr = b->wr_tag[ tag_idx_of( key ) ];
  ulong         at = fd_ulong_max( FD_VOLATILE_CONST( b->commit_low ), idx>TAG_SPAN ? idx-TAG_SPAN : 0UL );
  while( at<idx ) {
    ulong bits = FD_VOLATILE_CONST( wr[ ( at%TAG_SPAN )/64UL ] )>>( at%64UL );
    if( FD_LIKELY( !bits ) ) { at = ( at|63UL )+1UL; continue; }
    at += (ulong)fd_ulong_find_lsb( bits );
    if( at>=idx ) break;
    if( ENT_ST( FD_VOLATILE_CONST( b->ent[ at ].state ) )!=ENT_COMMITTED && names_writable( b, at, key, 0 ) ) return 1;
    at++;
  }
  return 0;
}

static inline fd_pubkey_t const *
payer_of( early_block_t const * b,
          ulong                 idx ) {
  early_txn_t const * p       = (early_txn_t const *)( b->mem+b->ent[ idx ].off );
  ulong               desc_at = fd_ulong_align_up( sizeof(early_txn_t)+p->payload_sz, alignof(fd_txn_t) );
  fd_txn_t const *    desc    = (fd_txn_t const *)( (uchar const *)p+desc_at );
  return (fd_pubkey_t const *)( (uchar const *)( p+1 )+desc->acct_addr_off );
}

/* payer_fees returns what the transactions in [from,idx) that have not
   committed take from the fee payer of transaction idx, if all they do
   to its balance is to pay their fee: nearly always so if they fail, and
   often if not.  ULONG_MAX if there is no telling. */
static ulong
payer_fees( early_block_t const * b,
            ulong                 idx,
            ulong                 from ) {
  uint at = b->hint[ idx ].payer;
  if( FD_LIKELY( (ulong)at<=from ) ) return 0UL;
  fd_pubkey_t const * payer = payer_of( b, idx );
  ulong               sum   = 0UL;
  for( ulong left=PAYER_STEP_MAX; (ulong)at>from; left-- ) {
    if( FD_UNLIKELY( !left ) ) return ULONG_MAX;
    ulong j = (ulong)at-1UL;
    at = b->hint[ j ].payer;
    if( FD_UNLIKELY( !fd_pubkey_eq( payer_of( b, j ), payer ) ) ) continue;
    if( ENT_ST( FD_VOLATILE_CONST( b->ent[ j ].state ) )==ENT_COMMITTED ) break; /* and so have all before it with this payer */
    if( FD_UNLIKELY( b->hint[ j ].fee==UINT_MAX ) ) return ULONG_MAX;
    sum += b->hint[ j ].fee;
  }
  return sum;
}

/* payer_after gives the run the balance that its fee payer will have at
   the turn, as far as that can be told now: what is staged, less the
   fees of the transactions in [from,idx) that are not in it.  Whoever
   sees the balance then sees the right one, if they do not do more than
   to pay.  It is kept as an account that was read from another run is
   (ov_in): the turn compares it with what is there, so a wrong guess
   costs the run and nothing else.  noted is whether the staged payer is
   the last of ov_in already. */
static void
payer_after( fd_exec_early_tile_t * tile,
             early_block_t const *  b,
             ulong                  idx,
             ulong                  from,
             int                    noted ) {
  fd_acc_t * acc = &tile->staged[ FD_FEE_PAYER_TXN_IDX ];
  if( FD_UNLIKELY( acc->data_len || !acc->lamports ) ) return; /* a nonce account */
  ulong fees = payer_fees( b, idx, from );
  if( FD_LIKELY( !fees || fees>=acc->lamports ) ) return;
  ulong left = acc->lamports-fees;
  if( !noted && FD_UNLIKELY( !ov_in_record( tile, FD_FEE_PAYER_TXN_IDX, NULL, left, acc->executable, acc->owner, 0UL, 0U, UINT_MAX, 0U, 0UL ) ) ) return;
  early_ov_in_t * ov = &tile->ov_in[ tile->ov_in_cnt-1U ];
  ov->is_sysvar = OV_IN_PAYER;
  ov->lamports  = left;
  ov->pred_idx  = UINT_MAX;
  acc->lamports = acc->prior_lamports = left;
  tile->bind.acct[ tile->bind.cnt-1U ].lamports_lo = left;
}

/* early_run_once executes the transaction on what is there now (with
   uncommitted predecessor overlays when b!=NULL, and predicted next-slot
   sysvars when guess!=NULL).  Returns the id of its result, or ULONG_MAX
   and why there is none: RUN_CNT if it has to be run again with
   show_payer (see fd_exec_payer.h).  Leaves nothing acquired. */
static ulong
early_run_once( fd_exec_early_tile_t * tile,
                fd_runtime_t *         rt,
                fd_bank_t *            bank,
                early_block_t *        b,
                early_guess_t const *  guess,
                fd_txn_in_t const *    in,
                fd_txn_out_t *         out,
                uint                   show_mask,
                int *                  why ) {
  fd_txn_t const *   txn      = TXN( in->txn );
  fd_accdb_fork_id_t fork_id  = bank->accdb_fork_id;
  int                is_guess = guess!=NULL;

  if( FD_UNLIKELY( is_guess ) ) {
    install_guess_sysvars( tile, rt, bank, guess );
  } else {
    tile->sysvar_guess_seq = 0UL;
    fd_runtime_sysvar_cache_refresh( rt, bank );
  }

  /* All accounts it names, as fd_executor_setup_accounts_for_txn has them */
  ulong cnt = txn->acct_addr_cnt;
  *why = FD_EXEC_EARLY_RUN_LOOKUP;
  if( FD_UNLIKELY( cnt+txn->addr_table_adtl_cnt>MAX_TX_ACCOUNT_LOCKS ) ) return ULONG_MAX;
  memcpy( tile->key, in->txn->payload+txn->acct_addr_off, cnt*sizeof(fd_pubkey_t) );
  fd_txn_in_t in2 = *in;
  if( txn->addr_table_adtl_cnt ) {
    __typeof__(rt->metrics) metrics = rt->metrics; /* these count transactions */
    int err = fd_executor_resolve_aluts( rt, bank, in, fd_type_pun( tile->key+cnt ) );
    rt->metrics = metrics;
    if( FD_UNLIKELY( err!=FD_RUNTIME_EXECUTE_SUCCESS ) ) return ULONG_MAX;
    in2.resolved_alt = tile->key+cnt;
    cnt += txn->addr_table_adtl_cnt;
  }
  *why = FD_EXEC_EARLY_RUN_LOADER;
  for( ulong i=0UL; i<cnt; i++ ) {
    if( FD_UNLIKELY( fd_pubkey_eq( &tile->key[ i ], &fd_solana_bpf_loader_upgradeable_program_id ) ||
                     fd_pubkey_eq( &tile->key[ i ], &fd_solana_bpf_loader_v4_program_id ) ) ) return ULONG_MAX;
    if( FD_UNLIKELY( is_guess &&
                     ( fd_pubkey_eq( &tile->key[ i ], &fd_sysvar_slot_history_id ) ||
                       fd_pubkey_eq( &tile->key[ i ], &fd_sysvar_incinerator_id ) ||
                       fd_pubkey_eq( &tile->key[ i ], &fd_sysvar_recent_block_hashes_id ) ) ) ) return ULONG_MAX;
  }

  /* Stage accounts: predicted sysvars (cross-block), uncommitted
     predecessor overlays (intra-block wavefront chaining), WaveState
     zero-copy CoW bindings (for active-fork runs, avoiding eager
     copies of read-only and untouched writable accounts), and own-fork
     accdb copies for any uncached fallback accounts. */
  *why = FD_EXEC_EARLY_RUN_COPY;
  ulong ws_mask = 0UL;
  if( FD_LIKELY( !is_guess && fd_wavestate_attached( rt->accdb ) ) ) {
    /* A single hazard batch holds at most 64 accounts.  Resolve any
       remaining keys together with the misses. */
    ws_mask = fd_wavestate_stage_batch( rt->accdb, fork_id, fd_ulong_min( cnt, 64UL ), tile->key, NULL,
                                        tile->name, tile->is_own, tile->staged, NULL, 0UL );
    if( FD_UNLIKELY( (ulong)fd_ulong_popcnt( ws_mask )!=cnt ) ) {
      fd_pubkey_t miss_key[ MAX_TX_ACCOUNT_LOCKS ];
      ulong       miss_idx[ MAX_TX_ACCOUNT_LOCKS ];
      ulong       miss_nam[ MAX_TX_ACCOUNT_LOCKS ];
      uchar       miss_own[ MAX_TX_ACCOUNT_LOCKS ];
      ulong       miss_cnt = 0UL;
      for( ulong i=0UL; i<cnt; i++ ) {
        if( i>=64UL || !( ( ws_mask>>i ) & 1UL ) ) {
          miss_key[ miss_cnt ] = tile->key[ i ];
          miss_idx[ miss_cnt ] = i;
          miss_cnt++;
        }
      }
      fd_accdb_names( rt->accdb, fork_id, miss_cnt, miss_key, miss_nam, miss_own );
      for( ulong k=0UL; k<miss_cnt; k++ ) {
        tile->name  [ miss_idx[ k ] ] = miss_nam[ k ];
        tile->is_own[ miss_idx[ k ] ] = miss_own[ k ];
      }
    }
  } else {
    fd_accdb_names( rt->accdb, fork_id, cnt, tile->key, tile->name, tile->is_own );
  }
  tile->bind.cnt              = 0U;
  tile->bind.bound_cnt        = 0U;
  tile->bind.vm_only          = 0;
  tile->bind.instr_token_kind = FD_EXEC_TOKEN_KIND_NONE;
  tile->bind.use_fork         = 1;
  tile->bind.fork_id          = bank->parent_accdb_fork_id;
  tile->bind.stop             = &tile->shm->stop;
  tile->bind.stopped          = 0;
  tile->ov_in_cnt             = 0U;

  ulong used = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    if( FD_UNLIKELY( FD_VOLATILE_CONST( tile->shm->stop ) ) ) { *why = FD_EXEC_EARLY_RUN_STOPPED; goto stage_fail; }

    /* 1. Cross-block predicted sysvar account explicitly named by txn */
    if( FD_UNLIKELY( is_guess ) ) {
      int ps = pred_sysvar_idx( &tile->key[ i ] );
      if( FD_UNLIKELY( ps>=0 ) ) {
        ulong         ssz = 0UL;
        uchar const * sd  = fd_sysvar_cache_data_query( &guess->sysvar_cache, tile->key[ i ].uc, &ssz );
        if( FD_UNLIKELY( !sd || ssz>COPY_SZ-used ) ) goto stage_fail;
        uchar * was = tile->copy+used;
        memcpy( was, sd, ssz );
        if( FD_UNLIKELY( !ov_in_record( tile, i, was, guess->sysvar_lamports[ ps ], guess->sysvar_exec[ ps ], guess->sysvar_owner[ ps ], ssz, 1U, UINT_MAX, 0U, 0UL ) ) ) goto stage_fail;
        acct_stage_bind( tile, i, was, guess->sysvar_lamports[ ps ], guess->sysvar_exec[ ps ], guess->sysvar_owner[ ps ], ssz );
        used += fd_ulong_align_up( ssz, 64UL );
        continue;
      }
    }

    /* 2. Uncommitted predecessor overlay from an earlier ENT_DONE tx */
    if( FD_LIKELY( b && tile->early->mode!=FD_EXEC_EARLY_SELF && tile->ov_in_cnt<OVERLAY_IN_MAX ) ) {
      uchar * was = tile->copy+used;
      ulong   ov_lam, ov_dlen, pred_res_id;
      int     ov_exe;
      uint    pred_idx, pred_tile;
      uchar   ov_own[ 32UL ];
      if( ov_find_latest( tile->early, b, &tile->key[ i ], in->index_in_slot, bank->bank_seq,
                          is_guess ? guess->guess_seq : 0UL, is_guess,
                          was, fd_ulong_min( OVERLAY_ACCT_MAX_SZ, COPY_SZ-used ),
                          &ov_lam, &ov_exe, ov_own, &ov_dlen,
                          &pred_idx, &pred_tile, &pred_res_id ) ) {
        /* Keep any staged WaveState descriptor until the witness fits. */
        if( FD_LIKELY( ov_in_record( tile, i, was, ov_lam, ov_exe, ov_own, ov_dlen, 0U, pred_idx, pred_tile, pred_res_id ) ) ) {
          acct_stage_bind( tile, i, was, ov_lam, ov_exe, ov_own, ov_dlen );
          tile->metrics.overlay_reads++;
          used += fd_ulong_align_up( ov_dlen, 64UL );
          if( !i ) payer_after( tile, b, in->index_in_slot, (ulong)pred_idx+1UL, 1 );
          continue;
        }
      }
    }

    /* 3. WaveState zero-copy binding (CoW-on-first-store: 0 bytes copied
       for read-only and untouched writable accounts). */
    if( FD_LIKELY( i<64UL && ( ( ws_mask>>i ) & 1UL ) ) ) {
      acct_bind( tile, i );
      if( !i && b ) payer_after( tile, b, in->index_in_slot, 0UL, 0 );
      continue;
    }

    /* 4. Account modified on fork_id (not cached in WaveState): copy lock-free from accdb.
       For cross-block guess runs, fork_id is parent_bank's fork whose
       NAME_OWN low bits will clear once child_bank opens (and parent may
       still overwrite in place before freezing), so record it as an
       exact-content overlay witness! */
    if( !tile->is_own[ i ] && !( !i && b && payer_fees( b, in->index_in_slot, 0UL ) ) ) continue;
    ulong sz = acct_stage( tile, rt->accdb, fork_id, i, used, SPEC_COPY_ACCT_MAX_SZ );
    if( FD_UNLIKELY( sz==ULONG_MAX ) ) goto stage_fail;
    if( FD_UNLIKELY( is_guess ) ) {
      fd_acc_t const * acc = &tile->staged[ i ];
      if( FD_UNLIKELY( !ov_in_record( tile, i, tile->copy+used, acc->prior_lamports, acc->prior_executable, acc->prior_owner, acc->prior_data_len, 0U, UINT_MAX, 0U, 0UL ) ) ) goto stage_fail;
    }
    if( !i && b ) payer_after( tile, b, in->index_in_slot, 0UL, is_guess );
    used += fd_ulong_align_up( sz, 64UL );
  }
  if( FD_UNLIKELY( FD_VOLATILE_CONST( tile->shm->stop ) ) ) { *why = FD_EXEC_EARLY_RUN_STOPPED; goto stage_fail; }
  tile->metrics.copied_bytes += used;

  /* The turn needs it even if this result does not hold */
  fd_executor_txn_memo_hash( &in->txn, &in->memo, 1UL );

  __typeof__(rt->metrics) metrics = rt->metrics; /* these count transactions */
  fd_txncache_t * saved_status_cache = rt->status_cache;
  if( FD_UNLIKELY( is_guess ) ) rt->status_cache = NULL; /* re-queried on child fork at fd_exec_early_execute */
  out->err.is_committable = 1;
  fd_exec_spec_tls_bind = &tile->bind;
  fd_exec_payer_begin_mask( &tile->payer, show_mask );
  tile->payer.ws_chunks_ok   = (uchar)( !is_guess && fd_wavestate_attached( rt->accdb )!=NULL );
  tile->payer.lazy_min_shift = 13U; /* arm VM LAZY_READ only on writable accounts >= 8 KiB */
  if( FD_LIKELY( b && !is_guess ) ) {
    /* Of the plain accounts, those that no transaction before may change */
    for( uint s=0U; s<tile->bind.cnt; s++ ) {
      fd_acc_t const * acc = tile->bind.acct[ s ].staged;
      ulong            i   = (ulong)( acc-tile->staged );
      if( i>=txn->acct_addr_cnt || acc->data_len ) continue; /* nobody notes who may write to one of a lookup table */
      if( !moves_before( b, in->index_in_slot, &tile->key[ i ] ) ) tile->payer.still[ i/64UL ] |= 1UL<<( i%64UL );
    }
  }
  fd_runtime_prepare_and_execute_txn( rt, bank, &in2, out );
  fd_exec_payer_end();
  fd_exec_spec_tls_bind = NULL;
  rt->status_cache = saved_status_cache;
  if( FD_UNLIKELY( is_guess && saved_status_cache && out->accounts.is_setup && out->err.is_committable && out->accounts.nonce_idx_in_txn==ULONG_MAX ) ) {
    fd_executor_txn_msg_hash( &in2, &out->details.blake_txn_msg_hash );
  }
  rt->metrics = metrics;

  ulong id = ULONG_MAX;
  *why = FD_EXEC_EARLY_RUN_UNCOMMITTABLE;
  if( FD_UNLIKELY( tile->bind.stopped ) ) {
    *why = FD_EXEC_EARLY_RUN_STOPPED;
  } else if( FD_UNLIKELY( tile->payer.fault ) ) {
    *why = FD_EXEC_EARLY_RUN_CNT;
  } else if( FD_LIKELY( out->accounts.is_setup && out->err.is_committable ) ) {
    ulong pd_cnt = programdata_names( tile, rt->accdb, fork_id, out );
    if( FD_UNLIKELY( pd_cnt!=ULONG_MAX && is_guess && txn->transaction_version==FD_TXN_V0 && txn->addr_table_lookup_cnt ) ) {
      /* Append lookup table accounts to the verified key/name list so
         any late parent-slot write to an ALT invalidates this guess. */
      ulong alt_cnt = txn->addr_table_lookup_cnt;
      if( FD_UNLIKELY( out->accounts.cnt+pd_cnt+alt_cnt>2UL*ACCT_MAX ) ) {
        pd_cnt = ULONG_MAX;
      } else {
        fd_txn_acct_addr_lut_t const * luts = fd_txn_get_address_tables_const( txn );
        fd_pubkey_t * alt_keys = tile->key+out->accounts.cnt+pd_cnt;
        for( ulong a=0UL; a<alt_cnt; a++ ) alt_keys[ a ] = FD_LOAD( fd_pubkey_t, in->txn->payload+luts[ a ].addr_off );
        fd_accdb_names( rt->accdb, fork_id, alt_cnt, alt_keys,
                        tile->name+out->accounts.cnt+pd_cnt, tile->is_own+out->accounts.cnt+pd_cnt );
        for( ulong a=0UL; a<alt_cnt; a++ ) {
          if( FD_UNLIKELY( tile->is_own[ out->accounts.cnt+pd_cnt+a ] ) ) { pd_cnt = ULONG_MAX; break; }
        }
        if( FD_LIKELY( pd_cnt!=ULONG_MAX ) ) pd_cnt += alt_cnt;
      }
    }
    if( FD_LIKELY( pd_cnt!=ULONG_MAX ) ) id = result_keep( tile, rt->accdb, bank, in->index_in_slot, out, pd_cnt, is_guess, is_guess ? guess->guess_seq : 0UL, why );
    else                                 *why = FD_EXEC_EARLY_RUN_LOADER;
  }

  if( FD_LIKELY( out->accounts.is_setup ) ) {
    fd_accdb_release_ab( rt->accdb, rt->accounts.account_cnt, rt->accounts.account, rt->accounts.executable_cnt, rt->accounts.executable );
  }
  if( FD_LIKELY( ws_mask ) ) fd_wavestate_unstage( rt->accdb );
  rt->accounts.account_cnt    = 0UL;
  rt->accounts.executable_cnt = 0UL;
  out->accounts.is_setup      = 0;
  return id;

stage_fail:
  if( FD_LIKELY( ws_mask ) ) fd_wavestate_unstage( rt->accdb );
  return ULONG_MAX;
}

/* early_run is early_run_once, twice if need be. */
static ulong
early_run( fd_exec_early_tile_t * tile,
           fd_runtime_t *         rt,
           fd_bank_t *            bank,
           early_block_t *        b,
           early_guess_t const *  guess,
           fd_txn_in_t const *    in,
           fd_txn_out_t *         out,
           int *                  why ) {
  uint  prog      = ( b && in->index_in_slot<FD_EXEC_EARLY_TXN_MAX ) ? b->hint[ in->index_in_slot ].prog : 0U;
  uint  pred_mask = ( tile->early->mode!=FD_EXEC_EARLY_SELF ) ? pshow_predict( tile->early, prog ) : 0U;
  uint  show_mask = pred_mask;
  uint  saw_fault = 0U;
  ulong id        = early_run_once( tile, rt, bank, b, guess, in, out, show_mask, why );
  for( int retry=0; retry<2 && FD_UNLIKELY( *why==FD_EXEC_EARLY_RUN_CNT ); retry++ ) {
    tile->metrics.payer_again++;
    uint fm = tile->payer.fault_mask;
    saw_fault |= fm ? fm : ~0U;
    show_mask |= ( retry==1 || !fm ) ? ~0U : fm;
    id = early_run_once( tile, rt, bank, b, guess, in, out, show_mask, why );
  }
  saw_fault |= tile->payer.fault_mask; /* also if the program went on */
  if( FD_LIKELY( prog && tile->early->mode!=FD_EXEC_EARLY_SELF && ( !pred_mask || saw_fault ) &&
                 *why!=FD_EXEC_EARLY_RUN_STOPPED && *why!=FD_EXEC_EARLY_RUN_COPY && *why!=FD_EXEC_EARLY_RUN_LOOKUP ) ) {
    pshow_record( tile->early, prog, pred_mask | saw_fault );
  }
  FD_TEST( *why!=FD_EXEC_EARLY_RUN_CNT );
  if( FD_LIKELY( id!=ULONG_MAX ) ) {
    int seen = tile->payer.seen;
    tile->metrics.payer[ !seen                             ? FD_EXEC_EARLY_PAYER_UNSEEN  :
                         seen & FD_EXEC_PAYER_SEEN_PROGRAM ? FD_EXEC_EARLY_PAYER_PROGRAM : /* made again for that, whoever else looked */
                         fd_uint_find_lsb( (uint)seen )+1 ]++;
  }
  return id;
}

static void
txn_unpack( fd_exec_early_tile_t * tile,
            early_block_t const *  b,
            ulong                  index_in_slot ) {
  early_txn_t const * p = (early_txn_t const *)( b->mem+b->ent[ index_in_slot ].off );
  ulong desc_at = fd_ulong_align_up( sizeof(early_txn_t)+p->payload_sz, alignof(fd_txn_t) );
  memcpy( tile->txn.payload,     p+1,                     p->payload_sz   );
  memcpy( &tile->txn.payload_sz, p->meta,                 sizeof(p->meta) );
  memcpy( TXN( &tile->txn ),     (uchar const *)p+desc_at, p->desc_sz     );
  tile->txn_in.txn           = &tile->txn;
  tile->txn_in.index_in_slot = index_in_slot;
  tile->txn_in.memo          = (fd_txn_memo_ref_t){0};
  if( FD_LIKELY( p->memo_seq && p->memo_idx<tile->memo_cnt ) ) tile->txn_in.memo = (fd_txn_memo_ref_t){ .memo=tile->memo+p->memo_idx, .seq=p->memo_seq };
}

/* Exact byte-for-byte comparison of overlay witness ov against either
   committed accdb (always when at_turn!=0) or the newest uncommitted
   predecessor overlay in b (when at_turn==0 during find_suspect).  If it
   does not, *out_dirty has the chunks of its data that differ from what
   the run was given (all if it is not known), and *out_name is the name
   of the version that was compared, or FD_ACCDB_NAME_NONE if that was not
   a committed one. */
static int
ov_witness_matches( fd_exec_early_tile_t * tile,
                    fd_accdb_t *           accdb,
                    fd_accdb_fork_id_t     fork_id,
                    early_block_t *        b,
                    early_out_t const *    r,
                    early_ov_in_t const *  ov,
                    fd_pubkey_t const *    key,
                    int                    at_turn,
                    ulong *                out_name,
                    ulong *                out_dirty ) {
  *out_name  = FD_ACCDB_NAME_NONE;
  *out_dirty = ~0UL;
  uchar const * expected_data = (uchar const *)r+ov->data_off;
  ulong         lamports, data_len;
  int           executable;
  uchar         owner[ 32UL ];

  int  got_ov = 0;
  uint pred   = 0U;
  if( !at_turn && b ) {
    /* Fast O(1) chain check: if our exact uncommitted producer is still
       ENT_DONE with the same (tile, res_id), its overlay post-state has
       not changed and we should not churn before it commits. */
    if( ov->pred_idx<r->index_in_slot && ov->pred_idx<FD_EXEC_EARLY_TXN_MAX ) {
      ulong pst = FD_VOLATILE_CONST( b->ent[ ov->pred_idx ].state );
      if( ENT_ST( pst )==ENT_DONE && ENT_TILE( pst )==ov->pred_tile && ENT_ID( pst )==ov->pred_res_id ) {
        return 1;
      }
    }
    got_ov = ov_find_latest( tile->early, b, key, r->index_in_slot, r->bank_seq,
                             r->guess_seq, r->is_guess,
                             tile->ov_cmp_buf, ov->data_len,
                             &lamports, &executable, owner, &data_len,
                             &pred, NULL, NULL );
  }
  if( !got_ov ) {
    if( FD_UNLIKELY( !fd_accdb_read_named( accdb, fork_id, key->uc, ov->data_len, out_name, &lamports, &executable, owner, tile->ov_cmp_buf, &data_len ) ) ) return 0;
  }

  if( ov->is_sysvar==OV_IN_PAYER && !at_turn && b ) {
    /* Is it what would be predicted now? */
    ulong fees = payer_fees( b, r->index_in_slot, got_ov ? (ulong)pred+1UL : 0UL );
    if( FD_LIKELY( fees<lamports ) ) lamports -= fees;
  }

  int same_data = data_len==ov->data_len && ( !data_len || !memcmp( tile->ov_cmp_buf, expected_data, data_len ) );
  if( same_data ) *out_dirty = 0UL;
  else if( FD_LIKELY( lamports && data_len==ov->data_len && !ov->is_sysvar ) ) { /* who asks for a sysvar does not say what it read of it */
    uint shift = fd_wavestate_chunk_shift( data_len );
    *out_dirty = 0UL;
    for( ulong c=0UL; c<64UL && ( c<<shift )<data_len; c++ ) {
      ulong lo = c<<shift;
      ulong hi = c==63UL ? data_len : fd_ulong_min( lo+( 1UL<<shift ), data_len );
      if( memcmp( tile->ov_cmp_buf+lo, expected_data+lo, hi-lo ) ) *out_dirty |= 1UL<<c;
    }
  }

  if( lamports!=ov->lamports ) return 0;
  if( !lamports ) return 1; /* closed/absent accounts have zero data/owner/exec */
  if( !!executable!=!!ov->executable || data_len!=ov->data_len ) return 0;
  if( memcmp( owner, ov->owner, 32UL ) ) return 0;
  return same_data;
}

/* names_get returns the names of the accounts of transaction idx */
static inline early_name_t const *
names_get( early_block_t const * b,
           ulong                 idx,
           ulong *               cnt ) {
  early_txn_t const * p = (early_txn_t const *)( b->mem+b->ent[ idx ].off );
  *cnt = p->name_cnt;
  return (early_name_t const *)( (uchar const *)p+p->name_off );
}

static inline ulong
before_idx( uint before ) {
  return (ulong)( before>>(32-NAME_IDX_BITS) );
}

static inline early_name_t *
before_name( early_block_t * b,
             uint            before ) {
  return (early_name_t *)( b->mem+16UL*( before&( ( 1U<<(32-NAME_IDX_BITS) )-1U ) ) );
}

/* change_met notes that the result of transaction idx met a change of
   its account a at its turn, and whether that made it stale */
static void
change_met( fd_exec_early_t *   early,
            early_block_t *     b,
            ulong               idx,
            ulong               a,
            fd_pubkey_t const * key,
            int                 stale ) {
  if( !early->park ) { wprob_record( early, key, stale ); return; }
  if( FD_UNLIKELY( !b ) ) return;
  ulong cnt;
  early_name_t const * name = names_get( b, idx, &cnt );
  if( FD_UNLIKELY( a>=cnt ) ) return;
  uint at = FD_VOLATILE_CONST( name[ a ].before );
  while( at && before_name( b, at )->name!=( name[ a ].name|1UL ) ) at = FD_VOLATILE_CONST( before_name( b, at )->before );
  if( FD_LIKELY( at ) ) pwrote_record( early, name[ a ].name, b->hint[ before_idx( at ) ].prog, stale );
}

/* data_rooms_hold returns whether account i, whose data changed, has
   words with a room, each has now a value in it, and all else of the
   account is as the run found it.  The words are left in now.  When
   chunk_exact==1, validates in O(1) using WaveState dirty_chunks_since
   and lock-free 8-byte word reads with zero prior_data copy or full
   account scan; otherwise falls back to fd_accdb_read_named +
   trjitt_early_differ_rest. */
static int
data_rooms_hold( fd_exec_early_tile_t *    tile,
                 fd_accdb_t *              accdb,
                 fd_accdb_fork_id_t        fork_id,
                 early_out_t const *       r,
                 ulong                     i,
                 fd_pubkey_t const *       key,
                 early_acct_meta_t const * am,
                 ulong                     got_name,
                 ulong                     got_lamports,
                 int                       got_executable,
                 uchar const               got_owner[ 32UL ],
                 ulong                     got_data_len,
                 ulong                     dirty_chunks_since,
                 early_now_t *             now ) {
  early_data_room_t const * room = (early_data_room_t const *)( (uchar const *)r+r->data_room_off );
  uint m0 = 0U;
  while( m0<r->data_room_cnt && room[ m0 ].idx!=(ushort)i ) m0++;
  if( FD_LIKELY( m0==r->data_room_cnt ) ) return 0;

  if( FD_LIKELY( room[ m0 ].chunk_exact ) ) {
    if( FD_UNLIKELY( !got_lamports || got_lamports!=am->lamports || got_data_len!=(ulong)room[ m0 ].data_len ||
                     !!got_executable!=!!am->executable || memcmp( got_owner, am->owner, 32UL ) ) ) return 0;
    if( FD_UNLIKELY( ( room[ m0 ].non_room_chunks & dirty_chunks_since )!=0UL ) ) return 0;
    uint  offs[ FD_EXEC_PAYER_DATA_ROOM_MAX ];
    ulong vals[ FD_EXEC_PAYER_DATA_ROOM_MAX ];
    ulong wcnt = 0UL;
    for( uint m=m0; m<r->data_room_cnt && room[ m ].idx==(ushort)i; m++ ) offs[ wcnt++ ] = room[ m ].off;
    if( FD_UNLIKELY( !fd_wavestate_read_words( accdb, fork_id, got_name, got_data_len, offs, vals, wcnt ) ) ) {
      ulong n2, lam2, dlen2;
      int   ex2;
      uchar own2[ 32UL ];
      if( FD_UNLIKELY( !fd_accdb_read_named( accdb, fork_id, key->uc, room[ m0 ].data_len, &n2, &lam2, &ex2, own2, tile->ov_cmp_buf, &dlen2 ) ) ) return 0;
      if( FD_UNLIKELY( n2!=got_name || !lam2 || lam2!=am->lamports || dlen2!=got_data_len || !!ex2!=!!am->executable || memcmp( own2, am->owner, 32UL ) ) ) return 0;
      for( ulong k=0UL; k<wcnt; k++ ) vals[ k ] = FD_LOAD( ulong, tile->ov_cmp_buf+offs[ k ] );
    }
    for( ulong k=0UL; k<wcnt; k++ ) {
      early_data_room_t const * rm = &room[ m0+(uint)k ];
      if( FD_UNLIKELY( !trjitt_early_room_ok( rm->least, rm->most, vals[ k ] ) ) ) return 0;
      now->data[ m0+(uint)k ] = vals[ k ];
    }
    return 1;
  }

  ulong name, lamports, data_len;
  int   executable;
  uchar owner[ 32UL ];
  if( FD_UNLIKELY( !fd_accdb_read_named( accdb, fork_id, key->uc, room[ m0 ].data_len, &name, &lamports, &executable, owner, tile->ov_cmp_buf, &data_len ) ) ) return 0;
  if( FD_UNLIKELY( !lamports || lamports!=am->lamports || data_len!=(ulong)room[ m0 ].data_len || !!executable!=!!am->executable || memcmp( owner, am->owner, 32UL ) ) ) return 0;

  ulong words = fd_ulong_align_up( data_len, 8UL )/8UL;
  memset( tile->ov_cmp_buf+data_len, 0, 8UL*words-data_len );
  ulong mask[ FD_EXEC_PAYER_DATA_ACCT_MAX/8UL ];
  memset( mask, 0, 8UL*words );
  for( uint m=m0; m<r->data_room_cnt && room[ m ].idx==(ushort)i; m++ ) {
    ulong off = room[ m ].off;
    for( ulong w=off>>3; w<=(off+7UL)>>3; w++ ) mask[ w ] |= trjitt_early_window_mask( off, w );
  }
  if( trjitt_early_differ_rest( fd_type_pun_const( (uchar const *)r+room[ m0 ].seen_off ), fd_type_pun_const( tile->ov_cmp_buf ), mask, words, 0UL )!=ULONG_MAX ) return 0;
  for( uint m=m0; m<r->data_room_cnt && room[ m ].idx==(ushort)i; m++ ) {
    ulong v = FD_LOAD( ulong, tile->ov_cmp_buf+room[ m ].off );
    if( FD_UNLIKELY( !trjitt_early_room_ok( room[ m ].least, room[ m ].most, v ) ) ) return 0;
    now->data[ m ] = v;
  }
  return 1;
}

/* result_holds returns FD_EXEC_EARLY_TURN_TAKEN if all of the result's
   accounts hold (by version name or overlay witness via the proved
   trjitt_early_changed_ov kernel), _TAKEN_MOVED if every changed
   account is a plain zero-data account whose balance lies inside its
   proved [least, most] room (trjitt_early_room_ok), and _STALE_PAYER
   or _STALE otherwise.  A changed account may also have words in its
   data that moved within their rooms, and else be the same.  now
   receives the current value for each room (or its start if
   unchanged). */
static int
result_holds( fd_exec_early_tile_t * tile,
              fd_accdb_t *           accdb,
              fd_accdb_fork_id_t     fork_id,
              early_block_t *        b,
              early_out_t const *    r,
              int                    at_turn,
              early_now_t *          room_now,
              uint *                 out_tier_flags ) {
  ulong                     cnt  = (ulong)r->acct_cnt+(ulong)r->pd_cnt;
  ulong const *             name = fd_type_pun_const( (uchar const *)r+r->name_off );
  fd_pubkey_t const *       key  = (fd_pubkey_t const *)( (uchar const *)r+r->key_off );
  early_acct_meta_t const * meta = (early_acct_meta_t const *)( (uchar const *)r+r->meta_off );
  ulong now[ 2UL*ACCT_MAX ];
  uchar own[ 2UL*ACCT_MAX ];
  if( out_tier_flags ) *out_tier_flags = 0U;
  memset( room_now->merged, 0, sizeof(room_now->merged) );
  for( uchar m=0; m<r->room_cnt; m++ ) room_now->lam[ m ] = r->room[ m ].start;
  if( FD_UNLIKELY( r->data_room_cnt ) ) {
    early_data_room_t const * data_room = (early_data_room_t const *)( (uchar const *)r+r->data_room_off );
    for( uint m=0U; m<r->data_room_cnt; m++ ) room_now->data[ m ] = data_room[ m ].start;
  }
  fd_accdb_names( accdb, fork_id, cnt, key, now, own );

  ulong ov_eq   [ 2UL*ACCT_MAX ];
  ulong ov_name [ 2UL*ACCT_MAX ]; /* see ov_witness_matches */
  ulong ov_dirty[ 2UL*ACCT_MAX ];
  ulong changed;
  if( FD_LIKELY( !r->ov_in_cnt ) ) {
    changed = trjitt_early_changed( name, now, cnt );
  } else {
    early_ov_in_t const * ovs = (early_ov_in_t const *)( (uchar const *)r+r->ov_in_off );
    for( ushort m=0; m<r->ov_in_cnt; m++ ) {
      ulong i = ovs[ m ].idx;
      ov_eq[ i ] = (ulong)ov_witness_matches( tile, accdb, fork_id, b, r, &ovs[ m ], &key[ i ], at_turn, &ov_name[ i ], &ov_dirty[ i ] );
    }
    changed = trjitt_early_changed_ov( name, now, ov_eq, cnt );
  }

  if( FD_LIKELY( changed==ULONG_MAX ) ) return FD_EXEC_EARLY_TURN_TAKEN;

  /* Multi-tier per-account validation via proved trjitt_early_account_tier:
     Tier 1 (unread account.data severing + [lam_lo, lam_hi] balance room),
     Tier 2 (generalized [least, most] balance shifts),
     Tier 3 ((read_chunks & dirty_chunks_since) == 0 disjoint chunks). */
  int  only_payer_changed = ( changed==0UL );
  uint tier_flags         = 0U;
  for( ulong i=0UL; i<cnt; i++ ) {
    uchar ov_arg = ( r->ov_in_cnt && name[ i ]==NAME_OVERLAY ) ? (uchar)ov_eq[ i ] : 0U;
    if( FD_LIKELY( trjitt_early_ver_ok( name[ i ], now[ i ], ov_arg ) ) ) continue;
    if( FD_UNLIKELY( i>=r->acct_cnt ) ) return FD_EXEC_EARLY_TURN_STALE;
    early_acct_meta_t const * am = &meta[ i ];
    ulong got, lamports, data_len, dirty_chunks_since;
    int   executable;
    uchar owner[ 32UL ];
    if( FD_UNLIKELY( !fd_accdb_read_meta_tier( accdb, fork_id, key[ i ].uc, name[ i ],
                                               &got, &lamports, &executable, owner,
                                               &data_len, &dirty_chunks_since ) ) ) {
      return only_payer_changed ? FD_EXEC_EARLY_TURN_STALE_PAYER : FD_EXEC_EARLY_TURN_STALE;
    }
    if( name[ i ]!=NAME_OVERLAY ) {
      if( FD_UNLIKELY( r->is_guess ) ) dirty_chunks_since = ~0UL;
    } else {
      /* It saw what another run left there, not a version: what matters is
         where the data differs from that.  At its turn it has to be the
         version that is there now that was compared. */
      dirty_chunks_since = r->ov_in_cnt && ( !at_turn || ov_name[ i ]==got ) ? ov_dirty[ i ] : ~0UL;
    }
    uchar m = 0U;
    for( ; m<r->room_cnt; m++ ) if( r->room[ m ].idx==(ushort)i ) break;
    ulong lam_lo = ( m<r->room_cnt ) ? r->room[ m ].least : am->lamports;
    ulong lam_hi = ( m<r->room_cnt ) ? r->room[ m ].most  : am->lamports;
    uchar hdr_same = (uchar)(
      data_len==(ulong)am->data_len &&
      !!executable==!!am->executable &&
      ( !lamports==!am->lamports ) &&
      ( !lamports || !memcmp( owner, am->owner, 32UL ) )
    );
    /* What the run stored has to go where nobody else wrote.  No chunk
       counts as overwritten in full: own_range rounds up to chunks. */
    uint8_t tier = !trjitt_early_chunk_merge_ok( am->written_chunks, 0UL, dirty_chunks_since ) ? (uint8_t)0U : trjitt_early_account_tier(
        name[ i ], now[ i ], ov_arg,
        hdr_same, am->data_read_touched,
        lam_lo, lam_hi, lamports,
        am->read_chunks, dirty_chunks_since );
    if( !tier && r->data_room_cnt &&
        data_rooms_hold( tile, accdb, fork_id, r, i, &key[ i ], am,
                         got, lamports, executable, owner, data_len, dirty_chunks_since, room_now ) ) {
      if( at_turn && i ) change_met( tile->early, b, r->index_in_slot, i, &key[ i ], 0 );
      tier_flags |= 4U;
      continue;
    }
    if( FD_UNLIKELY( !tier ) ) {
      if( at_turn && i ) change_met( tile->early, b, r->index_in_slot, i, &key[ i ], 1 );
      return only_payer_changed ? FD_EXEC_EARLY_TURN_STALE_PAYER : FD_EXEC_EARLY_TURN_STALE;
    }
    if( at_turn && i ) change_met( tile->early, b, r->index_in_slot, i, &key[ i ], 0 );
    if( tier==2U && am->data_len>0U ) tier_flags |= 1U;
    else if( tier==3U )               tier_flags |= 2U;
    if( am->written_chunks && dirty_chunks_since ) {
      room_now->merged[ i/64UL ] |= 1UL<<( i%64UL );
      tier_flags |= 8U;
    }
    if( m<r->room_cnt ) room_now->lam[ m ] = lamports;
  }
  if( out_tier_flags ) *out_tier_flags = tier_flags;
  return FD_EXEC_EARLY_TURN_TAKEN_MOVED;
}

static inline int
turn_takes( int turn ) {
  return turn==FD_EXEC_EARLY_TURN_TAKEN || turn==FD_EXEC_EARLY_TURN_TAKEN_MOVED;
}

/* Terminal states that hold no early result, so b->low may advance past
   them.  Their bits in tag and suspect are of no use any more. */
static inline int
ent_settled( ulong st ) {
  return st==ENT_TURN || st==ENT_COMMITTED || st==ENT_BAD || st==ENT_SKIP;
}

static inline ulong *
tag_of( early_block_t *     b,
        fd_pubkey_t const * key ) {
  return b->tag[ tag_idx_of( key ) ];
}

/* tags_enter enters transaction idx under the accounts it read.  turns
   is block.turns from before the look at their names.  A commit counts
   the turn first and then looks at the tags, so it finds this one or is
   found here. */
static void
tags_enter( early_block_t *     b,
            ulong               idx,
            fd_pubkey_t const * key,
            ulong               cnt,
            uint                turns ) {
  for( ulong i=0UL; i<cnt; i++ ) {
    ulong row = tag_idx_of( &key[ i ] );
    mark_row( &b->tag_used[ row ] );
    set_insert( b->tag[ row ], idx );
  }
  FD_HW_MFENCE();  /* StoreLoad */
  if( FD_UNLIKELY( FD_VOLATILE_CONST( b->turns )!=turns ) ) set_insert( b->suspect, idx );
}

/* tags_leave takes the transaction of result r, of block b, out of the
   sets it was entered in, once it had its turn.  If one that has the
   same bit may be in them already the bit stays.  Then, or if one enters
   meanwhile, a result is looked at once too often or too rarely, and the
   turn decides as ever. */
static void
tags_leave( early_block_t *     b,
            early_out_t const * r ) {
  ulong idx = r->index_in_slot;
  ulong cnt = FD_VOLATILE_CONST( b->txn_cnt );
  if( FD_UNLIKELY( idx>=cnt || !ent_settled( ENT_ST( FD_VOLATILE_CONST( b->ent[ idx ].state ) ) ) ) ) return;
  for( ulong j=idx+TAG_SPAN; j<cnt; j+=TAG_SPAN ) {
    ulong st = ENT_ST( FD_VOLATILE_CONST( b->ent[ j ].state ) );
    if( FD_UNLIKELY( st==ENT_RUN || st==ENT_DONE ) ) return;
  }
  fd_pubkey_t const * key = (fd_pubkey_t const *)( (uchar const *)r+r->key_off );
  ulong               n   = (ulong)r->acct_cnt+(ulong)r->pd_cnt;
  ulong               w   = ( idx%TAG_SPAN )/64UL;
  ulong               bit = 1UL<<( idx%64UL );
  for( ulong i=0UL; i<n; i++ ) {
    ulong * tag = tag_of( b, &key[ i ] );
    if( FD_VOLATILE_CONST( tag[ w ] )&bit ) FD_ATOMIC_FETCH_AND_AND( &tag[ w ], ~bit );
  }
  if( FD_VOLATILE_CONST( b->suspect[ w ] )&bit ) FD_ATOMIC_FETCH_AND_AND( &b->suspect[ w ], ~bit );
}

/* res_collect gives back the memory of the tile's oldest results as far
   as nobody needs them any more.  b is the block that is open. */
static void
res_collect( fd_exec_early_tile_t * tile,
             early_block_t *        b,
             ulong                  bank_seq ) {
  while( tile->res_tail<tile->res_head ) {
    early_res_t const * res = &tile->shm->res[ tile->res_tail%RES_MAX ];
    if( FD_VOLATILE_CONST( res->state )!=( ( tile->res_tail<<2 )|RES_FREE ) ) break;
    FD_COMPILER_MFENCE();
    early_out_t const * r = (early_out_t const *)( tile->shm->mem+res->off%RES_MEM_SZ );
    if( FD_LIKELY( r->is_guess ? ( b->guess_verified_seq && r->guess_seq==b->guess_verified_seq ) : r->bank_seq==bank_seq ) ) tags_leave( b, r );
    tile->res_tail++;
    tile->mem_tail = tile->res_tail<tile->res_head ? tile->shm->res[ tile->res_tail%RES_MAX ].off : tile->mem_head;
  }
}

/* know_note keeps what result r, of transaction idx, shows of what the
   transaction needs and changes.  To be called before the result can be
   found. */
static void
know_note( early_block_t *     b,
           ulong               idx,
           early_out_t const * r ) {
  uchar const *             base = (uchar const *)r;
  early_acct_meta_t const * meta = (early_acct_meta_t const *)( base+r->meta_off  );
  early_store_t const *     st   = (early_store_t     const *)( base+r->store_off );
  early_know_t              k    = { .has = 1UL };
  for( ulong i=0UL; i<r->acct_cnt; i++ ) {
    if( meta[ i ].data_len && !meta[ i ].data_read_touched && !meta[ i ].written_chunks ) continue;
    k.need[ i/64UL ] |= 1UL<<( i%64UL );
    if( FD_UNLIKELY( meta[ i ].data_len>OVERLAY_ACCT_MAX_SZ && k.part_cnt<KNOW_PART_MAX ) ) {
      k.part[ k.part_cnt ].idx     = i;
      k.part[ k.part_cnt ].read    = meta[ i ].data_read_touched ? meta[ i ].read_chunks : 0UL;
      k.part[ k.part_cnt ].written = meta[ i ].written_chunks;
      k.part_cnt++;
    }
  }
  if( FD_LIKELY( !r->err.txn_err ) ) {
    for( uint m=0U; m<r->store_cnt; m++ ) {
      ulong                     i  = st[ m ].idx;
      early_acct_meta_t const * am = &meta[ i ];
      int plain = !st[ m ].data_len && !am->data_len && st[ m ].lamports && am->lamports && !st[ m ].executable && !am->executable && !memcmp( st[ m ].owner, am->owner, 32UL );
      if( plain ) continue;
      k.changed[ i/64UL ] |= 1UL<<( i%64UL );
      if( ( st[ m ].how==STORE_DATA_ALL || st[ m ].how==STORE_DATA_SAME_OV ) && st[ m ].data_len<=OVERLAY_ACCT_MAX_SZ ) k.shown[ i/64UL ] |= 1UL<<( i%64UL );
    }
  }
  b->know[ idx ] = k;
}

/* know_apart returns whether what is known of account a of one
   transaction and account k of a later one, the same large account, says
   that the later one neither reads nor stores to a part that the first
   one stored to */
static inline int
know_apart( early_know_t const * first,
            ulong                a,
            early_know_t const * later,
            ulong                k ) {
  ulong written = ~0UL;
  ulong used    = ~0UL;
  for( ulong i=0UL; i<fd_ulong_min( FD_VOLATILE_CONST( first->part_cnt ), KNOW_PART_MAX ); i++ ) if( first->part[ i ].idx==a ) written = first->part[ i ].written;
  for( ulong i=0UL; i<fd_ulong_min( FD_VOLATILE_CONST( later->part_cnt ), KNOW_PART_MAX ); i++ ) if( later->part[ i ].idx==k ) used    = later->part[ i ].read | later->part[ i ].written;
  return !( written & used );
}

/* waits_for returns the last transaction before idx, plus one, that will
   still change an account that idx needs, as far as is known, or 0.  One
   that has a result which shows the change is no reason to wait: the run
   reads it from there.  *done is whether that transaction has a result
   already, so that only its commit, or another result, will help. */
static ulong
waits_for( fd_exec_early_t const * early,
           early_block_t *         b,
           ulong                   idx,
           int *                   done ) {
  *done = 0;
  ulong lo = FD_VOLATILE_CONST( b->commit_low );
  if( idx<=lo ) return 0UL;
  ulong                cnt;
  early_name_t const * name = names_get( b, idx, &cnt );
  early_know_t const * me   = &b->know[ idx ];
  ulong                wait = 0UL;
  uint * before = (uint *)( name+cnt );
  for( ulong a=1UL; a<cnt; a++ ) if( before[ a ] && before_idx( before[ a ] )>=lo ) __builtin_prefetch( &b->ent[ before_idx( before[ a ] ) ], 0, 3 );
  for( ulong a=1UL; a<cnt; a++ ) { /* what the fee payer has is predicted, see payer_after */
    if( FD_LIKELY( !before[ a ] || before_idx( before[ a ] )<fd_ulong_max( lo, wait ) ) ) continue;
    if( me->has && !( me->need[ a/64UL ]>>( a%64UL )&1UL ) ) continue;
    for( uint * link=&before[ a ];; ) {
      uint  at = FD_VOLATILE_CONST( *link );
      ulong w  = before_idx( at );
      if( !at || w<fd_ulong_max( lo, wait ) ) break;
      /* If that one is committed, so have all before it that may write to
         the account.  Mostly that is all there is to look at.  (It may be
         about another account of the same row.) */
      ulong st = ENT_ST( FD_VOLATILE_CONST( b->ent[ w ].state ) );
      if( FD_LIKELY( st==ENT_COMMITTED ) ) break;
      early_name_t * its_name = before_name( b, at );
      if( FD_UNLIKELY( its_name->name!=( name[ a ].name|1UL ) ) ) { link = &its_name->before; continue; }
      ulong                k   = its_name->at;
      early_know_t const * its = &b->know[ w ];
      if( FD_VOLATILE_CONST( its->has ) ) {
        if( !( FD_VOLATILE_CONST( its->changed[ k/64UL ] )>>( k%64UL )&1UL ) ) {
          /* Many lock an account and leave it as it is.  Nobody who comes
             this way has to pass this one again. */
          FD_VOLATILE( *link ) = FD_VOLATILE_CONST( its_name->before );
          continue;
        }
        if( FD_LIKELY( FD_VOLATILE_CONST( its->shown[ k/64UL ] )>>( k%64UL )&1UL ) ) {
          if( st==ENT_DONE && !bit_test( b->stale, w ) ) break;
        } else if( me->has ? know_apart( its, k, me, a ) : !acct_changed_by( early, name[ a ].name, b->hint[ w ].prog ) ) { link = &its_name->before; continue; }
      } else if( FD_LIKELY( !acct_changed_by( early, name[ a ].name, b->hint[ w ].prog ) ) ) { link = &its_name->before; continue; }
      wait  = w+1UL;
      *done = st==ENT_DONE;
      break;
    }
  }
  return wait;
}

/* wake puts those that wait for transaction q back to where they are
   looked at: q has left a result, or is committed, and its state says so
   already. */
static void
wake( fd_exec_early_tile_t * tile,
      early_block_t *        b,
      ulong                  q ) {
  if( FD_LIKELY( !FD_VOLATILE_CONST( b->wait_head[ q ] ) ) ) return;
  uint at = FD_ATOMIC_XCHG( &b->wait_head[ q ], 0U );
  while( at ) {
    ulong i = (ulong)at-1UL;
    at = FD_VOLATILE_CONST( b->wait_next[ i ] ); /* before it can be parked again */
    bit_clear( b->parked, i );
    if( ENT_ST( FD_VOLATILE_CONST( b->ent[ i ].state ) )==ENT_DONE ) set_insert( b->suspect, i );
    else                                                             bit_set( b->cand, i );
    tile->metrics.woken++;
  }
}

/* park has transaction i wait for q.  The caller has taken i out of cand
   or suspect.  done is from waits_for. */
static void
park( fd_exec_early_tile_t * tile,
      early_block_t *        b,
      ulong                  i,
      ulong                  q,
      int                    done ) {
  tile->metrics.gated_waits++;
  ulong bit = 1UL<<( i%64UL );
  if( FD_UNLIKELY( FD_ATOMIC_FETCH_AND_OR( &b->parked[ i/64UL ], bit )&bit ) ) return; /* is in a list, and asks again after that */
  uint head = FD_VOLATILE_CONST( b->wait_head[ q ] );
  for(;;) {
    FD_VOLATILE( b->wait_next[ i ] ) = head;
    uint was = FD_ATOMIC_CAS( &b->wait_head[ q ], head, (uint)i+1U ); /* a fence: in the list before we look at q */
    if( FD_LIKELY( was==head ) ) break;
    head = was;
  }
  ulong st = ENT_ST( FD_VOLATILE_CONST( b->ent[ q ].state ) );
  if( FD_UNLIKELY( st==ENT_COMMITTED || ( st==ENT_DONE && !done ) ) ) wake( tile, b, q );
}

/* find_suspect looks at some of the results that read something that was
   changed since, whoever made them, the nearest to their turn first.  If
   one does not hold it claims its transaction for another run, and
   returns its index in the block, else ULONG_MAX.  looked is set if any
   was looked at. */
static ulong
find_suspect( fd_exec_early_tile_t * tile,
              fd_runtime_t *         rt,
              fd_bank_t *            bank,
              early_block_t *        b,
              ulong                  lead,
              int *                  looked ) {
  ulong low  = FD_VOLATILE_CONST( b->low );
  ulong left = LOOK_MAX;
  *looked = 0;
  for( ulong at=low+lead; at<low+TAG_SPAN; ) {
    ulong * w    = &b->suspect[ ( at%TAG_SPAN )/64UL ];
    ulong   bits = FD_VOLATILE_CONST( *w )>>( at%64UL );
    if( FD_LIKELY( !bits ) ) { at = ( at|63UL )+1UL; continue; }
    at += (ulong)fd_ulong_find_lsb( bits );
    if( FD_UNLIKELY( at>=low+TAG_SPAN ) ) break;
    ulong idx = at++;
    ulong bit = 1UL<<( idx%64UL );
    if( FD_UNLIKELY( !( FD_ATOMIC_FETCH_AND_AND( w, ~bit )&bit ) ) ) continue; /* another tile has it */
    if( FD_UNLIKELY( idx>=FD_VOLATILE_CONST( b->txn_cnt ) ) ) continue;
    early_ent_t * e    = &b->ent[ idx ];
    ulong         word = FD_VOLATILE_CONST( e->state );
    if( FD_UNLIKELY( ENT_ST( word )!=ENT_DONE ) ) continue;

    /* Copy what it read (including any overlay witnesses, all before
       nonce_off).  Its turn may come meanwhile, and must find the
       result, so it is not taken for this.  If it was given up while we
       copied, nothing of the copy is used. */
    early_tile_shm_t *  shm   = tile_shm( tile->early, ENT_TILE( word ) );
    ulong               id    = ENT_ID( word );
    early_res_t *       res   = &shm->res[ id%RES_MAX ];
    ulong               kept  = ( id<<2 )|RES_KEPT;
    early_out_t *       r     = (early_out_t *)tile->look_ov;
    uint                turns = FD_VOLATILE_CONST( b->turns );
    FD_COMPILER_MFENCE();  /* turns before the names, and the state before the result */
    if( FD_UNLIKELY( FD_VOLATILE_CONST( res->state )!=kept ) ) continue;
    FD_COMPILER_MFENCE();
    early_out_t const * from  = (early_out_t const *)( shm->mem+FD_VOLATILE_CONST( res->off )%RES_MEM_SZ );
    ulong               sz    = FD_VOLATILE_CONST( from->nonce_off );
    FD_EARLY_READ_STEP( res, 0 );
    FD_COMPILER_MFENCE();  /* the size is the result's, not one of what is there now */
    if( FD_UNLIKELY( FD_VOLATILE_CONST( res->state )!=kept ) ) continue;
    if( FD_UNLIKELY( sz<sizeof(early_out_t) || sz>LOOK_OV_SZ ) ) continue;
    /* Keep offsets relative to the original base, skipping err and details. */
    ulong const begin = offsetof( early_out_t, bank_seq );
    FD_EARLY_READ_STEP( res, 1 );
    memcpy( (uchar *)r+begin, (uchar const *)from+begin, sz-begin );
    FD_COMPILER_MFENCE();
    if( FD_UNLIKELY( FD_VOLATILE_CONST( res->state )!=kept || r->index_in_slot!=(uint)idx ) ) continue;
    int match = (!r->is_guess && r->bank_seq==bank->bank_seq) ||
                ( r->is_guess && b->guess_verified_seq && r->guess_seq==b->guess_verified_seq );
    if( FD_UNLIKELY( !match ) ) continue;

    *looked = 1;
    tile->metrics.looked++;
    early_now_t room_now[ 1 ];
    if( FD_LIKELY( turn_takes( result_holds( tile, rt->accdb, bank->accdb_fork_id, b, r, 0 /* !at_turn */, room_now, NULL ) ) ) ) {
      tags_enter( b, idx, (fd_pubkey_t const *)( tile->look_ov+r->key_off ), (ulong)r->acct_cnt+(ulong)r->pd_cnt, turns ); /* the commit took it out */
      if( FD_UNLIKELY( bit_clear( b->stale, idx ) ) ) wake( tile, b, idx );
      if( FD_UNLIKELY( !--left ) ) break;
      continue;
    }
    if( FD_LIKELY( tile->early->park ) ) {
      int   done;
      ulong q = waits_for( tile->early, b, idx, &done );
      tile->metrics.asked++;
      if( q ) {
        bit_set( b->stale, idx );
        park( tile, b, idx, q-1UL, done );
        if( FD_UNLIKELY( !--left ) ) break;
        continue;
      }
    }
    if( FD_UNLIKELY( FD_ATOMIC_CAS( &e->state, word, ENT_RUN_AT( tile->tile_idx ) )!=word ) ) continue; /* its turn has come */
    bit_clear( b->stale, idx );
    FD_ATOMIC_CAS( &res->state, kept, ( id<<2 )|RES_FREE );
    tile->metrics.spent[ FD_EXEC_EARLY_SPENT_AGAIN ] += r->ticks;
    return idx;
  }
  return ULONG_MAX;
}

/* Write-probability gating: returns 1 if an earlier uncommitted
   transaction p < idx in block b has a static write lock on an account
   that idx reads/writes, that account historically mutates frequently
   (writes*4 > runs*3), and p is still ENT_RUN, ENT_TURN, or runnable
   ENT_NONE (p >= start).  ENT_DONE (overlay ready), ENT_BAD, ENT_SKIP,
   and lead-zone ENT_NONE (p < start) will not produce a new overlay and
   do not gate. */
static int
should_wait_for_at( fd_exec_early_t const * early,
                    early_block_t *         b,
                    ulong                   idx,
                    ulong                   commit_low,
                    ulong                   start ) {
  if( idx<=commit_low ) return 0;
  early_txn_t const * p_txn   = (early_txn_t const *)( b->mem+b->ent[ idx ].off );
  ulong               desc_at = fd_ulong_align_up( sizeof(early_txn_t)+p_txn->payload_sz, alignof(fd_txn_t) );
  fd_txn_t const *    desc    = (fd_txn_t const *)( (uchar const *)p_txn+desc_at );
  fd_pubkey_t const * accts   = (fd_pubkey_t const *)( (uchar const *)( p_txn+1 )+desc->acct_addr_off );
  ulong               txn_cnt = FD_VOLATILE_CONST( b->txn_cnt );
  ulong               span_lo = idx>TAG_SPAN ? idx-TAG_SPAN : 0UL;
  if( commit_low>span_lo ) span_lo = commit_low;

  for( ushort a=1; a<desc->acct_addr_cnt; a++ ) {
    if( FD_LIKELY( !acct_likely_writes( early, &accts[ a ] ) ) ) continue;
    ulong * wr = b->wr_tag[ tag_idx_of( &accts[ a ] ) ];
    for( ulong at=span_lo; at<idx; ) {
      ulong * w    = &wr[ ( at%TAG_SPAN )/64UL ];
      ulong   bits = FD_VOLATILE_CONST( *w )>>( at%64UL );
      if( FD_LIKELY( !bits ) ) { at = ( at|63UL )+1UL; continue; }
      at += (ulong)fd_ulong_find_lsb( bits );
      if( at>=idx ) break;
      ulong pred = at++;
      ulong pst  = ENT_ST( FD_VOLATILE_CONST( b->ent[ pred ].state ) );
      if( pst==ENT_COMMITTED ) {
        if( pred+TAG_SPAN>=txn_cnt ) FD_ATOMIC_FETCH_AND_AND( w, ~( 1UL<<( pred%64UL ) ) ); /* else it may be of a later one */
        continue;
      }
      if( pst==ENT_DONE || pst==ENT_BAD || pst==ENT_SKIP ) continue; /* overlay ready or will never produce one */
      if( pst==ENT_NONE && pred<start ) continue; /* lead zone will never produce an overlay */
      if( FD_UNLIKELY( !names_writable( b, pred, &accts[ a ], 1 ) ) ) continue; /* the bit is of another transaction, or another account */
      return 1;
    }
  }
  return 0;
}

/* pull_score says which of the transactions that are not urgent is run
   first: that with the highest.  Time that a long one takes is time that
   its turn would take, and native code of the program that ran last is
   still in the instruction cache.  dist is how many turns are before it:
   among equals the nearest is first. */
#define PULL_SAME_PROG (400000L) /* compute units that the warm code is worth */
#define PULL_PER_TURN  (4000L)   /* and that one turn nearer is */
FD_STATIC_ASSERT( FD_EXEC_EARLY_WINDOW<=64UL, pull_mask );

static inline long
pull_score( early_hint_t const * hint,
            uint                 last_prog,
            ulong                dist ) {
  return (long)hint->cu + ( hint->prog && hint->prog==last_prog ? PULL_SAME_PROG : 0L ) - (long)dist*PULL_PER_TURN;
}

/* find_new claims a transaction nobody has run yet: the first eligible
   one among the next FD_EXEC_EARLY_URGENT, or else the one with the best
   pull_score of the window */
static ulong
find_new_ex( fd_exec_early_tile_t * tile,
             fd_exec_early_t *      early,
             early_block_t *        b,
             ulong                  lead,
             early_gated_memo_t *   memo,
             int                    is_guess ) {
  ulong orig_cnt = FD_VOLATILE_CONST( b->txn_cnt );
  uint  turns    = FD_VOLATILE_CONST( b->turns );
  uint  ov_gen   = FD_VOLATILE_CONST( b->ov_gen );
  if( FD_LIKELY( memo && memo->block==b && memo->turns==turns &&
                 memo->ov_gen==ov_gen && memo->txn_cnt==(uint)orig_cnt &&
                 memo->lead==lead ) ) {
    return ULONG_MAX;
  }
  ulong cnt  = orig_cnt;
  ulong clow = FD_VOLATILE_CONST( b->commit_low );
  FD_COMPILER_MFENCE();  /* the count before the transactions */
  ulong first;
  if( FD_UNLIKELY( is_guess ) ) {
    ulong glow = FD_VOLATILE_CONST( b->guess_low );
    first = glow;
    while( first<cnt ) {
      ulong st = ENT_ST( FD_VOLATILE_CONST( b->ent[ first ].state ) );
      if( st==ENT_NONE || st==ENT_RUN ) break;
      first++;
    }
    if( first!=glow ) FD_VOLATILE( b->guess_low ) = (uint)first;
  } else {
    ulong low = FD_VOLATILE_CONST( b->low );
    first = low;
    while( first<cnt && ent_settled( ENT_ST( FD_VOLATILE_CONST( b->ent[ first ].state ) ) ) ) first++;
    if( first!=low ) FD_VOLATILE( b->low ) = (uint)first;
  }
  ulong cfirst = clow;
  while( cfirst<cnt ) {
    ulong cst = ENT_ST( FD_VOLATILE_CONST( b->ent[ cfirst ].state ) );
    if( cst!=ENT_COMMITTED && cst!=ENT_BAD ) break;
    cfirst++;
  }
  if( cfirst!=clow ) FD_VOLATILE( b->commit_low ) = (uint)cfirst;

  ulong left = FD_EXEC_EARLY_WINDOW;
  ulong run  = ENT_RUN_AT( tile->tile_idx );
  cnt = fd_ulong_min( cnt, first+TAG_SPAN );
  ulong start = first+lead;
  ulong i     = start;
  while( i<cnt && left ) {
    ulong cand [ FD_EXEC_EARLY_WINDOW ];
    long  rank [ 2UL*FD_EXEC_EARLY_WINDOW ];
    ulong cand_cnt = 0UL;
    for( ; i<cnt && cand_cnt<left; i++ ) {
      ulong st = ENT_ST( FD_VOLATILE_CONST( b->ent[ i ].state ) );
      if( st==ENT_NONE ) {
        if( FD_LIKELY( i>=start+FD_EXEC_EARLY_URGENT ) ) {
          /* The low six bits break ties in favor of the earlier
             candidate and identify it even after others drop out.
             cu is a uint and distance is bounded by TAG_SPAN. */
          long score = pull_score( &b->hint[ i ], tile->last_prog, i-first );
          cand[ cand_cnt ] = i;
          rank[ FD_EXEC_EARLY_WINDOW+cand_cnt ] = score*64L + (long)( 63UL-cand_cnt );
          cand_cnt++;
          continue;
        }
        if( FD_UNLIKELY( should_wait_for_at( early, b, i, cfirst, start ) ) ) {
          tile->metrics.gated_waits++;
          continue;
        }
        if( FD_LIKELY( FD_ATOMIC_CAS( &b->ent[ i ].state, ENT_NONE, run )==ENT_NONE ) ) {
          if( memo ) memo->block = NULL;
          return i;
        }
        st = ENT_ST( FD_VOLATILE_CONST( b->ent[ i ].state ) );
      }
      /* Already-completed ENT_DONE results must not blind the window */
      left -= (ulong)( st==ENT_NONE || st==ENT_RUN );
    }
    /* Those that have to wait do not count, so the window goes on behind
       them if nothing in it can be run */
    if( !cand_cnt ) continue;

    /* Tournament with leaves [n,2n), root 1.  A refusal only changes
       the winners on one path.  Keep original positions for pull_ahead. */
    long * tree = rank + ( FD_EXEC_EARLY_WINDOW-cand_cnt );
    for( ulong k=cand_cnt-1UL; k; k-- ) tree[ k ] = fd_long_max( tree[ 2UL*k ], tree[ 2UL*k+1UL ] );
    ulong live = fd_ulong_mask_lsb( (int)cand_cnt );
    while( live ) {
      ulong best = 63UL-((ulong)tree[ 1 ] & 63UL);
      ulong at = cand[ best ];
      if( FD_UNLIKELY( should_wait_for_at( early, b, at, cfirst, start ) ) ) {
        tile->metrics.gated_waits++;
      } else if( FD_LIKELY( FD_ATOMIC_CAS( &b->ent[ at ].state, ENT_NONE, run )==ENT_NONE ) ) {
        tile->metrics.pull_ahead += (ulong)( best!=(ulong)fd_ulong_find_lsb( live ) );
        if( memo ) memo->block = NULL;
        return at;
      } else {
        ulong st = ENT_ST( FD_VOLATILE_CONST( b->ent[ at ].state ) );
        left -= (ulong)( left && ( st==ENT_NONE || st==ENT_RUN ) );
      }
      live &= ~( 1UL<<best );
      if( !live ) break;
      ulong leaf = cand_cnt+best;
      tree[ leaf ] = LONG_MIN;
      for( ulong k=leaf/2UL; k; k/=2UL ) tree[ k ] = fd_long_max( tree[ 2UL*k ], tree[ 2UL*k+1UL ] );
    }
  }
  if( memo ) {
    memo->block   = b;
    memo->turns   = turns;
    memo->ov_gen  = ov_gen;
    memo->txn_cnt = (uint)orig_cnt;
    memo->lead    = lead;
  }
  return ULONG_MAX;
}

/* weight_update finds for transactions [first,cnt) how long each one and
   the longest chain of those that wait for it will take, by the accounts
   that they name.  Accounts with the same row count as one. */
static void
weight_update( fd_exec_early_tile_t * tile,
               early_block_t *        b,
               ulong                  first,
               ulong                  cnt ) {
  if( FD_UNLIKELY( FD_VOLATILE_CONST( b->weight_busy ) || FD_ATOMIC_CAS( &b->weight_busy, 0U, 1U ) ) ) return;
  memset( tile->later_w, 0, sizeof(tile->later_w) );
  memset( tile->later_r, 0, sizeof(tile->later_r) );
  for( ulong i=cnt; i>first; ) {
    i--;
    ushort const * row = b->row+b->row_end[ i ];
    ulong          n   = (ulong)( b->row_end[ i+1UL ]-b->row_end[ i ] );
    uint           d   = 0U;
    for( ulong a=0UL; a<n; a++ ) {
      ulong k = row[ a ]&( ROW_WRITES-1U );
      d = fd_uint_max( d, tile->later_w[ k ] );
      if( row[ a ]&ROW_WRITES ) d = fd_uint_max( d, tile->later_r[ k ] );
    }
    d += cost_of( tile->early, b->hint[ i ].prog );
    FD_VOLATILE( b->weight[ i ] ) = d;
    for( ulong a=0UL; a<n; a++ ) {
      uint * at = ( row[ a ]&ROW_WRITES ? tile->later_w : tile->later_r )+( row[ a ]&( ROW_WRITES-1U ) );
      *at = fd_uint_max( *at, d );
    }
  }
  FD_VOLATILE( b->weight_cnt  ) = (uint)cnt;
  FD_COMPILER_MFENCE();
  FD_VOLATILE( b->weight_busy ) = 0U;
}

/* find_parked is find_new_ex with FD_EXEC_EARLY_PARK: of the first
   FD_EXEC_EARLY_WINDOW candidates it claims the one that takes the
   longest together with what waits for it, among equals the nearest, and
   parks those that it finds have to wait. */
static ulong
find_parked( fd_exec_early_tile_t * tile,
             fd_exec_early_t *      early,
             early_block_t *        b,
             ulong                  lead,
             int                    is_guess ) {
  ulong cnt = FD_VOLATILE_CONST( b->txn_cnt );
  FD_COMPILER_MFENCE();  /* the count before the transactions */
  uint * low   = is_guess ? &b->guess_low : &b->low;
  ulong  first = FD_VOLATILE_CONST( *low );
  ulong  was   = first;
  for( ; first<cnt; first++ ) {
    ulong st = ENT_ST( FD_VOLATILE_CONST( b->ent[ first ].state ) );
    if( is_guess ? st==ENT_NONE || st==ENT_RUN : !ent_settled( st ) ) break;
  }
  if( first!=was ) FD_VOLATILE( *low ) = (uint)first;
  ulong clow = FD_VOLATILE_CONST( b->commit_low );
  was = clow;
  while( clow<cnt && ENT_ST( FD_VOLATILE_CONST( b->ent[ clow ].state ) )==ENT_COMMITTED ) clow++;
  if( clow!=was ) FD_VOLATILE( b->commit_low ) = (uint)clow;

  /* Again once there are twice as many: so all of these passes together
     are over less than twice the block */
  if( FD_UNLIKELY( cnt>2UL*FD_VOLATILE_CONST( b->weight_cnt ) ) ) weight_update( tile, b, first, cnt );

  ulong run = ENT_RUN_AT( tile->tile_idx );
  ulong end = fd_ulong_min( cnt, first+TAG_SPAN );
  ulong at  = first+lead;
  while( at<end ) {
    /* The best of the next FD_EXEC_EARLY_WINDOW candidates.  All that is
       read for it is the set and the weights. */
    ulong best = ULONG_MAX;
    ulong head = ULONG_MAX;
    uint  most = 0U;
    ulong n    = 0UL;
    ulong next = at;
    while( next<end && n<FD_EXEC_EARLY_WINDOW ) {
      ulong bits = FD_VOLATILE_CONST( b->cand[ next/64UL ] )>>( next%64UL );
      if( FD_LIKELY( !bits ) ) { next = ( next|63UL )+1UL; continue; }
      next += (ulong)fd_ulong_find_lsb( bits );
      if( next>=end ) break;
      uint w = FD_VOLATILE_CONST( b->weight[ next ] );
      if( best==ULONG_MAX || w>most ) { best = next; most = w; }
      if( head==ULONG_MAX ) head = next;
      n++;
      next++;
    }
    if( best==ULONG_MAX ) break;
    if( FD_UNLIKELY( !bit_clear( b->cand, best ) ) ) continue; /* another tile has it */
    if( FD_UNLIKELY( ENT_ST( FD_VOLATILE_CONST( b->ent[ best ].state ) )!=ENT_NONE ) ) continue; /* its turn has come */
    int   done;
    ulong q = waits_for( early, b, best, &done );
    tile->metrics.asked++;
    if( q ) { park( tile, b, best, q-1UL, done ); continue; }
    if( FD_UNLIKELY( FD_ATOMIC_CAS( &b->ent[ best ].state, ENT_NONE, run )!=ENT_NONE ) ) continue;
    tile->metrics.pull_ahead += (ulong)( best!=head );
    return best;
  }
  return ULONG_MAX;
}

static inline ulong
find_next( fd_exec_early_tile_t * tile,
           fd_exec_early_t *      early,
           early_block_t *        b,
           ulong                  lead,
           early_gated_memo_t *   memo,
           int                    is_guess ) {
  return early->park ? find_parked( tile, early, b, lead, is_guess ) : find_new_ex( tile, early, b, lead, memo, is_guess );
}

/* run_spent notes how long a run took that began at t1 and has ended for
   reason why.  If there is a result, what becomes of it is not known. */
static inline void
run_spent( fd_exec_early_tile_t * tile,
           int                    why,
           long                   t1 ) {
  if( FD_LIKELY( why==FD_EXEC_EARLY_RUN_KEPT ) ) return;
  tile->metrics.spent[ why==FD_EXEC_EARLY_RUN_STOPPED ? FD_EXEC_EARLY_SPENT_STOPPED :
                       why==FD_EXEC_EARLY_RUN_LATE    ? FD_EXEC_EARLY_SPENT_LATE    : FD_EXEC_EARLY_SPENT_OTHER ] += (ulong)( fd_tickcount()-t1 );
}

/* run_over is to be called once transaction idx has left ENT_RUN, unless
   its turn has come */
static inline void
run_over( fd_exec_early_tile_t * tile,
          early_block_t *        b,
          ulong                  idx,
          ulong                  state ) {
  if( FD_UNLIKELY( !tile->early->park ) ) return;
  if(      ENT_ST( state )==ENT_DONE ) wake( tile, b, idx );
  else if( ENT_ST( state )==ENT_NONE ) bit_set( b->cand, idx );
}

/* Claims and prewarms one newly-seen program from any parsed block
   (active block or coming N+1..N+3 blocks) into progcache + jitcode
   off the replay thread.  Must be called while bank is pinned by on. */
static int
early_prewarm_one( fd_exec_early_t * early,
                   fd_runtime_t *    rt,
                   fd_bank_t *       bank ) {
  if( FD_LIKELY( !FD_VOLATILE_CONST( early->prewarm_pending ) || !rt->progcache ) ) return 0;
  for( ulong bi=0UL; bi<FD_EXEC_EARLY_BLOCK_MAX; bi++ ) {
    early_block_t * wb = &early->block[ bi ];
    if( FD_VOLATILE_CONST( wb->bank_idx )==ULONG_MAX ) continue;
    uint cnt = FD_VOLATILE_CONST( wb->prewarm_cnt );
    uint cur = FD_VOLATILE_CONST( wb->prewarm_cursor );
    if( cur>=cnt ) continue;
    uint pick = FD_ATOMIC_FETCH_AND_ADD( &wb->prewarm_cursor, 1U );
    if( FD_UNLIKELY( pick>=cnt || pick>=PREWARM_PROG_MAX ) ) continue;
    FD_COMPILER_MFENCE();
    fd_pubkey_t prog = wb->prewarm_prog[ pick ];
    uint p = FD_VOLATILE_CONST( early->prewarm_pending );
    while( p && FD_ATOMIC_CAS( &early->prewarm_pending, p, p-1U )!=p ) p = FD_VOLATILE_CONST( early->prewarm_pending );
    fd_bpf_loader_program_prewarm( rt, bank, &prog );
    return 1;
  }
  return 0;
}

int
fd_exec_early_poll( fd_exec_early_tile_t * tile,
                    fd_runtime_t *         rt,
                    fd_banks_t *           banks,
                    fd_txn_out_t *         txn_out ) {
  fd_exec_early_t * early = tile->early;
  /* Asymmetric Frontier vs Wavefront roles: low-numbered frontier tiles
     stay dedicated to in-turn execution/commit with 0 preemption jitter. */
  if( FD_UNLIKELY( tile->tile_idx<early->frontier_cnt ) ) return 0;
  ulong             open  = FD_VOLATILE_CONST( early->open );
  ulong             guess = FD_VOLATILE_CONST( early->guess );
  if( FD_UNLIKELY( tile->last_open && tile->last_open!=open && tile->last_open!=( guess|ON_GUESS_BIT ) ) ) {
    tile->last_open         = 0UL;
    tile->gated_open.block  = NULL;
    tile->gated_guess.block = NULL;
    if( rt->progcache ) fd_progcache_unhold( rt->progcache );
  }
  if( FD_LIKELY( (!open && !guess) || early->mode==FD_EXEC_EARLY_SELF ) ) return 0;
  if( FD_UNLIKELY( FD_VOLATILE_CONST( early->brake ) ) ) return 0;
  if( FD_LIKELY( fd_tickcount()<tile->quiet_until ) ) return 0;

  /* Reserve our slot in early->running (and clear stop before publishing
     running) ahead of find_suspect/find_new. */
  ulong bit      = 1UL<<tile->tile_idx;
  ulong busy_cnt = 0UL;
  FD_VOLATILE( tile->shm->stop ) = 0U;
  for(;;) {
    ulong idle = FD_VOLATILE_CONST( early->idle );
    if( FD_UNLIKELY( !( idle & bit ) ) ) return 0;
    ulong idle_cnt = (ulong)fd_ulong_popcnt( idle );
    busy_cnt = early->tile_cnt>idle_cnt ? early->tile_cnt-idle_cnt : 0UL;
    ulong cap;
    if( FD_UNLIKELY( early->tile_cnt<=2UL ) ) {
      cap = fd_ulong_min( early->running_max, early->tile_cnt==1UL ? 1UL : ( idle_cnt>1UL ? idle_cnt-1UL : 0UL ) );
    } else if( FD_LIKELY( early->frontier_cnt ) ) {
      /* Frontier tiles never enter early->running.  While a block is
         open one idle tile stays free for its next transaction.  At the
         block end up to 3 do, for the tasks that come all at once. */
      ulong keep = open ? 1UL : fd_ulong_min( 3UL, early->tile_cnt/2UL );
      ulong most = open ? early->running_max : fd_ulong_min( early->running_max, 4UL );
      cap = fd_ulong_min( most, idle_cnt>keep ? idle_cnt-keep : 0UL );
    } else {
      ulong reserve = 2UL;
      ulong avail   = idle_cnt>reserve+1UL ? idle_cnt-reserve : 0UL;
      cap = fd_ulong_min( fd_ulong_min( early->running_max, 4UL ), avail );
    }
    ulong cur      = FD_VOLATILE_CONST( early->running );
    if( FD_LIKELY( (ulong)fd_ulong_popcnt( cur )>=cap ) ) return 0;
    if( FD_LIKELY( FD_ATOMIC_CAS( &early->running, cur, cur|bit )==cur ) ) break;
    FD_SPIN_PAUSE();
  }
  if( FD_UNLIKELY( !( FD_VOLATILE_CONST( early->idle ) & bit ) ) ) {
    FD_ATOMIC_FETCH_AND_AND( &early->running, ~bit );
    return 0;
  }

  int busy     = 0;
  int ran_open = 0;

  /* ---- Phase 1: active block (early->open) ---- */
  if( FD_LIKELY( open ) ) {
    early_block_t * b = &early->block[ ( open&255UL )-1UL ];
    FD_VOLATILE( tile->shm->on ) = open;
    FD_HW_MFENCE();  /* StoreLoad: we are on it before we look whether it is still open */
    if( FD_LIKELY( FD_VOLATILE_CONST( early->open )==open ) ) {
      fd_bank_t * bank = fd_banks_bank_query( banks, b->bank_idx );
      if( FD_LIKELY( bank && bank->bank_seq==open>>8 && bank->lthash_mode!=FD_BANK_LTHASH_MODE_INBAND && bank->parent_accdb_fork_id.val!=USHORT_MAX &&
                     !rt->log.capture_ctx && !rt->log.dump_proto_ctx && !rt->log.enable_log_collector && !fd_bank_report_runtime_diffs( bank ) ) ) {
        long  t0     = fd_tickcount();
        int   looked = 0;
        /* A run that begins right before its turn is not done by then */
        ulong lead   = ( early->tile_cnt>2UL && busy_cnt ) ? fd_ulong_min( busy_cnt*4UL+2UL, 20UL ) : 0UL;
        res_collect( tile, b, bank->bank_seq );
        ulong idx    = find_suspect( tile, rt, bank, b, lead, &looked );
        int   again  = idx!=ULONG_MAX;
        if( !again && !FD_VOLATILE_CONST( tile->shm->stop ) ) idx = find_next( tile, early, b, lead, &tile->gated_open, 0 );
        busy     = looked || idx!=ULONG_MAX;
        ran_open = idx!=ULONG_MAX;
        long  t1     = fd_tickcount();
        tile->metrics.check_ticks += (ulong)( t1-t0 );
        if( idx!=ULONG_MAX ) {
          tile->last_open = open;
          ulong run_word  = ENT_RUN_AT( tile->tile_idx );
          early_ent_t * e = &b->ent[ idx ];
          int   why;
          ulong id = ULONG_MAX;
          if( FD_UNLIKELY( FD_VOLATILE_CONST( tile->shm->stop ) ) ) {
            why = FD_EXEC_EARLY_RUN_STOPPED;
          } else {
            tile->metrics.again += (ulong)again;
            tile->last_prog = b->hint[ idx ].prog;
            FD_VOLATILE( early->since[ tile->tile_idx ] ) = t1;
            txn_unpack( tile, b, idx );
            tile->turns = FD_VOLATILE_CONST( b->turns );
            FD_COMPILER_MFENCE();  /* turns before the names */
            id = early_run( tile, rt, bank, b, NULL, &tile->txn_in, txn_out, &why );
          }
          ulong next;
          if( FD_LIKELY( id!=ULONG_MAX ) ) {
            why  = FD_EXEC_EARLY_RUN_KEPT;
            next = ENT_DONE_AT( tile->tile_idx, id );
            early_out_t * mine = (early_out_t *)( tile->shm->mem+tile->shm->res[ id%RES_MAX ].off%RES_MEM_SZ );
            mine->ticks = (ulong)( fd_tickcount()-t1 );
            if( FD_LIKELY( early->park ) ) know_note( b, idx, mine );
          } else {
            int hopeless = why==FD_EXEC_EARLY_RUN_LOADER || why==FD_EXEC_EARLY_RUN_LOOKUP || ( why!=FD_EXEC_EARLY_RUN_STOPPED && ++e->tries>=4U );
            next = hopeless ? ENT_BAD : ENT_NONE;
          }
          if( FD_UNLIKELY( FD_ATOMIC_CAS( &e->state, run_word, next )!=run_word ) ) {
            if( id!=ULONG_MAX ) {
              FD_VOLATILE( tile->shm->res[ id%RES_MAX ].state ) = ( id<<2 )|RES_FREE; /* nobody was told */
              why = FD_EXEC_EARLY_RUN_LATE;
            }
          } else if( FD_LIKELY( id!=ULONG_MAX ) ) {
            early_out_t const * r = (early_out_t const *)( tile->shm->mem+tile->shm->res[ id%RES_MAX ].off%RES_MEM_SZ );
            ov_publish( b, tile->tile_idx, id, r, again );
            tags_enter( b, idx, (fd_pubkey_t const *)( (uchar const *)r+r->key_off ), (ulong)r->acct_cnt+(ulong)r->pd_cnt, tile->turns );
            run_over( tile, b, idx, next );
          } else {
            FD_ATOMIC_FETCH_AND_ADD( &b->ov_gen, 1U );
            run_over( tile, b, idx, next );
          }
          tile->metrics.run[ why ]++;
          run_spent( tile, why, t1 );
          tile->metrics.run_ticks += (ulong)( fd_tickcount()-t1 );
        } else if( FD_UNLIKELY( !busy && !FD_VOLATILE_CONST( early->guess ) && early->frontier_cnt &&
                                FD_VOLATILE_CONST( early->prewarm_pending ) && !FD_VOLATILE_CONST( tile->shm->stop ) ) ) {
          if( early_prewarm_one( early, rt, bank ) ) busy = 1;
        }
      }
    }
    FD_COMPILER_MFENCE();
    FD_VOLATILE( tile->shm->on ) = 0UL;
  }

  /* ---- Phase 2: cross-block next-slot guess (early->guess) ---- */
  if( !ran_open && !FD_VOLATILE_CONST( tile->shm->stop ) ) {
    guess = FD_VOLATILE_CONST( early->guess );
    if( FD_UNLIKELY( guess ) ) {
      ulong guess_tag = guess | ON_GUESS_BIT;
      early_block_t * b = &early->block[ ( guess&255UL )-1UL ];
      FD_VOLATILE( tile->shm->on ) = guess_tag;
      FD_HW_MFENCE(); /* StoreLoad: we are on guess before checking it is still armed */
      if( FD_LIKELY( FD_VOLATILE_CONST( early->guess )==guess ) ) {
        early_guess_t const * g = &early->guess_state;
        fd_bank_t * parent = fd_banks_bank_query( banks, g->parent_bank_idx );
        if( FD_LIKELY( parent && parent->bank_seq==g->parent_bank_seq &&
                       ( parent->state==FD_BANK_STATE_REPLAYABLE || parent->state==FD_BANK_STATE_FROZEN ) &&
                       parent->parent_accdb_fork_id.val!=USHORT_MAX &&
                       !rt->log.capture_ctx && !rt->log.dump_proto_ctx && !rt->log.enable_log_collector &&
                       !fd_bank_report_runtime_diffs( parent ) ) ) {
          long  t0  = fd_tickcount();
          ulong idx = find_next( tile, early, b, 0UL, &tile->gated_guess, 1 );
          busy |= idx!=ULONG_MAX;
          long  t1  = fd_tickcount();
          tile->metrics.check_ticks += (ulong)( t1-t0 );
          if( idx!=ULONG_MAX ) {
            tile->last_open = guess_tag;
            ulong run_word  = ENT_RUN_AT( tile->tile_idx );
            early_ent_t * e = &b->ent[ idx ];
            int   why;
            ulong id = ULONG_MAX;
            if( FD_UNLIKELY( FD_VOLATILE_CONST( tile->shm->stop ) ) ) {
              why = FD_EXEC_EARLY_RUN_STOPPED;
            } else {
              /* Build a local shadow bank for slot N+1 pointing back to
                 the shared fd_banks_t pools via banks_data_offset. */
              tile->guess_bank                   = *parent;
              tile->guess_bank.banks_data_offset = (ulong)( (uintptr_t)&tile->guess_bank - (uintptr_t)banks );
              tile->guess_bank.lthash_mode       = FD_BANK_LTHASH_MODE_OOB_SKIP;
              tile->guess_bank.bank_seq          = GUESS_BANK_SEQ_BASE | g->guess_seq;
              tile->guess_bank.f.slot            = g->slot;
              tile->guess_bank.f.parent_slot     = g->parent_slot;
              tile->guess_bank.f.epoch           = g->epoch;
              tile->last_prog = b->hint[ idx ].prog;
              FD_VOLATILE( early->since[ tile->tile_idx ] ) = t1;
              txn_unpack( tile, b, idx );
              tile->turns = FD_VOLATILE_CONST( b->turns );
              FD_COMPILER_MFENCE();
              id = early_run( tile, rt, &tile->guess_bank, b, g, &tile->txn_in, txn_out, &why );
            }
            ulong next;
            if( FD_LIKELY( id!=ULONG_MAX ) ) {
              why  = FD_EXEC_EARLY_RUN_KEPT;
              next = ENT_DONE_AT( tile->tile_idx, id );
              early_out_t * mine = (early_out_t *)( tile->shm->mem+tile->shm->res[ id%RES_MAX ].off%RES_MEM_SZ );
              mine->ticks = (ulong)( fd_tickcount()-t1 );
              if( FD_LIKELY( early->park ) ) know_note( b, idx, mine );
            } else {
              /* During cross-block guesses, RUN_COPY (account >32 KiB
                 modified in parent) or RUN_UNCOMMITTABLE (durable nonce
                 or parent_poh not yet in queue) marks ENT_BAD for this
                 guess window only; open_bank resets ENT_BAD -> ENT_NONE
                 so the tx still runs cleanly intra-block. */
              int hopeless = why==FD_EXEC_EARLY_RUN_LOADER || why==FD_EXEC_EARLY_RUN_LOOKUP ||
                             why==FD_EXEC_EARLY_RUN_COPY || ( why!=FD_EXEC_EARLY_RUN_STOPPED && ++e->tries>=2U );
              next = hopeless ? ENT_BAD : ENT_NONE;
            }
            if( FD_UNLIKELY( FD_ATOMIC_CAS( &e->state, run_word, next )!=run_word ) ) {
              if( id!=ULONG_MAX ) {
                FD_VOLATILE( tile->shm->res[ id%RES_MAX ].state ) = ( id<<2 )|RES_FREE;
                why = FD_EXEC_EARLY_RUN_LATE;
              }
            } else if( FD_LIKELY( id!=ULONG_MAX ) ) {
              early_out_t const * r = (early_out_t const *)( tile->shm->mem+tile->shm->res[ id%RES_MAX ].off%RES_MEM_SZ );
              ov_publish( b, tile->tile_idx, id, r, 0 );
              tags_enter( b, idx, (fd_pubkey_t const *)( (uchar const *)r+r->key_off ), (ulong)r->acct_cnt+(ulong)r->pd_cnt, tile->turns );
              tile->metrics.cross_runs++;
              run_over( tile, b, idx, next );
            } else {
              FD_ATOMIC_FETCH_AND_ADD( &b->ov_gen, 1U );
              run_over( tile, b, idx, next );
            }
            tile->metrics.run[ why ]++;
            run_spent( tile, why, t1 );
            tile->metrics.run_ticks += (ulong)( fd_tickcount()-t1 );
          } else if( FD_UNLIKELY( early->frontier_cnt && FD_VOLATILE_CONST( early->prewarm_pending ) &&
                                  !FD_VOLATILE_CONST( tile->shm->stop ) ) ) {
            if( early_prewarm_one( early, rt, parent ) ) busy = 1;
          }
        }
      }
      FD_COMPILER_MFENCE();
      FD_VOLATILE( tile->shm->on ) = 0UL;
    }
  }

  FD_ATOMIC_FETCH_AND_AND( &early->running, ~bit );
  if( !busy ) tile->quiet_until = fd_tickcount() + ( tile->quiet_ticks>>2 );
  return busy;
}

/* ============================================================================
 * Execution tile: the turn
 * ============================================================================ */

static inline ulong
room_shifted_balance( early_out_t const * r,
                      early_now_t const * room_now,
                      ulong               acct_idx,
                      ulong               post_lamports ) {
  for( uchar m=0U; m<r->room_cnt; m++ ) {
    if( r->room[ m ].idx==(ushort)acct_idx ) {
      return trjitt_early_balance( r->room[ m ].start, post_lamports, room_now->lam[ m ] );
    }
  }
  return post_lamports;
}

static inline int
is_merged( early_now_t const * room_now,
           ulong               i ) {
  return (int)( ( room_now->merged[ i/64UL ]>>( i%64UL ) )&1UL );
}

/* Consume one contiguous run of selected chunks.  Adding the low bit
   carries through the run to the first clear bit, or wraps to zero
   when the run includes chunk 63, which extends to the end. */
static inline int
written_run_next( ulong * bits,
                  ulong   data_len,
                  uint    shift,
                  ulong * lo,
                  ulong * hi ) {
  ulong mask = *bits;
  if( !mask ) return 0;
  *lo = (ulong)fd_ulong_find_lsb( mask )<<shift;
  if( *lo>=data_len ) return 0;
  ulong next = mask+fd_ulong_lsb( mask );
  *bits = mask & next;
  *hi   = next ? fd_ulong_min( (ulong)fd_ulong_find_lsb( next )<<shift, data_len ) : data_len;
  return 1;
}

/* result_apply leaves in rt and out what the execution would have left
   there, with the accounts to store acquired.  room_now is from
   result_holds. */
static void
result_apply( fd_runtime_t *      rt,
              fd_bank_t *         bank,
              early_out_t const * r,
              early_now_t const * room_now,
              fd_txn_out_t *      out,
              long                start ) {
  uchar const * base = (uchar const *)r;
  ulong         cnt  = r->acct_cnt;
  fd_runtime_sysvar_cache_refresh( rt, bank ); /* stake updates look at it */

  out->err     = r->err;
  out->details = r->details;
  if( FD_UNLIKELY( fd_zk_execwit_cpi_enabled ) ) {
    ulong off = fd_ulong_align_up( sizeof(early_out_t), 8UL );
    fd_zk_execwit_cpi_restore( out, base+off, r->key_off-off );
  }
  out->details.load_start_ticks   = start;
  out->details.commit_start_ticks = LONG_MAX;
  out->accounts.is_setup               = 1;
  out->accounts.is_bundle              = 0;
  out->accounts.cnt                    = cnt;
  out->accounts.executable_cnt         = 0UL;
  out->accounts.executable_skipped_cnt = 0;
  memcpy( out->accounts.keys, base+r->key_off, cnt*sizeof(fd_pubkey_t) );
  memset( out->accounts.is_writable, 0, sizeof(out->accounts.is_writable) );
  memcpy( out->accounts.is_writable, r->is_writable, cnt );
  memset( out->accounts.account_acquired, 0, sizeof(out->accounts.account_acquired) );
  memset( out->accounts.account,          0, cnt*sizeof(fd_acc_t *) );
  memset( out->accounts.stake_update, 0, 5UL*MAX_TX_ACCOUNT_LOCKS ); /* and those after it, see fd_runtime_new_txn_out */
  memcpy( out->accounts.stake_update, r->stake_update, cnt );
  memcpy( out->accounts.vote_update,  r->vote_update,  cnt );
  out->accounts.nonce_idx_in_txn            = r->nonce_idx;
  out->accounts.nonce_rollback_data_len     = r->nonce_rollback_data_len;
  out->accounts.fee_payer_rollback_lamports = room_shifted_balance( r, room_now, FD_FEE_PAYER_TXN_IDX, r->fee_payer_rollback_lamports );
  memcpy( out->accounts.nonce_rollback_data, base+r->nonce_off, r->nonce_rollback_data_len );

  early_store_t const *     st   = (early_store_t     const *)( base+r->store_off );
  early_acct_meta_t const * meta = (early_acct_meta_t const *)( base+r->meta_off  );
  fd_acc_t *            acquired = rt->accounts.account;
  uchar const *         key[ ACCT_MAX ];
  int                   wr [ ACCT_MAX ];
  for( ulong k=0UL; k<r->store_cnt; k++ ) { key[ k ] = out->accounts.keys[ st[ k ].idx ].uc; wr[ k ] = 1; }
  fd_accdb_found_t found[ ACCT_MAX ];
  fd_accdb_find      ( rt->accdb, bank->accdb_fork_id, r->store_cnt, key, found );
  fd_accdb_acquire_ab( rt->accdb, bank->accdb_fork_id, r->store_cnt, key, wr, found, acquired, 0UL, NULL, NULL, NULL );
  rt->accounts.account_cnt    = r->store_cnt;
  rt->accounts.executable_cnt = 0UL;
  for( ulong k=0UL; k<r->store_cnt; k++ ) {
    ulong      i   = st[ k ].idx;
    fd_acc_t * acc = &acquired[ k ];
    out->accounts.account         [ i ] = acc;
    out->accounts.account_acquired[ i ] = 1;
    out->accounts.touched         [ i ] = 1;
    if( FD_UNLIKELY( r->err.txn_err ) ) continue; /* the commit rolls them back */
    acc->lamports   = room_shifted_balance( r, room_now, i, st[ k ].lamports );
    acc->executable = st[ k ].executable;
    memcpy( acc->owner, st[ k ].owner, 32UL );
    uchar const * data = base+st[ k ].data_off;
    if( st[ k ].how==STORE_DATA_RUNS ) { /* what was stored to, and nothing else, whether or not is_merged */
      for( uint q=0U; q<st[ k ].run_cnt; q++ ) {
        ulong lo = FD_LOAD( uint, data     );
        ulong sz = FD_LOAD( uint, data+4UL );
        fd_accdb_acc_own_range( acc, lo, sz );
        memcpy( acc->data+lo, data+8UL, sz );
        data += 8UL+fd_ulong_align_up( sz, 8UL );
      }
    } else if( st[ k ].how==STORE_DATA_ALL && is_merged( room_now, i ) ) {
      /* Words with a room are as the run found them, or it did not store
         to them: no data_moved */
      fd_accdb_acc_own( acc );
      uint shift = fd_wavestate_chunk_shift( st[ k ].data_len );
      for( ulong bits=meta[ i ].written_chunks, lo, hi; written_run_next( &bits, st[ k ].data_len, shift, &lo, &hi ); ) {
        memcpy( acc->data+lo, data+lo, hi-lo );
      }
    } else if( st[ k ].how==STORE_DATA_ALL && st[ k ].data_len ) {
      fd_accdb_acc_replace_data( acc, data, st[ k ].data_len );
      data_moved( r, room_now, i, acc->data );
    }
    acc->data_len = st[ k ].data_len;
  }
  rt->metrics.cu_cum += out->details.compute_budget.compute_unit_limit-out->details.compute_budget.compute_meter;
  out->details.check_start_ticks = out->details.exec_start_ticks = fd_tickcount();
}

/* result_differs says what differs between a result and what the runtime
   just made of the same transaction, or returns NULL. */
static char const *
result_differs( early_out_t const * r,
                early_now_t const * room_now,
                fd_txn_out_t *      out ) {
  uchar const * base = (uchar const *)r;
  ulong         cnt  = r->acct_cnt;
  if( !out->err.is_committable ) return "it cannot be committed";
  if( out->err.txn_err!=r->err.txn_err || out->err.is_fees_only!=r->err.is_fees_only || out->err.is_noop!=r->err.is_noop ) return "the error";
  if( out->err.txn_err==FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR &&
      ( out->err.exec_err!=r->err.exec_err || out->err.exec_err_kind!=r->err.exec_err_kind || out->err.exec_err_idx!=r->err.exec_err_idx || out->err.custom_err!=r->err.custom_err ) ) return "the instruction error";
  if( out->details.compute_budget.compute_meter!=r->details.compute_budget.compute_meter ||
      out->details.compute_budget.compute_unit_limit!=r->details.compute_budget.compute_unit_limit ) return "the compute units";
  if( out->details.execution_fee!=r->details.execution_fee || out->details.priority_fee!=r->details.priority_fee ) return "the fee";
  if( out->details.tips!=r->details.tips ) return "the tips";
  if( out->details.signature_count!=r->details.signature_count ) return "the signature count";
  if( out->details.loaded_accounts_data_size!=r->details.loaded_accounts_data_size ) return "the size of the loaded accounts";
  if( memcmp( &out->details.txn_cost, &r->details.txn_cost, sizeof(out->details.txn_cost) ) ) return "the cost";
  if( memcmp( &out->details.blake_txn_msg_hash, &r->details.blake_txn_msg_hash, 32UL ) || memcmp( &out->details.blockhash, &r->details.blockhash, 32UL ) ) return "the message hash";
  if( out->accounts.cnt!=cnt || memcmp( out->accounts.keys, base+r->key_off, cnt*sizeof(fd_pubkey_t) ) ) return "the accounts";
  if( memcmp( out->accounts.is_writable, r->is_writable, cnt ) ) return "what is writable";
  if( out->accounts.nonce_idx_in_txn!=r->nonce_idx ) return "the nonce account";
  if( out->err.txn_err ) {
    if( out->err.is_noop ) return NULL;
    if( out->accounts.fee_payer_rollback_lamports!=room_shifted_balance( r, room_now, FD_FEE_PAYER_TXN_IDX, r->fee_payer_rollback_lamports ) ) return "the balance of the fee payer";
    if( r->nonce_idx!=ULONG_MAX && ( out->accounts.nonce_rollback_data_len!=r->nonce_rollback_data_len ||
                                     memcmp( out->accounts.nonce_rollback_data, base+r->nonce_off, r->nonce_rollback_data_len ) ) ) return "the nonce";
    return NULL;
  }

  early_store_t const *     st   = (early_store_t     const *)( base+r->store_off );
  early_acct_meta_t const * meta = (early_acct_meta_t const *)( base+r->meta_off  );
  ulong k = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    if( !out->accounts.is_writable[ i ] || !out->accounts.touched[ i ] ) continue;
    fd_acc_t * acc = out->accounts.account[ i ];
    if( FD_UNLIKELY( acc->pd_write ) ) return "a programdata write";
    if( FD_UNLIKELY( !acc->lamports ) ) { /* as fd_runtime_commit_txn */
      acc->data_len   = 0UL;
      acc->executable = 0;
      memset( acc->owner, 0, 32UL );
    }
    int su = out->accounts.stake_update[ i ], vu = out->accounts.vote_update[ i ];
    if( !fd_runtime_account_changed( acc ) && !su && !vu ) continue;
    if( FD_UNLIKELY( k==r->store_cnt || st[ k ].idx!=i ) ) return "which accounts change";
    early_store_t const * s = &st[ k++ ];
    if( !!su!=!!r->stake_update[ i ] || !!vu!=!!r->vote_update[ i ] ) return "the stake and vote updates";
    if( room_shifted_balance( r, room_now, i, s->lamports )!=acc->lamports ) return "a balance";
    if( s->data_len!=acc->data_len || s->executable!=!!acc->executable || memcmp( s->owner, acc->owner, 32UL ) ) return "an owner, a size or a flag";
    uchar const * data = base+s->data_off;
    ulong         at   = 0UL; /* everything before is equal */
    int           eq   = 1;
    if( s->how==STORE_DATA_ALL && is_merged( room_now, i ) ) {
      uint shift = fd_wavestate_chunk_shift( s->data_len );
      for( ulong bits=meta[ i ].written_chunks, lo, hi; eq && written_run_next( &bits, s->data_len, shift, &lo, &hi ); ) {
        eq = !memcmp( acc->data+at, acc->prior_data+at, lo-at ) && !memcmp( acc->data+lo, data+lo, hi-lo );
        at = hi;
      }
      eq = eq && !memcmp( acc->data+at, acc->prior_data+at, s->data_len-at );
    }
    else if( s->how==STORE_DATA_ALL ) {
      uchar moved[ FD_EXEC_PAYER_DATA_ACCT_MAX ];
      if( FD_LIKELY( r->data_room_cnt && s->data_len<=sizeof(moved) ) ) { /* no longer account has a room */
        memcpy( moved, data, s->data_len );
        data_moved( r, room_now, i, moved );
        data = moved;
      }
      eq = !memcmp( data, acc->data, s->data_len );
    }
    else if( s->how==STORE_DATA_SAME || s->how==STORE_DATA_SAME_OV ) eq = !memcmp( acc->data, acc->prior_data, acc->data_len );
    else {
      for( uint q=0U; q<s->run_cnt && eq; q++ ) {
        ulong lo  = FD_LOAD( uint, data     );
        ulong sz  = FD_LOAD( uint, data+4UL );
        ulong end = fd_ulong_min( lo+sz, acc->data_len );
        if( lo>=acc->data_len ) break;
        eq   = !memcmp( acc->data+at, acc->prior_data+at, lo-at ) && !memcmp( acc->data+lo, data+8UL, end-lo );
        at   = end;
        data += 8UL+fd_ulong_align_up( sz, 8UL );
      }
      eq = eq && !memcmp( acc->data+at, acc->prior_data+at, acc->data_len-at );
    }
    if( FD_UNLIKELY( !eq ) ) return "the data of an account";
  }
  return k==r->store_cnt ? NULL : "which accounts change";
}

int
fd_exec_early_execute( fd_exec_early_tile_t * tile,
                       fd_runtime_t *         rt,
                       fd_bank_t *            bank,
                       fd_txn_in_t const *    txn_in,
                       fd_txn_out_t *         txn_out ) {
  fd_exec_early_t * early = tile->early;
  long              start = fd_tickcount();
  ulong             idx   = txn_in->index_in_slot;
  int               turn  = FD_EXEC_EARLY_TURN_NONE;
  ulong             word  = ENT_NONE;
  early_block_t *   b     = NULL;
  tile->turn_block = NULL;
  tile->turn_idx   = ULONG_MAX;

  if( FD_UNLIKELY( early->mode==FD_EXEC_EARLY_SELF ) ) {
    int able = bank->lthash_mode!=FD_BANK_LTHASH_MODE_INBAND && bank->parent_accdb_fork_id.val!=USHORT_MAX &&
               !rt->log.capture_ctx && !rt->log.dump_proto_ctx && !rt->log.enable_log_collector && !fd_bank_report_runtime_diffs( bank );
    if( FD_LIKELY( able ) ) {
      int   why;
      ulong id = early_run( tile, rt, bank, NULL, NULL, txn_in, txn_out, &why );
      if( FD_LIKELY( id!=ULONG_MAX ) ) { word = ENT_DONE_AT( tile->tile_idx, id ); why = FD_EXEC_EARLY_RUN_KEPT; }
      else                             word = ENT_BAD;
      tile->metrics.run[ why ]++;
      tile->metrics.run_ticks += (ulong)( fd_tickcount()-start );
    }
  } else {
    ulong open = FD_VOLATILE_CONST( early->open );
    if( FD_LIKELY( open && open>>8==bank->bank_seq && idx<FD_EXEC_EARLY_TXN_MAX ) ) {
      /* The block stays open: its last transaction is not done */
      b = &early->block[ ( open&255UL )-1UL ];
      tile->turn_block = b;
      tile->turn_idx   = idx;
      if( FD_LIKELY( idx<FD_VOLATILE_CONST( b->txn_cnt ) ) ) {
        word            = FD_ATOMIC_XCHG( &b->ent[ idx ].state, ENT_TURN );
        tile->last_prog = b->hint[ idx ].prog;
      }
    }
  }

  early_res_t *       res       = NULL;
  early_out_t const * r         = NULL;
  ulong               taken     = 0UL;
  early_now_t         room_now[ 1 ];
  switch( ENT_ST( word ) ) {
  case ENT_RUN:
    fd_exec_early_stop( early, ENT_TILE( word ) );
    turn = FD_EXEC_EARLY_TURN_RUNNING;
    break;
  case ENT_BAD: turn = FD_EXEC_EARLY_TURN_REFUSED; break;
  case ENT_DONE: {
    early_tile_shm_t * at = tile_shm( early, ENT_TILE( word ) );
    ulong              id = ENT_ID( word );
    res   = &at->res[ id%RES_MAX ];
    taken = ( id<<2 )|RES_TAKEN;
    turn  = FD_EXEC_EARLY_TURN_REFUSED; /* given up for another result */
    if( FD_UNLIKELY( FD_ATOMIC_CAS( &res->state, ( id<<2 )|RES_KEPT, taken )!=( ( id<<2 )|RES_KEPT ) ) ) break;
    r = (early_out_t const *)( at->mem+res->off%RES_MEM_SZ );
    break;
  }
  default: break;
  }

  /* Match either an intra-block result for bank->bank_seq or a
     byte-for-byte verified cross-block guess whose blockhash is still
     recent in bank. */
  int matched = 0;
  if( FD_LIKELY( r && r->index_in_slot==(uint)idx ) ) {
    if( FD_LIKELY( !r->is_guess ) ) {
      matched = r->bank_seq==bank->bank_seq;
    } else if( b && b->guess_verified_seq && r->guess_seq==b->guess_verified_seq ) {
      matched = fd_txn_blockhash_is_recent( bank, txn_in );
    }
  }
  uint tier_flags = 0U;
  if( FD_LIKELY( matched ) ) {
    turn = result_holds( tile, rt->accdb, bank->accdb_fork_id, b, r, 1 /* at_turn */, room_now, &tier_flags );
    /* The same message may have come before in the block (or parent) */
    if( FD_LIKELY( turn_takes( turn ) && rt->status_cache && r->nonce_idx==ULONG_MAX ) ) {
      if( FD_UNLIKELY( fd_txncache_query( rt->status_cache, bank->txncache_fork_id, r->details.blockhash.uc, r->details.blake_txn_msg_hash.uc ) ) ) {
        tile->metrics.stale_dup++;
        turn = FD_EXEC_EARLY_TURN_STALE;
      }
    }
  }
  tile->metrics.turn[ turn ]++;
  if( r ) tile->metrics.spent[ turn_takes( turn ) ? FD_EXEC_EARLY_SPENT_USED : FD_EXEC_EARLY_SPENT_STALE ] += r->ticks;
  if( FD_LIKELY( !( r && r->is_guess ) ) ) { /* the worth of a guess says nothing about the runs for the block itself */
    if(      turn_takes( turn )                                                       ) FD_VOLATILE( tile->shm->took ) = tile->shm->took+1UL;
    else if( ENT_ST( word )==ENT_RUN || ENT_ST( word )==ENT_DONE ) FD_VOLATILE( tile->shm->lost ) = tile->shm->lost+1UL;
  }

  if( FD_LIKELY( turn_takes( turn ) && r ) ) {
    if( r->ov_in_cnt )   tile->metrics.overlay_taken++;
    if( r->is_guess  )   tile->metrics.cross_taken++;
    if( tier_flags & 1U ) tile->metrics.tier1_taken++;
    if( tier_flags & 2U ) tile->metrics.tier3_taken++;
    if( tier_flags & 4U ) tile->metrics.data_moved_taken++;
    if( tier_flags & 8U ) tile->metrics.merged_taken++;
  }

  int took = turn_takes( turn ) && early->mode!=FD_EXEC_EARLY_VERIFY;
  if( FD_LIKELY( took ) ) result_apply( rt, bank, r, room_now, txn_out, start );
  else {
    long begin = fd_tickcount();
    fd_runtime_prepare_and_execute_txn( rt, bank, txn_in, txn_out );
    if( FD_LIKELY( early->park && b && idx<FD_VOLATILE_CONST( b->txn_cnt ) ) ) cost_record( early, b->hint[ idx ].prog, fd_tickcount()-begin );
  }

  if( FD_UNLIKELY( turn_takes( turn ) && early->mode==FD_EXEC_EARLY_VERIFY ) ) {
    char const * differs = result_differs( r, room_now, txn_out );
    if( FD_UNLIKELY( differs ) ) {
      FD_BASE58_ENCODE_64_BYTES( txn_in->txn->payload+TXN( txn_in->txn )->signature_off, sig );
      FD_LOG_ERR(( "slot %lu transaction %lu (%s): an early run (guess=%u ov=%u) and the one at its turn differ in %s",
                   bank->f.slot, idx, sig, (uint)r->is_guess, (uint)r->ov_in_cnt, differs ));
    }
  }

  if( FD_LIKELY( r ) ) {
    FD_COMPILER_MFENCE();  /* our reads before its memory is given back */
    FD_VOLATILE( res->state ) = taken-RES_TAKEN+RES_FREE;
  }
  return took;
}

void
fd_exec_early_passed( fd_exec_early_tile_t * tile,
                      fd_bank_t const *      bank,
                      ulong                  index_in_slot ) {
  fd_exec_early_t * early = tile->early;
  ulong             open  = FD_VOLATILE_CONST( early->open );
  if( FD_UNLIKELY( !early->park || !open || open>>8!=bank->bank_seq ) ) return;
  early_block_t * b = &early->block[ ( open&255UL )-1UL ]; /* stays open: the block's last transaction is not known to be done */
  if( FD_UNLIKELY( index_in_slot>=FD_VOLATILE_CONST( b->txn_cnt ) ) ) return;
  FD_ATOMIC_XCHG( &b->ent[ index_in_slot ].state, ENT_COMMITTED );
  FD_ATOMIC_FETCH_AND_ADD( &b->turns, 1U );
  wake( tile, b, index_in_slot );
}

void
fd_exec_early_committed( fd_exec_early_tile_t * tile,
                         fd_runtime_t const *   rt ) {
  early_block_t * b = tile->turn_block;
  if( FD_LIKELY( b ) ) {
    if( FD_LIKELY( tile->turn_idx<FD_EXEC_EARLY_TXN_MAX ) ) {
      FD_VOLATILE( b->ent[ tile->turn_idx ].state ) = ENT_COMMITTED;
    }
    FD_ATOMIC_FETCH_AND_ADD( &b->turns, 1U ); /* a fence: the commit, the count, the tags */
    int known = tile->turn_idx<FD_VOLATILE_CONST( b->txn_cnt );
    for( ulong i=0UL; i<rt->accounts.account_cnt; i++ ) {
      fd_acc_t const * acc = &rt->accounts.account[ i ];
      if( FD_UNLIKELY( !acc->_writable ) ) continue;
      fd_pubkey_t key; memcpy( key.uc, acc->pubkey, 32UL );
      int plain_sol = !acc->data_len && !acc->prior_data_len && acc->lamports && acc->prior_lamports &&
                      !acc->executable && !acc->prior_executable && !memcmp( acc->owner, acc->prior_owner, 32UL );
      if( FD_LIKELY( tile->early->park ) ) pwrote_record( tile->early, name_of( &key ), known ? b->hint[ tile->turn_idx ].prog : 0U, acc->commit && !plain_sol );
      else                                 wprob_record ( tile->early, &key, acc->commit && !plain_sol );
      if( FD_LIKELY( !acc->commit ) ) continue;
      if( FD_UNLIKELY( acc->pd_write || acc->executable || acc->prior_executable ||
                       !memcmp( acc->owner,       fd_solana_bpf_loader_v4_program_id.key, 32UL ) ||
                       !memcmp( acc->prior_owner, fd_solana_bpf_loader_v4_program_id.key, 32UL ) ) ) {
        FD_VOLATILE( b->prog_written ) = 1U;
      }
      ulong * tag = tag_of( b, &key );
      for( ulong w=0UL; w<TAG_WORD; w++ ) {
        if( FD_LIKELY( !FD_VOLATILE_CONST( tag[ w ] ) ) ) continue;
        FD_ATOMIC_FETCH_AND_OR( &b->suspect[ w ], FD_ATOMIC_XCHG( &tag[ w ], 0UL ) );
      }
    }
    if( FD_LIKELY( known && tile->early->park ) ) wake( tile, b, tile->turn_idx );
  }
  tile->turn_block  = NULL;
  tile->turn_idx    = ULONG_MAX;
  tile->quiet_until = fd_tickcount()+tile->quiet_ticks;
}
