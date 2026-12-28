/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef HEADER_fd_src_flamenco_runtime_fd_exec_early_h
#define HEADER_fd_src_flamenco_runtime_fd_exec_early_h

/* fd_exec_early runs transactions of a block before their turn.

   Most of a block's time is one long chain of transactions that wait
   for each other because they lock the same accounts, although most of
   them leave these accounts as they were.  While one execution tile
   walks the chain, the others would be idle.  They run the coming
   transactions ahead, on whatever is in the accounts database, and keep
   what came out with the names of all account versions they read
   (fd_accdb_names).  When the turn of a transaction comes, its tile
   looks whether all of these names are still in place.  If so, the
   result is what executing it now would give, and only has to be
   committed.  If not, the transaction is executed as ever.

   An early run changes nothing but its own memory: not the bank, not
   the accounts database, not the order in which the scheduler hands out
   transactions.  A wrong or late one costs idle time, and cache and
   memory bandwidth that tiles with a turn could use.  So while too few
   results are taken, blocks do without (BRAKE_MIN in the source).

   What an execution reads, and why its result holds at the turn:

     accounts the transaction   named.  A version that this block has
     names                      written is copied (fd_accdb_read_named),
                                since its writer may rewrite it in
                                place.  Any other is what the parent's
                                fork sees too, and is acquired there.
     programdata of programs    read from the parent's fork.  What has
     it names                   become of it in this block is asked too,
                                so it is named, and a run that finds a
                                version of this block is not kept.
     lookup tables              read from the parent's fork, as always
     sysvars                    the tile's cache for this bank, or the
                                predicted cache for a child, verified
                                when that child opens
     slot, features, rent,      fields of the bank that are set at the
     fees, epoch stakes,        start of the block and not written until
     blockhash queue            its last transaction is done
     status cache               asked again at the turn
     program cache, native      hold only what follows from the bytes of
     code, address cache        a program or a seed
     block cost limits          tested at commit, as always

   One payer often sends many transactions in a row, and each of them
   changes its balance.  So a run is watched for what it asks about that
   balance (fd_exec_payer.h), and if nothing but the fee payer has
   changed, and of it only the balance, to one that gives the same
   answers, then the result holds too, with the difference added.

   Every result is entered in a table under the accounts it read.  A
   commit looks up there what it changed, and the results it finds are
   looked at again by the tiles that run ahead, and made again if they do
   not hold any more.  This is only so that they are ready in time: what
   decides is the comparison at the turn.

   Two transactions may write to different parts of one account.  The
   accounts database knows which of an account's 64 chunks were changed
   since a version (fd_accdb_read_meta_tier), and a run which chunks it
   read and which it stored to.  If those that were changed are among
   neither, the result holds, and only the chunks that the run stored to
   are put into the account as it is now: all of them, also those that
   the run left as they were.  A run that does not know what it stored to
   counts as one that stored to everything.

   Transactions that name a program loader are never run early.

   fd_exec_early_t is memory that the replay tile and all execution
   tiles share.  The replay tile leaves the transactions of a block
   there as it parses them, and says which block is being executed.
   Idle execution tiles take work from it on their own: the scheduler
   has no part in this, and no message is sent. */

#include "fd_runtime.h"
#include "fd_bank.h"
#include "../alpenglow/fd_block_marker.h"

#define FD_EXEC_EARLY_ALIGN     (4096UL)
#define FD_EXEC_EARLY_TILE_MAX  (64UL)

/* Blocks whose transactions can be held at a time, and transactions of
   each.  Those of further blocks, and further ones of a block, are not
   run early, and are counted in fd_exec_early_metrics_t.dropped. */
#define FD_EXEC_EARLY_BLOCK_MAX (16UL)
#define FD_EXEC_EARLY_TXN_MAX   (8192UL)

/* How many of the transactions whose turn has not come, from the first
   one in the block, are looked at for an early run. */
#define FD_EXEC_EARLY_WINDOW    (64UL)

/* The first so many of them are run in order.  Which of the others is
   next depends on how long it may take, whether it calls the program
   that the tile ran last, and how far away its turn is. */
#define FD_EXEC_EARLY_URGENT    (8UL)

/* FD_EXEC_EARLY_VERIFY: whenever a result is taken, execute the
   transaction as well, compare, and stop at a difference.
   FD_EXEC_EARLY_SELF: run every transaction early in its own turn, just
   before, and take the result.  Tests the run and the commit from its
   result on all transactions, without any concurrency. */
#define FD_EXEC_EARLY_ON     (0)
#define FD_EXEC_EARLY_VERIFY (1)
#define FD_EXEC_EARLY_SELF   (2)

/* Added to a mode: a transaction whose accounts will still be changed by
   one before it is not run early until that one has left a result or is
   committed, and one with a stale result not again.  Those that have the
   longest chain behind them are run first. */
#define FD_EXEC_EARLY_PARK   (4)

/* What became of early runs */
#define FD_EXEC_EARLY_RUN_KEPT          (0) /* there is a result */
#define FD_EXEC_EARLY_RUN_LATE          (1) /* the turn came first */
#define FD_EXEC_EARLY_RUN_LOADER        (2) /* names a loader, or a program this block changed */
#define FD_EXEC_EARLY_RUN_LOOKUP        (3) /* lookup tables do not resolve */
#define FD_EXEC_EARLY_RUN_COPY          (4) /* accounts too large to copy, or being written */
#define FD_EXEC_EARLY_RUN_UNCOMMITTABLE (5) /* it would not go into a block as things are */
#define FD_EXEC_EARLY_RUN_FULL          (6) /* no room for the result */
#define FD_EXEC_EARLY_RUN_STOPPED       (7) /* the tile was given a task */
#define FD_EXEC_EARLY_RUN_CNT           (8)

/* What transactions found at their turn */
#define FD_EXEC_EARLY_TURN_TAKEN        (0) /* committed from an early result */
#define FD_EXEC_EARLY_TURN_NONE         (1) /* no early run was started */
#define FD_EXEC_EARLY_TURN_RUNNING      (2) /* one was under way */
#define FD_EXEC_EARLY_TURN_REFUSED      (3) /* one ended without a result to take */
#define FD_EXEC_EARLY_TURN_STALE_PAYER  (4) /* only the fee payer had changed, but not only its balance, or by too much */
#define FD_EXEC_EARLY_TURN_STALE        (5) /* another account had changed */
#define FD_EXEC_EARLY_TURN_TAKEN_MOVED  (6) /* committed from an early result, the fee payer's balance had moved */
#define FD_EXEC_EARLY_TURN_CNT          (7)

/* Who saw the fee payer's balance in a run that left a result.  If more
   than one did, PROGRAM, or else the first of these. */
#define FD_EXEC_EARLY_PAYER_UNSEEN  (0)
#define FD_EXEC_EARLY_PAYER_RUNTIME (1) /* the runtime or a native program */
#define FD_EXEC_EARLY_PAYER_SYSCALL (2) /* a system call */
#define FD_EXEC_EARLY_PAYER_INTERP  (3) /* an interpreted program had it */
#define FD_EXEC_EARLY_PAYER_PROGRAM (4) /* native code */
#define FD_EXEC_EARLY_PAYER_CNT     (5)

/* What became of the time that early runs took */
#define FD_EXEC_EARLY_SPENT_USED    (0) /* the turn took the result */
#define FD_EXEC_EARLY_SPENT_AGAIN   (1) /* the result went stale before the turn, and was made again */
#define FD_EXEC_EARLY_SPENT_STALE   (2) /* it was found stale at the turn */
#define FD_EXEC_EARLY_SPENT_STOPPED (3) /* given up, as the tile was given a task or the turn had come */
#define FD_EXEC_EARLY_SPENT_LATE    (4) /* the turn came before the result */
#define FD_EXEC_EARLY_SPENT_OTHER   (5) /* there was no result to keep */
#define FD_EXEC_EARLY_SPENT_CNT     (6)

struct fd_exec_early_metrics {
  ulong spent[ FD_EXEC_EARLY_SPENT_CNT ]; /* ticks */
  ulong run [ FD_EXEC_EARLY_RUN_CNT  ];
  ulong turn[ FD_EXEC_EARLY_TURN_CNT ];
  ulong payer[ FD_EXEC_EARLY_PAYER_CNT ];
  ulong payer_again;      /* runs made a second time because native code touched the fee payer's balance */
  ulong again;            /* runs that replaced a result found stale before the turn */
  ulong looked;           /* results looked at again because something they read was changed */
  ulong run_ticks;        /* spent in early runs */
  ulong check_ticks;      /* spent looking whether results are stale */
  ulong copied_bytes;     /* account data copied for early runs */
  ulong kept_bytes;       /* account data in results */
  ulong stale_dup;        /* results rejected at the turn because the message was already processed */
  ulong overlay_reads;    /* accounts staged from an uncommitted predecessor overlay */
  ulong overlay_taken;    /* overlay-chained results taken at their turn */
  ulong gated_waits;      /* candidate runs deferred by write-probability gating */
  ulong cross_runs;       /* cross-block speculative runs kept */
  ulong cross_sysvar_copies; /* predicted sysvar caches installed on the runtime */
  ulong cross_taken;      /* cross-block results taken at their turn */
  ulong cross_mispredict; /* cross-block guess batches discarded at block open */
  ulong tier1_taken;      /* results validated via Tier-1 unread account.data severing */
  ulong tier3_taken;      /* results validated via Tier-3 disjoint 64-bit read_chunks */
  ulong data_moved_taken; /* results validated via Tier-2 rooms of u64 words inside account.data */
  ulong merged_taken;     /* results of which only the chunks they stored to were put into an account that others had written */
  ulong asked;            /* how often it was asked whether a transaction has to wait (FD_EXEC_EARLY_PARK) */
  ulong woken;            /* transactions that waited, and what they waited for is over */
  ulong pull_ahead;       /* runs begun before those of transactions with an earlier turn */
  ulong dropped;          /* transactions there was no room for, see FD_EXEC_EARLY_TXN_MAX */
  ulong braked;           /* blocks without early runs, because too few results of those before were taken */
};
typedef struct fd_exec_early_metrics fd_exec_early_metrics_t;

typedef struct fd_exec_early_private      fd_exec_early_t;
typedef struct fd_exec_early_tile_private fd_exec_early_tile_t;

FD_PROTOTYPES_BEGIN

/* The shared memory, for tile_cnt execution tiles.  footprint returns 0
   if that is too many. */

FD_FN_CONST ulong
fd_exec_early_footprint( ulong tile_cnt );

void *
fd_exec_early_new( void * mem,
                   ulong  tile_cnt,
                   int    mode );

fd_exec_early_t *
fd_exec_early_join( void * mem );

/* ---- replay tile ---- */

/* fd_exec_early_publish leaves transaction index_in_slot of the bank's
   block for early runs: able>0 when eligible, able<0 when skipped by
   early runs, and 0 when its lookup tables did not resolve.  All of a
   block's transactions have to come, in order. */

void
fd_exec_early_publish( fd_exec_early_t *  early,
                       ulong              bank_idx,
                       ulong              index_in_slot,
                       fd_txn_p_t const * txn,
                       int                able );

/* fd_exec_early_publish_memo is the same for a transaction whose lookup
   tables resolved to the alt_cnt addresses alt, writable ones first, and
   that has a memo (fd_txn_memo.h): use memo_seq of the one at index memo_idx, if
   memo_seq is not 0.  Early runs take from it what is there and leave
   the message hash, so that the turn has it even if the result does not
   hold. */

void
fd_exec_early_publish_memo( fd_exec_early_t *  early,
                            ulong              bank_idx,
                            ulong              index_in_slot,
                            fd_txn_p_t const * txn,
                            int                able,
                            ulong const        alt[][ 4 ],
                            ulong              alt_cnt,
                            ulong              memo_idx,
                            ulong              memo_seq );

/* fd_exec_early_dispatched notes that transaction index_in_slot of the
   bank's block has been dispatched for its turn, so idle tiles do not
   begin a new early run on it, while any result already kept stays
   available for the turn. */

void
fd_exec_early_dispatched( fd_exec_early_t * early,
                          ulong             bank_idx,
                          ulong             index_in_slot );

/* fd_exec_early_open lets execution tiles run transactions of the
   bank's block early.  Everything that is constant during its
   transactions must be set, and the block that was open before must
   have been closed. */

void
fd_exec_early_open( fd_exec_early_t * early,
                    ulong             bank_idx,
                    ulong             bank_seq );

/* fd_exec_early_guess_drain_begin closes the guess for the next block
   and stops who runs under it, without waiting.  The next open, arm or
   close waits. */

void
fd_exec_early_guess_drain_begin( fd_exec_early_t * early );

/* fd_exec_early_open_bank verifies any cross-block predicted sysvars
   for bank against its real accdb/bank state (promoting valid pre-run
   results or resetting on misprediction) and opens bank for early runs. */

void
fd_exec_early_open_bank( fd_exec_early_t * early,
                         fd_accdb_t *      accdb,
                         fd_bank_t const * bank,
                         int               is_epoch_boundary );

/* fd_exec_early_guess_arm predicts child_slot's deterministic sysvars
   (Clock, SlotHashes, RecentBlockhashes) from parent_bank + its parsed
   footer and final PoH hash, allowing idle tiles to speculatively run
   child_bank_idx's transactions during parent_bank's tail and BLOCK_END. */

void
fd_exec_early_guess_arm( fd_exec_early_t *         early,
                         fd_accdb_t *              accdb,
                         fd_bank_t const *         parent_bank,
                         ulong                     child_bank_idx,
                         ulong                     child_slot,
                         fd_block_footer_t const * parent_footer,
                         fd_hash_t const *         parent_poh );

/* fd_exec_early_skip_bank is for a block that starts and does not run
   early.  It ends all guesses, as opening the block would: their parent
   may become the root from now on, and a root cannot be run on.
   Returns the ticks spent waiting for tiles. */

ulong
fd_exec_early_skip_bank( fd_exec_early_t * early,
                         ulong             bank_idx );

/* fd_exec_early_open_bank_idx returns the bank_idx of the currently
   open block, or ULONG_MAX if none is open. */

ulong
fd_exec_early_open_bank_idx( fd_exec_early_t const * early );

/* fd_exec_early_guess_mispredicts returns the cumulative count of
   cross-block guess batches discarded at block open due to mismatch. */

ulong
fd_exec_early_guess_mispredicts( fd_exec_early_t const * early );

/* fd_exec_early_close_block_end closes open early runs of bank_idx at
   BLOCK_END while allowing an armed cross-block guess for its child to
   keep running during footer/reward finalization.  If bank_idx is later
   marked dead or pruned, fd_exec_early_close drains the guess too. */

ulong
fd_exec_early_close_block_end( fd_exec_early_t * early,
                               ulong             bank_idx );

/* fd_exec_early_close ends early runs of the bank's block and forgets
   its transactions.  When it returns no tile reads the bank or its fork
   on behalf of an early run any more.  To be called when the block's
   last transaction is done, before anything of the bank changes, and in
   any case before the bank or its forks go away.  Does nothing if the
   block is not known (any more).  Returns the ticks spent waiting for
   tiles to finish what they had begun. */

ulong
fd_exec_early_close( fd_exec_early_t * early,
                     ulong             bank_idx );

/* fd_exec_early_running returns where the set of tiles is that are in an
   early run right now (bit i: tile i).  They have no task, but would let
   one wait until the run is over.  A hint. */

ulong const *
fd_exec_early_running( fd_exec_early_t const * early );

/* fd_exec_early_since returns where it is kept when each of these tiles
   began with its run, in ticks.  NULL without FD_EXEC_EARLY_PARK. */

long const *
fd_exec_early_since( fd_exec_early_t const * early );

/* fd_exec_early_idle returns where the set of completely idle tiles is
   kept by the scheduler (bit i: tile i), so early runs always leave at
   least one idle tile poised for ready critical-path tasks. */

ulong *
fd_exec_early_idle( fd_exec_early_t * early );

/* fd_exec_early_stop makes a tile give up the early run it is in, if it
   is in one, at the next instruction or call: a transaction whose turn
   has come is on its way to it. */

void
fd_exec_early_stop( fd_exec_early_t * early,
                    ulong             tile_idx );

/* ---- execution tile ---- */

/* fd_exec_early_tile_new gets the tile's private memory from the
   operating system, so it has to be called outside of the sandbox.
   Returns NULL if there is none. */

fd_exec_early_tile_t *
fd_exec_early_tile_new( fd_exec_early_t * early,
                        ulong             tile_idx );

/* fd_exec_early_tile_set_memo tells the tile where the memos are that
   fd_exec_early_publish_memo is about. */

void
fd_exec_early_tile_set_memo( fd_exec_early_tile_t * tile,
                             fd_txn_memo_t *        memo,
                             ulong                  memo_cnt );

/* fd_exec_early_poll does one piece of work for a transaction whose
   turn has not come, if there is one, and returns whether there was.
   Overwrites txn_out. */

int
fd_exec_early_poll( fd_exec_early_tile_t * tile,
                    fd_runtime_t *         runtime,
                    fd_banks_t *           banks,
                    fd_txn_out_t *         txn_out );

/* fd_exec_early_execute is fd_runtime_prepare_and_execute_txn for a
   transaction whose turn has come: what it leaves in runtime and txn_out
   is to be committed or canceled in the same way.  It takes the result
   of an early run if there is one that holds.  Returns whether it did. */

int
fd_exec_early_execute( fd_exec_early_tile_t * tile,
                       fd_runtime_t *         runtime,
                       fd_bank_t *            bank,
                       fd_txn_in_t const *    txn_in,
                       fd_txn_out_t *         txn_out );

/* fd_exec_early_committed is to be called once the transaction that
   fd_exec_early_execute was last called for is committed or canceled,
   with the runtime as that left it: results that others made on what it
   changed are worth another look. */

void
fd_exec_early_committed( fd_exec_early_tile_t * tile,
                         fd_runtime_t const *   runtime );

/* fd_exec_early_passed notes that transaction index_in_slot of the
   bank's block is committed, but did not go through
   fd_exec_early_execute */

void
fd_exec_early_passed( fd_exec_early_tile_t * tile,
                      fd_bank_t const *      bank,
                      ulong                  index_in_slot );

fd_exec_early_metrics_t const *
fd_exec_early_metrics( fd_exec_early_tile_t const * tile );

/* fd_exec_early_stats_sum aggregates per-tile early metrics from shared
   memory into out (including cross_mispredict and dropped from the
   replay tile). */

void
fd_exec_early_stats_sum( fd_exec_early_t const *   early,
                         fd_exec_early_metrics_t * out );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_early_h */
