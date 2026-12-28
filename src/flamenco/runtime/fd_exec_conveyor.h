#ifndef HEADER_fd_src_flamenco_runtime_fd_exec_conveyor_h
#define HEADER_fd_src_flamenco_runtime_fd_exec_conveyor_h

/* fd_exec_conveyor takes a block in which thousands of transactions contend
   on a single hot pool, vault, or orderbook/bin-array slab account, in the
   block executor with more than one worker.  The validator's tiles do not
   use it, only the token instructions that are also in this file.  Nobody
   has measured that it makes mainnet blocks faster: over 200 slots perfect
   speculation past single conflicts would shorten the critical path 1.09
   times (EMBERDANCER.md, claims that did not survive
   measurement).  What it does:

     1. L1-Pinned Hot-Account Conveyor & State-Affinity Chain Handoff:
        Pins single-account dependency chains onto a dedicated L1-resident
        worker core (eliminating cross-core futex broadcast storms and MESI
        L1D/L2 cache-line invalidations across consecutive chain hops), paired
        with a guard-checked, SHA-256-verified native CPI fast-path for
        canonical mainnet SPL Token and Standard Token-2022 (Transfer /
        TransferChecked + ImmutableOwner + TransferFeeConfig) with an opt-in
        100% differential VM assertion mode (EMBERDANCER_VERIFY_TOKEN_FASTPATH=1).

     2. Speculative Failed-Slippage / Revert Parallel Elision:
        Evaluates trailing pool-contending transactions with disjoint fee
        payers speculatively in parallel against an immutable pool snapshot
        S_1. Committable transactions that revert (exec_err != 0, e.g. failed
        slippage guards) mutate zero pool bytes and commit their fee-only
        debit in O(1), while the first succeeding pool writer advances S_1 -> S_2
        without re-execution.

     3. Fine-Grained 64 B Sub-Account Cache-Line Read/Write MVCC (fd_subacct_mvcc):
        Tracks per-transaction 64-byte cache-line (read_bitmap, write_bitmap)
        and SIMD 64B post-state dirty bitmaps on shared writable slab accounts
        (data_len >= 512 B: TickArray, BinArray, orderbooks). Parallel writes
        whose 64B write lines do not intersect earlier writers' read/write
        lines merge in parallel; true 64B line overlaps deterministically
        fall back to serial re-execution on the exact post-state. */

#include "fd_runtime.h"
#include "fd_bank.h"
#include "fd_exec_wave.h"
#include "../vm/fd_vm_base.h"
#include "../vm/fd_vm.h"

#include <pthread.h>

struct fd_progcache_rec;

/* ============================================================================
 * 64-Byte Sub-Account Cache-Line Read/Write MVCC (fd_subacct_mvcc)
 * ============================================================================ */

#define FD_SUBACCT_MVCC_LINE_BYTES      (64UL)
#define FD_SUBACCT_MVCC_LINE_SHIFT      (6U)
#define FD_SUBACCT_MVCC_MIN_SLAB_BYTES  (512UL)
#define FD_SUBACCT_MVCC_MAX_SLAB_BYTES  (262144UL) /* 256 KiB = 4,096 x 64B cache lines */
#define FD_SUBACCT_MVCC_MAX_LINES       (FD_SUBACCT_MVCC_MAX_SLAB_BYTES / FD_SUBACCT_MVCC_LINE_BYTES)
#define FD_SUBACCT_MVCC_BMAP_WORDS      (FD_SUBACCT_MVCC_MAX_LINES / 64UL) /* 64 x u64 = 512 B */

struct fd_subacct_mvcc_tx_set {
  ulong read_bmap [ FD_SUBACCT_MVCC_BMAP_WORDS ];
  ulong write_bmap[ FD_SUBACCT_MVCC_BMAP_WORDS ];
  ulong dirty_bmap[ FD_SUBACCT_MVCC_BMAP_WORDS ];
  uint  line_cnt;
  uint  bmap_words;
  uchar meta_written;  /* 1 if lamports, data_len, owner, or executable changed */
  uchar full_conflict; /* 1 if non-VM mutation or size > MAX_SLAB_BYTES forces serial */
};
typedef struct fd_subacct_mvcc_tx_set fd_subacct_mvcc_tx_set_t;

/* fd_exec_spec_bind is the thread-local speculative account override
   consulted by the transaction executor.  While fd_exec_spec_tls_bind
   is non-NULL, any transaction account whose key matches acct[s].key
   is not acquired from accdb; the transaction is instead handed
   acct[s].staged (a private image of the account, with prior_* fields
   holding the snapshot it was copied from).  The executor reports
   which transaction index each override was bound to in idx_in_txn
   (-1 if the transaction does not reference it, or never loaded it)
   and the number of bound overrides in bound_cnt.  With use_fork set,
   accounts that have no override are acquired from fork_id instead of
   the bank's fork: whoever sets it knows that they are the same there,
   and must not commit them.  If stop is not NULL and somebody makes *stop
   non-zero, the next instruction or call is not executed any more:
   stopped is set, and the outcome of the transaction means nothing.  The engine that
   installed the bind owns committing or discarding the staged images
   (fd_runtime_commit_txn skips them, as account_acquired is 0).

   acct[s].lamports_lo is lowered to every balance an instruction gives
   acct[s].staged (see fd_exec_spec_note_lamports); an engine that
   wants the lowest balance of a transaction sets it to the starting
   balance beforehand. */

#define FD_EXEC_SPEC_BIND_MAX (128U) /* every account of a transaction */

/* Identity of the sBPF program an instruction is about to run, as
   established against the loaded program's relocated image digest:
   the canonical mainnet SPL Token or Token-2022 build, or neither. */
#define FD_EXEC_TOKEN_KIND_NONE      (0)
#define FD_EXEC_TOKEN_KIND_SPL       (1)
#define FD_EXEC_TOKEN_KIND_TOKEN2022 (2)

struct fd_exec_spec_acct {
  fd_pubkey_t key;
  fd_acc_t *  staged;
  int         idx_in_txn;
  ulong       lamports_lo;
};
typedef struct fd_exec_spec_acct fd_exec_spec_acct_t;

struct fd_exec_spec_bind {
  uint                cnt;
  uint                bound_cnt;
  int                 vm_only; /* 1: instructions referencing an override must run in the VM (no native token path) */
  int                 instr_token_kind; /* out: FD_EXEC_TOKEN_KIND_* of the sBPF program about to execute */
  int                 use_fork;
  fd_accdb_fork_id_t  fork_id;
  uint const *        stop;
  int                 stopped;
  fd_exec_spec_acct_t acct[ FD_EXEC_SPEC_BIND_MAX ];
};
typedef struct fd_exec_spec_bind fd_exec_spec_bind_t;

/* Per-worker speculative state of the hot-account conveyor. */
struct fd_conveyor_spec_ctx {
  int                      track_mvcc;
  int                      hot_idx_in_txn;

  uchar *                  priv_buf;
  ulong                    priv_buf_cap;
  ulong                    priv_dirty_tail;
  fd_acc_t                 staged_acc;
  fd_exec_spec_bind_t      bind;

  fd_subacct_mvcc_tx_set_t mvcc_set;
};
typedef struct fd_conveyor_spec_ctx fd_conveyor_spec_ctx_t;

/* fd_exec_spec_crew dispatches a batch of speculative transaction
   slots across the wave pool's workers.  Workers spin briefly for the
   next batch and then sleep, so serial stretches of a block do not
   hold the other cores busy.  slot_fn( arg, w ) runs slot w of the
   current batch on worker w; slot 0 runs on the dispatching thread. */

struct fd_exec_spec_crew {
  ulong           ctl;      /* (epoch << 8) | batch_cnt, written by the dispatcher only */
  uint            pending;  /* batch slots (other than slot 0) not yet finished */
  uint            sleepers;
  int             stop;
  void         (* slot_fn)( void * arg, uint worker_id );
  void *          arg;
  pthread_mutex_t lock;
  pthread_cond_t  cv;
};
typedef struct fd_exec_spec_crew fd_exec_spec_crew_t;

/* Global & per-block telemetry counters across all conveyor subsystems */
struct fd_exec_conveyor_stats {
  ulong conveyor_blocks;
  ulong conveyor_chains;
  ulong conveyor_pinned_txns;
  ulong l1_affinity_handoffs;

  ulong token_fastpath_spl_hits;

  ulong token_fastpath_proved;    /* of those, decided by trjitt_token.h */
  ulong token_fastpath_t22_hits;
  ulong token_fastpath_lifecycle_hits; /* SyncNative, CloseAccount and the three that create an account */
  ulong token_fastpath_fallbacks;
  ulong token_fastpath_verified;
  ulong token_fastpath_prog_hashes; /* program images hashed to tell whether they are canonical */

  ulong spec_revert_batches;
  ulong spec_revert_candidates;
  ulong spec_revert_elided_txns;
  ulong spec_revert_writer_commits;
  ulong spec_revert_rollbacks;

  ulong mvcc_batches;
  ulong mvcc_candidates;
  ulong mvcc_parallel_merged_txns;
  ulong mvcc_conflict_retries;
};
typedef struct fd_exec_conveyor_stats fd_exec_conveyor_stats_t;

/* One conflict table per cohort.  Only entries from gen belong to
   the current batch.  Keys point into the block's wave metadata. */
#define FD_CONVEYOR_MAX_WORKERS (16U)
#define FD_CONVEYOR_BATCH_CAP   (4096U)

struct fd_conveyor_batch {
  uint gen;
  uint cnt;
  struct {
    fd_pubkey_t const * key;
    uint                gen;
    uchar               txn;
    uchar               writable;
  } tab[ FD_CONVEYOR_BATCH_CAP ];
};
typedef struct fd_conveyor_batch fd_conveyor_batch_t;

FD_PROTOTYPES_BEGIN

/* Start a new prefix (zero-initialize batch before its first use).
   Admit returns 1 on success, 0 with the prefix unchanged otherwise.
   Admitted metadata must remain live until the next begin. */
void
fd_conveyor_batch_begin( fd_conveyor_batch_t * batch );

int
fd_conveyor_batch_admit( fd_conveyor_batch_t *      batch,
                         fd_exec_wave_txn_t const * cand,
                         fd_pubkey_t const *        hot );

/* Active speculative account override (NULL on normal execution paths). */
extern FD_TL fd_exec_spec_bind_t * fd_exec_spec_tls_bind;

/* fd_exec_spec_note_lamports is called by
   fd_borrowed_account_set_lamports, the one place an instruction
   changes a balance, with the account and its new balance. */
static inline void
fd_exec_spec_note_lamports( fd_acc_t const * acc,
                            ulong            lamports ) {
  fd_exec_spec_bind_t * bind = fd_exec_spec_tls_bind;
  if( FD_LIKELY( !bind ) ) return;
  for( uint s=0U; s<bind->cnt; s++ ) {
    if( bind->acct[ s ].staged!=acc ) continue;
    if( lamports<bind->acct[ s ].lamports_lo ) bind->acct[ s ].lamports_lo = lamports;
    return;
  }
}

void
fd_exec_spec_crew_init( fd_exec_spec_crew_t * crew );

void
fd_exec_spec_crew_fini( fd_exec_spec_crew_t * crew );

/* Arms the crew for one block.  The caller then hands
   fd_exec_spec_crew_worker_main (with the crew as its argument) to
   fd_exec_wave_pool_wake_spec. */
void
fd_exec_spec_crew_begin( fd_exec_spec_crew_t * crew,
                         void               (* slot_fn)( void * arg, uint worker_id ),
                         void *                arg );

void
fd_exec_spec_crew_worker_main( void * crew,
                               uint   worker_id );

/* Runs slots [0,batch_cnt) and returns once all have finished.
   batch_cnt is at most the pool's worker count. */
void
fd_exec_spec_crew_dispatch( fd_exec_spec_crew_t * crew,
                            uint                  batch_cnt );

/* Releases the workers; follow with fd_exec_wave_pool_join_spec. */
void
fd_exec_spec_crew_stop( fd_exec_spec_crew_t * crew );

/* Configure or query the canonical SPL Token / Token-2022 CPI fast-path
   (called by execrp / execle privileged_init from [development.emberdancer]
   token_cpi_fastpath, or overridden via EMBERDANCER_TOKEN_FASTPATH /
   EMBERDANCER_STRICT_VM_CPI / EMBERDANCER_VERIFY_TOKEN_FASTPATH).

   PROVED runs only those SPL Token transfers directly whose effect and
   cost are proved in Lean against the program's bytecode
   (trjitt_token.h).  ALL adds the instructions written in C by hand,
   which are tested against the VM: Token-2022, creating, syncing and
   closing accounts, and transfers whose authority is one of the token
   accounts. */
#define FD_EXEC_TOKEN_FASTPATH_OFF    (0)
#define FD_EXEC_TOKEN_FASTPATH_ALL    (1)
#define FD_EXEC_TOKEN_FASTPATH_PROVED (2)

void
fd_exec_conveyor_set_token_fastpath( int mode );

int
fd_exec_conveyor_get_token_fastpath( void );

void
fd_exec_conveyor_set_strict_vm_cpi( int strict_vm );

void
fd_exec_conveyor_set_verify_token_fastpath( int verify );

void
fd_exec_conveyor_get_stats( fd_exec_conveyor_stats_t * out );

void
fd_exec_conveyor_reset_stats( void );

void
fd_exec_conveyor_note_l1_handoff( void );

/* Pure VM execution helper in fd_bpf_loader_program.c used for fallthrough
   and EMBERDANCER_VERIFY_TOKEN_FASTPATH=1 differential assertion. */
int
fd_bpf_execute_vm_only( fd_exec_instr_ctx_t *            instr_ctx,
                        struct fd_progcache_rec const *  cache_entry,
                        uchar                            is_deprecated );

/* fd_exec_conveyor_prog_kind returns expected_kind
   (FD_EXEC_TOKEN_KIND_{SPL,TOKEN2022}) if the relocated image of rec is
   that canonical program, and a negative value if not.  wksp is what
   rec's data is relative to.  The image is hashed the first time the
   calling thread asks and the answer remembered in a set associative
   table; fd_exec_conveyor_prog_memo_set returns the set it goes to. */
int
fd_exec_conveyor_prog_kind( fd_wksp_t *                     wksp,
                            struct fd_progcache_rec const * rec,
                            int                             expected_kind );

ulong
fd_exec_conveyor_prog_memo_set( struct fd_progcache_rec const * rec,
                                int                             expected_kind );

/* Attempt a native Transfer or TransferChecked of the canonical SPL Token
   program, or a native TransferChecked of the canonical Token-2022
   program under a mint without extensions that affect transfers.
   Returns 1 if handled (writing the exact instruction result to *out_instr_err),
   or 0 to fall through immediately to normal fd_bpf_execute_vm_only. */
int
fd_exec_conveyor_try_token_fastpath( fd_exec_instr_ctx_t *           instr_ctx,
                                     struct fd_progcache_rec const * cache_entry,
                                     uchar                           is_deprecated,
                                     int *                           out_instr_err );

/* Hoisted loader-level entry point called before bincode program state
   decode, feature-slot scan, progcache lookup, and sBPF JIT prefetch.
   Returns 1 if handled natively (having dropped *program_account and
   written *out_instr_err), -1 if verified canonical token program
   declined native handling (caller skips re-checking try_token_fastpath),
   or 0 to run the full loader path unchanged. */
int
fd_exec_conveyor_try_token_fastpath_loader( fd_exec_instr_ctx_t *   instr_ctx,
                                            fd_pubkey_t const *     program_id,
                                            fd_borrowed_account_t * program_account,
                                            int *                   out_instr_err );

/* Returns 1 when an active MVCC-tracked transaction maps the speculative slab
   account inside `vm`, requiring fd_vm_exec_mvcc_tracked(vm) for 64B line
   read/write capture; returns 0 for unrelated inner CPI VMs so they run at
   full native trjitt speed. */
int
fd_subacct_mvcc_should_track_vm( fd_vm_t const * vm );

/* Reset a 64B sub-account MVCC read/write tracker for a slab of `slab_len` bytes. */
void
fd_subacct_mvcc_tx_set_init( fd_subacct_mvcc_tx_set_t * set,
                             ulong                      slab_len );

/* Record a read (`is_write==0`) or write (`is_write!=0`) span `[off, off+sz)`
   inside a tracked slab of capacity `slab_cap`. */
void
fd_subacct_mvcc_record_span( fd_subacct_mvcc_tx_set_t * set,
                             ulong                      off,
                             ulong                      sz,
                             ulong                      slab_cap,
                             uchar                      is_write );

/* SIMD AVX2 / 64-bit fast 64-byte cache-line diff between `base[0..slab_len)`
   and `post[0..slab_len)`. Populates `out_dirty_bmap[0..bmap_words)` and
   returns the number of modified 64-byte cache lines. */
uint
fd_subacct_mvcc_diff_64b( uchar const * base,
                          uchar const * post,
                          ulong         slab_len,
                          ulong *       out_dirty_bmap,
                          uint          bmap_words );

/* Returns 1 if `cand` conflicts with prior accepted writes in `accum_write_bmap`
   or `accum_meta_written`:
     accum_meta_written || cand->full_conflict || cand->meta_written ||
     (accum_write_bmap & (cand->read_bmap | cand->write_bmap | cand->dirty_bmap)) != 0.
   When `cand_reverted != 0` (committable failed tx that discards its own slab
   writes), checks strictly whether `accum_write_bmap & cand->read_bmap != 0`. */
int
fd_subacct_mvcc_has_conflict( ulong const *                    accum_write_bmap,
                              uchar                            accum_meta_written,
                              fd_subacct_mvcc_tx_set_t const * cand,
                              int                              cand_reverted );

/* Merge `cand_slab`'s dirty 64-byte cache lines (`cand->dirty_bmap`) into
   `merged_slab[0..slab_len)` and union `(cand->write_bmap | cand->dirty_bmap)`
   into `inout_accum_write_bmap`. */
void
fd_subacct_mvcc_merge_lines( uchar *                          merged_slab,
                             uchar const *                    cand_slab,
                             ulong                            slab_len,
                             fd_subacct_mvcc_tx_set_t const * cand,
                             ulong *                          inout_accum_write_bmap );

/* Wave-pool integration hooks implemented across fd_exec_wave.c & fd_exec_conveyor.c */
uint
fd_exec_wave_pool_worker_cnt( fd_exec_wave_pool_t const * pool );

fd_runtime_t *
fd_exec_wave_pool_worker_runtime( fd_exec_wave_pool_t * pool,
                                  uint                  worker_idx );

fd_txn_out_t *
fd_exec_wave_pool_worker_txn_out( fd_exec_wave_pool_t * pool,
                                  uint                  worker_idx );

fd_log_collector_t *
fd_exec_wave_pool_worker_log( fd_exec_wave_pool_t * pool,
                              uint                  worker_idx );

fd_accdb_t *
fd_exec_wave_pool_main_accdb( fd_exec_wave_pool_t * pool );

int
fd_exec_wave_pool_oob_lthash_active( fd_exec_wave_pool_t const * pool );

void
fd_exec_wave_pool_record_prestate( fd_exec_wave_pool_t * pool,
                                   fd_pubkey_t const *   pubkey,
                                   fd_acc_t const *      acc );

void
fd_exec_wave_pool_capture_txn_prestates( fd_exec_wave_pool_t * pool,
                                         fd_txn_out_t const *  txn_out );

/* Runs fn( arg, worker_id ) on every spawned worker (1..N-1) and
   returns at once; fd_exec_wave_pool_join_spec waits for all of them to
   return. */
void
fd_exec_wave_pool_wake_spec( fd_exec_wave_pool_t * pool,
                             void               (* fn)( void * arg, uint worker_id ),
                             void *                arg );

void
fd_exec_wave_pool_join_spec( fd_exec_wave_pool_t * pool );

/* fd_exec_wave_pool_background_thread moves the calling thread, which an
   engine created next to the pool, off the workers' CPUs: a new thread
   starts on those of the thread that created it. */
void
fd_exec_wave_pool_background_thread( fd_exec_wave_pool_t * pool );

/* Opaque per-pool scratch for the speculative block engines
   (FD_EXEC_WAVE_EXT_*).  dtor( ptr ) runs at pool destruction. */
#define FD_EXEC_WAVE_EXT_CONVEYOR  (0U)
#define FD_EXEC_WAVE_EXT_OPT_VAULT (1U)
#define FD_EXEC_WAVE_EXT_FISSION   (2U)
#define FD_EXEC_WAVE_EXT_CNT       (3U)

void *
fd_exec_wave_pool_ext( fd_exec_wave_pool_t * pool,
                       uint                  ext_idx );

void
fd_exec_wave_pool_ext_set( fd_exec_wave_pool_t * pool,
                           uint                  ext_idx,
                           void *                ptr,
                           void               (* dtor)( void * ptr ) );

/* Inspect the built Conflict-DAG for dominant single-account contention.
   If eligible, executes the entire block via L1-Pinned Hot-Account Conveyor +
   Adaptive Speculative Failed-Slippage Revert Parallel Elision + 64B
   Sub-Account Cache-Line MVCC and returns 1 (storing block committable status
   in *out_all_committable and accumulating execution metrics).
   Returns 0 if the block has barriers or wide multi-account parallelism best
   served by general multi-chain DAG_EXEC. */
int
fd_exec_conveyor_try_execute_block( fd_exec_wave_pool_t *        pool,
                                    fd_bank_t *                  bank,
                                    fd_txn_p_t const *           txn_ptrs,
                                    ulong                        txn_cnt,
                                    fd_exec_wave_txn_t const *   txn_meta,
                                    fd_exec_wave_tx_summary_t *  summaries,
                                    ulong *                      out_cpu_txns_done,
                                    ulong *                      out_failed_arb_demoted,
                                    ulong *                      out_vm_cpu_ticks,
                                    int *                        out_all_committable );

/* fd_exec_conveyor_is_token returns 1 for the two token programs, whose
   instructions may have an answer without the VM. */
int
fd_exec_conveyor_is_token( fd_pubkey_t const * program_id );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_conveyor_h */
