#ifndef HEADER_fd_src_flamenco_runtime_fd_exec_wave_h
#define HEADER_fd_src_flamenco_runtime_fd_exec_wave_h

/* fd_exec_wave executes a block's transactions in parallel on a
   persistent worker pool, in an order equivalent to block order:

     1. Block signature verification on the worker pool (or one GPU
        batch), with an optional two-slot lookahead that verifies upcoming
        slots in the background and is reused only for a byte-identical
        block.
     2. An account read/write conflict DAG over static keys and v0 address
        lookup tables, using the runtime's own writable-account predicate,
        built on the worker pool (fd_exec_par_dag.h).
        Loader management transactions, unresolved lookups and duplicate
        keys become serial barriers.
     3. Program-cache prewarm: the block's top-level programs that were
        not seen in recent blocks are loaded next to execution by all
        workers but the first, a bounded number ahead of runnable
        transactions and the rest only by otherwise idle workers.  They
        are followed by the programs that the block's transactions can
        reach only through CPI.
     4. Dataflow execution of the DAG: a transaction becomes runnable when
        every transaction it conflicts with has committed.  Workers execute
        and commit without holding a shared lock; the scheduler lock covers
        only the ready queues.  Runnable sBPF transactions can be handed to
        the GPU as a batch (fd_vm_gpu_exec_wave).
     5. Telescoped out-of-band LtHash: an account written k times in a
        block is hashed twice (first pre-state, final post-state) instead
        of 2k times, in one parallel fold after the last transaction.
     6. The block footer (fd_exec_wave_finalize_block): certificates and
        vote rewards on the worker pool, next to the sysvar updates.

   If the runtime it is created with has a status cache, the pool rejects
   transactions that were already processed, in an ancestor block or
   earlier in the same one.  The runtime looks a transaction up before it
   executes and inserts it when it commits, so two copies in one block
   must not run side by side.  They cannot: what identifies a transaction
   is the hash of its message, the message names the fee payer, and
   transactions with the same fee payer are ordered by the DAG.  An
   engine that relaxes the order of fee payers has to keep copies apart
   itself (see opt_vault_can_admit_to_wave).

   The validator's own tiles do not use this executor: they run
   transactions through fd_sched and the execrp tiles. */

#include "fd_runtime.h"
#include "fd_bank.h"
#include "../alpenglow/fd_block_marker.h"

#define FD_EXEC_CREDIT_TXN_MAX (4UL)

struct fd_exec_wave_txn {
  uint        txn_idx;           /* 0-indexed position in block [0, txn_cnt) */
  uint        wave_idx;          /* Longest dependency chain ending here      */
  ushort      acct_cnt;          /* Resolved static + v0 ALUT account count  */
  uchar       is_barrier;        /* 1 if serial barrier (ALUT err / upgrade) */
  uchar       is_sbpf_candidate; /* 1 if invokes non-builtin sBPF contract   */
  uchar       gpu_deferred;      /* 1 if deferred from GPU back to CPU       */
  uchar       credit_sync;       /* 1 if it uses an account that earlier transactions credited, in another way (see fd_exec_credit.h) */
  uchar       credit_cnt;        /* accounts it only credits */
  struct { uchar acct_idx; ushort ent_idx; } credit[ FD_EXEC_CREDIT_TXN_MAX ];
  fd_pubkey_t keys[ FD_TXN_ACCT_ADDR_MAX ];
  uchar       is_writable[ FD_TXN_ACCT_ADDR_MAX ];
};
typedef struct fd_exec_wave_txn fd_exec_wave_txn_t;

struct fd_exec_wave_tx_summary {
  int   res;
  int   exec_err;
  uint  custom_err;
  ulong cu_used;
  uchar committable;
};
typedef struct fd_exec_wave_tx_summary fd_exec_wave_tx_summary_t;

struct fd_exec_wave_stats {
  ulong  slot;
  uint   workers;
  int    gpu_enabled;
  int    gpu_forced;
  int    sigverify_enabled;
  int    sigverify_used_gpu;
  int    sigverify_pipelined_hit;
  int    lthash_used_gpu;
  ulong  txn_cnt;
  ulong  sig_cnt;
  ulong  wave_cnt;
  ulong  max_wave_width;
  ulong  sbpf_txn_cnt;
  ulong  cpu_txns_executed;
  ulong  gpu_txns_executed;
  ulong  total_acct_commits;
  ulong  unique_dirty_accts;
  ulong  telescoped_writes_saved;
  ulong  failed_arb_demoted_locks;
  int    used_block_engine;  /* 1 if the conveyor or opt-vault engine took the block */
  double engine_probe_ms;    /* time both engines took to decline the block (0 if one took it) */
  double sigverify_ms;
  double dag_ms;
  double prewarm_cum_ms;     /* worker time loading programs ahead of use, next to execution */
  ulong  prewarm_cnt;        /* programs it pulled (not seen in recent blocks)  */
  ulong  prewarm_cpi_cnt;    /* of which: named by no instruction of the block  */
  ulong  exec_miss_cnt;      /* program cache misses inside transactions        */
  double exec_wall_ms;
  double vm_cpu_cum_ms;
  double vm_gpu_ms;
  double lthash_ms;

  /* Where the workers' time went while the DAG executed, summed over
     workers (so the sum is about workers * exec_wall_ms).  The vm_* and
     cpi_* figures are the runtime's own counters and sit inside
     exec_cum_ms.  load/exec/commit/sched/idle are zero for a block
     taken by a block engine. */
  double load_cum_ms;        /* account load + pre-execution checks        */
  double load_acct_cum_ms;   /* of which: resolving and acquiring accounts */
  double exec_cum_ms;        /* fd_execute_txn, VM included                */
  double commit_cum_ms;      /* pre-state capture + fd_runtime_commit_txn  */
  double sched_cum_ms;       /* scheduler lock held or contended           */
  double idle_cum_ms;        /* asleep, no runnable transaction            */
  double worker_cpu_cum_ms;  /* thread CPU time of the DAG phase: well below
                                load+exec+commit+sched means the workers
                                were descheduled, not busy                 */
  double progcache_pull_cum_ms; /* program cache lookups incl. loads (in exec) */
  double progcache_load_cum_ms; /* of which: loading + verifying misses        */
  ulong  progcache_miss_cnt;
  ulong  progcache_evict_cnt;
  ulong  progcache_spill_cnt;      /* loads never published: redone on every use */
  ulong  progcache_class_full_cnt;
  /* What the dependency structure allows: crit_path_ms is the longest
     chain of conflicting transactions weighted by their measured
     durations (the floor for exec_wall_ms on any number of workers),
     serial_ms the sum of all of them.  serial_ms / crit_path_ms is the
     speedup the block admits. */
  double crit_path_ms;
  double serial_ms;
  double vm_setup_cum_ms;    /* VM input serialization, memory setup       */
  double vm_commit_cum_ms;   /* VM output deserialization                  */
  double cpi_setup_cum_ms;
  double cpi_commit_cum_ms;
};
typedef struct fd_exec_wave_stats fd_exec_wave_stats_t;

struct fd_exec_wave_pool;
typedef struct fd_exec_wave_pool fd_exec_wave_pool_t;

FD_PROTOTYPES_BEGIN

/* fd_exec_wave_is_non_sbpf_program returns 1 for builtins and
   precompiles, which do not run in the VM. */
FD_FN_PURE int
fd_exec_wave_is_non_sbpf_program( fd_pubkey_t const * pk );

/* Create a persistent multi-worker wave execution pool sharing the given
   accdb_shmem, pcache_mem, and bpf_frames_shmem.  main_runtime's
   status_cache, which may be NULL, applies to every block the pool
   executes; the bank's txncache_fork_id must be valid if it is set. */
fd_exec_wave_pool_t *
fd_exec_wave_pool_create( fd_accdb_shmem_t * shmem,
                          int                accdb_fd,
                          void *             pcache_mem,
                          void *             bpf_frames_shmem,
                          fd_accdb_t *       main_accdb,
                          fd_runtime_t *     main_runtime,
                          uint               requested_workers );

void
fd_exec_wave_pool_destroy( fd_exec_wave_pool_t * pool );

/* Execute txn_ptrs[0..txn_cnt) across the conflict-DAG wave scheduler,
   committing into bank and accdb with 100% deterministic consensus parity.
   Returns 1 if all transactions were committable, 0 if any transaction was
   uncommittable (matching fd_solfuzz_block_ctx_exec). */
int
fd_exec_wave_execute_block( fd_exec_wave_pool_t *       pool,
                            fd_bank_t *                 bank,
                            fd_txn_p_t const *          txn_ptrs,
                            ulong                       txn_cnt,
                            fd_exec_wave_tx_summary_t * out_summaries, /* optional [txn_cnt] */
                            fd_exec_wave_stats_t *      out_stats );   /* optional */

/* fd_exec_wave_finalize_block is fd_runtime_block_execute_finalize for
   the block fd_exec_wave_execute_block ran last, with the footer's work
   spread over the pool.  Returns -1 if the footer is invalid and the
   bank must be discarded. */
int
fd_exec_wave_finalize_block( fd_exec_wave_pool_t *     pool,
                             fd_bank_t *               bank,
                             fd_capture_ctx_t *        capture_ctx,
                             fd_block_footer_t const * footer,
                             ushort                    shred_version );

/* Snapshot the most recent block's wave scheduler & stage breakdown telemetry. */
void
fd_exec_wave_last_stats( fd_exec_wave_pool_t const * pool,
                         fd_exec_wave_stats_t *      out_stats );

/* Optional async lookahead: submit an upcoming slot's SVMWIRE1 raw wire
   file so its signature verification overlaps the current slot's
   execution.  Two slots can be outstanding at once.  The verdict is used
   by fd_exec_wave_execute_block only if the block it is then given is
   byte-identical to the submitted transactions. */
int
fd_exec_wave_prefetch_wire_file( fd_exec_wave_pool_t * pool,
                                 ulong                 next_slot,
                                 char const *          wire_path );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_wave_h */
