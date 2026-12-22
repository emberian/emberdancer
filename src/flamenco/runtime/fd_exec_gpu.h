#ifndef HEADER_fd_src_flamenco_runtime_fd_exec_gpu_h
#define HEADER_fd_src_flamenco_runtime_fd_exec_gpu_h

/* fd_exec_gpu integrates the persistent Vulkan 1.3 RDNA 2 Wave32 GPU
   co-processor (fd_gpu_coproc) directly into the live Solana slot
   execution pipeline:

     1. Telescoping Slot-End GPU Account LtHash Accumulation:
        Exploits the abelian group (Z / 2^16 Z)^1024 so k mutations of a
        hot account within a slot telescope to one (final_post - prev_0)
        pair, eliminating 2*k in-band CPU BLAKE3-2048B hashes per hot
        account (and batching epoch/Alpenglow footer vote-account updates)
        into a single Wave32 GPU pass before fd_runtime_update_bank_hash.

     2. Block-Entry + Pipelined Next-Slot Lookahead Batch Ed25519
        Signature Verification:
        Packs all outer transaction Ed25519 signatures and top-level
        Ed25519 precompile signature tuples of a block into Resizable BAR
        and verifies the entire block in one Wave32 dispatch, bypassing
        redundant per-tx/per-instruction CPU verification on valid tuples
        while preserving exact CPU fallback error attribution on invalid
        signatures. */

#include "../fd_flamenco_base.h"
#include "../accdb/fd_accdb_base.h"
#include "../../ballet/gpu/fd_gpu_coproc.h"
#include "fd_fork_journal.h"
#include "../../disco/fd_txn_p.h"

struct fd_exec_gpu_stats {
  ulong lthash_slots;
  ulong lthash_write_touches;
  ulong lthash_unique_accts;
  ulong lthash_cancelled_accts;
  ulong lthash_gpu_items;      /* account deltas hashed on the GPU                   */
  ulong lthash_cpu_items;      /* account deltas hashed on the CPU (policy/fallback) */
  ulong lthash_gpu_ns;         /* time inside GPU dispatches only                    */
  ulong lthash_finalize_ns;    /* whole slot-end fold, either path                   */

  ulong sigverify_blocks;
  ulong sigverify_lookahead_hits;
  ulong sigverify_tx_sigs;
  ulong sigverify_precompile_sigs;
  ulong sigverify_invalid_sigs;
  ulong sigverify_gpu_ns;
};
typedef struct fd_exec_gpu_stats fd_exec_gpu_stats_t;

FD_PROTOTYPES_BEGIN

/* Returns 1 when GPU runtime acceleration is enabled via EMBERDANCER_GPU
   ("1", "on", "true", or "auto") and a Vulkan 1.3 Wave32 GPU co-processor
   is initialized, 0 otherwise. */
int
fd_exec_gpu_is_enabled( void );

/* Dynamically enables or disables GPU runtime acceleration within a
   process (if a GPU co-processor is available when enabling). */
void
fd_exec_gpu_set_enabled( int enabled );

/* Shared singleton Vulkan 1.3 GPU co-processor handle (NULL if disabled
   or unavailable).  Thread-safe lazy initialization. */
fd_gpu_coproc_t *
fd_exec_gpu_coproc( void );

/* -----------------------------------------------------------------------
   Subsystem 1: slot-end account LtHash

   While a block executes, the prior state of every account it modifies is
   recorded in a journal (see fd_fork_journal.h) instead of being hashed.
   At the end of the slot each account's net change is hashed once.  Any
   number of competing blocks can be in progress, each with a journal of
   its own, and any number of threads and processes can execute them.
   ----------------------------------------------------------------------- */

/* Uses the journals in region from now on, and records and folds LtHash
   even in a process without a GPU (the fold then runs on the CPU).  For
   blocks to be executed by several processes that are not forked from one
   that called fd_exec_gpu_is_enabled, each must attach the same region
   before any block starts: a process that did not would leave its writes
   out of the bank hash.  All banks used with the region must be of one
   fd_banks_t.  NULL detaches.  Must not be called while a block is in
   progress.

   Without this call a process that has the GPU enabled uses a region of
   its own, which it shares with children it forks. */
void
fd_exec_gpu_journal_attach( fd_fork_journal_region_t * region );

/* Opens a journal for bank and sets bank->lthash_mode to
   FD_BANK_LTHASH_MODE_OOB_SKIP, which stops in-band hashing.  Called by
   the process that prepares the block, before anything is written.  No-op
   if already begun, if neither a GPU nor a region is available, or if the
   bank is hashed out of band by other means.  If all journals are in use
   the bank stays in-band. */
void
fd_exec_gpu_lthash_slot_begin( fd_bank_t * bank );

/* Returns 1 iff a journal is open for bank. */
int
fd_exec_gpu_lthash_active( fd_bank_t const * bank );

/* Records an account's state as it was before a write.  Only the first
   call for an account in a slot has an effect.  Lock free, callable from
   any thread of any process that shares the journals. */
void
fd_exec_gpu_lthash_record_pre( fd_bank_t *   bank,
                               uchar const   pubkey[ static 32 ],
                               uchar const   prev_owner[ static 32 ],
                               ulong         prev_lamports,
                               int           prev_executable,
                               uchar const * prev_data,
                               ulong         prev_data_len );

/* Folds the net change of every account recorded for bank into its
   LtHash, reading the final states from accdb at bank->accdb_fork_id,
   closes the journal and puts the bank back in FD_BANK_LTHASH_MODE_INBAND.
   Called by one process, after all of the block's writes and before the
   bank hash is computed.  Returns 0. */
int
fd_exec_gpu_lthash_slot_finalize( fd_bank_t *  bank,
                                  fd_accdb_t * accdb );

/* Sets / returns the fewest modified accounts in a slot for which the
   slot-end fold is dispatched to the GPU; smaller folds are hashed on the
   CPU from the same journal.  0 sends every fold to the GPU, ULONG_MAX
   none.  Also settable at start-up with EMBERDANCER_GPU_LTHASH_MIN_ACCTS. */
void
fd_exec_gpu_set_lthash_gpu_min_accts( ulong min_accts );

ulong
fd_exec_gpu_get_lthash_gpu_min_accts( void );

/* -----------------------------------------------------------------------
   Subsystem 2: Block-Entry + Lookahead Batch Ed25519 Signature Verifier
   ----------------------------------------------------------------------- */

/* Verifies all outer transaction Ed25519 signatures and top-level Ed25519
   precompile signatures across txns[0..txn_cnt) in one GPU Wave32 batch
   (or consumes an already-completed async lookahead batch if txns match
   the prefetched next-slot batch).  Sets *out_all_valid = 1 iff every
   outer signature across all txns verified valid.  Returns 0 on success. */
int
fd_exec_gpu_verify_block_txns( fd_txn_p_t const * txns,
                               ulong              txn_cnt,
                               int *              out_all_valid );

/* Launches asynchronous background GPU batch Ed25519 verification for the
   upcoming slot's transactions so verification overlaps current-slot
   execution and finalization. */
void
fd_exec_gpu_prefetch_next_slot_sigs( fd_txn_p_t const * next_txns,
                                     ulong              next_txn_cnt );

/* O(1) lookup used by fd_executor_txn_verify: returns 1 if all outer
   Ed25519 signatures of txn_p were already verified valid in the current
   block's GPU batch (allowing CPU verification bypass), 0 otherwise. */
int
fd_exec_gpu_txn_sig_is_verified( fd_txn_p_t const * txn_p );

/* O(1) lookup used by fd_precompile_ed25519_verify: returns 1 if all
   signature tuples of this Ed25519 precompile instruction were verified
   valid in the current block's batch (the caller still validates offset
   bounds), 0 if the caller should run per-signature CPU verification.
   Never dispatches to the GPU itself. */
int
fd_exec_gpu_precompile_ed25519_is_verified( fd_txn_p_t const * txn_p,
                                            uchar const *      instr_data,
                                            ulong              instr_data_sz );

/* Telemetry snapshot & reset */
void
fd_exec_gpu_get_stats( fd_exec_gpu_stats_t * out_stats );

void
fd_exec_gpu_reset_stats( void );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_gpu_h */
