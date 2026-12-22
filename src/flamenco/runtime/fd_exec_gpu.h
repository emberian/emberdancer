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
   Subsystem 1: Live Runtime Telescoping GPU Account LtHash
   ----------------------------------------------------------------------- */

/* Begins per-slot telescoping LtHash capture for bank when
   fd_exec_gpu_is_enabled() is non-zero.  Switches bank->lthash_mode to
   FD_BANK_LTHASH_MODE_OOB_SKIP so in-band CPU hashing is suppressed while
   fd_exec_gpu_lthash_record_pre captures each modified account's initial
   pre-slot state prev_0 on first touch.  Idempotent within the same slot. */
void
fd_exec_gpu_lthash_slot_begin( fd_bank_t * bank );

/* Fast inline-able predicate: returns 1 iff GPU telescoping LtHash capture
   is currently active for bank. */
int
fd_exec_gpu_lthash_active( fd_bank_t const * bank );

/* Thread-safe O(1) first-touch pre-image recorder.  If pubkey has not yet
   been modified during bank's active slot, records its initial pre-slot
   state prev_0 (0 bytes copied when prev_lamports == 0).  Subsequent
   mutations to pubkey within the same slot return immediately without
   copying or hashing. */
void
fd_exec_gpu_lthash_record_pre( fd_bank_t *   bank,
                               uchar const   pubkey[ static 32 ],
                               uchar const   prev_owner[ static 32 ],
                               ulong         prev_lamports,
                               int           prev_executable,
                               uchar const * prev_data,
                               ulong         prev_data_len );

/* Finalizes the slot's telescoping LtHash right before computing bank_hash:
   reads each recorded pubkey's final committed post-slot state from accdb,
   elides cancelled A -> B -> A accounts (final_post == prev_0), dispatches
   Wave32 BLAKE3-2048B XOF + u16x1024 homomorphic delta reduction on the GPU
   into bank's LtHash, and restores bank->lthash_mode.  Returns 0 on success. */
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
