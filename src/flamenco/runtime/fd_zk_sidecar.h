#ifndef HEADER_fd_src_flamenco_runtime_fd_zk_sidecar_h
#define HEADER_fd_src_flamenco_runtime_fd_zk_sidecar_h

/* fd_zk_sidecar: Zero-stall lock-free SPSC witness exporter bridging live
   Emberdancer slot execution into the warm `panzk-zkvm` `slot-receipt stream`
   prover & Partial-Execution ZK (`SPL Token` / `Token-2022`) conservation
   engine.

   Activated solely when `EMBERDANCER_ZK_SIDECAR_DIR=<dir>` is set in the
   environment (zero runtime cost — a single predicted-not-taken load — when
   unset).

   On the consensus replay thread:
     1. `fd_zk_sidecar_slot_begin` snapshots the parent bank hash, parent
        2048-byte Accounts Lattice Hash (`LtHash`), and chained parent inner
        SHA-256 digest (`SHA-256(parent_prev_bank_hash || LE64(parent_sigs) ||
        parent_poh)`).
     2. `fd_zk_sidecar_record_pre` performs an O(1) first-touch snapshot of
        each modified account's pre-slot image `prev_0` (telescoping `k`
        intra-slot writes of hot accounts into one `(prev_0, post_final)`
        delta).
     3. `fd_zk_sidecar_slot_finalize` gathers `(prev_0, post_final)` deltas
        (eliding `A -> B -> A` net-zero writes) plus raw signed transactions
        into the next pre-allocated SPSC ring slot and wakes the detached
        background writer thread without performing any disk I/O or sorting on
        the consensus path.

   On the detached background writer thread:
     - Lexicographically sorts changed accounts by 32-byte address (`BankOpen`
       order),
     - Verifies the `SBNK` v2 `LtHash` and `bank_hash` equations,
     - Atomically publishes (`tmp -> rename`):
         * `block-<slot>.bank`  (`SBNK` v2, consumed by `solana-consensus-emit`),
         * `block-<slot>.wire`  (`SVMWIRE1` signed transactions),
         * `block-<slot>.zkwit` (`EMBDZK01` compact witness & token census). */

#include "../fd_flamenco_base.h"
#include "../accdb/fd_accdb_base.h"
#include "../../disco/fd_txn_p.h"

struct fd_zk_sidecar_stats {
  ulong slots_captured;
  ulong slots_written;
  ulong slots_dropped_ring_full;
  ulong total_handoff_ns;
  ulong max_handoff_ns;
  ulong total_bg_write_ns;
  ulong total_changed_accts;
  ulong total_spl_deltas;
  ulong total_t22_deltas;
};
typedef struct fd_zk_sidecar_stats fd_zk_sidecar_stats_t;

FD_PROTOTYPES_BEGIN

/* Returns 1 when `EMBERDANCER_ZK_SIDECAR_DIR` is non-empty, 0 otherwise. */
int
fd_zk_sidecar_is_enabled( void );

/* Fast inline-able check: returns 1 iff `bank` currently has an active
   per-slot pre-image capture journal. */
int
fd_zk_sidecar_active( fd_bank_t const * bank );

/* Begins per-slot witness capture for `bank` (prior to transaction and footer
   execution, when `bank->f.lthash` and `bank->f.prev_bank_hash` still hold the
   exact parent slot state). */
void
fd_zk_sidecar_slot_begin( fd_bank_t * bank );

/* Records an account's pre-slot image on its first modification in `bank`'s
   slot.  Thread-safe across multi-worker wave execution. */
void
fd_zk_sidecar_record_pre( fd_bank_t *   bank,
                          uchar const   pubkey[ static 32 ],
                          uchar const   prev_owner[ static 32 ],
                          ulong         prev_lamports,
                          int           prev_executable,
                          uchar const * prev_data,
                          ulong         prev_data_len );

/* Packages the finalized slot witness (`bank->f.bank_hash`, `bank->f.lthash`,
   `bank->f.poh`, `bank->f.signature_count`, changed account pre/post pairs,
   and optional `txns[0..txn_cnt)` wire transactions) into the SPSC ring for
   asynchronous disk/shm export. */
void
fd_zk_sidecar_slot_finalize( fd_bank_t *        bank,
                             fd_accdb_t *       accdb,
                             fd_txn_p_t const * txns,
                             ulong              txn_cnt );

/* Blocks until all queued SPSC ring slots have been written by the background
   exporter thread (for clean harness shutdown / benchmark barriers). */
void
fd_zk_sidecar_flush( void );

/* Copies cumulative sidecar telemetry into `*out`. */
void
fd_zk_sidecar_get_stats( fd_zk_sidecar_stats_t * out );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_zk_sidecar_h */
