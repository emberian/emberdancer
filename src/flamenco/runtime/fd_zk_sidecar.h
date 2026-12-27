#ifndef HEADER_fd_src_flamenco_runtime_fd_zk_sidecar_h
#define HEADER_fd_src_flamenco_runtime_fd_zk_sidecar_h

/* fd_zk_sidecar exports, for every block executed, the packet that the
   `panzk-zkvm` `slot-receipt stream` prover consumes: the block's bank hash
   preimage, its transactions, and a table of every account it changed with
   the state before and after.

   Active in a process that has EMBERDANCER_ZK_SIDECAR_DIR=<dir> in its
   environment.

     - fd_zk_sidecar_slot_begin opens a journal for the block (see
       fd_fork_journal.h).
     - fd_zk_sidecar_record_pre records the prior state of an account the
       first time the block modifies it.  Any number of competing blocks
       can be in progress, executed by any number of threads and processes.
     - fd_zk_sidecar_slot_finalize pairs the prior states with the final
       ones, drops accounts that ended up unchanged, and hands the result
       to a writer thread.  It does no disk I/O.
     - The writer thread sorts the changes by address, checks that both
       bank hash equations hold and that the changes add up to the
       difference of the two LtHashes (a write that nobody recorded fails
       this), and writes, each atomically and .zkwit last:

         <name>.bank   SBNK v2, consumed by `solana-consensus-emit`
         <name>.wire   SVMWIRE1 signed transactions
         <name>.zkwit  EMBDZK01 manifest

       <name> is block-<slot>.  If <dir> already has a different block for
       the slot it is block-<slot>-<first 8 bytes of bank hash>. */

#include "../fd_flamenco_base.h"
#include "../accdb/fd_accdb_base.h"
#include "../../disco/fd_txn_p.h"
#include "fd_fork_journal.h"

struct fd_zk_sidecar_stats {
  ulong slots_captured;
  ulong slots_written;
  ulong slots_changes_ok;         /* of slots_written, those whose changes add up to the LtHash difference */
  ulong slots_dropped_ring_full;  /* writer thread was behind */
  ulong slots_dropped_no_journal; /* too many blocks in progress */
  ulong slots_dropped_incomplete; /* prior states did not fit in memory */
  ulong total_handoff_ns;
  ulong max_handoff_ns;
  ulong total_bg_write_ns;
  ulong total_changed_accts;
  ulong total_spl_deltas;
  ulong total_t22_deltas;
};
typedef struct fd_zk_sidecar_stats fd_zk_sidecar_stats_t;

typedef struct {
  uchar pubkey[32];
  uchar prev_present;
  uchar prev_executable;
  uchar post_present;
  uchar post_executable;
  uchar prev_owner[32];
  uchar post_owner[32];
  ulong prev_lamports;
  ulong post_lamports;
  ulong prev_data_off;
  ulong prev_data_len;
  ulong post_data_off;
  ulong post_data_len;
} fd_zk_change_rec_t;

/* Pre-allocated SPSC ring slot handed from consensus thread to bg writer */
typedef struct {
  ulong               slot;
  ulong               parent_slot;
  ulong               signature_count;
  ulong               txn_count;
  ulong               handoff_ns;
  int                 has_parent_inner;
  uchar               parent_bank_hash[32];
  uchar               parent_inner_hash[32];
  uchar               last_blockhash[32];
  uchar               bank_hash[32];
  uchar               parent_lthash[2048];
  uchar               child_lthash[2048];

  fd_zk_change_rec_t * changes;
  ulong                change_cnt;
  ulong                change_cap;

  uchar *              data_arena;
  ulong                data_used;
  ulong                data_cap;

  uchar *              wire_buf;
  ulong                wire_used;
  ulong                wire_cap;
} fd_zk_ring_item_t;

FD_PROTOTYPES_BEGIN

/* Writer thread only. All offsets in changes refer to data_arena. */
int fd_zk_sidecar_export( fd_zk_ring_item_t * it, char const * dir,
                          void const * execwit, ulong execwit_sz );

/* The harness already knows the complete wire list before prepare. */
void fd_zk_sidecar_set_txns( fd_txn_p_t const * txns, ulong cnt );
void fd_zk_sidecar_finish( fd_bank_t * bank, fd_accdb_t * accdb );


/* Returns 1 when `EMBERDANCER_ZK_SIDECAR_DIR` is non-empty, 0 otherwise. */
int
fd_zk_sidecar_is_enabled( void );

/* Uses the journals in region from now on.  Needed in every process that
   executes transactions unless they are forked from one that has the
   sidecar enabled.  Processes that only execute need nothing else, in
   particular not the environment variable.  Same rules as
   fd_exec_gpu_journal_attach, and must be a different region. */
void
fd_zk_sidecar_journal_attach( fd_fork_journal_region_t * region );

/* Returns 1 iff a journal is open for bank. */
int
fd_zk_sidecar_active( fd_bank_t const * bank );

/* Opens a journal for bank.  Called before anything is written on the
   block's behalf, while bank->f.lthash and bank->f.prev_bank_hash are
   still the parent's. */
void
fd_zk_sidecar_slot_begin( fd_bank_t * bank );

/* Records an account's state as it was before a write.  Only the first
   call for an account in a slot has an effect.  Lock free, callable from
   any thread of any process that shares the journals. */
void
fd_zk_sidecar_record_pre( fd_bank_t *   bank,
                          uchar const   pubkey[ static 32 ],
                          uchar const   prev_owner[ static 32 ],
                          ulong         prev_lamports,
                          int           prev_executable,
                          uchar const * prev_data,
                          ulong         prev_data_len );

/* Queues the finalized block for export and closes its journal.  Called
   by one process once the bank hash is known.  Never exports an
   incomplete change table: if something did not fit the block is dropped
   and counted. */
void
fd_zk_sidecar_slot_finalize( fd_bank_t *        bank,
                             fd_accdb_t *       accdb,
                             fd_txn_p_t const * txns,
                             ulong              txn_cnt );

/* Blocks until all blocks queued by this process have been written. */
void
fd_zk_sidecar_flush( void );

/* Copies cumulative sidecar telemetry into `*out`. */
void
fd_zk_sidecar_get_stats( fd_zk_sidecar_stats_t * out );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_zk_sidecar_h */
