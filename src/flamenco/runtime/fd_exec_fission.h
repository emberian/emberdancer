#ifndef HEADER_fd_src_flamenco_runtime_fd_exec_fission_h
#define HEADER_fd_src_flamenco_runtime_fd_exec_fission_h

/* fd_exec_fission executes a block in which most transactions wait for
   each other, like thousands of swaps on one pool.

   Executed in order, such a block is one long chain on one core.  Very
   little of a transaction depends on what the one before it wrote,
   though.  The simulation library that comes with the JIT (its
   pool_fission.h) records for each kind of transaction how its outcome
   depends on the shared accounts, checks on all workers which
   transactions a record fits, and then replays only the dependence in
   order, in some tens of nanoseconds per swap.

   What the block commits to is decided by this runtime, not by the
   simulator:

     - A transaction that no recorded path fits is executed by
       fd_runtime_prepare_and_execute_txn, on the shared accounts as they
       are at its place in the block.

     - The first transaction on every recorded path is executed that way
       as well, and compared: result, compute units, fee, and every byte
       of every account it may write.  A path that differs is dropped,
       and its transactions are executed by the runtime.
       EMBERDANCER_VERIFY_FISSION=1 does this for every transaction and
       makes a difference fatal.

     - Rent state, fee, loaded data size, compute budget, block cost and
       the status cache are this runtime's rules, applied to every
       transaction, whichever way it was executed.

   Nothing is written to accdb or the bank before the outcome of the
   whole block is known.  So the engine can decline a block at any point,
   and the block then runs on the conflict DAG as if nothing had
   happened.  It declines a block that

     - is not expected to gain from it (few conflicts, few transactions,
       or too many that differ from all others),
     - has a transaction that manages a loader or could not be
       committed, or exceeds a cost limit,
     - changes a stake or vote account, or
     - uses a program not seen before.  That program is compiled in the
       background for later blocks.

   Off by default (EMBERDANCER_POOL_FISSION=1).  The library is the one
   the JIT was loaded from, or EMBERDANCER_SIM_LIB if that is set. */

#include "fd_exec_wave.h"

#define FD_EXEC_FISSION_OFF    (0)
#define FD_EXEC_FISSION_ON     (1)
#define FD_EXEC_FISSION_VERIFY (2)

/* Why a block was declined */
#define FD_EXEC_FISSION_DECLINE_NO_GAIN   (0)
#define FD_EXEC_FISSION_DECLINE_BLOCK     (1) /* a transaction that rules the engine out */
#define FD_EXEC_FISSION_DECLINE_PROGRAM   (2) /* a program is still being compiled */
#define FD_EXEC_FISSION_DECLINE_FALLBACKS (3) /* too many transactions without a path */
#define FD_EXEC_FISSION_DECLINE_ENGINE    (4) /* out of memory, or the library gave up */
#define FD_EXEC_FISSION_DECLINE_CNT       (5)

/* Totals since process start */
struct fd_exec_fission_stats {
  ulong blocks;
  ulong declined[ FD_EXEC_FISSION_DECLINE_CNT ];
  ulong txns;          /* transactions of blocks the engine took */
  ulong path_txns;     /* of which: on a recorded path */
  ulong full_txns;     /* of which: executed by the runtime */
  ulong confirmed;     /* transactions on a path that the runtime executed as well */
  ulong contradicted;  /* of which: with another outcome */
  ulong recorded;      /* paths recorded */
};
typedef struct fd_exec_fission_stats fd_exec_fission_stats_t;

FD_PROTOTYPES_BEGIN

/* fd_exec_fission_set_mode overrides the environment. */

void
fd_exec_fission_set_mode( int mode /* FD_EXEC_FISSION_{OFF,ON,VERIFY} */ );

/* fd_exec_fission_set_tuning is for tests.  With force, blocks are
   taken whether or not a gain is expected.  With sync, a block waits for
   its programs to be compiled (EMBERDANCER_FISSION_SYNC=1). */

void
fd_exec_fission_set_tuning( int force,
                            int sync );

void
fd_exec_fission_get_stats( fd_exec_fission_stats_t * out );

/* fd_exec_fission_try_execute_block executes the block and returns 1, or
   returns 0 and leaves no trace.  txn_meta and level_cnt are from the
   block's conflict DAG.  *out_all_committable is set to 1: a block with
   a transaction that cannot be committed is declined. */

int
fd_exec_fission_try_execute_block( fd_exec_wave_pool_t *       pool,
                                   fd_bank_t *                 bank,
                                   fd_txn_p_t const *          txns,
                                   ulong                       txn_cnt,
                                   fd_exec_wave_txn_t const *  txn_meta,
                                   ulong                       level_cnt,
                                   fd_exec_wave_tx_summary_t * summaries,
                                   int *                       out_all_committable );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_fission_h */
