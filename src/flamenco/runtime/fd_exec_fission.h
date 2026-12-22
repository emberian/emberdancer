#ifndef HEADER_fd_src_flamenco_runtime_fd_exec_fission_h
#define HEADER_fd_src_flamenco_runtime_fd_exec_fission_h

/* fd_exec_fission executes transactions that wait for each other: a
   whole block of them, like thousands of swaps on one pool, or a chain
   among other transactions, like one market maker's quote updates in a
   mainnet block.

   Whole blocks
   ------------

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

     - is not expected to gain from it (no chain through at least half of
       it, few transactions, or too many that differ from all others),
     - has a transaction that manages a loader or could not be
       committed, or exceeds a cost limit,
     - changes a stake or vote account, or
     - uses a program not seen before.  That program is compiled in the
       background for later blocks.

   Chains
   ------

   What a block's records are worth ends with the block.  A mainnet block
   does not repeat itself enough for that, but blocks repeat each other.
   So for the chains in it the library keeps paths: whatever may differ
   from one transaction to the next is read when the path runs, account
   data, addresses, instruction data and the clock alike.  A path that is
   recorded once serves later blocks as well, for as long as the programs
   it goes through stay what they are.

   A chain is one node of the conflict DAG.  It runs on one worker when
   all that it depends on has committed, on its own copy of the accounts,
   and commits as a whole.  The rest of the block, votes and stake
   included, runs on the DAG as ever.

     - Only transactions of a kind that is on kept paths most of the time
       go into chains.  An unknown kind that a block has enough of is
       tried, one chain per block, less and less often if in vain.

     - A transaction that no path holds for is executed by the runtime in
       its place, and its path recorded on another thread.  The path is
       used only after it has given what the runtime gave for that
       transaction.  One in EMBERDANCER_FISSION_RECHECK (1024)
       transactions on a path is executed by the runtime as well, all of
       them with EMBERDANCER_VERIFY_FISSION=1.

     - A chain ends before a transaction that names a stake or vote
       account or the instructions sysvar, or that uses a nonce.  The
       DAG's workers execute it, and the chain goes on after it.

     - The runtime takes the fee and works out the limits before a path
       is tried.  So paths serve transactions of all versions, and those
       that differ only in what they pay.  Paths that derive an address
       are for the seeds they were recorded with.

     - A path is good for accounts of the same owners and sizes, and the
       same programs by content: after an upgrade nothing recorded before
       fits.  Everything is recorded anew when the epoch, the features or
       the rent change.

   In a validator
   --------------

   There chains run in the execution tiles, and three kinds of tiles
   share a region of memory (fd_exec_fission_shm):

     replay    decides which transactions go to a tile as a chain
               (fd_exec_fission_admit) and copies them into the tile's
               buffer in the region.

     execrp    executes and commits a chain (fd_exec_fission_tile_run) as
               described above.  It makes no system call for that and
               gets no memory after its start.  Paths and their native
               code lie in the region.  It fills jobs for the recorder,
               and tries what was recorded before it is used.

     jit       (one of them) records paths and writes their code
               (fd_exec_fission_recorder_poll).  It never runs any.

   The region and the code are mapped at the same addresses in the tiles
   that execute and record.

   Off by default (EMBERDANCER_POOL_FISSION=1, and
   [development.emberdancer.kept_paths] for a validator).  The library is the one
   the JIT was loaded from, or EMBERDANCER_SIM_LIB if that is set. */

#include "fd_exec_wave.h"
#include "fd_runtime.h"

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

  /* Chains (fd_exec_fission_plan_chains) */
  ulong chains;        /* that ran as one node of the DAG */
  ulong chain_held;    /* their transactions on a kept path */
  ulong chain_full;    /* ... and those the runtime executed */
  ulong paths;         /* kept paths in use */
  ulong record_ns;     /* time the recorder has taken for the store in use */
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

/* fd_exec_fission_plan_chains looks for chains of transactions that are
   likely to be on kept paths, and makes each one a node of the conflict
   DAG.  On entry the DAG is as fd_exec_par_dag_view describes it,
   node_of[ i ] is i and node_next[ i ] UINT_MAX.  For a chain, node_of of
   every member is the first one, node_next leads from each member to the
   next in block order, and in_degree of the first one counts the edges
   that enter the chain (the others have 0).  Returns the number of
   chains.  The arrays stay in use until fd_exec_fission_end_block. */

ulong
fd_exec_fission_plan_chains( fd_exec_wave_pool_t *       pool,
                             fd_bank_t *                 bank,
                             fd_txn_p_t const *          txns,
                             ulong                       txn_cnt,
                             fd_exec_wave_txn_t const *  txn_meta,
                             uint const *                succ_head,
                             uint const *                edge_next,
                             uint const *                edge_to,
                             uint *                      in_degree,
                             uint *                      node_of,
                             uint *                      node_next,
                             fd_exec_wave_tx_summary_t * summaries );

/* fd_exec_fission_run_chain executes and commits a chain from member
   first on, on worker w, which must be the calling thread's.  Every
   transaction it depends on has committed.  Returns the first member it
   did not get to, UINT_MAX if there is none.  That one is for the
   ordinary executor; the members after it can be handed in again. */

uint
fd_exec_fission_run_chain( fd_exec_wave_pool_t * pool,
                           uint                  w,
                           uint                  first );

void
fd_exec_fission_end_block( fd_exec_wave_pool_t * pool );

/* Shared memory ******************************************************/

#define FD_EXEC_FISSION_CHAIN_MAX (128UL) /* transactions of a chain that goes to a tile */
#define FD_EXEC_FISSION_TILE_MAX  (64UL)

#define FD_EXEC_FISSION_CODE_SZ   (32UL<<20) /* memory for the paths' native code */

/* What goes to a tile.  Written by replay while no chain is on the
   tile. */
struct fd_exec_fission_chain {
  ulong      cnt;
  ulong      txn_idx      [ FD_EXEC_FISSION_CHAIN_MAX ];
  ulong      index_in_slot[ FD_EXEC_FISSION_CHAIN_MAX ];
  uchar      on_path      [ FD_EXEC_FISSION_CHAIN_MAX ]; /* 0 if this one is for the ordinary executor */
  fd_txn_p_t txn          [ FD_EXEC_FISSION_CHAIN_MAX ];
};
typedef struct fd_exec_fission_chain fd_exec_fission_chain_t;

/* What came of a transaction that ran in a chain */
struct fd_exec_fission_txn_result {
  int   txn_err;
  uchar is_noop;
  uchar is_fees_only;
  uint  cost;          /* in the block's compute units */
  ulong execution_fee;
  ulong priority_fee;
  ulong tips;
  long  tick_start;
  long  tick_end;      /* but it is visible to others only with the whole chain */
};
typedef struct fd_exec_fission_txn_result fd_exec_fission_txn_result_t;

struct fd_exec_fission_shm_stats {
  ulong chains;       /* tasks that were executed as chains at least in part */
  ulong held;         /* transactions on a kept path */
  ulong full;         /* ... and those that the runtime executed on a chain's accounts */
  ulong left;         /* ... and those that were executed like any other */
  ulong recorded;     /* paths recorded */
  ulong published;    /* ... of which the runtime confirmed */
  ulong given_up;     /* attempts to record that came to nothing */
  ulong record_ns;
  ulong renewed;      /* times everything recorded was discarded */
};
typedef struct fd_exec_fission_shm_stats fd_exec_fission_shm_stats_t;

struct fd_exec_fission_shm;
typedef struct fd_exec_fission_shm fd_exec_fission_shm_t;

FD_FN_CONST ulong fd_exec_fission_shm_align    ( void );
FD_FN_CONST ulong fd_exec_fission_shm_footprint( ulong tile_cnt );
void *            fd_exec_fission_shm_new      ( void * mem, ulong tile_cnt ); /* reads a seed from the kernel */
fd_exec_fission_shm_t * fd_exec_fission_shm_join( void * mem );

void
fd_exec_fission_shm_stats( fd_exec_fission_shm_t const * shm,
                           fd_exec_fission_shm_stats_t * out );

fd_exec_fission_chain_t *
fd_exec_fission_shm_chain( fd_exec_fission_shm_t * shm,
                           ulong                   tile_idx );

/* Dispatcher.  fd_exec_fission_admit returns the class of a transaction
   that is to be dispatched in a block of this slot: 1 if its kind is on
   kept paths most of the time, 0 if it is for the ordinary executor, or
   another number if the kind is to be tried.  Transactions of one class
   may go into a chain.  fd_exec_fission_admitted says that a chain of
   this class was dispatched. */

struct fd_exec_fission_admit;
typedef struct fd_exec_fission_admit fd_exec_fission_admit_t;

FD_FN_CONST ulong fd_exec_fission_admit_align    ( void );
FD_FN_CONST ulong fd_exec_fission_admit_footprint( void );
fd_exec_fission_admit_t *
fd_exec_fission_admit_new( void *                  mem,
                           fd_exec_fission_shm_t * shm );

ulong
fd_exec_fission_admit( fd_exec_fission_admit_t * admit,
                       fd_txn_p_t const *        txn,
                       ulong                     slot );

void
fd_exec_fission_admitted( fd_exec_fission_admit_t * admit,
                          ulong                     class,
                          ulong                     slot );

/* Executor.  fd_exec_fission_tile_new loads the library at lib_path and
   gets all memory, before the tile enters its sandbox.  shm and the code
   are at the same addresses in all tiles that execute and record, the
   latter executable.  Returns NULL if the library cannot be used.  With verify, the runtime executes every transaction
   on a kept path as well, and a difference is fatal. */

struct fd_exec_fission_tile;
typedef struct fd_exec_fission_tile fd_exec_fission_tile_t;

fd_exec_fission_tile_t *
fd_exec_fission_tile_new( fd_exec_fission_shm_t * shm,
                          char const *            lib_path,
                          ulong                   tile_idx,
                          int                     verify );

/* fd_exec_fission_tile_run executes and commits transactions [first,end)
   of the tile's buffer, all of them or none.  All of [begin,end) have
   on_path set.  Returns the first one that it did not get to: that one is
   for the ordinary executor, and those after it can be handed in again
   with the same begin and end, the first time with first==begin.
   result[ i ] is filled in for those it executed.  txn_out is
   overwritten. */

ulong
fd_exec_fission_tile_run( fd_exec_fission_tile_t *       tile,
                          fd_runtime_t *                 runtime,
                          fd_txn_out_t *                 txn_out,
                          fd_bank_t *                    bank,
                          ulong                          begin,
                          ulong                          first,
                          ulong                          end,
                          fd_exec_fission_txn_result_t * result );

/* fd_exec_fission_tile_poll tries a newly recorded path, if there is
   one.  For when the tile has nothing else to do.  Returns 1 if it did
   something. */

int
fd_exec_fission_tile_poll( fd_exec_fission_tile_t * tile );

/* Recorder, of which there can be one.  Uses the library that
   fd_vm_trjitt_compiler loaded.  code has room for
   FD_EXEC_FISSION_CODE_SZ bytes and is writable. */

struct fd_exec_fission_recorder;
typedef struct fd_exec_fission_recorder fd_exec_fission_recorder_t;

fd_exec_fission_recorder_t *
fd_exec_fission_recorder_new( fd_exec_fission_shm_t * shm,
                              void *                  code );

int
fd_exec_fission_recorder_poll( fd_exec_fission_recorder_t * recorder );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_fission_h */
