#ifndef HEADER_fd_src_flamenco_runtime_fd_exec_census_h
#define HEADER_fd_src_flamenco_runtime_fd_exec_census_h

/* fd_exec_census measures how much of a block's serialization is real.

   The block executor orders two transactions if one may write an
   account the other names.  Many such pairs are independent in fact:
   the first transaction failed, wrote back what was there, or changed
   bytes the second never reads.  The census records, for every executed
   transaction, what it changed and what it read, and recomputes the
   block's critical path as if a transaction had to wait only for

     acct   the last transaction that changed anything in an account it
            names (what speculation that validates whole accounts could
            reach at best)

     line   the last transaction that changed a 64-byte line of account
            data it read, or the lamports, size or owner of an account
            it names

     data   like line, but ignoring lamports

   with every transaction taking as long as it was measured to take and
   unlimited workers.  These are ceilings: they charge nothing for
   running a transaction twice or for checking.

   Recording reads needs the tracking interpreter, so level 2 runs all
   programs there and its times are not those of native code.  Level 1
   records changes only and yields acct alone, at normal speed.

   With an output path (EMBERDANCER_WORKLOAD_CENSUS=1, file named by
   EMBERDANCER_WORKLOAD_OUT) the census also writes down every block:
   its transactions with their accounts, what they changed, how long
   they took, and the longest dependency chains; and at the end what
   each program did (fd_exec_workload).  At level 2 the record has the
   8-byte words of account data that transactions touched as well.
   contrib/emberdancer-bench/workload_census.py reads the file and
   describes its format. */

#include "fd_runtime.h"
#include "fd_exec_wave.h"
#include "fd_exec_workload.h"

struct fd_exec_census;
typedef struct fd_exec_census fd_exec_census_t;

struct fd_exec_census_result {
  ulong serial;      /* sum of all transaction times */
  ulong crit;        /* critical path as scheduled   */
  ulong crit_acct;
  ulong crit_line;   /* 0 at level 1 */
  ulong crit_data;   /* 0 at level 1 */

  /* The edges on the critical path as scheduled, by what the earlier
     transaction did to the accounts the two share */
  ulong edge_cnt;
  ulong edge_none;     /* changed none of them                               */
  ulong edge_none_failed; /* of these, because it failed                     */
  ulong edge_disjoint; /* changed only data lines the later one did not read */
  ulong edge_lamports; /* changed lamports, and no data line it read         */
  ulong edge_real;     /* changed a data line it read, or size or owner      */
  /* At level 1 reads are unknown and the last three do not mean much:
     a changed data line counts as not read. */
};
typedef struct fd_exec_census_result fd_exec_census_result_t;

FD_PROTOTYPES_BEGIN

/* path is where to write the record, or NULL for none.  worker_cnt is
   the number of threads that execute transactions. */
fd_exec_census_t *
fd_exec_census_new( int          level,
                    char const * path,
                    ulong        worker_cnt );

void
fd_exec_census_delete( fd_exec_census_t * census );

void
fd_exec_census_begin_block( fd_exec_census_t * census,
                            ulong              txn_cnt );

/* fd_exec_census_txn_begin and _end bracket the execution of
   transaction idx on the calling thread, worker worker_idx.  _end comes before the commit
   or cancel, while the accounts' prior state is still valid. */
void
fd_exec_census_txn_begin( fd_exec_census_t *   census,
                          ulong                worker_idx,
                          ulong                idx,
                          fd_txn_out_t const * out );

void
fd_exec_census_txn_end( fd_exec_census_t *   census,
                        ulong                idx,
                        fd_runtime_t const * runtime,
                        fd_txn_out_t const * out );

/* fd_exec_census_end_block evaluates the block.  ticks[i] is what
   transaction i took.  The conflict graph is given as the executor
   keeps it: edge e, from succ_head[i] along edge_next[e] until UINT_MAX,
   leads from i to edge_to[e]. */
void
fd_exec_census_end_block( fd_exec_census_t *        census,
                          ulong const *             ticks,
                          uint const *              succ_head,
                          uint const *              edge_next,
                          uint const *              edge_to,
                          fd_exec_census_result_t * out );

/* fd_exec_census_write_block writes the record of the block that
   fd_exec_census_end_block evaluated, if there is an output file.
   txns[i] and sums[i] are transaction i as the executor resolved it and
   its result. */
void
fd_exec_census_write_block( fd_exec_census_t *                census,
                            ulong                             slot,
                            double                            ticks_per_ms,
                            fd_txn_p_t const *                txn_ptrs,
                            fd_exec_wave_txn_t const *        txns,
                            fd_exec_wave_tx_summary_t const * sums,
                            ulong const *                     ticks,
                            uint const *                      succ_head,
                            uint const *                      edge_next,
                            uint const *                      edge_to );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_census_h */
