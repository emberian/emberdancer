#ifndef HEADER_fd_src_flamenco_runtime_fd_exec_par_dag_h
#define HEADER_fd_src_flamenco_runtime_fd_exec_par_dag_h

/* fd_exec_par_dag builds a block's account conflict DAG on a group of
   threads, and holds the other two pieces of per-block work that used to
   sit on the block executor's calling thread: the end-of-block footer
   (fd_exec_finalize_telescoped) and finding programs that are only
   reached through CPI (fd_exec_scan_cpi_callees).

   The build runs in three parallel phases:

     1. Transactions are resolved 32 at a time.  Each account reference
        is hashed, merged with an earlier reference by the same
        transaction, and filed under one of shard_cnt account shards.
     2. Each shard is walked in block order by one thread, which tracks
        every account's last writer and the readers since, and emits
        predecessor -> successor edges.
     3. Transactions, again 32 at a time, merge their edges from all
        shards and drop repeats.

   A short serial pass then links successor lists, assigns levels and
   places barriers.  Phases end when their work is done, not when every
   thread has shown up: a thread that arrives late, or never, costs
   parallelism but does not hold up the others.

   Accounts are identified by a 64-bit SipHash-1-3 of their address under
   a random key.  Two accounts that collide are treated as one, which can
   only add an edge.  No edge is ever missing. */

#include "fd_exec_wave.h"
#include "../alpenglow/fd_alpenglow.h"

/* Transactions per unit of work in phases 1 and 3. */
#define FD_EXEC_PAR_DAG_CHUNK     (32UL)
#define FD_EXEC_PAR_DAG_SHARD_MAX (64UL)
#define FD_EXEC_PAR_DAG_THR_MAX   (64UL)

/* fd_exec_par_dag_resolve_fn_t fills in txn's acct_cnt, keys,
   is_writable and is_barrier.  It runs on any participating thread,
   once per transaction and in no particular order.  A barrier's keys
   are not looked at.  The first account of a transaction pays its fee
   and always counts as written. */
typedef void
(* fd_exec_par_dag_resolve_fn_t)( void *               ctx,
                                  ulong                thr_idx,
                                  ulong                txn_idx,
                                  fd_exec_wave_txn_t * txn );

/* The DAG of the last block built.  Edges point from a lower to a
   higher transaction index and none repeats.  The successors of txn i
   are edge_to[ e ] for e=succ_head[ i ], edge_next[ e ], ... until
   UINT_MAX, in descending order.  in_degree counts predecessors.
   level is the length of the longest chain that ends at a transaction.
   A barrier conflicts with every other transaction. */
struct fd_exec_par_dag_view {
  ulong        txn_cnt;
  ulong        edge_cnt;
  ulong        ref_cnt;     /* account references, repeats within a transaction merged */
  ulong        level_cnt;
  ulong        level_width; /* most transactions on one level */
  ulong        dup_cnt;     /* transactions that name an account twice */
  uint *       in_degree;
  uint *       level;
  uint *       succ_head;
  uint const * edge_to;
  uint const * edge_next;
};
typedef struct fd_exec_par_dag_view fd_exec_par_dag_view_t;

/* An account some transaction of the block reads. */
struct fd_exec_par_dag_ro {
  uint txn_idx;
  uint key_idx;
};
typedef struct fd_exec_par_dag_ro fd_exec_par_dag_ro_t;

struct fd_exec_par_dag;
typedef struct fd_exec_par_dag fd_exec_par_dag_t;

struct fd_exec_cpi_scan;
typedef struct fd_exec_cpi_scan fd_exec_cpi_scan_t;

FD_PROTOTYPES_BEGIN

/* fd_exec_par_dag_new allocates a builder for up to thr_cnt threads.
   shard_cnt is a power of two, or zero to pick one for thr_cnt.  Returns
   NULL if out of memory or if no secure random key is available. */

fd_exec_par_dag_t *
fd_exec_par_dag_new( ulong thr_cnt,
                     ulong shard_cnt );

void
fd_exec_par_dag_delete( fd_exec_par_dag_t * dag );

/* fd_exec_par_dag_begin readies the builder for a block.  txns has room
   for txn_cnt entries, which the build fills through resolve.  If
   dup_is_barrier is set, a transaction that names an account twice
   becomes a barrier, otherwise its references are merged.  Returns 0 if
   out of memory. */

int
fd_exec_par_dag_begin( fd_exec_par_dag_t *          dag,
                       fd_exec_wave_txn_t *         txns,
                       ulong                        txn_cnt,
                       int                          dup_is_barrier,
                       fd_exec_par_dag_resolve_fn_t resolve,
                       void *                       resolve_ctx );

/* fd_exec_par_dag_work takes part in the build begun last and returns
   once it is complete.  Each thread passes its own thr_idx.  Threads may
   join at any time or not at all.  The next begin must wait until every
   call has returned. */

void
fd_exec_par_dag_work( fd_exec_par_dag_t * dag,
                      ulong               thr_idx );

/* fd_exec_par_dag_result describes the DAG in view.  The arrays stay
   valid until the next begin, and in_degree and succ_head are the
   caller's to consume.  Returns NULL if the build ran out of memory. */

fd_exec_par_dag_view_t *
fd_exec_par_dag_result( fd_exec_par_dag_t *      dag,
                        fd_exec_par_dag_view_t * view );

/* fd_exec_scan_cpi_callees lists programs the block may reach only
   through CPI.  A program can be invoked only if the transaction names
   it, so every callee is among the accounts that the block's
   transactions read: this returns, for each such account not returned
   for a recent block, one reference to it.  Most are not programs, which
   the caller finds out from the account's owner.  Accounts that a
   transaction names as a top-level program are left out.  Call after the
   build completes and before in_degree is consumed.  Returns the number
   of entries written to out, at most out_max. */

fd_exec_cpi_scan_t *
fd_exec_cpi_scan_new( void );

void
fd_exec_cpi_scan_delete( fd_exec_cpi_scan_t * scan );

ulong
fd_exec_scan_cpi_callees( fd_exec_cpi_scan_t *      scan,
                          fd_exec_par_dag_t const * dag,
                          fd_txn_p_t const *        txns,
                          fd_exec_par_dag_ro_t *    out,
                          ulong                     out_max );

/* fd_exec_finalize_telescoped is fd_runtime_block_execute_finalize for a
   block executed on pool.  The footer's certificates are verified and
   its vote rewards applied on the pool's workers while the caller
   updates the sysvars.  Each worker batches the LtHash change of the
   accounts it stores, and cache (NULL for none, else joined and not
   used elsewhere during the call) spares it the hash of an image an
   earlier block left behind.  Blocks that need the account writes in
   order (captures, runtime diffs, the ZK sidecar) and blocks without a
   footer take the serial path.  accdb is the join of the pool's
   caller.  Returns -1 if the footer is invalid, in which case the bank
   must be discarded. */

int
fd_exec_finalize_telescoped( fd_exec_wave_pool_t *     pool,
                             fd_bank_t *               bank,
                             fd_accdb_t *              accdb,
                             fd_capture_ctx_t *        capture_ctx,
                             fd_block_footer_t const * footer,
                             ushort                    shred_version,
                             fd_footer_cache_t *       cache );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_fd_exec_par_dag_h */
