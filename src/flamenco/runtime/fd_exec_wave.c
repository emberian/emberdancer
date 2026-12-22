#define _GNU_SOURCE
#include "fd_exec_wave.h"
#include "fd_exec_census.h"
#include "fd_exec_conveyor.h"
#include "fd_exec_opt_vault.h"
#include "fd_exec_gpu.h"
#include "fd_alut.h"
#include "fd_executor.h"
#include "fd_hashes.h"
#include "fd_runtime_helpers.h"
#include "fd_system_ids.h"
#include "program/fd_bpf_loader_program.h"
#include "../progcache/fd_progcache_user.h"
#include "../log_collector/fd_log_collector.h"
#include "../vm/fd_vm_gpu.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/ed25519/fd_ed25519.h"
#include "../../ballet/lthash/fd_lthash.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#ifdef __linux__
#include <sched.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static inline long
wave_thread_cpu_ns( void ) {
  struct timespec ts;
  clock_gettime( CLOCK_THREAD_CPUTIME_ID, &ts );
  return (long)ts.tv_sec * 1000000000L + (long)ts.tv_nsec;
}

static inline double
wave_now_ms( void ) {
  struct timespec ts;
  clock_gettime( CLOCK_MONOTONIC, &ts );
  return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

static ulong
wave_env_ulong( char const * name,
                ulong        def_val,
                ulong        min_val,
                ulong        max_val ) {
  char const * s = getenv( name );
  if( !s || !*s ) return def_val;
  char * end = NULL;
  errno = 0;
  unsigned long long v = strtoull( s, &end, 10 );
  if( errno != 0 || end == s || *end != '\0' ) return def_val;
  ulong r = (ulong)v;
  if( r < min_val ) r = min_val;
  if( r > max_val ) r = max_val;
  return r;
}

static inline ulong
wave_mix64( ulong x ) {
  x ^= x >> 30;
  x *= 0xbf58476d1ce4e5b9UL;
  x ^= x >> 27;
  x *= 0x94d049bb133111ebUL;
  return x ^ (x >> 31);
}

static inline ulong
wave_hash_pubkey( fd_pubkey_t const * pk ) {
  ulong w0, w1, w2, w3;
  memcpy( &w0, pk->uc +  0UL, 8UL );
  memcpy( &w1, pk->uc +  8UL, 8UL );
  memcpy( &w2, pk->uc + 16UL, 8UL );
  memcpy( &w3, pk->uc + 24UL, 8UL );
  return wave_mix64( w0 ^ wave_mix64( w1 ) ^ (w2 * 0x9e3779b185ebca87UL) ^ w3 );
}

/* ============================================================================
 * Conflict-DAG, Ready Queues & Telescoping Dirty-Account Tables
 * ============================================================================ */

#define FD_WAVE_MAX_WORKERS     (16U)

/* Smallest account map the DAG builder probes.  A block with more
   account references gets a larger one (wave_acct_map_begin). */
#define FD_WAVE_ACCT_MAP_MIN    (1U<<15)

/* Accounts hashed per fd_hashes_account_lthash_xn call in the slot-end
   fold (each account contributes a prev and a post hash). */
#define FD_WAVE_LT_BATCH        (FD_BLAKE3_XN_MAX / 2UL)

struct fd_wave_acct_bucket {
  uint        gen;
  uint        last_writer;
  uint        reader_head;
  fd_pubkey_t key;
};
typedef struct fd_wave_acct_bucket fd_wave_acct_bucket_t;

struct fd_wave_reader_node {
  uint txn_idx;
  uint next;
};
typedef struct fd_wave_reader_node fd_wave_reader_node_t;

/* Binary min-heap of transaction indices.  Lowest index first keeps the
   executor close to block order, which is the order the longest
   dependency chains were built in. */
struct fd_wave_heap {
  uint * a;
  uint   cnt;
};
typedef struct fd_wave_heap fd_wave_heap_t;

static inline void
wave_heap_push( fd_wave_heap_t * h,
                uint             v ) {
  uint * a = h->a;
  uint   i = h->cnt++;
  while( i ) {
    uint p = (i - 1U) >> 1;
    if( a[ p ] <= v ) break;
    a[ i ] = a[ p ];
    i      = p;
  }
  a[ i ] = v;
}

static inline uint
wave_heap_pop( fd_wave_heap_t * h ) {
  uint * a   = h->a;
  uint   top = a[ 0 ];
  uint   n   = --h->cnt;
  if( n ) {
    uint v = a[ n ];
    uint i = 0U;
    for(;;) {
      uint c = 2U * i + 1U;
      if( c >= n ) break;
      if( c + 1U < n && a[ c + 1U ] < a[ c ] ) c++;
      if( v <= a[ c ] ) break;
      a[ i ] = a[ c ];
      i      = c;
    }
    a[ i ] = v;
  }
  return top;
}

/* First pre-slot state of an account a worker committed a write to.
   seq orders first touches across workers: two writers of one account
   are never concurrent (the DAG orders them), so the later writer draws
   its seq after the earlier one committed, and the smallest seq per
   pubkey is the slot's first writer. */
struct fd_wave_dirty_acct {
  fd_pubkey_t pubkey;
  uchar       prev_owner[32];
  ulong       prev_lamports;
  ulong       prev_data_off;
  ulong       seq;
  uint        prev_data_len;
  uchar       prev_executable;
};
typedef struct fd_wave_dirty_acct fd_wave_dirty_acct_t;

struct fd_wave_dirty_bucket {
  uint        gen;
  uint        idx;
  fd_pubkey_t key;
};
typedef struct fd_wave_dirty_bucket fd_wave_dirty_bucket_t;

/* One table per worker thread, written only by its owner while a block
   executes, so recording a pre-state takes no lock.  The tables are
   merged once, single-threaded, when the slot's LtHash is folded. */
struct fd_wave_dirty_tab {
  fd_wave_dirty_bucket_t * map;
  uint                     map_cap; /* power of two, 0 until first use */
  uint                     gen;
  fd_wave_dirty_acct_t *   list;
  ulong                    list_cap;
  ulong                    cnt;
  uchar *                  arena;
  ulong                    arena_cap;
  ulong                    arena_used;
  ulong                    touches;
};
typedef struct fd_wave_dirty_tab fd_wave_dirty_tab_t;

struct fd_wave_dirty_ref {
  fd_wave_dirty_acct_t const * acct;
  uchar const *                prev_data;
};
typedef struct fd_wave_dirty_ref fd_wave_dirty_ref_t;

/* Per-worker tick accumulators for one block's DAG execution. */
struct fd_wave_stage_ticks {
  long  load;    /* account load + pre-execution checks                 */
  long  load_acct; /* of which: resolving and acquiring the accounts    */
  long  exec;    /* fd_execute_txn, VM included                         */
  long  commit;  /* pre-state capture + fd_runtime_commit_txn           */
  long  sched;   /* scheduler lock: successor release, next-task pop    */
  long  idle;    /* asleep waiting for a runnable transaction           */
  long  prewarm; /* loading programs ahead of their first use           */
  ulong prewarm_cnt;
  ulong pc_pull;   /* program cache lookups, loads included (inside exec)  */
  ulong pc_load;   /* of which: loading and verifying a missed program     */
  ulong pc_miss;
  ulong pc_evict;
  ulong pc_spill;      /* loads into the unpublished spill area: redone on every use */
  ulong pc_class_full; /* no free record in the program's size class */
  long  cpu_ns;  /* thread CPU time over the phase (excludes time the
                    kernel had the thread descheduled, which the tick
                    figures above cannot tell from work)                */
  ulong failed_arb;
};
typedef struct fd_wave_stage_ticks fd_wave_stage_ticks_t;

struct fd_wave_worker {
  uint                  worker_id;
  int                   pin_cpu;
  pthread_t             thread;
  fd_exec_wave_pool_t * pool;

  void *                accdb_join_mem;
  fd_accdb_t *          accdb;
  uchar *               pcache_scratch;
  fd_progcache_t        progcache[1];
  void *                bpf_join_mem;
  fd_bpf_frames_t *     bpf_frames;

  fd_runtime_t *        runtime;
  fd_txn_out_t *        txn_out;
  fd_log_collector_t *  log;
  fd_sha512_t *         sha512;

  fd_wave_stage_ticks_t ticks;
  fd_lthash_value_t     lthash_delta;

  /* This worker's own program cache counters.  A join made on the
     creating thread would otherwise point every worker at that thread's
     default counters: one cache line written by all of them on every
     lookup, and no way to tell the workers apart. */
  fd_progcache_metrics_t pc_metrics;
};
typedef struct fd_wave_worker fd_wave_worker_t;

/* Async signature verification of upcoming slots.  Two entries, because
   slot s+1 is submitted before slot s is executed and must not evict
   slot s's verdict.  The parsed transactions are kept so the block that
   is later executed is compared against them byte for byte before the
   verdict is reused. */
#define FD_WAVE_PREFETCH_SLOTS (2U)
#define FD_WAVE_PF_EMPTY       (0)
#define FD_WAVE_PF_QUEUED      (1)
#define FD_WAVE_PF_BUSY        (2)
#define FD_WAVE_PF_READY       (3)

struct fd_wave_sig_prefetch_ent {
  int          state;
  ulong        slot;
  ulong        txn_cnt;
  ulong        sig_cnt;
  int          all_valid;
  int          used_gpu;
  int          delegated_exec_gpu;
  uchar *      wire_buf;
  ulong        wire_len;
  fd_txn_p_t * parsed;
  ulong        parsed_cap;
};
typedef struct fd_wave_sig_prefetch_ent fd_wave_sig_prefetch_ent_t;

struct fd_wave_sig_prefetch {
  pthread_mutex_t            lock;
  pthread_cond_t             cv;
  pthread_t                  thread;
  int                        thread_started;
  int                        shutting_down;
  fd_wave_sig_prefetch_ent_t ent[ FD_WAVE_PREFETCH_SLOTS ];
};
typedef struct fd_wave_sig_prefetch fd_wave_sig_prefetch_t;

#define FD_WAVE_PHASE_IDLE      (0)
#define FD_WAVE_PHASE_SIGVERIFY (1)
#define FD_WAVE_PHASE_DAG_EXEC  (2)
#define FD_WAVE_PHASE_LTHASH    (3)
#define FD_WAVE_PHASE_SHUTDOWN  (4)
#define FD_WAVE_PHASE_SPEC      (5)

/* Programs prewarmed in recent blocks.  A hint only: a hit skips the
   prewarm pull, and a program that was evicted since is loaded on demand
   by the transaction that invokes it, as it always was. */
#define FD_WAVE_PROG_MEMO_CAP   (4096U)
#define FD_WAVE_PROG_MEMO_MASK  (FD_WAVE_PROG_MEMO_CAP - 1U)
#define FD_WAVE_PROG_MEMO_FILL  (FD_WAVE_PROG_MEMO_CAP / 2U)
#define FD_WAVE_PROG_MEMO_AGE   (64U) /* blocks */

/* A block may name programs its transactions never get to invoke, so
   prewarm work is bought cheaply and must stay bounded.  Worker 0 never
   prewarms.  Each other worker starts at most this many loads ahead of
   runnable transactions, and none later than the budget allows; what is
   left over is loaded only by workers with nothing to run.  No
   transaction ever waits for a prewarm it does not need. */
#define FD_WAVE_PREWARM_AHEAD_MAX (2U)
#define FD_WAVE_PREWARM_BUDGET_MS (10.0)

struct fd_wave_prog_bucket {
  uint        gen;
  fd_pubkey_t key;
};
typedef struct fd_wave_prog_bucket fd_wave_prog_bucket_t;

struct fd_exec_wave_pool {
  uint                        num_workers; /* total execution threads (1 = inline main) */
  uint                        spawned_workers;
  int                         cpu_pins[ FD_WAVE_MAX_WORKERS ];
  fd_wave_worker_t            workers[ FD_WAVE_MAX_WORKERS ];
#ifdef __linux__
  cpu_set_t                   orig_cpuset;
  int                         has_orig_cpuset;
#endif

  fd_accdb_t *                main_accdb;
  fd_runtime_t *              main_runtime;

  /* Speculative block engines (conveyor, opt-vault) borrow the spawned
     workers through fd_exec_wave_pool_wake_spec and keep their scratch
     in ext[]. */
  void                     (* spec_fn)( void * arg, uint worker_id );
  void *                      spec_arg;
  void *                      ext     [ FD_EXEC_WAVE_EXT_CNT ];
  void                     (* ext_dtor[ FD_EXEC_WAVE_EXT_CNT ])( void * ptr );

  /* Worker phase dispatch */
  pthread_mutex_t             phase_lock;
  pthread_cond_t              phase_cv;
  pthread_cond_t              done_cv;
  int                         phase;
  uint                        phase_epoch;
  uint                        active_workers;

  /* DAG scheduler state.  sched_lock covers the ready heaps, in_degree,
     the counters below and nothing else: transactions execute and
     commit outside it. */
  pthread_mutex_t             sched_lock;
  pthread_cond_t              ready_cv;
  fd_wave_heap_t              ready_cpu;
  fd_wave_heap_t              ready_gpu;
  uint                        sleepers;
  uint                        in_flight;
  ulong                       completed_txns;
  int                         gpu_batch_active;
  ulong                       cpu_txns_done;
  ulong                       gpu_txns_done;
  double                      vm_gpu_ms;

  /* Blocked transactions waiting for exactly one other, for idle
     workers to prefetch.  Newest last; guarded by sched_lock. */
#define FD_WAVE_PF_MAX (64U)
  uint                        pf_txn[ FD_WAVE_PF_MAX ];
  uint                        pf_cnt;
  uint                        pf_mode;   /* 1: by the worker about to release the transaction, 2: by idle workers, 3: both */

  /* Per-block configuration, fixed before workers are released */
  fd_bank_t *                 cur_bank;
  fd_txn_p_t const *          cur_txns;
  ulong                       cur_txn_cnt;
  int                         cur_gpu_on;
  int                         cur_gpu_force;
  uint                        cur_gpu_wave_min;
  int                         block_has_err;
  int                         oob_lthash_active;

  /* DAG & transaction metadata buffers (grown when txn_cnt > cap) */
  ulong                       txn_cap;
  fd_exec_wave_txn_t *        txn_meta;
  uint *                      in_degree;
  uint *                      wave_level;
  uint *                      level_cnt;
  uint *                      succ_head;
  uint *                      last_pred_stamp;
  fd_exec_wave_tx_summary_t * summaries;
  ulong *                     tx_ticks; /* load+exec+commit ticks of each CPU-executed txn */
  ulong *                     tx_start; /* scratch for the critical-path pass */

  /* GPU frontier scratch (one batch in flight at a time) */
  uint *                      gpu_batch_txs;
  uchar *                     gpu_handled;
  int *                       gpu_res;
  int *                       gpu_exec_err;
  uint *                      gpu_custom_err;
  ulong *                     gpu_cu_used;

  ulong                       edge_cap;
  uint *                      edge_to;
  uint *                      edge_next;

  ulong                       reader_cap;
  fd_wave_reader_node_t *     reader_nodes;

  /* Account map of the DAG builder: generation-stamped open addressing.
     Each block probes acct_map_mask+1 <= acct_map_cap buckets. */
  uint                        acct_map_gen;
  uint                        acct_map_mask;
  ulong                       acct_map_cap;
  fd_wave_acct_bucket_t *     acct_map;

  /* CPU batch Ed25519 state */
  fd_gpu_ed25519_item_t *     sig_items;
  uchar *                     sig_msg_arena;
  uchar *                     sig_valid_flags;
  ulong                       sig_items_cap;
  ulong                       sig_arena_cap;
  ulong                       cur_sig_cnt;
  ulong                       sig_cursor;
  int                         sig_any_invalid;

  /* Telescoping slot-end LtHash state.  dirty_tabs[ FD_WAVE_MAX_WORKERS ]
     is shared by threads that are not pool workers and is guarded by
     foreign_lock. */
  fd_wave_dirty_tab_t         dirty_tabs[ FD_WAVE_MAX_WORKERS + 1U ];
  pthread_mutex_t             foreign_lock;
  ulong                       prestate_seq;
  fd_wave_dirty_tab_t         merge_tab; /* map only: pubkey -> dirty_refs index */
  fd_wave_dirty_ref_t *       dirty_refs;
  ulong                       dirty_refs_cap;
  ulong                       dirty_cnt;
  ulong                       total_acct_commits;
  ulong                       lthash_cursor;

  /* Program-cache prewarm */
  fd_wave_prog_bucket_t       prog_memo[ FD_WAVE_PROG_MEMO_CAP ];
  uint                        prog_memo_gen;
  uint                        prog_memo_cnt;
  uint                        prog_memo_age;
  fd_pubkey_t *               prewarm_keys;
  ulong                       prewarm_cap;
  ulong                       prewarm_cnt;
  ulong                       prewarm_cursor;

  /* Async Slot s+1 wire signature prefetch */
  fd_wave_sig_prefetch_t      prefetch;

  fd_exec_wave_stats_t        last_stats;

  /* EMBERDANCER_EDGE_CENSUS: see fd_exec_census.h */
  fd_exec_census_t *          census;
};

/* The dirty table of the calling thread when it is a worker of some
   pool, NULL otherwise. */
static FD_TL fd_wave_dirty_tab_t * t_wave_dirty_tab = NULL;

/* ============================================================================
 * Buffer Growth & Builtin Program Classification Helpers
 * ============================================================================ */

static int
wave_is_non_sbpf_program( fd_pubkey_t const * pk ) {
  return fd_pubkey_eq( pk, &fd_solana_vote_program_id ) ||
         fd_pubkey_eq( pk, &fd_solana_system_program_id ) ||
         fd_pubkey_eq( pk, &fd_solana_compute_budget_program_id ) ||
         fd_pubkey_eq( pk, &fd_solana_ed25519_sig_verify_program_id ) ||
         fd_pubkey_eq( pk, &fd_solana_keccak_secp_256k_program_id ) ||
         fd_pubkey_eq( pk, &fd_solana_secp256r1_program_id ) ||
         fd_pubkey_eq( pk, &fd_solana_address_lookup_table_program_id );
}

static int
wave_ensure_txn_cap( fd_exec_wave_pool_t * pool,
                     ulong                 need ) {
  if( FD_LIKELY( need <= pool->txn_cap ) ) return 1;
  ulong cap = pool->txn_cap ? pool->txn_cap * 2UL : 4096UL;
  while( cap < need ) cap *= 2UL;

  free( pool->txn_meta );
  free( pool->in_degree );
  free( pool->wave_level );
  free( pool->level_cnt );
  free( pool->succ_head );
  free( pool->last_pred_stamp );
  free( pool->ready_cpu.a );
  free( pool->ready_gpu.a );
  free( pool->summaries );
  free( pool->tx_ticks );
  free( pool->tx_start );
  free( pool->gpu_batch_txs );
  free( pool->gpu_handled );
  free( pool->gpu_res );
  free( pool->gpu_exec_err );
  free( pool->gpu_custom_err );
  free( pool->gpu_cu_used );

  pool->txn_meta        = (fd_exec_wave_txn_t *)calloc( cap, sizeof(fd_exec_wave_txn_t) );
  pool->in_degree       = (uint *)calloc( cap, sizeof(uint) );
  pool->wave_level      = (uint *)calloc( cap, sizeof(uint) );
  pool->level_cnt       = (uint *)calloc( cap, sizeof(uint) );
  pool->succ_head       = (uint *)calloc( cap, sizeof(uint) );
  pool->last_pred_stamp = (uint *)calloc( cap, sizeof(uint) );
  pool->ready_cpu.a     = (uint *)calloc( cap, sizeof(uint) );
  pool->ready_gpu.a     = (uint *)calloc( cap, sizeof(uint) );
  pool->summaries       = (fd_exec_wave_tx_summary_t *)calloc( cap, sizeof(fd_exec_wave_tx_summary_t) );
  pool->tx_ticks        = (ulong *)calloc( cap, sizeof(ulong) );
  pool->tx_start        = (ulong *)calloc( cap, sizeof(ulong) );
  pool->gpu_batch_txs   = (uint *)calloc( cap, sizeof(uint) );
  pool->gpu_handled     = (uchar *)calloc( cap, sizeof(uchar) );
  pool->gpu_res         = (int *)calloc( cap, sizeof(int) );
  pool->gpu_exec_err    = (int *)calloc( cap, sizeof(int) );
  pool->gpu_custom_err  = (uint *)calloc( cap, sizeof(uint) );
  pool->gpu_cu_used     = (ulong *)calloc( cap, sizeof(ulong) );

  if( FD_UNLIKELY( !pool->txn_meta || !pool->in_degree || !pool->wave_level ||
                   !pool->level_cnt || !pool->succ_head || !pool->last_pred_stamp ||
                   !pool->ready_cpu.a || !pool->ready_gpu.a || !pool->summaries ||
                   !pool->tx_ticks || !pool->tx_start ||
                   !pool->gpu_batch_txs || !pool->gpu_handled || !pool->gpu_res ||
                   !pool->gpu_exec_err || !pool->gpu_custom_err || !pool->gpu_cu_used ) ) {
    pool->txn_cap = 0UL;
    return 0;
  }
  pool->ready_cpu.cnt = 0U;
  pool->ready_gpu.cnt = 0U;
  pool->txn_cap       = cap;
  return 1;
}

static int
wave_ensure_edge_cap( fd_exec_wave_pool_t * pool,
                      ulong                 need ) {
  if( FD_LIKELY( need <= pool->edge_cap ) ) return 1;
  ulong cap = pool->edge_cap ? pool->edge_cap * 2UL : 65536UL;
  while( cap < need ) cap *= 2UL;
  uint * to   = (uint *)realloc( pool->edge_to,   cap * sizeof(uint) );
  uint * next = (uint *)realloc( pool->edge_next, cap * sizeof(uint) );
  if( FD_UNLIKELY( !to || !next ) ) return 0;
  pool->edge_to   = to;
  pool->edge_next = next;
  pool->edge_cap  = cap;
  return 1;
}

static int
wave_ensure_reader_cap( fd_exec_wave_pool_t * pool,
                        ulong                 need ) {
  if( FD_LIKELY( need <= pool->reader_cap ) ) return 1;
  ulong cap = pool->reader_cap ? pool->reader_cap * 2UL : 65536UL;
  while( cap < need ) cap *= 2UL;
  fd_wave_reader_node_t * rn = (fd_wave_reader_node_t *)realloc(
      pool->reader_nodes, cap * sizeof(fd_wave_reader_node_t) );
  if( FD_UNLIKELY( !rn ) ) return 0;
  pool->reader_nodes = rn;
  pool->reader_cap   = cap;
  return 1;
}

/* ============================================================================
 * Telescoping Dirty-Account Recording
 * ============================================================================ */

static void
wave_dirty_tab_reset( fd_wave_dirty_tab_t * t ) {
  t->gen++;
  if( FD_UNLIKELY( t->gen == 0U ) ) {
    if( t->map ) memset( t->map, 0, (size_t)t->map_cap * sizeof(fd_wave_dirty_bucket_t) );
    t->gen = 1U;
  }
  t->cnt        = 0UL;
  t->arena_used = 0UL;
  t->touches    = 0UL;
}

static void
wave_dirty_tab_free( fd_wave_dirty_tab_t * t ) {
  free( t->map );
  free( t->list );
  free( t->arena );
  memset( t, 0, sizeof(*t) );
}

/* Returns the bucket holding key, or the empty bucket it belongs in. */
static inline fd_wave_dirty_bucket_t *
wave_dirty_tab_probe( fd_wave_dirty_tab_t const * t,
                      fd_pubkey_t const *         key ) {
  uint mask = t->map_cap - 1U;
  uint idx  = (uint)wave_hash_pubkey( key ) & mask;
  for(;;) {
    fd_wave_dirty_bucket_t * b = &t->map[ idx ];
    if( b->gen != t->gen || fd_pubkey_eq( &b->key, key ) ) return b;
    idx = (idx + 1U) & mask;
  }
}

/* Keeps the load factor at or below 1/2 for one more insert.  keys[i]
   names the pubkey of live entry i so the map can be rebuilt. */
static void
wave_dirty_tab_reserve( fd_wave_dirty_tab_t * t,
                        fd_pubkey_t const * (*key_of)( void const * ctx, ulong i ),
                        void const *          ctx ) {
  if( FD_LIKELY( (t->cnt + 1UL) * 2UL <= (ulong)t->map_cap ) ) return;
  uint cap = t->map_cap ? t->map_cap * 2U : 2048U;
  fd_wave_dirty_bucket_t * nm = (fd_wave_dirty_bucket_t *)calloc( cap, sizeof(fd_wave_dirty_bucket_t) );
  if( FD_UNLIKELY( !nm ) ) FD_LOG_ERR(( "fd_exec_wave: out of memory growing dirty-account map to %u buckets", cap ));
  free( t->map );
  t->map     = nm;
  t->map_cap = cap;
  t->gen     = 1U;
  for( ulong i = 0UL; i < t->cnt; i++ ) {
    fd_pubkey_t const *      k = key_of( ctx, i );
    fd_wave_dirty_bucket_t * b = wave_dirty_tab_probe( t, k );
    b->gen = 1U;
    b->idx = (uint)i;
    b->key = *k;
  }
}

static fd_pubkey_t const *
wave_dirty_list_key( void const * ctx,
                     ulong        i ) {
  return &((fd_wave_dirty_tab_t const *)ctx)->list[ i ].pubkey;
}

static fd_pubkey_t const *
wave_dirty_ref_key( void const * ctx,
                    ulong        i ) {
  return &((fd_exec_wave_pool_t const *)ctx)->dirty_refs[ i ].acct->pubkey;
}

/* Records acc's pre-state if this is the first write to pubkey that the
   owning thread commits in the slot.  Later writes by the same thread
   telescope away: no copy and no hash. */
static void
wave_dirty_record( fd_wave_dirty_tab_t * t,
                   ulong                 seq,
                   fd_pubkey_t const *   pubkey,
                   fd_acc_t const *      acc ) {
  t->touches++;
  wave_dirty_tab_reserve( t, wave_dirty_list_key, t );

  fd_wave_dirty_bucket_t * b = wave_dirty_tab_probe( t, pubkey );
  if( b->gen == t->gen ) return;

  ulong prior_lamports = acc->prior_data ? acc->prior_lamports : 0UL;
  ulong prior_dlen     = prior_lamports ? acc->prior_data_len : 0UL;
  ulong aligned_off    = (t->arena_used + 7UL) & ~7UL;

  if( FD_UNLIKELY( t->cnt >= t->list_cap ) ) {
    ulong cap = t->list_cap ? t->list_cap * 2UL : 1024UL;
    fd_wave_dirty_acct_t * nl = (fd_wave_dirty_acct_t *)realloc( t->list, cap * sizeof(fd_wave_dirty_acct_t) );
    if( FD_UNLIKELY( !nl ) ) FD_LOG_ERR(( "fd_exec_wave: out of memory growing dirty-account list to %lu", cap ));
    t->list     = nl;
    t->list_cap = cap;
  }
  if( FD_UNLIKELY( aligned_off + prior_dlen > t->arena_cap ) ) {
    ulong cap = t->arena_cap ? t->arena_cap * 2UL : (4UL << 20);
    while( cap < aligned_off + prior_dlen ) cap *= 2UL;
    uchar * na = (uchar *)realloc( t->arena, cap );
    if( FD_UNLIKELY( !na ) ) FD_LOG_ERR(( "fd_exec_wave: out of memory growing pre-state arena to %lu bytes", cap ));
    t->arena     = na;
    t->arena_cap = cap;
  }

  uint d_idx = (uint)t->cnt++;
  fd_wave_dirty_acct_t * d = &t->list[ d_idx ];
  d->pubkey          = *pubkey;
  d->prev_lamports   = prior_lamports;
  d->prev_data_off   = aligned_off;
  d->seq             = seq;
  d->prev_data_len   = (uint)prior_dlen;
  d->prev_executable = (uchar)(prior_lamports ? !!acc->prior_executable : 0);
  if( prior_lamports ) {
    memcpy( d->prev_owner, acc->prior_owner, 32UL );
    if( prior_dlen ) {
      memcpy( t->arena + aligned_off, acc->prior_data, (size_t)prior_dlen );
      t->arena_used = aligned_off + prior_dlen;
    }
  } else {
    memset( d->prev_owner, 0, 32UL );
  }

  b->gen = t->gen;
  b->idx = d_idx;
  b->key = *pubkey;
}

/* Mirrors the accounts fd_runtime_commit_txn hashes for txn_out.  Call
   before the commit: it reads the accounts' prior_* fields, which the
   commit's release invalidates. */
static void
wave_capture_txn_prestates_tab( fd_wave_dirty_tab_t * t,
                                ulong                 seq,
                                fd_txn_out_t const *  txn_out ) {
  if( !txn_out->err.txn_err ) {
    for( ushort i = 0U; i < txn_out->accounts.cnt; i++ ) {
      if( !txn_out->accounts.is_writable[i] )      continue;
      if( !txn_out->accounts.touched[i] )          continue;
      if( !txn_out->accounts.account_acquired[i] ) continue;
      wave_dirty_record( t, seq, &txn_out->accounts.keys[i], txn_out->accounts.account[i] );
    }
  } else if( !txn_out->err.is_noop ) {
    if( FD_UNLIKELY( txn_out->accounts.nonce_idx_in_txn != ULONG_MAX ) ) {
      ulong nidx = txn_out->accounts.nonce_idx_in_txn;
      wave_dirty_record( t, seq, &txn_out->accounts.keys[ nidx ], txn_out->accounts.account[ nidx ] );
    }
    if( FD_LIKELY( txn_out->accounts.nonce_idx_in_txn != FD_FEE_PAYER_TXN_IDX ) ) {
      wave_dirty_record( t, seq, &txn_out->accounts.keys[ FD_FEE_PAYER_TXN_IDX ],
                         txn_out->accounts.account[ FD_FEE_PAYER_TXN_IDX ] );
    }
  }
}

/* The calling thread's own table in pool, or NULL when the caller is not
   one of pool's workers and must use the locked shared table. */
static inline fd_wave_dirty_tab_t *
wave_own_dirty_tab( fd_exec_wave_pool_t * pool ) {
  fd_wave_dirty_tab_t * t = t_wave_dirty_tab;
  if( FD_LIKELY( t >= pool->dirty_tabs && t < pool->dirty_tabs + FD_WAVE_MAX_WORKERS ) ) return t;
  return NULL;
}

/* Folds every worker table into dirty_refs, keeping for each pubkey the
   record with the smallest seq.  Single-threaded, after all workers
   have stopped recording. */
static void
wave_merge_dirty_tabs( fd_exec_wave_pool_t * pool ) {
  fd_wave_dirty_tab_t * m = &pool->merge_tab;
  wave_dirty_tab_reset( m );
  pool->dirty_cnt          = 0UL;
  pool->total_acct_commits = 0UL;

  for( uint ti = 0U; ti <= FD_WAVE_MAX_WORKERS; ti++ ) {
    fd_wave_dirty_tab_t const * t = &pool->dirty_tabs[ ti ];
    pool->total_acct_commits += t->touches;
    for( ulong i = 0UL; i < t->cnt; i++ ) {
      fd_wave_dirty_acct_t const * d = &t->list[ i ];
      m->cnt = pool->dirty_cnt;
      wave_dirty_tab_reserve( m, wave_dirty_ref_key, pool );
      fd_wave_dirty_bucket_t * b = wave_dirty_tab_probe( m, &d->pubkey );
      fd_wave_dirty_ref_t ref = {
        .acct      = d,
        .prev_data = d->prev_data_len ? (t->arena + d->prev_data_off) : NULL,
      };
      if( b->gen == m->gen ) {
        if( d->seq < pool->dirty_refs[ b->idx ].acct->seq ) pool->dirty_refs[ b->idx ] = ref;
        continue;
      }
      if( FD_UNLIKELY( pool->dirty_cnt >= pool->dirty_refs_cap ) ) {
        ulong cap = pool->dirty_refs_cap ? pool->dirty_refs_cap * 2UL : 4096UL;
        fd_wave_dirty_ref_t * nr = (fd_wave_dirty_ref_t *)realloc( pool->dirty_refs, cap * sizeof(fd_wave_dirty_ref_t) );
        if( FD_UNLIKELY( !nr ) ) FD_LOG_ERR(( "fd_exec_wave: out of memory growing merged dirty list to %lu", cap ));
        pool->dirty_refs     = nr;
        pool->dirty_refs_cap = cap;
      }
      b->gen = m->gen;
      b->idx = (uint)pool->dirty_cnt;
      b->key = d->pubkey;
      pool->dirty_refs[ pool->dirty_cnt++ ] = ref;
    }
  }
}

/* ============================================================================
 * Program-Cache Prewarm
 * ============================================================================ */

static void
wave_prewarm_begin_block( fd_exec_wave_pool_t * pool ) {
  pool->prewarm_cnt = 0UL;
  if( pool->prog_memo_gen == 0U ||
      ++pool->prog_memo_age >= FD_WAVE_PROG_MEMO_AGE ||
      pool->prog_memo_cnt >= FD_WAVE_PROG_MEMO_FILL ) {
    pool->prog_memo_gen++;
    if( FD_UNLIKELY( pool->prog_memo_gen == 0U ) ) {
      memset( pool->prog_memo, 0, sizeof(pool->prog_memo) );
      pool->prog_memo_gen = 1U;
    }
    pool->prog_memo_cnt = 0U;
    pool->prog_memo_age = 0U;
  }
}

/* Queues prog for this block's prewarm unless a recent block already
   pulled it. */
static void
wave_prewarm_note( fd_exec_wave_pool_t * pool,
                   fd_pubkey_t const *   prog ) {
  uint gen = pool->prog_memo_gen;
  uint idx = (uint)wave_hash_pubkey( prog ) & FD_WAVE_PROG_MEMO_MASK;
  for(;;) {
    fd_wave_prog_bucket_t * b = &pool->prog_memo[ idx ];
    if( b->gen == gen ) {
      if( fd_pubkey_eq( &b->key, prog ) ) return;
      idx = (idx + 1U) & FD_WAVE_PROG_MEMO_MASK;
      continue;
    }
    if( FD_UNLIKELY( pool->prog_memo_cnt >= FD_WAVE_PROG_MEMO_FILL ) ) return; /* reset next block */
    if( FD_UNLIKELY( pool->prewarm_cnt >= pool->prewarm_cap ) ) {
      ulong         cap = pool->prewarm_cap ? pool->prewarm_cap * 2UL : 256UL;
      fd_pubkey_t * nk  = (fd_pubkey_t *)realloc( pool->prewarm_keys, cap * sizeof(fd_pubkey_t) );
      if( FD_UNLIKELY( !nk ) ) return;
      pool->prewarm_keys = nk;
      pool->prewarm_cap  = cap;
    }
    b->gen = gen;
    b->key = *prog;
    pool->prog_memo_cnt++;
    pool->prewarm_keys[ pool->prewarm_cnt++ ] = *prog;
    return;
  }
}

/* Loads one queued program.  Returns 0 if none are left. */
static int
wave_worker_prewarm_one( fd_wave_worker_t * w ) {
  fd_exec_wave_pool_t * pool = w->pool;
  if( __atomic_load_n( &pool->prewarm_cursor, __ATOMIC_RELAXED ) >= pool->prewarm_cnt ) return 0;
  ulong i = __atomic_fetch_add( &pool->prewarm_cursor, 1UL, __ATOMIC_RELAXED );
  if( i >= pool->prewarm_cnt ) return 0;
  long t0 = fd_tickcount();
  fd_bpf_loader_program_prewarm( w->runtime, pool->cur_bank, &pool->prewarm_keys[ i ] );
  w->ticks.prewarm += fd_tickcount() - t0;
  w->ticks.prewarm_cnt++;
  return 1;
}

/* ============================================================================
 * Stage 2: Generation-Stamped O(1) Conflict-DAG Construction
 * ============================================================================ */

static inline int
wave_add_edge( fd_exec_wave_pool_t * pool,
               uint                  from_tx,
               uint                  to_tx,
               ulong *               inout_edge_cnt ) {
  if( from_tx == to_tx ) return 1;
  if( pool->last_pred_stamp[ from_tx ] == to_tx ) return 1; /* already added! */
  pool->last_pred_stamp[ from_tx ] = to_tx;

  ulong ec = *inout_edge_cnt;
  if( FD_UNLIKELY( !wave_ensure_edge_cap( pool, ec + 1UL ) ) ) return 0;
  pool->edge_to  [ ec ]     = to_tx;
  pool->edge_next[ ec ]     = pool->succ_head[ from_tx ];
  pool->succ_head[ from_tx ] = (uint)ec;
  *inout_edge_cnt = ec + 1UL;

  pool->in_degree[ to_tx ]++;
  uint cand_lvl = pool->wave_level[ from_tx ] + 1U;
  if( cand_lvl > pool->wave_level[ to_tx ] ) {
    pool->wave_level[ to_tx ] = cand_lvl;
  }
  return 1;
}

/* Empties the account map and sizes it for ref_cnt account references,
   the most distinct accounts the block can name.  At a load factor of
   at most 1/2 a probe always ends at an empty bucket, so no block, however
   wide, can fill the map.  Returns 0 if memory runs out. */
static int
wave_acct_map_begin( fd_exec_wave_pool_t * pool,
                     ulong                 ref_cnt ) {
  ulong need = FD_WAVE_ACCT_MAP_MIN;
  while( need < 2UL*ref_cnt ) need *= 2UL;
  if( FD_UNLIKELY( need > pool->acct_map_cap ) ) {
    if( FD_UNLIKELY( need > (1UL<<31) ) ) return 0;
    fd_wave_acct_bucket_t * map = (fd_wave_acct_bucket_t *)calloc( need, sizeof(fd_wave_acct_bucket_t) );
    if( FD_UNLIKELY( !map ) ) return 0;
    free( pool->acct_map );
    pool->acct_map     = map;
    pool->acct_map_cap = need;
    pool->acct_map_gen = 0U;
  }
  pool->acct_map_mask = (uint)( need-1UL );
  pool->acct_map_gen++;
  if( FD_UNLIKELY( pool->acct_map_gen == 0U ) ) {
    memset( pool->acct_map, 0, pool->acct_map_cap*sizeof(fd_wave_acct_bucket_t) );
    pool->acct_map_gen = 1U;
  }
  return 1;
}

/* Returns 0 only if memory runs out. */
static int
wave_build_conflict_dag( fd_exec_wave_pool_t * pool,
                         fd_bank_t *           bank,
                         fd_txn_p_t const *    txn_ptrs,
                         ulong                 txn_cnt,
                         ulong *               out_wave_cnt,
                         ulong *               out_max_width,
                         ulong *               out_sbpf_cnt ) {
  if( FD_UNLIKELY( !wave_ensure_txn_cap( pool, txn_cnt ? txn_cnt : 1UL ) ) ) return 0;

  wave_prewarm_begin_block( pool );

  ulong ref_cnt = 0UL;
  for( ulong i = 0UL; i < txn_cnt; i++ ) {
    fd_txn_t const * txn = TXN( &txn_ptrs[ i ] );
    ref_cnt += (ulong)txn->acct_addr_cnt + (ulong)txn->addr_table_adtl_cnt;
  }
  if( FD_UNLIKELY( !wave_acct_map_begin( pool, ref_cnt ) ) ) return 0;
  uint const gen      = pool->acct_map_gen;
  uint const map_mask = pool->acct_map_mask;

  fd_slot_hashes_t slot_hashes_view[1];
  pool->main_runtime->accdb           = pool->main_accdb;
  pool->main_runtime->sysvar_bank_seq = 0UL;
  fd_runtime_sysvar_cache_refresh( pool->main_runtime, bank );
  int const has_slot_hashes = !!fd_sysvar_cache_slot_hashes_view(
      pool->main_runtime->sysvar_cache, slot_hashes_view );

  for( ulong i = 0UL; i < txn_cnt; i++ ) {
    pool->in_degree      [ i ] = 0U;
    pool->wave_level     [ i ] = 0U;
    pool->succ_head      [ i ] = UINT_MAX;
    pool->last_pred_stamp[ i ] = UINT_MAX;
  }

  ulong edge_cnt      = 0UL;
  ulong reader_cnt    = 0UL;
  ulong sbpf_cnt      = 0UL;
  uint  last_barrier  = UINT_MAX;
  uint  max_level     = 0U;

  for( uint i = 0U; i < (uint)txn_cnt; i++ ) {
    fd_txn_p_t const * txn_p   = &txn_ptrs[ i ];
    fd_txn_t const *   txn     = TXN( txn_p );
    uchar const *      payload = txn_p->payload;
    fd_exec_wave_txn_t * m     = &pool->txn_meta[ i ];

    m->txn_idx           = i;
    m->wave_idx          = 0U;
    m->is_barrier        = 0U;
    m->is_sbpf_candidate = 0U;
    m->gpu_deferred      = 0U;

    ushort static_cnt = txn->acct_addr_cnt;
    if( FD_UNLIKELY( (ulong)static_cnt + (ulong)txn->addr_table_adtl_cnt > FD_TXN_ACCT_ADDR_MAX ) ) {
      m->acct_cnt   = 0U;
      m->is_barrier = 1U;
    } else {
      fd_pubkey_t const * tx_accs = (fd_pubkey_t const *)(payload + txn->acct_addr_off);
      for( ushort j = 0U; j < static_cnt; j++ ) {
        m->keys[ j ] = tx_accs[ j ];
      }
      m->acct_cnt = static_cnt;

      if( txn->transaction_version == FD_TXN_V0 && txn->addr_table_lookup_cnt > 0U ) {
        if( FD_UNLIKELY( !has_slot_hashes ) ) {
          m->is_barrier = 1U;
        } else {
          fd_acct_addr_t * alt_dst = fd_type_pun( &m->keys[ static_cnt ] );
          int alut_err = fd_runtime_load_txn_address_lookup_tables(
              txn, payload, pool->main_accdb, bank->parent_accdb_fork_id,
              bank->f.slot, slot_hashes_view, alt_dst );
          if( FD_UNLIKELY( alut_err != FD_RUNTIME_EXECUTE_SUCCESS ) ) {
            m->is_barrier = 1U;
          } else {
            m->acct_cnt = (ushort)(static_cnt + txn->addr_table_adtl_cnt);
          }
        }
      }
    }

    if( FD_LIKELY( !m->is_barrier ) ) {
      /* Duplicate key check + BPFLoaderUpgradeable barrier check */
      uint bpf_upg = fd_txn_account_has_bpf_loader_upgradeable( m->keys, m->acct_cnt );
      if( FD_UNLIKELY( bpf_upg ) ) {
        /* Any loader management / deploy / upgrade tx acts as a full causal barrier */
        for( ushort k = 0U; k < txn->instr_cnt; k++ ) {
          uchar pid = txn->instr[k].program_id;
          if( pid < m->acct_cnt &&
              fd_pubkey_eq( &m->keys[ pid ], &fd_solana_bpf_loader_upgradeable_program_id ) ) {
            m->is_barrier = 1U;
            break;
          }
        }
      }
      for( ushort j = 0U; j < m->acct_cnt; j++ ) {
        m->is_writable[ j ] = (uchar)fd_runtime_account_is_writable_idx_flat(
            j, &m->keys[ j ], txn, bpf_upg );
        for( ushort k = (ushort)(j + 1U); k < m->acct_cnt; k++ ) {
          if( FD_UNLIKELY( fd_pubkey_eq( &m->keys[ j ], &m->keys[ k ] ) ) ) {
            m->is_barrier = 1U;
            break;
          }
        }
        if( m->is_barrier ) break;
      }

      for( ushort k = 0U; k < txn->instr_cnt; k++ ) {
        uchar pid = txn->instr[k].program_id;
        if( pid < m->acct_cnt && !wave_is_non_sbpf_program( &m->keys[ pid ] ) ) {
          m->is_sbpf_candidate = 1U;
          wave_prewarm_note( pool, &m->keys[ pid ] );
        }
      }
    }

    if( m->is_sbpf_candidate ) sbpf_cnt++;

    if( FD_UNLIKELY( m->is_barrier ) ) {
      /* Serial barrier depends on every preceding tx that currently has no successor */
      for( uint p = (last_barrier == UINT_MAX ? 0U : last_barrier); p < i; p++ ) {
        if( pool->succ_head[ p ] == UINT_MAX ) {
          if( !wave_add_edge( pool, p, i, &edge_cnt ) ) return 0;
        }
      }
      last_barrier = i;
      if( pool->wave_level[ i ] > max_level ) max_level = pool->wave_level[ i ];
      continue;
    }

    if( last_barrier != UINT_MAX ) {
      if( !wave_add_edge( pool, last_barrier, i, &edge_cnt ) ) return 0;
    }

    for( ushort j = 0U; j < m->acct_cnt; j++ ) {
      fd_pubkey_t const * pk = &m->keys[ j ];
      /* Always treat fee payer (j == 0) as write-conflicting in the DAG */
      int const is_wr = (j == 0U) || (m->is_writable[ j ] != 0U);

      ulong h    = wave_hash_pubkey( pk );
      uint  bidx = (uint)h & map_mask;
      while( pool->acct_map[ bidx ].gen == gen && !fd_pubkey_eq( &pool->acct_map[ bidx ].key, pk ) ) {
        bidx = (bidx + 1U) & map_mask;
      }
      fd_wave_acct_bucket_t * b = &pool->acct_map[ bidx ];
      if( b->gen != gen ) {
        b->gen         = gen;
        b->last_writer = UINT_MAX;
        b->reader_head = UINT_MAX;
        b->key         = *pk;
      }

      if( is_wr ) {
        if( b->reader_head != UINT_MAX ) {
          uint rnode = b->reader_head;
          while( rnode != UINT_MAX ) {
            uint r_tx = pool->reader_nodes[ rnode ].txn_idx;
            if( !wave_add_edge( pool, r_tx, i, &edge_cnt ) ) return 0;
            rnode = pool->reader_nodes[ rnode ].next;
          }
          b->reader_head = UINT_MAX;
        } else if( b->last_writer != UINT_MAX ) {
          if( !wave_add_edge( pool, b->last_writer, i, &edge_cnt ) ) return 0;
        }
        b->last_writer = i;
      } else {
        if( b->last_writer != UINT_MAX ) {
          if( !wave_add_edge( pool, b->last_writer, i, &edge_cnt ) ) return 0;
        }
        if( FD_UNLIKELY( !wave_ensure_reader_cap( pool, reader_cnt + 1UL ) ) ) return 0;
        uint rn = (uint)reader_cnt++;
        pool->reader_nodes[ rn ] = (fd_wave_reader_node_t){
          .txn_idx = i,
          .next    = b->reader_head,
        };
        b->reader_head = rn;
      }
    }

    m->wave_idx = pool->wave_level[ i ];
    if( m->wave_idx > max_level ) max_level = m->wave_idx;
  }

  ulong wave_cnt  = txn_cnt ? ((ulong)max_level + 1UL) : 0UL;
  ulong max_width = 0UL;
  for( ulong w = 0UL; w < wave_cnt; w++ ) pool->level_cnt[ w ] = 0U;
  for( uint i = 0U; i < (uint)txn_cnt; i++ ) {
    ulong c = ++pool->level_cnt[ pool->wave_level[ i ] ];
    if( c > max_width ) max_width = c;
  }

  *out_wave_cnt  = wave_cnt;
  *out_max_width = max_width;
  *out_sbpf_cnt  = sbpf_cnt;
  return 1;
}

/* ============================================================================
 * Worker Phase Tasks: (A) CPU Batch Ed25519, (B) Parallel DAG Exec, (C) CPU LtHash
 * ============================================================================ */

static void
wave_worker_run_sigverify( fd_wave_worker_t * w ) {
  fd_exec_wave_pool_t * pool = w->pool;
  ulong const n = pool->cur_sig_cnt;
  for(;;) {
    if( __atomic_load_n( &pool->sig_any_invalid, __ATOMIC_RELAXED ) ) break;
    ulong base = __atomic_fetch_add( &pool->sig_cursor, 16UL, __ATOMIC_RELAXED );
    if( base >= n ) break;
    ulong end = (base + 16UL < n) ? (base + 16UL) : n;
    for( ulong k = base; k < end; k++ ) {
      fd_gpu_ed25519_item_t const * it = &pool->sig_items[ k ];
      int ok = (fd_ed25519_verify( pool->sig_msg_arena + it->msg_off,
                                   (ulong)it->msg_len,
                                   it->sig,
                                   it->pubkey,
                                   w->sha512 ) == FD_ED25519_SUCCESS);
      pool->sig_valid_flags[ k ] = (uchar)ok;
      if( FD_UNLIKELY( !ok ) ) {
        __atomic_store_n( &pool->sig_any_invalid, 1, __ATOMIC_RELEASE );
        break;
      }
    }
  }
}

/* Routes a runnable transaction to the queue it executes from.  sBPF
   candidates wait for the GPU frontier while the GPU path is on and has
   not already declined them. */
static inline void
wave_ready_push_locked( fd_exec_wave_pool_t * pool,
                        uint                  tx ) {
  fd_exec_wave_txn_t const * m = &pool->txn_meta[ tx ];
  if( pool->cur_gpu_on && m->is_sbpf_candidate && !m->gpu_deferred ) wave_heap_push( &pool->ready_gpu, tx );
  else                                                               wave_heap_push( &pool->ready_cpu, tx );
}

/* Lowest-index transaction a CPU worker may run, or UINT_MAX.  In forced
   GPU mode the GPU queue is left for the frontier dispatcher alone. */
static inline uint
wave_ready_pop_locked( fd_exec_wave_pool_t * pool ) {
  int have_cpu = pool->ready_cpu.cnt > 0U;
  int have_gpu = !pool->cur_gpu_force && pool->ready_gpu.cnt > 0U;
  if( have_cpu && (!have_gpu || pool->ready_cpu.a[ 0 ] < pool->ready_gpu.a[ 0 ]) ) return wave_heap_pop( &pool->ready_cpu );
  if( have_gpu ) return wave_heap_pop( &pool->ready_gpu );
  return UINT_MAX;
}

/* Wakes at most one sleeping worker per newly runnable transaction.  A
   broadcast here would wake every worker on every completion only for
   all but one to find the queue empty again. */
static inline void
wave_wake_locked( fd_exec_wave_pool_t * pool,
                  uint                  runnable ) {
  uint n = runnable < pool->sleepers ? runnable : pool->sleepers;
  for( uint k = 0U; k < n; k++ ) pthread_cond_signal( &pool->ready_cv );
}

/* Marks tx complete and releases its successors.  If out_chain is
   non-NULL the lowest-index successor a CPU worker may run is handed
   back in it instead of being queued: it shares an account with tx, so
   the caller's core already holds that state.  Returns the number of
   transactions queued. */
static uint
wave_complete_locked( fd_exec_wave_pool_t * pool,
                      uint                  tx,
                      uint *                out_chain ) {
  uint queued = 0U;
  uint chain  = UINT_MAX;
  pool->completed_txns++;
  for( uint e = pool->succ_head[ tx ]; e != UINT_MAX; e = pool->edge_next[ e ] ) {
    uint succ = pool->edge_to[ e ];
    FD_TEST( pool->in_degree[ succ ] > 0U );
    if( --pool->in_degree[ succ ] ) {
      if( (pool->pf_mode & 2U) && pool->in_degree[ succ ] == 1U && pool->pf_cnt < FD_WAVE_PF_MAX ) pool->pf_txn[ pool->pf_cnt++ ] = succ;
      continue;
    }
    if( out_chain ) {
      fd_exec_wave_txn_t const * m = &pool->txn_meta[ succ ];
      if( !(pool->cur_gpu_on && m->is_sbpf_candidate && !m->gpu_deferred) ) {
        if( chain == UINT_MAX ) { chain = succ; continue; }
        if( succ < chain )      { uint t = chain; chain = succ; succ = t; }
      }
    }
    wave_ready_push_locked( pool, succ );
    queued++;
  }
  if( out_chain ) *out_chain = chain;
  return queued;
}

/* Hands the whole runnable sBPF frontier (pairwise read/write disjoint by
   construction) to the GPU.  Called and returns with sched_lock held;
   the lock is dropped while the batch runs. */
static void
wave_dispatch_gpu_frontier_locked( fd_exec_wave_pool_t * pool,
                                   fd_runtime_t *        caller_runtime ) {
  uint batch_cnt = 0U;
  while( pool->ready_gpu.cnt ) pool->gpu_batch_txs[ batch_cnt++ ] = wave_heap_pop( &pool->ready_gpu );
  pool->in_flight       += batch_cnt;
  pool->gpu_batch_active = 1;
  pthread_mutex_unlock( &pool->sched_lock );

  memset( pool->gpu_handled, 0, (size_t)batch_cnt );
  double t0 = wave_now_ms();
  (void)fd_vm_gpu_exec_wave( caller_runtime, pool->cur_bank, pool->cur_txns,
                             pool->gpu_batch_txs, batch_cnt, pool->cur_gpu_force,
                             pool->gpu_handled, pool->gpu_res, pool->gpu_exec_err,
                             pool->gpu_custom_err, pool->gpu_cu_used );
  double dt_ms = wave_now_ms() - t0;

  pthread_mutex_lock( &pool->sched_lock );
  pool->gpu_batch_active = 0;
  pool->vm_gpu_ms       += dt_ms;
  pool->in_flight       -= batch_cnt;

  for( uint k = 0U; k < batch_cnt; k++ ) {
    uint tidx = pool->gpu_batch_txs[ k ];
    if( pool->gpu_handled[ k ] ) {
      pool->summaries[ tidx ] = (fd_exec_wave_tx_summary_t){
        .res         = pool->gpu_res[ k ],
        .exec_err    = pool->gpu_exec_err[ k ],
        .custom_err  = pool->gpu_res[ k ] ? pool->gpu_custom_err[ k ] : 0U,
        .cu_used     = pool->gpu_cu_used[ k ],
        .committable = 1U,
      };
      pool->gpu_txns_done++;
      (void)wave_complete_locked( pool, tidx, NULL );
    } else {
      /* Declined by the GPU path: runs on a CPU worker instead. */
      pool->txn_meta[ tidx ].gpu_deferred = 1U;
      wave_heap_push( &pool->ready_cpu, tidx );
    }
  }

  if( pool->completed_txns >= pool->cur_txn_cnt ) pthread_cond_broadcast( &pool->ready_cv );
  else wave_wake_locked( pool, pool->ready_cpu.cnt + (pool->cur_gpu_force ? 0U : pool->ready_gpu.cnt) );
}

static void
wave_worker_run_dag_exec( fd_wave_worker_t * w ) {
  fd_exec_wave_pool_t *   pool = w->pool;
  fd_runtime_t *          rt   = w->runtime;
  fd_txn_out_t *          out  = w->txn_out;
  fd_bank_t *             bank = pool->cur_bank;
  fd_wave_dirty_tab_t *   tab  = &pool->dirty_tabs[ w->worker_id ];
  fd_wave_stage_ticks_t * tk   = &w->ticks;

  rt->log.log_collector      = w->log;
  rt->log.enable_vm_tracing  = 0;
  rt->log.tracing_mem        = NULL;
  rt->log.dumping_mem        = NULL;
  rt->log.capture_ctx        = NULL;
  rt->log.dump_proto_ctx     = NULL;
  rt->log.txn_dump_ctx       = NULL;
  rt->status_cache           = NULL;
  rt->fuzz.enabled           = 1;
  rt->fuzz.reclaim_accounts  = 1;
  rt->sysvar_bank_seq        = 0UL;

  int const  gpu_on        = pool->cur_gpu_on;
  uint const gpu_threshold = pool->cur_gpu_force ? 1U : pool->cur_gpu_wave_min;
  int const  oob           = pool->oob_lthash_active;

  /* The program cache keeps its counters per thread, so they are read
     here on the worker itself. */
  fd_progcache_metrics_t const * pcm  = rt->progcache->metrics;
  fd_progcache_metrics_t         pcm0 = {0};
  if( pcm ) {
    pcm0.cum_pull_ticks = pcm->cum_pull_ticks;
    pcm0.cum_load_ticks = pcm->cum_load_ticks;
    pcm0.miss_cnt       = pcm->miss_cnt;
    pcm0.evict_cnt      = pcm->evict_cnt;
    pcm0.spill_cnt      = pcm->spill_cnt;
    pcm0.class_full_cnt = pcm->class_full_cnt;
  }

  long cpu0    = wave_thread_cpu_ns();

  if( w->worker_id ) {
    double t0 = wave_now_ms();
    for( uint k = 0U; k < FD_WAVE_PREWARM_AHEAD_MAX; k++ ) {
      if( !wave_worker_prewarm_one( w ) || wave_now_ms() - t0 >= FD_WAVE_PREWARM_BUDGET_MS ) break;
    }
  }

  long t_sched = fd_tickcount();
  pthread_mutex_lock( &pool->sched_lock );
  for(;;) {
    /* Take a runnable transaction, dispatch the GPU frontier, or sleep. */
    uint tx   = UINT_MAX;
    long idle = 0L;
    for(;;) {
      if( pool->completed_txns >= pool->cur_txn_cnt ) break;
      if( gpu_on && !pool->gpu_batch_active && pool->ready_gpu.cnt >= gpu_threshold ) {
        wave_dispatch_gpu_frontier_locked( pool, rt );
        continue;
      }
      tx = wave_ready_pop_locked( pool );
      if( tx != UINT_MAX ) break;
      if( w->worker_id && __atomic_load_n( &pool->prewarm_cursor, __ATOMIC_RELAXED ) < pool->prewarm_cnt ) {
        pthread_mutex_unlock( &pool->sched_lock );
        long t_pw = fd_tickcount();
        (void)wave_worker_prewarm_one( w );
        t_sched += fd_tickcount() - t_pw; /* neither scheduling nor idle */
        pthread_mutex_lock( &pool->sched_lock );
        continue;
      }
      if( pool->pf_cnt ) {
        fd_exec_wave_txn_t const * m = &pool->txn_meta[ pool->pf_txn[ --pool->pf_cnt ] ];
        pthread_mutex_unlock( &pool->sched_lock );
        fd_accdb_prefetch( w->accdb, bank->accdb_fork_id, m->acct_cnt, m->keys );
        pthread_mutex_lock( &pool->sched_lock );
        continue;
      }
      /* Nothing runnable.  Something must be in flight to make progress:
         an empty queue with nothing running is a scheduler bug, and
         stopping here is better than sleeping forever. */
      if( FD_UNLIKELY( !pool->in_flight ) ) {
        FD_LOG_CRIT(( "fd_exec_wave: slot %lu stalled at %lu/%lu transactions with nothing in flight "
                      "(ready_gpu %u, gpu_force %d)",
                      bank->f.slot, pool->completed_txns, pool->cur_txn_cnt,
                      pool->ready_gpu.cnt, pool->cur_gpu_force ));
      }
      pool->sleepers++;
      long t_idle = fd_tickcount();
      pthread_cond_wait( &pool->ready_cv, &pool->sched_lock );
      idle += fd_tickcount() - t_idle;
      pool->sleepers--;
    }
    if( tx == UINT_MAX ) {
      pthread_mutex_unlock( &pool->sched_lock );
      long now = fd_tickcount();
      tk->idle  += idle;
      tk->sched += (now - t_sched) - idle;
      tk->cpu_ns = wave_thread_cpu_ns() - cpu0;
      if( pcm ) {
        tk->pc_pull  = pcm->cum_pull_ticks - pcm0.cum_pull_ticks;
        tk->pc_load  = pcm->cum_load_ticks - pcm0.cum_load_ticks;
        tk->pc_miss  = pcm->miss_cnt       - pcm0.miss_cnt;
        tk->pc_evict = pcm->evict_cnt      - pcm0.evict_cnt;
        tk->pc_spill      = pcm->spill_cnt      - pcm0.spill_cnt;
        tk->pc_class_full = pcm->class_full_cnt - pcm0.class_full_cnt;
      }
      break;
    }
    pool->in_flight++;
    pthread_mutex_unlock( &pool->sched_lock );

    /* Run tx, then keep chaining into its released successors. */
    for(;;) {
      long t0 = fd_tickcount();
      tk->idle  += idle;
      tk->sched += (t0 - t_sched) - idle;
      idle = 0L;

      /* The DAG builder resolved the lookup tables with this bank's
         slot hashes and parent fork.  It marks a transaction whose
         tables do not resolve as a barrier with static keys only: that
         one goes through the executor's own resolution to fail there. */
      fd_exec_wave_txn_t const * m      = &pool->txn_meta[ tx ];
      fd_txn_t const *           txn    = TXN( &pool->cur_txns[ tx ] );
      int                        alt_ok = txn->addr_table_adtl_cnt &&
                                          (ulong)m->acct_cnt == (ulong)txn->acct_addr_cnt + (ulong)txn->addr_table_adtl_cnt;
      fd_txn_in_t txn_in = {
        .txn           = &pool->cur_txns[ tx ],
        .index_in_slot = (ulong)tx,
        .resolved_alt  = alt_ok ? &m->keys[ txn->acct_addr_cnt ] : NULL,
        .bundle        = { .is_bundle = 0 },
      };
      out->err.is_committable = 1;
      if( FD_UNLIKELY( pool->census ) ) fd_exec_census_txn_begin( pool->census, tx, out );
      fd_runtime_prepare_and_execute_txn( rt, bank, &txn_in, out );
      long t1 = fd_tickcount();
      if( FD_UNLIKELY( pool->census ) ) {
        fd_exec_census_txn_end( pool->census, tx, rt, out );
        t0 += fd_tickcount() - t1; /* not part of the transaction's time */
        t1  = fd_tickcount();
      }
      if( FD_LIKELY( out->details.exec_start_ticks != LONG_MAX ) ) {
        tk->load += out->details.exec_start_ticks - t0;
        if( FD_LIKELY( out->details.check_start_ticks != LONG_MAX ) ) tk->load_acct += out->details.check_start_ticks - out->details.load_start_ticks;
        tk->exec += t1 - out->details.exec_start_ticks;
      } else {
        tk->load += t1 - t0;
      }

      int res           = out->err.txn_err;
      int orig_exec_err = out->err.exec_err;
      out->err.exec_err = res;

      /* Commit on this thread with no scheduler lock held.  It is safe
         for the same reason the exec tiles may do it: every account this
         transaction wrote is unreachable by any transaction that is
         running now, because those are its DAG successors and have not
         been released yet. */
      uchar committable = (uchar)!!out->err.is_committable;
      if( FD_UNLIKELY( !committable ) ) {
        fd_runtime_cancel_txn( rt, NULL, NULL, out );
        __atomic_store_n( &pool->block_has_err, 1, __ATOMIC_RELAXED );
      } else {
        if( oob ) {
          ulong seq = __atomic_fetch_add( &pool->prestate_seq, 1UL, __ATOMIC_RELAXED );
          wave_capture_txn_prestates_tab( tab, seq, out );
        }
        if( FD_UNLIKELY( res != 0 && !out->err.is_noop ) ) {
          /* Non-payer writable locks a failed transaction held for nothing */
          for( ushort j = 1U; j < out->accounts.cnt; j++ ) {
            if( out->accounts.is_writable[j] && j != out->accounts.nonce_idx_in_txn ) tk->failed_arb++;
          }
        }
        if( pool->pf_mode & 1U ) {
          /* The transaction this one releases most likely runs here next */
          uint next = UINT_MAX;
          for( uint e = pool->succ_head[ tx ]; e != UINT_MAX; e = pool->edge_next[ e ] ) {
            uint succ = pool->edge_to[ e ];
            if( succ < next && __atomic_load_n( &pool->in_degree[ succ ], __ATOMIC_RELAXED ) == 1U ) next = succ;
          }
          if( next != UINT_MAX ) fd_accdb_prefetch( w->accdb, bank->accdb_fork_id, pool->txn_meta[ next ].acct_cnt, pool->txn_meta[ next ].keys );
        }
        fd_runtime_commit_txn( rt, bank, NULL, out );
        if( FD_UNLIKELY( !out->err.is_committable ) ) {
          __atomic_store_n( &pool->block_has_err, 1, __ATOMIC_RELAXED );
          committable = 0U;
        }
      }

      pool->summaries[ tx ] = (fd_exec_wave_tx_summary_t){
        .res         = res,
        .exec_err    = orig_exec_err,
        .custom_err  = res ? out->err.custom_err : 0U,
        .cu_used     = out->details.compute_budget.compute_unit_limit -
                       out->details.compute_budget.compute_meter,
        .committable = committable,
      };

      t_sched = fd_tickcount();
      tk->commit += t_sched - t1;
      pool->tx_ticks[ tx ] = (ulong)(t_sched - t0);

      pthread_mutex_lock( &pool->sched_lock );
      pool->cpu_txns_done++;
      uint chain  = UINT_MAX;
      uint queued = wave_complete_locked( pool, tx, &chain );
      if( pool->completed_txns >= pool->cur_txn_cnt ) pthread_cond_broadcast( &pool->ready_cv );
      else                                            wave_wake_locked( pool, queued );
      if( chain == UINT_MAX ) {
        pool->in_flight--;
        break; /* back to the take loop, still holding sched_lock */
      }
      pthread_mutex_unlock( &pool->sched_lock );
      fd_exec_conveyor_note_l1_handoff();
      tx = chain;
    }
  }
}

static uchar const wave_zero_owner[ 32 ] = {0};

/* Dirty accounts a worker claims and acquires from accdb per step of the
   slot-end fold. */
#define FD_WAVE_LT_CHUNK (8UL)

static void
wave_worker_run_cpu_lthash( fd_wave_worker_t * w ) {
  fd_exec_wave_pool_t * pool      = w->pool;
  fd_lthash_value_t *   acc_delta = &w->lthash_delta;
  fd_lthash_zero( acc_delta );

  ulong const n = pool->dirty_cnt;
  for(;;) {
    ulong base = __atomic_fetch_add( &pool->lthash_cursor, FD_WAVE_LT_CHUNK, __ATOMIC_RELAXED );
    if( base >= n ) break;
    ulong cnt = (base + FD_WAVE_LT_CHUNK <= n) ? FD_WAVE_LT_CHUNK : (n - base);

    /* One read-only acquire for the chunk: a join may hold only one open
       acquire, so the final states cannot be read one at a time and kept. */
    uchar const * pks [ FD_WAVE_LT_CHUNK ];
    int           wr  [ FD_WAVE_LT_CHUNK ];
    fd_acc_t      post[ FD_WAVE_LT_CHUNK ];
    for( ulong k = 0UL; k < cnt; k++ ) {
      pks[ k ] = pool->dirty_refs[ base + k ].acct->pubkey.uc;
      wr [ k ] = 0;
    }
    fd_accdb_acquire( w->accdb, pool->cur_bank->accdb_fork_id, cnt, pks, wr, post );

    /* Accounts whose final state differs from their pre-slot state, hashed
       FD_WAVE_LT_BATCH at a time (a prev and a post hash each). */
    ulong pend[ FD_WAVE_LT_BATCH ];
    ulong pend_cnt = 0UL;
    for( ulong k = 0UL; k <= cnt; k++ ) {
      if( k < cnt ) {
        fd_wave_dirty_ref_t const *  r = &pool->dirty_refs[ base + k ];
        fd_wave_dirty_acct_t const * d = r->acct;
        fd_acc_t const *             a = &post[ k ];
        ulong post_dlen = a->lamports ? a->data_len : 0UL;
        if( a->lamports == d->prev_lamports &&
            post_dlen   == (ulong)d->prev_data_len &&
            (!a->lamports || ((!!a->executable) == (int)d->prev_executable &&
                              !memcmp( a->owner, d->prev_owner, 32UL ) &&
                              (!post_dlen || !memcmp( a->data, r->prev_data, (size_t)post_dlen )))) ) {
          continue; /* byte-identical: contributes nothing */
        }
        pend[ pend_cnt++ ] = k;
        if( pend_cnt < FD_WAVE_LT_BATCH ) continue;
      }
      if( !pend_cnt ) continue;

      fd_lthash_value_t   h [ 2UL * FD_WAVE_LT_BATCH ];
      uchar const *       pk[ 2UL * FD_WAVE_LT_BATCH ];
      uchar const *       ow[ 2UL * FD_WAVE_LT_BATCH ];
      ulong               la[ 2UL * FD_WAVE_LT_BATCH ];
      int                 ex[ 2UL * FD_WAVE_LT_BATCH ];
      uchar const *       da[ 2UL * FD_WAVE_LT_BATCH ];
      ulong               dl[ 2UL * FD_WAVE_LT_BATCH ];
      fd_lthash_value_t * ho[ 2UL * FD_WAVE_LT_BATCH ];
      for( ulong j = 0UL; j < pend_cnt; j++ ) {
        fd_wave_dirty_ref_t const *  r = &pool->dirty_refs[ base + pend[ j ] ];
        fd_wave_dirty_acct_t const * d = r->acct;
        fd_acc_t const *             a = &post[ pend[ j ] ];
        ulong p = 2UL * j, q = p + 1UL;
        pk[ p ] = d->pubkey.uc;              pk[ q ] = d->pubkey.uc;
        ow[ p ] = d->prev_owner;             ow[ q ] = a->lamports ? a->owner : wave_zero_owner;
        la[ p ] = d->prev_lamports;          la[ q ] = a->lamports;
        ex[ p ] = (int)d->prev_executable;   ex[ q ] = a->lamports ? !!a->executable : 0;
        da[ p ] = r->prev_data;              da[ q ] = a->lamports ? a->data : NULL;
        dl[ p ] = (ulong)d->prev_data_len;   dl[ q ] = a->lamports ? a->data_len : 0UL;
        ho[ p ] = &h[ p ];                   ho[ q ] = &h[ q ];
      }
      fd_hashes_account_lthash_xn( 2UL * pend_cnt, pk, ow, la, ex, da, dl, ho );
      for( ulong j = 0UL; j < pend_cnt; j++ ) {
        fd_lthash_add( acc_delta, &h[ 2UL * j + 1UL ] );
        fd_lthash_sub( acc_delta, &h[ 2UL * j ] );
      }
      pend_cnt = 0UL;
    }

    fd_accdb_release( w->accdb, cnt, post );
  }
}

static void *
wave_worker_thread_main( void * arg ) {
  fd_wave_worker_t *    w    = (fd_wave_worker_t *)arg;
  fd_exec_wave_pool_t * pool = w->pool;

  t_wave_dirty_tab = &pool->dirty_tabs[ w->worker_id ];

#ifdef __linux__
  if( w->pin_cpu >= 0 && w->pin_cpu < CPU_SETSIZE ) {
    cpu_set_t cs;
    CPU_ZERO( &cs );
    CPU_SET( (size_t)w->pin_cpu, &cs );
    (void)sched_setaffinity( 0, sizeof(cs), &cs );
  }
#endif

  uint seen_epoch = 0U;
  for(;;) {
    pthread_mutex_lock( &pool->phase_lock );
    while( pool->phase_epoch == seen_epoch && pool->phase != FD_WAVE_PHASE_SHUTDOWN ) {
      pthread_cond_wait( &pool->phase_cv, &pool->phase_lock );
    }
    if( pool->phase == FD_WAVE_PHASE_SHUTDOWN ) {
      pthread_mutex_unlock( &pool->phase_lock );
      break;
    }
    seen_epoch = pool->phase_epoch;
    int phase  = pool->phase;
    pthread_mutex_unlock( &pool->phase_lock );

    if( phase == FD_WAVE_PHASE_SIGVERIFY ) {
      wave_worker_run_sigverify( w );
    } else if( phase == FD_WAVE_PHASE_DAG_EXEC ) {
      wave_worker_run_dag_exec( w );
    } else if( phase == FD_WAVE_PHASE_LTHASH ) {
      wave_worker_run_cpu_lthash( w );
    } else if( phase == FD_WAVE_PHASE_SPEC ) {
      pool->spec_fn( pool->spec_arg, w->worker_id );
    }

    pthread_mutex_lock( &pool->phase_lock );
    pool->active_workers--;
    if( pool->active_workers == 0U ) {
      pthread_cond_signal( &pool->done_cv );
    }
    pthread_mutex_unlock( &pool->phase_lock );
  }
  return NULL;
}

/* Runs phase on worker 0 (the calling thread) and, when parallel is set,
   on every spawned worker too.  A phase with too little work to share
   stays on the caller and wakes nobody. */
static void
wave_run_phase( fd_exec_wave_pool_t * pool,
                int                   phase,
                int                   parallel ) {
  int fan_out = parallel && pool->spawned_workers > 0U;
  if( fan_out ) {
    pthread_mutex_lock( &pool->phase_lock );
    pool->phase          = phase;
    pool->active_workers = pool->spawned_workers;
    pool->phase_epoch++;
    pthread_cond_broadcast( &pool->phase_cv );
    pthread_mutex_unlock( &pool->phase_lock );
  }

  if( phase == FD_WAVE_PHASE_SIGVERIFY ) {
    wave_worker_run_sigverify( &pool->workers[0] );
  } else if( phase == FD_WAVE_PHASE_DAG_EXEC ) {
    wave_worker_run_dag_exec( &pool->workers[0] );
  } else if( phase == FD_WAVE_PHASE_LTHASH ) {
    wave_worker_run_cpu_lthash( &pool->workers[0] );
  }

  if( fan_out ) {
    pthread_mutex_lock( &pool->phase_lock );
    while( pool->active_workers > 0U ) {
      pthread_cond_wait( &pool->done_cv, &pool->phase_lock );
    }
    pool->phase = FD_WAVE_PHASE_IDLE;
    pthread_mutex_unlock( &pool->phase_lock );
  }
}

/* ============================================================================
 * Stage 1: Block Signature Verification & Async Slot s+1 Lookahead
 * ============================================================================ */

static void
wave_set_background_affinity( fd_exec_wave_pool_t * pool ) {
#ifdef __linux__
  /* Never inherit worker 0's single-core pin: lookahead runs on the
     background cores named by EMBERDANCER_JIT_CPUS, or failing that on
     the process's original mask. */
  char const * bg_spec   = getenv( "EMBERDANCER_JIT_CPUS" );
  int          pinned_bg = 0;
  if( bg_spec && *bg_spec ) {
    cpu_set_t bg_cs;
    CPU_ZERO( &bg_cs );
    char const * p = bg_spec;
    while( *p ) {
      while( *p == ',' || *p == ' ' ) p++;
      if( !*p ) break;
      char * end = NULL;
      long a = strtol( p, &end, 10 );
      if( end == p || a < 0L || a >= CPU_SETSIZE ) break;
      long b = a;
      p = end;
      if( *p == '-' ) {
        p++;
        b = strtol( p, &end, 10 );
        if( end == p || b < a || b >= CPU_SETSIZE ) break;
        p = end;
      }
      for( long c = a; c <= b; c++ ) {
        CPU_SET( (size_t)c, &bg_cs );
        pinned_bg = 1;
      }
    }
    if( pinned_bg ) (void)sched_setaffinity( 0, sizeof(bg_cs), &bg_cs );
  }
  if( !pinned_bg && pool->has_orig_cpuset ) {
    (void)sched_setaffinity( 0, sizeof(pool->orig_cpuset), &pool->orig_cpuset );
  }
#else
  (void)pool;
#endif
}

/* Parses e->wire_buf ("SVMWIRE1" + (u16 len, raw_tx[len])*) into
   e->parsed and verifies every outer signature.  Runs on the lookahead
   thread with e in state BUSY, so nothing else touches e. */
static void
wave_prefetch_process( fd_wave_sig_prefetch_ent_t * e,
                       fd_sha512_t *                sha ) {
  uchar const * buf = e->wire_buf;
  ulong         len = e->wire_len;

  e->txn_cnt            = 0UL;
  e->sig_cnt            = 0UL;
  e->all_valid          = 0;
  e->used_gpu           = 0;
  e->delegated_exec_gpu = 0;

  if( len < 8UL || memcmp( buf, "SVMWIRE1", 8UL ) ) return;

  ulong txn_cnt = 0UL;
  for( ulong pos = 8UL; pos + 2UL <= len; ) {
    ushort tlen = 0U;
    memcpy( &tlen, buf + pos, 2UL );
    pos += 2UL;
    if( pos + (ulong)tlen > len || (ulong)tlen > FD_TXN_MTU ) return;
    txn_cnt++;
    pos += (ulong)tlen;
  }
  if( !txn_cnt ) return;

  if( txn_cnt > e->parsed_cap ) {
    fd_txn_p_t * np = (fd_txn_p_t *)realloc( e->parsed, (size_t)txn_cnt * sizeof(fd_txn_p_t) );
    if( !np ) return;
    e->parsed     = np;
    e->parsed_cap = txn_cnt;
  }

  ulong sig_cnt = 0UL;
  ulong pos     = 8UL;
  for( ulong i = 0UL; i < txn_cnt; i++ ) {
    ushort tlen = 0U;
    memcpy( &tlen, buf + pos, 2UL );
    pos += 2UL;
    memcpy( e->parsed[i].payload, buf + pos, (size_t)tlen );
    e->parsed[i].payload_sz = tlen;
    pos += (ulong)tlen;
    if( !fd_txn_parse( e->parsed[i].payload, (ulong)tlen, TXN( &e->parsed[i] ), NULL ) ) return;
    sig_cnt += TXN( &e->parsed[i] )->signature_cnt;
  }
  e->txn_cnt = txn_cnt;
  e->sig_cnt = sig_cnt;

  if( fd_exec_gpu_is_enabled() ) {
    /* The GPU verifier keeps its own lookahead batch and matches it
       against the block itself in fd_exec_gpu_verify_block_txns. */
    fd_exec_gpu_prefetch_next_slot_sigs( e->parsed, txn_cnt );
    e->used_gpu           = 1;
    e->delegated_exec_gpu = 1;
    e->all_valid          = 1;
    return;
  }

  for( ulong i = 0UL; i < txn_cnt; i++ ) {
    fd_txn_t const * tx  = TXN( &e->parsed[i] );
    uchar const *    msg = e->parsed[i].payload + tx->message_off;
    ulong            msz = fd_txn_msg_sz( tx, e->parsed[i].payload_sz );
    for( ulong s = 0UL; s < tx->signature_cnt; s++ ) {
      if( fd_ed25519_verify( msg, msz,
                             e->parsed[i].payload + tx->signature_off + 64UL * s,
                             e->parsed[i].payload + tx->acct_addr_off + 32UL * s,
                             sha ) != FD_ED25519_SUCCESS ) return;
    }
  }
  e->all_valid = 1;
}

static void *
wave_prefetch_thread_main( void * arg ) {
  fd_exec_wave_pool_t *    pool = (fd_exec_wave_pool_t *)arg;
  fd_wave_sig_prefetch_t * pf   = &pool->prefetch;
  fd_sha512_t _sha[1];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );

  wave_set_background_affinity( pool );

  pthread_mutex_lock( &pf->lock );
  for(;;) {
    fd_wave_sig_prefetch_ent_t * e = NULL;
    for( uint k = 0U; k < FD_WAVE_PREFETCH_SLOTS; k++ ) {
      fd_wave_sig_prefetch_ent_t * c = &pf->ent[ k ];
      if( c->state == FD_WAVE_PF_QUEUED && (!e || c->slot < e->slot) ) e = c;
    }
    if( !e ) {
      if( pf->shutting_down ) break;
      pthread_cond_wait( &pf->cv, &pf->lock );
      continue;
    }
    e->state = FD_WAVE_PF_BUSY;
    pthread_mutex_unlock( &pf->lock );

    wave_prefetch_process( e, sha );

    pthread_mutex_lock( &pf->lock );
    e->state = FD_WAVE_PF_READY;
    pthread_cond_broadcast( &pf->cv );
  }
  pthread_mutex_unlock( &pf->lock );
  return NULL;
}

int
fd_exec_wave_prefetch_wire_file( fd_exec_wave_pool_t * pool,
                                 ulong                 next_slot,
                                 char const *          wire_path ) {
  if( !pool || !wire_path ) return -1;
  FILE * f = fopen( wire_path, "rb" );
  if( !f ) return -1;
  if( fseek( f, 0L, SEEK_END ) != 0 ) { fclose( f ); return -1; }
  long fsz = ftell( f );
  if( fsz <= 8L || fseek( f, 0L, SEEK_SET ) != 0 ) { fclose( f ); return -1; }
  uchar * wire = (uchar *)malloc( (size_t)fsz );
  if( !wire ) { fclose( f ); return -1; }
  size_t rd = fread( wire, 1UL, (size_t)fsz, f );
  fclose( f );
  if( rd != (size_t)fsz ) { free( wire ); return -1; }

  fd_wave_sig_prefetch_t * pf = &pool->prefetch;
  pthread_mutex_lock( &pf->lock );
  if( !pf->thread_started ) {
    if( pthread_create( &pf->thread, NULL, wave_prefetch_thread_main, pool ) != 0 ) {
      pthread_mutex_unlock( &pf->lock );
      free( wire );
      return -1;
    }
    pf->thread_started = 1;
  }

  /* Reuse this slot's entry, else an empty one, else the oldest finished
     one.  Slot s's verdict therefore survives the submission of slot
     s+1, which arrives before slot s is executed. */
  fd_wave_sig_prefetch_ent_t * e = NULL;
  for(;;) {
    fd_wave_sig_prefetch_ent_t * oldest_ready = NULL;
    for( uint k = 0U; k < FD_WAVE_PREFETCH_SLOTS && !e; k++ ) {
      fd_wave_sig_prefetch_ent_t * c = &pf->ent[ k ];
      int idle = (c->state == FD_WAVE_PF_EMPTY || c->state == FD_WAVE_PF_READY);
      if( idle && c->state != FD_WAVE_PF_EMPTY && c->slot == next_slot ) e = c;
    }
    for( uint k = 0U; k < FD_WAVE_PREFETCH_SLOTS && !e; k++ ) {
      fd_wave_sig_prefetch_ent_t * c = &pf->ent[ k ];
      if( c->state == FD_WAVE_PF_EMPTY ) e = c;
      else if( c->state == FD_WAVE_PF_READY && (!oldest_ready || c->slot < oldest_ready->slot) ) oldest_ready = c;
    }
    if( !e ) e = oldest_ready;
    if( e ) break;
    pthread_cond_wait( &pf->cv, &pf->lock );
  }

  free( e->wire_buf );
  e->wire_buf = wire;
  e->wire_len = (ulong)fsz;
  e->slot     = next_slot;
  e->state    = FD_WAVE_PF_QUEUED;
  pthread_cond_broadcast( &pf->cv );
  pthread_mutex_unlock( &pf->lock );
  return 0;
}

static int
wave_verify_block_signatures( fd_exec_wave_pool_t * pool,
                              ulong                 slot,
                              fd_txn_p_t const *    txn_ptrs,
                              ulong                 txn_cnt,
                              int                   gpu_on,
                              ulong *               out_sig_cnt,
                              int *                 out_used_gpu,
                              int *                 out_pipelined ) {
  *out_sig_cnt   = 0UL;
  *out_used_gpu  = 0;
  *out_pipelined = 0;
  if( txn_cnt == 0UL ) return 1;

  /* 1. A lookahead verdict for this slot, if one was requested.  It is
        reused only when the transactions verified are byte-identical to
        the ones about to execute. */
  fd_wave_sig_prefetch_t * pf = &pool->prefetch;
  pthread_mutex_lock( &pf->lock );
  fd_wave_sig_prefetch_ent_t * e = NULL;
  for( uint k = 0U; k < FD_WAVE_PREFETCH_SLOTS; k++ ) {
    if( pf->ent[ k ].state != FD_WAVE_PF_EMPTY && pf->ent[ k ].slot == slot ) e = &pf->ent[ k ];
  }
  if( e ) {
    while( e->state == FD_WAVE_PF_QUEUED || e->state == FD_WAVE_PF_BUSY ) pthread_cond_wait( &pf->cv, &pf->lock );
    int same = (e->txn_cnt == txn_cnt);
    for( ulong i = 0UL; same && i < txn_cnt; i++ ) {
      same = (e->parsed[i].payload_sz == txn_ptrs[i].payload_sz) &&
             !memcmp( e->parsed[i].payload, txn_ptrs[i].payload, (size_t)txn_ptrs[i].payload_sz );
    }
    int   delegated = e->delegated_exec_gpu;
    int   verdict   = e->all_valid;
    ulong sigs      = e->sig_cnt;
    int   via_gpu   = e->used_gpu;
    e->state = FD_WAVE_PF_EMPTY;
    pthread_cond_broadcast( &pf->cv );
    pthread_mutex_unlock( &pf->lock );
    if( same ) {
      *out_pipelined = 1;
      if( !delegated ) {
        *out_sig_cnt  = sigs;
        *out_used_gpu = via_gpu;
        return verdict;
      }
    }
  } else {
    pthread_mutex_unlock( &pf->lock );
  }

  ulong sig_cnt    = 0UL;
  ulong msg_tot_sz = 0UL;
  for( ulong i = 0UL; i < txn_cnt; i++ ) {
    fd_txn_t const * tx = TXN( &txn_ptrs[i] );
    sig_cnt    += tx->signature_cnt;
    msg_tot_sz += fd_txn_msg_sz( tx, txn_ptrs[i].payload_sz );
  }
  *out_sig_cnt = sig_cnt;
  if( sig_cnt == 0UL ) return 1;

  /* 2. One GPU batch for the block (consumes the GPU verifier's own
        lookahead batch when it matches). */
  if( gpu_on ) {
    int all_ok = 0;
    if( fd_exec_gpu_verify_block_txns( txn_ptrs, txn_cnt, &all_ok ) == 0 ) {
      *out_used_gpu = 1;
      return all_ok;
    }
  }

  /* 3. The CPU worker pool. */
  if( sig_cnt > pool->sig_items_cap ) {
    fd_gpu_ed25519_item_t * ni = (fd_gpu_ed25519_item_t *)realloc(
        pool->sig_items, (size_t)sig_cnt * sizeof(fd_gpu_ed25519_item_t) );
    if( ni ) pool->sig_items = ni;
    uchar * vf = (uchar *)realloc( pool->sig_valid_flags, (size_t)sig_cnt );
    if( vf ) pool->sig_valid_flags = vf;
    if( !ni || !vf ) return 0;
    pool->sig_items_cap = sig_cnt;
  }
  if( msg_tot_sz > pool->sig_arena_cap ) {
    uchar * ma = (uchar *)realloc( pool->sig_msg_arena, (size_t)msg_tot_sz );
    if( !ma ) return 0;
    pool->sig_msg_arena = ma;
    pool->sig_arena_cap = msg_tot_sz;
  }

  ulong cur_s = 0UL, m_off = 0UL;
  for( ulong i = 0UL; i < txn_cnt; i++ ) {
    fd_txn_t const * tx  = TXN( &txn_ptrs[i] );
    ulong            msz = fd_txn_msg_sz( tx, txn_ptrs[i].payload_sz );
    uint this_off        = (uint)m_off;
    memcpy( pool->sig_msg_arena + m_off, txn_ptrs[i].payload + tx->message_off, (size_t)msz );
    m_off += msz;
    for( ulong s = 0UL; s < tx->signature_cnt; s++ ) {
      memcpy( pool->sig_items[ cur_s ].sig,    txn_ptrs[i].payload + tx->signature_off + 64UL * s, 64UL );
      memcpy( pool->sig_items[ cur_s ].pubkey, txn_ptrs[i].payload + tx->acct_addr_off + 32UL * s, 32UL );
      pool->sig_items[ cur_s ].msg_off = this_off;
      pool->sig_items[ cur_s ].msg_len = (uint)msz;
      cur_s++;
    }
  }

  pool->cur_sig_cnt     = cur_s;
  pool->sig_cursor      = 0UL;
  pool->sig_any_invalid = 0;
  wave_run_phase( pool, FD_WAVE_PHASE_SIGVERIFY, cur_s >= 64UL );
  return !pool->sig_any_invalid;
}

/* ============================================================================
 * Stage 4: Telescoping Slot-End LtHash Fold
 * ============================================================================ */

static void
wave_finalize_telescoped_lthash( fd_exec_wave_pool_t * pool,
                                 fd_bank_t *           bank ) {
  wave_merge_dirty_tabs( pool );
  if( pool->dirty_cnt == 0UL ) return;

  for( uint w = 0U; w < pool->num_workers; w++ ) fd_lthash_zero( &pool->workers[ w ].lthash_delta );
  pool->lthash_cursor = 0UL;
  wave_run_phase( pool, FD_WAVE_PHASE_LTHASH, pool->dirty_cnt >= 64UL );

  fd_lthash_value_t * bank_lt = fd_bank_lthash_locking_modify( bank );
  for( uint w = 0U; w < pool->num_workers; w++ ) {
    fd_lthash_add( bank_lt, &pool->workers[ w ].lthash_delta );
  }
  fd_bank_lthash_end_locking_modify( bank );
}

/* ============================================================================
 * Pool Lifecycle & Public Block Executor Entrypoint
 * ============================================================================ */

static void *
wave_aligned_zalloc( ulong align,
                     ulong sz ) {
  void * p = NULL;
  ulong  a = align < sizeof(void *) ? sizeof(void *) : align;
  if( posix_memalign( &p, (size_t)a, (size_t)sz ) != 0 || !p ) return NULL;
  memset( p, 0, (size_t)sz );
  return p;
}

static void
wave_parse_cpu_pins( int  out_pins[ FD_WAVE_MAX_WORKERS ],
                     uint cnt ) {
  for( uint i = 0U; i < FD_WAVE_MAX_WORKERS; i++ ) out_pins[i] = -1;
  char const * spec = getenv( "EMBERDANCER_EXEC_CPUS" );
  if( !spec || !*spec ) return;

  uint n = 0U;
  char const * p = spec;
  while( *p && n < cnt ) {
    while( *p == ',' || *p == ' ' ) p++;
    if( !*p ) break;
    char * end = NULL;
    long a = strtol( p, &end, 10 );
    if( end == p || a < 0L ) return;
    long b = a;
    p = end;
    if( *p == '-' ) {
      p++;
      b = strtol( p, &end, 10 );
      if( end == p || b < a ) return;
      p = end;
    }
    for( long c = a; c <= b && n < cnt; c++ ) {
      out_pins[ n++ ] = (int)c;
    }
  }
}

fd_exec_wave_pool_t *
fd_exec_wave_pool_create( fd_accdb_shmem_t * shmem,
                          int                accdb_fd,
                          void *             pcache_mem,
                          void *             bpf_frames_shmem,
                          fd_accdb_t *       main_accdb,
                          fd_runtime_t *     main_runtime,
                          uint               requested_workers ) {
  uint n_workers = requested_workers;
  if( n_workers == 0U ) {
    n_workers = (uint)wave_env_ulong( "EMBERDANCER_EXEC_WORKERS", 1UL, 1UL, (ulong)FD_WAVE_MAX_WORKERS );
  }
  if( n_workers > FD_WAVE_MAX_WORKERS ) n_workers = FD_WAVE_MAX_WORKERS;

  /* The pool executes without duplicate-transaction checks.  A runtime
     with a status cache belongs to a validator, which needs them. */
  if( FD_UNLIKELY( main_runtime->status_cache ) ) FD_LOG_ERR(( "fd_exec_wave replays blocks in a harness; it does not check the status cache" ));

  fd_exec_wave_pool_t * pool = (fd_exec_wave_pool_t *)wave_aligned_zalloc( alignof(fd_exec_wave_pool_t), sizeof(fd_exec_wave_pool_t) );
  if( !pool ) return NULL;

  pool->num_workers  = n_workers;
  pool->main_accdb   = main_accdb;
  pool->main_runtime = main_runtime;

  pthread_mutex_init( &pool->phase_lock,    NULL );
  pthread_cond_init ( &pool->phase_cv,      NULL );
  pthread_cond_init ( &pool->done_cv,       NULL );
  pthread_mutex_init( &pool->sched_lock,    NULL );
  pthread_cond_init ( &pool->ready_cv,      NULL );
  pthread_mutex_init( &pool->foreign_lock,  NULL );
  pthread_mutex_init( &pool->prefetch.lock, NULL );
  pthread_cond_init ( &pool->prefetch.cv,   NULL );

  int census = (int)wave_env_ulong( "EMBERDANCER_EDGE_CENSUS", 0UL, 0UL, 2UL );
  if( FD_UNLIKELY( census ) ) pool->census = fd_exec_census_new( census );

  wave_parse_cpu_pins( pool->cpu_pins, n_workers );

  /* Worker 0 is the calling thread: it reuses the caller's accdb and
     runtime joins and gets its own txn_out. */
  fd_wave_worker_t * w0 = &pool->workers[ 0 ];
  w0->worker_id = 0U;
  w0->pin_cpu   = pool->cpu_pins[ 0 ];
  w0->pool      = pool;
  w0->accdb     = main_accdb;
  w0->runtime   = main_runtime;
  w0->txn_out   = (fd_txn_out_t *)wave_aligned_zalloc( alignof(fd_txn_out_t), sizeof(fd_txn_out_t) );
  w0->log       = (fd_log_collector_t *)wave_aligned_zalloc( alignof(fd_log_collector_t), sizeof(fd_log_collector_t) );
  void * sha0   = wave_aligned_zalloc( fd_sha512_align(), fd_sha512_footprint() );
  w0->sha512    = sha0 ? fd_sha512_join( fd_sha512_new( sha0 ) ) : NULL;
  if( !w0->txn_out || !w0->log || !w0->sha512 ) {
    fd_exec_wave_pool_destroy( pool );
    return NULL;
  }
  t_wave_dirty_tab = &pool->dirty_tabs[ 0 ];

#ifdef __linux__
  if( sched_getaffinity( 0, sizeof(pool->orig_cpuset), &pool->orig_cpuset ) == 0 ) {
    pool->has_orig_cpuset = 1;
  }
  if( w0->pin_cpu >= 0 && w0->pin_cpu < CPU_SETSIZE ) {
    cpu_set_t cs;
    CPU_ZERO( &cs );
    CPU_SET( (size_t)w0->pin_cpu, &cs );
    (void)sched_setaffinity( 0, sizeof(cs), &cs );
  }
#endif

  /* Workers 1 .. n_workers-1 each get their own accdb, progcache and
     bpf_frames join. */
  for( uint idx = 1U; idx < n_workers; idx++ ) {
    fd_wave_worker_t * w = &pool->workers[ idx ];
    w->worker_id = idx;
    w->pin_cpu   = pool->cpu_pins[ idx ];
    w->pool      = pool;

    w->accdb_join_mem = wave_aligned_zalloc( fd_accdb_align(), fd_accdb_footprint( 16UL, 1 ) );
    w->pcache_scratch = (uchar *)wave_aligned_zalloc( FD_PROGCACHE_SCRATCH_ALIGN, FD_PROGCACHE_SCRATCH_FOOTPRINT );
    w->bpf_join_mem   = wave_aligned_zalloc( fd_bpf_frames_align(), fd_bpf_frames_footprint() );
    w->runtime        = (fd_runtime_t *)wave_aligned_zalloc( alignof(fd_runtime_t), sizeof(fd_runtime_t) );
    w->txn_out        = (fd_txn_out_t *)wave_aligned_zalloc( alignof(fd_txn_out_t), sizeof(fd_txn_out_t) );
    w->log            = (fd_log_collector_t *)wave_aligned_zalloc( alignof(fd_log_collector_t), sizeof(fd_log_collector_t) );
    void * sham       = wave_aligned_zalloc( fd_sha512_align(), fd_sha512_footprint() );
    w->sha512         = sham ? fd_sha512_join( fd_sha512_new( sham ) ) : NULL;

    if( !w->accdb_join_mem || !w->pcache_scratch || !w->bpf_join_mem ||
        !w->runtime || !w->txn_out || !w->log || !w->sha512 ) {
      fd_exec_wave_pool_destroy( pool );
      return NULL;
    }

    w->accdb = fd_accdb_join( fd_accdb_new( w->accdb_join_mem, shmem, accdb_fd, 0UL, NULL, NULL, 0UL, 1 ) );
    if( !w->accdb ||
        !fd_progcache_join( w->progcache, pcache_mem, w->pcache_scratch, FD_PROGCACHE_SCRATCH_FOOTPRINT ) ) {
      fd_exec_wave_pool_destroy( pool );
      return NULL;
    }
    w->progcache->metrics = &w->pc_metrics;
    w->bpf_frames = fd_bpf_frames_join( w->bpf_join_mem, bpf_frames_shmem );
    if( !w->bpf_frames ) {
      fd_exec_wave_pool_destroy( pool );
      return NULL;
    }

    w->runtime->accdb                   = w->accdb;
    w->runtime->progcache               = w->progcache;
    w->runtime->bpf_frames              = w->bpf_frames;
    w->runtime->accounts.executable_cnt = 0UL;
    w->runtime->accounts.account_cnt    = 0UL;
    w->runtime->sysvar_bank_seq         = 0UL;

    if( pthread_create( &w->thread, NULL, wave_worker_thread_main, w ) != 0 ) {
      fd_exec_wave_pool_destroy( pool );
      return NULL;
    }
    pool->spawned_workers++;
  }

  return pool;
}

void
fd_exec_wave_pool_destroy( fd_exec_wave_pool_t * pool ) {
  if( !pool ) return;

#ifdef __linux__
  if( pool->has_orig_cpuset ) {
    (void)sched_setaffinity( 0, sizeof(pool->orig_cpuset), &pool->orig_cpuset );
  }
#endif

  if( pool->prefetch.thread_started ) {
    pthread_mutex_lock( &pool->prefetch.lock );
    pool->prefetch.shutting_down = 1;
    pthread_cond_broadcast( &pool->prefetch.cv );
    pthread_mutex_unlock( &pool->prefetch.lock );
    (void)pthread_join( pool->prefetch.thread, NULL );
  }
  for( uint k = 0U; k < FD_WAVE_PREFETCH_SLOTS; k++ ) {
    free( pool->prefetch.ent[ k ].wire_buf );
    free( pool->prefetch.ent[ k ].parsed );
  }

  if( pool->spawned_workers > 0U ) {
    pthread_mutex_lock( &pool->phase_lock );
    pool->phase = FD_WAVE_PHASE_SHUTDOWN;
    pthread_cond_broadcast( &pool->phase_cv );
    pthread_mutex_unlock( &pool->phase_lock );
    for( uint i = 1U; i <= pool->spawned_workers; i++ ) {
      (void)pthread_join( pool->workers[i].thread, NULL );
    }
  }

  for( uint e = 0U; e < FD_EXEC_WAVE_EXT_CNT; e++ ) {
    if( pool->ext[ e ] && pool->ext_dtor[ e ] ) pool->ext_dtor[ e ]( pool->ext[ e ] );
    pool->ext[ e ] = NULL;
  }

  for( uint i = 0U; i < FD_WAVE_MAX_WORKERS; i++ ) {
    fd_wave_worker_t * w = &pool->workers[i];
    if( i > 0U ) {
      free( w->runtime );
      free( w->bpf_join_mem );
      free( w->pcache_scratch );
      free( w->accdb_join_mem );
    }
    free( w->txn_out );
    free( w->log );
    free( w->sha512 );
  }
  for( uint i = 0U; i <= FD_WAVE_MAX_WORKERS; i++ ) wave_dirty_tab_free( &pool->dirty_tabs[ i ] );
  wave_dirty_tab_free( &pool->merge_tab );
  free( pool->dirty_refs );
  free( pool->prewarm_keys );

  free( pool->txn_meta );
  free( pool->in_degree );
  free( pool->wave_level );
  free( pool->level_cnt );
  free( pool->succ_head );
  free( pool->last_pred_stamp );
  free( pool->ready_cpu.a );
  free( pool->ready_gpu.a );
  free( pool->summaries );
  free( pool->tx_ticks );
  free( pool->tx_start );
  free( pool->gpu_batch_txs );
  free( pool->gpu_handled );
  free( pool->gpu_res );
  free( pool->gpu_exec_err );
  free( pool->gpu_custom_err );
  free( pool->gpu_cu_used );
  free( pool->edge_to );
  free( pool->edge_next );
  free( pool->reader_nodes );
  free( pool->acct_map );
  free( pool->sig_items );
  free( pool->sig_msg_arena );
  free( pool->sig_valid_flags );
  if( pool->census ) fd_exec_census_delete( pool->census );
  free( pool );
}

/* Longest chain of dependent transactions, weighted by how long each
   took to load, execute and commit: the wall time the block would need
   on unboundedly many workers with a free scheduler.  *out_serial is the
   same weights summed, i.e. the one-worker time.  Edges always point
   from a lower to a higher index, so index order is topological. */
static ulong
wave_critical_path_ticks( fd_exec_wave_pool_t * pool,
                          ulong                 txn_cnt,
                          ulong *               out_serial ) {
  ulong * start  = pool->tx_start;
  ulong   crit   = 0UL;
  ulong   serial = 0UL;
  for( ulong i = 0UL; i < txn_cnt; i++ ) start[ i ] = 0UL;
  for( ulong i = 0UL; i < txn_cnt; i++ ) {
    ulong fin = start[ i ] + pool->tx_ticks[ i ];
    serial += pool->tx_ticks[ i ];
    if( fin > crit ) crit = fin;
    for( uint e = pool->succ_head[ i ]; e != UINT_MAX; e = pool->edge_next[ e ] ) {
      uint succ = pool->edge_to[ e ];
      if( fin > start[ succ ] ) start[ succ ] = fin;
    }
  }
  *out_serial = serial;
  return crit;
}

/* Runtime metrics a block's execution adds up across workers. */
struct fd_wave_rt_metrics {
  ulong vm_setup;
  ulong vm_commit;
  ulong vm_exec;
  ulong cpi_setup;
  ulong cpi_commit;
  ulong cu;
  ulong instr;
  ulong cpi;
};
typedef struct fd_wave_rt_metrics fd_wave_rt_metrics_t;

static inline fd_wave_rt_metrics_t
wave_rt_metrics_read( fd_runtime_t const * rt ) {
  return (fd_wave_rt_metrics_t){
    .vm_setup   = rt->metrics.vm_setup_cum_ticks,
    .vm_commit  = rt->metrics.vm_commit_cum_ticks,
    .vm_exec    = rt->metrics.vm_exec_cum_ticks,
    .cpi_setup  = rt->metrics.cpi_setup_cum_ticks,
    .cpi_commit = rt->metrics.cpi_commit_cum_ticks,
    .cu         = rt->metrics.cu_cum,
    .instr      = rt->metrics.instr_cum,
    .cpi        = rt->metrics.cpi_cum,
  };
}

int
fd_exec_wave_execute_block( fd_exec_wave_pool_t *       pool,
                            fd_bank_t *                 bank,
                            fd_txn_p_t const *          txn_ptrs,
                            ulong                       txn_cnt,
                            fd_exec_wave_tx_summary_t * out_summaries,
                            fd_exec_wave_stats_t *      out_stats ) {
  int const gpu_forced  = (wave_env_ulong( "EMBERDANCER_GPU_FORCE", 0UL, 0UL, 1UL ) != 0UL);
  int const gpu_enabled = gpu_forced || (wave_env_ulong( "EMBERDANCER_GPU", 0UL, 0UL, 1UL ) != 0UL);
  int const sig_enabled = (wave_env_ulong( "EMBERDANCER_SIGVERIFY", 0UL, 0UL, 1UL ) != 0UL);
  /* Telescoped out-of-band LtHash is the default at every worker count:
     in-band hashing is two BLAKE3-2048 hashes per account write on the
     commit path, about a third of a single-worker block.  With several
     workers it is not optional, because in-band updates would have the
     workers contend on the bank's LtHash.  EMBERDANCER_OOB_LTHASH=0
     keeps the stock in-band path for a single-worker baseline. */
  int const oob_wanted  = (pool->num_workers > 1U) || gpu_enabled ||
                          (wave_env_ulong( "EMBERDANCER_OOB_LTHASH", 1UL, 0UL, 1UL ) != 0UL);

  /* The caller is worker 0 for the duration of the block. */
  t_wave_dirty_tab = &pool->dirty_tabs[ 0 ];

  memset( &pool->last_stats, 0, sizeof(pool->last_stats) );
  pool->last_stats.slot              = bank->f.slot;
  pool->last_stats.workers           = pool->num_workers;
  pool->last_stats.gpu_enabled       = gpu_enabled;
  pool->last_stats.gpu_forced        = gpu_forced;
  pool->last_stats.sigverify_enabled = sig_enabled;
  pool->last_stats.txn_cnt           = txn_cnt;

  if( FD_UNLIKELY( txn_cnt == 0UL ) ) {
    if( out_stats ) *out_stats = pool->last_stats;
    return 1;
  }

  /* 1. Block signature verification */
  if( sig_enabled ) {
    double t_sig0   = wave_now_ms();
    ulong  sig_cnt  = 0UL;
    int    used_gpu = 0;
    int    piped    = 0;
    int    sigs_ok  = wave_verify_block_signatures(
        pool, bank->f.slot, txn_ptrs, txn_cnt, gpu_enabled, &sig_cnt, &used_gpu, &piped );
    pool->last_stats.sigverify_ms            = wave_now_ms() - t_sig0;
    pool->last_stats.sig_cnt                 = sig_cnt;
    pool->last_stats.sigverify_used_gpu      = used_gpu;
    pool->last_stats.sigverify_pipelined_hit = piped;
    if( FD_UNLIKELY( !sigs_ok ) ) {
      if( out_stats ) *out_stats = pool->last_stats;
      return 0;
    }
  }

  /* 2. Account read/write conflict DAG */
  double t_dag0    = wave_now_ms();
  ulong  wave_cnt  = 0UL;
  ulong  max_width = 0UL;
  ulong  sbpf_cnt  = 0UL;
  int dag_ok = wave_build_conflict_dag( pool, bank, txn_ptrs, txn_cnt, &wave_cnt, &max_width, &sbpf_cnt );
  pool->last_stats.dag_ms         = wave_now_ms() - t_dag0;
  pool->last_stats.wave_cnt       = wave_cnt;
  pool->last_stats.max_wave_width = max_width;
  pool->last_stats.sbpf_txn_cnt   = sbpf_cnt;
  if( FD_UNLIKELY( !dag_ok ) ) FD_LOG_ERR(( "fd_exec_wave: out of memory building the conflict DAG of slot %lu (%lu transactions)", bank->f.slot, txn_cnt ));

  /* 3. The block's not-recently-seen programs are loaded into the
        program cache by workers other than the first, next to execution
        (see FD_WAVE_PREWARM_AHEAD_MAX).  A transaction that needs a
        program being loaded waits for that one load. */
  pool->cur_bank       = bank;
  pool->prewarm_cursor = 0UL;

  /* 4. Switch an in-band bank to telescoped out-of-band LtHash */
  uchar const saved_lthash_mode = bank->lthash_mode;
  pool->oob_lthash_active = 0;
  if( oob_wanted && saved_lthash_mode == FD_BANK_LTHASH_MODE_INBAND ) {
    bank->lthash_mode       = FD_BANK_LTHASH_MODE_OOB_SKIP;
    pool->oob_lthash_active = 1;
    pool->prestate_seq      = 0UL;
    for( uint i = 0U; i <= FD_WAVE_MAX_WORKERS; i++ ) wave_dirty_tab_reset( &pool->dirty_tabs[ i ] );
  }

  /* 5. Execute */
  pool->cur_bank         = bank;
  pool->cur_txns         = txn_ptrs;
  pool->cur_txn_cnt      = txn_cnt;
  pool->cur_gpu_on       = gpu_enabled;
  pool->cur_gpu_force    = gpu_forced;
  pool->cur_gpu_wave_min = (uint)wave_env_ulong( "EMBERDANCER_GPU_WAVE_MIN", 128UL, 1UL, 4096UL );
  pool->ready_cpu.cnt    = 0U;
  pool->ready_gpu.cnt    = 0U;
  pool->sleepers         = 0U;
  pool->pf_cnt           = 0U;
  pool->pf_mode          = (uint)wave_env_ulong( "EMBERDANCER_ACCT_PREFETCH", 0UL, 0UL, 3UL );
  pool->in_flight        = 0U;
  pool->completed_txns   = 0UL;
  pool->block_has_err    = 0;
  pool->gpu_batch_active = 0;
  pool->cpu_txns_done    = 0UL;
  pool->gpu_txns_done    = 0UL;
  pool->vm_gpu_ms        = 0.0;

  fd_wave_rt_metrics_t m0[ FD_WAVE_MAX_WORKERS ];
  for( uint w = 0U; w < pool->num_workers; w++ ) {
    memset( &pool->workers[ w ].ticks, 0, sizeof(fd_wave_stage_ticks_t) );
    m0[ w ] = wave_rt_metrics_read( pool->workers[ w ].runtime );
  }

  double t_exec0 = wave_now_ms();
  long   tsc0    = fd_tickcount();

  /* A block dominated by a hot token or System account (shared vaults,
     fee collectors) goes to the shared-vault engine, one dominated by
     a single program-owned pool or slab to the conveyor.  Everything
     else runs on the DAG executor. */
  int   engine_all_comm = 1;
  int   used_engine     = 0;
  ulong engine_cpu_txns = 0UL;
  ulong engine_arb      = 0UL;
  ulong engine_vm_ticks = 0UL; /* reported through the runtime metrics below */
  if( !gpu_forced ) {
    double t_probe0 = wave_now_ms();
    used_engine = fd_exec_opt_vault_try_execute_block(
        pool, bank, txn_ptrs, txn_cnt, pool->txn_meta, pool->summaries,
        &engine_cpu_txns, &engine_arb, &engine_vm_ticks, &engine_all_comm );
    if( !used_engine ) {
      used_engine = fd_exec_conveyor_try_execute_block(
          pool, bank, txn_ptrs, txn_cnt, pool->txn_meta, pool->summaries,
          &engine_cpu_txns, &engine_arb, &engine_vm_ticks, &engine_all_comm );
    }
    if( used_engine ) {
      pool->block_has_err  = !engine_all_comm;
      pool->completed_txns = txn_cnt;
      pool->cpu_txns_done  = engine_cpu_txns;
    } else {
      /* Both engines declined: this is what asking them cost the block. */
      pool->last_stats.engine_probe_ms = wave_now_ms() - t_probe0;
    }
  }

  if( !used_engine ) {
    for( uint i = 0U; i < (uint)txn_cnt; i++ ) {
      pool->tx_ticks[ i ] = 0UL;
      if( pool->in_degree[ i ] == 0U ) wave_ready_push_locked( pool, i );
    }
    if( FD_UNLIKELY( pool->census ) ) fd_exec_census_begin_block( pool->census, txn_cnt );
    /* A pure dependency chain has nothing to share: run it on the caller
       and leave the other workers asleep. */
    wave_run_phase( pool, FD_WAVE_PHASE_DAG_EXEC, max_width > 1UL || pool->prewarm_cnt > 1UL );
  }

  long   tsc_dt     = fd_tickcount() - tsc0;
  double exec_wall  = wave_now_ms() - t_exec0;
  double tsc_per_ms = (exec_wall > 0.001 && tsc_dt > 0L) ? ((double)tsc_dt / exec_wall) : 2000000.0;

  fd_wave_stage_ticks_t tk  = {0};
  fd_wave_rt_metrics_t  dm  = {0};
  for( uint w = 0U; w < pool->num_workers; w++ ) {
    fd_wave_stage_ticks_t const * wt = &pool->workers[ w ].ticks;
    tk.load       += wt->load;
    tk.load_acct  += wt->load_acct;
    tk.exec       += wt->exec;
    tk.commit     += wt->commit;
    tk.sched      += wt->sched;
    tk.idle       += wt->idle;
    tk.prewarm     += wt->prewarm;
    tk.prewarm_cnt += wt->prewarm_cnt;
    tk.cpu_ns     += wt->cpu_ns;
    tk.pc_pull    += wt->pc_pull;
    tk.pc_load    += wt->pc_load;
    tk.pc_miss    += wt->pc_miss;
    tk.pc_evict   += wt->pc_evict;
    tk.pc_spill      += wt->pc_spill;
    tk.pc_class_full += wt->pc_class_full;
    tk.failed_arb += wt->failed_arb;

    fd_runtime_t *       rt = pool->workers[ w ].runtime;
    fd_wave_rt_metrics_t m1 = wave_rt_metrics_read( rt );
    fd_wave_rt_metrics_t d  = {
      .vm_setup   = m1.vm_setup   - m0[ w ].vm_setup,
      .vm_commit  = m1.vm_commit  - m0[ w ].vm_commit,
      .vm_exec    = m1.vm_exec    - m0[ w ].vm_exec,
      .cpi_setup  = m1.cpi_setup  - m0[ w ].cpi_setup,
      .cpi_commit = m1.cpi_commit - m0[ w ].cpi_commit,
      .cu         = m1.cu         - m0[ w ].cu,
      .instr      = m1.instr      - m0[ w ].instr,
      .cpi        = m1.cpi        - m0[ w ].cpi,
    };
    dm.vm_setup   += d.vm_setup;
    dm.vm_commit  += d.vm_commit;
    dm.vm_exec    += d.vm_exec;
    dm.cpi_setup  += d.cpi_setup;
    dm.cpi_commit += d.cpi_commit;
    if( w > 0U ) {
      /* Worker 0 is the caller's runtime and already holds its own share;
         fold the other workers in so the caller sees the block's totals. */
      fd_runtime_t * mrt = pool->main_runtime;
      mrt->metrics.vm_setup_cum_ticks   += d.vm_setup;
      mrt->metrics.vm_commit_cum_ticks  += d.vm_commit;
      mrt->metrics.vm_exec_cum_ticks    += d.vm_exec;
      mrt->metrics.cpi_setup_cum_ticks  += d.cpi_setup;
      mrt->metrics.cpi_commit_cum_ticks += d.cpi_commit;
      mrt->metrics.cu_cum               += d.cu;
      mrt->metrics.instr_cum            += d.instr;
      mrt->metrics.cpi_cum              += d.cpi;
    }
  }

  pool->last_stats.used_block_engine        = used_engine;
  pool->last_stats.exec_wall_ms             = exec_wall;
  pool->last_stats.vm_cpu_cum_ms            = (double)dm.vm_exec    / tsc_per_ms;
  pool->last_stats.vm_setup_cum_ms          = (double)dm.vm_setup   / tsc_per_ms;
  pool->last_stats.vm_commit_cum_ms         = (double)dm.vm_commit  / tsc_per_ms;
  pool->last_stats.cpi_setup_cum_ms         = (double)dm.cpi_setup  / tsc_per_ms;
  pool->last_stats.cpi_commit_cum_ms        = (double)dm.cpi_commit / tsc_per_ms;
  pool->last_stats.load_cum_ms              = (double)tk.load       / tsc_per_ms;
  pool->last_stats.load_acct_cum_ms         = (double)tk.load_acct  / tsc_per_ms;
  pool->last_stats.exec_cum_ms              = (double)tk.exec       / tsc_per_ms;
  pool->last_stats.commit_cum_ms            = (double)tk.commit     / tsc_per_ms;
  pool->last_stats.sched_cum_ms             = (double)tk.sched      / tsc_per_ms;
  pool->last_stats.idle_cum_ms              = (double)tk.idle       / tsc_per_ms;
  pool->last_stats.prewarm_cum_ms           = (double)tk.prewarm    / tsc_per_ms;
  pool->last_stats.prewarm_cnt              = tk.prewarm_cnt;
  pool->last_stats.worker_cpu_cum_ms        = (double)tk.cpu_ns * 1e-6;
  pool->last_stats.progcache_pull_cum_ms    = (double)tk.pc_pull    / tsc_per_ms;
  pool->last_stats.progcache_load_cum_ms    = (double)tk.pc_load    / tsc_per_ms;
  pool->last_stats.progcache_miss_cnt       = tk.pc_miss;
  pool->last_stats.progcache_evict_cnt      = tk.pc_evict;
  pool->last_stats.progcache_spill_cnt      = tk.pc_spill;
  pool->last_stats.progcache_class_full_cnt = tk.pc_class_full;
  if( !used_engine ) {
    ulong serial_ticks = 0UL;
    ulong crit_ticks   = wave_critical_path_ticks( pool, txn_cnt, &serial_ticks );
    if( FD_UNLIKELY( pool->census ) ) {
      fd_exec_census_result_t r[1];
      fd_exec_census_end_block( pool->census, pool->tx_ticks, pool->succ_head, pool->edge_next, pool->edge_to, r );
      fprintf( stderr, "edge_census slot %lu txns %lu serial_ms %.3f crit_ms %.3f crit_acct_ms %.3f crit_line_ms %.3f crit_data_ms %.3f "
                       "edges %lu none %lu none_failed %lu disjoint %lu lamports %lu real %lu\n",
               bank->f.slot, txn_cnt, (double)r->serial / tsc_per_ms, (double)r->crit / tsc_per_ms, (double)r->crit_acct / tsc_per_ms,
               (double)r->crit_line / tsc_per_ms, (double)r->crit_data / tsc_per_ms,
               r->edge_cnt, r->edge_none, r->edge_none_failed, r->edge_disjoint, r->edge_lamports, r->edge_real );
    }
    pool->last_stats.crit_path_ms = (double)crit_ticks   / tsc_per_ms;
    pool->last_stats.serial_ms    = (double)serial_ticks / tsc_per_ms;
  }
  pool->last_stats.vm_gpu_ms                = pool->vm_gpu_ms;
  pool->last_stats.cpu_txns_executed        = pool->cpu_txns_done;
  pool->last_stats.gpu_txns_executed        = pool->gpu_txns_done;
  pool->last_stats.failed_arb_demoted_locks = tk.failed_arb + engine_arb;

  /* 6. Telescoping slot-end LtHash fold */
  if( pool->oob_lthash_active ) {
    bank->lthash_mode = saved_lthash_mode;
    double t_lt0 = wave_now_ms();
    wave_finalize_telescoped_lthash( pool, bank );
    pool->last_stats.lthash_ms               = wave_now_ms() - t_lt0;
    pool->last_stats.total_acct_commits      = pool->total_acct_commits;
    pool->last_stats.unique_dirty_accts      = pool->dirty_cnt;
    pool->last_stats.telescoped_writes_saved = (pool->total_acct_commits >= pool->dirty_cnt)
                                                 ? (pool->total_acct_commits - pool->dirty_cnt)
                                                 : 0UL;
    pool->oob_lthash_active = 0;
  }

  /* One line per transaction, to find where two runs part ways */
  if( FD_UNLIKELY( wave_env_ulong( "EMBERDANCER_TXN_TRACE", 0UL, 0UL, 1UL ) ) ) {
    for( ulong i = 0UL; i < txn_cnt; i++ ) {
      fd_exec_wave_tx_summary_t const * s   = &pool->summaries[ i ];
      fd_txn_t const *                  txn = TXN( &txn_ptrs[ i ] );
      fd_pubkey_t const *               pid = txn->instr_cnt ? &pool->txn_meta[ i ].keys[ txn->instr[ txn->instr_cnt-1 ].program_id ] : &fd_solana_system_program_id;
      FD_BASE58_ENCODE_32_BYTES( pid->uc, pid_b58 );
      fprintf( stderr, "txn_trace slot %lu txn %lu res %d exec_err %d custom %u cu %lu last_program %s\n",
               bank->f.slot, i, s->res, s->exec_err, s->custom_err, s->cu_used, pid_b58 );
    }
  }

  if( out_summaries ) {
    memcpy( out_summaries, pool->summaries, (size_t)txn_cnt * sizeof(fd_exec_wave_tx_summary_t) );
  }
  if( out_stats ) {
    *out_stats = pool->last_stats;
  }
  return !pool->block_has_err;
}

void
fd_exec_wave_last_stats( fd_exec_wave_pool_t const * pool,
                         fd_exec_wave_stats_t *      out_stats ) {
  if( !out_stats ) return;
  if( !pool ) {
    memset( out_stats, 0, sizeof(*out_stats) );
    return;
  }
  *out_stats = pool->last_stats;
}

uint
fd_exec_wave_pool_worker_cnt( fd_exec_wave_pool_t const * pool ) {
  return pool ? pool->num_workers : 1U;
}

fd_runtime_t *
fd_exec_wave_pool_worker_runtime( fd_exec_wave_pool_t * pool,
                                  uint                  worker_idx ) {
  return pool->workers[ worker_idx ].runtime;
}

fd_txn_out_t *
fd_exec_wave_pool_worker_txn_out( fd_exec_wave_pool_t * pool,
                                  uint                  worker_idx ) {
  return pool->workers[ worker_idx ].txn_out;
}

fd_log_collector_t *
fd_exec_wave_pool_worker_log( fd_exec_wave_pool_t * pool,
                              uint                  worker_idx ) {
  return pool->workers[ worker_idx ].log;
}

fd_accdb_t *
fd_exec_wave_pool_main_accdb( fd_exec_wave_pool_t * pool ) {
  return pool->main_accdb;
}

int
fd_exec_wave_pool_oob_lthash_active( fd_exec_wave_pool_t const * pool ) {
  return pool ? pool->oob_lthash_active : 0;
}

void
fd_exec_wave_pool_record_prestate( fd_exec_wave_pool_t * pool,
                                   fd_pubkey_t const *   pubkey,
                                   fd_acc_t const *      acc ) {
  ulong                 seq = __atomic_fetch_add( &pool->prestate_seq, 1UL, __ATOMIC_RELAXED );
  fd_wave_dirty_tab_t * own = wave_own_dirty_tab( pool );
  if( FD_LIKELY( own ) ) {
    wave_dirty_record( own, seq, pubkey, acc );
    return;
  }
  pthread_mutex_lock( &pool->foreign_lock );
  wave_dirty_record( &pool->dirty_tabs[ FD_WAVE_MAX_WORKERS ], seq, pubkey, acc );
  pthread_mutex_unlock( &pool->foreign_lock );
}

void
fd_exec_wave_pool_capture_txn_prestates( fd_exec_wave_pool_t * pool,
                                         fd_txn_out_t const *  txn_out ) {
  ulong                 seq = __atomic_fetch_add( &pool->prestate_seq, 1UL, __ATOMIC_RELAXED );
  fd_wave_dirty_tab_t * own = wave_own_dirty_tab( pool );
  if( FD_LIKELY( own ) ) {
    wave_capture_txn_prestates_tab( own, seq, txn_out );
    return;
  }
  pthread_mutex_lock( &pool->foreign_lock );
  wave_capture_txn_prestates_tab( &pool->dirty_tabs[ FD_WAVE_MAX_WORKERS ], seq, txn_out );
  pthread_mutex_unlock( &pool->foreign_lock );
}

void
fd_exec_wave_pool_wake_spec( fd_exec_wave_pool_t * pool,
                             void               (* fn)( void * arg, uint worker_id ),
                             void *                arg ) {
  if( pool->spawned_workers == 0U ) return;
  pthread_mutex_lock( &pool->phase_lock );
  pool->spec_fn        = fn;
  pool->spec_arg       = arg;
  pool->phase          = FD_WAVE_PHASE_SPEC;
  pool->active_workers = pool->spawned_workers;
  pool->phase_epoch++;
  pthread_cond_broadcast( &pool->phase_cv );
  pthread_mutex_unlock( &pool->phase_lock );
}

void
fd_exec_wave_pool_join_spec( fd_exec_wave_pool_t * pool ) {
  if( pool->spawned_workers == 0U ) return;
  pthread_mutex_lock( &pool->phase_lock );
  while( pool->active_workers > 0U ) {
    pthread_cond_wait( &pool->done_cv, &pool->phase_lock );
  }
  pool->phase    = FD_WAVE_PHASE_IDLE;
  pool->spec_fn  = NULL;
  pool->spec_arg = NULL;
  pthread_mutex_unlock( &pool->phase_lock );
}

void *
fd_exec_wave_pool_ext( fd_exec_wave_pool_t * pool,
                       uint                  ext_idx ) {
  return pool->ext[ ext_idx ];
}

void
fd_exec_wave_pool_ext_set( fd_exec_wave_pool_t * pool,
                           uint                  ext_idx,
                           void *                ptr,
                           void               (* dtor)( void * ptr ) ) {
  pool->ext     [ ext_idx ] = ptr;
  pool->ext_dtor[ ext_idx ] = dtor;
}
