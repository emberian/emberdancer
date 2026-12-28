#include "../../flamenco/runtime/fd_zk_execwit.h"
#include "../execle/fd_execle_err.h"
#include "../../util/pod/fd_pod_format.h"
#include "../../disco/metrics/fd_metrics.h"

#include "../../discof/fd_startup.h"
#include "../../discof/replay/fd_execrp.h"
#include "../../flamenco/runtime/fd_lthash_memo.h"
#include "../../flamenco/runtime/fd_bank.h"
#include "../../flamenco/runtime/fd_txncache.h"
#include "../../flamenco/runtime/fd_runtime.h"
#include "../../flamenco/runtime/fd_executor.h"
#include "../../flamenco/runtime/fd_emberdancer_cfg.h"
#include "../../flamenco/runtime/fd_exec_conveyor.h"
#include "../../flamenco/runtime/fd_exec_fission.h"
#include "../../flamenco/runtime/fd_exec_early.h"
#include "../../flamenco/accdb/fd_wavestate.h"
#include "../jit/fd_jit_tile.h"
#include "../../flamenco/vm/fd_vm_trjitt.h"
#include "../../flamenco/runtime/fd_cost_tracker.h"
#include "../../flamenco/runtime/fd_hashes.h"
#include "../../flamenco/alpenglow/fd_vote_queue.h"
#include "../../ballet/blake3/fd_blake3.h" /* for FD_BLAKE3_XN_MAX */
#include "../../ballet/lthash/fd_lthash_adder.h"
#include "../../ballet/lthash/fd_lthash_tree_cache.h"
#include "../../flamenco/runtime/tests/fd_dump_pb.h"
#include "../../flamenco/progcache/fd_progcache_user.h"
#include "../../flamenco/vm/syscall/fd_vm_syscall.h"
#include "../../flamenco/log_collector/fd_log_collector_base.h"
#include "../../disco/events/generated/fd_event_gen.h"
#include "../../flamenco/events/fd_event_runtime.h"

#include <time.h>
#include <sys/mman.h>
#include <linux/futex.h>
#include "generated/fd_execrp_tile_seccomp.h"

/* The exec tile is responsible for executing single transactions.  The
   tile receives a parsed transaction (fd_txn_p_t) and an identifier to
   which bank to execute against (index into the bank pool).  With this,
   the exec tile is able to identify the correct bank and accounts
   database fork to execute the transaction against.  The exec tile then
   commits the results of the transaction to the accounts db and makes
   any necessary updates to the bank.  It also handles signature, PoH,
   and certificate verification, reward slices, and LtHash batches. */

typedef struct link_ctx {
  ulong       idx;
  fd_wksp_t * mem;
  ulong       chunk;
  ulong       chunk0;
  ulong       wmark;
} link_ctx_t;

struct fd_execrp_tile {
  ulong tile_idx;
  ulong jit_flush_iter;

  fd_startup_gate_t startup_gate[1];

  /* link-related data structures. */
  link_ctx_t            replay_in[ 1 ];
  link_ctx_t            execrp_replay_out[ 1 ];

  fd_ed25519_verifier_t *  verifier;
  fd_footer_cache_t *      footer_cache;
  fd_lthash_memo_t *       lthash_memo;  /* NULL if the topology has none */
  fd_lthash_tree_cache_t * lthash_trees; /* same */
  int                      lthash_tree_verify;
  fd_lthash_adder_t        lthash_adder[1]; /* empty between tasks */
  long                     fold_next;       /* do not look for accounts to hash early before this tick */

  /* Capture context for debugging runtime execution. */
  fd_capture_ctx_t *    capture_ctx;
  fd_capture_link_buf_t cap_execrp_out[1];

  /* Protobuf dumping context for debugging runtime execution and
     collecting seed corpora. */
  fd_dump_proto_ctx_t * dump_proto_ctx;
  fd_txn_dump_ctx_t *   txn_dump_ctx;

  fd_banks_t *     banks;
  fd_bank_t *      bank;
  fd_accdb_t *     accdb;
  fd_wavestate_t * ws;
  void *           ws_stage;
  fd_txncache_t *  txncache;
  fd_progcache_t  progcache[1];
  fd_bpf_frames_t * bpf_frames;

  ulong txn_idx;
  ulong slot;
  ulong dispatch_time_comp;
  int   want_alts;

  fd_txn_memo_t *      txn_memo;   /* indexed by txn_idx, NULL if the topology has none */
  ulong                txn_memo_cnt;
  fd_txn_memo_ref_t    chain_memo[ FD_EXECRP_CHAIN_MAX ];

  fd_execrp_result_t * result;
  fd_execrp_chain_t *  chain;      /* the transactions to execute */
  ulong                chain_done; /* how many of them are executed */
  int                  chain_more; /* whether there is another one */

  fd_log_collector_t log_collector;

  fd_txn_in_t  txn_in;
  fd_txn_out_t txn_out;

  fd_runtime_t runtime[1];

  fd_exec_early_tile_t * early; /* NULL if nothing is run before its turn */

  fd_exec_fission_tile_t *     fission; /* NULL if there are no kept paths */
  fd_exec_fission_txn_result_t chain_result[ FD_EXEC_FISSION_CHAIN_MAX ];

  struct {
    ulong task_cnt  [ FD_METRICS_ENUM_EXECRP_TASK_TYPE_CNT ]; /* indexed by FD_EXECRP_TT_*-1 */
    ulong task_ticks[ FD_METRICS_ENUM_EXECRP_TASK_TYPE_CNT ];

    ulong lthash_hashed_cnt;
    ulong lthash_hashed_bytes;
    ulong lthash_remembered_cnt;
    ulong lthash_early_cnt;

    ulong sigverify_cnt;
    ulong poh_hash_cnt;

    /* Ticks spent loading txn accounts */
    ulong txn_load_cum_ticks;

    /* Ticks spent validating txn invariants (e.g. status cache, fee payer) */
    ulong txn_check_cum_ticks;

    /* Ticks spent executing a txn (includes any VM time) */
    ulong txn_exec_cum_ticks;

    /* Ticks spent committing a txn (database writes) */
    ulong txn_commit_cum_ticks;

    ulong txn_result[ FD_METRICS_ENUM_TXN_RESULT_CNT ];
    ulong txn_version[ FD_METRICS_ENUM_TXN_VERSION_CNT ];
  } metrics;

  ulong ed25519_cache_seed;
};

typedef struct fd_execrp_tile fd_execrp_tile_t;

FD_STATIC_ASSERT( FD_METRICS_ENUM_EXECRP_TASK_TYPE_V_TXN_EXEC_IDX     ==FD_EXECRP_TT_TXN_EXEC     -1UL, execrp_task_metric );
FD_STATIC_ASSERT( FD_METRICS_ENUM_EXECRP_TASK_TYPE_V_TXN_SIGVERIFY_IDX==FD_EXECRP_TT_TXN_SIGVERIFY-1UL, execrp_task_metric );
FD_STATIC_ASSERT( FD_METRICS_ENUM_EXECRP_TASK_TYPE_V_POH_HASH_IDX     ==FD_EXECRP_TT_POH_HASH     -1UL, execrp_task_metric );
FD_STATIC_ASSERT( FD_METRICS_ENUM_EXECRP_TASK_TYPE_V_LTHASH_SUB_IDX   ==FD_EXECRP_TT_LTHASH_SUB   -1UL, execrp_task_metric );
FD_STATIC_ASSERT( FD_METRICS_ENUM_EXECRP_TASK_TYPE_V_LTHASH_ADD_IDX   ==FD_EXECRP_TT_LTHASH_ADD   -1UL, execrp_task_metric );
FD_STATIC_ASSERT( FD_METRICS_ENUM_EXECRP_TASK_TYPE_V_CERT_VERIFY_IDX  ==FD_EXECRP_TT_CERT_VERIFY  -1UL, execrp_task_metric );
FD_STATIC_ASSERT( FD_METRICS_ENUM_EXECRP_TASK_TYPE_V_REWARDS_IDX      ==FD_EXECRP_TT_REWARDS      -1UL, execrp_task_metric );
FD_STATIC_ASSERT( FD_EXECRP_CHAIN_MAX==FD_EXEC_FISSION_CHAIN_MAX, execrp_chain_max );

FD_STATIC_ASSERT( FD_METRICS_ENUM_EARLY_RUN_RESULT_CNT ==FD_EXEC_EARLY_RUN_CNT  && FD_METRICS_ENUM_EARLY_RUN_RESULT_V_STOPPED_IDX==FD_EXEC_EARLY_RUN_STOPPED, early_run_metric  );
FD_STATIC_ASSERT( FD_METRICS_ENUM_EARLY_TURN_RESULT_CNT==FD_EXEC_EARLY_TURN_CNT && FD_METRICS_ENUM_EARLY_TURN_RESULT_V_STALE_IDX==FD_EXEC_EARLY_TURN_STALE, early_turn_metric );

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return 128UL;
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile ) {
  ulong l = FD_LAYOUT_INIT;
  l = FD_LAYOUT_APPEND(   l, alignof(fd_execrp_tile_t),    sizeof(fd_execrp_tile_t)                             );
  l = FD_LAYOUT_APPEND(   l, fd_txncache_align(),          fd_txncache_footprint( tile->execrp.max_live_slots ) );
  l = FD_LAYOUT_APPEND(   l, fd_accdb_align(),             fd_accdb_footprint( tile->execrp.max_live_slots, 0 )    );
  l = FD_LAYOUT_APPEND(   l, FD_PROGCACHE_SCRATCH_ALIGN,   FD_PROGCACHE_SCRATCH_FOOTPRINT                       );
  l = FD_LAYOUT_APPEND(   l, fd_ed25519_verifier_align(),  fd_ed25519_verifier_footprint( FD_ED25519_VERIFIER_TXN_CACHE ) );
  l = FD_LAYOUT_APPEND(   l, fd_bpf_frames_align(),        fd_bpf_frames_footprint()                            );

  if( FD_UNLIKELY( strlen( tile->execrp.solcap_capture ) ) ) {
    l = FD_LAYOUT_APPEND( l, fd_capture_ctx_align(),       fd_capture_ctx_footprint()                           );
  }

  if( FD_UNLIKELY( strlen( tile->execrp.dump_proto_dir ) ) ) {
    l = FD_LAYOUT_APPEND( l, alignof(fd_dump_proto_ctx_t), sizeof(fd_dump_proto_ctx_t)                          );
    l = FD_LAYOUT_APPEND( l, fd_txn_dump_context_align(),  fd_txn_dump_context_footprint()                      );
    if( FD_UNLIKELY( tile->execrp.dump_instr_to_pb || tile->execrp.dump_syscall_to_pb || tile->execrp.dump_txn_to_pb ) ) {
      l = FD_LAYOUT_APPEND( l, FD_SPAD_ALIGN,              FD_SPAD_FOOTPRINT( 1UL<<28UL )                       );
    }
  }

  return FD_LAYOUT_FINI(  l, scratch_align() );
}

static void
metrics_write( fd_execrp_tile_t * ctx ) {
  fd_accdb_flush_metrics( ctx->accdb );

  FD_MCNT_ENUM_COPY( EXECRP, TASK_PROCESSED,        ctx->metrics.task_cnt      );
  FD_MCNT_ENUM_COPY( EXECRP, TASK_DURATION_NANOS,   ctx->metrics.task_ticks    );
  FD_MCNT_SET      ( EXECRP, SIGNATURE_CHECKED,    ctx->metrics.sigverify_cnt );
  FD_MCNT_SET      ( EXECRP, POH_HASH_COMPUTED,     ctx->metrics.poh_hash_cnt  );
  FD_MCNT_ENUM_COPY( EXECRP, TXN_PROCESSED,             ctx->metrics.txn_result    );
  FD_MCNT_ENUM_COPY( EXECRP, TXN_PROCESSED_BY_VERSION,  ctx->metrics.txn_version   );

  FD_PROGCACHE_METRICS_WRITE( EXECRP, ctx->progcache->metrics );

  FD_MCNT_SET( EXECRP, TXN_REGIME_DURATION_NANOS_LOAD,    ctx->metrics.txn_load_cum_ticks+ctx->metrics.txn_check_cum_ticks );
  FD_MCNT_SET( EXECRP, TXN_REGIME_DURATION_NANOS_EXECUTE, ctx->metrics.txn_exec_cum_ticks   );
  FD_MCNT_SET( EXECRP, TXN_REGIME_DURATION_NANOS_COMMIT,  ctx->metrics.txn_commit_cum_ticks );

  fd_runtime_t const * runtime = ctx->runtime;
  ulong cpi_ticks  = runtime->metrics.cpi_setup_cum_ticks +
                     runtime->metrics.cpi_commit_cum_ticks;
  ulong exec_ticks = fd_ulong_sat_sub( runtime->metrics.vm_exec_cum_ticks, cpi_ticks );
  FD_MCNT_SET( EXECRP, VM_REGIME_DURATION_NANOS_SETUP,       runtime->metrics.vm_setup_cum_ticks   );
  FD_MCNT_SET( EXECRP, VM_REGIME_DURATION_NANOS_COMMIT,      runtime->metrics.vm_commit_cum_ticks  );
  FD_MCNT_SET( EXECRP, VM_REGIME_DURATION_NANOS_SETUP_CPI,   runtime->metrics.cpi_setup_cum_ticks  );
  FD_MCNT_SET( EXECRP, VM_REGIME_DURATION_NANOS_COMMIT_CPI,  runtime->metrics.cpi_commit_cum_ticks );
  FD_MCNT_SET( EXECRP, VM_REGIME_DURATION_NANOS_INTERPRETER, exec_ticks                            );

  ulong pda_own, pda_shared, pda_derived;
  fd_vm_pda_cache_thread_stats( &pda_own, &pda_shared, &pda_derived );
  FD_MCNT_SET( EXECRP, PDA_REMEMBERED, pda_own     );
  FD_MCNT_SET( EXECRP, PDA_SHARED,     pda_shared  );
  FD_MCNT_SET( EXECRP, PDA_DERIVED,    pda_derived );

  FD_MCNT_SET( EXECRP, CU_CONSUMED, runtime->metrics.cu_cum );
  FD_MCNT_SET( EXECRP, INSTRUCTION_EXECUTED,   runtime->metrics.instr_cum );
  FD_MCNT_SET( EXECRP, CPI_EXECUTED,           runtime->metrics.cpi_cum   );
  FD_MCNT_SET( EXECRP, ACCOUNT_LTHASH_SKIPPED, runtime->metrics.lthash_unchanged_cnt );
  FD_MCNT_SET( EXECRP, OOB_LTHASH_ACCOUNT_HASHED,     ctx->metrics.lthash_hashed_cnt     );
  FD_MCNT_SET( EXECRP, OOB_LTHASH_HASHED_BYTES,       ctx->metrics.lthash_hashed_bytes   );
  FD_MCNT_SET( EXECRP, OOB_LTHASH_ACCOUNT_REMEMBERED, ctx->metrics.lthash_remembered_cnt );
  FD_MCNT_SET( EXECRP, OOB_LTHASH_ACCOUNT_EARLY_HASHED,      ctx->metrics.lthash_early_cnt      );
  FD_MCNT_SET( EXECRP, OOB_LTHASH_ACCOUNT_EARLY_UNDONE, fd_wavestate_metrics( ctx->accdb )->fold_undone );
  FD_MCNT_SET( EXECRP, BANK_SWITCHED, runtime->metrics.bank_switch_cnt );
  FD_MCNT_SET( EXECRP, TXN_MESSAGE_HASH_REMEMBERED, runtime->metrics.msg_hash_known_cnt    );
  FD_MCNT_SET( EXECRP, TXN_MESSAGE_HASH_COMPUTED,   runtime->metrics.msg_hash_computed_cnt );
  FD_MCNT_SET( EXECRP, TXN_LUT_REMEMBERED,          runtime->metrics.alut_known_cnt        );
  FD_MCNT_SET( EXECRP, TXN_LUT_RESOLVED,            runtime->metrics.alut_resolved_cnt     );

  fd_txncache_join_metrics_t const * txncache = fd_txncache_join_metrics( ctx->txncache );
  FD_MCNT_SET  ( EXECRP, TXNCACHE_QUERY_MISS,             txncache->query_miss_cnt  );
  FD_MCNT_SET  ( EXECRP, TXNCACHE_INSERT_MISS,            txncache->insert_miss_cnt );
  FD_MCNT_SET  ( EXECRP, TXNCACHE_OPERATION_STALLED,      txncache->stalled_cnt     );
  FD_MHIST_COPY( EXECRP, TXNCACHE_QUERY_DURATION_NANOS,   txncache->query_ticks     );
  FD_MHIST_COPY( EXECRP, TXNCACHE_INSERT_DURATION_NANOS,  txncache->insert_ticks    );

  FD_ACCDB_METRICS_WRITE( EXECRP, fd_accdb_metrics( ctx->accdb ) );

  if( FD_LIKELY( ctx->early ) ) {
    fd_exec_early_metrics_t const * early = fd_exec_early_metrics( ctx->early );
    FD_MCNT_ENUM_COPY( EXECRP, EARLY_RUN_COMPLETED,  early->run  );
    FD_MCNT_ENUM_COPY( EXECRP, EARLY_TURN_PROCESSED, early->turn );
    FD_MCNT_ENUM_COPY( EXECRP, EARLY_RESULT_RETAINED, early->payer );
    FD_MCNT_SET( EXECRP, EARLY_PAYER_RUN_REPEATED,   early->payer_again  );
    FD_MCNT_SET( EXECRP, EARLY_RESULT_RECHECKED,     early->looked       );
    FD_MCNT_SET( EXECRP, EARLY_RUN_REPEATED,         early->again        );
    FD_MCNT_SET( EXECRP, EARLY_RUN_DURATION_NANOS,   early->run_ticks    );
    FD_MCNT_SET( EXECRP, EARLY_CHECK_DURATION_NANOS, early->check_ticks  );
    FD_MCNT_SET( EXECRP, EARLY_COPIED_BYTES,         early->copied_bytes );
    FD_MCNT_SET( EXECRP, EARLY_RETAINED_BYTES,       early->kept_bytes   );
  }
}

static inline fd_txn_memo_ref_t
txn_memo_ref( fd_execrp_tile_t const * ctx,
              ulong                    txn_idx,
              ulong                    memo_seq ) {
  if( FD_UNLIKELY( !ctx->txn_memo || !memo_seq || txn_idx>=ctx->txn_memo_cnt ) ) return (fd_txn_memo_ref_t){0};
  return (fd_txn_memo_ref_t){ .memo=ctx->txn_memo+txn_idx, .seq=memo_seq };
}

/* Reports a transaction.  Replay may give this tile the next task as soon
   as it knows of the last one, so whether this is the last one is settled
   before. */
static void
publish_task_done( fd_execrp_tile_t *  ctx,
                   fd_stem_context_t * stem ) {
  ctx->chain_done++;
  ctx->chain_more = fd_execrp_chain_more( ctx->chain, ctx->chain_done );
  ulong sz = sizeof(fd_execrp_task_done_msg_t);
  fd_stem_publish( stem, ctx->execrp_replay_out->idx, (FD_EXECRP_TT_TXN_EXEC<<32)|ctx->tile_idx, ctx->execrp_replay_out->chunk, sz, 0UL, ctx->dispatch_time_comp, fd_frag_meta_ts_comp( fd_tickcount() ) );
  ctx->execrp_replay_out->chunk = fd_dcache_compact_next( ctx->execrp_replay_out->chunk, sz, ctx->execrp_replay_out->chunk0, ctx->execrp_replay_out->wmark );
}

/* Reports a transaction that was committed as part of a chain */
static void
publish_chained_msg( fd_execrp_tile_t *                   ctx,
                     fd_stem_context_t *                  stem,
                     fd_txn_p_t const *                   txn,
                     ulong                                txn_idx,
                     fd_exec_fission_txn_result_t const * r ) {
  fd_execrp_task_done_msg_t * msg = fd_chunk_to_laddr( ctx->execrp_replay_out->mem, ctx->execrp_replay_out->chunk );
  msg->bank_idx      = ctx->bank->idx;
  msg->txn_exec[ 0 ] = (fd_execrp_txn_exec_done_msg_t){
    .txn_idx                = txn_idx,
    .is_committable         = 1,
    .is_fees_only           = r->is_fees_only,
    .is_noop                = r->is_noop,
    .txn_err                = r->txn_err,
    .tick_load_start        = r->tick_start,
    .tick_check_start       = r->tick_start,
    .tick_exec_start        = r->tick_start,
    .tick_commit_start      = r->tick_end,
    .tick_commit_end        = r->tick_end,
    .compute_units_consumed = r->cost,
    .receipt_units          = (uint)r->units,
    .exec_err_idx           = (uchar)r->exec_err_idx,
    .exec_err               = (short)r->exec_err,
    .custom_err             = r->custom_err,
    .transaction_fee        = r->execution_fee,
    .priority_fee           = r->priority_fee,
    .tips                   = r->tips,
    .slot                   = ctx->slot,
    .bank_seq               = ctx->bank->bank_seq,
    .start_shred_idx        = txn->start_shred_idx,
    .end_shred_idx          = txn->end_shred_idx,
  };
  publish_task_done( ctx, stem );
}

static void
publish_txn_finalized_msg( fd_execrp_tile_t *  ctx,
                           fd_stem_context_t * stem,
                           long                now ) {
  uint compute_units_consumed = 0U;
  if( FD_LIKELY( ctx->txn_out.err.is_committable ) ) {
    fd_usage_cost_details_t const * cost = &ctx->txn_out.details.txn_cost.transaction;
    compute_units_consumed = cost->signature_cost + cost->write_lock_cost + cost->data_bytes_cost + cost->programs_execution_cost + cost->loaded_accounts_data_size_cost;
  }

  fd_execrp_task_done_msg_t * msg  = fd_chunk_to_laddr( ctx->execrp_replay_out->mem, ctx->execrp_replay_out->chunk );
  msg->bank_idx                  = ctx->bank->idx;
  msg->txn_exec->txn_idx         = ctx->txn_idx;
  msg->txn_exec->is_committable  = ctx->txn_out.err.is_committable;
  msg->txn_exec->is_fees_only    = ctx->txn_out.err.is_fees_only;
  msg->txn_exec->is_noop         = ctx->txn_out.err.is_noop;
  msg->txn_exec->txn_err         = ctx->txn_out.err.txn_err;

  msg->txn_exec->tick_load_start        = ctx->txn_out.details.load_start_ticks;
  msg->txn_exec->tick_check_start       = ctx->txn_out.details.check_start_ticks;
  msg->txn_exec->tick_exec_start        = ctx->txn_out.details.exec_start_ticks;
  msg->txn_exec->tick_commit_start      = ctx->txn_out.details.commit_start_ticks;
  msg->txn_exec->tick_commit_end        = fd_long_if( ctx->txn_out.details.commit_start_ticks==LONG_MAX, LONG_MAX, now );

  msg->txn_exec->compute_units_consumed = compute_units_consumed;
  msg->txn_exec->receipt_units          = (uint)( ctx->txn_out.details.compute_budget.compute_unit_limit-ctx->txn_out.details.compute_budget.compute_meter );
  msg->txn_exec->exec_err_idx           = (uchar)ctx->txn_out.err.exec_err_idx;
  msg->txn_exec->exec_err               = (short)ctx->txn_out.err.exec_err;
  msg->txn_exec->custom_err             = ctx->txn_out.err.custom_err;
  msg->txn_exec->transaction_fee        = ctx->txn_out.details.execution_fee;
  msg->txn_exec->priority_fee           = ctx->txn_out.details.priority_fee;
  msg->txn_exec->tips                   = ctx->txn_out.details.tips;
  msg->txn_exec->slot            = ctx->slot;
  msg->txn_exec->bank_seq        = ctx->bank->bank_seq;
  msg->txn_exec->start_shred_idx = ctx->txn_in.txn->start_shred_idx;
  msg->txn_exec->end_shred_idx   = ctx->txn_in.txn->end_shred_idx;

  /* Leave the writable ALT accounts in this tile's result buffer if
     replay asked for them.  txn_out.accounts.cnt only exceeds
     acct_addr_cnt once the ALTs expanded successfully, and the expanded
     keys list the writable accounts before the read-only ones. */
  ulong alt_writable_cnt = 0UL;
  fd_txn_t const * txn = TXN( ctx->txn_in.txn );
  if( FD_UNLIKELY( ctx->want_alts && txn->transaction_version==FD_TXN_V0 ) ) {
    ulong acct_addr_cnt     = txn->acct_addr_cnt;
    ulong adtl_writable_cnt = txn->addr_table_adtl_writable_cnt;
    if( FD_LIKELY( ctx->txn_out.accounts.cnt>=acct_addr_cnt+adtl_writable_cnt ) ) {
      FD_TEST( adtl_writable_cnt<=FD_TXN_ALT_ADDR_MAX );
      fd_memcpy( ctx->result->alt_writable, &ctx->txn_out.accounts.keys[ acct_addr_cnt ], adtl_writable_cnt*sizeof(fd_pubkey_t) );
      alt_writable_cnt = adtl_writable_cnt;
    }
  }
  msg->txn_exec->alt_writable_cnt = (uchar)alt_writable_cnt;
  ctx->want_alts = 0;

  if( FD_UNLIKELY( !msg->txn_exec->is_committable ) ) {
    uchar * signature = (uchar *)ctx->txn_in.txn->payload + TXN( ctx->txn_in.txn )->signature_off;
    FD_BASE58_ENCODE_64_BYTES( signature, signature_b58 );
    FD_LOG_WARNING(( "block marked dead (slot=%lu) because of invalid transaction (signature=%s) (txn_err=%d)", ctx->slot, signature_b58, ctx->txn_out.err.txn_err ));
  }

  publish_task_done( ctx, stem );
}

/* Executes and commits ctx->txn_in, and tells replay. */
static void
execute_txn( fd_execrp_tile_t *  ctx,
             fd_stem_context_t * stem,
             ulong               txn_idx ) {
  if( FD_LIKELY( ctx->ws && txn_idx<ctx->ws->txn_max ) ) {
    fd_wavestate_expect( ctx->accdb, fd_wavestate_txn( ctx->ws, txn_idx ) );
  }
  if( FD_UNLIKELY( fd_zk_execwit_cpi_enabled ) ) fd_zk_execwit_cpi_reset( &ctx->txn_out );
  if( FD_LIKELY( ctx->early ) ) fd_exec_early_execute( ctx->early, ctx->runtime, ctx->bank, &ctx->txn_in, &ctx->txn_out );
  else                          fd_runtime_prepare_and_execute_txn( ctx->runtime, ctx->bank, &ctx->txn_in, &ctx->txn_out );

  ctx->metrics.txn_result[ fd_execle_err_from_runtime_err( ctx->txn_out.err.txn_err ) ]++;
  ctx->metrics.txn_version[ fd_execle_version_from_txn( TXN( ctx->txn_in.txn ) ) ]++;

  if( FD_LIKELY( ctx->txn_out.err.is_committable ) ) {
    fd_runtime_commit_txn( ctx->runtime, ctx->bank, &ctx->txn_in, &ctx->txn_out );
  } else {
    fd_runtime_cancel_txn( ctx->runtime, ctx->bank, &ctx->txn_in, &ctx->txn_out );
  }
  if( FD_LIKELY( ctx->early ) ) fd_exec_early_committed( ctx->early, ctx->runtime );

  long const txn_end_ticks = fd_tickcount();

  /* Notify replay. */
  ctx->txn_idx = txn_idx;
  ctx->slot    = ctx->bank->f.slot;
  publish_txn_finalized_msg( ctx, stem, txn_end_ticks );

  /* Update metrics */
  ulong load_start_ticks_dt  = fd_ulong_if( ctx->txn_out.details.check_start_ticks==LONG_MAX  || ctx->txn_out.details.load_start_ticks==LONG_MAX,   0UL, (ulong)( ctx->txn_out.details.check_start_ticks  - ctx->txn_out.details.load_start_ticks ) );
  ulong check_start_ticks_dt = fd_ulong_if( ctx->txn_out.details.exec_start_ticks==LONG_MAX   || ctx->txn_out.details.check_start_ticks==LONG_MAX,  0UL, (ulong)( ctx->txn_out.details.exec_start_ticks   - ctx->txn_out.details.check_start_ticks ) );
  ulong exec_start_ticks_dt  = fd_ulong_if( ctx->txn_out.details.commit_start_ticks==LONG_MAX || ctx->txn_out.details.exec_start_ticks==LONG_MAX,   0UL, (ulong)( ctx->txn_out.details.commit_start_ticks - ctx->txn_out.details.exec_start_ticks ) );
  ulong commit_ticks_dt      = fd_ulong_if( txn_end_ticks==LONG_MAX                           || ctx->txn_out.details.commit_start_ticks==LONG_MAX, 0UL, (ulong)( txn_end_ticks                           - ctx->txn_out.details.commit_start_ticks ) );

  ctx->metrics.txn_load_cum_ticks   += load_start_ticks_dt;
  ctx->metrics.txn_check_cum_ticks  += check_start_ticks_dt;
  ctx->metrics.txn_exec_cum_ticks   += exec_start_ticks_dt;
  ctx->metrics.txn_commit_cum_ticks += commit_ticks_dt;
}

/* Executes the transactions in this tile's buffer, and those that replay
   adds meanwhile: what may be on kept paths as far as that goes, and the
   rest one by one. */
static void
execute_chain( fd_execrp_tile_t *  ctx,
               fd_stem_context_t * stem ) {
  fd_execrp_chain_t * chain = ctx->chain;
  ulong               cnt   = __atomic_load_n( &chain->state, __ATOMIC_ACQUIRE );
  FD_CHECK_CRIT( cnt && cnt<=FD_EXECRP_CHAIN_MAX, "invalid chain" );
  ctx->slot       = ctx->bank->f.slot;
  ctx->chain_done = 0UL;
  ctx->chain_more = 1;
  ulong begin = 0UL; /* [begin,end) may be on kept paths */
  ulong end   = 0UL;
  while( ctx->chain_more ) {
    ulong i = ctx->chain_done;
    FD_CHECK_CRIT( i<FD_EXECRP_CHAIN_MAX, "invalid chain" );
    if( FD_UNLIKELY( chain->ele[ i ].on_path ) ) {
      FD_CHECK_CRIT( ctx->fission && i<cnt, "invalid chain" );
      if( i>=end ) {
        begin = i;
        for( end=i+1UL; end<cnt && chain->ele[ end ].on_path; end++ );
        for( ulong j=begin; j<end; j++ ) ctx->chain_memo[ j ] = txn_memo_ref( ctx, chain->ele[ j ].txn_idx, chain->ele[ j ].memo_seq );
        if( FD_UNLIKELY( fd_zk_execwit ) ) for( ulong j=begin; j<end; j++ ) fd_zk_execwit_index( j, chain->ele[j].index_in_slot );
      }
      long start = fd_tickcount();
      ulong next = fd_exec_fission_tile_run( ctx->fission, ctx->runtime, &ctx->txn_out, ctx->bank, chain->txn, ctx->chain_memo, begin, i, end, ctx->chain_result );
      if( next>i ) ctx->metrics.txn_exec_cum_ticks += (ulong)( fd_tickcount()-start );
      for( ; i<next; i++ ) {
        ctx->metrics.txn_result[ fd_execle_err_from_runtime_err( ctx->chain_result[ i ].txn_err ) ]++;
        ctx->metrics.txn_version[ fd_execle_version_from_txn( TXN( &chain->txn[ i ] ) ) ]++;
        if( FD_LIKELY( ctx->early ) ) fd_exec_early_passed( ctx->early, ctx->bank, chain->ele[ i ].index_in_slot );
        publish_chained_msg( ctx, stem, &chain->txn[ i ], chain->ele[ i ].txn_idx, &ctx->chain_result[ i ] );
      }
      if( FD_LIKELY( next==end ) ) continue;
    }
    fd_execrp_chain_txn_t const * ele = &chain->ele[ i ];
    ctx->txn_in.txn           = &chain->txn[ i ];
    ctx->txn_in.index_in_slot = ele->index_in_slot;
    ctx->txn_in.memo          = txn_memo_ref( ctx, ele->txn_idx, ele->memo_seq );
    ctx->want_alts            = ele->want_alts;
    memcpy( ctx->txn_in.fec_merkle_root, ele->fec_merkle_root, 32UL );
    /* So that account updates during commit are recorded with the
       correct transaction index */
    if( FD_UNLIKELY( ctx->capture_ctx ) ) ctx->capture_ctx->current_txn_idx = ele->capture_txn_idx;
    execute_txn( ctx, stem, ele->txn_idx );
  }
}

/* Accounts of an LtHash task that are held at the same time */
#define LTHASH_ACQUIRE_MAX (16UL)

/* Data size up to which fd_lthash_adder hashes accounts side by side */
#define LTHASH_SMALL_MAX (512UL-73UL)

static void
lthash_todo( fd_execrp_tile_t *     ctx,
             ulong                  cnt,
             fd_acc_t const **      acc,
             uchar const **         pubkey,
             uchar const **         owner,
             ulong const *          lamports,
             int const *            executable,
             uchar const **         data,
             ulong const *          data_len,
             fd_lthash_value_t **   hash,
             fd_lthash_value_t *    sum ) {
  fd_hashes_account_lthash_xn( cnt, pubkey, owner, lamports, executable, data, data_len, hash );
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_lthash_add( sum, hash[ i ] );
    if( ctx->lthash_memo ) fd_lthash_memo_insert( ctx->lthash_memo, ctx->accdb, acc[ i ], hash[ i ] );
  }
}

/* lthash_batch adds the hashes of cnt<=LTHASH_ACQUIRE_MAX accounts as
   they are on the fork to sum.  Small ones may be left in the tile's
   adder.  A larger one is hashed unless its version was before: the
   hash that a block's delta adds for an account is the one that a later
   block subtracts.  To copy a hash from another tile costs as much as
   hashing a small account.  Of a large one only what differs from the
   version hashed last is hashed, if its tree is there. */

static void
lthash_batch( fd_execrp_tile_t *     ctx,
              fd_accdb_fork_id_t     fork_id,
              fd_acct_addr_t const * acct,
              ulong                  cnt,
              fd_lthash_value_t *    sum ) {
  fd_acc_t      acc     [ LTHASH_ACQUIRE_MAX ];
  uchar const * pubkey  [ LTHASH_ACQUIRE_MAX ];
  int           writable[ LTHASH_ACQUIRE_MAX ] = { 0 };
  for( ulong i=0UL; i<cnt; i++ ) pubkey[ i ] = acct[ i ].b;
  fd_accdb_acquire( ctx->accdb, fork_id, cnt, pubkey, writable, acc );

  fd_acc_t const *    todo      [ FD_BLAKE3_XN_MAX ];
  uchar const *       todo_key  [ FD_BLAKE3_XN_MAX ];
  uchar const *       owner     [ FD_BLAKE3_XN_MAX ];
  ulong               lamports  [ FD_BLAKE3_XN_MAX ];
  int                 executable[ FD_BLAKE3_XN_MAX ];
  uchar const *       data      [ FD_BLAKE3_XN_MAX ];
  ulong               data_len  [ FD_BLAKE3_XN_MAX ];
  fd_lthash_value_t   hash      [ FD_BLAKE3_XN_MAX ];
  fd_lthash_value_t * hash_out  [ FD_BLAKE3_XN_MAX ];
  ulong               todo_cnt = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_acc_t const * a = &acc[ i ];
    if( FD_UNLIKELY( !a->lamports ) ) continue; /* hashes to zero */
    if( FD_LIKELY( a->data_len<=LTHASH_SMALL_MAX ) ) {
      fd_lthash_adder_push_solana_account( ctx->lthash_adder, sum, a->pubkey, a->data, a->data_len, a->lamports, (uchar)!!a->executable, a->owner );
      ctx->metrics.lthash_hashed_cnt++;
      ctx->metrics.lthash_hashed_bytes += a->data_len;
      continue;
    }
    if( ctx->lthash_memo && fd_lthash_memo_query( ctx->lthash_memo, ctx->accdb, a, &hash[ todo_cnt ] ) ) {
      fd_lthash_add( sum, &hash[ todo_cnt ] );
      ctx->metrics.lthash_remembered_cnt++;
      continue;
    }
    ulong chunk_cnt;
    if( ctx->lthash_trees && fd_lthash_tree_cache_hash( ctx->lthash_trees, a->pubkey, a->owner, a->lamports, a->executable, a->data, a->data_len, &hash[ todo_cnt ], &chunk_cnt ) ) {
      fd_lthash_add( sum, &hash[ todo_cnt ] );
      if( ctx->lthash_memo ) fd_lthash_memo_insert( ctx->lthash_memo, ctx->accdb, a, &hash[ todo_cnt ] );
      ctx->metrics.lthash_hashed_cnt++;
      ctx->metrics.lthash_hashed_bytes += chunk_cnt<<10;
      continue;
    }
    todo      [ todo_cnt ] = a;
    todo_key  [ todo_cnt ] = a->pubkey;
    owner     [ todo_cnt ] = a->owner;
    lamports  [ todo_cnt ] = a->lamports;
    executable[ todo_cnt ] = a->executable;
    data      [ todo_cnt ] = a->data;
    data_len  [ todo_cnt ] = a->data_len;
    hash_out  [ todo_cnt ] = &hash[ todo_cnt ];
    todo_cnt++;
    ctx->metrics.lthash_hashed_cnt++;
    ctx->metrics.lthash_hashed_bytes += a->data_len;
    if( FD_UNLIKELY( todo_cnt==FD_BLAKE3_XN_MAX ) ) {
      lthash_todo( ctx, todo_cnt, todo, todo_key, owner, lamports, executable, data, data_len, hash_out, sum );
      todo_cnt = 0UL;
    }
  }
  if( todo_cnt ) lthash_todo( ctx, todo_cnt, todo, todo_key, owner, lamports, executable, data, data_len, hash_out, sum );
  fd_accdb_release( ctx->accdb, cnt, acc );
}

/* lthash_verify stops at a hash of acc that is not the one its bytes
   give */

static void
lthash_verify( fd_acc_t const *          acc,
               fd_lthash_value_t const * got ) {
  fd_lthash_value_t ref[ 1 ];
  fd_hashes_account_lthash_simple( acc->pubkey, acc->owner, acc->lamports, acc->executable, acc->data, acc->data_len, ref );
  FD_TEST( fd_lthash_eq( got, ref ) );
}

/* lthash_delta_cv_entry hashes one dirty entry with data_len >= 4 KiB
   using the versioned CV-only BLAKE3 Merkle tree pool and WaveState's
   per-block dirty-chunk bitmasks.  Never holds two fd_accdb_acquire
   brackets at once.  Flushes and releases d before returning. */

static void
lthash_delta_cv_entry( fd_execrp_tile_t *  ctx,
                       fd_bank_t const *   bank,
                       fd_wavestate_t *    ws,
                       ulong               d_idx,
                       fd_lthash_value_t * sub_sum,
                       fd_lthash_value_t * add_sum ) {
  fd_wavestate_dirty_t *     d   = &fd_wavestate_dirty( ws )[ d_idx ];
  fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, d->rec );

  ulong dirty_bits[ 4 ] = { 0UL, 0UL, 0UL, 0UL };
  uint  dirty_shift     = 0U;
  uint  pre_hint_line   = FD_ACCDB_ACC_VERSION_LINE_NULL;
  ulong pre_hint_seq    = 0UL;

  ushort fi = fd_wavestate_fine_idx( ws )[ d_idx ];
  if( fi!=FD_WAVESTATE_FINE_NONE ) {
    fd_wavestate_fine_t const * f = &fd_wavestate_fine( ws )[ fi ];
    pre_hint_line = f->pre_line;
    pre_hint_seq  = f->pre_seq;
    if( d->base_lamports && rec->lamports && d->base_data_len==rec->data_len && f->dirty_shift ) {
      dirty_shift = f->dirty_shift;
      fd_memcpy( dirty_bits, f->dirty, sizeof(dirty_bits) );
    }
  }
  if( !dirty_shift && d->base_lamports && rec->lamports && d->base_data_len==rec->data_len &&
      rec->dirty_chunks!=~0UL ) {
    dirty_shift     = fd_wavestate_chunk_shift( rec->data_len );
    dirty_bits[ 0 ] = rec->dirty_chunks;
  }

  int pre_pinned  = !d->base_lamports || !d->base_data_len || d->base_line!=FD_WAVESTATE_REC_NOLINE;
  int post_pinned = !rec->lamports    || !rec->data_len    || rec->line   !=FD_WAVESTATE_REC_NOLINE;

  /* Fast path 1: both pre and post are pinned in WaveState (4..32 KiB)
     -> zero fd_accdb_acquire brackets. */
  if( FD_LIKELY( pre_pinned && post_pinned ) ) {
    fd_lthash_tree_acct_t pre_a = {
      .pubkey     = rec->key,
      .owner      = d->base_owner,
      .data       = ( d->base_lamports && d->base_data_len ) ? fd_wavestate_line_data( ctx->accdb, d->base_line ) : NULL,
      .data_len   = d->base_lamports ? d->base_data_len : 0UL,
      .lamports   = d->base_lamports,
      .executable = d->base_executable,
      .line       = FD_ACCDB_ACC_VERSION_LINE_NULL,
      .line_seq   = 0UL,
    };
    if( pre_a.lamports && pre_a.data_len && fd_wavestate_line_version( ctx->accdb, d->base_line, &pre_a.line_seq ) ) {
      pre_a.line = d->base_line;
    }

    fd_lthash_tree_acct_t post_a = {
      .pubkey     = rec->key,
      .owner      = rec->owner,
      .data       = ( rec->lamports && rec->data_len ) ? fd_wavestate_line_data( ctx->accdb, rec->line ) : NULL,
      .data_len   = rec->lamports ? rec->data_len : 0UL,
      .lamports   = rec->lamports,
      .executable = !!( rec->flags & FD_WAVESTATE_REC_EXECUTABLE ),
      .line       = FD_ACCDB_ACC_VERSION_LINE_NULL,
      .line_seq   = 0UL,
    };
    if( post_a.lamports && post_a.data_len && fd_wavestate_line_version( ctx->accdb, rec->line, &post_a.line_seq ) ) {
      post_a.line = rec->line;
    }

    fd_lthash_value_t h_pre[ 1 ], h_post[ 1 ];
    ulong chunks = 0UL;
    if( FD_LIKELY( fd_lthash_tree_cache_cv_delta( ctx->lthash_trees, &pre_a, &post_a, dirty_bits, dirty_shift, NULL, h_pre, h_post, &chunks ) ) ) {
      if( FD_UNLIKELY( ctx->lthash_tree_verify ) ) {
        fd_lthash_value_t ref[ 1 ];
        if( pre_a.lamports ) {
          fd_hashes_account_lthash_simple( pre_a.pubkey, pre_a.owner, pre_a.lamports, pre_a.executable, pre_a.data, pre_a.data_len, ref );
          FD_TEST( fd_lthash_eq( h_pre, ref ) );
        }
        if( post_a.lamports ) {
          fd_hashes_account_lthash_simple( post_a.pubkey, post_a.owner, post_a.lamports, post_a.executable, post_a.data, post_a.data_len, ref );
          FD_TEST( fd_lthash_eq( h_post, ref ) );
        }
      }
      if( pre_a.lamports  ) fd_lthash_add( sub_sum, h_pre  );
      if( post_a.lamports ) fd_lthash_add( add_sum, h_post );
      ctx->metrics.lthash_hashed_cnt   += (ulong)( !!pre_a.lamports + !!post_a.lamports );
      ctx->metrics.lthash_hashed_bytes += chunks<<10;
    } else {
      if( pre_a.lamports ) {
        fd_hashes_account_lthash_simple( pre_a.pubkey, pre_a.owner, pre_a.lamports, pre_a.executable, pre_a.data, pre_a.data_len, h_pre );
        fd_lthash_add( sub_sum, h_pre );
        ctx->metrics.lthash_hashed_cnt++;
        ctx->metrics.lthash_hashed_bytes += pre_a.data_len;
      }
      if( post_a.lamports ) {
        fd_hashes_account_lthash_simple( post_a.pubkey, post_a.owner, post_a.lamports, post_a.executable, post_a.data, post_a.data_len, h_post );
        fd_lthash_add( add_sum, h_post );
        ctx->metrics.lthash_hashed_cnt++;
        ctx->metrics.lthash_hashed_bytes += post_a.data_len;
      }
    }
    fd_wavestate_dirty_entry_flush( ctx->accdb, bank->accdb_fork_id, d );
    fd_wavestate_dirty_entry_release( ctx->accdb, d );
    return;
  }

  /* Flush any REC_DIRTY state to accdb before acquiring from accdb;
     keep d->base_line pinned until the end of this function. */
  fd_wavestate_dirty_entry_flush( ctx->accdb, bank->accdb_fork_id, d );

  /* Fast path 2 (zero-pre-read): large >32 KiB account with a warm CV
     tree matching parent_fork's (pre_hint_line, pre_hint_seq) and a
     non-opaque dirty bitmask -> skip acquiring parent_fork entirely. */
  if( FD_LIKELY( !pre_pinned && rec->lamports && rec->data_len==d->base_data_len &&
                 pre_hint_line!=FD_ACCDB_ACC_VERSION_LINE_NULL && dirty_shift ) ) {
    fd_lthash_tree_acct_t pre_meta = {
      .pubkey     = rec->key,
      .owner      = d->base_owner,
      .data       = NULL,
      .data_len   = d->base_data_len,
      .lamports   = d->base_lamports,
      .executable = d->base_executable,
      .line       = pre_hint_line,
      .line_seq   = pre_hint_seq,
    };
    if( FD_LIKELY( fd_lthash_tree_cache_cv_match( ctx->lthash_trees, &pre_meta ) ) ) {
      uchar const * pk = rec->key;
      int           wr = 0;
      fd_acc_t      post_ro;
      fd_accdb_acquire( ctx->accdb, bank->accdb_fork_id, 1UL, &pk, &wr, &post_ro );
      fd_lthash_tree_acct_t post_a = {
        .pubkey     = post_ro.pubkey,
        .owner      = post_ro.owner,
        .data       = post_ro.data,
        .data_len   = post_ro.lamports ? post_ro.data_len : 0UL,
        .lamports   = post_ro.lamports,
        .executable = post_ro.executable,
        .line       = FD_ACCDB_ACC_VERSION_LINE_NULL,
        .line_seq   = 0UL,
      };
      fd_accdb_acc_version( ctx->accdb, &post_ro, &post_a.line, &post_a.line_seq );
      fd_lthash_value_t h_pre[ 1 ], h_post[ 1 ];
      ulong chunks = 0UL;
      int ok = fd_lthash_tree_cache_cv_delta( ctx->lthash_trees, &pre_meta, &post_a, dirty_bits, dirty_shift, NULL, h_pre, h_post, &chunks );
      if( FD_LIKELY( ok ) ) {
        if( ctx->lthash_memo ) fd_lthash_memo_insert( ctx->lthash_memo, ctx->accdb, &post_ro, h_post );
        if( FD_UNLIKELY( ctx->lthash_tree_verify ) ) lthash_verify( &post_ro, h_post );
        fd_accdb_release( ctx->accdb, 1UL, &post_ro );
        if( FD_UNLIKELY( ctx->lthash_tree_verify ) ) {
          fd_acc_t pre_ro;
          fd_accdb_acquire( ctx->accdb, bank->parent_accdb_fork_id, 1UL, &pk, &wr, &pre_ro );
          lthash_verify( &pre_ro, h_pre );
          fd_accdb_release( ctx->accdb, 1UL, &pre_ro );
        }
        fd_lthash_add( sub_sum, h_pre  );
        fd_lthash_add( add_sum, h_post );
        ctx->metrics.lthash_remembered_cnt++;
        ctx->metrics.lthash_hashed_cnt++;
        ctx->metrics.lthash_hashed_bytes += chunks<<10;
        fd_wavestate_dirty_entry_release( ctx->accdb, d );
        return;
      }
      fd_accdb_release( ctx->accdb, 1UL, &post_ro );
    }
  }

  /* Two-bracket path: Bracket 1 handles pre (parent_fork or pinned
     base_line) and seeds the CV tree on a cold miss; Bracket 2 handles
     post (cur_fork or pinned rec->line) and reuses pre's CV tree so
     even a cold miss hashes only N+k chunks instead of 2N. */
  fd_lthash_value_t     h_pre[ 1 ];
  fd_lthash_tree_acct_t pre_meta = { 0 };
  int                   have_pre = 0;

  if( d->base_lamports ) {
    if( pre_pinned ) {
      pre_meta = (fd_lthash_tree_acct_t){
        .pubkey     = rec->key,
        .owner      = d->base_owner,
        .data       = d->base_data_len ? fd_wavestate_line_data( ctx->accdb, d->base_line ) : NULL,
        .data_len   = d->base_data_len,
        .lamports   = d->base_lamports,
        .executable = d->base_executable,
        .line       = FD_ACCDB_ACC_VERSION_LINE_NULL,
        .line_seq   = 0UL,
      };
      if( pre_meta.data_len && fd_wavestate_line_version( ctx->accdb, d->base_line, &pre_meta.line_seq ) ) {
        pre_meta.line = d->base_line;
      }
      ulong c_pre = 0UL;
      if( pre_meta.data_len>=FD_LTHASH_TREE_CACHE_CV_DATA_MIN &&
          fd_lthash_tree_cache_cv_seed( ctx->lthash_trees, &pre_meta, h_pre, &c_pre ) ) {
        ctx->metrics.lthash_hashed_cnt++;
        ctx->metrics.lthash_hashed_bytes += c_pre<<10;
      } else {
        fd_hashes_account_lthash_simple( pre_meta.pubkey, pre_meta.owner, pre_meta.lamports, pre_meta.executable, pre_meta.data, pre_meta.data_len, h_pre );
        ctx->metrics.lthash_hashed_cnt++;
        ctx->metrics.lthash_hashed_bytes += pre_meta.data_len;
      }
      if( FD_UNLIKELY( ctx->lthash_tree_verify ) ) {
        fd_lthash_value_t ref[ 1 ];
        fd_hashes_account_lthash_simple( pre_meta.pubkey, pre_meta.owner, pre_meta.lamports, pre_meta.executable, pre_meta.data, pre_meta.data_len, ref );
        FD_TEST( fd_lthash_eq( h_pre, ref ) );
      }
      have_pre = 1;
    } else {
      uchar const * pk = rec->key;
      int           wr = 0;
      fd_acc_t      pre_ro;
      fd_accdb_acquire( ctx->accdb, bank->parent_accdb_fork_id, 1UL, &pk, &wr, &pre_ro );
      if( FD_LIKELY( pre_ro.lamports ) ) {
        pre_meta = (fd_lthash_tree_acct_t){
          .pubkey     = rec->key,
          .owner      = d->base_owner,
          .data       = pre_ro.data,
          .data_len   = pre_ro.data_len,
          .lamports   = pre_ro.lamports,
          .executable = pre_ro.executable,
          .line       = FD_ACCDB_ACC_VERSION_LINE_NULL,
          .line_seq   = 0UL,
        };
        fd_accdb_acc_version( ctx->accdb, &pre_ro, &pre_meta.line, &pre_meta.line_seq );
        int memo_hit = ctx->lthash_memo && fd_lthash_memo_query( ctx->lthash_memo, ctx->accdb, &pre_ro, h_pre );
        if( memo_hit ) {
          ctx->metrics.lthash_remembered_cnt++;
        } else {
          ulong c_pre = 0UL;
          if( pre_meta.data_len>=FD_LTHASH_TREE_CACHE_CV_DATA_MIN &&
              fd_lthash_tree_cache_cv_seed( ctx->lthash_trees, &pre_meta, h_pre, &c_pre ) ) {
            if( ctx->lthash_memo ) fd_lthash_memo_insert( ctx->lthash_memo, ctx->accdb, &pre_ro, h_pre );
            ctx->metrics.lthash_hashed_cnt++;
            ctx->metrics.lthash_hashed_bytes += c_pre<<10;
          } else if( pre_meta.data_len>=FD_LTHASH_TREE_CACHE_DATA_MIN &&
                     fd_lthash_tree_cache_hash( ctx->lthash_trees, pre_ro.pubkey, pre_ro.owner, pre_ro.lamports, pre_ro.executable, pre_ro.data, pre_ro.data_len, h_pre, &c_pre ) ) {
            if( ctx->lthash_memo ) fd_lthash_memo_insert( ctx->lthash_memo, ctx->accdb, &pre_ro, h_pre );
            ctx->metrics.lthash_hashed_cnt++;
            ctx->metrics.lthash_hashed_bytes += c_pre<<10;
          } else {
            fd_hashes_account_lthash_simple( pre_ro.pubkey, pre_ro.owner, pre_ro.lamports, pre_ro.executable, pre_ro.data, pre_ro.data_len, h_pre );
            if( ctx->lthash_memo ) fd_lthash_memo_insert( ctx->lthash_memo, ctx->accdb, &pre_ro, h_pre );
            ctx->metrics.lthash_hashed_cnt++;
            ctx->metrics.lthash_hashed_bytes += pre_ro.data_len;
          }
        }
        if( FD_UNLIKELY( ctx->lthash_tree_verify ) ) {
          fd_lthash_value_t ref[ 1 ];
          fd_hashes_account_lthash_simple( pre_ro.pubkey, pre_ro.owner, pre_ro.lamports, pre_ro.executable, pre_ro.data, pre_ro.data_len, ref );
          FD_TEST( fd_lthash_eq( h_pre, ref ) );
        }
        have_pre = 1;
      }
      fd_accdb_release( ctx->accdb, 1UL, &pre_ro );
      pre_meta.data = NULL; /* no longer held */
    }
    if( have_pre ) fd_lthash_add( sub_sum, h_pre );
  }

  /* Bracket 2: post */
  if( rec->lamports ) {
    fd_acc_t              post_ro;
    int                   post_acq = 0;
    fd_lthash_tree_acct_t post_a;
    if( post_pinned ) {
      post_a = (fd_lthash_tree_acct_t){
        .pubkey     = rec->key,
        .owner      = rec->owner,
        .data       = rec->data_len ? fd_wavestate_line_data( ctx->accdb, rec->line ) : NULL,
        .data_len   = rec->data_len,
        .lamports   = rec->lamports,
        .executable = !!( rec->flags & FD_WAVESTATE_REC_EXECUTABLE ),
        .line       = FD_ACCDB_ACC_VERSION_LINE_NULL,
        .line_seq   = 0UL,
      };
      if( post_a.data_len && fd_wavestate_line_version( ctx->accdb, rec->line, &post_a.line_seq ) ) {
        post_a.line = rec->line;
      }
    } else {
      uchar const * pk = rec->key;
      int           wr = 0;
      fd_accdb_acquire( ctx->accdb, bank->accdb_fork_id, 1UL, &pk, &wr, &post_ro );
      post_acq = 1;
      post_a = (fd_lthash_tree_acct_t){
        .pubkey     = post_ro.pubkey,
        .owner      = post_ro.owner,
        .data       = post_ro.data,
        .data_len   = post_ro.lamports ? post_ro.data_len : 0UL,
        .lamports   = post_ro.lamports,
        .executable = post_ro.executable,
        .line       = FD_ACCDB_ACC_VERSION_LINE_NULL,
        .line_seq   = 0UL,
      };
      if( post_ro.lamports ) fd_accdb_acc_version( ctx->accdb, &post_ro, &post_a.line, &post_a.line_seq );
    }

    if( FD_LIKELY( post_a.lamports ) ) {
      fd_lthash_value_t h_post[ 1 ];
      ulong c_post = 0UL;
      int done = 0;
      if( post_a.data_len>=FD_LTHASH_TREE_CACHE_CV_DATA_MIN ) {
        if( dirty_shift || !have_pre || pre_meta.data!=NULL || post_a.data_len!=pre_meta.data_len ) {
          done = fd_lthash_tree_cache_cv_delta( ctx->lthash_trees,
                                                have_pre ? &pre_meta : NULL,
                                                &post_a, dirty_bits, dirty_shift,
                                                have_pre ? h_pre : NULL,
                                                NULL, h_post, &c_post );
        }
        if( FD_UNLIKELY( !done ) ) {
          done = fd_lthash_tree_cache_cv_seed( ctx->lthash_trees, &post_a, h_post, &c_post );
        }
      }
      if( FD_LIKELY( done ) ) {
        ctx->metrics.lthash_hashed_cnt++;
        ctx->metrics.lthash_hashed_bytes += c_post<<10;
      } else {
        fd_hashes_account_lthash_simple( post_a.pubkey, post_a.owner, post_a.lamports, post_a.executable, post_a.data, post_a.data_len, h_post );
        ctx->metrics.lthash_hashed_cnt++;
        ctx->metrics.lthash_hashed_bytes += post_a.data_len;
      }
      if( FD_UNLIKELY( ctx->lthash_tree_verify ) ) {
        fd_lthash_value_t ref[ 1 ];
        fd_hashes_account_lthash_simple( post_a.pubkey, post_a.owner, post_a.lamports, post_a.executable, post_a.data, post_a.data_len, ref );
        FD_TEST( fd_lthash_eq( h_post, ref ) );
      }
      if( ctx->lthash_memo && post_acq ) fd_lthash_memo_insert( ctx->lthash_memo, ctx->accdb, &post_ro, h_post );
      fd_lthash_add( add_sum, h_post );
    }
    if( post_acq ) fd_accdb_release( ctx->accdb, 1UL, &post_ro );
  }

  fd_wavestate_dirty_entry_release( ctx->accdb, d );
}

/* lthash_delta_slice computes ADD(current) - SUB(baseline) for dirty
   those of the dirty_cnt WaveState entries that this tile gets hold of
   (fd_wavestate_dirty_claim), and returns how many, skipping accounts whose
   end-of-block state equals their pre-block baseline, hashing small
   accounts directly from pinned WaveState lines, incrementally hashing
   >= 4 KiB accounts via versioned CV-only BLAKE3 trees, adopting REC_DIRTY
   records into fd_accdb in parallel, and releasing baseline pins. */

static ulong
lthash_delta_slice( fd_execrp_tile_t *  ctx,
                    fd_bank_t const *   bank,
                    ulong               dirty_cnt,
                    fd_lthash_value_t * sum ) {
  fd_wavestate_t *       ws = ctx->ws;
  fd_wavestate_dirty_t * dl = fd_wavestate_dirty( ws );

  fd_lthash_value_t sub_sum[ 1 ];
  fd_lthash_value_t add_sum[ 1 ];
  fd_lthash_zero( sub_sum );
  fd_lthash_zero( add_sum );

  fd_acct_addr_t sub_fb[ LTHASH_ACQUIRE_MAX ];
  fd_acct_addr_t add_fb[ LTHASH_ACQUIRE_MAX ];
  ulong          chg   [ FD_WAVESTATE_BATCH_MAX ];
  ulong          cv_chg[ FD_WAVESTATE_BATCH_MAX ];
  ulong          same  [ FD_WAVESTATE_BATCH_MAX ];

  ulong done_cnt = 0UL;
  ulong base_k;
  ulong end_k;
  while( fd_wavestate_dirty_claim( ws, dirty_cnt, &base_k, &end_k ) ) {
    done_cnt += end_k-base_k;
    ulong chg_cnt    = 0UL;
    ulong cv_chg_cnt = 0UL;
    ulong same_cnt   = 0UL;
    fd_wavestate_dirty_prefetch( ctx->accdb, base_k, end_k );

    for( ulong k=base_k; k<end_k; k++ ) {
      if( fd_wavestate_dirty_entry_is_unchanged( ctx->accdb, &dl[ k ] ) ) {
        same[ same_cnt++ ] = k;
      } else {
        fd_wavestate_dirty_t const * d   = &dl[ k ];
        fd_wavestate_rec_t const *   rec = fd_wavestate_rec( ws, d->rec );
        int is_large     = ( d->base_lamports && d->base_data_len>=FD_LTHASH_TREE_CACHE_DATA_MIN ) ||
                           ( rec->lamports    && rec->data_len   >=FD_LTHASH_TREE_CACHE_DATA_MIN );
        int is_med_delta = d->base_lamports && rec->lamports &&
                           d->base_data_len==rec->data_len &&
                           rec->data_len>=FD_LTHASH_TREE_CACHE_CV_DATA_MIN;
        if( FD_UNLIKELY( ctx->lthash_trees && ( is_large || is_med_delta ) ) ) {
          cv_chg[ cv_chg_cnt++ ] = k;
        } else {
          chg[ chg_cnt++ ] = k;
        }
      }
    }
    if( same_cnt ) fd_wavestate_dirty_store( ctx->accdb, bank->accdb_fork_id, same, same_cnt );
    fd_wavestate_metrics( ctx->accdb )->delta_skipped += same_cnt;
    if( !chg_cnt && !cv_chg_cnt ) continue;

    /* Pass 1: SUB pre-block baselines (small/medium < 4 KiB) */
    if( FD_LIKELY( chg_cnt ) ) {
      ulong sub_fb_cnt = 0UL;
      for( ulong c=0UL; c<chg_cnt; c++ ) {
        fd_wavestate_dirty_t const * d   = &dl[ chg[ c ] ];
        fd_wavestate_rec_t const *   rec = fd_wavestate_rec( ws, d->rec );
        if( FD_UNLIKELY( !d->base_lamports ) ) continue;
        /* A baseline that has moved is not in the parent fork any more */
        if( FD_LIKELY( ( d->base_data_len<=LTHASH_SMALL_MAX || d->folded ) && ( !d->base_data_len || d->base_line!=FD_WAVESTATE_REC_NOLINE ) ) ) {
          uchar const * data = d->base_data_len ? fd_wavestate_line_data( ctx->accdb, d->base_line ) : NULL;
          fd_lthash_adder_push_solana_account( ctx->lthash_adder, sub_sum, rec->key, data, d->base_data_len, d->base_lamports, d->base_executable, d->base_owner );
          ctx->metrics.lthash_hashed_cnt++;
          ctx->metrics.lthash_hashed_bytes += d->base_data_len;
        } else {
          fd_memcpy( sub_fb[ sub_fb_cnt++ ].b, rec->key, 32UL );
          if( FD_UNLIKELY( sub_fb_cnt==LTHASH_ACQUIRE_MAX ) ) {
            lthash_batch( ctx, bank->parent_accdb_fork_id, sub_fb, sub_fb_cnt, sub_sum );
            sub_fb_cnt = 0UL;
          }
        }
      }
      if( sub_fb_cnt ) lthash_batch( ctx, bank->parent_accdb_fork_id, sub_fb, sub_fb_cnt, sub_sum );
      fd_lthash_adder_flush( ctx->lthash_adder, sub_sum );

      /* Pass 2: flush REC_DIRTY, release baseline pins, ADD current state */
      ulong add_fb_cnt = 0UL;
      fd_wavestate_dirty_store( ctx->accdb, bank->accdb_fork_id, chg, chg_cnt );
      fd_wavestate_metrics( ctx->accdb )->delta_hashed += chg_cnt;
      for( ulong c=0UL; c<chg_cnt; c++ ) {
        fd_wavestate_rec_t const * rec = fd_wavestate_rec( ws, dl[ chg[ c ] ].rec );
        if( FD_UNLIKELY( !rec->lamports ) ) continue;
        if( FD_LIKELY( rec->data_len<=LTHASH_SMALL_MAX && ( !rec->data_len || rec->line!=FD_WAVESTATE_REC_NOLINE ) ) ) {
          uchar const * data = rec->data_len ? fd_wavestate_line_data( ctx->accdb, rec->line ) : NULL;
          fd_lthash_adder_push_solana_account( ctx->lthash_adder, add_sum, rec->key, data, rec->data_len, rec->lamports, (uchar)!!( rec->flags & FD_WAVESTATE_REC_EXECUTABLE ), rec->owner );
          ctx->metrics.lthash_hashed_cnt++;
          ctx->metrics.lthash_hashed_bytes += rec->data_len;
        } else {
          fd_memcpy( add_fb[ add_fb_cnt++ ].b, rec->key, 32UL );
          if( FD_UNLIKELY( add_fb_cnt==LTHASH_ACQUIRE_MAX ) ) {
            lthash_batch( ctx, bank->accdb_fork_id, add_fb, add_fb_cnt, add_sum );
            add_fb_cnt = 0UL;
          }
        }
      }
      if( add_fb_cnt ) lthash_batch( ctx, bank->accdb_fork_id, add_fb, add_fb_cnt, add_sum );
      fd_lthash_adder_flush( ctx->lthash_adder, add_sum );
    }

    /* Pass 3: incremental dirty-chunk CV-tree delta for >= 4 KiB accounts */
    if( FD_UNLIKELY( cv_chg_cnt ) ) {
      fd_wavestate_metrics( ctx->accdb )->delta_hashed += cv_chg_cnt;
      for( ulong c=0UL; c<cv_chg_cnt; c++ ) {
        lthash_delta_cv_entry( ctx, bank, ws, cv_chg[ c ], sub_sum, add_sum );
      }
    }
  }

  fd_lthash_sub( add_sum, sub_sum );
  *sum = *add_sum;
  return done_cnt;
}

/* An account that nobody has written for this long is hashed before the
   end of the block, about 25 us.  A tile that finds none looks again
   after FOLD_IDLE_TICKS, so as not to take the records' cache lines
   from the tiles that write them all the time. */
#define FOLD_QUIET_TICKS (100000L)
#define FOLD_IDLE_TICKS  ( 40000L)

/* lthash_fold_poll hashes a few accounts that the block has changed,
   while it still executes, see fd_wavestate_fold_take.  A batch is at
   most 16 small accounts or 32 KiB, which takes some 6 us.  Returns 1
   if it did something. */

static int
lthash_fold_poll( fd_execrp_tile_t * ctx,
                  long               now ) {
  if( FD_LIKELY( now<ctx->fold_next ) ) return 0;
  fd_wavestate_fold_t fold[ FD_WAVESTATE_FOLD_MAX ];
  int                 sign = 0;
  ulong               cnt  = fd_wavestate_fold_take( ctx->accdb, now, FOLD_QUIET_TICKS, fold, &sign );
  if( FD_LIKELY( !cnt ) ) {
    ctx->fold_next = now+FOLD_IDLE_TICKS;
    return 0;
  }
  fd_lthash_value_t sum[ 1 ];
  fd_lthash_zero( sum );
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_wavestate_fold_t const * f = &fold[ i ];
    fd_lthash_adder_push_solana_account( ctx->lthash_adder, sum, f->key, f->data, f->data_len, f->lamports, (uchar)!!f->executable, f->owner );
    ctx->metrics.lthash_hashed_bytes += f->data_len;
  }
  fd_lthash_adder_flush( ctx->lthash_adder, sum );
  fd_wavestate_fold_put( ctx->accdb, fold, cnt, sign, sum );
  ctx->metrics.lthash_hashed_cnt += cnt;
  ctx->metrics.lthash_early_cnt  += cnt;
  return 1;
}

static inline void
after_credit( fd_execrp_tile_t *  ctx,
              fd_stem_context_t * stem,
              int *               opt_poll_in,
              int *               charge_busy ) {
  (void)opt_poll_in;
  int release_bank = ctx->bank && FD_VOLATILE_CONST( ctx->bank->state )!=FD_BANK_STATE_REPLAYABLE;
  if( FD_UNLIKELY( !(++ctx->jit_flush_iter & 255UL) || release_bank ) ) fd_vm_trjitt_flush();
  if( FD_UNLIKELY( release_bank ) ) {
    fd_progcache_unhold( ctx->progcache );
    ctx->bank = NULL;
  }
  /* After consecutive empty polls, check background work less often.
     Stem still polls replay on every pass. */
  int idle = stem->caught_up && !stem->sleep;
  if( !idle || !(ctx->jit_flush_iter & 15UL) ) {
    if( FD_UNLIKELY( ctx->fission && fd_exec_fission_tile_poll( ctx->fission ) ) ) *charge_busy = 1;
    else if( FD_LIKELY( ctx->ws && fd_wavestate_work( ctx->accdb ) ) ) *charge_busy = 1;
    else if( FD_LIKELY( ctx->early && fd_exec_early_poll( ctx->early, ctx->runtime, ctx->banks, &ctx->txn_out ) ) ) *charge_busy = 1;
    else if( FD_LIKELY( ctx->ws && lthash_fold_poll( ctx, stem->now ) ) ) *charge_busy = 1;
  }
  if( !fd_startup_gate_idle( ctx->startup_gate, stem->caught_up ) || !idle || *charge_busy ) return;

  /* Give the other hardware thread time only if replay's input is
     still empty. */
  fd_stem_tile_in_t const * in = stem->in;
  if( FD_LIKELY( fd_seq_lt( fd_frag_meta_seq_query( in->mline ), in->seq ) ) ) {
    for( uint i=0U; i<16U; i++ ) FD_SPIN_PAUSE();
  }
}

static inline int
returnable_frag( fd_execrp_tile_t *  ctx,
                 ulong               in_idx,
                 ulong               seq,
                 ulong               sig,
                 ulong               chunk,
                 ulong               sz,
                 ulong               ctl FD_PARAM_UNUSED,
                 ulong               tsorig FD_PARAM_UNUSED,
                 ulong               tspub,
                 fd_stem_context_t * stem ) {
  FD_TEST( (sig&0xFFFFFFFFUL)==ctx->tile_idx );

  FD_MGAUGE_SET( EXECRP, IS_PROCESSING, 1UL );

  if( FD_LIKELY( in_idx==ctx->replay_in->idx ) ) {
    if( FD_UNLIKELY( chunk < ctx->replay_in->chunk0 || chunk > ctx->replay_in->wmark ) ) {
      FD_LOG_ERR(( "chunk %lu %lu corrupt, not in range [%lu,%lu]", chunk, sz, ctx->replay_in->chunk0, ctx->replay_in->wmark ));
    }
    long task_start = fd_tickcount();
    switch( sig>>32 ) {
      case FD_EXECRP_TT_TXN_EXEC: {
        fd_execrp_txn_exec_msg_t const * msg = fd_chunk_to_laddr_const( ctx->replay_in->mem, chunk );
        ctx->bank = fd_banks_bank_query( ctx->banks, msg->bank_idx );
        FD_TEST( ctx->bank );
        ctx->dispatch_time_comp = tspub;
        execute_chain( ctx, stem );
        break;
      }
      case FD_EXECRP_TT_TXN_SIGVERIFY: {
        fd_execrp_txn_sigverify_msg_t * msg = fd_chunk_to_laddr( ctx->replay_in->mem, chunk );
        FD_CHECK_CRIT( msg->cnt && msg->cnt<=FD_EXECRP_SIGVERIFY_SIG_PARA, "invalid sigverify batch" );

        fd_txn_p_t const * txns [ FD_EXECRP_SIGVERIFY_SIG_PARA ];
        fd_txn_memo_ref_t  memos[ FD_EXECRP_SIGVERIFY_SIG_PARA ];
        fd_execrp_task_done_msg_t * out_msg = fd_chunk_to_laddr( ctx->execrp_replay_out->mem, ctx->execrp_replay_out->chunk );
        ulong sig_cnt = 0UL;
        for( ulong i=0UL; i<msg->cnt; i++ ) {
          txns [ i ] = msg->txn+i;
          memos[ i ] = txn_memo_ref( ctx, msg->txn_idx[ i ], msg->memo_seq[ i ] );
          sig_cnt += TXN( txns[ i ] )->signature_cnt;
          out_msg->txn_sigverify->txn_idx[ i ] = msg->txn_idx[ i ];
        }
        FD_CHECK_CRIT( sig_cnt && sig_cnt<=FD_ED25519_VERIFIER_SIG_MAX, "invalid sigverify batch" );
        ctx->metrics.sigverify_cnt += sig_cnt;
        out_msg->bank_idx           = msg->bank_idx;
        out_msg->txn_sigverify->cnt = msg->cnt;
        /* First, since it is soon done, and the turn of these may come
           while their signatures are checked */
        fd_executor_txn_memo_hash( txns, memos, msg->cnt );
        out_msg->txn_sigverify->err = fd_executor_txn_verify( ctx->verifier, txns, msg->cnt )!=FD_RUNTIME_EXECUTE_SUCCESS;
        fd_stem_publish( stem, ctx->execrp_replay_out->idx, (FD_EXECRP_TT_TXN_SIGVERIFY<<32)|ctx->tile_idx, ctx->execrp_replay_out->chunk, sizeof(*out_msg), 0UL, 0UL, 0UL );
        ctx->execrp_replay_out->chunk = fd_dcache_compact_next( ctx->execrp_replay_out->chunk, sizeof(*out_msg), ctx->execrp_replay_out->chunk0, ctx->execrp_replay_out->wmark );
        break;
      }
      case FD_EXECRP_TT_POH_HASH: {
        fd_execrp_poh_hash_msg_t * msg = fd_chunk_to_laddr( ctx->replay_in->mem, chunk );
        fd_execrp_task_done_msg_t * out_msg = fd_chunk_to_laddr( ctx->execrp_replay_out->mem, ctx->execrp_replay_out->chunk );
        FD_CHECK_CRIT( msg->cnt && msg->cnt<=FD_EXECRP_POH_PARA && msg->hashcnt<=1UL, "invalid poh batch" );
        out_msg->bank_idx      = msg->bank_idx;
        out_msg->poh_hash->cnt = msg->cnt;
        ctx->metrics.poh_hash_cnt += msg->hashcnt*msg->cnt;
        for( ulong i=0UL; i<msg->cnt; i++ ) {
          if( msg->hashcnt ) fd_sha256_hash( msg->hash+i, sizeof(fd_hash_t), out_msg->poh_hash->hash+i );
          else               out_msg->poh_hash->hash[ i ] = msg->hash[ i ];
        }
        fd_stem_publish( stem, ctx->execrp_replay_out->idx, (FD_EXECRP_TT_POH_HASH<<32)|ctx->tile_idx, ctx->execrp_replay_out->chunk, sizeof(*out_msg), 0UL, 0UL, 0UL );
        ctx->execrp_replay_out->chunk = fd_dcache_compact_next( ctx->execrp_replay_out->chunk, sizeof(*out_msg), ctx->execrp_replay_out->chunk0, ctx->execrp_replay_out->wmark );
        break;
      }
      case FD_EXECRP_TT_CERT_VERIFY: {
        fd_execrp_cert_verify_msg_t * msg             = fd_chunk_to_laddr( ctx->replay_in->mem, chunk );
        ulong                         stakes_bank_idx = msg->has_stakes_bank ? msg->stakes_bank_idx : msg->bank_idx;
        fd_bank_t const *             stakes_bank     = fd_banks_bank_query( ctx->banks, stakes_bank_idx );
        FD_TEST( stakes_bank );
        fd_execrp_task_done_msg_t * out_msg = fd_chunk_to_laddr( ctx->execrp_replay_out->mem, ctx->execrp_replay_out->chunk );
        out_msg->bank_idx                     = msg->bank_idx;
        out_msg->cert_verify->stakes_bank_idx = msg->stakes_bank_idx;
        out_msg->cert_verify->has_stakes_bank = msg->has_stakes_bank;
        out_msg->cert_verify->err             = !!fd_alpenglow_cert_verify( stakes_bank, msg->cert, msg->tag, msg->quorum, msg->shred_version, NULL, msg->has_hm ? &msg->hm : NULL, &out_msg->cert_verify->hm );
        out_msg->cert_verify->has_hm = !msg->has_hm && !out_msg->cert_verify->err; /* hashed here */
        fd_stem_publish( stem, ctx->execrp_replay_out->idx, (FD_EXECRP_TT_CERT_VERIFY<<32)|ctx->tile_idx, ctx->execrp_replay_out->chunk, sizeof(*out_msg), 0UL, 0UL, 0UL );
        ctx->execrp_replay_out->chunk = fd_dcache_compact_next( ctx->execrp_replay_out->chunk, sizeof(*out_msg), ctx->execrp_replay_out->chunk0, ctx->execrp_replay_out->wmark );
        break;
      }
      case FD_EXECRP_TT_REWARDS: {
        fd_execrp_rewards_msg_t const * msg  = fd_chunk_to_laddr_const( ctx->replay_in->mem, chunk );
        fd_bank_t *                     bank = fd_banks_bank_query( ctx->banks, msg->bank_idx );
        FD_TEST( bank );
        FD_CHECK_CRIT( msg->slice_cnt && msg->slice_idx<msg->slice_cnt, "invalid rewards slice" );
        fd_execrp_task_done_msg_t * out_msg = fd_chunk_to_laddr( ctx->execrp_replay_out->mem, ctx->execrp_replay_out->chunk );
        out_msg->bank_idx                = msg->bank_idx;
        out_msg->rewards->leader_credits = 0UL;
        fd_lthash_zero( &ctx->result->lthash );
        out_msg->rewards->err = !!fd_alpenglow_rewards_apply_worker( bank, ctx->accdb, ctx->footer_cache, &msg->plan, msg->slice_idx, msg->slice_cnt, &ctx->result->lthash, &out_msg->rewards->leader_credits );
        fd_stem_publish( stem, ctx->execrp_replay_out->idx, (FD_EXECRP_TT_REWARDS<<32)|ctx->tile_idx, ctx->execrp_replay_out->chunk, sizeof(*out_msg), 0UL, 0UL, 0UL );
        ctx->execrp_replay_out->chunk = fd_dcache_compact_next( ctx->execrp_replay_out->chunk, sizeof(*out_msg), ctx->execrp_replay_out->chunk0, ctx->execrp_replay_out->wmark );
        break;
      }
      case FD_EXECRP_TT_LTHASH_SUB:
      case FD_EXECRP_TT_LTHASH_ADD: {
        /* Hash and sum.  Replay will fold the sum into the bank. */
        long  tick_start = fd_tickcount();
        ulong kind       = sig>>32;
        fd_execrp_lthash_msg_t * msg = fd_chunk_to_laddr( ctx->replay_in->mem, chunk );
        fd_bank_t * bank = fd_banks_bank_query( ctx->banks, msg->bank_idx );
        FD_TEST( bank );
        fd_execrp_task_done_msg_t * out_msg = fd_chunk_to_laddr( ctx->execrp_replay_out->mem, ctx->execrp_replay_out->chunk );
        out_msg->bank_idx    = msg->bank_idx;
        fd_lthash_value_t * sum = &ctx->result->lthash;
        fd_lthash_zero( sum );
        if( FD_LIKELY( kind==FD_EXECRP_TT_LTHASH_ADD && msg->cnt==0UL ) ) {
          FD_CHECK_CRIT( ctx->ws && msg->dirty_cnt, "invalid wavestate lthash delta slice" );
          out_msg->lthash->cnt = lthash_delta_slice( ctx, bank, (ulong)msg->dirty_cnt, sum );
        } else {
          FD_CHECK_CRIT( msg->cnt && msg->cnt<=FD_EXECRP_LTHASH_BATCH_MAX, "invalid lthash batch" );
          fd_accdb_fork_id_t fork_id = kind==FD_EXECRP_TT_LTHASH_SUB ? bank->parent_accdb_fork_id : bank->accdb_fork_id;
          FD_TEST( fork_id.val!=USHORT_MAX );
          out_msg->lthash->cnt = msg->cnt;
          for( ulong i=0UL; i<msg->cnt; i+=LTHASH_ACQUIRE_MAX ) {
            lthash_batch( ctx, fork_id, msg->acct+i, fd_ulong_min( msg->cnt-i, LTHASH_ACQUIRE_MAX ), sum );
          }
          fd_lthash_adder_flush( ctx->lthash_adder, sum );
        }
        out_msg->lthash->slot       = bank->f.slot;
        out_msg->lthash->tick_start = tick_start;
        out_msg->lthash->tick_end   = fd_tickcount();
        fd_stem_publish( stem, ctx->execrp_replay_out->idx, (kind<<32)|ctx->tile_idx, ctx->execrp_replay_out->chunk, sizeof(*out_msg), 0UL, 0UL, 0UL );
        ctx->execrp_replay_out->chunk = fd_dcache_compact_next( ctx->execrp_replay_out->chunk, sizeof(*out_msg), ctx->execrp_replay_out->chunk0, ctx->execrp_replay_out->wmark );
        break;
      }
      default: FD_LOG_CRIT(( "unexpected signature %lu", sig ));
    }
    ctx->metrics.task_cnt  [ (sig>>32)-1UL ]++;
    ctx->metrics.task_ticks[ (sig>>32)-1UL ] += (ulong)( fd_tickcount()-task_start );
  } else FD_LOG_CRIT(( "invalid in_idx %lu", in_idx ));

  FD_MGAUGE_SET( EXECRP, IS_PROCESSING, 0UL );

  fd_stem_credit_return( stem, in_idx, seq+1UL );
  return 0;
}

extern FD_TL int fd_wksp_oom_silent;

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  (void)fd_vote_queue_verify(); /* cache the setting before the sandbox clears the environment */
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_execrp_tile_t * ctx = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_execrp_tile_t), sizeof(fd_execrp_tile_t) );
  ctx->lthash_tree_verify = fd_ed_env_verify( "EMBERDANCER_VERIFY_LTHASH_TREE" );
  FD_TEST( fd_rng_secure( &ctx->ed25519_cache_seed, sizeof(ulong) ) );

  fd_jit_attach( topo );
  if( !fd_pod_query_int( topo->props, "emberdancer.online_specialize", 0 ) ) {
    fd_vm_trjitt_set_online_specialize( 0 );
  }
  fd_exec_conveyor_set_token_fastpath( fd_pod_query_int( topo->props, "emberdancer.token_cpi_fastpath", 0 ) );
  if( FD_UNLIKELY( fd_pod_query_int( topo->props, "emberdancer.verify", 0 ) || fd_ed_env_verify( NULL ) ) ) {
    fd_exec_conveyor_set_verify_token_fastpath( 1 );
    fd_vm_pda_cache_set_verify( 1 );
    fd_vm_trjitt_set_verify_region_mem( 1 );
    fd_vm_trjitt_set_verify_specialize( 1 );
    fd_executor_set_verify_memo( 1 );
  }

  ctx->early = NULL;
  ulong early_obj_id = fd_pod_query_ulong( topo->props, "exec_early", ULONG_MAX );
  if( FD_LIKELY( early_obj_id!=ULONG_MAX ) ) {
    ctx->early = fd_exec_early_tile_new( fd_exec_early_join( fd_topo_obj_laddr( topo, early_obj_id ) ), tile->kind_id );
    if( FD_UNLIKELY( !ctx->early ) ) FD_LOG_ERR(( "no address space for early runs" ));
  }

  ctx->ws       = NULL;
  ctx->ws_stage = NULL;
  ulong ws_obj_id = fd_pod_query_ulong( topo->props, "wavestate", ULONG_MAX );
  if( FD_LIKELY( ws_obj_id!=ULONG_MAX ) ) {
    ctx->ws = fd_wavestate_join( fd_topo_obj_laddr( topo, ws_obj_id ) );
    FD_TEST( ctx->ws );
    ctx->ws_stage = mmap( NULL, FD_WAVESTATE_STAGE_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
    FD_TEST( ctx->ws_stage!=MAP_FAILED );
  }

  ctx->fission = NULL;
  void * code;
  fd_exec_fission_shm_t * fission_shm = fd_fission_attach( topo, tile, &code );
  if( FD_UNLIKELY( fission_shm ) ) {
    ctx->fission = fd_exec_fission_tile_new( fission_shm, fd_pod_query_cstr( topo->props, "jit.lib", NULL ), tile->kind_id, fd_pod_query_int( topo->props, "fission_verify", 0 ) );
    if( FD_UNLIKELY( !ctx->fission ) ) FD_LOG_ERR(( "[development.emberdancer.kept_paths] does not work with this library" ));
  }
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  void * scratch = fd_topo_obj_laddr( topo, tile->tile_obj_id );

  FD_SCRATCH_ALLOC_INIT( l, scratch );
  fd_execrp_tile_t * ctx    = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_execrp_tile_t),    sizeof(fd_execrp_tile_t)                             );
  void * _txncache          = FD_SCRATCH_ALLOC_APPEND( l, fd_txncache_align(),          fd_txncache_footprint( tile->execrp.max_live_slots ) );
  void * _accdb             = FD_SCRATCH_ALLOC_APPEND( l, fd_accdb_align(),             fd_accdb_footprint( tile->execrp.max_live_slots, 0 )    );
  uchar * pc_scratch        = FD_SCRATCH_ALLOC_APPEND( l, FD_PROGCACHE_SCRATCH_ALIGN,   FD_PROGCACHE_SCRATCH_FOOTPRINT                       );
  void * _verifier          = FD_SCRATCH_ALLOC_APPEND( l, fd_ed25519_verifier_align(),  fd_ed25519_verifier_footprint( FD_ED25519_VERIFIER_TXN_CACHE ) );
  void * _bpf_frames        = FD_SCRATCH_ALLOC_APPEND( l, fd_bpf_frames_align(),        fd_bpf_frames_footprint()                            );

  void * _capture_ctx = NULL;
  if( FD_UNLIKELY( strlen( tile->execrp.solcap_capture ) ) ) {
    _capture_ctx            = FD_SCRATCH_ALLOC_APPEND( l, fd_capture_ctx_align(),       fd_capture_ctx_footprint()                           );
  }

  void * _dump_proto_ctx = NULL;
  void * _txn_dump_ctx = NULL;
  void * _dumping = NULL;
  if( FD_UNLIKELY( strlen( tile->execrp.dump_proto_dir ) ) ) {
    _dump_proto_ctx         = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_dump_proto_ctx_t), sizeof(fd_dump_proto_ctx_t)                          );
    _txn_dump_ctx           = FD_SCRATCH_ALLOC_APPEND( l, fd_txn_dump_context_align(),  fd_txn_dump_context_footprint()                      );
    if( FD_UNLIKELY( tile->execrp.dump_instr_to_pb || tile->execrp.dump_syscall_to_pb || tile->execrp.dump_txn_to_pb ) ) {
      _dumping              = FD_SCRATCH_ALLOC_APPEND( l, FD_SPAD_ALIGN,                FD_SPAD_FOOTPRINT( 1UL<<28UL )                       );
    }
  }

  ctx->verifier = fd_ed25519_verifier_join( fd_ed25519_verifier_new( _verifier, FD_ED25519_VERIFIER_TXN_CACHE, ctx->ed25519_cache_seed ) );
  FD_TEST( ctx->verifier );

  ulong footer_cache_obj_id = fd_pod_query_ulong( topo->props, "footer_cache", ULONG_MAX );
  ctx->footer_cache = footer_cache_obj_id!=ULONG_MAX ? fd_footer_cache_join( fd_topo_obj_laddr( topo, footer_cache_obj_id ) ) : NULL;
  FD_TEST( footer_cache_obj_id==ULONG_MAX || ctx->footer_cache );

  ctx->txn_in.bundle.is_bundle = 0;
  ctx->txn_in.resolved_alt     = NULL;
  ctx->txn_in.memo             = (fd_txn_memo_ref_t){0};
  ctx->tile_idx = tile->kind_id;
  ctx->jit_flush_iter = 0UL;

  ulong banks_obj_id = fd_pod_queryf_ulong( topo->props, ULONG_MAX, "banks" );
  FD_TEST( banks_obj_id!=ULONG_MAX );

  ctx->banks = fd_banks_join( fd_topo_obj_laddr( topo, banks_obj_id ) );
  FD_TEST( ctx->banks );

  ulong result_obj_id = fd_pod_query_ulong( topo->props, "execrp_result", ULONG_MAX );
  FD_TEST( result_obj_id!=ULONG_MAX );
  ctx->result = (fd_execrp_result_t *)fd_topo_obj_laddr( topo, result_obj_id )+tile->kind_id;

  ulong chain_obj_id = fd_pod_query_ulong( topo->props, "execrp_chain", ULONG_MAX );
  FD_TEST( chain_obj_id!=ULONG_MAX );
  ctx->chain = (fd_execrp_chain_t *)fd_topo_obj_laddr( topo, chain_obj_id )+tile->kind_id;

  ctx->txn_memo     = NULL;
  ctx->txn_memo_cnt = 0UL;
  ulong txn_memo_obj_id = fd_pod_query_ulong( topo->props, "txn_memo", ULONG_MAX );
  if( FD_LIKELY( txn_memo_obj_id!=ULONG_MAX ) ) {
    ctx->txn_memo     = fd_topo_obj_laddr( topo, txn_memo_obj_id );
    ctx->txn_memo_cnt = fd_pod_queryf_ulong( topo->props, 0UL, "obj.%lu.txn_max", txn_memo_obj_id );
    FD_TEST( ctx->txn_memo_cnt );
    if( FD_LIKELY( ctx->early ) ) fd_exec_early_tile_set_memo( ctx->early, ctx->txn_memo, ctx->txn_memo_cnt );
  }

  ulong signer_cache_obj_id = fd_pod_query_ulong( topo->props, "signer_cache", ULONG_MAX );
  if( FD_LIKELY( signer_cache_obj_id!=ULONG_MAX ) ) FD_TEST( fd_ed25519_verifier_attach_lanes( ctx->verifier, fd_topo_obj_laddr( topo, signer_cache_obj_id ) ) );

  ulong lthash_memo_obj_id = fd_pod_query_ulong( topo->props, "lthash_memo", ULONG_MAX );
  ctx->lthash_memo = NULL;
  FD_TEST( fd_lthash_adder_new( ctx->lthash_adder ) );
  ctx->fold_next = 0L;
  if( FD_LIKELY( lthash_memo_obj_id!=ULONG_MAX ) ) FD_TEST( (ctx->lthash_memo = fd_lthash_memo_join( fd_topo_obj_laddr( topo, lthash_memo_obj_id ) )) );

  ulong lthash_trees_obj_id = fd_pod_query_ulong( topo->props, "lthash_trees", ULONG_MAX );
  ctx->lthash_trees = NULL;
  if( FD_LIKELY( lthash_trees_obj_id!=ULONG_MAX ) ) FD_TEST( (ctx->lthash_trees = fd_lthash_tree_cache_join( fd_topo_obj_laddr( topo, lthash_trees_obj_id ) )) );

  ulong pda_cache_obj_id = fd_pod_query_ulong( topo->props, "pda_cache", ULONG_MAX );
  if( FD_LIKELY( pda_cache_obj_id!=ULONG_MAX ) ) FD_TEST( !fd_vm_pda_shared_attach( fd_topo_obj_laddr( topo, pda_cache_obj_id ) ) );

  FD_TEST( fd_progcache_join( ctx->progcache, fd_topo_obj_laddr( topo, tile->execrp.progcache_obj_id ), pc_scratch, FD_PROGCACHE_SCRATCH_FOOTPRINT ) );
  FD_TEST( (ctx->bpf_frames = fd_bpf_frames_join( _bpf_frames, fd_topo_obj_laddr( topo, tile->execrp.bpf_frames_obj_id ) )) );

  void * _txncache_shmem = fd_topo_obj_laddr( topo, tile->execrp.txncache_obj_id );
  fd_txncache_shmem_t * txncache_shmem = fd_txncache_shmem_join( _txncache_shmem );
  FD_TEST( txncache_shmem );
  ctx->txncache = fd_txncache_join( fd_txncache_new( _txncache, txncache_shmem, FD_TXNCACHE_FD ) );
  FD_TEST( ctx->txncache );
  fd_txncache_join_metrics_t * txncache_metrics = fd_txncache_join_metrics( ctx->txncache );
  fd_histf_join( fd_metrics_histf_new_ns( txncache_metrics->query_ticks,  FD_MHIST_EDGES_NS( EXECRP, TXNCACHE_QUERY_DURATION_NANOS  ) ) );
  fd_histf_join( fd_metrics_histf_new_ns( txncache_metrics->insert_ticks, FD_MHIST_EDGES_NS( EXECRP, TXNCACHE_INSERT_DURATION_NANOS ) ) );

  void * _accdb_shmem = fd_topo_obj_laddr( topo, tile->execrp.accdb_obj_id );
  fd_accdb_shmem_t * accdb_shmem = fd_accdb_shmem_join( _accdb_shmem );
  FD_TEST( accdb_shmem );
  fd_sleep_t * accdb_sleep = topo->sleep_obj_id!=ULONG_MAX ? fd_sleep_join( fd_topo_obj_laddr( topo, topo->sleep_obj_id ) ) : NULL;
  ctx->accdb = fd_accdb_join( fd_accdb_new( _accdb, accdb_shmem, FD_ACCDB_FD_RW, 0UL, NULL, accdb_sleep, fd_topo_find_tile( topo, "accdb", 0UL ), 0 ) );
  FD_TEST( ctx->accdb );
  if( FD_LIKELY( ctx->ws ) ) {
    fd_wavestate_attach( ctx->accdb, ctx->ws );
    ulong wit_id = fd_pod_query_ulong( topo->props, "zk_execwit", ULONG_MAX );
    if( wit_id!=ULONG_MAX ) fd_zk_execwit_attach( fd_topo_obj_laddr( topo, wit_id ) );
    fd_wavestate_set_stage( ctx->accdb, ctx->ws_stage, 0 );
  }

  /* First find and setup the in-link from replay to exec. */
  ctx->replay_in->idx = fd_topo_find_tile_in_link( topo, tile, "replay_execrp", ctx->tile_idx );
  FD_TEST( ctx->replay_in->idx!=ULONG_MAX );
  fd_topo_link_t const * replay_in_link = &topo->links[ tile->in_link_id[ ctx->replay_in->idx ] ];
  ctx->replay_in->mem    = topo->workspaces[ topo->objs[ replay_in_link->dcache_obj_id ].wksp_id ].wksp;
  ctx->replay_in->chunk0 = fd_dcache_compact_chunk0( ctx->replay_in->mem, replay_in_link->dcache );
  ctx->replay_in->wmark  = fd_dcache_compact_wmark( ctx->replay_in->mem, replay_in_link->dcache, replay_in_link->mtu );
  ctx->replay_in->chunk  = ctx->replay_in->chunk0;

  ctx->execrp_replay_out->idx = fd_topo_find_tile_out_link( topo, tile, "execrp_replay", ctx->tile_idx );
  if( FD_LIKELY( ctx->execrp_replay_out->idx!=ULONG_MAX ) ) {
    fd_topo_link_t const * execrp_replay_link = &topo->links[ tile->out_link_id[ ctx->execrp_replay_out->idx ] ];
    ctx->execrp_replay_out->mem    = topo->workspaces[ topo->objs[ execrp_replay_link->dcache_obj_id ].wksp_id ].wksp;
    ctx->execrp_replay_out->chunk0 = fd_dcache_compact_chunk0( ctx->execrp_replay_out->mem, execrp_replay_link->dcache );
    ctx->execrp_replay_out->wmark  = fd_dcache_compact_wmark( ctx->execrp_replay_out->mem, execrp_replay_link->dcache, execrp_replay_link->mtu );
    ctx->execrp_replay_out->chunk  = ctx->execrp_replay_out->chunk0;
  }

  ctx->capture_ctx = NULL;
  if( FD_UNLIKELY( strlen( tile->execrp.solcap_capture ) ) ) {
    ctx->capture_ctx = fd_capture_ctx_join( fd_capture_ctx_new( _capture_ctx ) );
    ctx->capture_ctx->solcap_start_slot = tile->execrp.capture_start_slot;

    ulong tile_idx = tile->kind_id;
    ulong idx = fd_topo_find_tile_out_link( topo, tile, "cap_execrp", tile_idx );
    FD_TEST( idx!=ULONG_MAX );

    fd_topo_link_t const * link = &topo->links[ tile->out_link_id[ idx ] ];
    fd_capture_link_buf_t * cap_execrp_out = ctx->cap_execrp_out;
    cap_execrp_out->base.vt = &fd_capture_link_buf_vt;
    cap_execrp_out->idx     = idx;
    cap_execrp_out->mem     = topo->workspaces[ topo->objs[ link->dcache_obj_id ].wksp_id ].wksp;
    cap_execrp_out->chunk0  = fd_dcache_compact_chunk0( cap_execrp_out->mem, link->dcache );
    cap_execrp_out->wmark   = fd_dcache_compact_wmark( cap_execrp_out->mem, link->dcache, link->mtu );
    cap_execrp_out->chunk   = cap_execrp_out->chunk0;
    cap_execrp_out->mcache  = link->mcache;
    cap_execrp_out->depth   = fd_mcache_depth( link->mcache );
    cap_execrp_out->seq     = 0UL;

    ulong consumer_tile_idx = fd_topo_find_tile(topo, "solcap", 0UL);
    fd_topo_tile_t const * consumer_tile = &topo->tiles[ consumer_tile_idx ];
    cap_execrp_out->fseq = NULL;
    for( ulong j = 0UL; j < consumer_tile->in_cnt; j++ ) {
      if( FD_UNLIKELY( consumer_tile->in_link_id[ j ]  == link->id ) ) {
        cap_execrp_out->fseq = fd_fseq_join( fd_topo_obj_laddr( topo, consumer_tile->in_link_fseq_obj_id[ j ] ) );
        FD_TEST( cap_execrp_out->fseq );
        break;
      }
    }

    ctx->capture_ctx->capture_solcap  = 1;
    ctx->capture_ctx->capctx_type.buf = cap_execrp_out;
    ctx->capture_ctx->capture_link    = &cap_execrp_out->base;
  }

  ctx->dump_proto_ctx = NULL;
  if( FD_UNLIKELY( strlen( tile->execrp.dump_proto_dir ) ) ) {
    ctx->dump_proto_ctx = _dump_proto_ctx;

    /* General dumping config */
    ctx->dump_proto_ctx->dump_proto_output_dir = tile->execrp.dump_proto_dir;
    ctx->dump_proto_ctx->dump_proto_start_slot = tile->execrp.capture_start_slot;

    /* Syscall dumping config */
    ctx->dump_proto_ctx->dump_syscall_to_pb       = !!tile->execrp.dump_syscall_to_pb;
    ctx->dump_proto_ctx->dump_syscall_name_filter = tile->execrp.dump_syscall_name_filter;

    /* Instruction dumping config */
    ctx->dump_proto_ctx->dump_instr_to_pb                 = !!tile->execrp.dump_instr_to_pb;
    ctx->dump_proto_ctx->has_dump_instr_program_id_filter = !!strlen(tile->execrp.dump_instr_program_id_filter);
    if( FD_UNLIKELY( ctx->dump_proto_ctx->has_dump_instr_program_id_filter &&
                     !fd_base58_decode_32( tile->execrp.dump_instr_program_id_filter, ctx->dump_proto_ctx->dump_instr_program_id_filter ) ) ) {
      FD_LOG_ERR(( "failed to parse [capture.dump_instr_program_id_filter] %s", tile->execrp.dump_instr_program_id_filter ));
    }

    /* Transaction dumping config */
    ctx->dump_proto_ctx->dump_txn_to_pb      = !!tile->execrp.dump_txn_to_pb;
    ctx->dump_proto_ctx->dump_txn_as_fixture = !!tile->execrp.dump_txn_as_fixture;

    if( FD_UNLIKELY( ctx->dump_proto_ctx->dump_txn_as_fixture && !ctx->dump_proto_ctx->dump_txn_to_pb ) ) {
      FD_LOG_ERR(( "[capture.dump_txn_as_fixture] requires [capture.dump_txn_to_pb] to be enabled" ));
    }
  }

  /* Transaction dump context (for fixture dumping) */
  ctx->txn_dump_ctx = NULL;
  if( FD_UNLIKELY( ctx->dump_proto_ctx && ctx->dump_proto_ctx->dump_txn_to_pb ) ) {
    ctx->txn_dump_ctx = fd_txn_dump_context_join( fd_txn_dump_context_new( _txn_dump_ctx ) );
  }

  ctx->runtime->accdb                    = ctx->accdb;
  ctx->runtime->sysvar_bank_seq          = 0UL;
  ctx->runtime->progcache                = ctx->progcache;
  ctx->runtime->bpf_frames               = ctx->bpf_frames;
  ctx->runtime->status_cache             = ctx->txncache;
  memset( &ctx->runtime->log, 0, sizeof(ctx->runtime->log) );
  ctx->runtime->log.log_collector        = &ctx->log_collector;
  ctx->runtime->log.enable_log_collector = !!fd_runtime_txn_observer;
  ctx->runtime->log.dumping_mem          = _dumping;
  ctx->runtime->log.tracing_mem          = NULL;
  ctx->runtime->log.capture_ctx          = ctx->capture_ctx;
  ctx->runtime->log.dump_proto_ctx       = ctx->dump_proto_ctx;
  ctx->runtime->log.txn_dump_ctx         = ctx->txn_dump_ctx;
  ctx->runtime->fuzz.enabled             = 0;
  ctx->runtime->fuzz.reclaim_accounts    = 0;
  ctx->runtime->accounts.executable_cnt  = 0UL;
  ctx->runtime->accounts.account_cnt     = 0UL;

  memset( &ctx->metrics,          0, sizeof(ctx->metrics)          );
  memset( &ctx->runtime->metrics, 0, sizeof(ctx->runtime->metrics) );

  fd_wksp_oom_silent = 1;

  ulong scratch_top = FD_SCRATCH_ALLOC_FINI( l, scratch_align() );
  if( FD_UNLIKELY( scratch_top > (ulong)scratch + scratch_footprint( tile ) ) )
    FD_LOG_ERR(( "scratch overflow %lu %lu %lu", scratch_top - (ulong)scratch - scratch_footprint( tile ), scratch_top, (ulong)scratch + scratch_footprint( tile ) ));

  fd_startup_gate_init( ctx->startup_gate, topo );
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo FD_PARAM_UNUSED,
                          fd_topo_tile_t const * tile FD_PARAM_UNUSED,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  populate_sock_filter_policy_fd_execrp_tile( out_cnt, out, (uint)fd_log_private_logfile_fd(), (uint)FD_ACCDB_FD_RW, FD_STAKE_DELEGATIONS_FD, FD_VOTE_STAKES_FD, (uint)FD_TXNCACHE_FD );
  return sock_filter_policy_fd_execrp_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo FD_PARAM_UNUSED,
                      fd_topo_tile_t const * tile FD_PARAM_UNUSED,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {

  if( FD_UNLIKELY( out_fds_cnt<6UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));

  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) ) {
    out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  }
  out_fds[ out_cnt++ ] = FD_ACCDB_FD_RW; /* accounts db */
  out_fds[ out_cnt++ ] = FD_STAKE_DELEGATIONS_FD; /* stake delegation disk spill */
  out_fds[ out_cnt++ ] = FD_VOTE_STAKES_FD; /* vote stakes disk spill */
  out_fds[ out_cnt++ ] = FD_TXNCACHE_FD; /* transaction cache spill */

  return out_cnt;
}

/* Each transaction of a chain is answered with a message.  In a capture,
   whose link is not that deep, replay sends them one by one. */
#define STEM_BURST ( ctx->capture_ctx ? 1UL : FD_EXECRP_CHAIN_MAX )

/* replay_execrp credits are returned per frag, so housekeeping only
   needs to keep up with the execrp_replay out link. */
#define STEM_LAZY  (1000000UL)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_execrp_tile_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_execrp_tile_t)

#define STEM_CALLBACK_METRICS_WRITE   metrics_write
#define STEM_CALLBACK_AFTER_CREDIT    after_credit
#define STEM_CALLBACK_RETURNABLE_FRAG returnable_frag

#include "../../disco/stem/fd_stem.c"

static ulong
max_event_sz( fd_topo_tile_t const * tile ) {
  /* execrp emits accdb_partition_added, plus runtime_txn when diffs are on. */
  ulong sz = sizeof(fd_event_accdb_partition_added_t);
  if( tile->execrp.report_runtime_diffs && sizeof(fd_event_runtime_txn_t)>sz ) sz = sizeof(fd_event_runtime_txn_t);
  return sz;
}

fd_topo_run_tile_t fd_tile_execrp = {
  .name                     = "execrp",
  .max_event_sz             = max_event_sz,
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .run                      = stem_run,
};
