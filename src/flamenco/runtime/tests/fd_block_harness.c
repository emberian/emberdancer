#include "../fd_zk_execwit.h"
#include "fd_solfuzz_private.h"
#include "../fd_cost_tracker.h"
#include "../fd_slot_params.h"
#include "fd_txn_harness.h"
#include "../fd_runtime.h"
#include "../fd_exec_gpu.h"
#include "../fd_exec_wave.h"
#include "../fd_exec_opt_vault.h"
#include "../fd_exec_credit.h"
#include "../../vm/syscall/fd_vm_syscall.h"
#include "../fd_zk_sidecar.h"
#include "../fd_runtime_helpers.h"
#include "../fd_system_ids.h"
#include "../fd_runtime_stack_tmpl.h"
#include "../../stakes/fd_stake_types.h"
#include "../program/vote/fd_vote_codec.h"
#include "../sysvar/fd_sysvar_epoch_schedule.h"
#include "../sysvar/fd_sysvar_stake_history.h"
#include "../../progcache/fd_progcache_admin.h"
#include "../../log_collector/fd_log_collector.h"
#include "../../rewards/fd_rewards.h"
#include "../../rewards/fd_stake_rewards.h"
#include "generated/block.pb.h"
#include "../../capture/fd_capture_ctx.h"
#include "../../capture/fd_solcap_writer.h"
#include "../../alpenglow/fd_block_marker_serde.h"
#include <stdio.h>
#include <stdlib.h>

/* Optional real mainnet solcap Alpenglow footer + multi-slot chain replay state
   (activated solely when SOLCAP_FOOTER is present in the environment; zero effect
   on standard solfuzz harness runs). */
static struct {
  int                                  enabled;
  ulong                                slot, cap, sigs;
  fd_hash_t                            hash;
  fd_lthash_value_t                    lt;
  fd_accdb_fork_id_t                   fork;
  fd_exec_test_blockhash_queue_entry_t hashes[ 512 ];
  uint                                 count;
  fd_pubkey_t                          stakes[ 2048 ];
  uint                                 stake_count;
} solcap_chain;

static fd_block_marker_t solcap_marker;
static ushort            solcap_version;
static uint              solcap_validators;
static uchar             solcap_records[ FD_VOTOR_VAT_MAX ][ 121 ];

static void
solcap_before_slot( fd_exec_test_block_bank_t * b ) {
  solcap_chain.enabled = (getenv( "SOLCAP_CHAIN" ) != NULL) || (getenv( "EMBERDANCER_SYNTH_CHAIN" ) != NULL);
  if( !solcap_chain.enabled ) return;
  if( !solcap_chain.slot ) {
    solcap_chain.count = b->blockhash_queue_count;
    FD_TEST( solcap_chain.count && solcap_chain.count <= 512U );
    memcpy( solcap_chain.hashes, b->blockhash_queue,
            solcap_chain.count * sizeof(*solcap_chain.hashes) );
  } else {
    FD_TEST( b->parent_slot == solcap_chain.slot );
    b->capitalization         = solcap_chain.cap;
    b->parent_signature_count = solcap_chain.sigs;
    memcpy( b->parent_bank_hash, &solcap_chain.hash, 32UL );
    memcpy( b->parent_lt_hash,   &solcap_chain.lt,   2048UL );
    b->blockhash_queue       = solcap_chain.hashes;
    b->blockhash_queue_count = solcap_chain.count;
  }
}

static void
solcap_after_slot( fd_bank_t * b ) {
  if( !solcap_chain.enabled ) return;
  solcap_chain.slot = b->f.slot;
  solcap_chain.cap  = b->f.capitalization;
  solcap_chain.sigs = b->f.signature_count;
  solcap_chain.hash = b->f.bank_hash;
  solcap_chain.lt   = b->f.lthash;
  solcap_chain.fork = b->accdb_fork_id;
  memmove( solcap_chain.hashes, solcap_chain.hashes + 1,
           (solcap_chain.count - 1U) * sizeof(*solcap_chain.hashes) );
  fd_exec_test_blockhash_queue_entry_t * h = solcap_chain.hashes + solcap_chain.count - 1U;
  memcpy( h->blockhash, &b->f.poh, 32UL );
  h->lamports_per_signature = b->f.rbh_lamports_per_sig;
}

static void
solcap_read_marker( char const * footer_path ) {
  FILE * f = fopen( footer_path, "rb" );
  ushort n = 0U;
  uchar  raw[ FD_BLOCK_MARKER_SER_MAX ];
  FD_TEST( f && fread( &solcap_version, 2UL, 1UL, f ) == 1UL &&
                fread( &n,              2UL, 1UL, f ) == 1UL );
  FD_TEST( fread( &solcap_validators, 4UL, 1UL, f ) == 1UL &&
           solcap_validators <= FD_VOTOR_VAT_MAX );
  FD_TEST( n <= sizeof(raw) && fread( raw, 1UL, n, f ) == n );
  FD_TEST( !fd_block_marker_de( &solcap_marker, raw, n ) &&
           solcap_marker.kind == FD_BLOCK_MARKER_KIND_FOOTER );
  FD_TEST( fread( solcap_records, 121UL, solcap_validators, f ) == solcap_validators &&
           fgetc( f ) == EOF );
  fclose( f );
}

static uchar const *
solcap_vote_key( uint                i,
                 fd_pubkey_t const * key ) {
  FD_TEST( i < solcap_validators && !memcmp( solcap_records[i], key, 32UL ) );
  return solcap_records[i] + 72UL;
}

/* Templatized leader schedule sort helper functions */
typedef struct {
  fd_pubkey_t pk;
  ulong       sched_pos; /* track original position in sched[] */
} pk_with_pos_t;

#define SORT_NAME        sort_pkpos
#define SORT_KEY_T       pk_with_pos_t
#define SORT_BEFORE(a,b) (memcmp(&(a).pk, &(b).pk, sizeof(fd_pubkey_t))<0)
#include "../../../util/tmpl/fd_sort.c"  /* generates templatized sort_pkpos_*() APIs */

#define SORT_NAME        sort_stake_delegation
#define SORT_KEY_T       fd_exec_test_stake_delegation_t
#define SORT_BEFORE(a,b) (memcmp((a).stake_account, (b).stake_account, sizeof(fd_pubkey_t))<0)
#include "../../../util/tmpl/fd_sort.c"

/* Fixed leader schedule hash seed (same as the Agave harness) */
#define LEADER_SCHEDULE_HASH_SEED 0xDEADFACEUL

/* fd_solfuzz_epoch_credit_is_alpenglow_marker returns 1 if ec is the
   tower->Alpenglow migration sentinel, 0 otherwise.  Protobuf mirror of
   fd_vote_epoch_credits_is_alpenglow_marker(). */

FD_FN_PURE static inline int
fd_solfuzz_epoch_credit_is_alpenglow_marker( fd_exec_test_epoch_credit_t const * ec ) {
  return ec->epoch==ULONG_MAX && ec->credits==ULONG_MAX && ec->prev_credits==ULONG_MAX;
}

static void
fd_solfuzz_block_update_prev_epoch_stakes( fd_vote_stakes_t *                 vote_stakes,
                                           ushort                             vote_stakes_fork_id,
                                           int                                use_t_1,
                                           fd_exec_test_prev_vote_account_t * vote_accounts,
                                           uint                          vote_accounts_cnt ) {
  if( FD_UNLIKELY( !vote_accounts ) ) return;

  for( uint i=0U; i<vote_accounts_cnt; i++ ) {
    fd_pubkey_t vote_pubkey = FD_LOAD( fd_pubkey_t, &vote_accounts[i].address );
    fd_pubkey_t node_pubkey = FD_LOAD( fd_pubkey_t, &vote_accounts[i].node_pubkey );
    ulong       stake       = vote_accounts[i].stake;

    /* v4 stores the rate in basis points; older versions only have a
       percentage byte. */
    ushort commission;
    if( vote_accounts[i].version == FD_EXEC_TEST_VOTE_ACCOUNT_VERSION_V4 ) {
      commission = (ushort)vote_accounts[i].commission_bps;
    } else {
      commission = (ushort)( (uchar)( vote_accounts[i].commission_bps / 100U ) * 100U );
    }

    /* SIMD-0123 fields exist in v4 state only; older versions keep the
       100% default and no pending rewards. */
    ushort              block_revenue_commission_bps = FD_VOTE_DEFAULT_BLOCK_REVENUE_COMMISSION_BPS;
    ulong               pending_delegator_rewards    = 0UL;
    fd_pubkey_t const * inflation_collector          = NULL;
    fd_pubkey_t const * block_collector              = NULL;
    if( vote_accounts[i].version == FD_EXEC_TEST_VOTE_ACCOUNT_VERSION_V4 ) {
      block_revenue_commission_bps = (ushort)vote_accounts[i].block_revenue_commission_bps;
      pending_delegator_rewards    = vote_accounts[i].pending_delegator_rewards;
      /* SIMD-0232 collectors; empty fields keep the vote/node defaults. */
      if( vote_accounts[i].inflation_rewards_collector.size==32U ) inflation_collector = (fd_pubkey_t const *)vote_accounts[i].inflation_rewards_collector.bytes;
      if( vote_accounts[i].block_revenue_collector.size    ==32U ) block_collector     = (fd_pubkey_t const *)vote_accounts[i].block_revenue_collector.bytes;
    }

    uchar const no_bls[ FD_BLS_PUBKEY_COMPRESSED_SZ ] = {0};
    uchar const * t2_bls = (!use_t_1 && getenv( "SOLCAP_FOOTER" ) != NULL) ? solcap_vote_key( i, &vote_pubkey ) : no_bls;
    fd_validator_location_t const no_loc = {0};
    if( use_t_1 ) fd_vote_stakes_snap_insert_t_1( vote_stakes, vote_stakes_fork_id, &vote_pubkey, &node_pubkey, stake, commission, no_bls,
                                                  block_revenue_commission_bps, pending_delegator_rewards, inflation_collector, block_collector, &no_loc );
    else          fd_vote_stakes_snap_insert_t_2( vote_stakes, vote_stakes_fork_id, &vote_pubkey, &node_pubkey, stake, commission, t2_bls,
                                                  block_revenue_commission_bps, pending_delegator_rewards, inflation_collector, block_collector, &no_loc );
  }
}

/* Stores an acc in the stake delegations cache for the given vote
   account.  Deserializes and uses the present account state to derive
   delegation information. */
static void
fd_solfuzz_block_register_stake_delegation( fd_accdb_t *             accdb,
                                            fd_accdb_fork_id_t       fork_id,
                                            fd_stake_delegations_t * stake_delegations,
                                            fd_pubkey_t *            pubkey ) {
  fd_acc_t acc = fd_accdb_read_one( accdb, fork_id, pubkey->key );
  if( FD_UNLIKELY( !acc.lamports ) ) {
    fd_accdb_unread_one( accdb, &acc );
    return;
  }

  fd_stake_state_t const * stake_state = NULL;
  if( memcmp( acc.owner, fd_solana_stake_program_id.key, 32UL )!=0 ||
      !( stake_state = fd_stake_state_view( acc.data, acc.data_len ) ) ||
      stake_state->stake_type!=FD_STAKE_STATE_STAKE ) {
    fd_accdb_unread_one( accdb, &acc );
    return;
  }

  fd_stake_delegations_root_update(
      stake_delegations,
      pubkey,
      &stake_state->stake.stake.delegation.voter_pubkey,
      stake_state->stake.stake.delegation.stake,
      stake_state->stake.stake.delegation.activation_epoch,
      stake_state->stake.stake.delegation.deactivation_epoch,
      stake_state->stake.stake.credits_observed,
      acc.lamports,
      (uint)acc.data_len );
  fd_accdb_unread_one( accdb, &acc );
}

static void
fd_solfuzz_pb_block_ctx_destroy( fd_solfuzz_runner_t * runner ) {
  fd_banks_stake_delegations_evict_bank_fork( runner->banks, runner->bank );

  runner->bank->stake_rewards_fork_id = USHORT_MAX;
  fd_stake_rewards_clear( fd_bank_stake_rewards_modify( runner->bank ) );

  if( getenv( "SOLCAP_FOOTER" ) != NULL || getenv( "EMBERDANCER_SYNTH_CHAIN" ) != NULL ) {
    fd_progcache_advance_root( runner->progcache->join, runner->bank->progcache_fork_id );
  } else {
    fd_solfuzz_progcache_reset( runner );
  }

  /* Purge the fork attached in ctx_create so the accdb fork pool slot
     is released back for reuse.  Without this, repeated harness
     invocations (e.g. under a fuzzer) exhaust max_live_slots. */
  if( !solcap_chain.enabled ) {
    fd_accdb_purge( runner->accdb, runner->bank->accdb_fork_id );
  }
  int charge_busy = 0;
  fd_accdb_background( runner->accdb, &charge_busy );

}

/* Sets up block execution context from an input test case to execute
   against the runtime.  Returns block_info on success and NULL on
   failure. */
static fd_txn_p_t *
fd_solfuzz_pb_block_ctx_create( fd_solfuzz_runner_t *                runner,
                                fd_exec_test_block_context_t const * test_ctx,
                                ulong *                              out_txn_cnt,
                                fd_hash_t *                          poh ) {
  fd_accdb_t *  accdb = runner->accdb;
  fd_bank_t *   bank  = runner->bank;
  fd_banks_t *  banks = runner->banks;

  fd_runtime_stack_t * runtime_stack = runner->runtime_stack;

  char const * solcap_footer = getenv( "SOLCAP_FOOTER" );
  int const    synth_chain   = (getenv( "EMBERDANCER_SYNTH_CHAIN" ) != NULL);
  int const    chain_mode    = (solcap_footer != NULL) || synth_chain;
  if( solcap_footer != NULL ) {
    solcap_read_marker( solcap_footer );
  }
  if( chain_mode ) {
    solcap_before_slot( (fd_exec_test_block_bank_t *)(ulong)&test_ctx->bank );
  }

  fd_banks_clear_bank( banks, bank );

  runner->bank->progcache_fork_id = chain_mode
    ? runner->progcache->join->shmem->txn.root
    : fd_progcache_attach_child( runner->progcache->join, fd_progcache_fork_id_initial() );

  /* Attach a fork off the runner's root for context loading */
  fd_accdb_fork_id_t fork_id = (chain_mode && solcap_chain.slot)
    ? solcap_chain.fork
    : fd_accdb_attach_child( accdb, runner->root_fork_id );
  bank->accdb_fork_id        = fork_id;
  bank->parent_accdb_fork_id = bank->accdb_fork_id;

  /* Initialize bank from input block bank */
  FD_TEST( test_ctx->has_bank );
  fd_exec_test_block_bank_t const * block_bank = &test_ctx->bank;

  /* Slot */
  ulong slot = block_bank->slot;
  bank->f.slot = slot;

  /* Register a non-root progcache transaction at the bank's xid so the
     BPF loader can insert program cache entries during execution. */
  bank->progcache_fork_id = fd_progcache_attach_child( runner->progcache->join, bank->progcache_fork_id );

  /* Blockhash queue */
  fd_solfuzz_pb_restore_blockhash_queue( runner, block_bank->blockhash_queue, block_bank->blockhash_queue_count );

  /* RBH lamports per signature. In the Agave harness this is set inside
     the fee rate governor itself. */
  runner->bank->f.rbh_lamports_per_sig = block_bank->rbh_lamports_per_signature;

  /* Fee rate governor */
  FD_TEST( block_bank->has_fee_rate_governor );
  fd_solfuzz_pb_restore_fee_rate_governor( bank, &block_bank->fee_rate_governor );

  /* Parent slot */
  ulong parent_slot = block_bank->parent_slot;
  bank->f.parent_slot = parent_slot;

  /* Capitalization */
  bank->f.capitalization = block_bank->capitalization;

  /* Inflation */
  FD_TEST( block_bank->has_inflation );
  fd_inflation_t inflation = {
    .initial         = block_bank->inflation.initial,
    .terminal        = block_bank->inflation.terminal,
    .taper           = block_bank->inflation.taper,
    .foundation      = block_bank->inflation.foundation,
    .foundation_term = block_bank->inflation.foundation_term,
  };
  bank->f.inflation = inflation;

  /* Block height */
  bank->f.block_height = block_bank->block_height;

  /* POH (set right before finalize since we don't fuzz POH calculation) */
  fd_memcpy( poh, block_bank->poh, sizeof(fd_hash_t) );

  /* Bank hash (parent bank hash because current bank hash gets computed
     after the block executes) */
  fd_hash_t * bank_hash = &bank->f.bank_hash;
  fd_memcpy( bank_hash, block_bank->parent_bank_hash, sizeof(fd_hash_t) );

  /* Previous bank hash (used as input to the bank hash computation).
     In production this is set by fd_banks_clone_from_parent. */
  bank->f.prev_bank_hash = *(fd_hash_t const *)block_bank->parent_bank_hash;

  /* Parent signature count */
  bank->f.parent_signature_cnt = block_bank->parent_signature_count;

  /* Feature set */
  FD_TEST( block_bank->has_features );
  fd_exec_test_feature_set_t const * feature_set = &block_bank->features;
  fd_features_t * features_bm = &bank->f.features;
  if( !(chain_mode && solcap_chain.slot) ) {
    fd_solfuzz_pb_create_feature_accounts( accdb, fork_id, feature_set, test_ctx->acct_states, test_ctx->acct_states_count );
  }
  FD_TEST( fd_solfuzz_pb_restore_features( features_bm, feature_set ) );

  /* Total epoch stake (derived from T-1 vote accounts) */
  ulong total_epoch_stake = 0UL;
  for( uint i=0U; i<block_bank->vote_accounts_t_1_count; i++ ) {
    total_epoch_stake += block_bank->vote_accounts_t_1[i].stake;
  }
  bank->f.total_epoch_stake = total_epoch_stake;

  /* Using default configuration of 64 ticks per slot
     https://github.com/anza-xyz/solana-sdk/blob/time-utils%40v3.0.0/time-utils/src/lib.rs#L18-L27 */
  uint128 ns_per_slot_128                    = FD_LOAD(uint128, block_bank->ns_per_slot );
  FD_TEST( ns_per_slot_128<=(uint128)ULONG_MAX );
  ulong   ns_per_slot                        = (ulong)ns_per_slot_128;
  bank->f.slot_params                        = FD_SLOT_PARAMS_400MS;
  bank->f.slot_params.ns_per_slot            = ns_per_slot;
  bank->f.ticks_per_slot                     = 64UL;
  runner->bank->f.slot_params.slots_per_year = (double)SECONDS_PER_YEAR * 1e9 / (double)ns_per_slot;
  bank->f.slot_params.hashes_per_tick        = (slot+1UL)*64UL;
  bank->f.slot_params_default                = bank->f.slot_params;
  fd_slot_params_raise_block_limit( &bank->f.slot_params, &bank->f.features, slot );
  if( synth_chain && getenv( "EMBERDANCER_SYNTH_UNCAPPED" ) ) {
    /* A synthetic stress block may cost more than any real one. */
    bank->f.slot_params.max_block_units            = ULONG_MAX;
    bank->f.slot_params.max_writable_account_units = ULONG_MAX;
  }

  /* Load in accounts, populate stake delegations and vote accounts */
  fd_stake_delegations_t * stake_delegations = fd_banks_stake_delegations_root_query( banks );
  fd_stake_delegations_reset( stake_delegations );

  bank->stake_delegations_fork_id = fd_stake_delegations_new_fork( stake_delegations, USHORT_MAX );

  FD_TEST( block_bank->vote_accounts_t_1_count<=FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS );
  FD_TEST( block_bank->vote_accounts_t_2_count<=FD_RUNTIME_MAX_VAT_VOTE_ACCOUNTS );

  if( chain_mode ) {
    for( uint j=0U; j<solcap_chain.stake_count; j++ ) {
      fd_solfuzz_block_register_stake_delegation( accdb, fork_id, stake_delegations, solcap_chain.stakes + j );
    }
  }

  for( uint i=0U; i<test_ctx->acct_states_count; i++ ) {
    fd_solfuzz_pb_load_account( runner->runtime, accdb, fork_id, &test_ctx->acct_states[i], i );

    /* Update the stake delegations cache for epoch T */
    fd_pubkey_t pubkey;
    memcpy( &pubkey, test_ctx->acct_states[i].address, sizeof(fd_pubkey_t) );
    if( chain_mode && solcap_chain.enabled &&
        !memcmp( test_ctx->acct_states[i].owner, &fd_solana_stake_program_id, 32UL ) ) {
      FD_TEST( solcap_chain.stake_count < 2048U );
      solcap_chain.stakes[ solcap_chain.stake_count++ ] = pubkey;
    }
    fd_solfuzz_block_register_stake_delegation( accdb, fork_id, stake_delegations, &pubkey );
  }

  /* reduce_stake_warmup_cooldown is activated on all clusters, so the
     new warmup/cooldown rate (0.09) applies from epoch 0 onwards. */
  bank->f.warmup_cooldown_rate_epoch = 0UL;

  /* Restore sysvar cache */
  fd_sysvar_cache_t * sysvar_cache = runner->runtime->sysvar_cache;
  fd_sysvar_cache_restore_fuzz( sysvar_cache, accdb, bank->accdb_fork_id );
  runner->runtime->sysvar_bank_seq = 0UL; /* refreshed again after block_execute_prepare */

  /* Epoch schedule */
  FD_TEST( fd_sysvar_cache_epoch_schedule_read( sysvar_cache, &bank->f.epoch_schedule ) );

  /* Current epoch gets updated in process_new_epoch, so use the epoch
     from the parent slot */
  bank->f.epoch = fd_slot_to_epoch( &bank->f.epoch_schedule, parent_slot, NULL );

  fd_vote_stakes_t * vote_stakes = fd_bank_vote_stakes( bank );
  fd_bank_t *        parent      = fd_banks_get_parent( banks, bank );
  FD_TEST( parent );

  /* Restore the snapshot on the parent, then fork the execution bank
     from it just as replay does. */
  fd_vote_stakes_reset( vote_stakes );
  parent->vote_stakes_fork_id = fd_vote_stakes_init( vote_stakes, bank->f.epoch );
  fd_solfuzz_block_update_prev_epoch_stakes( vote_stakes, parent->vote_stakes_fork_id, 1, block_bank->vote_accounts_t_1, block_bank->vote_accounts_t_1_count );
  fd_solfuzz_block_update_prev_epoch_stakes( vote_stakes, parent->vote_stakes_fork_id, 0, block_bank->vote_accounts_t_2, block_bank->vote_accounts_t_2_count );
  if( solcap_footer != NULL ) {
    fd_vote_stakes_finalize( vote_stakes, parent->vote_stakes_fork_id, FD_VOTE_STAKES_ITER_T_2 );
  }
  fd_vote_stakes_refresh( vote_stakes, parent->vote_stakes_fork_id, accdb, fork_id );
  bank->vote_stakes_fork_id = fd_vote_stakes_new_fork( vote_stakes, parent->vote_stakes_fork_id, bank->f.epoch );

  /* Initialize total_effective/activating/deactivating_stake from the
     loaded stake delegations.  These are read by fd_stakes_activate_epoch
     at epoch boundary instead of re-scanning all delegations. */
  uchar              stake_history_data[ FD_SYSVAR_STAKE_HISTORY_BINCODE_SZ ];
  fd_stake_history_t stake_history[1];
  if( FD_UNLIKELY( !fd_sysvar_stake_history_read( accdb, bank->accdb_fork_id, stake_history_data, stake_history ) ) ) {
    FD_LOG_ERR(( "StakeHistory sysvar missing or invalid" ));
  }
  fd_stake_delegations_refresh( stake_delegations, bank->f.epoch, stake_history, &bank->f.warmup_cooldown_rate_epoch, FD_FEATURE_ACTIVE_BANK( bank, remove_inactive_stakes ) );

  ulong chain_cnt = fd_vote_rewards_map_chain_cnt_est( runtime_stack->max_vote_accounts );
  FD_TEST( fd_vote_rewards_map_join( fd_vote_rewards_map_new( runtime_stack->stakes.vote_map, chain_cnt, 999 ) ) );

  /* Use epoch_credits from the proto if available (captured at epoch
     boundary time), otherwise fall back to the vote account in accdb. */
  ulong epoch_credits_len = 0UL;
  fd_epoch_credits_view_t epoch_credits_view[1];
  FD_TEST( fd_epoch_credits_view_init( epoch_credits_view, fd_bank_epoch_credits( bank ), bank->epoch_credits_fork_id ) );
  for( uint i=0U; i<block_bank->vote_accounts_t_1_count; i++ ) {
    fd_exec_test_prev_vote_account_t const * prev_vote_accs = &block_bank->vote_accounts_t_1[i];

    if( FD_UNLIKELY( !fd_vote_stakes_query_t_1( vote_stakes, bank->vote_stakes_fork_id, (fd_pubkey_t const *)prev_vote_accs->address, NULL ) ) ) continue;

    FD_TEST( prev_vote_accs->epoch_credits_count<=FD_EPOCH_CREDITS_MAX );
    fd_epoch_credits_t * ec = &epoch_credits_view->credits[epoch_credits_len++];
    fd_memcpy( ec->pubkey, prev_vote_accs->address, sizeof(fd_pubkey_t) );

    /* Alpenglow migration markers are not credits records: skip them so
       base_credits comes from the first real entry (subtracting a
       ULONG_MAX base would underflow every delta) and cnt counts only
       real entries.  Mirrors fd_ssload.c / get_vote_credits(). */
    ulong cnt        = 0UL;
    ec->base_credits = 0UL;
    for( ulong j=0UL; j<prev_vote_accs->epoch_credits_count; j++ ) {
      fd_exec_test_epoch_credit_t const * epc = &prev_vote_accs->epoch_credits[j];
      if( FD_UNLIKELY( fd_solfuzz_epoch_credit_is_alpenglow_marker( epc ) ) ) continue;
      if( FD_UNLIKELY( !cnt ) ) ec->base_credits = epc->prev_credits;
      ec->epoch[ cnt ]              = (ushort)epc->epoch;
      ec->credits_delta[ cnt ]      = epc->credits      - ec->base_credits;
      ec->prev_credits_delta[ cnt ] = epc->prev_credits - ec->base_credits;
      cnt++;
    }
    ec->cnt = (uchar)cnt; /* <=FD_EPOCH_CREDITS_MAX tested above */
  }
  epoch_credits_view->len = epoch_credits_len;
  fd_epoch_credits_view_fini( epoch_credits_view );

  /* Update leader schedule */
  fd_runtime_update_leaders( bank, runtime_stack );

  /* Set the initial lthash from the input. */
  fd_lthash_value_t * lthash = fd_bank_lthash_locking_modify( bank );
  fd_memcpy( lthash, block_bank->parent_lt_hash, sizeof(fd_lthash_value_t) );
  fd_bank_lthash_end_locking_modify( bank );

  /* Rent */
  FD_TEST( fd_sysvar_cache_rent_read( sysvar_cache, &runner->bank->f.rent ) );

  /* Prepare raw transaction pointers and block / microblock infos */
  ulong        txn_cnt  = test_ctx->txns_count;
  fd_txn_p_t * txn_ptrs = fd_spad_alloc( runner->spad, alignof(fd_txn_p_t), txn_cnt * sizeof(fd_txn_p_t) );
  for( ulong i=0UL; i<txn_cnt; i++ ) {
    fd_txn_p_t * txn    = &txn_ptrs[i];
    ulong        msg_sz = fd_solfuzz_pb_txn_serialize( txn->payload, &test_ctx->txns[i] );

    // Reject transactions that cannot be serialized within FD_TXN_MTU
    if( FD_UNLIKELY( msg_sz==ULONG_MAX ) ) {
      return NULL;
    }
    txn->payload_sz = (ushort)msg_sz;

    // Reject any transactions that cannot be parsed
    if( FD_UNLIKELY( !fd_txn_parse( txn->payload, msg_sz, TXN( txn ), NULL ) ) ) {
      return NULL;
    }
  }

  *out_txn_cnt = txn_cnt;
  return txn_ptrs;
}

/* Takes in a list of txn_p_t created from
   fd_runtime_fuzz_block_ctx_create and executes it against the runtime.
   Returns the execution result. */
static int
fd_solfuzz_block_ctx_exec( fd_solfuzz_runner_t * runner,
                           fd_txn_p_t *          txn_ptrs,
                           ulong                 txn_cnt,
                           fd_hash_t *           poh ) {
  int res = 0;

  // Prepare. Execute. Finalize.
  FD_SPAD_FRAME_BEGIN( runner->spad ) {
    fd_capture_ctx_t * capture_ctx = NULL;

    if( runner->solcap ) {
      void * capture_ctx_mem = fd_spad_alloc( runner->spad, fd_capture_ctx_align(), fd_capture_ctx_footprint() );
      capture_ctx = fd_capture_ctx_join( fd_capture_ctx_new( capture_ctx_mem ) );
      if( FD_UNLIKELY( !capture_ctx ) ) {
        FD_LOG_ERR(( "Failed to initialize capture_ctx" ));
      }

      fd_capture_link_file_t * capture_link_file =
        fd_spad_alloc( runner->spad, alignof(fd_capture_link_file_t), sizeof(fd_capture_link_file_t) );
      if( FD_UNLIKELY( !capture_link_file ) ) {
        FD_LOG_ERR(( "Failed to allocate capture_link_file" ));
      }

      capture_link_file->base.vt = &fd_capture_link_file_vt;

      int solcap_fd = (int)(ulong)runner->solcap_file;
      capture_link_file->fd          = solcap_fd;
      capture_ctx->capture_link      = &capture_link_file->base;
      capture_ctx->capctx_type.file  = capture_link_file;
      capture_ctx->solcap_start_slot = runner->bank->f.slot;
      capture_ctx->capture_solcap    = 1;

      fd_solcap_writer_init( capture_ctx->capture, solcap_fd );
    }

    fd_exec_gpu_stats_t gpu_st0 = {0};
    if( fd_exec_gpu_is_enabled() ) {
      fd_exec_gpu_get_stats( &gpu_st0 );
      /* EMBERDANCER_GPU_LTHASH=0 leaves the account hash to the block
         executor's workers.  With eight of them that is faster. */
      char const * gpu_lthash = getenv( "EMBERDANCER_GPU_LTHASH" );
      if( !( gpu_lthash && gpu_lthash[0]=='0' ) ) fd_exec_gpu_lthash_slot_begin( runner->bank );
    }
    fd_zk_execwit_local();
    fd_zk_sidecar_set_txns( txn_ptrs, txn_cnt );
    fd_zk_sidecar_slot_begin( runner->bank );

    fd_rewards_recalculate_partitioned_rewards( runner->bank, runner->accdb, runner->runtime_stack, capture_ctx );

    /* Process new epoch may push a new spad frame onto the runtime spad. We should make sure this frame gets
       cleared (if it was allocated) before executing the block. */
    int const solcap_mode   = (getenv( "SOLCAP_FOOTER" ) != NULL);
    int const synth_chain   = (getenv( "EMBERDANCER_SYNTH_CHAIN" ) != NULL);
    int const bench_metrics = solcap_mode || synth_chain || (getenv( "EMBERDANCER_BENCH_METRICS" ) != NULL);
    int const solcap_tx_trace = bench_metrics && (getenv( "EMBERDANCER_QUIET_TX" ) == NULL);
    if( solcap_mode ) {
      ulong const * restart = fd_sysvar_cache_last_restart_slot_read( runner->runtime->sysvar_cache );
      FD_TEST( restart );
      runner->bank->f.hard_fork_cnt       = 1UL;
      runner->bank->f.hard_forks[0].slot  = *restart;
    }

    int is_epoch_boundary = 0;
    fd_runtime_block_execute_prepare( runner->banks, runner->bank, runner->accdb, runner->runtime_stack, capture_ctx, &is_epoch_boundary );

    if( solcap_mode && getenv( "SOLCAP_DIR" ) != NULL ) {
      char filename[ 4096 ];
      snprintf( filename, sizeof(filename), "%s/block-%lu.wire", getenv( "SOLCAP_DIR" ), runner->bank->f.slot );
      FILE * w = fopen( filename, "rb" );
      uchar raw[ FD_TXN_MTU ];
      FD_TEST( w && fread( raw, 1UL, 8UL, w ) == 8UL && !memcmp( raw, "SVMWIRE1", 8UL ) );
      for( ulong i=0UL; i<txn_cnt; i++ ) {
        ushort n = 0U;
        FD_TEST( fread( &n, 2UL, 1UL, w ) == 1UL && n == txn_ptrs[i].payload_sz && n <= sizeof(raw) );
        FD_TEST( fread( raw, 1UL, n, w ) == n && !memcmp( raw, txn_ptrs[i].payload, n ) );
      }
      FD_TEST( fgetc( w ) == EOF );
      fclose( w );
    }

    int has_err = 0;
    fd_exec_wave_stats_t wstats;
    memset( &wstats, 0, sizeof(wstats) );
    int used_wave = 0;

    if( runner->wave_pool != NULL ) {
      used_wave = 1;
      fd_exec_wave_tx_summary_t * sums = solcap_tx_trace && txn_cnt
        ? fd_spad_alloc( runner->spad, alignof(fd_exec_wave_tx_summary_t), txn_cnt * sizeof(fd_exec_wave_tx_summary_t) )
        : NULL;
      int all_ok = fd_exec_wave_execute_block( runner->wave_pool, runner->bank, txn_ptrs, txn_cnt, sums, &wstats );
      has_err = !all_ok;
      if( sums ) {
        for( ulong i=0UL; i<txn_cnt; i++ ) {
          fprintf( stderr, "tx %lu %d %d %u %lu\n",
                   i, sums[i].res, sums[i].exec_err, sums[i].custom_err, sums[i].cu_used );
          if( !sums[i].committable ) {
            fprintf( stderr, "cancel %lu err %d\n", i, sums[i].res );
          }
        }
      }
    } else {
      if( fd_exec_gpu_is_enabled() && (solcap_mode || getenv( "EMBERDANCER_SIGVERIFY" ) != NULL) ) {
        int all_sigs_ok = 1;
        (void)fd_exec_gpu_verify_block_txns( txn_ptrs, txn_cnt, &all_sigs_ok );
        if( getenv( "EMBERDANCER_SIGVERIFY" ) != NULL && !all_sigs_ok ) return 0;
      }
      /* Sequential transaction execution.  Continue processing
         transactions even if a prior one was uncommitable. */
      fd_txn_out_t * txn_out = fd_spad_alloc( runner->spad, alignof(fd_txn_out_t), sizeof(fd_txn_out_t) );
      for( ulong i=0UL; i<txn_cnt; i++ ) {
        fd_txn_p_t * txn = &txn_ptrs[i];

        res = FD_RUNTIME_EXECUTE_SUCCESS;
        fd_txn_in_t  txn_in = { .txn = txn, .index_in_slot = i, .bundle.is_bundle = 0 };
        fd_runtime_t * runtime = runner->runtime;
        fd_log_collector_t log[1];
        runtime->log.log_collector = log;
        fd_solfuzz_txn_ctx_exec( runner, runtime, &txn_in, &res, txn_out, 1 );
        if( solcap_tx_trace ) {
          fprintf( stderr, "tx %lu %d %d %u %lu\n", i, res, txn_out->err.exec_err,
                   res ? txn_out->err.custom_err : 0U,
                   txn_out->details.compute_budget.compute_unit_limit -
                   txn_out->details.compute_budget.compute_meter );
        }
        txn_out->err.exec_err = res;

        if( FD_UNLIKELY( !txn_out->err.is_committable ) ) {
          if( solcap_tx_trace ) fprintf( stderr, "cancel %lu err %d\n", i, res );
          fd_runtime_cancel_txn( runtime, NULL, NULL, txn_out );
          has_err = 1;
          continue;
        }

        fd_runtime_commit_txn( runtime, runner->bank, &txn_in, txn_out );

        if( FD_UNLIKELY( !txn_out->err.is_committable ) ) {
          has_err = 1;
          continue;
        }
      }
    }

    /* At this point we want to set the poh.  This is what will get
       updated in the blockhash queue. */
    runner->bank->f.poh = *poh;
    /* Finalize the block */
    long t_fin0 = bench_metrics ? fd_log_wallclock() : 0L;
    if( solcap_mode ) {
      if( used_wave ) FD_TEST( !fd_exec_wave_finalize_block( runner->wave_pool, runner->bank, capture_ctx, &solcap_marker.footer, solcap_version ) );
      else            FD_TEST( !fd_runtime_block_execute_finalize( runner->bank, runner->accdb, capture_ctx, &solcap_marker.footer, solcap_version, NULL ) );
    } else {
      fd_runtime_block_execute_finalize( runner->bank, runner->accdb, capture_ctx, NULL, (ushort)0, NULL );
    }
    FD_TEST( fd_zk_execwit_flush() );
    if( bench_metrics && used_wave ) {
      double fin_ms = (double)(fd_log_wallclock() - t_fin0) / 1e6;
      if( fd_exec_gpu_is_enabled() && !wstats.lthash_used_gpu ) {
        fd_exec_gpu_stats_t gpu_st1 = {0};
        fd_exec_gpu_get_stats( &gpu_st1 );
        if( gpu_st1.lthash_slots > gpu_st0.lthash_slots ) {
          ulong d_touches = gpu_st1.lthash_write_touches - gpu_st0.lthash_write_touches;
          ulong d_unique  = gpu_st1.lthash_unique_accts  - gpu_st0.lthash_unique_accts;
          wstats.lthash_used_gpu         = 1;
          wstats.total_acct_commits      = d_touches;
          wstats.unique_dirty_accts      = d_unique;
          wstats.telescoped_writes_saved = d_touches >= d_unique ? (d_touches - d_unique) : 0UL;
          wstats.lthash_ms               = (double)(gpu_st1.lthash_gpu_ns - gpu_st0.lthash_gpu_ns) / 1e6;
        }
      }
      fprintf( stderr,
               "wave_stats slot %lu tx %lu waves %lu max_w %lu sbpf %lu cpu_tx %lu gpu_tx %lu "
               "sigs %lu sig_gpu %d sig_pipe %d lt_gpu %d dirty %lu/%lu saved %lu arb_dem %lu "
               "sig_ms %.3f dag_ms %.3f exec_ms %.3f vm_cpu_ms %.3f vm_gpu_ms %.3f lt_ms %.3f fin_ms %.3f\n",
               runner->bank->f.slot, wstats.txn_cnt, wstats.wave_cnt, wstats.max_wave_width,
               wstats.sbpf_txn_cnt, wstats.cpu_txns_executed, wstats.gpu_txns_executed,
               wstats.sig_cnt, wstats.sigverify_used_gpu, wstats.sigverify_pipelined_hit,
               wstats.lthash_used_gpu, wstats.unique_dirty_accts, wstats.total_acct_commits,
               wstats.telescoped_writes_saved, wstats.failed_arb_demoted_locks,
               wstats.sigverify_ms, wstats.dag_ms, wstats.exec_wall_ms,
               wstats.vm_cpu_cum_ms, wstats.vm_gpu_ms, wstats.lthash_ms, fin_ms );
      fprintf( stderr,
               "wave_stage slot %lu workers %u engine %d load_ms %.3f exec_ms %.3f commit_ms %.3f "
               "sched_ms %.3f idle_ms %.3f vm_setup_ms %.3f vm_commit_ms %.3f cpi_setup_ms %.3f cpi_commit_ms %.3f cpu_ms %.3f "
               "pc_pull_ms %.3f pc_load_ms %.3f pc_miss %lu pc_evict %lu crit_ms %.3f serial_ms %.3f "
               "prewarm_cum_ms %.3f prewarm_cnt %lu pc_spill %lu pc_class_full %lu engine_probe_ms %.3f load_acct_ms %.3f prewarm_cpi_cnt %lu exec_miss %lu\n",
               runner->bank->f.slot, wstats.workers, wstats.used_block_engine,
               wstats.load_cum_ms, wstats.exec_cum_ms, wstats.commit_cum_ms,
               wstats.sched_cum_ms, wstats.idle_cum_ms, wstats.vm_setup_cum_ms,
               wstats.vm_commit_cum_ms, wstats.cpi_setup_cum_ms, wstats.cpi_commit_cum_ms,
               wstats.worker_cpu_cum_ms,
               wstats.progcache_pull_cum_ms, wstats.progcache_load_cum_ms,
               wstats.progcache_miss_cnt, wstats.progcache_evict_cnt,
               wstats.crit_path_ms, wstats.serial_ms,
               wstats.prewarm_cum_ms, wstats.prewarm_cnt,
               wstats.progcache_spill_cnt, wstats.progcache_class_full_cnt,
               wstats.engine_probe_ms, wstats.load_acct_cum_ms, wstats.prewarm_cpi_cnt, wstats.exec_miss_cnt );

      /* Shared-vault engine and PDA memo cache counters, cumulative
         since process start */
      fd_exec_opt_vault_stats_t ov[1];
      ulong                     pda_hit, pda_miss, pda_skip, pda_shared;
      fd_exec_opt_vault_get_stats( ov );
      fd_vm_pda_cache_stats( &pda_hit, &pda_miss, &pda_skip, &pda_shared );
      fprintf( stderr,
               "optv_stats slot %lu blocks %lu waves %lu spec %lu accepted %lu unchanged %lu credits %lu debits %lu "
               "changed %lu stale %lu serial %lu tracked_vms %lu pda_hit %lu pda_miss %lu pda_skip %lu pda_shared %lu\n",
               runner->bank->f.slot, ov->opt_blocks, ov->opt_waves, ov->speculative_txns_run, ov->parallel_committed_txns,
               ov->unchanged_checks_ok, ov->credit_merges, ov->debit_merges, ov->changed_fallbacks, ov->stale_fallbacks,
               ov->serial_txns_run, ov->tracked_vms, pda_hit, pda_miss, pda_skip, pda_shared );

      fd_exec_credit_stats_t cr[1];
      fd_exec_credit_get_stats( cr );
      if( cr->blocks ) {
        fprintf( stderr, "credit_stats slot %lu blocks %lu accts %lu txns %lu credits %lu flushes %lu taint_execs %lu taint_loads %lu taint_compares %lu\n",
                 runner->bank->f.slot, cr->blocks, cr->accts, cr->txns, cr->credits, cr->flushes, cr->taint_execs, cr->taint_loads, cr->taint_compares );
      }
    }

    return !has_err;
  } FD_SPAD_FRAME_END;
}

/* Canonical (Agave-aligned) schedule hash
   Unique pubkeys referenced by sched, sorted deterministically
   Per-rotation indices mapped into sorted-uniq array */
ulong
fd_solfuzz_block_hash_epoch_leaders( fd_solfuzz_runner_t *      runner,
                                     fd_epoch_leaders_t const * leaders,
                                     ulong                      seed,
                                     uchar                      out[16] ) {
  /* Single contiguous spad allocation for uniq[] and sched_mapped[] */
  void *buf = fd_spad_alloc(
    runner->spad,
    alignof(pk_with_pos_t),
    leaders->sched_cnt*sizeof(pk_with_pos_t) +
    leaders->sched_cnt*sizeof(uint) );

  pk_with_pos_t * tmp          = (pk_with_pos_t *)buf;
  uint          * sched_mapped = (uint *)( tmp + leaders->sched_cnt );

  /* Gather all pubkeys and original positions from sched[] (skip invalid) */
  ulong gather_cnt = 0UL;
  for( ulong i=0UL; i<leaders->sched_cnt; i++ ) {
    uint idx = leaders->sched[i];
    if( idx>=leaders->pub_cnt ) { /* invalid slot leader */
      sched_mapped[i] = 0U;       /* prefill invalid mapping */
      continue;
    }
    fd_memcpy( &tmp[gather_cnt].pk, &leaders->pub[idx], sizeof(fd_pubkey_t) );
    tmp[gather_cnt].sched_pos = i;
    gather_cnt++;
  }

  if( gather_cnt==0UL ) {
    /* No leaders => hash:=0, count:=0 */
    fd_memset( out, 0, sizeof(ulong)*2 );
    return 0UL;
  }

  /* Sort tmp[] by pubkey, note: comparator relies on first struct member */
  sort_pkpos_inplace( tmp, (ulong)gather_cnt );

  /* Dedupe and assign indices into sched_mapped[] during single pass */
  ulong uniq_cnt = 0UL;
  for( ulong i=0UL; i<gather_cnt; i++ ) {
    if( i==0UL || memcmp( &tmp[i].pk, &tmp[i-1].pk, sizeof(fd_pubkey_t) )!=0 )
      uniq_cnt++;
    /* uniq_cnt-1 is index in uniq set */
    sched_mapped[tmp[i].sched_pos] = (uint)(uniq_cnt-1UL);
  }

  /* Reconstruct contiguous uniq[] for hashing */
  fd_pubkey_t *uniq = fd_spad_alloc( runner->spad,
                                     alignof(fd_pubkey_t),
                                     uniq_cnt*sizeof(fd_pubkey_t) );
  {
    ulong write_pos = 0UL;
    for( ulong i=0UL; i<gather_cnt; i++ ) {
      if( i==0UL || memcmp( &tmp[i].pk, &tmp[i-1].pk, sizeof(fd_pubkey_t) )!=0 )
      fd_memcpy( &uniq[write_pos++], &tmp[i].pk, sizeof(fd_pubkey_t) );
    }
  }

  /* Hash sorted unique pubkeys */
  ulong h1 = fd_hash( seed, uniq, uniq_cnt * sizeof(fd_pubkey_t) );
  fd_memcpy( out, &h1, sizeof(ulong) );

  /* Hash mapped indices */
  ulong h2 = fd_hash( seed, sched_mapped, leaders->sched_cnt * sizeof(uint) );
  fd_memcpy( out + sizeof(ulong), &h2, sizeof(ulong) );

  return uniq_cnt;
}

static void
fd_solfuzz_pb_build_leader_schedule_effects( fd_solfuzz_runner_t *          runner,
                                             fd_exec_test_block_effects_t * effects ) {
  /* Read epoch schedule sysvar */
  fd_epoch_schedule_t const * epoch_schedule = &runner->bank->f.epoch_schedule;
  FD_TEST( epoch_schedule );

  /* We will capture the leader schedule for the current epoch that we
     are in.  This will capture the leader schedule generated by an
     epoch boundary if one was crossed. */
  ulong epoch          = runner->bank->f.epoch;
  ulong ls_slot0       = fd_epoch_slot0( epoch_schedule, epoch );
  ulong slots_in_epoch = fd_epoch_slot_cnt( epoch_schedule, epoch );

  fd_epoch_leaders_t const * effects_leaders = fd_bank_epoch_leaders_query( runner->bank, epoch );

  /* Fill out effects struct from the Agave epoch info */
  effects->has_leader_schedule               = 1;
  effects->leader_schedule.leaders_epoch     = epoch;
  effects->leader_schedule.leaders_slot0     = ls_slot0;
  effects->leader_schedule.leaders_slot_cnt  = slots_in_epoch;
  effects->leader_schedule.leaders_sched_cnt = slots_in_epoch;
  effects->leader_schedule.leader_pub_cnt    = fd_solfuzz_block_hash_epoch_leaders(
      runner, effects_leaders,
      LEADER_SCHEDULE_HASH_SEED,
      effects->leader_schedule.leader_schedule_hash
  );
}

static ulong
fd_solfuzz_pb_collect_stake_delegations( fd_solfuzz_runner_t *             runner,
                                         fd_exec_test_stake_delegation_t * out,
                                         ulong                             out_max ) {
  fd_bank_t * bank = runner->bank;

  uchar                stake_history_data[ FD_SYSVAR_STAKE_HISTORY_BINCODE_SZ ];
  fd_stake_history_t   stake_history_[1];
  fd_stake_history_t * stake_history = fd_sysvar_stake_history_read( runner->accdb, bank->accdb_fork_id, stake_history_data, stake_history_ );
  ulong * warmup_cooldown_rate_epoch = &bank->f.warmup_cooldown_rate_epoch;

  fd_stake_delegations_t * stake_delegations = fd_bank_stake_delegations_modify( bank );
  fd_stake_delegations_view_begin( stake_delegations,
                                   bank->f.epoch,
                                   stake_history,
                                   warmup_cooldown_rate_epoch,
                                   bank->stake_delegations_fork_id );

  ulong cnt = 0UL;
  fd_stake_delegations_iter_t iter_[1];
  for( fd_stake_delegations_iter_t * iter = fd_stake_delegations_iter_init( iter_, stake_delegations );
       !fd_stake_delegations_iter_done( iter );
       fd_stake_delegations_iter_next( iter ) ) {
    if( FD_UNLIKELY( cnt>=out_max ) ) abort();
    fd_stake_delegation_t const *     d = fd_stake_delegations_iter_ele( iter );
    fd_exec_test_stake_delegation_t * o = &out[ cnt++ ];
    fd_memcpy( o->stake_account, d->stake_account.uc, sizeof(fd_pubkey_t) );
    fd_memcpy( o->vote_account,  d->vote_account.uc,  sizeof(fd_pubkey_t) );
    o->stake              = d->stake;
    o->activation_epoch   = d->activation_epoch  ==USHORT_MAX ? ULONG_MAX : (ulong)d->activation_epoch;
    o->deactivation_epoch = d->deactivation_epoch==USHORT_MAX ? ULONG_MAX : (ulong)d->deactivation_epoch;
    o->credits_observed   = d->credits_observed;
    o->lamports           = d->lamports;
    o->data_len           = d->acc_dlen;
  }

  fd_stake_delegations_view_end( stake_delegations, stake_history, warmup_cooldown_rate_epoch );

  sort_stake_delegation_inplace( out, cnt );
  return cnt;
}

ulong
fd_solfuzz_pb_block_run( fd_solfuzz_runner_t * runner,
                          void const *         input_,
                          void **              output_,
                          void *               output_buf,
                          ulong                output_bufsz ) {
  fd_exec_test_block_context_t const * input  = fd_type_pun_const( input_ );
  fd_exec_test_block_effects_t **      output = fd_type_pun( output_ );

  FD_SPAD_FRAME_BEGIN( runner->spad ) {
    ulong txn_cnt;
    fd_hash_t poh = {0};
    fd_txn_p_t * txn_ptrs = fd_solfuzz_pb_block_ctx_create( runner, input, &txn_cnt, &poh );
    if( txn_ptrs==NULL ) {
      fd_solfuzz_pb_block_ctx_destroy( runner );
      return 0;
    }

    int const solcap_mode   = (getenv( "SOLCAP_FOOTER" ) != NULL);
    int const synth_chain   = (getenv( "EMBERDANCER_SYNTH_CHAIN" ) != NULL);
    int const bench_metrics = solcap_mode || synth_chain || (getenv( "EMBERDANCER_BENCH_METRICS" ) != NULL);
    long  started      = bench_metrics ? fd_log_wallclock() : 0L;
    long  cycle        = bench_metrics ? fd_tickcount()     : 0L;
    ulong ticks_before = runner->runtime->metrics.vm_exec_cum_ticks;

    /* Execute the constructed block against the runtime. */
    int is_committable = fd_solfuzz_block_ctx_exec( runner, txn_ptrs, txn_cnt, &poh );

    if( bench_metrics ) {
      long ns    = fd_log_wallclock() - started;
      long ticks = fd_tickcount()     - cycle;
      fprintf( stderr, "runtime %ld tsc %ld\n", ns, ticks );
      fprintf( stderr, "VM ticks %lu tx %lu\n",
               runner->runtime->metrics.vm_exec_cum_ticks - ticks_before, txn_cnt );
      if( solcap_mode || synth_chain ) {
        solcap_after_slot( runner->bank );
      }
    }

    /* Start saving block exec results */
    FD_SCRATCH_ALLOC_INIT( l, output_buf );
    ulong output_end = (ulong)output_buf + output_bufsz;

    fd_exec_test_block_effects_t * effects =
    FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_exec_test_block_effects_t),
                                sizeof(fd_exec_test_block_effects_t) );
    if( FD_UNLIKELY( _l > output_end ) ) {
      abort();
    }
    fd_memset( effects, 0, sizeof(fd_exec_test_block_effects_t) );

    /* Capture error status */
    effects->has_error = !is_committable;

    /* Capture capitalization */
    effects->slot_capitalization = !effects->has_error ? runner->bank->f.capitalization : 0UL;

    /* Capture hashes */
    fd_hash_t bank_hash = !effects->has_error ? runner->bank->f.bank_hash : (fd_hash_t){0};
    fd_memcpy( effects->bank_hash, bank_hash.hash, sizeof(fd_hash_t) );

    /* Capture cost tracker */
    fd_cost_tracker_t const * cost_tracker = fd_cost_tracker_store_peek( fd_bank_cost_tracker( runner->bank ), runner->bank->cost_tracker_fork_id );
    effects->has_cost_tracker = 1;
    effects->cost_tracker = (fd_exec_test_cost_tracker_t) {
      .block_cost = cost_tracker ? cost_tracker->block_cost : 0UL,
    };

    /* Effects: build T-epoch (bank epoch), T-stakes ephemeral leaders and report */
    fd_solfuzz_pb_build_leader_schedule_effects( runner, effects );

    if( !effects->has_error ) {
      fd_exec_test_stake_delegation_t * out = FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_exec_test_stake_delegation_t), 0UL );
      ulong cnt = fd_solfuzz_pb_collect_stake_delegations( runner, out, (output_end-_l)/sizeof(fd_exec_test_stake_delegation_t) );
      FD_SCRATCH_ALLOC_APPEND( l, 1UL, cnt*sizeof(fd_exec_test_stake_delegation_t) );
      effects->stake_delegations       = out;
      effects->stake_delegations_count = (uint)cnt;
    }

    ulong actual_end = FD_SCRATCH_ALLOC_FINI( l, 1UL );
    fd_solfuzz_pb_block_ctx_destroy( runner );

    *output = effects;
    return actual_end - (ulong)output_buf;
  } FD_SPAD_FRAME_END;
}
