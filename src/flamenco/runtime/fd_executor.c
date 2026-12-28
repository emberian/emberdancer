#include "../vm/fd_vm_call.h"
#include "fd_exec_payer.h"
#include "../accdb/fd_wavestate.h"
#include "fd_executor.h"
#include "fd_account_load.h"
#include "fd_exec_conveyor.h"
#include "fd_exec_gpu.h"
#include "fd_exec_workload.h"
#include "fd_runtime.h"
#include "fd_runtime_helpers.h"
#include "fd_compute_budget_details.h"

#include "tests/fd_dump_pb.h"
#include "fd_system_ids.h"
#include "fd_system_ids_pp.h"
#include "program/fd_bpf_loader_program.h"
#include "program/fd_compute_budget_program.h"
#include "program/fd_precompiles.h"
#include "program/fd_system_program.h"
#include "program/fd_builtin_programs.h"
#include "program/fd_vote_program.h"
#include "program/fd_zk_elgamal_proof_program.h"
#include "sysvar/fd_sysvar_instructions.h"
#include "sysvar/fd_sysvar_rent.h"

#include "../log_collector/fd_log_collector.h"

#include "../../disco/pack/fd_pack_tip_prog_blacklist.h"
#include "../../ballet/txn/fd_txn_v1.h"

/* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L20-L30 */
struct fd_rent_state {
  uint  discriminant;
  ulong lamports;
  ulong data_size;
};
typedef struct fd_rent_state fd_rent_state_t;

#define FD_RENT_STATE_UNINITIALIZED (0U)
#define FD_RENT_STATE_RENT_PAYING   (1U)
#define FD_RENT_STATE_RENT_EXEMPT   (2U)

#define MAP_PERFECT_NAME fd_native_program_fn_lookup_tbl
#define MAP_PERFECT_LG_TBL_SZ 3
#define MAP_PERFECT_T fd_native_prog_info_t
#define MAP_PERFECT_HASH_C 1069U
#define MAP_PERFECT_KEY key.uc
#define MAP_PERFECT_KEY_T fd_pubkey_t const *
#define MAP_PERFECT_ZERO_KEY  (0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0)
#define MAP_PERFECT_COMPLEX_KEY 1
#define MAP_PERFECT_KEYS_EQUAL(k1,k2) (!memcmp( (k1), (k2), 32UL ))

#define PERFECT_HASH( u ) (((MAP_PERFECT_HASH_C*(u))>>29)&0x7U)

#define MAP_PERFECT_HASH_PP( a00,a01,a02,a03,a04,a05,a06,a07,a08,a09,a10,a11,a12,a13,a14,a15, \
                             a16,a17,a18,a19,a20,a21,a22,a23,a24,a25,a26,a27,a28,a29,a30,a31) \
                                          PERFECT_HASH( (a08 | (a09<<8) | (a10<<16) | (a11<<24)) )
#define MAP_PERFECT_HASH_R( ptr ) PERFECT_HASH( fd_uint_load_4( (uchar const *)ptr + 8UL ) )

#define MAP_PERFECT_0  ( VOTE_PROG_ID            ), .fn = fd_vote_program_execute,                      .is_bpf_loader = 0, .feature_enable_offset = ULONG_MAX
#define MAP_PERFECT_1  ( SYS_PROG_ID             ), .fn = fd_system_program_execute,                    .is_bpf_loader = 0, .feature_enable_offset = ULONG_MAX
#define MAP_PERFECT_2  ( COMPUTE_BUDGET_PROG_ID  ), .fn = fd_compute_budget_program_execute,            .is_bpf_loader = 0, .feature_enable_offset = ULONG_MAX
#define MAP_PERFECT_3  ( ZK_EL_GAMAL_PROG_ID     ), .fn = fd_executor_zk_elgamal_proof_program_execute, .is_bpf_loader = 0, .feature_enable_offset = ULONG_MAX
#define MAP_PERFECT_4  ( BPF_LOADER_1_PROG_ID    ), .fn = fd_bpf_loader_program_execute,                .is_bpf_loader = 1, .feature_enable_offset = ULONG_MAX
#define MAP_PERFECT_5  ( BPF_LOADER_2_PROG_ID    ), .fn = fd_bpf_loader_program_execute,                .is_bpf_loader = 1, .feature_enable_offset = ULONG_MAX
#define MAP_PERFECT_6  ( BPF_UPGRADEABLE_PROG_ID ), .fn = fd_bpf_loader_program_execute,                .is_bpf_loader = 1, .feature_enable_offset = ULONG_MAX
#define MAP_PERFECT_7  ( LOADER_V4_PROG_ID       ), .fn = NULL,                                         .is_bpf_loader = 1, .feature_enable_offset = offsetof( fd_features_t, enable_loader_v4 )

#include "../../util/tmpl/fd_map_perfect.c"
#undef PERFECT_HASH

uchar
fd_executor_pubkey_is_bpf_loader( fd_pubkey_t const * pubkey ) {
  fd_native_prog_info_t const null_function = {0};
  return fd_native_program_fn_lookup_tbl_query( pubkey, &null_function )->is_bpf_loader;
}

uchar
fd_executor_program_is_active( fd_bank_t *         bank,
                               fd_pubkey_t const * pubkey ) {
  fd_native_prog_info_t const null_function = { .feature_enable_offset = ULONG_MAX };
  ulong feature_offset = fd_native_program_fn_lookup_tbl_query( pubkey, &null_function )->feature_enable_offset;

  return feature_offset==ULONG_MAX ||
         FD_FEATURE_ACTIVE_BANK_OFFSET( bank, feature_offset );
}

/* fd_executor_lookup_native_program returns the appropriate instruction
   processor for the given native program ID.  Returns NULL if given ID
   is not a recognized native program.

   https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L638-L666 */

static int
fd_executor_lookup_native_program( fd_acc_t const *     meta,
                                   fd_bank_t *          bank,
                                   fd_exec_instr_fn_t * native_prog_fn,
                                   uchar *              is_precompile ) {
  /* First lookup to see if the program key is a precompile */
  *is_precompile = 0;
  *native_prog_fn = fd_executor_lookup_native_precompile_program( (fd_pubkey_t*)meta->pubkey );
  if( FD_UNLIKELY( *native_prog_fn!=NULL ) ) {
    *is_precompile = 1;
    return 0;
  }

  /* Native programs should be owned by the native loader...  This will
     not be the case though once core programs are migrated to BPF. */
  int is_native_program = !memcmp( meta->owner, fd_solana_native_loader_id.key, 32UL );

  if( FD_UNLIKELY( !is_native_program ) ) {
    if( FD_UNLIKELY( !fd_executor_pubkey_is_bpf_loader( (fd_pubkey_t*)meta->owner ) ) ) {
      return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_PROGRAM_ID;
    }
  }

  fd_pubkey_t const * lookup_pubkey = is_native_program ? (fd_pubkey_t*)meta->pubkey : (fd_pubkey_t*)meta->owner;

  /* Migrated programs must be executed via the corresponding BPF
     loader(s), not natively. This check is performed at the transaction
     level, but we re-check to please the instruction level (and below)
     fuzzers. */
  uchar has_migrated;
  if( FD_UNLIKELY( fd_is_migrating_builtin_program( bank, lookup_pubkey, &has_migrated ) && has_migrated ) ) {
    *native_prog_fn = NULL;
    return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_PROGRAM_ID;
  }

  /* We perform feature gate checks here to emulate the absence of
     a native program in Agave's ProgramCache when the program's feature
     gate is not activated.
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L655-L658 */

  if( FD_UNLIKELY( !fd_executor_program_is_active( bank, lookup_pubkey ) ) ) {
    *native_prog_fn = NULL;
    return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_PROGRAM_ID;
  }

  fd_native_prog_info_t const null_function = {0};
  *native_prog_fn                           = fd_native_program_fn_lookup_tbl_query( lookup_pubkey, &null_function )->fn;
  return 0;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L188-L207 */
static uchar
fd_executor_rent_transition_allowed( fd_rent_state_t const * pre_rent_state,
                                     fd_rent_state_t const * post_rent_state ) {
  switch( post_rent_state->discriminant ) {
    case FD_RENT_STATE_UNINITIALIZED:
    case FD_RENT_STATE_RENT_EXEMPT: {
      return 1;
    }
    case FD_RENT_STATE_RENT_PAYING: {
      switch( pre_rent_state->discriminant ) {
        case FD_RENT_STATE_UNINITIALIZED:
        case FD_RENT_STATE_RENT_EXEMPT: {
          return 0;
        }
        case FD_RENT_STATE_RENT_PAYING: {
          return post_rent_state->data_size==pre_rent_state->data_size &&
                 post_rent_state->lamports<=pre_rent_state->lamports;
        }
        default: {
          FD_LOG_CRIT(( "unexpected pre-rent state discriminant %u", pre_rent_state->discriminant ));
        }
      }
    }
    default: {
      FD_LOG_CRIT(( "unexpected post-rent state discriminant %u", post_rent_state->discriminant ));
    }
  }
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L59-L73 */
static int
fd_executor_check_rent_state_with_account( fd_pubkey_t const *     pubkey,
                                           fd_rent_state_t const * pre_rent_state,
                                           fd_rent_state_t const * post_rent_state ) {
  if( FD_UNLIKELY( memcmp( pubkey, fd_sysvar_incinerator_id.key, sizeof(fd_pubkey_t) ) &&
                   !fd_executor_rent_transition_allowed( pre_rent_state, post_rent_state ) ) ) {
    return FD_RUNTIME_TXN_ERR_INSUFFICIENT_FUNDS_FOR_RENT;
  }
  return FD_RUNTIME_EXECUTE_SUCCESS;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L75-L95 */
static fd_rent_state_t
get_account_rent_state( ulong account_lamports,
                        ulong account_size,
                        ulong min_balance ) {
  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L85-L86 */
  if( FD_UNLIKELY( account_lamports==0UL ) ) return (fd_rent_state_t){ .discriminant = FD_RENT_STATE_UNINITIALIZED };

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L87-L88 */
  if( FD_LIKELY( account_lamports>=min_balance ) ) {
    return (fd_rent_state_t){ .discriminant = FD_RENT_STATE_RENT_EXEMPT };
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L89-L93 */
  return (fd_rent_state_t){
    .discriminant = FD_RENT_STATE_RENT_PAYING,
    .lamports     = account_lamports,
    .data_size    = account_size,
  };
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L97-L112 */
static fd_rent_state_t
get_pre_exec_account_rent_state( ulong account_lamports,
                                 ulong account_size,
                                 ulong min_balance,
                                 int   disallow_rent_paying ) {
  fd_rent_state_t rent_state = get_account_rent_state( account_lamports, account_size, min_balance );
  if( rent_state.discriminant==FD_RENT_STATE_RENT_PAYING && disallow_rent_paying ) {
    rent_state.discriminant = FD_RENT_STATE_RENT_EXEMPT;
  }
  return rent_state;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L114-L142 */
static fd_rent_state_t
get_post_exec_account_rent_state( ulong                   account_lamports,
                                  ulong                   account_size,
                                  ulong                   min_balance,
                                  fd_rent_state_t const * pre_rent_state,
                                  ulong                   pre_exec_balance,
                                  int                     relax_rent_exempt_criteria ) {
  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L127-L129 */
  if( !relax_rent_exempt_criteria ) {
    return get_account_rent_state( account_lamports, account_size, min_balance );
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L132 */
  if( FD_UNLIKELY( account_lamports==0UL ) ) {
    return (fd_rent_state_t){ .discriminant = FD_RENT_STATE_UNINITIALIZED };
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L133 */
  if( FD_LIKELY( account_lamports>=min_balance ) ) return (fd_rent_state_t){ .discriminant = FD_RENT_STATE_RENT_EXEMPT };

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L134-L136 */
  if( account_lamports>=pre_exec_balance && pre_rent_state->discriminant==FD_RENT_STATE_RENT_EXEMPT ) return (fd_rent_state_t){ .discriminant = FD_RENT_STATE_RENT_EXEMPT };

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L137-L140 */
  return (fd_rent_state_t){
    .discriminant = FD_RENT_STATE_RENT_PAYING,
    .lamports     = account_lamports,
    .data_size    = account_size,
  };
}

static inline int
check_static_rent_transition( ulong pre_exec_balance,
                              ulong post_exec_balance,
                              ulong data_size,
                              ulong rent_min_balance,
                              int   relax_post_exec_min_balance_check ) {

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L156-L162 */
  fd_rent_state_t pre_state = get_pre_exec_account_rent_state(
    pre_exec_balance,
    data_size,
    rent_min_balance,
    relax_post_exec_min_balance_check
  );

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L163-L170 */
  fd_rent_state_t post_state = get_post_exec_account_rent_state(
    post_exec_balance,
    data_size,
    rent_min_balance,
    &pre_state,
    pre_exec_balance,
    relax_post_exec_min_balance_check
  );

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L172-L174 */
  if( FD_UNLIKELY( !fd_executor_rent_transition_allowed( &pre_state, &post_state ) ) ) {
    return FD_RUNTIME_TXN_ERR_INSUFFICIENT_FUNDS_FOR_RENT;
  }

  return FD_RUNTIME_EXECUTE_SUCCESS;
}

int
fd_executor_check_static_account_rent_state_transition( ulong             pre_exec_balance,
                                                        ulong             post_exec_balance,
                                                        ulong             data_size,
                                                        fd_rent_t const * rent,
                                                        int               relax_post_exec_min_balance_check ) {
  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/rent_calculator.rs#L155 */
  return check_static_rent_transition( pre_exec_balance, post_exec_balance, data_size,
                                       fd_rent_exempt_minimum_balance( rent, data_size ),
                                       relax_post_exec_min_balance_check );
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L393-L446 */
static int
fd_validate_fee_payer( fd_acc_t *        acc,
                       fd_rent_t const * rent,
                       ulong             fee,
                       int               relax_post_exec_min_balance_check ) {

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/transaction_processor.rs#L849-L857 */
  if( FD_UNLIKELY( !acc->lamports ) ) return FD_RUNTIME_TXN_ERR_INVALID_ACCOUNT_FOR_FEE;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L410-L413 */
  int system_account_kind = fd_get_system_account_kind( acc );
  if( FD_UNLIKELY( system_account_kind==FD_SYSTEM_PROGRAM_NONCE_ACCOUNT_KIND_UNKNOWN ) ) {
    return FD_RUNTIME_TXN_ERR_INVALID_ACCOUNT_FOR_FEE;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L414-L421 */
  ulong rent_min    = fd_rent_exempt_minimum_balance( rent, acc->data_len );
  ulong min_balance = system_account_kind==FD_SYSTEM_PROGRAM_NONCE_ACCOUNT_KIND_NONCE ? rent_min : 0UL;

  /* All that is asked here about the balance (see fd_exec_payer.h) */
  fd_exec_payer_ask( acc, acc->lamports, 1UL );
  fd_exec_payer_ask( acc, acc->lamports, rent_min );
  fd_exec_payer_ask( acc, acc->lamports, fd_ulong_sat_add( min_balance, fee ) );
  fd_exec_payer_ask( acc, acc->lamports, fd_ulong_sat_add( 1UL,         fee ) );
  fd_exec_payer_ask( acc, acc->lamports, fd_ulong_sat_add( rent_min,    fee ) );

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L423-L430 */
  if( FD_UNLIKELY( min_balance>acc->lamports || fee>acc->lamports-min_balance ) ) {
    return FD_RUNTIME_TXN_ERR_INSUFFICIENT_FUNDS_FOR_FEE;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L432 */
  ulong pre_balance = acc->lamports;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L433-L435 */
  if( FD_UNLIKELY( fd_account_meta_checked_sub_lamports( acc, fee )!=FD_EXECUTOR_INSTR_SUCCESS ) ) {
    return FD_RUNTIME_TXN_ERR_INSUFFICIENT_FUNDS_FOR_FEE;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L436 */
  ulong post_balance = acc->lamports;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L438-L445 */
  return check_static_rent_transition(
    pre_balance,
    post_balance,
    acc->data_len,
    rent_min,
    relax_post_exec_min_balance_check
  );
}

static int fd_executor_verify_memo;

void
fd_executor_set_verify_memo( int verify ) {
  fd_executor_verify_memo = verify;
}

/* https://github.com/anza-xyz/solana-sdk/blob/message%40v6.0.0/message/src/versions/mod.rs#L197-L205 */
#define MSG_HASH_PREFIX    "solana-tx-message-v1"
#define MSG_HASH_PREFIX_SZ (20UL)
#define MSG_HASH_BATCH_MAX (8UL)
FD_STATIC_ASSERT( sizeof(MSG_HASH_PREFIX)-1UL==MSG_HASH_PREFIX_SZ, msg_hash_prefix );

static inline ulong
txn_msg_stage( fd_txn_p_t const * p,
               uchar *            buf ) {
  fd_txn_t const * txn    = TXN( p );
  ulong            msg_sz = fd_txn_msg_sz( txn, (ulong)p->payload_sz );
  FD_TEST( msg_sz<=FD_TXN_MTU );
  memcpy( buf, MSG_HASH_PREFIX, MSG_HASH_PREFIX_SZ );
  memcpy( buf+MSG_HASH_PREFIX_SZ, p->payload+txn->message_off, msg_sz );
  return MSG_HASH_PREFIX_SZ+msg_sz;
}

/* Keep the batch staging frame off the singleton (and memo hit) path. */
static __attribute__((noinline)) void
txn_msg_hash_one( fd_txn_p_t const * p,
                  fd_hash_t *        out ) {
  uchar        buf[ MSG_HASH_PREFIX_SZ+FD_TXN_MTU ];
  void const * data = buf;
  ulong        sz   = txn_msg_stage( p, buf );
  void *       hash = out;
  fd_blake3_hash_batch( 1UL, &data, &sz, &hash );
}

void
fd_executor_txn_msg_hash_batch( fd_txn_p_t const * const * txns,
                                ulong                      cnt,
                                fd_hash_t *                out ) {
  uchar        buf [ MSG_HASH_BATCH_MAX ][ MSG_HASH_PREFIX_SZ+FD_TXN_MTU ];
  void const * data[ MSG_HASH_BATCH_MAX ];
  ulong        sz  [ MSG_HASH_BATCH_MAX ];
  void *       hash[ MSG_HASH_BATCH_MAX ];
  for( ulong off=0UL; off<cnt; off+=MSG_HASH_BATCH_MAX ) {
    ulong n = fd_ulong_min( cnt-off, MSG_HASH_BATCH_MAX );
    for( ulong i=0UL; i<n; i++ ) {
      data[ i ] = buf[ i ];
      sz  [ i ] = txn_msg_stage( txns[ off+i ], buf[ i ] );
      hash[ i ] = out+off+i;
    }
    fd_blake3_hash_batch( n, data, sz, hash );
  }
}

int
fd_executor_txn_msg_hash( fd_txn_in_t const * txn_in,
                          fd_hash_t *         out ) {
  int known = fd_txn_memo_hash_get( txn_in->memo, out );
  if( FD_UNLIKELY( known && fd_executor_verify_memo ) ) {
    fd_hash_t computed[ 1 ];
    txn_msg_hash_one( txn_in->txn, computed );
    if( FD_UNLIKELY( !fd_hash_eq( computed, out ) ) ) FD_LOG_CRIT(( "transaction %lu of its block: the message hash in its memo is wrong", txn_in->index_in_slot ));
  }
  if( FD_UNLIKELY( !known ) ) txn_msg_hash_one( txn_in->txn, out );
  return known;
}

void
fd_executor_txn_memo_hash( fd_txn_p_t const * const * txns,
                           fd_txn_memo_ref_t const *  memos,
                           ulong                      cnt ) {
  for( ulong off=0UL; off<cnt; off+=MSG_HASH_BATCH_MAX ) {
    fd_txn_p_t const * todo_txn [ MSG_HASH_BATCH_MAX ];
    fd_txn_memo_ref_t  todo_memo[ MSG_HASH_BATCH_MAX ];
    fd_hash_t          hash     [ MSG_HASH_BATCH_MAX ];
    ulong              todo_cnt = 0UL;
    for( ulong i=off; i<fd_ulong_min( cnt, off+MSG_HASH_BATCH_MAX ); i++ ) {
      if( FD_UNLIKELY( !fd_txn_memo_hash_wanted( memos[ i ] ) ) ) continue;
      todo_txn [ todo_cnt ] = txns [ i ];
      todo_memo[ todo_cnt ] = memos[ i ];
      todo_cnt++;
    }
    if( FD_UNLIKELY( !todo_cnt ) ) continue;
    fd_executor_txn_msg_hash_batch( todo_txn, todo_cnt, hash );
    for( ulong i=0UL; i<todo_cnt; i++ ) fd_txn_memo_hash_put( todo_memo[ i ], hash+i );
  }
}

static int
fd_executor_check_status_cache( fd_runtime_t *      runtime,
                                fd_bank_t *         bank,
                                fd_txn_in_t const * txn_in,
                                fd_txn_out_t *      txn_out ) {
  fd_txncache_t * status_cache = runtime->status_cache;
  if( FD_UNLIKELY( !status_cache ) ) {
    return FD_RUNTIME_EXECUTE_SUCCESS;
  }

  if( FD_UNLIKELY( txn_out->accounts.nonce_idx_in_txn!=ULONG_MAX ) ) {
    /* In Agave, durable nonce transactions are inserted to the status
       cache the same as any others, but this is only to serve RPC
       requests, they do not need to be in there for correctness as the
       nonce mechanism itself prevents double spend.  We skip this logic
       entirely to simplify and improve performance of the txn cache. */
    return FD_RUNTIME_EXECUTE_SUCCESS;
  }

  int known = fd_executor_txn_msg_hash( txn_in, &txn_out->details.blake_txn_msg_hash );
  runtime->metrics.msg_hash_known_cnt    += (ulong) known;
  runtime->metrics.msg_hash_computed_cnt += (ulong)!known;

  fd_hash_t * blockhash = (fd_hash_t *)((uchar *)txn_in->txn->payload + TXN( txn_in->txn )->recent_blockhash_off);
  int found = fd_txncache_query( status_cache, bank->txncache_fork_id, blockhash->uc, txn_out->details.blake_txn_msg_hash.uc );
  if( FD_UNLIKELY( found ) ) return FD_RUNTIME_TXN_ERR_ALREADY_PROCESSED;

  if( FD_UNLIKELY( txn_in->bundle.is_bundle ) ) {
    /* It is possible for users to send transactions in a bundle with
       identical transaction message hashes.  The message hashes are
       only added to the txncache when transactions are committed.  So
       message hashes must be checked against the txncache AND previous
       transactions in the bundle. */
    for( ulong i=0UL; i<txn_in->bundle.prev_txn_cnt; i++ ) {
      fd_txn_out_t const * prev_txn_out = txn_in->bundle.prev_txn_outs[i];
      if( FD_UNLIKELY( !memcmp( &prev_txn_out->details.blake_txn_msg_hash, &txn_out->details.blake_txn_msg_hash, sizeof(fd_hash_t) ) ) ) {
        return FD_RUNTIME_TXN_ERR_ALREADY_PROCESSED;
      }
    }
  }

  return FD_RUNTIME_EXECUTE_SUCCESS;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/runtime/src/bank.rs#L3884-L3903 */
static inline ulong
get_transaction_account_lock_limit( fd_bank_t *      bank,
                                    fd_txn_t const * txn ) {
  if( txn->transaction_version==FD_TXN_V1 &&
      FD_FEATURE_ACTIVE_BANK( bank, increase_tx_v1_account_lock_limit_96 ) ) {
    return MAX_TX_ACCOUNT_LOCKS;
  }
  return MAX_TX_ACCOUNT_LOCKS_V0;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/runtime/src/bank/check_transactions.rs#L118-L166 */
int
fd_executor_check_transactions( fd_runtime_t *      runtime,
                                fd_bank_t *         bank,
                                fd_txn_in_t const * txn_in,
                                fd_txn_out_t *      txn_out ) {
  /* Compute unit limits are sanitized earlier by the caller.
     https://github.com/anza-xyz/agave/blob/v4.5.0/runtime/src/bank/check_transactions.rs#L140-L160 */
  int err = fd_check_transaction_age( bank, txn_in, txn_out );
  if( FD_UNLIKELY( err!=FD_RUNTIME_EXECUTE_SUCCESS ) ) {
    return err;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/runtime/src/bank/check_transactions.rs#L165 */
  err = fd_executor_check_status_cache( runtime, bank, txn_in, txn_out );
  if( FD_UNLIKELY( err!=FD_RUNTIME_EXECUTE_SUCCESS ) ) {
    return err;
  }

  return FD_RUNTIME_EXECUTE_SUCCESS;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/runtime-transaction/src/transaction_meta.rs#L140-L155
   https://github.com/anza-xyz/agave/blob/v4.5.0/runtime-transaction/src/transaction_meta.rs#L191-L211 */
int
fd_executor_sanitize_txn_v1_config( fd_txn_in_t const * txn_in,
                                    fd_txn_out_t *      txn_out ) {
  fd_compute_budget_details_t * details = &txn_out->details.compute_budget;
  fd_txn_t const *              txn     = TXN( txn_in->txn );

  ulong priority_fee, cu_limit, loaded, heap;
  uint config_mask = fd_uint_load_4( (uchar const *)txn_in->txn->payload + 4 );
  fd_txn_parse_v1_config( config_mask,
                          (uchar const *)txn_in->txn->payload + txn->v1_txn_config_values_off,
                          &priority_fee, &cu_limit, &loaded, &heap );


  details->is_v1                                      = 1;
  details->priority_fee_lamports                      = priority_fee;
  details->has_compute_units_limit_update             = 1;
  details->compute_unit_limit                         = cu_limit;
  details->loaded_accounts_data_size_limit            = fd_ulong_min( FD_VM_LOADED_ACCOUNTS_DATA_SIZE_LIMIT, loaded );
  details->has_loaded_accounts_data_size_limit_update = 0;
  details->heap_size                                  = heap;
  details->has_requested_heap_size                    = 0;

  return FD_RUNTIME_EXECUTE_SUCCESS;
}

/* fd_executor_verify_transaction checks the transaction version and
   processes its compute budget or v1 configuration. */
int
fd_executor_verify_transaction( fd_bank_t const *   bank,
                                fd_txn_in_t const * txn_in,
                                fd_txn_out_t *      txn_out ) {
  int err = FD_RUNTIME_EXECUTE_SUCCESS;

  /* https://github.com/anza-xyz/agave/blob/v4.2.0-beta.1/runtime/src/bank.rs#L5467-L5477 */
  if( FD_UNLIKELY( TXN( txn_in->txn )->transaction_version==FD_TXN_V1 &&
                   !FD_FEATURE_ACTIVE_BANK( bank, enable_tx_v1 ) ) ) {
    return FD_RUNTIME_TXN_ERR_UNSUPPORTED_VERSION;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/runtime-transaction/src/runtime_transaction/transaction_view.rs#L108-L111 */
  if( TXN( txn_in->txn )->transaction_version==FD_TXN_V1 ) {
    fd_compute_budget_count_instrs( bank, txn_in, &txn_out->details.compute_budget ); /* telemetry only, v1 sets the CU limit */
    err = fd_executor_sanitize_txn_v1_config( txn_in, txn_out );
  } else {
    err = fd_executor_compute_budget_program_execute_instructions( bank, txn_in, txn_out );
  }
  if( FD_UNLIKELY( err ) ) return err;

  return FD_RUNTIME_EXECUTE_SUCCESS;
}

/* load_transaction_account serializes the instructions sysvar and
   reports the account's contribution to the loaded account data size.
   Accounts are already loaded by fd_executor_setup_accounts_for_txn().

   https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L657-L685 */
static int
load_transaction_account( fd_bank_t *         bank,
                          fd_txn_in_t const * txn_in,
                          fd_txn_out_t *      txn_out,
                          fd_pubkey_t const * pubkey,
                          fd_acc_t *          acc,
                          uchar               unknown_acc,
                          ulong               txn_idx,
                          ulong *             out_loaded_sz ) {

  /* Handling the sysvar instructions account explicitly.
     https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L665-L671 */
  if( FD_UNLIKELY( !memcmp( pubkey, fd_sysvar_instructions_id.key, sizeof(fd_pubkey_t) ) ) ) {
    /* The sysvar instructions account cannot be "loaded" since it's
       constructed by the SVM and modified within each transaction's
       instruction execution only, so it incurs a loaded size cost
       of 0. */
    int err = fd_sysvar_instructions_serialize_account( txn_in, txn_out, txn_idx );
    if( FD_UNLIKELY( err!=FD_RUNTIME_EXECUTE_SUCCESS ) ) return err;
    *out_loaded_sz = 0UL;
    return FD_RUNTIME_EXECUTE_SUCCESS;
  }

  if( FD_LIKELY( !unknown_acc ) ) {
    /* SIMD-0186 introduces a base account size of 64 bytes for all
       transaction counts that exist prior to the transaction's
       execution.

       https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L150-L155 */
    ulong base_account_size = FD_FEATURE_ACTIVE_BANK( bank, formalize_loaded_transaction_data_size ) ? FD_TRANSACTION_ACCOUNT_BASE_SIZE : 0UL;

    /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L672-L676 */
    *out_loaded_sz = fd_ulong_sat_add( base_account_size, acc->data_len );
    return FD_RUNTIME_EXECUTE_SUCCESS;
  }

  /* The rest of this function is a no-op for us since we already set up
     the transaction accounts for unknown accounts within
     `fd_executor_setup_accounts_for_txn()`. We also do not need to
     add a base cost to the loaded account size because the SIMD
     states that accounts that do not exist prior to the transaction's
     execution should not incur a loaded size cost.
     https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L677-L684 */
  *out_loaded_sz = 0UL;
  return FD_RUNTIME_EXECUTE_SUCCESS;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L506-L529 */
static int
fd_increase_calculated_data_size( fd_txn_out_t * txn_out,
                                  ulong          data_size_delta ) {
  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L513-L517 */
  if( FD_UNLIKELY( data_size_delta>UINT_MAX ) ) {
    return FD_RUNTIME_TXN_ERR_MAX_LOADED_ACCOUNTS_DATA_SIZE_EXCEEDED;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L519-L521 */
  txn_out->details.loaded_accounts_data_size = fd_ulong_sat_add( txn_out->details.loaded_accounts_data_size, data_size_delta );

  if( FD_UNLIKELY( txn_out->details.loaded_accounts_data_size>txn_out->details.compute_budget.loaded_accounts_data_size_limit ) ) {
    return FD_RUNTIME_TXN_ERR_MAX_LOADED_ACCOUNTS_DATA_SIZE_EXCEEDED;
  }

  return FD_RUNTIME_EXECUTE_SUCCESS;
}

/* The lock check set a bit for every resolved key.  Only a missing
   bit proves absence.  Even identical first words require a full
   address comparison on a hit. */
static inline int
programdata_declared( fd_txn_out_t const * txn_out,
                      fd_pubkey_t const *  key,
                      ulong const *        seen ) {
  if( seen ) {
    ulong h = fd_ulong_hash( FD_LOAD( ulong, key->uc ) );
    if( FD_LIKELY( !((seen[h&63UL]>>((h>>6)&63UL)) & 1UL) ) ) return 0;
  }
  return fd_runtime_find_index_of_account( txn_out, key )!=ULONG_MAX;
}

/* This function is represented as a closure in Agave.
   https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L562-L621 */
static int
fd_collect_loaded_account( fd_txn_out_t *   txn_out,
                           fd_acc_t const * acc,
                           ulong            loaded_acc_size,
                           int              programdata_size_floor,
                           ulong const *    seen,
                           fd_pubkey_t *    additional_loaded_account_keys,
                           ulong *          additional_loaded_account_keys_cnt ) {

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L569 */
  int err = fd_increase_calculated_data_size( txn_out, loaded_acc_size );
  if( FD_UNLIKELY( err!=FD_RUNTIME_EXECUTE_SUCCESS ) ) {
    return err;
  }

  /* The remainder of this function is a deep-nested set of if
     statements. I've inverted the logic to make it easier to read.
     The purpose of the following code is to ensure that loader v3
     programdata accounts are accounted for exactly once in the account
     loading logic.

     https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L582 */
  if( FD_LIKELY( memcmp( acc->owner, fd_solana_bpf_loader_upgradeable_program_id.key, sizeof(fd_pubkey_t) ) ) ) {
    return FD_RUNTIME_EXECUTE_SUCCESS;
  }

  /* Try to read the program state
     https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L583-L616 */
  fd_bpf_state_t loader_state[1];
  err = fd_bpf_loader_program_get_state( acc, loader_state );
  if( FD_UNLIKELY( err!=FD_EXECUTOR_INSTR_SUCCESS ) ) {
    return FD_RUNTIME_EXECUTE_SUCCESS;
  }

  /* Make sure the account is a v3 program */
  if( loader_state->discriminant!=FD_BPF_STATE_PROGRAM ) {
    return FD_RUNTIME_EXECUTE_SUCCESS;
  }

  /* Iterate through the account keys and make sure the programdata
     account is not present so it doesn't get loaded twice.
     https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L588 */
  if( FD_UNLIKELY( programdata_declared( txn_out, &loader_state->inner.program.programdata_address, seen ) ) ) {
    return FD_RUNTIME_EXECUTE_SUCCESS;
  }

  /* Check that the programdata account has not been already counted
     https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L589 */
  for( ushort i=0; i<*additional_loaded_account_keys_cnt; i++ ) {
    if( FD_UNLIKELY( !memcmp( &additional_loaded_account_keys[i], &loader_state->inner.program.programdata_address, sizeof(fd_pubkey_t) ) ) ) {
      return FD_RUNTIME_EXECUTE_SUCCESS;
    }
  }

  /* Programdata liveness and size.  Agave reads both off the current
     fork, which the parent-fork executable[] copy can lag, so prefer
     the probe's current-fork values when it reported them.  Programdata
     deployed this slot has no executable[] copy at all.  Its size is in
     the skipped list. */
  fd_acc_t const * programdata_ref = NULL;
  ushort           pd_idx          = USHORT_MAX;
  for( ushort i=0; i<txn_out->accounts.executable_cnt; i++ ) {
    fd_acc_t const * exe = txn_out->accounts.executable[ i ];
    if( !memcmp( exe->pubkey, &loader_state->inner.program.programdata_address, 32UL ) ) {
      programdata_ref = exe;
      pd_idx          = i;
      break;
    }
  }
  int   programdata_live;
  ulong programdata_sz;
  if( FD_LIKELY( programdata_ref ) ) {
    ulong cur = txn_out->accounts.executable_cur_len[ pd_idx ];
    if( cur!=ULONG_MAX ) {
      programdata_live = !!txn_out->accounts.executable_cur_lamports[ pd_idx ];
      programdata_sz   = cur;
    } else {
      programdata_live = !!programdata_ref->lamports;
      programdata_sz   = programdata_ref->data_len;
    }
  } else {
    /* Membership in the skipped list is the liveness answer: producers
       only record a PD that is live on the current fork.  Track that
       with an explicit flag rather than inferring it from a nonzero
       length, since a live PD may legitimately have zero-length data
       (e.g. closed in an earlier slot, then credited back to
       rent-exemption), which Agave still charges the 64-byte base
       for. */
    programdata_live = 0;
    programdata_sz   = 0UL;
    for( ushort i=0; i<txn_out->accounts.executable_skipped_cnt; i++ ) {
      if( !memcmp( txn_out->accounts.executable_skipped_key[ i ].uc, &loader_state->inner.program.programdata_address, 32UL ) ) {
        programdata_live = 1;
        programdata_sz   = txn_out->accounts.executable_skipped_len[ i ];
        break;
      }
    }
  }

  /* Agave charges 64+len for a live PD and nothing for a dead or
     missing one.  Under loaderv3_programdata_size_floor it charges
     64+max(len,45) regardless, with a dead or missing PD counting as
     length 0.  So a PD closed in an earlier slot charges the same
     whether or not the reader observes a plain transfer reviving it.
     https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L595-L613 */
  ulong programdata_size_delta;
  if( programdata_size_floor ) {
    programdata_size_delta = fd_ulong_sat_add( FD_TRANSACTION_ACCOUNT_BASE_SIZE, fd_ulong_max( programdata_live ? programdata_sz : 0UL, PROGRAMDATA_METADATA_SIZE ) );
  } else {
    programdata_size_delta = programdata_live ? fd_ulong_sat_add( FD_TRANSACTION_ACCOUNT_BASE_SIZE, programdata_sz ) : 0UL;
  }
  err = fd_increase_calculated_data_size( txn_out, programdata_size_delta );
  if( FD_UNLIKELY( err!=FD_RUNTIME_EXECUTE_SUCCESS ) ) {
    return err;
  }

  /* Add the programdata account to the list of loaded programdata accounts
     https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L614 */
  fd_memcpy(
    &additional_loaded_account_keys[(*additional_loaded_account_keys_cnt)++],
    &loader_state->inner.program.programdata_address,
    sizeof(fd_pubkey_t) );

  return FD_RUNTIME_EXECUTE_SUCCESS;
}

/* Simplified transaction loading logic for SIMD-0186 which does the
   following:
   - Calculates the loaded data size for each address lookup table
   - Calculates the loaded data size for each transaction account
   - Calculates the loaded data size for each v3 programdata account
     not directly referenced in the transaction accounts
   - Validates that each program invoked in a top-level instruction
     exists and is owned by either the native loader or a bpf loader

   https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L540-L655
   https://github.com/anza-xyz/agave/blob/v2.3.1/svm/src/account_loader.rs#L518-L548 */
int
fd_executor_load_accounts_plan( fd_bank_t *                    bank,
                                fd_txn_in_t const *            txn_in,
                                fd_txn_out_t *                 txn_out,
                                fd_account_load_plan_t const * plan ) {
  /* Programdata accounts that are loaded by this transaction.
     We keep track of these to ensure they are not counted twice.
     https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L550 */
  fd_pubkey_t additional_loaded_account_keys[ FD_TXN_ACCT_ADDR_MAX ];
  ulong       additional_loaded_account_keys_cnt = 0UL;
  int         programdata_size_floor = FD_FEATURE_ACTIVE_BANK( bank, loaderv3_programdata_size_floor );

  /* Charge a base fee for each address lookup table.
     https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L553-L559 */
  ulong aluts_size = fd_ulong_sat_mul( TXN( txn_in->txn )->addr_table_lookup_cnt,
                                        FD_ADDRESS_LOOKUP_TABLE_BASE_SIZE );
  int err = fd_increase_calculated_data_size( txn_out, aluts_size );
  if( FD_UNLIKELY( err!=FD_RUNTIME_EXECUTE_SUCCESS ) ) {
    return err;
  }

  /* A durable nonce and the bundle/override paths use the reference
     walk.  In particular a forwarded account can alias other state. */
  if( plan && (!plan->cnt || txn_out->accounts.nonce_idx_in_txn!=ULONG_MAX) ) plan = NULL;
  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L623-L636 */
  ushort span = 0U;
  for( ushort i=0; i<txn_out->accounts.cnt; i++ ) {
    if( plan ) {
      /* ALUT charging succeeded.  If the entire span fits, none of
         its nonnegative charges could fail.  Otherwise fall through
         from the first account of the span so the first failing
         charge, intermediate size and data reads stay identical. */
      ulong left = txn_out->details.compute_budget.loaded_accounts_data_size_limit - txn_out->details.loaded_accounts_data_size;
      if( FD_LIKELY( plan->bytes[span]<=left ) ) {
        txn_out->details.loaded_accounts_data_size += plan->bytes[span];
        i = plan->idx[span++];
        if( i==txn_out->accounts.cnt ) break;
      } else plan = NULL;
    }
    fd_acc_t * acc = txn_out->accounts.account[ i ];

    /* Collect the fee payer account separately (since it was already)
        loaded during fee payer validation.

        https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L625-L629 */
    if( FD_UNLIKELY( i==FD_FEE_PAYER_TXN_IDX ) ) {
      ulong loaded_acc_size = fd_ulong_sat_add( FD_TRANSACTION_ACCOUNT_BASE_SIZE,
                                                acc->data_len );
      int err = fd_collect_loaded_account(
        txn_out,
        acc,
        loaded_acc_size,
        programdata_size_floor,
        plan ? plan->seen : NULL,
        additional_loaded_account_keys,
        &additional_loaded_account_keys_cnt );
      if( FD_UNLIKELY( err!=FD_RUNTIME_EXECUTE_SUCCESS ) ) {
        return err;
      }
      continue;
    }

    /* Load and collect any remaining accounts
       https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L631-L636 */
    ulong loaded_acc_size = 0UL;
    int err = load_transaction_account( bank, txn_in, txn_out, &txn_out->accounts.keys[i], acc, (uchar)!acc->lamports, i, &loaded_acc_size );
    if( FD_UNLIKELY( err!=FD_RUNTIME_EXECUTE_SUCCESS ) ) {
      return err;
    }
    err = fd_collect_loaded_account(
      txn_out,
      acc,
      loaded_acc_size,
      programdata_size_floor,
      plan ? plan->seen : NULL,
      additional_loaded_account_keys,
      &additional_loaded_account_keys_cnt );
    if( FD_UNLIKELY( err!=FD_RUNTIME_EXECUTE_SUCCESS ) ) {
      return err;
    }
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L638-L652 */
  ushort instr_cnt = TXN( txn_in->txn )->instr_cnt;
  for( ushort i=0; i<instr_cnt; i++ ) {
    fd_txn_instr_t const * instr = &TXN( txn_in->txn )->instr[i];

    /* Mimicking `load_account()` here with 0-lamport check as well.
       https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L639-L645 */
    fd_acc_t * ref = fd_runtime_get_account_at_index( txn_in, txn_out, instr->program_id, NULL );
    if( FD_UNLIKELY( !ref || !ref->lamports ) ) return FD_RUNTIME_TXN_ERR_PROGRAM_ACCOUNT_NOT_FOUND;

    /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L647-L651 */
    if( FD_UNLIKELY( memcmp( ref->owner, &fd_solana_native_loader_id, 32UL ) &&
                     !fd_executor_pubkey_is_bpf_loader( (fd_pubkey_t*)ref->owner ) ) ) {
      return FD_RUNTIME_TXN_ERR_INVALID_PROGRAM_FOR_EXECUTION;
    }
  }

  return FD_RUNTIME_EXECUTE_SUCCESS;
}

int
fd_executor_load_transaction_accounts( fd_bank_t *         bank,
                                       fd_txn_in_t const * txn_in,
                                       fd_txn_out_t *      txn_out ) {
  return fd_executor_load_accounts_plan( bank, txn_in, txn_out, NULL );
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/accounts-db/src/account_locks.rs#L166 */
static inline int
validate_account_locks( fd_bank_t *          bank,
                        fd_txn_in_t const *  txn_in,
                        fd_txn_out_t const * txn_out,
                        uchar const **       pubkeys,
                        ulong                seen[ static 64 ] ) {
  /* Ensure the number of account keys does not exceed the transaction lock limit
     https://github.com/anza-xyz/agave/blob/v4.5.0/accounts-db/src/account_locks.rs#L170-L171 */
  ulong tx_account_lock_limit = get_transaction_account_lock_limit( bank, TXN( txn_in->txn ) );
  if( FD_UNLIKELY( txn_out->accounts.cnt>tx_account_lock_limit ) ) {
    return FD_RUNTIME_TXN_ERR_TOO_MANY_ACCOUNT_LOCKS;
  }

  /* Duplicate account check
     https://github.com/anza-xyz/agave/blob/v4.5.0/accounts-db/src/account_locks.rs#L172-L173 */
  ulong cnt        = txn_out->accounts.cnt;
  memset( seen, 0, 64UL*sizeof(ulong) ); /* a bit per value of 12 bits of an address */
  int   maybe      = 0;
  for( ulong i=0UL; i<cnt; i++ ) {
    if( pubkeys ) pubkeys[i] = txn_out->accounts.keys[i].uc;
    ulong h = fd_ulong_hash( FD_LOAD( ulong, txn_out->accounts.keys[ i ].uc ) );
    maybe  |= (int)( ( seen[ h&63UL ]>>( ( h>>6 )&63UL ) )&1UL );
    seen[ h&63UL ] |= 1UL<<( ( h>>6 )&63UL );
  }
  if( FD_UNLIKELY( maybe ) ) {
    for( ulong i=0UL; i<cnt; i++ ) {
      ulong w0   = FD_LOAD( ulong, txn_out->accounts.keys[ i ].uc ); /* tells nearly all pairs apart */
      ulong same = 0UL;
      for( ulong j=i+1UL; j<cnt; j++ ) same |= (ulong)( FD_LOAD( ulong, txn_out->accounts.keys[ j ].uc )==w0 );
      if( FD_LIKELY( !same ) ) continue;
      for( ulong j=i+1UL; j<cnt; j++ ) {
        if( FD_UNLIKELY( fd_pubkey_eq( &txn_out->accounts.keys[ i ], &txn_out->accounts.keys[ j ] ) ) ) return FD_RUNTIME_TXN_ERR_ACCOUNT_LOADED_TWICE;
      }
    }
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/accounts-db/src/account_locks.rs#L174-L176 */
  return FD_RUNTIME_EXECUTE_SUCCESS;
}

int
fd_executor_validate_account_locks( fd_bank_t *          bank,
                                    fd_txn_in_t const *  txn_in,
                                    fd_txn_out_t const * txn_out ) {
  ulong seen[64];
  return validate_account_locks( bank, txn_in, txn_out, NULL, seen );
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/compute-budget/src/compute_budget_limits.rs#L61-L69 */
static ulong
fd_get_prioritization_fee( fd_compute_budget_details_t const * compute_budget_details ) {
  if( compute_budget_details->is_v1 ) {
    return compute_budget_details->priority_fee_lamports;
  }
  uint128 micro_lamport_fee = fd_uint128_sat_mul( compute_budget_details->compute_unit_price, compute_budget_details->compute_unit_limit );
  uint128 fee = fd_uint128_sat_add( micro_lamport_fee, MICRO_LAMPORTS_PER_LAMPORT-1UL ) / MICRO_LAMPORTS_PER_LAMPORT;
  return fee>(uint128)ULONG_MAX ? ULONG_MAX : (ulong)fee;
}

void
fd_executor_calculate_fee( fd_txn_out_t const * txn_out,
                           fd_txn_t const *     txn_descriptor,
                           uchar const *        payload,
                           ulong *              ret_execution_fee,
                           ulong *              ret_priority_fee ) {
  /* The execution fee is just the signature fee. The priority fee
     is calculated based on the compute budget details.
     https://github.com/anza-xyz/agave/blob/v4.5.0/fee/src/lib.rs#L40-L55 */

  // let signature_fee = Self::get_num_signatures_in_message(message) .saturating_mul(fee_structure.lamports_per_signature);
  ulong num_signatures = txn_descriptor->signature_cnt;
  fd_pubkey_t const * accts = fd_type_pun_const( fd_txn_get_acct_addrs( txn_descriptor, payload ) );
  for( ushort i=0U; i<txn_descriptor->instr_cnt; i++ ) {
    fd_txn_instr_t const * ix = &txn_descriptor->instr[i];
    if( !ix->data_sz ) continue;
    /* Each native precompile charges for the signature count in byte zero. */
    if( FD_UNLIKELY( fd_executor_lookup_native_precompile_program( &accts[ix->program_id] ) ) )
      num_signatures = fd_ulong_sat_add( num_signatures, (ulong)payload[ix->data_off] );
  }
  *ret_execution_fee = FD_RUNTIME_FEE_STRUCTURE_LAMPORTS_PER_SIGNATURE * num_signatures;
  *ret_priority_fee  = fd_get_prioritization_fee( &txn_out->details.compute_budget );
}

/* Save the fee payer's lamports after fee validation for rollback.
   The nonce rollback account is set up earlier when checking transaction age. */

static void
fd_executor_create_rollback_fee_payer_account( fd_txn_out_t * txn_out ) {
  fd_acc_t const * fee_payer = txn_out->accounts.account[ FD_FEE_PAYER_TXN_IDX ];
  txn_out->accounts.fee_payer_rollback_lamports = fee_payer->lamports;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/transaction_processor.rs#L839-L888 */
int
fd_executor_validate_transaction_fee_payer( fd_bank_t *         bank,
                                            fd_txn_in_t const * txn_in,
                                            fd_txn_out_t *      txn_out ) {
  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/transaction_processor.rs#L848-L857 */
  fd_acc_t * ref = fd_runtime_get_account_at_index( txn_in, txn_out, FD_FEE_PAYER_TXN_IDX, fd_runtime_account_check_fee_payer_writable );
  if( FD_UNLIKELY( !ref ) ) return FD_RUNTIME_TXN_ERR_ACCOUNT_NOT_FOUND;

  fd_acc_t * fee_payer = txn_out->accounts.account[ FD_FEE_PAYER_TXN_IDX ];
  ulong      total_fee = fd_ulong_sat_add( txn_out->details.execution_fee, txn_out->details.priority_fee );
  fd_exec_payer_watch( fee_payer );

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/transaction_processor.rs#L863-L870 */

  int err = fd_validate_fee_payer(
    fee_payer,
    &bank->f.rent,
    total_fee,
    FD_FEATURE_ACTIVE_BANK( bank, relax_post_exec_min_balance_check )
  );
  if( FD_UNLIKELY( err ) ) return err;

  /* Create the rollback fee payer account
     https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/transaction_processor.rs#L874-L879 */
  fd_executor_create_rollback_fee_payer_account( txn_out );

  return FD_RUNTIME_EXECUTE_SUCCESS;
}

int
fd_executor_resolve_aluts( fd_runtime_t *      runtime,
                           fd_bank_t *         bank,
                           fd_txn_in_t const * txn_in,
                           fd_acct_addr_t *    alt ) {
  fd_txn_t const * txn = TXN( txn_in->txn );
  if( FD_UNLIKELY( txn->transaction_version!=FD_TXN_V0 ) ) return FD_RUNTIME_EXECUTE_SUCCESS;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/runtime/src/bank/address_lookup_table.rs#L45-L49 */
  fd_slot_hashes_t slot_hashes_view[1];
  if( FD_UNLIKELY( !fd_sysvar_cache_slot_hashes_view( runtime->sysvar_cache, slot_hashes_view ) ) ) {
    FD_LOG_DEBUG(( "fd_executor_resolve_aluts(): failed to get slot hashes" ));
    return FD_RUNTIME_TXN_ERR_ACCOUNT_NOT_FOUND;
  }

  /* The scheduler resolves the tables as of its root.  If that worked,
     it gives the same as here for some time, and the memo says for how
     long (fd_alut_slot_max).  If it did not work, there is nothing in
     the memo: which error it is, if it still is one, comes from here. */
  int known = fd_txn_memo_alt_get( txn_in->memo, bank->f.slot, txn->addr_table_adtl_cnt, alt );
  if( FD_LIKELY( known && !fd_executor_verify_memo ) ) {
    runtime->metrics.alut_known_cnt++;
    return FD_RUNTIME_EXECUTE_SUCCESS;
  }

  /* Resolve the ALT against the parent.  This is because the
     scheduler does not treat the ALT itself as a dependency, so a
     transaction resolving/reading a table can be scheduled
     concurrently with one extending/writing it.  This would violate
     the accdb acquire contract if they both used the same fork_id.
     Similar to the case of implied loader v3 ProgramData reads, we
     acquire from the parent.

     Only the fork_id changes.  The slot stays this bank's slot, which
     is always larger than the parent's last_extended_slot, and thus
     revealing every address as of the end of the parent slot.  The
     slot hashes sysvar also stays this bank's, since the deactivation
     window is relative to the executing slot.

     Unlike with implied loader v3 ProgramData, no special handling is
     needed here for loaded account data size on the ALT.  ALT size
     accounting is stateless. */
  FD_TEST( bank->parent_accdb_fork_id.val!=USHORT_MAX );
  fd_acct_addr_t   resolved[ FD_TXN_ALT_ADDR_MAX ];
  fd_acct_addr_t * to = known ? resolved : alt;
  int err = fd_runtime_load_txn_address_lookup_tables( txn, txn_in->txn->payload, runtime->accdb, bank->parent_accdb_fork_id, bank->f.slot, slot_hashes_view, to );
  if( FD_UNLIKELY( known ) ) {
    if( FD_UNLIKELY( err || memcmp( resolved, alt, txn->addr_table_adtl_cnt*sizeof(fd_acct_addr_t) ) ) ) {
      FD_LOG_CRIT(( "slot %lu transaction %lu: the lookup table addresses in its memo are wrong (error %d)", bank->f.slot, txn_in->index_in_slot, err ));
    }
    runtime->metrics.alut_known_cnt++;
    return FD_RUNTIME_EXECUTE_SUCCESS;
  }
  runtime->metrics.alut_resolved_cnt += (ulong)!!txn->addr_table_lookup_cnt;
  return err;
}

/* Resolves any address lookup tables referenced in the transaction and
   adds them to the transaction's account keys.  Returns 0 on success or
   if the transaction is a legacy transaction, and an
   FD_RUNTIME_TXN_ERR_* on failure. */
int
fd_executor_setup_txn_alut_account_keys( fd_runtime_t *      runtime,
                                         fd_bank_t *         bank,
                                         fd_txn_in_t const * txn_in,
                                         fd_txn_out_t *      txn_out ) {
  if( FD_LIKELY( TXN( txn_in->txn )->transaction_version==FD_TXN_V0 ) ) {
    ulong         adtl_cnt = TXN( txn_in->txn )->addr_table_adtl_cnt;
    fd_pubkey_t * alt      = &txn_out->accounts.keys[ txn_out->accounts.cnt ];
    if( txn_in->resolved_alt ) {
      memcpy( alt, txn_in->resolved_alt, adtl_cnt*sizeof(fd_pubkey_t) );
    } else {
      int err = fd_executor_resolve_aluts( runtime, bank, txn_in, fd_type_pun( alt ) );
      if( FD_UNLIKELY( err!=FD_RUNTIME_EXECUTE_SUCCESS ) ) return err;
    }
    txn_out->accounts.cnt += (uchar)adtl_cnt;
  }
  return FD_RUNTIME_EXECUTE_SUCCESS;
}

/* https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L548-L618 */
static inline int
fd_txn_ctx_push( fd_runtime_t *      runtime,
                 fd_txn_in_t const * txn_in,
                 fd_txn_out_t *      txn_out,
                 fd_instr_info_t *   instr,
                 int                 detect_overflow_early,
                 ulong               stack_depth_max ) {
  /* Earlier checks in the permalink are redundant since Agave maintains instr stack and trace accounts separately
     https://github.com/anza-xyz/agave/blob/v2.0.0/sdk/src/transaction_context.rs#L327-L328 */
  ulong starting_lamports_h = 0UL;
  ulong starting_lamports_l = 0UL;
  int err = fd_instr_info_sum_account_lamports( instr,
                                                txn_out,
                                                &starting_lamports_h,
                                                &starting_lamports_l );
  if( FD_UNLIKELY( err ) ) {
    return err;
  }
  instr->starting_lamports_h = starting_lamports_h;
  instr->starting_lamports_l = starting_lamports_l;

  /* Check that the caller's lamport sum has not changed.
     https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L550-L552 */
  if( runtime->instr.stack_sz>0 ) {
    /* https://github.com/anza-xyz/agave/blob/v2.0.0/sdk/src/transaction_context.rs#L330 */
    fd_exec_instr_ctx_t const * caller_instruction_context = &runtime->instr.stack[ runtime->instr.stack_sz-1 ];

    /* https://github.com/anza-xyz/agave/blob/v2.0.0/sdk/src/transaction_context.rs#L331-L332 */
    ulong original_caller_lamport_sum_h = caller_instruction_context->instr->starting_lamports_h;
    ulong original_caller_lamport_sum_l = caller_instruction_context->instr->starting_lamports_l;

    /* https://github.com/anza-xyz/agave/blob/v2.0.0/sdk/src/transaction_context.rs#L333-L334 */
    ulong current_caller_lamport_sum_h = 0UL;
    ulong current_caller_lamport_sum_l = 0UL;
    int err = fd_instr_info_sum_account_lamports( caller_instruction_context->instr,
                                                  caller_instruction_context->txn_out,
                                                  &current_caller_lamport_sum_h,
                                                  &current_caller_lamport_sum_l );
    if( FD_UNLIKELY( err ) ) {
      return err;
    }

    /* https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L550-L552 */
    if( FD_UNLIKELY( current_caller_lamport_sum_h!=original_caller_lamport_sum_h ||
                     current_caller_lamport_sum_l!=original_caller_lamport_sum_l ) ) {
      return FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR;
    }
  }

  /* Note that we don't update the trace length here - since the caller
     allocates out of the trace array, they are also responsible for
     incrementing the trace length variable.
     https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L561-L566 */
  ulong trace_length = runtime->instr.trace_length;
  if( detect_overflow_early ) {
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L567-L582 */
    trace_length += (ulong)TXN( txn_in->txn )->instr_cnt - (ulong)runtime->instr.current_idx - 1UL;
  }
  if( FD_UNLIKELY( trace_length>FD_MAX_INSTRUCTION_TRACE_LENGTH ) ) {
    return FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L602-L604 */
  if( FD_UNLIKELY( runtime->instr.stack_sz>=stack_depth_max ) ) {
    return FD_EXECUTOR_INSTR_ERR_CALL_DEPTH;
  }
  runtime->instr.stack_sz++;

  /* A beloved refactor moves sysvar instructions updating to the instruction level as of v2.2.12...
     https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L607-L617 */
  if( FD_UNLIKELY( !runtime->instr.instructions_sysvar || ( runtime->instr.stack_sz==1 && !runtime->instr.current_idx ) ) ) {
    ulong found = fd_runtime_find_index_of_account( txn_out, &fd_sysvar_instructions_id );
    runtime->instr.instructions_sysvar = found==ULONG_MAX ? ULONG_MAX : found+1UL;
  }
  if( FD_UNLIKELY( runtime->instr.instructions_sysvar!=ULONG_MAX ) ) {
    ulong idx = runtime->instr.instructions_sysvar-1UL;
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L608 */
    fd_acc_t * ref = fd_runtime_get_account_at_index( txn_in, txn_out, (ushort)idx, NULL );
    if( FD_UNLIKELY( !ref ) ) return FD_EXECUTOR_INSTR_ERR_MISSING_ACC;

    /* https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L608 */
    if( FD_UNLIKELY( runtime->accounts.refcnt[ idx ]!=0UL ) ) {
      return FD_EXECUTOR_INSTR_ERR_ACC_BORROW_FAILED;
    }

    /* https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L612-L615 */
    fd_sysvar_instructions_update_current_instr_idx( txn_out->accounts.account[ idx ], (ushort)runtime->instr.current_idx );
  }

  return FD_EXECUTOR_INSTR_SUCCESS;
}

/* fd_instr_stack_push checks for reentrancy violations and pushes the
   already-populated instr onto the instruction stack.

   https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L246-L280 */
int
fd_instr_stack_push( fd_runtime_t *      runtime,
                     fd_bank_t const *   bank,
                     fd_txn_in_t const * txn_in,
                     fd_txn_out_t *      txn_out,
                     fd_instr_info_t *   instr ) {

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L248-L250 */
  fd_pubkey_t const * program_id_pubkey = NULL;
  int err = fd_runtime_get_key_of_account_at_index( txn_out,
                                                    instr->program_id,
                                                    &program_id_pubkey );
  if( FD_UNLIKELY( err ) ) {
    return FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_PROGRAM_ID;
  }

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L251-L270 */
  if( runtime->instr.stack_sz ) {
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L252-L269 */
    uchar contains = 0;
    uchar is_last  = 0;

    // Checks all previous instructions in the stack for reentrancy
    for( uchar level=0; level<runtime->instr.stack_sz; level++ ) {
      fd_exec_instr_ctx_t * instr_ctx = &runtime->instr.stack[level];
      // Optimization: compare program id index instead of pubkey since account keys are unique
      if( instr->program_id == instr_ctx->instr->program_id ) {
        // Reentrancy not allowed unless caller is calling itself
        if( level == runtime->instr.stack_sz-1 ) {
          is_last = 1;
        }
        contains = 1;
      }
    }
    /* https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L266-L269 */
    if( FD_UNLIKELY( contains && !is_last ) ) {
      return FD_EXECUTOR_INSTR_ERR_REENTRANCY_NOT_ALLOWED;
    }
  }
  /* Push the instruction onto the stack
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L276 */
  int   detect_overflow_early = FD_FEATURE_ACTIVE_BANK( bank, early_instruction_trace_overflow_detection );
  ulong stack_depth_max       = FD_FEATURE_ACTIVE_BANK( bank, raise_cpi_nesting_limit_to_8 ) ?
                                FD_MAX_INSTRUCTION_STACK_DEPTH_SIMD_0268 : FD_MAX_INSTRUCTION_STACK_DEPTH;
  return fd_txn_ctx_push( runtime, txn_in, txn_out, instr, detect_overflow_early, stack_depth_max );
}

/* Pops an instruction and checks instruction balance.  The caller only
   reports a pop error if execution succeeded. */
int
fd_instr_stack_pop( fd_runtime_t *          runtime,
                    fd_txn_out_t *          txn_out,
                    fd_instr_info_t const * instr ) {
  /* https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L622-L624 */
  if( FD_UNLIKELY( runtime->instr.stack_sz==0 ) ) {
    return FD_EXECUTOR_INSTR_ERR_CALL_DEPTH;
  }
  runtime->instr.stack_sz--;

  /* Verify all executable accounts have no outstanding refs
     https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L631-L640 */
  for( ushort i=0; i<instr->acct_cnt; i++ ) {
    ushort idx_in_txn = instr->accounts[ i ].index_in_transaction;
    fd_acc_t const * acc = txn_out->accounts.account[ idx_in_txn ];
    ulong refcnt = runtime->accounts.refcnt[idx_in_txn];
    if( FD_UNLIKELY( acc->executable && refcnt ) ) return FD_EXECUTOR_INSTR_ERR_ACC_BORROW_OUTSTANDING;
  }

  /* Verify lamports are balanced before and after instruction
     https://github.com/anza-xyz/agave/blob/v4.5.0/transaction-context/src/transaction.rs#L626-L641 */
  ulong ending_lamports_h = 0UL;
  ulong ending_lamports_l = 0UL;
  int err = fd_instr_info_sum_account_lamports( instr,
                                                txn_out,
                                                &ending_lamports_h,
                                                &ending_lamports_l );
  if( FD_UNLIKELY( err ) ) {
    return err;
  }
  if( FD_UNLIKELY( ending_lamports_l != instr->starting_lamports_l || ending_lamports_h != instr->starting_lamports_h ) ) {
   return FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR;
  }

  return FD_EXECUTOR_INSTR_SUCCESS;
}

/* This function mimics Agave's `.and(self.pop())` functionality,
   where we always pop the instruction stack no matter what the error code is.
   https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L609 */
int
fd_execute_instr_end( fd_exec_instr_ctx_t *   instr_ctx,
                      fd_instr_info_t const * instr,
                      int                     instr_exec_result ) {
  int stack_pop_err = fd_instr_stack_pop( instr_ctx->runtime, instr_ctx->txn_out, instr );

  /* Only report the stack pop error on success */
  if( FD_UNLIKELY( instr_exec_result==FD_EXECUTOR_INSTR_SUCCESS && stack_pop_err ) ) {
    FD_TXN_PREPARE_ERR_OVERWRITE( instr_ctx->txn_out );
    FD_TXN_ERR_FOR_LOG_INSTR( instr_ctx->txn_out, stack_pop_err, instr_ctx->txn_out->err.exec_err_idx );
    instr_exec_result = stack_pop_err;
  }

  return instr_exec_result;
}

/* fd_execute_instr_failed logs that ctx's program failed with err, and
   leaves err in txn_out. */
void
fd_execute_instr_failed( fd_exec_instr_ctx_t * ctx,
                         int                   err,
                         int                   is_precompile ) {
  fd_txn_out_t * txn_out = ctx->txn_out;
  /* Log failure cases.
     We assume that the correct type of error is stored in ctx.
     Syscalls are expected to log when the error is generated, while
     native programs will be logged here.
     (This is because syscall errors often carry data with them.)

     TODO: This hackily handles cases where the exec_err and exec_err_kind
     is not set yet. We should change our native programs to set
     this in their respective processors. */
  if( !txn_out->err.exec_err ) {
    FD_TXN_PREPARE_ERR_OVERWRITE( txn_out );
    FD_TXN_ERR_FOR_LOG_INSTR( txn_out, err, txn_out->err.exec_err_idx );
    if( FD_LIKELY( !is_precompile ) ) fd_log_collector_program_failure( ctx );
  } else {
    if( FD_LIKELY( !is_precompile ) ) fd_log_collector_program_failure( ctx );
    FD_TXN_PREPARE_ERR_OVERWRITE( txn_out );
    FD_TXN_ERR_FOR_LOG_INSTR( txn_out, err, txn_out->err.exec_err_idx );
  }
}

static int
execute_instr( fd_runtime_t *      runtime,
               fd_bank_t *         bank,
               fd_txn_in_t const * txn_in,
               fd_txn_out_t *      txn_out,
               fd_instr_info_t *   instr ) {
  if( FD_UNLIKELY( fd_exec_spec_tls_bind && fd_exec_spec_tls_bind->stop && FD_VOLATILE_CONST( *fd_exec_spec_tls_bind->stop ) ) ) {
    fd_exec_spec_tls_bind->stopped = 1;
    return FD_EXECUTOR_INSTR_ERR_GENERIC_ERR;
  }

  if( FD_UNLIKELY( runtime->instr.stack_sz ) ) runtime->metrics.cpi_cum++;
  else                                         runtime->metrics.instr_cum++;

  fd_sysvar_cache_t const * sysvar_cache = runtime->sysvar_cache;
  int instr_exec_result = fd_instr_stack_push( runtime, bank, txn_in, txn_out, instr );
  if( FD_UNLIKELY( instr_exec_result ) ) {
    FD_TXN_PREPARE_ERR_OVERWRITE( txn_out );
    FD_TXN_ERR_FOR_LOG_INSTR( txn_out, instr_exec_result, txn_out->err.exec_err_idx );
    return instr_exec_result;
  }

  /* `process_executable_chain()`
      https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L630-L732 */
  fd_exec_instr_ctx_t * ctx = &runtime->instr.stack[ runtime->instr.stack_sz - 1 ];
  *ctx = (fd_exec_instr_ctx_t) {
    .instr        = instr,
    .sysvar_cache = sysvar_cache,
    .runtime      = runtime,
    .txn_in       = txn_in,
    .txn_out      = txn_out,
    .bank         = bank,
  };

  if( FD_UNLIKELY( !runtime->log.log_collector->disabled ) ) {
    fd_base58_encode_32( txn_out->accounts.keys[ instr->program_id ].uc, NULL, ctx->program_id_base58 );
  }

  /* Look up the native program. We check for precompiles within the lookup function as well.
     https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L511 */
  fd_exec_instr_fn_t native_prog_fn;
  uchar              is_precompile;
  int                err = fd_executor_lookup_native_program( txn_out->accounts.account[ instr->program_id ],
                                                              bank,
                                                              &native_prog_fn,
                                                              &is_precompile );

  if( FD_UNLIKELY( err ) ) {
    FD_TXN_PREPARE_ERR_OVERWRITE( txn_out );
    FD_TXN_ERR_FOR_LOG_INSTR( txn_out, err, txn_out->err.exec_err_idx );
    return fd_execute_instr_end( ctx, instr, err );
  }

  if( FD_LIKELY( native_prog_fn!=NULL ) ) {
    /* If this branch is taken, we've found an entrypoint to execute.
       Precompiles run without program log lines.
       https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L614-L627 */
    if( FD_LIKELY( !is_precompile ) ) fd_log_collector_program_invoke( ctx );

    /* Only reset the return data when executing a native builtin program (not a precompile)
       https://github.com/anza-xyz/agave/blob/v4.5.0/program-runtime/src/invoke_context.rs#L669-L670 */
    if( FD_LIKELY( !is_precompile ) ) {
      txn_out->details.return_data.len = 0;
      txn_out->details.return_data.program_id = (fd_pubkey_t){0};
    }

    /* Execute the native program. */
    instr_exec_result = native_prog_fn( ctx );
  } else {
    /* Unknown program. In this case specifically, we should not log the program id. */
    instr_exec_result = FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_PROGRAM_ID;
    FD_TXN_PREPARE_ERR_OVERWRITE( txn_out );
    FD_TXN_ERR_FOR_LOG_INSTR( txn_out, instr_exec_result, txn_out->err.exec_err_idx );
    return fd_execute_instr_end( ctx, instr, instr_exec_result );
  }

  if( FD_LIKELY( instr_exec_result==FD_EXECUTOR_INSTR_SUCCESS ) ) {
    /* Log success */
    if( FD_LIKELY( !is_precompile ) ) fd_log_collector_program_success( ctx );
  } else {
    fd_execute_instr_failed( ctx, instr_exec_result, is_precompile );
  }

  return fd_execute_instr_end( ctx, instr, instr_exec_result );
}

int
fd_execute_instr( fd_runtime_t *      runtime,
                  fd_bank_t *         bank,
                  fd_txn_in_t const * txn_in,
                  fd_txn_out_t *      txn_out,
                  fd_instr_info_t *   instr ) {
  int call_err;
  if( FD_LIKELY( fd_vm_call( runtime, bank, txn_in, txn_out, instr, NULL, &call_err ) ) ) return call_err;

  fd_exec_workload_t * census = fd_exec_workload_tls;
  if( FD_LIKELY( !census ) ) return execute_instr( runtime, bank, txn_in, txn_out, instr );

  fd_compute_budget_details_t const * budget = &txn_out->details.compute_budget;
  fd_exec_workload_instr_begin( census, &txn_out->accounts.keys[ instr->program_id ], !!runtime->instr.stack_sz, budget->compute_meter );
  int err = execute_instr( runtime, bank, txn_in, txn_out, instr );
  fd_exec_workload_instr_end( census, budget->compute_meter );
  return err;
}

/* fd_executor_setup_accounts_for_txn_bundle is the bundle counterpart of
   fd_executor_setup_accounts_for_txn.  A bundle's accounts are acquired
   once, up-front, for the whole bundle by
   fd_runtime_prepare_bundle_accounts, so this never acquires and never
   resets the shared pool (prepare owns it): it resolves the txn's keys
   and binds every account (and programdata) to the pre-acquired pool.
   Each bind must succeed; a miss means prepare did not acquire an
   account this txn references, which is a bug. */

void
fd_executor_setup_accounts_for_txn_bundle( fd_runtime_t *      runtime,
                                           fd_txn_in_t const * txn_in,
                                           fd_txn_out_t *      txn_out ) {
  /* The key list was resolved once up-front by
     fd_runtime_prepare_bundle_accounts.  Bind every transaction account
     to the shared pre-acquired pool. */
  fd_runtime_compute_writable( TXN( txn_in->txn ), txn_out->accounts.keys, txn_out->accounts.cnt, txn_out->accounts.is_writable );
  for( ushort i=0; i<txn_out->accounts.cnt; i++ ) {
    txn_out->accounts.account_acquired[ i ] = 0U;
    runtime->accounts.refcnt[ i ]           = 0UL;

    fd_acc_t * acc = txn_out->accounts.account[ i ];
    FD_TEST( acc );

    /* If the prior bundle txn drained the account to zero lamports,
       the next txn must observe the reclaimed account, matching the
       tombstone reset the accdb applies on a fresh acquire: empty
       data, non-executable, system owner.
       https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/account_loader.rs#L297-L314 */
    if( FD_UNLIKELY( !acc->lamports ) ) {
      acc->data_len   = 0UL;
      acc->executable = 0;
      memset( acc->owner, 0, 32UL );
    }

    txn_out->accounts.starting_lamports[ i ] = acc->lamports;
    txn_out->accounts.starting_data_len[ i ] = acc->data_len;
    memcpy( &txn_out->accounts.starting_owner[ i ], acc->owner, sizeof(fd_pubkey_t) );

    /* Iterate backwards through previous bundle txns to find the relevant
       account.  No duplicate accounts can be loaded in a bundle. */
    int found = 0;
    for( ulong p=txn_in->bundle.prev_txn_cnt; p>0UL && !found; p-- ) {
      fd_txn_out_t * prev_txn = txn_in->bundle.prev_txn_outs[ p-1UL ];
      for( ushort k=0; k<prev_txn->accounts.cnt; k++ ) {
        /* Only match if the txn owns the reference to the account. */
        if( !prev_txn->accounts.account_acquired[ k ] ||
            !fd_pubkey_eq( &prev_txn->accounts.keys[ k ], &txn_out->accounts.keys[ i ] ) ) continue;
        found = 1;

        /* If this txn writes the account, transfer ownership of the accdb
          ref to it and carry forward the vote and stake cache update
          flags.  The owner commits the account if any bundle txn up to
          it touched it. */
        if( txn_out->accounts.is_writable[ i ] ) {
          txn_out->accounts.stake_update[ i ]    |= prev_txn->accounts.stake_update[ k ]; prev_txn->accounts.stake_update[ k ] = 0;
          txn_out->accounts.vote_update [ i ]    |= prev_txn->accounts.vote_update [ k ]; prev_txn->accounts.vote_update [ k ] = 0;
          txn_out->accounts.touched     [ i ]    |= prev_txn->accounts.touched     [ k ];
          prev_txn->accounts.account_acquired[ k ]  = 0U;
          txn_out->accounts.account_acquired[ i ] = 1U;
        }
        break;
      }
    }

    if( !found ) txn_out->accounts.account_acquired[ i ] = 1U;
  }

  /* Watch plain zero-data non-payer accounts for generalized Tier-2
     [least, most] balance-room shifts (writable accounts first: tip
     accounts, SOL vaults, transfer targets; then read-only signers).
     Ask >= 1 immediately because zero vs non-zero lamports changes
     loaded_accounts_data_size by TRANSACTION_ACCOUNT_BASE_SIZE (64 B). */
  if( FD_UNLIKELY( fd_exec_payer_tls ) ) {
    fd_exec_payer_track_init( fd_exec_payer_tls, txn_out->accounts.cnt, txn_out->accounts.account );
    for( int pass=0; pass<2; pass++ ) {
      for( ulong i=1UL; i<txn_out->accounts.cnt; i++ ) {
        if( (!txn_out->accounts.is_writable[ i ]) != pass ) continue;
        fd_acc_t const * a = txn_out->accounts.account[ i ];
        if( a && !a->prior_data_len && !a->prior_executable ) {
          fd_exec_payer_watch_extra( a, (ushort)i );
          fd_exec_payer_ask( a, a->lamports, 1UL );
        }
      }
    }
  }

  txn_out->accounts.is_setup         = 1;
  txn_out->accounts.nonce_idx_in_txn = ULONG_MAX;
}

/* A preflight rejection restricts the acquire to payer and possible
   nonce.  Actual validation and error selection still happen later. */
static int
fd_executor_txn_will_fail( fd_bank_t *              bank,
                           fd_txn_in_t const *      txn_in,
                           fd_txn_out_t *           txn_out,
                           fd_accdb_found_t const * found,
                           fd_acc_t * const *       staged,
                           ulong *                  out_loaded_sz,
                           ushort *                 instructions_idx ) {
  *instructions_idx = USHORT_MAX;
  fd_acc_t const * payer = staged ? staged[ FD_FEE_PAYER_TXN_IDX ] : NULL;
  ulong fee_payer_lamp = payer ? payer->prior_lamports : found[ FD_FEE_PAYER_TXN_IDX ].lamports;
  ulong fee_payer_dlen = payer ? ( fee_payer_lamp ? payer->prior_data_len : 0UL ) : found[ FD_FEE_PAYER_TXN_IDX ].data_len;
  ulong min_balance    = fee_payer_dlen ? fd_rent_exempt_minimum_balance( &bank->f.rent, FD_SYSTEM_PROGRAM_NONCE_DLEN ) : 0UL;
  ulong fee            = fd_ulong_sat_add( txn_out->details.execution_fee, txn_out->details.priority_fee );
  if( (fee_payer_dlen && fee_payer_dlen!=FD_SYSTEM_PROGRAM_NONCE_DLEN) ||
      fee_payer_lamp<fd_ulong_sat_add( min_balance, fee ) ||
      fd_executor_check_static_account_rent_state_transition( fee_payer_lamp, fee_payer_lamp-fee, fee_payer_dlen, &bank->f.rent,
                                                              FD_FEATURE_ACTIVE_BANK( bank, relax_post_exec_min_balance_check ) ) ) {
    *out_loaded_sz = 0UL;
    fd_runtime_compute_writable( TXN( txn_in->txn ), txn_out->accounts.keys, txn_out->accounts.cnt, txn_out->accounts.is_writable );
    return 1;
  }

  *out_loaded_sz = fd_account_load_flags( TXN( txn_in->txn ), txn_out->accounts.keys, txn_out->accounts.cnt,
                                          txn_out->accounts.is_writable, found, staged, instructions_idx );
  return *out_loaded_sz>txn_out->details.compute_budget.loaded_accounts_data_size_limit &&
         !fd_sysvar_instructions_offsets_overflow( TXN( txn_in->txn ) );
}

int
fd_executor_peek_program( fd_accdb_t *             accdb,
                          fd_accdb_found_t const * found,
                          fd_pubkey_t *            programdata_key ) {
  uchar          data[ SIZE_OF_PROGRAM ];
  fd_bpf_state_t state[1];
  if( FD_LIKELY( !fd_accdb_peek( accdb, found, fd_solana_bpf_loader_upgradeable_program_id.key, SIZE_OF_PROGRAM, data ) ) ) return 0;
  if( FD_UNLIKELY( fd_bpf_loader_program_get_state2( data, SIZE_OF_PROGRAM, state )!=FD_EXECUTOR_INSTR_SUCCESS ) ) return 0;
  if( FD_UNLIKELY( state->discriminant!=FD_BPF_STATE_PROGRAM ) ) return 0;
  *programdata_key = state->inner.program.programdata_address;
  return 1;
}

int
fd_executor_setup_accounts_plan( fd_runtime_t *           runtime,
                                 fd_bank_t *              bank,
                                 fd_txn_in_t const *      txn_in,
                                 fd_txn_out_t *           txn_out,
                                 fd_account_load_plan_t * plan ) {
  if( plan ) plan->cnt = 0U;
  uchar const *    pubkeys[ MAX_TX_ACCOUNT_LOCKS ];
  fd_accdb_found_t found  [ MAX_TX_ACCOUNT_LOCKS ];
  int              acquire_writable[ MAX_TX_ACCOUNT_LOCKS ];
  ulong            acquire_cnt = 0UL;

  runtime->accounts.account_cnt    = 0UL;
  runtime->accounts.executable_cnt = 0UL;

  txn_out->accounts.cnt = (uchar)TXN( txn_in->txn )->acct_addr_cnt;
  fd_pubkey_t * tx_accs = (fd_pubkey_t *)((uchar *)txn_in->txn->payload + TXN( txn_in->txn )->acct_addr_off);
  for( ulong i=0UL; i<TXN( txn_in->txn )->acct_addr_cnt; i++ ) txn_out->accounts.keys[ i ] = tx_accs[ i ];

  txn_out->accounts.executable_cnt   = 0UL;
  txn_out->accounts.executable_apart = 0;

  int err = fd_executor_setup_txn_alut_account_keys( runtime, bank, txn_in, txn_out );
  if( FD_UNLIKELY( err!=FD_RUNTIME_EXECUTE_SUCCESS ) ) return err;

  /* Validate before acquiring.  On the ordinary path the lock walk
     also builds the lookup array.  Overrides pack it below. */
  fd_exec_spec_bind_t * sb = fd_exec_spec_tls_bind;
  int has_bindings = sb && sb->cnt;
  ulong local_seen[64];
  ulong * seen = plan ? plan->seen : local_seen;
  err = validate_account_locks( bank, txn_in, txn_out, has_bindings ? NULL : pubkeys, seen );
  if( FD_UNLIKELY( err!=FD_RUNTIME_EXECUTE_SUCCESS ) ) return err;

  /* One look into the index for each account not already bound by a
     speculative WaveState/overlay override.  It tells whether the
     transaction will fail, and the acquire below starts from it. */
  FD_STATIC_ASSERT( FD_EXEC_SPEC_BIND_MAX<=UCHAR_MAX, spec_bind_idx_fits );
  uchar                 bind_of[ MAX_TX_ACCOUNT_LOCKS ];
  fd_accdb_fork_id_t    fork_id = sb && sb->use_fork ? sb->fork_id : bank->accdb_fork_id;
  fd_acc_t ** staged = NULL;
  ulong need_cnt = txn_out->accounts.cnt;
  if( FD_UNLIKELY( has_bindings ) ) {
    staged = txn_out->accounts.account;
    need_cnt = 0UL;
    /* WaveState bindings arrive in transaction order with holes.
       Advance only on a match.  A missing key need not search all
       later bindings if they match later transaction keys. */
    uint prefix = 0U;
    for( uint i=0U; i<txn_out->accounts.cnt; i++ ) {
      fd_pubkey_t const * key = &txn_out->accounts.keys[i];
      if( FD_LIKELY( prefix<sb->cnt && fd_pubkey_eq( key, &sb->acct[prefix].key ) ) ) {
        bind_of[i] = (uchar)prefix;
        staged[i]  = sb->acct[prefix].staged;
        FD_TEST( staged[i] );
        prefix++;
      } else {
        staged[i] = NULL;
        pubkeys[need_cnt++] = key->uc;
      }
    }

    /* Other callers can supply unused, repeated or unordered keys.
       Lock validation made transaction keys unique, so the consumed
       prefix cannot match a hole.  Search the suffix in first-match
       order and rebuild the find list before preflight. */
    if( FD_UNLIKELY( prefix<sb->cnt && need_cnt ) ) {
      need_cnt = 0UL;
      for( uint i=0U; i<txn_out->accounts.cnt; i++ ) {
        if( staged[i] ) continue;
        fd_pubkey_t const * key = &txn_out->accounts.keys[i];
        uint s = prefix;
        while( s<sb->cnt && !fd_pubkey_eq( key, &sb->acct[s].key ) ) s++;
        if( s<sb->cnt ) {
          bind_of[i] = (uchar)s;
          staged[i]  = sb->acct[s].staged;
          FD_TEST( staged[i] );
        } else pubkeys[need_cnt++] = key->uc;
      }
    }
  }
  fd_accdb_find( runtime->accdb, fork_id, need_cnt, pubkeys, found );

  /* If the transaction will fail, only acquire the fee payer and the
     potential nonce account (first account of the first instruction). */
  fd_txn_t const * txn       = TXN( txn_in->txn );
  ulong            loaded_sz;
  ushort           instructions_idx;
  int              will_fail = fd_executor_txn_will_fail( bank, txn_in, txn_out, found, staged, &loaded_sz, &instructions_idx );
  ulong            nonce_idx = (txn->instr_cnt && txn->instr[ 0 ].acct_cnt) ? fd_txn_get_instr_accts( &txn->instr[ 0 ], txn_in->txn->payload )[ 0 ] : 0UL;

  /* A skipped override must not look bound to its caller. */
  if( FD_UNLIKELY( sb ) ) {
    sb->bound_cnt = 0U;
    for( uint s=0U; s<sb->cnt; s++ ) sb->acct[ s ].idx_in_txn = -1;
  }

  /* The programdata accounts of the transaction's programs do not need
     to be declared in the transaction account keys, but everything has
     to be acquired at once: with a part already held, two transactions
     could wait for each other.  So the programs are read first, without
     holding them.  pd_write, pd_len and pd_lamports are of the version
     that this fork has of its own.  Without one, pd_len is ULONG_MAX. */
  ushort           pd_cnt = 0;
  fd_pubkey_t      pd_key     [ MAX_TX_ACCOUNT_LOCKS ];
  uchar const *    pd_pubkey  [ MAX_TX_ACCOUNT_LOCKS ];
  fd_accdb_found_t pd_found   [ MAX_TX_ACCOUNT_LOCKS ]; /* as the parent fork sees it */
  int              pd_write   [ MAX_TX_ACCOUNT_LOCKS ];
  ulong            pd_len     [ MAX_TX_ACCOUNT_LOCKS ];
  ulong            pd_lamports[ MAX_TX_ACCOUNT_LOCKS ];
  ulong            pd_sz = 0UL;

  /* found and pubkeys already omit staged accounts.  Only a failed
     preflight can leave holes.  Compact towards the front and only
     keep an index map if the acquisition can be sparse. */
  int   sparse = has_bindings || will_fail;
  uchar acquire_idx[ MAX_TX_ACCOUNT_LOCKS ];
  ulong next = 0UL;
  for( ushort i=0U; i<txn_out->accounts.cnt; i++ ) {
    fd_acc_t * override = staged ? staged[i] : NULL;
    ulong src = next;
    next += !override;
    runtime->accounts.refcnt[i] = 0UL;
    if( FD_UNLIKELY( will_fail && i!=FD_FEE_PAYER_TXN_IDX && i!=nonce_idx ) ) {
      txn_out->accounts.account[i]          = NULL;
      txn_out->accounts.account_acquired[i] = 0U;
      continue;
    }

    fd_pubkey_t programdata_key[1];
    if( FD_UNLIKELY( override ) ) {
      fd_exec_spec_acct_t * binding = &sb->acct[ bind_of[i] ];
      binding->idx_in_txn = (int)i;
      sb->bound_cnt++;
      txn_out->accounts.account_acquired[i]  = 0U;
      txn_out->accounts.starting_lamports[i] = override->prior_lamports;
      txn_out->accounts.starting_data_len[i] = override->prior_data_len;
      memcpy( &txn_out->accounts.starting_owner[i], override->prior_owner, sizeof(fd_pubkey_t) );

      fd_bpf_state_t program_loader_state[1];
      if( memcmp( override->owner, fd_solana_bpf_loader_upgradeable_program_id.key, 32UL ) ) continue;
      if( FD_UNLIKELY( fd_bpf_loader_program_get_state( override, program_loader_state )!=FD_EXECUTOR_INSTR_SUCCESS ) ) continue;
      if( FD_UNLIKELY( program_loader_state->discriminant!=FD_BPF_STATE_PROGRAM ) ) continue;
      *programdata_key = program_loader_state->inner.program.programdata_address;
    } else {
      ulong k = acquire_cnt++;
      if( FD_UNLIKELY( k!=src ) ) {
        pubkeys[k] = pubkeys[src];
        found[k]   = found[src];
      }
      acquire_writable[k] = (int)txn_out->accounts.is_writable[i];
      if( FD_UNLIKELY( sparse ) ) acquire_idx[k] = (uchar)i;

      /* Same necessary conditions as fd_accdb_peek.  In particular,
         do not trust a WaveState record outside its version check. */
      if( !found[k].lamports || found[k].data_len<SIZE_OF_PROGRAM ) continue;
      if( FD_LIKELY( !fd_executor_peek_program( runtime->accdb, &found[k], programdata_key ) ) ) continue;
    }

    /* If the programdata account is already one of the transaction's
       declared accounts (e.g. a loader Upgrade/Extend lists it as a
       writable instruction account), do NOT acquire it a second time.
       A second acquire of the same (pubkey, fork) while it is held
       writable violates the accdb acquire contract
       (a writable acquire must not overlap any other acquire of the
       same account on the same fork; see fd_accdb.h).  It is also
       redundant: fd_runtime_get_executable_account() always prefers the
       declared account over runtime->accounts.executable[], so the
       read-only copy would never be read. */
    if( FD_UNLIKELY( programdata_declared( txn_out, programdata_key, seen ) ) ) continue;

    FD_TEST( bank->parent_accdb_fork_id.val!=USHORT_MAX );
    pd_write   [ pd_cnt ] = 0;
    pd_len     [ pd_cnt ] = ULONG_MAX;
    pd_lamports[ pd_cnt ] = 0UL;
    int own = fd_accdb_find_programdata( runtime->accdb, bank->accdb_fork_id, bank->parent_accdb_fork_id, programdata_key->uc,
                                         &pd_found[ pd_cnt ], &pd_write[ pd_cnt ], &pd_len[ pd_cnt ], &pd_lamports[ pd_cnt ] );
    if( FD_UNLIKELY( !pd_found[ pd_cnt ].lamports ) ) {
      /* Record only a PD that is live on the current fork.  A dead one
         (created and closed within this slot) must contribute nothing,
         matching Agave, whose load_account returns None for a
         zero-lamport account. */
      if( own && pd_lamports[ pd_cnt ] ) {
        ushort s = txn_out->accounts.executable_skipped_cnt++;
        txn_out->accounts.executable_skipped_key[ s ] = *programdata_key;
        txn_out->accounts.executable_skipped_len[ s ] = pd_len[ pd_cnt ];
      }
      continue;
    }

    pd_key   [ pd_cnt ] = *programdata_key;
    pd_pubkey[ pd_cnt ] = pd_key[ pd_cnt ].uc;
    int dup = 0;
    for( ushort j=0; j<pd_cnt; j++ ) dup |= fd_pubkey_eq( &pd_key[ pd_cnt ], &pd_key[ j ] );
    if( FD_LIKELY( !dup ) ) pd_sz += own ? ( pd_lamports[ pd_cnt ] ? pd_len[ pd_cnt ] : 0UL ) : pd_found[ pd_cnt ].data_len;
    pd_cnt++;
  }

  /* If the programdata pushes the transaction over its loaded accounts
     data size limit, the transaction fails before executing.  Record
     the programdata sizes for that check instead of loading them. */
  if( FD_UNLIKELY( pd_cnt && loaded_sz+pd_sz>txn_out->details.compute_budget.loaded_accounts_data_size_limit ) ) {
    for( ushort i=0; i<pd_cnt; i++ ) {
      int own = pd_len[ i ]!=ULONG_MAX;
      if( own && !pd_lamports[ i ] ) continue;
      ushort s = txn_out->accounts.executable_skipped_cnt++;
      txn_out->accounts.executable_skipped_key[ s ] = pd_key[ i ];
      txn_out->accounts.executable_skipped_len[ s ] = own ? pd_len[ i ] : pd_found[ i ].data_len;
    }
    pd_cnt = 0;
  }

  /* This runs even with nothing to acquire (a transaction that will
     fail loads only its fee payer and nonce account, and both may be
     speculative overrides): the release that ends the transaction
     expects the acquire to be open. */
  FD_TEST( next==need_cnt && acquire_cnt<=need_cnt );
  FD_TEST( runtime->accounts.executable_cnt+pd_cnt<=FD_PACK_MAX_TXN_PER_BUNDLE*MAX_TX_ACCOUNT_LOCKS );
  fd_acc_t * accs  = &runtime->accounts.account   [ runtime->accounts.account_cnt    ];
  fd_acc_t * execs = &runtime->accounts.executable[ runtime->accounts.executable_cnt ];
  fd_accdb_acquire_ab( runtime->accdb, fork_id,
                       acquire_cnt, pubkeys, acquire_writable, found, accs,
                       pd_cnt,      pd_pubkey,                         pd_found,      execs );

  /* Only use the acquired images for charging.  A parent lookup can
     have fallen back from a WaveState hint.  Keep sysvar serialization
     and every possible programdata read at its original position.
     In particular the loader decoder records reads for early runs. */
  FD_STATIC_ASSERT( FD_RUNTIME_ACC_SZ_MAX+FD_TRANSACTION_ACCOUNT_BASE_SIZE<=UINT_MAX/MAX_TX_ACCOUNT_LOCKS, load_span_fits );
  if( sparse ) plan = NULL;
  ulong base = FD_FEATURE_ACTIVE_BANK( bank, formalize_loaded_transaction_data_size ) ? FD_TRANSACTION_ACCOUNT_BASE_SIZE : 0UL;
  ulong bytes = 0UL;
  for( ushort k=0U; k<acquire_cnt; k++ ) {
    ushort i = sparse ? acquire_idx[k] : k;
    fd_acc_t * acc = accs+k;
    txn_out->accounts.account[i]          = acc;
    txn_out->accounts.account_acquired[i] = 1U;
    txn_out->accounts.starting_lamports[i] = acc->prior_lamports;
    txn_out->accounts.starting_data_len[i] = acc->prior_data_len;
    memcpy( &txn_out->accounts.starting_owner[i], acc->owner, sizeof(fd_pubkey_t) );
    if( plan ) {
      if( FD_UNLIKELY( i==instructions_idx ||
                       !memcmp( acc->owner, fd_solana_bpf_loader_upgradeable_program_id.key, 32UL ) ) ) {
        plan->idx  [plan->cnt] = i;
        plan->bytes[plan->cnt] = bytes;
        plan->cnt++;
        bytes = 0UL;
      } else {
        /* The payer pays the base even if the fee drains it.  Each
           accdb payload is bounded to 10 MiB, at most 96 in a txn. */
        if( !i ) bytes += FD_TRANSACTION_ACCOUNT_BASE_SIZE + acc->data_len;
        else if( acc->lamports ) bytes += base + acc->data_len;
      }
    }
  }
  if( plan ) {
    plan->idx  [plan->cnt] = (ushort)txn_out->accounts.cnt;
    plan->bytes[plan->cnt] = bytes;
    plan->cnt++;
  }
  /* Access trackers tell accounts by the address of their data */
  if( FD_UNLIKELY( fd_vm_mvcc_tls_access_hook ) ) {
    for( ulong i=0UL; i<acquire_cnt; i++ ) fd_accdb_acc_own( &accs[ i ] );
  }
  runtime->accounts.account_cnt += acquire_cnt;

  int acquired_from_parent = bank->parent_accdb_fork_id.val!=bank->accdb_fork_id.val;
  for( ushort i=0; i<pd_cnt; i++ ) {
    txn_out->accounts.executable[ i ]              = &execs[ i ];
    txn_out->accounts.executable_from_parent[ i ]  = acquired_from_parent;
    txn_out->accounts.executable_pd_write[ i ]     = pd_write[ i ];
    txn_out->accounts.executable_cur_len[ i ]      = pd_len[ i ];
    txn_out->accounts.executable_cur_lamports[ i ] = pd_lamports[ i ];
  }
  runtime->accounts.executable_cnt += pd_cnt;

  /* Watch plain zero-data non-payer accounts for generalized Tier-2
     [least, most] balance-room shifts (writable accounts first: tip
     accounts, SOL vaults, transfer targets; then read-only signers).
     Ask >= 1 immediately because zero vs non-zero lamports changes
     loaded_accounts_data_size by TRANSACTION_ACCOUNT_BASE_SIZE (64 B). */
  if( FD_UNLIKELY( fd_exec_payer_tls ) ) {
    fd_exec_payer_track_init( fd_exec_payer_tls, txn_out->accounts.cnt, txn_out->accounts.account );
    for( int pass=0; pass<2; pass++ ) {
      for( ulong i=1UL; i<txn_out->accounts.cnt; i++ ) {
        if( (!txn_out->accounts.is_writable[ i ]) != pass ) continue;
        fd_acc_t const * a = txn_out->accounts.account[ i ];
        if( a && !a->prior_data_len && !a->prior_executable ) {
          fd_exec_payer_watch_extra( a, (ushort)i );
          fd_exec_payer_ask( a, a->lamports, 1UL );
        }
      }
    }
  }

  txn_out->accounts.is_setup         = 1;
  txn_out->accounts.nonce_idx_in_txn = ULONG_MAX;
  txn_out->accounts.executable_cnt   = pd_cnt;
  txn_out->accounts.executable_apart = 1;
  return FD_RUNTIME_EXECUTE_SUCCESS;
}

int
fd_executor_setup_accounts_for_txn( fd_runtime_t *      runtime,
                                    fd_bank_t *         bank,
                                    fd_txn_in_t const * txn_in,
                                    fd_txn_out_t *      txn_out ) {
  return fd_executor_setup_accounts_plan( runtime, bank, txn_in, txn_out, NULL );
}

int
fd_executor_txn_verify( fd_ed25519_verifier_t *  verifier,
                        fd_txn_p_t const * const txns[],
                        ulong                    txn_cnt ) {
  uchar const * msgs       [ FD_ED25519_VERIFIER_SIG_MAX ];
  ulong         msg_szs    [ FD_ED25519_VERIFIER_SIG_MAX ];
  uchar const * sigs       [ FD_ED25519_VERIFIER_SIG_MAX ];
  uchar const * public_keys[ FD_ED25519_VERIFIER_SIG_MAX ];
  int           results    [ FD_ED25519_VERIFIER_SIG_MAX ];

  ulong sig_cnt = 0UL;
  for( ulong i=0UL; i<txn_cnt; i++ ) {
    fd_txn_p_t const * txn_p = txns[ i ];
    if( fd_exec_gpu_txn_sig_is_verified( txn_p ) ) continue;
    fd_txn_t const *   txn   = TXN( txn_p );
    uchar const *      msg   = txn_p->payload + txn->message_off;
    ulong              msg_sz = fd_txn_msg_sz( txn, txn_p->payload_sz );
    FD_TEST( sig_cnt+txn->signature_cnt<=FD_ED25519_VERIFIER_SIG_MAX );
    for( ulong j=0UL; j<txn->signature_cnt; j++ ) {
      msgs       [ sig_cnt ] = msg;
      msg_szs    [ sig_cnt ] = msg_sz;
      sigs       [ sig_cnt ] = txn_p->payload + txn->signature_off + 64UL*j;
      public_keys[ sig_cnt ] = txn_p->payload + txn->acct_addr_off + 32UL*j;
      sig_cnt++;
    }
  }
  if( !sig_cnt ) return FD_RUNTIME_EXECUTE_SUCCESS;

  fd_ed25519_verifier_verify_sigs( verifier, msgs, msg_szs, sigs, public_keys, results, sig_cnt );
  for( ulong k=0UL; k<sig_cnt; k++ ) {
    if( FD_UNLIKELY( results[ k ]!=FD_ED25519_SUCCESS ) ) return FD_RUNTIME_TXN_ERR_SIGNATURE_FAILURE;
  }
  return FD_RUNTIME_EXECUTE_SUCCESS;
}

static int
fd_executor_txn_check( fd_bank_t *    bank,
                       fd_txn_out_t * txn_out ) {
  int   err                 = 0;
  ulong starting_lamports_l = 0UL;
  ulong starting_lamports_h = 0UL;
  ulong ending_lamports_l   = 0UL;
  ulong ending_lamports_h   = 0UL;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/transaction_account_state_info.rs#L105-L125 */
  for( ulong i=0UL; i<txn_out->accounts.cnt; i++ ) {
    fd_acc_t * acc = txn_out->accounts.account[ i ];
    if( FD_UNLIKELY( !txn_out->accounts.is_writable[ i ] ) ) continue;

    /* The fee payer's starting balance is its post-fee-deduction
       balance. */
    ulong starting_lamports = i!=FD_FEE_PAYER_TXN_IDX ? txn_out->accounts.starting_lamports[ i ]
                                                      : txn_out->accounts.fee_payer_rollback_lamports;

    ulong pre_len  = txn_out->accounts.starting_data_len[ i ];
    ulong min_pre  = fd_rent_exempt_minimum_balance( &bank->f.rent, pre_len );
    ulong min_post = FD_LIKELY( pre_len==acc->data_len ) ? min_pre : fd_rent_exempt_minimum_balance( &bank->f.rent, acc->data_len );

    /* What is asked below about the balance of any watched account, and
       that it does not end below zero (see fd_exec_payer.h) */
    if( FD_UNLIKELY( fd_exec_payer_tls ) ) {
      fd_exec_payer_ask( acc, starting_lamports, 1UL      );
      fd_exec_payer_ask( acc, starting_lamports, min_pre  );
      fd_exec_payer_ask( acc, acc->lamports,     0UL      );
      fd_exec_payer_ask( acc, acc->lamports,     1UL      );
      fd_exec_payer_ask( acc, acc->lamports,     min_post );
    }

    /* Tips for bundles are collected in the bank: a user submitting a
       bundle must include a instruction that transfers lamports to
       a specific tip account.  Tips accumulated through the slot.

       The delta must be measured against this txn's starting balance,
       not acc->prior_lamports.  For a tip account reused across bundle
       txns, prior_lamports stays anchored to the on-chain pre-image, so
       using it here would re-count the credit from earlier bundle txns
       and inflate bank->f.tips.  starting_lamports[] holds the carried-
       forward balance (== prior_lamports for freshly acquired accounts). */
    if( FD_UNLIKELY( fd_pack_tip_is_tip_account( fd_type_pun_const( txn_out->accounts.keys[ i ].uc ) ) ) ) {
      txn_out->details.tips += fd_ulong_sat_sub( acc->lamports, starting_lamports );
    }

    fd_uwide_inc( &ending_lamports_h, &ending_lamports_l, ending_lamports_h, ending_lamports_l, acc->lamports );
    fd_uwide_inc( &starting_lamports_h, &starting_lamports_l, starting_lamports_h, starting_lamports_l, starting_lamports );


    /* Get pre-exec rent states
       https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/transaction_processor.rs#L1149-L1156 */
    fd_rent_state_t pre_state = get_pre_exec_account_rent_state(
      starting_lamports,
      pre_len,
      min_pre,
      FD_FEATURE_ACTIVE_BANK( bank, relax_post_exec_min_balance_check )
    );

    /* Post-exec rent states
       https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/transaction_processor.rs#L1198-L1212 */
    int relax_rent_exempt_criteria = FD_FEATURE_ACTIVE_BANK( bank, relax_post_exec_min_balance_check ) &&
                                     pre_len>=acc->data_len &&
                                     pre_state.discriminant==FD_RENT_STATE_RENT_EXEMPT &&
                                     !memcmp( &txn_out->accounts.starting_owner[ i ], acc->owner, sizeof(fd_pubkey_t) );
    fd_rent_state_t post_state = get_post_exec_account_rent_state(
      acc->lamports,
      acc->data_len,
      min_post,
      &pre_state,
      starting_lamports,
      relax_rent_exempt_criteria
    );

    /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/transaction_account_state_info.rs#L105-L125 */
    err = fd_executor_check_rent_state_with_account( &txn_out->accounts.keys[ i ], &pre_state, &post_state );
    if( FD_UNLIKELY( err!=FD_RUNTIME_EXECUTE_SUCCESS ) ) return err;

    if     ( !memcmp( acc->owner, &fd_solana_stake_program_id, sizeof(fd_pubkey_t) ) ) txn_out->accounts.stake_update[ i ] = 1;
    else if( !memcmp( acc->owner, &fd_solana_vote_program_id,  sizeof(fd_pubkey_t) ) ) txn_out->accounts.vote_update[ i ] = 1;
  }

  /* The fee payer (account index 0) is debited during loading, outside
     the VM, so it carries no touch flag but must still be written back.
     https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/transaction_processor.rs#L1249-L1253 */
  txn_out->accounts.touched[ 0 ] = 1;

  /* https://github.com/anza-xyz/agave/blob/v4.5.0/svm/src/transaction_processor.rs#L1259-L1265 */
  if( FD_UNLIKELY( ending_lamports_l!=starting_lamports_l || ending_lamports_h!=starting_lamports_h ) ) {
    return FD_RUNTIME_TXN_ERR_UNBALANCED_TRANSACTION;
  }

  return FD_RUNTIME_EXECUTE_SUCCESS;
}


int
fd_execute_txn( fd_runtime_t *      runtime,
                fd_bank_t *         bank,
                fd_txn_in_t const * txn_in,
                fd_txn_out_t *      txn_out ) {

  bool dump_insn = runtime->log.dump_proto_ctx &&
                   bank->f.slot>=runtime->log.dump_proto_ctx->dump_proto_start_slot &&
                   runtime->log.dump_proto_ctx->dump_instr_to_pb;

  if( FD_UNLIKELY( runtime->log.log_collector ) ) fd_log_collector_init( runtime->log.log_collector, runtime->log.enable_log_collector );

  fd_txn_t const * txn = TXN( txn_in->txn );
  for( ushort i=0; i<txn->instr_cnt; i++ ) {
    /* Set up the instr info for the current instruction */
    fd_instr_info_t * instr_info = &runtime->instr.trace[ runtime->instr.trace_length++ ];
    fd_instr_info_init_from_txn_instr( instr_info, txn_in, txn_out, &txn->instr[ i ] );

    if( FD_UNLIKELY( dump_insn ) ) {
      // Capture the input and convert it into a Protobuf message
      fd_dump_instr_to_protobuf( runtime, bank, txn_in, txn_out, instr_info, i );
    }

    /* Update the current executing instruction index */
    runtime->instr.current_idx = i;

    /* Execute the current instruction */
    int instr_exec_result = fd_execute_instr( runtime, bank, txn_in, txn_out, instr_info );
    if( FD_UNLIKELY( instr_exec_result!=FD_EXECUTOR_INSTR_SUCCESS ) ) {
      if( FD_UNLIKELY( txn_out->err.exec_err_idx==UINT_MAX ) ) txn_out->err.exec_err_idx = i;
      return FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR;
    }
  }

  /* TODO: This function needs to be split out of fd_execute_txn and be placed
     into the replay tile once it is implemented. */
  return fd_executor_txn_check( bank, txn_out );
}

int
fd_executor_consume_cus( fd_txn_out_t * txn_out,
                         ulong          cus ) {
  ulong new_cus   =  txn_out->details.compute_budget.compute_meter - cus;
  int   underflow = (txn_out->details.compute_budget.compute_meter < cus);
  if( FD_UNLIKELY( underflow ) ) {
    txn_out->details.compute_budget.compute_meter = 0UL;
    return FD_EXECUTOR_INSTR_ERR_COMPUTE_BUDGET_EXCEEDED;
  }
  txn_out->details.compute_budget.compute_meter = new_cus;
  return FD_EXECUTOR_INSTR_SUCCESS;
}

/* fd_executor_instr_strerror() returns the error message corresponding to err,
   intended to be logged by log_collector, or an empty string if the error code
   should be omitted in logs for whatever reason.  Omitted examples are success,
   custom error. See also fd_log_collector_program_failure(). */
FD_FN_CONST char const *
fd_executor_instr_strerror( int err ) {

  switch( err ) {
  case FD_EXECUTOR_INSTR_SUCCESS                                : return ""; // not used
  case FD_EXECUTOR_INSTR_ERR_GENERIC_ERR                        : return "generic instruction error";
  case FD_EXECUTOR_INSTR_ERR_INVALID_ARG                        : return "invalid program argument";
  case FD_EXECUTOR_INSTR_ERR_INVALID_INSTR_DATA                 : return "invalid instruction data";
  case FD_EXECUTOR_INSTR_ERR_INVALID_ACC_DATA                   : return "invalid account data for instruction";
  case FD_EXECUTOR_INSTR_ERR_ACC_DATA_TOO_SMALL                 : return "account data too small for instruction";
  case FD_EXECUTOR_INSTR_ERR_INSUFFICIENT_FUNDS                 : return "insufficient funds for instruction";
  case FD_EXECUTOR_INSTR_ERR_INCORRECT_PROGRAM_ID               : return "incorrect program id for instruction";
  case FD_EXECUTOR_INSTR_ERR_MISSING_REQUIRED_SIGNATURE         : return "missing required signature for instruction";
  case FD_EXECUTOR_INSTR_ERR_ACC_ALREADY_INITIALIZED            : return "instruction requires an uninitialized account";
  case FD_EXECUTOR_INSTR_ERR_UNINITIALIZED_ACCOUNT              : return "instruction requires an initialized account";
  case FD_EXECUTOR_INSTR_ERR_UNBALANCED_INSTR                   : return "sum of account balances before and after instruction do not match";
  case FD_EXECUTOR_INSTR_ERR_MODIFIED_PROGRAM_ID                : return "instruction illegally modified the program id of an account";
  case FD_EXECUTOR_INSTR_ERR_EXTERNAL_ACCOUNT_LAMPORT_SPEND     : return "instruction spent from the balance of an account it does not own";
  case FD_EXECUTOR_INSTR_ERR_EXTERNAL_DATA_MODIFIED             : return "instruction modified data of an account it does not own";
  case FD_EXECUTOR_INSTR_ERR_READONLY_LAMPORT_CHANGE            : return "instruction changed the balance of a read-only account";
  case FD_EXECUTOR_INSTR_ERR_READONLY_DATA_MODIFIED             : return "instruction modified data of a read-only account";
  case FD_EXECUTOR_INSTR_ERR_EXECUTABLE_MODIFIED                : return "instruction changed executable bit of an account";
  case FD_EXECUTOR_INSTR_ERR_NOT_ENOUGH_ACC_KEYS                : return "insufficient account keys for instruction";
  case FD_EXECUTOR_INSTR_ERR_ACC_DATA_SIZE_CHANGED              : return "program other than the account's owner changed the size of the account data";
  case FD_EXECUTOR_INSTR_ERR_ACC_BORROW_FAILED                  : return "instruction tries to borrow reference for an account which is already borrowed";
  case FD_EXECUTOR_INSTR_ERR_ACC_BORROW_OUTSTANDING             : return "instruction left account with an outstanding borrowed reference";
  case FD_EXECUTOR_INSTR_ERR_CUSTOM_ERR                         : return ""; // custom handling via txn_ctx->err.custom_err
  case FD_EXECUTOR_INSTR_ERR_INVALID_ERR                        : return "program returned invalid error code";
  case FD_EXECUTOR_INSTR_ERR_EXECUTABLE_ACCOUNT_NOT_RENT_EXEMPT : return "executable accounts must be rent exempt";
  case FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_PROGRAM_ID             : return "Unsupported program id";
  case FD_EXECUTOR_INSTR_ERR_CALL_DEPTH                         : return "Cross-program invocation call depth too deep";
  case FD_EXECUTOR_INSTR_ERR_MISSING_ACC                        : return "An account required by the instruction is missing";
  case FD_EXECUTOR_INSTR_ERR_REENTRANCY_NOT_ALLOWED             : return "Cross-program invocation reentrancy not allowed for this instruction";
  case FD_EXECUTOR_INSTR_ERR_MAX_SEED_LENGTH_EXCEEDED           : return "Length of the seed is too long for address generation";
  case FD_EXECUTOR_INSTR_ERR_INVALID_SEEDS                      : return "Provided seeds do not result in a valid address";
  case FD_EXECUTOR_INSTR_ERR_INVALID_REALLOC                    : return "Failed to reallocate account data";
  case FD_EXECUTOR_INSTR_ERR_COMPUTE_BUDGET_EXCEEDED            : return "Computational budget exceeded";
  case FD_EXECUTOR_INSTR_ERR_PRIVILEGE_ESCALATION               : return "Cross-program invocation with unauthorized signer or writable account";
  case FD_EXECUTOR_INSTR_ERR_PROGRAM_ENVIRONMENT_SETUP_FAILURE  : return "Failed to create program execution environment";
  case FD_EXECUTOR_INSTR_ERR_PROGRAM_FAILED_TO_COMPLETE         : return "Program failed to complete";
  case FD_EXECUTOR_INSTR_ERR_ACC_IMMUTABLE                      : return "Account is immutable";
  case FD_EXECUTOR_INSTR_ERR_INCORRECT_AUTHORITY                : return "Incorrect authority provided";
  case FD_EXECUTOR_INSTR_ERR_BORSH_IO_ERROR                     : return "Failed to serialize or deserialize account data"; // truncated
  case FD_EXECUTOR_INSTR_ERR_ACC_NOT_RENT_EXEMPT                : return "An account does not have enough lamports to be rent-exempt";
  case FD_EXECUTOR_INSTR_ERR_INVALID_ACC_OWNER                  : return "Invalid account owner";
  case FD_EXECUTOR_INSTR_ERR_ARITHMETIC_OVERFLOW                : return "Program arithmetic overflowed";
  case FD_EXECUTOR_INSTR_ERR_UNSUPPORTED_SYSVAR                 : return "Unsupported sysvar";
  case FD_EXECUTOR_INSTR_ERR_ILLEGAL_OWNER                      : return "Provided owner is not allowed";
  case FD_EXECUTOR_INSTR_ERR_MAX_ACCS_DATA_ALLOCS_EXCEEDED      : return "Accounts data allocations exceeded the maximum allowed per transaction";
  case FD_EXECUTOR_INSTR_ERR_MAX_ACCS_EXCEEDED                  : return "Max accounts exceeded";
  case FD_EXECUTOR_INSTR_ERR_MAX_INSN_TRACE_LENS_EXCEEDED       : return "Max instruction trace length exceeded";
  case FD_EXECUTOR_INSTR_ERR_BUILTINS_MUST_CONSUME_CUS          : return "Builtin programs must consume compute units";
  default: break;
  }

  return "";
}
