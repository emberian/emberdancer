/* fd_solfuzz_exec.c contains internal executors */

#include "fd_solfuzz_private.h"
#include "fd_gossip_harness.h"
#include "generated/block.pb.h"
#include "generated/instr.pb.h"
#include "generated/txn.pb.h"
#include "generated/bundle.pb.h"
#include "generated/vm.pb.h"
#include "generated/vm_serialization.pb.h"
#include "generated/cost.pb.h"
#include "generated/elf.pb.h"
#include "generated/shred.pb.h"
#include "generated/gossip.pb.h"

#include "../fd_executor_err.h"

#include <stdio.h> /* printf */

/*
 * fixtures
 */

static int
sol_compat_cmp_binary_strict( void const * effects,
                              void const * expected,
                              fd_pb_msgdesc_t const * encode_type,
                              fd_spad_t * spad ) {
#define MAX_SZ 32*1024*1024
FD_SPAD_FRAME_BEGIN( spad ) {
  if( effects==NULL ) {
    FD_LOG_WARNING(( "No output effects" ));
    return 0;
  }

  /* Note: Most likely this spad allocation won't fail. If it does, you may need to bump
     the allocated spad memory amount in fd_exec_sol_compat.c. */
  ulong out_sz = MAX_SZ;
  uchar * out = fd_spad_alloc( spad, 1UL, out_sz );
  if( !fd_pb_encode( encode_type, effects, out, &out_sz ) ) {
    FD_LOG_WARNING(( "Error encoding effects" ));
    return 0;
  }

  ulong exp_sz = MAX_SZ;
  uchar * exp = fd_spad_alloc( spad, 1UL, exp_sz );
  if( !fd_pb_encode( encode_type, expected, exp, &exp_sz ) ) {
    FD_LOG_WARNING(( "Error encoding expected" ));
    return 0;
  }

  if( out_sz!=exp_sz ) {
    FD_LOG_WARNING(( "Binary cmp failed: different size. out_sz=%lu exp_sz=%lu", out_sz, exp_sz  ));
    return 0;
  }
  if( !fd_memeq( out, exp, out_sz ) ) {
    FD_LOG_WARNING(( "Binary cmp failed: different values." ));
    return 0;
  }

  return 1;
} FD_SPAD_FRAME_END;
#undef MAX_SIZE
}

static int
_diff_txn_acct( fd_exec_test_acct_state_t * expected,
                fd_exec_test_acct_state_t * actual ) {
  /* AcctState -> address (This must hold true when calling this function!) */
  if( FD_UNLIKELY( !fd_memeq( expected->address, actual->address, sizeof(fd_pubkey_t) ) ) ) {
    FD_LOG_CRIT(( "diff algorithm error" ));
  }

  /* AcctState -> lamports */
  if( expected->lamports != actual->lamports ) {
    FD_LOG_WARNING(( "Lamports mismatch: expected=%lu actual=%lu", expected->lamports, actual->lamports ));
    return 0;
  }

  /* AcctState -> data_hash */
  if( expected->data_repr.data_hash != actual->data_repr.data_hash ) {
    FD_LOG_WARNING(( "Account data hash mismatch: expected=%016lx actual=%016lx", expected->data_repr.data_hash, actual->data_repr.data_hash ));
    return 0;
  }

  /* AcctState -> executable */
  if( expected->executable != actual->executable ) {
    FD_LOG_WARNING(( "Executable mismatch: expected=%d actual=%d", expected->executable, actual->executable ));
    return 0;
  }

  /* AcctState -> owner */
  if( !fd_memeq( expected->owner, actual->owner, sizeof(fd_pubkey_t) ) ) {
    FD_BASE58_ENCODE_32_BYTES( expected->owner, expected_b58 );
    FD_BASE58_ENCODE_32_BYTES( actual->owner,   actual_b58   );
    FD_LOG_WARNING(( "Owner mismatch: expected=%s, actual=%s", expected_b58, actual_b58 ));
    return 0;
  }

  return 1;
}


static int
_diff_accounts( fd_exec_test_acct_state_t * expected,
                uint                   expected_count,
                fd_exec_test_acct_state_t * actual,
                uint                   actual_count ) {
  // Verify that the number of accounts are the same
  if( expected_count != actual_count ) {
    FD_LOG_WARNING(( "Account states count mismatch: expected=%u actual=%u", expected_count, actual_count ));
    return 0;
  }

  // Verify that the account states are the same
  for( ulong i = 0; i < expected_count; ++i ) {
    uchar found = 0;
    for( ulong j = 0; j < actual_count; ++j ) {
      if( fd_memeq( expected[i].address, actual[j].address, sizeof(fd_pubkey_t) ) ) {
        found = 1;
        if( !_diff_txn_acct( &expected[i], &actual[j] ) ) {
          return 0;
        }
        break;
      }
    }
    if( !found ) {
      FD_BASE58_ENCODE_32_BYTES( expected[i].address, a );
      FD_LOG_WARNING(( "Account state not found in actual: expected=%s", a ));
      return 0;
    }
  }

  return 1;
}

static int
sol_compat_cmp_txn( fd_exec_test_txn_result_t *  expected,
                    fd_exec_test_txn_result_t *  actual ) {
  /* TxnResult -> executed */
  if( expected->executed != actual->executed ) {
    FD_LOG_WARNING(( "Executed mismatch: expected=%d actual=%d", expected->executed, actual->executed ));
    return 0;
  }

  /* TxnResult -> modified_accounts */
  if( !_diff_accounts( expected->modified_accounts, expected->modified_accounts_count, actual->modified_accounts, actual->modified_accounts_count ) ) {
    return 0;
  }

  /* TxnResult -> rollback_accounts */
  if( !_diff_accounts( expected->rollback_accounts, expected->rollback_accounts_count, actual->rollback_accounts, actual->rollback_accounts_count ) ) {
    return 0;
  }

  /* TxnResult -> txn_error */
  if( expected->txn_error != actual->txn_error ) {
    FD_LOG_WARNING(( "Txn error mismatch: expected=%u actual=%u", expected->txn_error, actual->txn_error ));
    return 0;
  }

  /* TxnResult -> instruction_error */
  if( expected->instruction_error != actual->instruction_error ) {
    FD_LOG_WARNING(( "Instruction error mismatch: expected=%u actual=%u", expected->instruction_error, actual->instruction_error ));
    return 0;
  }

  if( expected->instruction_error ) {
    /* TxnResult -> instruction_error_index */
    if( expected->instruction_error_index != actual->instruction_error_index ) {
      FD_LOG_WARNING(( "Instruction error index mismatch: expected=%u actual=%u", expected->instruction_error_index, actual->instruction_error_index ));
      return 0;
    }

    /* TxnResult -> custom_error */
    if( expected->instruction_error == (ulong) -FD_EXECUTOR_INSTR_ERR_CUSTOM_ERR && expected->custom_error != actual->custom_error ) {
      FD_LOG_WARNING(( "Custom error mismatch: expected=%u actual=%u", expected->custom_error, actual->custom_error ));
      return 0;
    }
  }

  /* TxnResult -> return_data_hash */
  if( expected->return_data_hash != actual->return_data_hash ) {
    FD_LOG_WARNING(( "Return data hash mismatch: expected=%016lx actual=%016lx", expected->return_data_hash, actual->return_data_hash ));
    return 0;
  }

  /* TxnResult -> executed_units */
  if( expected->executed_units != actual->executed_units ) {
    FD_LOG_WARNING(( "Executed units mismatch: expected=%lu actual=%lu", expected->executed_units, actual->executed_units ));
    return 0;
  }

  /* TxnResult -> depleted_units */
  if( expected->depleted_units != actual->depleted_units ) {
    FD_LOG_WARNING(( "Depleted units mismatch: expected=%lu actual=%lu", expected->depleted_units, actual->depleted_units ));
    return 0;
  }

  /* TxnResult -> fee_details */
  if( expected->has_fee_details != actual->has_fee_details ) {
    FD_LOG_WARNING(( "Has fee details mismatch: expected=%d actual=%d", expected->has_fee_details, actual->has_fee_details ));
    return 0;
  }

  if( expected->has_fee_details ) {
    if( expected->fee_details.transaction_fee != actual->fee_details.transaction_fee ) {
      FD_LOG_WARNING(( "Transaction fee mismatch: expected=%lu actual=%lu", expected->fee_details.transaction_fee, actual->fee_details.transaction_fee ));
      return 0;
    }

    if( expected->fee_details.prioritization_fee != actual->fee_details.prioritization_fee ) {
      FD_LOG_WARNING(( "Priority fee mismatch: expected=%lu actual=%lu", expected->fee_details.prioritization_fee, actual->fee_details.prioritization_fee ));
      return 0;
    }
  }

  /* TxnResult -> loaded_accounts_data_size */
  if( expected->loaded_accounts_data_size != actual->loaded_accounts_data_size ) {
    FD_LOG_WARNING(( "Loaded accounts data size mismatch: expected=%lu actual=%lu", expected->loaded_accounts_data_size, actual->loaded_accounts_data_size ));
    return 0;
  }

  return 1;
}

int
fd_solfuzz_pb_instr_fixture( fd_solfuzz_runner_t * runner,
                             uchar const *         in,
                             ulong                 in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_instr_fixture_t fixture[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_instr_fixture_desc, &fixture, in, in_sz, runner->spad ) ) ) {
    FD_LOG_WARNING(( "Invalid instr fixture." ));
    fd_spad_pop( runner->spad );
    return 0;
  }

  int ok = 0;
  // Execute
  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, &fixture->input, &output, fd_solfuzz_pb_instr_run );

  // Compare effects
  ok = sol_compat_cmp_binary_strict( output, &fixture->output, &fd_exec_test_instr_effects_desc, runner->spad );
  fd_spad_pop( runner->spad );
  return ok;
}

/* One run of a sweep.  Returns the units left. */
static ulong
sweep_run( fd_solfuzz_runner_t *          runner,
           char const *                   name,
           fd_exec_test_instr_context_t * in,
           ulong                          budget,
           int                            text ) {
  fd_spad_push( runner->spad );
  in->cu_avail  = budget;
  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, in, &output, fd_solfuzz_pb_instr_run );
  FD_TEST( output );
  fd_exec_test_instr_effects_t const * e = output;
  ulong h = fd_hash( 1UL, &e->return_data_hash, sizeof(e->return_data_hash) );
  for( ulong i=0UL; i<e->modified_accounts_count; i++ ) {
    fd_exec_test_acct_state_t const * a = &e->modified_accounts[ i ];
    fd_pb_bytes_array_t const *       d = fd_solfuzz_acct_data( a );
    h = fd_hash( h, a->address, 32UL );
    h = fd_hash( h, a->owner,   32UL );
    h = fd_ulong_hash( h^(ulong)a->lamports );
    h = fd_ulong_hash( h^(ulong)!!a->executable );
    if( d ) h = fd_hash( h, d->bytes, d->size );
  }
  fd_solfuzz_witness_t const * w    = fd_solfuzz_witness;
  ulong                        left = (ulong)e->cu_avail;
  printf( "%s budget %lu result %d custom %u left %lu used_up %lu accounts %016lx log %lu %016lx calls %lu %016lx\n",
          name, budget, (int)e->result, (uint)e->custom_err, left, (ulong)e->depleted_units, h, w->log_sz, w->log_hash, w->call_cnt, w->call_hash );
  if( text ) { /* a length and a string at a time, see fd_log_collector.h */
    for( ulong i=0UL; i<w->log_sz; i++ ) putchar( w->log[ i ]>=0x20 && w->log[ i ]<0x7f ? w->log[ i ] : '\n' );
    putchar( '\n' );
  }
  fd_spad_pop( runner->spad );
  return left;
}

int
fd_solfuzz_pb_instr_sweep( fd_solfuzz_runner_t * runner,
                           char const *          name,
                           uchar const *         in,
                           ulong                 in_sz,
                           int                   text ) {
  fd_spad_push( runner->spad );
  fd_exec_test_instr_fixture_t fixture[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_instr_fixture_desc, &fixture, in, in_sz, runner->spad ) ) ) {
    FD_LOG_WARNING(( "Invalid instr fixture." ));
    fd_spad_pop( runner->spad );
    return 0;
  }
  fd_solfuzz_witness->want = 1;
  fd_exec_test_instr_context_t * ctx = &fixture->input;
  ulong top  = fd_ulong_max( ctx->cu_avail, 200000UL );
  ulong used = top-sweep_run( runner, name, ctx, top, text );
  if( used ) {
    sweep_run( runner, name, ctx, used+1UL, text );
    for( ulong i=0UL; i<=16UL && i<=used; i++ ) sweep_run( runner, name, ctx, used-i, text );
    ulong rnd = fd_hash( 3UL, name, strlen( name ) );
    for( ulong i=0UL; i<24UL && used>17UL; i++ ) sweep_run( runner, name, ctx, fd_ulong_hash( rnd+i )%used, text );
  }
  fd_solfuzz_witness->want = 0;
  fd_spad_pop( runner->spad );
  return 1;
}

int
fd_solfuzz_pb_txn_fixture( fd_solfuzz_runner_t * runner,
                           uchar const *         in,
                           ulong                 in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_txn_fixture_t fixture[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_txn_fixture_desc, &fixture, in, in_sz, runner->spad ) ) ) {
    FD_LOG_WARNING(( "Invalid txn fixture." ));
    fd_spad_pop( runner->spad );
    return 0;
  }

  int ok = 0;
  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, &fixture->input, &output, fd_solfuzz_pb_txn_run );
  if( FD_LIKELY( output ) ) {
    // Compare effects
    fd_exec_test_txn_result_t * effects = output;
    ok = sol_compat_cmp_txn( &fixture->output, effects );
  }
  fd_spad_pop( runner->spad );

  return ok;
}

int
fd_solfuzz_pb_bundle_fixture( fd_solfuzz_runner_t * runner,
                              uchar const *         in,
                              ulong                 in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_bundle_fixture_t fixture[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_bundle_fixture_desc, &fixture, in, in_sz, runner->spad ) ) ) {
    FD_LOG_WARNING(( "Invalid bundle fixture." ));
    fd_spad_pop( runner->spad );
    return 0;
  }

  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, &fixture->input, &output, fd_solfuzz_pb_bundle_run );
  int ok = sol_compat_cmp_binary_strict( output, &fixture->output, &fd_exec_test_bundle_effects_desc, runner->spad );
  fd_spad_pop( runner->spad );

  return ok;
}

int
fd_solfuzz_pb_block_fixture( fd_solfuzz_runner_t * runner,
                             uchar const *         in,
                             ulong                 in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_block_fixture_t fixture[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_block_fixture_desc, &fixture, in, in_sz, runner->spad ) ) ) {
    FD_LOG_WARNING(( "Invalid block fixture" ));
    fd_spad_pop( runner->spad );
    return 0;
  }

  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, &fixture->input, &output, fd_solfuzz_pb_block_run );
  int ok = sol_compat_cmp_binary_strict( output, &fixture->output, &fd_exec_test_block_effects_desc, runner->spad );
  fd_spad_pop( runner->spad );

  return ok;
}

int
fd_solfuzz_pb_syscall_fixture( fd_solfuzz_runner_t * runner,
                               uchar const *         in,
                               ulong                 in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_syscall_fixture_t fixture[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_syscall_fixture_desc, &fixture, in, in_sz, runner->spad ) ) ) {
    FD_LOG_WARNING(( "Invalid syscall fixture." ));
    fd_spad_pop( runner->spad );
    return 0;
  }

  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, &fixture->input, &output, fd_solfuzz_pb_syscall_run );
  int ok = sol_compat_cmp_binary_strict( output, &fixture->output, &fd_exec_test_syscall_effects_desc, runner->spad );
  fd_spad_pop( runner->spad );

  return ok;
}

int
fd_solfuzz_pb_elf_loader_fixture( fd_solfuzz_runner_t * runner,
                                  uchar const *         in,
                                  ulong                 in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_elf_loader_fixture_t fixture[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_elf_loader_fixture_desc, &fixture, in, in_sz, runner->spad ) ) ) {
    FD_LOG_WARNING(( "Invalid elf loader fixture." ));
    fd_spad_pop( runner->spad );
    return 0;
  }

  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, &fixture->input, &output, fd_solfuzz_pb_elf_loader_run );
  int ok = sol_compat_cmp_binary_strict( output, &fixture->output, &fd_exec_test_elf_loader_effects_desc, runner->spad );
  fd_spad_pop( runner->spad );

  return ok;
}

int
fd_solfuzz_pb_shred_fixture( fd_solfuzz_runner_t * runner,
                             uchar const *         in,
                             ulong                 in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_shred_parse_fixture_t fixture[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_shred_parse_fixture_desc, &fixture, in, in_sz, runner->spad ) ) ) {
    FD_LOG_WARNING(( "Invalid shred fixture." ));
    fd_spad_pop( runner->spad );
    return 0;
  }

  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, &fixture->input, &output, fd_solfuzz_pb_shred_run );
  int ok = sol_compat_cmp_binary_strict( output, &fixture->output, &fd_exec_test_shred_parse_effects_desc, runner->spad );
  fd_spad_pop( runner->spad );

  return ok;
}

int
fd_solfuzz_pb_vm_serialize_fixture( fd_solfuzz_runner_t * runner,
                                    uchar const *         in,
                                    ulong                 in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_vm_serialization_fixture_t fixture[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_vm_serialization_fixture_desc, &fixture, in, in_sz, runner->spad ) ) ) {
    FD_LOG_WARNING(( "Invalid vm serialization fixture." ));
    fd_spad_pop( runner->spad );
    return 0;
  }

  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, &fixture->input, &output, fd_solfuzz_pb_vm_serialize_run );
  int ok = sol_compat_cmp_binary_strict( output, &fixture->output, &fd_exec_test_vm_serialization_effects_desc, runner->spad );
  fd_spad_pop( runner->spad );

  return ok;
}

int
fd_solfuzz_pb_cost_fixture( fd_solfuzz_runner_t * runner,
                            uchar const *         in,
                            ulong                 in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_cost_fixture_t fixture[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_cost_fixture_desc, &fixture, in, in_sz, runner->spad ) ) ) {
    FD_LOG_WARNING(( "Invalid cost fixture." ));
    fd_spad_pop( runner->spad );
    return 0;
  }

  void * output = NULL;
  fd_solfuzz_pb_execute_wrapper( runner, &fixture->input, &output, fd_solfuzz_pb_cost_run );
  int ok = sol_compat_cmp_binary_strict( output, &fixture->output, &fd_exec_test_cost_result_desc, runner->spad );
  fd_spad_pop( runner->spad );

  return ok;
}

int
fd_solfuzz_pb_gossip_fixture( fd_solfuzz_runner_t * runner,
                              uchar const *         in,
                              ulong                 in_sz ) {
  fd_spad_push( runner->spad );
  fd_exec_test_gossip_fixture_t fixture[1] = {0};
  if( FD_UNLIKELY( !fd_pb_decode( &fd_exec_test_gossip_fixture_desc, &fixture, in, in_sz, runner->spad ) ) ) {
    FD_LOG_WARNING(( "Invalid gossip fixture." ));
    fd_spad_pop( runner->spad );
    return 0;
  }

  int ok = 0;

  uchar const * input    = fixture->input ? fixture->input->bytes : NULL;
  ulong         input_sz = fixture->input ? fixture->input->size  : 0UL;

  ulong   out_sz = 32UL*1024UL*1024UL;
  uchar * out    = fd_spad_alloc( runner->spad, 1UL, out_sz );
  if( !fd_solfuzz_gossip_decode( runner, out, &out_sz, input, input_sz ) ) {
    FD_LOG_WARNING(( "No output effects" ));
  } else {
    ulong   exp_sz = 32UL*1024UL*1024UL;
    uchar * exp    = fd_spad_alloc( runner->spad, 1UL, exp_sz );
    if( !fd_pb_encode( &fd_exec_test_gossip_effects_desc, &fixture->output, exp, &exp_sz ) ) {
      FD_LOG_WARNING(( "Error encoding expected" ));
    } else if( out_sz!=exp_sz ) {
      FD_LOG_WARNING(( "Binary cmp failed: different size. out_sz=%lu exp_sz=%lu", out_sz, exp_sz ));
    } else if( !fd_memeq( out, exp, out_sz ) ) {
      FD_LOG_WARNING(( "Binary cmp failed: different values." ));
    } else {
      ok = 1;
    }
  }

  fd_spad_pop( runner->spad );

  return ok;
}
