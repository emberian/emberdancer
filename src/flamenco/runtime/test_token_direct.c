/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Transactions of token instructions, run with the direct paths of
   fd_exec_conveyor.c off and on.  The program in the VM is the
   reference: result, compute units left, return data and every account
   have to be the same.

   contrib/emberdancer-bench/token_fastpath_fuzz.py holds single
   instructions against the VM.  Here are the cases that one instruction
   in an empty transaction cannot make: a compute unit limit that is
   exactly what the transaction takes, or one unit less, or that runs
   out inside any of its instructions; a heap frame that is paid for;
   accounts that an earlier instruction of the same transaction created,
   funded, wrote or closed; return data left by another instruction; the
   program under the upgradeable loader, where the direct path is
   entered ahead of the loader's own checks.

     test_token_direct --spl spl_token.so --token22 spl_token_2022.so

   Without the programs there is nothing to compare with, and the test
   is skipped. */
#define _GNU_SOURCE
#include "fd_runtime.h"
#include "fd_exec_conveyor.h"
#include "test_token_txns.h"

static fd_svm_mini_t * g_mini;
static fd_txn_out_t    g_out;

/* What a transaction left */
struct outcome {
  int   committable;
  int   fees_only;
  int   txn_err;
  int   exec_err;
  uint  exec_err_idx;
  uint  custom_err;
  ulong cu_left;
  long  resize;
  ulong ret_len;
  uchar ret_prog[ 32 ];
  uchar ret[ 64 ];
  ulong acct_cnt;
  struct {
    ulong lamports;
    ulong data_len;
    int   executable;
    uchar owner[ 32 ];
    uchar data[ 384 ];
  } acct[ 24 ];
};
typedef struct outcome outcome_t;

#define MODE_VM     (0)
#define MODE_DIRECT (1)
#define MODE_VERIFY (2) /* both, inside the library: it stops at a difference in logs or in what counts as written too */

static void
run( fd_bank_t *  bank,
     fd_txn_p_t * txn,
     int          mode,
     outcome_t *  o ) {
  fd_exec_conveyor_set_token_fastpath( mode==MODE_VM ? FD_EXEC_TOKEN_FASTPATH_OFF : FD_EXEC_TOKEN_FASTPATH_ALL );
  fd_exec_conveyor_set_verify_token_fastpath( mode==MODE_VERIFY );
  fd_txn_in_t in = { .txn = txn, .index_in_slot = 0UL };
  g_out.err.is_committable = 1;
  fd_runtime_prepare_and_execute_txn( g_mini->runtime, bank, &in, &g_out );

  memset( o, 0, sizeof(outcome_t) );
  o->committable  = g_out.err.is_committable;
  o->fees_only    = g_out.err.is_fees_only;
  o->txn_err      = g_out.err.txn_err;
  if( o->txn_err ) {
    o->exec_err     = g_out.err.exec_err;
    o->exec_err_idx = g_out.err.exec_err_idx;
    o->custom_err   = g_out.err.custom_err;
  }
  o->cu_left = g_out.details.compute_budget.compute_meter;
  if( o->committable && !o->txn_err ) {
    o->resize  = g_out.details.accounts_resize_delta;
    o->ret_len = g_out.details.return_data.len;
    FD_TEST( o->ret_len<=sizeof(o->ret) );
    if( o->ret_len ) {
      memcpy( o->ret_prog, g_out.details.return_data.program_id.uc, 32UL );
      memcpy( o->ret,      g_out.details.return_data.data,          o->ret_len );
    }
    o->acct_cnt = g_out.accounts.cnt;
    FD_TEST( o->acct_cnt<=24UL );
    for( ulong i=0UL; i<o->acct_cnt; i++ ) {
      fd_acc_t const * a = g_out.accounts.account[ i ];
      if( FD_UNLIKELY( !a ) ) continue;
      o->acct[ i ].lamports   = a->lamports;
      o->acct[ i ].data_len   = a->data_len;
      o->acct[ i ].executable = a->executable;
      memcpy( o->acct[ i ].owner, a->owner, 32UL );
      if( !a->executable && a->data_len ) memcpy( o->acct[ i ].data, a->data, fd_ulong_min( a->data_len, sizeof(o->acct[ i ].data) ) );
    }
  }
  g_out.err.is_committable = 0; /* nothing of it is kept: the next run starts from the same accounts */
  fd_runtime_cancel_txn( g_mini->runtime, bank, &in, &g_out );
  fd_exec_conveyor_set_verify_token_fastpath( 0 );
  fd_exec_conveyor_set_token_fastpath( FD_EXEC_TOKEN_FASTPATH_OFF );
}

static int
differ( outcome_t const * a,
        outcome_t const * b,
        char const *      name,
        char const *      what,
        ulong             limit ) {
  if( FD_LIKELY( !memcmp( a, b, sizeof(outcome_t) ) ) ) return 0;
  FD_LOG_WARNING(( "%s %s, limit %lu, %s: in the VM err %d/%d at %u (custom %u), %lu units left; direct err %d/%d at %u (custom %u), %lu units left",
                   tt_t22 ? "Token-2022" : "SPL Token", name, limit, what,
                   a->txn_err, a->exec_err, a->exec_err_idx, a->custom_err, a->cu_left,
                   b->txn_err, b->exec_err, b->exec_err_idx, b->custom_err, b->cu_left ));
  for( ulong i=0UL; i<fd_ulong_max( a->acct_cnt, b->acct_cnt ); i++ ) {
    if( !memcmp( &a->acct[ i ], &b->acct[ i ], sizeof(a->acct[ i ]) ) ) continue;
    ulong j = 0UL; while( j<sizeof(a->acct[ i ].data) && a->acct[ i ].data[ j ]==b->acct[ i ].data[ j ] ) j++;
    FD_LOG_WARNING(( "  account %lu: in the VM %lu lamports, %lu bytes; direct %lu lamports, %lu bytes; first other byte %lu%s", i,
                     a->acct[ i ].lamports, a->acct[ i ].data_len, b->acct[ i ].lamports, b->acct[ i ].data_len, j,
                     memcmp( a->acct[ i ].owner, b->acct[ i ].owner, 32UL ) ? "; another owner" : "" ));
  }
  if( a->ret_len!=b->ret_len || memcmp( a->ret, b->ret, sizeof(a->ret) ) || memcmp( a->ret_prog, b->ret_prog, 32UL ) ) {
    FD_LOG_WARNING(( "  return data: in the VM %lu bytes, direct %lu", a->ret_len, b->ret_len ));
  }
  return 1;
}

/* Transactions.  Each returns 0 if it has nothing for this program. */

typedef int (* scenario_fn_t)( fd_txn_builder_t * b );

static int sc_transfer( fd_txn_builder_t * b ) {
  tt_transfer( b, K_TA, K_MINT, K_TB, K_PAYER, 10UL, -1, TT_SG );
  tt_transfer( b, K_TB, K_MINT, K_TA, K_B,      3UL, -1, TT_WS );
  return 1;
}
static int sc_checked( fd_txn_builder_t * b ) {
  tt_transfer( b, K_TA, K_MINT, K_TB, K_PAYER, 10UL, 6, TT_SG );
  tt_transfer( b, K_TA, K_MINT, K_TB, K_PAYER, 11UL, 6, TT_SG );
  tt_transfer( b, K_TB, K_MINT, K_TA, K_B,    521UL, 6, TT_WS );
  tt_transfer( b, K_TA, K_MINT, K_TB, K_PAYER,  0UL, 6, TT_SG );
  return 1;
}
static int sc_all_of_it( fd_txn_builder_t * b ) {
  tt_transfer( b, K_TA, K_MINT, K_TC, K_PAYER, 1000UL, 6, TT_SG );
  tt_close   ( b, K_TA, K_DEST, K_PAYER );
  tt_transfer( b, K_TC, K_MINT, K_TB, K_PAYER, 1000UL, 6, TT_SG );
  tt_close   ( b, K_TC, K_PAYER, K_PAYER );
  return 1;
}
static int sc_burn_mint( fd_txn_builder_t * b ) {
  tt_burn   ( b, K_TA, K_MINT, K_PAYER, 5UL, -1 );
  tt_mint_to( b, K_MINT, K_TB, K_PAYER, 7UL, -1 );
  tt_burn   ( b, K_TA, K_MINT, K_PAYER, 6UL,  6 );
  tt_mint_to( b, K_MINT, K_TA, K_PAYER, 8UL,  6 );
  tt_burn   ( b, K_TB, K_MINT, K_B,   507UL, -1 );
  tt_burn   ( b, K_TA, K_MINT, K_PAYER, 0UL, -1 );
  tt_mint_to( b, K_MINT, K_TC, K_PAYER, 0UL, -1 );
  return 1;
}
static int sc_close( fd_txn_builder_t * b ) {
  tt_close( b, K_TC, K_DEST, K_PAYER );
  tt_sys_transfer( b, K_PAYER, K_TC, 5000000UL ); /* it is there again, as an account of nobody */
  tt_close( b, K_TE, K_EMPTY, K_B );           /* by the one who may close it, to an account that is not there */
  return 1;
}
static int sc_close_to_owner( fd_txn_builder_t * b ) {
  tt_burn ( b, K_TA, K_MINT, K_PAYER, 1000UL, -1 );
  tt_close( b, K_TA, K_PAYER, K_PAYER );
  tt_close( b, K_TC, K_PAYER, K_PAYER );
  return 1;
}
static int sc_wrap( fd_txn_builder_t * b ) {
  tt_sys_transfer( b, K_PAYER, K_TW, 1234567UL );
  if( !tt_t22 ) tt_one( b, 17U, K_TW, TT_WR ); /* SyncNative */
  tt_transfer ( b, K_TW, K_WMINT, K_TW2, K_PAYER, 100UL, tt_t22 ? 9 : -1, TT_SG );
  tt_transfer ( b, K_TW, K_WMINT, K_TW2, K_PAYER, 200UL, 9, TT_SG );
  tt_close    ( b, K_TW, K_PAYER, K_PAYER );
  tt_close    ( b, K_TW2, K_DEST, K_B );
  return 1;
}
static int sc_open_use_close( fd_txn_builder_t * b ) {
  tt_fresh      ( b, K_FRESH, 0UL );
  tt_init    ( b, K_FRESH, K_MINT, K_PAYER );
  tt_mint_to ( b, K_MINT, K_FRESH, K_PAYER, 55UL, -1 );
  tt_transfer( b, K_FRESH, K_MINT, K_TB, K_PAYER, 55UL, 6, TT_SG );
  tt_close   ( b, K_FRESH, K_DEST, K_PAYER );
  tt_sys_transfer( b, K_PAYER, K_FRESH, 3000000UL );
  tt_fresh      ( b, K_FRESH, 0UL );
  tt_init    ( b, K_FRESH, K_MINT, K_B );
  return 1;
}
static int sc_open_wrapped( fd_txn_builder_t * b ) {
  tt_fresh      ( b, K_FRESH, 0UL );
  tt_init    ( b, K_FRESH, K_WMINT, K_PAYER );
  tt_transfer( b, K_FRESH, K_WMINT, K_TW2, K_PAYER, 4321UL, 9, TT_SG );
  tt_sys_transfer( b, K_PAYER, K_FRESH, 999UL );
  if( !tt_t22 ) tt_one( b, 17U, K_FRESH, TT_WR );
  tt_close   ( b, K_FRESH, K_PAYER, K_PAYER );
  return 1;
}
static int sc_open_poor( fd_txn_builder_t * b ) {
  /* K_FRESH2 has a lamport less than rent asks for, until it is sent one */
  tt_fresh       ( b, K_FRESH2, 0UL );
  tt_sys_transfer( b, K_PAYER, K_FRESH2, 1UL );
  tt_init     ( b, K_FRESH2, K_MINT, K_PAYER );
  return 1;
}
static int sc_open_too_poor( fd_txn_builder_t * b ) {
  tt_fresh  ( b, K_FRESH2, 0UL );
  tt_init( b, K_FRESH2, K_MINT, K_PAYER );
  return 1;
}
static int sc_size( fd_txn_builder_t * b ) {
  tt_one     ( b, 21U, K_MINT, 0U );
  tt_transfer( b, K_TA, K_MINT, K_TB, K_PAYER, 1UL, 6, TT_SG );
  tt_one     ( b, 21U, K_MINT, TT_WR );
  uchar d[ 3 ] = { 21U, 7U, 0U };
  TT_IX( K_PROG, d, 3UL, { K_FMINT, 0U } );
  return 1;
}
static int sc_size_then_other( fd_txn_builder_t * b ) {
  tt_one      ( b, 21U, K_MINT, 0U );
  tt_sys_transfer( b, K_PAYER, K_DEST, 1UL ); /* the system program returns nothing: the data is gone */
  return 1;
}
static int sc_freeze( fd_txn_builder_t * b ) {
  tt_freeze  ( b, 10U, K_TB, K_MINT, K_PAYER );
  tt_freeze  ( b, 11U, K_TB, K_MINT, K_PAYER );
  tt_transfer( b, K_TA, K_MINT, K_TB, K_PAYER, 1UL, 6, TT_SG );
  tt_freeze  ( b, 10U, K_TA, K_MINT, K_PAYER );
  tt_close   ( b, K_TC, K_DEST, K_PAYER );
  return 1;
}
static int sc_frozen( fd_txn_builder_t * b ) {
  tt_freeze  ( b, 10U, K_TB, K_MINT, K_PAYER );
  tt_transfer( b, K_TA, K_MINT, K_TB, K_PAYER, 1UL, 6, TT_SG ); /* fails */
  return 1;
}
static int sc_delegate( fd_txn_builder_t * b ) {
  tt_transfer( b, K_TD, K_MINT, K_TB, K_PAYER, 10UL, tt_t22 ? 6 : -1, TT_SG );
  tt_transfer( b, K_TD, K_MINT, K_TB, K_PAYER, 10UL,  6, TT_SG );
  tt_burn    ( b, K_TD, K_MINT, K_PAYER, 3UL, -1 );
  tt_burn    ( b, K_TD, K_MINT, K_PAYER, 3UL,  6 );
  return 1;
}
static int sc_own_authority( fd_txn_builder_t * b ) {
  if( tt_t22 ) return 0;
  tt_transfer( b, K_SELF, K_MINT, K_TB, K_SELF, 10UL, -1, TT_WS );
  tt_transfer( b, K_SELF, K_MINT, K_TB, K_SELF, 10UL,  6, TT_WS );
  return 1;
}
static int sc_extra( fd_txn_builder_t * b ) {
  if( tt_t22 ) return 0;
  uchar d[ 10 ] = { 3U }; FD_STORE( ulong, d+1UL, 9UL ); d[ 9 ] = 6U;
  TT_IX( K_PROG, d, 9UL, { K_TA, TT_WR }, { K_TB, TT_WR }, { K_PAYER, TT_SG }, { K_DEST, TT_WR } );
  d[ 0 ] = 12U;
  TT_IX( K_PROG, d, 10UL, { K_TA, TT_WR }, { K_MINT, 0U }, { K_TB, TT_WR }, { K_PAYER, TT_SG }, { K_TA, TT_WR } );
  return 1;
}
static int sc_too_much( fd_txn_builder_t * b ) {
  tt_transfer( b, K_TA, K_MINT, K_TB, K_PAYER, 10UL, 6, TT_SG );
  tt_transfer( b, K_TA, K_MINT, K_TB, K_PAYER, 991UL, 6, TT_SG ); /* fails */
  return 1;
}
static int sc_close_with_tokens( fd_txn_builder_t * b ) {
  tt_burn ( b, K_TA, K_MINT, K_PAYER, 999UL, -1 );
  tt_close( b, K_TA, K_DEST, K_PAYER ); /* fails */
  return 1;
}
static int sc_fee( fd_txn_builder_t * b ) {
  if( !tt_t22 ) return 0;
  tt_transfer( b, K_FA, K_FMINT, K_FB, K_PAYER, 1000UL, 6, TT_SG );
  tt_transfer( b, K_FA, K_FMINT, K_FB, K_PAYER,    1UL, 6, TT_SG );
  tt_transfer( b, K_FB, K_FMINT, K_FA, K_B,      777UL, 6, TT_WS );
  tt_burn    ( b, K_FA, K_FMINT, K_PAYER, 5UL, 6 );
  tt_mint_to ( b, K_FMINT, K_FB, K_PAYER, 5UL, 6 );
  tt_one     ( b, 21U, K_FMINT, 0U );
  return 1;
}
static int sc_fee_open( fd_txn_builder_t * b ) {
  if( !tt_t22 ) return 0;
  tt_fresh      ( b, K_FRESH, 12UL );
  tt_init    ( b, K_FRESH, K_FMINT, K_PAYER );
  tt_transfer( b, K_FA, K_FMINT, K_FRESH, K_PAYER, 1000UL, 6, TT_SG );
  tt_transfer( b, K_FRESH, K_FMINT, K_FA, K_PAYER,  990UL, 6, TT_SG );
  tt_close   ( b, K_FRESH, K_DEST, K_PAYER ); /* fails: it withheld fees */
  return 1;
}

static int sc_old_reserve( fd_txn_builder_t * b ) {
  if( !tt_t22 ) tt_one( b, 17U, K_TW3, TT_WR );
  tt_transfer    ( b, K_TW3, K_WMINT, K_TW2, K_PAYER, 100UL, 9, TT_SG );
  tt_sys_transfer( b, K_PAYER, K_TW3, 500UL );
  if( !tt_t22 ) tt_one( b, 17U, K_TW3, TT_WR );
  tt_close       ( b, K_TW3, K_DEST, K_PAYER );
  return 1;
}
static int sc_paused_mint( fd_txn_builder_t * b ) {
  tt_freeze ( b, 10U, K_PA, K_PMINT, K_PAYER );
  tt_freeze ( b, 11U, K_PA, K_PMINT, K_PAYER );
  tt_close  ( b, K_PA2, K_DEST, K_B );
  tt_one    ( b, 21U, K_PMINT, 0U );
  tt_mint_to( b, K_PMINT, K_PA, K_PAYER, 5UL, -1 ); /* fails under Token-2022 */
  return 1;
}
static int sc_paused_burn( fd_txn_builder_t * b ) {
  tt_burn( b, K_PA, K_PMINT, K_PAYER, 1UL, 6 );
  return 1;
}
static int sc_paused_transfer( fd_txn_builder_t * b ) {
  tt_transfer( b, K_PA, K_PMINT, K_PA2, K_PAYER, 1UL, 6, TT_SG );
  return 1;
}

static struct { char const * name; scenario_fn_t fn; } const g_scenario[] = {
  { "transfers",                      sc_transfer          },
  { "checked transfers",              sc_checked           },
  { "all of it and close",            sc_all_of_it         },
  { "burns and mints",                sc_burn_mint         },
  { "closes",                         sc_close             },
  { "closes to the owner",            sc_close_to_owner    },
  { "wrapped SOL",                    sc_wrap              },
  { "open, use, close, open",         sc_open_use_close    },
  { "open wrapped",                   sc_open_wrapped      },
  { "open with just enough",          sc_open_poor         },
  { "open with too little",           sc_open_too_poor     },
  { "account size",                   sc_size              },
  { "account size, then another",     sc_size_then_other   },
  { "freeze and thaw",                sc_freeze            },
  { "to a frozen account",            sc_frozen            },
  { "with a delegate",                sc_delegate          },
  { "account that owns itself",       sc_own_authority     },
  { "one account more",               sc_extra             },
  { "more than there is",             sc_too_much          },
  { "close with tokens",              sc_close_with_tokens },
  { "transfer fee",                   sc_fee               },
  { "open under a transfer fee",      sc_fee_open          },
  { "wrapped SOL, another reserve",   sc_old_reserve       },
  { "paused mint",                    sc_paused_mint       },
  { "burn under a paused mint",       sc_paused_burn       },
  { "transfer under a paused mint",   sc_paused_transfer   },
  { "random",                         tt_random            }, /* the last one */
};
#define SCENARIO_CNT (sizeof(g_scenario)/sizeof(g_scenario[ 0 ]))

/* build makes scenario s a transaction with a limit of compute units
   and, if heap is not 0, a heap frame of that many bytes.  Returns 0 if
   the scenario is not for this program, -1 if it does not fit into a
   transaction. */
static int
build( fd_txn_p_t *      out,
       fd_hash_t const * blockhash,
       ulong             s,
       ulong             limit,
       ulong             heap ) {
  static fd_txn_builder_t b[ 1 ];
  FD_TEST( fd_txn_builder_new( b, 7UL ) && fd_txn_builder_fee_payer_set( b, &tt_key[ K_PAYER ] ) );
  fd_txn_builder_blockhash_set( b, blockhash );
  uchar d[ 5 ] = { 2U }; FD_STORE( uint, d+1UL, (uint)limit );
  tt_ix( b, K_CB, d, 5UL, NULL, 0UL );
  if( heap ) { d[ 0 ] = 1U; FD_STORE( uint, d+1UL, (uint)heap ); tt_ix( b, K_CB, d, 5UL, NULL, 0UL ); }
  int have = g_scenario[ s ].fn( b );
  memset( out, 0, sizeof(fd_txn_p_t) );
  if( have && !fd_txn_build_p( b, out ) ) have = -1; /* too long */
  fd_txn_builder_delete( b );
  return have;
}

static void
test_program( char const * path,
              int          t22,
              int          upgradeable,
              ulong        random_cnt ) {
  FILE * f = fopen( path, "rb" );
  if( FD_UNLIKELY( !f ) ) FD_LOG_ERR(( "cannot read %s", path ));
  static uchar elf[ 4UL<<20 ];
  ulong elf_sz = fread( elf, 1UL, sizeof(elf), f );
  FD_TEST( elf_sz && elf_sz<sizeof(elf) && !fclose( f ) );

  tt_keys( t22 );

  /* The direct instructions that ask about rent are for a threshold of 1 */
  fd_rent_t const rent = { .lamports_per_uint8_year=6960UL, .exemption_threshold=1.0, .burn_percent=50 };
  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  params->rent      = &rent;
  params->root_slot = 10UL;
  ulong root = fd_svm_mini_reset( g_mini, params );
  g_mini->runtime->status_cache = NULL;
  tt_setup( g_mini->runtime->accdb, fd_svm_mini_bank( g_mini, root ), fd_svm_mini_fork_id( g_mini, root ), elf, elf_sz, upgradeable );
  fd_bank_t * bank = fd_svm_mini_bank( g_mini, fd_svm_mini_attach_child( g_mini, root, 12UL ) );
  bank->lthash_mode = FD_BANK_LTHASH_MODE_OOB_SKIP;
  fd_hash_t const * bh = fd_blockhash_queues_peek_last_hash( fd_bank_blockhash_queues( bank ), bank->blockhash_queues_fork_id );
  FD_TEST( bh );

  static fd_txn_p_t txn[ 1 ];
  static outcome_t  vm[ 1 ], direct[ 1 ];
  fd_exec_conveyor_stats_t s0[ 1 ], s1[ 1 ];
  ulong wrong = 0UL, runs = 0UL, hits = 0UL, checked = 0UL, ok = 0UL;
  ulong const big = 1000000UL;
  for( ulong s=0UL; s<SCENARIO_CNT-1UL; s++ ) {
    char const * name = g_scenario[ s ].name;
    int have = build( txn, bh, s, big, 0UL );
    FD_TEST( have>=0 );
    if( !have ) continue;

    fd_exec_conveyor_get_stats( s0 );
    run( bank, txn, MODE_VM,     vm     );
    run( bank, txn, MODE_DIRECT, direct );
    fd_exec_conveyor_get_stats( s1 );
    ulong direct_cnt = ( s1->token_fastpath_spl_hits      -s0->token_fastpath_spl_hits       )+( s1->token_fastpath_t22_hits-s0->token_fastpath_t22_hits )+
                       ( s1->token_fastpath_lifecycle_hits-s0->token_fastpath_lifecycle_hits );
    hits += direct_cnt;
    FD_TEST( vm->committable );
    wrong += (ulong)differ( vm, direct, name, "the whole", big ); runs++;
    ok    += (ulong)!vm->txn_err;

    fd_exec_conveyor_get_stats( s0 );
    run( bank, txn, MODE_VERIFY, direct );
    fd_exec_conveyor_get_stats( s1 );
    checked += s1->token_fastpath_verified-s0->token_fastpath_verified;
    wrong   += (ulong)differ( vm, direct, name, "verified", big ); runs++;

    /* Every limit from what it takes down to nothing.  A direct
       instruction has to give up exactly where the program runs out. */
    ulong const used  = big-vm->cu_left;
    int   const fails = !!vm->txn_err;
    for( ulong heap=0UL; heap<=262144UL; heap+=262144UL ) {
      ulong need = used;
      if( heap ) {
        FD_TEST( build( txn, bh, s, big, heap )==1 );
        run( bank, txn, MODE_VM,     vm     );
        run( bank, txn, MODE_DIRECT, direct );
        wrong += (ulong)differ( vm, direct, name, "with a heap frame", big ); runs++;
        need = big-vm->cu_left;
        FD_TEST( fails==!!vm->txn_err );
        if( !fails ) FD_TEST( need>used ); /* the frame is paid for by each program that runs */
      }
      for( ulong limit=need+2UL; limit<=need+2UL; limit-- ) {
        FD_TEST( build( txn, bh, s, limit, heap )==1 );
        run( bank, txn, MODE_VM,     vm     );
        run( bank, txn, MODE_DIRECT, direct );
        wrong += (ulong)differ( vm, direct, name, heap ? "limit, heap frame" : "limit", limit ); runs++;
        FD_TEST( limit<need || fails || !vm->txn_err ); /* and what it takes is enough */
      }
    }
    FD_LOG_NOTICE(( "%s%s, %s: %lu units, %lu instructions direct%s", t22 ? "Token-2022" : "SPL Token", upgradeable ? " (upgradeable)" : "", name, used,
                    direct_cnt, fails ? ", fails" : "" ));
  }

  /* Random transactions: the whole, verified inside, and with limits
     around what they take and anywhere below. */
  ulong rnd_hits = 0UL, rnd_ok = 0UL, skipped = 0UL;
  for( ulong r=0UL; r<random_cnt; r++ ) {
    tt_seed = ( (ulong)( 2*t22+upgradeable )<<40 ) | ( r+1UL );
    tt_mild = (int)( r&1UL );
    if( build( txn, bh, SCENARIO_CNT-1UL, big, 65536UL )<0 ) { skipped++; continue; }
    FD_TEST( build( txn, bh, SCENARIO_CNT-1UL, big, 0UL )==1 );
    fd_exec_conveyor_get_stats( s0 );
    run( bank, txn, MODE_VM,     vm     );
    run( bank, txn, MODE_DIRECT, direct );
    fd_exec_conveyor_get_stats( s1 );
    rnd_hits += ( s1->token_fastpath_spl_hits      -s0->token_fastpath_spl_hits       )+( s1->token_fastpath_t22_hits-s0->token_fastpath_t22_hits )+
                ( s1->token_fastpath_lifecycle_hits-s0->token_fastpath_lifecycle_hits );
    char name[ 64 ]; snprintf( name, sizeof(name), "random %lu", r+1UL );
    wrong  += (ulong)differ( vm, direct, name, "the whole", big ); runs++;
    rnd_ok += (ulong)!vm->txn_err;
    ulong const used = big-vm->cu_left;
    run( bank, txn, MODE_VERIFY, direct );
    wrong += (ulong)differ( vm, direct, name, "verified", big ); runs++;
    for( ulong k=0UL; k<6UL; k++ ) {
      ulong limit = k<3UL ? used+1UL-k : fd_rng_ulong_roll( tt_rng, used+1UL );
      ulong heap  = k&1UL ? 0UL : 65536UL;
      FD_TEST( build( txn, bh, SCENARIO_CNT-1UL, limit, heap )==1 );
      run( bank, txn, MODE_VM,     vm     );
      run( bank, txn, MODE_DIRECT, direct );
      wrong += (ulong)differ( vm, direct, name, heap ? "limit, heap frame" : "limit", limit ); runs++;
    }
  }
  tt_mild = 0;
  FD_LOG_NOTICE(( "%s%s: %lu random transactions, %lu succeed, %lu instructions direct", t22 ? "Token-2022" : "SPL Token", upgradeable ? " (upgradeable)" : "",
                  random_cnt-skipped, rnd_ok, rnd_hits ));
  if( random_cnt>=1000UL ) FD_TEST( rnd_hits>=random_cnt/4UL && rnd_ok>=random_cnt/50UL );

  FD_LOG_NOTICE(( "%s%s: %lu comparisons, %lu differ; %lu instructions direct, %lu checked inside; %lu transactions succeed",
                  t22 ? "Token-2022" : "SPL Token", upgradeable ? " (upgradeable)" : "", runs, wrong, hits, checked, ok ));
  FD_TEST( !wrong );
  /* The cases are worth nothing if they do not go the direct way */
  FD_TEST( hits>=( t22 ? 50UL : 60UL ) && checked>=hits && ok>=( t22 ? 15UL : 20UL ) );
}

int
main( int     argc,
      char ** argv ) {
  fd_svm_mini_limits_t limits[ 1 ];
  fd_svm_mini_limits_default( limits );
  char const * token22 = fd_env_strip_cmdline_cstr( &argc, &argv, "--token22", NULL, NULL );
  char const * spl     = fd_env_strip_cmdline_cstr( &argc, &argv, "--spl",     NULL, NULL );
  ulong  random_cnt    = fd_env_strip_cmdline_ulong( &argc, &argv, "--random", NULL, 4000UL );
  g_mini = fd_svm_test_boot( &argc, &argv, limits );

  if( !spl && !token22 ) FD_LOG_WARNING(( "skip: needs the token programs (--spl spl_token.so --token22 spl_token_2022.so)" ));
  for( int upgradeable=0; upgradeable<2; upgradeable++ ) {
    if( spl     ) test_program( spl,     0, upgradeable, random_cnt );
    if( token22 ) test_program( token22, 1, upgradeable, random_cnt );
  }

  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( g_mini );
  return 0;
}
