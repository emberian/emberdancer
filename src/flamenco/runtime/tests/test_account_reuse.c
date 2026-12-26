/* Whole transactions that give an account's memory back and take it
   again, and durable nonces of transactions that do not succeed.  What
   is committed is read back from the database, and the bank's LtHash has
   to have moved by just that. */

#include "fd_svm_mini.h"
#include "fd_svm_elfgen.h"
#include "../fd_hashes.h"
#include "../fd_system_ids.h"
#include "../program/fd_system_program.h"
#include "../../../ballet/sbpf/fd_sbpf_instr.h"
#include "../../../ballet/sbpf/fd_sbpf_opcodes.h"
#include "../../../ballet/sha256/fd_sha256.h"
#include "../../../disco/fd_txn_p.h"
#include "../../../ballet/txn/fd_txn_build.h"

#define FUNDS (100000000000UL)
#define RENT  (1000000000UL)
#define LEN   (5000UL)
#define SHORT (100UL)

static fd_svm_mini_t * g_mini;
static fd_bank_t *     g_bank;
static fd_txn_out_t    g_out;
static fd_hash_t       g_blockhash;

static fd_pubkey_t const payer  = { .ul = { 1UL, 11UL } };
static fd_pubkey_t const acct   = { .ul = { 1UL, 12UL } }; /* owned by a program, LEN bytes 0xee */
static fd_pubkey_t const sink   = { .ul = { 1UL, 13UL } };
static fd_pubkey_t const nonce  = { .ul = { 1UL, 14UL } };
static fd_pubkey_t const closer = { .ul = { 1UL, 15UL } };
static fd_pubkey_t const sizer  = { .ul = { 1UL, 16UL } };
static fd_pubkey_t const owner  = { .ul = { 1UL, 17UL } };
static fd_pubkey_t const nobody = { .ul = { 1UL, 18UL } }; /* does not exist */

/* Offsets in the input of a program: account 0 is acct, account 1 sink */
#define IN_OWNER    ( 48)
#define IN_LAMPORTS ( 80)
#define IN_DLEN     ( 88)
#define IN_SINK_LAMPORTS (short)( 8UL+88UL+LEN+10240UL+8UL+72UL )

static ulong
op( uchar opcode,
    uchar dst,
    uchar src,
    short off,
    uint  imm ) {
  return fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode = { .raw=opcode }, .dst_reg=dst&15U, .src_reg=src&15U, .offset=off, .imm=imm } );
}

static void
put( fd_pubkey_t const * key,
     fd_pubkey_t const * own,
     ulong               lamports,
     int                 executable,
     uchar *             data,
     ulong               data_len ) {
  fd_acc_t acc = { .lamports=lamports, .executable=executable, .data=data, .data_len=data_len };
  memcpy( acc.pubkey, key, 32UL );
  memcpy( acc.owner,  own, 32UL );
  fd_svm_mini_put_account_rooted( g_mini, &acc );
}

static void
put_program( fd_pubkey_t const * key,
             ulong const *       text,
             ulong               cnt ) {
  static uchar elf[ 4096 ];
  ulong sz = fd_svm_elfgen_sz( cnt*8UL, 0UL );
  FD_TEST( sz<=sizeof(elf) );
  fd_svm_elfgen( elf, sizeof(elf), (uchar const *)text, cnt*8UL, NULL, 0UL );
  put( key, &fd_solana_bpf_loader_program_id, FUNDS, 1, elf, sz );
}

static void
nonce_of( fd_hash_t *       out,
          fd_hash_t const * blockhash ) {
  uchar msg[ 45 ] = "DURABLE_NONCE";
  memcpy( msg+13, blockhash, 32UL );
  fd_sha256_hash( msg, sizeof(msg), out );
}

static void
reset( fd_pubkey_t const * acct_owner,
       fd_hash_t const *   durable ) {
  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  ulong root = fd_svm_mini_reset( g_mini, params );
  g_mini->runtime->status_cache = NULL;

  /* closer moves all lamports to sink, empties the account and gives it
     to the system program */
  ulong text[ 16 ];
  ulong n = 0UL;
  text[ n++ ] = op( FD_SBPF_OP_LDXDW,     2, 1, IN_LAMPORTS,      0U );
  text[ n++ ] = op( FD_SBPF_OP_LDXDW,     3, 1, IN_SINK_LAMPORTS, 0U );
  text[ n++ ] = op( FD_SBPF_OP_ADD64_REG, 3, 2, 0,                0U );
  text[ n++ ] = op( FD_SBPF_OP_STXDW,     1, 3, IN_SINK_LAMPORTS, 0U );
  text[ n++ ] = op( FD_SBPF_OP_MOV64_IMM, 0, 0, 0,                0U );
  text[ n++ ] = op( FD_SBPF_OP_STXDW,     1, 0, IN_LAMPORTS,      0U );
  text[ n++ ] = op( FD_SBPF_OP_STXDW,     1, 0, IN_DLEN,          0U );
  for( ulong i=0UL; i<4UL; i++ ) text[ n++ ] = op( FD_SBPF_OP_STXDW, 1, 0, (short)( IN_OWNER+8UL*i ), 0U );
  text[ n++ ] = op( FD_SBPF_OP_EXIT,      0, 0, 0,                0U );
  put_program( &closer, text, n );

  /* sizer shrinks the account to SHORT bytes, or grows it back to LEN */
  n = 0UL;
  text[ n++ ] = op( FD_SBPF_OP_LDXDW,     2, 1, IN_DLEN, 0U          );
  text[ n++ ] = op( FD_SBPF_OP_MOV64_IMM, 3, 0, 0,       (uint)SHORT );
  text[ n++ ] = op( FD_SBPF_OP_JEQ_IMM,   2, 0, 1,       (uint)LEN   );
  text[ n++ ] = op( FD_SBPF_OP_MOV64_IMM, 3, 0, 0,       (uint)LEN   );
  text[ n++ ] = op( FD_SBPF_OP_STXDW,     1, 3, IN_DLEN, 0U          );
  text[ n++ ] = op( FD_SBPF_OP_MOV64_IMM, 0, 0, 0,       0U          );
  text[ n++ ] = op( FD_SBPF_OP_EXIT,      0, 0, 0,       0U          );
  put_program( &sizer, text, n );

  static uchar data[ LEN ];
  memset( data, 0xee, LEN );
  put( &payer, &fd_solana_system_program_id, FUNDS, 0, NULL, 0UL );
  put( &sink,  &fd_solana_system_program_id, FUNDS, 0, NULL, 0UL );
  put( &acct,  acct_owner,                   RENT,  0, data, LEN );

  fd_nonce_state_versions_t state = { .version=FD_NONCE_VERSION_CURRENT, .kind=FD_NONCE_STATE_INITIALIZED,
                                      .authority=payer, .durable_nonce=*durable, .lamports_per_signature=5000UL };
  uchar ndata[ FD_SYSTEM_PROGRAM_NONCE_DLEN ] = {0};
  ulong written;
  FD_TEST( !fd_nonce_state_versions_encode( &state, ndata, sizeof(ndata), &written ) );
  put( &nonce, &fd_solana_system_program_id, RENT, 0, ndata, sizeof(ndata) );

  g_bank = fd_svm_mini_bank( g_mini, fd_svm_mini_attach_child( g_mini, root, 2UL ) );
  g_blockhash = *fd_blockhash_queues_peek_last_hash( fd_bank_blockhash_queues( g_bank ), g_bank->blockhash_queues_fork_id );
}

/* A transaction under construction */

static fd_txn_builder_t g_b[ 1 ];

static void
begin( fd_hash_t const * blockhash ) {
  FD_TEST( fd_txn_builder_new( g_b, 2UL ) );
  FD_TEST( fd_txn_builder_fee_payer_set( g_b, &payer ) );
  fd_txn_builder_blockhash_set( g_b, blockhash );
}

static void
account( fd_pubkey_t const * key,
         uint                cat ) {
  FD_TEST( fd_txn_builder_instr_account_push( g_b, key, cat ) );
}

static void
call( fd_pubkey_t const * program ) {
  FD_TEST( fd_txn_builder_instr_open( g_b, program, NULL, 0UL ) );
  account( &acct, FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER );
  account( &sink, FD_TXN_ACCT_CAT_WRITABLE );
  fd_txn_builder_instr_close( g_b );
}

static void
system_instr( fd_system_program_instruction_t const * instr,
              fd_pubkey_t const *                     second,
              uint                                    second_cat ) {
  uchar data[ 128 ];
  ulong sz = 0UL;
  FD_TEST( !fd_system_program_instruction_encode( instr, data, sizeof(data), &sz ) );
  FD_TEST( fd_txn_builder_instr_open( g_b, &fd_solana_system_program_id, data, sz ) );
  account( &payer, FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER );
  account( second, second_cat );
  fd_txn_builder_instr_close( g_b );
}

static void
transfer( ulong lamports ) {
  fd_system_program_instruction_t i = { .discriminant=FD_SYSTEM_PROGRAM_INSTR_TRANSFER, .inner.transfer=lamports };
  system_instr( &i, &sink, FD_TXN_ACCT_CAT_WRITABLE );
}

static void
create( ulong space ) {
  fd_system_program_instruction_t i = { .discriminant=FD_SYSTEM_PROGRAM_INSTR_CREATE_ACCOUNT,
                                        .inner.create_account = { .lamports=2UL*RENT, .space=space, .owner=owner } };
  system_instr( &i, &acct, FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER );
}

static void
advance( void ) {
  uchar data[ 4 ];
  FD_STORE( uint, data, FD_SYSTEM_PROGRAM_INSTR_ADVANCE_NONCE_ACCOUNT );
  FD_TEST( fd_txn_builder_instr_open( g_b, &fd_solana_system_program_id, data, 4UL ) );
  account( &nonce, FD_TXN_ACCT_CAT_WRITABLE );
  account( &fd_sysvar_recent_block_hashes_id, 0U );
  account( &payer, FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER );
  fd_txn_builder_instr_close( g_b );
}

/* The sum of the hashes of all accounts that a transaction here could
   write, as they are in the database */
static void
hash_accounts( fd_lthash_value_t * sum ) {
  fd_pubkey_t const * const all[ 7 ] = { &payer, &acct, &sink, &nonce, &closer, &sizer, &nobody };
  fd_lthash_zero( sum );
  for( ulong i=0UL; i<7UL; i++ ) {
    fd_acc_t acc = fd_accdb_read_one( g_mini->runtime->accdb, g_bank->accdb_fork_id, all[ i ]->uc );
    fd_lthash_value_t h[ 1 ];
    fd_hashes_account_lthash_simple( all[ i ]->uc, acc.owner, acc.lamports, acc.executable, acc.data, acc.data_len, h );
    fd_lthash_add( sum, h );
    fd_accdb_unread_one( g_mini->runtime->accdb, &acc );
  }
}

/* Executes and commits it.  Returns txn_err. */
static int
run( void ) {
  FD_TEST( g_bank->lthash_mode==FD_BANK_LTHASH_MODE_INBAND );
  fd_lthash_value_t want[ 1 ], sum[ 1 ];
  *want = *fd_bank_lthash_locking_query( g_bank );
  fd_bank_lthash_end_locking_query( g_bank );
  hash_accounts( sum );
  fd_lthash_sub( want, sum );

  static fd_txn_p_t txn[ 1 ];
  memset( txn, 0, sizeof(txn) );
  FD_TEST( fd_txn_build_p( g_b, txn ) );
  fd_txn_builder_delete( g_b );
  fd_txn_in_t in = { .txn=txn };
  g_out.err.is_committable = 1;
  fd_runtime_prepare_and_execute_txn( g_mini->runtime, g_bank, &in, &g_out );
  int err = g_out.err.txn_err;
  if( g_out.err.is_committable ) fd_runtime_commit_txn( g_mini->runtime, g_bank, &in, &g_out );
  else                           fd_runtime_cancel_txn( g_mini->runtime, g_bank, &in, &g_out );

  hash_accounts( sum );
  fd_lthash_add( want, sum );
  FD_TEST( fd_lthash_eq( want, fd_bank_lthash_locking_query( g_bank ) ) );
  fd_bank_lthash_end_locking_query( g_bank );
  return err;
}

static void
expect( fd_pubkey_t const * key,
        fd_pubkey_t const * own,
        ulong               lamports,
        ulong               len,
        ulong               set_cnt /* bytes 0xee, the others are 0 */ ) {
  fd_acc_t acc = fd_accdb_read_one( g_mini->runtime->accdb, g_bank->accdb_fork_id, key->uc );
  FD_TEST( acc.lamports==lamports && acc.data_len==len && !memcmp( acc.owner, own, 32UL ) );
  for( ulong i=0UL; i<len; i++ ) FD_TEST( acc.data[ i ]==( i<set_cnt ? 0xee : 0 ) );
  fd_accdb_unread_one( g_mini->runtime->accdb, &acc );
}

static ulong
lamports_of( fd_pubkey_t const * key ) {
  return fd_accdb_lamports( g_mini->runtime->accdb, g_bank->accdb_fork_id, key->uc );
}

static void
expect_nonce( fd_hash_t const * durable ) {
  fd_acc_t acc = fd_accdb_read_one( g_mini->runtime->accdb, g_bank->accdb_fork_id, nonce.uc );
  fd_nonce_state_versions_t state;
  FD_TEST( acc.lamports==RENT && acc.data_len==FD_SYSTEM_PROGRAM_NONCE_DLEN && !fd_nonce_state_versions_decode( &state, acc.data, acc.data_len ) );
  FD_TEST( state.kind==FD_NONCE_STATE_INITIALIZED && fd_pubkey_eq( &state.authority, &payer ) );
  FD_TEST( !memcmp( &state.durable_nonce, durable, 32UL ) );
  fd_accdb_unread_one( g_mini->runtime->accdb, &acc );
}

static void
test_reuse( void ) {
  fd_hash_t any = {{ 9 }};
  ulong const fee1 = FD_RUNTIME_FEE_STRUCTURE_LAMPORTS_PER_SIGNATURE;
  ulong const spaces[ 4 ] = { 0UL, SHORT, LEN, 2UL*LEN };

  /* Closed and created again: none of the old bytes are left */
  for( ulong s=0UL; s<4UL; s++ ) for( int fail=0; fail<=1; fail++ ) {
    reset( &closer, &any );
    begin( &g_blockhash );
    call( &closer );
    create( spaces[ s ] );
    if( fail ) transfer( 2UL*FUNDS );
    int err = run();
    if( !fail ) {
      FD_TEST( !err );
      expect( &acct, &owner, 2UL*RENT, spaces[ s ], 0UL );
      FD_TEST( lamports_of( &payer )==FUNDS-2UL*fee1-2UL*RENT && lamports_of( &sink )==FUNDS+RENT );
    } else {
      FD_TEST( err==FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR && g_out.err.exec_err==FD_EXECUTOR_INSTR_ERR_CUSTOM_ERR && g_out.err.exec_err_idx==2U );
      expect( &acct, &closer, RENT, LEN, LEN );
      FD_TEST( lamports_of( &payer )==FUNDS-2UL*fee1 && lamports_of( &sink )==FUNDS );
    }
  }

  /* Created twice */
  reset( &closer, &any );
  begin( &g_blockhash );
  call( &closer );
  create( LEN );
  create( LEN );
  FD_TEST( run()==FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR && g_out.err.exec_err_idx==2U && !g_out.err.custom_err );
  expect( &acct, &closer, RENT, LEN, LEN );

  /* Shrunk and grown: what comes back is zero */
  for( ulong cnt=1UL; cnt<=3UL; cnt++ ) for( int fail=0; fail<=1; fail++ ) {
    reset( &sizer, &any );
    begin( &g_blockhash );
    for( ulong i=0UL; i<cnt; i++ ) call( &sizer );
    if( fail ) transfer( 2UL*FUNDS );
    FD_TEST( !!run()==fail );
    if( fail ) expect( &acct, &sizer, RENT, LEN, LEN );
    else       expect( &acct, &sizer, RENT, cnt&1UL ? SHORT : LEN, SHORT );
  }
  FD_LOG_NOTICE(( "pass: test_reuse" ));
}

static void
test_transfer( void ) {
  fd_hash_t any = {{ 9 }};
  ulong const fee = FD_RUNTIME_FEE_STRUCTURE_LAMPORTS_PER_SIGNATURE;
  /* Nothing, something, all but one, all, and one too much */
  ulong const left[ 5 ] = { FUNDS-fee, FUNDS-fee-RENT, 1UL, 0UL, ULONG_MAX };
  for( ulong i=0UL; i<5UL; i++ ) {
    reset( &closer, &any );
    begin( &g_blockhash );
    transfer( FUNDS-fee-left[ i ] );
    int err = run();
    if( left[ i ]==ULONG_MAX ) {
      FD_TEST( err==FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR && g_out.err.custom_err==(uint)FD_SYSTEM_PROGRAM_ERR_RESULT_WITH_NEGATIVE_LAMPORTS );
      FD_TEST( lamports_of( &payer )==FUNDS-fee && lamports_of( &sink )==FUNDS );
    } else if( left[ i ]==1UL ) {
      FD_TEST( err==FD_RUNTIME_TXN_ERR_INSUFFICIENT_FUNDS_FOR_RENT );
      FD_TEST( lamports_of( &payer )==FUNDS-fee && lamports_of( &sink )==FUNDS );
    } else {
      FD_TEST( !err && lamports_of( &payer )==left[ i ] && lamports_of( &sink )==2UL*FUNDS-fee-left[ i ] );
    }
  }
  FD_LOG_NOTICE(( "pass: test_transfer" ));
}

static void
test_nonce( void ) {
  fd_hash_t old_hash = {{ 7 }}, durable;
  nonce_of( &durable, &old_hash );
  ulong const fee = FD_RUNTIME_FEE_STRUCTURE_LAMPORTS_PER_SIGNATURE;

  for( int kind=0; kind<3; kind++ ) { /* succeeds, fails, pays fees only */
    reset( &closer, &durable );
    fd_hash_t next;
    nonce_of( &next, &g_blockhash );
    begin( &durable );
    advance();
    if( kind==1 ) transfer( 2UL*FUNDS );
    if( kind==2 ) call( &nobody );
    int err = run();
    FD_TEST( g_out.err.is_committable && g_out.err.is_fees_only==( kind==2 ) );
    FD_TEST( err==( kind==0 ? 0 : kind==1 ? FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR : FD_RUNTIME_TXN_ERR_PROGRAM_ACCOUNT_NOT_FOUND ) );
    expect_nonce( &next );
    ulong paid = FUNDS-lamports_of( &payer );
    FD_TEST( paid==fee*( kind==2 ? 2UL : 1UL ) );

    /* The same one again, and one with what the nonce is now: neither
       may run in this block, and nothing may change */
    begin( &durable );
    advance();
    FD_TEST( run() && !g_out.err.is_committable );
    begin( &next );
    advance();
    FD_TEST( run()==FD_RUNTIME_TXN_ERR_BLOCKHASH_NONCE_ALREADY_ADVANCED && !g_out.err.is_committable );
    expect_nonce( &next );
    FD_TEST( lamports_of( &payer )==FUNDS-paid );

    /* In the next block it runs */
    fd_svm_mini_freeze( g_mini, g_bank->idx );
    g_bank = fd_svm_mini_bank( g_mini, fd_svm_mini_attach_child( g_mini, g_bank->idx, 3UL ) );
    g_blockhash = *fd_blockhash_queues_peek_last_hash( fd_bank_blockhash_queues( g_bank ), g_bank->blockhash_queues_fork_id );
    begin( &next );
    advance();
    if( kind==1 ) transfer( 2UL*FUNDS );
    FD_TEST( !!run()==( kind==1 ) && g_out.err.is_committable );
    fd_hash_t after;
    nonce_of( &after, &g_blockhash );
    FD_TEST( memcmp( &after, &next, 32UL ) );
    expect_nonce( &after );
  }

  /* With a recent blockhash the first instruction is one like others: it
     is undone with the rest */
  reset( &closer, &durable );
  begin( &g_blockhash );
  advance();
  transfer( 2UL*FUNDS );
  FD_TEST( run()==FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR );
  expect_nonce( &durable );
  FD_LOG_NOTICE(( "pass: test_nonce" ));
}

/* An account may be of any size before it is made a nonce.  The state is
   at its start and the rest stays what it is, also if the transaction
   fails, and also if the nonce pays the fee. */

static void
advance_of( fd_pubkey_t const * key ) {
  uchar data[ 4 ];
  FD_STORE( uint, data, FD_SYSTEM_PROGRAM_INSTR_ADVANCE_NONCE_ACCOUNT );
  FD_TEST( fd_txn_builder_instr_open( g_b, &fd_solana_system_program_id, data, 4UL ) );
  account( key, FD_TXN_ACCT_CAT_WRITABLE );
  account( &fd_sysvar_recent_block_hashes_id, 0U );
  account( &payer, FD_TXN_ACCT_CAT_WRITABLE | FD_TXN_ACCT_CAT_SIGNER );
  fd_txn_builder_instr_close( g_b );
}

static void
test_nonce_size( void ) {
  static uchar big[ 300000 ];
  fd_hash_t old_hash = {{ 7 }}, durable;
  nonce_of( &durable, &old_hash );
  ulong const fee    = FD_RUNTIME_FEE_STRUCTURE_LAMPORTS_PER_SIGNATURE;
  ulong const len[ 5 ] = { 80UL, 81UL, 5000UL, 40000UL, sizeof(big) };

  for( int pays=0; pays<2; pays++ ) for( ulong l=0UL; l<( pays ? 1UL : 5UL ); l++ ) for( int kind=0; kind<3; kind++ ) {
    reset( &closer, &durable );
    fd_pubkey_t const * key = pays ? &payer : &nonce;
    fd_nonce_state_versions_t state = { .version=FD_NONCE_VERSION_CURRENT, .kind=FD_NONCE_STATE_INITIALIZED,
                                        .authority=payer, .durable_nonce=durable, .lamports_per_signature=5000UL };
    memset( big, 0xee, sizeof(big) );
    ulong written;
    FD_TEST( !fd_nonce_state_versions_encode( &state, big, len[ l ], &written ) && written==80UL );
    fd_acc_t acc = fd_accdb_write_one( g_mini->runtime->accdb, g_bank->accdb_fork_id, key->uc );
    memcpy( acc.data, big, len[ l ] );
    memcpy( acc.owner, &fd_solana_system_program_id, 32UL );
    acc.data_len = len[ l ];
    acc.lamports = FUNDS;
    acc.commit   = 1;
    fd_accdb_unwrite_one( g_mini->runtime->accdb, &acc );

    fd_hash_t next;
    nonce_of( &next, &g_blockhash );
    begin( &durable );
    advance_of( key );
    if( kind==1 ) transfer( 2UL*FUNDS );
    if( kind==2 ) call( &nobody );
    int err = run();
    FD_TEST( !!err==!!kind && g_out.err.is_committable && g_out.err.is_fees_only==( kind==2 ) );

    ulong paid = fee*( kind==2 ? 2UL : 1UL );
    state.durable_nonce = next;
    FD_TEST( !fd_nonce_state_versions_encode( &state, big, len[ l ], &written ) );
    acc = fd_accdb_read_one( g_mini->runtime->accdb, g_bank->accdb_fork_id, key->uc );
    FD_TEST( acc.data_len==len[ l ] && acc.lamports==( pays ? FUNDS-paid : FUNDS ) );
    FD_TEST( !memcmp( acc.owner, &fd_solana_system_program_id, 32UL ) );
    /* All but the fee rate, which is that of the last blockhash */
    FD_TEST( !memcmp( acc.data, big, 72UL ) && !memcmp( acc.data+80, big+80, len[ l ]-80UL ) );
    fd_accdb_unread_one( g_mini->runtime->accdb, &acc );
    FD_TEST( lamports_of( &payer )==FUNDS-paid );
    expect( &acct, &closer, RENT, LEN, LEN );
  }
  FD_LOG_NOTICE(( "pass: test_nonce_size" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_svm_mini_limits_t limits[ 1 ];
  fd_svm_mini_limits_default( limits );
  g_mini = fd_svm_test_boot( &argc, &argv, limits );
  test_reuse();
  test_transfer();
  test_nonce();
  test_nonce_size();
  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( g_mini );
  return 0;
}
