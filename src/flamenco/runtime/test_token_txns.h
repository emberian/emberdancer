/* SPDX-License-Identifier: AGPL-3.0-or-later */
#ifndef HEADER_fd_src_flamenco_runtime_test_token_txns_h
#define HEADER_fd_src_flamenco_runtime_test_token_txns_h

/* Accounts of SPL Token or Token-2022 and transactions over them, for
   tests that hold the direct token instructions of fd_exec_conveyor.c
   against the program (test_token_direct) and early runs of them against
   their turn (test_exec_early): two owners, a mint with its accounts,
   one with a delegate, one that somebody else may close, one that owns
   itself, wrapped SOL (one account with a reserve of another time), accounts that are still the system program's,
   and for Token-2022 a mint that takes a fee and one that is paused
   (ordinary mints under SPL Token). */

#include "test_exec_spec_util.h"
#include "../../ballet/txn/fd_txn_build.h"
#include "../../ballet/base58/fd_base58.h"

#define TT_FUNDS   (10000000000UL)
#define TT_RESERVE (2039280UL) /* rent exempt minimum of 165 bytes */

enum {
  K_PAYER, K_B, K_MINT, K_TA, K_TB, K_WMINT, K_TW, K_TW2, K_FRESH, K_DEST, K_EMPTY, K_TC, K_TD, K_TE, K_SELF,
  K_FMINT, K_FA, K_FB, K_FRESH2, K_PMINT, K_PA, K_PA2, K_TW3, K_PROG, K_SYS, K_CB, K_CNT
};

#define TT_WR ((uchar)1)
#define TT_SG ((uchar)2)
#define TT_WS ((uchar)3)

typedef struct { uchar key; uchar cat; } tt_am_t;

static fd_pubkey_t     tt_key[ K_CNT ];
static int             tt_t22;

/* tt_keys chooses the program, SPL Token or Token-2022, and the
   addresses.  No two of them have a word in common (see
   conveyor_key_near in fd_exec_conveyor.c). */
FD_FN_UNUSED static void
tt_keys( int t22 ) {
  tt_t22 = t22;
  for( ulong i=0UL; i<K_CNT; i++ ) { ulong x = 0x746f6b656e000000UL+i; fd_sha256_hash( &x, sizeof(ulong), tt_key[ i ].uc ); }
  FD_TEST( fd_base58_decode_32( t22 ? "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" : "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", tt_key[ K_PROG  ].uc ) );
  FD_TEST( fd_base58_decode_32( t22 ? "9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP" : "So11111111111111111111111111111111111111112", tt_key[ K_WMINT ].uc ) );
  tt_key[ K_SYS ] = fd_solana_system_program_id;
  tt_key[ K_CB  ] = fd_solana_compute_budget_program_id;
}

/* Instructions */

FD_FN_UNUSED static void
tt_ix( fd_txn_builder_t * b,
    uchar              prog,
    uchar const *      data,
    ulong              data_sz,
    tt_am_t const *       a,
    ulong              n ) {
  FD_TEST( fd_txn_builder_instr_open( b, &tt_key[ prog ], data, data_sz ) );
  for( ulong i=0UL; i<n; i++ ) {
    uint cat = ( a[ i ].cat & TT_WR ? FD_TXN_ACCT_CAT_WRITABLE : 0U ) | ( a[ i ].cat & TT_SG ? FD_TXN_ACCT_CAT_SIGNER : 0U );
    FD_TEST( fd_txn_builder_instr_account_push( b, &tt_key[ a[ i ].key ], cat ) );
  }
  fd_txn_builder_instr_close( b );
}

#define TT_IX( prog, data, sz, ... ) do { tt_am_t const a_[] = { __VA_ARGS__ }; tt_ix( b, (prog), (data), (sz), a_, sizeof(a_)/sizeof(tt_am_t) ); } while(0)

FD_FN_UNUSED static void
tt_sys_transfer( fd_txn_builder_t * b, uchar from, uchar to, ulong lamports ) {
  uchar d[ 12 ]; FD_STORE( uint, d, 2U ); FD_STORE( ulong, d+4UL, lamports );
  TT_IX( K_SYS, d, 12UL, { from, TT_WS }, { to, TT_WR } );
}

FD_FN_UNUSED static void
tt_sys_allocate( fd_txn_builder_t * b, uchar acct, ulong space ) {
  uchar d[ 12 ]; FD_STORE( uint, d, 8U ); FD_STORE( ulong, d+4UL, space );
  TT_IX( K_SYS, d, 12UL, { acct, TT_WS } );
}

FD_FN_UNUSED static void
tt_sys_assign( fd_txn_builder_t * b, uchar acct, uchar owner ) {
  uchar d[ 36 ]; FD_STORE( uint, d, 1U ); memcpy( d+4UL, tt_key[ owner ].uc, 32UL );
  TT_IX( K_SYS, d, 36UL, { acct, TT_WS } );
}

/* Transfer, with dec>=0 TransferChecked.  auth_cat is TT_SG, or TT_WS. */
FD_FN_UNUSED static void
tt_transfer( fd_txn_builder_t * b, uchar src, uchar mint, uchar dst, uchar auth, ulong amount, int dec, uchar auth_cat ) {
  uchar d[ 10 ] = { dec<0 ? 3U : 12U }; FD_STORE( ulong, d+1UL, amount ); d[ 9 ] = (uchar)dec;
  if( dec<0 ) TT_IX( K_PROG, d,  9UL, { src, TT_WR }, { dst, TT_WR }, { auth, auth_cat } );
  else        TT_IX( K_PROG, d, 10UL, { src, TT_WR }, { mint, 0U }, { dst, TT_WR }, { auth, auth_cat } );
}

FD_FN_UNUSED static void
tt_burn( fd_txn_builder_t * b, uchar acct, uchar mint, uchar auth, ulong amount, int dec ) {
  uchar d[ 10 ] = { dec<0 ? 8U : 15U }; FD_STORE( ulong, d+1UL, amount ); d[ 9 ] = (uchar)dec;
  TT_IX( K_PROG, d, dec<0 ? 9UL : 10UL, { acct, TT_WR }, { mint, TT_WR }, { auth, TT_SG } );
}

FD_FN_UNUSED static void
tt_mint_to( fd_txn_builder_t * b, uchar mint, uchar acct, uchar auth, ulong amount, int dec ) {
  uchar d[ 10 ] = { dec<0 ? 7U : 14U }; FD_STORE( ulong, d+1UL, amount ); d[ 9 ] = (uchar)dec;
  TT_IX( K_PROG, d, dec<0 ? 9UL : 10UL, { mint, TT_WR }, { acct, TT_WR }, { auth, TT_SG } );
}

FD_FN_UNUSED static void
tt_close( fd_txn_builder_t * b, uchar acct, uchar dest, uchar owner ) {
  uchar d[ 1 ] = { 9U };
  TT_IX( K_PROG, d, 1UL, { acct, TT_WR }, { dest, TT_WR }, { owner, TT_SG } );
}

FD_FN_UNUSED static void
tt_one( fd_txn_builder_t * b, uchar tag, uchar acct, uchar cat ) {
  uchar d[ 1 ] = { tag };
  TT_IX( K_PROG, d, 1UL, { acct, cat } );
}

FD_FN_UNUSED static void
tt_init( fd_txn_builder_t * b, uchar acct, uchar mint, uchar owner ) {
  uchar d[ 33 ] = { 18U }; memcpy( d+1UL, tt_key[ owner ].uc, 32UL );
  TT_IX( K_PROG, d, 33UL, { acct, TT_WR }, { mint, 0U } );
}

FD_FN_UNUSED static void
tt_freeze( fd_txn_builder_t * b, uchar tag, uchar acct, uchar mint, uchar auth ) {
  uchar d[ 1 ] = { tag };
  TT_IX( K_PROG, d, 1UL, { acct, TT_WR }, { mint, 0U }, { auth, TT_SG } );
}

/* A new account of the token program, ready for InitializeAccount3 */
FD_FN_UNUSED static void
tt_fresh( fd_txn_builder_t * b, uchar acct, ulong extra ) {
  tt_sys_allocate( b, acct, ( tt_t22 ? 170UL : 165UL )+extra );
  tt_sys_assign  ( b, acct, K_PROG );
  if( tt_t22 ) tt_one( b, 22U, acct, TT_WR ); /* InitializeImmutableOwner */
}

/* Accounts */

FD_FN_UNUSED static void
tt_token_acct( uchar *             d,
            fd_pubkey_t const * mint,
            fd_pubkey_t const * owner,
            ulong               amount ) {
  memset( d, 0, 165UL );
  memcpy( d,      mint->uc,  32UL );
  memcpy( d+32UL, owner->uc, 32UL );
  FD_STORE( ulong, d+64UL, amount );
  d[ 108 ] = 1U;
}

FD_FN_UNUSED static void
tt_setup( fd_accdb_t *        accdb,
       fd_bank_t *         root_bank,
       fd_accdb_fork_id_t  fk,
       uchar const *       elf,
       ulong               elf_sz,
       int                 upgradeable ) {
  fd_pubkey_t const * prog  = &tt_key[ K_PROG ];
  fd_pubkey_t const * sys   = &fd_solana_system_program_id;
# define TT_PUT( k, owner, lamports, data, sz ) put_acct( accdb, fk, root_bank, &tt_key[ k ], (owner), (lamports), 0, (data), (sz) )

  if( upgradeable ) deploy_v3_prog( accdb, fk, root_bank, prog, elf, elf_sz, 0UL );
  else              put_acct( accdb, fk, root_bank, prog, &fd_solana_bpf_loader_program_id, TT_FUNDS, 1, elf, elf_sz );

  TT_PUT( K_PAYER,  sys, TT_FUNDS,       NULL, 0UL );
  TT_PUT( K_B,      sys, TT_FUNDS,       NULL, 0UL );
  TT_PUT( K_DEST,   sys, TT_FUNDS,       NULL, 0UL );
  TT_PUT( K_FRESH,  sys, 5000000UL,   NULL, 0UL );
  /* A lamport less than 165 or 170 bytes need */
  TT_PUT( K_FRESH2, sys, ( tt_t22 ? TT_RESERVE+5UL*6960UL : TT_RESERVE )-1UL, NULL, 0UL );

  uchar md[ 82 ] = {0};
  FD_STORE( uint, md, 1U ); memcpy( md+4UL, tt_key[ K_PAYER ].uc, 32UL );
  FD_STORE( ulong, md+36UL, 1000000UL ); md[ 44 ] = 6U; md[ 45 ] = 1U;
  FD_STORE( uint, md+46UL, 1U ); memcpy( md+50UL, tt_key[ K_PAYER ].uc, 32UL );
  TT_PUT( K_MINT, prog, 100000000UL, md, 82UL );
  uchar wd[ 82 ] = {0};
  wd[ 44 ] = 9U; wd[ 45 ] = 1U;
  TT_PUT( K_WMINT, prog, 100000000UL, wd, 82UL );

  uchar ad[ 165 ];
  tt_token_acct( ad, &tt_key[ K_MINT ], &tt_key[ K_PAYER ], 1000UL ); TT_PUT( K_TA, prog, TT_RESERVE, ad, 165UL );
  tt_token_acct( ad, &tt_key[ K_MINT ], &tt_key[ K_B     ],  500UL ); TT_PUT( K_TB, prog, TT_RESERVE, ad, 165UL );
  tt_token_acct( ad, &tt_key[ K_MINT ], &tt_key[ K_PAYER ],    0UL ); TT_PUT( K_TC, prog, TT_RESERVE, ad, 165UL );
  tt_token_acct( ad, &tt_key[ K_MINT ], &tt_key[ K_PAYER ],  300UL );
  FD_STORE( uint, ad+72UL, 1U ); memcpy( ad+76UL, tt_key[ K_B ].uc, 32UL ); FD_STORE( ulong, ad+121UL, 100UL );
  TT_PUT( K_TD, prog, TT_RESERVE, ad, 165UL );
  tt_token_acct( ad, &tt_key[ K_MINT ], &tt_key[ K_PAYER ],    0UL );
  FD_STORE( uint, ad+129UL, 1U ); memcpy( ad+133UL, tt_key[ K_B ].uc, 32UL );
  TT_PUT( K_TE, prog, TT_RESERVE, ad, 165UL );
  tt_token_acct( ad, &tt_key[ K_MINT ], &tt_key[ K_SELF  ],  100UL ); TT_PUT( K_SELF, prog, TT_RESERVE, ad, 165UL );
  tt_token_acct( ad, &tt_key[ K_WMINT ], &tt_key[ K_PAYER ], 5000UL );
  FD_STORE( uint, ad+109UL, 1U ); FD_STORE( ulong, ad+113UL, TT_RESERVE );
  TT_PUT( K_TW, prog, TT_RESERVE+5000UL, ad, 165UL );
  tt_token_acct( ad, &tt_key[ K_WMINT ], &tt_key[ K_B ], 0UL );
  FD_STORE( uint, ad+109UL, 1U ); FD_STORE( ulong, ad+113UL, TT_RESERVE );
  TT_PUT( K_TW2, prog, TT_RESERVE, ad, 165UL );
  /* One that says it keeps less in reserve than rent asks for now */
  tt_token_acct( ad, &tt_key[ K_WMINT ], &tt_key[ K_PAYER ], 7000UL );
  FD_STORE( uint, ad+109UL, 1U ); FD_STORE( ulong, ad+113UL, TT_RESERVE-1000UL );
  TT_PUT( K_TW3, prog, TT_RESERVE+6000UL, ad, 165UL );

  if( tt_t22 ) {
    /* A mint that takes 1% of a transfer, at most 50, and two of its accounts */
    uchar fm[ 278 ] = {0};
    memcpy( fm, md, 82UL );
    fm[ 165 ] = 1U;
    FD_STORE( ushort, fm+166UL, 1U ); FD_STORE( ushort, fm+168UL, 108U );
    uchar * cfg = fm+170UL;
    memcpy( cfg,      tt_key[ K_PAYER ].uc, 32UL );
    memcpy( cfg+32UL, tt_key[ K_PAYER ].uc, 32UL );
    FD_STORE( ulong, cfg+72UL, 0UL ); FD_STORE( ulong, cfg+80UL, 50UL ); FD_STORE( ushort, cfg+88UL,  100U );
    FD_STORE( ulong, cfg+90UL, 0UL ); FD_STORE( ulong, cfg+98UL, 50UL ); FD_STORE( ushort, cfg+106UL, 100U );
    TT_PUT( K_FMINT, prog, 100000000UL, fm, 278UL );
    uchar fa[ 182 ] = {0};
    tt_token_acct( fa, &tt_key[ K_FMINT ], &tt_key[ K_PAYER ], 100000UL );
    fa[ 165 ] = 2U; fa[ 166 ] = 7U; fa[ 170 ] = 2U; fa[ 172 ] = 8U;
    TT_PUT( K_FA, prog, 10000000UL, fa, 182UL );
    tt_token_acct( fa, &tt_key[ K_FMINT ], &tt_key[ K_B ], 1000UL );
    FD_STORE( ulong, fa+174UL, 17UL );
    TT_PUT( K_FB, prog, 10000000UL, fa, 182UL );
    /* A mint that is paused, and two of its accounts */
    uchar pm[ 203 ] = {0};
    memcpy( pm, md, 82UL );
    pm[ 165 ] = 1U;
    FD_STORE( ushort, pm+166UL, 26U ); FD_STORE( ushort, pm+168UL, 33U );
    memcpy( pm+170UL, tt_key[ K_PAYER ].uc, 32UL );
    pm[ 202 ] = 1U;
    TT_PUT( K_PMINT, prog, 100000000UL, pm, 203UL );
    uchar pa[ 174 ] = {0};
    tt_token_acct( pa, &tt_key[ K_PMINT ], &tt_key[ K_PAYER ], 100UL );
    pa[ 165 ] = 2U; pa[ 166 ] = 7U; pa[ 170 ] = 27U;
    TT_PUT( K_PA, prog, 10000000UL, pa, 174UL );
    tt_token_acct( pa, &tt_key[ K_PMINT ], &tt_key[ K_B ], 0UL );
    TT_PUT( K_PA2, prog, 10000000UL, pa, 174UL );
  } else {
    TT_PUT( K_FMINT, prog, 100000000UL, md, 82UL );
    TT_PUT( K_PMINT, prog, 100000000UL, md, 82UL );
    tt_token_acct( ad, &tt_key[ K_PMINT ], &tt_key[ K_PAYER ], 100UL ); TT_PUT( K_PA,  prog, TT_RESERVE, ad, 165UL );
    tt_token_acct( ad, &tt_key[ K_PMINT ], &tt_key[ K_B     ],   0UL ); TT_PUT( K_PA2, prog, TT_RESERVE, ad, 165UL );
  }
# undef TT_PUT
}

/* A transaction of up to eight instructions over the same accounts, most
   of them with the accounts they are meant for, so that they get past the
   first check, and some with any others.  It is made from tt_seed alone. */

static fd_rng_t   tt_rng_[ 1 ];
static fd_rng_t * tt_rng = tt_rng_;
static ulong      tt_seed;
static int        tt_mild; /* fewer instructions, most of them of the kind that succeeds */

FD_FN_UNUSED static uchar
tt_any_of( uchar const * k,
        ulong         n ) {
  return k[ fd_rng_ulong_roll( tt_rng, n ) ];
}

FD_FN_UNUSED static int tt_random( fd_txn_builder_t * b ) {
  static uchar const acct [] = { K_TA, K_TB, K_TC, K_TD, K_TE, K_SELF, K_TW, K_TW2, K_FA, K_FB, K_FRESH, K_FRESH2, K_PA, K_PA2, K_TW3 };
  static uchar const mint_of[] = { K_MINT, K_MINT, K_MINT, K_MINT, K_MINT, K_MINT, K_WMINT, K_WMINT, K_FMINT, K_FMINT, K_MINT, K_FMINT, K_PMINT, K_PMINT, K_WMINT };
  static uchar const auth_of[] = { K_PAYER, K_B, K_PAYER, K_PAYER, K_PAYER, K_SELF, K_PAYER, K_B, K_PAYER, K_B, K_PAYER, K_PAYER, K_PAYER, K_B, K_PAYER };
  static uchar const mint [] = { K_MINT, K_WMINT, K_FMINT, K_PMINT };
  static uchar const who  [] = { K_PAYER, K_B, K_SELF, K_DEST };
  static uchar const dest [] = { K_DEST, K_EMPTY, K_PAYER, K_B, K_TC, K_FRESH };
  static ulong const amt  [] = { 0UL, 1UL, 5UL, 100UL, 500UL, 1000UL, 990UL, 5000UL, 100000UL, ULONG_MAX };
# define TT_ROLL( n ) fd_rng_ulong_roll( tt_rng, (n) )
  fd_rng_new( tt_rng, (uint)tt_seed, tt_seed>>32 );
  ulong cnt = 1UL+TT_ROLL( tt_mild ? 3UL : 8UL );
  for( ulong i=0UL; i<cnt; i++ ) {
    /* In the mild kind mostly the first four accounts, so that the
       transactions of a block meet on them */
    ulong few = tt_mild && TT_ROLL( 4UL ) ? 4UL : sizeof(acct);
    ulong a   = TT_ROLL( few ), a2 = TT_ROLL( few );
    int   odd = !TT_ROLL( tt_mild ? 32UL : 8UL ); /* any accounts */
    uchar src = acct[ a ], dst = acct[ a2 ];
    uchar m   = odd ? tt_any_of( mint, sizeof(mint) ) : mint_of[ a ];
    uchar au  = odd ? tt_any_of( who,  sizeof(who)  ) : auth_of[ a ];
    ulong x   = amt[ TT_ROLL( tt_mild ? 4UL : sizeof(amt)/sizeof(ulong) ) ];
    int   dec = TT_ROLL( 2UL ) ? -1 : TT_ROLL( 16UL ) ? ( m==K_WMINT ? 9 : 6 ) : 7;
    if( tt_mild && a2==a ) { a2 = ( a+1UL )%few; dst = acct[ a2 ]; }
    if( tt_mild && TT_ROLL( 4UL ) && mint_of[ a2 ]!=mint_of[ a ] ) { a2 = a^1UL; dst = acct[ a2 ]; } /* its neighbor has the same mint */
    uchar ac  = TT_ROLL( 4UL ) ? TT_SG : TT_WS;
    switch( TT_ROLL( 16UL ) ) {
    case 0: case 1: case 2: tt_transfer( b, src, m, dst, au, x, dec, ac ); break;
    case 3: tt_burn   ( b, src, m, au, x, dec ); break;
    case 4: tt_mint_to( b, m, src, odd ? au : K_PAYER, x, dec ); break;
    case 5: case 6: tt_close( b, src, tt_any_of( dest, sizeof(dest) ), odd ? au : ( src==K_TE && TT_ROLL( 4UL ) ? K_B : au ) ); break;
    case 7: tt_one( b, 17U, src, TT_WR ); break;
    case 8: {
      uchar d[ 3 ] = { 21U, 7U, 0U };
      uchar c = (uchar)( TT_ROLL( 3UL ) ? 0U : TT_WR );
      if( TT_ROLL( 2UL ) ) TT_IX( K_PROG, d, 3UL, { m, c } ); else TT_IX( K_PROG, d, 1UL, { m, c } );
      break;
    }
    case 9: tt_freeze( b, TT_ROLL( 2UL ) ? 10U : 11U, src, m, odd ? au : K_PAYER ); break;
    case 10: tt_sys_transfer( b, K_PAYER, TT_ROLL( 2UL ) ? src : tt_any_of( dest, sizeof(dest) ), TT_ROLL( 2UL ) ? 1UL : 3000000UL ); break;
    case 11: { /* a new account, of the right size for its mint or not */
      uchar f = TT_ROLL( 2UL ) ? K_FRESH : K_FRESH2;
      uchar fm = TT_ROLL( 4UL ) ? tt_any_of( mint, sizeof(mint) ) : K_FMINT;
      tt_fresh  ( b, f, tt_t22 && fm==K_FMINT && TT_ROLL( 8UL ) ? 12UL : 0UL );
      tt_init( b, f, fm, tt_any_of( who, sizeof(who) ) );
      break;
    }
    case 12: tt_init( b, src, m, tt_any_of( who, sizeof(who) ) ); break;
    case 13: tt_freeze( b, TT_ROLL( 2UL ) ? 10U : 11U, src, m, odd ? au : K_PAYER ); break;
    case 14: /* there and back: what it asks for is more than what it takes in the end */
      tt_transfer( b, src, m, dst, au, x, dec, ac );
      tt_transfer( b, dst, m, src, odd ? au : auth_of[ a2 ], x, dec, TT_SG );
      break;
    default: { /* one account more than the instruction has a use for */
      uchar d[ 10 ] = { dec<0 ? 3U : 12U }; FD_STORE( ulong, d+1UL, x ); d[ 9 ] = (uchar)dec;
      uchar e = TT_ROLL( 2UL ) ? tt_any_of( dest, sizeof(dest) ) : acct[ TT_ROLL( sizeof(acct) ) ];
      uchar ec = (uchar)TT_ROLL( 4UL );
      if( dec<0 ) TT_IX( K_PROG, d,  9UL, { src, TT_WR }, { dst, TT_WR }, { au, ac }, { e, ec } );
      else        TT_IX( K_PROG, d, 10UL, { src, TT_WR }, { m, 0U }, { dst, TT_WR }, { au, ac }, { e, ec } );
      break;
    }
    }
  }
# undef TT_ROLL
  return 1;
}

/* tt_build_random makes the random transaction of tt_seed, with its fee
   paid by payer.  Returns 0 if it does not fit into a transaction. */
FD_FN_UNUSED static int
tt_build_random( fd_txn_p_t *      out,
                 fd_hash_t const * blockhash,
                 uchar             payer ) {
  static fd_txn_builder_t b[ 1 ];
  FD_TEST( fd_txn_builder_new( b, 7UL ) && fd_txn_builder_fee_payer_set( b, &tt_key[ payer ] ) );
  fd_txn_builder_blockhash_set( b, blockhash );
  tt_random( b );
  memset( out, 0, sizeof(fd_txn_p_t) );
  int fits = !!fd_txn_build_p( b, out );
  fd_txn_builder_delete( b );
  return fits;
}

#endif /* HEADER_fd_src_flamenco_runtime_test_token_txns_h */
