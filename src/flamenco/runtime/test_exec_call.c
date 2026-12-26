#define _GNU_SOURCE
#include "fd_exec_call.h"
#include "fd_exec_payer.h"
#include "../vm/fd_vm_trjitt.h"
#include "../features/fd_features.h"
#include "../../ballet/lthash/fd_lthash.h"
#include "test_exec_spec_util.h"

#include <sys/resource.h>

/* Routes over several markets, executed with the calls that programs make
   on synthesized traces, and compared with an execution by the runtime alone:
   every result and the account hash.

   A token program moves an amount between two accounts.  An account can
   refuse to be debited more than so many calls deep, as the CPI guard of
   Token-2022 does, which the program finds out with
   sol_get_stack_height.  A market calls it twice and returns what the
   trader gets.  A router calls two or three markets, each with what the
   one before returned.  No two routes are alike to the engine: they come
   with instruction data of another length each.  So all that it can have
   traces for are the markets in them.

   Needs a JIT library that synthesizes traces (EMBERDANCER_TRJITT_LIB).  Does
   nothing without one. */

#define MINT_CNT  (4UL)
#define USER_CNT  (24UL)
#define BLK_CNT   (160UL)
#define TOKEN_SZ  (16UL)       /* amount, how deep it may be debited (0: at any depth) */
#define POOL_SZ   (24UL)       /* the reserves, and a count */
#define PROG_SZ   (36UL)
#define HOP_MAX   (3UL)
#define ERR_FUNDS (1U)
#define ERR_DEEP  (99U)
#define ERR_SLIP  (6004U)
#define ERR_ROUTE (6005U)

/* Where the accounts of a program's input lie, if none is named twice */
typedef struct {
  uint cnt;
  uint off[ 24 ];
  uint sz [ 24 ];
  uint data;     /* the instruction data */
} input_t;

static void
input_add( input_t * in,
           ulong     sz ) {
  if( !in->cnt ) in->data = 8U+8U;
  in->off[ in->cnt ] = in->data-8U;
  in->sz [ in->cnt ] = (uint)sz;
  in->cnt++;
  in->data += 88U+(uint)fd_ulong_align_up( sz, 8UL )+10240U+8U;
}

#define INFOS (-1536)          /* on the stack: up to 16 of 56 bytes */
#define METAS (-640)           /* up to 8 of 16 */
#define INSTR (-512)
#define DATA  (-64)            /* two words */
#define RET   (-128)           /* a word, and the address of whoever returned it */

/* The SolAccountInfo of all accounts.  r6 is the input. */
static void
emit_infos( mini_sbpf_asm_t * a,
            input_t const *   in ) {
  for( uint i=0U; i<in->cnt; i++ ) {
    short at = (short)( INFOS+(int)(56U*i) );
    masm_emit( a, FD_SBPF_OP_MOV64_REG, 1, 6, 0, 0 );
    masm_emit( a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, in->off[ i ]+8U );
    masm_emit( a, FD_SBPF_OP_STXDW, 10, 1, at, 0 );             /* key */
    masm_emit( a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 32U );
    masm_emit( a, FD_SBPF_OP_STXDW, 10, 1, (short)(at+32), 0 ); /* owner */
    masm_emit( a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 32U );
    masm_emit( a, FD_SBPF_OP_STXDW, 10, 1, (short)(at+8), 0 );  /* lamports */
    masm_emit( a, FD_SBPF_OP_LDXDW, 2, 1, 8, 0 );
    masm_emit( a, FD_SBPF_OP_STXDW, 10, 2, (short)(at+16), 0 ); /* data_len */
    masm_emit( a, FD_SBPF_OP_LDXW, 2, 1, -72, 0 );
    masm_emit( a, FD_SBPF_OP_RSH64_IMM, 2, 0, 0, 8U );
    masm_emit( a, FD_SBPF_OP_STXDW, 10, 2, (short)(at+48), 0 ); /* is_signer, is_writable, executable */
    masm_emit( a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 16U );
    masm_emit( a, FD_SBPF_OP_STXDW, 10, 1, (short)(at+24), 0 ); /* data */
  }
}

/* sol_invoke_signed_c of account prog with data_sz bytes at DATA.  The
   last account signs, the first wr of them are writable. */
static void
emit_call( mini_sbpf_asm_t * a,
           input_t const *   in,
           uint              prog,
           uint const *      acct,
           uint              cnt,
           uint              wr,
           uint              signer,
           uint              data_sz ) {
  for( uint i=0U; i<cnt; i++ ) {
    masm_emit( a, FD_SBPF_OP_MOV64_REG, 1, 6, 0, 0 );
    masm_emit( a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, in->off[ acct[ i ] ]+8U );
    masm_emit( a, FD_SBPF_OP_STXDW, 10, 1, (short)( METAS+(int)(16U*i) ), 0 );
    masm_emit( a, FD_SBPF_OP_MOV64_IMM, 1, 0, 0, ( i<wr )|(uint)( acct[ i ]==signer )<<8 );
    masm_emit( a, FD_SBPF_OP_STXDW, 10, 1, (short)( METAS+8+(int)(16U*i) ), 0 );
  }
  masm_emit( a, FD_SBPF_OP_MOV64_REG, 1, 6, 0, 0 );
  masm_emit( a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, in->off[ prog ]+8U );
  masm_emit( a, FD_SBPF_OP_STXDW, 10, 1, INSTR, 0 );
  masm_emit( a, FD_SBPF_OP_MOV64_REG, 1, 10, 0, 0 );
  masm_emit( a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, (uint)METAS );
  masm_emit( a, FD_SBPF_OP_STXDW, 10, 1, INSTR+8, 0 );
  masm_emit( a, FD_SBPF_OP_MOV64_IMM, 1, 0, 0, cnt );
  masm_emit( a, FD_SBPF_OP_STXDW, 10, 1, INSTR+16, 0 );
  masm_emit( a, FD_SBPF_OP_MOV64_REG, 1, 10, 0, 0 );
  masm_emit( a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, (uint)DATA );
  masm_emit( a, FD_SBPF_OP_STXDW, 10, 1, INSTR+24, 0 );
  masm_emit( a, FD_SBPF_OP_MOV64_IMM, 1, 0, 0, data_sz );
  masm_emit( a, FD_SBPF_OP_STXDW, 10, 1, INSTR+32, 0 );
  masm_emit( a, FD_SBPF_OP_MOV64_REG, 1, 10, 0, 0 );
  masm_emit( a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, (uint)INSTR );
  masm_emit( a, FD_SBPF_OP_MOV64_REG, 2, 10, 0, 0 );
  masm_emit( a, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, (uint)INFOS );
  masm_emit( a, FD_SBPF_OP_MOV64_IMM, 3, 0, 0, in->cnt );
  masm_emit( a, FD_SBPF_OP_MOV64_IMM, 4, 0, 0, 0U );
  masm_emit( a, FD_SBPF_OP_MOV64_IMM, 5, 0, 0, 0U );
  masm_emit_sol_invoke_signed_c( a );
}

static void
emit_exit( mini_sbpf_asm_t * a,
           uint              code ) {
  masm_emit( a, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, code );
  masm_emit( a, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );
}

/* r[dst] = r6 + off */
static void
emit_at( mini_sbpf_asm_t * a,
         uchar             dst,
         uint              off ) {
  masm_emit( a, FD_SBPF_OP_MOV64_REG, dst, 6, 0, 0 );
  masm_emit( a, FD_SBPF_OP_ADD64_IMM, dst, 0, 0, off );
}

/* Move( amount ) on [ from, to, owner ] */
static uchar *
build_token_elf( ulong * out_sz ) {
  static mini_sbpf_asm_t a;
  memset( &a, 0, sizeof(a) );
  input_t in = {0};
  input_add( &in, TOKEN_SZ ); input_add( &in, TOKEN_SZ ); input_add( &in, 0UL );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  emit_at( &a, 7, in.off[ 0 ]+88U );
  emit_at( &a, 8, in.off[ 1 ]+88U );
  masm_emit_syscall( &a, MASM_SYM_SOL_GET_HEIGHT );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 1, 7, 8, 0 );
  uint any  = masm_emit( &a, FD_SBPF_OP_JEQ_IMM, 1, 0, 0, 0U );
  uint fine = masm_emit( &a, FD_SBPF_OP_JGE_REG, 1, 0, 0, 0 );
  emit_exit( &a, ERR_DEEP );
  masm_patch_jmp( &a, any,  (uint)a.insn_cnt );
  masm_patch_jmp( &a, fine, (uint)a.insn_cnt );
  emit_at( &a, 1, in.data );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 2, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 3, 7, 0, 0 );
  uint enough = masm_emit( &a, FD_SBPF_OP_JGE_REG, 3, 2, 0, 0 );
  emit_exit( &a, ERR_FUNDS );
  masm_patch_jmp( &a, enough, (uint)a.insn_cnt );
  masm_emit( &a, FD_SBPF_OP_SUB64_REG, 3, 2, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 7, 3, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 3, 8, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 3, 2, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 8, 3, 0, 0 );
  emit_exit( &a, 0U );
  return build_test_sbpf_elf( &a, out_sz );
}

/* Swap( amount, least ) on [ pool, from, to, vault, other vault, owner,
   token program ] */
static uchar *
build_market_elf( ulong * out_sz ) {
  static mini_sbpf_asm_t a;
  memset( &a, 0, sizeof(a) );
  input_t in = {0};
  input_add( &in, POOL_SZ );
  for( uint i=0U; i<4U; i++ ) input_add( &in, TOKEN_SZ );
  input_add( &in, 0UL ); input_add( &in, PROG_SZ );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  emit_at( &a, 7, in.off[ 0 ]+88U );
  emit_at( &a, 1, in.data );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 8, 1, 0, 0 );                /* r8 = amount */
  masm_emit( &a, FD_SBPF_OP_LDXDW, 2, 7, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 2, 8, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 9, 7, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_MUL64_REG, 9, 8, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_DIV64_REG, 9, 2, 0, 0 );            /* r9 = what the trader gets */
  masm_emit( &a, FD_SBPF_OP_LDXDW, 3, 1, 8, 0 );
  uint ok = masm_emit( &a, FD_SBPF_OP_JGE_REG, 9, 3, 0, 0 );
  emit_exit( &a, ERR_SLIP );
  masm_patch_jmp( &a, ok, (uint)a.insn_cnt );
  emit_infos( &a, &in );
  masm_emit( &a, FD_SBPF_OP_STXDW, 10, 8, DATA, 0 );
  emit_call( &a, &in, 6U, (uint[]){ 1U, 3U, 5U }, 3U, 2U, 5U, 8U );
  masm_emit( &a, FD_SBPF_OP_STXDW, 10, 9, DATA, 0 );
  emit_call( &a, &in, 6U, (uint[]){ 4U, 2U, 5U }, 3U, 2U, 5U, 8U );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 2, 7, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_REG, 2, 8, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 7, 2, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 2, 7, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_SUB64_REG, 2, 9, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_STXDW, 7, 2, 8, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 2, 7, 16, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, 1U );
  masm_emit( &a, FD_SBPF_OP_STXDW, 7, 2, 16, 0 );
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 1, 10, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, (uint)DATA );   /* what it gets is still there */
  masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 8U );
  masm_emit_syscall( &a, MASM_SYM_SOL_SET_RETURN );
  emit_exit( &a, 0U );
  return build_test_sbpf_elf( &a, out_sz );
}

/* Route( amount, least, anything ) on [ owner, token program, market
   program, hops+1 token accounts, and for every hop a pool and its two
   vaults ] */
static uchar *
build_router_elf( uint    hops,
                  ulong * out_sz ) {
  static mini_sbpf_asm_t a;
  memset( &a, 0, sizeof(a) );
  input_t in = {0};
  input_add( &in, 0UL ); input_add( &in, PROG_SZ ); input_add( &in, PROG_SZ );
  for( uint i=0U; i<=hops; i++ ) input_add( &in, TOKEN_SZ );
  for( uint i=0U; i<hops; i++ ) { input_add( &in, POOL_SZ ); input_add( &in, TOKEN_SZ ); input_add( &in, TOKEN_SZ ); }
  masm_emit( &a, FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  emit_at( &a, 1, in.data );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 8, 1, 0, 0 );
  masm_emit( &a, FD_SBPF_OP_LDXDW, 9, 1, 8, 0 );
  emit_infos( &a, &in );
  for( uint h=0U; h<hops; h++ ) {
    uint const p = 4U+hops+3U*h;
    masm_emit( &a, FD_SBPF_OP_STXDW, 10, 8, DATA, 0 );
    masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 1, 0, 0, 0U );
    masm_emit( &a, FD_SBPF_OP_STXDW, 10, 1, DATA+8, 0 );
    emit_call( &a, &in, 2U, (uint[]){ p, 3U+h, 4U+h, p+1U, p+2U, 0U, 1U }, 7U, 5U, 0U, 16U );
    masm_emit( &a, FD_SBPF_OP_MOV64_REG, 1, 10, 0, 0 );
    masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, (uint)RET );
    masm_emit( &a, FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 8U );
    masm_emit( &a, FD_SBPF_OP_MOV64_REG, 3, 10, 0, 0 );
    masm_emit( &a, FD_SBPF_OP_ADD64_IMM, 3, 0, 0, (uint)( RET+8 ) );
    masm_emit_syscall( &a, MASM_SYM_SOL_GET_RETURN );
    masm_emit( &a, FD_SBPF_OP_LDXDW, 8, 10, RET, 0 );
  }
  uint ok = masm_emit( &a, FD_SBPF_OP_JGE_REG, 8, 9, 0, 0 );
  emit_exit( &a, ERR_ROUTE );
  masm_patch_jmp( &a, ok, (uint)a.insn_cnt );
  emit_exit( &a, 0U );
  return build_test_sbpf_elf( &a, out_sz );
}

struct world {
  fd_pubkey_t token, market, router[ HOP_MAX+1UL ];
  test_kp_t   user  [ USER_CNT ];
  fd_pubkey_t wallet[ USER_CNT ][ MINT_CNT ];
  fd_pubkey_t pool  [ MINT_CNT ][ MINT_CNT ];      /* from one token to another */
  fd_pubkey_t vault [ MINT_CNT ][ MINT_CNT ][ 2 ];
  fd_txn_p_t  txns  [ BLK_CNT ];
  ulong       routes, hops;
};
typedef struct world world_t;

static void
name_key( fd_pubkey_t * out,
          char const *  what,
          ulong         i,
          ulong         j,
          ulong         k ) {
  char buf[ 64 ] = {0};
  snprintf( buf, sizeof(buf), "call-%s-%lu-%lu-%lu", what, i, j, k );
  fd_sha256_hash( buf, strlen( buf ), out->uc );
}

static void
make_world( world_t *    w,
            fd_accdb_t * accdb,
            fd_accdb_fork_id_t fk,
            fd_bank_t *  bank,
            fd_sha512_t * sha ) {
  ulong   sz;
  uchar * elf;
  name_key( &w->token, "token", 0, 0, 0 );   elf = build_token_elf ( &sz ); deploy_v3_prog( accdb, fk, bank, &w->token,  elf, sz, 1UL ); free( elf );
  name_key( &w->market, "market", 0, 0, 0 ); elf = build_market_elf( &sz ); deploy_v3_prog( accdb, fk, bank, &w->market, elf, sz, 1UL ); free( elf );
  for( uint h=2U; h<=HOP_MAX; h++ ) { name_key( &w->router[ h ], "router", h, 0, 0 ); elf = build_router_elf( h, &sz ); deploy_v3_prog( accdb, fk, bank, &w->router[ h ], elf, sz, 1UL ); free( elf ); }
  for( ulong u=0UL; u<USER_CNT; u++ ) {
    make_kp( &w->user[ u ], "call-user", (uint)u, sha );
    put_acct( accdb, fk, bank, &w->user[ u ].pub, &fd_solana_system_program_id, 100000000000UL, 0, NULL, 0UL );
    for( ulong m=0UL; m<MINT_CNT; m++ ) {
      ulong d[ 2 ] = { 1000000000UL+u*1000003UL+m, ( u%8UL==7UL && m==0UL ) ? 2UL : 0UL }; /* these can sell to a market, but not through a router */
      name_key( &w->wallet[ u ][ m ], "wallet", u, m, 0 );
      put_acct( accdb, fk, bank, &w->wallet[ u ][ m ], &w->token, 10000000UL, 0, d, TOKEN_SZ );
    }
  }
  for( ulong i=0UL; i<MINT_CNT; i++ ) for( ulong j=0UL; j<MINT_CNT; j++ ) {
    ulong r[ 3 ] = { 40000000000UL+i*7919UL, 41000000000UL+j*104729UL, 0UL };
    name_key( &w->pool[ i ][ j ], "pool", i, j, 0 );
    put_acct( accdb, fk, bank, &w->pool[ i ][ j ], &w->market, 10000000UL, 0, r, POOL_SZ );
    for( ulong s=0UL; s<2UL; s++ ) {
      ulong d[ 2 ] = { r[ s ], 0UL };
      name_key( &w->vault[ i ][ j ][ s ], "vault", i, j, s );
      put_acct( accdb, fk, bank, &w->vault[ i ][ j ][ s ], &w->token, 10000000UL, 0, d, TOKEN_SZ );
    }
  }
}

/* Swaps by themselves, two in one transaction, and routes.  Some ask for
   too much. */
static void
make_block( world_t *         w,
            fd_hash_t const * bh,
            ulong             seed,
            fd_sha512_t *     sha ) {
  fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, (uint)seed, 0UL ) );
  w->routes = w->hops = 0UL;
  for( ulong t=0UL; t<BLK_CNT; t++ ) {
    ulong u = fd_rng_ulong_roll( rng, USER_CNT );
    ulong mint[ MINT_CNT ] = { 0UL, 1UL, 2UL, 3UL };
    for( ulong i=MINT_CNT-1UL; i; i-- ) { ulong q = fd_rng_ulong_roll( rng, i+1UL ); ulong x = mint[ i ]; mint[ i ] = mint[ q ]; mint[ q ] = x; }
    ulong kind = fd_rng_ulong_roll( rng, 8UL );              /* 0: a swap, 1: two, else a route */
    uint  hops = kind<2UL ? (uint)kind+1U : 2U+(uint)( kind&1UL );
    fd_pubkey_t key[ 32 ];
    uint        n = 0U;
    key[ n++ ] = w->user[ u ].pub;
    for( uint i=0U; i<=hops; i++ ) key[ n++ ] = w->wallet[ u ][ mint[ i ] ];
    for( uint h=0U; h<hops; h++ ) {
      key[ n++ ] = w->pool [ mint[ h ] ][ mint[ h+1U ] ];
      key[ n++ ] = w->vault[ mint[ h ] ][ mint[ h+1U ] ][ 0 ];
      key[ n++ ] = w->vault[ mint[ h ] ][ mint[ h+1U ] ][ 1 ];
    }
    uint const token = n;  key[ n++ ] = w->token;
    uint const market = n; key[ n++ ] = w->market;
    test_ix_t ix[ 2 ] = {0};
    uchar     data[ 2 ][ 256 ];
    for( ulong h=0UL; h<2UL; h++ ) for( ulong i=0UL; i<256UL; i++ ) data[ h ][ i ] = fd_rng_uchar( rng );
    ulong amount = 1000UL+fd_rng_ulong_roll( rng, 1000000UL );
    ulong least  = fd_rng_ulong_roll( rng, 8UL ) ? amount/2UL : 2UL*amount;
    if( !fd_rng_ulong_roll( rng, 32UL ) ) amount = 3000000000UL; /* nobody has that */
    uint ix_cnt, ro = 2U;
    if( kind<2UL ) {
      ix_cnt = hops;
      for( uint h=0U; h<hops; h++ ) {
        uint const p = 2U+hops+3U*h;
        FD_STORE( ulong, data[ h ], amount ); FD_STORE( ulong, data[ h ]+8, least );
        ix[ h ] = (test_ix_t){ .prog_idx = (uchar)market, .acct_cnt = 7U, .acct_idxs = { (uchar)p, (uchar)(1U+h), (uchar)(2U+h), (uchar)(p+1U), (uchar)(p+2U), 0U, (uchar)token }, .data = data[ h ], .data_sz = 16U };
      }
    } else {
      key[ n++ ] = w->router[ hops ]; ro = 3U;
      ix_cnt = 1U;
      FD_STORE( ulong, data[ 0 ], amount ); FD_STORE( ulong, data[ 0 ]+8, least );
      ix[ 0 ] = (test_ix_t){ .prog_idx = (uchar)( n-1U ), .acct_cnt = (uchar)( 4U+4U*hops ), .acct_idxs = { 0U, (uchar)token, (uchar)market }, .data = data[ 0 ], .data_sz = (ushort)( 16UL+t ) };
      for( uint i=0U; i<1U+4U*hops; i++ ) ix[ 0 ].acct_idxs[ 3U+i ] = (uchar)( 1U+i );
      w->routes++; w->hops += hops;
    }
    build_signed_legacy_txn_multi( &w->txns[ t ], &w->user[ u ], ro, n, key, bh, ix, ix_cnt, sha );
  }
  fd_rng_delete( fd_rng_leave( rng ) );
}

static fd_exec_wave_tx_summary_t ref_sums[ BLK_CNT ], sums[ BLK_CNT ];

/* With early, the block is executed as fd_exec_early.c does it: what
   looks at a balance has to say so, and paths do not. */
static void
test_mode( fd_svm_mini_t * mini,
           world_t *       w,
           ulong           root_idx,
           ulong           slot,
           int             mode,
           ulong           seed,
           int             warm,
           int             early,
           fd_sha512_t *   sha ) {
  fd_bank_t * root = fd_svm_mini_bank( mini, root_idx );
  fd_hash_t   bh   = root->f.poh;
  make_block( w, &bh, seed, sha );
  fd_exec_call_set_mode( FD_EXEC_CALL_OFF, 1 );
  ulong       idx  = fd_svm_mini_attach_child( mini, root_idx, slot );
  fd_bank_t * bank = fd_svm_mini_bank( mini, idx );
  run_sequential( mini->runtime, bank, w->txns, BLK_CNT, ref_sums, 0 );
  fd_lthash_value_t want[ 1 ], got[ 1 ];
  *want = *fd_bank_lthash_locking_query( bank ); fd_bank_lthash_end_locking_query( bank );
  fd_svm_mini_cancel_fork( mini, idx );

  fd_exec_call_stats_t s0[ 1 ], s1[ 1 ];
  fd_exec_call_get_stats( s0 );
  fd_exec_call_set_mode( mode, 1 );
  idx  = fd_svm_mini_attach_child( mini, root_idx, slot );
  bank = fd_svm_mini_bank( mini, idx );
  static fd_exec_payer_t payer[ 1 ];
  if( early ) fd_exec_payer_begin( payer, 1 );
  run_sequential( mini->runtime, bank, w->txns, BLK_CNT, sums, 0 );
  if( early ) fd_exec_payer_end();
  fd_exec_call_set_mode( FD_EXEC_CALL_OFF, 1 );
  fd_exec_call_get_stats( s1 );
  *got = *fd_bank_lthash_locking_query( bank ); fd_bank_lthash_end_locking_query( bank );
  fd_svm_mini_cancel_fork( mini, idx );

  ulong failed = 0UL, deep = 0UL;
  for( ulong t=0UL; t<BLK_CNT; t++ ) {
    fd_exec_wave_tx_summary_t const * a = &ref_sums[ t ];
    fd_exec_wave_tx_summary_t const * b = &sums    [ t ];
    if( FD_UNLIKELY( a->res!=b->res || a->exec_err!=b->exec_err || a->custom_err!=b->custom_err || a->cu_used!=b->cu_used || a->committable!=b->committable ) ) {
      FD_LOG_ERR(( "seed %lu transaction %lu: res %d exec_err %d custom %u cu %lu committable %d, by the runtime %d %d %u %lu %d", seed, t,
                   b->res, b->exec_err, b->custom_err, b->cu_used, b->committable, a->res, a->exec_err, a->custom_err, a->cu_used, a->committable ));
    }
    FD_TEST( a->committable );
    failed += (ulong)!!a->res; deep += (ulong)( a->custom_err==ERR_DEEP );
  }
  FD_TEST( !memcmp( want, got, sizeof(fd_lthash_value_t) ) );
  FD_TEST( s1->contradicted==s0->contradicted && s1->unproved==s0->unproved );
  ulong seen = s1->seen[ 1 ]-s0->seen[ 1 ], held = s1->held[ 1 ]-s0->held[ 1 ];
  FD_LOG_NOTICE(( "seed %lu mode %d: %lu routes over %lu markets; %lu of %lu calls by programs on a path, %lu of %lu instructions, %lu calls below them; %lu paths, %lu checked; %lu fail, %lu too deep",
                  seed, mode, w->routes, w->hops, held, seen, s1->held[ 0 ]-s0->held[ 0 ], s1->seen[ 0 ]-s0->seen[ 0 ], s1->below-s0->below,
                  s1->published-s0->published, s1->checked-s0->checked, failed, deep ));
  FD_TEST( failed && failed<BLK_CNT/2UL && deep );
  if( early ) { FD_TEST( !seen && !held && s1->held[ 0 ]==s0->held[ 0 ] && s1->jobs==s0->jobs ); return; }
  FD_TEST( held );
  if( warm ) FD_TEST( held==seen ); /* no route was seen before, and every market in it is on a path */
  if( mode==FD_EXEC_CALL_VERIFY ) FD_TEST( s1->checked-s0->checked==s1->held[ 0 ]+s1->held[ 1 ]-s0->held[ 0 ]-s0->held[ 1 ] );
}

int
main( int     argc,
      char ** argv ) {
  /* The mini runtime puts the stake spill file at a fixed high fd. */
  struct rlimit rl;
  if( getrlimit( RLIMIT_NOFILE, &rl )==0 && rl.rlim_cur<262144UL ) {
    rl.rlim_cur = rl.rlim_max<262144UL ? rl.rlim_max : 262144UL;
    (void)setrlimit( RLIMIT_NOFILE, &rl );
  }
  fd_svm_mini_limits_t limits[ 1 ];
  fd_svm_mini_limits_default( limits );
  limits->max_accounts     = 65536UL;
  limits->max_txn_per_slot = 1024UL;
  limits->max_live_slots   = 32UL; /* a cancelled fork keeps its bank, and there are two for each block */
  fd_svm_mini_t * mini = fd_svm_test_boot( &argc, &argv, limits );
  fd_sha512_t _sha[ 1 ];
  fd_sha512_t * sha = fd_sha512_join( fd_sha512_new( _sha ) );

  char const * sim_lib = getenv( "EMBERDANCER_SIM_LIB" );
  if( FD_UNLIKELY( fd_vm_trjitt_init_from_env() || ( !fd_vm_trjitt_lib_handle() && !( sim_lib && *sim_lib ) ) ) ) {
    FD_LOG_WARNING(( "skip: no JIT library (EMBERDANCER_TRJITT_LIB)" ));
    fd_svm_test_halt( mini );
    return 77; /* skipped, see contrib/test/run_unit_tests.sh */
  }

  static world_t w;
  fd_svm_mini_params_t params[ 1 ];
  fd_svm_mini_params_default( params );
  params->root_slot = 100UL;
  ulong       root_idx = fd_svm_mini_reset( mini, params );
  fd_bank_t * root     = fd_svm_mini_bank( mini, root_idx );
  fd_features_enable_cleaned_up( &root->f.features );
  make_world( &w, mini->runtime->accdb, fd_svm_mini_fork_id( mini, root_idx ), root, sha );

  test_mode( mini, &w, root_idx, 101UL, FD_EXEC_CALL_ON,     1UL, 0, 0, sha );
  test_mode( mini, &w, root_idx, 101UL, FD_EXEC_CALL_ON,     2UL, 0, 0, sha );
  for( ulong s=3UL; s<11UL; s++ ) test_mode( mini, &w, root_idx, 101UL, s&1UL ? FD_EXEC_CALL_ON : FD_EXEC_CALL_VERIFY, s, 1, 0, sha );
  test_mode( mini, &w, root_idx, 101UL, FD_EXEC_CALL_ON,    11UL, 1, 1, sha );

  FD_LOG_NOTICE(( "pass" ));
  fd_svm_test_halt( mini );
  return 0;
}
