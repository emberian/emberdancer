#define _GNU_SOURCE
#include "fd_exec_credit.h"
#include "fd_exec_conveyor.h"
#include "fd_exec_gpu.h"
#include "fd_exec_opt_vault.h"
#include "fd_hashes.h"
#include "fd_system_ids.h"
#include "sysvar/fd_sysvar_rent.h"
#include "fd_zk_sidecar.h"
#include "program/fd_bpf_loader_program.h"
#include "../vm/fd_vm_taint.h"
#include "../../ballet/base58/fd_base58.h"
#include "../../ballet/sha256/fd_sha256.h"

#include <stdlib.h>
#include <sys/mman.h>

#define ACCT_MAX  (1024UL) /* accounts with a creditor per block.  Later ones are treated as written. */
#define SLOT_CNT  (4096UL) /* power of 2 */
#define DATA_SZ   (FD_OPT_VAULT_SPL_TOKEN_LEN)
#define AMT_OFF   (FD_OPT_VAULT_SPL_AMT_OFF)
#define COPY_CAP  (FD_ULONG_ALIGN_UP( FD_RUNTIME_ACC_SZ_MAX+MAX_PERMITTED_DATA_INCREASE+4096UL, 4096UL )) /* address space, hardly any of it touched */

/* Known programs *****************************************************/

/* A certificate says that the instructions of the program image with the
   given SHA-256 that start with one of disc, and have at least
   acct_min and at most acct_max accounts,

     - use the accounts at pos, and the last one if last is set, for
       nothing but a transfer into them by the token program named at
       position token_pos, and

     - do not let their token amount or lamports influence anything, but
       for comparing the lamports with the rent-exempt minimum.

   PumpSwap (pAMMBay6...), sell, buy and buy_exact_quote_in: the token
   accounts of the protocol fee recipient and, last, of the second fee
   recipient.  The program deserializes the first one whole.  Checked by
   EMBERDANCER_VERIFY_CREDIT=1 on the swaps listed in
   docs/DEFI_GAUNTLET_REPORT.md. */

struct credit_cert {
  char const * program;
  uchar        sha256[ 32 ];
  ulong        disc[ 3 ];
  ushort       acct_min;
  ushort       acct_max;
  ushort       token_pos;
  ushort       pos;
  int          last;
};
typedef struct credit_cert credit_cert_t;

static credit_cert_t const credit_cert[] = {
  { .program   = "pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA",
    .sha256    = { 0xf8,0x05,0xe0,0xe4,0xf4,0xaf,0x41,0x13,0xe4,0xb1,0x31,0xb8,0x45,0xde,0x63,0xd4,
                   0xc3,0x56,0x2c,0x0c,0x7d,0xc2,0x6a,0x7d,0x92,0xb1,0x71,0x72,0x53,0xe2,0xf4,0x7e },
    .disc      = { 0xad837f01a485e633UL, 0xeaebda01123d0666UL, 0x70e8d9b452152ec6UL },
    .acct_min  = 23, .acct_max = 27, .token_pos = 12, .pos = 10, .last = 1 },
};
#define CERT_CNT (sizeof(credit_cert)/sizeof(credit_cert[0]))

/* spl_token.so as deployed.  The transfer fast path knows it by the hash
   of its relocated form. */
static char  const spl_token_b58[]      = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
static uchar const spl_token_sha256[32] = {
  0x81,0x90,0xd3,0xf7,0xce,0xb6,0xcb,0x7a,0x7a,0x8d,0x89,0x24,0xbf,0xf8,0x9f,0x9f,
  0x61,0x1e,0x15,0xce,0x1f,0x80,0x6f,0x2b,0x62,0x37,0xf3,0x31,0x1a,0x98,0xf6,0x97 };

/* The program account's data holds this much besides the ELF. */
#define PROGRAMDATA_HDR_SZ (45UL)

/* An image older than this is the same on every fork, and its slot
   identifies it. */
#define SETTLED_SLOTS (1024UL)

struct credit_prog {
  fd_pubkey_t   id;
  uchar const * want;
  int           checked;     /* deploy_slot, data_len and good are valid */
  ulong         deploy_slot;
  ulong         data_len;
  int           good;
};
typedef struct credit_prog credit_prog_t;

/* State **************************************************************/

#define ACCT_EMPTY   (0)
#define ACCT_BUSY    (1) /* being added */
#define ACCT_OK      (2)
#define ACCT_REFUSED (3) /* not an initialized SPL Token account at the start of the block */

struct __attribute__((aligned(128))) credit_acct {
  fd_pubkey_t key;
  int         state;

  /* The account at rest.  Taken by the first creditor after another
     kind of use, and stable while creditors run. */
  int         lock;
  int         fresh;
  uchar *     data;      /* buf, or big if it is longer */
  uchar       buf[ DATA_SZ ];
  uchar *     big;
  ulong       data_len;
  ulong       lamports;
  uchar       owner[ 32 ];
  int         executable;
  int         is_token;
  int         is_native;

  /* Credits since */
  ulong       sum_amt   __attribute__((aligned(128)));
  ulong       sum_lam;
};
typedef struct credit_acct credit_acct_t;

struct credit_worker {
  uchar *             copy;  /* FD_EXEC_CREDIT_TXN_MAX areas of COPY_CAP bytes */
  ulong               tail [ FD_EXEC_CREDIT_TXN_MAX ]; /* bytes of the area that may be non-zero */
  credit_acct_t *     acct [ FD_EXEC_CREDIT_TXN_MAX ];
  fd_acc_t            staged[ FD_EXEC_CREDIT_TXN_MAX ];
  fd_exec_spec_bind_t bind;
  fd_vm_taint_t *     taint;
  int                 taint_open; /* a checked VM is running */
  ulong               txns;
  ulong               credits;
};
typedef struct credit_worker credit_worker_t;

struct fd_exec_credit {
  fd_exec_wave_pool_t * pool;
  uint                  worker_cnt;
  fd_bank_t *           bank;
  int                   on;
  int                   verify;

  credit_prog_t         prog[ CERT_CNT+1UL ]; /* the last one is the token program */
  int                   cert_on[ CERT_CNT ];

  ulong                 acct_cnt;             /* entries claimed, may exceed ACCT_MAX */
  uint                  slot[ SLOT_CNT ];     /* index of an entry plus one, 0 if empty, UINT_MAX while being filled */
  credit_acct_t *       acct;                 /* indexed [0,ACCT_MAX) */
  credit_worker_t *     worker;
};

static fd_exec_credit_stats_t g_stats;
static FD_TL credit_worker_t * t_worker;

#define STAT( field, n ) __atomic_fetch_add( &g_stats.field, (ulong)(n), __ATOMIC_RELAXED )

void
fd_exec_credit_get_stats( fd_exec_credit_stats_t * out ) {
# define GET( field ) out->field = __atomic_load_n( &g_stats.field, __ATOMIC_RELAXED )
  GET( blocks ); GET( accts ); GET( txns ); GET( credits ); GET( flushes ); GET( taint_execs ); GET( taint_loads ); GET( taint_compares );
# undef GET
}

fd_exec_credit_t *
fd_exec_credit_new( fd_exec_wave_pool_t * pool,
                    uint                  worker_cnt ) {
  fd_exec_credit_t * c = calloc( 1UL, sizeof(fd_exec_credit_t) );
  if( FD_UNLIKELY( !c ) ) return NULL;
  c->pool       = pool;
  c->worker_cnt = worker_cnt;
  char const * v = getenv( "EMBERDANCER_VERIFY_CREDIT" );
  c->verify     = v && !strcmp( v, "1" );

  for( ulong i=0UL; i<=CERT_CNT; i++ ) {
    FD_TEST( fd_base58_decode_32( i<CERT_CNT ? credit_cert[ i ].program : spl_token_b58, c->prog[ i ].id.uc ) );
    c->prog[ i ].want = i<CERT_CNT ? credit_cert[ i ].sha256 : spl_token_sha256;
  }

  void * acct = NULL, * worker = NULL;
  if( FD_UNLIKELY( posix_memalign( &acct,   128UL, ACCT_MAX  *sizeof(credit_acct_t  ) ) ) ) acct   = NULL;
  if( FD_UNLIKELY( posix_memalign( &worker, 128UL, worker_cnt*sizeof(credit_worker_t) ) ) ) worker = NULL;
  c->acct   = acct;
  c->worker = worker;
  if( FD_UNLIKELY( !acct || !worker ) ) { free( acct ); free( worker ); free( c ); return NULL; }
  memset( acct,   0, ACCT_MAX  *sizeof(credit_acct_t  ) );
  memset( worker, 0, worker_cnt*sizeof(credit_worker_t) );

  for( uint w=0U; w<worker_cnt; w++ ) {
    /* Native code takes account data below 2^47 only. */
    void * m = mmap( (void *)( 0x230000000000UL+((ulong)w<<32) ), FD_EXEC_CREDIT_TXN_MAX*COPY_CAP, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0 );
    c->worker[ w ].copy = m==MAP_FAILED ? NULL : m;
    if( c->verify ) c->worker[ w ].taint = calloc( 1UL, sizeof(fd_vm_taint_t) );
    if( FD_UNLIKELY( m==MAP_FAILED || ( c->verify && !c->worker[ w ].taint ) ) ) { fd_exec_credit_delete( c ); return NULL; }
  }
  return c;
}

void
fd_exec_credit_delete( fd_exec_credit_t * c ) {
  if( FD_UNLIKELY( !c ) ) return;
  for( uint w=0U; w<c->worker_cnt; w++ ) {
    if( c->worker[ w ].copy ) munmap( c->worker[ w ].copy, FD_EXEC_CREDIT_TXN_MAX*COPY_CAP );
    free( c->worker[ w ].taint );
  }
  for( ulong i=0UL; i<ACCT_MAX; i++ ) free( c->acct[ i ].big );
  free( c->acct );
  free( c->worker );
  free( c );
}

/* prog_good returns 1 if the program that executes in this block is the
   image we know. */

static int
prog_good( credit_prog_t *   p,
           fd_bank_t const * bank,
           fd_accdb_t *      accdb ) {
  fd_accdb_fork_id_t fork = bank->parent_accdb_fork_id;
  if( FD_UNLIKELY( fork.val==USHORT_MAX ) ) return 0;

  fd_acc_t       prog = fd_accdb_read_one( accdb, fork, p->id.uc );
  fd_bpf_state_t state[1];
  int ok = prog.lamports &&
           !memcmp( prog.owner, &fd_solana_bpf_loader_upgradeable_program_id, 32UL ) &&
           fd_bpf_loader_program_get_state( &prog, state )==FD_EXECUTOR_INSTR_SUCCESS &&
           state->discriminant==FD_BPF_STATE_PROGRAM;
  fd_pubkey_t pd_key[1];
  if( FD_LIKELY( ok ) ) *pd_key = state->inner.program.programdata_address;
  fd_accdb_unread_one( accdb, &prog );
  if( FD_UNLIKELY( !ok ) ) return 0;

  fd_acc_t pd   = fd_accdb_read_one( accdb, fork, pd_key->uc );
  int      good = 0;
  if( FD_LIKELY( pd.lamports && pd.data_len>PROGRAMDATA_HDR_SZ &&
                 fd_bpf_loader_program_get_state( &pd, state )==FD_EXECUTOR_INSTR_SUCCESS &&
                 state->discriminant==FD_BPF_STATE_PROGRAM_DATA &&
                 fd_ulong_sat_add( state->inner.program_data.slot, SETTLED_SLOTS )<bank->f.slot ) ) {
    ulong deploy_slot = state->inner.program_data.slot;
    if( FD_UNLIKELY( !p->checked || p->deploy_slot!=deploy_slot || p->data_len!=pd.data_len ) ) {
      uchar sha[ 32 ];
      fd_sha256_hash( pd.data+PROGRAMDATA_HDR_SZ, pd.data_len-PROGRAMDATA_HDR_SZ, sha );
      p->good        = !memcmp( sha, p->want, 32UL );
      p->deploy_slot = deploy_slot;
      p->data_len    = pd.data_len;
      p->checked     = 1;
    }
    good = p->good;
  }
  fd_accdb_unread_one( accdb, &pd );
  return good;
}

void
fd_exec_credit_block_begin( fd_exec_credit_t * c,
                            fd_bank_t *        bank,
                            fd_accdb_t *       accdb,
                            int                enable ) {
  if( c->acct_cnt ) {
    memset( c->slot, 0, sizeof(c->slot) );
    for( ulong i=0UL; i<fd_ulong_min( c->acct_cnt, ACCT_MAX ); i++ ) c->acct[ i ].state = ACCT_EMPTY;
    c->acct_cnt = 0UL;
  }
  c->bank = bank;
  c->on   = 0;
  if( FD_LIKELY( !enable || fd_zk_sidecar_active( bank ) ) ) return;
  if( FD_UNLIKELY( !prog_good( &c->prog[ CERT_CNT ], bank, accdb ) ) ) return;
  for( ulong i=0UL; i<CERT_CNT; i++ ) {
    c->cert_on[ i ] = prog_good( &c->prog[ i ], bank, accdb );
    c->on          |= c->cert_on[ i ];
  }
}

ulong
fd_exec_credit_acct_cnt( fd_exec_credit_t const * c ) {
  return fd_ulong_min( c->acct_cnt, ACCT_MAX );
}

/* Finding creditors **************************************************/

/* payable returns 1 for an initialized, rent exempt SPL Token account. */

static int
payable( fd_exec_credit_t const * c,
         fd_acc_t const *         ro ) {
  ulong fee = 0UL;
  return ro->lamports>=fd_rent_exempt_minimum_balance( &c->bank->f.rent, DATA_SZ ) && ro->data_len==DATA_SZ &&
         fd_pubkey_eq( fd_type_pun_const( ro->owner ), &c->prog[ CERT_CNT ].id ) &&
         fd_opt_vault_classify_account( ro->owner, ro->lamports, ro->executable, ro->data, ro->data_len, &fee )==FD_OPT_VAULT_KIND_TOKEN;
}

/* find returns the entry for key, or NULL.  With accdb given, a key
   without an entry gets one. */

static credit_acct_t *
find( fd_exec_credit_t *  c,
      fd_accdb_t *        accdb,
      fd_pubkey_t const * key ) {
  ulong h = fd_hash( 0x9e3779b97f4a7c15UL, key->uc, 32UL );
  for( ulong probe=0UL; probe<SLOT_CNT; probe++ ) {
    uint * slot = &c->slot[ (h+probe) & (SLOT_CNT-1UL) ];
    uint   idx  = __atomic_load_n( slot, __ATOMIC_ACQUIRE );
    if( !idx ) {
      if( !accdb || __atomic_load_n( &c->acct_cnt, __ATOMIC_RELAXED )>=ACCT_MAX ) return NULL;
      if( FD_LIKELY( __atomic_compare_exchange_n( slot, &idx, UINT_MAX, 0, __ATOMIC_ACQUIRE, __ATOMIC_ACQUIRE ) ) ) {
        ulong i = __atomic_fetch_add( &c->acct_cnt, 1UL, __ATOMIC_RELAXED );
        if( FD_UNLIKELY( i>=ACCT_MAX ) ) { __atomic_store_n( slot, 0U, __ATOMIC_RELEASE ); return NULL; }
        credit_acct_t * a = &c->acct[ i ];
        a->key     = *key;
        a->fresh   = 0;
        a->lock    = 0;
        a->sum_amt = 0UL;
        a->sum_lam = 0UL;
        fd_acc_t ro   = fd_accdb_read_one( accdb, c->bank->accdb_fork_id, key->uc );
        int      good = payable( c, &ro );
        fd_accdb_unread_one( accdb, &ro );
        __atomic_store_n( &a->state, good ? ACCT_OK : ACCT_REFUSED, __ATOMIC_RELEASE );
        __atomic_store_n( slot, (uint)i+1U, __ATOMIC_RELEASE );
        return a;
      }
    }
    while( idx==UINT_MAX ) { FD_SPIN_PAUSE(); idx = __atomic_load_n( slot, __ATOMIC_ACQUIRE ); }
    if( FD_UNLIKELY( !idx ) ) return NULL; /* the table just filled up */
    credit_acct_t * a = &c->acct[ idx-1U ];
    if( fd_pubkey_eq( &a->key, key ) ) return a;
  }
  return NULL;
}

void
fd_exec_credit_mark( fd_exec_credit_t *   c,
                     fd_accdb_t *         accdb,
                     fd_txn_p_t const *   txn_p,
                     fd_exec_wave_txn_t * m ) {
  if( FD_LIKELY( !c->on ) ) return;
  fd_txn_t const * txn = TXN( txn_p );

  uchar paid [ FD_TXN_ACCT_ADDR_MAX ]; /* times an instruction names the account as one it pays into */
  int   any = 0;
  for( ulong k=0UL; k<txn->instr_cnt; k++ ) {
    fd_txn_instr_t const * ix   = &txn->instr[ k ];
    uchar const *          acct = txn_p->payload+ix->acct_off;
    if( ix->program_id>=m->acct_cnt || ix->data_sz<8UL ) continue;
    for( ulong i=0UL; i<CERT_CNT; i++ ) {
      credit_cert_t const * cert = &credit_cert[ i ];
      if( FD_LIKELY( !c->cert_on[ i ] || !fd_pubkey_eq( &m->keys[ ix->program_id ], &c->prog[ i ].id ) ) ) continue;
      if( ix->acct_cnt<cert->acct_min || ix->acct_cnt>cert->acct_max ) continue;
      ulong disc = FD_LOAD( ulong, txn_p->payload+ix->data_off );
      if( disc!=cert->disc[ 0 ] && disc!=cert->disc[ 1 ] && disc!=cert->disc[ 2 ] ) continue;
      if( acct[ cert->token_pos ]>=m->acct_cnt || !fd_pubkey_eq( &m->keys[ acct[ cert->token_pos ] ], &c->prog[ CERT_CNT ].id ) ) continue;
      if( !any ) { memset( paid, 0, m->acct_cnt ); any = 1; }
      uchar a = acct[ cert->pos ];
      uchar b = acct[ ix->acct_cnt-1UL ];
      if( FD_LIKELY( a<m->acct_cnt ) )               paid[ a ]++;
      if( FD_LIKELY( cert->last && b<m->acct_cnt ) ) paid[ b ]++;
    }
  }
  if( FD_LIKELY( !any ) ) return;

  uchar named[ FD_TXN_ACCT_ADDR_MAX ]; /* times any instruction names the account */
  memset( named, 0, m->acct_cnt );
  for( ulong k=0UL; k<txn->instr_cnt; k++ ) {
    fd_txn_instr_t const * ix   = &txn->instr[ k ];
    uchar const *          acct = txn_p->payload+ix->acct_off;
    if( FD_LIKELY( ix->program_id<m->acct_cnt ) ) named[ ix->program_id ] = 255U;
    for( ulong j=0UL; j<ix->acct_cnt; j++ ) if( acct[ j ]<m->acct_cnt && named[ acct[ j ] ]<255U ) named[ acct[ j ] ]++;
  }

  for( ulong a=1UL; a<m->acct_cnt && m->credit_cnt<FD_EXEC_CREDIT_TXN_MAX; a++ ) { /* not the fee payer */
    if( FD_LIKELY( !paid[ a ] || paid[ a ]!=named[ a ] || !m->is_writable[ a ] ) ) continue;
    credit_acct_t * e = find( c, accdb, &m->keys[ a ] );
    if( FD_UNLIKELY( !e || e->state!=ACCT_OK ) ) continue;
    m->credit[ m->credit_cnt ].acct_idx = (uchar)a;
    m->credit[ m->credit_cnt ].ent_idx  = (ushort)( e-c->acct );
    m->credit_cnt++;
  }
}

/* Moving credits to the account **************************************/

/* settle writes the credits summed so far to the account.  The conflict
   DAG makes sure that no creditor of it is executing. */

static void
settle( fd_exec_credit_t * c,
        fd_runtime_t *     runtime,
        credit_acct_t *    a ) {
  a->fresh = 0;
  if( !( a->sum_amt | a->sum_lam ) ) return;

  fd_bank_t *   bank  = c->bank;
  uchar const * key   = a->key.uc;
  int           wr    = 1;
  fd_acc_t      rw[1];
  fd_accdb_acquire( runtime->accdb, bank->accdb_fork_id, 1UL, &key, &wr, rw );
  FD_TEST( a->is_token && rw->data_len==DATA_SZ && rw->lamports==a->lamports && !memcmp( rw->data, a->data, DATA_SZ ) );

  if( fd_exec_wave_pool_oob_lthash_active( c->pool ) ) fd_exec_wave_pool_record_prestate( c->pool, &a->key, rw );

  FD_STORE( ulong, rw->data+AMT_OFF, FD_LOAD( ulong, rw->data+AMT_OFF )+a->sum_amt );
  rw->lamports += a->sum_lam;
  rw->commit    = 1;

  ulong prior_lamports = rw->prior_data ? rw->prior_lamports : 0UL;
  if( bank->lthash_mode==FD_BANK_LTHASH_MODE_INBAND ) {
    fd_hashes_update_pair( key, rw->prior_owner, prior_lamports, rw->prior_executable, rw->prior_data, rw->prior_data_len,
                                rw->owner,       rw->lamports,   rw->executable,       rw->data,       rw->data_len,
                           bank, runtime->log.capture_ctx );
  } else if( fd_exec_gpu_lthash_active( bank ) ) {
    fd_exec_gpu_lthash_record_pre( bank, key, rw->prior_owner, prior_lamports, rw->prior_executable, rw->prior_data, rw->prior_data_len );
  }
  fd_accdb_release( runtime->accdb, 1UL, rw );
  a->sum_amt = 0UL;
  a->sum_lam = 0UL;
  STAT( flushes, 1 );
}

void
fd_exec_credit_sync( fd_exec_credit_t *         c,
                     fd_runtime_t *             runtime,
                     fd_exec_wave_txn_t const * m ) {
  if( FD_UNLIKELY( m->is_barrier ) ) {
    for( ulong i=0UL; i<fd_exec_credit_acct_cnt( c ); i++ ) settle( c, runtime, &c->acct[ i ] );
    return;
  }
  for( ulong j=0UL; j<m->acct_cnt; j++ ) {
    int credits = 0;
    for( ulong k=0UL; k<m->credit_cnt; k++ ) credits |= m->credit[ k ].acct_idx==j;
    credit_acct_t * a = credits ? NULL : find( c, NULL, &m->keys[ j ] );
    if( a ) settle( c, runtime, a );
  }
}

void
fd_exec_credit_block_end( fd_exec_credit_t * c,
                          fd_runtime_t *     runtime ) {
  ulong cnt = fd_exec_credit_acct_cnt( c );
  for( ulong i=0UL; i<cnt; i++ ) settle( c, runtime, &c->acct[ i ] );
  if( cnt ) { STAT( blocks, 1 ); STAT( accts, cnt ); }
  for( uint w=0U; w<c->worker_cnt; w++ ) {
    credit_worker_t * wk = &c->worker[ w ];
    STAT( txns,    wk->txns    ); wk->txns    = 0UL;
    STAT( credits, wk->credits ); wk->credits = 0UL;
    if( wk->taint ) {
      STAT( taint_execs, wk->taint->exec_cnt ); wk->taint->exec_cnt = 0UL;
      STAT( taint_loads, wk->taint->load_cnt ); wk->taint->load_cnt = 0UL;
      STAT( taint_compares, wk->taint->compare_cnt ); wk->taint->compare_cnt = 0UL;
    }
  }
}

/* Executing a creditor ***********************************************/

static void
rest( fd_exec_credit_t * c,
      fd_accdb_t *       accdb,
      credit_acct_t *    a ) {
  if( FD_LIKELY( __atomic_load_n( &a->fresh, __ATOMIC_ACQUIRE ) ) ) return;
  while( __atomic_exchange_n( &a->lock, 1, __ATOMIC_ACQUIRE ) ) FD_SPIN_PAUSE();
  if( !a->fresh ) {
    fd_acc_t ro = fd_accdb_read_one( accdb, c->bank->accdb_fork_id, a->key.uc );
    a->is_token   = payable( c, &ro );
    /* An earlier transaction may have closed the account, or closed it
       and made something else of it.  Then nothing can pay into it, and
       creditors see what is there. */
    a->lamports   = ro.lamports;
    a->data_len   = ro.lamports ? ro.data_len : 0UL;
    a->executable = ro.executable;
    memcpy( a->owner, ro.owner, 32UL );
    a->data       = a->buf;
    if( FD_UNLIKELY( a->data_len>DATA_SZ ) ) {
      free( a->big );
      a->data = a->big = malloc( a->data_len );
      if( FD_UNLIKELY( !a->big ) ) FD_LOG_ERR(( "credit: out of memory" ));
    }
    if( a->data_len ) memcpy( a->data, ro.data, a->data_len );
    a->is_native  = a->is_token && FD_LOAD( uint, a->data+109UL )==1U;
    fd_accdb_unread_one( accdb, &ro );
    __atomic_store_n( &a->fresh, 1, __ATOMIC_RELEASE );
  }
  __atomic_store_n( &a->lock, 0, __ATOMIC_RELEASE );
}

/* Hooks for EMBERDANCER_VERIFY_CREDIT=1.  A VM that is handed one of the
   accounts runs under the taint tracking interpreter, except for a
   transfer by the token program. */

static void
verify_access( ulong haddr,
               ulong sz,
               uchar is_write ) {
  (void)haddr; (void)sz; (void)is_write;
}

static int
verify_filter( fd_vm_t const * vm ) {
  credit_worker_t *       w  = t_worker;
  fd_instr_info_t const * ix = vm->instr_ctx->instr;
  ulong                   n  = 0UL;
  struct { ulong amt; ulong lam; } at[ FD_VM_TAINT_WATCH_MAX/2UL ];
  for( ulong i=0UL; i<ix->acct_cnt; i++ ) {
    for( uint s=0U; s<w->bind.cnt; s++ ) {
      if( vm->acc_region_metas[ i ].acc!=&w->staged[ s ] || n==FD_VM_TAINT_WATCH_MAX/2UL ) continue;
      at[ n ].amt = vm->acc_region_metas[ i ].vm_data_addr+AMT_OFF;
      at[ n ].lam = vm->acc_region_metas[ i ].vm_lamports_addr;
      n++;
    }
  }
  if( !n ) return 0;
  if( w->bind.instr_token_kind==FD_EXEC_TOKEN_KIND_SPL && ix->data_sz>=9U && ( ix->data[ 0 ]==3U || ix->data[ 0 ]==12U ) ) return 0;
  if( FD_UNLIKELY( vm->instr_ctx->runtime->instr.stack_sz>1UL ) ) FD_LOG_ERR(( "credit: a program passed the account on to another one" ));
  for( ulong i=0UL; i<n; i++ ) {
    w->taint->watch[ 2UL*i     ] = at[ i ].amt;
    w->taint->watch[ 2UL*i+1UL ] = at[ i ].lam;
  }
  w->taint->watch_cnt = 2UL*n;
  return 1;
}

void
fd_exec_credit_txn_begin( fd_exec_credit_t *         c,
                          uint                       worker_idx,
                          fd_runtime_t *             runtime,
                          fd_exec_wave_txn_t const * m ) {
  credit_worker_t * w = &c->worker[ worker_idx ];
  w->txns++;
  w->bind.cnt              = m->credit_cnt;
  w->bind.bound_cnt        = 0U;
  w->bind.vm_only          = 0;
  w->bind.instr_token_kind = FD_EXEC_TOKEN_KIND_NONE;
  for( ulong s=0UL; s<m->credit_cnt; s++ ) {
    credit_acct_t * a = &c->acct[ m->credit[ s ].ent_idx ];
    rest( c, runtime->accdb, a );
    w->acct[ s ] = a;

    uchar * copy = w->copy+s*COPY_CAP;
    if( FD_UNLIKELY( w->tail[ s ]>a->data_len ) ) memset( copy+a->data_len, 0, w->tail[ s ]-a->data_len );
    if( FD_LIKELY( a->data_len ) ) memcpy( copy, a->data, a->data_len );
    w->tail[ s ] = a->data_len;

    fd_acc_t * acc = &w->staged[ s ];
    memset( acc, 0, sizeof(fd_acc_t) );
    memcpy( acc->pubkey,      a->key.uc, 32UL );
    memcpy( acc->owner,       a->owner,  32UL );
    memcpy( acc->prior_owner, a->owner,  32UL );
    acc->lamports   = acc->prior_lamports   = a->lamports;
    acc->executable = acc->prior_executable = a->executable;
    acc->data_len   = acc->prior_data_len   = a->data_len;
    acc->data       = copy;
    acc->prior_data = a->data;
    acc->_writable  = 1;

    w->bind.acct[ s ].key         = a->key;
    w->bind.acct[ s ].staged      = acc;
    w->bind.acct[ s ].idx_in_txn  = -1;
    w->bind.acct[ s ].lamports_lo = a->lamports;
  }
  fd_exec_spec_tls_bind = &w->bind;
  if( FD_UNLIKELY( c->verify ) ) {
    t_worker                   = w;
    fd_vm_taint_tls            = w->taint;
    fd_vm_mvcc_tls_access_hook = verify_access;
    fd_vm_mvcc_tls_filter_hook = verify_filter;
  }
}

void
fd_exec_credit_txn_end( fd_exec_credit_t *   c,
                        uint                 worker_idx,
                        fd_txn_out_t const * txn_out ) {
  credit_worker_t * w = &c->worker[ worker_idx ];
  fd_exec_spec_tls_bind = NULL;
  if( FD_UNLIKELY( c->verify ) ) {
    fd_vm_taint_tls            = NULL;
    fd_vm_mvcc_tls_access_hook = NULL;
    fd_vm_mvcc_tls_filter_hook = NULL;
    fd_vm_taint_t const * t = w->taint;
    if( FD_UNLIKELY( t->violation_cnt ) ) {
      FD_BASE58_ENCODE_64_BYTES( txn_out->details.signature.uc, sig_b58 );
      FD_LOG_ERR(( "credit: the balance reaches a %s at pc %lu (opcode %02x), %lu places in all, in transaction %s",
                   t->violation, t->violation_pc, t->violation_op, t->violation_cnt, sig_b58 ));
    }
  }

  int applies = txn_out->err.is_committable && !txn_out->err.txn_err;
  for( uint s=0U; s<w->bind.cnt; s++ ) {
    credit_acct_t *  a   = w->acct[ s ];
    fd_acc_t const * acc = &w->staged[ s ];
    int              idx = w->bind.acct[ s ].idx_in_txn;
    w->tail[ s ] = fd_ulong_max( w->tail[ s ], acc->data_len );
    if( idx<0 || !applies || !txn_out->accounts.touched[ idx ] ) continue; /* rolled back, or never written */

    int same = acc->data_len==a->data_len && !!acc->executable==!!a->executable && !memcmp( acc->owner, a->owner, 32UL );
    ulong amt = 0UL;
    ulong lam = acc->lamports-a->lamports;
    if( FD_LIKELY( same && a->is_token ) ) {
      ulong pre  = FD_LOAD( ulong, a->data+AMT_OFF );
      ulong post = FD_LOAD( ulong, acc->data+AMT_OFF );
      amt   = post-pre;
      same  = post>=pre && lam==( a->is_native ? amt : 0UL ) &&
              !memcmp( acc->data, a->data, AMT_OFF ) &&
              !memcmp( acc->data+AMT_OFF+8UL, a->data+AMT_OFF+8UL, DATA_SZ-AMT_OFF-8UL );
    } else {
      same = same && !lam && !memcmp( acc->data, a->data, a->data_len );
    }
    if( FD_UNLIKELY( !same ) ) {
      FD_BASE58_ENCODE_32_BYTES( a->key.uc, key_b58 );
      FD_LOG_ERR(( "credit: a transaction did more to %s than pay into it", key_b58 ));
    }
    if( FD_LIKELY( amt ) ) {
      __atomic_fetch_add( &a->sum_amt, amt, __ATOMIC_RELAXED );
      if( lam ) __atomic_fetch_add( &a->sum_lam, lam, __ATOMIC_RELAXED );
      w->credits++;
    }
  }
}
