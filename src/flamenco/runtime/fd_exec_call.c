#define _GNU_SOURCE
#include "fd_exec_call.h"
#include "fd_emberdancer_cfg.h"
#include "fd_exec_fission_lib.h"
#include "fd_bank.h"
#include "fd_exec_conveyor.h"
#include "fd_exec_payer.h"
#include "fd_exec_workload.h"
#include "fd_executor.h"
#include "fd_runtime.h"
#include "fd_system_ids.h"
#include "fd_zk_sidecar.h"
#include "program/fd_bpf_loader_program.h"
#include "sysvar/fd_sysvar_cache.h"
#include "../accdb/fd_accdb.h"
#include "../log_collector/fd_log_collector_base.h"
#include "../vm/fd_vm_base.h"

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define CALL_PROG_CNT   (512UL)
#define CALL_KNOWN_CNT  (1024UL)    /* per thread, a power of two, and in how many places an address may be */
#define CALL_KNOWN_WAYS (4UL)
#define CALL_KIND_CNT   (8192UL)    /* a power of two */
#define CALL_JOB_CNT    (16UL)
#define CALL_STORE_CNT  (8UL)       /* rents, epochs and sets of rules that paths were recorded under */
#define CALL_PATH_MAX   (4096U)
#define CALL_SCRATCH_SZ (4UL<<20)   /* per thread: copies of accounts, for a path that is only checked */

/* A path is worth its lookup if the call takes some microseconds.  A
   kind of call is timed once it was seen this often, and recorded the
   next time if it is worth it, then only if it goes on missing, less and
   less often if in vain.  Recording and proving a path takes some 25 ms
   of another core and 0.1 ms of the block's: it may take CALL_DUTY per
   cent of a core. */
#define CALL_WORTH_NS   (4000U)
#define CALL_DUTY       (10UL)
#define CALL_SEEN_MIN   (8U)
#define CALL_TRIES_MIN  (16U)       /* lookups before a kind is judged by them */
#define CALL_TRIES_MAX  (1024U)
#define CALL_SAMPLE     (64U)       /* one in so many calls is timed in the runtime, or looked up although that does not pay */
#define CALL_PATHS_FREE (8U)
#define CALL_PATHS_USES (16U)       /* calls on paths that earn a kind another one */

#define CALL_PROG_QUEUED (0)
#define CALL_PROG_READY  (1)
#define CALL_PROG_BAD    (2)

/* A program by its bytes.  Entries are only ever added. */
struct call_prog {
  fd_pubkey_t key;
  uchar *     elf;
  ulong       elf_sz;
  void *      prog;
  int         state;
};
typedef struct call_prog call_prog_t;

/* What this thread knows of a program's account: the line of the account
   database it lay in (fd_accdb_acc_version), and the program it holds */
struct call_known {
  fd_pubkey_t   key;
  uint          line;
  ulong         seq;
  ulong         slot;     /* when it was deployed, if its loader says so */
  call_prog_t * prog;
};
typedef struct call_known call_known_t;

/* Calls of one program with the same numbers of accounts and bytes, at one
   height.  What the bytes are does not matter to the library either, whose
   paths check those they depend on: many programs have an amount right
   after a tag of one byte, or no tag.  A hint: kinds that need the same
   place take it from each other. */
struct call_kind {
  ulong key;
  uint  seen;
  uint  next;      /* recorded again when seen is this */
  uint  vain;
  uint  made;      /* paths in use */
  uint  used;      /* calls on them */
  /* Whether they pay.  Threads may overwrite each other's numbers, which
     decide nothing but who executes a call. */
  uint  run_tk;    /* ticks of an execution by the runtime */
  uint  run_ns;    /* the same in ns, 0 if it is to be timed before it is recorded */
  uint  try_tk;    /* ticks of a lookup, whether a path held or not */
  uint  tries;     /* lookups, */
  uint  hits;      /* and of these on a path; both are halved now and then */
};
typedef struct call_kind call_kind_t;

struct call_store {
  ulong       env;
  void *      paths;
  call_kind_t kind[ CALL_KIND_CNT ];
};
typedef struct call_store call_store_t;

#define CALL_JOB_FREE   (0)
#define CALL_JOB_TAKEN  (1)
#define CALL_JOB_FILLED (2)

/* A call as the library takes it */
struct call_msg {
  sim_tx_t    tx;
  sim_ix_t    ix;
  uint        cnt;
  uchar       refs[ FD_TXN_INSTR_ACCT_MAX ];
  ushort      idx [ SIM_MAX_TX_ACCOUNTS ];       /* in the transaction */
  uchar       fixed[ SIM_MAX_TX_ACCOUNTS ];      /* an executable account */
  uchar       key [ SIM_MAX_TX_ACCOUNTS ][ 32 ];
  path_acct_t acct[ SIM_MAX_TX_ACCOUNTS ];
};
typedef struct call_msg call_msg_t;

struct call_job {
  int                  state;
  call_store_t *       store;
  call_kind_t *        kind;
  ulong                kind_key;
  call_msg_t           m;
  uchar                owner[ SIM_MAX_TX_ACCOUNTS ][ 32 ];
  uchar *              post [ SIM_MAX_TX_ACCOUNTS ]; /* lamports, then data */
  sim_clock_t          clock;
  sim_rent_t           rent;
  sim_epoch_schedule_t sched;
  ulong                slot;
  uint                 custom;       /* the program fails with custom_err */
  uint                 custom_err;
  ulong                units;
  uint                 n_calls;
  fd_txn_return_data_t ret;
  uchar *              mem;
  ulong                mem_sz;
  uchar *              data;         /* the instruction's */
};
typedef struct call_job call_job_t;

int fd_exec_call_mode_private = -1;

static struct {
  pthread_once_t  once;
  int             sync;
  ulong           recheck;
  ulong           duty;
  int             hurry;      /* somebody waits for the recorder (fd_exec_call_wait_idle) */
  int             ok;         /* the library is there */
  fission_lib_t   lib;
  void *          programs;   /* the library's */

  pthread_mutex_t lock;       /* for all below, but for what is read without it */
  pthread_cond_t  cv;
  ulong           prog_cnt;
  call_prog_t     prog [ CALL_PROG_CNT ];
  ulong           store_cnt;
  call_store_t *  store[ CALL_STORE_CNT ];
  call_job_t      job  [ CALL_JOB_CNT ];
  ulong           job_cnt;    /* of these not free, read without the lock */

  fd_exec_call_stats_t stats;
} g_call = { .once = PTHREAD_ONCE_INIT, .lock = PTHREAD_MUTEX_INITIALIZER, .cv = PTHREAD_COND_INITIALIZER };

struct call_tls {
  int            inside;      /* this thread executes a call that is recorded or checked: what it calls is the runtime's */
  ulong          bank_seq;
  call_store_t * store;       /* for this bank, NULL if there is none */
  ulong          checks;
  uchar *        scratch;
  call_known_t   known[ CALL_KNOWN_CNT ];
};
static FD_TL struct call_tls t_call;

#define STAT( f, n ) FD_ATOMIC_FETCH_AND_ADD( &g_call.stats.f, (n) )

static inline void
call_job_free( call_job_t * j ) {
  __atomic_store_n( &j->state, CALL_JOB_FREE, __ATOMIC_RELEASE );
  __atomic_fetch_sub( &g_call.job_cnt, 1UL, __ATOMIC_RELAXED );
}

static inline ulong
call_now_ns( void ) {
  struct timespec ts;
  clock_gettime( CLOCK_MONOTONIC, &ts );
  return (ulong)ts.tv_sec*1000000000UL+(ulong)ts.tv_nsec;
}

/* ---- the recorder ---- */

/* Records the job's call, runs the path on the accounts as they were, and
   has it used if it gives what the runtime gave.  Returns 0 if not. */
static int
call_record( call_job_t * j ) {
  fission_lib_t const * lib = &g_call.lib;
  call_msg_t *          m   = &j->m;
  void * snap = lib->snap_new( g_call.programs, j->slot, 0UL );
  if( FD_UNLIKELY( !snap ) ) return 0;
  int bad = lib->snap_clock( snap, &j->clock ) || lib->snap_rent( snap, &j->rent ) || lib->snap_schedule( snap, &j->sched );
  sim_acct_t a[ SIM_MAX_TX_ACCOUNTS ];
  ulong      n = 0UL;
  for( ulong i=0UL; i<m->cnt; i++ ) {
    path_acct_t const * p   = &m->acct[ i ];
    ulong               lam = *p->lamports;
    if( lam ) a[ n++ ] = (sim_acct_t){ m->key[ i ], p->owner, lam, p->data, p->data_len, ULONG_MAX, p->executable };
  }
  bad = bad || lib->snap_add_accounts( snap, a, n, 1 );
  for( ulong i=0UL; i<m->cnt && !bad; i++ ) if( m->acct[ i ].program ) bad = lib->snap_add_program( snap, m->key[ i ], m->acct[ i ].program );
  bad = bad || lib->snap_seal( snap );
  long id = bad ? -1L : lib->path_record( j->store->paths, snap, &m->tx, m->acct );
  lib->snap_free( snap );
  if( id<0L ) {
    if( id==-PATH_BAIL_UNPROVED ) STAT( unproved, 1UL ); else STAT( given_up, 1UL );
    return 0;
  }
  STAT( recorded, 1UL );

  static path_call_t r[ 1 ]; /* there is one recorder */
  path_outcome_t     o[ 1 ];
  char const *       differs = NULL;
  *r = (path_call_t){ .room = FD_MAX_INSTRUCTION_TRACE_LENGTH };
  if(      !lib->path_try_call( j->store->paths, (uint)id, &m->tx, m->acct, &j->clock, r, o ) ) differs = "it does not hold";
  else if( o->err.kind!=( j->custom ? SIM_ERR_CUSTOM : SIM_OK ) || ( j->custom && o->err.custom_code!=j->custom_err ) ) differs = "outcome";
  else if( o->units_consumed!=j->units ) differs = "compute units";
  else if( r->n_calls!=j->n_calls      ) differs = "calls";
  else if( !j->custom && ( r->ret_len!=j->ret.len || ( r->ret_len && ( memcmp( r->ret, j->ret.data, r->ret_len ) || memcmp( r->ret_program, j->ret.program_id.uc, 32UL ) ) ) ) ) differs = "return data";
  else for( ulong i=0UL; i<m->cnt && !differs; i++ ) if( memcmp( m->acct[ i ].lamports, j->post[ i ], 8UL+m->acct[ i ].data_len ) ) differs = "an account";
  if( FD_UNLIKELY( differs ) ) {
    FD_BASE58_ENCODE_32_BYTES( m->key[ m->ix.program_id_index ], key_b58 );
    FD_LOG_WARNING(( "fd_exec_call: slot %lu: a call of %s at height %u is on its path not what it is in the runtime (%s).  The path is not used.",
                     j->slot, key_b58, m->tx.host_rules>>8, differs ));
    STAT( contradicted, 1UL );
    lib->path_drop( j->store->paths, (uint)id );
    return 0;
  }
  lib->path_publish( j->store->paths, (uint)id, (uint)id );
  STAT( published, 1UL );
  return 1;
}

static void *
call_recorder_main( void * arg ) {
  (void)arg;
  /* Not where the thread that started this one is pinned to */
  cpu_set_t all[ 1 ];
  memset( all, 0xff, sizeof(cpu_set_t) );
  (void)sched_setaffinity( 0, sizeof(cpu_set_t), all );
  pthread_mutex_lock( &g_call.lock );
  for(;;) {
    call_prog_t * p = NULL;
    call_job_t *  j = NULL;
    for( ulong i=0UL; i<g_call.prog_cnt && !p; i++ ) if( g_call.prog[ i ].state==CALL_PROG_QUEUED ) p = &g_call.prog[ i ];
    for( ulong i=0UL; i<CALL_JOB_CNT && !j && !p; i++ ) if( g_call.job[ i ].state==CALL_JOB_FILLED ) j = &g_call.job[ i ];
    if( !p && !j ) { pthread_cond_wait( &g_call.cv, &g_call.lock ); continue; }
    pthread_mutex_unlock( &g_call.lock );
    ulong t0 = call_now_ns();
    int   ok = 0;
    if( p ) {
      void * prog = NULL;
      ok = !g_call.lib.store_get( g_call.programs, p->elf, p->elf_sz, FISSION_JIT_NONE, &prog );
      p->prog = ok ? prog : NULL;
    } else {
      ok = call_record( j );
      call_kind_t * k = j->kind;
      if( FD_LIKELY( __atomic_load_n( &k->key, __ATOMIC_RELAXED )==j->kind_key ) ) {
        if( ok ) { __atomic_store_n( &k->vain, 0U, __ATOMIC_RELAXED ); __atomic_fetch_add( &k->made, 1U, __ATOMIC_RELEASE ); }
        else {
          uint vain = __atomic_add_fetch( &k->vain, 1U, __ATOMIC_RELAXED );
          __atomic_store_n( &k->next, __atomic_load_n( &k->seen, __ATOMIC_RELAXED )+( 1U<<fd_uint_min( vain, 16U ) ), __ATOMIC_RELAXED );
        }
      }
    }
    STAT( record_ns, call_now_ns()-t0 );
    pthread_mutex_lock( &g_call.lock );
    if( p ) __atomic_store_n( &p->state, ok ? CALL_PROG_READY : CALL_PROG_BAD, __ATOMIC_RELEASE );
    else    call_job_free( j );
    pthread_cond_broadcast( &g_call.cv );
    if( FD_LIKELY( !g_call.sync && g_call.duty<100UL ) ) {
      struct timespec ts;
      clock_gettime( CLOCK_REALTIME, &ts );
      ulong until = (ulong)ts.tv_sec*1000000000UL+(ulong)ts.tv_nsec+( call_now_ns()-t0 )*( 100UL-g_call.duty )/g_call.duty;
      ts = (struct timespec){ .tv_sec = (long)( until/1000000000UL ), .tv_nsec = (long)( until%1000000000UL ) };
      while( !g_call.hurry && pthread_cond_timedwait( &g_call.cv, &g_call.lock, &ts )!=ETIMEDOUT ) {}
    }
  }
  return NULL;
}

/* ---- setup ---- */

static void
call_report( void ) {
  fd_exec_call_stats_t const * s = &g_call.stats;
  fprintf( stderr, "fd_exec_call held %lu of %lu instructions, %lu of %lu calls by programs, %lu calls below them, %lu units; checked %lu contradicted %lu; "
                   "jobs %lu recorded %lu published %lu unproved %lu given_up %lu record_ms %.1f\n",
           s->held[ 0 ], s->seen[ 0 ], s->held[ 1 ], s->seen[ 1 ], s->below, s->units, s->checked, s->contradicted,
           s->jobs, s->recorded, s->published, s->unproved, s->given_up, (double)s->record_ns/1e6 );
}

static void
call_load( void ) {
  g_call.recheck = fd_ed_env_ulong( "EMBERDANCER_CALL_RECHECK", 1024UL, 1UL, ULONG_MAX );
  g_call.duty    = fd_ed_env_ulong( "EMBERDANCER_CALL_DUTY", CALL_DUTY, 1UL, 100UL );
  fission_load_lib( &g_call.lib, NULL );
  g_call.programs = g_call.lib.store_new();
  pthread_t thread;
  if( FD_UNLIKELY( !g_call.programs || pthread_create( &thread, NULL, call_recorder_main, NULL ) ) ) {
    FD_LOG_WARNING(( "fd_exec_call: cannot start" ));
    return;
  }
  pthread_detach( thread );
  g_call.ok = 1;
  if( fd_ed_env_bool( "EMBERDANCER_CALL_REPORT", 0 ) ) atexit( call_report );
}

int
fd_exec_call_init_private( void ) {
  char const * s    = fd_ed_env_cstr( "EMBERDANCER_CALL_PATHS" );
  int          mode = !s || !strcmp( s, "0" ) ? FD_EXEC_CALL_OFF : !strcasecmp( s, "verify" ) ? FD_EXEC_CALL_VERIFY : fd_ed_env_verify( NULL ) ? FD_EXEC_CALL_VERIFY : FD_EXEC_CALL_ON;
  int          none = -1;
  __atomic_compare_exchange_n( &fd_exec_call_mode_private, &none, mode, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED );
  return __atomic_load_n( &fd_exec_call_mode_private, __ATOMIC_RELAXED );
}

void
fd_exec_call_set_mode( int mode,
                       int sync ) {
  g_call.sync = sync;
  __atomic_store_n( &fd_exec_call_mode_private, mode, __ATOMIC_RELAXED );
}

void
fd_exec_call_get_stats( fd_exec_call_stats_t * out ) {
  *out = g_call.stats;
}

void
fd_exec_call_wait_idle( void ) {
  if( FD_LIKELY( !g_call.ok ) ) return;
  pthread_mutex_lock( &g_call.lock );
  g_call.hurry++;
  pthread_cond_broadcast( &g_call.cv );
  for(;;) {
    int busy = 0;
    for( ulong i=0UL; i<g_call.prog_cnt; i++ ) busy |= g_call.prog[ i ].state==CALL_PROG_QUEUED;
    for( ulong i=0UL; i<CALL_JOB_CNT;    i++ ) busy |= g_call.job[ i ].state==CALL_JOB_FILLED;
    if( !busy ) break;
    pthread_cond_wait( &g_call.cv, &g_call.lock );
  }
  g_call.hurry--;
  pthread_mutex_unlock( &g_call.lock );
}

/* The paths for blocks like this one, whose rent, epoch and rules are
   part of what they were recorded with.  The library has everything else
   a program can ask for but the clock refused by its checker. */
static call_store_t *
call_store_of( fd_bank_t const * bank ) {
  if( FD_LIKELY( t_call.bank_seq==bank->bank_seq && t_call.bank_seq ) ) return t_call.store;
  ulong env = fd_hash( bank->f.epoch, &bank->f.features, sizeof(bank->f.features) );
  env = fd_hash( env, &(ulong[8]){ bank->f.rent.lamports_per_uint8_year, FD_LOAD( ulong, &bank->f.rent.exemption_threshold ), bank->f.rent.burn_percent,
                                   bank->f.epoch_schedule.slots_per_epoch, bank->f.epoch_schedule.leader_schedule_slot_offset, bank->f.epoch_schedule.warmup,
                                   bank->f.epoch_schedule.first_normal_epoch, bank->f.epoch_schedule.first_normal_slot }, 64UL );
  call_store_t * st = NULL;
  pthread_mutex_lock( &g_call.lock );
  for( ulong i=0UL; i<g_call.store_cnt && !st; i++ ) if( g_call.store[ i ]->env==env ) st = g_call.store[ i ];
  if( !st && g_call.store_cnt<CALL_STORE_CNT ) {
    sim_options_t o = { .lamports_per_signature = FD_RUNTIME_FEE_STRUCTURE_LAMPORTS_PER_SIGNATURE };
    st = calloc( 1UL, sizeof(call_store_t) );
    if( FD_LIKELY( st ) ) {
      st->env   = env;
      st->paths = g_call.lib.path_store_new( &o, 0U, CALL_PATH_MAX );
      if( FD_LIKELY( st->paths ) ) g_call.store[ g_call.store_cnt++ ] = st;
      else { free( st ); st = NULL; }
    }
  }
  pthread_mutex_unlock( &g_call.lock );
  t_call.bank_seq = bank->bank_seq;
  t_call.store    = st;
  return st;
}

/* ---- the call at hand ---- */

/* The entry of the program with these bytes, which it queues to be loaded
   if there is none.  NULL if there is no room. */
static call_prog_t *
call_prog_enter( fd_pubkey_t const * key,
                 uchar const *       elf,
                 ulong               elf_sz ) {
  call_prog_t * p = NULL;
  ulong         i = 0UL;
  pthread_mutex_lock( &g_call.lock );
  while( !p && i<g_call.prog_cnt ) {
    /* Entries stay as they are but for prog and state, and a program can be
       10 MiB: nobody waits for the comparison */
    ulong cnt = g_call.prog_cnt;
    pthread_mutex_unlock( &g_call.lock );
    for( ; i<cnt && !p; i++ ) {
      call_prog_t * q = &g_call.prog[ i ];
      if( fd_pubkey_eq( &q->key, key ) && q->elf_sz==elf_sz && !memcmp( q->elf, elf, elf_sz ) ) p = q;
    }
    pthread_mutex_lock( &g_call.lock );
  }
  if( !p && g_call.prog_cnt<CALL_PROG_CNT ) {
    uchar * copy = malloc( fd_ulong_max( elf_sz, 1UL ) );
    if( FD_LIKELY( copy ) ) {
      memcpy( copy, elf, elf_sz );
      p  = &g_call.prog[ g_call.prog_cnt++ ];
      *p = (call_prog_t){ .key = *key, .elf = copy, .elf_sz = elf_sz, .state = CALL_PROG_QUEUED };
      pthread_cond_broadcast( &g_call.cv );
    }
  }
  if( FD_UNLIKELY( g_call.sync ) ) while( p && p->state==CALL_PROG_QUEUED ) pthread_cond_wait( &g_call.cv, &g_call.lock );
  pthread_mutex_unlock( &g_call.lock );
  return p;
}

/* The library's program for an executable account, NULL in *out for the
   two builtins it has itself.  Returns 0 if a call that names the account
   is for the runtime, at least for now. */
static int
call_program_of( fd_exec_instr_ctx_t * ctx,
                 fd_pubkey_t const *   key,
                 fd_acc_t const *      acc,
                 void * *              out ) {
  fd_pubkey_t const * owner = (fd_pubkey_t const *)acc->owner;
  *out = NULL;
  if( fd_pubkey_eq( owner, &fd_solana_native_loader_id ) ) return fd_pubkey_eq( key, &fd_solana_system_program_id ) || fd_pubkey_eq( key, &fd_solana_compute_budget_program_id );
  fd_acc_t const * image = acc;
  fd_bpf_state_t   st[ 1 ];
  int const        upgradeable = fd_pubkey_eq( owner, &fd_solana_bpf_loader_upgradeable_program_id );
  if( upgradeable ) {
    int pd_write = 0;
    int parent   = 0;
    if( FD_UNLIKELY( fd_bpf_loader_program_get_state( acc, st ) || st->discriminant!=FD_BPF_STATE_PROGRAM ) ) return 0;
    image = fd_runtime_get_executable_account( ctx->txn_out, &st->inner.program.programdata_address, &parent, &pd_write );
    if( FD_UNLIKELY( !image || pd_write || image->data_len<PROGRAMDATA_METADATA_SIZE ) ) return 0;
  } else if( FD_UNLIKELY( !fd_pubkey_eq( owner, &fd_solana_bpf_loader_program_id ) ) ) return 0;
  /* An account that the transaction may write is no name for its bytes */
  uint  line;
  ulong seq;
  if( FD_UNLIKELY( image->_writable || !fd_accdb_acc_version( ctx->runtime->accdb, image, &line, &seq ) ) ) return 0;
  /* All of the address counts: those of the two token programs start with
     the same four bytes */
  ulong          h = fd_ulong_hash( FD_LOAD( ulong, key->uc )^FD_LOAD( ulong, key->uc+8 )^FD_LOAD( ulong, key->uc+16 )^FD_LOAD( ulong, key->uc+24 ) );
  call_known_t * k = NULL;
  for( ulong w=0UL; w<CALL_KNOWN_WAYS; w++ ) {
    call_known_t * q = &t_call.known[ ( h+w )&(CALL_KNOWN_CNT-1UL) ];
    if( FD_LIKELY( !q->prog || fd_pubkey_eq( &q->key, key ) ) ) { k = q; break; }
  }
  if( FD_UNLIKELY( !k ) ) k = &t_call.known[ h&(CALL_KNOWN_CNT-1UL) ];
  if( FD_UNLIKELY( !k->prog || k->line!=line || k->seq!=seq || !fd_pubkey_eq( &k->key, key ) ) ) {
    ulong off  = 0UL;
    ulong slot = 0UL;
    if( upgradeable ) {
      if( FD_UNLIKELY( fd_bpf_loader_program_get_state( image, st ) || st->discriminant!=FD_BPF_STATE_PROGRAM_DATA ) ) return 0;
      off  = PROGRAMDATA_METADATA_SIZE;
      slot = st->inner.program_data.slot;
    }
    call_prog_t * p = call_prog_enter( key, image->data+off, image->data_len-off );
    if( FD_UNLIKELY( !p ) ) return 0;
    *k = (call_known_t){ .key = *key, .line = line, .seq = seq, .slot = slot, .prog = p };
  }
  if( FD_UNLIKELY( upgradeable && k->slot>=ctx->bank->f.slot ) ) return 0;
  if( FD_UNLIKELY( __atomic_load_n( &k->prog->state, __ATOMIC_ACQUIRE )!=CALL_PROG_READY ) ) return 0;
  *out = k->prog->prog;
  return 1;
}

/* Puts the instruction into the library's form: every account once,
   signers first and writable ones before others, then its program.
   Returns 0 if this is a call for the runtime. */
static int
call_message( fd_exec_instr_ctx_t * ctx,
              call_msg_t *          m ) {
  fd_instr_info_t const * instr = ctx->instr;
  fd_runtime_t const *    rt    = ctx->runtime;
  fd_txn_out_t *          out   = ctx->txn_out;
  uchar pos[ MAX_TX_ACCOUNT_LOCKS ];
  uint  cnt[ 4 ] = {0};
  uint  n        = 0U;
  memset( pos, 0xff, sizeof(pos) );
  for( uint c=0U; c<4U; c++ ) {
    for( ushort i=0; i<instr->acct_cnt; i++ ) {
      fd_instruction_account_t const * a = &instr->accounts[ i ];
      if( ( a->is_signer ? 0U : 2U )+( a->is_writable ? 0U : 1U )!=c ) continue;
      ushort t = a->index_in_transaction;
      if( FD_UNLIKELY( t>=out->accounts.cnt || rt->accounts.refcnt[ t ] ) ) return 0;
      if( pos[ t ]!=0xff ) { /* the same account twice, with the same rights */
        uint first = pos[ t ];
        if( FD_UNLIKELY( first<n-cnt[ c ] ) ) return 0;
        continue;
      }
      if( FD_UNLIKELY( n==SIM_MAX_TX_ACCOUNTS-8U ) ) return 0;
      pos[ t ] = (uchar)n;
      m->idx[ n++ ] = t;
      cnt[ c ]++;
    }
  }
  if( FD_UNLIKELY( !( cnt[ 0 ]+cnt[ 1 ] ) ) ) return 0;
  if( pos[ instr->program_id ]==0xff ) {
    pos[ instr->program_id ] = (uchar)n;
    m->idx[ n++ ] = instr->program_id;
    cnt[ 3 ]++;
  }
  for( ushort i=0; i<instr->acct_cnt; i++ ) m->refs[ i ] = pos[ instr->accounts[ i ].index_in_transaction ];

  for( uint i=0U; i<n; i++ ) {
    ushort              t   = m->idx[ i ];
    fd_pubkey_t const * key = &out->accounts.keys[ t ];
    fd_acc_t *          acc = out->accounts.account[ t ];
    void *              prog = NULL;
    memcpy( m->key[ i ], key->uc, 32UL );
    m->fixed[ i ] = !!acc->executable;
    if( acc->executable ) {
      if( FD_UNLIKELY( !call_program_of( ctx, key, acc, &prog ) ) ) return 0;
      /* Not one that is on the stack: that call would fail */
      for( uchar l=0; l+1<rt->instr.stack_sz; l++ ) if( FD_UNLIKELY( rt->instr.stack[ l ].instr->program_id==t && t!=instr->program_id ) ) return 0;
    } else if( FD_UNLIKELY( !acc->lamports && ( acc->data_len || !fd_pubkey_eq( (fd_pubkey_t const *)acc->owner, &fd_solana_system_program_id ) ) ) ) return 0;
    m->acct[ i ] = (path_acct_t){ .lamports = &acc->lamports, .data = acc->data, .owner = acc->owner, .data_len = acc->data_len, .program = prog, .executable = (uchar)!!acc->executable };
  }
  m->cnt = n;
  m->ix  = (sim_ix_t){ .program_id_index = pos[ instr->program_id ], .accounts = m->refs, .accounts_len = instr->acct_cnt, .data = instr->data, .data_len = instr->data_sz };
  fd_compute_budget_details_t const * budget = &out->details.compute_budget;
  m->tx  = (sim_tx_t){
    .num_required_signatures = (uchar)( cnt[ 0 ]+cnt[ 1 ] ),
    .num_readonly_signed     = (uchar)cnt[ 1 ],
    .num_readonly_unsigned   = (uchar)cnt[ 3 ],
    .static_accounts_len     = (uchar)n,
    .static_accounts         = m->key[ 0 ],
    .instructions            = &m->ix,
    .instructions_len        = 1U,
    .host_rules              = SIM_HOST_LIMITS|SIM_HOST_FEE|SIM_HOST_CALL( instr->stack_height ),
    .cu_limit                = (uint)fd_ulong_min( budget->compute_meter, UINT_MAX ),
    .heap_bytes              = (uint)budget->heap_size,
  };
  return 1;
}

/* Where the bytes go that a path stores.  Accounts are read where they
   are, and nothing is copied to look a path up.  When one holds, an
   account becomes ours to write (fd_accdb_acc_own_range) if bytes of it
   change, and it notes which. */
struct call_mem {
  fd_exec_instr_ctx_t * ctx;
  call_msg_t *          m;
  uchar *               copy[ SIM_MAX_TX_ACCOUNTS ]; /* only checked: lamports, then data, as the path leaves them */
};
typedef struct call_mem call_mem_t;

static void
call_mem_write( void *       _c,
                uint         i,
                ulong        off,
                void const * bytes,
                ulong        sz ) {
  call_mem_t *   c   = _c;
  ushort         t   = c->m->idx[ i ];
  fd_txn_out_t * out = c->ctx->txn_out;
  fd_acc_t *     acc = out->accounts.account[ t ];
  if( off==PATH_LAMPORTS ) {
    ulong lam = FD_LOAD( ulong, bytes );
    if( lam==acc->lamports ) return;
    acc->lamports = lam;
  } else {
    if( !memcmp( acc->data+off, bytes, sz ) ) return;
    fd_accdb_acc_own_range( acc, off, sz );
    memcpy( acc->data+off, bytes, sz );
  }
  out->accounts.touched[ t ] = 1;
}

/* The same for a path that is only checked: on copies */
static void
call_mem_write_copy( void *       _c,
                     uint         i,
                     ulong        off,
                     void const * bytes,
                     ulong        sz ) {
  call_mem_t * c = _c;
  memcpy( c->copy[ i ]+( off==PATH_LAMPORTS ? 0UL : 8UL+off ), bytes, sz );
}

/* Returns 0 if there is no room. */
static int
call_mem_copy( call_mem_t * c ) {
  call_msg_t const * m    = c->m;
  ulong              used = 0UL;
  for( uint i=0U; i<m->cnt; i++ ) {
    fd_acc_t const * acc = c->ctx->txn_out->accounts.account[ m->idx[ i ] ];
    c->copy[ i ] = NULL;
    if( m->fixed[ i ] ) continue;
    ulong sz = fd_ulong_align_up( 8UL+acc->data_len, 64UL );
    if( FD_UNLIKELY( used+sz>CALL_SCRATCH_SZ ) ) return 0;
    c->copy[ i ] = t_call.scratch+used;
    FD_STORE( ulong, c->copy[ i ], acc->lamports );
    if( acc->data_len ) memcpy( c->copy[ i ]+8UL, acc->data, acc->data_len );
    used += sz;
  }
  return 1;
}

/* A running mean.  One that was interrupted counts for four at most. */
static void
call_mean( uint * mean,
           long   ticks ) {
  uint m = __atomic_load_n( mean, __ATOMIC_RELAXED );
  uint t = (uint)fd_ulong_min( (ulong)fd_long_max( ticks, 1L ), m ? 4UL*m : 1UL<<30 );
  __atomic_store_n( mean, fd_uint_min( m ? m-m/8U+t/8U+1U : t, 1U<<30 ), __ATOMIC_RELAXED );
}

/* Do lookups for this kind of call take less time than they save? */
static int
call_pays( call_kind_t const * k ) {
  ulong tries = __atomic_load_n( &k->tries, __ATOMIC_RELAXED );
  if( tries<CALL_TRIES_MIN ) return 1;
  return (ulong)__atomic_load_n( &k->hits, __ATOMIC_RELAXED )*__atomic_load_n( &k->run_tk, __ATOMIC_RELAXED ) > tries*__atomic_load_n( &k->try_tk, __ATOMIC_RELAXED );
}

static void
call_tried( call_kind_t * k,
            int           held,
            long          ticks ) {
  call_mean( &k->try_tk, ticks );
  uint tries = __atomic_add_fetch( &k->tries, 1U, __ATOMIC_RELAXED );
  if( held ) __atomic_fetch_add( &k->hits, 1U, __ATOMIC_RELAXED );
  if( FD_UNLIKELY( tries>=CALL_TRIES_MAX ) ) {
    __atomic_store_n( &k->tries, tries/2U, __ATOMIC_RELAXED );
    __atomic_store_n( &k->hits,  __atomic_load_n( &k->hits, __ATOMIC_RELAXED )/2U, __ATOMIC_RELAXED );
  }
}

/* What the runtime makes of the call, and nothing below it is on a path */
static int
call_execute( fd_exec_instr_ctx_t *      ctx,
              fd_progcache_rec_t const * cache_entry,
              call_kind_t *              kind,
              uint *                     n_calls ) {
  ulong before = ctx->runtime->instr.trace_length;
  ulong ns0    = call_now_ns();
  long  t0     = fd_tickcount();
  t_call.inside++;
  int err = fd_bpf_execute_vm_only( ctx, cache_entry, 0 );
  t_call.inside--;
  call_mean( &kind->run_tk, fd_tickcount()-t0 );
  call_mean( &kind->run_ns, (long)( call_now_ns()-ns0 ) );
  *n_calls = (uint)( ctx->runtime->instr.trace_length-before );
  return err;
}

/* Executes the call and hands it to the recorder.  Returns 0 if nothing
   was done, because the recorder is busy. */
static int
call_execute_and_record( fd_exec_instr_ctx_t *      ctx,
                         fd_progcache_rec_t const * cache_entry,
                         call_store_t *             store,
                         call_kind_t *              kind,
                         ulong                      kind_key,
                         call_msg_t const *         m,
                         sim_clock_t const *        clock,
                         int *                      out_err ) {
  call_job_t * j = NULL;
  for( ulong i=0UL; i<CALL_JOB_CNT && !j; i++ ) {
    int want = CALL_JOB_FREE;
    if( __atomic_compare_exchange_n( &g_call.job[ i ].state, &want, CALL_JOB_TAKEN, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) j = &g_call.job[ i ];
  }
  if( FD_UNLIKELY( !j ) ) return 0;
  __atomic_fetch_add( &g_call.job_cnt, 1UL, __ATOMIC_RELAXED );
  ulong sz = fd_ulong_align_up( m->ix.data_len+1UL, 64UL );
  for( uint i=0U; i<m->cnt; i++ ) sz += 2UL*fd_ulong_align_up( 64UL+m->acct[ i ].data_len, 64UL );
  if( FD_UNLIKELY( sz>j->mem_sz ) ) {
    free( j->mem );
    j->mem    = aligned_alloc( 64UL, sz );
    j->mem_sz = j->mem ? sz : 0UL;
    if( FD_UNLIKELY( !j->mem ) ) { call_job_free( j ); return 0; }
  }
  fd_txn_out_t * out = ctx->txn_out;
  uchar *        mem = j->mem;
  j->m                    = *m;
  j->m.tx.static_accounts = j->m.key[ 0 ];
  j->m.tx.instructions    = &j->m.ix;
  j->m.ix.accounts        = j->m.refs;
  j->m.ix.data            = mem;
  memcpy( mem, m->ix.data, m->ix.data_len );
  mem += fd_ulong_align_up( m->ix.data_len+1UL, 64UL );
  for( uint i=0U; i<m->cnt; i++ ) {
    fd_acc_t const * acc = out->accounts.account[ m->idx[ i ] ];
    ulong            one = fd_ulong_align_up( 64UL+acc->data_len, 64UL );
    memcpy( j->owner[ i ], acc->owner, 32UL );
    j->m.acct[ i ].owner = j->owner[ i ];
    j->m.acct[ i ].lamports = (ulong *)fd_type_pun( mem+56UL );
    j->m.acct[ i ].data     = mem+64UL;
    j->post[ i ]         = mem+one+56UL;
    FD_STORE( ulong, mem+56UL, acc->lamports );
    if( acc->data_len ) memcpy( mem+64UL, acc->data, acc->data_len );
    mem += 2UL*one;
  }
  fd_rent_t const *           rent  = &ctx->bank->f.rent;
  fd_epoch_schedule_t const * sched = &ctx->bank->f.epoch_schedule;
  j->store    = store;
  j->kind     = kind;
  j->kind_key = kind_key;
  j->clock    = *clock;
  j->rent     = (sim_rent_t){ rent->lamports_per_uint8_year, rent->exemption_threshold, rent->burn_percent };
  j->sched    = (sim_epoch_schedule_t){ sched->slots_per_epoch, sched->leader_schedule_slot_offset, sched->warmup, sched->first_normal_epoch, sched->first_normal_slot };
  j->slot     = ctx->bank->f.slot;

  ulong meter = out->details.compute_budget.compute_meter;
  ulong t0    = call_now_ns();
  int   err   = call_execute( ctx, cache_entry, kind, &j->n_calls );
  ulong ns    = call_now_ns()-t0;
  *out_err  = err;
  j->units  = meter-out->details.compute_budget.compute_meter;
  j->custom = err==FD_EXECUTOR_INSTR_ERR_CUSTOM_ERR;
  int good  = ( ns>=CALL_WORTH_NS || g_call.sync ) && ( err==FD_EXECUTOR_INSTR_SUCCESS || j->custom );
  if( j->custom ) {
    j->custom_err = out->err.custom_err;
    /* A failed call leaves the accounts as they were. */
    if( good ) for( uint i=0U; i<m->cnt; i++ )
      memcpy( j->post[ i ], j->m.acct[ i ].lamports, 8UL+j->m.acct[ i ].data_len );
  } else for( uint i=0U; i<m->cnt && good; i++ ) {
    fd_acc_t const * acc = out->accounts.account[ m->idx[ i ] ];
    good = acc->data_len==j->m.acct[ i ].data_len &&
           (acc->lamports!=0UL)==(*j->m.acct[ i ].lamports!=0UL) &&
           !memcmp( acc->owner, j->owner[ i ], 32UL );
    if( FD_UNLIKELY( !good ) ) break; /* created, closed or resized */
    FD_STORE( ulong, j->post[ i ], acc->lamports );
    if( acc->data_len ) memcpy( j->post[ i ]+8UL, acc->data, acc->data_len );
  }
  j->ret = out->details.return_data;
  if( FD_UNLIKELY( !good ) ) {
    uint vain = __atomic_add_fetch( &kind->vain, 1U, __ATOMIC_RELAXED );
    __atomic_store_n( &kind->next, __atomic_load_n( &kind->seen, __ATOMIC_RELAXED )+( 1U<<fd_uint_min( vain, 16U ) ), __ATOMIC_RELAXED );
    call_job_free( j );
    return 1;
  }
  STAT( jobs, 1UL );
  pthread_mutex_lock( &g_call.lock );
  __atomic_store_n( &j->state, CALL_JOB_FILLED, __ATOMIC_RELEASE );
  pthread_cond_broadcast( &g_call.cv );
  if( FD_UNLIKELY( g_call.sync ) ) while( __atomic_load_n( &j->state, __ATOMIC_ACQUIRE )!=CALL_JOB_FREE ) pthread_cond_wait( &g_call.cv, &g_call.lock );
  pthread_mutex_unlock( &g_call.lock );
  return 1;
}

/* Executes a call that a path held for, on copies of its accounts.
   Returns what the runtime has to say, which is what counts. */
static int
call_execute_and_check( fd_exec_instr_ctx_t *      ctx,
                        fd_progcache_rec_t const * cache_entry,
                        call_store_t *             store,
                        call_kind_t *              kind,
                        call_msg_t const *         m,
                        path_outcome_t const *     o,
                        path_call_t const *        r,
                        call_mem_t const *         c ) {
  fd_txn_out_t * out   = ctx->txn_out;
  ulong          meter = out->details.compute_budget.compute_meter;
  uint           n_calls;
  int            err   = call_execute( ctx, cache_entry, kind, &n_calls );
  char const *   differs = NULL;
  if( o->err.kind==SIM_OK ? err!=FD_EXECUTOR_INSTR_SUCCESS : ( err!=FD_EXECUTOR_INSTR_ERR_CUSTOM_ERR || out->err.custom_err!=o->err.custom_code ) ) differs = "outcome";
  else if( meter-out->details.compute_budget.compute_meter!=o->units_consumed ) differs = "compute units";
  else if( n_calls!=r->n_calls ) differs = "calls";
  else if( o->err.kind==SIM_OK ) {
    fd_txn_return_data_t const * ret = &out->details.return_data;
    if( ret->len!=r->ret_len || ( ret->len && ( memcmp( ret->data, r->ret, ret->len ) || memcmp( ret->program_id.uc, r->ret_program, 32UL ) ) ) ) differs = "return data";
    for( uint i=0U; i<m->cnt && !differs; i++ ) {
      fd_acc_t const * acc = out->accounts.account[ m->idx[ i ] ];
      if( m->fixed[ i ] ) continue;
      if( acc->lamports!=FD_LOAD( ulong, c->copy[ i ] ) || acc->data_len!=m->acct[ i ].data_len || ( acc->data_len && memcmp( acc->data, c->copy[ i ]+8UL, acc->data_len ) ) ) differs = "an account";
    }
  }
  STAT( checked, 1UL );
  if( FD_UNLIKELY( differs ) ) {
    STAT( contradicted, 1UL );
    FD_BASE58_ENCODE_32_BYTES( m->key[ m->ix.program_id_index ], key_b58 );
    if( fd_exec_call_active()==FD_EXEC_CALL_VERIFY ) FD_LOG_ERR(( "fd_exec_call: slot %lu: a call of %s at height %u: %s: not on the path what it is in the runtime", ctx->bank->f.slot, key_b58, m->tx.host_rules>>8, differs ));
    FD_LOG_WARNING(( "fd_exec_call: slot %lu: a call of %s at height %u: %s: not on the path what it is in the runtime.  The path is not used any more.", ctx->bank->f.slot, key_b58, m->tx.host_rules>>8, differs ));
    g_call.lib.path_drop( store->paths, o->path );
  }
  return err;
}

/* The call is what the path says, and its accounts are already */
static int
call_commit( fd_exec_instr_ctx_t *  ctx,
             path_outcome_t const * o,
             path_call_t const *    r ) {
  fd_txn_out_t * out = ctx->txn_out;
  fd_runtime_t * rt  = ctx->runtime;
  out->details.compute_budget.compute_meter -= o->units_consumed;
  /* The calls it made count for how many a transaction may make.  Nobody
     can ask what they were: they are below an instruction that ended. */
  for( uint i=0U; i<r->n_calls; i++ ) {
    fd_instr_info_t * t = fd_instr_info_new( &rt->instr.trace[ rt->instr.trace_length++ ] );
    t->program_id   = ctx->instr->program_id;
    t->stack_height = (uchar)( ctx->instr->stack_height+1U );
  }
  rt->metrics.cpi_cum += r->n_calls;
  if( FD_UNLIKELY( o->err.kind!=SIM_OK ) ) {
    out->err.custom_err = o->err.custom_code;
    FD_TXN_PREPARE_ERR_OVERWRITE( out );
    FD_TXN_ERR_FOR_LOG_INSTR( out, FD_EXECUTOR_INSTR_ERR_CUSTOM_ERR, out->err.exec_err_idx );
    return FD_EXECUTOR_INSTR_ERR_CUSTOM_ERR;
  }
  fd_txn_return_data_t * ret = &out->details.return_data;
  ret->len        = r->ret_len;
  ret->program_id = (fd_pubkey_t){0};
  if( r->ret_len ) {
    memcpy( ret->program_id.uc, r->ret_program, 32UL );
    memcpy( ret->data, r->ret, r->ret_len );
  }
  return FD_EXECUTOR_INSTR_SUCCESS;
}

int
fd_exec_call_try( fd_exec_instr_ctx_t *           ctx,
                  struct fd_progcache_rec const * cache_entry,
                  uchar                           is_deprecated,
                  int *                           out_err ) {
  fd_runtime_t *          rt    = ctx->runtime;
  fd_txn_out_t *          out   = ctx->txn_out;
  fd_bank_t *             bank  = ctx->bank;
  fd_instr_info_t const * instr = ctx->instr;
  if( FD_UNLIKELY( t_call.inside || is_deprecated || fd_exec_spec_tls_bind || fd_exec_workload_tls ) ) return 0;
  if( FD_UNLIKELY( fd_exec_payer_tls ) ) return 0; /* a trace does not say what it looks at */
  if( FD_UNLIKELY( ( rt->log.log_collector && !rt->log.log_collector->disabled ) || rt->log.enable_vm_tracing || rt->log.dump_proto_ctx || rt->log.capture_ctx ||
                   fd_zk_sidecar_active( bank ) || out->details.compute_budget.heap_size>FD_VM_HEAP_DEFAULT ) ) return 0;
  pthread_once( &g_call.once, call_load );
  if( FD_UNLIKELY( !g_call.ok ) ) return 0;
  call_store_t * store = call_store_of( bank );
  if( FD_UNLIKELY( !store ) ) return 0;

  /* Is there anything for calls like this one, or could there be? */
  uint const  deep = instr->stack_height>1;
  ulong const        key = fd_hash( ( (ulong)instr->data_sz<<32 )^( (ulong)instr->acct_cnt<<16 )^instr->stack_height, &out->accounts.keys[ instr->program_id ], sizeof(fd_pubkey_t) )|1UL;
  call_kind_t * const kind = &store->kind[ ( key>>1 )&(CALL_KIND_CNT-1UL) ];
  if( FD_UNLIKELY( __atomic_load_n( &kind->key, __ATOMIC_RELAXED )!=key ) ) {
    __atomic_store_n( &kind->seen, 0U, __ATOMIC_RELAXED );
    __atomic_store_n( &kind->next, g_call.sync ? 2U : CALL_SEEN_MIN, __ATOMIC_RELAXED );
    __atomic_store_n( &kind->vain, 0U, __ATOMIC_RELAXED );
    __atomic_store_n( &kind->made, 0U, __ATOMIC_RELAXED );
    __atomic_store_n( &kind->used, 0U, __ATOMIC_RELAXED );
    __atomic_store_n( &kind->run_tk, 0U, __ATOMIC_RELAXED );
    __atomic_store_n( &kind->run_ns, 0U, __ATOMIC_RELAXED );
    __atomic_store_n( &kind->try_tk, 0U, __ATOMIC_RELAXED );
    __atomic_store_n( &kind->tries,  0U, __ATOMIC_RELAXED );
    __atomic_store_n( &kind->hits,   0U, __ATOMIC_RELAXED );
    __atomic_store_n( &kind->key,  key, __ATOMIC_RELEASE );
  }
  STAT( seen[ deep ], 1UL );
  uint const seen   = __atomic_add_fetch( &kind->seen, 1U, __ATOMIC_RELAXED );
  uint const made   = __atomic_load_n( &kind->made, __ATOMIC_ACQUIRE );
  int        record = seen>=__atomic_load_n( &kind->next, __ATOMIC_RELAXED ) && made<CALL_PATHS_FREE+__atomic_load_n( &kind->used, __ATOMIC_RELAXED )/CALL_PATHS_USES &&
                      __atomic_load_n( &g_call.job_cnt, __ATOMIC_RELAXED )<CALL_JOB_CNT;
  if( FD_UNLIKELY( record && !g_call.sync ) ) {
    uint ns = __atomic_load_n( &kind->run_ns, __ATOMIC_RELAXED );
    if( ns<CALL_WORTH_NS ) {
      record = 0;
      if( !ns ) {
        uint n_calls;
        *out_err = call_execute( ctx, cache_entry, kind, &n_calls );
        return 1;
      }
      /* Not worth it, and timed again when it was seen twice as often */
      __atomic_store_n( &kind->next,   2U*seen, __ATOMIC_RELAXED );
      __atomic_store_n( &kind->run_ns, 0U,      __ATOMIC_RELAXED );
    }
  }
  if( FD_LIKELY( !made && !record ) ) return 0;
  int  const sample = !( seen%CALL_SAMPLE );
  int  const all    = g_call.sync || fd_exec_call_active()==FD_EXEC_CALL_VERIFY;
  if( FD_LIKELY( !all && !sample && !call_pays( kind ) ) ) return 0;
  long const t0     = fd_tickcount();

  call_msg_t            m[ 1 ];
  fd_sol_sysvar_clock_t clk[ 1 ];
  if( FD_UNLIKELY( !call_message( ctx, m ) || !fd_sysvar_cache_clock_read( ctx->sysvar_cache, clk ) ) ) return 0;
  sim_clock_t const clock = { clk->slot, clk->epoch_start_timestamp, clk->epoch, clk->leader_schedule_epoch, clk->unix_timestamp };

  if( FD_LIKELY( made ) ) {
    /* As fd_txn_ctx_push counts */
    ulong used = rt->instr.trace_length;
    if( FD_FEATURE_ACTIVE_BANK( bank, early_instruction_trace_overflow_detection ) ) used += (ulong)TXN( ctx->txn_in->txn )->instr_cnt-(ulong)rt->instr.current_idx-1UL;
    int const   check = fd_exec_call_active()==FD_EXEC_CALL_VERIFY || !( ++t_call.checks%g_call.recheck );
    call_mem_t  c[ 1 ];
    path_call_t r[ 1 ];
    path_outcome_t o[ 1 ];
    c->ctx = ctx; c->m = m;
    r->user  = c;
    r->write = call_mem_write;
    if( FD_UNLIKELY( check ) ) {
      if( FD_UNLIKELY( !t_call.scratch && !( t_call.scratch = aligned_alloc( 64UL, CALL_SCRATCH_SZ ) ) ) ) return 0;
      if( FD_UNLIKELY( !call_mem_copy( c ) ) ) return 0;
      r->write = call_mem_write_copy;
    }
    r->room  = (uint)fd_ulong_sat_sub( FD_MAX_INSTRUCTION_TRACE_LENGTH, used );
    int held = g_call.lib.path_run_call( store->paths, &m->tx, m->acct, NULL, &clock, NULL, r, o );
    call_tried( kind, held, fd_tickcount()-t0 );
    if( FD_LIKELY( held ) ) {
      __atomic_fetch_add( &kind->used, 1U, __ATOMIC_RELAXED );
      STAT( held[ deep ], 1UL );
      STAT( below, (ulong)r->n_calls );
      STAT( units, o->units_consumed );
      *out_err = FD_UNLIKELY( check ) ? call_execute_and_check( ctx, cache_entry, store, kind, m, o, r, c ) : call_commit( ctx, o, r );
      return 1;
    }
  }
  if( record && call_execute_and_record( ctx, cache_entry, store, kind, key, m, &clock, out_err ) ) return 1;
  if( !sample ) return 0;
  uint n_calls;
  *out_err = call_execute( ctx, cache_entry, kind, &n_calls );
  return 1;
}
