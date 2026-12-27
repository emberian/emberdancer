#define _GNU_SOURCE
#include "fd_zk_execwit.h"
#include "fd_exec_fission.h"
#include "fd_emberdancer_cfg.h"
#include "fd_exec_fission_lib.h"
#include "fd_exec_conveyor.h"
#include "fd_exec_gpu.h"
#include "fd_cost_tracker.h"
#include "fd_cost_tracker_store.h"
#include "fd_executor.h"
#include "fd_runtime.h"
#include "fd_system_ids.h"
#include "fd_txncache.h"
#include "fd_zk_sidecar.h"
#include "program/fd_bpf_loader_program.h"
#include "program/fd_compute_budget_program.h"
#include "program/fd_system_program.h"
#include "sysvar/fd_sysvar_cache.h"
#include "sysvar/fd_sysvar_rent.h"
#include "../accdb/fd_accdb.h"
#include "../accdb/fd_wavestate.h"
#include "../vm/fd_vm_trjitt.h"
#include "../../ballet/blake3/fd_blake3.h"
#include "../../disco/pack/fd_pack_tip_prog_blacklist.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

/* ============================================================================
 * Configuration
 * ============================================================================ */

static pthread_once_t          g_fission_once = PTHREAD_ONCE_INIT;
static int                     g_fission_mode;   /* FD_EXEC_FISSION_* */
static int                     g_fission_force;
static int                     g_fission_sync;
static uint                    g_fission_members = 8U; /* a path is recorded if about this many transactions will take it (EMBERDANCER_FISSION_MEMBERS) */
static int                     g_fission_report; /* EMBERDANCER_FISSION_REPORT=1: a line per block on stderr */
static uint                    g_fission_chain_min = 8U;    /* the shortest chain that is worth a node of its own; 0 for none (EMBERDANCER_FISSION_CHAIN_MIN) */
static ulong                   g_fission_recheck   = 1024UL; /* one in this many transactions on a kept path is executed as well (EMBERDANCER_FISSION_RECHECK) */
static ulong                   g_fission_hop_ns = 38000UL; /* what one link of a chain costs on the DAG (EMBERDANCER_FISSION_HOP_NS) */
static fd_exec_fission_stats_t g_fission_stats;

static void
fission_init_once( void ) {
  if( fd_ed_env_bool( "EMBERDANCER_POOL_FISSION", 0 ) ) g_fission_mode = FD_EXEC_FISSION_ON;
  if( fd_ed_env_verify( "EMBERDANCER_VERIFY_FISSION" ) ) g_fission_mode = FD_EXEC_FISSION_VERIFY;
  g_fission_force     = fd_ed_env_bool( "EMBERDANCER_FISSION_FORCE",  0 );
  g_fission_sync      = fd_ed_env_bool( "EMBERDANCER_FISSION_SYNC",   0 );
  g_fission_report    = fd_ed_env_bool( "EMBERDANCER_FISSION_REPORT", 0 );
  g_fission_members   = (uint)fd_ed_env_ulong( "EMBERDANCER_FISSION_MEMBERS",   g_fission_members,   1UL, UINT_MAX  );
  g_fission_hop_ns    = fd_ed_env_ulong( "EMBERDANCER_FISSION_HOP_NS",          g_fission_hop_ns,    0UL, ULONG_MAX );
  g_fission_chain_min = (uint)fd_ed_env_ulong( "EMBERDANCER_FISSION_CHAIN_MIN", g_fission_chain_min, 0UL, UINT_MAX  );
  g_fission_recheck   = fd_ed_env_ulong( "EMBERDANCER_FISSION_RECHECK",         g_fission_recheck,   1UL, ULONG_MAX );
}

void
fd_exec_fission_set_mode( int mode ) {
  pthread_once( &g_fission_once, fission_init_once );
  g_fission_mode = mode;
}

void
fd_exec_fission_set_tuning( int force,
                            int sync ) {
  pthread_once( &g_fission_once, fission_init_once );
  g_fission_force = force;
  g_fission_sync  = sync;
}

void
fd_exec_fission_get_stats( fd_exec_fission_stats_t * out ) {
  *out = g_fission_stats;
}

/* ============================================================================
 * Engine state
 * ============================================================================ */

#define FISSION_CHUNK_SZ  (4UL<<20)
#define FISSION_LOAD_MAX  (32UL)      /* accounts read per accdb acquire */
#define FISSION_STORE_MAX (8UL)       /* accounts written per accdb acquire */
#define FISSION_PROG_MAX  (512UL)
#define FISSION_EXE_MAX   (2048UL)
#define FISSION_TX_CHUNK  (32UL)
#define FISSION_SAMPLE    (512UL)     /* transactions looked at to estimate the gain */

/* Address space for the private copy of one shared account.  Programs
   may grow an account up to 10 MiB. */
#define FISSION_PRIV_SZ   (12UL<<20)
#define FISSION_LA48      (1UL<<47)

/* Memory that lives until the next block */
struct fission_arena {
  uchar ** chunk;
  ulong *  chunk_sz;
  ulong    chunk_cnt;
  ulong    chunk_cap;
  ulong    cur;     /* chunk in use */
  ulong    used;    /* bytes of it */
  int      fixed;   /* a tile in its sandbox gets no more memory */
};
typedef struct fission_arena fission_arena_t;

/* What the runtime said of a transaction it executed.  It goes for every
   transaction that took the same path. */
struct fission_outcome {
  int   txn_err;
  int   exec_err;
  uint  exec_err_idx;
  uint  custom_err;
  uchar is_noop;
  uchar has_nonce;
  uchar executed;       /* it got as far as its instructions */
  uchar lookup_cnt;     /* lookup tables it names, each part of loaded_sz */
  ulong loaded_sz;      /* loaded accounts data size */
  ulong named_sz;       /* the part of it that the accounts are which the transaction names (chains only) */
  ulong execution_fee;
  ulong priority_fee;
  ulong tips;
  long  tip_delta;      /* what it added to the balances of tip accounts */
};
typedef struct fission_outcome fission_outcome_t;

struct fission_txn {
  ulong execution_fee;
  ulong priority_fee;
  ulong family;         /* digest of its structure */
  uint  cu_limit;
  uint  loaded_limit;
  ulong named_sz;       /* as in fission_outcome_t */
  int   nonce;          /* no recent blockhash: it has a durable nonce, or it is not valid */
  int   msg_hash_valid;
  fd_hash_t msg_hash;   /* as the status cache has it, if that was asked */
};
typedef struct fission_txn fission_txn_t;

struct fission_worker {
  fission_arena_t     arena;
  ulong *             claimed;     /* slots of the account table this worker was first to enter */
  ulong               claimed_cnt;
  ulong               claimed_cap;
  fd_exec_spec_bind_t bind;
  fd_acc_t            staged[ FD_EXEC_SPEC_BIND_MAX ];
  uchar *             priv;        /* FD_EXEC_SPEC_BIND_MAX buffers of FISSION_PRIV_SZ */
  ulong               priv_dirty[ FD_EXEC_SPEC_BIND_MAX ];
  int                 failed;

  /* Sums over the transactions this worker settled */
  fd_runtime_txn_totals_t totals;
  ulong                   block_cost;
  ulong                   allocated_sz;
  ulong                   tips;       /* of those the runtime executed */
  long                    tip_delta;
};
typedef struct fission_worker fission_worker_t;

/* Names the bytes of an account that holds a program (see
   fd_accdb_acc_version).  With known 0 nothing is known of them. */
struct fission_image {
  int   known;
  uint  line;
  ulong seq;
};
typedef struct fission_image fission_image_t;

static inline int
fission_image_eq( fission_image_t const * a,
                  fission_image_t const * b ) {
  return a->known && b->known && a->line==b->line && a->seq==b->seq;
}

#define FISSION_TILE_PROG_CNT (2048UL) /* a power of two, some times FISSION_SHM_PROG_CNT */

#define FISSION_PROG_QUEUED (0)
#define FISSION_PROG_READY  (1)
#define FISSION_PROG_BAD    (2)

struct fission_prog {
  fd_pubkey_t key;
  uchar *     elf;
  ulong       elf_sz;
  void *      prog;
  int         state;
  uint        want;    /* in shared memory: chains that stopped because it was not loaded yet */
  fission_image_t image; /* under the lock: an account that held these bytes */
  ulong       block;   /* the last block that named it */
};
typedef struct fission_prog fission_prog_t;

struct fission_chains;
typedef struct fission_chains fission_chains_t;

struct fission {
  fd_exec_wave_pool_t * pool;       /* NULL in a tile, which has instead: */
  fd_exec_fission_shm_t * shm;
  fd_runtime_t *          tile_runtime;
  fd_txn_out_t *          tile_out;
  fd_exec_fission_txn_result_t * tile_result; /* per transaction of the chain */
  struct { fd_pubkey_t key; ulong bank_seq; ulong elf_sz; fission_image_t image; fission_prog_t * prog; } tile_prog[ FISSION_TILE_PROG_CNT ]; /* found already */

  fission_lib_t         lib;
  void *                engine;
  int                   engine_mode;
  uint                  worker_cnt;
  fission_worker_t *    worker;

  /* Compiled programs, and the thread that compiles them */
  void *          store;
  fission_prog_t  prog[ FISSION_PROG_MAX ];
  ulong           prog_cnt;
  pthread_t       compiler;
  int             compiler_started;
  int             compiler_stop;
  pthread_mutex_t lock;
  pthread_cond_t  cv;

  /* The block at hand */
  fd_bank_t *                bank;
  fd_txn_p_t const *         txns;
  fd_txn_memo_ref_t const *  memos;  /* per transaction, or NULL.  Only in a tile. */
  fd_exec_wave_txn_t const * meta;
  ulong                      txn_cnt;
  ulong                      cursor;
  void                    (* fn)( struct fission * f, uint w );
  int                        ruled_out;

  ulong           txn_cap;
  sim_tx_t *      sim_tx;
  fission_txn_t * tx;
  uchar *         full;       /* transactions the library must not record */
  ulong *         msg_tab;    /* digests of messages, to find copies */
  ulong           msg_cap;

  ulong *         tab;        /* account table: hash tag, transaction and position of one place that names it; 0 is empty */
  uchar *         many;       /* per slot of tab: several transactions name it */
  sim_acct_t *    rec;        /* per slot of tab: the account as the block finds it */
  ulong *         cost;       /* per slot of tab: cost of the transactions that write it */
  ulong           tab_cap;
  ulong           tab_seed;

  sim_acct_t const * exe[ FISSION_EXE_MAX ]; /* accounts that belong to a loader */
  fission_prog_t *   exe_prog[ FISSION_EXE_MAX ];
  ulong              exe_cnt;
  ulong              block;    /* counts blocks */
  ulong              whole_next;  /* the block from which on whole blocks are tried again */
  uint               whole_fails; /* attempts in a row that came to nothing */

  void *          snap;

  fd_pubkey_t     special[ 64 ]; /* a transaction that names one is executed in full */
  ulong           special_cnt;
  fd_pubkey_t     tip[ 16 ];
  fd_pubkey_t     tip_owner[ 16 ];
  ulong           tip_cnt;

  fission_outcome_t * outcome;
  ulong               outcome_cnt;
  ulong               outcome_cap;
  sim_post_t **       witness_post; /* by full outcome tag, whole-block engine only */
  ulong               full_cnt;   /* transactions executed by the runtime for want of a path, in this reduction */
  ulong               full_max;
  int                 reducing;

  /* Cost of the transactions that write an account, for each account */
  fd_pubkey_t const ** cost_key;
  ulong *              cost_sum;
  ulong                cost_cnt;
  ulong                cost_all;
  ulong                alloc_all;

  fission_result_t const * result;
  sim_acct_t const *       changed;
  ulong                    changed_cnt;
  fd_exec_wave_tx_summary_t * summaries;

  fission_chains_t * chains; /* NULL if the library keeps no paths */
  int                in_chain;
};
typedef struct fission fission_t;

static inline fd_runtime_t *
fission_rt( fission_t const * f,
            uint              w ) {
  return f->pool ? fd_exec_wave_pool_worker_runtime( f->pool, w ) : f->tile_runtime;
}

static inline fd_txn_out_t *
fission_out( fission_t const * f,
             uint              w ) {
  return f->pool ? fd_exec_wave_pool_worker_txn_out( f->pool, w ) : f->tile_out;
}

static inline ulong
fission_now_ns( void ) {
  struct timespec ts;
  clock_gettime( CLOCK_MONOTONIC, &ts );
  return (ulong)ts.tv_sec*1000000000UL + (ulong)ts.tv_nsec;
}

static void *
fission_alloc( fission_arena_t * a,
               ulong             align,
               ulong             sz ) {
  for(;;) {
    if( FD_LIKELY( a->cur<a->chunk_cnt ) ) {
      ulong off = fd_ulong_align_up( a->used, align );
      if( FD_LIKELY( off+sz<=a->chunk_sz[ a->cur ] ) ) {
        a->used = off+sz;
        return a->chunk[ a->cur ]+off;
      }
      a->cur++;
      a->used = 0UL;
      continue;
    }
    if( FD_UNLIKELY( a->fixed ) ) return NULL;
    if( FD_UNLIKELY( a->chunk_cnt==a->chunk_cap ) ) {
      ulong    cap = a->chunk_cap ? 2UL*a->chunk_cap : 16UL;
      uchar ** nc  = realloc( a->chunk, cap*sizeof(uchar *) );
      if( FD_LIKELY( nc ) ) a->chunk = nc;
      ulong *  ns  = realloc( a->chunk_sz, cap*sizeof(ulong) );
      if( FD_LIKELY( ns ) ) a->chunk_sz = ns;
      if( FD_UNLIKELY( !nc || !ns ) ) return NULL;
      a->chunk_cap = cap;
    }
    ulong  csz = fd_ulong_max( FISSION_CHUNK_SZ, fd_ulong_align_up( sz, 64UL ) );
    void * mem = NULL;
    if( FD_UNLIKELY( posix_memalign( &mem, 64UL, csz ) ) ) return NULL;
    a->chunk   [ a->chunk_cnt ] = mem;
    a->chunk_sz[ a->chunk_cnt ] = csz;
    a->cur  = a->chunk_cnt++;
    a->used = 0UL;
  }
}

static inline void
fission_arena_reset( fission_arena_t * a ) {
  a->cur  = 0UL;
  a->used = 0UL;
}

/* ============================================================================
 * Loading the library, compiling programs
 * ============================================================================ */

static void *
fission_compiler_main( void * _f ) {
  fission_t * f = _f;
  fd_exec_wave_pool_background_thread( f->pool );
  pthread_mutex_lock( &f->lock );
  for(;;) {
    fission_prog_t * p = NULL;
    for( ulong i=0UL; i<f->prog_cnt && !p; i++ ) if( f->prog[ i ].state==FISSION_PROG_QUEUED ) p = &f->prog[ i ];
    if( f->compiler_stop ) break;
    if( !p ) { pthread_cond_wait( &f->cv, &f->lock ); continue; }
    /* An entry is replaced only once it has left the QUEUED state */
    pthread_mutex_unlock( &f->lock );
    void * prog = NULL;
    int    rc   = f->lib.store_get( f->store, p->elf, p->elf_sz, FISSION_JIT_QUICK, &prog );
    pthread_mutex_lock( &f->lock );
    p->prog  = rc ? NULL : prog;
    p->state = rc ? FISSION_PROG_BAD : FISSION_PROG_READY;
    pthread_cond_broadcast( &f->cv );
  }
  pthread_mutex_unlock( &f->lock );
  return NULL;
}

/* Returns the entry of a program with this image, queueing it to be
   compiled if there is none.  NULL if the table is full of programs that
   are waiting, or if this program's entry still waits to be compiled
   from other bytes.  Called by several workers at once, for different
   programs, while no entry is in use for a block. */
static fission_prog_t *
fission_shm_prog_query( fission_t *             f,
                        fd_pubkey_t const *     key,
                        uchar const *           elf,
                        ulong                   elf_sz,
                        fission_image_t const * image );

static fission_prog_t *
fission_prog_query( fission_t *             f,
                    fd_pubkey_t const *     key,
                    uchar const *           elf,
                    ulong                   elf_sz,
                    fission_image_t const * image ) {
  if( f->shm ) return fission_shm_prog_query( f, key, elf, elf_sz, image );
  fission_prog_t * p = NULL;
  pthread_mutex_lock( &f->lock );
  for( ulong i=0UL; i<f->prog_cnt && !p; i++ ) if( fd_pubkey_eq( &f->prog[ i ].key, key ) ) p = &f->prog[ i ];
  uchar const * have = p && p->elf_sz==elf_sz ? p->elf : NULL;
  /* The same version of the account holds the same bytes.  A program can
     be 10 MiB, and chains ask for each of theirs again. */
  int same = have && fission_image_eq( &p->image, image );
  if( FD_LIKELY( have ) ) p->block = f->block;
  pthread_mutex_unlock( &f->lock );
  if( FD_LIKELY( same ) ) {
    if( FD_UNLIKELY( g_fission_mode==FD_EXEC_FISSION_VERIFY && memcmp( have, elf, elf_sz ) ) ) FD_LOG_ERR(( "fd_exec_fission: slot %lu: a program is taken for another one", f->bank->f.slot ));
    return p;
  }
  if( FD_LIKELY( have && !memcmp( have, elf, elf_sz ) ) ) {
    pthread_mutex_lock( &f->lock );
    if( FD_LIKELY( p->elf==have && image->known ) ) p->image = *image;
    pthread_mutex_unlock( &f->lock );
    return p;
  }

  uchar * copy = malloc( fd_ulong_max( elf_sz, 1UL ) );
  if( FD_UNLIKELY( !copy ) ) return NULL;
  memcpy( copy, elf, elf_sz );
  pthread_mutex_lock( &f->lock );
  if( !p && f->prog_cnt<FISSION_PROG_MAX ) {
    p = &f->prog[ f->prog_cnt++ ];
    memset( p, 0, sizeof(fission_prog_t) );
    p->state = FISSION_PROG_BAD;
  }
  if( FD_UNLIKELY( !p ) ) { /* full: the one not used for longest */
    for( ulong i=0UL; i<f->prog_cnt; i++ ) {
      fission_prog_t * q = &f->prog[ i ];
      if( q->state!=FISSION_PROG_QUEUED && q->block!=f->block && ( !p || q->block<p->block ) ) p = q;
    }
  }
  if( FD_LIKELY( p && p->state!=FISSION_PROG_QUEUED ) ) {
    if( p->prog ) f->lib.program_release( p->prog );
    free( p->elf );
    p->key    = *key;
    p->elf    = copy;
    p->elf_sz = elf_sz;
    p->image  = *image;
    p->prog   = NULL;
    p->state  = FISSION_PROG_QUEUED;
    p->block  = f->block;
    copy      = NULL;
    pthread_cond_broadcast( &f->cv );
  } else {
    /* The compiler has the bytes that this address had before.  What
       comes of them is not this program. */
    p = NULL;
  }
  pthread_mutex_unlock( &f->lock );
  free( copy );
  return p;
}

static void                 fission_chains_delete( fission_t * f );
static fission_chains_t *   fission_chains_new   ( fission_lib_t const * lib );
static sim_acct_t const *   fission_chain_find   ( fission_t const * f, fd_pubkey_t const * key );
static int                  fission_chain_note_unchanged( fission_t * f, uint p_idx, int unchanged );

static void
fission_delete( void * _f ) {
  fission_t * f = _f;
  if( f->chains ) fission_chains_delete( f );
  if( f->compiler_started ) {
    pthread_mutex_lock( &f->lock );
    f->compiler_stop = 1;
    pthread_cond_broadcast( &f->cv );
    pthread_mutex_unlock( &f->lock );
    pthread_join( f->compiler, NULL );
  }
  if( f->engine ) f->lib.free_( f->engine );
  for( ulong i=0UL; i<f->prog_cnt; i++ ) {
    if( f->prog[ i ].prog ) f->lib.program_release( f->prog[ i ].prog );
    free( f->prog[ i ].elf );
  }
  if( f->store ) f->lib.store_free( f->store );
  for( uint w=0U; w<f->worker_cnt && f->worker; w++ ) {
    fission_worker_t * k = &f->worker[ w ];
    for( ulong i=0UL; i<k->arena.chunk_cnt; i++ ) free( k->arena.chunk[ i ] );
    free( k->arena.chunk );
    free( k->arena.chunk_sz );
    free( k->claimed );
    if( k->priv ) munmap( k->priv, FD_EXEC_SPEC_BIND_MAX*FISSION_PRIV_SZ );
  }
  free( f->worker );
  free( f->sim_tx ); free( f->tx ); free( f->full ); free( f->msg_tab );
  free( f->tab ); free( f->rec ); free( f->cost ); free( f->many ); free( f->outcome );
  pthread_mutex_destroy( &f->lock );
  pthread_cond_destroy( &f->cv );
  free( f );
}

static int fission_execute( void * user, uint thread, size_t tx, sim_acct_t const * state, size_t n_state, fission_run_t * out );

/* Buffers for the private copies of worker w */
static uchar *
fission_priv_new( ulong w ) {
  /* Native code takes 47-bit addresses.  Pages are only backed once
     touched. */
  ulong  sz = FD_EXEC_SPEC_BIND_MAX*FISSION_PRIV_SZ;
  void * p  = mmap( (void *)(0x0000260000000000UL + w*0x0000000100000000UL), sz, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0 );
  if( FD_UNLIKELY( p==MAP_FAILED ) ) return NULL;
  if( FD_UNLIKELY( (ulong)p+sz>FISSION_LA48 ) ) { munmap( p, sz ); return NULL; }
  return p;
}

/* The pool's engine, or NULL if there is no memory for it. */
static fission_t *
fission_acquire( fd_exec_wave_pool_t * pool ) {
  fission_t * f = fd_exec_wave_pool_ext( pool, FD_EXEC_WAVE_EXT_FISSION );
  if( FD_LIKELY( f ) ) return f;

  fission_lib_t lib;
  fission_load_lib( &lib, NULL );
  f = calloc( 1UL, sizeof(fission_t) );
  if( FD_UNLIKELY( !f ) ) return NULL;
  f->pool       = pool;
  f->lib        = lib;
  f->worker_cnt = fd_exec_wave_pool_worker_cnt( pool );
  pthread_mutex_init( &f->lock, NULL );
  pthread_cond_init( &f->cv, NULL );
  void * mem = NULL;
  if( FD_UNLIKELY( posix_memalign( &mem, 64UL, f->worker_cnt*sizeof(fission_worker_t) ) ) ) mem = NULL;
  f->worker = mem;
  /* A block must not be able to pick addresses that collide */
  int seeded = !!fd_rng_secure( &f->tab_seed, sizeof(ulong) );
  f->store  = f->worker && seeded ? lib.store_new() : NULL;
  if( FD_UNLIKELY( !f->store ) ) { fission_delete( f ); return NULL; }
  memset( f->worker, 0, f->worker_cnt*sizeof(fission_worker_t) );
  for( uint w=0U; w<f->worker_cnt; w++ ) if( FD_UNLIKELY( !(f->worker[ w ].priv = fission_priv_new( w )) ) ) { fission_delete( f ); return NULL; }
  if( FD_UNLIKELY( pthread_create( &f->compiler, NULL, fission_compiler_main, f ) ) ) { fission_delete( f ); return NULL; }
  f->compiler_started = 1;
  f->chains = fission_chains_new( &f->lib );
  fd_exec_wave_pool_ext_set( pool, FD_EXEC_WAVE_EXT_FISSION, f, fission_delete );
  return f;
}

/* The library's side of the engine.  Its threads are the pool's
   workers. */
static int
fission_engine( fission_t * f,
                int         mode ) {
  if( FD_LIKELY( f->engine && f->engine_mode==mode ) ) return 1;
  if( f->engine ) f->lib.free_( f->engine );
  fission_options_t o = {
    .threads          = f->worker_cnt,
    .max_paths        = 32U,
    .min_members      = g_fission_members,
    .execute          = fission_execute,
    .execute_user     = f,
    .certify          = mode==FD_EXEC_FISSION_VERIFY ? FISSION_CERTIFY_ALL : FISSION_CERTIFY_PATHS,
    .keep_rent_exempt = 1U,
    .external_threads = 1U,
  };
  o.sim.lamports_per_signature = FD_RUNTIME_FEE_STRUCTURE_LAMPORTS_PER_SIGNATURE;
  f->engine      = f->lib.new_( NULL, NULL, 0UL, &o );
  f->engine_mode = mode;
  return !!f->engine;
}

static int
fission_reserve( fission_t * f,
                 ulong       txn_cnt ) {
  if( FD_UNLIKELY( txn_cnt>f->txn_cap ) ) {
    ulong cap = fd_ulong_max( 4096UL, fd_ulong_pow2_up( txn_cnt ) );
    free( f->sim_tx ); free( f->tx ); free( f->full ); free( f->msg_tab ); free( f->outcome );
    f->msg_cap     = 4UL*cap;
    f->outcome_cap = 4UL*cap;
    f->sim_tx  = malloc( cap*sizeof(sim_tx_t) );
    f->tx      = malloc( cap*sizeof(fission_txn_t) );
    f->full    = malloc( cap );
    f->msg_tab = malloc( f->msg_cap*sizeof(ulong) );
    f->outcome = malloc( f->outcome_cap*sizeof(fission_outcome_t) );
    f->txn_cap = cap;
    if( FD_UNLIKELY( !f->sim_tx || !f->tx || !f->full || !f->msg_tab || !f->outcome ) ) { f->txn_cap = 0UL; return 0; }
  }
  /* Room for every place that names an account, at half load */
  ulong refs = 0UL;
  for( ulong i=0UL; i<txn_cnt; i++ ) refs += f->meta[ i ].acct_cnt;
  ulong tab_cap = fd_ulong_pow2_up( 2UL*refs+64UL );
  if( FD_UNLIKELY( tab_cap>f->tab_cap ) ) {
    free( f->tab ); free( f->rec ); free( f->cost ); free( f->many );
    f->many    = malloc( tab_cap );
    f->cost    = malloc( tab_cap*sizeof(ulong) );
    f->tab     = malloc( tab_cap*sizeof(ulong) );
    f->rec     = malloc( tab_cap*sizeof(sim_acct_t) );
    f->tab_cap = tab_cap;
    if( FD_UNLIKELY( !f->tab || !f->rec || !f->cost || !f->many ) ) { f->tab_cap = 0UL; return 0; }
  }
  return 1;
}

/* Runs fn on the workers that turn up in time, the caller at least.  All
   work is handed out through f->cursor. */
static void
fission_work_main( void * _f,
                   uint   w ) {
  fission_t * f = _f;
  f->fn( f, w );
}

static void
fission_parallel( fission_t * f,
                  void     (* fn)( fission_t * f, uint w ) ) {
  f->fn     = fn;
  f->cursor = 0UL;
  fd_exec_wave_pool_wake_spec( f->pool, fission_work_main, f );
  fn( f, 0U );
  fd_exec_wave_pool_join_spec( f->pool );
}

/* The first item of the caller's next chunk, or cnt or more */
static inline ulong
fission_take( fission_t * f,
              ulong       chunk ) {
  return __atomic_fetch_add( &f->cursor, chunk, __ATOMIC_RELAXED );
}

/* ============================================================================
 * Before: transactions and accounts as the library takes them
 * ============================================================================ */

#define FISSION_REF_POS_BITS (8)
#define FISSION_REF_TXN_BITS (32)
#define FISSION_REF_TAG      (~((1UL<<(FISSION_REF_POS_BITS+FISSION_REF_TXN_BITS))-1UL))

static inline fd_pubkey_t const *
fission_ref_key( fission_t const * f,
                 ulong             ref ) {
  return &f->meta[ (ref>>FISSION_REF_POS_BITS) & 0xFFFFFFFFUL ].keys[ (ref & 0xFFUL)-1UL ];
}

/* Enters the account at position pos of transaction t.  The worker that
   comes first lists it.  Returns its slot, or ULONG_MAX if out of
   memory. */
static ulong
fission_claim( fission_t *        f,
               fission_worker_t * k,
               ulong              t,
               ulong              pos ) {
  fd_pubkey_t const * key  = &f->meta[ t ].keys[ pos ];
  ulong               h    = fd_hash( f->tab_seed, key, sizeof(fd_pubkey_t) );
  ulong               mask = f->tab_cap-1UL;
  ulong               ref  = (h & FISSION_REF_TAG) | (t<<FISSION_REF_POS_BITS) | (pos+1UL);
  for( ulong s=h & mask;; s=(s+1UL) & mask ) {
    ulong cur = __atomic_load_n( &f->tab[ s ], __ATOMIC_ACQUIRE );
    if( !cur ) {
      if( FD_UNLIKELY( k->claimed_cnt==k->claimed_cap ) ) {
        ulong   cap = k->claimed_cap ? 2UL*k->claimed_cap : 4096UL;
        ulong * nc  = realloc( k->claimed, cap*sizeof(ulong) );
        if( FD_UNLIKELY( !nc ) ) { k->failed = 1; return ULONG_MAX; }
        k->claimed     = nc;
        k->claimed_cap = cap;
      }
      if( FD_LIKELY( __atomic_compare_exchange_n( &f->tab[ s ], &cur, ref, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE ) ) ) {
        k->claimed[ k->claimed_cnt++ ] = s;
        return s;
      }
    }
    if( (cur & FISSION_REF_TAG)==(h & FISSION_REF_TAG) && fd_pubkey_eq( fission_ref_key( f, cur ), key ) ) {
      if( !FD_VOLATILE_CONST( f->many[ s ] ) ) FD_VOLATILE( f->many[ s ] ) = 1;
      return s;
    }
  }
}

/* The slot of an account in the table, ULONG_MAX if the block does not
   name it */
static ulong
fission_slot( fission_t const *   f,
              fd_pubkey_t const * key ) {
  ulong h    = fd_hash( f->tab_seed, key, sizeof(fd_pubkey_t) );
  ulong mask = f->tab_cap-1UL;
  for( ulong s=h & mask;; s=(s+1UL) & mask ) {
    ulong cur = f->tab[ s ];
    if( FD_UNLIKELY( !cur ) ) return ULONG_MAX;
    if( (cur & FISSION_REF_TAG)==(h & FISSION_REF_TAG) && fd_pubkey_eq( fission_ref_key( f, cur ), key ) ) return s;
  }
}

/* The account as the block finds it */
static inline sim_acct_t const *
fission_find( fission_t const *   f,
              fd_pubkey_t const * key ) {
  ulong s = fission_slot( f, key );
  return s!=ULONG_MAX ? &f->rec[ s ] : NULL;
}

/* The parts of a transaction's outcome that follow from the transaction
   alone.  Returns a runtime error if it does not get past them. */
static int
fission_txn_static( fd_bank_t const *   bank,
                    fd_txn_in_t const * txn_in,
                    fd_txn_out_t *      out ) {
  fd_txn_t const * txn = TXN( txn_in->txn );
  fd_compute_budget_details_new( &out->details.compute_budget );
  out->details.signature_count = txn->signature_cnt;
  out->details.execution_fee   = 0UL;
  out->details.priority_fee    = 0UL;
  out->details.tips            = 0UL;
  out->accounts.nonce_idx_in_txn = ULONG_MAX;
  int err = fd_executor_verify_transaction( bank, txn_in, out );
  if( FD_UNLIKELY( err ) ) return err;
  err = fd_sanitize_compute_unit_limits( out );
  fd_executor_calculate_fee( out, txn, txn_in->txn->payload, &out->details.execution_fee, &out->details.priority_fee );
  return err;
}

/* Copies of one message pay from one account, so both would be on the
   books at once here and the status cache would see neither. */
static int
fission_msg_is_copy( fission_t *        f,
                     fd_txn_p_t const * t ) {
  fd_txn_t const * txn  = TXN( t );
  ulong            h    = fd_hash( f->tab_seed, t->payload+txn->message_off, fd_txn_msg_sz( txn, t->payload_sz ) ) | 1UL;
  ulong            mask = f->msg_cap-1UL;
  for( ulong s=(h>>1) & mask;; s=(s+1UL) & mask ) {
    ulong cur = 0UL;
    if( __atomic_compare_exchange_n( &f->msg_tab[ s ], &cur, h, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED ) ) return 0;
    if( FD_UNLIKELY( cur==h ) ) return 1;
  }
}

/* Writes transaction t in the form the library takes: lookup tables
   resolved, and the accounts sorted so that the header gives exactly
   the write locks that the runtime grants.  With host_rules, the library
   is given the limits and leaves the fee to this runtime.  Then it does
   not matter how a transaction states them, nor whether another one
   states others. */
static int
fission_prepare_txn( fission_t *        f,
                     fission_worker_t * k,
                     fd_txn_out_t *     out,
                     fd_txncache_t *    txncache,
                     ulong              t,
                     int                host_rules ) {
  fd_exec_wave_txn_t const * m   = &f->meta[ t ];
  fd_txn_p_t const *         tp  = &f->txns[ t ];
  fd_txn_t const *           txn = TXN( tp );
  sim_tx_t *                 s   = &f->sim_tx[ t ];
  fission_txn_t *            x   = &f->tx[ t ];
  ulong const                cnt = m->acct_cnt;
  ulong const                sig = txn->signature_cnt;

  x->msg_hash_valid = 0;
  if( FD_UNLIKELY( m->is_barrier || !m->is_writable[ 0 ] || !sig || cnt>SIM_MAX_TX_ACCOUNTS ) ) return 0;

  fd_txn_in_t txn_in = { .txn = tp, .index_in_slot = t };
  if( FD_LIKELY( f->memos ) ) txn_in.memo = f->memos[ t ];
  uchar full = 0;
  if( FD_UNLIKELY( txn->transaction_version==FD_TXN_V1 && !host_rules ) ) full = 1;
  if( FD_UNLIKELY( fission_txn_static( f->bank, &txn_in, out ) ) ) full = 1;
  x->named_sz = 0UL;
  x->nonce    = !fd_txn_blockhash_is_recent( f->bank, &txn_in );
  if( FD_UNLIKELY( x->nonce && !host_rules ) ) full = 1; /* a chain advances the nonce itself */
  if( FD_UNLIKELY( fission_msg_is_copy( f, tp ) ) ) return 0;
  if( txncache && !full && !x->nonce ) { /* the cache knows recent blockhashes only; else the runtime asks */
    fd_hash_t const * bh = (fd_hash_t const *)( tp->payload+txn->recent_blockhash_off );
    fd_executor_txn_msg_hash( &txn_in, &out->details.blake_txn_msg_hash );
    if( FD_UNLIKELY( fd_txncache_query( txncache, f->bank->txncache_fork_id, bh->uc, out->details.blake_txn_msg_hash.uc ) ) ) return 0;
    x->msg_hash       = out->details.blake_txn_msg_hash;
    x->msg_hash_valid = 1;
  }

  fd_compute_budget_details_t const * cb = &out->details.compute_budget;
  x->execution_fee = out->details.execution_fee;
  x->priority_fee  = out->details.priority_fee;
  x->cu_limit      = (uint)cb->compute_unit_limit;
  x->loaded_limit  = (uint)fd_ulong_min( cb->loaded_accounts_data_size_limit, UINT_MAX );

  /* Position of each account in the library's order */
  uchar pos[ SIM_MAX_TX_ACCOUNTS ];
  ulong n = 0UL, ro_sig, ro_non;
  int   same = 1;
  for( ulong j=0UL; j<sig; j++ )   if(  m->is_writable[ j ] ) pos[ j ] = (uchar)n++;
  ro_sig = n;
  for( ulong j=0UL; j<sig; j++ )   if( !m->is_writable[ j ] ) pos[ j ] = (uchar)n++;
  ro_sig = n-ro_sig;
  for( ulong j=sig; j<cnt; j++ )   if(  m->is_writable[ j ] ) pos[ j ] = (uchar)n++;
  ro_non = n;
  for( ulong j=sig; j<cnt; j++ )   if( !m->is_writable[ j ] ) pos[ j ] = (uchar)n++;
  ro_non = n-ro_non;
  for( ulong j=0UL; j<cnt; j++ ) same &= pos[ j ]==j;

  uchar const * keys = m->keys[ 0 ].uc;
  if( !same ) {
    fd_pubkey_t * p = fission_alloc( &k->arena, 8UL, cnt*sizeof(fd_pubkey_t) );
    if( FD_UNLIKELY( !p ) ) { k->failed = 1; return 0; }
    for( ulong j=0UL; j<cnt; j++ ) p[ pos[ j ] ] = m->keys[ j ];
    keys = p[ 0 ].uc;
  }

  ulong acct_refs = 0UL;
  for( ulong i=0UL; i<txn->instr_cnt; i++ ) acct_refs += txn->instr[ i ].acct_cnt;
  sim_ix_t * ix  = fission_alloc( &k->arena, 8UL, txn->instr_cnt*sizeof(sim_ix_t) );
  uchar *    idx = fission_alloc( &k->arena, 1UL, acct_refs );
  if( FD_UNLIKELY( !ix || !idx ) ) { k->failed = 1; return 0; }

  /* Only whole-block admission compares transaction families. */
  ulong family = 0UL;
  ulong non_cb = 0UL;
  if( !host_rules ) family = fd_hash( cnt, &(uchar[4]){ (uchar)sig, (uchar)ro_sig, (uchar)ro_non, (uchar)txn->instr_cnt }, 4UL );
  for( ulong i=0UL; i<txn->instr_cnt; i++ ) {
    fd_txn_instr_t const * in  = &txn->instr[ i ];
    uchar const *          acc = tp->payload+in->acct_off;
    if( FD_UNLIKELY( in->program_id>=cnt ) ) return 0;
    for( ulong a=0UL; a<in->acct_cnt; a++ ) {
      if( FD_UNLIKELY( acc[ a ]>=cnt ) ) return 0;
      idx[ a ] = pos[ acc[ a ] ];
    }
    ix[ i ] = (sim_ix_t){ .program_id_index = pos[ in->program_id ], .accounts = idx, .accounts_len = in->acct_cnt,
                          .data = tp->payload+in->data_off, .data_len = in->data_sz };
    if( !host_rules ) {
      fd_pubkey_t const * prog  = &m->keys[ in->program_id ];
      int                 is_cb = fd_pubkey_eq( prog, &fd_solana_compute_budget_program_id );
      non_cb += (ulong)!is_cb;
      family  = fd_hash( family, prog, sizeof(fd_pubkey_t) );
      family  = fd_hash( family, idx, in->acct_cnt );
      family  = fd_hash( family^in->data_sz, ix[ i ].data, is_cb ? in->data_sz : fd_ulong_min( in->data_sz, 1UL ) );
    }
    idx += in->acct_cnt;
  }
  x->family = family;

  /* The library's idea of a default limit is another one */
  if( FD_UNLIKELY( !host_rules && !cb->has_compute_units_limit_update && cb->compute_unit_limit!=fd_ulong_min( 1400000UL, 200000UL*non_cb ) ) ) full = 1;

  memset( s, 0, sizeof(sim_tx_t) );
  s->num_required_signatures = (uchar)sig;
  s->num_readonly_signed     = (uchar)ro_sig;
  s->num_readonly_unsigned   = (uchar)ro_non;
  s->static_accounts_len     = (uchar)cnt;
  s->static_accounts         = keys;
  s->instructions            = ix;
  s->instructions_len        = txn->instr_cnt;
  if( host_rules ) {
    s->host_rules = SIM_HOST_LIMITS|SIM_HOST_FEE;
    s->cu_limit   = x->cu_limit;
    s->heap_bytes = (uint)cb->heap_size;
  }
  memcpy( s->recent_blockhash, tp->payload+txn->recent_blockhash_off, 32UL );
  f->full[ t ] = full;
  return 1;
}

static void
fission_prepare_work( fission_t * f,
                      uint        w ) {
  fission_worker_t * k    = &f->worker[ w ];
  fd_txn_out_t *     out  = fission_out( f, w );
  fd_txncache_t *    tc   = fission_rt( f, w )->status_cache;
  fd_exec_wave_txn_t const * prev = NULL;
  ulong                      slot[ FD_TXN_ACCT_ADDR_MAX ];
  for(;;) {
    ulong t0 = fission_take( f, FISSION_TX_CHUNK );
    if( t0>=f->txn_cnt || FD_VOLATILE_CONST( f->ruled_out ) ) return;
    for( ulong t=t0; t<fd_ulong_min( t0+FISSION_TX_CHUNK, f->txn_cnt ); t++ ) {
      if( FD_UNLIKELY( !fission_prepare_txn( f, k, out, tc, t, 0 ) ) ) { FD_VOLATILE( f->ruled_out ) = 1; return; }
      fd_exec_wave_txn_t const * m = &f->meta[ t ];
      for( ulong j=0UL; j<m->acct_cnt; j++ ) {
        /* Most are where the last transaction had them */
        if( prev && j<prev->acct_cnt && fd_pubkey_eq( &prev->keys[ j ], &m->keys[ j ] ) ) {
          if( slot[ j ]!=ULONG_MAX && !FD_VOLATILE_CONST( f->many[ slot[ j ] ] ) ) FD_VOLATILE( f->many[ slot[ j ] ] ) = 1;
          continue;
        }
        slot[ j ] = fission_claim( f, k, t, j );
      }
      prev = m;
    }
  }
}

static void
fission_note_special( fission_t *         f,
                      fd_pubkey_t const * key ) {
  ulong i = __atomic_fetch_add( &f->special_cnt, 1UL, __ATOMIC_RELAXED );
  if( FD_UNLIKELY( i>=sizeof(f->special)/sizeof(fd_pubkey_t) ) ) { FD_VOLATILE( f->ruled_out ) = 1; return; }
  f->special[ i ] = *key;
}

/* Reads the listed accounts, whoever listed them: a worker that wakes up
   too late for a phase takes no part in it. */
static void
fission_load_work( fission_t * f,
                   uint        w ) {
  fission_worker_t * k     = &f->worker[ w ];
  fd_accdb_t *       accdb = fission_rt( f, w )->accdb;
  for(;;) {
    /* Chunks are numbered through the lists of all workers */
    ulong chunk = fission_take( f, 1UL );
    uint  from  = 0U;
    while( from<f->worker_cnt && chunk>=(f->worker[ from ].claimed_cnt+FISSION_LOAD_MAX-1UL)/FISSION_LOAD_MAX ) {
      chunk -= (f->worker[ from ].claimed_cnt+FISSION_LOAD_MAX-1UL)/FISSION_LOAD_MAX;
      from++;
    }
    if( from==f->worker_cnt ) return;
    ulong const * claimed = f->worker[ from ].claimed+chunk*FISSION_LOAD_MAX;
    ulong         cnt     = fd_ulong_min( FISSION_LOAD_MAX, f->worker[ from ].claimed_cnt-chunk*FISSION_LOAD_MAX );
    uchar const * pk[ FISSION_LOAD_MAX ];
    int           wr[ FISSION_LOAD_MAX ];
    fd_acc_t      acc[ FISSION_LOAD_MAX ];
    for( ulong i=0UL; i<cnt; i++ ) { pk[ i ] = fission_ref_key( f, f->tab[ claimed[ i ] ] )->uc; wr[ i ] = 0; }
    fd_accdb_acquire( accdb, f->bank->accdb_fork_id, cnt, pk, wr, acc );
    for( ulong i=0UL; i<cnt; i++ ) {
      fd_pubkey_t const * key = (fd_pubkey_t const *)pk[ i ];
      sim_acct_t *        r   = &f->rec[ claimed[ i ] ];
      memset( r, 0, sizeof(sim_acct_t) );
      r->pubkey = pk[ i ];
      /* It holds the transaction itself */
      if( FD_UNLIKELY( fd_pubkey_eq( key, &fd_sysvar_instructions_id ) ) ) fission_note_special( f, key );
      if( !acc[ i ].lamports ) continue;
      ulong   sz = acc[ i ].data_len;
      uchar * p  = fission_alloc( &k->arena, 64UL, 64UL+fd_ulong_align_up( sz, 64UL ) );
      if( FD_UNLIKELY( !p ) ) { k->failed = 1; break; }
      memcpy( p, acc[ i ].owner, 32UL );
      if( sz ) memcpy( p+64UL, acc[ i ].data, sz );
      memset( p+64UL+sz, 0, fd_ulong_align_up( sz, 64UL )-sz );
      r->owner      = p;
      r->lamports   = acc[ i ].lamports;
      r->data       = p+64UL;
      r->data_len   = sz;
      r->rent_epoch = ULONG_MAX;
      r->executable = (uchar)!!acc[ i ].executable;

      fd_pubkey_t const * owner = (fd_pubkey_t const *)p;
      if( FD_UNLIKELY( fd_pubkey_eq( owner, &fd_solana_native_loader_id ) || fd_executor_pubkey_is_bpf_loader( owner ) ) ) {
        ulong j = __atomic_fetch_add( &f->exe_cnt, 1UL, __ATOMIC_RELAXED );
        if( FD_UNLIKELY( j>=FISSION_EXE_MAX ) ) FD_VOLATILE( f->ruled_out ) = 1;
        else f->exe[ j ] = r;
      }
      if( FD_UNLIKELY( fd_pack_tip_is_tip_account( fd_type_pun_const( key ) ) ) ) {
        ulong j = __atomic_fetch_add( &f->tip_cnt, 1UL, __ATOMIC_RELAXED );
        if( FD_UNLIKELY( j>=sizeof(f->tip)/sizeof(fd_pubkey_t) ) ) FD_VOLATILE( f->ruled_out ) = 1;
        else { f->tip[ j ] = *key; f->tip_owner[ j ] = *owner; }
      }
      /* The runtime keeps track of the delegations in these */
      if( FD_UNLIKELY( fd_pubkey_eq( owner, &fd_solana_stake_program_id ) || fd_pubkey_eq( owner, &fd_solana_vote_program_id ) ) ) fission_note_special( f, key );
    }
    fd_accdb_release( accdb, cnt, acc );
    if( FD_UNLIKELY( k->failed ) ) return;
  }
}

/* The library's view of the bank and of the block's accounts */
static void *
fission_snapshot( fission_t *  f,
                  fd_accdb_t * accdb ) {
  fd_bank_t *    bank = f->bank;
  fd_runtime_t * rt   = fd_exec_wave_pool_worker_runtime( f->pool, 0U );
  void *         snap = f->lib.snap_new( f->store, bank->f.slot, 0UL );
  if( FD_UNLIKELY( !snap ) ) return NULL;

  fd_sol_sysvar_clock_t clock[ 1 ];
  fd_rent_t const *           rent  = &bank->f.rent;
  fd_epoch_schedule_t const * sched = &bank->f.epoch_schedule;
  int bad = !fd_sysvar_cache_clock_read( rt->sysvar_cache, clock );
  if( FD_LIKELY( !bad ) ) {
    sim_clock_t          c = { clock->slot, clock->epoch_start_timestamp, clock->epoch, clock->leader_schedule_epoch, clock->unix_timestamp };
    sim_rent_t           r = { rent->lamports_per_uint8_year, rent->exemption_threshold, rent->burn_percent };
    sim_epoch_schedule_t s = { sched->slots_per_epoch, sched->leader_schedule_slot_offset, sched->warmup, sched->first_normal_epoch, sched->first_normal_slot };
    bad = f->lib.snap_clock( snap, &c ) || f->lib.snap_rent( snap, &r ) || f->lib.snap_schedule( snap, &s );
  }

  /* A sysvar that programs ask for by system call is read from its
     account */
  fd_pubkey_t const * const sysvar[] = { &fd_sysvar_last_restart_slot_id, &fd_sysvar_epoch_rewards_id };
  for( ulong i=0UL; i<sizeof(sysvar)/sizeof(sysvar[0]) && !bad; i++ ) {
    fd_acc_t   acc = fd_accdb_read_one( accdb, bank->accdb_fork_id, sysvar[ i ]->uc );
    sim_acct_t a   = { sysvar[ i ]->uc, acc.owner, acc.lamports, acc.data, acc.data_len, ULONG_MAX, 0 };
    if( acc.lamports ) bad = f->lib.snap_add_accounts( snap, &a, 1UL, 0 );
    fd_accdb_unread_one( accdb, &acc );
  }

  /* The accounts, in one piece.  Their data stays in the arenas. */
  ulong cnt = 0UL;
  for( uint w=0U; w<f->worker_cnt; w++ ) cnt += f->worker[ w ].claimed_cnt;
  sim_acct_t * a = malloc( cnt*sizeof(sim_acct_t) );
  ulong        n = 0UL;
  for( uint w=0U; w<f->worker_cnt && a; w++ ) for( ulong c=0UL; c<f->worker[ w ].claimed_cnt; c++ ) {
    sim_acct_t const * r = &f->rec[ f->worker[ w ].claimed[ c ] ];
    if( r->lamports ) a[ n++ ] = *r;
  }
  bad = bad || !a || f->lib.snap_add_accounts( snap, a, n, 1 );
  free( a );
  if( FD_UNLIKELY( bad ) ) { f->lib.snap_free( snap ); return NULL; }
  return snap;
}

/* Looks for the compiled program of account r, which belongs to a
   loader.  Returns 0 if the library cannot run it.  Otherwise *out is
   its entry, or NULL if the account is not a program or one of the two
   builtins that the library knows. */
static int
fission_program_of( fission_t *             f,
                    fd_accdb_t *            accdb,
                    sim_acct_t const *      r,
                    fission_image_t const * r_image,
                    fission_prog_t * *      out ) {
  fd_bank_t *         bank  = f->bank;
  fd_pubkey_t const * key   = (fd_pubkey_t const *)r->pubkey;
  fd_pubkey_t const * owner = (fd_pubkey_t const *)r->owner;
  uchar const *       elf    = NULL;
  ulong               elf_sz = 0UL;
  fd_acc_t            pd[ 1 ];
  int                 has_pd = 0;
  fission_image_t     image  = *r_image;
  *out = NULL;
  if( fd_pubkey_eq( owner, &fd_solana_native_loader_id ) ) {
    return fd_pubkey_eq( key, &fd_solana_system_program_id ) || fd_pubkey_eq( key, &fd_solana_compute_budget_program_id );
  }
  if( fd_pubkey_eq( owner, &fd_solana_bpf_loader_program_id ) ) {
    if( !r->executable ) return 1;
    elf = r->data; elf_sz = r->data_len;
  } else if( fd_pubkey_eq( owner, &fd_solana_bpf_loader_upgradeable_program_id ) ) {
    fd_bpf_state_t st[ 1 ];
    if( fd_bpf_loader_program_get_state2( r->data, r->data_len, st ) || st->discriminant!=FD_BPF_STATE_PROGRAM ) return 1;
    /* A program that this block has upgraded, extended or closed is not
       executable for the rest of the slot: the runtime fails every call
       of it (fd_bpf_loader_program_execute).  The parent's version still
       has the code that kept paths were recorded from, so transactions
       that name the program are left to the runtime.  Without a parent
       the version read below is the block's own, and its slot says it. */
    fd_pubkey_t const * pd_key   = &st->inner.program.programdata_address;
    int                 pd_write = 0;
    ulong               own_len, own_lamports;
    if( FD_LIKELY( bank->parent_accdb_fork_id.val!=bank->accdb_fork_id.val ) ) {
      fd_accdb_probe_pd_this_fork( accdb, bank->accdb_fork_id, pd_key->uc, &pd_write, &own_len, &own_lamports );
    }
    if( FD_UNLIKELY( pd_write ) ) return 0;
    /* As of the parent, like the runtime.  Not visible yet if it was
       deployed in this slot. */
    *pd    = fd_accdb_read_one( accdb, bank->parent_accdb_fork_id, pd_key->uc );
    has_pd = 1;
    image.known = fd_accdb_acc_version( accdb, pd, &image.line, &image.seq );
    if( FD_LIKELY( pd->lamports && pd->data_len>=PROGRAMDATA_METADATA_SIZE && !fd_bpf_loader_program_get_state2( pd->data, pd->data_len, st ) &&
                   st->discriminant==FD_BPF_STATE_PROGRAM_DATA && st->inner.program_data.slot<bank->f.slot ) ) {
      elf = pd->data+PROGRAMDATA_METADATA_SIZE; elf_sz = pd->data_len-PROGRAMDATA_METADATA_SIZE;
    }
  }
  if( FD_LIKELY( elf ) ) *out = fission_prog_query( f, key, elf, elf_sz, &image );
  if( has_pd ) fd_accdb_unread_one( accdb, pd );
  return !!*out;
}

/* Finds the program for the i-th account that belongs to a loader.  One
   the library cannot run is special. */
static void
fission_find_program( fission_t *  f,
                      fd_accdb_t * accdb,
                      ulong        i ) {
  sim_acct_t const * r = f->exe[ i ];
  fission_image_t image = {0};
  if( FD_UNLIKELY( !fission_program_of( f, accdb, r, &image, &f->exe_prog[ i ] ) ) ) fission_note_special( f, (fd_pubkey_t const *)r->pubkey );
}

/* Builds the snapshot on one worker while the others look for the
   programs. */
static void
fission_snapshot_work( fission_t * f,
                       uint        w ) {
  fd_accdb_t * accdb = fission_rt( f, w )->accdb;
  for(;;) {
    ulong item = fission_take( f, 1UL );
    if(      !item            ) f->snap = fission_snapshot( f, accdb );
    else if( item<=f->exe_cnt ) fission_find_program( f, accdb, item-1UL );
    else                        return;
  }
}

/* Enters the programs in the snapshot.  Returns 0 if one is still being
   compiled. */
static int
fission_enter_programs( fission_t * f ) {
  if( FD_UNLIKELY( g_fission_sync ) ) {
    pthread_mutex_lock( &f->lock );
    for(;;) {
      int queued = 0;
      for( ulong i=0UL; i<f->prog_cnt; i++ ) queued |= f->prog[ i ].state==FISSION_PROG_QUEUED;
      if( !queued ) break;
      pthread_cond_wait( &f->cv, &f->lock );
    }
    pthread_mutex_unlock( &f->lock );
  }
  int ready = 1;
  for( ulong i=0UL; i<f->exe_cnt; i++ ) {
    fission_prog_t *    p   = f->exe_prog[ i ];
    fd_pubkey_t const * key = (fd_pubkey_t const *)f->exe[ i ]->pubkey;
    if( !p ) continue;
    /* The entry may have gone to another program since */
    int state = fd_pubkey_eq( &p->key, key ) ? __atomic_load_n( &p->state, __ATOMIC_ACQUIRE ) : FISSION_PROG_BAD;
    if(      FD_LIKELY  ( state==FISSION_PROG_READY  ) ) { if( FD_UNLIKELY( f->lib.snap_add_program( f->snap, key->uc, p->prog ) ) ) fission_note_special( f, key ); }
    else if( FD_UNLIKELY( state==FISSION_PROG_QUEUED ) ) ready = 0;
    else                                                 fission_note_special( f, key );
  }
  return ready;
}

/* Finds transactions that deal with a special account, or that could
   take lamports out of a tip account. */
static void
fission_special_work( fission_t * f,
                      uint        w ) {
  (void)w;
  for(;;) {
    ulong t0 = fission_take( f, FISSION_TX_CHUNK );
    if( t0>=f->txn_cnt ) return;
    for( ulong t=t0; t<fd_ulong_min( t0+FISSION_TX_CHUNK, f->txn_cnt ); t++ ) {
      fd_exec_wave_txn_t const * m = &f->meta[ t ];
      for( ulong j=0UL; j<m->acct_cnt && !f->full[ t ]; j++ ) {
        for( ulong s=0UL; s<f->special_cnt; s++ ) if( FD_UNLIKELY( fd_pubkey_eq( &m->keys[ j ], &f->special[ s ] ) ) ) f->full[ t ] = 1;
        /* Only its owner can lower the balance of an account */
        for( ulong s=0UL; s<f->tip_cnt; s++ ) if( FD_UNLIKELY( fd_pubkey_eq( &m->keys[ j ], &f->tip_owner[ s ] ) ) ) {
          if( !fd_pubkey_eq( &f->tip_owner[ s ], &fd_solana_system_program_id ) ) f->full[ t ] = 1;
        }
      }
    }
  }
}

/* ============================================================================
 * During: transactions executed by the runtime
 * ============================================================================ */

/* Hands the transaction shared account s through the speculative
   binding instead of accdb. */
static void
fission_stage( fission_worker_t * k,
               uint               s,
               sim_acct_t const * a ) {
  uchar *    buf = k->priv+(ulong)s*FISSION_PRIV_SZ;
  ulong      sz  = a->lamports ? a->data_len : 0UL;
  fd_acc_t * acc = &k->staged[ s ];
  if( sz ) memcpy( buf, a->data, sz );
  if( k->priv_dirty[ s ]>sz ) memset( buf+sz, 0, k->priv_dirty[ s ]-sz );
  k->priv_dirty[ s ] = sz;

  memset( acc, 0, sizeof(fd_acc_t) );
  memcpy( acc->pubkey, a->pubkey, 32UL );
  if( a->lamports ) {
    memcpy( acc->owner,       a->owner, 32UL );
    memcpy( acc->prior_owner, a->owner, 32UL );
    acc->lamports   = acc->prior_lamports   = a->lamports;
    acc->executable = acc->prior_executable = !!a->executable;
    acc->data_len   = acc->prior_data_len   = sz;
    acc->prior_data = (uchar *)(ulong)a->data;
  }
  acc->data      = buf;
  acc->_writable = 1;

  k->bind.acct[ s ].staged      = acc;
  k->bind.acct[ s ].idx_in_txn  = -1;
  k->bind.acct[ s ].lamports_lo = acc->lamports;
  memcpy( k->bind.acct[ s ].key.uc, a->pubkey, 32UL );
}

static void
fission_post( sim_post_t *  p,
              uchar const * pubkey,
              uchar const * owner,
              ulong         lamports,
              int           executable,
              uchar const * data,
              ulong         data_len ) {
  memset( p, 0, sizeof(sim_post_t) );
  memcpy( p->pubkey, pubkey, 32UL );
  p->rent_epoch = ULONG_MAX;
  if( !lamports ) return;
  p->exists     = 1;
  p->lamports   = lamports;
  p->executable = (uchar)!!executable;
  p->data_len   = data_len;
  p->data       = (uchar *)(ulong)data;
  memcpy( p->owner, owner, 32UL );
}

/* The library's execute callback: transaction t on the given state of
   the shared accounts, by the runtime. */
static int
fission_execute( void *             user,
                 uint               w,
                 size_t             t,
                 sim_acct_t const * state,
                 size_t             n_state,
                 fission_run_t *    run ) {
  fission_t *                f    = user;
  fission_worker_t *         k    = &f->worker[ w ];
  fd_runtime_t *             rt   = fission_rt( f, w );
  fd_txn_out_t *             out  = fission_out( f, w );
  fd_exec_wave_txn_t const * m    = &f->meta[ t ];
  fd_txn_p_t const *         tp   = &f->txns[ t ];
  fd_txn_t const *           txn  = TXN( tp );

  if( f->reducing && FD_UNLIKELY( ++f->full_cnt>f->full_max ) ) return -1;
  if( FD_UNLIKELY( n_state>FD_EXEC_SPEC_BIND_MAX ) ) return -1;

  if( f->pool ) rt->log.log_collector = fd_exec_wave_pool_worker_log( f->pool, w );
  rt->log.enable_log_collector = 0;
  rt->log.enable_vm_tracing    = 0;
  rt->log.tracing_mem          = NULL;
  rt->log.dumping_mem          = NULL;
  rt->log.capture_ctx          = NULL;
  rt->log.dump_proto_ctx       = NULL;
  rt->log.txn_dump_ctx         = NULL;
  rt->fuzz.enabled             = 1;
  rt->fuzz.reclaim_accounts    = 1;

  for( uint s=0U; s<(uint)n_state; s++ ) fission_stage( k, s, &state[ s ] );
  k->bind.cnt              = (uint)n_state;
  k->bind.bound_cnt        = 0U;
  k->bind.vm_only          = 0;
  k->bind.instr_token_kind = FD_EXEC_TOKEN_KIND_NONE;

  fd_txn_in_t txn_in = {
    .txn           = tp,
    .index_in_slot = t,
    .resolved_alt  = txn->addr_table_adtl_cnt ? &m->keys[ txn->acct_addr_cnt ] : NULL,
    .bundle        = { .is_bundle = 0 },
  };
  out->err.is_committable = 1;
  fd_exec_spec_tls_bind = &k->bind;
  fd_runtime_prepare_and_execute_txn( rt, f->bank, &txn_in, out );
  fd_exec_spec_tls_bind = NULL;
  for( uint s=0U; s<(uint)n_state; s++ ) k->priv_dirty[ s ] = fd_ulong_max( k->priv_dirty[ s ], k->staged[ s ].data_len );

  int   err       = out->err.txn_err;
  ulong nonce_idx = out->accounts.nonce_idx_in_txn;
  int   ok        = out->err.is_committable;
  ulong o_idx     = __atomic_fetch_add( &f->outcome_cnt, 1UL, __ATOMIC_RELAXED );
  ok &= o_idx<f->outcome_cap;
  if( FD_LIKELY( ok && !err ) ) {
    for( ulong j=0UL; j<out->accounts.cnt; j++ ) ok &= !out->accounts.stake_update[ j ] && !out->accounts.vote_update[ j ];
  }
  if( FD_LIKELY( ok ) ) {
    fission_outcome_t * o = &f->outcome[ o_idx ];
    *o = (fission_outcome_t){
      .txn_err       = err,
      .exec_err      = out->err.exec_err,
      .exec_err_idx  = out->err.exec_err_idx,
      .custom_err    = err ? out->err.custom_err : 0U,
      .is_noop       = (uchar)!!out->err.is_noop,
      .has_nonce     = nonce_idx!=ULONG_MAX,
      .executed      = !out->err.is_noop && !out->err.is_fees_only,
      .lookup_cnt    = txn->addr_table_lookup_cnt,
      .loaded_sz     = out->details.loaded_accounts_data_size,
      .execution_fee = out->details.execution_fee,
      .priority_fee  = out->details.priority_fee,
      .tips          = err ? 0UL : out->details.tips,
    };
    run->tag            = (uint)o_idx;
    run->units_consumed = out->details.compute_budget.compute_unit_limit-out->details.compute_budget.compute_meter;
    run->fee_lamports   = o->execution_fee+o->priority_fee;
    if( err ) {
      int custom = err==FD_RUNTIME_TXN_ERR_INSTRUCTION_ERROR && out->err.exec_err==FD_EXECUTOR_INSTR_ERR_CUSTOM_ERR;
      run->err.kind        = custom ? SIM_ERR_CUSTOM : SIM_ERR_OTHER;
      run->err.ix_index    = custom ? out->err.exec_err_idx : 0U;
      run->err.custom_code = custom ? out->err.custom_err   : 0U;
    }

    /* The accounts it may write, in the library's order, as
       fd_runtime_commit_txn would leave them */
    uint n = 0U;
    for( int signer=1; signer>=0; signer-- ) for( ulong j=0UL; j<out->accounts.cnt; j++ ) {
      if( !m->is_writable[ j ] || (j<txn->signature_cnt)!=signer ) continue;
      uint             p_idx = n++;
      sim_post_t *     p     = &run->post[ p_idx ];
      uchar const *    key   = m->keys[ j ].uc;
      fd_acc_t const * acc   = out->accounts.account[ j ];
      ulong            was;
      if( FD_UNLIKELY( !acc ) ) { /* not even loaded */
        sim_acct_t const * a = NULL;
        for( ulong s=0UL; s<n_state && !a; s++ ) if( !memcmp( state[ s ].pubkey, key, 32UL ) ) a = &state[ s ];
        if( !a ) a = f->in_chain ? fission_chain_find( f, &m->keys[ j ] ) : fission_find( f, &m->keys[ j ] );
        if( FD_UNLIKELY( !a ) ) { ok = 0; break; }
        if( f->in_chain ) (void)fission_chain_note_unchanged( f, p_idx, 1 );
        fission_post( p, key, a->owner, a->lamports, a->executable, a->data, a->data_len );
        continue;
      }
      was = acc->prior_data ? acc->prior_lamports : 0UL;
      if( !err ) {
        fission_post( p, key, acc->owner, acc->lamports, acc->executable, acc->data, acc->data_len );
      } else if( !out->err.is_noop && j==nonce_idx ) {
        fission_post( p, key, acc->prior_owner, j==FD_FEE_PAYER_TXN_IDX ? out->accounts.fee_payer_rollback_lamports : was,
                      acc->prior_executable, out->accounts.nonce_rollback_data, out->accounts.nonce_rollback_data_len );
      } else if( !out->err.is_noop && j==FD_FEE_PAYER_TXN_IDX ) {
        fission_post( p, key, acc->prior_owner, out->accounts.fee_payer_rollback_lamports, acc->prior_executable, acc->prior_data, acc->prior_data_len );
      } else {
        fission_post( p, key, acc->prior_owner, was, acc->prior_executable, acc->prior_data, acc->prior_data_len );
      }
      if( FD_UNLIKELY( f->tip_cnt && fd_pack_tip_is_tip_account( fd_type_pun_const( key ) ) ) ) o->tip_delta += (long)p->lamports-(long)was;
      int unchanged = 0;
      if( f->in_chain && out->accounts.account_acquired[ j ] ) {
        ulong lam = p->exists ? p->lamports : 0UL;
        unchanged = lam==was && ( !lam || ( p->data_len==acc->prior_data_len && !p->executable==!acc->prior_executable &&
                                            !memcmp( p->owner, acc->prior_owner, 32UL ) &&
                                            ( !p->data_len || p->data==acc->prior_data || !memcmp( p->data, acc->prior_data, p->data_len ) ) ) );
      }
      int skip_copy = f->in_chain ? fission_chain_note_unchanged( f, p_idx, unchanged ) : 0;
      /* accdb takes back its buffers below */
      if( p->exists && p->data_len && out->accounts.account_acquired[ j ] && !skip_copy ) {
        uchar * copy = fission_alloc( &k->arena, 8UL, p->data_len );
        if( FD_UNLIKELY( !copy ) ) { ok = 0; break; }
        memcpy( copy, p->data, p->data_len );
        p->data = copy;
      }
    }
    run->n_post = n;
    if( FD_UNLIKELY( f->witness_post && f->reducing && ok ) ) {
      /* A full fallback can include staged hot accounts whose buffers
         the next execution reuses. Retain just this result's writes. */
      sim_post_t * saved = fission_alloc( &k->arena, 8UL, n*sizeof(sim_post_t) );
      if( saved ) {
        memcpy( saved, run->post, n*sizeof(sim_post_t) );
        for( uint i=0U; i<n; i++ ) {
          if( !saved[i].exists || !saved[i].data_len ) continue;
          uchar * bytes = fission_alloc( &k->arena, 8UL, saved[i].data_len );
          if( !bytes ) { saved = NULL; break; }
          memcpy( bytes, saved[i].data, saved[i].data_len );
          saved[i].data = bytes;
        }
        f->witness_post[o_idx] = saved;
      }
    }
  }

  if( out->accounts.is_setup ) {
    fd_accdb_release_ab( rt->accdb, rt->accounts.account_cnt, rt->accounts.account, rt->accounts.executable_cnt, rt->accounts.executable );
  }
  rt->accounts.account_cnt    = 0UL;
  rt->accounts.executable_cnt = 0UL;
  out->accounts.is_setup      = 0;
  if( FD_UNLIKELY( !ok && g_fission_report ) ) {
    fprintf( stderr, "fission slot %lu txn %lu rules out the block: committable %d err %d outcomes %lu\n", f->bank->f.slot, t, out->err.is_committable, err, o_idx );
  }
  return ok ? 0 : -1;
}

/* ============================================================================
 * After: the whole block at once
 * ============================================================================ */

static inline int
chain_chunk_exact( ulong len ) {
  return len<=(64UL<<fd_wavestate_chunk_shift( len ));
}

static void
fission_store_accounts( fission_t *          f,
                        fd_accdb_t *         accdb,
                        sim_acct_t const * * a,
                        ulong const *        chunks,
                        ulong                cnt ) {
  fd_bank_t *   bank = f->bank;
  uchar const * pk[ FISSION_STORE_MAX ];
  int           wr[ FISSION_STORE_MAX ];
  fd_acc_t      acc[ FISSION_STORE_MAX ];
  for( ulong i=0UL; i<cnt; i++ ) { pk[ i ] = a[ i ]->pubkey; wr[ i ] = 1; }
  fd_accdb_found_t found[ FISSION_STORE_MAX ];
  fd_accdb_find      ( accdb, bank->accdb_fork_id, cnt, pk, found );
  fd_accdb_acquire_ab( accdb, bank->accdb_fork_id, cnt, pk, wr, found, acc, 0UL, NULL, NULL, NULL );
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_acc_t *          c   = &acc[ i ];
    fd_pubkey_t const * key = (fd_pubkey_t const *)pk[ i ];
    if( f->pool ) fd_exec_wave_pool_record_prestate( f->pool, key, c );
    if( fd_exec_gpu_lthash_active( bank ) ) {
      fd_exec_gpu_lthash_record_pre( bank, key->uc, c->prior_owner, c->prior_data ? c->prior_lamports : 0UL, c->prior_executable, c->prior_data, c->prior_data_len );
    }
    c->lamports = a[ i ]->lamports;
    if( FD_LIKELY( c->lamports ) ) {
      memcpy( c->owner, a[ i ]->owner, 32UL );
      c->executable = a[ i ]->executable;
      if( chunks && chunks[ i ]!=ULONG_MAX && c->prior_data_len==a[ i ]->data_len && chain_chunk_exact( c->prior_data_len ) ) {
        /* Copy only the chunks that the chain wrote to and that are
           other than before.  The map is for the release and for
           WaveState, where a chunk too many can make an early result
           stale. */
        uint shift = fd_wavestate_chunk_shift( c->prior_data_len );
        c->_dirty_shift = shift;
        memset( c->_dirty, 0, sizeof(c->_dirty) );
        for( ulong m=chunks[ i ]; m; m&=m-1UL ) {
          ulong off = (ulong)fd_ulong_find_lsb( m )<<shift;
          ulong sz  = fd_ulong_min( 1UL<<shift, c->prior_data_len-off );
          if( FD_LIKELY( c->prior_data ) && !memcmp( c->prior_data+off, a[ i ]->data+off, sz ) ) continue;
          fd_accdb_acc_own_range( c, off, sz );
          memcpy( c->data+off, a[ i ]->data+off, sz );
        }
      } else fd_accdb_acc_replace_data( c, a[ i ]->data, a[ i ]->data_len );
    } else {
      memset( c->owner, 0, 32UL );
      c->executable = 0;
      fd_accdb_acc_replace_data( c, NULL, 0UL );
    }
    c->commit = 1;
  }
  fd_accdb_release_ab( accdb, cnt, acc, 0UL, NULL );
}

/* Settles transaction t, of which the runtime said o or, unless full,
   said it of another one on the same path: holds what the library says
   against the transaction's own limits, and adds up what the bank and
   the cost tracker want to know.  Changes neither.  Returns 0 if the
   transaction cannot have taken the path. */
static int
fission_settle_txn( fission_t *               f,
                    fission_worker_t *        k,
                    fd_txn_out_t *            out,
                    ulong                     t,
                    fission_outcome_t const * o,
                    int                       full,
                    ulong                     units,
                    ulong                     fee,
                    int                       ok,
                    ulong *                   _cost ) {
  fission_txn_t const * x  = &f->tx[ t ];
  fd_txn_in_t           in = { .txn = &f->txns[ t ], .index_in_slot = t };
  ulong execution_fee = x->execution_fee;
  ulong priority_fee  = x->priority_fee;
  ulong loaded_sz     = o->loaded_sz;
  if( FD_LIKELY( !full ) ) {
    /* The runtime looked at one transaction of this path.  The others
       name accounts of the same sizes, but not necessarily through as
       many lookup tables. */
    loaded_sz += FD_ADDRESS_LOOKUP_TABLE_BASE_SIZE*(ulong)TXN( in.txn )->addr_table_lookup_cnt;
    loaded_sz -= FD_ADDRESS_LOOKUP_TABLE_BASE_SIZE*(ulong)o->lookup_cnt;
    /* nor through accounts that no instruction but a nonce's names */
    loaded_sz += x->named_sz-o->named_sz;
    if( FD_UNLIKELY( !o->executed || units>x->cu_limit || loaded_sz>x->loaded_limit || fee!=execution_fee+priority_fee || (!o->txn_err)!=ok ) ) return 0;
  } else {
    execution_fee = o->execution_fee;
    priority_fee  = o->priority_fee;
    k->tips      += o->tips;
    k->tip_delta += o->tip_delta;
  }

  f->summaries[ t ] = (fd_exec_wave_tx_summary_t){
    .res         = o->txn_err,
    .exec_err    = o->exec_err,
    .custom_err  = o->custom_err,
    .cu_used     = units,
    .committable = 1,
  };
  k->totals.txn_cnt++;
  k->totals.failed_cnt     += (ulong)!!o->txn_err;
  k->totals.signature_cnt  += TXN( in.txn )->signature_cnt;
  k->totals.execution_fees += execution_fee;
  k->totals.priority_fees  += priority_fee;
  k->totals.compute_units  += units;

  out->details.compute_budget.compute_unit_limit = units;
  out->details.compute_budget.compute_meter      = 0UL;
  out->details.loaded_accounts_data_size         = loaded_sz;
  fd_cost_tracker_calculate_cost( f->bank, &in, out );
  *_cost = fd_cost_tracker_cost_sum( &out->details.txn_cost );
  if( f->tile_result ) {
    fd_usage_cost_details_t const * tc = &out->details.txn_cost.transaction;
    f->tile_result[ t ] = (fd_exec_fission_txn_result_t){
      .txn_err       = o->txn_err,
      .is_noop       = o->is_noop,
      .is_fees_only  = !o->is_noop && !o->executed,
      .cost          = (uint)( tc->signature_cost+tc->write_lock_cost+tc->data_bytes_cost+tc->programs_execution_cost+tc->loaded_accounts_data_size_cost ),
      .execution_fee = execution_fee,
      .priority_fee  = priority_fee,
      .tips          = full ? o->tips : 0UL,
      .units         = units,
      .exec_err      = o->exec_err,
      .exec_err_idx  = o->exec_err_idx,
      .custom_err    = o->custom_err,
    };
  }
  k->block_cost   += *_cost;
  k->allocated_sz += out->details.txn_cost.transaction.allocated_accounts_data_size;
  return 1;
}

static void
fission_settle_work( fission_t * f,
                     uint        w ) {
  fission_worker_t * k   = &f->worker[ w ];
  fd_txn_out_t *     out = fission_out( f, w );
  /* Most accounts are where the last transaction had them.  Their costs
     are added up here before they go to the shared sum. */
  fd_exec_wave_txn_t const * prev = NULL;
  ulong                      slot[ FD_TXN_ACCT_ADDR_MAX ];
  ulong                      sum [ FD_TXN_ACCT_ADDR_MAX ];
  for( ulong j=0UL; j<FD_TXN_ACCT_ADDR_MAX; j++ ) { slot[ j ] = ULONG_MAX; sum[ j ] = 0UL; }
  for(;;) {
    ulong t0 = fission_take( f, FISSION_TX_CHUNK );
    if( t0>=f->txn_cnt || FD_VOLATILE_CONST( f->ruled_out ) ) break;
    for( ulong t=t0; t<fd_ulong_min( t0+FISSION_TX_CHUNK, f->txn_cnt ); t++ ) {
      fission_result_t const *   r = &f->result[ t ];
      fission_outcome_t const *  o = &f->outcome[ r->tag ];
      fd_exec_wave_txn_t const * m = &f->meta[ t ];
      ulong                      cost;
      if( FD_UNLIKELY( !fission_settle_txn( f, k, out, t, o, r->how==FISSION_HOW_FULL, r->units_consumed, r->fee_lamports, r->err.kind==SIM_OK, &cost ) ) ) {
        FD_VOLATILE( f->ruled_out ) = 1;
        return;
      }
      for( ulong j=0UL; j<m->acct_cnt; j++ ) {
        int stays = prev && j<prev->acct_cnt && slot[ j ]!=ULONG_MAX && fd_pubkey_eq( &prev->keys[ j ], &m->keys[ j ] );
        if( !( stays && m->is_writable[ j ] ) ) {
          if( sum[ j ] ) FD_ATOMIC_FETCH_AND_ADD( &f->cost[ slot[ j ] ], sum[ j ] );
          slot[ j ] = m->is_writable[ j ] ? fission_slot( f, &m->keys[ j ] ) : ULONG_MAX;
          sum [ j ] = 0UL;
        }
        if( m->is_writable[ j ] ) sum[ j ] += cost;
      }
      prev = m;
    }
  }
  for( ulong j=0UL; j<FD_TXN_ACCT_ADDR_MAX; j++ ) if( sum[ j ] ) FD_ATOMIC_FETCH_AND_ADD( &f->cost[ slot[ j ] ], sum[ j ] );
}

static inline fd_cost_tracker_t *
fission_cost_tracker( fd_bank_t * bank ) {
  return fd_cost_tracker_store_peek( fd_bank_cost_tracker( bank ), bank->cost_tracker_fork_id );
}

/* Writes what the block changed.  The caller's worker, which is sure to
   be here, also enters the costs: accdb takes accounts from one worker
   about as fast as from several. */
static void
fission_commit_work( fission_t * f,
                     uint        w ) {
  fd_runtime_t * rt    = fission_rt( f, w );
  ulong const    total = f->changed_cnt+( rt->status_cache ? f->txn_cnt : 0UL );
  if( !w ) fd_cost_tracker_add_costs( fission_cost_tracker( f->bank ), f->cost_key, f->cost_sum, f->cost_cnt, f->cost_all, f->alloc_all );

  sim_acct_t const * batch[ FISSION_STORE_MAX ];
  ulong              batch_cnt = 0UL;
  for(;;) {
    ulong at = fission_take( f, FISSION_TX_CHUNK );
    if( at>=total ) break;
    for( ulong i=at; i<fd_ulong_min( at+FISSION_TX_CHUNK, total ); i++ ) {
      if( FD_UNLIKELY( i>=f->changed_cnt ) ) {
        /* Like the runtime, which leaves out those with a nonce */
        ulong t = i-f->changed_cnt;
        if( FD_UNLIKELY( f->outcome[ f->result[ t ].tag ].has_nonce ) ) continue;
        fd_txn_p_t const *    tp = &f->txns[ t ];
        fission_txn_t const * x  = &f->tx[ t ];
        fd_hash_t             computed;
        fd_hash_t const *     msg_hash = &x->msg_hash;
        if( FD_UNLIKELY( !x->msg_hash_valid ) ) {
          fd_txn_in_t in = { .txn = tp, .index_in_slot = t };
          fd_executor_txn_msg_hash( &in, &computed );
          msg_hash = &computed;
        }
        fd_txncache_insert( rt->status_cache, f->bank->txncache_fork_id, tp->payload+TXN( tp )->recent_blockhash_off, msg_hash->uc );
        continue;
      }
      sim_acct_t const * a   = &f->changed[ i ];
      sim_acct_t const * was = fission_find( f, (fd_pubkey_t const *)a->pubkey );
      if( was && a->lamports==was->lamports &&
          ( !a->lamports || ( a->data_len==was->data_len && !a->executable==!was->executable && !memcmp( a->owner, was->owner, 32UL ) &&
                              ( !a->data_len || !memcmp( a->data, was->data, a->data_len ) ) ) ) ) continue;
      batch[ batch_cnt++ ] = a;
      if( batch_cnt==FISSION_STORE_MAX ) { fission_store_accounts( f, rt->accdb, batch, NULL, batch_cnt ); batch_cnt = 0UL; }
    }
  }
  if( batch_cnt ) fission_store_accounts( f, rt->accdb, batch, NULL, batch_cnt );
}

static void
fission_serve_main( void * _f,
                    uint   w ) {
  fission_t * f = _f;
  f->lib.serve( f->engine, w );
}

/* The library's three phases.  Returns 0 or the reason to decline. */
static int
fission_run( fission_t * f ) {
  int rc = -1;
  f->lib.open( f->engine );
  fd_exec_wave_pool_wake_spec( f->pool, fission_serve_main, f );
  int bound = !f->lib.rebind( f->engine, f->snap, f->sim_tx, f->txn_cnt );
  int why   = FD_EXEC_FISSION_DECLINE_ENGINE;
  if( FD_LIKELY( bound && !f->lib.set_full( f->engine, f->full ) && !f->lib.extract( f->engine ) ) ) {
    fission_stats_t st[ 1 ];
    f->lib.stats( f->engine, st );
    ulong lone = 0UL;
    for( ulong b=0UL; b<FISSION_BAIL_CNT; b++ ) lone += st->n_bail[ b ];
    if( FD_UNLIKELY( lone>f->full_max ) ) {
      why = FD_EXEC_FISSION_DECLINE_FALLBACKS;
    } else {
      /* Each round but the last drops a path or gives a transaction to
         the runtime, so this ends */
      do {
        f->full_cnt = 0UL;
        f->reducing = 1;
        rc = f->lib.reduce( f->engine );
        f->reducing = 0;
        if( FD_UNLIKELY( rc ) ) {
          rc = -1;
          if( f->full_cnt>f->full_max ) why = FD_EXEC_FISSION_DECLINE_FALLBACKS;
          break;
        }
        rc = f->lib.post( f->engine );
      } while( rc==1 );
    }
  }
  f->lib.close( f->engine );
  fd_exec_wave_pool_join_spec( f->pool );
  if( FD_UNLIKELY( !bound ) ) { /* then it is of no more use */
    f->lib.free_( f->engine );
    f->engine = NULL;
  }
  return rc ? why+1 : 0;
}

/* How long the DAG takes for the block, and how long the engine: both
   from measurements of PumpSwap swaps, and good for no more than telling
   which is faster when it is clear. */
static inline ulong
fission_dag_ns( ulong txn_cnt,
                ulong level_cnt,
                ulong worker_cnt ) {
  return fd_ulong_max( level_cnt, txn_cnt/worker_cnt )*g_fission_hop_ns;
}

static inline ulong
fission_own_ns( ulong txn_cnt,
                ulong family_cnt,
                ulong worker_cnt ) {
  return 8000000UL + family_cnt*3000000UL/fd_ulong_min( worker_cnt, 3UL ) + txn_cnt*(500UL + 5000UL/worker_cnt);
}

/* Is the engine likely to beat the DAG?  Sets the number of
   transactions it may execute one after the other before it stops being
   so. */
static int
fission_worth_it( fission_t * f,
                  ulong       level_cnt ) {
  if( FD_UNLIKELY( g_fission_force ) ) { f->full_max = ULONG_MAX; return 1; }

  /* The library records paths per family: transactions of one structure
     that also agree in the shared accounts they only read.  Count them
     in a sample, and transactions with too few like them everywhere. */
  ulong   cap = fd_ulong_pow2_up( 2UL*f->txn_cnt );
  ulong * key = calloc( cap, 2UL*sizeof(ulong) );
  if( FD_UNLIKELY( !key ) ) return 0;
  ulong * cnt      = key+cap;
  ulong   lone_cnt = 0UL;
  for( ulong t=0UL; t<f->txn_cnt; t++ ) {
    if( f->full[ t ] ) { lone_cnt++; continue; }
    ulong h = f->tx[ t ].family | 1UL;
    ulong s = (h>>1) & (cap-1UL);
    while( key[ s ] && key[ s ]!=h ) s = (s+1UL) & (cap-1UL);
    key[ s ] = h;
    cnt[ s ]++;
  }
  for( ulong s=0UL; s<cap; s++ ) if( cnt[ s ]<g_fission_members ) lone_cnt += cnt[ s ];

  memset( key, 0, cap*2UL*sizeof(ulong) );
  ulong sampled = 0UL, family_cnt = 0UL;
  for( ulong i=0UL; i<FISSION_SAMPLE; i++ ) {
    ulong t = fd_ulong_hash( f->tab_seed+i )%f->txn_cnt;
    if( f->full[ t ] ) continue;
    fd_exec_wave_txn_t const * m = &f->meta[ t ];
    ulong                      h = f->tx[ t ].family;
    for( ulong j=0UL; j<m->acct_cnt; j++ ) {
      if( m->is_writable[ j ] ) continue;
      if( f->many[ fission_slot( f, &m->keys[ j ] ) ] ) h = fd_hash( h, &m->keys[ j ], sizeof(fd_pubkey_t) );
    }
    h |= 1UL;
    ulong s = (h>>1) & (cap-1UL);
    while( key[ s ] && key[ s ]!=h ) s = (s+1UL) & (cap-1UL);
    if( !key[ s ] ) { key[ s ] = h; family_cnt++; }
    sampled++;
  }
  free( key );
  if( family_cnt>sampled/4UL ) family_cnt *= 2UL; /* there are more than the sample has shown */

  ulong dag_ns = fission_dag_ns( f->txn_cnt, level_cnt, f->worker_cnt );
  ulong own_ns = fission_own_ns( f->txn_cnt, family_cnt, f->worker_cnt );
  f->full_max = dag_ns>own_ns ? (dag_ns-own_ns)/g_fission_hop_ns : 0UL;
  return lone_cnt<f->full_max;
}

/* The batch engine commits all transactions at once. Replay only the
   selected reducer operations into a private arena, using the existing
   full runs for fallback writes. The first n_hot changes are in arena
   order. Each hot slot holds lamports then 8-aligned account data.
   Check the complete final image before accepting any of these rows. */
static int
fission_witness( fission_t * f, ulong hot_cnt ) {
  if( !f->lib.arena || !f->lib.digests || !f->lib.outs || !f->lib.eval || !f->witness_post ) return 0;
  ulong digest_cnt, sz;
  fission_digest_t const * digests = f->lib.digests( f->engine, &digest_cnt );
  fission_out_t const * outs = f->lib.outs( f->engine );
  (void)f->lib.arena( f->engine, &sz );
  if( !digests || !outs || hot_cnt>f->changed_cnt ) return 0;
  uchar * arena = calloc( 1UL, sz+64UL );
  ulong * off = calloc( f->tab_cap, sizeof(ulong) );
  sim_acct_t * now = calloc( f->tab_cap, sizeof(sim_acct_t) );
  int ok = 0;
  if( !arena || !off || !now ) goto done;
  ulong at = 0UL;
  for( ulong i=0UL; i<f->changed_cnt; i++ ) {
    sim_acct_t const * a = &f->changed[i];
    ulong j = fission_slot( f, (fd_pubkey_t const *)a->pubkey );
    if( j==ULONG_MAX ) goto done;
    if( i>=hot_cnt ) { now[j] = *a; continue; }
    sim_acct_t const * base = &f->rec[j];
    if( at+8UL+base->data_len>sz ) goto done;
    FD_STORE( ulong, arena+at, base->lamports );
    off[j] = at+8UL;
    if( base->data_len ) memcpy( arena+off[j], base->data, base->data_len );
    now[j] = *base;
    now[j].data = arena+off[j];
    at += 8UL+fd_ulong_align_up( base->data_len, 8UL );
  }
  if( at!=sz ) goto done;
  fd_accdb_t * db = fission_rt( f, 0U )->accdb;
  for( ulong i=0UL; i<f->txn_cnt; i++ ) {
    fd_exec_wave_txn_t const * meta = &f->meta[i];
    fission_result_t const * result = &f->result[i];
    fission_outcome_t const * o = &f->outcome[result->tag];
    int full = result->how==FISSION_HOW_FULL;
    sim_post_t const * saved = f->witness_post[result->tag];
    if( !full ) {
      ulong words[64];
      if( outs[i].taken>=digest_cnt || !f->lib.eval( f->engine, digests+outs[i].taken, arena, words ) ) goto done;
    }
    ulong post_idx = 0UL;
    for( ulong a=0UL; a<meta->acct_cnt; a++ ) {
      if( !meta->is_writable[a] ) continue;
      ulong j = fission_slot( f, &meta->keys[a] );
      if( j==ULONG_MAX || !now[j].pubkey ) goto done;
      sim_post_t const * p = saved ? &saved[post_idx] : NULL;
      post_idx++;
      if( !off[j] ) continue; /* a private account has only one writer */
      if( full && p ) {
        if( memcmp( p->pubkey, meta->keys[a].uc, 32UL ) ) goto done;
        now[j].lamports = p->exists ? p->lamports : 0UL;
        now[j].owner = p->owner;
        now[j].executable = p->executable;
        now[j].data_len = p->exists ? p->data_len : 0UL;
        now[j].data = p->data;
        FD_STORE( ulong, arena+off[j]-8UL, now[j].lamports );
        if( now[j].data_len==f->rec[j].data_len && now[j].data_len )
          memcpy( arena+off[j], p->data, now[j].data_len );
      } else if( full ) {
        /* A settled failure charges only the fee payer. */
        if( !o->txn_err ) goto done;
        if( !a ) {
          now[j].lamports -= result->fee_lamports;
          FD_STORE( ulong, arena+off[j]-8UL, now[j].lamports );
        }
      } else {
        now[j].lamports = FD_LOAD( ulong, arena+off[j]-8UL );
        now[j].data = arena+off[j];
      }
    }
    fd_zk_execwit_msg_t * msg = fd_zk_execwit_step( f->bank, &f->txns[i], i, -1, meta->acct_cnt,
                                                     o->txn_err, result->fee_lamports, result->units_consumed );
    if( !msg ) goto done;
    for( ulong a=0UL; a<meta->acct_cnt; a++ ) {
      int wr = meta->is_writable[a];
      sim_acct_t const * r = wr ? &now[fission_slot( f, &meta->keys[a] )] : NULL;
      fd_zk_execwit_step_account( msg, db, f->bank, meta->keys[a].uc, wr, wr,
                                  r ? r->lamports : 0UL, r ? r->owner : NULL, r ? r->executable : 0,
                                  r ? r->data : NULL, r ? r->data_len : 0UL );
    }
    fd_zk_execwit_post( msg, db, f->bank );
  }
  for( ulong i=0UL; i<hot_cnt; i++ ) {
    sim_acct_t const * a = &f->changed[i];
    sim_acct_t const * r = &now[fission_slot( f, (fd_pubkey_t const *)a->pubkey )];
    if( a->lamports!=r->lamports || (a->lamports &&
        (a->data_len!=r->data_len || !!a->executable!=!!r->executable || memcmp( a->owner, r->owner, 32UL ) ||
         (a->data_len && memcmp( a->data, r->data, a->data_len )))) ) goto done;
  }
  ok = 1;
done:
  free( now );
  free( off );
  free( arena );
  return ok;
}

int
fd_exec_fission_try_execute_block( fd_exec_wave_pool_t *       pool,
                                   fd_bank_t *                 bank,
                                   fd_txn_p_t const *          txns,
                                   ulong                       txn_cnt,
                                   fd_exec_wave_txn_t const *  txn_meta,
                                   ulong                       level_cnt,
                                   fd_exec_wave_tx_summary_t * summaries,
                                   int *                       out_all_committable ) {
  pthread_once( &g_fission_once, fission_init_once );
  int const mode = g_fission_mode;
  if( FD_LIKELY( mode==FD_EXEC_FISSION_OFF ) ) return 0;

  ulong worker_cnt = fd_exec_wave_pool_worker_cnt( pool );
  /* As many unrelated chains as the block is wide on average, each with a
     family of buys and one of sells */
  ulong family_min = 2UL*txn_cnt/fd_ulong_max( level_cnt, 1UL );
  /* Where no chain goes through half of the block there are many kinds of
     transactions to record, one after the other */
  if( !g_fission_force && 2UL*level_cnt<txn_cnt ) { g_fission_stats.declined[ FD_EXEC_FISSION_DECLINE_NO_GAIN ]++; return 0; }
  if( !g_fission_force && fission_dag_ns( txn_cnt, level_cnt, worker_cnt )<=fission_own_ns( txn_cnt, family_min, worker_cnt ) ) { g_fission_stats.declined[ FD_EXEC_FISSION_DECLINE_NO_GAIN ]++; return 0; }

  /* The account hash has to be out of band, and what follows account
     writes one by one needs the ordinary executor */
  fd_runtime_t * rt = fd_exec_wave_pool_worker_runtime( pool, 0U );
  if( FD_UNLIKELY( !fd_exec_wave_pool_oob_lthash_active( pool ) || rt->log.enable_log_collector || rt->log.capture_ctx ||
                   fd_zk_sidecar_active( bank ) || fd_bank_report_runtime_diffs( bank ) ) ) return 0;

  fission_t * f = fission_acquire( pool );
  if( FD_UNLIKELY( !f ) ) return 0;

  ulong t0 = fission_now_ns();
  int   why  = FD_EXEC_FISSION_DECLINE_ENGINE;
  ulong t1 = 0UL, t2 = 0UL, t3 = 0UL, t4 = 0UL, t_read = 0UL, t_snap = 0UL, t_settle = 0UL;

  f->bank        = bank;
  f->txns        = txns;
  f->meta        = txn_meta;
  f->txn_cnt     = txn_cnt;
  f->ruled_out   = 0;
  f->block++;
  if( FD_UNLIKELY( f->block<f->whole_next && !g_fission_force ) ) { g_fission_stats.declined[ FD_EXEC_FISSION_DECLINE_NO_GAIN ]++; return 0; }
  f->special_cnt = 0UL;
  f->exe_cnt     = 0UL;
  f->tip_cnt     = 0UL;
  f->outcome_cnt = 0UL;
  f->summaries   = summaries;
  if( FD_UNLIKELY( !fission_reserve( f, txn_cnt ) || !fission_engine( f, mode ) ) ) goto decline;
  memset( f->tab,     0, f->tab_cap*sizeof(ulong) );
  memset( f->cost,    0, f->tab_cap*sizeof(ulong) );
  memset( f->many,    0, f->tab_cap );
  memset( f->msg_tab, 0, f->msg_cap*sizeof(ulong) );
  for( uint w=0U; w<f->worker_cnt; w++ ) {
    fission_arena_reset( &f->worker[ w ].arena );
    f->worker[ w ].claimed_cnt = 0UL;
    f->worker[ w ].failed      = 0;
    fd_exec_wave_pool_worker_runtime( pool, w )->sysvar_bank_seq = 0UL;
  }

  fission_parallel( f, fission_prepare_work );
  for( uint w=0U; w<f->worker_cnt; w++ ) if( FD_UNLIKELY( f->worker[ w ].failed ) ) goto decline;
  if( FD_UNLIKELY( f->ruled_out ) ) { why = FD_EXEC_FISSION_DECLINE_BLOCK; goto decline; }
  if( FD_UNLIKELY( !fission_worth_it( f, level_cnt ) ) ) { why = FD_EXEC_FISSION_DECLINE_NO_GAIN; goto decline; }
  t1 = fission_now_ns();

  fission_parallel( f, fission_load_work );
  for( uint w=0U; w<f->worker_cnt; w++ ) if( FD_UNLIKELY( f->worker[ w ].failed ) ) goto decline;
  if( FD_UNLIKELY( f->ruled_out ) ) { why = FD_EXEC_FISSION_DECLINE_BLOCK; goto decline; }
  t_read = fission_now_ns();
  fission_parallel( f, fission_snapshot_work );
  if( FD_UNLIKELY( !f->snap ) ) goto decline;
  t_snap = fission_now_ns();
  if( FD_UNLIKELY( !fission_enter_programs( f ) ) ) { why = FD_EXEC_FISSION_DECLINE_PROGRAM; goto decline; }
  if( FD_UNLIKELY( f->ruled_out ) ) { why = FD_EXEC_FISSION_DECLINE_BLOCK; goto decline; }
  if( FD_UNLIKELY( f->lib.snap_seal( f->snap ) ) ) goto decline;
  if( FD_UNLIKELY( f->special_cnt | f->tip_cnt ) ) fission_parallel( f, fission_special_work );
  t2 = fission_now_ns();

  if( FD_UNLIKELY( fd_zk_execwit ) ) f->witness_post = calloc( f->outcome_cap, sizeof(sim_post_t *) );
  int rc = fission_run( f );
  if( FD_UNLIKELY( rc ) ) { why = rc-1; goto decline; }
  t3 = fission_now_ns();

  f->result = f->lib.results( f->engine );
  f->changed_cnt = f->lib.changed( f->engine, &f->changed );
  fission_stats_t st[ 1 ];
  f->lib.stats( f->engine, st );
  if( FD_UNLIKELY( st->n_contradicted ) ) {
    if( mode==FD_EXEC_FISSION_VERIFY ) FD_LOG_ERR(( "fd_exec_fission: slot %lu: %lu transactions have another outcome in the runtime than on their recorded path", bank->f.slot, st->n_contradicted ));
    FD_LOG_WARNING(( "fd_exec_fission: slot %lu: %lu recorded paths were not confirmed by the runtime and not used", bank->f.slot, st->n_contradicted ));
  }

  /* Limits and costs */
  for( uint w=0U; w<f->worker_cnt; w++ ) {
    fission_worker_t * k = &f->worker[ w ];
    memset( &k->totals, 0, sizeof(k->totals) );
    k->block_cost = k->allocated_sz = k->tips = 0UL;
    k->tip_delta  = 0L;
  }
  fission_parallel( f, fission_settle_work );
  if( FD_UNLIKELY( f->ruled_out ) ) goto decline;
  fd_runtime_txn_totals_t totals = {0};
  ulong block_cost = 0UL, allocated_sz = 0UL, tips = 0UL, acct_cnt = 0UL;
  long  tip_delta  = 0L;
  for( uint w=0U; w<f->worker_cnt; w++ ) {
    fission_worker_t const * k = &f->worker[ w ];
    totals.txn_cnt        += k->totals.txn_cnt;
    totals.failed_cnt     += k->totals.failed_cnt;
    totals.signature_cnt  += k->totals.signature_cnt;
    totals.execution_fees += k->totals.execution_fees;
    totals.priority_fees  += k->totals.priority_fees;
    totals.compute_units  += k->totals.compute_units;
    block_cost   += k->block_cost;
    allocated_sz += k->allocated_sz;
    tips         += k->tips;
    tip_delta    += k->tip_delta;
    acct_cnt     += k->claimed_cnt;
  }
  /* Transactions on a path only ever add to a tip account */
  if( FD_UNLIKELY( f->tip_cnt ) ) {
    long all = 0L;
    for( ulong i=0UL; i<f->changed_cnt; i++ ) {
      sim_acct_t const * a = &f->changed[ i ];
      if( FD_LIKELY( !fd_pack_tip_is_tip_account( fd_type_pun_const( a->pubkey ) ) ) ) continue;
      sim_acct_t const * was = fission_find( f, (fd_pubkey_t const *)a->pubkey );
      all += (long)a->lamports-(long)( was ? was->lamports : 0UL );
    }
    if( FD_UNLIKELY( all<tip_delta ) ) goto decline;
    tips += (ulong)( all-tip_delta );
  }
  f->cost_key  = fission_alloc( &f->worker[ 0 ].arena, 8UL, acct_cnt*sizeof(fd_pubkey_t const *) );
  f->cost_sum  = fission_alloc( &f->worker[ 0 ].arena, 8UL, acct_cnt*sizeof(ulong) );
  f->cost_cnt  = 0UL;
  f->cost_all  = block_cost;
  f->alloc_all = allocated_sz;
  if( FD_UNLIKELY( !f->cost_key || !f->cost_sum ) ) goto decline;
  for( uint w=0U; w<f->worker_cnt; w++ ) for( ulong c=0UL; c<f->worker[ w ].claimed_cnt; c++ ) {
    ulong s = f->worker[ w ].claimed[ c ];
    if( !f->cost[ s ] ) continue;
    f->cost_key[ f->cost_cnt   ] = (fd_pubkey_t const *)f->rec[ s ].pubkey;
    f->cost_sum[ f->cost_cnt++ ] = f->cost[ s ];
  }
  /* A block that costs too much is invalid.  Which transaction it is
     that does not fit is for the ordinary executor to say. */
  if( FD_UNLIKELY( fd_cost_tracker_would_fit_costs( fission_cost_tracker( bank ), f->cost_key, f->cost_sum, f->cost_cnt, f->cost_all, f->alloc_all ) ) ) {
    why = FD_EXEC_FISSION_DECLINE_BLOCK;
    goto decline;
  }
  t_settle = fission_now_ns();

  /* From here on there is no way back, and no need for one */
  FD_ATOMIC_FETCH_AND_ADD( &bank->f.tips, tips );
  (void)fd_runtime_add_txn_totals( bank, &totals );
  if( FD_UNLIKELY( fd_zk_execwit ) ) {
    if( !fission_witness( f, st->n_hot ) ) fd_zk_execwit_incomplete( bank );
    free( f->witness_post );
    f->witness_post = NULL;
  }
  fission_parallel( f, fission_commit_work );
  *out_all_committable = 1;
  t4 = fission_now_ns();

  f->lib.snap_free( f->snap );
  f->snap = NULL;
  f->whole_fails = 0U;
  g_fission_stats.blocks++;
  g_fission_stats.txns         += txn_cnt;
  g_fission_stats.full_txns    += st->n_fallback;
  g_fission_stats.path_txns    += txn_cnt-st->n_fallback;
  g_fission_stats.confirmed    += st->n_certified;
  g_fission_stats.contradicted += st->n_contradicted;
  g_fission_stats.recorded     += st->n_slices;
  if( FD_UNLIKELY( g_fission_report ) ) {
    fprintf( stderr, "fission slot %lu txns %lu levels %lu workers %u full %lu confirmed %lu families %lu classes %lu recorded %lu changed %lu "
                     "prepare_ms %.3f read_ms %.3f snapshot_ms %.3f programs_ms %.3f record_ms %.3f reduce_ms %.3f post_ms %.3f confirm_ms %.3f run_ms %.3f settle_ms %.3f commit_ms %.3f free_ms %.3f\n",
             bank->f.slot, txn_cnt, level_cnt, f->worker_cnt, st->n_fallback, st->n_certified, st->n_families, st->n_classes, st->n_slices, f->changed_cnt,
             (double)(t1-t0)/1e6, (double)(t_read-t1)/1e6, (double)(t_snap-t_read)/1e6, (double)(t2-t_snap)/1e6, (double)(st->group_ns+st->extract_ns+st->fold_ns)/1e6, (double)st->reduce_ns/1e6,
             (double)st->post_ns/1e6, (double)st->certify_ns/1e6, (double)(t3-t2)/1e6, (double)(t_settle-t3)/1e6, (double)(t4-t_settle)/1e6, (double)(fission_now_ns()-t4)/1e6 );
  }
  return 1;

decline:
  if( f->snap ) f->lib.snap_free( f->snap );
  free( f->witness_post );
  f->witness_post = NULL;
  f->snap = NULL;
  g_fission_stats.declined[ why ]++;
  /* Blocks resemble the ones before them.  One that had to be recorded
     first to see that too much of it does not repeat is not soon tried
     again. */
  if( FD_UNLIKELY( why==FD_EXEC_FISSION_DECLINE_FALLBACKS ) ) {
    f->whole_fails++;
    f->whole_next = f->block+1UL+( 1UL<<fd_uint_min( f->whole_fails, 8U ) );
  }
  if( FD_UNLIKELY( g_fission_report ) ) {
    fprintf( stderr, "fission slot %lu txns %lu levels %lu declined %d after_ms %.3f\n", bank->f.slot, txn_cnt, level_cnt, why, (double)(fission_now_ns()-t0)/1e6 );
  }
  return 0;
}

/* ============================================================================
 * Chains: a part of a block, on one worker, by paths kept from earlier
 * blocks
 *
 * The whole-block engine above records what a block needs and forgets it.
 * That is no use for a block in which a few hundred quote updates of one
 * market maker follow each other among votes and everything else.  Here
 * such a chain is one node of the conflict DAG: it becomes runnable when
 * all that its transactions depend on has committed, runs on one worker,
 * and releases what depends on them when it has committed.  The rest of
 * the block does not notice.
 *
 * Which transactions go into a chain is decided from the DAG
 * (fd_exec_fission_plan_chains).  Members of one chain are connected by
 * conflicts, and no way through the DAG leaves a chain and comes back:
 * otherwise it would have to wait for itself.
 *
 * Paths live in the library's path store, across blocks.  A transaction
 * that no path holds for is executed by the runtime on the chain's own
 * copy of the accounts, and handed to a thread of its own that records
 * its path, runs that on the accounts as they were, and holds the result
 * against what the runtime did.  Only then can the path be used.
 * ============================================================================ */

#define CHAIN_ACCT_MAX   (2048UL)  /* accounts of a chain */
#define CHAIN_TAB_SZ     (8192UL)  /* a power of two */
FD_STATIC_ASSERT( CHAIN_TAB_SZ-1UL<=USHORT_MAX, chain_slot_fits );
#define CHAIN_KIND_CNT   (4096UL)  /* a power of two */
#define CHAIN_JOB_CNT    (4UL)
#define CHAIN_MEMO_CNT   (64U)     /* entries of 8 KiB, one for each path and pool */
#define CHAIN_PATH_MAX   (1024U)
#define CHAIN_MISS_MAX   (4UL)     /* full executions after which a chain that has little else ends */

/* When a path is worth recording.  On a path a transaction takes 10 to
   20 us, most of it for the checks around it, so one that the runtime
   executes in little more is left to it.  And there is room for some
   thousand paths, while many transactions never come back on the same
   one: a kind gets a few, and more as it makes use of them. */
#define CHAIN_WORTH_NS   (30000UL)
#define CHAIN_NOT_WORTH  (8U)      /* in vain as often as this, to find out once that a kind is not */
#define CHAIN_PATHS_FREE (4U)
#define CHAIN_PATHS_USES (4U)      /* that earn a kind another path */

/* Where a chain's time goes, for the report */
#define CHAIN_STAGE_PREPARE (0) /* the transaction's own checks */
#define CHAIN_STAGE_LOAD    (1) /* reading accounts and finding programs */
#define CHAIN_STAGE_PATH    (2)
#define CHAIN_STAGE_FULL    (3) /* execution by the runtime, and filling jobs */
#define CHAIN_STAGE_SETTLE  (4)
#define CHAIN_STAGE_STORE   (5)
#define CHAIN_STAGE_CNT     (6)

/* A chain's own copy of an account.  The data of a program that is an
   account of the first loader is not a copy: it is what fission_prog_t
   has, which nobody writes, and there is no room then. */
struct chain_acct {
  fd_pubkey_t      key;
  uchar            owner[ 32 ];
  sim_acct_t       a;       /* lamports are up to date */
  ulong            lam;     /* the same, for paths to read and write */
  ulong            room;    /* bytes there are for data */
  ulong            cost;    /* of the transactions that write it */
  fission_prog_t * prog;
  uchar            special; /* transactions that name it are not for a chain */
  uchar            tip;     /* what it gains goes to bank->f.tips */
  uchar            dirty;
  ulong            chunks;  /* touched data chunks, ULONG_MAX for a whole image */
  path_stamp_t     stamp;   /* version 0 once the runtime has changed it */
};
typedef struct chain_acct chain_acct_t;

/* What is known of the attempts to find paths for a kind.  Whoever
   decides about the next one compares the two counters below with what
   they were at the last one.  An attempt that led to nothing counts only
   if that says something about the kind.  It does not while a program is
   being loaded, or while the recorder has yet to come to a transaction:
   that can take longer than all the blocks of a few seconds of replay. */
struct chain_trial {
  uint  good;       /* the counters as of the last attempt */
  uint  vain;
  uint  tries;      /* attempts in a row that were in vain */
  ulong last_block; /* of the last attempt */
  ulong next_block; /* none before, unless something was found since */
};
typedef struct chain_trial chain_trial_t;

static inline int
chain_trial_due( chain_trial_t const * r,
                 uint                  good,
                 ulong                 block ) {
  return block>=r->next_block || ( good!=r->good && block>r->last_block );
}

/* Books another attempt in this block */
static inline void
chain_trial_start( chain_trial_t * r,
                   uint            good,
                   uint            vain,
                   ulong           block ) {
  if( good!=r->good ) r->tries  = 0U; /* as long as something is found, there is more */
  else                r->tries += fd_uint_min( vain-r->vain, CHAIN_NOT_WORTH );
  r->good       = good;
  r->vain       = vain;
  r->last_block = block;
  r->next_block = block+( r->tries<8U ? 1UL : 1UL<<fd_uint_min( r->tries-7U, 10U ) );
}

/* Transactions with the same instructions on the same programs, whatever
   the accounts */
struct chain_kind {
  ulong key;
  ulong seen_block;
  ulong seen;       /* in that block */
  uint  held;       /* on a kept path, lately */
  uint  full;       /* executed by the runtime in a chain, lately */
  uint  good;       /* counts transactions on kept paths, and new paths */
  uint  vain;       /* counts paths that could not be recorded, and chains that nothing can come of */
  uint  made;       /* its paths since the store is in use */
  uint  used;       /* transactions on them */
  uint  trial;      /* the chain of this block it is tried in */
  chain_trial_t tried;
};
typedef struct chain_kind chain_kind_t;

/* Tables of kinds are sets of a few places each: mainnet has more kinds
   within a minute than a table has places, and a kind that chains depend
   on must not go because another one happens to have its place. */
#define CHAIN_KIND_WAYS (4UL)

FD_FN_CONST static inline ulong
chain_kind_set( ulong key ) {
  return ( (key>>1) & (CHAIN_KIND_CNT/CHAIN_KIND_WAYS-1UL) )*CHAIN_KIND_WAYS;
}

/* A path to be recorded: a transaction, its accounts before and after,
   and what the runtime said */
#define CHAIN_JOB_FREE     (0)
#define CHAIN_JOB_FILLING  (1)
#define CHAIN_JOB_FILLED   (2)
#define CHAIN_JOB_RECORDED (3) /* in shared memory only: an execution tile has to try the path */
#define CHAIN_JOB_TRYING   (4)
struct chain_job {
  int               state;
  uint              path;       /* once recorded */
  ulong             kind;
  ulong             structure;  /* digest of its kind and the forms of its accounts */
  ulong             block;
  sim_tx_t          tx;
  sim_ix_t          ix [ FD_TXN_INSTR_MAX ];
  uchar             key[ SIM_MAX_TX_ACCOUNTS ][ 32 ];
  path_acct_t       acct[ SIM_MAX_TX_ACCOUNTS ];
  uchar const *     post[ SIM_MAX_TX_ACCOUNTS ]; /* lamports, then data */
  sim_clock_t       clock;
  sim_rent_t        rent;
  sim_epoch_schedule_t sched;
  ulong             slot;
  sim_acct_t        sysvar[ 2 ];
  fission_outcome_t outcome;
  sim_err_t         err;
  ulong             units;
  ulong             fee;
  uchar *           mem;
  ulong             mem_sz;
  ulong             mem_used;
};
typedef struct chain_job chain_job_t;

/* A structure of which something could not be recorded, how often in a
   row, and the block in which it is up again.  Never for good: what
   cannot be recorded may be somebody's nonsense on a market whose other
   transactions can. */
struct chain_vain {
  ulong structure;
  ulong next_block;
  uint  cnt;
};
typedef struct chain_vain chain_vain_t;

struct fission_chains {
  void *            paths;
  ulong             env;         /* digest of what paths take for granted */
  int               renew;       /* the store is full */
  fission_outcome_t * outcome; /* CHAIN_PATH_MAX: per kept path */

  chain_kind_t      kind[ CHAIN_KIND_CNT ];
  chain_vain_t *    vain;      /* CHAIN_KIND_CNT */

  /* Of the block */
  ulong             cap;
  uint *            kind_of;     /* per transaction: index in kind + 1, or 0 */
  uint *            node_of;     /* the caller's */
  uint *            node_next;
  uint *            seg;         /* scratch of the planner */
  uchar *           quit;        /* per node: the chain has been given up */
  ulong             chain_cnt;
  ulong             block_held;
  ulong             block_nonce; /* of these, with a durable nonce */
  ulong             run_nonce;   /* the same of the chain at hand */
  ulong             block_full;
  ulong             block_ns;
  ulong             stage_ns[ CHAIN_STAGE_CNT ];
  sim_acct_t        sysvar[ 2 ];
  uchar             sysvar_data[ 2 ][ 256 ];
  uchar             sysvar_owner[ 2 ][ 32 ];

  /* Of the chain that runs: one at a time.  Another one that is ready
     meanwhile runs like any transactions. */
  pthread_mutex_t   lock;
  void *            memo;      /* what the paths that held last found in the accounts and need not check again, or NULL */
  chain_acct_t      acct[ CHAIN_ACCT_MAX ];
  ulong             acct_cnt;
  ushort            tab[ CHAIN_TAB_SZ ];   /* index in acct + 1 */
  ushort            used_slot[ CHAIN_ACCT_MAX ]; /* inverse of tab, for rollback and sparse reset */
  sim_clock_t       clock;
  fission_run_t     run;
  uchar             post_unchanged[ SIM_MAX_TX_ACCOUNTS ];
  int               checking;
  ulong             recheck;
  int               pending;   /* something that is not there yet may put more of it on paths */
  int               not_worth; /* a transaction took the runtime no longer than a path would */

  /* The thread that records.  In a tile it is another process, and
     outcome, vain and job are in shared memory. */
  pthread_mutex_t   job_lock;
  pthread_cond_t    job_cv;
  chain_job_t *     job;       /* CHAIN_JOB_CNT */
  pthread_t         recorder;
  int               recorder_started;
  int               recorder_stop;
};

/* Paths run without one as well, only slower.  It compares the words it
   depends on, so it does not matter which fork or block they are of. */
static void *
chain_memo_new( fission_lib_t const * lib ) {
  void * mem = NULL;
  ulong  sz  = lib->path_memo_sz( CHAIN_MEMO_CNT );
  if( FD_UNLIKELY( posix_memalign( &mem, 64UL, sz ) ) ) return NULL;
  return lib->path_memo_init( mem, sz );
}

static fission_chains_t *
fission_chains_new( fission_lib_t const * lib ) {
  fission_chains_t * c = calloc( 1UL, sizeof(fission_chains_t) );
  if( FD_UNLIKELY( !c ) ) return NULL;
  c->outcome = calloc( CHAIN_PATH_MAX, sizeof(fission_outcome_t) );
  c->vain    = calloc( CHAIN_KIND_CNT, sizeof(chain_vain_t)      );
  c->job     = calloc( CHAIN_JOB_CNT,  sizeof(chain_job_t)       );
  if( FD_UNLIKELY( !c->outcome || !c->vain || !c->job ) ) { free( c->outcome ); free( c->vain ); free( c->job ); free( c ); return NULL; }
  c->memo = chain_memo_new( lib );
  pthread_mutex_init( &c->lock,     NULL );
  pthread_mutex_init( &c->job_lock, NULL );
  pthread_cond_init ( &c->job_cv,   NULL );
  return c;
}

static void
fission_chains_delete( fission_t * f ) {
  fission_chains_t * c = f->chains;
  if( c->recorder_started ) {
    pthread_mutex_lock( &c->job_lock );
    c->recorder_stop = 1;
    pthread_cond_broadcast( &c->job_cv );
    pthread_mutex_unlock( &c->job_lock );
    pthread_join( c->recorder, NULL );
  }
  for( ulong i=0UL; i<CHAIN_JOB_CNT; i++ ) {
    if( c->job[ i ].state==CHAIN_JOB_FILLED ) for( ulong j=0UL; j<c->job[ i ].tx.static_accounts_len; j++ ) f->lib.program_release( c->job[ i ].acct[ j ].program );
    free( c->job[ i ].mem );
  }
  if( c->paths ) f->lib.path_store_free( c->paths );
  free( c->kind_of ); free( c->seg ); free( c->quit );
  free( c->outcome ); free( c->vain ); free( c->job ); free( c->memo );
  pthread_mutex_destroy( &c->lock );
  pthread_mutex_destroy( &c->job_lock );
  pthread_cond_destroy ( &c->job_cv );
  free( c );
  f->chains = NULL;
}

/* What tiles share of it.  The counters are as in chain_kind_t. */
struct fission_shm_kind {
  ulong key;
  ulong block; /* the last one there is news from */
  uint  held;
  uint  full;
  uint  good;
  uint  vain;
  uint  made;
  uint  used;
};
typedef struct fission_shm_kind fission_shm_kind_t;

static fission_shm_kind_t *
fission_shm_kind_query( fd_exec_fission_shm_t * shm,
                        ulong                   key );

static fission_shm_kind_t *
fission_shm_kind_get( fd_exec_fission_shm_t * shm,
                      ulong                   key,
                      ulong                   block );

/* ---- the recorder ---- */

/* Records the job's path.  Returns its number, or a negative one if
   there is none. */
static long
chain_record( fission_t *   f,
              chain_job_t * j ) {
  fission_chains_t * c   = f->chains;
  ulong const        cnt = j->tx.static_accounts_len;
  void * snap = f->lib.snap_new( f->store, j->slot, 0UL );
  if( FD_UNLIKELY( !snap ) ) return -1L;
  int bad = f->lib.snap_clock( snap, &j->clock ) || f->lib.snap_rent( snap, &j->rent ) || f->lib.snap_schedule( snap, &j->sched );
  for( ulong i=0UL; i<2UL && !bad; i++ ) if( j->sysvar[ i ].lamports ) bad = f->lib.snap_add_accounts( snap, &j->sysvar[ i ], 1UL, 0 );
  sim_acct_t a[ SIM_MAX_TX_ACCOUNTS ];
  ulong      n = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    path_acct_t const * p   = &j->acct[ i ];
    ulong               lam = *p->lamports;
    if( lam ) a[ n++ ] = (sim_acct_t){ j->key[ i ], p->owner, lam, p->data, p->data_len, ULONG_MAX, p->executable };
  }
  bad = bad || f->lib.snap_add_accounts( snap, a, n, 1 );
  for( ulong i=0UL; i<cnt && !bad; i++ ) if( j->acct[ i ].program ) bad = f->lib.snap_add_program( snap, j->key[ i ], j->acct[ i ].program );
  bad = bad || f->lib.snap_seal( snap );
  long id = bad ? -1L : f->lib.path_record( c->paths, snap, &j->tx, j->acct );
  f->lib.snap_free( snap );
  return id;
}

/* Runs the path that was recorded for the job, and has it used if it
   gives what the runtime gave.  Returns 0 otherwise. */
static int
chain_try( fission_t *   f,
           chain_job_t * j,
           long          id ) {
  fission_chains_t * c   = f->chains;
  ulong const        cnt = j->tx.static_accounts_len;
  path_outcome_t o[ 1 ];
  char const *   differs = NULL;
  if(      !f->lib.path_try( c->paths, (uint)id, &j->tx, j->acct, &j->clock, o ) ) differs = "it does not hold";
  else if( (o->err.kind==SIM_OK)!=(j->err.kind==SIM_OK) || (o->err.kind==SIM_ERR_CUSTOM)!=(j->err.kind==SIM_ERR_CUSTOM) ||
           ( o->err.kind==SIM_ERR_CUSTOM && ( o->err.ix_index!=j->err.ix_index || o->err.custom_code!=j->err.custom_code ) ) ) differs = "outcome";
  else if( o->units_consumed!=j->units ) differs = "compute units";
  else if( o->fee_lamports!=j->fee     ) differs = "fee";
  else for( ulong i=0UL; i<cnt && !differs; i++ ) if( memcmp( j->acct[ i ].lamports, j->post[ i ], 8UL+j->acct[ i ].data_len ) ) differs = "an account";
  if( FD_UNLIKELY( differs ) ) {
    FD_ATOMIC_FETCH_AND_ADD( &g_fission_stats.contradicted, 1UL );
    if( g_fission_report ) fprintf( stderr, "fission_path slot %lu path %ld not confirmed: %s\n", j->slot, id, differs );
    f->lib.path_drop( c->paths, (uint)id );
    return 0;
  }
  c->outcome[ id ] = j->outcome;
  f->lib.path_publish( c->paths, (uint)id, (uint)id );
  return 1;
}

static void
chain_kind_news( fission_t * f,
                 ulong       key,
                 ulong       block,
                 int         good,
                 uint        cnt );

/* Notes whether something came of a job */
static void
chain_note( fission_t *         f,
            chain_job_t const * j,
            int                 ok ) {
  fission_chains_t * c = f->chains;
  chain_kind_news( f, j->kind, j->block, ok, 1U );
  if( ok ) {
    if( f->shm ) __atomic_fetch_add( &fission_shm_kind_get( f->shm, j->kind, j->block )->made, 1U, __ATOMIC_RELAXED );
    else {
      chain_kind_t * set = &c->kind[ chain_kind_set( j->kind ) ];
      for( ulong i=0UL; i<CHAIN_KIND_WAYS; i++ ) if( set[ i ].key==j->kind ) __atomic_fetch_add( &set[ i ].made, 1U, __ATOMIC_RELAXED );
    }
  }
  chain_vain_t * v = &c->vain[ j->structure & (CHAIN_KIND_CNT-1UL) ];
  if( !ok ) {
    if( v->structure!=j->structure ) { v->structure = j->structure; v->cnt = 0U; }
    uint cnt = ++v->cnt;
    v->next_block = j->block+( cnt<3U ? 0UL : 1UL<<fd_uint_min( cnt-3U, 9U ) );
  } else if( v->structure==j->structure ) {
    v->cnt        = 0U;
    v->next_block = 0UL;
  }
}

static void *
chain_recorder_main( void * _f ) {
  fission_t *        f = _f;
  fission_chains_t * c = f->chains;
  fd_exec_wave_pool_background_thread( f->pool );
  pthread_mutex_lock( &c->job_lock );
  for(;;) {
    chain_job_t * j = NULL;
    for( ulong i=0UL; i<CHAIN_JOB_CNT && !j; i++ ) if( c->job[ i ].state==CHAIN_JOB_FILLED ) j = &c->job[ i ];
    if( c->recorder_stop ) break;
    if( !j ) { pthread_cond_wait( &c->job_cv, &c->job_lock ); continue; }
    pthread_mutex_unlock( &c->job_lock );
    long id = chain_record( f, j );
    int  ok = id>=0L && chain_try( f, j, id );
    for( ulong i=0UL; i<j->tx.static_accounts_len; i++ ) f->lib.program_release( j->acct[ i ].program );
    pthread_mutex_lock( &c->job_lock );
    chain_note( f, j, ok );
    if( id==-PATH_BAIL_FULL ) c->renew = 1;
    j->state = CHAIN_JOB_FREE;
    pthread_cond_broadcast( &c->job_cv );
  }
  pthread_mutex_unlock( &c->job_lock );
  return NULL;
}

static void
chain_recorder_drain( fission_chains_t * c ) {
  pthread_mutex_lock( &c->job_lock );
  for(;;) {
    int busy = 0;
    for( ulong i=0UL; i<CHAIN_JOB_CNT; i++ ) busy |= c->job[ i ].state!=CHAIN_JOB_FREE;
    if( !busy ) break;
    pthread_cond_wait( &c->job_cv, &c->job_lock );
  }
  pthread_mutex_unlock( &c->job_lock );
}

/* ---- planning ---- */

/* The library looks a transaction up without its compute budget
   instructions and whatever order its accounts are in, so neither those
   instructions nor the number of accounts make another kind. */
static ulong
chain_instr_key( ulong               seed,
                 fd_txn_p_t const *  tp,
                 fd_pubkey_t const * keys,
                 ulong               acct_cnt ) {
  fd_txn_t const * txn = TXN( tp );
  ulong h = seed;
  for( ulong i=0UL; i<txn->instr_cnt; i++ ) {
    fd_txn_instr_t const * in = &txn->instr[ i ];
    if( FD_UNLIKELY( in->program_id>=acct_cnt ) ) return 0UL;
    if( fd_pubkey_eq( &keys[ in->program_id ], &fd_solana_compute_budget_program_id ) ) continue;
    ulong op = 0UL;
    memcpy( &op, tp->payload+in->data_off, fd_ulong_min( in->data_sz, 1UL ) );
    h = fd_hash( h^((ulong)in->data_sz<<16)^((ulong)in->acct_cnt<<8)^op, &keys[ in->program_id ], sizeof(fd_pubkey_t) );
  }
  return h | 1UL;
}

/* The same without the accounts from lookup tables: programs are never
   among them. */
static ulong
chain_static_key( ulong              seed,
                  fd_txn_p_t const * tp ) {
  fd_txn_t const * txn = TXN( tp );
  return chain_instr_key( seed, tp, (fd_pubkey_t const *)( tp->payload+txn->acct_addr_off ), (ulong)txn->acct_addr_cnt+(ulong)txn->addr_table_adtl_cnt );
}

static ulong
chain_kind_key( fission_t const *          f,
                fd_txn_p_t const *         tp,
                fd_exec_wave_txn_t const * m ) {
  if( m->is_barrier || m->credit_cnt || m->credit_sync || !m->is_sbpf_candidate || m->acct_cnt>FD_EXEC_SPEC_BIND_MAX ) return 0UL;
  return chain_instr_key( f->tab_seed, tp, m->keys, m->acct_cnt );
}

static inline int
chain_is_warm( uint held,
               uint full ) {
  return held>=16U && 8U*full<=held;
}

/* A tile has nobody else to give the rest of a chain to, so half of the
   transactions on paths are enough, and what counts is lately. */
static inline int
fission_shm_is_warm( uint held,
                     uint full ) {
  return held>=8U && full<=held;
}

static int
fission_kind_is_warm( fd_exec_fission_shm_t * shm,
                      ulong                   key );

static inline int
chain_kind_is_warm( chain_kind_t const * k ) {
  return chain_is_warm( k->held, k->full );
}

/* The place of a kind that was seen in this block.  A new one gets that
   of the one not seen for longest.  NULL if all of them were seen in this
   block. */
static chain_kind_t *
chain_kind_get( fission_chains_t * c,
                ulong              key,
                ulong              block ) {
  chain_kind_t * set = &c->kind[ chain_kind_set( key ) ];
  chain_kind_t * old = NULL;
  for( ulong i=0UL; i<CHAIN_KIND_WAYS; i++ ) {
    if( FD_LIKELY( set[ i ].key==key ) ) return &set[ i ];
    if( ( !set[ i ].key || set[ i ].seen_block!=block ) && ( !old || set[ i ].seen_block<old->seen_block ) ) old = &set[ i ];
  }
  if( FD_UNLIKELY( !old ) ) return NULL;
  memset( old, 0, sizeof(chain_kind_t) );
  old->key = key;
  return old;
}

/* What paths take for granted: rent, the epoch schedule, the sysvars that
   a program reads by system call (but the clock), and the rules in
   force.  Changes at an epoch boundary, if at all. */
static ulong
chain_env( fission_t *  f,
           fd_accdb_t * accdb ) {
  fission_chains_t * c    = f->chains;
  fd_bank_t *        bank = f->bank;
  ulong h = fd_hash( bank->f.epoch, &bank->f.features, sizeof(bank->f.features) );
  h = fd_hash( h, &(ulong[8]){ bank->f.rent.lamports_per_uint8_year, FD_LOAD( ulong, &bank->f.rent.exemption_threshold ), bank->f.rent.burn_percent,
                               bank->f.epoch_schedule.slots_per_epoch, bank->f.epoch_schedule.leader_schedule_slot_offset, bank->f.epoch_schedule.warmup,
                               bank->f.epoch_schedule.first_normal_epoch, bank->f.epoch_schedule.first_normal_slot }, 64UL );
  fd_pubkey_t const * const sysvar[] = { &fd_sysvar_last_restart_slot_id, &fd_sysvar_epoch_rewards_id };
  for( ulong i=0UL; i<2UL; i++ ) {
    fd_acc_t acc = fd_accdb_read_one( accdb, bank->accdb_fork_id, sysvar[ i ]->uc );
    ulong    sz  = acc.lamports ? fd_ulong_min( acc.data_len, sizeof(c->sysvar_data[ i ]) ) : 0UL;
    memset( &c->sysvar[ i ], 0, sizeof(sim_acct_t) );
    if( acc.lamports ) {
      memcpy( c->sysvar_owner[ i ], acc.owner, 32UL );
      if( sz ) memcpy( c->sysvar_data[ i ], acc.data, sz );
      c->sysvar[ i ] = (sim_acct_t){ sysvar[ i ]->uc, c->sysvar_owner[ i ], acc.lamports, c->sysvar_data[ i ], sz, ULONG_MAX, 0 };
    }
    h = fd_hash( h, c->sysvar_data[ i ], sz );
    fd_accdb_unread_one( accdb, &acc );
  }
  return h;
}

static uint
chain_root( uint * up,
            uint   i ) {
  while( up[ i ]!=i ) { up[ i ] = up[ up[ i ] ]; i = up[ i ]; }
  return i;
}

ulong
fd_exec_fission_plan_chains( fd_exec_wave_pool_t *      pool,
                             fd_bank_t *                bank,
                             fd_txn_p_t const *         txns,
                             ulong                      txn_cnt,
                             fd_exec_wave_txn_t const * txn_meta,
                             uint const *               succ_head,
                             uint const *               edge_next,
                             uint const *               edge_to,
                             uint *                     in_degree,
                             uint *                     node_of,
                             uint *                     node_next,
                             fd_exec_wave_tx_summary_t * summaries ) {
  pthread_once( &g_fission_once, fission_init_once );
  if( FD_LIKELY( g_fission_mode==FD_EXEC_FISSION_OFF ) || !g_fission_chain_min || txn_cnt<g_fission_chain_min ) return 0UL;
  fd_runtime_t * rt = fd_exec_wave_pool_worker_runtime( pool, 0U );
  if( FD_UNLIKELY( !fd_exec_wave_pool_oob_lthash_active( pool ) || rt->log.enable_log_collector || rt->log.capture_ctx ||
                   fd_zk_sidecar_active( bank ) || fd_bank_report_runtime_diffs( bank ) ) ) return 0UL;
  fission_t * f = fission_acquire( pool );
  if( FD_UNLIKELY( !f || !f->chains ) ) return 0UL;
  fission_chains_t * c = f->chains;

  if( FD_UNLIKELY( txn_cnt>c->cap ) ) {
    ulong cap = fd_ulong_max( 4096UL, fd_ulong_pow2_up( txn_cnt ) );
    free( c->kind_of ); free( c->seg ); free( c->quit );
    c->kind_of = malloc( cap*sizeof(uint) );
    c->seg     = malloc( 7UL*cap*sizeof(uint) );
    c->quit    = malloc( cap );
    c->cap     = c->kind_of && c->seg && c->quit ? cap : 0UL;
    if( FD_UNLIKELY( !c->cap ) ) return 0UL;
  }
  f->block++;
  c->chain_cnt = c->block_held = c->block_nonce = c->block_full = c->block_ns = 0UL;
  memset( c->stage_ns, 0, sizeof(c->stage_ns) );

  /* Which kinds are there enough of, and known to be on kept paths or
     worth another try? */
  for( ulong i=0UL; i<txn_cnt; i++ ) {
    ulong key = chain_kind_key( f, &txns[ i ], &txn_meta[ i ] );
    c->kind_of[ i ] = 0U;
    if( !key ) continue;
    chain_kind_t * k = chain_kind_get( c, key, f->block );
    if( FD_UNLIKELY( !k ) ) continue;
    if( k->seen_block!=f->block ) { k->seen_block = f->block; k->seen = 0UL; k->trial = UINT_MAX; }
    k->seen++;
    c->kind_of[ i ] = (uint)( k-c->kind )+1U;
  }
  ulong usable = 0UL;
  for( ulong i=0UL; i<txn_cnt; i++ ) {
    if( !c->kind_of[ i ] ) continue;
    chain_kind_t const * k = &c->kind[ c->kind_of[ i ]-1U ];
    if( chain_kind_is_warm( k ) || ( k->seen>=g_fission_chain_min && chain_trial_due( &k->tried, __atomic_load_n( &k->good, __ATOMIC_RELAXED ), f->block ) ) ) usable++;
    else c->kind_of[ i ] = 0U;
  }
  if( usable<g_fission_chain_min ) return 0UL;

  /* Number the stretches: along any way through the DAG the number goes
     up where the way leaves the usable transactions.  Conflicting ones
     with one number belong to one chain. */
  uint * seg = c->seg, * out = seg+c->cap, * up = out+c->cap, * depth = up+c->cap, * size = depth+c->cap, * deep = size+c->cap, * last = deep+c->cap;
  /* until its turn, seg[ i ] is the number a usable transaction would
     get and out[ i ] what any other one passes on */
  memset( seg, 0, txn_cnt*sizeof(uint) );
  memset( out, 0, txn_cnt*sizeof(uint) );
  for( uint i=0U; i<(uint)txn_cnt; i++ ) {
    int usable_i = !!c->kind_of[ i ];
    if( usable_i ) out[ i ] = seg[ i ]+1U;
    for( uint e=succ_head[ i ]; e!=UINT_MAX; e=edge_next[ e ] ) {
      uint s = edge_to[ e ];
      seg[ s ] = fd_uint_max( seg[ s ], usable_i ? seg[ i ] : out[ i ] );
      out[ s ] = fd_uint_max( out[ s ], out[ i ] );
    }
  }
  for( uint i=0U; i<(uint)txn_cnt; i++ ) { up[ i ] = i; depth[ i ] = 1U; size[ i ] = 0U; deep[ i ] = 0U; last[ i ] = UINT_MAX; }
  for( uint i=0U; i<(uint)txn_cnt; i++ ) {
    if( !c->kind_of[ i ] ) continue;
    for( uint e=succ_head[ i ]; e!=UINT_MAX; e=edge_next[ e ] ) {
      uint s = edge_to[ e ];
      if( !c->kind_of[ s ] || seg[ s ]!=seg[ i ] ) continue;
      uint a = chain_root( up, i ), b = chain_root( up, s );
      if( a<b ) up[ b ] = a; else up[ a ] = b; /* the first one stands for all */
      depth[ s ] = fd_uint_max( depth[ s ], depth[ i ]+1U );
    }
  }
  for( uint i=0U; i<(uint)txn_cnt; i++ ) {
    if( !c->kind_of[ i ] ) continue;
    uint r = chain_root( up, i );
    size[ r ]++;
    deep[ r ] = fd_uint_max( deep[ r ], depth[ i ] );
  }
  /* A chain with a kind that is only on trial must be one: it may turn
     out to run no faster here than on the DAG.  And one chain, the
     longest, is enough to find out. */
  for( uint pass=0U; pass<2U; pass++ ) for( uint i=0U; i<(uint)txn_cnt; i++ ) {
    if( !c->kind_of[ i ] ) continue;
    chain_kind_t * k = &c->kind[ c->kind_of[ i ]-1U ];
    if( FD_LIKELY( chain_kind_is_warm( k ) ) ) continue;
    uint r = chain_root( up, i );
    if( !pass ) {
      if( 4U*deep[ r ]<3U*size[ r ] ) size[ r ] = 0U;
      if( k->trial==UINT_MAX || size[ r ]>size[ k->trial ] ) k->trial = r;
    } else if( k->trial!=r ) size[ r ] = 0U;
  }

  for( uint i=0U; i<(uint)txn_cnt; i++ ) {
    if( !c->kind_of[ i ] ) continue;
    uint r = chain_root( up, i );
    if( size[ r ]<g_fission_chain_min ) { c->kind_of[ i ] = 0U; continue; }
    chain_kind_t * k = &c->kind[ c->kind_of[ i ]-1U ];
    if( !chain_kind_is_warm( k ) && k->tried.last_block!=f->block )
      chain_trial_start( &k->tried, __atomic_load_n( &k->good, __ATOMIC_RELAXED ), __atomic_load_n( &k->vain, __ATOMIC_RELAXED ), f->block );
    node_of[ i ] = r;
    if( last[ r ]!=UINT_MAX ) { node_next[ last[ r ] ] = i; in_degree[ r ] += in_degree[ i ]; in_degree[ i ] = 0U; }
    else c->chain_cnt++;
    last[ r ] = i;
  }
  if( !c->chain_cnt ) return 0UL;
  for( uint i=0U; i<(uint)txn_cnt; i++ ) {
    if( !c->kind_of[ i ] ) continue;
    for( uint e=succ_head[ i ]; e!=UINT_MAX; e=edge_next[ e ] ) if( node_of[ edge_to[ e ] ]==node_of[ i ] ) in_degree[ node_of[ i ] ]--;
  }

  /* The block as the functions above want it */
  f->bank        = bank;
  f->txns        = txns;
  f->meta        = txn_meta;
  f->txn_cnt     = txn_cnt;
  f->ruled_out   = 0;
  f->reducing    = 0;
  f->outcome_cnt = 0UL;
  f->summaries   = summaries;
  memset( c->quit, 0, txn_cnt );
  c->node_of     = node_of;
  c->node_next   = node_next;
  int ok = fission_reserve( f, txn_cnt );
  if( FD_LIKELY( ok ) ) {
    memset( f->msg_tab, 0, f->msg_cap*sizeof(ulong) );
    ulong env = chain_env( f, fd_exec_wave_pool_main_accdb( pool ) );
    if( FD_UNLIKELY( !c->paths || c->env!=env || c->renew ) ) {
      chain_recorder_drain( c );
      if( c->paths ) f->lib.path_store_free( c->paths );
      sim_options_t o = { .lamports_per_signature = FD_RUNTIME_FEE_STRUCTURE_LAMPORTS_PER_SIGNATURE };
      c->paths = f->lib.path_store_new( &o, 1U, CHAIN_PATH_MAX );
      c->env   = env;
      c->renew = 0;
      memset( c->vain, 0, CHAIN_KIND_CNT*sizeof(chain_vain_t) );
      for( ulong i=0UL; i<CHAIN_KIND_CNT; i++ ) c->kind[ i ].made = c->kind[ i ].used = 0U;
      ok = !!c->paths;
    }
    if( FD_UNLIKELY( ok && !c->recorder_started ) ) ok = c->recorder_started = !pthread_create( &c->recorder, NULL, chain_recorder_main, f );
  }
  if( FD_UNLIKELY( !ok ) ) f->ruled_out = 1; /* each chain will run as if it were none */
  return c->chain_cnt;
}

/* ---- running a chain ---- */

static chain_acct_t *
chain_acct_query( fission_t const *   f,
                  fd_pubkey_t const * key,
                  ulong *             _slot ) {
  fission_chains_t * c = f->chains;
  ulong              s = fd_hash( f->tab_seed, key, sizeof(fd_pubkey_t) ) & (CHAIN_TAB_SZ-1UL);
  for( ;c->tab[ s ]; s=(s+1UL) & (CHAIN_TAB_SZ-1UL) ) if( fd_pubkey_eq( &c->acct[ c->tab[ s ]-1U ].key, key ) ) return &c->acct[ c->tab[ s ]-1U ];
  if( _slot ) *_slot = s;
  return NULL;
}

static sim_acct_t const *
fission_chain_find( fission_t const *   f,
                    fd_pubkey_t const * key ) {
  chain_acct_t const * r = chain_acct_query( f, key, NULL );
  return r ? &r->a : NULL;
}

static int
fission_chain_note_unchanged( fission_t * f,
                              uint        p_idx,
                              int         unchanged ) {
  int skip = unchanged && !f->chains->checking;
  f->chains->post_unchanged[ p_idx ] = (uchar)skip;
  return skip;
}

static uchar const chain_empty_data[ 1 ] = { 0 };

/* The words of a path_stamp_t (bit i%64: bytes [8*i,8*i+8) of the
   lamports and the data behind them) that n>0 bytes at off of the data
   touch. */
static inline ulong
chain_stamp_words( ulong off,
                   ulong n ) {
  ulong lo = ( 8UL+off )>>3;
  ulong hi = ( 8UL+off+n-1UL )>>3;
  if( FD_UNLIKELY( hi-lo>=63UL ) ) return ULONG_MAX;
  return fd_ulong_rotate_left( ( 2UL<<( hi-lo ) )-1UL, (int)( lo&63UL ) );
}

/* What version acc is of, for the guards of kept paths: WaveState's, which
   outlives writes to other parts of the account, or else the cache line's.
   Neither speaks for the lamports, so these are always taken as changed.
   WaveState's names have bit 31 clear, the others have it set. */
static path_stamp_t
chain_stamp_of( fd_accdb_t *     accdb,
                fd_acc_t const * acc ) {
  ulong base, chunks;
  if( FD_LIKELY( fd_wavestate_acc_base( accdb, acc, &base, &chunks ) ) ) {
    path_stamp_t st = { .version = base, .dirty = 1UL };
    ulong chunk_sz = 1UL<<fd_wavestate_chunk_shift( acc->data_len );
    for( ulong m=chunks; m; m&=m-1UL ) {
      ulong c = (ulong)fd_ulong_find_lsb( m );
      st.dirty |= c==63UL ? ULONG_MAX : chain_stamp_words( c*chunk_sz, chunk_sz );
    }
    return st;
  }
  uint  line;
  ulong seq;
  if( FD_UNLIKELY( !acc->lamports || !fd_accdb_acc_version( accdb, acc, &line, &seq ) ) ) return (path_stamp_t){0};
  return (path_stamp_t){ .version = ( (ulong)line<<32 ) | ( 1UL<<31 ) | ( ( seq>>1 ) & 0x7FFFFFFFUL ), .dirty = 1UL };
}

/* Read-only accdb cache-line hold scoped to the path guard check of one
   transaction (at most one active fd_accdb_acquire batch of up to
   FD_ACCDB_MAX_TX_ACCOUNT_LOCKS accounts), so a miss never allocates in
   k->arena or copies account bytes. */
struct chain_hold {
  fd_accdb_t *   accdb;
  ulong          cnt;
  fd_acc_t       acc[ FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ];
  chain_acct_t * rec[ FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ];
};
typedef struct chain_hold chain_hold_t;

/* Gives r a buffer for sz bytes of data.  Returns 0 if out of memory. */
static int
chain_acct_room( fission_worker_t * k,
                 chain_acct_t *     r,
                 ulong              sz ) {
  ulong   room = fd_ulong_align_up( sz, 64UL );
  uchar * p    = fission_alloc( &k->arena, 64UL, fd_ulong_max( room, 64UL ) );
  if( FD_UNLIKELY( !p ) ) return 0;
  r->a.data = p;
  r->room   = room;
  return 1;
}

/* Materializes an arena copy for r->a.data when r still borrows a
   read-only accdb cache line.  Returns 0 if out of memory. */
static int
chain_acct_own( fission_worker_t * k,
                chain_acct_t *     r ) {
  if( FD_LIKELY( r->room || !r->a.data_len || ( r->prog && r->a.data==r->prog->elf ) ) ) return 1;
  uchar const * src = r->a.data;
  ulong         sz  = r->a.data_len;
  if( FD_UNLIKELY( !src || !chain_acct_room( k, r, sz ) ) ) return 0;
  memcpy( (uchar *)r->a.data, src, sz );
  memset( (uchar *)r->a.data+sz, 0, r->room-sz );
  return 1;
}

static void
chain_hold_release( chain_hold_t * h ) {
  if( !h->cnt ) return;
  for( ulong i=0UL; i<h->cnt; i++ ) {
    chain_acct_t * r = h->rec[ i ];
    if( !r->room && r->a.data_len && !( r->prog && r->a.data==r->prog->elf ) ) r->a.data = NULL;
  }
  fd_accdb_release( h->accdb, h->cnt, h->acc );
  h->cnt = 0UL;
}

struct chain_write_ctx {
  fission_worker_t *     k;
  chain_acct_t * const * rec;
  path_acct_t *          acct;
  int                    oom;
};
typedef struct chain_write_ctx chain_write_ctx_t;

static void
chain_path_write( void *       _u,
                  uint         idx,
                  ulong        off,
                  void const * bytes,
                  ulong        sz ) {
  chain_write_ctx_t * u = _u;
  if( FD_UNLIKELY( u->oom ) ) return;
  chain_acct_t * r = u->rec[ idx ];
  if( off==PATH_LAMPORTS ) {
    memcpy( &r->lam, bytes, 8UL );
    return;
  }
  if( FD_UNLIKELY( !r->room ) ) {
    if( FD_UNLIKELY( !chain_acct_own( u->k, r ) ) ) { u->oom = 1; return; }
    u->acct[ idx ].data = (uchar *)r->a.data;
  }
  if( sz ) {
    memcpy( (uchar *)r->a.data+off, bytes, sz );
    r->stamp.dirty |= chain_stamp_words( off, sz );
    ulong mask = fd_wavestate_chunk_range_mask( off, sz, fd_wavestate_chunk_shift( r->a.data_len ) );
    r->chunks |= mask;
  }
}

/* Borrows read-only accdb views for the accounts that transaction t names
   and the chain does not yet own in k->arena.  Returns 0 if they are too
   many. */
static int
chain_load( fission_t *        f,
            fission_worker_t * k,
            fd_accdb_t *       accdb,
            ulong              t,
            chain_hold_t *     hold ) {
  fission_chains_t *         c = f->chains;
  fd_exec_wave_txn_t const * m = &f->meta[ t ];
  hold->accdb = accdb;
  hold->cnt   = 0UL;

  uchar const *   pk        [ FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ];
  int             wr        [ FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ];
  uchar           fresh     [ FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ];
  fission_image_t image     [ FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ];
  ulong           base_acct_cnt = c->acct_cnt;
  ulong           cnt           = 0UL;

  for( ulong j=0UL; j<m->acct_cnt; j++ ) {
    ulong          s;
    chain_acct_t * r = chain_acct_query( f, &m->keys[ j ], &s );
    if( FD_LIKELY( r ) ) {
      if( FD_LIKELY( r->a.data!=NULL ) ) continue;
      if( FD_UNLIKELY( cnt==FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ) ) goto rollback;
      r->a.data        = chain_empty_data;
      hold->rec[ cnt ] = r; pk[ cnt ] = r->key.uc; wr[ cnt ] = 0; fresh[ cnt ] = 0; cnt++;
      continue;
    }
    if( FD_UNLIKELY( c->acct_cnt==CHAIN_ACCT_MAX || cnt==FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ) ) goto rollback;
    c->used_slot[ c->acct_cnt ] = (ushort)s;
    r = &c->acct[ c->acct_cnt++ ];
    c->tab[ s ] = (ushort)c->acct_cnt;
    r->key      = m->keys[ j ];
    r->cost     = 0UL;
    r->prog     = NULL;
    r->special  = 1;
    r->tip      = (uchar)!!fd_pack_tip_is_tip_account( fd_type_pun_const( &r->key ) );
    r->dirty    = 0;
    r->chunks   = 0UL;
    r->room     = 0UL;
    r->stamp    = (path_stamp_t){0};
    memset( &r->a, 0, sizeof(sim_acct_t) );
    memset( r->owner, 0, 32UL );
    r->a.data         = chain_empty_data;
    hold->rec [ cnt ] = r;
    pk        [ cnt ] = r->key.uc;
    wr        [ cnt ] = 0;
    fresh     [ cnt ] = 1;
    cnt++;
  }
  if( !cnt ) return 1;

  fd_accdb_acquire( accdb, f->bank->accdb_fork_id, cnt, pk, wr, hold->acc );
  hold->cnt = cnt;

  chain_acct_t *  upg_rec[ FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ];
  fission_image_t upg_img[ FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ];
  ulong           upg_cnt = 0UL;

  for( ulong i=0UL; i<cnt; i++ ) {
    chain_acct_t * r  = hold->rec[ i ];
    ulong          sz = hold->acc[ i ].lamports ? hold->acc[ i ].data_len : 0UL;
    if( !fresh[ i ] ) {
      r->a.data = sz ? hold->acc[ i ].data : chain_empty_data;
      continue;
    }
    image[ i ].known = fd_accdb_acc_version( accdb, &hold->acc[ i ], &image[ i ].line, &image[ i ].seq );
    r->stamp         = chain_stamp_of( accdb, &hold->acc[ i ] );
    if( hold->acc[ i ].lamports ) memcpy( r->owner, hold->acc[ i ].owner, 32UL );
    r->a.pubkey     = r->key.uc;
    r->a.owner      = r->owner;
    r->a.lamports   = hold->acc[ i ].lamports;
    r->a.data_len   = sz;
    r->a.rent_epoch = ULONG_MAX;
    r->a.executable = (uchar)( hold->acc[ i ].lamports && hold->acc[ i ].executable );
    r->a.data       = sz ? hold->acc[ i ].data : chain_empty_data;
    r->lam          = r->a.lamports;
    r->room         = 0UL;
    if( r->a.executable && fd_pubkey_eq( (fd_pubkey_t const *)r->owner, &fd_solana_bpf_loader_program_id ) ) {
      if( FD_LIKELY( fission_program_of( f, accdb, &r->a, &image[ i ], &r->prog ) && r->prog ) ) { r->a.data = r->prog->elf; r->special = 0; continue; }
    }
    fd_pubkey_t const * owner = (fd_pubkey_t const *)r->owner;
    r->special = fd_pubkey_eq( &r->key, &fd_sysvar_instructions_id ) || fd_pubkey_eq( owner, &fd_solana_stake_program_id ) ||
                 fd_pubkey_eq( owner, &fd_solana_vote_program_id );
    if( !r->special && !r->prog && r->a.lamports && ( fd_pubkey_eq( owner, &fd_solana_native_loader_id ) || fd_executor_pubkey_is_bpf_loader( owner ) ) ) {
      if( fd_pubkey_eq( owner, &fd_solana_bpf_loader_upgradeable_program_id ) ) {
        if( FD_UNLIKELY( !chain_acct_own( k, r ) ) ) { chain_hold_release( hold ); return 0; }
        upg_rec[ upg_cnt ] = r;
        upg_img[ upg_cnt ] = image[ i ];
        upg_cnt++;
      } else {
        r->special = !fission_program_of( f, accdb, &r->a, &image[ i ], &r->prog );
      }
    }
  }

  /* fission_program_of for upgradeable programs reads programdata via
     fd_accdb_read_one, which requires accdb to be idle. */
  if( FD_UNLIKELY( upg_cnt ) ) {
    chain_acct_t * rem_rec[ FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ];
    ulong          rem_cnt = 0UL;
    for( ulong i=0UL; i<cnt; i++ ) {
      chain_acct_t * r = hold->rec[ i ];
      if( !r->room && r->a.data_len && !( r->prog && r->a.data==r->prog->elf ) ) rem_rec[ rem_cnt++ ] = r;
    }
    chain_hold_release( hold );
    for( ulong u=0UL; u<upg_cnt; u++ ) {
      upg_rec[ u ]->special = !fission_program_of( f, accdb, &upg_rec[ u ]->a, &upg_img[ u ], &upg_rec[ u ]->prog );
    }
    if( rem_cnt ) {
      for( ulong i=0UL; i<rem_cnt; i++ ) {
        hold->rec[ i ] = rem_rec[ i ];
        pk       [ i ] = rem_rec[ i ]->key.uc;
        wr       [ i ] = 0;
      }
      fd_accdb_acquire( accdb, f->bank->accdb_fork_id, rem_cnt, pk, wr, hold->acc );
      hold->cnt = rem_cnt;
      for( ulong i=0UL; i<rem_cnt; i++ ) {
        ulong sz = hold->acc[ i ].lamports ? hold->acc[ i ].data_len : 0UL;
        rem_rec[ i ]->a.data = sz ? hold->acc[ i ].data : chain_empty_data;
      }
    }
  }
  return 1;

rollback:
  for( ulong i=0UL; i<cnt; i++ ) if( !fresh[ i ] ) hold->rec[ i ]->a.data = NULL;
  while( c->acct_cnt>base_acct_cnt ) c->tab[ c->used_slot[ --c->acct_cnt ] ] = 0U;
  return 0;
}

/* Takes over what the runtime left of the accounts transaction t may
   write.  Returns 0 if out of memory. */
static int
chain_take_over( fission_t *           f,
                 fission_worker_t *    k,
                 sim_tx_t const *      s,
                 chain_acct_t * const * rec,
                 fission_run_t const * run ) {
  fission_chains_t const * c = f->chains;
  uint q = 0U;
  for( ulong j=0UL; j<s->static_accounts_len; j++ ) {
    if( !( j<(ulong)( s->num_required_signatures-s->num_readonly_signed ) || ( j>=s->num_required_signatures && j<(ulong)( s->static_accounts_len-s->num_readonly_unsigned ) ) ) ) continue;
    if( FD_UNLIKELY( q>=run->n_post ) ) return 0;
    uint               idx = q++;
    sim_post_t const * p   = &run->post[ idx ];
    chain_acct_t *     r   = rec[ j ];
    if( c->post_unchanged[ idx ] ) continue;
    ulong              lam = p->exists ? p->lamports : 0UL;
    ulong              sz  = lam ? p->data_len : 0UL;
    if( r->a.data && lam==r->a.lamports && ( !lam || ( sz==r->a.data_len && !p->executable==!r->a.executable && !memcmp( p->owner, r->owner, 32UL ) &&
                                                       ( !sz || !memcmp( p->data, r->a.data, sz ) ) ) ) ) continue;
    uchar const * old = r->a.data;
    ulong         was = r->a.data_len;
    if( FD_UNLIKELY( sz>r->room ) ) { if( FD_UNLIKELY( !chain_acct_room( k, r, sz ) ) ) return 0; }
    /* Not compared with old: a buffer without room is followed directly by
       the next piece of the arena, which may well be p->data. */
    if( sz && p->data!=r->a.data ) memmove( (uchar *)r->a.data, p->data, sz );
    if( r->a.data==old ) { if( was>sz && r->room ) memset( (uchar *)r->a.data+sz, 0, was-sz ); }
    else                 memset( (uchar *)r->a.data+sz, 0, r->room-sz );
    if( lam ) memcpy( r->owner, p->owner, 32UL ); else memset( r->owner, 0, 32UL );
    r->a.lamports   = lam;
    r->a.data_len   = sz;
    r->a.executable = (uchar)( lam && p->executable );
    r->lam   = lam;
    r->dirty = 1;
    r->chunks = ULONG_MAX;
    r->stamp = (path_stamp_t){0};
  }
  return 1;
}

static void chain_jobs_lock  ( fission_t * f );
static void chain_jobs_unlock( fission_t * f );

/* Gives back a job that was not filled */
static void
chain_job_drop( fission_t *   f,
                chain_job_t * j ) {
  chain_jobs_lock( f );
  j->state = CHAIN_JOB_FREE;
  chain_jobs_unlock( f );
}

static uchar *
chain_job_alloc( chain_job_t * j,
                 ulong         sz ) {
  uchar * p = j->mem+j->mem_used;
  j->mem_used += fd_ulong_align_up( sz, 64UL );
  return p;
}

/* Can this account pay the fee and still be what it was?  The runtime
   lets others pay as well, and executes their transactions. */
static int
chain_can_pay( fission_t const *    f,
               chain_acct_t const * payer,
               ulong                fee ) {
  return !payer->a.data_len && !payer->a.executable && fd_pubkey_eq( (fd_pubkey_t const *)payer->owner, &fd_solana_system_program_id ) &&
         payer->a.lamports>=fee && payer->a.lamports-fee>=fd_rent_exempt_minimum_balance( &f->bank->f.rent, 0UL );
}

/* Advances the durable nonce of transaction t as its first instruction
   would, in the chain's copy of the account: paths start behind that.
   Returns the account, whose data were *old before, or NULL if the
   transaction is for the runtime to judge. */
static chain_acct_t *
chain_nonce_advance( fission_t *            f,
                     fission_worker_t *     k,
                     fd_txn_out_t *         out,
                     ulong                  t,
                     uchar                  old[ static FD_SYSTEM_PROGRAM_NONCE_DLEN ] ) {
  fd_exec_wave_txn_t const * m   = &f->meta[ t ];
  fd_txn_in_t                in  = { .txn = &f->txns[ t ], .index_in_slot = t };
  fd_txn_t const *           txn = TXN( in.txn );
  if( FD_UNLIKELY( !txn->instr_cnt || txn->instr[ 0 ].acct_cnt<2 ) ) return NULL;
  uchar const * idx = fd_txn_get_instr_accts( &txn->instr[ 0 ], in.txn->payload );
  for( ulong i=0UL; i<txn->instr[ 0 ].acct_cnt; i++ ) {
    if( FD_UNLIKELY( idx[ i ]>=m->acct_cnt ) ) return NULL;
    out->accounts.keys       [ idx[ i ] ] = m->keys[ idx[ i ] ];
    out->accounts.is_writable[ idx[ i ] ] = m->is_writable[ idx[ i ] ];
  }
  /* What the instruction asks for and the check of the transaction's age
     does not */
  if( FD_UNLIKELY( !fd_pubkey_eq( &m->keys[ idx[ 1 ] ], &fd_sysvar_recent_block_hashes_id ) ) ) return NULL;
  chain_acct_t * r = chain_acct_query( f, &m->keys[ idx[ 0 ] ], NULL );
  if( FD_UNLIKELY( !r || r->special || r->prog || r->a.data_len!=FD_SYSTEM_PROGRAM_NONCE_DLEN ) ) return NULL;
  fd_acc_t acc[ 1 ] = {0};
  acc->lamports = r->a.lamports;
  acc->data     = (uchar *)r->a.data;
  acc->data_len = r->a.data_len;
  memcpy( acc->owner, r->owner, 32UL );
  out->accounts.cnt                 = m->acct_cnt;
  out->accounts.nonce_idx_in_txn    = ULONG_MAX;
  out->accounts.account[ idx[ 0 ] ] = acc;
  int err = fd_check_transaction_age( f->bank, &in, out );
  out->accounts.account[ idx[ 0 ] ] = NULL;
  int ok  = !err && out->accounts.nonce_idx_in_txn==idx[ 0 ] && out->accounts.nonce_rollback_data_len==FD_SYSTEM_PROGRAM_NONCE_DLEN;
  out->accounts.nonce_idx_in_txn = ULONG_MAX;
  if( FD_UNLIKELY( !ok || !chain_acct_own( k, r ) ) ) return NULL;
  memcpy( old,                 r->a.data,                          FD_SYSTEM_PROGRAM_NONCE_DLEN );
  memcpy( (uchar *)r->a.data, out->accounts.nonce_rollback_data, FD_SYSTEM_PROGRAM_NONCE_DLEN );
  return r;
}

/* Has this kind made enough use of its paths to get another one? */
static int
chain_kind_earned( fission_t *          f,
                   chain_kind_t const * k ) {
  uint made = k->made, used = k->used;
  if( f->shm ) {
    fission_shm_kind_t const * q = fission_shm_kind_query( f->shm, k->key );
    if( FD_UNLIKELY( !q ) ) return 1;
    made = __atomic_load_n( &q->made, __ATOMIC_RELAXED );
    used = __atomic_load_n( &q->used, __ATOMIC_RELAXED );
  }
  return made<CHAIN_PATHS_FREE+used/CHAIN_PATHS_USES;
}

/* Sets up a job with transaction t and the accounts it names as they are
   now, but with the fee taken.  Returns NULL if its path is not to be
   recorded, at least not now: then c->pending is set if that is only
   because the recorder is busy. */
static chain_job_t *
chain_job_open( fission_t *            f,
                ulong                  t,
                sim_tx_t const *       s,
                chain_acct_t * const * rec,
                ulong                  fee ) {
  fission_chains_t * c   = f->chains;
  ulong const        cnt = s->static_accounts_len;
  if( FD_UNLIKELY( !chain_kind_earned( f, &c->kind[ c->kind_of[ t ]-1U ] ) ) ) return NULL;
  ulong const kind = c->kind[ c->kind_of[ t ]-1U ].key;
  ulong h  = kind;
  ulong sz = 8192UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    h   = fd_hash( h^rec[ i ]->a.data_len, rec[ i ]->owner, 32UL );
    sz += 2UL*( 128UL+fd_ulong_align_up( rec[ i ]->a.data_len, 64UL ) );
  }
  chain_job_t * j = NULL;
  chain_jobs_lock( f );
  int vain = c->vain[ h & (CHAIN_KIND_CNT-1UL) ].structure==h && f->block<c->vain[ h & (CHAIN_KIND_CNT-1UL) ].next_block;
  int skip = c->renew || vain;
  for( ulong i=0UL; i<CHAIN_JOB_CNT && !skip; i++ ) {
    if(      c->job[ i ].state==CHAIN_JOB_FREE ) j    = &c->job[ i ];
    else if( c->job[ i ].structure==h          ) skip = 1; /* most likely this is the path being recorded */
  }
  if( j && !skip ) { j->state = CHAIN_JOB_FILLING; j->structure = h; j->kind = kind; }
  chain_jobs_unlock( f );
  if( skip || !j ) { c->pending |= !vain; return NULL; }

  if( FD_UNLIKELY( sz>j->mem_sz ) ) {
    if( FD_UNLIKELY( f->shm ) ) {
      FD_LOG_INFO(( "slot %lu transaction %lu: %lu bytes of accounts are too many to record a path", f->bank->f.slot, t, sz ));
      chain_job_drop( f, j );
      return NULL;
    }
    void * mem = NULL;
    free( j->mem );
    if( FD_UNLIKELY( posix_memalign( &mem, 64UL, sz ) ) ) mem = NULL;
    j->mem    = mem;
    j->mem_sz = mem ? sz : 0UL;
    if( FD_UNLIKELY( !mem ) ) { chain_job_drop( f, j ); return NULL; }
  }
  j->mem_used  = 0UL;
  j->block     = f->block;
  j->slot      = f->bank->f.slot;
  j->tx        = *s;
  memcpy( j->key, s->static_accounts, 32UL*cnt );
  j->tx.static_accounts = j->key[ 0 ];
  uchar * small = chain_job_alloc( j, 4096UL ); /* a transaction is at most 1232 bytes, and so is what its instructions hold of it */
  ulong   used  = 0UL;
  for( ulong i=0UL; i<s->instructions_len; i++ ) {
    j->ix[ i ] = s->instructions[ i ];
    if( FD_UNLIKELY( used+j->ix[ i ].accounts_len+j->ix[ i ].data_len>4096UL ) ) { chain_job_drop( f, j ); return NULL; }
    memcpy( small+used, s->instructions[ i ].accounts, j->ix[ i ].accounts_len ); j->ix[ i ].accounts = small+used; used += j->ix[ i ].accounts_len;
    memcpy( small+used, s->instructions[ i ].data,     j->ix[ i ].data_len     ); j->ix[ i ].data     = small+used; used += j->ix[ i ].data_len;
  }
  j->tx.instructions = j->ix;
  for( ulong i=0UL; i<cnt; i++ ) {
    sim_acct_t const * a    = &rec[ i ]->a;
    ulong              room = fd_ulong_align_up( a->data_len, 64UL );
    uchar *            p    = chain_job_alloc( j, 64UL+room );
    memcpy( p, rec[ i ]->owner, 32UL );
    FD_STORE( ulong, p+56UL, a->lamports-( i ? 0UL : fee ) );
    if( a->data_len ) memcpy( p+64UL, a->data, a->data_len );
    memset( p+64UL+a->data_len, 0, room-a->data_len );
    j->acct[ i ] = (path_acct_t){ .lamports = (ulong *)fd_type_pun( p+56UL ), .data = p+64UL, .owner = p, .data_len = a->data_len, .program = rec[ i ]->prog ? rec[ i ]->prog->prog : NULL, .executable = a->executable };
  }
  fd_rent_t const *           rent  = &f->bank->f.rent;
  fd_epoch_schedule_t const * sched = &f->bank->f.epoch_schedule;
  j->clock = c->clock;
  j->rent  = (sim_rent_t){ rent->lamports_per_uint8_year, rent->exemption_threshold, rent->burn_percent };
  j->sched = (sim_epoch_schedule_t){ sched->slots_per_epoch, sched->leader_schedule_slot_offset, sched->warmup, sched->first_normal_epoch, sched->first_normal_slot };
  memcpy( j->sysvar, c->sysvar, sizeof(j->sysvar) );
  if( f->shm ) for( ulong i=0UL; i<2UL; i++ ) { /* the recorder does not see this tile's memory */
    sim_acct_t * a = &j->sysvar[ i ];
    if( !a->lamports ) continue;
    uchar * p = chain_job_alloc( j, 64UL+a->data_len );
    memcpy( p,      a->pubkey, 32UL );
    memcpy( p+32UL, a->owner,  32UL );
    if( a->data_len ) memcpy( p+64UL, a->data, a->data_len );
    a->pubkey = p; a->owner = p+32UL; a->data = p+64UL;
  }
  return j;
}

/* Adds what the runtime made of the transaction and hands the job to the
   recorder. */
static void
chain_job_submit( fission_t *            f,
                  chain_job_t *          j,
                  chain_acct_t * const * rec,
                  fission_run_t const *  run,
                  ulong                  named_sz ) {
  fission_chains_t * c   = f->chains;
  ulong const        cnt = j->tx.static_accounts_len;
  for( ulong i=0UL; i<cnt; i++ ) {
    sim_acct_t const * a = &rec[ i ]->a;
    /* A path cannot change the form of an account */
    if( a->data_len!=j->acct[ i ].data_len || !a->lamports!=!*j->acct[ i ].lamports || memcmp( rec[ i ]->owner, j->acct[ i ].owner, 32UL ) ) { chain_job_drop( f, j ); return; }
    uchar * p = chain_job_alloc( j, 8UL+a->data_len );
    FD_STORE( ulong, p, a->lamports );
    if( a->data_len ) memcpy( p+8UL, a->data ? a->data : j->acct[ i ].data, a->data_len );
    j->post[ i ] = p;
  }
  j->outcome = f->outcome[ run->tag ];
  j->outcome.named_sz = named_sz;
  j->err     = run->err;
  j->units   = run->units_consumed;
  j->fee     = 0UL; /* see chain_job_open */
  c->pending = 1;
  if( f->shm ) { /* programs are the recorder's, which keeps them as long as it keeps the job */
    __atomic_store_n( &j->state, CHAIN_JOB_FILLED, __ATOMIC_RELEASE );
    return;
  }
  for( ulong i=0UL; i<cnt; i++ ) f->lib.program_retain( j->acct[ i ].program );
  pthread_mutex_lock( &c->job_lock );
  j->state = CHAIN_JOB_FILLED;
  pthread_cond_broadcast( &c->job_cv );
  pthread_mutex_unlock( &c->job_lock );
  if( FD_UNLIKELY( g_fission_sync ) ) chain_recorder_drain( c );
}

/* Is the chain's copy of the accounts what the runtime left? */
static char const *
chain_differs( sim_tx_t const *       s,
               chain_acct_t * const * rec,
               path_outcome_t const * o,
               fission_run_t const *  run ) {
  if( (o->err.kind==SIM_OK)!=(run->err.kind==SIM_OK) || (o->err.kind==SIM_ERR_CUSTOM)!=(run->err.kind==SIM_ERR_CUSTOM) ||
      ( o->err.kind==SIM_ERR_CUSTOM && ( o->err.ix_index!=run->err.ix_index || o->err.custom_code!=run->err.custom_code ) ) ) return "outcome";
  if( o->units_consumed!=run->units_consumed ) return "compute units";
  if( o->fee_lamports  !=run->fee_lamports   ) return "fee";
  uint q = 0U;
  for( ulong j=0UL; j<s->static_accounts_len; j++ ) {
    if( !( j<(ulong)( s->num_required_signatures-s->num_readonly_signed ) || ( j>=s->num_required_signatures && j<(ulong)( s->static_accounts_len-s->num_readonly_unsigned ) ) ) ) continue;
    if( q>=run->n_post ) return "accounts given";
    sim_post_t const * p   = &run->post[ q++ ];
    sim_acct_t const * a   = &rec[ j ]->a;
    ulong              lam = p->exists ? p->lamports : 0UL;
    if( lam!=rec[ j ]->lam ) return "lamports";
    if( lam && ( p->data_len!=a->data_len || !p->executable!=!a->executable || memcmp( p->owner, rec[ j ]->owner, 32UL ) || ( a->data_len && memcmp( p->data, a->data, a->data_len ) ) ) ) return "an account";
  }
  return NULL;
}

#define CHAIN_TXN_DONE (1)
#define CHAIN_TXN_STOP (0)  /* the chain ends before this one */
#define CHAIN_TXN_BAD  (-1) /* nothing the chain did is to be used */

/* Books the time since *t under a stage. */
static inline void
chain_lap( fission_chains_t * c,
           ulong *            t,
           int                stage ) {
  if( FD_LIKELY( !g_fission_report ) ) return;
  ulong now = fission_now_ns();
  c->stage_ns[ stage ] += now-*t;
  *t = now;
}

static void
fission_shm_note_kind( fd_exec_fission_shm_t * shm,
                       ulong                   key,
                       int                     held,
                       ulong                   block );

static int
chain_txn( fission_t *        f,
           fission_worker_t * k,
           uint               w,
           ulong              t,
           ulong *            _held,
           ulong *            _full ) {
  fission_chains_t * c   = f->chains;
  fd_runtime_t *     rt  = fission_rt( f, w );
  fd_txn_out_t *     out = fission_out( f, w );
  ulong              lap = g_fission_report ? fission_now_ns() : 0UL;
  long               tick0 = f->tile_result ? fd_tickcount() : 0L;
  if( FD_UNLIKELY( !fission_prepare_txn( f, k, out, rt->status_cache, t, 1 ) || f->full[ t ] ) ) return CHAIN_TXN_STOP;
  chain_lap( c, &lap, CHAIN_STAGE_PREPARE );
  sim_tx_t *   s = &f->sim_tx[ t ];
  chain_hold_t hold[ 1 ];
  if( FD_UNLIKELY( !chain_load( f, k, rt->accdb, t, hold ) ) ) return CHAIN_TXN_STOP;

  chain_acct_t * rec [ SIM_MAX_TX_ACCOUNTS ];
  path_acct_t    acct[ SIM_MAX_TX_ACCOUNTS ];
  ulong const    cnt    = s->static_accounts_len;
  int            queued = 0;
  for( ulong j=0UL; j<cnt; j++ ) {
    chain_acct_t * r = rec[ j ] = chain_acct_query( f, (fd_pubkey_t const *)( s->static_accounts+32UL*j ), NULL );
    if( FD_UNLIKELY( r->special ) ) { chain_hold_release( hold ); return CHAIN_TXN_STOP; }
    void * prog = NULL;
    if( r->prog ) {
      if( FD_UNLIKELY( g_fission_sync ) ) {
        pthread_mutex_lock( &f->lock );
        while( r->prog->state==FISSION_PROG_QUEUED ) pthread_cond_wait( &f->cv, &f->lock );
        pthread_mutex_unlock( &f->lock );
      }
      int state = __atomic_load_n( &r->prog->state, __ATOMIC_ACQUIRE );
      if( FD_UNLIKELY( state==FISSION_PROG_QUEUED ) ) {
        __atomic_fetch_add( &r->prog->want, 1U, __ATOMIC_RELAXED );
        queued = 1;
        continue; /* it may not be the only one */
      }
      if( FD_UNLIKELY( state!=FISSION_PROG_READY ) ) { chain_hold_release( hold ); return CHAIN_TXN_STOP; }
      prog = r->prog->prog;
    }
    if( FD_LIKELY( r->a.lamports ) ) f->tx[ t ].named_sz += FD_TRANSACTION_ACCOUNT_BASE_SIZE+r->a.data_len;
    acct[ j ] = (path_acct_t){ .lamports = &r->lam, .data = (uchar *)r->a.data, .owner = r->owner, .data_len = r->a.data_len, .program = prog, .executable = r->a.executable };
  }
  if( FD_UNLIKELY( queued ) ) {
    chain_hold_release( hold );
    c->pending = 1;
    if( !*_held ) c->quit[ c->node_of[ t ] ] = 1; /* the others most likely need it too */
    return CHAIN_TXN_STOP;
  }

  int   ran    = 0;
  ulong run_ns = 0UL;
  #define RUN() do {                                                                              \
    sim_acct_t state[ SIM_MAX_TX_ACCOUNTS ];                                                      \
    ulong      n = 0UL;                                                                           \
    for( ulong j=0UL; j<cnt; j++ ) if( rec[ j ]->dirty ) state[ n++ ] = rec[ j ]->a;              \
    memset( &c->run, 0, offsetof( fission_run_t, post ) );                                        \
    memset( c->post_unchanged, 0, sizeof(c->post_unchanged) );                                    \
    f->in_chain = 1;                                                                              \
    ulong t0 = fission_now_ns();                                                                  \
    ran    = !fission_execute( f, w, t, state, n, &c->run );                                      \
    run_ns = fission_now_ns()-t0;                                                                 \
    f->in_chain = 0;                                                                              \
  } while(0)

  chain_lap( c, &lap, CHAIN_STAGE_LOAD );
  int check = g_fission_mode==FD_EXEC_FISSION_VERIFY || !( ++c->recheck % g_fission_recheck );
  c->checking = check;
  if( FD_UNLIKELY( check ) ) {
    for( ulong j=0UL; j<cnt; j++ ) {
      if( FD_UNLIKELY( !chain_acct_own( k, rec[ j ] ) ) ) { chain_hold_release( hold ); c->checking = 0; return CHAIN_TXN_STOP; }
      acct[ j ].data = (uchar *)rec[ j ]->a.data;
    }
    chain_hold_release( hold );
    RUN();
    if( FD_UNLIKELY( !ran ) ) { c->checking = 0; return CHAIN_TXN_STOP; }
  }
  chain_lap( c, &lap, CHAIN_STAGE_FULL );

  /* The fee is taken whatever becomes of the transaction, and paths
     start from there. */
  chain_acct_t * payer = rec[ 0 ];
  ulong const    fee   = f->tx[ t ].execution_fee+f->tx[ t ].priority_fee;
  int const      pays  = chain_can_pay( f, payer, fee );
  ulong          tips  = 0UL;
  path_outcome_t o[ 1 ];
  int            held = 0;
  uchar          nonce_old[ FD_SYSTEM_PROGRAM_NONCE_DLEN ];
  chain_acct_t * nonce = NULL;
  if( FD_UNLIKELY( f->tx[ t ].nonce && pays ) ) {
    nonce = chain_nonce_advance( f, k, out, t, nonce_old );
    if( FD_UNLIKELY( !nonce ) ) { chain_hold_release( hold ); c->checking = 0; return CHAIN_TXN_STOP; }
    for( ulong j=0UL; j<cnt; j++ ) if( rec[ j ]==nonce ) acct[ j ].data = (uchar *)nonce->a.data;
    nonce->stamp = (path_stamp_t){0};
    s->host_rules |= SIM_HOST_NONCE;
  }
  if( FD_LIKELY( pays ) ) {
    payer->lam = payer->a.lamports-fee;
    if( FD_LIKELY( f->lib.path_run_write ) ) {
      path_stamp_t stamps[ SIM_MAX_TX_ACCOUNTS ];
      for( ulong j=0UL; j<cnt; j++ ) stamps[ j ] = rec[ j ]->stamp;
      chain_write_ctx_t wctx = { .k = k, .rec = rec, .acct = acct, .oom = 0 };
      held = f->lib.path_run_write( c->paths, s, acct, stamps, &c->clock, c->memo, chain_path_write, &wctx, o );
      if( FD_UNLIKELY( wctx.oom ) ) { chain_hold_release( hold ); c->checking = 0; return CHAIN_TXN_BAD; }
    } else {
      for( ulong j=0UL; j<cnt; j++ ) {
        if( !( j<(ulong)( s->num_required_signatures-s->num_readonly_signed ) || ( j>=s->num_required_signatures && j<(ulong)( s->static_accounts_len-s->num_readonly_unsigned ) ) ) ) continue;
        if( FD_UNLIKELY( !chain_acct_own( k, rec[ j ] ) ) ) { chain_hold_release( hold ); c->checking = 0; return CHAIN_TXN_STOP; }
        acct[ j ].data = (uchar *)rec[ j ]->a.data;
      }
      held = f->lib.path_run( c->paths, s, acct, NULL, &c->clock, c->memo, o );
    }
    if( FD_LIKELY( held ) ) o->fee_lamports = fee;
    else                    payer->lam = payer->a.lamports;
  }
  fission_outcome_t const * oc;
  chain_lap( c, &lap, CHAIN_STAGE_PATH );
  if( FD_LIKELY( held ) ) {
    for( ulong i=0UL; i<2UL; i++ ) for( ulong b=o->wrote[ i ]; b; b&=b-1UL ) {
      chain_acct_t * r = rec[ 64UL*i+(ulong)fd_ulong_find_lsb( b ) ];
      if( FD_UNLIKELY( !chain_acct_own( k, r ) ) ) { chain_hold_release( hold ); c->checking = 0; return CHAIN_TXN_BAD; }
    }
    if( FD_UNLIKELY( !chain_acct_own( k, payer ) ) ) { chain_hold_release( hold ); c->checking = 0; return CHAIN_TXN_BAD; }
    chain_hold_release( hold );
    if( FD_LIKELY( o->err.kind==SIM_OK ) ) for( ulong j=0UL; j<cnt; j++ ) { /* as fd_execute_txn */
      if( FD_UNLIKELY( rec[ j ]->tip ) ) tips += fd_ulong_sat_sub( *acct[ j ].lamports, rec[ j ]->a.lamports );
    }
    if( FD_UNLIKELY( check ) ) {
      char const * differs = chain_differs( s, rec, o, &c->run );
      if( !differs && tips!=f->outcome[ c->run.tag ].tips ) differs = "tips";
      /* chain_differs knows custom errors and "another one".  What replay
         and clients are told is the error of the recorded transaction. */
      fission_outcome_t const * told = &c->outcome[ o->tag ];
      fission_outcome_t const * real = &f->outcome[ c->run.tag ];
      if( !differs && ( told->txn_err!=real->txn_err || told->exec_err!=real->exec_err ) ) differs = "error";
      FD_ATOMIC_FETCH_AND_ADD( &g_fission_stats.confirmed, 1UL );
      if( FD_UNLIKELY( differs ) ) {
        FD_ATOMIC_FETCH_AND_ADD( &g_fission_stats.contradicted, 1UL );
        if( g_fission_mode==FD_EXEC_FISSION_VERIFY ) FD_LOG_ERR(( "fd_exec_fission: slot %lu transaction %lu: %s: not on the kept path what it is in the runtime", f->bank->f.slot, t, differs ));
        FD_LOG_WARNING(( "fd_exec_fission: slot %lu transaction %lu: %s: not on the kept path what it is in the runtime.  The path is not used any more.", f->bank->f.slot, t, differs ));
        f->lib.path_drop( c->paths, o->path );
        c->checking = 0;
        return CHAIN_TXN_BAD;
      }
    }
    for( ulong i=0UL; i<2UL; i++ ) for( ulong b=o->wrote[ i ]; b; b&=b-1UL ) {
      chain_acct_t * r = rec[ 64UL*i+(ulong)fd_ulong_find_lsb( b ) ];
      if( FD_UNLIKELY( !f->lib.path_run_write ) ) r->chunks = ULONG_MAX; /* path_run wrote directly */
      r->dirty      = 1;
      r->a.lamports = r->lam;
    }
    payer->dirty      = 1;
    payer->a.lamports = payer->lam;
    if( FD_UNLIKELY( nonce ) ) {
      nonce->dirty  = 1; /* also if the transaction failed */
      nonce->chunks = ULONG_MAX;
      c->run_nonce++;
    }
    oc = &c->outcome[ o->tag ];
    (*_held)++;
  } else {
    chain_job_t * j = pays ? chain_job_open( f, t, s, rec, fee ) : NULL;
    chain_hold_release( hold );
    if( FD_UNLIKELY( nonce ) ) memcpy( (uchar *)nonce->a.data, nonce_old, FD_SYSTEM_PROGRAM_NONCE_DLEN ); /* the runtime does it itself */
    if( !ran ) RUN();
    int worth = run_ns>=CHAIN_WORTH_NS || g_fission_sync;
    c->not_worth |= !worth;
    if( FD_UNLIKELY( !ran ) ) { if( j ) chain_job_drop( f, j ); c->checking = 0; return CHAIN_TXN_STOP; }
    if( FD_UNLIKELY( !chain_take_over( f, k, s, rec, &c->run ) ) ) { if( j ) chain_job_drop( f, j ); c->checking = 0; return CHAIN_TXN_BAD; }
    if( j ) { if( FD_LIKELY( worth && c->run.fee_lamports==fee ) ) chain_job_submit( f, j, rec, &c->run, f->tx[ t ].named_sz ); else chain_job_drop( f, j ); }
    oc = &f->outcome[ c->run.tag ];
    o->units_consumed = c->run.units_consumed;
    o->fee_lamports   = c->run.fee_lamports;
    o->err            = c->run.err;
    (*_full)++;
  }
  c->checking = 0;
  #undef RUN
  chain_lap( c, &lap, CHAIN_STAGE_FULL );

  ulong cost;
  if( FD_UNLIKELY( !fission_settle_txn( f, k, out, t, oc, !held, o->units_consumed, o->fee_lamports, o->err.kind==SIM_OK, &cost ) ) ) {
    f->lib.path_drop( c->paths, o->path );
    return CHAIN_TXN_BAD;
  }
  k->tips += tips;
  if( f->tile_result ) f->tile_result[ t ].tips += tips;
  if( FD_UNLIKELY( f->tx[ t ].nonce ) ) f->full[ t ] = 2; /* not for the status cache */
  for( ulong j=0UL; j<cnt; j++ ) {
    if( j<(ulong)( s->num_required_signatures-s->num_readonly_signed ) || ( j>=s->num_required_signatures && j<(ulong)( s->static_accounts_len-s->num_readonly_unsigned ) ) ) rec[ j ]->cost += cost;
  }
  chain_kind_t * kind = &c->kind[ c->kind_of[ t ]-1U ];
  if( held ) { kind->held++; kind->used++; } else kind->full++;
  if( FD_UNLIKELY( kind->held+kind->full>=1024U ) ) { kind->held /= 2U; kind->full /= 2U; }
  if( f->shm ) fission_shm_note_kind( f->shm, kind->key, held, f->block );
  if( held ) chain_kind_news( f, kind->key, f->block, 1, 1U );
  if( FD_UNLIKELY( fd_zk_execwit ) ) {
    fd_zk_execwit_msg_t * m = fd_zk_execwit_step( f->bank, &f->txns[t], t, !!f->tile_result,
                                                   cnt, oc->txn_err, o->fee_lamports, o->units_consumed );
    if( m ) {
      /* rec[] follows the simulator permutation, which places ALT
         writables before static read-only keys. Export in message order
         so that every flag stays with its key. */
      if( ran && fd_zk_execwit_cpi_enabled ) fd_zk_execwit_step_cpi( m, out );
      for( ulong j=0UL; j<cnt; j++ ) {
        chain_acct_t const * r = chain_acct_query( f, &f->meta[t].keys[j], NULL );
        FD_TEST( r );
        fd_zk_execwit_step_account( m, rt->accdb, f->bank, r->key.uc, f->meta[t].is_writable[j],
                                    r->dirty, r->a.lamports, r->owner, r->a.executable, r->a.data, r->a.data_len );
      }
      fd_zk_execwit_post( m, rt->accdb, f->bank );
    }
  }
  if( f->tile_result ) { f->tile_result[ t ].tick_start = tick0; f->tile_result[ t ].tick_end = fd_tickcount(); }
  chain_lap( c, &lap, CHAIN_STAGE_SETTLE );
  return CHAIN_TXN_DONE;
}

/* fd_exec_fission_run_chain, also for a tile */
static uint
chain_run( fission_t * f,
           uint        w,
           uint        first ) {
  fission_chains_t * c = f->chains;
  if( FD_UNLIKELY( f->ruled_out || c->quit[ c->node_of[ first ] ] ) ) return first;
  fd_runtime_t *     rt = fission_rt( f, w );
  fission_worker_t * k  = &f->worker[ w ];
  fd_bank_t *        bank = f->bank;

  if( FD_UNLIKELY( pthread_mutex_trylock( &c->lock ) ) ) return first;
  ulong t0 = fission_now_ns();
  fission_arena_reset( &k->arena );
  k->failed = 0;
  memset( &k->totals, 0, sizeof(k->totals) );
  k->block_cost = k->allocated_sz = k->tips = 0UL;
  k->tip_delta  = 0L;
  if( FD_LIKELY( c->acct_cnt<=512UL ) ) {
    for( ulong i=0UL; i<c->acct_cnt; i++ ) c->tab[ c->used_slot[ i ] ] = 0U;
  } else memset( c->tab, 0, sizeof(c->tab) );
  c->acct_cnt = 0UL;
  c->pending  = 0;
  c->not_worth = 0;
  c->run_nonce = 0UL;

  fd_runtime_sysvar_cache_refresh( rt, bank );
  fd_sol_sysvar_clock_t clock[ 1 ];
  ulong held = 0UL, full = 0UL;
  uint  t    = first;
  int   rc   = CHAIN_TXN_STOP;
  if( FD_UNLIKELY( fd_zk_execwit ) ) fd_zk_execwit_group_begin();
  if( FD_LIKELY( fd_sysvar_cache_clock_read( rt->sysvar_cache, clock ) ) ) {
    c->clock = (sim_clock_t){ clock->slot, clock->epoch_start_timestamp, clock->epoch, clock->leader_schedule_epoch, clock->unix_timestamp };
    while( t!=UINT_MAX ) {
      rc = chain_txn( f, k, w, t, &held, &full );
      if( FD_UNLIKELY( rc!=CHAIN_TXN_DONE ) ) break;
      t = c->node_next[ t ];
      /* What waits for a member waits for the whole chain.  So one that is
         only being tried ends when the runtime has executed a transaction:
         its path is on the way to the recorder. */
      if( FD_UNLIKELY( full && f->shm && !fission_kind_is_warm( f->shm, c->kind[ c->kind_of[ first ]-1U ].key ) ) ||
          FD_UNLIKELY( full>=CHAIN_MISS_MAX && full>held && !g_fission_sync ) ) { /* the DAG does this better */
        c->quit[ c->node_of[ first ] ] = 1;
        break;
      }
    }
  }

  if( !held && !c->pending ) chain_kind_news( f, c->kind[ c->kind_of[ first ]-1U ].key, f->block, 0, c->not_worth ? CHAIN_NOT_WORTH : 1U );

  /* All of it, or nothing */
  ulong lap = fission_now_ns();
  int done = rc!=CHAIN_TXN_BAD && t!=first;
  if( FD_LIKELY( done ) ) {
    fd_pubkey_t const ** key = fission_alloc( &k->arena, 8UL, c->acct_cnt*sizeof(fd_pubkey_t const *) );
    ulong *              sum = fission_alloc( &k->arena, 8UL, c->acct_cnt*sizeof(ulong) );
    ulong                n   = 0UL;
    done = key && sum;
    for( ulong i=0UL; i<c->acct_cnt && done; i++ ) if( c->acct[ i ].cost ) { key[ n ] = &c->acct[ i ].key; sum[ n++ ] = c->acct[ i ].cost; }
    /* Which transaction it is that does not fit is for the ordinary
       executor to say */
    done = done && fd_cost_tracker_try_add_costs( fission_cost_tracker( bank ), key, sum, n, k->block_cost, k->allocated_sz )==FD_COST_TRACKER_SUCCESS;
  }
  if( FD_LIKELY( done ) ) {
    sim_acct_t const * batch[ FISSION_STORE_MAX ];
    ulong              chunks[ FISSION_STORE_MAX ];
    ulong              n = 0UL;
    for( ulong i=0UL; i<c->acct_cnt; i++ ) {
      if( !c->acct[ i ].dirty ) continue;
      chunks[ n ] = c->acct[ i ].chunks;
      batch[ n++ ] = &c->acct[ i ].a;
      if( n==FISSION_STORE_MAX ) { fission_store_accounts( f, rt->accdb, batch, chunks, n ); n = 0UL; }
    }
    if( n ) fission_store_accounts( f, rt->accdb, batch, chunks, n );
    if( k->tips ) FD_ATOMIC_FETCH_AND_ADD( &bank->f.tips, k->tips );
    (void)fd_runtime_add_txn_totals( bank, &k->totals );
    if( rt->status_cache ) for( uint i=first; i!=t; i=c->node_next[ i ] ) {
      fd_txn_p_t const * tp = &f->txns[ i ];
      if( FD_UNLIKELY( f->full[ i ] ) ) continue;
      fd_txncache_insert( rt->status_cache, bank->txncache_fork_id, tp->payload+TXN( tp )->recent_blockhash_off, f->tx[ i ].msg_hash.uc );
    }
    c->block_held  += held;
    c->block_nonce += c->run_nonce;
    c->block_full += full;
    FD_ATOMIC_FETCH_AND_ADD( &g_fission_stats.chains,     1UL  );
    FD_ATOMIC_FETCH_AND_ADD( &g_fission_stats.chain_held, held );
    FD_ATOMIC_FETCH_AND_ADD( &g_fission_stats.chain_nonce, c->run_nonce );
    FD_ATOMIC_FETCH_AND_ADD( &g_fission_stats.chain_full, full );
  }
  if( FD_UNLIKELY( fd_zk_execwit ) ) fd_zk_execwit_group_end( bank, done );
  chain_lap( c, &lap, CHAIN_STAGE_STORE );
  c->block_ns += fission_now_ns()-t0;
  pthread_mutex_unlock( &c->lock );
  return done ? t : first;
}

uint
fd_exec_fission_run_chain( fd_exec_wave_pool_t * pool,
                           uint                  w,
                           uint                  first ) {
  return chain_run( fd_exec_wave_pool_ext( pool, FD_EXEC_WAVE_EXT_FISSION ), w, first );
}

void
fd_exec_fission_end_block( fd_exec_wave_pool_t * pool ) {
  fission_t * f = fd_exec_wave_pool_ext( pool, FD_EXEC_WAVE_EXT_FISSION );
  if( !f || !f->chains || !f->chains->paths || !f->chains->chain_cnt ) return;
  fission_chains_t * c = f->chains;
  path_stats_t       st[ 1 ];
  f->lib.path_stats( c->paths, st );
  g_fission_stats.paths     = st->n_published-st->n_dropped;
  g_fission_stats.record_ns = st->record_ns;
  if( FD_UNLIKELY( g_fission_report ) ) {
    fprintf( stderr, "fission_chains slot %lu txns %lu chains %lu held %lu full %lu nonce %lu run_ms %.3f paths %lu structures %lu recorded %lu unproved %lu given_up %lu dropped %lu record_ms %.3f certify_ms %.3f "
                     "prepare_ms %.3f load_ms %.3f path_ms %.3f full_ms %.3f settle_ms %.3f store_ms %.3f\n",
             f->bank->f.slot, f->txn_cnt, c->chain_cnt, c->block_held, c->block_full, c->block_nonce, (double)c->block_ns/1e6,
             st->n_paths, st->n_structures, st->n_recorded, st->n_unproved, st->n_given_up, st->n_dropped, (double)st->record_ns/1e6, (double)st->certify_ns/1e6,
             (double)c->stage_ns[ 0 ]/1e6, (double)c->stage_ns[ 1 ]/1e6, (double)c->stage_ns[ 2 ]/1e6, (double)c->stage_ns[ 3 ]/1e6, (double)c->stage_ns[ 4 ]/1e6, (double)c->stage_ns[ 5 ]/1e6 );
  }
  c->chain_cnt = 0UL;
}

/* ============================================================================
 * Chains in a validator's tiles
 * ============================================================================ */

#define FISSION_SHM_MAGIC    (0xf17eda2cef155104UL)
#define FISSION_SHM_PROG_CNT (512UL)
#define FISSION_SHM_ELF_SZ   (256UL<<20)
#define FISSION_SHM_RENEW    (4096UL) /* slots between discarding everything for want of room */
#define FISSION_SHM_PATH_SZ  (96UL<<20)
#define FISSION_SHM_JOB_SZ   (4UL<<20)
#define FISSION_TILE_ARENA   (48UL<<20) /* a chain's accounts, and copies of what the runtime left */

/* The code of paths calls the library through a table that is at this
   address in every process, but not the same in any two: they have the
   library at different places. */
#define FISSION_CALLS_ADDR   (FD_SHMEM_FIXED_ADDR0+(2UL<<40))

static int
fission_calls_new( void ) {
  void * p = mmap( (void *)FISSION_CALLS_ADDR, 4096UL, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE, -1, 0 );
  if( FD_LIKELY( p==(void *)FISSION_CALLS_ADDR ) ) return 1;
  if( p!=MAP_FAILED ) munmap( p, 4096UL );
  else if( errno==EEXIST ) return 1; /* all tiles are threads of one process */
  FD_LOG_WARNING(( "mmap(%#lx) failed (%i-%s)", FISSION_CALLS_ADDR, errno, fd_io_strerror( errno ) ));
  return 0;
}

/* Everything below that a tile may change while others look at it is
   accessed with atomics, or belongs to whoever holds the lock or has
   moved a job to a state of its own.

   A tile sets its busy flag for as long as it uses paths, programs or
   jobs.  To discard them, the recorder first sets paths to NULL and then
   waits for all flags to be 0: a tile that sets its flag later finds
   NULL. */
struct __attribute__((aligned(4096))) fd_exec_fission_shm {
  ulong magic;
  ulong tile_cnt;
  ulong seed;

  void * paths;     /* the library's store, NULL if there is none */
  ulong  gen;       /* counts stores: the next one is at the same address */
  ulong  env;       /* chain_env of the blocks that paths are good for */
  int    renew;     /* somebody wants another store, */
  ulong  renew_env; /* for these blocks */
  ulong  renew_slot; /* before this one, what finds no room does without */

  int             lock;    /* for the two below, and for jobs */
  ulong           elf_used;
  ulong           prog_cnt;
  fission_prog_t  prog[ FISSION_SHM_PROG_CNT ]; /* does not change once it is counted, but for what the recorder adds */

  uint            recorded; /* jobs in state CHAIN_JOB_RECORDED */
  chain_job_t     job    [ CHAIN_JOB_CNT  ];
  chain_vain_t    vain   [ CHAIN_KIND_CNT ];
  fission_outcome_t outcome[ CHAIN_PATH_MAX ];

  /* How transactions of a kind fared, in sets as chain_kind_set says.
     Only of kinds that were in chains.  A hint: tiles that need a place
     at the same time may take it from each other. */
  fission_shm_kind_t kind[ CHAIN_KIND_CNT ];

  fd_exec_fission_shm_stats_t stats;

  struct { int busy; } __attribute__((aligned(128))) tile[ FD_EXEC_FISSION_TILE_MAX ];

  /* followed by, each on a page boundary:
       uchar                   job_mem[ CHAIN_JOB_CNT ][ FISSION_SHM_JOB_SZ ]
       uchar                   elf[ FISSION_SHM_ELF_SZ ]
       uchar                   path[ FISSION_SHM_PATH_SZ ] */
};

static inline uchar * fission_shm_job_mem( fd_exec_fission_shm_t * shm ) { return (uchar *)(shm+1); }
static inline uchar * fission_shm_elf    ( fd_exec_fission_shm_t * shm ) { return fission_shm_job_mem( shm )+CHAIN_JOB_CNT*FISSION_SHM_JOB_SZ; }
static inline uchar * fission_shm_path   ( fd_exec_fission_shm_t * shm ) { return fission_shm_elf( shm )+FISSION_SHM_ELF_SZ; }

FD_FN_CONST ulong fd_exec_fission_shm_align( void ) { return alignof(fd_exec_fission_shm_t); }

FD_FN_CONST ulong
fd_exec_fission_shm_footprint( ulong tile_cnt ) {
  if( FD_UNLIKELY( !tile_cnt || tile_cnt>FD_EXEC_FISSION_TILE_MAX ) ) return 0UL;
  return sizeof(fd_exec_fission_shm_t)+CHAIN_JOB_CNT*FISSION_SHM_JOB_SZ+FISSION_SHM_ELF_SZ+FISSION_SHM_PATH_SZ;
}

void *
fd_exec_fission_shm_new( void * mem,
                         ulong  tile_cnt ) {
  if( FD_UNLIKELY( !mem || !fd_ulong_is_aligned( (ulong)mem, fd_exec_fission_shm_align() ) || !fd_exec_fission_shm_footprint( tile_cnt ) ) ) {
    FD_LOG_WARNING(( "invalid mem or tile_cnt" ));
    return NULL;
  }
  fd_exec_fission_shm_t * shm = mem;
  memset( shm, 0, sizeof(fd_exec_fission_shm_t) );
  shm->tile_cnt = tile_cnt;
  /* A block must not be able to pick addresses that collide */
  if( FD_UNLIKELY( !fd_rng_secure( &shm->seed, sizeof(ulong) ) ) ) return NULL;
  __atomic_store_n( &shm->magic, FISSION_SHM_MAGIC, __ATOMIC_RELEASE );
  return mem;
}

fd_exec_fission_shm_t *
fd_exec_fission_shm_join( void * mem ) {
  fd_exec_fission_shm_t * shm = mem;
  if( FD_UNLIKELY( !shm || __atomic_load_n( &shm->magic, __ATOMIC_ACQUIRE )!=FISSION_SHM_MAGIC ) ) return NULL;
  return shm;
}

void
fd_exec_fission_shm_stats( fd_exec_fission_shm_t const * shm,
                           fd_exec_fission_shm_stats_t * out ) {
  *out = shm->stats;
}

static void
fission_spin_lock( int * lock ) {
  while( FD_UNLIKELY( __atomic_exchange_n( lock, 1, __ATOMIC_ACQUIRE ) ) ) while( __atomic_load_n( lock, __ATOMIC_RELAXED ) ) FD_SPIN_PAUSE();
}

static void
fission_spin_unlock( int * lock ) {
  __atomic_store_n( lock, 0, __ATOMIC_RELEASE );
}

static void
chain_jobs_lock( fission_t * f ) {
  if( f->shm ) fission_spin_lock( &f->shm->lock );
  else         pthread_mutex_lock( &f->chains->job_lock );
}

static void
chain_jobs_unlock( fission_t * f ) {
  if( f->shm ) fission_spin_unlock( &f->shm->lock );
  else         pthread_mutex_unlock( &f->chains->job_lock );
}

static inline void
fission_shm_ask_renew( fd_exec_fission_shm_t * shm,
                       ulong                   env ) {
  __atomic_store_n( &shm->renew_env, env, __ATOMIC_RELAXED );
  __atomic_store_n( &shm->renew,     1,   __ATOMIC_RELEASE );
}

/* Something finds no room in this slot.  Starting over loses every path
   there is, so that has to be rare.  Returns 0 if it is not time. */
static int
fission_shm_no_room( fd_exec_fission_shm_t * shm,
                     ulong                   slot ) {
  ulong next = __atomic_load_n( &shm->renew_slot, __ATOMIC_RELAXED );
  if( FD_LIKELY( slot<next ) ) return 0;
  if( __atomic_compare_exchange_n( &shm->renew_slot, &next, slot+FISSION_SHM_RENEW, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED ) ) fission_shm_ask_renew( shm, shm->env );
  return 1;
}

/* Returns NULL if nothing is known of that kind */
static fission_shm_kind_t *
fission_shm_kind_query( fd_exec_fission_shm_t * shm,
                        ulong                   key ) {
  fission_shm_kind_t * set = &shm->kind[ chain_kind_set( key ) ];
  for( ulong i=0UL; i<CHAIN_KIND_WAYS; i++ ) if( __atomic_load_n( &set[ i ].key, __ATOMIC_ACQUIRE )==key ) return &set[ i ];
  return NULL;
}

static int
fission_kind_is_warm( fd_exec_fission_shm_t * shm,
                      ulong                   key ) {
  fission_shm_kind_t const * k = fission_shm_kind_query( shm, key );
  return k && fission_shm_is_warm( __atomic_load_n( &k->held, __ATOMIC_RELAXED ), __atomic_load_n( &k->full, __ATOMIC_RELAXED ) );
}

static fission_shm_kind_t *
fission_shm_kind_get( fd_exec_fission_shm_t * shm,
                      ulong                   key,
                      ulong                   block ) {
  fission_shm_kind_t * k = fission_shm_kind_query( shm, key );
  if( FD_LIKELY( k ) ) {
    if( FD_UNLIKELY( __atomic_load_n( &k->block, __ATOMIC_RELAXED )<block ) ) __atomic_store_n( &k->block, block, __ATOMIC_RELAXED );
    return k;
  }
  fission_shm_kind_t * set = &shm->kind[ chain_kind_set( key ) ];
  k = set;
  for( ulong i=1UL; i<CHAIN_KIND_WAYS; i++ ) if( __atomic_load_n( &set[ i ].block, __ATOMIC_RELAXED )<__atomic_load_n( &k->block, __ATOMIC_RELAXED ) ) k = &set[ i ];
  __atomic_store_n( &k->held, 0U,  __ATOMIC_RELAXED );
  __atomic_store_n( &k->full, 0U,  __ATOMIC_RELAXED );
  __atomic_store_n( &k->good, 0U,  __ATOMIC_RELAXED );
  __atomic_store_n( &k->vain, 0U,  __ATOMIC_RELAXED );
  __atomic_store_n( &k->made, 0U,  __ATOMIC_RELAXED );
  __atomic_store_n( &k->used, 0U,  __ATOMIC_RELAXED );
  __atomic_store_n( &k->block, block, __ATOMIC_RELAXED );
  __atomic_store_n( &k->key,   key,   __ATOMIC_RELEASE );
  return k;
}

static void
fission_shm_note_kind( fd_exec_fission_shm_t * shm,
                       ulong                   key,
                       int                     held,
                       ulong                   block ) {
  fission_shm_kind_t * k = fission_shm_kind_get( shm, key, block );
  uint n = __atomic_add_fetch( held ? &k->held : &k->full, 1U, __ATOMIC_RELAXED );
  if( held ) __atomic_fetch_add( &k->used, 1U, __ATOMIC_RELAXED );
  if( FD_UNLIKELY( n>=64U ) ) { /* what was long ago counts less */
    __atomic_store_n( &k->held, __atomic_load_n( &k->held, __ATOMIC_RELAXED )/2U, __ATOMIC_RELAXED );
    __atomic_store_n( &k->full, __atomic_load_n( &k->full, __ATOMIC_RELAXED )/2U, __ATOMIC_RELAXED );
  }
}

/* Says that something was found for a kind, or that something was tried
   in vain. */
static void
chain_kind_news( fission_t * f,
                 ulong       key,
                 ulong       block,
                 int         good,
                 uint        cnt ) {
  if( f->shm ) {
    fission_shm_kind_t * k = fission_shm_kind_get( f->shm, key, block );
    __atomic_fetch_add( good ? &k->good : &k->vain, cnt, __ATOMIC_RELAXED );
    return;
  }
  chain_kind_t * set = &f->chains->kind[ chain_kind_set( key ) ];
  for( ulong i=0UL; i<CHAIN_KIND_WAYS; i++ ) if( set[ i ].key==key ) __atomic_fetch_add( good ? &set[ i ].good : &set[ i ].vain, cnt, __ATOMIC_RELAXED );
}

/* As fission_prog_query, with a table that all tiles share.  The caller
   is busy. */
static fission_prog_t *
fission_shm_prog_query( fission_t *             f,
                        fd_pubkey_t const *     key,
                        uchar const *           elf,
                        ulong                   elf_sz,
                        fission_image_t const * image ) {
  /* Images have up to 10 MiB, and chains wait while they are compared.
     A program does not change within a block, and if its bytes are where
     they were in an earlier one, they are the same. */
  fd_exec_fission_shm_t * shm = f->shm;
  ulong s = fd_hash( f->tab_seed, key, sizeof(fd_pubkey_t) ) & (FISSION_TILE_PROG_CNT-1UL);
  while( f->tile_prog[ s ].prog && !fd_pubkey_eq( &f->tile_prog[ s ].key, key ) ) s = (s+1UL) & (FISSION_TILE_PROG_CNT-1UL);
  __typeof__(&f->tile_prog[ 0 ]) have = &f->tile_prog[ s ]; /* never full: there are fewer programs */
  fission_prog_t * p = NULL;
  if( FD_LIKELY( have->prog && have->elf_sz==elf_sz && ( have->bank_seq==f->bank->bank_seq || fission_image_eq( &have->image, image ) ) ) ) p = have->prog;
  if( FD_UNLIKELY( p && g_fission_mode==FD_EXEC_FISSION_VERIFY && memcmp( p->elf, elf, elf_sz ) ) ) FD_LOG_ERR(( "fd_exec_fission: slot %lu: a program is taken for another one", f->bank->f.slot ));
  if( FD_LIKELY( p ) ) return p;

  ulong cnt = __atomic_load_n( &shm->prog_cnt, __ATOMIC_ACQUIRE );
  for( ulong i=0UL; i<cnt && !p; i++ ) { /* another tile may have compared these bytes */
    fission_prog_t * q = &shm->prog[ i ];
    if( FD_LIKELY( !fd_pubkey_eq( &q->key, key ) || q->elf_sz!=elf_sz ) ) continue;
    fission_spin_lock( &shm->lock );
    int same = fission_image_eq( &q->image, image );
    fission_spin_unlock( &shm->lock );
    if( same ) p = q;
  }
  if( FD_UNLIKELY( p && g_fission_mode==FD_EXEC_FISSION_VERIFY && memcmp( p->elf, elf, elf_sz ) ) ) FD_LOG_ERR(( "fd_exec_fission: slot %lu: a program is taken for another one", f->bank->f.slot ));
  for( ulong i=0UL; i<cnt && !p; i++ ) {
    fission_prog_t * q = &shm->prog[ i ];
    if( FD_LIKELY( !fd_pubkey_eq( &q->key, key ) || q->elf_sz!=elf_sz || memcmp( q->elf, elf, elf_sz ) ) ) continue;
    p = q;
    fission_spin_lock( &shm->lock );
    q->image = *image;
    fission_spin_unlock( &shm->lock );
  }
  if( FD_UNLIKELY( !p ) ) {
    int wait = 1;
    fission_spin_lock( &shm->lock );
    ulong n   = shm->prog_cnt;
    ulong end = shm->elf_used+fd_ulong_align_up( elf_sz, 64UL );
    if( FD_LIKELY( n==cnt && n<FISSION_SHM_PROG_CNT && end<=FISSION_SHM_ELF_SZ ) ) {
      p  = &shm->prog[ n ];
      *p = (fission_prog_t){ .key = *key, .elf = fission_shm_elf( shm )+shm->elf_used, .elf_sz = elf_sz, .state = FISSION_PROG_QUEUED, .image = *image };
      memcpy( p->elf, elf, elf_sz );
      shm->elf_used = end;
      __atomic_store_n( &shm->prog_cnt, n+1UL, __ATOMIC_RELEASE );
    } else if( n==cnt ) wait = fission_shm_no_room( shm, f->block );
    fission_spin_unlock( &shm->lock );
    if( FD_UNLIKELY( !p ) ) { f->chains->pending |= wait; return NULL; } /* another tile was faster, or no room */
  }
  have->key      = *key;
  have->bank_seq = f->bank->bank_seq;
  have->elf_sz   = elf_sz;
  have->image    = *image;
  have->prog     = p;
  return p;
}

/* ---- dispatcher ---- */

struct fission_admit_kind {
  ulong         key;
  ulong         slot; /* of the block it was seen in last */
  uint          seen; /* in that block */
  chain_trial_t tried;
};
typedef struct fission_admit_kind fission_admit_kind_t;

struct fd_exec_fission_admit {
  fd_exec_fission_shm_t * shm;
  fission_admit_kind_t    kind[ CHAIN_KIND_CNT ]; /* in sets as chain_kind_set says */
};

FD_FN_CONST ulong fd_exec_fission_admit_align    ( void ) { return alignof(fd_exec_fission_admit_t); }
FD_FN_CONST ulong fd_exec_fission_admit_footprint( void ) { return sizeof(fd_exec_fission_admit_t);  }

fd_exec_fission_admit_t *
fd_exec_fission_admit_new( void *                  mem,
                           fd_exec_fission_shm_t * shm ) {
  fd_exec_fission_admit_t * a = mem;
  memset( a, 0, sizeof(fd_exec_fission_admit_t) );
  a->shm = shm;
  return a;
}

ulong
fd_exec_fission_admit( fd_exec_fission_admit_t * a,
                       fd_txn_p_t const *        tp,
                       ulong                     slot ) {
  fd_txn_t const * txn = TXN( tp );
  ulong acct_cnt = (ulong)txn->acct_addr_cnt+(ulong)txn->addr_table_adtl_cnt;
  if( FD_UNLIKELY( acct_cnt>FD_EXEC_SPEC_BIND_MAX ) ) return 0UL;
  fd_pubkey_t const * keys = (fd_pubkey_t const *)( tp->payload+txn->acct_addr_off );
  int sbpf = 0;
  for( ulong i=0UL; i<txn->instr_cnt; i++ ) {
    ulong p = txn->instr[ i ].program_id;
    if( FD_UNLIKELY( p>=txn->acct_addr_cnt || fd_executor_pubkey_is_bpf_loader( &keys[ p ] ) ) ) return 0UL;
    sbpf |= !fd_exec_wave_is_non_sbpf_program( &keys[ p ] );
  }
  if( !sbpf ) return 0UL;
  ulong key = chain_static_key( a->shm->seed, tp );
  if( FD_UNLIKELY( !key ) ) return 0UL;

  fission_admit_kind_t * set = &a->kind[ chain_kind_set( key ) ];
  fission_admit_kind_t * k   = NULL;
  for( ulong i=0UL; i<CHAIN_KIND_WAYS && !k; i++ ) if( set[ i ].key==key ) k = &set[ i ];
  if( FD_UNLIKELY( !k ) ) {
    for( ulong i=0UL; i<CHAIN_KIND_WAYS; i++ ) {
      if( set[ i ].slot==slot && set[ i ].seen>=8U ) continue; /* this block needs it */
      if( !k || set[ i ].slot<k->slot ) k = &set[ i ];
    }
    if( FD_UNLIKELY( !k ) ) return 0UL;
    memset( k, 0, sizeof(fission_admit_kind_t) );
    k->key = key;
  }
  if( k->slot!=slot ) { k->slot = slot; k->seen = 0U; }
  k->seen++;
  fission_shm_kind_t const * now  = fission_shm_kind_query( a->shm, key );
  uint                       good = 0U;
  if( now ) {
    if( FD_LIKELY( fission_shm_is_warm( __atomic_load_n( &now->held, __ATOMIC_RELAXED ), __atomic_load_n( &now->full, __ATOMIC_RELAXED ) ) ) ) return 1UL;
    good = __atomic_load_n( &now->good, __ATOMIC_RELAXED );
  }
  return k->seen>=8U && chain_trial_due( &k->tried, good, slot ) ? key : 0UL;
}

void
fd_exec_fission_admitted( fd_exec_fission_admit_t * a,
                          ulong                     class,
                          ulong                     slot ) {
  if( FD_LIKELY( class<=1UL ) ) return;
  /* One chain per block is enough to find out. */
  fission_shm_kind_t const * now  = fission_shm_kind_query( a->shm, class );
  uint                       good = now ? __atomic_load_n( &now->good, __ATOMIC_RELAXED ) : 0U;
  uint                       vain = now ? __atomic_load_n( &now->vain, __ATOMIC_RELAXED ) : 0U;
  fission_admit_kind_t * set = &a->kind[ chain_kind_set( class ) ];
  for( ulong i=0UL; i<CHAIN_KIND_WAYS; i++ ) if( set[ i ].key==class ) chain_trial_start( &set[ i ].tried, good, vain, slot );
}

/* ---- executor ---- */

struct fd_exec_fission_tile {
  fission_t f[ 1 ];
  ulong     tile_idx;
  ulong     gen;          /* fd_exec_fission_shm.gen of what is remembered */
  ulong     env;          /* chain_env, */
  ulong     env_bank_seq; /* of this block */
  uint      kind_of  [ FD_EXEC_FISSION_CHAIN_MAX ];
  uint      node_of  [ FD_EXEC_FISSION_CHAIN_MAX ];
  uint      node_next[ FD_EXEC_FISSION_CHAIN_MAX ];
  fd_exec_wave_txn_t          meta     [ FD_EXEC_FISSION_CHAIN_MAX ];
  fd_exec_wave_tx_summary_t   summaries[ FD_EXEC_FISSION_CHAIN_MAX ];
};

fd_exec_fission_tile_t *
fd_exec_fission_tile_new( fd_exec_fission_shm_t * shm,
                          char const *            lib_path,
                          ulong                   tile_idx,
                          int                     verify ) {
  pthread_once( &g_fission_once, fission_init_once );
  if( verify ) g_fission_mode = FD_EXEC_FISSION_VERIFY;
  if( FD_UNLIKELY( tile_idx>=shm->tile_cnt || !fission_calls_new() ) ) return NULL;

  fd_exec_fission_tile_t * tile = calloc( 1UL, sizeof(fd_exec_fission_tile_t) );
  if( FD_UNLIKELY( !tile ) ) return NULL;
  tile->tile_idx = tile_idx;
  fission_t * f = tile->f;
  fission_load_lib( &f->lib, lib_path );
  f->lib.path_attach( (void const * *)FISSION_CALLS_ADDR );
  f->shm        = shm;
  f->tab_seed   = shm->seed;
  f->worker_cnt = 1U;
  void * mem = NULL;
  void * buf = NULL;
  if( FD_UNLIKELY( posix_memalign( &mem, 64UL, sizeof(fission_worker_t) ) || posix_memalign( &buf, 4096UL, FISSION_TILE_ARENA ) ) ) return NULL;
  memset( mem, 0, sizeof(fission_worker_t) );
  f->worker = mem;
  fission_arena_t * a = &f->worker->arena;
  a->chunk    = malloc( sizeof(uchar *) );
  a->chunk_sz = malloc( sizeof(ulong)   );
  f->chains   = calloc( 1UL, sizeof(fission_chains_t) );
  f->meta     = tile->meta;
  if( FD_UNLIKELY( !a->chunk || !a->chunk_sz || !f->chains || !fission_reserve( f, 1UL ) ) ) return NULL;
  a->chunk[ 0 ]    = buf;
  a->chunk_sz[ 0 ] = FISSION_TILE_ARENA;
  a->chunk_cnt     = a->chunk_cap = 1UL;
  a->fixed         = 1;
  FD_TEST( f->msg_cap>=8UL*FD_EXEC_FISSION_CHAIN_MAX );
  if( FD_UNLIKELY( !(f->worker->priv = fission_priv_new( tile_idx )) ) ) return NULL;

  fission_chains_t * c = f->chains;
  pthread_mutex_init( &c->lock, NULL );
  c->memo      = chain_memo_new( &f->lib );
  c->outcome   = shm->outcome;
  c->vain      = shm->vain;
  c->job       = shm->job;
  c->kind_of   = tile->kind_of;
  c->node_of   = tile->node_of;
  c->node_next = tile->node_next;
  c->quit      = calloc( 1UL, FD_EXEC_FISSION_CHAIN_MAX );
  c->cap       = FD_EXEC_FISSION_CHAIN_MAX;
  if( FD_UNLIKELY( !c->quit ) ) return NULL;
  return tile;
}

/* Between these, paths, programs and jobs stay.  Returns 0 if there are
   no paths. */
static inline int
fission_tile_enter( fd_exec_fission_tile_t * tile ) {
  fd_exec_fission_shm_t * shm = tile->f->shm;
  __atomic_store_n( &shm->tile[ tile->tile_idx ].busy, 1, __ATOMIC_SEQ_CST );
  void * paths = __atomic_load_n( &shm->paths, __ATOMIC_SEQ_CST );
  tile->f->chains->paths = paths;
  if( FD_UNLIKELY( paths && shm->gen!=tile->gen ) ) { /* the programs are new ones too */
    memset( tile->f->tile_prog, 0, sizeof(tile->f->tile_prog) );
    tile->gen = shm->gen;
  }
  return !!paths;
}

static inline void
fission_tile_leave( fd_exec_fission_tile_t * tile ) {
  __atomic_store_n( &tile->f->shm->tile[ tile->tile_idx ].busy, 0, __ATOMIC_RELEASE );
}

/* The part of the ordinary executor's view that chains look at.  Returns
   0 if the transaction is not for a chain after all. */
static int
fission_tile_resolve( fission_t *          f,
                      fd_txn_p_t const *   tp,
                      fd_exec_wave_txn_t * m,
                      ulong                i ) {
  fd_txn_t const * txn = TXN( tp );
  m->txn_idx           = (uint)i;
  m->acct_cnt          = txn->acct_addr_cnt;
  m->is_barrier        = 0U;
  m->is_sbpf_candidate = 1U;
  m->credit_sync       = 0U;
  m->credit_cnt        = 0U;
  memcpy( m->keys, tp->payload+txn->acct_addr_off, (ulong)txn->acct_addr_cnt*sizeof(fd_pubkey_t) );
  if( txn->addr_table_adtl_cnt ) { /* as fd_executor_setup_txn_alut_account_keys does it */
    fd_txn_in_t in = { .txn = tp, .index_in_slot = i };
    if( FD_LIKELY( f->memos ) ) in.memo = f->memos[ i ];
    if( FD_UNLIKELY( f->bank->parent_accdb_fork_id.val==USHORT_MAX ||
                     fd_executor_resolve_aluts( f->tile_runtime, f->bank, &in, fd_type_pun( &m->keys[ txn->acct_addr_cnt ] ) )!=FD_RUNTIME_EXECUTE_SUCCESS ) ) return 0;
    m->acct_cnt = (ushort)( txn->acct_addr_cnt+txn->addr_table_adtl_cnt );
  }
  uint bpf_upg = fd_txn_account_has_bpf_loader_upgradeable( m->keys, m->acct_cnt );
  for( ushort j=0; j<m->acct_cnt; j++ ) m->is_writable[ j ] = (uchar)fd_runtime_account_is_writable_idx_flat( j, &m->keys[ j ], txn, bpf_upg );
  ulong key = chain_kind_key( f, tp, m );
  if( FD_UNLIKELY( !key ) ) return 0;
  chain_kind_t * k = chain_kind_get( f->chains, key, f->block );
  if( FD_UNLIKELY( !k ) ) return 0;
  k->seen_block = f->block;
  f->chains->kind_of[ i ] = (uint)( k-f->chains->kind )+1U;
  return 1;
}

ulong
fd_exec_fission_tile_run( fd_exec_fission_tile_t *       tile,
                          fd_runtime_t *                 runtime,
                          fd_txn_out_t *                 txn_out,
                          fd_bank_t *                    bank,
                          fd_txn_p_t const *             txns,
                          fd_txn_memo_ref_t const *      memos,
                          ulong                          begin,
                          ulong                          first,
                          ulong                          end,
                          fd_exec_fission_txn_result_t * result ) {
  fission_t *             f     = tile->f;
  fission_chains_t *      c     = f->chains;
  fd_exec_fission_shm_t * shm   = f->shm;

  /* If the first attempt declines before setup (e.g. while paths
     renew), a retry of the suffix must not inherit the last chain's
     mask, messages or resolved accounts. */
  if( first==begin ) f->ruled_out = 1;
  if( FD_UNLIKELY( fd_zk_sidecar_active( bank ) || fd_bank_report_runtime_diffs( bank ) || runtime->log.enable_log_collector || runtime->log.capture_ctx ) ) return first;

  f->bank         = bank;
  f->txns         = txns;
  f->memos        = memos;
  f->meta         = tile->meta;
  f->txn_cnt      = end;
  f->block        = bank->f.slot;
  f->tile_runtime = runtime;
  f->tile_out     = txn_out;
  f->tile_result  = result;
  f->summaries    = tile->summaries;
  if( FD_UNLIKELY( tile->env_bank_seq!=bank->bank_seq ) ) {
    tile->env          = chain_env( f, runtime->accdb );
    tile->env_bank_seq = bank->bank_seq;
  }

  if( FD_UNLIKELY( !fission_tile_enter( tile ) || shm->env!=tile->env ) ) {
    if( !__atomic_load_n( &shm->renew, __ATOMIC_ACQUIRE ) ) fission_shm_ask_renew( shm, tile->env );
    fission_tile_leave( tile );
    return first;
  }

  if( first==begin ) {
    /* Keep the same mask and entries when resuming this chain. */
    f->msg_cap = fd_ulong_max( 8UL, fd_ulong_pow2_up( 4UL*(end-begin) ) );
    FD_TEST( f->msg_cap<=8UL*FD_EXEC_FISSION_CHAIN_MAX );
    memset( f->msg_tab, 0, f->msg_cap*sizeof(ulong) );
    f->ruled_out = 0;
    c->quit[ begin ] = 0;
    fd_runtime_sysvar_cache_refresh( runtime, bank );
    for( ulong i=begin; i<end; i++ ) {
      tile->node_of  [ i ] = (uint)begin;
      tile->node_next[ i ] = i+1UL<end ? (uint)i+1U : UINT_MAX;
      if( FD_UNLIKELY( !fission_tile_resolve( f, &txns[ i ], &tile->meta[ i ], i ) ) ) f->ruled_out = 1;
    }
    if( FD_UNLIKELY( f->ruled_out ) ) chain_kind_news( f, chain_static_key( shm->seed, &txns[ begin ] ), f->block, 0, 1U );
  }
  f->outcome_cnt = 0UL;
  c->block_held  = c->block_nonce = c->block_full = 0UL;

  /* What the runtime does to a chain's own accounts is not logged */
  __typeof__(runtime->log)  log  = runtime->log;
  __typeof__(runtime->fuzz) fuzz = runtime->fuzz;
  uint next = chain_run( f, 0U, (uint)first );
  runtime->log  = log;
  runtime->fuzz = fuzz;
  if( next==UINT_MAX ) next = (uint)end;

  fission_tile_leave( tile );
  FD_ATOMIC_FETCH_AND_ADD( &shm->stats.held, c->block_held );
  FD_ATOMIC_FETCH_AND_ADD( &shm->stats.full, c->block_full );
  FD_ATOMIC_FETCH_AND_ADD( &shm->stats.nonce, c->block_nonce );
  if( first==begin ) FD_ATOMIC_FETCH_AND_ADD( &shm->stats.chains, (ulong)( next>first ) );
  if( next<end ) FD_ATOMIC_FETCH_AND_ADD( &shm->stats.left, 1UL );
  return next;
}

int
fd_exec_fission_tile_poll( fd_exec_fission_tile_t * tile ) {
  fission_t *             f   = tile->f;
  fd_exec_fission_shm_t * shm = f->shm;
  if( FD_LIKELY( !__atomic_load_n( &shm->recorded, __ATOMIC_RELAXED ) ) ) return 0;
  int did = 0;
  if( FD_LIKELY( fission_tile_enter( tile ) ) ) {
    for( ulong i=0UL; i<CHAIN_JOB_CNT && !did; i++ ) {
      chain_job_t * j    = &shm->job[ i ];
      int           want = CHAIN_JOB_RECORDED;
      if( !__atomic_compare_exchange_n( &j->state, &want, CHAIN_JOB_TRYING, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED ) ) continue;
      __atomic_fetch_sub( &shm->recorded, 1U, __ATOMIC_RELAXED );
      int ok = chain_try( f, j, (long)j->path );
      if( ok ) {
        FD_ATOMIC_FETCH_AND_ADD( &shm->stats.published, 1UL );
        FD_LOG_INFO(( "slot %lu: path %u of structure %016lx in use", j->slot, j->path, j->structure ));
      }
      fission_spin_lock( &shm->lock );
      chain_note( f, j, ok );
      __atomic_store_n( &j->state, CHAIN_JOB_FREE, __ATOMIC_RELEASE );
      fission_spin_unlock( &shm->lock );
      did = 1;
    }
  }
  fission_tile_leave( tile );
  return did;
}

/* ---- recorder ---- */

struct fd_exec_fission_recorder {
  fission_t f[ 1 ];
  void *    code;
  int       turn;
};

/* Has the library load a small program: what it sets up on first use, it
   sets up before the tile enters its sandbox. */
static int
fission_warm( fission_t * f ) {
  uchar elf[ 64+56+16 ] = { 0x7f, 'E', 'L', 'F', 2, 1, 1 }; /* one segment of code: mov64 r0, 0; exit */
  elf[ 16 ] = 3; elf[ 18 ] = 247; elf[ 20 ] = 1; elf[ 52 ] = 64; elf[ 54 ] = 56; elf[ 56 ] = 1;
  FD_STORE( ulong, elf+ 24, 0x100000000UL ); /* entry */
  FD_STORE( ulong, elf+ 32, 64UL          );
  FD_STORE( uint,  elf+ 64, 1U            );
  FD_STORE( uint,  elf+ 68, 1U            );
  FD_STORE( ulong, elf+ 72, 120UL         );
  FD_STORE( ulong, elf+ 80, 0x100000000UL );
  FD_STORE( ulong, elf+ 88, 0x100000000UL );
  FD_STORE( ulong, elf+ 96, 16UL          );
  FD_STORE( ulong, elf+104, 16UL          );
  FD_STORE( ulong, elf+120, 0xb7UL        );
  FD_STORE( ulong, elf+128, 0x95UL        );
  void * prog = NULL;
  int rc = f->lib.store_get( f->store, elf, sizeof(elf), FISSION_JIT_NONE, &prog );
  if( FD_UNLIKELY( rc ) ) { FD_LOG_WARNING(( "the library does not load a program without compiling it (%i): it may be an older version", rc )); return 0; }
  f->lib.program_release( prog );
  return 1;
}

fd_exec_fission_recorder_t *
fd_exec_fission_recorder_new( fd_exec_fission_shm_t * shm,
                              void *                  code ) {
  pthread_once( &g_fission_once, fission_init_once );
  if( FD_UNLIKELY( !fission_calls_new() ) ) return NULL;
  fd_exec_fission_recorder_t * r = calloc( 1UL, sizeof(fd_exec_fission_recorder_t) );
  if( FD_UNLIKELY( !r ) ) return NULL;
  fission_t * f = r->f;
  fission_load_lib( &f->lib, NULL );
  r->code   = code;
  f->shm    = shm;
  f->store  = f->lib.store_new();
  f->chains = calloc( 1UL, sizeof(fission_chains_t) );
  if( FD_UNLIKELY( !f->store || !f->chains || !fission_warm( f ) ) ) return NULL;
  f->chains->outcome = shm->outcome;
  f->chains->vain    = shm->vain;
  f->chains->job     = shm->job;
  return r;
}

static void
fission_recorder_renew( fission_t * f,
                        void *      code ) {
  fd_exec_fission_shm_t * shm = f->shm;
  fission_chains_t *      c   = f->chains;
  __atomic_store_n( &shm->paths, NULL, __ATOMIC_SEQ_CST );
  for( ulong i=0UL; i<shm->tile_cnt; i++ ) while( __atomic_load_n( &shm->tile[ i ].busy, __ATOMIC_SEQ_CST ) ) FD_SPIN_PAUSE();

  /* Nobody uses any of this now */
  if( c->paths ) { f->lib.path_store_free( c->paths ); shm->stats.renewed++; }
  for( ulong i=0UL; i<shm->prog_cnt; i++ ) if( shm->prog[ i ].prog ) f->lib.program_release( shm->prog[ i ].prog );
  shm->prog_cnt = 0UL;
  shm->elf_used = 0UL;
  shm->recorded = 0U;
  memset( shm->vain, 0, sizeof(shm->vain) );
  for( ulong i=0UL; i<CHAIN_KIND_CNT; i++ ) shm->kind[ i ].made = shm->kind[ i ].used = 0U;
  for( ulong i=0UL; i<CHAIN_JOB_CNT; i++ ) {
    shm->job[ i ].state  = CHAIN_JOB_FREE;
    shm->job[ i ].mem    = fission_shm_job_mem( shm )+i*FISSION_SHM_JOB_SZ;
    shm->job[ i ].mem_sz = FISSION_SHM_JOB_SZ;
  }

  sim_options_t o = { .lamports_per_signature = FD_RUNTIME_FEE_STRUCTURE_LAMPORTS_PER_SIGNATURE };
  path_region_t region = {
    .data    = fission_shm_path( shm ),
    .data_sz = FISSION_SHM_PATH_SZ,
    .code_w  = code,
    .code_x  = code,
    .code_sz = FD_EXEC_FISSION_CODE_SZ,
    .calls   = (void const * *)FISSION_CALLS_ADDR,
  };
  c->paths = f->lib.path_store_shared( &o, 1U, CHAIN_PATH_MAX, &region );
  if( FD_UNLIKELY( !c->paths ) ) FD_LOG_WARNING(( "cannot keep paths: the library makes no store" ));
  __atomic_store_n( &shm->renew, 0, __ATOMIC_SEQ_CST ); /* a request that comes now is for later */
  shm->env = __atomic_load_n( &shm->renew_env, __ATOMIC_SEQ_CST );
  shm->gen++;
  __atomic_store_n( &shm->paths, c->paths, __ATOMIC_SEQ_CST );
}

/* Loads the program that most chains have stopped for.  Returns 0 if
   none is waiting. */
static int
fission_recorder_load( fission_t * f ) {
  fd_exec_fission_shm_t * shm = f->shm;
  ulong            cnt  = __atomic_load_n( &shm->prog_cnt, __ATOMIC_ACQUIRE );
  fission_prog_t * p    = NULL;
  uint             most = 0U;
  for( ulong i=0UL; i<cnt; i++ ) {
    fission_prog_t * q = &shm->prog[ i ];
    if( FD_LIKELY( __atomic_load_n( &q->state, __ATOMIC_RELAXED )!=FISSION_PROG_QUEUED ) ) continue;
    uint want = __atomic_load_n( &q->want, __ATOMIC_RELAXED );
    if( !p || want>most ) { p = q; most = want; }
  }
  if( FD_LIKELY( !p ) ) return 0;
  void * prog = NULL;
  ulong  t0   = fission_now_ns();
  int    rc   = f->lib.store_get( f->store, p->elf, p->elf_sz, FISSION_JIT_NONE, &prog );
  FD_BASE58_ENCODE_32_BYTES( p->key.uc, key_b58 );
  FD_LOG_INFO(( "program %s of %lu bytes, which %u chains stopped for, ready to be recorded after %.1f ms (%i)", key_b58, p->elf_sz, most, (double)( fission_now_ns()-t0 )/1e6, rc ));
  p->prog = rc ? NULL : prog;
  __atomic_store_n( &p->state, rc ? FISSION_PROG_BAD : FISSION_PROG_READY, __ATOMIC_RELEASE );
  return 1;
}

/* Records a path that is waiting.  Returns 0 if there is none. */
static int
fission_recorder_record( fission_t * f ) {
  fd_exec_fission_shm_t * shm = f->shm;
  for( ulong i=0UL; i<CHAIN_JOB_CNT; i++ ) {
    chain_job_t * j = &shm->job[ i ];
    if( FD_LIKELY( __atomic_load_n( &j->state, __ATOMIC_ACQUIRE )!=CHAIN_JOB_FILLED ) ) continue;
    ulong t0 = fission_now_ns();
    long  id = chain_record( f, j );
    shm->stats.record_ns += fission_now_ns()-t0;
    if( id>=0L ) {
      shm->stats.recorded++;
      j->path = (uint)id;
      __atomic_store_n( &j->state, CHAIN_JOB_RECORDED, __ATOMIC_RELEASE );
      __atomic_fetch_add( &shm->recorded, 1U, __ATOMIC_RELEASE );
    } else {
      shm->stats.given_up++;
      FD_LOG_INFO(( "slot %lu: no path recorded for a transaction of structure %016lx (reason %ld)", j->slot, j->structure, -id ));
      if( id==-PATH_BAIL_FULL ) fission_shm_no_room( shm, j->slot );
      fission_spin_lock( &shm->lock );
      chain_note( f, j, 0 );
      __atomic_store_n( &j->state, CHAIN_JOB_FREE, __ATOMIC_RELEASE );
      fission_spin_unlock( &shm->lock );
    }
    return 1;
  }
  return 0;
}

int
fd_exec_fission_recorder_poll( fd_exec_fission_recorder_t * r ) {
  fission_t *             f   = r->f;
  fd_exec_fission_shm_t * shm = f->shm;
  if( FD_UNLIKELY( __atomic_load_n( &shm->renew, __ATOMIC_ACQUIRE ) ) ) {
    fission_recorder_renew( f, r->code );
    return 1;
  }
  if( FD_UNLIKELY( !f->chains->paths ) ) return 0;

  /* In turns, so that neither keeps the other waiting: after a start
     there is a lot of both. */
  r->turn = !r->turn;
  return r->turn ? fission_recorder_record( f ) || fission_recorder_load  ( f )
                 : fission_recorder_load  ( f ) || fission_recorder_record( f );
}
