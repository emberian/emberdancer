#define _GNU_SOURCE
#include "fd_exec_fission.h"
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
#include "../vm/fd_vm_trjitt.h"
#include "../../ballet/blake3/fd_blake3.h"
#include "../../disco/pack/fd_pack_tip_prog_blacklist.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

/* ============================================================================
 * The library's interface (its include/trjitt_sim_engine.h and
 * sim/pool_fission.h).  trjitt_fission_abi vouches for the sizes.
 * ============================================================================ */

#define SIM_MAX_TX_ACCOUNTS   (128U)
#define SIM_OK                (0U)
#define SIM_ERR_CUSTOM        (10U)
#define SIM_ERR_OTHER         (33U)
#define FISSION_CERTIFY_PATHS (1U)
#define FISSION_CERTIFY_ALL   (2U)
#define FISSION_HOW_FULL      (1U)
#define FISSION_BAIL_CNT      (16U)
#define FISSION_JIT_QUICK     (2U) /* LEAN_SVM_MODE_QUICK */

typedef struct { uint kind; uint ix_index; uint custom_code; } sim_err_t;
typedef struct { ulong slot; long epoch_start_timestamp; ulong epoch; ulong leader_schedule_epoch; long unix_timestamp; } sim_clock_t;
typedef struct { ulong lamports_per_byte_year; double exemption_threshold; uchar burn_percent; } sim_rent_t;
typedef struct { ulong slots_per_epoch; ulong leader_schedule_slot_offset; uchar warmup; ulong first_normal_epoch; ulong first_normal_slot; } sim_epoch_schedule_t;
typedef struct { uchar const * pubkey; uchar const * owner; ulong lamports; uchar const * data; ulong data_len; ulong rent_epoch; uchar executable; } sim_acct_t;
typedef struct { uchar program_id_index; uchar const * accounts; uint accounts_len; uchar const * data; uint data_len; } sim_ix_t;

typedef struct {
  uchar            num_required_signatures;
  uchar            num_readonly_signed;
  uchar            num_readonly_unsigned;
  uchar            static_accounts_len;
  uchar const *    static_accounts; /* 32 bytes each */
  uchar            recent_blockhash[ 32 ];
  sim_ix_t const * instructions;
  uint             instructions_len;
  void const *     address_table_lookups;
  uint             address_table_lookups_len;
  void const *     signatures;
  uint             signatures_len;
  uchar const *    message_bytes;
  uint             message_bytes_len;
} sim_tx_t;

typedef struct {
  uchar        sig_verify;
  uchar        replace_recent_blockhash;
  uchar        check_blockhash;
  uchar        collect_logs;
  uchar        collect_inner_ixs;
  uchar        collect_return_data;
  uint         default_cu_limit;
  ulong        lamports_per_signature;
  void const * requested_accounts;
  uint         requested_accounts_len;
} sim_options_t;

typedef struct {
  uchar   exists;
  uchar   executable;
  uchar   pubkey[ 32 ];
  uchar   owner[ 32 ];
  ulong   lamports;
  ulong   rent_epoch;
  ulong   data_len;
  uchar * data;
} sim_post_t;

typedef struct {
  sim_err_t  err;
  uint       tag;
  ulong      units_consumed;
  ulong      fee_lamports;
  uint       n_post;
  uint       pad;
  sim_post_t post[ SIM_MAX_TX_ACCOUNTS ];
} fission_run_t;

typedef struct {
  uint          threads;
  uint const *  cpus;
  uint          n_cpus;
  uint          max_paths;
  uint          min_members;
  uint          native;
  uint          summarize_guards;
  void const *  intrinsics;
  sim_options_t sim;
  int        (* execute)( void * user, uint thread, size_t tx, sim_acct_t const * state, size_t n_state, fission_run_t * out );
  void *        execute_user;
  uint          certify;
  uint          keep_rent_exempt;
  uint          external_threads;
} fission_options_t;

typedef struct {
  sim_err_t err;
  uint      how;
  ulong     units_consumed;
  ulong     fee_lamports;
  uchar     path;
  uchar     bail;
  uchar     pad[ 2 ];
  uint      tag;
} fission_result_t;

typedef struct {
  ulong n_tx, n_hot, hot_bytes, written_bytes;
  ulong group_ns, extract_ns, fold_ns, reduce_ns, post_ns;
  ulong admit_ns, derive_ns, build_ns;
  ulong n_rounds, n_refolds;
  ulong n_path0, n_alt, n_noop, n_fallback;
  ulong n_bail[ FISSION_BAIL_CNT ];
  ulong n_digests, n_shapes;
  ulong n_families;
  ulong n_classes;
  ulong n_slices;
  ulong n_derivations;
  ulong code_bytes, n_native;
  ulong ops_evaluated, guard_misses, calls_replayed, calls_native;
  ulong raw_nodes, raw_guards;
  ulong insns, tainted_insns, sliced_frames, native_frames, summarized_calls;
  ulong fallback_ns;
  ulong native_mismatches;
  ulong claims_refuted;
  ulong n_certified, certify_ns;
  ulong n_contradicted;
  ulong fold_invalidated;
} fission_stats_t;

struct fission_lib {
  ulong    (* abi              )( void );
  void *   (* store_new        )( void );
  void     (* store_free       )( void * store );
  int      (* store_get        )( void * store, uchar const * elf, ulong elf_len, uint jit_mode, void ** out );
  void     (* program_release  )( void * prog );
  void *   (* snap_new         )( void * store, ulong slot, ulong last_valid_block_height );
  void     (* snap_free        )( void * snap );
  int      (* snap_clock       )( void * snap, sim_clock_t const * clock );
  int      (* snap_rent        )( void * snap, sim_rent_t const * rent );
  int      (* snap_schedule    )( void * snap, sim_epoch_schedule_t const * sched );
  int      (* snap_add_accounts)( void * snap, sim_acct_t const * accts, size_t cnt, int borrow );
  int      (* snap_add_program )( void * snap, uchar const * program_id, void * prog );
  int      (* snap_seal        )( void * snap );
  void *   (* new_             )( void const * snap, sim_tx_t const * txs, size_t n, fission_options_t const * opts );
  void     (* free_            )( void * b );
  void     (* open             )( void * b );
  void     (* serve            )( void * b, uint thread );
  void     (* close            )( void * b );
  int      (* rebind           )( void * b, void const * snap, sim_tx_t const * txs, size_t n );
  int      (* set_full         )( void * b, uchar const * full );
  int      (* extract          )( void * b );
  int      (* reduce           )( void * b );
  int      (* post             )( void * b );
  fission_result_t const * (* results)( void const * b );
  void     (* stats            )( void const * b, fission_stats_t * out );
  size_t   (* changed          )( void const * b, sim_acct_t const ** out );
};
typedef struct fission_lib fission_lib_t;

/* ============================================================================
 * Configuration
 * ============================================================================ */

static pthread_once_t          g_fission_once = PTHREAD_ONCE_INIT;
static int                     g_fission_mode;   /* FD_EXEC_FISSION_* */
static int                     g_fission_force;
static int                     g_fission_sync;
static uint                    g_fission_members = 8U; /* a path is recorded if about this many transactions will take it (EMBERDANCER_FISSION_MEMBERS) */
static int                     g_fission_report; /* EMBERDANCER_FISSION_REPORT=1: a line per block on stderr */
static ulong                   g_fission_hop_ns = 38000UL; /* what one link of a chain costs on the DAG (EMBERDANCER_FISSION_HOP_NS) */
static fd_exec_fission_stats_t g_fission_stats;

static ulong
fission_env( char const * name,
             ulong        dflt ) {
  char const * s = getenv( name );
  return s && *s ? strtoul( s, NULL, 10 ) : dflt;
}

static void
fission_init_once( void ) {
  if( fission_env( "EMBERDANCER_POOL_FISSION",   0UL ) ) g_fission_mode = FD_EXEC_FISSION_ON;
  if( fission_env( "EMBERDANCER_VERIFY_FISSION", 0UL ) ) g_fission_mode = FD_EXEC_FISSION_VERIFY;
  g_fission_force   = !!fission_env( "EMBERDANCER_FISSION_FORCE",  0UL );
  g_fission_sync    = !!fission_env( "EMBERDANCER_FISSION_SYNC",   0UL );
  g_fission_report  = !!fission_env( "EMBERDANCER_FISSION_REPORT", 0UL );
  g_fission_members = (uint)fd_ulong_max( fission_env( "EMBERDANCER_FISSION_MEMBERS", g_fission_members ), 1UL );
  g_fission_hop_ns  = fission_env( "EMBERDANCER_FISSION_HOP_NS", g_fission_hop_ns );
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
};
typedef struct fission_arena fission_arena_t;

/* What the runtime said of a transaction it executed.  It goes for every
   transaction that took the same path. */
struct fission_outcome {
  int   txn_err;
  int   exec_err;
  uint  custom_err;
  uchar is_noop;
  uchar has_nonce;
  uchar executed;       /* it got as far as its instructions */
  uchar lookup_cnt;     /* lookup tables it names, each part of loaded_sz */
  ulong loaded_sz;      /* loaded accounts data size */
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

#define FISSION_PROG_QUEUED (0)
#define FISSION_PROG_READY  (1)
#define FISSION_PROG_BAD    (2)

struct fission_prog {
  fd_pubkey_t key;
  uchar *     elf;
  ulong       elf_sz;
  void *      prog;
  int         state;
  ulong       block;   /* the last block that named it */
};
typedef struct fission_prog fission_prog_t;


struct fission {
  fd_exec_wave_pool_t * pool;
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

  void *          snap;

  fd_pubkey_t     special[ 64 ]; /* a transaction that names one is executed in full */
  ulong           special_cnt;
  fd_pubkey_t     tip[ 16 ];
  fd_pubkey_t     tip_owner[ 16 ];
  ulong           tip_cnt;

  fission_outcome_t * outcome;
  ulong               outcome_cnt;
  ulong               outcome_cap;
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
};
typedef struct fission fission_t;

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

static ulong
fission_abi( void ) {
  ulong const size[] = { sizeof(sim_clock_t), sizeof(sim_rent_t), sizeof(sim_epoch_schedule_t), sizeof(sim_acct_t), sizeof(sim_ix_t),
                         sizeof(sim_tx_t), sizeof(fission_options_t), sizeof(fission_run_t), sizeof(fission_result_t), sizeof(fission_stats_t) };
  ulong h = 2UL; /* version */
  for( ulong i=0UL; i<sizeof(size)/sizeof(ulong); i++ ) h = (h^size[ i ])*0x100000001B3UL;
  return h;
}

static int
fission_load_lib( fission_lib_t * lib ) {
  char const * path   = getenv( "EMBERDANCER_SIM_LIB" );
  void *       handle = NULL;
  if( path && *path ) {
    handle = dlopen( path, RTLD_NOW|RTLD_LOCAL );
    if( FD_UNLIKELY( !handle ) ) {
      FD_LOG_WARNING(( "fd_exec_fission: dlopen(%s) failed (%s)", path, dlerror() ));
      return 0;
    }
  } else {
    handle = fd_vm_trjitt_lib_handle();
    if( FD_UNLIKELY( !handle ) ) {
      FD_LOG_WARNING(( "fd_exec_fission: no JIT library loaded and EMBERDANCER_SIM_LIB not set" ));
      return 0;
    }
  }
  struct { char const * name; void * fn; } const sym[] = {
    { "trjitt_fission_abi",                    &lib->abi               },
    { "trjitt_sim_program_store_new",          &lib->store_new         },
    { "trjitt_sim_program_store_free",         &lib->store_free        },
    { "trjitt_sim_program_store_get",          &lib->store_get         },
    { "trjitt_sim_program_release",            &lib->program_release   },
    { "trjitt_sim_snapshot_new_in_store",      &lib->snap_new          },
    { "trjitt_sim_snapshot_free",              &lib->snap_free         },
    { "trjitt_sim_snapshot_set_clock",         &lib->snap_clock        },
    { "trjitt_sim_snapshot_set_rent",          &lib->snap_rent         },
    { "trjitt_sim_snapshot_set_epoch_schedule",&lib->snap_schedule     },
    { "trjitt_sim_snapshot_add_accounts",      &lib->snap_add_accounts },
    { "trjitt_sim_snapshot_add_program_ref",   &lib->snap_add_program  },
    { "trjitt_sim_snapshot_seal",              &lib->snap_seal         },
    { "trjitt_fission_new",                    &lib->new_              },
    { "trjitt_fission_free",                   &lib->free_             },
    { "trjitt_fission_open",                   &lib->open              },
    { "trjitt_fission_serve",                  &lib->serve             },
    { "trjitt_fission_close",                  &lib->close             },
    { "trjitt_fission_rebind",                 &lib->rebind            },
    { "trjitt_fission_set_full",               &lib->set_full          },
    { "trjitt_fission_extract",                &lib->extract           },
    { "trjitt_fission_reduce",                 &lib->reduce            },
    { "trjitt_fission_post",                   &lib->post              },
    { "trjitt_fission_results",                &lib->results           },
    { "trjitt_fission_stats",                  &lib->stats             },
    { "trjitt_fission_changed_accounts",       &lib->changed           },
  };
  for( ulong i=0UL; i<sizeof(sym)/sizeof(sym[0]); i++ ) {
    void * p = dlsym( handle, sym[ i ].name );
    if( FD_UNLIKELY( !p ) ) {
      FD_LOG_WARNING(( "fd_exec_fission: the library has no %s", sym[ i ].name ));
      return 0;
    }
    memcpy( sym[ i ].fn, &p, sizeof(void *) );
  }
  if( FD_UNLIKELY( lib->abi()!=fission_abi() ) ) {
    FD_LOG_WARNING(( "fd_exec_fission: the library's interface is of another version" ));
    return 0;
  }
  return 1;
}

static void *
fission_compiler_main( void * _f ) {
  fission_t * f = _f;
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
   are waiting.  Called by several workers at once, for different
   programs, while no entry is in use for a block. */
static fission_prog_t *
fission_prog_query( fission_t *         f,
                    fd_pubkey_t const * key,
                    uchar const *       elf,
                    ulong               elf_sz ) {
  fission_prog_t * p = NULL;
  pthread_mutex_lock( &f->lock );
  for( ulong i=0UL; i<f->prog_cnt && !p; i++ ) if( fd_pubkey_eq( &f->prog[ i ].key, key ) ) p = &f->prog[ i ];
  uchar const * have = p && p->elf_sz==elf_sz ? p->elf : NULL;
  if( FD_LIKELY( have ) ) p->block = f->block;
  pthread_mutex_unlock( &f->lock );
  if( FD_LIKELY( have && !memcmp( have, elf, elf_sz ) ) ) return p;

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
    p->prog   = NULL;
    p->state  = FISSION_PROG_QUEUED;
    p->block  = f->block;
    copy      = NULL;
    pthread_cond_broadcast( &f->cv );
  }
  pthread_mutex_unlock( &f->lock );
  free( copy );
  return p;
}

static void
fission_delete( void * _f ) {
  fission_t * f = _f;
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

/* The pool's engine, or NULL if there is no usable library. */
static fission_t *
fission_acquire( fd_exec_wave_pool_t * pool ) {
  static int unusable; /* the caller of a pool is one thread, and a second look would say the same */
  fission_t * f = fd_exec_wave_pool_ext( pool, FD_EXEC_WAVE_EXT_FISSION );
  if( FD_LIKELY( f ) ) return f;
  if( unusable ) return NULL;

  fission_lib_t lib;
  if( FD_UNLIKELY( !fission_load_lib( &lib ) ) ) { unusable = 1; return NULL; }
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
  for( uint w=0U; w<f->worker_cnt; w++ ) {
    /* Native code takes 47-bit addresses.  Pages are only backed once
       touched. */
    void * p = mmap( (void *)(0x0000260000000000UL + (ulong)w*0x0000000100000000UL), FD_EXEC_SPEC_BIND_MAX*FISSION_PRIV_SZ,
                     PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0 );
    if( FD_UNLIKELY( p==MAP_FAILED ) ) { fission_delete( f ); return NULL; }
    f->worker[ w ].priv = p;
    if( FD_UNLIKELY( (ulong)p+FD_EXEC_SPEC_BIND_MAX*FISSION_PRIV_SZ>FISSION_LA48 ) ) { fission_delete( f ); return NULL; }
  }
  if( FD_UNLIKELY( pthread_create( &f->compiler, NULL, fission_compiler_main, f ) ) ) { fission_delete( f ); return NULL; }
  f->compiler_started = 1;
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
   the write locks that the runtime grants. */
static int
fission_prepare_txn( fission_t *        f,
                     fission_worker_t * k,
                     fd_txn_out_t *     out,
                     fd_txncache_t *    txncache,
                     ulong              t ) {
  fd_exec_wave_txn_t const * m   = &f->meta[ t ];
  fd_txn_p_t const *         tp  = &f->txns[ t ];
  fd_txn_t const *           txn = TXN( tp );
  sim_tx_t *                 s   = &f->sim_tx[ t ];
  fission_txn_t *            x   = &f->tx[ t ];
  ulong const                cnt = m->acct_cnt;
  ulong const                sig = txn->signature_cnt;

  if( FD_UNLIKELY( m->is_barrier || !m->is_writable[ 0 ] || !sig || cnt>SIM_MAX_TX_ACCOUNTS ) ) return 0;

  fd_txn_in_t txn_in = { .txn = tp, .index_in_slot = t };
  uchar full = 0;
  if( FD_UNLIKELY( txn->transaction_version==FD_TXN_V1 ) ) full = 1;
  if( FD_UNLIKELY( fission_txn_static( f->bank, &txn_in, out ) ) ) full = 1;
  /* A recent blockhash, or else it uses a nonce or is not valid */
  if( FD_UNLIKELY( !fd_txn_blockhash_is_recent( f->bank, &txn_in ) ) ) full = 1;
  if( FD_UNLIKELY( fission_msg_is_copy( f, tp ) ) ) return 0;
  if( txncache ) {
    fd_hash_t const * bh = (fd_hash_t const *)( tp->payload+txn->recent_blockhash_off );
    fd_executor_txn_msg_hash( &txn_in, &out->details.blake_txn_msg_hash );
    if( FD_UNLIKELY( fd_txncache_query( txncache, f->bank->txncache_fork_id, bh->uc, out->details.blake_txn_msg_hash.uc ) ) ) return 0;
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

  ulong family  = fd_hash( cnt, &(uchar[4]){ (uchar)sig, (uchar)ro_sig, (uchar)ro_non, (uchar)txn->instr_cnt }, 4UL );
  ulong non_cb  = 0UL;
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
    fd_pubkey_t const * prog  = &m->keys[ in->program_id ];
    int                 is_cb = fd_pubkey_eq( prog, &fd_solana_compute_budget_program_id );
    non_cb += (ulong)!is_cb;
    family  = fd_hash( family, prog, sizeof(fd_pubkey_t) );
    family  = fd_hash( family, idx, in->acct_cnt );
    family  = fd_hash( family^in->data_sz, ix[ i ].data, is_cb ? in->data_sz : fd_ulong_min( in->data_sz, 1UL ) );
    idx    += in->acct_cnt;
  }
  x->family = family;

  /* The library's idea of a default limit is another one */
  if( FD_UNLIKELY( !cb->has_compute_units_limit_update && cb->compute_unit_limit!=fd_ulong_min( 1400000UL, 200000UL*non_cb ) ) ) full = 1;

  memset( s, 0, sizeof(sim_tx_t) );
  s->num_required_signatures = (uchar)sig;
  s->num_readonly_signed     = (uchar)ro_sig;
  s->num_readonly_unsigned   = (uchar)ro_non;
  s->static_accounts_len     = (uchar)cnt;
  s->static_accounts         = keys;
  s->instructions            = ix;
  s->instructions_len        = txn->instr_cnt;
  memcpy( s->recent_blockhash, tp->payload+txn->recent_blockhash_off, 32UL );
  f->full[ t ] = full;
  return 1;
}

static void
fission_prepare_work( fission_t * f,
                      uint        w ) {
  fission_worker_t * k    = &f->worker[ w ];
  fd_txn_out_t *     out  = fd_exec_wave_pool_worker_txn_out( f->pool, w );
  fd_txncache_t *    tc   = fd_exec_wave_pool_worker_runtime( f->pool, w )->status_cache;
  fd_exec_wave_txn_t const * prev = NULL;
  ulong                      slot[ FD_TXN_ACCT_ADDR_MAX ];
  for(;;) {
    ulong t0 = fission_take( f, FISSION_TX_CHUNK );
    if( t0>=f->txn_cnt || FD_VOLATILE_CONST( f->ruled_out ) ) return;
    for( ulong t=t0; t<fd_ulong_min( t0+FISSION_TX_CHUNK, f->txn_cnt ); t++ ) {
      if( FD_UNLIKELY( !fission_prepare_txn( f, k, out, tc, t ) ) ) { FD_VOLATILE( f->ruled_out ) = 1; return; }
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
  fd_accdb_t *       accdb = fd_exec_wave_pool_worker_runtime( f->pool, w )->accdb;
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

/* Finds the compiled program for the i-th account that belongs to a
   loader.  One the library cannot run is special. */
static void
fission_find_program( fission_t *  f,
                      fd_accdb_t * accdb,
                      ulong        i ) {
  fd_bank_t *         bank  = f->bank;
  sim_acct_t const *  r     = f->exe[ i ];
  fd_pubkey_t const * key   = (fd_pubkey_t const *)r->pubkey;
  fd_pubkey_t const * owner = (fd_pubkey_t const *)r->owner;
  uchar const *       elf    = NULL;
  ulong               elf_sz = 0UL;
  fd_acc_t            pd[ 1 ];
  int                 has_pd = 0;
  f->exe_prog[ i ] = NULL;
  if( fd_pubkey_eq( owner, &fd_solana_native_loader_id ) ) {
    if( !fd_pubkey_eq( key, &fd_solana_system_program_id ) && !fd_pubkey_eq( key, &fd_solana_compute_budget_program_id ) ) fission_note_special( f, key );
    return;
  }
  if( fd_pubkey_eq( owner, &fd_solana_bpf_loader_program_id ) ) {
    if( !r->executable ) return;
    elf = r->data; elf_sz = r->data_len;
  } else if( fd_pubkey_eq( owner, &fd_solana_bpf_loader_upgradeable_program_id ) ) {
    fd_bpf_state_t st[ 1 ];
    if( fd_bpf_loader_program_get_state2( r->data, r->data_len, st ) || st->discriminant!=FD_BPF_STATE_PROGRAM ) return;
    /* As of the parent, like the runtime.  Not visible yet if it was
       deployed in this slot. */
    *pd    = fd_accdb_read_one( accdb, bank->parent_accdb_fork_id, st->inner.program.programdata_address.uc );
    has_pd = 1;
    if( FD_LIKELY( pd->lamports && pd->data_len>=PROGRAMDATA_METADATA_SIZE && !fd_bpf_loader_program_get_state2( pd->data, pd->data_len, st ) &&
                   st->discriminant==FD_BPF_STATE_PROGRAM_DATA && st->inner.program_data.slot<bank->f.slot ) ) {
      elf = pd->data+PROGRAMDATA_METADATA_SIZE; elf_sz = pd->data_len-PROGRAMDATA_METADATA_SIZE;
    }
  }
  if( FD_LIKELY( elf ) ) f->exe_prog[ i ] = fission_prog_query( f, key, elf, elf_sz );
  if( has_pd ) fd_accdb_unread_one( accdb, pd );
  if( FD_UNLIKELY( !f->exe_prog[ i ] ) ) fission_note_special( f, key );
}

/* Builds the snapshot on one worker while the others look for the
   programs. */
static void
fission_snapshot_work( fission_t * f,
                       uint        w ) {
  fd_accdb_t * accdb = fd_exec_wave_pool_worker_runtime( f->pool, w )->accdb;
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
  fd_runtime_t *             rt   = fd_exec_wave_pool_worker_runtime( f->pool, w );
  fd_txn_out_t *             out  = fd_exec_wave_pool_worker_txn_out( f->pool, w );
  fd_exec_wave_txn_t const * m    = &f->meta[ t ];
  fd_txn_p_t const *         tp   = &f->txns[ t ];
  fd_txn_t const *           txn  = TXN( tp );

  if( f->reducing && FD_UNLIKELY( ++f->full_cnt>f->full_max ) ) return -1;
  if( FD_UNLIKELY( n_state>FD_EXEC_SPEC_BIND_MAX ) ) return -1;

  rt->log.log_collector        = fd_exec_wave_pool_worker_log( f->pool, w );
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
      sim_post_t *     p   = &run->post[ n++ ];
      uchar const *    key = m->keys[ j ].uc;
      fd_acc_t const * acc = out->accounts.account[ j ];
      ulong            was;
      if( FD_UNLIKELY( !acc ) ) { /* not even loaded */
        sim_acct_t const * a = NULL;
        for( ulong s=0UL; s<n_state && !a; s++ ) if( !memcmp( state[ s ].pubkey, key, 32UL ) ) a = &state[ s ];
        if( !a ) a = fission_find( f, &m->keys[ j ] );
        if( FD_UNLIKELY( !a ) ) { ok = 0; break; }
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
      /* accdb takes back its buffers below */
      if( p->exists && p->data_len && out->accounts.account_acquired[ j ] ) {
        uchar * copy = fission_alloc( &k->arena, 8UL, p->data_len );
        if( FD_UNLIKELY( !copy ) ) { ok = 0; break; }
        memcpy( copy, p->data, p->data_len );
        p->data = copy;
      }
    }
    run->n_post = n;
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

static void
fission_store_accounts( fission_t *          f,
                        fd_accdb_t *         accdb,
                        sim_acct_t const * * a,
                        ulong                cnt ) {
  fd_bank_t *   bank = f->bank;
  uchar const * pk[ FISSION_STORE_MAX ];
  int           wr[ FISSION_STORE_MAX ];
  fd_acc_t      acc[ FISSION_STORE_MAX ];
  for( ulong i=0UL; i<cnt; i++ ) { pk[ i ] = a[ i ]->pubkey; wr[ i ] = 1; }
  fd_accdb_acquire( accdb, bank->accdb_fork_id, cnt, pk, wr, acc );
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_acc_t *          c   = &acc[ i ];
    fd_pubkey_t const * key = (fd_pubkey_t const *)pk[ i ];
    fd_exec_wave_pool_record_prestate( f->pool, key, c );
    if( fd_exec_gpu_lthash_active( bank ) ) {
      fd_exec_gpu_lthash_record_pre( bank, key->uc, c->prior_owner, c->prior_data ? c->prior_lamports : 0UL, c->prior_executable, c->prior_data, c->prior_data_len );
    }
    c->lamports = a[ i ]->lamports;
    if( FD_LIKELY( c->lamports ) ) {
      memcpy( c->owner, a[ i ]->owner, 32UL );
      c->executable = a[ i ]->executable;
      c->data_len   = a[ i ]->data_len;
      if( c->data_len ) memcpy( c->data, a[ i ]->data, c->data_len );
    } else {
      memset( c->owner, 0, 32UL );
      c->executable = 0;
      c->data_len   = 0UL;
    }
    c->commit = 1;
  }
  fd_accdb_release( accdb, cnt, acc );
}

/* Settles transactions: holds what the library says against the
   transaction's own limits, and adds up what the bank and the cost
   tracker want to know.  Changes neither. */
static void
fission_settle_work( fission_t * f,
                     uint        w ) {
  fission_worker_t * k   = &f->worker[ w ];
  fd_txn_out_t *     out = fd_exec_wave_pool_worker_txn_out( f->pool, w );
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
      fission_result_t const *   r  = &f->result[ t ];
      fission_outcome_t const *  o  = &f->outcome[ r->tag ];
      fission_txn_t const *      x  = &f->tx[ t ];
      fd_exec_wave_txn_t const * m  = &f->meta[ t ];
      fd_txn_in_t                in = { .txn = &f->txns[ t ], .index_in_slot = t };
      ulong execution_fee = x->execution_fee;
      ulong priority_fee  = x->priority_fee;
      ulong loaded_sz     = o->loaded_sz;
      if( FD_LIKELY( r->how!=FISSION_HOW_FULL ) ) {
        /* The runtime looked at one transaction of this path.  The
           others name accounts of the same sizes, but not necessarily
           through as many lookup tables. */
        loaded_sz += FD_ADDRESS_LOOKUP_TABLE_BASE_SIZE*(ulong)TXN( in.txn )->addr_table_lookup_cnt;
        loaded_sz -= FD_ADDRESS_LOOKUP_TABLE_BASE_SIZE*(ulong)o->lookup_cnt;
        if( FD_UNLIKELY( !o->executed || r->units_consumed>x->cu_limit || loaded_sz>x->loaded_limit ||
                         r->fee_lamports!=execution_fee+priority_fee || (!o->txn_err)!=(r->err.kind==SIM_OK) ) ) {
          FD_VOLATILE( f->ruled_out ) = 1;
          return;
        }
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
        .cu_used     = r->units_consumed,
        .committable = 1,
      };
      k->totals.txn_cnt++;
      k->totals.failed_cnt     += (ulong)!!o->txn_err;
      k->totals.signature_cnt  += TXN( in.txn )->signature_cnt;
      k->totals.execution_fees += execution_fee;
      k->totals.priority_fees  += priority_fee;
      k->totals.compute_units  += r->units_consumed;

      out->details.compute_budget.compute_unit_limit = r->units_consumed;
      out->details.compute_budget.compute_meter      = 0UL;
      out->details.loaded_accounts_data_size         = loaded_sz;
      fd_cost_tracker_calculate_cost( f->bank, &in, out );
      ulong cost = fd_cost_tracker_cost_sum( &out->details.txn_cost );
      k->block_cost   += cost;
      k->allocated_sz += out->details.txn_cost.transaction.allocated_accounts_data_size;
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
  fd_runtime_t * rt    = fd_exec_wave_pool_worker_runtime( f->pool, w );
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
        ulong       t  = i-f->changed_cnt;
        fd_txn_in_t in = { .txn = &f->txns[ t ], .index_in_slot = t };
        fd_hash_t   msg_hash;
        if( FD_UNLIKELY( f->outcome[ f->result[ t ].tag ].has_nonce ) ) continue;
        fd_executor_txn_msg_hash( &in, &msg_hash );
        fd_txncache_insert( rt->status_cache, f->bank->txncache_fork_id, in.txn->payload+TXN( in.txn )->recent_blockhash_off, msg_hash.uc );
        continue;
      }
      sim_acct_t const * a   = &f->changed[ i ];
      sim_acct_t const * was = fission_find( f, (fd_pubkey_t const *)a->pubkey );
      if( was && a->lamports==was->lamports &&
          ( !a->lamports || ( a->data_len==was->data_len && !a->executable==!was->executable && !memcmp( a->owner, was->owner, 32UL ) &&
                              ( !a->data_len || !memcmp( a->data, was->data, a->data_len ) ) ) ) ) continue;
      batch[ batch_cnt++ ] = a;
      if( batch_cnt==FISSION_STORE_MAX ) { fission_store_accounts( f, rt->accdb, batch, batch_cnt ); batch_cnt = 0UL; }
    }
  }
  if( batch_cnt ) fission_store_accounts( f, rt->accdb, batch, batch_cnt );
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
  fission_parallel( f, fission_commit_work );
  *out_all_committable = 1;
  t4 = fission_now_ns();

  f->lib.snap_free( f->snap );
  f->snap = NULL;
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
  f->snap = NULL;
  g_fission_stats.declined[ why ]++;
  if( FD_UNLIKELY( g_fission_report ) ) {
    fprintf( stderr, "fission slot %lu txns %lu levels %lu declined %d after_ms %.3f\n", bank->f.slot, txn_cnt, level_cnt, why, (double)(fission_now_ns()-t0)/1e6 );
  }
  return 0;
}
