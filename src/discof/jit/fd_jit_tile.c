#define _GNU_SOURCE
#include "fd_jit_tile.h"

#include <linux/futex.h>
#include <sys/mman.h>
#include <time.h>
#include "generated/fd_jit_tile_seccomp.h"

#include "../../disco/metrics/fd_metrics.h"
#include "../../flamenco/progcache/fd_progcache.h"
#include "../../flamenco/runtime/fd_exec_fission.h"
#include "../../flamenco/vm/fd_vm_trjitt.h"
#include "../../util/pod/fd_pod.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/resource.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

/* A program is compiled within milliseconds of its first use, so a
   short sleep while there is nothing to do costs nothing noticeable. */
#define IDLE_SLEEP_NS (50000L)

/* Descriptors looked at to find those the compiler's runtime opened */
#define FD_SCAN_MAX (1024)

struct fd_jit_tile_ctx {
  fd_vm_jitcode_svc_t      svc[1];
  fd_vm_jitcode_compiler_t compiler[1];
  fd_progcache_join_t      progcache[1];
  fd_vm_jitcode_store_t *  store;
  fd_exec_fission_recorder_t * recorder; /* NULL if this tile records no paths */
  int                          alone;    /* there is no other jit tile */
};
typedef struct fd_jit_tile_ctx fd_jit_tile_ctx_t;

FD_FN_CONST static inline ulong
scratch_align( void ) {
  return alignof(fd_jit_tile_ctx_t);
}

FD_FN_PURE static inline ulong
scratch_footprint( fd_topo_tile_t const * tile FD_PARAM_UNUSED ) {
  return fd_ulong_align_up( sizeof(fd_jit_tile_ctx_t), scratch_align() );
}

static inline void
metrics_write( fd_jit_tile_ctx_t * ctx ) {
  /* Shared by all jit tiles: each reports the totals */
  fd_vm_jitcode_stats_t const * s = &ctx->svc->code->stats;
  FD_MCNT_SET( JIT, QUICK_COMPILED,  s->quick_compiles );
  FD_MCNT_SET( JIT, FULL_COMPILED,   s->full_compiles  );
  FD_MCNT_SET( JIT, REJECTED,        s->rejects        );
  FD_MCNT_SET( JIT, SHARED,          s->shared_hits    );
  FD_MCNT_SET( JIT, STORE_LOADED,    s->store_hits     );
  FD_MCNT_SET( JIT, STORE_REFUSED,   s->store_refused  );
  FD_MCNT_SET( JIT, REQUEST_SUPERSEDED, s->stale_requests);
  FD_MCNT_SET( JIT, EVICTED,         s->evictions      );
  fd_vm_jitcode_ctl_t const * ctl = ctx->svc->ctl;
  FD_MCNT_SET( JIT, LAYOUT_APPLIED,  s->laid_first     );
  FD_MCNT_SET( JIT, SECOND_COMPILED, s->layouts        );
  FD_MCNT_SET( JIT, NOTED_CALL_DROPPED, s->runs_lost      );
  FD_MCNT_SET( JIT, REQUEST_DROPPED,             __atomic_load_n( &ctl->drop_cnt,      __ATOMIC_RELAXED ) );
  FD_MCNT_SET( JIT, CALL_INTERPRETED,         __atomic_load_n( &ctl->interp_calls,  __ATOMIC_RELAXED ) );
  FD_MCNT_SET( JIT, COMPUTE_UNIT_INTERPRETED, __atomic_load_n( &ctl->interp_cu,     __ATOMIC_RELAXED ) );
  FD_MCNT_SET( JIT, CALL_SAMPLED,             __atomic_load_n( &ctl->sampled_calls, __ATOMIC_RELAXED ) );
  FD_MCNT_SET( JIT, COMPUTE_UNIT_SAMPLED,     __atomic_load_n( &ctl->sampled_cu,    __ATOMIC_RELAXED ) );
  FD_MGAUGE_SET( JIT, PROGRAM_PENDING,     __atomic_load_n( &ctl->want_cnt, __ATOMIC_RELAXED ) );
  FD_MGAUGE_SET( JIT, PROGRAM_USED,        s->entry_cnt );
  FD_MGAUGE_SET( JIT, PROGRAM_CAPACITY,    FD_VM_JITCODE_ENTRY_MAX );
  FD_MGAUGE_SET( JIT, CODE_USED_BYTES,     ctx->svc->code->page_used*FD_VM_JITCODE_PAGE_SZ );
  FD_MGAUGE_SET( JIT, CODE_CAPACITY_BYTES, ctx->svc->code->page_cnt *FD_VM_JITCODE_PAGE_SZ );
}

static inline void
before_credit( fd_jit_tile_ctx_t * ctx,
               fd_stem_context_t * stem FD_PARAM_UNUSED,
               int *               charge_busy ) {
  /* The other jit tiles compile too, but nobody else records: this one
     compiles when there is nothing to record.  If it is the only one it
     does both in turns. */
  int busy = ctx->recorder && fd_exec_fission_recorder_poll( ctx->recorder );
  if( !busy || ctx->alone ) busy |= fd_vm_jitcode_svc_poll( ctx->svc );
  if( FD_UNLIKELY( busy ) ) {
    *charge_busy = 1;
    return;
  }
  struct timespec ts = { .tv_nsec = IDLE_SLEEP_NS };
  (void)clock_nanosleep( CLOCK_REALTIME, 0, &ts, NULL );
}

/* Nothing wakes this tile: it polls. */
static inline int
prevent_park( fd_jit_tile_ctx_t * ctx FD_PARAM_UNUSED ) {
  return 1;
}

/* The compiler library's runtime starts a thread and opens files when it
   is first used.  Neither is possible inside the sandbox, and a process
   with two threads cannot enter it.  So the runtime is started here, and
   the tile continues in a forked child, which inherits the started
   runtime but not the thread (compiling does not involve it) and closes
   the runtime's descriptors.  The original process only waits, so that
   whoever started it sees it live and die with the tile.  The other way
   around, the PID namespace a sandboxed tile is started in ends the
   child with the original process.  The death signal only does so
   without a sandbox: the kernel clears it when the user changes. */
static void
continue_in_child( void ) {
  pid_t parent = getpid();
  pid_t child  = fork();
  if( FD_UNLIKELY( -1==child ) ) FD_LOG_ERR(( "fork() failed (%i-%s)", errno, fd_io_strerror( errno ) ));
  if( !child ) {
    if( FD_UNLIKELY( -1==prctl( PR_SET_PDEATHSIG, SIGKILL ) ) ) FD_LOG_ERR(( "prctl(PR_SET_PDEATHSIG) failed (%i-%s)", errno, fd_io_strerror( errno ) ));
    if( FD_UNLIKELY( getppid()!=parent ) ) _exit( 1 ); /* died before the line above */
    return;
  }
  int status;
  for(;;) {
    if( FD_LIKELY( child==waitpid( child, &status, 0 ) ) ) break;
    if( FD_UNLIKELY( errno!=EINTR ) ) _exit( 1 );
  }
  _exit( WIFEXITED( status ) ? WEXITSTATUS( status ) : 128+WTERMSIG( status ) );
}

/* One compile at a time on this tile's core.  io_uring would give the
   library's runtime a way around the system call filter.  Entering the
   sandbox clears the environment, and the library may look at it again
   for every program, so this is needed on both sides. */
static void
compiler_env( void ) {
  if( FD_UNLIKELY( setenv( "TRJITT_THREADS", "1", 1 ) || setenv( "UV_USE_IO_URING", "0", 1 ) ) ) FD_LOG_ERR(( "setenv() failed" ));
}

static void
privileged_init( fd_topo_t const *      topo,
                 fd_topo_tile_t const * tile ) {
  fd_jit_tile_ctx_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  memset( ctx, 0, sizeof(fd_jit_tile_ctx_t) );

  char const * lib = fd_pod_query_cstr( topo->props, "jit.lib", NULL );
  if( FD_UNLIKELY( !lib || !lib[ 0 ] ) ) FD_LOG_ERR(( "[development.emberdancer.trjitt_lib] is not set" ));

  compiler_env();

  uchar was_open[ FD_SCAN_MAX ];
  for( int i=0; i<FD_SCAN_MAX; i++ ) was_open[ i ] = -1!=fcntl( i, F_GETFD );

  if( FD_UNLIKELY( !fd_vm_trjitt_compiler( ctx->compiler, lib ) || !fd_vm_trjitt_compiler_warm( ctx->compiler ) ) )
    FD_LOG_ERR(( "the native code compiler %s does not work", lib ));

  if( FD_LIKELY( getpid()==gettid() ) ) { /* not when all tiles are threads of one process */
    continue_in_child();
    for( int i=0; i<FD_SCAN_MAX; i++ ) {
      if( !was_open[ i ] && -1!=fcntl( i, F_GETFD ) && FD_UNLIKELY( close( i ) ) )
        FD_LOG_ERR(( "close(%i) failed (%i-%s)", i, errno, fd_io_strerror( errno ) ));
    }
  }

  ctx->alone = fd_topo_tile_name_cnt( topo, "jit" )==1UL;
  void * code;
  fd_exec_fission_shm_t * fission_shm = fd_fission_attach( topo, tile, &code );
  if( FD_UNLIKELY( fission_shm ) ) {
    ctx->recorder = fd_exec_fission_recorder_new( fission_shm, code );
    if( FD_UNLIKELY( !ctx->recorder ) ) FD_LOG_ERR(( "[development.emberdancer.kept_paths] does not work with the library %s", lib ));
  }

  /* One file per tile: a store has a single writer */
  char const * store_path = fd_pod_query_cstr( topo->props, "jit.store_path", NULL );
  if( store_path && store_path[ 0 ] ) {
    char path[ PATH_MAX ];
    FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "%s.%lu", store_path, tile->kind_id ) );
    ctx->store = fd_vm_jitcode_store_open( path, ctx->compiler->id, fd_pod_query_ulong( topo->props, "jit.store_sz", 0UL ) );
    if( FD_LIKELY( ctx->store ) ) FD_LOG_NOTICE(( "%lu compiled programs in %s", fd_vm_jitcode_store_cnt( ctx->store ), path ));
  }
}

static void
unprivileged_init( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile ) {
  fd_jit_tile_ctx_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  ulong code_obj_id      = fd_pod_query_ulong( topo->props, "jitcode",   ULONG_MAX ); FD_TEST( code_obj_id     !=ULONG_MAX );
  ulong ctl_obj_id       = fd_pod_query_ulong( topo->props, "jitctl",    ULONG_MAX ); FD_TEST( ctl_obj_id      !=ULONG_MAX );
  ulong progcache_obj_id = fd_pod_query_ulong( topo->props, "progcache", ULONG_MAX ); FD_TEST( progcache_obj_id!=ULONG_MAX );
  FD_TEST( fd_progcache_shmem_join( ctx->progcache, fd_topo_obj_laddr( topo, progcache_obj_id ) ) );
  compiler_env();
  fd_vm_jitcode_ctl_t * ctl = fd_topo_obj_laddr( topo, ctl_obj_id );
  if( !fd_pod_query_int( topo->props, "emberdancer.online_specialize", 1 ) ) {
    __atomic_store_n( &ctl->spec_disabled, 1U, __ATOMIC_RELEASE );
  }
  FD_TEST( fd_vm_jitcode_svc_init( ctx->svc, fd_topo_obj_laddr( topo, code_obj_id ), ctl,
                                   ctx->progcache, ctx->compiler, ctx->store ) );
  if( ctx->store ) {
    ulong cnt = fd_vm_jitcode_svc_preload( ctx->svc );
    FD_LOG_NOTICE(( "%lu programs start with native code from an earlier run", cnt ));
  }
}

static ulong
populate_allowed_seccomp( fd_topo_t const *      topo,
                          fd_topo_tile_t const * tile,
                          ulong                  out_cnt,
                          struct sock_filter *   out ) {
  fd_jit_tile_ctx_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  populate_sock_filter_policy_fd_jit_tile( out_cnt, out, (uint)fd_log_private_logfile_fd(),
                                           ctx->store ? (uint)fd_vm_jitcode_store_fd( ctx->store ) : UINT_MAX );
  return sock_filter_policy_fd_jit_tile_instr_cnt;
}

static ulong
populate_allowed_fds( fd_topo_t const *      topo,
                      fd_topo_tile_t const * tile,
                      ulong                  out_fds_cnt,
                      int *                  out_fds ) {
  if( FD_UNLIKELY( out_fds_cnt<3UL ) ) FD_LOG_ERR(( "out_fds_cnt %lu", out_fds_cnt ));
  fd_jit_tile_ctx_t * ctx = fd_topo_obj_laddr( topo, tile->tile_obj_id );
  ulong out_cnt = 0UL;
  out_fds[ out_cnt++ ] = 2; /* stderr */
  if( FD_LIKELY( -1!=fd_log_private_logfile_fd() ) ) out_fds[ out_cnt++ ] = fd_log_private_logfile_fd(); /* logfile */
  if( ctx->store ) out_fds[ out_cnt++ ] = fd_vm_jitcode_store_fd( ctx->store );
  return out_cnt;
}

#define STEM_BURST (1UL)
#define STEM_LAZY  (1000000UL)

#define STEM_CALLBACK_CONTEXT_TYPE  fd_jit_tile_ctx_t
#define STEM_CALLBACK_CONTEXT_ALIGN alignof(fd_jit_tile_ctx_t)

#define STEM_CALLBACK_METRICS_WRITE metrics_write
#define STEM_CALLBACK_PREVENT_PARK  prevent_park
#define STEM_CALLBACK_BEFORE_CREDIT before_credit

#include "../../disco/stem/fd_stem.c"

fd_topo_run_tile_t fd_tile_jit = {
  .name                     = "jit",
  .populate_allowed_seccomp = populate_allowed_seccomp,
  .populate_allowed_fds     = populate_allowed_fds,
  .scratch_align            = scratch_align,
  .scratch_footprint        = scratch_footprint,
  .privileged_init          = privileged_init,
  .unprivileged_init        = unprivileged_init,
  .rlimit_address_space     = RLIM_INFINITY,
  .rlimit_data              = RLIM_INFINITY,
  .run                      = stem_run,
};
