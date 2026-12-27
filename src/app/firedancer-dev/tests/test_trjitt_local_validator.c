#define _GNU_SOURCE
#include "../main.h"
#undef CHECK
#include "../../firedancer/config.h"
#include "../../firedancer/topology.h"
#include "../../shared/commands/run/run.h"
#include "../../../disco/metrics/fd_metrics.h"
#include "../../../flamenco/progcache/fd_progcache_user.h"
#include "../../../flamenco/runtime/fd_bank.h"
#include "../../../flamenco/runtime/fd_runtime.h"
#include "../../../flamenco/vm/fd_vm_private.h"
#include "../../../flamenco/vm/fd_vm_trjitt.h"
#include "../../../flamenco/vm/test_vm_util.h"
#include "../../../ballet/sbpf/fd_sbpf_instr.h"
#include "../../../ballet/sbpf/fd_sbpf_opcodes.h"
#include "../../../util/pod/fd_pod.h"

#include <errno.h>
#include <grp.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <pwd.h>
#include <sched.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Offline test.  Construct the actual dev topology, start its jit tile
   and use the execrp startup callback and VM in a second process.  No
   genesis, keys, peers, or packets.  Only the two worker threads enter
   the generated seccomp policies.  This does not test the other parts
   of the validator sandbox or the replay scheduler.

   make -j test_trjitt_local_validator
   "$(make -s objdir)/integration-test/test_trjitt_local_validator" \
     --jit-lib /path/to/libleansvm_jit.so --log-path "" */

static config_t config[1];
static fd_topo_t * const topo = &config->topo;

static struct {
  int   done;
  ulong native;
  ulong interpreted;
  ulong specializations;
  ulong hits;
} * report;

static fd_topo_tile_t *
tile_of( char const * name ) {
  ulong idx = fd_topo_find_tile( topo, name, 0UL );
  FD_TEST( idx<topo->tile_cnt );
  return topo->tiles+idx;
}

static ulong
obj_id( char const * name ) {
  ulong id = fd_pod_query_ulong( topo->props, name, ULONG_MAX );
  FD_TEST( id<topo->obj_cnt );
  return id;
}

static void
check_mapping( fd_topo_tile_t const * tile,
               ulong                  id,
               int                    mode ) {
  for( ulong i=0UL; i<tile->uses_obj_cnt; i++ ) {
    if( tile->uses_obj_id[i]!=id ) continue;
    FD_TEST( tile->uses_obj_mode[i]==mode );
    return;
  }
  FD_LOG_ERR(( "%s missing %s", tile->name, topo->objs[id].name ));
}

/* Allocate just the workspaces the test uses, with the offsets and
   object constructors computed for dev.  No host huge page setup. */
static void
workspace( ulong id ) {
  fd_topo_wksp_t * w = &topo->workspaces[ topo->objs[id].wksp_id ];
  if( w->wksp ) return;
  ulong sz = w->page_cnt*w->page_sz;
  void * mem = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_ANONYMOUS|MAP_SHARED, -1, 0 );
  FD_TEST( mem!=MAP_FAILED );
  FD_TEST( !fd_shmem_join_anonymous( w->name, FD_SHMEM_JOIN_MODE_READ_WRITE, mem, mem,
                                     FD_SHMEM_NORMAL_PAGE_SZ, sz/FD_SHMEM_NORMAL_PAGE_SZ ) );
  w->wksp = fd_wksp_join( fd_wksp_new( mem, w->name, 0U, w->part_max, w->total_footprint ) );
  FD_TEST( w->wksp );
  FD_TEST( fd_wksp_alloc( w->wksp, fd_topo_workspace_align(), w->known_footprint, 1UL ) );
  fd_topo_wksp_new( topo, w, CALLBACKS );
  fd_topo_workspace_fill( topo, w );
}

static void
setup( char const * lib ) {
  struct passwd * pw = getpwuid( getuid() );
  FD_TEST( pw );
  char toml[ 1024 ];
  ulong len;
  FD_TEST( fd_cstr_printf_check( toml, sizeof(toml), &len,
    "name = \"localjit\"\nuser = \"%s\"\ntelemetry = false\n"
    "[net]\nprovider = \"socket\"\ninterface = \"lo\"\n"
    "[layout]\naffinity = \"f63\"\nexecrp_tile_count = 1\nexecle_tile_count = 1\n"
    "[hugetlbfs]\nmax_page_size = \"huge\"\n"
    "[tiles.gui]\nenabled = false\n"
    "[development.emberdancer]\nvm_mode = \"tiered\"\njit_code_size_mib = 64\n",
    getuid() ? pw->pw_name : "nobody" ) );
  fd_config_file_t dflt = fd_config_file_default();
  fd_config_load( 1, (char const *)dflt.data, dflt.data_sz, NULL, NULL, 0UL, toml, len, "localjit", config, 1 );
  FD_TEST( !config->is_live_cluster && !config->gossip.entrypoints_cnt );
  FD_TEST( config->development.sandbox && !config->development.no_clone );
  FD_TEST( strlen( lib )<sizeof(config->development.emberdancer.trjitt_lib) );
  fd_cstr_ncpy( config->development.emberdancer.trjitt_lib, lib, sizeof(config->development.emberdancer.trjitt_lib) );
  fd_topo_initialize( config );

  FD_TEST( fd_topo_tile_name_cnt( topo, "jit" )==1UL );
  FD_TEST( fd_topo_tile_name_cnt( topo, "shred" ) && fd_topo_tile_name_cnt( topo, "repair" ) );
  fd_topo_tile_t * jit = tile_of( "jit" );
  fd_topo_tile_t * exe = tile_of( "execrp" );
  ulong code = obj_id( "jitcode" );
  ulong ctl  = obj_id( "jitctl" );
  ulong ws   = obj_id( "wavestate" );
  check_mapping( jit, code, FD_SHMEM_JOIN_MODE_READ_WRITE );
  check_mapping( exe, code, FD_SHMEM_JOIN_MODE_READ_ONLY );
  check_mapping( tile_of( "execle" ), code, FD_SHMEM_JOIN_MODE_READ_ONLY );
  check_mapping( jit, ctl, FD_SHMEM_JOIN_MODE_READ_WRITE );
  check_mapping( exe, ctl, FD_SHMEM_JOIN_MODE_READ_WRITE );
  check_mapping( exe, ws, FD_SHMEM_JOIN_MODE_READ_WRITE );
  check_mapping( tile_of( "replay" ), ws, FD_SHMEM_JOIN_MODE_READ_WRITE );
  FD_TEST( topo->objs[code].footprint==fd_vm_jitcode_footprint( 64UL<<20 ) );
  FD_TEST( !fd_pod_query_int( topo->props, "emberdancer.token_cpi_fastpath", -1 ) );

  workspace( code );
  workspace( ctl );
  workspace( ws );
  workspace( obj_id( "progcache" ) );
  workspace( jit->tile_obj_id );
  workspace( exe->tile_obj_id );
  workspace( jit->metrics_obj_id );
  FD_TEST( jit->metrics && exe->metrics && topo->sleep_obj_id==ULONG_MAX );
  FD_LOG_NOTICE(( "local dev topology: %lu tiles configured, jitcode %lu bytes, jitctl %lu bytes",
                  topo->tile_cnt, topo->objs[code].footprint, topo->objs[ctl].footprint ));
}

/* Neither tile filter permits exit_group.  Like the test parent, this
   test-only thread never executes VM or compiler code.  Its sole job is
   to end its own process on completion or timeout, without changing
   either worker's policy or sending signals to another process. */
static void *
finish( void * unused FD_PARAM_UNUSED ) {
  struct timespec delay = { .tv_nsec = 1000000L };
  for( ulong i=0UL; i<30000UL; i++ ) {
    if( __atomic_load_n( &report->done, __ATOMIC_ACQUIRE ) ) _exit( 0 );
    clock_nanosleep( CLOCK_REALTIME, 0, &delay, NULL );
  }
  _exit( 124 );
}

static void
enter_policy( fd_topo_run_tile_t const * run,
              fd_topo_tile_t *           tile ) {
  struct sock_filter filter[ 256 ];
  ulong cnt = run->populate_allowed_seccomp( topo, tile, 256UL, filter );
  FD_TEST( cnt && cnt<=256UL );
  struct sock_fprog prog = { .len = (ushort)cnt, .filter = filter };
  if( !getuid() ) {
    FD_TEST( !setgroups( 0, NULL ) && !setgid( config->gid ) && !setuid( config->uid ) );
  }
  FD_TEST( !clearenv() );
  FD_TEST( !prctl( PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0 ) );
  pthread_t thread;
  FD_TEST( !pthread_create( &thread, NULL, finish, NULL ) );
  struct rlimit limit = { 0UL, 0UL };
  FD_TEST( !setrlimit( RLIMIT_NOFILE, &limit ) );
  fd_metrics_register( tile->metrics );
  FD_TEST( !prctl( PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog ) );
}

static int
compiler( void * arg ) {
  fd_topo_tile_t * tile = arg;
  fd_tile_jit.privileged_init( topo, tile );
  enter_policy( &fd_tile_jit, tile );
  fd_tile_jit.unprivileged_init( topo, tile );
  fd_tile_jit.run( topo, tile );
  return 1; /* unexpected return */
}

static fd_vm_t *          vm;
static fd_sha256_t        sha[1];
static fd_progcache_t     cache[1];
static fd_exec_instr_ctx_t ctx[1];
static fd_runtime_t        runtime[1];
static fd_bank_t           bank[1];
static fd_txn_out_t        txn_out[1];

/* Load, add a program-specific constant, store, return success.  Changing
   the constant under the same program address distinguishes revisions. */
static fd_progcache_rec_t *
program( uint revision ) {
  ulong const text[] = {
    fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode.raw=FD_SBPF_OP_LDXDW,     .dst_reg=2, .src_reg=1 } ),
    fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode.raw=FD_SBPF_OP_ADD64_IMM, .dst_reg=2, .imm=revision } ),
    fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode.raw=FD_SBPF_OP_STXDW,     .dst_reg=1, .src_reg=2, .offset=8 } ),
    fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode.raw=FD_SBPF_OP_MOV64_IMM } ),
    fd_sbpf_ulong( (fd_sbpf_instr_t){ .opcode.raw=FD_SBPF_OP_EXIT } )
  };
  fd_progcache_rec_t * rec = fd_progcache_rec_acquire( cache->join, sizeof(text) );
  FD_TEST( rec && rec->data_max>=sizeof(text) );
  rec->pair.prog.uc[0] = 42U;
  rec->deploy_slot = revision;
  rec->rodata_sz = sizeof(text);
  rec->text_cnt = sizeof(text)/8UL;
  rec->text_sz = sizeof(text);
  rec->sbpf_version = FD_SBPF_V3;
  memcpy( (uchar *)cache->join->data_base+rec->data_gaddr, text, sizeof(text) );
  return rec;
}

static ulong
execute( fd_progcache_rec_t const * rec,
         ulong                      input,
         int                        interp ) {
  ulong data[2] = { input, ULONG_MAX };
  fd_vm_input_region_t region = {
    .haddr = (ulong)data, .region_sz = sizeof(data), .address_space_reserved = sizeof(data),
    .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX
  };
  ulong regs[ FD_VM_REG_CNT ] = {0};
  regs[1]  = FD_VM_MEM_MAP_INPUT_REGION_START;
  regs[10] = FD_VM_MEM_MAP_STACK_REGION_START + 4096UL;
  uchar const * ro = (uchar const *)cache->join->data_base+rec->data_gaddr;
  FD_TEST( fd_vm_init( vm, ctx, FD_VM_HEAP_DEFAULT, 200000UL, ro, rec->rodata_sz,
                       (ulong const *)ro, rec->text_cnt, 0UL, rec->text_sz, 0UL, NULL, rec->sbpf_version,
                       NULL, sha, &region, 1U, NULL, 0, 0, regs ) );
  int err = interp ? fd_vm_exec_notrace_interp( vm ) : fd_vm_trjitt_exec_progcache( vm, rec );
  FD_TEST( !err && !vm->reg[0] && data[0]==input && data[1]==input+rec->deploy_slot );
  return vm->cu;
}

static void
executor( void ) {
  fd_topo_tile_t * tile = tile_of( "execrp" );
  test_vm_minimal_exec_instr_ctx( ctx, runtime, bank, txn_out );
  FD_TEST( fd_progcache_shmem_join( cache->join, fd_topo_obj_laddr( topo, obj_id( "progcache" ) ) ) );
  runtime->progcache = cache;
  vm = fd_vm_join( fd_vm_new( aligned_alloc( fd_vm_align(), fd_vm_footprint() ) ) );
  FD_TEST( vm && fd_sha256_join( fd_sha256_new( sha ) ) );
  fd_progcache_rec_t * rec[] = { program( 3U ), program( 11U ) };

  fd_tile_execrp.privileged_init( topo, tile );
  enter_policy( &fd_tile_execrp, tile );
  fd_vm_trjitt_stats_t stats;
  fd_vm_trjitt_get_stats( &stats );
  FD_TEST( !stats.lib_loaded && !stats.native_calls );
  for( ulong i=0UL; i<2UL; i++ ) {
    ulong before = stats.native_calls;
    ulong cold   = stats.tier0_interp_calls;
    do {
      ulong input = stats.total_calls;
      ulong ref = execute( rec[i], input, 1 );
      FD_TEST( ref<200000UL && execute( rec[i], input, 0 )==ref );
      fd_vm_trjitt_get_stats( &stats );
      if( !(stats.total_calls & 255UL) ) {
        struct timespec delay = { .tv_nsec=1000000L };
        clock_nanosleep( CLOCK_REALTIME, 0, &delay, NULL );
      }
    } while( stats.native_calls-before < 32UL );
    FD_TEST( stats.tier0_interp_calls>cold );
  }
  report->native          = stats.native_calls;
  report->interpreted     = stats.tier0_interp_calls;
  report->specializations = stats.spec_compiles;
  report->hits            = stats.spec_fast_hits+stats.spec_kind_hits;
  ulong volatile * metrics = fd_metrics_tile( tile_of( "jit" )->metrics );
  while( metrics[ FD_METRICS_COUNTER_JIT_QUICK_COMPILED_OFF ]<2UL ) {
    struct timespec delay = { .tv_nsec=1000000L };
    clock_nanosleep( CLOCK_REALTIME, 0, &delay, NULL );
  }
  __atomic_store_n( &report->done, 1, __ATOMIC_RELEASE );
  for(;;) FD_SPIN_PAUSE();
}

static int
wait_worker( int pid ) {
  int status = 0;
  int ret;
  do ret = waitpid( pid, &status, __WALL ); while( ret<0 && errno==EINTR );
  FD_TEST( ret==pid );
  if( !WIFEXITED( status ) || WEXITSTATUS( status ) ) {
    FD_LOG_WARNING(( "worker %d failed (wait status %#x)", pid, (uint)status ));
    return 0;
  }
  return 1;
}

int
main( int argc, char ** argv ) {
  char const * lib = fd_env_strip_cmdline_cstr( &argc, &argv, "--jit-lib", NULL, NULL );
  fd_boot( &argc, &argv );
  FD_TEST( lib && *lib );
  setup( lib );
  report = mmap( NULL, sizeof(*report), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( report!=MAP_FAILED );
  fd_topo_tile_t * jit = tile_of( "jit" );
  void * stack = fd_run1_stack( config->name, jit );
  int pid = clone( compiler, (uchar *)stack+FD_TILE_PRIVATE_STACK_SZ, 0, jit );
  FD_TEST( pid>0 );
  int exe = fork();
  FD_TEST( exe>=0 );
  if( !exe ) executor();
  int exec_ok = wait_worker( exe );
  int jit_ok  = wait_worker( pid );
  FD_TEST( exec_ok && jit_ok && __atomic_load_n( &report->done, __ATOMIC_ACQUIRE ) );
  ulong compiled = fd_metrics_tile( jit->metrics )[ FD_METRICS_COUNTER_JIT_QUICK_COMPILED_OFF ];
  FD_LOG_NOTICE(( "synthetic sBPF: 2 revisions, %lu compiled, %lu cold, %lu native, %lu specializations, %lu hits",
                  compiled, report->interpreted, report->native, report->specializations, report->hits ));
  FD_TEST( compiled>=2UL && report->native>=64UL && report->interpreted>=2UL );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
