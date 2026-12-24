#define _GNU_SOURCE
#include "fd_vm_base.h"
#include "fd_vm_private.h"
#include "fd_vm_trjitt.h"
#include "fd_vm_memfd.h"
#include "test_vm_util.h"
#include "../runtime/fd_bank.h"
#include "../runtime/fd_runtime.h"
#include "../progcache/fd_progcache_user.h"
#include "../../ballet/murmur3/fd_murmur3.h"
#include "../../ballet/sbpf/fd_sbpf_instr.h"
#include "../../ballet/sbpf/fd_sbpf_opcodes.h"

/* test_sandbox_tile_exec runs sBPF programs the way an execution tile
   does after it has entered its sandbox, in forked children that
   install a seccomp filter which kills the process on a violation:

     jail   A deny list: clone / clone3 / fork / vfork / execve /
            execveat, open / openat / openat2, memfd_create, mprotect
            with PROT_EXEC, and mmap with PROT_WRITE|PROT_EXEC.

     tile   The real replay execution tile policy
            (discof/execrp/fd_execrp_tile.seccomppolicy), an allow list
            of a dozen syscalls.

   What it establishes:

     - The way the validator runs native code works: a jit tile and an
       execution tile, each in its own process under its own real policy
       and with RLIMIT_NOFILE=0, share code through fd_vm_jitcode.h.
       Every result matches the interpreter's, every program ends up
       native, neither tile makes a system call its policy forbids, and
       the execution tile's mapping of the code is not writable.

     The rest is about private use of the library in one process, which
     tiles do not do:

     - The jail kills what it should (one child per forbidden
       operation, each of which must die by SIGSYS).  Without this the
       positive results below would say nothing.

     - Initialising the JIT backend after the jail is installed is
       fatal (the backend opens its library), and under the real tile
       policy so is leaving its background compiler running: the first
       program without native code queues a compile, and waking the
       compiler thread is a futex call the policy does not allow.  This
       is why a tile must call fd_vm_trjitt_init and then
       fd_vm_trjitt_seal_for_sandbox before it installs its filter.
       (Whether an unsealed compile also trips the deny-list jail
       depends on how the JIT library obtains executable memory, so
       that is reported and not asserted.)

     - After that sequence, inside the jail: a program warmed before
       the jail runs as native code, a program never seen before runs
       on the interpreter, and a program compiled by the out-of-process
       sealed-memfd service is mapped and run as native code, each
       with the same result, compute units and memory effects as the C
       interpreter.

     - Under the real tile policy the first two still hold.  The memfd
       service does not: the tile policy has no sendto / recvmsg / mmap
       / fcntl / close.  The test reports what happens there without
       asserting it, so that it keeps passing when the policy grows the
       rules the service needs.

   The native parts need the JIT library (--jit-lib <path>) and are
   skipped, with a notice, without it;
   the jail checks and the interpreter-under-tile-policy check run
   regardless. */

#if defined(__linux__)

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/futex.h>

#include "../../discof/execrp/generated/fd_execrp_tile_seccomp.h"
#include "../../discof/jit/generated/fd_jit_tile_seccomp.h"

/* ============================================================================
 * Programs
 * ============================================================================ */

static inline ulong
enc_sbpf( uchar op, uchar dst, uchar src, short off, int imm ) {
  return (ulong)op
       | ((ulong)((dst & 0xFU) | ((src & 0xFU) << 4)) << 8)
       | ((ulong)(ushort)off << 16)
       | ((ulong)(uint)imm << 32);
}

#define PROG_INSN_MAX (16UL)

typedef struct {
  ulong text[ PROG_INSN_MAX ];
  ulong cnt;
  ulong arg;
} test_prog_t;

static test_prog_t g_warm, g_cold, g_memfd;

static void
build_programs( void ) {
  test_prog_t * p = &g_warm; /* r0 = fib( *(u64*)input ), also stored at input+8 and through the stack */
  p->arg = 45UL;
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_LDXDW,     2, 1,  0,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_MOV64_IMM, 3, 0,  0,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_MOV64_IMM, 4, 0,  0,  1 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_JEQ_IMM,   2, 0,  5,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_MOV64_REG, 5, 4,  0,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_ADD64_REG, 4, 3,  0,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_MOV64_REG, 3, 5,  0,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_ADD64_IMM, 2, 0,  0, -1 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_JA,        0, 0, -6,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_STXDW,     1, 3,  8,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_STXDW,    10, 3, -8,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_LDXDW,     0,10, -8,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_EXIT,      0, 0,  0,  0 );

  p = &g_cold; /* sum of i*i for i in [1,n] */
  p->arg = 300UL;
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_LDXDW,     2, 1,  0,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_MOV64_IMM, 0, 0,  0,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_JEQ_IMM,   2, 0,  5,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_MOV64_REG, 3, 2,  0,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_MUL64_REG, 3, 2,  0,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_ADD64_REG, 0, 3,  0,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_ADD64_IMM, 2, 0,  0, -1 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_JA,        0, 0, -6,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_STXDW,     1, 0, 16,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_EXIT,      0, 0,  0,  0 );

  p = &g_memfd; /* n rounds of x = x*5 + 7, x0 = n */
  p->arg = 200UL;
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_LDXDW,     2, 1,  0,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_MOV64_REG, 0, 2,  0,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_JEQ_IMM,   2, 0,  4,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_MUL64_IMM, 0, 0,  0,  5 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_ADD64_IMM, 0, 0,  0,  7 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_ADD64_IMM, 2, 0,  0, -1 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_JA,        0, 0, -5,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_STXDW,     1, 0, 24,  0 );
  p->text[ p->cnt++ ] = enc_sbpf( FD_SBPF_OP_EXIT,      0, 0,  0,  0 );
}

/* ============================================================================
 * Running a program
 * ============================================================================ */

typedef struct {
  int   err;
  ulong r0;
  ulong cu;
  uchar mem[ 64 ];
} run_result_t;

#define ENGINE_INTERP (0)
#define ENGINE_TRJITT (1)

/* Everything a run needs, allocated before any filter is installed */
typedef struct {
  fd_exec_instr_ctx_t * ctx;
  fd_runtime_t *        rt;
  fd_bank_t *           bank;
  fd_txn_out_t *        txn_out;
  fd_vm_t *             vm;
  fd_sha256_t           sha[ 1 ];
  uchar                 input[ 64 ] __attribute__((aligned(16)));
  fd_vm_input_region_t  region[ 1 ];
} run_env_t;

static run_env_t g_env[ 1 ];

static void
run_env_init( void ) {
  run_env_t * e = g_env;
  e->ctx     = (fd_exec_instr_ctx_t *)calloc( 1UL, sizeof(fd_exec_instr_ctx_t) );
  e->rt      = (fd_runtime_t *)       calloc( 1UL, sizeof(fd_runtime_t) );
  e->bank    = (fd_bank_t *)          calloc( 1UL, sizeof(fd_bank_t) );
  e->txn_out = (fd_txn_out_t *)       calloc( 1UL, sizeof(fd_txn_out_t) );
  FD_TEST( e->ctx && e->rt && e->bank && e->txn_out );
  test_vm_minimal_exec_instr_ctx( e->ctx, e->rt, e->bank, e->txn_out );
  FD_TEST( fd_sha256_join( fd_sha256_new( e->sha ) ) );
  void * vm_mem = aligned_alloc( fd_vm_align(), fd_vm_footprint() );
  FD_TEST( vm_mem );
  e->vm = fd_vm_join( fd_vm_new( vm_mem ) );
  FD_TEST( e->vm );
  /* Touch every page the VM and its result will use, so that no run
     after a filter is installed is the first to fault them in. */
  memset( e->txn_out, 0, sizeof(fd_txn_out_t) );
}

static int
vm_setup( test_prog_t const * p ) {
  run_env_t * e = g_env;
  memset( e->input, 0, sizeof(e->input) );
  memcpy( e->input, &p->arg, 8UL );
  e->region[ 0 ] = (fd_vm_input_region_t){
    .vaddr_offset           = 0UL,
    .haddr                  = (ulong)e->input,
    .region_sz              = sizeof(e->input),
    .address_space_reserved = sizeof(e->input),
    .is_writable            = 1U,
    .acc_region_meta_idx    = ULONG_MAX
  };
  ulong regs[ FD_VM_REG_CNT ] = {0};
  regs[ 1 ]  = FD_VM_MEM_MAP_INPUT_REGION_START;
  regs[ 10 ] = FD_VM_MEM_MAP_STACK_REGION_START + 0x1000UL;
  return !!fd_vm_init( e->vm, e->ctx, FD_VM_HEAP_DEFAULT, 200000UL,
                       (uchar const *)p->text, p->cnt * 8UL,
                       p->text, p->cnt, 0UL, p->cnt * 8UL, 0UL,
                       NULL, FD_SBPF_V0, NULL, e->sha, e->region, 1U, NULL, 0, 0, regs );
}

static void
vm_collect( int            err,
            run_result_t * out ) {
  run_env_t * e = g_env;
  memset( out, 0, sizeof(*out) );
  out->err = err;
  out->r0  = e->vm->reg[ 0 ];
  out->cu  = e->vm->cu;
  memcpy( out->mem, e->input, sizeof(out->mem) );
}

static int
run_prog( test_prog_t const * p,
          int                 engine,
          run_result_t *      out ) {
  if( !vm_setup( p ) ) return 0;
  int err = (engine == ENGINE_TRJITT) ? fd_vm_trjitt_exec_notrace( g_env->vm )
                                      : fd_vm_exec_notrace_interp( g_env->vm );
  vm_collect( err, out );
  return 1;
}

static inline int
result_eq( run_result_t const * a,
           run_result_t const * b ) {
  return a->err == b->err && a->r0 == b->r0 && a->cu == b->cu && !memcmp( a->mem, b->mem, sizeof(a->mem) );
}

/* ============================================================================
 * Filters
 * ============================================================================ */

static int
install_filter( struct sock_filter * f,
                ulong                cnt ) {
  if( prctl( PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0 ) ) return -1;
  struct sock_fprog prog = { .len = (unsigned short)cnt, .filter = f };
  return prctl( PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog );
}

static int
install_jail( void ) {
  static uint const deny[] = {
    (uint)SYS_openat,
#   ifdef SYS_open
    (uint)SYS_open,
#   endif
#   ifdef SYS_openat2
    (uint)SYS_openat2,
#   endif
    (uint)SYS_clone,
#   ifdef SYS_clone3
    (uint)SYS_clone3,
#   endif
#   ifdef SYS_fork
    (uint)SYS_fork,
#   endif
#   ifdef SYS_vfork
    (uint)SYS_vfork,
#   endif
    (uint)SYS_execve,
    (uint)SYS_execveat,
    (uint)SYS_memfd_create,
  };
  ulong const n = sizeof(deny) / sizeof(deny[ 0 ]);

  struct sock_filter f[ 15UL + sizeof(deny)/sizeof(deny[ 0 ]) + 2UL ];
  ulong k = 0UL;
  f[ k++ ] = (struct sock_filter)BPF_STMT( BPF_LD | BPF_W | BPF_ABS, (uint)offsetof( struct seccomp_data, arch ) );
  f[ k++ ] = (struct sock_filter)BPF_JUMP( BPF_JMP | BPF_JEQ | BPF_K, ARCH_NR, 1, 0 );
  f[ k++ ] = (struct sock_filter)BPF_STMT( BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS );
  f[ k++ ] = (struct sock_filter)BPF_STMT( BPF_LD | BPF_W | BPF_ABS, (uint)offsetof( struct seccomp_data, nr ) );
  /* mprotect: kill if prot has PROT_EXEC */
  f[ k++ ] = (struct sock_filter)BPF_JUMP( BPF_JMP | BPF_JEQ | BPF_K, (uint)SYS_mprotect, 0, 4 );
  f[ k++ ] = (struct sock_filter)BPF_STMT( BPF_LD | BPF_W | BPF_ABS, (uint)FD_SECCOMP_ARG_LO_OFFSET( 2 ) );
  f[ k++ ] = (struct sock_filter)BPF_JUMP( BPF_JMP | BPF_JSET | BPF_K, (uint)PROT_EXEC, 0, 1 );
  f[ k++ ] = (struct sock_filter)BPF_STMT( BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS );
  f[ k++ ] = (struct sock_filter)BPF_STMT( BPF_RET | BPF_K, SECCOMP_RET_ALLOW );
  /* mmap: kill if prot has both PROT_WRITE and PROT_EXEC */
  f[ k++ ] = (struct sock_filter)BPF_JUMP( BPF_JMP | BPF_JEQ | BPF_K, (uint)SYS_mmap, 0, 5 );
  f[ k++ ] = (struct sock_filter)BPF_STMT( BPF_LD | BPF_W | BPF_ABS, (uint)FD_SECCOMP_ARG_LO_OFFSET( 2 ) );
  f[ k++ ] = (struct sock_filter)BPF_STMT( BPF_ALU | BPF_AND | BPF_K, (uint)(PROT_WRITE | PROT_EXEC) );
  f[ k++ ] = (struct sock_filter)BPF_JUMP( BPF_JMP | BPF_JEQ | BPF_K, (uint)(PROT_WRITE | PROT_EXEC), 0, 1 );
  f[ k++ ] = (struct sock_filter)BPF_STMT( BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS );
  f[ k++ ] = (struct sock_filter)BPF_STMT( BPF_RET | BPF_K, SECCOMP_RET_ALLOW );
  FD_TEST( k == 15UL );
  /* the rest of the deny list; the accumulator still holds the syscall number */
  for( ulong i = 0UL; i < n; i++ ) {
    f[ k++ ] = (struct sock_filter)BPF_JUMP( BPF_JMP | BPF_JEQ | BPF_K, deny[ i ], (uchar)(n - i), 0 );
  }
  f[ k++ ] = (struct sock_filter)BPF_STMT( BPF_RET | BPF_K, SECCOMP_RET_ALLOW );
  f[ k++ ] = (struct sock_filter)BPF_STMT( BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS );
  return install_filter( f, k );
}

/* The replay execution tile's own policy.  The only descriptor the
   children use is report_fd, passed as the tile's log file. */
static int
install_tile_policy( int report_fd ) {
  struct sock_filter f[ 128 ];
  FD_TEST( sock_filter_policy_fd_execrp_tile_instr_cnt <= 128U );
  populate_sock_filter_policy_fd_execrp_tile( 128UL, f, (uint)report_fd, UINT_MAX, UINT_MAX, UINT_MAX, UINT_MAX );
  return install_filter( f, sock_filter_policy_fd_execrp_tile_instr_cnt );
}

/* ============================================================================
 * Children
 * ============================================================================ */

/* Waits for child, at most timeout_s seconds.  Returns the wait status,
   or kills the child and fails the test on a timeout. */
static int
reap( pid_t child,
      int   timeout_s ) {
  for( int i = 0; i < timeout_s * 100; i++ ) {
    int   status = 0;
    pid_t r      = waitpid( child, &status, WNOHANG );
    if( r == child ) return status;
    FD_TEST( r == 0 );
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 10000000L };
    nanosleep( &ts, NULL );
  }
  kill( child, SIGKILL );
  (void)waitpid( child, NULL, 0 );
  FD_LOG_ERR(( "child %d did not finish in %d s", (int)child, timeout_s ));
}

static void *
noop_thread( void * arg ) {
  return arg;
}

#define FORBID_OPEN     (0)
#define FORBID_MPROTECT (1)
#define FORBID_MMAP_WX  (2)
#define FORBID_CLONE    (3)
#define FORBID_CNT      (4)

/* Each forbidden operation, performed in the jail, must be fatal. */
static void
test_jail_kills( void ) {
  static char const * const name[ FORBID_CNT ] = { "openat", "mprotect(PROT_EXEC)", "mmap(PROT_WRITE|PROT_EXEC)", "clone" };
  void * page = mmap( NULL, 4096UL, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
  FD_TEST( page != MAP_FAILED );

  for( int what = 0; what < FORBID_CNT; what++ ) {
    pid_t child = fork();
    FD_TEST( child >= 0 );
    if( !child ) {
      if( install_jail() ) _exit( 90 );
      switch( what ) {
        case FORBID_OPEN:     (void)open( "/dev/null", O_RDONLY ); break;
        case FORBID_MPROTECT: (void)mprotect( page, 4096UL, PROT_READ | PROT_EXEC ); break;
        case FORBID_MMAP_WX:  (void)mmap( NULL, 4096UL, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 ); break;
        case FORBID_CLONE:    { pthread_t t; (void)pthread_create( &t, NULL, noop_thread, NULL ); break; }
        default: break;
      }
      _exit( 0 ); /* survived: the jail does not forbid it */
    }
    int status = reap( child, 20 );
    if( FD_UNLIKELY( !( WIFSIGNALED( status ) && WTERMSIG( status ) == SIGSYS ) ) ) {
      FD_LOG_ERR(( "jail did not kill %s (wait status 0x%x)", name[ what ], (uint)status ));
    }
    FD_LOG_NOTICE(( "jail kills %s", name[ what ] ));
  }

  /* and what the jailed children below rely on is still allowed */
  pid_t child = fork();
  FD_TEST( child >= 0 );
  if( !child ) {
    if( install_jail() ) _exit( 90 );
    void * rw = mmap( NULL, 4096UL, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
    if( rw == MAP_FAILED ) _exit( 91 );
    if( mprotect( rw, 4096UL, PROT_READ ) ) _exit( 92 );
    _exit( 0 );
  }
  int status = reap( child, 20 );
  FD_TEST( WIFEXITED( status ) && WEXITSTATUS( status ) == 0 );
}

/* Warms g_warm through the tiered backend until it runs as native code.
   Returns 1 on success. */
static int
warm_native( run_result_t const * ref_warm ) {
  for( int i = 0; i < 400; i++ ) {
    run_result_t r;
    if( !run_prog( &g_warm, ENGINE_TRJITT, &r ) || !result_eq( &r, ref_warm ) ) return 0;
    fd_vm_trjitt_wait_idle( 2000UL );
    fd_vm_trjitt_stats_t st;
    fd_vm_trjitt_get_stats( &st );
    if( st.native_calls > 0UL ) return 1;
  }
  return 0;
}

/* Report written by a jailed child before it exits */
typedef struct {
  ulong magic;
  ulong warm_native_calls;   /* native calls added by the warmed program's run in the jail */
  ulong cold_tier0_calls;    /* interpreter calls added by the cold program's run in the jail */
  ulong cold_native_calls;   /* native calls added by it (must be 0) */
  ulong compiles_in_jail;    /* compiles finished after the jail was installed (must be 0) */
  ulong memfd_native_calls;
  ulong memfd_code_len;
} jail_report_t;

#define JAIL_REPORT_MAGIC (0x4a41494c454d4252UL)

static ulong
total_compiles( fd_vm_trjitt_stats_t const * st ) {
  return st->quick_compiles + st->full_compiles + st->other_compiles;
}

/* Initialising the backend, or letting its compiler run, inside the
   jail must be fatal. */
static void
test_unprepared_is_fatal( char const *         lib_path,
                          run_result_t const * ref_warm,
                          run_result_t const * ref_cold ) {
  /* (a) first initialisation after the jail */
  pid_t child = fork();
  FD_TEST( child >= 0 );
  if( !child ) {
    if( install_jail() ) _exit( 90 );
    (void)fd_vm_trjitt_init( lib_path, "tiered", 1U );
    _exit( 0 );
  }
  int status = reap( child, 30 );
  if( FD_UNLIKELY( !( WIFSIGNALED( status ) && WTERMSIG( status ) == SIGSYS ) ) ) {
    FD_LOG_ERR(( "initialising the JIT backend inside the jail was not fatal (wait status 0x%x)", (uint)status ));
  }
  FD_LOG_NOTICE(( "backend initialisation inside the jail is fatal, as required" ));

  /* (b) initialised and warmed before the jail, but not sealed: the
     first unseen program queues a compile on the background worker.
     Reported only. */
  child = fork();
  FD_TEST( child >= 0 );
  if( !child ) {
    if( fd_vm_trjitt_init( lib_path, "tiered", 1U ) ) _exit( 80 );
    if( !warm_native( ref_warm ) ) _exit( 81 );
    if( install_jail() ) _exit( 90 );
    run_result_t r;
    if( !run_prog( &g_cold, ENGINE_TRJITT, &r ) || !result_eq( &r, ref_cold ) ) _exit( 82 );
    fd_vm_trjitt_wait_idle( 20000UL );
    fd_vm_trjitt_stats_t st;
    fd_vm_trjitt_get_stats( &st );
    _exit( total_compiles( &st ) >= 2UL ? 0 : 1 ); /* 0: the cold program was compiled inside the jail */
  }
  status = reap( child, 60 );
  if( WIFSIGNALED( status ) ) {
    FD_LOG_NOTICE(( "unsealed background compile inside the jail: killed by signal %d", WTERMSIG( status ) ));
  } else if( WIFEXITED( status ) && WEXITSTATUS( status ) <= 1 ) {
    FD_LOG_NOTICE(( "unsealed background compile inside the jail: survived, %s (the JIT library got its executable "
                    "memory without a syscall the jail forbids)",
                    WEXITSTATUS( status ) ? "nothing was compiled" : "the program was compiled" ));
  } else {
    FD_LOG_ERR(( "unsealed child failed at step %d", WEXITSTATUS( status ) ));
  }
}

/* The sequence a tile is meant to follow, then the jail. */
static void
test_prepared_in_jail( char const *         lib_path,
                       run_result_t const * ref_warm,
                       run_result_t const * ref_cold,
                       run_result_t const * ref_memfd ) {
  int pfd[ 2 ];
  FD_TEST( !pipe( pfd ) );

  pid_t child = fork();
  FD_TEST( child >= 0 );
  if( !child ) {
    close( pfd[ 0 ] );
    if( fd_vm_trjitt_init( lib_path, "tiered", 1U ) ) _exit( 40 );
    if( !warm_native( ref_warm ) ) _exit( 41 );

    fd_vm_memfd_cfg_t cfg = { .lib_path = lib_path, .default_preset = FD_VM_MEMFD_PRESET_QUICK,
                              .max_client_progs = 16U, .server_cache_cap = 16U };
    fd_vm_memfd_client_t * client = NULL;
    if( fd_vm_memfd_server_spawn( &cfg, &client ) != FD_VM_MEMFD_SUCCESS || !client ) _exit( 42 );

    fd_vm_trjitt_seal_for_sandbox( 10000UL );
    fd_vm_trjitt_stats_t st0;
    fd_vm_trjitt_get_stats( &st0 );
    if( st0.bg_workers != 0U ) _exit( 43 );

    if( install_jail() ) _exit( 90 );

    jail_report_t rep;
    memset( &rep, 0, sizeof(rep) );
    rep.magic = JAIL_REPORT_MAGIC;
    run_result_t r;
    fd_vm_trjitt_stats_t st1, st2;

    /* warmed program: native */
    if( !run_prog( &g_warm, ENGINE_TRJITT, &r ) || !result_eq( &r, ref_warm ) ) _exit( 50 );
    fd_vm_trjitt_get_stats( &st1 );
    rep.warm_native_calls = st1.native_calls - st0.native_calls;

    /* unseen program: interpreter, and no compile */
    if( !run_prog( &g_cold, ENGINE_TRJITT, &r ) || !result_eq( &r, ref_cold ) ) _exit( 51 );
    if( !run_prog( &g_cold, ENGINE_TRJITT, &r ) || !result_eq( &r, ref_cold ) ) _exit( 51 );
    fd_vm_trjitt_get_stats( &st2 );
    rep.cold_tier0_calls  = st2.tier0_interp_calls - st1.tier0_interp_calls;
    rep.cold_native_calls = st2.native_calls       - st1.native_calls;
    rep.compiles_in_jail  = total_compiles( &st2 ) - total_compiles( &st0 );

    /* program compiled by the out-of-process service: native */
    fd_vm_memfd_compile_req_t req = {
      .code         = (uchar const *)g_memfd.text,
      .code_len     = g_memfd.cnt * 8UL,
      .entry_pc     = 0UL,
      .sbpf_version = 0U,
      .preset       = FD_VM_MEMFD_PRESET_QUICK,
      .text_vaddr   = 0x100000000UL
    };
    fd_vm_memfd_prog_t * prog = NULL;
    if( fd_vm_memfd_client_compile( client, &req, &prog, NULL ) != FD_VM_MEMFD_SUCCESS || !prog ) _exit( 52 );
    if( !vm_setup( &g_memfd ) ) _exit( 53 );
    int err = fd_vm_memfd_exec_vm( client, prog, g_env->vm );
    vm_collect( err, &r );
    if( !result_eq( &r, ref_memfd ) ) _exit( 54 );
    fd_vm_memfd_stats_t ms;
    fd_vm_memfd_client_get_stats( client, &ms );
    rep.memfd_native_calls = ms.native_exec_calls;
    rep.memfd_code_len     = fd_vm_memfd_prog_code_len( prog );

    if( write( pfd[ 1 ], &rep, sizeof(rep) ) != (long)sizeof(rep) ) _exit( 55 );
    _exit( 0 );
  }

  close( pfd[ 1 ] );
  int status = reap( child, 120 );
  if( FD_UNLIKELY( WIFSIGNALED( status ) ) ) {
    FD_LOG_ERR(( "prepared child was killed in the jail by signal %d%s", WTERMSIG( status ),
                 WTERMSIG( status ) == SIGSYS ? " (SIGSYS: it made a forbidden syscall)" : "" ));
  }
  if( FD_UNLIKELY( !WIFEXITED( status ) || WEXITSTATUS( status ) ) ) {
    FD_LOG_ERR(( "prepared child failed at step %d", WEXITSTATUS( status ) ));
  }
  jail_report_t rep;
  FD_TEST( read( pfd[ 0 ], &rep, sizeof(rep) ) == (long)sizeof(rep) );
  close( pfd[ 0 ] );
  FD_TEST( rep.magic == JAIL_REPORT_MAGIC );
  FD_LOG_NOTICE(( "in jail: warmed program native calls %lu; unseen program interpreter calls %lu, native %lu; "
                  "compiles %lu; memfd program native calls %lu (%lu bytes of code)",
                  rep.warm_native_calls, rep.cold_tier0_calls, rep.cold_native_calls,
                  rep.compiles_in_jail, rep.memfd_native_calls, rep.memfd_code_len ));
  FD_TEST( rep.warm_native_calls  == 1UL );
  FD_TEST( rep.cold_tier0_calls   == 2UL );
  FD_TEST( rep.cold_native_calls  == 0UL );
  FD_TEST( rep.compiles_in_jail   == 0UL );
  FD_TEST( rep.memfd_native_calls >= 1UL );
  FD_TEST( rep.memfd_code_len     >  0UL );
}

/* Reads marker bytes from fd until done is seen, the writer goes away
   or timeout_s passes.  Returns the markers read as a string. */
static void
read_markers( int    fd,
              char   done,
              int    timeout_s,
              char * out,
              ulong  out_max ) {
  ulong n = 0UL;
  out[ 0 ] = '\0';
  for( int i = 0; i < timeout_s * 10 && n + 1UL < out_max; i++ ) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int r = poll( &p, 1, 100 );
    if( r <= 0 ) continue;
    char c;
    long got = read( fd, &c, 1UL );
    if( got <= 0 ) break;
    out[ n++ ] = c;
    out[ n   ] = '\0';
    if( c == done ) break;
  }
}

/* Under the real tile policy.  The policy has no exit, so the child
   reports through markers on the descriptor the policy treats as the
   log file and then sleeps until the parent kills it:
     W  warmed (or, without the library, interpreted) program ran correctly
     C  unseen program ran correctly
     D  done */
static void
test_under_tile_policy( char const *         lib_path,
                        run_result_t const * ref_warm,
                        run_result_t const * ref_cold,
                        run_result_t const * ref_memfd,
                        int                  seal,
                        int                  with_memfd ) {
  int pfd[ 2 ];
  FD_TEST( !pipe( pfd ) );

  pid_t child = fork();
  FD_TEST( child >= 0 );
  if( !child ) {
    close( pfd[ 0 ] );
    fd_vm_memfd_client_t * client = NULL;
    if( lib_path ) {
      if( fd_vm_trjitt_init( lib_path, "tiered", 1U ) ) _exit( 40 );
      if( !warm_native( ref_warm ) ) _exit( 41 );
      if( with_memfd ) {
        fd_vm_memfd_cfg_t cfg = { .lib_path = lib_path, .default_preset = FD_VM_MEMFD_PRESET_QUICK,
                                  .max_client_progs = 16U, .server_cache_cap = 16U };
        if( fd_vm_memfd_server_spawn( &cfg, &client ) != FD_VM_MEMFD_SUCCESS || !client ) _exit( 42 );
      }
      if( seal ) fd_vm_trjitt_seal_for_sandbox( 10000UL );
    } else {
      if( fd_vm_trjitt_init( NULL, "interp", 0U ) ) _exit( 40 );
    }
    fd_vm_trjitt_stats_t st0, st1;
    fd_vm_trjitt_get_stats( &st0 );

    if( install_tile_policy( pfd[ 1 ] ) ) _exit( 90 );

    run_result_t r;
    if( run_prog( &g_warm, ENGINE_TRJITT, &r ) && result_eq( &r, ref_warm ) ) {
      fd_vm_trjitt_get_stats( &st1 );
      if( !lib_path || st1.native_calls == st0.native_calls + 1UL ) (void)!write( pfd[ 1 ], "W", 1UL );
    }
    if( run_prog( &g_cold, ENGINE_TRJITT, &r ) && result_eq( &r, ref_cold ) ) (void)!write( pfd[ 1 ], "C", 1UL );
    if( client ) {
      fd_vm_memfd_compile_req_t req = {
        .code = (uchar const *)g_memfd.text, .code_len = g_memfd.cnt * 8UL, .entry_pc = 0UL,
        .sbpf_version = 0U, .preset = FD_VM_MEMFD_PRESET_QUICK, .text_vaddr = 0x100000000UL
      };
      fd_vm_memfd_prog_t * prog = NULL;
      if( fd_vm_memfd_client_compile( client, &req, &prog, NULL ) == FD_VM_MEMFD_SUCCESS && prog && vm_setup( &g_memfd ) ) {
        int err = fd_vm_memfd_exec_vm( client, prog, g_env->vm );
        vm_collect( err, &r );
        if( result_eq( &r, ref_memfd ) ) (void)!write( pfd[ 1 ], "M", 1UL );
      }
    }
    (void)!write( pfd[ 1 ], "D", 1UL );
    for(;;) {
      struct timespec ts = { .tv_sec = 1, .tv_nsec = 0L };
      clock_nanosleep( CLOCK_REALTIME, 0, &ts, NULL );
    }
  }

  close( pfd[ 1 ] );
  char markers[ 16 ];
  read_markers( pfd[ 0 ], 'D', 60, markers, sizeof(markers) );
  close( pfd[ 0 ] );
  kill( child, SIGKILL );
  int status = 0;
  FD_TEST( waitpid( child, &status, 0 ) == child );
  int const died_sigsys = WIFSIGNALED( status ) && WTERMSIG( status ) == SIGSYS;

  if( !seal ) {
    if( FD_UNLIKELY( !died_sigsys ) ) {
      FD_LOG_ERR(( "an unsealed JIT backend survived the execution tile policy (markers \"%s\", wait status 0x%x)",
                   markers, (uint)status ));
    }
    FD_LOG_NOTICE(( "under the execution tile policy an unsealed JIT backend is killed by SIGSYS (markers before death: \"%s\")", markers ));
  } else if( !with_memfd ) {
    if( FD_UNLIKELY( strcmp( markers, "WCD" ) || died_sigsys ) ) {
      FD_LOG_ERR(( "under the execution tile policy: markers \"%s\"%s (want \"WCD\" and no SIGSYS; wait status 0x%x)",
                   markers, died_sigsys ? ", killed by SIGSYS" : "", (uint)status ));
    }
    FD_LOG_NOTICE(( "under the execution tile policy: %s program and unseen program both run, no forbidden syscall",
                    lib_path ? "warmed (native)" : "interpreted" ));
  } else {
    /* Reported, not asserted: see the file comment. */
    FD_LOG_NOTICE(( "under the execution tile policy, sealed-memfd service: markers \"%s\"%s",
                    markers, died_sigsys ? ", child killed by SIGSYS (the policy does not allow the service's syscalls)" : "" ));
  }
}

/* ============================================================================
 * Shared code region: a jit tile and an execution tile, both sandboxed
 * ============================================================================ */

#define SHARED_PROG_CNT (64UL)
#define SHARED_ROUNDS   (400UL)
#define SHARED_LOOPS    (500UL) /* enough compute units for a second compile within a few hundred rounds */
#define SHARED_VAL_SZ   (16384UL)
#define SHARED_CODE_SZ  (64UL<<20)

typedef struct {
  ulong text_cnt;
  ulong entry_pc;
  ulong version;
  run_result_t ref; /* interpreter's result */
} shared_prog_t;

typedef struct {
  ulong total_calls;
  ulong native_calls;
  ulong native_late;   /* after the last program was compiled for good */
  ulong total_late;
  ulong back;          /* calls of a program on the interpreter after one that was native */
  ulong mismatches;
  int   jit_ready;
  int   done;
} shared_report_t;

static struct {
  fd_vm_jitcode_t *     code_rw;
  fd_vm_jitcode_t *     code_rx;
  fd_vm_jitcode_ctl_t * ctl;
  uchar *               data;     /* program images, addressed like a program cache arena */
  fd_progcache_join_t   pc[1];
  shared_prog_t         prog[ SHARED_PROG_CNT ];
  shared_report_t *     rep;
} g_sh;

/* Program i: calls a local function (directly, or through a register),
   writes the stack in both frames, loops, and copies its result out with
   sol_memcpy_.  Alternates between sBPF v0 and v3, whose text lives at
   different addresses. */
static void
shared_build( ulong i ) {
  shared_prog_t *      p    = &g_sh.prog[ i ];
  fd_progcache_rec_t * rec  = &g_sh.pc->rec.ele[ i ];
  uchar *              val  = g_sh.data + (i+1UL)*SHARED_VAL_SZ;
  int const            v3   = (int)( i&1UL );
  int const            reg  = (int)( (i>>1)&1UL ); /* call through a register */
  ulong const          cd   = fd_ulong_align_up( fd_sbpf_calldests_footprint( 64UL ), 64UL );
  ulong const          toff = 8UL; /* text does not start the read-only image */
  ulong *              t    = (ulong *)( val + cd + toff );
  ulong                n    = 0UL;
  ulong const          fn   = 14UL;
  ulong const          text_va = FD_VM_MEM_MAP_PROGRAM_REGION_START + ( v3 ? 0UL : toff );

  memset( val, 0, SHARED_VAL_SZ );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_MOV64_REG, 6, 1, 0, 0 );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_LDXDW,     1, 6, 0, 0 );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_STXDW,    10, 1, -8, 0 );
  if( reg ) {
    ulong va = text_va + 8UL*fn;
    t[ n++ ] = enc_sbpf( FD_SBPF_OP_MOV64_IMM, 7, 0, 0, (int)( va>>32 ) );
    t[ n++ ] = enc_sbpf( FD_SBPF_OP_LSH64_IMM, 7, 0, 0, 32 );
    t[ n++ ] = enc_sbpf( FD_SBPF_OP_OR64_IMM,  7, 0, 0, (int)(uint)va );
    t[ n++ ] = v3 ? enc_sbpf( FD_SBPF_OP_CALL_REG, 7, 0, 0, 0 ) : enc_sbpf( FD_SBPF_OP_CALL_REG, 0, 0, 0, 7 );
  } else {
    t[ n++ ] = enc_sbpf( FD_SBPF_OP_MOV64_IMM, 7, 0, 0, 0 );
    t[ n++ ] = enc_sbpf( FD_SBPF_OP_MOV64_IMM, 7, 0, 0, 0 );
    t[ n++ ] = enc_sbpf( FD_SBPF_OP_MOV64_IMM, 7, 0, 0, 0 );
    t[ n   ] = enc_sbpf( FD_SBPF_OP_CALL_IMM,  0, 1, 0, v3 ? (int)( (long)fn-(long)n-1L ) : (int)fd_pchash( (uint)fn ) );
    n++;
  }
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_LDXDW,     2, 10, -8, 0 );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_ADD64_REG, 0,  2,  0, 0 );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_STXDW,     6,  0,  8, 0 );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_ADD64_IMM, 0,  0,  0, (int)i );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_STXDW,     6,  0, 16, 0 );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_EXIT,      0,  0,  0, 0 );
  while( n<fn ) t[ n++ ] = enc_sbpf( FD_SBPF_OP_EXIT, 0, 0, 0, 0 );
  FD_TEST( n==fn );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_MOV64_IMM, 0, 0, 0, (int)( 3UL+i ) );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_STXDW,    10, 0, -16, 0 );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_JEQ_IMM,   1, 0, 4, 0 );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_MUL64_IMM, 0, 0, 0, 31 );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_ADD64_REG, 0, 1, 0, 0 );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_ADD64_IMM, 1, 0, 0, -1 );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_JA,        0, 0, -5, 0 );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_LDXDW,     3, 10, -16, 0 );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_ADD64_REG, 0, 3, 0, 0 );
  t[ n++ ] = enc_sbpf( FD_SBPF_OP_EXIT,      0, 0, 0, 0 );
  FD_TEST( n<=64UL );

  memset( rec, 0, sizeof(fd_progcache_rec_t) );
  rec->data_gaddr    = (i+1UL)*SHARED_VAL_SZ;
  rec->rodata_off    = (uint)cd;
  rec->rodata_sz     = (uint)( toff+8UL*n );
  rec->text_off      = (uint)toff;
  rec->text_cnt      = (uint)n;
  rec->text_sz       = (uint)( 8UL*n );
  rec->sbpf_version  = v3 ? 3 : 0;
  rec->exists        = 1;
  rec->calldests_off = UINT_MAX;
  if( !v3 ) {
    fd_sbpf_calldests_t * dests = fd_sbpf_calldests_join( fd_sbpf_calldests_new( val, n ) );
    fd_sbpf_calldests_insert( dests, fn );
    rec->calldests_off = 0U;
  }
  atomic_store_explicit( &rec->lock.value, (ushort)1, memory_order_relaxed ); /* held by the executor throughout */
  p->text_cnt = n;
  p->version  = v3 ? 3UL : 0UL;
}

static int
shared_run( ulong          i,
            ulong          arg,
            int            native,
            run_result_t * out ) {
  run_env_t *                e   = g_env;
  fd_progcache_rec_t const * rec = &g_sh.pc->rec.ele[ i ];
  uchar const *              ro  = g_sh.data + rec->data_gaddr + rec->rodata_off;
  memset( e->input, 0, sizeof(e->input) );
  memcpy( e->input, &arg, 8UL );
  e->region[ 0 ] = (fd_vm_input_region_t){
    .haddr = (ulong)e->input, .region_sz = sizeof(e->input), .address_space_reserved = sizeof(e->input),
    .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX
  };
  ulong regs[ FD_VM_REG_CNT ] = {0};
  regs[ 1 ]  = FD_VM_MEM_MAP_INPUT_REGION_START;
  regs[ 10 ] = FD_VM_MEM_MAP_STACK_REGION_START + 0x1000UL;
  fd_sbpf_calldests_t const * dests = rec->calldests_off==UINT_MAX ? NULL : fd_sbpf_calldests_join( (void *)( g_sh.data+rec->data_gaddr ) );
  if( !fd_vm_init( e->vm, e->ctx, FD_VM_HEAP_DEFAULT, 200000UL, ro, rec->rodata_sz, (ulong const *)( ro+rec->text_off ),
                   rec->text_cnt, rec->text_off, rec->text_sz, rec->entry_pc, dests, rec->sbpf_version, NULL, e->sha,
                   e->region, 1U, NULL, 0, 0, regs ) ) return 0;
  vm_collect( native ? fd_vm_trjitt_exec_progcache( e->vm, rec ) : fd_vm_exec_notrace_interp( e->vm ), out );
  return 1;
}

/* No new descriptor can be opened, as in the execution tile */
static void
no_files( void ) {
  struct rlimit rl = { 0UL, 0UL };
  if( setrlimit( RLIMIT_NOFILE, &rl ) ) _exit( 91 );
}

/* What the jit tile does: start the compiler, go on in a forked child
   without its thread and descriptors, drop into the tile's policy, and
   serve requests until killed. */
static void
shared_jit_tile( char const * lib_path ) {
  if( setenv( "TRJITT_THREADS", "1", 1 ) || setenv( "UV_USE_IO_URING", "0", 1 ) ) _exit( 60 );
  fd_vm_jitcode_compiler_t compiler[1];
  if( !fd_vm_trjitt_compiler( compiler, lib_path ) || !fd_vm_trjitt_compiler_warm( compiler ) ) _exit( 61 );
  pid_t child = fork();
  if( child<0 ) _exit( 62 );
  if( child ) { int st; (void)waitpid( child, &st, 0 ); _exit( WIFSIGNALED( st ) ? 128+WTERMSIG( st ) : WEXITSTATUS( st ) ); }
  if( prctl( PR_SET_PDEATHSIG, SIGKILL ) ) _exit( 63 );
  for( int fd=3; fd<1024; fd++ ) (void)close( fd );
  no_files();
  struct sock_filter f[ 128 ];
  FD_TEST( sock_filter_policy_fd_jit_tile_instr_cnt<=128U );
  populate_sock_filter_policy_fd_jit_tile( 128UL, f, UINT_MAX, UINT_MAX );
  fd_vm_jitcode_svc_t svc[1];
  if( !fd_vm_jitcode_svc_init( svc, g_sh.code_rw, g_sh.ctl, g_sh.pc, compiler, NULL ) ) _exit( 64 );
  if( install_filter( f, sock_filter_policy_fd_jit_tile_instr_cnt ) ) _exit( 65 );
  __atomic_store_n( &g_sh.rep->jit_ready, 1, __ATOMIC_RELEASE );
  for(;;) {
    if( fd_vm_jitcode_svc_poll( svc ) ) continue;
    struct timespec ts = { .tv_nsec = 50000L };
    clock_nanosleep( CLOCK_REALTIME, 0, &ts, NULL );
  }
}

/* What the execution tile does: attach, sandbox, execute.  Never loads
   the library. */
static void
shared_exec_tile( int report_fd ) {
  if( fd_vm_trjitt_attach( g_sh.code_rx, g_sh.ctl ) ) _exit( 70 );
  no_files();
  if( install_tile_policy( report_fd ) ) _exit( 90 );
  shared_report_t * rep = g_sh.rep;
  /* A validator's jit tile is up long before the first block executes */
  while( !__atomic_load_n( &rep->jit_ready, __ATOMIC_ACQUIRE ) ) {
    struct timespec ts = { .tv_nsec = 1000000L };
    clock_nanosleep( CLOCK_REALTIME, 0, &ts, NULL );
  }
  /* How long the compiles take depends on the machine: the two tiles may
     even share a CPU.  So the rounds go on until all are done, and then
     for as many again. */
  uchar was_native[ SHARED_PROG_CNT ] = {0};
  ulong late = 0UL;
  while( late<SHARED_ROUNDS/2UL ) {
    ulong settled = 0UL;
    for( ulong i=0UL; i<FD_VM_JITCODE_ENTRY_MAX; i++ ) settled += __atomic_load_n( &g_sh.ctl->heat[ i ].settled, __ATOMIC_ACQUIRE );
    int   compiled = settled>=SHARED_PROG_CNT;
    for( ulong i=0UL; i<SHARED_PROG_CNT; i++ ) {
      fd_vm_trjitt_stats_t st0, st1;
      run_result_t         res;
      fd_vm_trjitt_get_stats( &st0 );
      if( !shared_run( i, SHARED_LOOPS+i, 1, &res ) || !result_eq( &res, &g_sh.prog[ i ].ref ) ) rep->mismatches++;
      fd_vm_trjitt_get_stats( &st1 );
      ulong native = st1.native_calls-st0.native_calls;
      rep->total_calls++;
      rep->native_calls += native;
      rep->back         += (ulong)( was_native[ i ] && !native );
      was_native[ i ]    = (uchar)( was_native[ i ] | !!native );
      if( late ) { rep->total_late++; rep->native_late += native; }
    }
    late += (ulong)( compiled || late ); /* the first such round is not counted: the last compile may not be published yet */
    struct timespec ts = { .tv_nsec = 1000000L };
    clock_nanosleep( CLOCK_REALTIME, 0, &ts, NULL );
  }
  __atomic_store_n( &rep->done, 1, __ATOMIC_RELEASE );
  for(;;) { struct timespec ts = { .tv_sec = 1 }; clock_nanosleep( CLOCK_REALTIME, 0, &ts, NULL ); }
}

/* sample: 0, or programs are laid out by the blocks that run, and one
   call in so many is interpreted for that (fd_vm_jitcode.h). */
static void
test_shared_code_between_tiles( char const * lib_path,
                                uint         sample ) {
  ulong code_footprint = fd_vm_jitcode_footprint( SHARED_CODE_SZ );
  int mfd = memfd_create( "jitcode", MFD_CLOEXEC );
  FD_TEST( mfd>=0 && !ftruncate( mfd, (long)code_footprint ) );
  g_sh.code_rw = mmap( NULL, code_footprint, PROT_READ|PROT_WRITE, MAP_SHARED, mfd, 0L );
  g_sh.code_rx = mmap( NULL, code_footprint, PROT_READ|PROT_EXEC,  MAP_SHARED, mfd, 0L );
  FD_TEST( g_sh.code_rw!=MAP_FAILED && g_sh.code_rx!=MAP_FAILED && !close( mfd ) );
# define SHARED_ANON( sz ) (__extension__({ void * _m = mmap( NULL, (sz), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0L ); FD_TEST( _m!=MAP_FAILED ); _m; }))
  g_sh.ctl          = SHARED_ANON( fd_vm_jitcode_ctl_footprint() );
  g_sh.data         = SHARED_ANON( (SHARED_PROG_CNT+1UL)*SHARED_VAL_SZ );
  g_sh.pc->rec.ele  = SHARED_ANON( SHARED_PROG_CNT*sizeof(fd_progcache_rec_t) );
  g_sh.rep          = SHARED_ANON( sizeof(shared_report_t) );
  g_sh.pc->rec.max  = SHARED_PROG_CNT;
  g_sh.pc->data_base = g_sh.data;
  FD_TEST( fd_vm_jitcode_new( g_sh.code_rw, SHARED_CODE_SZ, FD_VM_JITCODE_POLICY_TIERED ) && fd_vm_jitcode_ctl_new( g_sh.ctl ) );
  g_sh.ctl->sample = sample;

  static fd_progcache_t progcache[1];
  progcache->join[0]     = g_sh.pc[0];
  g_env->rt->progcache   = progcache;

  for( ulong i=0UL; i<SHARED_PROG_CNT; i++ ) {
    shared_build( i );
    FD_TEST( shared_run( i, SHARED_LOOPS+i, 0, &g_sh.prog[ i ].ref ) );
    if( FD_UNLIKELY( g_sh.prog[ i ].ref.err!=FD_VM_SUCCESS ) ) FD_LOG_ERR(( "program %lu fails on the interpreter (%d)", i, g_sh.prog[ i ].ref.err ));
  }

  /* The executors' mapping cannot be written */
  pid_t child = fork(); FD_TEST( child>=0 );
  if( !child ) { signal( SIGSEGV, SIG_DFL ); FD_VOLATILE( g_sh.code_rx->reuse_seq ) = 1UL; _exit( 0 ); }
  int status = reap( child, 20 );
  FD_TEST( WIFSIGNALED( status ) && WTERMSIG( status )==SIGSEGV );

  pid_t jit = fork(); FD_TEST( jit>=0 );
  if( !jit ) { shared_jit_tile( lib_path ); _exit( 1 ); }
  pid_t exec = fork(); FD_TEST( exec>=0 );
  if( !exec ) { shared_exec_tile( 2 ); _exit( 1 ); }

  int jit_gone = 0, exec_gone = 0;
  for( ulong t=0UL; t<4500UL && !__atomic_load_n( &g_sh.rep->done, __ATOMIC_ACQUIRE ); t++ ) {
    if( waitpid( jit,  &status, WNOHANG )==jit  ) { jit_gone  = 1; break; }
    if( waitpid( exec, &status, WNOHANG )==exec ) { exec_gone = 1; break; }
    struct timespec ts = { .tv_nsec = 10000000L };
    nanosleep( &ts, NULL );
  }
  if( !jit_gone && !exec_gone ) {
    if(      waitpid( jit,  &status, WNOHANG )==jit  ) jit_gone  = 1;
    else if( waitpid( exec, &status, WNOHANG )==exec ) exec_gone = 1;
  }
  /* Neither tile ends by itself: stop them before anything is checked */
  if( !exec_gone ) { kill( exec, SIGKILL ); (void)waitpid( exec, NULL, 0 ); }
  if( !jit_gone  ) { kill( jit,  SIGKILL ); (void)waitpid( jit,  NULL, 0 ); }
  if( FD_UNLIKELY( jit_gone  ) ) FD_LOG_ERR(( "the jit tile died (wait status 0x%x; exit code 159 is SIGSYS)", (uint)status ));
  if( FD_UNLIKELY( exec_gone ) ) FD_LOG_ERR(( "the execution tile died (wait status 0x%x%s)", (uint)status, WIFSIGNALED( status ) && WTERMSIG( status )==SIGSYS ? ", SIGSYS" : "" ));
  FD_TEST( g_sh.rep->done );

  shared_report_t const *       rep = g_sh.rep;
  fd_vm_jitcode_stats_t const * st  = &g_sh.code_rw->stats;
  FD_LOG_NOTICE(( "shared code between two sandboxed tiles: %lu of %lu calls native (%.1f%%), %.1f%% once all were compiled; "
                  "%lu compiles, %lu of them a second one, for %lu programs; no forbidden system call",
                  rep->native_calls, rep->total_calls, 100.0*(double)rep->native_calls/(double)rep->total_calls,
                  100.0*(double)rep->native_late/(double)rep->total_late, st->quick_compiles, st->layouts, SHARED_PROG_CNT ));
  FD_TEST( !rep->mismatches );
  FD_TEST( rep->total_late );
  if( !sample ) FD_TEST( !rep->back && rep->native_late==rep->total_late );
  /* A second compile is for those that were compiled after a few calls,
     and only these are interpreted again: how many depends on how fast
     the compiler is here */
  else          FD_TEST( !!rep->back==!!st->layouts && rep->total_late-rep->native_late<=SHARED_PROG_CNT );
  FD_TEST( st->quick_compiles==SHARED_PROG_CNT+st->layouts && st->layouts<=( sample ? SHARED_PROG_CNT : 0UL ) );
  FD_TEST( st->laid_first==( sample ? SHARED_PROG_CNT : 0UL ) && !st->full_compiles && !st->rejects );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  build_programs();
  run_env_init();

  run_result_t ref_warm, ref_cold, ref_memfd;
  FD_TEST( run_prog( &g_warm,  ENGINE_INTERP, &ref_warm  ) && ref_warm.err  == FD_VM_SUCCESS );
  FD_TEST( run_prog( &g_cold,  ENGINE_INTERP, &ref_cold  ) && ref_cold.err  == FD_VM_SUCCESS );
  FD_TEST( run_prog( &g_memfd, ENGINE_INTERP, &ref_memfd ) && ref_memfd.err == FD_VM_SUCCESS );
  FD_TEST( ref_warm.r0 == 1134903170UL ); /* fib(45) */
  FD_TEST( ref_cold.r0 == 9045050UL );    /* sum of squares to 300 */

  test_jail_kills();

  /* The backend initialises itself from TRJITT_LIB / EMBERDANCER_TRJITT_LIB
     when the process starts.  The children must be the ones to
     initialise it, so the library is named on the command line (or in
     an environment variable the backend does not read) and this
     process must not have loaded it already. */
  char const * lib_path = fd_env_strip_cmdline_cstr( &argc, &argv, "--jit-lib", "SANDBOX_TEST_JIT_LIB", NULL );
  if( lib_path && ( !*lib_path || access( lib_path, R_OK ) ) ) lib_path = NULL;
  fd_vm_trjitt_stats_t st;
  fd_vm_trjitt_get_stats( &st );
  if( FD_UNLIKELY( st.lib_loaded ) ) {
    FD_LOG_ERR(( "unset TRJITT_LIB and EMBERDANCER_TRJITT_LIB and pass the library as --jit-lib <path>: "
                 "the JIT backend must not be initialised before the test forks" ));
  }

  test_under_tile_policy( NULL, &ref_warm, &ref_cold, &ref_memfd, 1, 0 );

  if( !lib_path ) {
    FD_LOG_NOTICE(( "SKIP native parts: pass --jit-lib /path/to/libleansvm_jit.so to run them" ));
  } else {
    test_shared_code_between_tiles( lib_path, 0U );
    test_shared_code_between_tiles( lib_path, FD_VM_JITCODE_SAMPLE_DEFAULT );
    test_unprepared_is_fatal( lib_path, &ref_warm, &ref_cold );
    test_prepared_in_jail   ( lib_path, &ref_warm, &ref_cold, &ref_memfd );
    test_under_tile_policy  ( lib_path, &ref_warm, &ref_cold, &ref_memfd, 1, 0 );
    test_under_tile_policy  ( lib_path, &ref_warm, &ref_cold, &ref_memfd, 0, 0 );
    test_under_tile_policy  ( lib_path, &ref_warm, &ref_cold, &ref_memfd, 1, 1 );
  }

  FD_LOG_NOTICE(( "%s", lib_path ? "pass" : "pass, but for the skipped parts" ));
  fd_halt();
  return lib_path ? 0 : 77; /* 77: skipped, see contrib/test/run_unit_tests.sh */
}

#else /* !__linux__ */

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  FD_LOG_NOTICE(( "SKIP: test_sandbox_tile_exec requires Linux seccomp" ));
  fd_halt();
  return 77;
}

#endif
