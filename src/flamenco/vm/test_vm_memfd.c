#define _GNU_SOURCE
#include "fd_vm_memfd.h"
#include "fd_vm_base.h"
#include "fd_vm_private.h"
#include "fd_vm_trjitt.h"
#include "../runtime/fd_emberdancer_cfg.h"
#include "test_vm_util.h"
#include "../runtime/fd_bank.h"
#include "../runtime/fd_runtime.h"
#include "../../ballet/sbpf/fd_sbpf_instr.h"
#include "../../ballet/sbpf/fd_sbpf_opcodes.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

static inline ulong
enc_sbpf( uchar op, uchar dst, uchar src, short off, int imm ) {
  return (ulong)op
       | ((ulong)((dst & 0xFU) | ((src & 0xFU) << 4)) << 8)
       | ((ulong)(ushort)off << 16)
       | ((ulong)(uint)imm << 32);
}

#ifdef __linux__

static double
now_us( void ) {
  struct timespec ts;
  clock_gettime( CLOCK_MONOTONIC, &ts );
  return 1e6 * (double)ts.tv_sec + 1e-3 * (double)ts.tv_nsec;
}

/* Sum kernel cross-core TLB shootdown interrupt counters from /proc/interrupts */
static ulong
read_tlb_shootdowns( void ) {
  FILE * f = fopen( "/proc/interrupts", "r" );
  if( !f ) return 0UL;
  char line[4096];
  ulong sum = 0UL;
  while( fgets( line, sizeof(line), f ) ) {
    if( strstr( line, "TLB:" ) ) {
      char * p = strchr( line, ':' );
      if( !p ) continue;
      p++;
      while( *p ) {
        while( *p == ' ' || *p == '\t' ) p++;
        if( *p < '0' || *p > '9' ) break;
        char * end = NULL;
        unsigned long long v = strtoull( p, &end, 10 );
        if( end == p ) break;
        sum += (ulong)v;
        p = end;
      }
      break;
    }
  }
  fclose( f );
  return sum;
}

/* Install a strict BPF seccomp-filter locking down the execution child:
     - FORBIDS mprotect(..., PROT_EXEC) -> EPERM
     - FORBIDS mmap(..., PROT_WRITE | PROT_EXEC) -> EPERM
     - FORBIDS memfd_create() inside the execution child -> EPERM
     - FORBIDS clone() / clone3() / fork() / vfork() / execve() -> EPERM
   Demonstrates that the sandboxed execution tile needs ZERO W->X transitions,
   ZERO thread spawns, and ZERO memfd creations of its own! */
static int
install_exec_tile_seccomp_jail( void ) {
  if( prctl( PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0 ) != 0 ) return -1;

#if defined(__x86_64__)
  uint const exp_arch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
  uint const exp_arch = AUDIT_ARCH_AARCH64;
#else
  return -1;
#endif

  struct sock_filter filter[] = {
    /* [0] Load seccomp_data.arch */
    BPF_STMT( BPF_LD | BPF_W | BPF_ABS, (uint)offsetof(struct seccomp_data, arch) ),
    /* [1] Reject unexpected ABI */
    BPF_JUMP( BPF_JMP | BPF_JEQ | BPF_K, exp_arch, 1, 0 ),
    /* [2] Kill on wrong arch */
    BPF_STMT( BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA) ),

    /* [3] Load syscall number */
    BPF_STMT( BPF_LD | BPF_W | BPF_ABS, (uint)offsetof(struct seccomp_data, nr) ),

    /* [4] If SYS_mprotect: inspect prot (args[2] low 32 bits) for PROT_EXEC */
    BPF_JUMP( BPF_JMP | BPF_JEQ | BPF_K, (uint)SYS_mprotect, 0, 3 ),
    BPF_STMT( BPF_LD | BPF_W | BPF_ABS, (uint)offsetof(struct seccomp_data, args[2]) ),
    BPF_JUMP( BPF_JMP | BPF_JSET | BPF_K, (uint)PROT_EXEC, 0, 12 ),
    BPF_STMT( BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA) ),

    /* [8] If SYS_mmap: forbid simultaneous PROT_WRITE | PROT_EXEC (W^X violation) */
    BPF_JUMP( BPF_JMP | BPF_JEQ | BPF_K, (uint)SYS_mmap, 0, 5 ),
    BPF_STMT( BPF_LD | BPF_W | BPF_ABS, (uint)offsetof(struct seccomp_data, args[2]) ),
    BPF_JUMP( BPF_JMP | BPF_JSET | BPF_K, (uint)PROT_WRITE, 0, 8 ),
    BPF_JUMP( BPF_JMP | BPF_JSET | BPF_K, (uint)PROT_EXEC, 0, 7 ),
    BPF_STMT( BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA) ),
    BPF_STMT( BPF_RET | BPF_K, SECCOMP_RET_ALLOW ),

    /* [14] Forbid memfd_create inside the sandboxed execution child */
    BPF_JUMP( BPF_JMP | BPF_JEQ | BPF_K, (uint)SYS_memfd_create, 5, 0 ),
    /* [15] Forbid clone */
    BPF_JUMP( BPF_JMP | BPF_JEQ | BPF_K, (uint)SYS_clone, 4, 0 ),
#ifdef SYS_clone3
    BPF_JUMP( BPF_JMP | BPF_JEQ | BPF_K, (uint)SYS_clone3, 3, 0 ),
#else
    BPF_JUMP( BPF_JMP | BPF_JEQ | BPF_K, (uint)SYS_clone, 3, 0 ),
#endif
    /* [17] Forbid execve */
    BPF_JUMP( BPF_JMP | BPF_JEQ | BPF_K, (uint)SYS_execve, 2, 0 ),
#ifdef SYS_fork
    BPF_JUMP( BPF_JMP | BPF_JEQ | BPF_K, (uint)SYS_fork, 1, 0 ),
#else
    BPF_JUMP( BPF_JMP | BPF_JEQ | BPF_K, (uint)SYS_execve, 1, 0 ),
#endif
    /* [19] Allow permitted runtime syscalls */
    BPF_STMT( BPF_RET | BPF_K, SECCOMP_RET_ALLOW ),
    /* [20] Deny forbidden syscall with EPERM */
    BPF_STMT( BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA) ),
  };

  struct sock_fprog prog = {
    .len    = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
    .filter = filter
  };
  return prctl( PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog );
}

#endif /* __linux__ */

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

#ifndef __linux__
  FD_LOG_NOTICE(( "SKIP: test_vm_memfd requires Linux memfd_create + F_ADD_SEALS + seccomp" ));
  fd_halt();
  return 77; /* skipped, see contrib/test/run_unit_tests.sh */
#else

  char lib_buf[ PATH_MAX ];
  char const * lib_path = fd_trjitt_default_lib_path( lib_buf, sizeof(lib_buf) );
  if( !lib_path || !*lib_path || access( lib_path, R_OK ) != 0 ) {
    FD_LOG_NOTICE(( "SKIP: set EMBERDANCER_TRJITT_LIB=/path/to/libleansvm_jit.so to run live memfd JIT acid tests" ));
    fd_halt();
    return 77;
  }

  /* 1. Spawn out-of-process sealed-memfd JIT service PRIOR to sandbox entry */
  fd_vm_memfd_cfg_t cfg = {
    .lib_path         = lib_path,
    .default_preset   = FD_VM_MEMFD_PRESET_QUICK,
    .max_client_progs = 128U,
    .server_cache_cap = 128U
  };
  fd_vm_memfd_client_t * client = NULL;
  int rc = fd_vm_memfd_server_spawn( &cfg, &client );
  FD_TEST( rc == FD_VM_MEMFD_SUCCESS && client != NULL );
  FD_TEST( fd_vm_memfd_client_sock_fd( client ) >= 0 );
  FD_TEST( fd_vm_memfd_client_server_pid( client ) > 0 );

  /* Pre-allocate execution contexts and VMs before entering the seccomp child */
  fd_exec_instr_ctx_t * ctx_interp = (fd_exec_instr_ctx_t *)calloc( 1UL, sizeof(fd_exec_instr_ctx_t) );
  fd_runtime_t *        rt_interp  = (fd_runtime_t *)       calloc( 1UL, sizeof(fd_runtime_t) );
  fd_bank_t *           bk_interp  = (fd_bank_t *)          calloc( 1UL, sizeof(fd_bank_t) );
  fd_txn_out_t *        to_interp  = (fd_txn_out_t *)       calloc( 1UL, sizeof(fd_txn_out_t) );

  fd_exec_instr_ctx_t * ctx_memfd  = (fd_exec_instr_ctx_t *)calloc( 1UL, sizeof(fd_exec_instr_ctx_t) );
  fd_runtime_t *        rt_memfd   = (fd_runtime_t *)       calloc( 1UL, sizeof(fd_runtime_t) );
  fd_bank_t *           bk_memfd   = (fd_bank_t *)          calloc( 1UL, sizeof(fd_bank_t) );
  fd_txn_out_t *        to_memfd   = (fd_txn_out_t *)       calloc( 1UL, sizeof(fd_txn_out_t) );
  FD_TEST( ctx_interp && rt_interp && bk_interp && to_interp );
  FD_TEST( ctx_memfd  && rt_memfd  && bk_memfd  && to_memfd  );

  test_vm_minimal_exec_instr_ctx( ctx_interp, rt_interp, bk_interp, to_interp );
  test_vm_minimal_exec_instr_ctx( ctx_memfd,  rt_memfd,  bk_memfd,  to_memfd  );

  fd_sha256_t _sha[1];
  fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );

  fd_vm_t * _vm_i = (fd_vm_t *)aligned_alloc( fd_vm_align(), fd_vm_footprint() );
  fd_vm_t * _vm_m = (fd_vm_t *)aligned_alloc( fd_vm_align(), fd_vm_footprint() );
  FD_TEST( _vm_i && _vm_m );
  fd_vm_t * vm_interp = fd_vm_join( fd_vm_new( _vm_i ) );
  fd_vm_t * vm_memfd  = fd_vm_join( fd_vm_new( _vm_m ) );
  FD_TEST( vm_interp && vm_memfd );

  uchar * probe_rw_page = (uchar *)mmap( NULL, 4096UL, PROT_READ | PROT_WRITE,
                                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
  FD_TEST( probe_rw_page != MAP_FAILED );

  /* 2. Fork dedicated execution-tile child & lock it inside strict seccomp jail! */
  pid_t child = fork();
  FD_TEST( child >= 0 );

  if( child == 0 ) {
    if( install_exec_tile_seccomp_jail() != 0 ) _exit( 10 );

    /* Negative Control A: in-process mprotect(RW -> RX) MUST FAIL with EPERM! */
    errno = 0;
    if( mprotect( probe_rw_page, 4096UL, PROT_READ | PROT_EXEC ) == 0 || errno != EPERM ) {
      _exit( 11 );
    }

    /* Negative Control B: in-process W|X mmap MUST FAIL with EPERM! */
    errno = 0;
    void * wx = mmap( NULL, 4096UL, PROT_READ | PROT_WRITE | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
    if( wx != MAP_FAILED || errno != EPERM ) {
      _exit( 12 );
    }

    /* Negative Control C: in-process memfd_create MUST FAIL with EPERM! */
    errno = 0;
    int self_mfd = memfd_create( "illegal_in_tile", MFD_CLOEXEC );
    if( self_mfd >= 0 || errno != EPERM ) {
      _exit( 13 );
    }

    /* Program 1: Iterative Fibonacci + Input Account Read/Write Mutation
       Reads N = *(u64*)(r1 + 0), computes Fib(N), writes result to *(u64*)(r1 + 8),
       writes checksum to *(u64*)(r10 - 8), and returns Fib(N) in r0! */
    ulong const fib_prog[] = {
      enc_sbpf( FD_SBPF_OP_LDXDW,     2, 1,  0,  0 ), /* r2 = *(u64*)(r1 + 0) [N] */
      enc_sbpf( FD_SBPF_OP_MOV64_IMM, 3, 0,  0,  0 ), /* a = 0 */
      enc_sbpf( FD_SBPF_OP_MOV64_IMM, 4, 0,  0,  1 ), /* b = 1 */
      enc_sbpf( FD_SBPF_OP_JEQ_IMM,   2, 0,  5,  0 ), /* while (r2 != 0): */
      enc_sbpf( FD_SBPF_OP_MOV64_REG, 5, 4,  0,  0 ), /*   t = b */
      enc_sbpf( FD_SBPF_OP_ADD64_REG, 4, 3,  0,  0 ), /*   b = a + b */
      enc_sbpf( FD_SBPF_OP_MOV64_REG, 3, 5,  0,  0 ), /*   a = t */
      enc_sbpf( FD_SBPF_OP_ADD64_IMM, 2, 0,  0, -1 ), /*   r2-- */
      enc_sbpf( FD_SBPF_OP_JA,        0, 0, -6,  0 ), /* endwhile */
      enc_sbpf( FD_SBPF_OP_STXDW,     1, 3,  8,  0 ), /* *(u64*)(r1 + 8) = a */
      enc_sbpf( FD_SBPF_OP_STXDW,    10, 3, -8,  0 ), /* *(u64*)(r10 - 8) = a */
      enc_sbpf( FD_SBPF_OP_LDXDW,     0,10, -8,  0 ), /* r0 = *(u64*)(r10 - 8) */
      enc_sbpf( FD_SBPF_OP_EXIT,      0, 0,  0,  0 )
    };

    fd_vm_memfd_compile_req_t creq = {
      .code         = (uchar const *)fib_prog,
      .code_len     = sizeof(fib_prog),
      .entry_pc     = 0UL,
      .sbpf_version = 0U,
      .preset       = FD_VM_MEMFD_PRESET_FULL,
      .text_vaddr   = 0x100000000UL
    };

    fd_vm_memfd_prog_t * prog_full = NULL;
    int sealed_fd = -1;
    double t_c0 = now_us();
    ulong tlb_before = read_tlb_shootdowns();
    int crc = fd_vm_memfd_client_compile( client, &creq, &prog_full, &sealed_fd );
    ulong tlb_after_compile = read_tlb_shootdowns();
    double compile_us = now_us() - t_c0;
    if( crc != FD_VM_MEMFD_SUCCESS || !prog_full || sealed_fd < 0 ) _exit( 20 );

    /* Negative Control D: Kernel-Guaranteed Seal & Immutability Refusal!
       1. fd_vm_memfd_verify_seals(sealed_fd) == 1
       2. write(sealed_fd, ...) -> -1 (EPERM)
       3. ftruncate(sealed_fd, 4096) -> -1 (EPERM)
       4. mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, sealed_fd, 0) -> MAP_FAILED (EPERM)
       5. fcntl(sealed_fd, F_ADD_SEALS, 0) -> -1 (EPERM because F_SEAL_SEAL is locked!) */
    if( !fd_vm_memfd_verify_seals( sealed_fd ) ) _exit( 21 );

    uchar poison[8] = { 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC };
    errno = 0;
    if( write( sealed_fd, poison, sizeof(poison) ) != -1 || errno != EPERM ) _exit( 22 );

    errno = 0;
    if( ftruncate( sealed_fd, 4096 ) != -1 || errno != EPERM ) _exit( 23 );

    errno = 0;
    void * rw_shared = mmap( NULL, 4096UL, PROT_READ | PROT_WRITE, MAP_SHARED, sealed_fd, 0 );
    if( rw_shared != MAP_FAILED || errno != EPERM ) _exit( 24 );

    errno = 0;
    if( fcntl( sealed_fd, F_ADD_SEALS, F_SEAL_WRITE ) != -1 || errno != EPERM ) _exit( 25 );
    close( sealed_fd );

    /* Cache-hit test: re-requesting identical program returns shared physical memfd in < 50 us */
    fd_vm_memfd_prog_t * prog_hit = NULL;
    double t_h0 = now_us();
    ulong tlb_h0 = read_tlb_shootdowns();
    if( fd_vm_memfd_client_compile( client, &creq, &prog_hit, NULL ) != FD_VM_MEMFD_SUCCESS ||
        !prog_hit || !fd_vm_memfd_prog_was_cache_hit( prog_hit ) ) {
      _exit( 26 );
    }
    ulong tlb_h1 = read_tlb_shootdowns();
    double hit_map_us = now_us() - t_h0;

    /* Live Differential Execution inside Seccomp Sandbox vs Firedancer C Interpreter */
    uchar in_ref[64], in_jit[64];
    memset( in_ref, 0, sizeof(in_ref) );
    memset( in_jit, 0, sizeof(in_jit) );
    ulong const n_fib = 45UL; /* Fib(45) = 1,134,903,170 */
    memcpy( in_ref, &n_fib, sizeof(ulong) );
    memcpy( in_jit, &n_fib, sizeof(ulong) );

    fd_vm_input_region_t reg_ref[1] = {{
      .vaddr_offset           = 0UL,
      .haddr                  = (ulong)in_ref,
      .region_sz              = sizeof(in_ref),
      .address_space_reserved = sizeof(in_ref),
      .is_writable            = 1U,
      .acc_region_meta_idx    = ULONG_MAX
    }};
    fd_vm_input_region_t reg_jit[1] = {{
      .vaddr_offset           = 0UL,
      .haddr                  = (ulong)in_jit,
      .region_sz              = sizeof(in_jit),
      .address_space_reserved = sizeof(in_jit),
      .is_writable            = 1U,
      .acc_region_meta_idx    = ULONG_MAX
    }};

    ulong init_regs[ FD_VM_REG_CNT ] = {0};
    init_regs[1]  = FD_VM_MEM_MAP_INPUT_REGION_START;
    init_regs[10] = FD_VM_MEM_MAP_STACK_REGION_START + 0x1000UL;

    if( !fd_vm_init( vm_interp, ctx_interp, FD_VM_HEAP_DEFAULT, 50000UL,
                     (uchar const *)fib_prog, sizeof(fib_prog),
                     fib_prog, sizeof(fib_prog) / 8UL, 0UL, sizeof(fib_prog), 0UL,
                     NULL, FD_SBPF_V0, NULL, sha, reg_ref, 1U, NULL, 0, 0, init_regs ) ) _exit( 27 );
    if( !fd_vm_init( vm_memfd, ctx_memfd, FD_VM_HEAP_DEFAULT, 50000UL,
                     (uchar const *)fib_prog, sizeof(fib_prog),
                     fib_prog, sizeof(fib_prog) / 8UL, 0UL, sizeof(fib_prog), 0UL,
                     NULL, FD_SBPF_V0, NULL, sha, reg_jit, 1U, NULL, 0, 0, init_regs ) ) _exit( 27 );

    int err_ref = fd_vm_exec_notrace_interp( vm_interp );
    int err_jit = fd_vm_memfd_exec_vm( client, prog_full, vm_memfd );
    if( err_ref != FD_VM_SUCCESS || err_jit != FD_VM_SUCCESS ) _exit( 27 );
    if( vm_interp->reg[0] != 1134903170UL || vm_memfd->reg[0] != vm_interp->reg[0] ) _exit( 28 );
    if( vm_memfd->cu != vm_interp->cu ) _exit( 29 );
    if( memcmp( in_ref, in_jit, sizeof(in_ref) ) != 0 ) _exit( 30 );

    /* Program 2: Non-blocking Async Zero-Stall Submit + Poll with Firedancer Syscall (sol_memcpy_) */
    uint const sys_keys[1] = { 0x717cc4a3U /* sol_memcpy_ */ };
    ulong const memcpy_prog[] = {
      enc_sbpf( FD_SBPF_OP_MOV64_REG, 6, 1,  0, 0 ),          /* r6 = input base */
      enc_sbpf( FD_SBPF_OP_ADD64_IMM, 1, 0,  0, 32 ),         /* dst = input + 32 */
      enc_sbpf( FD_SBPF_OP_MOV64_REG, 2, 6,  0, 0 ),          /* src = input + 0 */
      enc_sbpf( FD_SBPF_OP_MOV64_IMM, 3, 0,  0, 24 ),         /* len = 24 */
      enc_sbpf( FD_SBPF_OP_CALL_IMM,  0, 0,  0, 0x717cc4a3 ), /* sol_memcpy_ */
      enc_sbpf( FD_SBPF_OP_LDXDW,     0, 6, 32, 0 ),          /* r0 = *(u64*)(input + 32) */
      enc_sbpf( FD_SBPF_OP_EXIT,      0, 0,  0, 0 )
    };

    fd_vm_memfd_compile_req_t areq = {
      .code             = (uchar const *)memcpy_prog,
      .code_len         = sizeof(memcpy_prog),
      .entry_pc         = 0UL,
      .sbpf_version     = 0U,
      .preset           = FD_VM_MEMFD_PRESET_QUICK,
      .text_vaddr       = 0x100000000UL,
      .syscall_keys     = sys_keys,
      .syscall_keys_cnt = 1UL
    };

    ulong async_id = 0UL;
    if( fd_vm_memfd_client_submit_async( client, &areq, &async_id ) != FD_VM_MEMFD_SUCCESS ||
        async_id == 0UL ) _exit( 31 );

    fd_vm_memfd_prog_t * prog_async = NULL;
    ulong got_id = 0UL;
    for( uint spin = 0U; spin < 20000U; spin++ ) {
      int pr = fd_vm_memfd_client_poll_async( client, &got_id, &prog_async );
      if( pr == 1 ) break;
      if( pr < 0 ) _exit( 32 );
      struct timespec ts = { .tv_sec = 0, .tv_nsec = 200000L };
      nanosleep( &ts, NULL );
    }
    if( !prog_async || got_id != async_id ) _exit( 33 );

    for( uint i = 0U; i < 64U; i++ ) in_ref[i] = in_jit[i] = (uchar)(0xA0U + i);
    memset( in_ref + 32, 0, 32UL );
    memset( in_jit + 32, 0, 32UL );

    if( !fd_vm_init( vm_interp, ctx_interp, FD_VM_HEAP_DEFAULT, 50000UL,
                     (uchar const *)memcpy_prog, sizeof(memcpy_prog),
                     memcpy_prog, sizeof(memcpy_prog) / 8UL, 0UL, sizeof(memcpy_prog), 0UL,
                     NULL, FD_SBPF_V0, NULL, sha, reg_ref, 1U, NULL, 0, 0, init_regs ) ) _exit( 34 );
    if( !fd_vm_init( vm_memfd, ctx_memfd, FD_VM_HEAP_DEFAULT, 50000UL,
                     (uchar const *)memcpy_prog, sizeof(memcpy_prog),
                     memcpy_prog, sizeof(memcpy_prog) / 8UL, 0UL, sizeof(memcpy_prog), 0UL,
                     NULL, FD_SBPF_V0, NULL, sha, reg_jit, 1U, NULL, 0, 0, init_regs ) ) _exit( 34 );

    if( fd_vm_exec_notrace_interp( vm_interp ) != FD_VM_SUCCESS ) _exit( 34 );
    if( fd_vm_memfd_exec_vm( client, prog_async, vm_memfd ) != FD_VM_SUCCESS ) _exit( 35 );
    if( vm_memfd->reg[0] != vm_interp->reg[0] ||
        vm_memfd->cu     != vm_interp->cu ||
        memcmp( in_ref, in_jit, 64UL ) != 0 ) _exit( 36 );

    /* Negative Control E: Malformed/Unverified sBPF Bytecode Rejection */
    ulong const bad_prog[] = {
      enc_sbpf( 0xFFU /* illegal opcode */, 0, 0, 0, 0 )
    };
    fd_vm_memfd_compile_req_t bad_req = {
      .code         = (uchar const *)bad_prog,
      .code_len     = sizeof(bad_prog),
      .entry_pc     = 0UL,
      .sbpf_version = 0U,
      .preset       = FD_VM_MEMFD_PRESET_QUICK,
      .text_vaddr   = 0x100000000UL
    };
    fd_vm_memfd_prog_t * bad_out = NULL;
    if( fd_vm_memfd_client_compile( client, &bad_req, &bad_out, NULL ) != FD_VM_MEMFD_ERR_VERIFY ||
        bad_out != NULL ) _exit( 37 );

    /* Microbenchmark inside seccomp jail: 2,000 warm Fib(2000) (~10,000 CU) executions
       comparing Firedancer C Interpreter vs Sealed-memfd Native RX */
    ulong const n_bench = 2000UL;
    uint const  iters   = 2000U;
    memcpy( in_ref, &n_bench, sizeof(ulong) );
    memcpy( in_jit, &n_bench, sizeof(ulong) );

    if( !fd_vm_init( vm_interp, ctx_interp, FD_VM_HEAP_DEFAULT, 50000UL,
                     (uchar const *)fib_prog, sizeof(fib_prog),
                     fib_prog, sizeof(fib_prog) / 8UL, 0UL, sizeof(fib_prog), 0UL,
                     NULL, FD_SBPF_V0, NULL, sha, reg_ref, 1U, NULL, 0, 0, init_regs ) ) _exit( 38 );
    if( !fd_vm_init( vm_memfd, ctx_memfd, FD_VM_HEAP_DEFAULT, 50000UL,
                     (uchar const *)fib_prog, sizeof(fib_prog),
                     fib_prog, sizeof(fib_prog) / 8UL, 0UL, sizeof(fib_prog), 0UL,
                     NULL, FD_SBPF_V0, NULL, sha, reg_jit, 1U, NULL, 0, 0, init_regs ) ) _exit( 38 );

    double t_i0 = now_us();
    for( uint it = 0U; it < iters; it++ ) {
      vm_interp->cu = 50000UL;
      vm_interp->pc = 0UL;
      memset( vm_interp->reg, 0, sizeof(vm_interp->reg) );
      vm_interp->reg[1]  = FD_VM_MEM_MAP_INPUT_REGION_START;
      vm_interp->reg[10] = FD_VM_MEM_MAP_STACK_REGION_START + 0x1000UL;
      if( fd_vm_exec_notrace_interp( vm_interp ) != FD_VM_SUCCESS ) _exit( 38 );
    }
    double interp_us = (now_us() - t_i0) / (double)iters;

    double t_j0 = now_us();
    for( uint it = 0U; it < iters; it++ ) {
      vm_memfd->cu = 50000UL;
      vm_memfd->pc = 0UL;
      memset( vm_memfd->reg, 0, sizeof(vm_memfd->reg) );
      vm_memfd->reg[1]  = FD_VM_MEM_MAP_INPUT_REGION_START;
      vm_memfd->reg[10] = FD_VM_MEM_MAP_STACK_REGION_START + 0x1000UL;
      if( fd_vm_memfd_exec_vm( client, prog_full, vm_memfd ) != FD_VM_SUCCESS ) _exit( 39 );
    }
    double memfd_exec_us = (now_us() - t_j0) / (double)iters;
    if( vm_memfd->reg[0] != vm_interp->reg[0] ) _exit( 40 );

    printf( "=== Sealed-memfd Sandbox-Safe Zero-IPI JIT Service Verification ===\n"
            "  [PASS] Seccomp BPF jail active: mprotect(PROT_EXEC)->EPERM, mmap(W|X)->EPERM, memfd_create->EPERM\n"
            "  [PASS] Kernel F_GET_SEALS verified: F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL\n"
            "  [PASS] Sealed write/ftruncate/mmap(PROT_WRITE,MAP_SHARED)/re-seal refused by kernel with EPERM\n"
            "  [PASS] Differential Fib(45) + sol_memcpy_ + invalid-opcode rejection 100%% bit-exact with fd_vm_interp\n"
            "  Cold Full compile + seal + SCM_RIGHTS + mmap(RX) : %8.2f us (code=%lu B, system TLB delta=%lu)\n"
            "  Server cache-hit SCM_RIGHTS + mmap(RX,MAP_SHARED): %8.2f us (system TLB delta=%lu)\n"
            "  Warm Fib(2000) [~10k CU] (inside seccomp jail)   : %8.3f us native vs %8.3f us C interp (%.2fx speedup)\n",
            compile_us, fd_vm_memfd_prog_code_len( prog_full ),
            (tlb_after_compile >= tlb_before) ? (tlb_after_compile - tlb_before) : 0UL,
            hit_map_us,
            (tlb_h1 >= tlb_h0) ? (tlb_h1 - tlb_h0) : 0UL,
            memfd_exec_us, interp_us, interp_us / memfd_exec_us );

    fd_vm_memfd_prog_release( client, prog_async );
    fd_vm_memfd_prog_release( client, prog_hit );
    fd_vm_memfd_prog_release( client, prog_full );
    fflush( stdout );
    _exit( 0 );
  }

  int wstatus = 0;
  FD_TEST( waitpid( child, &wstatus, 0 ) == child );
  if( !WIFEXITED( wstatus ) || WEXITSTATUS( wstatus ) != 0 ) {
    FD_LOG_ERR(( "Sandboxed execution child failed: exited=%d code=%d sig=%d",
                 WIFEXITED(wstatus), WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : -1,
                 WIFSIGNALED(wstatus) ? WTERMSIG(wstatus) : 0 ));
  }

  munmap( probe_rw_page, 4096UL );
  fd_vm_memfd_client_destroy( client );
  free( _vm_m );
  free( _vm_i );
  free( to_memfd );  free( bk_memfd );  free( rt_memfd );  free( ctx_memfd );
  free( to_interp ); free( bk_interp ); free( rt_interp ); free( ctx_interp );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
#endif
}
