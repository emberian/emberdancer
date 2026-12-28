#define _GNU_SOURCE
#include "fd_vm.h"
#include "fd_vm_base.h"
#include "fd_vm_private.h"
#include "fd_vm_trjitt.h"
#include "../runtime/fd_emberdancer_cfg.h"
#include "test_vm_util.h"
#include "../progcache/fd_progcache_rec.h"
#include "../progcache/fd_progcache_user.h"
#include "../log_collector/fd_log_collector.h"
#include "../runtime/fd_bank.h"
#include "../runtime/fd_runtime.h"
#include "../runtime/fd_executor_err.h"
#include "../runtime/fd_exec_payer.h"
#include "../runtime/tests/fd_jit_harness.h"
#include "../runtime/info/fd_instr_info.h"
#include "../../ballet/sbpf/fd_sbpf_instr.h"
#include "../../ballet/sbpf/fd_sbpf_opcodes.h"
#include "../../ballet/murmur3/fd_murmur3.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

/* CPU time of the calling thread: unlike wall time, it does not grow
   when a busy machine takes the CPU away. */
static long
thread_cpu_ns( void ) {
  struct timespec ts;
  FD_TEST( !clock_gettime( CLOCK_THREAD_CPUTIME_ID, &ts ) );
  return ts.tv_sec*1000000000L + ts.tv_nsec;
}

/* Waits for the compilers.  On a machine with much else to do they can
   take many seconds, and a test that goes on without them says nothing. */
static void
wait_compilers( void ) {
  FD_TEST( fd_vm_trjitt_wait_idle( 120000UL ) );
}

/* A call that finds the queue of the compilers locked does not ask for a
   compile, and nobody asks in its place.  So a test that needs native
   code calls until it has some:

     ulong since;
     for( ulong try=0UL; warming( &since, try ); try++ ) call();

   ends after the first call that ran in native code. */
static int
warming( ulong * since,
         ulong   try ) {
  fd_vm_trjitt_stats_t st;
  wait_compilers();
  fd_vm_trjitt_get_stats( &st );
  if( try && st.native_calls!=*since ) return 0;
  if( FD_UNLIKELY( try>=50UL ) ) FD_LOG_ERR(( "a program does not get compiled" ));
  *since = st.native_calls;
  return 1;
}

static void
make_rec( fd_progcache_rec_t * rec,
          ulong                id_lo,
          ulong                id_hi,
          ulong                deploy_slot ) {
  fd_memset( rec, 0, sizeof(*rec) );
  memcpy( rec->pair.prog.uc + 0UL, &id_lo, 8UL );
  memcpy( rec->pair.prog.uc + 8UL, &id_hi, 8UL );
  rec->deploy_slot  = deploy_slot;
  rec->feature_slot = 1UL;
}

/* 1. Verify full 256 KiB stack & 256 KiB dynamic heap dirty-cacheline zeroing
      isolation across consecutive executions (including frame 63 and byte 262136). */
static void
test_scratch_stack_and_256k_heap_isolation( fd_exec_instr_ctx_t * instr_ctx ) {
  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [1]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  FD_TEST( vm );

  /* Program A: writes non-zero sentinels across low/mid/high 256 KiB stack
     (frames 0, 17, 63) AND across full 256 KiB dynamic heap (offsets 0, 32760, 262136). */
  ulong const stk_hi_delta = FD_VM_STACK_MAX - FD_VM_STACK_FRAME_SZ - 8UL; /* offset 262136 */
  ulong const stk_mid_delta = 17UL * FD_VM_STACK_FRAME_SZ;
  ulong const heap_hi_off   = FD_VM_HEAP_MAX - 8UL; /* 262136 */

  ulong dirty_prog[] = {
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL,  0UL,  0,  0x5a5a5a5aU ),
    /* stack frame 0: [r10 - 8] */
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL,  2UL, -8,  0U          ),
    /* stack frame 17: r1 = r10 + stk_mid_delta; [r1] = r2 */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 10UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL,  0UL,  0,  (uint)stk_mid_delta ),
    fd_vm_instr( FD_SBPF_OP_STXDW,     1UL,  2UL,  0,  0U          ),
    /* stack frame 63 tail: r1 = r10 + stk_hi_delta; [r1] = r2 */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 10UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL,  0UL,  0,  (uint)stk_hi_delta  ),
    fd_vm_instr( FD_SBPF_OP_STXDW,     1UL,  2UL,  0,  0U          ),
    /* heap base 0x300000000: offsets 0, 32760, 262136 */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3UL,  0UL,  0,  3U          ),
    fd_vm_instr( FD_SBPF_OP_LSH64_IMM, 3UL,  0UL,  0,  32U         ),
    fd_vm_instr( FD_SBPF_OP_STXDW,     3UL,  2UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 4UL,  3UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 4UL,  0UL,  0,  32760U      ),
    fd_vm_instr( FD_SBPF_OP_STXDW,     4UL,  2UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 4UL,  3UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 4UL,  0UL,  0,  (uint)heap_hi_off ),
    fd_vm_instr( FD_SBPF_OP_STXDW,     4UL,  2UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0UL,  0UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_EXIT,      0UL,  0UL,  0,  0U          ),
  };

  /* Program B: ORs together all 6 locations into r0; must equal 0! */
  ulong verify_clean_prog[] = {
    fd_vm_instr( FD_SBPF_OP_LDXDW,     0UL, 10UL, -8,  0U          ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 10UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL,  0UL,  0,  (uint)stk_mid_delta ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     2UL,  1UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_OR64_REG,  0UL,  2UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 10UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL,  0UL,  0,  (uint)stk_hi_delta  ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     2UL,  1UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_OR64_REG,  0UL,  2UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3UL,  0UL,  0,  3U          ),
    fd_vm_instr( FD_SBPF_OP_LSH64_IMM, 3UL,  0UL,  0,  32U         ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     2UL,  3UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_OR64_REG,  0UL,  2UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 4UL,  3UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 4UL,  0UL,  0,  32760U      ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     2UL,  4UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_OR64_REG,  0UL,  2UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 4UL,  3UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 4UL,  0UL,  0,  (uint)heap_hi_off ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     2UL,  4UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_OR64_REG,  0UL,  2UL,  0,  0U          ),
    fd_vm_instr( FD_SBPF_OP_EXIT,      0UL,  0UL,  0,  0U          ),
  };

  fd_progcache_rec_t rec_a, rec_b;
  make_rec( &rec_a, 0x1001UL, 0x1UL, 10UL );
  make_rec( &rec_b, 0x1002UL, 0x1UL, 10UL );

  /* Run several rounds so both Tier-0 and compiled Tier-1/Tier-2 native runs are exercised */
  for( ulong round = 0UL; round < 4UL; round++ ) {
    ulong regs[ FD_VM_REG_CNT ] = {0};
    FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_MAX, 10000UL,
                         (uchar const *)dirty_prog, sizeof(dirty_prog),
                         dirty_prog, sizeof(dirty_prog)/8UL, 0UL, sizeof(dirty_prog),
                         0UL, NULL, FD_SBPF_V3, NULL, sha, NULL, 0U, NULL, 0, 0, regs ) );
    FD_TEST( fd_vm_exec_cached( vm, &rec_a ) == FD_VM_SUCCESS );

    FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_MAX, 10000UL,
                         (uchar const *)verify_clean_prog, sizeof(verify_clean_prog),
                         verify_clean_prog, sizeof(verify_clean_prog)/8UL, 0UL, sizeof(verify_clean_prog),
                         0UL, NULL, FD_SBPF_V3, NULL, sha, NULL, 0U, NULL, 0, 0, regs ) );
    FD_TEST( fd_vm_exec_cached( vm, &rec_b ) == FD_VM_SUCCESS );
    FD_TEST( vm->reg[0] == 0UL );

    if( round == 0UL ) wait_compilers();
  }

  FD_LOG_NOTICE(( "PASS: test_scratch_stack_and_256k_heap_isolation" ));
}

/* 1b. What a program leaves on its stack and heap is gone for the next
       one, however it got there.  A program that calls itself depth
       times, writes a word at the bottom and top of every frame, and at
       the deepest point writes one place in the stack and one in the
       heap, each either itself or through sol_memset_, is followed by
       one that reads every byte.  With EMBERDANCER_JIT_SCRATCH_CHECK
       the backend also checks its own bounds after every run. */
static ulong
test_leftovers( fd_exec_instr_ctx_t * instr_ctx ) {
  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [1]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  FD_TEST( vm );

  uint const memset_hash = 0x3770fb22U;
  /* r1 = depth; r6 = stack vaddr, r7 = heap vaddr, r8 = use the syscall */
  ulong dirty[] = {
    /*  0 */ fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 0x5aU ),
    /*  1 */ fd_vm_instr( FD_SBPF_OP_STXDW,    10, 2, -8, 0U ),
    /*  2 */ fd_vm_instr( FD_SBPF_OP_STXDW,    10, 2, -4096, 0U ),
    /*  3 */ fd_vm_instr( FD_SBPF_OP_JEQ_IMM,   1, 0, 3, 0U ),
    /*  4 */ fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1, 0, 0, (uint)-1 ),
    /*  5 */ fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0, 1, 0, fd_pchash( 0U ) ),
    /*  6 */ fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    /*  7 */ fd_vm_instr( FD_SBPF_OP_JNE_IMM,   8, 0, 4, 0U ),
    /*  8 */ fd_vm_instr( FD_SBPF_OP_STXDW,     6, 2, 0, 0U ),
    /*  9 */ fd_vm_instr( FD_SBPF_OP_STXDW,     7, 2, 0, 0U ),
    /* 10 */ fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U ),
    /* 11 */ fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    /* 12 */ fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1, 6, 0, 0U ),
    /* 13 */ fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 0x5aU ),
    /* 14 */ fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 8U ),
    /* 15 */ fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0, 0, 0, memset_hash ),
    /* 16 */ fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1, 7, 0, 0U ),
    /* 17 */ fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 0x5aU ),
    /* 18 */ fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 8U ),
    /* 19 */ fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0, 0, 0, memset_hash ),
    /* 20 */ fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0U ),
    /* 21 */ fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
  };
  /* r0 = OR of all of [r1,r1+r3) and [r2,r2+r3) */
  ulong reader[] = {
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0, 0,  0, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     4, 1,  0, 0U ),
    fd_vm_instr( FD_SBPF_OP_OR64_REG,  0, 4,  0, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     4, 2,  0, 0U ),
    fd_vm_instr( FD_SBPF_OP_OR64_REG,  0, 4,  0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1, 0,  0, 8U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 2, 0,  0, 8U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 3, 0,  0, (uint)-8 ),
    fd_vm_instr( FD_SBPF_OP_JNE_IMM,   3, 0, -8, 0U ),
    fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0,  0, 0U ),
  };
  ulong const dirty_cnt = sizeof(dirty)/8UL, reader_cnt = sizeof(reader)/8UL;
  static uchar dests_mem[ 1024 ] __attribute__((aligned(64)));
  FD_TEST( fd_sbpf_calldests_footprint( dirty_cnt )<=sizeof(dests_mem) );
  fd_sbpf_calldests_t * dests = fd_sbpf_calldests_join( fd_sbpf_calldests_new( dests_mem, dirty_cnt ) );
  fd_sbpf_calldests_insert( dests, 0UL );

  fd_progcache_rec_t rec_d, rec_r;
  make_rec( &rec_d, 0x1101UL, 0x1UL, 10UL );
  make_rec( &rec_r, 0x1102UL, 0x1UL, 10UL );

  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 7U, 0UL ) );
  static ulong const edge[] = { 0UL, 8UL, 32752UL, 32760UL, 32764UL, 32768UL, 65528UL, 65536UL, 131064UL, 131072UL, 262128UL, 262136UL };
  ulong runs = 0UL;
  for( ulong i=0UL; i<1200UL; i++ ) {
    ulong depth = i<63UL ? i : fd_rng_ulong_roll( rng, fd_rng_uint_roll( rng, 2U ) ? 6UL : 63UL );
    ulong soff  = fd_rng_uint_roll( rng, 2U ) ? edge[ fd_rng_uint_roll( rng, 12U ) ] : fd_rng_ulong_roll( rng, FD_VM_STACK_MAX-7UL );
    ulong hoff  = fd_rng_uint_roll( rng, 2U ) ? edge[ fd_rng_uint_roll( rng, 12U ) ] : fd_rng_ulong_roll( rng, FD_VM_HEAP_MAX -7UL );
    int   err[ 2 ]; ulong cu[ 2 ];
    for( ulong native=0UL; native<2UL; native++ ) {
      ulong regs[ FD_VM_REG_CNT ] = {0};
      regs[ 1 ]  = depth;
      regs[ 6 ]  = FD_VM_MEM_MAP_STACK_REGION_START+soff;
      regs[ 7 ]  = FD_VM_MEM_MAP_HEAP_REGION_START +hoff;
      regs[ 8 ]  = i&1UL;
      regs[ 10 ] = FD_VM_MEM_MAP_STACK_REGION_START+FD_VM_STACK_FRAME_SZ;
      FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_MAX, 10000UL, (uchar const *)dirty, sizeof(dirty), dirty, dirty_cnt, 0UL, sizeof(dirty),
                           0UL, dests, FD_SBPF_V0, NULL, sha, NULL, 0U, NULL, 0, 0, regs ) );
      err[ native ] = native ? fd_vm_exec_cached( vm, &rec_d ) : fd_vm_exec_notrace_interp( vm );
      cu [ native ] = vm->cu;
    }
    if( FD_UNLIKELY( err[ 0 ]!=FD_VM_SUCCESS || err[ 1 ]!=err[ 0 ] || cu[ 1 ]!=cu[ 0 ] ) )
      FD_LOG_ERR(( "depth %lu stack %lu heap %lu syscall %lu: interpreter err %d cu %lu, backend err %d cu %lu", depth, soff, hoff, i&1UL, err[ 0 ], cu[ 0 ], err[ 1 ], cu[ 1 ] ));

    ulong regs[ FD_VM_REG_CNT ] = {0};
    regs[ 1 ]  = FD_VM_MEM_MAP_STACK_REGION_START;
    regs[ 2 ]  = FD_VM_MEM_MAP_HEAP_REGION_START;
    regs[ 3 ]  = FD_VM_STACK_MAX;
    regs[ 10 ] = FD_VM_MEM_MAP_STACK_REGION_START+FD_VM_STACK_FRAME_SZ;
    FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_MAX, 1000000UL, (uchar const *)reader, sizeof(reader), reader, reader_cnt, 0UL, sizeof(reader),
                         0UL, NULL, FD_SBPF_V0, NULL, sha, NULL, 0U, NULL, 0, 0, regs ) );
    FD_TEST( fd_vm_exec_cached( vm, &rec_r )==FD_VM_SUCCESS );
    if( FD_UNLIKELY( vm->reg[ 0 ] ) ) FD_LOG_ERR(( "depth %lu stack %lu heap %lu syscall %lu left 0x%lx behind", depth, soff, hoff, i&1UL, vm->reg[ 0 ] ));
    runs += 2UL;
    if( !( i%200UL ) ) wait_compilers();
  }
  FD_LOG_NOTICE(( "PASS: test_leftovers" ));
  return runs;
}

/* 1c. The backend runs a known __multi3 without a call of its own, so
   nothing on the native stack tells that it wrote the frame below its
   caller's.  That has to be gone for the next program all the same. */
static void
test_leftovers_multi3( fd_exec_instr_ctx_t * instr_ctx ) {
  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [1]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  FD_TEST( vm );

  /* r0 = low ^ high of (r2,r3)*(r4,r5) */
  static ulong const helper[] = { /* from a program built with platform tools */
    0x00000000fff03a7bUL, 0x00000000fff81a7bUL, 0x00000000000021bfUL, 0x0000002000000167UL, 0x0000002000000177UL,
    0x00000000000047bfUL, 0x0000002000000767UL, 0x0000002000000777UL, 0x00000000000026bfUL, 0x0000002000000677UL,
    0x00000000000073bfUL, 0x000000000000132fUL, 0x000000000000672fUL, 0x00000000000040bfUL, 0x0000002000000077UL,
    0x00000000000009bfUL, 0x000000000000192fUL, 0x00000000000091bfUL, 0x000000000000710fUL, 0x00000001000008b7UL,
    0x00000000000191adUL, 0x00000000000008b7UL, 0x00000000000019bfUL, 0x0000002000000967UL, 0x00000000000037bfUL,
    0x000000000000970fUL, 0x00000001000009b7UL, 0x00000000000137adUL, 0x00000000000009b7UL, 0x00000000fff8a379UL,
    0x000000000000737bUL, 0x0000002000000177UL, 0x0000002000000867UL, 0x000000000000184fUL, 0x00000000fff0a179UL,
    0x000000000000142fUL, 0x000000000000252fUL, 0x000000000000450fUL, 0x000000000000602fUL, 0x000000000000500fUL,
    0x000000000000800fUL, 0x000000000000900fUL, 0x000000000008037bUL, 0x0000000000000095UL,
  };
  ulong text[ 7UL+sizeof(helper)/8UL ] = {
    fd_vm_instr( FD_SBPF_OP_MOV64_REG,  1, 10,   0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM,  1, 0,    0, (uint)-64 ),
    fd_vm_instr( FD_SBPF_OP_CALL_IMM,   0, 1,    0, fd_pchash( 7U ) ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,      0, 10, -64, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,      1, 10, -56, 0U ),
    fd_vm_instr( FD_SBPF_OP_XOR64_REG,  0, 1,    0, 0U ),
    fd_vm_instr( FD_SBPF_OP_EXIT,       0, 0,    0, 0U ) };
  memcpy( text+7UL, helper, sizeof(helper) );
  /* r0 = OR of [r1,r1+r3) */
  static ulong reader[ 6 ];
  reader[ 0 ] = fd_vm_instr( FD_SBPF_OP_LDXDW,     4, 1,  0, 0U );
  reader[ 1 ] = fd_vm_instr( FD_SBPF_OP_OR64_REG,  0, 4,  0, 0U );
  reader[ 2 ] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1, 0,  0, 8U );
  reader[ 3 ] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 3, 0,  0, (uint)-8 );
  reader[ 4 ] = fd_vm_instr( FD_SBPF_OP_JNE_IMM,   3, 0, -5, 0U );
  reader[ 5 ] = fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0,  0, 0U );

  ulong const text_cnt = sizeof(text)/8UL;
  static uchar dests_mem[ 1024 ] __attribute__((aligned(64)));
  FD_TEST( fd_sbpf_calldests_footprint( text_cnt )<=sizeof(dests_mem) );
  fd_sbpf_calldests_t * dests = fd_sbpf_calldests_join( fd_sbpf_calldests_new( dests_mem, text_cnt ) );
  fd_sbpf_calldests_insert( dests, 0UL );
  fd_sbpf_calldests_insert( dests, 7UL );

  fd_progcache_rec_t rec_t, rec_r;
  make_rec( &rec_t, 0x1103UL, 0x1UL, 10UL );
  make_rec( &rec_r, 0x1104UL, 0x1UL, 10UL );
  fd_vm_trjitt_stats_t st0, st1;
  fd_vm_trjitt_get_stats( &st0 );
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 8U, 0UL ) );
  for( ulong i=0UL; i<200UL; i++ ) {
    ulong arg[ 4 ]; for( ulong j=0UL; j<4UL; j++ ) arg[ j ] = fd_rng_ulong( rng ) | 1UL;
    ulong r0[ 2 ], cu[ 2 ];
    for( ulong native=0UL; native<2UL; native++ ) {
      ulong regs[ FD_VM_REG_CNT ] = {0};
      memcpy( regs+2, arg, sizeof(arg) );
      regs[ 10 ] = FD_VM_MEM_MAP_STACK_REGION_START+FD_VM_STACK_FRAME_SZ;
      FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 10000UL, (uchar const *)text, sizeof(text), text, text_cnt, 0UL, sizeof(text),
                           0UL, dests, FD_SBPF_V0, NULL, sha, NULL, 0U, NULL, 0, 0, regs ) );
      FD_TEST( ( native ? fd_vm_exec_cached( vm, &rec_t ) : fd_vm_exec_notrace_interp( vm ) )==FD_VM_SUCCESS );
      r0[ native ] = vm->reg[ 0 ];
      cu[ native ] = vm->cu;
    }
    uint128 want = ( ( (uint128)arg[ 1 ]<<64 ) | arg[ 0 ] )*( ( (uint128)arg[ 3 ]<<64 ) | arg[ 2 ] );
    FD_TEST( r0[ 0 ]==( (ulong)want^(ulong)( want>>64 ) ) && r0[ 1 ]==r0[ 0 ] && cu[ 1 ]==cu[ 0 ] );

    ulong regs[ FD_VM_REG_CNT ] = {0};
    regs[ 1 ]  = FD_VM_MEM_MAP_STACK_REGION_START;
    regs[ 3 ]  = 4UL*FD_VM_STACK_FRAME_SZ;
    regs[ 10 ] = FD_VM_MEM_MAP_STACK_REGION_START+FD_VM_STACK_FRAME_SZ;
    FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 100000UL, (uchar const *)reader, sizeof(reader), reader, 6UL, 0UL, sizeof(reader),
                         0UL, NULL, FD_SBPF_V0, NULL, sha, NULL, 0U, NULL, 0, 0, regs ) );
    FD_TEST( fd_vm_exec_cached( vm, &rec_r )==FD_VM_SUCCESS );
    if( FD_UNLIKELY( vm->reg[ 0 ] ) ) FD_LOG_ERR(( "run %lu: __multi3 left %016lx on the stack", i, vm->reg[ 0 ] ));
  }
  fd_vm_trjitt_get_stats( &st1 );
  if( fd_vm_trjitt_mode()!=FD_VM_TRJITT_MODE_INTERP ) FD_TEST( st1.native_calls-st0.native_calls>200UL );
  fd_rng_delete( fd_rng_leave( rng ) );
  fd_vm_delete( fd_vm_leave( vm ) );
  fd_sha256_delete( fd_sha256_leave( sha ) );
  FD_LOG_NOTICE(( "PASS: test_leftovers_multi3" ));
}

/* 1c. The same for a heap of the default size, used the way Rust's
       allocator does: a word at the start and the rest from the end
       down.  In between come stores to every other place, also across
       page boundaries and past the end, by the program or through sol_memset_, which have to
       do what they do in the interpreter and leave nothing behind. */
static void
test_heap_ends( fd_exec_instr_ctx_t * instr_ctx ) {
  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [1]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  FD_TEST( vm );

  /* r1 = place near the end, r6 = first word, r7 = any place,
     r8 = write r7 with sol_memset_, r9 = how many bytes */
  ulong writer[] = {
    /*  0 */ fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 0x5aU ),
    /*  1 */ fd_vm_instr( FD_SBPF_OP_STXDW,     6, 2, 0, 0U ),
    /*  2 */ fd_vm_instr( FD_SBPF_OP_STXDW,     1, 2, 0, 0U ),
    /*  3 */ fd_vm_instr( FD_SBPF_OP_JNE_IMM,   8, 0, 3, 0U ),
    /*  4 */ fd_vm_instr( FD_SBPF_OP_STXDW,     7, 2, 0, 0U ),
    /*  5 */ fd_vm_instr( FD_SBPF_OP_LDXDW,     0, 7, 0, 0U ),
    /*  6 */ fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
    /*  7 */ fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1, 7, 0, 0U ),
    /*  8 */ fd_vm_instr( FD_SBPF_OP_MOV64_REG, 3, 9, 0, 0U ),
    /*  9 */ fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0, 0, 0, 0x3770fb22U ),
    /* 10 */ fd_vm_instr( FD_SBPF_OP_LDXDW,     0, 7, 0, 0U ),
    /* 11 */ fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0U ),
  };
  /* r0 = OR of all of [r1,r1+r3) */
  ulong reader[] = {
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0, 0,  0, 0U ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     4, 1,  0, 0U ),
    fd_vm_instr( FD_SBPF_OP_OR64_REG,  0, 4,  0, 0U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1, 0,  0, 8U ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 3, 0,  0, (uint)-8 ),
    fd_vm_instr( FD_SBPF_OP_JNE_IMM,   3, 0, -5, 0U ),
    fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0,  0, 0U ),
  };
  ulong const writer_cnt = sizeof(writer)/8UL, reader_cnt = sizeof(reader)/8UL;
  fd_progcache_rec_t rec_w, rec_r;
  make_rec( &rec_w, 0x1103UL, 0x1UL, 10UL );
  make_rec( &rec_r, 0x1104UL, 0x1UL, 10UL );

  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 11U, 0UL ) );
  ulong const heap_sz = FD_VM_HEAP_DEFAULT;
  ulong fail_cnt = 0UL;
  for( ulong i=0UL; i<6000UL; i++ ) {
    /* Of 100 runs, 60 of the usual kind, from which the backend learns */
    int   steady = i%100UL<60UL;
    ulong top    = heap_sz - 8UL - ( steady ? 0UL : fd_rng_ulong_roll( rng, 3000UL ) );
    ulong off    = top;
    if( !steady ) switch( fd_rng_uint_roll( rng, 4U ) ) {
    case 0U: off = fd_rng_ulong_roll( rng, heap_sz+16UL );                                                          break;
    case 1U: off = 256UL*fd_rng_ulong_roll( rng, 129UL ) - fd_ulong_min( 256UL, fd_rng_ulong_roll( rng, 9UL ) );    break; /* wraps below the heap at 0 */
    case 2U: off = heap_sz - fd_rng_ulong_roll( rng, 1200UL );                                                      break;
    default: off = fd_rng_ulong_roll( rng, 1200UL );                                                                break;
    }
    ulong syscall = steady ? 0UL : fd_rng_ulong_roll( rng, 2UL );
    ulong sz      = fd_rng_uint_roll( rng, 8U ) ? fd_rng_ulong_roll( rng, 80UL ) : fd_rng_ulong_roll( rng, heap_sz );
    int   err[ 2 ]; ulong r0[ 2 ];
    for( ulong native=0UL; native<2UL; native++ ) {
      ulong regs[ FD_VM_REG_CNT ] = {0};
      regs[ 1 ]  = FD_VM_MEM_MAP_HEAP_REGION_START+top;
      regs[ 6 ]  = FD_VM_MEM_MAP_HEAP_REGION_START;
      regs[ 7 ]  = FD_VM_MEM_MAP_HEAP_REGION_START+off;
      regs[ 8 ]  = syscall;
      regs[ 9 ]  = sz;
      regs[ 10 ] = FD_VM_MEM_MAP_STACK_REGION_START+FD_VM_STACK_FRAME_SZ;
      FD_TEST( fd_vm_init( vm, instr_ctx, heap_sz, 10000UL, (uchar const *)writer, sizeof(writer), writer, writer_cnt, 0UL, sizeof(writer),
                           0UL, NULL, FD_SBPF_V0, NULL, sha, NULL, 0U, NULL, 0, 0, regs ) );
      err[ native ] = native ? fd_vm_exec_cached( vm, &rec_w ) : fd_vm_exec_notrace_interp( vm );
      r0 [ native ] = vm->reg[ 0 ];
    }
    if( FD_UNLIKELY( err[ 0 ]!=err[ 1 ] || ( !err[ 0 ] && r0[ 0 ]!=r0[ 1 ] ) ) )
      FD_LOG_ERR(( "run %lu top %lu off %lu syscall %lu sz %lu: interpreter err %d r0 %lx, backend err %d r0 %lx", i, top, off, syscall, sz, err[ 0 ], r0[ 0 ], err[ 1 ], r0[ 1 ] ));
    fail_cnt += !!err[ 0 ];

    ulong regs[ FD_VM_REG_CNT ] = {0};
    regs[ 1 ]  = FD_VM_MEM_MAP_HEAP_REGION_START;
    regs[ 3 ]  = heap_sz;
    regs[ 10 ] = FD_VM_MEM_MAP_STACK_REGION_START+FD_VM_STACK_FRAME_SZ;
    FD_TEST( fd_vm_init( vm, instr_ctx, heap_sz, 1000000UL, (uchar const *)reader, sizeof(reader), reader, reader_cnt, 0UL, sizeof(reader),
                         0UL, NULL, FD_SBPF_V0, NULL, sha, NULL, 0U, NULL, 0, 0, regs ) );
    FD_TEST( fd_vm_exec_cached( vm, &rec_r )==FD_VM_SUCCESS );
    if( FD_UNLIKELY( vm->reg[ 0 ] ) ) FD_LOG_ERR(( "run %lu top %lu off %lu syscall %lu sz %lu left 0x%lx behind", i, top, off, syscall, sz, vm->reg[ 0 ] ));
    if( !( i%500UL ) ) wait_compilers();
  }
  FD_TEST( fail_cnt );
  FD_LOG_NOTICE(( "PASS: test_heap_ends (%lu runs failed as they should)", fail_cnt ));
}

/* 2. COW Region 0 + Account Resize via sol_memset_ followed by direct native store
      into the newly grown region bytes, plus direct_mapping sol_memcpy_/sol_memcmp_. */
static void
test_cow_region0_and_syscall_account_growth( fd_exec_instr_ctx_t * instr_ctx ) {
  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [1]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  FD_TEST( vm );

  uchar acc0_buf[ 64 ]  __attribute__((aligned(8)));
  uchar acc1_buf[ 256 ] __attribute__((aligned(8)));
  uchar touched0 = 0U, touched1 = 0U;

  fd_acc_t acc0[1]; fd_memset( acc0, 0, sizeof(acc0) );
  fd_acc_t acc1[1]; fd_memset( acc1, 0, sizeof(acc1) );
  acc0->data = acc0_buf; acc0->data_len = 32UL;
  acc1->data = acc1_buf; acc1->data_len = 32UL;

  fd_vm_acc_region_meta_t metas[2];
  fd_memset( metas, 0, sizeof(metas) );
  metas[0].acc = acc0; metas[0].touched = &touched0;
  metas[1].acc = acc1; metas[1].touched = &touched1;

  uint const memset_hash = 0x3770fb22U; /* sol_memset_ */
  uint const memcpy_hash = 0x717cc4a3U; /* sol_memcpy_ */
  uint const memcmp_hash = 0x5fdcde31U; /* sol_memcmp_ */

  /* Program:
     1. Direct store 0x11223344UL to 0x400000000 (region 0, initially untouched COW!).
     2. Resize region 1 (at 0x400000040, initial sz=32, reserved=128) to 96 bytes via
        sol_memset_(0x400000040, 0xAB, 96).
     3. Direct store 0xCAFEBABEUL to 0x400000040 + 64 (inside newly grown tail [32..96)!).
     4. Copy 8 bytes from 0x400000040 + 64 to stack [r10 - 16] via sol_memcpy_.
     5. Compare [r10 - 16] against 0x400000040 + 64 via sol_memcmp_ -> [r10 - 8] == 0.
     6. Load r0 = [r10 - 16] ^ [r10 - 8]. */
  ulong prog[] = {
    /* r6 = 0x400000000 */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 6UL,  0UL,   0, 4U          ),
    fd_vm_instr( FD_SBPF_OP_LSH64_IMM, 6UL,  0UL,   0, 32U         ),
    /* 1. Store to COW region 0 */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 1UL,  0UL,   0, 0x11223344U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,     6UL,  1UL,   0, 0U          ),
    /* 2. sol_memset_(0x400000040, 0xAB, 96) */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL,  6UL,   0, 0U          ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL,  0UL,   0, 64U         ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL,  0UL,   0, 0xABU       ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3UL,  0UL,   0, 96U         ),
    fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL,  0UL,   0, memset_hash ),
    /* 3. Direct store to grown offset +64 inside region 1 (0x400000080) */
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL,  0UL,   0, 0x778899AAU ),
    fd_vm_instr( FD_SBPF_OP_STXDW,     6UL,  2UL, 128, 0U          ),
    /* 4. sol_memcpy_(r10 - 16, 0x400000080, 8) */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 10UL,   0, 0U          ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL,  0UL,   0, (uint)-16   ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2UL,  6UL,   0, 0U          ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 2UL,  0UL,   0, 128U        ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3UL,  0UL,   0, 8U          ),
    fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL,  0UL,   0, memcpy_hash ),
    /* 5. sol_memcmp_(r10 - 16, 0x400000080, 8, r10 - 8) */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 10UL,   0, 0U          ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 1UL,  0UL,   0, (uint)-16   ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2UL,  6UL,   0, 0U          ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 2UL,  0UL,   0, 128U        ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3UL,  0UL,   0, 8U          ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 4UL, 10UL,   0, 0U          ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 4UL,  0UL,   0, (uint)-8    ),
    fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL,  0UL,   0, memcmp_hash ),
    /* 6. r0 = *(u64*)(r10 - 16) + *(u32*)(r10 - 8) */
    fd_vm_instr( FD_SBPF_OP_LDXDW,     0UL, 10UL, -16, 0U          ),
    fd_vm_instr( FD_SBPF_OP_LDXW,      2UL, 10UL,  -8, 0U          ),
    fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0UL,  2UL,   0, 0U          ),
    fd_vm_instr( FD_SBPF_OP_EXIT,      0UL,  0UL,   0, 0U          ),
  };

  fd_progcache_rec_t rec;
  make_rec( &rec, 0x2001UL, 0x2UL, 20UL );

  for( ulong round = 0UL; round < 3UL; round++ ) {
    fd_memset( acc0_buf, 0, sizeof(acc0_buf) );
    fd_memset( acc1_buf, 0, sizeof(acc1_buf) );
    acc0->data_len = 32UL;
    acc1->data_len = 32UL;
    touched0 = 0U;
    touched1 = 0U;
    instr_ctx->txn_out->details.accounts_resize_delta = 0L;

    fd_vm_input_region_t regions[2] = {
      { .vaddr_offset =  0UL, .haddr = (ulong)acc0_buf, .region_sz = 32U, .address_space_reserved =  64UL, .is_writable = 1U, .acc_region_meta_idx = 0UL },
      { .vaddr_offset = 64UL, .haddr = (ulong)acc1_buf, .region_sz = 32U, .address_space_reserved = 128UL, .is_writable = 1U, .acc_region_meta_idx = 1UL },
    };

    ulong regs[ FD_VM_REG_CNT ] = {0};
    FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 10000UL,
                         (uchar const *)prog, sizeof(prog),
                         prog, sizeof(prog)/8UL, 0UL, sizeof(prog),
                         0UL, NULL, FD_SBPF_V3, NULL, sha,
                         regions, 2U, metas, 0, 0, regs ) );
    FD_TEST( fd_vm_exec_cached( vm, &rec ) == FD_VM_SUCCESS );
    FD_TEST( vm->reg[0] == 0x778899AAUL );
    FD_TEST( touched0 == 1U && touched1 == 1U );
    FD_TEST( regions[1].region_sz >= 96U );

    ulong v0 = 0UL;
    memcpy( &v0, acc0_buf, 8UL );
    FD_TEST( v0 == 0x11223344UL );

    if( round == 0UL ) wait_compilers();
  }

  FD_LOG_NOTICE(( "PASS: test_cow_region0_and_syscall_account_growth" ));
}

/* 2b. Accounts whose data moves at the first store (fd_accdb_acc_own).
   Loads before and after a store in one basic block, a store by a
   syscall that then goes on to use another account, and a store to an
   account that is marked as touched already, all with interpreted and
   with native code.  The bytes the account had are never written. */
static void
test_data_moves_at_first_store( fd_exec_instr_ctx_t * instr_ctx ) {
  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [1]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  FD_TEST( vm );
# define CNT (4UL)
# define LEN (64UL)
  static uchar shared[ CNT ][ LEN ] __attribute__((aligned(16)));
  static uchar own   [ CNT ][ LEN ] __attribute__((aligned(16)));

  uint const memcpy_hash = 0x717cc4a3U; /* sol_memcpy_ */
  /* r6..r9 are accounts 0..3.  Each check adds what it loads to r0,
     times a power of 2 so that no two errors cancel. */
# define LOAD( acct, off, shl )                                    \
    fd_vm_instr( FD_SBPF_OP_LDXDW,     1UL, (acct), (off), 0U   ), \
    fd_vm_instr( FD_SBPF_OP_LSH64_IMM, 1UL,  0UL, 0, (shl)      ), \
    fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0UL,  1UL, 0, 0U         )
  ulong prog[] = {
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0UL, 0UL, 0, 0U  ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 6UL, 0UL, 0, 4U  ),
    fd_vm_instr( FD_SBPF_OP_LSH64_IMM, 6UL, 0UL, 0, 32U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 7UL, 6UL, 0, 0U  ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 7UL, 0UL, 0, (uint)LEN       ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 8UL, 6UL, 0, 0U  ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 8UL, 0UL, 0, (uint)( 2UL*LEN ) ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 9UL, 6UL, 0, 0U  ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 9UL, 0UL, 0, (uint)( 3UL*LEN ) ),
    /* Account 0: load, store, load in one block */
    LOAD( 6UL, 0, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL, 0, 100U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,     6UL, 2UL, 0, 0U   ),
    LOAD( 6UL, 0, 4U ),
    LOAD( 6UL, 8, 8U ),
    /* Account 1: loaded, written by a syscall that reads account 2 */
    LOAD( 7UL, 0, 12U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 1UL, 7UL, 0, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 2UL, 8UL, 0, 0U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3UL, 0UL, 0, 8U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 5UL, 0UL, 0, 0U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 5UL, -8, 0U ),
    fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, memcpy_hash ),
    fd_vm_instr( FD_SBPF_OP_LDXDW,     0UL, 10UL, -8, 0U ),
    LOAD( 7UL, 0, 16U ),
    LOAD( 7UL, 8, 20U ),
    LOAD( 8UL, 0, 24U ),
    /* Account 3: touched before, for its balance */
    LOAD( 9UL, 0, 28U ),
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL, 0, 7U ),
    fd_vm_instr( FD_SBPF_OP_STXDW,     9UL, 2UL, 8, 0U ),
    LOAD( 9UL, 0, 32U ),
    LOAD( 9UL, 8, 36U ),
    fd_vm_instr( FD_SBPF_OP_EXIT, 0UL, 0UL, 0, 0U ),
  };
# undef LOAD
  ulong const expect = 1UL + (100UL<<4) + (2UL<<8) + (3UL<<12) + (5UL<<16) + (4UL<<20) + (5UL<<24) + (7UL<<28) + (7UL<<32) + (7UL<<36);

  fd_progcache_rec_t rec;
  make_rec( &rec, 0x2002UL, 0x2UL, 20UL );
  for( ulong round = 0UL; round < 4UL; round++ ) {
    fd_acc_t                acc    [ CNT ];
    uchar                   touched[ CNT ] = { 0U, 0U, 0U, 1U };
    fd_vm_acc_region_meta_t metas  [ CNT ];
    fd_vm_input_region_t    regions[ CNT ];
    fd_memset( acc,   0, sizeof(acc)   );
    fd_memset( metas, 0, sizeof(metas) );
    fd_memset( own,   0xEE, sizeof(own) );
    fd_memset( shared, 0, sizeof(shared) );
    for( ulong a=0UL; a<CNT; a++ ) {
      ulong v[ 2 ] = { 2UL*a+1UL, 2UL*a+2UL }; /* 1 2, 3 4, 5 6, 7 8 */
      memcpy( shared[ a ], v, 16UL );
      acc[ a ].data     = acc[ a ].prior_data     = shared[ a ];
      acc[ a ].data_len = acc[ a ].prior_data_len = LEN;
      acc[ a ]._own     = own[ a ];
      acc[ a ]._lazy    = FD_ACCDB_LAZY_UNOWN;
      metas  [ a ].acc     = &acc[ a ];
      metas  [ a ].touched = &touched[ a ];
      regions[ a ] = (fd_vm_input_region_t){ .vaddr_offset = a*LEN, .haddr = (ulong)shared[ a ], .region_sz = (uint)LEN, .address_space_reserved = LEN, .is_writable = 1U, .acc_region_meta_idx = a };
    }
    static uchar was[ CNT ][ LEN ];
    memcpy( was, shared, sizeof(shared) );

    ulong regs[ FD_VM_REG_CNT ] = {0};
    FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 10000UL,
                         (uchar const *)prog, sizeof(prog), prog, sizeof(prog)/8UL, 0UL, sizeof(prog),
                         0UL, NULL, FD_SBPF_V3, NULL, sha, regions, (uint)CNT, metas, 0, 0, regs ) );
    FD_TEST( ( round ? fd_vm_exec_cached( vm, &rec ) : fd_vm_exec_notrace( vm ) )==FD_VM_SUCCESS );
    if( FD_UNLIKELY( vm->reg[ 0 ]!=expect ) ) FD_LOG_ERR(( "round %lu: got %lx, expected %lx", round, vm->reg[ 0 ], expect ));
    FD_TEST( !memcmp( was, shared, sizeof(shared) ) );
    FD_TEST( touched[ 0 ] && touched[ 1 ] && !touched[ 2 ] );
    FD_TEST( acc[ 0 ].data==own[ 0 ] && acc[ 1 ].data==own[ 1 ] && acc[ 2 ].data==shared[ 2 ] && acc[ 3 ].data==own[ 3 ] );
    FD_TEST( FD_LOAD( ulong, own[ 0 ] )==100UL && FD_LOAD( ulong, own[ 0 ]+8UL )==2UL );
    if( round==1UL ) wait_compilers();
  }
  FD_LOG_NOTICE(( "PASS: test_data_moves_at_first_store" ));
# undef CNT
# undef LEN
}

struct mem_result {
  int   err;
  int   exec_err;
  ulong r0;
  ulong cu;
};

/* 2c. Large accounts of which the chunks written are tracked
   (fd_accdb_acc_own_range): random programs that load and store around
   the ends of chunks, one access at a time, several from one base
   register, in loops and by syscalls, and past the end of an account.
   Interpreted on accounts that are not tracked they say what is right.
   Interpreted and native on tracked accounts have to agree with that,
   and no byte outside of the marked chunks may have changed. */

#define TRK_ACCT_CNT (3UL)
#define TRK_OP_CNT   (24UL)
#define TRK_PROG_MAX (512UL)
#define TRK_ROOM     (16384UL)

/* 516 KiB and a bit; one that is copied at the first store and can grow;
   one that is read only */
static ulong const trk_sz [ TRK_ACCT_CNT ] = { (516UL<<10)+5UL, 40000UL, 4096UL };
static ulong const trk_off[ TRK_ACCT_CNT ] = { 64UL, 1UL<<20, 1UL<<21 };

struct trk_world {
  uchar                   head[ 64 ] __attribute__((aligned(16)));
  uchar *                 data [ TRK_ACCT_CNT ];
  uchar *                 prior[ TRK_ACCT_CNT ];
  uchar                   touched[ TRK_ACCT_CNT ];
  fd_acc_t                acc[ TRK_ACCT_CNT ];
  fd_vm_acc_region_meta_t metas[ TRK_ACCT_CNT ];
  fd_vm_input_region_t    regions[ TRK_ACCT_CNT+1UL ];
};
typedef struct trk_world trk_world_t;

static void
trk_world_init( trk_world_t * w,
                int           track ) {
  for( ulong a=0UL; a<TRK_ACCT_CNT; a++ ) {
    if( !w->data[ a ] ) {
      w->data [ a ] = aligned_alloc( 64UL, fd_ulong_align_up( trk_sz[ a ]+TRK_ROOM, 64UL ) );
      w->prior[ a ] = aligned_alloc( 64UL, fd_ulong_align_up( trk_sz[ a ]+TRK_ROOM, 64UL ) );
      FD_TEST( w->data[ a ] && w->prior[ a ] );
      for( ulong i=0UL; i<trk_sz[ a ]; i++ ) w->prior[ a ][ i ] = (uchar)( fd_ulong_hash( i+(a<<32) )>>7 );
    }
    memcpy( w->data[ a ], w->prior[ a ], trk_sz[ a ] );
    memset( w->data[ a ]+trk_sz[ a ], 0xEE, TRK_ROOM );
    int lazy = a==1UL;
    fd_acc_t * acc = &w->acc[ a ];
    memset( acc, 0, sizeof(fd_acc_t) );
    acc->prior_data     = w->prior[ a ];
    acc->data           = lazy ? w->prior[ a ] : w->data[ a ];
    acc->_own           = w->data[ a ];
    acc->_lazy          = lazy ? FD_ACCDB_LAZY_UNOWN : FD_ACCDB_LAZY_NONE;
    acc->data_len       = acc->prior_data_len = trk_sz[ a ];
    acc->_dirty_shift   = track && a<2UL ? 12U : 0U;
    w->touched[ a ]     = 0;
    w->metas  [ a ]     = (fd_vm_acc_region_meta_t){ .acc = acc, .touched = &w->touched[ a ] };
    w->regions[ a+1UL ] = (fd_vm_input_region_t){
      .vaddr_offset = trk_off[ a ], .haddr = (ulong)acc->data, .region_sz = (uint)trk_sz[ a ],
      .address_space_reserved = trk_sz[ a ]+( a==1UL ? 10240UL : 0UL ), .is_writable = a<2UL, .acc_region_meta_idx = a };
  }
  memset( w->head, 0, sizeof(w->head) );
  w->regions[ 0 ] = (fd_vm_input_region_t){ .haddr = (ulong)w->head, .region_sz = 64U, .address_space_reserved = 64UL, .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX };
}

/* An offset in the input region: mostly near the end of one of a few
   chunks, or near the end of the account */
static ulong
trk_addr( fd_rng_t * rng,
          int        store ) {
  static ulong const chunk[ 8 ] = { 0UL, 1UL, 2UL, 3UL, 63UL, 64UL, 73UL, 128UL };
  ulong a   = fd_rng_uint_roll( rng, 10U );
  a         = a<7UL ? 0UL : a<9UL || store ? 1UL : 2UL; /* stores to the last one fail */
  ulong cnt = trk_sz[ a ]>>12;
  ulong at  = 4096UL*( chunk[ fd_rng_ulong_roll( rng, 8UL ) ]%cnt )+fd_rng_ulong_roll( rng, 40UL );
  if( !fd_rng_uint_roll( rng, 4U  ) ) at += 1000UL;
  if( !fd_rng_uint_roll( rng, 20U  ) ) at = trk_sz[ a ]-80UL+fd_rng_ulong_roll( rng, 12UL );
  if( !fd_rng_uint_roll( rng, 200U ) ) at = trk_sz[ a ]-10UL+fd_rng_ulong_roll( rng, 20UL );
  return trk_off[ a ]+fd_ulong_max( at, 24UL );
}

static ulong
trk_prog( fd_rng_t * rng,
          ulong *    p ) {
  static uchar const ldx[ 4 ] = { FD_SBPF_OP_LDXB, FD_SBPF_OP_LDXH, FD_SBPF_OP_LDXW, FD_SBPF_OP_LDXDW };
  static uchar const stx[ 4 ] = { FD_SBPF_OP_STXB, FD_SBPF_OP_STXH, FD_SBPF_OP_STXW, FD_SBPF_OP_STXDW };
  ulong n = 0UL;
# define I( op, d, s, o, i ) p[ n++ ] = fd_vm_instr( (op), (d), (s), (short)(o), (uint)(i) )
  I( FD_SBPF_OP_MOV64_IMM, 6UL, 0UL, 0, 4U  );
  I( FD_SBPF_OP_LSH64_IMM, 6UL, 0UL, 0, 32U );
  I( FD_SBPF_OP_MOV64_IMM, 9UL, 0UL, 0, 1U  ); /* r9 depends on everything loaded */
  for( ulong k=0UL; k<TRK_OP_CNT; k++ ) {
    uint kind = fd_rng_uint_roll( rng, 10U );
    if( kind<8U ) {
      ulong cnt = 1UL+fd_rng_ulong_roll( rng, 6UL );
      I( FD_SBPF_OP_MOV64_REG, 7UL, 6UL, 0, 0U );
      I( FD_SBPF_OP_ADD64_IMM, 7UL, 0UL, 0, trk_addr( rng, !!fd_rng_uint_roll( rng, 40U ) ) );
      for( ulong i=0UL; i<cnt; i++ ) {
        ulong w   = fd_rng_uint_roll( rng, 2U ) ? 3UL : fd_rng_ulong_roll( rng, 4UL );
        long  off = (long)fd_rng_ulong_roll( rng, 40UL )-20L;
        if( fd_rng_uint_roll( rng, 2U ) ) off = (long)( 8UL*i );
        if( fd_rng_uint_roll( rng, 5U )<3U ) {
          I( ldx[ w ],             1UL, 7UL, off, 0U );
          I( FD_SBPF_OP_ADD64_REG, 9UL, 9UL, 0,   0U );
          I( FD_SBPF_OP_ADD64_REG, 9UL, 1UL, 0,   0U );
        } else {
          I( FD_SBPF_OP_ADD64_IMM, 9UL, 0UL, 0, 1U+fd_rng_uint_roll( rng, 1000000U ) );
          I( stx[ w ],             7UL, 9UL, off, 0U );
        }
      }
    } else if( kind==8U ) {
      /* Copy words in a loop */
      I( FD_SBPF_OP_MOV64_REG, 7UL, 6UL, 0, 0U );
      I( FD_SBPF_OP_ADD64_IMM, 7UL, 0UL, 0, trk_addr( rng, 0 )-24UL );
      I( FD_SBPF_OP_MOV64_REG, 8UL, 6UL, 0, 0U );
      I( FD_SBPF_OP_ADD64_IMM, 8UL, 0UL, 0, trk_addr( rng, 1 )-24UL );
      I( FD_SBPF_OP_MOV64_IMM, 4UL, 0UL, 0, 1U+fd_rng_uint_roll( rng, 9U ) );
      I( FD_SBPF_OP_LDXDW,     1UL, 7UL, 0, 0U );
      I( FD_SBPF_OP_ADD64_REG, 9UL, 1UL, 0, 0U );
      I( FD_SBPF_OP_STXDW,     8UL, 9UL, 0, 0U );
      I( FD_SBPF_OP_ADD64_IMM, 7UL, 0UL, 0, 8U );
      I( FD_SBPF_OP_ADD64_IMM, 8UL, 0UL, 0, 8U );
      I( FD_SBPF_OP_ADD64_IMM, 4UL, 0UL, 0, -1 );
      I( FD_SBPF_OP_JNE_IMM,   4UL, 0UL, -7, 0U );
    } else {
      int   set = !fd_rng_uint_roll( rng, 3U );
      ulong len = fd_rng_uint_roll( rng, 6U ) ? 1UL+fd_rng_ulong_roll( rng, 60UL ) : 1UL+fd_rng_ulong_roll( rng, 9000UL );
      I( FD_SBPF_OP_MOV64_REG, 1UL, 6UL, 0, 0U );
      I( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL, 0, trk_addr( rng, 1 )-24UL );
      I( FD_SBPF_OP_MOV64_REG, 2UL, set ? 9UL : 6UL, 0, 0U );
      I( FD_SBPF_OP_ADD64_IMM, 2UL, 0UL, 0, trk_addr( rng, 0 )-24UL );
      I( FD_SBPF_OP_MOV64_IMM, 3UL, 0UL, 0, len );
      I( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, set ? 0x3770fb22U : 0x434371f8U ); /* sol_memset_, sol_memmove_ */
    }
  }
  I( FD_SBPF_OP_MOV64_REG, 0UL, 9UL, 0, 0U );
  I( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U );
# undef I
  FD_TEST( n<=TRK_PROG_MAX );
  return n;
}

static struct mem_result
trk_run( fd_exec_instr_ctx_t * instr_ctx,
         trk_world_t *         w,
         ulong const *         prog,
         ulong                 prog_cnt,
         ulong                 id,
         int                   native );

static void
test_tracked_chunks( fd_exec_instr_ctx_t * instr_ctx ) {
# define PROGS (400UL)
  static ulong       prog[ PROGS ][ TRK_PROG_MAX ];
  static ulong       cnt [ PROGS ];
  static trk_world_t w[ 2 ];
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 77U, 0UL ) );
  for( ulong i=0UL; i<PROGS; i++ ) cnt[ i ] = trk_prog( rng, prog[ i ] );
  fd_rng_delete( fd_rng_leave( rng ) );

  fd_vm_trjitt_stats_t st0, st1;
  fd_vm_trjitt_get_stats( &st0 );
  ulong ok = 0UL, partly = 0UL, marked = 0UL;
  for( ulong round=0UL; round<4UL; round++ ) {
    for( ulong i=0UL; i<PROGS; i++ ) {
      trk_world_init( &w[ 0 ], 0 );
      trk_world_init( &w[ 1 ], 1 );
      struct mem_result want = trk_run( instr_ctx, &w[ 0 ], prog[ i ], cnt[ i ], i, 0 );
      struct mem_result got  = trk_run( instr_ctx, &w[ 1 ], prog[ i ], cnt[ i ], i, round>0UL );
      int same = want.err==got.err && want.exec_err==got.exec_err && want.cu==got.cu && ( want.err || want.r0==got.r0 );
      if( FD_UNLIKELY( !same ) ) {
        FD_LOG_ERR(( "program %lu round %lu: err %d and %d (%d and %d), r0 %lx and %lx, left %lu and %lu", i, round,
                     want.err, got.err, want.exec_err, got.exec_err, want.r0, got.r0, want.cu, got.cu ));
      }
      ok += !want.err;
      for( ulong a=0UL; a<TRK_ACCT_CNT; a++ ) {
        fd_acc_t const * x = &w[ 0 ].acc[ a ];
        fd_acc_t const * y = &w[ 1 ].acc[ a ];
        if( FD_UNLIKELY( x->data_len!=y->data_len || w[ 0 ].touched[ a ]!=w[ 1 ].touched[ a ] || memcmp( x->data, y->data, x->data_len ) ) ) {
          FD_LOG_ERR(( "program %lu round %lu: account %lu differs", i, round, a ));
        }
        for( ulong k=0UL; k<trk_sz[ a ]; k+=997UL ) FD_TEST( y->prior_data[ k ]==(uchar)( fd_ulong_hash( k+(a<<32) )>>7 ) );
        if( !y->_dirty_shift ) continue;
        ulong end = 0UL;
        for( ulong lo, hi=0UL; fd_accdb_acc_dirty_next( y, &lo, &hi ); ) {
          FD_TEST( !memcmp( y->data+end, y->prior_data+end, lo-end ) );
          marked += hi-lo; end = hi;
        }
        if( FD_UNLIKELY( memcmp( y->data+end, y->prior_data+end, trk_sz[ a ]-end ) ) ) FD_LOG_ERR(( "program %lu round %lu: account %lu written without a mark", i, round, a ));
        partly += !!end;
      }
    }
    if( round<=1UL ) wait_compilers();
  }
  fd_vm_trjitt_get_stats( &st1 );
  if( FD_UNLIKELY( ok<=2UL*PROGS || ok>=4UL*PROGS || partly<=PROGS ) ) FD_LOG_ERR(( "%lu of %lu runs without error, %lu accounts written in part", ok, 4UL*PROGS, partly ));
  if( fd_vm_trjitt_mode()!=FD_VM_TRJITT_MODE_INTERP ) FD_TEST( st1.native_calls-st0.native_calls>=PROGS );
  FD_LOG_NOTICE(( "PASS: test_tracked_chunks (%lu of %lu runs without error, %lu native, %lu accounts written in part, %lu bytes marked each)",
                  ok, 4UL*PROGS, st1.native_calls-st0.native_calls, partly, marked/partly ));
# undef PROGS
}

/* 3. Memory syscalls: native code, which answers most of them from its
      region table, against the interpreter, which always runs the
      syscall.  The program is one call, its operands are the initial
      registers.  Result, budget, error, every byte of every account,
      account sizes and the marks of written accounts have to agree. */

#define MEM_ACCT_CNT (4UL)
#define MEM_ACCT_SZ  (8192UL)

struct mem_world {
  uchar                   data[ MEM_ACCT_CNT ][ MEM_ACCT_SZ+16384UL ] __attribute__((aligned(16)));
  uchar                   head[ 64 ] __attribute__((aligned(16)));
  uchar                   touched[ MEM_ACCT_CNT ];
  fd_acc_t                acc[ MEM_ACCT_CNT ];
  fd_vm_acc_region_meta_t metas[ MEM_ACCT_CNT ];
  fd_vm_input_region_t    regions[ MEM_ACCT_CNT+1UL ];
};
typedef struct mem_world mem_world_t;

/* Offsets in the input region.  Account 0 starts where the header ends
   and account 1 where account 0 ends; 2 may grow by 8 KiB, 3 is read
   only.  Account 1 has not been written to yet. */
static ulong const mem_off[ MEM_ACCT_CNT ] = { 64UL, 64UL+MEM_ACCT_SZ, 64UL+2UL*MEM_ACCT_SZ, 64UL+4UL*MEM_ACCT_SZ };

static void
mem_world_init( mem_world_t * w,
                ulong         seed ) {
  memset( w, 0, sizeof(mem_world_t) );
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, (uint)seed, 0UL ) );
  for( ulong i=0UL; i<sizeof(w->head); i++ ) w->head[ i ] = (uchar)fd_rng_uint_roll( rng, 3U );
  w->regions[ 0 ] = (fd_vm_input_region_t){ .haddr = (ulong)w->head, .region_sz = 64U, .address_space_reserved = 64UL, .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX };
  for( ulong a=0UL; a<MEM_ACCT_CNT; a++ ) {
    /* few distinct values, so that comparisons often go far, except
       where moves within account 2 are tested */
    for( ulong i=0UL; i<MEM_ACCT_SZ; i++ ) w->data[ a ][ i ] = ( a==2UL && i<512UL ) ? fd_rng_uchar( rng ) : (uchar)( !fd_rng_uint_roll( rng, 512U ) );
    w->acc    [ a ].data     = w->data[ a ];
    w->acc    [ a ].data_len = MEM_ACCT_SZ;
    w->touched[ a ]          = a!=1UL;
    w->metas  [ a ].acc      = &w->acc[ a ];
    w->metas  [ a ].touched  = &w->touched[ a ];
    w->regions[ a+1UL ] = (fd_vm_input_region_t){
      .vaddr_offset = mem_off[ a ], .haddr = (ulong)w->data[ a ], .region_sz = (uint)MEM_ACCT_SZ,
      .address_space_reserved = a==2UL ? 2UL*MEM_ACCT_SZ : MEM_ACCT_SZ, .is_writable = a!=3UL, .acc_region_meta_idx = a };
  }
  fd_rng_delete( fd_rng_leave( rng ) );
}

static struct mem_result
mem_run( fd_exec_instr_ctx_t * instr_ctx,
         mem_world_t *         w,
         uint                  id,
         ulong const           arg[ 4 ],
         ulong                 cu,
         int                   native ) {
  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [1]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  ulong prog[ 4 ] = {
    fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0UL, 0UL, 0, 7U ),
    fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, id ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0UL, 0UL, 0, 1U ),
    fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U ),
  };
  fd_progcache_rec_t rec;
  make_rec( &rec, 0x3000UL+id, 0x3UL, 30UL );
  fd_txn_out_t * out = instr_ctx->txn_out;
  out->details.accounts_resize_delta = 0L;
  out->err.exec_err      = 0;
  out->err.exec_err_kind = FD_EXECUTOR_ERR_KIND_NONE;
  ulong regs[ FD_VM_REG_CNT ] = { 0UL, arg[ 0 ], arg[ 1 ], arg[ 2 ], arg[ 3 ] };
  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, cu, (uchar const *)prog, sizeof(prog), prog, sizeof(prog)/8UL, 0UL, sizeof(prog),
                       0UL, NULL, FD_SBPF_V3, NULL, sha, w->regions, (uint)( MEM_ACCT_CNT+1UL ), w->metas, 0, 0, regs ) );
  struct mem_result r;
  r.err      = native ? fd_vm_exec_cached( vm, &rec ) : fd_vm_exec_notrace_interp( vm );
  r.exec_err = out->err.exec_err;
  r.r0       = vm->reg[ 0 ];
  r.cu       = vm->cu;
  return r;
}

static struct mem_result
trk_run( fd_exec_instr_ctx_t * instr_ctx,
         trk_world_t *         w,
         ulong const *         prog,
         ulong                 prog_cnt,
         ulong                 id,
         int                   native ) {
  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [1]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  fd_progcache_rec_t rec;
  make_rec( &rec, 0x770000UL+id, 0x7UL, 40UL );
  fd_txn_out_t * out = instr_ctx->txn_out;
  out->details.accounts_resize_delta = 0L;
  out->err.exec_err      = 0;
  out->err.exec_err_kind = FD_EXECUTOR_ERR_KIND_NONE;
  ulong regs[ FD_VM_REG_CNT ] = {0};
  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 100000UL, (uchar const *)prog, prog_cnt*8UL, prog, prog_cnt, 0UL, prog_cnt*8UL,
                       0UL, NULL, FD_SBPF_V3, NULL, sha, w->regions, (uint)( TRK_ACCT_CNT+1UL ), w->metas, 0, 0, regs ) );
  struct mem_result r;
  r.err      = native ? fd_vm_exec_cached( vm, &rec ) : fd_vm_exec_notrace_interp( vm );
  r.exec_err = out->err.exec_err;
  r.r0       = vm->reg[ 0 ];
  r.cu       = vm->cu;
  return r;
}

/* direct: 1 if the region table has to do, 0 if it must not, -1 if the
   caller does not know.  Seen only by EMBERDANCER_VERIFY_REGION_MEM. */
static void
mem_check( fd_exec_instr_ctx_t * instr_ctx,
           ulong                 seed,
           uint                  id,
           ulong                 a,
           ulong                 b,
           ulong                 n,
           ulong                 c,
           ulong                 cu,
           int                   direct ) {
  static mem_world_t w[ 2 ];
  mem_world_init( &w[ 0 ], seed );
  mem_world_init( &w[ 1 ], seed );
  ulong const arg[ 4 ] = { a, b, n, c };
  fd_vm_trjitt_stats_t st0, st1;
  struct mem_result want = mem_run( instr_ctx, &w[ 0 ], id, arg, cu, 0 );
  fd_vm_trjitt_get_stats( &st0 );
  struct mem_result got  = mem_run( instr_ctx, &w[ 1 ], id, arg, cu, 1 );
  fd_vm_trjitt_get_stats( &st1 );
  int same = want.err==got.err && want.exec_err==got.exec_err && want.cu==got.cu && ( want.err || want.r0==got.r0 ) &&
             !memcmp( w[ 0 ].data, w[ 1 ].data, sizeof(w->data) ) && !memcmp( w[ 0 ].head, w[ 1 ].head, sizeof(w->head) ) &&
             !memcmp( w[ 0 ].touched, w[ 1 ].touched, sizeof(w->touched) );
  for( ulong i=0UL; i<MEM_ACCT_CNT; i++ ) same &= w[ 0 ].acc[ i ].data_len==w[ 1 ].acc[ i ].data_len && w[ 0 ].regions[ i+1UL ].region_sz==w[ 1 ].regions[ i+1UL ].region_sz;
  if( FD_UNLIKELY( !same ) ) {
    FD_LOG_ERR(( "syscall %08x( %lx, %lx, %lu, %lx ) budget %lu seed %lu: err %d and %d (%d and %d), r0 %lu and %lu, left %lu and %lu, or memory", id, a, b, n, c, cu, seed,
                 want.err, got.err, want.exec_err, got.exec_err, want.r0, got.r0, want.cu, got.cu ));
  }
  if( direct>=0 && fd_ed_env_verify( "EMBERDANCER_VERIFY_REGION_MEM" ) && st1.native_calls>st0.native_calls ) {
    if( FD_UNLIKELY( st1.mem_verified-st0.mem_verified!=(ulong)direct || st1.mem_refused-st0.mem_refused!=(ulong)!direct ) ) {
      FD_LOG_ERR(( "syscall %08x( %lx, %lx, %lu, %lx ) budget %lu: answered from the region table: %lu, expected %d", id, a, b, n, c, cu, st1.mem_verified-st0.mem_verified, direct ));
    }
  }
}

static void
test_memory_syscalls( fd_exec_instr_ctx_t * instr_ctx ) {
  uint const ids[ 4 ] = { 0x717cc4a3U, 0x434371f8U, 0x3770fb22U, 0x5fdcde31U }; /* sol_mem{cpy,move,set,cmp}_ */
  uint const cpy = ids[ 0 ], mov = ids[ 1 ], set = ids[ 2 ], cmp = ids[ 3 ];
  ulong const I = FD_VM_MEM_MAP_INPUT_REGION_START, S = FD_VM_MEM_MAP_STACK_REGION_START, H = FD_VM_MEM_MAP_HEAP_REGION_START;
  ulong const A0 = I+mem_off[ 0 ], A1 = I+mem_off[ 1 ], A2 = I+mem_off[ 2 ], A3 = I+mem_off[ 3 ];
  ulong const E  = MEM_ACCT_SZ;
  ulong const CU = 10000UL;

  int   jit = fd_vm_trjitt_mode()!=FD_VM_TRJITT_MODE_INTERP && !!fd_vm_trjitt_lib_handle();
  ulong since;
  for( ulong k=0UL; k<4UL; k++ ) for( ulong try=0UL; jit ? warming( &since, try ) : !try; try++ ) mem_check( instr_ctx, 1UL, ids[ k ], A0, A3, 32UL, A0+64UL, CU, -1 );
  /* native from here on */

# define T( id, a, b, n, c, cu, direct ) mem_check( instr_ctx, 1UL, (id), (a), (b), (n), (c), (cu), (direct) )

  /* Nothing to do still costs the base price, wherever the operands
     point.  The result of a comparison is written all the same. */
  for( ulong k=0UL; k<3UL; k++ ) T( ids[ k ], 0UL, ULONG_MAX, 0UL, 0UL, CU, 1 );
  T( cpy, A0, A0, 0UL, 0UL,     CU, 1 );
  T( cmp, 0UL, ULONG_MAX, 0UL, A0+4UL, CU, 1 );
  T( cmp, 0UL, 0UL,       0UL, A3,     CU, 0 );

  /* Between accounts, header, stack, heap and program */
  T( cpy, A0, A3, E,    0UL, CU, 1 );
  T( cpy, S,  A3, 32UL, 0UL, CU, 1 );
  T( cpy, A0, H,  32UL, 0UL, CU, 1 );
  T( cpy, A0, 0UL, 32UL, 0UL, CU, 1 );     /* rodata of this version is at 0 */
  T( cpy, A0, 1UL, 32UL, 0UL, CU, 0 );     /* and ends at 32                 */
  T( cpy, 0UL, A0, 8UL,  0UL, CU, 0 );
  T( set, I,  5UL, 64UL, 0UL, CU, 1 );
  T( set, S+FD_VM_STACK_MAX-8UL, 5UL, 8UL, 0UL, CU, 1 );
  T( set, S+FD_VM_STACK_MAX-8UL, 5UL, 9UL, 0UL, CU, 0 );
  T( set, H+FD_VM_HEAP_DEFAULT-8UL, 5UL, 8UL, 0UL, CU, 1 );
  T( set, H+FD_VM_HEAP_DEFAULT-8UL, 5UL, 9UL, 0UL, CU, 0 );
  T( set, A0, 0x1ffUL, 100UL, 0UL, CU, 1 ); /* the low byte counts */

  /* Overlap: an error for sol_memcpy_ alone */
  T( cpy, A0+31UL, A0,      32UL, 0UL, CU, 0 );
  T( cpy, A0,      A0+31UL, 32UL, 0UL, CU, 0 );
  T( cpy, A0,      A0,      1UL,  0UL, CU, 0 );
  T( cpy, A0+32UL, A0,      32UL, 0UL, CU, 1 );
  T( cpy, A0,      A0+32UL, 32UL, 0UL, CU, 1 );
  for( ulong n=1UL; n<=200UL; n++ ) {
    T( mov, A2+1UL,   A2,         n, 0UL, CU, 1 );
    T( mov, A2,       A2+1UL,     n, 0UL, CU, 1 );
    T( mov, A2+n/2UL, A2,         n, 0UL, CU, 1 );
    T( mov, A2,       A2+n/2UL,   n, 0UL, CU, 1 );
  }
  T( cpy, 0UL,       ULONG_MAX, 2UL,       0UL, CU, 0 );
  T( cpy, ULONG_MAX, 0UL,       2UL,       0UL, CU, 0 );
  T( cpy, A0,        A3,        ULONG_MAX, 0UL, ULONG_MAX>>1, 0 );

  /* The price is max( 10, n/250 ), on top of 2 to get there and 2 to
     leave.  One unit less than it is not enough. */
  ulong const sizes[ 6 ] = { 1UL, 2499UL, 2500UL, 2749UL, 2750UL, 8000UL };
  for( ulong i=0UL; i<6UL; i++ ) {
    ulong n = sizes[ i ], price = fd_ulong_max( 10UL, n/250UL );
    for( ulong k=0UL; k<4UL; k++ ) {
      ulong c = A2+8UL;
      T( ids[ k ], A0, A3, n, c, 2UL+price-1UL, 0 );
      T( ids[ k ], A0, A3, n, c, 2UL+price,     1 );
      T( ids[ k ], A0, A3, n, c, 2UL+price+1UL, 1 );
      T( ids[ k ], A0, A3, n, c, 2UL+price+2UL, 1 );
    }
  }
  T( cpy, A0, A0, 32UL, 0UL, 11UL, 0 ); /* the budget is looked at before the operands */

  /* The first write to an account, reads of it, a read-only account */
  T( set, A1, 1UL, 8UL,  0UL, CU, 0 );
  T( cpy, A1, A0,  32UL, 0UL, CU, 0 );
  T( cpy, A0, A1,  32UL, 0UL, CU, 1 );
  T( cmp, A0, A3,  32UL, A1,  CU, 0 );
  T( set, A3, 1UL, 8UL,  0UL, CU, 0 );
  T( cmp, A0, A1,  32UL, A3,  CU, 0 );

  /* Across the end of an account: into the next one, into the room to
     grow, into nothing */
  T( cpy, A0+E-16UL, A3, 32UL, 0UL, CU, 0 );
  T( cpy, A2, A0+E-16UL, 32UL, 0UL, CU, 0 );
  T( cpy, A0+E-32UL, A3, 32UL, 0UL, CU, 1 );
  T( set, I+32UL, 1UL,   64UL, 0UL, CU, 0 );
  T( set, A2+E-16UL, 1UL, 32UL, 0UL, CU, 0 );
  T( set, A2+E,      1UL, 32UL, 0UL, CU, 0 );
  T( cpy, A0, A2+E,       32UL, 0UL, CU, 0 );
  T( cpy, A0, A3+E-31UL,  32UL, 0UL, CU, 0 );

  /* Where the result of a comparison goes */
  for( ulong o=0UL; o<8UL; o++ ) T( cmp, A0, A3, 100UL, A2+o, CU, !( o&3UL ) );
  T( cmp, A0, A3, 100UL, A0+E-4UL, CU, 1 );
  T( cmp, A0, A3, 100UL, A0+E-2UL, CU, 0 );
  T( cmp, A0, A0, 100UL, A0,       CU, 1 ); /* over what was compared */
  for( ulong seed=2UL; seed<200UL; seed++ ) mem_check( instr_ctx, seed, cmp, A0+seed, A3+seed/2UL, 9UL*seed, A2, CU, 1 );
# undef T

  /* Operands at and around the ends of everything */
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 42U, 0UL ) );
  ulong const ends[ 12 ] = { I, A0, A1, A2, A2+E, A3, A3+E, S, S+FD_VM_STACK_MAX, H, H+FD_VM_HEAP_DEFAULT, 0UL };
  for( ulong i=0UL; i<20000UL; i++ ) {
    ulong v[ 3 ];
    for( ulong k=0UL; k<3UL; k++ ) {
      v[ k ] = ends[ fd_rng_ulong_roll( rng, 12UL ) ]+fd_rng_ulong_roll( rng, 200UL );
      if( fd_rng_uint_roll( rng, 3U ) ) v[ k ] = ( k==1UL ? A3 : fd_rng_uint_roll( rng, 2U ) ? A0 : A2 )+4UL*fd_rng_ulong_roll( rng, MEM_ACCT_SZ/4UL );
      else                              v[ k ] -= fd_rng_ulong_roll( rng, 200UL );
    }
    ulong n = fd_rng_uint_roll( rng, 8U ) ? fd_rng_ulong_roll( rng, 300UL ) : fd_rng_ulong_roll( rng, 9000UL );
    ulong u = fd_rng_uint_roll( rng, 8U ) ? CU : fd_rng_ulong_roll( rng, 50UL );
    mem_check( instr_ctx, i, ids[ fd_rng_uint_roll( rng, 4U ) ], v[ 0 ], v[ 1 ], n, v[ 2 ], u, -1 );
  }
  fd_rng_delete( fd_rng_leave( rng ) );
  FD_LOG_NOTICE(( "PASS: test_memory_syscalls" ));
}

/* 3. Zero-Stall 3-Tier Promotion (Tier-0 Interp -> Tier-1 Quick -> Tier-2 Full)
      and Adversarial Cold-Burst Stress Test (1,024 distinct cold contracts). */
static void
test_three_tier_promotion_and_cold_burst( fd_exec_instr_ctx_t * instr_ctx ) {
  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [1]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  FD_TEST( vm );

  ulong hot_prog[] = {
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 0UL, 1UL, 0, 0U  ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0UL, 0UL, 0, 42U ),
    fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U  ),
  };

  fd_progcache_rec_t hot_rec;
  make_rec( &hot_rec, 0x3001UL, 0x3UL, 30UL );

  /* Nothing is left to do for the compilers from the tests before, so
     what is counted from here on is of this program */
  int const            tiered = fd_vm_trjitt_mode() == FD_VM_TRJITT_MODE_TIERED;
  fd_vm_trjitt_stats_t st0;
  wait_compilers();
  fd_vm_trjitt_get_stats( &st0 );

  ulong init_regs[ FD_VM_REG_CNT ] = { 0UL, 100UL };
  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 1000UL,
                       (uchar const *)hot_prog, sizeof(hot_prog),
                       hot_prog, sizeof(hot_prog)/8UL, 0UL, sizeof(hot_prog),
                       0UL, NULL, FD_SBPF_V3, NULL, sha, NULL, 0U, NULL, 0, 0, init_regs ) );
  FD_TEST( fd_vm_exec_cached( vm, &hot_rec ) == FD_VM_SUCCESS );
  FD_TEST( vm->reg[0] == 142UL );

  if( tiered ) {
    /* A call that finds the queue locked does not ask for a compile, so
       call until it is there: first the quick one, then the full one,
       which takes 64 calls by default. */
    fd_vm_trjitt_stats_t st1;
    ulong calls = 1UL;
    ulong quick_at = 0UL, full_at = 0UL;
    for( ; calls<=2000UL && !full_at; calls++ ) {
      if( !quick_at || calls-quick_at>=70UL ) wait_compilers();
      fd_vm_trjitt_get_stats( &st1 );
      if( !quick_at && st1.quick_compiles>st0.quick_compiles ) {
        quick_at = calls;
        FD_TEST( st1.native_calls==st0.native_calls && st1.full_compiles==st0.full_compiles );
      }
      if( st1.tier2_promotions>st0.tier2_promotions ) { full_at = calls; break; }
      init_regs[1] = calls;
      FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 1000UL,
                           (uchar const *)hot_prog, sizeof(hot_prog),
                           hot_prog, sizeof(hot_prog)/8UL, 0UL, sizeof(hot_prog),
                           0UL, NULL, FD_SBPF_V3, NULL, sha, NULL, 0U, NULL, 0, 0, init_regs ) );
      FD_TEST( fd_vm_exec_cached( vm, &hot_rec ) == FD_VM_SUCCESS );
      FD_TEST( vm->reg[0] == calls + 42UL );
    }
    fd_vm_trjitt_get_stats( &st1 );
    FD_TEST( quick_at && full_at );
    FD_TEST( st1.quick_compiles  ==st0.quick_compiles  +1UL );
    FD_TEST( st1.full_compiles   ==st0.full_compiles   +1UL );
    FD_TEST( st1.tier2_promotions==st0.tier2_promotions+1UL );
    FD_TEST( st1.native_calls    ==st0.native_calls+full_at-quick_at ); /* every call since the quick one */

    /* Verify promoted Full native code still produces bit-exact results */
    init_regs[1] = 999UL;
    FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 1000UL,
                         (uchar const *)hot_prog, sizeof(hot_prog),
                         hot_prog, sizeof(hot_prog)/8UL, 0UL, sizeof(hot_prog),
                         0UL, NULL, FD_SBPF_V3, NULL, sha, NULL, 0U, NULL, 0, 0, init_regs ) );
    FD_TEST( fd_vm_exec_cached( vm, &hot_rec ) == FD_VM_SUCCESS );
    FD_TEST( vm->reg[0] == 1041UL );
  }

  /* Adversarial Cold-Burst Stress: 2,048 distinct large (8 KiB = 1,024-insn)
     never-before-seen contracts submitted back-to-back in a tight loop while
     background compilation workers and queue are completely saturated.
     Every single call must execute with 0.00 ms compile stall! */
  ulong * large_prog = (ulong *)malloc( 1024UL * sizeof(ulong) );
  FD_TEST( large_prog );
  for( ulong w = 0UL; w < 1023UL; w++ ) {
    large_prog[w] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0UL, 0UL, 0, 1U );
  }
  large_prog[1023] = fd_vm_instr( FD_SBPF_OP_EXIT, 0UL, 0UL, 0, 0U );

  long max_call_ns     = 0L;
  long max_call_cpu_ns = 0L;
  long sum_call_ns     = 0L;
  long samples[ 2048 ];
  for( uint i = 0U; i < 2048U; i++ ) {
    /* Mutate multiple spaced instruction words so every contract is unique */
    large_prog[0]   = fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0UL, 0UL, 0, i + 1U );
    large_prog[512] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0UL, 0UL, 0, (i & 7U) + 1U );
    fd_progcache_rec_t cold_rec;
    make_rec( &cold_rec, 0x900000UL + (ulong)i, 0x99UL, 100UL + (ulong)i );

    init_regs[1] = 10UL;
    FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 5000UL,
                         (uchar const *)large_prog, 1024UL * sizeof(ulong),
                         large_prog, 1024UL, 0UL, 1024UL * sizeof(ulong),
                         0UL, NULL, FD_SBPF_V3, NULL, sha, NULL, 0U, NULL, 0, 0, init_regs ) );
    long c0 = thread_cpu_ns();
    long t0 = fd_log_wallclock();
    int err = fd_vm_exec_cached( vm, &cold_rec );
    long dt = fd_log_wallclock() - t0;
    max_call_cpu_ns = fd_long_max( max_call_cpu_ns, thread_cpu_ns() - c0 );
    FD_TEST( err == FD_VM_SUCCESS );
    ulong expected_r0 = (ulong)(i + 1U) + 1021UL + (ulong)((i & 7U) + 1U);
    FD_TEST( vm->reg[0] == expected_r0 );
    samples[i] = dt;
    if( dt > max_call_ns ) max_call_ns = dt;
    sum_call_ns += dt;
  }
  free( large_prog );

  /* Compute p50 and p99 via simple insertion sort on 2048 samples */
  for( uint i = 1U; i < 2048U; i++ ) {
    long v = samples[i];
    uint j = i;
    while( j > 0U && samples[j - 1U] > v ) {
      samples[j] = samples[j - 1U];
      j--;
    }
    samples[j] = v;
  }

  fd_vm_trjitt_stats_t st_end;
  fd_vm_trjitt_get_stats( &st_end );
  FD_LOG_NOTICE(( "PASS: cold_burst_2048x8KiB mode=%d workers=%u sum=%.3f ms p50=%.3f ms p99=%.3f ms max_single=%.3f ms max_single_cpu=%.3f ms max_enqueue_stall=%.3f ms drops=%lu",
                  st_end.mode, st_end.bg_workers,
                  (double)sum_call_ns / 1e6,
                  (double)samples[ 1024 ] / 1e6,
                  (double)samples[ 2027 ] / 1e6,
                  (double)max_call_ns / 1e6,
                  (double)max_call_cpu_ns / 1e6,
                  (double)st_end.max_exec_stall_ns / 1e6,
                  st_end.queue_drops ));
  if( fd_vm_trjitt_mode() == FD_VM_TRJITT_MODE_TIERED ) {
    /* No call compiles (CPU time), and calls do not wait for a compile
       (wall time, where single calls can lose the CPU for longer) */
    FD_TEST( max_call_cpu_ns < 2000000L );
    FD_TEST( samples[ 1024 ] < 2000000L );
  }
}

struct churn_arg {
  fd_exec_instr_ctx_t * instr_ctx;
  ulong const *         prog;
  ulong                 prog_sz;
  fd_progcache_rec_t *  rec;
  ulong                 seed;
};

static void *
churn_thread_fn( void * _arg ) {
  struct churn_arg * a = (struct churn_arg *)_arg;
  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [1]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  FD_TEST( vm );
  ulong regs[ FD_VM_REG_CNT ] = { 0UL, a->seed };
  FD_TEST( fd_vm_init( vm, a->instr_ctx, FD_VM_HEAP_DEFAULT, 1000UL,
                       (uchar const *)a->prog, a->prog_sz,
                       (ulong *)a->prog, a->prog_sz / 8UL, 0UL, a->prog_sz,
                       0UL, NULL, FD_SBPF_V3, NULL, sha, NULL, 0U, NULL, 0, 0, regs ) );
  FD_TEST( fd_vm_exec_cached( vm, a->rec ) == FD_VM_SUCCESS );
  FD_TEST( vm->reg[0] == a->seed + 77UL );
  return NULL;
}

/* 4. Hardening Audit Regression Tests (P0.3 RCU Reader Lifetime, P0.4 Full
      SHA-256 Code+Relocation Identity, P1.2 Thread-Churn TLS Scratch
      Recycling, and P1.3 Bounded 8,192-Entry Clock Eviction). */
static void
test_hardening_hash_churn_and_clock_eviction( fd_exec_instr_ctx_t * instr_ctx ) {
  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [1]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  FD_TEST( vm );

  /* A. P0.4: 256-word program mutated ONLY at interior index 37 (between old
     16-sample stride points 0, 16, 32, 48...) at identical address & length! */
  ulong deep_prog[ 256 ];
  for( ulong i = 0UL; i < 255UL; i++ ) {
    deep_prog[i] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0UL, 0UL, 0, 1U );
  }
  deep_prog[255] = fd_vm_instr( FD_SBPF_OP_EXIT, 0UL, 0UL, 0, 0U );

  ulong regs[ FD_VM_REG_CNT ] = {0};
  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 2000UL,
                       (uchar const *)deep_prog, sizeof(deep_prog),
                       deep_prog, 256UL, 0UL, sizeof(deep_prog),
                       0UL, NULL, FD_SBPF_V3, NULL, sha, NULL, 0U, NULL, 0, 0, regs ) );
  FD_TEST( fd_vm_exec_notrace( vm ) == FD_VM_SUCCESS );
  FD_TEST( vm->reg[0] == 255UL );
  wait_compilers();
  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 2000UL,
                       (uchar const *)deep_prog, sizeof(deep_prog),
                       deep_prog, 256UL, 0UL, sizeof(deep_prog),
                       0UL, NULL, FD_SBPF_V3, NULL, sha, NULL, 0U, NULL, 0, 0, regs ) );
  FD_TEST( fd_vm_exec_notrace( vm ) == FD_VM_SUCCESS );
  FD_TEST( vm->reg[0] == 255UL );

  /* Mutate ONLY interior index 37 (+100 instead of +1) in-place! */
  deep_prog[37] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0UL, 0UL, 0, 100U );
  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 2000UL,
                       (uchar const *)deep_prog, sizeof(deep_prog),
                       deep_prog, 256UL, 0UL, sizeof(deep_prog),
                       0UL, NULL, FD_SBPF_V3, NULL, sha, NULL, 0U, NULL, 0, 0, regs ) );
  FD_TEST( fd_vm_exec_notrace( vm ) == FD_VM_SUCCESS );
  FD_TEST( vm->reg[0] == 354UL );

  /* B. P1.2: 64 ephemeral pthread spawn/join cycles verifying TLS & scratch recycling */
  ulong churn_prog[] = {
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 0UL, 1UL, 0, 0U  ),
    fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0UL, 0UL, 0, 77U ),
    fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U  ),
  };
  fd_progcache_rec_t churn_rec;
  make_rec( &churn_rec, 0x7777UL, 0x7UL, 70UL );
  regs[1] = 1UL;
  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 1000UL,
                       (uchar const *)churn_prog, sizeof(churn_prog),
                       churn_prog, 3UL, 0UL, sizeof(churn_prog),
                       0UL, NULL, FD_SBPF_V3, NULL, sha, NULL, 0U, NULL, 0, 0, regs ) );
  FD_TEST( fd_vm_exec_cached( vm, &churn_rec ) == FD_VM_SUCCESS );
  wait_compilers();

  for( ulong t = 0UL; t < 64UL; t++ ) {
    pthread_t th;
    struct churn_arg carg = { instr_ctx, churn_prog, sizeof(churn_prog), &churn_rec, t * 13UL };
    FD_TEST( pthread_create( &th, NULL, churn_thread_fn, &carg ) == 0 );
    FD_TEST( pthread_join( th, NULL ) == 0 );
  }
  fd_vm_trjitt_stats_t st_churn;
  fd_vm_trjitt_get_stats( &st_churn );
  if( fd_vm_trjitt_mode() != FD_VM_TRJITT_MODE_INTERP ) {
    FD_TEST( st_churn.tls_recycled >= 60UL );
  }

  /* C. P1.3: Overflow 8,192-slot table with 8,500 distinct contracts and verify
     Clock eviction reclaims cold entries so contract #8,500 still JIT-compiles! */
  wait_compilers();
  for( uint k = 0U; k < 8500U; k++ ) {
    ulong ev_prog[3] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0UL, 0UL, 0, 10000U + k ),
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0UL, 1UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U ),
    };
    fd_progcache_rec_t ev_rec;
    make_rec( &ev_rec, 0xE00000UL + (ulong)k, 0xEEUL, 500UL + (ulong)k );
    ev_rec.data_gaddr = 0x100000UL + (ulong)k * 64UL;
    regs[1] = 5UL;
    FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 1000UL,
                         (uchar const *)ev_prog, sizeof(ev_prog),
                         ev_prog, 3UL, 0UL, sizeof(ev_prog),
                         0UL, NULL, FD_SBPF_V3, NULL, sha, NULL, 0U, NULL, 0, 0, regs ) );
    FD_TEST( fd_vm_exec_cached( vm, &ev_rec ) == FD_VM_SUCCESS );
    FD_TEST( vm->reg[0] == (ulong)(10000U + k) + 5UL );
    if( (k & 1023U) == 1023U ) wait_compilers();
  }
  wait_compilers();
  fd_vm_trjitt_stats_t st_ev;
  fd_vm_trjitt_get_stats( &st_ev );
  if( fd_vm_trjitt_mode() != FD_VM_TRJITT_MODE_INTERP ) {
    FD_TEST( st_ev.evictions > 0UL );
  }
  FD_LOG_NOTICE(( "PASS: test_hardening_hash_churn_and_clock_eviction (tls_recycled=%lu evictions=%lu)",
                  st_ev.tls_recycled, st_ev.evictions ));
}

/* 6. The fee payer's balance (../runtime/fd_exec_payer.h).  Programs load,
   store and make memory syscalls around the 8 bytes that have it, in the
   first input region or a later one.  One that says it has not seen the
   balance has to do the same on another one. */

#define PAY_PROG_MAX (128UL)
#define PAY_LAM      (72UL)  /* where a header has the lamports */
#define PAY_HDR      (96UL)
#define PAY_DATA     (200UL)

struct pay_world {
  uchar                   hdr [ 2 ][ PAY_HDR  ] __attribute__((aligned(16)));
  uchar                   data[ 2 ][ PAY_DATA ] __attribute__((aligned(16)));
  uchar                   touched[ 2 ];
  fd_acc_t                acc    [ 2 ];
  fd_vm_acc_region_meta_t metas  [ 2 ];
  fd_vm_input_region_t    regions[ 4 ];
};
typedef struct pay_world pay_world_t;

static ulong const pay_at[ 4 ] = { 0UL, PAY_HDR, 1024UL, 1024UL+PAY_HDR };

static void
pay_world_init( pay_world_t * w,
                ulong         payer,
                ulong         lamports ) {
  memset( w, 0, sizeof(pay_world_t) );
  for( ulong a=0UL; a<2UL; a++ ) {
    for( ulong i=0UL; i<PAY_HDR;  i++ ) w->hdr [ a ][ i ] = (uchar)( fd_ulong_hash( i+(a<<32)      )>>9 );
    for( ulong i=0UL; i<PAY_DATA; i++ ) w->data[ a ][ i ] = (uchar)( fd_ulong_hash( i+(a<<32)+999UL )>>9 );
    ulong lam = a==payer ? lamports : 77UL;
    FD_STORE( ulong, w->hdr[ a ]+PAY_LAM, lam );
    w->touched[ a ] = 1;
    w->acc    [ a ] = (fd_acc_t){ .lamports = lam, .data = w->data[ a ], .data_len = PAY_DATA };
    w->metas  [ a ] = (fd_vm_acc_region_meta_t){ .region_idx = (uint)( 2UL*a ), .acc = &w->acc[ a ], .touched = &w->touched[ a ],
                                                 .vm_lamports_addr = FD_VM_MEM_MAP_INPUT_REGION_START+pay_at[ 2UL*a ]+PAY_LAM };
    w->regions[ 2UL*a     ] = (fd_vm_input_region_t){ .vaddr_offset = pay_at[ 2UL*a     ], .haddr = (ulong)w->hdr [ a ], .region_sz = (uint)PAY_HDR,  .address_space_reserved = PAY_HDR,  .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX };
    w->regions[ 2UL*a+1UL ] = (fd_vm_input_region_t){ .vaddr_offset = pay_at[ 2UL*a+1UL ], .haddr = (ulong)w->data[ a ], .region_sz = (uint)PAY_DATA, .address_space_reserved = PAY_DATA, .is_writable = 1U, .acc_region_meta_idx = a };
  }
}

/* An offset in the input region for sz bytes that lie in one region,
   mostly around the lamports of an account */
static ulong
pay_addr( fd_rng_t * rng,
          ulong      sz ) {
  ulong r   = fd_rng_ulong_roll( rng, 4UL );
  ulong len = r&1UL ? PAY_DATA : PAY_HDR;
  if( !(r&1UL) && fd_rng_uint_roll( rng, 3U ) ) {
    ulong lo = fd_ulong_sat_sub( PAY_LAM, sz+2UL );
    return pay_at[ r ]+fd_ulong_min( lo+fd_rng_ulong_roll( rng, PAY_LAM+11UL-lo ), len-sz );
  }
  return pay_at[ r ]+fd_rng_ulong_roll( rng, len-sz+1UL );
}

/* touch[ 0 ] and touch[ 1 ] are set if the program itself, or a syscall
   for it, touches the lamports of account payer */
static ulong
pay_prog( fd_rng_t * rng,
          ulong *    p,
          ulong      payer,
          int        touch[ 2 ] ) {
  static uchar const ldx[ 4 ] = { FD_SBPF_OP_LDXB, FD_SBPF_OP_LDXH, FD_SBPF_OP_LDXW, FD_SBPF_OP_LDXDW };
  static uchar const stx[ 4 ] = { FD_SBPF_OP_STXB, FD_SBPF_OP_STXH, FD_SBPF_OP_STXW, FD_SBPF_OP_STXDW };
  ulong lam = pay_at[ 2UL*payer ]+PAY_LAM;
  ulong n   = 0UL;
  touch[ 0 ] = touch[ 1 ] = 0;
# define I( op, d, s, o, i ) p[ n++ ] = fd_vm_instr( (op), (d), (s), (short)(o), (uint)(i) )
# define HIT( at, sz ) ( (at)<lam+8UL && lam<(at)+(sz) )
  I( FD_SBPF_OP_MOV64_IMM, 6UL, 0UL, 0, 4U  );
  I( FD_SBPF_OP_LSH64_IMM, 6UL, 0UL, 0, 32U );
  I( FD_SBPF_OP_MOV64_IMM, 9UL, 0UL, 0, 1U  ); /* r9 depends on everything loaded */
  ulong ops = 1UL+fd_rng_ulong_roll( rng, 6UL );
  for( ulong k=0UL; k<ops; k++ ) {
    uint kind = fd_rng_uint_roll( rng, 4U );
    if( kind<3U ) {
      ulong w  = fd_rng_ulong_roll( rng, 4UL );
      ulong at = pay_addr( rng, 1UL<<w );
      touch[ 0 ] |= HIT( at, 1UL<<w );
      I( FD_SBPF_OP_MOV64_REG, 7UL, 6UL, 0, 0U );
      I( FD_SBPF_OP_ADD64_IMM, 7UL, 0UL, 0, at );
      if( kind ) {
        I( ldx[ w ],             1UL, 7UL, 0, 0U );
        I( FD_SBPF_OP_ADD64_REG, 9UL, 9UL, 0, 0U );
        I( FD_SBPF_OP_ADD64_REG, 9UL, 1UL, 0, 0U );
      } else {
        I( stx[ w ],             7UL, 9UL, 0, 0U );
      }
    } else {
      uint  which = fd_rng_uint_roll( rng, 3U ); /* sol_memset_ to, sol_memmove_ to, sol_memmove_ from */
      ulong sz    = 1UL+fd_rng_ulong_roll( rng, 40UL );
      ulong at    = pay_addr( rng, sz );
      touch[ 1 ] |= HIT( at, sz );
      I( FD_SBPF_OP_MOV64_REG, 1UL, which==2U ? 10UL : 6UL, 0, 0U );
      I( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL, 0, which==2U ? (uint)-64 : (uint)at );
      if( !which ) I( FD_SBPF_OP_MOV64_IMM, 2UL, 0UL, 0, 0xA5U );
      else {
        I( FD_SBPF_OP_MOV64_REG, 2UL, which==2U ? 6UL : 10UL, 0, 0U );
        I( FD_SBPF_OP_ADD64_IMM, 2UL, 0UL, 0, which==2U ? (uint)at : (uint)-64 );
      }
      I( FD_SBPF_OP_MOV64_IMM, 3UL, 0UL, 0, sz );
      I( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, which ? 0x434371f8U : 0x3770fb22U );
      I( FD_SBPF_OP_LDXDW,     1UL, 10UL, -64, 0U );
      I( FD_SBPF_OP_ADD64_REG, 9UL, 1UL, 0, 0U );
    }
  }
  I( FD_SBPF_OP_MOV64_REG, 0UL, 9UL, 0, 0U );
  I( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U );
# undef HIT
# undef I
  FD_TEST( n<=PAY_PROG_MAX );
  return n;
}

/* watch: 0 for an ordinary run, 1 to watch the payer, 2 to watch both balances */
static struct mem_result
pay_run( fd_exec_instr_ctx_t * instr_ctx,
         pay_world_t *         w,
         ulong const *         prog,
         ulong                 prog_cnt,
         ulong                 id,
         ulong                 payer,
         int                   watch,
         int                   show,
         fd_exec_payer_t *     p ) {
  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [1]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  fd_progcache_rec_t rec;
  make_rec( &rec, 0x990000UL+id, 0x9UL, 50UL );
  fd_txn_out_t * out = instr_ctx->txn_out;
  out->details.accounts_resize_delta = 0L;
  out->err.exec_err      = 0;
  out->err.exec_err_kind = FD_EXECUTOR_ERR_KIND_NONE;
  ulong regs[ FD_VM_REG_CNT ] = {0};
  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 100000UL, (uchar const *)prog, prog_cnt*8UL, prog, prog_cnt, 0UL, prog_cnt*8UL,
                       0UL, NULL, FD_SBPF_V3, NULL, sha, w->regions, 4U, w->metas, 0, 0, regs ) );
  struct mem_result r;
  if( watch ) {
    fd_exec_payer_begin( p, show );
    fd_exec_payer_watch( &w->acc[ payer ] );
    if( watch==2 ) fd_exec_payer_watch_extra( &w->acc[ 1UL-payer ], 1U );
    fd_exec_payer_vm_enter( p, vm );
  }
  r.err = fd_vm_exec_cached( vm, &rec );
  if( watch ) {
    fd_exec_payer_vm_leave( p );
    fd_exec_payer_end();
  }
  r.exec_err = out->err.exec_err;
  r.r0       = vm->reg[ 0 ];
  r.cu       = vm->cu;
  return r;
}

/* The same outcome, and the same memory but for the balance if skip */
static int
pay_same( struct mem_result const * a,
          pay_world_t const *       wa,
          struct mem_result const * b,
          pay_world_t const *       wb,
          ulong                     payer,
          int                       skip ) {
  if( a->err!=b->err || a->exec_err!=b->exec_err || a->r0!=b->r0 || a->cu!=b->cu || memcmp( wa->data, wb->data, sizeof(wa->data) ) ) return 0;
  for( ulong h=0UL; h<2UL; h++ ) for( ulong i=0UL; i<PAY_HDR; i++ ) {
    if( skip && h==payer && i>=PAY_LAM && i<PAY_LAM+8UL ) continue;
    if( wa->hdr[ h ][ i ]!=wb->hdr[ h ][ i ] ) return 0;
  }
  return 1;
}

/* Reading the first balance shifts the second header in the native
   table.  Exercise both orders, with and without reading the second
   balance.  A final store and load use the data row after both headers. */
static void
test_balance_joins( fd_exec_instr_ctx_t * instr_ctx ) {
  static pay_world_t w[ 2 ];
  for( ulong first=0UL; first<2UL; first++ ) for( ulong both=0UL; both<2UL; both++ ) {
    ulong id = 500UL+2UL*first+both;
    ulong a  = pay_at[ 2UL*first ]+PAY_LAM;
    ulong b  = pay_at[ 2UL*(1UL-first) ]+PAY_LAM;
    ulong prog[] = {
      fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 6UL, 0UL, 0, 4U ),
      fd_vm_instr( FD_SBPF_OP_LSH64_IMM, 6UL, 0UL, 0, 32U ),
      fd_vm_instr( FD_SBPF_OP_LDXDW, 1UL, 6UL, (short)(a-1UL), 0U ),
      fd_vm_instr( FD_SBPF_OP_LDXDW, 2UL, 6UL, (short)(both ? b+1UL : b+8UL), 0U ),
      fd_vm_instr( FD_SBPF_OP_ADD64_REG, 1UL, 2UL, 0, 0U ),
      fd_vm_instr( FD_SBPF_OP_STXDW, 6UL, 1UL, (short)pay_at[ 3 ], 0U ),
      fd_vm_instr( FD_SBPF_OP_LDXDW, 0UL, 6UL, (short)pay_at[ 3 ], 0U ),
      fd_vm_instr( FD_SBPF_OP_EXIT, 0UL, 0UL, 0, 0U )
    };
    ulong n = sizeof(prog)/sizeof(prog[ 0 ]);
    ulong since;
    for( ulong k=0UL; warming( &since, k ); k++ ) {
      pay_world_init( w, 0UL, 1234UL );
      pay_run( instr_ctx, w, prog, n, id, 0UL, 0, 0, NULL );
    }
    pay_world_init( w,   0UL, 1234UL );
    pay_world_init( w+1, 0UL, 1234UL );
    struct mem_result want = pay_run( instr_ctx, w, prog, n, id, 0UL, 0, 0, NULL );
    fd_exec_payer_t p[ 1 ];
    ulong owned = fd_accdb_own_cnt;
    struct mem_result got = pay_run( instr_ctx, w+1, prog, n, id, 0UL, 2, 0, p );
    FD_TEST( fd_accdb_own_cnt==owned && want.err==FD_VM_SUCCESS );
    FD_TEST( p->extra_cnt==1UL );
    if( p->fault ) { /* old library without load resumption */
      FD_TEST( got.err==FD_VM_ERR_EBPF_ACCESS_VIOLATION );
      continue;
    }
    FD_TEST( p->fault_mask==(both ? 3U : 1U<<first) );
    FD_TEST( pay_same( &want, w, &got, w+1, 0UL, 0 ) );
  }
}

static void
test_payer( fd_exec_instr_ctx_t * instr_ctx ) {
  static pay_world_t w[ 4 ];
  static fd_instr_info_t instr[ 1 ];
  __typeof__(instr_ctx->instr) was = instr_ctx->instr;
  instr->acct_cnt  = 2;
  instr_ctx->instr = instr;
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 77U, 0UL ) );
  int   jit = fd_vm_trjitt_mode()!=FD_VM_TRJITT_MODE_INTERP;
  ulong unseen = 0UL, fault = 0UL, syscall = 0UL;
  for( ulong id=0UL; id<400UL; id++ ) {
    ulong prog[ PAY_PROG_MAX ];
    int   touch[ 2 ];
    ulong payer = id&1UL;
    ulong cnt   = pay_prog( rng, prog, payer, touch );
    ulong lam   = fd_rng_ulong( rng );
    fd_exec_payer_t p[ 1 ];

    /* Until there is native code */
    pay_world_init( &w[ 0 ], payer, lam );
    struct mem_result want = pay_run( instr_ctx, &w[ 0 ], prog, cnt, id, payer, 0, 0, NULL );
    FD_TEST( want.err==FD_VM_SUCCESS );
    if( !jit ) continue;
    ulong since;
    for( ulong try=0UL; warming( &since, try ); try++ ) {
      pay_world_init( &w[ 3 ], payer, lam );
      pay_run( instr_ctx, &w[ 3 ], prog, cnt, id, payer, 0, 0, NULL );
    }
    fd_vm_trjitt_stats_t st0, st1;
    fd_vm_trjitt_get_stats( &st0 );

    pay_world_init( &w[ 1 ], payer, lam );
    struct mem_result got = pay_run( instr_ctx, &w[ 1 ], prog, cnt, id, payer, 1, 0, p );
    FD_TEST( ( p->fault_mask==(uint)touch[ 0 ] || ( p->fault_mask==1U && touch[ 1 ] ) ) && p->start==lam ); /* native code may answer a syscall */
    if( touch[ 0 ] && p->fault ) { /* a library that cannot take up a load again */
      FD_TEST( got.err==FD_VM_ERR_EBPF_ACCESS_VIOLATION );
      fault++;
    } else if( touch[ 0 ] ) {
      FD_TEST( pay_same( &want, &w[ 0 ], &got, &w[ 1 ], payer, 0 ) );
      FD_TEST( p->least==lam && p->most==lam && ( p->seen & FD_EXEC_PAYER_SEEN_PROGRAM ) );
      fault++;
    } else {
      FD_TEST( pay_same( &want, &w[ 0 ], &got, &w[ 1 ], payer, 0 ) );
      FD_TEST( !!p->seen==touch[ 1 ] );
      if( touch[ 1 ] ) {
        FD_TEST( p->least==lam && p->most==lam );
        syscall++;
      } else {
        FD_TEST( !p->least && p->most==ULONG_MAX );
        pay_world_init( &w[ 2 ], payer, fd_rng_ulong( rng ) );
        struct mem_result other = pay_run( instr_ctx, &w[ 2 ], prog, cnt, id, payer, 0, 0, NULL );
        FD_TEST( pay_same( &got, &w[ 1 ], &other, &w[ 2 ], payer, 1 ) );
        unseen++;
      }
    }

    /* And once more with the balance shown */
    pay_world_init( &w[ 3 ], payer, lam );
    got = pay_run( instr_ctx, &w[ 3 ], prog, cnt, id, payer, 1, 1, p );
    FD_TEST( !p->fault && p->least==lam && p->most==lam && ( p->seen & FD_EXEC_PAYER_SEEN_PROGRAM ) );
    FD_TEST( pay_same( &want, &w[ 0 ], &got, &w[ 3 ], payer, 0 ) );
    fd_vm_trjitt_get_stats( &st1 );
    FD_TEST( st1.native_calls-st0.native_calls>=2UL );
  }
  if( jit ) {
    FD_TEST( unseen>50UL && fault>50UL && syscall>20UL );
    test_balance_joins( instr_ctx );
  }
  fd_rng_delete( fd_rng_leave( rng ) );
  instr_ctx->instr = was;
  FD_LOG_NOTICE(( "PASS: test_payer: %lu programs that do not see the balance, %lu that touch it, %lu whose syscalls do", unseen, fault, syscall ));
}

/* What a system call other than those above reads or writes, at every
   place: the balance is seen if and only if the access touches it, and
   of an account's data the chunks that were read are noted. */
static void
test_payer_access( fd_exec_instr_ctx_t * instr_ctx ) {
  static pay_world_t     w[ 1 ];
  static fd_instr_info_t instr[ 1 ];
  static fd_exec_payer_t p[ 1 ];
  static ulong const     sizes[ 4 ] = { 1UL, 8UL, 32UL, 77UL };
  __typeof__(instr_ctx->instr) was = instr_ctx->instr;
  instr->acct_cnt = 2;
  instr->accounts[ 1 ].index_in_transaction = 1;
  instr_ctx->instr = instr;
  ulong prog[ 1 ] = { fd_vm_instr( FD_SBPF_OP_EXIT, 0UL, 0UL, 0, 0U ) };
  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  ulong hits = 0UL;
  for( ulong payer=0UL; payer<2UL; payer++ ) for( ulong r=0UL; r<4UL; r++ ) for( ulong k=0UL; k<4UL; k++ ) for( int write=0; write<2; write++ ) {
    ulong sz  = sizes[ k ];
    ulong len = r&1UL ? PAY_DATA : PAY_HDR;
    for( ulong off=0UL; off+sz<=len; off++ ) {
      pay_world_init( w, payer, 123456789UL );
      fd_vm_t _vm[1]; fd_vm_t * vm = fd_vm_join( fd_vm_new( _vm ) );
      ulong regs[ FD_VM_REG_CNT ] = {0};
      FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 100000UL, (uchar const *)prog, 8UL, prog, 1UL, 0UL, 8UL,
                           0UL, NULL, FD_SBPF_V3, NULL, sha, w->regions, 4U, w->metas, 0, 0, regs ) );
      fd_acc_t * accs[ 2 ] = { &w->acc[ 0 ], &w->acc[ 1 ] };
      for( ulong a=0UL; a<2UL; a++ ) { w->acc[ a ].prior_data = w->data[ a ]; w->acc[ a ].prior_data_len = PAY_DATA; }
      fd_exec_payer_begin( p, 0 );
      fd_exec_payer_track_init( p, 2UL, accs );
      fd_exec_payer_watch( &w->acc[ payer ] );
      fd_exec_payer_vm_enter( p, vm );
      ulong haddr = fd_vm_mem_haddr( vm, FD_VM_MEM_MAP_INPUT_REGION_START+pay_at[ r ]+off, sz, vm->region_haddr, write ? vm->region_st_sz : vm->region_ld_sz, (uchar)write, 0UL );
      FD_TEST( haddr==w->regions[ r ].haddr+off );
      int hit = r==2UL*payer && off<PAY_LAM+8UL && PAY_LAM<off+sz;
      FD_TEST( p->seen==( hit ? FD_EXEC_PAYER_SEEN_SYSCALL : 0 ) );
      FD_TEST( ( p->least==p->most )==hit );
      for( ulong a=0UL; a<2UL; a++ ) {
        ulong want = r==2UL*a+1UL && !write ? fd_wavestate_chunk_range_mask( off, sz, fd_wavestate_chunk_shift( PAY_DATA ) ) : 0UL;
        FD_TEST( p->track[ a ].read_chunks==want );
      }
      fd_exec_payer_vm_leave( p );
      fd_exec_payer_end();
      hits += (ulong)hit;
    }
  }
  FD_TEST( hits );
  instr->accounts[ 1 ].index_in_transaction = 0;
  instr_ctx->instr = was;
  FD_LOG_NOTICE(( "PASS: test_payer_access (%lu accesses touch the balance)", hits ));
}

/* 6b. Progressive LAZY_READ prefix opening on read-only account.data
       (outer DeFi router loading token_account.mint [0..32) and/or
       token_account.owner [32..64) before CPI into SPL Token):
       verifies that loading [0..8) and [32..40) of a 165 B token account
       under fd_exec_payer_tls + LAZY_READ leaves lazy_opened==0,
       lazy_open_len==40, read_hi==40, and fd_exec_payer_data_room(acc, 64)
       unpoisoned, while a subsequent load at [64..72) traps and cancels
       the room; and verifies full 8x LDXDW [0..64) mint+owner sweep
       preserves [64..72) until the 9th step promotes to opaque. */
static void
test_lazy_read_progressive_prefix( fd_exec_instr_ctx_t * instr_ctx ) {
  if( fd_vm_trjitt_mode()==FD_VM_TRJITT_MODE_INTERP || !fd_vm_trjitt_lib_handle() ) return;

  __typeof__(instr_ctx->instr) saved_instr = instr_ctx->instr;
  static fd_instr_info_t instr[ 1 ];
  memset( instr, 0, sizeof(instr) );
  instr->acct_cnt  = 1;
  instr_ctx->instr = instr;

  uchar hdr  [  96 ] __attribute__((aligned(16)));
  uchar prior[ 165 ] __attribute__((aligned(16)));
  uchar data [ 165 ] __attribute__((aligned(16)));
  memset( hdr, 0, sizeof(hdr) );
  for( ulong i=0UL; i<sizeof(prior); i++ ) prior[ i ] = (uchar)( 0x20U + (i & 0x7FU) );
  ulong const tok_amount = 1000000UL;
  FD_STORE( ulong, prior + 64UL, tok_amount );
  memcpy( data, prior, sizeof(prior) );

  uchar touched = 0U;
  fd_acc_t acc;
  memset( &acc, 0, sizeof(acc) );
  acc.lamports       = 2039280UL;
  acc.prior_lamports = 2039280UL;
  acc.data           = data;
  acc.prior_data     = prior;
  acc.data_len       = sizeof(data);
  acc.prior_data_len = sizeof(prior);

  fd_vm_acc_region_meta_t meta[ 1 ] = {{
    .region_idx        = 0U,
    .original_data_len = sizeof(data),
    .acc               = &acc,
    .touched           = &touched,
    .vm_addr           = FD_VM_MEM_MAP_INPUT_REGION_START,
    .vm_lamports_addr  = FD_VM_MEM_MAP_INPUT_REGION_START + 72UL,
    .vm_data_addr      = FD_VM_MEM_MAP_INPUT_REGION_START + 96UL,
  }};
  fd_vm_input_region_t regions[ 2 ] = {
    { .vaddr_offset =  0UL, .haddr = (ulong)hdr,  .region_sz =  96U, .address_space_reserved =  96UL, .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX },
    { .vaddr_offset = 96UL, .haddr = (ulong)data, .region_sz = 165U, .address_space_reserved = 165UL, .is_writable = 0U, .acc_region_meta_idx = 0UL       },
  };

  ulong const prog_prefix[ 7 ] = {
    fd_vm_instr( FD_SBPF_OP_LDXDW,     3, 1,  0, 0 ), /* [0..8)  -> trap 1: open 8  */
    fd_vm_instr( FD_SBPF_OP_LDXDW,     4, 1, 32, 0 ), /* [32..40)-> trap 2: open 40 */
    fd_vm_instr( FD_SBPF_OP_LDXDW,     5, 1, 16, 0 ), /* [16..24)-> inside 40: 0 traps */
    fd_vm_instr( FD_SBPF_OP_MOV64_REG, 0, 3,  0, 0 ),
    fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 4,  0, 0 ),
    fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 5,  0, 0 ),
    fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0,  0, 0 ),
  };
  ulong const want_prefix = FD_LOAD( ulong, data +  0UL ) +
                            FD_LOAD( ulong, data + 32UL ) +
                            FD_LOAD( ulong, data + 16UL );

  ulong const prog_amount[ 2 ] = {
    fd_vm_instr( FD_SBPF_OP_LDXDW, 0, 1, 64, 0 ), /* [64..72) */
    fd_vm_instr( FD_SBPF_OP_EXIT,  0, 0,  0, 0 ),
  };

  ulong prog_mint_owner[ 18 ];
  ulong mo_n = 0UL;
  ulong want_mo = 0UL;
  prog_mint_owner[ mo_n++ ] = fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0 );
  for( ulong off=0UL; off<64UL; off+=8UL ) {
    prog_mint_owner[ mo_n++ ] = fd_vm_instr( FD_SBPF_OP_LDXDW,     3, 1, (short)off, 0 );
    prog_mint_owner[ mo_n++ ] = fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 3, 0,          0 );
    want_mo += FD_LOAD( ulong, data + off );
  }
  prog_mint_owner[ mo_n++ ] = fd_vm_instr( FD_SBPF_OP_EXIT, 0, 0, 0, 0 );

  fd_progcache_rec_t rec_prefix, rec_amount, rec_mo;
  make_rec( &rec_prefix, 0xCAFE1001UL, 0x101UL, 10UL );
  make_rec( &rec_amount, 0xCAFE1002UL, 0x102UL, 10UL );
  make_rec( &rec_mo,     0xCAFE1003UL, 0x103UL, 10UL );

  fd_sha256_t _sha[ 1 ]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [ 1 ]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  FD_TEST( sha && vm );

  /* Every watched run below has to be native */
  ulong const init_regs[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START + 96UL };
  struct { ulong const * text; ulong cnt; fd_progcache_rec_t * rec; ulong want; } const warm[ 3 ] = {
    { prog_prefix,     7UL,  &rec_prefix, want_prefix },
    { prog_amount,     2UL,  &rec_amount, tok_amount  },
    { prog_mint_owner, mo_n, &rec_mo,     want_mo     },
  };
  for( ulong i=0UL; i<3UL; i++ ) {
    ulong since;
    for( ulong try=0UL; warming( &since, try ); try++ ) {
      FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                           (uchar const *)warm[ i ].text, warm[ i ].cnt*8UL, warm[ i ].text, warm[ i ].cnt, 0UL, warm[ i ].cnt*8UL,
                           0UL, NULL, FD_SBPF_V3, NULL, sha, regions, 2U, meta, 0, 0, init_regs ) );
      FD_TEST( fd_vm_exec_cached( vm, warm[ i ].rec )==FD_VM_SUCCESS && vm->reg[ 0 ]==warm[ i ].want );
    }
  }

  fd_vm_trjitt_stats_t st0, st1;
  fd_vm_trjitt_get_stats( &st0 );

  /* Subtest 1: loads [0..8) and [32..40) (plus already-open [16..24)) leave
     lazy_opened==0, lazy_open_len==40, read_hi==40, and [64..72) unpoisoned;
     subsequent load at [64..72) traps and cancels the room. */
  fd_exec_payer_t p[ 1 ];
  fd_acc_t * accs[ 2 ] = { &acc, &acc };
  /* An aliased transaction must still report reads on the first track. */
  instr->accounts[ 0 ].index_in_transaction = 1U;
  fd_exec_payer_begin_mask( p, 0U );
  fd_exec_payer_track_init( p, 2UL, accs );
  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                       (uchar const *)prog_prefix, sizeof(prog_prefix), prog_prefix, 7UL, 0UL, sizeof(prog_prefix),
                       0UL, NULL, FD_SBPF_V3, NULL, sha, regions, 2U, meta, 0, 0, init_regs ) );
  fd_exec_payer_vm_enter( p, vm );
  FD_TEST( fd_vm_exec_cached( vm, &rec_prefix )==FD_VM_SUCCESS && vm->reg[ 0 ]==want_prefix );
  fd_exec_payer_vm_leave( p );

  FD_TEST( p->track[ 0 ].data_read_touched==1U );
  /* Library-dispatched Lazy and Compact conservatively mark the
     whole account in trjitt_exec_native_prog. The direct entry
     supports progressive loads. Check both contracts explicitly. */
  int opaque = fd_vm_trjitt_mode()==FD_VM_TRJITT_MODE_LAZY || fd_vm_trjitt_mode()==FD_VM_TRJITT_MODE_COMPACT;
  fd_exec_payer_data_room_t * room = fd_exec_payer_data_room( &acc, 64UL );
  if( opaque ) {
    FD_TEST( p->track[ 0 ].lazy_opened && p->track[ 0 ].read_chunks==~0UL && p->track[ 0 ].read_hi==ULONG_MAX );
    FD_TEST( !p->track[ 1 ].read_chunks && !room );
  } else {
    FD_TEST( p->track[ 0 ].lazy_opened==0U );
    FD_TEST( p->track[ 0 ].lazy_steps==2U );
    FD_TEST( p->track[ 0 ].lazy_open_len==40U && !p->track[ 1 ].read_chunks );
    FD_TEST( p->track[ 0 ].read_lo==0UL && p->track[ 0 ].read_hi==40UL );
    FD_TEST( fd_exec_payer_data_is_lazy( p, &acc )==1 );
    FD_TEST( fd_exec_payer_data_lazy_len( p, &acc, 165U )==40U );

    FD_TEST( room!=NULL && !room->seen && room->off==64U && room->start==tok_amount );
    fd_exec_payer_data_ask( &acc, 64UL, 250000UL );
    FD_TEST( !room->seen && room->least==250000UL && room->most==ULONG_MAX );
  }

  /* Now load [64..72): must trap LAZY_READ and cancel the room */
  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                       (uchar const *)prog_amount, sizeof(prog_amount), prog_amount, 2UL, 0UL, sizeof(prog_amount),
                       0UL, NULL, FD_SBPF_V3, NULL, sha, regions, 2U, meta, 0, 0, init_regs ) );
  fd_exec_payer_vm_enter( p, vm );
  FD_TEST( fd_vm_exec_cached( vm, &rec_amount )==FD_VM_SUCCESS && vm->reg[ 0 ]==tok_amount );
  fd_exec_payer_vm_leave( p );

  if( !opaque ) FD_TEST( p->track[ 0 ].lazy_open_len==72U && p->track[ 0 ].read_hi==72UL );
  if( !opaque ) FD_TEST( room->seen==1U && room->least==tok_amount && room->most==tok_amount );
  fd_exec_payer_end();

  instr->accounts[ 0 ].index_in_transaction = 0U;
  /* Subtest 2: full forward 8x LDXDW over mint [0..32) + owner [32..64) leaves
     amount [64..72) unpoisoned; 9th step at [64..72) promotes to opaque & cancels room. */
  fd_exec_payer_begin_mask( p, 0U );
  fd_exec_payer_track_init( p, 1UL, accs );
  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                       (uchar const *)prog_mint_owner, mo_n*8UL, prog_mint_owner, mo_n, 0UL, mo_n*8UL,
                       0UL, NULL, FD_SBPF_V3, NULL, sha, regions, 2U, meta, 0, 0, init_regs ) );
  fd_exec_payer_vm_enter( p, vm );
  FD_TEST( fd_vm_exec_cached( vm, &rec_mo )==FD_VM_SUCCESS && vm->reg[ 0 ]==want_mo );
  fd_exec_payer_vm_leave( p );

  room = fd_exec_payer_data_room( &acc, 64UL );
  if( opaque ) {
    FD_TEST( p->track[ 0 ].lazy_opened && p->track[ 0 ].read_chunks==~0UL && p->track[ 0 ].read_hi==ULONG_MAX );
    FD_TEST( !room );
  } else {
    FD_TEST( p->track[ 0 ].lazy_opened==0U );
    FD_TEST( p->track[ 0 ].lazy_steps==FD_EXEC_PAYER_LAZY_STEP_MAX );
    FD_TEST( p->track[ 0 ].lazy_open_len==64U && p->track[ 0 ].read_hi==64UL );
    FD_TEST( room!=NULL && !room->seen );
  }

  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                       (uchar const *)prog_amount, sizeof(prog_amount), prog_amount, 2UL, 0UL, sizeof(prog_amount),
                       0UL, NULL, FD_SBPF_V3, NULL, sha, regions, 2U, meta, 0, 0, init_regs ) );
  fd_exec_payer_vm_enter( p, vm );
  FD_TEST( fd_vm_exec_cached( vm, &rec_amount )==FD_VM_SUCCESS && vm->reg[ 0 ]==tok_amount );
  fd_exec_payer_vm_leave( p );

  FD_TEST( p->track[ 0 ].lazy_opened==1U && p->track[ 0 ].read_chunks==~0UL && p->track[ 0 ].read_hi==ULONG_MAX );
  if( !opaque ) FD_TEST( room->seen==1U && room->least==tok_amount && room->most==tok_amount );
  fd_exec_payer_end();

  fd_vm_trjitt_get_stats( &st1 );
  FD_TEST( st1.native_calls - st0.native_calls >= 4UL );

  instr_ctx->instr = saved_instr;
  FD_LOG_NOTICE(( "PASS: test_lazy_read_progressive_prefix (%s)", opaque ? "whole-account reads" : "progressive reads" ));
}

/* 6c. Accounts that an early run opens chunk by chunk (fd_exec_payer.h).
   Programs load and store around chunk ends of accounts of several sizes,
   with memory syscalls in between.  A run that is watched has to do what
   the interpreter does.  And whatever is in the chunks that it neither
   says it read nor stored to, it has to do the same, and store the same:
   that is what its result is taken for when others wrote there. */

#define OPN_ACCT_CNT (3UL)
#define OPN_PROG_MAX (256UL)
#define OPN_ROOM     (16384UL)
#define OPN_SZ_MAX   (40000UL)

static ulong const opn_off[ OPN_ACCT_CNT ] = { 64UL, 1UL<<17, 1UL<<18 };

struct opn_world {
  ulong                   sz[ OPN_ACCT_CNT ];
  uchar                   head[ 64 ] __attribute__((aligned(16)));
  uchar                   data [ OPN_ACCT_CNT ][ OPN_SZ_MAX+OPN_ROOM ] __attribute__((aligned(64)));
  uchar                   prior[ OPN_ACCT_CNT ][ OPN_SZ_MAX+OPN_ROOM ] __attribute__((aligned(64)));
  uchar                   touched[ OPN_ACCT_CNT ];
  fd_acc_t                acc[ OPN_ACCT_CNT ];
  fd_vm_acc_region_meta_t metas[ OPN_ACCT_CNT ];
  fd_vm_input_region_t    regions[ OPN_ACCT_CNT+1UL ];
};
typedef struct opn_world opn_world_t;

/* w->sz and w->prior are set */
static void
opn_world_init( opn_world_t * w,
                int           lazy ) {
  memset( w->head, 0x5A, sizeof(w->head) );
  w->regions[ 0 ] = (fd_vm_input_region_t){ .haddr = (ulong)w->head, .region_sz = 64U, .address_space_reserved = 64UL, .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX };
  for( ulong a=0UL; a<OPN_ACCT_CNT; a++ ) {
    ulong sz = w->sz[ a ];
    int   wr = a<2UL;
    lazy     = lazy && wr;
    memcpy( w->data[ a ], w->prior[ a ], sz );
    memset( w->data[ a ]+sz, 0, OPN_ROOM );
    fd_acc_t * acc = &w->acc[ a ];
    memset( acc, 0, sizeof(fd_acc_t) );
    acc->lamports       = acc->prior_lamports = 1000000UL;
    acc->prior_data     = w->prior[ a ];
    acc->data           = lazy ? w->prior[ a ] : w->data[ a ];
    acc->_own           = w->data[ a ];
    acc->_lazy          = lazy ? FD_ACCDB_LAZY_UNOWN : FD_ACCDB_LAZY_NONE;
    acc->data_len       = acc->prior_data_len = sz;
    acc->_dirty_shift   = !lazy ? 0U : sz>=32768UL ? 12U : fd_wavestate_chunk_shift( sz ); /* as fd_exec_early.c */
    w->touched[ a ]     = 0;
    w->metas  [ a ]     = (fd_vm_acc_region_meta_t){ .region_idx = (uint)a, .original_data_len = (uint)sz, .acc = acc, .touched = &w->touched[ a ] };
    w->regions[ a+1UL ] = (fd_vm_input_region_t){ .vaddr_offset = opn_off[ a ], .haddr = (ulong)acc->data, .region_sz = (uint)sz,
                                                  .address_space_reserved = a==1UL ? sz+10240UL : sz, .is_writable = (uchar)wr, .acc_region_meta_idx = a };
  }
}

/* An offset in the input region: mostly near the end of one of the first
   chunks or of one far behind, or near the end of an account */
static ulong
opn_addr( fd_rng_t *    rng,
          ulong const * sz,
          int           store ) {
  static ulong const chunk[ 8 ] = { 1UL, 2UL, 3UL, 4UL, 20UL, 21UL, 48UL, 63UL };
  ulong a  = fd_rng_ulong_roll( rng, store ? 2UL : OPN_ACCT_CNT );
  ulong cs = 1UL<<fd_wavestate_chunk_shift( sz[ a ] );
  ulong at = ( cs*chunk[ fd_rng_ulong_roll( rng, 8UL ) ] )%( sz[ a ]-40UL )+fd_rng_ulong_roll( rng, 20UL );
  if( !fd_rng_uint_roll( rng, 12U  ) ) at = sz[ a ]-60UL+fd_rng_ulong_roll( rng, 24UL );
  if( !fd_rng_uint_roll( rng, 150U ) ) at = sz[ a ]-10UL+fd_rng_ulong_roll( rng, 20UL );
  return opn_off[ a ]+fd_ulong_max( at, 28UL )-10UL;
}

static ulong
opn_prog( fd_rng_t *    rng,
          ulong const * sz,
          ulong *       p ) {
  static uchar const ldx[ 4 ] = { FD_SBPF_OP_LDXB, FD_SBPF_OP_LDXH, FD_SBPF_OP_LDXW, FD_SBPF_OP_LDXDW };
  static uchar const stx[ 4 ] = { FD_SBPF_OP_STXB, FD_SBPF_OP_STXH, FD_SBPF_OP_STXW, FD_SBPF_OP_STXDW };
  ulong n = 0UL;
# define I( op, d, s, o, i ) p[ n++ ] = fd_vm_instr( (op), (d), (s), (short)(o), (uint)(i) )
  I( FD_SBPF_OP_MOV64_IMM, 6UL, 0UL, 0, 4U  );
  I( FD_SBPF_OP_LSH64_IMM, 6UL, 0UL, 0, 32U );
  I( FD_SBPF_OP_MOV64_IMM, 9UL, 0UL, 0, 1U  ); /* r9 depends on everything loaded */
  ulong ops = 1UL+fd_rng_ulong_roll( rng, 12UL );
  int   sys = !fd_rng_uint_roll( rng, 2U );
  for( ulong k=0UL; k<ops; k++ ) {
    if( !sys || fd_rng_uint_roll( rng, 4U ) ) {
      ulong cnt = 1UL+fd_rng_ulong_roll( rng, 4UL );
      int   st  = fd_rng_uint_roll( rng, 200U ) ? 1 : 0;
      ulong at  = opn_addr( rng, sz, st );
      I( FD_SBPF_OP_MOV64_REG, 7UL, 6UL, 0, 0U );
      I( FD_SBPF_OP_ADD64_IMM, 7UL, 0UL, 0, at );
      for( ulong i=0UL; i<cnt; i++ ) {
        ulong w   = fd_rng_ulong_roll( rng, 4UL );
        long  off = (long)fd_rng_ulong_roll( rng, 20UL )-10L;
        if( fd_rng_uint_roll( rng, 2U ) ) {
          I( ldx[ w ],             1UL, 7UL, off, 0U );
          I( FD_SBPF_OP_ADD64_REG, 9UL, 9UL, 0,   0U );
          I( FD_SBPF_OP_ADD64_REG, 9UL, 1UL, 0,   0U );
        } else {
          I( FD_SBPF_OP_ADD64_IMM, 9UL, 0UL, 0, 1U+fd_rng_uint_roll( rng, 1000000U ) );
          I( stx[ w ],             7UL, 9UL, off, 0U );
        }
      }
    } else {
      uint  which = fd_rng_uint_roll( rng, 3U ); /* sol_memset_, sol_memmove_, sol_memcmp_ */
      ulong len   = 1UL+fd_rng_ulong_roll( rng, fd_rng_uint_roll( rng, 6U ) ? 60UL : 400UL );
      I( FD_SBPF_OP_MOV64_REG, 1UL, 6UL, 0, 0U );
      I( FD_SBPF_OP_ADD64_IMM, 1UL, 0UL, 0, opn_addr( rng, sz, which<2U ) );
      I( FD_SBPF_OP_MOV64_REG, 2UL, which ? 6UL : 9UL, 0, 0U );
      if( which ) I( FD_SBPF_OP_ADD64_IMM, 2UL, 0UL, 0, opn_addr( rng, sz, 0 ) );
      I( FD_SBPF_OP_MOV64_IMM, 3UL, 0UL, 0, len );
      I( FD_SBPF_OP_MOV64_REG, 4UL, 10UL, 0, 0U );
      I( FD_SBPF_OP_ADD64_IMM, 4UL, 0UL, 0, -8 );
      I( FD_SBPF_OP_CALL_IMM,  0UL, 0UL, 0, which==0U ? 0x3770fb22U : which==1U ? 0x434371f8U : 0x5fdcde31U );
      I( FD_SBPF_OP_LDXW,      1UL, 10UL, -8, 0U );
      I( FD_SBPF_OP_ADD64_REG, 9UL, 1UL, 0, 0U );
    }
  }
  I( FD_SBPF_OP_MOV64_REG, 0UL, 9UL, 0, 0U );
  I( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U );
# undef I
  FD_TEST( n<=OPN_PROG_MAX );
  return n;
}

/* p: watch the run, else NULL */
static struct mem_result
opn_run( fd_exec_instr_ctx_t * instr_ctx,
         opn_world_t *         w,
         ulong const *         prog,
         ulong                 prog_cnt,
         ulong                 id,
         int                   native,
         fd_exec_payer_t *     p ) {
  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [1]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  fd_progcache_rec_t rec;
  make_rec( &rec, 0xAB0000UL+id, 0xBUL, 40UL );
  fd_txn_out_t * out = instr_ctx->txn_out;
  out->details.accounts_resize_delta = 0L;
  out->err.exec_err      = 0;
  out->err.exec_err_kind = FD_EXECUTOR_ERR_KIND_NONE;
  ulong regs[ FD_VM_REG_CNT ] = {0};
  if( p ) {
    fd_acc_t * accs[ OPN_ACCT_CNT ] = { &w->acc[ 0 ], &w->acc[ 1 ], &w->acc[ 2 ] };
    fd_exec_payer_begin_mask( p, 0U );
    fd_exec_payer_track_init( p, OPN_ACCT_CNT, accs );
  }
  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 100000UL, (uchar const *)prog, prog_cnt*8UL, prog, prog_cnt, 0UL, prog_cnt*8UL,
                       0UL, NULL, FD_SBPF_V3, NULL, sha, w->regions, (uint)( OPN_ACCT_CNT+1UL ), w->metas, 0, 0, regs ) );
  if( p ) fd_exec_payer_vm_enter( p, vm );
  struct mem_result r;
  r.err = native ? fd_vm_exec_cached( vm, &rec ) : fd_vm_exec_notrace_interp( vm );
  if( p ) {
    fd_exec_payer_vm_leave( p );
    fd_exec_payer_end();
  }
  r.exec_err = out->err.exec_err;
  r.r0       = vm->reg[ 0 ];
  r.cu       = vm->cu;
  return r;
}

/* The chunks of an account that a run stored to, as fd_exec_early.c */
static ulong
opn_written( fd_acc_t const * acc ) {
  if( acc->data_len!=acc->prior_data_len ) return ~0UL;
  if( acc->data==acc->prior_data ) return 0UL;
  if( !acc->_dirty_shift ) return ~0UL;
  ulong mask = 0UL;
  for( ulong lo, hi=0UL; fd_accdb_acc_dirty_next( acc, &lo, &hi ); ) mask |= fd_wavestate_chunk_range_mask( lo, hi-lo, fd_wavestate_chunk_shift( acc->data_len ) );
  return mask;
}

/* Calls the program until it runs in native code: a call that finds the
   compiler busy does not ask for it */
static void
opn_warm( fd_exec_instr_ctx_t * instr_ctx,
          opn_world_t *         w,
          ulong const *         prog,
          ulong                 prog_cnt,
          ulong                 id ) {
  for( ulong k=0UL; k<50UL; k++ ) {
    fd_vm_trjitt_stats_t st0, st1;
    opn_world_init( w, 1 );
    fd_vm_trjitt_get_stats( &st0 );
    opn_run( instr_ctx, w, prog, prog_cnt, id, 1, NULL );
    fd_vm_trjitt_get_stats( &st1 );
    if( st1.native_calls!=st0.native_calls ) return;
    wait_compilers();
  }
  FD_LOG_ERR(( "program %lu does not get compiled", id ));
}

static int
opn_same( struct mem_result const * a,
          struct mem_result const * b ) {
  return a->err==b->err && a->exec_err==b->exec_err && a->cu==b->cu && ( a->err || a->r0==b->r0 );
}

static void
test_open_chunks( fd_exec_instr_ctx_t * instr_ctx ) {
  if( fd_vm_trjitt_mode()==FD_VM_TRJITT_MODE_INTERP || !fd_vm_trjitt_lib_handle() ) return;
  int whole = fd_vm_trjitt_mode()==FD_VM_TRJITT_MODE_LAZY || fd_vm_trjitt_mode()==FD_VM_TRJITT_MODE_COMPACT;
# define PROGS (1536UL)
# define BATCH (64UL)
  static ulong       prog[ PROGS ][ OPN_PROG_MAX ];
  static ulong       cnt [ PROGS ];
  static ulong       sz  [ PROGS ][ OPN_ACCT_CNT ];
  static opn_world_t w[ 3 ];
  static ulong const sizes[ 8 ] = { 513UL, 1024UL, 1700UL, 4096UL, 8192UL, 10240UL, 20001UL, OPN_SZ_MAX };
  static fd_instr_info_t instr[ 1 ];
  __typeof__(instr_ctx->instr) was = instr_ctx->instr;
  instr->acct_cnt  = (ushort)OPN_ACCT_CNT;
  instr_ctx->instr = instr;
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 78U, 0UL ) );

  /* A load and a store past the first 4096 bytes open one chunk, next to
     an open one too, and a store at a chunk's end does not open the next */
  {
    ulong * q = prog[ 0 ];
    ulong   n = 0UL;
    q[ n++ ] = fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 6, 0, 0, 4 );
    q[ n++ ] = fd_vm_instr( FD_SBPF_OP_LSH64_IMM, 6, 0, 0, 32 );
    q[ n++ ] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 6, 0, 0, (uint)opn_off[ 0 ]+6144U );
    q[ n++ ] = fd_vm_instr( FD_SBPF_OP_LDXDW,     0, 6, 0, 0 );      /* chunk 48 */
    q[ n++ ] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0, 0, 0, 1 );
    q[ n++ ] = fd_vm_instr( FD_SBPF_OP_STXDW,     6, 0, 0, 0 );
    q[ n++ ] = fd_vm_instr( FD_SBPF_OP_STXDW,     6, 0, 120, 0 );    /* its last 8 bytes */
    q[ n++ ] = fd_vm_instr( FD_SBPF_OP_STXDW,     6, 0, -5632, 0 );  /* chunk 4 */
    q[ n++ ] = fd_vm_instr( FD_SBPF_OP_LDXDW,     0, 6, -5500, 0 );  /* from chunk 4 into 5 */
    q[ n++ ] = fd_vm_instr( FD_SBPF_OP_LDXDW,     1, 6, -5508, 0 );
    q[ n++ ] = fd_vm_instr( FD_SBPF_OP_STXDW,     6, 0, -5512, 0 );  /* chunk 4 again: 5 is open now */
    q[ n++ ] = fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0 );
    {
      for( ulong a=0UL; a<OPN_ACCT_CNT; a++ ) w[ 0 ].sz[ a ] = 8192UL;
      for( ulong a=0UL; a<OPN_ACCT_CNT; a++ ) for( ulong i=0UL; i<8192UL; i++ ) w[ 0 ].prior[ a ][ i ] = (uchar)( fd_ulong_hash( i+(a<<32) )>>7 );
      opn_warm( instr_ctx, &w[ 0 ], q, n, 0xFFFFUL );
      opn_world_init( &w[ 0 ], 1 );
      fd_exec_payer_t p[ 1 ];
      struct mem_result r = opn_run( instr_ctx, &w[ 0 ], q, n, 0xFFFFUL, 1, p );
      FD_TEST( !r.err );
      fd_exec_read_track_t const * t = &p->track[ 0 ];
      if( whole ) {
        for( ulong a=0UL; a<OPN_ACCT_CNT; a++ ) FD_TEST( p->track[a].lazy_opened && p->track[a].read_chunks==~0UL );
      } else {
        if( FD_UNLIKELY( t->read_chunks!=( 1UL<<48 | 3UL<<4 ) || t->open_chunks!=t->read_chunks || t->lazy_opened ) ) FD_LOG_ERR(( "read %016lx, open %016lx", t->read_chunks, t->open_chunks ));
        FD_TEST( !p->track[ 1 ].read_chunks && !p->track[ 2 ].read_chunks && !opn_written( &w[ 0 ].acc[ 1 ] ) );
      }
      ulong written = opn_written( &w[ 0 ].acc[ 0 ] );
      if( whole ) FD_TEST( written==~0UL );
      else        FD_TEST( (written & ~(1UL<<5))==(1UL<<48 | 1UL<<4) );
    }
  }

  /* Chunks of 4 bytes are too short for entries of their own, whoever
     marked them.  Nobody does while a program runs. */
  {
    static ulong tiny[ 9 ];
    ulong n = 0UL;
    tiny[ n++ ] = fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 6, 0, 0, 4 );
    tiny[ n++ ] = fd_vm_instr( FD_SBPF_OP_LSH64_IMM, 6, 0, 0, 32 );
    tiny[ n++ ] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 6, 0, 0, (uint)opn_off[ 0 ] );
    tiny[ n++ ] = fd_vm_instr( FD_SBPF_OP_LDXDW,     0, 6, 2, 0 );
    tiny[ n++ ] = fd_vm_instr( FD_SBPF_OP_STXDW,     6, 0, 8, 0 );
    tiny[ n++ ] = fd_vm_instr( FD_SBPF_OP_STXW,      6, 0, 1, 0 );
    tiny[ n++ ] = fd_vm_instr( FD_SBPF_OP_LDXDW,     1, 6, 157, 0 );
    tiny[ n++ ] = fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0, 1, 0, 0 );
    tiny[ n++ ] = fd_vm_instr( FD_SBPF_OP_EXIT,      0, 0, 0, 0 );
    for( ulong a=0UL; a<OPN_ACCT_CNT; a++ ) for( ulong k=0UL; k<2UL; k++ ) w[ k ].sz[ a ] = 165UL;
    for( ulong a=0UL; a<OPN_ACCT_CNT; a++ ) for( ulong i=0UL; i<165UL; i++ ) w[ 0 ].prior[ a ][ i ] = w[ 1 ].prior[ a ][ i ] = (uchar)( 7UL*i+a );
    opn_warm( instr_ctx, &w[ 1 ], tiny, n, 0xFFFEUL );
    for( ulong marked=0UL; marked<16UL; marked++ ) {
      opn_world_init( &w[ 0 ], 0 );
      opn_world_init( &w[ 1 ], 1 );
      fd_acc_t * acc = &w[ 1 ].acc[ 0 ];
      FD_TEST( acc->_dirty_shift==2U );
      w[ 1 ].touched[ 0 ] = 1;
      fd_accdb_acc_own_range( acc, 0UL, 0UL );
      w[ 1 ].regions[ 1 ].haddr = (ulong)acc->data;
      acc->_dirty[ 0 ] = marked;
      struct mem_result want = opn_run( instr_ctx, &w[ 0 ], tiny, n, 0xFFFEUL, 0, NULL );
      struct mem_result got  = opn_run( instr_ctx, &w[ 1 ], tiny, n, 0xFFFEUL, 1, NULL );
      FD_TEST( !want.err && opn_same( &want, &got ) && !memcmp( w[ 0 ].acc[ 0 ].data, acc->data, 165UL ) );
    }
  }

  for( ulong i=0UL; i<PROGS; i++ ) {
    for( ulong a=0UL; a<OPN_ACCT_CNT; a++ ) sz[ i ][ a ] = sizes[ fd_rng_ulong_roll( rng, 8UL ) ];
    cnt[ i ] = opn_prog( rng, sz[ i ], prog[ i ] );
  }
  /* Some at a time, as there is only so much room to wait for a compiler */
  fd_vm_trjitt_stats_t st0, st1;
  ulong ok = 0UL, opaque = 0UL, seen = 0UL, chunks = 0UL, moved = 0UL;
  for( ulong round=0UL; round<3UL*( PROGS/BATCH ); round++ ) {
    fd_vm_trjitt_get_stats( &st0 );
    for( ulong i=( round/3UL )*BATCH; i<( round/3UL+1UL )*BATCH; i++ ) {
      for( ulong a=0UL; a<OPN_ACCT_CNT; a++ ) {
        for( ulong k=0UL; k<3UL; k++ ) w[ k ].sz[ a ] = sz[ i ][ a ];
        for( ulong j=0UL; j<sz[ i ][ a ]; j++ ) w[ 0 ].prior[ a ][ j ] = (uchar)( ( j*0x9E3779B1UL+(a<<7) )>>11 );
        memcpy( w[ 1 ].prior[ a ], w[ 0 ].prior[ a ], sz[ i ][ a ] );
      }
      opn_world_init( &w[ 0 ], 0 );
      opn_world_init( &w[ 1 ], 1 );
      if( !( round%3UL ) ) { opn_warm( instr_ctx, &w[ 1 ], prog[ i ], cnt[ i ], i ); continue; }
      fd_exec_payer_t p[ 1 ];
      struct mem_result want = opn_run( instr_ctx, &w[ 0 ], prog[ i ], cnt[ i ], i, 0, NULL );
      struct mem_result got  = opn_run( instr_ctx, &w[ 1 ], prog[ i ], cnt[ i ], i, 1, p );
      if( FD_UNLIKELY( !opn_same( &want, &got ) ) ) FD_LOG_ERR(( "program %lu: err %d and %d, r0 %lx and %lx, left %lu and %lu", i, want.err, got.err, want.r0, got.r0, want.cu, got.cu ));
      ok += !want.err;
      ulong written[ OPN_ACCT_CNT ], same[ OPN_ACCT_CNT ];
      for( ulong a=0UL; a<OPN_ACCT_CNT; a++ ) {
        fd_acc_t const * x = &w[ 0 ].acc[ a ];
        fd_acc_t const * y = &w[ 1 ].acc[ a ];
        if( FD_UNLIKELY( x->data_len!=y->data_len || memcmp( x->data, y->data, x->data_len ) ) ) FD_LOG_ERR(( "program %lu: account %lu differs", i, a ));
        FD_TEST( !memcmp( w[ 1 ].prior[ a ], w[ 0 ].prior[ a ], sz[ i ][ a ] ) );
        fd_exec_read_track_t const * t = &p->track[ a ];
        FD_TEST( !( t->open_chunks & ~t->read_chunks ) && ( !t->read_chunks || t->data_read_touched ) );
        written[ a ] = a<2UL ? opn_written( y ) : 0UL;
        /* An error keeps no stores, so only what was read has to be there */
        same[ a ] = t->read_chunks | ( want.err ? 0UL : written[ a ] );
        ulong all = fd_wavestate_chunk_range_mask( 0UL, sz[ i ][ a ], t->chunk_shift );
        if( t->data_read_touched ) { seen++; opaque += !( all & ~t->read_chunks ); chunks += (ulong)fd_ulong_popcnt( all & t->read_chunks ); }

        /* Others write everywhere else */
        memcpy( w[ 2 ].prior[ a ], w[ 0 ].prior[ a ], sz[ i ][ a ] );
        for( ulong j=0UL; j<sz[ i ][ a ]; j++ ) {
          if( ( same[ a ]>>fd_ulong_min( j>>t->chunk_shift, 63UL ) ) & 1UL ) continue;
          w[ 2 ].prior[ a ][ j ] ^= (uchar)( 1U+( j*7U )%255U );
          moved++;
        }
      }
      opn_world_init( &w[ 2 ], 0 );
      struct mem_result other = opn_run( instr_ctx, &w[ 2 ], prog[ i ], cnt[ i ], i, 0, NULL );
      if( FD_UNLIKELY( !opn_same( &want, &other ) ) ) FD_LOG_ERR(( "program %lu: something it did not say it read matters: err %d and %d, r0 %lx and %lx, left %lu and %lu", i, want.err, other.err, want.r0, other.r0, want.cu, other.cu ));
      if( want.err ) continue;
      for( ulong a=0UL; a<OPN_ACCT_CNT; a++ ) {
        FD_TEST( w[ 2 ].acc[ a ].data_len==w[ 1 ].acc[ a ].data_len );
        for( ulong j=0UL; j<sz[ i ][ a ]; j++ ) {
          int by_run = (int)( ( written[ a ]>>fd_ulong_min( j>>p->track[ a ].chunk_shift, 63UL ) ) & 1UL );
          uchar merged = by_run ? w[ 1 ].acc[ a ].data[ j ] : w[ 2 ].prior[ a ][ j ];
          if( FD_UNLIKELY( merged!=w[ 2 ].acc[ a ].data[ j ] ) ) FD_LOG_ERR(( "program %lu: byte %lu of account %lu is wrong once merged", i, j, a ));
        }
      }
    }
    if( round%3UL ) {
      fd_vm_trjitt_get_stats( &st1 );
      FD_TEST( st1.native_calls-st0.native_calls>=BATCH );
    }
  }
  fd_rng_delete( fd_rng_leave( rng ) );
  instr_ctx->instr = was;
  FD_TEST( ok>PROGS && ok<2UL*PROGS );
  if( whole ) FD_TEST( opaque==seen && !moved );
  else        FD_TEST( opaque<seen/4UL && moved );
  FD_LOG_NOTICE(( "PASS: test_open_chunks (%lu of %lu runs without error; of %lu accounts that were read %lu had all of it opened, and %lu chunks on average)",
                  ok, 2UL*PROGS, seen, opaque, chunks/seen ));
# undef BATCH
# undef PROGS
}

/* 10. Mega-ELF (>= 100,000 sBPF slots) per-tile CabiLazy auto-tiering:
       builds a 120,000-slot sBPF v3 program (~960 KiB .text) where < 2% of
       basic blocks execute, runs 8 concurrent worker threads (simulating 8
       execrp tiles) for 100 calls each, and verifies 0 CU/register/exit
       differences against the C interpreter plus bounded lazy code footprint
       and zero monolithic Quick compiles. */
struct mega_elf_worker_arg {
  ulong                 tid;
  ulong const *         text;
  ulong                 text_cnt;
  fd_progcache_rec_t *  rec;
  ulong                 iters;
};

static void *
mega_elf_worker_main( void * _arg ) {
  struct mega_elf_worker_arg * arg = (struct mega_elf_worker_arg *)_arg;
  fd_exec_instr_ctx_t * instr_ctx = calloc( 1UL, sizeof(fd_exec_instr_ctx_t) );
  fd_runtime_t *        runtime   = calloc( 1UL, sizeof(fd_runtime_t) );
  fd_bank_t *           bank      = calloc( 1UL, sizeof(fd_bank_t) );
  fd_txn_out_t *        txn_out   = calloc( 1UL, sizeof(fd_txn_out_t) );
  FD_TEST( instr_ctx && runtime && bank && txn_out );
  test_vm_minimal_exec_instr_ctx( instr_ctx, runtime, bank, txn_out );

  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [1]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  FD_TEST( vm );

  for( ulong i = 0UL; i < arg->iters; i++ ) {
    ulong seed = (arg->tid + 1UL) * 1000003UL + i * 97UL;
    int   err[ 2 ];
    ulong r0 [ 2 ];
    ulong cu [ 2 ];
    ulong ic [ 2 ];
    for( ulong native = 0UL; native < 2UL; native++ ) {
      ulong regs[ FD_VM_REG_CNT ] = {0};
      regs[ 1 ] = seed;
      regs[ 2 ] = (i & 3UL); /* selects 1 of 4 hot paths inside the 120k-slot mega-ELF */
      FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 200000UL,
                           (uchar const *)arg->text, arg->text_cnt * 8UL,
                           arg->text, arg->text_cnt, 0UL, arg->text_cnt * 8UL,
                           0UL, NULL, FD_SBPF_V3, NULL, sha, NULL, 0U, NULL, 0, 0, regs ) );
      err[ native ] = native ? fd_vm_exec_cached( vm, arg->rec ) : fd_vm_exec_notrace_interp( vm );
      r0 [ native ] = vm->reg[ 0 ];
      cu [ native ] = vm->cu;
      ic [ native ] = vm->ic;
    }
    if( FD_UNLIKELY( err[ 0 ] != FD_VM_SUCCESS || err[ 1 ] != err[ 0 ] ||
                     r0 [ 1 ] != r0 [ 0 ]      || cu [ 1 ] != cu [ 0 ] || ic[ 1 ] != ic[ 0 ] ) ) {
      FD_LOG_ERR(( "mega-ELF mismatch tid=%lu iter=%lu: interp(err=%d r0=%lx cu=%lu ic=%lu) vs lazy(err=%d r0=%lx cu=%lu ic=%lu)",
                   arg->tid, i, err[0], r0[0], cu[0], ic[0], err[1], r0[1], cu[1], ic[1] ));
    }
  }

  free( txn_out );
  free( bank );
  free( runtime );
  free( instr_ctx );
  return NULL;
}

static void
test_mega_elf_lazy_autotier_multithread( void ) {
  ulong const total_slots = 120000UL; /* >= 100,000 mega-ELF threshold */
  ulong * text = (ulong *)calloc( total_slots, sizeof(ulong) );
  FD_TEST( text );

  /* Fill entire 120k-slot body with valid reachable-looking cold arithmetic blocks
     ending in exit so a monolithic compiler would emit ~2-3 MiB of code. */
  for( ulong pc = 0UL; pc < total_slots; pc++ ) {
    text[ pc ] = ((pc & 31UL) == 31UL)
      ? fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U )
      : fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0UL, 0UL, 0, (uint)(pc + 1UL) );
  }

  /* Entry dispatcher at pc 0: 4 hot paths scattered across [0 .. 119000] + stack/heap writes */
  ulong p = 0UL;
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_MOV64_REG, 6UL, 1UL, 0, 0U );        /* r6 = seed */
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 6UL, -16, 0U );     /* stack store */
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 7UL, 0UL, 0, 3U );       /* heap base 0x300000000 */
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_LSH64_IMM, 7UL, 0UL, 0, 32U );
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_STXDW,     7UL, 6UL, 64, 0U );      /* heap store */
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_JEQ_IMM,   2UL, 0UL, 6, 0U );       /* branch 0 -> pc 12 */
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_JEQ_IMM,   2UL, 0UL, 11, 1U );      /* branch 1 -> pc 18 */
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_JEQ_IMM,   2UL, 0UL, 16, 2U );      /* branch 2 -> pc 24 */
  /* branch 3: call far helper at pc 115000 */
  text[ p ] = fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 1UL, 0, (uint)(115000 - (int)(p + 1UL)) ); p++;
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_LDXDW,     8UL, 10UL, -16, 0U );
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_XOR64_REG, 0UL, 8UL, 0, 0U );
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U );

  /* pc 12: branch 0 -> call helper at pc 30000 */
  FD_TEST( p == 12UL );
  text[ p ] = fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 1UL, 0, (uint)(30000 - (int)(p + 1UL)) ); p++;
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_LDXDW,     8UL, 7UL, 64, 0U );
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_ADD64_REG, 0UL, 8UL, 0, 0U );
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U );
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U );
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U );

  /* pc 18: branch 1 -> call helper at pc 60000 */
  FD_TEST( p == 18UL );
  text[ p ] = fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 1UL, 0, (uint)(60000 - (int)(p + 1UL)) ); p++;
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0UL, 0UL, 0, 0x1337U );
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U );
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U );
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U );
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U );

  /* pc 24: branch 2 -> call helper at pc 90000 */
  FD_TEST( p == 24UL );
  text[ p ] = fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 1UL, 0, (uint)(90000 - (int)(p + 1UL)) ); p++;
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_MUL64_IMM, 0UL, 0UL, 0, 17U );
  text[ p++ ] = fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U );

  /* Hot helpers scattered far apart across the 120k-slot image */
  ulong const helpers[ 4 ] = { 30000UL, 60000UL, 90000UL, 115000UL };
  for( ulong h = 0UL; h < 4UL; h++ ) {
    ulong q = helpers[ h ];
    text[ q++ ] = fd_vm_instr( FD_SBPF_OP_MOV64_REG, 0UL, 1UL, 0, 0U );
    text[ q++ ] = fd_vm_instr( FD_SBPF_OP_MOV64_IMM, 3UL, 0UL, 0, 32U );
    /* tight 32-iter loop */
    text[ q++ ] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0UL, 0UL, 0, (uint)(0x9e37U + h * 131U) );
    text[ q++ ] = fd_vm_instr( FD_SBPF_OP_XOR64_REG, 0UL, 3UL, 0, 0U );
    text[ q++ ] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 3UL, 0UL, 0, (uint)-1 );
    text[ q++ ] = fd_vm_instr( FD_SBPF_OP_JNE_IMM,   3UL, 0UL, -4, 0U );
    text[ q++ ] = fd_vm_instr( FD_SBPF_OP_STXDW,    10UL, 0UL, -8, 0U );
    text[ q++ ] = fd_vm_instr( FD_SBPF_OP_LDXDW,     0UL, 10UL, -8, 0U );
    text[ q++ ] = fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U );
  }

  fd_progcache_rec_t rec;
  make_rec( &rec, 0x922000UL, 0xCAFEUL, 42UL );

  fd_vm_trjitt_stats_t st0, st1;
  fd_vm_trjitt_get_stats( &st0 );

  ulong const n_threads = 8UL;
  ulong const per_thread = 100UL;
  pthread_t tids[ 8 ];
  struct mega_elf_worker_arg args[ 8 ];
  long t0 = thread_cpu_ns();
  for( ulong t = 0UL; t < n_threads; t++ ) {
    args[ t ] = (struct mega_elf_worker_arg){
      .tid = t, .text = text, .text_cnt = total_slots, .rec = &rec, .iters = per_thread
    };
    FD_TEST( pthread_create( &tids[ t ], NULL, mega_elf_worker_main, &args[ t ] ) == 0 );
  }
  for( ulong t = 0UL; t < n_threads; t++ ) {
    FD_TEST( pthread_join( tids[ t ], NULL ) == 0 );
  }
  long dt_ns = thread_cpu_ns() - t0;

  fd_vm_trjitt_get_stats( &st1 );
  if( fd_vm_trjitt_mode() == FD_VM_TRJITT_MODE_TIERED && fd_vm_trjitt_lib_handle() ) {
    ulong lazy_c = st1.lazy_compiles - st0.lazy_compiles;
    ulong lazy_n = st1.lazy_calls    - st0.lazy_calls;
    ulong quick_c = st1.quick_compiles - st0.quick_compiles;
    ulong code_b = st1.code_bytes - st0.code_bytes;
    FD_LOG_NOTICE(( "PASS: test_mega_elf_lazy_autotier_multithread (%lu slots, %lu threads x %lu calls: lazy_compiles=%lu lazy_calls=%lu quick_compiles=%lu live_bytes=%lu cpu_ms=%.2f)",
                    total_slots, n_threads, per_thread, lazy_c, lazy_n, quick_c, code_b, (double)dt_ns / 1e6 ));
    FD_TEST( lazy_c >= n_threads );
    FD_TEST( lazy_n == n_threads * per_thread );
    FD_TEST( quick_c == 0UL );
  } else {
    FD_LOG_NOTICE(( "PASS: test_mega_elf_lazy_autotier_multithread (non-tiered/interp mode)" ));
  }
  free( text );

  /* Also verify a 922,000-slot mega-ELF (cold compile time + exact parity + tiny live footprint). */
  ulong const mega922_slots = 922000UL;
  ulong * text922 = (ulong *)calloc( mega922_slots, sizeof(ulong) );
  FD_TEST( text922 );
  for( ulong i = 0UL; i < mega922_slots; i++ ) {
    text922[ i ] = fd_vm_instr( FD_SBPF_OP_EXIT, 0UL, 0UL, 0, 0U );
  }
  text922[ 0 ] = fd_vm_instr( FD_SBPF_OP_MOV64_REG, 6UL, 1UL, 0, 0U );
  text922[ 1 ] = fd_vm_instr( FD_SBPF_OP_CALL_IMM,  0UL, 1UL, 0, (uint)(900000 - 2) );
  text922[ 2 ] = fd_vm_instr( FD_SBPF_OP_XOR64_REG, 0UL, 6UL, 0, 0U );
  text922[ 3 ] = fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U );
  text922[ 900000 ] = fd_vm_instr( FD_SBPF_OP_MOV64_REG, 0UL, 1UL, 0, 0U );
  text922[ 900001 ] = fd_vm_instr( FD_SBPF_OP_ADD64_IMM, 0UL, 0UL, 0, 0x517cc1b7U );
  text922[ 900002 ] = fd_vm_instr( FD_SBPF_OP_MUL64_IMM, 0UL, 0UL, 0, 31U );
  text922[ 900003 ] = fd_vm_instr( FD_SBPF_OP_EXIT,      0UL, 0UL, 0, 0U );

  fd_progcache_rec_t rec922;
  make_rec( &rec922, 0x922922UL, 0xBEEFUL, 99UL );
  fd_sha256_t _sha922[1]; fd_sha256_t * sha922 = fd_sha256_join( fd_sha256_new( _sha922 ) );
  fd_vm_t     _vm922[1];  fd_vm_t     * vm922  = fd_vm_join    ( fd_vm_new    ( _vm922  ) );
  fd_vm_t     _ref922[1]; fd_vm_t     * ref922 = fd_vm_join    ( fd_vm_new    ( _ref922 ) );
  FD_TEST( sha922 && vm922 && ref922 );

  fd_vm_trjitt_get_stats( &st0 );
  long t922_0 = thread_cpu_ns();
  for( ulong it = 0UL; it < 16UL; it++ ) {
    ulong regs[ FD_VM_REG_CNT ] = { 0UL, 0x100000UL + it * 77UL, 0UL };
    FD_TEST( fd_vm_init( vm922, NULL, FD_VM_HEAP_DEFAULT, 20000UL,
                         (uchar const *)text922, mega922_slots * 8UL,
                         text922, mega922_slots, 0UL, mega922_slots * 8UL,
                         0UL, NULL, FD_SBPF_V3, NULL, sha922, NULL, 0U, NULL, 0, 0, regs ) );
    FD_TEST( fd_vm_init( ref922, NULL, FD_VM_HEAP_DEFAULT, 20000UL,
                         (uchar const *)text922, mega922_slots * 8UL,
                         text922, mega922_slots, 0UL, mega922_slots * 8UL,
                         0UL, NULL, FD_SBPF_V3, NULL, sha922, NULL, 0U, NULL, 0, 0, regs ) );
    int er = fd_vm_exec_cached( vm922, &rec922 );
    int rr = fd_vm_exec_notrace_interp( ref922 );
    FD_TEST( er == rr );
    FD_TEST( vm922->reg[0] == ref922->reg[0] );
    FD_TEST( vm922->cu     == ref922->cu );
    FD_TEST( vm922->ic     == ref922->ic );
  }
  long dt922_ns = thread_cpu_ns() - t922_0;
  fd_vm_trjitt_get_stats( &st1 );
  if( fd_vm_trjitt_mode() == FD_VM_TRJITT_MODE_TIERED && fd_vm_trjitt_lib_handle() ) {
    ulong lazy_c922 = st1.lazy_compiles - st0.lazy_compiles;
    ulong lazy_n922 = st1.lazy_calls    - st0.lazy_calls;
    ulong quick_c922 = st1.quick_compiles - st0.quick_compiles;
    FD_LOG_NOTICE(( "PASS: test_mega_elf_922k_slots (922000 slots, 16 calls: lazy_compiles=%lu lazy_calls=%lu quick_compiles=%lu cpu_ms=%.2f)",
                    lazy_c922, lazy_n922, quick_c922, (double)dt922_ns / 1e6 ));
    FD_TEST( lazy_c922 == 1UL );
    FD_TEST( lazy_n922 == 16UL );
    FD_TEST( quick_c922 == 0UL );
  }
  free( text922 );
}

/* 11. Two-stage online hot-venue specialization (Stage 1 SlotSpecFast +
       Stage 2 KindSynth zero-copy stack-journaled trace graph -> Stage 1
       monotonic handover, pre-guard misses, OOC boundaries, WaveState CoW,
       LAZY_READ, hidden payer balance hole, and non-quiet sol_log_ replay). */

#define VENUE_DISC_POOL  (0x504f4f4c56454e55UL)
#define VENUE_DISC_INSTR (0x535741505f563121UL)
#define VENUE_USER_DSZ   (16UL)
#define VENUE_POOL_DSZ   (32UL)
#define VENUE_IX_DSZ     (24UL)

struct venue_fixture {
  uchar                   ser_buf[ 512 ] __attribute__((aligned(16)));
  uchar                   user_shared[ VENUE_USER_DSZ ] __attribute__((aligned(16)));
  uchar                   user_own   [ VENUE_USER_DSZ ] __attribute__((aligned(16)));
  uchar                   pool_shared[ VENUE_POOL_DSZ ] __attribute__((aligned(16)));
  uchar                   pool_own   [ VENUE_POOL_DSZ ] __attribute__((aligned(16)));
  uchar                   ix_data    [ VENUE_IX_DSZ   ] __attribute__((aligned(16)));
  uchar                   touched    [ 2 ];
  fd_acc_t                acc        [ 2 ];
  fd_acc_t                prog_acc;
  fd_vm_acc_region_meta_t metas      [ 2 ];
  fd_vm_input_region_t    regions    [ 5 ];
  fd_instr_info_t         instr;
  ulong                   instr_data_vaddr;
};
typedef struct venue_fixture venue_fixture_t;

static void
venue_fixture_setup( venue_fixture_t *     f,
                     fd_exec_instr_ctx_t * instr_ctx,
                     ulong                 user_seed,
                     ulong                 user_lamports,
                     ulong                 pool_disc,
                     ulong                 res_a,
                     ulong                 res_b,
                     ulong                 ix_disc,
                     ulong                 amount,
                     ulong                 mode_flag,
                     int                   pool_cow_unown,
                     uchar                 wrong_owner_byte,
                     ulong                 pool_data_len_override ) {
  memset( f, 0, sizeof(*f) );

  fd_pubkey_t user_key = {0};
  fd_pubkey_t pool_key = {0};
  fd_pubkey_t prog_key = {0};
  FD_STORE( ulong, user_key.uc,       0x1111000000000000UL + user_seed );
  FD_STORE( ulong, user_key.uc + 8UL, 0x2222000000000000UL ^ (user_seed * 131UL) );
  FD_STORE( ulong, pool_key.uc,       0xCAFEBABE12345678UL );
  FD_STORE( ulong, prog_key.uc,       0x9988776655443322UL );
  fd_pubkey_t owner_key = prog_key;
  owner_key.uc[ 0 ] ^= wrong_owner_byte;

  ulong const pool_dlen = pool_data_len_override ? pool_data_len_override : VENUE_POOL_DSZ;

  FD_STORE( ulong, f->user_shared +  0UL, user_seed );
  FD_STORE( ulong, f->user_shared +  8UL, 0xABCDEFUL );
  memcpy( f->user_own, f->user_shared, VENUE_USER_DSZ );

  FD_STORE( ulong, f->pool_shared +  0UL, pool_disc );
  FD_STORE( ulong, f->pool_shared +  8UL, res_a );
  FD_STORE( ulong, f->pool_shared + 16UL, res_b );
  FD_STORE( ulong, f->pool_shared + 24UL, 0UL );
  memcpy( f->pool_own, f->pool_shared, VENUE_POOL_DSZ );

  FD_STORE( ulong, f->ix_data +  0UL, ix_disc   );
  FD_STORE( ulong, f->ix_data +  8UL, amount    );
  FD_STORE( ulong, f->ix_data + 16UL, mode_flag );

  fd_txn_out_t * txn_out = instr_ctx->txn_out;
  txn_out->accounts.cnt         = 3UL;
  txn_out->accounts.keys[ 0 ]   = user_key;
  txn_out->accounts.keys[ 1 ]   = pool_key;
  txn_out->accounts.keys[ 2 ]   = prog_key;
  txn_out->accounts.account[ 0 ] = &f->acc[ 0 ];
  txn_out->accounts.account[ 1 ] = &f->acc[ 1 ];
  txn_out->accounts.account[ 2 ] = &f->prog_acc;

  f->touched[ 0 ] = 1U;
  f->touched[ 1 ] = (uchar)!pool_cow_unown;

  f->acc[ 0 ].lamports       = user_lamports;
  f->acc[ 0 ].data           = f->user_own;
  f->acc[ 0 ].prior_data     = f->user_shared;
  f->acc[ 0 ]._own           = f->user_own;
  f->acc[ 0 ].data_len       = f->acc[ 0 ].prior_data_len = VENUE_USER_DSZ;
  memcpy( f->acc[ 0 ].pubkey, user_key.uc, 32UL );

  f->acc[ 1 ].lamports       = 5000000UL;
  f->acc[ 1 ].data           = pool_cow_unown ? f->pool_shared : f->pool_own;
  f->acc[ 1 ].prior_data     = f->pool_shared;
  f->acc[ 1 ]._own           = f->pool_own;
  f->acc[ 1 ]._lazy          = (uchar)(pool_cow_unown ? FD_ACCDB_LAZY_UNOWN : FD_ACCDB_LAZY_NONE);
  f->acc[ 1 ].data_len       = f->acc[ 1 ].prior_data_len = pool_dlen;
  memcpy( f->acc[ 1 ].pubkey, pool_key.uc,  32UL );
  memcpy( f->acc[ 1 ].owner,  owner_key.uc, 32UL );

  f->prog_acc.executable = 1;
  memcpy( f->prog_acc.pubkey, prog_key.uc, 32UL );

  f->instr.program_id = 2U;
  f->instr.acct_cnt   = 2U;
  f->instr.data_sz    = (ushort)VENUE_IX_DSZ;
  memcpy( f->instr.data, f->ix_data, VENUE_IX_DSZ );
  f->instr.accounts[ 0 ] = (fd_instruction_account_t){ .index_in_transaction = 0U, .index_in_caller = 0U, .index_in_callee = 0U, .is_writable = 1U, .is_signer = 1U };
  f->instr.accounts[ 1 ] = (fd_instruction_account_t){ .index_in_transaction = 1U, .index_in_caller = 1U, .index_in_callee = 1U, .is_writable = 1U, .is_signer = 0U };

  /* Serialize ABI v1 5-region layout matching fd_bpf_loader_input_serialize_for_abiv1 */
  uchar * p      = f->ser_buf;
  uchar * start  = p;
  ulong   offset = 0UL;

  FD_STORE( ulong, p, 2UL );
  p += 8UL;

  /* Account 0 header (88B) */
  ulong va0 = FD_VM_MEM_MAP_INPUT_REGION_START + offset + (ulong)(p - start);
  p[ 0 ] = 0xFFU; p[ 1 ] = 1U; p[ 2 ] = 1U; p[ 3 ] = 0U;
  FD_STORE( uint,  p +  4UL, 0U );
  memcpy( p +  8UL, user_key.uc, 32UL );
  memset( p + 40UL, 0,           32UL );
  FD_STORE( ulong, p + 72UL, user_lamports  );
  FD_STORE( ulong, p + 80UL, VENUE_USER_DSZ );
  p += 88UL;

  ulong hdr0_sz = (ulong)(p - start);
  f->metas[ 0 ] = (fd_vm_acc_region_meta_t){
    .region_idx = 0U, .original_data_len = VENUE_USER_DSZ, .acc = &f->acc[ 0 ], .touched = &f->touched[ 0 ],
    .vm_addr = va0, .vm_key_addr = va0 + 8UL, .vm_lamports_addr = va0 + 72UL, .vm_owner_addr = va0 + 40UL, .vm_data_addr = va0 + 88UL,
  };
  f->regions[ 0 ] = (fd_vm_input_region_t){ .vaddr_offset = offset, .haddr = (ulong)start, .region_sz = (uint)hdr0_sz, .address_space_reserved = hdr0_sz, .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX };
  f->regions[ 1 ] = (fd_vm_input_region_t){ .vaddr_offset = offset + hdr0_sz, .haddr = (ulong)f->acc[ 0 ].data, .region_sz = (uint)VENUE_USER_DSZ, .address_space_reserved = VENUE_USER_DSZ + MAX_PERMITTED_DATA_INCREASE, .is_writable = 0U, .acc_region_meta_idx = 0UL };
  offset += hdr0_sz + VENUE_USER_DSZ + MAX_PERMITTED_DATA_INCREASE;

  memset( p, 0, 8UL );
  start = p + 8UL;
  p    += 8UL;
  FD_STORE( ulong, p, ULONG_MAX );
  p += 8UL;

  /* Account 1 header (88B) */
  ulong va1 = FD_VM_MEM_MAP_INPUT_REGION_START + offset + (ulong)(p - start);
  p[ 0 ] = 0xFFU; p[ 1 ] = 0U; p[ 2 ] = 1U; p[ 3 ] = 0U;
  FD_STORE( uint,  p +  4UL, 0U );
  memcpy( p +  8UL, pool_key.uc,  32UL );
  memcpy( p + 40UL, owner_key.uc, 32UL );
  FD_STORE( ulong, p + 72UL, 5000000UL );
  FD_STORE( ulong, p + 80UL, pool_dlen );
  p += 88UL;

  ulong hdr1_sz = (ulong)(p - start);
  f->metas[ 1 ] = (fd_vm_acc_region_meta_t){
    .region_idx = 2U, .original_data_len = pool_dlen, .acc = &f->acc[ 1 ], .touched = &f->touched[ 1 ],
    .vm_addr = va1, .vm_key_addr = va1 + 8UL, .vm_lamports_addr = va1 + 72UL, .vm_owner_addr = va1 + 40UL, .vm_data_addr = va1 + 88UL,
  };
  f->regions[ 2 ] = (fd_vm_input_region_t){ .vaddr_offset = offset, .haddr = (ulong)start, .region_sz = (uint)hdr1_sz, .address_space_reserved = hdr1_sz, .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX };
  f->regions[ 3 ] = (fd_vm_input_region_t){ .vaddr_offset = offset + hdr1_sz, .haddr = (ulong)f->acc[ 1 ].data, .region_sz = (uint)pool_dlen, .address_space_reserved = pool_dlen + MAX_PERMITTED_DATA_INCREASE, .is_writable = (uchar)(wrong_owner_byte == 0U), .acc_region_meta_idx = 1UL };
  offset += hdr1_sz + pool_dlen + MAX_PERMITTED_DATA_INCREASE;

  ulong pad1 = fd_ulong_align_up( pool_dlen, 8UL ) - pool_dlen;
  memset( p, 0, 8UL );
  start = p + (8UL - pad1);
  p    += 8UL;
  FD_STORE( ulong, p, ULONG_MAX );
  p += 8UL;

  FD_STORE( ulong, p, VENUE_IX_DSZ );
  p += 8UL;
  f->instr_data_vaddr = FD_VM_MEM_MAP_INPUT_REGION_START + offset + (ulong)(p - start);
  memcpy( p, f->ix_data, VENUE_IX_DSZ );
  p += VENUE_IX_DSZ;
  memcpy( p, prog_key.uc, 32UL );
  p += 32UL;

  ulong tail_sz = (ulong)(p - start);
  f->regions[ 4 ] = (fd_vm_input_region_t){ .vaddr_offset = offset, .haddr = (ulong)start, .region_sz = (uint)tail_sz, .address_space_reserved = tail_sz, .is_writable = 1U, .acc_region_meta_idx = ULONG_MAX };
}

/* Each discriminator reaches the same dynamic reserve calculation.
   Nonzero r3 excludes Kind so we actually exercise the prefix. Moving
   the guard earlier leaves no eligible leader after step 16. A
   guard just one step earlier permits the shorter checked plan. */
static ulong
reserve_program( ulong * text,
                 int     interior,
                 ulong   rounds,
                 int     loop ) {
  ulong n = 0UL;
  ulong pool = 96UL + VENUE_USER_DSZ + MAX_PERMITTED_DATA_INCREASE + 96UL;
# define R( op, d, s, o, i ) text[ n++ ] = fd_vm_instr( FD_SBPF_OP_##op, d, s, (short)(o), (uint)(i) )
  R( MOV64_REG, 7, 1, 0, 0 );
  R( ADD64_IMM, 7, 0, 0, pool );
  R( LDXDW,     5, 2, 0, 0 );   /* discriminator */
  R( LDXDW,     8, 2, 8, 0 );
  R( STXDW,    10, 8,-8, 0 );
  R( LDXDW,     4, 7, 8, 0 );
  R( LDXDW,     9, 2,16, 0 );   /* variable mode */
  uint before = interior==1 ? 0U : 12U;
  for( uint i=0U; i<before; i++ ) R( ADD64_IMM, 5, 0, 0, 1 );
  R( JGT_IMM,   5, 0, 1, before );
  R( EXIT,      0, 0, 0, 0 );
  for( uint i=before; i<12U; i++ ) R( ADD64_IMM, 5, 0, 0, 1 );
  if( interior ) R( MOV64_REG, 6, 5, 0, 0 );
  R( ADD64_REG, 4, 8, 0, 0 );
  R( ADD64_REG, 4, interior ? 6 : 5, 0, 0 );
  for( ulong i=0UL; i<rounds; i++ ) {
    R( MUL64_IMM, 4, 0, 0, 997 );
    R( DIV64_IMM, 4, 0, 0, 1000 );
    R( ADD64_REG, 4, 8, 0, 0 );
  }
  R( STXDW,     7, 4, 8, 0 );
  if( loop ) {
    R( MOV64_IMM, 6, 0, 0, 0 );
    R( JEQ_IMM,   9, 0, 3, 0 );
    R( ADD64_REG, 4, 8, 0, 0 );
    R( ADD64_IMM, 6, 0, 0, 1 );
    R( JLT_REG,   6, 9,-3, 0 );
  } else {
    R( JNE_IMM,   9, 0, 1, 0 );
    R( EXIT,      0, 0, 0, 0 );
  }
  R( LDXDW,     8,10,-8, 0 );
  R( ADD64_REG, 4, 8, 0, 0 );
  R( STXDW,     7, 4,16, 0 );
  R( EXIT,      0, 0, 0, 0 );
# undef R
  return n;
}

static void
test_reserve_handover( fd_exec_instr_ctx_t * ctx ) {
  if( fd_vm_trjitt_mode()==FD_VM_TRJITT_MODE_INTERP ) return;
  __typeof__(ctx->instr) saved = ctx->instr;
  fd_vm_trjitt_set_online_specialize( 1 );
  fd_vm_trjitt_set_verify_specialize( 0 );
  fd_sha256_t _sha[ 1 ]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t _vm[ 2 ];
  fd_vm_t * v[ 2 ] = { fd_vm_join( fd_vm_new( _vm ) ), fd_vm_join( fd_vm_new( _vm+1 ) ) };
  int direct = !!dlsym( fd_vm_trjitt_lib_handle(), "trjitt_host_compile_resumable_with_registries" ) &&
               !!dlsym( fd_vm_trjitt_lib_handle(), "trjitt_host_resume_index" );
  int cuts = direct && !!dlsym( fd_vm_trjitt_lib_handle(), "trjitt_kind_build_forward_with_registries" );
  /* Leader, mid-block, cold branch, cold loop, already covered loop, nearby leader. */
  for( ulong which=0UL; which<6UL; which++ ) {
    ulong text[ 128 ];
    ulong n = reserve_program( text, which==5UL ? 2 : which==1UL, 8UL+which, which==3UL || which==4UL );
    fd_progcache_rec_t rec;
    make_rec( &rec, 0xA117000UL+which, 0xBEE1000UL+which, 761UL+which );
    fd_vm_trjitt_stats_t before, after;
    fd_vm_trjitt_get_stats( &before );
    for( ulong c=0UL; c<320UL; c++ ) {
      ulong cu = c<96UL ? 50000UL : (c-96UL)/2UL;
      ulong mode = which>=3UL ? (which==3UL && c<96UL ? 0UL : 2UL+c%5UL) : (ulong)(c>=96UL && (c&1UL));
      venue_fixture_t fx[ 2 ];
      int err[ 2 ];
      for( ulong j=0UL; j<2UL; j++ ) {
        venue_fixture_setup( fx+j, ctx, c, 9000UL+c, VENUE_DISC_POOL, 7000UL+c, 5000UL,
                             1UL+c%4UL, c+20UL, mode, 0, 0U, 0UL );
        ulong regs[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx[j].instr_data_vaddr, which<2UL || which==5UL };
        ctx->instr = &fx[j].instr;
        FD_TEST( fd_vm_init( v[j], ctx, FD_VM_HEAP_DEFAULT, cu,
                             (uchar const *)text, n*8UL, text, n, 0UL, n*8UL, 0UL, NULL,
                             FD_SBPF_V3, NULL, sha, fx[j].regions, 5U, fx[j].metas, 0, 0, regs ) );
        err[j] = j ? fd_vm_exec_cached( v[j], &rec ) : fd_vm_exec_notrace_interp( v[j] );
      }
      FD_TEST( err[0]==err[1] && v[0]->cu==v[1]->cu && v[0]->reg[0]==v[1]->reg[0] );
      if( !err[0] ) FD_TEST( !memcmp( fx[0].pool_own, fx[1].pool_own, VENUE_POOL_DSZ ) );
      if( c==1UL || (c>=64UL && c<96UL) ) wait_compilers();
    }
    fd_vm_trjitt_get_stats( &after );
    FD_LOG_NOTICE(( "reserve %lu: %lu shapes, %lu direct of %lu, %lu forward of %lu, %lu hits", which, after.spec_compiles-before.spec_compiles,
                    after.spec_fast_direct-before.spec_fast_direct, after.spec_fast_hits-before.spec_fast_hits,
                    after.spec_kind_forward-before.spec_kind_forward, after.spec_kind_handovers-before.spec_kind_handovers, after.spec_kind_hits-before.spec_kind_hits ));
    if( fd_vm_trjitt_mode()!=FD_VM_TRJITT_MODE_TIERED ) continue;
    FD_TEST( after.spec_compiles-before.spec_compiles==4UL );
    if( which==5UL ) {
      FD_TEST( after.spec_fast_hits>before.spec_fast_hits );
    } else if( which<2UL ) {
      FD_TEST( after.spec_fast_hits>before.spec_fast_hits );
      FD_TEST( after.spec_fast_direct-before.spec_fast_direct == (which || !direct ? 0UL : after.spec_fast_hits-before.spec_fast_hits) );
    } else if( which==4UL ) {
      FD_TEST( after.spec_kind_hits>before.spec_kind_hits && after.spec_kind_forward==before.spec_kind_forward );
    } else if( cuts ) FD_TEST( after.spec_kind_forward>before.spec_kind_forward );
  }
  ctx->instr = saved;
}

static void
test_online_venue_specialize( fd_exec_instr_ctx_t * instr_ctx ) {
  if( fd_vm_trjitt_mode() != FD_VM_TRJITT_MODE_TIERED || !fd_vm_trjitt_lib_handle() ) return;

  __typeof__(instr_ctx->instr) saved_instr = instr_ctx->instr;
  fd_vm_trjitt_set_online_specialize( 1 );
  fd_vm_trjitt_set_verify_specialize( 1 );

  /* Venue 1 (quiet leaf AMM):
     - Prefix (22 instructions, constant across all valid calls):
       checks acct_cnt == 2, user dup_marker/is_signer, pool owner[0..8),
       pool discriminator == VENUE_DISC_POOL, instr discriminator == VENUE_DISC_INSTR,
       stores pool_data_vaddr at [r10 - 8] and amount ([r2 + 8]) at [r10 - 16].
     - Core:
       loads res_a = [pool + 8], res_b = [pool + 16], amount = [r10 - 16], mode = [r2 + 16];
       writes [pool + 8] = res_a + amount;
       if mode == 0 (hot path): writes [pool + 16] = res_b - (amount >> 1), r0 = 0, exit;
       else (cold branch unseen during S0/S1!): writes [pool + 16] = res_b + amount,
       [pool + 24] = 0x7777UL, r0 = 0, exit. */
  ulong const pool_hdr_off  = 96UL + VENUE_USER_DSZ + MAX_PERMITTED_DATA_INCREASE + 8UL;
  ulong const pool_data_off = pool_hdr_off + 88UL;

  ulong venue_prog[ 64 ];
  ulong n = 0UL;
# define VI( op, d, s, o, i ) venue_prog[ n++ ] = fd_vm_instr( (op), (d), (s), (short)(o), (uint)(i) )
  /* Prefix: check acct_cnt == 2 */
  VI( FD_SBPF_OP_LDXDW,     3, 1, 0,   0 );
  VI( FD_SBPF_OP_MOV64_IMM, 0, 0, 0,   101 );
  VI( FD_SBPF_OP_JNE_IMM,   3, 0, 44,  2 ); /* -> pc 47 (EXIT) */
  /* Check user dup_marker == 0xFF and is_signer == 1 */
  VI( FD_SBPF_OP_LDXB,      3, 1, 8,   0 );
  VI( FD_SBPF_OP_JNE_IMM,   3, 0, 42,  0xFF );
  VI( FD_SBPF_OP_LDXB,      3, 1, 9,   0 );
  VI( FD_SBPF_OP_JNE_IMM,   3, 0, 40,  1 );
  /* Compute r6 = r1 + pool_hdr_off, r7 = r1 + pool_data_off */
  VI( FD_SBPF_OP_MOV64_REG, 6, 1, 0,   0 );
  VI( FD_SBPF_OP_ADD64_IMM, 6, 0, 0,   (uint)pool_hdr_off );
  VI( FD_SBPF_OP_MOV64_REG, 7, 1, 0,   0 );
  VI( FD_SBPF_OP_ADD64_IMM, 7, 0, 0,   (uint)pool_data_off );
  /* Check pool owner[0..8) == program_id[0..8) ([r2 + 24]) */
  VI( FD_SBPF_OP_LDXDW,     3, 6, 40,  0 );
  VI( FD_SBPF_OP_LDXDW,     4, 2, 24,  0 );
  VI( FD_SBPF_OP_MOV64_IMM, 0, 0, 0,   102 );
  VI( FD_SBPF_OP_JNE_REG,   3, 4, 32,  0 );
  /* Check pool data[0..8) discriminator == [r7 + 0] vs expected low32 */
  VI( FD_SBPF_OP_LDXW,      3, 7, 0,   0 );
  VI( FD_SBPF_OP_MOV64_IMM, 0, 0, 0,   103 );
  VI( FD_SBPF_OP_JNE_IMM,   3, 0, 29,  (uint)VENUE_DISC_POOL );
  /* Check instr_data[0..4) discriminator == [r2 + 0] */
  VI( FD_SBPF_OP_LDXW,      3, 2, 0,   0 );
  VI( FD_SBPF_OP_MOV64_IMM, 0, 0, 0,   104 );
  VI( FD_SBPF_OP_JNE_IMM,   3, 0, 26,  (uint)VENUE_DISC_INSTR );
  /* Spill pool_data ptr and dynamic amount onto stack frame */
  VI( FD_SBPF_OP_STXDW,    10, 7, -8,  0 );
  VI( FD_SBPF_OP_LDXDW,     8, 2, 8,   0 );
  VI( FD_SBPF_OP_STXDW,    10, 8, -16, 0 );
  /* Spill to an amount-dependent address in the first frame.  Unlike
     the fixed spills this exercises a checked stack store. */
  VI( FD_SBPF_OP_MOV64_REG, 9, 8, 0,   0 );
  VI( FD_SBPF_OP_AND64_IMM, 9, 0, 0,   248 );
  VI( FD_SBPF_OP_ADD64_REG, 9,10, 0,   0 );
  VI( FD_SBPF_OP_STXDW,     9, 8,-512, 0 );
  /* Dynamic core: update pool reserve_a += amount */
  VI( FD_SBPF_OP_LDXDW,     7, 10, -8, 0 );
  VI( FD_SBPF_OP_LDXDW,     8, 10,-16, 0 );
  VI( FD_SBPF_OP_LDXDW,     4, 7,  8,  0 );
  VI( FD_SBPF_OP_ADD64_REG, 4, 8,  0,  0 );
  VI( FD_SBPF_OP_STXDW,     7, 4,  8,  0 );
  /* Branch on mode_flag ([r2 + 16]) */
  VI( FD_SBPF_OP_LDXDW,     5, 2, 16,  0 );
  VI( FD_SBPF_OP_JNE_IMM,   5, 0,  6,  0 ); /* -> cold_branch */
  /* Hot branch (mode == 0): reserve_b -= (amount >> 1) */
  VI( FD_SBPF_OP_LDXDW,     4, 7, 16,  0 );
  VI( FD_SBPF_OP_RSH64_IMM, 8, 0,  0,  1 );
  VI( FD_SBPF_OP_SUB64_REG, 4, 8,  0,  0 );
  VI( FD_SBPF_OP_STXDW,     7, 4, 16,  0 );
  VI( FD_SBPF_OP_MOV64_IMM, 0, 0,  0,  0 );
  VI( FD_SBPF_OP_EXIT,      0, 0,  0,  0 );
  /* Cold branch (pc 41): reserve_b += amount; [pool + 24] = 0x7777 */
  VI( FD_SBPF_OP_LDXDW,     4, 7, 16,  0 );
  VI( FD_SBPF_OP_ADD64_REG, 4, 8,  0,  0 );
  VI( FD_SBPF_OP_STXDW,     7, 4, 16,  0 );
  VI( FD_SBPF_OP_MOV64_IMM, 3, 0,  0,  0x7777U );
  VI( FD_SBPF_OP_STXDW,     7, 3, 24,  0 );
  VI( FD_SBPF_OP_MOV64_IMM, 0, 0,  0,  0 );
  VI( FD_SBPF_OP_EXIT,      0, 0,  0,  0 );
# undef VI

  fd_progcache_rec_t vrec;
  make_rec( &vrec, 0xA11CE01UL, 0xBEEF01UL, 777UL );

  fd_sha256_t _sha[ 1 ]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [ 1 ]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  fd_vm_t     _ref[ 1 ]; fd_vm_t     * ref = fd_vm_join    ( fd_vm_new    ( _ref ) );
  FD_TEST( sha && vm && ref );

  fd_vm_trjitt_stats_t st0, st1;
  fd_vm_trjitt_get_stats( &st0 );

  /* Phase A: 70 warm calls across varying user pubkeys, user lamports, amounts,
     and mutating pool reserves so the venue crosses the 64-call heat threshold,
     captures S0 & S1 across distinct users/reserves, and publishes its bundle! */
  for( ulong c = 0UL; c < 70UL; c++ ) {
    venue_fixture_t fx, fx_ref;
    venue_fixture_setup( &fx,     instr_ctx, 100UL + c, 10000UL + c * 9UL, VENUE_DISC_POOL, 100000UL + c * 50UL, 200000UL - c * 10UL, VENUE_DISC_INSTR, 40UL + c * 2UL, 0UL, 0, 0U, 0UL );
    venue_fixture_setup( &fx_ref, instr_ctx, 100UL + c, 10000UL + c * 9UL, VENUE_DISC_POOL, 100000UL + c * 50UL, 200000UL - c * 10UL, VENUE_DISC_INSTR, 40UL + c * 2UL, 0UL, 0, 0U, 0UL );

    ulong regs[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx.instr_data_vaddr };
    instr_ctx->instr = &fx.instr;
    FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                         (uchar const *)venue_prog, n * 8UL, venue_prog, n, 0UL, n * 8UL,
                         0UL, NULL, FD_SBPF_V3, NULL, sha, fx.regions, 5U, fx.metas, 0, 0, regs ) );
    int e1 = fd_vm_exec_cached( vm, &vrec );

    ulong regs_ref[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx_ref.instr_data_vaddr };
    instr_ctx->instr = &fx_ref.instr;
    FD_TEST( fd_vm_init( ref, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                         (uchar const *)venue_prog, n * 8UL, venue_prog, n, 0UL, n * 8UL,
                         0UL, NULL, FD_SBPF_V3, NULL, sha, fx_ref.regions, 5U, fx_ref.metas, 0, 0, regs_ref ) );
    int e2 = fd_vm_exec_notrace_interp( ref );

    FD_TEST( e1 == FD_VM_SUCCESS && e1 == e2 );
    FD_TEST( vm->reg[ 0 ] == 0UL && vm->reg[ 0 ] == ref->reg[ 0 ] && vm->cu == ref->cu );
    FD_TEST( memcmp( fx.pool_own, fx_ref.pool_own, VENUE_POOL_DSZ ) == 0 );
    if( c == 1UL || c == 65UL || c == 69UL ) wait_compilers();
  }
  wait_compilers();
  fd_vm_trjitt_get_stats( &st1 );
  FD_TEST( st1.spec_compiles > st0.spec_compiles );

  /* Phase B: 16 hot-path swaps with unseen user wallets & reserves -> Stage 2 KindSynth hits! */
  fd_vm_trjitt_get_stats( &st0 );
  for( ulong c = 0UL; c < 16UL; c++ ) {
    venue_fixture_t fx, fx_ref;
    venue_fixture_setup( &fx,     instr_ctx, 9000UL + c * 37UL, 888888UL + c, VENUE_DISC_POOL, 500000UL + c * 777UL, 900000UL - c * 111UL, VENUE_DISC_INSTR, 128UL + c * 4UL, 0UL, 0, 0U, 0UL );
    venue_fixture_setup( &fx_ref, instr_ctx, 9000UL + c * 37UL, 888888UL + c, VENUE_DISC_POOL, 500000UL + c * 777UL, 900000UL - c * 111UL, VENUE_DISC_INSTR, 128UL + c * 4UL, 0UL, 0, 0U, 0UL );

    ulong regs[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx.instr_data_vaddr };
    instr_ctx->instr = &fx.instr;
    FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                         (uchar const *)venue_prog, n * 8UL, venue_prog, n, 0UL, n * 8UL,
                         0UL, NULL, FD_SBPF_V3, NULL, sha, fx.regions, 5U, fx.metas, 0, 0, regs ) );
    FD_TEST( fd_vm_exec_cached( vm, &vrec ) == FD_VM_SUCCESS );

    ulong regs_ref[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx_ref.instr_data_vaddr };
    instr_ctx->instr = &fx_ref.instr;
    FD_TEST( fd_vm_init( ref, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                         (uchar const *)venue_prog, n * 8UL, venue_prog, n, 0UL, n * 8UL,
                         0UL, NULL, FD_SBPF_V3, NULL, sha, fx_ref.regions, 5U, fx_ref.metas, 0, 0, regs_ref ) );
    FD_TEST( fd_vm_exec_notrace_interp( ref ) == FD_VM_SUCCESS );
    FD_TEST( vm->reg[ 0 ] == ref->reg[ 0 ] && vm->cu == ref->cu );
    FD_TEST( memcmp( fx.pool_own, fx_ref.pool_own, VENUE_POOL_DSZ ) == 0 );
  }
  fd_vm_trjitt_get_stats( &st1 );
  FD_TEST( st1.spec_kind_hits - st0.spec_kind_hits == 16UL );
  /* At most the first call needs to open the page on this executor. */
  FD_TEST( st1.store_extends-st0.store_extends<=1UL );
  FD_TEST( st1.spec_verified  - st0.spec_verified  == 16UL );

  /* The cold branch has already updated reserve_a. A certified cut
     commits the update and skips Stage 1. Older libraries must undo. */
  int cuts = !!dlsym( fd_vm_trjitt_lib_handle(), "trjitt_host_resume_index" ) &&
             !!dlsym( fd_vm_trjitt_lib_handle(), "trjitt_kind_build_forward_with_registries" ) &&
             !!dlsym( fd_vm_trjitt_lib_handle(), "trjitt_host_compile_resumable_with_registries" );
  {
    fd_vm_trjitt_stats_t b0, b1;
    fd_vm_trjitt_get_stats( &b0 );
    venue_fixture_t fx, fx_ref;
    venue_fixture_setup( &fx,     instr_ctx, 424242UL, 333333UL, VENUE_DISC_POOL, 7000UL, 9000UL, VENUE_DISC_INSTR, 500UL, 7UL /* cold branch! */, 0, 0U, 0UL );
    venue_fixture_setup( &fx_ref, instr_ctx, 424242UL, 333333UL, VENUE_DISC_POOL, 7000UL, 9000UL, VENUE_DISC_INSTR, 500UL, 7UL,                  0, 0U, 0UL );

    ulong regs[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx.instr_data_vaddr };
    instr_ctx->instr = &fx.instr;
    FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                         (uchar const *)venue_prog, n * 8UL, venue_prog, n, 0UL, n * 8UL,
                         0UL, NULL, FD_SBPF_V3, NULL, sha, fx.regions, 5U, fx.metas, 0, 0, regs ) );
    FD_TEST( fd_vm_exec_cached( vm, &vrec ) == FD_VM_SUCCESS );

    ulong regs_ref[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx_ref.instr_data_vaddr };
    instr_ctx->instr = &fx_ref.instr;
    FD_TEST( fd_vm_init( ref, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                         (uchar const *)venue_prog, n * 8UL, venue_prog, n, 0UL, n * 8UL,
                         0UL, NULL, FD_SBPF_V3, NULL, sha, fx_ref.regions, 5U, fx_ref.metas, 0, 0, regs_ref ) );
    FD_TEST( fd_vm_exec_notrace_interp( ref ) == FD_VM_SUCCESS );

    /* A replay without undo would add the same amount twice. */
    FD_TEST( FD_LOAD( ulong, fx.pool_own +  8UL ) == 7500UL );
    FD_TEST( FD_LOAD( ulong, fx.pool_own + 16UL ) == 9500UL );
    FD_TEST( FD_LOAD( ulong, fx.pool_own + 24UL ) == 0x7777UL );
    FD_TEST( memcmp( fx.pool_own, fx_ref.pool_own, VENUE_POOL_DSZ ) == 0 );
    FD_TEST( vm->cu == ref->cu && vm->reg[ 0 ] == ref->reg[ 0 ] );

    fd_vm_trjitt_get_stats( &b1 );
    FD_TEST( b1.spec_kind_handovers - b0.spec_kind_handovers == 1UL );
    FD_TEST( b1.spec_kind_forward - b0.spec_kind_forward == (ulong)cuts );
    FD_TEST( b1.spec_fast_hits - b0.spec_fast_hits == (ulong)!cuts );
  }

  /* Phase D: Planted pre-guard misses (wrong ix disc, wrong pool disc, wrong owner, wrong data_len)
     and exact OOC budget sweep from 0..45 CU! */
  {
    fd_vm_trjitt_stats_t m0, m1;
    fd_vm_trjitt_get_stats( &m0 );
    for( uint bad = 0U; bad < 4U; bad++ ) {
      venue_fixture_t fx, fx_ref;
      ulong p_disc = (bad == 1U) ? (VENUE_DISC_POOL ^ 1UL)  : VENUE_DISC_POOL;
      ulong i_disc = (bad == 0U) ? (VENUE_DISC_INSTR ^ 1UL) : VENUE_DISC_INSTR;
      uchar w_own  = (bad == 2U) ? 0x55U : 0U;
      ulong p_dlen = (bad == 3U) ? 24UL  : 0UL;
      venue_fixture_setup( &fx,     instr_ctx, 555UL + bad, 10000UL, p_disc, 1000UL, 2000UL, i_disc, 10UL, 0UL, 0, w_own, p_dlen );
      venue_fixture_setup( &fx_ref, instr_ctx, 555UL + bad, 10000UL, p_disc, 1000UL, 2000UL, i_disc, 10UL, 0UL, 0, w_own, p_dlen );

      ulong regs[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx.instr_data_vaddr };
      instr_ctx->instr = &fx.instr;
      FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                           (uchar const *)venue_prog, n * 8UL, venue_prog, n, 0UL, n * 8UL,
                           0UL, NULL, FD_SBPF_V3, NULL, sha, fx.regions, 5U, fx.metas, 0, 0, regs ) );
      int e1 = fd_vm_exec_cached( vm, &vrec );

      ulong regs_ref[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx_ref.instr_data_vaddr };
      instr_ctx->instr = &fx_ref.instr;
      FD_TEST( fd_vm_init( ref, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                           (uchar const *)venue_prog, n * 8UL, venue_prog, n, 0UL, n * 8UL,
                           0UL, NULL, FD_SBPF_V3, NULL, sha, fx_ref.regions, 5U, fx_ref.metas, 0, 0, regs_ref ) );
      int e2 = fd_vm_exec_notrace_interp( ref );
      FD_TEST( e1 == e2 && vm->reg[ 0 ] == ref->reg[ 0 ] && vm->cu == ref->cu );
    }
    fd_vm_trjitt_get_stats( &m1 );
    FD_TEST( m1.spec_guard_misses > m0.spec_guard_misses );

    for( ulong budget = 0UL; budget <= 45UL; budget++ ) {
      for( ulong mode = 0UL; mode <= 7UL; mode += 7UL ) {
        venue_fixture_t fx, fx_ref;
        venue_fixture_setup( &fx,     instr_ctx, 777UL, 10000UL, VENUE_DISC_POOL, 1000UL, 2000UL, VENUE_DISC_INSTR, 10UL, mode, 0, 0U, 0UL );
        venue_fixture_setup( &fx_ref, instr_ctx, 777UL, 10000UL, VENUE_DISC_POOL, 1000UL, 2000UL, VENUE_DISC_INSTR, 10UL, mode, 0, 0U, 0UL );

        ulong regs[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx.instr_data_vaddr };
        instr_ctx->instr = &fx.instr;
        FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, budget,
                             (uchar const *)venue_prog, n * 8UL, venue_prog, n, 0UL, n * 8UL,
                             0UL, NULL, FD_SBPF_V3, NULL, sha, fx.regions, 5U, fx.metas, 0, 0, regs ) );
        int e1 = fd_vm_exec_cached( vm, &vrec );

        ulong regs_ref[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx_ref.instr_data_vaddr };
        instr_ctx->instr = &fx_ref.instr;
        FD_TEST( fd_vm_init( ref, instr_ctx, FD_VM_HEAP_DEFAULT, budget,
                             (uchar const *)venue_prog, n * 8UL, venue_prog, n, 0UL, n * 8UL,
                             0UL, NULL, FD_SBPF_V3, NULL, sha, fx_ref.regions, 5U, fx_ref.metas, 0, 0, regs_ref ) );
        int e2 = fd_vm_exec_notrace_interp( ref );
        FD_TEST( e1 == e2 );
        if( e1 == FD_VM_SUCCESS ) {
          FD_TEST( vm->reg[ 0 ] == ref->reg[ 0 ] && vm->cu == ref->cu );
          FD_TEST( memcmp( fx.pool_own, fx_ref.pool_own, VENUE_POOL_DSZ ) == 0 );
        } else {
          FD_TEST( vm->cu == 0UL && ref->cu == 0UL );
        }
      }
    }
  }

  /* Phase E: WaveState CoW (FD_ACCDB_LAZY_UNOWN pool account) + fd_exec_payer_tls
     LAZY_READ & watched fee-payer balance hole parity!  In passes 3 and 4
     the chunks stored to are tracked, as in accounts that fd_accdb hands
     out: stores trap for as long as that is so, owned or not. */
  {
    for( uint pass = 0U; pass < 5U; pass++ ) {
      ulong const mode  = (pass & 1U) ? 7UL : 0UL;
      int   const early = pass == 1U || pass == 2U;
      int   const track = pass >= 3U;
      venue_fixture_t fx, fx_ref;
      venue_fixture_setup( &fx,     instr_ctx, 888UL + pass, 999999UL, VENUE_DISC_POOL, 3000UL, 4000UL, VENUE_DISC_INSTR, 200UL, mode, 1 /* pool_cow_unown! */, 0U, 0UL );
      venue_fixture_setup( &fx_ref, instr_ctx, 888UL + pass, 999999UL, VENUE_DISC_POOL, 3000UL, 4000UL, VENUE_DISC_INSTR, 200UL, mode, 0,                       0U, 0UL );
      uchar pristine_pool[ VENUE_POOL_DSZ ];
      memcpy( pristine_pool, fx.pool_shared, VENUE_POOL_DSZ );
      if( track ) fx.acc[ 1 ]._dirty_shift = FD_EXEC_PAYER_VM_SHIFT_MIN;
      fd_vm_trjitt_stats_t e0s, e1s;
      fd_vm_trjitt_get_stats( &e0s );

      fd_exec_payer_t payer[ 1 ];
      if( early ) {
        fd_exec_payer_begin( payer, 0 );
        if( pass == 2U ) fd_exec_payer_watch( &fx.acc[ 0 ] );
      }

      ulong regs[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx.instr_data_vaddr };
      instr_ctx->instr = &fx.instr;
      FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                           (uchar const *)venue_prog, n * 8UL, venue_prog, n, 0UL, n * 8UL,
                           0UL, NULL, FD_SBPF_V3, NULL, sha, fx.regions, 5U, fx.metas, 0, 0, regs ) );
      if( early ) fd_exec_payer_vm_enter( payer, vm );
      int e1 = fd_vm_exec_cached( vm, &vrec );
      if( early ) {
        fd_exec_payer_vm_leave( payer );
        fd_exec_payer_end();
      }

      ulong regs_ref[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx_ref.instr_data_vaddr };
      instr_ctx->instr = &fx_ref.instr;
      FD_TEST( fd_vm_init( ref, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                           (uchar const *)venue_prog, n * 8UL, venue_prog, n, 0UL, n * 8UL,
                           0UL, NULL, FD_SBPF_V3, NULL, sha, fx_ref.regions, 5U, fx_ref.metas, 0, 0, regs_ref ) );
      int e2 = fd_vm_exec_notrace_interp( ref );

      FD_TEST( e1 == FD_VM_SUCCESS && e1 == e2 );
      /* Pristine shared pool snapshot was NOT mutated in place; CoW moved acc[1].data to pool_own! */
      FD_TEST( memcmp( fx.pool_shared, pristine_pool, VENUE_POOL_DSZ ) == 0 );
      FD_TEST( fx.touched[ 1 ] == 1U && fx.acc[ 1 ].data == fx.pool_own );
      FD_TEST( memcmp( fx.pool_own, fx_ref.pool_own, VENUE_POOL_DSZ ) == 0 );
      FD_TEST( vm->cu == ref->cu && vm->reg[ 0 ] == ref->reg[ 0 ] );
      if( pass == 2U ) FD_TEST( !payer->fault && !payer->seen );
      fd_vm_trjitt_get_stats( &e1s );
      FD_TEST( e1s.spec_verified - e0s.spec_verified == (ulong)!early );
      if( track ) {
        /* Stores at 8 and 16, and at 24 in mode 7 */
        FD_TEST( fx.acc[ 1 ]._dirty_shift == FD_EXEC_PAYER_VM_SHIFT_MIN && fx.acc[ 1 ]._dirty[ 0 ] == 3UL );
        fd_vm_acc_region_meta_t const * meta = &fx.metas[ 1 ];
        fd_vm_input_region_t const *    r    = NULL;
        for( ulong j = 0UL; j < 5UL; j++ ) if( fx.regions[ j ].haddr == (ulong)fx.pool_own ) r = &fx.regions[ j ];
        FD_TEST( r && meta->acc == &fx.acc[ 1 ] );
        FD_TEST( fd_vm_acc_stores_noted( meta, r, pristine_pool ) );
        fx.acc[ 1 ]._dirty[ 0 ] = 1UL;
        FD_TEST( !fd_vm_acc_stores_noted( meta, r, pristine_pool ) ); /* 16 is not marked */
        fx.acc[ 1 ]._dirty[ 0 ] = 2UL;
        FD_TEST( !fd_vm_acc_stores_noted( meta, r, pristine_pool ) ); /* 8 is not marked */
        fx.acc[ 1 ]._dirty[ 0 ] = 3UL;
        fx.acc[ 1 ]._lazy = FD_ACCDB_LAZY_UNOWN;
        FD_TEST( !fd_vm_acc_stores_noted( meta, r, pristine_pool ) );
        fx.acc[ 1 ]._lazy = FD_ACCDB_LAZY_OWN;
        fx.touched[ 1 ] = 0U;
        FD_TEST( !fd_vm_acc_stores_noted( meta, r, pristine_pool ) );
        fx.touched[ 1 ] = 1U;
      }
    }
  }

  /* Phase F: Non-quiet logging venue (sol_log_ in constant prefix):
     Stage 2 KindSynth is automatically declined while Stage 1 SlotSpecFast
     skips the prefix + sol_log_ syscall, replays skipped_log into
     fd_log_collector_t, debits cu_cost, and resumes natively at resume_pc! */
  {
    fd_log_collector_t log_vm[ 1 ], log_ref[ 1 ];
    fd_log_collector_t * saved_log = instr_ctx->runtime->log.log_collector;

    ulong log_prog[ 48 ];
    ulong ln = 0UL;
#   define LI( op, d, s, o, i ) log_prog[ ln++ ] = fd_vm_instr( (op), (d), (s), (short)(o), (uint)(i) )
    /* Prefix checks + constant ASCII "OK_SWAP!" on stack -> sol_log_(r10-16, 8) */
    LI( FD_SBPF_OP_LDXDW,     3, 1, 0,   0 );
    LI( FD_SBPF_OP_MOV64_IMM, 0, 0, 0,   201 );
    LI( FD_SBPF_OP_JNE_IMM,   3, 0, 23,  2 ); /* -> pc 26 (EXIT) */
    LI( FD_SBPF_OP_MOV64_REG, 7, 1, 0,   0 );
    LI( FD_SBPF_OP_ADD64_IMM, 7, 0, 0,   (uint)pool_data_off );
    LI( FD_SBPF_OP_LDXW,      3, 7, 0,   0 );
    LI( FD_SBPF_OP_MOV64_IMM, 0, 0, 0,   202 );
    LI( FD_SBPF_OP_JNE_IMM,   3, 0, 18,  (uint)VENUE_DISC_POOL );
    LI( FD_SBPF_OP_LDXW,      3, 2, 0,   0 );
    LI( FD_SBPF_OP_MOV64_IMM, 0, 0, 0,   203 );
    LI( FD_SBPF_OP_JNE_IMM,   3, 0, 15,  (uint)VENUE_DISC_INSTR );
    LI( FD_SBPF_OP_MOV64_REG, 6, 2, 0,   0 );
    LI( FD_SBPF_OP_MOV64_IMM, 3, 0, 0,   0x535f4b4fU ); /* "OK_S" */
    LI( FD_SBPF_OP_STXW,     10, 3,-16,  0 );
    LI( FD_SBPF_OP_MOV64_IMM, 3, 0, 0,   0x21504157U ); /* "WAP!" */
    LI( FD_SBPF_OP_STXW,     10, 3,-12,  0 );
    LI( FD_SBPF_OP_MOV64_REG, 1,10, 0,   0 );
    LI( FD_SBPF_OP_ADD64_IMM, 1, 0, 0,  -16 );
    LI( FD_SBPF_OP_MOV64_IMM, 2, 0, 0,   8 );
    LI( FD_SBPF_OP_CALL_IMM,  0, 0, 0,   0x207559bdU ); /* sol_log_ */
    /* Dynamic core: pool[+8] += amount ([r6 + 8]) */
    LI( FD_SBPF_OP_LDXDW,     8, 6, 8,   0 );
    LI( FD_SBPF_OP_LDXDW,     4, 7, 8,   0 );
    LI( FD_SBPF_OP_ADD64_REG, 4, 8, 0,   0 );
    LI( FD_SBPF_OP_STXDW,     7, 4, 8,   0 );
    LI( FD_SBPF_OP_MOV64_IMM, 0, 0, 0,   0 );
    LI( FD_SBPF_OP_EXIT,      0, 0, 0,   0 );
    LI( FD_SBPF_OP_EXIT,      0, 0, 0,   0 );
#   undef LI

    fd_progcache_rec_t lrec;
    make_rec( &lrec, 0xA11CE02UL, 0xBEEF02UL, 778UL );
    fd_vm_trjitt_stats_t l0, l1;
    fd_vm_trjitt_get_stats( &l0 );

    for( ulong c = 0UL; c < 76UL; c++ ) {
      venue_fixture_t fx, fx_ref;
      venue_fixture_setup( &fx,     instr_ctx, 5000UL + c, 20000UL + c, VENUE_DISC_POOL, 1000UL + c * 10UL, 2000UL, VENUE_DISC_INSTR, 15UL + c, 0UL, 0, 0U, 0UL );
      venue_fixture_setup( &fx_ref, instr_ctx, 5000UL + c, 20000UL + c, VENUE_DISC_POOL, 1000UL + c * 10UL, 2000UL, VENUE_DISC_INSTR, 15UL + c, 0UL, 0, 0U, 0UL );

      fd_log_collector_init( log_vm,  1 );
      fd_log_collector_init( log_ref, 1 );

      instr_ctx->runtime->log.log_collector = log_vm;
      ulong regs[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx.instr_data_vaddr };
      instr_ctx->instr = &fx.instr;
      FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                           (uchar const *)log_prog, ln * 8UL, log_prog, ln, 0UL, ln * 8UL,
                           0UL, NULL, FD_SBPF_V3, NULL, sha, fx.regions, 5U, fx.metas, 0, 0, regs ) );
      FD_TEST( fd_vm_exec_cached( vm, &lrec ) == FD_VM_SUCCESS );

      instr_ctx->runtime->log.log_collector = log_ref;
      ulong regs_ref[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx_ref.instr_data_vaddr };
      instr_ctx->instr = &fx_ref.instr;
      FD_TEST( fd_vm_init( ref, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                           (uchar const *)log_prog, ln * 8UL, log_prog, ln, 0UL, ln * 8UL,
                           0UL, NULL, FD_SBPF_V3, NULL, sha, fx_ref.regions, 5U, fx_ref.metas, 0, 0, regs_ref ) );
      FD_TEST( fd_vm_exec_notrace_interp( ref ) == FD_VM_SUCCESS );

      FD_TEST( vm->cu == ref->cu && vm->reg[ 0 ] == ref->reg[ 0 ] );
      FD_TEST( memcmp( fx.pool_own, fx_ref.pool_own, VENUE_POOL_DSZ ) == 0 );
      FD_TEST( log_vm->buf_sz == log_ref->buf_sz && log_vm->log_sz == log_ref->log_sz );
      FD_TEST( memcmp( log_vm->buf, log_ref->buf, log_vm->buf_sz ) == 0 );
      if( c == 1UL || c == 66UL ) wait_compilers();
    }
    instr_ctx->runtime->log.log_collector = saved_log;
    fd_vm_trjitt_get_stats( &l1 );
    FD_TEST( l1.spec_compiles  > l0.spec_compiles );
    FD_TEST( l1.spec_fast_hits > l0.spec_fast_hits );
    FD_TEST( l1.spec_kind_hits == l0.spec_kind_hits );
  }

  /* Phase G: Shared fd_vm_jitcode_t + fd_vm_jitcode_svc_poll path (simulating
     multi-tile fd_jit_tile -> sandboxed execrp tile execution via separate
     W^X RW compiler and RX executor mappings of jitcode)! */
  {
    ulong const code_sz = 16UL << 20;
    ulong const jc_fp   = fd_ulong_align_up( fd_vm_jitcode_footprint( code_sz ), fd_vm_jitcode_align() );
    ulong const ctl_fp  = fd_vm_jitcode_ctl_footprint();
    int jc_fd = memfd_create( "jitspec_test", MFD_CLOEXEC );
    FD_TEST( jc_fd >= 0 && !ftruncate( jc_fd, (off_t)jc_fp ) );
    void * jc_rw = mmap( NULL, jc_fp, PROT_READ | PROT_WRITE, MAP_SHARED, jc_fd, 0 );
    void * jc_rx = mmap( NULL, jc_fp, PROT_READ | PROT_EXEC,  MAP_SHARED, jc_fd, 0 );
    FD_TEST( jc_rw != MAP_FAILED && jc_rx != MAP_FAILED && jc_rw != jc_rx );
    void * ctl_mem = aligned_alloc( fd_vm_jitcode_ctl_align(), fd_ulong_align_up( ctl_fp, fd_vm_jitcode_ctl_align() ) );
    FD_TEST( ctl_mem );
    fd_vm_jitcode_t *       jc     = fd_vm_jitcode_new( jc_rw, code_sz, FD_VM_JITCODE_POLICY_TIERED );
    fd_vm_jitcode_t const * jc_exe = (fd_vm_jitcode_t const *)jc_rx;
    fd_vm_jitcode_ctl_t *   ctl    = fd_vm_jitcode_ctl_new( ctl_mem );
    FD_TEST( jc && ctl );

    uchar *            ro_base   = calloc( 1UL, 8192UL );
    fd_progcache_rec_t recs[ 4 ];
    memset( recs, 0, sizeof(recs) );
    for( ulong i = 0UL; i < 4UL; i++ ) atomic_store_explicit( &recs[ i ].lock.value, FD_RWLOCK_WRITE_LOCK, memory_order_relaxed );

    fd_progcache_t pcache[ 1 ];
    memset( pcache, 0, sizeof(pcache) );
    pcache->join[ 0 ] = (fd_progcache_join_t){
      .rec       = { .ele = recs, .max = 4UL },
      .data_base = ro_base,
    };

    fd_progcache_t * saved_pcache = instr_ctx->runtime->progcache;
    instr_ctx->runtime->progcache = pcache;

    fd_progcache_rec_t * srec = &recs[ 0 ];
    srec->data_gaddr    = 4096UL;
    srec->rodata_sz     = (uint)(n * 8UL);
    srec->text_cnt      = (uint)n;
    srec->text_off      = 0U;
    srec->text_sz       = (uint)(n * 8UL);
    srec->entry_pc      = 0U;
    srec->calldests_off = UINT_MAX;
    srec->sbpf_version  = FD_SBPF_V3;
    srec->exists        = 1U;
    memcpy( ro_base + srec->data_gaddr, venue_prog, n * 8UL );
    atomic_store_explicit( &srec->lock.value, (ushort)1, memory_order_release );

    char lib_buf[ PATH_MAX ];
    char const * lib_path = fd_trjitt_default_lib_path( lib_buf, sizeof(lib_buf) );
    FD_TEST( lib_path && *lib_path );
    fd_vm_jitcode_compiler_t comp[ 1 ];
    FD_TEST( fd_vm_trjitt_compiler( comp, lib_path ) && fd_vm_trjitt_compiler_warm( comp ) );
    fd_vm_jitcode_svc_t svc[ 1 ];
    FD_TEST( fd_vm_jitcode_svc_init( svc, jc, ctl, pcache->join, comp, NULL ) );
    FD_TEST( !fd_vm_trjitt_attach( jc_exe, ctl ) );

    fd_vm_trjitt_stats_t s0, s1;
    fd_vm_trjitt_get_stats( &s0 );
    int oversized_checked = 0;
    for( ulong c = 0UL; c < 120UL; c++ ) {
      venue_fixture_t fx, fx_ref;
      ulong mode = (c == 118UL) ? 7UL : 0UL;
      venue_fixture_setup( &fx,     instr_ctx, 3000UL + c, 50000UL + c, VENUE_DISC_POOL, 10000UL + c * 20UL, 30000UL - c * 5UL, VENUE_DISC_INSTR, 50UL + c, mode, 0, 0U, 0UL );
      venue_fixture_setup( &fx_ref, instr_ctx, 3000UL + c, 50000UL + c, VENUE_DISC_POOL, 10000UL + c * 20UL, 30000UL - c * 5UL, VENUE_DISC_INSTR, 50UL + c, mode, 0, 0U, 0UL );

      ulong regs[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx.instr_data_vaddr };
      instr_ctx->instr = &fx.instr;
      FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                           (uchar const *)venue_prog, n * 8UL, venue_prog, n, 0UL, n * 8UL,
                           0UL, NULL, FD_SBPF_V3, NULL, sha, fx.regions, 5U, fx.metas, 0, 0, regs ) );
      /* Offer a sample over the byte limit as soon as learning starts.
         All ways should still be free for the normal calls that follow. */
      ulong idx = srec->native & (FD_VM_JITCODE_ENTRY_MAX-1UL);
      int oversized = !oversized_checked && (srec->native & FD_VM_JITCODE_NATIVE_TAG)==FD_VM_JITCODE_NATIVE_READY &&
                      ctl->heat[ idx ].spec_armed==1U;
      if( oversized ) {
        static uchar tail[ FD_VM_JITSPEC_SAMPLE_BYTES ];
        memcpy( tail, (void const *)fx.regions[4].haddr, fx.regions[4].region_sz );
        fx.regions[4].haddr = (ulong)tail;
        fx.regions[4].region_sz = (uint)sizeof(tail);
        fx.regions[4].address_space_reserved = sizeof(tail);
      }
      FD_TEST( fd_vm_trjitt_exec_progcache( vm, srec ) == FD_VM_SUCCESS );
      if( oversized ) {
        for( uint w=0U; w<FD_VM_JITSPEC_WAYS; w++ ) FD_TEST( ctl->heat[ idx ].spec_state[ w ]==FD_VM_JITSPEC_WAY_FREE );
        oversized_checked = 1;
      }
      fd_vm_trjitt_flush();
      while( fd_vm_jitcode_svc_poll( svc ) ) {}

      ulong regs_ref[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx_ref.instr_data_vaddr };
      instr_ctx->instr = &fx_ref.instr;
      FD_TEST( fd_vm_init( ref, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                           (uchar const *)venue_prog, n * 8UL, venue_prog, n, 0UL, n * 8UL,
                           0UL, NULL, FD_SBPF_V3, NULL, sha, fx_ref.regions, 5U, fx_ref.metas, 0, 0, regs_ref ) );
      FD_TEST( fd_vm_exec_notrace_interp( ref ) == FD_VM_SUCCESS );
      FD_TEST( vm->cu == ref->cu && vm->reg[ 0 ] == ref->reg[ 0 ] );
      FD_TEST( memcmp( fx.pool_own, fx_ref.pool_own, VENUE_POOL_DSZ ) == 0 );
    }
    fd_vm_trjitt_get_stats( &s1 );
    FD_TEST( oversized_checked );
    FD_TEST( jc->stats.spec_compiles >= 1UL && jc->stats.spec_fast_prefix >= 1UL && jc->stats.spec_kinds >= 1UL );
    FD_TEST( s1.spec_kind_hits      > s0.spec_kind_hits );
    FD_TEST( s1.spec_kind_handovers > s0.spec_kind_handovers );
    if( cuts ) FD_TEST( s1.spec_kind_forward > s0.spec_kind_forward );
    else       FD_TEST( s1.spec_fast_hits    > s0.spec_fast_hits );

    /* Detach shared mode and restore private tiered mode */
    fd_vm_jitcode_svc_fini( svc );
    instr_ctx->runtime->progcache = saved_pcache;
    (void)fd_vm_trjitt_attach( NULL, NULL );
    FD_TEST( !fd_vm_trjitt_init_from_env() );
    free( ro_base );
    free( ctl_mem );
    FD_TEST( !munmap( jc_rx, jc_fp ) && !munmap( jc_rw, jc_fp ) && !close( jc_fd ) );
  }

  fd_vm_trjitt_set_verify_specialize( 0 );
  instr_ctx->instr = saved_instr;
  FD_LOG_NOTICE(( "PASS: test_online_venue_specialize (Stage 1 SlotSpecFast + Stage 2 KindSynth + handover + WaveState CoW/LAZY_READ + shared jitcode)" ));
}

/* What a specialized program leaves behind when it gives up.  It runs as
   a trace of the calls that were sampled (Stage 2).  A call that takes a
   path not seen then goes back to the start of the ordinary program,
   which must find the registers and the accounts of a fresh call.  Each
   program derives an address, whose system call goes through the host,
   and what comes of it decides about the path, so that the specialized
   program cannot give up before it.

     kind 0: with the flag in the instruction data the seeds are at an
             address that is not a multiple of 8.  The system call fails.
     kind 1: the other path is for seeds that give no address: the system
             call returns 1
     kind 2: the address is written over account data that was read
             before, and its first bit decides
     kind 3: the address would go into the read-only data.  Seeds that
             give none are sampled: nothing is written, but the code has
             noted those words.  With seeds that give one the system call
             fails, and the words are looked at when it gives up.

   A program that does not find r0 and r1 as they have to be ends at once,
   and with success. */
static void
test_specialize_handover( fd_exec_instr_ctx_t * instr_ctx ) {
  if( fd_vm_trjitt_mode() != FD_VM_TRJITT_MODE_TIERED || !fd_vm_trjitt_lib_handle() ) return;
  __typeof__(instr_ctx->instr) saved_instr = instr_ctx->instr;
  fd_vm_trjitt_set_online_specialize( 1 );
  fd_vm_trjitt_set_verify_specialize( 0 );
  fd_sha256_t _sha[ 1 ]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [ 1 ]; fd_vm_t     * vm  = fd_vm_join( fd_vm_new( _vm  ) );
  fd_vm_t     _ref[ 1 ]; fd_vm_t     * ref = fd_vm_join( fd_vm_new( _ref ) );
  ulong all_bad = 0UL;

  for( ulong kind=0UL; kind<4UL; kind++ ) {
    ulong const pool_off = 96UL + VENUE_USER_DSZ + MAX_PERMITTED_DATA_INCREASE + 96UL;
    ulong prog[ 64 ];
    ulong n = 0UL;
#   define PI( op, d, s, o, i ) prog[ n++ ] = fd_vm_instr( (op), (d), (s), (short)(o), (uint)(i) )
    PI( FD_SBPF_OP_MOV64_IMM, 3, 0,   0, 4 );
    PI( FD_SBPF_OP_LSH64_IMM, 3, 0,   0, 32 );
    PI( FD_SBPF_OP_JNE_REG,   1, 3,   1, 0 );
    PI( FD_SBPF_OP_JEQ_IMM,   0, 0,   2, 0 );
    PI( FD_SBPF_OP_MOV64_IMM, 0, 0,   0, 0 );
    PI( FD_SBPF_OP_EXIT,      0, 0,   0, 0 );
    PI( FD_SBPF_OP_MOV64_REG, 6, 2,   0, 0 );
    PI( FD_SBPF_OP_MOV64_REG, 9, 1,   0, 0 );
    PI( FD_SBPF_OP_ADD64_IMM, 9, 0,   0, pool_off );                                     /* the account's data */
    PI( FD_SBPF_OP_LDXDW,     8, 9,   8, 0 );
    PI( FD_SBPF_OP_MOV64_REG, 7, 9,   0, 0 );
    PI( FD_SBPF_OP_ADD64_IMM, 7, 0,   0, VENUE_POOL_DSZ+MAX_PERMITTED_DATA_INCREASE );   /* what is behind it */
    if( !kind ) {
      PI( FD_SBPF_OP_LDXDW,     5, 6,  16, 0 );
      PI( FD_SBPF_OP_LSH64_IMM, 5, 0,   0, 2 );
      PI( FD_SBPF_OP_ADD64_REG, 7, 5,   0, 0 );
    }
    PI( FD_SBPF_OP_LDXDW,     3, 6,   8, 0 );
    PI( FD_SBPF_OP_STXDW,    10, 3,  -8, 0 );                                            /* the seed: the amount */
    PI( FD_SBPF_OP_MOV64_REG, 3, 10,  0, 0 );
    PI( FD_SBPF_OP_ADD64_IMM, 3, 0,   0, -8 );
    PI( FD_SBPF_OP_STXDW,     7, 3,   0, 0 );
    PI( FD_SBPF_OP_MOV64_IMM, 3, 0,   0, 8 );
    PI( FD_SBPF_OP_STXDW,     7, 3,   8, 0 );
    PI( FD_SBPF_OP_MOV64_REG, 1, 7,   0, 0 );
    PI( FD_SBPF_OP_MOV64_IMM, 2, 0,   0, 1 );
    PI( FD_SBPF_OP_MOV64_REG, 3, 10,  0, 0 );
    PI( FD_SBPF_OP_ADD64_IMM, 3, 0,   0, -64 );
    if( kind==3UL ) PI( FD_SBPF_OP_MOV64_IMM, 4, 0, 0, 16 );
    else            PI( FD_SBPF_OP_MOV64_REG, 4, kind==2UL ? 9 : 10, 0, 0 );
    PI( FD_SBPF_OP_ADD64_IMM, 4, 0,   0, kind<2UL ? -128 : 0 );
    PI( FD_SBPF_OP_CALL_IMM,  0, 0,   0, 0x9377323cU );                                  /* sol_create_program_address */
    if( kind!=2UL ) PI( FD_SBPF_OP_MOV64_REG, 5, 0, 0, 0 );
    else {
      PI( FD_SBPF_OP_LDXB,      5, 9,   0, 0 );
      PI( FD_SBPF_OP_AND64_IMM, 5, 0,   0, 1 );
    }
    PI( FD_SBPF_OP_ADD64_REG, 8, 0,   0, 0 );
    PI( FD_SBPF_OP_ADD64_IMM, 8, 0,   0, 1 );
    PI( FD_SBPF_OP_JNE_IMM,   5, 0,   3, 0 );
    PI( FD_SBPF_OP_STXDW,     9, 8,   8, 0 );
    PI( FD_SBPF_OP_MOV64_IMM, 0, 0,   0, 0 );
    PI( FD_SBPF_OP_EXIT,      0, 0,   0, 0 );
    PI( FD_SBPF_OP_STXDW,     9, 8,  16, 0 );                                            /* not sampled */
    PI( FD_SBPF_OP_MOV64_IMM, 0, 0,   0, 0 );
    PI( FD_SBPF_OP_EXIT,      0, 0,   0, 0 );
#   undef PI

    fd_progcache_rec_t rec;
    make_rec( &rec, 0xA11CE700UL+kind, 0xBEEF700UL+kind, 790UL+kind );
    fd_vm_trjitt_stats_t s0, s1;
    fd_vm_trjitt_get_stats( &s0 );
    ulong bad    = 0UL;
    ulong amount = 15UL;
    for( ulong c=0UL; c<150UL; c++ ) {
      ulong other = c>=90UL;
      ulong flag  = other && !kind;
      venue_fixture_t fx, fx_ref;
      int e2;
      for(;;) { /* an amount, which is the seed, for the path wanted */
        amount++;
        venue_fixture_setup( &fx_ref, instr_ctx, 9000UL+c, 20000UL+c, VENUE_DISC_POOL, 1000UL+c, 2000UL, VENUE_DISC_INSTR, amount, flag, 0, 0U, 0UL );
        ulong regs_ref[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx_ref.instr_data_vaddr };
        instr_ctx->instr = &fx_ref.instr;
        FD_TEST( fd_vm_init( ref, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                             (uchar const *)prog, n * 8UL, prog, n, 0UL, n * 8UL,
                             0UL, NULL, FD_SBPF_V3, NULL, sha, fx_ref.regions, 5U, fx_ref.metas, 0, 0, regs_ref ) );
        e2 = fd_vm_exec_notrace_interp( ref );
        if( kind==3UL ) {
          if( ( e2==FD_VM_SUCCESS )==!other ) break;
          continue;
        }
        FD_TEST( ( e2==FD_VM_SUCCESS )==!flag );
        if( flag ) break;
        /* What was read before plus 1 or 2 is at 8 on the one path and at 16 on the other */
        ulong at16 = FD_LOAD( ulong, fx_ref.pool_own+16UL )-1000UL-c;
        ulong at8  = FD_LOAD( ulong, fx_ref.pool_own+ 8UL )-1000UL-c;
        int   went = at16==1UL || at16==2UL;
        FD_TEST( went || at8==1UL );
        if( went==(int)other && ( kind<2UL || at16!=2UL ) ) break;
      }

      venue_fixture_setup( &fx, instr_ctx, 9000UL+c, 20000UL+c, VENUE_DISC_POOL, 1000UL+c, 2000UL, VENUE_DISC_INSTR, amount, flag, 0, 0U, 0UL );
      ulong regs[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx.instr_data_vaddr };
      instr_ctx->instr = &fx.instr;
      FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL,
                           (uchar const *)prog, n * 8UL, prog, n, 0UL, n * 8UL,
                           0UL, NULL, FD_SBPF_V3, NULL, sha, fx.regions, 5U, fx.metas, 0, 0, regs ) );
      int e1 = fd_vm_exec_cached( vm, &rec );

      if( FD_UNLIKELY( e1!=e2 || vm->cu!=ref->cu || ( !e1 && ( vm->reg[ 0 ]!=ref->reg[ 0 ] || memcmp( fx.pool_own, fx_ref.pool_own, VENUE_POOL_DSZ ) ) ) ) ) {
        if( !bad++ ) FD_LOG_WARNING(( "kind %lu call %lu: ends with %d and %lu units left, expected %d and %lu", kind, c, e1, vm->cu, e2, ref->cu ));
      }
      if( c==1UL || c==65UL || c==69UL || c==80UL ) wait_compilers();
    }
    fd_vm_trjitt_get_stats( &s1 );
    FD_LOG_NOTICE(( "kind %lu: %lu calls specialized, %lu handed over (%lu forward), %lu wrong", kind,
                    s1.spec_kind_hits-s0.spec_kind_hits, s1.spec_kind_handovers-s0.spec_kind_handovers,
                    s1.spec_kind_forward-s0.spec_kind_forward, bad ));
    FD_TEST( s1.spec_kind_hits>s0.spec_kind_hits && s1.spec_kind_handovers-s0.spec_kind_handovers>=60UL );
    all_bad += bad;
  }
  FD_TEST( !all_bad );
  instr_ctx->instr = saved_instr;
}

/* 12. A skipped prefix must not leave out a system call that the
       runtime refuses.  The region behind the data of an account starts
       in the padding: on the host at its guest address modulo 16, which
       with 29 bytes of data is no multiple of 8.  An array of seeds at
       its first byte is refused, on every call. */

static void
test_prefix_unaligned_seeds( fd_exec_instr_ctx_t * instr_ctx ) {
  if( fd_vm_trjitt_mode() != FD_VM_TRJITT_MODE_TIERED || !fd_vm_trjitt_lib_handle() ) return;

  __typeof__(instr_ctx->instr) saved_instr = instr_ctx->instr;
  fd_vm_trjitt_set_online_specialize( 1 );
  ulong const pool_len = 29UL;
  ulong const tail_off = 96UL + VENUE_USER_DSZ + MAX_PERMITTED_DATA_INCREASE + 8UL + 88UL + pool_len + MAX_PERMITTED_DATA_INCREASE;

  fd_sha256_t _sha[ 1 ]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [ 1 ]; fd_vm_t     * vm  = fd_vm_join    ( fd_vm_new    ( _vm  ) );
  fd_vm_t     _ref[ 1 ]; fd_vm_t     * ref = fd_vm_join    ( fd_vm_new    ( _ref ) );
  FD_TEST( sha && vm && ref );

  fd_vm_trjitt_stats_t st0, st1;
  fd_vm_trjitt_get_stats( &st0 );
  ulong differ = 0UL, refused = 0UL, runs = 0UL;
  for( ulong seed = 1UL; seed <= 6UL; seed++ ) for( ulong into = 0UL; into < 8UL; into += 3UL ) { /* at 3 the array is aligned */
    ulong text[ 64 ];
    ulong n = 0UL;
#   define PI( op, d, s, o, i ) text[ n++ ] = fd_vm_instr( (op), (d), (s), (short)(o), (uint)(i) )
    PI( FD_SBPF_OP_MOV64_REG, 6, 1,    0, 0 );
    PI( FD_SBPF_OP_MOV64_REG, 7, 1,    0, 0 );
    PI( FD_SBPF_OP_ADD64_IMM, 7, 0,    0, (uint)( tail_off + into ) );
    PI( FD_SBPF_OP_MOV64_IMM, 3, 0,    0, (uint)seed );
    PI( FD_SBPF_OP_STXDW,    10, 3,  -64, 0 );
    PI( FD_SBPF_OP_MOV64_REG, 8, 10,   0, 0 );
    PI( FD_SBPF_OP_ADD64_IMM, 8, 0,    0, (uint)-64 );
    PI( FD_SBPF_OP_STXDW,     7, 8,    0, 0 );   /* seeds[0] = { r10-64, 4 } */
    PI( FD_SBPF_OP_MOV64_IMM, 4, 0,    0, 4 );
    PI( FD_SBPF_OP_STXDW,     7, 4,    8, 0 );
    PI( FD_SBPF_OP_MOV64_REG, 1, 7,    0, 0 );
    PI( FD_SBPF_OP_MOV64_IMM, 2, 0,    0, 1 );
    PI( FD_SBPF_OP_MOV64_REG, 3, 10,   0, 0 );   /* program id: zeros on the stack */
    PI( FD_SBPF_OP_ADD64_IMM, 3, 0,    0, (uint)-128 );
    PI( FD_SBPF_OP_MOV64_REG, 4, 10,   0, 0 );
    PI( FD_SBPF_OP_ADD64_IMM, 4, 0,    0, (uint)-32 );
    PI( FD_SBPF_OP_MOV64_IMM, 5, 0,    0, 0 );
    PI( FD_SBPF_OP_CALL_IMM,  0, 0,    0, 0x9377323cU ); /* sol_create_program_address */
    PI( FD_SBPF_OP_MOV64_REG, 9, 0,    0, 0 );
    for( ulong i = 0UL; i < 8UL; i++ ) PI( FD_SBPF_OP_ADD64_IMM, 8, 0, 0, 1 );
    PI( FD_SBPF_OP_LDXDW,     5, 6,   80, 0 );   /* lamports of the user: the first value that varies */
    PI( FD_SBPF_OP_STXDW,    10, 5, -200, 0 );
    PI( FD_SBPF_OP_MOV64_REG, 0, 9,    0, 0 );
    PI( FD_SBPF_OP_EXIT,      0, 0,    0, 0 );
#   undef PI

    fd_progcache_rec_t rec;
    make_rec( &rec, 0xA11C000UL + 16UL * seed + into, 0xBEEF02UL + 16UL * seed + into, 900UL + 16UL * seed + into );
    for( ulong c = 0UL; c < 90UL; c++ ) {
      venue_fixture_t fx, fx_ref;
      venue_fixture_setup( &fx,     instr_ctx, 100UL + c, 10000UL + c * 9UL, VENUE_DISC_POOL, 7UL + c, 9UL + c, VENUE_DISC_INSTR, 40UL + c, 0UL, 0, 0U, pool_len );
      venue_fixture_setup( &fx_ref, instr_ctx, 100UL + c, 10000UL + c * 9UL, VENUE_DISC_POOL, 7UL + c, 9UL + c, VENUE_DISC_INSTR, 40UL + c, 0UL, 0, 0U, pool_len );
      FD_TEST( fx.regions[ 4 ].vaddr_offset == tail_off && !( ( fx.regions[ 4 ].haddr ^ tail_off ) & 7UL ) && ( tail_off & 7UL ) == 5UL );

      ulong regs[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx.instr_data_vaddr };
      instr_ctx->instr = &fx.instr;
      FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL, (uchar const *)text, n * 8UL, text, n, 0UL, n * 8UL,
                           0UL, NULL, FD_SBPF_V3, NULL, sha, fx.regions, 5U, fx.metas, 0, 0, regs ) );
      int e1 = fd_vm_exec_cached( vm, &rec );
      ulong regs_ref[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx_ref.instr_data_vaddr };
      instr_ctx->instr = &fx_ref.instr;
      FD_TEST( fd_vm_init( ref, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL, (uchar const *)text, n * 8UL, text, n, 0UL, n * 8UL,
                           0UL, NULL, FD_SBPF_V3, NULL, sha, fx_ref.regions, 5U, fx_ref.metas, 0, 0, regs_ref ) );
      int e2 = fd_vm_exec_notrace_interp( ref );
      if( into == 3UL ) FD_TEST( e2 == FD_VM_SUCCESS );
      else              FD_TEST( e2 != FD_VM_SUCCESS );
      runs++;
      refused += (ulong)( e2 != FD_VM_SUCCESS );
      if( FD_UNLIKELY( e1 != e2 || vm->cu != ref->cu || ( !e2 && vm->reg[ 0 ] != ref->reg[ 0 ] ) ) ) {
        if( !differ ) FD_LOG_WARNING(( "seed %lu, %lu bytes in, call %lu: error %d with %lu units left, the interpreter %d with %lu",
                                       seed, into, c, e1, vm->cu, e2, ref->cu ));
        differ++;
      }
      if( c == 1UL || c == 65UL || c == 69UL ) wait_compilers();
    }
  }
  fd_vm_trjitt_get_stats( &st1 );
  instr_ctx->instr = saved_instr;
  if( FD_UNLIKELY( differ ) ) FD_LOG_ERR(( "%lu of %lu runs end differently from the interpreter", differ, runs ));
  FD_TEST( st1.spec_compiles > st0.spec_compiles && st1.spec_fast_hits > st0.spec_fast_hits );
  FD_LOG_NOTICE(( "PASS: test_prefix_unaligned_seeds (%lu runs, %lu refused, %lu specialized)", runs, refused, st1.spec_fast_hits - st0.spec_fast_hits ));
}

/* 13. Programs made at random that give up at random places.  Each is
       called until a specialized program for it is there, and then on
       paths that were not sampled, with lengths and offsets that were
       not, and with every kind of budget.  All that a call leaves has to
       be what the interpreter leaves: result, units, accounts and their
       lengths, touched flags, return data, logs, and of an error what
       the loader looks at.  The paths that end well hash the whole stack
       and heap into the account, so that a byte left there shows. */

#define GU_TEXT_MAX (2048UL)
#define GU_POOL_MAX (9001UL)
#define GU_ROOM     (GU_POOL_MAX+MAX_PERMITTED_DATA_INCREASE+64UL)
#define GU_STACK_LO (0x200000000UL)
#define GU_HEAP_LO  (0x300000000UL)

struct gu_world {
  venue_fixture_t    fx;
  uchar              shared[ GU_ROOM ] __attribute__((aligned(64)));
  uchar              own   [ GU_ROOM ] __attribute__((aligned(64)));
  fd_log_collector_t log;
  int                err;
  ulong              r0;
  ulong              cu;
  ulong              segv_vaddr;
  ulong              segv_len;
  uchar              segv_type;
  int                exec_err;
  int                exec_err_kind;
  long               resize;
  fd_txn_return_data_t ret;
};
typedef struct gu_world gu_world_t;

struct gu_prog {
  ulong text[ GU_TEXT_MAX ];
  ulong n;
  ulong pool_len;
  ulong mode_cnt; /* 1..mode_cnt are paths that are not sampled */
  int   loud;     /* a sampled path has a system call that the host keeps something of */
};
typedef struct gu_prog gu_prog_t;

static void
gu_op( gu_prog_t * p, uint op, uint d, uint s, long o, ulong i ) {
  FD_TEST( p->n<GU_TEXT_MAX );
  p->text[ p->n++ ] = fd_vm_instr( op, d, s, (short)o, (uint)i );
}

/* reg = base of a region + off */
static void
gu_addr( gu_prog_t * p, uint reg, ulong va ) {
  gu_op( p, FD_SBPF_OP_MOV64_IMM, reg, 0, 0, va>>32 );
  gu_op( p, FD_SBPF_OP_LSH64_IMM, reg, 0, 0, 32 );
  if( (uint)va ) gu_op( p, FD_SBPF_OP_ADD64_IMM, reg, 0, 0, (uint)va );
}

/* reg = the call's length or its offset, which are data */
static void
gu_len( gu_prog_t * p, uint reg ) {
  gu_op( p, FD_SBPF_OP_LDXW,      reg, 6, 18, 0 );
  gu_op( p, FD_SBPF_OP_AND64_IMM, reg, 0, 0, 0xffffff );
}

static void
gu_off( gu_prog_t * p, uint reg, uint mask ) {
  gu_op( p, FD_SBPF_OP_LDXH,      reg, 6, 21, 0 );
  gu_op( p, FD_SBPF_OP_AND64_IMM, reg, 0, 0, mask );
}

/* reg = where a system call may write: account, stack or heap */
static void
gu_dst( gu_prog_t * p, fd_rng_t * rng, uint reg, ulong sz, ulong align ) {
  ulong k = fd_rng_ulong_roll( rng, 8UL );
  if( k<5UL ) {
    ulong o = fd_ulong_align_dn( 8UL+fd_rng_ulong_roll( rng, 152UL-sz ), align );
    gu_op( p, FD_SBPF_OP_MOV64_REG, reg, 9, 0, 0 );
    gu_op( p, FD_SBPF_OP_ADD64_IMM, reg, 0, 0, o );
    if( k==4UL ) { gu_off( p, 0, 0x3ff8 ); gu_op( p, FD_SBPF_OP_ADD64_REG, reg, 0, 0, 0 ); }
  } else if( k<7UL ) {
    gu_op( p, FD_SBPF_OP_MOV64_REG, reg, 10, 0, 0 );
    gu_op( p, FD_SBPF_OP_ADD64_IMM, reg, 0, 0, (uint)-(int)( 1024UL+8UL*fd_rng_ulong_roll( rng, 128UL ) ) );
  } else {
    gu_addr( p, reg, GU_HEAP_LO+8UL*fd_rng_ulong_roll( rng, 3000UL ) );
  }
}

/* reg = anywhere on the stack, by data: also where code made for the
   program keeps words of its own */
static void
gu_wide( gu_prog_t * p, fd_rng_t * rng, uint reg ) {
  gu_addr( p, reg, GU_STACK_LO+8UL*fd_rng_ulong_roll( rng, 4000UL ) );
  gu_off( p, 0, 0xfffe );
  gu_op( p, FD_SBPF_OP_LSH64_IMM, 0,   0, 0, 2 );
  gu_op( p, FD_SBPF_OP_ADD64_REG, reg, 0, 0, 0 );
}

static void
gu_call( gu_prog_t * p, uint id ) {
  gu_op( p, FD_SBPF_OP_CALL_IMM, 0, 0, 0, id );
}

/* The hash of all of the stack and the heap to the account */
static void
gu_dump( gu_prog_t * p ) {
  gu_addr( p, 1, GU_HEAP_LO+32000UL );
  gu_addr( p, 3, GU_STACK_LO );
  gu_op( p, FD_SBPF_OP_STXDW,     1, 3,  0, 0 );
  gu_op( p, FD_SBPF_OP_MOV64_IMM, 3, 0,  0, FD_VM_STACK_MAX );
  gu_op( p, FD_SBPF_OP_STXDW,     1, 3,  8, 0 );
  gu_addr( p, 3, GU_HEAP_LO );
  gu_op( p, FD_SBPF_OP_STXDW,     1, 3, 16, 0 );
  gu_op( p, FD_SBPF_OP_MOV64_IMM, 3, 0,  0, FD_VM_HEAP_DEFAULT );
  gu_op( p, FD_SBPF_OP_STXDW,     1, 3, 24, 0 );
  gu_op( p, FD_SBPF_OP_MOV64_IMM, 2, 0,  0, 2 );
  gu_op( p, FD_SBPF_OP_MOV64_REG, 3, 9,  0, 0 );
  gu_op( p, FD_SBPF_OP_ADD64_IMM, 3, 0,  0, 16 );
  gu_call( p, 0x11f49d86U ); /* sol_sha256 */
}

static void
gu_seeds( gu_prog_t * p, fd_rng_t * rng, uint skew_mode ) {
  /* { r10-512, 8 } at r10-544.  In one of the modes the array is not aligned */
  gu_op( p, FD_SBPF_OP_LDXDW,     3, 6,    8, 0 );
  gu_op( p, FD_SBPF_OP_ADD64_IMM, 3, 0,    0, fd_rng_uint_roll( rng, 1000U ) );
  gu_op( p, FD_SBPF_OP_STXDW,    10, 3, -512, 0 );
  gu_op( p, FD_SBPF_OP_MOV64_REG, 1, 10,   0, 0 );
  gu_op( p, FD_SBPF_OP_ADD64_IMM, 1, 0,    0, (uint)-544 );
  gu_op( p, FD_SBPF_OP_LDXB,      3, 6,   17, 0 );
  if( skew_mode ) gu_op( p, FD_SBPF_OP_ADD64_REG, 1, 3, 0, 0 );
  gu_op( p, FD_SBPF_OP_MOV64_REG, 3, 10,   0, 0 );
  gu_op( p, FD_SBPF_OP_ADD64_IMM, 3, 0,    0, (uint)-512 );
  gu_op( p, FD_SBPF_OP_STXDW,     1, 3,    0, 0 );
  gu_op( p, FD_SBPF_OP_MOV64_IMM, 3, 0,    0, 8 );
  gu_op( p, FD_SBPF_OP_STXDW,     1, 3,    8, 0 );
  gu_op( p, FD_SBPF_OP_MOV64_IMM, 2, 0,    0, 1 );
  gu_op( p, FD_SBPF_OP_MOV64_REG, 3, 10,   0, 0 );
  gu_op( p, FD_SBPF_OP_ADD64_IMM, 3, 0,    0, (uint)-600 );
}

static void
gu_make( gu_prog_t * p, fd_rng_t * rng, ulong pool_off ) {
  ulong br[ 32 ];
  p->n = 0UL; p->mode_cnt = 0UL; p->loud = 0;
  /* A branch on data so early that no prefix is worth skipping: what a
     run that gives up leaves in the registers is not written over then */
  if( fd_rng_uint_roll( rng, 2U ) ) {
    gu_op( p, FD_SBPF_OP_LDXDW,     5, 2, 8, 0 );
    gu_op( p, FD_SBPF_OP_AND64_IMM, 5, 0, 0, 1 );
    gu_op( p, FD_SBPF_OP_JEQ_IMM,   5, 0, 1, 0 );
    gu_op( p, FD_SBPF_OP_ADD64_IMM, 4, 0, 0, 77 );
  }
  /* What the registers were, all of them */
  gu_op( p, FD_SBPF_OP_ADD64_REG, 7, 0, 0, 0 );
  for( uint r=3U; r<10U; r++ ) if( r!=7U ) { gu_op( p, FD_SBPF_OP_LSH64_IMM, 7, 0, 0, 3 ); gu_op( p, FD_SBPF_OP_ADD64_REG, 7, r, 0, 0 ); }
  gu_op( p, FD_SBPF_OP_MOV64_REG, 6, 2, 0, 0 );
  gu_op( p, FD_SBPF_OP_MOV64_REG, 9, 1, 0, 0 );
  gu_op( p, FD_SBPF_OP_ADD64_IMM, 9, 0, 0, pool_off );
  gu_addr( p, 8, GU_HEAP_LO );
  gu_op( p, FD_SBPF_OP_STXDW, 9, 7, 152, 0 );

  ulong ops = 3UL+fd_rng_ulong_roll( rng, 8UL );
  for( ulong i=0UL; i<ops; i++ ) {
    long o  = (long)( 8UL+fd_rng_ulong_roll( rng, 144UL ) );
    long o2 = (long)( 8UL+fd_rng_ulong_roll( rng, 144UL ) );
    long s  = -8L*(long)( 1UL+fd_rng_ulong_roll( rng, 500UL ) );
    switch( fd_rng_ulong_roll( rng, 25UL ) ) {
    case 0: case 1:
      gu_op( p, FD_SBPF_OP_LDXDW,     3, 9, o2, 0 );
      gu_op( p, FD_SBPF_OP_LDXDW,     4, 6,  8, 0 );
      gu_op( p, FD_SBPF_OP_ADD64_REG, 3, 4,  0, 0 );
      gu_op( p, FD_SBPF_OP_STXDW,     9, 3,  o, 0 );
      gu_op( p, FD_SBPF_OP_XOR64_REG, 7, 3,  0, 0 );
      break;
    case 2: { /* few bytes, also the last ones of the account */
      static uint const st[ 3 ] = { FD_SBPF_OP_STXB, FD_SBPF_OP_STXH, FD_SBPF_OP_STXW };
      ulong w = fd_rng_ulong_roll( rng, 3UL );
      long  e = (long)( p->pool_len-( 1UL<<w ) );
      gu_op( p, FD_SBPF_OP_LDXDW, 3, 6, 8, 0 );
      gu_op( p, st[ w ], 9, 3, fd_rng_uint_roll( rng, 2U ) ? e : o, 0 );
      gu_op( p, FD_SBPF_OP_ADD64_REG, 7, 3, 0, 0 );
      break;
    }
    case 3: case 4: /* somewhere in the account, or past it */
      gu_off( p, 3, 0x3ff8 );
      gu_op( p, FD_SBPF_OP_ADD64_REG, 3, 9, 0, 0 );
      if( fd_rng_uint_roll( rng, 2U ) ) { gu_op( p, FD_SBPF_OP_LDXDW, 4, 3, 8, 0 ); gu_op( p, FD_SBPF_OP_ADD64_REG, 7, 4, 0, 0 ); }
      gu_op( p, FD_SBPF_OP_ADD64_IMM, 7, 0, 0, 1 );
      gu_op( p, FD_SBPF_OP_STXDW,     3, 7, 8, 0 );
      break;
    case 5:
      gu_op( p, FD_SBPF_OP_STXDW, 10, 7, s, 0 );
      gu_off( p, 3, 0xff8 );
      gu_op( p, FD_SBPF_OP_ADD64_REG, 3, 10, 0, 0 );
      gu_op( p, FD_SBPF_OP_STXDW, 3, 7, -4096, 0 );
      gu_op( p, FD_SBPF_OP_LDXDW, 4, 10, s, 0 );
      gu_op( p, FD_SBPF_OP_ADD64_REG, 7, 4, 0, 0 );
      break;
    case 6:
      gu_op( p, FD_SBPF_OP_STXDW, 8, 7, 8L*(long)fd_rng_ulong_roll( rng, 3000UL ), 0 );
      gu_off( p, 3, 0xffff );
      gu_op( p, FD_SBPF_OP_ADD64_REG, 3, 8, 0, 0 );
      gu_op( p, FD_SBPF_OP_STXW, 3, 6, 0, 0 );
      break;
    case 7: { /* as much of the stack or the heap as the call says */
      ulong va = fd_rng_uint_roll( rng, 2U ) ? GU_STACK_LO+fd_rng_ulong_roll( rng, 5000UL ) : GU_HEAP_LO+fd_rng_ulong_roll( rng, 5000UL );
      gu_addr( p, 1, va );
      gu_op( p, FD_SBPF_OP_MOV64_IMM, 2, 0, 0, fd_rng_uint_roll( rng, 256U ) );
      gu_len( p, 3 );
      gu_call( p, 0x3770fb22U ); /* sol_memset_ */
      break;
    }
    case 8: { /* what was written there, to the account */
      ulong sz = 1UL+fd_rng_ulong_roll( rng, 100UL );
      gu_op( p, FD_SBPF_OP_MOV64_REG, 2, 10, 0, 0 );
      gu_op( p, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, (uint)-(int)( 1024UL+fd_rng_ulong_roll( rng, 500UL ) ) );
      gu_op( p, FD_SBPF_OP_STXDW, 2, 7, 0, 0 );
      gu_dst( p, rng, 1, sz, 1UL );
      gu_op( p, FD_SBPF_OP_MOV64_IMM, 3, 0, 0, sz );
      gu_call( p, 0x434371f8U ); /* sol_memmove_ */
      break;
    }
    case 9: { /* a length that is data, into the account or out of it */
      int out = (int)fd_rng_uint_roll( rng, 2U );
      gu_op( p, FD_SBPF_OP_MOV64_REG, 2, out ? 10 : 9, 0, 0 );
      gu_op( p, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, out ? (uint)-2048 : (uint)( o-(o&7L) ) );
      gu_op( p, FD_SBPF_OP_MOV64_REG, 1, out ? 9 : 10, 0, 0 );
      gu_op( p, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, out ? (uint)o : (uint)-3000 );
      gu_len( p, 3 );
      gu_call( p, 0x717cc4a3U ); /* sol_memcpy_ */
      break;
    }
    case 10:
      gu_op( p, FD_SBPF_OP_MOV64_REG, 1, 9, 0, 0 );
      gu_op( p, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, (ulong)o );
      gu_op( p, FD_SBPF_OP_MOV64_REG, 2, 9, 0, 0 );
      gu_op( p, FD_SBPF_OP_ADD64_IMM, 2, 0, 0, (ulong)o2 );
      gu_dst( p, rng, 4, 4UL, 4UL );
      gu_op( p, FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 1UL+fd_rng_ulong_roll( rng, 40UL ) );
      gu_call( p, 0x5fdcde31U ); /* sol_memcmp_ */
      break;
    case 11: case 12:
      gu_seeds( p, rng, 1U );
      gu_dst( p, rng, 4, 32UL, 1UL );
      gu_call( p, 0x9377323cU ); /* sol_create_program_address */
      /* On the curve or not differs from call to call */
      gu_op( p, FD_SBPF_OP_ADD64_REG, 7, 0, 0, 0 );
      break;
    case 13: case 14:
      gu_seeds( p, rng, 1U );
      gu_dst( p, rng, 4, 32UL, 1UL );
      gu_dst( p, rng, 5, 1UL,  1UL );
      gu_call( p, 0x48504a38U ); /* sol_try_find_program_address */
      gu_op( p, FD_SBPF_OP_ADD64_REG, 7, 0, 0, 0 );
      break;
    case 15:
      gu_seeds( p, rng, 1U );
      gu_dst( p, rng, 3, 32UL, 1UL );
      gu_call( p, 0x11f49d86U ); /* sol_sha256 */
      break;
    case 16: { /* its length differs from call to call */
      gu_dst( p, rng, 1, 40UL, 1UL );
      gu_op( p, FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 40 );
      gu_dst( p, rng, 3, 32UL, 1UL );
      gu_call( p, 0x5d2245e4U ); /* sol_get_return_data */
      gu_op( p, FD_SBPF_OP_ADD64_REG, 7, 0, 0, 0 );
      break;
    }
    case 17:
      gu_call( p, 0x85532d94U ); /* sol_get_stack_height */
      gu_op( p, FD_SBPF_OP_ADD64_REG, 7, 0, 0, 0 );
      break;
    case 18: /* frames far down, and a word there */
      gu_addr( p, 3, GU_STACK_LO+8UL*fd_rng_ulong_roll( rng, 32000UL ) );
      gu_op( p, FD_SBPF_OP_STXDW, 3, 6, 0, 0 );
      gu_op( p, FD_SBPF_OP_LDXDW, 4, 3, 0, 0 );
      break;
    case 19:
      gu_wide( p, rng, 3 );
      gu_op( p, FD_SBPF_OP_STXDW, 3, 7, 0, 0 );
      break;
    case 20:
      gu_wide( p, rng, 3 );
      gu_op( p, FD_SBPF_OP_LDXDW, 4, 3, 0, 0 );
      gu_op( p, FD_SBPF_OP_ADD64_REG, 7, 4, 0, 0 );
      break;
    case 21:
      gu_wide( p, rng, 1 );
      gu_op( p, FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 1U+fd_rng_uint_roll( rng, 255U ) );
      gu_op( p, FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 1U+fd_rng_uint_roll( rng, 200U ) );
      gu_call( p, 0x3770fb22U ); /* sol_memset_ */
      break;
    case 22:
      gu_wide( p, rng, 2 );
      gu_op( p, FD_SBPF_OP_MOV64_REG, 1, 9, 0, 0 );
      gu_op( p, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 8 );
      gu_op( p, FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 1U+fd_rng_uint_roll( rng, 128U ) );
      gu_call( p, 0x717cc4a3U ); /* sol_memcpy_ */
      break;
    case 23:
      if( fd_rng_uint_roll( rng, 3U ) ) break;
      p->loud = 1;
      gu_op( p, FD_SBPF_OP_STXDW, 9, 7, 144, 0 );
      gu_op( p, FD_SBPF_OP_MOV64_REG, 1, 9, 0, 0 );
      gu_op( p, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 144-24 );
      gu_op( p, FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 32 );
      gu_call( p, fd_rng_uint_roll( rng, 2U ) ? 0xa226d3ebU : 0x7ef088caU ); /* set_return_data, log_pubkey */
      break;
    default:
      gu_op( p, FD_SBPF_OP_STXDW, 9, 7, o, 0 );
      break;
    }
    if( p->mode_cnt<8UL && fd_rng_uint_roll( rng, 2U ) ) {
      gu_op( p, FD_SBPF_OP_LDXB, 3, 6, 16, 0 );
      br[ p->mode_cnt++ ] = p->n;
      gu_op( p, FD_SBPF_OP_JEQ_IMM, 3, 0, 0, p->mode_cnt );
    }
  }
  if( !p->mode_cnt ) {
    gu_op( p, FD_SBPF_OP_LDXB, 3, 6, 16, 0 );
    br[ p->mode_cnt++ ] = p->n;
    gu_op( p, FD_SBPF_OP_JEQ_IMM, 3, 0, 0, p->mode_cnt );
  }
  gu_op( p, FD_SBPF_OP_STXDW,     9, 7, 144, 0 );
  gu_op( p, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0 );
  gu_op( p, FD_SBPF_OP_EXIT,      0, 0, 0, 0 );

  for( ulong m=0UL; m<p->mode_cnt; m++ ) {
    p->text[ br[ m ] ] = fd_vm_instr( FD_SBPF_OP_JEQ_IMM, 3, 0, (short)( p->n-br[ m ]-1UL ), (uint)( m+1UL ) );
    gu_op( p, FD_SBPF_OP_STXDW, 9, 7, 144, 0 );
    ulong how = fd_rng_ulong_roll( rng, 11UL );
    switch( how ) {
    case 0: /* what the host keeps: a line of the log */
    case 1: /* the return data */
      gu_op( p, FD_SBPF_OP_MOV64_REG, 1, 9, 0, 0 );
      gu_op( p, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 144 );
      gu_op( p, FD_SBPF_OP_MOV64_IMM, 2, 0, 0, 8 );
      gu_op( p, FD_SBPF_OP_CALL_IMM, 0, 0, 0, how ? 0xa226d3ebU : 0x7ef088caU ); /* set_return_data, log_pubkey */
      gu_dump( p );
      break;
    case 2: /* the account grows, and the path before is gone over again */
      gu_op( p, FD_SBPF_OP_STXDW, 9, 7, (long)( p->pool_len+fd_rng_ulong_roll( rng, 9000UL ) ), 0 );
      gu_dump( p );
      break;
    case 3: /* no such address */
      gu_op( p, FD_SBPF_OP_LDXDW, 3, 9, (long)( p->pool_len+fd_rng_ulong_roll( rng, 9000UL ) ), 0 );
      break;
    case 4: /* a system call that is refused */
      gu_seeds( p, rng, 0U );
      gu_op( p, FD_SBPF_OP_ADD64_IMM, 1, 0, 0, 3 );
      gu_op( p, FD_SBPF_OP_MOV64_REG, 4, 9, 0, 0 );
      gu_call( p, 0x9377323cU );
      break;
    case 5:
      gu_op( p, FD_SBPF_OP_JA, 0, 0, -1, 0 );
      break;
    case 6:
      gu_op( p, FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 0 );
      gu_op( p, FD_SBPF_OP_DIV64_REG, 7, 3, 0, 0 );
      break;
    default:
      gu_dump( p );
      break;
    }
    gu_op( p, FD_SBPF_OP_MOV64_IMM, 0, 0, 0, how==7UL ? 77 : 0 );
    gu_op( p, FD_SBPF_OP_EXIT, 0, 0, 0, 0 );
  }
}

struct gu_in {
  ulong seed;
  ulong amount;
  ulong flag;
  ulong cu;
  int   unown; /* the account's data has to be copied before the first store */
  int   track; /* and the chunks stored to are noted */
  int   early; /* it is an early run, whose reads count */
  ulong other; /* chunks of the account that have other bytes */
};
typedef struct gu_in gu_in_t;

static void
gu_run( fd_exec_instr_ctx_t * instr_ctx,
        gu_world_t *          w,
        gu_prog_t const *     p,
        gu_in_t const *       in,
        fd_progcache_rec_t *  rec, /* NULL: interpreter */
        fd_exec_payer_t *     payer ) {
  venue_fixture_t * f = &w->fx;
  venue_fixture_setup( f, instr_ctx, in->seed, 10000UL+in->seed, VENUE_DISC_POOL, 0UL, 0UL, VENUE_DISC_INSTR, in->amount, in->flag, in->unown, 0U, p->pool_len );
  for( ulong i=0UL; i<sizeof(w->shared); i++ ) w->shared[ i ] = (uchar)( i<p->pool_len ? fd_ulong_hash( i^( in->seed<<20 ) )>>9 : 0xEEUL );
  FD_STORE( ulong, w->shared, VENUE_DISC_POOL );
  uint shift = fd_wavestate_chunk_shift( p->pool_len );
  if( in->other ) for( ulong i=0UL; i<p->pool_len; i++ ) if( ( in->other>>fd_ulong_min( i>>shift, 63UL ) ) & 1UL ) w->shared[ i ] ^= 0xA5;
  memcpy( w->own, w->shared, sizeof(w->own) );
  if( in->unown ) memset( w->own, 0xDD, sizeof(w->own) );
  f->acc[ 1 ].prior_data = w->shared;
  f->acc[ 1 ]._own       = w->own;
  f->acc[ 1 ].data       = in->unown ? w->shared : w->own;
  f->regions[ 3 ].haddr  = (ulong)f->acc[ 1 ].data;
  if( in->track ) f->acc[ 1 ]._dirty_shift = FD_EXEC_PAYER_VM_SHIFT_MIN;
  if( in->early ) f->acc[ 1 ]._dirty_shift = (uchar)shift; /* as fd_exec_early.c */

  fd_txn_out_t * out = instr_ctx->txn_out;
  out->details.accounts_resize_delta = 0L;
  memset( &out->err, 0, sizeof(out->err) );
  memset( &out->details.return_data, 0, sizeof(out->details.return_data) );
  out->details.return_data.len = in->amount%41UL;
  memset( out->details.return_data.data, (int)in->seed, out->details.return_data.len );
  memset( out->details.return_data.program_id.uc, 0x5A, 32UL );
  fd_log_collector_init( &w->log, 1 );
  fd_log_collector_t * was = instr_ctx->runtime->log.log_collector;
  instr_ctx->runtime->log.log_collector = &w->log;
  instr_ctx->instr = &f->instr;

  fd_sha256_t _sha[ 1 ]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [ 1 ]; fd_vm_t     * vm  = fd_vm_join( fd_vm_new( _vm ) );
  ulong regs[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, f->instr_data_vaddr };
  if( payer ) {
    fd_acc_t * accs[ 3 ] = { &f->acc[ 0 ], &f->acc[ 1 ], &f->prog_acc };
    fd_exec_payer_begin_mask( payer, 0U );
    fd_exec_payer_track_init( payer, 3UL, accs );
  }
  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, in->cu, (uchar const *)p->text, p->n*8UL, p->text, p->n, 0UL, p->n*8UL,
                       0UL, NULL, FD_SBPF_V3, NULL, sha, f->regions, 5U, f->metas, 0, 0, regs ) );
  if( payer ) fd_exec_payer_vm_enter( payer, vm );
  w->err = rec ? fd_vm_exec_cached( vm, rec ) : fd_vm_exec_notrace_interp( vm );
  if( payer ) { fd_exec_payer_vm_leave( payer ); fd_exec_payer_end(); }
  instr_ctx->runtime->log.log_collector = was;
  w->r0            = vm->reg[ 0 ];
  w->cu            = vm->cu;
  w->segv_vaddr    = vm->segv_vaddr;
  w->segv_len      = vm->segv_access_len;
  w->segv_type     = vm->segv_access_type;
  w->exec_err      = out->err.exec_err;
  w->exec_err_kind = out->err.exec_err_kind;
  w->resize        = out->details.accounts_resize_delta;
  w->ret           = out->details.return_data;
}

/* What differs, or NULL */
static char const *
gu_diff( gu_world_t const * a,
         gu_world_t const * b ) {
  if( a->err!=b->err ) return "error";
  if( a->cu !=b->cu  ) return "units";
  if( a->log.buf_sz!=b->log.buf_sz || a->log.log_sz!=b->log.log_sz || a->log.warn!=b->log.warn || memcmp( a->log.buf, b->log.buf, a->log.buf_sz ) ) return "log";
  if( a->ret.len!=b->ret.len || memcmp( a->ret.data, b->ret.data, a->ret.len ) || memcmp( &a->ret.program_id, &b->ret.program_id, 32UL ) ) return "return data";
  if( a->exec_err!=b->exec_err || a->exec_err_kind!=b->exec_err_kind ) return "error of the instruction";
  if( a->err ) {
    /* See fd_bpf_execute: which error the transaction ends with */
    if( ( a->err==FD_VM_ERR_EBPF_ACCESS_VIOLATION || a->exec_err==FD_VM_ERR_EBPF_ACCESS_VIOLATION ) &&
        ( a->segv_vaddr!=b->segv_vaddr || ( a->segv_vaddr!=ULONG_MAX && ( a->segv_len!=b->segv_len || a->segv_type!=b->segv_type ) ) ) ) return "place of the access violation";
    return NULL; /* the stores are undone */
  }
  if( a->r0!=b->r0 ) return "r0";
  if( a->resize!=b->resize ) return "growth";
  fd_acc_t const * x = &a->fx.acc[ 1 ]; fd_acc_t const * y = &b->fx.acc[ 1 ];
  if( x->data_len!=y->data_len || a->fx.regions[ 3 ].region_sz!=b->fx.regions[ 3 ].region_sz ) return "length";
  if( memcmp( x->data, y->data, x->data_len ) ) return "account";
  if( memcmp( a->fx.user_own, b->fx.user_own, VENUE_USER_DSZ ) ) return "account that is only read";
  if( memcmp( a->fx.ser_buf, b->fx.ser_buf, sizeof(a->fx.ser_buf) ) ) return "input";
  if( a->fx.touched[ 0 ]!=b->fx.touched[ 0 ] || a->fx.touched[ 1 ]!=b->fx.touched[ 1 ] ) return "touched";
  return NULL;
}

static void
test_specialize_gives_up( fd_exec_instr_ctx_t * instr_ctx,
                          ulong                 seed0,
                          ulong                 progs ) {
  if( fd_vm_trjitt_mode()!=FD_VM_TRJITT_MODE_TIERED || !fd_vm_trjitt_lib_handle() ) return;
  __typeof__(instr_ctx->instr) saved_instr = instr_ctx->instr;
  __typeof__(instr_ctx->txn_out->err) saved_err = instr_ctx->txn_out->err;
  fd_txn_return_data_t saved_ret = instr_ctx->txn_out->details.return_data;
  fd_vm_trjitt_set_online_specialize( 1 );
  fd_vm_trjitt_set_verify_specialize( 0 );
  static gu_prog_t  p[ 1 ];
  static gu_world_t w[ 3 ];
  static fd_exec_payer_t pay[ 2 ];
  static ulong const lens [ 5 ] = { 165UL, 200UL, 1024UL, 5000UL, GU_POOL_MAX };
  static ulong const sizes[ 14 ] = { 0UL, 1UL, 8UL, 64UL, 65UL, 120UL, 512UL, 513UL, 3000UL, 20000UL, 200000UL, 262144UL, 262145UL, 0xffffffUL };
  ulong forwards = 0UL;
  ulong bad = 0UL, runs = 0UL, failed = 0UL, with_kind = 0UL, hits = 0UL, over = 0UL, over_ok = 0UL, over_err = 0UL, fast = 0UL, skipped = 0UL, bad_marks = 0UL, refused = 0UL, over_early = 0UL, marked = 0UL, others = 0UL, loud = 0UL;
  for( ulong s=seed0; s<seed0+progs; s++ ) {
    fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, (uint)s, 7UL ) );
    p->pool_len = lens[ fd_rng_ulong_roll( rng, 5UL ) ];
    gu_make( p, rng, 96UL+VENUE_USER_DSZ+MAX_PERMITTED_DATA_INCREASE+8UL+88UL );
    fd_progcache_rec_t rec;
    make_rec( &rec, 0x61BE000000UL+s, 0x61BF000000UL+s, 5000UL+s );
    fd_vm_trjitt_stats_t k0, s0, s1;
    fd_vm_trjitt_get_stats( &k0 );
    int usable = 1;
    for( ulong c=0UL; c<200UL; c++ ) {
      gu_in_t in = { .seed = 1UL+fd_rng_ulong_roll( rng, 1UL<<30 ), .amount = fd_rng_ulong( rng )>>40, .cu = 1400000UL };
      ulong mode = 0UL, n = 1UL+fd_rng_ulong_roll( rng, 64UL ), off = 8UL*fd_rng_ulong_roll( rng, 2UL ), skew = 0UL;
      if( c>=80UL ) {
        uint r = fd_rng_uint( rng );
        if( r&3U      ) mode = 1UL+fd_rng_ulong_roll( rng, p->mode_cnt );
        if( !(r& 28U) ) n    = sizes[ fd_rng_ulong_roll( rng, 14UL ) ];
        if( !(r& 96U) ) off  = fd_rng_ulong( rng )&0xffffUL;
        if( !(r&1792U)) skew = 1UL+fd_rng_ulong_roll( rng, 8UL );
        in.unown = !!( r&2048U );
        in.track = !!( r&4096U );
        in.early = !( r&24576U );
        if( in.early ) { in.unown = 1; in.track = 0; }
      }
      in.flag = mode | skew<<8 | n<<16 | off<<40;
      gu_run( instr_ctx, &w[ 0 ], p, &in, NULL, NULL );
      if( c<80UL ) {
        if( w[ 0 ].err || w[ 0 ].r0 ) { usable = 0; break; }
      } else {
        /* Too few units, by any number, and just enough */
        ulong used = in.cu-w[ 0 ].cu;
        uint  r    = fd_rng_uint_roll( rng, 8U );
        if( r<4U ) {
          in.cu = r==0U ? used : r==1U ? fd_ulong_sat_sub( used, 1UL+fd_rng_ulong_roll( rng, 20UL ) ) : fd_rng_ulong_roll( rng, fd_ulong_min( used, r==2U ? 3000UL : used )+1UL );
          gu_run( instr_ctx, &w[ 0 ], p, &in, NULL, NULL );
        }
      }
      fd_vm_trjitt_get_stats( &s0 );
      gu_run( instr_ctx, &w[ 1 ], p, &in, &rec, in.early ? &pay[ 0 ] : NULL );
      fd_vm_trjitt_get_stats( &s1 );
      ulong committed = s1.spec_kind_forward-s0.spec_kind_forward;
      ulong gave_up = s1.spec_kind_handovers-s0.spec_kind_handovers-committed;
      forwards += committed;
      char const * what = gu_diff( &w[ 0 ], &w[ 1 ] );
      if( !what && in.unown && memcmp( w[ 0 ].shared, w[ 1 ].shared, sizeof(w[ 0 ].shared) ) ) what = "shared version";
      if( FD_UNLIKELY( what ) ) {
        if( bad<40UL ) FD_LOG_WARNING(( "program %lu call %lu (mode %lu n %lu off %lu skew %lu cu %lu unown %d track %d early %d, gave up %lu, kind %lu fast %lu): %s differs: err %d and %d, left %lu and %lu, exec_err %d/%d and %d/%d, touched %u and %u",
                                        s, c, mode, n, off, skew, in.cu, in.unown, in.track, in.early, gave_up, s1.spec_kind_hits-s0.spec_kind_hits, s1.spec_fast_hits-s0.spec_fast_hits, what,
                                        w[ 0 ].err, w[ 1 ].err, w[ 0 ].cu, w[ 1 ].cu, w[ 0 ].exec_err, w[ 0 ].exec_err_kind, w[ 1 ].exec_err, w[ 1 ].exec_err_kind, (uint)w[ 0 ].fx.touched[ 1 ], (uint)w[ 1 ].fx.touched[ 1 ] ));
        bad++;
      }
      runs++; failed += !!w[ 0 ].err;
      over += gave_up; over_ok += gave_up && !w[ 0 ].err; over_err += gave_up && w[ 0 ].err; over_early += gave_up && in.early;
      if( in.early ) {
        /* What the ordinary program reads and stores to, a specialized
           one says as well */
        fd_vm_trjitt_set_online_specialize( 0 );
        gu_run( instr_ctx, &w[ 2 ], p, &in, &rec, &pay[ 1 ] );
        fd_vm_trjitt_set_online_specialize( 1 );
        fd_exec_read_track_t const * t = &pay[ 0 ].track[ 1 ], * u = &pay[ 1 ].track[ 1 ];
        ulong dt = opn_written( &w[ 1 ].fx.acc[ 1 ] ), du = opn_written( &w[ 2 ].fx.acc[ 1 ] );
        marked += t->read_chunks && t->read_chunks!=~0UL;
        if( gave_up && ( ( u->read_chunks & ~t->read_chunks ) || ( u->data_read_touched && !t->data_read_touched ) || ( !w[ 0 ].err && ( du & ~dt ) ) ) ) {
          if( bad_marks++<20UL ) FD_LOG_WARNING(( "program %lu call %lu mode %lu: marks: read %016lx, ordinary %016lx, stored %016lx, ordinary %016lx (err %d)", s, c, mode, t->read_chunks, u->read_chunks, dt, du, w[ 0 ].err ));
        }
        /* Whatever is in the chunks that it neither says it read nor
           stored to, the program does the same: that is what its result
           is taken for when others wrote there */
        ulong all = fd_wavestate_chunk_range_mask( 0UL, p->pool_len, fd_wavestate_chunk_shift( p->pool_len ) );
        ulong wr  = w[ 1 ].err ? 0UL : dt;
        in.other = all & ~( t->read_chunks | wr );
        if( in.other ) {
          others++;
          gu_run( instr_ctx, &w[ 2 ], p, &in, NULL, NULL );
          char const * dep = w[ 2 ].err!=w[ 1 ].err ? "error" : w[ 2 ].cu!=w[ 1 ].cu ? "units" : !w[ 1 ].err && w[ 2 ].r0!=w[ 1 ].r0 ? "r0" :
                             w[ 2 ].log.buf_sz!=w[ 1 ].log.buf_sz || memcmp( w[ 2 ].log.buf, w[ 1 ].log.buf, w[ 1 ].log.buf_sz ) ? "log" : NULL;
          if( !dep && !w[ 1 ].err ) {
            if( w[ 2 ].fx.acc[ 1 ].data_len!=w[ 1 ].fx.acc[ 1 ].data_len ) dep = "length";
            else for( ulong i=0UL; i<p->pool_len; i++ ) {
              if( ( ( wr>>fd_ulong_min( i>>fd_wavestate_chunk_shift( p->pool_len ), 63UL ) ) & 1UL ) && w[ 2 ].fx.acc[ 1 ].data[ i ]!=w[ 1 ].fx.acc[ 1 ].data[ i ] ) { dep = "account"; break; }
            }
          }
          if( FD_UNLIKELY( dep ) ) {
            if( bad_marks++<20UL ) FD_LOG_WARNING(( "program %lu call %lu mode %lu (gave up %lu, kind %lu fast %lu): %s depends on chunks that it does not say it read: read %016lx, stored %016lx (err %d and %d)",
                                                    s, c, mode, gave_up, s1.spec_kind_hits-s0.spec_kind_hits, s1.spec_fast_hits-s0.spec_fast_hits, dep, t->read_chunks, dt, w[ 1 ].err, w[ 2 ].err ));
          }
        }
      }
      if( c==1UL || c==65UL || c==69UL || c==79UL ) wait_compilers();
      if( c==79UL ) {
        fd_vm_trjitt_get_stats( &s1 );
        if( s1.spec_kind_hits==k0.spec_kind_hits && s1.spec_kind_handovers==k0.spec_kind_handovers ) refused++;
        else with_kind++;
      }
    }
    skipped += !usable; loud += usable && p->loud;
    fd_vm_trjitt_get_stats( &s1 );
    hits += s1.spec_kind_hits-k0.spec_kind_hits;
    fast += s1.spec_fast_hits-k0.spec_fast_hits;
    fd_rng_delete( fd_rng_leave( rng ) );
  }
  instr_ctx->instr = saved_instr;
  instr_ctx->txn_out->err = saved_err;
  instr_ctx->txn_out->details.return_data = saved_ret;
  instr_ctx->txn_out->details.accounts_resize_delta = 0L;
  FD_LOG_NOTICE(( "%lu programs (%lu specialized at their end, %lu not, %lu of no use), %lu calls, %lu of them fail; %lu specialized, %lu forward, %lu gave up (%lu then ended well, %lu failed, %lu early), %lu skipped a prefix; %lu programs tell the host something, %lu early runs read a part, %lu run again with other bytes; %lu differ, %lu marks missing",
                  progs, with_kind, refused, skipped, runs, failed, hits, forwards, over, over_ok, over_err, over_early, fast, loud, marked, others, bad, bad_marks ));
  FD_TEST( !bad && !bad_marks );
  FD_TEST( progs<8UL || ( over_ok && over_err && hits && marked && others ) );
  FD_LOG_NOTICE(( "PASS: test_specialize_gives_up" ));
}

/* 14. Programs with the same text and other read-only data, in the shared
       code region: an upgrade that changes a constant, under one address.
       What a specialization has worked in from the one must not be used
       for the other. */

#define ORO_RO_SZ (64UL)

static void
test_specialize_other_rodata( fd_exec_instr_ctx_t * instr_ctx ) {
  char const * lib = fd_ed_env_cstr( "EMBERDANCER_TRJITT_LIB" );
  if( fd_vm_trjitt_mode()!=FD_VM_TRJITT_MODE_TIERED || !fd_vm_trjitt_lib_handle() || !lib ) return;
  __typeof__(instr_ctx->instr) saved_instr = instr_ctx->instr;
  fd_progcache_t *             saved_pc    = instr_ctx->runtime->progcache;
  fd_vm_trjitt_set_online_specialize( 1 );
  fd_vm_trjitt_set_verify_specialize( 0 );

  ulong text[ 64 ];
  ulong n = 0UL;
# define PI( op, d, s, o, i ) text[ n++ ] = fd_vm_instr( (op), (d), (s), (short)(o), (uint)(i) )
  PI( FD_SBPF_OP_MOV64_REG, 6, 2, 0, 0 );
  PI( FD_SBPF_OP_MOV64_REG, 9, 1, 0, 0 );
  PI( FD_SBPF_OP_ADD64_IMM, 9, 0, 0, 96UL+VENUE_USER_DSZ+MAX_PERMITTED_DATA_INCREASE+96UL ); /* the account's data */
  PI( FD_SBPF_OP_MOV64_IMM, 3, 0, 0, 0 );
  PI( FD_SBPF_OP_LDXDW,     4, 3, 8, 0 );                                                    /* the constant */
  for( ulong i=0UL; i<20UL; i++ ) PI( FD_SBPF_OP_ADD64_IMM, 4, 0, 0, i );
  PI( FD_SBPF_OP_LDXDW,     5, 6, 8, 0 );                                                    /* the amount */
  PI( FD_SBPF_OP_ADD64_REG, 4, 5, 0, 0 );
  PI( FD_SBPF_OP_STXDW,     9, 4, 8, 0 );
  PI( FD_SBPF_OP_MOV64_IMM, 0, 0, 0, 0 );
  PI( FD_SBPF_OP_EXIT,      0, 0, 0, 0 );
# undef PI

  /* Records 0 and 1 are the versions, 2 is the first one again */
# define ORO_SLOT_SZ (4096UL)
  uchar * data = aligned_alloc( 4096UL, 4UL*ORO_SLOT_SZ );
  static fd_progcache_t pc[ 1 ];
  memset( pc, 0, sizeof(fd_progcache_t) );
  pc->join->rec.ele   = aligned_alloc( alignof(fd_progcache_rec_t), 3UL*sizeof(fd_progcache_rec_t) );
  pc->join->rec.max   = 3UL;
  pc->join->data_base = (void *)data;
  FD_TEST( data && pc->join->rec.ele );
  memset( data, 0, 4UL*ORO_SLOT_SZ );
  for( ulong i=0UL; i<3UL; i++ ) {
    fd_progcache_rec_t * rec = &pc->join->rec.ele[ i ];
    make_rec( rec, 0x0DA7AUL, 0x0DA7BUL, 1000UL+i );
    rec->text_cnt      = (uint)n;
    rec->text_sz       = (uint)( 8UL*n );
    rec->text_off      = (uint)ORO_RO_SZ;
    rec->rodata_sz     = (uint)ORO_RO_SZ;
    rec->calldests_off = UINT_MAX;
    rec->sbpf_version  = 3;
    rec->exists        = 1;
    rec->data_gaddr    = ( i+1UL )*ORO_SLOT_SZ;
    atomic_store_explicit( &rec->lock.value, (ushort)1, memory_order_release );
    uchar * val = data+rec->data_gaddr;
    memset( val, 0x11, ORO_RO_SZ );
    FD_STORE( ulong, val+8UL, i==1UL ? 2000000UL : 1000000UL );
    memcpy( val+ORO_RO_SZ, text, 8UL*n );
  }
  fd_jit_harness_t * jit = fd_jit_harness_new( lib, pc->join, FD_VM_JITCODE_POLICY_TIERED, 16UL<<20, 1U, NULL, NULL );
  FD_TEST( jit );
  instr_ctx->runtime->progcache = pc;

  fd_sha256_t _sha[ 1 ]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );
  fd_vm_t     _vm [ 1 ]; fd_vm_t     * vm  = fd_vm_join( fd_vm_new( _vm ) );
  ulong wrong[ 3 ] = {0}, special[ 3 ] = {0};
  for( ulong i=0UL; i<3UL; i++ ) {
    fd_progcache_rec_t const * rec = &pc->join->rec.ele[ i ];
    uchar const *              val = data+rec->data_gaddr;
    fd_vm_trjitt_stats_t s0, s1;
    fd_vm_trjitt_get_stats( &s0 );
    for( ulong c=0UL; c<3000UL; c++ ) {
      venue_fixture_t fx;
      ulong amount = 1UL+c*7UL;
      venue_fixture_setup( &fx, instr_ctx, 100UL+c, 10000UL+c, VENUE_DISC_POOL, 7UL, 9UL, VENUE_DISC_INSTR, amount, 0UL, 0, 0U, 0UL );
      ulong regs[ FD_VM_REG_CNT ] = { 0UL, FD_VM_MEM_MAP_INPUT_REGION_START, fx.instr_data_vaddr };
      instr_ctx->instr = &fx.instr;
      FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, 50000UL, val, ORO_RO_SZ, (ulong const *)( val+ORO_RO_SZ ), n, ORO_RO_SZ, 8UL*n,
                           0UL, NULL, FD_SBPF_V3, NULL, sha, fx.regions, 5U, fx.metas, 0, 0, regs ) );
      FD_TEST( fd_vm_exec_cached( vm, rec )==FD_VM_SUCCESS && !vm->reg[ 0 ] && vm->cu==50000UL-n );
      ulong want = FD_LOAD( ulong, val+8UL )+190UL+amount;
      ulong got  = FD_LOAD( ulong, fx.pool_own+8UL );
      if( FD_UNLIKELY( got!=want ) ) {
        if( !wrong[ i ]++ ) FD_LOG_WARNING(( "record %lu call %lu: stored %lu, expected %lu", i, c, got, want ));
      }
      if( c%16UL==15UL && c<1024UL ) { fd_vm_trjitt_flush(); fd_jit_harness_wait_idle( jit ); }
    }
    fd_vm_trjitt_get_stats( &s1 );
    special[ i ] = s1.spec_kind_hits-s0.spec_kind_hits + s1.spec_fast_hits-s0.spec_fast_hits;
  }
  fd_vm_jitcode_stats_t const * js = &fd_jit_harness_code( jit )->stats;
  FD_LOG_NOTICE(( "other read-only data: %lu, %lu and %lu calls specialized, %lu, %lu and %lu wrong; %lu entries, %lu shared",
                  special[ 0 ], special[ 1 ], special[ 2 ], wrong[ 0 ], wrong[ 1 ], wrong[ 2 ], js->entry_cnt, js->shared_hits ));
  FD_TEST( !fd_vm_trjitt_attach( NULL, NULL ) );
  fd_jit_harness_delete( jit );
  instr_ctx->instr              = saved_instr;
  instr_ctx->runtime->progcache = saved_pc;
  free( pc->join->rec.ele );
  free( data );
  FD_TEST( special[ 0 ] && special[ 2 ] && js->shared_hits ); /* the first and the last share all of it */
  FD_TEST( !wrong[ 0 ] && !wrong[ 1 ] && !wrong[ 2 ] );
  FD_LOG_NOTICE(( "PASS: test_specialize_other_rodata" ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  FD_TEST( !setenv( "EMBERDANCER_JIT_SCRATCH_CHECK", "1", 1 ) );
  FD_TEST( !setenv( "EMBERDANCER_LAZY_SLOTS", "100000", 0 ) );
  FD_TEST( !fd_vm_trjitt_init_from_env() );

  fd_exec_instr_ctx_t * instr_ctx = calloc( 1UL, sizeof(fd_exec_instr_ctx_t) );
  fd_runtime_t *        runtime   = calloc( 1UL, sizeof(fd_runtime_t) );
  fd_bank_t *           bank      = calloc( 1UL, sizeof(fd_bank_t) );
  fd_txn_out_t *        txn_out   = calloc( 1UL, sizeof(fd_txn_out_t) );
  FD_TEST( instr_ctx && runtime && bank && txn_out );

  test_vm_minimal_exec_instr_ctx( instr_ctx, runtime, bank, txn_out );

  test_scratch_stack_and_256k_heap_isolation( instr_ctx );
  {
    fd_vm_trjitt_stats_t st0, st1;
    fd_vm_trjitt_get_stats( &st0 );
    ulong runs = test_leftovers( instr_ctx );
    fd_vm_trjitt_get_stats( &st1 );
    if( fd_vm_trjitt_mode()!=FD_VM_TRJITT_MODE_INTERP ) {
      ulong native = st1.native_calls-st0.native_calls;
      FD_LOG_NOTICE(( "%lu of %lu runs native, %lu bytes looked at per run, %lu stores extended the open part",
                      native, runs, ( st1.scratch_bytes-st0.scratch_bytes )/fd_ulong_max( native, 1UL ), st1.store_extends-st0.store_extends ));
      FD_TEST( native>runs/2UL && st1.store_extends>st0.store_extends );
      FD_TEST( ( st1.scratch_bytes-st0.scratch_bytes )/native<FD_VM_STACK_MAX ); /* the bound is in effect */
    }
  }
  test_leftovers_multi3( instr_ctx );
  test_heap_ends( instr_ctx );
  test_cow_region0_and_syscall_account_growth( instr_ctx );
  test_data_moves_at_first_store( instr_ctx );
  test_memory_syscalls( instr_ctx );
  test_tracked_chunks( instr_ctx );
  test_payer( instr_ctx );
  test_payer_access( instr_ctx );
  test_lazy_read_progressive_prefix( instr_ctx );
  test_open_chunks( instr_ctx );
  test_mega_elf_lazy_autotier_multithread();
  test_reserve_handover( instr_ctx );
  test_online_venue_specialize( instr_ctx );
  test_specialize_handover( instr_ctx );
  test_prefix_unaligned_seeds( instr_ctx );
  test_specialize_gives_up( instr_ctx, 1UL, 48UL );
  test_three_tier_promotion_and_cold_burst( instr_ctx );
  test_hardening_hash_churn_and_clock_eviction( instr_ctx );
  test_specialize_other_rodata( instr_ctx );

  free( txn_out );
  free( bank );
  free( runtime );
  free( instr_ctx );

  /* On the interpreter these tests compare it with itself. */
  int native = fd_vm_trjitt_mode()!=FD_VM_TRJITT_MODE_INTERP && !!fd_vm_trjitt_lib_handle();
  FD_LOG_NOTICE(( "%s", native ? "pass" : "pass, but native code was skipped: no JIT library (EMBERDANCER_TRJITT_LIB)" ));
  fd_halt();
  return native ? 0 : 77; /* 77: skipped, see contrib/test/run_unit_tests.sh */
}
