#define _GNU_SOURCE
#include "fd_vm_syscall_pda.c" /* for the shared table */
#include "../test_vm_util.h"
#include "../../../ballet/ed25519/fd_curve25519.h"

#include <pthread.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

/* test_vm_syscall_pda checks sol_try_find_program_address and
   sol_create_program_address against a derivation written out here
   from the definition, and checks that the per-thread memo cache
   changes nothing a program or the runtime can see: return code, r0,
   remaining compute units, the error recorded for logging, and every
   byte of VM memory.  Each case runs three times (cache off, cache on
   and cold, cache on and warm) and the three observations must be
   identical. */

#define HEAP_VADDR (FD_VM_MEM_MAP_HEAP_REGION_START)

/* Layout of the test inputs in the VM heap */
#define OFF_VECS   (0UL)     /* 17 fd_vm_vec_t */
#define OFF_PROG   (512UL)   /* 32 byte program id */
#define OFF_OUT    (576UL)   /* 32 byte address out */
#define OFF_BUMP   (640UL)   /* 1 byte bump out */
#define OFF_SEEDS  (1024UL)  /* seed bytes, 64 bytes apart */
#define HEAP_USED  (4096UL)

typedef struct {
  ulong seeds_cnt;
  ulong seed_sz[ 17 ];
  uchar seed   [ 17 ][ 64 ];
  uchar prog   [ 32 ];
} pda_in_t;

typedef struct {
  int   ret;
  ulong r0;
  ulong cu;
  int   exec_err;
  int   exec_err_kind;
  uchar heap[ HEAP_USED ];
} pda_obs_t;

static fd_vm_t *      g_vm;
static fd_txn_out_t * g_txn_out;

static void
place_inputs( pda_in_t const * in ) {
  uchar * heap = g_vm->heap;
  memset( heap, 0xa5, HEAP_USED );
  for( ulong i=0UL; i<in->seeds_cnt && i<17UL; i++ ) {
    fd_vm_vec_t vec = { .addr = HEAP_VADDR + OFF_SEEDS + 64UL*i, .len = in->seed_sz[ i ] };
    memcpy( heap + OFF_VECS + i*sizeof(fd_vm_vec_t), &vec, sizeof(fd_vm_vec_t) );
    memcpy( heap + OFF_SEEDS + 64UL*i, in->seed[ i ], 64UL );
  }
  memcpy( heap + OFF_PROG, in->prog, 32UL );
}

static void
observe( pda_obs_t * obs,
         int         ret ) {
  obs->ret           = ret;
  obs->r0            = g_vm->reg[ 0 ];
  obs->cu            = g_vm->cu;
  obs->exec_err      = g_txn_out->err.exec_err;
  obs->exec_err_kind = g_txn_out->err.exec_err_kind;
  memcpy( obs->heap, g_vm->heap, HEAP_USED );
}

static void
run_find( pda_in_t const * in,
          ulong            cu,
          ulong            out_vaddr,
          ulong            bump_vaddr,
          pda_obs_t *      obs ) {
  place_inputs( in );
  test_vm_clear_txn_ctx_err( g_txn_out );
  g_vm->cu       = cu;
  g_vm->reg[ 0 ] = 0x5555UL;
  int ret = fd_vm_syscall_sol_try_find_program_address( g_vm, HEAP_VADDR + OFF_VECS, in->seeds_cnt, HEAP_VADDR + OFF_PROG,
                                                         out_vaddr, bump_vaddr );
  observe( obs, ret );
}

static void
run_create( pda_in_t const * in,
            ulong            cu,
            ulong            out_vaddr,
            pda_obs_t *      obs ) {
  place_inputs( in );
  test_vm_clear_txn_ctx_err( g_txn_out );
  g_vm->cu       = cu;
  g_vm->reg[ 0 ] = 0x5555UL;
  int ret = fd_vm_syscall_sol_create_program_address( g_vm, HEAP_VADDR + OFF_VECS, in->seeds_cnt, HEAP_VADDR + OFF_PROG,
                                                       out_vaddr, 0UL );
  observe( obs, ret );
}

static void
obs_eq( pda_obs_t const * a,
        pda_obs_t const * b,
        char const *      what ) {
  if( FD_UNLIKELY( a->ret!=b->ret || a->r0!=b->r0 || a->cu!=b->cu ||
                   a->exec_err!=b->exec_err || a->exec_err_kind!=b->exec_err_kind ||
                   memcmp( a->heap, b->heap, HEAP_USED ) ) ) {
    FD_LOG_ERR(( "%s: ret %d/%d r0 %lu/%lu cu %lu/%lu err %d/%d kind %d/%d mem %s",
                 what, a->ret, b->ret, a->r0, b->r0, a->cu, b->cu, a->exec_err, b->exec_err,
                 a->exec_err_kind, b->exec_err_kind, memcmp( a->heap, b->heap, HEAP_USED ) ? "differs" : "same" ));
  }
}

/* The derivation, from its definition.  Returns 1 and the address if
   the hash is off the curve. */
static int
ref_derive( pda_in_t const * in,
            int              with_bump,
            uchar            bump,
            uchar            out[ 32 ] ) {
  fd_sha256_t sha[1];
  fd_sha256_init( sha );
  for( ulong i=0UL; i<in->seeds_cnt; i++ ) fd_sha256_append( sha, in->seed[ i ], in->seed_sz[ i ] );
  if( with_bump ) fd_sha256_append( sha, &bump, 1UL );
  fd_sha256_append( sha, in->prog, 32UL );
  fd_sha256_append( sha, "ProgramDerivedAddress", 21UL );
  fd_sha256_fini( sha, out );
  return !fd_ed25519_point_validate( out );
}

/* Number of bump seeds rejected before the search succeeds (255 if it
   never does), with the bump and address found. */
static ulong
ref_find( pda_in_t const * in,
          uchar *          out_bump,
          uchar            out[ 32 ] ) {
  for( ulong i=0UL; i<255UL; i++ ) {
    uchar bump = (uchar)(255UL - i);
    if( ref_derive( in, 1, bump, out ) ) { *out_bump = bump; return i; }
  }
  return 255UL;
}

static void
rand_in( fd_rng_t * rng,
         pda_in_t * in,
         ulong      seeds_cnt_max ) {
  memset( in, 0, sizeof(*in) );
  in->seeds_cnt = fd_rng_ulong_roll( rng, seeds_cnt_max + 1UL );
  for( ulong i=0UL; i<in->seeds_cnt; i++ ) {
    in->seed_sz[ i ] = fd_rng_ulong_roll( rng, 33UL );
    for( ulong j=0UL; j<64UL; j++ ) in->seed[ i ][ j ] = fd_rng_uchar( rng );
  }
  for( ulong j=0UL; j<32UL; j++ ) in->prog[ j ] = fd_rng_uchar( rng );
}

/* Runs one try_find case cache-off, cold and warm, requires the three
   to agree, and returns the cache-off observation. */
static void
find_3way( pda_in_t const * in,
           ulong            cu,
           ulong            out_vaddr,
           ulong            bump_vaddr,
           pda_obs_t *      ref ) {
  static pda_obs_t cold[1], warm[1];
  fd_vm_pda_cache_set_enabled( 0 );
  run_find( in, cu, out_vaddr, bump_vaddr, ref );
  fd_vm_pda_cache_set_enabled( 1 );
  run_find( in, cu, out_vaddr, bump_vaddr, cold );
  run_find( in, cu, out_vaddr, bump_vaddr, warm );
  obs_eq( ref, cold, "try_find cache-off vs cold" );
  obs_eq( ref, warm, "try_find cache-off vs warm" );
}

static void
create_3way( pda_in_t const * in,
             ulong            cu,
             ulong            out_vaddr,
             pda_obs_t *      ref ) {
  static pda_obs_t cold[1], warm[1];
  fd_vm_pda_cache_set_enabled( 0 );
  run_create( in, cu, out_vaddr, ref );
  fd_vm_pda_cache_set_enabled( 1 );
  run_create( in, cu, out_vaddr, cold );
  run_create( in, cu, out_vaddr, warm );
  obs_eq( ref, cold, "create cache-off vs cold" );
  obs_eq( ref, warm, "create cache-off vs warm" );
}

static void
test_find_random( fd_rng_t * rng ) {
  static pda_obs_t ref[1];
  ulong const CU = 100000000UL;
  ulong hit0, miss0, hit1, miss1;
  fd_vm_pda_cache_stats( &hit0, &miss0, NULL, NULL );

  ulong cacheable = 0UL;
  for( ulong iter=0UL; iter<3000UL; iter++ ) {
    pda_in_t in[1];
    rand_in( rng, in, 15UL );
    find_3way( in, CU, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, ref );

    uchar bump = 0; uchar addr[ 32 ];
    ulong rejected = ref_find( in, &bump, addr );
    FD_TEST( rejected<255UL ); /* 2^-255 otherwise */
    FD_TEST( ref->ret==FD_VM_SUCCESS && ref->r0==0UL );
    FD_TEST( ref->cu==CU - (1UL + rejected)*FD_VM_CREATE_PROGRAM_ADDRESS_UNITS );
    FD_TEST( !memcmp( ref->heap + OFF_OUT, addr, 32UL ) );
    FD_TEST( ref->heap[ OFF_BUMP ]==bump );

    ulong bytes = 0UL;
    for( ulong i=0UL; i<in->seeds_cnt; i++ ) bytes += in->seed_sz[ i ];
    cacheable += (ulong)( in->seeds_cnt<=8UL && bytes<=128UL );
  }

  /* The warm run of every cacheable case, and nothing else, is a hit */
  fd_vm_pda_cache_stats( &hit1, &miss1, NULL, NULL );
  FD_TEST( cacheable>500UL && cacheable<2500UL );
  FD_TEST( hit1 - hit0==cacheable );
  FD_TEST( miss1 - miss0==cacheable );
}

/* Sweeps the compute budget across every boundary of a search that
   rejects several bump seeds, warm, against the cache-off result. */
static void
test_find_cu_edges( fd_rng_t * rng ) {
  static pda_obs_t ref[1], hit[1];
  ulong const U = FD_VM_CREATE_PROGRAM_ADDRESS_UNITS;

  ulong done = 0UL;
  while( done<6UL ) {
    pda_in_t in[1];
    rand_in( rng, in, 6UL );
    uchar bump = 0; uchar addr[ 32 ];
    ulong rejected = ref_find( in, &bump, addr );
    if( rejected<2UL ) continue; /* want a search with several charges */
    done++;

    fd_vm_pda_cache_set_enabled( 1 );
    run_find( in, 100000000UL, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, hit ); /* warm it */
    FD_TEST( hit->ret==FD_VM_SUCCESS && hit->heap[ OFF_BUMP ]==bump );

    ulong need = (1UL + rejected)*U; /* exact cost of the successful search */
    for( ulong k=0UL; k<=rejected+3UL; k++ ) {
      for( long d=-2L; d<=2L; d++ ) {
        if( (long)(k*U) + d < 0L ) continue;
        ulong cu = (ulong)( (long)(k*U) + d );

        ulong hit0, miss0, hit1, miss1;
        fd_vm_pda_cache_set_enabled( 0 );
        run_find( in, cu, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, ref );
        fd_vm_pda_cache_set_enabled( 1 );
        fd_vm_pda_cache_stats( &hit0, &miss0, NULL, NULL );
        run_find( in, cu, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, hit );
        fd_vm_pda_cache_stats( &hit1, &miss1, NULL, NULL );
        obs_eq( ref, hit, "try_find budget sweep" );

        if( cu>=need ) {
          FD_TEST( ref->ret==FD_VM_SUCCESS && ref->r0==0UL && ref->cu==cu-need );
          FD_TEST( hit1==hit0+1UL ); /* answered from the cache */
        } else {
          FD_TEST( ref->ret==FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED && ref->cu==0UL );
          FD_TEST( ref->r0==0x5555UL );
          FD_TEST( hit1==hit0 ); /* the loop ran */
        }
      }
    }
  }
}

/* 16 seeds leave no room for the bump seed: every one of the 255
   attempts is rejected without hashing and charged, and r0 is 1.  More
   than 16 seeds is an error.  Neither goes near the cache. */
static void
test_find_seed_count_quirks( fd_rng_t * rng ) {
  static pda_obs_t ref[1];
  ulong const U  = FD_VM_CREATE_PROGRAM_ADDRESS_UNITS;
  ulong const CU = 1000000UL;
  pda_in_t in[1];

  for( ulong rep=0UL; rep<8UL; rep++ ) {
    rand_in( rng, in, 0UL );
    in->seeds_cnt = 16UL;
    for( ulong i=0UL; i<16UL; i++ ) in->seed_sz[ i ] = rep ? fd_rng_ulong_roll( rng, 33UL ) : 0UL;

    ulong hit0, miss0, hit1, miss1;
    fd_vm_pda_cache_stats( &hit0, &miss0, NULL, NULL );
    find_3way( in, CU, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, ref );
    fd_vm_pda_cache_stats( &hit1, &miss1, NULL, NULL );
    FD_TEST( ref->ret==FD_VM_SUCCESS && ref->r0==1UL );
    FD_TEST( ref->cu==CU - 256UL*U );
    FD_TEST( hit1==hit0 && miss1==miss0 );

    /* and it runs out of budget on the way like any other search */
    find_3way( in, 100UL*U + 7UL, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, ref );
    FD_TEST( ref->ret==FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED && ref->cu==0UL );
  }

  rand_in( rng, in, 0UL );
  in->seeds_cnt = 17UL;
  find_3way( in, CU, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, ref );
  FD_TEST( ref->ret==FD_VM_SYSCALL_ERR_BAD_SEEDS && ref->cu==CU - U );

  /* a seed longer than 32 bytes */
  rand_in( rng, in, 0UL );
  in->seeds_cnt    = 2UL;
  in->seed_sz[ 1 ] = 33UL;
  find_3way( in, CU, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, ref );
  FD_TEST( ref->ret==FD_VM_SYSCALL_ERR_BAD_SEEDS && ref->cu==CU - U );
}

/* A hit must fail on bad output addresses exactly as a miss does, after
   charging the same units. */
static void
test_find_bad_outputs( fd_rng_t * rng ) {
  static pda_obs_t ref[1];
  ulong const CU = 1000000UL;
  for( ulong rep=0UL; rep<16UL; rep++ ) {
    pda_in_t in[1];
    rand_in( rng, in, 5UL );
    uchar bump = 0; uchar addr[ 32 ];
    ulong rejected = ref_find( in, &bump, addr );
    ulong after    = CU - (1UL + rejected)*FD_VM_CREATE_PROGRAM_ADDRESS_UNITS;

    /* address out in the read-only program region */
    find_3way( in, CU, FD_VM_MEM_MAP_PROGRAM_REGION_START, HEAP_VADDR + OFF_BUMP, ref );
    FD_TEST( ref->ret==FD_VM_SYSCALL_ERR_SEGFAULT && ref->cu==after );
    /* bump out unmapped */
    find_3way( in, CU, HEAP_VADDR + OFF_OUT, 0UL, ref );
    FD_TEST( ref->ret==FD_VM_SYSCALL_ERR_SEGFAULT && ref->cu==after );
    /* bump out inside the address out */
    find_3way( in, CU, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_OUT + 7UL, ref );
    FD_TEST( ref->ret==FD_VM_SYSCALL_ERR_COPY_OVERLAPPING && ref->cu==after );
    /* and the good call still works afterwards */
    find_3way( in, CU, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, ref );
    FD_TEST( ref->ret==FD_VM_SUCCESS && ref->r0==0UL && ref->cu==after && ref->heap[ OFF_BUMP ]==bump );
    FD_TEST( !memcmp( ref->heap + OFF_OUT, addr, 32UL ) );
  }
}

/* Inputs that differ in one place must not be answered with each
   other's result: one seed byte, one program id byte, a seed length, the
   seed count, and the same bytes split differently (which hash alike
   and so must give the same address through different entries). */
static void
test_find_key_exactness( fd_rng_t * rng ) {
  static pda_obs_t ref[1];
  ulong const CU = 100000000UL;
  for( ulong rep=0UL; rep<400UL; rep++ ) {
    pda_in_t a[1], b[1];
    do rand_in( rng, a, 7UL ); while( !a->seeds_cnt || !a->seed_sz[ 0 ] || a->seed_sz[ 0 ]==32UL );
    fd_vm_pda_cache_set_enabled( 1 );
    run_find( a, CU, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, ref ); /* a is warm */

    for( ulong variant=0UL; variant<5UL; variant++ ) {
      *b = *a;
      switch( variant ) {
        case 0: b->seed[ 0 ][ fd_rng_ulong_roll( rng, a->seed_sz[ 0 ] ) ] ^= (uchar)(1U << fd_rng_uint_roll( rng, 8U )); break;
        case 1: b->prog[ fd_rng_ulong_roll( rng, 32UL ) ]                  ^= (uchar)(1U << fd_rng_uint_roll( rng, 8U )); break;
        case 2: b->seed_sz[ 0 ]++; break;
        case 3: b->seed_sz[ b->seeds_cnt ] = 0UL; b->seeds_cnt++; break; /* an extra empty seed: same hash input */
        case 4: /* move the last byte of seed 0 to a new seed 1, shifting the rest up: same hash input */
          if( a->seeds_cnt>=8UL ) continue;
          for( ulong i=a->seeds_cnt; i>1UL; i-- ) { b->seed_sz[ i ] = a->seed_sz[ i-1UL ]; memcpy( b->seed[ i ], a->seed[ i-1UL ], 64UL ); }
          b->seed_sz[ 0 ]   = a->seed_sz[ 0 ] - 1UL;
          b->seed_sz[ 1 ]   = 1UL;
          b->seed[ 1 ][ 0 ] = a->seed[ 0 ][ a->seed_sz[ 0 ] - 1UL ];
          b->seeds_cnt      = a->seeds_cnt + 1UL;
          break;
        default: break;
      }
      find_3way( b, CU, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, ref );
      uchar bump = 0; uchar addr[ 32 ];
      ulong rejected = ref_find( b, &bump, addr );
      FD_TEST( ref->ret==FD_VM_SUCCESS && ref->r0==0UL );
      FD_TEST( ref->cu==CU - (1UL + rejected)*FD_VM_CREATE_PROGRAM_ADDRESS_UNITS );
      FD_TEST( !memcmp( ref->heap + OFF_OUT, addr, 32UL ) && ref->heap[ OFF_BUMP ]==bump );
    }
  }
}

/* More distinct searches than the table has slots, then all of them
   again: evicted or not, every answer is the derivation's. */
static void
test_find_eviction( fd_rng_t * rng ) {
  static pda_in_t  ins[ 6000 ];
  static pda_obs_t obs[1];
  ulong const CU = 100000000UL;
  fd_vm_pda_cache_set_enabled( 1 );
  for( ulong pass=0UL; pass<2UL; pass++ ) {
    for( ulong i=0UL; i<6000UL; i++ ) {
      if( !pass ) rand_in( rng, &ins[ i ], 4UL );
      run_find( &ins[ i ], CU, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, obs );
      uchar bump = 0; uchar addr[ 32 ];
      ulong rejected = ref_find( &ins[ i ], &bump, addr );
      FD_TEST( obs->ret==FD_VM_SUCCESS && obs->r0==0UL );
      FD_TEST( obs->cu==CU - (1UL + rejected)*FD_VM_CREATE_PROGRAM_ADDRESS_UNITS );
      FD_TEST( !memcmp( obs->heap + OFF_OUT, addr, 32UL ) && obs->heap[ OFF_BUMP ]==bump );
    }
  }
}

/* The derivations a hit avoids are counted exactly: 256-bump for a
   search, 1 for a create.  Also reports what a search costs computed
   and answered from the cache, for the three seeds of an associated
   token account (informational: no threshold is asserted). */
static void
test_skip_count_and_cost( fd_rng_t * rng ) {
  static pda_obs_t obs[1];
  ulong const CU = 100000000UL;
  enum { N = 512 };
  static pda_in_t ins[ N ];
  ulong expect_skip = 0UL;
  for( ulong i=0UL; i<N; i++ ) {
    rand_in( rng, &ins[ i ], 0UL );
    ins[ i ].seeds_cnt = 3UL;
    for( ulong k=0UL; k<3UL; k++ ) {
      ins[ i ].seed_sz[ k ] = 32UL;
      for( ulong j=0UL; j<32UL; j++ ) ins[ i ].seed[ k ][ j ] = fd_rng_uchar( rng );
    }
    uchar bump = 0; uchar addr[ 32 ];
    expect_skip += 1UL + ref_find( &ins[ i ], &bump, addr );
  }

  fd_vm_pda_cache_set_enabled( 0 );
  long t0 = fd_log_wallclock();
  for( ulong i=0UL; i<N; i++ ) run_find( &ins[ i ], CU, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, obs );
  long t1 = fd_log_wallclock();

  /* Each search is repeated right after the call that stored it, so
     the repeat is a hit whatever else shares its table slot. */
  ulong h0, m0, s0, h1, m1, s1;
  long  warm_ns = 0L;
  fd_vm_pda_cache_set_enabled( 1 );
  fd_vm_pda_cache_stats( &h0, &m0, &s0, NULL );
  for( ulong i=0UL; i<N; i++ ) {
    run_find( &ins[ i ], CU, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, obs );
    long t2 = fd_log_wallclock();
    run_find( &ins[ i ], CU, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, obs );
    warm_ns += fd_log_wallclock() - t2;
  }
  fd_vm_pda_cache_stats( &h1, &m1, &s1, NULL );
  FD_TEST( h1 - h0==(ulong)N && m1 - m0==(ulong)N );
  FD_TEST( s1 - s0==expect_skip );

  /* The harness itself (placing inputs, copying 4 KiB of heap out)
     costs the same in both loops; measure it and take it off. */
  long t4 = fd_log_wallclock();
  for( ulong i=0UL; i<N; i++ ) { place_inputs( &ins[ i ] ); test_vm_clear_txn_ctx_err( g_txn_out ); observe( obs, 0 ); }
  long t5 = fd_log_wallclock();
  double const harness = (double)(t5 - t4) / (double)N;
  double const cold    = (double)(t1 - t0) / (double)N - harness;
  double const warm    = (double)warm_ns / (double)N - harness;
  FD_LOG_NOTICE(( "3 seeds of 32 bytes: search computed %.0f ns, answered from the cache %.0f ns, %.2f derivations per search, %.0f ns per derivation",
                  cold, warm, (double)expect_skip / (double)N, cold * (double)N / (double)expect_skip ));
}

static void
test_create( fd_rng_t * rng ) {
  static pda_obs_t ref[1], obs[1];
  ulong const U  = FD_VM_CREATE_PROGRAM_ADDRESS_UNITS;
  ulong const CU = 1000000UL;
  ulong valid_cnt = 0UL, oncurve_cnt = 0UL;

  for( ulong iter=0UL; iter<4000UL; iter++ ) {
    pda_in_t in[1];
    rand_in( rng, in, 16UL );
    create_3way( in, CU, HEAP_VADDR + OFF_OUT, ref );
    uchar addr[ 32 ];
    int   valid = ref_derive( in, 0, 0, addr );
    FD_TEST( ref->ret==FD_VM_SUCCESS && ref->cu==CU - U );
    if( valid ) {
      FD_TEST( ref->r0==0UL && !memcmp( ref->heap + OFF_OUT, addr, 32UL ) );
      valid_cnt++;
    } else {
      FD_TEST( ref->r0==1UL );
      for( ulong j=0UL; j<32UL; j++ ) FD_TEST( ref->heap[ OFF_OUT + j ]==0xa5 ); /* out untouched */
      oncurve_cnt++;
    }

    /* A warm entry fails on a bad output address as a miss does, and
       only when there is an address to write */
    create_3way( in, CU, FD_VM_MEM_MAP_PROGRAM_REGION_START, ref );
    FD_TEST( ref->cu==CU - U );
    FD_TEST( ref->ret==( valid ? FD_VM_SYSCALL_ERR_SEGFAULT : FD_VM_SUCCESS ) );

    /* Not enough for the one charge */
    create_3way( in, U - 1UL, HEAP_VADDR + OFF_OUT, ref );
    FD_TEST( ref->ret==FD_VM_SYSCALL_ERR_COMPUTE_BUDGET_EXCEEDED && ref->cu==0UL );
  }
  FD_TEST( valid_cnt>1500UL && oncurve_cnt>1500UL ); /* both outcomes, about half each */

  /* The same inputs through the other syscall are a different
     question: a cached search result must not answer a create, nor the
     reverse. */
  for( ulong iter=0UL; iter<500UL; iter++ ) {
    pda_in_t in[1];
    rand_in( rng, in, 6UL );
    fd_vm_pda_cache_set_enabled( 1 );
    run_find  ( in, 100000000UL, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, obs );
    run_create( in, CU, HEAP_VADDR + OFF_OUT, obs );
    uchar addr[ 32 ];
    int   valid = ref_derive( in, 0, 0, addr );
    FD_TEST( obs->ret==FD_VM_SUCCESS && obs->r0==(valid ? 0UL : 1UL) );
    if( valid ) FD_TEST( !memcmp( obs->heap + OFF_OUT, addr, 32UL ) );

    run_find( in, 100000000UL, HEAP_VADDR + OFF_OUT, HEAP_VADDR + OFF_BUMP, obs );
    uchar bump = 0;
    ulong rejected = ref_find( in, &bump, addr );
    FD_TEST( obs->ret==FD_VM_SUCCESS && obs->r0==0UL && obs->heap[ OFF_BUMP ]==bump );
    FD_TEST( obs->cu==100000000UL - (1UL + rejected)*U );
    FD_TEST( !memcmp( obs->heap + OFF_OUT, addr, 32UL ) );
  }
}

/* The table all threads share.  THREAD_CNT threads derive addresses out
   of one pool, too large for either table, so that entries are read,
   replaced and fought over all the time.  Whatever a thread gets must be
   what the definition says, and some of it must have come from others. */

#define SHARED_THREAD_CNT (8UL)
#define SHARED_POOL_CNT   (60000UL)

typedef struct {
  uchar seed[ 2 ][ 32 ];
  uchar addr[ 32 ];
  int   valid;
} shared_case_t;

static shared_case_t g_shared_pool[ SHARED_POOL_CNT ];
static fd_pubkey_t   g_shared_prog;

static void *
shared_thread( void * arg ) {
  static FD_TL fd_vm_t vm[1]; /* only its hash state is used */
  fd_sha256_t _sha[1];
  fd_rng_t    _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, (uint)(ulong)arg, 0UL ) );
  vm->sha = fd_sha256_join( fd_sha256_new( _sha ) );
  for( ulong iter=0UL; iter<300000UL; iter++ ) {
    /* Mostly a corner of the pool that everyone wants at the same time */
    ulong                 span = ( iter & 3UL ) ? 5000UL : SHARED_POOL_CNT;
    shared_case_t const * c    = &g_shared_pool[ fd_rng_ulong_roll( rng, span ) ];
    void const *          seeds[ 2 ] = { c->seed[ 0 ], c->seed[ 1 ] };
    ulong                 szs  [ 2 ] = { 32UL, 32UL };
    fd_pubkey_t           out[1];
    int err = fd_vm_derive_pda_memo( vm, &g_shared_prog, seeds, szs, 2UL, out );
    FD_TEST( err==( c->valid ? FD_VM_SUCCESS : FD_VM_SYSCALL_ERR_INVALID_PDA ) );
    if( c->valid ) FD_TEST( !memcmp( out->uc, c->addr, 32UL ) );
  }
  return NULL;
}

static void
test_shared( fd_rng_t * rng ) {
  for( ulong j=0UL; j<32UL; j++ ) g_shared_prog.uc[ j ] = fd_rng_uchar( rng );
  for( ulong i=0UL; i<SHARED_POOL_CNT; i++ ) {
    shared_case_t * c = &g_shared_pool[ i ];
    pda_in_t in[1] = {0};
    in->seeds_cnt = 2UL;
    memcpy( in->prog, g_shared_prog.uc, 32UL );
    for( ulong k=0UL; k<2UL; k++ ) {
      in->seed_sz[ k ] = 32UL;
      for( ulong j=0UL; j<32UL; j++ ) in->seed[ k ][ j ] = c->seed[ k ][ j ] = fd_rng_uchar( rng );
    }
    c->valid = ref_derive( in, 0, 0, c->addr );
  }
  fd_vm_pda_cache_set_enabled( 1 );
  ulong hit0, miss0, shared0, hit1, miss1, shared1;
  fd_vm_pda_cache_stats( &hit0, &miss0, NULL, &shared0 );
  pthread_t thread[ SHARED_THREAD_CNT ];
  for( ulong t=0UL; t<SHARED_THREAD_CNT; t++ ) FD_TEST( !pthread_create( &thread[ t ], NULL, shared_thread, (void *)( t+1UL ) ) );
  for( ulong t=0UL; t<SHARED_THREAD_CNT; t++ ) FD_TEST( !pthread_join( thread[ t ], NULL ) );
  fd_vm_pda_cache_stats( &hit1, &miss1, NULL, &shared1 );
  FD_TEST( ( hit1-hit0 )+( miss1-miss0 )==SHARED_THREAD_CNT*300000UL );
  FD_TEST( shared1-shared0>100000UL );
  FD_LOG_NOTICE(( "%lu threads: %lu hits, of these %lu from the shared table, %lu derived", SHARED_THREAD_CNT, hit1-hit0, shared1-shared0, miss1-miss0 ));
}

/* All threads write and read one set of the shared table under one hash,
   which no real pair of keys would share.  Entries are then overwritten
   while they are read all the time.  A reader may find nothing, but must
   never get a key with the address of another. */

#define TORN_KEY_CNT (7UL)

static fd_vm_pda_cache_ent_t g_torn[ TORN_KEY_CNT ];

static void *
torn_thread( void * arg ) {
  ulong const hash = 0x123456789abcdef0UL;
  ulong       hit  = 0UL;
  ulong       x    = (ulong)arg;
  for( ulong iter=0UL; iter<1000000UL; iter++ ) {
    x = x*6364136223846793005UL+1442695040888963407UL;
    fd_vm_pda_cache_ent_t const * want = &g_torn[ ( x>>33 )%TORN_KEY_CNT ];
    if( ( x>>60 )<4UL ) { fd_vm_pda_shared_insert( want, hash ); continue; }
    fd_vm_pda_cache_ent_t got[1];
    if( !fd_vm_pda_shared_query( got, want, hash, 1 ) ) continue;
    FD_TEST( got->bump==want->bump && !memcmp( got->out_pubkey, want->out_pubkey, 32UL ) );
    hit++;
  }
  return (void *)hit;
}

static void
test_shared_torn( void ) {
  for( ulong i=0UL; i<TORN_KEY_CNT; i++ ) {
    fd_vm_pda_cache_ent_t * e = &g_torn[ i ];
    memset( e, (int)( i+1UL ), sizeof(*e) );
    e->valid = FD_VM_PDA_CACHE_FIND;
    e->seeds_cnt = 4;
    memset( e->seed_lens, 0, sizeof(e->seed_lens) ); memset( e->seed_lens, 32, 4UL );
    e->seed_bytes = 128;
  }
  pthread_t thread[ SHARED_THREAD_CNT ];
  ulong     hit = 0UL;
  for( ulong t=0UL; t<SHARED_THREAD_CNT; t++ ) FD_TEST( !pthread_create( &thread[ t ], NULL, torn_thread, (void *)( t+1UL ) ) );
  for( ulong t=0UL; t<SHARED_THREAD_CNT; t++ ) { void * r; FD_TEST( !pthread_join( thread[ t ], &r ) ); hit += (ulong)r; }
  FD_LOG_NOTICE(( "one set, %lu keys: %lu results read whole", TORN_KEY_CNT, hit ));
  FD_TEST( hit );
}

/* Execution tiles are processes: the table lies in shared memory that
   each maps at an address of its own. */

#define SHARED_PROC_CNT (6UL)

static void
proc_attach( int   fd,
             ulong i ) {
  ulong sz = fd_vm_pda_shared_footprint();
  if( i ) FD_TEST( MAP_FAILED!=mmap( NULL, i*sz, PROT_NONE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0L ) ); /* moves the next one */
  void * mem = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0L );
  FD_TEST( mem!=MAP_FAILED );
  FD_TEST( !fd_vm_pda_shared_attach( mem ) );
}

static void
procs_wait( pid_t const * pid,
            ulong         cnt ) {
  for( ulong i=0UL; i<cnt; i++ ) {
    int status;
    FD_TEST( waitpid( pid[ i ], &status, 0 )==pid[ i ] && WIFEXITED( status ) && !WEXITSTATUS( status ) );
  }
}

static ulong
derive_first( ulong cnt ) {
  static fd_vm_t vm[1];
  fd_sha256_t    _sha[1];
  vm->sha = fd_sha256_join( fd_sha256_new( _sha ) );
  ulong own0, shared0, miss0, own1, shared1, miss1;
  fd_vm_pda_cache_thread_stats( &own0, &shared0, &miss0 );
  for( ulong i=0UL; i<cnt; i++ ) {
    shared_case_t const * c = &g_shared_pool[ i ];
    void const * seeds[ 2 ] = { c->seed[ 0 ], c->seed[ 1 ] };
    ulong        szs  [ 2 ] = { 32UL, 32UL };
    fd_pubkey_t  out[1];
    FD_TEST( fd_vm_derive_pda_memo( vm, &g_shared_prog, seeds, szs, 2UL, out )==( c->valid ? FD_VM_SUCCESS : FD_VM_SYSCALL_ERR_INVALID_PDA ) );
    if( c->valid ) FD_TEST( !memcmp( out->uc, c->addr, 32UL ) );
  }
  fd_vm_pda_cache_thread_stats( &own1, &shared1, &miss1 );
  FD_TEST( ( own1-own0 )+( shared1-shared0 )+( miss1-miss0 )==cnt );
  return shared1-shared0;
}

static void
test_shared_processes( void ) {
  ulong sz = fd_vm_pda_shared_footprint();
  int   fd = memfd_create( "pda", MFD_CLOEXEC );
  FD_TEST( fd>=0 && !ftruncate( fd, (long)sz ) );
  void * mem = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0L );
  FD_TEST( mem!=MAP_FAILED );
  FD_TEST(  fd_vm_pda_shared_attach( mem ) );             /* not formatted */
  FD_TEST( !fd_vm_pda_shared_new( (uchar *)mem+64UL ) );  /* misaligned    */
  FD_TEST(  fd_vm_pda_shared_new( mem )==mem );

  /* What one process derives, the next one finds.  A process killed
     inside an entry costs the others that entry and nothing else. */
  ulong const cnt = 1000UL;
  for( ulong i=0UL; i<3UL; i++ ) {
    pid_t pid = fork();
    FD_TEST( pid>=0 );
    if( !pid ) {
      proc_attach( fd, i );
      ulong found = derive_first( cnt );
      if( i==0UL ) { FD_TEST( !found ); g_pda_shared->ent[ 0 ][ 0 ].seq |= 1UL; }
      else           FD_TEST( found>cnt-cnt/50UL ); /* less a few that shared a set with two others */
      _exit( 0 );
    }
    procs_wait( &pid, 1UL );
  }
  FD_TEST( ((fd_vm_pda_shared_t *)mem)->ent[ 0 ][ 0 ].seq & 1UL );

  /* All at once */
  pid_t pid[ SHARED_PROC_CNT ];
  for( ulong i=0UL; i<SHARED_PROC_CNT; i++ ) {
    pid[ i ] = fork();
    FD_TEST( pid[ i ]>=0 );
    if( !pid[ i ] ) {
      proc_attach( fd, i );
      shared_thread( (void *)( 100UL+i ) );
      ulong own, shared, miss;
      fd_vm_pda_cache_thread_stats( &own, &shared, &miss );
      FD_TEST( shared>1000UL );
      FD_TEST( torn_thread( (void *)( 100UL+i ) ) ); /* some results, all whole */
      _exit( 0 );
    }
  }
  procs_wait( pid, SHARED_PROC_CNT );

  FD_TEST( !fd_vm_pda_shared_attach( NULL ) );
  FD_TEST( !munmap( mem, sz ) && !close( fd ) );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  fd_runtime_t * runtime = aligned_alloc( alignof(fd_runtime_t), fd_ulong_align_up( sizeof(fd_runtime_t), alignof(fd_runtime_t) ) );
  FD_TEST( runtime );

  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 20261221U, 0UL ) );
  fd_sha256_t _sha[1]; fd_sha256_t * sha = fd_sha256_join( fd_sha256_new( _sha ) );

  static fd_vm_t _vm[1];
  fd_vm_t * vm = fd_vm_join( fd_vm_new( _vm ) );
  FD_TEST( vm );

  static uchar rodata[ 512 ];
  static uchar input [ 512 ];
  fd_vm_input_region_t input_mem_regions[ 1 ];
  input_mem_regions[ 0 ] = (fd_vm_input_region_t){ .haddr = (ulong)input, .region_sz = 512U, .address_space_reserved = 512UL,
                                                   .is_writable = 1, .vaddr_offset = 0UL };

  static fd_exec_instr_ctx_t instr_ctx[1];
  static fd_bank_t           bank[1];
  static fd_txn_out_t        txn_out[1];
  static fd_log_collector_t  log_collector[1];
  runtime->log.log_collector = log_collector;
  test_vm_minimal_exec_instr_ctx( instr_ctx, runtime, bank, txn_out );

  FD_TEST( fd_vm_init( vm, instr_ctx, FD_VM_HEAP_DEFAULT, FD_VM_COMPUTE_UNIT_LIMIT, rodata, sizeof(rodata),
                       NULL, 0UL, 0UL, 0UL, 0UL, NULL, TEST_VM_DEFAULT_SBPF_VERSION, NULL, sha,
                       input_mem_regions, 1U, NULL, 0, 0, (ulong[ FD_VM_REG_CNT ]){ 0 } ) );
  fd_vm_mem_init_full( vm );
  g_vm      = vm;
  g_txn_out = txn_out;

  FD_LOG_NOTICE(( "try_find: random searches against the definition" ));
  test_find_random( rng );
  FD_LOG_NOTICE(( "try_find: compute budget sweep on warm entries" ));
  test_find_cu_edges( rng );
  FD_LOG_NOTICE(( "try_find: 16 and 17 seeds, oversized seed" ));
  test_find_seed_count_quirks( rng );
  FD_LOG_NOTICE(( "try_find: bad output addresses on warm entries" ));
  test_find_bad_outputs( rng );
  FD_LOG_NOTICE(( "try_find: near-identical inputs" ));
  test_find_key_exactness( rng );
  FD_LOG_NOTICE(( "try_find: more searches than table slots" ));
  test_find_eviction( rng );
  FD_LOG_NOTICE(( "threads sharing what they derive" ));
  test_shared( rng );
  test_shared_torn();
  FD_LOG_NOTICE(( "processes sharing what they derive" ));
  test_shared_processes();
  FD_LOG_NOTICE(( "create: random derivations, both outcomes, and no crosstalk with try_find" ));
  test_create( rng );
  FD_LOG_NOTICE(( "derivations avoided are counted exactly; cost of a search" ));
  test_skip_count_and_cost( rng );

  fd_vm_pda_cache_set_enabled( 1 );
  fd_vm_delete( fd_vm_leave( vm ) );
  fd_sha256_delete( fd_sha256_leave( sha ) );
  fd_rng_delete( fd_rng_leave( rng ) );
  free( runtime );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
