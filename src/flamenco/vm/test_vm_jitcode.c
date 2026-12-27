#define _GNU_SOURCE
#include "fd_vm_jitcode.h"
#include "../../ballet/sbpf/fd_sbpf_instr.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* Tests of the shared native code region with a stand-in compiler.  The
   "machine code" it makes is a repeated 8-byte pattern derived from the
   program and tier, so a reader can tell whether the bytes it was sent
   to are the right program's and stay so while it looks at them. */

#define PROG_MAX  (256UL)
#define TEXT_CNT  (16UL)
#define VAL_SZ    (4096UL)

/* Compute units that make a compile of a test program, and a second one,
   worth it */
#define PAY       (FD_VM_JITCODE_FIRST_CU *FD_VM_JITCODE_COST( TEXT_CNT ))
#define PAY_AGAIN (FD_VM_JITCODE_LAYOUT_CU*FD_VM_JITCODE_COST( TEXT_CNT ))

static fd_progcache_join_t g_pc[1];
static uchar *             g_data;
static ulong               g_compile_cnt;
/* What the stand-ins saw last, of the thread that called them: test_race
   has two that compile */
static FD_TL int           g_resumable;
static FD_TL uint          g_run_cnt;    /* blocks of the last run a profile was given */
static FD_TL uint          g_run_long;   /* runs of 500 blocks that profiles were given */
static FD_TL ulong         g_order_cnt;  /* order the last compile was given */
static FD_TL uint          g_order[ 8 ];
static int                 g_reject;     /* compiler refuses everything */
static int                 g_race_on;    /* blocks of a program are numbered from its first word */
static FD_TL ulong         g_last;       /* first word of the last program compiled */

static ulong
pattern( ulong text0,
         uint  tier ) {
  return fd_ulong_hash( text0*2UL + (ulong)( tier==FD_VM_JITCODE_TIER_FULL ) ) | 1UL;
}

/* Between 1 and 5 pages, depending on program and tier */
static ulong
pattern_words( ulong pat ) {
  return 1UL + ( pat>>8 ) % ( 5UL*512UL );
}

static void *
fake_compile( void * ctx, fd_vm_jitcode_prog_t const * prog, uint tier, uchar const ** code, ulong * code_sz ) {
  (void)ctx;
  __atomic_fetch_add( &g_compile_cnt, 1UL, __ATOMIC_RELAXED );
  if( g_reject ) return NULL;
  FD_TEST( prog->text_sz==8UL*TEXT_CNT );
  g_resumable = prog->resumable;
  g_last      = FD_LOAD( ulong, prog->text );
  g_order_cnt = prog->order_cnt;
  for( ulong i=0UL; i<fd_ulong_min( g_order_cnt, 8UL ); i++ ) g_order[ i ] = prog->order[ i ];
  if( g_race_on ) for( ulong i=0UL; i<prog->order_cnt; i++ ) FD_TEST( (ulong)prog->order[ i ]==FD_LOAD( ulong, prog->text )+i );
  ulong   pat = pattern( FD_LOAD( ulong, prog->text ), tier );
  ulong   cnt = pattern_words( pat );
  ulong * w   = malloc( 8UL*cnt );
  FD_TEST( w );
  for( ulong i=0UL; i<cnt; i++ ) w[ i ] = pat;
  *code    = (uchar const *)w;
  *code_sz = 8UL*cnt;
  return w;
}

static void
fake_free( void * ctx, void * handle ) {
  (void)ctx;
  free( handle );
}

static fd_vm_jitcode_compiler_t g_compiler = { .compile=fake_compile, .free=fake_free, .id={ 1 } };

/* A profile that keeps the number of runs and the blocks of the last */
typedef struct { uint runs, kind, cnt, start[ 8 ]; ulong text0; } fake_profile_t; /* text0: of its program, 0 if it was not told */

static void * fake_profile_new ( void )     { return calloc( 1UL, sizeof(fake_profile_t) ); }
static void   fake_profile_free( void * p ) { free( p ); }
static uint   fake_profile_runs( void const * p ) { return ((fake_profile_t const *)p)->runs; }

static int
fake_profile_program( void * _p, uchar const * text, ulong text_sz, uint sbpf_version, uint const * func_pairs, ulong func_pairs_cnt ) {
  fake_profile_t * p = _p;
  FD_TEST( text_sz==8UL*TEXT_CNT && sbpf_version==3U && !func_pairs && !func_pairs_cnt );
  p->text0 = FD_LOAD( ulong, text );
  return 0;
}

static int
fake_profile_add_run( void * _p, uint kind, uint const * start, uint cnt ) {
  fake_profile_t * p = _p;
  g_run_cnt   = cnt;
  g_run_long += cnt==500U;
  if( cnt>8U ) for( uint i=0U; i<cnt; i++ ) FD_TEST( start[ i ]==7U*i ); /* test_run_long */
  FD_TEST( p->text0 ); /* without its program the blocks a run falls into are missing */
  if( g_race_on ) FD_TEST( (ulong)start[ 0 ]==p->text0 );
  p->runs++;
  p->kind = kind;
  p->cnt  = fd_uint_min( cnt, 8U );
  memcpy( p->start, start, p->cnt*sizeof(uint) );
  return 0;
}

static long
fake_profile_order( void const * _p, uint * out, ulong cap ) {
  fake_profile_t const * p = _p;
  if( cap>=p->cnt ) memcpy( out, p->start, p->cnt*sizeof(uint) );
  return (long)p->cnt;
}

static ulong
fake_profile_write( void const * p, uint * out, ulong cap ) {
  if( cap>=sizeof(fake_profile_t)/4UL ) memcpy( out, p, sizeof(fake_profile_t) );
  return sizeof(fake_profile_t)/4UL;
}

static void *
fake_profile_read( uint const * in, ulong cnt ) {
  if( cnt!=sizeof(fake_profile_t)/4UL ) return NULL;
  fake_profile_t * p = fake_profile_new();
  if( p ) { memcpy( p, in, sizeof(fake_profile_t) ); p->text0 = 0UL; } /* which program it is of is not kept */
  return p;
}

static fd_vm_jitcode_compiler_t g_profiler = {
  .compile = fake_compile, .free = fake_free,
  .profile_new   = fake_profile_new,   .profile_free  = fake_profile_free,  .profile_add_run = fake_profile_add_run, .profile_program = fake_profile_program,
  .profile_runs  = fake_profile_runs,  .profile_order = fake_profile_order, .profile_write   = fake_profile_write,
  .profile_read  = fake_profile_read
};

/* Makes record idx hold program id, as a fresh load does.  Returns with
   the record read-locked. */
static fd_progcache_rec_t *
rec_load( ulong idx,
          ulong id ) {
  fd_progcache_rec_t * rec = &g_pc->rec.ele[ idx ];
  __atomic_store_n( &rec->native, 0U, __ATOMIC_RELAXED );
  rec->text_cnt      = (uint)TEXT_CNT;
  rec->text_sz       = (uint)( 8UL*TEXT_CNT );
  rec->rodata_sz     = (uint)( 8UL*TEXT_CNT );
  rec->calldests_off = UINT_MAX;
  rec->sbpf_version  = 3;
  rec->exists        = 1;
  rec->data_gaddr    = ( idx+1UL )*VAL_SZ;
  ulong * text = (ulong *)( g_data+rec->data_gaddr );
  for( ulong i=0UL; i<TEXT_CNT; i++ ) text[ i ] = id;
  atomic_store_explicit( &rec->lock.value, (ushort)1, memory_order_release );
  return rec;
}

static void
rec_unload( fd_progcache_rec_t * rec ) {
  fd_rwlock_unread( &rec->lock );
  fd_rwlock_write ( &rec->lock );
}

/* Looks rec up and runs it for cu units.  Returns the tier whose code it
   was sent to, 0 if none.  Checks every byte. */
static uint
lookup_check( fd_vm_jitcode_exec_t * exec,
              fd_progcache_rec_t *   rec,
              ulong                  id,
              ulong                  cu ) {
  ulong rec_idx = (ulong)( rec-g_pc->rec.ele );
  ulong idx;
  uint  tier = 0U;
  fd_vm_jitcode_enter( exec );
  ulong const * w = fd_vm_jitcode_lookup( exec, rec, rec_idx, 7U, &idx );
  if( w ) {
    ulong q = pattern( id, FD_VM_JITCODE_TIER_QUICK );
    ulong f = pattern( id, FD_VM_JITCODE_TIER_FULL  );
    ulong p = w[ 0 ];
    if( FD_UNLIKELY( p!=q && p!=f ) ) FD_LOG_ERR(( "program %lu was sent to other code (0x%lx)", id, p ));
    tier = p==q ? FD_VM_JITCODE_TIER_QUICK : FD_VM_JITCODE_TIER_FULL;
    ulong cnt = pattern_words( p );
    for( ulong i=0UL; i<cnt; i++ ) if( FD_UNLIKELY( FD_VOLATILE_CONST( w[ i ] )!=p ) ) FD_LOG_ERR(( "code of program %lu changed while in use", id ));
    fd_vm_jitcode_ran( exec, idx, cu );
  } else {
    fd_vm_jitcode_interpreted( exec, rec, idx, cu );
  }
  fd_vm_jitcode_leave( exec );
  return tier;
}

typedef struct {
  void *                code;
  void *                ctl;
  ulong                 code_footprint;
  fd_vm_jitcode_svc_t   svc[1];
  fd_vm_jitcode_exec_t  exec[1];
} env_t;

static void
env_new_with( env_t *                          env,
              ulong                            pages,
              uint                             policy,
              fd_vm_jitcode_store_t *          store,
              fd_vm_jitcode_compiler_t const * compiler ) {
  memset( env, 0, sizeof(env_t) );
  ulong sz = pages*FD_VM_JITCODE_PAGE_SZ;
  env->code_footprint = fd_vm_jitcode_footprint( sz );
  env->code = mmap( NULL, env->code_footprint,           PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0L );
  env->ctl  = mmap( NULL, fd_vm_jitcode_ctl_footprint(), PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0L );
  FD_TEST( env->code!=MAP_FAILED && env->ctl!=MAP_FAILED );
  FD_TEST( !fd_vm_jitcode_exec_join( env->exec, env->code, env->ctl ) ); /* not formatted yet */
  FD_TEST( fd_vm_jitcode_new( env->code, sz, policy ) && fd_vm_jitcode_ctl_new( env->ctl ) );
  FD_TEST( fd_vm_jitcode_svc_init( env->svc, env->code, env->ctl, g_pc, compiler, store ) );
  FD_TEST( fd_vm_jitcode_exec_join( env->exec, env->code, env->ctl ) );
}

static void
env_new( env_t *                 env,
         ulong                   pages,
         uint                    policy,
         fd_vm_jitcode_store_t * store ) {
  env_new_with( env, pages, policy, store, &g_compiler );
}

static void
env_delete( env_t * env ) {
  fd_vm_jitcode_svc_fini( env->svc );
  FD_TEST( !munmap( env->code, env->code_footprint ) && !munmap( env->ctl, fd_vm_jitcode_ctl_footprint() ) );
}

/* Everything there is to do.  Returns how many compiles it took. */
static ulong
serve_all( fd_vm_jitcode_svc_t * svc ) {
  ulong c0 = g_compile_cnt;
  while( fd_vm_jitcode_svc_poll( svc ) ) {}
  return g_compile_cnt-c0;
}

static void
test_spec_admission( void ) {
  env_t env[1]; env_new( env, 16UL, FD_VM_JITCODE_POLICY_TIERED, NULL );
  fd_vm_jitcode_ctl_t * ctl = env->svc->ctl;
  FD_TEST( !ctl->spec_capable );
  for( uint v=0U; v<=3U; v++ ) {
    fd_vm_jitcode_entry_t * e = &env->svc->code->entry[ v ];
    e->text_cnt     = (uint)TEXT_CNT;
    e->sbpf_version = v;
    ctl->spec_capable = (uint)( v!=0U );
    fd_vm_jitcode_ran( env->exec, v, FD_VM_JITSPEC_HEAT_CU );
    /* No compiler support at v0, manual stack frames at v1 and v2. */
    FD_TEST( ctl->heat[ v ].spec_armed==(v==3U ? 1U : 2U) );
  }
  env_delete( env );

  /* A compiler tile uses the shared policy, even if its own process
     never executes a program. */
  for( uint disabled=0U; disabled<=1U; disabled++ ) {
    env_new( env, 32UL, FD_VM_JITCODE_POLICY_TIERED, NULL );
    ctl = env->svc->ctl;
    ctl->spec_capable  = 1U;
    ctl->spec_disabled = disabled;
    for( uint v=0U; v<=3U; v++ ) {
      fd_progcache_rec_t * rec = rec_load( 0UL, 100UL+v );
      rec->sbpf_version = (uchar)v;
      FD_TEST( !lookup_check( env->exec, rec, 100UL+v, PAY ) );
      FD_TEST( serve_all( env->svc )==1UL );
      FD_TEST( g_resumable==(!disabled && (v==0U || v==3U)) );
      rec_unload( rec );
    }
    env_delete( env );
  }
}

static void
test_life_of_a_program( void ) {
  env_t env[1]; env_new( env, 1024UL, FD_VM_JITCODE_POLICY_TIERED, NULL );
  fd_vm_jitcode_stats_t const * st = &env->svc->code->stats;
  fd_progcache_rec_t * a = rec_load( 0UL, 100UL );

  FD_TEST( !fd_vm_jitcode_svc_poll( env->svc ) );
  /* Not compiled before it has run enough to pay for it, however often it is called */
  for( ulong i=0UL; i<PAY-1UL; i++ ) FD_TEST( !lookup_check( env->exec, a, 100UL, 1UL ) );
  FD_TEST( !serve_all( env->svc ) && env->svc->ctl->want_cnt==1U && !fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( !lookup_check( env->exec, a, 100UL, 1UL ) );
  FD_TEST( serve_all( env->svc )==1UL && st->quick_compiles==1UL && !env->svc->ctl->want_cnt );
  fd_vm_jitcode_counts_t counts = fd_vm_jitcode_counts( env->svc->ctl );
  FD_TEST( counts.interp_calls==PAY && counts.interp_cu==PAY );
  fd_vm_jitcode_exec_t second[1];
  FD_TEST( fd_vm_jitcode_exec_join( second, env->code, env->ctl ) );
  fd_vm_jitcode_interpreted( second, a, ULONG_MAX, 9UL );
  counts = fd_vm_jitcode_counts( env->svc->ctl );
  FD_TEST( counts.interp_calls==PAY+1UL && counts.interp_cu==PAY+9UL );

  /* Once, whatever it runs from then on: this compiler lays nothing out */
  FD_TEST( lookup_check( env->exec, a, 100UL, 100UL*PAY_AGAIN )==FD_VM_JITCODE_TIER_QUICK );
  FD_TEST( !serve_all( env->svc ) && st->entry_cnt==1UL );
  FD_TEST( env->svc->code->page_used==( 8UL*pattern_words( pattern( 100UL, FD_VM_JITCODE_TIER_QUICK ) )+4095UL )/4096UL );

  /* The same bytecode in another record needs no compile and does not
     have to pay for one */
  fd_progcache_rec_t * b = rec_load( 1UL, 100UL );
  FD_TEST( !lookup_check( env->exec, b, 100UL, 1UL ) );
  FD_TEST( !serve_all( env->svc ) );
  FD_TEST( lookup_check( env->exec, b, 100UL, 1UL )==FD_VM_JITCODE_TIER_QUICK );
  FD_TEST( st->shared_hits==1UL );

  fd_progcache_rec_t * c = rec_load( 2UL, 101UL );
  FD_TEST( !lookup_check( env->exec, c, 101UL, PAY ) );
  FD_TEST( serve_all( env->svc )==1UL && lookup_check( env->exec, c, 101UL, 0UL ) );

  /* Code compiled for one set of syscalls is not used for another */
  ulong idx;
  fd_vm_jitcode_enter( env->exec );
  FD_TEST( !fd_vm_jitcode_lookup( env->exec, c, 2UL, 8U, &idx ) );
  fd_vm_jitcode_leave( env->exec );

  rec_unload( a ); rec_unload( b ); rec_unload( c );
  env_delete( env );
}

/* Specializations are published in a program's entry, and have what they
   load from its read-only data worked in.  So programs share an entry
   only if that is the same too. */
static void
test_other_rodata( void ) {
  env_t env[1];
  env_new( env, 64UL, FD_VM_JITCODE_POLICY_TIERED, NULL );
  fd_progcache_rec_t * rec[ 4 ];
  for( ulong i=0UL; i<4UL; i++ ) {
    rec[ i ] = rec_load( i, 7UL );
    uchar * val = g_data+rec[ i ]->data_gaddr;
    memset( val+8UL*TEXT_CNT, 0x33, 24UL );
    rec[ i ]->rodata_sz = (uint)( 8UL*TEXT_CNT+16UL );
    if( i==1UL ) val[ 8UL*TEXT_CNT+15UL ] ^= 1; /* the last byte of it */
    if( i==2UL ) val[ 8UL*TEXT_CNT+16UL ] ^= 1; /* behind it */
    if( i==3UL ) rec[ i ]->rodata_sz--;
    FD_TEST( !lookup_check( env->exec, rec[ i ], 7UL, PAY ) );
    serve_all( env->svc );
    FD_TEST( lookup_check( env->exec, rec[ i ], 7UL, 1UL )==FD_VM_JITCODE_TIER_QUICK );
  }
  FD_TEST( rec[ 0 ]->native==rec[ 2 ]->native && env->svc->code->stats.shared_hits==1UL );
  FD_TEST( rec[ 0 ]->native!=rec[ 1 ]->native && rec[ 0 ]->native!=rec[ 3 ]->native && rec[ 1 ]->native!=rec[ 3 ]->native );
  FD_TEST( env->svc->code->stats.entry_cnt==3UL );
  for( ulong i=0UL; i<4UL; i++ ) rec_unload( rec[ i ] );
  env_delete( env );
}

/* The program that has run most units per instruction is next, whoever
   asked first. */
static void
test_order( void ) {
  env_t env[1]; env_new( env, 1024UL, FD_VM_JITCODE_POLICY_TIERED, NULL );
  fd_progcache_rec_t * rec[ 4 ];
  ulong const          cu[ 4 ] = { PAY, 5UL*PAY, PAY-1UL, 3UL*PAY };
  for( ulong i=0UL; i<4UL; i++ ) {
    rec[ i ] = rec_load( i, 400UL+i );
    FD_TEST( !lookup_check( env->exec, rec[ i ], 400UL+i, cu[ i ] ) );
  }
  ulong const order[ 3 ] = { 1UL, 3UL, 0UL };
  for( ulong k=0UL; k<3UL; k++ ) {
    ulong c0 = g_compile_cnt;
    while( g_compile_cnt==c0 ) FD_TEST( fd_vm_jitcode_svc_poll( env->svc ) );
    FD_TEST( g_last==400UL+order[ k ] );
    /* One that was behind may get ahead */
    if( !k ) FD_TEST( !lookup_check( env->exec, rec[ 3 ], 403UL, 1UL ) );
  }
  FD_TEST( !serve_all( env->svc ) && env->svc->ctl->want_cnt==1U );
  FD_TEST( !lookup_check( env->exec, rec[ 2 ], 402UL, 1UL ) && serve_all( env->svc )==1UL );

  /* A longer program has to run more */
  fd_progcache_rec_t * l = rec_load( 4UL, 404UL );
  FD_TEST( !lookup_check( env->exec, l, 404UL, PAY ) );
  env->svc->ctl->want[ 0 ].need.text_cnt = 2U*(uint)TEXT_CNT;
  FD_TEST( !serve_all( env->svc ) );
  FD_TEST( !lookup_check( env->exec, l, 404UL, FD_VM_JITCODE_FIRST_CU*TEXT_CNT ) && serve_all( env->svc )==1UL );
  for( ulong i=0UL; i<4UL; i++ ) rec_unload( rec[ i ] );
  rec_unload( l );
  env_delete( env );
}

static void
test_recycled_record( void ) {
  env_t env[1]; env_new( env, 1024UL, FD_VM_JITCODE_POLICY_QUICK, NULL );

  /* The record is given to another program while a request waits: the
     old request must not give the new program the old one's code, nor
     its units. */
  fd_vm_jitcode_stats_t const * st = &env->svc->code->stats;
  fd_progcache_rec_t * a = rec_load( 0UL, 200UL );
  FD_TEST( !lookup_check( env->exec, a, 200UL, PAY ) );
  rec_unload( a );
  FD_TEST( !serve_all( env->svc ) && !env->svc->ctl->want_cnt ); /* record free: gives up its place, does not hang on the lock */

  a = rec_load( 0UL, 200UL );
  FD_TEST( !lookup_check( env->exec, a, 200UL, PAY-1UL ) && !serve_all( env->svc ) ); /* waits for more units */
  rec_unload( a );
  a = rec_load( 0UL, 201UL );
  FD_TEST( !lookup_check( env->exec, a, 201UL, 1UL ) && env->svc->ctl->want_cnt==2U );
  FD_TEST( !serve_all( env->svc ) && st->stale_requests==1UL && env->svc->ctl->want_cnt==1U );
  FD_TEST( !lookup_check( env->exec, a, 201UL, PAY-1UL ) );
  FD_TEST( serve_all( env->svc )==1UL && g_last==201UL );
  FD_TEST( lookup_check( env->exec, a, 201UL, 100UL*PAY_AGAIN )==FD_VM_JITCODE_TIER_QUICK );
  FD_TEST( !serve_all( env->svc ) );
  rec_unload( a );

  /* Refused once, never asked again */
  a = rec_load( 0UL, 202UL );
  g_reject = 1;
  FD_TEST( !lookup_check( env->exec, a, 202UL, PAY ) );
  FD_TEST( serve_all( env->svc )==1UL && st->rejects==1UL );
  FD_TEST( !lookup_check( env->exec, a, 202UL, PAY ) );
  FD_TEST( !serve_all( env->svc ) && !env->svc->ctl->want_cnt );
  g_reject = 0;
  rec_unload( a );
  env_delete( env );
}

static void
test_places_full( void ) {
  env_t env[1]; env_new( env, 4096UL, FD_VM_JITCODE_POLICY_QUICK, NULL );
  fd_vm_jitcode_ctl_t * ctl = env->svc->ctl;
  fd_progcache_rec_t *  a   = rec_load( 0UL, 300UL );
  /* Take every place by asking for the same record again and again */
  for( ulong i=0UL; i<FD_VM_JITCODE_WANT_MAX; i++ ) {
    a->native = 0U;
    FD_TEST( !lookup_check( env->exec, a, 300UL, 1UL ) );
    FD_TEST( a->native );
  }
  a->native = 0U;
  FD_TEST( !lookup_check( env->exec, a, 300UL, 1UL ) );
  FD_TEST( !a->native && ctl->drop_cnt==1UL && ctl->want_cnt==FD_VM_JITCODE_WANT_MAX ); /* may ask again */
  FD_TEST( !serve_all( env->svc ) && !ctl->want_cnt );
  FD_TEST( !lookup_check( env->exec, a, 300UL, PAY ) );
  FD_TEST( serve_all( env->svc )==1UL && lookup_check( env->exec, a, 300UL, 1UL ) );
  rec_unload( a );

  /* Short of places, programs need not pay any more */
  a = rec_load( 0UL, 301UL );
  FD_TEST( !lookup_check( env->exec, a, 301UL, 1UL ) && !serve_all( env->svc ) );
  ctl->want_cnt += (uint)( FD_VM_JITCODE_WANT_MAX/4UL*3UL );
  FD_TEST( !lookup_check( env->exec, a, 301UL, 1UL ) && serve_all( env->svc )==1UL );
  rec_unload( a );
  env_delete( env );
}

/* Many threads run and recycle programs while compilers evict: the
   region is a little too small for the programs in use. */

#define RACE_REC (64UL)
#define RACE_ID  (512UL)

static env_t             g_race[1];
static int               g_race_stop;
static ulong             g_race_id  [ RACE_REC ];
static pthread_rwlock_t  g_race_lock[ RACE_REC ]; /* stands in for the program cache's own protocol */
static ulong             g_race_native;
static ulong             g_race_total;

/* A call that notes cnt blocks if it is to note any */
static void
race_noted( fd_vm_jitcode_exec_t * exec,
            ulong                  i,
            uint                   cnt ) {
  static FD_TL fd_vm_jitcode_run_t run[1];
  fd_progcache_rec_t * rec = &g_pc->rec.ele[ i ];
  run->kind = 1U;
  run->cnt  = cnt;
  for( uint j=0U; j<cnt; j++ ) run->start[ j ] = (uint)g_race_id[ i ]+j;
  ulong idx;
  fd_vm_jitcode_enter( exec );
  if( !fd_vm_jitcode_lookup( exec, rec, i, 7U, &idx ) ) {
    if( fd_vm_jitcode_want_noted( exec, idx ) ) fd_vm_jitcode_want_run( exec, rec, idx, 100UL, run );
    fd_vm_jitcode_interpreted( exec, rec, idx, 100UL );
  } else if( fd_vm_jitcode_sample( exec, idx ) ) {
    fd_vm_jitcode_sampled( exec, rec, i, 7U, idx, 100UL, run );
  } else {
    fd_vm_jitcode_ran( exec, idx, 100UL );
  }
  fd_vm_jitcode_leave( exec );
}

static void *
race_reader( void * _seed ) {
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, (uint)(ulong)_seed, 0UL ) );
  fd_vm_jitcode_exec_t exec[1];
  FD_TEST( fd_vm_jitcode_exec_join( exec, g_race->code, g_race->ctl ) );
  ulong native = 0UL, total = 0UL;
  while( !__atomic_load_n( &g_race_stop, __ATOMIC_RELAXED ) ) {
    ulong i = fd_rng_ulong_roll( rng, fd_rng_uint_roll( rng, 4U ) ? 8UL : RACE_REC );
    if( FD_UNLIKELY( !fd_rng_uint_roll( rng, 20000U ) ) ) {
      if( !pthread_rwlock_trywrlock( &g_race_lock[ i ] ) ) {
        rec_unload( &g_pc->rec.ele[ i ] );
        g_race_id[ i ] = 1000UL+fd_rng_ulong_roll( rng, RACE_ID );
        rec_load( i, g_race_id[ i ] );
        pthread_rwlock_unlock( &g_race_lock[ i ] );
      }
    }
    pthread_rwlock_rdlock( &g_race_lock[ i ] );
    if( fd_rng_uint_roll( rng, 4U ) ) native += !!lookup_check( exec, &g_pc->rec.ele[ i ], g_race_id[ i ], fd_rng_uint_roll( rng, 32U ) ? 100UL : 2UL*FD_VM_JITCODE_HEAVY_CU );
    else                              race_noted( exec, i, 1U+fd_rng_uint_roll( rng, 8U ) );
    total++;
    pthread_rwlock_unlock( &g_race_lock[ i ] );
  }
  __atomic_fetch_add( &g_race_native, native, __ATOMIC_RELAXED );
  __atomic_fetch_add( &g_race_total,  total,  __ATOMIC_RELAXED );
  return NULL;
}

static void *
race_compiler( void * _svc ) {
  fd_vm_jitcode_svc_t * svc = _svc;
  while( !__atomic_load_n( &g_race_stop, __ATOMIC_RELAXED ) ) if( !fd_vm_jitcode_svc_poll( svc ) ) FD_SPIN_PAUSE();
  return NULL;
}

static void *
race_prewarm( void * _ctl ) {
  ulong marked = 0UL;
  while( !__atomic_load_n( &g_race_stop, __ATOMIC_RELAXED ) ) {
    marked += fd_vm_jitcode_prewarm_waiting( _ctl );
    fd_log_sleep( 100000L ); /* most of the time there are some that wait for their units */
  }
  FD_TEST( marked );
  return NULL;
}

/* Check both sides of the directory after insertions and evictions. */
static void
check_directory( fd_vm_jitcode_t const * code ) {
  ulong const mask = 2UL*FD_VM_JITCODE_ENTRY_MAX-1UL;
  uchar seen[ FD_VM_JITCODE_ENTRY_MAX ] = {0};
  ulong live = 0UL;
  for( ulong i=0UL; i<=mask; i++ ) {
    if( !code->key_idx[ i ] ) continue;
    ulong idx = (ulong)code->key_idx[ i ]-1UL;
    FD_TEST( idx<FD_VM_JITCODE_ENTRY_MAX && !seen[ idx ] && code->entry[ idx ].live );
    seen[ idx ] = 1U;
    live++;
    uchar const * key = code->entry[ idx ].key;
    for( ulong j=FD_LOAD( ulong, key )&mask; j!=i; j=(j+1UL)&mask ) {
      FD_TEST( code->key_idx[ j ] && memcmp( code->entry[ code->key_idx[ j ]-1U ].key, key, 32UL ) );
    }
  }
  FD_TEST( live==code->stats.entry_cnt );
  for( ulong i=0UL; i<code->free_cnt; i++ ) {
    ulong idx = code->free_idx[ i ];
    FD_TEST( idx<FD_VM_JITCODE_ENTRY_MAX && !seen[ idx ] && !code->entry[ idx ].live );
    seen[ idx ] = 1U;
  }
  for( ulong i=0UL; i<FD_VM_JITCODE_ENTRY_MAX; i++ )
    FD_TEST( seen[ i ] || code->entry[ i ].gen==FD_VM_JITCODE_GEN_MAX );
}

static void
test_race( long dur_ns ) {
  g_race_on = 1;
  env_new_with( g_race, 176UL, FD_VM_JITCODE_POLICY_TIERED, NULL, &g_profiler );
  fd_vm_jitcode_svc_t svc2[1];
  FD_TEST( fd_vm_jitcode_svc_init( svc2, g_race->code, g_race->ctl, g_pc, &g_profiler, NULL ) );
  for( ulong i=0UL; i<RACE_REC; i++ ) {
    g_race_id[ i ] = 1000UL+i;
    rec_load( i, g_race_id[ i ] );
    pthread_rwlock_init( &g_race_lock[ i ], NULL );
  }
  pthread_t r[ 6 ], c[ 2 ], p[ 1 ];
  for( ulong i=0UL; i<6UL; i++ ) FD_TEST( !pthread_create( &r[ i ], NULL, race_reader, (void *)( i+1UL ) ) );
  FD_TEST( !pthread_create( &c[ 0 ], NULL, race_compiler, g_race->svc ) );
  FD_TEST( !pthread_create( &c[ 1 ], NULL, race_compiler, svc2 ) );
  FD_TEST( !pthread_create( p, NULL, race_prewarm, g_race->ctl ) );
  /* On a busy machine it takes longer until all of what is asked for below
     has happened */
  fd_vm_jitcode_stats_t const * st = &svc2->code->stats;
  ulong relaid = 0UL; /* programs that heavy calls had sampled again, of those there when looked at */
  for( ulong i=0UL; i<20UL; i++ ) {
    fd_log_sleep( dur_ns );
    for( ulong j=0UL; j<FD_VM_JITCODE_ENTRY_MAX; j++ ) relaid += !!FD_VOLATILE_CONST( svc2->ctl->heat[ j ].relaid );
    if( FD_LIKELY( relaid && FD_VOLATILE_CONST( st->layouts ) && FD_VOLATILE_CONST( st->laid_first ) && FD_VOLATILE_CONST( st->evictions )>100UL && FD_VOLATILE_CONST( st->stale_requests ) ) ) break;
  }
  __atomic_store_n( &g_race_stop, 1, __ATOMIC_RELAXED );
  for( ulong i=0UL; i<6UL; i++ ) FD_TEST( !pthread_join( r[ i ], NULL ) );
  for( ulong i=0UL; i<2UL; i++ ) FD_TEST( !pthread_join( c[ i ], NULL ) );
  FD_TEST( !pthread_join( *p, NULL ) );

  FD_LOG_NOTICE(( "race: %lu lookups, %lu native; %lu compiled first, %lu of them laid out, %lu again, %lu evictions, %lu shared, %lu superseded, %lu sampled again",
                  g_race_total, g_race_native, st->quick_compiles-st->layouts, st->laid_first, st->layouts, st->evictions, st->shared_hits, st->stale_requests, relaid ));
  /* It only says something if all of this happened */
  FD_TEST( g_race_native>10000UL && st->layouts && st->laid_first && st->evictions>100UL && st->stale_requests && relaid );

  check_directory( svc2->code );

  /* Every page is accounted for */
  ulong pages = 0UL, bytes = 0UL, cnt = 0UL;
  for( ulong i=0UL; i<FD_VM_JITCODE_ENTRY_MAX; i++ ) {
    fd_vm_jitcode_entry_t const * e = &svc2->code->entry[ i ];
    if( e->live ) { pages += e->page_cnt; bytes += e->code_sz; cnt++; }
  }
  FD_TEST( svc2->ctl->want_cnt<=FD_VM_JITCODE_WANT_MAX );
  FD_TEST( pages==svc2->code->page_used && bytes==st->code_bytes && cnt==st->entry_cnt );
  for( ulong i=0UL; i<RACE_REC; i++ ) rec_unload( &g_pc->rec.ele[ i ] );
  fd_vm_jitcode_svc_fini( svc2 );
  env_delete( g_race );
}

/* Compiles program id once and returns how many compiles that took. */
static ulong
store_run( char const * path,
           uchar const  id[ static 32 ],
           ulong        prog,
           ulong *      out_cnt ) {
  fd_vm_jitcode_store_t * store = fd_vm_jitcode_store_open( path, id, 1UL<<20 );
  FD_TEST( store );
  if( out_cnt ) *out_cnt = fd_vm_jitcode_store_cnt( store );
  env_t env[1]; env_new( env, 1024UL, FD_VM_JITCODE_POLICY_QUICK, store );
  fd_progcache_rec_t * a = rec_load( 0UL, prog );
  FD_TEST( !lookup_check( env->exec, a, prog, PAY ) );
  ulong compiles = serve_all( env->svc );
  FD_TEST( lookup_check( env->exec, a, prog, 1UL )==FD_VM_JITCODE_TIER_QUICK );
  rec_unload( a );
  env_delete( env );
  fd_vm_jitcode_store_close( store );
  return compiles;
}

/* Cross the initial 1024-record capacity on append and on restart.
   A small code region forces evictions and lookups beyond preload. */
static void
test_store_growth( void ) {
  char dir[] = "/tmp/test_vm_jitcode.XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  char path[ 64 ];
  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "%s/store", dir ) );
  uchar id[ 32 ] = { 1 };
  ulong const cnt = 1025UL;
  for( ulong pass=0UL; pass<2UL; pass++ ) {
    fd_vm_jitcode_store_t * store = fd_vm_jitcode_store_open( path, id, 1UL<<25 );
    FD_TEST( store && fd_vm_jitcode_store_cnt( store )==pass*cnt );
    env_t env[1]; env_new( env, 1024UL, FD_VM_JITCODE_POLICY_QUICK, store );
    if( pass ) FD_TEST( fd_vm_jitcode_svc_preload( env->svc ) );
    for( ulong i=0UL; i<cnt; i++ ) {
      fd_progcache_rec_t * a = rec_load( 0UL, i+1UL );
      FD_TEST( !lookup_check( env->exec, a, i+1UL, PAY ) );
      FD_TEST( serve_all( env->svc )==1UL-pass );
      FD_TEST( lookup_check( env->exec, a, i+1UL, 1UL )==FD_VM_JITCODE_TIER_QUICK );
      rec_unload( a );
    }
    FD_TEST( env->svc->code->stats.evictions && fd_vm_jitcode_store_cnt( store )==cnt );
    check_directory( env->svc->code );
    env_delete( env );
    fd_vm_jitcode_store_close( store );
  }
  FD_TEST( !unlink( path ) && !rmdir( dir ) );
}

static void
test_store( void ) {
  char dir[] = "/tmp/test_vm_jitcode.XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  char path[ 64 ];
  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "%s/store", dir ) );
  uchar id1[ 32 ] = { 1 }, id2[ 32 ] = { 2 };
  ulong cnt;

  FD_TEST( store_run( path, id1, 1UL, &cnt )==1UL && cnt==0UL );
  FD_TEST( store_run( path, id1, 2UL, &cnt )==1UL && cnt==1UL );
  FD_TEST( store_run( path, id1, 1UL, &cnt )==0UL && cnt==2UL ); /* a restart compiles nothing */
  FD_TEST( store_run( path, id1, 2UL, &cnt )==0UL && cnt==2UL );

  /* A damaged byte of code is noticed when it is used */
  struct stat st; FD_TEST( !stat( path, &st ) );
  int fd = open( path, O_RDWR ); FD_TEST( fd>=0 );
  uchar b; FD_TEST( pread( fd, &b, 1UL, 64L+104L+3L )==1L ); b ^= 1; FD_TEST( pwrite( fd, &b, 1UL, 64L+104L+3L )==1L );
  FD_TEST( store_run( path, id1, 1UL, NULL )==1UL );
  FD_TEST( store_run( path, id1, 1UL, NULL )==0UL ); /* and replaced */
  FD_TEST( store_run( path, id1, 2UL, NULL )==0UL );
  /* A torn tail is cut off, the rest stays */
  FD_TEST( !ftruncate( fd, st.st_size-5L ) );
  FD_TEST( store_run( path, id1, 2UL, &cnt )==1UL && cnt==1UL );
  FD_TEST( store_run( path, id1, 2UL, &cnt )==0UL && cnt==2UL );

  /* Another compiler's code is never used */
  FD_TEST( store_run( path, id2, 2UL, &cnt )==1UL && cnt==0UL );
  FD_TEST( store_run( path, id1, 2UL, &cnt )==1UL && cnt==0UL );

  /* Nor is a file others can write */
  FD_TEST( !fchmod( fd, 0620 ) );
  FD_TEST( !fd_vm_jitcode_store_open( path, id1, 1UL<<20 ) );
  FD_TEST( !close( fd ) && !unlink( path ) && !rmdir( dir ) );
}

/* Calls the program in rec cnt times for cu units each, noting the blocks
   of the calls that are to be noted, and with serve, serves what comes of
   it.  Each enters blocks blocks.  Returns how many calls were noted. */
static ulong
call_blocks( env_t *              env,
             fd_progcache_rec_t * rec,
             ulong                cnt,
             ulong                cu,
             uint                 kind,
             uint                 blocks,
             int                  serve ) {
  static fd_vm_jitcode_run_t run[1];
  ulong rec_idx = (ulong)( rec-g_pc->rec.ele ), noted = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    ulong idx;
    run->kind = kind; run->cnt = blocks;
    if( blocks==3U ) { run->start[ 0 ] = 9U; run->start[ 1 ] = 4U; run->start[ 2 ] = kind; }
    else for( uint j=0U; j<blocks; j++ ) run->start[ j ] = 7U*j;
    fd_vm_jitcode_enter( env->exec );
    if( !fd_vm_jitcode_lookup( env->exec, rec, rec_idx, 7U, &idx ) ) {
      if( fd_vm_jitcode_want_noted( env->exec, idx ) ) {
        noted++;
        fd_vm_jitcode_want_run( env->exec, rec, idx, cu, run );
      }
      fd_vm_jitcode_interpreted( env->exec, rec, idx, cu );
    } else if( fd_vm_jitcode_sample( env->exec, idx ) ) {
      noted++;
      fd_vm_jitcode_sampled( env->exec, rec, rec_idx, 7U, idx, cu, run );
    } else {
      fd_vm_jitcode_ran( env->exec, idx, cu );
    }
    fd_vm_jitcode_leave( env->exec );
    if( serve ) serve_all( env->svc );
  }
  return noted;
}

static ulong
call_noted( env_t *              env,
            fd_progcache_rec_t * rec,
            ulong                cnt,
            ulong                cu,
            uint                 kind ) {
  return call_blocks( env, rec, cnt, cu, kind, 3U, 1 );
}

/* A store that is full says so, and makes room at the next start by
   dropping what newer records replaced. */
static void
test_store_full( void ) {
  char dir[] = "/tmp/test_vm_jitcode.XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  char path[ 64 ];
  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "%s/store", dir ) );
  uchar const id[ 32 ] = { 1 };
  ulong const often    = FD_VM_JITCODE_SAMPLE_DEFAULT;

  /* How large the file gets with one program that is compiled twice */
  struct stat st[ 1 ];
  ulong max = 1UL<<24, refused = 0UL;
  for( ulong round=0UL; round<2UL; round++ ) {
    unlink( path );
    fd_vm_jitcode_store_t * store = fd_vm_jitcode_store_open( path, id, max );
    FD_TEST( store );
    env_t env[1]; env_new_with( env, 64UL, FD_VM_JITCODE_POLICY_FULL, store, &g_profiler );
    fd_progcache_rec_t * rec = rec_load( 5UL, 77UL );
    FD_TEST( !lookup_check( env->exec, rec, 77UL, PAY ) && serve_all( env->svc )==1UL );
    FD_TEST( lookup_check( env->exec, rec, 77UL, PAY_AGAIN ) );
    call_noted( env, rec, often*FD_VM_JITCODE_LAYOUT_RUNS, 1UL, 1U );
    FD_TEST( env->svc->code->stats.layouts==1UL );
    rec_unload( rec );
    if( round ) { /* no room for this one */
      rec = rec_load( 5UL, 78UL );
      FD_TEST( !lookup_check( env->exec, rec, 78UL, PAY ) && serve_all( env->svc )==1UL );
      FD_TEST( lookup_check( env->exec, rec, 78UL, 1UL )==FD_VM_JITCODE_TIER_FULL ); /* it runs all the same */
      rec_unload( rec );
    }
    refused = env->svc->code->stats.store_refused;
    env_delete( env );
    fd_vm_jitcode_store_close( store );
    FD_TEST( !stat( path, st ) && (ulong)st->st_size<=max );
    max = (ulong)st->st_size;
    FD_TEST( refused==round );
  }

  fd_vm_jitcode_store_t * store = fd_vm_jitcode_store_open( path, id, max );
  FD_TEST( store && fd_vm_jitcode_store_cnt( store )==2UL ); /* code and profile */
  FD_TEST( !fd_vm_jitcode_store_open( path, id, max ) );     /* one writer at a time, of the compacted file too */
  env_t env[1]; env_new_with( env, 64UL, FD_VM_JITCODE_POLICY_FULL, store, &g_profiler );
  FD_TEST( fd_vm_jitcode_svc_preload( env->svc )==1UL );
  fd_progcache_rec_t * rec = rec_load( 5UL, 78UL );
  FD_TEST( !lookup_check( env->exec, rec, 78UL, PAY ) && serve_all( env->svc )==1UL );
  FD_TEST( !env->svc->code->stats.store_refused && fd_vm_jitcode_store_cnt( store )==3UL );
  rec_unload( rec );
  env_delete( env );
  fd_vm_jitcode_store_close( store );
  FD_TEST( !unlink( path ) && !rmdir( dir ) ); /* and no other file is left */
}

/* The blocks of the calls before the first compile decide the layout, or
   if those were few, the blocks of later calls.  They outlive the
   compiler. */
static void
test_layout( void ) {
  char dir[] = "/tmp/test_vm_jitcode.XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  char path[ 64 ];
  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "%s/store", dir ) );
  uchar id1[ 32 ] = { 1 }, id2[ 32 ] = { 2 };
  ulong const often = FD_VM_JITCODE_SAMPLE_DEFAULT, min = FD_VM_JITCODE_LAYOUT_RUNS_MIN, runs = FD_VM_JITCODE_LAYOUT_RUNS;
  ulong const light = FD_VM_JITCODE_HEAVY_CU-1UL; /* many of these pay for a compile, but do not ask for one */
  FD_TEST( 4UL*often*runs*light>PAY_AGAIN );

  /* No blocks are noted for a compiler without profiles, a policy that
     compiles once, or with sampling off */
  env_t env[1];
  fd_progcache_rec_t * rec;
  for( int k=0; k<3; k++ ) {
    env_new_with( env, 64UL, k==1 ? FD_VM_JITCODE_POLICY_QUICK : FD_VM_JITCODE_POLICY_TIERED, NULL, k ? &g_profiler : &g_compiler );
    if( k==2 ) {
      fd_vm_jitcode_svc_fini( env->svc );
      FD_TEST( fd_vm_jitcode_ctl_new( env->ctl ) );
      ((fd_vm_jitcode_ctl_t *)env->ctl)->sample = 0U;
      FD_TEST( fd_vm_jitcode_svc_init( env->svc, env->code, env->ctl, g_pc, &g_profiler, NULL ) );
      FD_TEST( fd_vm_jitcode_exec_join( env->exec, env->code, env->ctl ) );
    }
    rec = rec_load( 5UL, 77UL );
    ulong c0 = g_compile_cnt;
    FD_TEST( !call_noted( env, rec, min, PAY/min+1UL, 1U ) && !call_noted( env, rec, 4UL*often*runs, PAY_AGAIN, 1U ) );
    FD_TEST( g_compile_cnt==c0+1UL && !g_order_cnt );
    rec_unload( rec );
    env_delete( env );
  }

  fd_vm_jitcode_store_t * store = fd_vm_jitcode_store_open( path, id1, 1UL<<24 );
  FD_TEST( store );
  env_new_with( env, 64UL, FD_VM_JITCODE_POLICY_TIERED, store, &g_profiler );
  fd_vm_jitcode_stats_t const * st = &env->svc->code->stats;
  ulong c0 = g_compile_cnt;

  /* Enough calls before the first compile: laid out at once, for good */
  rec = rec_load( 5UL, 77UL );
  FD_TEST( call_noted( env, rec, min, PAY/min+1UL, 3U )==min && g_compile_cnt==c0+1UL );
  FD_TEST( g_order_cnt==3UL && g_order[ 0 ]==9U && g_order[ 1 ]==4U && g_order[ 2 ]==3U && st->laid_first==1UL );
  FD_TEST( !call_noted( env, rec, 4UL*often*runs, light, 1U ) && g_compile_cnt==c0+1UL );
  rec_unload( rec );

  /* A program that waits long: only so many calls are noted */
  rec = rec_load( 5UL, 76UL );
  FD_TEST( PAY-1UL>FD_VM_JITCODE_WANT_RUNS );
  FD_TEST( call_noted( env, rec, PAY-1UL, 1UL, 1U )==FD_VM_JITCODE_WANT_RUNS && g_compile_cnt==c0+1UL );
  rec_unload( rec );

  /* Too few: compiled again when it has run enough to pay for it and
     enough calls were sampled.  Small calls below FD_VM_JITCODE_RAN_BATCH
     stay buffered locally until flushed or crossing PAY_AGAIN. */
  rec = rec_load( 5UL, 79UL );
  FD_TEST( call_noted( env, rec, 1UL, PAY, 5U )==1UL && g_compile_cnt==c0+2UL && g_order[ 2 ]==5U );
  ulong idx79 = rec->native & ( FD_VM_JITCODE_ENTRY_MAX-1UL );
  FD_TEST( !call_noted( env, rec, 1UL, 100UL, 5U ) && !env->svc->ctl->heat[ idx79 ].need.cu );
  fd_vm_jitcode_flush( env->exec );
  FD_TEST( env->svc->ctl->heat[ idx79 ].need.cu==100UL && !env->svc->ctl->heat[ idx79 ].sample );
  FD_TEST( !call_noted( env, rec, 1UL, PAY_AGAIN-101UL, 5U ) && !call_noted( env, rec, 1UL, 1UL, 5U ) );
  FD_TEST( env->svc->ctl->heat[ idx79 ].need.cu==PAY_AGAIN && env->svc->ctl->heat[ idx79 ].sample==often );
  FD_TEST( call_noted( env, rec, often*( runs-1UL ), 1UL, 6U )==runs-1UL && g_compile_cnt==c0+2UL );
  FD_TEST( call_noted( env, rec, 1UL, 1UL, 7U )==1UL && g_compile_cnt==c0+3UL );
  FD_TEST( g_order_cnt==3UL && g_order[ 2 ]==6U && st->layouts==1UL && st->laid_first==2UL ); /* the oldest sampled one is added last */
  FD_TEST( !call_noted( env, rec, 4UL*often*runs, light, 1U ) && g_compile_cnt==c0+3UL );
  FD_TEST( lookup_check( env->exec, rec, 79UL, 1UL )==FD_VM_JITCODE_TIER_QUICK );
  fd_vm_jitcode_counts_t counts = fd_vm_jitcode_counts( env->svc->ctl );
  FD_TEST( counts.sampled_calls==runs && counts.sampled_cu==runs && !env->svc->ctl->layout_cnt );
  rec_unload( rec );

  /* The record goes away while the second compile waits: another record
     of the program asks again */
  rec = rec_load( 5UL, 80UL );
  FD_TEST( call_noted( env, rec, 1UL, PAY, 5U )==1UL && !call_noted( env, rec, 1UL, PAY_AGAIN, 5U ) );
  FD_TEST( call_noted( env, rec, often*( runs-1UL ), 1UL, 6U )==runs-1UL );
  static fd_vm_jitcode_run_t run[1];
  run->kind = 6U; run->cnt = 1U; run->start[ 0 ] = 6U;
  ulong idx;
  fd_vm_jitcode_enter( env->exec );
  FD_TEST( fd_vm_jitcode_lookup( env->exec, rec, 5UL, 7U, &idx ) );
  fd_vm_jitcode_sampled( env->exec, rec, 5UL, 7U, idx, 1UL, run );
  fd_vm_jitcode_leave( env->exec );
  FD_TEST( env->svc->ctl->layout_cnt==1U );
  rec_unload( rec );
  FD_TEST( !serve_all( env->svc ) && !env->svc->ctl->layout_cnt );
  rec = rec_load( 6UL, 80UL );
  ulong c1 = g_compile_cnt;
  FD_TEST( !lookup_check( env->exec, rec, 80UL, 1UL ) && !serve_all( env->svc ) );
  FD_TEST( call_noted( env, rec, often, 1UL, 6U )==1UL && g_compile_cnt==c1+1UL );
  rec_unload( rec );
  env_delete( env );
  FD_TEST( fd_vm_jitcode_store_cnt( store )==10UL ); /* code and profile for each of five compiles */
  fd_vm_jitcode_store_close( store );

  /* A restart finds the last code, and notes no more, whether it is
     placed at the start or asked for */
  for( int preload=0; preload<2; preload++ ) {
    store = fd_vm_jitcode_store_open( path, id1, 1UL<<24 );
    FD_TEST( store && fd_vm_jitcode_store_cnt( store )==6UL );
    env_new_with( env, 64UL, FD_VM_JITCODE_POLICY_TIERED, store, &g_profiler );
    if( preload ) FD_TEST( fd_vm_jitcode_svc_preload( env->svc )==3UL );
    c1 = g_compile_cnt;
    for( ulong p=77UL; p<=79UL; p+=2UL ) {
      rec = rec_load( 5UL, p );
      FD_TEST( !lookup_check( env->exec, rec, p, 1UL ) && !serve_all( env->svc ) );
      FD_TEST( !call_noted( env, rec, 4UL*often*runs, light, 1U ) && g_compile_cnt==c1 );
      rec_unload( rec );
    }
    env_delete( env );
    fd_vm_jitcode_store_close( store );
  }

  /* Another compiler starts from the profile, not from the code */
  store = fd_vm_jitcode_store_open( path, id2, 1UL<<24 );
  FD_TEST( store && fd_vm_jitcode_store_cnt( store )==3UL );
  env_new_with( env, 64UL, FD_VM_JITCODE_POLICY_TIERED, store, &g_profiler );
  rec = rec_load( 5UL, 77UL );
  g_order_cnt = 0UL;
  FD_TEST( !lookup_check( env->exec, rec, 77UL, PAY ) && serve_all( env->svc )==1UL );
  FD_TEST( g_order_cnt==3UL && g_order[ 2 ]==3U && !call_noted( env, rec, 4UL*often*runs, light, 1U ) );
  rec_unload( rec );
  env_delete( env );
  fd_vm_jitcode_store_close( store );
  FD_TEST( !unlink( path ) && !rmdir( dir ) );
}

/* A layout made from small calls is made again when the program turns out
   to do its work in others, once they have run enough to pay for it, and
   no more than twice.  With a store, what the layout was made from is
   known after a restart as well. */
static void
test_bimodal_layout( void ) {
  char dir[] = "/tmp/test_vm_jitcode.XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  char path[ 64 ];
  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "%s/store", dir ) );
  uchar const id[ 32 ] = { 1 };
  ulong const often = FD_VM_JITCODE_SAMPLE_DEFAULT, runs = FD_VM_JITCODE_LAYOUT_RUNS;
  ulong const least = FD_VM_JITCODE_HEAVY_CU, big = 200000UL, gain = FD_VM_JITCODE_HEAVY_GAIN;

  for( int k=0; k<2; k++ ) {
    fd_vm_jitcode_store_t * store = k ? fd_vm_jitcode_store_open( path, id, 1UL<<24 ) : NULL;
    FD_TEST( !k || store );
    env_t env[1]; env_new_with( env, 1024UL, FD_VM_JITCODE_POLICY_TIERED, store, &g_profiler );
    fd_progcache_rec_t * rec = rec_load( 0UL, 700UL );
    ulong c0 = g_compile_cnt;
    FD_TEST( call_blocks( env, rec, 20UL, 500UL, 1U, 4U, 0 )==20UL && serve_all( env->svc )==1UL && g_run_cnt==4U );
    if( k ) {
      rec_unload( rec );
      env_delete( env );
      fd_vm_jitcode_store_close( store );
      FD_TEST( (store = fd_vm_jitcode_store_open( path, id, 1UL<<24 )) );
      env_new_with( env, 1024UL, FD_VM_JITCODE_POLICY_TIERED, store, &g_profiler );
      rec = rec_load( 0UL, 700UL );
      FD_TEST( !lookup_check( env->exec, rec, 700UL, 1UL ) && !serve_all( env->svc ) );
    }
    fd_vm_jitcode_heat_t const * h = &env->svc->ctl->heat[ rec->native & ( FD_VM_JITCODE_ENTRY_MAX-1UL ) ];
    FD_TEST( h->settled && h->heavy==least );

    /* Not for any number of calls that are not heavy, nor for heavy ones
       that do not pay for it */
    FD_TEST( !call_blocks( env, rec, 1000UL, least-1UL, 1U, 500U, 1 ) && h->settled && !h->need.cu );
    FD_TEST( !call_blocks( env, rec, 1UL, PAY_AGAIN-least-1UL, 1U, 500U, 1 ) && !call_blocks( env, rec, 1UL, least, 1U, 500U, 1 ) );
    FD_TEST( h->settled && !h->sample && h->need.cu==PAY_AGAIN-1UL );

    /* The next one does.  Sampled, compiled once, with all their blocks */
    FD_TEST( !call_blocks( env, rec, 1UL, big, 1U, 500U, 1 ) && !h->settled && h->sample==often && h->relaid==1U );
    FD_TEST( call_blocks( env, rec, often*( runs-1UL )+1UL, big, 1U, 500U, 1 )==runs && g_compile_cnt==c0+2UL );
    FD_TEST( g_run_cnt==500U && g_order_cnt==8UL && g_order[ 7 ]==49U );
    FD_TEST( h->settled && !h->sample && h->heavy==gain*big && !env->svc->ctl->layout_cnt );
    FD_TEST( !call_blocks( env, rec, 4UL*often*runs, big, 1U, 500U, 1 ) && g_compile_cnt==c0+2UL );
    FD_TEST( lookup_check( env->exec, rec, 700UL, 1UL )==FD_VM_JITCODE_TIER_QUICK );

    /* Once more for calls as much heavier again, and then no more.  The
       calls sampled before still count: from the store, or without one,
       from the pool, where they are the older ones and added last. */
    FD_TEST( call_blocks( env, rec, 1UL+often*runs, gain*big, 1U, 600U, 1 )==runs && g_compile_cnt==c0+3UL && g_run_cnt==( k ? 600U : 500U ) );
    FD_TEST( h->settled && h->relaid==FD_VM_JITCODE_RELAYOUT_MAX && h->heavy==UINT_MAX );
    FD_TEST( !call_blocks( env, rec, 4UL*often*runs, gain*gain*big, 1U, 700U, 1 ) && g_compile_cnt==c0+3UL );
    FD_TEST( env->svc->code->stats.layouts==2UL );
    rec_unload( rec );

    /* A program that is sampled for its second compile settles by the
       calls sampled */
    rec = rec_load( 0UL, 701UL );
    FD_TEST( call_blocks( env, rec, 1UL, PAY, 1U, 4U, 1 )==1UL && !call_blocks( env, rec, 1UL, PAY_AGAIN, 1U, 4U, 1 ) );
    FD_TEST( call_blocks( env, rec, often*runs, 3200UL, 1U, 4U, 1 )==runs );
    h = &env->svc->ctl->heat[ rec->native & ( FD_VM_JITCODE_ENTRY_MAX-1UL ) ];
    FD_TEST( h->settled && !h->relaid && h->heavy==gain*3200UL );
    rec_unload( rec );
    env_delete( env );
    if( k ) fd_vm_jitcode_store_close( store );
  }
  FD_TEST( !unlink( path ) && !rmdir( dir ) );
}

/* A large program is interpreted for many calls before it has paid for
   its first compile, small ones at first and then those it does its work
   in.  The layout is made from both kinds, and knows how heavy they get. */
static void
test_late_compile_heavy_calls( void ) {
  ulong const small = 80UL, large = 80UL, small_cu = 500UL, large_cu = 25600UL;
  env_t env[1]; env_new_with( env, 1024UL, FD_VM_JITCODE_POLICY_TIERED, NULL, &g_profiler );
  fd_progcache_rec_t * rec = rec_load( 0UL, 800UL );
  ulong c0 = g_compile_cnt;
  FD_TEST( call_blocks( env, rec, 1UL, small_cu, 1U, 4U, 0 )==1UL );
  /* As large as makes the last call the one that pays */
  env->svc->ctl->want[ 0 ].need.text_cnt = (uint)( ( small*small_cu+large*large_cu )/FD_VM_JITCODE_FIRST_CU-FD_VM_JITCODE_COST( 0UL ) );

  FD_TEST( call_blocks( env, rec, small-1UL, small_cu, 1U,   4U, 1 )==small-1UL );
  FD_TEST( call_blocks( env, rec, large-1UL, large_cu, 1U, 500U, 1 )==large-1UL && g_compile_cnt==c0 );
  g_run_long = 0U;
  FD_TEST( call_blocks( env, rec, 1UL,       large_cu, 1U, 500U, 1 )==1UL       && g_compile_cnt==c0+1UL );
  FD_TEST( g_run_long==large && g_run_cnt==4U ); /* the newest first, down to the very first one */
  FD_TEST( env->svc->code->stats.laid_first==1UL && !env->svc->code->stats.runs_lost );

  /* Settled, and more calls like these do not have it compiled again */
  fd_vm_jitcode_heat_t const * h = &env->svc->ctl->heat[ rec->native & ( FD_VM_JITCODE_ENTRY_MAX-1UL ) ];
  FD_TEST( h->settled && h->heavy==FD_VM_JITCODE_HEAVY_GAIN*large_cu );
  FD_TEST( !call_blocks( env, rec, 1000UL, large_cu, 1U, 500U, 1 ) && g_compile_cnt==c0+1UL && !h->relaid );
  rec_unload( rec );
  env_delete( env );
}

/* What a program must have run before it is compiled, and which of a
   first and a second compile goes first */
static void
test_prices( void ) {
  static fd_vm_jitcode_run_t run[1];
  ulong const often = FD_VM_JITCODE_SAMPLE_DEFAULT, runs = FD_VM_JITCODE_LAYOUT_RUNS, gain = FD_VM_JITCODE_FIRST_GAIN;
  env_t env[1]; env_new_with( env, 1024UL, FD_VM_JITCODE_POLICY_TIERED, NULL, &g_profiler );
  fd_vm_jitcode_ctl_t * ctl = env->svc->ctl;

  /* 30,000 instructions: three units for each, and for 100 more */
  fd_progcache_rec_t * a = rec_load( 0UL, 600UL );
  FD_TEST( !lookup_check( env->exec, a, 600UL, 90299UL ) );
  ctl->want[ 0 ].need.text_cnt = 30000U;
  FD_TEST( !serve_all( env->svc ) );
  FD_TEST( !lookup_check( env->exec, a, 600UL, 1UL ) && serve_all( env->svc )==1UL );
  rec_unload( a );

  for( ulong k=0UL; k<2UL; k++ ) {
    /* Compiled after one noted call.  The units it runs from then on are
       seen after a few calls, without a flush. */
    ulong id = 610UL+2UL*k;
    a = rec_load( 0UL, id );
    FD_TEST( call_noted( env, a, 1UL, PAY, 1U )==1UL );
    ulong idx = a->native & ( FD_VM_JITCODE_ENTRY_MAX-1UL );
    fd_vm_jitcode_need_t const * need = &ctl->heat[ idx ].need;
    FD_TEST( !call_noted( env, a, FD_VM_JITSPEC_RAN_CALLS-1UL, 1UL, 1U ) && !need->cu );
    FD_TEST( !call_noted( env, a, 1UL, 1UL, 1U ) && need->cu==FD_VM_JITSPEC_RAN_CALLS );

    /* Waits for its second compile */
    FD_TEST( !call_noted( env, a, 1UL, PAY_AGAIN, 1U ) );
    FD_TEST( call_noted( env, a, often*( runs-1UL ), 1UL, 1U )==runs-1UL );
    run->kind = 1U; run->cnt = 1U; run->start[ 0 ] = 1U;
    fd_vm_jitcode_enter( env->exec );
    FD_TEST( fd_vm_jitcode_lookup( env->exec, a, 0UL, 7U, &idx ) );
    fd_vm_jitcode_sampled( env->exec, a, 0UL, 7U, idx, 1UL, run );
    fd_vm_jitcode_leave( env->exec );
    FD_TEST( ctl->layout_cnt==1U );

    /* A unit counts for more while there is no code at all */
    fd_progcache_rec_t * b = rec_load( 1UL, id+1UL );
    ulong cu = need->cu/gain;
    FD_TEST( cu>PAY );
    FD_TEST( !lookup_check( env->exec, b, id+1UL, k ? cu+1UL : cu-1UL ) );
    ulong c0 = g_compile_cnt;
    while( g_compile_cnt==c0 ) FD_TEST( fd_vm_jitcode_svc_poll( env->svc ) );
    FD_TEST( g_last==( k ? id+1UL : id ) );
    FD_TEST( serve_all( env->svc )==1UL && !ctl->layout_cnt );
    rec_unload( a ); rec_unload( b );
  }
  env_delete( env );
}

/* Noted calls are overwritten by newer ones when a compiler does not come
   in time: the layout is then made from those that are left. */
static void
test_runs_overwritten( void ) {
  env_t env[1]; env_new_with( env, 1024UL, FD_VM_JITCODE_POLICY_TIERED, NULL, &g_profiler );
  fd_vm_jitcode_ctl_t * ctl = env->svc->ctl;
  fd_progcache_rec_t *  a   = rec_load( 0UL, 500UL );
  FD_TEST( call_noted( env, a, 22UL, 1UL, 1U )==22UL );
  /* Other programs' calls move the pool on, to just past the first 5 */
  ulong first5 = 5UL*fd_ulong_align_up( offsetof(fd_vm_jitcode_run_t, start)+12UL, 64UL );
  __atomic_fetch_add( &ctl->run_pos, FD_VM_JITCODE_RUN_POOL_SZ-ctl->run_pos+first5, __ATOMIC_SEQ_CST );
  ulong c0 = g_compile_cnt;
  FD_TEST( !lookup_check( env->exec, a, 500UL, PAY ) && serve_all( env->svc )==1UL && g_compile_cnt==c0+1UL );
  FD_TEST( env->svc->code->stats.runs_lost==5UL && env->svc->code->stats.laid_first==1UL && g_order_cnt==3UL );
  FD_TEST( ctl->heat[ a->native & ( FD_VM_JITCODE_ENTRY_MAX-1UL ) ].settled ); /* 17 were left, one more than it takes */
  rec_unload( a );
  env_delete( env );
}

/* The compiler gets every block of a call that enters as many as a
   record holds. */
static void
test_run_long( void ) {
  static fd_vm_jitcode_run_t run[1];
  env_t env[1]; env_new_with( env, 1024UL, FD_VM_JITCODE_POLICY_TIERED, NULL, &g_profiler );
  fd_progcache_rec_t * rec = rec_load( 0UL, 500UL );
  ulong idx;
  for( ulong i=0UL; i<FD_VM_JITCODE_LAYOUT_RUNS_MIN; i++ ) {
    run->kind = 1U; run->cnt = (uint)FD_VM_JITCODE_RUN_BLOCK_MAX;
    for( uint j=0U; j<run->cnt; j++ ) run->start[ j ] = 7U*j;
    fd_vm_jitcode_enter( env->exec );
    FD_TEST( !fd_vm_jitcode_lookup( env->exec, rec, 0UL, 7U, &idx ) && fd_vm_jitcode_want_noted( env->exec, idx ) );
    fd_vm_jitcode_want_run( env->exec, rec, idx, 1UL, run );
    fd_vm_jitcode_leave( env->exec );
  }
  g_run_cnt = 0U;
  FD_TEST( !lookup_check( env->exec, rec, 500UL, PAY ) && serve_all( env->svc )==1UL );
  FD_TEST( g_run_cnt==FD_VM_JITCODE_RUN_BLOCK_MAX && !env->svc->code->stats.runs_lost && env->svc->code->stats.laid_first==1UL );
  rec_unload( rec );
  env_delete( env );
}

/* Two compilers with a store each.  After a restart the region holds
   what either compiled, whichever of them a request goes to. */
static void
test_preload( void ) {
  char dir[] = "/tmp/test_vm_jitcode.XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  uchar const id[ 32 ] = { 1 };
  char path[ 2 ][ 64 ];
  fd_vm_jitcode_store_t * store[ 2 ];
  for( ulong i=0UL; i<2UL; i++ ) {
    FD_TEST( fd_cstr_printf_check( path[ i ], sizeof(path[ i ]), NULL, "%s/store.%lu", dir, i ) );
    FD_TEST( (store[ i ]=fd_vm_jitcode_store_open( path[ i ], id, 1UL<<20 )) );
  }

  /* 1 and 2 by the first, 2 laid out by the second, 3 by the second */
  env_t env[1];
  fd_vm_jitcode_svc_t svc2[1];
  ulong const noted[ 3 ] = { FD_VM_JITCODE_LAYOUT_RUNS_MIN, 1UL, 1UL };
  for( ulong i=0UL; i<2UL; i++ ) {
    env_new_with( env, 1024UL, FD_VM_JITCODE_POLICY_TIERED, store[ i ], &g_profiler );
    FD_TEST( !fd_vm_jitcode_svc_preload( env->svc ) );
    for( ulong p=1UL+i; p<=2UL+i; p++ ) {
      ulong n = p==2UL && i ? FD_VM_JITCODE_LAYOUT_RUNS_MIN : noted[ p-1UL ];
      fd_progcache_rec_t * a = rec_load( 0UL, p );
      FD_TEST( call_noted( env, a, n, PAY/n+1UL, 1U )==n && lookup_check( env->exec, a, p, 1UL ) );
      rec_unload( a );
    }
    env_delete( env );
    fd_vm_jitcode_store_close( store[ i ] );
  }

  for( ulong order=0UL; order<2UL; order++ ) {
    for( ulong i=0UL; i<2UL; i++ ) FD_TEST( (store[ i ]=fd_vm_jitcode_store_open( path[ i ], id, 1UL<<20 )) );
    env_new_with( env, 1024UL, FD_VM_JITCODE_POLICY_TIERED, store[ order ], &g_profiler );
    FD_TEST( fd_vm_jitcode_svc_init( svc2, env->code, env->ctl, g_pc, &g_profiler, store[ order^1UL ] ) );
    ulong first = fd_vm_jitcode_svc_preload( env->svc );
    ulong then  = fd_vm_jitcode_svc_preload( svc2 );
    FD_TEST( first==2UL && then==( order ? 1UL : 2UL ) ); /* order 0 replaces 2 and adds 3 */
    FD_TEST( env->svc->code->stats.entry_cnt==3UL );
    ulong c0 = g_compile_cnt;
    for( ulong p=1UL; p<=3UL; p++ ) {
      fd_progcache_rec_t * a = rec_load( 0UL, p );
      FD_TEST( !lookup_check( env->exec, a, p, 1UL ) );
      serve_all( p&1UL ? env->svc : svc2 );
      FD_TEST( lookup_check( env->exec, a, p, 1UL )==FD_VM_JITCODE_TIER_QUICK );
      FD_TEST( env->svc->ctl->heat[ a->native & ( FD_VM_JITCODE_ENTRY_MAX-1UL ) ].settled==( p<3UL ) );
      rec_unload( a );
    }
    FD_TEST( g_compile_cnt==c0 );
    fd_vm_jitcode_svc_fini( svc2 );
    env_delete( env );

    /* A region without room for it keeps a quarter free */
    env_new( env, 4UL, FD_VM_JITCODE_POLICY_TIERED, store[ 0 ] );
    fd_vm_jitcode_svc_preload( env->svc );
    FD_TEST( env->svc->code->page_used<=3UL && !env->svc->code->stats.evictions );
    env_delete( env );
    for( ulong i=0UL; i<2UL; i++ ) fd_vm_jitcode_store_close( store[ i ] );
  }
  FD_TEST( !unlink( path[ 0 ] ) && !unlink( path[ 1 ] ) && !rmdir( dir ) );
}

/* Compare the word filter with a line-by-line set difference.
   Include bit 63, word boundaries, a full prefix and empty ranges. */
static void
test_kind_lines( void ) {
  static fd_vm_jitspec_t spec;
  ulong const bounds[] = { 0UL, 1UL, 63UL, 64UL, 65UL, 127UL, 255UL, 4095UL, 4096UL };
  ulong const n = sizeof(bounds)/sizeof(bounds[0]);
  for( ulong i=0UL; i<64UL; i++ ) {
    ulong lines = i&1UL ? ULONG_MAX : 0xa50f0ff0a50f0ff1UL;
    spec.kind_lines[ i ] = lines;
    for( ulong p=0UL; p<n; p++ ) for( ulong l=0UL; l<n; l++ ) for( ulong h=0UL; h<n; h++ ) {
      ulong want = lines;
      for( ulong j=0UL; j<64UL; j++ ) {
        ulong line = 64UL*i+j;
        if( line<bounds[p] || (line>=bounds[l] && line<bounds[h]) ) want &= ~(1UL<<j);
      }
      FD_TEST( fd_vm_jitspec_kind_lines( &spec, i, 64UL*bounds[p], 64UL*bounds[l], 64UL*bounds[h] )==want );
    }
    FD_TEST( fd_vm_jitspec_kind_lines( &spec, i, 0UL, ULONG_MAX & ~63UL, 0UL )==lines );
  }
}

/* Programs that do not pay for a compile are compiled once somebody asks
   for all that wait, after those that do, and not before that. */
static void
test_prewarm_waiting( void ) {
  env_t env[1]; env_new_with( env, 1024UL, FD_VM_JITCODE_POLICY_FULL, NULL, &g_profiler );
  fd_vm_jitcode_ctl_t * ctl = env->svc->ctl;

  fd_progcache_rec_t * a = rec_load( 0UL, 601UL );
  fd_progcache_rec_t * b = rec_load( 1UL, 602UL );
  fd_progcache_rec_t * c = rec_load( 2UL, 603UL );

  /* a and b stay below PAY; c reaches PAY.  Without prewarm_waiting,
     only c is compiled (adaptive mainnet policy intact). */
  FD_TEST( call_noted( env, a, 2UL, 1UL, 1U )==2UL );
  FD_TEST( call_noted( env, b, FD_VM_JITCODE_LAYOUT_RUNS_MIN, 1UL, 2U )==FD_VM_JITCODE_LAYOUT_RUNS_MIN );
  FD_TEST( !lookup_check( env->exec, c, 603UL, PAY ) );
  ulong c0 = g_compile_cnt;
  FD_TEST( serve_all( env->svc )==1UL && g_compile_cnt==c0+1UL );
  FD_TEST( g_last==603UL && lookup_check( env->exec, c, 603UL, 1UL )==FD_VM_JITCODE_TIER_FULL );
  FD_TEST( !lookup_check( env->exec, a, 601UL, 0UL ) && !lookup_check( env->exec, b, 602UL, 0UL ) );
  FD_TEST( ctl->want_cnt==2U );

  /* Add a hot program d alongside waiting cold programs a and b, then
     mark all waiting programs as prewarmed.  Hot d must still compile
     first, followed by a and b with their noted block layouts. */
  fd_progcache_rec_t * d = rec_load( 3UL, 604UL );
  FD_TEST( !lookup_check( env->exec, d, 604UL, PAY ) );
  FD_TEST( fd_vm_jitcode_prewarm_waiting( ctl )==3UL );
  FD_TEST( !fd_vm_jitcode_prewarm_waiting( ctl ) ); /* idempotent */

  /* First poll checks store for NEED_NEW d (look-only), second compiles d */
  FD_TEST( fd_vm_jitcode_svc_poll( env->svc )==1 && g_compile_cnt==c0+1UL );
  FD_TEST( fd_vm_jitcode_svc_poll( env->svc )==1 && g_compile_cnt==c0+2UL && g_last==604UL );
  /* Remaining two polls compile cold a and b */
  FD_TEST( serve_all( env->svc )==2UL && g_compile_cnt==c0+4UL && !ctl->want_cnt );
  FD_TEST( lookup_check( env->exec, a, 601UL, 1UL )==FD_VM_JITCODE_TIER_FULL );
  FD_TEST( lookup_check( env->exec, b, 602UL, 1UL )==FD_VM_JITCODE_TIER_FULL );
  FD_TEST( lookup_check( env->exec, d, 604UL, 1UL )==FD_VM_JITCODE_TIER_FULL );
  FD_TEST( env->svc->code->stats.full_compiles==4UL );
  FD_TEST( env->svc->code->stats.laid_first==2UL );
  FD_TEST( !ctl->heat[ a->native & ( FD_VM_JITCODE_ENTRY_MAX-1UL ) ].settled );
  FD_TEST(  ctl->heat[ b->native & ( FD_VM_JITCODE_ENTRY_MAX-1UL ) ].settled );
  FD_TEST( !fd_vm_jitcode_prewarm_waiting( ctl ) );

  /* Asking wakes compilers that had nothing to do */
  fd_progcache_rec_t * e = rec_load( 4UL, 605UL );
  FD_TEST( !lookup_check( env->exec, e, 605UL, 1UL ) );
  FD_TEST( !serve_all( env->svc ) && fd_vm_jitcode_svc_idle( env->svc ) );
  FD_TEST( fd_vm_jitcode_prewarm_waiting( ctl )==1UL && !fd_vm_jitcode_svc_idle( env->svc ) );
  FD_TEST( serve_all( env->svc )==1UL && g_last==605UL && !ctl->want_cnt );

  /* The place of one that was asked for is as good as new for the next */
  fd_progcache_rec_t * f = rec_load( 5UL, 606UL );
  FD_TEST( !lookup_check( env->exec, f, 606UL, 1UL ) );
  FD_TEST( !serve_all( env->svc ) && ctl->want_cnt==1U );

  rec_unload( a ); rec_unload( b ); rec_unload( c ); rec_unload( d ); rec_unload( e ); rec_unload( f );
  env_delete( env );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_kind_lines();
  long race_ms = fd_env_strip_cmdline_long( &argc, &argv, "--race-ms", NULL, 3000L );

  g_data = mmap( NULL, ( PROG_MAX+1UL )*VAL_SZ, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0L );
  FD_TEST( g_data!=MAP_FAILED );
  g_pc->rec.ele   = aligned_alloc( alignof(fd_progcache_rec_t), PROG_MAX*sizeof(fd_progcache_rec_t) );
  g_pc->rec.max   = PROG_MAX;
  g_pc->data_base = g_data;
  FD_TEST( g_pc->rec.ele );
  memset( g_pc->rec.ele, 0, PROG_MAX*sizeof(fd_progcache_rec_t) );
  for( ulong i=0UL; i<PROG_MAX; i++ ) atomic_store_explicit( &g_pc->rec.ele[ i ].lock.value, FD_RWLOCK_WRITE_LOCK, memory_order_relaxed );

  FD_TEST( !fd_vm_jitcode_footprint( 0UL ) );
  test_spec_admission();
  test_life_of_a_program();
  test_other_rodata();
  test_recycled_record();
  test_order();
  test_places_full();
  test_store();
  test_store_growth();
  test_store_full();
  test_preload();
  test_layout();
  test_bimodal_layout();
  test_late_compile_heavy_calls();
  test_prices();
  test_runs_overwritten();
  test_run_long();
  test_prewarm_waiting();
  test_race( race_ms*1000000L );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
