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

static fd_progcache_join_t g_pc[1];
static uchar *             g_data;
static ulong               g_compile_cnt;
static ulong               g_order_cnt;  /* order the last compile was given */
static uint                g_order[ 8 ];
static int                 g_reject;     /* compiler refuses everything */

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
  g_order_cnt = prog->order_cnt;
  for( ulong i=0UL; i<fd_ulong_min( g_order_cnt, 8UL ); i++ ) g_order[ i ] = prog->order[ i ];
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
typedef struct { uint runs, kind, cnt, start[ 8 ]; } fake_profile_t;

static void * fake_profile_new ( void )     { return calloc( 1UL, sizeof(fake_profile_t) ); }
static void   fake_profile_free( void * p ) { free( p ); }
static uint   fake_profile_runs( void const * p ) { return ((fake_profile_t const *)p)->runs; }

static int
fake_profile_add_run( void * _p, uint kind, uint const * start, uint cnt ) {
  fake_profile_t * p = _p;
  FD_TEST( cnt<=8U );
  p->runs++;
  p->kind = kind;
  p->cnt  = cnt;
  memcpy( p->start, start, cnt*sizeof(uint) );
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
  void * p = fake_profile_new();
  return p ? memcpy( p, in, sizeof(fake_profile_t) ) : NULL;
}

static fd_vm_jitcode_compiler_t g_profiler = {
  .compile = fake_compile, .free = fake_free,
  .profile_new   = fake_profile_new,   .profile_free  = fake_profile_free,  .profile_add_run = fake_profile_add_run,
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

/* Looks rec up.  Returns the tier whose code it was sent to, 0 if none.
   Checks every byte. */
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
    fd_vm_jitcode_ran( exec, rec, rec_idx, 7U, idx, cu );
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

static void
test_life_of_a_program( void ) {
  env_t env[1]; env_new( env, 1024UL, FD_VM_JITCODE_POLICY_TIERED, NULL );
  fd_vm_jitcode_stats_t const * st = &env->svc->code->stats;
  fd_progcache_rec_t * a = rec_load( 0UL, 100UL );

  g_compile_cnt = 0UL;
  FD_TEST( !fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( !lookup_check( env->exec, a, 100UL, 1UL ) );
  FD_TEST( !lookup_check( env->exec, a, 100UL, 1UL ) ); /* still one request */
  FD_TEST(  fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( !fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( g_compile_cnt==1UL && st->quick_compiles==1UL );

  /* Quick until it has run 64 times, then promoted once */
  for( ulong i=0UL; i<64UL; i++ ) FD_TEST( lookup_check( env->exec, a, 100UL, 1UL )==FD_VM_JITCODE_TIER_QUICK );
  FD_TEST(  fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( !fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( lookup_check( env->exec, a, 100UL, 1UL )==FD_VM_JITCODE_TIER_FULL );
  FD_TEST( st->full_compiles==1UL && st->entry_cnt==1UL );
  FD_TEST( env->svc->code->page_used==( 8UL*pattern_words( pattern( 100UL, FD_VM_JITCODE_TIER_FULL ) )+4095UL )/4096UL ); /* Quick pages returned */

  /* The same bytecode in another record needs no compile */
  fd_progcache_rec_t * b = rec_load( 1UL, 100UL );
  FD_TEST( !lookup_check( env->exec, b, 100UL, 1UL ) );
  FD_TEST(  fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( lookup_check( env->exec, b, 100UL, 1UL )==FD_VM_JITCODE_TIER_FULL );
  FD_TEST( g_compile_cnt==2UL && st->shared_hits==1UL );

  /* By compute units instead of calls */
  fd_progcache_rec_t * c = rec_load( 2UL, 101UL );
  FD_TEST( !lookup_check( env->exec, c, 101UL, 0UL ) );
  FD_TEST( fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( lookup_check( env->exec, c, 101UL, 3000000UL )==FD_VM_JITCODE_TIER_QUICK );
  FD_TEST( fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( lookup_check( env->exec, c, 101UL, 0UL )==FD_VM_JITCODE_TIER_FULL );

  /* Code compiled for one set of syscalls is not used for another */
  ulong idx;
  fd_vm_jitcode_enter( env->exec );
  FD_TEST( !fd_vm_jitcode_lookup( env->exec, c, 2UL, 8U, &idx ) );
  fd_vm_jitcode_leave( env->exec );

  rec_unload( a ); rec_unload( b ); rec_unload( c );
  env_delete( env );
}

static void
test_recycled_record( void ) {
  env_t env[1]; env_new( env, 1024UL, FD_VM_JITCODE_POLICY_QUICK, NULL );

  /* The record is given to another program while a request is queued: the
     old request must not give the new program the old one's code. */
  fd_progcache_rec_t * a = rec_load( 0UL, 200UL );
  FD_TEST( !lookup_check( env->exec, a, 200UL, 1UL ) );
  rec_unload( a );
  FD_TEST( fd_vm_jitcode_svc_poll( env->svc ) ); /* record free: dropped, does not hang on its lock */
  FD_TEST( !env->svc->code->stats.quick_compiles );

  a = rec_load( 0UL, 200UL );
  FD_TEST( !lookup_check( env->exec, a, 200UL, 1UL ) );
  rec_unload( a );
  a = rec_load( 0UL, 201UL );
  FD_TEST( fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( !env->svc->code->stats.quick_compiles );
  FD_TEST( !lookup_check( env->exec, a, 201UL, 1UL ) );
  FD_TEST( fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( lookup_check( env->exec, a, 201UL, 1UL )==FD_VM_JITCODE_TIER_QUICK );
  for( ulong i=0UL; i<200UL; i++ ) lookup_check( env->exec, a, 201UL, 1UL );
  FD_TEST( !fd_vm_jitcode_svc_poll( env->svc ) ); /* this policy never promotes */
  rec_unload( a );

  /* Refused once, never asked again */
  a = rec_load( 0UL, 202UL );
  g_reject = 1; g_compile_cnt = 0UL;
  FD_TEST( !lookup_check( env->exec, a, 202UL, 1UL ) );
  FD_TEST(  fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( !lookup_check( env->exec, a, 202UL, 1UL ) );
  FD_TEST( !fd_vm_jitcode_svc_poll( env->svc ) && g_compile_cnt==1UL );
  g_reject = 0;
  rec_unload( a );
  env_delete( env );
}

static void
test_queue_full( void ) {
  env_t env[1]; env_new( env, 4096UL, FD_VM_JITCODE_POLICY_QUICK, NULL );
  fd_progcache_rec_t * a = rec_load( 0UL, 300UL );
  /* Fill the ring by asking for the same record again and again */
  for( ulong i=0UL; i<FD_VM_JITCODE_RING_DEPTH; i++ ) {
    a->native = 0U;
    FD_TEST( !lookup_check( env->exec, a, 300UL, 1UL ) );
    FD_TEST( a->native );
  }
  a->native = 0U;
  FD_TEST( !lookup_check( env->exec, a, 300UL, 1UL ) );
  FD_TEST( !a->native && env->svc->ctl->drop_cnt==1UL ); /* dropped, may ask again */
  while( fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( !env->svc->code->stats.quick_compiles );
  FD_TEST( !lookup_check( env->exec, a, 300UL, 1UL ) );
  FD_TEST( fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( lookup_check( env->exec, a, 300UL, 1UL ) );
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
    native += !!lookup_check( exec, &g_pc->rec.ele[ i ], g_race_id[ i ], 10000UL );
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

static void
test_race( long dur_ns ) {
  env_new( g_race, 176UL, FD_VM_JITCODE_POLICY_TIERED, NULL );
  fd_vm_jitcode_svc_t svc2[1];
  FD_TEST( fd_vm_jitcode_svc_init( svc2, g_race->code, g_race->ctl, g_pc, &g_compiler, NULL ) );
  for( ulong i=0UL; i<RACE_REC; i++ ) {
    g_race_id[ i ] = 1000UL+i;
    rec_load( i, g_race_id[ i ] );
    pthread_rwlock_init( &g_race_lock[ i ], NULL );
  }
  pthread_t r[ 6 ], c[ 2 ];
  for( ulong i=0UL; i<6UL; i++ ) FD_TEST( !pthread_create( &r[ i ], NULL, race_reader, (void *)( i+1UL ) ) );
  FD_TEST( !pthread_create( &c[ 0 ], NULL, race_compiler, g_race->svc ) );
  FD_TEST( !pthread_create( &c[ 1 ], NULL, race_compiler, svc2 ) );
  /* On a busy machine it takes longer until all of what is asked for below
     has happened */
  fd_vm_jitcode_stats_t const * st = &svc2->code->stats;
  for( ulong i=0UL; i<20UL; i++ ) {
    fd_log_sleep( dur_ns );
    if( FD_LIKELY( FD_VOLATILE_CONST( st->full_compiles ) && FD_VOLATILE_CONST( st->evictions )>100UL && FD_VOLATILE_CONST( st->stale_requests ) ) ) break;
  }
  __atomic_store_n( &g_race_stop, 1, __ATOMIC_RELAXED );
  for( ulong i=0UL; i<6UL; i++ ) FD_TEST( !pthread_join( r[ i ], NULL ) );
  for( ulong i=0UL; i<2UL; i++ ) FD_TEST( !pthread_join( c[ i ], NULL ) );

  FD_LOG_NOTICE(( "race: %lu lookups, %lu native; %lu quick, %lu full, %lu evictions, %lu shared, %lu superseded",
                  g_race_total, g_race_native, st->quick_compiles, st->full_compiles, st->evictions, st->shared_hits, st->stale_requests ));
  /* It only says something if all of this happened */
  FD_TEST( g_race_native>10000UL && st->full_compiles && st->evictions>100UL && st->stale_requests );

  /* Every page is accounted for */
  ulong pages = 0UL, bytes = 0UL, cnt = 0UL;
  for( ulong i=0UL; i<FD_VM_JITCODE_ENTRY_MAX; i++ ) {
    fd_vm_jitcode_entry_t const * e = &svc2->code->entry[ i ];
    if( e->live ) { pages += e->page_cnt; bytes += e->code_sz; cnt++; }
  }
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
  g_compile_cnt = 0UL;
  FD_TEST( !lookup_check( env->exec, a, prog, 1UL ) );
  FD_TEST( fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( lookup_check( env->exec, a, prog, 1UL )==FD_VM_JITCODE_TIER_QUICK );
  rec_unload( a );
  env_delete( env );
  fd_vm_jitcode_store_close( store );
  return g_compile_cnt;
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

/* Calls the program in rec cnt times, passing on the blocks of those that
   are to be sampled.  Returns how many were. */
static ulong
call_sampled( env_t *              env,
              fd_progcache_rec_t * rec,
              ulong                cnt,
              uint                 kind ) {
  static fd_vm_jitcode_run_t run[1];
  ulong rec_idx = (ulong)( rec-g_pc->rec.ele ), sampled = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    ulong idx;
    fd_vm_jitcode_enter( env->exec );
    FD_TEST( fd_vm_jitcode_lookup( env->exec, rec, rec_idx, 7U, &idx ) );
    if( fd_vm_jitcode_sample( env->exec, idx ) ) {
      sampled++;
      run->kind = kind; run->cnt = 3U; run->start[ 0 ] = 9U; run->start[ 1 ] = 4U; run->start[ 2 ] = kind;
      fd_vm_jitcode_run_push( env->exec, rec, rec_idx, 7U, idx, run );
    }
    fd_vm_jitcode_leave( env->exec );
    while( fd_vm_jitcode_svc_poll( env->svc ) ) {}
  }
  return sampled;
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

  /* How large the file gets with one program and its first layout */
  struct stat st[ 1 ];
  ulong max = 1UL<<24, refused = 0UL;
  for( ulong round=0UL; round<2UL; round++ ) {
    unlink( path );
    fd_vm_jitcode_store_t * store = fd_vm_jitcode_store_open( path, id, max );
    FD_TEST( store );
    env_t env[1]; env_new_with( env, 64UL, FD_VM_JITCODE_POLICY_FULL, store, &g_profiler );
    fd_progcache_rec_t * rec = rec_load( 5UL, 77UL );
    FD_TEST( !lookup_check( env->exec, rec, 77UL, 1UL ) && fd_vm_jitcode_svc_poll( env->svc ) );
    call_sampled( env, rec, often*FD_VM_JITCODE_LAYOUT_RUNS_0, 1U );
    rec_unload( rec );
    if( round ) { /* no room for this one */
      rec = rec_load( 5UL, 78UL );
      FD_TEST( !lookup_check( env->exec, rec, 78UL, 1UL ) && fd_vm_jitcode_svc_poll( env->svc ) );
      FD_TEST( lookup_check( env->exec, rec, 78UL, 1UL )==FD_VM_JITCODE_TIER_FULL ); /* it runs all the same */
      rec_unload( rec );
    }
    refused = ((fd_vm_jitcode_t *)env->code)->stats.store_refused;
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
  FD_TEST( !lookup_check( env->exec, rec, 78UL, 1UL ) && fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( !((fd_vm_jitcode_t *)env->code)->stats.store_refused && fd_vm_jitcode_store_cnt( store )==3UL );
  rec_unload( rec );
  env_delete( env );
  fd_vm_jitcode_store_close( store );
  FD_TEST( !unlink( path ) && !rmdir( dir ) ); /* and no other file is left */
}

/* A program is compiled again once enough of its calls were seen, with
   their blocks first, and the blocks outlive the compiler. */
static void
test_layout( void ) {
  char dir[] = "/tmp/test_vm_jitcode.XXXXXX";
  FD_TEST( mkdtemp( dir ) );
  char path[ 64 ];
  FD_TEST( fd_cstr_printf_check( path, sizeof(path), NULL, "%s/store", dir ) );
  uchar id1[ 32 ] = { 1 }, id2[ 32 ] = { 2 };
  ulong const often = FD_VM_JITCODE_SAMPLE_DEFAULT, rare = FD_VM_JITCODE_SAMPLE_RARE*often, runs0 = FD_VM_JITCODE_LAYOUT_RUNS_0, runs1 = FD_VM_JITCODE_LAYOUT_RUNS_1;

  /* Without profiles nothing is sampled */
  env_t env[1];
  env_new( env, 64UL, FD_VM_JITCODE_POLICY_FULL, NULL );
  fd_progcache_rec_t * rec = rec_load( 5UL, 77UL );
  FD_TEST( !lookup_check( env->exec, rec, 77UL, 1UL ) && fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( call_sampled( env, rec, 100UL, 1U )==0UL );
  rec_unload( rec );
  env_delete( env );

  fd_vm_jitcode_store_t * store = fd_vm_jitcode_store_open( path, id1, 1UL<<24 );
  FD_TEST( store );
  env_new_with( env, 64UL, FD_VM_JITCODE_POLICY_FULL, store, &g_profiler );
  rec = rec_load( 5UL, 77UL );
  ulong c0 = g_compile_cnt;
  FD_TEST( !lookup_check( env->exec, rec, 77UL, 1UL ) && fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( g_compile_cnt==c0+1UL && g_order_cnt==0UL );
  /* one short of a layout, then the layout, then the rare rate */
  FD_TEST( call_sampled( env, rec, often*( runs0-1UL ), 1U )==runs0-1UL && g_compile_cnt==c0+1UL );
  FD_TEST( call_sampled( env, rec, 1UL, 2U )==1UL && g_compile_cnt==c0+2UL );
  FD_TEST( g_order_cnt==3UL && g_order[ 0 ]==9U && g_order[ 1 ]==4U && g_order[ 2 ]==2U );
  FD_TEST( ((fd_vm_jitcode_t *)env->code)->stats.layouts==1UL );
  FD_TEST( lookup_check( env->exec, rec, 77UL, 1UL )==FD_VM_JITCODE_TIER_FULL );
  ulong sampled = call_sampled( env, rec, 4UL*rare, 2U );
  FD_TEST( sampled>=3UL && sampled<=5UL && g_compile_cnt==c0+2UL );
  /* the second layout is the last */
  call_sampled( env, rec, rare*( runs1-runs0 ), 3U );
  FD_TEST( g_compile_cnt==c0+3UL && g_order[ 2 ]==3U );
  FD_TEST( call_sampled( env, rec, 4UL*rare, 4U )==0UL );
  /* another program in the same record starts from nothing */
  rec_unload( rec );
  rec = rec_load( 5UL, 78UL );
  FD_TEST( !lookup_check( env->exec, rec, 78UL, 1UL ) && fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( g_compile_cnt==c0+4UL && g_order_cnt==0UL && call_sampled( env, rec, often, 1U )==1UL );
  rec_unload( rec );
  env_delete( env );
  /* code; the profile after 4, 8 and 16 runs; code and profile after 32;
     the profile after 64; code and profile after 128; the other program */
  FD_TEST( fd_vm_jitcode_store_cnt( store )==10UL );
  fd_vm_jitcode_store_close( store );
  struct stat before; FD_TEST( !stat( path, &before ) );

  /* A restart keeps the last code and profile of the first program and
     the code of the second.  It finds the laid out code and samples no
     more, whether it is placed at the start or asked for */
  for( int preload=0; preload<2; preload++ ) {
    store = fd_vm_jitcode_store_open( path, id1, 1UL<<24 );
    FD_TEST( store && fd_vm_jitcode_store_cnt( store )==3UL );
    struct stat after; FD_TEST( !stat( path, &after ) && after.st_size<before.st_size && !( after.st_mode & 077 ) );
    env_new_with( env, 64UL, FD_VM_JITCODE_POLICY_FULL, store, &g_profiler );
    if( preload ) FD_TEST( fd_vm_jitcode_svc_preload( env->svc )==2UL );
    rec = rec_load( 5UL, 77UL );
    FD_TEST( !lookup_check( env->exec, rec, 77UL, 1UL ) && fd_vm_jitcode_svc_poll( env->svc ) );
    FD_TEST( g_compile_cnt==c0+4UL && call_sampled( env, rec, 2UL*rare, 1U )==0UL );
    rec_unload( rec );
    env_delete( env );
    fd_vm_jitcode_store_close( store );
  }

  /* Another compiler starts from the profile, not from the code */
  store = fd_vm_jitcode_store_open( path, id2, 1UL<<24 );
  FD_TEST( store && fd_vm_jitcode_store_cnt( store )==1UL );
  env_new_with( env, 64UL, FD_VM_JITCODE_POLICY_FULL, store, &g_profiler );
  rec = rec_load( 5UL, 77UL );
  g_order_cnt = 0UL;
  FD_TEST( !lookup_check( env->exec, rec, 77UL, 1UL ) && fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( g_compile_cnt==c0+5UL && g_order_cnt==3UL && g_order[ 2 ]==3U && call_sampled( env, rec, 2UL*rare, 1U )==0UL );
  rec_unload( rec );

  /* What was learned about a program that did not get to a layout is not
     lost: the next start compiles it by that instead of taking the code. */
  rec = rec_load( 5UL, 79UL );
  FD_TEST( !lookup_check( env->exec, rec, 79UL, 1UL ) && fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( g_order_cnt==0UL && call_sampled( env, rec, 5UL*often, 6U )==5UL && g_compile_cnt==c0+6UL );
  rec_unload( rec );
  env_delete( env );
  fd_vm_jitcode_store_close( store );
  for( int preload=0; preload<2; preload++ ) {
    store = fd_vm_jitcode_store_open( path, id2, 1UL<<24 );
    env_new_with( env, 64UL, FD_VM_JITCODE_POLICY_FULL, store, &g_profiler );
    if( preload ) FD_TEST( fd_vm_jitcode_svc_preload( env->svc )==2UL );
    rec = rec_load( 5UL, 79UL );
    FD_TEST( !lookup_check( env->exec, rec, 79UL, 1UL ) && fd_vm_jitcode_svc_poll( env->svc ) );
    FD_TEST( g_compile_cnt==c0+7UL && g_order_cnt==3UL && g_order[ 2 ]==6U ); /* once, then it is in the store */
    rec_unload( rec );
    env_delete( env );
    fd_vm_jitcode_store_close( store );
  }

  /* Sampling can be off */
  env_new_with( env, 64UL, FD_VM_JITCODE_POLICY_FULL, NULL, &g_profiler );
  ((fd_vm_jitcode_ctl_t *)env->ctl)->sample = 0U;
  rec = rec_load( 5UL, 80UL );
  FD_TEST( !lookup_check( env->exec, rec, 80UL, 1UL ) && fd_vm_jitcode_svc_poll( env->svc ) );
  FD_TEST( call_sampled( env, rec, 4UL*often, 1U )==0UL );
  rec_unload( rec );
  env_delete( env );
  FD_TEST( !unlink( path ) && !rmdir( dir ) );
}

/* Two compilers with a store each.  After a restart the region holds
   what either compiled, in the best tier either has, whichever of them a
   request goes to. */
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

  /* 1 Quick and Full by the first, 2 Quick by the first and Full by the
     second, 3 Quick by the second */
  env_t env[1]; env_new( env, 1024UL, FD_VM_JITCODE_POLICY_TIERED, store[ 0 ] );
  fd_vm_jitcode_svc_t svc2[1];
  FD_TEST( fd_vm_jitcode_svc_init( svc2, env->code, env->ctl, g_pc, &g_compiler, store[ 1 ] ) );
  FD_TEST( !fd_vm_jitcode_svc_preload( env->svc ) );
  for( ulong p=1UL; p<=3UL; p++ ) {
    fd_progcache_rec_t * a = rec_load( 0UL, p );
    FD_TEST( !lookup_check( env->exec, a, p, 1UL ) );
    FD_TEST( fd_vm_jitcode_svc_poll( p<3UL ? env->svc : svc2 ) );
    FD_TEST( lookup_check( env->exec, a, p, p<3UL ? 100000000UL : 1UL )==FD_VM_JITCODE_TIER_QUICK );
    if( p<3UL ) {
      FD_TEST( fd_vm_jitcode_svc_poll( p==1UL ? env->svc : svc2 ) );
      FD_TEST( lookup_check( env->exec, a, p, 1UL )==FD_VM_JITCODE_TIER_FULL );
    }
    rec_unload( a );
  }
  fd_vm_jitcode_svc_fini( svc2 );
  env_delete( env );
  for( ulong i=0UL; i<2UL; i++ ) fd_vm_jitcode_store_close( store[ i ] );

  for( ulong order=0UL; order<2UL; order++ ) {
    for( ulong i=0UL; i<2UL; i++ ) FD_TEST( (store[ i ]=fd_vm_jitcode_store_open( path[ i ], id, 1UL<<20 )) );
    env_new( env, 1024UL, FD_VM_JITCODE_POLICY_TIERED, store[ order ] );
    FD_TEST( fd_vm_jitcode_svc_init( svc2, env->code, env->ctl, g_pc, &g_compiler, store[ order^1UL ] ) );
    ulong first = fd_vm_jitcode_svc_preload( env->svc );
    ulong then  = fd_vm_jitcode_svc_preload( svc2 );
    FD_TEST( first==2UL && then==( order ? 1UL : 2UL ) ); /* order 0 upgrades 2 and adds 3 */
    FD_TEST( env->svc->code->stats.entry_cnt==3UL );
    g_compile_cnt = 0UL;
    for( ulong p=1UL; p<=3UL; p++ ) {
      fd_progcache_rec_t * a = rec_load( 0UL, p );
      FD_TEST( !lookup_check( env->exec, a, p, 1UL ) );
      FD_TEST( fd_vm_jitcode_svc_poll( p&1UL ? env->svc : svc2 ) );
      FD_TEST( lookup_check( env->exec, a, p, 1UL )==( p<3UL ? FD_VM_JITCODE_TIER_FULL : FD_VM_JITCODE_TIER_QUICK ) );
      rec_unload( a );
    }
    FD_TEST( !g_compile_cnt );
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

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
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
  test_life_of_a_program();
  test_recycled_record();
  test_queue_full();
  test_store();
  test_store_full();
  test_preload();
  test_layout();
  test_race( race_ms*1000000L );

  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
