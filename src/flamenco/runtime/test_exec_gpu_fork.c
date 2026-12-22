#define _GNU_SOURCE
#include "fd_exec_gpu.h"
#include "tests/fd_mp_harness.h"

/* Two competing blocks for slot 100 are executed by several processes at
   once.  Their LtHashes and bank hashes, folded from the shared journals,
   must equal those of a single process that hashes every write. */

static int g_region_fd = -1;
static ulong g_region_sz;

static fd_fork_journal_region_t *
region_map( void ) {
  void * mem = mmap( NULL, g_region_sz, PROT_READ|PROT_WRITE, MAP_SHARED, g_region_fd, 0 );
  FD_TEST( mem!=MAP_FAILED );
  return fd_fork_journal_join( mem );
}

/* An execution tile maps the region on its own, at another address */

static void
worker_attach( ulong worker ) {
  (void)worker;
  fd_exec_gpu_journal_attach( region_map() );
}

/* What went wrong before: one process records where nobody will look */

static void
worker_private( ulong worker ) {
  if( worker ) { worker_attach( worker ); return; }
  fd_fork_journal_region_t * shared = region_map();
  fd_fork_journal_region_t * priv   = mmap( NULL, g_region_sz, PROT_READ|PROT_WRITE, MAP_PRIVATE, g_region_fd, 0 );
  FD_TEST( priv!=MAP_FAILED );
  FD_TEST( shared->active );
  fd_exec_gpu_journal_attach( priv );
}

#define MODE_ATTACH   (0) /* attached region, CPU fold */
#define MODE_OVERFLOW (1) /* attached region with hardly any room for account data */
#define MODE_PRIVATE  (2) /* negative control */
#define MODE_GPU      (3) /* default region, inherited by fork, GPU fold */

static void
run( fd_svm_mini_t * mini,
     int             mode ) {
  if( mode!=MODE_GPU ) {
    ulong arena = mode==MODE_OVERFLOW ? 64UL<<10 : 64UL<<20;
    g_region_sz = fd_fork_journal_footprint( 4UL, 4096UL, arena );
    g_region_fd = memfd_create( "journal", 0U );
    FD_TEST( g_region_fd>=0 && !ftruncate( g_region_fd, (long)g_region_sz ) );
    void * mem = mmap( NULL, g_region_sz, PROT_READ|PROT_WRITE, MAP_SHARED, g_region_fd, 0 );
    FD_TEST( mem!=MAP_FAILED && fd_fork_journal_new( mem, 4UL, 4096UL, arena ) );
    munmap( mem, g_region_sz );
  }

  if( mode==MODE_GPU ) fd_exec_gpu_set_enabled( 0 ); /* not for the parent block */
  fd_exec_gpu_stats_t s0, s1;
  fd_exec_gpu_get_stats( &s0 );
  ulong parent = mp_parent( mini );
  if( mode==MODE_GPU ) { fd_exec_gpu_set_enabled( 1 ); fd_exec_gpu_set_lthash_gpu_min_accts( 0UL ); }
  else                 fd_exec_gpu_journal_attach( region_map() );

  ulong       idx [2] = { fd_svm_mini_attach_child( mini, parent, 100UL ), fd_svm_mini_attach_child( mini, parent, 100UL ) };
  fd_bank_t * bank[2] = { fd_svm_mini_bank( mini, idx[0] ), fd_svm_mini_bank( mini, idx[1] ) };
  for( ulong b=0UL; b<2UL; b++ ) FD_TEST( fd_exec_gpu_lthash_active( bank[ b ] ) && bank[ b ]->lthash_mode==FD_BANK_LTHASH_MODE_OOB_SKIP );

  mp_execute( mini, bank, mode==MODE_GPU ? NULL : mode==MODE_PRIVATE ? worker_private : worker_attach );

  fd_svm_mini_freeze( mini, idx[1] );
  FD_TEST( !fd_exec_gpu_lthash_active( bank[1] ) && fd_exec_gpu_lthash_active( bank[0] ) );
  fd_svm_mini_freeze( mini, idx[0] );
  FD_TEST( !fd_exec_gpu_lthash_active( bank[0] ) );
  fd_exec_gpu_get_stats( &s1 );

  if( mode==MODE_GPU ) fd_exec_gpu_set_enabled( 0 );
  else                 fd_exec_gpu_journal_attach( NULL );

  fd_bank_t * ref[2] = { mp_reference( mini, parent, 100UL, 0UL ), mp_reference( mini, parent, 100UL, 1UL ) };
  int same0 = mp_same_hash( bank[0], ref[0] );
  int same1 = mp_same_hash( bank[1], ref[1] );
  FD_LOG_NOTICE(( "mode %d: fork a %s, fork b %s (accounts %lu, writes %lu, unchanged %lu, hashed on gpu %lu cpu %lu)", mode,
                  same0 ? "ok" : "differs", same1 ? "ok" : "differs",
                  s1.lthash_unique_accts-s0.lthash_unique_accts, s1.lthash_write_touches-s0.lthash_write_touches,
                  s1.lthash_cancelled_accts-s0.lthash_cancelled_accts, s1.lthash_gpu_items-s0.lthash_gpu_items, s1.lthash_cpu_items-s0.lthash_cpu_items ));
  FD_TEST( same0==( mode!=MODE_PRIVATE ) && same1==( mode!=MODE_PRIVATE ) );
  FD_TEST( !mp_same_hash( bank[0], bank[1] ) );
  FD_TEST( s1.lthash_slots-s0.lthash_slots==2UL && s1.lthash_cancelled_accts>s0.lthash_cancelled_accts );
  if( mode!=MODE_PRIVATE ) {
    FD_TEST( s1.lthash_unique_accts-s0.lthash_unique_accts>=2UL*(MP_ACCTS-MP_ACCTS/50UL) );
    FD_TEST( s1.lthash_write_touches-s0.lthash_write_touches>2UL*(s1.lthash_unique_accts-s0.lthash_unique_accts) );
  }
  ulong gpu = s1.lthash_gpu_items-s0.lthash_gpu_items, cpu = s1.lthash_cpu_items-s0.lthash_cpu_items;
  FD_TEST( mode==MODE_GPU ? gpu && !cpu : cpu && !gpu );

  if( g_region_fd>=0 ) { close( g_region_fd ); g_region_fd = -1; }
}

int
main( int     argc,
      char ** argv ) {
  /* The device is opened by the parent, before it forks */
  int want_gpu = getenv( "EMBERDANCER_GPU" ) && atoi( getenv( "EMBERDANCER_GPU" ) );
  if( !want_gpu ) unsetenv( "EMBERDANCER_GPU" );
  fd_svm_mini_t * mini = mp_boot( &argc, &argv );
  if( want_gpu ) {
    FD_TEST( fd_exec_gpu_is_enabled() );
    run( mini, MODE_GPU );
  } else {
    FD_TEST( !fd_exec_gpu_is_enabled() );
    run( mini, MODE_ATTACH   );
    run( mini, MODE_OVERFLOW );
    run( mini, MODE_PRIVATE  );
    run( mini, MODE_ATTACH   );
    FD_LOG_NOTICE(( "GPU fold not tested (EMBERDANCER_GPU=1 to test it)" ));
  }
  FD_LOG_NOTICE(( "pass" ));
  fd_svm_mini_destroy( mini );
  fd_halt();
  return 0;
}
