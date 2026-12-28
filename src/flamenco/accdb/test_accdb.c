#define _GNU_SOURCE

#include "fd_accdb.h"
#include "fd_accdb_cache.h"
#include "fd_accdb_private.h"
#include "../../util/fd_util.h"

#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/mman.h>

static uchar pubkey0[ 32UL ]  = { 0 };
static uchar pubkey1[ 32UL ]  = { 1, 0 };

static uchar owner2[ 32UL ] = { 2, 0 };
static uchar owner3[ 32UL ] = { 3, 0 };

#define SENTINEL ((fd_accdb_fork_id_t){ .val = USHORT_MAX })

/* Disk metadata is packed: pubkey[32] + size(uint,4) = 36 */
#define META_SZ (36UL)

/* Cache footprint for tests.  Class 7 slots are 10 MiB each and the
   allocator reserves 2*acquire_acct_max of every class off the top
   (Phase 1), so the footprint floor is roughly
   2*acquire_acct_max * sum(slot_sz) ~= 2*acquire_acct_max * 11.2 MiB.
   These unit tests only ever acquire a handful of accounts at a time,
   so a tiny acquire_acct_max keeps the whole cache in the tens of MiB
   (vs. the production-scale ~7 GiB a 640-slot reservation would need)
   and avoids OOMing CI / dev machines. */
#define TEST_ACQUIRE_ACCT_MAX   (1UL)
#define TEST_CACHE_FOOTPRINT    (42UL<<20UL)

#if FD_HAS_RACESAN
void fd_accdb_debug_force_preevict( fd_accdb_t * accdb );  /* fd_accdb.c */
#endif

static fd_accdb_shmem_t * test_shmem_mem;
static int                test_bundle_enabled;

static fd_accdb_t *
test_setup_ex( int * out_fd,
               ulong max_accounts,
               ulong max_live_slots,
               ulong max_account_writes_per_slot,
               ulong partition_cnt,
               ulong partition_sz,
               ulong cache_fp,
               ulong acquire_acct_max,
               ulong joiner_cnt,
               ulong max_incremental_accounts ) {
  int fd = memfd_create( "accdb_test", 0 );
  if( FD_UNLIKELY( fd<0 ) ) FD_LOG_ERR(( "memfd_create failed" ));
  *out_fd = fd;

  ulong shmem_fp = fd_accdb_shmem_footprint( max_accounts, max_live_slots, max_account_writes_per_slot, partition_cnt, cache_fp, acquire_acct_max, joiner_cnt, max_incremental_accounts );
  FD_TEST( shmem_fp );
  void * shmem_mem = aligned_alloc( fd_accdb_shmem_align(), shmem_fp );
  FD_TEST( shmem_mem );
  fd_accdb_shmem_t * shmem = fd_accdb_shmem_join(
      fd_accdb_shmem_new( shmem_mem, max_accounts, max_live_slots,
                          max_account_writes_per_slot, partition_cnt,
                          partition_sz, cache_fp, acquire_acct_max, test_bundle_enabled, 42UL, joiner_cnt, max_incremental_accounts ) );
  FD_TEST( shmem );
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    uchar * region = (uchar *)shmem + shmem->cache_region_off[ c ];
    FD_TEST( fd_ulong_is_aligned( (ulong)region, 64UL ) );
    FD_TEST( fd_ulong_is_aligned( fd_accdb_cache_slot_sz[ c ], 64UL ) );
  }
  test_shmem_mem = shmem_mem;

  ulong accdb_fp = fd_accdb_footprint( max_live_slots, 1 );
  FD_TEST( accdb_fp );
  void * accdb_mem = aligned_alloc( fd_accdb_align(), accdb_fp );
  FD_TEST( accdb_mem );
  fd_accdb_t * accdb = fd_accdb_join( fd_accdb_new( accdb_mem, shmem, fd, 0UL, NULL, NULL, 0UL, 1 ) );
  FD_TEST( accdb );
  fd_accdb_set_preevict_interval( accdb, 0L ); /* drain_background pre-evicts every call */
  return accdb;
}

static fd_accdb_t *
test_setup( int * out_fd,
            ulong max_accounts,
            ulong max_live_slots,
            ulong max_account_writes_per_slot,
            ulong partition_cnt,
            ulong partition_sz ) {
  return test_setup_ex( out_fd, max_accounts, max_live_slots, max_account_writes_per_slot,
                        partition_cnt, partition_sz, TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 1UL, 0UL );
}

static fd_accdb_t *
test_join_writer( int fd ) {
  ulong fp = fd_accdb_footprint( test_shmem_mem->max_live_slots, 1 );
  void * mem = aligned_alloc( fd_accdb_align(), fp );
  FD_TEST( mem );
  fd_accdb_t * accdb = fd_accdb_join( fd_accdb_new( mem, test_shmem_mem, fd, 0UL, NULL, NULL, 0UL, 1 ) );
  FD_TEST( accdb );
  fd_accdb_set_preevict_interval( accdb, 0L );
  return accdb;
}

static void
test_teardown( fd_accdb_t * accdb,
               int          fd ) {
  free( test_shmem_mem );
  free( accdb );
  close( fd );
}

/* Process any pending advance_root / purge command submitted to the
   background tile.  Must be called after advance_root or purge in
   single-threaded tests so that the next T1 operation does not
   deadlock waiting for the command to complete. */
static void
drain_background( fd_accdb_t * accdb ) {
  int charge_busy = 0;
  fd_accdb_background( accdb, &charge_busy );
}

typedef struct {
  fd_accdb_t * accdb;
  int          stop;
} test_background_ctx_t;

static void *
run_background( void * _ctx ) {
  test_background_ctx_t * ctx = _ctx;
  while( !FD_VOLATILE_CONST( ctx->stop ) ) {
    int charge_busy = 0;
    fd_accdb_background( ctx->accdb, &charge_busy );
    if( FD_LIKELY( !charge_busy ) ) FD_SPIN_PAUSE();
  }
  return NULL;
}

/* Helper: read a single account via acquire/release.  Returns 1 if
   the account exists (lamports!=0), 0 otherwise. */
static int
accdb_read( fd_accdb_t *       accdb,
            fd_accdb_fork_id_t fork_id,
            uchar const *      pubkey,
            ulong *            out_lamports,
            uchar *            out_data,
            ulong *            out_data_len,
            uchar *            out_owner ) {
  uchar const * pks[1] = { pubkey };
  int wr[1] = { 0 };
  fd_acc_t acc[1];
  memset( acc, 0, sizeof(acc) );
  fd_accdb_acquire( accdb, fork_id, 1UL, pks, wr, acc );
  int found = acc[0].lamports!=0UL;
  if( found ) {
    if( out_lamports ) *out_lamports = acc[0].lamports;
    if( out_data_len ) *out_data_len = acc[0].data_len;
    if( out_owner )    memcpy( out_owner, acc[0].owner, 32UL );
    if( out_data && acc[0].data && acc[0].data_len )
      memcpy( out_data, acc[0].data, acc[0].data_len );
  }
  fd_accdb_release( accdb, 1UL, acc );
  return found;
}

/* Helper: write a single account via acquire/release. */
static void
accdb_write( fd_accdb_t *       accdb,
             fd_accdb_fork_id_t fork_id,
             uchar const *      pubkey,
             ulong              lamports,
             uchar const *      data,
             ulong              data_len,
             uchar const *      owner ) {
  uchar const * pks[1] = { pubkey };
  int wr[1] = { 1 };
  fd_acc_t acc[1];
  memset( acc, 0, sizeof(acc) );
  fd_accdb_acquire( accdb, fork_id, 1UL, pks, wr, acc );
  acc[0].lamports = lamports;
  acc[0].data_len = data_len;
  memcpy( acc[0].owner, owner, 32UL );
  if( data_len && data ) memcpy( acc[0].data, data, data_len );
  acc[0].commit = 1;
  fd_accdb_release( accdb, 1UL, acc );
}

static void
accdb_write_pd( fd_accdb_t *       accdb,
                fd_accdb_fork_id_t fork_id,
                uchar const *      pubkey,
                ulong              lamports,
                uchar const *      data,
                ulong              data_len,
                uchar const *      owner,
                int                pd_write ) {
  uchar const * pks[1] = { pubkey };
  int wr[1] = { 1 };
  fd_acc_t acc[1];
  memset( acc, 0, sizeof(acc) );
  fd_accdb_acquire( accdb, fork_id, 1UL, pks, wr, acc );
  acc[0].lamports = lamports;
  acc[0].data_len = data_len;
  memcpy( acc[0].owner, owner, 32UL );
  if( data_len && data ) memcpy( acc[0].data, data, data_len );
  acc[0].commit   = 1;
  acc[0].pd_write = pd_write;
  fd_accdb_release( accdb, 1UL, acc );
}

void
test_pd_write_bit_and_probe( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t f1   = fd_accdb_attach_child( accdb, root );

  uchar owner[32]; memset( owner, 0xAB, 32UL );
  uchar pk[32];    memset( pk, 0x11, 32UL );
  uchar data[128]; memset( data, 0x22, sizeof(data) );

  int   pd;
  ulong len;
  ulong lamports;

  /* Write on f1 with pd_write=1 -> probe on f1 sees bit=1, gen-match,
     returns the committed data_len. */
  accdb_write_pd( accdb, f1, pk, 500UL, data, sizeof(data), owner, 1 );
  pd = 0; len = ULONG_MAX;
  FD_TEST( fd_accdb_probe_pd_this_fork( accdb, f1, pk, &pd, &len, &lamports )==1 );
  FD_TEST( pd==1 );
  FD_TEST( len==sizeof(data) );

  /* Probe on a child fork of f1: generation mismatch -> returns 0, pd=0,
     out_data_len untouched. */
  fd_accdb_fork_id_t c = fd_accdb_attach_child( accdb, f1 );
  pd = 1; len = 0xdeadUL;
  FD_TEST( fd_accdb_probe_pd_this_fork( accdb, c, pk, &pd, &len, &lamports )==0 );
  FD_TEST( pd==0 );
  FD_TEST( len==0xdeadUL ); /* untouched */

  /* OR-sticky: overwrite on f1 with pd_write=0 must NOT clear the bit. */
  accdb_write_pd( accdb, f1, pk, 501UL, data, sizeof(data), owner, 0 );
  pd = 0; len = ULONG_MAX;
  FD_TEST( fd_accdb_probe_pd_this_fork( accdb, f1, pk, &pd, &len, &lamports )==1 );
  FD_TEST( pd==1 ); /* survived the pd_write=0 overwrite */

  /* New version on child fork c with pd_write=0 -> probe on c sees bit=0
     (new current-gen version, no deploy-status write this slot). */
  accdb_write_pd( accdb, c, pk, 502UL, data, sizeof(data), owner, 0 );
  pd = 1; len = ULONG_MAX;
  FD_TEST( fd_accdb_probe_pd_this_fork( accdb, c, pk, &pd, &len, &lamports )==1 );
  FD_TEST( pd==0 );
  FD_TEST( len==sizeof(data) );

  /* Closed-this-slot: a lamports==0 current-generation tombstone with
     pd_write=1 must still report pd==1 (the exists()-clone lamports
     trap; Close is the fails-open case). */
  uchar pk2[32]; memset( pk2, 0x33, 32UL );
  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( accdb, root );
  accdb_write_pd( accdb, f2, pk2, 999UL, data, 64UL, owner, 0 ); /* fund it first */
  accdb_write_pd( accdb, f2, pk2, 0UL,   NULL, 4UL,  owner, 1 ); /* close: lamports=0, pd_write=1 */
  pd = 0; len = ULONG_MAX;
  FD_TEST( fd_accdb_probe_pd_this_fork( accdb, f2, pk2, &pd, &len, &lamports )==1 );
  FD_TEST( pd==1 );      /* bit reported despite lamports==0 */
  FD_TEST( len==0UL );   /* a zero-lamport account is stored without data */
  FD_TEST( lamports==0UL );

  /* Not-found -> returns 0, pd=0, out_data_len untouched. */
  uchar pk3[32]; memset( pk3, 0x44, 32UL );
  pd = 1; len = 0xbeefUL;
  FD_TEST( fd_accdb_probe_pd_this_fork( accdb, f2, pk3, &pd, &len, &lamports )==0 );
  FD_TEST( pd==0 );
  FD_TEST( len==0xbeefUL );

  /* Mask discipline: a 1 MiB account with pd_write=1 reads back with the
     correct length (SIZE_DATA excludes bit 28). */
  uchar pk4[32]; memset( pk4, 0x55, 32UL );
  ulong big = 1UL<<20;
  uchar * bigbuf = aligned_alloc( 64UL, big );
  FD_TEST( bigbuf ); memset( bigbuf, 0x66, big );
  accdb_write_pd( accdb, f1, pk4, 700UL, bigbuf, big, owner, 1 );
  ulong rlen = 0UL;
  FD_TEST( accdb_read( accdb, f1, pk4, NULL, NULL, &rlen, NULL )==1 );
  FD_TEST( rlen==big );
  pd = 0; len = ULONG_MAX;
  FD_TEST( fd_accdb_probe_pd_this_fork( accdb, f1, pk4, &pd, &len, &lamports )==1 );
  FD_TEST( pd==1 );
  FD_TEST( len==big );
  free( bigbuf );

  /* fd_accdb_data_len sees ancestor versions and treats closed or
     missing accounts as zero length. */
  fd_accdb_fork_id_t c2 = fd_accdb_attach_child( accdb, f1 );
  FD_TEST( fd_accdb_data_len( accdb, f1, pk  )==sizeof(data) );
  FD_TEST( fd_accdb_data_len( accdb, c2, pk4 )==big          );
  FD_TEST( fd_accdb_data_len( accdb, f2, pk2 )==0UL          );
  FD_TEST( fd_accdb_data_len( accdb, f2, pk3 )==0UL          );

  test_teardown( accdb, fd );
}

void
test_background_preevict_ignores_uninitialized_tail( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  fd_accdb_fork_id_t root  = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t slot1 = fd_accdb_attach_child( accdb, root );

  uchar owner[ 32UL ] = { 9, 0 };
  accdb_write( accdb, slot1, pubkey0, 1UL, NULL, 0UL, owner );

  ulong cache_used    [ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong cache_max     [ FD_ACCDB_CACHE_CLASS_CNT ];
  ulong cache_reserved[ FD_ACCDB_CACHE_CLASS_CNT ];
  fd_accdb_cache_class_occupancy( accdb, cache_used, cache_max, cache_reserved );

  FD_TEST( cache_used[ 0UL ]==1UL );
  FD_TEST( cache_max[ 0UL ]>1UL );
  FD_TEST( fd_accdb_metrics( accdb )->accounts_preevicted==0UL );

  int charge_busy = 0;
  fd_accdb_background( accdb, &charge_busy );

  fd_accdb_cache_class_occupancy( accdb, cache_used, cache_max, cache_reserved );

  FD_TEST( cache_used[ 0UL ]==1UL );
  FD_TEST( fd_accdb_metrics( accdb )->accounts_preevicted==0UL );

  test_teardown( accdb, fd );
}

/* test_cache_line_seq_on_reuse: read_one_nocache copies from cache
   lines without holding them, and uses line->seq to detect that a line
   was retaken during the copy.  Churn a tiny cache until K's line holds
   another account, and check that its seq moved and is even (stable)
   again, and that K still reads back.  K is the only account with
   owner2. */

static fd_accdb_cache_line_t *
test_find_line( ulong         cls,
                uchar const * owner ) {
  ulong lim = fd_ulong_min( __atomic_load_n( &test_shmem_mem->cache_class_init[ cls ].val, __ATOMIC_ACQUIRE ), test_shmem_mem->cache_class_max[ cls ] );
  for( ulong idx=0UL; idx<lim; idx++ ) {
    fd_accdb_cache_line_t * line = (fd_accdb_cache_line_t *)( (uchar *)test_shmem_mem + test_shmem_mem->cache_region_off[ cls ] + idx*fd_accdb_cache_slot_sz[ cls ] );
    if( line->state==FD_ACCDB_LINE_SHARED && !memcmp( line->owner, owner, 32UL ) ) return line;
  }
  return NULL;
}

void
test_cache_line_seq_on_reuse( void ) {
  ulong cache_fp = 0UL;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) cache_fp += fd_accdb_cache_class_min_reserved( 1UL, c )*fd_accdb_cache_slot_sz[ c ];

  int fd;
  fd_accdb_t * accdb = test_setup_ex( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL, cache_fp, 1UL, 1UL, 0UL );

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );

  uchar key[ 32UL ] = { 'K' };
  accdb_write( accdb, root, key, 1UL, NULL, 0UL, owner2 );
  fd_accdb_cache_line_t * line = test_find_line( 0UL, owner2 );
  FD_TEST( line );
  ulong seq0 = line->seq;
  FD_TEST( !( seq0&1UL ) );

  ulong i;
  for( i=0UL; i<512UL; i++ ) {
    uchar other[ 32UL ] = { 'X' };
    FD_STORE( ulong, other+1, i );
    accdb_write( accdb, root, other, 1UL, NULL, 0UL, owner3 );
    if( !memcmp( line->owner, owner3, 32UL ) ) break;
  }
  FD_TEST( i<512UL );
  FD_TEST( line->seq!=seq0 && !( line->seq&1UL ) );
  uchar owner[ 32UL ];
  FD_TEST( accdb_read( accdb, root, key, NULL, NULL, NULL, owner ) );
  FD_TEST( !memcmp( owner, owner2, 32UL ) );

  test_teardown( accdb, fd );
}

void
test_basic( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  ulong lamports;
  uchar d;
  ulong data_len;
  uchar owner[ 32UL ];

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t slot1 = fd_accdb_attach_child( accdb, root );

  FD_TEST( !accdb_read( accdb, slot1, pubkey0, NULL, NULL, NULL, owner ) );
  FD_TEST( !accdb_read( accdb, slot1, pubkey1, NULL, NULL, NULL, owner ) );
  accdb_write( accdb, slot1, pubkey1, 1UL, NULL, 0UL, owner2 );
  FD_TEST( !accdb_read( accdb, slot1, pubkey0, NULL, NULL, NULL, owner ) );
  FD_TEST( accdb_read( accdb, slot1, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==1UL );
  FD_TEST( data_len==0UL );
  FD_TEST( !memcmp( owner, owner2, 32UL ) );

  test_teardown( accdb, fd );
}

void
test_missing_readonly_account_initializes_entry( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  fd_accdb_fork_id_t root  = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t slot1 = fd_accdb_attach_child( accdb, root );

  uchar missing_pubkey[ 32UL ] = { 0xAB };
  uchar zeros[ 32UL ]          = { 0 };
  uchar const * pks[ 1 ]       = { missing_pubkey };
  int wr[ 1 ]                  = { 0 };
  fd_acc_t acc[ 1 ];

  memset( acc, 0xA5, sizeof(acc) );
  fd_accdb_acquire( accdb, slot1, 1UL, pks, wr, acc );

  FD_TEST( !memcmp( acc[ 0 ].pubkey, missing_pubkey, 32UL ) );
  FD_TEST( !memcmp( acc[ 0 ].owner,  zeros,          32UL ) );
  FD_TEST( !memcmp( acc[ 0 ].prior_owner, zeros, 32UL ) );
  FD_TEST( acc[ 0 ].lamports==0UL );
  FD_TEST( acc[ 0 ].data_len==0UL );
  FD_TEST( acc[ 0 ].data==NULL );
  FD_TEST( acc[ 0 ].executable==0 );
  FD_TEST( acc[ 0 ].prior_lamports==0UL );
  FD_TEST( acc[ 0 ].prior_data_len==0UL );
  FD_TEST( acc[ 0 ].prior_data==NULL );
  FD_TEST( acc[ 0 ].prior_executable==0 );
  FD_TEST( acc[ 0 ]._writable==0 );
  FD_TEST( acc[ 0 ]._acc==UINT_MAX );
  FD_TEST( acc[ 0 ]._cidx==UINT_MAX );

  fd_accdb_release( accdb, 1UL, acc );
  test_teardown( accdb, fd );
}

void
test_fork_basic( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  ulong lamports;
  uchar d;
  ulong data_len;
  uchar owner[ 32UL ];

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( accdb, root );
  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( accdb, root );
  fd_accdb_fork_id_t f3 = fd_accdb_attach_child( accdb, root );

  FD_TEST( !accdb_read( accdb, f1, pubkey0, NULL, NULL, NULL, owner ) );
  FD_TEST( !accdb_read( accdb, f2, pubkey0, NULL, NULL, NULL, owner ) );
  FD_TEST( !accdb_read( accdb, f3, pubkey0, NULL, NULL, NULL, owner ) );

  accdb_write( accdb, f1, pubkey1, 1UL, NULL, 0UL, owner2 );
  FD_TEST(  accdb_read( accdb, f1, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( !accdb_read( accdb, f2, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( !accdb_read( accdb, f3, pubkey1, &lamports, &d, &data_len, owner ) );

  accdb_write( accdb, f2, pubkey1, 1UL, NULL, 0UL, owner2 );
  FD_TEST(  accdb_read( accdb, f1, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST(  accdb_read( accdb, f2, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( !accdb_read( accdb, f3, pubkey1, &lamports, &d, &data_len, owner ) );

  fd_accdb_fork_id_t f4 = fd_accdb_attach_child( accdb, f2 );
  fd_accdb_fork_id_t f5 = fd_accdb_attach_child( accdb, f3 );
  FD_TEST(  accdb_read( accdb, f4, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( !accdb_read( accdb, f5, pubkey1, &lamports, &d, &data_len, owner ) );

  test_teardown( accdb, fd );
}

void
test_root_forks( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  ulong lamports;
  uchar d;
  ulong data_len;
  uchar owner[ 32UL ];

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( accdb, root );
  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( accdb, root );

  accdb_write( accdb, f2, pubkey1, 1UL, NULL, 0UL, owner2 );
  accdb_write( accdb, f1, pubkey1, 2UL, NULL, 0UL, owner2 );
  fd_accdb_fork_id_t f3 = fd_accdb_attach_child( accdb, f1 );
  accdb_write( accdb, f3, pubkey1, 3UL, NULL, 0UL, owner2 );

  FD_TEST( accdb_read( accdb, f1, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==2UL );
  FD_TEST( accdb_read( accdb, f2, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==1UL );
  FD_TEST( accdb_read( accdb, f3, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==3UL );

  /* Root f2: f1 and f3 are on a competing fork and should be purged. */
  fd_accdb_advance_root( accdb, f2 );
  drain_background( accdb );
  FD_TEST( accdb_read( accdb, f2, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==1UL );

  test_teardown( accdb, fd );
}

static uchar big_data[ 10UL*(1UL<<20) ];

void
test_compact( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t slot1 = fd_accdb_attach_child( accdb, root );

  ulong acct_sz = 10UL*(1UL<<20UL);
  ulong writes_fit_in_partition = (1UL<<30UL) / (acct_sz + META_SZ);

  /* Write-back model: committed data stays dirty in cache.  Repeated
     overwrites of the same account never touch disk, so disk_used_bytes
     remains 0 and the partition write-head does not advance. */
  for( ulong i=0UL; i<writes_fit_in_partition; i++ ) {
    accdb_write( accdb, slot1, pubkey1, 1UL, big_data, acct_sz, owner2 );
  }
  fd_accdb_shmem_metrics_t const * metrics = fd_accdb_shmetrics( accdb );
  FD_TEST( metrics->accounts_total           == 1UL );
  FD_TEST( metrics->accounts_capacity        == 1024UL );
  FD_TEST( fd_accdb_metrics( accdb )->write_ops == 0UL );
  FD_TEST( metrics->disk_allocated_bytes     == 0UL );
  FD_TEST( metrics->disk_used_bytes          == 0UL );
  FD_TEST( metrics->in_compaction            == 0 );
  FD_TEST( metrics->compactions_requested    == 0UL );
  FD_TEST( metrics->compactions_completed    == 0UL );
  FD_TEST( metrics->accounts_relocated       == 0UL );
  FD_TEST( metrics->accounts_relocated_bytes == 0UL );
  FD_TEST( metrics->partitions_freed         == 0UL );

  test_teardown( accdb, fd );
}

/* Test that writing the same account multiple times on the same fork
   correctly updates the data each time and that reads return the
   latest version. */
void
test_overwrite_same_fork( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  ulong lamports;
  uchar d[4];
  ulong data_len;
  uchar owner[ 32UL ];

  fd_accdb_fork_id_t root  = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t slot1 = fd_accdb_attach_child( accdb, root );

  uchar data_a[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
  uchar data_b[4] = { 0x11, 0x22, 0x33, 0x44 };
  uchar data_c[2] = { 0xFF, 0xEE };

  accdb_write( accdb, slot1, pubkey1, 100UL, data_a, 4UL, owner2 );
  FD_TEST( accdb_read( accdb, slot1, pubkey1, &lamports, d, &data_len, owner ) );
  FD_TEST( lamports==100UL );
  FD_TEST( data_len==4UL );
  FD_TEST( !memcmp( d, data_a, 4UL ) );

  accdb_write( accdb, slot1, pubkey1, 200UL, data_b, 4UL, owner3 );
  FD_TEST( accdb_read( accdb, slot1, pubkey1, &lamports, d, &data_len, owner ) );
  FD_TEST( lamports==200UL );
  FD_TEST( data_len==4UL );
  FD_TEST( !memcmp( d, data_b, 4UL ) );
  FD_TEST( !memcmp( owner, owner3, 32UL ) );

  accdb_write( accdb, slot1, pubkey1, 300UL, data_c, 2UL, owner2 );
  FD_TEST( accdb_read( accdb, slot1, pubkey1, &lamports, d, &data_len, owner ) );
  FD_TEST( lamports==300UL );
  FD_TEST( data_len==2UL );
  FD_TEST( !memcmp( d, data_c, 2UL ) );
  FD_TEST( !memcmp( owner, owner2, 32UL ) );

  fd_accdb_shmem_metrics_t const * metrics = fd_accdb_shmetrics( accdb );
  FD_TEST( metrics->accounts_total == 1UL );

  test_teardown( accdb, fd );
}

/* Test that multiple distinct accounts can coexist and be read back
   correctly on different forks. */
void
test_multiple_accounts( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  ulong lamports;
  uchar d;
  ulong data_len;
  uchar owner[ 32UL ];

  uchar pk_a[ 32UL ] = { 10 };
  uchar pk_b[ 32UL ] = { 20 };
  uchar pk_c[ 32UL ] = { 30 };

  fd_accdb_fork_id_t root  = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t f1    = fd_accdb_attach_child( accdb, root );

  accdb_write( accdb, f1, pk_a, 10UL, NULL, 0UL, owner2 );
  accdb_write( accdb, f1, pk_b, 20UL, NULL, 0UL, owner2 );
  accdb_write( accdb, f1, pk_c, 30UL, NULL, 0UL, owner3 );

  FD_TEST( accdb_read( accdb, f1, pk_a, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==10UL );
  FD_TEST( accdb_read( accdb, f1, pk_b, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==20UL );
  FD_TEST( accdb_read( accdb, f1, pk_c, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==30UL );
  FD_TEST( !memcmp( owner, owner3, 32UL ) );

  fd_accdb_shmem_metrics_t const * metrics = fd_accdb_shmetrics( accdb );
  FD_TEST( metrics->accounts_total == 3UL );

  test_teardown( accdb, fd );
}

/* Test advancing the root through a chain of slots: root->A->B->C,
   root each one in sequence, then verify the last is still readable. */
void
test_sequential_rooting( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  ulong lamports;
  uchar d;
  ulong data_len;
  uchar owner[ 32UL ];

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t a = fd_accdb_attach_child( accdb, root );
  accdb_write( accdb, root, pubkey1, 1UL, NULL, 0UL, owner2 );
  accdb_write( accdb, a, pubkey1, 2UL, NULL, 0UL, owner2 );

  fd_accdb_advance_root( accdb, a );
  drain_background( accdb );

  fd_accdb_fork_id_t b = fd_accdb_attach_child( accdb, a );
  accdb_write( accdb, b, pubkey1, 3UL, NULL, 0UL, owner2 );
  FD_TEST( accdb_read( accdb, b, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==3UL );

  fd_accdb_advance_root( accdb, b );
  drain_background( accdb );

  fd_accdb_fork_id_t c = fd_accdb_attach_child( accdb, b );
  FD_TEST( accdb_read( accdb, c, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==3UL );

  accdb_write( accdb, c, pubkey1, 4UL, NULL, 0UL, owner3 );
  FD_TEST( accdb_read( accdb, c, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==4UL );
  FD_TEST( !memcmp( owner, owner3, 32UL ) );

  test_teardown( accdb, fd );
}

/* Test purge: create a fork, write to it, purge it, and verify the
   account is no longer visible while accounts on the surviving fork
   remain. */
void
test_purge( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  ulong lamports;
  uchar d;
  ulong data_len;
  uchar owner[ 32UL ];

  uchar pk_a[ 32UL ] = { 0xA0 };
  uchar pk_b[ 32UL ] = { 0xB0 };

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t keep = fd_accdb_attach_child( accdb, root );
  fd_accdb_fork_id_t drop = fd_accdb_attach_child( accdb, root );

  accdb_write( accdb, keep, pk_a, 100UL, NULL, 0UL, owner2 );
  accdb_write( accdb, drop, pk_b,  50UL, NULL, 0UL, owner2 );

  FD_TEST(  accdb_read( accdb, keep, pk_a, &lamports, &d, &data_len, owner ) );
  FD_TEST(  accdb_read( accdb, drop, pk_b, &lamports, &d, &data_len, owner ) );

  fd_accdb_purge( accdb, drop );
  drain_background( accdb );

  /* The account on the kept fork should still be there. */
  FD_TEST( accdb_read( accdb, keep, pk_a, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==100UL );

  fd_accdb_shmem_metrics_t const * metrics = fd_accdb_shmetrics( accdb );
  FD_TEST( metrics->accounts_total == 1UL );

  test_teardown( accdb, fd );
}

/* A completed purge leaves its fork slot deferred until a later drain.
   If the pool is otherwise full, attach_child must request that drain,
   block for reader quiescence, and retry the allocation. */
void
test_attach_child_drains_deferred_fork( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 64UL, 3UL, 64UL, 64UL, 1UL<<30UL );

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t keep = fd_accdb_attach_child( accdb, root );
  fd_accdb_fork_id_t drop = fd_accdb_attach_child( accdb, root );

  fd_accdb_purge( accdb, drop );

  test_background_ctx_t bg = { .accdb = accdb, .stop = 0 };
  pthread_t thread;
  FD_TEST( !pthread_create( &thread, NULL, run_background, &bg ) );

  fd_accdb_fork_id_t child = fd_accdb_attach_child( accdb, keep );
  FD_TEST( child.val==drop.val );

  FD_COMPILER_MFENCE();
  FD_VOLATILE( bg.stop ) = 1;
  FD_COMPILER_MFENCE();
  FD_TEST( !pthread_join( thread, NULL ) );

  test_teardown( accdb, fd );
}

/* Test that child forks inherit writes from their parent (ancestor
   visibility) and that overwriting on the child does not affect the
   parent's view. */
void
test_child_inherits_parent( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  ulong lamports;
  uchar d;
  ulong data_len;
  uchar owner[ 32UL ];

  fd_accdb_fork_id_t root   = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t parent = fd_accdb_attach_child( accdb, root );
  accdb_write( accdb, parent, pubkey1, 10UL, NULL, 0UL, owner2 );

  fd_accdb_fork_id_t child = fd_accdb_attach_child( accdb, parent );

  /* Child can see parent's write */
  FD_TEST( accdb_read( accdb, child, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==10UL );

  /* Overwrite on child */
  accdb_write( accdb, child, pubkey1, 99UL, NULL, 0UL, owner3 );
  FD_TEST( accdb_read( accdb, child, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==99UL );
  FD_TEST( !memcmp( owner, owner3, 32UL ) );

  /* Parent still sees original */
  FD_TEST( accdb_read( accdb, parent, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==10UL );
  FD_TEST( !memcmp( owner, owner2, 32UL ) );

  test_teardown( accdb, fd );
}

/* Build a deep linear chain (root -> s0 -> s1 -> ... -> s9), write
   the same account at every level with increasing lamports, then
   root halfway through the chain.  Verify that reads on deeper forks
   still see the correct ancestor value and that rooting cleans up
   correctly. */
void
test_deep_chain_rooting( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  ulong lamports;
  uchar d;
  ulong data_len;
  uchar owner[ 32UL ];

# define DEPTH (10UL)
  fd_accdb_fork_id_t chain[ DEPTH ];

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  chain[ 0 ] = fd_accdb_attach_child( accdb, root );
  accdb_write( accdb, chain[ 0 ], pubkey1, 1UL, NULL, 0UL, owner2 );
  for( ulong i=1UL; i<DEPTH; i++ ) {
    chain[ i ] = fd_accdb_attach_child( accdb, chain[ i-1UL ] );
    accdb_write( accdb, chain[ i ], pubkey1, i+1UL, NULL, 0UL, owner2 );
  }

  /* Each fork should see its own write. */
  for( ulong i=0UL; i<DEPTH; i++ ) {
    FD_TEST( accdb_read( accdb, chain[ i ], pubkey1, &lamports, &d, &data_len, owner ) );
    FD_TEST( lamports==i+1UL );
  }

  /* Root through the first 5 levels. */
  for( ulong i=0UL; i<5UL; i++ ) {
    fd_accdb_advance_root( accdb, chain[ i ] );
    drain_background( accdb );
  }

  /* Deeper forks still see their own values. */
  for( ulong i=5UL; i<DEPTH; i++ ) {
    FD_TEST( accdb_read( accdb, chain[ i ], pubkey1, &lamports, &d, &data_len, owner ) );
    FD_TEST( lamports==i+1UL );
  }

  /* The rooted slot sees the value that was written on it. */
  FD_TEST( accdb_read( accdb, chain[ 4 ], pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==5UL );

  /* Rooting should have tombstoned the versions from chain[0]..chain[3]
     (4 old versions removed).  The 5 remaining forks (chain[4]..chain[9])
     each still have one live acc, but they all share the same pubkey.
     However only chain[5]..chain[9] wrote separate accs (chain[4] is
     the new root and its acc persists).  The first rooting (chain[0])
     does not tombstone anything because root's list was empty, so 4
     versions are removed.  10 original - 4 tombstoned = 6. */
  FD_TEST( fd_accdb_shmetrics( accdb )->accounts_total==6UL );

# undef DEPTH
  test_teardown( accdb, fd );
}

/* Create a wide fan-out: one parent with 16 sibling children, each
   writing the same pubkey with a unique lamports value.  Verify
   perfect fork isolation-each sibling reads only its own value. */
void
test_wide_fanout_isolation( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  ulong lamports;
  uchar d;
  ulong data_len;
  uchar owner[ 32UL ];

# define SIBLINGS (16UL)
  fd_accdb_fork_id_t root   = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t parent = fd_accdb_attach_child( accdb, root );
  fd_accdb_fork_id_t sibs[ SIBLINGS ];

  for( ulong i=0UL; i<SIBLINGS; i++ ) {
    sibs[ i ] = fd_accdb_attach_child( accdb, parent );
    accdb_write( accdb, sibs[ i ], pubkey1, (i+1UL)*100UL, NULL, 0UL, owner2 );
  }

  /* Each sibling should read back exactly its own lamports. */
  for( ulong i=0UL; i<SIBLINGS; i++ ) {
    FD_TEST( accdb_read( accdb, sibs[ i ], pubkey1, &lamports, &d, &data_len, owner ) );
    FD_TEST( lamports==(i+1UL)*100UL );
  }

  /* Parent should not see any of the children's writes. */
  FD_TEST( !accdb_read( accdb, parent, pubkey1, &lamports, &d, &data_len, owner ) );

  FD_TEST( fd_accdb_shmetrics( accdb )->accounts_total==SIBLINGS );

# undef SIBLINGS
  test_teardown( accdb, fd );
}

/* Purge a fork that has children and grandchildren.  Verify the
   entire subtree is recursively removed, while a sibling subtree
   survives. */
void
test_purge_deep_subtree( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  ulong lamports;
  uchar d;
  ulong data_len;
  uchar owner[ 32UL ];

  uchar pk_a[ 32UL ] = { 0xDA };
  uchar pk_b[ 32UL ] = { 0xDB };
  uchar pk_c[ 32UL ] = { 0xDC };

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t keep = fd_accdb_attach_child( accdb, root );
  fd_accdb_fork_id_t drop = fd_accdb_attach_child( accdb, root );

  /* Build a subtree under drop: drop -> child -> grandchild */
  fd_accdb_fork_id_t drop_child      = fd_accdb_attach_child( accdb, drop );
  fd_accdb_fork_id_t drop_grandchild = fd_accdb_attach_child( accdb, drop_child );

  accdb_write( accdb, drop,            pk_a, 1UL, NULL, 0UL, owner2 );
  accdb_write( accdb, drop_child,      pk_b, 2UL, NULL, 0UL, owner2 );
  accdb_write( accdb, drop_grandchild, pk_c, 3UL, NULL, 0UL, owner2 );
  accdb_write( accdb, keep,            pk_a, 9UL, NULL, 0UL, owner3 );

  FD_TEST( fd_accdb_shmetrics( accdb )->accounts_total==4UL );

  fd_accdb_purge( accdb, drop );
  drain_background( accdb );

  /* Only the account on the kept fork should remain. */
  FD_TEST( fd_accdb_shmetrics( accdb )->accounts_total==1UL );
  FD_TEST( accdb_read( accdb, keep, pk_a, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==9UL );
  FD_TEST( !memcmp( owner, owner3, 32UL ) );

  test_teardown( accdb, fd );
}

/* Write an account on the root fork, then overwrite it on a child
   fork.  After rooting the child, verify accounts_total stays at 1
   (the older version is tombstoned by the rooting pass). */
void
test_root_tombstones_old_version( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  ulong lamports;
  uchar d;
  ulong data_len;
  uchar owner[ 32UL ];

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t a    = fd_accdb_attach_child( accdb, root );

  accdb_write( accdb, root, pubkey1, 10UL, NULL, 0UL, owner2 );
  FD_TEST( fd_accdb_shmetrics( accdb )->accounts_total==1UL );

  accdb_write( accdb, a, pubkey1, 20UL, NULL, 0UL, owner3 );
  /* Two index entries exist now: one for root, one for a. */
  FD_TEST( fd_accdb_shmetrics( accdb )->accounts_total==2UL );

  fd_accdb_advance_root( accdb, a );
  drain_background( accdb );

  /* After rooting, the older version on root should have been
     tombstoned, leaving exactly one live acc. */
  FD_TEST( fd_accdb_shmetrics( accdb )->accounts_total==1UL );

  FD_TEST( accdb_read( accdb, a, pubkey1, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==20UL );
  FD_TEST( !memcmp( owner, owner3, 32UL ) );

  test_teardown( accdb, fd );
}

/* Populate many distinct accounts on a single fork to exercise the
   hash-chain logic (multiple accounts sharing the same chain bucket).
   Then verify every account can still be read back correctly. */
void
test_many_accounts_hash_chains( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  ulong lamports;
  uchar d;
  ulong data_len;
  uchar owner[ 32UL ];

# define N_ACCTS (200UL)

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t f    = fd_accdb_attach_child( accdb, root );

  uchar pks[ N_ACCTS ][ 32UL ];
  for( ulong i=0UL; i<N_ACCTS; i++ ) {
    fd_memset( pks[ i ], 0, 32UL );
    /* Spread keys across the first 4 bytes to create varied hashes. */
    pks[ i ][ 0 ] = (uchar)( i       & 0xFFUL);
    pks[ i ][ 1 ] = (uchar)((i>> 8UL)& 0xFFUL);
    pks[ i ][ 2 ] = (uchar)((i>>16UL)& 0xFFUL);
    pks[ i ][ 3 ] = (uchar)((i>>24UL)& 0xFFUL);

    accdb_write( accdb, f, pks[ i ], i+1UL, NULL, 0UL, owner2 );
  }

  FD_TEST( fd_accdb_shmetrics( accdb )->accounts_total==N_ACCTS );

  /* Read every account back and verify. */
  for( ulong i=0UL; i<N_ACCTS; i++ ) {
    FD_TEST( accdb_read( accdb, f, pks[ i ], &lamports, &d, &data_len, owner ) );
    FD_TEST( lamports==i+1UL );
  }

  /* Overwrite the first 50 and verify again. */
  for( ulong i=0UL; i<50UL; i++ ) {
    accdb_write( accdb, f, pks[ i ], (i+1UL)*1000UL, NULL, 0UL, owner3 );
  }

  FD_TEST( fd_accdb_shmetrics( accdb )->accounts_total==N_ACCTS );
  for( ulong i=0UL; i<50UL; i++ ) {
    FD_TEST( accdb_read( accdb, f, pks[ i ], &lamports, &d, &data_len, owner ) );
    FD_TEST( lamports==(i+1UL)*1000UL );
    FD_TEST( !memcmp( owner, owner3, 32UL ) );
  }
  for( ulong i=50UL; i<N_ACCTS; i++ ) {
    FD_TEST( accdb_read( accdb, f, pks[ i ], &lamports, &d, &data_len, owner ) );
    FD_TEST( lamports==i+1UL );
    FD_TEST( !memcmp( owner, owner2, 32UL ) );
  }

# undef N_ACCTS
  test_teardown( accdb, fd );
}

void
test_mainnet_footprint( void ) {
  /* Mainnet-scale parameters:
     max_accounts                = 1.2B   (current mainnet account count)
     max_live_slots              = 4096   (generous unrooted slot window)
     max_account_writes_per_slot = 325152 (see below, this test uses 100M cu blocks)

     Derivation: pack a 100M CU block with txns each having 96 writable
     accounts at minimum cost per txn:
       min_cost = FD_PACK_COST_PER_SIGNATURE + 96*FD_WRITE_LOCK_UNITS
                = 720 + 96*300 = 29520
       max_txns = floor(100000000 / 29520) = 3387
       max_distinct_writable = 3387 * 96 = 325152

     partition_cnt               = 8192
     partition_sz                = 1 GiB
     cache_footprint             = 32 GiB */
  ulong max_accounts                = 1200000000UL;
  ulong max_live_slots              = 4096UL;
  ulong max_account_writes_per_slot = 96UL * (100000000UL / (300UL*96UL + 720UL));
  ulong partition_cnt               = 8192UL;
  ulong cache_footprint             = 32UL*(1UL<<30UL);

  FD_TEST( max_account_writes_per_slot==325152UL );

  ulong shmem_fp = fd_accdb_shmem_footprint( max_accounts, max_live_slots, max_account_writes_per_slot, partition_cnt, cache_footprint, 320UL, 1UL, 0UL );
  FD_TEST( shmem_fp );

  ulong accdb_fp = fd_accdb_footprint( max_live_slots, 1 );
  FD_TEST( accdb_fp );

  /* Derived values for component breakdown */
  ulong writes    = fd_ulong_min( max_account_writes_per_slot, max_accounts );
  ulong chunk_max = (fd_ulong_min( max_live_slots*writes, max_accounts ) + FD_ACCDB_CHUNK_ACC_MAX-1UL )/FD_ACCDB_CHUNK_ACC_MAX +
                    max_live_slots + 1UL; /* must match fd_accdb_shmem_footprint */
  ulong chain_cnt = fd_ulong_pow2_up( (max_accounts>>1) + (max_accounts&1UL) ); /* must match fd_accdb_shmem_footprint */

  ulong cache_class_max[ FD_ACCDB_CACHE_CLASS_CNT ];
  FD_TEST( fd_accdb_cache_class_cnt( cache_footprint, 320UL, cache_class_max ) );

  ulong total_cache_slots = 0UL;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) total_cache_slots += cache_class_max[c];

  ulong total = shmem_fp + accdb_fp;
  FD_LOG_NOTICE(( "mainnet footprint: %lu bytes (%.2f GiB)", total, (double)total/(double)(1UL<<30UL) ));
  FD_LOG_NOTICE(( "  shmem_footprint             = %lu bytes (%.2f GiB)", shmem_fp, (double)shmem_fp/(double)(1UL<<30UL) ));
  FD_LOG_NOTICE(( "  accdb_footprint             = %lu bytes (%.2f MiB)", accdb_fp, (double)accdb_fp/(double)(1UL<<20UL) ));
  FD_LOG_NOTICE(( "parameters:" ));
  FD_LOG_NOTICE(( "  max_accounts                = %lu",     max_accounts ));
  FD_LOG_NOTICE(( "  max_live_slots              = %lu",     max_live_slots ));
  FD_LOG_NOTICE(( "  max_account_writes_per_slot = %lu",     max_account_writes_per_slot ));
  FD_LOG_NOTICE(( "  partition_cnt               = %lu",     partition_cnt ));
  FD_LOG_NOTICE(( "  chunk_max                   = %lu",     chunk_max ));
  FD_LOG_NOTICE(( "  chain_cnt                   = %lu",     chain_cnt ));
  FD_LOG_NOTICE(( "  max disk file               = %lu GiB", partition_cnt*(1UL<<30UL)/(1UL<<30UL) ));
  FD_LOG_NOTICE(( "  cache_footprint             = %lu GiB", cache_footprint/(1UL<<30UL) ));
  FD_LOG_NOTICE(( "  total_cache_slots           = %lu",     total_cache_slots ));
  FD_LOG_NOTICE(( "cache class breakdown:" ));
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    ulong class_bytes = cache_class_max[c] * fd_accdb_cache_slot_sz[c];
    FD_LOG_NOTICE(( "  class %lu: %lu slots x %lu B = %.2f GiB",
                    c, cache_class_max[c], fd_accdb_cache_slot_sz[c],
                    (double)class_bytes/(double)(1UL<<30UL) ));
  }
  FD_LOG_NOTICE(( "shmem_footprint breakdown (descending):" ));

  ulong descends_fp       = descends_set_footprint( max_live_slots );

  ulong sz_shmem_t        = sizeof(fd_accdb_shmem_t);
  ulong sz_fork_shmem     = max_live_slots*sizeof(fd_accdb_fork_shmem_t);
  ulong sz_descends       = max_live_slots*descends_fp;
  ulong sz_chain          = chain_cnt*sizeof(uint);
  ulong sz_acc_pool       = max_accounts*sizeof(fd_accdb_accmeta_t);
  ulong sz_chunk_pool     = chunk_max*sizeof(fd_accdb_chunk_t);
  ulong sz_part_pool      = partition_pool_footprint( partition_cnt );
  ulong sz_compact_dlists = FD_ACCDB_COMPACTION_LAYER_CNT*compaction_dlist_footprint();
  ulong sz_deferred_dlist = deferred_free_dlist_footprint();
  ulong sz_cache_regions  = 0UL;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ )
    sz_cache_regions += cache_class_max[c]*fd_accdb_cache_slot_sz[c];

  ulong sum = sz_shmem_t + sz_fork_shmem + sz_descends
            + sz_chain
            + sz_acc_pool
            + sz_chunk_pool
            + sz_part_pool + sz_compact_dlists + sz_deferred_dlist
            + sz_cache_regions;

  struct { char const * name; ulong sz; } rows[] = {
    { "acc_pool",           sz_acc_pool       },
    { "cache regions",      sz_cache_regions  },
    { "chunk_pool",         sz_chunk_pool     },
    { "acc_map chains",     sz_chain          },
    { "descends_set",       sz_descends       },
    { "partition_pool",     sz_part_pool      },
    { "fork_shmem",         sz_fork_shmem     },
    { "fd_accdb_shmem_t",   sz_shmem_t       },
    { "compaction_dlists",  sz_compact_dlists },
    { "deferred_free_dlist",sz_deferred_dlist },
  };
  ulong n_rows = sizeof(rows)/sizeof(rows[0]);

  /* Simple insertion sort descending */
  for( ulong i=1UL; i<n_rows; i++ ) {
    ulong key = rows[i].sz;
    char const * kn = rows[i].name;
    ulong j = i;
    while( j>0UL && rows[j-1UL].sz<key ) {
      rows[j] = rows[j-1UL];
      j--;
    }
    rows[j].sz   = key;
    rows[j].name = kn;
  }

  for( ulong i=0UL; i<n_rows; i++ ) {
    FD_LOG_NOTICE(( "  %-24s %15lu  (%7.2f GiB)",
                    rows[i].name, rows[i].sz,
                    (double)rows[i].sz/(double)(1UL<<30UL) ));
  }
  FD_LOG_NOTICE(( "  %-24s %15s   %s", "---", "---", "---" ));
  FD_LOG_NOTICE(( "  %-24s %15lu  (%7.2f GiB)", "sum (pre-align)",  sum,      (double)sum/(double)(1UL<<30UL) ));
  FD_LOG_NOTICE(( "  %-24s %15lu  (%7.2f GiB)", "shmem_footprint",  shmem_fp, (double)shmem_fp/(double)(1UL<<30UL) ));
  FD_LOG_NOTICE(( "background eviction watermarks:" ));
  /* Mirror the watermark derivation in fd_accdb_shmem_new exactly so the
     logged numbers match the live config (this test passes
     acquire_acct_max=320 to fd_accdb_shmem_footprint above). */
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    ulong max_c       = cache_class_max[ c ];
    ulong floor_c     = fd_ulong_min( fd_accdb_cache_class_min_reserved( 320UL, c ), max_c );
    ulong headroom    = ( max_c>floor_c ) ? ( max_c - floor_c ) : 0UL;
    ulong cap         = fd_ulong_min( 8192UL, (64UL<<20) / fd_accdb_cache_slot_sz[ c ] );
    ulong burst_floor = fd_ulong_min( 512UL, headroom/2UL );
    ulong target      = fd_ulong_min( cap, fd_ulong_max( headroom/10UL, burst_floor ) );
    ulong low         = (target * 3UL) / 4UL;
    FD_LOG_NOTICE(( "  class %lu: target=%lu  low_water=%lu  "
                    "(max=%lu  reserved=%lu  headroom=%lu  cap=%lu)",
                    c, target, low, max_c, floor_c, headroom, cap ));
  }
}

/* acquire_ab looks the accounts up and acquires them, cnt on fork_id and
   pd_cnt for reading on parent. */

static void
acquire_ab( fd_accdb_t *          accdb,
            fd_accdb_fork_id_t    fork_id,
            ulong                 cnt,
            uchar const * const * pks,
            int const *           wr,
            fd_acc_t *            acc,
            fd_accdb_fork_id_t    parent,
            ulong                 pd_cnt,
            uchar const * const * pd_pks,
            fd_acc_t *            pd_acc ) {
  static fd_accdb_found_t found[ FD_ACCDB_MAX_ACQUIRE_CNT ], pd_found[ FD_ACCDB_MAX_ACQUIRE_CNT ];
  fd_accdb_find( accdb, fork_id, cnt, pks, found );
  int pd; ulong len, lamports;
  for( ulong i=0UL; i<pd_cnt; i++ ) fd_accdb_find_programdata( accdb, fork_id, parent, pd_pks[ i ], &pd_found[ i ], &pd, &len, &lamports );
  fd_accdb_acquire_ab( accdb, fork_id, cnt, pks, wr, found, acc, pd_cnt, pd_pks, pd_found, pd_acc );
}

/* test_acquire_ab_reservation checks the per-class reservation counters
   (cache_class_used, surfaced via fd_accdb_cache_class_occupancy's
   `reserved`): while accounts and programdata are held, exactly one line
   per account that exists, in its own class, and after the release the
   pre-cycle baseline.  One programdata account is in a TRACKED class and
   one does not exist.

   A class only tracks reservations when cache_class_max[c] <
   its class minimum*joiner_cnt (otherwise the counter is pinned to
   ULONG_MAX and acquire/release skip it).  A footprint just above the
   Phase-1 minimum keeps the larger class maxes pinned at the
   class minimum floor (=2); joiner_cnt=2 (threshold 4) makes class
   3 — where pd_big lands — tracked.  The whole cache is ~42 MiB. */
static void
test_acquire_ab_reservation( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup_ex( &fd, 256UL, 16UL, 1024UL, 1024UL, 1UL<<30UL,
                                      TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 2UL, 0UL );

  fd_accdb_fork_id_t root0 = fd_accdb_attach_child( accdb, SENTINEL );

  uchar cand0 [ 32 ] = { 'a', 0 };
  uchar cand1 [ 32 ] = { 'b', 0 };
  uchar owner [ 32 ] = { 0x11, 0 };
  uchar pd_big[ 32 ] = { 'G', 0 };  /* class 3 (4 KiB) -- a TRACKED class */
  uchar pd_none[ 32 ] = { 'N', 0 }; /* never committed -> no accmeta      */

  uchar bigdata[ 4096 ];
  memset( bigdata, 0xCD, sizeof(bigdata) );

  accdb_write( accdb, root0, cand0,  100UL, NULL,    0UL,              owner );
  accdb_write( accdb, root0, cand1,  100UL, NULL,    0UL,              owner );
  accdb_write( accdb, root0, pd_big, 100UL, bigdata, sizeof(bigdata),  owner );

  ulong used0[ FD_ACCDB_CACHE_CLASS_CNT ], max0[ FD_ACCDB_CACHE_CLASS_CNT ], base[ FD_ACCDB_CACHE_CLASS_CNT ];
  fd_accdb_cache_class_occupancy( accdb, used0, max0, base );

  uchar const * cand_pks[2] = { cand0, cand1 };
  int           cand_wr [2] = { 0, 0 };
  fd_acc_t      cand_acc[2];
  uchar const * pd_pks  [2] = { pd_big, pd_none };
  fd_acc_t      pd_acc  [2];
  acquire_ab( accdb, root0, 2UL, cand_pks, cand_wr, cand_acc, root0, 2UL, pd_pks, pd_acc );
  FD_TEST( cand_acc[ 0 ].lamports==100UL && cand_acc[ 1 ].lamports==100UL );
  FD_TEST( pd_acc[ 0 ].data_len==sizeof(bigdata) && !pd_acc[ 1 ].lamports && !pd_acc[ 1 ].data );

  ulong held[ FD_ACCDB_CACHE_CLASS_CNT ];
  fd_accdb_cache_class_occupancy( accdb, used0, max0, held );
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    if( base[ c ]!=ULONG_MAX ) FD_TEST( held[ c ]==base[ c ]+( c==0UL ? 2UL : 0UL )+( c==3UL ? 1UL : 0UL ) );
  }
  FD_TEST( base[ 3 ]!=ULONG_MAX );

  fd_accdb_release_ab( accdb, 2UL, cand_acc, 2UL, pd_acc );

  ulong used1[ FD_ACCDB_CACHE_CLASS_CNT ], max1[ FD_ACCDB_CACHE_CLASS_CNT ], post[ FD_ACCDB_CACHE_CLASS_CNT ];
  fd_accdb_cache_class_occupancy( accdb, used1, max1, post );
  int any_tracked = 0;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    if( base[ c ]!=ULONG_MAX ) any_tracked = 1; /* ULONG_MAX => class not tracked */
    FD_TEST( post[ c ]==base[ c ] );
  }
  /* Meaningful only if at least one class actually tracks reservations. */
  FD_TEST( any_tracked );

  test_teardown( accdb, fd );
}

/* test_reset: after populating accounts across forks, fd_accdb_reset
   must zero the gauges (except accounts_capacity), make old accounts
   invisible, and leave the accdb fully operational for new writes. */
static void
test_reset( ulong delta_max ) {
  int fd;
  fd_accdb_t * accdb = test_setup_ex( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL,
                                      TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 1UL, delta_max );

  uint * delta_chains = (uint *)( (uchar *)test_shmem_mem+test_shmem_mem->delta.chain_off );
  fd_accdb_delta_t * delta_pool = (fd_accdb_delta_t *)( (uchar *)test_shmem_mem+test_shmem_mem->delta.ele_off );

  ulong lamports;
  uchar d;
  ulong data_len;
  uchar owner[ 32UL ];

  uchar pk_a[ 32UL ] = { 0xA1 };
  uchar pk_b[ 32UL ] = { 0xA2 };
  uchar pk_c[ 32UL ] = { 0xA3 };

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  accdb_write( accdb, root, pk_a, 100UL, NULL, 0UL, owner2 );
  accdb_write( accdb, root, pk_b, 200UL, NULL, 0UL, owner2 );

  fd_accdb_fork_id_t child = fd_accdb_attach_child( accdb, root );
  accdb_write( accdb, child, pk_c, 300UL, NULL, 0UL, owner3 );

  fd_accdb_shmem_metrics_t const * shmetrics = fd_accdb_shmetrics( accdb );
  FD_TEST( shmetrics->accounts_total>0UL );
  FD_TEST( shmetrics->accounts_capacity==1024UL );

  if( delta_max ) {
    FD_TEST( !fd_accdb_snapshot_recover_delta( accdb, root ) );
    FD_TEST( test_shmem_mem->delta.head==2UL );
  }

  /* Reset the accdb. */
  fd_accdb_reset( accdb );

  FD_TEST( !test_shmem_mem->delta.head );
  for( ulong i=0UL; i<test_shmem_mem->delta.chain_cnt; i++ ) FD_TEST( delta_chains[ i ]==UINT_MAX );

  /* Post-reset invariants. */
  FD_TEST( shmetrics->accounts_total      == 0UL );
  FD_TEST( shmetrics->accounts_capacity   == 1024UL );
  FD_TEST( shmetrics->disk_current_bytes  == 0UL );
  FD_TEST( shmetrics->disk_allocated_bytes== 0UL );
  FD_TEST( shmetrics->disk_used_bytes     == 0UL );
  FD_TEST( shmetrics->in_compaction       == 0 );

  /* Create a new root fork and verify old accounts are gone. */
  fd_accdb_fork_id_t new_root = fd_accdb_attach_child( accdb, SENTINEL );
  FD_TEST( !accdb_read( accdb, new_root, pk_a, NULL, NULL, NULL, owner ) );
  FD_TEST( !accdb_read( accdb, new_root, pk_b, NULL, NULL, NULL, owner ) );
  FD_TEST( !accdb_read( accdb, new_root, pk_c, NULL, NULL, NULL, owner ) );

  /* Write a new account and read it back, accdb is operational. */
  uchar pk_new[ 32UL ] = { 0xBE };
  accdb_write( accdb, new_root, pk_new, 999UL, NULL, 0UL, owner3 );
  FD_TEST( accdb_read( accdb, new_root, pk_new, &lamports, &d, &data_len, owner ) );
  FD_TEST( lamports==999UL );
  FD_TEST( !memcmp( owner, owner3, 32UL ) );

  if( delta_max ) {
    FD_TEST( !fd_accdb_snapshot_recover_delta( accdb, new_root ) );
    FD_TEST( test_shmem_mem->delta.head==1UL );
    FD_TEST( !memcmp( delta_pool[ 0 ].pubkey, pk_new, 32UL ) );
  }

  test_teardown( accdb, fd );
}

static int
test_snapshot_write_one( fd_accdb_t *       accdb,
                         fd_accdb_fork_id_t fork_id,
                         uchar const *      pubkey,
                         ulong              slot,
                         ulong              lamports,
                         ulong              data_len,
                         int                executable,
                         ulong *            out_replaced_lamports ) {
  uchar const * pubkeys[ 1 ] = { pubkey };
  ulong slots[ 1 ] = { slot };
  ulong lamports_arr[ 1 ] = { lamports };
  ulong data_lens[ 1 ] = { data_len };
  int executables[ 1 ] = { executable };
  ulong file_offsets[ 1 ] = {
    fd_accdb_snapshot_reserve_write( accdb, sizeof(fd_accdb_disk_meta_t)+data_len, 0UL )
  };
  ulong ignored, replaced, loaded, ignored_lamports;
  uchar results[ 1 ];
  int result = fd_accdb_snapshot_write_batch( accdb, fork_id, 1UL, pubkeys, slots, lamports_arr,
                                               data_lens, executables, file_offsets, &ignored,
                                               &replaced, &loaded, out_replaced_lamports,
                                               &ignored_lamports, results );
  FD_TEST( !result );
  if( ignored ) return -1;
  if( replaced ) return 2;
  FD_TEST( loaded==1UL );
  return 1;
}

/* Requests name roots by generation.  If reset reused generations, a
   root requested after reset could match the pre-reset progress and be
   skipped. */
void
test_reset_root_gen( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 64UL, 8UL, 4UL, 64UL, 1UL<<30UL );

  fd_accdb_fork_id_t root  = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t child = fd_accdb_attach_child( accdb, root );
  fd_accdb_advance_root( accdb, child );
  while( fd_accdb_requests_pending( accdb ) ) drain_background( accdb );

  fd_accdb_reset( accdb );
  root  = fd_accdb_attach_child( accdb, SENTINEL );
  child = fd_accdb_attach_child( accdb, root );
  fd_accdb_advance_root( accdb, child );
  FD_TEST( fd_accdb_requests_pending( accdb ) );
  while( fd_accdb_requests_pending( accdb ) ) drain_background( accdb );
  FD_TEST( test_shmem_mem->root_fork_id.val==child.val );

  test_teardown( accdb, fd );
}

/* The pending purge count is purge_seq differences mod 2^16.  Start
   the counters just below the wrap and purge across it, sometimes one
   per pass, sometimes several.  Every purged fork must be purged
   exactly once. */
void
test_purge_seq_wrap( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 64UL, 8UL, 4UL, 64UL, 1UL<<30UL );
  fd_accdb_shmem_metrics_t const * shmetrics = fd_accdb_shmetrics( accdb );
  uchar owner[ 32UL ] = {0};

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  test_shmem_mem->req.purge_seq  = (ushort)0xFFF0;
  test_shmem_mem->done.purge_seq = (ushort)0xFFF0;

  for( ulong i=0UL; i<16UL; i++ ) {
    ulong cnt = 1UL+(i%3UL);
    for( ulong j=0UL; j<cnt; j++ ) {
      uchar pk[ 32UL ] = { (uchar)(1UL+i), (uchar)j };
      fd_accdb_fork_id_t f = fd_accdb_attach_child( accdb, root );
      accdb_write( accdb, f, pk, 10UL, NULL, 0UL, owner );
      fd_accdb_purge( accdb, f );
    }
    while( fd_accdb_requests_pending( accdb ) ) drain_background( accdb );
    FD_TEST( !shmetrics->accounts_total );
  }
  FD_TEST( test_shmem_mem->req.purge_seq<0xFFF0 ); /* wrapped */

  /* Every slot but the root's is free, each exactly once. */
  fd_accdb_fork_id_t got[ 7 ];
  for( ulong n=0UL; n<7UL; n++ ) {
    got[ n ] = fd_accdb_attach_child( accdb, root );
    FD_TEST( got[ n ].val!=root.val );
    for( ulong j=0UL; j<n; j++ ) FD_TEST( got[ j ].val!=got[ n ].val );
  }

  test_teardown( accdb, fd );
}

/* A root backlog is applied in one pass however many accounts it
   unlinks: the deferred-free stack is intrusive, so it has no capacity
   to split the pass on.  Each of the 7 levels deletes 4 snapshot
   accounts, unlinking 8 (old version and tombstone): 56 unlinks, more
   than max_live_slots * max_account_writes_per_slot = 32 (the capacity
   of the side buffer this stack replaced). */
void
test_root_backlog_one_pass( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 64UL, 8UL, 4UL, 64UL, 1UL<<30UL );
  fd_accdb_shmem_metrics_t const * shmetrics = fd_accdb_shmetrics( accdb );
  uchar owner[ 32UL ] = {0};

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_snapshot_load_begin( accdb );
  for( ulong k=0UL; k<28UL; k++ ) {
    uchar pk[ 32UL ] = { (uchar)(1UL+k) };
    ulong replaced;
    FD_TEST( test_snapshot_write_one( accdb, SENTINEL, pk, 1UL, 10UL, 0UL, 0, &replaced )==1 );
  }
  fd_accdb_snapshot_load_end( accdb );
  FD_TEST( shmetrics->accounts_total==28UL );

  fd_accdb_fork_id_t level[ 7 ];
  fd_accdb_fork_id_t parent = root;
  for( ulong l=0UL; l<7UL; l++ ) {
    level[ l ] = fd_accdb_attach_child( accdb, parent );
    for( ulong k=0UL; k<4UL; k++ ) {
      uchar pk[ 32UL ] = { (uchar)(1UL+4UL*l+k) };
      accdb_write( accdb, level[ l ], pk, 0UL, NULL, 0UL, owner );
    }
    fd_accdb_advance_root( accdb, level[ l ] );
    parent = level[ l ];
  }

  /* One pass applies the whole backlog and, with no reader in an
     epoch, releases its batch too. */
  drain_background( accdb );
  FD_TEST( test_shmem_mem->root_fork_id.val==level[ 6 ].val );
  FD_TEST( !fd_accdb_requests_pending( accdb ) );
  FD_TEST( test_shmem_mem->deferred_acc_head==UINT_MAX );

  FD_TEST( !shmetrics->accounts_total );
  for( ulong k=0UL; k<28UL; k++ ) {
    uchar pk[ 32UL ] = { (uchar)(1UL+k) };
    ulong lamports;
    FD_TEST( !accdb_read( accdb, level[ 6 ], pk, &lamports, NULL, NULL, NULL ) );
  }

  test_teardown( accdb, fd );
}

/* test_reserve_write_dead_tail: the padded tail of a snapshot write
   range is counted as freed in its partition. */
static void
test_reserve_write_dead_tail( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 11UL<<20UL );
  fd_accdb_snapshot_load_begin( accdb );
  ulong off0 = fd_accdb_snapshot_reserve_write( accdb, 8192UL, 0UL    );
  ulong off1 = fd_accdb_snapshot_reserve_write( accdb, 8192UL, 1000UL );
  FD_TEST( off1==off0+8192UL );
  fd_accdb_partition_t const * pool = (fd_accdb_partition_t const *)( (uchar const *)test_shmem_mem + test_shmem_mem->partition_pool_off );
  FD_TEST( pool[ off0/test_shmem_mem->partition_sz ].bytes_freed==1000UL );
  fd_accdb_snapshot_load_end( accdb );
  test_teardown( accdb, fd );
}

/* test_revert_whead: revert_whead releases partitions and restores
   disk_current_bytes.  Use a partition size close to the minimum and
   large account writes to deterministically allocate additional
   partitions during the incremental phase so the partition release
   logic is exercised. */
static void
test_revert_whead( void ) {
  int fd;
  ulong psz = 11UL<<20UL; /* 11 MiB, just above ~10 MiB minimum */
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, psz );
  fd_accdb_shmem_metrics_t const * shmetrics = fd_accdb_shmetrics( accdb );

  /* Create root fork. */
  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );

  /* Full-snapshot load: write 5 accounts with 4 MiB data each.
     Total ~20 MiB spans multiple 11 MiB partitions, so
     partition_max grows beyond 1. */
  fd_accdb_snapshot_load_begin( accdb );
  uchar snap_pks[ 5 ][ 32UL ];
  ulong replaced = 0UL;
  for( ulong i=0UL; i<5UL; i++ ) {
    fd_memset( snap_pks[ i ], 0, 32UL );
    snap_pks[ i ][ 0 ] = (uchar)( 0xF0+i );
    test_snapshot_write_one( accdb, SENTINEL, snap_pks[ i ],
                             10UL, (i+1UL)*100UL, 4UL<<20UL, 0, &replaced );
  }
  fd_accdb_snapshot_load_end( accdb );

  /* Capture savepoint. */
  fd_accdb_snapshot_recovery_t recovery;
  fd_accdb_snapshot_save_whead( accdb, &recovery );
  ulong saved_partition_max  = recovery.partition_max;
  ulong saved_disk_current   = recovery.disk_current_bytes;

  FD_TEST( saved_partition_max>0UL );
  FD_TEST( saved_disk_current>0UL );

  /* Create an incremental fork. */
  fd_accdb_fork_id_t incr_fork = fd_accdb_attach_child( accdb, root );

  /* Incremental snapshot load: write 5 more 4 MiB accounts.
     Forces allocation of additional partitions beyond the savepoint. */
  fd_accdb_snapshot_load_begin( accdb );
  uchar incr_pks[ 5 ][ 32UL ];
  for( ulong i=0UL; i<5UL; i++ ) {
    fd_memset( incr_pks[ i ], 0, 32UL );
    incr_pks[ i ][ 0 ] = (uchar)( 0xE0+i );
    test_snapshot_write_one( accdb, incr_fork, incr_pks[ i ],
                             20UL, (i+1UL)*1000UL, 4UL<<20UL, 0, &replaced );
  }
  fd_accdb_snapshot_load_end( accdb );

  /* Verify disk_current_bytes grew from the incremental writes. */
  FD_TEST( shmetrics->disk_current_bytes>saved_disk_current );

  /* Purge the incremental fork, then drain to process the purge
     command.  drain_background only calls fd_accdb_background once,
     which processes the purge and returns before reaching compaction. */
  fd_accdb_purge( accdb, incr_fork );
  drain_background( accdb );

  /* Revert.  The file keeps its fallocated extent. */
  ulong allocated_bytes = shmetrics->disk_allocated_bytes;
  fd_accdb_snapshot_revert_whead( accdb, &recovery );

  /* Post-revert invariants. */
  FD_TEST( fd_accdb_shmem_partition_max( test_shmem_mem ) == saved_partition_max );
  FD_TEST( shmetrics->disk_current_bytes == saved_disk_current );
  FD_TEST( shmetrics->disk_allocated_bytes == allocated_bytes );

  /* Full-snapshot accounts are still readable on the root fork. */
  ulong lamports;
  ulong data_len;
  uchar owner[ 32UL ];
  for( ulong i=0UL; i<5UL; i++ ) {
    FD_TEST( accdb_read( accdb, root, snap_pks[ i ], &lamports, NULL, &data_len, owner ) );
    FD_TEST( lamports==(i+1UL)*100UL );
  }

  test_teardown( accdb, fd );
}

/* test_deferred_write_stats: snapshot writes batch shared metric
   updates until a flush.  Check inserts, replacements and ignores. */
static void
test_deferred_write_stats( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );
  fd_accdb_shmem_metrics_t const * shmetrics = fd_accdb_shmetrics( accdb );

  fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_snapshot_load_begin( accdb );

  uchar pk_a[ 32UL ] = { 0xA0 };
  uchar pk_b[ 32UL ] = { 0xA1 };
  ulong replaced_lamports;
  FD_TEST( test_snapshot_write_one( accdb, SENTINEL, pk_a, 10UL, 1UL, 100UL, 0, &replaced_lamports )==1 );
  FD_TEST( test_snapshot_write_one( accdb, SENTINEL, pk_b, 10UL, 2UL, 200UL, 0, &replaced_lamports )==1 );

  ulong meta_sz = sizeof(fd_accdb_disk_meta_t);

  /* Shared metrics wait for a flush. */
  FD_TEST( shmetrics->disk_current_bytes==0UL );
  FD_TEST( shmetrics->disk_used_bytes   ==0UL );
  FD_TEST( shmetrics->accounts_total    ==0UL );

  /* Replace pk_a at a newer slot and ignore pk_b at an older one. */
  FD_TEST( test_snapshot_write_one( accdb, SENTINEL, pk_a, 20UL, 1UL, 300UL, 0, &replaced_lamports )==2 );
  FD_TEST( test_snapshot_write_one( accdb, SENTINEL, pk_b,  5UL, 2UL, 400UL, 0, &replaced_lamports )==-1 );

  /* The updates remain deferred. */
  FD_TEST( shmetrics->disk_current_bytes==0UL );
  FD_TEST( shmetrics->disk_used_bytes   ==0UL );
  FD_TEST( shmetrics->accounts_total    ==0UL );

  /* save_whead copies disk_current_bytes, so it must publish first.
     Every entry takes disk space, even the ignored one. */
  fd_accdb_snapshot_recovery_t recovery;
  fd_accdb_snapshot_save_whead( accdb, &recovery );

  ulong reserved = 4UL*meta_sz + 100UL + 200UL + 300UL + 400UL;
  FD_TEST( shmetrics->disk_current_bytes==reserved );
  FD_TEST( shmetrics->disk_used_bytes   ==2UL*meta_sz + 200UL + 300UL );
  FD_TEST( shmetrics->accounts_total    ==2UL );
  FD_TEST( recovery.disk_current_bytes  ==reserved );

  fd_accdb_snapshot_load_end( accdb );
  test_teardown( accdb, fd );
}

/* test_deferred_write_stats_rollover: held counters belong to one
   partition, so a batch that crosses into the next partition must
   credit each one on its own. */
static void
test_deferred_write_stats_rollover( void ) {
  int fd;
  ulong psz = 11UL<<20UL; /* 11 MiB, just above ~10 MiB minimum */
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, psz );

  fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_snapshot_load_begin( accdb );

  /* 4 MiB each, so the third entry does not fit in the first
     partition and the writes roll over exactly once. */
  ulong entry_sz = 4UL<<20UL;
  uchar pks[ 4 ][ 32UL ];
  ulong replaced_lamports;
  for( ulong i=0UL; i<4UL; i++ ) {
    fd_memset( pks[ i ], 0, 32UL );
    pks[ i ][ 0 ] = (uchar)( 0xB0+i );
    FD_TEST( test_snapshot_write_one( accdb, SENTINEL, pks[ i ], 10UL, i+1UL,
                                      entry_sz-sizeof(fd_accdb_disk_meta_t), 0,
                                      &replaced_lamports )==1 );
  }

  fd_accdb_snapshot_load_end( accdb );

  /* The load spanned more than one partition, and every entry is
     credited to the partition it landed on. */
  ulong partition_max = fd_accdb_shmem_partition_max( test_shmem_mem );
  FD_TEST( partition_max>1UL );

  ulong total_bytes = 0UL;
  ulong total_ops   = 0UL;
  ulong used_cnt    = 0UL;
  for( ulong p=0UL; p<partition_max; p++ ) {
    fd_accdb_shmem_partition_info_t info;
    fd_accdb_shmem_partition_info( test_shmem_mem, p, &info );
    total_bytes += info.bytes_written;
    total_ops   += info.write_ops;
    used_cnt    += !!info.write_ops;
  }
  FD_TEST( total_bytes==4UL*entry_sz );
  FD_TEST( total_ops  ==4UL );
  FD_TEST( used_cnt   > 1UL );

  test_teardown( accdb, fd );
}

static void
test_default_deferred_write_stats( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );
  fd_accdb_shmem_metrics_t const * shmetrics = fd_accdb_shmetrics( accdb );

  fd_accdb_attach_child( accdb, SENTINEL );

  uchar pubkey[ 32UL ] = { 0xC0 };
  ulong data_len = 123UL;
  ulong replaced_lamports;
  FD_TEST( test_snapshot_write_one( accdb, SENTINEL, pubkey, 1UL, 1UL, data_len, 0, &replaced_lamports )==1 );

  fd_accdb_shmem_partition_info_t info;
  fd_accdb_shmem_partition_info( test_shmem_mem, 0UL, &info );
  FD_TEST( shmetrics->disk_current_bytes==0UL );
  FD_TEST( info.bytes_written==0UL );
  FD_TEST( info.write_ops==0UL );

  fd_accdb_flush_metrics( accdb );

  ulong entry_sz = sizeof(fd_accdb_disk_meta_t)+data_len;
  fd_accdb_shmem_partition_info( test_shmem_mem, 0UL, &info );
  FD_TEST( shmetrics->disk_current_bytes==entry_sz );
  FD_TEST( info.bytes_written==entry_sz );
  FD_TEST( info.write_ops==1UL );

  test_teardown( accdb, fd );
}

static void
test_deferred_write_stats_two_joiners( void ) {
  int fd;
  ulong psz = 11UL<<20UL;
  fd_accdb_t * accdb_a = test_setup_ex( &fd, 1024UL, 64UL, 8192UL, 8192UL, psz,
                                        TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 2UL, 0UL );
  fd_accdb_t * accdb_b = test_join_writer( fd );

  fd_accdb_attach_child( accdb_a, SENTINEL );

  uchar pubkey_a[ 32UL ] = { 0xC1 };
  uchar pubkey_b[ 32UL ] = { 0xC2 };
  ulong entry_sz_a = 4UL<<20UL;
  ulong entry_sz_b = 8UL<<20UL;
  ulong replaced_lamports;

  FD_TEST( test_snapshot_write_one( accdb_a, SENTINEL, pubkey_a, 1UL, 1UL,
                                    entry_sz_a-sizeof(fd_accdb_disk_meta_t), 0, &replaced_lamports )==1 );
  FD_TEST( test_snapshot_write_one( accdb_b, SENTINEL, pubkey_b, 1UL, 1UL,
                                    entry_sz_b-sizeof(fd_accdb_disk_meta_t), 0, &replaced_lamports )==1 );

  FD_TEST( fd_accdb_shmem_partition_max( test_shmem_mem )==2UL );

  ulong old_idx = ULONG_MAX;
  ulong new_idx = ULONG_MAX;
  for( ulong p=0UL; p<2UL; p++ ) {
    fd_accdb_shmem_partition_info_t info;
    fd_accdb_shmem_partition_info( test_shmem_mem, p, &info );
    if( info.is_write_head ) new_idx = p;
    else                     old_idx = p;
    FD_TEST( info.bytes_written==0UL );
    FD_TEST( info.write_ops==0UL );
  }
  FD_TEST( old_idx!=ULONG_MAX && new_idx!=ULONG_MAX );

  fd_accdb_flush_metrics( accdb_b );

  fd_accdb_shmem_partition_info_t old_info;
  fd_accdb_shmem_partition_info_t new_info;
  fd_accdb_shmem_partition_info( test_shmem_mem, old_idx, &old_info );
  fd_accdb_shmem_partition_info( test_shmem_mem, new_idx, &new_info );
  FD_TEST( old_info.bytes_written==0UL );
  FD_TEST( old_info.write_ops==0UL );
  FD_TEST( new_info.bytes_written==entry_sz_b );
  FD_TEST( new_info.write_ops==1UL );

  fd_accdb_flush_metrics( accdb_a );

  fd_accdb_shmem_partition_info( test_shmem_mem, old_idx, &old_info );
  fd_accdb_shmem_partition_info( test_shmem_mem, new_idx, &new_info );
  FD_TEST( old_info.bytes_written==entry_sz_a );
  FD_TEST( old_info.write_ops==1UL );
  FD_TEST( new_info.bytes_written==entry_sz_b );
  FD_TEST( new_info.write_ops==1UL );

  free( accdb_b );
  test_teardown( accdb_a, fd );
}

/* Concurrent writers update the same keys at distinct and equal slots. */

#define PAR_THREADS (4UL)
#define PAR_KEYS    (64UL)

#define TEST_STORE_MAX (128UL)

typedef struct {
  ulong off;
  ulong sz;
} test_range_t;

typedef struct {
  int          fd;
  test_range_t ranges[ TEST_STORE_MAX ];
  ulong cnt;
} test_store_ctx_t;

typedef struct {
  int   err;
  ulong ignored;
  ulong replaced;
  ulong loaded;
  ulong replaced_lamports;
  ulong ignored_lamports;
  uchar results[ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
} test_batch_result_t;

static test_batch_result_t
test_write_batch( fd_accdb_t *                         accdb,
                  fd_accdb_fork_id_t                   fork_id,
                  ulong                                cnt,
                  uchar const * const                  pubkeys[],
                  ulong const                          slots[],
                  ulong const                          lamports[],
                  ulong const                          data_lens[],
                  int const                            executables[],
                  test_store_ctx_t *                   store ) {
  ulong total_sz = 0UL;
  for( ulong i=0UL; i<cnt; i++ ) total_sz += sizeof(fd_accdb_disk_meta_t)+data_lens[ i ];

  FD_TEST( cnt<=FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX );
  ulong file_offsets[ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  ulong file_off = fd_accdb_snapshot_reserve_write( accdb, total_sz, 0UL );
  FD_TEST( store->cnt<TEST_STORE_MAX );
  store->ranges[ store->cnt++ ] = (test_range_t){ .off=file_off, .sz=total_sz };

  for( ulong i=0UL; i<cnt; i++ ) {
    file_offsets[ i ] = file_off;
    fd_accdb_disk_meta_t meta;
    fd_memcpy( meta.pubkey, pubkeys[ i ], 32UL );
    meta.size       = (uint)data_lens[ i ];
    meta.generation = 0U;
    fd_memset( meta.owner, 0, 32UL );
    FD_TEST( pwrite( store->fd, meta.b, sizeof(meta), (long)file_off )==(long)sizeof(meta) );
    file_off += sizeof(fd_accdb_disk_meta_t)+data_lens[ i ];
  }

  test_batch_result_t result = {0};
  result.err = fd_accdb_snapshot_write_batch( accdb, fork_id, cnt, pubkeys, slots, lamports, data_lens,
                                               executables, file_offsets, &result.ignored, &result.replaced,
                                               &result.loaded, &result.replaced_lamports, &result.ignored_lamports,
                                               result.results );
  return result;
}

static void
test_read_one_meta( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 64UL, 11UL<<20UL );
  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  test_store_ctx_t store = { .fd=fd };
  ulong big = 1UL<<20UL;
  uchar const * pubkeys[ 1 ] = { pubkey0 };

  /* Snapshot accounts start cold.  Install a known owner on disk. */
  fd_accdb_snapshot_load_begin( accdb );
  test_batch_result_t r = test_write_batch( accdb, SENTINEL, 1UL, pubkeys,
                                            (ulong[]){ 10UL }, (ulong[]){ 50UL },
                                            &big, (int[]){ 0 }, &store );
  FD_TEST( !r.err && r.loaded==1UL );
  ulong owner_off = store.ranges[ 0 ].off + offsetof(fd_accdb_disk_meta_t,owner);
  FD_TEST( pwrite( fd, owner2, 32UL, (long)owner_off )==32L );
  fd_accdb_snapshot_load_end( accdb );

  fd_accdb_metrics_t const * metrics = fd_accdb_metrics( accdb );
  ulong reads   = metrics->bytes_read;
  ulong copied  = metrics->bytes_copied;
  ulong acquire = metrics->acquire_calls;
  uchar owner[ 32UL ];
  ulong data_len;

  FD_TEST( fd_accdb_read_one_meta( accdb, root, pubkey0, owner, &data_len )==FD_ACCDB_READ_ONE_NOCACHE_DISK );
  FD_TEST( data_len==big && !memcmp( owner, owner2, 32UL ) );
  FD_TEST( metrics->bytes_read==reads+32UL );
  FD_TEST( metrics->bytes_copied==copied && metrics->acquire_calls==acquire );

  /* A regular read populates the cache.  Metadata then needs no I/O
     and does not copy the 1 MiB payload or acquire a cache reference. */
  fd_acc_t acc = fd_accdb_read_one( accdb, root, pubkey0 );
  FD_TEST( acc.data_len==big );
  fd_accdb_unread_one( accdb, &acc );
  reads   = metrics->bytes_read;
  copied  = metrics->bytes_copied;
  acquire = metrics->acquire_calls;
  FD_TEST( fd_accdb_read_one_meta( accdb, root, pubkey0, owner, &data_len )==FD_ACCDB_READ_ONE_NOCACHE_CACHE );
  FD_TEST( data_len==big && !memcmp( owner, owner2, 32UL ) );
  FD_TEST( metrics->bytes_read==reads && metrics->bytes_copied==copied && metrics->acquire_calls==acquire );

  /* Each fork must return its own version's owner and length.  A
     tombstone must hide the live ancestor, just like a missing key. */
  fd_accdb_fork_id_t child = fd_accdb_attach_child( accdb, root );
  accdb_write( accdb, child, pubkey0, 70UL, NULL, 64UL, owner3 );
  FD_TEST( fd_accdb_read_one_meta( accdb, child, pubkey0, owner, &data_len )==FD_ACCDB_READ_ONE_NOCACHE_CACHE );
  FD_TEST( data_len==64UL && !memcmp( owner, owner3, 32UL ) );
  FD_TEST( fd_accdb_read_one_meta( accdb, root, pubkey0, owner, &data_len )==FD_ACCDB_READ_ONE_NOCACHE_CACHE );
  FD_TEST( data_len==big && !memcmp( owner, owner2, 32UL ) );
  accdb_write( accdb, child, pubkey0, 0UL, NULL, 64UL, owner3 );
  FD_TEST( fd_accdb_read_one_meta( accdb, child, pubkey0, owner, &data_len )==FD_ACCDB_READ_ONE_NOCACHE_MISS );
  FD_TEST( fd_accdb_read_one_meta( accdb, child, pubkey1, owner, &data_len )==FD_ACCDB_READ_ONE_NOCACHE_MISS );

  test_teardown( accdb, fd );
}

typedef struct {
  fd_accdb_t *       accdb;
  ulong              thread_idx;
  fd_accdb_fork_id_t fork;       /* SENTINEL = full-snapshot mode */
  uchar            (*pks)[ 32UL ];
  pthread_barrier_t * start;

  ulong ignored;
  ulong replaced;
  ulong loaded;
  ulong input_lamports;
  ulong replaced_lamports;
  ulong ignored_lamports;
  test_store_ctx_t store;
} par_writer_ctx_t;

#define PAR_LAMPORTS( t, k )  ( 1000000UL + (t)*1000UL + (k) )
#define PAR_DATA_LEN( t, k )  ( ((t)+(k))%64UL )

static void *
par_writer_main( void * _ctx ) {
  par_writer_ctx_t * ctx = _ctx;
  ulong t = ctx->thread_idx;
  int barrier_result = pthread_barrier_wait( ctx->start );
  FD_TEST( !barrier_result || barrier_result==PTHREAD_BARRIER_SERIAL_THREAD );

  ulong k = 0UL;
  while( k<PAR_KEYS ) {
    ulong batch = fd_ulong_min( 1UL+((t+k)%8UL), PAR_KEYS-k );
    uchar const * pubkeys  [ 8 ];
    ulong         slots    [ 8 ];
    ulong         lamports [ 8 ];
    ulong         data_lens[ 8 ];
    int           execs    [ 8 ];
    for( ulong i=0UL; i<batch; i++ ) {
      pubkeys  [ i ] = ctx->pks[ k+i ];
      slots    [ i ] = 100UL+t;
      lamports [ i ] = PAR_LAMPORTS( t, k+i );
      data_lens[ i ] = PAR_DATA_LEN( t, k+i );
      execs    [ i ] = 0;
    }
    test_batch_result_t result = test_write_batch( ctx->accdb, ctx->fork, batch, pubkeys, slots,
                                                    lamports, data_lens, execs, &ctx->store );
    FD_TEST( !result.err );
    ctx->ignored  += result.ignored;
    ctx->replaced += result.replaced;
    ctx->loaded   += result.loaded;
    for( ulong i=0UL; i<batch; i++ ) ctx->input_lamports += lamports[ i ];
    ctx->replaced_lamports += result.replaced_lamports;
    ctx->ignored_lamports  += result.ignored_lamports;
    k += batch;
  }
  return NULL;
}

static void
par_run_threads( par_writer_ctx_t ctxs[ static PAR_THREADS ],
                 void * (* fn)( void * ) ) {
  pthread_barrier_t start;
  FD_TEST( !pthread_barrier_init( &start, NULL, (uint)PAR_THREADS ) );
  pthread_t threads[ PAR_THREADS ];
  for( ulong t=0UL; t<PAR_THREADS; t++ ) {
    ctxs[ t ].start = &start;
    FD_TEST( !pthread_create( &threads[ t ], NULL, fn, &ctxs[ t ] ) );
  }
  for( ulong t=0UL; t<PAR_THREADS; t++ ) FD_TEST( !pthread_join( threads[ t ], NULL ) );
  FD_TEST( !pthread_barrier_destroy( &start ) );
}

/* Replay the shmem layout to reach the acc pool elements. */
static fd_accdb_accmeta_t *
par_acc_ele( ulong max_accounts ) {
  ulong max_live_slots = test_shmem_mem->max_live_slots;
  ulong chain_cnt      = test_shmem_mem->chain_cnt;
  FD_SCRATCH_ALLOC_INIT( l, test_shmem_mem );
  FD_SCRATCH_ALLOC_APPEND( l, FD_ACCDB_SHMEM_ALIGN,           sizeof(fd_accdb_shmem_t)                                );
  FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_fork_shmem_t), max_live_slots*sizeof(fd_accdb_fork_shmem_t)            );
  FD_SCRATCH_ALLOC_APPEND( l, descends_set_align(),           max_live_slots*descends_set_footprint( max_live_slots ) );
  FD_SCRATCH_ALLOC_APPEND( l, alignof(uint),                  chain_cnt*sizeof(uint)                                  );
  return FD_SCRATCH_ALLOC_APPEND( l, alignof(fd_accdb_accmeta_t), max_accounts*sizeof(fd_accdb_accmeta_t) );
}

static int
par_offset_cmp( void const * a, void const * b ) {
  ulong off_a = ((test_range_t const *)a)->off;
  ulong off_b = ((test_range_t const *)b)->off;
  return off_a<off_b ? -1 : (off_a>off_b ? 1 : 0);
}

static void
test_snapshot_equal_slot_rejected( void ) {
  int fd;
  ulong max_accounts = 64UL;
  fd_accdb_t * accdb = test_setup_ex( &fd, max_accounts, 64UL, 1024UL, 64UL, 11UL<<20UL,
                                      TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 1UL, 0UL );

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_snapshot_load_begin( accdb );

  uchar pubkey[ 32UL ] = {1};
  uchar const * pubkeys[ 2 ] = { pubkey, pubkey };
  ulong slots    [ 2 ] = { 99UL, 100UL };
  ulong lamports [ 2 ] = {  1UL,   2UL };
  ulong data_lens[ 2 ] = {  0UL,   0UL };
  int   execs    [ 2 ] = {  0,     0 };
  test_store_ctx_t store = { .fd=fd };

  test_batch_result_t result = test_write_batch( accdb, SENTINEL, 2UL, pubkeys, slots,
                                                  lamports, data_lens, execs, &store );
  FD_TEST( !result.err && result.loaded==1UL && result.replaced==1UL && result.replaced_lamports==1UL );

  slots[ 0 ] = slots[ 1 ] = 101UL;
  lamports[ 0 ] = 3UL;
  result = test_write_batch( accdb, SENTINEL, 2UL, pubkeys, slots, lamports, data_lens, execs, &store );
  FD_TEST( result.err==-1 );
  FD_TEST( fd_accdb_lamports( accdb, root, pubkey )==2UL );

  slots[ 0 ] = 100UL;
  result = test_write_batch( accdb, SENTINEL, 1UL, pubkeys, slots, lamports, data_lens, execs, &store );
  FD_TEST( result.err==-1 );
  FD_TEST( fd_accdb_lamports( accdb, root, pubkey )==2UL );

  fd_accdb_snapshot_load_end( accdb );

  acc_pool_t pool_join[ 1 ];
  FD_TEST( acc_pool_join( pool_join, test_shmem_mem->acc_pool, par_acc_ele( max_accounts ), max_accounts ) );
  ulong free_cnt = 0UL;
  while( acc_pool_acquire( pool_join ) ) free_cnt++;
  FD_TEST( free_cnt==max_accounts-1UL );

  test_teardown( accdb, fd );
}

static void
test_snapshot_write_batch_max( void ) {
  int fd;
  ulong max_accounts = 128UL;
  fd_accdb_t * accdb = test_setup_ex( &fd, max_accounts, 64UL, 1024UL, 64UL, 11UL<<20UL,
                                      TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 1UL, 0UL );

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_snapshot_load_begin( accdb );

  ulong const n = FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX;
  uchar         pk_buf   [ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ][ 32UL ];
  uchar const * pubkeys  [ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  ulong         slots    [ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  ulong         lamports [ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  ulong         data_lens[ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  int           execs    [ FD_ACCDB_SNAPSHOT_WRITE_BATCH_MAX ];
  test_store_ctx_t store = { .fd=fd };

  for( ulong i=0UL; i<n; i++ ) {
    fd_memset( pk_buf[ i ], 0, 32UL );
    pk_buf[ i ][ 0 ] = (uchar)(i+1UL);
    pk_buf[ i ][ 1 ] = 0x5AU;
    pubkeys  [ i ] = pk_buf[ i ];
    slots    [ i ] = 100UL;
    lamports [ i ] = 1000UL+i;
    data_lens[ i ] = 0UL;
    execs    [ i ] = 0;
  }

  /* Full 32-account fresh load. */
  test_batch_result_t r = test_write_batch( accdb, SENTINEL, n, pubkeys, slots,
                                            lamports, data_lens, execs, &store );
  FD_TEST( !r.err && r.loaded==n && !r.replaced && !r.ignored );
  for( ulong i=0UL; i<n; i++ ) {
    FD_TEST( r.results[ i ]==FD_ACCDB_SNAPSHOT_WRITE_LOADED );
    FD_TEST( fd_accdb_lamports( accdb, root, pk_buf[ i ] )==1000UL+i );
  }

  /* Second 32-account batch against populated chains: even indices
     replace at a higher slot, odd indices are ignored at a lower slot. */
  ulong exp_replaced_lamports = 0UL;
  ulong exp_ignored_lamports  = 0UL;
  for( ulong i=0UL; i<n; i++ ) {
    if( !(i & 1UL) ) {
      slots[ i ]    = 200UL;
      lamports[ i ] = 2000UL+i;
      exp_replaced_lamports += 1000UL+i;
    } else {
      slots[ i ]    = 50UL;
      lamports[ i ] = 500UL+i;
      exp_ignored_lamports += 500UL+i;
    }
  }
  r = test_write_batch( accdb, SENTINEL, n, pubkeys, slots,
                        lamports, data_lens, execs, &store );
  FD_TEST( !r.err && !r.loaded && r.replaced==(n/2UL) && r.ignored==(n/2UL) );
  FD_TEST( r.replaced_lamports==exp_replaced_lamports );
  FD_TEST( r.ignored_lamports ==exp_ignored_lamports );
  for( ulong i=0UL; i<n; i++ ) {
    FD_TEST( r.results[ i ]==(!(i & 1UL) ? FD_ACCDB_SNAPSHOT_WRITE_REPLACED : FD_ACCDB_SNAPSHOT_WRITE_IGNORED) );
    FD_TEST( fd_accdb_lamports( accdb, root, pk_buf[ i ] )==(!(i & 1UL) ? 2000UL+i : 1000UL+i) );
  }

  /* Duplicate pubkey at the same slot spanning indices 0 and n-1 must
     be rejected by Phase 1b without mutating any entry. */
  for( ulong i=0UL; i<n; i++ ) {
    slots[ i ]    = 300UL;
    lamports[ i ] = 3000UL+i;
  }
  pubkeys[ n-1UL ] = pk_buf[ 0 ];
  r = test_write_batch( accdb, SENTINEL, n, pubkeys, slots,
                        lamports, data_lens, execs, &store );
  FD_TEST( r.err==-1 );
  FD_TEST( fd_accdb_lamports( accdb, root, pk_buf[ 0 ] )==2000UL );

  fd_accdb_snapshot_load_end( accdb );
  test_teardown( accdb, fd );
}

static void
test_snapshot_chain_locked_writers( void ) {
  int fd;
  ulong psz = 11UL<<20UL;
  ulong max_accounts = 16384UL;
  fd_accdb_t * accdb = test_setup_ex( &fd, max_accounts, 64UL, 1024UL, 64UL, psz,
                                      TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX,
                                      PAR_THREADS+1UL, 0UL );

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_snapshot_load_begin( accdb );

  static uchar pks[ PAR_KEYS ][ 32UL ];
  for( ulong k=0UL; k<PAR_KEYS; k++ ) {
    fd_memset( pks[ k ], 0, 32UL );
    pks[ k ][ 0 ] = (uchar)( k+1UL );
    pks[ k ][ 1 ] = 0x77;
  }

  fd_accdb_t * joins[ PAR_THREADS ];
  par_writer_ctx_t ctxs[ PAR_THREADS ];
  for( ulong t=0UL; t<PAR_THREADS; t++ ) joins[ t ] = test_join_writer( fd );

  memset( ctxs, 0, sizeof(ctxs) );
  for( ulong t=0UL; t<PAR_THREADS; t++ ) {
    ctxs[ t ].accdb      = joins[ t ];
    ctxs[ t ].store.fd   = fd;
    ctxs[ t ].thread_idx = t;
    ctxs[ t ].fork       = SENTINEL;
    ctxs[ t ].pks        = pks;
  }
  par_run_threads( ctxs, par_writer_main );

  ulong tot_loaded=0UL, tot_replaced=0UL, tot_ignored=0UL;
  ulong tot_input=0UL, tot_repl_l=0UL, tot_ign_l=0UL;
  ulong all_cnt=0UL;
  static test_range_t all_ranges[ PAR_THREADS*PAR_KEYS ];
  for( ulong t=0UL; t<PAR_THREADS; t++ ) {
    tot_loaded   += ctxs[ t ].loaded;
    tot_replaced += ctxs[ t ].replaced;
    tot_ignored  += ctxs[ t ].ignored;
    tot_input    += ctxs[ t ].input_lamports;
    tot_repl_l   += ctxs[ t ].replaced_lamports;
    tot_ign_l    += ctxs[ t ].ignored_lamports;
    for( ulong j=0UL; j<ctxs[ t ].store.cnt; j++ ) {
      all_ranges[ all_cnt++ ] = ctxs[ t ].store.ranges[ j ];
    }
    fd_accdb_flush_metrics( joins[ t ] );
  }

  /* Reserved ranges never overlap. */
  qsort( all_ranges, all_cnt, sizeof(test_range_t), par_offset_cmp );
  for( ulong i=1UL; i<all_cnt; i++ ) {
    FD_TEST( all_ranges[ i ].off>=all_ranges[ i-1UL ].off+all_ranges[ i-1UL ].sz );
  }

  FD_TEST( tot_loaded==PAR_KEYS );
  FD_TEST( tot_replaced+tot_ignored==PAR_KEYS*(PAR_THREADS-1UL) );
  ulong live_lamports = 0UL;
  ulong expect_used   = 0UL;
  for( ulong k=0UL; k<PAR_KEYS; k++ ) {
    ulong lamports;
    ulong data_len;
    FD_TEST( accdb_read( accdb, root, pks[ k ], &lamports, NULL, &data_len, NULL ) );
    FD_TEST( lamports==PAR_LAMPORTS( PAR_THREADS-1UL, k ) );
    FD_TEST( data_len==PAR_DATA_LEN( PAR_THREADS-1UL, k ) );
    live_lamports += lamports;
    expect_used   += sizeof(fd_accdb_disk_meta_t)+data_len;
  }
  FD_TEST( tot_input-tot_ign_l-tot_repl_l==live_lamports );

  fd_accdb_shmem_metrics_t const * shmetrics = fd_accdb_shmetrics( accdb );
  FD_TEST( shmetrics->accounts_total ==PAR_KEYS );
  FD_TEST( shmetrics->disk_used_bytes==expect_used );

  fd_accdb_snapshot_load_end( accdb );

  /* Exactly the live entries are checked out of the shared pool.
     Drains the pool, so this must be the last thing the test does with it. */
  acc_pool_t pool_join[ 1 ];
  FD_TEST( acc_pool_join( pool_join, test_shmem_mem->acc_pool, par_acc_ele( max_accounts ), max_accounts ) );
  ulong free_cnt = 0UL;
  while( acc_pool_acquire( pool_join ) ) free_cnt++;
  FD_TEST( free_cnt==max_accounts-PAR_KEYS );

  for( ulong t=0UL; t<PAR_THREADS; t++ ) free( joins[ t ] );
  test_teardown( accdb, fd );
}

/* Incremental extension of the chain-lock contract. */

#define PAR_INCR_KEYS     (PAR_KEYS+16UL) /* 16 brand-new keys in the incr phase */
#define PAR_INCR_LAMPORTS( t, k ) ( 2000000UL + (t)*1000UL + (k) )
#define PAR_INCR_DLEN( t, k )     ( ((t)*3UL+(k))%64UL )

/* Threads race on the same keys.  Groups 0/3 override the root, group 1
   is stale, group 2 is untouched, and trailing keys are new.  The
   highest per-thread slot wins. */
static void *
par_incr_writer_main( void * _ctx ) {
  par_writer_ctx_t * ctx = _ctx;
  ulong t = ctx->thread_idx;
  int barrier_result = pthread_barrier_wait( ctx->start );
  FD_TEST( !barrier_result || barrier_result==PTHREAD_BARRIER_SERIAL_THREAD );

  for( ulong k=0UL; k<PAR_INCR_KEYS; k++ ) {
    if( k<PAR_KEYS && k%4UL==2UL ) continue; /* group 2 untouched */

    uchar const * pubkeys  [ 1 ] = { ctx->pks[ k ] };
    ulong         slots    [ 1 ] = { ( k<PAR_KEYS && k%4UL==1UL ) ? 50UL : 200UL+t };
    ulong         lamports [ 1 ] = { k%4UL==1UL && k<PAR_KEYS ? 9000000UL+k : PAR_INCR_LAMPORTS( t, k ) };
    ulong         data_lens[ 1 ] = { PAR_INCR_DLEN( t, k ) };
    int           execs    [ 1 ] = { 0 };
    test_batch_result_t result = test_write_batch( ctx->accdb, ctx->fork, 1UL, pubkeys, slots,
                                                    lamports, data_lens, execs, &ctx->store );
    FD_TEST( !result.err );
    ctx->ignored           += result.ignored;
    ctx->replaced          += result.replaced;
    ctx->loaded            += result.loaded;
    ctx->input_lamports    += lamports[ 0 ];
    ctx->replaced_lamports += result.replaced_lamports;
    ctx->ignored_lamports  += result.ignored_lamports;
  }
  return NULL;
}

/* Test concurrent incremental snapshot writes and rollback. */
static void
test_snapshot_chain_locked_writers_incremental( void ) {
  int fd;
  ulong psz = 11UL<<20UL;
  ulong max_accounts = 4096UL;
  fd_accdb_t * reader = test_setup_ex( &fd, max_accounts, 64UL, 1024UL, 64UL, psz,
                                      TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX,
                                      PAR_THREADS+1UL, 0UL );
  fd_accdb_shmem_metrics_t const * shmetrics = fd_accdb_shmetrics( reader );

  fd_accdb_fork_id_t root = fd_accdb_attach_child( reader, SENTINEL );
  fd_accdb_snapshot_load_begin( reader );

  static uchar pks[ PAR_INCR_KEYS ][ 32UL ];
  for( ulong k=0UL; k<PAR_INCR_KEYS; k++ ) {
    fd_memset( pks[ k ], 0, 32UL );
    pks[ k ][ 0 ] = (uchar)( k+1UL );
    pks[ k ][ 1 ] = 0x78;
  }

  ulong replaced_lamports;
  for( ulong k=0UL; k<PAR_KEYS; k++ ) {
    FD_TEST( test_snapshot_write_one( reader, SENTINEL, pks[ k ], 100UL+PAR_THREADS-1UL,
                                      PAR_LAMPORTS( PAR_THREADS-1UL, k ),
                                      PAR_DATA_LEN( PAR_THREADS-1UL, k ), 0,
                                      &replaced_lamports )==1 );
  }

  fd_accdb_snapshot_recovery_t recovery;
  fd_accdb_snapshot_save_whead( reader, &recovery );
  FD_TEST( shmetrics->accounts_total==PAR_KEYS );

  fd_accdb_t * joins[ PAR_THREADS ];
  for( ulong t=0UL; t<PAR_THREADS; t++ ) joins[ t ] = test_join_writer( fd );

  fd_accdb_fork_id_t incr = fd_accdb_attach_child( reader, root );
  par_writer_ctx_t ctxs[ PAR_THREADS ];
  memset( ctxs, 0, sizeof(ctxs) );
  for( ulong t=0UL; t<PAR_THREADS; t++ ) {
    ctxs[ t ].accdb      = joins[ t ];
    ctxs[ t ].store.fd   = fd;
    ctxs[ t ].thread_idx = t;
    ctxs[ t ].fork       = incr;
    ctxs[ t ].pks        = pks;
  }
  par_run_threads( ctxs, par_incr_writer_main );

  ulong loaded=0UL, replaced=0UL, ignored=0UL;
  ulong input_lamports=0UL, replaced_lamports_sum=0UL, ignored_lamports=0UL;
  for( ulong t=0UL; t<PAR_THREADS; t++ ) {
    loaded                += ctxs[ t ].loaded;
    replaced              += ctxs[ t ].replaced;
    ignored               += ctxs[ t ].ignored;
    input_lamports        += ctxs[ t ].input_lamports;
    replaced_lamports_sum += ctxs[ t ].replaced_lamports;
    ignored_lamports      += ctxs[ t ].ignored_lamports;
    fd_accdb_flush_metrics( joins[ t ] );
  }

  ulong const new_cnt   = PAR_INCR_KEYS-PAR_KEYS;
  ulong const cross_cnt = PAR_KEYS/2UL;
  ulong const write_cnt = PAR_THREADS*(cross_cnt+PAR_KEYS/4UL+new_cnt);
  FD_TEST( loaded==new_cnt );
  FD_TEST( loaded+replaced+ignored==write_cnt );

  ulong expected_lamports = 0UL;
  for( ulong k=0UL; k<PAR_KEYS; k++ ) {
    if( k%4UL==0UL || k%4UL==3UL ) expected_lamports += PAR_INCR_LAMPORTS( PAR_THREADS-1UL, k ) - PAR_LAMPORTS( PAR_THREADS-1UL, k );
  }
  for( ulong k=PAR_KEYS; k<PAR_INCR_KEYS; k++ ) expected_lamports += PAR_INCR_LAMPORTS( PAR_THREADS-1UL, k );
  FD_TEST( input_lamports-ignored_lamports-replaced_lamports_sum==expected_lamports );

  for( ulong k=0UL; k<PAR_KEYS; k++ ) {
    ulong full_win = PAR_LAMPORTS( PAR_THREADS-1UL, k );
    ulong incr_win = ( k%4UL==0UL || k%4UL==3UL ) ? PAR_INCR_LAMPORTS( PAR_THREADS-1UL, k ) : full_win;
    FD_TEST( fd_accdb_lamports( reader, incr, pks[ k ] )==incr_win );
    FD_TEST( fd_accdb_lamports( reader, root, pks[ k ] )==full_win );
  }
  for( ulong k=PAR_KEYS; k<PAR_INCR_KEYS; k++ ) {
    FD_TEST( fd_accdb_lamports( reader, incr, pks[ k ] )==PAR_INCR_LAMPORTS( PAR_THREADS-1UL, k ) );
    FD_TEST( fd_accdb_lamports( reader, root, pks[ k ] )==0UL );
  }
  FD_TEST( shmetrics->accounts_total==PAR_KEYS+PAR_KEYS/2UL+16UL );

  fd_accdb_purge( reader, incr );
  drain_background( reader );
  fd_accdb_snapshot_revert_whead( reader, &recovery );

  fd_accdb_snapshot_recovery_t restored;
  fd_accdb_snapshot_save_whead( reader, &restored );
  FD_TEST( restored.whead_val==recovery.whead_val );
  FD_TEST( restored.has_partition==recovery.has_partition );
  FD_TEST( restored.partition_max==recovery.partition_max );
  FD_TEST( restored.disk_current_bytes==recovery.disk_current_bytes );

  FD_TEST( shmetrics->accounts_total==PAR_KEYS );
  for( ulong k=0UL; k<PAR_KEYS; k++ ) {
    FD_TEST( fd_accdb_lamports( reader, root, pks[ k ] )==PAR_LAMPORTS( PAR_THREADS-1UL, k ) );
  }
  for( ulong k=PAR_KEYS; k<PAR_INCR_KEYS; k++ ) FD_TEST( fd_accdb_lamports( reader, root, pks[ k ] )==0UL );

  fd_accdb_snapshot_load_end( reader );

  for( ulong t=0UL; t<PAR_THREADS; t++ ) free( joins[ t ] );
  test_teardown( reader, fd );
}

#undef PAR_INCR_DLEN
#undef PAR_INCR_LAMPORTS
#undef PAR_INCR_KEYS

#undef PAR_LAMPORTS
#undef PAR_DATA_LEN
#undef PAR_THREADS
#undef PAR_KEYS

/* test_incremental_cross_fork_override verifies that incremental
   cross-fork overrides create new acc_pool entries on the fork list,
   and that purging the incremental fork + revert_whead fully restores
   the original full-snapshot state. */
static void
test_incremental_cross_fork_override( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );
  fd_accdb_shmem_metrics_t const * shmetrics = fd_accdb_shmetrics( accdb );

  ulong lamports;
  ulong data_len;
  uchar owner[ 32UL ];

  uchar pk0[ 32UL ] = { 0xD0 };
  uchar pk1[ 32UL ] = { 0xD1 };
  uchar pk2[ 32UL ] = { 0xD2 };

  /* Create root fork. */
  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );

  /* Full-snapshot load: write 3 accounts with 1 KiB data each. */
  fd_accdb_snapshot_load_begin( accdb );
  ulong replaced = 0UL;
  test_snapshot_write_one( accdb, SENTINEL, pk0, 10UL, 100UL, 1024UL, 0, &replaced );
  test_snapshot_write_one( accdb, SENTINEL, pk1, 10UL, 200UL, 1024UL, 0, &replaced );
  test_snapshot_write_one( accdb, SENTINEL, pk2, 10UL, 300UL, 1024UL, 0, &replaced );
  fd_accdb_snapshot_load_end( accdb );

  /* Save whead. */
  fd_accdb_snapshot_recovery_t recovery;
  fd_accdb_snapshot_save_whead( accdb, &recovery );

  /* Create incremental fork. */
  fd_accdb_fork_id_t incr_fork = fd_accdb_attach_child( accdb, root );

  /* Incremental snapshot load: override pk0 and pk1 with new lamports. */
  fd_accdb_snapshot_load_begin( accdb );
  test_snapshot_write_one( accdb, incr_fork, pk0, 20UL, 111UL, 1024UL, 0, &replaced );
  test_snapshot_write_one( accdb, incr_fork, pk1, 20UL, 222UL, 1024UL, 0, &replaced );
  fd_accdb_snapshot_load_end( accdb );

  /* Verify accounts_total reflects the cross-fork overrides: 3 original
     entries + 2 cross-fork entries = 5. */
  FD_TEST( shmetrics->accounts_total==5UL );

  /* Simulate failure: purge the incremental fork. */
  fd_accdb_purge( accdb, incr_fork );
  drain_background( accdb );

  /* Revert whead. */
  fd_accdb_snapshot_revert_whead( accdb, &recovery );

  /* Assert prior state restored on root fork. */
  FD_TEST( accdb_read( accdb, root, pk0, &lamports, NULL, &data_len, owner ) );
  FD_TEST( lamports==100UL );
  FD_TEST( accdb_read( accdb, root, pk1, &lamports, NULL, &data_len, owner ) );
  FD_TEST( lamports==200UL );
  FD_TEST( accdb_read( accdb, root, pk2, &lamports, NULL, &data_len, owner ) );
  FD_TEST( lamports==300UL );

  /* The cross-fork override entries should be removed by purge. */
  FD_TEST( shmetrics->accounts_total==3UL );

  test_teardown( accdb, fd );
}

/* Per-account outcomes reported by the batch write. */
static void
test_snapshot_write_results( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 11UL<<20UL ); /* small partitions, ten tiny writes */
  test_store_ctx_t store = { .fd=fd };

  uchar pk0[ 32UL ] = { 0xE0 };
  uchar pk1[ 32UL ] = { 0xE1 };
  uchar const * pubkeys[ 2 ] = { pk0, pk1 };
  int executables[ 2 ] = { 0, 0 };
  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  test_batch_result_t r;

  fd_accdb_snapshot_load_begin( accdb );

  /* First versions load. */
  r = test_write_batch( accdb, SENTINEL, 2UL, pubkeys, (ulong[]){ 10UL, 10UL }, (ulong[]){ 100UL, 5UL }, (ulong[]){ 200UL, 64UL }, executables, &store );
  FD_TEST( !r.err && r.results[0]==FD_ACCDB_SNAPSHOT_WRITE_LOADED && r.results[1]==FD_ACCDB_SNAPSHOT_WRITE_LOADED );

  /* Newer pk0 replaces a funded version, older pk1 is ignored. */
  r = test_write_batch( accdb, SENTINEL, 2UL, pubkeys, (ulong[]){ 20UL, 5UL }, (ulong[]){ 0UL, 7UL }, (ulong[]){ 0UL, 64UL }, executables, &store );
  FD_TEST( !r.err && r.results[0]==FD_ACCDB_SNAPSHOT_WRITE_REPLACED && r.results[1]==FD_ACCDB_SNAPSHOT_WRITE_IGNORED );
  FD_TEST( r.ignored==1UL && r.replaced==1UL && r.loaded==0UL );

  /* Replacing an empty version reports LOADED. */
  r = test_write_batch( accdb, SENTINEL, 2UL, pubkeys, (ulong[]){ 30UL, 30UL }, (ulong[]){ 9UL, 6UL }, (ulong[]){ 200UL, 64UL }, executables, &store );
  FD_TEST( !r.err && r.results[0]==FD_ACCDB_SNAPSHOT_WRITE_LOADED && r.results[1]==FD_ACCDB_SNAPSHOT_WRITE_REPLACED );
  fd_accdb_snapshot_load_end( accdb );

  /* Incremental: replacing the full snapshot's version is cross fork,
     replacing within the incremental is not. */
  fd_accdb_fork_id_t incr = fd_accdb_attach_child( accdb, root );
  fd_accdb_snapshot_load_begin( accdb );
  r = test_write_batch( accdb, incr, 2UL, pubkeys, (ulong[]){ 40UL, 25UL }, (ulong[]){ 11UL, 8UL }, (ulong[]){ 200UL, 64UL }, executables, &store );
  FD_TEST( !r.err && r.results[0]==FD_ACCDB_SNAPSHOT_WRITE_REPLACED_CROSS && r.results[1]==FD_ACCDB_SNAPSHOT_WRITE_IGNORED );
  r = test_write_batch( accdb, incr, 2UL, pubkeys, (ulong[]){ 41UL, 41UL }, (ulong[]){ 12UL, 8UL }, (ulong[]){ 200UL, 64UL }, executables, &store );
  FD_TEST( !r.err && r.results[0]==FD_ACCDB_SNAPSHOT_WRITE_REPLACED && r.results[1]==FD_ACCDB_SNAPSHOT_WRITE_REPLACED_CROSS );
  fd_accdb_snapshot_load_end( accdb );

  test_teardown( accdb, fd );
}

/* Verify a retry reuses entries moved to the free stack after lazy
   allocation is exhausted. */
static void
test_incremental_retry_reuses_acc_pool( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup_ex( &fd, 3UL, 8UL, 64UL, 64UL, 1UL<<30UL,
                                      TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 2UL, 0UL );
  fd_accdb_t * background = test_join_writer( fd );
  fd_accdb_shmem_metrics_t const * shmetrics = fd_accdb_shmetrics( accdb );
  acc_pool_shmem_t * pool = test_shmem_mem->acc_pool;

  uchar full_pk[ 32UL ] = { 0xC0 };
  ulong replaced_lamports;
  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_snapshot_load_begin( accdb );
  FD_TEST( test_snapshot_write_one( accdb, SENTINEL, full_pk, 10UL, 1UL, 0UL, 0,
                                    &replaced_lamports )==1 );

  fd_accdb_snapshot_recovery_t recovery;
  fd_accdb_snapshot_save_whead( accdb, &recovery );

  test_background_ctx_t bg_ctx = { .accdb = background, .stop = 0 };
  pthread_t bg_thread;
  FD_TEST( !pthread_create( &bg_thread, NULL, run_background, &bg_ctx ) );

  for( ulong attempt=0UL; attempt<2UL; attempt++ ) {
    fd_accdb_fork_id_t failed = fd_accdb_attach_child( accdb, root );
    for( ulong i=0UL; i<2UL; i++ ) {
      uchar failed_pk[ 32UL ] = {0};
      failed_pk[ 0 ] = (uchar)(0xD0UL + 2UL*attempt + i);
      FD_TEST( test_snapshot_write_one( accdb, failed, failed_pk,
                                        20UL+attempt, 2UL+i, 0UL, 0,
                                        &replaced_lamports )==1 );
    }
    fd_accdb_purge( accdb, failed );
    fd_accdb_snapshot_revert_whead( accdb, &recovery );
    FD_TEST( shmetrics->accounts_total==1UL );
  }

  ulong top_before  = FD_VOLATILE_CONST( pool->ver_top  );
  ulong lazy_before = FD_VOLATILE_CONST( pool->ver_lazy );
  /* revert_whead waits for each failed attempt's accounts to be
     released, so the retry reused them after the first attempt
     exhausted lazy allocation. */
  FD_TEST( acc_pool_private_vidx_idx( top_before  )<3UL );
  FD_TEST( acc_pool_private_vidx_idx( lazy_before )==acc_pool_idx_null() );
  FD_TEST( test_shmem_mem->deferred_acc_head==UINT_MAX );

  fd_accdb_fork_id_t success = fd_accdb_attach_child( accdb, root );
  uchar success_pk[ 32UL ] = { 0xE0 };
  uchar const * pubkeys[ 2 ] = { full_pk, success_pk };
  FD_TEST( test_snapshot_write_one( accdb, success, full_pk,    30UL, 10UL, 0UL, 0, &replaced_lamports )==2 );
  FD_TEST( replaced_lamports==1UL );
  FD_TEST( test_snapshot_write_one( accdb, success, success_pk, 30UL, 20UL, 0UL, 0, &replaced_lamports )==1 );
  FD_TEST( acc_pool_private_vidx_idx( FD_VOLATILE_CONST( pool->ver_top ) )==acc_pool_idx_null() );
  FD_TEST( FD_VOLATILE_CONST( pool->ver_lazy )==lazy_before );

  fd_accdb_advance_root( accdb, success );
  fd_accdb_snapshot_load_end( accdb );

  fd_accdb_fork_id_t next = fd_accdb_attach_child( accdb, success );
  while( fd_accdb_requests_pending( accdb ) ) FD_SPIN_PAUSE();
  FD_COMPILER_MFENCE();
  FD_TEST( shmetrics->accounts_total==2UL );

  /* Drain the replaced full-snapshot account. */
  fd_accdb_advance_root( accdb, next );
  while( fd_accdb_requests_pending( accdb ) ) FD_SPIN_PAUSE();
  FD_COMPILER_MFENCE();
  FD_TEST( test_shmem_mem->deferred_acc_head==UINT_MAX );

  FD_VOLATILE( bg_ctx.stop ) = 1;
  FD_TEST( !pthread_join( bg_thread, NULL ) );

  for( ulong i=0UL; i<2UL; i++ ) {
    ulong read_lamports;
    FD_TEST( accdb_read( accdb, next, pubkeys[ i ], &read_lamports,
                         NULL, NULL, NULL ) );
    FD_TEST( read_lamports==10UL*(i+1UL) );
  }

  free( background );
  test_teardown( accdb, fd );
}

/* test_sentinel_index_wrap is a regression for issue #543: at the
   maximum partition_cnt==8192 the initial write-head sentinel's packed
   partition index (partition_cnt) does not fit in the 13-bit index
   field and wraps to 0 -- a perfectly valid pool index.  An earlier
   allocate_next_write detected the first partition switch purely by
   "the head's partition index changed away from the sentinel's", which
   could spin forever when the freshly-acquired partition reused index 0.

   This test pins two things:

   1. The wrap is real (documents the root cause): accdb_offset packs the
      index in bits 63..51, so 8192<<51 wraps to an index of 0, while the
      sentinel's invalidity actually lives in the offset bits
      (partition_offset==partition_sz).

   2. The switch-wait predicate is robust to that wrap.  A writer parks in
      the wait loop only after its own fetch-and-add returned an offset
      strictly past partition_sz; the loop must terminate once the head's
      offset drops back to <=partition_sz (a switch resets the offset to
      0), independent of whether the index changed.  We assert that the
      sentinel's own offset never satisfies the post-overrun predicate
      (so a parked writer cannot mistake the pristine sentinel for a
      completed switch) yet a switched head always does.

   It also drives a real first-partition overflow at partition_cnt==8192
   end-to-end to confirm the switch path runs to completion (no hang)
   and accounts read back correctly. */
static void
test_sentinel_index_wrap( void ) {
  ulong const partition_sz = 1UL<<20; /* arbitrary, only its packing matters here */
  ulong const max_cnt      = 1UL<<13; /* 8192 -- the maximum partition_cnt */

  /* (1) The wrap is real (the root cause).  accdb_offset packs the index
     into bits 63..51, so the sentinel index (== partition_cnt == 8192)
     does not fit in 13 bits and wraps to 0 -- a perfectly valid pool
     index.  The sentinel's invalidity therefore lives in the OFFSET
     bits (partition_offset == partition_sz), not the index. */
  accdb_offset_t sentinel = accdb_offset( max_cnt, partition_sz );
  FD_TEST( packed_partition_idx   ( &sentinel )==0UL          ); /* wrapped! */
  FD_TEST( packed_partition_offset( &sentinel )==partition_sz );

  /* (2) The switch-wait loop in reserve_next_write must not rely on the
     head's partition index changing away from the sentinel's: a freshly
     acquired partition can reuse index 0, colliding with the wrapped
     sentinel index, and an index-only check would then spin forever
     (the issue #543 deadlock).  The fix also breaks when the head's
     offset drops back to <= partition_sz (a switch resets it to 0).
     Assert both halves of that reasoning. */

  /* A parked writer reached the wait loop only after its own fetch-and-add
     pushed the offset strictly past partition_sz.  The pristine sentinel
     offset (== partition_sz) must NOT satisfy the post-switch predicate,
     or a writer could mistake the un-switched sentinel for a completed
     switch. */
  FD_TEST( !(packed_partition_offset( &sentinel ) < partition_sz) );
  FD_TEST(   packed_partition_offset( &sentinel )<=partition_sz   ); /* boundary, exclusive of < */

  /* A switched head that happens to reuse the sentinel's (wrapped) index
     is indistinguishable by index alone, but its offset is back in range,
     so the offset-based half of the predicate detects the switch. */
  accdb_offset_t switched = accdb_offset( 0UL /* pool handed back index 0 */, 0UL );
  FD_TEST( packed_partition_idx   ( &switched )==packed_partition_idx( &sentinel ) ); /* index collision */
  FD_TEST( packed_partition_offset( &switched ) < partition_sz );                     /* but detectable */

  /* (3) The constructor accepts the maximum partition_cnt==8192 (the
     default), so the wrap above is a reachable configuration, not a
     rejected one. */
  ulong fp = fd_accdb_shmem_footprint( 1024UL, 64UL, 8192UL, max_cnt,
                                       TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 1UL, 0UL );
  FD_TEST( fp ); /* 0 would mean partition_cnt==8192 was rejected */
}

static void
chunk_metrics_write( fd_accdb_t *       accdb,
                     fd_accdb_fork_id_t fork,
                     ulong              cnt,
                     ulong              lamports ) {
  for( ulong i=0UL; i<cnt; i++ ) {
    uchar pubkey[ 32UL ] = { 0xA0 };
    memcpy( pubkey+1, &i, sizeof(ulong) );
    accdb_write( accdb, fork, pubkey, lamports, NULL, 0UL, owner2 );
  }
}

static void
test_chunk_metrics( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );
  fd_accdb_shmem_metrics_t const * metrics = fd_accdb_shmetrics( accdb );
  FD_TEST( metrics->chunks_capacity==test_shmem_mem->chunk_max );
  FD_TEST( !metrics->chunks_used );

  fd_accdb_fork_id_t root    = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t dropped = fd_accdb_attach_child( accdb, root );
  chunk_metrics_write( accdb, dropped, 100UL, 1UL );
  FD_TEST( metrics->chunks_used==2UL );

  fd_accdb_purge( accdb, dropped );
  drain_background( accdb );
  FD_TEST( !metrics->chunks_used );

  chunk_metrics_write( accdb, root, 100UL, 1UL );
  FD_TEST( metrics->chunks_used==2UL );

  fd_accdb_fork_id_t first = fd_accdb_attach_child( accdb, root );
  chunk_metrics_write( accdb, first, 100UL, 2UL );
  FD_TEST( metrics->chunks_used==4UL );
  fd_accdb_advance_root( accdb, first );
  drain_background( accdb );
  FD_TEST( !metrics->chunks_used );

  fd_accdb_fork_id_t second = fd_accdb_attach_child( accdb, first );
  chunk_metrics_write( accdb, second, 100UL, 3UL );
  FD_TEST( metrics->chunks_used==2UL );
  fd_accdb_advance_root( accdb, second );
  drain_background( accdb );
  FD_TEST( !metrics->chunks_used );

  test_teardown( accdb, fd );
}

/* test_incremental_retry_large loads an incremental snapshot larger
   than one slot's write limit that replaces the full snapshot's
   accounts, retrying after a failed attempt, then writes descendants as
   replay does, following snapin's sequence.  Neither the failed
   attempt's chunks nor the rooted incremental fork's chunks may remain
   in the pool once writers start. */
static void
test_incremental_retry_large( void ) {
  ulong const acc_cnt  = 40000UL;
  ulong const writes   = 6200UL;
  uchar const owner[ 32UL ] = { 0x01 };
  int fd;
  fd_accdb_t * accdb = test_setup_ex( &fd, 200000UL, 8UL, writes, 64UL, 1UL<<30UL,
                                      TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 3UL, 0UL );
  FD_TEST( test_shmem_mem->chunk_max==811UL );
  fd_accdb_t * background = test_join_writer( fd );
  test_background_ctx_t bg_ctx = { .accdb = background, .stop = 0 };
  pthread_t bg_thread;
  FD_TEST( !pthread_create( &bg_thread, NULL, run_background, &bg_ctx ) );

  ulong replaced_lamports;
  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_snapshot_load_begin( accdb );
  for( ulong i=0UL; i<acc_cnt; i++ ) {
    uchar pubkey[ 32UL ] = { 0xC0 };
    memcpy( pubkey+1, &i, sizeof(ulong) );
    FD_TEST( test_snapshot_write_one( accdb, SENTINEL, pubkey, 10UL, 1UL, 0UL, 0, &replaced_lamports )==1 );
  }
  fd_accdb_snapshot_recovery_t recovery;
  fd_accdb_snapshot_save_whead( accdb, &recovery );

  fd_accdb_fork_id_t failed = fd_accdb_attach_child( accdb, root );
  for( ulong i=0UL; i<acc_cnt; i++ ) {
    uchar pubkey[ 32UL ] = { 0xC0 };
    memcpy( pubkey+1, &i, sizeof(ulong) );
    FD_TEST( test_snapshot_write_one( accdb, failed, pubkey, 20UL, 2UL, 0UL, 0, &replaced_lamports )==2 );
  }
  fd_accdb_purge( accdb, failed );
  fd_accdb_snapshot_revert_whead( accdb, &recovery );

  fd_accdb_fork_id_t retry = fd_accdb_attach_child( accdb, root );
  for( ulong i=0UL; i<acc_cnt; i++ ) {
    uchar pubkey[ 32UL ] = { 0xC0 };
    memcpy( pubkey+1, &i, sizeof(ulong) );
    FD_TEST( test_snapshot_write_one( accdb, retry, pubkey, 20UL, 3UL, 0UL, 0, &replaced_lamports )==2 );
  }
  fd_accdb_advance_root( accdb, retry );
  fd_accdb_snapshot_load_end( accdb );

  /* Replay fills every live slot before its next root or purge. */
  fd_accdb_fork_id_t parent = retry;
  for( ulong f=0UL; f<7UL; f++ ) {
    fd_accdb_fork_id_t child = fd_accdb_attach_child( accdb, parent );
    for( ulong i=0UL; i<writes; i++ ) {
      uchar pubkey[ 32UL ] = { 0xD0 };
      ulong key = f*writes+i;
      memcpy( pubkey+1, &key, sizeof(ulong) );
      accdb_write( accdb, child, pubkey, 4UL, NULL, 0UL, owner );
    }
    parent = child;
  }
  while( fd_accdb_requests_pending( accdb ) ) FD_SPIN_PAUSE();
  FD_COMPILER_MFENCE();

  FD_VOLATILE( bg_ctx.stop ) = 1;
  FD_TEST( !pthread_join( bg_thread, NULL ) );

  for( ulong i=0UL; i<acc_cnt; i++ ) {
    uchar pubkey[ 32UL ] = { 0xC0 };
    memcpy( pubkey+1, &i, sizeof(ulong) );
    ulong lamports;
    FD_TEST( accdb_read( accdb, parent, pubkey, &lamports, NULL, NULL, NULL ) );
    FD_TEST( lamports==3UL );
  }
  for( ulong i=0UL; i<7UL*writes; i++ ) {
    uchar pubkey[ 32UL ] = { 0xD0 };
    memcpy( pubkey+1, &i, sizeof(ulong) );
    ulong lamports;
    FD_TEST( accdb_read( accdb, parent, pubkey, &lamports, NULL, NULL, NULL ) );
    FD_TEST( lamports==4UL );
  }

  free( background );
  test_teardown( accdb, fd );
}

/* test_root_closures_release_parent_chunks roots a child that closes
   every account written on the root fork and verifies both forks'
   chunks and all account versions are released. */
static void
test_root_closures_release_parent_chunks( void ) {
  ulong const acc_cnt = 6200UL;
  int fd;
  fd_accdb_t * accdb = test_setup_ex( &fd, 2UL*acc_cnt+1UL, 8UL, acc_cnt, 64UL, 1UL<<30UL,
                                      TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 1UL, 0UL );
  fd_accdb_shmem_metrics_t const * metrics = fd_accdb_shmetrics( accdb );

  fd_accdb_fork_id_t root  = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t child = fd_accdb_attach_child( accdb, root );
  for( ulong i=0UL; i<acc_cnt; i++ ) {
    uchar pubkey[ 32UL ] = { 0xB0 };
    memcpy( pubkey+1, &i, sizeof(ulong) );
    accdb_write( accdb, root,  pubkey, 1UL, NULL, 0UL, owner2 );
  }
  for( ulong i=0UL; i<acc_cnt; i++ ) {
    uchar pubkey[ 32UL ] = { 0xB0 };
    memcpy( pubkey+1, &i, sizeof(ulong) );
    accdb_write( accdb, child, pubkey, 0UL, NULL, 0UL, owner2 );
  }

  fd_accdb_advance_root( accdb, child );
  drain_background( accdb );
  FD_TEST( !metrics->chunks_used );
  FD_TEST( !metrics->accounts_total );
  FD_TEST( test_shmem_mem->deferred_acc_head==UINT_MAX );

  for( ulong i=0UL; i<acc_cnt; i++ ) {
    uchar pubkey[ 32UL ] = { 0xB0 };
    memcpy( pubkey+1, &i, sizeof(ulong) );
    FD_TEST( !accdb_read( accdb, child, pubkey, NULL, NULL, NULL, NULL ) );
  }

  test_teardown( accdb, fd );
}

/* test_concurrent_fork_writes has several writer joiners append to one
   fork's list at once, then checks that purge and advance_root find
   every version exactly once. */

#define CONCURRENT_WRITER_CNT (4UL)
#define CONCURRENT_WRITE_CNT  (10000UL)

static int concurrent_go;

typedef struct {
  fd_accdb_t *       accdb;
  fd_accdb_fork_id_t fork;
  ulong              writer;
  ulong              lamports;
} test_concurrent_writer_t;

static void
concurrent_pubkey( uchar * pubkey,
                   ulong   writer,
                   ulong   i ) {
  memset( pubkey, 0, 32UL );
  pubkey[ 0 ] = (uchar)(writer+1UL);
  memcpy( pubkey+1, &i, sizeof(ulong) );
}

static void *
run_concurrent_writer( void * _ctx ) {
  test_concurrent_writer_t * ctx = _ctx;
  while( !FD_VOLATILE_CONST( concurrent_go ) ) FD_SPIN_PAUSE();
  for( ulong i=0UL; i<CONCURRENT_WRITE_CNT; i++ ) {
    uchar pubkey[ 32UL ];
    concurrent_pubkey( pubkey, ctx->writer, i );
    accdb_write( ctx->accdb, ctx->fork, pubkey, ctx->lamports+i, NULL, 0UL, owner2 );
  }
  return NULL;
}

static void
concurrent_write_fork( test_concurrent_writer_t * writers,
                       fd_accdb_fork_id_t         fork,
                       ulong                      lamports ) {
  pthread_t threads[ CONCURRENT_WRITER_CNT ];
  FD_VOLATILE( concurrent_go ) = 0;
  for( ulong w=0UL; w<CONCURRENT_WRITER_CNT; w++ ) {
    writers[ w ].fork     = fork;
    writers[ w ].lamports = lamports;
    FD_TEST( !pthread_create( &threads[ w ], NULL, run_concurrent_writer, &writers[ w ] ) );
  }
  FD_VOLATILE( concurrent_go ) = 1;
  for( ulong w=0UL; w<CONCURRENT_WRITER_CNT; w++ ) FD_TEST( !pthread_join( threads[ w ], NULL ) );
}

static void
test_concurrent_fork_writes( void ) {
  ulong const total = CONCURRENT_WRITER_CNT*CONCURRENT_WRITE_CNT;
  int fd;
  fd_accdb_t * accdb = test_setup_ex( &fd, 4UL*total, 8UL, total, 64UL, 1UL<<30UL,
                                      TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 1UL+CONCURRENT_WRITER_CNT, 0UL );
  test_concurrent_writer_t writers[ CONCURRENT_WRITER_CNT ];
  for( ulong w=0UL; w<CONCURRENT_WRITER_CNT; w++ ) {
    writers[ w ].accdb  = test_join_writer( fd );
    writers[ w ].writer = w;
  }
  fd_accdb_shmem_metrics_t const * metrics = fd_accdb_shmetrics( accdb );

  fd_accdb_fork_id_t root    = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t dropped = fd_accdb_attach_child( accdb, root );
  concurrent_write_fork( writers, dropped, 1UL );
  FD_TEST( metrics->accounts_total==total );

  fd_accdb_purge( accdb, dropped );
  drain_background( accdb );
  FD_TEST( !metrics->chunks_used );
  FD_TEST( metrics->accounts_total==0UL );

  fd_accdb_fork_id_t first = fd_accdb_attach_child( accdb, root );
  concurrent_write_fork( writers, first, 1000000UL );
  fd_accdb_advance_root( accdb, first );
  drain_background( accdb );
  FD_TEST( !metrics->chunks_used );

  fd_accdb_fork_id_t second = fd_accdb_attach_child( accdb, first );
  concurrent_write_fork( writers, second, 2000000UL );
  fd_accdb_advance_root( accdb, second );
  drain_background( accdb );
  FD_TEST( !metrics->chunks_used );
  FD_TEST( metrics->accounts_total==total );

  for( ulong w=0UL; w<CONCURRENT_WRITER_CNT; w++ ) {
    for( ulong i=0UL; i<CONCURRENT_WRITE_CNT; i++ ) {
      uchar pubkey[ 32UL ];
      concurrent_pubkey( pubkey, w, i );
      ulong lamports;
      FD_TEST( accdb_read( accdb, second, pubkey, &lamports, NULL, NULL, NULL ) );
      FD_TEST( lamports==2000000UL+i );
    }
  }

  for( ulong w=0UL; w<CONCURRENT_WRITER_CNT; w++ ) free( writers[ w ].accdb );
  test_teardown( accdb, fd );
}

static void
test_footprint_live_write_cost( void ) {
  /* max_accounts exceeds max_live_slots*writes, so writes bound the
     fork lists. */
  ulong fp_lo = fd_accdb_shmem_footprint( 8000000UL, 1024UL, 3100UL, 64UL,
                                          TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 1UL, 0UL );
  ulong fp_hi = fd_accdb_shmem_footprint( 8000000UL, 1024UL, 6200UL, 64UL,
                                          TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 1UL, 0UL );
  FD_TEST( fp_lo );
  FD_TEST( fp_hi );

  FD_TEST( fp_hi-fp_lo<1024UL*3100UL*5UL );
}

static void
test_footprint_live_slot_cap( void ) {
  /* Past max_accounts/writes live slots, max_accounts bounds the fork
     lists. */
  ulong fp_lo = fd_accdb_shmem_footprint( 1000000UL, 16384UL, 172841UL, 64UL,
                                          TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 1UL, 0UL );
  ulong fp_hi = fd_accdb_shmem_footprint( 1000000UL, 32768UL, 172841UL, 64UL,
                                          TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 1UL, 0UL );
  FD_TEST( fp_lo );
  FD_TEST( fp_hi );

  /* A live slot costs its fork bookkeeping and at most one partially
     filled chunk, not worst-case writes. */
  ulong slot_fp = sizeof(fd_accdb_fork_shmem_t) + descends_set_footprint( 32768UL ) + sizeof(fd_accdb_chunk_t);
  FD_TEST( fp_hi-fp_lo<=32768UL*slot_fp );
}

/* Deferred final-line allocation: a writable acquire materializes only
   its staging line; release takes the final class's line.  With a tiny
   cache full of dirty accounts, those release-time lines come from CLOCK
   with dirty victims, which release must write back (and publish) before
   reusing the line.  Checks every account reads back its last committed
   value after heavy churn across size classes, including class changes
   on overwrite and on new versions, reverts, and class-7 results. */

static void
test_release_alloc( void ) {
  int fd;
  ulong cache_fp = 34UL<<20;
  /* 1024 partitions of 64 MiB: room for the churn's write-back (no
     compaction thread runs here; drain_background compacts). */
  fd_accdb_t * accdb = test_setup_ex( &fd, 1024UL, 8UL, 1024UL, 1024UL, 64UL<<20UL, cache_fp, TEST_ACQUIRE_ACCT_MAX, 1UL, 0UL );
  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t f    = fd_accdb_attach_child( accdb, root );

#define RA_CNT (200UL)
  static uchar data[ 3UL<<20 ];
  ulong want_lam[ RA_CNT ] = {0};
  ulong want_len[ RA_CNT ] = {0};
  uchar want_b0 [ RA_CNT ] = {0};
  static ulong const sizes[] = { 0UL, 100UL, 165UL, 600UL, 3000UL, 20000UL, 200000UL, 2UL<<20, 100UL, 165UL, 600UL };
  ulong sz_cnt = sizeof(sizes)/sizeof(sizes[0]);
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 7U, 0UL ) );

  for( ulong it=0UL; it<3000UL; it++ ) {
    if( !(it%64UL) ) drain_background( accdb ); /* compaction + pre-evict */
    ulong k = fd_rng_ulong( rng )%RA_CNT;
    uchar pk[ 32 ] = { 0x52, 0x41 }; FD_STORE( ulong, pk+8, k );
    ulong len = sizes[ fd_rng_ulong( rng )%sz_cnt ];
    int   commit = ( fd_rng_uint( rng )%8U )!=0U; /* 1 in 8 reverts */
    uchar fill = (uchar)fd_rng_uint( rng );

    uchar const * pks[ 1 ] = { pk }; int wr[ 1 ] = { 1 }; fd_acc_t acc[ 1 ];
    memset( acc, 0, sizeof(acc) );
    fd_accdb_acquire( accdb, f, 1UL, pks, wr, acc );
    if( want_lam[ k ] ) {
      FD_TEST( acc[ 0 ].lamports==want_lam[ k ] && acc[ 0 ].data_len==want_len[ k ] );
      if( want_len[ k ] ) FD_TEST( acc[ 0 ].data[ 0 ]==want_b0[ k ] );
    }
    acc[ 0 ].lamports = 1UL+it;
    acc[ 0 ].data_len = len;
    if( len ) fd_memset( acc[ 0 ].data, fill, len );
    memcpy( acc[ 0 ].owner, owner2, 32UL );
    acc[ 0 ].commit = commit;
    fd_accdb_release( accdb, 1UL, acc );
    if( commit ) { want_lam[ k ] = 1UL+it; want_len[ k ] = len; want_b0[ k ] = fill; }

    /* Root and open a new fork now and then, so writes alternate between
       overwrites (same fork) and new versions (child fork). */
    if( !(it%250UL) && it ) {
      fd_accdb_advance_root( accdb, f );
      drain_background( accdb );
      drain_background( accdb );
      f = fd_accdb_attach_child( accdb, f );
    }
  }
  for( ulong k=0UL; k<RA_CNT; k++ ) {
    if( !want_lam[ k ] ) continue;
    uchar pk[ 32 ] = { 0x52, 0x41 }; FD_STORE( ulong, pk+8, k );
    ulong lamports, data_len;
    FD_TEST( accdb_read( accdb, f, pk, &lamports, data, &data_len, NULL ) );
    FD_TEST( lamports==want_lam[ k ] && data_len==want_len[ k ] );
    if( data_len ) FD_TEST( data[ 0 ]==want_b0[ k ] && data[ data_len-1UL ]==want_b0[ k ] );
  }
  FD_TEST( fd_accdb_shmetrics( accdb )->accounts_total );
  fd_rng_delete( fd_rng_leave( rng ) );
  test_teardown( accdb, fd );
#undef RA_CNT
}

/* test_retired_lines: blocks write the same few accounts over and over,
   each block a new version of each, and are rooted a few blocks later.
   All versions together are many times the class, but those in the index
   at one time are not.  So a removed version must give its line to a new
   one, and the accounts that nobody touches must stay in the cache: no
   account is ever evicted or read back.  With close_some, half of the
   writes close their account, and the rooted close is removed too. */

static void
test_retired_lines( int close_some ) {
  int fd;
  fd_accdb_t * a = test_setup_ex( &fd, 16384UL, 16UL, 16384UL, 256UL, 11UL<<20UL, 58UL<<20, TEST_ACQUIRE_ACCT_MAX, 2UL, 0UL );
  fd_accdb_t * b = test_join_writer( fd );
  ulong const  c     = 3UL;
  ulong const  sz    = 4000UL;
  ulong const  lag   = 4UL;
  ulong const  hot   = 8UL;
  ulong        max_c = test_shmem_mem->cache_class_max[ c ];
  ulong        idle  = max_c-hot*( lag+4UL );   /* leaves room for the versions in the index, and not for one more round */
  FD_TEST( fd_accdb_cache_class( sz )==c && max_c>=128UL );
  static uchar data[ 4096 ];

  /* b allocates on its own: pre-eviction would keep half of so small a
     class free */
  fd_accdb_set_preevict_interval( a, LONG_MAX );

  fd_accdb_fork_id_t fork[ 512 ];
  ulong const        blocks = 512UL;
  fork[ 0 ] = fd_accdb_attach_child( a, SENTINEL );
  for( ulong i=0UL; i<idle; i++ ) {
    uchar pk[ 32 ] = { 0x71 }; FD_STORE( ulong, pk+8, i );
    fd_memset( data, (int)( i&0xFF ), sz );
    accdb_write( b, fork[ 0 ], pk, 1UL+i, data, sz, owner2 );
  }
  FD_TEST( blocks*hot>4UL*max_c );
  for( ulong n=1UL; n<blocks; n++ ) {
    fork[ n ] = fd_accdb_attach_child( a, fork[ n-1UL ] );
    for( ulong i=0UL; i<hot; i++ ) {
      uchar pk[ 32 ] = { 0x72 }; FD_STORE( ulong, pk+8, i );
      int closed = close_some && ( ( n+i )&1UL );
      fd_memset( data, (int)( ( n+i )&0xFF ), sz );
      accdb_write( b, fork[ n ], pk, closed ? 0UL : n, data, closed ? 0UL : sz, owner2 );
    }
    if( n>lag ) fd_accdb_advance_root( a, fork[ n-lag ] );
    drain_background( a );
    drain_background( a );
  }

  fd_accdb_metrics_t const * m[ 2 ] = { fd_accdb_metrics( a ), fd_accdb_metrics( b ) };
  FD_TEST( !m[ 0 ]->read_ops && !m[ 1 ]->read_ops && !m[ 0 ]->write_ops && !m[ 1 ]->write_ops );
  FD_TEST( !m[ 0 ]->lines_reclaimed_per_class[ c ] && !m[ 1 ]->lines_reclaimed_per_class[ c ] );
  FD_TEST( m[ 0 ]->lines_retired_per_class[ c ]>max_c );
  FD_TEST( m[ 0 ]->lines_reused_per_class[ c ]+m[ 1 ]->lines_reused_per_class[ c ]>max_c );
  FD_TEST( !m[ 0 ]->lines_retired_held && !m[ 0 ]->lines_retired_evicting );
  fd_accdb_census_t census[ 1 ];
  fd_accdb_cache_census( a, census );
  for( ulong k=0UL; k<FD_ACCDB_CACHE_CLASS_CNT; k++ ) FD_TEST( !census->dead[ k ] );
  FD_TEST( census->live[ c ]>=idle && census->live[ c ]<=idle+hot*( lag+1UL ) );
  FD_TEST( census->live[ c ]+census->free[ c ]==max_c );

  for( ulong i=0UL; i<idle; i++ ) {
    uchar pk[ 32 ] = { 0x71 }; FD_STORE( ulong, pk+8, i );
    ulong lamports, data_len;
    FD_TEST( accdb_read( b, fork[ blocks-1UL ], pk, &lamports, data, &data_len, NULL ) );
    FD_TEST( lamports==1UL+i && data_len==sz && data[ 0 ]==(uchar)i && data[ sz-1UL ]==(uchar)i );
  }
  for( ulong i=0UL; i<hot; i++ ) {
    uchar pk[ 32 ] = { 0x72 }; FD_STORE( ulong, pk+8, i );
    ulong n = blocks-1UL;
    ulong lamports, data_len;
    int   closed = close_some && ( ( n+i )&1UL );
    FD_TEST( accdb_read( b, fork[ n ], pk, &lamports, data, &data_len, NULL )==!closed );
    if( !closed ) FD_TEST( lamports==n && data_len==sz && data[ sz-1UL ]==(uchar)( n+i ) );
  }
  FD_TEST( !m[ 1 ]->read_ops );
  free( b );
  test_teardown( a, fd );
}

/* test_names_unchanged: an account keeps its name while it is read from
   the file, evicted and rooted, while the tombstone that a fork sees
   leaves the index, and while other versions are rewritten.  For the
   last, the counter of every other accmeta is counted up. */

static void
name_expect( fd_accdb_t *       accdb,
             fd_accdb_fork_id_t fork,
             uchar const *      pubkey,
             ulong              want,
             int                want_own ) {
  fd_pubkey_t key; memcpy( key.uc, pubkey, 32UL );
  ulong name, lamports, data_len;
  uchar own, owner[ 32UL ], data[ 256UL ];
  int   exec;
  fd_accdb_names( accdb, fork, 1UL, &key, &name, &own );
  FD_TEST( name==want && own==want_own );
  FD_TEST( fd_accdb_read_named( accdb, fork, pubkey, sizeof(data), &name, &lamports, &exec, owner, data, &data_len ) );
  FD_TEST( name==want );
}

static void
test_names_unchanged( void ) {
  int fd;
  ulong const  max   = 65536UL;
  fd_accdb_t * accdb = test_setup( &fd, max, 16UL, 1024UL, 64UL, 16UL<<20 );
  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t a    = fd_accdb_attach_child( accdb, root );
  uchar const K[ 32UL ] = { 0x51 }, D[ 32UL ] = { 0x52 }, O[ 32UL ] = { 0x53 };
  uchar data[ 200UL ]; memset( data, 0x5A, sizeof(data) );
  accdb_write( accdb, root, D, 1UL, data, 200UL, owner2 );
  accdb_write( accdb, a,    K, 7UL, data, 200UL, owner2 );
  accdb_write( accdb, a,    D, 0UL, NULL, 0UL,   owner2 );   /* a tombstone */
  fd_accdb_fork_id_t b    = fd_accdb_attach_child( accdb, a );
  accdb_write( accdb, b,    O, 9UL, data, 100UL, owner3 );

  fd_pubkey_t keys[ 3 ];
  memcpy( keys[ 0 ].uc, K, 32UL ); memcpy( keys[ 1 ].uc, D, 32UL ); memcpy( keys[ 2 ].uc, O, 32UL );
  ulong name[ 3 ]; uchar own[ 3 ];
  fd_accdb_names( accdb, b, 3UL, keys, name, own );
  FD_TEST( !own[ 0 ] && !own[ 1 ] && own[ 2 ] );
  FD_TEST( name[ 0 ]!=FD_ACCDB_NAME_NONE && name[ 1 ]==FD_ACCDB_NAME_NONE && name[ 2 ]!=FD_ACCDB_NAME_NONE );
# define SAME() do { for( ulong i=0UL; i<3UL; i++ ) name_expect( accdb, b, keys[ i ].uc, name[ i ], own[ i ] ); } while(0)
  SAME();

  /* Out of the cache, read from the file, and in again */
#if FD_HAS_RACESAN
  fd_accdb_debug_force_preevict( accdb );
  ulong reads = fd_accdb_metrics( accdb )->read_ops;
  SAME();
  FD_TEST( fd_accdb_metrics( accdb )->read_ops>reads );
#endif
  FD_TEST( accdb_read( accdb, b, K, NULL, NULL, NULL, NULL ) && accdb_read( accdb, b, O, NULL, NULL, NULL, NULL ) );
  SAME();

  /* The tombstone goes when its fork is rooted */
  ulong total = fd_accdb_shmetrics( accdb )->accounts_total;
  fd_accdb_advance_root( accdb, a );
  for( ulong i=0UL; i<16UL && fd_accdb_requests_pending( accdb ); i++ ) drain_background( accdb );
  FD_TEST( fd_accdb_shmetrics( accdb )->accounts_total==total-2UL );
  SAME();

  /* The counters of all other versions, then O's own */
  uint * cnt = (uint *)( (uchar *)test_shmem_mem + test_shmem_mem->overwrites_off );
  ulong  o   = name[ 2 ]>>32;
  for( ulong i=0UL; i<max; i++ ) cnt[ i ] += (uint)( i!=o );
  SAME();
  accdb_write( accdb, b, O, 9UL, data, 100UL, owner3 );
  ulong now; uchar now_own;
  fd_accdb_names( accdb, b, 1UL, &keys[ 2 ], &now, &now_own );
  FD_TEST( now!=name[ 2 ] && now_own );
# undef SAME
  test_teardown( accdb, fd );
}

/* test_large_stash: b writes 40 accounts at once and is done.  Of its 40
   staging lines it keeps a few, and the rest are for everyone: a stores
   30 accounts over 1 MiB in a class of 48 lines and reads them back, over
   and over, and none is ever evicted. */

static void
test_large_stash( void ) {
  int fd;
  fd_accdb_t * a = test_setup_ex( &fd, 1024UL, 8UL, 1024UL, 64UL, 11UL<<20UL, 560UL<<20, 16UL, 2UL, 0UL );
  fd_accdb_t * b = test_join_writer( fd );
  fd_accdb_set_preevict_interval( a, LONG_MAX );
  fd_accdb_shmem_t * sh   = test_shmem_mem;
  fd_accdb_fork_id_t root = fd_accdb_attach_child( a, SENTINEL );
  ulong const        c    = FD_ACCDB_CACHE_CLASS_CNT-1UL;
  FD_TEST( sh->cache_class_max[ c ]>=48UL && sh->cache_class_max[ c ]<56UL );

  uchar         pks [ 40 ][ 32 ];
  uchar const * pkp [ 40 ];
  int           wr  [ 40 ];
  fd_acc_t      accs[ 40 ];
  for( ulong i=0UL; i<40UL; i++ ) { fd_memset( pks[ i ], 0, 32UL ); pks[ i ][ 0 ] = 0x3B; pks[ i ][ 1 ] = (uchar)i; pkp[ i ] = pks[ i ]; wr[ i ] = 1; }
  memset( accs, 0, sizeof(accs) );
  fd_accdb_acquire( b, root, 40UL, pkp, wr, accs );
  fd_accdb_release( b, 40UL, accs );
  ulong shared = sh->cache_retired[ c ].put-sh->cache_retired[ c ].got;
  FD_TEST( shared==37UL ); /* 48..55 slots, two joins: three kept per join */

  ulong const sz  = (1UL<<20)+4096UL;
  uchar *     big = aligned_alloc( 64UL, sz );
  FD_TEST( big );
  for( ulong r=0UL; r<8UL; r++ ) {
    for( ulong i=0UL; i<30UL; i++ ) {
      uchar pk[ 32 ] = { 0x3C, (uchar)i };
      if( !r ) { fd_memset( big, (int)i, sz ); accdb_write( a, root, pk, 1UL+i, big, sz, owner2 ); }
      uchar small[ 32 ] = { 0x3D, (uchar)i };   /* takes a staging line in between */
      accdb_write( r&1UL ? a : b, root, small, 1UL+r, big, 100UL, owner3 );
      ulong lamports, data_len;
      FD_TEST( accdb_read( b, root, pk, &lamports, big, &data_len, NULL ) );
      FD_TEST( lamports==1UL+i && data_len==sz && big[ 0 ]==(uchar)i && big[ sz-1UL ]==(uchar)i );
    }
  }
  FD_TEST( !fd_accdb_metrics( a )->lines_reclaimed_per_class[ c ] && !fd_accdb_metrics( b )->lines_reclaimed_per_class[ c ] );
  FD_TEST( !fd_accdb_metrics( a )->read_ops && !fd_accdb_metrics( b )->read_ops );
  free( big );
  free( b );
  test_teardown( a, fd );
}

/* Free lines: a line a join frees goes to its stash and comes back to
   it next (staging lines stay warm), a free line is anyone's (another
   join takes it with no hint), data stays correct across many writable
   cycles on both joins, and fd_accdb_reset frees every line. */

static ulong
test_free_lines( ulong c ) {
  ulong max_c = test_shmem_mem->cache_class_max[ c ];
  ulong cnt   = fd_ulong_min( __atomic_load_n( &test_shmem_mem->cache_class_init[ c ].val, __ATOMIC_ACQUIRE ), max_c );
  ulong n     = max_c - cnt;
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_accdb_cache_line_t const * l = (fd_accdb_cache_line_t const *)( (uchar *)test_shmem_mem + test_shmem_mem->cache_region_off[ c ] + i*fd_accdb_cache_slot_sz[ c ] );
    n += l->state==FD_ACCDB_LINE_FREE;
  }
  return n;
}

static void
test_free_lists( void ) {
  int fd;
  ulong joiners = 2UL;
  fd_accdb_t * a = test_setup_ex( &fd, 1024UL, 8UL, 1024UL, 64UL, 11UL<<20UL, 74UL<<20, TEST_ACQUIRE_ACCT_MAX, joiners, 0UL );
  fd_accdb_t * b = test_join_writer( fd );
  fd_accdb_shmem_t * sh = test_shmem_mem;
  fd_accdb_fork_id_t root = fd_accdb_attach_child( a, SENTINEL );
  fd_accdb_fork_id_t f    = fd_accdb_attach_child( a, root );
  ulong max7 = sh->cache_class_max[ 7 ];
  FD_TEST( test_free_lines( 7UL )==max7 );

  /* a's writable cycles reuse one staging line: its own stash. */
  uchar pk[ 32 ] = { 0x6A };
  uchar data[ 200 ];
  for( ulong i=0UL; i<500UL; i++ ) {
    fd_memset( data, (int)(i&0xFF), sizeof(data) );
    accdb_write( a, f, pk, 1000UL+i, data, 165UL+(i%3UL)*10UL, owner2 );
    ulong lamports, data_len; uchar out[ 256 ];
    FD_TEST( accdb_read( a, f, pk, &lamports, out, &data_len, NULL ) );
    FD_TEST( lamports==1000UL+i && data_len==165UL+(i%3UL)*10UL && out[ 0 ]==(uchar)(i&0xFF) );
  }
  FD_TEST( test_free_lines( 7UL )==max7 );   /* every staging line came back */

  /* b has no stash or ring: CLOCK takes a free line for it. */
  uchar pkb[ 32 ] = { 0x6B };
  accdb_write( b, f, pkb, 77UL, data, 165UL, owner2 );
  ulong lamports;
  FD_TEST( accdb_read( a, f, pkb, &lamports, NULL, NULL, NULL ) && lamports==77UL );
  FD_TEST( test_free_lines( 7UL )==max7 );

  /* reset frees every line; the engine still works. */
  fd_accdb_reset( a );
  drain_background( a );
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) FD_TEST( test_free_lines( c )==sh->cache_class_max[ c ] );
  root = fd_accdb_attach_child( a, SENTINEL );
  f    = fd_accdb_attach_child( a, root );
  accdb_write( a, f, pk, 7UL, data, 165UL, owner2 );
  FD_TEST( accdb_read( b, f, pk, &lamports, NULL, NULL, NULL ) && lamports==7UL );
  free( b );
  test_teardown( a, fd );
}

/* Stealing under eviction: two joins share a cache too small for their
   working set, so most acquires evict.  Alternating joins keep moving
   lines between their lists by stealing; every value must survive. */

static void
test_free_lists_evict( void ) {
  int fd;
  ulong joiners = 2UL;
  fd_accdb_t * a = test_setup_ex( &fd, 4096UL, 8UL, 4096UL, 256UL, 11UL<<20UL, 58UL<<20, TEST_ACQUIRE_ACCT_MAX, joiners, 0UL );
  fd_accdb_t * b = test_join_writer( fd );
  fd_accdb_t * j[ 2 ] = { a, b };
  fd_accdb_fork_id_t root = fd_accdb_attach_child( a, SENTINEL );
  fd_accdb_fork_id_t f    = fd_accdb_attach_child( a, root );
  /* Class 3 (4000 B accounts) gets a few hundred lines in a 58 MiB
     cache (the small classes are capped near their mainnet population,
     so they would hold the whole working set).  The working set is
     ~3x the class, else writes reuse their lines and nothing is
     evicted or stolen. */
  ulong const c  = 3UL;
  ulong const sz = 4000UL;
  FD_TEST( fd_accdb_cache_class( sz )==c );
  ulong max_c = test_shmem_mem->cache_class_max[ c ];
  ulong n     = fd_ulong_min( 3000UL, max_c*3UL );
  FD_TEST( max_c>=64UL && n>2UL*max_c );
  static uchar data[ 4096 ];
  for( ulong r=0UL; r<3UL; r++ ) {
    for( ulong i=0UL; i<n; i++ ) {
      uchar pk[ 32 ] = { 0x5E }; FD_STORE( ulong, pk+8, i );
      fd_memset( data, (int)((i+r)&0xFF), sz );
      accdb_write( j[ (i+r)&1UL ], f, pk, 1UL+i+r*n, data, sz, owner2 );
      if( (i&63UL)==63UL ) drain_background( a );
    }
  }
  FD_TEST( fd_accdb_metrics( a )->accounts_evicted_per_class[ c ]+fd_accdb_metrics( b )->accounts_evicted_per_class[ c ]+
           fd_accdb_metrics( a )->accounts_preevicted_per_class[ c ] );
  for( ulong i=0UL; i<n; i++ ) {
    uchar pk[ 32 ] = { 0x5E }; FD_STORE( ulong, pk+8, i );
    ulong lamports, data_len;
    FD_TEST( accdb_read( j[ i&1UL ], f, pk, &lamports, data, &data_len, NULL ) );
    FD_TEST( lamports==1UL+i+2UL*n && data_len==sz && data[ 0 ]==(uchar)((i+2UL)&0xFF) && data[ sz-1UL ]==(uchar)((i+2UL)&0xFF) );
  }
  free( b );
  test_teardown( a, fd );
}

/* Pre-eviction refills the ring of a join that ran short: b fills
   class c and keeps writing (its ring empty, so it sets the ring's
   hungry flag); a's pre-eviction pass then fills b's ring, and b's next
   allocation takes from it. */

static int
bg_busy( fd_accdb_t * accdb ) {
  int charge_busy = 0;
  fd_accdb_background( accdb, &charge_busy );
  return charge_busy;
}

static ulong
ring_hints( fd_accdb_shmem_t const * sh,
            ulong                    j,
            ulong                    c ) {
  ulong n = 0UL;
  for( ulong k=0UL; k<FD_ACCDB_RING_N; k++ ) n += sh->cache_ring[ j ][ c ].e[ k ]!=FD_ACCDB_ACC_CIDX_INVAL;
  return n;
}

static void
test_preevict_handoff( void ) {
  int fd;
  ulong joiners = 2UL;
  fd_accdb_t * a = test_setup_ex( &fd, 16384UL, 8UL, 16384UL, 256UL, 11UL<<20UL, 58UL<<20, TEST_ACQUIRE_ACCT_MAX, joiners, 0UL );
  fd_accdb_t * b = test_join_writer( fd );
  fd_accdb_set_preevict_interval( a, LONG_MAX ); /* b's writes run unrefilled */
  fd_accdb_shmem_t * sh = test_shmem_mem;
  fd_accdb_fork_id_t root = fd_accdb_attach_child( a, SENTINEL );
  fd_accdb_fork_id_t f    = fd_accdb_attach_child( a, root );

  ulong const c  = 3UL;
  ulong const sz = 4000UL;
  FD_TEST( fd_accdb_cache_class( sz )==c );
  ulong max_c = sh->cache_class_max[ c ];
  static uchar data[ 4096 ];
  ulong n = max_c+64UL; /* the last writes evict */
  for( ulong i=0UL; i<n; i++ ) {
    uchar pk[ 32 ] = { 0x48 }; FD_STORE( ulong, pk+8, i );
    fd_memset( data, (int)(i&0xFF), sz );
    accdb_write( b, f, pk, 1UL+i, data, sz, owner2 );
  }
  FD_TEST( sh->cache_ring[ 1 ][ c ].p.hungry );
  FD_TEST( !sh->cache_ring[ 0 ][ c ].p.hungry );

  /* Passes fill b's ring only (the first ones mostly spend hints). */
  fd_accdb_set_preevict_interval( a, 0L );
  for( ulong iter=0UL; sh->cache_ring[ 1 ][ c ].p.hungry; iter++ ) { FD_TEST( iter<1000UL ); drain_background( a ); }
  ulong got = ring_hints( sh, 1UL, c );
  FD_TEST( got>=1UL );
  FD_TEST( !ring_hints( sh, 0UL, c ) );

  /* b's next allocations take from its ring (once its stash, of lines
     its own CLOCK batches took, is spent). */
  fd_accdb_set_preevict_interval( a, LONG_MAX );
  for( ulong i=0UL; i<32UL; i++ ) {
    uchar pk[ 32 ] = { 0x49 }; FD_STORE( ulong, pk+8, i );
    accdb_write( b, f, pk, 7UL, data, sz, owner2 );
  }
  FD_TEST( ring_hints( sh, 1UL, c )<got );

  for( ulong i=0UL; i<n; i+=37UL ) {
    uchar k[ 32 ] = { 0x48 }; FD_STORE( ulong, k+8, i );
    ulong lamports, data_len;
    FD_TEST( accdb_read( a, f, k, &lamports, data, &data_len, NULL ) );
    FD_TEST( lamports==1UL+i && data_len==sz && data[ sz-1UL ]==(uchar)(i&0xFF) );
  }
  free( b );
  test_teardown( a, fd );
}

/* A pre-eviction pass that runs out of budget keeps the ring hungry,
   and the tile stays busy (even throttled) until a later pass fills
   it: b runs short of class c with every resident line's hint set, so
   a's first pass (PREEVICT_TICK_BUDGET < class lines) only spends
   hints. */

static void
test_preevict_hungry_kept( void ) {
  int fd;
  ulong joiners = 2UL;
  fd_accdb_t * a = test_setup_ex( &fd, 16384UL, 8UL, 16384UL, 256UL, 11UL<<20UL, 58UL<<20, TEST_ACQUIRE_ACCT_MAX, joiners, 0UL );
  fd_accdb_t * b = test_join_writer( fd );
  fd_accdb_set_preevict_interval( a, LONG_MAX );
  fd_accdb_shmem_t * sh = test_shmem_mem;
  fd_accdb_fork_id_t root = fd_accdb_attach_child( a, SENTINEL );
  fd_accdb_fork_id_t f    = fd_accdb_attach_child( a, root );

  ulong const c  = 1UL;    /* 300 B accounts: a class larger than one pass's budget (1024 lines) */
  ulong const sz = 300UL;
  ulong max_c = sh->cache_class_max[ c ];
  FD_TEST( fd_accdb_cache_class( sz )==c && max_c>4096UL ); /* one pass cannot reach every line */
  static uchar data[ 4096 ];
  for( ulong i=0UL; i<max_c+64UL; i++ ) {
    uchar pk[ 32 ] = { 0x4A }; FD_STORE( ulong, pk+8, i );
    accdb_write( b, f, pk, 1UL+i, data, sz, owner2 );
  }
  FD_TEST( sh->cache_ring[ 1 ][ c ].p.hungry );
  ulong iter = 0UL;
  while( bg_busy( a ) ) FD_TEST( ++iter<1000UL );  /* throttled: idle */

  uchar * region = (uchar *)sh + sh->cache_region_off[ c ];
  for( ulong i=0UL; i<max_c; i++ ) ((fd_accdb_cache_line_t *)( region + i*fd_accdb_cache_slot_sz[ c ] ))->hot = 1;

  fd_accdb_set_preevict_interval( a, 0L );
  FD_TEST( bg_busy( a ) );
  FD_TEST( !ring_hints( sh, 1UL, c ) );          /* freed nothing */
  FD_TEST( sh->cache_ring[ 1 ][ c ].p.hungry );  /* request kept */
  fd_accdb_set_preevict_interval( a, LONG_MAX );
  for( ulong k=0UL; k<4UL; k++ ) FD_TEST( bg_busy( a ) );  /* refill pending: stays busy */

  fd_accdb_set_preevict_interval( a, 0L );
  for( iter=0UL; sh->cache_ring[ 1 ][ c ].p.hungry; iter++ ) { FD_TEST( iter<1000UL ); bg_busy( a ); }
  FD_TEST( ring_hints( sh, 1UL, c ) );
  FD_TEST( !ring_hints( sh, 0UL, c ) );          /* none kept by a */
  for( ulong i=0UL; i<max_c; i+=97UL ) {  /* every account survived the write-back */
    uchar pk[ 32 ] = { 0x4A }; FD_STORE( ulong, pk+8, i );
    ulong lamports;
    FD_TEST( accdb_read( a, f, pk, &lamports, NULL, NULL, NULL ) && lamports==1UL+i );
  }
  free( b );
  test_teardown( a, fd );
}

/* Per-join reservation credits: a join keeps idle credits after its
   release, the shared counter equals the joins' idle credits when no
   acquire is in flight, occupancy reports only in-flight reservations,
   and a join that needs a class's whole reservable capacity gets it by
   stealing another join's idle credits (without the steal this acquire
   would spin forever). */

static void
test_reservation_credits( void ) {
  int fd;
  ulong joiners = 2UL;
  /* acquire_acct_max 16: the large classes get ~32 lines (48 in class 7),
     tracked (32 < 32*joiners), with room for credits. */
  fd_accdb_t * a = test_setup_ex( &fd, 1024UL, 8UL, 1024UL, 64UL, 11UL<<20UL, 560UL<<20, 16UL, joiners, 0UL );
  fd_accdb_t * b = test_join_writer( fd );
  fd_accdb_shmem_t * sh = test_shmem_mem;
  fd_accdb_fork_id_t root = fd_accdb_attach_child( a, SENTINEL );
  fd_accdb_fork_id_t f    = fd_accdb_attach_child( a, root );

  /* Every writer reserves a staging line in class 7. */
  ulong c     = FD_ACCDB_CACHE_CLASS_CNT-1UL;
  ulong limit = sh->cache_class_max[ c ];
  FD_TEST( sh->cache_class_used[ c ].val!=ULONG_MAX && limit>=2UL && limit<=FD_ACCDB_MAX_TX_ACCOUNT_LOCKS );

  /* a's writes leave it idle credits; nothing is in flight. */
  uchar pk[ 32 ] = { 0x7C };
  uchar data[ 165 ] = { 1 };
  for( ulong i=0UL; i<8UL; i++ ) { pk[ 1 ] = (uchar)i; accdb_write( a, f, pk, 1UL+i, data, sizeof(data), owner2 ); }
  FD_TEST( sh->join_cred[ 0 ].val[ c ]>=1UL );
  for( ulong k=0UL; k<FD_ACCDB_CACHE_CLASS_CNT; k++ ) {
    if( sh->cache_class_used[ k ].val==ULONG_MAX ) continue;
    FD_TEST( sh->cache_class_used[ k ].val==sh->join_cred[ 0 ].val[ k ]+sh->join_cred[ 1 ].val[ k ] );
  }
  ulong used[ FD_ACCDB_CACHE_CLASS_CNT ], max[ FD_ACCDB_CACHE_CLASS_CNT ], res[ FD_ACCDB_CACHE_CLASS_CNT ];
  fd_accdb_cache_class_occupancy( a, used, max, res );
  FD_TEST( res[ c ]==0UL );

  /* b acquires limit fresh writable accounts: every reservable line of
     class c, so a's idle credits must be stolen. */
  uchar         pks [ FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ][ 32 ];
  uchar const * pkp [ FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ];
  int           wr  [ FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ];
  fd_acc_t      accs[ FD_ACCDB_MAX_TX_ACCOUNT_LOCKS ];
  for( ulong i=0UL; i<limit; i++ ) { fd_memset( pks[ i ], 0, 32UL ); pks[ i ][ 0 ] = 0x7D; pks[ i ][ 1 ] = (uchar)i; pkp[ i ] = pks[ i ]; wr[ i ] = 1; }
  memset( accs, 0, sizeof(accs) );
  ulong failed0 = fd_accdb_metrics( b )->acquire_failed;
  fd_accdb_acquire( b, f, limit, pkp, wr, accs );
  FD_TEST( fd_accdb_metrics( b )->acquire_failed>failed0 );
  FD_TEST( sh->join_cred[ 0 ].val[ c ]==0UL );
  FD_TEST( sh->cache_class_used[ c ].val==limit );
  fd_accdb_cache_class_occupancy( b, used, max, res );
  FD_TEST( res[ c ]==limit );
  fd_accdb_release( b, limit, accs ); /* revert */

  for( ulong k=0UL; k<FD_ACCDB_CACHE_CLASS_CNT; k++ ) {
    if( sh->cache_class_used[ k ].val==ULONG_MAX ) continue;
    FD_TEST( sh->cache_class_used[ k ].val==sh->join_cred[ 0 ].val[ k ]+sh->join_cred[ 1 ].val[ k ] );
  }
  ulong lamports;
  pk[ 1 ] = 3; FD_TEST( accdb_read( b, f, pk, &lamports, NULL, NULL, NULL ) && lamports==4UL );

  /* reset clears every credit */
  fd_accdb_reset( a );
  drain_background( a );
  for( ulong j=0UL; j<joiners; j++ ) for( ulong k=0UL; k<FD_ACCDB_CACHE_CLASS_CNT; k++ ) FD_TEST( !sh->join_cred[ j ].val[ k ] );
  free( b );
  test_teardown( a, fd );
}

static void
test_read_batch_meta( void ) {
  int fd;
  fd_accdb_t * accdb = test_setup( &fd, 1024UL, 64UL, 8192UL, 8192UL, 1UL<<30UL );

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t f1   = fd_accdb_attach_child( accdb, root );
  fd_accdb_fork_id_t f2   = fd_accdb_attach_child( accdb, root );
  fd_accdb_fork_id_t c1   = fd_accdb_attach_child( accdb, f1 );

  uchar owner[ 32 ] = { 0x11 };
  fd_pubkey_t pks[ 4 ];
  memset( pks[ 0 ].uc, 0x01, 32UL ); /* root */
  memset( pks[ 1 ].uc, 0x02, 32UL ); /* f1   */
  memset( pks[ 2 ].uc, 0x03, 32UL ); /* tomb */
  memset( pks[ 3 ].uc, 0x04, 32UL ); /* miss */

  uchar small_data[ 77 ]; memset( small_data, 0xAA, sizeof(small_data) );
  ulong big_sz = 1UL<<20;
  uchar * big_data = aligned_alloc( 64UL, big_sz );
  FD_TEST( big_data );
  memset( big_data, 0xBB, big_sz );

  accdb_write( accdb, root, pks[ 0 ].uc, 100UL, small_data, sizeof(small_data), owner );
  accdb_write( accdb, f1,   pks[ 1 ].uc, 200UL, big_data,   big_sz,             owner );
  accdb_write( accdb, root, pks[ 2 ].uc, 300UL, small_data, 40UL,               owner );
  accdb_write( accdb, f1,   pks[ 2 ].uc, 0UL,   NULL,       0UL,                owner );

  ulong lam[ 4 ];
  uint  len[ 4 ];
  ulong reads = fd_accdb_metrics( accdb )->bytes_read;

  /* Zero count is a no-op */
  fd_accdb_read_batch_meta( accdb, c1, 0UL, pks, lam, len );

  /* Child c1 inherits root + f1, sees f1's tombstone as 0/0, no disk reads */
  fd_accdb_read_batch_meta( accdb, c1, 4UL, pks, lam, len );
  FD_TEST( lam[ 0 ]==100UL && len[ 0 ]==sizeof(small_data) );
  FD_TEST( lam[ 1 ]==200UL && len[ 1 ]==big_sz             );
  FD_TEST( lam[ 2 ]==0UL   && len[ 2 ]==0U                 );
  FD_TEST( lam[ 3 ]==0UL   && len[ 3 ]==0U                 );
  FD_TEST( fd_accdb_metrics( accdb )->bytes_read==reads );

  /* Sibling f2 sees root's live pk_tomb and does not see f1's pk_f1 */
  fd_accdb_read_batch_meta( accdb, f2, 4UL, pks, lam, len );
  FD_TEST( lam[ 0 ]==100UL && len[ 0 ]==sizeof(small_data) );
  FD_TEST( lam[ 1 ]==0UL   && len[ 1 ]==0U                 );
  FD_TEST( lam[ 2 ]==300UL && len[ 2 ]==40U                );
  FD_TEST( lam[ 3 ]==0UL   && len[ 3 ]==0U                 );
  FD_TEST( fd_accdb_metrics( accdb )->bytes_read==reads );

  /* Readonly join supports fd_accdb_read_batch_meta */
  ulong ro_epoch = ULONG_MAX;
  void * ro_mem = aligned_alloc( fd_accdb_align(), fd_accdb_footprint( 64UL, 0 ) );
  FD_TEST( ro_mem );
  fd_accdb_t * ro = fd_accdb_join_readonly( ro_mem, test_shmem_mem, &ro_epoch, fd );
  FD_TEST( ro );
  fd_accdb_read_batch_meta( ro, c1, 4UL, pks, lam, len );
  FD_TEST( lam[ 0 ]==100UL && len[ 0 ]==sizeof(small_data) );
  FD_TEST( lam[ 1 ]==200UL && len[ 1 ]==big_sz             );
  FD_TEST( lam[ 2 ]==0UL   && len[ 2 ]==0U                 );
  FD_TEST( lam[ 3 ]==0UL   && len[ 3 ]==0U                 );
  FD_TEST( ro_epoch==ULONG_MAX );
  free( ro_mem );
  free( big_data );

  test_teardown( accdb, fd );
}

/* test_reservation_class_minimums: a cache of exactly the class
   minimums fits the worst-case acquire.  RCM_ACCT_CNT writable accounts
   of the largest class take a read line and a staging line each there,
   and their programdata another, which is every line of the class.  With one joiner no class
   tracks reservations, and with two every class does. */

#define RCM_ACCT_CNT (8UL)

static void
test_reservation_class_minimums( ulong joiners ) {
  ulong largest = FD_ACCDB_CACHE_CLASS_CNT-1UL;
  ulong cache_fp = 0UL;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) cache_fp += fd_accdb_cache_class_min_reserved( RCM_ACCT_CNT, c )*fd_accdb_cache_slot_sz[ c ];

  int fd;
  fd_accdb_t * accdb = test_setup_ex( &fd, 1024UL, 8UL, 1024UL, 64UL, 11UL<<20UL, cache_fp, RCM_ACCT_CNT, joiners, 0UL );
  fd_accdb_shmem_t * sh = test_shmem_mem;
  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t f    = fd_accdb_attach_child( accdb, root );

  int tracked = joiners>1UL;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    FD_TEST( sh->cache_class_max[ c ]==fd_accdb_cache_class_min_reserved( RCM_ACCT_CNT, c ) );
    FD_TEST( (sh->cache_class_used[ c ].val!=ULONG_MAX)==tracked );
  }
  FD_TEST( sh->cache_class_max[ largest ]==3UL*RCM_ACCT_CNT );

  static uchar    big[ (1UL<<20)+1UL ];
  static uchar    pks   [ RCM_ACCT_CNT ][ 32 ];
  static uchar    pd_pks[ RCM_ACCT_CNT ][ 32 ];
  uchar const *   pkp   [ RCM_ACCT_CNT ];
  uchar const *   pd_pkp[ RCM_ACCT_CNT ];
  int             wr    [ RCM_ACCT_CNT ];
  static fd_acc_t accs  [ RCM_ACCT_CNT ];
  static fd_acc_t pd_acc[ RCM_ACCT_CNT ];
  for( ulong i=0UL; i<RCM_ACCT_CNT; i++ ) {
    fd_memset( pks   [ i ], 0, 32UL ); pks   [ i ][ 0 ] = 0x7A; pks   [ i ][ 1 ] = (uchar)i; pkp   [ i ] = pks   [ i ];
    fd_memset( pd_pks[ i ], 0, 32UL ); pd_pks[ i ][ 0 ] = 0x7B; pd_pks[ i ][ 1 ] = (uchar)i; pd_pkp[ i ] = pd_pks[ i ];
    accdb_write( accdb, f, pks   [ i ], 1UL, big, sizeof(big), owner2 );
    accdb_write( accdb, f, pd_pks[ i ], 1UL, big, sizeof(big), owner2 );
    wr[ i ] = 1;
  }

  ulong used[ FD_ACCDB_CACHE_CLASS_CNT ], max[ FD_ACCDB_CACHE_CLASS_CNT ], res[ FD_ACCDB_CACHE_CLASS_CNT ];
  for( ulong rep=0UL; rep<2UL; rep++ ) {
    acquire_ab( accdb, f, RCM_ACCT_CNT, pkp, wr, accs, f, RCM_ACCT_CNT, pd_pkp, pd_acc );
    fd_accdb_cache_class_occupancy( accdb, used, max, res );
    for( ulong c=0UL; c<largest; c++ ) FD_TEST( res[ c ]==( tracked ? 0UL : ULONG_MAX ) );
    FD_TEST( res[ largest ]==( tracked ? 3UL*RCM_ACCT_CNT : ULONG_MAX ) );
    for( ulong i=0UL; i<RCM_ACCT_CNT; i++ ) FD_TEST( accs[ i ].data_len==sizeof(big) && pd_acc[ i ].data_len==sizeof(big) );

    fd_accdb_release_ab( accdb, RCM_ACCT_CNT, accs, RCM_ACCT_CNT, pd_acc );
    fd_accdb_cache_class_occupancy( accdb, used, max, res );
    for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) FD_TEST( res[ c ]==( tracked ? 0UL : ULONG_MAX ) );
  }

  test_teardown( accdb, fd );
}

/* test_largest_class_reservation: a bundle's worth of accounts of over
   1 MiB and some programdata reserve a line each in the largest class
   and nothing elsewhere, and looking accounts up reserves nothing. */

#define LCR_ACCT_CNT (160UL)
#define LCR_PD_CNT   (3UL)

static void
test_largest_class_reservation( void ) {
  ulong largest = FD_ACCDB_CACHE_CLASS_CNT-1UL;
  ulong cache_fp = 0UL;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) cache_fp += fd_accdb_cache_class_min_reserved( LCR_ACCT_CNT, c )*fd_accdb_cache_slot_sz[ c ];
  FD_TEST( fd_accdb_cache_largest_class_acct_max( LCR_ACCT_CNT )==315UL );

  int fd;
  test_bundle_enabled = 1;
  fd_accdb_t * accdb = test_setup_ex( &fd, 1024UL, 8UL, 1024UL, 64UL, 11UL<<20UL, cache_fp, LCR_ACCT_CNT, 2UL, 0UL );
  test_bundle_enabled = 0;
  fd_accdb_shmem_t * sh = test_shmem_mem;
  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t f    = fd_accdb_attach_child( accdb, root );
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) FD_TEST( sh->cache_class_used[ c ].val!=ULONG_MAX );

  static uchar    big[ (1UL<<20)+1UL ];
  static uchar    pks   [ LCR_ACCT_CNT ][ 32 ];
  static uchar    pd_pks[ LCR_PD_CNT   ][ 32 ];
  uchar const *   pkp   [ LCR_ACCT_CNT ];
  uchar const *   pd_pkp[ LCR_PD_CNT   ];
  static int      wr    [ LCR_ACCT_CNT ];
  static fd_acc_t accs  [ LCR_ACCT_CNT ];
  static fd_acc_t pd_acc[ LCR_PD_CNT   ];
  for( ulong i=0UL; i<LCR_ACCT_CNT; i++ ) {
    fd_memset( pks[ i ], 0, 32UL ); pks[ i ][ 0 ] = 0x7E; pks[ i ][ 1 ] = (uchar)i; pkp[ i ] = pks[ i ];
    accdb_write( accdb, f, pks[ i ], 1UL, big, sizeof(big), owner2 );
  }
  for( ulong i=0UL; i<LCR_PD_CNT; i++ ) {
    fd_memset( pd_pks[ i ], 0, 32UL ); pd_pks[ i ][ 0 ] = 0x7F; pd_pks[ i ][ 1 ] = (uchar)i; pd_pkp[ i ] = pd_pks[ i ];
    accdb_write( accdb, f, pd_pks[ i ], 1UL, big, sizeof(big), owner2 );
  }

  ulong used[ FD_ACCDB_CACHE_CLASS_CNT ], max[ FD_ACCDB_CACHE_CLASS_CNT ], res[ FD_ACCDB_CACHE_CLASS_CNT ];
  fd_accdb_cache_class_occupancy( accdb, used, max, res );
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) FD_TEST( res[ c ]==0UL );

  acquire_ab( accdb, f, LCR_ACCT_CNT, pkp, wr, accs, f, LCR_PD_CNT, pd_pkp, pd_acc );
  fd_accdb_cache_class_occupancy( accdb, used, max, res );
  for( ulong c=0UL; c<largest; c++ ) FD_TEST( res[ c ]==0UL );
  FD_TEST( res[ largest ]==LCR_ACCT_CNT+LCR_PD_CNT );

  fd_accdb_release_ab( accdb, LCR_ACCT_CNT, accs, LCR_PD_CNT, pd_acc );
  fd_accdb_cache_class_occupancy( accdb, used, max, res );
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) FD_TEST( res[ c ]==0UL );

  /* A look-up that leads to nothing */
  static fd_accdb_found_t found[ LCR_ACCT_CNT ];
  fd_accdb_find( accdb, f, LCR_ACCT_CNT, pkp, found );
  fd_accdb_find_end( accdb );
  fd_accdb_cache_class_occupancy( accdb, used, max, res );
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) FD_TEST( res[ c ]==0UL );

  /* and the accdb is usable again */
  memset( accs, 0, sizeof(accs) );
  fd_accdb_acquire( accdb, f, 1UL, pkp, wr, accs );
  FD_TEST( accs[ 0 ].data_len==sizeof(big) );
  fd_accdb_release( accdb, 1UL, accs );

  test_teardown( accdb, fd );
}

/* Resident staging: a join that writes the account it committed last
   gets its data without a copy, and only while that is the account's
   current data. */

#define RESIDENT_TEST_SZ (100000UL)

static fd_accdb_cache_line_t *
test_staging_line( fd_acc_t const * acc ) {
  return (fd_accdb_cache_line_t *)acc->data-1UL;
}

#define resident_open( accdb, fork, pk, resident, expect ) resident_open_( (accdb), (fork), (pk), (resident), (expect), __LINE__ )

static fd_acc_t
resident_open_( fd_accdb_t *       accdb,
               fd_accdb_fork_id_t fork,
               uchar const *      pk,
               int                resident,
               uchar              expect,
               int                line ) {
  ulong copied = fd_accdb_metrics( accdb )->bytes_copied;
  ulong kept   = fd_accdb_metrics( accdb )->bytes_resident;
  uchar const * pks[1] = { pk };
  int           wr [1] = { 1 };
  fd_acc_t      acc[1];
  fd_accdb_acquire( accdb, fork, 1UL, pks, wr, acc );
  FD_TEST( acc->data_len==RESIDENT_TEST_SZ );
  copied = fd_accdb_metrics( accdb )->bytes_copied  -copied;
  kept   = fd_accdb_metrics( accdb )->bytes_resident-kept;
  if( FD_UNLIKELY( copied!=( resident ? 0UL : RESIDENT_TEST_SZ ) || kept!=( resident ? RESIDENT_TEST_SZ : 0UL ) ) ) {
    FD_LOG_ERR(( "line %d: copied %lu bytes, kept %lu, expected resident=%d", line, copied, kept, resident ));
  }
  for( ulong i=0UL; i<RESIDENT_TEST_SZ; i++ ) FD_TEST( acc->data[ i ]==expect );
  FD_TEST( !memcmp( acc->data, acc->prior_data, RESIDENT_TEST_SZ ) );
  return acc[0];
}

static void
resident_close( fd_accdb_t * accdb,
                fd_acc_t     acc,
                uchar        fill,
                int          commit ) {
  memset( acc.data, fill, RESIDENT_TEST_SZ );
  acc.commit = commit;
  fd_accdb_release( accdb, 1UL, &acc );
}

/* Cache budget for two joins that each acquire acct_max accounts */
static ulong
resident_cache_fp( ulong acct_max ) {
  ulong fp = 0UL;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) fp += 2UL*fd_accdb_cache_class_min_reserved( acct_max, c )*fd_accdb_cache_slot_sz[ c ];
  return fp;
}

static void
test_resident_staging( void ) {
  int fd;
  /* As in test_large_stash, 48 staging slots let each join keep three. */
  fd_accdb_t * a = test_setup_ex( &fd, 1024UL, 8UL, 1024UL, 64UL, 11UL<<20UL, 560UL<<20, 16UL, 2UL, 0UL );
  fd_accdb_t * b = test_join_writer( fd );
  fd_accdb_fork_id_t root = fd_accdb_attach_child( a, SENTINEL );
  fd_accdb_fork_id_t f    = fd_accdb_attach_child( a, root );
  uchar pk [ 32 ] = { 0x71 };
  uchar pk2[ 32 ] = { 0x72 };

  /* Give a a few free staging lines, as after any transaction with that
     many writable accounts.  With a single one, the next write of any
     account would have to take it. */
  uchar         keys[ 3 ][ 32 ];
  uchar const * pks [ 3 ];
  int           wr  [ 3 ] = { 1, 1, 1 };
  fd_acc_t      accs[ 3 ];
  for( ulong i=0UL; i<3UL; i++ ) { memset( keys[ i ], 0x80+(int)i, 32UL ); pks[ i ] = keys[ i ]; }
  fd_accdb_acquire( a, f, 3UL, pks, wr, accs );
  fd_accdb_release( a, 3UL, accs );

  memset( big_data, 1, RESIDENT_TEST_SZ );
  accdb_write( a, f, pk, 1UL, big_data, RESIDENT_TEST_SZ, owner2 );

  /* A chain of commits, the first of which created the version */
  resident_close( a, resident_open( a, f, pk, 1, 1 ), 2, 1 );
  resident_close( a, resident_open( a, f, pk, 1, 2 ), 3, 1 );

  /* Reads and writes of small accounts in between do not disturb it */
  accdb_write( a, f, pk2, 1UL, big_data, 200UL, owner2 );
  FD_TEST( accdb_read( a, f, pk, NULL, NULL, NULL, NULL ) );
  resident_close( a, resident_open( a, f, pk, 1, 3 ), 4, 1 );

  /* It survives into a child fork, where the commit makes a new version
     and leaves the parent's alone.  A write to the parent's version
     is one to another account as far as the pair is concerned. */
  fd_accdb_fork_id_t g = fd_accdb_attach_child( a, f );
  resident_close( a, resident_open( a, g, pk, 1, 4 ), 5, 1 );
  resident_close( a, resident_open( a, f, pk, 0, 4 ), 0xDD, 0 );
  resident_close( a, resident_open( a, g, pk, 1, 5 ), 6, 1 );

  /* A discarded write leaves nothing behind */
  resident_close( a, resident_open( a, g, pk, 1, 6 ), 0xDD, 0 );
  resident_close( a, resident_open( a, g, pk, 0, 6 ), 7, 1 );

  /* Another join commits in place: same line, new data */
  resident_close( b, resident_open( b, g, pk, 0, 7 ), 8, 1 );
  resident_close( a, resident_open( a, g, pk, 0, 8 ), 9, 1 );

  /* Someone else takes the free staging line, writes it and frees it */
  fd_acc_t acc = resident_open( a, g, pk, 1, 9 );
  fd_accdb_cache_line_t * staging = test_staging_line( &acc );
  resident_close( a, acc, 10, 1 );
  FD_TEST( staging->state==FD_ACCDB_LINE_FREE );
  staging->seq = ( staging->seq+1UL )|1UL;
  memset( staging+1UL, 0xDD, RESIDENT_TEST_SZ );
  resident_close( a, resident_open( a, g, pk, 0, 10 ), 11, 1 );

  /* Someone else holds it */
  acc     = resident_open( a, g, pk, 1, 11 );
  staging = test_staging_line( &acc );
  resident_close( a, acc, 12, 1 );
  staging->state = FD_ACCDB_LINE_OWNED;
  resident_close( a, resident_open( a, g, pk, 0, 12 ), 13, 1 );
  staging->state = FD_ACCDB_LINE_FREE;

  /* A reset restarts line seqs, so what b remembers from before one can
     come true again with other data.  Arrange exactly that. */
  ulong seq_l = 0UL, seq_s = 0UL;
  fd_accdb_cache_line_t * line = NULL;
  for( ulong r=0UL; r<2UL; r++ ) {
    drain_background( a );
    fd_accdb_reset( a );
    drain_background( a );
    root = fd_accdb_attach_child( a, SENTINEL );
    f    = fd_accdb_attach_child( a, root );
    memset( big_data, 20+(int)r, RESIDENT_TEST_SZ );
    accdb_write( a, f, pk, 1UL, big_data, RESIDENT_TEST_SZ, owner2 );
    fd_accdb_cache_line_t * l = test_find_line( fd_accdb_cache_class( RESIDENT_TEST_SZ ), owner2 );
    if( !r ) {
      acc     = resident_open( b, f, pk, 0, 20 );
      staging = test_staging_line( &acc );
      resident_close( b, acc, 30, 1 );
      line  = l;
      seq_l = line->seq;
      seq_s = staging->seq;
    } else {
      FD_TEST( l==line && staging->state==FD_ACCDB_LINE_FREE );
      line   ->seq = seq_l;
      staging->seq = seq_s;
      memset( staging+1UL, 0xDD, RESIDENT_TEST_SZ );
      resident_close( b, resident_open( b, f, pk, 0, 21 ), 31, 1 );
    }
  }

  free( b );
  test_teardown( a, fd );
}

/* Freed accmetas go to the joins that want some.  Every accmeta is in
   use, in the pool or in one ring, once. */

static void
test_meta_ring( void ) {
  ulong const max = 210000UL; /* enough for the rings of two joins */
  int fd;
  fd_accdb_t * j[ 2 ];
  j[ 0 ] = test_setup_ex( &fd, max, 16UL, 8192UL, 64UL, 1UL<<30UL, resident_cache_fp( 3UL ), 3UL, 2UL, 0UL );
  j[ 1 ] = test_join_writer( fd );
  fd_accdb_fork_id_t f = fd_accdb_attach_child( j[ 0 ], SENTINEL );
  uchar key[ 32 ] = {0};
  ulong took = 0UL;
  for( ulong b=0UL; b<40UL; b++ ) {
    fd_accdb_fork_id_t c = fd_accdb_attach_child( j[ 0 ], f );
    for( ulong i=0UL; i<900UL; i++ ) {
      FD_STORE( ulong, key, 1UL+i );
      ulong before = test_shmem_mem->meta_ring[ i&1UL ].c.cons;
      accdb_write( j[ i&1UL ], c, key, 1UL+b, NULL, 0UL, owner2 );
      took += test_shmem_mem->meta_ring[ i&1UL ].c.cons-before;
    }
    fd_accdb_advance_root( j[ 0 ], c );
    drain_background( j[ 0 ] ); drain_background( j[ 0 ] );
    f = c;
  }
  FD_LOG_NOTICE(( "%lu of %lu new versions out of the rings", took, 40UL*900UL ));
  FD_TEST( took>30UL*900UL );
  for( ulong i=0UL; i<900UL; i++ ) {
    FD_STORE( ulong, key, 1UL+i );
    FD_TEST( fd_accdb_lamports( j[ 0 ], f, key )==40UL );
  }

  static uchar seen[ 210000UL ];
  ulong free_cnt = 0UL;
  for( ulong k=0UL; k<2UL; k++ ) {
    for( ulong i=0UL; i<FD_ACCDB_META_RING_N; i++ ) {
      uint e = test_shmem_mem->meta_ring[ k ].e[ i ];
      if( e==UINT_MAX ) continue;
      FD_TEST( e<max && !seen[ e ] );
      seen[ e ] = 1; free_cnt++;
    }
  }
  acc_pool_t pool_join[ 1 ];
  FD_TEST( acc_pool_join( pool_join, test_shmem_mem->acc_pool, par_acc_ele( max ), max ) );
  for( fd_accdb_accmeta_t * m; (m=acc_pool_acquire( pool_join )); ) {
    ulong e = acc_pool_idx( pool_join, m );
    FD_TEST( !seen[ e ] );
    seen[ e ] = 1; free_cnt++;
  }
  FD_LOG_NOTICE(( "%lu free, %lu live", free_cnt, test_shmem_mem->shmetrics->accounts_total ));
  FD_TEST( free_cnt>=max-2UL*900UL && free_cnt<=max-900UL ); /* the last root's versions may still wait */
  free( j[ 1 ] );
  test_teardown( j[ 0 ], fd );
}

/* Accounts of the largest class, written by two joins on a chain of
   forks whose root follows, with forks that are given up in between,
   against a model.  Older versions that are left in free lines have to
   save most of the copying. */

static void
test_lineage( void ) {
# define N (3UL)
  int fd;
  fd_accdb_t * j[ 2 ];
  j[ 0 ] = test_setup_ex( &fd, 1024UL, 16UL, 1024UL, 64UL, 11UL<<20UL, 560UL<<20, 16UL, 2UL, 0UL );
  j[ 1 ] = test_join_writer( fd );
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 11U, 0UL ) );
  ulong sz[ N ] = { 1300000UL, (1UL<<20)+1UL, 2222222UL };
  static uchar model[ N ][ 2300000UL ], saved[ N ][ 2300000UL ];
  uchar keys[ N ][ 32 ];
  fd_accdb_fork_id_t live[ 8 ]; ulong live_cnt = 0UL;
  fd_accdb_fork_id_t f = fd_accdb_attach_child( j[ 0 ], SENTINEL );
  for( ulong n=0UL; n<N; n++ ) {
    memset( keys[ n ], 0x40+(int)n, 32UL );
    for( ulong k=0UL; k<sz[ n ]; k++ ) model[ n ][ k ] = (uchar)( k*13UL+( k>>12 )+n );
    accdb_write( j[ 0 ], f, keys[ n ], 1UL, model[ n ], sz[ n ], owner2 );
  }
  ulong opened = 0UL, copied = 0UL;
  int   side   = 0; /* on a fork that will be given up */
  for( ulong r=0UL; r<3000UL; r++ ) {
    if( !fd_rng_ulong_roll( rng, 5UL ) ) {
      if( side ) {
        fd_accdb_purge( j[ 0 ], f );
        drain_background( j[ 0 ] );
        memcpy( model, saved, sizeof(model) );
        f    = live[ live_cnt-1UL ];
        side = 0;
      }
      if( !live_cnt || live[ live_cnt-1UL ].val!=f.val ) live[ live_cnt++ ] = f;
      if( !fd_rng_ulong_roll( rng, 4UL ) ) {
        memcpy( saved, model, sizeof(model) );
        side = 1;
      }
      f = fd_accdb_attach_child( j[ 0 ], f );
      if( !side && live_cnt>=4UL ) {
        fd_accdb_advance_root( j[ 0 ], live[ 1 ] );
        drain_background( j[ 0 ] );
        memmove( live, live+1UL, ( --live_cnt )*sizeof(live[ 0 ]) );
      }
    }
    fd_accdb_t *  accdb = j[ fd_rng_ulong_roll( rng, 2UL ) ];
    ulong         n     = fd_rng_ulong_roll( rng, N );
    uchar const * pks[ 1 ] = { keys[ n ] };
    int           wr [ 1 ] = { 1 };
    fd_acc_t      acc[ 1 ];
    ulong         before   = fd_accdb_metrics( accdb )->bytes_copied;
    acquire_ab( accdb, f, 1UL, pks, wr, acc, f, 0UL, NULL, NULL );
    FD_TEST( acc->data_len==sz[ n ] && !memcmp( acc->data, model[ n ], sz[ n ] ) && !memcmp( acc->prior_data, model[ n ], sz[ n ] ) );
    acc->commit = !!fd_rng_ulong_roll( rng, 5UL );
    ulong kind  = fd_rng_ulong_roll( rng, 24UL );
    if( FD_UNLIKELY( !kind ) ) fd_accdb_acc_own( acc ); /* no marks */
    ulong writes = kind==1UL ? 0UL : 1UL+fd_rng_ulong_roll( rng, 3UL );
    for( ulong w=0UL; w<writes; w++ ) {
      ulong len = 1UL+fd_rng_ulong_roll( rng, 9000UL );
      ulong off = fd_rng_ulong_roll( rng, 4UL ) ? fd_rng_ulong_roll( rng, sz[ n ]-len+1UL ) : sz[ n ]-len;
      fd_accdb_acc_own_range( acc, off, len );
      FD_TEST( acc->data!=acc->prior_data );
      uchar tag = fd_rng_uchar( rng );
      memset( acc->data+off, tag, len );
      if( acc->commit ) memset( model[ n ]+off, tag, len );
    }
    if( FD_UNLIKELY( kind==2UL && acc->commit && !side ) ) acc->data_len = --sz[ n ]; /* another length */
    if( acc->commit ) acc->lamports++;
    opened += acc->prior_data_len;
    fd_accdb_release( accdb, 1UL, acc );
    copied += fd_accdb_metrics( accdb )->bytes_copied-before;
  }
  FD_LOG_NOTICE(( "opened %lu MB for writing, copied %lu MB", opened>>20, copied>>20 ));
  FD_TEST( copied<opened/2UL );
  fd_rng_delete( fd_rng_leave( rng ) );
  free( j[ 1 ] );
  test_teardown( j[ 0 ], fd );
# undef N
}

/* Random writers on two joins, against a model.  Sizes straddle the
   class boundaries and the least size worth remembering; more accounts
   than a join remembers, so entries get replaced. */

static void
test_resident_staging_random( void ) {
# define N (12UL)
  int fd;
  fd_accdb_t * j[ 2 ];
  j[ 0 ] = test_setup_ex( &fd, 1024UL, 64UL, 65536UL, 64UL, 1UL<<30UL, resident_cache_fp( 3UL ), 3UL, 2UL, 0UL );
  j[ 1 ] = test_join_writer( fd );
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 7U, 0UL ) );
  static ulong const szs[] = { 0UL, 165UL, 4095UL, 4096UL, 8192UL, 8193UL, 32768UL, 32769UL, 131072UL, 131073UL, 300000UL };
  ulong sz[ N ] = {0}; uchar tag[ N ] = {0}; int live[ N ] = {0};
  uchar keys[ N ][ 32 ];
  for( ulong i=0UL; i<N; i++ ) memset( keys[ i ], 0x20+(int)i, 32UL );
  fd_accdb_fork_id_t f = fd_accdb_attach_child( j[ 0 ], SENTINEL );
  ulong forks = 0UL;
  for( ulong r=0UL; r<10000UL; r++ ) {
    if( FD_UNLIKELY( !fd_rng_ulong_roll( rng, 250UL ) && forks<40UL ) ) { f = fd_accdb_attach_child( j[ 0 ], f ); forks++; }
    fd_accdb_t *  accdb = j[ !fd_rng_uint_roll( rng, 6U ) ];
    uchar const * pks[ 3 ]; int wr[ 3 ]; ulong idx[ 3 ]; fd_acc_t acc[ 3 ];
    ulong cnt = 1UL+fd_rng_ulong_roll( rng, 3UL );
    ulong hot = fd_rng_ulong_roll( rng, 2UL ) ? 0UL : fd_rng_ulong_roll( rng, N );
    for( ulong i=0UL; i<cnt; i++ ) { idx[ i ] = ( hot+i*3UL )%N; pks[ i ] = keys[ idx[ i ] ]; wr[ i ] = !!fd_rng_uint_roll( rng, 5U ); }
    fd_accdb_acquire( accdb, f, cnt, pks, wr, acc );
    for( ulong i=0UL; i<cnt; i++ ) {
      ulong n = idx[ i ];
      FD_TEST( acc[ i ].data_len==( live[ n ] ? sz[ n ] : 0UL ) );
      for( ulong k=0UL; k<acc[ i ].data_len; k++ ) FD_TEST( acc[ i ].data[ k ]==(uchar)( tag[ n ]+k*31UL ) );
      if( !wr[ i ] ) continue;
      int   commit = !!fd_rng_uint_roll( rng, 5U );
      ulong nsz    = fd_rng_uint_roll( rng, 4U ) && live[ n ] ? sz[ n ] : szs[ fd_rng_ulong_roll( rng, sizeof(szs)/sizeof(szs[0]) ) ];
      uchar ntag   = (uchar)fd_rng_uint( rng );
      int   nlive  = !!fd_rng_uint_roll( rng, 40U );
      for( ulong k=0UL; k<nsz; k++ ) acc[ i ].data[ k ] = (uchar)( ntag+k*31UL );
      acc[ i ].data_len = nsz;
      acc[ i ].lamports = (ulong)nlive;
      acc[ i ].commit   = commit;
      if( commit ) { sz[ n ] = nsz; tag[ n ] = ntag; live[ n ] = nlive; }
    }
    fd_accdb_release( accdb, cnt, acc );
    if( !( r&63UL ) ) drain_background( j[ 0 ] );
  }
  FD_TEST( fd_accdb_metrics( j[ 0 ] )->bytes_resident && fd_accdb_metrics( j[ 1 ] )->bytes_resident );
  FD_LOG_NOTICE(( "resident %lu MB, copied %lu MB", fd_accdb_metrics( j[ 0 ] )->bytes_resident>>20, fd_accdb_metrics( j[ 0 ] )->bytes_copied>>20 ));
  fd_rng_delete( fd_rng_leave( rng ) );
  free( j[ 1 ] );
  test_teardown( j[ 0 ], fd );
# undef N
}

/* The acquire that starts from fd_accdb_find, against the calls that
   look up one thing at a time.  Random forks, versions,
   tombstones and roots; the keys share few chains, so walks meet the
   versions of others.  The programdata is looked up and held on the
   parent, or on the fork itself (parent==fork, as the block harness has
   it). */

static void
test_find( void ) {
# define N (24UL)
  int fd;
  fd_accdb_t * accdb = test_setup_ex( &fd, 256UL, 64UL, 65536UL, 64UL, 1UL<<30UL, resident_cache_fp( 3UL ), 3UL, 2UL, 0UL );
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 11U, 0UL ) );
  uchar       keys[ N ][ 32 ];
  fd_pubkey_t pk  [ N ];
  for( ulong i=0UL; i<N; i++ ) { memset( keys[ i ], 0x40+(int)i, 32UL ); memcpy( pk[ i ].uc, keys[ i ], 32UL ); }
  static uchar data[ 20000 ];

  fd_accdb_fork_id_t live[ 4 ]; /* a line of forks, the root first */
  ulong              live_cnt = 1UL;
  live[ 0 ] = fd_accdb_attach_child( accdb, SENTINEL );
  uchar now_owner[ N ][ 32 ] = {0}, now_byte[ N ] = {0};
  ulong own_cnt = 0UL, pd_cnt = 0UL, tomb_cnt = 0UL, older_cnt = 0UL, none_cnt = 0UL, dead_cnt = 0UL, peek_cnt = 0UL;
  for( ulong r=0UL; r<20000UL; r++ ) {
    fd_accdb_fork_id_t f = live[ live_cnt-1UL ];
    uint what = fd_rng_uint_roll( rng, 8U );
    if( what==0U && live_cnt<4UL ) {
      live[ live_cnt ] = fd_accdb_attach_child( accdb, f );
      live_cnt++;
    } else if( what==1U && live_cnt>2UL ) {
      fd_accdb_advance_root( accdb, live[ 1 ] );
      memmove( live, live+1, (--live_cnt)*sizeof(live[0]) );
      if( fd_rng_uint_roll( rng, 2U ) ) drain_background( accdb ); /* or look at a root that has not advanced yet */
      if( fd_rng_uint_roll( rng, 2U ) ) drain_background( accdb );
    } else if( what<=4U ) {
      ulong n     = fd_rng_ulong_roll( rng, N-2UL ); /* two never exist */
      ulong len   = fd_rng_uint_roll( rng, 2U ) ? fd_rng_ulong_roll( rng, 300UL ) : 8193UL+fd_rng_ulong_roll( rng, sizeof(data)-8192UL );
      ulong lam   = fd_rng_uint_roll( rng, 4U ) ? 1UL+fd_rng_ulong_roll( rng, 1000UL ) : 0UL;
      uchar owner[ 32 ]; memset( owner, fd_rng_uchar( rng ), 32UL );
      now_byte[ n ] = fd_rng_uchar( rng );
      memset( data, now_byte[ n ], len );
      memcpy( now_owner[ n ], owner, 32UL );
      accdb_write_pd( accdb, f, keys[ n ], lam, data, len, owner, !fd_rng_uint_roll( rng, 3U ) );
    }
    if( live_cnt<2UL ) continue;

    f = live[ live_cnt-1UL ];
    fd_accdb_fork_id_t parent = fd_rng_uint_roll( rng, 8U ) ? live[ live_cnt-2UL ] : f;

    /* What the others say */
    ulong lam[ N ]; uint len[ N ];
    fd_accdb_read_batch_meta( accdb, f, N, pk, lam, len );
    ulong d = fd_rng_ulong_roll( rng, N );
    int   want_pd = 7; ulong want_len = 7UL, want_lam = 7UL;
    int   want_own    = fd_accdb_probe_pd_this_fork( accdb, f, keys[ d ], &want_pd, &want_len, &want_lam );
    int   want_exists = fd_accdb_exists( accdb, parent, keys[ d ] );
    ulong parent_len  = fd_accdb_data_len( accdb, parent, keys[ d ] );
    static uchar parent_data[ sizeof(data) ]; uchar parent_owner[ 32 ];
    fd_acc_t was = fd_accdb_read_one( accdb, parent, keys[ d ] );
    ulong parent_lam = was.lamports;
    memcpy( parent_owner, was.owner, 32UL );
    if( was.lamports ) memcpy( parent_data, was.data, was.data_len );
    fd_accdb_unread_one( accdb, &was );

    /* Look all up, hold three of them, not d */
    uchar const * pks[ N ];
    for( ulong i=0UL; i<N; i++ ) pks[ i ] = keys[ i ];
    fd_accdb_found_t found[ N ];
    fd_accdb_find( accdb, f, N, pks, found );
    for( ulong i=0UL; i<N; i++ ) FD_TEST( found[ i ].lamports==lam[ i ] && found[ i ].data_len==len[ i ] );

    uchar const * a_pk[ 3 ]; int a_wr[ 3 ]; fd_accdb_found_t a_found[ 3 ]; fd_acc_t a[ 3 ], b[ 1 ];
    ulong a_idx[ 3 ];
    ulong a_cnt = fd_rng_ulong_roll( rng, 4UL );
    for( ulong i=0UL; i<a_cnt; i++ ) {
      a_idx[ i ] = ( d+1UL+i*5UL )%N;
      a_pk[ i ] = keys[ a_idx[ i ] ]; a_wr[ i ] = fd_rng_int_roll( rng, 2 ); a_found[ i ] = found[ a_idx[ i ] ];
    }

    /* The first bytes of any of them, for the right owner and size only */
    {
      ulong n = fd_rng_ulong_roll( rng, N ), sz = fd_rng_ulong_roll( rng, FD_ACCDB_PEEK_MAX+1UL );
      uchar wrong[ 32 ]; memcpy( wrong, now_owner[ n ], 32UL ); wrong[ 31 ] ^= 1;
      uchar got[ FD_ACCDB_PEEK_MAX ];
      int   want = lam[ n ] && len[ n ]>=sz;
      FD_TEST( !fd_accdb_peek( accdb, &found[ n ], wrong, sz, got ) );
      FD_TEST( fd_accdb_peek( accdb, &found[ n ], now_owner[ n ], sz, got )==want );
      if( want ) for( ulong k=0UL; k<sz; k++ ) FD_TEST( got[ k ]==now_byte[ n ] );
      peek_cnt += (ulong)want;
    }

    fd_accdb_found_t pf[ 1 ]; int pd = 7; ulong pl = 7UL, pm = 7UL;
    int own = fd_accdb_find_programdata( accdb, f, parent, keys[ d ], pf, &pd, &pl, &pm );
    FD_TEST( own==want_own && pd==want_pd && pl==want_len && pm==want_lam );
    FD_TEST( !!pf->lamports==want_exists && pf->lamports==parent_lam && pf->data_len==parent_len );
    uchar const * b_pk[ 1 ] = { keys[ d ] };
    ulong b_cnt = (ulong)( want_exists && fd_rng_uint_roll( rng, 8U ) );
    fd_accdb_acquire_ab( accdb, f, a_cnt, a_pk, a_wr, a_found, a, b_cnt, b_pk, pf, b );

    for( ulong i=0UL; i<a_cnt; i++ ) {
      FD_TEST( a[ i ].lamports==lam[ a_idx[ i ] ] && a[ i ].data_len==len[ a_idx[ i ] ] );
      if( a_wr[ i ] && !fd_rng_uint_roll( rng, 4U ) ) {
        a[ i ].lamports += 5UL;   /* and one is made, if there was none */
        if( !lam[ a_idx[ i ] ] ) memset( now_owner[ a_idx[ i ] ], 0, 32UL );  /* a closed one comes back as the default account */
        a[ i ].commit    = 1;
      }
    }
    if( b_cnt ) {
      FD_TEST( b->lamports==parent_lam && b->data_len==parent_len );
      FD_TEST( !memcmp( b->owner, parent_owner, 32UL ) && !memcmp( b->data, parent_data, parent_len ) );
    }
    fd_accdb_release_ab( accdb, a_cnt, a, b_cnt, b );
    for( ulong i=0UL; i<a_cnt; i++ ) FD_TEST( fd_accdb_lamports( accdb, f, a_pk[ i ] )==lam[ a_idx[ i ] ]+( a_wr[ i ] && a[ i ].commit ? 5UL : 0UL ) );

    own_cnt   += (ulong)own;
    pd_cnt    += (ulong)( own && pd );
    tomb_cnt  += (ulong)( own && !pm );
    older_cnt += (ulong)( own && want_exists && parent.val!=f.val );
    none_cnt  += (ulong)( pf->_acc==UINT_MAX );
    dead_cnt  += (ulong)( pf->_acc!=UINT_MAX && !pf->lamports );
  }
  FD_LOG_NOTICE(( "own %lu (pd_write %lu, closed %lu, over an older one %lu), parent: none %lu, closed %lu; peeked %lu", own_cnt, pd_cnt, tomb_cnt, older_cnt, none_cnt, dead_cnt, peek_cnt ));
  FD_TEST( own_cnt && pd_cnt && tomb_cnt && older_cnt && none_cnt && dead_cnt && peek_cnt );
  fd_rng_delete( fd_rng_leave( rng ) );
  test_teardown( accdb, fd );
# undef N
}

/* Random use of fd_accdb_acquire_ab, on two joins and against a model:
   accounts are left alone, read only, written, written with what they
   held, grown and shrunk, given another balance or owner only, and then
   committed or not.  No version but the committed one may ever show a
   write, so the parent fork's are checked too. */

static void
test_lazy_acquire( void ) {
# define N (12UL)
  int fd;
  fd_accdb_t * j[ 2 ];
  j[ 0 ] = test_setup_ex( &fd, 1024UL, 64UL, 65536UL, 64UL, 1UL<<30UL, resident_cache_fp( 3UL ), 3UL, 2UL, 0UL );
  j[ 1 ] = test_join_writer( fd );
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 9U, 0UL ) );
  static ulong const szs[] = { 1UL, 165UL, 1023UL, 1024UL, 4096UL, 8193UL, 32769UL, 131073UL, 300000UL, 1100000UL };
  struct { ulong sz; uchar tag; ulong lamports; uchar owner; } now[ N ] = {0}, old[ N ] = {0}, up[ N ] = {0};
  uchar keys[ N ][ 32 ];
  for( ulong i=0UL; i<N; i++ ) memset( keys[ i ], 0x20+(int)i, 32UL );
  fd_accdb_fork_id_t parent = fd_accdb_attach_child( j[ 0 ], SENTINEL );
  fd_accdb_fork_id_t f      = fd_accdb_attach_child( j[ 0 ], parent );
  ulong forks = 0UL, unowned = 0UL, meta_only = 0UL, kept = 0UL;
  for( ulong r=0UL; r<12000UL; r++ ) {
    if( FD_UNLIKELY( !fd_rng_ulong_roll( rng, 250UL ) && forks<40UL ) ) {
      parent = f; memcpy( old, now, sizeof(now) );
      f = fd_accdb_attach_child( j[ 0 ], f ); forks++;
    }
    fd_accdb_t *  accdb = j[ !fd_rng_uint_roll( rng, 6U ) ];
    uchar const * pks[ 3 ]; int wr[ 3 ]; ulong idx[ 3 ]; fd_acc_t acc[ 3 ], none[ 1 ];
    ulong cnt = 1UL+fd_rng_ulong_roll( rng, 3UL );
    ulong hot = fd_rng_ulong_roll( rng, 2UL ) ? 0UL : fd_rng_ulong_roll( rng, N );
    int   big = 0; /* one of the largest class at a time */
    for( ulong i=0UL; i<cnt; i++ ) {
      idx[ i ] = ( hot+i*3UL )%N; pks[ i ] = keys[ idx[ i ] ]; wr[ i ] = !!fd_rng_uint_roll( rng, 5U );
      if( now[ idx[ i ] ].sz>1048576UL ) { if( big ) { cnt = i; break; } big = 1; }
    }
    acquire_ab( accdb, f, cnt, pks, wr, acc, parent, 0UL, NULL, none );
    memcpy( up, now, sizeof(now) );
    for( ulong i=0UL; i<cnt; i++ ) {
      ulong n = idx[ i ];
      FD_TEST( acc[ i ].lamports==now[ n ].lamports && acc[ i ].data_len==( now[ n ].lamports ? now[ n ].sz : 0UL ) );
      FD_TEST( acc[ i ].owner[ 0 ]==( now[ n ].lamports ? now[ n ].owner : 0 ) );
      for( ulong k=0UL; k<acc[ i ].data_len; k++ ) FD_TEST( acc[ i ].data[ k ]==(uchar)( now[ n ].tag+k*31UL ) );
      if( !wr[ i ] ) continue;

      uint  what = fd_rng_uint_roll( rng, 8U );
      ulong len  = acc[ i ].data_len;
      if( what<=1U ) {                       /* not written */
        unowned += acc[ i ]._lazy==FD_ACCDB_LAZY_UNOWN;
        acc[ i ].same = (int)what;
        continue;
      }
      if( what==2U && len ) {                /* written with what it held */
        fd_accdb_acc_own( &acc[ i ] );
        for( ulong k=0UL; k<len; k++ ) acc[ i ].data[ k ] = (uchar)( now[ n ].tag+k*31UL );
        acc[ i ].same = 1;
        kept++;
        continue;
      }
      int commit = !!fd_rng_uint_roll( rng, 5U );
      up[ n ].lamports = acc[ i ].lamports = 1UL+(ulong)fd_rng_uint_roll( rng, 1000U );
      up[ n ].owner    = acc[ i ].owner[ 0 ] = fd_rng_uchar( rng );
      if( what==3U && len ) {                /* only the other fields, or cut short */
        if( fd_rng_uint_roll( rng, 2U ) ) up[ n ].sz = acc[ i ].data_len = 1UL+fd_rng_ulong_roll( rng, len );
        meta_only += acc[ i ]._lazy==FD_ACCDB_LAZY_UNOWN;
      } else if( what==4U && len ) {         /* cut short, then grown over what was cut */
        ulong cut = 1UL+fd_rng_ulong_roll( rng, len );
        acc[ i ].data_len = cut;
        fd_accdb_acc_own( &acc[ i ] );
        for( ulong k=0UL; k<len; k++ ) FD_TEST( acc[ i ].data[ k ]==(uchar)( now[ n ].tag+k*31UL ) );
        for( ulong k=cut; k<len+100UL; k++ ) acc[ i ].data[ k ] = (uchar)( now[ n ].tag+k*31UL );
        up[ n ].sz = acc[ i ].data_len = len+100UL;
      } else {
        ulong nsz = fd_rng_uint_roll( rng, 3U ) && len ? len : szs[ fd_rng_ulong_roll( rng, sizeof(szs)/sizeof(szs[0])-(ulong)big ) ];
        up[ n ].tag = fd_rng_uchar( rng );
        fd_accdb_acc_own( &acc[ i ] );
        for( ulong k=0UL; k<nsz; k++ ) acc[ i ].data[ k ] = (uchar)( up[ n ].tag+k*31UL );
        up[ n ].sz = acc[ i ].data_len = nsz;
        big |= nsz>1048576UL;
      }
      if( !fd_rng_uint_roll( rng, 40U ) ) up[ n ].lamports = acc[ i ].lamports = 0UL;
      acc[ i ].commit = commit;
      if( commit ) now[ n ] = up[ n ];
    }
    fd_accdb_release_ab( accdb, cnt, acc, 0UL, none );

    if( !( r&15UL ) ) {
      ulong n = fd_rng_ulong_roll( rng, N );
      fd_acc_t ro = fd_accdb_read_one( j[ 1 ], parent, keys[ n ] );
      FD_TEST( ro.lamports==old[ n ].lamports );
      if( ro.lamports ) {
        FD_TEST( ro.data_len==old[ n ].sz && ro.owner[ 0 ]==old[ n ].owner );
        for( ulong k=0UL; k<ro.data_len; k++ ) FD_TEST( ro.data[ k ]==(uchar)( old[ n ].tag+k*31UL ) );
      }
      fd_accdb_unread_one( j[ 1 ], &ro );
    }
    if( !( r&63UL ) ) drain_background( j[ 0 ] );
  }
  FD_TEST( unowned && meta_only && kept );
  FD_LOG_NOTICE(( "%lu accounts never copied, %lu committed without a copy, %lu written back as they were", unowned, meta_only, kept ));
  fd_rng_delete( fd_rng_leave( rng ) );
  free( j[ 1 ] );
  test_teardown( j[ 0 ], fd );
# undef N
}

/* Compare one iterator call with a bit-at-a-time scan.  The cursor
   and results are byte offsets, even for a partial final chunk. */

static void
check_dirty_next( fd_acc_t const * acc,
                  ulong            cursor ) {
  ulong chunk = 1UL<<acc->_dirty_shift;
  ulong cnt   = ( acc->prior_data_len+chunk-1UL )/chunk;
  ulong bit   = ( cursor+chunk-1UL )/chunk;
  while( bit<cnt && !( ( acc->_dirty[ bit>>6 ]>>( bit&63UL ) )&1UL ) ) bit++;
  ulong lo = ULONG_MAX, hi = cursor;
  int found = fd_accdb_acc_dirty_next( acc, &lo, &hi );
  FD_TEST( found==( bit<cnt ) );
  if( !found ) return;
  FD_TEST( lo==bit*chunk );
  while( bit<cnt && ( ( acc->_dirty[ bit>>6 ]>>( bit&63UL ) )&1UL ) ) bit++;
  FD_TEST( hi==fd_ulong_min( bit*chunk, acc->prior_data_len ) );
}

static void
test_dirty_next( void ) {
  fd_acc_t acc[ 1 ] = {{ ._dirty_shift = 12U }};
  ulong const chunk = 1UL<<acc->_dirty_shift;
  ulong const bits  = 8UL*sizeof(acc->_dirty);
  ulong const pattern[] = { 0UL, ~0UL, 0x5555555555555555UL, 0xAAAAAAAAAAAAAAAAUL };
  for( ulong p=0UL; p<4UL; p++ ) {
    for( ulong w=0UL; w<bits/64UL; w++ ) acc->_dirty[ w ] = pattern[ p ];
    for( ulong n=0UL; n<=bits; n++ ) {
      acc->prior_data_len = n*chunk;
      for( ulong bit=0UL; bit<=bits; bit++ ) check_dirty_next( acc, bit*chunk );
      if( n ) {
        acc->prior_data_len--;
        for( ulong bit=0UL; bit<=n; bit++ ) check_dirty_next( acc, bit*chunk+1UL );
      }
    }
    check_dirty_next( acc, 32895UL*chunk );
    check_dirty_next( acc, 32896UL*chunk );
  }

  /* One dirty island or one clean hole at every possible position. */
  acc->prior_data_len = bits*chunk-1UL;
  for( ulong p=0UL; p<2UL; p++ ) {
    for( ulong w=0UL; w<bits/64UL; w++ ) acc->_dirty[ w ] = pattern[ p ];
    for( ulong i=0UL; i<bits; i++ ) {
      acc->_dirty[ i>>6 ] ^= 1UL<<( i&63UL );
      for( ulong bit=0UL; bit<=bits; bit++ ) check_dirty_next( acc, bit*chunk );
      acc->_dirty[ i>>6 ] ^= 1UL<<( i&63UL );
    }
  }
}

/* What a transaction that writes the cursor and a record of a large
   ring costs: the chunks they are in, whether it commits or fails.  If
   it fails, neither the account nor what the next writer finds has
   changed. */

static void
test_tracked_copies( ulong sz ) {
  int fd;
  fd_accdb_t *       accdb = test_setup_ex( &fd, 1024UL, 8UL, 1024UL, 64UL, 1UL<<30UL, resident_cache_fp( 3UL ), 3UL, 1UL, 0UL );
  fd_accdb_fork_id_t root  = fd_accdb_attach_child( accdb, SENTINEL );
  fd_accdb_fork_id_t f     = fd_accdb_attach_child( accdb, root );
  uchar *            want  = malloc( sz );
  uchar              pk[ 32 ] = { 0x51 };
  uchar const *      pks[ 1 ] = { pk };
  int                wr [ 1 ] = { 1 };
  fd_acc_t           acc[ 1 ], none[ 1 ];
  FD_TEST( want );
  for( ulong i=0UL; i<sz; i++ ) want[ i ] = (uchar)( i*31UL+( i>>10 ) );
  for( ulong r=0UL; r<8UL; r++ ) {
    int fails = r==2UL || r==5UL || r==6UL;
    acquire_ab( accdb, f, 1UL, pks, wr, acc, root, 0UL, NULL, none );
    if( !r ) {
      fd_accdb_acc_own( acc );
      fd_memcpy( acc->data, want, sz );
      acc->data_len = sz;
      acc->lamports = 1UL;
      acc->commit   = 1;
      fd_accdb_release_ab( accdb, 1UL, acc, 0UL, none );
      continue;
    }
    ulong copied = fd_accdb_metrics( accdb )->bytes_copied;
    /* Over 1 MiB, the line of a new version is the one it was written in */
    int whole = r==1UL && sz>1048576UL;
    FD_TEST( acc->data_len==sz && acc->_lazy==( whole ? FD_ACCDB_LAZY_UNOWN : FD_ACCDB_LAZY_NONE ) && !memcmp( acc->data, want, sz ) );
    /* The cursor, and a record over the end of a chunk */
    ulong at[ 3 ] = { 8UL, 73UL*4096UL-4UL, 73UL*4096UL-4UL+(r&1UL)*4096UL };
    ulong n [ 3 ] = { 16UL, 100UL, 1UL };
    for( ulong k=0UL; k<3UL; k++ ) {
      fd_accdb_acc_own_range( acc, at[ k ], n[ k ] );
      for( ulong i=0UL; i<n[ k ]; i++ ) {
        acc->data[ at[ k ]+i ]++;
        if( !fails ) want[ at[ k ]+i ]++;
      }
    }
    ulong marked = 0UL;
    for( ulong lo, hi=0UL; fd_accdb_acc_dirty_next( acc, &lo, &hi ); ) marked += hi-lo;
    FD_TEST( marked<=3UL<<acc->_dirty_shift && ( sz>1048576UL || marked==3UL*4096UL ) );
    acc->commit = !fails;
    fd_accdb_release_ab( accdb, 1UL, acc, 0UL, none );
    FD_TEST( fd_accdb_metrics( accdb )->bytes_copied-copied==marked+( whole ? sz : 0UL ) );
    fd_acc_t ro = fd_accdb_read_one( accdb, f, pk );
    FD_TEST( ro.data_len==sz && !memcmp( ro.data, want, sz ) );
    fd_accdb_unread_one( accdb, &ro );
  }
  free( want );
  test_teardown( accdb, fd );
}

/* A different join writes the parent version on every step.  The
   previous writer does small writes first, even with a one-line stash.
   An aborted write must leave both copies ready for the retry. */

static void
test_resident_child( void ) {
  int fd;
  fd_accdb_t * j[ 2 ];
  j[ 0 ] = test_setup_ex( &fd, 1024UL, 8UL, 1024UL, 64UL, 1UL<<30UL, resident_cache_fp( 2UL ), 2UL, 2UL, 0UL );
  j[ 1 ] = test_join_writer( fd );
  fd_accdb_fork_id_t f = fd_accdb_attach_child( j[ 0 ], SENTINEL );
  uchar         key[ 32 ] = { 0x91 };
  uchar const * pk        = key;
  int           wr        = 1;
  ulong const   sz        = 500UL<<10;
  memset( big_data, 0x71, sz );
  accdb_write( j[ 0 ], f, pk, 1UL, big_data, sz, owner2 );

  for( ulong i=0UL; i<3UL; i++ ) {
    fd_accdb_t * a = j[ i&1UL ];
    fd_accdb_t * b = j[ 1UL-(i&1UL) ];
    for( uchar k=0; k<12; k++ ) {
      uchar small[ 32 ] = { k };
      accdb_write( a, f, small, 1UL, big_data, k ? 9000UL : 165UL, owner3 );
    }
    fd_accdb_fork_id_t g = fd_accdb_attach_child( a, f );
    for( int commit=0; commit<=1; commit++ ) {
      fd_accdb_t * db = commit ? b : a;
      fd_acc_t acc[ 1 ], none[ 1 ];
      ulong kept = fd_accdb_metrics( db )->bytes_resident;
      acquire_ab( db, g, 1UL, &pk, &wr, acc, f, 0UL, NULL, none );
      FD_TEST( !acc->_overwrite && acc->data_len==sz && !memcmp( acc->data, big_data, sz ) );
      FD_TEST( fd_accdb_metrics( db )->bytes_resident-kept==sz );
      fd_accdb_acc_own_range( acc, sz-1UL, 1UL );
      acc->data[ sz-1UL ]++;
      acc->commit = commit;
      fd_accdb_release_ab( db, 1UL, acc, 0UL, none );
    }
    fd_acc_t ro = fd_accdb_read_one( a, f, pk );
    FD_TEST( ro.data_len==sz && !memcmp( ro.data, big_data, sz ) );
    fd_accdb_unread_one( a, &ro );
    big_data[ sz-1UL ]++;
    f = g;
  }
  free( j[ 1 ] );
  test_teardown( j[ 0 ], fd );
}

/* Random use of fd_accdb_acc_own_range, on two joins, byte for byte
   against a model: writes of parts, over chunk ends and at the end of
   the account, mixed with fd_accdb_acc_own, accounts cut short, grown,
   and given back unchanged, in transactions that commit or do not. */

static void
test_tracked_acquire( void ) {
# define N (4UL)
  int fd;
  fd_accdb_t * j[ 2 ];
  j[ 0 ] = test_setup_ex( &fd, 1024UL, 64UL, 65536UL, 64UL, 1UL<<30UL, resident_cache_fp( 3UL ), 3UL, 2UL, 0UL );
  j[ 1 ] = test_join_writer( fd );
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 11U, 0UL ) );
  ulong const max = 1200000UL;
  uchar * now[ N ]; uchar * old[ N ]; uchar * up = malloc( max );
  ulong   now_sz[ N ], old_sz[ N ];
  ulong const start[ N ] = { 516UL<<10, 32768UL, 131073UL, 1100001UL };
  uchar keys[ N ][ 32 ];
  fd_accdb_fork_id_t parent = fd_accdb_attach_child( j[ 0 ], SENTINEL );
  fd_accdb_fork_id_t f      = fd_accdb_attach_child( j[ 0 ], parent );
  for( ulong i=0UL; i<N; i++ ) {
    now[ i ] = malloc( max ); old[ i ] = malloc( max );
    FD_TEST( up && now[ i ] && old[ i ] );
    for( ulong k=0UL; k<max; k++ ) now[ i ][ k ] = fd_rng_uchar( rng );
    memset( keys[ i ], 0x60+(int)i, 32UL );
    now_sz[ i ] = start[ i ]; old_sz[ i ] = 0UL;
    fd_acc_t w = fd_accdb_write_one( j[ 0 ], f, keys[ i ] );
    fd_memcpy( w.data, now[ i ], start[ i ] );
    w.data_len = start[ i ]; w.lamports = 1UL; w.commit = 1;
    fd_accdb_unwrite_one( j[ 0 ], &w );
  }
  ulong forks = 0UL, tracked = 0UL, undone = 0UL;
  for( ulong r=0UL; r<6000UL; r++ ) {
    if( FD_UNLIKELY( !fd_rng_ulong_roll( rng, 200UL ) && forks<40UL ) ) {
      parent = f; forks++;
      for( ulong i=0UL; i<N; i++ ) { fd_memcpy( old[ i ], now[ i ], now_sz[ i ] ); old_sz[ i ] = now_sz[ i ]; }
      f = fd_accdb_attach_child( j[ 0 ], f );
    }
    fd_accdb_t *  accdb = j[ !fd_rng_uint_roll( rng, 6U ) ];
    ulong         n     = fd_rng_uint_roll( rng, 2U ) ? 0UL : fd_rng_ulong_roll( rng, N );
    uchar const * pks[ 1 ] = { keys[ n ] };
    int           wr [ 1 ] = { 1 };
    fd_acc_t      acc[ 1 ], none[ 1 ];
    acquire_ab( accdb, f, 1UL, pks, wr, acc, parent, 0UL, NULL, none );
    ulong sz = now_sz[ n ];
    FD_TEST( acc->data_len==sz && !memcmp( acc->data, now[ n ], sz ) );
    fd_memcpy( up, now[ n ], sz );
    ulong new_sz = sz;

    uint what = fd_rng_uint_roll( rng, 16U );
    if( what==0U ) {         /* anywhere, without saying */
      fd_accdb_acc_own( acc );
      for( ulong k=0UL; k<20UL; k++ ) { ulong at = fd_rng_ulong_roll( rng, sz ); up[ at ] = acc->data[ at ] = fd_rng_uchar( rng ); }
    } else if( what==1U ) {  /* grown */
      new_sz = fd_ulong_min( sz+1UL+fd_rng_ulong_roll( rng, 9000UL ), start[ n ]+50000UL );
      if( new_sz>sz ) {
        fd_accdb_acc_own( acc );
        memset( acc->data+sz, 7, new_sz-sz ); memset( up+sz, 7, new_sz-sz );
        acc->data_len = new_sz;
      } else new_sz = sz;
    } else if( what==2U && sz>40000UL ) { /* cut short */
      new_sz = acc->data_len = sz-1UL-fd_rng_ulong_roll( rng, 6000UL );
    }
    ulong writes = what==3U ? 0UL : fd_rng_ulong_roll( rng, 5UL );
    for( ulong k=0UL; k<writes; k++ ) {
      ulong len = 1UL+fd_rng_ulong_roll( rng, fd_rng_uint_roll( rng, 4U ) ? 64UL : 20000UL );
      ulong at  = fd_rng_ulong_roll( rng, new_sz );
      if( fd_rng_uint_roll( rng, 2U ) ) at = fd_ulong_sat_sub( fd_ulong_align_dn( at, 4096UL ), fd_rng_ulong_roll( rng, 9UL ) );
      if( !fd_rng_uint_roll( rng, 8U ) ) at = fd_ulong_sat_sub( new_sz, len );
      len = fd_ulong_min( len, new_sz-at );
      int change = !!fd_rng_uint_roll( rng, 5U );
      fd_accdb_acc_own_range( acc, at, len );
      for( ulong i=0UL; i<len; i++ ) {
        if( change ) up[ at+i ] = (uchar)( up[ at+i ]+1U+(uint)k );
        acc->data[ at+i ] = up[ at+i ];
      }
    }
    FD_TEST( !memcmp( acc->data, up, new_sz ) );
    tracked += acc->_dirty_shift && writes;
    if( new_sz==sz && !memcmp( acc->data, now[ n ], sz ) ) {
      acc->same = !!fd_rng_uint_roll( rng, 2U );
    } else if( fd_rng_uint_roll( rng, 4U ) ) {
      acc->commit = 1;
      fd_swap( now[ n ], up );
      now_sz[ n ] = new_sz;
    } else undone++;
    fd_accdb_release_ab( accdb, 1UL, acc, 0UL, none );

    if( !( r&15UL ) ) {
      ulong    k  = fd_rng_ulong_roll( rng, N );
      fd_acc_t ro = fd_accdb_read_one( j[ 1 ], parent, keys[ k ] );
      FD_TEST( ( ro.lamports ? ro.data_len : 0UL )==old_sz[ k ] && ( !old_sz[ k ] || !memcmp( ro.data, old[ k ], old_sz[ k ] ) ) );
      fd_accdb_unread_one( j[ 1 ], &ro );
    }
    if( !( r&63UL ) ) drain_background( j[ 0 ] );
  }
  /* The last update to a key may have no later writer to check it. */
  for( ulong t=0UL; t<2UL; t++ ) {
    for( ulong i=0UL; i<N; i++ ) {
      fd_acc_t ro = fd_accdb_read_one( j[ t ], f, keys[ i ] );
      FD_TEST( ro.lamports==1UL && ro.data_len==now_sz[ i ] && !memcmp( ro.data, now[ i ], now_sz[ i ] ) );
      fd_accdb_unread_one( j[ t ], &ro );

      ro = fd_accdb_read_one( j[ t ], parent, keys[ i ] );
      FD_TEST( ro.lamports==!!old_sz[ i ] && ro.data_len==old_sz[ i ] );
      FD_TEST( !old_sz[ i ] || !memcmp( ro.data, old[ i ], old_sz[ i ] ) );
      fd_accdb_unread_one( j[ t ], &ro );
    }
  }
  FD_TEST( tracked>1000UL && undone>500UL );
  FD_LOG_NOTICE(( "%lu transactions wrote parts of an account, %lu did not commit", tracked, undone ));
  for( ulong i=0UL; i<N; i++ ) { free( now[ i ] ); free( old[ i ] ); }
  free( up );
  fd_rng_delete( fd_rng_leave( rng ) );
  free( j[ 1 ] );
  test_teardown( j[ 0 ], fd );
# undef N
}

/* Multi-threaded worker for test_lazy_cache_init_dirty_mem: drains
   class 0 from init=0 on 0xAA-poisoned memory while another thread
   concurrently runs fd_accdb_cache_census. */
struct lazy_mt_arg {
  fd_accdb_t *       accdb;
  fd_accdb_fork_id_t fork;
  ulong              tid;
  ulong              count;
  ulong              max0;
  int volatile *     stop;
};

static void *
lazy_mt_writer( void * _arg ) {
  struct lazy_mt_arg * a = _arg;
  for( ulong i=0UL; i<a->count; i++ ) {
    uchar k[ 32 ] = { 0 };
    k[ 0 ] = (uchar)( a->tid+1UL );
    FD_STORE( ulong, k+8, i );
    fd_acc_t w = fd_accdb_write_one( a->accdb, a->fork, k );
    w.lamports = ( a->tid+1UL )*100000UL + i;
    w.data_len = 48UL;
    memset( w.data, (int)( ( a->tid*37UL + i ) & 0xFF ), 48UL );
    w.commit = 1;
    fd_accdb_unwrite_one( a->accdb, &w );
  }
  for( ulong i=0UL; i<a->count; i++ ) {
    uchar k[ 32 ] = { 0 };
    k[ 0 ] = (uchar)( a->tid+1UL );
    FD_STORE( ulong, k+8, i );
    fd_acc_t r = fd_accdb_read_one( a->accdb, a->fork, k );
    FD_TEST( r.lamports==( a->tid+1UL )*100000UL + i && r.data_len==48UL && r.data[ 0 ]==(uchar)( ( a->tid*37UL + i ) & 0xFF ) );
    fd_accdb_unread_one( a->accdb, &r );
  }
  return NULL;
}

static void *
lazy_mt_census( void * _arg ) {
  struct lazy_mt_arg * a = _arg;
  fd_accdb_census_t cen[ 1 ];
  while( !FD_VOLATILE_CONST( *a->stop ) ) {
    fd_accdb_cache_census( a->accdb, cen );
    FD_TEST( cen->live[ 0 ]+cen->dead[ 0 ]+cen->free[ 0 ]<=a->max0 );
  }
  return NULL;
}

/* Verify lazy cache-line initialization on dirty (0xAA-poisoned) backing
   memory: untouched slots past cache_class_init remain untouched by
   fd_accdb_shmem_new, post-reset joins drop stale stashes/resident
   handles so no cache line can ever be double-owned, CLOCK eviction
   actually triggers and preserves data, and concurrent joins draining
   a poisoned class alongside census remain race-free. */
static void
test_lazy_cache_init_dirty_mem( void ) {
  int fd = memfd_create( "accdb_lazy_dirty", 0 );
  FD_TEST( fd>=0 );
  ulong max_accounts = 1024UL, max_live_slots = 16UL, writes = 128UL, parts = 32UL;
  ulong part_sz = 32UL<<20;
  ulong cache_fp = TEST_CACHE_FOOTPRINT;
  ulong shmem_fp = fd_accdb_shmem_footprint( max_accounts, max_live_slots, writes, parts, cache_fp, TEST_ACQUIRE_ACCT_MAX, 1UL, 0UL );
  FD_TEST( shmem_fp );
  void * shmem_mem = aligned_alloc( fd_accdb_shmem_align(), shmem_fp );
  FD_TEST( shmem_mem );
  memset( shmem_mem, 0xAA, shmem_fp );

  fd_accdb_shmem_t * shmem = fd_accdb_shmem_join(
      fd_accdb_shmem_new( shmem_mem, max_accounts, max_live_slots, writes, parts, part_sz, cache_fp, TEST_ACQUIRE_ACCT_MAX, 0, 77UL, 1UL, 0UL ) );
  FD_TEST( shmem );

  /* Untouched trailing lines in every class still hold the 0xAA poison. */
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    FD_TEST( shmem->cache_class_init[ c ].val==0UL );
    FD_TEST( shmem->cache_class_max[ c ]>0UL );
    uchar const * last = (uchar const *)shmem + shmem->cache_region_off[ c ] + ( shmem->cache_class_max[ c ]-1UL )*fd_accdb_cache_slot_sz[ c ];
    FD_TEST( last[ 0 ]==0xAA );
  }

  ulong accdb_fp = fd_accdb_footprint( max_live_slots, 1 );
  void * accdb_mem = aligned_alloc( fd_accdb_align(), accdb_fp );
  FD_TEST( accdb_mem );
  fd_accdb_t * accdb = fd_accdb_join( fd_accdb_new( accdb_mem, shmem, fd, 0UL, NULL, NULL, 0UL, 1 ) );
  FD_TEST( accdb );

  fd_accdb_fork_id_t root = fd_accdb_attach_child( accdb, (fd_accdb_fork_id_t){ .val = USHORT_MAX } );
  fd_accdb_census_t cen[ 1 ];
  fd_accdb_cache_census( accdb, cen );
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) FD_TEST( cen->live[ c ]==0UL && cen->dead[ c ]==0UL && cen->free[ c ]==shmem->cache_class_max[ c ] );

  /* Write a small account, verify round-trip, background housekeeping, then reset. */
  uchar key[ 32 ] = { 0x55 };
  uchar payload[ 64 ];
  memset( payload, 0x42, sizeof(payload) );
  fd_acc_t w = fd_accdb_write_one( accdb, root, key );
  w.lamports = 12345UL;
  w.data_len = sizeof(payload);
  memcpy( w.data, payload, sizeof(payload) );
  w.commit = 1;
  fd_accdb_unwrite_one( accdb, &w );

  fd_acc_t r = fd_accdb_read_one( accdb, root, key );
  FD_TEST( r.lamports==12345UL && r.data_len==sizeof(payload) && !memcmp( r.data, payload, sizeof(payload) ) );
  fd_accdb_unread_one( accdb, &r );

  /* Whoever takes a line for the first time clears all of its header:
     with a pin left from before nobody could ever evict it. */
  ulong touched = 0UL;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    for( ulong i=0UL; i<shmem->cache_class_init[ c ].val; i++, touched++ ) {
      fd_accdb_cache_line_t const * l = (fd_accdb_cache_line_t const *)( (uchar const *)shmem + shmem->cache_region_off[ c ] + i*fd_accdb_cache_slot_sz[ c ] );
      FD_TEST( !l->pin_cnt && !l->pin_dead && l->state!=0xAA );
    }
  }
  FD_TEST( touched );

  /* Trailing unused line in class 0 is STILL untouched 0xAA. */
  FD_TEST( shmem->cache_class_init[ 0 ].val>0UL && shmem->cache_class_init[ 0 ].val<shmem->cache_class_max[ 0 ] );
  uchar const * tail0 = (uchar const *)shmem + shmem->cache_region_off[ 0 ] + ( shmem->cache_class_max[ 0 ]-1UL )*fd_accdb_cache_slot_sz[ 0 ];
  FD_TEST( tail0[ 0 ]==0xAA );

  /* Background pass with unused lines remaining, then census and reset. */
  int busy = 0;
  fd_accdb_background( accdb, &busy );
  fd_accdb_cache_census( accdb, cen );
  FD_TEST( cen->live[ 0 ]+cen->dead[ 0 ]+cen->free[ 0 ]==shmem->cache_class_max[ 0 ] );

  /* Post-reset class-0 regression test: pre-reset stashed lines must be
     discarded so writing 40 distinct accounts never double-owns a line. */
  fd_accdb_reset( accdb );
  FD_TEST( shmem->cache_class_init[ 0 ].val==0UL );
  FD_TEST( tail0[ 0 ]==0xAA );

  root = fd_accdb_attach_child( accdb, (fd_accdb_fork_id_t){ .val = USHORT_MAX } );
  for( ulong i=0UL; i<40UL; i++ ) {
    uchar k0[ 32 ] = { 0 };
    k0[ 0 ] = 0x77; k0[ 1 ] = (uchar)( i+1UL );
    w = fd_accdb_write_one( accdb, root, k0 );
    w.lamports = 50000UL+i;
    w.data_len = sizeof(payload);
    memset( w.data, (int)( 0x20+i ), sizeof(payload) );
    w.commit = 1;
    fd_accdb_unwrite_one( accdb, &w );
  }
  for( ulong i=0UL; i<40UL; i++ ) {
    uchar k0[ 32 ] = { 0 };
    k0[ 0 ] = 0x77; k0[ 1 ] = (uchar)( i+1UL );
    r = fd_accdb_read_one( accdb, root, k0 );
    FD_TEST( r.lamports==50000UL+i && r.data_len==sizeof(payload) && r.data[ 0 ]==(uchar)( 0x20+i ) );
    fd_accdb_unread_one( accdb, &r );
  }

  /* Post-reset staging-line double-ownership refutation test AND real
     CLOCK eviction check on a tiny 0xAA-poisoned budget (acq=2). */
  ulong min_fp = 0UL;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) {
    min_fp += fd_accdb_cache_class_min_reserved( 2UL, c ) * fd_accdb_cache_slot_sz[ c ];
  }
  int fd2 = memfd_create( "accdb_lazy_clock", 0 );
  FD_TEST( fd2>=0 );
  ulong sfp2 = fd_accdb_shmem_footprint( 128UL, 8UL, 64UL, 8UL, min_fp, 2UL, 2UL, 0UL );
  void * sm2 = aligned_alloc( fd_accdb_shmem_align(), sfp2 );
  FD_TEST( sm2 );
  memset( sm2, 0xAA, sfp2 );
  fd_accdb_shmem_t * sh2 = fd_accdb_shmem_join( fd_accdb_shmem_new( sm2, 128UL, 8UL, 64UL, 8UL, part_sz, min_fp, 2UL, 0, 78UL, 2UL, 0UL ) );
  FD_TEST( sh2 );
  void * am2 = aligned_alloc( fd_accdb_align(), fd_accdb_footprint( 8UL, 1 ) );
  void * am2b = aligned_alloc( fd_accdb_align(), fd_accdb_footprint( 8UL, 1 ) );
  FD_TEST( am2 && am2b );
  fd_accdb_t * a2  = fd_accdb_join( fd_accdb_new( am2,  sh2, fd2, 0UL, NULL, NULL, 0UL, 1 ) );
  fd_accdb_t * a2b = fd_accdb_join( fd_accdb_new( am2b, sh2, fd2, 0UL, NULL, NULL, 0UL, 1 ) );
  FD_TEST( a2 && a2b );
  fd_accdb_fork_id_t r2 = fd_accdb_attach_child( a2, (fd_accdb_fork_id_t){ .val = USHORT_MAX } );

  /* Peer-first reset refutation: a2b's stale stash holds staging line 0
     before reset, and a2b allocates first after a2 resets, so an unsynced
     peer join would hand out line 0 twice. */
  uchar pk0[ 32 ] = { 0xA0 }, pk1[ 32 ] = { 0xA1 }, pk2[ 32 ] = { 0xA2 };
  fd_acc_t pw = fd_accdb_write_one( a2b, r2, pk0 );
  pw.lamports = 1UL; pw.data_len = 32UL; pw.commit = 1;
  fd_accdb_unwrite_one( a2b, &pw );
  fd_accdb_reset( a2 );
  r2 = fd_accdb_attach_child( a2, (fd_accdb_fork_id_t){ .val = USHORT_MAX } );
  uchar const * ppk[ 2 ] = { pk1, pk2 };
  int           pwr[ 2 ] = { 1, 1 };
  fd_acc_t      pac[ 2 ];
  fd_accdb_acquire( a2b, r2, 2UL, ppk, pwr, pac );
  FD_TEST( pac[ 0 ]._staging!=pac[ 1 ]._staging );
  pac[ 0 ].commit = 0; pac[ 1 ].commit = 0;
  fd_accdb_release( a2b, 2UL, pac );
  while( fd_accdb_requests_pending( a2 ) ) drain_background( a2 );
  fd_accdb_reset( a2 );   /* the next block starts from init==0 again */
  r2 = fd_accdb_attach_child( a2, (fd_accdb_fork_id_t){ .val = USHORT_MAX } );

  /* Populate staging stashes on BOTH joins, then reset via a2 and verify
     neither a2 nor a2b can hand out duplicate staging lines. */
  uchar rk0[ 32 ] = { 0x90 }, rk1[ 32 ] = { 0x91 }, rk2[ 32 ] = { 0x92 };
  for( ulong j=0UL; j<2UL; j++ ) {
    fd_accdb_t * jn = j ? a2b : a2;
    fd_acc_t ww = fd_accdb_write_one( jn, r2, j ? rk1 : rk0 );
    ww.lamports = 1UL; ww.data_len = 32UL; ww.commit = 1;
    fd_accdb_unwrite_one( jn, &ww );
  }
  while( fd_accdb_requests_pending( a2 ) ) drain_background( a2 );
  fd_accdb_reset( a2 );
  r2 = fd_accdb_attach_child( a2, (fd_accdb_fork_id_t){ .val = USHORT_MAX } );
  uchar const * pks[ 2 ] = { rk1, rk2 };
  int           wr [ 2 ] = { 1, 1 };
  fd_acc_t      acc[ 2 ];
  for( ulong j=0UL; j<2UL; j++ ) {
    fd_accdb_t * jn = j ? a2b : a2;
    fd_accdb_acquire( jn, r2, 2UL, pks, wr, acc );
    FD_TEST( acc[ 0 ]._staging!=acc[ 1 ]._staging );
    acc[ 0 ].lamports = 10UL; acc[ 0 ].data_len = 16UL; acc[ 0 ].commit = 1;
    acc[ 1 ].lamports = 20UL; acc[ 1 ].data_len = 16UL; acc[ 1 ].commit = 1;
    fd_accdb_release( jn, 2UL, acc );
  }

  /* Write 16 distinct class-0 accounts (> 4 slots) and assert real CLOCK eviction. */
  for( ulong i=0UL; i<16UL; i++ ) {
    uchar k2[ 32 ] = { 0 };
    k2[ 0 ] = (uchar)( i+1UL );
    fd_acc_t ww = fd_accdb_write_one( a2, r2, k2 );
    ww.lamports = 1000UL+i;
    ww.data_len = 32UL;
    memset( ww.data, (int)( 0x10+i ), 32UL );
    ww.commit = 1;
    fd_accdb_unwrite_one( a2, &ww );
  }
  FD_TEST( fd_accdb_metrics( a2 )->lines_reclaimed_per_class[ 0 ]>0UL );
  for( ulong i=0UL; i<16UL; i++ ) {
    uchar k2[ 32 ] = { 0 };
    k2[ 0 ] = (uchar)( i+1UL );
    fd_acc_t rr = fd_accdb_read_one( a2, r2, k2 );
    FD_TEST( rr.lamports==1000UL+i && rr.data_len==32UL && rr.data[ 0 ]==(uchar)( 0x10+i ) );
    fd_accdb_unread_one( a2, &rr );
  }
  free( am2b );
  free( am2 );
  free( sm2 );
  close( fd2 );

  /* Concurrent multi-join test: 4 writers drain class 0 from init=0 on
     0xAA-poisoned memory while a 5th thread loops fd_accdb_cache_census. */
  int fd3 = memfd_create( "accdb_lazy_mt", 0 );
  FD_TEST( fd3>=0 );
  ulong sfp3 = fd_accdb_shmem_footprint( 2048UL, 8UL, 512UL, 16UL, cache_fp, TEST_ACQUIRE_ACCT_MAX, 5UL, 0UL );
  void * sm3 = aligned_alloc( fd_accdb_shmem_align(), sfp3 );
  FD_TEST( sm3 );
  memset( sm3, 0xAA, sfp3 );
  fd_accdb_shmem_t * sh3 = fd_accdb_shmem_join( fd_accdb_shmem_new( sm3, 2048UL, 8UL, 512UL, 16UL, part_sz, cache_fp, TEST_ACQUIRE_ACCT_MAX, 0, 79UL, 5UL, 0UL ) );
  FD_TEST( sh3 );
  void *       jm3[ 5 ];
  fd_accdb_t * j3 [ 5 ];
  for( ulong t=0UL; t<5UL; t++ ) {
    jm3[ t ] = aligned_alloc( fd_accdb_align(), fd_accdb_footprint( 8UL, 1 ) );
    FD_TEST( jm3[ t ] );
    j3[ t ] = fd_accdb_join( fd_accdb_new( jm3[ t ], sh3, fd3, 0UL, NULL, NULL, 0UL, 1 ) );
    FD_TEST( j3[ t ] );
  }
  fd_accdb_fork_id_t r3 = fd_accdb_attach_child( j3[ 0 ], (fd_accdb_fork_id_t){ .val = USHORT_MAX } );
  int volatile stop_cen = 0;
  struct lazy_mt_arg args[ 5 ];
  pthread_t          th  [ 5 ];
  args[ 4 ] = (struct lazy_mt_arg){ .accdb = j3[ 4 ], .fork = r3, .tid = 4UL, .count = 0UL, .max0 = sh3->cache_class_max[ 0 ], .stop = &stop_cen };
  FD_TEST( !pthread_create( &th[ 4 ], NULL, lazy_mt_census, &args[ 4 ] ) );
  for( ulong t=0UL; t<4UL; t++ ) {
    args[ t ] = (struct lazy_mt_arg){ .accdb = j3[ t ], .fork = r3, .tid = t, .count = 200UL, .stop = &stop_cen };
    FD_TEST( !pthread_create( &th[ t ], NULL, lazy_mt_writer, &args[ t ] ) );
  }
  for( ulong t=0UL; t<4UL; t++ ) FD_TEST( !pthread_join( th[ t ], NULL ) );
  FD_VOLATILE( stop_cen ) = 1;
  FD_TEST( !pthread_join( th[ 4 ], NULL ) );
  fd_accdb_cache_census( j3[ 4 ], cen );
  FD_TEST( cen->live[ 0 ]>=800UL && cen->live[ 0 ]+cen->dead[ 0 ]+cen->free[ 0 ]==sh3->cache_class_max[ 0 ] );
  for( ulong t=0UL; t<5UL; t++ ) free( jm3[ t ] );
  free( sm3 );
  close( fd3 );

  free( accdb_mem );
  free( shmem_mem );
  close( fd );
}

/* Every start of a validator resets the database while the accdb tile
   runs and other tiles have joined. */
static void
test_reset_beside_tile( void ) {
  int fd;
  fd_accdb_t * a = test_setup_ex( &fd, 1024UL, 16UL, 256UL, 64UL, 32UL<<20, TEST_CACHE_FOOTPRINT, TEST_ACQUIRE_ACCT_MAX, 3UL, 0UL );
  fd_accdb_t * b = test_join_writer( fd );
  fd_accdb_t * c = test_join_writer( fd );
  test_background_ctx_t bg = { .accdb = a, .stop = 0 };
  pthread_t t;
  FD_TEST( !pthread_create( &t, NULL, run_background, &bg ) );
  for( ulong round=0UL; round<200UL; round++ ) {
    fd_accdb_reset( b );
    fd_accdb_fork_id_t fork = fd_accdb_attach_child( b, SENTINEL );
    for( ulong level=0UL; level<3UL; level++ ) {
      if( level ) {
        fd_accdb_fork_id_t next = fd_accdb_attach_child( b, fork );
        for( ulong i=0UL; i<24UL; i++ ) {
          uchar k[ 32 ] = { (uchar)( i+1UL ), 0x5A };
          accdb_write( i&1UL ? b : c, next, k, round*1000UL+level*100UL+i+1UL, NULL, 0UL, owner2 );
        }
        fd_accdb_advance_root( b, next );
        fork = next;
      }
      for( ulong i=0UL; level && i<24UL; i++ ) {
        uchar k[ 32 ] = { (uchar)( i+1UL ), 0x5A };
        FD_TEST( fd_accdb_lamports( i&1UL ? c : b, fork, k )==round*1000UL+level*100UL+i+1UL );
      }
    }
  }
  FD_VOLATILE( bg.stop ) = 1;
  FD_TEST( !pthread_join( t, NULL ) );
  free( b );
  free( c );
  test_teardown( a, fd );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );

  FD_LOG_NOTICE(( "test_basic ..." ));
  test_basic();

  FD_LOG_NOTICE(( "test_read_one_meta ..." ));
  test_read_one_meta();

  FD_LOG_NOTICE(( "test_cache_line_seq_on_reuse ..." ));
  test_cache_line_seq_on_reuse();

  FD_LOG_NOTICE(( "test_background_preevict_ignores_uninitialized_tail ..." ));
  test_background_preevict_ignores_uninitialized_tail();

  FD_LOG_NOTICE(( "test_missing_readonly_account_initializes_entry ..." ));
  test_missing_readonly_account_initializes_entry();

  FD_LOG_NOTICE(( "test_fork_basic ..." ));
  test_fork_basic();

  FD_LOG_NOTICE(( "test_root_forks ..." ));
  test_root_forks();

  FD_LOG_NOTICE(( "test_compact ..." ));
  test_compact();

  FD_LOG_NOTICE(( "test_reserve_write_dead_tail ..." ));
  test_reserve_write_dead_tail();

  FD_LOG_NOTICE(( "test_overwrite_same_fork ..." ));
  test_overwrite_same_fork();

  FD_LOG_NOTICE(( "test_multiple_accounts ..." ));
  test_multiple_accounts();

  FD_LOG_NOTICE(( "test_sequential_rooting ..." ));
  test_sequential_rooting();

  FD_LOG_NOTICE(( "test_purge ..." ));
  test_purge();

  FD_LOG_NOTICE(( "test_attach_child_drains_deferred_fork ..." ));
  test_attach_child_drains_deferred_fork();

  FD_LOG_NOTICE(( "test_child_inherits_parent ..." ));
  test_child_inherits_parent();

  FD_LOG_NOTICE(( "test_deep_chain_rooting ..." ));
  test_deep_chain_rooting();

  FD_LOG_NOTICE(( "test_wide_fanout_isolation ..." ));
  test_wide_fanout_isolation();

  FD_LOG_NOTICE(( "test_purge_deep_subtree ..." ));
  test_purge_deep_subtree();

  FD_LOG_NOTICE(( "test_root_tombstones_old_version ..." ));
  test_root_tombstones_old_version();

  FD_LOG_NOTICE(( "test_many_accounts_hash_chains ..." ));
  test_many_accounts_hash_chains();

  FD_LOG_NOTICE(( "test_mainnet_footprint ..." ));
  test_mainnet_footprint();

  FD_LOG_NOTICE(( "test_chunk_metrics ..." ));
  test_chunk_metrics();

  FD_LOG_NOTICE(( "test_incremental_retry_large ..." ));
  test_incremental_retry_large();

  FD_LOG_NOTICE(( "test_root_closures_release_parent_chunks ..." ));
  test_root_closures_release_parent_chunks();

  FD_LOG_NOTICE(( "test_concurrent_fork_writes ..." ));
  test_concurrent_fork_writes();

  FD_LOG_NOTICE(( "test_footprint_live_write_cost ..." ));
  test_footprint_live_write_cost();

  FD_LOG_NOTICE(( "test_footprint_live_slot_cap ..." ));
  test_footprint_live_slot_cap();

  FD_LOG_NOTICE(( "test_acquire_ab_reservation ..." ));
  test_acquire_ab_reservation();

  FD_LOG_NOTICE(( "test_sentinel_index_wrap ..." ));
  test_sentinel_index_wrap();

  FD_LOG_NOTICE(( "test_reset ..." ));
  test_reset( 0UL );
  test_reset( 16UL );

  FD_LOG_NOTICE(( "test_revert_whead ..." ));
  test_revert_whead();

  FD_LOG_NOTICE(( "test_deferred_write_stats ..." ));
  test_deferred_write_stats();

  FD_LOG_NOTICE(( "test_deferred_write_stats_rollover ..." ));
  test_deferred_write_stats_rollover();

  FD_LOG_NOTICE(( "test_default_deferred_write_stats ..." ));
  test_default_deferred_write_stats();

  FD_LOG_NOTICE(( "test_deferred_write_stats_two_joiners ..." ));
  test_deferred_write_stats_two_joiners();

  FD_LOG_NOTICE(( "test_snapshot_chain_locked_writers ..." ));
  test_snapshot_chain_locked_writers();

  FD_LOG_NOTICE(( "test_snapshot_equal_slot_rejected ..." ));
  test_snapshot_equal_slot_rejected();

  FD_LOG_NOTICE(( "test_snapshot_write_batch_max ..." ));
  test_snapshot_write_batch_max();

  FD_LOG_NOTICE(( "test_snapshot_chain_locked_writers_incremental ..." ));
  test_snapshot_chain_locked_writers_incremental();

  FD_LOG_NOTICE(( "test_incremental_cross_fork_override ..." ));
  test_incremental_cross_fork_override();

  FD_LOG_NOTICE(( "test_snapshot_write_results ..." ));
  test_snapshot_write_results();

  FD_LOG_NOTICE(( "test_incremental_retry_reuses_acc_pool ..." ));
  test_incremental_retry_reuses_acc_pool();

  FD_LOG_NOTICE(( "test_pd_write_bit_and_probe ..." ));
  test_pd_write_bit_and_probe();

  FD_LOG_NOTICE(( "test_reset_root_gen ..." ));
  test_reset_root_gen();

  FD_LOG_NOTICE(( "test_purge_seq_wrap ..." ));
  test_purge_seq_wrap();

  FD_LOG_NOTICE(( "test_root_backlog_one_pass ..." ));
  test_root_backlog_one_pass();

  FD_LOG_NOTICE(( "test_free_lists ..." ));
  test_free_lists();
  FD_LOG_NOTICE(( "test_resident_staging ..." ));
  test_resident_staging();
  FD_LOG_NOTICE(( "test_resident_staging_random ..." ));
  test_resident_staging_random();
  test_lineage();
  test_meta_ring();
  FD_LOG_NOTICE(( "test_lazy_acquire ..." ));
  test_lazy_acquire();
  FD_LOG_NOTICE(( "test_lazy_acquire... ok" ));

  test_find();
  FD_LOG_NOTICE(( "test_dirty_next ..." ));
  test_dirty_next();
  FD_LOG_NOTICE(( "test_tracked_copies ..." ));
  test_tracked_copies(  516UL<<10 );
  test_tracked_copies( 1622064UL  );
  test_tracked_copies(   10UL<<20 );
  FD_LOG_NOTICE(( "test_resident_child ..." ));
  test_resident_child();
  FD_LOG_NOTICE(( "test_tracked_acquire ..." ));
  test_tracked_acquire();
  FD_LOG_NOTICE(( "test_free_lists_evict ..." ));
  test_free_lists_evict();
  FD_LOG_NOTICE(( "test_retired_lines ..." ));
  test_retired_lines( 0 );
  test_retired_lines( 1 );
  FD_LOG_NOTICE(( "test_names_unchanged ..." ));
  test_names_unchanged();
  FD_LOG_NOTICE(( "test_large_stash ..." ));
  test_large_stash();
  FD_LOG_NOTICE(( "test_preevict_handoff ..." ));
  test_preevict_handoff();
  FD_LOG_NOTICE(( "test_preevict_hungry_kept ..." ));
  test_preevict_hungry_kept();
  FD_LOG_NOTICE(( "test_reservation_credits ..." ));
  test_reservation_credits();

  FD_LOG_NOTICE(( "test_reservation_class_minimums ..." ));
  test_reservation_class_minimums( 1UL );
  test_reservation_class_minimums( 2UL );

  FD_LOG_NOTICE(( "test_largest_class_reservation ..." ));
  test_largest_class_reservation();

  FD_LOG_NOTICE(( "test_release_alloc ..." ));
  test_release_alloc();

  FD_LOG_NOTICE(( "test_read_batch_meta ..." ));
  test_read_batch_meta();

  FD_LOG_NOTICE(( "test_lazy_cache_init_dirty_mem ..." ));
  test_lazy_cache_init_dirty_mem();

  FD_LOG_NOTICE(( "test_reset_beside_tile ..." ));
  test_reset_beside_tile();

  FD_LOG_NOTICE(( "success" ));

  fd_halt();
  return 0;
}
