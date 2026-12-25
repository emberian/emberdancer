#define _GNU_SOURCE
#include "fd_wavestate.h"
#include "fd_accdb.h"
#include "fd_accdb_shmem.h"
#include "fd_accdb_private.h"
#include "../../util/fd_util.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#define SENTINEL ((fd_accdb_fork_id_t){ .val = USHORT_MAX })

static void
make_key( uchar out[ 32 ], ulong id ) {
  memset( out, 0, 32UL );
  FD_STORE( ulong, out,      id + 1UL );
  FD_STORE( ulong, out+8UL,  fd_ulong_hash( id + 0x9E3779B97F4A7C15UL ) );
  FD_STORE( ulong, out+16UL, fd_ulong_hash( id ^ 0xBF58476D1CE4E5B9UL ) );
  FD_STORE( ulong, out+24UL, fd_ulong_hash( id ^ 0x94D049BB133111EBUL ) );
}

static void
fill_pattern( uchar * buf, ulong len, ulong tag ) {
  for( ulong i=0UL; i<len; i++ ) buf[ i ] = (uchar)( ( tag*31UL + i*17UL + 7UL ) & 0xFFUL );
}

typedef struct {
  int                fd;
  char               path[ 128 ];
  void *             accdb_mem;
  ulong              accdb_sz;
  fd_accdb_shmem_t * shmem;
  void *             ws_mem;
  ulong              ws_sz;
  fd_wavestate_t *   ws;
  void *             stage[ 4 ];
  void *             join_mem[ 4 ];
  fd_accdb_t *       joins[ 4 ];
  ulong              join_cnt;
  fd_accdb_fork_id_t root;
} env_t;

static void
env_init( env_t * e, ulong join_cnt ) {
  memset( e, 0, sizeof(*e) );
  e->join_cnt = join_cnt;
  e->fd = memfd_create( "wavestate_test", 0 );
  FD_TEST( e->fd>=0 );

  ulong max_accounts     = 16384UL;
  ulong max_live_slots   = 64UL;
  ulong max_writes       = 4096UL;
  ulong partition_cnt    = 8UL;
  ulong partition_sz     = 16UL<<20;
  ulong cache_fp         = 96UL<<20;
  ulong acquire_acct_max = 1UL;
  e->accdb_sz = fd_accdb_shmem_footprint( max_accounts, max_live_slots, max_writes, partition_cnt, cache_fp, acquire_acct_max, join_cnt, 0UL );
  FD_TEST( e->accdb_sz );
  e->accdb_mem = mmap( NULL, e->accdb_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
  FD_TEST( e->accdb_mem!=MAP_FAILED );

  void * sh = fd_accdb_shmem_new( e->accdb_mem, max_accounts, max_live_slots, max_writes, partition_cnt, partition_sz, cache_fp, acquire_acct_max, 0, 12345UL, join_cnt, 0UL );
  FD_TEST( sh );
  e->shmem = fd_accdb_shmem_join( sh );
  FD_TEST( e->shmem );

  e->ws_sz = fd_wavestate_footprint( 4096UL, 256UL, 8UL );
  FD_TEST( e->ws_sz );
  e->ws_mem = mmap( NULL, e->ws_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
  FD_TEST( e->ws_mem!=MAP_FAILED );
  void * shws = fd_wavestate_new( e->ws_mem, 4096UL, 256UL, 8UL, 67890UL );
  FD_TEST( shws );
  e->ws = fd_wavestate_join( shws );
  FD_TEST( e->ws );

  ulong join_fp = fd_accdb_footprint( max_live_slots, 1 );
  for( ulong j=0UL; j<join_cnt; j++ ) {
    e->join_mem[ j ] = aligned_alloc( fd_accdb_align(), join_fp );
    FD_TEST( e->join_mem[ j ] );
    e->joins[ j ] = fd_accdb_join( fd_accdb_new( e->join_mem[ j ], e->shmem, e->fd, 0UL, NULL, NULL, 0UL, 1 ) );
    FD_TEST( e->joins[ j ] );
    fd_accdb_set_preevict_interval( e->joins[ j ], 0L );
    fd_wavestate_attach( e->joins[ j ], e->ws );
    e->stage[ j ] = mmap( NULL, FD_WAVESTATE_STAGE_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
    FD_TEST( e->stage[ j ]!=MAP_FAILED );
    fd_wavestate_set_stage( e->joins[ j ], e->stage[ j ], 0 );
  }

  e->root = fd_accdb_attach_child( e->joins[ 0 ], SENTINEL );
}

static void
env_fini( env_t * e ) {
  for( ulong j=0UL; j<e->join_cnt; j++ ) {
    munmap( e->stage[ j ], FD_WAVESTATE_STAGE_SZ );
    free( e->join_mem[ j ] );
  }
  munmap( e->ws_mem, e->ws_sz );
  munmap( e->accdb_mem, e->accdb_sz );
  close( e->fd );
}

static void
write_acct_ab( fd_accdb_t *       accdb,
               fd_accdb_fork_id_t fork_id,
               uchar const        key[ 32 ],
               ulong              lamports,
               uchar const        owner[ 32 ],
               uchar const *      data,
               ulong              data_len,
               int                exec ) {
  uchar const *    pks[ 1 ] = { key };
  int              wr [ 1 ] = { 1 };
  fd_accdb_found_t fnd[ 1 ];
  fd_acc_t         acc[ 1 ];
  fd_accdb_find( accdb, fork_id, 1UL, pks, fnd );
  fd_accdb_acquire_ab( accdb, fork_id, 1UL, pks, wr, fnd, acc, 0UL, NULL, NULL, NULL );
  acc[ 0 ].lamports   = lamports;
  acc[ 0 ].executable = exec;
  acc[ 0 ].data_len   = data_len;
  if( owner ) fd_memcpy( acc[ 0 ].owner, owner, 32UL );
  if( data_len ) {
    fd_accdb_acc_own( &acc[ 0 ] );
    fd_memcpy( acc[ 0 ].data, data, data_len );
  }
  acc[ 0 ].commit = 1;
  fd_accdb_release_ab( accdb, 1UL, acc, 0UL, NULL );
}

static void
test_index_and_blocks( void ) {
  env_t e;
  env_init( &e, 1UL );
  fd_accdb_t *     db = e.joins[ 0 ];
  fd_wavestate_t * ws = e.ws;

  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
  fd_wavestate_follow( db, f1, e.root );

  fd_acct_addr_t addrs[ 4 ];
  for( ulong i=0UL; i<4UL; i++ ) make_key( addrs[ i ].b, i );

  fd_wavestate_block_open( ws, 0UL );
  fd_wavestate_intern_txn( ws, 0UL, addrs, 4UL, NULL, 0UL, fd_wavestate_metrics( db ) );

  fd_wavestate_txn_t const * txn = fd_wavestate_txn( ws, 0UL );
  FD_TEST( txn->cnt==4U );
  for( ulong i=0UL; i<4UL; i++ ) {
    FD_TEST( txn->rec[ i ]!=FD_WAVESTATE_REC_NULL );
    FD_TEST( fd_wavestate_find( ws, addrs[ i ].b )==txn->rec[ i ] );
  }

  /* Drain ask queue via fd_wavestate_work */
  ulong filled = 0UL;
  while( fd_wavestate_work( db ) ) filled++;
  FD_TEST( filled>=4UL );

  fd_wavestate_block_close( ws, 0UL );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_index_and_blocks" ));
}

static void
test_zero_flush_names_and_read_named( void ) {
  env_t e;
  env_init( &e, 2UL );
  fd_accdb_t * db0 = e.joins[ 0 ];
  fd_accdb_t * db1 = e.joins[ 1 ];

  uchar k0[ 32 ], k1[ 32 ], owner0[ 32 ], owner1[ 32 ];
  make_key( k0, 100UL );
  make_key( k1, 101UL );
  make_key( owner0, 900UL );
  make_key( owner1, 901UL );

  uchar data_parent[ 128 ], data_child1[ 128 ], data_child2[ 200 ];
  fill_pattern( data_parent, sizeof(data_parent), 1UL );
  fill_pattern( data_child1, sizeof(data_child1), 2UL );
  fill_pattern( data_child2, sizeof(data_child2), 3UL );

  /* Seed k0 on parent fork f1 (before WaveState follows f2) */
  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db0, e.root );
  write_acct_ab( db0, f1, k0, 1000UL, owner0, data_parent, sizeof(data_parent), 0 );

  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( db0, f1 );
  fd_wavestate_follow( db0, f2, f1 );

  /* Intern & fill k0 and k1 */
  uint r0 = fd_wavestate_make( e.ws, k0, fd_wavestate_metrics( db0 ) );
  uint r1 = fd_wavestate_make( e.ws, k1, fd_wavestate_metrics( db0 ) );
  FD_TEST( fd_wavestate_fill( db0, r0 )==1 );
  FD_TEST( fd_wavestate_fill( db0, r1 )==1 );

  /* Before any child write: active fork f2 read_named hits WaveState with disjoint name */
  ulong name_f2_before = 0UL, lamp = 0UL, dlen = 0UL;
  int   exec = 0;
  uchar got_owner[ 32 ], got_data[ 512 ];
  FD_TEST( fd_accdb_read_named( db1, f2, k0, sizeof(got_data), &name_f2_before, &lamp, &exec, got_owner, got_data, &dlen )==1 );
  FD_TEST( lamp==1000UL && dlen==sizeof(data_parent) && !memcmp( got_owner, owner0, 32UL ) && !memcmp( got_data, data_parent, dlen ) );
  FD_TEST( ( name_f2_before & (1UL<<31) )==0UL && ( name_f2_before & 0x7FFFFFFFUL )!=0UL );

  /* Parent fork f1 read_named sees f1's exact value */
  ulong name_f1_before = 0UL;
  FD_TEST( fd_accdb_read_named( db1, f1, k0, sizeof(got_data), &name_f1_before, &lamp, &exec, got_owner, got_data, &dlen )==1 );
  FD_TEST( lamp==1000UL && dlen==sizeof(data_parent) && !memcmp( got_owner, owner0, 32UL ) && !memcmp( got_data, data_parent, dlen ) );

  /* Non-existent k1 has FD_ACCDB_NAME_NONE on both f1 and f2 before creation */
  ulong name_k1 = 0UL;
  uchar own_k1  = 9;
  fd_pubkey_t pk1; fd_memcpy( pk1.uc, k1, 32UL );
  fd_accdb_names( db1, f2, 1UL, &pk1, &name_k1, &own_k1 );
  FD_TEST( name_k1==FD_ACCDB_NAME_NONE && own_k1==0 );

  /* Write k0 on f2 -> stays REC_DIRTY in WaveState (store==0) */
  write_acct_ab( db0, f2, k0, 2000UL, owner1, data_child1, sizeof(data_child1), 1 );
  FD_TEST( fd_wavestate_metrics( db0 )->commit==1UL );
  FD_TEST( fd_wavestate_metrics( db0 )->store==0UL );
  FD_TEST( fd_wavestate_metrics( db1 )->store==0UL );

  /* read_named & names on f2 must read REC_DIRTY directly with ZERO flush! */
  ulong name_c1 = 0UL;
  FD_TEST( fd_accdb_read_named( db1, f2, k0, sizeof(got_data), &name_c1, &lamp, &exec, got_owner, got_data, &dlen )==1 );
  FD_TEST( lamp==2000UL && exec==1 && dlen==sizeof(data_child1) );
  FD_TEST( !memcmp( got_owner, owner1, 32UL ) && !memcmp( got_data, data_child1, dlen ) );
  FD_TEST( name_c1!=name_f1_before );
  FD_TEST( fd_wavestate_metrics( db1 )->store==0UL ); /* ZERO FLUSH! */

  fd_pubkey_t pk0; fd_memcpy( pk0.uc, k0, 32UL );
  ulong batch_name = 0UL;
  uchar batch_own  = 0;
  fd_accdb_names( db1, f2, 1UL, &pk0, &batch_name, &batch_own );
  FD_TEST( batch_name==name_c1 && batch_own==1 );
  FD_TEST( fd_wavestate_metrics( db1 )->store==0UL ); /* ZERO FLUSH! */

  /* Parent fork f1 must STILL see f1's parent value (1000UL, data_parent) */
  ulong name_f1_after = 0UL;
  FD_TEST( fd_accdb_read_named( db1, f1, k0, sizeof(got_data), &name_f1_after, &lamp, &exec, got_owner, got_data, &dlen )==1 );
  FD_TEST( lamp==1000UL && exec==0 && dlen==sizeof(data_parent) && !memcmp( got_data, data_parent, dlen ) );

  /* Background flush via fd_wavestate_store MUST preserve exact WaveState name */
  fd_acct_addr_t store_keys[ 1 ]; fd_memcpy( store_keys[ 0 ].b, k0, 32UL );
  fd_wavestate_store( db0, f2, store_keys, 1UL );
  FD_TEST( fd_wavestate_metrics( db0 )->store==1UL );
  fd_accdb_names( db1, f2, 1UL, &pk0, &batch_name, &batch_own );
  FD_TEST( batch_name==name_c1 && batch_own==1 );

  /* Second overwrite changes name */
  write_acct_ab( db0, f2, k0, 3000UL, owner1, data_child2, sizeof(data_child2), 0 );
  ulong name_c2 = 0UL;
  FD_TEST( fd_accdb_read_named( db1, f2, k0, sizeof(got_data), &name_c2, &lamp, &exec, got_owner, got_data, &dlen )==1 );
  FD_TEST( lamp==3000UL && dlen==sizeof(data_child2) && !memcmp( got_data, data_child2, dlen ) );
  FD_TEST( name_c2!=name_c1 );

  /* Zero-lamport close in current block changes name (distinct from NONE, own==1) */
  write_acct_ab( db0, f2, k0, 0UL, owner0, NULL, 0UL, 0 );
  ulong name_closed = 0UL;
  FD_TEST( fd_accdb_read_named( db1, f2, k0, sizeof(got_data), &name_closed, &lamp, &exec, got_owner, got_data, &dlen )==1 );
  FD_TEST( lamp==0UL && dlen==0UL && name_closed!=name_c2 && name_closed!=FD_ACCDB_NAME_NONE );
  fd_accdb_names( db1, f2, 1UL, &pk0, &batch_name, &batch_own );
  FD_TEST( batch_name==name_closed && batch_own==1 );

  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_zero_flush_names_and_read_named" ));
}

static void
test_zero_copy_stage_batch_and_cow( void ) {
  env_t e;
  env_init( &e, 2UL );
  fd_accdb_t * db0 = e.joins[ 0 ];
  fd_accdb_t * db1 = e.joins[ 1 ];

  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db0, e.root );
  fd_wavestate_follow( db0, f1, e.root );

  fd_pubkey_t keys[ 4 ];
  uchar       owner[ 32 ];
  make_key( owner, 777UL );
  uchar orig[ 4 ][ 512 ];
  for( ulong i=0UL; i<4UL; i++ ) {
    make_key( keys[ i ].uc, 200UL + i );
    fill_pattern( orig[ i ], sizeof(orig[ i ]), 10UL + i );
    uint r = fd_wavestate_make( e.ws, keys[ i ].uc, fd_wavestate_metrics( db0 ) );
    FD_TEST( fd_wavestate_fill( db0, r )==1 );
    write_acct_ab( db0, f1, keys[ i ].uc, 5000UL + i, owner, orig[ i ], sizeof(orig[ i ]), 0 );
  }

  /* Stage all 4 accounts zero-copy on db1 */
  ulong    names[ 4 ] = {0};
  uchar    own  [ 4 ] = {0};
  fd_acc_t accs [ 4 ];
  uchar    own_buf[ 4 ][ 1024 ];
  ulong mask = fd_wavestate_stage_batch( db1, f1, 4UL, keys, NULL, names, own, accs, &own_buf[ 0 ][ 0 ], sizeof(own_buf[ 0 ]) );
  FD_TEST( mask==0xFUL );
  for( ulong i=0UL; i<4UL; i++ ) {
    FD_TEST( accs[ i ].data==accs[ i ].prior_data );
    FD_TEST( accs[ i ]._lazy==FD_ACCDB_LAZY_UNOWN );
    FD_TEST( accs[ i ].lamports==5000UL + i );
    FD_TEST( !memcmp( accs[ i ].data, orig[ i ], sizeof(orig[ i ]) ) );
  }

  /* While db1 holds staged pointers, db0 overwrites every account 100 times
     and triggers orphan reclamation; db1's staged lines must stay intact! */
  uchar mutated[ 512 ];
  for( ulong iter=0UL; iter<100UL; iter++ ) {
    for( ulong i=0UL; i<4UL; i++ ) {
      fill_pattern( mutated, sizeof(mutated), 1000UL + iter*16UL + i );
      write_acct_ab( db0, f1, keys[ i ].uc, 9000UL + iter, owner, mutated, sizeof(mutated), 0 );
    }
  }
  for( ulong i=0UL; i<4UL; i++ ) {
    FD_TEST( !memcmp( accs[ i ].prior_data, orig[ i ], sizeof(orig[ i ]) ) );
  }

  /* Trigger CoW on account 2 only */
  fd_accdb_acc_own( &accs[ 2 ] );
  FD_TEST( accs[ 2 ].data==&own_buf[ 2 ][ 0 ] );
  FD_TEST( accs[ 2 ]._lazy==FD_ACCDB_LAZY_OWN );
  accs[ 2 ].data[ 0 ] ^= 0xFF;
  FD_TEST( accs[ 2 ].prior_data[ 0 ]==orig[ 2 ][ 0 ] );

  fd_wavestate_unstage( db1 );

  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_zero_copy_stage_batch_and_cow" ));
}

static void
test_block_delta_dirty_list( void ) {
  env_t e;
  env_init( &e, 1UL );
  fd_accdb_t * db = e.joins[ 0 ];

  uchar kA[ 32 ], kB[ 32 ], kC[ 32 ], owner[ 32 ];
  make_key( kA, 300UL );
  make_key( kB, 301UL );
  make_key( kC, 302UL );
  make_key( owner, 888UL );

  uchar dA0[ 64 ], dA1[ 64 ], dB0[ 64 ], dB1[ 64 ], dC0[ 64 ];
  fill_pattern( dA0, 64UL, 1UL );
  fill_pattern( dA1, 64UL, 2UL );
  fill_pattern( dB0, 64UL, 3UL );
  fill_pattern( dB1, 64UL, 4UL );
  fill_pattern( dC0, 64UL, 5UL );

  /* Seed baseline on f1 */
  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
  write_acct_ab( db, f1, kA, 100UL, owner, dA0, 64UL, 0 );
  write_acct_ab( db, f1, kB, 200UL, owner, dB0, 64UL, 0 );
  write_acct_ab( db, f1, kC, 300UL, owner, dC0, 64UL, 0 );

  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( db, f1 );
  fd_wavestate_follow( db, f2, f1 );

  uint rA = fd_wavestate_make( e.ws, kA, fd_wavestate_metrics( db ) );
  uint rB = fd_wavestate_make( e.ws, kB, fd_wavestate_metrics( db ) );
  uint rC = fd_wavestate_make( e.ws, kC, fd_wavestate_metrics( db ) );
  FD_TEST( fd_wavestate_fill( db, rA )==1 );
  FD_TEST( fd_wavestate_fill( db, rB )==1 );
  FD_TEST( fd_wavestate_fill( db, rC )==1 );

  /* A: modified; B: modified then reverted; C: closed (lamports=0) */
  write_acct_ab( db, f2, kA, 150UL, owner, dA1, 64UL, 0 );
  write_acct_ab( db, f2, kB, 250UL, owner, dB1, 64UL, 0 );
  write_acct_ab( db, f2, kB, 200UL, owner, dB0, 64UL, 0 );
  write_acct_ab( db, f2, kC,   0UL, owner, NULL, 0UL, 0 );

  ulong dirty_cnt = fd_wavestate_dirty_cnt( e.ws );
  FD_TEST( dirty_cnt==3UL );

  fd_wavestate_dirty_t * dl = fd_wavestate_dirty( e.ws );
  int sawA = 0, sawB = 0, sawC = 0;
  for( ulong i=0UL; i<dirty_cnt; i++ ) {
    int unch = fd_wavestate_dirty_entry_is_unchanged( db, &dl[ i ] );
    if( dl[ i ].rec==rA ) { FD_TEST( unch==0 && dl[ i ].base_lamports==100UL ); sawA = 1; }
    if( dl[ i ].rec==rB ) { FD_TEST( unch==1 && dl[ i ].base_lamports==200UL ); sawB = 1; }
    if( dl[ i ].rec==rC ) { FD_TEST( unch==0 && dl[ i ].base_lamports==300UL ); FD_TEST( !memcmp( fd_wavestate_line_data( db, dl[ i ].base_line ), dC0, 64UL ) ); sawC = 1; }
    fd_wavestate_dirty_entry_release( db, &dl[ i ] );
  }
  FD_TEST( sawA && sawB && sawC );

  /* Settle flushes all dirty accounts into fd_accdb */
  fd_wavestate_settle( db, f2 );
  ulong lamp = 0UL, dlen = 0UL;
  int   exec = 0;
  uchar got_owner[ 32 ], got_data[ 64 ];
  FD_TEST( fd_accdb_read_one_nocache( db, f2, kA, &lamp, &exec, got_owner, got_data, &dlen )!=FD_ACCDB_READ_ONE_NOCACHE_MISS );
  FD_TEST( lamp==150UL && dlen==64UL && !memcmp( got_data, dA1, 64UL ) );
  FD_TEST( fd_accdb_read_one_nocache( db, f2, kC, &lamp, &exec, got_owner, got_data, &dlen )==FD_ACCDB_READ_ONE_NOCACHE_MISS );
  FD_TEST( lamp==0UL );

  /* Parent f1 still intact */
  FD_TEST( fd_accdb_read_one_nocache( db, f1, kC, &lamp, &exec, got_owner, got_data, &dlen )!=FD_ACCDB_READ_ONE_NOCACHE_MISS );
  FD_TEST( lamp==300UL && dlen==64UL && !memcmp( got_data, dC0, 64UL ) );

  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_block_delta_dirty_list" ));
}

static void
test_linear_chain_and_fork_switch( void ) {
  env_t e;
  env_init( &e, 1UL );
  fd_accdb_t * db = e.joins[ 0 ];

  uchar k[ 32 ], owner[ 32 ], d1[ 32 ], d2[ 32 ], d3[ 32 ];
  make_key( k, 400UL );
  make_key( owner, 401UL );
  fill_pattern( d1, 32UL, 11UL );
  fill_pattern( d2, 32UL, 22UL );
  fill_pattern( d3, 32UL, 33UL );

  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
  fd_wavestate_follow( db, f1, e.root );
  ulong era_after_f1 = fd_wavestate_metrics( db )->era;

  uint r = fd_wavestate_make( e.ws, k, fd_wavestate_metrics( db ) );
  FD_TEST( fd_wavestate_fill( db, r )==1 );
  write_acct_ab( db, f1, k, 111UL, owner, d1, 32UL, 0 );

  /* Linear child f2 of f1: must keep era and auto-flush f1's dirty k */
  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( db, f1 );
  fd_wavestate_follow( db, f2, f1 );
  FD_TEST( fd_wavestate_metrics( db )->era==era_after_f1 );
  write_acct_ab( db, f2, k, 222UL, owner, d2, 32UL, 0 );

  /* Sibling fork f3 of f1: fork switch must bump era and see f1 (111UL) */
  fd_accdb_fork_id_t f3 = fd_accdb_attach_child( db, f1 );
  fd_wavestate_follow( db, f3, f1 );
  FD_TEST( fd_wavestate_metrics( db )->era==era_after_f1 + 1UL );
  FD_TEST( fd_wavestate_fill( db, r )==1 );

  fd_wavestate_rec_t snap;
  uchar const *      sdata = NULL;
  FD_TEST( fd_wavestate_read( db, r, &snap, &sdata )==1 );
  FD_TEST( snap.lamports==111UL && snap.data_len==32U && !memcmp( sdata, d1, 32UL ) );

  write_acct_ab( db, f3, k, 333UL, owner, d3, 32UL, 0 );
  fd_wavestate_settle( db, f3 );

  /* Purge f2 and advance root to f1 then f3 */
  fd_accdb_purge( db, f2 );
  fd_accdb_advance_root( db, f1 );
  fd_accdb_advance_root( db, f3 );
  int busy = 0;
  for( ulong i=0UL; i<4UL; i++ ) fd_accdb_background( db, &busy );

  ulong lamp = 0UL, dlen = 0UL;
  int   exec = 0;
  uchar got_owner[ 32 ], got_data[ 32 ];
  FD_TEST( fd_accdb_read_one_nocache( db, f3, k, &lamp, &exec, got_owner, got_data, &dlen )!=FD_ACCDB_READ_ONE_NOCACHE_MISS );
  FD_TEST( lamp==333UL && dlen==32UL && !memcmp( got_data, d3, 32UL ) );

  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_linear_chain_and_fork_switch" ));
}

typedef struct {
  env_t *            e;
  fd_accdb_fork_id_t f1;
  fd_pubkey_t        keys[ 16 ];
  volatile int       stop;
} stress_t;

static void *
stress_filler( void * arg ) {
  stress_t *   s  = (stress_t *)arg;
  fd_accdb_t * db = s->e->joins[ 1 ];
  while( !FD_VOLATILE_CONST( s->stop ) ) {
    if( !fd_wavestate_work( db ) ) FD_SPIN_PAUSE();
  }
  return NULL;
}

static void *
stress_reader( void * arg ) {
  stress_t *   s  = (stress_t *)arg;
  fd_accdb_t * db = s->e->joins[ 2 ];
  uchar own_buf[ 16 ][ 256 ];
  uchar tmp[ 256 ];
  uchar got_owner[ 32 ];
  while( !FD_VOLATILE_CONST( s->stop ) ) {
    ulong    names[ 16 ];
    uchar    own  [ 16 ];
    fd_acc_t accs [ 16 ];
    ulong mask = fd_wavestate_stage_batch( db, s->f1, 16UL, s->keys, NULL, names, own, accs, &own_buf[ 0 ][ 0 ], 256UL );
    for( ulong i=0UL; i<16UL; i++ ) {
      if( !( ( mask>>i ) & 1UL ) ) continue;
      if( accs[ i ].lamports ) {
        /* Every byte of the account must match its lamports tag! */
        uchar expected = (uchar)( accs[ i ].lamports & 0xFFUL );
        FD_TEST( accs[ i ].data_len==128UL );
        for( ulong b=0UL; b<128UL; b++ ) FD_TEST( accs[ i ].data[ b ]==expected );
      }
    }
    fd_wavestate_unstage( db );

    ulong n = 0UL, lamp = 0UL, dlen = 0UL;
    int   exec = 0;
    if( fd_accdb_read_named( db, s->f1, s->keys[ 0 ].uc, sizeof(tmp), &n, &lamp, &exec, got_owner, tmp, &dlen ) ) {
      if( lamp ) {
        uchar expected = (uchar)( lamp & 0xFFUL );
        FD_TEST( dlen==128UL );
        for( ulong b=0UL; b<128UL; b++ ) FD_TEST( tmp[ b ]==expected );
      }
    }
  }
  return NULL;
}

static void *
stress_flusher( void * arg ) {
  stress_t *   s  = (stress_t *)arg;
  fd_accdb_t * db = s->e->joins[ 3 ];
  fd_acct_addr_t addrs[ 16 ];
  for( ulong i=0UL; i<16UL; i++ ) fd_memcpy( addrs[ i ].b, s->keys[ i ].uc, 32UL );
  while( !FD_VOLATILE_CONST( s->stop ) ) {
    fd_wavestate_store( db, s->f1, addrs, 16UL );
  }
  return NULL;
}

static void
test_concurrent_stress( void ) {
  env_t e;
  env_init( &e, 4UL );
  fd_accdb_t * db0 = e.joins[ 0 ];

  stress_t s;
  memset( &s, 0, sizeof(s) );
  s.e  = &e;
  s.f1 = fd_accdb_attach_child( db0, e.root );
  fd_wavestate_follow( db0, s.f1, e.root );

  uchar owner[ 32 ];
  make_key( owner, 555UL );
  for( ulong i=0UL; i<16UL; i++ ) {
    make_key( s.keys[ i ].uc, 500UL + i );
    fd_wavestate_make( e.ws, s.keys[ i ].uc, fd_wavestate_metrics( db0 ) );
  }

  pthread_t t_fill, t_read, t_flush;
  FD_TEST( pthread_create( &t_fill,  NULL, stress_filler,  &s )==0 );
  FD_TEST( pthread_create( &t_read,  NULL, stress_reader,  &s )==0 );
  FD_TEST( pthread_create( &t_flush, NULL, stress_flusher, &s )==0 );

  uchar buf[ 128 ];
  for( ulong iter=1UL; iter<=1000UL; iter++ ) {
    ulong i = iter & 15UL;
    memset( buf, (int)( iter & 0xFFUL ), sizeof(buf) );
    write_acct_ab( db0, s.f1, s.keys[ i ].uc, iter, owner, buf, sizeof(buf), 0 );
  }

  FD_VOLATILE( s.stop ) = 1;
  FD_TEST( pthread_join( t_fill,  NULL )==0 );
  FD_TEST( pthread_join( t_read,  NULL )==0 );
  FD_TEST( pthread_join( t_flush, NULL )==0 );

  fd_wavestate_settle( db0, s.f1 );

  /* Verify final persisted state for all 16 keys */
  for( ulong i=0UL; i<16UL; i++ ) {
    ulong expected = 0UL;
    for( ulong iter=1UL; iter<=1000UL; iter++ ) if( ( iter & 15UL )==i ) expected = iter;
    ulong lamp = 0UL, dlen = 0UL;
    int   exec = 0;
    uchar got_owner[ 32 ], got_data[ 128 ];
    FD_TEST( fd_accdb_read_one_nocache( db0, s.f1, s.keys[ i ].uc, &lamp, &exec, got_owner, got_data, &dlen )!=FD_ACCDB_READ_ONE_NOCACHE_MISS );
    FD_TEST( lamp==expected && dlen==128UL );
    for( ulong b=0UL; b<128UL; b++ ) FD_TEST( got_data[ b ]==(uchar)( expected & 0xFFUL ) );
  }

  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_concurrent_stress" ));
}

static void
test_dirty_chunks_and_read_meta_tier( void ) {
  env_t e;
  env_init( &e, 1UL );
  fd_accdb_t * db = e.joins[ 0 ];

  uchar k[ 32 ], owner[ 32 ], d0[ 512 ], d1[ 512 ], d2[ 512 ];
  make_key( k, 900UL );
  make_key( owner, 901UL );
  fill_pattern( d0, 512UL, 1UL );
  memcpy( d1, d0, 512UL );
  d1[ 8 ] ^= 0x55U;   /* chunk 0 (bytes 0..63) */
  memcpy( d2, d1, 512UL );
  d2[ 200 ] ^= 0xAAU; /* chunk 3 (bytes 192..255) */

  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
  fd_wavestate_follow( db, f1, e.root );
  write_acct_ab( db, f1, k, 500UL, owner, d0, 512UL, 0 );
  fd_wavestate_settle( db, f1 );

  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( db, f1 );
  fd_wavestate_follow( db, f2, f1 );

  fd_pubkey_t pk; memcpy( pk.uc, k, 32UL );
  ulong n0 = 0UL, n1 = 0UL, n2 = 0UL;
  uchar own = 0U;
  fd_accdb_names( db, f2, 1UL, &pk, &n0, &own );
  FD_TEST( n0!=FD_ACCDB_NAME_NONE && !own );

  /* First commit in f2: only chunk 0 modified */
  write_acct_ab( db, f2, k, 500UL, owner, d1, 512UL, 0 );
  fd_accdb_names( db, f2, 1UL, &pk, &n1, &own );
  FD_TEST( n1!=n0 && own );

  ulong got_name = 0UL, lamp = 0UL, dlen = 0UL, dirty_since = 0UL;
  int   exec = 0;
  uchar got_owner[ 32 ];
  FD_TEST( fd_accdb_read_meta_tier( db, f2, k, n0, &got_name, &lamp, &exec, got_owner, &dlen, &dirty_since )==1 );
  FD_TEST( got_name==n1 && lamp==500UL && dlen==512UL && !exec && !memcmp( got_owner, owner, 32UL ) );
  FD_TEST( dirty_since==( 1UL<<0 ) );

  /* Second commit in f2: only chunk 3 modified */
  write_acct_ab( db, f2, k, 500UL, owner, d2, 512UL, 0 );
  fd_accdb_names( db, f2, 1UL, &pk, &n2, &own );
  FD_TEST( n2!=n1 );

  /* Relative to n1 (single commit): exact last_dirty_chunks == bit 3 */
  FD_TEST( fd_accdb_read_meta_tier( db, f2, k, n1, &got_name, &lamp, &exec, got_owner, &dlen, &dirty_since )==1 );
  FD_TEST( got_name==n2 && dirty_since==( 1UL<<3 ) );

  /* Relative to n0 (two commits): exact block union == bit 0 | bit 3 */
  FD_TEST( fd_accdb_read_meta_tier( db, f2, k, n0, &got_name, &lamp, &exec, got_owner, &dlen, &dirty_since )==1 );
  FD_TEST( got_name==n2 && dirty_since==( ( 1UL<<0 ) | ( 1UL<<3 ) ) );

  fd_wavestate_settle( db, f2 );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_dirty_chunks_and_read_meta_tier" ));
}

static void
test_cold_prefetch_and_hot_survival( void ) {
  env_t e;
  env_init( &e, 3UL );
  fd_accdb_t * db0 = e.joins[ 0 ]; /* background / accdb tile */
  fd_accdb_t * db1 = e.joins[ 1 ]; /* replay / parser */
  fd_accdb_t * db2 = e.joins[ 2 ]; /* execrp */

  uchar owner[ 32 ];
  make_key( owner, 1001UL );

  /* Load 16 rooted accounts cold on disk (unbound in cache) via snapshot API */
  fd_acct_addr_t addrs   [ 16 ];
  uchar const *  pk_ptrs [ 16 ];
  ulong          slots   [ 16 ];
  ulong          lamports[ 16 ];
  ulong          dlens   [ 16 ];
  int            execs   [ 16 ];
  ulong          foffs   [ 16 ];
  uchar          res     [ 16 ];
  uchar          buf     [ 16 ][ 128 ];
  for( ulong i=0UL; i<16UL; i++ ) {
    make_key( addrs[ i ].b, 1100UL+i );
    fill_pattern( buf[ i ], 128UL, 30UL+i );
    pk_ptrs [ i ] = addrs[ i ].b;
    slots   [ i ] = 1UL;
    lamports[ i ] = 5000UL+i;
    dlens   [ i ] = 128UL;
    execs   [ i ] = 0;
  }

  fd_accdb_snapshot_load_begin( db0 );
  ulong rec_sz   = sizeof(fd_accdb_disk_meta_t)+128UL;
  ulong file_off = fd_accdb_snapshot_reserve_write( db0, 16UL*rec_sz, 0UL );
  for( ulong i=0UL; i<16UL; i++ ) {
    foffs[ i ] = file_off;
    fd_accdb_disk_meta_t meta;
    fd_memcpy( meta.pubkey, addrs[ i ].b, 32UL );
    meta.size       = 128U;
    meta.generation = 0U;
    fd_memcpy( meta.owner, owner, 32UL );
    FD_TEST( pwrite( e.fd, meta.b,   sizeof(meta), (long)file_off )==(long)sizeof(meta) );
    FD_TEST( pwrite( e.fd, buf[ i ], 128UL,        (long)( file_off+sizeof(meta) ) )==128L );
    file_off += rec_sz;
  }
  ulong ign = 0UL, rep = 0UL, loaded = 0UL, rlamp = 0UL, ilamp = 0UL;
  FD_TEST( fd_accdb_snapshot_write_batch( db0, SENTINEL, 16UL, pk_ptrs, slots, lamports, dlens, execs,
                                          foffs, &ign, &rep, &loaded, &rlamp, &ilamp, res )==0 );
  FD_TEST( loaded==16UL );
  fd_accdb_snapshot_load_end( db0 );

  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( db0, e.root );
  fd_wavestate_follow( db0, f2, e.root );

  /* Coming-block intern_txn_cold returns all 16 cold accounts */
  fd_pubkey_t cold_keys[ MAX_TX_ACCOUNT_LOCKS ];
  ulong cold_cnt = fd_wavestate_intern_txn_cold( e.ws, 1UL, addrs, 16UL, NULL, 0UL, fd_wavestate_metrics( db1 ), cold_keys );
  FD_TEST( cold_cnt==16UL );

  ulong enq = fd_accdb_prefetch_cold( db1, e.root, cold_cnt, cold_keys );
  FD_TEST( enq==16UL );
  /* Dedup filter suppresses duplicate enqueue */
  FD_TEST( fd_accdb_prefetch_cold( db1, e.root, cold_cnt, cold_keys )==0UL );

  /* Off-thread background_prefetch drains queue into cache */
  ulong pf0 = fd_accdb_metrics( db0 )->prefetched_cold;
  int busy = 0;
  fd_accdb_background( db0, &busy );
  FD_TEST( busy==1 );
  FD_TEST( fd_accdb_metrics( db0 )->prefetched_cold - pf0 == 16UL );

  /* Foreground acquire on db2 must hit cache with 0 disk misses and exact bytes */
  ulong miss0 = fd_accdb_metrics( db2 )->accounts_not_found_per_class[ 0 ];
  uchar const * kp[ 16 ];
  int           wr[ 16 ];
  for( ulong i=0UL; i<16UL; i++ ) { kp[ i ] = addrs[ i ].b; wr[ i ] = 0; }
  fd_accdb_found_t found[ 16 ];
  fd_acc_t         accs [ 16 ];
  fd_accdb_find      ( db2, f2, 16UL, kp, found );
  fd_accdb_acquire_ab( db2, f2, 16UL, kp, wr, found, accs, 0UL, NULL, NULL, NULL );
  for( ulong i=0UL; i<16UL; i++ ) {
    FD_TEST( accs[ i ].lamports==5000UL+i && accs[ i ].data_len==128UL );
    FD_TEST( !memcmp( accs[ i ].owner, owner, 32UL ) );
    FD_TEST( !memcmp( accs[ i ].data,  buf[ i ], 128UL ) );
  }
  fd_accdb_release_ab( db2, 16UL, accs, 0UL, NULL );
  FD_TEST( fd_accdb_metrics( db2 )->accounts_not_found_per_class[ 0 ]==miss0 );

  fd_wavestate_settle( db0, f2 );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_cold_prefetch_and_hot_survival" ));
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  test_index_and_blocks();
  test_zero_flush_names_and_read_named();
  test_zero_copy_stage_batch_and_cow();
  test_block_delta_dirty_list();
  test_linear_chain_and_fork_switch();
  test_concurrent_stress();
  test_dirty_chunks_and_read_meta_tier();
  test_cold_prefetch_and_hot_survival();
  FD_LOG_NOTICE(( "pass: all wavestate tests" ));
  fd_halt();
  return 0;
}
