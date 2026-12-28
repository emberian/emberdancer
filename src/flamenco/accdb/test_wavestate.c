#define _GNU_SOURCE
#include "fd_wavestate.h"
#include "fd_accdb.h"
#include "fd_accdb_shmem.h"
#include "fd_accdb_private.h"
#include "../runtime/fd_hashes.h"
#include "../../ballet/lthash/fd_lthash_adder.h"
#include "../../util/fd_util.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#if FD_HAS_RACESAN
#include "../../util/racesan/fd_racesan_target.h"
#include "../../util/racesan/fd_racesan.h"
void fd_accdb_debug_force_preevict( fd_accdb_t * accdb );  /* fd_accdb.c */
#endif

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
env_init_sz( env_t * e, ulong join_cnt, ulong max_accounts, ulong rec_max, int bundle ) {
  memset( e, 0, sizeof(*e) );
  e->join_cnt = join_cnt;
  e->fd = memfd_create( "wavestate_test", 0 );
  FD_TEST( e->fd>=0 );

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

  void * sh = fd_accdb_shmem_new( e->accdb_mem, max_accounts, max_live_slots, max_writes, partition_cnt, partition_sz, cache_fp, acquire_acct_max, bundle, 12345UL, join_cnt, 0UL );
  FD_TEST( sh );
  e->shmem = fd_accdb_shmem_join( sh );
  FD_TEST( e->shmem );

  e->ws_sz = fd_wavestate_footprint( rec_max, 256UL, 8UL );
  FD_TEST( e->ws_sz );
  e->ws_mem = mmap( NULL, e->ws_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0 );
  FD_TEST( e->ws_mem!=MAP_FAILED );
  void * shws = fd_wavestate_new( e->ws_mem, rec_max, 256UL, 8UL, 67890UL );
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
env_init( env_t * e, ulong join_cnt ) {
  env_init_sz( e, join_cnt, 16384UL, 4096UL, 0 );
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
    FD_TEST( data );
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

  /* Before any child write: active fork f2 read_named hits WaveState, and
     the version has the name of an older fork's in the index */
  ulong name_f2_before = 0UL, lamp = 0UL, dlen = 0UL;
  int   exec = 0;
  uchar got_owner[ 32 ], got_data[ 512 ];
  FD_TEST( fd_accdb_read_named( db1, f2, k0, sizeof(got_data), &name_f2_before, &lamp, &exec, got_owner, got_data, &dlen )==1 );
  FD_TEST( lamp==1000UL && dlen==sizeof(data_parent) && !memcmp( got_owner, owner0, 32UL ) && !memcmp( got_data, data_parent, dlen ) );
  FD_TEST( !(uint)name_f2_before && !fd_wavestate_is_name( name_f2_before ) && fd_wavestate_name_follows( name_f2_before ) );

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

  /* Index fallback may first be needed in a later batch.  k1 is
     resident too, so use an uninterned key for the one miss. */
  {
    fd_pubkey_t keys[ FD_ACCDB_MAX_ACQUIRE_CNT+1UL ];
    ulong       names[ FD_ACCDB_MAX_ACQUIRE_CNT+1UL ];
    uchar       own[ FD_ACCDB_MAX_ACQUIRE_CNT+1UL ];
    ulong n = FD_ACCDB_MAX_ACQUIRE_CNT;
    for( ulong i=0UL; i<=n; i++ ) keys[ i ] = pk0;
    for( ulong miss=0UL; miss<=n; miss+=n ) {
      make_key( keys[ miss ].uc, 102UL );
      fd_accdb_names( db1, f2, n+1UL, keys, names, own );
      FD_TEST( e.shmem->joiner_epochs[ 1 ].val==ULONG_MAX );
      for( ulong i=0UL; i<=n; i++ ) {
        FD_TEST( names[ i ]==( i==miss ? FD_ACCDB_NAME_NONE : name_c1 ) && own[ i ]==( i!=miss ) );
      }
      keys[ miss ] = pk0;
    }
    fd_accdb_names( db1, f2, n+1UL, keys, names, own );
    FD_TEST( e.shmem->joiner_epochs[ 1 ].val==ULONG_MAX );
    for( ulong i=0UL; i<=n; i++ ) FD_TEST( names[ i ]==name_c1 && own[ i ] );
  }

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

/* A replacement must never write through the prior pointer, or let
   an empty dirty map suppress the write on a same-class shrink. */
static void
test_replace_data( void ) {
  env_t e;
  env_init( &e, 2UL );
  fd_accdb_t * db = e.joins[ 1 ];
  fd_accdb_fork_id_t f = fd_accdb_attach_child( db, e.root );
  uchar key[ 32 ], owner[ 32 ], old[ 49152 ], data[ 49152 ];
  make_key( key, 801UL );
  make_key( owner, 802UL );
  fill_pattern( old,  sizeof(old),  1UL );
  fill_pattern( data, sizeof(data), 2UL );
  for( ulong i=0UL; i<4UL; i++ ) {
    ulong len = i ? 128UL : sizeof(old);
    ulong sz  = i==0UL ? len-1UL : i==1UL ? len : i==2UL ? len+1UL : 0UL;
    if( i==1UL ) {
      fd_wavestate_follow( db, f, e.root );
      uint r = fd_wavestate_make( e.ws, key, fd_wavestate_metrics( db ) );
      FD_TEST( fd_wavestate_fill( db, r ) );
    }
    write_acct_ab( e.joins[ 0 ], f, key, 1000UL, owner, old, len, 0 );
    uchar const * pk = key;
    fd_accdb_found_t found[ 1 ];
    fd_acc_t a[ 1 ];
    fd_accdb_find( db, f, 1UL, &pk, found );
    fd_accdb_acquire_ab( db, f, 1UL, &pk, (int[]){1}, found, a, 0UL, NULL, NULL, NULL );
    FD_TEST( a->_lazy==FD_ACCDB_LAZY_UNOWN && a->data==a->prior_data );
    FD_TEST( i || a->_dirty_shift );
    ulong moves = fd_accdb_own_cnt;
    fd_accdb_acc_replace_data( a, sz ? data : NULL, sz );
    FD_TEST( fd_accdb_own_cnt==moves+1UL && !a->_dirty_shift && a->_lazy==FD_ACCDB_LAZY_NONE );
    FD_TEST( a->prior_data_len==len && !memcmp( a->prior_data, old, len ) );
    FD_TEST( a->data_len==sz && !memcmp( a->data, data, sz ) );
    a->lamports = sz ? 2000UL : 0UL;
    a->commit   = 1;
    fd_accdb_release_ab( db, 1UL, a, 0UL, NULL );
    fd_acc_t check = fd_accdb_read_one( e.joins[ 0 ], f, key );
    FD_TEST( check.lamports==( sz ? 2000UL : 0UL ) && check.data_len==sz );
    FD_TEST( !sz || !memcmp( check.data, data, sz ) );
    fd_accdb_unread_one( e.joins[ 0 ], &check );
  }
  env_fini( &e );
}

/* An external staging buffer must preserve the pre-block image,
   including a speculative reader's outstanding pointer into it. */

static void
test_staged_write( void ) {
  env_t e;
  env_init( &e, 2UL );
  fd_accdb_t * db = e.joins[ 0 ];
  fd_accdb_t * rd = e.joins[ 1 ];
  fd_pubkey_t key;
  uchar owner[ 32 ], orig[ 3762 ], buf[ 3762 ];
  make_key( key.uc, 41UL );
  make_key( owner,  42UL );
  fill_pattern( orig, sizeof(orig), 7UL );
  fd_memcpy( buf, orig, sizeof(buf) );
  fd_accdb_fork_id_t parent = fd_accdb_attach_child( db, e.root );
  write_acct_ab( db, parent, key.uc, 123UL, owner, orig, sizeof(orig), 0 );
  fd_accdb_fork_id_t child = fd_accdb_attach_child( db, parent );
  fd_wavestate_follow( db, child, parent );
  uint r = fd_wavestate_make( e.ws, key.uc, fd_wavestate_metrics( db ) );
  FD_TEST( fd_wavestate_fill( db, r ) );
  fd_wavestate_rec_t const * rec = fd_wavestate_rec( e.ws, r );
  ulong v = rec->ver;
  fd_acc_t acc[1], held[1];
  ulong    name = 0UL;
  FD_TEST( !fd_wavestate_try_write( db, parent, key.uc, buf, sizeof(buf),     acc, &name ) );
  FD_TEST( !fd_wavestate_try_write( db, child,  key.uc, buf, sizeof(buf)-1UL, acc, &name ) );
  FD_TEST( fd_wavestate_stage_batch( rd, child, 1UL, &key, NULL, NULL, NULL, held, NULL, 0UL )==1UL );
  ulong copied = fd_accdb_metrics( db )->bytes_copied;
  buf[ 33 ] ^= 1;
  for( int commit=0; commit<=1; commit++ ) {
    /* a hint may be anything */
    name = commit ? fd_wavestate_name_of( r^1U, 5UL ) : fd_wavestate_name_of( 0x3fffffffU, 5UL );
    FD_TEST( fd_wavestate_try_write( db, child, key.uc, buf, sizeof(buf), acc, &name ) );
    FD_TEST( acc->data==buf && acc->data[ 33 ]!=orig[ 33 ] && !memcmp( acc->prior_data, orig, sizeof(orig) ) );
    FD_TEST( rec->ver==v && name==fd_wavestate_name_of( r, v ) );
    acc->commit = commit;
    fd_accdb_unwrite_one( db, acc );
    FD_TEST( fd_wavestate_put_name( db )==( commit ? fd_wavestate_name_of( r, rec->ver ) : 0UL ) );
  }
  ulong mask = fd_wavestate_chunk_range_mask( 33UL, 1UL, fd_wavestate_chunk_shift( sizeof(buf) ) );
  FD_TEST( rec->ver==v+FD_WAVESTATE_VER_ONE && rec->last_dirty_chunks==mask && rec->dirty_chunks==mask );
  FD_TEST( fd_accdb_metrics( db )->bytes_copied==copied );
  FD_TEST( !memcmp( held->data, orig, sizeof(orig) ) );
  fd_wavestate_unstage( rd );
  fd_wavestate_settle( db, child );
  for( int cur=0; cur<=1; cur++ ) {
    fd_acc_t ro = fd_accdb_read_one( rd, cur ? child : parent, key.uc );
    FD_TEST( ro.data_len==sizeof(buf) && !memcmp( ro.data, cur ? buf : orig, sizeof(buf) ) );
    fd_accdb_unread_one( rd, &ro );
  }
  env_fini( &e );
}

/* fd_wavestate_past_t: one writer stores an account over and over, in
   lines of its older versions if it can get them, while others take free
   lines too. */

static void
test_past( void ) {
  env_t e;
  env_init( &e, 2UL );
  fd_accdb_t * db = e.joins[ 0 ];
  fd_accdb_t * rd = e.joins[ 1 ];
  fd_accdb_fork_id_t child = fd_accdb_attach_child( db, e.root );
  fd_pubkey_t key, other; make_key( key.uc, 300UL ); make_key( other.uc, 301UL );
  uchar owner[ 32 ]; make_key( owner, 778UL );
  static uchar buf[ 3762 ], was[ 3762 ];
  fill_pattern( buf, sizeof(buf), 9UL );
  fd_wavestate_follow( db, child, e.root );
  write_acct_ab( db, child, key.uc, 77UL, owner, buf, sizeof(buf), 0 );

  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 5U, 0UL ) );
  fd_wavestate_past_t past[1] = {0};
  ulong name = 0UL, hits = 0UL, far = 0UL, blocks = 0UL;
  fd_accdb_fork_id_t back[ 3 ] = { e.root, e.root, child }; /* the last blocks: a version that they have is not free */
  for( ulong r=0UL; r<2000UL; r++ ) {
    if( r==1000UL ) fd_wavestate_settle( db, child ); /* as in a footer */
    if( r>1200UL && !fd_rng_ulong_roll( rng, 3UL ) ) {
      /* another block, and an older one is rooted */
      fd_wavestate_settle( db, child );
      fd_accdb_fork_id_t next = fd_accdb_attach_child( db, child );
      fd_wavestate_follow( db, next, child );
      back[ 0 ] = back[ 1 ]; back[ 1 ] = back[ 2 ]; back[ 2 ] = child = next;
      if( ++blocks>1UL ) fd_accdb_advance_root( db, back[ 0 ] );
      for( ulong i=0UL; i<4UL; i++ ) { int busy = 0; fd_accdb_background( db, &busy ); }
    }
    if( !fd_rng_ulong_roll( rng, 3UL ) ) {
      /* takes the line that came free last */
      static uchar tmp[ 3762 ]; fill_pattern( tmp, sizeof(tmp), r );
      write_acct_ab( fd_rng_ulong_roll( rng, 2UL ) ? db : rd, child, other.uc, 1UL+r, owner, tmp, sizeof(tmp), 0 );
    }
    memcpy( was, buf, sizeof(buf) );
    fd_acc_t acc[1];
    FD_TEST( fd_wavestate_try_write( db, child, key.uc, buf, sizeof(buf), acc, &name ) );
    acc->_dirty_shift = 4U;
    memset( acc->_dirty, 0, sizeof(acc->_dirty) );
    int late = !fd_rng_ulong_roll( rng, 4UL );
    if( !late ) fd_wavestate_past_open( db, past, acc, buf );
    for( ulong w=fd_rng_ulong_roll( rng, 4UL ); w; w-- ) {
      ulong sz  = 1UL+fd_rng_ulong_roll( rng, 200UL );
      ulong off = fd_rng_ulong_roll( rng, 3UL ) ? fd_rng_ulong_roll( rng, sizeof(buf)-sz+1UL ) : sizeof(buf)-sz;
      fd_accdb_acc_own_range( acc, off, sz );
      memset( buf+off, (int)fd_rng_uchar( rng ), sz );
    }
    if( late ) fd_wavestate_past_open( db, past, acc, buf );
    far += past->cnt>2UL && acc->_staging!=FD_ACCDB_ACC_CIDX_INVAL && acc->_staging!=past->cidx[ 1 ];
    fd_wavestate_past_fill( db, acc );
    hits += acc->data!=buf;
    FD_TEST( !memcmp( acc->data, buf, sizeof(buf) ) && !memcmp( acc->prior_data, was, sizeof(was) ) );
    acc->commit = !!fd_rng_ulong_roll( rng, 5UL );
    fd_accdb_unwrite_one( db, acc );
    FD_TEST( acc->_staging==FD_ACCDB_ACC_CIDX_INVAL );
    if( acc->commit ) fd_wavestate_past_note( db, past, acc );
    else              memcpy( buf, was, sizeof(buf) );
    fd_acc_t ro = fd_accdb_read_one( rd, child, key.uc );
    FD_TEST( ro.data_len==sizeof(buf) && !memcmp( ro.data, buf, sizeof(buf) ) );
    fd_accdb_unread_one( rd, &ro );
  }
  /* A line that was taken again since it was noted is another version, of
     the same account too: what is known of older ones is no use then */
  for( ulong r=0UL; r<4UL; r++ ) {
    fd_acc_t acc[1];
    FD_TEST( fd_wavestate_try_write( db, child, key.uc, buf, sizeof(buf), acc, &name ) );
    acc->_dirty_shift = 4U;
    memset( acc->_dirty, 0, sizeof(acc->_dirty) );
    fd_accdb_acc_own_range( acc, 64UL*r, 8UL );
    memset( buf+64UL*r, 0x5a, 8UL );
    acc->commit = 1;
    if( r ) FD_TEST( past->cidx[ 0 ]==acc->_cidx );
    if( r==3UL ) past->seq[ 0 ] += 2UL;
    fd_accdb_unwrite_one( db, acc );
    ulong cnt = past->cnt;
    fd_wavestate_past_note( db, past, acc );
    if( r==2UL ) FD_TEST( cnt>=2UL && past->cnt>=3UL );
    if( r==3UL ) FD_TEST( past->cnt==1UL );
  }
  FD_LOG_NOTICE(( "%lu of 2000 stores into a line of an older version, %lu of them not the last but one", hits, far ));
  FD_TEST( hits>200UL && hits<2000UL && far>50UL );
  fd_rng_delete( fd_rng_leave( rng ) );
  env_fini( &e );
}

/* A find can cover more rows than the acquire.  Leave out the last
   row (index only) and keep a staged read alive across both spans.
   The epoch ends at acquire, the earlier hold at release. */
static void
test_active_spans( void ) {
  env_t e;
  env_init( &e, 2UL );
  fd_accdb_t * db = e.joins[1];
  fd_accdb_fork_id_t parent = fd_accdb_attach_child( db, e.root );
  fd_pubkey_t keys[5];
  uchar const * pk[5];
  uchar owner[32], data[FD_WAVESTATE_STORE_MAX+1UL];
  make_key( owner, 9100UL );
  fill_pattern( data, sizeof(data), 91UL );
  for( ulong i=0UL; i<5UL; i++ ) {
    make_key( keys[i].uc, 9101UL+i );
    pk[i] = keys[i].uc;
    write_acct_ab( db, parent, pk[i], 20UL+i, owner, data, i==4UL ? sizeof(data) : 64UL, 0 );
  }
  fd_accdb_fork_id_t fork = fd_accdb_attach_child( db, parent );
  fd_wavestate_follow( db, fork, parent );
  fd_wavestate_metrics_t * m = fd_wavestate_metrics( db );
  for( ulong i=0UL; i<5UL; i++ )
    FD_TEST( fd_wavestate_fill( db, fd_wavestate_make( e.ws, pk[i], m ) ) );

  fd_accdb_found_t found[4], program[1];
  fd_acc_t acc[3], exe[1], held[1];
  int wr[3] = { 1, 0, 1 };
  for( ulong pass=0UL; pass<2UL; pass++ ) {
    FD_TEST( fd_wavestate_stage_batch( db, fork, 1UL, keys, NULL, NULL, NULL, held, NULL, 0UL )==1UL );
    ulong calls = fd_accdb_metrics( db )->acquire_calls;
    ulong got   = m->acquired;
    fd_accdb_find( db, fork, pass ? 4UL : 3UL, pk+1, found );
    if( pass ) FD_TEST( found[3]._rec==FD_WAVESTATE_REC_NULL && e.shmem->joiner_epochs[1].val!=ULONG_MAX );
    int pd_write;
    ulong len, lamports;
    FD_TEST( !fd_accdb_find_programdata( db, fork, parent, pk[0], program, &pd_write, &len, &lamports ) );
    FD_TEST( program->_rec!=FD_WAVESTATE_REC_NULL );
    fd_accdb_acquire_ab( db, fork, 3UL, pk+1, wr, found, acc, 1UL, pk, program, exe );
    FD_TEST( fd_accdb_metrics( db )->acquire_calls==calls+1UL && m->acquired==got+4UL );
    FD_TEST( e.shmem->joiner_epochs[1].val==ULONG_MAX && e.ws->going[1].val );
    FD_TEST( e.shmem->cache_hazard[1].cnt==1UL && e.shmem->cache_hazard[1].cidx[0]==held->_cidx );
    FD_TEST( !exe->_writable && exe->data==held->data && exe->_rec==held->_rec );
    FD_TEST( acc[0]._own==e.stage[1] && acc[2]._own==(uchar *)e.stage[1]+FD_WAVESTATE_STAGE_STRIDE );
    for( ulong i=0UL; i<3UL; i++ ) {
      FD_TEST( acc[i]._writable==wr[i] && acc[i]._rec==found[i]._rec );
      FD_TEST( acc[i].data==acc[i].prior_data && !memcmp( acc[i].data, data, 64UL ) );
      if( wr[i] ) {
        fd_accdb_acc_own( acc+i );
        acc[i].data[0] ^= 1U;
        FD_TEST( acc[i].prior_data[0]==data[0] );
      }
    }
    fd_accdb_release_ab( db, 3UL, acc, 1UL, exe );
    FD_TEST( !e.shmem->cache_hazard[1].cnt && !e.ws->going[1].val );
  }

  /* An empty selection still opens one releasable acquisition. */
  fd_accdb_find( db, fork, 0UL, NULL, NULL );
  fd_accdb_acquire_ab( db, fork, 0UL, NULL, NULL, NULL, NULL, 0UL, NULL, NULL, NULL );
  fd_accdb_release_ab( db, 0UL, NULL, 0UL, NULL );
  FD_TEST( !e.ws->going[1].val );

  /* With no stage, a read can still use the pinned record. */
  fd_wavestate_set_stage( db, NULL, 0 );
  fd_accdb_find( db, fork, 1UL, pk, found );
  fd_accdb_acquire_ab( db, fork, 1UL, pk, (int[]){0}, found, acc, 0UL, NULL, NULL, NULL );
  FD_TEST( acc->_rec!=FD_WAVESTATE_REC_NULL && !acc->_writable && !memcmp( acc->data, data, 64UL ) );
  fd_accdb_release_ab( db, 1UL, acc, 0UL, NULL );
  fd_wavestate_settle( db, fork );
  env_fini( &e );
}

/* One reservation with holes in both spans.  The first key is held
   before find.  A pinned 32 KiB writer needs a fresh index lookup,
   while both oversized reads already have their database versions. */
static void
test_mixed_destinations( void ) {
  env_t e;
  env_init( &e, 2UL );
  fd_accdb_t * db = e.joins[1];
  fd_accdb_fork_id_t parent = fd_accdb_attach_child( db, e.root );
  fd_pubkey_t keys[7];
  uchar const * pk[7];
  uchar owner[32], data[FD_WAVESTATE_STORE_MAX+1UL];
  ulong sz[7] = { 8UL, 16UL, FD_WAVESTATE_STORE_MAX, sizeof(data), 32UL, 64UL, sizeof(data) };
  make_key( owner, 9500UL );
  fill_pattern( data, sizeof(data), 92UL );
  for( ulong i=0UL; i<7UL; i++ ) {
    make_key( keys[i].uc, 9501UL+i );
    pk[i] = keys[i].uc;
    write_acct_ab( db, parent, pk[i], 200UL+i, owner, data, sz[i], 0 );
  }
  fd_accdb_fork_id_t child = fd_accdb_attach_child( db, parent );
  fd_wavestate_follow( db, child, parent );
  fd_wavestate_metrics_t * m = fd_wavestate_metrics( db );
  for( ulong i=0UL; i<7UL; i++ )
    FD_TEST( fd_wavestate_fill( db, fd_wavestate_make( e.ws, pk[i], m ) ) );

  int wr[4] = { 1, 1, 0, 1 };
  for( int commit=0; commit<=1; commit++ ) {
    fd_acc_t held[1], acc[4], exe[2];
    fd_accdb_found_t found[4], pd[2];
    FD_TEST( fd_wavestate_stage_batch( db, child, 1UL, keys, NULL, NULL, NULL, held, NULL, 0UL )==1UL );
    ulong calls = fd_accdb_metrics( db )->acquire_calls;
    ulong gets  = m->acquired;
    fd_accdb_find( db, child, 4UL, pk+1, found );
    FD_TEST( found[1]._rec!=FD_WAVESTATE_REC_NULL && found[2]._rec==FD_WAVESTATE_REC_NULL );
    for( ulong j=0UL; j<2UL; j++ ) {
      int pd_write;
      ulong len, lamp;
      FD_TEST( !fd_accdb_find_programdata( db, child, parent, pk[5UL+j], pd+j, &pd_write, &len, &lamp ) );
      FD_TEST( (pd[j]._rec==FD_WAVESTATE_REC_NULL)==(j==1UL) );
    }
    fd_accdb_acquire_ab( db, child, 4UL, pk+1, wr, found, acc, 2UL, pk+5, pd, exe );
    FD_TEST( fd_accdb_metrics( db )->acquire_calls==calls+1UL && m->acquired==gets+3UL );
    FD_TEST( e.shmem->joiner_epochs[1].val==ULONG_MAX && e.ws->going[1].val );
    FD_TEST( e.shmem->cache_hazard[1].cnt==4UL );
    uint const * hz = e.shmem->cache_hazard[1].cidx;
    FD_TEST( hz[0]==held->_cidx && hz[1]==acc[1]._cidx && hz[2]==acc[2]._cidx && hz[3]==exe[1]._cidx );
    FD_TEST( acc[0]._own==e.stage[1] && acc[3]._own==(uchar *)e.stage[1]+FD_WAVESTATE_STAGE_STRIDE );
    FD_TEST( acc[1]._rec==FD_WAVESTATE_REC_NULL && acc[1]._staging!=FD_ACCDB_ACC_CIDX_INVAL );
    for( ulong i=1UL; i<7UL; i++ ) {
      fd_acc_t * a = i<5UL ? &acc[i-1UL] : &exe[i-5UL];
      FD_TEST( !memcmp( a->pubkey, pk[i], 32UL ) && a->lamports==200UL+i && a->data_len==sz[i] );
      FD_TEST( !memcmp( a->data, data, sz[i] ) && a->_writable==(i<5UL && wr[i-1UL]) );
      if( !a->_writable ) continue;
      fd_accdb_acc_own( a );
      a->data[0] ^= (uchar)i;
      a->lamports++;
      FD_TEST( a->prior_data[0]==data[0] && a->prior_lamports==200UL+i );
      a->commit = commit;
    }
    fd_accdb_release_ab( db, 4UL, acc, 2UL, exe );
    FD_TEST( !e.shmem->cache_hazard[1].cnt && !e.ws->going[1].val );
  }
  fd_wavestate_settle( db, child );
  for( int own=0; own<=1; own++ ) for( ulong i=1UL; i<=4UL; i++ ) {
    fd_acc_t a = fd_accdb_read_one( db, own ? child : parent, pk[i] );
    int wrote = own && wr[i-1UL];
    FD_TEST( a.lamports==200UL+i+(ulong)wrote && a.data_len==sz[i] );
    FD_TEST( a.data[0]==(uchar)( data[0] ^ (wrote ? i : 0UL) ) && !memcmp( a.data+1, data+1, sz[i]-1UL ) );
    fd_accdb_unread_one( db, &a );
  }
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_mixed_destinations" ));
}

/* A bundle can name more writable rows than there are stage slots.
   The last writer needs a real database reservation. */
static void
test_active_stage_capacity( void ) {
  env_t e;
  env_init_sz( &e, 1UL, 16384UL, 4096UL, 1 );
  fd_accdb_t * db = e.joins[0];
  fd_accdb_fork_id_t f = fd_accdb_attach_child( db, e.root );
  fd_wavestate_follow( db, f, e.root );
  ulong const n = FD_WAVESTATE_STAGE_CNT+1UL;
  fd_pubkey_t keys[ FD_WAVESTATE_STAGE_CNT+1UL ];
  uchar const * pk[ FD_WAVESTATE_STAGE_CNT+1UL ];
  int wr[ FD_WAVESTATE_STAGE_CNT+1UL ];
  fd_accdb_found_t found[ FD_WAVESTATE_STAGE_CNT+1UL ];
  fd_acc_t acc[ FD_WAVESTATE_STAGE_CNT+1UL ];
  for( ulong i=0UL; i<n; i++ ) {
    make_key( keys[i].uc, 9300UL+i );
    pk[i] = keys[i].uc;
    wr[i] = 1;
  }
  fd_accdb_find( db, f, n, pk, found );
  for( ulong i=0UL; i<n; i++ ) FD_TEST( found[i]._rec!=FD_WAVESTATE_REC_NULL );
  fd_accdb_acquire_ab( db, f, n, pk, wr, found, acc, 0UL, NULL, NULL, NULL );
  for( ulong i=0UL; i<n-1UL; i++ ) {
    FD_TEST( acc[i]._rec==found[i]._rec );
    FD_TEST( acc[i].data==(uchar *)e.stage[0]+i*FD_WAVESTATE_STAGE_STRIDE );
  }
  FD_TEST( acc[n-1UL]._rec==FD_WAVESTATE_REC_NULL && acc[n-1UL]._staging!=FD_ACCDB_ACC_CIDX_INVAL );
  fd_accdb_release_ab( db, n, acc, 0UL, NULL );
  fd_wavestate_settle( db, f );
  env_fini( &e );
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

  /* The old lines are hazard-held, but only the four current
     versions should still count against the class pin budget. */
  FD_TEST( e.ws->pin[ fd_accdb_cache_class( sizeof(mutated) ) ].val==4UL );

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

typedef struct {
  env_t *                 e;
  fd_accdb_fork_id_t      child;
  uchar const *           key;
  fd_accdb_cache_line_t * pending;
} parent_race_t;

static void *
write_after_parent_check( void * arg ) {
  parent_race_t * ctx = arg;
  /* The database hold is published only after validating the parent
     hold.  Complete the simulated cold load after the child commits. */
  long deadline = fd_log_wallclock()+5000000000L;
  while( FD_VOLATILE_CONST( ctx->e->shmem->cache_hazard[ 1 ].cnt )<2UL ) {
    FD_TEST( fd_log_wallclock()<deadline );
    FD_YIELD();
  }
  uchar owner[ 32 ], data[ 64 ];
  make_key( owner, 255UL );
  fill_pattern( data, sizeof(data), 33UL );
  write_acct_ab( ctx->e->joins[ 0 ], ctx->child, ctx->key, 777UL, owner, data, sizeof(data), 1 );
  FD_COMPILER_MFENCE();
  FD_VOLATILE( ctx->pending->state ) = FD_ACCDB_LINE_SHARED;
  return NULL;
}

/* Two WaveState hits around one account too large for WaveState. */
static void
test_mixed_hazards( void ) {
  env_t e;
  env_init( &e, 2UL );
  fd_accdb_t * writer = e.joins[ 0 ];
  fd_accdb_t * reader = e.joins[ 1 ];
  fd_accdb_fork_id_t parent = fd_accdb_attach_child( writer, e.root );
  fd_pubkey_t keys[ 3 ];
  uchar const * pk[ 3 ];
  uchar owner[ 32 ], data[ FD_WAVESTATE_STORE_MAX+1UL ];
  make_key( owner, 250UL );
  fill_pattern( data, sizeof(data), 42UL );
  for( ulong i=0UL; i<3UL; i++ ) {
    make_key( keys[ i ].uc, 251UL+i );
    pk[ i ] = keys[ i ].uc;
    write_acct_ab( writer, parent, pk[ i ], 100UL+i, owner, data, i==1UL ? sizeof(data) : 128UL, 0 );
  }
  fd_accdb_fork_id_t child = fd_accdb_attach_child( writer, parent );
  fd_wavestate_follow( writer, child, parent );
  for( ulong i=0UL; i<3UL; i++ ) {
    uint r = fd_wavestate_make( e.ws, pk[ i ], fd_wavestate_metrics( writer ) );
    FD_TEST( fd_wavestate_fill( writer, r ) );
  }

  fd_acc_t         acc[ 3 ], staged[ 3 ];
  fd_accdb_found_t found[ 3 ];
  int              wr[ 3 ] = { 0 };
  uint const *     hz = e.shmem->cache_hazard[ 1 ].cidx;
  for( int stage=0; stage<=1; stage++ ) {
    /* A speculative bracket already holds both zero-copy pointers.
       The acquire must preserve that prefix and append just one hold. */
    if( stage ) {
      FD_TEST( fd_wavestate_stage_batch( reader, child, 3UL, keys, NULL, NULL, NULL, staged, NULL, 0UL )==5UL );
      FD_TEST( e.shmem->cache_hazard[ 1 ].cnt==2UL );
    }
    fd_accdb_find( reader, child, 3UL, pk, found );
    fd_accdb_acquire_ab( reader, child, 3UL, pk, wr, found, acc, 0UL, NULL, NULL, NULL );
    FD_TEST( acc[ 0 ]._rec!=FD_WAVESTATE_REC_NULL && acc[ 2 ]._rec!=FD_WAVESTATE_REC_NULL );
    FD_TEST( acc[ 1 ]._rec==FD_WAVESTATE_REC_NULL && acc[ 1 ].data_len==sizeof(data) );
    FD_TEST( !memcmp( acc[ 1 ].data, data, sizeof(data) ) );
    ulong base = stage ? 2UL : 0UL;
    FD_TEST( e.shmem->cache_hazard[ 1 ].cnt==base+1UL && hz[ base ]==acc[ 1 ]._cidx );
    if( stage ) FD_TEST( hz[ 0 ]==staged[ 0 ]._cidx && hz[ 1 ]==staged[ 2 ]._cidx );
    fd_accdb_release_ab( reader, 3UL, acc, 0UL, NULL );
    FD_TEST( !e.shmem->cache_hazard[ 1 ].cnt );
  }

  /* Invalidate one parent lookup before acquire.  Its fallback must
     hold the parent's original line, alongside the other two holds. */
  fd_accdb_find( reader, parent, 3UL, pk, found );
  FD_TEST( found[ 0 ]._rec!=FD_WAVESTATE_REC_NULL );
  write_acct_ab( writer, child, pk[ 0 ], 999UL, owner, data+1UL, 128UL, 0 );
  fd_accdb_acquire_ab( reader, parent, 3UL, pk, wr, found, acc, 0UL, NULL, NULL, NULL );
  FD_TEST( acc[ 0 ]._rec==FD_WAVESTATE_REC_NULL && acc[ 2 ]._rec!=FD_WAVESTATE_REC_NULL );
  FD_TEST( e.shmem->cache_hazard[ 1 ].cnt==3UL );
  for( ulong i=0UL; i<3UL; i++ ) {
    FD_TEST( acc[ i ].lamports==100UL+i && acc[ i ].data_len==( i==1UL ? sizeof(data) : 128UL ) );
    FD_TEST( !memcmp( acc[ i ].data, data, acc[ i ].data_len ) );
    FD_TEST( hz[ 0 ]==acc[ i ]._cidx || hz[ 1 ]==acc[ i ]._cidx || hz[ 2 ]==acc[ i ]._cidx );
  }
  fd_accdb_cache_line_t * pending = (fd_accdb_cache_line_t *)acc[ 1 ].data-1;
  uint parent_line = acc[ 2 ]._cidx;
  fd_accdb_release_ab( reader, 3UL, acc, 0UL, NULL );
  FD_TEST( !e.shmem->cache_hazard[ 1 ].cnt );

  /* Pause on the large account before constructing the second output.
     The other hold protects the validated parent line, even if the
     live record now names a different owner, line and payload. */
  FD_TEST( pending->state==FD_ACCDB_LINE_SHARED );
  pending->state = FD_ACCDB_LINE_OWNED;
  parent_race_t ctx = { &e, child, pk[ 2 ], pending };
  pthread_t t;
  FD_TEST( !pthread_create( &t, NULL, write_after_parent_check, &ctx ) );
  fd_accdb_acquire( reader, parent, 2UL, pk+1, wr, acc );
  FD_TEST( !pthread_join( t, NULL ) );
  FD_TEST( acc[ 1 ]._rec!=FD_WAVESTATE_REC_NULL && acc[ 1 ]._cidx==parent_line && hz[ 0 ]==parent_line );
  FD_TEST( acc[ 1 ].lamports==102UL && !acc[ 1 ].executable && acc[ 1 ].data_len==128UL );
  FD_TEST( !memcmp( acc[ 1 ].owner, owner, 32UL ) && !memcmp( acc[ 1 ].prior_owner, owner, 32UL ) );
  FD_TEST( acc[ 1 ].data==acc[ 1 ].prior_data && !memcmp( acc[ 1 ].data, data, 128UL ) );
  fd_accdb_release( reader, 2UL, acc );
  FD_TEST( !e.shmem->cache_hazard[ 1 ].cnt );
  fd_wavestate_settle( writer, child );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_mixed_hazards" ));
}

/* Even with no payload lines to hold, recheck the versions of both a
   live empty account and a tombstone between find and acquire. */
static void
test_empty_parent( void ) {
  env_t e;
  env_init( &e, 2UL );
  fd_accdb_t * db = e.joins[ 0 ];
  fd_accdb_t * rd = e.joins[ 1 ];
  fd_accdb_fork_id_t parent = fd_accdb_attach_child( db, e.root );
  uchar keys[ 2 ][ 32 ], owner[ 32 ];
  uchar const * pk[ 2 ] = { keys[ 0 ], keys[ 1 ] };
  make_key( owner, 270UL );
  for( ulong i=0UL; i<2UL; i++ ) {
    make_key( keys[ i ], 271UL+i );
    write_acct_ab( db, parent, pk[ i ], i ? 0UL : 11UL, owner, NULL, 0UL, !i );
  }
  fd_accdb_fork_id_t child = fd_accdb_attach_child( db, parent );
  fd_wavestate_follow( db, child, parent );
  for( ulong i=0UL; i<2UL; i++ ) {
    uint r = fd_wavestate_make( e.ws, pk[ i ], fd_wavestate_metrics( db ) );
    FD_TEST( fd_wavestate_fill( db, r ) );
  }

  for( int change=0; change<=1; change++ ) {
    fd_accdb_found_t found[ 2 ];
    fd_acc_t acc[ 2 ];
    fd_accdb_find( rd, parent, 2UL, pk, found );
    FD_TEST( found[ 0 ]._rec!=FD_WAVESTATE_REC_NULL && found[ 1 ]._rec!=FD_WAVESTATE_REC_NULL );
    if( change ) {
      write_acct_ab( db, child, pk[ 0 ], 0UL, owner, NULL, 0UL, 0 );
      write_acct_ab( db, child, pk[ 1 ], 9UL, owner, NULL, 0UL, 1 );
    }
    fd_accdb_acquire_ab( rd, parent, 2UL, pk, (int[]){ 0, 0 }, found, acc, 0UL, NULL, NULL, NULL );
    for( ulong i=0UL; i<2UL; i++ ) FD_TEST( acc[ i ]._rec==( change ? FD_WAVESTATE_REC_NULL : found[ i ]._rec ) );
    FD_TEST( acc[ 0 ].lamports==11UL && acc[ 0 ].executable && !acc[ 0 ].data_len && acc[ 0 ].data );
    FD_TEST( !memcmp( acc[ 0 ].owner, owner, 32UL ) && !memcmp( acc[ 0 ].prior_owner, owner, 32UL ) );
    FD_TEST( !acc[ 1 ].lamports && !acc[ 1 ].executable && !acc[ 1 ].data_len && !acc[ 1 ].data );
    FD_TEST( e.shmem->cache_hazard[ 1 ].cnt==(ulong)change );
    fd_accdb_release_ab( rd, 2UL, acc, 0UL, NULL );
    FD_TEST( !e.shmem->cache_hazard[ 1 ].cnt );
  }
  fd_wavestate_settle( db, child );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_empty_parent" ));
}

/* Who reads the parent fork holds its lines, and not the block: the next
   ones can begin and write the same accounts while it still reads. */
static void
test_parent_read_and_follow( void ) {
  env_t e;
  env_init( &e, 2UL );
  fd_accdb_t * db = e.joins[ 0 ];
  fd_accdb_t * rd = e.joins[ 1 ];
  fd_accdb_fork_id_t parent = fd_accdb_attach_child( db, e.root );
  uchar keys[ 2 ][ 32 ], owner[ 32 ], other[ 32 ], data[ 1024 ], now[ 1024 ];
  uchar const * pk[ 2 ] = { keys[ 0 ], keys[ 1 ] };
  make_key( owner, 280UL );
  make_key( other, 281UL );
  fill_pattern( data, sizeof(data), 43UL );
  for( ulong i=0UL; i<2UL; i++ ) {
    make_key( keys[ i ], 282UL+i );
    write_acct_ab( db, parent, pk[ i ], 11UL+i, owner, i ? NULL : data, i ? 0UL : sizeof(data), 0 );
  }
  fd_accdb_fork_id_t fork = fd_accdb_attach_child( db, parent );
  fd_wavestate_follow( db, fork, parent );
  for( ulong i=0UL; i<2UL; i++ ) FD_TEST( fd_wavestate_fill( db, fd_wavestate_make( e.ws, pk[ i ], fd_wavestate_metrics( db ) ) ) );

  fd_acc_t acc[ 2 ];
  fd_accdb_found_t found[ 2 ];
  fd_accdb_find( rd, parent, 2UL, pk, found );
  fd_accdb_acquire_ab( rd, parent, 2UL, pk, (int[]){ 1, 0 }, found, acc, 0UL, NULL, NULL, NULL );
  FD_TEST( acc[ 0 ]._rec!=FD_WAVESTATE_REC_NULL && acc[ 1 ]._rec!=FD_WAVESTATE_REC_NULL );
  FD_TEST( !e.ws->going[ 1 ].val );
  for( ulong block=0UL; block<4UL; block++ ) {
    for( ulong k=0UL; k<64UL; k++ ) {
      fill_pattern( now, sizeof(now), 100UL+block*64UL+k );
      for( ulong i=0UL; i<2UL; i++ ) write_acct_ab( db, fork, pk[ i ], 1000UL+k, other, now, sizeof(now), 0 );
    }
    fd_accdb_fork_id_t next = fd_accdb_attach_child( db, fork );
    fd_wavestate_follow( db, next, fork );
    fork = next;
    for( ulong i=0UL; i<2UL; i++ ) {
      FD_TEST( acc[ i ].lamports==11UL+i && !memcmp( acc[ i ].owner, owner, 32UL ) && !memcmp( acc[ i ].prior_owner, owner, 32UL ) && acc[ i ].prior_data );
    }
    FD_TEST( acc[ 0 ].data_len==sizeof(data) && !memcmp( acc[ 0 ].data, data, sizeof(data) ) && !memcmp( acc[ 0 ].prior_data, data, sizeof(data) ) );
    FD_TEST( !acc[ 1 ].data_len && !memcmp( acc[ 1 ].prior_data, owner, 32UL ) );
  }
  fd_accdb_release_ab( rd, 2UL, acc, 0UL, NULL );
  FD_TEST( !e.shmem->cache_hazard[ 1 ].cnt );
  fd_wavestate_settle( db, fork );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_parent_read_and_follow" ));
}

/* Exhaust a real class pin budget.  The next write has to give its
   private line back and commit the payload through the database. */
static void
test_pin_limit( void ) {
  env_t e;
  env_init( &e, 1UL );
  fd_accdb_t * db = e.joins[ 0 ];
  fd_accdb_fork_id_t f = fd_accdb_attach_child( db, e.root );
  fd_wavestate_follow( db, f, e.root );

  uchar key[ 32 ], owner[ 32 ], data[ FD_WAVESTATE_STORE_MAX ];
  make_key( owner, 260UL );
  fill_pattern( data, sizeof(data), 17UL );
  ulong c   = fd_accdb_cache_class( sizeof(data) );
  ulong max = e.shmem->cache_class_max[ c ]/2UL;
  FD_TEST( max && max<e.ws->rec_max );
  for( ulong i=0UL; i<=max; i++ ) {
    make_key( key, 3000UL+i );
    FD_STORE( ulong, data, i );
    write_acct_ab( db, f, key, 1UL+i, owner, data, sizeof(data), 0 );
  }
  FD_TEST( e.ws->pin[ c ].val==max && fd_wavestate_metrics( db )->commit_db==1UL );
  uint r = fd_wavestate_find( e.ws, key );
  FD_TEST( r!=FD_WAVESTATE_REC_NULL && fd_wavestate_rec( e.ws, r )->line==FD_WAVESTATE_REC_NOLINE );
  fd_acc_t ro = fd_accdb_read_one( db, f, key );
  FD_TEST( ro.lamports==1UL+max && ro.data_len==sizeof(data) );
  FD_TEST( !memcmp( ro.owner, owner, 32UL ) && !memcmp( ro.data, data, sizeof(data) ) );
  fd_accdb_unread_one( db, &ro );
  fd_wavestate_settle( db, f );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_pin_limit" ));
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

/* A settled fork can die before the next block follows it.  Skip
   straight to a sibling, or purge the dead fork first.  Both paths
   must re-enable baselines before the first surviving write. */
static void
test_follow_after_settlement( int purge ) {
  env_t e;
  env_init( &e, 1UL );
  fd_accdb_t * db = e.joins[0];
  uchar key[32], owner[32], data[32];
  make_key( key, 430UL );
  make_key( owner, 431UL );
  fill_pattern( data, 32UL, 37UL );
  fd_accdb_fork_id_t parent = fd_accdb_attach_child( db, e.root );
  write_acct_ab( db, parent, key, 11UL, owner, data, 32UL, 0 );
  fd_accdb_fork_id_t dead = fd_accdb_attach_child( db, parent );
  fd_accdb_fork_id_t next = fd_accdb_attach_child( db, parent );
  fd_wavestate_follow( db, dead, parent );
  fd_wavestate_settle( db, dead );
  FD_TEST( e.ws->write_through );
  write_acct_ab( db, dead, key, 22UL, owner, data, 32UL, 0 );
  FD_TEST( !fd_wavestate_dirty_cnt( e.ws ) );
  if( purge ) {
    fd_accdb_purge( db, dead );
    FD_TEST( fd_wavestate_cur( e.ws ).fork==USHORT_MAX );
  }
  fd_wavestate_follow( db, next, parent );
  FD_TEST( !e.ws->write_through );
  write_acct_ab( db, next, key, 33UL, owner, data, 32UL, 0 );
  FD_TEST( fd_wavestate_dirty_cnt( e.ws )==1UL );
  FD_TEST( fd_wavestate_dirty( e.ws )->base_lamports==11UL );
  fd_wavestate_settle( db, next );
  env_fini( &e );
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
  pthread_barrier_t  ready;
  int                stop;
  ulong              staged;
  ulong              named;
} stress_t;

static void
stress_ready( stress_t * s ) {
  int rc = pthread_barrier_wait( &s->ready );
  FD_TEST( !rc || rc==PTHREAD_BARRIER_SERIAL_THREAD );
}

static void *
stress_filler( void * arg ) {
  stress_t *   s  = (stress_t *)arg;
  fd_accdb_t * db = s->e->joins[ 1 ];
  stress_ready( s );
  while( !__atomic_load_n( &s->stop, __ATOMIC_ACQUIRE ) ) {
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
  ulong staged = 0UL, named = 0UL;
  stress_ready( s );
  while( !__atomic_load_n( &s->stop, __ATOMIC_ACQUIRE ) ) {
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
        staged++;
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
        named++;
      }
    }
    __atomic_store_n( &s->staged, staged, __ATOMIC_RELEASE );
    __atomic_store_n( &s->named,  named,  __ATOMIC_RELEASE );
  }
  return NULL;
}

static void *
stress_flusher( void * arg ) {
  stress_t *   s  = (stress_t *)arg;
  fd_accdb_t * db = s->e->joins[ 3 ];
  fd_acct_addr_t addrs[ 16 ];
  for( ulong i=0UL; i<16UL; i++ ) fd_memcpy( addrs[ i ].b, s->keys[ i ].uc, 32UL );
  stress_ready( s );
  while( !__atomic_load_n( &s->stop, __ATOMIC_ACQUIRE ) ) {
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

  FD_TEST( !pthread_barrier_init( &s.ready, NULL, 4U ) );
  pthread_t t_fill, t_read, t_flush;
  FD_TEST( pthread_create( &t_fill,  NULL, stress_filler,  &s )==0 );
  FD_TEST( pthread_create( &t_read,  NULL, stress_reader,  &s )==0 );
  FD_TEST( pthread_create( &t_flush, NULL, stress_flusher, &s )==0 );
  stress_ready( &s );

  uchar buf[ 128 ];
  for( ulong iter=1UL; iter<=1000UL; iter++ ) {
    ulong i = iter & 15UL;
    memset( buf, (int)( iter & 0xFFUL ), sizeof(buf) );
    write_acct_ab( db0, s.f1, s.keys[ i ].uc, iter, owner, buf, sizeof(buf), 0 );

    /* Require both read paths to have checked populated accounts
       while the writer still has half the updates to make. */
    if( iter==500UL ) {
      long deadline = fd_log_wallclock()+5000000000L;
      while( !__atomic_load_n( &s.staged, __ATOMIC_ACQUIRE ) || !__atomic_load_n( &s.named, __ATOMIC_ACQUIRE ) ) {
        FD_TEST( fd_log_wallclock()<deadline );
        FD_YIELD();
      }
    }
  }

  __atomic_store_n( &s.stop, 1, __ATOMIC_RELEASE );
  FD_TEST( pthread_join( t_fill,  NULL )==0 );
  FD_TEST( pthread_join( t_read,  NULL )==0 );
  FD_TEST( pthread_join( t_flush, NULL )==0 );
  FD_TEST( !pthread_barrier_destroy( &s.ready ) );
  FD_TEST( s.staged && s.named );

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
  FD_LOG_NOTICE(( "pass: test_concurrent_stress (%lu staged, %lu named)", s.staged, s.named ));
}

/* Versions next to each other have different names, also where the low
   31 bits of the version start over. */
static void
test_name_wrap( void ) {
  uint const recs[ 3 ] = { 0U, 7U, (1U<<30)-1U };
  for( ulong i=0UL; i<3UL; i++ ) for( ulong hi=1UL; hi<=3UL; hi++ ) {
    ulong name[ 5 ];
    for( ulong j=0UL; j<5UL; j++ ) {
      name[ j ] = fd_wavestate_name_of( recs[ i ], ( (hi<<31)-2UL+j )<<2 );
      FD_TEST( fd_wavestate_is_name( name[ j ] ) && fd_wavestate_name_follows( name[ j ] ) );
      FD_TEST( fd_wavestate_name_rec( name[ j ] )==recs[ i ] && name[ j ]!=FD_ACCDB_NAME_NONE );
      for( ulong k=0UL; k<j; k++ ) FD_TEST( name[ k ]!=name[ j ] );
    }
  }
  FD_LOG_NOTICE(( "pass: test_name_wrap" ));
}

/* Unheld copies of an account that its fork overwrites in place are of one
   version.  To have the overwrites made with non-temporal stores, set
   GLIBC_TUNABLES=glibc.cpu.x86_non_temporal_threshold=0x4040. */

typedef struct {
  fd_accdb_t *       db;
  fd_accdb_fork_id_t fork;
  uchar const *      key;
  uint               ready;
  uint               stop;
  ulong              copies;
  ulong              versions;
} in_place_reader_t;

static void *
in_place_reader( void * arg ) {
  in_place_reader_t * r = arg;
  static uchar buf[ 65536 ];
  uchar last = 0;
  while( !FD_VOLATILE_CONST( r->stop ) ) {
    ulong lamports, len;
    int   executable;
    uchar owner[ 32 ];
    FD_TEST( fd_accdb_read_one_nocache( r->db, r->fork, r->key, &lamports, &executable, owner, buf, &len )==FD_ACCDB_READ_ONE_NOCACHE_CACHE );
    FD_TEST( len==sizeof(buf) );
    for( ulong i=0UL; i<32UL; i++ ) FD_TEST( owner[ i ]==buf[ 0 ] );
    FD_TEST( !memcmp( buf, buf+1, sizeof(buf)-1UL ) );
    r->versions += ( !r->copies || buf[ 0 ]!=last );
    last = buf[ 0 ];
    r->copies++;
    FD_VOLATILE( r->ready ) = 1U;
  }
  return NULL;
}

static void
test_in_place_reader( void ) {
  env_t e;
  env_init( &e, 2UL );
  fd_accdb_t * db = e.joins[ 0 ];
  uchar key[ 32 ], owner[ 32 ];
  static uchar data[ 65536 ];
  make_key( key, 920UL );
  memset( owner, 1, 32UL );
  memset( data,  1, sizeof(data) );
  fd_accdb_fork_id_t fork = fd_accdb_attach_child( db, e.root );
  write_acct_ab( db, fork, key, 7UL, owner, data, sizeof(data), 0 );

  in_place_reader_t r = { .db=e.joins[ 1 ], .fork=fork, .key=key };
  pthread_t t;
  FD_TEST( !pthread_create( &t, NULL, in_place_reader, &r ) );
  while( !FD_VOLATILE_CONST( r.ready ) ) FD_YIELD();
  uint  line = UINT_MAX;
  ulong same = 0UL, cnt = 50000UL;
  uchar const * pk = key;
  for( ulong i=0UL; i<cnt; i++ ) {
    fd_acc_t acc[ 1 ];
    fd_accdb_acquire( db, fork, 1UL, &pk, (int[]){ 1 }, acc );
    same += acc->_overwrite && acc->_cidx==line;
    line  = acc->_cidx;
    fd_accdb_acc_own( acc );
    memset( acc->owner, (uchar)i, 32UL );
    memset( acc->data,  (uchar)i, sizeof(data) );
    acc->commit = 1;
    fd_accdb_release( db, 1UL, acc );
    /* Leave time for a part of a copy, up to a few whole ones */
    for( ulong k=fd_ulong_hash( i )&1023UL; k; k-- ) FD_SPIN_PAUSE();
  }
  FD_VOLATILE( r.stop ) = 1U;
  FD_TEST( !pthread_join( t, NULL ) );
  FD_TEST( same>cnt/2UL && r.versions>100UL );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_in_place_reader (%lu of %lu in place, %lu copies of %lu versions)", same, cnt, r.copies, r.versions ));
}

/* A version too large to pin stays on the direct database path.
   First inherit it unchanged, then overwrite one chunk in place. */
static void
test_dirty_in_place( void ) {
  env_t e;
  env_init( &e, 1UL );
  fd_accdb_t * db = e.joins[ 0 ];
  uchar key[ 32 ], owner[ 32 ], data[ 65536 ];
  make_key( key, 910UL );
  make_key( owner, 911UL );
  fill_pattern( data, sizeof(data), 7UL );
  fd_accdb_fork_id_t parent = fd_accdb_attach_child( db, e.root );
  write_acct_ab( db, parent, key, 7UL, owner, data, sizeof(data), 0 );
  fd_accdb_fork_id_t child = fd_accdb_attach_child( db, parent );
  fd_wavestate_follow( db, child, parent );
  write_acct_ab( db, child, key, 7UL, owner, data, sizeof(data), 0 );

  uint r = fd_wavestate_find( e.ws, key );
  FD_TEST( r!=FD_WAVESTATE_REC_NULL );
  fd_wavestate_rec_t const *   rec = fd_wavestate_rec( e.ws, r );
  fd_wavestate_stamp_t const * st  = fd_wavestate_stamp( e.ws, r );
  FD_TEST( !rec->dirty_chunks && st->base_ver && !st->base_dirty );

  fd_acc_t acc[ 1 ];
  uchar const * pk = key;
  fd_accdb_acquire( db, child, 1UL, &pk, (int[]){ 1 }, acc );
  FD_TEST( acc->_rec==FD_WAVESTATE_REC_NULL && acc->_overwrite && acc->data_len==sizeof(data) );
  uint line = acc->_cidx;
  fd_accdb_acc_own( acc );
  FD_TEST( !acc->_dirty_shift && acc->data!=acc->prior_data );
  acc->data[ 43009 ] ^= 1U; /* chunk 42 */
  acc->commit = 1;
  fd_accdb_release( db, 1UL, acc );

  fd_acc_t ro = fd_accdb_read_one( db, child, key );
  FD_TEST( ro._cidx==line && ro.data[ 43009 ]==(data[ 43009 ]^1U) );
  fd_accdb_unread_one( db, &ro );
  FD_TEST( rec->last_dirty_chunks==(1UL<<42) );
  FD_TEST( rec->dirty_chunks==(1UL<<42) && st->base_dirty==(1UL<<42) );
  fd_wavestate_settle( db, child );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_dirty_in_place" ));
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

  uchar km[ 32 ], kt[ 32 ], md[ 82 ], td[ 165 ];
  make_key( km, 902UL ); make_key( kt, 903UL );
  fill_pattern( md, sizeof(md), 5UL ); fill_pattern( td, sizeof(td), 7UL );
  FD_STORE( ulong, md+36UL, 1000000UL );
  FD_STORE( ulong, td+64UL, 5000UL );

  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
  fd_wavestate_follow( db, f1, e.root );
  write_acct_ab( db, f1, k,  500UL, owner, d0, 512UL, 0 );
  write_acct_ab( db, f1, km, 100UL, owner, md, sizeof(md), 0 );
  write_acct_ab( db, f1, kt, 100UL, owner, td, sizeof(td), 0 );
  fd_wavestate_settle( db, f1 );

  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( db, f1 );
  fd_wavestate_follow( db, f2, f1 );

  fd_pubkey_t pk; memcpy( pk.uc, k, 32UL );
  ulong n0 = 0UL, n1 = 0UL, n2 = 0UL;
  uchar own = 0U;
  fd_accdb_names( db, f2, 1UL, &pk, &n0, &own );
  FD_TEST( n0!=FD_ACCDB_NAME_NONE && !own );

  /* 512 B account -> shift = 3 (8 B chunks): byte 8 is chunk 1, byte 200 is chunk 25 */
  FD_TEST( fd_wavestate_chunk_shift( 512UL )==3U );
  FD_TEST( fd_wavestate_chunk_shift(  82UL )==2U );
  FD_TEST( fd_wavestate_chunk_shift( 165UL )==2U );
  FD_TEST( fd_wavestate_chunk_shift( 256UL )==2U );
  FD_TEST( fd_wavestate_chunk_shift( 513UL )==4U );
  FD_TEST( fd_wavestate_chunk_shift( 4096UL )==6U );

  /* First commit in f2: only chunk 1 (byte 8) modified */
  write_acct_ab( db, f2, k, 500UL, owner, d1, 512UL, 0 );
  fd_accdb_names( db, f2, 1UL, &pk, &n1, &own );
  FD_TEST( n1!=n0 && own );

  ulong got_name = 0UL, lamp = 0UL, dlen = 0UL, dirty_since = 0UL;
  int   exec = 0;
  uchar got_owner[ 32 ];
  FD_TEST( fd_accdb_read_meta_tier( db, f2, k, n0, &got_name, &lamp, &exec, got_owner, &dlen, &dirty_since )==1 );
  FD_TEST( got_name==n1 && lamp==500UL && dlen==512UL && !exec && !memcmp( got_owner, owner, 32UL ) );
  FD_TEST( dirty_since==( 1UL<<1 ) );

  /* Second commit in f2: only chunk 25 (byte 200) modified */
  write_acct_ab( db, f2, k, 500UL, owner, d2, 512UL, 0 );
  fd_accdb_names( db, f2, 1UL, &pk, &n2, &own );
  FD_TEST( n2!=n1 );

  /* Relative to n1 (single commit): exact last_dirty_chunks == bit 25 */
  FD_TEST( fd_accdb_read_meta_tier( db, f2, k, n1, &got_name, &lamp, &exec, got_owner, &dlen, &dirty_since )==1 );
  FD_TEST( got_name==n2 && dirty_since==( 1UL<<25 ) );

  /* Relative to n0 (two commits): exact block union == bit 1 | bit 25 */
  FD_TEST( fd_accdb_read_meta_tier( db, f2, k, n0, &got_name, &lamp, &exec, got_owner, &dlen, &dirty_since )==1 );
  FD_TEST( got_name==n2 && dirty_since==( ( 1UL<<1 ) | ( 1UL<<25 ) ) );

  /* Sub-account 4 B chunk disjointness on 82 B Mint (supply @ 36..43 = bits 9..10)
     and 165 B SPL Token account (amount @ 64..71 = bits 16..17), plus lock-free
     fd_wavestate_read_words. */
  fd_pubkey_t pkm; memcpy( pkm.uc, km, 32UL );
  fd_pubkey_t pkt; memcpy( pkt.uc, kt, 32UL );
  ulong nm0 = 0UL, nm1 = 0UL, nt0 = 0UL, nt1 = 0UL;
  fd_accdb_names( db, f2, 1UL, &pkm, &nm0, &own );
  fd_accdb_names( db, f2, 1UL, &pkt, &nt0, &own );
  FD_TEST( fd_wavestate_name_follows( nm0 ) && fd_wavestate_name_follows( nt0 ) );

  /* Low-32-bit supply change dirties ONLY bit 9 (bytes 36..39);
     full-64-bit supply change dirties BOTH bits 9..10 (bytes 36..43). */
  FD_STORE( ulong, md+36UL, 1000777UL );
  write_acct_ab( db, f2, km, 100UL, owner, md, sizeof(md), 0 );
  FD_TEST( fd_accdb_read_meta_tier( db, f2, km, nm0, &nm1, &lamp, &exec, got_owner, &dlen, &dirty_since )==1 );
  FD_TEST( nm1!=nm0 && dlen==82UL && dirty_since==( 1UL<<9 ) );
  FD_STORE( ulong, md+36UL, (1UL<<33) + 1000777UL );
  write_acct_ab( db, f2, km, 100UL, owner, md, sizeof(md), 0 );
  FD_TEST( fd_accdb_read_meta_tier( db, f2, km, nm0, &nm1, &lamp, &exec, got_owner, &dlen, &dirty_since )==1 );
  FD_TEST( nm1!=nm0 && dlen==82UL && dirty_since==( 3UL<<9 ) );
  ulong non_supply = fd_wavestate_chunk_range_mask( 0UL, 82UL, 2U ) & ~fd_wavestate_chunk_range_mask( 36UL, 8UL, 2U );
  FD_TEST( ( non_supply & dirty_since )==0UL );
  uint  moff[ 1 ] = { 36U };
  ulong mval[ 1 ] = { 0UL };
  FD_TEST( fd_wavestate_read_words( db, f2, nm1, 82UL, moff, mval, 1UL )==1 && mval[ 0 ]==( (1UL<<33) + 1000777UL ) );
  FD_TEST( fd_wavestate_read_words( db, f2, nm0, 82UL, moff, mval, 1UL )==0 ); /* stale name rejected */

  FD_STORE( ulong, td+64UL, (1UL<<33) + 5123UL );
  write_acct_ab( db, f2, kt, 100UL, owner, td, sizeof(td), 0 );
  FD_TEST( fd_accdb_read_meta_tier( db, f2, kt, nt0, &nt1, &lamp, &exec, got_owner, &dlen, &dirty_since )==1 );
  FD_TEST( nt1!=nt0 && dlen==165UL && dirty_since==( 3UL<<16 ) );
  ulong non_amount = fd_wavestate_chunk_range_mask( 0UL, 165UL, 2U ) & ~fd_wavestate_chunk_range_mask( 64UL, 8UL, 2U );
  FD_TEST( ( non_amount & dirty_since )==0UL );
  uint  toff[ 1 ] = { 64U };
  ulong tval[ 1 ] = { 0UL };
  FD_TEST( fd_wavestate_read_words( db, f2, nt1, 165UL, toff, tval, 1UL )==1 && tval[ 0 ]==( (1UL<<33) + 5123UL ) );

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

/* ---- guards that hold at a stamped version ---- */

#define POOL_SZ (128UL)

static fd_wavestate_guard_t
guard_bytes( uchar src, uint off, uchar const * val, ulong sz ) {
  fd_wavestate_guard_t g = { .src = src, .test = FD_WAVESTATE_GUARD_EQ, .sz = (ushort)sz, .off = off };
  fd_memcpy( g.val, val, sz );
  return g;
}

static fd_wavestate_guard_t
guard_word( uchar src, uchar test, uint off, ulong val ) {
  fd_wavestate_guard_t g = { .src = src, .test = test, .sz = 8U, .off = off };
  FD_STORE( ulong, g.val, val );
  return g;
}

/* Asks schema of key.  blind: with an account that has no data, owner or
   length, which only a stamp can answer for. */
static int
guards_ask( fd_accdb_t *       db,
            fd_accdb_fork_id_t fork,
            uchar const *      key,
            ulong              schema,
            int                blind,
            int *              hit ) {
  fd_pubkey_t pk; memcpy( pk.uc, key, 32UL );
  ulong    name = 0UL;
  uchar    own  = 0;
  fd_acc_t acc[ 1 ];
  FD_TEST( fd_wavestate_stage_batch( db, fork, 1UL, &pk, NULL, &name, &own, acc, NULL, 0UL )==1UL );
  if( blind ) {
    acc->data     = NULL;
    acc->data_len = 0UL;
    memset( acc->owner, 0xEE, 32UL );
  }
  int ok = fd_wavestate_guards_hold( db, acc, name, schema, hit );
  fd_wavestate_unstage( db );
  return ok;
}

static void
test_guard_stamps( void ) {
  env_t e;
  env_init( &e, 1UL );
  fd_accdb_t *             db = e.joins[ 0 ];
  fd_wavestate_metrics_t * m  = fd_wavestate_metrics( db );

  /* A pool: discriminator and mint in chunk 0, two reserves in chunk 1 */
  uchar k[ 32 ], owner[ 32 ], other[ 32 ], d[ 2UL*POOL_SZ ];
  make_key( k,     2000UL );
  make_key( owner, 2001UL );
  make_key( other, 2002UL );
  fill_pattern( d, 2UL*POOL_SZ, 9UL );

  fd_wavestate_guard_t head[ 5 ] = {
    guard_bytes( FD_WAVESTATE_GUARD_OWNER, 0U, owner, 32UL ),
    guard_word ( FD_WAVESTATE_GUARD_EXEC,  FD_WAVESTATE_GUARD_EQ, 0U, 0UL ),
    guard_word ( FD_WAVESTATE_GUARD_LEN,   FD_WAVESTATE_GUARD_GE, 0U, POOL_SZ ),
    guard_bytes( FD_WAVESTATE_GUARD_DATA,  0U, d,     8UL  ),
    guard_bytes( FD_WAVESTATE_GUARD_DATA,  8U, d+8UL, 32UL ),
  };
  fd_wavestate_guard_t reserve[ 1 ] = { guard_word( FD_WAVESTATE_GUARD_DATA, FD_WAVESTATE_GUARD_GE, 64U, 1UL ) };
  ulong S = fd_wavestate_schema_intern( e.ws, head,    5UL );
  ulong T = fd_wavestate_schema_intern( e.ws, reserve, 1UL );
  FD_TEST( S && T && S!=T );
  FD_TEST( fd_wavestate_schema_intern( e.ws, head, 5UL )==S );
  FD_TEST( fd_wavestate_schema_chunks( fd_wavestate_schema_query( e.ws, S ), POOL_SZ )==( ( 1UL<<10 )-1UL ) );
  FD_TEST( fd_wavestate_schema_chunks( fd_wavestate_schema_query( e.ws, T ), POOL_SZ )==( 3UL<<16 ) );
  fd_wavestate_guard_t bad = head[ 0 ]; bad.off = 1U;
  FD_TEST( !fd_wavestate_schema_intern( e.ws, &bad, 1UL ) );
  bad = reserve[ 0 ]; bad.sz = 9U;
  FD_TEST( !fd_wavestate_schema_intern( e.ws, &bad, 1UL ) );

  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
  fd_wavestate_follow( db, f1, e.root );
  write_acct_ab( db, f1, k, 500UL, owner, d, POOL_SZ, 0 );

  /* The first question is evaluated, the next is answered blind */
  int hit;
  FD_TEST( !guards_ask( db, f1, k, S, 1, &hit ) && !hit );
  FD_TEST(  guards_ask( db, f1, k, S, 0, &hit ) && !hit );
  ulong eval0 = m->guard_eval;
  for( ulong i=0UL; i<10UL; i++ ) FD_TEST( guards_ask( db, f1, k, S, 1, &hit ) && hit );
  FD_TEST( m->guard_eval==eval0 );

  /* A hundred swaps write the reserves, the balance changes with them, and
     a block goes by.  The header's guards are answered blind each time. */
  fd_accdb_fork_id_t f = f1;
  for( ulong i=0UL; i<100UL; i++ ) {
    if( i==50UL ) {
      fd_wavestate_settle( db, f1 );
      f = fd_accdb_attach_child( db, f1 );
      fd_wavestate_follow( db, f, f1 );
    }
    FD_STORE( ulong, d+64UL, 1000UL+i );
    FD_STORE( ulong, d+72UL, 9000UL-i );
    write_acct_ab( db, f, k, 500UL+i, owner, d, POOL_SZ, 0 );
    FD_TEST( guards_ask( db, f, k, S, 1, &hit ) && hit );
  }
  FD_TEST( m->guard_eval==eval0 );

  /* A guard that reads a reserve has to be evaluated after each swap, and
     the two stamps do not disturb each other. */
  FD_TEST( guards_ask( db, f, k, T, 0, &hit ) && !hit );
  FD_TEST( guards_ask( db, f, k, T, 1, &hit ) &&  hit );
  FD_STORE( ulong, d+64UL, 0UL );
  write_acct_ab( db, f, k, 500UL, owner, d, POOL_SZ, 0 );
  FD_TEST( !guards_ask( db, f, k, T, 0, &hit ) && !hit );
  FD_TEST(  guards_ask( db, f, k, S, 1, &hit ) &&  hit );

  /* Chunk 0 */
  d[ 9 ] ^= 1U;
  write_acct_ab( db, f, k, 500UL, owner, d, POOL_SZ, 0 );
  FD_TEST( !guards_ask( db, f, k, S, 0, &hit ) && !hit );
  d[ 9 ] ^= 1U;
  write_acct_ab( db, f, k, 500UL, owner, d, POOL_SZ, 0 );
  FD_TEST( guards_ask( db, f, k, S, 0, &hit ) && !hit );
  FD_TEST( guards_ask( db, f, k, S, 1, &hit ) &&  hit );

  /* Owner, flags, length, and an account that was closed and is back */
# define ENDS( stmt, still ) do {                                    \
    FD_TEST( guards_ask( db, f, k, S, 1, &hit ) && hit );             \
    stmt;                                                             \
    FD_TEST( !guards_ask( db, f, k, S, 1, &hit ) && !hit );           \
    FD_TEST( guards_ask( db, f, k, S, 0, &hit )==(still) && !hit );   \
    write_acct_ab( db, f, k, 500UL, owner, d, POOL_SZ, 0 );           \
    FD_TEST( guards_ask( db, f, k, S, 0, &hit ) );                    \
  } while(0)
  ENDS( write_acct_ab( db, f, k, 500UL, other, d, POOL_SZ,     0 ), 0 );
  ENDS( write_acct_ab( db, f, k, 500UL, owner, d, POOL_SZ,     1 ), 0 );
  ENDS( write_acct_ab( db, f, k, 500UL, owner, d, 2UL*POOL_SZ, 0 ), 1 );
  ENDS( write_acct_ab( db, f, k, 500UL, owner, d, 64UL,        0 ), 0 );
  ENDS( do {
    write_acct_ab( db, f, k, 0UL,   owner, d, 0UL,     0 );
    write_acct_ab( db, f, k, 500UL, owner, d, POOL_SZ, 0 );
  } while(0), 1 );
# undef ENDS

  /* A schema nobody has */
  FD_TEST( !guards_ask( db, f, k, 0UL,                     0, &hit ) && !hit );
  FD_TEST( !guards_ask( db, f, k, FD_WAVESTATE_SCHEMA_MAX, 0, &hit ) && !hit );

  /* The base for a memo elsewhere: one name, and what was written since */
  uchar const *    pks[ 1 ] = { k };
  int              wr [ 1 ] = { 0 };
  fd_accdb_found_t fnd[ 1 ];
  fd_acc_t         acc[ 1 ];
  ulong            base[ 4 ], dirty[ 4 ];
# define BASE( i ) do {                                                                       \
    fd_accdb_find( db, f, 1UL, pks, fnd );                                                     \
    fd_accdb_acquire_ab( db, f, 1UL, pks, wr, fnd, acc, 0UL, NULL, NULL, NULL );               \
    FD_TEST( fd_wavestate_acc_base( db, acc, &base[ i ], &dirty[ i ] )==1 );                   \
    fd_accdb_release_ab( db, 1UL, acc, 0UL, NULL );                                            \
  } while(0)
  BASE( 0 );
  FD_STORE( ulong, d+64UL, 77UL );
  write_acct_ab( db, f, k, 501UL, owner, d, POOL_SZ, 0 );
  BASE( 1 );
  FD_TEST( base[ 1 ]==base[ 0 ] && dirty[ 0 ]==0UL && dirty[ 1 ]==( 1UL<<16 ) );
  for( ulong i=0UL; i<2000UL; i++ ) write_acct_ab( db, f, k, 502UL+i, owner, d, POOL_SZ, 0 );
  BASE( 2 );
  FD_TEST( base[ 2 ]!=base[ 0 ] && dirty[ 2 ]==0UL );
  write_acct_ab( db, f, k, 502UL, other, d, POOL_SZ, 0 );
  BASE( 3 );
  FD_TEST( base[ 3 ]!=base[ 2 ] && dirty[ 3 ]==0UL );
  /* Pure lock-free acc_base must work even when rec->flags is not stamped
     and must never touch guard stamp ways or bump rec->ver. */
  ulong ver_before = fd_wavestate_rec( e.ws, fd_wavestate_find( e.ws, k ) )->ver;
  ulong stamped_before = m->guard_stamped;
  BASE( 0 );
  FD_TEST( fd_wavestate_rec( e.ws, fd_wavestate_find( e.ws, k ) )->ver==ver_before );
  FD_TEST( m->guard_stamped==stamped_before );
# undef BASE

  /* Another fork, where the account is what it was a block ago */
  fd_wavestate_settle( db, f );
  write_acct_ab( db, f, k, 500UL, owner, d, POOL_SZ, 0 );
  FD_TEST( guards_ask( db, f, k, S, 0, &hit ) );
  d[ 0 ] ^= 1U;
  fd_accdb_fork_id_t g = fd_accdb_attach_child( db, e.root );
  fd_wavestate_follow( db, g, e.root );
  write_acct_ab( db, g, k, 500UL, owner, d, POOL_SZ, 0 );
  FD_TEST( !guards_ask( db, g, k, S, 0, &hit ) && !hit );
  fd_wavestate_settle( db, g );

  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_guard_stamps" ));
}

/* Three schemas take turns on two ways while one tile changes what they
   ask about.  Whatever the stamp says has to be what the bytes say. */

typedef struct {
  fd_accdb_t *       db;
  fd_accdb_fork_id_t f;
  uchar              k[ 32 ];
  uchar              owner[ 32 ];
  ulong              schema[ 3 ];
  int                stop;
  ulong              asked, hits;
} guard_race_t;

static void *
guard_race_reader( void * _r ) {
  guard_race_t * r = _r;
  fd_pubkey_t pk; memcpy( pk.uc, r->k, 32UL );
  ulong asked = 0UL, hits = 0UL;
  for( ulong i=0UL; !FD_VOLATILE_CONST( r->stop ); i++ ) {
    ulong    name = 0UL;
    uchar    own  = 0;
    fd_acc_t acc[ 1 ];
    if( !fd_wavestate_stage_batch( r->db, r->f, 1UL, &pk, NULL, &name, &own, acc, NULL, 0UL ) ) continue;
    ulong w   = i % 3UL;
    int   hit = 0;
    int   ok  = fd_wavestate_guards_hold( r->db, acc, name, r->schema[ w ], &hit );
    FD_TEST( ok==( acc->data[ 64UL*w ]==0 ) );
    fd_wavestate_unstage( r->db );
    asked++; hits += (ulong)hit;
  }
  FD_ATOMIC_FETCH_AND_ADD( &r->asked, asked );
  FD_ATOMIC_FETCH_AND_ADD( &r->hits,  hits  );
  return NULL;
}

static void
test_guard_stamps_race( void ) {
  env_t e;
  env_init( &e, 4UL );
  guard_race_t r[ 3 ];
  memset( r, 0, sizeof(r) );
  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( e.joins[ 0 ], e.root );
  fd_wavestate_follow( e.joins[ 0 ], f1, e.root );
  uchar k[ 32 ], owner[ 32 ], d[ 256 ] = {0};
  make_key( k,     2100UL );
  make_key( owner, 2101UL );
  write_acct_ab( e.joins[ 0 ], f1, k, 1UL, owner, d, 256UL, 0 );
  pthread_t t[ 3 ];
  uchar const zero[ 1 ] = {0};
  for( ulong i=0UL; i<3UL; i++ ) {
    r[ i ].db = e.joins[ i+1UL ];
    r[ i ].f  = f1;
    memcpy( r[ i ].k, k, 32UL );
    for( ulong w=0UL; w<3UL; w++ ) {
      fd_wavestate_guard_t g = guard_bytes( FD_WAVESTATE_GUARD_DATA, (uint)( 64UL*w ), zero, 1UL );
      r[ i ].schema[ w ] = fd_wavestate_schema_intern( e.ws, &g, 1UL );
      FD_TEST( r[ i ].schema[ w ] );
    }
  }
  for( ulong i=0UL; i<3UL; i++ ) FD_TEST( !pthread_create( &t[ i ], NULL, guard_race_reader, &r[ i ] ) );
  long until = fd_log_wallclock() + (long)2e9;
  for( ulong i=0UL; fd_log_wallclock()<until; i++ ) {
    ulong x = fd_ulong_hash( i );
    ulong c = x & 3UL; /* chunk 3 is nobody's */
    d[ 64UL*c ] = (uchar)( ( x>>8 ) & 1UL );
    write_acct_ab( e.joins[ 0 ], f1, k, 1UL+( x>>32 ), owner, d, 256UL, 0 );
    for( ulong s=( x>>16 )&255UL; s; s-- ) FD_SPIN_PAUSE();
  }
  ulong asked = 0UL, hits = 0UL;
  for( ulong i=0UL; i<3UL; i++ ) FD_VOLATILE( r[ i ].stop ) = 1;
  for( ulong i=0UL; i<3UL; i++ ) { FD_TEST( !pthread_join( t[ i ], NULL ) ); asked += r[ i ].asked; hits += r[ i ].hits; }
  FD_TEST( hits && hits<asked );
  fd_wavestate_settle( e.joins[ 0 ], f1 );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_guard_stamps_race (%lu asked, %lu answered by a stamp)", asked, hits ));
}

/* Hashing dirty accounts before the end of the block.  FOLD_KEY_CNT
   accounts go through a block of random writes.  Its hash is made from
   what was folded early and the delta of the dirty list at the end, and
   has to be the difference of what the two forks hold. */

#define FOLD_KEY_CNT (48UL)
#define FOLD_SZ_MAX  (40000UL) /* above FD_WAVESTATE_STORE_MAX */

/* fold_once is what an idle execrp tile does.  Returns the sign of what
   was hashed, 0 if there was nothing. */

static int
fold_once( fd_accdb_t *        accdb,
           fd_lthash_adder_t * adder,
           long                quiet ) {
  fd_wavestate_fold_t fold[ FD_WAVESTATE_FOLD_MAX ];
  int   sign = 0;
  ulong cnt  = fd_wavestate_fold_take( accdb, fd_tickcount(), quiet, fold, &sign );
  if( !cnt ) return 0;
  FD_TEST( cnt<=FD_WAVESTATE_FOLD_MAX && ( sign==1 || sign==-1 ) );
  fd_lthash_value_t sum[ 1 ];
  fd_lthash_zero( sum );
  for( ulong i=0UL; i<cnt; i++ ) {
    FD_TEST( fold[ i ].lamports );
    fd_lthash_adder_push_solana_account( adder, sum, fold[ i ].key, fold[ i ].data, fold[ i ].data_len, fold[ i ].lamports, (uchar)!!fold[ i ].executable, fold[ i ].owner );
  }
  fd_lthash_adder_flush( adder, sum );
  fd_wavestate_fold_put( accdb, fold, cnt, sign, sum );
  return sign;
}

static void
fold_hash_db( fd_accdb_t *        accdb,
              fd_accdb_fork_id_t  fork_id,
              uchar const *       key,
              fd_lthash_value_t * out ) {
  static uchar buf[ FOLD_SZ_MAX ];
  ulong lamports = 0UL, data_len = 0UL;
  int   executable = 0;
  uchar owner[ 32 ];
  fd_lthash_zero( out );
  if( fd_accdb_read_one_nocache( accdb, fork_id, key, &lamports, &executable, owner, buf, &data_len )==FD_ACCDB_READ_ONE_NOCACHE_MISS || !lamports ) return;
  fd_hashes_account_lthash_simple( key, owner, lamports, executable, buf, data_len, out );
}

/* fold_block_end closes and adds the delta of what is left.  *out_left
   counts the entries that were not at their baseline. */

static void
fold_block_end( env_t *             e,
                fd_accdb_fork_id_t  fork_id,
                fd_accdb_fork_id_t  parent_id,
                fd_lthash_value_t * delta,
                ulong *             out_left ) {
  fd_accdb_t *           db = e->joins[ 0 ];
  fd_wavestate_dirty_t * dl = fd_wavestate_dirty( e->ws );
  fd_lthash_value_t      h[ 1 ];
  if( !fd_wavestate_fold_close( db, delta ) ) fd_lthash_zero( delta );
  FD_TEST( !fd_wavestate_fold_close( db, h ) ); /* once */
  ulong n = fd_wavestate_dirty_cnt( e->ws );
  FD_TEST( n!=ULONG_MAX );
  *out_left = 0UL;
  for( ulong k=0UL; k<n; k++ ) {
    fd_wavestate_dirty_t const * d   = &dl[ k ];
    fd_wavestate_rec_t const *   rec = fd_wavestate_rec( e->ws, d->rec );
    fd_wavestate_dirty_entry_flush( db, fork_id, d );
    if( fd_wavestate_dirty_entry_is_unchanged( db, d ) ) continue;
    (*out_left)++;
    if( d->base_lamports ) {
      if( !d->base_data_len || d->base_line!=FD_WAVESTATE_REC_NOLINE ) {
        fd_hashes_account_lthash_simple( rec->key, d->base_owner, d->base_lamports, d->base_executable, fd_wavestate_line_data( db, d->base_line ), d->base_data_len, h );
      } else {
        FD_TEST( !d->folded );
        fold_hash_db( db, parent_id, rec->key, h );
      }
      fd_lthash_sub( delta, h );
    }
    fold_hash_db( db, fork_id, rec->key, h );
    fd_lthash_add( delta, h );
  }
}

static void
fold_reference( env_t *             e,
                fd_accdb_fork_id_t  fork_id,
                fd_accdb_fork_id_t  parent_id,
                fd_pubkey_t const * keys,
                ulong               cnt,
                fd_lthash_value_t * delta ) {
  fd_lthash_value_t h[ 1 ];
  fd_lthash_zero( delta );
  for( ulong i=0UL; i<cnt; i++ ) {
    fold_hash_db( e->joins[ 0 ], fork_id,   keys[ i ].uc, h ); fd_lthash_add( delta, h );
    fold_hash_db( e->joins[ 0 ], parent_id, keys[ i ].uc, h ); fd_lthash_sub( delta, h );
  }
}

static void
fold_expect( fd_accdb_t *       db,
             fd_accdb_fork_id_t fork_id,
             uchar const *      key,
             ulong              lamports,
             uchar const *      data,
             ulong              data_len ) {
  fd_acc_t a = fd_accdb_read_one( db, fork_id, key );
  FD_TEST( a.lamports==lamports && a.data_len==data_len && !memcmp( a.data, data, data_len ) );
  fd_accdb_unread_one( db, &a );
}

static void
test_fold_steps( void ) {
  env_t e;
  env_init( &e, 1UL );
  fd_accdb_t *             db = e.joins[ 0 ];
  fd_wavestate_metrics_t * m  = fd_wavestate_metrics( db );
  static fd_lthash_adder_t adder[ 1 ];
  FD_TEST( fd_lthash_adder_new( adder ) );
  fd_lthash_value_t delta[ 1 ], ref[ 1 ];
  fd_pubkey_t keys[ 4 ];
  uchar owner[ 32 ], d0[ 700 ], d1[ 700 ], d2[ 700 ];
  make_key( owner, 1301UL );
  for( ulong i=0UL; i<4UL; i++ ) make_key( keys[ i ].uc, 1310UL+i );
  fill_pattern( d0, 700UL, 1UL ); fill_pattern( d1, 700UL, 2UL ); fill_pattern( d2, 700UL, 3UL );

  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
  for( ulong i=0UL; i<3UL; i++ ) write_acct_ab( db, f1, keys[ i ].uc, 100UL+i, owner, d0, i==1UL ? 700UL : 165UL, 0 );
  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( db, f1 );
  fd_wavestate_follow( db, f2, f1 );
  for( ulong i=0UL; i<4UL; i++ ) fd_wavestate_fill( db, fd_wavestate_make( e.ws, keys[ i ].uc, m ) );

  /* Closed until it is opened, and for the active fork only */
  write_acct_ab( db, f2, keys[ 0 ].uc, 200UL, owner, d1, 165UL, 0 );
  FD_TEST( !fold_once( db, adder, 0L ) );
  fd_wavestate_fold_open( db, f1 );
  FD_TEST( !fold_once( db, adder, 0L ) );
  fd_wavestate_fold_open( db, f2 );

  /* 0: changed, the baseline comes first, then the state once it was
     seen twice */
  FD_TEST( fold_once( db, adder, 0L )==-1 );
  FD_TEST( !fold_once( db, adder, 0L ) );
  FD_TEST( fold_once( db, adder, 0L )==1 );
  FD_TEST( !fold_once( db, adder, 0L ) && !fold_once( db, adder, 0L ) );
  FD_TEST( m->fold_sub==1UL && m->fold_add==1UL && !m->fold_undone );

  /* What is hashed is also stored, on this fork alone */
  fd_wavestate_rec_t const * rec0 = fd_wavestate_rec( e.ws, fd_wavestate_find( e.ws, keys[ 0 ].uc ) );
  FD_TEST( !( rec0->flags & FD_WAVESTATE_REC_DIRTY ) && rec0->step==fd_wavestate_cur( e.ws ).step );
  fold_expect( db, f2, keys[ 0 ].uc, 200UL, d1, 165UL );
  fold_expect( db, f1, keys[ 0 ].uc, 100UL, d0, 165UL );

  /* Written again: the early hash is taken back */
  write_acct_ab( db, f2, keys[ 0 ].uc, 201UL, owner, d2, 165UL, 0 );
  FD_TEST( fold_once( db, adder, 0L )==-1 );
  FD_TEST( m->fold_undone==1UL );
  FD_TEST( rec0->flags & FD_WAVESTATE_REC_DIRTY );
  fold_expect( db, f2, keys[ 0 ].uc, 201UL, d2, 165UL );

  /* Not while it is still being written */
  FD_TEST( !fold_once( db, adder, 1L<<40 ) && !fold_once( db, adder, 1L<<40 ) );

  /* 1: above the size of a batched hash, folded, then written again.  Its
     baseline is not the parent fork's any more. */
  write_acct_ab( db, f2, keys[ 1 ].uc, 301UL, owner, d1, 700UL, 0 );
  for( ulong i=0UL; i<8UL; i++ ) fold_once( db, adder, 0L );
  write_acct_ab( db, f2, keys[ 1 ].uc, 302UL, owner, d2, 700UL, 0 );

  /* 2: closed.  Only the baseline is hashed. */
  write_acct_ab( db, f2, keys[ 2 ].uc, 0UL, owner, NULL, 0UL, 0 );
  ulong left;
  ulong add0 = m->fold_add;
  fold_once( db, adder, 1L<<40 );
  FD_TEST( m->fold_add==add0 );

  /* 3: made in this block */
  write_acct_ab( db, f2, keys[ 3 ].uc, 400UL, owner, NULL, 0UL, 0 );

  fold_block_end( &e, f2, f1, delta, &left );
  fold_reference( &e, f2, f1, keys, 4UL, ref );
  FD_TEST( fd_lthash_eq( delta, ref ) && !fd_lthash_is_zero( ref ) );
  FD_TEST( !fold_once( db, adder, 0L ) );
  fd_wavestate_settle( db, f2 );

  /* A block that is given up leaves nothing to the next */
  fd_accdb_fork_id_t f3 = fd_accdb_attach_child( db, f2 );
  fd_wavestate_follow( db, f3, f2 );
  fd_wavestate_fold_open( db, f3 );
  write_acct_ab( db, f3, keys[ 0 ].uc, 500UL, owner, d0, 165UL, 0 );
  FD_TEST( fold_once( db, adder, 0L )==-1 );
  fd_accdb_fork_id_t f4 = fd_accdb_attach_child( db, f2 );
  fd_wavestate_follow( db, f4, f2 );
  FD_TEST( !fold_once( db, adder, 0L ) );
  fd_wavestate_fold_open( db, f4 );
  write_acct_ab( db, f4, keys[ 1 ].uc, 501UL, owner, d0, 165UL, 0 );
  for( ulong i=0UL; i<4UL; i++ ) fold_once( db, adder, 0L );
  fold_block_end( &e, f4, f2, delta, &left );
  FD_TEST( !left );
  fold_reference( &e, f4, f2, keys, 4UL, ref );
  FD_TEST( fd_lthash_eq( delta, ref ) );
  fd_wavestate_settle( db, f4 );

  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) FD_TEST( FD_VOLATILE_CONST( e.ws->pin[ c ].val )<=4UL ); /* the records' own */
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_fold_steps" ));
}

typedef struct {
  fd_accdb_t *      db;
  int               stop;
  fd_lthash_adder_t adder[ 1 ];
} folder_t;

static void *
fold_thread( void * arg ) {
  folder_t * f = arg;
  while( !FD_VOLATILE_CONST( f->stop ) ) fold_once( f->db, f->adder, 2000L );
  return NULL;
}

static void
test_fold_concurrent( void ) {
  env_t e;
  env_init( &e, 4UL );
  fd_accdb_t * db = e.joins[ 0 ];
  fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 77U, 0UL ) );
  static ulong const sz[ 8 ] = { 0UL, 1UL, 165UL, 439UL, 440UL, 5000UL, 32768UL, FOLD_SZ_MAX };
  static uchar buf[ FOLD_SZ_MAX ];
  static folder_t f[ 3 ];
  fd_pubkey_t keys[ FOLD_KEY_CNT ];
  uchar owner[ 2 ][ 32 ];
  make_key( owner[ 0 ], 1401UL ); make_key( owner[ 1 ], 1402UL );
  for( ulong i=0UL; i<FOLD_KEY_CNT; i++ ) make_key( keys[ i ].uc, 1500UL+i );

  pthread_t t[ 3 ];
  for( ulong j=0UL; j<3UL; j++ ) {
    f[ j ].db   = e.joins[ j+1UL ];
    f[ j ].stop = 0;
    FD_TEST( fd_lthash_adder_new( f[ j ].adder ) );
    FD_TEST( !pthread_create( &t[ j ], NULL, fold_thread, &f[ j ] ) );
  }

  fd_accdb_fork_id_t parent = e.root;
  ulong left_all = 0UL, dirty_all = 0UL;
  for( ulong block=0UL; block<40UL; block++ ) {
    fd_accdb_fork_id_t fork = fd_accdb_attach_child( db, parent );
    fd_wavestate_follow( db, fork, parent );
    if( block%5UL!=4UL ) fd_wavestate_fold_open( db, fork );
    for( ulong w=0UL; w<400UL; w++ ) {
      /* A few accounts get most of the writes */
      ulong i   = fd_rng_uint_roll( rng, 4U ) ? fd_rng_ulong_roll( rng, 4UL ) : fd_rng_ulong_roll( rng, FOLD_KEY_CNT );
      ulong len = sz[ ( i+( fd_rng_uint_roll( rng, 16U ) ? 0UL : 1UL ) )&7UL ];
      ulong tag = fd_rng_ulong_roll( rng, 3UL ); /* the same state comes back */
      ulong lam = fd_rng_uint_roll( rng, 10U ) ? 1000UL+tag : 0UL;
      fill_pattern( buf, len, tag );
      write_acct_ab( db, fork, keys[ i ].uc, lam, owner[ tag&1UL ], buf, lam ? len : 0UL, tag==2UL );
      if( !fd_rng_uint_roll( rng, 8U ) ) { long until = fd_tickcount()+30000L; while( fd_tickcount()<until ) FD_SPIN_PAUSE(); }
    }
    fd_lthash_value_t delta[ 1 ], ref[ 1 ];
    ulong left;
    dirty_all += fd_wavestate_dirty_cnt( e.ws );
    fold_block_end( &e, fork, parent, delta, &left );
    left_all += left;
    fold_reference( &e, fork, parent, keys, FOLD_KEY_CNT, ref );
    FD_TEST( fd_lthash_eq( delta, ref ) );
    fd_wavestate_settle( db, fork );
    parent = fork;
  }
  ulong sub = 0UL, add = 0UL, undone = 0UL;
  for( ulong j=0UL; j<3UL; j++ ) {
    FD_VOLATILE( f[ j ].stop ) = 1;
    FD_TEST( !pthread_join( t[ j ], NULL ) );
    fd_wavestate_metrics_t const * m = fd_wavestate_metrics( e.joins[ j+1UL ] );
    sub += m->fold_sub; add += m->fold_add; undone += m->fold_undone;
  }
  FD_TEST( sub && add && undone && left_all<dirty_all );
  fd_rng_delete( fd_rng_leave( rng ) );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_fold_concurrent (%lu dirty, %lu left to the end, early %lu out %lu in, %lu taken back)", dirty_all, left_all, sub, add, undone ));
}

/* Names of accounts that nobody writes.  NAME_KEY_CNT accounts live
   through random operations in one thread.  Whatever is done, only a
   commit gives an account another name on the fork, and it always does.
   And WaveState's names of versions of older forks are the ones that a
   join without it finds in the index, on the active fork and on its
   parent. */

#define NAME_KEY_CNT (24UL)

typedef struct {
  ulong name[ NAME_KEY_CNT ];
  uchar own [ NAME_KEY_CNT ];
} name_set_t;

static void
names_get( fd_accdb_t *        db,
           fd_accdb_fork_id_t  fork,
           fd_pubkey_t const * keys,
           name_set_t *        out ) {
  static uchar buf[ 65536 ];
  fd_accdb_names( db, fork, NAME_KEY_CNT, keys, out->name, out->own );
  for( ulong i=0UL; i<NAME_KEY_CNT; i++ ) {
    ulong name, lam, len, dirty;
    int   exec;
    uchar owner[ 32 ];
    FD_TEST( fd_accdb_read_named( db, fork, keys[ i ].uc, sizeof(buf), &name, &lam, &exec, owner, buf, &len )==1 );
    FD_TEST( name==out->name[ i ] );
    FD_TEST( fd_accdb_read_meta_tier( db, fork, keys[ i ].uc, name, &name, &lam, &exec, owner, &len, &dirty )==1 );
    FD_TEST( name==out->name[ i ] );
  }
}

static void
names_check( env_t *             e,
             fd_accdb_fork_id_t  fork,
             fd_accdb_fork_id_t  parent,
             fd_pubkey_t const * keys,
             name_set_t const *  want,
             ulong               but,    /* this one was written */
             char const *        what ) {
  name_set_t   a[ 1 ], b[ 1 ];
  fd_accdb_t * ws = e->joins[ 1 ];
  fd_accdb_t * db = e->joins[ 2 ]; /* without WaveState */
  names_get( ws, fork, keys, a );
  for( ulong i=0UL; i<NAME_KEY_CNT; i++ ) {
    int same = a->own[ i ]==want->own[ i ] && a->name[ i ]==want->name[ i ];
    if( FD_UNLIKELY( i==but ? !a->own[ i ] || a->name[ i ]==want->name[ i ] : !same ) )
      FD_LOG_ERR(( "%s: account %lu (written: %ld) had the name %016lx (own %d) and has %016lx (own %d)",
                   what, i, (long)but, want->name[ i ], want->own[ i ], a->name[ i ], a->own[ i ] ));
  }
  fd_accdb_names( db, fork, NAME_KEY_CNT, keys, b->name, b->own );
  for( ulong i=0UL; i<NAME_KEY_CNT; i++ ) if( !a->own[ i ] ) FD_TEST( a->name[ i ]==b->name[ i ] );

  fd_accdb_fork_id_t at[ 2 ] = { fork, parent };
  for( ulong f=0UL; f<2UL; f++ ) {
    ulong    names[ NAME_KEY_CNT ];
    uchar    own  [ NAME_KEY_CNT ];
    fd_acc_t accs [ NAME_KEY_CNT ];
    fd_accdb_names( ws, at[ f ], NAME_KEY_CNT, keys, a->name, a->own );
    ulong mask = fd_wavestate_stage_batch( ws, at[ f ], NAME_KEY_CNT, keys, NULL, names, own, accs, NULL, 0UL );
    if( mask ) fd_wavestate_unstage( ws );
    for( ulong i=0UL; i<NAME_KEY_CNT; i++ ) if( ( mask>>i )&1UL ) FD_TEST( names[ i ]==a->name[ i ] && own[ i ]==a->own[ i ] );
  }
}

/* A version whose fork was rooted, and is gone since, is found by the
   generation of the root alone.  WaveState does not have it. */
static void
test_name_rooted( void ) {
  env_t e;
  env_init( &e, 1UL );
  fd_accdb_t * db = e.joins[ 0 ];
  fd_pubkey_t key;
  uchar owner[ 32 ];
  make_key( key.uc, 810UL );
  make_key( owner,  811UL );
  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
  write_acct_ab( db, f1, key.uc, 5UL, owner, NULL, 0UL, 0 );
  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( db, f1 );
  fd_accdb_fork_id_t f3 = fd_accdb_attach_child( db, f2 );
  fd_accdb_advance_root( db, f1 );
  fd_accdb_advance_root( db, f2 );
  int busy = 0;
  for( ulong i=0UL; i<8UL; i++ ) fd_accdb_background( db, &busy );
  /* Nobody descends from f1 any more once its slot is used again */
  for( ulong i=0UL; fd_accdb_attach_child( db, f3 ).val!=f1.val; i++ ) FD_TEST( i<64UL );
  fd_wavestate_follow( db, f3, f2 );
  ulong name;
  uchar own;
  fd_accdb_names( db, f3, 1UL, &key, &name, &own );
  FD_TEST( name!=FD_ACCDB_NAME_NONE && !own );
  env_fini( &e );
}

/* A fill from the active fork keeps the index name only until
   WaveState commits a new version. */
static void
test_origin_name( void ) {
  env_t e;
  env_init( &e, 1UL );
  fd_accdb_t * db = e.joins[ 0 ];
  fd_accdb_fork_id_t f = fd_accdb_attach_child( db, e.root );
  fd_pubkey_t key;
  make_key( key.uc, 800UL );
  write_acct_ab( db, f, key.uc, 1UL, NULL, NULL, 0UL, 0 );
  fd_wavestate_follow( db, f, e.root );
  uint r = fd_wavestate_make( e.ws, key.uc, fd_wavestate_metrics( db ) );
  FD_TEST( fd_wavestate_fill( db, r ) && fd_wavestate_origin( e.ws, r )->own_cnt );
  ulong before, after;
  uchar own;
  fd_accdb_names( db, f, 1UL, &key, &before, &own );
  FD_TEST( own && !fd_wavestate_is_name( before ) );
  write_acct_ab( db, f, key.uc, 2UL, NULL, NULL, 0UL, 0 );
  fd_accdb_names( db, f, 1UL, &key, &after, &own );
  FD_TEST( own && fd_wavestate_is_name( after ) && after!=before );
  env_fini( &e );
}

static void
test_names_stay( void ) {
  env_t e;
  env_init( &e, 3UL );
  fd_accdb_t * db = e.joins[ 0 ];
  fd_wavestate_attach( e.joins[ 2 ], NULL );
  fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 11U, 0UL ) );
  static uchar buf[ 40000 ];
  uchar        owner[ 32 ];
  fd_pubkey_t  keys [ NAME_KEY_CNT ];
  make_key( owner, 3000UL );
  for( ulong i=0UL; i<NAME_KEY_CNT; i++ ) make_key( keys[ i ].uc, 3001UL+i );

  /* Records are swept from a table that is nearly full, and used again */
  for( ulong i=0UL; i<4096UL-NAME_KEY_CNT; i++ ) {
    uchar k[ 32 ]; make_key( k, 10000UL+i );
    fd_wavestate_make( e.ws, k, fd_wavestate_metrics( db ) );
  }

  static char const * const op_name[ 8 ] = { "fill", "fill", "fill", "store", "evict", "sweep", "background", "write" };
  ulong              did[ 8 ] = {0};
  ulong              blk      = 0UL;
  fd_accdb_fork_id_t parent   = e.root;
  for( ulong b=0UL; b<60UL; b++ ) {
    fd_accdb_fork_id_t fork = fd_accdb_attach_child( db, parent );
#   define NAME_WRITE( i ) do {                                                                 \
      ulong _r = fd_rng_ulong( rng );                                                           \
      ulong _l = ( _r&7UL )==0UL ? 0UL : ( _r&7UL )==1UL ? 40000UL : 1UL+( ( _r>>8 )%400UL );   \
      fill_pattern( buf, _l, _r>>32 );                                                          \
      if( ( _r>>3 )&3UL ) write_acct_ab( db, fork, keys[ (i) ].uc, 1UL+( _r>>40 ), owner, buf, _l, 0 ); \
      else                write_acct_ab( db, fork, keys[ (i) ].uc, 0UL,            owner, NULL, 0UL, 0 ); \
    } while(0)

    if( b&1UL ) {
      /* WaveState comes back to a fork that has versions of its own */
      fd_wavestate_follow( db, SENTINEL, SENTINEL );
      for( ulong k=0UL; k<6UL; k++ ) NAME_WRITE( fd_rng_ulong_roll( rng, NAME_KEY_CNT ) );
      name_set_t before[ 1 ];
      names_get( e.joins[ 1 ], fork, keys, before );
      fd_wavestate_follow( db, fork, parent );
      names_check( &e, fork, parent, keys, before, ULONG_MAX, "follow" );
    } else {
      fd_wavestate_follow( db, fork, parent );
    }

    for( ulong n=0UL; n<150UL; n++ ) {
      name_set_t had[ 1 ];
      names_get( e.joins[ 1 ], fork, keys, had );
      ulong i   = fd_rng_ulong_roll( rng, NAME_KEY_CNT );
      ulong op  = fd_rng_ulong_roll( rng, 8UL );
      ulong but = ULONG_MAX;
      switch( op ) {
      case 0: case 1: case 2: {
        uint r = fd_wavestate_make( e.ws, keys[ i ].uc, fd_wavestate_metrics( db ) );
        did[ 0 ] += (ulong)fd_wavestate_fill( db, r );
        break;
      }
      case 3: {
        fd_acct_addr_t k; memcpy( k.b, keys[ i ].uc, 32UL );
        fd_wavestate_store( db, fork, &k, 1UL );
        break;
      }
      case 4:
#if FD_HAS_RACESAN
        if( !( did[ 1 ]&15UL ) ) fd_accdb_debug_force_preevict( e.joins[ 2 ] );  /* sweeps all of the cache many times */
#endif
        did[ 1 ]++;
        break;
      case 5: {
        /* No block is open: all that nobody holds goes */
        fd_wavestate_block_open ( e.ws, blk&7UL );
        fd_wavestate_block_close( e.ws, blk&7UL );
        blk++;
        ulong was = fd_wavestate_metrics( db )->dropped;
        for( ulong k=0UL; k<12UL; k++ ) fd_wavestate_work( db );
        did[ 2 ] += fd_wavestate_metrics( db )->dropped-was;
        for( ulong k=fd_wavestate_metrics( db )->dropped-was; k; k-- ) {
          uchar x[ 32 ]; make_key( x, 100000UL+did[ 3 ]++ );
          fd_wavestate_make( e.ws, x, fd_wavestate_metrics( db ) );
        }
        break;
      }
      case 6: {
        int busy = 0;
        fd_accdb_background( e.joins[ 2 ], &busy );
        break;
      }
      default:
        NAME_WRITE( i );
        but = i;
        did[ 4 ]++;
      }
      names_check( &e, fork, parent, keys, had, but, op_name[ op ] );
    }

    name_set_t had[ 1 ];
    names_get( e.joins[ 1 ], fork, keys, had );
    fd_wavestate_settle( db, fork );
    names_check( &e, fork, parent, keys, had, ULONG_MAX, "settle" );
    if( b ) {
      fd_accdb_advance_root( db, parent );   /* tombstones on it go */
      for( ulong k=0UL; k<16UL && fd_accdb_requests_pending( db ); k++ ) { int busy = 0; fd_accdb_background( e.joins[ 2 ], &busy ); }
      names_check( &e, fork, parent, keys, had, ULONG_MAX, "root" );
    }
    parent = fork;
  }
# undef NAME_WRITE
  FD_TEST( did[ 0 ] && did[ 1 ] && did[ 2 ] && did[ 4 ] );
  fd_rng_delete( fd_rng_leave( rng ) );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_names_stay (%lu filled, %lu dropped, %lu written)", did[ 0 ], did[ 2 ], did[ 4 ] ));
}

/* An account whose version is only in WaveState, while its record is
   locked for longer than anybody wants to wait.  The index has the
   version before, and that one's name would let a result made from it
   pass. */

typedef struct {
  fd_accdb_t *       db;
  fd_accdb_fork_id_t f;
  fd_pubkey_t        key;
  ulong              name;
  int                done;
} name_wait_t;

static void *
name_wait_run( void * _w ) {
  name_wait_t * w = _w;
  uchar own;
  fd_accdb_names( w->db, w->f, 1UL, &w->key, &w->name, &own );
  FD_VOLATILE( w->done ) = 1;
  return NULL;
}

static void
test_names_wait_for_commit( void ) {
  env_t e;
  env_init( &e, 2UL );
  fd_accdb_t * db = e.joins[ 0 ];
  uchar owner[ 32 ], d[ 64 ] = {0};
  name_wait_t w[ 1 ] = {{ .db = e.joins[ 1 ] }};
  make_key( w->key.uc, 4000UL );
  make_key( owner,     4001UL );
  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
  write_acct_ab( db, f1, w->key.uc, 1UL, owner, d, 64UL, 0 );
  w->f = fd_accdb_attach_child( db, f1 );
  fd_wavestate_follow( db, w->f, f1 );
  ulong before, after;
  uchar own;
  fd_accdb_names( db, w->f, 1UL, &w->key, &before, &own );
  write_acct_ab( db, w->f, w->key.uc, 2UL, owner, d, 64UL, 0 );
  fd_accdb_names( db, w->f, 1UL, &w->key, &after, &own );
  FD_TEST( after!=before && own );

  fd_wavestate_rec_t * rec = fd_wavestate_rec( e.ws, fd_wavestate_find( e.ws, w->key.uc ) );
  FD_TEST( rec->flags & FD_WAVESTATE_REC_DIRTY );
  ulong v = rec->ver;
  FD_VOLATILE( rec->ver ) = v | FD_WAVESTATE_VER_LOCK;
  pthread_t t;
  FD_TEST( !pthread_create( &t, NULL, name_wait_run, w ) );
  usleep( 20000U );
  FD_TEST( !FD_VOLATILE_CONST( w->done ) );
  FD_VOLATILE( rec->ver ) = v;
  FD_TEST( !pthread_join( t, NULL ) );
  FD_TEST( w->name==after );
  fd_wavestate_settle( db, w->f );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_names_wait_for_commit" ));
}

/* A version of the block's own that WaveState did not see being written:
   nobody knows which chunks that commit changed, so all may have, also
   after the next commit. */

static void
test_dirty_chunks_unseen_commit( void ) {
  for( int mode=0; mode<3; mode++ ) {
    int fill    = mode==1;
    int settled = mode==2;
    env_t e;
    env_init( &e, 2UL );
    fd_accdb_t * db = e.joins[ 0 ];
    fd_pubkey_t  key;
    uchar        owner[ 32 ], d[ 128 ];
    make_key( key.uc, 4100UL );
    make_key( owner,  4101UL );
    fill_pattern( d, 128UL, 3UL );
    fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
    write_acct_ab( db, f1, key.uc, 5UL, owner, d, 128UL, 0 );
    fd_accdb_fork_id_t f2 = fd_accdb_attach_child( db, f1 );
    ulong seen, name, lam, len, dirty;
    int   exec;
    uchar own, got[ 32 ];
    fd_accdb_names( db, f2, 1UL, &key, &seen, &own );
    d[ 0 ] ^= 1U;
    write_acct_ab( db, f2, key.uc, 5UL, owner, d, 128UL, 0 );
    fd_wavestate_follow( db, f2, f1 );
    /* Commit through accdb with no current record at acquire.  Even
       this path cannot create a new baseline after settlement. */
    if( settled ) fd_wavestate_settle( db, f2 );
    if( fill ) {
      FD_TEST( fd_wavestate_fill( db, fd_wavestate_make( e.ws, key.uc, fd_wavestate_metrics( db ) ) )==1 );
      FD_TEST( fd_accdb_read_meta_tier( db, f2, key.uc, seen, &name, &lam, &exec, got, &len, &dirty )==1 );
      FD_TEST( name!=seen && dirty==~0UL );
    }
    d[ 100 ] ^= 1U;
    fd_wavestate_metrics_t * m = fd_wavestate_metrics( db );
    if( !fill ) {
      /* No record can be had when the account is acquired, but one can when
         it is committed */
      fd_wavestate_block_open( e.ws, 0UL );
      for( ulong i=0UL; !m->full; i++ ) { uchar x[ 32 ]; make_key( x, 20000UL+i ); fd_wavestate_make( e.ws, x, m ); }
    }
    uchar const * pk[ 1 ] = { key.uc };
    fd_acc_t      acc[ 1 ];
    fd_accdb_acquire( db, f2, 1UL, pk, (int[]){ 1 }, acc );
    fd_accdb_acc_own( acc );
    fd_memcpy( acc->data, d, 128UL );
    acc->commit = 1;
    if( !fill ) {
      FD_TEST( acc->_rec==FD_WAVESTATE_REC_NULL && acc->_overwrite );
      fd_wavestate_block_close( e.ws, 0UL );
      FD_TEST( fd_wavestate_work( e.joins[ 1 ] )==1 );
    }
    fd_accdb_release( db, 1UL, acc );
    if( settled ) FD_TEST( !fd_wavestate_dirty_cnt( e.ws ) && !e.ws->fine_cnt );
    FD_TEST( fd_wavestate_find( e.ws, key.uc )!=FD_WAVESTATE_REC_NULL );
    FD_TEST( fd_accdb_read_meta_tier( db, f2, key.uc, seen, &name, &lam, &exec, got, &len, &dirty )==1 );
    FD_TEST( name!=seen && dirty==~0UL );
    fd_wavestate_settle( db, f2 );
    env_fini( &e );
  }
  FD_LOG_NOTICE(( "pass: test_dirty_chunks_unseen_commit" ));
}

/* A block within the cost limits can write more accounts than fit in a
   list of 131072.  All that it can write have to fit. */

static void
test_dirty_list_holds_block( void ) {
  env_t e;
  env_init_sz( &e, 1UL, 1UL<<18, 1UL<<18, 0 );
  fd_accdb_t * db = e.joins[ 0 ];
  fd_accdb_fork_id_t f = fd_accdb_attach_child( db, e.root );
  fd_wavestate_follow( db, f, e.root );
  ulong const cnt = 140000UL;
  uchar key[ 32 ];
  for( ulong i=0UL; i<cnt; i++ ) {
    make_key( key, 20000UL+i );
    write_acct_ab( db, f, key, 1UL+i, NULL, NULL, 0UL, 0 );
  }
  FD_TEST( fd_wavestate_dirty_cnt( e.ws )==cnt );
  FD_TEST( FD_WAVESTATE_DIRTY_MAX>=FD_RUNTIME_MAX_ACC_WRITES_PER_SLOT );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_dirty_list_holds_block" ));
}

/* A block that writes more accounts than there are records.  Its delta
   has to be that of every account all the same: closed, closed and made
   again, written without a change, changed and changed back, resized,
   and some of them hashed early. */

#define OVER_KEY_CNT (6000UL)
#define OVER_SZ_MAX  (40000UL)

typedef struct {
  ulong lamports;
  ulong data_len;
  ulong tag;
  int   executable;
} over_state_t;

static void
over_write( fd_accdb_t *         db,
            fd_accdb_fork_id_t   fork_id,
            fd_pubkey_t const *  key,
            over_state_t const * s ) {
  static uchar buf[ OVER_SZ_MAX ];
  uchar owner[ 32 ];
  make_key( owner, 9000UL+s->tag );
  fill_pattern( buf, s->data_len, s->tag );
  write_acct_ab( db, fork_id, key->uc, s->lamports, owner, buf, s->data_len, s->executable );
}

static void
over_hash( fd_pubkey_t const *  key,
           over_state_t const * s,
           fd_lthash_value_t *  out ) {
  static uchar buf[ OVER_SZ_MAX ];
  uchar owner[ 32 ];
  make_key( owner, 9000UL+s->tag );
  fill_pattern( buf, s->data_len, s->tag );
  fd_hashes_account_lthash_simple( key->uc, owner, s->lamports, s->executable, buf, s->data_len, out );
}

/* Sparse writeback with a stored record, a released baseline, and
   records whose only change is in bytes, owner, or executable bit. */
static void
test_sparse_delta( void ) {
  env_t e;
  env_init( &e, 1UL );
  fd_accdb_t * db = e.joins[ 0 ];
  fd_accdb_fork_id_t parent = fd_accdb_attach_child( db, e.root );
  fd_acct_addr_t keys[ 6 ];
  uchar owner[ 32 ], data[ 1025 ];
  make_key( owner, 800UL );
  fill_pattern( data, sizeof(data), 7UL );
  fd_lthash_value_t ref[ 1 ], h[ 1 ], delta[ 1 ];
  fd_lthash_zero( ref );
  for( ulong i=0UL; i<6UL; i++ ) {
    make_key( keys[ i ].b, i );
    ulong len = i==5UL ? 1025UL : 1024UL;
    write_acct_ab( db, parent, keys[ i ].b, 42UL, owner, data, len, 0 );
    fd_hashes_account_lthash_simple( keys[ i ].b, owner, 42UL, 0, data, len, h );
    fd_lthash_sub( ref, h );
  }
  fd_accdb_fork_id_t child = fd_accdb_attach_child( db, parent );
  fd_wavestate_follow( db, child, parent );
  for( ulong i=0UL; i<128UL; i++ ) {
    uchar key[ 32 ]; make_key( key, 100UL+i );
    FD_TEST( fd_wavestate_make( e.ws, key, fd_wavestate_metrics( db ) )!=FD_WAVESTATE_REC_NULL );
  }
  for( ulong i=0UL; i<6UL; i++ ) {
    ulong len = i==5UL ? 1025UL : i==4UL ? 1023UL : 1024UL;
    int exec = i==3UL;
    make_key( owner, i==2UL ? 801UL : 800UL );
    fill_pattern( data, sizeof(data), 7UL );
    if( i==1UL || i==5UL ) data[ len-1UL ] ^= 1U;
    write_acct_ab( db, child, keys[ i ].b, 42UL, owner, data, len, exec );
    fd_hashes_account_lthash_simple( keys[ i ].b, owner, 42UL, exec, data, len, h );
    fd_lthash_add( ref, h );
  }
  FD_TEST( fd_wavestate_dirty_cnt( e.ws )==6UL );
  fd_wavestate_store( db, child, keys, 1UL );
  fd_wavestate_dirty_entry_release( db, fd_wavestate_dirty( e.ws )+1 );
  fd_wavestate_settle_delta( db, child, parent, delta );
  FD_TEST( fd_lthash_eq( delta, ref ) && !fd_wavestate_dirty_cnt( e.ws ) );
  env_fini( &e );
}

/* Blocks of three forks that take turns.  WaveState goes to each when it
   starts, and what the others write after that goes past it.  The delta
   of each has to be whole, and taking one must not touch the dirty list
   of the fork that has WaveState. */
static void
test_interrupted_delta( void ) {
# define TURN_KEY_CNT (400UL)
  env_t e;
  env_init( &e, 1UL );
  fd_accdb_t *             db = e.joins[ 0 ];
  fd_wavestate_metrics_t * m  = fd_wavestate_metrics( db );
  static fd_lthash_adder_t adder[ 1 ];
  FD_TEST( fd_lthash_adder_new( adder ) );
  static fd_pubkey_t  keys[ TURN_KEY_CNT ];
  static over_state_t pre [ TURN_KEY_CNT ];
  static over_state_t post[ 3 ][ TURN_KEY_CNT ];
  over_state_t const none = {0};

  fd_accdb_fork_id_t parent = fd_accdb_attach_child( db, e.root );
  for( ulong i=0UL; i<TURN_KEY_CNT; i++ ) {
    make_key( keys[ i ].uc, 70000UL+i );
    pre[ i ] = none;
    if( i%4UL ) {
      pre[ i ] = (over_state_t){ .lamports=1000UL+i, .data_len=i%100UL==1UL ? OVER_SZ_MAX : (i*53UL)%2000UL, .tag=i&7UL };
      over_write( db, parent, &keys[ i ], &pre[ i ] );
    }
    for( ulong f=0UL; f<3UL; f++ ) post[ f ][ i ] = pre[ i ];
  }

  /* Who writes in which turn; the first turn of each starts it.  0 is
     interrupted twice, 1 once, and 2 keeps WaveState. */
  static ulong const turn[ 9 ] = { 0UL, 1UL, 0UL, 1UL, 2UL, 0UL, 1UL, 2UL, 0UL };
  fd_accdb_fork_id_t fork[ 3 ];
  int                started[ 3 ] = {0};
  for( ulong t=0UL; t<9UL; t++ ) {
    ulong f = turn[ t ];
    if( !started[ f ] ) {
      started[ f ] = 1;
      fork[ f ] = fd_accdb_attach_child( db, parent );
      fd_wavestate_follow( db, fork[ f ], parent );
      fd_wavestate_fold_open( db, fork[ f ] );
      FD_TEST( !fd_wavestate_dirty_cnt( e.ws ) );
    }
    for( ulong i=t; i<TURN_KEY_CNT; i+=1UL+(t&3UL) ) {
      over_state_t s = { .lamports=5000UL+100UL*t+i, .data_len=(i*37UL+t)%3000UL, .tag=8UL+t };
      if( (i+t)%9UL==0UL ) s = none;
      if( (i+t)%9UL==1UL ) s = pre[ i ]; /* as it was */
      over_write( db, fork[ f ], &keys[ i ], &s );
      post[ f ][ i ] = s;
      if( !(i&15UL) ) fold_once( db, adder, 0L ); /* hashes for the fork that has WaveState */
    }
  }
  FD_TEST( m->fold_add );

  fd_lthash_value_t delta[ 1 ], ref[ 1 ], h[ 1 ];
  for( ulong f=0UL; f<3UL; f++ ) {
    ulong dirty = fd_wavestate_dirty_cnt( e.ws );
    FD_TEST( dirty && fd_wavestate_cur( e.ws ).fork==fork[ 2 ].val );
    fd_wavestate_settle_delta( db, fork[ f ], parent, delta );
    FD_TEST( fd_wavestate_dirty_cnt( e.ws )==( f==2UL ? 0UL : dirty ) );
    fd_lthash_zero( ref );
    for( ulong i=0UL; i<TURN_KEY_CNT; i++ ) {
      over_hash( &keys[ i ], &post[ f ][ i ], h ); fd_lthash_add( ref, h );
      over_hash( &keys[ i ], &pre [ i ],      h ); fd_lthash_sub( ref, h );
    }
    FD_TEST( fd_lthash_eq( delta, ref ) && !fd_lthash_is_zero( ref ) );
  }
  fd_lthash_adder_delete( adder );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_interrupted_delta" ));
# undef TURN_KEY_CNT
}

static void
test_table_full_delta( void ) {
  env_t e;
  env_init( &e, 1UL );
  fd_accdb_t *             db = e.joins[ 0 ];
  fd_wavestate_metrics_t * m  = fd_wavestate_metrics( db );
  static fd_lthash_adder_t adder[ 1 ];
  FD_TEST( fd_lthash_adder_new( adder ) );
  static fd_pubkey_t  keys[ OVER_KEY_CNT ];
  static over_state_t pre [ OVER_KEY_CNT ];
  static over_state_t post[ OVER_KEY_CNT ];
  over_state_t const none = {0};

  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
  for( ulong i=0UL; i<OVER_KEY_CNT; i++ ) {
    make_key( keys[ i ].uc, 30000UL+i );
    pre[ i ] = none;
    if( i%5UL ) {
      ulong len = i%500UL==1UL ? OVER_SZ_MAX : (ulong[]){ 0UL, 80UL, 165UL, 700UL }[ (i/7UL)&3UL ];
      pre[ i ] = (over_state_t){ .lamports=1000UL+i, .data_len=len, .tag=i&7UL, .executable=i%11UL==0UL };
      over_write( db, f1, &keys[ i ], &pre[ i ] );
    }
    post[ i ] = pre[ i ];
  }

  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( db, f1 );
  fd_wavestate_follow( db, f2, f1 );
  fd_wavestate_fold_open( db, f2 );
  for( ulong i=0UL; i<OVER_KEY_CNT; i++ ) {
    over_state_t other = { .lamports=5000UL+i, .data_len=(i*37UL)%900UL, .tag=8UL+(i&7UL), .executable=0 };
    switch( i%7UL ) {
    case 0UL: continue;
    case 1UL: post[ i ] = none; break;
    case 2UL: over_write( db, f2, &keys[ i ], &none ); post[ i ] = other; break;
    case 3UL: break;
    case 4UL: if( pre[ i ].lamports ) post[ i ].lamports++; else post[ i ] = other; break;
    case 5UL: post[ i ] = other; break;
    case 6UL: over_write( db, f2, &keys[ i ], &other ); break;
    }
    over_write( db, f2, &keys[ i ], &post[ i ] );
    if( !(i&15UL) ) fold_once( db, adder, 0L );
  }
  FD_TEST( m->full && m->fold_sub && m->fold_add );
  FD_TEST( fd_wavestate_dirty_cnt( e.ws )==ULONG_MAX );

  fd_lthash_value_t early[ 1 ], delta[ 1 ], ref[ 1 ], h[ 1 ];
  FD_TEST( fd_wavestate_fold_close( db, early ) );
  fd_wavestate_settle_delta( db, f2, f1, delta );
  fd_lthash_zero( ref );
  for( ulong i=0UL; i<OVER_KEY_CNT; i++ ) {
    over_hash( &keys[ i ], &post[ i ], h ); fd_lthash_add( ref, h );
    over_hash( &keys[ i ], &pre [ i ], h ); fd_lthash_sub( ref, h );
  }
  FD_TEST( fd_lthash_eq( delta, ref ) && !fd_lthash_is_zero( ref ) );

  /* The next block starts over */
  fd_accdb_fork_id_t f3 = fd_accdb_attach_child( db, f2 );
  fd_wavestate_follow( db, f3, f2 );
  FD_TEST( !fd_wavestate_dirty_cnt( e.ws ) );
  over_state_t last = { .lamports=7UL, .data_len=100UL, .tag=20UL };
  over_write( db, f3, &keys[ 1 ], &last );
  FD_TEST( fd_wavestate_dirty_cnt( e.ws )==1UL );
  fd_wavestate_settle_delta( db, f3, f2, delta );
  over_hash( &keys[ 1 ], &last,      ref );
  over_hash( &keys[ 1 ], &post[ 1 ], h   ); fd_lthash_sub( ref, h );
  FD_TEST( fd_lthash_eq( delta, ref ) );

  ulong full = m->full;
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_table_full_delta (table full %lu times)", full ));
}

/* ws_sweep only begins when half of the table was in use */

static void
sweep_begins( fd_wavestate_t * ws,
              fd_accdb_t *     db ) {
  for( ulong i=0UL; ws->rec_init<ws->rec_max/2UL; i++ ) {
    uchar x[ 32 ];
    make_key( x, 50000UL+i );
    FD_TEST( fd_wavestate_make( ws, x, fd_wavestate_metrics( db ) )!=FD_WAVESTATE_REC_NULL );
  }
}

/* sweep_all has db drop every record that ws_sweep may drop */

static void
sweep_all( fd_wavestate_t * ws,
           fd_accdb_t *     db ) {
  fd_wavestate_metrics_t * m = fd_wavestate_metrics( db );
  while( fd_wavestate_asked( ws )!=FD_WAVESTATE_REC_NULL );
  ulong dropped = m->dropped;
  for( ulong i=0UL; i<2UL*( ws->rec_max/256UL ); i++ ) fd_wavestate_work( db );
  FD_TEST( m->dropped>dropped );
}

/* Accounts that no interned transaction names: sysvars, vote accounts,
   and those from a lookup table that did not resolve when the block was
   parsed.  Records are swept while such an account is held.  What is
   read stays, and what is committed is there for the next reader and is
   once in the delta. */

static void
test_sweep_held( void ) {
  static ulong const lens[ 3 ] = { 0UL, 300UL, FD_WAVESTATE_STORE_MAX+8UL };
  static uchar       data[ FD_WAVESTATE_STORE_MAX+8UL ];
  for( ulong t=0UL; t<12UL; t++ ) {
    ulong len    = lens[ t%3UL ];
    int   commit = (t/3UL)&1UL;
    int   footer = t>=6UL; /* the block's transactions are done, and no other block is open */
    env_t e;
    env_init( &e, 2UL );
    fd_accdb_t * db = e.joins[ 0 ];
    fd_pubkey_t  key;
    uchar        owner[ 32 ];
    make_key( key.uc, 4200UL );
    make_key( owner,  4201UL );
    fill_pattern( data, len, 3UL );
    fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
    fd_wavestate_block_open( e.ws, 0UL );
    fd_wavestate_follow( db, f1, e.root );
    write_acct_ab( db, f1, key.uc, 5UL, owner, data, len, 0 );
    sweep_begins( e.ws, db );
    fd_wavestate_settle( db, f1 );
    fd_wavestate_block_open( e.ws, 1UL );
    fd_wavestate_block_open( e.ws, 2UL );
    fd_wavestate_block_close( e.ws, 0UL );
    fd_accdb_fork_id_t f2 = fd_accdb_attach_child( db, f1 );
    fd_wavestate_follow( db, f2, f1 );
    if( footer ) { fd_wavestate_block_close( e.ws, 1UL ); fd_wavestate_block_close( e.ws, 2UL ); }

    uchar const * pk[ 1 ] = { key.uc };
    fd_acc_t      acc[ 1 ];
    fd_accdb_acquire( db, f2, 1UL, pk, (int[]){ commit }, acc );
    FD_TEST( acc->lamports==5UL && acc->data_len==len );
    sweep_all( e.ws, e.joins[ 1 ] );
    if( acc->_rec!=FD_WAVESTATE_REC_NULL ) {
      FD_TEST( fd_wavestate_find( e.ws, key.uc )==acc->_rec );
      if( len ) FD_TEST( fd_wavestate_rec( e.ws, acc->_rec )->line==acc->_cidx );
    }
    if( commit ) { acc->lamports = 6UL; acc->commit = 1; }
    fd_accdb_release( db, 1UL, acc );
    FD_TEST( fd_wavestate_dirty_cnt( e.ws )==(ulong)commit );

    fd_acc_t ro = fd_accdb_read_one( e.joins[ 1 ], f2, key.uc );
    FD_TEST( ro.lamports==5UL+(ulong)commit && ro.data_len==len && ( !len || !memcmp( ro.data, data, len ) ) );
    fd_accdb_unread_one( e.joins[ 1 ], &ro );
    write_acct_ab( e.joins[ 1 ], f2, key.uc, 7UL, owner, data, len, 0 );
    FD_TEST( fd_wavestate_dirty_cnt( e.ws )==1UL );
    fd_wavestate_dirty_t const * d = fd_wavestate_dirty( e.ws );
    FD_TEST( d->base_lamports==5UL && fd_wavestate_rec( e.ws, d->rec )->lamports==7UL && !memcmp( fd_wavestate_rec( e.ws, d->rec )->key, key.uc, 32UL ) );
    fd_wavestate_settle( db, f2 );
    ro = fd_accdb_read_one( db, f2, key.uc );
    FD_TEST( ro.lamports==7UL );
    fd_accdb_unread_one( db, &ro );
    env_fini( &e );
  }
  FD_LOG_NOTICE(( "pass: test_sweep_held" ));
}

/* A tile takes a record from the ask queue and fills it only after it was
   swept.  The account that gets the record next is not taken for the one
   that had it. */

static void
test_sweep_then_fill( void ) {
  env_t e;
  env_init( &e, 1UL );
  fd_accdb_t *     db = e.joins[ 0 ];
  fd_wavestate_t * ws = e.ws;
  fd_pubkey_t      key, next;
  uchar            owner[ 32 ];
  make_key( key.uc,  4300UL );
  make_key( next.uc, 4301UL );
  make_key( owner,   4302UL );
  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
  write_acct_ab( db, f1, key.uc, 5UL, owner, NULL, 0UL, 0 );
  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( db, f1 );
  fd_wavestate_follow( db, f2, f1 );
  fd_wavestate_metrics_t * m = fd_wavestate_metrics( db );
  fd_wavestate_block_open( ws, 0UL );
  uint r = fd_wavestate_make( ws, key.uc, m );
  sweep_begins( ws, db );
  fd_wavestate_block_close( ws, 0UL );
  sweep_all( ws, db );
  FD_TEST( fd_wavestate_find( ws, key.uc )==FD_WAVESTATE_REC_NULL );
  fd_wavestate_fill( db, r );

  /* Until r is given out again */
  uint got = FD_WAVESTATE_REC_NULL;
  uchar x[ 32 ];
  for( ulong i=0UL; got!=r; i++ ) {
    make_key( x, 80000UL+i );
    got = fd_wavestate_make( ws, x, m );
    FD_TEST( got!=FD_WAVESTATE_REC_NULL );
  }
  fd_acc_t ro = fd_accdb_read_one( db, f2, x );
  FD_TEST( !ro.lamports );
  fd_accdb_unread_one( db, &ro );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_sweep_then_fill" ));
}

#if FD_HAS_RACESAN

/* Right after a reader has looked up key, its record is swept, given to
   another account and filled. */

typedef struct {
  env_t *            e;
  fd_accdb_fork_id_t f0;
  uint               r;    /* the record of key */
  fd_pubkey_t        next; /* who got it */
  int                done;
} reuse_t;

static void
reuse_cb( void * ctx,
          ulong  hash FD_PARAM_UNUSED ) {
  reuse_t * x = ctx;
  if( x->done ) return;
  x->done = 1;
  fd_accdb_t *             db = x->e->joins[ 1 ];
  fd_wavestate_t *         ws = x->e->ws;
  fd_wavestate_metrics_t * m  = fd_wavestate_metrics( db );
  sweep_all( ws, db );
  while( (uint)ws->free!=x->r ) {
    uchar k[ 32 ];
    make_key( k, 90000UL+m->made );
    FD_TEST( fd_wavestate_make( ws, k, m )!=FD_WAVESTATE_REC_NULL );
  }
  FD_TEST( fd_wavestate_make( ws, x->next.uc, m )==x->r );
  FD_TEST( fd_wavestate_fill( db, x->r )==1 );
  FD_TEST( fd_wavestate_rec( ws, x->r )->lamports==9UL );
}

static void
test_sweep_readers( void ) {
  for( ulong t=0UL; t<8UL; t++ ) {
    ulong len = ( t&1UL ) ? 128UL : 0UL;
    env_t e;
    env_init( &e, 2UL );
    fd_accdb_t *     db = e.joins[ 0 ];
    fd_wavestate_t * ws = e.ws;
    fd_pubkey_t      key;
    uchar            owner[ 32 ], d[ 128 ], d2[ 128 ];
    reuse_t          x = { .e=&e };
    make_key( key.uc,    4400UL );
    make_key( owner,     4401UL );
    make_key( x.next.uc, 4402UL );
    fill_pattern( d,  128UL, 3UL );
    fill_pattern( d2, 128UL, 4UL );
    fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
    write_acct_ab( db, f1, key.uc,    5UL, owner, d,  len, 0 );
    write_acct_ab( db, f1, x.next.uc, 9UL, owner, d2, len, 0 );
    fd_accdb_fork_id_t f2 = fd_accdb_attach_child( db, f1 );
    fd_wavestate_follow( db, f2, f1 );
    fd_wavestate_block_open( ws, 0UL );
    fd_wavestate_metrics_t * m = fd_wavestate_metrics( db );
    x.r = fd_wavestate_make( ws, key.uc, m );
    FD_TEST( fd_wavestate_fill( db, x.r )==1 );
    for( ulong i=0UL; ws->rec_init<ws->rec_max; i++ ) { uchar k[ 32 ]; make_key( k, 50000UL+i ); fd_wavestate_make( ws, k, m ); }
    fd_wavestate_block_open( ws, 1UL );
    fd_wavestate_block_close( ws, 0UL );

    ulong name, ref_name;
    uchar own;
    fd_accdb_names( db, f2, 1UL, &key, &ref_name, &own );

    ulong lam = 0UL, got_len = 0UL, dirty;
    int   exec, ok = 1;
    uchar got_owner[ 32 ], got[ 128 ];
    fd_racesan_t racesan[ 1 ];
    fd_racesan_new( racesan, &x );
    fd_racesan_inject( racesan, "wavestate_find:post", reuse_cb );
    FD_RACESAN_INJECT_BEGIN( racesan ) {
      switch( t/2UL ) {
      case 0UL: ok = fd_accdb_read_named( db, f2, key.uc, sizeof(got), &name, &lam, &exec, got_owner, got, &got_len ); break;
      case 1UL: ok = fd_accdb_read_meta_tier( db, f2, key.uc, ref_name, &name, &lam, &exec, got_owner, &got_len, &dirty ); break;
      case 2UL: fd_accdb_names( db, f2, 1UL, &key, &name, &own ); break;
      case 3UL: {
        static uchar cow[ 4096 ];
        fd_acc_t acc[ 1 ];
        ulong mask = fd_wavestate_stage_batch( db, f2, 1UL, &key, NULL, &name, &own, acc, cow, sizeof(cow) );
        FD_TEST( !mask );
        name = ref_name;
        break;
      }
      }
    }
    FD_RACESAN_INJECT_END;
    fd_racesan_delete( racesan );
    FD_TEST( x.done );
    FD_TEST( ok && name==ref_name );
    if( t<4UL ) FD_TEST( lam==5UL && got_len==len );
    if( t<2UL && len ) FD_TEST( !memcmp( got, d, len ) );
    env_fini( &e );
  }
  FD_LOG_NOTICE(( "pass: test_sweep_readers" ));
}

#endif

/* A record that was stored early is not dirty any more, but the block has
   not hashed its last state yet: it is not swept before the next block. */

static void
test_fold_sweep( void ) {
  env_t e;
  env_init( &e, 2UL );
  fd_accdb_t *             db = e.joins[ 0 ];
  fd_wavestate_metrics_t * m  = fd_wavestate_metrics( db );
  static fd_lthash_adder_t adder[ 1 ];
  FD_TEST( fd_lthash_adder_new( adder ) );
  fd_lthash_value_t delta[ 1 ], ref[ 1 ];
  fd_pubkey_t key;
  uchar owner[ 32 ], d0[ 165 ], d1[ 165 ], d2[ 165 ];
  make_key( key.uc, 4400UL ); make_key( owner, 4401UL );
  fill_pattern( d0, 165UL, 1UL ); fill_pattern( d1, 165UL, 2UL ); fill_pattern( d2, 165UL, 3UL );
  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
  write_acct_ab( db, f1, key.uc, 5UL, owner, d0, 165UL, 0 );
  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( db, f1 );
  fd_wavestate_block_open( e.ws, 0UL );
  fd_wavestate_follow( db, f2, f1 );
  fd_wavestate_fill( db, fd_wavestate_make( e.ws, key.uc, m ) );
  sweep_begins( e.ws, db );
  fd_wavestate_fold_open( db, f2 );
  write_acct_ab( db, f2, key.uc, 6UL, owner, d1, 165UL, 0 );
  uint r = fd_wavestate_find( e.ws, key.uc );
  FD_TEST( fold_once( db, adder, 0L )==-1 && !fold_once( db, adder, 0L ) && fold_once( db, adder, 0L )==1 );
  FD_TEST( !( fd_wavestate_rec( e.ws, r )->flags & FD_WAVESTATE_REC_DIRTY ) );
  fd_wavestate_block_close( e.ws, 0UL ); /* nothing but the step holds it now */
  sweep_all( e.ws, e.joins[ 1 ] );
  FD_TEST( fd_wavestate_find( e.ws, key.uc )==r );
  write_acct_ab( db, f2, key.uc, 7UL, owner, d2, 165UL, 0 );
  FD_TEST( fd_wavestate_find( e.ws, key.uc )==r && fd_wavestate_dirty_cnt( e.ws )==1UL );
  for( ulong i=0UL; i<2UL*( e.ws->rec_max/256UL ); i++ ) fd_wavestate_work( e.joins[ 1 ] );
  ulong left;
  fold_block_end( &e, f2, f1, delta, &left );
  fold_reference( &e, f2, f1, &key, 1UL, ref );
  FD_TEST( left==1UL && fd_lthash_eq( delta, ref ) );
  fold_expect( db, f2, key.uc, 7UL, d2, 165UL );
  fold_expect( db, f1, key.uc, 5UL, d0, 165UL );
  fd_wavestate_settle( db, f2 );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_fold_sweep" ));
}

/* Entries stored in batches by two joins, as execution tiles do at the
   end of a block, are what storing them one by one leaves: every version
   on its own fork, the parent as it was, no pin of a baseline left. */

static void
test_dirty_store( void ) {
  env_t e;
  env_init( &e, 2UL );
  fd_accdb_t *             db = e.joins[ 0 ];
  fd_wavestate_metrics_t * m  = fd_wavestate_metrics( db );
# define DS_CNT (150UL)
  static fd_pubkey_t keys[ DS_CNT ];
  uchar owner[ 32 ], d0[ 700 ], d1[ 700 ];
  make_key( owner, 7001UL );
  fill_pattern( d0, 700UL, 1UL ); fill_pattern( d1, 700UL, 2UL );
# define DS_LEN( i ) ( (i)%3UL==0UL ? 0UL : (i)%3UL==1UL ? 165UL : 700UL )

  fd_accdb_fork_id_t f1 = fd_accdb_attach_child( db, e.root );
  for( ulong i=0UL; i<DS_CNT; i++ ) {
    make_key( keys[ i ].uc, 7100UL+i );
    if( i%5UL ) write_acct_ab( db, f1, keys[ i ].uc, 100UL+i, owner, d0, DS_LEN( i ), 0 ); /* the others are new */
  }
  fd_accdb_fork_id_t f2 = fd_accdb_attach_child( db, f1 );
  fd_wavestate_follow( db, f2, f1 );
  for( ulong i=0UL; i<DS_CNT; i++ ) fd_wavestate_fill( db, fd_wavestate_make( e.ws, keys[ i ].uc, m ) );
  for( ulong i=0UL; i<DS_CNT; i++ ) {
    if( i%7UL==6UL ) write_acct_ab( db, f2, keys[ i ].uc, 0UL, owner, NULL, 0UL, 0 );
    else             write_acct_ab( db, f2, keys[ i ].uc, 900UL+i, owner, d1, DS_LEN( i ), 0 );
  }

  ulong n = fd_wavestate_dirty_cnt( e.ws );
  FD_TEST( n==DS_CNT );
  /* One entry was stored and released before */
  fd_wavestate_dirty_entry_flush  ( db, f2, fd_wavestate_dirty( e.ws )+3 );
  fd_wavestate_dirty_entry_release( db, fd_wavestate_dirty( e.ws )+3 );
  for( ulong lo=0UL; lo<n; lo+=FD_WAVESTATE_BATCH_MAX ) {
    ulong        hi = fd_ulong_min( lo+FD_WAVESTATE_BATCH_MAX, n );
    fd_accdb_t * j  = e.joins[ ( lo/FD_WAVESTATE_BATCH_MAX )&1UL ];
    ulong        idx[ FD_WAVESTATE_BATCH_MAX ];
    for( ulong k=lo; k<hi; k++ ) idx[ k-lo ] = hi-1UL-( k-lo );
    fd_wavestate_dirty_prefetch( j, lo, hi );
    fd_wavestate_dirty_store( j, f2, idx, hi-lo );
    FD_TEST( !FD_VOLATILE_CONST( e.ws->going[ ( lo/FD_WAVESTATE_BATCH_MAX )&1UL ].val ) ); /* has left the fork */
  }
  fd_wavestate_dirty_prefetch( db, n, n );

  /* Claims cover every entry once, for counts that end within one too */
  for( ulong cnt=1UL; cnt<=3UL*FD_WAVESTATE_CLAIM_CNT; cnt++ ) {
    fd_wavestate_dirty_claim_open( e.ws );
    ulong at = 0UL, lo, hi;
    while( fd_wavestate_dirty_claim( e.ws, cnt, &lo, &hi ) ) { FD_TEST( lo==at && hi>lo && hi-lo<=FD_WAVESTATE_CLAIM_CNT ); at = hi; }
    FD_TEST( at==cnt && !fd_wavestate_dirty_claim( e.ws, cnt, &lo, &hi ) );
  }
  for( ulong k=0UL; k<n; k++ ) {
    fd_wavestate_dirty_t const * d = fd_wavestate_dirty( e.ws )+k;
    FD_TEST( d->settled && !( fd_wavestate_rec( e.ws, d->rec )->flags & FD_WAVESTATE_REC_DIRTY ) );
  }
  ulong late = m->store_late;
  fd_wavestate_settle_released( db, f2 );
  FD_TEST( m->store_late==late && !fd_wavestate_dirty_cnt( e.ws ) && e.ws->write_through );

  for( ulong i=0UL; i<DS_CNT; i++ ) {
    ulong    len = DS_LEN( i );
    fd_acc_t a   = fd_accdb_read_one( db, f2, keys[ i ].uc );
    if( i%7UL==6UL ) FD_TEST( !a.lamports );
    else             FD_TEST( a.lamports==900UL+i && a.data_len==len && !memcmp( a.data, d1, len ) && !memcmp( a.owner, owner, 32UL ) );
    fd_accdb_unread_one( db, &a );
    a = fd_accdb_read_one( db, f1, keys[ i ].uc );
    if( i%5UL ) FD_TEST( a.lamports==100UL+i && a.data_len==len && !memcmp( a.data, d0, len ) );
    else        FD_TEST( !a.lamports );
    fd_accdb_unread_one( db, &a );
  }
  ulong pins = 0UL;
  ulong own  = 0UL;
  for( ulong c=0UL; c<FD_ACCDB_CACHE_CLASS_CNT; c++ ) pins += FD_VOLATILE_CONST( e.ws->pin[ c ].val );
  for( ulong i=0UL; i<DS_CNT; i++ ) own += fd_wavestate_rec( e.ws, fd_wavestate_find( e.ws, keys[ i ].uc ) )->line!=FD_WAVESTATE_REC_NOLINE;
  FD_TEST( pins==own ); /* the records' own */

  /* A footer changes both a transaction account and one first
     touched here.  A second join sees the stores immediately.  The
     next block must subtract the footer version, not the pre-footer
     version or the previous block's baseline. */
  fd_pubkey_t fresh;
  make_key( fresh.uc, 7501UL );
  write_acct_ab( db, f2, fresh.uc, 8UL, owner, d0, 700UL, 0 );
  write_acct_ab( db, f2, fresh.uc, 9UL, owner, d1, 700UL, 0 );
  write_acct_ab( db, f2, keys[2].uc, 10UL, owner, d0, 700UL, 0 );
  FD_TEST( !fd_wavestate_dirty_cnt( e.ws ) );
  fold_expect( e.joins[1], f2, fresh.uc, 9UL, d1, 700UL );
  fold_expect( e.joins[1], f2, keys[2].uc, 10UL, d0, 700UL );
  fd_accdb_fork_id_t f3 = fd_accdb_attach_child( db, f2 );
  fd_wavestate_follow( db, f3, f2 );
  FD_TEST( !e.ws->write_through );
  write_acct_ab( db, f3, fresh.uc, 11UL, owner, d0, 700UL, 0 );
  FD_TEST( fd_wavestate_dirty_cnt( e.ws )==1UL );
  fd_wavestate_dirty_t const * first = fd_wavestate_dirty( e.ws );
  FD_TEST( first->base_lamports==9UL && first->base_data_len==700UL );
  FD_TEST( first->base_line!=FD_WAVESTATE_REC_NOLINE );
  FD_TEST( !memcmp( fd_wavestate_line_data( db, first->base_line ), d1, 700UL ) );
  fd_wavestate_settle( db, f3 );
# undef DS_LEN
# undef DS_CNT
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_dirty_store" ));
}

/* fine_write writes the account once on fork f: what picks a small store
   or several, all of it, only the balance, a store without a word about
   where, or another size. */

static void
fine_write( fd_accdb_t *       db,
            fd_accdb_fork_id_t f,
            uchar const *      key,
            ulong              len,
            uint               what,
            fd_rng_t *         rng ) {
  uchar const *    pks[ 1 ] = { key };
  int              wr [ 1 ] = { 1 };
  fd_accdb_found_t fnd[ 1 ];
  fd_acc_t         acc[ 1 ];
  fd_accdb_find( db, f, 1UL, pks, fnd );
  fd_accdb_acquire_ab( db, f, 1UL, pks, wr, fnd, acc, 0UL, NULL, NULL, NULL );
  acc->lamports++;
  if( what==0U ) {
    fd_accdb_acc_own( acc );
    for( ulong i=0UL; i<acc->data_len; i+=5000UL ) acc->data[ i ]++;
  } else if( what==1U ) {        /* another size, or back to the first */
    fd_accdb_acc_own( acc );
    ulong was = acc->data_len;
    acc->data_len = was==len ? len-1000UL : len;
    if( acc->data_len>was ) memset( acc->data+was, 0x3c, acc->data_len-was );
  } else if( what>3U ) {         /* 2 and 3 change the balance alone */
    for( ulong n=1UL+fd_rng_ulong_roll( rng, 3UL ); n; n-- ) {
      ulong at = fd_rng_ulong_roll( rng, acc->data_len );
      ulong sz = fd_ulong_min( 1UL+fd_rng_ulong_roll( rng, 64UL ), acc->data_len-at );
      fd_accdb_acc_own_range( acc, at, sz );
      for( ulong i=0UL; i<sz; i++ ) acc->data[ at+i ]++;
    }
  }
  acc->commit = 1;
  fd_accdb_release_ab( db, 1UL, acc, 0UL, NULL );
}

/* The marks of a block's large accounts (fd_wavestate_fine) cover every
   byte in which the block's version differs from its parent's, and the
   name kept beside them is that of the parent's version.  The hash of
   the block rests on both. */

static void
test_fine_marks( void ) {
  static ulong const lens[ 4 ] = { 32768UL, 40003UL, 131073UL, 516UL<<10 };
  env_t e;
  env_init( &e, 2UL );
  fd_accdb_t * db = e.joins[ 0 ];
  fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 23U, 0UL ) );
  uchar keys[ 4 ][ 32 ], owner[ 32 ];
  uchar * buf = malloc( 516UL<<10 );
  FD_TEST( buf );
  make_key( owner, 8800UL );
  fd_accdb_fork_id_t parent = fd_accdb_attach_child( db, e.root );
  for( ulong i=0UL; i<4UL; i++ ) {
    make_key( keys[ i ], 8801UL+i );
    fill_pattern( buf, lens[ i ], i );
    write_acct_ab( db, parent, keys[ i ], 100UL, owner, buf, lens[ i ], 0 );
  }
  ulong marked = 0UL, narrow = 0UL, named = 0UL;
  for( ulong block=0UL; block<50UL; block++ ) {
    fd_accdb_fork_id_t f = fd_accdb_attach_child( db, parent );
    fd_wavestate_follow( db, f, parent );
    ulong writes[ 4 ];
    uint  line  [ 4 ];
    ulong seq   [ 4 ];  /* the parent's version, right before the first write: later its line may hold something else */
    for( ulong i=0UL; i<4UL; i++ ) {
      if( fd_rng_uint_roll( rng, 2U ) ) fd_wavestate_fill( db, fd_wavestate_make( e.ws, keys[ i ], fd_wavestate_metrics( db ) ) );
      writes[ i ] = fd_rng_ulong_roll( rng, 5UL );
      fd_acc_t ro = fd_accdb_read_one( db, parent, keys[ i ] );
      FD_TEST( fd_accdb_acc_version( db, &ro, &line[ i ], &seq[ i ] ) );
      fd_accdb_unread_one( db, &ro );
      for( ulong w=0UL; w<writes[ i ]; w++ ) {
        fine_write( e.joins[ fd_rng_ulong_roll( rng, 2UL ) ], f, keys[ i ], lens[ i ], fd_rng_uint_roll( rng, 24U ), rng );
      }
    }
    for( ulong k=0UL; k<fd_wavestate_dirty_cnt( e.ws ); k++ ) {
      fd_wavestate_rec_t const * rec = fd_wavestate_rec( e.ws, fd_wavestate_dirty( e.ws )[ k ].rec );
      ushort                     fi  = fd_wavestate_fine_idx( e.ws )[ k ];
      ulong                      i   = 0UL;
      while( i<4UL && memcmp( rec->key, keys[ i ], 32UL ) ) i++;
      FD_TEST( i<4UL && writes[ i ] );
      if( fi==FD_WAVESTATE_FINE_NONE ) continue;
      fd_wavestate_fine_t const * m  = fd_wavestate_fine( e.ws )+fi;
      fd_acc_t                    was = fd_accdb_read_one( db, parent, keys[ i ] );
      if( m->pre_line!=FD_ACCDB_ACC_VERSION_LINE_NULL ) {
        FD_TEST( m->pre_line==line[ i ] && m->pre_seq==seq[ i ] );
        named++;
      }
      ulong was_len = was.data_len;
      FD_TEST( was_len<=516UL<<10 );
      memcpy( buf, was.data, was_len );
      fd_accdb_unread_one( db, &was );
      fd_acc_t is = fd_accdb_read_one( db, f, keys[ i ] );
      if( m->dirty_shift ) {
        FD_TEST( is.data_len==was_len );
        marked++;
        ulong set = 0UL;
        for( ulong w=0UL; w<4UL; w++ ) set += (ulong)fd_ulong_popcnt( m->dirty[ w ] );
        narrow += ( set<<m->dirty_shift )*2UL<was_len;
        for( ulong b=0UL; b<was_len; b++ ) {
          ulong c = b>>m->dirty_shift;
          if( FD_UNLIKELY( is.data[ b ]!=buf[ b ] ) ) FD_TEST( c<256UL && ( ( m->dirty[ c>>6 ]>>( c&63UL ) )&1UL ) );
        }
      }
      fd_accdb_unread_one( db, &is );
      fd_wavestate_dirty_entry_release( db, fd_wavestate_dirty( e.ws )+k );
    }
    fd_wavestate_settle( db, f );
    /* Also cover direct accdb writes above WaveState's store limit.
       The next iteration checks the very version we leave here. */
    fine_write( db, f, keys[1], lens[1], 0U, rng );
    FD_TEST( !fd_wavestate_dirty_cnt( e.ws ) && !e.ws->fine_cnt );
    parent = f;
  }
  FD_TEST( marked>40UL && narrow>20UL && named>40UL );
  free( buf );
  env_fini( &e );
  FD_LOG_NOTICE(( "pass: test_fine_marks (%lu with marks, %lu of them few, %lu named)", marked, narrow, named ));
}

/* fd_wavestate_diff_chunks against a byte by byte look, for every length
   up to 1100 and some larger ones, at odd addresses, and with bytes that
   differ just outside. */

static void
test_diff_chunks( void ) {
  static uchar mem[ 2 ][ 40000 ];
  fd_rng_t _rng[1]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 7U, 0UL ) );
  ulong hits = 0UL;
  for( ulong t=0UL; t<60000UL; t++ ) {
    ulong len = t<1101UL ? t : t%16UL ? fd_rng_ulong_roll( rng, 1100UL ) : fd_rng_ulong_roll( rng, 33000UL );
    uchar * a = mem[ 0 ]+64UL+fd_rng_ulong_roll( rng, 64UL );
    uchar * b = mem[ 1 ]+64UL+fd_rng_ulong_roll( rng, 64UL );
    for( ulong i=0UL; i<len; i++ ) a[ i ] = b[ i ] = (uchar)( i*7UL+t );
    a[ -1L ] = 1; b[ -1L ] = 2; a[ len ] = 3; b[ len ] = 4;
    ulong cnt = fd_rng_ulong_roll( rng, 6UL );
    if( FD_UNLIKELY( t%97UL==5UL ) ) cnt = len;
    for( ulong k=0UL; k<cnt && len; k++ ) a[ fd_rng_ulong_roll( rng, len ) ] ^= (uchar)( 1U<<fd_rng_ulong_roll( rng, 8UL ) );
    if( len && t%5UL==0UL ) a[ len-1UL ] ^= (uchar)0x80;
    uint  shift = fd_wavestate_chunk_shift( len );
    ulong want  = 0UL;
    for( ulong i=0UL; i<len; i++ ) if( a[ i ]!=b[ i ] ) want |= 1UL<<fd_ulong_min( i>>shift, 63UL );
    FD_TEST( fd_wavestate_diff_chunks( a, b, len )==want );
    hits += (ulong)!!want;
  }
  FD_TEST( hits>40000UL );
  fd_rng_delete( fd_rng_leave( rng ) );
}

int
main( int argc, char ** argv ) {
  fd_boot( &argc, &argv );
  test_diff_chunks();
  test_name_wrap();
  test_dirty_in_place();
  test_in_place_reader();
  test_index_and_blocks();
  test_zero_flush_names_and_read_named();
  test_replace_data();
  test_staged_write();
  test_past();
  test_zero_copy_stage_batch_and_cow();
  test_active_spans();
  test_mixed_destinations();
  test_active_stage_capacity();
  test_mixed_hazards();
  test_empty_parent();
  test_parent_read_and_follow();
  test_pin_limit();
  test_block_delta_dirty_list();
  test_linear_chain_and_fork_switch();
  test_follow_after_settlement( 0 );
  test_follow_after_settlement( 1 );
  test_concurrent_stress();
  test_dirty_store();
  test_fine_marks();
  test_fold_steps();
  test_fold_concurrent();
  test_dirty_chunks_and_read_meta_tier();
  test_cold_prefetch_and_hot_survival();
  test_guard_stamps();
  test_guard_stamps_race();
  test_origin_name();
  test_name_rooted();
  test_names_stay();
  test_names_wait_for_commit();
  test_dirty_chunks_unseen_commit();
  test_dirty_list_holds_block();
  test_sparse_delta();
  test_table_full_delta();
  test_interrupted_delta();
  test_sweep_held();
  test_sweep_then_fill();
  test_fold_sweep();
#if FD_HAS_RACESAN
  test_sweep_readers();
#endif
  FD_LOG_NOTICE(( "pass: all wavestate tests" ));
  fd_halt();
  return 0;
}
