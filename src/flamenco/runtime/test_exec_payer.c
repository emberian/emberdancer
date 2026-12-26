/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* A made-up run asks about and changes a balance.  For every balance in
   the room it must go the same way, and what is left must differ by as
   much; and the balances next to the room must make it go another way
   (or the room would be smaller than it could be). */

#include "fd_borrowed_account.h"
#include "context/fd_exec_instr_ctx.h"
#include "../vm/fd_vm.h"

#define STEP_MAX (12UL)

struct step { int kind; ulong x; };

/* Returns a digest of all answers; *left is the balance at the end */
static ulong
run( struct step const * step,
     ulong               cnt,
     fd_acc_t *          acc,
     ulong *             left ) {
  fd_borrowed_account_t b[ 1 ] = {{ .acc = acc }};
  ulong h = 1UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    ulong x   = step[ i ].x;
    int   yes = 0;
    switch( step[ i ].kind ) {
    case 0: yes = fd_borrowed_account_has_lamports( b, x ); break;
    case 1: /* as fd_borrowed_account_checked_sub_lamports */
      fd_exec_payer_ask( acc, acc->lamports, x );
      yes = acc->lamports>=x;
      if( yes ) acc->lamports -= x;
      break;
    default: /* as fd_borrowed_account_checked_add_lamports */
      if( x ) fd_exec_payer_ask( acc, acc->lamports, 0UL-x );
      yes = acc->lamports+x>=x;
      if( yes ) acc->lamports += x;
      break;
    }
    h = 2UL*h+(ulong)yes;
  }
  *left = acc->lamports;
  return h;
}

/* The same for a u64 at any byte offset of an account's data.  Returns a
   digest of the answers. */
static ulong
run_data( struct step const * step,
          ulong               cnt,
          fd_acc_t *          acc,
          ulong               off ) {
  ulong h = 1UL;
  for( ulong i=0UL; i<cnt; i++ ) {
    ulong x   = step[ i ].x;
    ulong now = FD_LOAD( ulong, acc->data+off );
    int   yes;
    if( step[ i ].kind<2 ) {
      fd_exec_payer_data_ask( acc, off, x );
      yes = now>=x;
      if( yes && step[ i ].kind ) fd_exec_payer_data_store( acc, off, now-x );
    } else {
      fd_exec_payer_data_ask( acc, off, x ? 0UL-x : 0UL );
      yes = now+x>=x;
      if( yes ) fd_exec_payer_data_store( acc, off, now+x );
    }
    h = 2UL*h+(ulong)yes;
  }
  return h;
}

/* Whether data is prior but for the word at off */
static int
rest_same( uchar const * data,
           uchar const * prior,
           ulong         sz,
           ulong         off ) {
  return !memcmp( data, prior, off ) && !memcmp( data+off+8UL, prior+off+8UL, sz-off-8UL );
}

static void
data_acc_init( fd_acc_t *    acc,
               uchar *       data,
               uchar const * prior,
               ulong         sz ) {
  memset( acc, 0, sizeof(fd_acc_t) );
  acc->lamports   = acc->prior_lamports = 1000000UL;
  acc->data_len   = sz;
  acc->prior_data_len = sz;
  acc->data       = data;
  acc->prior_data = (uchar *)prior;
}

static void
test_track_map( void ) {
  static fd_exec_payer_t p[ 1 ];
  static fd_acc_t        acc[ FD_EXEC_PAYER_TRACK_MAX+1UL ];
  fd_acc_t *             ptr[ FD_EXEC_PAYER_TRACK_MAX ];
  uchar                  data[ 1024 ] = {0};
  ulong const n = FD_EXEC_PAYER_TRACK_MAX;
  for( ulong i=0UL; i<n; i++ ) {
    data_acc_init( &acc[ i ], data, data, i==64UL ? sizeof(data) : 256UL );
    ptr[ i ] = &acc[ i ];
  }
  ptr[ 2 ] = NULL;
  ptr[ n-1UL ] = ptr[ 64 ];
  fd_exec_payer_begin( p, 0 );
  fd_exec_payer_track_init( p, n, ptr );
  for( ulong i=0UL; i<n-1UL; i++ ) {
    FD_TEST( fd_exec_payer_track_find( p, ptr[ i ] )==( ptr[ i ] ? &p->track[ i ] : NULL ) );
  }
  FD_TEST( fd_exec_payer_track_idx( p, &acc[ n ] )==ULONG_MAX );
  FD_TEST( !fd_exec_payer_data_is_lazy( p, &acc[ n ] ) );
  FD_TEST( fd_exec_payer_data_lazy_len( p, &acc[ n ], 19U )==19U );

  /* Alternate accounts at identical offsets, including room 15. */
  for( ulong e=0UL; e<16UL; e++ ) {
    ulong ti = ( e&1UL ) ? 64UL : 0UL;
    FD_TEST( fd_exec_payer_data_room( ptr[ ti ], ( e>>1 )*8UL )==&p->data_room[ e ] );
  }
  FD_TEST( p->room_bits[ 0 ]==0x5555U && p->room_bits[ 64 ]==0xAAAAU && !p->room_bits[ n-1UL ] );
  FD_TEST( !fd_exec_payer_data_room( ptr[ 1 ], 0UL ) );
  FD_TEST( fd_exec_payer_data_room( ptr[ n-1UL ], 56UL )==&p->data_room[ 15 ] );

  fd_exec_payer_data_lazy_load( p, ptr[ 0 ], 0UL, 5UL );
  FD_TEST( fd_exec_payer_data_lazy_len( p, ptr[ 0 ], 256U )==8U );
  FD_TEST( p->data_room[ 0 ].seen && !p->data_room[ 1 ].seen && !p->data_room[ 2 ].seen );
  fd_exec_payer_data_lazy_load( p, ptr[ 64 ], 63UL, 2UL );
  FD_TEST( p->track[ 64 ].open_chunks==( 3UL<<3 ) && p->data_room[ 15 ].seen && !p->data_room[ 14 ].seen );
  FD_TEST( !fd_exec_payer_data_lazy_len( p, ptr[ 64 ], 1024U ) );
  fd_exec_payer_data_lazy_load( p, ptr[ 64 ], 0UL, 48UL );
  FD_TEST( fd_exec_payer_data_lazy_len( p, ptr[ 64 ], 1024U )==80U );
  fd_exec_payer_data_lazy_load( p, ptr[ 0 ], 255UL, 1UL );
  FD_TEST( !fd_exec_payer_data_is_lazy( p, ptr[ 0 ] ) && fd_exec_payer_data_is_lazy( p, ptr[ 64 ] ) );
  for( ulong c=5UL; c<16UL; c++ ) fd_exec_payer_data_lazy_load( p, ptr[ 64 ], c<<4, 1UL );
  FD_TEST( p->track[ 64 ].lazy_steps==FD_EXEC_PAYER_CHUNK_STEP_MAX && p->track[ 64 ].lazy_opened );

  /* A VM can see both 0 and 64, and the same account twice. */
  static fd_vm_t vm[ 1 ];
  fd_instr_info_t instr[ 1 ] = {{ .acct_cnt = 3U }};
  fd_exec_instr_ctx_t ctx[ 1 ] = {{ .instr = instr }};
  fd_vm_acc_region_meta_t meta[ 3 ] = {
    { .region_idx = 0U, .acc = ptr[ 0 ] },
    { .region_idx = 2U, .acc = ptr[ 64 ] },
    { .region_idx = 4U, .acc = ptr[ n-1UL ] }
  };
  fd_vm_input_region_t reg[ 6 ] = {
    [1] = { .acc_region_meta_idx = 0U },
    [3] = { .acc_region_meta_idx = 1U, .is_writable = 1U },
    [5] = { .acc_region_meta_idx = 2U }
  };
  vm->instr_ctx             = ctx;
  vm->acc_region_metas      = meta;
  vm->input_mem_regions     = reg;
  vm->input_mem_regions_cnt = 6U;
  fd_exec_payer_track_init( p, n, ptr );
  FD_TEST( !p->data_room_cnt && !p->room_bits[ 0 ] && !p->room_bits[ 64 ] );
  fd_exec_payer_vm_enter( p, vm );
  FD_TEST( p->vm[ 0 ].data_cnt==2U && p->vm[ 0 ].data_track[ 0 ]==0U && p->vm[ 0 ].data_track[ 1 ]==64U );
  FD_TEST( !p->track[ 0 ].read_hi && p->track[ 64 ].read_hi==ULONG_MAX );
  fd_exec_payer_vm_leave( p );
  fd_exec_payer_track_init( p, 0UL, NULL );
  FD_TEST( !fd_exec_payer_track_find( p, ptr[ 64 ] ) );
  fd_exec_payer_track_init( p, 1UL, ptr );
  FD_TEST( !fd_exec_payer_track_find( p, ptr[ 64 ] ) && fd_exec_payer_track_find( p, ptr[ 0 ] )==p->track );
  fd_exec_payer_end();
}

static void
test_data_rooms( fd_rng_t * rng ) {
  ulong moved = 0UL, edges = 0UL;
  uchar prior[ 256 ], data[ 256 ];
  fd_acc_t        acc[ 1 ];
  fd_acc_t *      accs[ 1 ] = { acc };
  static fd_exec_payer_t p[ 1 ];
  for( ulong iter=0UL; iter<200000UL; iter++ ) {
    int   wide  = !( iter&7UL );
    ulong sz    = 8UL+fd_rng_ulong_roll( rng, sizeof(data)-7UL );
    ulong off   = fd_rng_ulong_roll( rng, sz-7UL );
    ulong start = wide ? fd_rng_ulong( rng ) : fd_rng_ulong_roll( rng, 1000UL );
    ulong cnt   = fd_rng_ulong_roll( rng, STEP_MAX+1UL );
    struct step step[ STEP_MAX ];
    for( ulong i=0UL; i<cnt; i++ ) {
      step[ i ].kind = (int)fd_rng_uint_roll( rng, 3U );
      step[ i ].x    = wide ? fd_rng_ulong( rng )>>fd_rng_uint_roll( rng, 64U ) : fd_rng_ulong_roll( rng, 600UL );
    }
    for( ulong i=0UL; i<sz; i++ ) prior[ i ] = fd_rng_uchar( rng );
    FD_STORE( ulong, prior+off, start );
    memcpy( data, prior, sz );
    data_acc_init( acc, data, prior, sz );
    fd_exec_payer_begin_mask( p, 0U );
    fd_exec_payer_track_init( p, 1UL, accs );
    fd_exec_payer_data_ask( acc, off, 0UL );
    fd_exec_payer_data_read_rest( acc );
    ulong h = run_data( step, cnt, acc, off );
    fd_exec_payer_end();
    FD_TEST( p->data_room_cnt==1UL );
    fd_exec_payer_data_room_t const * r = &p->data_room[ 0 ];
    ulong left = FD_LOAD( ulong, data+off );
    FD_TEST( !r->seen && r->start==start && r->left==left && r->least<=start && start<=r->most );
    FD_TEST( rest_same( data, prior, sz, off ) && acc->data_len==sz && acc->lamports==1000000UL );

    for( ulong k=0UL; k<4UL; k++ ) {
      ulong span = r->most-r->least;
      ulong s2   = k==0UL ? r->least : k==1UL ? r->most : r->least+( span==ULONG_MAX ? fd_rng_ulong( rng ) : fd_rng_ulong_roll( rng, span+1UL ) );
      FD_STORE( ulong, data+off, s2 );
      FD_TEST( run_data( step, cnt, acc, off )==h );
      FD_TEST( FD_LOAD( ulong, data+off )==trjitt_early_balance( start, left, s2 ) );
      FD_TEST( rest_same( data, prior, sz, off ) );
      moved += s2!=start;
    }
    for( ulong k=0UL; k<2UL; k++ ) {
      if( k ? r->most==ULONG_MAX : !r->least ) continue;
      FD_STORE( ulong, data+off, k ? r->most+1UL : r->least-1UL );
      FD_TEST( run_data( step, cnt, acc, off )!=h );
      edges++;
    }

    /* The mask leaves out these eight bytes and no others */
    ulong seen[ 32 ] = {0}, now[ 32 ] = {0}, mask[ 32 ] = {0};
    ulong words = ( sz+7UL )/8UL;
    memcpy( seen, prior, sz );
    memcpy( now,  prior, sz );
    for( ulong w=0UL; w<words; w++ ) mask[ w ] = trjitt_early_window_mask( off, w );
    ulong at = fd_rng_ulong_roll( rng, sz );
    ((uchar *)now)[ at ] ^= (uchar)( 1U<<fd_rng_uint_roll( rng, 8U ) );
    FD_TEST( trjitt_early_differ_rest( seen, now, mask, words, 0UL )==( at-off<8UL ? ULONG_MAX : at/8UL ) );
  }
  FD_TEST( moved>100000UL && edges>100000UL );

  /* What takes a room away, or lets there be none */
  for( int how=0; how<9; how++ ) {
    for( ulong i=0UL; i<256UL; i++ ) prior[ i ] = (uchar)i;
    memcpy( data, prior, 256UL );
    data_acc_init( acc, data, prior, 256UL );
    fd_exec_payer_begin_mask( p, 0U );
    fd_exec_payer_track_init( p, 1UL, accs );
    if( how==0 ) fd_exec_payer_data_read_range( p, acc, 43UL, 1UL ); /* its last byte, before */
    if( how==1 ) fd_exec_payer_data_read_range( p, acc, 44UL, 9UL ); /* what follows */
    fd_exec_payer_data_ask( acc, 36UL, 5UL );
    if( how==2 ) fd_exec_payer_data_read_range( p, acc, 0UL, 37UL );
    if( how==3 ) fd_exec_payer_data_read_range( p, acc, 0UL, 36UL );
    if( how==4 ) fd_exec_payer_data_read_all( acc );
    if( how==5 ) fd_exec_payer_data_lazy_open( p, acc );
    if( how==6 ) fd_exec_payer_track_saw( p, 0UL, 0UL, ULONG_MAX ); /* a program that may write */
    if( how==7 ) fd_exec_payer_data_ask( acc, 40UL, 1UL ); /* half of it is in another word */
    if( how==8 ) fd_exec_payer_data_ask( acc, 44UL, 1UL ); /* a neighbour */
    fd_exec_payer_data_ask( acc, 36UL, 9UL );
    fd_exec_payer_end();
    if( how==0 ) { FD_TEST( !p->data_room_cnt ); continue; }
    fd_exec_payer_data_room_t const * r = &p->data_room[ 0 ];
    int keeps = how==1 || how==3 || how==8;
    FD_TEST( p->data_room_cnt==( how==8 ? 2UL : 1UL ) && r->off==36U && r->seen==( keeps ? 0U : 1U ) );
    if( keeps ) FD_TEST( r->least==9UL && r->most==ULONG_MAX );
    else        FD_TEST( r->least==r->start && r->most==r->start );
  }
  FD_LOG_NOTICE(( "%lu other values of words in the data, %lu next to the room", moved, edges ));
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  fd_rng_t _rng[ 1 ]; fd_rng_t * rng = fd_rng_join( fd_rng_new( _rng, 0U, 0UL ) );

  ulong moved = 0UL, edges = 0UL;
  for( ulong iter=0UL; iter<1000000UL; iter++ ) {
    int   wide  = !( iter&7UL );
    ulong start = wide ? fd_rng_ulong( rng ) : fd_rng_ulong_roll( rng, 1000UL );
    ulong cnt   = fd_rng_ulong_roll( rng, STEP_MAX+1UL );
    struct step step[ STEP_MAX ];
    for( ulong i=0UL; i<cnt; i++ ) {
      step[ i ].kind = (int)fd_rng_uint_roll( rng, 3U );
      step[ i ].x    = wide ? fd_rng_ulong( rng )>>fd_rng_uint_roll( rng, 64U ) : fd_rng_ulong_roll( rng, 600UL );
    }

    fd_acc_t        acc[ 1 ] = {0};
    fd_exec_payer_t p  [ 1 ];
    ulong           left;
    acc->lamports = start;
    fd_exec_payer_begin( p, 0 );
    fd_exec_payer_ask( acc, start, 5UL ); /* nobody is watched yet */
    fd_exec_payer_watch( acc );
    ulong h = run( step, cnt, acc, &left );
    fd_exec_payer_end();
    FD_TEST( p->least<=start && start<=p->most && !p->seen && !p->fault );

    for( ulong k=0UL; k<4UL; k++ ) {
      ulong span = p->most-p->least;
      ulong s2   = k==0UL ? p->least : k==1UL ? p->most : p->least+( span==ULONG_MAX ? fd_rng_ulong( rng ) : fd_rng_ulong_roll( rng, span+1UL ) );
      ulong left2;
      acc->lamports = s2;
      FD_TEST( run( step, cnt, acc, &left2 )==h );
      FD_TEST( left2==trjitt_early_balance( start, left, s2 ) );
      moved += s2!=start;
    }
    for( ulong k=0UL; k<2UL; k++ ) {
      if( k ? p->most==ULONG_MAX : !p->least ) continue;
      ulong left2;
      acc->lamports = k ? p->most+1UL : p->least-1UL;
      FD_TEST( run( step, cnt, acc, &left2 )!=h );
      edges++;
    }
  }
  FD_TEST( moved>1000000UL && edges>1000000UL );

  /* Seeing the number leaves only this one, whatever is asked later */
  fd_acc_t              acc[ 1 ] = {0};
  fd_borrowed_account_t b  [ 1 ] = {{ .acc = acc }};
  fd_exec_payer_t       p  [ 1 ];
  acc->lamports = 100UL;
  fd_exec_payer_begin( p, 0 );
  fd_exec_payer_watch( acc );
  FD_TEST( fd_borrowed_account_has_lamports( b, 40UL ) && p->least==40UL && p->most==ULONG_MAX );
  FD_TEST( fd_borrowed_account_get_lamports( b )==100UL && p->least==100UL && p->most==100UL && p->seen==FD_EXEC_PAYER_SEEN_RUNTIME );
  FD_TEST( fd_borrowed_account_has_lamports( b, 10UL ) && p->least==100UL && p->most==100UL );
  fd_exec_payer_end();

  /* Another account does not matter, and without a watched one there is
     no room */
  fd_acc_t other[ 1 ] = {0};
  b->acc = other;
  fd_exec_payer_begin( p, 0 );
  FD_TEST( p->least>p->most );
  fd_exec_payer_watch( acc );
  (void)fd_borrowed_account_get_lamports( b );
  fd_exec_payer_end();
  FD_TEST( !p->least && p->most==ULONG_MAX );
  fd_exec_payer_begin( p, 1 );
  fd_exec_payer_watch( acc );
  fd_exec_payer_end();
  FD_TEST( p->least==100UL && p->most==100UL && p->seen==FD_EXEC_PAYER_SEEN_PROGRAM );

  /* Generalized Tier-2 multi-account balance rooms (e.g. tip / vault accounts) */
  fd_acc_t              vault[ 1 ] = {0};
  fd_borrowed_account_t bv   [ 1 ] = {{ .acc = vault }};
  vault->lamports = 5000UL;
  acc->lamports   = 1000UL;
  fd_exec_payer_begin_mask( p, 0U );
  fd_exec_payer_watch( acc );
  fd_exec_payer_watch_extra( vault, 3U );
  FD_TEST( p->extra_cnt==1UL && p->extra[ 0 ].txn_idx==3U );
  /* Debit payer by 200, credit vault by 200 (like a tip transfer) */
  fd_exec_payer_ask( acc, acc->lamports, 200UL );
  acc->lamports -= 200UL;
  fd_exec_payer_ask( vault, vault->lamports, 0UL-200UL );
  vault->lamports += 200UL;
  fd_exec_payer_end();
  ulong vlo = trjitt_early_least_end( p->extra[ 0 ].least, p->extra[ 0 ].start, vault->lamports );
  ulong vhi = trjitt_early_most_end ( p->extra[ 0 ].most,  p->extra[ 0 ].start, vault->lamports );
  FD_TEST( trjitt_early_room_ok( vlo, vhi, 5000UL ) );
  FD_TEST( trjitt_early_room_ok( vlo, vhi, 9999999UL ) );
  FD_TEST( !trjitt_early_room_ok( vlo, vhi, ULONG_MAX-100UL ) );
  FD_TEST( trjitt_early_balance( 5000UL, 5200UL, 9999999UL )==10000199UL );

  /* Selective show_mask exposes only the specified extra slot */
  vault->lamports = 5000UL;
  fd_exec_payer_begin_mask( p, 1U<<1 );
  fd_exec_payer_watch( acc );
  fd_exec_payer_watch_extra( vault, 3U );
  fd_exec_payer_end();
  FD_TEST( p->least==0UL && p->most==ULONG_MAX && !p->seen );
  FD_TEST( p->extra[ 0 ].least==5000UL && p->extra[ 0 ].most==5000UL && p->extra[ 0 ].seen==FD_EXEC_PAYER_SEEN_PROGRAM );
  (void)bv;

  /* WaveState Phase 2: per-account data read tracking (Tier 1 + Tier 3) */
  fd_acc_t data_acc[ 2 ] = {0};
  data_acc[ 0 ].lamports       = 10000UL;
  data_acc[ 0 ].prior_lamports = 10000UL;
  data_acc[ 0 ].data_len       = 256UL;
  data_acc[ 0 ].prior_data_len = 256UL;
  data_acc[ 1 ].lamports       = 20000UL;
  data_acc[ 1 ].prior_lamports = 20000UL;
  data_acc[ 1 ].data_len       = 1024UL;
  data_acc[ 1 ].prior_data_len = 1024UL;
  fd_acc_t * track_ptrs[ 2 ] = { &data_acc[ 0 ], &data_acc[ 1 ] };

  fd_exec_payer_begin_mask( p, 0U );
  fd_exec_payer_track_init( p, 2UL, track_ptrs );
  FD_TEST( p->track_cnt==2UL );
  FD_TEST( fd_exec_payer_data_is_lazy( p, &data_acc[ 0 ] )==1 );
  FD_TEST( fd_exec_payer_data_is_lazy( p, &data_acc[ 1 ] )==1 );
  FD_TEST( p->track[ 0 ].data_read_touched==0U && p->track[ 0 ].read_chunks==0UL );
  /* Unread account 0 validates as Tier 1 (2) even if all chunks dirtied */
  FD_TEST( trjitt_early_account_tier( 1UL, 2UL, 0U, 1U, p->track[ 0 ].data_read_touched,
                                      10000UL, 10000UL, 10000UL,
                                      p->track[ 0 ].read_chunks, ~0UL )==2U );
  /* Exact memcpy range read on account 1 (1024 B -> shift=4, 16 B/chunk):
     [128,192) marks chunks 8..11 (0xFUL<<8), keeping lazy armed */
  fd_exec_payer_data_read_range( p, &data_acc[ 1 ], 128UL, 64UL );
  FD_TEST( fd_exec_payer_data_is_lazy( p, &data_acc[ 1 ] )==1 );
  FD_TEST( p->track[ 1 ].data_read_touched==1U && p->track[ 1 ].read_chunks==( 0xFUL<<8 ) );
  /* Disjoint dirty chunk 0 validates as Tier 3 (3); overlapping chunk 8 is Stale (0) */
  FD_TEST( trjitt_early_account_tier( 1UL, 2UL, 0U, 1U, p->track[ 1 ].data_read_touched,
                                      20000UL, 20000UL, 20000UL,
                                      p->track[ 1 ].read_chunks, ( 1UL<<0 ) )==3U );
  FD_TEST( trjitt_early_account_tier( 1UL, 2UL, 0U, 1U, p->track[ 1 ].data_read_touched,
                                      20000UL, 20000UL, 20000UL,
                                      p->track[ 1 ].read_chunks, ( 1UL<<8 ) )==0U );
  /* A syscall that read a part of a chunk did not open it.  A load opens
     the chunks it is in, and all of them count as read. */
  FD_TEST( !p->track[ 1 ].open_chunks && !fd_exec_payer_data_lazy_len( p, &data_acc[ 1 ], 1024U ) );
  fd_exec_payer_data_lazy_load( p, &data_acc[ 1 ], 1000UL, 8UL );
  FD_TEST( p->track[ 1 ].open_chunks==( 1UL<<62 ) && p->track[ 1 ].read_chunks==( 1UL<<62 | 0xFUL<<8 ) && p->track[ 1 ].lazy_steps==1U );
  fd_exec_payer_data_lazy_load( p, &data_acc[ 1 ], 1006UL, 4UL );
  FD_TEST( p->track[ 1 ].open_chunks==( 3UL<<62 ) && p->track[ 1 ].read_hi==ULONG_MAX );
  fd_exec_payer_data_lazy_load( p, &data_acc[ 1 ], 1015UL, 9UL ); /* open already */
  FD_TEST( p->track[ 1 ].lazy_steps==2U && fd_exec_payer_data_is_lazy( p, &data_acc[ 1 ] )==1 );
  fd_exec_payer_data_lazy_load( p, &data_acc[ 1 ], 0UL, 17UL );
  FD_TEST( fd_exec_payer_data_lazy_len( p, &data_acc[ 1 ], 1024U )==32U );
  for( ulong c=4UL; c<4UL+2UL*(ulong)( FD_EXEC_PAYER_CHUNK_STEP_MAX-3U ); c+=2UL ) fd_exec_payer_data_lazy_load( p, &data_acc[ 1 ], 16UL*c, 1UL );
  FD_TEST( p->track[ 1 ].lazy_steps==FD_EXEC_PAYER_CHUNK_STEP_MAX && !p->track[ 1 ].lazy_opened );
  fd_exec_payer_data_lazy_load( p, &data_acc[ 1 ], 800UL, 1UL ); /* one too many */
  FD_TEST( p->track[ 1 ].lazy_opened && p->track[ 1 ].open_chunks==~0UL && fd_exec_payer_data_lazy_len( p, &data_acc[ 1 ], 1024U )==1024U );

  /* Opened completely (read_chunks = ~0UL, is_lazy = 0) */
  fd_exec_payer_data_lazy_open( p, &data_acc[ 1 ] );
  FD_TEST( fd_exec_payer_data_is_lazy( p, &data_acc[ 1 ] )==0 );
  FD_TEST( p->track[ 1 ].read_chunks==~0UL );
  FD_TEST( trjitt_early_account_tier( 1UL, 2UL, 0U, 1U, p->track[ 1 ].data_read_touched,
                                      20000UL, 20000UL, 20000UL,
                                      p->track[ 1 ].read_chunks, ( 1UL<<0 ) )==0U );
  fd_exec_payer_end();

  /* Sub-account 4 B read_except on 82 B Mint (supply @ 36..43 = bits 9..10):
     zero data_room slots consumed, Tier 3 accepts supply mutations in O(1),
     subsequent data_ask at 36 succeeds while data_ask at 0 is blocked. */
  uchar mint_buf[ 82 ] = {0};
  fd_acc_t mint_acc[ 1 ];
  data_acc_init( mint_acc, mint_buf, mint_buf, sizeof(mint_buf) );
  mint_acc->_rec = 7U;
  fd_acc_t * mint_ptrs[ 1 ] = { mint_acc };
  fd_exec_payer_begin_mask( p, 0U );
  p->ws_chunks_ok = 1U;
  fd_exec_payer_track_init( p, 1UL, mint_ptrs );
  fd_exec_payer_data_read_except( mint_acc, 36UL, 8UL );
  FD_TEST( p->data_room_cnt==0UL );
  FD_TEST( p->track[ 0 ].data_read_touched==1U );
  ulong want_non_supply = fd_wavestate_chunk_range_mask( 0UL, 82UL, 2U ) & ~( 3UL<<9 );
  FD_TEST( p->track[ 0 ].read_chunks==want_non_supply );
  FD_TEST( trjitt_early_account_tier( 1UL, 2UL, 0U, 1U, 1U, 1000000UL, 1000000UL, 1000000UL,
                                      p->track[ 0 ].read_chunks, 3UL<<9 )==3U );
  FD_TEST( trjitt_early_account_tier( 1UL, 2UL, 0U, 1U, 1U, 1000000UL, 1000000UL, 1000000UL,
                                      p->track[ 0 ].read_chunks, 1UL<<0 )==0U );
  FD_TEST( fd_exec_payer_data_room( mint_acc,  0UL )==NULL );
  FD_TEST( fd_exec_payer_data_room( mint_acc, 36UL )!=NULL );
  fd_exec_payer_end();

  /* Without WaveState (ws_chunks_ok==0), read_except falls back to data_room */
  fd_exec_payer_begin_mask( p, 0U );
  fd_exec_payer_track_init( p, 1UL, mint_ptrs );
  fd_exec_payer_data_read_except( mint_acc, 36UL, 8UL );
  FD_TEST( p->data_room_cnt==1UL && p->data_room[ 0 ].off==36U && p->track[ 0 ].read_rest==1U );
  fd_exec_payer_end();

  /* Progressive LAZY_READ prefix opening keeps the struct small (56 B)
     and leaves trailing u64 rooms (token amount @ 64, mint supply @ 36) open. */
  FD_STATIC_ASSERT( sizeof(fd_exec_read_track_t)==56UL, read_track_size );
  uchar tok_buf[ 165 ] = {0};
  FD_STORE( ulong, tok_buf + 64UL, 500000UL );
  fd_acc_t tok_acc[ 1 ];
  data_acc_init( tok_acc, tok_buf, tok_buf, sizeof(tok_buf) );
  fd_acc_t * tok_ptrs[ 1 ] = { tok_acc };
  fd_exec_payer_begin_mask( p, 0U );
  fd_exec_payer_track_init( p, 1UL, tok_ptrs );
  FD_TEST( fd_exec_payer_data_lazy_len( p, tok_acc, 165U )==0U );
  fd_exec_payer_data_lazy_step( p, tok_acc, 8UL );
  FD_TEST( p->track[ 0 ].lazy_opened==0U && p->track[ 0 ].lazy_steps==1U && p->track[ 0 ].lazy_open_len==8U );
  fd_exec_payer_data_lazy_step( p, tok_acc, 40UL );
  FD_TEST( p->track[ 0 ].lazy_opened==0U && p->track[ 0 ].lazy_steps==2U && p->track[ 0 ].lazy_open_len==40U && p->track[ 0 ].read_hi==40UL );
  FD_TEST( fd_exec_payer_data_lazy_len( p, tok_acc, 165U )==40U );
  /* Repeat within already-open prefix consumes no extra step */
  fd_exec_payer_data_lazy_step( p, tok_acc, 24UL );
  FD_TEST( p->track[ 0 ].lazy_steps==2U && p->track[ 0 ].lazy_open_len==40U );
  fd_exec_payer_data_room_t * tok_room = fd_exec_payer_data_room( tok_acc, 64UL );
  FD_TEST( tok_room!=NULL && !tok_room->seen );
  fd_exec_payer_data_lazy_step( p, tok_acc, 72UL );
  FD_TEST( p->track[ 0 ].lazy_open_len==72U && tok_room->seen==1U );
  fd_exec_payer_end();

  /* 4 B alignment also preserves 82 B Mint supply @ [36..44) after reading [0..36) */
  fd_exec_payer_begin_mask( p, 0U );
  fd_exec_payer_track_init( p, 1UL, mint_ptrs );
  fd_exec_payer_data_lazy_step( p, mint_acc, 36UL );
  FD_TEST( p->track[ 0 ].lazy_opened==0U && p->track[ 0 ].lazy_open_len==36U && p->track[ 0 ].read_hi==36UL );
  FD_TEST( fd_exec_payer_data_room( mint_acc, 36UL )!=NULL );
  fd_exec_payer_end();

  test_track_map();
  test_data_rooms( rng );

  FD_LOG_NOTICE(( "%lu other balances in the room, %lu next to it", moved, edges ));
  fd_rng_delete( fd_rng_leave( rng ) );
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
