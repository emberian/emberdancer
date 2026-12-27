#define _GNU_SOURCE
#include "fd_zk_sidecar.h"
#include "tests/fd_mp_harness.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>

/* Two competing blocks for slot 100 are executed by several processes at
   once.  The change table exported for each must hold exactly the
   accounts that block changed, with the right states. */

#define PARENT_INNER (1U)
#define HASHES_OK    (2U)
#define CHANGES_OK   (8U)

static char  g_dir[ 256 ];
static int   g_region_fd = -1;
static ulong g_region_sz;

static fd_fork_journal_region_t *
region_map( int flags ) {
  void * mem = mmap( NULL, g_region_sz, PROT_READ|PROT_WRITE, flags, g_region_fd, 0 );
  FD_TEST( mem!=MAP_FAILED );
  return fd_fork_journal_join( mem );
}

static void worker_attach ( ulong worker ) { (void)worker; fd_zk_sidecar_journal_attach( region_map( MAP_SHARED ) ); }
static void worker_private( ulong worker ) { fd_zk_sidecar_journal_attach( region_map( worker ? MAP_SHARED : MAP_PRIVATE ) ); }

static uchar *
slurp( char const * name,
       ulong *      out_sz ) {
  char path[ 512 ];
  snprintf( path, sizeof(path), "%s/%s", g_dir, name );
  int fd = open( path, O_RDONLY );
  if( fd<0 ) return NULL;
  struct stat st;
  FD_TEST( !fstat( fd, &st ) );
  uchar * buf = malloc( (ulong)st.st_size+1UL );
  FD_TEST( buf );
  ulong off = 0UL;
  while( off<(ulong)st.st_size ) {
    long n = read( fd, buf+off, (ulong)st.st_size-off );
    FD_TEST( n>0L );
    off += (ulong)n;
  }
  close( fd );
  *out_sz = off;
  return buf;
}

/* clear_dir removes the files of this test's own directory and returns
   how many there were. */

static ulong
clear_dir( void ) {
  DIR * d = opendir( g_dir );
  FD_TEST( d );
  ulong cnt = 0UL;
  for( struct dirent * e; ( e=readdir( d ) ); ) {
    if( !strcmp( e->d_name, "." ) || !strcmp( e->d_name, ".." ) ) continue;
    FD_TEST( !unlinkat( dirfd( d ), e->d_name, 0 ) );
    cnt++;
  }
  closedir( d );
  return cnt;
}

/* packet_name finds the export of a bank among those of its slot. */

static uint
packet_name( fd_bank_t const * bank,
             char              name[ static 64 ] ) {
  uchar const * h = bank->f.bank_hash.uc;
  for( int competing=0; competing<2; competing++ ) {
    if( !competing ) snprintf( name, 64UL, "block-%lu", bank->f.slot );
    else             snprintf( name, 64UL, "block-%lu-%02x%02x%02x%02x%02x%02x%02x%02x", bank->f.slot, h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7] );
    char  file[ 96 ];
    ulong sz;
    snprintf( file, sizeof(file), "%s.zkwit", name );
    uchar * wit = slurp( file, &sz );
    if( !wit ) continue;
    FD_TEST( sz==208UL && !memcmp( wit, "EMBDZK01", 8UL ) );
    uint flags = FD_LOAD( uint, wit+12UL );
    int  match = !memcmp( wit+176UL, h, 32UL ) && FD_LOAD( ulong, wit+16UL )==bank->f.slot;
    free( wit );
    if( match ) return flags;
  }
  FD_LOG_ERR(( "no export of slot %lu with this bank hash", bank->f.slot ));
}

static void
check_side( uchar const ** p,
            mp_acct_t      want ) {
  uchar const * q = *p;
  if( !want.lamports ) { FD_TEST( !q[0] ); *p = q+1; return; }
  FD_TEST( q[0]==1 && FD_LOAD( ulong, q+1 )==want.lamports && !q[41] && FD_LOAD( ulong, q+42 )==want.data_len );
  for( ulong i=0UL; i<32UL; i++ ) FD_TEST( q[ 9UL+i ]==want.owner );
  q += 50;
  for( ulong i=0UL; i<want.data_len; i++ ) FD_TEST( q[ i ]==want.fill );
  *p = q+want.data_len;
}

static void
skip_side( uchar const ** p ) {
  uchar const * q = *p;
  *p = q[0] ? q+50+FD_LOAD( ulong, q+42 ) : q+1;
}

/* check_table compares the change table of block b with what the harness
   wrote.  Returns the number of harness accounts in it. */

static ulong
check_table( char const * name,
             ulong        b,
             int          complete ) {
  char  file[ 96 ];
  ulong sz;
  snprintf( file, sizeof(file), "%s.bank", name );
  uchar * bank = slurp( file, &sz );
  FD_TEST( bank && !memcmp( bank, "SBNK", 4UL ) );
  uchar const * p   = bank+4272UL;
  ulong         cnt = FD_LOAD( ulong, bank+4264UL );

  static uchar keys[ MP_ACCTS ][ 32 ];
  for( ulong i=0UL; i<MP_ACCTS; i++ ) mp_key( keys[ i ], i );
  uchar const * prev = NULL;
  ulong found = 0UL;
  for( ulong c=0UL; c<cnt; c++ ) {
    FD_TEST( !prev || memcmp( prev, p, 32UL )<0 ); /* sorted, no duplicates */
    prev = p;
    ulong i = 0UL;
    while( i<MP_ACCTS && memcmp( keys[ i ], p, 32UL ) ) i++;
    p += 32UL;
    if( i<MP_ACCTS && complete ) {
      check_side( &p, mp_state( 0UL,   0UL,       i ) );
      check_side( &p, mp_state( 1UL+b, MP_PASSES, i ) );
    } else {
      skip_side( &p ); skip_side( &p );
    }
    found += i<MP_ACCTS;
  }
  FD_TEST( p==bank+sz );
  free( bank );
  return found;
}

static ulong
expected_changes( ulong b ) {
  ulong cnt = 0UL;
  for( ulong i=0UL; i<MP_ACCTS; i++ ) {
    mp_acct_t x = mp_state( 0UL, 0UL, i ), y = mp_state( 1UL+b, MP_PASSES, i );
    cnt += x.lamports!=y.lamports || x.data_len!=y.data_len || x.owner!=y.owner || ( x.data_len && x.fill!=y.fill );
  }
  return cnt;
}

#define MODE_INHERIT   (0) /* region created by the parent, inherited by fork */
#define MODE_ATTACH    (1) /* workers map the region themselves */
#define MODE_CHILD_FIN (2) /* like INHERIT, and another process finalizes */
#define MODE_PRIVATE   (3) /* negative control: one worker records elsewhere */
#define MODE_OVERFLOW  (4) /* prior states do not fit */

static void
finalize( fd_svm_mini_t * mini,
          fd_bank_t *     bank ) {
  fd_zk_sidecar_slot_finalize( bank, mini->runtime->accdb, NULL, 0UL );
  FD_TEST( !fd_zk_sidecar_active( bank ) );
}

static void
run( fd_svm_mini_t * mini,
     int             mode ) {
  int const attach = mode==MODE_ATTACH || mode==MODE_PRIVATE || mode==MODE_OVERFLOW;
  if( attach ) {
    ulong arena = mode==MODE_OVERFLOW ? 512UL<<10 : 64UL<<20; /* 512 KiB is enough for the sysvars of the other blocks */
    g_region_sz = fd_fork_journal_footprint( 4UL, 4096UL, arena );
    g_region_fd = memfd_create( "journal", 0U );
    FD_TEST( g_region_fd>=0 && !ftruncate( g_region_fd, (long)g_region_sz ) );
    void * mem = mmap( NULL, g_region_sz, PROT_READ|PROT_WRITE, MAP_SHARED, g_region_fd, 0 );
    FD_TEST( mem!=MAP_FAILED && fd_fork_journal_new( mem, 4UL, 4096UL, arena ) );
    munmap( mem, g_region_sz );
    fd_zk_sidecar_journal_attach( region_map( MAP_SHARED ) );
  }

  fd_zk_sidecar_stats_t s0, s1;
  fd_zk_sidecar_get_stats( &s0 );
  ulong parent = mp_parent( mini );
  finalize( mini, fd_svm_mini_bank( mini, parent ) );

  ulong       idx [2] = { fd_svm_mini_attach_child( mini, parent, 100UL ), fd_svm_mini_attach_child( mini, parent, 100UL ) };
  fd_bank_t * bank[2] = { fd_svm_mini_bank( mini, idx[0] ), fd_svm_mini_bank( mini, idx[1] ) };
  FD_TEST( fd_zk_sidecar_active( bank[0] ) && fd_zk_sidecar_active( bank[1] ) );
  mp_execute( mini, bank, mode==MODE_PRIVATE ? worker_private : attach ? worker_attach : NULL );
  if( mode!=MODE_CHILD_FIN ) {
    fd_svm_mini_freeze( mini, idx[0] );
    fd_svm_mini_freeze( mini, idx[1] );
  }

  /* A child on each fork.  Its packet needs the inner hash of its own
     parent, not of whichever block was finalized last. */
  if( mode==MODE_CHILD_FIN ) {
    fd_zk_sidecar_flush();
    pid_t pid = fork();
    FD_TEST( pid>=0 );
    if( !pid ) {
      FD_TEST( fd_zk_sidecar_active( bank[0] ) && fd_zk_sidecar_active( bank[1] ) );
      fd_svm_mini_freeze( mini, idx[0] );
      fd_svm_mini_freeze( mini, idx[1] );
      finalize( mini, bank[0] );
      finalize( mini, bank[1] );
      fd_zk_sidecar_flush();
      _exit( 0 );
    }
    int status;
    FD_TEST( waitpid( pid, &status, 0 )==pid && WIFEXITED( status ) && !WEXITSTATUS( status ) );
    FD_TEST( !fd_zk_sidecar_active( bank[0] ) );
  } else {
    finalize( mini, bank[0] );
    finalize( mini, bank[1] );
  }
  fd_bank_t * child[2];
  for( ulong b=0UL; b<2UL; b++ ) {
    ulong c = fd_svm_mini_attach_child( mini, idx[ b ], 101UL );
    child[ b ] = fd_svm_mini_bank( mini, c );
    mp_write( mini->runtime->accdb, child[ b ]->accdb_fork_id, child[ b ], 3UL, mp_state( 7UL+b, 1UL, 4UL ) );
    fd_svm_mini_freeze( mini, c );
    finalize( mini, child[ b ] );
  }
  fd_zk_sidecar_flush();
  fd_zk_sidecar_get_stats( &s1 );

  if( mode==MODE_OVERFLOW ) {
    FD_TEST( s1.slots_dropped_incomplete-s0.slots_dropped_incomplete==2UL ); /* and nothing wrong was written */
    ulong sz;
    FD_TEST( !slurp( "block-100.zkwit", &sz ) && !slurp( "block-100.bank", &sz ) );
  } else {
    FD_TEST( s1.slots_dropped_incomplete==s0.slots_dropped_incomplete );
    char name[2][64];
    for( ulong b=0UL; b<2UL; b++ ) {
      uint flags = packet_name( bank[ b ], name[ b ] );
      FD_TEST( ( flags&( PARENT_INNER|HASHES_OK ) )==( PARENT_INNER|HASHES_OK ) );
      FD_TEST( !!( flags&CHANGES_OK )==( mode!=MODE_PRIVATE ) );
      ulong found = check_table( name[ b ], b, mode!=MODE_PRIVATE );
      FD_TEST( ( found==expected_changes( b ) )==( mode!=MODE_PRIVATE ) );
      FD_LOG_NOTICE(( "mode %d: %s has %lu of %lu changed accounts, flags %x", mode, name[ b ], found, expected_changes( b ), flags ));
    }
    FD_TEST( strcmp( name[0], name[1] ) );
  }
  for( ulong b=0UL; b<2UL; b++ ) {
    char name[64];
    uint flags = packet_name( child[ b ], name );
    FD_TEST( ( flags&( PARENT_INNER|HASHES_OK|CHANGES_OK ) )==( PARENT_INNER|HASHES_OK|CHANGES_OK ) );
  }

  FD_TEST( clear_dir()>=4UL );
  if( attach ) {
    fd_zk_sidecar_journal_attach( NULL );
    close( g_region_fd );
    g_region_fd = -1;
  }
}

int
main( int     argc,
      char ** argv ) {
  /* The sidecar and the GPU path read their settings once */
  unsetenv( "EMBERDANCER_GPU" );
  char const * tmp = getenv( "TMPDIR" );
  FD_TEST( fd_cstr_printf_check( g_dir, sizeof(g_dir), NULL, "%s/test_zk_sidecar_mp.%d", tmp ? tmp : ".", (int)getpid() ) );
  FD_TEST( !mkdir( g_dir, 0700 ) );
  FD_TEST( !setenv( "EMBERDANCER_ZK_SIDECAR_DIR", g_dir, 1 ) && !setenv( "EMBERDANCER_ZK_LOSSLESS", "1", 1 ) );

  fd_svm_mini_t * mini = mp_boot( &argc, &argv );
  FD_TEST( fd_zk_sidecar_is_enabled() );
  run( mini, MODE_INHERIT   );
  run( mini, MODE_CHILD_FIN );
  run( mini, MODE_ATTACH    );
  run( mini, MODE_OVERFLOW  );
  run( mini, MODE_PRIVATE   );
  FD_TEST( !rmdir( g_dir ) );

  FD_LOG_NOTICE(( "pass" ));
  fd_svm_mini_destroy( mini );
  fd_halt();
  return 0;
}
