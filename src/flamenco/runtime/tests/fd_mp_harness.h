#ifndef HEADER_fd_src_flamenco_runtime_tests_fd_mp_harness_h
#define HEADER_fd_src_flamenco_runtime_tests_fd_mp_harness_h

/* fd_mp_harness.h runs the account writes of two competing blocks in
   several processes, for tests of what those processes share.

   Banks and accounts live in memory shared by all.  Each worker is a
   forked process with an accdb join of its own, like an execrp tile. */

#include "fd_svm_mini.h"
#include "../fd_bank.h"
#include "../fd_hashes.h"
#include "../../accdb/fd_accdb.h"

#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define MP_WORKERS (4UL)
#define MP_ACCTS   (1200UL)
#define MP_PASSES  (4UL)

static fd_svm_mini_t *
mp_boot( int *    pargc,
         char *** pargv ) {
  fd_boot( pargc, pargv );
  static int const fds[4] = { FD_STAKE_DELEGATIONS_FD, FD_EPOCH_CREDITS_FD, FD_COST_TRACKER_FD, FD_VOTE_STAKES_FD };
  for( ulong i=0UL; i<4UL; i++ ) {
    int fd = memfd_create( "mp_spill", 0U );
    FD_TEST( fd>=0 && dup2( fd, fds[ i ] )==fds[ i ] );
    if( fd!=fds[ i ] ) close( fd );
  }

  fd_svm_mini_limits_t limits[1];
  fd_svm_mini_limits_default( limits );
  limits->accdb_joiner_cnt = 1UL+MP_WORKERS;
  limits->max_accounts     = 65536UL;

  ulong  data_max = fd_svm_mini_wksp_data_max( limits );
  ulong  part_max = fd_wksp_part_max_est( data_max, 64UL<<10 );
  ulong  sz       = fd_ulong_align_up( fd_wksp_footprint( part_max, data_max ), FD_SHMEM_NORMAL_PAGE_SZ );
  void * mem      = mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS|MAP_NORESERVE, -1, 0 );
  FD_TEST( mem!=MAP_FAILED );
  fd_wksp_t * wksp = fd_wksp_join( fd_wksp_new( mem, "mp", 1U, part_max, data_max ) );
  FD_TEST( wksp );
  FD_TEST( !fd_shmem_join_anonymous( "mp", FD_SHMEM_JOIN_MODE_READ_WRITE, wksp, mem, FD_SHMEM_NORMAL_PAGE_SZ, sz/FD_SHMEM_NORMAL_PAGE_SZ ) );
  return fd_svm_mini_create( wksp, limits );
}

/* mp_acct_t is an account's state.  The harness is a function from
   (block, pass, account) to states; pass 0 is before the block. */

typedef struct {
  ulong lamports;
  ulong data_len;
  uchar fill;
  uchar owner;
} mp_acct_t;

static inline ulong
mp_mix( ulong a, ulong b, ulong c ) {
  return fd_ulong_hash( fd_ulong_hash( fd_ulong_hash( a+1UL )+b )+c );
}

static inline void
mp_key( uchar out[ static 32 ],
        ulong i ) {
  for( ulong k=0UL; k<4UL; k++ ) FD_STORE( ulong, out+8UL*k, mp_mix( 991UL, i, k ) );
}

static mp_acct_t
mp_state( ulong block,
          ulong pass,
          ulong i ) {
  if( !pass ) block = 0UL; /* both blocks start from the same state */
  if( pass==MP_PASSES && i%5UL==0UL ) { block = 0UL; pass = 0UL; } /* ends as it was */
  ulong     h = mp_mix( block, pass, i );
  mp_acct_t a = {0};
  if( pass ? h%7UL==0UL : i%3UL==0UL ) return a; /* deleted, or did not exist */
  a.lamports = 1000000UL+(h>>40);
  a.data_len = h%50UL==1UL ? 100000UL : (h>>8)%700UL;
  a.fill     = (uchar)( h>>20 );
  a.owner    = (uchar)( h>>30 );
  return a;
}

/* mp_write writes an account the way the runtime commits one. */

static void
mp_write( fd_accdb_t *       accdb,
          fd_accdb_fork_id_t fork_id,
          fd_bank_t *        bank, /* NULL: set up state, not hashed */
          ulong              i,
          mp_acct_t          a ) {
  uchar pk[32];
  mp_key( pk, i );
  fd_acc_t acc = fd_accdb_write_one( accdb, fork_id, pk );
  acc.lamports   = a.lamports;
  acc.data_len   = a.data_len;
  acc.executable = 0;
  memset( acc.owner, a.lamports ? a.owner : 0, 32UL );
  memset( acc.data,  a.fill, a.data_len );
  if( bank && ( acc.prior_lamports || acc.lamports ) ) {
    fd_hashes_update_pair( pk, acc.prior_owner, acc.prior_data ? acc.prior_lamports : 0UL, acc.prior_executable, acc.prior_data, acc.prior_data_len,
                               acc.owner,       acc.lamports,                             acc.executable,       acc.data,       acc.data_len,
                           bank, NULL );
  }
  acc.commit = 1;
  fd_accdb_unwrite_one( accdb, &acc );
}

/* mp_parent resets the environment and returns the frozen parent of the
   two blocks. */

static ulong
mp_parent( fd_svm_mini_t * mini ) {
  fd_svm_mini_params_t params[1];
  fd_svm_mini_params_default( params );
  params->root_slot       = 98UL;
  params->slots_per_epoch = 1024UL;
  ulong root = fd_svm_mini_reset( mini, params );
  fd_accdb_fork_id_t fork_id = fd_svm_mini_fork_id( mini, root );
  for( ulong i=0UL; i<MP_ACCTS; i++ ) {
    mp_acct_t a = mp_state( 0UL, 0UL, i );
    if( a.lamports ) mp_write( mini->runtime->accdb, fork_id, NULL, i, a );
  }
  ulong parent = fd_svm_mini_attach_child( mini, root, 99UL );
  fd_svm_mini_freeze( mini, parent );
  return parent;
}

/* mp_execute has worker processes execute both blocks at the same time.
   In each pass every account is written once, each time by a different
   worker.  init, if not NULL, runs first in every worker. */

static void
mp_execute( fd_svm_mini_t * mini,
            fd_bank_t *     bank[ static 2 ],
            void         (* init)( ulong worker ) ) {
  ulong * arrived = mmap( NULL, 4096UL, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0 );
  FD_TEST( arrived!=MAP_FAILED );
  pid_t pid[ MP_WORKERS ];
  for( ulong w=0UL; w<MP_WORKERS; w++ ) {
    pid[ w ] = fork();
    FD_TEST( pid[ w ]>=0 );
    if( pid[ w ] ) continue;

    if( init ) init( w );
    void * mem = aligned_alloc( fd_accdb_align(), fd_ulong_align_up( fd_accdb_footprint( mini->accdb_max_live_slots, 0 ), fd_accdb_align() ) );
    fd_accdb_shmem_t * shmem = fd_accdb_shmem_join( mini->accdb_shmem_mem );
    FD_TEST( mem && shmem );
    fd_accdb_t * accdb = fd_accdb_join( fd_accdb_new( mem, shmem, mini->accdb_fd, 0UL, NULL, NULL, 0UL, 0 ) );
    FD_TEST( accdb );
    for( ulong pass=1UL; pass<=MP_PASSES; pass++ ) {
      for( ulong i=( w+pass )%MP_WORKERS; i<MP_ACCTS; i+=MP_WORKERS ) {
        for( ulong k=0UL; k<2UL; k++ ) {
          ulong b = (k+w)&1UL;
          mp_write( accdb, bank[ b ]->accdb_fork_id, bank[ b ], i, mp_state( 1UL+b, pass, i ) );
        }
      }
      __atomic_fetch_add( &arrived[ pass ], 1UL, __ATOMIC_ACQ_REL );
      while( __atomic_load_n( &arrived[ pass ], __ATOMIC_ACQUIRE )<MP_WORKERS ) FD_SPIN_PAUSE();
    }
    _exit( 0 );
  }
  for( ulong w=0UL; w<MP_WORKERS; w++ ) {
    int status;
    FD_TEST( waitpid( pid[ w ], &status, 0 )==pid[ w ] && WIFEXITED( status ) && !WEXITSTATUS( status ) );
  }
  munmap( arrived, 4096UL );
}

/* mp_reference executes block b in this process with in-band hashing. */

FD_FN_UNUSED static fd_bank_t *
mp_reference( fd_svm_mini_t * mini,
              ulong           parent,
              ulong           slot,
              ulong           b ) {
  ulong       idx  = fd_svm_mini_attach_child( mini, parent, slot );
  fd_bank_t * bank = fd_svm_mini_bank( mini, idx );
  FD_TEST( bank->lthash_mode==FD_BANK_LTHASH_MODE_INBAND );
  for( ulong pass=1UL; pass<=MP_PASSES; pass++ ) {
    for( ulong i=0UL; i<MP_ACCTS; i++ ) mp_write( mini->runtime->accdb, bank->accdb_fork_id, bank, i, mp_state( 1UL+b, pass, i ) );
  }
  fd_svm_mini_freeze( mini, idx );
  return bank;
}

FD_FN_UNUSED static int
mp_same_hash( fd_bank_t const * a,
              fd_bank_t const * b ) {
  int lthash = !memcmp( a->f.lthash.bytes, b->f.lthash.bytes, FD_LTHASH_LEN_BYTES );
  int bank   = !memcmp( a->f.bank_hash.uc, b->f.bank_hash.uc, 32UL );
  FD_TEST( lthash==bank );
  return bank;
}

#endif /* HEADER_fd_src_flamenco_runtime_tests_fd_mp_harness_h */
