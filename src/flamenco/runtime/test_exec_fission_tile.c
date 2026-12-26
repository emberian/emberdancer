/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* What an executor tile keeps between two calls about one chain.  Needs
   no JIT library: no path is ever held here. */
#include "fd_exec_fission.c"

/* The first call finds the paths being replaced and declines before it
   has looked at the chain.  The tile executes one transaction and asks
   again for the rest, and by then there are paths.  What the tile knows
   of its chain is still about the last one, so it has to decline too. */
static void
test_decline_then_resume( void ) {
  fd_exec_fission_shm_t *  shm  = calloc( 1UL, sizeof(fd_exec_fission_shm_t) );
  fd_exec_fission_tile_t * tile = calloc( 1UL, sizeof(fd_exec_fission_tile_t) );
  fission_chains_t *       c    = calloc( 1UL, sizeof(fission_chains_t) );
  fission_worker_t *       w    = aligned_alloc( 64UL, fd_ulong_align_up( sizeof(fission_worker_t), 64UL ) );
  uchar *                  quit = calloc( 1UL, FD_EXEC_FISSION_CHAIN_MAX );
  fd_runtime_t *           rt   = aligned_alloc( 128UL, fd_ulong_align_up( sizeof(fd_runtime_t), 128UL ) );
  ulong                    sz   = fd_ulong_align_up( sizeof(fd_banks_t)+sizeof(fd_bank_t), 128UL );
  fd_bank_t *              bank = aligned_alloc( 128UL, sz ); /* at offset 0 of its banks */
  FD_TEST( shm && tile && c && w && quit && rt && bank );
  memset( w,    0, sizeof(fission_worker_t) );
  memset( rt,   0, sizeof(fd_runtime_t) );
  memset( bank, 0, sz );
  FD_TEST( !pthread_mutex_init( &c->lock, NULL ) );
  shm->tile_cnt      = 1UL;
  shm->env           = 5UL;
  tile->env          = 5UL;
  bank->bank_seq     = 9UL;
  tile->env_bank_seq = 9UL;
  tile->f->shm       = shm;
  tile->f->chains    = c;
  tile->f->worker    = w;
  c->kind_of   = tile->kind_of;
  c->node_of   = tile->node_of;
  c->node_next = tile->node_next;
  c->quit      = quit;

  /* The last chain was held, and left its accounts behind */
  c->acct_cnt = 3UL;
  c->pending  = 1;
  for( int env=0; env<2; env++ ) { /* no paths at all, or paths of other features */
    tile->f->ruled_out = 0;
    shm->env   = env ? 6UL : 5UL;
    shm->paths = env ? (void *)shm : NULL;
    FD_TEST( fd_exec_fission_tile_run( tile, rt, NULL, bank, NULL, NULL, 0UL, 0UL, 4UL, NULL )==0UL );
    FD_TEST( shm->renew );
    shm->env   = 5UL;
    shm->paths = (void *)shm;
    for( ulong first=1UL; first<4UL; first++ ) {
      FD_TEST( fd_exec_fission_tile_run( tile, rt, NULL, bank, NULL, NULL, 0UL, first, 4UL, NULL )==first );
      FD_TEST( c->acct_cnt==3UL && c->pending==1 ); /* did not begin */
    }
    shm->renew = 0;
  }
  FD_TEST( !shm->tile[ 0 ].busy && !shm->stats.chains );
  free( shm ); free( tile ); free( c ); free( w ); free( quit ); free( rt ); free( bank );
}

static ulong released_cnt;
static void count_release( void * prog ) { (void)prog; released_cnt++; }

/* An entry is for the bytes it was queued with.  An address that has
   other bytes before those are compiled (the program was upgraded
   meanwhile) must not get that entry: once it is ready, the old program
   would run for the new one.  Nothing compiles here, so an entry waits
   for as long as the test wants. */
static void
test_prog_query_other_bytes( void ) {
  fission_t * f = calloc( 1UL, sizeof(fission_t) );
  FD_TEST( f && !pthread_mutex_init( &f->lock, NULL ) && !pthread_cond_init( &f->cv, NULL ) );
  f->lib.program_release = count_release;
  f->block               = 1UL;

  fd_pubkey_t key; memset( key.uc, 0x11, 32UL );
  uchar v1[ 64 ]; memset( v1, 1, sizeof(v1) );
  uchar v2[ 64 ]; memset( v2, 2, sizeof(v2) );
  fission_image_t const i1 = { .known = 1, .line = 7U, .seq = 100UL };
  fission_image_t const i2 = { .known = 1, .line = 7U, .seq = 102UL };
  fission_image_t const no = { .known = 0 };

  fission_prog_t * p1 = fission_prog_query( f, &key, v1, 64UL, &i1 );
  FD_TEST( p1 && p1->state==FISSION_PROG_QUEUED && p1->elf_sz==64UL && !memcmp( p1->elf, v1, 64UL ) );
  /* The same program again, known by its version or by its bytes */
  FD_TEST( fission_prog_query( f, &key, v1, 64UL, &i1 )==p1 );
  FD_TEST( fission_prog_query( f, &key, v1, 64UL, &no )==p1 );

  /* Other bytes while it waits, of the same length or another */
  f->block = 2UL;
  fission_prog_t * p2 = fission_prog_query( f, &key, v2, 64UL, &i2 );
  FD_TEST( !p2 || ( p2->elf_sz==64UL && !memcmp( p2->elf, v2, 64UL ) ) );
  p2 = fission_prog_query( f, &key, v2, 64UL, &no );
  FD_TEST( !p2 || ( p2->elf_sz==64UL && !memcmp( p2->elf, v2, 64UL ) ) );
  p2 = fission_prog_query( f, &key, v2, 32UL, &i2 );
  FD_TEST( !p2 || ( p2->elf_sz==32UL && !memcmp( p2->elf, v2, 32UL ) ) );
  /* What waits is left as it was */
  FD_TEST( f->prog_cnt==1UL && p1->state==FISSION_PROG_QUEUED && p1->elf_sz==64UL && !memcmp( p1->elf, v1, 64UL ) );
  FD_TEST( fission_prog_query( f, &key, v1, 64UL, &i1 )==p1 );

  /* Compiled.  Now the entry goes to the new bytes, and waits again. */
  p1->prog  = f;
  p1->state = FISSION_PROG_READY;
  p2 = fission_prog_query( f, &key, v2, 64UL, &i2 );
  FD_TEST( p2 && p2->state==FISSION_PROG_QUEUED && !p2->prog && p2->elf_sz==64UL && !memcmp( p2->elf, v2, 64UL ) );
  FD_TEST( f->prog_cnt==1UL && released_cnt==1UL );
  FD_TEST( !fission_prog_query( f, &key, v1, 64UL, &i1 ) ); /* and the old ones have to wait */

  for( ulong i=0UL; i<f->prog_cnt; i++ ) free( f->prog[ i ].elf );
  pthread_mutex_destroy( &f->lock );
  pthread_cond_destroy( &f->cv );
  free( f );
}

int
main( int     argc,
      char ** argv ) {
  fd_boot( &argc, &argv );
  test_decline_then_resume();
  test_prog_query_other_bytes();
  FD_LOG_NOTICE(( "pass" ));
  fd_halt();
  return 0;
}
