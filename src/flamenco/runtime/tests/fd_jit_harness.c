#define _GNU_SOURCE
#include "fd_jit_harness.h"
#include "../../vm/fd_vm_trjitt.h"
#include "../../../util/tile/fd_tile_private.h"

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define THREAD_MAX (32U)

struct fd_jit_harness {
  fd_vm_jitcode_t *        code_rw;
  fd_vm_jitcode_t const *  code_rx;
  ulong                    code_footprint;
  fd_vm_jitcode_ctl_t *    ctl;
  ulong                    ctl_footprint;
  fd_vm_jitcode_compiler_t compiler[1];
  fd_vm_jitcode_store_t *  store;
  fd_vm_jitcode_svc_t      svc[ THREAD_MAX ];
  pthread_t                thread[ THREAD_MAX ];
  uint                     thread_cnt;
  uint                     svc_next;
  int                      stop;
  int                      busy;
  int                      pinned;
  cpu_set_t                cpus;
};

static void *
service_main( void * _h ) {
  fd_jit_harness_t *    h   = _h;
  fd_vm_jitcode_svc_t * svc = &h->svc[ __atomic_fetch_add( &h->svc_next, 1U, __ATOMIC_RELAXED ) ];
  if( h->pinned ) (void)sched_setaffinity( 0, sizeof(cpu_set_t), &h->cpus );
  while( !__atomic_load_n( &h->stop, __ATOMIC_ACQUIRE ) ) {
    __atomic_fetch_add( &h->busy, 1, __ATOMIC_SEQ_CST );
    int did = fd_vm_jitcode_svc_poll( svc );
    __atomic_fetch_sub( &h->busy, 1, __ATOMIC_SEQ_CST );
    if( !did ) {
      struct timespec ts = { .tv_nsec = 50000L };
      nanosleep( &ts, NULL );
    }
  }
  return NULL;
}

static int
map_twice( ulong   sz,
           void ** rw,
           void ** rx ) {
  int fd = memfd_create( "jitcode", MFD_CLOEXEC );
  if( FD_UNLIKELY( fd<0 ) ) { FD_LOG_WARNING(( "memfd_create failed (%i-%s)", errno, fd_io_strerror( errno ) )); return 0; }
  int ok = !ftruncate( fd, (long)sz );
  *rw = ok ? mmap( NULL, sz, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0L ) : MAP_FAILED;
  *rx = ok ? mmap( NULL, sz, PROT_READ|PROT_EXEC,  MAP_SHARED, fd, 0L ) : MAP_FAILED;
  if( FD_UNLIKELY( *rw==MAP_FAILED || *rx==MAP_FAILED ) ) {
    FD_LOG_WARNING(( "mapping %lu bytes failed (%i-%s)", sz, errno, fd_io_strerror( errno ) ));
    ok = 0;
  }
  close( fd );
  return ok;
}

fd_jit_harness_t *
fd_jit_harness_new( char const *                lib_path,
                    fd_progcache_join_t const * progcache,
                    uint                        policy,
                    ulong                       code_sz,
                    uint                        threads,
                    char const *                cpus,
                    char const *                store_path ) {
  fd_jit_harness_t * h = calloc( 1UL, sizeof(fd_jit_harness_t) );
  if( FD_UNLIKELY( !h || !threads || threads>THREAD_MAX ) ) { free( h ); return NULL; }

  if( cpus && *cpus ) {
    static ushort list[ FD_TILE_MAX ];
    ulong cnt = fd_tile_private_cpus_parse( cpus, list );
    CPU_ZERO( &h->cpus );
    for( ulong i=0UL; i<cnt; i++ ) if( list[ i ]<CPU_SETSIZE ) CPU_SET( list[ i ], &h->cpus );
    h->pinned = cnt>0UL;
  }

  h->code_footprint = fd_vm_jitcode_footprint( code_sz );
  h->ctl_footprint  = fd_vm_jitcode_ctl_footprint();
  void * rw, * rx;
  void * ctl = mmap( NULL, h->ctl_footprint, PROT_READ|PROT_WRITE, MAP_SHARED|MAP_ANONYMOUS, -1, 0L );
  if( FD_UNLIKELY( !fd_vm_trjitt_compiler( h->compiler, lib_path ) || !fd_vm_trjitt_compiler_warm( h->compiler ) ||
                   ctl==MAP_FAILED || !map_twice( h->code_footprint, &rw, &rx ) ||
                   !fd_vm_jitcode_new( rw, code_sz, policy ) || !fd_vm_jitcode_ctl_new( ctl ) ) ) {
    free( h );
    return NULL;
  }
  h->code_rw = rw;
  h->code_rx = rx;
  h->ctl     = ctl;
  char const * sample = getenv( "EMBERDANCER_JIT_SAMPLE" ); /* interpret one call in so many to lay code out by what runs */
  if( sample && *sample ) h->ctl->sample = fd_cstr_to_uint( sample );
  if( store_path && *store_path ) h->store = fd_vm_jitcode_store_open( store_path, h->compiler->id, 4UL<<30 );

  for( uint i=0U; i<threads; i++ ) {
    FD_TEST( fd_vm_jitcode_svc_init( &h->svc[ i ], h->code_rw, h->ctl, progcache, h->compiler, i ? NULL : h->store ) );
  }
  for( uint i=0U; i<threads; i++ ) {
    if( FD_UNLIKELY( pthread_create( &h->thread[ i ], NULL, service_main, h ) ) ) FD_LOG_ERR(( "pthread_create failed" ));
    h->thread_cnt++;
  }
  FD_TEST( !fd_vm_trjitt_attach( h->code_rx, h->ctl ) );
  return h;
}

/* The mappings stay: other threads' state still points into them. */
void
fd_jit_harness_delete( fd_jit_harness_t * h ) {
  __atomic_store_n( &h->stop, 1, __ATOMIC_RELEASE );
  for( uint i=0U; i<h->thread_cnt; i++ ) pthread_join( h->thread[ i ], NULL );
  for( uint i=0U; i<h->thread_cnt; i++ ) fd_vm_jitcode_svc_fini( &h->svc[ i ] );
  if( h->store ) fd_vm_jitcode_store_close( h->store );
  free( h );
}

fd_vm_jitcode_t const *
fd_jit_harness_code( fd_jit_harness_t const * h ) {
  return h->code_rx;
}

void
fd_jit_harness_wait_idle( fd_jit_harness_t * h ) {
  for(;;) {
    int queued = 0;
    for( ulong r=0UL; r<2UL; r++ ) {
      queued |= __atomic_load_n( &h->ctl->ring[ r ].head, __ATOMIC_SEQ_CST )!=__atomic_load_n( &h->ctl->ring[ r ].tail, __ATOMIC_SEQ_CST );
    }
    if( !queued && !__atomic_load_n( &h->busy, __ATOMIC_SEQ_CST ) ) return;
    struct timespec ts = { .tv_nsec = 100000L };
    nanosleep( &ts, NULL );
  }
}
