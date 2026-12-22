#define _GNU_SOURCE
#include "fd_jit_tile.h"
#include "../../flamenco/vm/fd_vm_trjitt.h"
#include "../../util/pod/fd_pod.h"
#include "../../util/shmem/fd_shmem_private.h"
#include "../../flamenco/runtime/fd_exec_fission.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

void
fd_jit_attach( fd_topo_t const * topo ) {
  ulong code_obj_id = fd_pod_query_ulong( topo->props, "jitcode", ULONG_MAX );
  ulong ctl_obj_id  = fd_pod_query_ulong( topo->props, "jitctl",  ULONG_MAX );
  if( FD_LIKELY( code_obj_id==ULONG_MAX || ctl_obj_id==ULONG_MAX ) ) return;

  /* Whole pages of the workspace's own size: a huge page mapping cannot
     change protection in smaller steps.  The workspace holds nothing
     but the code region.

     If all tiles are threads of one process, a development mode that has
     no sandbox either, they share one mapping, and the jit tile has to
     keep writing to it. */
  int prot = PROT_READ|PROT_EXEC;
  if( FD_UNLIKELY( getpid()!=gettid() ) ) prot |= PROT_WRITE;
  fd_topo_wksp_t const * wksp = &topo->workspaces[ topo->objs[ code_obj_id ].wksp_id ];
  if( FD_UNLIKELY( mprotect( wksp->wksp, wksp->page_cnt*wksp->page_sz, prot ) ) )
    FD_LOG_ERR(( "mprotect(jitcode,%#x) failed (%i-%s)", (uint)prot, errno, fd_io_strerror( errno ) ));

  if( FD_UNLIKELY( fd_vm_trjitt_attach( fd_topo_obj_laddr( topo, code_obj_id ), fd_topo_obj_laddr( topo, ctl_obj_id ) ) ) )
    FD_LOG_ERR(( "attaching to the shared native code region failed" ));
}

/* Where kept paths are mapped, in all tiles */
#define FISSION_ADDR       (FD_SHMEM_FIXED_ADDR0)
#define FISSION_CODE_ADDR  (FD_SHMEM_FIXED_ADDR0+(1UL<<40))

/* Maps the workspace of object obj_id a second time, at addr.  Returns
   where the object is. */
static void *
map_at( fd_topo_t const * topo,
        ulong             obj_id,
        ulong             addr,
        int               prot ) {
  fd_topo_obj_t const *  obj  = &topo->objs[ obj_id ];
  fd_topo_wksp_t const * wksp = &topo->workspaces[ obj->wksp_id ];
  char name[ PATH_MAX ];
  char path[ FD_SHMEM_PRIVATE_PATH_BUF_MAX ];
  FD_TEST( fd_cstr_printf_check( name, sizeof(name), NULL, "%s_%s.wksp", topo->app_name, wksp->name ) );
  fd_shmem_private_path( name, wksp->page_sz, path );
  int fd = open( path, (prot & PROT_WRITE) ? O_RDWR : O_RDONLY );
  if( FD_UNLIKELY( -1==fd ) ) FD_LOG_ERR(( "open(%s) failed (%i-%s)", path, errno, fd_io_strerror( errno ) ));
  void * mem = mmap( (void *)addr, wksp->page_cnt*wksp->page_sz, prot, MAP_SHARED|MAP_FIXED_NOREPLACE, fd, 0 );
  /* All tiles are threads of one process, and this is not the first */
  int again = mem==MAP_FAILED && errno==EEXIST && getpid()!=gettid();
  if( FD_UNLIKELY( mem!=(void *)addr && !again ) ) FD_LOG_ERR(( "mmap(%s,%#lx) failed (%i-%s)", path, addr, errno, fd_io_strerror( errno ) ));
  if( FD_UNLIKELY( close( fd ) ) ) FD_LOG_ERR(( "close(%s) failed (%i-%s)", path, errno, fd_io_strerror( errno ) ));
  return (uchar *)addr+obj->offset;
}

fd_exec_fission_shm_t *
fd_fission_attach( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile,
                   void * *               code ) {
  ulong shm_obj_id  = fd_pod_query_ulong( topo->props, "fission",     ULONG_MAX );
  ulong code_obj_id = fd_pod_query_ulong( topo->props, "fissioncode", ULONG_MAX );
  if( FD_LIKELY( shm_obj_id==ULONG_MAX || code_obj_id==ULONG_MAX ) ) return NULL;
  int records = !strcmp( tile->name, "jit" );
  if( records && tile->kind_id+1UL!=fd_topo_tile_name_cnt( topo, "jit" ) ) return NULL; /* one is enough, and only one can */

  int prot = records ? PROT_READ|PROT_WRITE : PROT_READ|PROT_EXEC;
  if( FD_UNLIKELY( getpid()!=gettid() ) ) prot = PROT_READ|PROT_WRITE|PROT_EXEC;
  *code = map_at( topo, code_obj_id, FISSION_CODE_ADDR, prot );
  fd_exec_fission_shm_t * shm = fd_exec_fission_shm_join( map_at( topo, shm_obj_id, FISSION_ADDR, PROT_READ|PROT_WRITE ) );
  FD_TEST( shm );
  return shm;
}
