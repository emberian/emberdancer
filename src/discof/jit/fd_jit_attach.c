#define _GNU_SOURCE
#include "fd_jit_tile.h"
#include "../../flamenco/vm/fd_vm_trjitt.h"
#include "../../util/pod/fd_pod.h"

#include <errno.h>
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
