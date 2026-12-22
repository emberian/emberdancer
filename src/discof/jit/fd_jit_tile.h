#ifndef HEADER_fd_src_discof_jit_fd_jit_tile_h
#define HEADER_fd_src_discof_jit_fd_jit_tile_h

/* The jit tile compiles sBPF programs to native code for the execution
   tiles, through the shared regions of flamenco/vm/fd_vm_jitcode.h.
   Topology objects (present only if native code is enabled):

     jitcode  read-write in jit tiles, read-execute in execution tiles
     jitctl   read-write in both */

#include "../../disco/topo/fd_topo.h"

FD_PROTOTYPES_BEGIN

/* fd_jit_attach makes an execution tile run programs from the shared
   code region.  Call it from privileged_init: it makes the tile's
   read-only mapping of the region executable, which no tile's sandbox
   allows later.  Does nothing if the topology has no jit tile. */
void
fd_jit_attach( fd_topo_t const * topo );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_discof_jit_fd_jit_tile_h */
