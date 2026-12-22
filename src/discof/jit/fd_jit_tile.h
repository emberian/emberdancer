#ifndef HEADER_fd_src_discof_jit_fd_jit_tile_h
#define HEADER_fd_src_discof_jit_fd_jit_tile_h

/* The jit tile compiles sBPF programs to native code for the execution
   tiles, through the shared regions of flamenco/vm/fd_vm_jitcode.h.
   Topology objects (present only if native code is enabled):

     jitcode  read-write in jit tiles, read-execute in execution tiles
     jitctl   read-write in both

   One of them also records the paths that execution tiles keep for
   chains of transactions (flamenco/runtime/fd_exec_fission.h).  If that
   is enabled there are two more:

     fission      read-write in replay, execution and jit tiles
     fissioncode  read-write in the jit tile, read-execute in execution
                  tiles */

#include "../../disco/topo/fd_topo.h"
#include "../../flamenco/runtime/fd_exec_fission.h"

FD_PROTOTYPES_BEGIN

/* fd_jit_attach makes an execution tile run programs from the shared
   code region.  Call it from privileged_init: it makes the tile's
   read-only mapping of the region executable, which no tile's sandbox
   allows later.  Does nothing if the topology has no jit tile. */
void
fd_jit_attach( fd_topo_t const * topo );

/* fd_fission_attach maps the memory for kept paths where all tiles that
   execute and record find it at the same addresses.  Call it from
   privileged_init.  Sets *code to the paths' native code.  Returns NULL
   if the topology has none or it is not for this tile. */
fd_exec_fission_shm_t *
fd_fission_attach( fd_topo_t const *      topo,
                   fd_topo_tile_t const * tile,
                   void * *               code );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_discof_jit_fd_jit_tile_h */
