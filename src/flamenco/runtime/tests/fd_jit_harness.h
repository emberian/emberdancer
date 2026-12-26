#ifndef HEADER_fd_src_flamenco_runtime_tests_fd_jit_harness_h
#define HEADER_fd_src_flamenco_runtime_tests_fd_jit_harness_h

/* fd_jit_harness runs the shared native code service (fd_vm_jitcode.h)
   inside one process: the regions a validator puts in workspaces are
   anonymous files mapped twice, read-write for the compiler threads and
   read-execute for everyone else, and the jit tile's loop runs on
   background threads. */

#include "../../vm/fd_vm_jitcode.h"

struct fd_jit_harness;
typedef struct fd_jit_harness fd_jit_harness_t;

FD_PROTOTYPES_BEGIN

/* fd_jit_harness_new loads the JIT library at lib_path, starts threads
   compiler threads serving programs of progcache and attaches the
   process to the code region.  cpus lists the CPUs the threads may use
   ("16-23", NULL: any).  store_path names the on-disk code store (NULL:
   none; used by the first thread).  Returns NULL on failure (logged). */
fd_jit_harness_t *
fd_jit_harness_new( char const *                lib_path,
                    fd_progcache_join_t const * progcache,
                    uint                        policy,
                    ulong                       code_sz,
                    uint                        threads,
                    char const *                cpus,
                    char const *                store_path );

void
fd_jit_harness_delete( fd_jit_harness_t * h );

fd_vm_jitcode_t const *
fd_jit_harness_code( fd_jit_harness_t const * h );

/* Waits until the compilers have nothing to do.  Programs that have not
   run enough to be worth a compile do not count. */
void
fd_jit_harness_wait_idle( fd_jit_harness_t * h );

/* The same, after every program that ran and has no native code yet was
   compiled, whether it pays or not */
void
fd_jit_harness_prewarm_wait_idle( fd_jit_harness_t * h );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_runtime_tests_fd_jit_harness_h */
