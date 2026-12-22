#include "fd_vm_base.h"
#include "fd_vm_private.h"
#include "fd_vm_trjitt.h"
#include "fd_vm_taint.h"
#include "../../ballet/murmur3/fd_murmur3.h"
#include "../runtime/fd_exec_workload.h"
#include "../runtime/tests/fd_dump_pb.h"

FD_TL void (*fd_vm_mvcc_tls_access_hook)( ulong haddr, ulong sz, uchar is_write ) = NULL;
FD_TL int  (*fd_vm_mvcc_tls_filter_hook)( fd_vm_t const * vm )                    = NULL;
FD_TL int  fd_vm_mvcc_tls_runtime_access                                          = 0;

int
fd_vm_exec_notrace_interp( fd_vm_t * vm ) {

# undef FD_VM_INTERP_EXE_TRACING_ENABLED
# undef FD_VM_INTERP_MVCC_TRACKING_ENABLED

  ulong const * FD_RESTRICT text = vm->text;

  int err = FD_VM_SUCCESS;

  /* Run the VM */
# include "fd_vm_interp_core.c"

  return err;
}

static int
fd_vm_exec_taint( fd_vm_t * vm ) {

# undef FD_VM_INTERP_EXE_TRACING_ENABLED
# define FD_VM_INTERP_TAINT_ENABLED 1

  ulong const * FD_RESTRICT text  = vm->text;
  fd_vm_taint_t *           taint = fd_vm_taint_tls;

  int err = FD_VM_SUCCESS;

  fd_vm_taint_begin( taint, vm );

# include "fd_vm_interp_core.c"

# undef FD_VM_INTERP_TAINT_ENABLED

  return err;
}

int
fd_vm_exec_mvcc_tracked( fd_vm_t * vm ) {

  if( FD_UNLIKELY( fd_vm_taint_tls ) ) return fd_vm_exec_taint( vm );

# undef FD_VM_INTERP_EXE_TRACING_ENABLED
# define FD_VM_INTERP_MVCC_TRACKING_ENABLED 1

  ulong const * FD_RESTRICT text = vm->text;

  int err = FD_VM_SUCCESS;

  /* Run the VM with 64B sub-account input-region access tracking */
# include "fd_vm_interp_core.c"

# undef FD_VM_INTERP_MVCC_TRACKING_ENABLED

  return err;
}

int
fd_vm_exec_notrace( fd_vm_t * vm ) {
  if( FD_UNLIKELY( fd_vm_mvcc_tls_access_hook &&
                   (!fd_vm_mvcc_tls_filter_hook || fd_vm_mvcc_tls_filter_hook( vm )) ) ) {
    return fd_vm_exec_mvcc_tracked( vm );
  }
  if( FD_UNLIKELY( fd_vm_gpu_tls_exec_hook ) ) return fd_vm_gpu_tls_exec_hook( vm, NULL );
  return fd_vm_trjitt_exec_notrace( vm );
}

int
fd_vm_exec_trace( fd_vm_t * vm ) {

# define FD_VM_INTERP_EXE_TRACING_ENABLED 1

  ulong const * FD_RESTRICT text = vm->text;

  int err = FD_VM_SUCCESS;

  /* Run the VM */
# include "fd_vm_interp_core.c"

# undef FD_VM_INTERP_EXE_TRACING_ENABLED

  return err;
}
