#include "fd_vm_base.h"
#include "fd_vm_private.h"
#include "fd_vm_trjitt.h"
#include "fd_vm_taint.h"
#include "../runtime/fd_exec_payer.h"
#include "../../ballet/murmur3/fd_murmur3.h"
#include "../runtime/fd_exec_workload.h"
#include "../runtime/tests/fd_dump_pb.h"

FD_TL void (*fd_vm_mvcc_tls_access_hook)( ulong haddr, ulong sz, uchar is_write ) = NULL;
FD_TL int  (*fd_vm_mvcc_tls_filter_hook)( fd_vm_t const * vm )                    = NULL;
FD_TL int  fd_vm_mvcc_tls_runtime_access                                          = 0;

int
fd_vm_exec_notrace_interp( fd_vm_t * vm ) {
  fd_exec_payer_interpreted();

# undef FD_VM_INTERP_EXE_TRACING_ENABLED
# undef FD_VM_INTERP_MVCC_TRACKING_ENABLED

  ulong const * FD_RESTRICT text = vm->text;

  int err = FD_VM_SUCCESS;

  /* Run the VM */
# include "fd_vm_interp_core.c"

  return err;
}

/* Slots of the blocks a run has entered, by hash.  Half full at most.
   The upper half of an entry is the number of the run that wrote it, so
   that a run starts with an empty table without clearing it; the lower
   half is the index in run->start, plus one.  Neighbouring blocks share
   a cache line: a short run touches little of the table. */
#define BLOCK_SEEN_LG_CNT (16)
#define BLOCK_SEEN_CNT    (1UL<<BLOCK_SEEN_LG_CNT)
FD_STATIC_ASSERT( BLOCK_SEEN_CNT>=2UL*FD_VM_JITCODE_RUN_BLOCK_MAX, block_seen );
FD_STATIC_ASSERT( FD_VM_JITCODE_RUN_BLOCK_MAX<=USHORT_MAX,         block_seen );
static FD_TL uint block_seen[ BLOCK_SEEN_CNT ];
static FD_TL uint block_seen_run; /* in [1,USHORT_MAX] during a run */

static inline ulong
fd_vm_block_slot( ulong pc ) {
  return ( ( ( ( pc>>4 )*0x9e3779b97f4a7c15UL )>>( 68-BLOCK_SEEN_LG_CNT ) )<<4 ) | ( pc&15UL );
}

static inline void
fd_vm_block_enter( fd_vm_jitcode_run_t * run,
                   ulong                 pc ) {
  if( FD_UNLIKELY( run->cnt>=FD_VM_JITCODE_RUN_BLOCK_MAX ) ) return;
  ulong h = fd_vm_block_slot( pc );
  while( ( block_seen[ h ]>>16 )==block_seen_run ) {
    if( FD_LIKELY( run->start[ ( block_seen[ h ]&USHORT_MAX )-1UL ]==(uint)pc ) ) return;
    h = ( h+1UL )&( BLOCK_SEEN_CNT-1UL );
  }
  run->start[ run->cnt++ ] = (uint)pc;
  block_seen[ h ] = ( block_seen_run<<16 ) | run->cnt;
}

int
fd_vm_exec_blocks_interp( fd_vm_t *             vm,
                          fd_vm_jitcode_run_t * run ) {
  fd_exec_payer_interpreted();

# undef FD_VM_INTERP_EXE_TRACING_ENABLED
# define FD_VM_INTERP_BLOCKS_ENABLED 1

  ulong const * FD_RESTRICT text = vm->text;

  int err = FD_VM_SUCCESS;
  if( FD_UNLIKELY( block_seen_run>=USHORT_MAX ) ) {
    fd_memset( block_seen, 0, sizeof(block_seen) );
    block_seen_run = 0U;
  }
  block_seen_run++;
  run->cnt = 0U;

# include "fd_vm_interp_core.c"

# undef FD_VM_INTERP_BLOCKS_ENABLED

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
