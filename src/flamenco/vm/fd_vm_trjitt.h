#ifndef HEADER_fd_src_flamenco_vm_fd_vm_trjitt_h
#define HEADER_fd_src_flamenco_vm_fd_vm_trjitt_h

#include "fd_vm.h"

/* Execution modes selectable via EMBERDANCER_VM_MODE (or TRJITT_OPT_PRESET):
   - "tiered"  : Zero-stall 3-tier execution (default when EMBERDANCER_TRJITT_LIB
                 or TRJITT_LIB is configured). Cold calls enqueue a non-blocking
                 background compile job and execute immediately on Firedancer's
                 C interpreter (0.00 us compile stall). Background worker threads
                 compile hot contracts in Quick mode first (ordered by CU/call
                 heat), publish atomically, and promote hot contracts (>= 2M CU
                 or >= 64 calls) to Full in the background.
   - "quick"   : Synchronous Quick compilation on first sight, cached thereafter.
   - "compact" : Synchronous Compact compilation on first sight, cached thereafter.
   - "lazy"    : Synchronous Lazy on-the-fly compilation on first sight.
   - "full"    : Synchronous Full compilation on first sight, cached thereafter.
   - "interp"  : Pure Firedancer C interpreter (default when no JIT library is set). */

#define FD_VM_TRJITT_MODE_INTERP  (0)
#define FD_VM_TRJITT_MODE_TIERED  (1)
#define FD_VM_TRJITT_MODE_QUICK   (2)
#define FD_VM_TRJITT_MODE_COMPACT (3)
#define FD_VM_TRJITT_MODE_LAZY    (4)
#define FD_VM_TRJITT_MODE_FULL    (5)

struct fd_progcache_rec;

struct fd_vm_trjitt_stats {
  int   mode;
  int   lib_loaded;
  uint  bg_workers;
  ulong total_calls;
  ulong tier0_interp_calls;
  ulong native_calls;
  ulong quick_compiles;
  ulong full_compiles;
  ulong other_compiles;
  ulong tier2_promotions;
  ulong queue_drops;
  ulong code_bytes;
  ulong max_exec_stall_ns;
};
typedef struct fd_vm_trjitt_stats fd_vm_trjitt_stats_t;

FD_PROTOTYPES_BEGIN

/* Pure C interpreter entrypoint (never dispatches to trjitt). */
int
fd_vm_exec_notrace_interp( fd_vm_t * vm );

/* Execute vm without a progcache record (used by fd_vm_exec_notrace and
   standalone VM unit tests). Hashes bytecode + configuration on lookup when
   trjitt is active, or delegates to fd_vm_exec_notrace_interp. */
int
fd_vm_trjitt_exec_notrace( fd_vm_t * vm );

/* Fast O(1) progcache-keyed execution entrypoint used by bpf_execute.
   Avoids bytecode hashing by keying on (prog_pubkey, deploy_slot, feature_slot,
   text_sz, text_off, entry_pc, sbpf_version, syscall_set). */
int
fd_vm_trjitt_exec_progcache( fd_vm_t *                       vm,
                             struct fd_progcache_rec const * rec );

/* Query current mode (initializes dlopen / worker pool on first call). */
int
fd_vm_trjitt_mode( void );

/* Snapshot runtime counters. */
void
fd_vm_trjitt_get_stats( fd_vm_trjitt_stats_t * out );

/* Reset counters (for benchmark measurement windows). */
void
fd_vm_trjitt_reset_stats( void );

/* Wait for currently queued background compilation jobs to drain (for
   deterministic promotion unit tests; never called on the runtime path). */
void
fd_vm_trjitt_wait_idle( ulong timeout_ms );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_vm_fd_vm_trjitt_h */
