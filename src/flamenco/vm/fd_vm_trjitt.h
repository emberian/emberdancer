#ifndef HEADER_fd_src_flamenco_vm_fd_vm_trjitt_h
#define HEADER_fd_src_flamenco_vm_fd_vm_trjitt_h

#include "fd_vm.h"
#include "fd_vm_jitcode.h"

/* fd_vm_trjitt runs sBPF programs as native code produced by an
   external JIT library.  There are two ways to use it:

     Shared   A compiler tile loads the library and publishes code in a
              shared region (fd_vm_jitcode.h).  Execution tiles call
              fd_vm_trjitt_attach before they enter their sandbox.  They
              never load the library and never compile.

     Private  The library is loaded into the executing process
              (fd_vm_trjitt_init) and compiles there, on background
              threads or in place.  For tests and benchmarks: none of it
              is possible inside a tile's sandbox.

   Until one of the two is called everything runs on the interpreter.
   Nothing happens at process start, whatever the environment holds.

   Private modes, by name (EMBERDANCER_VM_MODE for
   fd_vm_trjitt_init_from_env):
   - "tiered"  : Zero-stall 3-tier execution (default when EMBERDANCER_TRJITT_LIB
                 or TRJITT_LIB is configured). Cold calls enqueue a non-blocking
                 background compile job and execute immediately on Firedancer's
                 C interpreter (0.00 us compile stall). Background worker threads
                 compile hot contracts in Quick mode first (ordered by CU/call
                 heat), publish atomically, and promote hot contracts (>= 2M CU
                 or >= 64 calls) to Full in the background. Mega-ELFs with
                 >= EMBERDANCER_LAZY_SLOTS (default 500,000) sBPF slots
                 auto-tier to per-tile CabiLazy instances (0 cross-tile races,
                 on-demand basic-block compilation without monolithic Quick/Full
                 I-cache bloat).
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

struct fd_progcache;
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
  ulong lazy_compiles;
  ulong other_compiles;
  ulong lazy_calls;
  ulong tier2_promotions;
  ulong queue_drops;
  ulong evictions;
  ulong tls_recycled;
  ulong code_bytes;
  ulong max_exec_stall_ns;
  ulong scratch_clean_ticks; /* fd_tickcount ticks spent re-zeroing the per-depth scratch stack and heap */
  ulong digest_ticks;        /* fd_tickcount ticks spent hashing program code for the JIT cache key      */
  ulong scratch_bytes;       /* scratch bytes the re-zeroing looked at */
  ulong store_extends;       /* native stores past the part of the stack or heap open to them */
  ulong mem_verified;        /* EMBERDANCER_VERIFY_REGION_MEM: memory syscalls run both ways and compared, */
  ulong mem_refused;         /* and those that only the syscall itself could answer */
  ulong spec_compiles;       /* online hot-venue specializations published */
  ulong spec_fast_hits;      /* calls accelerated by Stage 1 SlotSpecFast */
  ulong spec_kind_hits;      /* calls accelerated by Stage 2 KindSynth */
  ulong spec_kind_handovers; /* Stage 2 transfers, including ordinary give-ups */
  ulong spec_kind_forward;   /* transfers from a certified cut, no undo */
  ulong spec_fast_direct;    /* Stage 1 transfers into a shared base */
  ulong spec_guard_misses;   /* pre-guard misses falling through to 1-to-1 base native image */
  ulong spec_verified;       /* --verify lockstep specialized vs 1-to-1 runs compared */
};
typedef struct fd_vm_trjitt_stats fd_vm_trjitt_stats_t;

FD_PROTOTYPES_BEGIN

/* Pure C interpreter entrypoint (never dispatches to trjitt). */
int
fd_vm_exec_notrace_interp( fd_vm_t * vm );

/* The same, and lists the starts of the blocks it enters in run->start.
   A call of another program from inside vm must not end up here again. */
int
fd_vm_exec_blocks_interp( fd_vm_t *             vm,
                          fd_vm_jitcode_run_t * run );

/* Execute vm without a progcache record (used by fd_vm_exec_notrace and
   standalone VM unit tests). Hashes bytecode + configuration on lookup when
   trjitt is active, or delegates to fd_vm_exec_notrace_interp. */
int
fd_vm_trjitt_exec_notrace( fd_vm_t * vm );

/* Execute vm, whose program is the one in rec.  Used by bpf_execute. */
int
fd_vm_trjitt_exec_progcache( fd_vm_t *                       vm,
                             struct fd_progcache_rec const * rec );

/* fd_vm_trjitt_prefetch fetches the beginning of the native code of
   rec's program, if it has any, into this core's cache.  Call it while
   there is still something else to do before the program runs. */
void
fd_vm_trjitt_prefetch( struct fd_progcache_rec const * rec );

/* fd_vm_trjitt_prewarm submits rec for low-priority background native
   compilation on shared jit tiles (no-op if already compiled, pending,
   rejected, or exceeding the mega-ELF lazy threshold). */
void
fd_vm_trjitt_prewarm( struct fd_progcache const *     progcache,
                      struct fd_progcache_rec const * rec,
                      uint                            syscall_set );

/* fd_vm_trjitt_flush flushes any thread-local buffered native execution
   heat to the shared jitcode control region. */
void
fd_vm_trjitt_flush( void );

/* fd_vm_trjitt_attach makes this process run programs from the given
   shared code region.  code is mapped read-execute, ctl read-write.
   Allocates the calling thread's buffers and reader slot, so a
   single-threaded tile makes no system call afterwards.  Returns 0, or
   -1 if the regions are unusable, in which case the process stays on
   the interpreter. */
int
fd_vm_trjitt_attach( fd_vm_jitcode_t const * code,
                     fd_vm_jitcode_ctl_t *   ctl );

/* fd_vm_trjitt_compiler loads the library at lib_path and describes it
   as a compiler for fd_vm_jitcode_svc_init.  out->id covers the library
   file and the CPU's features.  Returns NULL on failure (logged). */
fd_vm_jitcode_compiler_t *
fd_vm_trjitt_compiler( fd_vm_jitcode_compiler_t * out,
                       char const *               lib_path );

/* fd_vm_trjitt_compiler_warm compiles a trivial program at both tiers,
   which starts the library's runtime, and runs a few to find out
   compiler->frame_{base,sz} and whether the library handles accounts
   that grow.  Returns 1 on success, 0 if the compiler does not work or
   is too old to be used. */
int
fd_vm_trjitt_compiler_warm( fd_vm_jitcode_compiler_t * compiler );

/* fd_vm_trjitt_init loads the library at lib_path (NULL: linked into
   the process) for private use in the given mode, with workers
   background compile threads in "tiered" mode.  Returns 0 on success or
   if the mode is "interp".  A library that is not there or is not the
   one this program was built for ends the process.  Returns -1 if it
   does not work on this machine, in which case the process stays on the
   interpreter. */
int
fd_vm_trjitt_init( char const * lib_path,
                   char const * mode_str,
                   uint         workers );

/* fd_vm_trjitt_init_from_env calls fd_vm_trjitt_init with the library
   named by EMBERDANCER_TRJITT_LIB (or TRJITT_LIB), if there is one. */
int
fd_vm_trjitt_init_from_env( void );

/* Ends compilation for the life of the process: waits up to
   drain_timeout_ms for queued background compiles, stops and joins the
   background workers, and from then on runs every program that has no
   native code yet on the C interpreter.  Programs compiled before the
   call keep running natively.  A tile calls this after it has warmed
   what it wants and before it installs its seccomp filter, since
   compiling in process needs mmap, mprotect(PROT_EXEC) and futex
   wakes, none of which the tile filters allow. */
void
fd_vm_trjitt_seal_for_sandbox( ulong drain_timeout_ms );

/* Enable or disable runtime region-memory differential verification. */
void
fd_vm_trjitt_set_verify_region_mem( int verify );

/* Enable or disable online hot-venue specialization (Stage 1 SlotSpecFast + Stage 2 KindSynth). */
void
fd_vm_trjitt_set_online_specialize( int enable );

/* Enable or disable runtime lockstep verification of specialized venue execution against 1-to-1 execution. */
void
fd_vm_trjitt_set_verify_specialize( int verify );

/* Query current mode. */
int
fd_vm_trjitt_mode( void );

/* fd_vm_trjitt_lib_handle returns the dlopen handle of the JIT library,
   which holds more than the JIT, or NULL if none is loaded. */
void *
fd_vm_trjitt_lib_handle( void );

/* Snapshot runtime counters. */
void
fd_vm_trjitt_get_stats( fd_vm_trjitt_stats_t * out );

/* Reset counters (for benchmark measurement windows). */
void
fd_vm_trjitt_reset_stats( void );

/* Wait for currently queued background compilation jobs to drain (for
   deterministic promotion unit tests; never called on the runtime path).
   Returns 1 if they have, 0 if timeout_ms went by first. */
int
fd_vm_trjitt_wait_idle( ulong timeout_ms );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_vm_fd_vm_trjitt_h */
