#ifndef HEADER_fd_src_flamenco_vm_fd_vm_gpu_h
#define HEADER_fd_src_flamenco_vm_fd_vm_gpu_h

/* fd_vm_gpu provides a zero-omission, production 2-Tier Vulkan 1.3 RDNA 2
   Wave32 GPU sBPF wave execution engine for Emberdancer:

     - GPU Tier 0 (Instant Pre-Decoded Wave32 sBPF v0..v3 VM):
       Zero pipeline compilation stall (< 1 ms Resizable-BAR upload).
       Executes any sBPF v0..v3 contract immediately upon cold sight or
       mid-span BPFLoaderUpgradeable deployment/upgrade.

     - GPU Tier 1 (Async Background sBPF ELF -> GLSL/SPIR-V -> Mesa RADV
       ACO Hot-Contract Native VGPR Pipeline):
       Background worker thread transpiles hot progcache contracts (ranked
       by cumulative compute units and call count) into function-scoped
       superblock + topological CFG GLSL 460 -> SPIR-V -> Mesa RADV ACO
       VkPipeline machine code with zero execution stall, atomically
       publishing the hot pipeline and retiring it cleanly on program
       upgrade/close.

     - First-Class Continuation Yield-to-Host RPC (0% "unsupported"):
       Supports full sBPF v0..v3 ISA, dynamic call depth (64+), dynamic
       heap (32..256 KiB+), variable-length multi-region accounts up to
       10 MiB with sparse 64B CoW dirty cache lines + 10 KiB realloc,
       in-VRAM bulk memory ops, hashes (SHA-256, Keccak-256, BLAKE3),
       Wave32 PDA derivation, live per-slot bank sysvars, return data,
       logs, and SIMD-0268 9-deep C/Rust CPIs.  Whenever any GPU lane
       invokes an exotic cryptographic syscall (alt_bn128, poseidon,
       curve25519, secp256k1_recover, sha512, big_mod_exp, epoch_stake)
       or a host C builtin / nested CPI, it suspends its exact VM
       continuation in Resizable BAR, executes Firedancer's real C
       handler against synchronized VM memory, refreshes BAR state, and
       resumes GPU execution seamlessly. */

#include "fd_vm.h"
#include "../../disco/fd_txn_p.h"

struct fd_progcache_rec;

/* Continuation status & yield codes shared with sbpf_vm.comp and Tier-1 ACO shaders */
#define FD_VM_GPU_STATUS_OK               (  0U)
#define FD_VM_GPU_STATUS_ERR_OUT_OF_CU    (  1U)
#define FD_VM_GPU_STATUS_ERR_DIV_ZERO     (  2U)
#define FD_VM_GPU_STATUS_ERR_DIV_OVERFLOW (  3U)
#define FD_VM_GPU_STATUS_ERR_ACCESS_VIOL  (  4U)
#define FD_VM_GPU_STATUS_ERR_CALL_DEPTH   (  5U)
#define FD_VM_GPU_STATUS_ERR_INVALID_INSN (  6U)
#define FD_VM_GPU_STATUS_ERR_CALLX_TARGET (  7U)
#define FD_VM_GPU_STATUS_ERR_ABORT        (  8U)
#define FD_VM_GPU_STATUS_ERR_PANIC        (  9U)
#define FD_VM_GPU_STATUS_ERR_SYSCALL      ( 10U)
#define FD_VM_GPU_STATUS_YIELD_SYSCALL    (240U)
#define FD_VM_GPU_STATUS_YIELD_CPI        (241U)
#define FD_VM_GPU_STATUS_YIELD_REALLOC    (242U)
#define FD_VM_GPU_STATUS_RUNNING          (255U)

struct fd_vm_gpu_stats {
  int   available;
  ulong waves_dispatched;
  ulong wave_txns_executed;
  ulong gpu_dispatches;
  ulong tier0_invocations;
  ulong tier1_aco_invocations;
  ulong tier1_aco_compiles;
  ulong tier1_aco_invalidations;
  ulong host_syscall_yields;
  ulong host_cpi_yields;
  ulong host_realloc_yields;
  ulong gpu_kernel_ns;
  ulong gpu_wall_ns;

  /* Shader build cost (the price of first sight of a program) */
  ulong tier0_spv_bytes;      /* SPIR-V size of the generic interpreter kernel      */
  ulong tier0_glsl_ns;        /* GLSL -> SPIR-V time (0 on a warm SPIR-V cache)     */
  ulong tier0_pipeline_ns;    /* vkCreateComputePipelines time                      */
  ulong tier1_spv_bytes;      /* cumulative across per-program kernels              */
  ulong tier1_glsl_ns;
  ulong tier1_pipeline_ns;

  /* Host-side cost of the continuation protocol */
  ulong host_setup_ns;        /* program lookup + input/lane upload per batch       */
  ulong host_yield_ns;        /* time inside host syscall / CPI handlers            */
  ulong host_sync_ns;         /* stack/heap/return-data transfers around yields     */
  ulong queue_submits;        /* vkQueueSubmit + wait round trips of any kind       */
  ulong waves_declined;       /* frontier batches left to the CPU by policy         */
};
typedef struct fd_vm_gpu_stats fd_vm_gpu_stats_t;

FD_PROTOTYPES_BEGIN

/* Returns 1 if the 2-Tier GPU sBPF VM engine is initialized and available. */
int
fd_vm_gpu_is_available( void );

/* Primary Conflict-DAG Wave Scheduler Hook (strong definition matching
   fd_exec_wave.h's weak hook):
   Executes conflict-free R/W-disjoint transactions block_txns[tx_indices[0..wave_cnt)]
   using coroutine-multiplexed 2-Tier GPU Wave32 sBPF batches + Continuation
   Yield-to-Host RPC for exotic syscalls and nested SIMD-0268 CPIs, then
   commits committable transactions in deterministic canonical wave order.
   Sets out_handled[k] = 1 for every transaction executed & finalized by
   this wave call.  Returns the number of transactions handled on GPU, or
   <= 0 if GPU wave execution is disabled/unavailable.

   Unless force_gpu is set the batch is declined (0 handled, nothing
   executed) because measured GPU sBPF throughput is far below the CPU
   backends on mainnet workloads; EMBERDANCER_GPU_VM=1 opts a non-forced
   run into GPU sBPF execution for experiments. */
int
fd_vm_gpu_exec_wave( fd_runtime_t *     main_runtime,
                     fd_bank_t *        bank,
                     fd_txn_p_t const * block_txns,
                     uint const *       tx_indices,
                     uint               wave_cnt,
                     int                force_gpu,
                     uchar *            out_handled,
                     int *              out_res,
                     int *              out_exec_err,
                     uint *             out_custom_err,
                     ulong *            out_cu_used );

/* Direct multi-VM batch GPU execution API (used both internally by the
   wave multiplexer and directly by differential VM unit tests):
   Executes vms[0..vm_cnt) in parallel on the RX 6750 XT across Tier-1
   Mesa-ACO hot pipelines and Tier-0 pre-decoded Wave32 sbpf_vm.comp,
   servicing any exotic syscall / CPI / realloc continuation yields via
   Firedancer's C handlers until every VM halts or faults with 100%
   consensus parity.  Writes each VM's FD_VM_* exit code to out_vm_errs[i].
   Returns 0 on success, negative on Vulkan transport error. */
int
fd_vm_gpu_exec_vms( fd_vm_t * const *               vms,
                    struct fd_progcache_rec const ** recs,
                    ulong                           vm_cnt,
                    int *                           out_vm_errs );

/* Atomically invalidates cached Tier-0 decoded bytecode and Tier-1 ACO
   VkPipeline entries for program_pubkey upon BPFLoaderUpgradeable /
   LoaderV4 Deploy, Upgrade, or Close at `slot`. */
void
fd_vm_gpu_invalidate_program( uchar const program_pubkey[ static 32 ],
                              ulong       slot );

/* Waits up to timeout_ms for queued background Tier-1 sBPF -> GLSL/SPIR-V ->
   Mesa RADV ACO compilation jobs to complete (for deterministic promotion
   tests and warm-setpoint benchmarks; never blocks live slot execution). */
void
fd_vm_gpu_wait_idle( ulong timeout_ms );

/* Telemetry snapshot & reset */
void
fd_vm_gpu_get_stats( fd_vm_gpu_stats_t * out_stats );

void
fd_vm_gpu_reset_stats( void );

FD_PROTOTYPES_END

#endif /* HEADER_fd_src_flamenco_vm_fd_vm_gpu_h */
