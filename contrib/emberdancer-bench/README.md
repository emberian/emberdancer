# Emberdancer Zero-Stall 3-Tier `trjitt` VM Benchmark & Verification Suite

This directory provides reproducible verification and performance benchmarks for `emberdancer`'s native `trjitt` VM integration (`src/flamenco/vm/fd_vm_trjitt.{h,c}`) against Firedancer's C interpreter across real Solana mainnet block captures (`evidence.tsv`).

## Runtime Configuration (`fd_vm_trjitt`)

`emberdancer` compiles cleanly with zero build-time dependency on Lean or `trjitt` and loads `libleansvm_jit.so` dynamically via `dlopen`:

- `EMBERDANCER_TRJITT_LIB` (or `TRJITT_LIB`): Path to `libleansvm_jit.so`. When unset, `emberdancer` runs Firedancer's C interpreter (`fd_vm_exec_notrace_interp`).
- `EMBERDANCER_VM_MODE`:
  - `tiered` *(default when `EMBERDANCER_TRJITT_LIB` / `TRJITT_LIB` is set)*: **Zero-stall lock-free 3-tier execution**. Cold contracts enqueue a non-blocking compile hint onto background JIT worker threads (dropping hints without blocking if the queue is saturated) and execute immediately on `fd_vm_exec_notrace_interp` (`0.00 us` compile stall). Background threads compile hot contracts in `Quick` mode first (ordered by cumulative CU and call heat), publish atomically, and promote hot contracts (`>= 2,000,000` CU or `>= 64` calls) to `Full` in the background with quiescent-state RCU retirement.
  - `quick` | `compact` | `lazy` | `full`: Synchronous compilation on first sight, cached lock-free thereafter.
  - `interp`: Pure C interpreter.
- `EMBERDANCER_JIT_WORKERS`: Background compiler driver thread count (default `2`).
- `EMBERDANCER_JIT_CPUS`: Optional Linux CPU affinity list for background JIT and Lean task threads (e.g. `4-11,16-23`); automatically excludes the main execution CPU when unset.
- `EMBERDANCER_TIER2_CU` / `EMBERDANCER_TIER2_CALLS`: Tier-1 (`Quick`) to Tier-2 (`Full`) promotion thresholds (defaults: `2000000` CU, `64` calls).
- `EMBERDANCER_MAX_CPI_DEPTH` / `EMBERDANCER_MAX_CALL_DEPTH`: Dynamic protocol scaling limits for per-thread pre-zeroed scratch frames (default `64`, above SIMD-0268 depth `9`) and sBPF call depth (default `64`).

## Building & Running Unit Tests

```bash
make -j MACHINE=linux_clang_zen5 CC=clang-21 \
  test_vm_interp test_vm_instr test_cpi_semantics test_vm_trjitt libfd_exec_sol_compat.so

OBJDIR="$(make --silent MACHINE=linux_clang_zen5 CC=clang-21 objdir)"
EMBERDANCER_TRJITT_LIB=/path/to/libleansvm_jit.so EMBERDANCER_VM_MODE=quick  "$OBJDIR/unit-test/test_vm_interp"
EMBERDANCER_TRJITT_LIB=/path/to/libleansvm_jit.so EMBERDANCER_VM_MODE=quick  "$OBJDIR/unit-test/test_vm_instr"
EMBERDANCER_TRJITT_LIB=/path/to/libleansvm_jit.so EMBERDANCER_VM_MODE=quick  "$OBJDIR/unit-test/test_cpi_semantics"
EMBERDANCER_TRJITT_LIB=/path/to/libleansvm_jit.so EMBERDANCER_VM_MODE=tiered "$OBJDIR/unit-test/test_vm_trjitt"
```

## Mainnet Block & 16-Slot Streaming Chain Replay

```bash
# 1. Warm Single Block 482,653,434 (1 cold + 10 warm repetitions)
SOLCAP_DIR=/path/to/caps/block-482653434 \
EMBERDANCER_TRJITT_LIB=/path/to/libleansvm_jit.so \
EMBERDANCER_VM_MODE=tiered \
EMBERDANCER_VM_REPORT=1 \
python3 contrib/emberdancer-bench/bench_mainnet.py \
  "$OBJDIR/lib/libfd_exec_sol_compat.so" 482653434 1 11 /tmp/emberdancer-effects

# 2. Cold + Streaming 16-Slot Consecutive Mainnet Chain (482,658,242..482,658,257)
SOLCAP_DIR=/path/to/caps/chain2-482658242 \
EMBERDANCER_TRJITT_LIB=/path/to/libleansvm_jit.so \
EMBERDANCER_VM_MODE=tiered \
EMBERDANCER_VM_REPORT=1 \
python3 contrib/emberdancer-bench/bench_mainnet.py \
  "$OBJDIR/lib/libfd_exec_sol_compat.so" 482658242 16 1 /tmp/emberdancer-effects
```
