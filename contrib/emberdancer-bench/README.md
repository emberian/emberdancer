# Native sBPF execution: benchmarks and verification

Tools that replay real Solana mainnet blocks through this tree with
programs running natively or on the interpreter, and compare results.

## Runtime configuration

Nothing here has a build-time dependency on the JIT compiler library
(`libleansvm_jit.so`).

A validator is configured in its TOML file, section
`[development.emberdancer]`: `jit` tiles load the library and share the
code they produce with the execution tiles. It reads none of the
variables below.

The replay harness and the unit tests are configured by environment
variables, read once when they start:

- `EMBERDANCER_TRJITT_LIB` (or `TRJITT_LIB`): path of the library. Unset
  means the interpreter.
- `EMBERDANCER_VM_MODE`:
  - `tiered` (default with a library): a program is interpreted until a
    background thread has compiled it with the quick compiler, and
    compiled again with the optimizing one after 64 calls or 2,000,000
    compute units. The replay harness does this through the same shared
    code region the validator's tiles use; unit tests keep the code
    private to the process.
  - `quick`, `compact`, `lazy`, `full`: compile in place on first use.
    Unit tests and benchmarks only.
  - `interp`: the interpreter.
- `EMBERDANCER_JIT_WORKERS`: background compiler threads (default 3).
- `EMBERDANCER_JIT_CPUS`: CPUs they may use, e.g. `4-11,16-23`.
- `EMBERDANCER_JIT_POLICY` (replay harness): `quick` or `full` limits the
  shared code region to one compiler.
- `EMBERDANCER_JIT_STORE` (replay harness): file that keeps compiled code
  between runs.
- `EMBERDANCER_JIT_SAMPLE=N` (replay harness): interpret one call in N to
  see which blocks a program runs and lay its code out by that (default 64,
  0: never). To learn before a timed run, replay earlier blocks with 1 into
  the store, then time with 0.
- `EMBERDANCER_JIT_SCRATCH_CHECK=1`: after every native run, check that
  clearing the program's stack and heap missed nothing. Aborts if it did.
- `EMBERDANCER_VM_REPORT=1`: print call, compile and token transfer
  counts at exit.
- `EMBERDANCER_ACCT_PREFETCH=1|2|3` (default 0): prefetch the accounts of
  a transaction about to become runnable, from the worker that releases
  it (1), from idle workers (2), or both.
- `EMBERDANCER_TXN_TRACE=1`, `EMBERDANCER_EDGE_CENSUS=1|2`: one line per
  transaction, or per block on how much of its serialization is real
  (`src/flamenco/runtime/fd_exec_census.h`).

sBPF call depth is a protocol constant and cannot be configured.

- `EMBERDANCER_WORKLOAD_CENSUS=1`, `EMBERDANCER_WORKLOAD_OUT=<file>`:
  record calls, system calls, times and dependency chains, which
  `workload_census.py` turns into the tables of
  [MAINNET_WORKLOAD_200SLOT.md](../../docs/MAINNET_WORKLOAD_200SLOT.md).
- `EMBERDANCER_VERIFY_REGION_MEM=1`: check every memory system call that
  is answered from the region table against the general path.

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

## Stress blocks and the token instruction check

`defi_gauntlet.py` builds blocks of 2,048 to 16,384 real swaps from a
captured chain and compares configurations on them.
`token_fastpath_fuzz.py` checks token instructions that run directly
against the VM.
A tenth of its keys agree with another one in some of their four words,
because the programs compare keys by words and what that costs depends
on which agree, and 1 case in 20 has another rent exemption threshold.
`--base FILE` keeps what it reads from the capture, so later runs start
in a second.
Results and commands: [DEFI_GAUNTLET_REPORT.md](../../docs/DEFI_GAUNTLET_REPORT.md).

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
