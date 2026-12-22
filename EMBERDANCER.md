# Emberdancer

Emberdancer is a set of execution-layer additions on top of Firedancer.
Everything here is experimental: it is exercised through the block
harness (`libfd_exec_sol_compat.so`) and unit tests, not through a
running validator.

This file says what exists, what was measured, and what is known to be
wrong or unfinished. Numbers come from
`contrib/emberdancer-bench/SPAN_BENCHMARK_REPORT.md` and
`contrib/emberdancer-bench/SINGLE_POOL_REPORT.md`; both state the
machine load they were taken under, and neither was taken on a quiet
machine.

## Components

| Component | Where | What it does |
|---|---|---|
| Block executor | `src/flamenco/runtime/fd_exec_wave.{h,c}` | Builds an account read/write conflict DAG for a block and executes it on a worker pool; program-cache prewarm; telescoped LtHash; signature lookahead |
| JIT backend glue | `src/flamenco/vm/fd_vm_trjitt.{h,c}`, `fd_vm_memfd.{h,c}` | Loads an external sBPF-to-x86 JIT library at run time and tiers programs interpreter -> quick -> full compile in the background; sealed-memfd code mapping for sandboxed tiles |
| Hot-account conveyor | `src/flamenco/runtime/fd_exec_conveyor.{h,c}` | Takes a block dominated by one writable account: speculative execution against a snapshot, 64-byte-line read/write tracking for slab accounts, native SPL Token transfer fast path |
| Opt-vault | `src/flamenco/runtime/fd_exec_opt_vault.{h,c}` | Takes a block whose transactions share zero-net vaults or fee collectors and executes them optimistically, re-executing serially when a vault does not return to its start state |
| GPU co-processor | `src/ballet/gpu/`, `src/flamenco/runtime/fd_exec_gpu.{h,c}`, `src/flamenco/vm/fd_vm_gpu.{h,c}` | Vulkan compute: batch Ed25519, LtHash, Reed-Solomon, and an sBPF interpreter shader |
| ZK sidecar hooks | `src/flamenco/runtime/fd_zk_sidecar.{h,c}`, `contrib/zk-sidecar/` | Records per-slot account pre/post states for an external prover |

## How a block is executed

`fd_exec_wave_execute_block` is the entry point. For one block it:

1. Fetches the signature verdict. Signatures are verified on the worker
   pool, or by a lookahead thread that verified this slot while the
   previous one executed. A lookahead verdict is used only if the
   transactions it covered are byte-identical to the block being
   executed.
2. Builds the conflict DAG: two transactions are ordered when one
   writes an account the other reads or writes (fee payers count as
   written), using the runtime's own writable-account predicate. Loader
   management transactions, lookup tables that do not resolve, and
   duplicate keys become serial barriers. About 2 us per transaction.
3. Prewarms the program cache: top-level programs not seen in the last
   64 blocks are pulled into the cache by all workers at once.
4. Executes. A transaction is runnable when every transaction it
   depends on has committed. A worker pops the lowest-index runnable
   transaction, executes and commits it without holding any shared
   lock, then takes the scheduler lock only to release successors; if
   one of its own successors became runnable it runs that next. Idle
   workers sleep and are woken one per newly runnable transaction. A
   block that is a pure chain runs on the caller without waking the
   pool.
5. Folds the LtHash. Each worker records the pre-state of every account
   the first time it commits a write to it; after the last transaction
   the first pre-state and the final post-state of each account are
   hashed once, in parallel.

Before step 4 the block is offered to the opt-vault and conveyor
engines, which take it whole only if one account dominates it.

## What was measured

200 consecutive mainnet slots, all signed footer bank hashes reproduced
in every configuration, block effects byte-identical across
configurations (see the span report for the conditions and caveats):

| | Total | p50 per slot | Slots >= 400 ms |
|---|---:|---:|---:|
| Stock (1 worker, interpreter, in-band LtHash) | 52.9 s | 252 ms | 17/200 |
| 1 worker, tiered JIT, telescoped LtHash | 30.4 s | 123 ms | 7/200 |
| 8 workers, tiered JIT | 14.7 - 18.1 s | 58 - 64 ms | 1 - 3 / 200 |

Skipping the first 32 (cold) slots the 8-worker figure is 11.7 s
against 45.7 s, and no slot exceeds 400 ms.

The three findings that matter:

- **In the stock single-worker path, a third of the time is in-band
  LtHash on the commit path**, not the VM. Telescoping removes most of
  it and is the default now.
- **Cold program loads (about 12 ms each) used to run serially inside
  the first transaction to touch a program**, on the dependency chain.
  They now run before execution on all workers.
- **Mainnet blocks in this span admit only about 2.5 - 3x parallelism**
  from account conflicts. The executor's execute stage is within about
  10% of the longest dependency chain, 4 workers already reach it, and
  with 8 the workers are idle about 60% of the time. Further gains
  need shorter chains, not more workers.

## Performance review: what was wrong, and its status

Fixed in this pass:

| Problem | Effect | Fix |
|---|---|---|
| The executor held one global lock across every `fd_runtime_commit_txn`, scanned the whole ready list for each pop, and woke every worker on every completion | 8 workers were slower than 1 on some spans; 16-slot 8-worker replay took 5.9 s | Commit outside the lock (as the exec tiles do), heap ready queues, one wake per runnable transaction: 1.7 s on the same 16 slots |
| Batched LtHash fold was single-account and its GPU twin duplicated `fd_exec_gpu` | dead code path, two implementations of one thing | One CPU fold, batched to the BLAKE3 lane count; the GPU path lives only in `fd_exec_gpu` |
| Signature lookahead had one result slot, overwritten by slot s+1 before slot s consumed it | lookahead never hit: every slot paid for synchronous verification | Two entries keyed by slot |
| Lookahead verdict matched to the executed block by hashing 8 bytes of 16 sampled transactions | a block differing in an unsampled transaction would have inherited another block's verdict | Full byte comparison of every transaction |
| Harness staged all block contexts in RAM before the first slot | 200-slot span needed 42 GB and was killed by the OOM guard; it could not have completed | Streamed, one context at a time: 3.4 GB peak |
| Harness program cache was 512 MiB (production default is 2 GiB) | size classes filled; evicted or spilled programs were reloaded | Production default |
| Per-worker program-cache counters all pointed at the creating thread's | every lookup wrote one shared cache line; counters meaningless | Per-worker counters |
| JIT glue incremented two process-global atomics on every VM invocation | one cache line bounced between all worker cores | Per-thread counters, summed on read |
| JIT table entry could be evicted and reclaimed for another program between lookup and use | a preempted thread could run, or permanently memoize, another program's native code (needs a full 8,192-entry table) | Lookup returns the validated generation; dispatch re-checks it after loading the code pointer and before capturing bytecode for compilation |
| `EMBERDANCER_STRICT_COMMIT` debug mode hung with the GPU path enabled | a 2-slot run spun for 29 minutes | Mode removed |
| A stalled scheduler slept forever | silent hang | An empty ready queue with nothing in flight is a logged fatal error |

Measured and not fixed:

- **JIT scratch re-zeroing: 3.3 us per native invocation, 14% of JIT VM
  time.** After each native call the glue scans the 256 KiB stack and
  the heap for dirty cache lines. A program may write anywhere in
  either, so a bounded scan is unsound without the JIT reporting what
  it wrote. The JIT host ABI needs write high-water marks for this.
- **JIT code digests are computed once per thread per program** (0.24 s
  at one worker over the span, 1.67 s summed over eight). A shared
  digest memo would remove seven eighths of it.
- **Tiered JIT can lose to the interpreter when everything is cold.** On
  the 32-block synthetic stress span a single worker with the JIT took
  8.4 s against the interpreter's 7.2 s.
- **Finalize is 14% of an 8-worker slot** and runs serially with in-band
  LtHash (footer effects, sysvars, fees).
- **Program prewarm is bounded by the slowest single program load** and
  only covers top-level programs. Loading slot s+1's programs during
  slot s would remove it from the slot's clock.
- **Scheduler lock contention is visible at 8 workers on a busy
  machine** (2 - 7 s of worker time over 200 slots). It is not the
  bottleneck while the DAG is.

Claims that did not survive measurement:

- "`fd_txn_out_t` (10 MiB) and the log collector (64 KiB) are cleared
  per transaction." They are not: `fd_runtime_new_txn_out` resets a few
  kilobytes of flags and `fd_log_collector_init` four fields.
- "DAG construction is quadratic." It is linear, 1.2 - 1.5 ms per slot.
  The quadratic cost was the ready-list scan.

## Configuration

Environment variables read by the block executor:

| Variable | Default | Meaning |
|---|---|---|
| `EMBERDANCER_EXEC_WORKERS` | 1 | Worker threads (1 = caller only) |
| `EMBERDANCER_EXEC_CPUS` | unset | CPU list to pin workers to, in order |
| `EMBERDANCER_JIT_CPUS` | unset | CPU list for JIT compile and lookahead threads |
| `EMBERDANCER_SIGVERIFY` | 0 | Verify block signatures in the executor |
| `EMBERDANCER_OOB_LTHASH` | 1 | Telescoped LtHash; 0 keeps in-band hashing (single worker only) |
| `EMBERDANCER_CONVEYOR`, `EMBERDANCER_OPT_VAULT` | 1 | Offer dominated blocks to the speculative engines |
| `EMBERDANCER_GPU`, `EMBERDANCER_GPU_FORCE`, `EMBERDANCER_GPU_WAVE_MIN` | 0, 0, 128 | GPU co-processing; forced mode sends every sBPF candidate to the GPU first |
| `EMBERDANCER_TRJITT_LIB`, `EMBERDANCER_VM_MODE` | unset, `tiered` | JIT library path and mode (`interp`, `tiered`, `quick`, `full`, ...) |

`contrib/emberdancer-bench/README.md` documents the JIT variables and
the benchmark tools.
