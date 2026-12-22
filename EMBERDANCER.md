# Emberdancer

Emberdancer is a set of execution-layer additions on top of Firedancer.

Three of them are wired into the validator's own tiles: the memo of
program-derived addresses (on), native execution of sBPF programs and
direct SPL Token and Token-2022 instructions (both off until configured, see
`[development.emberdancer]` in `default.toml`). Everything else runs
only in the block harness (`libfd_exec_sol_compat.so`) and in unit
tests. Nothing here has run in a validator on a live network.

This file says what exists, what was measured, and what is known to be
wrong or unfinished. Numbers come from
`contrib/emberdancer-bench/SPAN_BENCHMARK_REPORT.md`, which states the
machine load they were taken under; the machine was never quiet.

## Components

| Component | Where | What it does |
|---|---|---|
| Conflict DAG, CPI callee scan, block footer | `src/flamenco/runtime/fd_exec_par_dag.{h,c}` | Builds the DAG on the worker pool; finds programs reached only through CPI; spreads the footer's certificates and vote rewards over the pool |
| Block executor | `src/flamenco/runtime/fd_exec_wave.{h,c}` | Builds an account read/write conflict DAG for a block and executes it on a worker pool; program-cache prewarm; telescoped LtHash; signature lookahead |
| Native code for sBPF | `src/flamenco/vm/fd_vm_jitcode.{h,c}`, `fd_vm_trjitt.{h,c}`, `src/discof/jit/` | `jit` tiles compile programs with an external JIT library and share the code with the execution tiles; see below |
| Sealed-memfd compile service | `src/flamenco/vm/fd_vm_memfd.{h,c}` | An earlier way to get code into a sandbox. Needs system calls the execution tiles' policies forbid; unit tests only, superseded by the above |
| Hot-account conveyor | `src/flamenco/runtime/fd_exec_conveyor.{h,c}` | Takes a block dominated by one writable account: speculative execution against a snapshot, 64-byte-line read/write tracking for slab accounts, direct SPL Token and Token-2022 instructions |
| Opt-vault | `src/flamenco/runtime/fd_exec_opt_vault.{h,c}` | Takes a block whose transactions share zero-net vaults or fee collectors and executes them optimistically, re-executing serially when a vault does not return to its start state |
| Credits | `src/flamenco/runtime/fd_exec_credit.{h,c}`, `src/flamenco/vm/fd_vm_taint.{h,c}` | Lets the block executor run transactions side by side that pay into the same token account; see below |
| Fission | `src/flamenco/runtime/fd_exec_fission.{h,c}` | Takes a block that is mostly one long chain, like thousands of swaps on one pool, and runs in order only what depends on the order; see below |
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
   duplicate keys become serial barriers. The build runs on the worker
   pool (`fd_exec_par_dag`): transactions are resolved and their
   accounts filed under hash shards in parallel, each shard is walked in
   block order by one worker, and each transaction's edges are merged in
   parallel.
3. Loads the block's top-level programs that were not seen in the last
   64 blocks, next to execution: every worker but the first starts with
   at most two of them, the rest are left to workers with nothing to
   run. Programs the block can reach only through CPI follow. A callee
   has to be one of the transaction's accounts, so they are found by
   looking up the owner of every account the block reads that recent
   blocks did not. No transaction waits for a program it does not need.
4. Executes. A transaction is runnable when every transaction it
   depends on has committed. A worker pops the lowest-index runnable
   transaction, executes and commits it without holding any shared
   lock, then takes the scheduler lock only to release successors; if
   one of its own successors became runnable it runs that next. Idle
   workers sleep and are woken one per newly runnable transaction. A
   block that is a pure chain runs on the caller without waking the
   pool. If the runtime has a status cache, transactions that were
   processed before are rejected. Two copies in one block have the same
   fee payer, so the DAG already orders them.
5. Folds the LtHash. Each worker records the pre-state of every account
   the first time it commits a write to it; after the last transaction
   the first pre-state and the final post-state of each account are
   hashed once, in parallel.
6. Finishes the block (`fd_exec_wave_finalize_block`). The workers verify
   the footer's certificates and apply its vote rewards in slices while
   the caller updates the sysvars; fees and the bank hash come last. The
   LtHash of each vote account's previous image is remembered from the
   block before.

Before step 4 the block is offered to three engines, each of which takes
it whole or not at all: fission, if the block is mostly one long chain,
then opt-vault and the conveyor, if one account dominates it.

### Fission

A swap reads the reserves that the swap before it wrote, so thousands of
swaps on one pool are one chain on one core. But little of a swap depends
on the reserves. With `EMBERDANCER_POOL_FISSION=1` the engine records, for
each kind of transaction, how its outcome depends on the accounts it
shares with others, checks on all workers which transactions a record
fits, and replays only that dependence in order: 0.13 us per PumpSwap
swap instead of 30.

The recording is done by the simulation library that comes with the JIT.
It names no program: the swap arithmetic and the token transfers are
recovered from the deployed code by running it. What the block commits to
is decided by this runtime:

- A transaction that no record fits is executed by the runtime, on the
  shared accounts as they are at its place in the block.
- The first transaction on every recorded path is executed by the runtime
  as well. Result, compute units, fee and every byte of every account it
  may write have to be equal, or the path is dropped.
- Fee, compute budget, loaded data size, rent state, block cost and the
  status cache are the runtime's own rules for every transaction.
- Nothing is written before the outcome of the whole block is known. The
  engine can decline at any point, and the block then runs on the DAG.

**One confirmed transaction does not prove a path.** It catches a rule
that the simulator lacks. A mistake that shows only on other operands
would get through; the arguments against those are the library's own
tests and `EMBERDANCER_VERIFY_FISSION=1`, which has the runtime execute
every transaction as well and stops at a difference.

It declines blocks with loader management, blocks that change a stake or
vote account, and blocks it would not speed up. A path takes about a
millisecond to record and is good for one pool, so a block of many
unrelated pools is left to the DAG. Mainnet blocks as they are today are
all declined: in 200 captured slots not one is expected to gain.

### Credits

Two transactions that only pay into an account do not have to run one
after the other. With `EMBERDANCER_OPT_VAULT=1` the conflict DAG treats
such a use as a third access mode: credits do not conflict with each
other and do with reads and writes. A creditor runs against a private
copy of the account. What it did to the copy is checked byte for byte,
and the sum of the credits goes to the account before anything else uses
it.

A transaction counts as a creditor only if every instruction that names
the account is on a list: so far PumpSwap's three swap instructions, by
the hash of the program, and its two protocol fee accounts.

That list is an assumption about the program, and it is not proved for
every path through it. PumpSwap loads the balance of the account it
pays, and a program could act on it. `EMBERDANCER_VERIFY_CREDIT=1`
checks each transaction that is executed: it runs the program in an
interpreter that tracks where the balance goes and stops if it reaches a
branch, an address, a log, another program or another account. The one
use found, on 3,110 mainnet executions and every one in the stress
blocks, is comparing the lamports with the rent-exempt minimum. More
lamports cannot change its outcome, and accounts below the minimum are
not treated this way.

## Native code in the validator

An execution tile's sandbox forbids everything a compiler needs: files,
threads, new mappings, executable memory. So it does not compile.

- One or more `jit` tiles own the compiler library. They write machine
  code into the `jitcode` workspace, which the execution tiles map
  read-execute before they enter their sandbox. Nobody has a mapping
  that is writable and executable. Programs are compiled once for all
  tiles.
- The state of a program's native code is one 32-bit word in its program
  cache record. An execution tile that finds no code there queues a
  request in shared memory and interprets. It makes no system call for
  any of this and needs no change to its policy.
- Programs get the quick compiler first and the optimizing one after 64
  calls or 2,000,000 compute units.
- Code is reclaimed only after every execution tile that could be
  running it has left it (reader epochs in the `jitctl` workspace).
- `jit_store_path` keeps compiled code across restarts, keyed by the
  program, the compiler library's hash and the CPU's features.
- The library's runtime starts a thread and opens files on first use.
  The jit tile starts it before its sandbox and continues in a forked
  child, which has neither. Its policy allows heap management, the store
  file and nothing else.

Memory system calls (`sol_memcpy_`, `sol_memmove_`, `sol_memset_`,
`sol_memcmp_`) are answered from the table of memory regions that native
code itself uses, if every operand lies in one region and every byte
written could be stored to directly. Everything else, errors included,
goes through the system call's own code. This is part of the glue and
needs nothing from the compiler library, so it works in the tiles too.

After each run the program's stack and heap must be zero again. Instead
of scanning all of both, the glue bounds what can be dirty: they are open
to stores only up to what the program used in earlier runs, a store past
that extends it, and the depth
of the program's calls is read off the native stack it ran on. This
depends on how the library lays out call frames, which is checked when
the library is loaded; if the check fails, everything is scanned.

`test_vm_jitcode` covers the shared region with a stand-in compiler,
including a race test. `test_sandbox_tile_exec --jit-lib <library>` runs
a jit tile and an execution tile in separate processes under their real
system call policies.

## The replay tiles on mainnet blocks

`test_replay_multitile` replays captured blocks through the validator's
own pipeline rather than through the block harness:

    test process -- shreds --> replay <-- tasks --> execrp x N
                                  |                    |
                                  +------ accdb        +-- native code -- jit

The topology is the one the `backtest` command builds from a TOML
configuration. `replay`, `execrp`, `accdb` and `jit` are the real tiles,
each in its own process under its own sandbox and system call policy.
The test process stands in for the tiles a capture cannot feed: it
builds the state a snapshot would leave behind and publishes the
blocks' shreds as repair would. Block parsing, PoH and signature checks,
dispatch, the status cache, LtHash, footer certificates and vote rewards
are what a validator runs. Replay compares every bank hash with the
signed footer and marks the block dead if they differ.

A commit does no LtHash work here. Replay hashes an account written many
times in a block only before the first and after the last write, as
separate tasks for the execution tiles. Stock Firedancer does this too,
so the finding about in-band LtHash below is about the block harness and
not about the validator.

The same 200 slots as below, 136,961 transactions, on 16 virtual cores
of an EPYC Genoa server, otherwise nearly idle, tiles pinned. Eight
blocks are published ahead. Programs start uncompiled. Ranges are over
the runs in the last column; every run reproduced all 200 signed bank
hashes.

| Execution tiles | Programs | Jit tiles | Total | p50 per slot | Execute, mean per transaction | Runs |
|---:|---|---:|---:|---:|---:|---:|
| 1 | interpreter | | 27.9 - 28.1 s | 136 - 140 ms | 144 - 146 us | 3 |
| 1 | tiered | 1 | 18.3 s | 84 - 85 ms | 74 us | 3 |
| 1 | tiered, direct token instructions | 1 | 17.7 - 18.0 s | 81 - 82 ms | 70 - 71 us | 3 |
| 4 | interpreter | | 11.2 s | 64 ms | 147 - 148 us | 3 |
| 4 | tiered | 1 | 7.6 - 7.8 s | 30 - 31 ms | 95 - 97 us | 3 |
| 4 | tiered, direct token instructions | 1 | 7.2 - 8.1 s | 25 - 31 ms | 80 - 97 us | 4 |
| 4 | tiered, direct token instructions | 3 | 5.6 - 7.6 s, median 5.7 s | 24 - 32 ms | 67 - 83 us | 13 |

Loading a transaction's accounts takes 13 us with one execution tile and
21 us with four, a commit 6 and 8 us, and the way between the tiles and
back 2 and 5 us.

- **Native code is worth 1.5x here, direct token instructions a few
  percent on top**: 1.03x with one execution tile, less than the spread
  between runs with four.
- **Four execution tiles are 2.4x as fast as one**, the parallelism the
  blocks have.
- **One jit tile does not keep up at this speed.** 200 slots pass in 6 to
  8 seconds instead of 80, and execution with four tiles is slower per
  transaction than with one because more of it is still interpreted.
  Three jit tiles make up for it.
- **Growing the accounts database stalls commits.** A new partition is
  allocated with `fallocate` inside the commit that needs it, and others
  wait. That is stock code. On tmpfs, which clears the memory, it takes
  240 ms per GiB; on the disk used here it did not show.
- **Now and then a run is 1 to 3 s slower**, execution included and also
  with the accounts on tmpfs. The likely reason is other load on the
  host; this was not established.

With `--dup` the test appends to a block a copy of a transaction that
was processed earlier in the same block or in its parent, with valid
PoH. Replay marks that block dead because the status cache rejects the
copy, and still accepts the original block afterwards. This holds with
the interpreter and with native code and direct token instructions.

The test found three calls that a tile's policy forbids, all fixed:
`pthread_once` in the GPU and ZK sidecar hooks, which makes a system
call when it completes, and the compiler library asking for the CPU
affinity once the sandbox had cleared the variable that sets its thread
count. It needs a capture prepared with
`contrib/emberdancer-bench/pack_capture.py`, and root for the sandbox;
without a capture it does nothing. What it does not cover: gossip,
turbine and repair, voting, block production, forks other than the
rejected block, and epoch boundaries.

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

What these slots execute, program by program, and which accounts put
their transactions in order is in
[docs/MAINNET_WORKLOAD_200SLOT.md](docs/MAINNET_WORKLOAD_200SLOT.md): the
quote updates of one market maker are most of the critical path.

The three findings that matter:

- **In the stock single-worker path, a third of the time is in-band
  LtHash on the commit path**, not the VM. Telescoping removes most of
  it and is the default now.
- **Cold program loads (about 12 ms each) used to run serially inside
  the first transaction to touch a program**, on the dependency chain.
  They now run next to execution, on workers other than the first.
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
| Finalize ran on the caller alone: 9.5 ms per slot whatever the slot's size, three quarters of it the footer's vote rewards, a fifth its certificates, a thirtieth sysvars and fees | 14% of an 8-worker slot | Certificates and reward slices on the workers, and the previous image's LtHash remembered from the block before: 3.7 ms with 4 workers |
| The DAG was built on the caller | 1.6 ms per slot | Built on the workers: 1.1 ms with 4 |
| Every parallel phase waited for all workers to wake up, even once its work was done | milliseconds per phase on a busy machine | A phase waits only for workers that entered it |
| Prewarm covered only top-level programs | programs reached through CPI loaded inside the first transaction that needed them | The block's other read-only accounts are checked for programs too |
| A stalled scheduler slept forever | silent hang | An empty ready queue with nothing in flight is a logged fatal error |

Measured and not fixed:

- **Tiered JIT can lose to the interpreter when everything is cold.** On
  the 32-block synthetic stress span a single worker with the JIT took
  8.4 s against the interpreter's 7.2 s.
- **A cold program can still load inside a transaction**: one that is
  runnable at once reaches the program before an idle worker does. That
  is most of the loads in the first blocks after a cold start and a few
  per 16 blocks later on. Loading the next block's programs during this
  one would remove them.
- **Scheduler lock contention is visible at 8 workers on a busy
  machine** (2 - 7 s of worker time over 200 slots). It is not the
  bottleneck while the DAG is.

Claims that did not survive measurement:

- "Speculating past a single conflict shortens the critical path." Over
  the 200 slots even perfect speculation, free of any checking or
  re-execution cost, shortens it by 1.09x: 84% of the conflicts on it
  are data the later transaction really reads
  (`EMBERDANCER_EDGE_CENSUS=2`, interpreter times). With native code and
  whole-account validation the ceiling is 1.21x. The executor does not
  speculate on single conflicts.
- "`fd_txn_out_t` (10 MiB) and the log collector (64 KiB) are cleared
  per transaction." They are not: `fd_runtime_new_txn_out` resets a few
  kilobytes of flags and `fd_log_collector_init` four fields.
- "DAG construction is quadratic." It is linear, 1.2 - 1.5 ms per slot.
  The quadratic cost was the ready-list scan.

## Configuration

The validator reads `[development.emberdancer]` in its TOML file and no
environment variables. The block executor of the harness reads:

| Variable | Default | Meaning |
|---|---|---|
| `EMBERDANCER_EXEC_WORKERS` | 1 | Worker threads (1 = caller only) |
| `EMBERDANCER_EXEC_CPUS` | unset | CPU list to pin workers to, in order |
| `EMBERDANCER_JIT_CPUS` | unset | CPU list for JIT compile and lookahead threads |
| `EMBERDANCER_SIGVERIFY` | 0 | Verify block signatures in the executor |
| `EMBERDANCER_OOB_LTHASH` | 1 | Telescoped LtHash; 0 keeps in-band hashing (single worker only) |
| `EMBERDANCER_CONVEYOR`, `EMBERDANCER_OPT_VAULT` | 1, 0 | Offer dominated blocks to the speculative engines. The second also turns credits on |
| `EMBERDANCER_POOL_FISSION`, `EMBERDANCER_VERIFY_FISSION` | 0, 0 | Offer blocks to the fission engine; the second also has the runtime execute every transaction and stops at a difference |
| `EMBERDANCER_SIM_LIB` | unset | Library with the fission engine, if it is not in the JIT library |
| `EMBERDANCER_FISSION_SYNC`, `EMBERDANCER_FISSION_FORCE`, `EMBERDANCER_FISSION_MEMBERS`, `EMBERDANCER_FISSION_REPORT` | 0, 0, 8, 0 | For tests and benchmarks: wait for programs to be compiled instead of declining the block; take blocks without an expected gain; how many transactions a recorded path has to be good for; a line of stage times per block |
| `EMBERDANCER_VERIFY_CREDIT`, `EMBERDANCER_VERIFY_PDA_CACHE`, `EMBERDANCER_VERIFY_TOKEN_FASTPATH` | 0 | Check every credit, remembered address or direct token instruction against a full execution; a difference is fatal |
| `EMBERDANCER_VERIFY_REGION_MEM` | 0 | Run every memory system call through its own code as well; a difference is fatal |
| `EMBERDANCER_WORKLOAD_CENSUS`, `EMBERDANCER_WORKLOAD_OUT` | 0, `workload_census.bin` | Record what every program and transaction did, for `contrib/emberdancer-bench/workload_census.py`. Turns fission off |
| `EMBERDANCER_GPU`, `EMBERDANCER_GPU_FORCE`, `EMBERDANCER_GPU_WAVE_MIN` | 0, 0, 128 | GPU co-processing; forced mode sends every sBPF candidate to the GPU first. Without the Vulkan headers at build time the GPU path is left out, and all that says so is a warning that no GPU is available |
| `EMBERDANCER_GPU_LTHASH` | 1 | 0 leaves the account hash to the workers while the GPU verifies signatures |

`contrib/emberdancer-bench/README.md` documents the JIT variables and
the benchmark tools.
