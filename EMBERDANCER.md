# Emberdancer

Emberdancer is a set of execution-layer additions on top of Firedancer.

Four of them are wired into the validator's own tiles: the memo of
program-derived addresses (on), native execution of sBPF programs,
direct SPL Token and Token-2022 instructions, and chains of dependent
transactions on kept paths (all three off until configured, see
`[development.emberdancer]` in `default.toml`). Four smaller changes to
the execution tiles are always on and have no setting: remembered account
hashes (`lthash_memo`), hash trees of large accounts (`lthash_trees`),
tables of keys that sign often (`signer_cache`), and copying large
accounts by the chunk. A wrong entry in one of them would be a wrong bank
hash or a wrong verdict on a signature. Everything else is switched on
only in the block harness (`libfd_exec_sol_compat.so`) and in unit tests;
some of its hooks are compiled into the validator's code for signatures
and commits all the same, behind checks that are off there. Nothing here
has run in a validator on a live network.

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
| Fission | `src/flamenco/runtime/fd_exec_fission.{h,c}` | Takes a block that is mostly one long chain, like thousands of swaps on one pool, or the hot chains in a mainnet block, and runs in order only what depends on the order; see below |
| Calls on synthesized traces | `src/flamenco/runtime/fd_exec_call.{h,c}` | Runs one instruction, or one call that a program makes, on a recorded trace together with everything it calls in turn; see below |
| GPU co-processor | `src/ballet/gpu/`, `src/flamenco/runtime/fd_exec_gpu.{h,c}`, `src/flamenco/vm/fd_vm_gpu.{h,c}` | Vulkan compute: batch Ed25519, LtHash, Reed-Solomon, and an sBPF interpreter shader |
| ZK sidecar hooks | `src/flamenco/runtime/fd_zk_sidecar.{h,c}`, `contrib/zk-sidecar/` | Records per-slot account pre/post states for an external prover |

## How a block is executed

`fd_exec_wave_execute_block` is the entry point. For one block it:

1. Fetches the signature verdict. Signatures are verified on the worker
   pool, or by a lookahead thread that verified this slot while the
   previous one executed. A lookahead verdict is used only if the
   transactions it covered are byte-identical to the block being
   executed. They go to `fd_ed25519_verifier` in sets of eight, as in
   the execution tiles: with AVX-512 IFMA a set is verified at once,
   without it one signature after the other with a cache of signers. The
   workers share tables of keys that sign often, also as in the tiles,
   and collect signatures by such keys in sets of their own: 4.6 us per
   signature on one core, 6.9 without the tables (first 80 of the 200
   slots, 3 runs each).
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
   the first time it commits a change to it; after the last transaction
   the first pre-state and the final post-state of each account are
   hashed once, in parallel, small accounts 16 at a time. For accounts
   of 16 KiB and more the pool keeps the BLAKE3 tree from block to block
   (`fd_lthash_tree`), so only the KiB that changed are hashed.
6. Finishes the block (`fd_exec_wave_finalize_block`). The workers verify
   the footer's certificates and apply its vote rewards in slices while
   the caller updates the sysvars; fees and the bank hash come last. The
   LtHash of each vote account's previous image is remembered from the
   block before.

Before step 4 the block is offered to three engines, each of which takes
it whole or not at all: fission, if the block is mostly one long chain,
then opt-vault and the conveyor, if one account dominates it. With one
worker the last two are not asked. No gain of these two on mainnet blocks
has been measured, and the validator's tiles have neither.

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
vote account, blocks without a chain through at least half of them, and
blocks it would not speed up. A path takes about a millisecond to record
and is good for one pool and one block. Mainnet blocks are not like that:
all 200 captured ones are declined.

#### Chains in mainnet blocks

What repeats on mainnet is not within a block but from block to block. A
single market maker sends some 190 quote updates per slot, each waiting
for the one before, and that is half of the critical path. In 200 slots
these 27,000 transactions take 11 ways through the program.

So for a chain like that the engine **keeps** paths. Whatever can differ
between two transactions is read when a path runs: account data and
balances, addresses, instruction data, the clock. A path recorded in one
block holds in any later one, and is compiled once. The maker writes
its quotes into a ring buffer, each to the next slot, so a path can also
reach an account at a place it computes. It then has guards that keep the
bytes inside the account and apart from everything else it touches.

A chain is one node of the conflict DAG: it waits for what its
transactions depend on, runs on one worker on its own copy of the
accounts, and commits as a whole. Votes, stake, transfers and everything
else run on the other workers as before, and none of them can rule a
chain out. A transaction that conflicts with a chain in two places
splits it.

- Only kinds of transactions that are nearly always on kept paths go into
  chains. An unknown kind is tried one chain per block, and ever more
  rarely if that leads nowhere. A try counts only once there is an answer:
  not while a program is loading or the recorder has yet to get to it.
- Recording takes 2 to 5 ms and happens on a thread of its own. The path
  is used only once it has reproduced what the runtime did with the same
  transaction, byte for byte. One in 1,024 transactions on a path is
  executed by the runtime as well, and a path that differs is dropped.
- Before that, trjitt's certificate checker looks at the path, the calls
  its programs make included. A theorem says that a path it accepts does
  what the programs do on every state the path's guards let through
  (`certifyFissionTape_sound`). A path it does not accept is not kept. The
  check takes about 60 ms on the recording thread.
- Paths name the programs they go through by content. After an upgrade
  none of the old ones fits. They are all recorded anew when the epoch,
  the feature set or the rent change.

Over the 200 slots about 24,000 transactions, 18%, run on 80 to 120 kept
paths. A path takes 4 us (1.6 with everything in the cache) where the
runtime takes some 150. With checks, copying of accounts, commits and the
few transactions that no path holds for it is 17 to 21 us per
transaction. 174 of the blocks have chains, 376 in all. They take 10,500
of the 34,000 levels out of the blocks' DAGs: the median goes from 190
to 111.

Milliseconds for slots 33 to 200, median and range, on 16 virtual cores
of an EPYC Genoa server with a load of 3 to 5 from other work, workers
pinned, programs compiled in an earlier run. Every run reproduced all 200
signed bank hashes:

| Workers | Runs each | Off | On | | p50 per slot |
|---:|---:|---:|---:|---:|---:|
| 1 | 2 | 8,632 (8,621 - 8,643) | 6,618 (6,605 - 6,631) | 1.30x | 49.6 -> 36.1 |
| 4 | 4 | 6,168 (5,994 - 6,345) | 3,972 (3,952 - 4,183) | 1.55x | 35.8 -> 21.1 |
| 8 | 6 | 6,616 (6,321 - 6,869) | **3,887** (3,795 - 3,976) | **1.70x** | 41.7 -> 20.0 |

- With 8 workers the execute stage alone goes from 5,635 to 2,890 ms and
  the longest chain of transactions from 5,368 to 2,506.
- The first 32 slots take the same time with and without: 828 and 812 ms
  with 8 workers. The paths are being recorded then.
- p99 per slot hardly moves (71 and 63 ms): the slowest blocks are slow
  for other reasons.
- User instructions of the whole process do not change measurably (339
  and 340 billion with 8 workers). Most of them are spent on other things,
  like loading compiled code and verifying signatures and certificates.
- Without the engine 8 workers are no faster than 4. The chain wanders
  from core to core, and half a megabyte of the maker's accounts with it.

Now and then a run takes twice the usual time in the VM from the first
block to the last, with or without the engine: 4 of 22 short runs without
it did. Native code runs as often as in the others, at half the speed.
The reason is not known. No such run is among those in the table.

What it does not do:

- **Nearly all of the gain is one program.** Without it the engine would
  find little: a router's transactions almost never take the same way
  twice (0.1% for the largest), and all other programs together could
  shorten the critical path by 3%.
- Transactions that create, resize or close an account are not recorded.
  A path does hold for other wallets than the one it was recorded from: it
  derives addresses when it runs, and neither the order of a message's
  accounts nor its compute budget instructions matter. (In the runs of the
  table above it held only for the seeds it was recorded with. On the same
  200 slots, on a busy server, 24,382 to 32,729 transactions are on paths
  since, and 28 to 18,549 were with the library before, run in turn.)
- If the maker's program changes how it works, the first blocks after
  that are as slow as without the engine.
- One chain runs at a time. Another that is ready meanwhile is executed
  like any other transactions.

### Calls on synthesized traces

Traces of whole transactions are of no use for a router's: which markets a
route goes over, in what order and with what around it, is new nearly
every time. The swap on each market is not. With
`EMBERDANCER_CALL_PATHS=1`, `fd_exec_call` looks at every program right
where the loader is about to run it, a transaction's own instructions and
the calls that programs make alike. If a trace holds, the accounts, compute
units and return data become what they are after the call, and neither the
program nor anything it would have called is run.

- By then the runtime has checked the caller's rights. The balances are
  checked after it, as after any other call. Calls that would exceed the
  64 instructions a transaction may have, or that name a program that is on
  the stack already, are executed by the runtime.
- The height in the stack is part of what a trace is for:
  `sol_get_stack_height` tells programs, and the CPI guard of Token-2022
  acts on it.
- A trace comes from an execution by the runtime, is proved by trjitt's
  checker to do what the programs do (`certifySubtrace_sound`), runs as
  machine code that is proved to do what the trace says (`x64_paths_run`,
  `arm64_paths_run`; a trace without such code is not kept), and is used
  only once it gave the runtime's accounts, units, return data and number
  of calls. One in 1,024 calls on a trace is executed by the runtime as
  well, and then the runtime's outcome counts.
- A lookup copies nothing. A trace checks its guards on the accounts
  where they are, and leaves what it stores in a log until all of them
  hold. Then only the bytes that differ are written, through the interface
  that marks the chunks of a large account (`fd_accdb_acc_own_range`). An
  account the call may write but does not change is neither copied nor
  committed.
- Recording is what costs. Proving a trace takes some 25 ms of another
  core, in the cache that the block is executed from, and capturing a call
  0.1 ms of the block's own thread. So a kind of call is timed before it is
  recorded, a call that is not worth a trace is never captured, and the
  recorder gets 10% of a core (`EMBERDANCER_CALL_DUTY`, in per cent).
- Many calls take less time than a lookup. The engine times both for every
  kind of call, by program, height and sizes, and looks up only where that
  has paid so far, apart from one call in 64.
- There are no traces for calls that create, close or resize an account,
  for those nobody signs for, with a heap over 32 KiB, or while somebody
  collects logs. The engine has a thread and gets memory as it runs, so it
  is for the block executor and not for a validator's sandboxed tiles.

It needs trjitt 37a0a7b or later. `test_exec_call` runs routes over random
markets, none like another to the engine, whose markets call a token
program and return what the next one is given, and compares everything
with the runtime.

**What they gain on mainnet blocks is small.** 192 consecutive slots with
47,120 transactions through the block harness, one execution thread on an
isolated Zen 5 core at 4 GHz, signatures not checked. Other work on the
machine moved whole runs by 20%, so traces were on in every other slot of a
run and in the other half of the slots in the next one, after a pass that
recorded them, and nothing was recorded meanwhile. 18 runs, and 8 of the
code before, every slot compared with itself, 95% intervals from resampling
the slots:

| | without | with traces | |
|---|---|---|---|
| inside programs | 2,964 ms | 2,859 ms | -3.5% (-128 to -81 ms) |
| the whole of the blocks | 5,236 ms | 5,162 ms | **-1.4%** (-114 to -35 ms) |
| the same before accounts were read in place | 5,647 ms | 5,637 ms | -0.2% (-60 to +38 ms) |

While traces are being recorded, one pass from nothing, whole runs in
turns, medians of four each: 5,444 ms without, 5,446 with, and 6,207 with
the code before, which recorded as fast as it could. The price of the pace
is that a pass captures some 160 calls instead of 1,050, so it takes longer
until most of what can have a trace has one.

- All bank hashes are right in all of these runs. In a pass with `verify`
  the runtime executed all 47,903 calls that ran on traces as well: no
  difference in accounts, units, return data or number of calls, and none
  in the error and units of any of the 47,120 transactions.
- Earlier this section said that traces make blocks 10% slower and that
  copying accounts for each lookup was the reason. The slowdown was real
  and the reason was not: the copies came to 7 ms of 4,570. It was the
  recorder. It proved traces next to the block for the whole of each pass,
  and executing and capturing 1,317 calls took 130 ms of the block's own
  thread.
- A lookup takes 1.9 us on average, 0.7 of it to put the call into the
  library's form and 1.2 in the library; by itself, over and over, a Token
  transfer takes 0.2. The engine looks up some 52,000 of 206,000 calls, and traces cover 3 to 5% of
  the compute units, which bounds what they can gain.
- Raydium's and Orca's concentrated liquidity is no faster on a trace, 25
  to 58 us against 25 to 32 on a machine with other load. The time goes into two functions that divide
  128-bit numbers, which the library interprets.

They stay off by default because of where they can run and not because of
what they cost: the engine starts a thread and allocates, which a
validator's sandboxed tiles must not. For the block executor
`EMBERDANCER_CALL_PATHS=1` is worth it.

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
  cache record. An execution tile that finds no code there gives the
  program a place in a table in shared memory, interprets, and leaves
  the compute units with it. It makes no system call for any of this and
  needs no change to its policy.
- A free jit tile takes the program with the most units per instruction.
  One with fewer than 10 is not compiled: over an hour of mainnet that
  was four in ten.
- The execution tiles note which blocks the first 64 of those calls
  enter, and the program is compiled with these blocks together. Only a
  program that was compiled before it had 16 such calls is compiled a
  second time, once it has run 2,000 units per instruction; for that,
  32 of its calls are interpreted. Both compiles are by the quick
  compiler: in the same hour, code of the optimizing one took 1.01 times
  as long for the same programs, and code laid out by what runs 0.90
  times as long as other code.
- Code is reclaimed only after every execution tile that could be
  running it has left it (reader epochs in the `jitctl` workspace).
- `jit_store_path` keeps compiled code across restarts, keyed by the
  program, the compiler library's hash and the CPU's features. Each jit
  tile writes a file of its own and places all of its code in the shared
  region before the first request, so what one tile compiled serves all
  of them after a restart, however requests are spread then. The file is a
  log: compiling a program again adds a record. A start copies the
  newest records to a new file when a quarter of the old one has been
  replaced. A full store
  takes nothing more; `jit_store_refused` counts that.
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

Large accounts: for accounts of 32 KiB and more, the glue notes which
4 KiB chunks a transaction writes (`fd_accdb_acc_own_range`), and the
accounts database copies those chunks at commit, or takes them back if
the transaction fails, instead of the whole account. Chunks are larger
for accounts above 1 MiB. Native code knows nothing of this. The region
table it looks addresses up in shows such an account in pieces, and only
chunks already noted can be stored to directly, so the first store to
each of the others calls the glue. Whoever writes an account and does
not say where (`fd_accdb_acc_own`), or grows it, gets the whole account
copied. In the pieces, entries of the table overlap, always mapping an
address to the same place, so that a load over the end of a piece finds
an entry that holds all of it. A store goes by the last entry that
starts at or below its address. The compiler library proves that lookup
for such tables on x86-64 and on ARM64 (`OverlapRegionLookup.lean`), but
its theorems about whole programs hold of such tables, and of a stack
and heap that are open to stores only in part (`Text.tx_runs`,
`HostGlue.lean`). `EMBERDANCER_LAYOUT_LOG` writes down every table, for
the library's proved check of them (`tests/HostLayout.lean`). A
library that looks stores up in another way is refused when it is
loaded (`trjitt_probe_overlap`).

After each run the program's stack and heap must be zero again. Instead
of scanning all of both, the glue bounds what can be dirty: they are open
to stores only up to what the program used in earlier runs, a store past
that extends it, and the depth
of the program's calls is read off the native stack it ran on. This
depends on how the library lays out call frames, which is checked when
the library is loaded; if the check fails, everything is scanned.

Derived addresses are shared the same way. Behind the memo of its own, a
tile looks into a table of 32,768 entries in the `pda_cache` workspace,
which all execution tiles map. An entry holds the whole derivation, and
a sequence number keeps a reader from using one that is being written.
Nobody waits and no system call is made.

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

The README has newer times, all from a quiet machine and next to
upstream Firedancer at `dc59571`, which
`contrib/emberdancer-bench/upstream_baseline.sh` sets up. The interpreter
rows here are this tree's, not upstream's: they have the changes that are
always on, which are worth 6% with 8 tiles.

The same 200 slots as below, 136,961 transactions, on 16 virtual cores
of an EPYC Genoa server that other jobs use too, tiles pinned, three jit
tiles, direct token instructions, workspaces on huge pages where the
kernel had some. Eight blocks are published ahead. Accounts start in the
cache. *Cold* starts with no program compiled, *warm* with the store of
an earlier run, as a restarted validator does. Every run reproduced all
200 signed bank hashes. The table has all of them, disturbed ones
included.

| Execution tiles | Programs | Total, median (range) | p50 per slot | Execute, mean per transaction | Runs |
|---:|---|---:|---:|---:|---:|
| 1 | interpreter | 26.4 s | 132 ms | 141 us | 1 |
| 1 | cold | 15.0 s | 70 - 71 ms | 58 us | 2 |
| 1 | warm | 13.7 s (13.6 - 13.7) | 66 - 67 ms | 48 us | 2 |
| 4 | interpreter | 10.3 s | 62 ms | 142 us | 1 |
| 4 | cold | 5.6 s (5.4 - 6.0) | 23 - 27 ms | 77 us | 3 |
| 4 | warm | 4.3 s (4.2 - 5.6) | 21 - 26 ms | 50 - 53 us | 4 |
| 8 | interpreter | 10.1 s | 63 ms | 144 us | 1 |
| 8 | cold | 5.4 s (5.0 - 5.8) | 21 - 23 ms | 78 - 82 us | 3 |
| 8 | warm | 4.1 s (3.7 - 10.4) | 20 - 48 ms | 52 - 144 us | 6 |

Mean cost per transaction outside of execution, in microseconds, with
programs and accounts warm (median of the runs):

| | 1 execution tile | 4 | 8 |
|---|---:|---:|---:|
| Load accounts | 8.5 | 9.9 | 11.7 |
| Check age, duplicates, fee payer | 2.2 | 2.3 | 2.4 |
| Commit | 5.2 | 5.9 | 6.3 |
| Between replay and the tile, both ways | 2.0 | 4.3 | 9.6 |

An earlier version of this section had 21 us to load and 8 us to commit
with four tiles. Much of that was the test's own doing, and is fixed in
the test: it left gigabytes of modified accounts in the cache, which
execution then had to write out, it paid a page fault for each 4 KiB
page of its workspaces, and a memory limit made the kernel take the
tiles' code away and read it back. The last, together with other
jobs on the machine, probably also explains the runs that were 1 to 3 s
slower now and then.

- **Half of the transactions load in under 7 us and commit in about 2.**
  The means are made by few.
- **Four fifths of the commit time is one program**, the market maker
  `dammHkt7`: a quarter of the transactions after slot 64, 19 us each. A
  commit copied the whole account, several hundred KiB, while on average
  ten cache lines of a large account changed, spread over a third of it.
  These transactions are also the longest chain of most blocks. Since
  these figures were taken, commits copy only the 4 KiB chunks that were
  written (see "Large accounts" above).
- **More than four execution tiles bring little**, because the blocks
  have no more parallelism, and with eight a transaction waits twice as
  long for replay, which is one core.
- **Shared derived addresses** answer half of the 96,000 derivations that
  a tile's own table does not have.
- **Vote rewards and certificates are not a bottleneck of replay**: the
  tiles already apply and verify them in slices, with the hash of each
  vote account's previous image remembered. That was missing only in
  the block harness.
- **Reading accounts from disk first** adds 5 us per transaction with
  four tiles and little to the total: 4.4 s.
- **Runs that execute at half speed from start to end** shared their CPUs
  with another job. An earlier version of this section called them
  unexplained. The two slowest warm runs of the table, 5.1 and 10.4 s,
  ran while a test with eight workers was on the same cores. Eight busy
  loops pinned to the execution tiles' CPUs bring the effect back: 9.9 s
  in total, and 465 us for the median transaction that creates a token
  account, where it was 470. Alone, 16 runs in a row took 3.7 to 4.0 s.
  For three slow runs of that day no other job could be named. The test
  now reports how long an execution tile waited for its CPU and warns if
  the times are not to be used.

### Signatures and hashes in the tiles

Everything that is not a transaction took 22 ms of tile time per slot:
signatures 8.4, account hashes 9.2, vote rewards 3.6, certificates 0.9 and
PoH 0.02. Execution tiles count this now (`TaskDurationNanos`,
`TaskProcessed`), and `test_replay_multitile` prints it.

- **Tables of keys that sign often** (`fd_ed25519_lane_cache`). The 200
  slots have 196,021 signatures by 13,804 keys, and the three busiest keys
  made a quarter of them. For a key that has signed twice, the tiles share
  tables of [2^(64g)](-A) for g from 0 to 3. A group of eight then takes 60
  doublings instead of 252 and decodes no key: 3.6 to 4.0 us per signature
  instead of 7.6. A single unknown key in the group costs most of what that
  gains, so replay puts transactions by known signers in tasks of their
  own. All signatures of the 200 slots on one Zen 5c core took 1.67 s
  before and 1.02 s now. Without the tasks of their own it is 1.25 s, and
  with a cache in each of eight tiles instead of a shared one 1.35. Results are those
  of `fd_ed25519_verify` for every input. An entry has a version, and who
  used it looks at the version again before believing the result.
- **Hashes of account versions** (`fd_lthash_memo`). A block subtracts the
  hash of each account it writes as it was, which is the hash that an
  earlier block added. The tiles share those of accounts above 439 bytes.
  They are found by address, owner, lamports, size, and the cache line that
  holds the data with its sequence number (`fd_accdb_acc_version`). It
  keeps two versions of an account, because a block may add the new hash
  before it subtracts the old one. Half of the bytes are no longer hashed.
  For smaller accounts it costs as much to fetch a hash from another
  tile's cache as to compute it. Those go through `fd_lthash_adder`, which
  now fills up a batch of ten or more with empty messages and subtracts
  their hashes.
- **Trees of large accounts** (`fd_lthash_tree_cache`). Of the 1,830 MiB
  that were still hashed, 91% were accounts above 128 KiB, and nearly all
  of those had been hashed a few blocks before. The tiles share BLAKE3
  trees of 84 accounts from 32 KiB to 10 MiB, in 120 MiB of memory. A tree
  has a copy of the account as it was hashed last. The next version is
  compared with that, 1 KiB at a time, and only what differs is hashed. A
  516 KiB account with one KiB changed takes 14 us instead of 91 to 105.
  One tile at a time uses a tree. Another tile that wants the same one
  hashes the account as a whole and does not wait. The marks of written
  chunks (see "Large accounts" above) are not used: they say what changed
  since the version before, and the tree may be of an older one or of
  another fork. With 8 tiles account hashes take 4.6 ms of tile time per
  slot instead of 6.2 (5 runs each). The rest is small accounts, finding
  accounts in the cache, and the comparison.

What did not help: batches of 16 accounts instead of 8 while transactions
run, prefetching for the comparison with a tree, and a walk over the vote
accounts that copies less for each one a reward slice skips (3.58 and 3.55
ms per slot). Vote rewards are storing, hashing and finding accounts. What is not worth it: the sum of the signers' keys for a certificate is
already the sum of all keys minus the missing ones, with one final
exponentiation, and all certificates of a slot take 0.9 ms together.

`--lthash-memo 0`, `--lthash-trees 0` and `--signer-cache 0` turn them off
in the test.

### The next transaction is there before the last one is done

Most of a mainnet block's time is one chain of transactions, each waiting
for the one before it. A transaction that was done used to be reported to
the replay tile, which then sent the next one.

Every transaction reaches its execution tile through a buffer in shared
memory (`fd_execrp_chain_t` in `src/discof/replay/fd_execrp.h`). While the
tile executes one, the replay tile looks for a transaction that waits for
it and for nothing that is not on that tile (`fd_sched_chain_next`), and
adds it. Up to two wait there. It could not start earlier elsewhere, and
here it starts at once. Whatever else a transaction releases goes to other
tiles, and nothing is added while a transaction is ready that no tile has.

The tile closes the buffer when it has executed all there is, before it
reports the last one. Adding and closing are a compare-and-swap on the same
word, so a transaction is either taken or stays with the replay tile. Each
transaction is still committed and reported by itself. A capture, runtime
diffs and protobuf dumps get their transactions one by one.
`SchedTxnChained` and `SchedTxnChainMissed` count what a tile took and what
came too late.

### What is known of a transaction before its turn

Two things that a transaction needs at its turn do not depend on the
transactions before it: the BLAKE3 hash of its message, by which the
status cache knows it, and the addresses in its lookup tables, which the
scheduler resolves anyway when it parses the transaction. Both are left in
shared memory, one `fd_txn_memo_t` (`src/flamenco/runtime/fd_txn_memo.h`)
for each of the scheduler's transaction indices.

- **The hash** comes from the tile that checks the signatures, for its
  whole group side by side and before the signatures, or from an early
  run. Nobody waits for it: a turn that finds none computes it.
- **The addresses** are those as of the root, while the runtime resolves
  as of the parent block. Tables only grow, and one that was deactivated
  stays usable, and cannot be closed, until that slot has left the slot
  hashes. So they are the same for 512 slots after the root, or after the
  deactivation if that was earlier (`fd_alut_slot_max`). After that, or
  if the scheduler could not resolve them, the runtime does, and any
  error comes from there.
- **Indices are used again.** Each use has a number, which goes to the
  tiles with the index. A tile that is late finds another number, and
  what it writes is not read.

`TxnMessageHashRemembered`, `TxnMessageHashComputed`, `TxnLutRemembered`
and `TxnLutResolved` count what turns found. The memory is 2 KiB for each
of `max_transaction_lookahead_buffer_size` transactions. `--verify` in the
test works everything out again and compares.

### Chains on kept paths in the tiles

`kept_paths = true` in `[development.emberdancer]` brings
[chains](#chains-in-mainnet-blocks) into the tiles. Replay's dispatcher
finds transactions that wait for nothing but each other and sends up to
128 of them to one execution tile at once. That tile executes them on its
own copy of the accounts and commits once.

    replay --- chain ---> execrp --- transactions without a path ---> jit
                            ^                                          |
                            +---- paths and their code, in memory -----+
                                  that these tiles share

- **Recording and executing are apart.** The last `jit` tile records
  paths and writes their code, and never runs it. It compiles programs
  only when there is nothing to record. For recording, a program is
  decoded and not compiled: that takes 0.2 to 20 ms, and the program that
  most chains wait for comes first. Execution tiles run it,
  and have the same system call policy as without. A new path is used
  only after an execution tile has tried it on the transaction it was
  recorded from and got what the runtime did.
- **The memory is at the same address in all of them**, the library is
  not. So the code calls it through a table that each process has for
  itself.
- **Which kinds go into chains** is learned as blocks go by. A kind that a
  block has eight of is tried once per block for as long as more of them
  find paths. What waits for one member of a chain waits for all of it,
  so a chain that is only being tried ends as soon as the runtime had to
  execute something.
- **What is recorded has to pay.** On a path a transaction still takes 10
  to 20 us, for the checks around it. If the runtime needs less than 30,
  no path is recorded. A kind gets four paths, and one more for every
  four transactions that ran on them: many kinds never come back on the
  same one. When there is no room for more, everything is discarded and
  recorded anew, but at most once in 4,096 slots.
- **All versions, tips included.** The runtime takes the fee and works out
  the limits before it tries a path. So transactions that differ only in
  what they pay share paths, version 1 has them too, and what a tip
  account gains is counted as the runtime does. So do transactions with a
  durable nonce: the tile checks and advances it with the runtime's own
  code (`chain_nonce_advance`), and the path starts behind that.
- **Programs are known by where their bytes are**
  (`fd_accdb_acc_version`). A tile used to compare the image of each
  program, up to 10 MiB, once per block. That was up to half of the time
  chains took. With `kept_paths_verify` they are still compared.
- **In between.** A transaction without a path that waits for the member
  before it, and for nothing outside the chain, comes along if no other
  does.
- **What no path holds for** is executed by the runtime on the same tile,
  in its place.

Seconds for the 200 slots, warm, same conditions as above but with the
library of `trjitt` `bbbbc94`. Other projects were compiling on the
machine most of the time:

| Execution tiles | Without | With | p50 per slot |
|---:|---:|---:|---:|
| 8, little or nothing else running | 3.7 - 4.0 (16 runs, older library) | **2.7 - 2.8** (2 runs) | 20 -> 12 ms |
| 8, some other load | 3.9 - 4.0 (2) | 3.0 - 3.1 (2) | 21 -> 13 ms |
| 4, some other load | 4.4 (1) | 3.8 (2) | 21 -> 17 ms |

For one of the two runs at the top, 2.74 s, the other load was not
measured; the other, 2.85 s, had 8% of one core. With eight cores' worth
of other work both kinds of run took over 18 s, and still got every hash
right.

**Paths engage in every run**: in 15 of 15 quiet runs with 8 tiles (2.68
to 3.01 s, median 2.75), 5 of 5 with 4 (3.70 to 3.88 s) and 5 of 5 with
one. Before, 5 of 15 runs with 8 tiles got next to nothing from them, for
two reasons that come to the same:

- The market maker's program was loaded late, behind others.
- It was loaded in time, but then the recorder was busy for 600 ms with
  another program, and nothing was recorded meanwhile.

The dispatcher (`fd_exec_fission_admit`) counted each try as it sent it,
so eight blocks, a tenth of a second at this speed, were enough to make it
back off. Now the tiles count for each kind what was found and what was in
vain, and only the second counts as a try. The recorder takes programs and
transactions in turns. The tables of kinds have sets of four places: the
200 slots have 4,600 kinds, which took the single places of a table of
4,096 from each other 3,600 times.

Loading a program took up to 120 ms at that time, now and then 300 to
600. Since programs are only decoded it is 20 at most. That gained less
than expected, because **the start was not waiting for the recorder**:
the market maker is hardly there in the first 47 of these 200 slots. It
sends a few hundred transactions in slots 16 to 22 and 30 to 37, and some
150 per slot from slot 48 on. Paths kept across restarts could gain
little more here: of 27,769 transactions about 330 were executed in full
in chains, nearly all while their path was being recorded.

**Arbitrage that fails** is 52,000 of the 137,000 transactions, and 43,500
of those are version 1. Most of them are cheap: 27 us on average for
version 1 without a nonce or tip. If each of the failed version 1
transactions that comes back with the same accounts were on a path, that
would save 2% of the tiles' time, and 7% if the accounts did not matter.
Recording all of them made replay slower, which is where the rules above
come from.

Since then: version 1, tips and derived addresses on paths, chains with
transactions that have none, and programs known by their version (library
`trjitt` `9806da8`). 8 tiles, runs taken in turn with the build from
before, 4 accepted of each: 2.56 s (2.53 to 2.69) against 2.77 (2.69 to
2.96), p50 per slot 10.5 against 11.8 ms. With 1 and 4 tiles there was no
quiet run to compare.

The market maker's transactions took 18 ms of tile time per slot and now
take 4 (slots 70 to 120). They no longer set the pace, so
**copying less at a commit is not worth much any more**: those of them
that still commit on their own spend 0.2 ms per slot on it.

With `kept_paths_verify` the runtime executes every transaction on a path
as well: 138,404 in five runs with one, four and eight tiles, without a
difference. All runs, also with one tile, reproduced the 200 signed bank
hashes, and the test with a copied transaction rejects it with chains
too.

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
- "A result finds the accounts in the caches of the tile that finished
  last, so give that tile the next transaction." It changed neither how
  often a pool stayed on its tile nor the time to load it.
- "Compare before copying a large account back, only ten cache lines of
  it changed." Reading both copies takes as long as writing one: 19.0 us
  against 19.0 us. Knowing which chunks were written is what helped.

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
| `EMBERDANCER_FISSION_CHAIN_MIN`, `EMBERDANCER_FISSION_RECHECK` | 8, 1024 | The shortest chain that is made a node of its own (0: none); one in how many transactions on a kept path the runtime executes as well |
| `EMBERDANCER_CALL_PATHS`, `EMBERDANCER_CALL_RECHECK`, `EMBERDANCER_CALL_DUTY`, `EMBERDANCER_CALL_REPORT` | 0, 1024, 10, 0 | Run single instructions and calls on synthesized traces (`verify`: have the runtime execute all of them too, and stop at a difference); one in how many is executed by the runtime as well; the share of a core the recorder may take, in per cent; totals on stderr at exit |
| `EMBERDANCER_SIM_LIB` | unset | Library with the fission engine, if it is not in the JIT library |
| `EMBERDANCER_FISSION_SYNC`, `EMBERDANCER_FISSION_FORCE`, `EMBERDANCER_FISSION_MEMBERS`, `EMBERDANCER_FISSION_REPORT` | 0, 0, 8, 0 | For tests and benchmarks: wait for programs to be compiled instead of declining the block; take blocks without an expected gain; how many transactions a recorded path has to be good for; a line of stage times per block |
| `EMBERDANCER_TOKEN_FASTPATH` | 0 | `proved`: run directly the SPL Token transfers whose effect and units are proved in Lean against the bytecode (`trjitt_token.h`), and nothing else. `1`: also what is written in C by hand and tested against the VM, that is Token-2022, creating, syncing and closing token accounts, and transfers whose authority is a token account. In the validator `token_cpi_fastpath` is the first and `token_cpi_fastpath_unproved` adds the second |
| `EMBERDANCER_VERIFY_CREDIT`, `EMBERDANCER_VERIFY_PDA_CACHE`, `EMBERDANCER_VERIFY_TOKEN_FASTPATH` | 0 | Check every credit, remembered address or direct token instruction against a full execution; a difference is fatal |
| `EMBERDANCER_VERIFY_REGION_MEM` | 0 | Run every memory system call through its own code as well; a difference is fatal |
| `EMBERDANCER_LAYOUT_LOG` | unset | File for the memory layout of every run of native code, at its start and after every callback but the memory system calls that are answered on the spot: a line of numbers each, which `tests/HostLayout.lean` of the compiler library checks against what its theorems ask of a host. Slow, and large: a block can take gigabytes |
| `EMBERDANCER_WORKLOAD_CENSUS`, `EMBERDANCER_WORKLOAD_OUT` | 0, `workload_census.bin` | Record what every program and transaction did, for `contrib/emberdancer-bench/workload_census.py`. Turns fission off |
| `EMBERDANCER_GPU`, `EMBERDANCER_GPU_FORCE`, `EMBERDANCER_GPU_WAVE_MIN` | 0, 0, 128 | GPU co-processing; forced mode sends every sBPF candidate to the GPU first. Without the Vulkan headers at build time the GPU path is left out, and all that says so is a warning that no GPU is available |
| `EMBERDANCER_GPU_LTHASH` | 1 | 0 leaves the account hash to the workers while the GPU verifies signatures |

`contrib/emberdancer-bench/README.md` documents the JIT variables and
the benchmark tools.
