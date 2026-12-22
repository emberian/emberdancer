# emberdancer 🔥

emberdancer is a fork of [Firedancer](https://github.com/firedancer-io/firedancer),
the Solana validator written from scratch in C. It is about one question:
how fast can real mainnet blocks be replayed without giving up the
sandbox, the bank hash, or the ability to check the answer?

It adds four things to the validator's own tiles:

- **Native sBPF execution** by [`trjitt`](https://github.com/emberian/trjitt),
  a multi-tier JIT compiler written in Lean 4, inside the unchanged system
  call policy of the execution tiles.
- **Kept paths**: chains of transactions that wait for each other are run
  from recordings of what the programs do. The recorder names no program.
- **Direct SPL Token and Token-2022 instructions** in C, priced to the unit.
- **Derived addresses shared** between tile processes.

A block harness for experiments adds a parallel executor, whole-block pool
fission, commutative credits and Vulkan GPU offload.

> [!WARNING]
> This is research software. Nothing here has run in a validator on a live
> network. Apart from the derived address cache, everything above is **off
> by default**.

## 200 mainnet slots in 2.8 seconds

Slots 482,658,242 to 482,658,441: 136,961 transactions, 6.83 billion
compute units as the cost model charges them, 80 seconds of chain time at
400 ms per slot. They are replayed by the real `replay`, `execrp`, `accdb`
and `jit` tiles, each in its own process and seccomp sandbox. Every run
below reproduced all **200 of 200 bank hashes in the signed Alpenglow
footers**.

| Execution tiles | Programs | Total | p50 per slot | Runs |
|---:|---|---:|---:|---:|
| 1 | interpreter | 26.4 s | 132 ms | 1 |
| 1 | native, warm | 13.7 s | 66 - 67 ms | 2 |
| 4 | interpreter | 10.3 s | 62 ms | 1 |
| 4 | native, warm | 4.3 s median (4.2 - 5.6) | 21 - 26 ms | 4 |
| 8 | interpreter | 10.1 s | 63 ms | 1 |
| 8 | native, warm, shared host | 4.1 s median (3.7 - 10.4) | 20 - 48 ms | 6 |
| 8 | native, warm, quiet host | 3.7 - 4.0 s | 20 ms | 16 |
| **8** | **native, warm, kept paths, quiet host** | **2.74 and 2.85 s** | **12 ms** | **2** |

The last row is 28 to 29 times faster than the chain produced the blocks.

- **Hardware**: 16 virtual cores of an AMD EPYC Genoa server, tiles
  pinned, three `jit` tiles, direct token instructions on.
- **"Warm"** means compiled programs are loaded from the last run's store,
  as after a validator restart. Starting with nothing compiled takes 5.4 s
  with 8 tiles. Accounts start in the cache in all rows; reading them from
  disk first added about 0.1 s with 4 tiles.
- **Load matters.** The 2.8 s rest on two runs. For one the machine's
  other load was not measured; for the other it was 8% of one core. With
  some other work on the machine it is 3.0 to 3.1 s, against 3.9 to 4.0
  without kept paths. The 16 quiet runs without them used an earlier build
  of the compiler library. The 10.4 s run shared its cores with another test.
  The test now warns when that happens.

### What is on the clock

[`test_replay_multitile`](src/app/firedancer-dev/tests/test_replay_multitile.c)
puts FEC sets where the repair tile would, and stops the clock when replay
reports the last block complete.

| Timed | Not timed |
|---|---|
| Parsing blocks from FEC set payloads | Network ingest, gossip, turbine, repair |
| PoH verification | The leader's signature and Merkle proof on each FEC set (`shred` tile) |
| Every transaction's Ed25519 signatures (`FD_EXECRP_TT_TXN_SIGVERIFY`), and signature precompiles | Loading the snapshot, starting the tiles, reading stored native code |
| BLS12-381 aggregate certificates in the footers (`FD_EXECRP_TT_CERT_VERIFY`) | Voting and block production |
| Duplicate rejection in the status cache (`fd_txncache`) | |
| Conflict scheduling, execution, commit | |
| Out-of-band LtHash, vote rewards, fees | |
| Bank hash, compared with the signed footer | |

The captured span has no epoch boundary. Forks are covered only by a test
that appends an already processed transaction to a block, with valid PoH:
replay has to mark that block dead and still accept the original.

### One contested pool

Every swap reads the reserves the swap before it wrote, so thousands of
swaps on one PumpSwap pool are a single chain and more cores do not help.
Whole-block fission in the harness takes the chain apart. Execution time
only, 16,384 swaps:

| Machine | In order, 1 core | Fission, 1 core | Fission, best |
|---|---:|---:|---:|
| AMD Zen 5, isolated cores at 4.0 GHz | 32,900/s | 161,000/s | **309,000/s** on 3 cores |
| AMD EPYC Genoa, shared, 16 virtual cores | 24,100/s | 172,500/s | **339,900/s** on 8 |

What has to stay in order costs **0.13 µs per swap**. The rest of the time
goes to recording paths (10 to 15 ms per block) and to reading and writing
accounts. Ordinary mainnet blocks are not shaped like this, and this engine
declines all 200 of them. Kept paths are the version that works there.

## What mainnet executes

We measured those slots program by program and, for the accounts that order
transactions, [word by word](docs/MAINNET_WORKLOAD_200SLOT.md). The design
follows from what we found.

- **Blocks are deep, not wide.** The median slot has a chain of 190
  dependent transactions. Account conflicts leave room for only 2.5 to 3
  times parallelism, so shortening chains is worth more than adding cores.
- **One market maker sets the pace.** The prop AMM `dammHkt7jm…` executes
  43% of all compute units. Of the time spent on the longest chains, 86.4%
  is in transactions that wait on its state. (Weighting chains by time
  instead of length gives 76%.)
- **Its transactions share almost nothing.** Each quote update writes its
  own slot of a ring buffer of at least 516 KB. All it needs from the one
  before is three 8-byte words (a sequence number and two ring cursors) and
  the fee payer's balance. Account locks cannot express that.
- **Pools are locked far more than they are changed.** On 96.5% of the 7,862
  pool dependencies on the longest chains, the later transaction reads no
  pool data that the earlier one changed. Most are arbitrage attempts that
  find nothing or fail.
- **The hot spots outside of that are few.** The Associated Token program
  takes 4.3% of program time. Programs search for derived addresses 180,685
  times and make 169,870 token calls.

## How it works

| Subsystem | Runs in | Default |
|---|---|---|
| Native code (`vm_mode`) | validator tiles, harness | off |
| Kept paths (`kept_paths`) | validator tiles, harness | off |
| Direct token instructions (`token_cpi_fastpath`) | validator tiles, harness | off |
| Shared derived addresses | validator tiles, harness | **on** |
| Ready-link polling in `replay` | validator tiles | **on** |
| Whole-block pool fission, credits, parallel conflict DAG | harness | |
| GPU signatures and account hash | harness | off |
| GPU Reed-Solomon | library and tests | |

### Native code without giving up the sandbox

An execution tile may not open files, start threads, map memory or make
memory executable. So it does not compile.

- **W^X across processes.** `jit` tiles write machine code into a shared
  workspace (1.5 GiB by default). Execution tiles map it read and execute
  only, before they enter their sandbox. No tile process has a mapping that
  is both writable and executable, and the execution tiles' system call
  policy and `RLIMIT_NOFILE=0` stay as they were.
- **Tiering without waiting.** A program's state is one 32-bit word in its
  program cache record. A tile that finds no code queues a request in shared
  memory and interprets meanwhile. The quick compiler comes first, the
  optimizing one after 64 calls or 2 million compute units.
- **Reclamation by reader epochs.** Code is freed only once every tile that
  could be running it has left.
- **Restarts.** With `jit_store_path` set, each jit tile loads its stored
  code into the shared region before the first request, so what one tile
  compiled serves all. The 700 programs of these slots take about 1 GiB.
- **Cheap edges.** Memory system calls are answered from the region table
  native code already uses. After a call, only the stack and heap a program
  can have dirtied are cleared: a watermark from its earlier runs, and call
  depth read off the native stack. That took it from 298 KB per call to 59,
  over two changes.

**What is proved.** Lean's kernel checks that `trjitt`'s translation of sBPF
into its intermediate form and its quick and optimizing passes preserve
meaning. On the machine code side there are proofs for many individual
x86-64 and ARM64 instruction sequences, but the theorem that joins them for a
whole x86-64 program is still open. ELF loading, the C runtime and the glue
in this repository are tested and not proved. [trjitt's README](https://github.com/emberian/trjitt#readme)
keeps the exact list.

### Kept paths: fission for real blocks

```text
 replay ── chain of ≤128 txns ──▶ execrp ── txns without a path ──▶ jit
                                    ▲                                │
                                    └── paths + native code, shared ─┘
```

1. **Record.** The first `jit` tile runs a transaction in an sBPF
   interpreter that tracks where every byte comes from. The result is a
   path: what the outcome computes from account data, balances, addresses,
   instruction data and the clock, and guards on every branch that depends on
   them. Addresses may be computed, which is how a path follows a rotating
   ring buffer. Guards keep it inside the account and off everything else.
2. **Contract.** `replay` finds transactions that wait only for each other
   and sends up to 128 of them to one execution tile as a unit.
3. **Run.** The tile executes the chain on private copies of the accounts
   and commits once. Whatever no path fits is executed by the ordinary
   runtime, in its place.

A path is used only after it has reproduced, byte for byte, what the
runtime did with the transaction it was recorded from. After that the
runtime also executes one in 1,024, and a path that differs is dropped.
Paths name programs by content, so an upgrade retires them.

The market maker's transactions went from **18 to 4 ms of tile time per
slot**. With `kept_paths_verify` the runtime executed all 41,946
transactions on paths as well, over two runs, **without a difference**.

Limits: nearly all of the gain is that one market maker. It takes about 50
slots after a start until most of its transactions are on paths, and paths
are not kept across restarts. Transactions that derive addresses from
varying inputs are not recorded, which leaves out PumpSwap, Pump.fun and
Meteora swaps.

`trjitt` has Lean proofs that this kind of split execution equals sequential
execution, and that paths extracted from sBPF are sound under their guards.
They are about a Lean model without cross-program calls. The C engine used
here is held to the runtime by the checks above.

### Runtime and IPC

- **Derived addresses.** A 32,768-entry table in shared memory, guarded by
  sequence numbers, lets one tile use what another derived. No locks, no
  system calls. It answers half of the lookups a tile's own table misses.
  Two bump seeds are hashed in the time of one.
- **Token instructions.** Token-2022 charges 54 units for each extension it
  walks past plus a constant for each it was looking for, so any order of the
  known extensions can be priced exactly. 96.6% of the 169,870 token calls
  run in C; whatever is uncertain or would fail goes to the VM. 204,000
  random instructions, 133,089 of them taken directly, matched the VM in
  result, units, accounts and logs.
- **Ready-link polling.** `STEM_POLL_READY` lets a tile go straight to an
  input link that has something. The round trip between `replay` and an
  execution tile fell from 5.2 to 3.9 µs per transaction.
- **Parallel conflict DAG** (harness). Accounts are sharded by SipHash-1-3
  under a random key, so nobody can aim collisions at it, and a collision can
  only add an edge. Synthetic blocks of 16,384 transactions build at 168 ns
  each on 16 threads, 5.95 million per second. Real blocks are smaller and
  cold in the cache, and take about 1.8 µs per transaction with 4 workers.
- **Credits** (harness). Transactions that only pay into the same fee
  account run side by side. This takes 256 pools quoted in wrapped SOL from a
  chain of 2,048 to one of 64, and does next to nothing for the captured
  mainnet blocks. It rests on a list of programs whose use of the balance was
  checked by tracking, not proved.

### GPU co-processors

Vulkan compute shaders, bit-exact against Firedancer's CPU code on AMD RADV
and NVIDIA's driver. Best rates on an AMD Radeon RX 6750 XT with the input
already in GPU memory:

| Kernel | Rate | Against 8 CPU threads (i9-12900) |
|---|---:|---:|
| BLAKE3 + LtHash, 165-byte accounts | 44.4 M accounts/s | 16.2x |
| Ed25519 verification | 1.17 M signatures/s | 3.0x |
| Reed-Solomon 32:32 encoding | 463 Gbit/s | 3.9x |

Copying the input over first costs little for signatures (1.13 M/s) and a
lot for the others: 12.2 M accounts/s, and Reed-Solomon drops to
17 Gbit/s, below the CPU. In a whole block, signatures belong on the GPU at
any worker count. The account hash does not from 8 workers on, because
collecting the accounts for it takes longer than hashing them.

`trjitt` also has a GPU library for counterfactual quotes: the same swap with
thousands of different amounts, cross-program calls included. 16,384
amounts per batch, host to host, each checked against a CPU result:

| Swap | AMD Radeon RX 6750 XT | NVIDIA RTX 3080 |
|---|---:|---:|
| PumpSwap, 7 cross-program calls | 1.78 M/s | 1.50 M/s |
| Orca Whirlpool | 2.29 M/s | 1.87 M/s |
| Pump.fun | 3.26 M/s | 2.41 M/s |

## Build

Linux on x86-64 only, as upstream; the code relies on x86 memory ordering.

```bash
git clone https://github.com/emberian/emberdancer.git
cd emberdancer
./deps.sh        # check for and install system packages
make -j          # firedancer and firedancer-dev
```

This is all it takes for the interpreter. For native code, build the
compiler library too. `elan` picks the right Lean version:

```bash
git clone https://github.com/emberian/trjitt.git
cd trjitt
lake build libleansvm_jit      # .lake/build/lib/libleansvm_jit.so
```

Then turn things on in the validator's TOML file.
[`default.toml`](src/app/firedancer/config/default.toml) documents every
option under `[development.emberdancer]`:

```toml
[development.emberdancer]
    trjitt_lib         = "/path/to/libleansvm_jit.so"
    vm_mode            = "tiered"
    jit_tile_count     = 1
    jit_store_path     = "/path/to/jit.store"   # executed: keep it private
    token_cpi_fastpath = true
    kept_paths         = true
```

To set up and operate a validator, see the
[Firedancer documentation](https://docs.firedancer.io/).

## Reproduce

The mainnet capture is not in this repository. Given one,
[`pack_capture.py`](contrib/emberdancer-bench/pack_capture.py) prepares it.
Its header describes the input. The replay needs root for the sandbox, up
to 12 GiB of memory, and a tmpfs mounted with `huge=always`:

```bash
python3 contrib/emberdancer-bench/pack_capture.py CAP_DIR SHREDS_DIR 482658242 200 PACK_DIR

make -j test_replay_multitile
sudo "$(make --silent objdir)/unit-test/test_replay_multitile" \
  --pack PACK_DIR --shmem-path /path/to/tmpfs --work-dir /path/to/scratch \
  --slots 200 --execrp 8 --jit-tiles 3 --cached 1 \
  --vm-mode tiered --jit-lib /path/to/libleansvm_jit.so --jit-store /path/to/jit.store \
  --token-fastpath 1 --paths 1
```

The first run fills the store, the second is warm. `--paths 2` has the
runtime check every transaction on a path, `--dup block` tries to slip in
a duplicate, and `--cpus` pins the tiles.

For the GPU kernels, with a Vulkan 1.3 driver and `glslc`:

```bash
src/ballet/gpu/build_and_bench.sh --test-only   # differential tests
src/ballet/gpu/build_and_bench.sh --reps=11     # and benchmarks
```

## Read more

| | |
|---|---|
| [EMBERDANCER.md](EMBERDANCER.md) | Every component, its measurements, what is unfinished, and which ideas did not survive measurement |
| [Mainnet workload](docs/MAINNET_WORKLOAD_200SLOT.md) | What 200 slots execute, and what puts it in order |
| [DeFi gauntlet](docs/DEFI_GAUNTLET_REPORT.md) | Stress blocks, pool fission, credits, token pricing |
| [GPU co-processor](docs/EMBERDANCER_GPU.md) | LtHash and Ed25519 shaders |
| [Shreds and storage](docs/EMBERDANCER_STORAGE_SHREDS_MEMFD.md) | Reed-Solomon on the GPU, a write-ahead log, NVIDIA and AMD portability |
| [Benchmark tools](contrib/emberdancer-bench/README.md) | Harness configuration and commands |

## License

emberdancer is built on [Firedancer](https://github.com/firedancer-io/firedancer)
and, like it, available under the
[Apache 2 license](https://www.apache.org/licenses/LICENSE-2.0). It includes
external libraries under a variety of licenses. See [LICENSE](LICENSE) and
[NOTICE](NOTICE) for the full text.
