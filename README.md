# emberdancer 🔥💃

**emberdancer** is a high-throughput Solana execution and replay engine built on [Firedancer](https://github.com/firedancer-io/firedancer). It pairs Firedancer's sandboxed multi-process tile architecture with:

1. **[`trjitt`](https://github.com/emberian/trjitt) Multi-Tier Native sBPF JIT** — a Lean 4 sBPF-to-x86-64/ARM64 compiler running across dedicated `jit` tiles (`W^X` shared memory, zero relaxation of `execrp` seccomp or `RLIMIT_NOFILE=0`),
2. **Contract-Agnostic Symbolic-Digest `PoolFission` & Kept Paths** — recording dataflow + branch guards directly from sBPF bytecode so dependent single-pool and market-maker transaction chains collapse to `0.13–4 µs` critical sections,
3. **Proved SPL Token Transfers & Shared Lock-Free PDA Tables** — `token_cpi_fastpath` runs transfers signed by the owner without the VM, by a kernel proved in Lean against the deployed bytecode: `34%` of the `169,870` token calls in 200 mainnet slots. (Hand-written C, which is tested and not proved, takes that to `96.6%`; it is a setting of its own and off.) `32,768` seqlock-guarded PDA derivations are shared across tile processes,
4. **Vulkan GPU Co-Processors, in the block harness** — no validator tile uses a GPU. Bit-exact GPU `BLAKE3 + LtHash`, `Ed25519` batch verification, Reed–Solomon `32:32` shred coding, and counterfactual AMM bulk quoting.

> [!NOTE]
> Research software: every run below reproduces **200 / 200 signed Alpenglow mainnet bank hashes** under the unchanged `execrp` seccomp policy, and has not yet been operated as a live consensus-voting mainnet node. Native code, traces and direct token instructions are opt-in under `[development.emberdancer]`: without a section of that name every program runs on the interpreter. What is always on, and has no setting: the shared PDA table, ready-link polling, copying of large accounts by the chunk, remembered account hashes and the hash trees of large accounts, and the tables of keys that sign often. The bank hash and signature verdicts depend on the last four.

---

## Performance at a Glance (vs. Upstream Firedancer)

"Upstream" is the unmodified validator code of [Firedancer `dc59571`](https://github.com/firedancer-io/firedancer/commit/dc59571f2a551cd31aefda6e087f857188fcc730), the commit this fork is based on, built and run beside it on the same machine.

**What the replay rows are.** They were measured on 22 December 2026 at `2838408`. The programs had been compiled in an earlier replay of the same slots, and three `jit` tiles had cores of their own beside the execution tiles. The token programs ran in the hand-written C (`--token-fastpath 1`), in which wrong compute units for some unusual accounts were found and fixed a day later (`3289ff3`). The rows with kept paths ran on paths that had been compared with the runtime and not proved. Since `008f529` only proved paths are kept, and since `94e87e8` they run as proved machine code, which is slower than what these rows used. Nothing here has been timed since.

| Workload | Upstream `dc59571` | emberdancer | Speedup | Throughput / Notes |
|---|---:|---:|---:|---|
| **200 Mainnet Slots — 8 Execution Tiles**<br>*(136,961 txns · 6.83B CU · 80.0s chain time)* | `10.94 s`<br>*(`67 ms` p50/slot)* | **`3.38 s`**<br>*(`17 ms` p50/slot)* | **`3.2×`** *(same 8 tiles)*<br>**`8.4×`** *(vs. 1 upstream tile)* | **`40,600 tx/s`** *(upstream: `12,500`)*, all sigs + BLS + PoH on clock<br>With kept paths, not yet proved then: `2.35 s`, `4.7×` |
| **200 Mainnet Slots — 4 Execution Tiles** | `11.23 s`<br>*(`67 ms` p50/slot)* | **`3.70 s`** | **`3.0×`** *(same 4 tiles)* | With kept paths, not yet proved then: `3.14 s`, `3.6×` |
| **200 Mainnet Slots — 1 Execution Tile** | `28.41 s`<br>*(`142 ms` p50/slot)* | **`11.92 s`** | **`2.4×`** *(same 1 tile)* | With kept paths, not yet proved then: `10.42 s`, `2.7×` |
| **1 Contested AMM Pool — 16,384 Swaps**<br>*(7-CPI PumpSwap, block harness, execution only)* | `4,870 swaps/s`<br>*(stuck on 1 core)* | **`23,400 swaps/s`** *(1 core, in order)*<br>**`282,000 swaps/s`** *(8 cores, fission)* | **`4.8×`** *(native code)*<br>**`58×`** *(pool fission)* | Only `0.13 µs/swap` has to stay in order |
| **sBPF Programs Alone, 5 DeFi Venues**<br>*(2,407 mainnet invocations, 1 core)* | `97.1 ms`<br>*(`0.22 GCU/s`)* | **`39.3 ms`**<br>*(`0.55 GCU/s`)* | **`2.5×`** | `2.3×` to `3.0×` by venue, see 2A |

---

## 1. End-to-End Validator Replay: Scaling & Feature Ablation

**Workload**: 200 consecutive mainnet Alpenglow slots (`482,658,242 .. 482,658,441` — `136,961` transactions, `6.83 B` CUs, `80.0 s` of real chain time) replayed through the real `replay`, `execrp`, `accdb`, and `jit` validator tiles, each a sandboxed process of its own.

**Method**: one 16-vCPU AMD EPYC Genoa server, tiles pinned, workspaces on 2 MiB pages, accounts in the cache at the start. Medians `[min – max]` of 5 runs per row, all from one series with emberdancer at `2838408`, configurations taken in turn. A run counted only if all other processes together used less than 10% of one CPU while it ran; the server's own services take 6 to 7%. **Every run, upstream's included, reproduced 200 / 200 signed Alpenglow bank hashes.** The same test program runs in both trees; [`upstream_baseline.sh`](contrib/emberdancer-bench/upstream_baseline.sh) sets up upstream's and lists the three changes that needs, none of them in code that executes blocks.

| Execution tiles | Upstream `dc59571` | emberdancer, first boot<br>*(nothing compiled)* | emberdancer, warm<br>*(stored native code)* | + kept paths<br>*(before they were proved)* |
|---:|---:|---:|---:|---:|
| 1 | `28.41 s` `[28.20 – 28.63]` | `13.28 s` `[13.15 – 13.66]` · **`2.1×`** | `11.92 s` `[11.80 – 12.20]` · **`2.4×`** | `10.42 s` `[10.08 – 10.45]` · **`2.7×`** |
| 4 | `11.23 s` `[11.19 – 11.28]` | `5.04 s` `[4.72 – 5.12]` · **`2.2×`** | `3.70 s` `[3.65 – 3.79]` · **`3.0×`** | `3.14 s` `[3.03 – 3.24]` · **`3.6×`** |
| 8 | `10.94 s` `[10.87 – 10.98]` | `4.31 s` `[4.26 – 4.67]` · **`2.5×`** | `3.38 s` `[3.35 – 3.43]` · **`3.2×`** | `2.35 s` `[2.32 – 2.43]` · **`4.7×`** |

emberdancer's columns also use three `jit` tiles, on cores of their own. On a warm start they compile nothing, and one of them records paths.

### Step-by-Step Ablation: Where the `28.4 s → 2.35 s` (`12.1×`) Speedup Comes From

Steps 3 to 7 each add one thing to the step before, at 8 tiles.

| Step | Configuration | Total Wall Time | p50 / Slot | Effective TPS | vs. 1 Upstream Tile | vs. 8 Upstream Tiles | What Changed |
|---:|---|---:|---:|---:|---:|---:|---|
| 0 | **Upstream, 1 `execrp` tile** | `28.41 s` | `142 ms` | `4,820 tx/s` | `1.00×` | | `150 µs` to execute a transaction |
| 1 | **Upstream, 4 `execrp` tiles** | `11.23 s` | `67 ms` | `12,200 tx/s` | `2.53×` | | Hits mainnet's `2.5–3×` DAG ceiling |
| 2 | **Upstream, 8 `execrp` tiles** | `10.94 s` | `67 ms` | `12,500 tx/s` | `2.60×` | `1.00×` | **3% from 4 more cores**: they wait on `190`-tx serial chains |
| 3 | **+ Always-on changes** | `9.96 s` | `61 ms` | `13,800 tx/s` | `2.85×` | `1.10×` | Ready-link polling, shared PDA table, chunk copies of large accounts, signer tables, hash trees |
| 4 | **+ C Token / Token-2022** | `9.85 s` | `60 ms` | `13,900 tx/s` | `2.88×` | `1.11×` | **Nothing measurable** while programs are interpreted: the ranges overlap |
| 5 | **+ `trjitt`, first boot** | `4.31 s` | `18 ms` | `31,800 tx/s` | `6.59×` | **`2.54×`** | Compiles some 130 programs while they are being replayed |
| 6 | **+ Stored native code (warm)** | `3.38 s` | `17 ms` | `40,600 tx/s` | `8.41×` | **`3.24×`** | Loads `1.01 GiB` of native code before slot 1 |
| 7 | **+ Kept-Path Subchain Fission**, before paths were proved | **`2.35 s`** | **`9.3 ms`** | **`58,300 tx/s`** | **`12.1×`** | **`4.66×`** | Runs dependent chains as one unit |

Step 7 was `2.75 s` when it was first measured against upstream. Four changes since, each measured in runs taken in turn with the build before it. The series are from different hours on a shared server, so they do not line up exactly:

| Change | Runs Each | Before | After |
|---|---:|---:|---:|
| Kept paths for version 1 transactions, tips, derived addresses (`0491e0d`) | 4 | `2.77 s` `[2.69 – 2.96]` | `2.56 s` `[2.53 – 2.69]` |
| Copy only the 4 KiB chunks of a large account that were written (`57e74a5`) | 5, 4 | `2.76 s` | `2.46 s` |
| Tables of busy signers, remembered account hashes (`e6687d9`) | 3 | `2.60 s` `[2.50 – 3.00]` | `2.43 s` `[2.39 – 2.66]` |
| Hash trees of large accounts (`2838408`) | 5 | `2.45 s` `[2.36 – 2.51]` | `2.35 s` `[2.32 – 2.43]` |

The ranges of the last two overlap. What they save is certain in tile time (below) and small in wall time, because with 8 tiles the longest chains set the pace.

### Where Every Millisecond Goes

Time of all 8 execution tiles together, per slot. Medians of the runs above, so a column adds up to 8 × its wall time per slot only to within 1%.

| 8 Execution Tiles, ms of Tile Time per Slot | Upstream | emberdancer, warm | + kept paths | Notes |
|---|---:|---:|---:|---|
| **sBPF programs and their system calls** | `97.6` | **`32.9`** (`3.0×` less) | **`23.7`** (`4.1×` less) | The part `trjitt` replaces |
| **Runtime around programs** | `8.2` | `5.9` | `7.2` | Instruction and CPI setup; running kept paths is in here |
| **Account load + commit (`accdb`)** | `18.4` | `9.1` | `7.8` | Large accounts are copied by the chunk; a chain on kept paths commits once |
| **Pre-checks (age, duplicates, fee payer)** | `1.7` | `1.7` | `1.4` | |
| **Signatures, PoH, BLS certificates, `LtHash`, vote rewards** | `21.8` | `15.5` | `15.2` | Split up below |
| **Waiting for a transaction that may run** | `288.4` | `69.6` | `38.4` | Dependency chains, and tasks in flight to and from `replay` |
| **Wall time per slot** | **`54.7`** | **`16.9`** | **`11.7`** | |

Signatures and hashes, with kept paths on. The first column is from an earlier series (3 runs), the others are 5 runs each, taken in turn:

| ms of Tile Time per Slot | Before `e6687d9` | Before `2838408` | Now | What changed |
|---|---:|---:|---:|---|
| **Transaction signatures** | `8.4` | `6.2` | **`6.1`** | 9 of 10 are by a key that signed shortly before. The tiles share tables of such keys |
| **`LtHash`** | `9.2` | `6.2` | **`4.6`** | The hash a block subtracts for an account is one that an earlier block added, so it is remembered. Of a large account only the KiB that changed are hashed: `0.5` instead of `1.8 GiB` in 200 slots |
| **Vote rewards** | `3.6` | `3.6` | `3.5` | Storing, hashing and looking up some 4 KB per vote account |
| **BLS certificates** | `0.9` | `1.0` | `0.9` | Keys, their sum and hashed messages were remembered already |
| **PoH** | `0.02` | `0.02` | `0.02` | |
| **Together** | **`22.1`** | **`17.0`** | **`15.2`** | |

**Why `3.0×` faster programs make replay `3.2×` faster**: upstream's 8 tiles spend two thirds of their time waiting for the longest chain, so what counts is how fast that chain runs. Most of it is one market maker's updates of a 516 KiB account, and those also load and commit faster now that only written chunks are copied.

Mean per transaction, in µs, upstream → emberdancer (warm, no kept paths):

| Stage | 1 Tile | 4 Tiles | 8 Tiles |
|---|---:|---:|---:|
| **Execute** | `150` → **`52`** (`2.9×`) | `152` → **`55`** (`2.8×`) | `154` → **`58`** (`2.7×`) |
| **Load accounts** | `13.7` → **`5.3`** | `15.5` → **`5.8`** | `18.2` → **`8.0`** |
| **Pre-checks** | `2.2` → `2.2` | `2.3` → `2.3` | `2.5` → `2.5` |
| **Commit** | `5.1` → **`1.9`** | `5.8` → **`2.5`** | `6.1` → **`2.8`** |
| **Between `replay` and the tile, both ways** | `1.9` → `2.1` | `3.6` → `4.7` | `7.6` → `11.6` |

### When Kept Paths Engage

They engaged in all 15 runs of the table, 5 each with 8, 4 and 1 tiles: 24,600 to 25,800 transactions ran on paths each time. Nearly all of the gain is one market maker's transactions. It hardly trades in the first 47 of these slots.

They did not always. Once, 5 of 15 runs with 8 tiles and 2 of 5 with 4 got next to no gain. The dispatcher tries a new kind of transaction once per block and backs off when nothing comes of it, and it also counted tries that nobody could have answered yet: the program was still loading, or the recorder was busy. At 70 blocks per second one slow load used them all up. Now only a real answer counts. With the recorder held up for 600 ms on purpose, the old code missed in 5 of 5 runs and the new one engaged in 4 of 4.

### What Is On the Clock in `test_replay_multitile`

[`test_replay_multitile.c`](src/app/firedancer-dev/tests/test_replay_multitile.c) injects captured FEC sets at the `repair → replay` boundary and stops the clock only after `replay` verifies the 200th signed Alpenglow footer hash:

| Included On the Clock | Upstream / Outside Capture Boundary |
|---|---|
| Block assembly & transaction parsing from FEC payloads | UDP ingress, QUIC, gossip, turbine tree, repair network I/O |
| PoH SHA-256 microblock hash-chain verification | Per-FEC-set leader Ed25519 signature & `bmtree` Merkle check (`shred` tile, `~6` sigs/slot) |
| **All `136,961+` transaction Ed25519 signature checks (`FD_EXECRP_TT_TXN_SIGVERIFY`)** | Initial snapshot load and `jit_store_path` startup mmap prior to slot 1 |
| **All `Ed25519` / `Secp256k1` / `Secp256r1` precompile verifications** | Consensus vote signing & leader block packing |
| **All 200 Alpenglow BLS12-381 aggregate footer certificates (`FD_EXECRP_TT_CERT_VERIFY`)** | |
| Status-cache duplicate detection (`fd_txncache`), conflict scheduling, VM execution, commits | |
| Out-of-band `LtHash` account lattice hashing, vote rewards, fee settlement, bank-hash check | |

---

## 2. Isolated Engine Benchmarks (DeFi Gauntlet, Single-Pool Fission & Vulkan GPU)

Mainnet blocks average only `685` txns (`34M` CU) across `190` serial dependency waves. To measure the execution engine without small-block Amdahl limits, `contrib/emberdancer-bench/defi_gauntlet.py` drives real mainnet contract bytecode and state across extreme contention topologies:

### A. sBPF Programs Alone: Five DeFi Venues

2,407 invocations recorded in mainnet slot `482,653,434`, 83% of its VM compute units. Each is replayed with its recorded system call results, so this is the engine alone. One isolated Zen 5 core at 4.0 GHz, medians of 24 passes. Every pass reproduced result, compute units and memory. Upstream's interpreter and loader are unchanged between the commit measured and `dc59571`.

| Venue | Upstream `fd_vm` | `trjitt` quick | vs. Upstream |
|---|---:|---:|---:|
| **PumpSwap** | `275 µs/tx` | **`93 µs/tx`** | **`3.0×`** |
| **Meteora** DAMM v2, DLMM | `203 µs/tx` | **`78 µs/tx`** | **`2.6×`** |
| **Prop AMM `dammHkt7`** | `407 µs/tx` | **`168 µs/tx`** | **`2.4×`** |
| **Pump.fun** *(6 transactions)* | `185 µs/tx` | **`78 µs/tx`** | **`2.4×`** |
| **Raydium CLMM, Orca Whirlpool** | `244 µs/tx` | **`105 µs/tx`** | **`2.3×`** |
| **All five** | `97.1 ms` · `0.22 GCU/s` | **`39.3 ms`** · **`0.55 GCU/s`** | **`2.5×`** |

Half of the Prop AMM's time under `trjitt` goes to applying recorded system calls, which costs both engines the same.

### B. Contested Single-Pool Throughput (16,384 7-CPI PumpSwap Swaps on One Pool)

Every swap reads and changes the same reserves, so a validator that takes account locks runs them one after the other. Execution only, without signatures and account hash, on the server of section 1. Medians `[min – max]` of 5 quiet runs. All engines produce the same block effects, upstream's included.

| Engine Mode | Cores | Throughput | Time per Swap | vs. Upstream |
|---|---:|---:|---:|---:|
| **Upstream `dc59571`** *(in order)* | 1 | `4,870 swaps/s` | `205 µs` `[203 – 210]` | `1.0×` *(more cores do not help)* |
| **Native code + C Token** *(in order)* | 1 | `23,400 swaps/s` | `42.8 µs` `[41.2 – 45.6]` | **`4.8×`** |
| **`PoolFission`** | 1 | `143,000 swaps/s` | `7.0 µs` `[6.6 – 7.1]` | **`29×`** |
| **`PoolFission`** | 8 | **`282,000 swaps/s`** | `3.5 µs` `[3.5 – 3.6]` | **`58×`** |

This engine runs in the block harness and not in the validator's tiles. Kept paths are the version for real blocks.

**Quotes on a GPU.** `trjitt` can also price one swap at 16,384 different amounts at once, against the same starting state. These are quotes and not swaps that follow each other, so they do not compare with the table above. Host to host, on an RX 6750 XT / RTX 3080: **`1.78M / 1.50M`** per second for PumpSwap, **`2.29M / 1.87M`** for Orca Whirlpool, **`3.26M / 2.41M`** for Pump.fun.

### C. Vulkan GPU Validator Co-Processors (Bit-Exact vs. Firedancer CPU)

| Primitive | RX 6750 XT (Device-Resident) | RX 6750 XT (incl. PCIe Copy) | vs. 8-Thread CPU (i9-12900) | When It Wins in the Block Harness |
|---|---:|---:|---:|---|
| **`BLAKE3 + LtHash`** *(165 B accounts)* | **`44.4 M accounts/s`** | `12.2 M accounts/s` | **`16.2×`** | Wins at `1–4` CPU workers; above `8` workers CPU account-gather dominates |
| **`Ed25519` Batch Verify** | **`1.17 M sigs/s`** | **`1.13 M sigs/s`** | **`3.0×`** | Wins at every worker count on this CPU, which has no AVX-512. With AVX-512 one core verifies about `130,000/s`, so eight come close to the GPU |
| **Reed–Solomon `32:32` Coding** | **`463 Gbit/s`** | `17 Gbit/s` | **`3.9×`** *(device)* | Wins only when chained on-device without host round-trip |

---

## 3. Why Mainnet Behaves This Way (200-Slot Word-Level Census)

Instrumenting all `136,961` mainnet transactions and the `34,433` transactions (`34,233` dependency edges) on the 200 per-slot critical paths ([`docs/MAINNET_WORKLOAD_200SLOT.md`](docs/MAINNET_WORKLOAD_200SLOT.md)) exposed four facts that drove every optimization above:

1. **Mainnet blocks are `190` hops deep, not wide**: Writable-account locks cap natural transaction-level parallelism at **`2.5×–3.0×`**, which is why upstream gains only 3% from going from `4` tiles (`11.23 s`) to `8` (`10.94 s`).
2. **One proprietary AMM (`dammHkt7jm…`) is `43.3%` of all chain CUs, `70.3%` of longest-by-count chain hops (`86.4%` of their time), and `83.9%` of longest-by-time hops (`75.8%` of time)**: Across `26,219` transactions (`213,602` calls), consecutive updates write into rotating `~4 KiB` slots of a `516 KiB` ring buffer — carrying **only three 8-byte words** (one maker sequence counter + two ring cursors) and the fee payer's lamport balance from one transaction to the next.
3. **`96.5%` (`7,588 / 7,862`) of hot AMM pool edges carry zero pool data bytes read by the successor**: Only `274` edges pass changed pool data to the next transaction; `3,881` change nothing visible at all and `3,707` touch only lamports, size, or owner (mostly reverting or no-op arbitrage probes that write-lock the pool and inspect reserves).
4. **Outside `dammHkt7jm`, runtime overhead clusters in three places**: `180,685` `sol_try_find_program_address` derivations, `169,870` SPL Token / Token-2022 CPIs, and `22.8M` memory syscalls (`sol_memcpy_` / `sol_memcmp_` / `sol_memset_`) + post-call `256 KiB` stack/heap zero-fills.

---

## 4. Architectural Tricks

### 1. Seccomp-Preserving Multi-Tile Verified JIT (`fd_jit_tile` + `trjitt`)
Firedancer's `execrp` sandbox forbids `open`, `mmap`, `mprotect`, threads, and `W+X` pages (`RLIMIT_NOFILE=0`). Instead of weakening the sandbox:
- **Cross-Process `W^X` Workspace (`jitcode`, `1.5 GiB`)**: Unsandboxed compilation happens inside dedicated `jit` tiles (forked after runtime init into a heap+store-only seccomp policy). `execrp` tiles map `jitcode` **`PROT_READ | PROT_EXEC` only** before entering seccomp lockdown.
- **Zero-Stall Lock-Free Tiering & RCU Epochs (`jitctl`)**: Each program-cache entry carries one atomic 32-bit state word. A cache miss gives the program a place in shared memory and runs the interpreter with zero stall; a `jit` tile compiles the program with the most interpreted units per instruction next, and evicted code reclaims only after all `execrp` reader epochs advance.
- **Instant Warm Restarts (`jit_store_path`)**: Every `jit` tile preloads stored machine code (keyed by `(elf_sha256, compiler_hash, cpu_features)`) into the shared `1.5 GiB` RX arena before slot 1 so the programs of an earlier run start hot (`1.01 GiB`).
- **Code Laid Out by Use**: The interpreted calls of a program that waits for its compile note which blocks they enter, and it is compiled with the usual blocks of each kind of instruction together. Programs compiled before 16 such calls are compiled once more when they have run enough to pay for it. The lists are only hints ([proved harmless for any content](https://github.com/emberian/trjitt/blob/main/docs/block-order.md)), and they are kept in the `jit_store_path` file across restarts and compiler changes.
- **Region-Table Memory Syscalls & Dirty-Watermark Stack/Heap Reset**: `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, and `sol_memcmp_` resolve directly against `trjitt`'s region table without host address walks, and post-call zeroing clears only up to the program's high-water store mark and native call-frame depth (**`298 KB → 59 KB` cleared per call**).
- **Formal Verification Scope**: For every program the verifier accepts, the x86-64 and ARM64 images that `trjitt` makes with `Quick` and `Full` are proved to return what its reference interpreter returns, on published models of the two processors. [What is proved and what is not](https://github.com/emberian/trjitt#proofs-and-their-limits). Not proved: the C in this repository around the code (tested against the interpreter), and `trjitt`'s lazy and compact compilers, which the tiles do not use.

### 2. Kept-Path Subchain Fission (`fd_exec_fission` + `TrjittPathStore`)
```text
 replay ── contracted chain (≤128 dependent txns) ──▶ execrp ── unrecorded kind ──▶ jit recorder
                                                        ▲                              │
                                                        └── shared TrjittPathStore ────┘
```
- **Concolic Byte-Provenance Recording (Zero Hardcoded Program IDs)**: A background recorder traces where every output byte comes from (account offsets, balances, pubkeys, instruction bytes, clock sysvars), emits branch guards, and synthesizes **computed window expressions** so rotating ring-buffer writes (`dammHkt7jm`) reuse a single compiled path across thousands of slots (`~80–120` paths cover `~24,000` mainnet txns).
- **DAG Chain Contraction in `replay`**: Dependent transactions (`≤ 128`) go to one `execrp` tile in one message. Those on kept paths run on one copy of the accounts and commit once. A transaction without a path comes along if it waits only for the member before it, and is executed and committed by the runtime on the same tile.
- **Proved, Not Trusted**: The recorder is C, and nothing is taken on its word. `trjitt`'s checker, written and proved in Lean, runs the transaction's programs symbolically against each recorded path, inner calls, windows and compute units included, and a path it does not accept is not kept (`certifyFissionTape_sound`). That a chain of such paths and full executions on one copy of the accounts, committed once, is the chain in order [is a theorem too](https://github.com/emberian/trjitt/blob/main/docs/symbolic-pool-fission.md#many-transactions-one-commit) (`window_serial`). The paths run as images of `trjitt`'s proved compiler (`x64_paths_run`, `arm64_paths_run`). Not proved: the C around them, which takes the fee, compares shapes, copies accounts and puts results in place. The gates below cover it.
- **Safety Gates**: Every newly recorded path must match a full runtime execution byte-for-byte before activation, `1 / 1,024` live path runs are shadow-checked continuously, program upgrades invalidate paths by content hash, and `kept_paths_verify = true` checked **`138,404` mainnet path executions, at 1, 4 and 8 tiles, with `0` byte, CU, fee or tip differences**.

### 3. Shared Seqlock PDA Workspace, Priced C Token-2022 & Ready-Link IPC
- **Cross-Tile `pda_cache` (`fd_wksp`)**: A `32,768`-entry lock-free seqlock table mapped across all `execrp` processes cuts cross-tile PDA cache misses in half (`96k → 48k`), paired with 2-bump SHA-NI candidate hashing.
- **Exact-CU C SPL Token & Token-2022 Fast-Path**: Implements the general Token-2022 linear CU law (`54 CU` per TLV header walked + extension cost constants across arbitrary extension orders, including `TransferFeeConfig`, inactive `TransferHook`, unpaused `Pausable`, `MemoTransfer`, `Burn`, `Freeze`/`Thaw`, and `CloseAccount`), executing **`96.6%` of `169,870` mainnet token calls in C** (`204,000` randomized differential fuzz runs against the sBPF VM, `0` diffs). Keys that agree in one word, which that fuzzer never made, cost other units in 13 classes of instruction; since `3289ff3` they run in the VM. **SPL Token transfers by the owner** are decided by a kernel proved in Lean against the bytecode (`trjitt_token.h`); `token_cpi_fastpath` alone runs only those, `token_cpi_fastpath_unproved` adds the C.
- **`STEM_POLL_READY`**: Skips empty `stem` input links in `replay`, cutting `replay ↔ execrp` round-trip latency `5.2 → 3.9 µs/tx`.

---

## 5. Build, Configure & Reproduce

Requires Linux `x86_64` (GCC 14+ or clang, kernel 4.18+; 2 MiB `tmpfs` hugepages recommended for benchmarks). GCC 15.2.0, which Ubuntu 26.04 installs, [miscompiles](https://gcc.gnu.org/bugzilla/show_bug.cgi?id=123002) and the build refuses it: use `make -j CC=clang`.

```bash
# 1. Build emberdancer (validator + firedancer-dev test binaries)
git clone https://github.com/emberian/emberdancer.git
cd emberdancer
./deps.sh
make -j

# 2. Build the Lean 4 trjitt compiler & path-store library
git clone https://github.com/emberian/trjitt.git ../trjitt
cd ../trjitt
lake -R -Klto build libleansvm_jit   # emits .lake/build/lib/libleansvm_jit.so
```

Enable in your validator TOML ([`src/app/firedancer/config/default.toml`](src/app/firedancer/config/default.toml)):

```toml
[development.emberdancer]
    trjitt_lib         = "/path/to/libleansvm_jit.so"
    vm_mode            = "tiered"          # "interp" | "quick" | "full" | "tiered"
    jit_tile_count     = 3
    jit_code_size_mib  = 1536
    jit_store_path     = "/path/to/jit.store"   # executable cache: keep owner-private
    token_cpi_fastpath = true
    early_runs         = "off"             # "on": idle execution tiles run transactions ahead of their turn
```

The timed replays run with `early_runs = "on"`. It is off by default until a node has followed a chain with `"verify"` and then `"on"`. `kept_paths` stays off: with it, replay of the recorded hour is about 4 % slower.

To reproduce the 200-slot multi-tile benchmark. The capture is not in this repository; [`pack_capture.py`](contrib/emberdancer-bench/pack_capture.py) describes the input. The test needs root for the sandbox, up to 12 GiB of memory, and a `tmpfs` mounted with `huge=always` that has an empty directory `.normal` in it:

```bash
make -j unit-test && make run-jit-test TRJITT=/path/to/libleansvm_jit.so   # the tests of native code; fails if any is skipped
make -j test_replay_multitile
sudo "$(make --silent objdir)/unit-test/test_replay_multitile" \
    --pack /path/to/mainnet-200slot-pack \
    --shmem-path /path/to/tmpfs --work-dir /path/to/scratch \
    --slots 200 --execrp 8 --jit-tiles 3 --cached 1 --cpus 1,2,3,4,5,6,7,8,9,10,11,12,13,14 \
    --vm-mode tiered --jit-lib /path/to/libleansvm_jit.so \
    --jit-store /path/to/jit.store --token-fastpath 1 --paths 1
```

`--token-fastpath 1` is the hand-written C of the published rows; `--token-fastpath 2` is what `token_cpi_fastpath = true` runs.

The first run fills the store, the second is warm. Upstream, for comparison:

```bash
contrib/emberdancer-bench/upstream_baseline.sh /path/to/new-dir
cd /path/to/new-dir && ./deps.sh && make -j test_replay_multitile
# then as above, with --vm-mode interp and without --jit-*, --token-fastpath and --paths
```

### Deep-Dive Engineering Notes
- [`EMBERDANCER.md`](EMBERDANCER.md) — Tile architecture, `W^X` sandbox mechanics, kept-path fission internals, and known limitations.
- [`docs/MAINNET_WORKLOAD_200SLOT.md`](docs/MAINNET_WORKLOAD_200SLOT.md) — Program-by-program and word-by-word dependency census across 200 mainnet slots.
- [`docs/DEFI_GAUNTLET_REPORT.md`](docs/DEFI_GAUNTLET_REPORT.md) — Single-core, multi-core, and single-pool `PoolFission` stress benchmarks.
- [`docs/EMBERDANCER_GPU.md`](docs/EMBERDANCER_GPU.md) — Vulkan `BLAKE3 + LtHash`, `Ed25519`, and Reed–Solomon co-processor design & measurements.

## License

Apache License 2.0 (see [`LICENSE`](LICENSE)), forked from [Firedancer](https://github.com/firedancer-io/firedancer).
