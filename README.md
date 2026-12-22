# emberdancer 🔥💃

**emberdancer** is a high-throughput Solana execution and replay engine built on [Firedancer](https://github.com/firedancer-io/firedancer). It pairs Firedancer's sandboxed multi-process tile architecture with:

1. **[`trjitt`](https://github.com/emberian/trjitt) Multi-Tier Native sBPF JIT** — a Lean 4 sBPF-to-x86-64/ARM64 compiler running across dedicated `jit` tiles (`W^X` shared memory, zero relaxation of `execrp` seccomp or `RLIMIT_NOFILE=0`),
2. **Contract-Agnostic Symbolic-Digest `PoolFission` & Kept Paths** — recording dataflow + branch guards directly from sBPF bytecode so dependent single-pool and market-maker transaction chains collapse to `0.13–4 µs` critical sections,
3. **Priced Native C Token / Token-2022 & Shared Lock-Free PDA Tables** — executing `96.6%` of mainnet SPL Token and Token-2022 calls in C (`54 CU/TLV` linear cost law) and sharing `32,768` seqlock-guarded PDA derivations across tile processes,
4. **Vulkan GPU Co-Processors** — bit-exact GPU `BLAKE3 + LtHash`, `Ed25519` batch verification, Reed–Solomon `32:32` shred coding, and counterfactual AMM bulk quoting.

> [!NOTE]
> Research software: every run below reproduces **200 / 200 signed Alpenglow mainnet bank hashes** under the unchanged `execrp` seccomp policy, and has not yet been operated as a live consensus-voting mainnet node. Except for shared PDA caching and ready-link polling, new execution paths are opt-in under `[development.emberdancer]`.

---

## Performance at a Glance (vs. Upstream Firedancer)

"Upstream" is the unmodified validator code of [Firedancer `dc59571`](https://github.com/firedancer-io/firedancer/commit/dc59571f2a551cd31aefda6e087f857188fcc730), the commit this fork is based on, built and run beside it on the same machine.

| Workload | Upstream `dc59571` | emberdancer | Speedup | Throughput / Notes |
|---|---:|---:|---:|---|
| **200 Mainnet Slots — 8 Execution Tiles**<br>*(136,961 txns · 6.83B CU · 80.0s chain time)* | `10.88 s`<br>*(`67 ms` p50/slot)* | **`2.75 s`**<br>*(`12 ms` p50/slot)* | **`4.0×`** *(same 8 tiles)*<br>**`10.3×`** *(vs. 1 upstream tile)* | **`49,900 tx/s` · `2.5 GCU/s`** *(upstream: `12,600` · `0.63`)*<br>**`29×` live chain speed** *(all sigs + BLS + PoH on clock)* |
| **200 Mainnet Slots — 4 Execution Tiles** | `11.22 s`<br>*(`67 ms` p50/slot)* | **`3.81 s`**<br>*(`17 ms` p50/slot)* | **`2.9×`** *(same 4 tiles)* | **`35,900 tx/s` · `1.8 GCU/s`** *(upstream: `12,200` · `0.61`)* |
| **200 Mainnet Slots — 1 Execution Tile** | `28.31 s`<br>*(`140 ms` p50/slot)* | **`11.98 s`**<br>*(`55 ms` p50/slot)* | **`2.4×`** *(same 1 tile)* | **`11,400 tx/s` · `0.57 GCU/s`** *(upstream: `4,800` · `0.24`)* |
| **1 Contested AMM Pool — 16,384 Swaps**<br>*(7-CPI PumpSwap, block harness, execution only)* | `4,870 swaps/s`<br>*(stuck on 1 core)* | **`23,400 swaps/s`** *(1 core, in order)*<br>**`282,000 swaps/s`** *(8 cores, fission)* | **`4.8×`** *(native code)*<br>**`58×`** *(pool fission)* | Only `0.13 µs/swap` has to stay in order |
| **sBPF Programs Alone, 5 DeFi Venues**<br>*(2,407 mainnet invocations, 1 core)* | `97.1 ms`<br>*(`0.22 GCU/s`)* | **`39.3 ms`**<br>*(`0.55 GCU/s`)* | **`2.5×`** | `2.3×` to `3.0×` by venue, see 2A |

---

## 1. End-to-End Validator Replay: Scaling & Feature Ablation

**Workload**: 200 consecutive mainnet Alpenglow slots (`482,658,242 .. 482,658,441` — `136,961` transactions, `6.83 B` CUs, `80.0 s` of real chain time) replayed through the real `replay`, `execrp`, `accdb`, and `jit` validator tiles, each a sandboxed process of its own.

**Method**: one 16-vCPU AMD EPYC Genoa server, tiles pinned, workspaces on 2 MiB pages, accounts in the cache at the start. Medians `[min – max]` of 5 runs per row (15 for 8 tiles with everything on), configurations taken in turn. A run counted only if all other processes together used less than 10% of one CPU while it ran; the server's own services take 6 to 7%. The kept-path column is from a later series on the same server, with a fix to when paths are recorded; warm runs taken in turn with it gave `3.92 s` `[3.79 – 4.01]`, against `3.88 s` in the table. **Every run, upstream's included, reproduced 200 / 200 signed Alpenglow bank hashes.** The same test program runs in both trees; [`upstream_baseline.sh`](contrib/emberdancer-bench/upstream_baseline.sh) sets up upstream's and lists the three changes that needs, none of them in code that executes blocks.

| Execution tiles | Upstream `dc59571` | emberdancer, first boot<br>*(nothing compiled)* | emberdancer, warm<br>*(stored native code)* | + kept paths |
|---:|---:|---:|---:|---:|
| 1 | `28.31 s` `[28.02 – 28.40]` | `15.33 s` `[14.87 – 15.43]` · **`1.8×`** | `13.96 s` `[13.73 – 14.73]` · **`2.0×`** | `11.98 s` `[11.89 – 12.09]` · **`2.4×`** |
| 4 | `11.22 s` `[11.14 – 11.23]` | `5.52 s` `[5.49 – 5.60]` · **`2.0×`** | `4.37 s` `[4.35 – 4.45]` · **`2.6×`** | `3.81 s` `[3.70 – 3.88]` · **`2.9×`** |
| 8 | `10.88 s` `[10.75 – 10.97]` | `5.10 s` `[4.81 – 5.33]` · **`2.1×`** | `3.88 s` `[3.83 – 3.99]` · **`2.8×`** | `2.75 s` `[2.68 – 3.01]` · **`4.0×`** |

emberdancer's columns also use three `jit` tiles, on cores of their own. On a warm start they compile nothing, and one of them records paths.

### Step-by-Step Ablation: Where the `28.3 s → 2.75 s` (`10.3×`) Speedup Comes From

Steps 3 to 7 each add one thing to the step before, at 8 tiles.

| Step | Configuration | Total Wall Time | p50 / Slot | Effective TPS | vs. 1 Upstream Tile | vs. 8 Upstream Tiles | What Changed |
|---:|---|---:|---:|---:|---:|---:|---|
| 0 | **Upstream, 1 `execrp` tile** | `28.31 s` | `140 ms` | `4,840 tx/s` | `1.00×` | | `149 µs` to execute a transaction |
| 1 | **Upstream, 4 `execrp` tiles** | `11.22 s` | `67 ms` | `12,200 tx/s` | `2.52×` | | Hits mainnet's `2.5–3×` DAG ceiling |
| 2 | **Upstream, 8 `execrp` tiles** | `10.88 s` | `67 ms` | `12,600 tx/s` | `2.60×` | `1.00×` | **3% from 4 more cores**: they wait on `190`-tx serial chains |
| 3 | **+ Always-on changes** | `10.22 s` | `62 ms` | `13,400 tx/s` | `2.77×` | `1.06×` | Ready-link polling, shared PDA table, cheaper account lookups |
| 4 | **+ C Token / Token-2022** | `10.24 s` | `62 ms` | `13,400 tx/s` | `2.76×` | `1.06×` | **Nothing measurable** while programs are interpreted |
| 5 | **+ `trjitt`, first boot** | `5.10 s` | `22 ms` | `26,900 tx/s` | `5.55×` | **`2.13×`** | Compiles ~700 mainnet programs while they are being replayed |
| 6 | **+ Stored native code (warm)** | `3.88 s` | `21 ms` | `35,300 tx/s` | `7.30×` | **`2.80×`** | Loads `1.03 GiB` of native code before slot 1 |
| 7 | **+ Kept-Path Subchain Fission** | **`2.75 s`** | **`12 ms`** | **`49,900 tx/s`** | **`10.3×`** | **`3.96×`** | Runs dependent chains as one unit |

### Where Every Millisecond Goes

Time of all 8 execution tiles together, per slot. Each column adds up to 8 × its wall time per slot.

| 8 Execution Tiles, ms of Tile Time per Slot | Upstream | emberdancer, warm | + kept paths | Notes |
|---|---:|---:|---:|---|
| **sBPF programs and their system calls** | `97.2` | **`29.6`** (`3.3×` less) | **`21.8`** (`4.5×` less) | The part `trjitt` replaces |
| **Runtime around programs** | `8.3` | `6.8` | `8.3` | Instruction and CPI setup; running kept paths is in here |
| **Account load + commit (`accdb`)** | `18.2` | `15.8` | `13.1` | A chain on kept paths commits once |
| **Pre-checks (age, duplicates, fee payer)** | `1.7` | `1.7` | `1.4` | |
| **Signatures, PoH, BLS certificates, `LtHash`, vote rewards** | `21.7` | `21.6` | `22.4` | Same code in both |
| **Waiting for a transaction that may run** | `287.9` | `80.0` | `43.1` | Dependency chains, and tasks in flight to and from `replay` |
| **Wall time per slot** | **`54.4`** | **`19.4`** | **`13.7`** | |

**The row of signatures and hashes is `16.8` now.** The table is from before two changes, measured since on the same server in 3 runs each, taken in turn, 8 tiles, kept paths on:

| ms of Tile Time per Slot | Before | After | What changed |
|---|---:|---:|---|
| **Transaction signatures** | `8.4` | **`6.2`** | 9 of 10 are by a key that signed shortly before. The tiles share tables of such keys |
| **`LtHash`** | `9.2` | **`6.1`** | The hash a block subtracts for an account is one that an earlier block added. It is remembered |
| **Vote rewards** | `3.6` | `3.6` | |
| **BLS certificates** | `0.9` | `0.9` | Keys, their sum and hashed messages were remembered already |
| **PoH** | `0.02` | `0.02` | |
| **Together** | **`22.1`** | **`16.8`** | |
| **Wall time, 200 slots** | `2.60 s` `[2.50 – 3.00]` | **`2.43 s`** `[2.39 – 2.66]` | |

**Why `3.3×` faster programs make replay `2.8×` faster**: programs are only two thirds of the work upstream's tiles do. Signatures, proofs, hashing and account copies cost the same as before and are now more than half of it. Upstream's 8 tiles also spend two thirds of their time waiting for the longest chain, so what counts is how fast that chain runs.

Mean per transaction, in µs, upstream → emberdancer (warm, no kept paths):

| Stage | 1 Tile | 4 Tiles | 8 Tiles |
|---|---:|---:|---:|
| **Execute** | `149` → **`49`** (`3.1×`) | `152` → **`51`** (`3.0×`) | `154` → **`53`** (`2.9×`) |
| **Load accounts** | `13.4` → `9.4` | `15.3` → `11.7` | `17.8` → `14.3` |
| **Pre-checks** | `2.2` → `2.2` | `2.3` → `2.4` | `2.5` → `2.5` |
| **Commit** | `5.1` → `5.2` | `5.8` → `6.0` | `6.1` → `6.3` |
| **Between `replay` and the tile, both ways** | `1.9` → `2.0` | `3.7` → `4.7` | `7.5` → `9.6` |

### When Kept Paths Engage

They engaged in all 15 runs with 8 tiles, all 5 with 4 and all 5 with 1: 21,100 to 25,100 transactions ran on paths each time. Nearly all of the gain is one market maker's transactions. It hardly trades in the first 47 of these slots, which is why the gain starts about a second in.

These runs, and the replay tables above, are from before version 1 transactions, tips and derived addresses could go on paths, and before chains took transactions without a path. With that, in runs taken in turn with the build in the table, 8 tiles took `2.56 s` `[2.53 – 2.69]` against `2.77 s` `[2.69 – 2.96]` (4 each, on a day when the server was slower and rarely quiet). There were no quiet runs with 1 or 4 tiles.

Before the fix, 5 of 15 runs with 8 tiles and 2 of 5 with 4 got next to no gain. The dispatcher tries a new kind of transaction once per block and backs off when nothing comes of it, and it also counted tries that nobody could have answered yet: the program was still loading, or the recorder was busy. At 70 blocks per second one slow load used them all up. Now only a real answer counts. With the recorder held up for 600 ms on purpose, the old code missed in 5 of 5 runs and the new one engaged in 4 of 4.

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

| Primitive | RX 6750 XT (Device-Resident) | RX 6750 XT (incl. PCIe Copy) | vs. 8-Thread CPU (i9-12900) | When It Wins in Full Replay |
|---|---:|---:|---:|---|
| **`BLAKE3 + LtHash`** *(165 B accounts)* | **`44.4 M accounts/s`** | `12.2 M accounts/s` | **`16.2×`** | Wins at `1–4` CPU workers; above `8` workers CPU account-gather dominates |
| **`Ed25519` Batch Verify** | **`1.17 M sigs/s`** | **`1.13 M sigs/s`** | **`3.0×`** | Wins at every worker count on this CPU, which has no AVX-512. With AVX-512 one core verifies about `130,000/s`, so eight come close to the GPU |
| **Reed–Solomon `32:32` Coding** | **`463 Gbit/s`** | `17 Gbit/s` | **`3.9×`** *(device)* | Wins only when chained on-device without host round-trip |

---

## 3. Why Mainnet Behaves This Way (200-Slot Word-Level Census)

Instrumenting all `136,961` mainnet transactions and `34,433` critical-path dependency edges ([`docs/MAINNET_WORKLOAD_200SLOT.md`](docs/MAINNET_WORKLOAD_200SLOT.md)) exposed four facts that drove every optimization above:

1. **Mainnet blocks are `190` hops deep, not wide**: Writable-account locks cap natural transaction-level parallelism at **`2.5×–3.0×`**, which is why upstream gains only 3% from going from `4` tiles (`11.22 s`) to `8` (`10.88 s`).
2. **One proprietary AMM (`dammHkt7jm…`) is `43.3%` of all chain CUs and `86.4%` of longest-chain hops (`76%` by time)**: Across `26,219` transactions (`213,602` calls), consecutive updates write into rotating `~4 KiB` slots of a `516 KiB` ring buffer — carrying **only three 8-byte words** (one maker sequence counter + two ring cursors) and the fee payer's lamport balance from one transaction to the next.
3. **`96.5%` (`7,588 / 7,862`) of hot AMM pool edges carry zero pool bytes read by the successor**: Almost all hot-pool serialization on Raydium/CPMM pools comes from reverting or no-op arbitrage probes that write-lock the pool, inspect reserves, and exit without mutating pool state.
4. **Outside `dammHkt7jm`, runtime overhead clusters in three places**: `180,685` `sol_try_find_program_address` derivations, `169,870` SPL Token / Token-2022 CPIs, and `22.8M` memory syscalls (`sol_memcpy_` / `sol_memcmp_` / `sol_memset_`) + post-call `256 KiB` stack/heap zero-fills.

---

## 4. Architectural Tricks

### 1. Seccomp-Preserving Multi-Tile Verified JIT (`fd_jit_tile` + `trjitt`)
Firedancer's `execrp` sandbox forbids `open`, `mmap`, `mprotect`, threads, and `W+X` pages (`RLIMIT_NOFILE=0`). Instead of weakening the sandbox:
- **Cross-Process `W^X` Workspace (`jitcode`, `1.5 GiB`)**: Unsandboxed compilation happens inside dedicated `jit` tiles (forked after runtime init into a heap+store-only seccomp policy). `execrp` tiles map `jitcode` **`PROT_READ | PROT_EXEC` only** before entering seccomp lockdown.
- **Zero-Stall Lock-Free Tiering & RCU Epochs (`jitctl`)**: Each program-cache entry carries one atomic 32-bit state word. Cache misses enqueue a shared-memory compile request and run the interpreter with zero stall; `Quick` code promotes to optimizing `Full` code after `64` calls or `2M` CUs, and evicted code reclaims only after all `execrp` reader epochs advance.
- **Instant Warm Restarts (`jit_store_path`)**: Every `jit` tile preloads stored machine code (keyed by `(elf_sha256, compiler_hash, cpu_features)`) into the shared `1.5 GiB` RX arena before slot 1 so all ~700 mainnet programs start hot (`1.03 GiB`).
- **Region-Table Memory Syscalls & Dirty-Watermark Stack/Heap Reset**: `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, and `sol_memcmp_` resolve directly against `trjitt`'s region table without host address walks, and post-call zeroing clears only up to the program's high-water store mark and native call-frame depth (**`298 KB → 59 KB` cleared per call**).
- **Formal Verification Scope**: Lean 4 kernel proofs in [`trjitt`](https://github.com/emberian/trjitt) cover sBPF verification/lifting, IR optimizer passes (`Quick`, `Full`, loop superblocks, `SlotSpec` partial evaluation, 8-lane AVX-512 block semantics), and x86-64/ARM64 instruction & slice simulations (whole-program `VerifiedTarget` composition is actively closing; ELF relocation parity has kernel proofs; C FFI glue in this repo is differentially tested).

### 2. Kept-Path Subchain Fission (`fd_exec_fission` + `TrjittPathStore`)
```text
 replay ── contracted chain (≤128 dependent txns) ──▶ execrp ── unrecorded kind ──▶ jit recorder
                                                        ▲                              │
                                                        └── shared TrjittPathStore ────┘
```
- **Concolic Byte-Provenance Recording (Zero Hardcoded Program IDs)**: A background recorder traces where every output byte comes from (account offsets, balances, pubkeys, instruction bytes, clock sysvars), emits branch guards, and synthesizes **computed window expressions** so rotating ring-buffer writes (`dammHkt7jm`) reuse a single compiled path across thousands of slots (`~80–120` paths cover `~24,000` mainnet txns).
- **DAG Chain Contraction in `replay`**: Dependent transactions (`≤ 128`) go to one `execrp` tile in one message. Those on kept paths run on one copy of the accounts and commit once. A transaction without a path comes along if it waits only for the member before it, and is executed and committed by the runtime on the same tile.
- **Safety Gates**: Every newly recorded path must match a full runtime execution byte-for-byte before activation, `1 / 1,024` live path runs are shadow-checked continuously, program upgrades invalidate paths by content hash, and `kept_paths_verify = true` checked **`138,404` mainnet path executions, at 1, 4 and 8 tiles, with `0` byte, CU, fee or tip differences**.

### 3. Shared Seqlock PDA Workspace, Priced C Token-2022 & Ready-Link IPC
- **Cross-Tile `pda_cache` (`fd_wksp`)**: A `32,768`-entry lock-free seqlock table mapped across all `execrp` processes cuts cross-tile PDA cache misses in half (`96k → 48k`), paired with 2-bump SHA-NI candidate hashing.
- **Exact-CU C SPL Token & Token-2022 Fast-Path**: Implements the general Token-2022 linear CU law (`54 CU` per TLV header walked + extension cost constants across arbitrary extension orders, including `TransferFeeConfig`, inactive `TransferHook`, unpaused `Pausable`, `MemoTransfer`, `Burn`, `Freeze`/`Thaw`, and `CloseAccount`), executing **`96.6%` of `169,870` mainnet token calls in C** (`204,000` randomized differential fuzz runs against the sBPF VM, `0` diffs).
- **`STEM_POLL_READY`**: Skips empty `stem` input links in `replay`, cutting `replay ↔ execrp` round-trip latency `5.2 → 3.9 µs/tx`.

---

## 5. Build, Configure & Reproduce

Requires Linux `x86_64` (GCC 14+, kernel 4.18+; 2 MiB `tmpfs` hugepages recommended for benchmarks).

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
    kept_paths         = true
```

To reproduce the 200-slot multi-tile benchmark. The capture is not in this repository; [`pack_capture.py`](contrib/emberdancer-bench/pack_capture.py) describes the input. The test needs root for the sandbox, up to 12 GiB of memory, and a `tmpfs` mounted with `huge=always` that has an empty directory `.normal` in it:

```bash
make -j test_replay_multitile
sudo "$(make --silent objdir)/unit-test/test_replay_multitile" \
    --pack /path/to/mainnet-200slot-pack \
    --shmem-path /path/to/tmpfs --work-dir /path/to/scratch \
    --slots 200 --execrp 8 --jit-tiles 3 --cached 1 --cpus 1,2,3,4,5,6,7,8,9,10,11,12,13,14 \
    --vm-mode tiered --jit-lib /path/to/libleansvm_jit.so \
    --jit-store /path/to/jit.store --token-fastpath 1 --paths 1
```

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
