# emberdancer 🔥💃

**emberdancer** is a high-throughput Solana execution and replay engine built on [Firedancer](https://github.com/firedancer-io/firedancer). It pairs Firedancer's sandboxed multi-process tile architecture with:

1. **[`trjitt`](https://github.com/emberian/trjitt) Multi-Tier Native sBPF JIT** — a Lean 4 sBPF-to-x86-64/ARM64 compiler running across dedicated `jit` tiles (`W^X` shared memory, zero relaxation of `execrp` seccomp or `RLIMIT_NOFILE=0`),
2. **Contract-Agnostic Symbolic-Digest `PoolFission` & Kept Paths** — recording dataflow + branch guards directly from sBPF bytecode so dependent single-pool and market-maker transaction chains collapse to `0.13–4 µs` critical sections,
3. **Priced Native C Token / Token-2022 & Shared Lock-Free PDA Tables** — executing `96.6%` of mainnet SPL Token and Token-2022 calls in C (`54 CU/TLV` linear cost law) and sharing `32,768` seqlock-guarded PDA derivations across tile processes,
4. **Vulkan GPU Co-Processors** — bit-exact GPU `BLAKE3 + LtHash`, `Ed25519` batch verification, Reed–Solomon `32:32` shred coding, and counterfactual AMM bulk quoting.

> [!NOTE]
> Research software: every run below reproduces **200 / 200 signed Alpenglow mainnet bank hashes** under the unchanged `execrp` seccomp policy, and has not yet been operated as a live consensus-voting mainnet node. Except for shared PDA caching and ready-link polling, new execution paths are opt-in under `[development.emberdancer]`.

---

## Performance at a Glance (vs. Stock Interpreter Baseline)

| Workload | Stock Baseline (C Interpreter) | emberdancer | Speedup | Throughput / Notes |
|---|---:|---:|---:|---|
| **200 Mainnet Slots — 8 Sandboxed Tiles**<br>*(136,961 txns · 6.83B CU · 80.0s chain time)* | `10.1 s`<br>*(`63 ms` p50/slot)* | **`2.80 s`** (`2.74–2.85 s`)<br>*(`12 ms` p50/slot)* | **`3.6×`** *(same 8 tiles)*<br>**`9.4×`** *(vs. 1-tile `26.4 s`)* | **`48,900 tx/s` · `2.44 GCU/s`**<br>**`28.6×` live chain speed** *(all sigs + BLS + PoH on clock)* |
| **200 Mainnet Slots — 4 Sandboxed Tiles**<br>*(without kept-path fission)* | `10.3 s`<br>*(`62 ms` p50/slot)* | **`4.30 s`**<br>*(`21 ms` p50/slot)* | **`2.4×`** *(same 4 tiles)*<br>**`6.1×`** *(vs. 1-tile `26.4 s`)* | **`31,850 tx/s` · `1.59 GCU/s`**<br>**`18.6×` live chain speed** |
| **1 Contested AMM Pool — 16,384 Swaps**<br>*(7-CPI PumpSwap, all hitting 1 pool)* | `~5,680 swaps/s`<br>*(`176 µs/swap`, stuck on 1 core)* | **`339,900 swaps/s`** *(8c CPU)*<br>**`1,780,000 swaps/s`** *(GPU quote)* | **`59.8×`** *(CPU fission)*<br>**`313×`** *(RX 6750 XT quote)* | **`0.13 µs/swap`** in-order critical section<br>*(`10.3×` faster than 1-core native JIT `32,900/s`)* |
| **Single Contested DeFi Hop (1 Core)**<br>*(7-CPI PumpSwap swap, Zen 5 @ 4.0 GHz)* | `176.0 µs/tx` | **`35.7 µs/tx`** | **`4.9×`** | **`28,000 swaps/s` · `0.45 ns/CU`** on 1 thread |
| **Market-Maker Critical Chain (`dammHkt7`)**<br>*(43% of mainnet CUs, 86% of longest chains)* | `18.0 ms/slot` *(tile time)* | **`4.0 ms/slot`** *(kept paths)* | **`4.5×`** *(on native JIT)* | Median block DAG depth cut **`190 → 111`** |
| **Block Account Lattice Hash (`LtHash`)**<br>*(200 mainnet slots, block harness)* | `14.7 s` *(in-band per commit)* | **`2.5–3.8 s`** *(telescoped CPU)*<br>**`44.4M accts/s`** *(Vulkan GPU)* | **`3.9×–5.8×`** *(CPU fold)*<br>**`16.2×`** *(GPU vs. 8T CPU)* | Hashes touched accounts once per slot instead of twice per write |

*(Note: The multi-tile "Stock Baseline" column runs `--vm-mode interp` in the same binary and already includes `STEM_POLL_READY` and `pda_cache`, making the `3.6×` / `9.4×` figures conservative lower bounds against unmodified upstream Firedancer `dc59571`; `contrib/emberdancer-bench/upstream_baseline.sh` builds pure `dc59571` directly for head-to-head comparison.)*

---

## 1. End-to-End Validator Replay: Scaling & Feature Ablation

**Workload**: 200 consecutive mainnet Alpenglow slots (`482,658,242 .. 482,658,441` — `136,961` transactions, `6.83 B` CUs, `80.0 s` of real chain time) replayed through the real `replay`, `execrp`, `accdb`, and `jit` validator tiles on a 16-vCPU AMD EPYC Genoa host (tiles pinned, workspaces on 2 MiB hugepages, **200 / 200 signed Alpenglow bank hashes verified** in every run).

### Step-by-Step Ablation: Where the `26.4 s → 2.80 s` (`9.4×`) Speedup Comes From

| Step | Configuration | Total Wall Time | p50 / Slot | Effective TPS | vs. 1-Tile Baseline | vs. Same-Tile Interp | What Changed |
|---:|---|---:|---:|---:|---:|---:|---|
| 0 | **1 `execrp` tile — C Interpreter** | `26.4 s` | `132 ms` | `5,190 tx/s` | `1.00×` | `1.00×` | Single-tile interpreted baseline (`141 µs` mean exec/tx) |
| 1 | **1 `execrp` tile — `trjitt` Warm + C Token** | `13.7 s` | `66 ms` | `10,000 tx/s` | `1.93×` | **`1.93×`** | Per-tx execution drops `141 → 48 µs` (`2.94×` faster exec) |
| 2 | **4 `execrp` tiles — C Interpreter** | `10.3 s` | `62 ms` | `13,300 tx/s` | `2.56×` | `1.00×` | Parallelizes independent txns; hits mainnet's `2.5–3×` DAG ceiling |
| 3 | **8 `execrp` tiles — C Interpreter** | `10.1 s` | `63 ms` | `13,560 tx/s` | `2.61×` | `1.00×` | **0 gain from 4 → 8 cores**: cores wait on `190`-tx serial chains |
| 4 | **8 `execrp` tiles — `trjitt` Cold Boot + C Token** | `5.4 s` | `22 ms` | `25,360 tx/s` | `4.89×` | **`1.87×`** | Compiles all ~700 mainnet ELFs live from scratch in `jit` tiles |
| 5 | **4 `execrp` tiles — `trjitt` Warm + C Token** | `4.3 s` | `21 ms` | `31,850 tx/s` | `6.14×` | **`2.40×`** | Preloads `1.03 GiB` native code from `jit_store_path` on startup |
| 6 | **8 `execrp` tiles — `trjitt` Warm + C Token** | `3.85 s` | `20 ms` | `35,570 tx/s` | `6.86×` | **`2.62×`** | Quiet host (`3.7–4.0 s` across 16 runs); limited by serial hot chains |
| 7 | **8 `execrp` tiles — + Kept-Path Subchain Fission** | **`2.80 s`** | **`12 ms`** | **`48,915 tx/s`** | **`9.43×`** | **`3.61×`** | Contracts dependent chains into single tile units (`2.74–2.85 s`, **`28.6×` chain speed**) |

### Why Whole-Validator Speedup Is `3.6×` (8T) While Pure Engine Speedups Are `5×–60×`: Per-Tx Time Breakdown

Once `trjitt` + C Token + Kept Paths cut sBPF program execution from `142 µs` down to `48 µs` (and `~4 µs` on kept paths), **non-VM validator work** (Ed25519 signature verification, Alpenglow BLS quorum certificates, PoH hashing, `accdb` account copies, and cross-tile IPC) accounts for the majority of the remaining `12 ms/slot`:

| Validator Stage (Mean per Transaction, Warm Tiles) | 1 Tile (Interp → Native) | 4 Tiles (Interp → Native) | 8 Tiles (Interp → Native) | Bottleneck & Notes |
|---|---:|---:|---:|---|
| **sBPF Program Execution + Syscalls** | `141 µs` → **`48 µs`** (`2.9×`) | `142 µs` → **`51 µs`** (`2.8×`) | `144 µs` → **`52 µs`** (`2.8×`) | Drops further to **`~4 µs/tx`** (`17–21 µs` w/ stage & commit) on kept paths |
| **Account Load (`fd_accdb`)** | `8.5 µs` | `9.9 µs` | `11.7 µs` | Median `< 7 µs`; cold disk read adds only `~5 µs/tx` (`+0.1 s` over 200 slots) |
| **Pre-Checks (blockhash age, `fd_txncache`, fee payer)** | `2.2 µs` | `2.3 µs` | `2.4 µs` | Rejects intra-block and cross-slot duplicate txns |
| **Account Commit (`fd_accdb`)** | `5.2 µs` | `5.9 µs` | `6.3 µs` | Median `~2 µs`; **`80%` of commit time** is copying `dammHkt7`'s `516 KiB` ring buffer |
| **Replay ↔ Exec Tile Handover (round-trip IPC)** | `2.0 µs` | `4.3 µs` | `9.6 µs` | Cut `5.2 → 3.9 µs` (4T) by `STEM_POLL_READY`; kept-path chains amortize IPC over `≤ 128` txns |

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

### A. Contested Single-Pool Throughput (16,384 7-CPI PumpSwap Swaps on One Pool)

Every swap reads and mutates the exact same pool reserves, forcing stock validators onto a single serial thread:

| Engine Mode | Hardware | Throughput | Latency / Swap | vs. Stock Interpreter |
|---|---|---:|---:|---:|
| **Stock Firedancer C Interpreter** *(in order, 1 core)* | Zen 5 @ 4.0 GHz | `~5,680 swaps/s` | `176.0 µs` | `1.0×` *(more cores = `1.0×`)* |
| **`trjitt` Native JIT + C Token** *(in order, 1 core)* | Zen 5 @ 4.0 GHz | `32,900 swaps/s` | `30.4 µs` | **`5.8×`** *(serial ceiling)* |
| **`emberdancer` CPU `PoolFission`** *(1 core)* | Zen 5 @ 4.0 GHz | `161,000 swaps/s` | `6.2 µs` | **`28.3×`** |
| **`emberdancer` CPU `PoolFission`** *(3 isolated cores)* | Zen 5 @ 4.0 GHz | **`309,000 swaps/s`** | `3.2 µs` | **`54.4×`** |
| **`emberdancer` CPU `PoolFission`** *(8 workers)* | EPYC Genoa 16-vCPU | **`339,900 swaps/s`** | `2.9 µs` | **`59.8×`** *(`0.13 µs` serial reduce)* |
| **`trjitt` Vulkan GPU Bulk Quoting** *(16,384 amounts, host-to-host)* | Radeon RX 6750 XT / RTX 3080 | **`1.78M / 1.50M swaps/s`** | `0.56 µs` | **`313× / 264×`** *(counterfactual quotes)* |

*(Across other mainnet venues on RX 6750 XT / RTX 3080, host-to-host 16,384-quote GPU throughput reaches **`2.29M / 1.87M swaps/s`** on Orca Whirlpool CLMM and **`3.26M / 2.41M swaps/s`** on Pump.fun.)*

### B. Vulkan GPU Validator Co-Processors (Bit-Exact vs. Firedancer CPU)

| Primitive | RX 6750 XT (Device-Resident) | RX 6750 XT (incl. PCIe Copy) | vs. 8-Thread CPU (i9-12900) | When It Wins in Full Replay |
|---|---:|---:|---:|---|
| **`BLAKE3 + LtHash`** *(165 B accounts)* | **`44.4 M accounts/s`** | `12.2 M accounts/s` | **`16.2×`** | Wins at `1–4` CPU workers; above `8` workers CPU account-gather dominates |
| **`Ed25519` Batch Verify** | **`1.17 M sigs/s`** | **`1.13 M sigs/s`** | **`3.0×`** | **Wins at every worker count**, freeing all CPU cores for execution |
| **Reed–Solomon `32:32` Coding** | **`463 Gbit/s`** | `17 Gbit/s` | **`3.9×`** *(device)* | Wins only when chained on-device without host round-trip |

---

## 3. Why Mainnet Behaves This Way (200-Slot Word-Level Census)

Instrumenting all `136,961` mainnet transactions and `34,433` critical-path dependency edges ([`docs/MAINNET_WORKLOAD_200SLOT.md`](docs/MAINNET_WORKLOAD_200SLOT.md)) exposed four facts that drove every optimization above:

1. **Mainnet blocks are `190` hops deep, not wide**: Writable-account locks cap natural transaction-level parallelism at **`2.5×–3.0×`**, which is why stock `8`-tile replay (`10.1 s`) is no faster than `4`-tile replay (`10.3 s`).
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
- **DAG Chain Contraction in `replay`**: Linear single-predecessor dependency chains (`≤ 128` txns) dispatch to one `execrp` tile as a single atomic unit, holding hot accounts in staging across all hops (eliminating `K - 1` `516 KiB` account copies and IPC round-trips) and falling back seamlessly to the full VM on any guard miss.
- **Safety Gates**: Every newly recorded path must match a full runtime execution byte-for-byte before activation, `1 / 1,024` live path runs are shadow-checked continuously, program upgrades invalidate paths by content hash, and `kept_paths_verify = true` checked **`41,946 / 41,946` mainnet path executions with `0` byte or CU differences**.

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

To reproduce the 200-slot multi-tile benchmark (and optionally compare directly against a clean `dc59571` upstream Firedancer checkout built by [`contrib/emberdancer-bench/upstream_baseline.sh`](contrib/emberdancer-bench/upstream_baseline.sh)):

```bash
./build/native/gcc/bin/firedancer-dev test_replay_multitile \
    --pack /path/to/mainnet-200slot-pack \
    --slots 200 --execrp 8 --jit-tiles 3 \
    --vm-mode tiered --jit-lib /path/to/libleansvm_jit.so \
    --jit-store /path/to/jit.store --token-fastpath 1 --paths 1
```

### Deep-Dive Engineering Notes
- [`EMBERDANCER.md`](EMBERDANCER.md) — Tile architecture, `W^X` sandbox mechanics, kept-path fission internals, and known limitations.
- [`docs/MAINNET_WORKLOAD_200SLOT.md`](docs/MAINNET_WORKLOAD_200SLOT.md) — Program-by-program and word-by-word dependency census across 200 mainnet slots.
- [`docs/DEFI_GAUNTLET_REPORT.md`](docs/DEFI_GAUNTLET_REPORT.md) — Single-core, multi-core, and single-pool `PoolFission` stress benchmarks.
- [`docs/EMBERDANCER_GPU.md`](docs/EMBERDANCER_GPU.md) — Vulkan `BLAKE3 + LtHash`, `Ed25519`, and Reed–Solomon co-processor design & measurements.

## License

Apache License 2.0 (see [`LICENSE`](LICENSE)), forked from [Firedancer](https://github.com/firedancer-io/firedancer).
