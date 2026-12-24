# Emberdancer Native Zero-Stall 3-Tier `trjitt` VM — Verification & Benchmark Report

> **An old report, kept as it was on 21 December 2026.** It measures the test harness, where compiler threads run inside the process and `tiered` is the default once a library is given. The validator's default is the interpreter (`vm_mode = "interp"` in `default.toml`), and its programs are compiled in `jit` tiles, which this report does not describe: see [EMBERDANCER.md](../../EMBERDANCER.md#native-code-in-the-validator). The replay of 200 slots is in the [README](../../README.md).

## 1. Architecture Summary (`src/flamenco/vm/fd_vm_trjitt.{h,c}`)

`emberdancer` integrates the verified `trjitt` sBPF native backend directly into `fd_flamenco` (`fd_vm_exec_cached` / `fd_vm_exec_notrace`) via runtime `dlopen` (`EMBERDANCER_TRJITT_LIB` / `TRJITT_LIB`), building cleanly with zero compile-time dependency on Lean and defaulting to Firedancer's C interpreter (`fd_vm_exec_notrace_interp`) when no JIT library is configured.

Four core runtime improvements eliminate both cold-start compile stalls and warm per-invocation memory/syscall overhead:

1. **Zero-Stall Lock-Free 3-Tier Execution (`EMBERDANCER_VM_MODE=tiered`, the harness's default):**
   - Open-addressed lock-free program table keyed by `(prog_pubkey, deploy_slot, feature_slot, text_tag, text_sz, text_off, entry_pc, sbpf_version, syscall_set, max_call_depth)`.
   - **Cold Tier-0 Path (`0.00 ms` compile stall):** On first sight of an uncompiled contract, `fd_vm_trjitt` captures a self-contained bytecode & call-registry snapshot, performs a strictly non-blocking `pthread_mutex_trylock` push onto a bounded background compile queue (dropping the hint immediately without waiting if contended or saturated under an adversarial compile-bomb burst), and immediately executes `fd_vm_exec_notrace_interp(vm)`.
   - **Heat-Ordered Background Tier-1 (`Quick`) -> Tier-2 (`Full`) Promotion:** Background JIT worker threads pin themselves off the validator execution core before initializing the Lean task pool (reserving Worker 0 as an instant-response `Quick` fast lane and pinning round-robin across isolated cores when `isolcpus=domain` disables SMP load balancing). Workers pop the highest-heat pending `Quick` job (`cum_cu + call_cnt * 8192`) and publish `active_prog` atomically (`__ATOMIC_RELEASE`). Once a contract accumulates `>= 2,000,000` CU or `>= 64` calls, a non-blocking promotion job upgrades it to `Full` in the background and reclaims the superseded `Quick` W^X mapping after a lock-free TLS quiescent-state RCU grace period.

2. **Eliminating the `1.51 GiB`/Block `fd_vm_mem_init_full` DRAM `memset` Tax:**
   - Calling `fd_vm_mem_init_full` on all `2,960` VM invocations in block `482,653,434` previously wrote `2,960 * (256 KiB + 256 KiB) = 1.51 GiB` of blind zero stores per block, dirtying 24.2 million cache lines via MESI Read-For-Ownership (RFO) traffic.
   - `fd_vm_trjitt` maintains a dynamic per-thread, per-CPI-depth (`0 .. EMBERDANCER_MAX_CPI_DEPTH`, scaling dynamically past SIMD-0268 depth `9` up to `64+`) pool of LA48-canonical (`< 2^47`), 64-byte-aligned pre-zeroed `(stack_buf, heap_buf)` pairs, honoring `vm->heap_max` dynamically (`32 KiB` default up to `256 KiB+`).
   - On exit from native execution, 256-byte unrolled AVX-512 / AVX2 dirty-cacheline skip-zeroing (`_mm512_test_epi64_mask` / `_mm256_testz_si256`) reads L1/L2-hot cache lines without dirtying clean zero lines and stores zeros strictly to cache lines modified during the call.

3. **Inline Memory Syscalls, `TRJITT_HOST_REGIONS_UNCHANGED`, O(1) COW Refresh & Direct Native Entry:**
   - Places `TrjittNativeCtx` at offset `0` of the invocation frame so `ctx.user_data` stays free for `trjitt_host_enable_inline_mem(&inv.ctx)` (`5.31 ns` inline AVX2 assembly leaf for flat-region `sol_memcpy_`, `sol_memset_`, `sol_memcmp_`).
   - Provides an inline 5-slot TLB fast path inside `trjitt_syscall_callback` for `sol_memcpy_`, `sol_memmove_`, `sol_memset_`, and `sol_memcmp_` when multi-region `direct_mapping` is active (`ext_regions_count > 0`), bypassing `fd_vm_syscall_query`, 88-byte register array copies, and double `FD_VM_TRANSLATE_MUT` lookups.
   - Skips `O(N)` `input_mem_regions` rebuilds and sets `TRJITT_HOST_REGIONS_UNCHANGED` (`0x80000000U`) on all non-CPI syscalls that do not resize or COW-touch accounts (eliminating `152,000+` region-table loops and `[roTbl, wrTbl]` stack rebuilds per block), updates COW/resized regions in `O(1)` on `FAULT_STORE_AV`, and dispatches directly through `trjitt_host_fn_ptr`.

---

## 2. Consensus & Unit Test Verification

All Firedancer VM unit test suites and all `17` real Solana mainnet captures passed with `trjitt` active:

- `test_vm_interp` (`quick` & `full` native modes, `199/199` native calls): **PASS**
- `test_vm_instr` (`v0`, `v2`, `v3` instruction conformance fixtures, `1,790` native calls): **PASS**
- `test_cpi_semantics` (`quick` & `tiered` modes, `292` CPI invocations across Rust & C ABIs, privilege checks, realloc, SIMD-0268): **PASS**
- `test_vm_trjitt` (256 KiB stack & 256 KiB dynamic heap dirty-cacheline zeroing isolation, COW region-0 + `sol_memset_` account growth, 3-tier `Interp -> Quick -> Full` background promotion, and `2,048 x 8 KiB` saturated-queue adversarial cold-burst stress): **PASS**
- **Mainnet Consensus Parity (`evidence.tsv`):** **17 / 17** signed Alpenglow consensus footer bank hashes verified and **17 / 17** `BlockEffects` protobuf outputs byte-for-byte SHA-256 identical across `stock_interp`, `prev_hook_quick`, and `emberdancer` (`tiered`, `quick`, `compact`, `lazy`, `full`) across all `9,791` mainnet transactions (`32,948` VM invocations).

---

## 3. Mainnet Performance Results (`4.000 GHz` Pinned Zen 5, Isolated Core)

### Table A: Warm Real Mainnet Block `482,653,434` (`557` Signed Txs, `2,960` VM Calls, `872` Inner CPIs, `30.75M` CU)

`1` cold repetition + `10` warm repetitions pinned to an isolated `4.000 GHz` Zen 5 core (`nohz_full`, `isolcpus`, performance governor). PMU counters (`instructions:u`, `cycles:u`) are gated via `PERF_FIFO` over the `10` warm repetitions (Note: for `emberdancer_tiered`, process-wide `perf stat` includes background Tier-2 promotion worker threads running on sibling background cores).

| Engine / Mode | Cold Rep 0 API (ms) | Cold Block Runtime (ms) | Warm API Median (ms) | Warm Block Runtime (ms) | Warm VM Ticks (M) | Warm VM Time (ms) | Instructions / Blk (B) | Cycles / Blk (B) | Native Code (MB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Stock Firedancer (`dc59571` `interp`) | 276.10 | 201.59 | 227.10 | **156.90** | 202.15 | **101.27** | 1.583 | 0.880 | 0.00 |
| Previous Prototype Hook (`quick`) | 6,432.49 | 6,358.13 | 166.06 | **95.70** | 79.21 | **39.68** | 1.294 | 0.635 | 187.02 |
| `emberdancer` (`tiered`, the harness's default) | **283.62** | **208.59** | **159.01** | **88.72** | **66.31** | **33.22** | *(bg)* | *(bg)* | 197.92 |
| `emberdancer` (`quick`) | 6,430.02 | 6,356.25 | 159.52 | **89.20** | 66.46 | **33.29** | **1.196** | **0.608** | 187.02 |
| `emberdancer` (`full`) | 11,657.79 | 11,583.21 | 159.69 | **89.10** | 66.69 | **33.41** | **1.190** | **0.609** | 248.34 |
| `emberdancer` (`compact`) | 2,296.49 | 2,221.66 | 170.03 | **99.47** | 85.05 | **42.61** | 1.309 | 0.648 | 92.98 |
| `emberdancer` (`lazy`) | 803.99 | 728.91 | 172.85 | **102.31** | 92.03 | **46.10** | 1.315 | 0.662 | 0.00 |

**Key Warm & Cold Takeaways (Block `482,653,434`):**
- **3.05x faster VM execution than Stock Firedancer:** Warm VM execution drops from **`101.27 ms` -> `33.22 ms`** (`-68.05 ms` saved per block), cutting total validator block execution time from **`156.90 ms` -> `88.72 ms`** (**`1.77x` whole-block speedup**).
- **Eliminated `104M` retired x86-64 instructions & `-6.46 ms` (`-16.3%`) VM overhead vs. Previous Hook:** Removing `fd_vm_mem_init_full` (`1.51 GiB`/block DRAM `memset`) and per-syscall region-table rebuilds cuts warm instructions per block from `1.294 B` -> **`1.190 B`** (`-393M` instructions/block vs. Stock Firedancer) and drops VM time from `39.68 ms` -> **`33.22 ms`**.
- **Zero cold compile stall:** `emberdancer` (`tiered`) finishes Cold Rep 0 in **`283.62 ms` API / `208.59 ms` runtime** (`22.7x` faster than `Quick`'s `6,432.49 ms` and `41.1x` faster than `Full`'s `11,657.79 ms` cold stall).

---

### Table B: Cold + Streaming 16-Slot Consecutive Mainnet Chain (`482,658,242..482,658,257`, `9,234` Signed Txs, `29,988` VM Calls)

Starting from an **empty** JIT program table on Slot 1 (`482,658,242`) and replaying 16 consecutive mainnet blocks with full Alpenglow certificate & bank-hash verification:

| Engine / Mode | Cold Slot 1 API (ms) | Cold Slot 1 Runtime (ms) | Steady Slot API Med (ms) | Steady Slot p95 (ms) | Total 16-Slot API (ms) | Total 16-Slot Runtime (ms) | Total 16-Slot VM (ms) | Native / Tier-0 Calls | Code (MB) | Max RSS (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Stock Firedancer (`dc59571`, `4.0 GHz` Zen 5) | 299.11 | 96.54 | 126.41 | 228.17 | **2,315.48** | **1,169.72** | **817.32** | 0 / 0 | 0.00 | 4,567.6 |
| Previous Hook (`quick`, `4.0 GHz` Zen 5) | 6,831.01 | — | 474.18 | 2,098.64 | **18,944.79** | — | — | 29,988 / 0 | 515.82 | 5,208.7 |
| Previous Hook (`full`, `4.0 GHz` Zen 5) | 12,577.14 | — | 802.33 | 3,878.77 | **33,848.15** | — | — | 29,988 / 0 | 679.09 | 5,367.9 |
| **`emberdancer` (`tiered`, `4.0 GHz` Zen 5 + 2 bg cores)** | **321.68** | **114.41** | **113.88** | **213.55** | **2,109.01** | **954.65** | **590.81** | 22,758 / 7,230 | 169.27 | 5,111.2 |
| Stock Firedancer (`dc59571`, Zen 5c CCX) | 411.98 | 151.52 | 153.48 | 267.94 | **2,855.63** | **1,481.04** | **1,026.96** | 0 / 0 | 0.00 | 4,568.2 |
| **`emberdancer` (`tiered`, Zen 5c CCX + 12T bg JIT)** | **376.64** | **141.54** | **138.60** | **256.43** | **2,563.45** | **1,200.00** | **736.20** | 24,405 / 5,583 | 252.42 | 5,353.4 |

**Key Cold Catch-Up Takeaways:**
- **Faster 16-slot cold catch-up than Stock Firedancer:** On `4.000 GHz` Zen 5, `emberdancer` (`tiered`) finishes the 16-slot cold catch-up in **`2,109.01 ms` API** (`954.65 ms` block runtime, `590.81 ms` VM) vs. Stock Firedancer's **`2,315.48 ms` API** (`1,169.72 ms` block runtime, `817.32 ms` VM) — **`-206.47 ms` faster API and `1.38x` faster VM from a 100% cold start**, and **`8.98x` faster than the previous `Quick` hook (`18,944.79 ms`)**.
- **On the multi-core CCX (`12T` background JIT threads), `emberdancer` (`tiered`) even beats Stock Firedancer on Cold Slot 1 itself (`376.64 ms` vs. `411.98 ms` API; `141.54 ms` vs. `151.52 ms` runtime)** because hot contracts finish background `Quick` compilation mid-way through Slot 1 and accelerate the remainder of Slot 1 (`81.4%` of all `29,988` chain VM calls execute natively across the 16 slots).

---

### Table C: Adversarial Cold-Burst Saturated-Queue Stress Test (`4.000 GHz` Zen 5)

Submitting `2,048` distinct never-before-seen `8 KiB` (`1,024`-instruction) contracts back-to-back into a deliberately small `EMBERDANCER_JIT_QUEUE_CAP=32` background queue while all background compiler workers are 100% saturated:

| Workload | Contracts | Queue Cap | Bg Compiles | Non-Blocking Drops | Total Burst Time (ms) | p50 Call + Enqueue (ms) | p99 Call + Enqueue (ms) | Worst-Case Max Call (ms) | Max Enqueue Stall (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `cold_burst_2048x8KiB` (`tiered`) | 2,048 | 32 | 66 | 1,986 | **6.427** | **0.003** | **0.005** | **0.009** | **0.007** |

Even under 100% compile-queue saturation, worst-case per-invocation enqueue overhead across `2,048` cold contracts is **`0.007 ms` (`7 us`, `0.00 ms` compile stall)**.
