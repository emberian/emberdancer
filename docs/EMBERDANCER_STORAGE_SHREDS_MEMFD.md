# Experiments: a sealed-`memfd` compile service, Reed–Solomon on a GPU, a sequential write-ahead log, and GPU portability

**None of this runs in the validator.** Each part is called by its own tests and by nothing else, except that the GPU code for hashes and signatures (4) is also used by the block harness. The compile service (1) needs system calls that the execution tiles' policies forbid, and has been replaced by the `jit` tiles ([EMBERDANCER.md](../EMBERDANCER.md)). The erasure coder (2) has no tile that calls it, and with the copies to and from the card it is slower than eight CPU threads. The log (3) is not wired in, and its numbers are of a first version of its format.

The four experiments:

1. **Out-of-Process Sealed-`memfd_create` Zero-IPI JIT Service** (`src/flamenco/vm/fd_vm_memfd.{h,c}`, `src/flamenco/vm/test_vm_memfd.c`)
2. **Vulkan GPU Reed–Solomon `GF(2^8)` Solana Turbine Shred Erasure Coder** (`src/ballet/gpu/reedsol_turbine.comp`, `src/ballet/gpu/fd_gpu_reedsol.{h,c}`, `src/ballet/gpu/test_gpu_reedsol.c`)
3. **DDR5 RAM-Resident Hot Working-Set Arena + Cryptographic Sequential Slot Delta-WAL** (`src/flamenco/accdb/fd_accdb_wal.{h,c}`, `src/flamenco/accdb/test_accdb_wal.c`)
4. **Vendor- & Subgroup-General Vulkan Portability (`NVIDIA Warp32` + `AMD RDNA Wave32` + `AMD CDNA/RDNA Wave64`)** (`src/ballet/gpu/fd_vk_dyn.h`, `src/ballet/gpu/fd_gpu_coproc.{h,c}`, `src/ballet/gpu/blake3_lthash.comp`, `src/ballet/gpu/ed25519_verify.comp`, and `trjitt/gpu/*`)

---

## 1. Out-of-Process Sealed-`memfd_create` Sandbox-Safe Zero-IPI JIT Service

### Motivation: Two Production Walls for In-Process `mprotect(RW -> RX)`
In-process dynamic code generation inside Firedancer execution tiles (`execrp` / `execle`) encounters two hard production barriers:
1. **Strict `seccomp` & Namespace Sandboxing**: Firedancer's execution tile policies disallow `mprotect(..., PROT_EXEC)`, `mmap(..., PROT_WRITE | PROT_EXEC)`, `memfd_create`, `clone`, and post-sandbox `dlopen`.
2. **Cross-Core TLB Shootdown IPIs**: Transitioning writable virtual pages to executable (`mprotect(RW -> RX)`) inside a multi-threaded validator process forces the Linux kernel to broadcast inter-processor TLB shootdown interrupts (`flush_tlb_mm_range`) across sibling cores running latency-critical tiles.

### Architecture & Immutable Kernel `F_ADD_SEALS` Protocol (`EMBMFD01`)

```
+---------------------------------------+         AF_UNIX (SOCK_STREAM)         +----------------------------------------+
|  Sandboxed Execution Tile (execrp)    |        + SCM_RIGHTS Sealed fd         |  Pre-Forked fd_vm_memfd_server         |
|  [seccomp: NO mprotect(EXEC), NO W|X] |                                       |  [Isolated Process Owning JIT Compiler]|
|                                       |  1. Compile Request (sBPF v0..v3)     |                                        |
|  fd_vm_memfd_client_compile() /       | ------------------------------------> |  trjitt_host_compile_with_registries() |
|  fd_vm_memfd_client_submit_async()    |                                       |  -> Position-Independent Machine Code  |
|                                       |                                       |  -> memfd_create(MFD_ALLOW_SEALING)    |
|  4. fcntl(fd, F_GET_SEALS) verify all |  3. Response + SCM_RIGHTS(sealed_fd)  |  -> write(128B EMBMFD01 hdr + code)    |
|     4 seals + SHA-256 verify          | <------------------------------------ |  2. fcntl(F_ADD_SEALS, SHRINK | GROW   |
|  5. mmap(PROT_READ|PROT_EXEC,         |                                       |           | WRITE | SEAL)              |
|          MAP_SHARED, fd, 0) + close() |                                       |  -> Content-Addressed SHA-256 fd Cache |
+---------------------------------------+                                       +----------------------------------------+
```

- **Kernel-Guaranteed Immutable W^X**: `fd_vm_memfd_server` writes a 128-byte aligned `fd_vm_memfd_image_hdr_t` (`magic = "EMBMFD01"`, architecture tag, preset, entry PC, exact code length, and `SHA-256` digest) followed by position-independent native machine code into a fresh `memfd_create("emberdancer_rx", MFD_CLOEXEC | MFD_ALLOW_SEALING)`, then locks all four Linux file seals:
  ```c
  fcntl( mfd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL );
  ```
  Once sealed, the Linux kernel permanently rejects `write()`, `pwrite()`, `ftruncate()`, `fallocate()`, `mmap(..., PROT_WRITE, MAP_SHARED, ...)`, and any subsequent seal mutation with `EPERM`—even from the compiler process itself.
- **Defense-in-Depth Client Verification & Zero-Allocation Sandboxed Mapping**:
  - Prior to `seccomp` entry, `fd_vm_memfd_server_spawn()` pre-allocates the client's program-handle slab and LA48 (`< 2^47`) stack/heap scratch frames so zero `malloc`/`brk` or anonymous `mmap` calls occur inside the sandbox.
  - On receipt of an `SCM_RIGHTS` descriptor, the client independently verifies `(fcntl(mfd, F_GET_SEALS) & REQUIRED_SEALS) == REQUIRED_SEALS`, maps the file strictly `mmap(NULL, sz, PROT_READ | PROT_EXEC, MAP_SHARED, mfd, 0)`, closes `mfd`, and verifies the `SHA-256` digest over the mapped RX code bytes before publishing the native entrypoint.
  - Both synchronous (`fd_vm_memfd_client_compile`) and zero-stall non-blocking (`fd_vm_memfd_client_submit_async` / `fd_vm_memfd_client_poll_async` via `MSG_DONTWAIT`) workflows are supported, plus an in-server `SHA-256` sealed-fd cache so multiple execution tiles share physical `MAP_SHARED` instruction pages in DRAM and L3 cache.

---

## 2. Vulkan GPU Reed–Solomon `GF(2^8)` Solana Turbine Shred FEC

### Exact Algebraic Parity with Firedancer `fd_reedsol`
Firedancer's `fd_reedsol` encodes and recovers Solana Turbine FEC sets over $\mathbb{F}_{2^8} = \mathbb{F}_2[x] / (x^8 + x^4 + x^3 + x^2 + 1)$ (`0x11d`, primitive element $2$) using the Lin–Al-Naffouri–Han–Chung subspace / Cantor polynomial FFT basis:
- Data shreds $0 \dots K-1$ and parity shreds $K \dots K+M-1$ ($1 \le K, M \le 67$, $K + M \le 134$) represent evaluations $P(0), P(1), \dots, P(K+M-1)$ of a unique degree-$< K$ polynomial $P \in \mathbb{F}_{2^8}[X]$ at the field elements corresponding to integer byte values $0 \dots K+M-1$.
- **Fast Power-of-2 Turbine Encoding (`32:32` and `64:64`)**: Interpolates $P$ via an $N$-point Cantor `IFFT(N, 0)` ($80$ butterflies for `32:32`; $192$ butterflies for `64:64`) and evaluates parity shreds via shifted `FFT(N, N)` ($160$ / $384$ total butterflies—$6.4\times$ to $10.7\times$ fewer multiplications than dense Cauchy/Vandermonde matrix multiplication).
- **General Variable-`(K, M)` Encoding, Erasure Recovery & Corrupt-Shred Detection**: Given any $K$ un-erased shreds at indices $u_0 < \dots < u_{K-1} < N$ ($N \in \{16, 32, 64, 128, 256\}$) with erasure locator $\Pi(x) = \prod_{e \in E} (x + e)$, computes:
  1. Scaled inputs $y_i = P(i)\cdot \Pi(i)$ for un-erased $i \in \{u_0,\dots,u_{K-1}\}$ and $0$ elsewhere ($\deg(P\cdot \Pi) < N$),
  2. Cantor `IFFT(N, 0)` to coefficient basis,
  3. Race-free parallel formal derivative `FDERIV(N)` in the Cantor basis:
     $$\widehat{D}_k = B_k^{-1} \bigoplus_{\substack{0 \le \ell < \lg N \\ (k \,\&\, 2^\ell) = 0}} \bigl(B_{k \mid 2^\ell} \cdot \widehat{Y}_{k \mid 2^\ell}\bigr),$$
  4. Cantor `FFT(N, 0)` and division by $\Pi'(i)$ at erased indices ($P(i) = (P\Pi)'(i) / \Pi'(i)$), plus consistency comparison against any excess received shreds ($i > u_{K-1}$) to flag `FD_REEDSOL_ERR_CORRUPT` via `atomicOr`, followed by shifted `IFFT/FFT` continuation chunks whenever $K + M > N$.

### `u8x4` SWAR Vectorization & Bank-Conflict-Free LDS Design (`reedsol_turbine.comp`)
- **4-Byte `u8x4` Parallel `GF(2^8)` SWAR Arithmetic**: Because Reed–Solomon applies the identical $\mathbb{F}_{2^8}$ scalar $c$ to every byte offset of a shred, each `uint32` register processes 4 shred bytes simultaneously in pure 32-bit ALU instructions (`hi = (a & 0x80808080u) >> 7; a = ((a & 0x7F7F7F7Fu) << 1) ^ (hi * 0x1Du)`), with wave-uniform scalar `c` branches executing non-divergently on the hardware scalar unit.
- **100% Coalesced 128-Byte Cache-Line Accesses & Padded LDS**: Workgroups of `(32, 4, 1)` (`128` threads, divisible by both `32` and `64`) load `32` consecutive `uint32` words (`128 B`) per shred per pass into padded shared memory `shared uint lds_v[4352]` (`stride = 33` for $N \le 128$, `stride = 17` for $N = 256$; `17.0 KiB` total LDS $< 32\text{ KiB}$ Vulkan baseline limit), eliminating all 32-bank LDS conflicts.

---

## 3. DDR5 RAM-Resident Hot Arena + Cryptographic Sequential Slot Delta-WAL (`EMBWAL01`)

### Architecture (`fd_accdb_wal`)

`fd_accdb_wal.h` documents the interface and the format. Not wired into the validator.

- **Fork-versioned accounts in memory.** Each block is a fork on top of its parent. A lookup on a fork sees the newest version written by it or an ancestor, down to the rooted state. Repeated writes to an account within a block keep one version and log one record. One writer; lookups from other threads are lock free (sequence number per hash bucket). Superseded versions and blocks on losing forks are freed as blocks are rooted.
- **Log format (version 2).** A superblock with a random log id, then frames padded to 4096 bytes. `DELTA` holds one block's accounts and names its parent block's frame, `ROOT` records that a block was rooted, `CHECKPOINT` is the whole rooted state and only ever comes first. Every frame has a self-checking header and a `BLAKE3` MAC chained over the previous frame's. The MAC has no key: it detects damage, not tampering.
- **Crash or corruption.** A damaged frame is dropped and the log truncated only if no later frame of the same log follows it. Otherwise recovery returns `FD_ACCDB_WAL_ERR_CORRUPT` and leaves the file alone. Later frames are recognized by the log id, so account data that imitates a frame cannot make recovery refuse a log. Damage to the very last frame cannot be told from a crash while writing it: it is dropped and reported in `fd_accdb_wal_recover_info_t`.
- **Failed appends.** The partial frame is removed and the block can be committed again. After a failed sync the log refuses appends until it is recovered.
- **Recovery.** `fd_accdb_wal_recover` loads the rooted state and the blocks above it. `fd_accdb_wal_replay_fork(tip_slot)` loads only the ancestors of one block. Blocks on forks that lost to a rooted block are verified and skipped.
- **Compaction.** `fd_accdb_wal_compact` writes a checkpoint plus the blocks that are not rooted to a new file, syncs it, renames it into place and syncs the directory.

---

## 4. Vendor- & Subgroup-General Vulkan Portability (`NVIDIA Warp32` + `AMD Wave32` & `Wave64`)

### Root-Cause Audit Fixes
1. **Multi-ICD Discovery (`fd_vk_dyn.h`, `build_and_bench.sh`)**: Removed unconditional `VK_DRIVER_FILES=radeon_icd.x86_64.json` overrides that masked `nvidia_icd.json` on Linux servers where `mesa-vulkan-drivers` is co-installed alongside NVIDIA drivers. Added dynamic `VkPhysicalDeviceDriverProperties` scoring (`DISCRETE_GPU` preference, automatically selecting NVIDIA proprietary / Mesa NVK on NVIDIA hardware and Mesa RADV over AMDVLK on multi-driver AMD systems) plus `_WIN32` `vulkan-1.dll` dynamic loader support.
2. **Removed Hardcoded Device-Name & Single-GPU Assertions**: Removed `"RX 6750 XT"` / `"RADV"` assertions and `count == 1` physical-device checks in `trjitt/gpu/elf_megakernel/runner.c`, `trjitt/gpu/megakernel/prod_suite.h`, `trjitt/gpu/trjitt_gpu_runner.c`, and `trjitt/gpu/aco_jit/aco_runner.c`, adding non-ReBAR host-visible fallback when allocations exceed small PCIe BAR heaps.
3. **Three-Regime Subgroup Capability Negotiation (`fd_vk_select_and_create_device`)**:
   - **Regime A (`subgroupSizeControl` 32-lane)**: Attaches `VkPipelineShaderStageRequiredSubgroupSizeCreateInfo { .requiredSubgroupSize = 32 }` when `minSubgroupSize <= 32 <= maxSubgroupSize` and `requiredSubgroupSizeStages` includes `COMPUTE`.
   - **Regime B (Native `Warp32` without `subgroupSizeControl`)**: Runs natively when `sg_props.subgroupSize == 32` without requiring `EXT_subgroup_size_control`, enabling out-of-the-box execution across NVIDIA `L4`, `L40S`, `A100`, `H100`, and `RTX 3080/4090/5090`.
   - **Regime C (Dual-Half-Wave `Wave64` Fallback)**: Negotiates `gl_SubgroupSize == 64` for `Wave64`-only data-center GPUs (AMD `CDNA` `MI250X` / `MI300X`) or explicit `force_wave64 = 1` hardware qualification.
4. **Subgroup-Uniform Dual-32-Lane Half-Wave Shaders & Real NVIDIA Silicon Bug Catch**:
   - `blake3_lthash.comp` partitions `Wave64` subgroups into two virtual 32-lane half-waves (`lane = gl_SubgroupInvocationID & 31u`, `half_base = gl_SubgroupInvocationID & 32u`) with 100% subgroup-uniform loop bounds across all three fast paths (`small`, `medium`, `large`).
   - `ed25519_verify.comp` scales to `local_size_x = 64` (`lds_Atab[70][64]`, `17.5 KiB` LDS). Live qualification on `NVIDIA GeForce RTX 3080` (`Warp32`, Driver `610.88`, Vulkan `1.4.341`) uncovered a real NVIDIA SPIR-V compiler miscompilation on `wnaf3_encode`'s 12 `out uint64_t` loop parameters; replacing the 256-step serial carry loop with a closed-form signed radix-4 `booth2` recoder eliminated 24 VGPRs per thread and achieved **100.000% bit-exact agreement across Firedancer CPU, AMD RDNA 2 (`Wave32` & `Wave64`), and NVIDIA Ampere (`Warp32`)**.

---

## 5. Verification & Benchmark Summary

### 5.1. Sealed-`memfd` Zero-IPI Sandboxed JIT Service (`test_vm_memfd`)
Measured on 24-thread Intel Core i9-12900 (`Linux`, system load `13.18` during concurrent build load) with the execution child locked inside an active Linux `BPF_PROG_LOAD` / `SECCOMP_MODE_FILTER` sandbox forbidding `mprotect(..., PROT_EXEC)`, `mmap(..., PROT_WRITE | PROT_EXEC)`, `memfd_create`, `clone`/`clone3`, `fork`, and `execve`:

| Check / Metric | Measured Result |
|---|---|
| Seccomp negative controls (`mprotect(PROT_EXEC)`, `mmap(W\|X)`, `memfd_create`) | **100% refused (`EPERM`)** |
| Kernel `F_GET_SEALS` (`SHRINK \| GROW \| WRITE \| SEAL`) | **Verified (`1`)** |
| Sealed-fd write / `ftruncate` / `mmap(PROT_WRITE, MAP_SHARED)` / re-seal attacks | **100% refused by Linux kernel (`EPERM`)** |
| Differential `Fib(45)` + `sol_memcpy_` async submit/poll + invalid-opcode rejection | **100.000% bit-exact (`r0`, `cu`, memory)** |
| Cold `Full` compile + seal + `SCM_RIGHTS` + `mmap(RX)` (`4,858 B` native code) | `108.19 ms` |
| Server `SHA-256` cache-hit `SCM_RIGHTS` + `mmap(PROT_READ\|PROT_EXEC, MAP_SHARED)` | **`722.31 us` (`0` TLB shootdown IPIs)** |
| Warm ~10,000-CU sBPF execution (`Fib(2000)`, inside live `seccomp` jail) | **`2.815 us` native RX vs `11.940 us` C interp (`4.24x` speedup)** |

### 5.2. GPU Reed–Solomon `GF(2^8)` Solana Turbine Shred FEC (`test_gpu_reedsol`)
Measured on `AMD Radeon RX 6750 XT` (`RDNA 2`, `12 GB`, Mesa RADV, Vulkan 1.3, Resizable BAR active) vs. 1-thread and 8-thread `Intel Core i9-12900` (`GFNI` + `AVX2` `fd_reedsol`, load `19.07`), across `1,228 B` Solana Turbine shreds (`median` of 11 runs; `Eq. Solana TPS` uses canonical `250 B` average serialized transaction size across `K` data shreds per FEC set):

| Workload (`1,228 B` shreds) | FEC Sets (`Shreds`) | CPU `1T` (`GFNI`) | CPU `8T` (`GFNI`) | GPU BAR-Resident | GPU Full Host->VRAM+DMA | GPU BAR Throughput | GPU BAR Shreds/s | GPU Full Throughput |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`32:32` Encode** | `256` (`16,384`) | `2.155 ms` (`74.69 Gbps`) | `1.018 ms` (`158.07 Gbps`) | **`0.526 ms`** | `7.382 ms` | **`305.87 Gbps`** (`4.10x` vs 1T, `1.94x` vs 8T) | **`31.13M/s`** | `21.80 Gbps` |
| **`32:32` Encode** | `1,024` (`65,536`) | `19.562 ms` (`32.91 Gbps`) | `5.374 ms` (`119.80 Gbps`) | **`1.390 ms`** | `38.255 ms` | **`463.20 Gbps`** (`14.07x` vs 1T, `3.87x` vs 8T) | **`47.15M/s`** | `16.83 Gbps` |
| **`64:64` Encode** | `256` (`32,768`) | `13.491 ms` (`23.86 Gbps`) | `3.080 ms` (`104.52 Gbps`) | **`0.921 ms`** | `16.603 ms` | **`349.44 Gbps`** (`14.64x` vs 1T, `3.34x` vs 8T) | **`35.57M/s`** | `19.39 Gbps` |
| **`32:32` Recover** (`32` erasures/set) | `256` (`16,384`) | `3.830 ms` (`42.03 Gbps`) | `1.623 ms` (`99.18 Gbps`) | **`1.392 ms`** | `10.398 ms` | **`115.64 Gbps`** (`2.75x` vs 1T, `1.17x` vs 8T) | **`11.77M/s`** | `15.48 Gbps` |
| **`32:32` Recover** (`32` erasures/set) | `1,024` (`65,536`) | `21.064 ms` (`30.56 Gbps`) | `6.587 ms` (`97.75 Gbps`) | **`4.455 ms`** | `46.767 ms` | **`144.52 Gbps`** (`4.73x` vs 1T, `1.48x` vs 8T) | **`14.71M/s`** | `13.77 Gbps` |
| **`64:64` Recover** (`64` erasures/set) | `256` (`32,768`) | `14.962 ms` (`21.52 Gbps`) | `5.724 ms` (`56.23 Gbps`) | **`2.496 ms`** | `20.211 ms` | **`128.98 Gbps`** (`5.99x` vs 1T, `2.29x` vs 8T) | **`13.13M/s`** | `15.93 Gbps` |

Differential parity: **30 / 30 suites (`Wave32`, `HOST_CACHED` staging DMA, and hardware `Wave64`) 100.000% bit-for-bit identical** to `fd_reedsol` across `32:32`, `64:64`, variable `1:1 .. 67:67`, non-aligned `67 B` & `1,203 B` shred tails, `FD_REEDSOL_ERR_PARTIAL`, and 1-bit tail-corrupted parity `FD_REEDSOL_ERR_CORRUPT`.

### 5.3. DDR5 RAM-Resident Hot Arena + Sequential `EMBWAL01` Delta-WAL (`test_accdb_wal`)
Measured with version 1 of the format, which had no forks, on physical Linux NVMe storage (`32,768` account mutations over `16,384` hot `165 B` SPL Token accounts with `fdatasync` durability enforced at slot commit):

| Storage Engine (`32,768` updates, `fdatasync` enabled) | Total Slot Latency | Throughput (`updates/s`) | Physical Disk Bytes Written | Physical Bandwidth & Breakdown |
|---|---:|---:|---:|---|
| **Baseline: Random 4 KiB `pwrite` + `fdatasync`** | `283.69 ms` | `115,507 updates/s` | `128.00 MiB` (`32,768 x 4 KiB`) | `451.2 MB/s` (4K write-amplified) |
| **`fd_accdb_wal`: DDR5 Arena + Sequential `EMBWAL01` `writev` + `fdatasync`** | **`37.00 ms`** (`7.67x` faster) | **`885,559 updates/s`** (`4.38M/s` in-slot DDR5) | **`3.46 MiB`** (**`37.0x` less NAND wear**) | `117.1 MB/s` sequential WAL (`7.48 ms` DDR5 exec + `29.53 ms` WAL + `BLAKE3` MAC + `fdatasync`) |

`test_accdb_wal` covers: random operations compared with a model that keeps a full copy of the state per fork; a three-way fork tree; the log cut at any length; missing sectors in the last frame; bit flips before the last frame; imitation frames in account data; failed appends; `SIGKILL` at random times; and lookups concurrent with writes, rooting and compaction.

### 5.4. Cross-Vendor & Multi-Subgroup Hardware Qualification Matrix

| Hardware Target | Architecture & Driver | Subgroup Regime Tested | `blake3_lthash.spv` (`LtHash`) | `ed25519_verify.spv` (`Ed25519`) | `reedsol_turbine.spv` (`GF(2^8)` FEC) |
|---|---|---|---|---|---|
| **AMD Radeon RX 6750 XT** | RDNA 2 (`gfx1031`), Mesa RADV, Vulkan 1.3 | **`Wave32`** (`requiredSubgroupSize = 32`) | **100% bit-exact** (`05ee4912091a2091...`) | **100% bit-exact** (`bd3fc9a6531aaf84...`, CCTV + Wycheproof) | **100% bit-exact** (`20c9b956e4dd9208...`) |
| **AMD Radeon RX 6750 XT** | RDNA 2 (`gfx1031`), Mesa RADV, Vulkan 1.3 | **`Wave64`** (`requiredSubgroupSize = 64`, dual-32-lane half-wave) | **100% bit-exact** (`288` edge + `4k`/`16k` mixed) | **100% bit-exact** (`16k` valid + `4k` attack + CCTV + Wycheproof) | **100% bit-exact** (`10/10` variable `1:1..67:67` + corrupt/partial) |
| **NVIDIA GeForce RTX 3080** | Ampere (`GA102`), NVIDIA `610.88`, Vulkan 1.4.341 (desktop load ~10%) | **`Warp32`** (both `subgroupSizeControl = 1` AND native `subgroupSizeControl = 0` fallback) | **100% bit-exact** (`SHA-256 = 05ee4912091a2091...`) | **100% bit-exact** (`SHA-256 = bd3fc9a6531aaf84...`) | **100% bit-exact** (`SHA-256 = 20c9b956e4dd9208...`) |

### 5.5. Build & Reproduction Commands

```bash
# 1. Build & run Sealed-memfd Sandboxed Zero-IPI JIT Service acid test (Linux)
make -j8 BUILDDIR=gpu-coproc build/gpu-coproc/unit-test/test_vm_memfd
TRJITT_LIB=/path/to/libleansvm_jit.so ./build/gpu-coproc/unit-test/test_vm_memfd

# 2. Build & run DDR5 Hot Arena + EMBWAL01 Sequential Delta-WAL acid test & NVMe benchmark
make -j8 BUILDDIR=gpu-coproc build/gpu-coproc/unit-test/test_accdb_wal
./build/gpu-coproc/unit-test/test_accdb_wal --dir /path/to/nvme/dir

# 3. Build & run Vulkan GPU LtHash, Ed25519, and Reed-Solomon Turbine FEC suites (Wave32 / Warp32 / Wave64)
BUILDDIR=gpu-coproc ./src/ballet/gpu/build_and_bench.sh --reps=11
```
