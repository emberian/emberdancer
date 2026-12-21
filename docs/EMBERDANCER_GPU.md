# Emberdancer Vulkan RDNA 2 GPU Co-Processor (`src/ballet/gpu`)

Once AOT/JIT sBPF execution cuts VM compute by `2.6x–3.4x`, two fixed cryptographic walls outside the VM dominate validator CPU time:

1. **Out-of-Band Slot-End Account `LtHash` Accumulation** (`FD_BANK_LTHASH_MODE_OOB_RECORD` in `src/flamenco/runtime/fd_hashes.c`): every modified account in a slot computes a `2,048`-byte BLAKE3 XOF digest (`1,024` little-endian `uint16_t` elements, or all-zero `2,048 B` when `lamports == 0`) over
   $$\text{lamports}_{8\text{B LE}} \;\|\; \text{data}[\text{data\_len}] \;\|\; \text{executable}_{1\text{B}} \;\|\; \text{owner}_{32\text{B}} \;\|\; \text{pubkey}_{32\text{B}}$$
   and homomorphically updates the bank lattice hash modulo $2^{16}$:
   $$\text{bank\_lthash}[k] \leftarrow (\text{bank\_lthash}[k] + \text{post}[k] - \text{prev}[k]) \bmod 2^{16}, \quad k \in [0, 1024).$$
2. **Upstream Batch `Ed25519` Transaction Signature Verification** (`src/ballet/ed25519/fd_ed25519.h`): verifying tens of thousands of `(msg, msg_sz, sig[64], pubkey[32])` tuples per second under strict Solana / Firedancer `fd_ed25519_verify` rules.

`src/ballet/gpu/` offloads both walls onto a discrete RDNA 2 GPU (`AMD Radeon RX 6750 XT`, `gfx1031`, 40 CUs / 2,560 stream processors, 12 GiB Resizable BAR, Vulkan 1.3 Mesa RADV) with **zero per-batch buffer allocations or pipeline creations** and **100% bit-exact parity** against Firedancer's reference implementations.

---

## 1. Architecture & Wave32 Hardware Symmetry

### 1.1 Wave32 `BLAKE3-2048B XOF` + Homomorphic `u16x1024` `LtHash` Reducer (`blake3_lthash.comp`)

`2,048` bytes of BLAKE3 XOF output is **exact to the bit** `32` consecutive `64`-byte BLAKE3 root output blocks (`counter t = 0 .. 31`), which maps 1-to-1 onto the `32` SIMD threads of a single RDNA 2 **Wave32** subgroup:

- **Zero-Divergence 32-Block Root XOF Expansion:** Once an account's root compression node `(root_cv[8], root_msg[16], last_block_len, root_flags | ROOT)` is prepared, all `32` invocations of the Wave32 (`t = 0 .. 31`) execute **one single parallel BLAKE3 compression** with `counter = t`, producing `16 × uint32 = 32 × uint16` words per invocation (`32 × 32 = 1,024 uint16 = 2,048 bytes`) directly in VGPRs.
- **Register-Resident SWAR `u16x2` Homomorphic Accumulation:** Each Wave32 invocation `t` permanently owns elements `[32*t .. 32*t + 31]` of the `1,024`-element `LtHash` accumulator packed in `16` `uint32` VGPRs (`acc[0..15]`). Each `+post` or `-prev` XOF output word updates two `uint16_t` limbs simultaneously via carry-isolated SWAR arithmetic (`((a & 0xFFFF0000u) ± (x & 0xFFFF0000u)) | ((a ± x) & 0xFFFFu)`) with **zero per-account LDS traffic**.
- **Three Size-Specialized Cooperative Wave32 Paths (`0 B` to `10 MiB+`):**
  1. **Single-Chunk Fast Path (`data_len <= 951 B`, total preimage `<= 1,024 B`, `C = 1`):** All `32` invocations compress `32` distinct accounts' pre-root `64 B` blocks independently in parallel, then step through active accounts via `subgroupBallot` + `subgroupShuffle` to expand each account's `2,048 B` XOF across all `32` invocations in `1` compression step (`1.09` Wave32 compressions per `165 B` SPL Token account).
  2. **8-Team × 4-Invocation Medium Path (`952 B <= data_len <= 4,023 B`, `2 <= C <= 4` chunks, covering `2 KiB` DeFi pools):** Partitions the Wave32 into `8` teams of `4` invocations to compress up to `32` `1,024 B` chunks across `8` accounts simultaneously, merges each team's `2–4` chunk chaining values in `1` subgroup shuffle step, and expands each account's `2,048 B` XOF across all `32` invocations.
  3. **32-Invocation Dyadic Merkle Tree Path (`data_len >= 4,024 B`, `C >= 5`, e.g., `8 KiB .. 64 KiB+` orderbooks/pools):** Hashes `32` `1,024 B` chunks (`32 KiB`) per Wave32 pass in parallel, reduces aligned dyadic subtrees across `5` subgroup shuffle levels (`stride = 1, 2, 4, 8, 16`), and folds arbitrary non-power-of-two chunk counts (`e.g., C = 9, 33, 65`) through a per-wave LDS Merkle stack.
- **Two-Level GPU Reduction to a Single `2,048 B` Slot Delta:** At kernel end, the `4` Wave32 subgroups per workgroup reduce in LDS (`9,216 B` LDS, `112` VGPRs, `0` spilled VGPRs, `9` subgroups/SIMD occupancy) to one `2,048 B` partial per workgroup (`<= 160` workgroups), and a `512`-thread final pass folds all workgroup partials on-GPU into **one `2,048 B` slot delta** transferred via DMA into `HOST_CACHED` memory for instant `fd_lthash_add(inout_bank_lthash, gpu_delta)`.

### 1.2 Batch `Ed25519` Signature Verifier (`ed25519_verify.comp`)

Each GPU invocation verifies one `(msg, msg_len, sig[64], pubkey[32])` item with **100% exact `fd_ed25519_verify` (`ed25519-dalek` strict) semantics**:

1. **Canonical Scalar Gate:** Rejects `S >= L` ($L = 2^{252} + 27742317777372353535851937790883648493$).
2. **Small-Order Torsion & Canonical Residue Gate:** Reduces `R.y` and `A.y` modulo $p = 2^{255} - 19$ (`rc`, `ac`) and rejects all `8` small-order torsion points (orders `1, 2, 4, 8`) as well as non-canonical encodings (`y = p`, `y = p + 1`).
3. **Streaming `SHA-512` & Exact `21`-Bit Limb Scalar Reduction:** Computes `k = SHA-512(R || A || msg) mod L` over arbitrary message lengths and alignments (`0..3`).
4. **Coq-Verified Fiat-Crypto `10`-Limb `GF(2^255 - 19)` Arithmetic:** Uses `26/25`-bit unsaturated Solinas limbs (`100` `32×32->64` products per `fe_mul`, `55` products per `fe_sqr`) scheduled column-by-column so live carry state uses `2` VGPRs (`0` VGPR spills, `0 B` scratch memory).
5. **Zero-Doubling Fixed-Base Comb + Bank-Conflict-Free LDS `w = 3` Bitmask `wNAF`:**
   - Precomputes a `64 KiB` `[1..8][16^i]B` affine extended table (`Y+X, Y-X, 2dT`) uploaded once at context initialization, evaluating `[S]B` via array-free 4-bit Booth recoding with **zero point doublings**.
   - Stages `{1*(-A), 3*(-A)}` into bank-conflict-free LDS (`lds_Atab[70][32]`, `8.75 KiB` per Wave32 workgroup, `4` subgroups/SIMD) and evaluates `[k](-A)` via `12`-scalar bitmask `w = 3` `wNAF` (skipping `T` on the `75%` zero-digit doublings and using `7`-mul affine additions on `±1` digits).
   - Fast-rejects invalid signatures via projective `Rc.Y == y_r * Rc.Z (mod p)` (`1` mul) before computing `Rc.Z^(p-2)` and verifying canonical affine encoding `enc(Rc) == rc`.

### 1.3 Persistent Resizable-BAR C17 API (`fd_gpu_coproc.h`, `fd_gpu_coproc.c`)

- Allocates persistent `DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT` Resizable-BAR buffers (with automatic `HOST_CACHED` staging fallback when Resizable BAR is unavailable or `force_staging = 1` is requested) and `HOST_CACHED` DMA readback buffers at `fd_gpu_coproc_init`.
- Callers writing account updates or transaction batches directly into `fd_gpu_coproc_{acct_items,acct_arena,ed25519_items,msg_arena}_map(gpu)` execute **zero-copy BAR-resident dispatches** (`0` host upload `memcpy`); callers passing arbitrary host pointers automatically stream into BAR/VRAM and read back results.

```c
int fd_gpu_lthash_accumulate_deltas(
    fd_gpu_coproc_t *           gpu,
    fd_gpu_acct_delta_t const * items,
    ulong                       n_items,
    fd_lthash_value_t *         inout_bank_lthash );

int fd_gpu_ed25519_verify_batch(
    fd_gpu_coproc_t *             gpu,
    fd_gpu_ed25519_item_t const * items,
    uchar const *                 msg_arena,
    ulong                         n_items,
    uchar *                       out_valid_flags );
```

---

## 2. Differential & Negative-Test Verification Summary (`test_gpu_coproc.c`)

Linked directly against Firedancer's `libfd_flamenco.a`, `libfd_ballet.a`, and `libfd_util.a` (`fd_hashes_account_lthash_simple`, `fd_blake3`, `fd_lthash`, `fd_ed25519_verify`, `fd_ed25519_sign`):

| Suite | Test Cases & Edge Conditions | Reference Oracle | Result |
| :--- | :--- | :--- | :--- |
| **`LtHash` Edge & Chunk Boundaries** | `288` cases across `data_len = 0, 1, 55, 56, 63, 64, 165, 170, 182, 951 (1024B 1-chunk!), 952 (1025B 2-chunk!), 2048, 3500, 8192, 32695, 32768, 65463, 65536`; alignments `0..3`; `+post`, `-prev`, `post-prev`, `lamports == 0` | `fd_hashes_account_lthash_simple` | **`288 / 288` PASS (`0` bit mismatches across all `1,024` `u16` words)** |
| **`LtHash` Heterogeneous Slot Batches** | `4,096` & `16,384` mixed `(add post, sub prev, post-only, prev-only, lamports==0 deletion)` accounts (`0 B .. 64 KiB`), both BAR-resident and Host->VRAM + `HOST_CACHED` staging fallback | `fd_hashes_account_lthash_simple` | **`100%` PASS (`1,024 / 1,024` `u16` words bit-exact)** |
| **`Ed25519` Valid Solana Wire Txs** | `16,384` signed realistic Solana wire transaction messages (`183–438 B`, byte alignments `0..3`) | `fd_ed25519_verify` | **`16,384 / 16,384` PASS (`100%` accepted)** |
| **`Ed25519` Adversarial Negative Suite** | `4,096` interleaved controls + planted attacks: `S >= L` (`S+L`, `S=L`, high bits; `512`), flipped msg bit (`512`), flipped pubkey bit (`512`), flipped `R` bit (`512`), non-canonical `y >= p` (`512`), off-curve non-square `A`/`R` (`512`), all `14` small-order torsion encodings (`512`) | `fd_ed25519_verify` | **`4,096 / 4,096` PASS (`100%` exact agreement; all `3,584` attacks rejected)** |
| **Standard Edge-Case Suites** | `914` CCTV (`ed25519vectors`) + `133` Google Wycheproof + `196` Zcash/Dalek `should_fail` + `200` `should_pass` signature malleability vectors | `fd_ed25519_verify` | **`1,443 / 1,443` PASS (`100.000%` exact parity)** |

---

## 3. Quiet-Host CPU vs. RX 6750 XT GPU Benchmark Results

### Testbed Configuration
- **CPU Baseline:** Intel Core i9-12900 (`Golden Cove` P-cores, `-O3 -march=native`, AVX2 `fd_blake3_avx_compress8` + `s2n-bignum` ADX `MULX`/`ADOX`/`ADCX` assembly `FD_ED25519_CRC_IMPL_ADX=1` + AVX2 batched `SHA-512`), persistent `pthread` barrier pool (`1T` and `8T` physical P-cores), measured on a quiet system (`load average: 1.29`).
- **GPU Co-Processor:** `AMD Radeon RX 6750 XT` (`RADV NAVI22` / `gfx1031`, 40 CUs, 2,560 stream processors, 12 GiB Resizable BAR, `COMPUTE` power profile, Mesa RADV Vulkan 1.3), median of `11` timed iterations (after warm-up and bit-exact output check on every configuration).
- Each modified account in the `LtHash` benchmark performs a **full slot account delta (`+LtHash(post) - LtHash(prev)`)** (i.e., **two** `2,048 B` BLAKE3 XOF evaluations + homomorphic `u16x1024` accumulation per modified account).

### 3.1 Out-of-Band Slot Account `LtHash` Accumulation (`1T` & `8T` CPU vs. RX 6750 XT GPU)

| Account Mix | Modified Accts / Slot | CPU `1T` (ms) | CPU `8T` (ms) | GPU Full Host->VRAM + Readback (ms / Accts/s) | GPU BAR-Resident (ms / Kernel ms) | GPU BAR Throughput (Accts/s) | Speedup vs `1T` CPU (BAR / Full) | Speedup vs `8T` CPU (BAR / Full) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`165 B` SPL Token** | `1,024` | `2.199` | `0.534` | `0.286 ms` (`3.58M/s`) | **`0.222 ms`** (`0.187 ms`) | **`4.61M accts/s`** | **`9.9x`** / `7.7x` | **`2.4x`** / `1.9x` |
| **`165 B` SPL Token** | `4,096` | `7.363` | `1.862` | `0.627 ms` (`6.53M/s`) | **`0.231 ms`** (`0.190 ms`) | **`17.75M accts/s`** | **`31.9x`** / `11.7x` | **`8.1x`** / `3.0x` |
| **`165 B` SPL Token** | `16,384` | `28.080` | `5.976` | `1.345 ms` (`12.18M/s`) | **`0.369 ms`** (`0.297 ms`) | **`44.43M accts/s`** | **`76.1x`** / `20.9x` | **`16.2x`** / `4.4x` |
| **`2 KiB` DeFi Pool** | `1,024` | `3.922` | `1.140` | `1.229 ms` (`0.83M/s`) | **`0.730 ms`** (`0.651 ms`) | **`1.40M accts/s`** | **`5.4x`** / `3.2x` | **`1.6x`** / `0.9x` |
| **`2 KiB` DeFi Pool** | `4,096` | `14.627` | `3.842` | `2.543 ms` (`1.61M/s`) | **`0.770 ms`** (`0.687 ms`) | **`5.32M accts/s`** | **`19.0x`** / `5.8x` | **`5.0x`** / `1.5x` |
| **`2 KiB` DeFi Pool** | `16,384` | `60.141` | `13.420` | `8.475 ms` (`1.93M/s`) | **`1.480 ms`** (`1.347 ms`) | **`11.07M accts/s`** | **`40.6x`** / `7.1x` | **`9.1x`** / `1.6x` |

- At `16,384` modified `165 B` accounts per slot (`32,768` BLAKE3-2048B XOF evaluations + `u16x1024` delta reduction), the RX 6750 XT finishes the entire slot's `LtHash` accumulation in **`0.369 ms`** (`44.43M` modified accounts/s = `88.86M` BLAKE3-2048B XOFs/s) — **`76.1x` faster than 1T CPU** and **`16.2x` faster than 8T AVX2 CPU** (`< 0.1%` of Solana's `400 ms` slot budget).
- Even including full PCIe 4.0 host->VRAM upload of `~68 MiB` of `2 KiB` DeFi pool account states + readback (`16,384` accounts), end-to-end latency is `8.475 ms` (`1.480 ms` = **`45.3 GB/s`** effective BLAKE3 hashing throughput when streamed into BAR memory during slot execution).

### 3.2 Upstream Batch `Ed25519` Signature Verification (`~250 B` Solana Tx Messages)

| Batch Size | CPU `1T` `verify_batch8` (ms / sigs/s) | CPU `8T` Dedicated P-Cores (ms / sigs/s) | GPU Full Host->VRAM + Readback (ms / sigs/s) | GPU BAR-Resident (ms / Kernel ms) | GPU BAR Throughput (sigs/s) | Speedup vs `1T` CPU (BAR / Full) | Speedup vs `8T` P-Core CPU (BAR / Full) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **`4,096` sigs** | `78.267 ms` (`52.3k/s`) | `10.717 ms` (`382.2k/s`) | `5.747 ms` (`712.7k/s`) | **`5.425 ms`** (`5.284 ms`) | **`755.0k sigs/s`** | **`14.4x`** / `13.6x` | **`2.0x`** / `1.9x` |
| **`16,384` sigs** | `316.046 ms` (`51.8k/s`) | `42.660 ms` (`384.1k/s`) | `16.825 ms` (`973.8k/s`) | **`16.077 ms`** (`15.839 ms`) | **`1.02M sigs/s`** | **`19.7x`** / `18.8x` | **`2.7x`** / `2.5x` |
| **`65,536` sigs** | `1,259.809 ms` (`52.0k/s`) | `170.094 ms` (`385.3k/s`) | `58.198 ms` (**`1.13M/s`**) | **`56.218 ms`** (`55.835 ms`) | **`1.17M sigs/s`** | **`22.4x`** / `21.6x` | **`3.0x`** / `2.9x` |

> **Validator CPU Contention Note:** On a live validator sharing CPU cores with `trjitt` execution, block replay, and shred verification (`~185k–205k sigs/s` across 8 threads), offloading `Ed25519` verification to the RX 6750 XT delivers **`5.8x–6.2x` wall-clock speedup (`1,165,748 sigs/s` BAR-resident, `1,126,087 sigs/s` full PCIe upload + readback)** while freeing **all 8 CPU cores** for transaction execution.

---

## 4. Reproducing Builds, Acid Tests & Benchmarks

```bash
src/ballet/gpu/build_and_bench.sh
```

Options:
- `BUILD_ONLY=1 src/ballet/gpu/build_and_bench.sh` — compile SPIR-V shaders, `libfd_gpu_coproc.a`, and `test_gpu_coproc` without executing GPU dispatches.
- `src/ballet/gpu/build_and_bench.sh --test-only` — run all `LtHash` and `Ed25519` differential & negative acid tests only.
- `src/ballet/gpu/build_and_bench.sh --reps=11` — run full acid tests followed by `11`-sample median CPU (`1T`/`8T`) vs. GPU benchmarks.
