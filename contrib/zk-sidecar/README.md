# Emberdancer Zero-Stall ZK Witness Sidecar (`fd_zk_sidecar`)

`src/flamenco/runtime/fd_zk_sidecar.{h,c}` exports compact, consensus-verified slot witness
packets from live Emberdancer execution into the persistent warm `slot-receipt stream` prover
and Partial-Execution ZK (`SPL Token` / `Token-2022`) conservation engine without stalling the
validator replay path.

## Architecture

1. **Zero overhead when disabled**: When `EMBERDANCER_ZK_SIDECAR_DIR` is unset, `fd_zk_sidecar_active`
   short-circuits on a single static flag.
2. **O(1) First-Touch Pre-Image Telescoping**: When `EMBERDANCER_ZK_SIDECAR_DIR=<dir>` is set,
   `fd_zk_sidecar_record_pre` snapshots only the initial pre-slot state `prev_0` of each touched
   account across transactions, sysvar freezes, epoch rewards, and Alpenglow footer vote updates.
   Multiple intra-slot mutations of hot DeFi accounts telescope to one `(prev_0, post_final)` pair,
   and `A -> B -> A` net-zero writes are elided at slot finalization.
3. **Asynchronous SPSC Ring & Atomic Publication**: `fd_zk_sidecar_slot_finalize` packages the
   finalized slot header, account deltas, and `SVMWIRE1` signed transactions into a pre-allocated
   8-slot ring buffer and wakes a detached background writer thread. The background thread sorts
   account deltas by 32-byte address (`BankOpen` order), verifies both `SBNK` v2 `SHA-256` /
   `LtHash` equations, and atomically publishes (`tmp -> rename`):
   - `block-<slot>.bank`: `SBNK` v2 binary bank change table consumed directly by
     `solana-consensus-emit <out> replay block-<slot>.bank`,
   - `block-<slot>.wire`: `SVMWIRE1` raw signed block transactions,
   - `block-<slot>.zkwit`: 208-byte `EMBDZK01` ready manifest recording hashes, `SPL Token` and
     `Token-2022` delta counts, and consensus handoff time `handoff_ns` (published last as the
     atomic completion marker).

## Usage

```bash
python3 contrib/zk-sidecar/replay_zk_sidecar.py \
  --so build/native/gcc/lib/libfd_exec_sol_compat.so \
  --cap-dir /path/to/chain2-482658242 \
  --shreds-dir /path/to/shreds \
  --out-dir /path/to/zk-sidecar-out \
  --start-slot 482658242 \
  --slot-count 10
```
