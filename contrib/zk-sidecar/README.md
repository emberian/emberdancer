# Emberdancer Zero-Stall ZK Witness Sidecar (`fd_zk_sidecar`)

`src/flamenco/runtime/fd_zk_sidecar.{h,c}` exports compact, consensus-verified slot witness
packets from blocks that the block harness replays into the persistent warm `slot-receipt stream`
prover and Partial-Execution ZK (`SPL Token` / `Token-2022`) conservation engine. A running
validator does not feed it: its tiles do not join the journal (see 1. below). In the harness the
export does not wait on the prover.

## Architecture

1. **Recording.** When `EMBERDANCER_ZK_SIDECAR_DIR=<dir>` is set, the state of each account before its
   first write in a slot is recorded in a journal in shared memory (`src/flamenco/runtime/fd_fork_journal.h`).
   Recording is lock free, works from any number of threads and processes, and keeps competing blocks
   apart, including two blocks for the same slot. Processes that are not forked from the one with the
   variable set join with `fd_zk_sidecar_journal_attach`; the validator's topology does not do this yet.
2. **Packaging.** `fd_zk_sidecar_slot_finalize` pairs the recorded states with the final ones, drops
   accounts that ended up unchanged, and queues the result for a writer thread. A block whose prior
   states did not all fit is dropped and counted, never exported incomplete.
3. **Export.** The writer thread sorts by address (`BankOpen` order), checks the packet, and publishes
   (`tmp -> rename`):
   - `<name>.bank`: `SBNK` v2 change table, consumed by `solana-consensus-emit <out> replay <name>.bank`,
   - `<name>.wire`: `SVMWIRE1` raw signed block transactions,
   - `<name>.zkwit`: 208-byte `EMBDZK01` manifest, published last as the completion marker.

`<name>` is `block-<slot>`. If the directory already has a different block for that slot, it is
`block-<slot>-<first 8 bytes of the bank hash>`.

Bits of `flags` in the manifest:

| Bit | Meaning |
|---:|---|
| 0 | `parent_inner_hash` is known |
| 1 | both bank hash equations hold |
| 2 | a `.wire` file was written |
| 3 | the changes add up to the difference of the two LtHashes, so no write is missing |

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
