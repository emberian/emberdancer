# Execution witnesses and bank sidecars

Set `EMBERDANCER_ZK_EXECWIT_DIR` before constructing a replay topology or
starting the block harness. The directory must be writable by the validator
user. Replay and execrp use the shared `zk_execwit` object. The supervisor
runs the exporter in a separate process. In backtest and the block harness
the exporter runs in the host process.

Read a block after its `.zkwit` manifest appears. The native writer produces
the same `.bank`, `.wire` and manifest described below and a fourth file,
`.execwit`. It takes precedence over `EMBERDANCER_ZK_SIDECAR_DIR`.
The [EXECWIT1 header](../../src/flamenco/runtime/fd_zk_execwit.h) defines
the little-endian offsets. Process block preparation rows, transactions
in ledger order, then footer rows. A zero version marks an image outside
WaveState. Compare the state itself when crossing that boundary. The
last eight bytes are a file checksum.

The exporter releases each cache-line pin after copying its state into
the block image. A bounded queue puts backpressure on producers if the
writer falls behind. Exhausting fallback storage invalidates that block.
The manifest requires a complete chain of transactions, matching bank hash
and exact parent-to-child account LtHash delta. The first parent inner
hash is optional. Set `EMBERDANCER_ZK_PARENT_INNER_HEX` to supply it.

Set `EMBERDANCER_ZK_EXECWIT_CPI=1` to include observed CPI returns. A
summary covers a call through the CPI dispatcher. A path that completes
without that dispatcher may have no summary. The exporter records no VM
basic blocks. A local leader bank is outside the replay stream.

## Checking a capture

Build the two tests with the same compiler. The standalone test exercises
two successive writes by a v3 program. Pass `--spl` for TransferChecked with
the deployed v0 SPL Token program. Pass `--counter` with a v3 crossing-counter
ELF to exercise the holder signature and increments by 7 and 8. Use an empty output directory for a
replay so the file count belongs to this run.

```bash
make -j8 test_zk_execwit test_replay_multitile
unit="$(make --silent objdir)/unit-test"
"$unit/test_zk_execwit" --spl "$SPL_TOKEN_SO"
export EMBERDANCER_ZK_EXECWIT_DIR="$OUT"
export EMBERDANCER_JIT_SCRATCH_CHECK=1
"$unit/test_replay_multitile" --pack "$PACK" --slots 200 --verify \
  --vm-mode tiered --paths 2 --jit-lib "$JIT" --threads \
  --shmem-path "$SHMEM" --work-dir "$WORK"
"$unit/test_zk_execwit" --replay "$OUT" --slots 200
```

The replay test checks the wire bytes against the input shreds after
the measured interval. The standalone reader recomputes LtHash across
every transition and exercises corrupted and truncated inputs.

On a fresh scratch directory, `test_zk_execwit --replay "$OUT" --slots 200 --consume`
follows completed manifests until its producer closes stdin. It removes
the checked manifest, bank and execution files, leaving the wire file
for the replay test. Use this only for disposable output.

## Legacy block journal

The block harness also supports a journal-only export for the
`slot-receipt stream` prover.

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
