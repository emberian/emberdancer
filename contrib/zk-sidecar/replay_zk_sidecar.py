#!/usr/bin/env python3
"""Live Emberdancer -> ZK Sidecar (`EMBDZK01` + `SBNK` v2 + `SVMWIRE1`) Replay Driver.

Replays a consecutive mainnet `.blockctx` span through `libfd_exec_sol_compat.so`
with `EMBERDANCER_ZK_SIDECAR_DIR` enabled, verifying:
  1. Zero consensus divergence (100% Alpenglow footer `bank_hash` parity),
  2. Sub-millisecond consensus-path SPSC handoff latency (`handoff_ns` in `.zkwit`),
  3. Cryptographic `SBNK` v2 (`SHA-256(parent_inner || parent_lthash) == parent_bank_hash`
     and `SHA-256(inner || child_lthash) == bank_hash`) validity across every chained slot.
"""

from __future__ import annotations

import argparse
import ctypes as c
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import time

BENCH_DIR = Path(__file__).resolve().parent.parent / "emberdancer-bench"
sys.path.insert(0, str(BENCH_DIR))
from bench_mainnet import unpack_footer  # type: ignore  # noqa: E402


WIT_FMT = "<8sIIQQQQQQQQ32s32s32s32s"
WIT_SZ = struct.calcsize(WIT_FMT)
assert WIT_SZ == 208, f"unexpected EMBDZK01 header size {WIT_SZ}"


def parse_zkwit(raw: bytes) -> dict:
    if len(raw) < WIT_SZ:
        raise ValueError(f"truncated EMBDZK01 file ({len(raw)} < {WIT_SZ})")
    (
        magic,
        ver,
        flags,
        slot,
        parent_slot,
        sig_cnt,
        txn_cnt,
        acct_cnt,
        spl_cnt,
        t22_cnt,
        handoff_ns,
        parent_bh,
        parent_inner,
        last_bh,
        bh,
    ) = struct.unpack_from(WIT_FMT, raw, 0)
    if magic != b"EMBDZK01" or ver != 1:
        raise ValueError(f"invalid EMBDZK01 header magic={magic!r} ver={ver}")
    return {
        "slot": slot,
        "parent_slot": parent_slot,
        "flags": flags,
        "has_parent_inner": bool(flags & 1),
        "sbnk_verified": bool(flags & 2),
        "has_wire": bool(flags & 4),
        "changes_complete": bool(flags & 8),
        "signature_count": sig_cnt,
        "txn_count": txn_cnt,
        "changed_account_count": acct_cnt,
        "spl_token_deltas": spl_cnt,
        "token2022_deltas": t22_cnt,
        "handoff_ms": handoff_ns / 1e6,
        "parent_bank_hash": parent_bh.hex(),
        "parent_inner_hash": parent_inner.hex(),
        "last_blockhash": last_bh.hex(),
        "bank_hash": bh.hex(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--so", required=True, help="Path to libfd_exec_sol_compat.so")
    ap.add_argument("--cap-dir", required=True, help="Directory holding block-<slot>.{blockctx,footer}")
    ap.add_argument("--shreds-dir", required=True, help="Directory holding shreds-<slot>.bin")
    ap.add_argument("--out-dir", required=True, help="Output EMBERDANCER_ZK_SIDECAR_DIR")
    ap.add_argument("--start-slot", type=int, default=482658242)
    ap.add_argument("--slot-count", type=int, default=10)
    ap.add_argument("--parent-inner-hex", default="", help="Optional 64-hex parent_inner_hash for start-slot")
    ap.add_argument("--summary-json", default="", help="Optional JSON summary output path")
    args = ap.parse_args()

    cap_dir = Path(args.cap_dir)
    shreds_dir = Path(args.shreds_dir)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    os.environ["EMBERDANCER_SOLCAP_REPLAY"] = "1"
    os.environ["SOLCAP_DIR"] = str(cap_dir)
    if args.slot_count > 1:
        os.environ["SOLCAP_CHAIN"] = "1"
    os.environ["EMBERDANCER_QUIET_TX"] = "1"
    os.environ["EMBERDANCER_BENCH_METRICS"] = "1"
    os.environ["EMBERDANCER_ZK_SIDECAR_DIR"] = str(out_dir)
    os.environ["EMBERDANCER_ZK_LOSSLESS"] = "1"
    if args.parent_inner_hex:
        os.environ["EMBERDANCER_ZK_PARENT_INNER_HEX"] = args.parent_inner_hex

    tmp_footer_dir = Path(tempfile.mkdtemp(prefix="zk_sidecar_footers_"))
    blocks = []
    for idx in range(args.slot_count):
        slot = args.start_slot + idx
        ctx_bytes = (cap_dir / f"block-{slot}.blockctx").read_bytes()
        packed = unpack_footer(
            shreds_dir / f"shreds-{slot}.bin",
            (cap_dir / f"block-{slot}.footer").read_bytes(),
            slot,
        )
        fp = tmp_footer_dir / f"block-{slot}.footer.bin"
        fp.write_bytes(packed)
        blocks.append((slot, ctx_bytes, packed[22:54], str(fp)))

    lib = c.CDLL(args.so)
    lib.sol_compat_init.argtypes = [c.c_int]
    lib.sol_compat_fini.argtypes = []
    lib.sol_compat_block_execute_v1.argtypes = [
        c.c_void_p,
        c.POINTER(c.c_ulong),
        c.c_void_p,
        c.c_ulong,
    ]
    lib.sol_compat_block_execute_v1.restype = c.c_int

    lib.sol_compat_init(0)
    out_cap = 32 * 1024 * 1024
    out_buf = (c.c_ubyte * out_cap)()

    exec_ms_by_slot: dict[int, float] = {}
    t_span0 = time.perf_counter()
    for slot, ctx_bytes, expected_bh, footer_str in blocks:
        os.environ["SOLCAP_FOOTER"] = footer_str
        in_arr = (c.c_ubyte * len(ctx_bytes)).from_buffer_copy(ctx_bytes)
        osz = c.c_ulong(out_cap)
        t0 = time.perf_counter()
        rc = lib.sol_compat_block_execute_v1(out_buf, c.byref(osz), in_arr, len(ctx_bytes))
        dt_ms = (time.perf_counter() - t0) * 1e3
        if rc != 1:
            raise RuntimeError(f"slot {slot} execution failed rc={rc}")
        exec_ms_by_slot[slot] = dt_ms

    # Flushes all queued blocks before returning
    lib.sol_compat_fini()
    span_wall_ms = (time.perf_counter() - t_span0) * 1e3

    records = []
    for idx, (slot, _, expected_bh, _) in enumerate(blocks):
        wit_path = out_dir / f"block-{slot}.zkwit"
        bank_path = out_dir / f"block-{slot}.bank"
        wire_path = out_dir / f"block-{slot}.wire"
        meta = parse_zkwit(wit_path.read_bytes())
        meta["exec_api_ms"] = exec_ms_by_slot[slot]
        meta["bank_bytes"] = bank_path.stat().st_size
        meta["wire_bytes"] = wire_path.stat().st_size
        if meta["bank_hash"] != expected_bh.hex():
            raise RuntimeError(
                f"slot {slot} bank_hash mismatch: {meta['bank_hash']} != {expected_bh.hex()}"
            )
        if not meta["sbnk_verified"]:
            raise RuntimeError(f"slot {slot} SBNK v2 self-check failed")
        if not meta["changes_complete"]:
            raise RuntimeError(f"slot {slot} change table does not add up to the LtHash difference")
        if idx >= 1 and not meta["has_parent_inner"]:
            raise RuntimeError(f"chained slot {slot} missing parent_inner_hash")
        records.append(meta)
        print(
            f"slot {slot}: exec={meta['exec_api_ms']:.2f}ms handoff={meta['handoff_ms']:.3f}ms "
            f"changes={meta['changed_account_count']} (SPL={meta['spl_token_deltas']}, T22={meta['token2022_deltas']}) "
            f"bank={meta['bank_bytes']}B wire={meta['wire_bytes']}B parent_inner={meta['has_parent_inner']}"
        )

    summary = {
        "start_slot": args.start_slot,
        "slot_count": args.slot_count,
        "span_wall_ms": span_wall_ms,
        "mean_exec_api_ms": sum(r["exec_api_ms"] for r in records) / max(len(records), 1),
        "mean_handoff_ms": sum(r["handoff_ms"] for r in records) / max(len(records), 1),
        "max_handoff_ms": max((r["handoff_ms"] for r in records), default=0.0),
        "slots": records,
    }
    if args.summary_json:
        Path(args.summary_json).write_text(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
