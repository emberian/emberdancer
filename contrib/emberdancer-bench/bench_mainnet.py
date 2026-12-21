#!/usr/bin/env python3
"""Drive libfd_exec_sol_compat.so on real Solana mainnet solcap blocks and chains.

Verifies all 17 Alpenglow consensus footer bank hashes and byte-exact BlockEffects
SHA-256 digests against evidence.tsv, with optional perf_event FIFO gating over
warm steady-state repetitions.
"""

import ctypes as c
import hashlib
import os
from pathlib import Path
import resource
from struct import pack, unpack_from
import sys
import time


def load_evidence(tsv_path: Path) -> dict[int, dict[str, str | int]]:
    table: dict[int, dict[str, str | int]] = {}
    lines = tsv_path.read_text().strip().splitlines()
    for line in lines[1:]:
        slot_s, tx_s, ok_s, cu_s, cpi_s, bank_hash, effects_sha = line.split("\t")
        table[int(slot_s)] = {
            "tx": int(tx_s),
            "ok": int(ok_s),
            "cu": int(cu_s),
            "cpi": int(cpi_s),
            "footer_bank_hash": bank_hash,
            "block_effects_sha256": effects_sha,
        }
    return table


def unpack_footer(shreds_path: Path, side: bytes, slot: int) -> bytes:
    shreds = shreds_path.read_bytes()
    data = bytearray()
    pos = 0
    version = None
    index = 0
    while pos < len(shreds):
        (n,) = unpack_from("<H", shreds, pos)
        s = shreds[pos + 2 : pos + 2 + n]
        pos += n + 2
        if not (n == len(s) == 1203 and (s[64] >> 4) in (9, 11)):
            raise RuntimeError(f"invalid shred header at slot {slot}")
        sl, i, ver = unpack_from("<QIH", s, 65)
        if not (sl == slot and i == index and version in (None, ver)):
            raise RuntimeError(f"shred sequence mismatch at slot {slot}")
        version = ver
        index += 1
        (size,) = unpack_from("<H", s, 86)
        if not (88 <= size <= n):
            raise RuntimeError(f"invalid shred payload size {size}")
        data.extend(s[88:size])

    at = data.rfind(side[16:48]) - 14
    if not (at >= 0 and data[at : at + 11] == bytes(8) + bytes([1, 0, 0])):
        raise RuntimeError(f"Alpenglow footer marker not found in shreds for slot {slot}")
    n = 13 + unpack_from("<H", data, at + 11)[0]
    marker = data[at : at + n]
    if not (len(marker) == n and marker[13] == 1):
        raise RuntimeError(f"malformed footer marker for slot {slot}")
    pos = 49
    for size in (2048, 8):
        pos += 1 + side[pos] * size
    if not (side[pos] == 1 and side[pos + 1 : pos + 9] == marker[46:54]):
        raise RuntimeError(f"sidecar marker mismatch for slot {slot}")
    pos += 9
    for _ in range(2):
        present = side[pos]
        pos += 1
        if present:
            pos += 12 + 2 * unpack_from("<I", side, pos + 8)[0]
    (count,) = unpack_from("<I", side, pos)
    pos += 4
    if len(side) != pos + 121 * count:
        raise RuntimeError(f"validator key table size mismatch for slot {slot}")
    return pack("<HHI", version, n, count) + marker + side[pos:]


def perf_ctl(command: bytes) -> None:
    ctl = os.environ.get("PERF_FIFO")
    if not ctl:
        return
    with open(ctl, "wb", buffering=0) as f:
        f.write(command + b"\n")
        with open(ctl + ".ack", "rb", buffering=0) as ack:
            reply = ack.readline().strip(b"\x00\n")
            if reply != b"ack":
                raise RuntimeError(f"unexpected perf FIFO ack: {reply!r}")


def main() -> None:
    if len(sys.argv) != 6:
        raise SystemExit(
            "usage: bench_mainnet.py <libfd_exec_sol_compat.so> <start_slot> <slot_count> <repeats> <effects_dir>"
        )

    lib_path, start_s, count_s, repeats_s, out_s = sys.argv[1:]
    start_slot = int(start_s)
    slot_count = int(count_s)
    repeats = int(repeats_s)
    if slot_count > 1 and repeats != 1:
        raise ValueError("multi-slot chain state advances once per slot (repeats must be 1)")

    evidence = load_evidence(Path(__file__).resolve().parent / "evidence.tsv")

    os.environ["EMBERDANCER_SOLCAP_REPLAY"] = "1"
    if slot_count > 1:
        os.environ["SOLCAP_CHAIN"] = "1"
    else:
        os.environ.pop("SOLCAP_CHAIN", None)

    if "SOLCAP_DIR" not in os.environ:
        raise RuntimeError("SOLCAP_DIR must point to the solcap capture directory")
    root = Path(os.environ["SOLCAP_DIR"])
    out_dir = Path(out_s)
    out_dir.mkdir(parents=True, exist_ok=True)

    fd = c.CDLL(lib_path)
    fd.sol_compat_init(3)
    buf = c.create_string_buffer(32 << 20)

    # Optional pre-warm wait if caller requested async background compilation settle between slots
    settle_ms = int(os.environ.get("EMBERDANCER_WARM_WAIT_MS", "0"))

    for slot in range(start_slot, start_slot + slot_count):
        ev = evidence.get(slot)
        if ev is None:
            raise RuntimeError(f"slot {slot} missing from evidence.tsv")

        p = root / f"block-{slot}"
        data = p.with_suffix(".blockctx").read_bytes()
        footer = p.with_suffix(".footer").read_bytes()
        if not (footer[:8] == b"SOLCAP01" and int.from_bytes(footer[8:16], "little") == slot):
            raise RuntimeError(f"bad footer header for slot {slot}")
        if footer[16:48].hex() != ev["footer_bank_hash"]:
            raise RuntimeError(f"capture footer bank hash mismatch for slot {slot}")

        marker = unpack_footer(root.parent / "blocks" / f"shreds-{slot}.bin", footer, slot)
        marker_fd = os.memfd_create("footer")
        written = os.write(marker_fd, marker)
        if written != len(marker):
            raise RuntimeError("short write to memfd")
        os.environ["SOLCAP_FOOTER"] = f"/proc/self/fd/{marker_fd}"

        for rep in range(repeats):
            if rep == 1 and settle_ms > 0:
                time.sleep(settle_ms / 1000.0)
            size = c.c_ulong(len(buf))
            if rep == 1:
                perf_ctl(b"enable")
            t0 = time.monotonic_ns()
            ok = fd.sol_compat_block_execute_v1(
                buf, c.byref(size), data, c.c_ulong(len(data))
            )
            ms = (time.monotonic_ns() - t0) / 1e6
            if rep == repeats - 1 and repeats > 1:
                perf_ctl(b"disable")
            if not ok:
                raise RuntimeError(f"sol_compat_block_execute_v1 returned 0 for slot {slot}")

            effects = buf[: size.value]
            effects_sha = hashlib.sha256(effects).hexdigest()
            if effects_sha != ev["block_effects_sha256"]:
                raise RuntimeError(
                    f"BlockEffects SHA-256 mismatch at slot {slot} rep {rep}: "
                    f"got {effects_sha}, expected {ev['block_effects_sha256']}"
                )

            ref_path = out_dir / f"{slot}.pb"
            if ref_path.exists():
                if ref_path.read_bytes() != effects:
                    raise RuntimeError(f"BlockEffects byte mismatch against saved {ref_path}")
            else:
                ref_path.write_bytes(effects)

            failed = effects[0] == 8
            idx = 1
            if not failed:
                if effects[0] != 16:
                    raise RuntimeError(f"unexpected protobuf tag {effects[0]} in BlockEffects")
                while effects[idx] >= 128:
                    idx += 1
                idx += 1
            footer_match = (not failed) and (effects[idx : idx + 34] == bytes([26, 32]) + footer[16:48])
            if not footer_match:
                raise RuntimeError(f"Alpenglow consensus footer bank hash mismatch at slot {slot}")

            rss_kib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            print(
                slot,
                rep,
                round(ms, 3),
                len(effects),
                "error",
                failed,
                "footer",
                footer_match,
                "sha256_ok",
                True,
                "KiB",
                rss_kib,
                flush=True,
            )

        os.close(marker_fd)
        del data

    fd.sol_compat_fini()


if __name__ == "__main__":
    main()
