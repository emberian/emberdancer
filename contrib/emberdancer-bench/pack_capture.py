#!/usr/bin/env python3
"""Packs a captured chain of mainnet blocks for test_replay_multitile.

usage: pack_capture.py CAP_DIR SHREDS_DIR FIRST_SLOT SLOT_CNT OUT_DIR

CAP_DIR holds block-SLOT.blockctx (protobuf BlockContext) and
block-SLOT.footer (validator key table), SHREDS_DIR shreds-SLOT.bin
(length-prefixed data shreds).  A block context lists the accounts the
block uses that no earlier context listed, as they were before it, so
the union over the span is the part of the state at the parent of
FIRST_SLOT that the span needs.  OUT_DIR gets

  bank.pb     the BlockBank message of the first block
  bls.bin     121 byte validator records (vote key at 0, BLS key at 72)
  accts.bin   accounts: key, owner, u64 lamports, u64 executable,
              u64 data length, data
  index.bin   per block: u64 slot, u64 end offset in accts.bin,
              u64 transaction count, 32 bytes block id (zero if unknown),
              32 bytes id of the parent block, u64 parent slot
  shreds-SLOT.bin
"""
import shutil
import sys
from pathlib import Path
from struct import pack, unpack_from


def varint(b, p):
    r = s = 0
    while True:
        c = b[p]
        p += 1
        r |= (c & 127) << s
        s += 7
        if c < 128:
            return r, p


def fields(b, p, e):
    while p < e:
        t, p = varint(b, p)
        w = t & 7
        if w == 0:
            v, p = varint(b, p)
            yield t >> 3, v, 0
        elif w == 2:
            n, p = varint(b, p)
            yield t >> 3, p, p + n
            p += n
        elif w == 1:
            yield t >> 3, unpack_from("<Q", b, p)[0], 0
            p += 8
        elif w == 5:
            yield t >> 3, unpack_from("<I", b, p)[0], 0
            p += 4
        else:
            raise ValueError(f"wire type {w}")


def payload(shreds):
    out, pos = bytearray(), 0
    while pos < len(shreds):
        (n,) = unpack_from("<H", shreds, pos)
        s = shreds[pos + 2 : pos + 2 + n]
        pos += n + 2
        (size,) = unpack_from("<H", s, 86)
        out += s[88:size]
    return bytes(out)


def parent_of(data, slot):
    """Parent slot and block id named by the block header marker."""
    # u64 0 (no entries), u16 version 1, u8 variant, u16 length, u8 version, u64 slot, id
    if data[:10] != bytes(8) + b"\x01\x00":
        raise ValueError(f"slot {slot} does not start with a block marker: {data[:16].hex()}")
    (parent_slot,) = unpack_from("<Q", data, 14)
    return parent_slot, data[22:54]


def key_table(side):
    pos = 49
    for size in (2048, 8):
        pos += 1 + side[pos] * size
    pos += 9
    for _ in range(2):
        present = side[pos]
        pos += 1
        if present:
            pos += 12 + 2 * unpack_from("<I", side, pos + 8)[0]
    (count,) = unpack_from("<I", side, pos)
    pos += 4
    assert len(side) == pos + 121 * count
    return side[pos:]


def main():
    cap, shreds, first, cnt, out = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), Path(sys.argv[5])
    out.mkdir(parents=True, exist_ok=True)
    seen, rows, end = set(), [], 0
    with open(out / "accts.bin", "wb") as fa:
        for slot in range(first, first + cnt):
            b = (cap / f"block-{slot}.blockctx").read_bytes()
            txns = 0
            for f, p, e in fields(b, 0, len(b)):
                if f == 1:
                    txns += 1
                elif f == 6 and slot == first:
                    (out / "bank.pb").write_bytes(b[p:e])
                elif f == 2:
                    addr = owner = None
                    data = b""
                    lamports = executable = 0
                    for g, q, r in fields(b, p, e):
                        if g == 1:
                            addr = b[q:r]
                        elif g == 2:
                            lamports = q
                        elif g == 9:
                            data = memoryview(b)[q:r]
                        elif g == 4:
                            executable = q
                        elif g == 6:
                            owner = b[q:r]
                    if addr in seen:
                        continue
                    seen.add(addr)
                    fa.write(addr + owner + pack("<QQQ", lamports, executable, len(data)))
                    fa.write(data)
                    end += 88 + len(data)
            raw = (shreds / f"shreds-{slot}.bin").read_bytes()
            shutil.copyfile(shreds / f"shreds-{slot}.bin", out / f"shreds-{slot}.bin")
            pslot, pid = parent_of(payload(raw), slot)
            if rows and rows[-1][0] == pslot:
                rows[-1][3] = pid
            rows.append([slot, end, txns, bytes(32), pid, pslot])
            print(slot, len(seen), end, txns, pslot, flush=True)
    (out / "bls.bin").write_bytes(key_table((cap / f"block-{first}.footer").read_bytes()))
    nxt = shreds / f"shreds-{first + cnt}.bin"
    if nxt.is_file():
        pslot, pid = parent_of(payload(nxt.read_bytes()), first + cnt)
        if rows[-1][0] == pslot:
            rows[-1][3] = pid
    (out / "index.bin").write_bytes(b"".join(pack("<QQQ", *r[:3]) + r[3] + r[4] + pack("<Q", r[5]) for r in rows))


if __name__ == "__main__":
    main()
