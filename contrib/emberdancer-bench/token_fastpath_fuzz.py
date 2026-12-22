#!/usr/bin/env python3
"""Checks the native token instruction paths against the real token programs.

Takes the deployed SPL Token and Token-2022 images and every Token-2022
mint out of a captured chain, builds random transfers and account
creations, syncs and closes around the guards of
conveyor_try_token_fastpath_core and conveyor_try_token_lifecycle
(fd_exec_conveyor.c), and runs each
one with EMBERDANCER_VERIFY_TOKEN_FASTPATH=1: the library then executes
every transfer the native path accepts a second time in the VM and
aborts unless result, compute units and accounts agree.

  token_fastpath_fuzz.py --cap-dir DIR --so LIB --seed 1 --cases 20000

Fails if any class of transfer the native path is meant to cover was
never accepted by it.
"""
from __future__ import annotations

import argparse
import collections
import ctypes
import hashlib
import mmap
import os
import random
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from defi_gauntlet import PAMM, SYSTEM, TOKEN, TOKEN22, WSOL, Account, Capture, b58dec, encode_account, fields, pb_bytes, pb_uint  # noqa: E402

SYSVARS = [b58dec(s) for s in ("SysvarC1ock11111111111111111111111111111111", "SysvarEpochSchedu1e111111111111111111111111",
                               "SysvarRent111111111111111111111111111111111")]


def token_acct(mint, owner, amount, ext=b"", native=None, delegate=None, delegated=0, state=1, close=None):
    opt = lambda v, n: (1).to_bytes(4, "little") + v if v is not None else bytes(4 + n)
    d = mint + owner + amount.to_bytes(8, "little") + opt(delegate, 32) + bytes([state])
    d += opt(None if native is None else native.to_bytes(8, "little"), 8) + delegated.to_bytes(8, "little") + opt(close, 32)
    return d + (b"\x02" + ext if ext else b"")


def mint82(decimals, supply):
    return bytes(36) + supply.to_bytes(8, "little") + bytes([decimals, 1]) + bytes(36)


def ext_types(mint):
    out, p = [], 166
    while p + 4 <= len(mint):
        t, n = int.from_bytes(mint[p:p + 2], "little"), int.from_bytes(mint[p + 2:p + 4], "little")
        out.append(t)
        p += 4 + n
    return tuple(out)


class Harness:
    def __init__(self, cap, so):
        with open(cap.paths[0], "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as b:
            bank = next(v for f, v in fields(b, 0, len(b)) if f == 6)
            self.features = next(b[u[0]:u[1]] for f, u in fields(b, *bank) if f == 16)
        self.fixed = {}
        for prog in (TOKEN, TOKEN22):
            pd = cap.get(prog).data[4:36]
            self.fixed[prog] = b"".join(self.acct(k, cap.get(k)) for k in (prog, pd, *SYSVARS))
        self.lib = ctypes.CDLL(so)
        self.lib.sol_compat_init(5)
        self.fn = self.lib.sol_compat_instr_execute_v1
        self.fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p, ctypes.c_ulong]
        self.out = (ctypes.c_ubyte * (1 << 20))()

    @staticmethod
    def acct(key, a):
        return b"\x1a" + encode_account(key, a)[1:]  # same message as a block account, field 3 here

    def run(self, prog, accs, metas, data, cu):
        msg = pb_bytes(1, prog) + b"".join(self.acct(k, a) for k, a in accs) + self.fixed[prog]
        msg += b"".join(pb_bytes(4, pb_uint(1, i) + pb_uint(2, int(w)) + pb_uint(3, int(s))) for i, w, s in metas)
        msg += pb_bytes(5, data) + pb_uint(6, cu) + pb_bytes(10, self.features)
        n = ctypes.c_ulong(len(self.out))
        if self.fn(self.out, ctypes.byref(n), msg, len(msg)) != 1:
            sys.exit("harness rejected a case")
        res = left = 0
        raw = bytes(self.out[:n.value])
        for f, v in fields(raw, 0, len(raw)):
            if f == 1:
                res = v
            elif f == 4:
                left = v
        return res, cu - left


def make_lifecycle_case(rnd, mints):
    """One random instruction that is not a transfer"""
    chance = lambda p: rnd.random() < p
    key = lambda: rnd.randbytes(32)
    t22 = chance(0.5)
    prog = TOKEN22 if t22 else TOKEN
    lam = lambda: rnd.getrandbits(40) + 1
    if t22 and chance(0.85):
        mkey, mint = rnd.choice(mints)
    else:
        mkey, mint = key(), mint82(rnd.randrange(256), rnd.getrandbits(64))
        if not t22 and chance(0.4):
            mkey = WSOL
    if chance(0.03):
        mint = mint[:45] + b"\0" + mint[46:]
    exts = ext_types(mint) if len(mint) > 82 else ()
    imm = b"\x07\0\0\0"
    base = 170 if t22 and chance(0.7) else 165
    size_ok = chance(0.95)
    op = rnd.choice((9, 9, 17, 18, 18, 21, 22))
    data = bytes([op])
    if op == 21:
        data += rnd.choice((b"", b"\x07\0", b"\x07\0", b"\x08\0" if chance(0.1) else b""))
        accs, metas = [(mkey, Account(lam(), 0, prog, mint))], [(0, chance(0.3), chance(0.03))]
        kind = (exts if t22 else "")
    elif op == 22:
        d = bytes(base if size_ok else 182)
        if chance(0.05):
            d = d[:rnd.randrange(len(d))].ljust(len(d), b"\1")
        accs, metas = [(key(), Account(lam(), 0, prog, d))], [(0, chance(0.97), chance(0.3))]
        kind = ""
    elif op == 18:
        d = bytes(165) + (rnd.choice((b"\0", b"\0", b"\2")) + imm if base == 170 else b"")
        if chance(0.05):
            i = rnd.randrange(len(d))
            d = d[:i] + bytes([rnd.randrange(256)]) + d[i + 1:]
        accs = [(key(), Account(rnd.choice((2039280, 2074080, 2039279, 1000, 10**9 + rnd.getrandbits(30))), 0, prog, d)),
                (mkey, Account(lam(), 0, prog, mint))]
        metas = [(0, chance(0.97), chance(0.3)), (1, chance(0.3), chance(0.03))]
        data += key()
        kind = exts if t22 else "native" if mkey == WSOL else ""
    elif op == 17:
        rent, amt = rnd.choice((2039280, 754475)), rnd.getrandbits(40)
        d = token_acct(WSOL, key(), amt, native=rent if chance(0.95) else None, delegate=key() if chance(0.2) else None, state=rnd.choice((1, 1, 1, 1, 2, 0)))
        accs = [(key(), Account(max(1, rent + amt + rnd.choice((0, 0, rnd.getrandbits(40), -1, -rnd.getrandbits(20)))), 0, prog, d))]
        metas, kind = [(0, chance(0.97), chance(0.1))], ""
    else:
        nat = rnd.choice((2039280, 754475)) if chance(0.4) else None
        amt = rnd.getrandbits(40) if nat or chance(0.05) else 0
        own = key()
        ext = b"\x02" + imm if base == 170 else b""
        d = token_acct(mkey, own if chance(0.95) else key(), amt, imm if ext else b"", nat, key() if chance(0.2) else None, 0,
                       rnd.choice((1,) * 15 + (2, 0)), key() if chance(0.05) else None)
        alen = rnd.choice((0, 0, 0, 0, 1, 82, 165, 355, 1024))
        a = Account(lam(), 0, rnd.choice((SYSTEM, SYSTEM, SYSTEM, PAMM, TOKEN, TOKEN22)), rnd.randbytes(alen))
        me = (key(), Account((nat or 2039280) + amt + rnd.choice((0, 0, rnd.getrandbits(20))), 0, prog, d))
        if chance(0.6):
            accs, metas = [me, (own, a)], [(0, chance(0.97), chance(0.03)), (1, True, True), (1, True, True)]
        else:
            dlen = rnd.choice((0, 0, 0, 0, 0, 165, 82))
            accs = [me, (key(), Account(lam(), 0, SYSTEM, rnd.randbytes(dlen))), (own, a)]
            metas = [(0, chance(0.97), False), (1, chance(0.97), chance(0.1)), (2, chance(0.5), chance(0.97))]
        kind = ("native" if nat else "") + (" immutable" if ext else "") + (" to owner" if len(accs) == 2 else "")
    if chance(0.03):
        data += b"\0"
    return prog, accs, metas, data, 200_000 if chance(0.95) else rnd.randrange(3600), ("t22" if t22 else "spl", OPS[op], kind)


OPS = {9: "CloseAccount", 17: "SyncNative", 18: "InitializeAccount3", 21: "GetAccountDataSize", 22: "InitializeImmutableOwner"}


def make_case(rnd, mints):
    """One random transfer: (program, accounts, metas, data, units, class)"""
    def key():
        k = rnd.randbytes(32)
        return bytes(8) + k[8:] if rnd.random() < 0.1 else k

    chance = lambda p: rnd.random() < p
    t22 = chance(0.6)
    prog = TOKEN22 if t22 else TOKEN
    tag = 12 if t22 or chance(0.5) else 3
    auth, src, dst, dst_owner, delegate = (key() for _ in range(5))
    if chance(0.05):
        dst = src[:8] + dst[8:]
    if chance(0.05):
        delegate = auth[:8] + delegate[8:]
    if t22 and chance(0.85):
        mkey, mint = rnd.choice(mints)
    else:
        mkey, mint = key(), mint82(rnd.randrange(256), rnd.getrandbits(64))
    exts = ext_types(mint) if len(mint) > 82 else ()

    amount = rnd.choice((0, 1, 77, rnd.getrandbits(40), rnd.getrandbits(63), rnd.getrandbits(63)))
    have = min(2**64 - 1, amount + rnd.choice((0, 1, rnd.getrandbits(50))))
    if chance(0.05) and amount:
        have = amount - 1
    dst_have = rnd.choice((0, rnd.getrandbits(40), rnd.getrandbits(40)))
    native = rnd.choice((754475, 2039280)) if not t22 and chance(0.4) else None
    imm = b"\x07\0\0\0"
    e1, e2 = (imm if t22 and chance(0.6) else b"" for _ in range(2))
    dele = delegate if chance(0.15) else None
    state = 2 if chance(0.03) else 1
    owner = auth if chance(0.97) else key()
    s = token_acct(mkey, owner, have, e1, native, dele, rnd.getrandbits(30) if dele else 0, state, key() if chance(0.1) else None)
    d = token_acct(mkey if chance(0.98) else key(), dst_owner, dst_have, e2, native)
    lam = lambda bal: native + bal if native is not None else rnd.getrandbits(40) + 1
    lam_s = lam(have) if chance(0.95) else max(1, amount // 2)
    alen = rnd.choice((0, 0, 0, 1, 82, 165, 200, 301, 355, 1024, rnd.randrange(11000)))
    aown = rnd.choice((SYSTEM, SYSTEM, PAMM, PAMM, key(), TOKEN, TOKEN22))
    accs = [(src, Account(min(lam_s, 2**64 - 1), 0, prog, s)), (mkey, Account(rnd.getrandbits(40) + 1, 0, prog, mint)),
            (dst, Account(min(lam(dst_have), 2**64 - 1), 0, prog, d)), (auth, Account(rnd.getrandbits(40) + 1, 0, aown, rnd.randbytes(alen)))]
    metas = [(0, chance(0.98), False), (1, chance(0.3), chance(0.03)), (2, True, chance(0.03)), (3, chance(0.5), chance(0.98))]
    if tag == 3:
        del metas[1]
    elif chance(0.03):
        metas.append((3, False, False))
    dec = mint[44] if chance(0.97) else mint[44] ^ 1
    data = bytes([tag]) + amount.to_bytes(8, "little") + (bytes([dec]) if tag == 12 else b"")
    if chance(0.05):
        data += b"\0"
    units = 200_000 if chance(0.95) else rnd.randrange(3100)
    kind = ("t22", exts) if t22 else ("spl", tag, "native" if native is not None else "", "delegate" if dele else "")
    return prog, accs, metas, data, units, kind


COVERED = [("t22", ()), ("t22", (18,)), ("t22", (18, 19)), ("t22", (18, 3, 19))] + [
    ("spl", t, n, d) for t in (3, 12) for n in ("", "native") for d in ("", "delegate")]
COVERED += [("t22", OPS[t], e) for t in (18, 21) for e in ((), (18,), (18, 19), (18, 3, 19))] + [("t22", OPS[22], ""), ("spl", OPS[22], "")]
COVERED += [("spl", OPS[17], ""), ("spl", OPS[21], ""), ("spl", OPS[18], ""), ("spl", OPS[18], "native")]
COVERED += [(p, OPS[9], n + i + o) for p, i in (("spl", ""), ("t22", ""), ("t22", " immutable")) for n in ("", "native") for o in ("", " to owner")]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cap-dir", required=True)
    ap.add_argument("--so", required=True)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--cases", type=int, default=20000)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--lifecycle", type=float, default=0.6, help="share of instructions that are not transfers")
    args = ap.parse_args()

    os.environ["EMBERDANCER_VERIFY_TOKEN_FASTPATH"] = "1"
    cap = Capture(args.cap_dir, args.jobs)
    mints = []
    for k, v in cap.loc.items():
        if v[3] == TOKEN22 and v[4][1] - v[4][0] > 165:
            d = cap.get(k).data
            if d[165] == 1:
                mints.append((k, d))
    # Rare layouts as often as common ones
    by_layout = collections.defaultdict(list)
    for m in mints:
        by_layout[ext_types(m[1])].append(m)
    layouts = sorted(by_layout)
    rnd = random.Random(args.seed)
    pool = [rnd.choice(by_layout[rnd.choice(layouts)]) for _ in range(4000)]
    pool += [rnd.choice(by_layout[(18, 19)]) for _ in range(4000)]
    pool += [rnd.choice(by_layout[k]) for k in ((18,), (18, 3, 19)) for _ in range(1000)]

    h = Harness(cap, args.so)
    count = h.lib.sol_compat_token_fastpath_verified_v1
    count.restype = ctypes.c_ulong
    ran, accepted, ok = collections.Counter(), collections.Counter(), 0
    digest = hashlib.sha256()
    for _ in range(args.cases):
        prog, accs, metas, data, units, kind = (make_lifecycle_case if rnd.random() < args.lifecycle else make_case)(rnd, pool)
        before = count()
        res, used = h.run(prog, accs, metas, data, units)
        digest.update(b"%d %d;" % (res, used))
        ran[kind] += 1
        ok += res == 0
        accepted[kind] += count() - before
    print(f"seed {args.seed}: {args.cases} instructions, {ok} succeed in the VM, {sum(accepted.values())} accepted by the native path "
          f"and equal; results {digest.hexdigest()[:16]}")
    for k in sorted(ran, key=str):
        if accepted[k] or k in COVERED:
            print(f"  {k}: {accepted[k]} of {ran[k]}")
    missing = [k for k in COVERED if not accepted[k]]
    if missing:
        sys.exit(f"never accepted: {missing}")
    unexpected = [k for k in accepted if accepted[k] and k not in COVERED]
    if unexpected:
        sys.exit(f"accepted outside the documented set: {unexpected}")


if __name__ == "__main__":
    main()
