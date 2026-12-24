#!/usr/bin/env python3
"""Checks the native token instruction paths against the real token programs.

Takes the deployed SPL Token and Token-2022 images and every Token-2022
mint out of a captured chain, makes up more mints and accounts with
random extension lists, builds random instructions around the guards of
the native paths (fd_exec_conveyor.c), and runs each one with
EMBERDANCER_VERIFY_TOKEN_FASTPATH=1: the library then executes every
instruction the native path accepts a second time in the VM and aborts
unless result, compute units, accounts and logs agree.

  token_fastpath_fuzz.py --cap-dir DIR --so LIB --seed 1 --cases 20000

Fails if a class of instruction the native path is meant to cover was
never accepted by it, or if it accepted one it must leave to the VM.
"""
from __future__ import annotations

import argparse
import collections
import ctypes
import hashlib
import mmap
import os
import pickle
import random
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from defi_gauntlet import PAMM, SYSTEM, TOKEN, TOKEN22, WSOL, Account, Capture, b58dec, encode_account, fields, pb_bytes, pb_uint  # noqa: E402

# Keys the programs compare others with.
KNOWN = [bytes(32), WSOL, TOKEN, TOKEN22, b58dec("1nc1nerator11111111111111111111111111111111"), b58dec("9pan9bMn5HatX4EJdBwg9VgCa7Uz5HL8N1m5D3NdXejP")]


class Keys:
    """Random keys for one case, some of which agree with an earlier or a known one in some of their four words.
    The programs compare keys by words and stop early, so such keys cost something else than equal or unrelated ones."""

    def __init__(self, rnd):
        self.rnd, self.made = rnd, []

    def __call__(self):
        k = self.rnd.randbytes(32)
        if self.rnd.random() < 0.1:
            like, same = self.rnd.choice(KNOWN + self.made), self.rnd.choice((1, 1, 1, 3, 7, self.rnd.randrange(1, 15)))
            k = b"".join((like if same >> w & 1 else k)[8 * w:8 * w + 8] for w in range(4))
        self.made.append(k)
        return k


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
    def __init__(self, base, so):
        self.features, accs = base["features"], base["accounts"]
        self.fixed = {}
        rent = accs[SYSVARS[2]]
        per_byte, threshold, burn = struct.unpack("<QdB", rent.data[:17])
        for t in (None, 1.0, 1.5, 2.0):  # the captured rent, and the same minimum by another exemption threshold
            at = lambda k: accs[k] if t is None or k != SYSVARS[2] else \
                Account(rent.lamports, 0, rent.owner, struct.pack("<QdB", int(per_byte * threshold / t), t, burn) + rent.data[17:])
            for prog in (TOKEN, TOKEN22):
                self.fixed[prog, t] = b"".join(self.acct(k, at(k)) for k in (prog, accs[prog].data[4:36], *SYSVARS))
        self.lib = ctypes.CDLL(so)
        self.lib.sol_compat_init(5)
        self.fn = self.lib.sol_compat_instr_execute_v1
        self.fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p, ctypes.c_ulong]
        self.out = (ctypes.c_ubyte * (1 << 20))()

    @staticmethod
    def acct(key, a):
        return b"\x1a" + encode_account(key, a)[1:]  # same message as a block account, field 3 here

    def run(self, prog, accs, metas, data, cu, threshold=None):
        msg = pb_bytes(1, prog) + b"".join(self.acct(k, a) for k, a in accs) + self.fixed[prog, threshold]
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
    key = Keys(rnd)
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
    key = Keys(rnd)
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

    amount = rnd.choice((0, 0, 1, 77, rnd.getrandbits(40), rnd.getrandbits(63), rnd.getrandbits(63)))
    have = min(2**64 - 1, amount + rnd.choice((0, 1, rnd.getrandbits(50))))
    if chance(0.05) and amount:
        have = amount - 1
    dst_have = rnd.choice((0, rnd.getrandbits(40), rnd.getrandbits(40)))
    native = rnd.choice((754475, 2039280)) if not t22 and chance(0.4) else None
    imm = b"\x07\0\0\0"
    e1, e2 = (imm if t22 and chance(0.6) else b"" for _ in range(2))
    dele = delegate if chance(0.35) else None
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
    metas = [(0, chance(0.98), chance(0.03)), (1, chance(0.3), chance(0.03)), (2, True, chance(0.03)), (3, chance(0.5), chance(0.98))]
    if tag == 3:
        del metas[1]
    elif chance(0.03):
        metas.append((3, False, False))
    dec = mint[44] if chance(0.97) else mint[44] ^ 1
    data = bytes([tag]) + amount.to_bytes(8, "little") + (bytes([dec]) if tag == 12 else b"")
    shape = ""
    if not t22:
        if chance(0.25):  # the authority is one of the two token accounts
            at, i = rnd.choice(((src, 0), (dst, 2)))
            s = s[:32] + at + s[64:]
            accs = [(src, Account(accs[0][1].lamports, 0, prog, s))] + accs[1:3]
            metas = [(j, w or j == i, g or j == i) for j, w, g in metas[:-1]] + [(i, True, True)]
            shape = "own authority"
        if chance(0.25):  # one account too many
            i = rnd.choice((0, 1, 2, metas[-1][0], None))
            if i is None:
                accs.append((key(), Account(rnd.getrandbits(40) + 1, 0, rnd.choice((SYSTEM, PAMM)), rnd.randbytes(rnd.choice((0, 9, 165))))))
                i = len(accs) - 1
            same = [m for m in metas if m[0] == i]
            metas.append(same[0] if same else (i, chance(0.3), chance(0.3)))
            shape += " extra"
        shape += "" if amount else " zero"
    if chance(0.05):
        data += b"\0"
    units = 200_000 if chance(0.95) else rnd.randrange(3100)
    kind = ("t22", exts) if t22 else ("spl", tag, "native" if native is not None else "", "delegate" if dele else "", shape.strip())
    return prog, accs, metas, data, units, kind


# Extensions: contents that do nothing, by type.  FEE_CFG is filled in by the caller.
MINT_EXT = {1: 108, 3: 32, 4: 65, 6: 1, 9: 0, 10: 52, 12: 32, 14: 64, 16: 129, 18: 64, 19: None, 20: 64, 21: 80, 22: 64, 23: 72, 25: 56, 26: 33}
ACCT_EXT = {2: 8, 7: 0, 8: 1, 11: 1, 15: 1, 27: 0}
NEEDS = {1: (2, 8), 14: (15, 1), 26: (27, 0)}  # what a mint's extension asks of its accounts
OPS2 = {8: "Burn", 10: "FreezeAccount", 11: "ThawAccount", 12: "TransferChecked"}


def pack_ext(kind, exts):
    return bytes([kind]) + b"".join(struct.pack("<HH", t, len(b)) + b for t, b in exts) if exts else b""


def make_ext_case(rnd, epoch):
    """One random Token-2022 instruction over random extension lists.  Returns, besides the case, whether the native
    path has to leave it to the VM."""
    chance = lambda p: rnd.random() < p
    key = Keys(rnd)
    vm = set()  # reasons
    op = rnd.choice((12, 12, 12, 12, 12, 8, 8, 11, 10, 9, 18, 21))
    auth, perm, mkey, src, dst = (key() for _ in range(5))
    if chance(0.03):
        perm = auth[:8] + perm[8:]
    subset = lambda of: rnd.sample(sorted(of), min(len(of), rnd.choice((0, 1, 2, 3, 4, rnd.randrange(len(of) + 1)))))
    mt = subset(MINT_EXT)
    if chance(0.3) and 1 not in mt:
        mt.insert(rnd.randrange(len(mt) + 1), 1)
    amount = rnd.choice((0, 1, 2, rnd.randrange(20000), rnd.getrandbits(rnd.randrange(1, 64)), rnd.getrandbits(40)))
    bps = rnd.choice((0, 1, 100, 100, 500, 9999, 10000, rnd.randrange(10001)))
    if chance(0.25) and bps:  # around the places where the cost of the division changes
        amount = max(0, rnd.choice((6384, 6385, 2**64 - 9999, 2**63)) // bps + rnd.randrange(-1, 3)) & (2**64 - 1)
    raw = (amount * bps + 9999) // 10000
    fee_max = rnd.choice((2**64 - 1, 2**64 - 1, raw, max(0, raw - 1), raw + 1, 0, 5000)) & (2**64 - 1)
    old = (rnd.randrange(epoch + 1), rnd.choice((0, 7, 2**64 - 1)), rnd.randrange(10001))
    new = (rnd.choice((0, epoch - 1, epoch, epoch + 1, epoch + 2)), fee_max, bps)
    use = new if epoch >= new[0] else old
    fee = min((amount * use[2] + 9999) // 10000, use[1]) if use[2] and amount else 0
    if amount * use[2] + 9999 >= 2**64:
        vm.add("wide")
    paused, hook, frozen_default = chance(0.03), chance(0.03), chance(0.03)
    fill = {1: key() + key() + rnd.randbytes(8) + struct.pack("<QQH", *old) + struct.pack("<QQH", *new), 6: b"\2" if frozen_default else b"\1",
            12: perm if chance(0.97) else bytes(32), 14: rnd.choice((bytes(32), key())) + (key() if hook else bytes(32)),
            19: rnd.randbytes(rnd.randrange(80, 300)), 26: key() + bytes([paused]), 25: key() + struct.pack("<dqd", 1.0, 0, 1.0)}
    mext = [(t, fill.get(t) if t in fill else rnd.randbytes(MINT_EXT[t])) for t in mt]
    supply = rnd.choice((2**64 - 1, 2**63, amount))
    dec = rnd.randrange(256)
    mint = bytearray(mint82(dec, supply))
    freeze = auth if chance(0.95) else key()
    mint[46:82] = struct.pack("<I", 1) + freeze
    mint = bytes(mint) + (bytes(83) + pack_ext(1, mext) if mext else b"")
    memo, guard, held = chance(0.05), chance(0.05), rnd.choice((0, 0, rnd.getrandbits(40), 2**64 - 1 if chance(0.2) else 0))

    def aext(want):
        ts = subset(ACCT_EXT)
        for t in want:
            if t not in ts and chance(0.9):
                ts.insert(rnd.randrange(len(ts) + 1), t)
        return ts, pack_ext(2, [(t, {2: held.to_bytes(8, "little"), 8: bytes([memo]), 11: bytes([guard]), 15: b"\0"}.get(t, b"")) for t in ts])

    want = [NEEDS[t][0] for t in mt if t in NEEDS]
    st, se = aext(want)
    dt, de = aext(want)
    by_perm = 12 in mt and chance(0.35)
    signer = perm if by_perm else auth
    owner = auth if chance(0.98) else key()
    lam = lambda: rnd.getrandbits(40) + 10**9
    acc = lambda d: Account(lam(), 0, TOKEN22, d)
    who = (signer, Account(lam(), 0, SYSTEM, b""))
    aw = chance(0.5)
    if op == 12:
        have = rnd.choice((amount, 2**64 - 1, amount - 1 if amount and chance(0.1) else amount))
        there = rnd.choice((0, 0, rnd.getrandbits(20)))
        accs = [(src, acc(token_acct(mkey, owner, have, se[1:] if se else b""))), (mkey, acc(mint)), (dst, acc(token_acct(mkey, key(), there, de[1:] if de else b""))), who]
        metas = [(0, True, False), (1, chance(0.3), False), (2, True, False), (3, aw, True)]
        data = bytes([12]) + amount.to_bytes(8, "little") + bytes([dec])
        if 26 in mt and paused: vm.add("paused")
        if 14 in mt and hook: vm.add("hook")
        if 8 in dt and memo: vm.add("memo")
        if 11 in st and guard: vm.add("guard")
        if 1 in mt and fee and 2 not in dt: vm.add("nowhere to withhold")
        if 1 in mt and fee and 2 in dt and held + fee >= 2**64: vm.add("withheld overflow")
        if 1 not in mt: vm.discard("wide")
        kind = ("fee" if fee else "no fee") if 1 in mt else ""
        if 1 in mt and fee and fee == use[1] and (amount * use[2] + 9999) // 10000 > fee: kind += " at maximum"
        if 1 in mt and amount * use[2] and amount * use[2] + 9999 < 2**14: kind += " short"
        if 1 in mt and epoch < new[0]: kind += " older"
    elif op == 8:
        have = rnd.choice((amount, 2**64 - 1, amount - 1 if amount and chance(0.1) else amount))
        accs = [(src, acc(token_acct(mkey, owner, have, se[1:] if se else b""))), (mkey, acc(mint)), who]
        metas = [(0, True, False), (1, True, False), (2, aw, True)]
        data = bytes([8]) + amount.to_bytes(8, "little")
        if 26 in mt and paused: vm.add("paused")
        if 11 in st and guard: vm.add("guard")
        vm.discard("wide")
        kind = ""
    elif op in (10, 11):
        who, by_perm = (auth, who[1]), False
        accs = [(src, acc(token_acct(mkey, key(), 5, se[1:] if se else b"", state=(1 if op == 10 else 2) if chance(0.97) else 3 - (1 if op == 10 else 2)))), (mkey, acc(mint)), who]
        metas, data, vm, kind = [(0, True, False), (1, chance(0.3), False), (2, aw, True)], bytes([op]), set(), ""
    elif op == 9:
        by_perm, other = False, chance(0.5)
        a = token_acct(mkey, key() if other else auth, 0, se[1:] if se else b"", close=auth if other else None)
        accs = [(src, acc(a)), (auth, who[1])]
        metas = [(0, True, False), (1, True, True), (1, True, True)]
        if chance(0.5):
            accs, metas = accs + [(dst, Account(lam(), 0, SYSTEM, b""))], [(0, True, False), (2, True, False), (1, aw, True)]
        data, vm, kind = b"\t", set(), "close authority" if other else ""
        if 2 in st and held: vm.add("withheld")
        if 11 in st and guard: vm.add("guard")
    elif op == 18:
        by_perm, room = False, sum(4 + NEEDS[t][1] for t in mt if t in NEEDS)
        blank = bytes(166) + b"\7\0\0\0" + bytes(room if chance(0.95) else room + 4)
        accs = [(src, Account(10**10, 0, TOKEN22, blank)), (mkey, acc(mint))]
        metas, data, vm, kind = [(0, True, chance(0.3)), (1, chance(0.3), False)], b"\x12" + key(), set(), len(want)
        if 9 in mt: vm.add("non-transferable")
        if 6 in mt and frozen_default: vm.add("starts frozen")
    else:
        by_perm = False
        accs, metas = [(mkey, acc(mint))], [(0, chance(0.3), False)]
        data, vm, kind = b"\x15" + rnd.choice((b"", b"\7\0")), set(), len(want)
        if 9 in mt: vm.add("non-transferable")
    if any(len(a.data) == 355 for _, a in accs):
        vm.add("size of a multisig")
    if by_perm and fill[12] == bytes(32):
        vm.add("no delegate")
    units = 200_000 if chance(0.97) else rnd.randrange(6000)
    name = OPS2.get(op) or OPS[op]
    return TOKEN22, accs, metas, data, units, ("ext", name, "delegate" if by_perm else "", kind), vm


PLAIN = [(), (18,), (18, 19), (18, 3, 19)]
COVERED = [("t22", e) for e in PLAIN] + [("spl", t, n, d, x + z) for t in (3, 12) for n in ("", "native") for d in ("", "delegate")
                                          for x, z in (("", ""), ("own authority", ""), ("extra", ""), ("own authority extra", ""), ("", "zero"), ("own authority", " zero"), ("extra", " zero"))]
COVERED += [("t22", OPS[t], e) for t in (18, 21) for e in PLAIN] + [("t22", OPS[22], ""), ("spl", OPS[22], "")]
COVERED += [("spl", OPS[17], ""), ("spl", OPS[21], ""), ("spl", OPS[18], ""), ("spl", OPS[18], "native")]
COVERED += [(p, OPS[9], n + i + o) for p, i in (("spl", ""), ("t22", ""), ("t22", " immutable")) for n in ("", "native") for o in ("", " to owner")]
COVERED += [("ext", "TransferChecked", d, k) for d in ("", "delegate") for k in ("", "fee", "no fee", "fee at maximum", "fee short", "fee older")]
COVERED += [("ext", "Burn", "", ""), ("ext", "Burn", "delegate", ""), ("ext", "FreezeAccount", "", ""), ("ext", "ThawAccount", "", "")]
COVERED += [("ext", OPS[9], "", ""), ("ext", OPS[9], "", "close authority")] + [("ext", OPS[t], "", n) for t in (18, 21) for n in (0, 1, 2, 3)]
PROVED = [("spl", t, n, d, z) for t in (3, 12) for n in ("", "native") for d in ("", "delegate") for z in ("", "zero")]
REFUSED = ("paused", "hook", "memo", "guard", "wide", "nowhere to withhold", "withheld overflow", "withheld", "size of a multisig", "no delegate",
           "non-transferable", "starts frozen")


def load_base(cap_dir, jobs):
    """What the harness needs of a capture: the features, the programs with their sysvars, every Token-2022 mint."""
    cap = Capture(cap_dir, jobs)
    with open(cap.paths[0], "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as b:
        bank = next(v for f, v in fields(b, 0, len(b)) if f == 6)
        features = next(b[u[0]:u[1]] for f, u in fields(b, *bank) if f == 16)
    keys = [k for p in (TOKEN, TOKEN22) for k in (p, cap.get(p).data[4:36])] + SYSVARS
    mints = []
    for k, v in cap.loc.items():
        if v[3] == TOKEN22 and v[4][1] - v[4][0] > 165:
            d = cap.get(k).data
            if d[165] == 1:
                mints.append((k, d))
    return {"features": features, "accounts": {k: cap.get(k) for k in keys}, "mints": mints}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cap-dir", required=True)
    ap.add_argument("--base", help="keep what is needed of the capture in this file; reading it back takes a second instead of a minute")
    ap.add_argument("--so", required=True)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--cases", type=int, default=20000)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--lifecycle", type=float, default=0.25, help="share of account creations, syncs and closes on captured mints")
    ap.add_argument("--extensions", type=float, default=0.5, help="share of instructions over made up extension lists")
    ap.add_argument("--proved", action="store_true", help="the mode that runs only what is proved, which must leave every other class to the VM")
    ap.add_argument("--last", help="keep the case being run in this file, to look at after an abort")
    args = ap.parse_args()

    os.environ["EMBERDANCER_VERIFY_TOKEN_FASTPATH"] = "1"
    os.environ["EMBERDANCER_TOKEN_FASTPATH"] = "proved" if args.proved else "1"
    covered = PROVED if args.proved else COVERED
    if args.base and os.path.exists(args.base):
        with open(args.base, "rb") as fh:
            base = pickle.load(fh)
    else:
        base = load_base(args.cap_dir, args.jobs)
        if args.base:
            with open(f"{args.base}.{os.getpid()}", "wb") as fh:
                pickle.dump(base, fh)
            os.replace(fh.name, args.base)
    mints = base["mints"]
    # Rare layouts as often as common ones
    by_layout = collections.defaultdict(list)
    for m in mints:
        by_layout[ext_types(m[1])].append(m)
    layouts = sorted(by_layout)
    rnd = random.Random(args.seed)
    pool = [rnd.choice(by_layout[rnd.choice(layouts)]) for _ in range(4000)]
    pool += [rnd.choice(by_layout[(18, 19)]) for _ in range(4000)]
    pool += [rnd.choice(by_layout[k]) for k in ((18,), (18, 3, 19)) for _ in range(1000)]

    h = Harness(base, args.so)
    count = h.lib.sol_compat_token_fastpath_verified_v1
    count.restype = ctypes.c_ulong
    ran, accepted, refused, ok = collections.Counter(), collections.Counter(), collections.Counter(), 0
    epoch = int.from_bytes(base["accounts"][SYSVARS[0]].data[16:24], "little")
    last = os.open(args.last, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644) if args.last else None
    digest = hashlib.sha256()
    for _ in range(args.cases):
        pick, vm = rnd.random(), set()
        if pick < args.extensions:
            prog, accs, metas, data, units, kind, vm = make_ext_case(rnd, epoch)
        else:
            prog, accs, metas, data, units, kind = (make_lifecycle_case if pick < args.extensions + args.lifecycle else make_case)(rnd, pool)
        if last is not None:
            text = repr((kind, sorted(vm), data.hex(), metas, [a.data.hex() for _, a in accs])).encode()
            os.pwrite(last, text.ljust(1 << 16), 0)
        before = count()
        res, used = h.run(prog, accs, metas, data, units, rnd.choice((1.0, 1.5, 2.0)) if rnd.random() < 0.05 else None)
        digest.update(b"%d %d;" % (res, used))
        ran[kind] += 1
        ok += res == 0
        took = count() - before
        accepted[kind] += took
        for why in vm:
            refused[why] += 1
        if vm and took:
            sys.exit(f"took directly what the VM has to run ({', '.join(vm)}): {kind}")
    print(f"seed {args.seed}: {args.cases} instructions, {ok} succeed in the VM, {sum(accepted.values())} accepted by the native path "
          f"and equal; results {digest.hexdigest()[:16]}")
    for k in sorted(ran, key=str):
        if accepted[k] or k in covered:
            print(f"  {k}: {accepted[k]} of {ran[k]}")
    print("  left to the VM as they must be:", ", ".join(f"{k} {refused[k]}" for k in REFUSED))
    missing = [k for k in covered if not accepted[k]] + [k for k in REFUSED if not refused[k]]
    if missing:
        sys.exit(f"never seen: {missing}")
    unexpected = [k for k in accepted if accepted[k] and k not in covered and (args.proved or k[0] == "spl" and k[1] not in (3, 12))]
    if unexpected:
        sys.exit(f"accepted outside the documented set: {unexpected}")


if __name__ == "__main__":
    main()
