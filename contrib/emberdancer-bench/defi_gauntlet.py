#!/usr/bin/env python3
"""DeFi gauntlet: three pathological blocks of real PumpSwap swaps.

Takes the deployed programs, pools, mints, vaults, fee accounts and
swap transactions out of a captured mainnet chain (.blockctx files),
re-keys the traders to generated keypairs so that every transaction can
be signed, and writes synthetic blocks that bench_spans.py replays with
--synth-chain:

  serial   every transaction swaps on one pool
  lattice  every transaction sells into one pool and buys from another;
           successive runs of transactions pair the pools differently
  wide     256 clones of one pool that share no writable account
  venues   swaps across PumpSwap, Orca Whirlpool and Pump.fun, two venues
           per transaction, between quote updates of a prop AMM's maker
  wide-wsol  256 clones quoted in wrapped SOL, which share the protocol's
           fee accounts as every such pool on mainnet does

Usage:
  defi_gauntlet.py gen --cap-dir DIR --out-dir DIR --topology serial --txns 2048
  defi_gauntlet.py run --world DIR --so LIB --out-dir DIR [--jit-lib LIB] --config NAME ...
  defi_gauntlet.py check A.json B.json ...
  defi_gauntlet.py report [--stages] A.json B.json ...
"""
from __future__ import annotations

import argparse
import hashlib
import json
import mmap
import multiprocessing
import os
import re
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

# ---------------------------------------------------------------------------
# Protobuf wire format (schema: src/flamenco/runtime/tests/generated/*.pb.c)
# ---------------------------------------------------------------------------


def rd_varint(b, p):
    r = s = 0
    while True:
        c = b[p]
        p += 1
        r |= (c & 127) << s
        if c < 128:
            return r, p
        s += 7


def fields(b, p, e):
    """Yields (field, value); value is an int or a (start, end) range."""
    while p < e:
        t, p = rd_varint(b, p)
        wire = t & 7
        if wire == 0:
            v, p = rd_varint(b, p)
        elif wire == 2:
            n, p = rd_varint(b, p)
            v = (p, p + n)
            p += n
        elif wire == 1:
            v = (p, p + 8)
            p += 8
        else:
            raise ValueError(f"wire type {wire}")
        yield t >> 3, v


def wr_varint(n):
    o = bytearray()
    while n > 127:
        o.append(n & 127 | 128)
        n >>= 7
    o.append(n)
    return bytes(o)


def pb_bytes(f, d):
    return wr_varint(f << 3 | 2) + wr_varint(len(d)) + d


def pb_uint(f, v):
    return wr_varint(f << 3) + wr_varint(v) if v else b""


def rd_packed(b, r):
    if isinstance(r, int):
        return [r]
    p, e = r
    o = []
    while p < e:
        v, p = rd_varint(b, p)
        o.append(v)
    return o


# ---------------------------------------------------------------------------
# Addresses
# ---------------------------------------------------------------------------

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58dec(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    return n.to_bytes(32, "big")


def b58enc(b):
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s


SYSTEM = bytes(32)
TOKEN = b58dec("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
TOKEN22 = b58dec("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb")
ATA_PROG = b58dec("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL")
WSOL = b58dec("So11111111111111111111111111111111111111112")
PAMM = b58dec("pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA")
PUMP = b58dec("6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P")
WHIRL = b58dec("whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc")
DAMM = b58dec("dammHkt7jmytvbS3nHTxQNEcP59aE57nxwV21YdqEDN")
MEMO = b58dec("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr")
FEES = b58dec("pfeeUxB6jkeY1Hxd7CsFCAjcbHA9rWtchMGdZ6VojVZ")
BUDGET = b58dec("ComputeBudget111111111111111111111111111111")
ALT_PROG = b58dec("AddressLookupTab1e1111111111111111111111111")

FIELD_P = 2**255 - 19
EDWARDS_D = (-121665 * pow(121666, FIELD_P - 2, FIELD_P)) % FIELD_P


def on_curve(b):
    y = int.from_bytes(b, "little")
    sign = y >> 255
    y = (y & ((1 << 255) - 1)) % FIELD_P
    x2 = (y * y - 1) * pow(EDWARDS_D * y * y + 1, FIELD_P - 2, FIELD_P) % FIELD_P
    if x2 == 0:
        return not sign
    return pow(x2, (FIELD_P - 1) // 2, FIELD_P) == 1


def pda(seeds, prog):
    pre = b"".join(seeds)
    for bump in range(255, -1, -1):
        h = hashlib.sha256(pre + bytes([bump]) + prog + b"ProgramDerivedAddress").digest()
        if not on_curve(h):
            return h, bump
    raise ValueError("no program address")


def ata(owner, mint, token_prog):
    return pda([owner, token_prog, mint], ATA_PROG)[0]


# Program-wide accounts a swap only reads, though some clients lock them for writing
GLOBALS = {pda([b"global_volume_accumulator"], PAMM)[0], pda([b"global_config"], PAMM)[0]}

# ---------------------------------------------------------------------------
# Capture
# ---------------------------------------------------------------------------

WHIRL_SWAP, WHIRL_SWAP_V2 = bytes.fromhex("f8c69e91e17587c8"), bytes.fromhex("2b04ed0b1ac91e62")
SELL = bytes.fromhex("33e685a4017f83ad")
BUY = bytes.fromhex("66063d1201daebea")
BUY_EXACT_IN = bytes.fromhex("c62e1552b4d9e870")

# Position of each account in a PumpSwap buy or sell instruction
POOL, USER, CONFIG, BASE_MINT, QUOTE_MINT, USER_BASE, USER_QUOTE = range(7)
POOL_BASE, POOL_QUOTE, FEE_RCPT, FEE_RCPT_ATA, BASE_PROG, QUOTE_PROG = range(7, 13)
CREATOR_ATA, CREATOR_AUTH = 17, 18


VENUES = {PAMM, PUMP, WHIRL, DAMM}


class Account:
    __slots__ = ("lamports", "executable", "owner", "data")

    def __init__(self, lamports, executable, owner, data):
        self.lamports, self.executable, self.owner, self.data = lamports, executable, owner, data


def encode_account(key, a):
    # field 9 is a oneof member and is written even when empty
    return pb_bytes(2, pb_bytes(1, key) + pb_uint(2, a.lamports) + pb_uint(4, int(a.executable))
                    + pb_bytes(6, a.owner) + pb_bytes(9, a.data))


def scan_slot(path):
    """Accounts (location only) and top-level PumpSwap swaps of one block."""
    accounts, swaps, tables = {}, [], {}
    with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as b:
        txns = []
        for f, v in fields(b, 0, len(b)):
            if f == 1:
                txns.append(v)
            elif f == 2:
                key, lam, exe, own, dat = b"", 0, 0, SYSTEM, (0, 0)
                for g, u in fields(b, *v):
                    if g == 1:
                        key = b[u[0]:u[1]]
                    elif g == 2:
                        lam = u
                    elif g == 4:
                        exe = u
                    elif g == 6:
                        own = b[u[0]:u[1]]
                    elif g == 9:
                        dat = u
                accounts[key] = (lam, exe, own, dat)
                if own == ALT_PROG:
                    tables[key] = b[dat[0]:dat[1]]
        for r in txns:
            swaps.append(scan_txn(b, r))
    return accounts, tables, [s for s in swaps if s]


def scan_txn(b, r):
    keys, ixs, alts, hdr = [], [], [], [0, 0, 0]
    for f, v in fields(b, *r):
        if f != 1:
            continue
        for g, u in fields(b, *v):
            if g == 2:
                for h, y in fields(b, *u):
                    hdr[h - 1] = y
            elif g == 3:
                keys.append(b[u[0]:u[1]])
            elif g == 6:
                prog, acc, dat = 0, [], b""
                for h, y in fields(b, *u):
                    if h == 1:
                        prog = y
                    elif h == 2:
                        acc = rd_packed(b, y)
                    elif h == 3:
                        dat = b[y[0]:y[1]]
                ixs.append((prog, acc, dat))
            elif g == 7:
                t, w, o = b"", [], []
                for h, y in fields(b, *u):
                    if h == 1:
                        t = b[y[0]:y[1]]
                    elif h == 2:
                        w = rd_packed(b, y)
                    elif h == 3:
                        o = rd_packed(b, y)
                alts.append((t, w, o))
    if not any(keys[p] in VENUES for p, _, _ in ixs if p < len(keys)):
        return None
    return keys, hdr, alts, [(keys[p], a, d) for p, a, d in ixs if p < len(keys)]


class Capture:
    """First-seen state of every account over the captured chain."""

    def __init__(self, cap_dir, jobs):
        self.paths = sorted(Path(cap_dir).glob("block-*.blockctx"), key=lambda p: int(p.stem.split("-")[1]))
        self.loc, self.swaps, tables, raw = {}, [], {}, []
        self.txns = []  # [(program, [(key, writable)], data)] of every transaction that calls a venue directly
        with ProcessPoolExecutor(jobs) as ex:
            for path, (accs, tabs, swaps) in zip(self.paths, ex.map(scan_slot, map(str, self.paths))):
                for k, v in accs.items():
                    self.loc.setdefault(k, (path, *v))
                for k, v in tabs.items():
                    tables.setdefault(k, v)
                raw += swaps
        for keys, hdr, alts, ixs in raw:
            wr = [i < hdr[0] - hdr[1] or hdr[0] <= i < len(keys) - hdr[2] for i in range(len(keys))]
            full, bad = list(keys), False
            for part in (1, 2):
                for t in alts:
                    tab = tables.get(t[0], b"")
                    for i in t[part]:
                        e = tab[56 + 32 * i:88 + 32 * i]
                        bad |= len(e) != 32
                        full.append(e)
                        wr.append(part == 1)
            if bad:
                continue
            for prog, a, d in ixs:
                if prog == PAMM and d[:8] in (SELL, BUY, BUY_EXACT_IN):
                    self.swaps.append(([full[i] for i in a], [wr[i] for i in a], d))
            self.txns.append((hdr[0], full[:hdr[0]], [(prog, [(full[i], wr[i]) for i in a], d) for prog, a, d in ixs]))

    def __contains__(self, key):
        return key in self.loc

    def get(self, key):
        path, lam, exe, own, (s, e) = self.loc[key]
        with open(path, "rb") as fh:
            fh.seek(s)
            return Account(lam, exe, own, fh.read(e - s))

    def meta(self, key):
        """(lamports, owner, data length) or None"""
        v = self.loc.get(key)
        return v and (v[1], v[3], v[4][1] - v[4][0])


class Pool:
    """A pool with one captured buy and one captured sell as templates."""

    def __init__(self, key, buy, sell):
        self.key, self.buy, self.sell = key, buy, sell
        self.accounts = {}  # accounts that exist only in this world (clones)


def find_pools(cap):
    """WSOL-quoted pools whose accounts all exist and that have both templates."""
    by_pool = {}
    for keys, wr, d in cap.swaps:
        by_pool.setdefault(keys[POOL], []).append((keys, wr, d))
    accepted = set(fee_recipients(cap))
    pools = []
    for key, sw in by_pool.items():
        ok = [s for s in sw if s[0][QUOTE_MINT] == WSOL and s[0][FEE_RCPT] in accepted and all(
            s[0][i] in cap for i in (POOL, BASE_MINT, POOL_BASE, POOL_QUOTE, FEE_RCPT_ATA, CREATOR_ATA))
            and template_ok(cap, s)]
        buys = [s for s in ok if s[2][:8] != SELL]
        sells = [s for s in ok if s[2][:8] == SELL]
        if buys and sells:
            pools.append((len(sw), Pool(key, buys[0], sells[0])))
    pools.sort(key=lambda x: (-x[0], x[1].key))
    return pools


def user_roles(keys):
    """Maps every account of a template that depends on the trader to its derivation."""
    user, base, quote = keys[USER], keys[BASE_MINT], keys[QUOTE_MINT]
    uva = pda([b"user_volume_accumulator", user], PAMM)[0]
    return {user: "user", ata(user, base, keys[BASE_PROG]): "base", ata(user, quote, keys[QUOTE_PROG]): "quote",
            uva: "uva", ata(uva, quote, keys[QUOTE_PROG]): "uva_quote"}


def template_ok(cap, s):
    """The trader's token accounts must be the derived ones, and the trailing fee accounts must exist."""
    keys, wr, _ = s
    roles = user_roles(keys)
    if keys[USER_BASE] not in roles or keys[USER_QUOTE] not in roles:
        return False
    return all(k in cap or k in roles for k, w in zip(keys[CREATOR_AUTH + 1:], wr[CREATOR_AUTH + 1:]) if w)


# ---------------------------------------------------------------------------
# Pool state
# ---------------------------------------------------------------------------


def token_amount(a):
    return int.from_bytes(a.data[64:72], "little")


def token_account(proto, mint, owner, amount, native):
    """A token account with the captured layout, a new mint, owner and amount."""
    d = bytearray(proto.data)
    d[0:32], d[32:64], d[64:72] = mint, owner, amount.to_bytes(8, "little")
    d[72:76] = bytes(4)   # no delegate
    d[121:129] = bytes(8)  # delegated amount
    lam = proto.lamports
    if d[109:113] != bytes(4):  # wrapped SOL: lamports carry the balance
        rent = int.from_bytes(d[113:121], "little")
        if native:
            lam = rent + amount
        else:
            d[109:121] = bytes(12)
            lam = rent
    return Account(lam, 0, proto.owner, bytes(d))


def clone_pool(cap, src, idx, keep_quote=False):
    """Copies a pool under new mints, with every derived address re-derived.

    Fee accounts belong to (recipient, quote mint), so a new quote mint
    is what keeps two clones from sharing a writable account.  With
    keep_quote the clone stays a wrapped SOL pool with a coin creator of
    its own, as on mainnet: the protocol's fee accounts are then the
    writable accounts the clones share."""
    base = hashlib.sha256(b"gauntlet base mint %d" % idx).digest()
    keys = src.buy[0]
    old_base, old_quote = keys[BASE_MINT], keys[QUOTE_MINT]
    quote = old_quote if keep_quote else hashlib.sha256(b"gauntlet quote mint %d" % idx).digest()
    bprog, qprog = keys[BASE_PROG], keys[QUOTE_PROG]
    pool = cap.get(src.key)
    d = bytearray(pool.data)
    old_auth = pda([b"pool-authority", old_base], PUMP)[0]
    creator = pda([b"pool-authority", base], PUMP)[0] if bytes(d[11:43]) == old_auth else bytes(d[11:43])
    key, bump = pda([b"pool", bytes(d[9:11]), creator, base, quote], PAMM)
    pb, pq = ata(key, base, bprog), ata(key, quote, qprog)
    d[8], d[11:43], d[43:75], d[75:107], d[139:171], d[171:203] = bump, creator, base, quote, pb, pq
    sub = {src.key: key, old_base: base, old_quote: quote, keys[POOL_BASE]: pb, keys[POOL_QUOTE]: pq,
           pda([b"pool-v2", old_base], PAMM)[0]: pda([b"pool-v2", base], PAMM)[0]}
    new = {}
    if keep_quote:
        old_auth = pda([b"creator_vault", bytes(d[211:243])], PAMM)[0]
        if keys[CREATOR_AUTH] != old_auth or keys[CREATOR_ATA] != ata(old_auth, quote, qprog):
            raise ValueError("unexpected coin creator accounts")
        d[211:243] = hashlib.sha256(b"gauntlet coin creator %d" % idx).digest()
        auth = pda([b"creator_vault", bytes(d[211:243])], PAMM)[0]
        a = cap.get(keys[CREATOR_ATA])
        sub[old_auth], sub[keys[CREATOR_ATA]] = auth, ata(auth, quote, qprog)
        new[sub[keys[CREATOR_ATA]]] = token_account(a, quote, auth, token_amount(a), True)
    else:
        qm = cap.get(old_quote)
        new[quote] = Account(qm.lamports, 0, qm.owner, qm.data)
    new[key] = Account(pool.lamports, 0, PAMM, bytes(d))
    bm = cap.get(old_base)
    new[base] = Account(bm.lamports, 0, bm.owner, bm.data.replace(old_base, base))
    for old, mint, addr in ((keys[POOL_BASE], base, pb), (keys[POOL_QUOTE], quote, pq)):
        a = cap.get(old)
        new[addr] = token_account(a, mint, key, token_amount(a), keep_quote and mint == quote)
    # Fee and creator accounts of a new quote mint
    for tmpl in () if keep_quote else (src.buy[0], src.sell[0]):
        for i, k in enumerate(tmpl):
            m = cap.meta(k)
            if i <= POOL_QUOTE or k in sub or k in user_roles(tmpl) or not m or m[1] != TOKEN or m[2] != 165:
                continue
            a = cap.get(k)
            if a.data[0:32] == old_quote:
                own = a.data[32:64]
                sub[k] = ata(own, quote, qprog)
                new[sub[k]] = token_account(a, quote, own, token_amount(a), False)

    def subst(t):
        roles = user_roles(t[0])
        by_role = {r: k for k, r in roles.items()}
        keep = {by_role["base"]: ata(t[0][USER], base, bprog), by_role["quote"]: ata(t[0][USER], quote, qprog),
                by_role["uva_quote"]: ata(by_role["uva"], quote, qprog)}
        return [keep.get(k, sub.get(k, k)) for k in t[0]], t[1], t[2]

    p = Pool(key, subst(src.buy), subst(src.sell))
    p.accounts = new
    p.proto = src
    return p


# ---------------------------------------------------------------------------
# Other venues.  Each has leg( i, sell, user, revert ), which gives an instruction
# that takes (sell) or pays SOL and the token accounts the trader needs for it.
# ---------------------------------------------------------------------------


class WhirlPool:
    """An Orca Whirlpool with wrapped SOL as token A, traded through swap_v2.

    Swaps are small enough to stay within the tick arrays of the captured swap."""

    def __init__(self, cap, key, ticks):
        self.cap, self.key, self.ticks = cap, key, ticks
        d = cap.get(key).data
        self.mints, self.vaults = (d[101:133], d[181:213]), (d[133:165], d[213:245])
        self.progs = [cap.meta(m)[1] for m in self.mints]
        self.reserves = [token_amount(cap.get(v)) for v in self.vaults]

    def static(self):
        return [self.key, *self.mints, *self.vaults, *self.ticks, pda([b"oracle", self.key], WHIRL)[0], MEMO]

    def leg(self, i, sell, user, revert):
        a_to_b = not sell  # paying SOL sells token A
        amt = min(self.reserves[0 if a_to_b else 1] // 5_000_000, 10**7) + 1 + i % 977
        atas = [ata(user, m, p) for m, p in zip(self.mints, self.progs)]
        metas = [(self.progs[0], 0), (self.progs[1], 0), (MEMO, 0), (user, 1), (self.key, 1), (self.mints[0], 0), (self.mints[1], 0),
                 (atas[0], 1), (self.vaults[0], 1), (atas[1], 1), (self.vaults[1], 1), *((t, 1) for t in self.ticks),
                 (pda([b"oracle", self.key], WHIRL)[0], 1)]
        data = WHIRL_SWAP_V2 + amt.to_bytes(8, "little") + (U64_MAX if revert else 0).to_bytes(8, "little") + bytes(16) + bytes([1, a_to_b, 0])
        accs = {atas[k]: token_account(self.cap.get(self.vaults[k]), self.mints[k], user, 10**9 if k == 0 else amt * 10, k == 0) for k in (0, 1)}
        return (WHIRL, metas, data), accs


class PumpCurve:
    """A Pump.fun bonding curve with a captured buy and sell."""

    MINT, CURVE_ATA, USER_ATA, USER, BUY_PROG, SELL_PROG = 2, 4, 5, 6, 8, 9

    def __init__(self, cap, key, buy, sell):
        self.cap, self.key, self.buy, self.sell = cap, key, buy, sell

    def static(self):
        out = []
        for metas, _ in (self.buy, self.sell):
            own = self.roles(metas)
            out += [k for k, _ in metas if k not in own]
        return out

    def roles(self, metas):
        u, mint = metas[self.USER][0], metas[self.MINT][0]
        prog = metas[self.BUY_PROG if metas is self.buy[0] else self.SELL_PROG][0]
        return {u: lambda n: n, ata(u, mint, prog): lambda n: ata(n, mint, prog),
                pda([b"user_volume_accumulator", u], PUMP)[0]: lambda n: pda([b"user_volume_accumulator", n], PUMP)[0]}

    def leg(self, i, sell, user, revert):
        metas, d = self.sell if sell else self.buy
        own = self.roles(metas)
        amt = 10**9 + i % 977
        limit = (U64_MAX if sell else 1) if revert else (0 if sell else 10**9)
        new = [(own[k](user) if k in own else k, w) for k, w in metas]
        proto = self.cap.get(metas[self.CURVE_ATA][0])
        accs = {new[self.USER_ATA][0]: token_account(proto, metas[self.MINT][0], user, amt * 10, False)}
        return (PUMP, new, d[:8] + amt.to_bytes(8, "little") + limit.to_bytes(8, "little") + d[24:]), accs


class PumpSwapPool:
    """A Pool as one leg of a transaction across venues"""

    def __init__(self, cap, pool):
        self.cap, self.pool, self.key = cap, pool, pool.key

    def static(self):
        return static_keys([self.pool], _G["fee_alts"])

    def leg(self, i, sell, user, revert):
        t = self.pool.sell if sell else self.pool.buy
        accs = trader_accounts(self.cap, self.pool, t, user, self.pool.base_reserve // 1000, self.pool.quote_reserve // 100)
        return leg(self.pool, sell, i, user, _G["fee_alts"][i % len(_G["fee_alts"])], revert), accs


def find_whirlpools(cap):
    n, ticks = {}, {}
    for _, _, ixs in cap.txns:
        for prog, metas, d in ixs:
            if prog == WHIRL and d[:8] in (WHIRL_SWAP, WHIRL_SWAP_V2):
                v2 = d[:8] == WHIRL_SWAP_V2
                key, t = metas[4 if v2 else 2][0], [k for k, _ in (metas[11:14] if v2 else metas[7:10])]
                if key in cap and all(k in cap for k in t):
                    n[key] = n.get(key, 0) + 1
                    ticks.setdefault(key, t)
    out = []
    for key in sorted(ticks, key=lambda k: (-n[k], k)):
        d = cap.get(key).data
        mints = d[101:133], d[181:213]
        if mints[0] == WSOL and all(k in cap for k in (*mints, d[133:165], d[213:245])) and cap.meta(mints[1])[1] == TOKEN:
            out.append(WhirlPool(cap, key, ticks[key]))
    return out


def find_curves(cap):
    seen = {}
    for _, _, ixs in cap.txns:
        for prog, metas, d in ixs:
            if prog == PUMP and d[:8] in (SELL, BUY) and len(metas) == (16 if d[:8] == SELL else 18):
                seen.setdefault(metas[PumpCurve.MINT][0], {}).setdefault(d[:8], []).append((metas, d))
    out = []
    for key, v in seen.items():
        good = {}
        for disc, lst in v.items():
            for metas, d in lst:
                user_ata = ata(metas[PumpCurve.USER][0], key, metas[PumpCurve.BUY_PROG if disc == BUY else PumpCurve.SELL_PROG][0])
                if metas[PumpCurve.CURVE_ATA][0] in cap and metas[3][0] in cap and metas[PumpCurve.USER_ATA][0] == user_ata:
                    good.setdefault(disc, (metas, d))
        if len(good) == 2:
            out.append((len(v[SELL]) + len(v[BUY]), key, PumpCurve(cap, key, good[BUY], good[SELL])))
    return [c for _, _, c in sorted(out, key=lambda x: (-x[0], x[1]))]


def maker_updates(cap, want, world):
    """The prop AMM maker's captured quote updates, in order, for generated keys.

    The program knows its makers by address, so the addresses are
    replaced in its accounts as well."""
    picked, keys = [], {}
    for nsig, signers, ixs in cap.txns:
        if len(picked) == want:
            break
        if any(p not in (DAMM, BUDGET) for p, _, _ in ixs) or not any(p == DAMM and d[:8].hex() == "33c29baf6d82606a" for p, _, d in ixs):
            continue
        for k in signers:
            keys.setdefault(k, hashlib.sha256(b"gauntlet maker " + k).digest())
        picked.append((signers, ixs))
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    new = {k: Ed25519PrivateKey.from_private_bytes(v).public_key().public_bytes_raw() for k, v in keys.items()}
    for _, ixs in picked:
        for _, metas, _ in ixs:
            for k, _ in metas:
                if k in cap and k not in new and k not in world:
                    a = cap.get(k)
                    if a.owner == DAMM:
                        for o, n in new.items():
                            a.data = a.data.replace(o, n)
                    world[k] = a
    for k, n in new.items():
        world[n] = Account(10**12, 0, SYSTEM, b"")
    return [([keys[k] for k in signers], [new[k] for k in signers],
             [(p, [(new.get(k, k), w) for k, w in metas], d) for p, metas, d in ixs]) for signers, ixs in picked]


# ---------------------------------------------------------------------------
# Transactions
# ---------------------------------------------------------------------------


def trader_seed(i):
    return hashlib.sha256(b"gauntlet trader %d" % i).digest()


def compact(n):
    return wr_varint(n)


def build_txn(seeds, signers, ixs, blockhash, table_key, table_idx):
    """Signed v0 transaction. ixs: [(program, [(key, writable)], data)]. The first signer pays."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    wr, order = {k: True for k in signers}, list(signers)
    for prog, metas, _ in ixs:
        for k, w in metas:
            if k not in wr:
                order.append(k)
            wr[k] = wr.get(k, False) or w
    progs = list(dict.fromkeys(p for p, _, _ in ixs))
    for p in progs:
        if p not in wr:
            order.append(p)
            wr[p] = False
    looked = [k for k in order if k in table_idx and k not in signers and k not in progs]
    lw = [k for k in looked if wr[k]]
    lr = [k for k in looked if not wr[k]]
    static = [k for k in order if k not in set(looked)]
    sw = [k for k in static if wr[k]]
    sr = [k for k in static if not wr[k]]
    static = sw + sr
    pos = {k: i for i, k in enumerate(static + lw + lr)}
    hdr = (len(signers), 0, len(sr))
    msg = bytes([0x80, *hdr]) + compact(len(static)) + b"".join(static) + blockhash + compact(len(ixs))
    pb_ix = []
    for prog, metas, data in ixs:
        idx = bytes(pos[k] for k, _ in metas)
        msg += bytes([pos[prog]]) + compact(len(idx)) + idx + compact(len(data)) + data
        packed = b"".join(wr_varint(i) for i in idx)
        pb_ix.append(pb_bytes(6, pb_uint(1, pos[prog]) + (pb_bytes(2, packed) if packed else b"") + pb_bytes(3, data)))
    pb_alt = b""
    if looked:
        wi, ri = bytes(table_idx[k] for k in lw), bytes(table_idx[k] for k in lr)
        msg += compact(1) + table_key + compact(len(wi)) + wi + compact(len(ri)) + ri
        pw, pr = (b"".join(wr_varint(i) for i in x) for x in (wi, ri))
        pb_alt = pb_bytes(7, pb_bytes(1, table_key) + (pb_bytes(2, pw) if pw else b"") + (pb_bytes(3, pr) if pr else b""))
    else:
        msg += compact(0)
    sigs = [Ed25519PrivateKey.from_private_bytes(s).sign(msg) for s in seeds]
    wire = compact(len(sigs)) + b"".join(sigs) + msg
    if len(wire) > 1232:
        raise ValueError(f"transaction of {len(wire)} bytes")
    pb_hdr = pb_uint(1, hdr[0]) + pb_uint(2, hdr[1]) + pb_uint(3, hdr[2])
    pb_msg = pb_bytes(2, pb_hdr) + b"".join(pb_bytes(3, k) for k in static) + pb_bytes(5, blockhash)
    pb_msg += b"".join(pb_ix) + pb_alt  # version 0 is the absent field
    return pb_bytes(1, pb_bytes(1, pb_msg) + pb_bytes(2, hashlib.sha256(msg).digest()) + b"".join(pb_bytes(4, x) for x in sigs)), wire


def swap_ix(tmpl, user, u64a, u64b, fee_alt):
    """The template instruction with its trader replaced."""
    keys, wr, d = tmpl
    roles = user_roles(keys)
    uva = pda([b"user_volume_accumulator", user], PAMM)[0]
    new = {}
    for k, r in roles.items():
        if r == "user":
            new[k] = user
        elif r == "uva":
            new[k] = uva
        else:
            mint, prog = (keys[BASE_MINT], keys[BASE_PROG]) if r == "base" else (keys[QUOTE_MINT], keys[QUOTE_PROG])
            new[k] = ata(uva if r == "uva_quote" else user, mint, prog)
    metas = [(new.get(k, fee_alt.get(k, k)), w and k not in GLOBALS) for k, w in zip(keys, wr)]
    return PAMM, metas, d[:8] + u64a.to_bytes(8, "little") + u64b.to_bytes(8, "little") + d[24:]


def trader_accounts(cap, tmpl_pool, tmpl, user, base_amt, quote_amt):
    """Token accounts and volume accumulator a trader needs for one pool."""
    keys = tmpl[0]
    src = getattr(tmpl_pool, "proto", tmpl_pool)
    pk = src.buy[0] if tmpl is tmpl_pool.buy else src.sell[0]
    native = keys[QUOTE_MINT] == WSOL
    uva = pda([b"user_volume_accumulator", user], PAMM)[0]
    # The vaults have the layout of the trader's own accounts
    vault_b, vault_q = cap.get(pk[POOL_BASE]), cap.get(pk[POOL_QUOTE])
    out = {
        ata(user, keys[BASE_MINT], keys[BASE_PROG]): token_account(vault_b, keys[BASE_MINT], user, base_amt, False),
        ata(user, keys[QUOTE_MINT], keys[QUOTE_PROG]): token_account(vault_q, keys[QUOTE_MINT], user, quote_amt, native),
    }
    old_user, a = _G["accumulator"]
    out[uva] = Account(a.lamports, 0, a.owner, a.data.replace(old_user, user))
    if "uva_quote" in user_roles(pk).values() and ata(pda([b"user_volume_accumulator", pk[USER]], PAMM)[0], pk[QUOTE_MINT],
                                                      pk[QUOTE_PROG]) in pk:
        out[ata(uva, keys[QUOTE_MINT], keys[QUOTE_PROG])] = token_account(vault_q, keys[QUOTE_MINT], uva, 1_000_000, native)
    return out


def find_accumulator(cap):
    """(trader, account) of some captured user volume accumulator."""
    for keys, _, _ in cap.swaps:
        k = pda([b"user_volume_accumulator", keys[USER]], PAMM)[0]
        if k in keys and k in cap:
            return keys[USER], cap.get(k)
    sys.exit("no user volume accumulator in the capture")


BUDGET_IX = (BUDGET, [], b"\x02" + (400_000).to_bytes(4, "little"))
U64_MAX = 2**64 - 1


def leg(pool, sell, i, user, fee_alt, revert):
    """One swap of a fixed small share of the pool; a revert asks for an impossible price."""
    amt = pool.base_reserve // 200_000 + 1 + i % 977
    if sell:
        return swap_ix(pool.sell, user, amt, U64_MAX if revert else 0, fee_alt)
    if pool.buy[2][:8] == BUY_EXACT_IN:
        quote = pool.quote_reserve // 200_000 + 1 + i % 977
        return swap_ix(pool.buy, user, quote, U64_MAX if revert else 1, fee_alt)
    return swap_ix(pool.buy, user, amt, 1 if revert else pool.quote_reserve // 1000, fee_alt)


def lattice_pair(i, n):
    """Pools of transaction i.

    Each run of n/2 transactions pairs up all n pools at distance 1, 2 or
    3 in turn, so a run is as wide as the pools allow and every
    transaction depends on two transactions of the run before."""
    r, k = divmod(i, n // 2)
    d = 1 + r % 3
    a = k // d * 2 * d + k % d if d < 3 else 6 * k
    if r // 3 & 1:
        a += d
    return a % n, (a + d) % n


_G = {}


def _make(i):
    """Transaction i and the accounts of its trader."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    g = _G
    cap, pools, topo = g["cap"], g["pools"], g["topology"]
    seed = trader_seed(i)
    user = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    n = len(pools)
    revert = i % g["revert_every"] == g["revert_every"] - 1 if g["revert_every"] else False
    accs = {user: Account(1_000_000_000, 0, SYSTEM, b"")}
    fee_alt = g["fee_alts"][i % len(g["fee_alts"])]
    if topo == "venues":
        return _make_venues(i, seed, user, accs, revert)
    if g["disturb"] and i % g["disturb"] == g["disturb"] - 1:
        return _make_disturbance(i, seed, user, accs, fee_alt)
    if topo == "lattice":
        a, b = lattice_pair(i, n)
        legs = [(pools[a], True), (pools[b], False)]
    elif topo in ("wide", "wide-wsol"):
        legs = [(pools[i % n], bool(i // n & 1))]
    else:
        legs = [(pools[0], bool(i & 1))]
    ixs = [BUDGET_IX]
    for j, (p, sell) in enumerate(legs):
        t = p.sell if sell else p.buy
        have = trader_accounts(cap, p, t, user, p.base_reserve // 1000, p.quote_reserve // 100)
        for k, v in have.items():
            accs.setdefault(k, v)
        ixs.append(leg(p, sell, i, user, fee_alt, revert and j == len(legs) - 1))
    tab_key, tab_idx = g["tables"][i % len(g["tables"])]
    pb, wire = build_txn([seed], [user], ixs, g["blockhash"], tab_key, tab_idx)
    return pb, wire, [(k, encode_account(k, a)) for k, a in accs.items()]


def decoy():
    """(seed, address) of a token account that disturbances close and make into something else"""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    seed = hashlib.sha256(b"gauntlet decoy").digest()
    return seed, Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()


def _make_disturbance(i, seed, user, accs, fee_alt):
    """Uses a protocol fee account in some other way than to pay a fee into it, or
    names an account in its place that is a token account at the start of the
    block, closed later on, and then larger and no token account."""
    g = _G
    shared = [v for k, v in sorted(fee_alt.items()) if k in g["fee_atas"]]
    acc = shared[i // g["disturb"] // 5 % len(shared)]
    dseed, dkey = decoy()
    p = g["pools"][i % len(g["pools"])]
    seeds, signers = [seed], [user]
    kind = i // g["disturb"] % 5
    if kind == 0:  # lamports, then make the token amount agree
        ixs = [(SYSTEM, [(user, True), (acc, True)], b"\x02\0\0\0" + (1000 + i).to_bytes(8, "little")), (TOKEN, [(acc, True)], b"\x11")]
    elif kind == 1:  # an ordinary transfer
        mine = ata(user, WSOL, TOKEN)
        accs[mine] = token_account(g["cap"].get(p.proto.buy[0][POOL_QUOTE]), WSOL, user, 10**6, True)
        ixs = [(TOKEN, [(mine, True), (acc, True), (user, True)], b"\x03" + (77 + i).to_bytes(8, "little"))]
    elif kind == 2:  # only looks at it
        ixs = [(SYSTEM, [(user, True), (user, True)], b"\x02\0\0\0" + bytes(8)), (TOKEN, [(acc, False)], b"\x11")]
    elif kind == 3:
        seeds, signers = [seed, dseed], [user, dkey]
        ixs = [(TOKEN, [(dkey, True), (user, True), (dkey, True)], b"\x09"),
               (SYSTEM, [(user, True), (dkey, True)], b"\0\0\0\0" + (10**7).to_bytes(8, "little") + (400).to_bytes(8, "little") + TOKEN22)]
    else:
        for k, v in trader_accounts(g["cap"], p, p.buy, user, p.base_reserve // 1000, p.quote_reserve // 100).items():
            accs.setdefault(k, v)
        prog, metas, d = leg(p, False, i, user, fee_alt, False)
        metas[FEE_RCPT_ATA] = (dkey, True)
        ixs = [(prog, metas, d)]
    tab_key, tab_idx = g["tables"][i % len(g["tables"])]
    pb, wire = build_txn(seeds, signers, [BUDGET_IX, *ixs], g["blockhash"], tab_key, tab_idx)
    return pb, wire, [(k, encode_account(k, a)) for k, a in accs.items()]


# Venues of the two legs, in turn; every fourth transaction is the maker's
VENUE_PAIRS = (("whirl", "pamm"), ("pamm", "pump"), ("pamm", "whirl"), ("pump", "whirl"), ("pump", "pamm"), ("whirl", "pump"))


def venue_legs(i):
    """Pools that swap transaction i sells into and buys from.  The step over each
    venue's pools is odd, so that successive transactions pair them differently."""
    v = _G["venues"]
    a, b = VENUE_PAIRS[i % len(VENUE_PAIRS)]
    r = i // len(VENUE_PAIRS)
    pick = lambda n, k: v[n][(r * k + i % len(VENUE_PAIRS)) % len(v[n])]
    return pick(a, 1), pick(b, 3)


def _make_venues(i, seed, user, accs, revert):
    g = _G
    if i % 4 == 3 and i // 4 < len(g["maker"]):
        seeds, signers, ixs = g["maker"][i // 4]
        pb, wire = build_txn(seeds, signers, ixs, g["blockhash"], *g["maker_table"])
        return pb, wire, []
    n = i - (i + 1) // 4
    a, b = venue_legs(n)
    (ix1, acc1), (ix2, acc2) = a.leg(i, True, user, False), b.leg(i, False, user, revert)
    for k, v in (*acc1.items(), *acc2.items()):
        accs.setdefault(k, v)
    pb, wire = build_txn([seed], [user], [BUDGET_IX, ix1, ix2], g["blockhash"], *g["pair_tables"][a.key, b.key])
    return pb, wire, [(k, encode_account(k, a)) for k, a in accs.items()]


def lookup_table(tag, keys):
    key = hashlib.sha256(b"gauntlet table %d" % tag).digest()
    body = (1).to_bytes(4, "little") + b"\xff" * 8 + bytes(8) + b"\0" + b"\0" + bytes(32) + bytes(2)
    return key, Account(1_000_000_000, 0, ALT_PROG, body + b"".join(keys)), {k: i for i, k in enumerate(keys)}


def gen_main(args):
    cap = Capture(args.cap_dir, args.jobs)
    ranked = find_pools(cap)
    if not ranked:
        sys.exit("no pool with a usable buy and sell in the capture")
    if args.pool:
        want = b58dec(args.pool)
        ranked = [r for r in ranked if r[1].key == want] + [r for r in ranked if r[1].key != want]
    if args.topology == "serial":
        pools = [ranked[0][1]]
    elif args.topology in ("lattice", "venues"):
        pools = [p for _, p in ranked[:args.pools or 16]]
        if len(pools) < (args.pools or 16):
            sys.exit(f"only {len(pools)} pools have both templates")
    else:
        pools = [clone_pool(cap, ranked[0][1], i, args.topology == "wide-wsol") for i in range(args.pools or 256)]
    for p in pools:
        get = lambda k: p.accounts.get(k) or cap.get(k)
        p.base_reserve = token_amount(get(p.buy[0][POOL_BASE]))
        p.quote_reserve = token_amount(get(p.buy[0][POOL_QUOTE]))

    world, tables = {}, []
    fee_alts = [{}]
    if args.topology in ("lattice", "wide-wsol", "venues"):
        fee_alts = fee_recipient_choices(cap, pools, world)

    seed_path = cap.paths[0]
    with open(seed_path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as b:
        bank = next(v for f, v in fields(b, 0, len(b)) if f == 6)
        bank = b[bank[0]:bank[1]]
        base_accounts = {}
        for f, v in fields(b, 0, len(b)):
            if f == 2:
                key = next(b[u[0]:u[1]] for g, u in fields(b, *v) if g == 1)
                base_accounts[key] = b[v[0]:v[1]]
    blockhash = [bank[u[0]:u[1]] for f, u in fields(bank, 0, len(bank)) if f == 1][-1]
    blockhash = next(blockhash[u[0]:u[1]] for g, u in fields(blockhash, 0, len(blockhash)) if g == 1)
    slot = next(u for f, u in fields(bank, 0, len(bank)) if f == 4)

    if args.topology == "venues":
        _G.update(fee_alts=fee_alts, venues={"pamm": [PumpSwapPool(cap, p) for p in pools], "whirl": find_whirlpools(cap)[:8],
                                             "pump": find_curves(cap)[:8]},
                  maker=maker_updates(cap, args.txns // 4, world))
        if not all(_G["venues"].values()):
            sys.exit("no usable pool of one of the venues in the capture")
        need = {}
        for n in range(args.txns):
            a, b = venue_legs(n)
            need.setdefault((a.key, b.key), list(dict.fromkeys(a.static() + b.static())) if (a.key, b.key) not in need else None)
        tables = [*enumerate(need.values()), (len(need), list(dict.fromkeys(
            k for _, signers, ixs in _G["maker"] for _, metas, _ in ixs for k, _ in metas if k not in signers)))]
    elif args.topology in ("wide", "wide-wsol"):
        for i, p in enumerate(pools):
            tables.append((i, static_keys([p], fee_alts)))
    else:
        tables.append((0, static_keys(pools, fee_alts)))
    tabs = []
    for tag, keys in tables:
        if len(keys) > 256:
            sys.exit(f"{len(keys)} addresses do not fit a lookup table")
        key, acc, idx = lookup_table(tag, keys)
        world[key] = acc
        tabs.append((key, idx))
        for k in keys:
            if k in cap:
                world.setdefault(k, cap.get(k))
    if args.topology == "venues":
        _G.update(pair_tables=dict(zip(need, tabs)), maker_table=tabs[-1])
    for p in pools:
        world.update(p.accounts)
    for prog in (PAMM, PUMP, TOKEN, TOKEN22, ATA_PROG, FEES) + ((WHIRL, DAMM, MEMO) if args.topology == "venues" else ()):
        a = cap.get(prog)
        world[prog] = a
        if len(a.data) == 36:
            world[a.data[4:36]] = cap.get(a.data[4:36])

    if args.disturb:
        seed, key = decoy()
        world[key] = token_account(cap.get(pools[0].proto.buy[0][POOL_QUOTE]), WSOL, key, 0, True)
    _G.update(disturb=args.disturb, fee_atas={ata(k, WSOL, TOKEN) for k in fee_alts[0]})
    _G.update(cap=cap, pools=pools, topology=args.topology, blockhash=blockhash, tables=tabs,
              fee_alts=fee_alts, revert_every=args.revert_every, accumulator=find_accumulator(cap))
    accounts = {k: pb_bytes(2, v) for k, v in base_accounts.items()}
    accounts.update((k, encode_account(k, a)) for k, a in world.items())
    txns, wires = [], []
    with ProcessPoolExecutor(args.jobs, mp_context=multiprocessing.get_context("fork")) as ex:  # inherits _G
        for pb, wire, accs in ex.map(_make, range(args.txns), chunksize=64):
            txns.append(pb)
            wires.append(wire)
            for k, a in accs:
                accounts.setdefault(k, a)

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / f"block-{slot}.blockctx", "wb") as fh:
        for t in txns:
            fh.write(t)
        for a in accounts.values():
            fh.write(a)
        fh.write(pb_bytes(6, bank))
    with open(out / f"block-{slot}.wire", "wb") as fh:
        fh.write(b"SVMWIRE1")
        for w in wires:
            fh.write(len(w).to_bytes(2, "little") + w)
    info = {"topology": args.topology, "slot": slot, "txns": len(txns), "accounts": len(accounts),
            "pools": [b58enc(p.key) for p in pools[:16]], "pool_cnt": len(pools),
            "template_pool": b58enc(ranked[0][1].key), "revert_every": args.revert_every,
            "max_wire": max(map(len, wires)), "fee_choices": len(fee_alts),
            "wire_sha256": hashlib.sha256(b"".join(wires)).hexdigest()}
    (out / "world.json").write_text(json.dumps(info, indent=1))
    print(json.dumps(info))


def fee_recipients(cap):
    """The protocol fee recipients the program accepts for an ordinary pool."""
    cfg = cap.get(pda([b"global_config"], PAMM)[0]).data
    return [cfg[57 + 32 * i:89 + 32 * i] for i in range(8)]


def fee_recipient_choices(cap, pools, world):
    """Substitutions of both fee recipients, one per choice.

    A trader names any accepted recipient, and traders spread over them,
    so a block writes about eight sets of fee accounts.  A recipient's
    token account that the capture never touched gets a copied layout."""
    trailing = {}
    for keys, wr, _ in cap.swaps:
        if keys[QUOTE_MINT] == WSOL and wr[-1] and keys[-1] in cap and ata(keys[-2], WSOL, TOKEN) == keys[-1]:
            trailing[keys[-2]] = trailing.get(keys[-2], 0) + 1
    first, second = fee_recipients(cap), sorted(trailing, key=lambda k: (-trailing[k], k))[:8]
    proto = cap.get(pools[0].buy[0][FEE_RCPT_ATA])
    used1 = {t[0][FEE_RCPT] for p in pools for t in (p.buy, p.sell)}
    used2 = {t[0][-2] for p in pools for t in (p.buy, p.sell)}
    out = []
    for i in range(8):
        m = {}
        for used, src in ((used1, first), (used2, second)):
            r = src[i % len(src)]
            t = ata(r, WSOL, TOKEN)
            if t not in cap:
                world[t] = token_account(proto, WSOL, r, 0, True)
            for u in used:
                m[u], m[ata(u, WSOL, TOKEN)] = r, t
        out.append(m)
    return out


def static_keys(pools, fee_alts):
    """Addresses a lookup table holds: everything no trader owns, except programs that are invoked."""
    keys = {}
    for p in pools:
        for t in (p.buy, p.sell):
            roles = user_roles(t[0])
            for k in t[0]:
                if k not in roles:
                    keys[k] = 1
    for m in fee_alts:
        for k in m.values():
            keys[k] = 1
    keys.pop(PAMM, None)
    return list(keys)


# ---------------------------------------------------------------------------
# Running and checking
# ---------------------------------------------------------------------------


def run_main(args):
    world = Path(args.world)
    info = json.loads((world / "world.json").read_text())
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("EMBERDANCER_")}
    env.update(EMBERDANCER_SYNTH_UNCAPPED="1", EMBERDANCER_WAVE_SCHED="1", EMBERDANCER_SIGVERIFY="1",
               EMBERDANCER_VM_REPORT="1", EMBERDANCER_EXEC_WORKERS=str(args.workers))
    if args.exec_cpus:
        env["EMBERDANCER_EXEC_CPUS"] = args.exec_cpus
    if args.jit_cpus:
        env["EMBERDANCER_JIT_CPUS"] = args.jit_cpus
    if args.config == "interp":
        env["EMBERDANCER_VM_MODE"] = "interp"
    else:
        env.update(EMBERDANCER_VM_MODE="tiered", EMBERDANCER_TRJITT_LIB=args.jit_lib)
        if args.config == "jit-token":
            env["EMBERDANCER_TOKEN_FASTPATH"] = "1"
        elif args.config == "jit-verify":
            env["EMBERDANCER_VERIFY_TOKEN_FASTPATH"] = "1"
    for kv in args.env:
        k, _, v = kv.partition("=")
        env[k] = v
    name = args.name or f"{args.config}-w{args.workers}"
    env["TMPDIR"] = str(out / f"{name}.tmp")
    Path(env["TMPDIR"]).mkdir(exist_ok=True)
    cmd = [sys.executable, str(Path(__file__).with_name("bench_spans.py")), "--worker", "--synth-chain", "--so", args.so,
           "--cap-dir", str(world), "--start-slot", str(info["slot"]), "--slot-count", "1",
           "--out-json", str(out / f"{name}.json")]
    if args.config != "interp" or args.warm:
        cmd.append("--warm")
    if args.counters:
        cmd.append("--counters")
    env["EMBERDANCER_TXN_TRACE"] = "1"  # printed after the block, outside every timer
    subprocess.run(cmd, env=env, timeout=args.timeout, check=True)
    add_trace(out / f"{name}.json", Path(env["TMPDIR"]), info, args)


def add_trace(path, tmp, info, args):
    """Adds what the harness printed (units, results, token transfer counts) to a run's JSON."""
    log = max(tmp.glob("*/harness_stderr.log"), key=lambda p: p.stat().st_mtime).read_text(errors="replace")
    cu = failed = seen = 0
    trace = hashlib.sha256()
    for line in log.splitlines():
        if line.startswith("txn_trace "):
            w = line.split()
            f = dict(zip(w[1::2], w[2::2]))
            cu += int(f["cu"])
            failed += f["res"] != "0"
            seen += 1
            trace.update(line.encode())
    if seen % info["txns"] or not seen:
        sys.exit(f"{seen} traced transactions in a block of {info['txns']}")
    j = json.loads(path.read_text())
    j["gauntlet"] = {"topology": info["topology"], "txns": info["txns"], "config": args.config, "workers": args.workers,
                     "executed_cu": cu, "failed": failed, "trace_sha256": trace.hexdigest(),
                     "token": next((x for x in log.splitlines() if x.startswith("token transfers")), "")}
    path.write_text(json.dumps(j, indent=1))


def check_main(args):
    """Every run of one world must give the same block effects."""
    seen = {}
    for p in args.json:
        s = json.loads(Path(p).read_text())["slots"]
        seen.setdefault(tuple((x["slot"], x["bank_hash"], x["effects_sha256"]) for x in s), []).append(p)
    for k, v in seen.items():
        print(k[0][1], k[0][2][:16], len(v), "runs")
    if len(seen) != 1:
        sys.exit("runs disagree")


STAGES = ("load_ms", "texec_ms", "vm_setup_ms", "vm_commit_ms", "cpi_setup_ms", "cpi_commit_ms", "commit_ms", "sched_ms", "idle_ms")


def report_main(args):
    """One table per world: the fastest run of each configuration (file name without -wN and -rN)."""
    worlds = {}
    for p in args.json:
        j = json.loads(Path(p).read_text())
        g, x = j["gauntlet"], j["slots"][0]
        same = (x["bank_hash"], x["effects_sha256"], g["trace_sha256"])
        w = worlds.setdefault((g["topology"], g["txns"]), {"same": same, "cfg": {}})
        if w["same"] != same:
            sys.exit(f"{p} disagrees with the other runs of its world")
        label = re.sub(r"(-w\d+)?(-r\d+)?$", "", Path(p).stem)  # rounds of one run differ in -rN
        w["cfg"].setdefault((label, g["workers"]), []).append((x["wave"]["exec_ms"], x, g, j["load_before"][0]))
    for (topo, n), w in sorted(worlds.items()):
        runs = sum(len(v) for v in w["cfg"].values())
        g = next(iter(w["cfg"].values()))[0][2]
        x = next(iter(w["cfg"].values()))[0][1]
        print(f"\n### {topo}, {n} transactions\n")
        print(f"{g['executed_cu'] / 1e6:.0f} M CU executed, {g['failed']} transactions fail their price limit, "
              f"dependency depth {x['wave']['waves']}, widest wave {x['wave']['max_w']}. "
              f"{runs} runs, one result: bank hash `{w['same'][0]}`.\n")
        print("| Configuration | Workers | Runs | Execution ms, best (worst) | us/tx | tx/s | ns/CU | GCU/s | Whole block ms | Load |")
        print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
        for (cfg, k), v in sorted(w["cfg"].items(), key=lambda q: (q[0][1], q[0][0])):
            v.sort(key=lambda q: q[0])
            ms, x, g, load = v[0]
            whole = min(q[1]["runtime_ms"] for q in v)
            print(f"| {cfg} | {k} | {len(v)} | {ms:.1f} ({v[-1][0]:.1f}) | {ms * 1e3 / n:.1f} | {n / ms * 1e3:,.0f} | "
                  f"{ms * 1e6 / g['executed_cu']:.3f} | {g['executed_cu'] / ms / 1e6:.2f} | {whole:.1f} | {load:.0f} |")
        if args.stages:
            print("\nCumulative over workers, ms: " + ", ".join(STAGES))
            for (cfg, k), v in sorted(w["cfg"].items(), key=lambda q: (q[0][1], q[0][0])):
                st = v[0][1].get("stage", {})
                print(f"  {cfg} w{k}: " + " ".join(f"{st.get(z, 0):.1f}" for z in STAGES) + f"  {v[0][2]['token']}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gen")
    g.add_argument("--cap-dir", required=True)
    g.add_argument("--out-dir", required=True)
    g.add_argument("--topology", choices=("serial", "lattice", "wide", "wide-wsol", "venues"), required=True)
    g.add_argument("--txns", type=int, required=True)
    g.add_argument("--pools", type=int, default=0)
    g.add_argument("--pool", default="", help="template pool address")
    g.add_argument("--revert-every", type=int, default=6, help="every Nth swap fails its price limit; 0 for none")
    g.add_argument("--disturb", type=int, default=0, help="wide-wsol: every Nth transaction uses a shared fee account in another way")
    g.add_argument("--jobs", type=int, default=6)
    g.set_defaults(fn=gen_main)
    r = sub.add_parser("run")
    r.add_argument("--world", required=True)
    r.add_argument("--so", required=True)
    r.add_argument("--out-dir", required=True)
    r.add_argument("--config", choices=("interp", "jit", "jit-token", "jit-verify"), required=True)
    r.add_argument("--name", default="")
    r.add_argument("--jit-lib", default="")
    r.add_argument("--workers", type=int, default=1)
    r.add_argument("--exec-cpus", default="")
    r.add_argument("--jit-cpus", default="")
    r.add_argument("--warm", action="store_true")
    r.add_argument("--counters", action="store_true", help="user instructions and cycles, see bench_spans.py; one worker only")
    r.add_argument("--timeout", type=int, default=600)
    r.add_argument("env", nargs="*", help="extra NAME=VALUE for the harness")
    r.set_defaults(fn=run_main)
    c = sub.add_parser("check")
    c.add_argument("json", nargs="+")
    c.set_defaults(fn=check_main)
    t = sub.add_parser("report")
    t.add_argument("json", nargs="+")
    t.add_argument("--stages", action="store_true")
    t.set_defaults(fn=report_main)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
