#!/usr/bin/env python3
"""What a block's critical path would be if some uses of an account did not
have to wait for each other.

  critical_path_whatif.py native.bin [RELAX ...] [--scale PROGRAM=FACTOR]

native.bin comes from EMBERDANCER_WORKLOAD_CENSUS=1 (see
workload_census.py).  Every transaction takes as long as it was measured
to take.  Two transactions are ordered if both name an account and one
of them locks it for writing, except that a use which RELAX names does
not have to wait for another such use of the same account, nor for those
that only read it before (what it changes is written later).  Whoever
reads or writes the account next waits for all of them:

  payer    the fee payer, if no instruction names it
  unnamed  another account no instruction names, which is not waited for
           at all
  token    a token account of which nothing but the amount and the
           lamports changed, and neither fell
  sol      a System account without a change but more lamports
  same     an account of any other kind that was left as it was
  failed   any account of a transaction that failed, but for the payer

These are ceilings.  What a transaction does to an account is taken from
the recording, which a scheduler does not have, and nothing is charged
for finding out or for running a transaction again.

--scale multiplies the time of all transactions with an instruction of
PROGRAM, for example to stand for kept paths.
"""
import argparse
import heapq
import struct

from workload_census import DATA, LAMPORTS, LOCKED, META, b58

TOKEN = {"TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"}
SYSTEM = "1" * 32
RELAX = ("payer", "unnamed", "token", "sol", "same", "failed")
WRITE, READ, SHARE, IGNORE = range(4)


def signed(x):
    return x - (1 << 64) if x >> 63 else x


class Txn:
    __slots__ = ("failed", "barrier", "us", "accts", "progs", "moved", "named")


def blocks(path, keys):
    data, pos, txns, khz = memoryview(open(path, "rb").read()), 0, None, 1
    while pos < len(data):
        typ, sz = struct.unpack_from("<II", data, pos)
        body = data[pos + 8:pos + 8 + sz]
        pos += 8 + sz
        if typ == 1:
            keys.append(b58(bytes(body)))
        elif typ == 2:
            if txns is not None:
                yield txns
            txns, khz = [], struct.unpack("<3Q", body)[2]
        elif typ == 3:
            q, t = body.cast("Q"), Txn()
            n, instrs = q[0] >> 32, q[0] & 0xffffffff
            t.failed, t.barrier, t.us = q[1] >> 32 & 1, q[1] >> 33 & 1, q[3] * 1e6 / khz
            t.accts = [(q[4 + 2 * i] >> 32, q[4 + 2 * i] & 0xffffffff, q[5 + 2 * i] >> 32) for i in range(n)]
            t.progs = list(q[4 + 2 * n:4 + 2 * n + instrs])
            txns.append(t)
        elif typ == 6:
            q, t = body.cast("Q"), txns[-1]
            n = len(t.accts)
            t.moved = [(signed(q[3 * i]), signed(q[3 * i + 1]), q[3 * i + 2]) for i in range(n)]
            t.named, k = set(), 3 * n
            for _ in t.progs:
                cnt, w = q[k] >> 32, ((q[k] >> 32) + 7) // 8
                t.named.update(b"".join(struct.pack("<Q", x) for x in q[k + 2:k + 2 + w])[:cnt])
                k += 2 + w
    if txns is not None:
        yield txns


def use(keys, t, i, relax):
    key, owner, flags = t.accts[i]
    if not flags & LOCKED:
        return READ
    lamports, amount, amount_only = t.moved[i]
    owner = keys[owner] if owner != 0xffffffff else ""
    if i == 0:
        return SHARE if "payer" in relax and 0 not in t.named else WRITE
    if "unnamed" in relax and i not in t.named:
        return IGNORE
    if "failed" in relax and t.failed:
        return SHARE
    if "token" in relax and owner in TOKEN and not flags & META and (not flags & DATA or amount_only) and amount >= 0 and lamports >= 0:
        return SHARE
    if "sol" in relax and owner == SYSTEM and not flags & (META | DATA) and lamports >= 0:
        return SHARE
    if "same" in relax and owner not in TOKEN and not flags & (LAMPORTS | META | DATA):
        return SHARE
    return WRITE


def depend(keys, txns, relax):
    """For each transaction, those it waits for."""
    last, preds, bar = {}, [], -1
    for i, t in enumerate(txns):
        ps = {bar} if bar >= 0 else set()
        for j in range(len(t.accts)):
            u = use(keys, t, j, relax)
            if u == IGNORE:
                continue
            e = last.setdefault(t.accts[j][0], (-1, [], []))
            if e[0] >= 0:
                ps.add(e[0])
            if u == WRITE:
                ps.update(e[1])
            if u != SHARE:
                ps.update(e[2])
            if u == WRITE:
                last[t.accts[j][0]] = (i, [], [])
            else:
                e[1 if u == READ else 2].append(i)
        if t.barrier:
            ps.update(range(max(bar, 0), i))
            bar = i
        preds.append(ps)
    return preds


def makespan(us, preds, workers):
    n = len(us)
    succ, deg, tail = [[] for _ in us], [len(p) for p in preds], [0.0] * n
    for i, ps in enumerate(preds):
        for p in ps:
            succ[p].append(i)
    for i in range(n - 1, -1, -1):
        tail[i] = us[i] + max((tail[s] for s in succ[i]), default=0.0)
    ready = [(-tail[i], i) for i in range(n) if not deg[i]]
    heapq.heapify(ready)
    run, now = [], 0.0
    while ready or run:
        while ready and len(run) < workers:
            i = heapq.heappop(ready)[1]
            heapq.heappush(run, (now + us[i], i))
        now, i = heapq.heappop(run)
        for s in succ[i]:
            deg[s] -= 1
            if not deg[s]:
                heapq.heappush(ready, (-tail[s], s))
    return max(tail, default=0.0), now


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("record")
    ap.add_argument("relax", nargs="*", metavar="RELAX", help=", ".join(RELAX))
    ap.add_argument("--scale", default="", metavar="PROGRAM=FACTOR")
    ap.add_argument("--workers", type=int, default=8)
    a = ap.parse_args()
    if set(a.relax) - set(RELAX):
        ap.error("RELAX is one of " + ", ".join(RELAX))
    prog, _, factor = a.scale.partition("=")
    keys, cnt, serial, crit, span = [], 0, 0.0, 0.0, 0.0
    for txns in blocks(a.record, keys):
        us = [t.us * (float(factor) if prog and any(keys[t.accts[p][0]] == prog for p in t.progs) else 1.0) for t in txns]
        c, m = makespan(us, depend(keys, txns, set(a.relax)), a.workers)
        cnt, serial, crit, span = cnt + len(txns), serial + sum(us), crit + c, span + m
    print(f"{' '.join(a.relax) or 'locks'}: {cnt:,} transactions, one after the other {serial / 1e3:,.0f} ms, "
          f"longest chains {crit / 1e3:,.0f} ms, on {a.workers} workers {span / 1e3:,.0f} ms")


if __name__ == "__main__":
    main()
