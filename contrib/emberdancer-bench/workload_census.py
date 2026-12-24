#!/usr/bin/env python3
"""Reads what EMBERDANCER_WORKLOAD_CENSUS=1 recorded and prints the tables
of docs/MAINNET_WORKLOAD_200SLOT.md.

  workload_census.py native.bin [--words words.bin]

native.bin comes from a run with native code and gives calls, times and
chains.  words.bin comes from a run with EMBERDANCER_EDGE_CENSUS=2 as
well, which interprets everything and also records which 8-byte words of
account data every transaction read and wrote.  --words needs numpy.

The file is a sequence of records, each with a header of two 32-bit
numbers, type and size in bytes.  All numbers are little endian.

  1  a public key.  Keys are numbered from 0 in the order they appear.
  2  a block: slot, transactions, clock ticks per ms * 1000 (3 x u64)
  3  a transaction of the last block, in block order, as 64-bit words
     (hi:lo are 32-bit halves):
       accounts:instructions
       flags (1 failed, 2 barrier):words
       compute units
       ticks to load, execute and commit
       per account   key:owner, use:0
                     use: 1 lamports changed, 2 size or owner changed,
                     4 data changed, 8 given to a builtin program,
                     16 locked for writing; owner ~0 is unknown
       per instruction, the account index of its program
       per word      account:kind|index, kind in bits 28 to 31:
                     1 read before it was fully written, 2 written,
                     4 partly written, 8 changed
  6  more about the transaction before it, for critical_path_whatif.py:
       per account      change of the lamports, change of the word where a
                        token account has its amount, 1 if no other data
                        changed
       per instruction  accounts:data size, the first 8 bytes of the
                        data, the accounts' indices, eight to a word
  5  a longest dependency chain, last transaction first: kind (0 by
     time, 1 by number of transactions), then transaction indices
  4  text: what each program did (fd_exec_workload_write)
"""

import argparse
from collections import Counter, defaultdict
import struct

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
LAMPORTS, META, DATA, NATIVE, LOCKED = 1, 2, 4, 8, 16


def b58(raw):
    n, s = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + s


class Txn:
    __slots__ = ("accts", "progs", "failed", "barrier", "cu", "us", "words")


class Block:
    __slots__ = ("slot", "txns", "chain", "khz")


def blocks(path, keys, text, want_words=False):
    """Yields the blocks of a record; keys and text are filled on the way."""
    data = memoryview(open(path, "rb").read())
    pos, blk = 0, None
    while pos < len(data):
        typ, sz = struct.unpack_from("<II", data, pos)
        body = data[pos + 8:pos + 8 + sz]
        pos += 8 + sz
        if typ == 1:
            keys.append(b58(bytes(body)))
        elif typ == 2:
            if blk:
                yield blk
            blk = Block()
            blk.slot, _, khz = struct.unpack("<3Q", body)
            blk.khz, blk.txns, blk.chain = khz, [], {}
        elif typ == 3:
            q = body.cast("Q")
            t = Txn()
            n, instrs, words = q[0] >> 32, q[0] & 0xffffffff, q[1] & 0xffffffff
            t.failed, t.barrier = q[1] >> 32 & 1, q[1] >> 33 & 1
            t.cu, t.us = q[2], q[3] * 1e6 / blk.khz
            # (key, owner, use)
            t.accts = [(q[4 + 2 * i] >> 32, q[4 + 2 * i] & 0xffffffff, q[5 + 2 * i] >> 32) for i in range(n)]
            p = 4 + 2 * n
            t.progs = [t.accts[i][0] for i in q[p:p + instrs]]
            t.words = q[p + instrs:p + instrs + words] if want_words else None
            blk.txns.append(t)
        elif typ == 5:
            q = body.cast("Q")
            blk.chain[q[0]] = list(q[1:])[::-1]
        elif typ == 4:
            text.append(bytes(body).decode())
    if blk:
        yield blk


PROGRAMS = {
    "11111111111111111111111111111111": ("System", "builtin"),
    "ComputeBudget111111111111111111111111111111": ("Compute budget", "builtin"),
    "Vote111111111111111111111111111111111111111": ("Vote", "vote"),
    "Stake11111111111111111111111111111111111111": ("Stake", "vote"),
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA": ("SPL Token", "token"),
    "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb": ("Token-2022", "token"),
    "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL": ("Associated Token", "token"),
    "dammHkt7jmytvbS3nHTxQNEcP59aE57nxwV21YdqEDN": ("prop AMM dammHkt7", "prop"),
    "BiSoNHVpsVZW2F7rx2eQ59yQwKxzU5NvBcmKshCSUypi": ("BisonFi", "prop"),
    "TessVdML9pBGgG9yGks7o4HewRaXVAMuoVj4x83GLQH": ("Tessera", "prop"),
    "9H6tua7jkLhdm3w8BvgpTn5LZNU7g4ZynDmCiNN3q6Rp": ("HumidiFi", "prop"),
    "SV2EYYJyRz2YhfXwXnhNAevDEui5Q6yrfyo13WtupPF": ("SolFi V2", "prop"),
    "SoLFiHG9TfgtdUXUjWAxi3LtvYuFyDLVhBWxdMZxyCe": ("SolFi", "prop"),
    "ZERor4xhbUycZ6gb9ntrhqscUcZmAbQDjEAtCf4hbZY": ("ZeroFi", "prop"),
    "goonERTdGsjnkZqWuVjs73BZ3Pb9qoCUdBUL17BnS5j": ("GoonFi", "prop"),
    "obriQD1zbpyLz95G5n7nJe6a4DPjpFwa5XYPoNm113y": ("Obric", "prop"),
    "pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA": ("PumpSwap", "pool"),
    "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P": ("Pump.fun", "pool"),
    "pfeeUxB6jkeY1Hxd7CsFCAjcbHA9rWtchMGdZ6VojVZ": ("Pump fees", "pool"),
    "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc": ("Orca Whirlpool", "pool"),
    "CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK": ("Raydium CLMM", "pool"),
    "CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C": ("Raydium CPMM", "pool"),
    "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8": ("Raydium AMM v4", "pool"),
    "LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo": ("Meteora DLMM", "pool"),
    "cpamdpZCGKUy5JxQXB4dcpGPiikHawvSWAd6mEn1sGG": ("Meteora DAMM v2", "pool"),
    "REALQqNEomY6cQGZJUGwywTBD2UmDT32rZcNnfxQ5N2": ("Byreal CLMM", "pool"),
    "HpNfyc2Saw7RKkQd8nEL4khUcuPhQ7WwY1B2qjx8jxFq": ("PancakeSwap CLMM", "pool"),
    "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4": ("Jupiter v6", "router"),
    "DF1ow4tspfHX9JwWJsAb9epbkA8hmpSEAtxXy1V27QBH": ("DFlow", "router"),
    "T1TANpTeScyeqVzzgNViGDNrkQ6qHz9KrSBS4aNXvGT": ("Titan", "router"),
    "proVF4pMXVaYqmy4NjniPh4pqKNfMmsihgd4wdkCX3u": ("OKX router", "router"),
}
TIPS = {"96gYZGLnJYVFmbjzopPSU6QiEV5fGqZNyN9nmNhvrZU5", "HFqU5x63VTqvQss8hp11i4wVV8bD44PvwucfZ2bU7gRe",
        "Cw8CFyM9FkoMi7K7Crf6HNQqf4uEMzpKw6QNghXLvLkY", "ADaUMid9yfUytqMBgopwjb2DTLSokTSzL1zt6iGPaS49",
        "DfXygSm4jCyNCybVYYK6DwvWqjKee8pbDmJGcLWNDXjh", "ADuUkR4vqLUMWXxW9gh6D6L8pMSawimctcNZ5pGwDcEt",
        "DttWaMuVvTiduZRnguLF7jNxTgiMBZ1hyAumKUiL2KRL", "3AVi9Tg9Uo68tJfuvoKvqKNWKkC5wPdSSdeBnizKZ6jT"}
CATS = ("prop AMM state", "pool state", "router state", "other program state", "token account", "vote or stake account",
        "tip account", "fee payer's own chain", "other System account", "barrier")
BUCKETS = ((2, 3), (4, 7), (8, 15), (16, 31), (32, 63), (64, 10**9))


def bucket_name(b):
    return f"{b[0]}+" if b[1] > 10**6 else f"{b[0]}-{b[1]}"


class Census:
    def __init__(self, path, want_words=False):
        self.keys, self.text, self.owner = [], [], {}
        self.blocks = []
        for b in blocks(path, self.keys, self.text, want_words):
            for t in b.txns:
                for k, o, _ in t.accts:
                    if o != 0xffffffff:
                        self.owner[k] = o
            self.blocks.append(b)

    def owner_key(self, k):
        o = self.owner.get(k)
        return self.keys[o] if o is not None else "?"

    def name(self, program):
        return PROGRAMS.get(program, (f"`{program[:8]}`", ""))[0]

    def category(self, k, p, s):
        """What kind of account k is on the edge between transactions p and s"""
        key, own = self.keys[k], self.owner_key(k)
        if key in TIPS:
            return "tip account"
        if own == "11111111111111111111111111111111" or own == "?":
            return "fee payer's own chain" if p.accts[0][0] == k == s.accts[0][0] else "other System account"
        kind = PROGRAMS.get(own, ("", ""))[1]
        return {"prop": "prop AMM state", "pool": "pool state", "router": "router state", "token": "token account",
                "vote": "vote or stake account"}.get(kind, "other program state")

    @staticmethod
    def shared(p, s):
        """Accounts that order s after p"""
        a = {k: u for k, _, u in p.accts}
        return [k for k, _, u in s.accts if k in a and (u | a[k]) & LOCKED]

    def edge(self, p, s):
        """Category of the edge and the accounts behind it.  If there are
        several kinds, the first of CATS names it."""
        sh = self.shared(p, s)
        if not sh:
            return "barrier", sh
        return min((self.category(k, p, s) for k in sh), key=CATS.index), sh


def programs(c):
    prog, sysc = {}, defaultdict(dict)
    for line in c.text[0].splitlines():
        w = line.split()
        if w[0] == "program":
            prog[w[1]] = {w[i]: float(w[i + 1]) for i in range(2, len(w), 2)}
        else:
            sysc[w[1]][w[2]] = {w[i]: float(w[i + 1]) for i in range(3, len(w), 2)}
    return prog, sysc


GROUPS = (("memcpy", ("sol_memcpy_",)), ("memmove", ("sol_memmove_",)), ("memset", ("sol_memset_",)), ("memcmp", ("sol_memcmp_",)),
          ("CPI", ("sol_invoke_signed_c", "sol_invoke_signed_rust")), ("find PDA", ("sol_try_find_program_address",)),
          ("create PDA", ("sol_create_program_address",)),
          ("hash and curve", ("sol_sha256", "sol_keccak256", "sol_sha512", "sol_blake3", "sol_poseidon", "sol_secp256k1_recover",
                              "sol_alt_bn128_group_op", "sol_alt_bn128_compression", "sol_curve_validate_point", "sol_curve_group_op",
                              "sol_curve_multiscalar_mul", "sol_big_mod_exp")),
          ("sysvar", ("sol_get_clock_sysvar", "sol_get_rent_sysvar", "sol_get_sysvar", "sol_get_epoch_schedule_sysvar",
                      "sol_get_last_restart_slot", "sol_get_epoch_rewards_sysvar", "sol_get_epoch_stake")),
          ("log", ("sol_log_", "sol_log_64_", "sol_log_data", "sol_log_pubkey", "sol_log_compute_units_")))


def report_programs(c):
    prog, sysc = programs(c)
    cu = sum(p["cu"] for p in prog.values())
    us = sum(p["us"] for p in prog.values())
    n = sum(len(b.txns) for b in c.blocks)
    print(f"\n{len(c.blocks)} slots, {n:,} transactions, {len(prog)} programs, {cu / 1e9:.3f} B units executed, {us / 1e6:.2f} s in instructions.\n")
    print("| # | Program | Top level | CPI | VM | Direct | M units | % units | ms | % time | us per call | ns per unit |")
    print("|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    top = sorted(prog, key=lambda k: -prog[k]["us"])[:30]
    for i, k in enumerate(top):
        p = prog[k]
        calls = p["top"] + p["cpi"]
        label = PROGRAMS[k][0] + f" `{k[:6]}`" if k in PROGRAMS else f"`{k}`"
        print(f"| {i + 1} | {label} | {p['top']:,.0f} | {p['cpi']:,.0f} | {p['vm']:,.0f} | {p['direct']:,.0f} | {p['cu'] / 1e6:,.1f} | "
              f"{100 * p['cu'] / cu:.1f} | {p['us'] / 1e3:,.0f} | {100 * p['us'] / us:.1f} | {p['us'] / calls:.1f} | "
              f"{p['us'] * 1e3 / p['cu'] if p['cu'] else 0:.2f} |")
    rest = [k for k in prog if k not in top]
    print(f"\nThe other {len(rest)} programs: {100 * sum(prog[k]['cu'] for k in rest) / cu:.1f}% of units, {100 * sum(prog[k]['us'] for k in rest) / us:.1f}% of time.\n")
    print("| Program | " + " | ".join(g for g, _ in GROUPS) + " |")
    print("|---|" + "---:|" * len(GROUPS))
    for k in top:
        cells = [sum(sysc[k].get(x, {}).get("calls", 0) for x in names) for _, names in GROUPS]
        print(f"| {c.name(k)} | " + " | ".join(f"{x:,.0f}" if x else "" for x in cells) + " |")
    total = defaultdict(lambda: defaultdict(float))
    for k in sysc:
        for x, v in sysc[k].items():
            for f in v:
                total[x][f] += v[f]
    print("\n| Syscall | Calls | From native code | From the region table | ms | ns each |")
    print("|---|---:|---:|---:|---:|---:|")
    for x, v in sorted(total.items(), key=lambda q: -q[1]["us"]):
        nat = v["calls"] - v["interp"]
        if v["calls"] >= 1000 or v["us"] >= 1000:
            print(f"| `{x}` | {v['calls']:,.0f} | {nat:,.0f} | {v['direct']:,.0f} | {v['us'] / 1e3:.1f} | {v['us'] * 1e3 / nat if nat else 0:,.0f} |")


def report_chains(c):
    for kind, title in ((1, "by number of transactions"), (0, "by time")):
        edges, us, acct, acct_us, sole = Counter(), Counter(), Counter(), Counter(), Counter()
        head_us = txns = 0
        runs, run_txns = Counter(), Counter()
        for b in c.blocks:
            chain = b.chain.get(kind, [])
            txns += len(chain)
            if chain:
                head_us += b.txns[chain[0]].us
            cur, length = set(), 1
            def close():
                for q in BUCKETS:
                    if q[0] <= length <= q[1]:
                        runs[q] += 1
                        run_txns[q] += length
            for p, s in zip(chain, chain[1:]):
                P, S = b.txns[p], b.txns[s]
                cat, sh = c.edge(P, S)
                edges[cat] += 1
                us[cat] += S.us
                for k in sh:
                    acct[k] += 1
                    acct_us[k] += S.us
                if len(sh) == 1:
                    sole[sh[0]] += 1
                both = cur & set(sh)
                if both:
                    cur, length = both, length + 1
                else:
                    close()
                    cur, length = set(sh), 2
            close()
        total = sum(us.values()) + head_us
        print(f"\n### Longest chain {title}\n")
        print(f"{txns:,} transactions, {sum(edges.values()):,} edges, {total / 1e3:,.0f} ms.\n")
        print("| What orders the two transactions | Edges | % | ms of the later one | % |")
        print("|---|---:|---:|---:|---:|")
        for cat in CATS:
            if edges[cat]:
                print(f"| {cat} | {edges[cat]:,} | {100 * edges[cat] / sum(edges.values()):.1f} | {us[cat] / 1e3:,.0f} | {100 * us[cat] / total:.1f} |")
        print(f"| first transaction of each chain | | | {head_us / 1e3:,.0f} | {100 * head_us / total:.1f} |")
        print("\n| Account | Owner | Edges it is part of | It alone | ms |")
        print("|---|---|---:|---:|---:|")
        for k, v in (acct_us if kind == 0 else acct).most_common(20):
            print(f"| `{c.keys[k]}` | {c.name(c.owner_key(k))} | {acct[k]:,} | {sole[k]:,} | {acct_us[k] / 1e3:,.0f} |")
        print("\n| Stretch of the chain that one account explains | Stretches | Transactions in them |")
        print("|---|---:|---:|")
        for q in BUCKETS:
            print(f"| {bucket_name(q)} | {runs[q]:,} | {run_txns[q]:,} |")


def report_hot(c):
    """How long a chain every account imposes alone"""
    hist, slots, by_cat = Counter(), defaultdict(set), defaultdict(Counter)
    for b in c.blocks:
        level, reading, payer = Counter(), {}, defaultdict(set)
        for t in b.txns:
            for i, (k, _, u) in enumerate(t.accts):
                if u & LOCKED:
                    level[k] += 1
                    reading[k] = False
                elif not reading.get(k, False):
                    level[k] += 1
                    reading[k] = True
                if i == 0:
                    payer[k].add(True)
        for k, n in level.items():
            for q in BUCKETS:
                if q[0] <= n <= q[1]:
                    hist[q] += 1
                    slots[q].add(b.slot)
                    own = c.owner_key(k)
                    kind = "fee payer" if k in payer else {"prop": "prop AMM", "pool": "pool", "token": "token account"}.get(PROGRAMS.get(own, ("", ""))[1], "other")
                    by_cat[q][kind] += 1
    kinds = ("fee payer", "prop AMM", "pool", "token account", "other")
    print("\n| Chain length | Accounts per slot | Slots with one | " + " | ".join(kinds) + " |")
    print("|---|---:|---:|" + "---:|" * len(kinds))
    for q in BUCKETS:
        print(f"| {bucket_name(q)} | {hist[q] / len(c.blocks):.1f} | {len(slots[q])} | " + " | ".join(f"{by_cat[q][x] / len(c.blocks):.1f}" for x in kinds) + " |")


def report_words(c, cnt):
    import numpy as np

    def split(t):
        w = np.frombuffer(t.words, dtype=np.uint64)
        return (w >> np.uint64(32)).astype(np.int64), (w >> np.uint64(28)).astype(np.int64) & 15, (w & np.uint64(0xfffffff)).astype(np.int64)

    hot = Counter()
    for b in c.blocks:
        ch = b.chain[1]
        for p, s in zip(ch, ch[1:]):
            hot.update(k for k in c.shared(b.txns[p], b.txns[s]) if c.owner_key(k) not in ("11111111111111111111111111111111", "?"))
    want = {k for k, _ in hot.most_common(cnt)}
    st, off, wrote = defaultdict(Counter), defaultdict(Counter), defaultdict(Counter)
    edge = defaultdict(Counter)
    for b in c.blocks:
        use = {}

        def sets(i, k):
            """Words transaction i read, wrote and changed in account k"""
            if (i, k) not in use:
                t = b.txns[i]
                if i not in use:
                    use[i] = split(t)
                acct, kind, word = use[i]
                at = [a for a, x in enumerate(t.accts) if x[0] == k][0]
                m = acct == at
                kk, ww = kind[m], word[m]
                use[(i, k)] = tuple(set(ww[f].tolist()) for f in (kk == 1, (kk == 2) | (kk == 4), kk == 8))
            return use[(i, k)]

        last = {}
        for i, t in enumerate(b.txns):
            for k, _, u in t.accts:
                if k not in want:
                    continue
                R, W, D = sets(i, k)
                x = st[k]
                x["txns"] += 1
                x["read"] += len(R)
                x["written"] += len(W)
                x["changed"] += len(D)
                if k in last and (u | last[k][1]) & LOCKED:
                    _, pW, pD = sets(last[k][0], k)
                    x["pairs"] += 1
                    real = R & pD
                    off[k].update(real)
                    if not pD:
                        x["same"] += 1
                    elif real:
                        x["real"] += 1
                        x["words"] += len(real)
                    elif W & pD:
                        x["blind"] += 1
                    elif {a >> 3 for a in R | W} & {a >> 3 for a in pD}:
                        x["line"] += 1
                    else:
                        x["disjoint"] += 1
                last[k] = (i, u)
        ch = b.chain[1]
        for p, s in zip(ch, ch[1:]):
            P, S = b.txns[p], b.txns[s]
            cat, sh = c.edge(P, S)
            e = edge[cat]
            e["edges"] += 1
            a = {k: u for k, _, u in P.accts}
            data = sum(len(sets(s, k)[0] & sets(p, k)[2]) for k in sh)
            e["data"] += data > 0
            e["few"] += 0 < data <= 8
            lam = any(a[k] & (LAMPORTS | META) for k in sh)
            e["lamports"] += data == 0 and lam
            e["nothing"] += data == 0 and not lam
    print("\n| Edge | Edges | Later one reads changed data | of these 1 to 8 words | Only lamports, size or owner changed | Nothing it could see changed |")
    print("|---|---:|---:|---:|---:|---:|")
    for cat in CATS:
        e = edge[cat]
        if e["edges"]:
            print(f"| {cat} | {e['edges']:,} | {e['data']:,} | {e['few']:,} | {e['lamports']:,} | {e['nothing']:,} |")
    print("\n| Account | Owner | Txns | Words read / written / changed per txn | Pairs | Nothing changed | Other lines | Same line | Overwritten unread | Read | Words read, per such pair | At byte offsets |")
    print("|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---|")
    for k, _ in hot.most_common(cnt):
        x = st[k]
        n = x["txns"]
        o = ", ".join(str(8 * a) for a, v in off[k].most_common(5) if v * 20 > x["real"])
        print(f"| `{c.keys[k][:10]}` | {c.name(c.owner_key(k))} | {n:,} | {x['read'] / n:.0f} / {x['written'] / n:.0f} / {x['changed'] / n:.1f} | {x['pairs']:,} | "
              f"{x['same']:,} | {x['disjoint']:,} | {x['line']:,} | {x['blind']:,} | {x['real']:,} | {x['words'] / x['real'] if x['real'] else 0:.1f} | {o} |")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("native")
    ap.add_argument("--words", help="record of a run with EMBERDANCER_EDGE_CENSUS=2")
    ap.add_argument("--accounts", type=int, default=24, help="how many accounts to look at word by word")
    args = ap.parse_args()
    c = Census(args.native)
    print("## Programs")
    report_programs(c)
    print("\n## Chains")
    report_chains(c)
    print("\n## Hot accounts")
    report_hot(c)
    if args.words:
        print("\n## Words")
        report_words(Census(args.words, True), args.accounts)


if __name__ == "__main__":
    main()
