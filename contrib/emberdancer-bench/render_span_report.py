#!/usr/bin/env python3
"""Render the tables of SPAN_BENCHMARK_REPORT.md from bench_spans.py run files.

Each argument is LABEL=PATH, where PATH is the --out-json of one
`bench_spans.py --worker` run.  The first run is the baseline for the
speedup column.  Every run must cover the same slots; the script refuses
to render a table whose runs disagree on a bank hash or on the
serialized block effects, so a table that renders is a parity statement
as well as a timing one.

  python3 render_span_report.py \\
      "Stock, 1 worker, interpreter=runs/stock_1t.json" \\
      "8 workers, tiered JIT=runs/tiered_8t.json"
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def load_runs(args: list[str]) -> list[tuple[str, dict]]:
    runs = []
    for a in args:
        label, _, path = a.partition("=")
        if not path:
            raise SystemExit(f"expected LABEL=PATH, got {a!r}")
        runs.append((label, json.loads(Path(path).read_text())))
    return runs


def check_parity(runs: list[tuple[str, dict]]) -> None:
    ref_label, ref = runs[0]
    for label, r in runs[1:]:
        if len(r["slots"]) != len(ref["slots"]):
            raise SystemExit(f"{label}: {len(r['slots'])} slots, {ref_label} has {len(ref['slots'])}")
        for a, b in zip(ref["slots"], r["slots"]):
            if a["slot"] != b["slot"]:
                raise SystemExit(f"{label}: slot sequence differs from {ref_label}")
            if a["bank_hash"] != b["bank_hash"] or a["effects_sha256"] != b["effects_sha256"]:
                raise SystemExit(
                    f"PARITY FAILURE at slot {a['slot']}: {ref_label} {a['bank_hash']} "
                    f"vs {label} {b['bank_hash']}"
                )


def pct(vals: list[float], q: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = (len(s) - 1) * q
    lo, hi = int(idx), min(int(idx) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (idx - lo)


def summary_table(runs: list[tuple[str, dict]], skip: int) -> str:
    out = [
        "| Configuration | Total (ms) | vs first row | p50 | p95 | p99 | max | Slots >= 400 ms | Peak RSS (MiB) | Footers | Load avg |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    base = None
    for label, r in runs:
        rts = [s["runtime_ms"] for s in r["slots"][skip:]]
        tot = sum(rts)
        if base is None:
            base = tot
        foot = sum(1 for s in r["slots"] if s["footer_ok"] is True)
        over = sum(1 for v in rts if v >= 400.0)
        out.append(
            f"| {label} | {tot:,.0f} | {base / tot:.2f}x | {pct(rts, 0.5):.1f} | {pct(rts, 0.95):.1f} | "
            f"{pct(rts, 0.99):.1f} | {max(rts):.1f} | {over}/{len(rts)} | {r['peak_rss_mib']:,.0f} | "
            f"{foot}/{len(r['slots'])} | {r['load_before'][0]:.0f} -> {r['load_after'][0]:.0f} |"
        )
    return "\n".join(out)


def stage_sum(r: dict, key: str, skip: int, where: str = "stage") -> float:
    return sum(s.get(where, {}).get(key, 0.0) for s in r["slots"][skip:])


def wall_table(runs: list[tuple[str, dict]], skip: int) -> str:
    out = [
        "| Configuration | sigverify | DAG build | execute | LtHash fold | finalize | sum |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for label, r in runs:
        sig = stage_sum(r, "sig_ms", skip, "wave")
        dag = stage_sum(r, "dag_ms", skip, "wave")
        ex = stage_sum(r, "exec_ms", skip, "wave")
        lt = stage_sum(r, "lt_ms", skip, "wave")
        fin = stage_sum(r, "fin_ms", skip, "wave")
        out.append(
            f"| {label} | {sig:,.0f} | {dag:,.0f} | {ex:,.0f} | {lt:,.0f} | {fin:,.0f} | "
            f"{sig + dag + ex + lt + fin:,.0f} |"
        )
    return "\n".join(out)


def worker_table(runs: list[tuple[str, dict]], skip: int) -> str:
    out = [
        "| Configuration | account load | execute | of which VM | of which program load | commit | scheduler | program prewarm | idle | on-CPU | serial | critical path | serial / critical |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for label, r in runs:
        load = stage_sum(r, "load_ms", skip)
        ex = stage_sum(r, "texec_ms", skip)
        vm = stage_sum(r, "vm_cpu_ms", skip, "wave")
        pcl = stage_sum(r, "pc_load_ms", skip)
        com = stage_sum(r, "commit_ms", skip)
        sch = stage_sum(r, "sched_ms", skip)
        pw = stage_sum(r, "prewarm_cum_ms", skip)
        idle = stage_sum(r, "idle_ms", skip)
        cpu = stage_sum(r, "cpu_ms", skip)
        ser = stage_sum(r, "serial_ms", skip)
        crit = stage_sum(r, "crit_ms", skip)
        ratio = f"{ser / crit:.2f}" if crit > 0 else "n/a"
        out.append(
            f"| {label} | {load:,.0f} | {ex:,.0f} | {vm:,.0f} | {pcl:,.0f} | {com:,.0f} | {sch:,.0f} | {pw:,.0f} | "
            f"{idle:,.0f} | {cpu:,.0f} | {ser:,.0f} | {crit:,.0f} | {ratio} |"
        )
    return "\n".join(out)


def vm_table(runs: list[tuple[str, dict]], skip: int) -> str:
    """What surrounds bytecode execution.  The CPI columns are spent
    inside a caller's VM time, so they are part of the VM column."""
    out = [
        "| Configuration | VM | VM setup | VM commit | CPI setup (in VM) | CPI commit (in VM) | setup + commit, % of serial |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for label, r in runs:
        vm = stage_sum(r, "vm_cpu_ms", skip, "wave")
        parts = [stage_sum(r, k, skip) for k in ("vm_setup_ms", "vm_commit_ms", "cpi_setup_ms", "cpi_commit_ms")]
        ser = stage_sum(r, "serial_ms", skip)
        share = f"{100.0 * sum(parts) / ser:.1f}%" if ser > 0 else "n/a"
        out.append(f"| {label} | {vm:,.0f} | " + " | ".join(f"{p:,.0f}" for p in parts) + f" | {share} |")
    return "\n".join(out)


def main() -> int:
    args = sys.argv[1:]
    skip = 0
    if args and args[0].startswith("--skip="):
        skip = int(args[0].split("=", 1)[1])
        args = args[1:]
    if not args:
        raise SystemExit(__doc__)
    runs = load_runs(args)
    check_parity(runs)
    first = runs[0][1]
    n = len(first["slots"]) - skip
    print(
        f"Slots {first['slots'][skip]['slot']}..{first['slots'][-1]['slot']} ({n} slots, "
        f"{sum(s.get('wave', {}).get('tx', 0) for s in first['slots'][skip:]):,} transactions); "
        f"bank hashes and block effects identical across all {len(runs)} runs.\n"
    )
    print("Per-slot runtime (ms):\n")
    print(summary_table(runs, skip))
    print("\nWall time by stage, summed over the slots (ms):\n")
    print(wall_table(runs, skip))
    print("\nWorker time while executing, summed over workers and slots (ms):\n")
    print(worker_table(runs, skip))
    print("\nAround the VM, summed over workers and slots (ms):\n")
    print(vm_table(runs, skip))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
