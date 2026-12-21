#!/usr/bin/env python3
"""Orchestrate Emberdancer mainnet block & 16-slot chain benchmarks and emit Markdown tables."""

import argparse
from math import ceil
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
import tempfile


def parse_perf_counter(lines: list[str], name: str) -> float:
    vals = []
    for line in lines:
        parts = line.split()
        if len(parts) >= 2 and (parts[1] == f"{name}:u" or parts[1].startswith(f"{name}:u")):
            raw = parts[0].replace(",", "")
            if raw.isdigit():
                vals.append(int(raw))
    if len(vals) != 1:
        return 0.0
    return vals[0] / 1e9  # billions total across gated window (divide by 10 for per-block B)


def summarize_warm(label: str, log_text: str, expect_tx_trace: bool = True) -> dict:
    lines = log_text.splitlines()
    slots = [l.split() for l in lines if l.startswith("482653434 ")]
    if len(slots) != 11:
        raise RuntimeError(f"{label}: expected 11 slot rows, got {len(slots)}\n{log_text[-1500:]}")
    for r in slots:
        if "error False footer True" not in " ".join(r):
            raise RuntimeError(f"{label}: failed footer check: {r}")

    api_ms = [float(r[2]) for r in slots]
    runtimes = [l.split() for l in lines if l.startswith("runtime ")]
    vm_rows = [l.split() for l in lines if l.startswith("VM ticks ")]
    if len(runtimes) != 11 or len(vm_rows) != 11:
        raise RuntimeError(f"{label}: missing runtime/VM ticks lines")

    warm_rt = runtimes[1:]
    warm_vm = vm_rows[1:]
    tsc_mhz = median(int(x[3]) / int(x[1]) * 1000.0 for x in warm_rt)
    rt_med_ms = median(int(x[1]) for x in warm_rt) / 1e6
    cold_rt_ms = int(runtimes[0][1]) / 1e6
    cold_vm_ticks_m = int(vm_rows[0][2]) / 1e6
    cold_tsc_mhz = (int(runtimes[0][3]) / int(runtimes[0][1]) * 1000.0) if int(runtimes[0][1]) > 0 else tsc_mhz
    cold_vm_ms = cold_vm_ticks_m * 1000.0 / cold_tsc_mhz

    vm_ticks_m = median(int(x[2]) for x in warm_vm) / 1e6
    vm_ms = vm_ticks_m * 1000.0 / tsc_mhz

    insns_per_blk_b = parse_perf_counter(lines, "instructions") / 10.0
    cycles_per_blk_b = parse_perf_counter(lines, "cycles") / 10.0

    code_mb = 0.0
    native_rows = [l.split() for l in lines if l.startswith("native calls ")]
    if native_rows:
        last = native_rows[-1]
        if "bytes" in last:
            code_mb = int(last[last.index("bytes") + 1]) / 1e6

    if expect_tx_trace:
        tx_rows = [l for l in lines if l.startswith("tx ")]
        if len(tx_rows) != 11 * 557:
            raise RuntimeError(f"{label}: expected {11*557} tx rows, got {len(tx_rows)}")

    return {
        "label": label,
        "cold_api_ms": api_ms[0],
        "cold_rt_ms": cold_rt_ms,
        "cold_vm_ms": cold_vm_ms,
        "warm_api_ms": median(api_ms[1:]),
        "warm_rt_ms": rt_med_ms,
        "warm_vm_ticks_m": vm_ticks_m,
        "warm_vm_ms": vm_ms,
        "insns_b": insns_per_blk_b,
        "cycles_b": cycles_per_blk_b,
        "code_mb": code_mb,
    }


def summarize_chain(label: str, log_text: str) -> dict:
    lines = log_text.splitlines()
    slots = [l.split() for l in lines if l[:9].isdigit() and int(l.split()[0]) in range(482658242, 482658258)]
    if len(slots) != 16:
        raise RuntimeError(f"{label}: expected 16 chain slots, got {len(slots)}\n{log_text[-1500:]}")
    for idx, r in enumerate(slots):
        if int(r[0]) != 482658242 + idx or "error False footer True" not in " ".join(r):
            raise RuntimeError(f"{label}: chain verification failed at {r}")

    api_ms = [float(r[2]) for r in slots]
    runtimes = [int(l.split()[1]) / 1e6 for l in lines if l.startswith("runtime ")]
    vm_rows = [l.split() for l in lines if l.startswith("VM ticks ")]
    tsc_rows = [l.split() for l in lines if l.startswith("runtime ")]
    mhz = median(int(x[3]) / int(x[1]) * 1000.0 for x in tsc_rows)
    vm_ms = [int(v[2]) / 1e6 * 1000.0 / mhz for v in vm_rows]

    steady_api = sorted(api_ms[1:])
    steady_rt = sorted(runtimes[1:])
    rss_mib = max(int(r[-1]) for r in slots) / 1024.0

    code_mb = 0.0
    native_calls = 0
    tier0_calls = 0
    promotions = 0
    native_rows = [l.split() for l in lines if l.startswith("native calls ")]
    if native_rows:
        last = native_rows[-1]
        native_calls = int(last[2])
        if "interp_tier0" in last:
            tier0_calls = int(last[last.index("interp_tier0") + 1])
        if "promo" in last:
            promotions = int(last[last.index("promo") + 1])
        if "bytes" in last:
            code_mb = int(last[last.index("bytes") + 1]) / 1e6

    return {
        "label": label,
        "slot1_api_ms": api_ms[0],
        "slot1_rt_ms": runtimes[0],
        "slot1_vm_ms": vm_ms[0],
        "med_api_ms": median(steady_api),
        "p95_api_ms": steady_api[ceil(0.95 * len(steady_api)) - 1],
        "max_api_ms": max(steady_api),
        "total_api_ms": sum(api_ms),
        "med_rt_ms": median(steady_rt),
        "total_rt_ms": sum(runtimes),
        "total_vm_ms": sum(vm_ms),
        "native_calls": native_calls,
        "tier0_calls": tier0_calls,
        "promotions": promotions,
        "code_mb": code_mb,
        "rss_mib": rss_mib,
    }


def run_one_warm(
    bench_mode: str | None,
    bench_py: Path,
    lib_path: Path,
    solcap_root: Path,
    out_dir: Path,
    label: str,
    extra_env: dict[str, str],
    use_bench_exec: bool = True,
) -> dict:
    effects_dir = out_dir / "effects_warm"
    effects_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / f"warm_{label}.log"

    with tempfile.TemporaryDirectory() as td:
        fifo = Path(td) / "perf.ctl"
        ack = Path(td) / "perf.ctl.ack"
        os.mkfifo(fifo)
        os.mkfifo(ack)

        env = os.environ.copy()
        env["SOLCAP_DIR"] = str(solcap_root / "block-482653434")
        env["FD_LOG_BACKTRACE"] = "0"
        env["EMBERDANCER_VM_REPORT"] = "1"
        env["PERF_FIFO"] = str(fifo)
        env.update(extra_env)

        inner = [
            "perf", "stat", "-e", "instructions:u,cycles:u",
            "-D", "-1", f"--control=fifo:{fifo},{ack}",
            "--", sys.executable, str(bench_py),
            str(lib_path), "482653434", "1", "11", str(effects_dir),
        ]
        if bench_mode and use_bench_exec:
            env_kv = [f"{k}={v}" for k, v in env.items() if k.startswith(("SOLCAP_", "EMBERDANCER_", "TRJITT_", "FD_", "PERF_"))]
            cmd = [bench_mode, "exec", "--cpu", "1", "--", "/usr/bin/env", *env_kv, *inner]
        else:
            exec_cpu = extra_env.get("_EXEC_CPU", "4")
            cmd = ["taskset", "-c", exec_cpu, *inner]

        with open(log_path, "w") as out_f:
            proc = subprocess.run(cmd, env=env, stdout=out_f, stderr=subprocess.STDOUT, text=True)
        out_text = log_path.read_text()
        if proc.returncode != 0:
            raise RuntimeError(f"warm run {label} failed (rc={proc.returncode}):\n{out_text[-2000:]}")
        return summarize_warm(label, out_text)


def run_one_chain(
    bench_mode: str | None,
    bench_py: Path,
    lib_path: Path,
    solcap_root: Path,
    out_dir: Path,
    label: str,
    extra_env: dict[str, str],
    use_bench_exec: bool = True,
) -> dict:
    effects_dir = out_dir / "effects_chain"
    effects_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / f"chain_{label}.log"

    env = os.environ.copy()
    env["SOLCAP_DIR"] = str(solcap_root / "chain2-482658242")
    env["FD_LOG_BACKTRACE"] = "0"
    env["EMBERDANCER_VM_REPORT"] = "1"
    env.update(extra_env)

    inner = [
        sys.executable, str(bench_py),
        str(lib_path), "482658242", "16", "1", str(effects_dir),
    ]
    if bench_mode and use_bench_exec:
        env_kv = [f"{k}={v}" for k, v in env.items() if k.startswith(("SOLCAP_", "EMBERDANCER_", "TRJITT_", "FD_"))]
        cmd = [bench_mode, "exec", "--cpu", "1", "--", "/usr/bin/env", *env_kv, *inner]
    else:
        exec_cpu = extra_env.get("_EXEC_CPU", "4")
        cmd = ["taskset", "-c", exec_cpu, *inner]

    with open(log_path, "w") as out_f:
        proc = subprocess.run(cmd, env=env, stdout=out_f, stderr=subprocess.STDOUT, text=True)
    out_text = log_path.read_text()
    if proc.returncode != 0:
        raise RuntimeError(f"chain run {label} failed (rc={proc.returncode}):\n{out_text[-2000:]}")
    return summarize_chain(label, out_text)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", type=Path, required=True, help="emberdancer libfd_exec_sol_compat.so")
    ap.add_argument("--trjitt-lib", type=Path, required=True, help="libleansvm_jit.so")
    ap.add_argument("--solcap-root", type=Path, required=True, help="solcap caps directory")
    ap.add_argument("--out-dir", type=Path, required=True, help="output directory for logs & tables")
    ap.add_argument("--bench-mode", type=str, default=None, help="optional bench-mode script path")
    ap.add_argument("--prev-hook-lib", type=Path, default=None, help="optional previous prototype jit.so")
    ap.add_argument("--jit-cpus", type=str, default="4-11,16-23", help="background JIT CPU list outside bench.slice")
    ap.add_argument("--jit-threads", type=str, default="16", help="TRJITT_THREADS for background Lean task pool")
    args = ap.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    bench_py = Path(__file__).resolve().parent / "bench_mainnet.py"

    warm_rows = []
    chain_rows = []

    # 1. Stock Firedancer C interpreter baseline
    warm_rows.append(run_one_warm(
        args.bench_mode, bench_py, args.lib, args.solcap_root, args.out_dir,
        "stock_interp", {"EMBERDANCER_VM_MODE": "interp"}, use_bench_exec=True,
    ))
    chain_rows.append(run_one_chain(
        args.bench_mode, bench_py, args.lib, args.solcap_root, args.out_dir,
        "stock_interp", {"EMBERDANCER_VM_MODE": "interp"}, use_bench_exec=True,
    ))

    # 2. Optional previous prototype hook control (with 1.51 GiB/blk memset + per-syscall refresh)
    if args.prev_hook_lib and args.prev_hook_lib.exists():
        warm_rows.append(run_one_warm(
            args.bench_mode, bench_py, args.prev_hook_lib, args.solcap_root, args.out_dir,
            "prev_hook_quick",
            {"TRJITT_LIB": str(args.trjitt_lib), "TRJITT_OPT_PRESET": "quick", "TRJITT_THREADS": "1"},
            use_bench_exec=True,
        ))

    # 3. Emberdancer synchronous modes (quick, compact, lazy, full) in strict 1-core bench.slice
    for mode in ["quick", "compact", "lazy", "full"]:
        warm_rows.append(run_one_warm(
            args.bench_mode, bench_py, args.lib, args.solcap_root, args.out_dir,
            f"emberdancer_{mode}",
            {
                "EMBERDANCER_TRJITT_LIB": str(args.trjitt_lib),
                "EMBERDANCER_VM_MODE": mode,
                "TRJITT_THREADS": "1",
            },
            use_bench_exec=True,
        ))

    # 3b. Emberdancer Production Default: Zero-Stall 3-Tier on 4.000 GHz Zen 5 bench.slice
    #     (CPU 1 isolated main validator thread + CPUs 2 & 3 dedicated round-robin bg JIT cores!)
    warm_rows.append(run_one_warm(
        args.bench_mode, bench_py, args.lib, args.solcap_root, args.out_dir,
        "emberdancer_tiered",
        {
            "EMBERDANCER_TRJITT_LIB": str(args.trjitt_lib),
            "EMBERDANCER_VM_MODE": "tiered",
            "EMBERDANCER_JIT_WORKERS": "2",
            "TRJITT_THREADS": "1",
            "EMBERDANCER_WARM_WAIT_MS": "7000",
        },
        use_bench_exec=True,
    ))
    chain_rows.append(run_one_chain(
        args.bench_mode, bench_py, args.lib, args.solcap_root, args.out_dir,
        "emberdancer_tiered",
        {
            "EMBERDANCER_TRJITT_LIB": str(args.trjitt_lib),
            "EMBERDANCER_VM_MODE": "tiered",
            "EMBERDANCER_JIT_WORKERS": "2",
            "TRJITT_THREADS": "1",
        },
        use_bench_exec=True,
    ))

    # 4. Multi-Core CCX Catch-Up Comparison (CPU 4 main, sibling CPU 16 idle, bg JIT on 6-11,18-23)
    chain_rows.append(run_one_chain(
        args.bench_mode, bench_py, args.lib, args.solcap_root, args.out_dir,
        "stock_interp_multicore_ccx",
        {"EMBERDANCER_VM_MODE": "interp", "_EXEC_CPU": "4"},
        use_bench_exec=False,
    ))
    chain_rows.append(run_one_chain(
        args.bench_mode, bench_py, args.lib, args.solcap_root, args.out_dir,
        "emberdancer_tiered_12t_ccx",
        {
            "EMBERDANCER_TRJITT_LIB": str(args.trjitt_lib),
            "EMBERDANCER_VM_MODE": "tiered",
            "EMBERDANCER_JIT_CPUS": "6-11,18-23",
            "EMBERDANCER_JIT_WORKERS": "3",
            "TRJITT_THREADS": "4",
            "_EXEC_CPU": "4",
        },
        use_bench_exec=False,
    ))

    # Emit Markdown report
    md = []
    md.append("### Table A: Warm Real Mainnet Block `482,653,434` (`557` txs, `2,960` VM calls, `872` CPIs, `30.75M` CU @ `4.000 GHz` Zen 5)\n")
    md.append("| Engine / Mode | Cold Rep 0 API (ms) | Cold Block Runtime (ms) | Warm API Median (ms) | Warm Block Runtime (ms) | Warm VM Ticks (M) | Warm VM Time (ms) | Instructions / Blk (B) | Cycles / Blk (B) | Native Code (MB) |")
    md.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in warm_rows:
        md.append(
            f"| `{r['label']}` | {r['cold_api_ms']:,.2f} | {r['cold_rt_ms']:,.2f} | "
            f"{r['warm_api_ms']:,.2f} | **{r['warm_rt_ms']:,.2f}** | {r['warm_vm_ticks_m']:,.2f} | "
            f"**{r['warm_vm_ms']:,.2f}** | {r['insns_b']:.3f} | {r['cycles_b']:.3f} | {r['code_mb']:,.2f} |"
        )

    md.append("\n### Table B: Cold + Streaming 16-Slot Consecutive Mainnet Chain (`482,658,242..482,658,257`, `9,234` txs, `29,988` VM calls)\n")
    md.append("| Engine / Mode | Cold Slot 1 API (ms) | Cold Slot 1 Runtime (ms) | Steady Slot API Med (ms) | Steady Slot p95 (ms) | Total 16-Slot API (ms) | Total 16-Slot Runtime (ms) | Total 16-Slot VM (ms) | Native / Tier-0 Calls | Tier-2 Promos | Code (MB) | Max RSS (MiB) |")
    md.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for r in chain_rows:
        md.append(
            f"| `{r['label']}` | **{r['slot1_api_ms']:,.2f}** | **{r['slot1_rt_ms']:,.2f}** | "
            f"{r['med_api_ms']:,.2f} | {r['p95_api_ms']:,.2f} | **{r['total_api_ms']:,.2f}** | "
            f"**{r['total_rt_ms']:,.2f}** | **{r['total_vm_ms']:,.2f}** | "
            f"{r['native_calls']:,} / {r['tier0_calls']:,} | {r['promotions']:,} | "
            f"{r['code_mb']:,.2f} | {r['rss_mib']:,.1f} |"
        )

    report = "\n".join(md) + "\n"
    (args.out_dir / "tables.md").write_text(report)
    print(report)


if __name__ == "__main__":
    main()
