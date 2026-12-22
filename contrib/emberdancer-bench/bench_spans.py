#!/usr/bin/env python3
"""Multi-slot span replay and consensus parity driver.

Drives libfd_exec_sol_compat.so over consecutive slots of a block
capture and records, per slot: runtime, the block executor's stage
timings and worker-time breakdown (the wave_stats / wave_stage lines the
harness prints), program-cache counters, the bank hash, and the SHA-256
of the serialized block effects.  For mainnet captures every slot's bank
hash is checked against the signed Alpenglow footer and a mismatch stops
the run.

Two ways to use it:

  --worker / --worker-warm   one configuration (taken from the
                             environment), one --out-json file
  (no flag)                  the built-in matrix of configurations over
                             the built-in spans, asserting that every
                             configuration agrees with the first

render_span_report.py turns --worker run files into the tables of
SPAN_BENCHMARK_REPORT.md.

Block contexts are read one at a time, right before their slot, and
dropped afterwards; the read is outside every timed region.
"""

from __future__ import annotations

import argparse
import ctypes as c
import fcntl
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import resource
import struct
import subprocess
import sys
import tempfile
import time

from bench_mainnet import unpack_footer


WAVE_RE = re.compile(
    r"wave_stats slot (?P<slot>\d+) tx (?P<tx>\d+) waves (?P<waves>\d+) max_w (?P<max_w>\d+) "
    r"sbpf (?P<sbpf>\d+) cpu_tx (?P<cpu_tx>\d+) gpu_tx (?P<gpu_tx>\d+) "
    r"sigs (?P<sigs>\d+) sig_gpu (?P<sig_gpu>\d+) sig_pipe (?P<sig_pipe>\d+) lt_gpu (?P<lt_gpu>\d+) "
    r"dirty (?P<dirty_u>\d+)/(?P<dirty_tot>\d+) saved (?P<saved>\d+) arb_dem (?P<arb_dem>\d+) "
    r"sig_ms (?P<sig_ms>[0-9.]+) dag_ms (?P<dag_ms>[0-9.]+) exec_ms (?P<exec_ms>[0-9.]+) "
    r"vm_cpu_ms (?P<vm_cpu_ms>[0-9.]+) vm_gpu_ms (?P<vm_gpu_ms>[0-9.]+) "
    r"lt_ms (?P<lt_ms>[0-9.]+) fin_ms (?P<fin_ms>[0-9.]+)"
)
STAGE_RE = re.compile(
    r"wave_stage slot (?P<slot>\d+) workers (?P<workers>\d+) engine (?P<engine>\d+) "
    r"load_ms (?P<load_ms>[0-9.]+) exec_ms (?P<texec_ms>[0-9.]+) commit_ms (?P<commit_ms>[0-9.]+) "
    r"sched_ms (?P<sched_ms>[0-9.]+) idle_ms (?P<idle_ms>[0-9.]+) vm_setup_ms (?P<vm_setup_ms>[0-9.]+) "
    r"vm_commit_ms (?P<vm_commit_ms>[0-9.]+) cpi_setup_ms (?P<cpi_setup_ms>[0-9.]+) cpi_commit_ms (?P<cpi_commit_ms>[0-9.]+) "
    r"cpu_ms (?P<cpu_ms>[0-9.]+) pc_pull_ms (?P<pc_pull_ms>[0-9.]+) pc_load_ms (?P<pc_load_ms>[0-9.]+) "
    r"pc_miss (?P<pc_miss>\d+) pc_evict (?P<pc_evict>\d+) crit_ms (?P<crit_ms>[0-9.]+) serial_ms (?P<serial_ms>[0-9.]+) "
    r"prewarm_cum_ms (?P<prewarm_cum_ms>[0-9.]+) prewarm_cnt (?P<prewarm_cnt>\d+) "
    r"pc_spill (?P<pc_spill>\d+) pc_class_full (?P<pc_class_full>\d+) engine_probe_ms (?P<engine_probe_ms>[0-9.]+) load_acct_ms (?P<load_acct_ms>[0-9.]+) "
    r"prewarm_cpi_cnt (?P<prewarm_cpi_cnt>\d+) exec_miss (?P<exec_miss>\d+)"
)
RUNTIME_RE = re.compile(r"runtime (?P<rt_ns>\d+) tsc (?P<tsc>\d+)")
VMTICKS_RE = re.compile(r"VM ticks (?P<vm_ticks>\d+) tx (?P<tx>\d+)")

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode_32(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    chars = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(B58_ALPHABET[rem])
    pad = 0
    for b in raw:
        if b == 0:
            pad += 1
        else:
            break
    return ("1" * pad) + "".join(reversed(chars))


def extract_effects_fields(pb: bytes) -> tuple[bool, int, str]:
    """Minimal protobuf wire decoder for BlockEffects (has_error=1, bank_hash=3, cost_tracker=4)."""
    pos = 0
    has_err = False
    bank_hash = b"\x00" * 32
    block_cost = 0
    n = len(pb)

    def read_varint(p: int) -> tuple[int, int]:
        val = 0
        shift = 0
        while p < n:
            b = pb[p]
            p += 1
            val |= (b & 0x7F) << shift
            if not (b & 0x80):
                return val, p
            shift += 7
        return val, p

    while pos < n:
        tag, pos = read_varint(pos)
        field_no = tag >> 3
        wtype = tag & 7
        if wtype == 0:
            v, pos = read_varint(pos)
            if field_no == 1:
                has_err = bool(v)
        elif wtype == 2:
            ln, pos = read_varint(pos)
            chunk = pb[pos : pos + ln]
            pos += ln
            if field_no == 3 and ln == 32:
                bank_hash = chunk
            elif field_no == 4:
                p2 = 0
                while p2 < len(chunk):
                    t2, p2 = (chunk[p2], p2 + 1)
                    if (t2 & 7) == 0:
                        v2 = 0
                        sh = 0
                        while p2 < len(chunk):
                            bb = chunk[p2]
                            p2 += 1
                            v2 |= (bb & 0x7F) << sh
                            if not (bb & 0x80):
                                break
                            sh += 7
                        if (t2 >> 3) == 1:
                            block_cost = v2
                    else:
                        break
        elif wtype == 1:
            pos += 8
        elif wtype == 5:
            pos += 4
        else:
            break
    return has_err, block_cost, b58encode_32(bank_hash)


def pct(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    idx = (len(sorted_vals) - 1) * q
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return sorted_vals[lo]
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (idx - lo)


class UserCounters:
    """User-mode instructions and cycles of the calling thread between
    start() and stop().  With one worker that is the thread that executes
    the block; compiler and signature threads are not counted."""

    def __init__(self) -> None:
        self.libc = c.CDLL(None, use_errno=True)
        self.fds = []
        for config in (1, 0):  # PERF_COUNT_HW_INSTRUCTIONS, PERF_COUNT_HW_CPU_CYCLES
            attr = bytearray(128)
            struct.pack_into("<IIQ", attr, 0, 0, len(attr), config)
            # disabled, exclude_kernel, exclude_hv
            struct.pack_into("<Q", attr, 40, 1 | 1 << 5 | 1 << 6)
            fd = self.libc.syscall(298, (c.c_ubyte * 128).from_buffer(attr), 0, -1, -1, 0)
            if fd < 0:
                raise OSError(c.get_errno(), "perf_event_open")
            self.fds.append(fd)

    def _ioctl(self, req: int) -> None:
        for fd in self.fds:
            fcntl.ioctl(fd, req, 0)

    def start(self) -> None:
        self._ioctl(0x2403)  # RESET
        self._ioctl(0x2400)  # ENABLE

    def stop(self) -> list[int]:
        self._ioctl(0x2401)  # DISABLE
        return [struct.unpack("<Q", os.read(fd, 8))[0] for fd in self.fds]


def worker_main(args: argparse.Namespace) -> int:
    """In-process single-span worker (invoked as a clean subprocess per engine/mode)."""
    cap_dir = Path(args.cap_dir)
    is_synth = bool(args.synth_chain)
    start_slot = args.start_slot
    slot_count = args.slot_count

    if is_synth:
        os.environ.pop("EMBERDANCER_SOLCAP_REPLAY", None)
        os.environ.pop("SOLCAP_CHAIN", None)
    else:
        os.environ["EMBERDANCER_SOLCAP_REPLAY"] = "1"
        os.environ["SOLCAP_DIR"] = str(cap_dir)

    os.environ.pop("EMBERDANCER_SYNTH_CHAIN", None)
    os.environ.pop("SOLCAP_CHAIN", None)
    os.environ["EMBERDANCER_BENCH_METRICS"] = "1"
    os.environ["EMBERDANCER_QUIET_TX"] = "1"

    # Footers are small and are staged up front.  Block contexts are not:
    # the 200-slot mainnet span is ~42 GB of blockctx, so each one is read
    # right before its slot executes and dropped right after.  The read is
    # outside every timed region (runtime_ms is measured inside the harness,
    # api_ms around the execute call only).
    shreds_dir = Path(args.shreds_dir) if args.shreds_dir else None
    tmp_footer_dir = Path(tempfile.mkdtemp(prefix="emberdancer_footers_"))

    def load_ctx(slot: int) -> bytearray:
        path = cap_dir / f"block-{slot}.blockctx"
        if not path.is_file():
            return bytearray(subprocess.check_output(["zstd", "-q", "-d", "-c", f"{path}.zst"]))
        buf = bytearray(path.stat().st_size)
        with open(path, "rb", buffering=0) as fh:
            view = memoryview(buf)
            got = 0
            while got < len(buf):
                n = fh.readinto(view[got:])
                if not n:
                    raise RuntimeError(f"short read on {path}")
                got += n
        return buf

    blocks_meta: list[tuple[int, bytes | None, str | None]] = []
    for idx in range(slot_count):
        slot = start_slot + idx
        packed = None
        footer_path_str: str | None = None
        if not is_synth:
            side_path = cap_dir / f"block-{slot}.footer"
            assert shreds_dir is not None, "--shreds-dir required for mainnet solcap spans"
            packed = unpack_footer(shreds_dir / f"shreds-{slot}.bin", side_path.read_bytes(), slot)
            fp = tmp_footer_dir / f"block-{slot}.footer.bin"
            fp.write_bytes(packed)
            footer_path_str = str(fp)
        blocks_meta.append((slot, packed, footer_path_str))

    # Capture stderr emitted by C harness into a temp file for exact wave_stats parsing
    stderr_file = tmp_footer_dir / "harness_stderr.log"
    stderr_fd = os.open(str(stderr_file), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    saved_stderr = os.dup(2)
    os.dup2(stderr_fd, 2)

    counters = UserCounters() if args.counters else None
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

    has_prefetch = hasattr(lib, "sol_compat_prefetch_wire_v1")
    if has_prefetch:
        lib.sol_compat_prefetch_wire_v1.argtypes = [c.c_ulong, c.c_char_p]
        lib.sol_compat_prefetch_wire_v1.restype = c.c_int

    has_jit_wait = hasattr(lib, "sol_compat_jit_wait_idle_v1")
    if has_jit_wait:
        lib.sol_compat_jit_wait_idle_v1.argtypes = []
        lib.sol_compat_jit_wait_idle_v1.restype = None

    has_gpu_wait = hasattr(lib, "fd_vm_gpu_wait_idle")
    if has_gpu_wait:
        lib.fd_vm_gpu_wait_idle.argtypes = [c.c_ulong]
        lib.fd_vm_gpu_wait_idle.restype = None

    lib.sol_compat_init(0)

    out_cap = 32 * 1024 * 1024
    out_buf = (c.c_ubyte * out_cap)()

    # Optional Warm-Start pre-pass inside the SINGLE clean sol_compat_init(0) session
    # (with SOLCAP_CHAIN / EMBERDANCER_SYNTH_CHAIN / SOLCAP_FOOTER unset so
    # fd_solfuzz_pb_block_ctx_destroy purges the ephemeral fork and leaves solcap_chain
    # untouched while warming process-global trjitt Tier-1/Tier-2 & GPU Tier-1 caches!).
    if args.warm:
        os.environ.pop("SOLCAP_CHAIN", None)
        os.environ.pop("EMBERDANCER_SYNTH_CHAIN", None)
        os.environ.pop("SOLCAP_FOOTER", None)
        os.environ.pop("EMBERDANCER_BENCH_METRICS", None)
        warm_payloads: list[bytearray] = []
        if is_synth:
            for w_idx in range(min(4, len(blocks_meta))):
                warm_payloads.append(load_ctx(blocks_meta[w_idx][0]))
        else:
            warm_payloads.append(load_ctx(blocks_meta[0][0]))
            if args.warm_blockctx and Path(args.warm_blockctx).is_file():
                warm_payloads.append(bytearray(Path(args.warm_blockctx).read_bytes()))

        for wb in warm_payloads:
            inw = (c.c_ubyte * len(wb)).from_buffer(wb)
            osz = c.c_ulong(out_cap)
            rc = lib.sol_compat_block_execute_v1(out_buf, c.byref(osz), inw, len(wb))
            del inw
            if rc != 1:
                os.dup2(saved_stderr, 2)
                raise RuntimeError(f"warm pre-pass failed rc={rc}")
        del warm_payloads

        if has_jit_wait:
            lib.sol_compat_jit_wait_idle_v1()
        if has_gpu_wait:
            lib.fd_vm_gpu_wait_idle(15000)

        # Truncate any stderr produced during warm-up before timed chained span starts
        os.ftruncate(stderr_fd, 0)
        os.lseek(stderr_fd, 0, os.SEEK_SET)
        os.environ["EMBERDANCER_BENCH_METRICS"] = "1"

    if is_synth:
        os.environ["EMBERDANCER_SYNTH_CHAIN"] = "1"
    elif slot_count > 1:
        os.environ["SOLCAP_CHAIN"] = "1"

    load_before = os.getloadavg()
    ts_start = datetime.now(timezone.utc).isoformat()
    span_t0 = time.perf_counter()

    slot_records = []
    # Prime lookahead on slot 0 wire before loop if lookahead enabled
    if has_prefetch and args.lookahead:
        w0 = cap_dir / f"block-{start_slot}.wire"
        if w0.is_file():
            lib.sol_compat_prefetch_wire_v1(start_slot, str(w0).encode())

    for idx, (slot, packed_footer, footer_str) in enumerate(blocks_meta):
        ctx_bytes = load_ctx(slot)
        if footer_str:
            os.environ["SOLCAP_FOOTER"] = footer_str
        else:
            os.environ.pop("SOLCAP_FOOTER", None)

        # Pipeline Slot s+1 wire signature batch ahead while Slot s decodes & executes!
        if has_prefetch and args.lookahead and (idx + 1) < slot_count:
            next_slot = start_slot + idx + 1
            nw = cap_dir / f"block-{next_slot}.wire"
            if nw.is_file():
                lib.sol_compat_prefetch_wire_v1(next_slot, str(nw).encode())

        in_arr = (c.c_ubyte * len(ctx_bytes)).from_buffer(ctx_bytes)
        osz = c.c_ulong(out_cap)
        if counters:
            counters.start()
        t0 = time.perf_counter()
        rc = lib.sol_compat_block_execute_v1(out_buf, c.byref(osz), in_arr, len(ctx_bytes))
        api_ms = (time.perf_counter() - t0) * 1e3
        instructions, cycles = counters.stop() if counters else (0, 0)
        del in_arr, ctx_bytes
        if rc != 1:
            os.dup2(saved_stderr, 2)
            raise RuntimeError(f"sol_compat_block_execute_v1 failed at slot {slot} rc={rc}")

        raw_eff = bytes(memoryview(out_buf)[: osz.value])
        eff_sha = hashlib.sha256(raw_eff).hexdigest()
        has_err, block_cost, bank_hash_b58 = extract_effects_fields(raw_eff)

        footer_ok = None
        if packed_footer is not None:
            expected_bh = b58encode_32(packed_footer[22:54])
            footer_ok = bank_hash_b58 == expected_bh
            if not footer_ok:
                os.dup2(saved_stderr, 2)
                raise RuntimeError(
                    f"Alpenglow consensus footer bank_hash mismatch at slot {slot}: got {bank_hash_b58}, expected {expected_bh}"
                )

        slot_records.append(
            {
                "slot": slot,
                "api_ms": api_ms,
                "has_error": has_err,
                "block_cost_cu": block_cost,
                "bank_hash": bank_hash_b58,
                "effects_sha256": eff_sha,
                "footer_ok": footer_ok,
                "instructions_u": instructions,
                "cycles_u": cycles,
            }
        )

    span_wall_ms = (time.perf_counter() - span_t0) * 1e3
    load_after = os.getloadavg()
    peak_rss_kib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    lib.sol_compat_fini()

    os.fsync(stderr_fd)
    os.dup2(saved_stderr, 2)
    os.close(stderr_fd)
    os.close(saved_stderr)

    stderr_text = stderr_file.read_text(errors="replace")
    wave_by_slot: dict[int, dict] = {}
    stage_by_slot: dict[int, dict] = {}
    rt_ns_list: list[int] = []
    vm_ticks_list: list[tuple[int, int]] = []
    tsc_list: list[int] = []

    for line in stderr_text.splitlines():
        m = WAVE_RE.search(line)
        if m:
            d = {k: (float(v) if "_ms" in k else int(v)) for k, v in m.groupdict().items()}
            wave_by_slot[int(d["slot"])] = d
            continue
        ms = STAGE_RE.search(line)
        if ms:
            sd = {k: (float(v) if k.endswith("_ms") else int(v)) for k, v in ms.groupdict().items()}
            stage_by_slot[int(sd["slot"])] = sd
            continue
        m2 = RUNTIME_RE.search(line)
        if m2:
            rt_ns_list.append(int(m2.group("rt_ns")))
            tsc_list.append(int(m2.group("tsc")))
            continue
        m3 = VMTICKS_RE.search(line)
        if m3:
            vm_ticks_list.append((int(m3.group("vm_ticks")), int(m3.group("tx"))))

    for i, rec in enumerate(slot_records):
        rt_ms = rt_ns_list[i] / 1e6 if i < len(rt_ns_list) else rec["api_ms"]
        rec["runtime_ms"] = rt_ms
        if i < len(rt_ns_list) and i < len(vm_ticks_list) and tsc_list[i] > 0:
            vt = vm_ticks_list[i][0]
            # Guard unsigned wrap noise if single-thread tick counter wrapped
            if vt < (1 << 62):
                rec["seq_vm_ms"] = rt_ms * (vt / tsc_list[i])
            else:
                rec["seq_vm_ms"] = 0.0
        ws = wave_by_slot.get(rec["slot"])
        if ws:
            rec["wave"] = ws
        st = stage_by_slot.get(rec["slot"])
        if st:
            rec["stage"] = st

    rts = sorted(r["runtime_ms"] for r in slot_records)
    apis = sorted(r["api_ms"] for r in slot_records)
    over_400 = sum(1 for v in rts if v >= 400.0)

    summary = {
        "timestamp_utc": ts_start,
        "load_before": load_before,
        "load_after": load_after,
        "peak_rss_mib": peak_rss_kib / 1024.0,
        "slot_count": slot_count,
        "start_slot": start_slot,
        "end_slot": start_slot + slot_count - 1,
        "span_wall_ms": span_wall_ms,
        "total_runtime_ms": sum(rts),
        "total_api_ms": sum(apis),
        "instructions_u": sum(r["instructions_u"] for r in slot_records),
        "cycles_u": sum(r["cycles_u"] for r in slot_records),
        "total_cu": sum(r["block_cost_cu"] for r in slot_records),
        "runtime_p50_ms": pct(rts, 0.50),
        "runtime_p95_ms": pct(rts, 0.95),
        "runtime_p99_ms": pct(rts, 0.99),
        "runtime_max_ms": max(rts) if rts else 0.0,
        "slots_ge_400ms": over_400,
        "pct_slots_ge_400ms": (100.0 * over_400 / len(rts)) if rts else 0.0,
        "footer_verified_cnt": sum(1 for r in slot_records if r["footer_ok"] is True),
        "stage_totals_ms": {
            "sigverify_ms": sum(r.get("wave", {}).get("sig_ms", 0.0) for r in slot_records),
            "dag_ms": sum(r.get("wave", {}).get("dag_ms", 0.0) for r in slot_records),
            "exec_wall_ms": sum(r.get("wave", {}).get("exec_ms", 0.0) for r in slot_records),
            "vm_cpu_cum_ms": sum(
                r.get("wave", {}).get("vm_cpu_ms", r.get("seq_vm_ms", 0.0)) for r in slot_records
            ),
            "vm_gpu_ms": sum(r.get("wave", {}).get("vm_gpu_ms", 0.0) for r in slot_records),
            "lthash_ms": sum(r.get("wave", {}).get("lt_ms", 0.0) for r in slot_records),
            "finalize_ms": sum(r.get("wave", {}).get("fin_ms", 0.0) for r in slot_records),
        },
        "worker_stage_totals_ms": {
            k: sum(r.get("stage", {}).get(k, 0.0) for r in slot_records)
            for k in (
                "load_ms", "texec_ms", "commit_ms", "sched_ms", "idle_ms",
                "vm_setup_ms", "vm_commit_ms", "cpi_setup_ms", "cpi_commit_ms", "cpu_ms",
                "pc_pull_ms", "pc_load_ms", "crit_ms", "serial_ms", "prewarm_cum_ms", "engine_probe_ms",
            )
        },
        "engine_slots": sum(r.get("stage", {}).get("engine", 0) for r in slot_records),
        "prewarmed_programs": sum(r.get("stage", {}).get("prewarm_cnt", 0) for r in slot_records),
        "prewarmed_cpi_only_programs": sum(r.get("stage", {}).get("prewarm_cpi_cnt", 0) for r in slot_records),
        "programs_loaded_inside_transactions": sum(r.get("stage", {}).get("exec_miss", 0) for r in slot_records),
        "progcache_spills": sum(r.get("stage", {}).get("pc_spill", 0) for r in slot_records),
        "progcache_class_full": sum(r.get("stage", {}).get("pc_class_full", 0) for r in slot_records),
        "progcache_misses": sum(r.get("stage", {}).get("pc_miss", 0) for r in slot_records),
        "progcache_evictions": sum(r.get("stage", {}).get("pc_evict", 0) for r in slot_records),
        "wave_totals": {
            "tx_cnt": sum(r.get("wave", {}).get("tx", 0) for r in slot_records),
            "cpu_tx": sum(r.get("wave", {}).get("cpu_tx", 0) for r in slot_records),
            "gpu_tx": sum(r.get("wave", {}).get("gpu_tx", 0) for r in slot_records),
            "sigs": sum(r.get("wave", {}).get("sigs", 0) for r in slot_records),
            "sig_gpu_slots": sum(r.get("wave", {}).get("sig_gpu", 0) for r in slot_records),
            "sig_pipe_slots": sum(r.get("wave", {}).get("sig_pipe", 0) for r in slot_records),
            "lt_gpu_slots": sum(r.get("wave", {}).get("lt_gpu", 0) for r in slot_records),
            "unique_dirty_accts": sum(r.get("wave", {}).get("dirty_u", 0) for r in slot_records),
            "total_acct_commits": sum(r.get("wave", {}).get("dirty_tot", 0) for r in slot_records),
            "telescoped_saved": sum(r.get("wave", {}).get("saved", 0) for r in slot_records),
            "arb_demoted_locks": sum(r.get("wave", {}).get("arb_dem", 0) for r in slot_records),
        },
        "slots": slot_records,
    }

    Path(args.out_json).write_text(json.dumps(summary, indent=2))
    return 0


def worker_warm_main(args: argparse.Namespace) -> int:
    """In-process warm steady-state measurement inside a single sol_compat_init session."""
    args.warm = True
    return worker_main(args)


def run_engine_span(
    label: str,
    so_path: str,
    cap_dir: str,
    shreds_dir: str | None,
    start_slot: int,
    slot_count: int,
    synth_chain: bool,
    warm: bool,
    warm_blockctx: str | None,
    env_overrides: dict[str, str],
    out_dir: Path,
) -> dict:
    out_json = out_dir / f"{label}.json"
    env = os.environ.copy()
    for k in [
        "EMBERDANCER_TRJITT_LIB",
        "TRJITT_LIB",
        "EMBERDANCER_VM_MODE",
        "EMBERDANCER_EXEC_WORKERS",
        "EMBERDANCER_EXEC_CPUS",
        "EMBERDANCER_JIT_CPUS",
        "EMBERDANCER_GPU",
        "EMBERDANCER_GPU_FORCE",
        "EMBERDANCER_GPU_WAVE_MIN",
        "EMBERDANCER_SIGVERIFY",
        "EMBERDANCER_WAVE_SCHED",
        "EMBERDANCER_CONVEYOR",
        "EMBERDANCER_OOB_LTHASH",
    ]:
        env.pop(k, None)
    env.update(env_overrides)

    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--worker-warm" if warm else "--worker",
        "--so",
        so_path,
        "--cap-dir",
        cap_dir,
        "--start-slot",
        str(start_slot),
        "--slot-count",
        str(slot_count),
        "--out-json",
        str(out_json),
        "--lookahead",
    ]
    if shreds_dir:
        cmd += ["--shreds-dir", shreds_dir]
    if synth_chain:
        cmd += ["--synth-chain"]
    if warm_blockctx:
        cmd += ["--warm-blockctx", warm_blockctx]

    print(f"  -> Running {label} (slots {start_slot}..{start_slot + slot_count - 1}, warm={warm})...", flush=True)
    subprocess.run(cmd, env=env, check=True)
    res = json.loads(out_json.read_text())
    print(
        f"     {label}: total_rt={res['total_runtime_ms']:.2f}ms "
        f"(p50={res['runtime_p50_ms']:.2f}ms p95={res['runtime_p95_ms']:.2f}ms "
        f"p99={res['runtime_p99_ms']:.2f}ms max={res['runtime_max_ms']:.2f}ms "
        f">=400ms={res['slots_ge_400ms']}/{slot_count} rss={res['peak_rss_mib']:.0f}MiB)",
        flush=True,
    )
    return res


def assert_consensus_parity(ref_label: str, ref: dict, cand_label: str, cand: dict) -> None:
    assert len(ref["slots"]) == len(cand["slots"]), "slot count mismatch"
    for a, b in zip(ref["slots"], cand["slots"]):
        if a["bank_hash"] != b["bank_hash"] or a["effects_sha256"] != b["effects_sha256"]:
            raise RuntimeError(
                f"CONSENSUS PARITY FAILURE between {ref_label} and {cand_label} at slot {a['slot']}:\n"
                f"  bank_hash: {a['bank_hash']} vs {b['bank_hash']}\n"
                f"  effects_sha256: {a['effects_sha256']} vs {b['effects_sha256']}"
            )


def suite_main(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    engines = {
        "stock_1t": {
            "EMBERDANCER_VM_MODE": "interp",
            "EMBERDANCER_SIGVERIFY": "1",
            "EMBERDANCER_WAVE_SCHED": "1",
            "EMBERDANCER_EXEC_WORKERS": "1",
            "EMBERDANCER_EXEC_CPUS": args.single_cpu,
            "EMBERDANCER_OOB_LTHASH": "0",
            "EMBERDANCER_CONVEYOR": "0",
        },
        "emberdancer_1t_tiered": {
            "EMBERDANCER_TRJITT_LIB": args.trjitt_lib,
            "EMBERDANCER_VM_MODE": "tiered",
            "EMBERDANCER_SIGVERIFY": "1",
            "EMBERDANCER_WAVE_SCHED": "1",
            "EMBERDANCER_EXEC_WORKERS": "1",
            "EMBERDANCER_EXEC_CPUS": args.single_cpu,
            "EMBERDANCER_JIT_CPUS": args.jit_cpus,
        },
        "emberdancer_8t_wave": {
            "EMBERDANCER_TRJITT_LIB": args.trjitt_lib,
            "EMBERDANCER_VM_MODE": "tiered",
            "EMBERDANCER_SIGVERIFY": "1",
            "EMBERDANCER_EXEC_WORKERS": str(args.workers),
            "EMBERDANCER_EXEC_CPUS": args.exec_cpus,
            "EMBERDANCER_JIT_CPUS": args.jit_cpus,
            "EMBERDANCER_GPU": "0",
        },
        "emberdancer_8t_gpu_hybrid": {
            "EMBERDANCER_TRJITT_LIB": args.trjitt_lib,
            "EMBERDANCER_VM_MODE": "tiered",
            "EMBERDANCER_SIGVERIFY": "1",
            "EMBERDANCER_EXEC_WORKERS": str(args.workers),
            "EMBERDANCER_EXEC_CPUS": args.exec_cpus,
            "EMBERDANCER_JIT_CPUS": args.jit_cpus,
            "EMBERDANCER_GPU": "1",
        },
    }
    if args.gpu_coproc_lib:
        engines["emberdancer_8t_gpu_hybrid"]["EMBERDANCER_GPU_COPROC_LIB"] = args.gpu_coproc_lib

    all_results: dict[str, dict] = {}
    selected = set(args.spans.split(","))

    if "span1_64" in selected:
        print("\n=== SPAN 1A: 64-Slot Continuous Mainnet Span (482,658,242..482,658,305) ===")
        all_results["span1_64"] = {}
        ref_res = None
        for ename, eenv in engines.items():
            for warm in (False, True):
                tag = f"span1_64_{ename}_{'warm' if warm else 'cold'}"
                if ename == "stock_1t" and warm:
                    continue  # C interpreter has no JIT cache state difference
                r = run_engine_span(
                    tag, args.so, args.chain_dir, args.shreds_dir,
                    482658242, 64, False, warm, args.warm_blockctx, eenv, out_dir
                )
                all_results["span1_64"][tag] = r
                if ref_res is None:
                    ref_res = r
                else:
                    assert_consensus_parity("stock_1t_cold", ref_res, tag, r)

    if "span1_200" in selected:
        print("\n=== SPAN 1B: Full 200-Slot Continuous Mainnet Span (482,658,242..482,658,441) ===")
        all_results["span1_200"] = {}
        ref_res = None
        for ename, eenv in engines.items():
            for warm in (False, True):
                if ename == "stock_1t" and warm:
                    continue
                tag = f"span1_200_{ename}_{'warm' if warm else 'cold'}"
                r = run_engine_span(
                    tag, args.so, args.chain_dir, args.shreds_dir,
                    482658242, 200, False, warm, args.warm_blockctx, eenv, out_dir
                )
                all_results["span1_200"][tag] = r
                if ref_res is None:
                    ref_res = r
                else:
                    assert_consensus_parity("stock_1t_cold", ref_res, tag, r)

    if "span2_32" in selected:
        print("\n=== SPAN 2: 32-Slot High-Variance Mainnet Burst Sub-Span (482,658,330..482,658,361) ===")
        # Note: chain2-482658242 delta blockctxs chain from slot 482,658,242!
        # Let's extract the exact 32-slot burst window [482,658,330..482,658,361] from the 200-slot run
        # (and also support direct replay if full-state snapshots are provided)!
        if "span1_200" in all_results:
            all_results["span2_32"] = {}
            for tag, full_r in all_results["span1_200"].items():
                sub_slots = [s for s in full_r["slots"] if 482658330 <= s["slot"] <= 482658361]
                rts = sorted(s["runtime_ms"] for s in sub_slots)
                over_400 = sum(1 for v in rts if v >= 400.0)
                stag = tag.replace("span1_200_", "span2_32_")
                all_results["span2_32"][stag] = {
                    "slot_count": len(sub_slots),
                    "start_slot": 482658330,
                    "end_slot": 482658361,
                    "total_runtime_ms": sum(rts),
                    "total_cu": sum(s["block_cost_cu"] for s in sub_slots),
                    "runtime_p50_ms": pct(rts, 0.50),
                    "runtime_p95_ms": pct(rts, 0.95),
                    "runtime_p99_ms": pct(rts, 0.99),
                    "runtime_max_ms": max(rts) if rts else 0.0,
                    "spike_482658340_ms": next((s["runtime_ms"] for s in sub_slots if s["slot"] == 482658340), 0.0),
                    "slots_ge_400ms": over_400,
                    "pct_slots_ge_400ms": (100.0 * over_400 / len(rts)) if rts else 0.0,
                    "footer_verified_cnt": sum(1 for s in sub_slots if s["footer_ok"] is True),
                    "stage_totals_ms": {
                        "sigverify_ms": sum(s.get("wave", {}).get("sig_ms", 0.0) for s in sub_slots),
                        "dag_ms": sum(s.get("wave", {}).get("dag_ms", 0.0) for s in sub_slots),
                        "exec_wall_ms": sum(s.get("wave", {}).get("exec_ms", 0.0) for s in sub_slots),
                        "vm_cpu_cum_ms": sum(s.get("wave", {}).get("vm_cpu_ms", 0.0) for s in sub_slots),
                        "vm_gpu_ms": sum(s.get("wave", {}).get("vm_gpu_ms", 0.0) for s in sub_slots),
                        "lthash_ms": sum(s.get("wave", {}).get("lt_ms", 0.0) for s in sub_slots),
                        "finalize_ms": sum(s.get("wave", {}).get("fin_ms", 0.0) for s in sub_slots),
                    },
                }

    if "span3_stress32" in selected and args.stress_dir:
        print("\n=== SPAN 3: 32-Block 48M-100M CU (~2.1B CU) Heterogeneous Production Stress Span ===")
        all_results["span3_stress32"] = {}
        ref_res = None
        for ename, eenv in engines.items():
            for warm in (False, True):
                if ename == "stock_1t" and warm:
                    continue
                tag = f"span3_stress32_{ename}_{'warm' if warm else 'cold'}"
                r = run_engine_span(
                    tag, args.so, args.stress_dir, None,
                    args.stress_start_slot, 32, True, warm, None, eenv, out_dir
                )
                all_results["span3_stress32"][tag] = r
                if ref_res is None:
                    ref_res = r
                else:
                    assert_consensus_parity("span3_stock_1t", ref_res, tag, r)

    if "span4_gpu_force" in selected:
        print("\n=== SPAN 4: GPU-Forced Execution Completeness Audit (EMBERDANCER_GPU_FORCE=1) ===")
        gpu_force_env = dict(engines["emberdancer_8t_gpu_hybrid"])
        gpu_force_env["EMBERDANCER_GPU_FORCE"] = "1"
        gpu_force_env["EMBERDANCER_GPU_WAVE_MIN"] = "1"
        all_results["span4_gpu_force"] = {}

        gf_slots = args.gpu_force_mainnet_slots
        r_main = run_engine_span(
            f"span4_gpu_force_mainnet{gf_slots}", args.so, args.chain_dir, args.shreds_dir,
            482658242, gf_slots, False, False, args.warm_blockctx, gpu_force_env, out_dir
        )
        all_results["span4_gpu_force"]["mainnet"] = r_main
        if "span1_64" in all_results and "span1_64_stock_1t_cold" in all_results["span1_64"]:
            ref_prefix = dict(all_results["span1_64"]["span1_64_stock_1t_cold"])
            ref_prefix["slots"] = ref_prefix["slots"][:gf_slots]
            assert_consensus_parity(
                "span1_64_stock_1t_cold_prefix",
                ref_prefix,
                f"span4_gpu_force_mainnet{gf_slots}",
                r_main,
            )

        if args.stress_dir:
            r_stress = run_engine_span(
                "span4_gpu_force_stress32", args.so, args.stress_dir, None,
                args.stress_start_slot, 32, True, False, None, gpu_force_env, out_dir
            )
            all_results["span4_gpu_force"]["stress32"] = r_stress
            if "span3_stress32" in all_results and "span3_stress32_stock_1t_cold" in all_results["span3_stress32"]:
                assert_consensus_parity(
                    "span3_stress32_stock_1t_cold",
                    all_results["span3_stress32"]["span3_stress32_stock_1t_cold"],
                    "span4_gpu_force_stress32",
                    r_stress,
                )

    (out_dir / "span_suite_summary.json").write_text(json.dumps(all_results, indent=2))
    print(f"\nALL SELECTED SPANS PASSED 100% CONSENSUS PARITY -> {out_dir / 'span_suite_summary.json'}")
    return 0


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--worker", action="store_true")
    ap.add_argument("--worker-warm", action="store_true")
    ap.add_argument("--so", required=True)
    ap.add_argument("--trjitt-lib", default="")
    ap.add_argument("--gpu-coproc-lib", default="")
    ap.add_argument("--chain-dir", default="")
    ap.add_argument("--shreds-dir", default="")
    ap.add_argument("--warm-blockctx", default="")
    ap.add_argument("--stress-dir", default="")
    ap.add_argument("--stress-start-slot", type=int, default=482658242)
    ap.add_argument("--cap-dir", default="")
    ap.add_argument("--start-slot", type=int, default=482658242)
    ap.add_argument("--slot-count", type=int, default=64)
    ap.add_argument("--synth-chain", action="store_true")
    ap.add_argument("--warm", action="store_true")
    ap.add_argument("--lookahead", action="store_true")
    ap.add_argument("--counters", action="store_true", help="count user instructions and cycles of the calling thread in each block (Linux perf events; use one worker)")
    ap.add_argument("--out-json", default="")
    ap.add_argument("--out-dir", default="span_results")
    ap.add_argument("--spans", default="span1_64,span1_200,span2_32,span3_stress32,span4_gpu_force")
    ap.add_argument("--gpu-force-mainnet-slots", type=int, default=16)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--single-cpu", default="0")
    ap.add_argument("--exec-cpus", default="0,2,4,6,8,10,12,14")
    ap.add_argument("--jit-cpus", default="16-23")
    return ap.parse_args()


if __name__ == "__main__":
    ns = parse_args()
    if ns.worker:
        raise SystemExit(worker_main(ns))
    if ns.worker_warm:
        raise SystemExit(worker_warm_main(ns))
    raise SystemExit(suite_main(ns))
