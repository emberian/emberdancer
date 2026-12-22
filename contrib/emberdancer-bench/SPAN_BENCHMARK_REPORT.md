# Mainnet span replay: where a block's time goes

200 consecutive mainnet slots (482,658,242 .. 482,658,441; 136,961
transactions; 6.83 B compute units) replayed through
`libfd_exec_sol_compat.so` by `bench_spans.py`. Every configuration
below reproduced all 200 signed Alpenglow footer bank hashes, and all of
them produced byte-identical serialized block effects for every slot
(`render_span_report.py` refuses to render a table otherwise).

## Read this first

- **The machine was not quiet.** 12th-gen Core i9-12900 (8 P-cores, 2
  threads each, plus 8 E-cores), Linux 6.11, gcc 14.2, shared with other
  jobs: the 1-minute load average during each run is in the last column
  and was between 14 and 34 on 24 hardware threads. Workers were pinned
  to the even P-core threads (0,2,..,14), JIT compile threads to the
  E-cores. Two runs of the same configuration differed by up to ~15% in
  total time. Treat ratios above ~1.2x as real and the third significant
  digit of anything as noise. No number here is a quiet-machine figure.
- **The replay starts cold.** The program cache, the JIT cache and the
  account cache are empty at slot 1. The second set of tables skips the
  first 32 slots; it is the better guide to a running validator, and
  even it still pays for programs seen for the first time in slot 33+.
- **Signature verification is off the slot's clock in every row.** Each
  slot's signatures are verified in the background while the previous
  slot executes (`sigverify` below is the time to fetch that verdict).
  This models a pipeline with dedicated verify stages and applies
  equally to the stock row.
- **"Stock" is this tree's code with the additions switched off**: one
  worker, the C interpreter, in-band LtHash, no speculative engines. It
  still runs through the DAG executor with one worker and benefits from
  the harness changes described below (production-sized program cache,
  program prewarm), so it is a faster baseline than the harness as it
  was found.

## All 200 slots

Per-slot runtime (ms):

| Configuration | Total (ms) | vs stock | p50 | p95 | p99 | max | Slots >= 400 ms | Peak RSS (MiB) | Footers | Load avg |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Stock: 1 worker, interpreter, in-band LtHash | 52,936 | 1.00x | 251.8 | 437.3 | 501.6 | 1041.8 | 17/200 | 3,414 | 200/200 | 17 -> 16 |
| 1 worker, tiered JIT, in-band LtHash | 50,843 | 1.04x | 246.2 | 411.2 | 825.6 | 1585.8 | 11/200 | 4,916 | 200/200 | 16 -> 31 |
| 1 worker, interpreter, telescoped LtHash | 41,918 | 1.26x | 171.7 | 408.0 | 1089.8 | 1964.9 | 11/200 | 3,426 | 200/200 | 17 -> 14 |
| 1 worker, tiered JIT, telescoped LtHash | 30,415 | 1.74x | 122.8 | 347.1 | 557.2 | 1382.7 | 7/200 | 4,959 | 200/200 | 14 -> 19 |
| 4 workers, tiered JIT | 19,846 | 2.67x | 63.4 | 264.7 | 574.4 | 1567.3 | 7/200 | 5,111 | 200/200 | 20 -> 19 |
| 8 workers, interpreter | 34,016 | 1.56x | 153.4 | 301.2 | 671.8 | 818.9 | 8/200 | 3,854 | 200/200 | 34 -> 31 |
| 8 workers, tiered JIT | 18,067 | 2.93x | 64.4 | 241.8 | 365.4 | 646.6 | 1/200 | 5,521 | 200/200 | 18 -> 18 |
| 8 workers, tiered JIT (second run, speculative engines disabled) | 14,662 | 3.61x | 57.8 | 167.3 | 436.4 | 601.8 | 3/200 | 5,359 | 200/200 | 24 -> 18 |

The last two rows are the same workload: neither speculative engine
took a single one of the 200 mainnet blocks, so they differ only by
machine noise. That pair is the honest error bar for this table.

Wall time by stage, summed over the slots (ms):

| Configuration | sigverify | DAG build | program prewarm | execute | LtHash fold | finalize | sum |
|---|---:|---:|---:|---:|---:|---:|---:|
| Stock: 1 worker, interpreter, in-band LtHash | 50 | 244 | 4,513 | 46,285 | 0 | 1,671 | 52,763 |
| 1 worker, tiered JIT, in-band LtHash | 68 | 313 | 3,432 | 44,750 | 0 | 2,049 | 50,611 |
| 1 worker, interpreter, telescoped LtHash | 47 | 218 | 6,596 | 31,657 | 1,718 | 1,527 | 41,762 |
| 1 worker, tiered JIT, telescoped LtHash | 55 | 272 | 4,668 | 21,579 | 1,910 | 1,745 | 30,230 |
| 4 workers, tiered JIT | 51 | 268 | 4,867 | 11,512 | 863 | 2,104 | 19,665 |
| 8 workers, interpreter | 58 | 306 | 5,630 | 24,622 | 854 | 2,332 | 33,803 |
| 8 workers, tiered JIT | 50 | 265 | 2,524 | 11,854 | 828 | 2,382 | 17,902 |
| 8 workers, tiered JIT (second run) | 43 | 228 | 2,550 | 9,371 | 625 | 1,681 | 14,498 |

Worker time while executing, summed over workers and slots (ms).
`serial` is the sum of every transaction's load + execute + commit
time; `critical path` is the longest chain of mutually dependent
transactions weighted by those same times, i.e. the least wall time any
number of workers could achieve for the execute stage:

| Configuration | account load | execute | of which VM | of which program load | commit | scheduler | idle | on-CPU | serial | critical path | serial / critical |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Stock: 1 worker, interpreter, in-band LtHash | 4,816 | 26,706 | 25,625 | 1,420 | 14,702 | 58 | 0 | 46,245 | 46,225 | 26,178 | 1.77 |
| 1 worker, tiered JIT, in-band LtHash | 6,224 | 20,301 | 18,892 | 2,267 | 18,089 | 90 | 0 | 43,491 | 44,613 | 24,048 | 1.86 |
| 1 worker, interpreter, telescoped LtHash | 6,222 | 23,546 | 22,580 | 449 | 1,846 | 42 | 0 | 31,600 | 31,613 | 16,501 | 1.92 |
| 1 worker, tiered JIT, telescoped LtHash | 4,341 | 15,188 | 14,058 | 1,126 | 1,952 | 57 | 0 | 21,294 | 21,480 | 8,525 | 2.52 |
| 4 workers, tiered JIT | 4,813 | 19,299 | 17,973 | 1,622 | 2,212 | 649 | 18,237 | 23,400 | 26,323 | 10,311 | 2.55 |
| 8 workers, interpreter | 6,141 | 37,911 | 36,243 | 2,359 | 3,338 | 5,706 | 140,584 | 43,757 | 47,389 | 22,515 | 2.10 |
| 8 workers, tiered JIT | 5,047 | 20,406 | 18,996 | 746 | 2,223 | 6,664 | 57,900 | 24,803 | 27,676 | 9,360 | 2.96 |
| 8 workers, tiered JIT (second run) | 4,403 | 17,632 | 16,298 | 1,359 | 1,911 | 1,239 | 48,752 | 23,675 | 23,947 | 8,812 | 2.72 |

"of which VM" includes program loads that happen inside a CPI (the
callee is loaded while the caller's VM clock runs), so "VM" and
"program load" overlap by that amount.

## Slots 33 .. 200 (first 32 skipped)

| Configuration | Total (ms) | vs stock | p50 | p95 | p99 | max | Slots >= 400 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| Stock: 1 worker, interpreter, in-band LtHash | 45,670 | 1.00x | 262.1 | 436.0 | 495.1 | 727.2 | 13/168 |
| 1 worker, tiered JIT, telescoped LtHash | 26,074 | 1.75x | 123.2 | 329.0 | 676.3 | 1382.7 | 5/168 |
| 4 workers, tiered JIT | 14,208 | 3.21x | 62.5 | 157.5 | 556.3 | 1567.3 | 4/168 |
| 8 workers, tiered JIT | 11,683 | 3.91x | 61.0 | 134.4 | 258.7 | 296.3 | 0/168 |

| Configuration | sigverify | DAG build | program prewarm | execute | LtHash fold | finalize | sum |
|---|---:|---:|---:|---:|---:|---:|---:|
| Stock: 1 worker, interpreter, in-band LtHash | 41 | 201 | 2,289 | 41,581 | 0 | 1,414 | 45,526 |
| 1 worker, tiered JIT, telescoped LtHash | 45 | 227 | 3,799 | 18,718 | 1,630 | 1,501 | 25,921 |
| 4 workers, tiered JIT | 40 | 195 | 3,462 | 8,208 | 666 | 1,496 | 14,067 |
| 8 workers, tiered JIT | 40 | 195 | 1,029 | 8,086 | 553 | 1,650 | 11,553 |

| Configuration | account load | execute | of which VM | of which program load | commit | scheduler | idle | on-CPU | serial | critical path | serial / critical |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Stock: 1 worker, interpreter, in-band LtHash | 4,319 | 23,289 | 22,334 | 549 | 13,920 | 51 | 0 | 41,549 | 41,528 | 24,331 | 1.71 |
| 1 worker, tiered JIT, telescoped LtHash | 3,848 | 12,979 | 11,975 | 980 | 1,809 | 49 | 0 | 18,478 | 18,636 | 7,778 | 2.40 |
| 4 workers, tiered JIT | 3,870 | 13,434 | 12,380 | 620 | 1,833 | 73 | 13,213 | 18,951 | 19,136 | 7,673 | 2.49 |
| 8 workers, tiered JIT | 3,878 | 14,851 | 13,722 | 466 | 1,875 | 2,088 | 40,888 | 19,921 | 20,605 | 7,289 | 2.83 |

## What the numbers say

1. **Outside the VM, the single-worker stock path spends its time in
   commit, and commit is in-band LtHash.** 14.7 s of the stock run's
   46.2 s of worker time is `fd_runtime_commit_txn`: two BLAKE3-2048
   hashes for every account a transaction writes, on the commit path.
   Recording each account's first pre-state and hashing once per
   account per slot (the telescoped fold) brings commit + fold to about
   3.8 s. That change alone is worth 1.26x with the interpreter; it is
   now the default at every worker count. With in-band hashing the JIT
   barely shows (1.04x), because the VM was not where the time was.
2. **Cold program loads are the other large non-VM cost, and they are
   front-loaded.** Loading and verifying a program on first use costs
   about 12 ms on this machine. Before this work those loads ran inside
   whichever transaction touched the program first, one at a time, on
   the dependency chain; in the first 16 slots they were 4.1 s of 6.6 s
   of single-worker execution. They now run before execution, across
   all workers (`program prewarm`), and only programs reached solely
   through CPI still load on demand (104 over the span). Prewarm is
   still serial work on one worker (4.5 s) and still bounded by the
   slowest single load on eight.
3. **Parallelism is capped by the blocks, not by the scheduler.** The
   account read/write conflicts of this span admit about 2.5-3x
   (`serial / critical`): the median slot has 660 transactions and a
   longest dependency chain of 190. With 8 workers the execute stage
   takes 8,086 ms against a critical path of 7,289 ms in the steady
   state, and 4 workers already reach the same 8.2 s. Workers are idle
   about 60% of the time at 8. More workers will not help this span;
   only shorter chains (faster hot transactions, or speculation across a
   hot account) will.
4. **The speculative block engines never fired on mainnet.** The
   conveyor and opt-vault engines require one account to dominate a
   block; none of the 200 slots qualified. Their benefit is confined to
   the synthetic single-pool workloads in `SINGLE_POOL_REPORT.md`.
5. **What is left at 8 workers** (steady state, 11.6 s): execute 70%
   (at its floor), finalize 14% (footer effects, sysvars, fees and the
   bank hash, applied serially on the caller with in-band LtHash),
   program prewarm 9%,
   LtHash fold 5%, DAG build 1.7%, signature hand-off 0.3%.
6. **The JIT's host glue has measurable overhead of its own.** Over the
   200 slots at one worker: 599,267 native invocations; re-zeroing the
   per-depth scratch stack and heap after each one cost 1.97 s
   (3.3 us per invocation, 14% of VM time); hashing program code for
   the JIT cache key cost 0.24 s, and 1.67 s summed across 8 workers
   because the digest memo is per thread.

## Later change: finalize, DAG build and CPI prewarm

The tables above predate `fd_exec_par_dag`. Its effect was measured on a
different machine (24-thread Zen 5 / Zen 5c, load average 60 to 90) by
running the tree before and after it side by side, 4 workers each, on
the first 48 slots, 4 rounds, swapping cores between rounds. Load made
total times vary by up to 1.8x between rounds of the same build, so
only per-slot minima over the rounds are compared, and no total is
claimed. All rounds reproduced every footer and every slot's effects.

| Mean over slots of the per-slot minimum (ms) | before | after |
|---|---:|---:|
| finalize | 9.48 | 3.67 |
| DAG build | 1.60 | 1.09 |
| programs loaded inside transactions, slots 33-48 (count) | 8 | 3 - 7 |

Finalize does not scale with transactions: over slots 33 to 200 of the
8-worker runs above, a straight line fits it as about 9 to 10 ms per
slot plus nothing distinguishable from zero per transaction (R2 below
0.01). Dividing it by the transaction count therefore says nothing about
larger blocks.

## Reproducing

```bash
make -j libfd_exec_sol_compat.so
OBJDIR="$(make --silent objdir)"

# One configuration, one JSON file.  The capture directory holds
# block-<slot>.blockctx / .footer / .wire, the shreds directory
# shreds-<slot>.bin.
EMBERDANCER_VM_MODE=interp EMBERDANCER_SIGVERIFY=1 EMBERDANCER_WAVE_SCHED=1 \
EMBERDANCER_EXEC_WORKERS=1 EMBERDANCER_EXEC_CPUS=0 \
EMBERDANCER_OOB_LTHASH=0 EMBERDANCER_CONVEYOR=0 \
python3 contrib/emberdancer-bench/bench_spans.py --worker --lookahead \
  --so "$OBJDIR/lib/libfd_exec_sol_compat.so" \
  --cap-dir /path/to/chain --shreds-dir /path/to/shreds \
  --start-slot 482658242 --slot-count 200 --out-json stock_1t.json

EMBERDANCER_TRJITT_LIB=/path/to/libleansvm_jit.so EMBERDANCER_VM_MODE=tiered \
EMBERDANCER_SIGVERIFY=1 EMBERDANCER_EXEC_WORKERS=8 \
EMBERDANCER_EXEC_CPUS=0,2,4,6,8,10,12,14 EMBERDANCER_JIT_CPUS=16-23 \
python3 contrib/emberdancer-bench/bench_spans.py --worker --lookahead \
  --so "$OBJDIR/lib/libfd_exec_sol_compat.so" \
  --cap-dir /path/to/chain --shreds-dir /path/to/shreds \
  --start-slot 482658242 --slot-count 200 --out-json tiered_8t.json

python3 contrib/emberdancer-bench/render_span_report.py \
  "Stock=stock_1t.json" "8 workers, tiered JIT=tiered_8t.json"
python3 contrib/emberdancer-bench/render_span_report.py --skip=32 \
  "Stock=stock_1t.json" "8 workers, tiered JIT=tiered_8t.json"
```

The harness reads each block context right before its slot and drops
it afterwards (the 200 contexts total about 42 GB; peak RSS above is
3.4-5.5 GB). Per-slot records in the JSON carry the stage timings, the
worker-time breakdown, program-cache counters and the DAG's serial and
critical-path times, so every figure in this report can be recomputed
from the run files.
