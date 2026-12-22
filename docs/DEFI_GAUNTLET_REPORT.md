# DeFi gauntlet: where the engine stops

The captured mainnet blocks average 34M compute units in 685
transactions, too little work to show what limits the execution engine.
`contrib/emberdancer-bench/defi_gauntlet.py` builds blocks that do, out
of deployed programs and captured state, and replays them through the
block harness (`fd_exec_wave_execute_block`).

| Block | Transactions | Units executed | Longest dependency chain | Widest wave |
|---|---:|---:|---:|---:|
| serial | 8,192 | 657M | 8,192 | 1 |
| lattice | 4,096 | 677M | 512 | 8 |
| wide | 16,384 | 1,270M | 64 | 256 |
| wide-wsol | 16,384 | 1,313M | 2,048, or 64 with credits | 8, or 256 with credits |
| venues | 8,192 | 883M | 3,457 | 5 |

- **serial**: every swap on one PumpSwap pool.
- **lattice**: each transaction sells into one of 16 pools and buys from
  another.
- **wide**: 256 copies of a pool that share no writable account.
- **wide-wsol**: 256 copies that stay quoted in wrapped SOL. As on
  mainnet, they all pay protocol fees into the same eight pairs of token
  accounts.
- **venues**: each transaction sells on one venue and buys on another,
  over 16 PumpSwap pools, 8 Orca Whirlpools and 8 Pump.fun curves. Every
  fourth transaction is a quote update by the maker of the prop AMM
  `dammHkt7`.

## Results

### One worker

Execution time only, best of three interleaved rounds, native code and
direct token instructions. One Zen 5 core at a fixed 4.0 GHz, isolated
from the scheduler, gcc 14.2 build. Other jobs kept the rest of the
machine busy (load 39 to 48) on cores with a separate L3 cache. The
rounds differ by at most 3%.

| Block | Before | Now |
|---|---:|---:|
| serial | 42.8 us/tx | **37.6** (26,600 tx/s, 0.47 ns per unit) |
| lattice | 88.6 | **77.2** |
| wide | 43.5 (earlier run) | **39.1** |
| wide-wsol | | **38.7** |

"Before" is commit `12b4635`. The interpreter takes 176 us per
transaction on the serial block.

**A hop on one contested pool costs 37.6 us.** That is the ceiling for a
block in which everything swaps on one pool: 26,600 swaps/s. More
workers do not help.

Those runs compile programs in the background while the block runs, so
some of its first calls are interpreted. How many depends on when the
compiler finishes: on the venues block the same build took 562, 777 and
820 ms. To compare builds, compile everything first
(`EMBERDANCER_VM_MODE=full`). Same core, best of three rounds, at most 2%
apart. The builds of serial and venues were timed in two sessions, with
a third build in both that repeated within 1%:

| Block | `5ec839e` | Now | |
|---|---:|---:|---:|
| serial | 37.0 us/tx | **35.7** (28,000 tx/s) | -3% |
| lattice | 75.4 | **70.6** | -6% |
| venues | 62.5 | **56.8** (17,600 tx/s) | -9% |

Nearly all of it comes from derived addresses (below). The rest, about
1%, is from remembering which account region an address was in, which
`sol_memcmp` and `sol_memcpy` used to search for on each call.

### Wrapped SOL pools: width 8 to 256

By account locks alone the shared fee accounts let 256 unrelated pools
run eight at a time. With credits (see [EMBERDANCER.md](../EMBERDANCER.md))
they no longer order anything:

| wide-wsol | Locks alone | With credits |
|---|---:|---:|
| Longest chain, transactions | 2,048 | 64 |
| Longest chain, measured | 92.6 ms of 650 | 5.1 ms of 630 |
| Most any number of workers can gain | 7.0x | 123x |
| Execution, 1 quiet core | 650.7 ms | 633.6 ms |
| 2 | 334.8 ms | 328.2 ms |
| 3 | 336.2 ms | **288.2 ms** (56,800 tx/s, 4.6 billion units/s) |

Two cores cannot show the difference, since eight transactions are
enough for them. With three, the compiler thread has no core of its own
and rounds vary more (one took 1.9 s).

There are no more quiet cores. On the busy machine of the GPU section
below, locks alone keep execution on the floor set by the longest chain:
335 and 504 ms with 8 workers against chains of 319 and 493, and 522 ms
with 16 against 508. With credits the best run with 16 workers takes
**123 ms** (133,600 tx/s, 10.7 billion units/s). Such runs range up to
739 ms there, depending on what else the machine does.

**On today's blocks it hardly matters.** Over the 200 captured slots
2,766 transactions are creditors, and the sum of the longest chains goes
from 34,433 transactions to 34,426. Pools and order books order those
blocks, not fee accounts.

### Four venues

The venues block has a chain through 3,457 of its 8,192 transactions:
the maker's updates all write the same order book, and swaps chain
through the pools. One worker takes 561.8 ms, two take 513.5 ms, and no
number of workers can take less than about 262 ms.

### Signatures and account hash

On the quiet cores, wide-wsol (16,384 signatures, 51,559 accounts
changed), both spread over the workers:

| | 1 worker | 2 | 3 |
|---|---:|---:|---:|
| Signatures | 276 ms | 146 ms | 100 ms |
| Account hash | 64 ms | 35 ms | 26 ms |
| Conflict DAG | 17 ms | 12 ms | 10 ms |
| Execution | 634 ms | 328 ms | 288 ms |
| **Whole block** | **1,003 ms** | **529 ms** | **436 ms** (37,500 tx/s, 3.0 billion units/s) |

The GPU numbers are from another machine (i9-12900 without AVX-512,
Radeon RX 6750 XT) that was busy with other work, load 10 to 67. Ranges
over two to four rounds, ms:

| Workers | Signatures, CPU | Signatures, GPU | Hash and finish, CPU | Hash and finish, GPU |
|---|---:|---:|---:|---:|
| 1 | 434 to 865 | **16 to 32** | 82 to 187 | **23 to 46** |
| 3 | 187 to 283 | **20 to 26** | 35 to 62 | 25 to 54 |
| 8 | 89 to 107 | **21 to 33** | **18 to 25** | 40 to 46 |
| 16 | 61 to 84 | **17 to 26** | **15 to 20** | 25 to 52 |

- **Signatures belong on the GPU** at any worker count: 16,384 in about
  25 ms.
- **The account hash does not, from eight workers on.** The GPU itself
  takes 3 ms, but collecting the accounts for it takes one thread 20 to
  45 ms. `EMBERDANCER_GPU_LTHASH=0` leaves the hash to the workers.
- The best whole blocks at 16 workers took 285 ms with the GPU and 290 ms
  without (57,500 and 56,500 tx/s). With execution times that vary
  threefold between rounds on that machine, this does not say which is
  faster.
- GPU runs give the same bank hash as all others.

Earlier the GPU "did not engage". That library had been built without
the Vulkan headers. A second trap: the harness warms up by running the
block once, and the GPU verifier remembers the last block it verified, so
the timed run would show 0.2 ms. The numbers above are with
`EMBERDANCER_GPU_SIG_REUSE=0`.

### Where a hop goes

Serial block, us per transaction. Stages from the runtime's own timers:

| Stage | Before | Now |
|---|---:|---:|
| Load accounts | 3.0 | 2.6 |
| Set up inner calls | 6.0 | 2.7 |
| Commit inner calls | 0.4 | 0.4 |
| Set up and commit the outer call | 0.6 | 0.6 |
| Commit the transaction | 0.8 | 0.8 |
| Programs and their system calls | 32.0 | 30.4 |

What a sampling profile of the execution window alone shows (the
sampling itself adds about 1 us):

| | Before | Now |
|---|---:|---:|
| Compiled program code | 21.2 | 20.3 |
| Addresses inner calls are signed for | 3.4 | 0.1 |
| Addresses searched for (`try_find`) | 1.7 | 1.9 |
| `sol_memcmp` and the lookup of what it compares | 1.7 | 1.3 |
| Zeroing the stack and heap after a program | 1.6 | 1.7 |
| Acquiring accounts | 1.0 | 0.9 |
| Looking for the upgradeable loader | 0.7 | under 0.1 |

- **The addresses of signers were the largest single item.** The memo of
  derived addresses existed but covered only the two system calls, not
  the seeds an inner call is signed with.
- The searches that remain are for each trader's own accounts. Every
  trader here is new, so there is nothing to remember.
- **What a new address costs is the curve check.** On a 4th generation
  EPYC the check takes 1.65 us, already 2.7 times faster than the usual
  exponentiation. Hashing takes 0.07 us, and two bump seeds are now
  hashed in the time of one. A version of the check without
  unpredictable branches was no faster.
- **Threads now share what they derive.** Over the 200 captured slots with
  6 workers, derivations fall from 96,992 calls to 48,428.
- Tried and dropped: opening less of a program's stack and heap to stores,
  so that less has to be zeroed after it. The extra callbacks cost more
  than they saved (1 to 2% slower).
- **Compiled code is now more than half of a hop.** What is left of the
  host is spread thin; the next items, entering system calls (1.4 us)
  and copying memory (0.6), are many small calls each.

## Token instructions that run directly

`conveyor_try_token_fastpath_core` runs an instruction of the canonical
SPL Token or Token-2022 program without the VM when it is certain to
succeed and its cost is known exactly. Of the 169,870 token program calls
in 200 mainnet slots:

| | At first | `12b4635` | `5ec839e` | Now |
|---|---:|---:|---:|---:|
| Transfers | 17,827 | 77,629 | 77,629 | 85,443 |
| Account creation, sync, close, burn, freeze and thaw | 0 | 0 | 72,051 | 78,705 |
| Left to the VM | 152,043 | 92,241 | 20,190 | 5,722 |

The swap blocks above gain nothing from the last step: all their token
calls were direct before.

**What Token-2022 charges follows one rule.** It finds an extension by
walking the list from the start, 54 units per entry it passes. The cost
of an instruction is then a constant, plus 54 units per step of each
lookup, plus a constant for each extension it was looking for and found.
So any order of the known extensions is covered, and not a list of
layouts seen so far:

| Lookup | Units when found |
|---|---:|
| Transfer: fee, pause switch, permanent delegate, hook | 260, 68, 80, 73 |
| Transfer: CPI guard on the source, memo switch on the destination | 86, 68 |
| Burn: pause switch, permanent delegate, CPI guard | 68, 80, 86 |

A transfer fee adds:

- 192 units to compute it, 1 less if the maximum applies;
- 8 more if `amount * basis points + 9,999` is below 2^14, no longer than
  the divisor;
- 111 and 54 per step to add it to the destination's withheld amount.

Left to the VM on purpose:

- Fees on a dividend of 2^64 or more. They go through a wide division
  whose cost varies.
- Extensions that are switched on: a hook with a program, a paused mint,
  required memos, a CPI guard. Also confidential accounts, multisig
  authorities, transfers to oneself, and anything that would fail.

Found by checking against the program and not by reading about it:
`SyncNative` computes the rent reserve from the current rent and
replaces the one stored in the account.

## Checks

- **Mainnet**: 200 of 200 signed bank hashes with credits, remembered
  addresses and direct token instructions all on and all verified. That
  is 164,148 token instructions also run in the VM, 275,133 remembered
  addresses derived again, and 3,110 program executions in which the
  balance of a credited account was tracked. Block effects are
  byte-identical to the interpreter's.
- **Gauntlet**: every block gives one bank hash, one set of block effects
  and one list of transaction results, with credits and without, over 1
  to 16 workers.
- **Credits, wrong on purpose**: with a pool's own vault on the list in
  place of the fee account, the tracker reports the balance reaching 46
  places, and without the tracker the check of the private copy stops the
  run.
- **Credits next to other uses** (`gen --disturb 5`): every fifth
  transaction deposits into a fee account and syncs it, sends it a plain
  transfer, reads it, or names an account in its place that was closed
  and made into something larger. The last one stopped an earlier
  version of the code.
- `token_fastpath_fuzz.py`: 204,000 random instructions, 133,089 taken
  directly, all equal to the VM in result, units, accounts and logs
  (earlier versions said they compared logs, but logging was off). Half
  of them have made up extension lists. Five wrong versions of the rules
  were all caught: no check for a paused mint, for a hook, or for
  overflow of the withheld amount, the fee schedule switching an epoch
  late, and the 8 units charged below a product of 10,000.
- `test_vm_syscall_pda` has eight threads overwrite and read one set of
  the shared table. Without the second look at the sequence number it
  fails at once.
- `test_exec_par_dag` compares the DAG with every pair of conflicting
  uses, credits included. `test_vm_taint` covers the tracker.

What the credit list rests on is stated in
[EMBERDANCER.md](../EMBERDANCER.md): the tracker vouches for the
executions it saw, not for every path through the program.

## How the blocks are made

Everything comes from a captured mainnet chain: programs, pools, mints,
vaults, fee accounts, and one real buy and one real sell per pool as
templates.

Changed from the capture:

- **Traders** are generated keypairs, because every transaction has to
  carry a valid signature. Their token accounts copy the layout of the
  pool's vaults, and every address derived from the trader is derived
  again.
- **Pools in the wide blocks** are 256 copies of one real pool under new
  mints. In `wide` the quote mint is new as well, which gives each copy
  fee accounts of its own. In `wide-wsol` it stays wrapped SOL, and each
  copy gets its own coin creator.
- **The prop AMM's maker** has new keys too, in the transactions and in
  the program's accounts. Its updates are the captured ones, in order.
  Swaps against that AMM are not in the block: takers reach it only from
  inside routers, and the capture does not record inner instructions.
- **Program-wide accounts are locked read-only.** Some captured
  clients lock them for writing, which the program does not need and
  which would put unrelated swaps in sequence.
- **Cost limits are lifted** (`EMBERDANCER_SYNTH_UNCAPPED`, synthetic
  chains only). No real block may cost this much.

Every sixth transaction asks for a price it cannot get and fails. The
lattice sells into one pool and buys from another; each run of eight
transactions pairs up all 16 pools, at distance 1, 2 or 3 in turn. All
swaps are a small share of the pool, so reserves barely move.

## Reproduce

```bash
G=contrib/emberdancer-bench/defi_gauntlet.py
python3 $G gen --cap-dir $CAPTURE --out-dir world/a --topology serial    --txns 8192
python3 $G gen --cap-dir $CAPTURE --out-dir world/b --topology lattice   --txns 4096
python3 $G gen --cap-dir $CAPTURE --out-dir world/c --topology wide      --txns 16384
python3 $G gen --cap-dir $CAPTURE --out-dir world/d --topology wide-wsol --txns 16384
python3 $G gen --cap-dir $CAPTURE --out-dir world/e --topology venues    --txns 8192

# one worker, serial block
python3 $G run --world world/a --so $SO --jit-lib $JIT --out-dir out/a --config jit-token \
  --exec-cpus 2 --jit-cpus 1 EMBERDANCER_CONVEYOR=0

# credits off, on, and on with every check
python3 $G run --world world/d --so $SO --jit-lib $JIT --out-dir out/d --config jit-token --name locks
python3 $G run --world world/d --so $SO --jit-lib $JIT --out-dir out/d --config jit-token --name credits \
  --workers 8 EMBERDANCER_OPT_VAULT=1
python3 $G run --world world/d --so $SO --jit-lib $JIT --out-dir out/d --config jit-verify --workers 4 \
  EMBERDANCER_OPT_VAULT=1 EMBERDANCER_VERIFY_CREDIT=1 EMBERDANCER_VERIFY_PDA_CACHE=1

# signatures on the GPU, account hash on the workers
python3 $G run --world world/d --so $SO --jit-lib $JIT --out-dir out/d --config jit-token --name gpu \
  --workers 8 EMBERDANCER_OPT_VAULT=1 EMBERDANCER_GPU=1 EMBERDANCER_GPU_WAVE_MIN=4096 \
  EMBERDANCER_GPU_LTHASH=0 EMBERDANCER_GPU_SIG_REUSE=0

python3 $G report --stages out/d/*.json   # stops if any two runs disagree

python3 contrib/emberdancer-bench/token_fastpath_fuzz.py --cap-dir $CAPTURE --so $SO --seed 1
```

`gen` needs the Python package `cryptography`. The serial rows use the
general executor (`EMBERDANCER_CONVEYOR=0`), which reports stage times.
