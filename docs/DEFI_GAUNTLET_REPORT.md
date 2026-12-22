# DeFi gauntlet: where the engine stops

The captured mainnet blocks average 34M compute units in 685
transactions, too little work to show what limits the execution engine.
`contrib/emberdancer-bench/defi_gauntlet.py` builds three blocks that
do, out of deployed programs and captured state, and replays them
through the block harness (`fd_exec_wave_execute_block`).

| Block | Transactions | Units executed | Dependency depth | Widest wave |
|---|---:|---:|---:|---:|
| serial | 2,048 and 8,192 | 164M and 657M | one per transaction | 1 |
| lattice | 4,096 | 677M | 512 | 8 |
| wide | 16,384 | 1,270M | 64 | 256 |

## Results

Execution time only, best of three interleaved rounds. One Zen 5 core at
a fixed 4.0 GHz, isolated from the scheduler, gcc 14.2 build. Other jobs kept the rest of the machine
busy (load 46 to 56) on cores with a separate L3 cache. Best and worst
round differ by at most 4%.

| Block, 1 worker | Interpreter | Native code | Native code + direct token transfers |
|---|---:|---:|---:|
| serial, 2,048 | 177.5 us/tx | 52.9 | **44.4** |
| serial, 8,192 | 176.1 us/tx | 49.7 | **41.9** (23,900 tx/s, 0.52 ns per unit) |
| lattice, 4,096 | 362.8 us/tx | 105.1 | **88.2** |
| wide, 16,384 | 176.1 us/tx | 50.6 | **43.5** |

On up to three such cores (the machine has no more; load 100 to 113
elsewhere during these runs, which vary by up to 17%):

| Block, direct token transfers on | 1 worker | 2 | 3 |
|---|---:|---:|---:|
| lattice | 361 ms | 324 ms | 200 ms |
| wide | 713 ms | 412 ms | 323 ms (50,700 tx/s, 3.9 billion units/s) |

- **A hop on one contested pool costs 42 us.** That is the ceiling for a
  block in which everything swaps on one pool: 23,900 swaps/s. More
  workers do not help.
- Native code is 3.5 times the interpreter, 4.2 times with direct token
  transfers.
- A direct transfer saves about 0.9 us over running the token program
  natively; there are 8.3 of them per swap transaction.
- The lattice's longest dependency chain takes 51 ms of its 361 ms, so
  it cannot run more than 7.1 times faster than one worker however many
  there are. For the wide block that bound is 135.

### Where a hop goes

Serial block, 8,192 transactions, native code and direct transfers, us
per transaction:

| Stage | us |
|---|---:|
| Load accounts | 2.9 |
| Set up inner calls | 5.8 |
| Commit inner calls | 0.4 |
| Set up and commit the outer call | 0.6 |
| Commit the transaction | 0.8 |
| Programs and their system calls | about 31 |

By a sampling profile of the whole process, compiled program code is
roughly half of a hop. Most of the other half is the host: address
derivation, inner calls, address translation, account acquisition. A
faster compiler alone can at most about double this block.

Outside execution, the serial block spends 138 ms on signatures, 30 ms
on the account hash and 9 ms on the dependency graph, on one core.

### Not measured

- **More than three workers on quiet cores.** Runs with 4, 8 and 16
  workers on the shared cores all gave the same result bit for bit, but
  their times follow the other load (8 workers were no faster than 4).
  The best of them, 16 workers on the wide block, took 410 ms, slower
  than three quiet cores.
- **The GPU account hash.** It did not engage on the test machine. The
  account hash is 64 ms of the wide block's 1,082 ms on one core.

## Direct token transfers

`conveyor_try_token_fastpath_core` runs a transfer of the canonical SPL
Token or Token-2022 program without the VM when its cost is a constant.
Over 200 mainnet slots (169,870 token program calls, 86,180 of them
transfers):

| | Before | Now |
|---|---:|---:|
| Transfers run directly | 17,827 | 77,629 |
| of those, Token-2022 | 0 | 20,631 |

What had kept them out:

- **Wrapped SOL** was refused. It is the most common transfer there is
  (25,520 of the `TransferChecked` calls). It costs 7 units more.
- **A read-only mint** was refused for Token-2022, and that is every
  ordinary transfer. The flag does not change the cost.
- **A writable authority, or one with data** (a pool) was refused. A
  writable authority costs one unit less; its data costs nothing.
- **Mints with metadata**, nearly all Token-2022 mints in use, were
  refused. The cost depends on the order of the extension types, not on
  their size or contents.

The other 83,690 token calls are not transfers: account creation, size
queries, closing accounts. They still run in the VM, as do transfers
under mints with a transfer fee or hook, multisig authorities and
delegates that sign.

## Checks

- 200 of 200 signed mainnet bank hashes with direct transfers on, and
  every one of the 77,629 also run in the VM with equal units, accounts
  and logs. Block effects are byte-identical to a run without them.
- `token_fastpath_fuzz.py`: 160,000 random transfers around the guards,
  57,357 taken directly and all equal to the VM. A build with one cost
  off by one, and a build without the delegate guard, both fail it.
- Every gauntlet block gives one bank hash, one set of block effects and
  one list of transaction results over interpreter, native code and
  direct transfers, and over 1 to 16 workers. All 296,980 transfers in
  them were also checked against the VM.
- A native inner call that changes no account's size or permissions
  leaves the caller's region table alone (since `ebb3332`).
  `test_cpi_semantics` passes on native code and fails in a build where
  a changed region is ignored.

## How the blocks are made

Everything comes from a captured mainnet chain: programs, pools, mints,
vaults, fee accounts, and one real buy and one real sell per pool as
templates. The venue is PumpSwap, the most used one in the capture. A
swap makes token transfers in both token programs, a fee program call
and an event call to itself.

Changed from the capture:

- **Traders** are generated keypairs, because every transaction has to
  carry a valid signature. Their token accounts copy the layout of the
  pool's vaults, and every address derived from the trader is derived
  again.
- **Pools in the wide block** are 256 copies of one real pool under new
  mints. On mainnet all pools quoted in wrapped SOL write to the same
  eight protocol fee accounts, which would limit the block to width 8.
  The new quote mint gives each copy its own. It is not wrapped SOL.
- **Program-wide accounts are locked read-only.** Some captured
  clients lock them for writing, which the program does not need and
  which would put unrelated swaps in sequence.
- **Cost limits are lifted** (`EMBERDANCER_SYNTH_UNCAPPED`, synthetic
  chains only). No real block may cost this much.

Every sixth transaction asks for a price it cannot get and fails. The
lattice sells into one pool and buys from another; each run of eight
transactions pairs up all 16 pools, at distance 1, 2 or 3 in turn. All
swaps are 1/200,000 of the pool, so reserves barely move.

## Reproduce

```bash
G=contrib/emberdancer-bench/defi_gauntlet.py
python3 $G gen --cap-dir $CAPTURE --out-dir world/a --topology serial  --txns 8192
python3 $G gen --cap-dir $CAPTURE --out-dir world/b --topology lattice --txns 4096
python3 $G gen --cap-dir $CAPTURE --out-dir world/c --topology wide    --txns 16384

for c in interp jit jit-token jit-verify; do
  python3 $G run --world world/a --so $SO --jit-lib $JIT --out-dir out/a --config $c \
    --exec-cpus 2 --jit-cpus 1 EMBERDANCER_CONVEYOR=0
done
python3 $G report --stages out/a/*.json   # stops if any two runs disagree

python3 contrib/emberdancer-bench/token_fastpath_fuzz.py --cap-dir $CAPTURE --so $SO --seed 1
```

`gen` needs the Python package `cryptography`. The serial rows use the
general executor (`EMBERDANCER_CONVEYOR=0`), which reports stage times;
the engine that takes such blocks by default measured 43.5 us per hop.
