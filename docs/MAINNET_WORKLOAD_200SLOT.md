# What 200 mainnet slots execute, and what puts it in order

Slots 482,658,242 to 482,658,441: 136,961 transactions, 740 programs,
6.05 billion compute units executed (6.83 billion counting what the cost
model adds for signatures, locks and data). Every slot of both runs
behind this page reproduced its signed bank hash.

## In short

- **One market maker sets the pace.** The prop AMM `dammHkt7` executes
  43% of all units, and its quote updates are 76% of the time on the
  critical path. One fee payer sends 86% of them, 119 a slot, and those
  alone are 66% of the critical path.
- **Consecutive quote updates share almost no data.** Four accounts order
  them. One is never changed. One is a ring of at least 516 KB in which
  each update overwrites its own slot. What an update really reads from
  the one before it is a sequence number, two words of ring cursor, and
  the payer's balance.
- **Pools are locked much more than they are changed.** Of 7,862 pool
  edges on the longest chains, 274 carry pool data that the later
  transaction reads. The rest is mostly arbitrage that finds nothing to
  do or fails.
- **System calls are not where the time is.** Programs copy memory 19.9
  million times, and all of `sol_memcpy_`, `sol_memmove_`, `sol_memset_`
  and `sol_memcmp_` together take about 0.6 of 7.6 seconds, timer
  included.
- Votes do not appear: these blocks carry none as transactions.

## How it was measured

One worker on a 4th generation EPYC server (16 virtual cores), programs
compiled in advance with the optimizing compiler, direct token
instructions on. Other work ran on the machine at the same time (load 6),
so times are good to a few percent, not better. Counts are exact. Times
of a program exclude what it invokes, and include reading the clock
around every system call, roughly 10 ns each.

What transactions read and wrote comes from a second run in the tracking
interpreter, in units of 8-byte words. A word counts as read only if the
transaction had not fully written it before.

"VM" is instructions run in the virtual machine, "direct" is token
instructions the runtime executes itself.

## The 30 programs that take the most time

| # | Program | Top level | CPI | VM | Direct | M units | % units | ms | % time | us per call | ns per unit |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | prop AMM dammHkt7 `dammHk` | 213,602 | 0 | 213,602 | 0 | 2,620.7 | 43.3 | 2,342 | 31.0 | 11.0 | 0.89 |
| 2 | PumpSwap `pAMMBa` | 8,039 | 9,581 | 17,620 | 0 | 565.6 | 9.3 | 502 | 6.7 | 28.5 | 0.89 |
| 3 | Associated Token `AToken` | 22,727 | 1,263 | 23,990 | 0 | 291.0 | 4.8 | 327 | 4.3 | 13.6 | 1.12 |
| 4 | Pump.fun `6EF8rr` | 2,956 | 6,585 | 9,541 | 0 | 271.8 | 4.5 | 275 | 3.6 | 28.8 | 1.01 |
| 5 | `EtrnLzgbS7nMMy5fbD42kXiUzGg8XQzJ972Xtk1cjWih` | 7,559 | 3,892 | 11,451 | 0 | 201.8 | 3.3 | 185 | 2.5 | 16.2 | 0.92 |
| 6 | Jupiter v6 `JUP6Lk` | 3,843 | 5,840 | 9,683 | 0 | 54.9 | 0.9 | 175 | 2.3 | 18.1 | 3.20 |
| 7 | Raydium CLMM `CAMMCz` | 1,070 | 1,666 | 2,736 | 0 | 114.7 | 1.9 | 142 | 1.9 | 52.0 | 1.24 |
| 8 | Orca Whirlpool `whirLb` | 565 | 2,055 | 2,620 | 0 | 93.1 | 1.5 | 120 | 1.6 | 45.6 | 1.28 |
| 9 | BisonFi `BiSoNH` | 2,493 | 2,873 | 5,366 | 0 | 175.8 | 2.9 | 116 | 1.5 | 21.5 | 0.66 |
| 10 | Meteora DLMM `LBUZKh` | 410 | 4,170 | 4,580 | 0 | 83.2 | 1.4 | 112 | 1.5 | 24.5 | 1.35 |
| 11 | Raydium CPMM `CPMMoo` | 514 | 2,596 | 3,110 | 0 | 72.5 | 1.2 | 89 | 1.2 | 28.8 | 1.23 |
| 12 | `dPro1D5wiqnGMH8vMDG23jh35btTHoWdyqXjqkqxe8n` | 608 | 1,973 | 2,581 | 0 | 41.4 | 0.7 | 84 | 1.1 | 32.4 | 2.02 |
| 13 | `MEViEnscUm6tsQRoGd9h6nLQaQspKj7DB2M5FwM3Xvz` | 946 | 0 | 946 | 0 | 35.9 | 0.6 | 78 | 1.0 | 82.0 | 2.16 |
| 14 | DFlow `DF1ow4` | 526 | 1,834 | 2,360 | 0 | 29.1 | 0.5 | 76 | 1.0 | 32.2 | 2.62 |
| 15 | SPL Token `Tokenk` | 20,763 | 96,911 | 2,086 | 115,588 | 15.0 | 0.2 | 67 | 0.9 | 0.6 | 4.48 |
| 16 | Token-2022 `Tokenz` | 5,790 | 46,406 | 3,636 | 48,560 | 129.4 | 2.1 | 63 | 0.8 | 1.2 | 0.49 |
| 17 | Pump fees `pfeeUx` | 52 | 8,704 | 8,756 | 0 | 47.7 | 0.8 | 63 | 0.8 | 7.2 | 1.31 |
| 18 | `Prism8hsRo6Ww5jiN5Zeh3YDPLZHqHduCPSAV7JF7qv` | 1,067 | 0 | 1,067 | 0 | 32.0 | 0.5 | 62 | 0.8 | 58.1 | 1.93 |
| 19 | Meteora DAMM v2 `cpamdp` | 1,662 | 2,048 | 3,710 | 0 | 27.3 | 0.5 | 60 | 0.8 | 16.3 | 2.21 |
| 20 | `MAyhSmzXzV1pTf7LsNkrNwkWKTo4ougAJ1PPg47MD4e` | 849 | 863 | 1,712 | 0 | 54.7 | 0.9 | 56 | 0.7 | 32.6 | 1.02 |
| 21 | `DRVSpZ2YUYYKgZP8XtLhAGtT1zYSCKzeHfb4DgRnrgqD` | 145 | 630 | 775 | 0 | 35.9 | 0.6 | 54 | 0.7 | 69.1 | 1.49 |
| 22 | `EHbpdi8WraHgjcQebkPTjgRQEHUhiayDr3SXFyc2uPpr` | 730 | 0 | 730 | 0 | 32.7 | 0.5 | 51 | 0.7 | 70.1 | 1.56 |
| 23 | `ojh19ojaKduoJZuaJADhcVGp4xt1TcdAvZmpVsCorch` | 2,833 | 1,143 | 3,976 | 0 | 46.9 | 0.8 | 50 | 0.7 | 12.6 | 1.07 |
| 24 | `HiP3dRdEbzPETVLrwu7Mht6G3XQkPVF6dUgXtDFeiRvH` | 640 | 0 | 640 | 0 | 26.5 | 0.4 | 49 | 0.6 | 76.0 | 1.83 |
| 25 | `HsyXSoHqZBKm9whMoVVszekT5ivGLwNRrZHyFdjK3hfD` | 93 | 0 | 93 | 0 | 37.0 | 0.6 | 44 | 0.6 | 475.7 | 1.20 |
| 26 | PancakeSwap CLMM `HpNfyc` | 71 | 548 | 619 | 0 | 34.2 | 0.6 | 44 | 0.6 | 71.0 | 1.28 |
| 27 | `4Gb7ZsQv7o8LYKr5W23SMuLsbqzs4yGTZE7qXd4ST78f` | 2,209 | 0 | 2,209 | 0 | 23.9 | 0.4 | 42 | 0.6 | 19.0 | 1.75 |
| 28 | `BrbjhtC6M1eXP3Dz1KMrf7VNBTCFfjMX2PznR9o3Eehy` | 159 | 0 | 159 | 0 | 90.7 | 1.5 | 41 | 0.5 | 259.5 | 0.45 |
| 29 | Byreal CLMM `REALQq` | 7 | 475 | 482 | 0 | 34.8 | 0.6 | 41 | 0.5 | 85.1 | 1.18 |
| 30 | `BevFQ2LKT3riywRANkmWWKE5dksoTkpCtn7B1uzp56A3` | 5,464 | 0 | 5,464 | 0 | 7.4 | 0.1 | 40 | 0.5 | 7.2 | 5.32 |

The other 710 programs: 12.0% of units, 27.8% of time.

Addresses without a name are programs this page does not try to identify.

### Their system calls

| Program | memcpy | memmove | memset | memcmp | CPI | find PDA | create PDA | hash and curve | sysvar | log |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| prop AMM dammHkt7 | 15,331,668 | 105,853 | 847,563 |  | 1,963 | 1,232 |  |  | 213,677 | 214,029 |
| PumpSwap | 1,046,175 |  | 15,214 | 1,125,124 | 48,959 | 73,382 | 1,709 |  | 30,985 | 19,295 |
| Associated Token | 37,452 |  | 17,720 |  | 70,879 | 23,990 |  |  | 17,720 | 41,709 |
| Pump.fun | 437,620 |  | 8,670 | 393,150 | 14,096 | 43,705 | 2,720 |  | 20,258 | 13,131 |
| `EtrnLzgb` | 127,202 | 6 | 23,597 |  | 3,792 | 811 |  |  | 16,215 | 2,880 |
| Jupiter v6 | 204,701 | 268 | 89 | 66 | 14,742 |  |  | 156 | 234 | 4,411 |
| Raydium CLMM | 265,480 |  | 12,925 | 6,655 | 5,046 | 546 | 7,138 |  | 8,477 | 6,090 |
| Orca Whirlpool | 247,854 | 6,907 | 3,140 | 191,461 | 4,862 | 3,113 |  |  | 3,100 | 5,082 |
| BisonFi | 29,802 |  | 11,505 |  | 5,760 |  |  | 40 | 6,991 | 6,782 |
| Meteora DLMM | 116,820 | 484 | 13,458 | 2,816 | 6,412 | 23 |  |  | 3,268 | 1,825 |
| Raydium CPMM | 212,358 |  | 12,081 | 5,861 | 1,158 | 3,116 |  |  | 4,302 | 11,267 |
| `dPro1D5w` | 82,878 | 664 | 5,880 | 4,309 | 5,472 | 392 |  |  | 3,487 | 1,331 |
| `MEViEnsc` | 66,080 | 6,939 | 1,216 |  | 43 | 639 |  |  | 988 | 946 |
| DFlow | 45,574 |  | 393 | 136 | 3,998 | 2,391 |  | 849 | 746 | 1,842 |
| SPL Token |  |  | 715 |  |  |  |  |  | 67 | 41 |
| Token-2022 | 11,875 | 40 | 964 |  | 18 | 24 |  |  | 1,263 | 3,759 |
| Pump fees | 36,548 |  | 19 | 44,190 | 104 | 256 | 8,652 |  | 103 | 8,756 |
| `Prism8hs` | 80,043 | 1,209 | 3,225 |  | 60 |  |  | 2,336 | 2,225 | 3,372 |
| Meteora DAMM v2 | 22,752 | 1,215 | 3,017 | 3,220 | 5,620 | 12 |  |  | 5,598 | 1,887 |
| `MAyhSmzX` | 108,843 |  | 2,583 | 867 | 1,727 | 6,900 |  |  | 2,597 | 1,715 |
| `DRVSpZ2Y` | 29,891 | 122 |  | 290 | 1,383 | 2,584 |  |  | 1,027 | 10,767 |
| `EHbpdi8W` | 32,867 |  | 4,384 |  | 16 |  |  |  | 730 | 8 |
| `ojh19oja` | 2,943 |  | 2,286 |  |  | 3,429 |  | 184,380 | 3,429 | 1,143 |
| `HiP3dRdE` | 90,875 |  | 1,280 |  | 34 | 103 |  |  | 640 | 3,235 |
| `HsyXSoHq` | 44,312 |  | 661 | 1,216 | 1,008 | 4 | 19 | 7,864 | 133 | 186 |
| PancakeSwap CLMM | 58,127 |  | 1,615 | 40,975 | 1,164 | 619 | 2,384 |  | 1,827 | 1,267 |
| `4Gb7ZsQv` | 13,730 |  | 3,949 |  | 6 | 6 | 3,892 |  | 2,192 |  |
| `BrbjhtC6` | 17,097 | 4 | 1,244 |  | 21 |  |  |  | 162 | 642 |
| Byreal CLMM | 47,509 |  | 1,707 | 44,656 | 960 | 1,104 | 1,961 |  | 2,563 | 1,281 |
| `BevFQ2LK` | 5,474 |  |  |  | 38 | 1 |  |  |  | 1 |

### All programs

| Syscall | Calls | From native code | From the region table | ms | ns each |
|---|---:|---:|---:|---:|---:|
| `sol_memcpy_` | 19,795,438 | 19,707,757 | 19,584,478 | 476.8 | 24 |
| `sol_invoke_signed_rust` | 192,498 | 190,049 | 0 | 227.0 | 1,194 |
| `sol_try_find_program_address` | 180,685 | 178,868 | 0 | 170.7 | 954 |
| `sol_invoke_signed_c` | 49,533 | 48,412 | 0 | 97.6 | 2,017 |
| `sol_memcmp_` | 2,148,104 | 2,121,117 | 2,121,114 | 78.1 | 37 |
| `sol_secp256k1_recover` | 766 | 709 | 0 | 62.5 | 88,140 |
| `sol_log_` | 352,308 | 350,425 | 0 | 35.7 | 102 |
| `sol_memset_` | 1,050,447 | 1,046,960 | 1,046,457 | 33.9 | 32 |
| `sol_sha256` | 226,320 | 221,946 | 0 | 19.1 | 86 |
| `sol_alt_bn128_group_op` | 56 | 49 | 0 | 13.6 | 277,039 |
| `sol_create_program_address` | 36,484 | 35,561 | 0 | 12.8 | 360 |
| `sol_get_clock_sysvar` | 290,645 | 289,021 | 0 | 11.7 | 41 |
| `sol_curve_multiscalar_mul` | 305 | 297 | 0 | 11.7 | 39,357 |
| `sol_curve_validate_point` | 4,724 | 4,576 | 0 | 8.0 | 1,759 |
| `sol_memmove_` | 128,689 | 127,898 | 101,325 | 7.4 | 57 |
| `sol_get_sysvar` | 58,052 | 57,066 | 0 | 5.4 | 94 |
| `sol_log_data` | 43,944 | 43,404 | 0 | 3.6 | 83 |
| `sol_get_rent_sysvar` | 54,472 | 54,005 | 0 | 3.2 | 60 |
| `sol_get_return_data` | 28,238 | 28,128 | 0 | 2.6 | 94 |
| `sol_keccak256` | 4,795 | 4,317 | 0 | 2.4 | 547 |
| `sol_set_return_data` | 18,529 | 18,325 | 0 | 1.8 | 101 |
| `sol_poseidon` | 164 | 81 | 0 | 1.7 | 21,477 |
| `sol_get_stack_height` | 7,381 | 7,221 | 0 | 0.5 | 71 |
| `sol_log_pubkey` | 2,009 | 1,910 | 0 | 0.5 | 241 |
| `sol_get_last_restart_slot` | 4,538 | 4,436 | 0 | 0.4 | 101 |
| `sol_log_64_` | 1,122 | 1,055 | 0 | 0.1 | 121 |

"From the region table" are memory calls answered without the general
address translation. The rest are first writes to an account, accounts
that grow, and errors. The interpreter ran the calls that did not come
from native code, and those are not timed.

## The critical path

Two transactions are ordered if one locks an account for writing that the
other names. For every slot the longest chain was taken twice: counting
transactions, which gives the 34,433 quoted elsewhere, and weighted by
how long each transaction took. Where several chains are equally long,
one was picked. An edge that several accounts explain is listed under the
first kind in the table, so a fee payer's own chain appears only where
nothing else is shared.

### By number of transactions

| What orders the two transactions | Edges | % | ms of the later one | % |
|---|---:|---:|---:|---:|
| prop AMM state | 24,053 | 70.3 | 2,622 | 86.4 |
| pool state | 7,862 | 23.0 | 214 | 7.0 |
| other program state | 457 | 1.3 | 46 | 1.5 |
| token account | 969 | 2.8 | 57 | 1.9 |
| tip account | 64 | 0.2 | 5 | 0.2 |
| fee payer's own chain | 569 | 1.7 | 47 | 1.6 |
| other System account | 201 | 0.6 | 8 | 0.3 |
| barrier | 58 | 0.2 | 5 | 0.2 |
| first transaction of each chain | | | 33 | 1.1 |

| Account | Owner | Edges it is part of | It alone | ms |
|---|---|---:|---:|---:|
| `895iPhzwT2tBufLnRpYtBG3gif1HDDUfpH2AqbS5joo4` | prop AMM dammHkt7 | 23,729 | 92 | 2,571 |
| `DZ7XfUqyHoRKnJLRApxmJ943xHJ7NDBUTqpbooviEtbU` | prop AMM dammHkt7 | 23,617 | 0 | 2,562 |
| `9ZmkAjchWmsX6gbGzHCf1uqVF47vpjAyHacsq1SsggRe` | System | 21,303 | 511 | 2,302 |
| `3xcF5HdRWAHDKNcHWn5UuL3hkU1EuMuD4NiRB4KC44BU` | prop AMM dammHkt7 | 8,063 | 0 | 874 |
| `FNrcQDHNsVx1e4RzxNXkZfqvnKYBTxG8ZKv8opH74q6F` | prop AMM dammHkt7 | 6,132 | 0 | 664 |
| `H2jHE8DpRadryv3rn2ycpa2jDnBDRFG4Lzw2DB2hKKTq` | Token-2022 | 2,838 | 720 | 61 |
| `5YxQFdt3Tr9zJLvkFccqXVUwhdTWJQc1fFg2YPbxvxeD` | Pump fees | 2,386 | 888 | 66 |
| `5csnFLkQnKwGbnAZ3BcFmwEhuWb99NbzSYdv7ShNVtR2` | Pump.fun | 1,044 | 0 | 25 |
| `D6E8TZMbycUfQBAjTj6g1MPebxWi6LYvYBCBs9XCbdYP` | Token-2022 | 1,044 | 0 | 25 |
| `CCXh2JbmaBcooKWbiazDcN9fwVKtHBa9pTmm1xd3QyZx` | Token-2022 | 1,044 | 0 | 25 |
| `5KFtvW5Fu9YATYoGjLRYkEJKLyaCRDuuXBGKyi9fJpCo` | Token-2022 | 778 | 0 | 23 |
| `B9ARPkxjAhxPw8SoeJ6N4QA3zz3twdc7bTJowziySYGQ` | Pump.fun | 778 | 0 | 23 |
| `H3BqgiRCanMa4PRjryCe6mZQs3ab6PnpWAnv7qAxu5Ss` | Token-2022 | 778 | 0 | 23 |
| `FWnXa6zkNiptwFcHMQNNfU1tX6PvfgaLhbMSejUJJyo` | Token-2022 | 751 | 0 | 12 |
| `8vxNTZfcC5X2QTzrn1wXeBnDciyVUr1GKMiHssWYEsFe` | Pump.fun | 751 | 0 | 12 |
| `Acar5pR7qidMXmzo3uoufJexSrit8hjbgVpARddjESha` | System | 745 | 0 | 12 |
| `LcbEQyTo3qJyzFjJAkCDbyJ6bEZduL38VPMkNAsRqXJ` | `BevFQ2LK` | 671 | 101 | 8 |
| `3oYKtxj9SmsaisPx4wbhPNsH3i2WHVaebHR3nCPZr3nU` | Token-2022 | 640 | 0 | 11 |
| `D49pm9uYmzFJ3wdLSYhBuqiLAVSfMUtxw7agKxcvfkQ5` | Pump.fun | 640 | 0 | 11 |
| `97sTtRaebgqj31u9eZyNMVEwQ738AWg6zovytb7hKHNS` | Token-2022 | 562 | 0 | 10 |

| Stretch of the chain that one account explains | Stretches | Transactions in them |
|---|---:|---:|
| 2-3 | 2,091 | 4,930 |
| 4-7 | 828 | 4,098 |
| 8-15 | 237 | 2,411 |
| 16-31 | 47 | 982 |
| 32-63 | 16 | 725 |
| 64+ | 145 | 24,451 |

### By time

| What orders the two transactions | Edges | % | ms of the later one | % |
|---|---:|---:|---:|---:|
| prop AMM state | 24,237 | 83.9 | 2,699 | 75.8 |
| pool state | 3,006 | 10.4 | 258 | 7.2 |
| router state | 1 | 0.0 | 0 | 0.0 |
| other program state | 460 | 1.6 | 96 | 2.7 |
| token account | 383 | 1.3 | 56 | 1.6 |
| tip account | 88 | 0.3 | 16 | 0.4 |
| fee payer's own chain | 556 | 1.9 | 51 | 1.4 |
| other System account | 107 | 0.4 | 9 | 0.3 |
| barrier | 58 | 0.2 | 37 | 1.0 |
| first transaction of each chain | | | 339 | 9.5 |

| Account | Owner | Edges it is part of | It alone | ms |
|---|---|---:|---:|---:|
| `895iPhzwT2tBufLnRpYtBG3gif1HDDUfpH2AqbS5joo4` | prop AMM dammHkt7 | 23,674 | 94 | 2,563 |
| `DZ7XfUqyHoRKnJLRApxmJ943xHJ7NDBUTqpbooviEtbU` | prop AMM dammHkt7 | 23,563 | 0 | 2,554 |
| `9ZmkAjchWmsX6gbGzHCf1uqVF47vpjAyHacsq1SsggRe` | System | 21,505 | 515 | 2,323 |
| `3xcF5HdRWAHDKNcHWn5UuL3hkU1EuMuD4NiRB4KC44BU` | prop AMM dammHkt7 | 8,294 | 0 | 898 |
| `FNrcQDHNsVx1e4RzxNXkZfqvnKYBTxG8ZKv8opH74q6F` | prop AMM dammHkt7 | 6,381 | 0 | 690 |
| `G7R1hrSeTM5iJgDm29DVvqQXPDks48rsXXZ6nQP3ekB` | Token-2022 | 801 | 0 | 95 |
| `FhcafaPuFseLBtvjBSYoHAsjPttM8SguGfnL8VNPNsfV` | SPL Token | 801 | 0 | 95 |
| `GpvDD8xT116Uq6rFgFA22AvrjCavBuZrf7mJkvJWJgvt` | Raydium CPMM | 801 | 0 | 95 |
| `3cotSUE53VCSyNqzE1GW2jAhfDiL77LtZUuYmK4QjnEb` | Raydium CPMM | 773 | 0 | 84 |
| `8FnX3xo2yYw3EUE6w3nQA4GfXGS9wpK6oj3veJpbFzLo` | BisonFi | 242 | 26 | 83 |
| `2Y7HATmn9aJBcxCskE5V2U2epmjvkZmB51zTJBbhj4cU` | SPL Token | 207 | 0 | 75 |
| `ATRsNGv2nDw7hSMfkUTBoVUDsFDwN7po7KbecyiGWNB4` | SPL Token | 207 | 0 | 75 |
| `36JeDeThVGh4uR4UvVb6hZbc5GCv2oz86ZKFfrLqjNqP` | SPL Token | 551 | 0 | 71 |
| `4JRm5HTERpGF37HyufMQYGpNafQ1bAbd7hrDdApbryJ1` | Token-2022 | 551 | 0 | 71 |
| `ED3apauYKjpMEjHYPVrnewjwFVFwkvsXEFHybWBFpfSb` | `dPro1D5w` | 551 | 0 | 71 |
| `HX9GAAMXtQrSe5CEd9eAwP15gGayN4HtkK29hsAVrwoA` | `dPro1D5w` | 551 | 0 | 71 |
| `9En8KGujjkQpD5y62uvhRxt6HUgEKuR12ENaVY7HieZ2` | `dPro1D5w` | 545 | 0 | 69 |
| `5YxQFdt3Tr9zJLvkFccqXVUwhdTWJQc1fFg2YPbxvxeD` | Pump fees | 618 | 279 | 63 |
| `A6dpb5SPgMs4UYm3SsC8cNpsDdkkJnt7ySdm6cQEznmH` | Meteora DLMM | 455 | 0 | 59 |
| `BQbppW1K1LJ1qfirJ9BQu4br3jwxCbZnkjJMk5Lpbiv5` | Meteora DLMM | 455 | 0 | 59 |

| Stretch of the chain that one account explains | Stretches | Transactions in them |
|---|---:|---:|
| 2-3 | 1,109 | 2,623 |
| 4-7 | 353 | 1,772 |
| 8-15 | 125 | 1,284 |
| 16-31 | 29 | 626 |
| 32-63 | 10 | 526 |
| 64+ | 147 | 23,838 |

The three busiest accounts belong together: the maker's transactions name
all of them, and one of several more accounts of the same program.

Vote and stake accounts are not on the path at all, router state is on
one edge, and tip accounts are 0.4% of the time. Price feeds are not told
apart: any there are count as other program state.

### How long a chain each account makes on its own

Transactions that lock the account count one each, and readers between
two of them count one together. Averages per slot.

| Chain length | Accounts per slot | Slots with one | fee payer | prop AMM | pool | token account | other |
|---|---:|---:|---:|---:|---:|---:|---:|
| 2-3 | 289.3 | 200 | 33.7 | 7.6 | 50.8 | 106.0 | 91.1 |
| 4-7 | 224.4 | 200 | 24.8 | 6.5 | 50.7 | 72.4 | 70.0 |
| 8-15 | 109.9 | 200 | 12.0 | 5.2 | 28.6 | 32.9 | 31.2 |
| 16-31 | 40.4 | 200 | 4.1 | 4.1 | 11.0 | 12.8 | 8.4 |
| 32-63 | 17.7 | 200 | 0.5 | 3.1 | 5.1 | 7.2 | 1.9 |
| 64+ | 8.9 | 197 | 0.8 | 4.1 | 1.7 | 1.9 | 0.5 |

## What the later transaction really needs

For each edge of the longest chains (by number), what the earlier
transaction changed in the accounts they share:

| Edge | Edges | Later one reads changed data | of these 1 to 8 words | Only lamports, size or owner changed | Nothing it could see changed |
|---|---:|---:|---:|---:|---:|
| prop AMM state | 24,053 | 23,662 | 23,652 | 107 | 284 |
| pool state | 7,862 | 274 | 192 | 3,707 | 3,881 |
| other program state | 457 | 56 | 48 | 96 | 305 |
| token account | 969 | 16 | 16 | 73 | 880 |
| tip account | 64 | 0 | 0 | 39 | 25 |
| fee payer's own chain | 569 | 0 | 0 | 569 | 0 |
| other System account | 201 | 0 | 0 | 16 | 185 |
| barrier | 58 | 0 | 0 | 0 | 58 |

For the accounts most often on these chains, every pair of consecutive
transactions in a slot, on the chain or not:

| Account | Owner | Txns | Words read / written / changed per txn | Pairs | Nothing changed | Other lines | Same line | Overwritten unread | Read | Words read, per such pair | At byte offsets |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---|
| `895iPhzwT2` | prop AMM dammHkt7 | 26,616 | 1 / 1 / 0.0 | 26,432 | 26,432 | 0 | 0 | 0 | 0 | 0.0 |  |
| `DZ7XfUqyHo` | prop AMM dammHkt7 | 26,494 | 6 / 507 / 89.2 | 26,325 | 0 | 0 | 0 | 0 | 26,325 | 3.0 | 8, 16 |
| `3xcF5HdRWA` | prop AMM dammHkt7 | 12,846 | 29 / 29 / 1.0 | 12,696 | 0 | 0 | 0 | 0 | 12,696 | 1.0 | 40 |
| `FNrcQDHNsV` | prop AMM dammHkt7 | 10,427 | 29 / 29 / 1.0 | 10,296 | 0 | 0 | 0 | 0 | 10,296 | 1.0 | 40 |
| `H2jHE8DpRa` | Token-2022 | 13,094 | 1 / 0 / 0.0 | 12,894 | 12,779 | 103 | 0 | 0 | 12 | 1.0 | 64 |
| `5YxQFdt3Tr` | Pump fees | 13,483 | 0 / 0 / 0.0 | 13,091 | 13,081 | 10 | 0 | 0 | 0 | 0.0 |  |
| `5csnFLkQnK` | Pump.fun | 5,303 | 4 / 0 / 0.1 | 5,103 | 5,058 | 5 | 0 | 0 | 40 | 5.0 | 8, 16, 24, 32, 120 |
| `D6E8TZMbyc` | Token-2022 | 5,303 | 1 / 0 / 0.0 | 5,103 | 5,058 | 21 | 0 | 0 | 24 | 1.0 | 64 |
| `CCXh2JbmaB` | Token-2022 | 5,303 | 1 / 0 / 0.0 | 5,103 | 5,058 | 21 | 0 | 0 | 24 | 1.0 | 64 |
| `5KFtvW5Fu9` | Token-2022 | 6,294 | 2 / 0 / 0.1 | 6,094 | 5,705 | 298 | 0 | 0 | 91 | 1.0 | 64 |
| `B9ARPkxjAh` | Pump.fun | 6,294 | 5 / 2 / 0.4 | 6,094 | 5,705 | 108 | 1 | 0 | 280 | 3.4 | 16, 8, 24, 32, 120 |
| `H3BqgiRCan` | Token-2022 | 6,293 | 3 / 0 / 0.1 | 6,093 | 5,705 | 281 | 0 | 0 | 107 | 1.0 | 64 |
| `FWnXa6zkNi` | Token-2022 | 3,812 | 1 / 0 / 0.0 | 3,670 | 3,643 | 17 | 0 | 0 | 10 | 1.0 | 64 |
| `8vxNTZfcC5` | Pump.fun | 3,812 | 2 / 0 / 0.0 | 3,670 | 3,643 | 8 | 0 | 0 | 19 | 4.0 | 16, 8, 24, 32, 120 |
| `LcbEQyTo3q` | `BevFQ2LK` | 5,456 | 3 / 0 / 0.0 | 5,256 | 5,255 | 0 | 0 | 0 | 1 | 1.0 | 0 |
| `3oYKtxj9Sm` | Token-2022 | 3,962 | 1 / 0 / 0.0 | 3,783 | 3,767 | 10 | 0 | 0 | 6 | 1.0 | 64 |
| `D49pm9uYmz` | Pump.fun | 3,965 | 3 / 0 / 0.0 | 3,786 | 3,769 | 5 | 0 | 0 | 12 | 2.9 | 8, 16, 32, 24, 120 |
| `97sTtRaebg` | Token-2022 | 3,786 | 0 / 0 / 0.0 | 3,607 | 3,590 | 14 | 0 | 0 | 3 | 1.0 | 64 |
| `BofA2ViUSu` | Orca Whirlpool | 4,160 | 1 / 1 / 0.1 | 3,970 | 3,903 | 57 | 0 | 0 | 10 | 4.4 | 64, 80, 160, 168, 256 |
| `BkSYpPsv11` | SPL Token | 4,160 | 0 / 0 / 0.0 | 3,970 | 3,903 | 57 | 0 | 0 | 10 | 1.0 | 64 |
| `2wcLHj441N` | Token-2022 | 4,160 | 0 / 0 / 0.0 | 3,970 | 3,903 | 57 | 0 | 0 | 10 | 1.0 | 64 |
| `7kwFxkLap9` | Orca Whirlpool | 4,160 | 0 / 0 / 0.0 | 3,970 | 3,970 | 0 | 0 | 0 | 0 | 0.0 |  |
| `9Ga3ALeJVu` | Orca Whirlpool | 4,160 | 0 / 0 / 0.0 | 3,970 | 3,970 | 0 | 0 | 0 | 0 | 0.0 |  |
| `9e2jSsXC8p` | Token-2022 | 4,139 | 0 / 0 / 0.0 | 3,939 | 3,913 | 22 | 0 | 0 | 4 | 1.0 | 64 |

"Nothing changed": the earlier transaction left the data as it was.
"Other lines": it changed only 64-byte lines the later one does not
touch. "Overwritten unread": the later one writes changed words without
reading them first. "Read": it reads at least one of them.

### The maker's four accounts

| Account | An update reads | Writes | Changes |
|---|---|---|---|
| `895iPhzwT2` | the word at 0 | the word at 0 | nothing, in 26,616 transactions |
| `DZ7XfUqyHo` | the words at 0 to 24, the header of a ring | the same and about 500 words of one ring slot | the cursor at 8 and 16, and the slot |
| one of several, mostly `3xcF5HdRWA` or `FNrcQDHNsV` | 29 words | the same 29 | the word at 40 |
| the fee payer | | | its lamports |

The word at 40 looks like a sequence number, and the ring like the place
where the quotes go; the program's source is not public, so both are
guesses. Either way, what an update puts into its ring slot is not read
by the next one, which writes elsewhere. Now and then the next slot's
header is read too, which adds one or two words.

This is what locks cannot express. Whole-account speculation does not
help either, because the counters do change. An executor that knew the
new value of three words could run the maker's updates side by side.
That is the case the fission engine is made for.

## What relaxed locks could save

`contrib/emberdancer-bench/critical_path_whatif.py` computes the longest
chains again as if some uses of an account did not have to wait for each
other. It goes by what the recording says a transaction did, which a
scheduler does not know beforehand, and charges nothing for finding out.
So these are ceilings. *Maker at 0.22* counts the prop AMM's transactions
with 22% of their time, about what kept paths leave of it. Sums over the
200 slots in ms; with eight workers they are at most 2% higher.

| Uses that do not wait for each other | Longest chains | | Maker at 0.22 | |
|---|---:|---:|---:|---:|
| none, as locked | 6,989 | | 5,009 | |
| fee payers that no instruction names (28,308 transactions), and other accounts that none names (118 uses) | 6,986 | -0.0% | 5,009 | 0.0% |
| credits to token accounts and System accounts | 6,818 | -2.4% | 4,694 | -6.3% |
| accounts of failed transactions | 6,594 | -5.7% | 4,346 | -13.2% |
| all of these | 6,475 | -7.4% | 4,113 | -17.9% |
| all of these, and accounts that were left as they were | 6,302 | -9.8% | 3,774 | -24.7% |

- **Sharing a fee payer is not worth anything here.** The transactions of
  one payer conflict elsewhere as well.
- **Credits are worth 2 to 6%**, and that is with an oracle that takes
  every account whose balance only grew for a creditor's, pool vaults
  included.
- **Failed transactions hold the most.** They lock what they would have
  written, and write nothing. Of the 13,483 uses of the Pump fees account
  `5YxQFdt3`, 10,619 are by transactions that failed. Of the 2,178 that
  succeeded and locked it for writing, 362 paid lamports into it, 10 took
  some out and the others left it alone. Nobody read its data.

## What follows for the host

- **Memory system calls had already been dealt with.** The glue answered
  them without the general translation before, except stores to an
  account other than the one used last. Answering all of them from the
  region table (`trjitt_mem_syscall`) makes no difference that can be
  measured. See the table below.
- **Clearing a program's stack and heap** took 2,400 clock ticks per
  call, for 81 KB looked at. It now opens to a program what it used
  before instead of 32 KB of each: 59 KB, 21% fewer ticks, and 11 times
  fewer callbacks. The rest is in use. The prop AMM goes 10 frames deep,
  and the usual allocator starts at the far end of its 32 KB.
- **Tracking both ends of the heap costs more than it saves.** That
  allocator leaves the middle untouched, so a version kept only the two
  ends open to stores and cleared only those. Native code compares a
  store with one limit; the far end needs a look into the region table.
  On one Zen 5 core the 200 slots spent about a tenth less on clearing
  and took 2.1% more instructions and 1.3% more cycles in total. Not
  kept. Tried again on 2026-12-23, when native code already found the far
  end through its table of guesses, and only for kinds of instruction
  that leave a middle at least K times as large as what they use at the
  end. On 128 other blocks 40 to 46 KB instead of 51 were looked at per run,
  but the cycles stayed the same: in rounds paired with the version
  without it, +0.02 G of 6.4 G for K=4 (six rounds, -0.12 to +0.14),
  +0.04 G for K=10 (six) and -0.01 G for K=30 (four), with 0.3% to 0.9%
  more instructions. For every program, K=0, it was 0.12 G slower (two
  rounds). Not kept either.
- **A cross-program call seldom changes the caller's regions.** Of
  237,967 calls 212,008 (89%) changed no size and no write permission,
  and native code goes on with the translations it had. The others
  refresh only the regions that changed.
- **Committing the ring copied all of it** to change 4 KB. The copies in
  and out of the accounts database were 8% of execution samples. Other
  ways to copy (AVX-512, `rep movsb`, streaming, writing only lines that
  differ) are no faster on this machine: 9 us warm and 12 us when
  something else used the cache, 18 us streaming. Only knowing which part
  changed helps. See "Copying only the chunks that were written".
- **Most accounts locked for writing are never written.** See the next
  section for what is copied, compared and hashed because of locks.
- Compiled program code is about half of the execution samples. No other
  single host function reaches 3%.

Before and after both changes, the same compiled code, one worker, both
versions at once on two cores that swap between rounds. Instructions and
cycles are the executing thread's, in user mode:

| Workload | Round | | Execution ms | G instructions | G cycles |
|---|---:|---|---:|---:|---:|
| 200 slots | 1 | before | 10,437 | 168.96 | 78.40 |
| | | after | 10,408 | 167.21 | 78.58 |
| | 2 | before | 10,542 | 168.95 | 78.79 |
| | | after | 10,307 | 167.33 | 78.31 |
| Gauntlet, serial | 1 | before | 340.5 | 5.851 | 2.146 |
| | | after | 343.3 | 5.860 | 2.167 |
| | 2 | before | 347.8 | 5.853 | 2.212 |
| | | after | 362.0 | 5.859 | 2.228 |
| Gauntlet, venues | 1 | before | 714.8 | 8.291 | 3.779 |
| | | after | 673.1 | 8.251 | 3.663 |
| | 2 | before | 657.8 | 8.290 | 3.598 |
| | | after | 661.4 | 8.251 | 3.608 |

The 200 slots take 1.0% fewer instructions, and the time differs by 0.3%
and 2.2%. The gauntlet blocks show no difference beyond the noise. The
counts for the 200 slots include decoding the block and its footer, which
is about half of the cycles. With the memory calls alone, before the
stack and heap change, the count was 0.2% higher and the time the same.

## Signatures

The 200 slots carry 196,021 signatures. The block executor verified them
one at a time and now takes eight at once. One worker, all 200 bank
hashes equal to the signed footers in every run:

| CPU | | Signatures ms | Whole blocks ms |
|---|---|---:|---:|
| Zen 5 (Ryzen AI 9 HX PRO 370), isolated core at 4 GHz | before | 3,565 and 3,591 | 13,025 and 13,068 |
| | after | 1,328 and 1,342 | 10,738 and 10,857 |
| EPYC Genoa, shared machine at load 11 to 15 | before | 3,568 and 3,570 | 17,216 and 17,098 |
| | after | 1,481 and 1,490 | 13,863 and 14,973 |
| Zen 5, built without AVX-512, first 40 slots | before | 709 and 716 | 2,588 and 2,606 |
| | after | 423 and 423 | 2,305 and 2,316 |

The execution tiles verified in sets of eight before, so nothing changes
for them.

## What write locks make the host copy and hash

What became of the accounts of at least one byte that transactions
acquired for writing, counted when they were released:

| Size | Changed | MB | Not changed | MB | Changed, but the transaction failed | MB |
|---|---:|---:|---:|---:|---:|---:|
| up to 256 B | 184,744 | 29 | 465,162 | 73 | 24,981 | 3 |
| to 1 KiB | 16,294 | 8 | 60,991 | 36 | 7,033 | 4 |
| to 4 KiB | 150,842 | 498 | 85,153 | 161 | 6,000 | 11 |
| to 16 KiB | 10,052 | 76 | 99,890 | 836 | 2,845 | 24 |
| to 64 KiB | 848 | 23 | 669 | 16 | 370 | 12 |
| to 256 KiB | 588 | 60 | 26,867 | 4,804 | 131 | 10 |
| to 1 MiB | 26,905 | 13,329 | 207 | 132 | 429 | 321 |
| larger | 1,142 | 1,757 | 204 | 283 | 61 | 93 |

The 13.3 GB are the maker's ring, which does change every time. The 4.8 GB
are its first account: each update stores to it what it already holds.

- An account that a transaction leaves as it was is not committed or
  hashed, whether or not it was written.
- Accounts of 1 KiB and more are copied when they are first written, not
  when they are acquired (`fd_accdb_acc_own`).
- Of the 1.3 GB in accounts that a slot leaves changed, 1.2 GB are in
  some 1,000 accounts above 256 KiB, and 92 MB of those are in a KiB that
  changed. The block executor keeps their hash trees and hashes only
  that. It hashes accounts that fit one BLAKE3 chunk 16 at a time.

Before and after, the same 200 slots, the medians of six and five runs
with one worker, and of three with eight. The stages are summed over the
workers:

| | 1 worker, before | after | 8 workers, before | after |
|---|---:|---:|---:|---:|
| Account hash, ms | 1,056 | 353 | 615 | 137 |
| Loading accounts, ms | 904 | 713 | 1,838 | 1,483 |
| Commit, ms | 689 | 719 | 1,508 | 1,649 |
| Execution phase, wall ms | 8,276 | 8,233 | 6,483 | 6,174 |
| All, wall ms | 11,903 | 10,944 | 8,012 | 7,235 |

The gain is the hash. What loading saves with one worker mostly comes
back in execution, where the accounts that are written get their copy,
and commits now read an account that may not have changed to the end.
In the validator's tiles, which hash each account twice a block and are
held up by the longest chain, the time of the 200 slots is the same as
before.

### Copying only the chunks that were written

Accounts of 32 KiB and more keep a mark for each 4 KiB chunk that is
written, larger chunks above 1 MiB. What committing them copies, eight
workers:

| Accounts of 32 KiB and more | Times | MB |
|---|---:|---:|
| Committed by chunks | 28,653 | 386 |
| Committed whole, over the old version | 239 | 47 |
| Committed whole, as the first version on a fork | 906 | 257 |
| Copied at the first write | 2,890 | 1,784 |

An update of the ring now copies 12 KB at commit instead of 516. The next
writer finds the rest in place. The copies at the first write that are
left are mostly one per account and slot, by the first writer.

Before is the version without the marks. All medians; every run
reproduced the 200 signed bank hashes, or in the tiles the same last one:

| | Runs each | Before | After |
|---|---:|---:|---:|
| 1 worker, all, wall ms | 5 | 9,380 | 8,684 |
| of which commit, ms | 5 | 597 | 259 |
| 8 workers, all, wall ms | 4 | 9,070 | 8,034 |
| commit, summed over workers, ms | 4 | 1,736 | 796 |
| loading accounts, summed, ms | 4 | 1,683 | 1,280 |
| 8 execution tiles, no kept paths, wall ms | 4 | 4,114 | 3,453 |
| 8 execution tiles, kept paths, wall ms | 5 and 4 | 2,755 | 2,462 |

One worker ran on an isolated Zen 5 core at 4 GHz, the others on the
EPYC server. The two versions alternated, in changing order. Tile runs in
which other jobs kept a tile from its CPU for 200 ms or more are left
out: 4 before, 5 after. Time in the
virtual machine went from 5,805 to 5,871 ms with one worker, which is
less than it differs from run to run, so the calls for the first store to
each chunk cost 1% at most.

## Checks

`EMBERDANCER_VERIFY_REGION_MEM=1` runs every memory system call both ways
and stops at a difference in result, budget or any byte written. Over the
200 slots it compared 22,787,840 calls and left 148,984 to the general
path, without a difference. The same run checked after every program that
nothing was left behind on its stack and heap.

`test_vm_trjitt` compares native code with the interpreter on some 1,100
chosen and 20,000 random calls: overlap, empty operands, one unit too
little, first writes, growth, the end of a region, misaligned results.
Ten deliberately broken versions of the path all failed it.

For the chunk marks, `fd_accdb.c` built with `TRACK_CHECK` compares every
byte of each tracked account at every commit, failed transaction and
reuse. The 200 slots pass with it in the block executor and in the tiles.
They also pass with chunks of 32 bytes on all accounts from 64 bytes,
which puts the end of a chunk nearly everywhere. `test_vm_trjitt` runs
400 random programs that load, store, copy in loops and call memory
system calls around the ends of chunks, native against interpreted.
`test_accdb` writes parts of accounts at random, commits or not, and
compares with a model. Eleven versions with one step broken on purpose:
ten fail these tests, and the eleventh, committing a shortened account by
chunks, turned out to be right and is now what the code does.

The blocks also pass through the validator's own tiles in their
sandboxes (`test_replay_multitile`, four execution and three jit tiles).

## Reproduce

```bash
export EMBERDANCER_TRJITT_LIB=/path/to/libleansvm_jit.so EMBERDANCER_WORKLOAD_CENSUS=1 \
       EMBERDANCER_SIGVERIFY=1 EMBERDANCER_WAVE_SCHED=1
RUN="python3 contrib/emberdancer-bench/bench_spans.py --worker --lookahead --so $OBJDIR/lib/libfd_exec_sol_compat.so \
  --cap-dir $CAPTURE --shreds-dir $SHREDS --start-slot 482658242 --slot-count 200"

# calls, times and chains.  Run it once before to fill the store.
EMBERDANCER_WORKLOAD_OUT=native.bin EMBERDANCER_EXEC_WORKERS=1 EMBERDANCER_TOKEN_FASTPATH=1 \
EMBERDANCER_JIT_POLICY=full EMBERDANCER_JIT_WORKERS=1 EMBERDANCER_JIT_STORE=jit.store $RUN --out-json native.json

# words read and written
EMBERDANCER_WORKLOAD_OUT=words.bin EMBERDANCER_EXEC_WORKERS=5 EMBERDANCER_VM_MODE=interp \
EMBERDANCER_EDGE_CENSUS=2 $RUN --out-json words.json

python3 contrib/emberdancer-bench/workload_census.py native.bin --words words.bin
```
