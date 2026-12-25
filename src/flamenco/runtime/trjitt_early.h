/* SPDX-License-Identifier: Apache-2.0 */
/* Written by scripts/kernel_c.py from Trjitt/Decompile/CKernel.lean. Do not edit.
 *
 * A transaction ran before its turn, on copies of its accounts. May its result be taken at the turn?
 *
 *   i = trjitt_early_changed(names of the copies, names now, n);
 *   if (i == UINT64_MAX) store the accounts as the run left them;
 *   else if (i == 0 && trjitt_early_payer(same, least, most, balance now))
 *     store them so, with trjitt_early_balance(start, left, balance now) for the fee payer;
 *   else run the transaction.
 *
 * `all_take` / `first_take` (and `all_take_ov` / `first_take_ov` for overlay-fed inputs with name[i] == UINT64_MAX - 1)
 * in Trjitt/Decompile/EarlyKernelSound.lean: this is what running it now gives. The caller answers for the rest, which is
 * `Named` / `NamedOv` and `Noted` there and `VersionTurn` in EarlyHost.lean:
 *   - an account with the same name is the same account, an overlay-fed account with ov_eq[i] != 0 is byte-for-byte equal
 *     to the account now, and all that the run read is an account in the table or fixed for the block. The status cache and
 *     the limits of the block are asked at the turn;
 *   - every question about the fee payer's balance is in the room, and so is everything else that saw it, a line in a log
 *     among it. A question that every balance answers alike, such as whether two sums that both have it in them are equal,
 *     need not be;
 *   - at the end of the run, with `left`, the questions x = 0 and x = 1 are too, or the rent minimum for 1: an account
 *     that is left with nothing is gone, its owner and data with it.
 * No allocation, no lock, no state. tests/early_kernel.c holds it against the definitions of EarlyRun.lean. */
#ifndef TRJITT_EARLY_H
#define TRJITT_EARLY_H

#include <stdint.h>

/* The first index from i on, and below n, at which the tables differ, or UINT64_MAX. */
static inline uint64_t trjitt_early_differ(uint64_t const *a, uint64_t const *b, uint64_t n, uint64_t i) {
    for (;;) {
        if (i < n) {
            if (a[i] == b[i]) {
                const uint64_t _next_i = i + 1ULL;
                i = _next_i;
                continue;
            } else {
                return i;
            }
        } else {
            return 18446744073709551615ULL;
        }
    }
}

/* Which of the n accounts that the transaction names, the fee payer first, has not the name that the run saw. 0 only if
 * the fee payer is the only one. UINT64_MAX: every account has its name, and the result may be taken as it is. */
static inline uint64_t trjitt_early_changed(uint64_t const *name, uint64_t const *now, uint64_t n) {
    const uint64_t i = trjitt_early_differ(name, now, n, 1ULL);
    if (i != 18446744073709551615ULL) {
        return i;
    } else {
        if (n != 0ULL) {
            if (name[0ULL] != now[0ULL]) {
                return 0ULL;
            } else {
                return 18446744073709551615ULL;
            }
        } else {
            return 18446744073709551615ULL;
        }
    }
}

/* Like trjitt_early_differ, but an entry with name[j] == UINT64_MAX - 1 (overlay-fed from an uncommitted predecessor or
 * predicted sysvar) holds iff ov_eq[j] != 0. */
static inline uint64_t trjitt_early_differ_ov(uint64_t const *name, uint64_t const *now, uint64_t const *ov_eq, uint64_t n, uint64_t i) {
    for (;;) {
        if (i < n) {
            if ((name[i] == 18446744073709551614ULL) ? (ov_eq[i] != 0ULL) : (name[i] == now[i])) {
                const uint64_t _next_i = i + 1ULL;
                i = _next_i;
                continue;
            } else {
                return i;
            }
        } else {
            return 18446744073709551615ULL;
        }
    }
}

/* Which of the n accounts (some possibly overlay-fed with name[i] == UINT64_MAX - 1 and witness ov_eq[i]) does not hold.
 * 0 only if the fee payer is the only one. UINT64_MAX: every account holds (`all_take_ov` / `first_take_ov`). */
static inline uint64_t trjitt_early_changed_ov(uint64_t const *name, uint64_t const *now, uint64_t const *ov_eq, uint64_t n) {
    const uint64_t i = trjitt_early_differ_ov(name, now, ov_eq, n, 1ULL);
    if (i != 18446744073709551615ULL) {
        return i;
    } else {
        if (n != 0ULL) {
            if (!((name[0ULL] == 18446744073709551614ULL) ? (ov_eq[0ULL] != 0ULL) : (name[0ULL] == now[0ULL]))) {
                return 0ULL;
            } else {
                return 18446744073709551615ULL;
            }
        } else {
            return 18446744073709551615ULL;
        }
    }
}

/* The room of a balance: the least and the most that it may have been when the run began, for every question about it to
 * be answered as it was. A run begins with 0 and UINT64_MAX. For each question whether there is at least x, when there was
 * `now` and the run had begun with `start`: least = trjitt_early_least(least, start, now, x), and most likewise, whatever
 * the answer was. Whether d > 0 can be added is the question x = 0 - d. When the run sees the balance itself, both become
 * `start`. */
static inline uint64_t trjitt_early_least(uint64_t lo, uint64_t start, uint64_t now, uint64_t x) {
    if (now < x) {
        return lo;
    } else {
        const uint64_t rem = now - x;
        if (start <= rem) {
            return lo;
        } else {
            const uint64_t need = start - rem;
            if (lo < need) {
                return need;
            } else {
                return lo;
            }
        }
    }
}

static inline uint64_t trjitt_early_most(uint64_t hi, uint64_t start, uint64_t now, uint64_t x) {
    if (x <= now) {
        return hi;
    } else {
        const uint64_t gap = (x - now) - 1ULL;
        if ((18446744073709551615ULL - start) <= gap) {
            return hi;
        } else {
            const uint64_t cap = start + gap;
            if (cap < hi) {
                return cap;
            } else {
                return hi;
            }
        }
    }
}

/* changed answered 0: may the result be taken? `same`, 0 or 1: owner, flags, length and data are as the run saw them.
 * `balance`: what there is now. */
static inline uint8_t trjitt_early_payer(uint8_t same, uint64_t lo, uint64_t hi, uint64_t balance) {
    return (uint8_t)(((same != 0U) && (lo <= balance)) && (balance <= hi));
}

/* And the balance to store, when the run began with `start` and left `left`. Also for a transaction that failed: `left` is
 * then what the fee left. */
static inline uint64_t trjitt_early_balance(uint64_t start, uint64_t left, uint64_t now) {
    return now + (left - start);
}

#endif
