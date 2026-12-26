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
 * Multi-tier per-account validation (`trjitt_early_account_tier`, `accountTier_take_sound` in EarlyKernelSound.lean):
 *   - Tier 0 (`trjitt_early_ver_ok`): O(1) version equality or overlay witness (`seen_ver == UINT64_MAX - 1`);
 *   - Tier 1 (`trjitt_early_unread_data_ok`): unread `account.data` write-lock severing + `[lam_lo, lam_hi]` room;
 *   - Tier 2 (`trjitt_early_room_ok`, `trjitt_early_least_end`, `trjitt_early_most_end`, `trjitt_early_balance`):
 *     generalized `[least, most]` overflow/underflow-safe room & shift (`cur + (post - seen)`) of lamports, or of any u64 in
 *     account.data at any byte offset when the rest of the account is the same (`trjitt_early_window_mask`,
 *     `trjitt_early_differ_rest`; `extractDeltaLens_sound` and `differRest_rest` in DeltaLensExtract.lean);
 *   - Tier 3 (`trjitt_early_chunks_ok`, `trjitt_early_chunk_merge_ok`, `trjitt_early_chunk_select`): 64-bit
 *     `(read_chunks & dirty_chunks_since) == 0` disjointness & selective `written_chunks` merge.
 *
 * Guards of an account that held once (`trjitt_early_guard_memo_ok`, `Run.hit_sound` in VersionGuardMemo.lean): they hold until one of the
 * chunks that they read is written, or owner, flags or length change.
 *
 * `all_take` / `first_take`, `all_take_ov` / `first_take_ov`, and `accountTier_take_sound` in
 * Trjitt/Decompile/EarlyKernelSound.lean prove exact equivalence against Trjitt/Decompile/EarlyRun.lean.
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

/* Tier 0 (O(1)): exact committed version match, or uncommitted overlay content witness when seen_ver == UINT64_MAX - 1. */
static inline uint8_t trjitt_early_ver_ok(uint64_t seen_ver, uint64_t ver, uint8_t ov_eq) {
    if (seen_ver == 18446744073709551614ULL) {
        return (uint8_t)(ov_eq != 0U);
    } else {
        return (uint8_t)(seen_ver == ver);
    }
}

/* Tier 2: generalized `[lo, hi]` room test of lamports or of any u64 in account.data (see trjitt_early_window_mask). */
static inline uint8_t trjitt_early_room_ok(uint64_t lo, uint64_t hi, uint64_t cur) {
    return (uint8_t)((lo <= cur) && (cur <= hi));
}

/* Close a balance room's lower bound against u64 underflow for net debit `seen -> post`. */
static inline uint64_t trjitt_early_least_end(uint64_t lo, uint64_t seen, uint64_t post) {
    return trjitt_early_least(lo, seen, post, 0ULL);
}

/* Close a balance room's upper bound against u64 overflow for net credit `seen -> post`. */
static inline uint64_t trjitt_early_most_end(uint64_t hi, uint64_t seen, uint64_t post) {
    if (seen < post) {
        return trjitt_early_most(hi, seen, seen, (0ULL - (post - seen)));
    } else {
        return hi;
    }
}

/* Tier 1 (unread data write-lock severing): header matches, account.data was never read, and cur_lam lies in `[lam_lo, lam_hi]`. */
static inline uint8_t trjitt_early_unread_data_ok(uint8_t hdr_same, uint8_t data_read_touched, uint64_t lam_lo, uint64_t lam_hi, uint64_t cur_lam) {
    return (uint8_t)((((hdr_same != 0U) && (!(data_read_touched != 0U))) && (lam_lo <= cur_lam)) && (cur_lam <= lam_hi));
}

/* Clamped chunk index `0..63` of byte offset `off` at power-of-two chunk shift `shift` (`2^(shift & 63)` bytes per chunk). */
static inline uint64_t trjitt_early_chunk_idx(uint64_t off, uint64_t shift) {
    const uint64_t q = off >> (shift & 63ULL);
    if (q < 63ULL) {
        return q;
    } else {
        return 63ULL;
    }
}

/* Single-bit 64-bit chunk mask `1ULL << trjitt_early_chunk_idx(off, shift)`. */
static inline uint64_t trjitt_early_chunk_bit(uint64_t off, uint64_t shift) {
    return 1ULL << (trjitt_early_chunk_idx(off, shift) & 63ULL);
}

/* Record byte offset `off` (at chunk shift `shift`) into a 64-bit chunk mask. */
static inline uint64_t trjitt_early_chunk_mark(uint64_t mask, uint64_t off, uint64_t shift) {
    return mask | trjitt_early_chunk_bit(off, shift);
}

/* Tier 3 (64-bit chunk read/dirty mask): header matches, cur_lam lies in `[lam_lo, lam_hi]`, and `(read_chunks & dirty_chunks_since) == 0`. */
static inline uint8_t trjitt_early_chunks_ok(uint8_t hdr_same, uint64_t lam_lo, uint64_t lam_hi, uint64_t cur_lam, uint64_t read_chunks, uint64_t dirty_chunks_since) {
    return (uint8_t)((((hdr_same != 0U) && (lam_lo <= cur_lam)) && (cur_lam <= lam_hi)) && ((read_chunks & dirty_chunks_since) == 0ULL));
}

/* Whole-chunk selective merge safety: every chunk in `written_chunks` outside `full_written_chunks` is disjoint from `dirty_chunks_since`. */
static inline uint8_t trjitt_early_chunk_merge_ok(uint64_t written_chunks, uint64_t full_written_chunks, uint64_t dirty_chunks_since) {
    return (uint8_t)(((written_chunks ^ (written_chunks & full_written_chunks)) & dirty_chunks_since) == 0ULL);
}

/* Selective 64-bit word merge by `written_chunks`: `post_word` when `(written_chunks & chunk_mask) != 0`, else `cur_word`. */
static inline uint64_t trjitt_early_chunk_select(uint64_t written_chunks, uint64_t chunk_mask, uint64_t post_word, uint64_t cur_word) {
    if ((written_chunks & chunk_mask) != 0ULL) {
        return post_word;
    } else {
        return cur_word;
    }
}

/* A word of account.data with a room of its own (mint supply at byte 36, token amount at byte 64, any fee counter) is left out when the
 * rest of the account is compared. The bytes of 64-bit word `i` that lie in `[off, off + 8)`; `off` need not be aligned. With several such
 * words the masks are or-ed. */
static inline uint64_t trjitt_early_window_mask(uint64_t off, uint64_t i) {
    const uint64_t w = off >> (3ULL & 63ULL);
    const uint64_t s = (off & 7ULL) << (3ULL & 63ULL);
    if (i == w) {
        return 18446744073709551615ULL << (s & 63ULL);
    } else {
        if (s == 0ULL) {
            return 0ULL;
        } else {
            if (i == (w + 1ULL)) {
                return 18446744073709551615ULL >> ((64ULL - s) & 63ULL);
            } else {
                return 0ULL;
            }
        }
    }
}

/* The first word from i on, and below n, at which two copies of account.data differ outside of `mask`, or UINT64_MAX. The words left out are
 * then asked about one by one with trjitt_early_room_ok, and stored with trjitt_early_balance. */
static inline uint64_t trjitt_early_differ_rest(uint64_t const *a, uint64_t const *b, uint64_t const *mask, uint64_t n, uint64_t i) {
    for (;;) {
        if (i < n) {
            if (((a[i] ^ b[i]) ^ ((a[i] ^ b[i]) & mask[i])) == 0ULL) {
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

/* Unified multi-tier per-account validation decision:
 *   1 = Tier 0 (O(1) version or overlay match),
 *   2 = Tier 1 (unread account.data write-lock severing + `[lam_lo, lam_hi]` balance room),
 *   3 = Tier 3 (`(read_chunks & dirty_chunks_since) == 0` 64-bit chunk mask + `[lam_lo, lam_hi]` balance room),
 *   0 = Stale (re-run required). */
static inline uint8_t trjitt_early_account_tier(uint64_t seen_ver, uint64_t ver, uint8_t ov_eq, uint8_t hdr_same, uint8_t data_read_touched, uint64_t lam_lo, uint64_t lam_hi, uint64_t cur_lam, uint64_t read_chunks, uint64_t dirty_chunks_since) {
    if (trjitt_early_ver_ok(seen_ver, ver, (ov_eq != 0U))) {
        return (uint8_t)(((uint8_t)1U));
    } else {
        if (trjitt_early_unread_data_ok((hdr_same != 0U), (data_read_touched != 0U), lam_lo, lam_hi, cur_lam)) {
            return (uint8_t)(((uint8_t)2U));
        } else {
            if (trjitt_early_chunks_ok((hdr_same != 0U), lam_lo, lam_hi, cur_lam, read_chunks, dirty_chunks_since)) {
                return (uint8_t)(((uint8_t)3U));
            } else {
                return (uint8_t)(((uint8_t)0U));
            }
        }
    }
}

/* Do the guards of schema `want_schema` still hold for an account on which those of `stamped_schema` held at `stamped_ver`? A committed
 * account (`cur_ver` != UINT64_MAX - 1) of that version, or of any other if its owner, flags and length are the same (`same_owner_len`) and
 * none of the chunks that the guards read (`guard_chunks`) is in `dirty_chunks_since`. No byte of the account is read. Schema 0: no guards. */
static inline uint8_t trjitt_early_guard_memo_ok(uint64_t stamped_schema, uint64_t want_schema, uint64_t stamped_ver, uint64_t cur_ver, uint64_t guard_chunks, uint64_t dirty_chunks_since, uint8_t same_owner_len) {
    return (uint8_t)((((want_schema != 0ULL) && (stamped_schema == want_schema)) && (cur_ver != 18446744073709551614ULL)) && ((stamped_ver == cur_ver) || ((same_owner_len != 0U) && ((guard_chunks & dirty_chunks_since) == 0ULL))));
}

#endif
