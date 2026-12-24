/* SPDX-License-Identifier: Apache-2.0 */
/* Written by scripts/kernel_c.py from Trjitt/Decompile/EarlyKernel.lean. Do not edit.
 *
 * A transaction ran before its turn, on copies of its accounts. May its result be taken at the turn?
 *
 *   i = trjitt_early_changed(names of the copies, names now, n);
 *   if (i == UINT64_MAX) store the accounts as the run left them;
 *   else if (i == 0 && trjitt_early_payer(same, least, most, balance now))
 *     store them so, with trjitt_early_balance(start, left, balance now) for the fee payer;
 *   else run the transaction.
 *
 * `all_take` and `first_take` in Trjitt/Decompile/EarlyKernelSound.lean: this is what running it now gives. The caller
 * answers for the rest, which is `Named` and `Noted` there and `VersionTurn` in EarlyHost.lean:
 *   - an account with the same name is the same account, and all that the run read is an account in the table or fixed for
 *     the block. The status cache and the limits of the block are asked at the turn;
 *   - every question about the fee payer's balance is in the room, and so is everything else that saw it, a line in a log
 *     among it. A question that every balance answers alike, such as whether two sums that both have it in them are equal,
 *     need not be;
 *   - at the end of the run, with `left`, the questions x = 0 and x = 1 are too, or the rent minimum for 1: an account
 *     that is left with nothing is gone, its owner and data with it.
 * No allocation, no lock, no state. tests/early_kernel.c holds it against the definitions of EarlyRun.lean. */
#ifndef TRJITT_EARLY_H
#define TRJITT_EARLY_H

#include <stdint.h>

static inline uint8_t trjitt_early_uint64_dec_eq(uint64_t a, uint64_t b) { return a == b; }
static inline uint8_t trjitt_early_uint64_dec_lt(uint64_t a, uint64_t b) { return a < b; }
static inline uint8_t trjitt_early_uint64_dec_le(uint64_t a, uint64_t b) { return a <= b; }
static inline uint64_t trjitt_early_uint64_add(uint64_t a, uint64_t b) { return a + b; }
static inline uint64_t trjitt_early_uint64_sub(uint64_t a, uint64_t b) { return a - b; }

/* The first index from i on, and below n, at which the tables differ, or UINT64_MAX. */
static inline uint64_t trjitt_early_differ(uint64_t const * v_a_9_, uint64_t const * v_b_10_, uint64_t v_n_11_, uint64_t v_i_12_){
_start:
{
uint8_t v___x_13_; 
v___x_13_ = trjitt_early_uint64_dec_lt(v_i_12_, v_n_11_);
if (v___x_13_ == 0)
{
uint64_t v___x_14_; 
v___x_14_ = 18446744073709551615ULL;
return v___x_14_;
}
else
{
uint64_t v___x_15_; uint64_t v___x_16_; uint8_t v___x_17_; 
v___x_15_ = v_a_9_[v_i_12_];
v___x_16_ = v_b_10_[v_i_12_];
v___x_17_ = trjitt_early_uint64_dec_eq(v___x_15_, v___x_16_);
if (v___x_17_ == 0)
{
return v_i_12_;
}
else
{
uint64_t v___x_18_; uint64_t v___x_19_; 
v___x_18_ = 1ULL;
v___x_19_ = trjitt_early_uint64_add(v_i_12_, v___x_18_);
v_i_12_ = v___x_19_;
goto _start;
}
}
}
}

/* Which of the n accounts that the transaction names, the fee payer first, has not the name that the run saw. 0 only if
 * the fee payer is the only one. UINT64_MAX: every account has its name, and the result may be taken as it is. */
static inline uint64_t trjitt_early_changed(uint64_t const * v_name_29_, uint64_t const * v_now_30_, uint64_t v_n_31_){
{
uint64_t v___x_32_; uint64_t v_i_33_; uint64_t v___x_34_; uint8_t v___x_35_; 
v___x_32_ = 1ULL;
v_i_33_ = trjitt_early_differ(v_name_29_, v_now_30_, v_n_31_, v___x_32_);
v___x_34_ = 18446744073709551615ULL;
v___x_35_ = trjitt_early_uint64_dec_eq(v_i_33_, v___x_34_);
if (v___x_35_ == 0)
{
return v_i_33_;
}
else
{
uint64_t v___x_36_; uint8_t v___x_37_; 
v___x_36_ = 0ULL;
v___x_37_ = trjitt_early_uint64_dec_eq(v_n_31_, v___x_36_);
if (v___x_37_ == 0)
{
uint64_t v___x_38_; uint64_t v___x_39_; uint8_t v___x_40_; 
v___x_38_ = v_name_29_[v___x_36_];
v___x_39_ = v_now_30_[v___x_36_];
v___x_40_ = trjitt_early_uint64_dec_eq(v___x_38_, v___x_39_);
if (v___x_40_ == 0)
{
return v___x_36_;
}
else
{
return v___x_34_;
}
}
else
{
return v___x_34_;
}
}
}
}

/* The room of a balance: the least and the most that it may have been when the run began, for every question about it to
 * be answered as it was. A run begins with 0 and UINT64_MAX. For each question whether there is at least x, when there was
 * `now` and the run had begun with `start`: least = trjitt_early_least(least, start, now, x), and most likewise, whatever
 * the answer was. Whether d > 0 can be added is the question x = 0 - d. When the run sees the balance itself, both become
 * `start`. */
static inline uint64_t trjitt_early_least(uint64_t v_lo_47_, uint64_t v_start_48_, uint64_t v_now_49_, uint64_t v_x_50_){
{
uint8_t v___x_51_; 
v___x_51_ = trjitt_early_uint64_dec_lt(v_now_49_, v_x_50_);
if (v___x_51_ == 0)
{
uint64_t v___x_52_; uint8_t v___x_53_; 
v___x_52_ = trjitt_early_uint64_sub(v_now_49_, v_x_50_);
v___x_53_ = trjitt_early_uint64_dec_le(v_start_48_, v___x_52_);
if (v___x_53_ == 0)
{
uint64_t v___x_54_; uint8_t v___x_55_; 
v___x_54_ = trjitt_early_uint64_sub(v_start_48_, v___x_52_);
v___x_55_ = trjitt_early_uint64_dec_lt(v_lo_47_, v___x_54_);
if (v___x_55_ == 0)
{
return v_lo_47_;
}
else
{
return v___x_54_;
}
}
else
{
return v_lo_47_;
}
}
else
{
return v_lo_47_;
}
}
}

static inline uint64_t trjitt_early_most(uint64_t v_hi_66_, uint64_t v_start_67_, uint64_t v_now_68_, uint64_t v_x_69_){
{
uint8_t v___x_70_; 
v___x_70_ = trjitt_early_uint64_dec_le(v_x_69_, v_now_68_);
if (v___x_70_ == 0)
{
uint64_t v___x_71_; uint64_t v___x_72_; uint64_t v___x_73_; uint64_t v___x_74_; uint64_t v___x_75_; uint8_t v___x_76_; 
v___x_71_ = 18446744073709551615ULL;
v___x_72_ = trjitt_early_uint64_sub(v___x_71_, v_start_67_);
v___x_73_ = trjitt_early_uint64_sub(v_x_69_, v_now_68_);
v___x_74_ = 1ULL;
v___x_75_ = trjitt_early_uint64_sub(v___x_73_, v___x_74_);
v___x_76_ = trjitt_early_uint64_dec_le(v___x_72_, v___x_75_);
if (v___x_76_ == 0)
{
uint64_t v___x_77_; uint8_t v___x_78_; 
v___x_77_ = trjitt_early_uint64_add(v_start_67_, v___x_75_);
v___x_78_ = trjitt_early_uint64_dec_lt(v___x_77_, v_hi_66_);
if (v___x_78_ == 0)
{
return v_hi_66_;
}
else
{
return v___x_77_;
}
}
else
{
return v_hi_66_;
}
}
else
{
return v_hi_66_;
}
}
}

/* changed answered 0: may the result be taken? `same`, 0 or 1: owner, flags, length and data are as the run saw them.
 * `balance`: what there is now. */
static inline uint8_t trjitt_early_payer(uint8_t v_same_89_, uint64_t v_lo_90_, uint64_t v_hi_91_, uint64_t v_balance_92_){
{
if (v_same_89_ == 0)
{
return v_same_89_;
}
else
{
uint8_t v___x_93_; 
v___x_93_ = trjitt_early_uint64_dec_le(v_lo_90_, v_balance_92_);
if (v___x_93_ == 0)
{
return v___x_93_;
}
else
{
uint8_t v___x_94_; 
v___x_94_ = trjitt_early_uint64_dec_le(v_balance_92_, v_hi_91_);
return v___x_94_;
}
}
}
}

/* And the balance to store, when the run began with `start` and left `left`. Also for a transaction that failed: `left` is
 * then what the fee left. */
static inline uint64_t trjitt_early_balance(uint64_t v_start_105_, uint64_t v_left_106_, uint64_t v_now_107_){
{
uint64_t v___x_108_; uint64_t v___x_109_; 
v___x_108_ = trjitt_early_uint64_sub(v_left_106_, v_start_105_);
v___x_109_ = trjitt_early_uint64_add(v_now_107_, v___x_108_);
return v___x_109_;
}
}

#endif
