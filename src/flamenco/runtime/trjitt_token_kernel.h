/* SPDX-License-Identifier: Apache-2.0 */
/* Written by scripts/kernel_c.py from Trjitt/Decompile/CKernel.lean. Do not edit.
 * Transfer and TransferChecked are bytecode-certified in Trjitt/Decompile/VerifiedTokenFastPath.lean; Burn/BurnChecked/MintTo/MintToChecked are AST-proved equal to Trjitt/Decompile/TokenKernel.lean. */
#ifndef TRJITT_TOKEN_KERNEL_H
#define TRJITT_TOKEN_KERNEL_H

#include <stdint.h>

static inline uint64_t trjitt_token_transfer_cost(uint8_t signer, uint8_t src_writable, uint8_t dst_writable, uint64_t src_len, uint64_t dst_len, uint64_t auth_len, uint64_t sm0, uint64_t sm1, uint64_t sm2, uint64_t sm3, uint64_t so0, uint64_t so1, uint64_t so2, uint64_t so3, uint64_t have, uint64_t del0, uint8_t del_tag, uint8_t state, uint8_t native, uint64_t dm0, uint64_t dm1, uint64_t dm2, uint64_t dm3, uint8_t dst_state, uint64_t ak0, uint64_t ak1, uint64_t ak2, uint64_t ak3, uint64_t src_lamports, uint64_t dst_lamports, uint8_t tag, uint64_t ix_len, uint64_t amount) {
    if (((((((((((((((((((((((signer != 0U) && (src_writable != 0U)) && (dst_writable != 0U)) && (src_len == 165ULL)) && (dst_len == 165ULL)) && (auth_len != 355ULL)) && (auth_len <= 10485760ULL)) && (state == ((uint8_t)1U))) && (dst_state == ((uint8_t)1U))) && (amount <= have)) && (sm0 == dm0)) && (sm1 == dm1)) && (sm2 == dm2)) && (sm3 == dm3)) && (so0 == ak0)) && (so1 == ak1)) && (so2 == ak2)) && (so3 == ak3)) && ((del_tag != ((uint8_t)1U)) || (del0 != ak0))) && ((native != ((uint8_t)1U)) || ((amount <= src_lamports) && (dst_lamports <= (18446744073709551615ULL - amount))))) && (tag == ((uint8_t)3U))) && (9ULL <= ix_len)) && (ix_len <= 10485760ULL)) {
        return ((amount == 0ULL) ? 94ULL : (76ULL + ((native == ((uint8_t)1U)) ? 7ULL : 0ULL))) + ((del_tag == ((uint8_t)1U)) ? 2ULL : 0ULL);
    } else {
        return 0ULL;
    }
}

static inline uint64_t trjitt_token_transfer_checked_cost(uint8_t signer, uint8_t src_writable, uint8_t dst_writable, uint64_t src_len, uint64_t dst_len, uint64_t auth_len, uint64_t sm0, uint64_t sm1, uint64_t sm2, uint64_t sm3, uint64_t so0, uint64_t so1, uint64_t so2, uint64_t so3, uint64_t have, uint64_t del0, uint8_t del_tag, uint8_t state, uint8_t native, uint64_t dm0, uint64_t dm1, uint64_t dm2, uint64_t dm3, uint8_t dst_state, uint64_t ak0, uint64_t ak1, uint64_t ak2, uint64_t ak3, uint64_t src_lamports, uint64_t dst_lamports, uint8_t tag, uint64_t ix_len, uint64_t amount, uint64_t mint_len, uint64_t mk0, uint64_t mk1, uint64_t mk2, uint64_t mk3, uint8_t mint_init, uint8_t mint_decimals, uint8_t decimals) {
    if ((((((((((((((((((((((((((((((signer != 0U) && (src_writable != 0U)) && (dst_writable != 0U)) && (src_len == 165ULL)) && (dst_len == 165ULL)) && (auth_len != 355ULL)) && (auth_len <= 10485760ULL)) && (state == ((uint8_t)1U))) && (dst_state == ((uint8_t)1U))) && (amount <= have)) && (sm0 == dm0)) && (sm1 == dm1)) && (sm2 == dm2)) && (sm3 == dm3)) && (so0 == ak0)) && (so1 == ak1)) && (so2 == ak2)) && (so3 == ak3)) && ((del_tag != ((uint8_t)1U)) || (del0 != ak0))) && ((native != ((uint8_t)1U)) || ((amount <= src_lamports) && (dst_lamports <= (18446744073709551615ULL - amount))))) && (tag == ((uint8_t)12U))) && (10ULL <= ix_len)) && (ix_len <= 10485760ULL)) && (mint_len == 82ULL)) && (mk0 == sm0)) && (mk1 == sm1)) && (mk2 == sm2)) && (mk3 == sm3)) && (mint_init == ((uint8_t)1U))) && (decimals == mint_decimals)) {
        return ((amount == 0ULL) ? 122ULL : (105ULL + ((native == ((uint8_t)1U)) ? 7ULL : 0ULL))) + ((del_tag == ((uint8_t)1U)) ? 2ULL : 0ULL);
    } else {
        return 0ULL;
    }
}

static inline uint64_t trjitt_token_burn_cost(uint8_t signer, uint8_t acct_writable, uint8_t mint_writable, uint64_t acct_len, uint64_t mint_len, uint64_t auth_len, uint64_t am0, uint64_t am1, uint64_t am2, uint64_t am3, uint64_t ao0, uint64_t ao1, uint64_t ao2, uint64_t ao3, uint64_t have, uint64_t del0, uint8_t del_tag, uint8_t state, uint8_t native, uint64_t mk0, uint64_t mk1, uint64_t mk2, uint64_t mk3, uint64_t supply, uint8_t mint_init, uint64_t ak0, uint64_t ak1, uint64_t ak2, uint64_t ak3, uint8_t tag, uint64_t ix_len, uint64_t amount) {
    if ((((((((((((((((((((((((((signer != 0U) && (acct_writable != 0U)) && (mint_writable != 0U)) && (acct_len == 165ULL)) && (mint_len == 82ULL)) && (auth_len != 355ULL)) && (auth_len <= 10485760ULL)) && (state == ((uint8_t)1U))) && (native != ((uint8_t)1U))) && (mint_init == ((uint8_t)1U))) && (amount <= have)) && (amount <= supply)) && (am0 == mk0)) && (am1 == mk1)) && (am2 == mk2)) && (am3 == mk3)) && (ao0 == ak0)) && (ao1 == ak1)) && (ao2 == ak2)) && (ao3 == ak3)) && (ao0 != 0ULL)) && (ao0 != 6922372452995052288ULL)) && ((del_tag != ((uint8_t)1U)) || (del0 != ak0))) && (tag == ((uint8_t)8U))) && (9ULL <= ix_len)) && (ix_len <= 10485760ULL)) {
        return ((amount == 0ULL) ? 149ULL : 131ULL) + ((del_tag == ((uint8_t)1U)) ? 2ULL : 0ULL);
    } else {
        return 0ULL;
    }
}

static inline uint64_t trjitt_token_burn_checked_cost(uint8_t signer, uint8_t acct_writable, uint8_t mint_writable, uint64_t acct_len, uint64_t mint_len, uint64_t auth_len, uint64_t am0, uint64_t am1, uint64_t am2, uint64_t am3, uint64_t ao0, uint64_t ao1, uint64_t ao2, uint64_t ao3, uint64_t have, uint64_t del0, uint8_t del_tag, uint8_t state, uint8_t native, uint64_t mk0, uint64_t mk1, uint64_t mk2, uint64_t mk3, uint64_t supply, uint8_t mint_init, uint64_t ak0, uint64_t ak1, uint64_t ak2, uint64_t ak3, uint8_t tag, uint64_t ix_len, uint64_t amount, uint8_t mint_decimals, uint8_t decimals) {
    if (((((((((((((((((((((((((((signer != 0U) && (acct_writable != 0U)) && (mint_writable != 0U)) && (acct_len == 165ULL)) && (mint_len == 82ULL)) && (auth_len != 355ULL)) && (auth_len <= 10485760ULL)) && (state == ((uint8_t)1U))) && (native != ((uint8_t)1U))) && (mint_init == ((uint8_t)1U))) && (amount <= have)) && (amount <= supply)) && (am0 == mk0)) && (am1 == mk1)) && (am2 == mk2)) && (am3 == mk3)) && (ao0 == ak0)) && (ao1 == ak1)) && (ao2 == ak2)) && (ao3 == ak3)) && (ao0 != 0ULL)) && (ao0 != 6922372452995052288ULL)) && ((del_tag != ((uint8_t)1U)) || (del0 != ak0))) && (tag == ((uint8_t)15U))) && (10ULL <= ix_len)) && (ix_len <= 10485760ULL)) && (decimals == mint_decimals)) {
        return ((amount == 0ULL) ? 160ULL : 138ULL) + ((del_tag == ((uint8_t)1U)) ? 2ULL : 0ULL);
    } else {
        return 0ULL;
    }
}

static inline uint64_t trjitt_token_mint_to_cost(uint8_t signer, uint8_t mint_writable, uint8_t dst_writable, uint64_t mint_len, uint64_t dst_len, uint64_t auth_len, uint64_t mk0, uint64_t mk1, uint64_t mk2, uint64_t mk3, uint8_t ma_tag, uint64_t ma0, uint64_t ma1, uint64_t ma2, uint64_t ma3, uint64_t supply, uint8_t mint_init, uint64_t dm0, uint64_t dm1, uint64_t dm2, uint64_t dm3, uint8_t dst_state, uint8_t dst_native, uint64_t ak0, uint64_t ak1, uint64_t ak2, uint64_t ak3, uint8_t tag, uint64_t ix_len, uint64_t amount) {
    if (((((((((((((((((((((((signer != 0U) && (mint_writable != 0U)) && (dst_writable != 0U)) && (mint_len == 82ULL)) && (dst_len == 165ULL)) && (auth_len != 355ULL)) && (auth_len <= 10485760ULL)) && (mint_init == ((uint8_t)1U))) && (ma_tag == ((uint8_t)1U))) && (dst_state == ((uint8_t)1U))) && (dst_native != ((uint8_t)1U))) && (supply <= (18446744073709551615ULL - amount))) && (dm0 == mk0)) && (dm1 == mk1)) && (dm2 == mk2)) && (dm3 == mk3)) && (ma0 == ak0)) && (ma1 == ak1)) && (ma2 == ak2)) && (ma3 == ak3)) && (tag == ((uint8_t)7U))) && (9ULL <= ix_len)) && (ix_len <= 10485760ULL)) {
        return (amount == 0ULL) ? 132ULL : 120ULL;
    } else {
        return 0ULL;
    }
}

static inline uint64_t trjitt_token_mint_to_checked_cost(uint8_t signer, uint8_t mint_writable, uint8_t dst_writable, uint64_t mint_len, uint64_t dst_len, uint64_t auth_len, uint64_t mk0, uint64_t mk1, uint64_t mk2, uint64_t mk3, uint8_t ma_tag, uint64_t ma0, uint64_t ma1, uint64_t ma2, uint64_t ma3, uint64_t supply, uint8_t mint_init, uint64_t dm0, uint64_t dm1, uint64_t dm2, uint64_t dm3, uint8_t dst_state, uint8_t dst_native, uint64_t ak0, uint64_t ak1, uint64_t ak2, uint64_t ak3, uint8_t tag, uint64_t ix_len, uint64_t amount, uint8_t mint_decimals, uint8_t decimals) {
    if ((((((((((((((((((((((((signer != 0U) && (mint_writable != 0U)) && (dst_writable != 0U)) && (mint_len == 82ULL)) && (dst_len == 165ULL)) && (auth_len != 355ULL)) && (auth_len <= 10485760ULL)) && (mint_init == ((uint8_t)1U))) && (ma_tag == ((uint8_t)1U))) && (dst_state == ((uint8_t)1U))) && (dst_native != ((uint8_t)1U))) && (supply <= (18446744073709551615ULL - amount))) && (dm0 == mk0)) && (dm1 == mk1)) && (dm2 == mk2)) && (dm3 == mk3)) && (ma0 == ak0)) && (ma1 == ak1)) && (ma2 == ak2)) && (ma3 == ak3)) && (tag == ((uint8_t)14U))) && (10ULL <= ix_len)) && (ix_len <= 10485760ULL)) && (decimals == mint_decimals)) {
        return (amount == 0ULL) ? 163ULL : 153ULL;
    } else {
        return 0ULL;
    }
}

#endif
