/* SPDX-License-Identifier: Apache-2.0 */
/* Written by scripts/kernel_c.py from Trjitt/Decompile/CKernel.lean. Do not edit.
 * What the answers mean is `transfer_instr` and `checked_instr` in Trjitt/Decompile/VerifiedTokenFastPath.lean. */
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

#endif
