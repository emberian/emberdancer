/* SPDX-License-Identifier: Apache-2.0 */
#ifndef TRJITT_TOKEN_H
#define TRJITT_TOKEN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ---------------------------------------------------------------------------------------------
 * SPL Token transfers without the VM
 *
 * `trjitt_token_answer` looks at the accounts of a Transfer (source, destination, authority) or
 * TransferChecked (source, mint, destination, authority) of SPL Token and returns the compute units
 * the deployed program spends on it, or 0 to decline. On 0 nothing is known: run the program.
 *
 * On any other answer the program succeeds, and with `a` the little-endian u64 at `ix_data + 1` all
 * it changes is this, modulo 2^64 (nothing at all if `a` is 0):
 *   - the u64 at 64 of the source's data loses `a`, the one at 64 of the destination's gains it;
 *   - if byte 109 of the source's data is 1, so do the lamports of the two.
 * It logs nothing, returns no data and makes no syscall.
 *
 * This is `transfer_instr` and `checked_instr` in `Trjitt/Decompile/VerifiedTokenFastPath.lean`,
 * proved against the program's bytecode. The caller answers for the rest:
 *   - the program is the one of `certify` there: `corpus/mainnet/spl_token.so`, sha256
 *     8190d3f7ceb6cb7a7a8d8924bff89f9f611e15ce1f806f2b6237f3311a98f697,
 *     and once relocated into a zeroed image of its read-only sections
 *     f48cbea7f483a2e251ca2adc0ec726ffa6d9acac692b4bf4723e163dd92a14e9 (tests/TokenCertificate.lean);
 *   - no two of the accounts are the same, and none is executable;
 *   - at least as many compute units are left as the answer says. With fewer, run the program;
 *   - flags, lengths and pointers are those of the accounts, and the words do not change meanwhile.
 * No allocation, no lock, no state.
 *
 * This header and trjitt_token_kernel.h stand alone; `trjitt_token_transfer` of the library is the same
 * function. tests/token_fast_path.c holds it against the program. */
typedef struct TrjittTokenAccount {
    const uint8_t *key;    /* 32 bytes */
    const uint8_t *owner;  /* 32 bytes */
    const uint8_t *data;
    uint64_t data_len;
    uint64_t lamports;
    uint8_t is_signer;
    uint8_t is_writable;
    uint8_t reserved[6];
} TrjittTokenAccount;

#ifdef TRJITT_TOKEN_KERNEL_EXTERN /* the library: as Lean compiled it into this build */
/* The kernel's arguments up to the amount, in the order of `TokenKernel.transfer`. */
#define TRJITT_TOKEN_PARAMS                                                                                           \
    uint8_t signer, uint8_t src_writable, uint8_t dst_writable, uint64_t src_len, uint64_t dst_len,                   \
    uint64_t auth_len, uint64_t sm0, uint64_t sm1, uint64_t sm2, uint64_t sm3, uint64_t so0, uint64_t so1,            \
    uint64_t so2, uint64_t so3, uint64_t have, uint64_t del0, uint8_t del_tag, uint8_t state,                         \
    uint8_t native, uint64_t dm0, uint64_t dm1, uint64_t dm2, uint64_t dm3, uint8_t dst_state, uint64_t ak0,          \
    uint64_t ak1, uint64_t ak2, uint64_t ak3, uint64_t src_lamports, uint64_t dst_lamports, uint8_t tag,              \
    uint64_t ix_len, uint64_t amount
extern uint64_t trjitt_token_transfer_cost(TRJITT_TOKEN_PARAMS);
extern uint64_t trjitt_token_transfer_checked_cost(TRJITT_TOKEN_PARAMS, uint64_t mint_len, uint64_t mk0, uint64_t mk1,
                                                   uint64_t mk2, uint64_t mk3, uint8_t mint_init,
                                                   uint8_t mint_decimals, uint8_t decimals);
#undef TRJITT_TOKEN_PARAMS
#define TRJITT_TOKEN_BURN_PARAMS                                                                                      \
    uint8_t signer, uint8_t acct_writable, uint8_t mint_writable, uint64_t acct_len, uint64_t mint_len,               \
    uint64_t auth_len, uint64_t am0, uint64_t am1, uint64_t am2, uint64_t am3, uint64_t ao0, uint64_t ao1,            \
    uint64_t ao2, uint64_t ao3, uint64_t have, uint64_t del0, uint8_t del_tag, uint8_t state, uint8_t native,         \
    uint64_t mk0, uint64_t mk1, uint64_t mk2, uint64_t mk3, uint64_t supply, uint8_t mint_init,                       \
    uint64_t ak0, uint64_t ak1, uint64_t ak2, uint64_t ak3, uint8_t tag, uint64_t ix_len, uint64_t amount
extern uint64_t trjitt_token_burn_cost(TRJITT_TOKEN_BURN_PARAMS);
extern uint64_t trjitt_token_burn_checked_cost(TRJITT_TOKEN_BURN_PARAMS, uint8_t mint_decimals, uint8_t decimals);
#undef TRJITT_TOKEN_BURN_PARAMS
#define TRJITT_TOKEN_MINT_TO_PARAMS                                                                                   \
    uint8_t signer, uint8_t mint_writable, uint8_t dst_writable, uint64_t mint_len, uint64_t dst_len,                 \
    uint64_t auth_len, uint64_t mk0, uint64_t mk1, uint64_t mk2, uint64_t mk3, uint8_t ma_tag,                        \
    uint64_t ma0, uint64_t ma1, uint64_t ma2, uint64_t ma3, uint64_t supply, uint8_t mint_init,                       \
    uint64_t dm0, uint64_t dm1, uint64_t dm2, uint64_t dm3, uint8_t dst_state, uint8_t dst_native,                    \
    uint64_t ak0, uint64_t ak1, uint64_t ak2, uint64_t ak3, uint8_t tag, uint64_t ix_len, uint64_t amount
extern uint64_t trjitt_token_mint_to_cost(TRJITT_TOKEN_MINT_TO_PARAMS);
extern uint64_t trjitt_token_mint_to_checked_cost(TRJITT_TOKEN_MINT_TO_PARAMS, uint8_t mint_decimals, uint8_t decimals);
#undef TRJITT_TOKEN_MINT_TO_PARAMS
#else
#include "trjitt_token_kernel.h"
#endif

static inline uint64_t trjitt_token_u64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, 8U);
    return v;
}

static inline uint64_t trjitt_token_answer(
    const TrjittTokenAccount *accounts, uint32_t n_accounts, const uint8_t *ix_data, uint64_t ix_len
) {
    static const uint8_t token_program[32] = {
        0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac,
        0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9};
    if (accounts == NULL || ix_data == NULL || (n_accounts != 3U && n_accounts != 4U)) return 0ULL;
    const bool checked = n_accounts == 4U;
    if (ix_len < (checked ? 10ULL : 9ULL)) return 0ULL;
    const TrjittTokenAccount *s = &accounts[0], *m = &accounts[1], *d = &accounts[n_accounts - 2U],
                             *a = &accounts[n_accounts - 1U];
    /* Lengths first: the words below are inside the data only then. */
    if (s->data_len != 165ULL || d->data_len != 165ULL || (checked && m->data_len != 82ULL)) return 0ULL;
    /* The theorems' premise that the program owns both token accounts. */
    if (memcmp(s->owner, token_program, 32U) != 0 || memcmp(d->owner, token_program, 32U) != 0) return 0ULL;
    const uint8_t *sd = s->data, *dd = d->data;
#define W trjitt_token_u64
#define TRJITT_TOKEN_FIELDS                                                                                   \
    a->is_signer != 0U, s->is_writable != 0U, d->is_writable != 0U, s->data_len, d->data_len, a->data_len,    \
    W(sd), W(sd + 8), W(sd + 16), W(sd + 24), W(sd + 32), W(sd + 40), W(sd + 48), W(sd + 56), W(sd + 64),     \
    W(sd + 76), sd[72], sd[108], sd[109], W(dd), W(dd + 8), W(dd + 16), W(dd + 24), dd[108],                  \
    W(a->key), W(a->key + 8), W(a->key + 16), W(a->key + 24), s->lamports, d->lamports,                       \
    ix_data[0], ix_len, W(ix_data + 1)
    if (!checked) return trjitt_token_transfer_cost(TRJITT_TOKEN_FIELDS);
    return trjitt_token_transfer_checked_cost(TRJITT_TOKEN_FIELDS, m->data_len, W(m->key), W(m->key + 8), W(m->key + 16),
                                              W(m->key + 24), m->data[45], m->data[44], ix_data[9]);
#undef W
#undef TRJITT_TOKEN_FIELDS
}

/* SPL Token Burn (tag=8) and BurnChecked (tag=15): accounts token, mint, authority. */
static inline uint64_t trjitt_token_burn_answer(
    const TrjittTokenAccount *accounts, uint32_t n_accounts, const uint8_t *ix_data, uint64_t ix_len
) {
    static const uint8_t token_program[32] = {
        0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac,
        0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9};
    if (accounts == NULL || ix_data == NULL || n_accounts != 3U || ix_len < 9ULL) return 0ULL;
    const uint8_t tag = ix_data[0];
    if (tag != 8U && tag != 15U) return 0ULL;
    const bool checked = tag == 15U;
    if (checked && ix_len < 10ULL) return 0ULL;
    const TrjittTokenAccount *t = &accounts[0], *m = &accounts[1], *a = &accounts[2];
    if (t->data_len != 165ULL || m->data_len != 82ULL) return 0ULL;
    if (memcmp(t->owner, token_program, 32U) != 0 || memcmp(m->owner, token_program, 32U) != 0) return 0ULL;
    const uint8_t *td = t->data, *md = m->data;
#define W trjitt_token_u64
#define TRJITT_TOKEN_BURN_FIELDS                                                                               \
    a->is_signer != 0U, t->is_writable != 0U, m->is_writable != 0U, t->data_len, m->data_len, a->data_len,    \
    W(td), W(td + 8), W(td + 16), W(td + 24), W(td + 32), W(td + 40), W(td + 48), W(td + 56), W(td + 64),     \
    W(td + 76), td[72], td[108], td[109], W(m->key), W(m->key + 8), W(m->key + 16), W(m->key + 24),           \
    W(md + 36), md[45], W(a->key), W(a->key + 8), W(a->key + 16), W(a->key + 24), tag, ix_len, W(ix_data + 1)
    if (!checked) return trjitt_token_burn_cost(TRJITT_TOKEN_BURN_FIELDS);
    return trjitt_token_burn_checked_cost(TRJITT_TOKEN_BURN_FIELDS, md[44], ix_data[9]);
#undef W
#undef TRJITT_TOKEN_BURN_FIELDS
}

/* SPL Token MintTo (tag=7) and MintToChecked (tag=14): accounts mint, dest, authority. */
static inline uint64_t trjitt_token_mint_to_answer(
    const TrjittTokenAccount *accounts, uint32_t n_accounts, const uint8_t *ix_data, uint64_t ix_len
) {
    static const uint8_t token_program[32] = {
        0x06, 0xdd, 0xf6, 0xe1, 0xd7, 0x65, 0xa1, 0x93, 0xd9, 0xcb, 0xe1, 0x46, 0xce, 0xeb, 0x79, 0xac,
        0x1c, 0xb4, 0x85, 0xed, 0x5f, 0x5b, 0x37, 0x91, 0x3a, 0x8c, 0xf5, 0x85, 0x7e, 0xff, 0x00, 0xa9};
    if (accounts == NULL || ix_data == NULL || n_accounts != 3U || ix_len < 9ULL) return 0ULL;
    const uint8_t tag = ix_data[0];
    if (tag != 7U && tag != 14U) return 0ULL;
    const bool checked = tag == 14U;
    if (checked && ix_len < 10ULL) return 0ULL;
    const TrjittTokenAccount *m = &accounts[0], *d = &accounts[1], *a = &accounts[2];
    if (m->data_len != 82ULL || d->data_len != 165ULL) return 0ULL;
    if (memcmp(m->owner, token_program, 32U) != 0 || memcmp(d->owner, token_program, 32U) != 0) return 0ULL;
    const uint8_t *md = m->data, *dd = d->data;
#define W trjitt_token_u64
#define TRJITT_TOKEN_MINT_TO_FIELDS                                                                            \
    a->is_signer != 0U, m->is_writable != 0U, d->is_writable != 0U, m->data_len, d->data_len, a->data_len,    \
    W(m->key), W(m->key + 8), W(m->key + 16), W(m->key + 24), md[0],                                           \
    W(md + 4), W(md + 12), W(md + 20), W(md + 28), W(md + 36), md[45],                                         \
    W(dd), W(dd + 8), W(dd + 16), W(dd + 24), dd[108], dd[109],                                                \
    W(a->key), W(a->key + 8), W(a->key + 16), W(a->key + 24), tag, ix_len, W(ix_data + 1)
    if (!checked) return trjitt_token_mint_to_cost(TRJITT_TOKEN_MINT_TO_FIELDS);
    return trjitt_token_mint_to_checked_cost(TRJITT_TOKEN_MINT_TO_FIELDS, md[44], ix_data[9]);
#undef W
#undef TRJITT_TOKEN_MINT_TO_FIELDS
}

#endif
