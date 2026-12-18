/* purpose: Pure C23 v6 Ironwood transaction builder (t->z, z->z, z->t, Sapling->z). */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_SERVICES_IRONWOOD_TX_BUILDER_H
#define ZCL_SERVICES_IRONWOOD_TX_BUILDER_H

#include "base/result.h"
#include "primitives/transaction.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct ironwood_tx_t_input {
    uint8_t prev_hash[32];
    uint32_t prev_n;
    uint32_t sequence;
    int64_t value;
    uint8_t script_pub_key[25]; /* P2PKH */
    size_t script_len;
    uint8_t privkey[32];
    bool compressed;
};

struct ironwood_tx_t_output {
    int64_t value;
    const uint8_t *script_pub_key;
    size_t script_len;
};

struct ironwood_tx_spend {
    uint8_t sk[32];
    uint8_t diversifier[11];
    uint8_t pk_d[32];
    uint64_t value;
    uint8_t rho[32];
    uint8_t rseed[32];
    uint8_t path[32][32];
    uint32_t pos;
    bool internal;
};

struct ironwood_tx_output {
    uint8_t diversifier[11];
    uint8_t pk_d[32];
    uint64_t value;
    uint8_t memo[512];
    uint8_t ovk[32];
    bool has_ovk;
};

/* Optional callback to sign Sapling spend descriptions over the finalized v6 ZIP-244 sighash. */
typedef struct zcl_result (*ironwood_tx_sapling_sign_fn)(
    void *user,
    const uint8_t sighash[32],
    uint8_t (*spend_sigs_out)[64],
    uint8_t binding_sig_out[64]);

struct ironwood_tx_build_request {
    uint32_t branch_id;
    uint32_t lock_time;
    uint32_t expiry_height;

    const struct ironwood_tx_t_input *t_inputs;
    size_t n_t_inputs;
    const struct ironwood_tx_t_output *t_outputs;
    size_t n_t_outputs;

    /* Optional Sapling spends (for Sapling -> Ironwood migration). */
    const struct spend_description *sapling_spends;
    size_t n_sapling_spends;
    int64_t sapling_value_balance;
    ironwood_tx_sapling_sign_fn sapling_sign_fn;
    void *sapling_sign_user;

    const struct ironwood_tx_spend *iw_spends;
    size_t n_iw_spends;
    const struct ironwood_tx_output *iw_outputs;
    size_t n_iw_outputs;

    uint8_t anchor[32];
    bool enable_spends;
    bool enable_outputs;
};

/* Build, prove (pure C23 PostNu6_3 Halo2), sign (P2PKH + RedPallas + optional Sapling),
 * and decode a complete consensus-valid v6 Ironwood transaction into tx_out.
 * Caller owns tx_out and releases it with transaction_free(tx_out). */
struct zcl_result ironwood_tx_build(const struct ironwood_tx_build_request *req,
                                    struct transaction *tx_out);

#endif
