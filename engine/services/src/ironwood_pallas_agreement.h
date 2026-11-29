/* purpose: Isolated synthetic Orchard key-agreement research adapter. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef IRONWOOD_PALLAS_AGREEMENT_H
#define IRONWOOD_PALLAS_AGREEMENT_H
#include <stdint.h>
#include "util/result.h"
/* RESEARCH ONLY: public synthetic inputs; not qualified for wallet secrets.
 * ivk is a nonzero canonical Pallas base-field integer (the final 32 bytes
 * of Orchard raw IVK), epk is a nonidentity Pallas compressed point.
 * On failure out is unchanged. Input/output buffers may alias. */
struct zcl_result ironwood_research_pallas_agree(const uint8_t ivk[32],
    const uint8_t epk[32], uint8_t out[32]);
struct ironwood_public_sender_agreement { uint8_t epk[32], shared[32]; };
/* For public test vectors. Compute [esk] DiversifyHash(d) and [esk] pk_d.
 * The sender scalar must be nonzero and canonical in Pallas Fq. The recipient
 * point must be canonical and nonidentity. Output is unchanged on failure. */
struct zcl_result ironwood_research_sender_agree(const uint8_t esk[32],
    const uint8_t d[11], const uint8_t pk_d[32], struct ironwood_public_sender_agreement *out);
/* The same public calculation with a precomputed, validated DiversifyHash.
 * Both compressed points are checked again before multiplication. */
struct zcl_result ironwood_research_sender_agree_gd(const uint8_t esk[32],
    const uint8_t gd[32], const uint8_t pk_d[32], struct ironwood_public_sender_agreement *out);
#endif
