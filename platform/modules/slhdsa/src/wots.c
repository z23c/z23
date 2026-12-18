/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: WOTS+ one-time signatures (FIPS 205 Algorithms 4-8). */

#include "slhdsa_internal.h"

#include "base/cleanse.h"

void slh_base_2b(const uint8_t *x, unsigned b, unsigned out_len, uint32_t *out)
{
    size_t in = 0;
    unsigned bits = 0;
    uint32_t total = 0;
    for (unsigned o = 0; o < out_len; o++) {
        while (bits < b) {
            total = (total << 8) + x[in++];
            bits += 8;
        }
        bits -= b;
        out[o] = (total >> bits) & ((1u << b) - 1u);
        total &= (1u << bits) - 1u;
    }
}

/* Message digits plus checksum digits (Algorithms 7 and 8, shared part). */
static void wots_digits(const struct slh_params *p, const uint8_t *m,
                        uint32_t digits[SLH_MAX_LEN])
{
    const unsigned len1 = 2 * p->n;
    uint8_t csum_bytes[2];
    uint32_t csum = 0;
    slh_base_2b(m, SLH_LG_W, len1, digits);
    for (unsigned i = 0; i < len1; i++)
        csum += SLH_W - 1u - digits[i];
    csum <<= (8 - ((SLH_LEN2 * SLH_LG_W) % 8)) % 8;
    csum_bytes[0] = (uint8_t)(csum >> 8);
    csum_bytes[1] = (uint8_t)csum;
    slh_base_2b(csum_bytes, SLH_LG_W, SLH_LEN2, digits + len1);
}

static struct slh_adrs wots_prf_adrs(const struct slh_adrs *a, unsigned chain)
{
    struct slh_adrs ska = *a;
    slh_adrs_set_type(&ska, SLH_ADRS_WOTS_PRF);
    slh_adrs_set_keypair(&ska, slh_adrs_keypair(a));
    slh_adrs_set_chain(&ska, chain);
    return ska;
}

static void wots_compress(const struct slh_ctx *c, const struct slh_adrs *a,
                          const uint8_t *tmp, uint8_t *pk)
{
    struct slh_adrs pka = *a;
    slh_adrs_set_type(&pka, SLH_ADRS_WOTS_PK);
    slh_adrs_set_keypair(&pka, slh_adrs_keypair(a));
    slh_hash(c, &pka, tmp, (size_t)c->p->len * c->p->n, pk);
}

void slh_wots_gen_leaf_batch(const struct slh_ctx *c, const struct slh_adrs *base,
                            uint32_t first, unsigned count, uint8_t *out)
{
    uint8_t endpoints[SLH_MAX_LANES][SLH_MAX_LEN * SLH_MAX_N];
    struct slh_adrs leaf[SLH_MAX_LANES];
    const unsigned n = c->p->n;
    for (unsigned i = 0; i < count; i++) {
        leaf[i] = *base;
        slh_adrs_set_type(&leaf[i], SLH_ADRS_WOTS_HASH);
        slh_adrs_set_keypair(&leaf[i], first + i);
    }

    /* Interleave leaves within a chain. Small subtrees fill the remaining
     * lanes with adjacent chains from those same leaves. */
    const unsigned chains_per_batch = c->lanes / count;
    for (unsigned chain = 0; chain < c->p->len;) {
        struct slh_adrs prf[SLH_MAX_LANES], hash[SLH_MAX_LANES];
        uint8_t *output[SLH_MAX_LANES];
        const uint8_t *input[SLH_MAX_LANES];
        unsigned jobs = 0;
        for (unsigned j = 0; j < chains_per_batch && chain < c->p->len; j++, chain++) {
            for (unsigned i = 0; i < count; i++) {
                prf[jobs] = wots_prf_adrs(&leaf[i], chain);
                hash[jobs] = leaf[i];
                slh_adrs_set_chain(&hash[jobs], chain);
                input[jobs] = output[jobs] = endpoints[i] + (size_t)chain * n;
                jobs++;
            }
        }
        slhdsa_prf_batch(c, prf, output, jobs);
        for (unsigned step = 0; step < SLH_W - 1; step++) {
            for (unsigned k = 0; k < jobs; k++)
                slh_adrs_set_hash(&hash[k], step);
            slhdsa_thash_batch(c, hash, input, n, output, jobs);
        }
    }
    for (unsigned i = 0; i < count; i++)
        wots_compress(c, &leaf[i], endpoints[i], out + (size_t)i * n);
    memory_cleanse(endpoints, count * sizeof(endpoints[0]));
}

/* Algorithms 7 and 8 walk complementary portions of the same chains.
 * Batch independent chains at each step, keeping their original addresses
 * and slots. Only the last batch of a step can be partially occupied. */
static void wots_steps(const struct slh_ctx *c, const struct slh_adrs *a,
                       const uint32_t *digits, unsigned first, unsigned count,
                       bool verifying, uint8_t *nodes)
{
    struct slh_adrs addrs[SLH_MAX_LANES];
    uint8_t *output[SLH_MAX_LANES];
    const uint8_t *input[SLH_MAX_LANES];
    const unsigned n = c->p->n;
    for (unsigned step = 0; step < SLH_W - 1; step++) {
        unsigned jobs = 0;
        for (unsigned k = 0; k < count; k++) {
            if (verifying ? step < digits[k] : step >= digits[k])
                continue;
            addrs[jobs] = *a;
            slh_adrs_set_chain(&addrs[jobs], first + k);
            slh_adrs_set_hash(&addrs[jobs], step);
            input[jobs] = output[jobs] = nodes + (size_t)k * n;
            if (++jobs == c->lanes) {
                slhdsa_thash_batch(c, addrs, input, n, output, jobs);
                jobs = 0;
            }
        }
        if (jobs)
            slhdsa_thash_batch(c, addrs, input, n, output, jobs);
    }
}

void slh_wots_sign(const struct slh_ctx *c, const uint8_t *m,
                   struct slh_adrs *a, uint8_t *sig)
{
    uint32_t digits[SLH_MAX_LEN];
    const unsigned n = c->p->n;
    wots_digits(c->p, m, digits);
    /* Keep secret starting values confined to one batch. */
    for (unsigned first = 0; first < c->p->len; first += c->lanes) {
        const unsigned left = c->p->len - first;
        const unsigned count = left < c->lanes ? left : c->lanes;
        uint8_t nodes[SLH_MAX_LANES * SLH_MAX_N];
        struct slh_adrs addrs[SLH_MAX_LANES];
        uint8_t *output[SLH_MAX_LANES];
        for (unsigned k = 0; k < count; k++) {
            addrs[k] = wots_prf_adrs(a, first + k);
            output[k] = nodes + (size_t)k * n;
        }
        slhdsa_prf_batch(c, addrs, output, count);
        wots_steps(c, a, digits + first, first, count, false, nodes);
        memcpy(sig + (size_t)first * n, nodes, (size_t)count * n);
        memory_cleanse(nodes, sizeof(nodes));
    }
}

void slh_wots_pk_from_sig(const struct slh_ctx *c, const uint8_t *sig,
                          const uint8_t *m, struct slh_adrs *a, uint8_t *pk)
{
    uint32_t digits[SLH_MAX_LEN];
    uint8_t tmp[SLH_MAX_LEN * SLH_MAX_N];
    wots_digits(c->p, m, digits);
    memcpy(tmp, sig, (size_t)c->p->len * c->p->n);
    wots_steps(c, a, digits, 0, c->p->len, true, tmp);
    wots_compress(c, a, tmp, pk);
}
