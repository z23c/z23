/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: FORS few-time signatures (FIPS 205 Algorithms 14-17). */

#include "slhdsa_internal.h"

static struct slh_adrs fors_prf_adrs(const struct slh_adrs *a, uint32_t idx)
{
    struct slh_adrs ska = *a;
    slh_adrs_set_type(&ska, SLH_ADRS_FORS_PRF);
    slh_adrs_set_keypair(&ska, slh_adrs_keypair(a));
    slh_adrs_set_index(&ska, idx);
    return ska;
}

static void fors_gen_leaf_batch(const struct slh_ctx *c, const struct slh_adrs *a,
                                uint32_t first, unsigned count, uint8_t *out)
{
    const unsigned n = c->p->n;
    struct slh_adrs hash[SLH_MAX_LANES], prf[SLH_MAX_LANES];
    const uint8_t *in[SLH_MAX_LANES];
    uint8_t *result[SLH_MAX_LANES];
    for (unsigned k = 0; k < count; k++) {
        prf[k] = fors_prf_adrs(a, first + k);
        hash[k] = *a;
        slh_adrs_set_height(&hash[k], 0);
        slh_adrs_set_index(&hash[k], first + k);
        in[k] = result[k] = out + (size_t)k * n;
    }
    slhdsa_prf_batch(c, prf, result, count);
    slhdsa_thash_batch(c, hash, in, n, result, count);
}

void slh_fors_sign(const struct slh_ctx *c, const uint8_t *md,
                   struct slh_adrs *a, uint8_t *sig)
{
    const struct slh_params *p = c->p;
    const unsigned n = p->n;
    uint32_t ind[SLH_MAX_K];
    slh_base_2b(md, p->a, p->k, ind);
    for (unsigned i = 0; i < p->k; i++) {
        const struct slh_adrs prf = fors_prf_adrs(a, (i << p->a) + ind[i]);
        slh_prf(c, &prf, sig);
        sig += n;
        for (unsigned j = 0; j < p->a; j++) {
            const uint32_t s = (ind[i] >> j) ^ 1u;
            slh_treehash(c, (i << (p->a - j)) + s, j, a, fors_gen_leaf_batch, sig);
            sig += n;
        }
    }
}

void slh_fors_pk_from_sig(const struct slh_ctx *c, const uint8_t *sig,
                          const uint8_t *md, struct slh_adrs *a, uint8_t *pk)
{
    const struct slh_params *p = c->p;
    const unsigned n = p->n;
    uint32_t ind[SLH_MAX_K];
    uint8_t roots[SLH_MAX_K * SLH_MAX_N];
    struct slh_adrs ra = *a;
    slh_base_2b(md, p->a, p->k, ind);
    for (unsigned first = 0; first < p->k; first += c->lanes) {
        const unsigned left = p->k - first;
        const unsigned count = left < c->lanes ? left : c->lanes;
        struct slh_adrs addrs[SLH_MAX_LANES];
        const uint8_t *in[SLH_MAX_LANES], *auth[SLH_MAX_LANES];
        uint8_t *nodes[SLH_MAX_LANES];
        for (unsigned k = 0; k < count; k++) {
            const unsigned i = first + k;
            addrs[k] = *a;
            slh_adrs_set_height(&addrs[k], 0);
            slh_adrs_set_index(&addrs[k], (i << p->a) + ind[i]);
            nodes[k] = roots + (size_t)i * n;
            in[k] = sig;
            auth[k] = sig + n;
            sig += (size_t)(p->a + 1) * n;
        }
        slhdsa_thash_batch(c, addrs, in, n, nodes, count);
        slh_climb_batch(c, addrs, nodes, auth, p->a, count);
    }
    slh_adrs_set_type(&ra, SLH_ADRS_FORS_ROOTS);
    slh_adrs_set_keypair(&ra, slh_adrs_keypair(a));
    slh_hash(c, &ra, roots, (size_t)p->k * n, pk);
}
