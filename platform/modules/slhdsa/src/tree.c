/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: XMSS trees and the hypertree (FIPS 205 Algorithms 9-13). */

#include "slhdsa_internal.h"
#include "base/cleanse.h"

void slh_climb_batch(const struct slh_ctx *c, struct slh_adrs a[],
                     uint8_t *const nodes[], const uint8_t *const auth[],
                     unsigned levels, unsigned count)
{
    const unsigned n = c->p->n;
    uint8_t pairs[SLH_MAX_LANES][2 * SLH_MAX_N];
    const uint8_t *in[SLH_MAX_LANES];
    for (unsigned level = 0; level < levels; level++) {
        for (unsigned k = 0; k < count; k++) {
            const uint32_t idx = slh_adrs_index(&a[k]);
            const size_t side = (idx & 1u) * n;
            slh_adrs_set_height(&a[k], level + 1);
            slh_adrs_set_index(&a[k], idx >> 1);
            memcpy(pairs[k] + side, nodes[k], n);
            memcpy(pairs[k] + n - side, auth[k] + (size_t)level * n, n);
            in[k] = pairs[k];
        }
        slhdsa_thash_batch(c, a, in, 2u * n, nodes, count);
    }
}

/* Finish a block of leaves level by level so independent parents can share
 * one permutation. Each level consumes adjacent left/right pairs in order. */
static void tree_block(const struct slh_ctx *c, uint32_t first, unsigned count,
                       const struct slh_adrs *base, slh_leaf_batch_fn leaves,
                       uint8_t *nodes)
{
    const unsigned n = c->p->n;
    const unsigned batch = count < c->lanes ? count : c->lanes;
    for (unsigned offset = 0; offset < count; offset += batch)
        leaves(c, base, first + offset, batch, nodes + (size_t)offset * n);
    for (unsigned height = 1; count > 1; height++) {
        struct slh_adrs addrs[SLH_MAX_LANES];
        const uint8_t *in[SLH_MAX_LANES];
        uint8_t *out[SLH_MAX_LANES];
        count >>= 1;
        first >>= 1;
        for (unsigned k = 0; k < count; k++) {
            addrs[k] = *base;
            slh_adrs_set_height(&addrs[k], height);
            slh_adrs_set_index(&addrs[k], first + k);
            in[k] = nodes + (size_t)2 * k * n;
            out[k] = nodes + (size_t)k * n;
        }
        slhdsa_thash_batch(c, addrs, in, 2u * n, out, count);
    }
}

void slh_treehash(const struct slh_ctx *c, uint32_t index, unsigned height,
                  const struct slh_adrs *base, slh_leaf_batch_fn leaves,
                  uint8_t *out)
{
    const unsigned n = c->p->n;
    const unsigned size = 1u << height;
    unsigned block_height = 0;
    unsigned block_size = 1;
    while (block_size < size && block_size < 2 * c->lanes) {
        block_size <<= 1;
        block_height++;
    }

    uint8_t stack[SLH_MAX_TREE_HEIGHT + 1][SLH_MAX_N];
    uint8_t nodes[2 * SLH_MAX_LANES * SLH_MAX_N];
    uint8_t pair[2 * SLH_MAX_N];
    struct slh_adrs addr = *base;
    for (unsigned offset = 0; offset < size; offset += block_size) {
        const uint32_t first = (index << height) + offset;
        tree_block(c, first, block_size, base, leaves, nodes);
        unsigned level = block_height;
        uint32_t parent = first >> level;
        /* Each set bit in the block ordinal has a pending left sibling. */
        for (unsigned ordinal = offset >> level; ordinal & 1u; ordinal >>= 1) {
            memcpy(pair, stack[level], n);
            memcpy(pair + n, nodes, n);
            level++;
            parent >>= 1;
            slh_adrs_set_height(&addr, level);
            slh_adrs_set_index(&addr, parent);
            slh_hash(c, &addr, pair, 2u * n, nodes);
        }
        memcpy(stack[level], nodes, n);
    }
    memcpy(out, stack[height], n);
    memory_cleanse(nodes, sizeof(nodes));
}

void slh_xmss_node(const struct slh_ctx *c, uint32_t i, unsigned z,
                   const struct slh_adrs *base, uint8_t *out)
{
    struct slh_adrs a = *base;
    slh_adrs_set_type(&a, SLH_ADRS_TREE);
    slh_treehash(c, i, z, &a, slh_wots_gen_leaf_batch, out);
}

/* Algorithm 10: sig_xmss = WOTS+ signature || authentication path. */
static void xmss_sign(const struct slh_ctx *c, const uint8_t *m, uint32_t idx,
                      const struct slh_adrs *base, uint8_t *sig)
{
    const unsigned n = c->p->n;
    struct slh_adrs a = *base;
    uint8_t *auth = sig + (size_t)c->p->len * n;
    for (unsigned j = 0; j < c->p->hp; j++)
        slh_xmss_node(c, (idx >> j) ^ 1u, j, base, auth + (size_t)j * n);
    slh_adrs_set_type(&a, SLH_ADRS_WOTS_HASH);
    slh_adrs_set_keypair(&a, idx);
    slh_wots_sign(c, m, &a, sig);
}

/* Algorithm 11. out may alias m. */
static void xmss_pk_from_sig(const struct slh_ctx *c, uint32_t idx,
                             const uint8_t *sig, const uint8_t *m,
                             const struct slh_adrs *base, uint8_t *out)
{
    struct slh_adrs a = *base;
    uint8_t node[SLH_MAX_N];
    slh_adrs_set_type(&a, SLH_ADRS_WOTS_HASH);
    slh_adrs_set_keypair(&a, idx);
    slh_wots_pk_from_sig(c, sig, m, &a, node);
    slh_adrs_set_type(&a, SLH_ADRS_TREE);
    slh_adrs_set_index(&a, idx);
    uint8_t *nodes[] = {node};
    const uint8_t *auth[] = {sig + (size_t)c->p->len * c->p->n};
    slh_climb_batch(c, &a, nodes, auth, c->p->hp, 1);
    memcpy(out, node, c->p->n);
}

static void layer_adrs(struct slh_adrs *a, unsigned layer, uint64_t tree)
{
    slh_adrs_set_layer(a, layer);
    slh_adrs_set_tree(a, tree);
}

void slh_ht_sign(const struct slh_ctx *c, const uint8_t *m,
                 uint64_t idx_tree, uint32_t idx_leaf, uint8_t *sig_ht)
{
    const struct slh_params *p = c->p;
    struct slh_adrs a = {0};
    uint8_t root[SLH_MAX_N];
    uint8_t *sig = sig_ht;
    layer_adrs(&a, 0, idx_tree);
    xmss_sign(c, m, idx_leaf, &a, sig);
    xmss_pk_from_sig(c, idx_leaf, sig, m, &a, root);
    for (unsigned j = 1; j < p->d; j++) {
        idx_leaf = (uint32_t)(idx_tree & ((UINT64_C(1) << p->hp) - 1));
        idx_tree >>= p->hp;
        layer_adrs(&a, j, idx_tree);
        sig += p->xmss_size;
        xmss_sign(c, root, idx_leaf, &a, sig);
        if (j < p->d - 1)
            xmss_pk_from_sig(c, idx_leaf, sig, root, &a, root);
    }
}

bool slh_ht_verify(const struct slh_ctx *c, const uint8_t *m,
                   const uint8_t *sig_ht, uint64_t idx_tree, uint32_t idx_leaf,
                   const uint8_t *pk_root)
{
    const struct slh_params *p = c->p;
    struct slh_adrs a = {0};
    uint8_t node[SLH_MAX_N];
    layer_adrs(&a, 0, idx_tree);
    xmss_pk_from_sig(c, idx_leaf, sig_ht, m, &a, node);
    for (unsigned j = 1; j < p->d; j++) {
        idx_leaf = (uint32_t)(idx_tree & ((UINT64_C(1) << p->hp) - 1));
        idx_tree >>= p->hp;
        layer_adrs(&a, j, idx_tree);
        xmss_pk_from_sig(c, idx_leaf, sig_ht + (size_t)j * p->xmss_size, node,
                         &a, node);
    }
    return memcmp(node, pk_root, p->n) == 0;
}
