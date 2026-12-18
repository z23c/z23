// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zchunkrepro/zchunkrepro.h"

#include <string.h>

static bool equal(const uint8_t *a, const uint8_t *b)
{
    return memcmp(a, b, ZCR_BYTES) == 0;
}

static bool valid_policy(const zcr_policy *p)
{
    if (!p || !p->authenticate || !p->pin_count || p->pin_count > ZCR_LIMIT)
        return false;
    if (!p->min_builders || p->min_builders > p->pin_count ||
        !p->min_host_classes || p->min_host_classes > p->pin_count)
        return false;
    for (size_t i = 0; i < p->pin_count; ++i)
        for (size_t j = 0; j < i; ++j)
            if (equal(p->pins[i].builder_id, p->pins[j].builder_id))
                return false;
    return true;
}

static enum zcr_status validate(const zcr_policy *p, const zcr_claim *c)
{
    if ((unsigned)c->target_arch >= ZCR_TARGETS || !c->signature || !c->signature_size)
        return ZCR_ERR_INVALID;
    for (size_t i = 0; i < p->pin_count; ++i) {
        const zcr_pin *pin = &p->pins[i];
        if (!equal(pin->builder_id, c->builder_id))
            continue;
        if (pin->distinct_host_class != c->distinct_host_class ||
            !equal(p->required_source_root, c->source_root) ||
            !equal(p->required_recipe_hash, c->recipe_hash))
            return ZCR_ERR_POLICY;
        if (!p->authenticate(c, p->context))
            return ZCR_ERR_SIGNATURE;
        return ZCR_OK;
    }
    return ZCR_ERR_UNPINNED;
}

static enum zcr_status conflict(const zcr_claim *a, const zcr_claim *b,
                                zcr_dissent *pair)
{
    if (pair) {
        memcpy(pair->first, a->builder_id, ZCR_BYTES);
        memcpy(pair->second, b->builder_id, ZCR_BYTES);
        pair->target_arch = a->target_arch;
    }
    return equal(a->builder_id, b->builder_id)
        ? ZCR_ERR_EQUIVOCATION : ZCR_ERR_NONDETERMINISM;
}

/* All earlier claims passed authentication and have the pinned source and recipe. */
static enum zcr_status record(zcr_matrix *m, const zcr_claim *claims, size_t i,
                              zcr_dissent *pair)
{
    const zcr_claim *c = &claims[i];
    zcr_quorum *q = &m->target[c->target_arch];
    bool new_class = true;
    const zcr_claim *first = NULL;
    for (size_t j = 0; j < i; ++j) {
        const zcr_claim *prev = &claims[j];
        if (prev->target_arch != c->target_arch)
            continue;
        if (!first)
            first = prev;
        if (equal(prev->builder_id, c->builder_id)) {
            if (!equal(prev->binary_chunk_root, c->binary_chunk_root))
                return conflict(prev, c, pair);
            return ZCR_OK;
        }
        if (prev->distinct_host_class == c->distinct_host_class)
            new_class = false;
    }
    if (first && !equal(first->binary_chunk_root, c->binary_chunk_root))
        return conflict(first, c, pair);
    memcpy(q->binary_chunk_root, c->binary_chunk_root, ZCR_BYTES);
    ++q->builders;
    q->host_classes += new_class;
    m->certified_mask |= 1u << c->target_arch;
    return ZCR_OK;
}

static enum zcr_status thresholds(const zcr_policy *p, const zcr_matrix *m)
{
    for (size_t i = 0; i < ZCR_TARGETS; ++i) {
        const zcr_quorum *q = &m->target[i];
        if (q->builders && (q->builders < p->min_builders ||
                            q->host_classes < p->min_host_classes))
            return ZCR_ERR_QUORUM;
    }
    return ZCR_OK;
}

static enum zcr_status evaluate(const zcr_policy *p, const zcr_claim *claims,
                                size_t count, bool single, zcr_matrix *m, zcr_dissent *pair)
{
    if (!claims || !count || count > ZCR_LIMIT || !valid_policy(p))
        return ZCR_ERR_INVALID;
    for (size_t i = 0; i < count; ++i) {
        enum zcr_status status = validate(p, &claims[i]);
        if (status != ZCR_OK)
            return status;
        if (single && claims[i].target_arch != claims[0].target_arch)
            return ZCR_ERR_INVALID;
        status = record(m, claims, i, pair);
        if (status != ZCR_OK)
            return status;
    }
    if (!single && !m->target[ZCR_RV64].builders)
        return ZCR_ERR_MISSING_RV64;
    return thresholds(p, m);
}

enum zcr_status zcr_verify_quorum(const zcr_policy *p, const zcr_claim *claims,
                                size_t count, zcr_quorum *out, zcr_dissent *pair)
{
    if (pair)
        memset(pair, 0, sizeof *pair);
    if (!out)
        return ZCR_ERR_INVALID;
    memset(out, 0, sizeof *out);
    zcr_matrix m = {0};
    enum zcr_status status = evaluate(p, claims, count, true, &m, pair);
    if (status == ZCR_OK)
        *out = m.target[claims[0].target_arch];
    return status;
}

enum zcr_status zcr_check_matrix(const zcr_policy *p, const zcr_claim *claims,
                               size_t count, zcr_matrix *out, zcr_dissent *pair)
{
    if (pair)
        memset(pair, 0, sizeof *pair);
    if (!out)
        return ZCR_ERR_INVALID;
    memset(out, 0, sizeof *out);
    zcr_matrix m = {0};
    enum zcr_status status = evaluate(p, claims, count, false, &m, pair);
    if (status == ZCR_OK)
        *out = m;
    return status;
}
