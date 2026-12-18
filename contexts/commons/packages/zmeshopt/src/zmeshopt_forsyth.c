/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmeshopt/zmeshopt.h"
#include "zmeshopt_internal.h"

#include <string.h>

static_assert(ZMESHOPT_MODEL_CACHE >= 3, "model cache");
static_assert(ZMESHOPT_MODEL_CACHE <= 32767, "cache position");

struct fan {
    const uint32_t *idx;
    uint32_t *off;
    uint32_t *adj;
    uint32_t *live;
    int32_t *score;
    uint8_t *emitted;
    int16_t *cpos;
    uint32_t tris;
};

static uint32_t unique3(const uint32_t *tri, uint32_t out[3])
{
    uint32_t n = 0;
    uint32_t k;
    for (k = 0; k < 3u; ++k) {
        uint32_t seen = 0;
        uint32_t j;
        for (j = 0; j < n; ++j) {
            if (out[j] == tri[k])
                seen = 1;
        }
        if (seen == 0)
            out[n++] = tri[k];
    }
    return n;
}

static int32_t valence_boost(uint32_t live)
{
    uint64_t root = zmeshopt_isqrt_u64((uint64_t)live << 32);
    if (root == 0ull)
        return 2000000;
    return (int32_t)((UINT64_C(2000000) << 16) / root);
}

/* Position term for a 32-entry model: 0.75 on the newest three,
 * then (1 - (pos-3)/29) raised to 1.5, in millionths. */
static int32_t decay_score(int pos)
{
    uint32_t span = ZMESHOPT_MODEL_CACHE - 3u;
    uint32_t num = span - ((uint32_t)pos - 3u);
    uint64_t nroot;
    uint64_t sroot;
    if (num == 0u)
        return 0;
    nroot = zmeshopt_isqrt_u64((uint64_t)num << 32);
    sroot = zmeshopt_isqrt_u64((uint64_t)span << 32);
    if (sroot == 0ull)
        return 0;
    return (int32_t)(((uint64_t)num * nroot * 1000000ull) / ((uint64_t)span * sroot));
}

static int32_t vertex_score(int pos, uint32_t live)
{
    int32_t s;
    if (live == 0u)
        return -1000000;
    s = valence_boost(live);
    if (pos < 0 || pos >= ZMESHOPT_MODEL_CACHE)
        return s;
    if (pos < 3)
        return s + 750000;
    return s + decay_score(pos);
}

static int32_t tri_score(const struct fan *f, uint32_t t)
{
    int32_t s = 0;
    uint32_t k;
    for (k = 0; k < 3u; ++k) {
        uint32_t v = f->idx[t * 3u + k];
        s += vertex_score(f->cpos[v], f->live[v]);
    }
    return s;
}

static int wins(int32_t s, uint32_t t, int32_t best_s, uint32_t best)
{
    if (best == UINT32_MAX)
        return 1;
    if (s > best_s)
        return 1;
    if (s < best_s)
        return 0;
    return t < best;
}

static int build_adj(struct fan *f, uint32_t verts)
{
    uint32_t t;
    uint32_t v;
    uint32_t sum = 0;
    memset(f->live, 0, (size_t)verts * sizeof *f->live);
    for (t = 0; t < f->tris; ++t) {
        uint32_t c[3];
        uint32_t n = unique3(f->idx + t * 3u, c);
        uint32_t k;
        for (k = 0; k < n; ++k)
            f->live[c[k]]++;
    }
    for (v = 0; v < verts; ++v) {
        f->off[v] = sum;
        sum += f->live[v];
    }
    f->off[verts] = sum;
    for (v = 0; v < verts; ++v)
        f->live[v] = f->off[v];
    for (t = 0; t < f->tris; ++t) {
        uint32_t c[3];
        uint32_t n = unique3(f->idx + t * 3u, c);
        uint32_t k;
        for (k = 0; k < n; ++k)
            f->adj[f->live[c[k]]++] = t;
    }
    for (v = 0; v < verts; ++v)
        f->live[v] = f->off[v + 1u] - f->off[v];
    return ZMESHOPT_OK;
}

static uint32_t cache_push(uint32_t *cache, uint32_t *len, int16_t *cpos,
                           uint32_t v)
{
    int16_t pos = cpos[v];
    uint32_t evict = UINT32_MAX;
    uint32_t cap = ZMESHOPT_MODEL_CACHE;
    if (pos < 0 && *len == cap) {
        evict = cache[cap - 1u];
        cpos[evict] = -1;
        --*len;
        pos = -1;
    }
    if (pos >= 0) {
        uint32_t i;
        for (i = (uint32_t)pos; i > 0u; --i) {
            cache[i] = cache[i - 1u];
            cpos[cache[i]] = (int16_t)i;
        }
    } else {
        uint32_t n = *len;
        uint32_t i;
        for (i = n; i > 0u; --i) {
            cache[i] = cache[i - 1u];
            cpos[cache[i]] = (int16_t)i;
        }
        *len = n + 1u;
    }
    cache[0] = v;
    cpos[v] = 0;
    return evict;
}

static void consider(struct fan *f, uint32_t v, uint32_t *best, int32_t *best_s)
{
    uint32_t i;
    for (i = f->off[v]; i < f->off[v + 1u]; ++i) {
        uint32_t t = f->adj[i];
        int32_t s;
        if (f->emitted[t] != 0)
            continue;
        s = tri_score(f, t);
        f->score[t] = s;
        if (wins(s, t, *best_s, *best)) {
            *best = t;
            *best_s = s;
        }
    }
}

static uint32_t emit(struct fan *f, uint32_t t, uint32_t slot, uint32_t *out,
                     uint32_t *cache, uint32_t *clen)
{
    uint32_t base = t * 3u;
    uint32_t dst = slot * 3u;
    uint32_t corners[3];
    uint32_t ev[3];
    uint32_t nc;
    uint32_t ne = 0;
    uint32_t i;
    uint32_t best = UINT32_MAX;
    int32_t best_s = 0;
    out[dst] = f->idx[base];
    out[dst + 1u] = f->idx[base + 1u];
    out[dst + 2u] = f->idx[base + 2u];
    f->emitted[t] = 1;
    nc = unique3(f->idx + base, corners);
    for (i = 0; i < nc; ++i) {
        if (f->live[corners[i]] > 0u)
            f->live[corners[i]]--;
    }
    for (i = 0; i < 3u; ++i) {
        uint32_t e = cache_push(cache, clen, f->cpos, f->idx[base + i]);
        if (e != UINT32_MAX)
            ev[ne++] = e;
    }
    for (i = 0; i < *clen; ++i)
        consider(f, cache[i], &best, &best_s);
    for (i = 0; i < ne; ++i)
        consider(f, ev[i], &best, &best_s);
    return best;
}

static uint32_t pick_global(struct fan *f)
{
    uint32_t best = UINT32_MAX;
    int32_t best_s = 0;
    uint32_t t;
    for (t = 0; t < f->tris; ++t) {
        if (f->emitted[t] != 0)
            continue;
        if (wins(f->score[t], t, best_s, best)) {
            best = t;
            best_s = f->score[t];
        }
    }
    return best;
}

static int scratch_ptrs(const struct zmeshopt_reorder_scratch *s)
{
    if (s == 0)
        return ZMESHOPT_ERR_NULL;
    if (s->offset == 0 || s->adj == 0 || s->live == 0)
        return ZMESHOPT_ERR_NULL;
    if (s->score == 0 || s->emitted == 0 || s->cpos == 0)
        return ZMESHOPT_ERR_NULL;
    return ZMESHOPT_OK;
}

static int distinct_all(const void *const *p, const size_t *n, uint32_t count)
{
    uint32_t i;
    uint32_t j;
    for (i = 0; i < count; ++i) {
        for (j = i + 1u; j < count; ++j) {
            if (zmeshopt_overlap(p[i], n[i], p[j], n[j]))
                return ZMESHOPT_ERR_ALIAS;
        }
    }
    return ZMESHOPT_OK;
}

static int buffer_sizes(uint32_t verts, uint32_t index_count, size_t *n)
{
    uint32_t counts[8];
    size_t elems[8];
    uint32_t i;
    if (verts == UINT32_MAX)
        return ZMESHOPT_ERR_RANGE;
    counts[0] = verts + 1u;
    counts[1] = index_count;
    counts[2] = verts;
    counts[3] = index_count / 3u;
    counts[4] = index_count / 3u;
    counts[5] = verts;
    counts[6] = index_count;
    counts[7] = index_count;
    elems[0] = sizeof(uint32_t);
    elems[1] = sizeof(uint32_t);
    elems[2] = sizeof(uint32_t);
    elems[3] = sizeof(int32_t);
    elems[4] = 1u;
    elems[5] = sizeof(int16_t);
    elems[6] = sizeof(uint32_t);
    elems[7] = sizeof(uint32_t);
    for (i = 0; i < 8u; ++i) {
        if (zmeshopt_span(counts[i], elems[i], &n[i]) != ZMESHOPT_OK)
            return ZMESHOPT_ERR_RANGE;
    }
    return ZMESHOPT_OK;
}

static int prepare(const uint32_t *idx, uint32_t index_count, uint32_t verts,
                   struct zmeshopt_reorder_scratch *s, const uint32_t *out,
                   struct fan *f)
{
    size_t bytes[8];
    const void *p[8];
    uint32_t v;
    int st = zmeshopt_check_indices(idx, index_count, verts);
    if (st != ZMESHOPT_OK)
        return st;
    if (out == 0)
        return ZMESHOPT_ERR_NULL;
    st = scratch_ptrs(s);
    if (st != ZMESHOPT_OK)
        return st;
    st = buffer_sizes(verts, index_count, bytes);
    if (st != ZMESHOPT_OK)
        return st;
    p[0] = s->offset;
    p[1] = s->adj;
    p[2] = s->live;
    p[3] = s->score;
    p[4] = s->emitted;
    p[5] = s->cpos;
    p[6] = idx;
    p[7] = out;
    st = distinct_all(p, bytes, 8u);
    if (st != ZMESHOPT_OK)
        return st;
    f->idx = idx;
    f->off = s->offset;
    f->adj = s->adj;
    f->live = s->live;
    f->score = s->score;
    f->emitted = s->emitted;
    f->cpos = s->cpos;
    f->tris = index_count / 3u;
    build_adj(f, verts);
    memset(s->emitted, 0, f->tris);
    for (v = 0; v < verts; ++v)
        s->cpos[v] = -1;
    for (v = 0; v < f->tris; ++v)
        s->score[v] = tri_score(f, v);
    return ZMESHOPT_OK;
}

int zmeshopt_reorder(const uint32_t *indices, uint32_t index_count,
                     uint32_t vertex_count,
                     struct zmeshopt_reorder_scratch *scratch,
                     uint32_t *out_indices)
{
    struct fan f;
    uint32_t cache[ZMESHOPT_MODEL_CACHE];
    uint32_t clen = 0;
    uint32_t best = UINT32_MAX;
    uint32_t done = 0;
    uint32_t tris;
    int st;
    if (index_count == 0u)
        return zmeshopt_check_indices(indices, index_count, vertex_count);
    st = prepare(indices, index_count, vertex_count, scratch, out_indices, &f);
    if (st != ZMESHOPT_OK)
        return st;
    tris = f.tris;
    while (done < tris) {
        if (best >= tris || f.emitted[best] != 0)
            best = pick_global(&f);
        if (best >= tris)
            return ZMESHOPT_ERR_RANGE;
        best = emit(&f, best, done, out_indices, cache, &clen);
        ++done;
    }
    return ZMESHOPT_OK;
}
