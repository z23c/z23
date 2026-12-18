/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zmeshopt/zmeshopt.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    GX = 16,
    GY = 16,
    NX = GX + 1,
    NY = GY + 1,
    V = NX * NY,
    TR = GX * GY * 2,
    NI = TR * 3
};

static struct zmeshopt_vec3 pos[V], gathered[V];
static uint32_t seq[NI], scrambled[NI], ordered[NI];
static uint32_t sort_a[NI], sort_b[NI];
static uint32_t off[V + 1], adj[NI], live[V];
static uint32_t old_to_new[V], new_to_old[V];
static int32_t scores[TR];
static uint8_t emitted[TR];
static uint8_t seen[V];
static int16_t cpos[V];
static uint64_t digest = UINT64_C(14695981039346656037);

static void hash_u32(uint32_t w)
{
    unsigned s;
    for (s = 0; s < 32u; s += 8u)
        digest = (digest ^ (uint8_t)(w >> s)) * UINT64_C(1099511628211);
}

static void expect(int cond)
{
    assert(cond);
}

static int vec_eq(struct zmeshopt_vec3 a, struct zmeshopt_vec3 b)
{
    if (a.x != b.x)
        return 0;
    if (a.y != b.y)
        return 0;
    if (a.z != b.z)
        return 0;
    return 1;
}

static void build_grid(void)
{
    uint32_t x;
    uint32_t y;
    uint32_t w = 0;
    for (y = 0; y < NY; ++y) {
        for (x = 0; x < NX; ++x)
            pos[y * NX + x] = (struct zmeshopt_vec3){(float)x, (float)y, 0.f};
    }
    for (y = 0; y < GY; ++y) {
        for (x = 0; x < GX; ++x) {
            uint32_t i0 = y * NX + x;
            seq[w++] = i0;
            seq[w++] = i0 + 1u;
            seq[w++] = i0 + NX;
            seq[w++] = i0 + 1u;
            seq[w++] = i0 + NX + 1u;
            seq[w++] = i0 + NX;
        }
    }
    expect(w == NI);
}

static uint32_t lcg(uint32_t *s)
{
    *s = *s * 1664525u + 1013904223u;
    return *s;
}

static void scramble(uint32_t *idx, uint32_t tris, uint32_t seed)
{
    uint32_t i;
    for (i = tris; i > 1u; --i) {
        uint32_t j = lcg(&seed) % i;
        uint32_t a = (i - 1u) * 3u;
        uint32_t b = j * 3u;
        uint32_t t0 = idx[a];
        uint32_t t1 = idx[a + 1u];
        uint32_t t2 = idx[a + 2u];
        idx[a] = idx[b];
        idx[a + 1u] = idx[b + 1u];
        idx[a + 2u] = idx[b + 2u];
        idx[b] = t0;
        idx[b + 1u] = t1;
        idx[b + 2u] = t2;
    }
}

static int cmp_tri(const void *pa, const void *pb)
{
    const uint32_t *a = pa;
    const uint32_t *b = pb;
    int k;
    for (k = 0; k < 3; ++k) {
        if (a[k] < b[k])
            return -1;
        if (a[k] > b[k])
            return 1;
    }
    return 0;
}

static void check_ccw(const uint32_t *idx, uint32_t tris)
{
    uint32_t t;
    for (t = 0; t < tris; ++t) {
        uint32_t a = idx[t * 3u];
        uint32_t b = idx[t * 3u + 1u];
        uint32_t c = idx[t * 3u + 2u];
        float z = (pos[b].x - pos[a].x) * (pos[c].y - pos[a].y)
                - (pos[b].y - pos[a].y) * (pos[c].x - pos[a].x);
        expect(z > 0.f);
    }
}

static void require_drop(const uint32_t *src, const uint32_t *dst,
                         uint32_t cache, uint32_t policy, int strict)
{
    struct zmeshopt_cache_stats before;
    struct zmeshopt_cache_stats after;
    int st = zmeshopt_cache_analyze(src, NI, V, cache, policy, seen, &before);
    expect(st == ZMESHOPT_OK);
    st = zmeshopt_cache_analyze(dst, NI, V, cache, policy, seen, &after);
    expect(st == ZMESHOPT_OK);
    expect(before.unique_vertices == V);
    expect(after.misses < before.misses);
    if (strict)
        expect((uint64_t)after.misses * 100ull < (uint64_t)before.misses * 70ull);
    hash_u32(before.misses);
    hash_u32(after.misses);
    hash_u32(before.acmr_milli);
    hash_u32(after.acmr_milli);
    hash_u32(after.atvr_milli);
}

static void check_known(void)
{
    static const uint32_t idx[9] = {0, 1, 2, 2, 1, 3, 3, 1, 4};
    struct zmeshopt_cache_stats stt;
    uint8_t mark[5];
    int st = zmeshopt_cache_analyze(idx, 9, 5, 2, ZMESHOPT_CACHE_FIFO, mark, &stt);
    expect(st == ZMESHOPT_OK);
    expect(stt.misses == 6u);
    expect(stt.triangles == 3u);
    expect(stt.unique_vertices == 5u);
    expect(stt.acmr_milli == 2000u);
    expect(stt.atvr_milli == 1200u);
    st = zmeshopt_cache_analyze(idx, 9, 5, 2, ZMESHOPT_CACHE_LRU, mark, &stt);
    expect(st == ZMESHOPT_OK);
    expect(stt.misses == 5u);
    expect(stt.acmr_milli == 1666u);
    expect(stt.atvr_milli == 1000u);
    hash_u32(stt.misses);
}

static struct zmeshopt_reorder_scratch workspace(void)
{
    struct zmeshopt_reorder_scratch s;
    s.offset = off;
    s.adj = adj;
    s.live = live;
    s.score = scores;
    s.emitted = emitted;
    s.cpos = cpos;
    return s;
}

static void check_mono(const uint32_t *idx, uint32_t n, uint32_t unique)
{
    uint8_t got[V];
    uint32_t next = 0;
    uint32_t i;
    memset(got, 0, sizeof got);
    for (i = 0; i < n; ++i) {
        if (got[idx[i]] != 0)
            continue;
        expect(idx[i] == next);
        got[idx[i]] = 1;
        ++next;
    }
    expect(next == unique);
}

static void check_coords(const uint32_t *src, const uint32_t *dst)
{
    uint32_t i;
    for (i = 0; i < NI; ++i) {
        expect(vec_eq(pos[src[i]], gathered[dst[i]]));
        expect(new_to_old[dst[i]] == src[i]);
    }
}

static void check_grid(void)
{
    struct zmeshopt_vec3 snap[V];
    struct zmeshopt_reorder_scratch s;
    uint32_t unique = 0;
    uint32_t i;
    int st;
    build_grid();
    memcpy(snap, pos, sizeof pos);
    memcpy(scrambled, seq, sizeof seq);
    scramble(scrambled, TR, 1u);
    s = workspace();
    st = zmeshopt_reorder(scrambled, NI, V, &s, ordered);
    expect(st == ZMESHOPT_OK);
    expect(memcmp(pos, snap, sizeof pos) == 0);
    check_ccw(seq, TR);
    check_ccw(ordered, TR);
    memcpy(sort_a, seq, sizeof seq);
    memcpy(sort_b, ordered, sizeof ordered);
    qsort(sort_a, TR, 3u * sizeof(uint32_t), cmp_tri);
    qsort(sort_b, TR, 3u * sizeof(uint32_t), cmp_tri);
    expect(memcmp(sort_a, sort_b, sizeof sort_a) == 0);
    require_drop(scrambled, ordered, 16u, ZMESHOPT_CACHE_FIFO, 1);
    require_drop(scrambled, ordered, 32u, ZMESHOPT_CACHE_FIFO, 1);
    require_drop(scrambled, ordered, 16u, ZMESHOPT_CACHE_LRU, 0);
    require_drop(scrambled, ordered, 32u, ZMESHOPT_CACHE_LRU, 0);
    st = zmeshopt_fetch_remap(ordered, NI, V, old_to_new, new_to_old, V,
                             ordered, &unique);
    expect(st == ZMESHOPT_ERR_ALIAS);
    st = zmeshopt_fetch_remap(ordered, NI, V, old_to_new, new_to_old, V,
                             sort_a, &unique);
    expect(st == ZMESHOPT_OK);
    expect(unique == V);
    check_mono(sort_a, NI, unique);
    st = zmeshopt_gather_vec3(pos, V, new_to_old, unique, gathered);
    expect(st == ZMESHOPT_OK);
    check_coords(ordered, sort_a);
    for (i = 0; i < NI; ++i)
        hash_u32(ordered[i]);
    hash_u32(unique);
}

static void take(int st, int want)
{
    expect(st == want);
    hash_u32((uint32_t)st);
}

static void check_rejects(void)
{
    struct zmeshopt_cache_stats stt;
    struct zmeshopt_reorder_scratch s = workspace();
    uint32_t tri[3] = {0u, 1u, 2u};
    uint32_t bad[4] = {0u, 1u, 9u, 0u};
    uint32_t out[3] = {7u, 7u, 7u};
    uint32_t maps[3] = {7u, 7u, 7u};
    uint32_t slot[3] = {7u, 7u, 7u};
    uint32_t unique = 99u;
    uint8_t mark[4];
    stt.misses = 42u;
    take(zmeshopt_cache_analyze(0, 3u, 3u, 16u, ZMESHOPT_CACHE_FIFO, mark, &stt),
         ZMESHOPT_ERR_NULL);
    expect(stt.misses == 42u);
    take(zmeshopt_cache_analyze(bad, 4u, 3u, 16u, ZMESHOPT_CACHE_FIFO, mark, &stt),
         ZMESHOPT_ERR_COUNT);
    take(zmeshopt_cache_analyze(bad, 3u, 3u, 16u, ZMESHOPT_CACHE_FIFO, mark, &stt),
         ZMESHOPT_ERR_RANGE);
    expect(stt.misses == 42u);
    take(zmeshopt_cache_analyze(tri, 3u, 3u, 0u, ZMESHOPT_CACHE_FIFO, mark, &stt),
         ZMESHOPT_ERR_CACHE);
    take(zmeshopt_cache_analyze(tri, 3u, 3u, 65u, ZMESHOPT_CACHE_FIFO, mark, &stt),
         ZMESHOPT_ERR_CACHE);
    take(zmeshopt_cache_analyze(tri, 3u, 3u, 16u, 0u, mark, &stt),
         ZMESHOPT_ERR_CACHE);
    take(zmeshopt_cache_analyze(tri, 3u, 3u, 16u, ZMESHOPT_CACHE_FIFO,
                               (uint8_t *)tri, &stt),
         ZMESHOPT_ERR_ALIAS);
    take(zmeshopt_reorder(tri, 3u, 3u, 0, out), ZMESHOPT_ERR_NULL);
    expect(out[0] == 7u);
    take(zmeshopt_reorder(tri, 3u, 3u, &s, tri), ZMESHOPT_ERR_ALIAS);
    expect(tri[0] == 0u);
    take(zmeshopt_reorder(bad, 4u, 3u, &s, out), ZMESHOPT_ERR_COUNT);
    take(zmeshopt_fetch_remap(0, 3u, 3u, maps, slot, 3u, out, &unique),
         ZMESHOPT_ERR_NULL);
    expect(unique == 99u);
    take(zmeshopt_fetch_remap(tri, 3u, 3u, maps, slot, 1u, out, &unique),
         ZMESHOPT_ERR_CAPACITY);
    expect(out[0] == 7u);
    expect(unique == 99u);
    take(zmeshopt_fetch_remap(tri, 3u, 3u, maps, slot, 3u, tri, &unique),
         ZMESHOPT_ERR_ALIAS);
}

static void check_count_aliases(void)
{
    struct zmeshopt_vec3 p[3] = {{0}, {1, 0, 0}, {0, 1, 0}};
    uint32_t buf[4][4] = {{0, 1, 2}, {7}, {8}, {9}};
    uint32_t before[4][4];
    uint32_t *fetch[] = {buf[0] + 1, buf[1] + 2, buf[2] + 3, buf[3] + 1};
    uint32_t *weld[] = {buf[0] + 1, buf[1] + 2, (uint32_t *)(void *)&p[2], buf[3] + 3};
    memcpy(before, buf, sizeof buf);
    for (unsigned i = 0; i < 4; ++i) {
        expect(zmeshopt_fetch_remap(buf[0], 3, 3, buf[1], buf[2], 4, buf[3],
                                    fetch[i]) == ZMESHOPT_ERR_ALIAS);
        expect(zmeshopt_weld(p, 3, buf[0], 3, buf[1], buf[3], 4, weld[i]) ==
               ZMESHOPT_ERR_ALIAS);
        expect(memcmp(before, buf, sizeof buf) == 0);
        expect(p[2].x == 0.f);
    }
}

static void check_weld(void)
{
    struct zmeshopt_vec3 p[5] = {
        {0.f, 0.f, 0.f}, {1.f, 0.f, 0.f}, {0.f, 1.f, 0.f},
        {0.f, 0.f, 0.f}, {1.f, 0.f, 0.f}
    };
    uint32_t idx[12] = {0, 1, 2, 3, 4, 2, 0, 3, 1, 1, 1, 2};
    uint32_t remap[5] = {9, 9, 9, 9, 9};
    uint32_t out[12];
    uint32_t n = 99u;
    uint32_t hold[3] = {8, 8, 8};
    uint32_t hn = 5u;
    int st = zmeshopt_weld(p, 5u, idx, 12u, remap, out, 12u, &n);
    expect(st == ZMESHOPT_OK);
    expect(n == 6u);
    expect(memcmp(remap, (uint32_t[]){0, 1, 2, 0, 1}, sizeof remap) == 0);
    expect(memcmp(out, (uint32_t[]){0, 1, 2, 0, 1, 2}, 6 * sizeof *out) == 0);
    st = zmeshopt_weld(p, 5u, idx, 3u, remap, hold, 2u, &hn);
    expect(st == ZMESHOPT_ERR_CAPACITY);
    expect(hold[0] == 8u);
    expect(hn == 5u);
    take(zmeshopt_weld(0, 5u, idx, 3u, remap, out, 12u, &n), ZMESHOPT_ERR_NULL);
    take(zmeshopt_weld(p, 5u, idx, 4u, remap, out, 12u, &n), ZMESHOPT_ERR_COUNT);
    take(zmeshopt_weld(p, 5u, (uint32_t[3]){0u, 1u, 9u}, 3u, remap, out, 12u, &n),
         ZMESHOPT_ERR_RANGE);
    take(zmeshopt_weld(p, 5u, idx, 3u, remap, idx, 12u, &n), ZMESHOPT_ERR_ALIAS);
    hash_u32(n);
    hash_u32(remap[3]);
    hash_u32(out[0]);
}

int main(void)
{
    check_known();
    check_grid();
    check_rejects();
    check_count_aliases();
    check_weld();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
