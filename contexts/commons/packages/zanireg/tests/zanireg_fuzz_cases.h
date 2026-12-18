/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Random operation sequences against the invariants a registry must keep:
 * every record reachable exactly once in slot order, every reference live,
 * dependency enumeration consistent, and a canonical round trip after every
 * step. Included by test_zanireg.c after the other case headers. */
#ifndef ZANIREG_FUZZ_CASES_H
#define ZANIREG_FUZZ_CASES_H

static uint32_t zanir_seed = 0x9E3779B9u;

static uint32_t zanir_random(void)
{
    zanir_seed = zanir_seed * 1664525u + 1013904223u;
    return zanir_seed ^ zanir_seed >> 13;
}

static size_t count_in(const zanireg_handle *list, size_t n, zanireg_handle handle)
{
    size_t hits = 0;
    for (size_t i = 0; i < n; ++i)
        hits += list[i] == handle;
    return hits;
}

/* Depths follow the parent links and the reported depth is the largest. */
static void check_skeleton(const struct zanireg *reg, zanireg_handle handle)
{
    struct zanireg_skeleton s;
    uint32_t parents[BONES], depths[BONES], deepest = 0;
    ok(zanireg_skeleton_get(reg, handle, &s));
    ok(zanireg_skeleton_bones(reg, handle, parents, depths, BONES));
    for (uint32_t b = 0; b < s.bones; ++b) {
        is(depths[b] < s.bones);
        if (parents[b] == P)
            eq(depths[b], 0);
        else
            eq(depths[b], depths[parents[b]] + 1);
        if (depths[b] > deepest)
            deepest = depths[b];
    }
    eq(s.depth, deepest);
}

/* Every link is live, sorted by slot and none beyond the counts. */
static void check_clip(const struct zanireg *reg, zanireg_handle handle)
{
    struct zanireg_clip c;
    ok(zanireg_clip_get(reg, handle, &c));
    yes(zanireg_valid(reg, c.skeleton));
    for (uint32_t i = 0; i < c.morph_count; ++i) {
        yes(zanireg_valid(reg, c.morph[i]));
        if (i)
            is(zanireg_handle_index(c.morph[i]) > zanireg_handle_index(c.morph[i - 1]));
    }
    for (uint32_t i = 0; i < c.material_count; ++i) {
        yes(zanireg_valid(reg, c.material[i]));
        if (i)
            is(zanireg_handle_index(c.material[i]) > zanireg_handle_index(c.material[i - 1]));
    }
    for (uint32_t i = c.morph_count; i < ZANIREG_CLIP_MORPH_MAX; ++i)
        eq(c.morph[i], ZANIREG_HANDLE_NONE);
    for (uint32_t i = c.material_count; i < ZANIREG_CLIP_MATERIAL_MAX; ++i)
        eq(c.material[i], ZANIREG_HANDLE_NONE);
}

/* A clip's dependencies name it back. A non-clip's dependents are the clips
 * whose dependencies contain it plus, for a skeleton, exactly its own
 * dependencies: the sets and slots resting on it. */
static void check_naming(const struct zanireg *reg, zanireg_handle handle)
{
    zanireg_handle deps[16], refs[16], back[16];
    size_t n = 0, k = 0, back_n = 0, resting = 0;
    ok(zanireg_deps(reg, handle, deps, 16, &n));
    ok(zanireg_dependents(reg, handle, refs, 16, &k));
    if (zanireg_handle_kind(handle) == ZANIREG_KIND_CLIP) {
        eq(k, 0);
        for (size_t i = 0; i < n; ++i) {
            ok(zanireg_dependents(reg, deps[i], back, 16, &back_n));
            eq(count_in(back, back_n, handle), 1);
        }
        return;
    }
    for (size_t i = 0; i < k; ++i) {
        if (zanireg_handle_kind(refs[i]) != ZANIREG_KIND_CLIP) {
            resting++;
            continue;
        }
        ok(zanireg_deps(reg, refs[i], back, 16, &back_n));
        eq(count_in(back, back_n, handle), 1);
    }
    if (zanireg_handle_kind(handle) != ZANIREG_KIND_SKELETON) {
        eq(resting, 0);
        eq(n, 1);
        eq(zanireg_handle_kind(deps[0]), ZANIREG_KIND_SKELETON);
        ok(zanireg_dependents(reg, deps[0], back, 16, &back_n));
        eq(count_in(back, back_n, handle), 1);
        return;
    }
    eq(resting, n);
    for (size_t i = 0; i < n; ++i)
        eq(count_in(refs, k, deps[i]), 1);
}

static void check_invariants(const struct zanireg *reg)
{
    struct zanireg_morph m;
    struct zanireg_material p;
    for (enum zanireg_kind kind = ZANIREG_KIND_SKELETON; kind <= ZANIREG_KIND_CLIP; ++kind) {
        uint32_t seen = 0, previous = 0;
        zanireg_handle it = zanireg_first(reg, kind);
        for (; it != ZANIREG_HANDLE_NONE; it = zanireg_next(reg, it)) {
            yes(zanireg_valid(reg, it));
            if (seen)
                is(zanireg_handle_index(it) > previous);
            previous = zanireg_handle_index(it);
            seen++;
            if (kind == ZANIREG_KIND_SKELETON)
                check_skeleton(reg, it);
            if (kind == ZANIREG_KIND_CLIP)
                check_clip(reg, it);
            if (kind == ZANIREG_KIND_MORPH) {
                ok(zanireg_morph_get(reg, it, &m));
                yes(zanireg_valid(reg, m.skeleton));
            }
            if (kind == ZANIREG_KIND_MATERIAL) {
                ok(zanireg_material_get(reg, it, &p));
                yes(zanireg_valid(reg, p.skeleton));
            }
            check_naming(reg, it);
        }
        eq(seen, zanireg_count(reg, kind));
        is(seen <= zanireg_capacity(reg, kind));
    }
}

static void round_trip(const struct zanireg *reg, struct zanireg_limits l)
{
    struct zanireg copy;
    uint8_t sum[ZANIREG_CHECKSUM_BYTES], again[ZANIREG_CHECKSUM_BYTES];
    size_t len = 0, n = 0;
    ok(zanireg_encode(reg, image, sizeof image, &len));
    ok(zanireg_digest(reg, sum));
    same_bytes(sum, image + 72, ZANIREG_CHECKSUM_BYTES);
    open_registry(&copy, store_c, l);
    ok(zanireg_decode(&copy, image, len));
    expect_same(reg, &copy);
    ok(zanireg_encode(&copy, spare, sizeof spare, &n));
    eq(n, len);
    same_bytes(spare, image, len);
    ok(zanireg_digest(&copy, again));
    same_bytes(sum, again, ZANIREG_CHECKSUM_BYTES);
}

static void test_fuzz(void)
{
    static const uint32_t base[] = { P, 0, 1, 2, 0, 3 };
    struct zanireg_limits l = limits(3, 8, 4, 4, 5);
    struct zanireg reg;
    struct zanireg_skeleton s = { .bind_pose = sha("bind-fuzz") };
    struct zanireg_morph m = { .name = 1, .targets = 1, .content = fnv("morph-fuzz") };
    struct zanireg_material p = { .name = 2, .layer = 1, .content = sha("material-fuzz") };
    struct zanireg_clip c = { .frames = 2, .fps_milli = 1000, .content = fnv("clip-fuzz") };
    zanireg_handle h[64] = { 0 };
    open_registry(&reg, store_a, l);
    for (unsigned trial = 0; trial < 3000; ++trial) {
        zanireg_handle handle = h[zanir_random() % 64];
        uint32_t parents[6];
        memcpy(parents, base, sizeof base);
        parents[zanir_random() % 6] = zanir_random() % 9 == 0 ? P : zanir_random() % 6;
        s.bones = 1 + zanir_random() % 6;
        /* every call may legitimately fail; nothing is assumed about the status */
        (void)zanireg_skeleton_add(&reg, &s, parents, &h[zanir_random() % 64]);
        m.skeleton = handle;
        (void)zanireg_morph_add(&reg, &m, &h[zanir_random() % 64]);
        p.skeleton = handle;
        (void)zanireg_material_add(&reg, &p, &h[zanir_random() % 64]);
        c.skeleton = h[zanir_random() % 64];
        c.morph_count = zanir_random() % 6;
        c.material_count = zanir_random() % 6;
        for (unsigned i = 0; i < ZANIREG_CLIP_MORPH_MAX; ++i) {
            c.morph[i] = h[zanir_random() % 64];
            c.material[i] = h[zanir_random() % 64];
        }
        (void)zanireg_clip_add(&reg, &c, &h[zanir_random() % 64]);
        (void)zanireg_remove(&reg, handle);
        if (zanir_random() % 37 == 0)
            ok(zanireg_clear(&reg));
        check_invariants(&reg);
        round_trip(&reg, l);
    }
    mix(zanir_seed);
}

#endif
