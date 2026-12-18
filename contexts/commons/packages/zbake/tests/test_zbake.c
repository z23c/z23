/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Qualification: hash known answers, plan identity, fail-closed admission,
 * order-independent merge and conservative invalidation.
 */
#include "../src/zbk_internal.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c)                                                             \
    do {                                                                     \
        if (!(c)) {                                                          \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);     \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

enum { W = 8, H = 8, TILE = 4, PROBES = 6, UNITS = 24, ELEMS = 4 * 4 * 16 + 24,
       TARGETS = W * H + PROBES };

static struct zbk_unit g_units[UNITS];

struct bench {
    struct zbk_bake bake;
    float rgb[ELEMS * 3];
    uint32_t counts[ELEMS];
    uint8_t admitted[UNITS];
    float out_rgb[TARGETS * 3];
    uint32_t out_counts[TARGETS];
};

struct payload {
    struct zbk_result r;
    float rgb[16 * 3];
    uint32_t counts[16];
};

static struct zbk_job base_job(void)
{
    struct zbk_job j = {.integrator_ver = 3, .atlas_w = W, .atlas_h = H,
                        .tile_size = TILE, .probe_count = PROBES,
                        .probes_per_unit = 3, .total_samples = 16,
                        .spp_per_chunk = 4};
    for (int i = 0; i < ZBK_HASH_LEN; ++i) {
        j.world_root[i] = (uint8_t)i;
        j.light_cfg_hash[i] = (uint8_t)(200 - i);
    }
    return j;
}

/* 4 tiles x 4 chunks + 2 probe ranges x 4 chunks = 24 units. */
static void plan_bench(struct bench *b)
{
    const struct zbk_job j = base_job();
    size_t n = 0, elements = 0;
    CHECK(zbk_plan(&j, g_units, UNITS, &n, &elements) == ZBK_OK);
    CHECK(n == UNITS && elements == 4 * 4 * 16 + 4 * 6);
    memset(b, 0, sizeof *b);
    const struct zbk_storage st = {b->rgb,      ELEMS * 3, b->counts, ELEMS,
                                   b->admitted, UNITS};
    CHECK(zbk_bake_init(&b->bake, &j, g_units, n, &st) == ZBK_OK);
}

/* The chunk sums are a float rounding midpoint (1 and 2^-24) plus two terms
 * too small to move a double near 1. Added in unit order the small terms are
 * lost and the mean stays on the tie; added first they survive and the float
 * result rounds up. So any arrival-order dependence changes output bits. */
static void make_payload(struct payload *p, size_t unit)
{
    static const float magnitude[4] = {1.0f, 0x1p-24f, 0x1p-53f, 0x1p-53f};
    const struct zbk_job j = base_job();
    const struct zbk_unit *u = &g_units[unit];
    memset(p, 0, sizeof *p);
    memcpy(p->r.world_root, j.world_root, ZBK_HASH_LEN);
    memcpy(p->r.light_cfg_hash, j.light_cfg_hash, ZBK_HASH_LEN);
    memcpy(p->r.unit_id, u->unit_id, ZBK_HASH_LEN);
    p->r.integrator_ver = j.integrator_ver;
    p->r.sample_start = u->sample_start;
    p->r.sample_count = u->sample_count;
    p->r.elements = u->elements;
    p->r.rgb_sum = p->rgb;
    p->r.sample_counts = p->counts;
    for (uint32_t e = 0; e < u->elements; ++e) {
        p->counts[e] = u->sample_count;
        for (int c = 0; c < 3; ++c)
            p->rgb[e * 3 + c] =
                magnitude[u->sample_start / 4] * (float)(1 + e + (uint32_t)c);
    }
}

static enum zbk_status resolve(struct bench *b)
{
    const struct zbk_output out = {b->out_rgb, TARGETS * 3, b->out_counts,
                                   TARGETS};
    return zbk_resolve(&b->bake, &out);
}

static void digest_of(struct bench *b, uint8_t d[ZBK_HASH_LEN])
{
    const struct zbk_output out = {b->out_rgb, TARGETS * 3, b->out_counts,
                                   TARGETS};
    CHECK(resolve(b) == ZBK_OK);
    CHECK(zbk_digest(&b->bake, &out, d) == ZBK_OK);
}

#include "zbk_test_plan.h"

static void test_init_rejects(void)
{
    static struct bench b;
    plan_bench(&b);
    const struct zbk_job j = base_job();
    struct zbk_storage st = {b.rgb, ELEMS * 3, b.counts, ELEMS, b.admitted,
                             UNITS};
    struct zbk_unit forged[UNITS];
    memcpy(forged, g_units, sizeof forged);
    forged[2].tile_x = 1000; /* would index outside the atlas */
    CHECK(zbk_bake_init(&b.bake, &j, forged, UNITS, &st) == ZBK_ERR_ARG);
    CHECK(zbk_bake_init(&b.bake, &j, g_units, UNITS - 1, &st) == ZBK_ERR_ARG);
    st.rgb_cap -= 1;
    CHECK(zbk_bake_init(&b.bake, &j, g_units, UNITS, &st) == ZBK_ERR_CAPACITY);
    st.rgb_cap += 1;
    st.counts = (uint32_t *)(void *)b.rgb;
    CHECK(zbk_bake_init(&b.bake, &j, g_units, UNITS, &st) == ZBK_ERR_ALIAS);
}

/* A refused result must leave every byte of the bake state as it was. */
static void expect_refused(struct bench *b, const struct zbk_result *r,
                           enum zbk_status want)
{
    static struct bench before;
    memcpy(&before, b, sizeof before);
    CHECK(zbk_admit(&b->bake, r) == want);
    CHECK(memcmp(&before, b, sizeof before) == 0);
}

static void test_contract_rejects(struct bench *b)
{
    struct payload p;
    make_payload(&p, 1);
    p.r.world_root[5] ^= 1;
    expect_refused(b, &p.r, ZBK_ERR_MISMATCH);
    make_payload(&p, 1);
    p.r.light_cfg_hash[5] ^= 1;
    expect_refused(b, &p.r, ZBK_ERR_MISMATCH);
    make_payload(&p, 1);
    p.r.integrator_ver += 1;
    expect_refused(b, &p.r, ZBK_ERR_MISMATCH);
    make_payload(&p, 1);
    p.r.unit_id[0] ^= 1;
    expect_refused(b, &p.r, ZBK_ERR_UNKNOWN);
    make_payload(&p, 1);
    p.r.sample_start += 4;
    expect_refused(b, &p.r, ZBK_ERR_RANGE);
    make_payload(&p, 1);
    p.r.sample_count -= 1;
    expect_refused(b, &p.r, ZBK_ERR_RANGE);
    make_payload(&p, 1);
    p.r.elements -= 1;
    expect_refused(b, &p.r, ZBK_ERR_RANGE);
}

static void test_value_rejects(struct bench *b)
{
    const float bad[] = {NAN, INFINITY, -INFINITY, -1.0f};
    struct payload p;
    for (int i = 0; i < 4; ++i) {
        make_payload(&p, 1);
        p.rgb[47] = bad[i]; /* last channel: the whole payload is checked */
        expect_refused(b, &p.r, ZBK_ERR_VALUE);
    }
    make_payload(&p, 1);
    p.counts[15] = 5;
    expect_refused(b, &p.r, ZBK_ERR_VALUE);
    make_payload(&p, 1);
    p.counts[15] = 0; /* radiance without samples */
    expect_refused(b, &p.r, ZBK_ERR_VALUE);
    make_payload(&p, 1);
    p.r.rgb_sum = b->rgb;
    expect_refused(b, &p.r, ZBK_ERR_ALIAS);
    make_payload(&p, 1);
    p.r.sample_counts = b->counts + 16;
    expect_refused(b, &p.r, ZBK_ERR_ALIAS);
}

static void test_admission(void)
{
    static struct bench b;
    struct payload p;
    uint8_t before[ZBK_HASH_LEN], after[ZBK_HASH_LEN];
    plan_bench(&b);
    make_payload(&p, 0);
    CHECK(zbk_admit(&b.bake, &p.r) == ZBK_OK);
    digest_of(&b, before);
    test_contract_rejects(&b);
    test_value_rejects(&b);
    make_payload(&p, 0);
    expect_refused(&b, &p.r, ZBK_ERR_DUPLICATE);
    p.rgb[0] = 5.0f; /* a different payload for an admitted unit */
    expect_refused(&b, &p.r, ZBK_ERR_DUPLICATE);
    digest_of(&b, after);
    CHECK(memcmp(before, after, ZBK_HASH_LEN) == 0);
    CHECK(b.bake.admitted_count == 1);
}

static void run_order(struct bench *b, size_t step, size_t start,
                      uint8_t d[ZBK_HASH_LEN])
{
    struct payload p;
    plan_bench(b);
    for (size_t i = 0; i < UNITS; ++i) {
        make_payload(&p, (start + i * step) % UNITS);
        CHECK(zbk_admit(&b->bake, &p.r) == ZBK_OK);
    }
    CHECK(b->bake.admitted_count == UNITS);
    digest_of(b, d);
}

static void check_values(const struct bench *b)
{
    for (int t = 0; t < TARGETS; ++t)
        CHECK(b->out_counts[t] == 16);
    /* element 0 of tile (0,0), tile (1,1) and probe 0 has factor 1 */
    CHECK(b->out_rgb[0] == 0x1p-4f);
    CHECK(b->out_rgb[(4 * W + 4) * 3] == 0x1p-4f);
    CHECK(b->out_rgb[(W * H) * 3] == 0x1p-4f);
    /* texel (5,6) is element 9 of tile (1,1): factor 10 */
    CHECK(fabsf(b->out_rgb[(6 * W + 5) * 3] - 0.625f) < 1e-6f);
}

static void test_order(void)
{
    static struct bench a, r, s;
    uint8_t da[ZBK_HASH_LEN], dr[ZBK_HASH_LEN], ds[ZBK_HASH_LEN];
    run_order(&a, 1, 0, da);         /* forward */
    run_order(&r, UNITS - 1, UNITS - 1, dr); /* reverse */
    run_order(&s, 7, 5, ds);         /* scrambled */
    CHECK(memcmp(a.out_rgb, r.out_rgb, sizeof a.out_rgb) == 0);
    CHECK(memcmp(a.out_rgb, s.out_rgb, sizeof a.out_rgb) == 0);
    CHECK(memcmp(da, dr, ZBK_HASH_LEN) == 0);
    CHECK(memcmp(da, ds, ZBK_HASH_LEN) == 0);
    check_values(&a);
}

static void test_partial_and_output(void)
{
    static struct bench b;
    struct payload p;
    plan_bench(&b);
    make_payload(&p, 1);
    CHECK(zbk_admit(&b.bake, &p.r) == ZBK_OK);
    CHECK(resolve(&b) == ZBK_OK);
    CHECK(b.out_counts[0] == 4 && b.out_counts[TARGETS - 1] == 0);
    CHECK(b.out_rgb[0] == 0x1p-26f);
    struct zbk_output out = {b.out_rgb, TARGETS * 3, b.out_counts, TARGETS - 1};
    CHECK(zbk_resolve(&b.bake, &out) == ZBK_ERR_CAPACITY);
    out.count_cap = TARGETS;
    out.rgb = b.rgb;
    CHECK(zbk_resolve(&b.bake, &out) == ZBK_ERR_ALIAS);
}

#include "zbk_test_inval.h"

static void test_atlas(void)
{
    static uint8_t data[2728], pixels[16*16*4];
    struct zbk_atlas a = {data, sizeof data, 16, 2};
    CHECK(zbk_atlas_bytes(16, 2) == sizeof data);
    CHECK(!zbk_atlas_bytes(17, 2) && !zbk_atlas_bytes(128, 193));
    CHECK(zbk_pack(a, 1, pixels, sizeof pixels) == ZBK_OK);
    for (int i = 0; i < 256; ++i) {
        pixels[4*i] = (uint8_t)i;
        pixels[4*i+1] = 255;
        pixels[4*i+2] = 128;
        pixels[4*i+3] = 129;
    }
    CHECK(zbk_pack(a, 2, pixels, sizeof pixels) == ZBK_OK);
    CHECK(zbk_pack(a, 3, pixels, sizeof pixels) == ZBK_ERR_ARG);
    CHECK(!memcmp(data + sizeof pixels, pixels, sizeof pixels));
    double span[] = {0, 0, 16, 16, 1};
    double m[] = {0, 0, 3, 1, 0, 2, 0, 2, -2, 0, 0, 3};
    struct zbk_area b;
    struct zbk_contact c;
    CHECK(zbk_place(2, span, m, &b) == ZBK_OK);
    CHECK(b.x == 25 && b.y == 4 && b.z == -13);
    CHECK(b.rx == 16 && b.rz == 24);
    for (int i = 0; i < 256; ++i) {
        double x = 1 + 3*(i/16 + .5), z = 3 - 2*(i%16 + .5);
        CHECK(zbk_sample(a, b, x, z, 0, &c) == ZBK_OK);
        CHECK(c.pencil == i/255.0 && c.halo == 1);
        CHECK(c.mx == 0 && c.mz > 0);
    }
    CHECK(zbk_sample(a, b, b.x, b.z, 0, &c) == ZBK_OK && c.pencil == .5);
    CHECK(zbk_sample(a, b, 4, 1, 1, &c) == ZBK_OK && c.pencil == 9.0/255);
    CHECK(zbk_sample(a, b, b.x, b.z, 4, &c) == ZBK_OK && c.pencil == 128.0/255);
    CHECK(zbk_sample(a, b, b.x, b.z, 5, &c) == ZBK_ERR_ARG);
    CHECK(zbk_sample(a, b, 50, 0, 0, &c) == ZBK_OK && c.halo == 0);
    b.layer = 1;
    CHECK(zbk_sample(a, b, b.x, b.z, 4, &c) == ZBK_OK && c.pencil == 0);
    m[2] = 0;
    CHECK(zbk_place(2, span, m, &b) == ZBK_ERR_ARG);
}

static void test_composition(void)
{
    struct zbk_contact prop = {.5, 1, .2, 0};
    struct zbk_area area = {.sine = 1};
    double v = zbk_visibility(prop, area, 0, -1);
    CHECK(v > zbk_visibility(prop, area, 0, 1) && v < 1);
    CHECK(zbk_visibility((struct zbk_contact){0}, area, 0, 1) == 1);
    double lit = zbk_compose(v, .8, .1, .2, 0);
    CHECK(lit > .3 && lit < zbk_compose(1, .8, .1, .2, 0));
    CHECK(zbk_compose(v, .8, .1, .2, .5) == lit/2);
    CHECK(zbk_compose(v, .8, .1, .2, 1) == 0);
    CHECK(zbk_compose(1, 2, 2, 2, -1) == 1);
}
int main(void)
{
    static struct bench b;
    uint8_t d[ZBK_HASH_LEN];
    test_atlas();
    test_composition();
    test_sha3();
    test_identity();
    test_ragged_plan();
    test_plan_rejects();
    test_huge_tile_guard();
    test_init_rejects();
    test_admission();
    test_order();
    test_partial_and_output();
    test_inval_local();
    test_inval_full();
    test_inval_rejects();
    run_order(&b, 1, 0, d);
    printf("zbake: all tests passed digest=");
    for (int i = 0; i < ZBK_HASH_LEN; ++i)
        printf("%02x", d[i]);
    printf("\n");
    return 0;
}
