// SPDX-License-Identifier: Apache-2.0
#include <zshadowvsm/zshadowvsm.h>
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const zvsm_vec sun = {0, 0, 1};

static double phase(const double row[4])
{
    double clip = 1.375 * row[0] - 2.687 * row[1] + 3.58 * row[2] + row[3];
    double t = (clip + 1) * 1024 - 0.5;
    return t - floor(t);
}

static void stable(void)
{
    zvsm_cascade c[5];
    double ref[5][2] = {};
    int32_t start = 0;
    for (int i = 0; i < 100; i++) {
        double t = i / 99.0;
        zvsm_vec eye = {17 * sin(6 * t), 13 * cos(3 * t), 31 * t - 15};
        assert(zvsm_clipmap(eye, (zvsm_vec){3, -7, 2}, 0.03125, 128, 16, 100, c, 5));
        if (!i)
            start = c[0].x;
        for (int j = 0; j < 5; j++) {
            assert(c[j].texel == ldexp(0.03125, j));
            for (int k = 0; k < 2; k++) {
                double p = phase(c[j].matrix[k]);
                if (!i)
                    ref[j][k] = p;
                assert(fabs(ref[j][k] - p) < 1e-6);
            }
        }
    }
    assert(start != c[0].x);
    assert(!zvsm_clipmap(sun, (zvsm_vec){}, 1, 1, 2, 1, c, 1));
    assert(!zvsm_clipmap((zvsm_vec){NAN, 0, 0}, sun, 1, 1, 2, 1, c, 1));
    assert(!zvsm_clipmap(sun, sun, INFINITY, 1, 2, 1, c, 1));
    assert(!zvsm_clipmap(sun, sun, 1, 1, 2, 1, c, 33));
}

static void populate(zvsm_table *t)
{
    for (int i = 0; i < 512; i++) {
        int l = i / 256, x = i % 16, y = i / 16 % 16;
        const zvsm_page *p = zvsm_request(t, l, x, y);
        assert(p && p->physical == (unsigned)i);
        assert(p->flags ==
               (ZVSM_RESIDENT | ZVSM_REQUESTED | ZVSM_DIRTY_STATIC | ZVSM_DIRTY_DYNAMIC));
        assert(zvsm_rendered(t, l, x, y));
        assert(zvsm_request(t, l, x, y) == p);
        assert(p->flags == (ZVSM_RESIDENT | ZVSM_REQUESTED));
        assert(zvsm_rendered(t, l, x, y));
    }
}

static void caching(void)
{
    zvsm_table t;
    zvsm_page pages[512];
    zvsm_origin o[2];
    assert(zvsm_init(&t, pages, 512, o, 2, 16, 512, sun));
    populate(&t);
    assert(zvsm_sun(&t, (zvsm_vec){0.001, 0, 1}, 0.01));
    assert(t.sun.x == 0);
    assert(zvsm_request(&t, 0, 2, 4));
    for (int x = 2; x <= 3; x++)
        assert(zvsm_invalidate(&t, 0, (zvsm_origin){x, 4}, (zvsm_origin){x + 1, 5},
                               ZVSM_DIRTY_DYNAMIC));
    assert(!zvsm_rendered(&t, 0, 2, 4));
    unsigned dirty = 0;
    for (int i = 0; i < 512; i++) {
        bool hit = i / 16 >= 4 && i / 16 <= 5 && i % 16 >= 2 && i % 16 <= 4;
        assert(pages[i].flags == (unsigned)(ZVSM_RESIDENT | (hit ? ZVSM_DIRTY_DYNAMIC : 0)));
        dirty += hit;
    }
    assert(dirty == 6 && 100 * dirty < 5 * t.used);
    assert(zvsm_scroll(&t, 0, -1, 0));
    assert(!zvsm_lookup(&t, 0, 15, 1));
    assert(!zvsm_lookup(&t, 0, -1, 1));
    assert(zvsm_lookup(&t, 0, 0, 1)->physical == 16);
    assert(zvsm_request(&t, 0, -1, 1)->physical == 31);
    assert(zvsm_invalidate(&t, 0, (zvsm_origin){15, 2}, (zvsm_origin){15, 2}, ZVSM_DIRTY_STATIC));
    assert(zvsm_scroll(&t, 0, 1, 0));
    assert(!zvsm_lookup(&t, 0, 15, 1));
    assert(zvsm_lookup(&t, 0, 15, 2)->flags == (ZVSM_RESIDENT | ZVSM_DIRTY_STATIC));
    assert(zvsm_sun(&t, (zvsm_vec){1, 0, 1}, 0.01));
    for (int i = 0; i < 512; i++)
        assert(pages[i].flags == 7);
}

static void limits(void)
{
    zvsm_table t;
    zvsm_page pages[9];
    zvsm_origin o;
    assert(!zvsm_init(&t, pages, 8, &o, 1, 3, 1, sun));
    assert(zvsm_init(&t, pages, 9, &o, 1, 3, 1, sun));
    assert(zvsm_request(&t, 0, 0, 0));
    assert(!zvsm_request(&t, 0, 2, 2));
    assert(!zvsm_scroll(&t, 0, INT32_MAX, 0));
    assert(!zvsm_sun(&t, (zvsm_vec){0, INFINITY, 0}, 0));
    assert(zvsm_lookup(&t, 0, 0, 0));
    assert(zvsm_scroll(&t, 0, 4, 5));
    assert(zvsm_request(&t, 0, 4, 5)->physical == 0);
    assert(t.used == 1);
}

static void contact(void)
{
    double depth[] = {2, 2, 2, 8, 8};
    zvsm_query q = {.depth = depth,
                    .count = 5,
                    .width = 5,
                    .height = 1,
                    .x = 2,
                    .search_radius = 2,
                    .receiver = 2.00001,
                    .light_size = 2,
                    .texel = 1,
                    .normal = {0, 0, 1}};
    zvsm_result r;
    assert(zvsm_pcss(&q, &r));
    assert(r.penumbra < 0.00002 && r.visibility < 0.00001);
    q.receiver = 4;
    assert(zvsm_pcss(&q, &r) && fabs(r.visibility - 1.0 / 3) < 1e-10);
    q.receiver = 6;
    assert(zvsm_pcss(&q, &r));
    assert(r.blockers == 3 && fabs(r.penumbra - 4) < 1e-5 && r.visibility == 0.4);
    const uint8_t expected[32] = {0xc2, 0x7b, 0xd3, 0x2b, 0x33, 0x0e, 0x82, 0x03, 0xb6, 0xce, 0x3e,
                                  0x6f, 0x6d, 0x9f, 0x5d, 0xe1, 0xc8, 0x33, 0xa1, 0xb8, 0x25, 0x71,
                                  0xab, 0x0d, 0x73, 0x03, 0xee, 0x7d, 0x20, 0xbc, 0xa0, 0xe9};
    uint8_t digest[32];
    assert(zvsm_digest(&r, digest) && !memcmp(digest, expected, 32));
    q.normal = (zvsm_vec){3, 0, 4};
    q.slope_scale = 2;
    q.constant_bias = 0.25;
    q.receiver = 3;
    assert(zvsm_pcss(&q, &r) && r.bias == 1.75 && r.visibility == 1);
    q.count = 4;
    assert(!zvsm_pcss(&q, &r));
    q.count = 5;
    depth[0] = NAN;
    assert(!zvsm_pcss(&q, &r));
    q.receiver = INFINITY;
    assert(!zvsm_pcss(&q, &r));
}

static void directional(void)
{
    double depth[] = {2, 2, 2, 8, 8};
    zvsm_query q = {.depth = depth,
                    .count = 5,
                    .width = 5,
                    .height = 1,
                    .x = 2,
                    .search_radius = 2,
                    .receiver = 6,
                    .light_size = 0.5,
                    .texel = 1,
                    .normal = {0, 0, 1}};
    zvsm_result sun_near, sun_far, spot_near, spot_far;
    assert(zvsm_pcss_directional(&q, 0.5, &sun_near));
    assert(zvsm_pcss(&q, &spot_near));
    q.receiver += 100;
    for (int i = 0; i < 5; i++)
        depth[i] += 100;
    assert(zvsm_pcss_directional(&q, 0.5, &sun_far));
    assert(zvsm_pcss(&q, &spot_far));
    assert(sun_near.blockers == 3 && sun_near.penumbra == 2);
    assert(sun_far.blocker == sun_near.blocker + 100);
    assert(sun_far.penumbra == sun_near.penumbra);
    assert(sun_far.visibility == sun_near.visibility);
    assert(spot_far.penumbra != spot_near.penumbra);
    sun_far = sun_near;
    assert(!zvsm_pcss_directional(&q, -1, &sun_far));
    assert(!zvsm_pcss_directional(&q, NAN, &sun_far));
    assert(!zvsm_pcss_directional(&q, INFINITY, &sun_far));
    assert(!zvsm_pcss_directional(NULL, 0.5, &sun_far));
    assert(!zvsm_pcss(NULL, &sun_far));
    assert(sun_far.penumbra == sun_near.penumbra);
    for (int i = 0; i < 5; i++)
        depth[i] = i < 3 ? 5e-324 : 200;
    assert(!zvsm_pcss(&q, &spot_far));
}

int main(void)
{
    stable();
    caching();
    limits();
    contact();
    directional();
    puts("zshadowvsm qualification passed");
    return 0;
}
