/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdebris/zdebris.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
static uint64_t dig = UINT64_C(14695981039346656037);
static void mix(uint32_t v)
{
    int i;
    for (i = 0; i < 4; i++) {
        dig ^= (uint8_t)v;
        dig *= UINT64_C(1099511628211);
        v >>= 8;
    }
}
static void mixf(float f)
{
    uint32_t u;
    memcpy(&u, &f, sizeof u);
    mix(u);
}
static double dot2(double x, double y)
{
    volatile double xx = x * x;
    volatile double yy = y * y;
    volatile double s = xx + yy;
    return s;
}
static double dot3(double x, double y, double z)
{
    volatile double xx = x * x;
    volatile double yy = y * y;
    volatile double zz = z * z;
    volatile double s = xx + yy + zz;
    return s;
}
static double proj(double x, double y, double z, struct zdb_v3 a)
{
    volatile double xx = x * (double)a.x;
    volatile double yy = y * (double)a.y;
    volatile double zz = z * (double)a.z;
    volatile double s = xx + yy;
    volatile double t = s + zz;
    return t;
}
static float nan_f(void)
{
    uint32_t u = 0x7fc00000u;
    float f;
    memcpy(&f, &u, sizeof f);
    return f;
}
static void test_prng(void)
{
    struct zdb_pcg32 rng;
    uint64_t s0 = 0;
    uint64_t s1 = 0;
    uint32_t expect[6] = {0xa15c02b7u, 0x7b47f409u, 0xba1d3330u, 0x83d2f293u,
                          0xbfa4784bu, 0xcbed606eu};
    uint64_t a, b, c;
    int i;
    assert(zdb_splitmix64(NULL) == 0);
    assert(zdb_pcg32_next(NULL) == 0);
    zdb_pcg32_seed(NULL, 1, 2);
    a = zdb_splitmix64(&s0);
    b = zdb_splitmix64(&s0);
    c = zdb_splitmix64(&s1);
    assert(a == c);
    assert(a != b);
    mix((uint32_t)a);
    mix((uint32_t)(a >> 32));
    zdb_pcg32_seed(&rng, 42u, 54u);
    for (i = 0; i < 6; i++) {
        uint32_t w = zdb_pcg32_next(&rng);
        assert(w == expect[i]);
        mix(w);
    }
}
static void bind2(struct zdb_grid2 *g, uint32_t *head, uint32_t *next,
                  uint32_t cells, uint32_t cap)
{
    g->head = head;
    g->next = next;
    g->cells = cells;
    g->slot_cap = cap;
}
static void bind3(struct zdb_grid3 *g, uint32_t *head, uint32_t *next,
                  uint32_t cells, uint32_t cap)
{
    g->head = head;
    g->next = next;
    g->cells = cells;
    g->slot_cap = cap;
}
static void sep2(const struct zdb_v2 *p, uint32_t n, float r)
{
    double rr = (double)r * (double)r;
    uint32_t i, j;
    for (i = 0; i < n; i++) {
        for (j = i + 1; j < n; j++) {
            double dx = (double)p[i].x - (double)p[j].x;
            double dy = (double)p[i].y - (double)p[j].y;
            assert(dot2(dx, dy) >= rr);
        }
    }
}
static void sep3(const struct zdb_v3 *p, uint32_t n, float r)
{
    double rr = (double)r * (double)r;
    uint32_t i, j;
    for (i = 0; i < n; i++) {
        for (j = i + 1; j < n; j++) {
            double dx = (double)p[i].x - (double)p[j].x;
            double dy = (double)p[i].y - (double)p[j].y;
            double dz = (double)p[i].z - (double)p[j].z;
            assert(dot3(dx, dy, dz) >= rr);
        }
    }
}
static void fill2(struct zdb_poisson2 *c, uint64_t seed, float r)
{
    c->seed = seed;
    c->box.x0 = 0.f;
    c->box.y0 = 0.f;
    c->box.x1 = 6.f;
    c->box.y1 = 6.f;
    c->radius = r;
    c->tries = 16;
}
static void test_poisson(void)
{
    struct zdb_poisson2 c2;
    struct zdb_poisson3 c3 = {3, {0.f, 0.f, 0.f, 3.f, 3.f, 3.f}, 0.55f, 16};
    struct zdb_v2 a[40], b[40];
    struct zdb_v3 p3[24];
    uint32_t active[40], head[128], next[40], n1 = 0, n2 = 0, n3 = 0;
    struct zdb_grid2 g2;
    struct zdb_grid3 g3;
    uint32_t i;
    bind2(&g2, head, next, 128, 40);
    fill2(&c2, 7, 0.45f);
    assert(zdb_poisson_disk2(&c2, a, 40, active, &g2, &n1));
    assert(n1 >= 12);
    sep2(a, n1, c2.radius);
    assert(zdb_poisson_disk2(&c2, b, 40, active, &g2, &n2));
    assert(n1 == n2);
    assert(memcmp(a, b, n1 * sizeof a[0]) == 0);
    c2.seed = 8;
    assert(zdb_poisson_disk2(&c2, b, 40, active, &g2, &n2));
    assert(n1 != n2 || memcmp(a, b, n1 * sizeof a[0]) != 0);
    bind3(&g3, head, next, 64, 24);
    assert(zdb_poisson_disk3(&c3, p3, 24, active, &g3, &n3));
    assert(n3 >= 4);
    sep3(p3, n3, c3.radius);
    for (i = 0; i < n1; i++) {
        mixf(a[i].x);
        mixf(a[i].y);
    }
    for (i = 0; i < n3; i++) mixf(p3[i].x);
}
static void rubble_cfg(struct zdb_fracture *c, uint64_t seed, float exp,
                       float spread, float s0, float s1)
{
    c->seed = seed;
    c->origin.x = 0.f;
    c->origin.y = 1.f;
    c->origin.z = 0.f;
    c->normal.x = 0.f;
    c->normal.y = 2.f;
    c->normal.z = 0.f;
    c->spread = spread;
    c->size_min = s0;
    c->size_max = s1;
    c->exponent = exp;
    c->tries = 24;
}
static void test_rubble_pairs(const struct zdb_rubble *p, uint32_t n, float s0,
                              float s1)
{
    uint32_t i, j;
    for (i = 0; i < n; i++) {
        double len = dot3(p[i].axis.x, p[i].axis.y, p[i].axis.z);
        double dx = (double)p[i].position.x;
        double dy = (double)p[i].position.y - 1.0;
        double dz = (double)p[i].position.z;
        double plane = proj(dx, dy, dz, p[i].axis);
        assert(len > 0.98);
        assert(len < 1.02);
        assert(p[i].axis.y > 0.99f);
        assert(plane < 0.02);
        assert(plane > -0.02);
        assert(p[i].radius >= s0);
        assert(p[i].radius <= s1);
        assert(p[i].yaw >= 0.f);
        assert(p[i].yaw < 1.f);
        for (j = i + 1; j < n; j++) {
            double ex = (double)p[i].position.x - (double)p[j].position.x;
            double ey = (double)p[i].position.y - (double)p[j].position.y;
            double ez = (double)p[i].position.z - (double)p[j].position.z;
            double need = (double)p[i].radius + (double)p[j].radius;
            volatile double ns = need * need;
            assert(dot3(ex, ey, ez) >= ns);
        }
    }
}
static float mean_r(const struct zdb_rubble *p, uint32_t n, float s0, float s1)
{
    double s = 0.0;
    uint32_t i;
    for (i = 0; i < n; i++) s += p[i].radius;
    return (float)((s / (double)n - (double)s0) / (double)(s1 - s0));
}
static void test_rubble(void)
{
    struct zdb_fracture c;
    struct zdb_rubble a[48], b[48];
    uint32_t head[128], next[48], n1 = 0, n2 = 0;
    struct zdb_grid3 g;
    uint32_t i;
    bind3(&g, head, next, 128, 48);
    rubble_cfg(&c, 11, 1.f, 6.f, 0.15f, 0.45f);
    assert(zdb_scatter_rubble(&c, a, 16, &g, &n1));
    assert(n1 >= 6);
    test_rubble_pairs(a, n1, c.size_min, c.size_max);
    assert(zdb_scatter_rubble(&c, b, 16, &g, &n2));
    assert(n1 == n2);
    assert(memcmp(a, b, n1 * sizeof a[0]) == 0);
    c.seed = 12;
    assert(zdb_scatter_rubble(&c, b, 16, &g, &n2));
    assert(n1 != n2 || memcmp(a, b, n1 * sizeof a[0]) != 0);
    rubble_cfg(&c, 21, 1.f, 18.f, 0.05f, 0.2f);
    assert(zdb_scatter_rubble(&c, a, 40, &g, &n1));
    assert(n1 == 40);
    assert(mean_r(a, n1, c.size_min, c.size_max) > 0.35f);
    assert(mean_r(a, n1, c.size_min, c.size_max) < 0.65f);
    c.exponent = 4.f;
    c.seed = 22;
    assert(zdb_scatter_rubble(&c, a, 40, &g, &n1));
    assert(n1 == 40);
    assert(mean_r(a, n1, c.size_min, c.size_max) < 0.35f);
    for (i = 0; i < n1; i++) mixf(a[i].radius);
}
static void put_site(struct zdb_site *s, float x, float y, float z, float nx,
                     float ny, float nz, float elev, float moist)
{
    s->position.x = x;
    s->position.y = y;
    s->position.z = z;
    s->normal.x = nx;
    s->normal.y = ny;
    s->normal.z = nz;
    s->elevation = elev;
    s->moisture = moist;
}
static void test_foliage(void)
{
    struct zdb_foliage_cfg c = {5, 0.7f, 0.f, 20.f, 0.2f, 1.f, 1.f, 2.f, 0.5f};
    struct zdb_site sites[6];
    struct zdb_foliage a[6], b[6];
    uint32_t head[32], next[6], n1 = 0, n2 = 0, i;
    struct zdb_grid2 g;
    put_site(&sites[0], 0.f, 1.f, 0.f, 0.f, 1.f, 0.f, 5.f, 0.5f);
    put_site(&sites[1], 3.f, 1.f, 0.f, 1.f, 0.2f, 0.f, 5.f, 0.5f);
    put_site(&sites[2], 6.f, 1.f, 0.f, 0.f, 1.f, 0.f, 40.f, 0.5f);
    put_site(&sites[3], 9.f, 1.f, 0.f, 0.f, 1.f, 0.f, 5.f, 0.05f);
    put_site(&sites[4], 0.1f, 1.f, 0.f, 0.f, 1.f, 0.f, 5.f, 0.5f);
    put_site(&sites[5], 4.f, 1.f, 4.f, 0.f, 1.f, 0.f, 8.f, 0.8f);
    bind2(&g, head, next, 32, 6);
    assert(zdb_place_foliage(&c, sites, 6, a, 6, &g, &n1));
    assert(n1 == 2);
    assert(a[0].position.x == 0.f);
    assert(a[1].position.x == 4.f);
    for (i = 0; i < n1; i++) {
        assert(a[i].up.y >= c.min_up);
        assert(a[i].scale >= c.scale_min);
        assert(a[i].scale <= c.scale_max);
        assert(a[i].wind_phase >= 0.f);
        assert(a[i].wind_phase < 1.f);
        assert(a[i].variant < 4u);
        mixf(a[i].scale);
        mixf(a[i].wind_phase);
    }
    assert(zdb_place_foliage(&c, sites, 6, b, 6, &g, &n2));
    assert(n2 == n1);
    assert(memcmp(a, b, n1 * sizeof a[0]) == 0);
    c.seed = 6;
    assert(zdb_place_foliage(&c, sites, 6, b, 6, &g, &n2));
    assert(memcmp(a, b, n1 * sizeof a[0]) != 0);
    assert(zdb_place_foliage(&c, sites, 0, a, 6, &g, &n1));
    assert(n1 == 0);
}
static void test_guards(void)
{
    struct zdb_poisson2 c2;
    struct zdb_fracture fr;
    struct zdb_foliage_cfg fc;
    struct zdb_v2 pts[8];
    struct zdb_rubble rub[4];
    struct zdb_site site;
    struct zdb_foliage leaf[2];
    uint32_t active[8], head[16], next[8], count;
    struct zdb_grid2 g2;
    struct zdb_grid3 g3;
    fill2(&c2, 1, 0.5f);
    bind2(&g2, head, next, 16, 8);
    bind3(&g3, head, next, 16, 8);
    pts[0].x = 42.f;
    count = 77;
    assert(!zdb_poisson_disk2(&c2, pts, 8, (uint32_t *)pts, &g2, &count));
    assert(count == 77);
    assert(pts[0].x == 42.f);
    assert(!zdb_poisson_disk2(&c2, pts, 8, active, &g2, NULL));
    count = 9; assert(!zdb_poisson_disk2(NULL, pts, 8, active, &g2, &count)); assert(count == 0);
    count = 9; assert(!zdb_poisson_disk2(&c2, pts, 0, active, &g2, &count)); assert(count == 0);
    c2.radius = nan_f();
    count = 9; assert(!zdb_poisson_disk2(&c2, pts, 8, active, &g2, &count)); assert(count == 0);
    fill2(&c2, 1, 0.5f);
    g2.cells = 3;
    count = 9; assert(!zdb_poisson_disk2(&c2, pts, 8, active, &g2, &count)); assert(count == 0);
    assert(!zdb_grid2_reset(NULL));
    g2.cells = 3;
    assert(!zdb_grid2_reset(&g2));
    rubble_cfg(&fr, 1, 1.f, 2.f, 0.2f, 0.4f);
    count = 5; assert(!zdb_scatter_rubble(&fr, rub, 4, NULL, &count)); assert(count == 0);
    fr.size_min = nan_f();
    bind3(&g3, head, next, 16, 4);
    count = 5; assert(!zdb_scatter_rubble(&fr, rub, 4, &g3, &count)); assert(count == 0);
    fc = (struct zdb_foliage_cfg){0, 0.5f, 0.f, 1.f, 0.f, 1.f, 1.f, 1.f, 0.5f};
    put_site(&site, 0.f, 0.f, 0.f, 0.f, 1.f, 0.f, nan_f(), 0.5f);
    bind2(&g2, head, next, 16, 2);
    count = 4; assert(!zdb_place_foliage(&fc, &site, 1, leaf, 2, &g2, &count)); assert(count == 0);
    count = 4;
    assert(!zdb_place_foliage(&fc, &site, 1, (struct zdb_foliage *)&site, 1, &g2,
                              &count));
    assert(count == 4);
}
int main(void)
{
    test_prng();
    test_poisson();
    test_rubble();
    test_foliage();
    test_guards();
    printf("%016" PRIx64 "\n", dig);
    return 0;
}
