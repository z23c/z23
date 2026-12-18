/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "znoise/znoise.h"

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const struct zns_fbm_cfg base = {UINT64_MAX, 6, 1.25f, 2, 0.5f, ZNS_FRACTAL_FBM};
static uint64_t digest = UINT64_C(14695981039346656037);

static void word(uint32_t bits)
{
    for (int i = 0; i < 4; ++i) {
        digest ^= bits & 255;
        digest *= UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static void sample(float n)
{
    static_assert(sizeof(float) == sizeof(uint32_t));
    uint32_t bits;
    memcpy(&bits, &n, sizeof bits);
    word(bits);
}

static void perlin(double x, double y)
{
    float a, b;
    assert(zns_perlin2(42, x, y, &a));
    assert(zns_perlin2(42, x + 1e-3, y, &b));
    assert(fabsf(a) <= 1 && fabsf(a - b) < 0.005f);
    sample(a);
    double z = x - y;
    assert(zns_perlin3(42, x, y, z, &a));
    assert(zns_perlin3(42, x + 1e-3, y, z, &b));
    assert(fabsf(a) <= 1 && fabsf(a - b) < 0.005f);
    assert(zns_perlin3(42, x, y, z + 1e-3, &b));
    assert(fabsf(a - b) < 0.005f);
    sample(a);
}

static void fields(double x, double y)
{
    struct zns_fbm_cfg cfg = base;
    for (int mode = 0; mode <= 2; ++mode) {
        cfg.mode = (enum zns_fractal)mode;
        float n, a, b;
        float minimum = mode == 0 ? -1 : 0;
        assert(zns_fbm2(&cfg, x, y, &n));
        assert(n >= minimum && n <= 1);
        assert(zns_domain_warp2(&cfg, x, y, 0, &a) && a == n);
        assert(zns_domain_warp2(&cfg, x, y, 1.75f, &a));
        assert(zns_domain_warp2(&cfg, x, y, 1.75f, &b));
        assert(a == b && a >= minimum && a <= 1);
        sample(n);
        sample(a);
    }
}

static void sweep(void)
{
    struct zns_worley w;
    assert(zns_worley2(0, 0.5, 0.5, &w));
    assert(w.f1 == 0.4554975339424063f && w.f2 == 0.8144409243919694f);
    assert(w.cell_id == UINT32_C(2865234536));
    unsigned changes = 0;
    for (int j = -16; j <= 16; ++j) {
        for (int i = -32; i <= 32; ++i) {
            double x = i / 8.0 - 0.0005, y = j / 8.0;
            perlin(x, y);
            fields(x, y);
            uint32_t previous = w.cell_id;
            assert(zns_worley2(42, x, y, &w));
            assert(0 <= w.f1 && w.f1 <= w.f2 && w.f2 < 3);
            changes += w.cell_id != previous;
            sample(w.f1);
            sample(w.f2);
            word(w.cell_id);
        }
    }
    assert(changes > 100 && changes < 1000);
}

static void identities(void)
{
    float a, b;
    assert(zns_perlin2(1, -3, 4, &a) && a == 0);
    assert(zns_perlin3(1, -3, 4, 2, &a) && a == 0);
    assert(zns_perlin3(1, 0.2, 0.3, 0.4, &a));
    assert(zns_perlin3(2, 0.2, 0.3, 0.4, &b) && a != b);
    struct zns_fbm_cfg cfg = base;
    cfg.octaves = 1;
    assert(zns_perlin2(cfg.seed, 0.25, 0.5, &a));
    assert(zns_fbm2(&cfg, 0.2, 0.4, &b) && a == b);
    cfg.mode = ZNS_FRACTAL_BILLOW;
    assert(zns_fbm2(&cfg, 0.2, 0.4, &b) && fabsf(a) == b);
    cfg.mode = ZNS_FRACTAL_RIDGED;
    assert(zns_fbm2(&cfg, 0.2, 0.4, &b) && fabsf(1 - fabsf(a) - b) < 1e-6f);
    cfg = base;
    assert(zns_fbm2(&cfg, 0.2, 0.4, &a));
    assert(zns_domain_warp2(&cfg, 0.2, 0.4, 2, &b) && a != b);
    cfg.seed = 0;
    assert(zns_fbm2(&cfg, 0.2, 0.4, &b) && a != b);
}

static void reject(struct zns_fbm_cfg cfg)
{
    float n = 5;
    assert(!zns_fbm2(&cfg, 1, 2, &n) && n == 0);
    n = 5;
    assert(!zns_domain_warp2(&cfg, 1, 2, 1, &n) && n == 0);
}

static void errors(void)
{
    float n = 5;
    struct zns_worley w = {1, 2, 3};
    assert(!zns_perlin2(0, NAN, 0, &n) && n == 0);
    n = 5;
    assert(!zns_perlin3(0, 0, 0, INFINITY, &n) && n == 0);
    assert(!zns_worley2(0, 0, -0x1p52, &w));
    assert(w.f1 == 0 && w.f2 == 0 && w.cell_id == 0);
    assert(!zns_fbm2(NULL, 1, 2, &n));
    assert(!zns_fbm2(&base, NAN, 2, &n));
    n = 5;
    assert(!zns_domain_warp2(&base, 1, 2, NAN, &n) && n == 0);
    assert(!zns_perlin2(0, 0, 0, NULL));
    assert(!zns_perlin3(0, 0, 0, 0, NULL));
    assert(!zns_worley2(0, 0, 0, NULL));
    assert(!zns_fbm2(&base, 0, 0, NULL));
    assert(!zns_domain_warp2(&base, 0, 0, 1, NULL));
    struct zns_fbm_cfg cfg = base;
    cfg.octaves = 0;
    reject(cfg);
    cfg.octaves = 13;
    reject(cfg);
    cfg = base;
    cfg.frequency = NAN;
    reject(cfg);
    cfg = base;
    cfg.lacunarity = 0;
    reject(cfg);
    cfg = base;
    cfg.gain = -1;
    reject(cfg);
    cfg = base;
    cfg.mode = (enum zns_fractal)3;
    reject(cfg);
}

static void grids(void)
{
    static float grid[65536];
    assert(zns_fill_grid2(&base, -1, 2, 0.125, 256, 256, grid));
    for (unsigned i = 0; i < 65536; ++i) {
        float n;
        assert(zns_fbm2(&base, -1 + (i % 256) * 0.125, 2 + (i / 256) * 0.125, &n));
        assert(grid[i] == n);
        sample(n);
    }
    assert(!zns_fill_grid2(&base, 0, 0, 1, 0, 1, grid));
    assert(!zns_fill_grid2(&base, 0, 0, 1, UINT32_MAX, UINT32_MAX, grid));
    assert(!zns_fill_grid2(&base, 0, 0, 1, 1, 1, NULL));
    assert(!zns_fill_grid2(&base, 0, 0, NAN, 1, 1, grid));
    assert(!zns_fill_grid2(&base, 0.25, 1, 0x1p46, 3, 2, grid));
    for (int i = 0; i < 6; ++i) assert(grid[i] == 0);
    struct zns_fbm_cfg cfg = base;
    cfg.octaves = 12;
    assert(zns_fill_grid2(&cfg, 0, 0, 1, 3, 2, grid));
}

int main(void)
{
    identities();
    sweep();
    grids();
    errors();
    assert(digest == UINT64_C(0x3fc82342120b546a));
    printf("znoise FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
