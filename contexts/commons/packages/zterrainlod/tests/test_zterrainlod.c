// SPDX-License-Identifier: Apache-2.0
#include <zterrainlod/zterrainlod.h>
#include <assert.h>
#include <math.h>
#include <stdio.h>

enum { N = 256, P = 4, CAP = N * N / (P * P) };
static double heights[(N + 1) * (N + 1)];
static const ztl_grid grid = {heights, (N + 1) * (N + 1), N, 1};
static ztl_view view = {0, 0, 3, 100, 2, .35, 1000, P, 6};
static ztl_patch patches[CAP];
static unsigned seed = 603;

static double random_unit(void)
{
    seed = 1664525u * seed + 1013904223u;
    return (seed >> 8) / 16777216.;
}

static double edge(const ztl_patch *p, bool vertical, unsigned side, unsigned k)
{
    return ztl_vertex(&grid, &view, p, vertical ? side : k, vertical ? k : side);
}

static unsigned pair(const ztl_patch *a, const ztl_patch *b, bool vertical)
{
    unsigned sa = P << a->lod, sb = P << b->lod;
    unsigned ax = vertical ? a->x : a->z, bx = vertical ? b->x : b->z;
    unsigned az = vertical ? a->z : a->x, bz = vertical ? b->z : b->x;
    if (ax + sa != bx && bx + sb != ax) return 0;
    if (az >= bz + sb || bz >= az + sa) return 0;
    assert(b->lod <= a->lod + 1);
    unsigned side = ax < bx ? P : 0;
    unsigned bit = vertical ? (side ? ZTL_RIGHT : ZTL_LEFT)
                            : (side ? ZTL_BOTTOM : ZTL_TOP);
    assert(!!(a->stitch & bit) == (a->lod != b->lod));
    for (unsigned i = 0; i <= P; ++i) {
        unsigned offset = az + (i << a->lod) - bz;
        unsigned j = offset >> b->lod;
        double h = edge(b, vertical, P - side, j);
        if (offset % (1u << b->lod))
            h = .5 * h + .5 * edge(b, vertical, P - side, j + 1);
        assert(fabs(edge(a, vertical, side, i) - h) < 1e-12);
    }
    return a->lod != b->lod;
}

static void balance(void)
{
    unsigned seams = 0;
    for (unsigned k = 0; k < 100; ++k) {
        view.x = N * random_unit();
        view.z = N * random_unit();
        size_t n;
        assert(ztl_select(&grid, &view, patches, CAP, &n));
        unsigned area = 0;
        for (size_t i = 0; i < n; ++i) {
            ztl_patch *a = patches + i;
            unsigned span = P << a->lod;
            area += span * span;
            double dx = fmax(0, fabs(view.x - a->x - span*.5) - span*.5);
            double dz = fmax(0, fabs(view.z - a->z - span*.5) - span*.5);
            double d = hypot(hypot(dx, dz), view.clearance);
            if (a->lod)
                assert(ztl_screen_error(ldexp(view.error_per_step, a->lod),
                                        view.focal_pixels, d) <= view.tolerance_pixels);
            for (size_t j = i + 1; j < n; ++j) {
                ztl_patch *b = patches + j;
                ztl_patch *fine = a->lod <= b->lod ? a : b;
                ztl_patch *coarse = fine == a ? b : a;
                seams += pair(fine, coarse, true);
                seams += pair(fine, coarse, false);
            }
        }
        assert(area == N * N);
    }
    assert(seams > 100);
    printf("100 cameras, %u mixed edges\n", seams);
}

static void topology(void)
{
    for (unsigned mask = 0; mask < 16; ++mask) {
        int area = 0;
        for (unsigned z = 0; z < P; ++z) {
            for (unsigned x = 0; x < P; ++x) {
                int a = (int)ztl_index(P, mask, x, z);
                int b = (int)ztl_index(P, mask, x+1, z);
                int c = (int)ztl_index(P, mask, x, z+1);
                int d = (int)ztl_index(P, mask, x+1, z+1);
                int n = P + 1;
                int dx = d % n - a % n, dz = d / n - a / n;
                int upper = (b % n - a % n)*dz - (b / n - a / n)*dx;
                int lower = (c / n - a / n)*dx - (c % n - a % n)*dz;
                assert(upper >= 0 && lower >= 0);
                area += upper + lower;
            }
        }
        assert(area == 2 * P * P);
    }
}

static void morph(void)
{
    ztl_patch p = {0};
    view.z = 0;
    view.clearance = 0;
    double prev = heights[1], max_jump = 0;
    for (int k = 0; k <= 100000; ++k) {
        view.x = 1 + 35 * (.75 + .125 * k / 100000.);
        double h = ztl_vertex(&grid, &view, &p, 1, 0);
        assert(isfinite(h));
        if (!k) assert(h == heights[1]);
        max_jump = fmax(max_jump, fabs(h - prev));
        prev = h;
    }
    assert(prev == .5 * (heights[0] + heights[2]));
    assert(max_jump > 0 && max_jump < 1e-3);
    printf("maximum morph step %.9g m\n", max_jump);
}

// Exhaustive plane oracle over the bounding rectangle, independent of traversal.
static double oracle(ztl_vec o, ztl_vec d)
{
    double first = INFINITY;
    for (int z = (int)o.z; z <= (int)(o.z + 160*d.z); ++z)
        for (int x = (int)o.x; x <= (int)(o.x + 160*d.x); ++x) {
            const double *h = heights + z * (N + 1) + x;
            for (int top = 0; top <= 1; ++top) {
                double dx = top ? h[1] - h[0] : h[N+2] - h[N+1];
                double dz = top ? h[N+2] - h[1] : h[N+1] - h[0];
                double t = (h[0] - o.y + dx*(o.x-x) + dz*(o.z-z)) /
                           (d.y - dx*d.x - dz*d.z);
                double u = o.x + t*d.x - x, v = o.z + t*d.z - z;
                if (t >= 0 && u >= 0 && u <= 1 && v >= 0 && v <= 1 &&
                    (u >= v) == top) first = fmin(first, t);
            }
        }
    return first;
}

static void rays(void)
{
    for (int i = 0; i < 200; ++i) {
        ztl_vec o = {140*random_unit(), 80, 140*random_unit()};
        ztl_vec d = {.7*random_unit(), -1, .7*random_unit()};
        ztl_hit hit;
        assert(ztl_ray(&grid, o, d, 160, &hit) == ZTL_HIT);
        assert(fabs(hit.t - oracle(o, d)) < 1e-8);
        ztl_surface s;
        assert(ztl_sample(&grid, o.x + hit.t*d.x, o.z + hit.t*d.z, &s));
        assert(fabs(s.height - (o.y - hit.t)) < 1e-6);
        assert(fabs(hypot(hypot(s.normal.x, s.normal.y), s.normal.z) - 1) < 1e-14);
    }
    puts("200 first-hit rays passed");
}

static void ridge(void)
{
    double h[] = {0, 100, 0, 0, 100, 0, 0, 100, 0};
    ztl_grid g = {h, 9, 2, 1};
    ztl_hit hit;
    ztl_vec d = {-1, 0, 0};
    assert(ztl_ray(&g, (ztl_vec){3, 99, 1}, d, 3, &hit) == ZTL_HIT);
    assert(fabs(hit.t - 1.99) < 1e-14);
    assert(ztl_ray(&g, (ztl_vec){3, 101, 1}, d, 3, &hit) == ZTL_MISS);
    assert(ztl_ray(&g, (ztl_vec){2, 100, 2}, (ztl_vec){-1, 0, -1}, 2, &hit) == ZTL_HIT);
    assert(hit.t == 1);
    h[4] = 0;
    ztl_surface s;
    assert(ztl_sample(&g, .5, .5, &s) && s.height == 0);
    assert(ztl_bilinear(&g, .5, .5) == 25);
    assert(s.normal.x < 0 && s.normal.z > 0);
    assert(ztl_ray(&g, (ztl_vec){0, 0, 0}, d, INFINITY, &hit) == ZTL_INVALID);
    assert(ztl_ray(&g, (ztl_vec){-1e30, 1, 0}, d, 2, &hit) == ZTL_INVALID);
    assert(ztl_ray(&g, (ztl_vec){0, 0, 0}, d, 1, (ztl_hit *)(void *)h) == ZTL_INVALID);
    h[1] = 1e30;
    h[2] = 1;
    assert(ztl_sample(&g, 2, 0, &s) && s.height == 1);
    assert(ztl_ray(&g, (ztl_vec){2, 10, 0}, (ztl_vec){0, -1, 0}, 10, &hit) == ZTL_HIT);
    assert(hit.t == 9);
}

static void invalid(void)
{
    ztl_grid g = grid;
    ztl_surface s;
    size_t n = 99;
    assert(!ztl_select(&g, &view, patches, 1, &n) && n == 99);
    assert(!ztl_select(&g, &view, patches, CAP, (size_t *)(void *)patches));
    assert(!ztl_sample(&g, 0, 0, (ztl_surface *)(void *)heights));
    assert(!ztl_sample(&g, NAN, 0, &s));
    assert(isnan(ztl_alpha(INFINITY, 0, 1)));
    assert(ztl_index(4, ZTL_LEFT, 0, 3) == 10);
    g.cells = 3;
    assert(!ztl_sample(&g, 0, 0, &s));
    g = grid;
    g.count--;
    assert(!ztl_digest(&g));
    view.x = INFINITY;
    assert(!ztl_select(&grid, &view, patches, CAP, &n));
    heights[0] = NAN;
    assert(!ztl_sample(&grid, 0, 0, &s) && !ztl_digest(&grid));
}

int main(void)
{
    double flat[9] = {0};
    ztl_grid g = {flat, 9, 2, 1};
    assert(ztl_digest(&g) == UINT64_C(0x27ad49d32797341f));
    for (unsigned z = 0; z <= N; ++z)
        for (unsigned x = 0; x <= N; ++x)
            heights[z * (N + 1) + x] = 32 * sin(.11*x) * cos(.07*z) +
                9 * sin(.43*x + .38*z) + 4 * cos(1.7*x - 1.2*z) + 3 * random_unit();
    balance();
    topology();
    morph();
    rays();
    ridge();
    invalid();
    return 0;
}
