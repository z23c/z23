/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhzbcull/zhzbcull.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);
static void mix(uint32_t x)
{
    for (unsigned i = 0; i < 4; ++i) {
        digest = (digest ^ (uint8_t)x) * UINT64_C(1099511628211);
        x >>= 8;
    }
}

static uint32_t word(void)
{
    static uint32_t state = 0x91bca7u;
    state = state * 1664525u + 1013904223u;
    return state;
}

static unsigned limit(unsigned i, unsigned level, unsigned n)
{
    unsigned end = i + 1;
    while (level) {
        unsigned finer = n >> --level;
        if (finer > 1) end = 2 * end + finer % 2;
    }
    return end;
}

static float exact_min(const float *base, unsigned w, unsigned h,
                       unsigned x, unsigned y, unsigned level)
{
    unsigned right = limit(x, level, w), top = limit(y, level, h);
    assert(right <= w && top <= h);
    float minimum = 1;
    for (unsigned j = y << level; j < top; ++j)
        for (unsigned i = x << level; i < right; ++i)
            if (base[j*w+i] < minimum) minimum = base[j*w+i];
    return minimum;
}

static void invariant(unsigned w, unsigned h)
{
    float base[4096], storage[8192];
    size_t n = zhzbcull_size(w, h);
    assert(n <= 8192 && w*h <= 4096);
    for (unsigned i = 0; i < w*h; ++i) base[i] = (word() >> 16) / 65536.f;
    base[w*h-1] = 0;
    zhzbcull_image pyramid = {storage, n, w, h};
    assert(zhzbcull_build(pyramid, base, w*h));
    size_t offset = 0;
    unsigned a = w, b = h;
    for (unsigned level = 0; ; ++level) {
        for (unsigned y = 0; y < b; ++y)
            for (unsigned x = 0; x < a; ++x) {
                float expected = exact_min(base, w, h, x, y, level);
                assert(offset < n && storage[offset] == expected);
                mix((uint32_t)(storage[offset++] * 65536));
            }
        if (a == 1 && b == 1) break;
        if (a > 1) a /= 2;
        if (b > 1) b /= 2;
    }
    assert(offset == n && storage[n-1] == 0);
}

enum { W = 319, H = 181, N = W*H };
static float pixels[N], levels[2*N];
static const float perspective[16] = {1,0,0,0, 0,1,0,0, 0,0,0,1, 0,0,1,0};

static void wall(float left, float right)
{
    /* Overlap across the diagonal so every wall pixel has one full cover. */
    zhzbcull_vertex v[] = {
        {left,0,0.5f}, {right,0,0.5f}, {right,2*H,0.5f},
        {right,H,0.5f}, {left,H,0.5f}, {left,-H,0.5f}
    };
    zhzbcull_image target = {pixels, N, W, H};
    assert(zhzbcull_triangle(target, v));
    assert(zhzbcull_triangle(target, v+3));
}

static bool oracle(zhzbcull_rect r)
{
    int x0 = (int)((r.left+1)*W/2), x1 = (int)((r.right+1)*W/2);
    int y0 = (int)((r.bottom+1)*H/2), y1 = (int)((r.top+1)*H/2);
    for (int y = y0; y <= y1 && y < H; ++y)
        for (int x = x0; x <= x1 && x < W; ++x)
            if (pixels[y*W+x] <= r.nearest) return false;
    return true;
}

static zhzbcull_box random_box(void)
{
    float z = 3 + (word() % 1024) / 64.f;
    float x = ((int)(word() % 2001) - 1000) * z / 1024;
    float y = ((int)(word() % 2001) - 1000) * z / 1024;
    float dx = (1 + word() % 24) * z / 1024;
    float dy = (1 + word() % 32) * z / 1024;
    float dz = (1 + word() % 32) / 128.f;
    return (zhzbcull_box){{x-dx,y-dy,z}, {x+dx,y+dy,z+dz}};
}

static void city(void)
{
    wall(0, 139);
    wall(175, W);
    for (unsigned i = 0; i < N; ++i)
        assert(pixels[i] == ((i%W < 139 || i%W >= 175) ? 0.5f : 0));
    zhzbcull_image pyramid = {levels, 2*N, W, H};
    assert(zhzbcull_build(pyramid, pixels, N));
    unsigned hidden = 0, culled = 0, errors = 0;
    for (unsigned i = 0; i < 500; ++i) {
        zhzbcull_box box = random_box();
        zhzbcull_rect r = zhzbcull_project(perspective, &box);
        assert(r.valid && r.nearest == 1.0 / box.lo[2]);
        bool exact = oracle(r), result = zhzbcull_occluded(pyramid, r);
        hidden += exact;
        culled += result;
        errors += result && !exact;
        mix(2u*exact + result);
    }
    assert(hidden > 350 && hidden < 480);
    assert(errors == 0 && 100*culled > 85*hidden);
    mix(hidden);
    mix(culled);
}

static void holes(void)
{
    float base[35], storage[42];
    zhzbcull_image p = {storage, 42, 7, 5};
    for (unsigned hole = 0; hole < 35; ++hole) {
        for (unsigned i = 0; i < 35; ++i) base[i] = i == hole ? 0 : 1;
        assert(zhzbcull_build(p, base, 35));
        for (unsigned y = 0; y <= hole/7; ++y)
            for (unsigned x = 0; x <= hole%7; ++x)
                for (unsigned t = hole/7; t < 5; ++t)
                    for (unsigned r = hole%7; r < 7; ++r) {
                        zhzbcull_rect rect = {
                            (2*x+0.5)/7-1, (2*y+0.5)/5-1,
                            (2*r+1.5)/7-1, (2*t+1.5)/5-1, 0.25, true
                        };
                        assert(!zhzbcull_occluded(p, rect));
                    }
    }
}

static void projection(void)
{
    zhzbcull_box b = {{-3,-1,2}, {1,4,4}};
    zhzbcull_rect r = zhzbcull_project(perspective, &b);
    assert(r.valid && r.left == -1 && r.bottom == -0.5);
    assert(r.right == 0.5 && r.top == 1 && r.nearest == 0.5);
    b.lo[2] = 0.75f;
    r = zhzbcull_project(perspective, &b);
    float full = 1;
    zhzbcull_image p = {&full, 1, 1, 1};
    assert(!r.valid && !zhzbcull_occluded(p, r));
    assert(r.left == 0 && r.bottom == 0 && r.right == 0 && r.top == 0 && r.nearest == 0);
    assert(!zhzbcull_project(NULL, &b).valid);
    assert(!zhzbcull_project(perspective, NULL).valid);
    b.lo[2] = 2;
    b.hi[1] = NAN;
    assert(!zhzbcull_project(perspective, &b).valid);
    b.hi[1] = -2;
    assert(!zhzbcull_project(perspective, &b).valid);
    float m[16] = {1,0,0,0, 0,1,0,0, 0.5f,0,0x1p100f,-0x1p100f, 0,0,0,1};
    b = (zhzbcull_box){{0.5f,-0.5f,1},{1,0.5f,1}};
    r = zhzbcull_project(m, &b);
    assert(r.valid && r.nearest == 0.5);
    float tie[16] = {1,0,0,0, 0,1,0,0, 0,0,0x1.5p-53f,0.875f, 0,0,0x1.8p-53f,1};
    full = 0.875f;
    r = zhzbcull_project(tie, &b);
    assert(r.valid && !zhzbcull_occluded(p, r));
    m[0] = NAN;
    assert(!zhzbcull_project(m, &b).valid);
}

static void guards(void)
{
    float data[8] = {1,1,1,1}, base[4] = {1,1,1,NAN};
    zhzbcull_image p = {data, 5, 2, 2};
    assert(!zhzbcull_size(0, 1));
    assert(!zhzbcull_size(UINT32_MAX, UINT32_MAX));
    assert(!zhzbcull_build(p, NULL, 4));
    assert(!zhzbcull_build(p, data+1, 4));
    assert(!zhzbcull_build(p, base, 4) && data[4] == 0);
    base[3] = 1;
    assert(!zhzbcull_build(p, base, 3));
    p.count = 4;
    assert(!zhzbcull_build(p, base, 4));
    zhzbcull_rect r = {-1,-1,1,1,0.25,true};
    assert(!zhzbcull_occluded(p, r));
    p.count = 5;
    assert(zhzbcull_build(p, base, 4));
    assert(zhzbcull_occluded(p, r));
    r.nearest = 1;
    assert(!zhzbcull_occluded(p, r));
    r.nearest = NAN;
    assert(!zhzbcull_occluded(p, r));
    p.data = NULL;
    assert(!zhzbcull_build(p, base, 4));
}

static void triangles(void)
{
    float data[4] = {0};
    zhzbcull_image p = {data, 4, 2, 2};
    zhzbcull_vertex v[] = {{0,0,1}, {0,2,0.5}, {2,0,0.25}};
    assert(zhzbcull_triangle(p, v));
    assert(data[0] == 0.375f && data[1] == 0 && data[2] == 0 && data[3] == 0);
    zhzbcull_image huge = {data, SIZE_MAX, UINT32_MAX, UINT32_MAX};
    assert(!zhzbcull_triangle(huge, v));
    assert(!zhzbcull_triangle(p, NULL));
    v[2] = v[1];
    assert(!zhzbcull_triangle(p, v));
    v[1].x = NAN;
    assert(!zhzbcull_triangle(p, v));
}

static void conservative(void)
{
    float sample = 0, level = 0;
    zhzbcull_image target = {&sample, 1, 1, 1}, pyramid = {&level, 1, 1, 1};
    zhzbcull_vertex sliver[] = {{0,0,1}, {1.2f,0,1}, {0,1.2f,1}};
    zhzbcull_box box = {{2,2,3}, {2.5f,2.5f,3}};
    zhzbcull_rect r = zhzbcull_project(perspective, &box);
    assert(r.valid && zhzbcull_triangle(target, sliver));
    assert(sample == 0 && zhzbcull_build(pyramid, &sample, 1));
    assert(!zhzbcull_occluded(pyramid, r));

    const double z = 0.49999999;
    zhzbcull_vertex full[] = {{0,0,z}, {2,0,z}, {0,2,z}};
    assert(zhzbcull_triangle(target, full));
    assert(sample == nextafterf(0.5f, 0.0f) && sample <= z);
    assert(zhzbcull_build(pyramid, &sample, 1));
    assert(zhzbcull_occluded(pyramid, r));
    r.nearest = 0.499999995;
    assert(!zhzbcull_occluded(pyramid, r));
}

static zhzbcull_image frame(const float *m, const zhzbcull_box *solids, size_t count)
{
    zhzbcull_image base = {pixels, N, W, H}, chain = {levels, 2*N, W, H};
    assert(zhzbcull_interiors(base, m, solids, count));
    assert(zhzbcull_build(chain, pixels, N));
    return chain;
}

static void cuts(void)
{
    const float jump[] = {1,0,0,-8192, 0,1,0,0, 0,0,0,1, 0,0,1,0};
    const float back[] = {-1,0,0,0, 0,1,0,0, 0,0,0,1, 0,0,-1,0};
    zhzbcull_box solid = {{-2,-2,3},{2,2,4}};
    zhzbcull_box target = {{-0.1f,-0.1f,8},{0.1f,0.1f,9}};
    zhzbcull_box distant = {{8191,-1,8},{8193,1,9}};
    zhzbcull_box behind = {{-1,-1,-9},{1,1,-8}};
    for (unsigned i = 0; i < 8; ++i) {
        assert(zhzbcull_occluded(frame(perspective, &solid, 1), zhzbcull_project(perspective, &target)));
        zhzbcull_rect r = i % 2 ? zhzbcull_project(back, &behind) : zhzbcull_project(jump, &distant);
        assert(r.valid && !zhzbcull_occluded(frame(i % 2 ? back : jump, &solid, 1), r));
    }
    zhzbcull_box unsafe[] = {
        {{-2,-2,-2},{2,2,4}}, {{-2,-2,0.999f},{2,2,4}},
        {{-0.001f,-2,3},{0.001f,2,4}}, {{0,0,3},{0,1,4}}
    };
    frame(perspective, unsafe, 4);
    for (unsigned i = 0; i < N; ++i) assert(pixels[i] == 0);
    zhzbcull_image base = {pixels, N, W, H};
    assert(!zhzbcull_interiors(base, perspective, NULL, 1));
    assert(!zhzbcull_interiors(base, pixels, NULL, 0));
    assert(zhzbcull_interiors(base, perspective, NULL, 0));
}

/* Independent slab intersection for the ray (x,y,1)*t through the real
 * building. A visible point on the candidate's front face forbids culling. */
static bool blocks(zhzbcull_box b, double x, double y, double z)
{
    double enter = b.lo[2], leave = b.hi[2];
    double ray[] = {x,y};
    for (unsigned j = 0; j < 2; ++j) {
        if (ray[j] == 0) {
            if (b.lo[j] > 0 || b.hi[j] < 0) return false;
            continue;
        }
        double a = b.lo[j]/ray[j], c = b.hi[j]/ray[j];
        enter = fmax(enter, fmin(a,c));
        leave = fmin(leave, fmax(a,c));
    }
    return enter <= leave && enter < z;
}

static void random_scenes(void)
{
    unsigned culled = 0, visible = 0;
    for (unsigned scene = 0; scene < 64; ++scene) {
        zhzbcull_box solids[8];
        for (unsigned j = 0; j < 8; ++j) {
            solids[j] = random_box();
            for (unsigned k = 0; k < 2; ++k) {
                solids[j].lo[k] -= 1;
                solids[j].hi[k] += 1;
            }
        }
        zhzbcull_image chain = frame(perspective, solids, 8);
        for (unsigned i = 0; i < 512; ++i) {
            zhzbcull_box b = random_box();
            zhzbcull_rect r = zhzbcull_project(perspective, &b);
            bool hidden = zhzbcull_occluded(chain, r);
            assert(!hidden || oracle(r));
            culled += hidden;
            double z = b.lo[2], x = (b.lo[0]+b.hi[0])/(2*z), y = (b.lo[1]+b.hi[1])/(2*z);
            bool blocked = false;
            for (unsigned j = 0; j < 8; ++j) blocked |= blocks(solids[j], x, y, z);
            assert(blocked || !hidden);
            visible += !blocked;
        }
    }
    assert(visible > 10000 && culled > 100);
    printf("random tested=32768 visible_centers=%u culled=%u false_culls=0\n", visible, culled);
}

int main(void)
{
    invariant(1, 1);
    invariant(1, 63);
    invariant(47, 1);
    invariant(64, 64);
    invariant(63, 37);
    invariant(32, 51);
    holes();
    projection();
    guards();
    triangles();
    conservative();
    city();
    assert(digest == UINT64_C(0x9ebbc5727c87a853));
    cuts();
    random_scenes();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
