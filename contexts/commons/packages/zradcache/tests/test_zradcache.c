#include "zradcache/zradcache.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const zradcache_point origin = {.normal = {0, 0, 1}};
static const float one[8] = {1,1,1,1,1,1,1,1};
static const float three[8] = {3,3,3,3,3,3,3,3};
static const double pi = 3.141592653589793;
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double value)
{
    assert(isfinite(value) && value >= 0 && value < 1e9);
    digest = (digest ^ (uint64_t)(value * 100000 + 0.5)) * UINT64_C(1099511628211);
}

static void uniform_box(void)
{
    zradcache c;
    zradcache_cell cells[6];
    assert(zradcache_init(&c, cells, 6, 1, 3, 0));
    double flux = 0;
    for (unsigned face = 0; face < 6; ++face) {
        zradcache_point p = {0};
        p.normal[face / 2] = face % 2 ? -1 : 1;
        p.position[face / 2] = -p.normal[face / 2];
        for (unsigned i = 0; i < 64; ++i) assert(zradcache_update(&c, p, three));
        zradcache_result r = zradcache_read(&c, p, 1);
        assert(r.hit && r.cell.samples == 64 && r.priority == 0);
        assert(fabs(r.irradiance - 3 * pi) < 1e-4);
        flux += 4 * r.irradiance;
        record(r.irradiance);
    }
    assert(fabs(flux - zradcache_box_flux(2, 3)) < 1e-9);
    record(flux);
}

static void directional(void)
{
    zradcache c;
    zradcache_cell cells[2];
    assert(zradcache_init(&c, cells, 2, 1, 1, 0));
    const float sky[8] = {1,1,1,1,0,0,0,0};
    zradcache_point back = origin;
    back.normal[2] = -1;
    assert(zradcache_update(&c, origin, sky));
    assert(!zradcache_read(&c, back, 1).hit);
    assert(zradcache_update(&c, back, sky));
    zradcache_result a = zradcache_read(&c, origin, 1);
    zradcache_result b = zradcache_read(&c, back, 1);
    assert(a.hit && b.hit && a.cell.sh[3] > 0);
    assert(fabs(a.irradiance - pi) < 1e-10 && b.irradiance < 1e-10);
    for (unsigned i = 0; i < 8; ++i) assert(a.cell.lobes[i] == sky[i]);
    record(a.irradiance);
}

static void levels(void)
{
    zradcache c;
    zradcache_cell cells[4];
    assert(zradcache_init(&c, cells, 4, 1, 4, 0));
    zradcache_point p = origin;
    p.position[0] = -0.01f;
    for (unsigned i = 0; i < 4; ++i) {
        p.distance = (float)(1u << i);
        assert(!zradcache_read(&c, p, 1).hit);
        assert(zradcache_update(&c, p, i % 2 ? three : one));
    }
    for (unsigned i = 0; i < 4; ++i) {
        p.distance = i == 3 ? FLT_MAX : (float)(2u << i) - 0.001f;
        zradcache_result r = zradcache_read(&c, p, 1);
        assert(r.hit && r.cell.key.lod == i && r.cell.key.xyz[0] == -1);
        assert(r.cell.samples == 1 && r.cell.lobes[0] == (i % 2 ? 3 : 1));
        record(r.irradiance);
    }
}

static void temporal(void)
{
    zradcache c;
    zradcache_cell cell;
    assert(zradcache_init(&c, &cell, 1, 1, 1, 0));
    for (unsigned i = 0; i < 8; ++i)
        assert(zradcache_update(&c, origin, i % 2 ? three : one));
    assert(fabs(cell.lobes[0] - 2) < 1e-12 && fabs(cell.variance - 1) < 1e-12);
    assert(zradcache_update(&c, origin, three));
    assert(fabs(cell.lobes[0] - 2.125) < 1e-12);
    const float bright[8] = {20,20,20,20,20,20,20,20};
    assert(zradcache_update(&c, origin, bright));
    assert(cell.lobes[0] > 19.9 && cell.lobes[0] <= 20);
    record(cell.lobes[0]);
    for (unsigned i = 0; i < 128; ++i) assert(zradcache_update(&c, origin, bright));
    assert(fabs(cell.lobes[0] - 20) < 1e-6);
    assert(zradcache_update(&c, origin, one));
    assert(fabs(cell.lobes[0] - 1) < 1e-6);
    cell.samples = UINT32_MAX;
    assert(zradcache_update(&c, origin, one) && cell.samples == UINT32_MAX);

    assert(zradcache_init(&c, &cell, 1, 1, 1, 0));
    for (unsigned i = 0; i < 8; ++i) assert(zradcache_update(&c, origin, one));
    zradcache_result before = zradcache_read(&c, origin, 4);
    assert(before.hit && before.cell.variance == 0 && before.priority == 0);
    assert(zradcache_update(&c, origin, three));
    zradcache_result after = zradcache_read(&c, origin, 4);
    assert(after.hit && after.cell.lobes[0] == 3);
    assert(after.cell.variance > before.cell.variance);
    assert(after.priority > before.priority && after.priority == 4 * after.cell.variance);
}

static void bounded_probes(void)
{
    zradcache c;
    zradcache_cell cells[64];
    zradcache_point p = origin;
    assert(zradcache_init(&c, cells, 64, 1, 1, 0));
    /* Consecutive x coordinates permute the buckets at this power of two. */
    for (unsigned i = 0; i < 64; ++i) {
        p.position[0] = (float)i;
        assert(zradcache_update(&c, p, one));
    }
    for (unsigned i = 0; i < 64; ++i) assert(cells[i].samples == 1);
    for (unsigned i = 64; i < 256; ++i) {
        p.position[0] = (float)i;
        assert(!zradcache_read(&c, p, 1).hit);
        assert(c.last_probes == 8);
        assert(zradcache_update(&c, p, three));
        assert(c.last_probes == 8);
        assert(zradcache_read(&c, p, 1).hit && c.last_probes <= 8);
    }
}

static void eviction(void)
{
    zradcache c;
    zradcache_cell cells[2];
    zradcache_point a = origin, b = origin, d = origin;
    b.position[0] = 2;
    d.position[0] = 4;
    assert(zradcache_init(&c, cells, 2, 1, 1, 0));
    assert(zradcache_update(&c, a, one));
    assert(zradcache_update(&c, a, three));
    assert(zradcache_update(&c, b, three));
    assert(zradcache_read(&c, b, 100).priority == 0);
    double low = zradcache_read(&c, a, 1).priority;
    double high = zradcache_read(&c, a, 4).priority;
    assert(low == 1 && high == 4);
    record(high);
    assert(zradcache_update(&c, d, one));
    assert(!zradcache_read(&c, b, 1).hit);
    assert(zradcache_read(&c, a, 1).cell.samples == 2);
    assert(zradcache_read(&c, d, 1).cell.samples == 1);
    assert(zradcache_init(&c, cells, 2, 1, 1, 1));
    assert(zradcache_update(&c, a, one));
    assert(zradcache_update(&c, b, three));
    assert(zradcache_read(&c, b, 1).hit);
    assert(!zradcache_read(&c, a, 1).hit);
    assert(zradcache_update(&c, a, three));
    assert(zradcache_read(&c, a, 1).cell.samples == 1);
}

static void guards(void)
{
    zradcache c;
    zradcache_cell cell;
    assert(!zradcache_init(NULL, &cell, 1, 1, 1, 0));
    assert(!zradcache_init(&c, NULL, 1, 1, 1, 0));
    assert(!zradcache_init(&c, &cell, SIZE_MAX, 1, 1, 0));
    assert(!zradcache_init(&c, &cell, 0, 1, 1, 0));
    assert(!zradcache_init(&c, &cell, 1, NAN, 1, 0));
    assert(!zradcache_init(&c, &cell, 1, 1, 33, 0));
    assert(!zradcache_init((void *)&cell, &cell, 1, 1, 1, 0));
    assert(zradcache_init(&c, &cell, 1, 1, 1, 0));
    assert(!zradcache_update(NULL, origin, one));
    assert(!zradcache_update(&c, origin, NULL));
    assert(!zradcache_update(&c, origin, (const void *)&cell));
    assert(!zradcache_update(&c, origin, (const void *)&c));
    assert(!zradcache_update(&c, origin, (float[8]){NAN}));
    assert(!zradcache_update(&c, origin, (float[8]){-1}));
    assert(!zradcache_read(NULL, origin, 1).hit);
    assert(!zradcache_read(&c, origin, NAN).hit);
    assert(zradcache_box_flux(0, 1) < 0 && zradcache_box_flux(1, NAN) < 0);
    assert(c.clock == 0);
}

static void extremes(void)
{
    zradcache c;
    zradcache_cell cell;
    assert(zradcache_init(&c, &cell, 1, 1, 1, 0));
    zradcache_point p = origin;
    p.position[0] = FLT_MAX;
    assert(!zradcache_update(&c, p, one));
    p.position[0] = NAN;
    assert(!zradcache_update(&c, p, one));
    p = origin;
    p.distance = INFINITY;
    assert(!zradcache_update(&c, p, one));
    p = origin;
    p.normal[2] = NAN;
    assert(!zradcache_update(&c, p, one));
    p.normal[2] = 0;
    assert(!zradcache_update(&c, p, one));
    assert(zradcache_update(&c, origin, (float[8]){FLT_MAX}));
    assert(zradcache_update(&c, origin, one));
    assert(isfinite(zradcache_read(&c, origin, FLT_MAX).priority));
    assert(zradcache_init(&c, &cell, 1, 1, 1, 0));
    for (unsigned i = 0; i < 8; ++i)
        assert(zradcache_update(&c, origin, (float[8]){FLT_MAX}));
    assert(zradcache_update(&c, origin, one));
    assert(cell.lobes[0] == 1);
    c.clock = UINT64_MAX;
    assert(!zradcache_update(&c, origin, one) && cell.samples == 9);
}

int main(void)
{
    uniform_box();
    directional();
    levels();
    temporal();
    bounded_probes();
    eviction();
    guards();
    extremes();
    assert(digest == UINT64_C(0x995f704bcbd7fe66));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
