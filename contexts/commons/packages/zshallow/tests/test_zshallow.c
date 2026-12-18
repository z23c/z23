// SPDX-License-Identifier: Apache-2.0
#include "zshallow/zshallow.h"
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static void lake(void)
{
    enum { n = 24, count = n * n };
    double bed[count];
    zshw_cell q[count], tmp[count];
    zshw_grid g = {n, n, 0.1, 9.81, bed, q};
    for (int i = 0; i < count; ++i) {
        double r = hypot(i % n - 11.5, i / n - 11.5);
        bed[i] = 1.85 * exp(-r * r / 36);
        q[i] = (zshw_cell){2 - bed[i], 0, 0};
    }
    double drift = 0, velocity = 0;
    for (int k = 0; k < 100; ++k) {
        assert(zshw_step(&g, 0.009, tmp, count));
        for (int i = 0; i < count; ++i) {
            drift = fmax(drift, fabs(q[i].h + bed[i] - 2));
            velocity = fmax(velocity, hypot(q[i].hu, q[i].hv) / q[i].h);
        }
    }
    printf("lake drift %.12g velocity %.12g\n", drift, velocity);
    assert(drift < 1e-12 && velocity < 1e-12);
}

/* Follow the centroid of the outgoing half of a symmetric pulse. */
static void ripple(void)
{
    enum { n = 401, count = 3 * n };
    zshw_cell q[count], tmp[count];
    double bed[count] = {0};
    zshw_grid g = {n, 3, 0.05, 9.81, bed, q};
    for (int i = 0; i < count; ++i) {
        double x = (i % n - n / 2) * g.dx;
        q[i] = (zshw_cell){1 + 0.0001 * exp(-x * x / 0.16), 0, 0};
    }
    double initial = zshw_volume(&g), dt = 0.006, error = 0;
    for (int k = 0; k < 300; ++k) {
        assert(zshw_step(&g, dt, tmp, count));
        error = fmax(error, fabs(zshw_volume(&g) - initial));
        for (int i = 0; i < count; ++i)
            assert(q[i].h >= 0);
    }
    double weight = 0, moment = 0;
    for (int i = n / 2; i < n; ++i) {
        weight += q[i].h - 1;
        moment += (q[i].h - 1) * (i - n / 2) * g.dx;
    }
    double speed = moment / weight / (300 * dt);
    printf("wave %.9g m/s volume error %.12g\n", speed, error);
    assert(fabs(speed / sqrt(g.gravity) - 1) < 0.05 && error < 1e-10);
}

static uint64_t shore(void)
{
    enum { n = 20, count = n * n };
    zshw_cell q[count], tmp[count];
    double bed[count];
    zshw_grid g = {n, n, 0.25, 9.81, bed, q};
    for (int i = 0; i < count; ++i) {
        bed[i] = 0.01 * (i / n);
        q[i] = (zshw_cell){i % n < 8 && i / n < 8 ? 1 : 0, 0, 0};
    }
    double initial = zshw_volume(&g);
    assert(zshw_wake(&g, 1, 1, 0.8, 1, -0.5));
    assert(zshw_volume(&g) == initial && q[4 * n + 4].hv < 0);
    for (int k = 0; k < 100; ++k) {
        double dt;
        assert(zshw_limit(&g, &dt));
        assert(zshw_step(&g, dt, tmp, count));
        assert(fabs(zshw_volume(&g) - initial) < 1e-10);
        for (int i = 0; i < count; ++i)
            assert(q[i].h >= 0);
    }
    assert(q[10 * n + 10].h > 0);
    return zshw_digest(&g);
}

static void pontoon(void)
{
    double bed = -2;
    zshw_cell q = {2, 0, 0};
    zshw_grid g = {1, 1, 4, 9.81, &bed, &q};
    zshw_body b = {.center = {2, 0, 2}, .density = 1000, .drag = 6, .angular_drag = 1};
    zshw_voxel p[2] = {{{1, 0, 2}, 0.5, 1}, {{3, 0, 2}, 0.5, 1}};
    zshw_load load;
    assert(zshw_buoyancy(&g, &b, p, 2, &load));
    assert(load.volume == 0.5 && load.force.y == 500 * g.gravity && load.torque.z == 0);
    p[0].center.y = -0.1;
    p[1].center.y = 0.1;
    assert(zshw_buoyancy(&g, &b, p, 2, &load) && load.torque.z < 0);
    b.omega.y = 1;
    b.velocity.x = 1;
    assert(zshw_buoyancy(&g, &b, p, 2, &load) && load.torque.y < 0 && load.force.x < 0);
    b.omega.y = b.velocity.x = 0;
    b.center.y = 0.3;
    double dt = 0.005, tail = 0;
    int crossings = 0;
    for (int k = 0; k < 12000; ++k) {
        p[0].center.y = p[1].center.y = b.center.y;
        assert(zshw_buoyancy(&g, &b, p, 2, &load));
        b.velocity.y += dt * (load.force.y / 500 - g.gravity);
        b.center.y += dt * b.velocity.y;
        crossings += p[0].center.y * b.center.y < 0;
        if (k >= 11000)
            tail = fmax(tail, fabs(b.center.y));
    }
    printf("draft %.9g m peak final error %.9g m\n", 0.5 - b.center.y, tail);
    assert(crossings > 2 && tail < 0.005);
}

static void dry_basin(void)
{
    double bed[3] = {0, 0.5, 2};
    zshw_cell q[3] = {0}, tmp[3];
    zshw_grid g = {3, 1, 0.25, 9.81, bed, q};
    uint64_t before = zshw_digest(&g);
    assert(zshw_step(&g, DBL_MAX, tmp, 3));
    assert(zshw_digest(&g) == before);
    q[0].h = 1;
    q[1].h = 0.5;
    before = zshw_digest(&g);
    assert(zshw_step(&g, 0.03, tmp, 3));
    assert(zshw_digest(&g) == before);
}

/* A film too thin to move mass still pushes on its dry neighbor by pressure. */
static void dry_residue(void)
{
    double bed[2] = {0};
    zshw_cell q[2] = {{0, 0, 0}, {1e-40, 1e-40, 0}}, tmp[2];
    zshw_grid g = {2, 1, 1, 9.81, bed, q};
    double dt;
    assert(zshw_limit(&g, &dt));
    assert(zshw_step(&g, dt, tmp, 2));
    assert(q[0].h == 0 && q[0].hu == 0 && q[0].hv == 0);
}

/* A sheet washes back down a slope: it wets the dry toe, and the cells it
   leaves behind must drain to exact dry. */
static void backwash(void)
{
    enum { n = 40 };
    double bed[n];
    zshw_cell q[n], tmp[n];
    bool wetted[n] = {0}, dried[n] = {0};
    zshw_grid g = {n, 1, 0.25, 9.81, bed, q};
    for (int i = 0; i < n; ++i) {
        bed[i] = 0.2 * i;
        double h = i >= 4 && i < 10 ? 0.02 : 0;
        q[i] = (zshw_cell){h, -3 * h, 0};
        wetted[i] = h > 0;
    }
    for (int k = 0; k < 600; ++k) {
        double dt;
        assert(zshw_limit(&g, &dt));
        assert(zshw_step(&g, fmin(dt, 0.05), tmp, n));
        for (int i = 0; i < n; ++i) {
            if (q[i].h > 0) {
                wetted[i] = true;
            } else {
                assert(q[i].h == 0 && q[i].hu == 0 && q[i].hv == 0);
                dried[i] = dried[i] || wetted[i];
            }
        }
    }
    int count = 0;
    for (int i = 0; i < n; ++i)
        count += dried[i];
    printf("backwash cells dried back %d\n", count);
    assert(count > 0);
}

static void overflow(void)
{
    double bed[2] = {DBL_MAX, DBL_MAX};
    zshw_cell q[2] = {{9e291, 9e291, 0}, {9e291, 0, 0}}, tmp[2];
    zshw_grid g = {2, 1, 1, 1e-300, bed, q};
    uint64_t before = zshw_digest(&g);
    assert(before && !zshw_step(&g, 0.4, tmp, 2));
    assert(zshw_digest(&g) == before);
}

static void validation(void)
{
    double bed[4] = {0}, dt;
    zshw_cell q[4] = {{1, 1, 0}, {2, 0, 2}, {3, 0, 0}, {4, 0, 0}}, tmp[4];
    zshw_grid g = {2, 2, 1, 9.81, bed, q};
    zshw_surface s;
    assert(zshw_sample(&g, 1, 1, &s));
    assert(s.eta == 2.5 && s.u == 0.25 && s.v == 0.25);
    assert(fabs(s.normal.y - 1 / sqrt(6)) < 1e-14 && s.normal.z == -2 * s.normal.y);
    assert(!zshw_sample(&g, NAN, 1, &s));
    assert(!zshw_wake(&g, 1, 1, 1, INFINITY, 0));
    uint64_t before = zshw_digest(&g);
    assert(zshw_limit(&g, &dt));
    assert(!zshw_step(&g, nextafter(dt, INFINITY), tmp, 4));
    assert(!zshw_step(&g, NAN, tmp, 4));
    assert(!zshw_step(&g, dt, tmp, 3));
    assert(zshw_digest(&g) == before);
    g.dx = 0;
    assert(!zshw_limit(&g, &dt));
    g.dx = 1;
    bed[2] = INFINITY;
    assert(!zshw_limit(&g, &dt));
    bed[2] = 0;
    q[2].h = -1;
    assert(!zshw_limit(&g, &dt));
    q[2].h = NAN;
    assert(!zshw_limit(&g, &dt));
}

int main(void)
{
    lake();
    ripple();
    pontoon();
    validation();
    dry_basin();
    dry_residue();
    backwash();
    overflow();
    uint64_t hash = shore();
    assert(hash && hash == shore());
    printf("shore digest %016" PRIx64 "\n", hash);
    return 0;
}
