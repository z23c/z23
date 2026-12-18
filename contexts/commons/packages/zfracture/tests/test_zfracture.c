// SPDX-License-Identifier: Apache-2.0
#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <zfracture/zfracture.h>

static zfr_mesh wall, repeat;
static const double lo[] = {0, 0, 0}, hi[] = {4, 3, .5};
static const double rho = 2400;

static void closed(const zfr_cell *c) {
    unsigned edge[ZFR_POINTS][ZFR_POINTS] = {0};
    unsigned total = 0;
    for (unsigned i = 0; i < c->faces; i++) {
        const zfr_face *f = &c->face[i];
        assert(f->count >= 3);
        for (unsigned j = 0; j < f->count; j++) {
            unsigned a = f->vertex[j], b = f->vertex[(j + 1) % f->count];
            assert(a < c->points && b < c->points && a != b);
            edge[a][b]++;
            assert(edge[a][b] == 1);
            total++;
        }
    }
    for (unsigned i = 0; i < c->points; i++)
        for (unsigned j = 0; j < c->points; j++)
            assert(edge[i][j] == edge[j][i]);
    assert(c->points + c->faces == 2 + total / 2);
}

static void positive(const double t[3][3]) {
    double l[3][3] = {0};
    for (int i = 0; i < 3; i++)
        for (int j = 0; j <= i; j++) {
            assert(t[i][j] == t[j][i]);
            double s = t[i][j];
            for (int k = 0; k < j; k++)
                s -= l[i][k] * l[j][k];
            if (i == j)
                assert(s > 0);
            l[i][j] = i == j ? sqrt(s) : s / l[j][j];
        }
}

static void conserve(void) {
    double volume = 0, mass = 0, first[3] = {0}, tensor[3][3] = {0};
    for (unsigned i = 0; i < wall.count; i++) {
        const zfr_cell *c = wall.cell + i;
        closed(c);
        positive(c->inertia);
        assert(c->volume > 0 && c->mass == rho * c->volume);
        volume += c->volume;
        mass += c->mass;
        double r[3], rr = 0;
        for (int j = 0; j < 3; j++) {
            first[j] += c->mass * c->centroid.x[j];
            r[j] = c->centroid.x[j] - hi[j] / 2;
            rr += r[j] * r[j];
        }
        for (int j = 0; j < 3; j++)
            for (int k = 0; k < 3; k++)
                tensor[j][k] += c->inertia[j][k] + c->mass * ((j == k ? rr : 0) - r[j] * r[k]);
    }
    assert(fabs(volume - 6) < 1e-6);
    assert(fabs(mass - 6 * rho) < 1e-6);
    for (int j = 0; j < 3; j++) {
        assert(fabs(first[j] / mass - hi[j] / 2) < 1e-6);
        double a = hi[(j + 1) % 3], b = hi[(j + 2) % 3];
        for (int k = 0; k < 3; k++)
            assert(fabs(tensor[j][k] - (j == k ? 6 * rho * (a * a + b * b) / 12 : 0)) < 1e-5);
    }
}

static double distance2(zfr_vec p, zfr_vec s) {
    double d = 0;
    for (int j = 0; j < 3; j++) {
        double x = p.x[j] - s.x[j];
        d += x * x;
    }
    return d;
}

static void partition(void) {
    zfr_vec s[ZFR_CELLS];
    for (unsigned i = 0; i < ZFR_CELLS; i++)
        s[i] = (zfr_vec){{(i * 17 % 37 + .5) * 4 / 37, (i * 13 % 41 + .5) * 3 / 41,
                          (i * 7 % 43 + .5) * .5 / 43}};
    for (unsigned n = 16; n <= ZFR_CELLS; n += 16) {
        assert(zfr_partition(lo, hi, s, n, rho, &wall));
        assert(wall.count == n);
        conserve();
        for (unsigned i = 0; i < n; i++)
            for (unsigned j = 0; j < wall.cell[i].points; j++) {
                zfr_vec p = wall.cell[i].point[j];
                for (unsigned k = 0; k < n; k++)
                    assert(distance2(p, s[i]) <= distance2(p, s[k]) + 1e-11);
            }
        assert(zfr_partition(lo, hi, s, n, rho, &repeat));
        assert(zfr_digest(&wall) && zfr_digest(&wall) == zfr_digest(&repeat));
        repeat.cell[0].mass = nextafter(repeat.cell[0].mass, INFINITY);
        assert(zfr_digest(&wall) != zfr_digest(&repeat));
    }
}

static void collapse(void) {
    zfr_vec sites[] = {{{1, .5, .25}}, {{3, .5, .25}}, {{1, 2, .25}}, {{3, 2, .25}}};
    assert(zfr_partition(lo, hi, sites, 4, rho, &wall));
    conserve();
    zfr_graph g = {.count = 4,
                   .flags = {ZFR_ANCHORED, ZFR_ANCHORED},
                   .bonds = 3,
                   .bond = {{0, 2, 50, false}, {1, 3, 50, false}, {2, 3, 100, false}}};
    const double p[] = {3, 4, 0};
    assert(zfr_impact(&wall, &g, 2, p, .1));
    assert(!g.bond[0].broken);
    assert(zfr_impact(&wall, &g, 2, p, .08));
    assert(g.bond[0].broken && !g.detached[2]);
    assert(zfr_impact(&wall, &g, 3, p, .08));
    assert(g.bond[1].broken && !g.bond[2].broken);
    assert(g.island[2] == g.island[3]);
    for (unsigned i = 0; i < 4; i++)
        assert(g.detached[i] == (i >= 2));
    for (int k = 0; k < 3; k++) {
        double momentum = 0;
        for (unsigned i = 0; i < 4; i++)
            momentum += wall.cell[i].mass * g.velocity[i].x[k];
        assert(fabs(momentum - p[k]) < 1e-12);
    }
    double old = g.velocity[2].x[0];
    assert(zfr_impact(&wall, &g, 3, p, .01));
    assert(g.island[2] != g.island[3]);
    assert(g.velocity[2].x[0] == old);
    assert(g.velocity[3].x[0] > old);
}

static void invalid(void) {
    zfr_vec s[2] = {{{1, 1, .25}}, {{1, 1, .25}}};
    assert(!zfr_partition(lo, hi, s, 2, rho, &wall));
    assert(!zfr_partition(NULL, hi, s, 1, rho, &wall));
    assert(!zfr_partition(lo, hi, NULL, 1, rho, &wall));
    assert(!zfr_partition(lo, hi, s, 1, rho, NULL));
    assert(!zfr_partition(lo, hi, s, 0, rho, &wall));
    assert(!zfr_partition(lo, hi, s, ZFR_CELLS + 1, rho, &wall));
    assert(!zfr_partition(lo, hi, s, 1, 0, &wall));
    assert(!zfr_partition(lo, hi, s, 1, INFINITY, &wall));
    double bad[] = {4, 0, .5};
    assert(!zfr_partition(lo, bad, s, 1, rho, &wall));
    bad[1] = NAN;
    assert(!zfr_partition(lo, bad, s, 1, rho, &wall));
    s[0].x[1] = NAN;
    assert(!zfr_partition(lo, hi, s, 1, rho, &wall));
    assert(!zfr_partition(lo, hi, wall.cell[0].point, 1, rho, &wall));
    assert(!zfr_digest(NULL));
}

static void invalid_graph(void) {
    zfr_graph g = {.count = 4, .bonds = 1, .bond = {{0, 4, 1, false}}};
    assert(!zfr_impact(&wall, &g, 0, hi, 1));
    g.bond[0].b = 1;
    assert(!zfr_impact(&wall, &g, 4, hi, 1));
    assert(!zfr_impact(&wall, &g, 0, hi, 0));
    assert(!zfr_impact(&wall, &g, 0, g.velocity[0].x, 1));
    assert(!zfr_impact(&wall, &g, 0, NULL, 1));
    assert(!zfr_impact(&wall, &g, 0, (double[]){NAN, 0, 1}, 1));
    g.bonds = ZFR_BONDS + 1;
    assert(!zfr_impact(&wall, &g, 0, hi, 1));
}

static void ranges(void) {
    zfr_graph g = {.count = 4, .flags = {ZFR_ANCHORED}};
    assert(zfr_impact(&wall, &g, 0, (double[]){DBL_MAX, DBL_MAX, 0}, 2));
    assert(g.detached[1] && g.velocity[1].x[0] == 0);
    zfr_vec site = {{1, 1, .25}};
    assert(zfr_partition(lo, hi, &site, 1, 1e-150, &wall));
    assert(zfr_partition(lo, hi, &site, 1, 1e150, &wall));
    double x = 0x1p52;
    zfr_vec s[] = {{{x + 2, 0, 0}}, {{x + 3, 0, 0}}};
    assert(!zfr_partition((double[]){x, 0, 0}, (double[]){x + 8, 1, 1}, s, 2, rho, &wall));
}

int main(void) {
    invalid();
    partition();
    collapse();
    invalid_graph();
    ranges();
    puts("zfracture checks passed");
    return 0;
}
