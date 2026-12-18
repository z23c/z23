/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zdeform/zdeform.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #expr); exit(EXIT_FAILURE); \
} } while (0)

static uint64_t digest = UINT64_C(14695981039346656037);

static void sample(double x) {
    CHECK(isfinite(x));
    unsigned char bytes[sizeof x];
    memcpy(bytes, &x, sizeof x);
    for (size_t i = 0; i < sizeof x; ++i) {
        digest ^= bytes[i];
        digest *= UINT64_C(1099511628211);
    }
}

static void record(const struct zdef_world *w) {
    for (size_t i = 0; i < w->particle_count; ++i) {
        const struct zdef_particle *p = &w->particles[i];
        for (unsigned k = 0; k < 3; ++k) {
            sample(p->pos[k]);
            sample(p->prev_pos[k]);
            sample(p->vel[k]);
        }
    }
    sample((double)w->broken_count);
}

static double length(const struct zdef_particle *p, size_t a, size_t b) {
    double sum = 0;
    for (unsigned k = 0; k < 3; ++k) {
        double dx = p[a].pos[k] - p[b].pos[k];
        sum += dx*dx;
    }
    return sqrt(sum);
}

static void edge(struct zdef_world *w, size_t a, size_t b) {
    CHECK(zdef_add_distance(w, a, b, length(w->particles, a, b), 1e-7, 0));
}

static void cloth(void) {
    struct zdef_world w;
    struct zdef_particle p[16] = {0};
    struct zdef_constraint c[42];
    for (size_t i = 0; i < 16; ++i) {
        p[i].pos[0] = (i%4)*0.25;
        p[i].pos[1] = 2;
        p[i].pos[2] = (i/4)*0.25;
        p[i].inv_mass = i >= 4;
    }
    CHECK(zdef_init(&w, p, 16, c, 42));
    for (size_t i = 0; i < 16; ++i) {
        if (i%4) edge(&w, i-1, i);
        if (i >= 4) edge(&w, i-4, i);
        if (i >= 4 && i%4) {
            edge(&w, i-5, i);
            edge(&w, i-4, i-1);
        }
    }
    CHECK(w.count == 42);
    w.damping = 2;
    for (unsigned frame = 0; frame < 120; ++frame) {
        double left = p[12].pos[1], right = p[15].pos[1];
        CHECK(zdef_step(&w, 1.0/60, 4));
        record(&w);
        for (size_t i = 0; i < 4; ++i) {
            CHECK(p[i].pos[0] == i*0.25);
            CHECK(p[i].pos[1] == 2 && p[i].pos[2] == 0);
        }
        for (size_t i = 0; i < w.count; ++i) {
            double len = length(p, c[i].index[0], c[i].index[1]);
            CHECK(fabs(len/c[i].rest - 1) < 0.02);
        }
        CHECK(fabs(left - p[12].pos[1]) < 0.08);
        CHECK(fabs(right - p[15].pos[1]) < 0.08);
    }
    CHECK(p[12].pos[1] < 1.4 && p[15].pos[1] < 1.4);
}

static void cable(void) {
    struct zdef_world w;
    struct zdef_particle p[2] = { {.inv_mass=0}, {.pos={1.04,0,0}, .inv_mass=1} };
    struct zdef_constraint c[1];
    CHECK(zdef_init(&w, p, 2, c, 1));
    w.gravity[1] = 0;
    CHECK(zdef_add_distance(&w, 0, 1, 1, 0.01, 0.05));
    CHECK(zdef_step(&w, 0.1, 1));
    CHECK(fabs(p[1].pos[0]-1.02) < 1e-12 && !c[0].broken);
    p[1].vel[0] = 0;
    p[1].pos[0] = 1.06;
    CHECK(zdef_step(&w, 0.1, 4));
    CHECK(c[0].broken && w.broken_count == 1 && p[1].pos[0] == 1.06);
    p[1].pos[0] = 0.99;
    CHECK(zdef_step(&w, 0.1, 4));
    CHECK(c[0].broken && w.broken_count == 1 && p[1].pos[0] == 0.99);
    record(&w);
}

/* Independent determinant, six times the signed volume. */
static double det(const struct zdef_particle p[4]) {
    double m[3][3];
    for (unsigned i = 0; i < 3; ++i)
        for (unsigned j = 0; j < 3; ++j)
            m[i][j] = p[i+1].pos[j] - p[0].pos[j];
    double sum = 0;
    for (unsigned i = 0; i < 3; ++i) {
        unsigned j = (i+1)%3, k = (i+2)%3;
        sum += m[0][i]*(m[1][j]*m[2][k] - m[1][k]*m[2][j]);
    }
    return sum;
}

static void tetrahedron(bool reverse) {
    struct zdef_world w;
    struct zdef_particle p[4] = {
        {.pos={0,1,0}, .inv_mass=1}, {.pos={1,1,0}, .inv_mass=1},
        {.pos={0,2,0}, .inv_mass=1}, {.pos={0,1,1}, .inv_mass=1}
    };
    struct zdef_constraint c[7];
    CHECK(zdef_init(&w, p, 4, c, 7));
    CHECK(zdef_add_tet_volume(&w, 0, reverse ? 2 : 1, reverse ? 1 : 2, 3, 0));
    CHECK(fabs(c[0].rest*6 - (reverse ? -1 : 1)) < 1e-14);
    w.gravity[1] = 0;
    CHECK(zdef_step(&w, 0.1, 1));
    CHECK(det(p) == 1);
    p[2].pos[1] += 0.15;
    CHECK(zdef_step(&w, 0.1, 1));
    CHECK(fabs(det(p)-1) < 1e-12);
    record(&w);
    w.gravity[1] = -9.81;
    for (size_t i = 0; i < 4; ++i)
        for (size_t j = 0; j < i; ++j) edge(&w, i, j);
    CHECK(zdef_set_ground(&w, 0, 0.6));
    w.damping = 1;
    bool touched = false;
    for (unsigned frame = 0; frame < 240; ++frame) {
        CHECK(zdef_step(&w, 1.0/60, 8));
        record(&w);
        CHECK(fabs(det(p)-1) < 0.02);
        for (size_t i = 0; i < 4; ++i) {
            CHECK(p[i].pos[1] >= 0);
            if (p[i].pos[1] == 0) touched = true;
        }
    }
    CHECK(touched);
    for (size_t i = 0; i < 4; ++i)
        for (unsigned j = 0; j < 3; ++j) CHECK(fabs(p[i].vel[j]) < 0.05);
}

static void friction(void) {
    struct zdef_world w;
    struct zdef_particle p = {.vel={3,0,4}, .inv_mass=1};
    CHECK(zdef_init(&w, &p, 1, NULL, 0));
    w.damping = 0;
    CHECK(zdef_set_ground(&w, 0, 0.5));
    CHECK(zdef_step(&w, 0.1, 1));
    CHECK(p.pos[1] == 0 && p.vel[1] == 0);
    CHECK(fabs(hypot(p.vel[0], p.vel[2]) - (5 - 0.4905)) < 1e-12);
    record(&w);
}

static void invalid(void) {
    struct zdef_world w;
    struct zdef_particle p[4] = {0};
    struct zdef_constraint c[1];
    p[0].inv_mass = -1;
    CHECK(!zdef_init(&w, p, 4, c, 1));
    CHECK(!w.particles && !w.particle_count && !w.capacity);
    p[0].inv_mass = 1;
    CHECK(zdef_init(&w, p, 4, c, 1));
    CHECK(!zdef_add_distance(&w, 0, 4, 1, 0, 0));
    CHECK(!zdef_add_distance(&w, 0, 1, 1, -1, 0));
    CHECK(!zdef_add_distance(&w, 0, 1, NAN, 0, 0));
    CHECK(!zdef_add_distance(&w, 0, 1, 1, 0, INFINITY));
    CHECK(!zdef_add_tet_volume(&w, 0, 1, 2, 4, 0));
    CHECK(!zdef_add_tet_volume(&w, 0, 1, 2, 3, 0));
    CHECK(!zdef_set_ground(&w, INFINITY, 1));
    CHECK(!zdef_set_ground(&w, 0, -1));
    CHECK(!w.count && !w.ground);
    CHECK(!zdef_step(&w, -1, 1));
    CHECK(!zdef_step(&w, NAN, 1));
    CHECK(!zdef_step(&w, 0.1, 0));
    CHECK(!zdef_step(&w, 0.1, ZDEF_MAX_SUBSTEPS+1));
    p[0].vel[0] = INFINITY;
    CHECK(!zdef_step(&w, 0.1, 1));
    p[0].vel[0] = 1e10;
    p[0].pos[0] = 4e9;
    CHECK(zdef_add_distance(&w, 0, 1, 1, 0, 0.05));
    CHECK(!zdef_add_distance(&w, 0, 2, 1, 0, 0));
    CHECK(!zdef_step(&w, 1, 2));
    CHECK(!c[0].broken && !w.broken_count && p[0].pos[0] == 4e9);
}

int main(void) {
    invalid();
    cable();
    friction();
    cloth();
    tetrahedron(false);
    tetrahedron(true);
    printf("zdeform FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
