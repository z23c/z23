// SPDX-License-Identifier: Apache-2.0
#include "internal.h"

typedef zbwl_ball_physics Physics;
typedef zbwl_construction Design;
static const double pi = 3.141592653589793;

zbwl_construction zbwl_design(zbwl_material m, zbwl_core core) {
    static const zbwl_cover covers[] = {
        {1190, 4000, .085, .009, .001, .008},
        {1210, 1000, .205, .024, .015, .010},
        {1240, 500, .32, .058, 2.4, .012},
        {1190, 3000, .235, .032, .45, .011},
        {1220, 1500, .25, .040, 1.1, .011}
    };
    if ((unsigned)m >= 5) return (Design){0};
    return (Design){.cover = covers[m], .core = core, .filler_density = 1100,
        .core_density = 3100, .slug_pos = {.012, .009, -.008},
        .slug_radius = core == ZBWL_CORE_MASS_BIAS ? .011 : 0, .slug_density = 17500};
}

// Accumulate about the geometric center. r_cm stores first moments until finalization.
static void translate(Physics *p, double mass, V center) {
    double r[3];
    put(r, center);
    for (int i = 0; i < 3; i++)
        for (int j = 0; j < 3; j++)
            p->I[i][j] += mass * ((i == j ? dot(center, center) : 0) - r[i] * r[j]);
}

static void volume(Physics *p, double mass, V center) {
    p->mass += mass;
    put(p->r_cm, add(read3(p->r_cm), mul(center, mass)));
    translate(p, mass, center);
}

static void block(Physics *p, V a, V center, double density) {
    double m = 4 * pi / 3 * a.x * a.y * a.z * density;
    volume(p, m, center);
    p->I[0][0] += m * (a.y * a.y + a.z * a.z) / 5;
    p->I[1][1] += m * (a.x * a.x + a.z * a.z) / 5;
    p->I[2][2] += m * (a.x * a.x + a.y * a.y) / 5;
}

static void sphere(Physics *p, double r, V center, double density) {
    block(p, (V){r,r,r}, center, density);
}

static V axes(zbwl_core core) {
    if (core == ZBWL_CORE_SPHERE) return (V){.045,.045,.045};
    if (core == ZBWL_CORE_LIGHTBULB) return (V){.04,.04,.04};
    return (V){.067,.044,.030};
}

static bool interior(Physics *p, const Design *d) {
    double contrast = d->core_density - d->filler_density;
    V a = axes(d->core);
    block(p, a, (V){0}, contrast);
    if (d->core == ZBWL_CORE_LIGHTBULB)
        sphere(p, .018, mul(up, -.058), contrast);
    if (d->slug_radius == 0) return true;
    V c = read3(d->slug_pos);
    // Require the entire inclusion inside the dense block.
    double offset = norm((V){c.x/a.x, c.y/a.y, c.z/a.z});
    if (!between(d->slug_density, 1, 23000) || !(d->slug_radius > 0) ||
        !(offset + d->slug_radius / a.z <= 1)) return false;
    sphere(p, d->slug_radius, c, d->slug_density - d->core_density);
    return true;
}

static void bore(Physics *p, V axis, double r, double start, double h, double density) {
    double m = -pi * r * r * h * density;
    double transverse = m * (3 * r * r + h * h) / 12, axial = m * r * r / 2;
    double u[3];
    put(u, axis);
    volume(p, m, mul(axis, radius - start - h / 2));
    for (int i = 0; i < 3; i++)
        for (int j = 0; j < 3; j++)
            p->I[i][j] += (i == j ? transverse : 0) + (axial - transverse) * u[i] * u[j];
}

static bool drill(Physics *p, const Design *d) {
    V u[3], a = axes(d->core);
    for (unsigned i = 0; i < d->hole_count; i++) {
        const zbwl_hole *b = d->holes + i;
        double r = b->diameter_m / 2, h = b->depth_m;
        V v = read3(b->pos_surface_dir);
        if (!between(r, .001, .02) || !between(h, .001, .1) || !between(norm(v), 1e-12, 1e12))
            return false;
        u[i] = v = mul(v, 1 / norm(v));
        double limit = norm((V){v.x*a.x, v.y*a.y, v.z*a.z});
        if (d->core == ZBWL_CORE_LIGHTBULB) limit = fmax(limit, .018 - .058*v.y);
        if (radius - h < limit) return false;
        for (unsigned j = 0; j < i; j++) {
            double inner = radius - fmax(h, d->holes[j].depth_m);
            if (inner * norm(sub(v, u[j])) < r + d->holes[j].diameter_m / 2) return false;
        }
        double shell = fmin(d->cover.thickness_m, h);
        bore(p, v, r, 0, shell, d->cover.density);
        bore(p, v, r, shell, h - shell, d->filler_density);
    }
    return true;
}

static void turn(double *x, double *y, double c, double s) {
    double t = c * *x - s * *y;
    *y = s * *x + c * *y;
    *x = t;
}

static void diagonalize(Physics *p) {
    double a[3][3];
    for (int i = 0; i < 3; i++) {
        p->R_p[i][i] = 1;
        for (int j = 0; j < 3; j++) a[i][j] = p->I[i][j];
    }
    for (int step = 0; step < 36; step++) {
        int i = step % 3, j = (i + 1) % 3;
        if (fabs(a[i][j]) < 1e-18) continue;
        double angle = .5 * atan2(2 * a[i][j], a[j][j] - a[i][i]);
        double c = cos(angle), s = sin(angle);
        for (int k = 0; k < 3; k++) {
            turn(&a[k][i], &a[k][j], c, s);
            turn(&p->R_p[k][i], &p->R_p[k][j], c, s);
        }
        for (int k = 0; k < 3; k++) turn(&a[i][k], &a[j][k], c, s);
    }
    for (int k = 0; k < 3; k++) p->moments[k] = a[k][k];
    for (int i = 0; i < 2; i++)
        for (int j = i + 1; j < 3; j++) {
            if (p->moments[i] <= p->moments[j]) continue;
            double m = p->moments[i];
            p->moments[i] = p->moments[j];
            p->moments[j] = m;
            for (int k = 0; k < 3; k++) turn(&p->R_p[k][i], &p->R_p[k][j], 0, 1);
        }
}

static bool valid_cover(zbwl_cover c) {
    return between(c.density, 500, 2500) && between(c.thickness_m, .001, .03) &&
        between(c.grit, 500, 4000) && between(c.mu_oil, 0, c.mu_dry) &&
        between(c.mu_dry, 0, 1) && between(c.absorption, 0, 100);
}

bool zbwl_build_ball_physics(Physics *out, const Design *d) {
    if (!out || !d || (unsigned)d->core > 3 || !valid_cover(d->cover) || d->hole_count > 3 ||
        !between(d->core_density, 2000, 3600) || !between(d->filler_density, 100, 2000)) return false;
    Physics p = {0};
    sphere(&p, radius, (V){0}, d->cover.density);
    sphere(&p, radius - d->cover.thickness_m, (V){0}, d->filler_density - d->cover.density);
    if (!interior(&p, d) || !drill(&p, d)) return false;
    V cm = mul(read3(p.r_cm), 1 / p.mass);
    put(p.r_cm, cm);
    translate(&p, -p.mass, cm);
    diagonalize(&p);
    if (!(p.moments[0] > 0)) return false;
    double high = sqrt(p.moments[2] / p.mass) / .0254;
    p.rg = sqrt(p.moments[0] / p.mass) / .0254;
    p.differential = high - p.rg;
    p.intermediate_differential = high - sqrt(p.moments[1] / p.mass) / .0254;
    *out = p;
    return true;
}

bool zbwl_init_physical(Lane *l, zbwl_oil_pattern pattern, const Design *d) {
    Physics p;
    if (!zbwl_build_ball_physics(&p, d) || !zbwl_init(l, pattern, ZBWL_DEFAULT_BALL)) return false;
    l->cover = d->cover;
    l->physics = p;
    l->ball.mass = p.mass;
    put(l->ball.inertia, read3(p.moments));
    return true;
}

// Right multiply by a body rotation. Its inverse transports momentum.
static void compose(double q[4], V u, double half) {
    V v = read3(q + 1), r = mul(u, sin(half));
    double c = cos(half), w = q[0];
    q[0] = c * w - dot(v, r);
    put(q + 1, add(add(mul(v, c), mul(r, w)), cross(v, r)));
}

static void flow(double q[4], double L[3], int k, double scale) {
    double angle = scale * L[k];
    double u[3] = {0};
    u[k] = 1;
    compose(q, read3(u), .5 * angle);
    turn(&L[(k+1)%3], &L[(k+2)%3], cos(angle), -sin(angle));
}

void zbwl_hamiltonian_free_step(double q[4], double L[3], const double m[3], double dt) {
    // Factor out the commuting spherical Hamiltonian |L|²/(2 I2).
    // Only the small differences in inverse moments enter the split error.
    V v = read3(L);
    double n = norm(v), base = 1 / m[1];
    if (n == 0) return;
    compose(q, mul(v, 1/n), .5 * dt * n * base);
    double x = .5 * dt * (1/m[0] - base), z = dt * (1/m[2] - base);
    flow(q, L, 0, x);
    flow(q, L, 2, z);
    flow(q, L, 0, x);
    v = read3(q+1);
    double scale = 1 / sqrt(q[0]*q[0] + dot(v,v));
    q[0] *= scale;
    put(q+1, mul(v, scale));
}

void zbwl_spin(Body *b) {
    double L[3];
    put(L, rotate(b, read3(b->omega), -1));
    for (int i = 0; i < 3; i++) L[i] *= b->inertia[i];
    zbwl_hamiltonian_free_step(b->quat, L, b->inertia, tick);
    for (int i = 0; i < 3; i++) L[i] /= b->inertia[i];
    put(b->omega, rotate(b, read3(L), 1));
}
