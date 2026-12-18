// SPDX-License-Identifier: Apache-2.0
#include "internal.h"

static double clip(double u) {
    return fmax(0, fmin(1, u));
}

static double smooth(double u) {
    u = clip(u);
    return u * u * (3 - 2 * u);
}


static double film(const Lane *l, double x, double z) {
    static const double end[] = {12.2, 12.2, 10.7, 13.7};
    double length = end[l->pattern];
    double center = 1 - smooth((fabs(x - .006) - .239) / .073);
    double edge = l->pattern == ZBWL_OIL_LONG ? .55 : .12;
    double density = l->pattern == ZBWL_OIL_SPORT_FLAT ? 1 : edge + (1 - edge) * center;
    return density * (1 - smooth((z - length + .65) / .65));
}

double zbwl_oil_at(const Lane *l, double x, double z) {
    if (!l || !between(x, -.527, .527) || !between(z, 0, 19.2)) return 0;
    double u = 6 + 6 * x / .527, v = z * 19 / 19.2;
    int i = (int)fmin(u, 11), k = (int)fmin(v, 18);
    u -= i;
    v -= k;
    double a = (1 - u) * l->oil[i][k] + u * l->oil[i + 1][k];
    double b = (1 - u) * l->oil[i][k + 1] + u * l->oil[i + 1][k + 1];
    return clip(film(l, x, z) + (1 - v) * a + v * b);
}

typedef struct { int lon, lat; } Cell;

// Equal-area latitude bins make each cell represent the same film volume.
static Cell cell(V d) {
    double longitude = atan2(d.z, d.x) / (22.5 * deg);
    return (Cell){(int)floor(longitude + 16) % 16, (int)fmin(7, 8 * clip(.5 + .5 * d.y/norm(d)))};
}

double zbwl_ball_oil_at(const Lane *l, const double dir[3]) {
    if (!l || !dir) return 0;
    V d = read3(dir);
    if (!(norm(d) > 0) || !isfinite(norm(d))) return 0;
    Cell c = cell(d);
    return l->oil_ball[c.lon][c.lat];
}

static void absorb(Lane *l, double dt) {
    double decay = exp(-l->cover.absorption * dt);
    double total = 0;
    for (int i = 0; i < 16; i++)
        for (int j = 0; j < 8; j++) {
            l->oil_ball[i][j] *= decay;
            total += l->oil_ball[i][j];
        }
    l->absorbed += l->pickup - total;
    l->pickup = total;
}

static void exchange_film(Lane *l, double *patch, double oil, double dt) {
    double x = l->ball.pos[0], z = l->ball.pos[2];
    if (z < 0) return;
    int i = (int)round(6 + 6 * x / .527), k = (int)round(z * 19 / 19.2);
    double change = dt * (3 * oil * (1 - *patch) - 8 * *patch * (1 - oil));
    *patch += change;
    l->pickup += change;
    // Lane samples span much more area than a surface cell.
    l->oil[i][k] -= .013 * change;
}

static void friction(Lane *l, V arm, double dt) {
    Body *b = &l->ball;
    V slip = add(read3(b->vel), cross(read3(b->omega), arm));
    slip.y = 0;
    double speed = norm(slip);
    Cell c = cell(rotate(b, arm, -1));
    double *patch = &l->oil_ball[c.lon][c.lat];
    double oil = zbwl_oil_at(l, b->pos[0], b->pos[2]);
    double wet = oil + (1 - oil) * .45 * *patch;
    zbwl_cover m = l->cover;
    double mu = m.mu_dry + wet * (m.mu_oil - m.mu_dry);
    l->friction = mu * pow(1500 / m.grit, .12) * (1 + .12 / (1 + 25 * speed * speed));
    exchange_film(l, patch, oil, dt);
    if (speed < 1e-12) return;
    V t = mul(slip, 1 / speed);
    double j = fmin(l->friction * b->mass * 9.80665 * dt, speed / zbwl_compliance(b, arm, t));
    zbwl_push(b, arm, mul(t, -j));
}

static void imbalance(Lane *l, double dt) {
    Body *b = &l->ball;
    double cm[3];
    for (int i = 0; i < 3; i++) {
        cm[i] = 0;
        for (int j = 0; j < 3; j++) cm[i] += l->physics.R_p[j][i] * l->physics.r_cm[j];
    }
    V r = rotate(b, read3(cm), 1), weight = mul(up, -9.80665 * b->mass);
    put(l->torque_cm, cross(r, weight));
    V torque = rotate(b, read3(l->torque_cm), -1);
    V dw = {torque.x/b->inertia[0], torque.y/b->inertia[1], torque.z/b->inertia[2]};
    put(b->omega, add(read3(b->omega), mul(rotate(b, dw, 1), dt)));
}

void zbwl_floor_half(Lane *l) {
    Body *b = &l->ball;
    double dt = .5 * tick;
    if (fabs(b->pos[0]) > .527) l->gutter = true;
    if (b->pos[2] > 19.2 || l->gutter) {
        l->active = false;
        return;
    }
    absorb(l, dt);
    b->vel[1] -= 9.80665 * dt;
    if (b->pos[1] > radius || b->vel[1] > 0) return;
    b->pos[1] = radius;
    b->vel[1] = 0;
    imbalance(l, dt);
    friction(l, mul(up, -radius), dt);
}
