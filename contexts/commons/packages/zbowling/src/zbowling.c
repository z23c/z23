// SPDX-License-Identifier: Apache-2.0
#include "internal.h"

static V tensor(const Body *b, V a, bool inverse) {
    V u = rotate(b, a, -1), i = read3(b->inertia);
    if (inverse) i = (V){1 / i.x, 1 / i.y, 1 / i.z};
    return rotate(b, (V){u.x * i.x, u.y * i.y, u.z * i.z}, 1);
}

// Holding world L fixed integrates I dw/dt = -w cross L during free flight.
static void drift(Body *b) {
    V w = read3(b->omega), L = tensor(b, w, false);
    V mid = add(w, mul(tensor(b, cross(w, L), true), -.5 * tick));
    V q = read3(b->quat + 1), half = mul(mid, .5 * tick);
    double s = b->quat[0] - dot(half, q);
    q = add(q, add(mul(half, b->quat[0]), cross(half, q)));
    double scale = 1 / sqrt(s * s + dot(q, q));
    b->quat[0] = s * scale;
    put(b->quat + 1, mul(q, scale));
    put(b->omega, tensor(b, L, true));
    b->vel[1] -= 9.80665 * tick;
    put(b->pos, add(read3(b->pos), mul(read3(b->vel), tick)));
}

static V speed_at(const Body *b, V r) {
    return b ? add(read3(b->vel), cross(read3(b->omega), r)) : (V){0};
}

double zbwl_compliance(const Body *b, V r, V n) {
    if (!b) return 0;
    V t = cross(r, n);
    return 1 / b->mass + dot(t, tensor(b, t, true));
}

void zbwl_push(Body *b, V r, V j) {
    if (!b) return;
    put(b->vel, add(read3(b->vel), mul(j, 1 / b->mass)));
    put(b->omega, add(read3(b->omega), tensor(b, cross(r, j), true)));
}

// Normal points toward a. A null second body represents a fixed plane.
static bool contact(Body *a, Body *b, V ra, V rb, V n, double e, double mu) {
    double vn = dot(sub(speed_at(a, ra), speed_at(b, rb)), n);
    if (vn >= 0) return false;
    double j = -(1 + e) * vn / (zbwl_compliance(a, ra, n) + zbwl_compliance(b, rb, n));
    zbwl_push(a, ra, mul(n, j));
    zbwl_push(b, rb, mul(n, -j));
    V v = sub(speed_at(a, ra), speed_at(b, rb));
    V t = sub(v, mul(n, dot(v, n)));
    double slip = norm(t);
    if (slip > 1e-12) {
        t = mul(t, 1 / slip);
        double f = fmin(mu * j, slip / (zbwl_compliance(a, ra, t) + zbwl_compliance(b, rb, t)));
        zbwl_push(a, ra, mul(t, -f));
        zbwl_push(b, rb, mul(t, f));
    }
    return true;
}

void zbwl_rack(Lane *l) {
    if (!l) return;
    int n = 0;
    for (int row = 0; row < 4; row++)
        for (int j = 0; j <= row; j++)
            l->pins[n++] = (Body){.pos = {(j - row * .5) * .3048, .147, 18.288 + row * .1524 * sqrt(3)},
                                  .quat = {1},
                                  .mass = 1.53,
                                  .inertia = {.0183099, .00173467, .0183099}};
}

bool zbwl_init(Lane *l, zbwl_oil_pattern pattern, zbwl_ball_spec spec) {
    if (!l || (unsigned)pattern > 3 || !between(spec.mass, 5.44, 7.26) || !between(spec.rg, 2.46, 2.80) ||
        !between(spec.differential, 0, .060))
        return false;
    *l = (Lane){.pattern = pattern, .ball = {.mass = spec.mass, .quat = {1}, .pos = {0, .109, 0}}};
    for (int k = 0; k < 3; k++) {
        double r = .0254 * (spec.rg + spec.differential * (k == 1 ? .35 : .5 * k));
        l->ball.inertia[k] = spec.mass * r * r;
    }
    l->cover = zbwl_design(ZBWL_MAT_REACTIVE_HYBRID, ZBWL_CORE_SPHERE).cover;
    l->physics = (zbwl_ball_physics){.mass = spec.mass, .rg = spec.rg,
        .differential = spec.differential, .intermediate_differential = .65 * spec.differential};
    for (int i = 0; i < 3; i++) {
        l->physics.R_p[i][i] = 1;
        l->physics.I[i][i] = l->physics.moments[i] = l->ball.inertia[i];
    }
    zbwl_rack(l);
    return true;
}

bool zbwl_launch_ball(Lane *l, double x, double aim, double speed, double rpm, double rot, double tilt) {
    if (!l || !l->ball.mass || !between(x, -.527, .527) || !between(aim, -1.57, 1.57) ||
        !between(speed, .01, 30) || !between(rpm, -1500, 1500) || !between(rot, -180, 180) ||
        !between(tilt, -90, 90))
        return false;
    Body *b = &l->ball;
    double a = aim + rot * deg, w = rpm * 6 * deg;
    put(b->pos, (V){x, radius, 0});
    put(b->vel, (V){speed * sin(aim), 0, speed * cos(aim)});
    put(b->omega, (V){w * cos(tilt * deg) * cos(a), w * sin(tilt * deg), -w * cos(tilt * deg) * sin(a)});
    b->quat[0] = 1;
    put(b->quat + 1, (V){0});
    l->active = true;
    l->gutter = false;
    l->ball_hits = l->pin_hits = l->kickbacks = 0;
    return true;
}

// Overlapping spheres trace foot, belly, neck and crown along local Y.
static const double height[] = {-.117, -.082, -.025, .026, .072, .116, .16, .202};
static const double size[] = {.030, .052, .0605, .048, .030, .024, .031, .032};

static void plane(Lane *l, Body *p, V n, double limit, double bounce) {
    V axis = rotate(p, up, 1);
    double projection = dot(axis, n);
    V radial = sub(mul(axis, projection), n);
    V r = mul(axis, -.147);
    if (norm(radial) > 1e-10) r = add(r, mul(radial, .0286 / norm(radial)));
    for (int i = 0; i < 8; i++) {
        V s = sub(mul(axis, height[i]), mul(n, size[i]));
        if (dot(s, n) < dot(r, n)) r = s;
    }
    double depth = limit - dot(add(read3(p->pos), r), n);
    if (depth <= 0) return;
    put(p->pos, add(read3(p->pos), mul(n, depth)));
    if (contact(p, NULL, r, (V){0}, n, bounce, .26) && bounce > 0) l->kickbacks++;
}

static void pair(Lane *l, Body *a, Body *b) {
    V delta = sub(read3(a->pos), read3(b->pos));
    if (dot(delta, delta) > .23) return;
    bool ball = a == &l->ball;
    V u = rotate(a, up, 1), v = rotate(b, up, 1), n = {0}, ra = {0};
    double depth = 0;
    for (int i = 0; i < (ball ? 1 : 8); i++) {
        V offset = mul(u, ball ? 0 : height[i]);
        double r = ball ? radius : size[i];
        for (int j = 0; j < 8; j++) {
            V d = sub(add(delta, offset), mul(v, height[j]));
            double dist = norm(d), overlap = r + size[j] - dist;
            if (overlap <= depth || dist < 1e-12) continue;
            depth = overlap;
            n = mul(d, 1 / dist);
            ra = sub(offset, mul(n, r - .5 * depth));
        }
    }
    if (depth == 0) return;
    if (contact(a, b, ra, add(delta, ra), n, ball ? .65 : .52, .18)) {
        if (ball)
            l->ball_hits++;
        else
            l->pin_hits++;
    }
    V correction = mul(n, depth / (a->mass + b->mass));
    put(a->pos, add(read3(a->pos), mul(correction, b->mass)));
    put(b->pos, sub(read3(b->pos), mul(correction, a->mass)));
}

static bool on_deck(const Body *p) {
    return p->pos[2] <= 19.2 && fabs(p->pos[0]) <= .75;
}

static void advance(Lane *l) {
    if (l->active) {
        zbwl_floor_half(l);
        zbwl_spin(&l->ball);
        put(l->ball.pos, add(read3(l->ball.pos), mul(read3(l->ball.vel), tick)));
        zbwl_floor_half(l);
    }
    for (int i = 0; i < 10; i++) {
        Body *p = l->pins + i;
        if (!on_deck(p)) continue;
        drift(p);
        plane(l, p, up, 0, 0);
        if (p->pos[2] >= 18) plane(l, p, (V){p->pos[0] > 0 ? -1 : 1, 0, 0}, -.68, .58);
    }
    for (int i = 0; i < 10; i++) {
        Body *p = l->pins + i;
        if (!on_deck(p)) continue;
        if (l->active) pair(l, &l->ball, p);
        for (int j = 0; j < i; j++)
            if (on_deck(l->pins + j)) pair(l, p, l->pins + j);
    }
}

bool zbwl_step(Lane *l, double dt) {
    if (!l || !l->ball.mass || !between(dt, 0, 10)) return false;
    double ticks = l->remainder + dt * 480;
    int steps = (int)floor(ticks + 1e-10);
    l->remainder = ticks - steps;
    while (steps-- > 0) advance(l);
    return true;
}

int zbwl_pins_standing(const Lane *l) {
    int count = 0;
    if (l)
        for (int i = 0; i < 10; i++)
            if (on_deck(l->pins + i) && rotate(l->pins + i, up, 1).y > cos(11 * deg)) count++;
    return count;
}

static int tenth(zbwl_game *g, int i);

static int frames(zbwl_game *g) {
    int i = 0;
    g->score = 0;
    for (int f = 0; f < 9; f++) {
        if (i >= g->count) return 10;
        int first = g->rolls[i];
        if (first != 10 && i + 1 == g->count) return 10 - first;
        int sum = first + (i + 1 < g->count ? g->rolls[i + 1] : 0);
        if (first == 10 || sum == 10) {
            if (i + 2 < g->count) g->score += sum + g->rolls[i + 2];
        } else
            g->score += sum;
        i += first == 10 ? 1 : 2;
    }
    return tenth(g, i);
}

static int tenth(zbwl_game *g, int i) {
    int *r = g->rolls + i, n = g->count - i;
    for (int j = 0; j < n; j++) g->score += r[j];
    g->complete = n == 3 || (n == 2 && r[0] + r[1] < 10);
    if (n == 1 && r[0] < 10) return 10 - r[0];
    if (n == 2 && r[0] == 10 && r[1] < 10) return 10 - r[1];
    return 10;
}

bool zbwl_score_roll(zbwl_game *g, int down) {
    if (!g || g->complete || g->count < 0 || g->count >= 21 || down < 0 || down > 10) return false;
    zbwl_game next = *g;
    if (down > frames(&next) || next.complete) return false;
    next.rolls[next.count++] = down;
    frames(&next);
    *g = next;
    return true;
}

static uint64_t mix(uint64_t h, const void *data, size_t n) {
    const unsigned char *p = data;
    while (n--) h = (h ^ *p++) * UINT64_C(1099511628211);
    return h;
}

uint64_t zbwl_digest(const Lane *l) {
    if (!l) return 0;
    uint64_t h = UINT64_C(14695981039346656037);
#define FIELD(f) h = mix(h, &l->f, sizeof l->f)
    FIELD(ball);
    FIELD(pins);
    FIELD(oil);
    FIELD(remainder);
    FIELD(pickup);
    FIELD(physics);
    FIELD(cover);
    FIELD(oil_ball);
    FIELD(absorbed);
    FIELD(friction);
    FIELD(torque_cm);
    FIELD(pattern);
    FIELD(active);
    FIELD(gutter);
    FIELD(ball_hits);
    FIELD(pin_hits);
    FIELD(kickbacks);
#undef FIELD
    return h;
}
