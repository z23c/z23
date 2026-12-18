/* SPDX-License-Identifier: Apache-2.0 */
#include "zrep_internal.h"

double zrep_distance(zrep_vec a, zrep_vec b)
{
    return hypot(hypot(a.v[0] - b.v[0], a.v[1] - b.v[1]), a.v[2] - b.v[2]);
}

static zrep_frame *frame(zrep_history *h, uint32_t tick)
{
    return &h->frames[tick % ZREP_HISTORY];
}

void zrep_init(zrep_history *h, uint32_t tick, zrep_state state)
{
    h->tick = tick;
    h->count = 1;
    *frame(h, tick) = (zrep_frame){.state = state};
}

static zrep_state *advance(zrep_history *h, uint32_t tick, zrep_vec input, zrep_step step)
{
    zrep_frame *f = frame(h, tick);
    f->input = input;
    f->state = frame(h, tick - 1)->state;
    step(&f->state, input);
    return &f->state;
}

const zrep_state *zrep_predict(zrep_history *h, zrep_vec input, zrep_step step)
{
    if (!h || !step || !h->count || h->count > ZREP_HISTORY) return NULL;
    if (h->count < ZREP_HISTORY) ++h->count;
    return advance(h, ++h->tick, input, step);
}

static bool differs(zrep_state a, zrep_state b, double epsilon)
{
    if (a.flags != b.flags || zrep_distance(a.position, b.position) > epsilon ||
        zrep_distance(a.velocity, b.velocity) > epsilon) return true;
    double plus = 0, minus = 0;
    for (int i = 0; i < 4; ++i) {
        double x = a.rotation.v[i], y = b.rotation.v[i];
        plus += (x+y)*(x+y);
        minus += (x-y)*(x-y);
    }
    return 4 * asin(fmin(1, sqrt(fmin(plus, minus)) / 2)) > epsilon;
}

int zrep_reconcile(zrep_history *h, uint32_t ack, zrep_state authority,
                   double epsilon, zrep_step step)
{
    if (!h || !step || !isfinite(epsilon) || epsilon < 0) return -1;
    uint32_t age = h->tick - ack;
    if (age >= h->count || h->count > ZREP_HISTORY) return -1;
    h->count = age + 1;
    zrep_frame *f = frame(h, ack);
    if (!differs(f->state, authority, epsilon)) return 0;
    f->state = authority;
    for (uint32_t i = 1; i <= age; ++i)
        advance(h, ack + i, frame(h, ack + i)->input, step);
    return (int)age;
}

static zrep_rotation slerp(zrep_rotation a, zrep_rotation b, double t)
{
    double dot = 0;
    for (int i = 0; i < 4; ++i) dot += a.v[i] * b.v[i];
    double x = 1 - t, y = t;
    if (fabs(dot) < 0.99999999) {
        double angle = acos(fabs(dot));
        x = sin(x * angle) / sin(angle);
        y = sin(y * angle) / sin(angle);
    }
    if (dot < 0) y = -y;
    for (int i = 0; i < 4; ++i) a.v[i] = x*a.v[i] + y*b.v[i];
    zrep_normalize(&a);
    return a;
}

bool zrep_interpolate(zrep_state a, zrep_state b, double dt, double t, zrep_state *out)
{
    if (!out || !isfinite(dt) || dt <= 0 || !(t >= 0 && t <= 1)) return false;
    if (!zrep_normalize(&a.rotation) || !zrep_normalize(&b.rotation)) return false;
    zrep_state s = t < 1 ? a : b;
    s.rotation = slerp(a.rotation, b.rotation, t);
    for (int i = 0; i < 3; ++i) {
        double p = a.position.v[i], d = b.position.v[i] - p;
        double v = a.velocity.v[i], w = b.velocity.v[i];
        double c = 3*d - dt*(2*v + w), e = dt*(v + w) - 2*d;
        s.position.v[i] = p + t*(dt*v + t*(c + t*e));
        s.velocity.v[i] = v + t*(2*c + t*3*e)/dt;
        if (!isfinite(s.position.v[i]) || !isfinite(s.velocity.v[i])) return false;
    }
    *out = s;
    return true;
}
