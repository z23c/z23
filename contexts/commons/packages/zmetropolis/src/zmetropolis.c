/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmetropolis/zmetropolis.h"
#include <math.h>
#include <string.h>

struct zm_view {
    zm_chain *chain;
    bool large, bad;
    size_t count, axes[ZM_DIM];
    bool seen[ZM_DIM];
    double value[ZM_DIM];
};

static uint64_t mix(uint64_t x)
{
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static uint64_t bits(double x)
{
    uint64_t n;
    static_assert(sizeof n == sizeof x);
    memcpy(&n, &x, sizeof n);
    return n;
}

static double uniform(zm_chain *c)
{
    c->rng += UINT64_C(0x9e3779b97f4a7c15);
    return (double)(mix(c->rng) >> 11) * 0x1p-53;
}

/* Integer addition on the 53 bit grid pairs each move with its inverse. */
static double move(zm_chain *c, double x)
{
    const zm_config *k = &c->config;
    double r = uniform(c);
    double d = k->sigma_max * exp((log(k->sigma_min) - log(k->sigma_max)) * r);
    uint64_t step = (uint64_t)(d * 0x1p53 + 0.5);
    uint64_t pos = (uint64_t)(x * 0x1p53);
    pos = uniform(c) < 0.5 ? pos + step : pos - step;
    return (double)(pos & ((UINT64_C(1) << 53) - 1)) * 0x1p-53;
}

static double proposal(zm_chain *c, size_t i)
{
    zm_point *p = &c->point;
    if (p->stamp[i] < p->reset) {
        p->u[i] = uniform(c);
        p->stamp[i] = p->reset;
    }
    while (p->stamp[i] < p->time) {
        p->u[i] = move(c, p->u[i]);
        ++p->stamp[i];
    }
    return move(c, p->u[i]);
}

double zm_get(zm_view *v, size_t i)
{
    if (!v) return NAN;
    if (i >= v->chain->config.dims) {
        v->bad = true;
        return NAN;
    }
    if (!v->seen[i]) {
        v->seen[i] = true;
        v->axes[v->count++] = i;
        v->value[i] = v->large ? uniform(v->chain) : proposal(v->chain, i);
    }
    return v->value[i];
}

static bool valid(const zm_config *k)
{
    return k && k->target && k->dims && k->dims <= ZM_DIM &&
           k->bins && k->bins <= SIZE_MAX / sizeof(double) &&
           k->large >= 0 && k->large <= 1 &&
           k->sigma_min >= 0x1p-53 && k->sigma_min <= k->sigma_max &&
           k->sigma_max <= 0.5 && k->beta > 0 && k->beta <= 1;
}

static bool evaluate(zm_view *v, zm_hit *h)
{
    const zm_config *k = &v->chain->config;
    *h = k->target(v, k->context);
    return !v->bad && h->bin < k->bins && isfinite(h->light) && h->light >= 0;
}

static void keep(zm_view *v, zm_hit h)
{
    zm_point *p = &v->chain->point;
    ++p->time;
    if (v->large) p->reset = p->time;
    for (size_t j = 0; j < v->count; ++j) {
        size_t i = v->axes[j];
        p->stamp[i] = p->time;
        p->u[i] = v->value[i];
    }
    p->hit = h;
}

static bool overlaps(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (x > UINTPTR_MAX - n || y > UINTPTR_MAX - m) return true;
    return x <= y ? y - x < n : x - y < m;
}

bool zm_start(zm_chain *out, const zm_config *k, uint64_t seed,
              size_t seeds, bool stratify_first)
{
    if (!out || !k || overlaps(out, sizeof *out, k, sizeof *k) ||
        !valid(k) || !seeds || seeds > UINT32_MAX) return false;
    zm_chain c = {.config = *k, .rng = seed};
    double total = 0;
    for (size_t i = 0; i < seeds; ++i) {
        zm_view v = {.chain = &c, .large = true};
        if (stratify_first) {
            double x = (i + zm_get(&v, 0)) / seeds;
            v.value[0] = floor(fmin(x, 1 - 0x1p-53) * 0x1p53) * 0x1p-53;
        }
        zm_hit h;
        if (!evaluate(&v, &h)) return false;
        total += h.light;
        if (!isfinite(total)) return false;
        if (!i || uniform(&c) * total < h.light) keep(&v, h);
    }
    c.b = total / seeds;
    c.digest = mix(c.rng ^ mix(seed) ^ bits(c.b) ^ mix(bits(c.point.hit.light)));
    *out = c;
    return true;
}

double zm_accept(double x, double y)
{
    if (!isfinite(x) || !isfinite(y) || x < 0 || y < 0) return NAN;
    return y >= x ? 1 : y / x;
}

double zm_rate(const zm_chain *c)
{
    return c && c->steps ? (double)c->accepted / c->steps : 0;
}

static bool deposit(double *film, zm_hit x, zm_hit y, double a, double b)
{
    double left = film[x.bin] + (1 - a) * b;
    double right = film[y.bin] + a * b;
    if (x.bin == y.bin) left = right = film[x.bin] + b;
    if (!isfinite(left) || !isfinite(right)) return false;
    film[x.bin] = left;
    film[y.bin] = right;
    return true;
}

static bool ready(const zm_chain *c)
{
    return c && valid(&c->config) && c->point.reset &&
           c->point.time < UINT64_MAX && c->steps < UINT64_MAX &&
           c->accepted <= c->steps && c->point.hit.bin < c->config.bins &&
           isfinite(c->b) && c->b >= 0;
}

static bool advance(zm_chain *c, double *film)
{
    uint64_t rng = c->rng;
    zm_view v = {.chain = c, .large = uniform(c) < c->config.large};
    zm_hit x = c->point.hit, y;
    if (!evaluate(&v, &y)) return false;
    double a = zm_accept(x.light, y.light);
    if (c->config.beta != 1 && y.light > 0 && y.light < x.light)
        a = exp(c->config.beta * (log(y.light) - log(x.light)));
    if (!isfinite(a)) return false;
    if (film && c->config.large == 1) {
        if (!deposit(film, y, y, 1, y.light)) return false;
    } else if (film && !deposit(film, x, y, a, c->b)) return false;
    bool take = uniform(c) < a;
    if (take) {
        keep(&v, y);
        ++c->accepted;
    }
    ++c->steps;
    c->digest = mix(c->digest ^ rng ^ mix(c->rng) ^ y.bin ^ mix(take) ^ bits(y.light));
    return true;
}

bool zm_step(zm_chain *c, double *film, size_t capacity)
{
    if (!ready(c) || !film || c->config.beta != 1 || capacity < c->config.bins ||
        capacity > SIZE_MAX / sizeof *film ||
        overlaps(c, sizeof *c, film, capacity * sizeof *film)) return false;
    zm_chain next = *c;
    if (!advance(&next, film)) return false;
    *c = next;
    return true;
}

bool zm_burn(zm_chain *c, size_t steps)
{
    if (!ready(c) || steps > UINT64_MAX - c->steps ||
        steps > UINT64_MAX - c->point.time) return false;
    zm_chain next = *c;
    for (size_t i = 0; i < steps; ++i)
        if (!advance(&next, NULL)) return false;
    *c = next;
    return true;
}

bool zm_exchange(zm_chain *a, zm_chain *b)
{
    if (!a || !b || overlaps(a, sizeof *a, b, sizeof *b) ||
        !ready(a) || !ready(b)) return false;
    zm_config x = a->config, y = b->config;
    if (x.target != y.target || x.context != y.context || x.dims != y.dims ||
        x.bins != y.bins || x.sigma_min != y.sigma_min ||
        x.sigma_max != y.sigma_max) return false;
    double u = a->point.hit.light, v = b->point.hit.light;
    if (!(u > 0 && v > 0)) return false;
    double delta = (x.beta - y.beta) * (log(v) - log(u));
    if (uniform(a) >= exp(fmin(0, delta))) return false;
    zm_point tmp = a->point;
    a->point = b->point;
    b->point = tmp;
    a->digest = mix(a->digest ^ b->rng);
    b->digest = mix(b->digest ^ a->rng);
    return true;
}
