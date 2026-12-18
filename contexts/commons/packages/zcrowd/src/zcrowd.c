/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcrowd/zcrowd.h"

#include <float.h>
#include <math.h>
#include <stddef.h>
#include <string.h>

struct vec { double x, y; };

static struct vec add(struct vec a, struct vec b)
{
    return (struct vec){a.x + b.x, a.y + b.y};
}

static struct vec scale(struct vec v, double s)
{
    return (struct vec){v.x * s, v.y * s};
}

static double dot(struct vec a, struct vec b)
{
    return a.x * b.x + a.y * b.y;
}

static double length(struct vec a)
{
    return hypot(a.x, a.y);
}

static struct vec limit(struct vec v, double speed)
{
    double d = length(v);
    return d > speed ? scale(v, speed / d) : v;
}

static bool fits(struct vec v)
{
    return fabs(v.x) <= FLT_MAX && fabs(v.y) <= FLT_MAX;
}

static struct vec slot(enum zcr_formation form, size_t i, size_t n)
{
    const double pi = 3.14159265358979323846;
    double mid = (n - 1) * 0.5;
    if (form == ZCR_FORM_LINE)
        return (struct vec){0, i - mid};
    if (form == ZCR_FORM_RING) {
        double t = 2 * pi * i / n;
        double r = n == 1 ? 0 : 0.5 / sin(pi / n);
        return (struct vec){r * cos(t), r * sin(t)};
    }
    if (form == ZCR_FORM_WEDGE) {
        double row = (i + 1) / 2;
        double mean = (double)(n / 2) * ((n + 1) / 2) / n;
        return (struct vec){mean - row, i % 2 ? -row : row};
    }
    size_t cols = (size_t)ceil(sqrt(n));
    size_t rows = (n + cols - 1) / cols;
    size_t width = i / cols == rows - 1 ? n - (rows - 1) * cols : cols;
    return (struct vec){(rows - 1) * 0.5 - i / cols, i % cols - (width - 1) * 0.5};
}

static bool place(enum zcr_formation form, size_t n, struct vec center,
                  double heading, double spacing, float *xy)
{
    struct vec forward = {cos(heading), sin(heading)};
    struct vec left = {-forward.y, forward.x};
    for (size_t i = 0; i < n; ++i) {
        struct vec s = slot(form, i, n);
        struct vec offset = add(scale(forward, s.x * spacing), scale(left, s.y * spacing));
        struct vec p = add(center, offset);
        if (!fits(p))
            return false;
        xy[2*i] = (float)p.x;
        xy[2*i+1] = (float)p.y;
        if (hypot(xy[2*i] - center.x - offset.x, xy[2*i+1] - center.y - offset.y) > spacing * 0.005)
            return false;
    }
    return true;
}

bool zcr_compute_formation(enum zcr_formation form, uint32_t count,
                           float center_x, float center_y, float heading_rad,
                           float spacing, float *out_xy)
{
    size_t n = count;
    if (!out_xy || !n || n > SIZE_MAX / (2 * sizeof(float)))
        return false;
    if ((unsigned)form <= ZCR_FORM_RING && spacing > 0 && isfinite(spacing) &&
        isfinite(heading_rad) && place(form, n, (struct vec){center_x, center_y},
                                      heading_rad, spacing, out_xy))
        return true;
    memset(out_xy, 0, n * 2 * sizeof(float));
    return false;
}

static struct vec cell(const struct zcr_flow_field *f, size_t x, size_t y)
{
    const float *p = f->dir_xy + 2 * (y * f->width + x);
    return (struct vec){p[0], p[1]};
}

static struct vec mix(struct vec a, struct vec b, double t)
{
    return add(scale(a, 1 - t), scale(b, t));
}

static bool field_ok(const struct zcr_flow_field *f, double x, double y)
{
    return f && f->dir_xy && f->width && f->height &&
           f->width <= SIZE_MAX / (2 * sizeof(float)) / f->height &&
           f->cell_size > 0 && isfinite(f->cell_size) &&
           isfinite(f->origin_x) && isfinite(f->origin_y) && isfinite(x) && isfinite(y);
}

bool zcr_sample_flow(const struct zcr_flow_field *f, float x, float y, float out[2])
{
    if (!out)
        return false;
    if (field_ok(f, x, y)) {
        double u = fmin(f->width - 1, fmax(0, ((double)x - f->origin_x) / f->cell_size));
        double v = fmin(f->height - 1, fmax(0, ((double)y - f->origin_y) / f->cell_size));
        size_t i = (size_t)u, j = (size_t)v;
        size_t k = i + (i + 1 < f->width), l = j + (j + 1 < f->height);
        struct vec a = mix(cell(f, i, j), cell(f, k, j), u - i);
        struct vec b = mix(cell(f, i, l), cell(f, k, l), u - i);
        struct vec d = mix(a, b, v - j);
        double norm = length(d);
        if (isfinite(norm) && norm > 0) {
            out[0] = (float)(d.x / norm);
            out[1] = (float)(d.y / norm);
            return true;
        }
    }
    out[0] = out[1] = 0;
    return false;
}

static bool agent_ok(const struct zcr_agent *a)
{
    return isfinite(a->x) && isfinite(a->y) && isfinite(a->vx) && isfinite(a->vy) &&
           isfinite(a->pref_vx) && isfinite(a->pref_vy) &&
           isfinite(a->radius) && a->radius > 0 &&
           isfinite(a->max_speed) && a->max_speed >= 0;
}

static bool config_ok(const struct zcr_cfg *c, double dt)
{
    return c && isfinite(dt) && dt > 0 &&
           isfinite(c->neighbor_dist) && c->neighbor_dist > 0 &&
           isfinite(c->time_horizon_s) && c->time_horizon_s > 0 &&
           isfinite(c->sep_weight) && c->sep_weight >= 0 &&
           isfinite(c->align_weight) && c->align_weight >= 0 &&
           isfinite(c->coh_weight) && c->coh_weight >= 0;
}

static struct vec delta(const struct zcr_agent *a, const struct zcr_agent *b)
{
    return (struct vec){(double)b->x - a->x, (double)b->y - a->y};
}

static struct vec preferred(const struct zcr_agent *a)
{
    return limit((struct vec){a->pref_vx, a->pref_vy}, a->max_speed);
}

/* Project relative intent onto the right tangent of the velocity obstacle.
   Opposite viewpoints give opposite corrections, including at perfect symmetry. */
static struct vec avoid(struct vec p, struct vec rel, double radius, double horizon)
{
    double closing = dot(p, rel);
    if (closing <= 0)
        return (struct vec){0};
    double t = fmin(horizon, closing / dot(rel, rel));
    if (length(add(p, scale(rel, -t))) >= radius)
        return (struct vec){0};
    double d = length(p);
    struct vec axis = scale(p, 1 / d);
    struct vec right = {axis.y, -axis.x};
    double sine = fmin(1, radius / d);
    double cosine = sqrt(1 - sine * sine);
    struct vec tangent = add(scale(axis, cosine), scale(right, sine));
    return scale(add(scale(tangent, length(rel)), scale(rel, -1)), 0.5);
}

static struct vec steer(const struct zcr_agent *agents, size_t n, size_t i,
                        const struct zcr_cfg *c)
{
    const struct zcr_agent *a = agents + i;
    struct vec sep = {0}, align = {0}, coh = {0}, correction = {0};
    struct vec intent = preferred(a);
    size_t mates = 0;
    size_t threats = 0;
    for (size_t j = 0; j < n; ++j) {
        const struct zcr_agent *b = agents + j;
        struct vec p = delta(a, b);
        double d = length(p);
        if (i == j || d > c->neighbor_dist || d == 0)
            continue;
        double r = (double)a->radius + b->radius;
        struct vec rel = add(intent, scale(preferred(b), -1));
        struct vec shift = avoid(p, rel, r * 1.05, c->time_horizon_s);
        threats += dot(shift, shift) > 0;
        if (dot(shift, shift) > dot(correction, correction))
            correction = shift;
        sep = add(sep, scale(p, -(1 - d / c->neighbor_dist) / d));
        if (a->group_id == b->group_id) {
            ++mates;
            align = add(align, (struct vec){(double)b->vx - a->vx, (double)b->vy - a->vy});
            coh = add(coh, p);
        }
    }
    if (threats > 1)
        correction = scale((struct vec){intent.y, -intent.x}, fmin(1.5, 0.2 * threats));
    struct vec v = add(add(intent, correction), scale(sep, c->sep_weight));
    if (mates) {
        v = add(v, scale(align, (double)c->align_weight / mates));
        v = add(v, scale(coh, (double)c->coh_weight / mates));
    }
    return limit(v, a->max_speed);
}

static void velocity(struct zcr_agent *a, struct vec v)
{
    a->vx = (float)fmax(-FLT_MAX, fmin(FLT_MAX, v.x));
    a->vy = (float)fmax(-FLT_MAX, fmin(FLT_MAX, v.y));
    if (hypot(a->vx, a->vy) > a->max_speed) {
        a->vx = nextafterf(a->vx, 0);
        a->vy = nextafterf(a->vy, 0);
    }
}


/* Bound relative approach by the available gap along each pair normal. */
static void constrain(struct zcr_agent *a, size_t n, double dt)
{
    for (unsigned pass = 0; pass < 16; ++pass) {
        bool clear = true;
        for (size_t i = 0; i < n; ++i) {
            for (size_t j = i + 1; j < n; ++j) {
                struct vec p = delta(a+i, a+j);
                double d = length(p);
                if (!d)
                    continue;
                struct vec axis = scale(p, 1 / d);
                struct vec u = {a[i].vx, a[i].vy}, v = {a[j].vx, a[j].vy};
                double gap = fmax(0, d - a[i].radius - a[j].radius);
                double excess = dot(u, axis) - dot(v, axis) - gap / dt;
                if (excess <= 0)
                    continue;
                clear = false;
                struct vec shift = scale(axis, 0.5 * excess);
                velocity(a+i, limit(add(u, scale(shift, -1)), a[i].max_speed));
                velocity(a+j, limit(add(v, shift), a[j].max_speed));
            }
        }
        if (clear)
            break;
    }
}

static bool move(struct zcr_agent *a, struct vec offset)
{
    struct vec p = add((struct vec){a->x, a->y}, offset);
    if (!fits(p))
        return false;
    a->x = (float)p.x;
    a->y = (float)p.y;
    return true;
}

static bool resolve(struct zcr_agent *a, size_t n)
{
    for (unsigned pass = 0; pass < 128; ++pass) {
        bool clear = true;
        for (size_t i = 0; i < n; ++i) {
            for (size_t j = i + 1; j < n; ++j) {
                struct vec p = delta(a+i, a+j);
                double d = length(p), r = (double)a[i].radius + a[j].radius;
                if (d >= r)
                    continue;
                clear = false;
                struct vec axis = d ? scale(p, 1 / d) : (struct vec){1, 0};
                struct vec push = scale(axis, 0.5 * (r * 1.00001 - d));
                if (!move(a+i, scale(push, -1)) || !move(a+j, push))
                    return false;
            }
        }
        if (clear)
            return true;
    }
    return false;
}

/* Reject a path that crosses through a neighbor after the iteration cap. */
static bool paths_clear(const struct zcr_agent *a, const struct zcr_agent *s, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = i + 1; j < n; ++j) {
            struct vec p = delta(a+i, a+j), q = delta(s+i, s+j);
            struct vec travel = add(q, scale(p, -1));
            double t = -dot(p, travel);
            if (t <= 0 || t >= dot(travel, travel))
                continue;
            struct vec nearest = add(p, scale(travel, t / dot(travel, travel)));
            double r = (double)a[i].radius + a[j].radius;
            if (length(p) >= r && length(nearest) < r * (1 - 4 * FLT_EPSILON))
                return false;
        }
    }
    return true;
}

static bool advance(const struct zcr_agent *a, size_t n, const struct zcr_cfg *c,
                    double dt, struct zcr_agent *s)
{
    for (size_t i = 0; i < n; ++i)
        if (!agent_ok(a+i))
            return false;
    for (size_t i = 0; i < n; ++i) {
        s[i] = a[i];
        velocity(s+i, steer(a, n, i, c));
    }
    constrain(s, n, dt);
    for (size_t i = 0; i < n; ++i) {
        struct vec v = {s[i].vx, s[i].vy};
        if (!move(s+i, scale(v, dt)))
            return false;
    }
    return resolve(s, n) && paths_clear(a, s, n);
}

bool zcr_step_crowd(struct zcr_agent *agents, uint32_t count,
                    const struct zcr_cfg *cfg, float dt_s, struct zcr_agent *scratch)
{
    size_t n = count;
    if (!n || !scratch || n > SIZE_MAX / sizeof(*agents))
        return false;
    size_t bytes = n * sizeof(*agents);
    uintptr_t a = (uintptr_t)agents, b = (uintptr_t)scratch;
    if (agents && (a < b ? b - a : a - b) < bytes)
        return false;
    if (!agents || !config_ok(cfg, dt_s) || !advance(agents, n, cfg, dt_s, scratch)) {
        memset(scratch, 0, bytes);
        return false;
    }
    memcpy(agents, scratch, bytes);
    return true;
}

static uint64_t hash_word(uint64_t h, uint32_t word)
{
    for (unsigned j = 0; j < 4; ++j) {
        h ^= word & 255u;
        h *= UINT64_C(1099511628211);
        word >>= 8;
    }
    return h;
}

uint64_t zcr_crowd_digest(const struct zcr_agent *agents, uint32_t count)
{
    static_assert(sizeof(float) == sizeof(uint32_t));
    if (!agents || !count)
        return 0;
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < count; ++i) {
        const struct zcr_agent *a = agents+i;
        if (!agent_ok(a))
            return 0;
        const float fields[] = {a->x, a->y, a->vx, a->vy, a->pref_vx,
                                a->pref_vy, a->radius, a->max_speed};
        for (size_t k = 0; k < 8; ++k) {
            uint32_t bits;
            memcpy(&bits, fields+k, sizeof(bits));
            h = hash_word(h, bits);
        }
        h = hash_word(h, a->group_id);
    }
    return h;
}
