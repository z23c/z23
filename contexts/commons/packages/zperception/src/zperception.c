/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zperception/zperception.h"

#include <math.h>

static bool vector_ok(const float v[3])
{
    return v && isfinite(v[0]) && isfinite(v[1]) && isfinite(v[2]);
}

static bool nonnegative(float x)
{
    return isfinite(x) && x >= 0;
}

static bool in_range(double a, double limit)
{
    return isfinite(a) && a >= 0 && a <= limit;
}

static bool observer_ok(const zper_observer *o)
{
    const double pi = 3.14159265358979323846;
    if (!o || !vector_ok(o->pos) || !vector_ok(o->forward)) return false;
    const float *f = o->forward;
    if (!f[0] && !f[1] && !f[2]) return false;
    return nonnegative(o->max_range_m) && in_range(o->horizontal_half_rad, pi) &&
           in_range(o->vertical_half_rad, pi / 2) && isfinite(o->min_audible_db) &&
           isfinite(o->ref_m) && o->ref_m > 0 && nonnegative(o->wall_loss_db);
}

static bool scene_ok(const zper_observer *o, const zper_aabb *walls, size_t n)
{
    if (!observer_ok(o) || n > SIZE_MAX / sizeof(*walls) || (n && !walls)) return false;
    for (size_t i = 0; i < n; ++i) {
        if (!vector_ok(walls[i].min) || !vector_ok(walls[i].max)) return false;
        for (int k = 0; k < 3; ++k)
            if (walls[i].min[k] > walls[i].max[k]) return false;
    }
    return true;
}

typedef struct {
    double d[3], length;
} segment;

static segment between(const float a[3], const float b[3])
{
    segment s = {};
    for (int k = 0; k < 3; ++k) s.d[k] = (double)b[k] - a[k];
    s.length = hypot(hypot(s.d[0], s.d[1]), s.d[2]);
    return s;
}

static bool intersects(const float start[3], segment s, const zper_aabb *box)
{
    double enter = 0, leave = 1;
    for (int k = 0; k < 3; ++k) {
        double lo = (double)box->min[k] - start[k];
        double hi = (double)box->max[k] - start[k];
        if (s.d[k] == 0) {
            if (lo > 0 || hi < 0) return false;
            continue;
        }
        double a = lo / s.d[k], b = hi / s.d[k];
        enter = fmax(enter, fmin(a, b));
        leave = fmin(leave, fmax(a, b));
        if (enter > leave) return false;
    }
    return enter < 1 && leave > 0;
}

static size_t hits(const float start[3], segment s, const zper_aabb *walls, size_t n)
{
    size_t total = 0;
    for (size_t i = 0; i < n; ++i)
        if (walls[i].solid && intersects(start, s, &walls[i])) ++total;
    return total;
}

/* Rotate displacement into a level yaw frame, then undo observer pitch. */
static bool in_cone(const zper_observer *o, segment s)
{
    if (s.length > o->max_range_m) return false;
    if (s.length == 0) return true;
    const float *f = o->forward;
    double flat = hypot(f[0], f[1]);
    double norm = hypot(flat, f[2]);
    double x = s.d[0], y = s.d[1], z = s.d[2];
    double front = (f[0] * x + f[1] * y + f[2] * z) / norm;
    double side = flat ? (f[0] * y - f[1] * x) / flat : y;
    /* Project via cross products so collinear inputs cancel before normalization. */
    double up = flat ? (f[0] * (f[0] * z - f[2] * x) +
                        f[1] * (f[1] * z - f[2] * y)) / (flat * norm)
                     : -f[2] * x / norm;
    double horizontal = hypot(front, side);
    return (horizontal == 0 || atan2(fabs(side), front) <= o->horizontal_half_rad) &&
           atan2(fabs(up), horizontal) <= o->vertical_half_rad;
}

static bool audible(const zper_observer *o, double distance, float src_db, size_t count)
{
    double ratio = fmax(distance, o->ref_m) / o->ref_m;
    double level = src_db - 20 * log10(ratio) - (double)o->wall_loss_db * count;
    return level >= o->min_audible_db;
}

bool zper_can_see(const zper_observer *o, const float target[3],
                  const zper_aabb *walls, size_t n)
{
    if (!scene_ok(o, walls, n) || !vector_ok(target)) return false;
    segment s = between(o->pos, target);
    return in_cone(o, s) && !hits(o->pos, s, walls, n);
}

bool zper_can_hear(const zper_observer *o, const float target[3],
                   float src_db, const zper_aabb *walls, size_t n)
{
    if (!scene_ok(o, walls, n) || !vector_ok(target) || !isfinite(src_db)) return false;
    segment s = between(o->pos, target);
    return audible(o, s.length, src_db, hits(o->pos, s, walls, n));
}

static bool items_ok(const zper_stimulus *items, size_t count)
{
    if (count > SIZE_MAX / sizeof(*items) || (count && !items)) return false;
    for (size_t i = 0; i < count; ++i)
        if (!vector_ok(items[i].pos) || !isfinite(items[i].src_db)) return false;
    return true;
}

static bool sensed(const zper_observer *o, segment s, float db,
                   const zper_aabb *walls, size_t n, unsigned required)
{
    if (!required) return true;
    if ((required & ZPER_SIGHT) && !in_cone(o, s)) return false;
    size_t obstacles = hits(o->pos, s, walls, n);
    if ((required & ZPER_SIGHT) && obstacles) return false;
    return !(required & ZPER_SOUND) || audible(o, s.length, db, obstacles);
}

static size_t insert(zper_match *out, size_t used, size_t capacity, zper_match item)
{
    size_t at = used;
    while (at) {
        zper_match prev = out[at - 1];
        if (prev.distance_m < item.distance_m ||
            (prev.distance_m == item.distance_m && prev.entity_id <= item.entity_id)) break;
        if (at < capacity) out[at] = prev;
        --at;
    }
    if (at < capacity) out[at] = item;
    return used < capacity ? used + 1 : used;
}

size_t zper_query_semantic(const zper_observer *o,
                           const zper_stimulus *items, size_t count,
                           const zper_aabb *walls, size_t n,
                           uint64_t tag_mask, float radius_m, unsigned required,
                           zper_match *out, size_t capacity)
{
    if (!out || !capacity || capacity > SIZE_MAX / sizeof(*out)) return 0;
    for (size_t i = 0; i < capacity; ++i) out[i] = (zper_match){};
    if (!scene_ok(o, walls, n) || !items_ok(items, count) ||
        !nonnegative(radius_m) || required > (ZPER_SIGHT | ZPER_SOUND)) return 0;
    size_t used = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!(items[i].tags & tag_mask)) continue;
        segment s = between(o->pos, items[i].pos);
        if (s.length > radius_m || !sensed(o, s, items[i].src_db, walls, n, required)) continue;
        used = insert(out, used, capacity, (zper_match){items[i].entity_id, s.length});
    }
    return used;
}

static bool observation_ok(zper_observation obs)
{
    return vector_ok(obs.last_pos) && obs.modality > 0 &&
           obs.modality <= (ZPER_SIGHT | ZPER_SOUND) &&
           in_range(obs.confidence, 1) && nonnegative(obs.last_seen_s);
}

static size_t slot(const zper_memory *m, size_t offset)
{
    return (m->head + offset) % ZPER_CAPACITY;
}

static bool memory_ok(const zper_memory *m)
{
    if (!m || m->head >= ZPER_CAPACITY || m->count > ZPER_CAPACITY) return false;
    for (size_t i = 0; i < m->count; ++i)
        if (!observation_ok(m->entries[slot(m, i)])) return false;
    return true;
}

static size_t find(const zper_memory *m, uint64_t id)
{
    for (size_t i = 0; i < m->count; ++i)
        if (m->entries[slot(m, i)].entity_id == id) return i;
    return m->count;
}

bool zper_mem_record(zper_memory *m, zper_observation obs)
{
    if (!memory_ok(m) || !observation_ok(obs)) return false;
    size_t i = find(m, obs.entity_id);
    if (i < m->count) {
        /* A refreshed observation moves to the newest end. */
        for (; i + 1 < m->count; ++i)
            m->entries[slot(m, i)] = m->entries[slot(m, i + 1)];
        --m->count;
    } else if (m->count == ZPER_CAPACITY) {
        m->head = slot(m, 1);
        --m->count;
    }
    m->entries[slot(m, m->count)] = obs;
    ++m->count;
    return true;
}

bool zper_mem_tick(zper_memory *m, float dt, float half_life_s, double min_conf)
{
    if (!memory_ok(m) || !nonnegative(dt) || !isfinite(half_life_s) ||
        half_life_s <= 0 || !in_range(min_conf, 1)) return false;
    double factor = exp2(-(double)dt / half_life_s);
    size_t kept = 0;
    for (size_t i = 0; i < m->count; ++i) {
        zper_observation obs = m->entries[slot(m, i)];
        obs.confidence *= factor;
        if (obs.confidence >= min_conf) m->entries[slot(m, kept++)] = obs;
    }
    for (size_t i = kept; i < m->count; ++i)
        m->entries[slot(m, i)] = (zper_observation){};
    m->count = kept;
    return true;
}

bool zper_mem_query(const zper_memory *m, uint64_t id, zper_observation *out)
{
    if (!out) return false;
    if (memory_ok(m)) {
        size_t i = find(m, id);
        if (i < m->count) {
            *out = m->entries[slot(m, i)];
            return true;
        }
    }
    *out = (zper_observation){};
    return false;
}
