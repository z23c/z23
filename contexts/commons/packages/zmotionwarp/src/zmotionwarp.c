/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmotionwarp/zmotionwarp.h"
#include <math.h>
#include <stdint.h>

static bool overlaps(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < n : x - y < m;
}

static bool valid_storage(const zmw_db *db, const zmw_block *blocks, size_t capacity)
{
    if (!db || !blocks || !capacity || capacity > PTRDIFF_MAX / sizeof *blocks)
        return false;
    return !overlaps(db, sizeof *db, blocks, capacity * sizeof *blocks);
}

static bool valid_metric(const zmw_metric *m)
{
    for (int i = 0; i < ZMW_DIM; ++i) {
        if (!(fabs(m->mean.v[i]) <= 1e30 && m->inverse_sigma.v[i] > 0 &&
              m->inverse_sigma.v[i] <= 1e30 && m->weight.v[i] >= 0 &&
              m->weight.v[i] <= 1e30))
            return false;
    }
    return true;
}

bool zmw_init(zmw_db *db, zmw_block *storage, size_t capacity, const zmw_metric *metric)
{
    if (!valid_storage(db, storage, capacity) || !metric || !valid_metric(metric))
        return false;
    *db = (zmw_db){storage, capacity, 0, *metric};
    return true;
}

static bool normalize(const zmw_db *db, const zmw_features *raw, zmw_features *p)
{
    if (!db || !raw || !valid_storage(db, db->blocks, db->capacity) ||
        db->count > db->capacity * ZMW_BLOCK || !valid_metric(&db->metric))
        return false;
    for (int i = 0; i < ZMW_DIM; ++i) {
        if (!(fabs(raw->v[i]) <= 1e30))
            return false;
        p->v[i] = (raw->v[i] - db->metric.mean.v[i]) * db->metric.inverse_sigma.v[i];
    }
    return true;
}

bool zmw_append(zmw_db *db, const zmw_features *raw)
{
    zmw_features p;
    if (!normalize(db, raw, &p) || db->count == db->capacity * ZMW_BLOCK)
        return false;
    zmw_block *b = db->blocks + db->count / ZMW_BLOCK;
    size_t slot = db->count % ZMW_BLOCK;
    if (!slot)
        b->low = b->high = p;
    for (int i = 0; i < ZMW_DIM; ++i) {
        b->low.v[i] = fmin(b->low.v[i], p.v[i]);
        b->high.v[i] = fmax(b->high.v[i], p.v[i]);
    }
    b->poses[slot] = p;
    ++db->count;
    return true;
}

/* A point is a degenerate box. Use the same reduction order for both. */
static double distance(const zmw_features *q, const zmw_features *weight,
                       const zmw_features *low, const zmw_features *high)
{
    double cost = 0;
    for (int i = 0; i < ZMW_DIM; ++i) {
        double x = q->v[i];
        double nearest = x < low->v[i] ? low->v[i] : x > high->v[i] ? high->v[i] : x;
        double d = x - nearest;
        cost += weight->v[i] * d * d;
    }
    return cost;
}

bool zmw_search(const zmw_db *db, const zmw_features *raw, zmw_match *out)
{
    zmw_features q;
    if (!out || !normalize(db, raw, &q) || !db->count ||
        overlaps(out, sizeof *out, db, sizeof *db) ||
        overlaps(out, sizeof *out, db->blocks, db->capacity * sizeof *db->blocks) ||
        overlaps(out, sizeof *out, raw, sizeof *raw))
        return false;
    zmw_match best = {.cost = INFINITY};
    for (size_t i = 0; i < db->count; i += ZMW_BLOCK) {
        const zmw_block *b = db->blocks + i / ZMW_BLOCK;
        if (distance(&q, &db->metric.weight, &b->low, &b->high) >= best.cost)
            continue;
        for (size_t j = 0; j < ZMW_BLOCK && i + j < db->count; ++j) {
            const zmw_features *p = &b->poses[j];
            double cost = distance(&q, &db->metric.weight, p, p);
            ++best.evaluated;
            if (cost < best.cost) {
                best.index = i + j;
                best.cost = cost;
            }
        }
    }
    *out = best;
    return true;
}
