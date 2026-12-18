/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifdef __clang__
#pragma STDC FP_CONTRACT OFF
#endif
#include "zdoor_internal.h"

enum { ZD_SCHEMA = 1, ZD_ID = 2, ZD_KIND = 3, ZD_LOCK = 4, ZD_OPEN = 5,
       ZD_TARGET = 6, ZD_VEL = 7, ZD_HEALTH = 8, ZD_HOLD = 9, ZD_SUM = 10 };

uint64_t zd_record_sum(const zdoor_leaf *d, uint32_t id)
{
    uint64_t h = zd_fnv_init();
    if (!d)
        return 0;
    h = zd_fnv_u32(h, ZDOOR_SCHEMA);
    h = zd_fnv_u32(h, id);
    h = zd_fnv_u32(h, (uint32_t)d->kind);
    h = zd_fnv_u32(h, (uint32_t)d->lock);
    h = zd_fnv_f(h, d->open_u);
    h = zd_fnv_f(h, d->target_u);
    h = zd_fnv_f(h, d->vel);
    h = zd_fnv_f(h, d->health);
    h = zd_fnv_f(h, d->hold_left);
    return h;
}

static zpers_field zd_u64(uint32_t key, uint64_t value)
{
    zpers_field field;
    memset(&field, 0, sizeof field);
    field.key = key;
    field.type = ZPERS_U64;
    field.u64 = value;
    return field;
}

static zpers_field zd_f64(uint32_t key, double value)
{
    zpers_field field;
    memset(&field, 0, sizeof field);
    field.key = key;
    field.type = ZPERS_F64;
    field.f64 = value;
    return field;
}

static int zd_fill(zpers_record *rec, const zdoor_leaf *d, uint32_t id)
{
    memset(rec, 0, sizeof *rec);
    if (!zpers_put(rec, zd_u64(ZD_SCHEMA, ZDOOR_SCHEMA)))
        return 0;
    if (!zpers_put(rec, zd_u64(ZD_ID, id)))
        return 0;
    if (!zpers_put(rec, zd_u64(ZD_KIND, (uint64_t)d->kind)))
        return 0;
    if (!zpers_put(rec, zd_u64(ZD_LOCK, (uint64_t)d->lock)))
        return 0;
    if (!zpers_put(rec, zd_f64(ZD_OPEN, d->open_u)))
        return 0;
    if (!zpers_put(rec, zd_f64(ZD_TARGET, d->target_u)))
        return 0;
    if (!zpers_put(rec, zd_f64(ZD_VEL, d->vel)))
        return 0;
    if (!zpers_put(rec, zd_f64(ZD_HEALTH, d->health)))
        return 0;
    if (!zpers_put(rec, zd_f64(ZD_HOLD, d->hold_left)))
        return 0;
    return zpers_put(rec, zd_u64(ZD_SUM, zd_record_sum(d, id)));
}

size_t zdoor_save(zdoor_registry *r, uint32_t id, uint8_t *buf, size_t cap)
{
    zpers_record rec;
    zdoor_leaf *d = zd_leaf(r, id);
    uint8_t tmp[ZDOOR_BLOB];
    size_t n;
    if (!d || !buf || cap == 0)
        return 0;
    if (!zd_fill(&rec, d, id))
        return 0;
    n = zpers_encode(&rec, tmp, sizeof tmp);
    if (!n || n > cap)
        return 0;
    if (r->store && !zpers_commit(r->store, ZDOOR_SCHEMA, &rec, 0, 0))
        return 0;
    memcpy(buf, tmp, n);
    return n;
}

static int zd_take_u64(const zpers_record *rec, uint32_t key, uint64_t *out)
{
    const zpers_field *field = zpers_get(rec, key);
    if (!field || field->type != ZPERS_U64)
        return 0;
    *out = field->u64;
    return 1;
}

static int zd_take_f64(const zpers_record *rec, uint32_t key, double *out)
{
    const zpers_field *field = zpers_get(rec, key);
    if (!field || field->type != ZPERS_F64)
        return 0;
    *out = field->f64;
    return 1;
}

static int zd_between(double v, double lo, double hi)
{
    return v >= lo && v <= hi;
}

static int zd_header_ok(uint64_t schema, uint64_t id, uint64_t kind, uint64_t lock,
                        const zdoor_leaf *d, uint32_t expect)
{
    if (schema != ZDOOR_SCHEMA || id != expect)
        return 0;
    if (kind != (uint64_t)d->kind || lock > (uint64_t)ZDOOR_BROKEN)
        return 0;
    if (lock == (uint64_t)ZDOOR_LOCKED && d->spec.key_id == 0)
        return 0;
    return 1;
}

static int zd_motion_ok(double open, double target, double vel, double health, double hold)
{
    if (!zd_between(open, 0.0, 1.0) || !zd_between(target, 0.0, 1.0))
        return 0;
    if (!zd_between(vel, -3.0, 3.0) || !zd_between(health, 0.0, 10.0))
        return 0;
    return zd_between(hold, 0.0, 30.0);
}

static void zd_apply(zdoor_leaf *d, uint64_t lock, float open, float target,
                     float vel, float health, float hold)
{
    d->lock = (zdoor_lock)lock;
    d->open_u = open;
    d->target_u = target;
    d->vel = vel;
    d->health = health;
    d->hold_left = hold;
}

static int zd_decoded(const zpers_record *rec, uint64_t *schema, uint64_t *id,
                      uint64_t *kind, uint64_t *lock, double *open, double *target,
                      double *vel, double *health, double *hold, uint64_t *sum)
{
    if (!zd_take_u64(rec, ZD_SCHEMA, schema) || !zd_take_u64(rec, ZD_ID, id))
        return 0;
    if (!zd_take_u64(rec, ZD_KIND, kind) || !zd_take_u64(rec, ZD_LOCK, lock))
        return 0;
    if (!zd_take_f64(rec, ZD_OPEN, open) || !zd_take_f64(rec, ZD_TARGET, target))
        return 0;
    if (!zd_take_f64(rec, ZD_VEL, vel) || !zd_take_f64(rec, ZD_HEALTH, health))
        return 0;
    if (!zd_take_f64(rec, ZD_HOLD, hold) || !zd_take_u64(rec, ZD_SUM, sum))
        return 0;
    return rec->count == 10;
}

zdoor_status zdoor_load(zdoor_registry *r, uint32_t id, const uint8_t *buf, size_t len)
{
    zpers_record rec;
    zdoor_leaf *d;
    zdoor_leaf keep;
    uint64_t schema, got_id, kind, lock, sum;
    double open, target, vel, health, hold;
    zdoor_leaf probe;
    if (!r || !buf)
        return ZDOOR_ERR_ARG;
    d = zd_leaf(r, id);
    if (!d)
        return ZDOOR_ERR_ID;
    if (len == 0 || len > ZDOOR_BLOB)
        return ZDOOR_ERR_BUFFER;
    memset(&rec, 0, sizeof rec);
    if (!zpers_decode(&rec, buf, len) ||
        !zd_decoded(&rec, &schema, &got_id, &kind, &lock, &open, &target, &vel,
                    &health, &hold, &sum))
        return ZDOOR_ERR_STATE;
    if (!zd_header_ok(schema, got_id, kind, lock, d, id))
        return ZDOOR_ERR_STATE;
    if (!zd_motion_ok(open, target, vel, health, hold))
        return ZDOOR_ERR_STATE;
    probe = *d;
    zd_apply(&probe, lock, (float)open, (float)target, (float)vel, (float)health,
             (float)hold);
    if (zd_record_sum(&probe, id) != sum)
        return ZDOOR_ERR_STATE;
    keep = *d;
    zd_apply(d, lock, (float)open, (float)target, (float)vel, (float)health, (float)hold);
    if (zd_refresh(r, id) != ZDOOR_OK) {
        *d = keep;
        r->fault = ZDOOR_OK;
        zd_project(r, id);
        return ZDOOR_ERR_DEPEND;
    }
    return ZDOOR_OK;
}
