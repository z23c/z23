/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaw_internal.h"

#include <math.h>
#include <string.h>

static_assert(ZAW_OP_COUNT == 17, "sixteen world operations");
static_assert(sizeof(zaw_session) <= ZAW_SESSION_BYTES, "session storage");
static_assert(_Alignof(zaw_session) <= 64, "session alignment");

static const char *const k_name[ZAW_OP_COUNT] = {
    "",
    "world.inspect",
    "world.query",
    "world.spawn",
    "world.transform",
    "world.place_building",
    "world.create_road",
    "world.paint_terrain",
    "world.set_material",
    "world.set_weather",
    "world.animate",
    "world.simulate",
    "world.capture",
    "world.compare",
    "world.preview_diff",
    "world.commit",
    "world.undo"
};

static const uint32_t k_cap[ZAW_OP_COUNT] = {
    0,
    ZAW_CAP_READ, ZAW_CAP_READ, ZAW_CAP_SPAWN, ZAW_CAP_MUTATE,
    ZAW_CAP_SPAWN, ZAW_CAP_SPAWN, ZAW_CAP_TERRAIN, ZAW_CAP_MUTATE,
    ZAW_CAP_WEATHER, ZAW_CAP_MUTATE, ZAW_CAP_SIMULATE, ZAW_CAP_CAPTURE,
    ZAW_CAP_READ, ZAW_CAP_READ, ZAW_CAP_COMMIT, ZAW_CAP_COMMIT
};

static const zaw_fn k_fn[ZAW_OP_COUNT] = {
    0,
    zaw_op_inspect, zaw_op_query, zaw_op_spawn, zaw_op_transform,
    zaw_op_place_building, zaw_op_create_road, zaw_op_paint, zaw_op_material,
    zaw_op_weather, zaw_op_animate, zaw_op_simulate, zaw_op_capture,
    zaw_op_compare, zaw_op_preview, zaw_op_commit, zaw_op_undo
};

static const zaw_fn k_dry[ZAW_OP_COUNT] = {
    0,
    zaw_dry_inspect, zaw_dry_query, zaw_dry_spawn, zaw_dry_transform,
    zaw_dry_place, zaw_dry_road, zaw_dry_paint, zaw_dry_material,
    zaw_dry_weather, zaw_dry_animate, zaw_dry_simulate, zaw_dry_capture,
    zaw_dry_compare, zaw_dry_preview, zaw_dry_commit, zaw_dry_undo
};

int zaw_ready(const zaw_session *s)
{
    return s && s->magic == ZAW_MAGIC && s->life == ZCONTRACT_READY;
}

zaw_err zaw_fail(zaw_result *out, zaw_err err)
{
    if (out)
        out->err = err;
    return err;
}

zaw_err zaw_map_zwe(zwe_status status)
{
    if (status == ZWE_OK)
        return ZAW_OK;
    if (status == ZWE_CAPACITY || status == ZWE_OVERFLOW)
        return ZAW_ERR_CAPACITY;
    if (status == ZWE_STALE_HANDLE)
        return ZAW_ERR_STALE;
    if (status == ZWE_INVALID_ARGUMENT || status == ZWE_INVALID_TRANSFORM)
        return ZAW_ERR_ARG;
    return ZAW_ERR_STATE;
}

int zaw_kind_ok(uint32_t kind)
{
    return kind >= ZAW_KIND_PROP && kind <= ZAW_KIND_SEGMENT;
}

const char *zaw_kind_name(uint32_t kind)
{
    static const char *const name[] = {
        "node", "prop", "building", "road", "vehicle", "character",
        "floor", "door", "roof", "segment"
    };
    if (kind >= sizeof name / sizeof name[0])
        return name[0];
    return name[kind];
}

uint64_t zaw_kind_tag(uint32_t kind)
{
    if (kind == ZAW_KIND_BUILDING || kind == ZAW_KIND_FLOOR ||
        kind == ZAW_KIND_DOOR || kind == ZAW_KIND_ROOF)
        return ZAW_TAG_BUILDING;
    if (kind == ZAW_KIND_ROAD || kind == ZAW_KIND_SEGMENT)
        return ZAW_TAG_ROAD;
    if (kind == ZAW_KIND_VEHICLE)
        return ZAW_TAG_VEHICLE;
    if (kind == ZAW_KIND_CHARACTER)
        return ZAW_TAG_CHARACTER;
    return ZAW_TAG_PROP;
}

uint32_t zaw_count(const zwe_entity *table)
{
    uint32_t n = 0;
    if (!table)
        return 0;
    for (uint32_t i = 0; i < ZAW_ENTS; ++i)
        if (table[i].live)
            ++n;
    return n;
}

uint32_t zaw_slot(const zwe_entity *table, uint64_t handle)
{
    uint32_t slot = (uint32_t)handle;
    uint32_t gen = (uint32_t)(handle >> 32);
    if (!table || !handle || slot >= ZAW_ENTS)
        return ZAW_ENTS;
    if (!table[slot].live || table[slot].generation != gen)
        return ZAW_ENTS;
    return slot;
}

const zwe_entity *zaw_view(const zaw_session *s)
{
    if (s->tx)
        return s->world.staging;
    return s->world.entities;
}

const zaw_meta *zaw_meta_view(const zaw_session *s)
{
    if (s->tx)
        return s->meta_stage;
    return s->meta_live;
}

static int zaw_finite_f(const double *v, int n)
{
    for (int i = 0; i < n; ++i)
        if (!isfinite((float)v[i]))
            return 0;
    return 1;
}

int zaw_xform_ok(const zaw_xform *xform)
{
    zwe_transform tf;
    struct zcontract_quatd q;
    if (!xform)
        return 0;
    if (!zaw_finite_f(xform->position, 3) || !zaw_finite_f(xform->scale, 3) ||
        !zaw_finite_f(xform->rotation, 4))
        return 0;
    zaw_xform_to_zwe(xform, &tf);
    q.w = tf.quaternion[3];
    q.x = tf.quaternion[0];
    q.y = tf.quaternion[1];
    q.z = tf.quaternion[2];
    return zwe_transform_valid(&tf) && zcontract_si_quat_unit(q);
}

void zaw_xform_to_zwe(const zaw_xform *xform, zwe_transform *out)
{
    memset(out, 0, sizeof *out);
    memcpy(out->position, xform->position, sizeof out->position);
    memcpy(out->quaternion, xform->rotation, sizeof out->quaternion);
    memcpy(out->scale, xform->scale, sizeof out->scale);
}

void zaw_bounds_add(double bounds[6], int *any, double x, double y, double z)
{
    if (!*any) {
        bounds[0] = bounds[3] = x;
        bounds[1] = bounds[4] = y;
        bounds[2] = bounds[5] = z;
        *any = 1;
        return;
    }
    if (x < bounds[0]) bounds[0] = x;
    if (y < bounds[1]) bounds[1] = y;
    if (z < bounds[2]) bounds[2] = z;
    if (x > bounds[3]) bounds[3] = x;
    if (y > bounds[4]) bounds[4] = y;
    if (z > bounds[5]) bounds[5] = z;
}

void zaw_bounds_of(const zwe_entity *table, double bounds[6])
{
    int any = 0;
    memset(bounds, 0, 6 * sizeof bounds[0]);
    for (uint32_t i = 0; i < ZAW_ENTS; ++i) {
        if (!table[i].live)
            continue;
        zaw_bounds_add(bounds, &any, table[i].transform.position[0],
                       table[i].transform.position[1],
                       table[i].transform.position[2]);
    }
}

uint32_t zaw_milli_f(float value)
{
    if (value <= 0.f)
        return 0;
    return (uint32_t)(value * 1000.0f + 0.5f);
}

const char *zaw_op_name(zaw_op op)
{
    if ((unsigned)op >= ZAW_OP_COUNT)
        return "";
    return k_name[op];
}

zaw_op zaw_op_from_name(const char *name)
{
    if (!name)
        return ZAW_OP_NONE;
    for (uint32_t i = 1; i < ZAW_OP_COUNT; ++i)
        if (strcmp(name, k_name[i]) == 0)
            return (zaw_op)i;
    return ZAW_OP_NONE;
}

const char *zaw_err_name(zaw_err err)
{
    static const char *const name[] = {
        "ok", "arg", "denied", "state", "not_found", "capacity", "stale", "range"
    };
    if ((unsigned)err >= sizeof name / sizeof name[0])
        return "range";
    return name[err];
}

uint64_t zaw_digest(const zaw_session *s)
{
    struct zcontract_digest digest;
    uint64_t base;
    unsigned char version = 1;
    if (!zaw_ready(s))
        return 0;
    zcontract_digest_init(&digest);
    zcontract_digest_update(&digest, &version, 1);
    base = zwe_world_digest(&s->world);
    zcontract_digest_update(&digest, &base, sizeof base);
    zcontract_digest_update(&digest, s->meta_live, sizeof s->meta_live);
    zcontract_digest_update(&digest, s->mat_live, sizeof s->mat_live);
    zcontract_digest_update(&digest, s->anim_live, sizeof s->anim_live);
    zcontract_digest_update(&digest, &s->wx_live, sizeof s->wx_live);
    zcontract_digest_update(&digest, s->ter_live, sizeof s->ter_live);
    return zcontract_digest_finish(&digest);
}

size_t zaw_session_size(void)
{
    return sizeof(zaw_session);
}

static void zaw_seed_weather(zaw_session *s)
{
    s->wx_live.sun = 45.f;
    s->wx_live.cloud = 0.2f;
    s->wx_live.rain = 0.f;
    s->wx_live.fog = 0.05f;
    s->wx_live.wind = 1.f;
    s->wx_stage = s->wx_live;
}

static zaw_err zaw_boot(zaw_session *s)
{
    size_t need = zscene_bytes_needed(ZAW_ENTS, ZAW_PROPS, 0);
    zwe_status status = zwe_world_init(&s->world, s->entities, ZAW_ENTS, s->staging,
                                       s->staged, ZAW_TX, s->jchanges, ZAW_JCHANGES,
                                       s->journal, ZAW_JOURNAL);
    if (status != ZWE_OK)
        return zaw_map_zwe(status);
    if (!need || need > sizeof s->scene_mem)
        return ZAW_ERR_CAPACITY;
    if (!zscene_init(&s->scene, s->scene_mem, sizeof s->scene_mem, ZAW_ENTS, ZAW_PROPS, 0))
        return ZAW_ERR_STATE;
    s->life = ZCONTRACT_UNINITIALIZED;
    if (zcontract_lifecycle_transition(&s->life, ZCONTRACT_LOADING) != ZCONTRACT_OK)
        return ZAW_ERR_STATE;
    if (zcontract_lifecycle_transition(&s->life, ZCONTRACT_READY) != ZCONTRACT_OK)
        return ZAW_ERR_STATE;
    zaw_seed_weather(s);
    s->magic = ZAW_MAGIC;
    return ZAW_OK;
}

zaw_err zaw_init(void *memory, size_t bytes, zaw_session **out)
{
    zaw_session *s = memory;
    if (!memory || !out || bytes < sizeof(zaw_session))
        return ZAW_ERR_ARG;
    if ((uintptr_t)memory % 64u != 0)
        return ZAW_ERR_ARG;
    memset(memory, 0, sizeof(zaw_session));
    *out = 0;
    zaw_err err = zaw_boot(s);
    if (err != ZAW_OK) {
        memset(memory, 0, sizeof(zaw_session));
        return err;
    }
    *out = s;
    return ZAW_OK;
}

zaw_err zaw_execute(zaw_session *s, const zaw_request *req, zaw_result *out)
{
    zaw_op op;
    zaw_err err;
    if (!out)
        return ZAW_ERR_ARG;
    memset(out, 0, sizeof *out);
    if (!zaw_ready(s) || !req)
        return zaw_fail(out, ZAW_ERR_ARG);
    op = req->op;
    if (op == ZAW_OP_NONE)
        op = zaw_op_from_name(req->name);
    if (op <= ZAW_OP_NONE || op >= ZAW_OP_COUNT)
        return zaw_fail(out, ZAW_ERR_ARG);
    out->op = op;
    if ((req->grant_mask & k_cap[op]) == 0)
        return zaw_fail(out, ZAW_ERR_DENIED);
    err = (req->flags & ZAW_FLAG_DRY) ? k_dry[op](s, req, out) : k_fn[op](s, req, out);
    out->op = op;
    out->err = err;
    return err;
}
