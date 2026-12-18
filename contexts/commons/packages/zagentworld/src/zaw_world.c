/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaw_internal.h"

#include <math.h>
#include <string.h>

uint32_t zaw_brush_count(const zaw_request *r)
{
    uint32_t n = 0;
    int radius;
    if (!r || r->brush_r > 3)
        return 0;
    radius = (int)r->brush_r;
    for (int dz = -radius; dz <= radius; ++dz) {
        for (int dx = -radius; dx <= radius; ++dx) {
            int x = r->brush_x + dx;
            int z = r->brush_z + dz;
            if (dx * dx + dz * dz > radius * radius)
                continue;
            if (x < 0 || z < 0 || x >= ZAW_TW || z >= ZAW_TH)
                continue;
            ++n;
        }
    }
    return n;
}

int zaw_paint_ok(const zaw_request *r)
{
    if (!r || !isfinite((float)r->height_delta) || r->brush_r > 3)
        return 0;
    return r->material <= 65535u && zaw_brush_count(r) > 0;
}

static void zaw_paint_cell(zaw_session *s, int x, int z, const zaw_request *r)
{
    uint32_t i = (uint32_t)z * ZAW_TW + (uint32_t)x;
    if (s->stroke_n < ZAW_STROKE) {
        zaw_stroke *cell = &s->stroke[s->stroke_n++];
        cell->x = (uint16_t)x;
        cell->z = (uint16_t)z;
        cell->before_h = s->ter_stage[i].height;
        cell->before_m = s->ter_stage[i].material;
    }
    double next_h = (double)s->ter_stage[i].height + r->height_delta;
    if (next_h > 1e6)
        next_h = 1e6;
    if (next_h < -1e6)
        next_h = -1e6;
    s->ter_stage[i].height = (float)next_h;
    s->ter_stage[i].material = (uint16_t)r->material;
}

zaw_err zaw_op_paint(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    int radius;
    zaw_err err;
    if (!zaw_paint_ok(r))
        return ZAW_ERR_ARG;
    err = zaw_ensure_tx(s);
    if (err != ZAW_OK)
        return err;
    radius = (int)r->brush_r;
    for (int dz = -radius; dz <= radius; ++dz) {
        for (int dx = -radius; dx <= radius; ++dx) {
            int x = r->brush_x + dx;
            int z = r->brush_z + dz;
            if (dx * dx + dz * dz > radius * radius)
                continue;
            if (x < 0 || z < 0 || x >= ZAW_TW || z >= ZAW_TH)
                continue;
            zaw_paint_cell(s, x, z, r);
        }
    }
    s->terrain_dirty = 1;
    out->count = s->stroke_n;
    out->terrain_dirty = 1;
    return ZAW_OK;
}

static int zaw_color_ok(float v)
{
    return isfinite(v) && v >= 0.f && v <= 1.f;
}

int zaw_material_ok(const zaw_request *r)
{
    if (!r)
        return 0;
    if (!zaw_color_ok(r->albedo[0]) || !zaw_color_ok(r->albedo[1]) || !zaw_color_ok(r->albedo[2]))
        return 0;
    return zaw_color_ok(r->rough) && zaw_color_ok(r->metal);
}

zaw_err zaw_op_material(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    uint32_t slot;
    zaw_mat *mat;
    zaw_err err;
    if (!zaw_material_ok(r))
        return ZAW_ERR_ARG;
    slot = zaw_target(s, r->target);
    if (slot >= ZAW_ENTS)
        return ZAW_ERR_STALE;
    err = zaw_ensure_tx(s);
    if (err != ZAW_OK)
        return err;
    mat = &s->mat_stage[slot];
    memset(mat, 0, sizeof *mat);
    mat->albedo[0] = r->albedo[0];
    mat->albedo[1] = r->albedo[1];
    mat->albedo[2] = r->albedo[2];
    mat->rough = r->rough;
    mat->metal = r->metal;
    mat->active = 1;
    s->tx_modified++;
    out->handle = r->target;
    out->modified = s->tx_modified;
    return ZAW_OK;
}

int zaw_weather_ok(const zaw_request *r)
{
    if (!r || !isfinite(r->sun) || !isfinite(r->wind))
        return 0;
    if (r->sun < -90.f || r->sun > 90.f || r->wind < -100.f || r->wind > 100.f)
        return 0;
    if (!zaw_color_ok(r->cloud) || !zaw_color_ok(r->rain) || !zaw_color_ok(r->fog))
        return 0;
    return 1;
}

zaw_err zaw_op_weather(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    zaw_err err;
    if (!zaw_weather_ok(r))
        return ZAW_ERR_ARG;
    err = zaw_ensure_tx(s);
    if (err != ZAW_OK)
        return err;
    s->wx_stage.sun = r->sun;
    s->wx_stage.cloud = r->cloud;
    s->wx_stage.rain = r->rain;
    s->wx_stage.fog = r->fog;
    s->wx_stage.wind = r->wind;
    s->weather_dirty = 1;
    out->weather_dirty = 1;
    out->weather[0] = s->wx_stage.sun;
    out->weather[1] = s->wx_stage.cloud;
    out->weather[2] = s->wx_stage.rain;
    out->weather[3] = s->wx_stage.fog;
    out->weather[4] = s->wx_stage.wind;
    return ZAW_OK;
}

zaw_err zaw_op_animate(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    uint32_t slot;
    zaw_anim *anim;
    zaw_err err;
    if (!isfinite(r->cursor))
        return ZAW_ERR_ARG;
    slot = zaw_target(s, r->target);
    if (slot >= ZAW_ENTS)
        return ZAW_ERR_STALE;
    err = zaw_ensure_tx(s);
    if (err != ZAW_OK)
        return err;
    anim = &s->anim_stage[slot];
    memset(anim, 0, sizeof *anim);
    anim->clip = r->clip;
    anim->cursor = r->cursor;
    if (r->flags & ZAW_FLAG_ADVANCE)
        anim->cursor += 0.5f;
    anim->active = 1;
    s->tx_modified++;
    out->handle = r->target;
    out->modified = s->tx_modified;
    return ZAW_OK;
}

static int zaw_box_ok(const zaw_request *r)
{
    if (r->query_min.x > r->query_max.x)
        return 0;
    if (r->query_min.y > r->query_max.y)
        return 0;
    if (r->query_min.z > r->query_max.z)
        return 0;
    return 1;
}

static int zaw_match(const zaw_session *s, const zwe_entity *e, uint32_t slot, const zaw_request *r)
{
    const zaw_meta *meta = zaw_meta_view(s);
    double x = e->transform.position[0];
    double y = e->transform.position[1];
    double z = e->transform.position[2];
    if (r->query_kind && meta[slot].kind != r->query_kind)
        return 0;
    if (r->query_tags && (e->tags & r->query_tags) != r->query_tags)
        return 0;
    if (x < r->query_min.x || x > r->query_max.x)
        return 0;
    if (y < r->query_min.y || y > r->query_max.y)
        return 0;
    if (z < r->query_min.z || z > r->query_max.z)
        return 0;
    return 1;
}

zaw_err zaw_op_query(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    const zwe_entity *table;
    uint32_t n = 0;
    uint32_t written = 0;
    if (!zaw_box_ok(r))
        return ZAW_ERR_ARG;
    if (r->out_cap && !r->out_handles)
        return ZAW_ERR_ARG;
    table = zaw_view(s);
    for (uint32_t i = 0; i < ZAW_ENTS; ++i) {
        uint64_t handle;
        if (!table[i].live || !zaw_match(s, &table[i], i, r))
            continue;
        handle = ((uint64_t)table[i].generation << 32) | i;
        if (written < r->out_cap)
            r->out_handles[written++] = handle;
        ++n;
    }
    out->count = n;
    out->entities = zaw_count(table);
    return ZAW_OK;
}

static void zaw_copy_weather(const zaw_weather *wx, float out[5])
{
    out[0] = wx->sun;
    out[1] = wx->cloud;
    out[2] = wx->rain;
    out[3] = wx->fog;
    out[4] = wx->wind;
}

zaw_err zaw_op_inspect(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    const zwe_entity *table = zaw_view(s);
    const zaw_weather *wx = s->tx ? &s->wx_stage : &s->wx_live;
    (void)r;
    out->entities = zaw_count(table);
    out->created = s->tx_created;
    out->modified = s->tx_modified;
    out->deleted = s->tx_deleted;
    out->terrain_dirty = s->terrain_dirty;
    out->weather_dirty = s->weather_dirty;
    out->tx = s->tx;
    out->count = s->stroke_n;
    out->digest = zaw_digest(s);
    out->checksum = zwe_world_digest(&s->world);
    zaw_bounds_of(table, out->bounds);
    zaw_copy_weather(wx, out->weather);
    return ZAW_OK;
}
