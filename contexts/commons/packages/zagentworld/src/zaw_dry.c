/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaw_internal.h"

#include <math.h>
#include <string.h>

zaw_err zaw_dry_inspect(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    return zaw_op_inspect(s, r, o);
}

zaw_err zaw_dry_query(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    zaw_request copy;
    if (r->out_cap && !r->out_handles)
        return ZAW_ERR_ARG;
    copy = *r;
    copy.out_handles = 0;
    copy.out_cap = 0;
    return zaw_op_query(s, &copy, o);
}

zaw_err zaw_dry_preview(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    return zaw_op_preview(s, r, o);
}

zaw_err zaw_dry_compare(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    return zaw_op_compare(s, r, o);
}

zaw_err zaw_dry_spawn(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    zaw_err err;
    if (!zaw_xform_ok(&r->xform) || !zaw_kind_ok(r->kind))
        return ZAW_ERR_ARG;
    err = zaw_open_ok(s);
    if (err != ZAW_OK)
        return err;
    if (zaw_room(s) < 1)
        return ZAW_ERR_CAPACITY;
    o->count = 1;
    o->created = 1;
    return ZAW_OK;
}

zaw_err zaw_dry_transform(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    zaw_err err;
    if (!zaw_xform_ok(&r->xform))
        return ZAW_ERR_ARG;
    if (zaw_target(s, r->target) >= ZAW_ENTS)
        return ZAW_ERR_STALE;
    err = zaw_open_ok(s);
    if (err != ZAW_OK)
        return err;
    if (s->tx && s->world.tx_count >= s->world.transaction_cap)
        return ZAW_ERR_CAPACITY;
    o->handle = r->target;
    o->modified = 1;
    return ZAW_OK;
}

zaw_err zaw_dry_place(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    uint32_t need;
    zaw_err err;
    if (!zaw_building_ok(r))
        return ZAW_ERR_ARG;
    need = 2u + r->floors + (r->doors ? 1u : 0u);
    err = zaw_open_ok(s);
    if (err != ZAW_OK)
        return err;
    if (zaw_room(s) < need)
        return ZAW_ERR_CAPACITY;
    o->count = need;
    o->created = need;
    return ZAW_OK;
}

zaw_err zaw_dry_road(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    zaw_err err;
    if (!zaw_road_ok(r))
        return ZAW_ERR_ARG;
    err = zaw_open_ok(s);
    if (err != ZAW_OK)
        return err;
    if (zaw_room(s) < r->point_count)
        return ZAW_ERR_CAPACITY;
    o->count = r->point_count;
    o->created = r->point_count;
    return ZAW_OK;
}

zaw_err zaw_dry_paint(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    zaw_err err;
    if (!zaw_paint_ok(r))
        return ZAW_ERR_ARG;
    err = zaw_open_ok(s);
    if (err != ZAW_OK)
        return err;
    o->count = zaw_brush_count(r);
    o->terrain_dirty = 1;
    return ZAW_OK;
}

zaw_err zaw_dry_material(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    zaw_err err;
    if (!zaw_material_ok(r))
        return ZAW_ERR_ARG;
    if (zaw_target(s, r->target) >= ZAW_ENTS)
        return ZAW_ERR_STALE;
    err = zaw_open_ok(s);
    if (err != ZAW_OK)
        return err;
    o->handle = r->target;
    o->modified = 1;
    return ZAW_OK;
}

zaw_err zaw_dry_weather(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    zaw_err err;
    if (!zaw_weather_ok(r))
        return ZAW_ERR_ARG;
    err = zaw_open_ok(s);
    if (err != ZAW_OK)
        return err;
    o->weather_dirty = 1;
    o->weather[0] = r->sun;
    o->weather[1] = r->cloud;
    o->weather[2] = r->rain;
    o->weather[3] = r->fog;
    o->weather[4] = r->wind;
    return ZAW_OK;
}

zaw_err zaw_dry_animate(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    zaw_err err;
    if (!isfinite(r->cursor))
        return ZAW_ERR_ARG;
    if (zaw_target(s, r->target) >= ZAW_ENTS)
        return ZAW_ERR_STALE;
    err = zaw_open_ok(s);
    if (err != ZAW_OK)
        return err;
    o->handle = r->target;
    o->modified = 1;
    return ZAW_OK;
}

zaw_err zaw_dry_simulate(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    if (s->tx)
        return ZAW_ERR_STATE;
    if (r->ticks < 1 || r->ticks > 10000u)
        return ZAW_ERR_ARG;
    o->count = s->sim_tick + r->ticks;
    o->checksum = zaw_hash_tick(s, o->count);
    o->digest = zaw_digest(s);
    return ZAW_OK;
}

zaw_err zaw_dry_capture(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    uint32_t saved;
    zaw_err err;
    if (s->tx)
        return ZAW_ERR_STATE;
    saved = s->snap_count;
    err = zaw_op_capture(s, r, o);
    if (err != ZAW_OK)
        return err;
    if (s->snap_count > saved) {
        s->snap_count = saved;
        memset(&s->snaps[saved], 0, sizeof s->snaps[saved]);
    }
    return ZAW_OK;
}

zaw_err zaw_dry_commit(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    if (!s->tx || !zaw_tx_dirty(s))
        return ZAW_ERR_STATE;
    if (s->undo_len >= ZAW_UNDO || zaw_props_needed(s) > ZAW_PROPS)
        return ZAW_ERR_CAPACITY;
    return zaw_op_preview(s, r, o);
}

zaw_err zaw_dry_undo(zaw_session *s, const zaw_request *r, zaw_result *o)
{
    (void)r;
    if (s->tx || !s->undo_len)
        return ZAW_ERR_STATE;
    o->count = 1;
    o->digest = zaw_digest(s);
    return ZAW_OK;
}
