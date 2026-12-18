/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaw_internal.h"

#include <math.h>
#include <string.h>

static void zaw_identity(zaw_xform *xform)
{
    memset(xform, 0, sizeof *xform);
    xform->rotation[3] = 1.0;
    xform->scale[0] = xform->scale[1] = xform->scale[2] = 1.0;
}

static void zaw_at(zaw_xform *xform, double x, double y, double z, double sx, double sy, double sz)
{
    zaw_identity(xform);
    xform->position[0] = x;
    xform->position[1] = y;
    xform->position[2] = z;
    xform->scale[0] = sx;
    xform->scale[1] = sy;
    xform->scale[2] = sz;
}

zaw_err zaw_add_entity(zaw_session *s, uint64_t parent, const zaw_xform *xform,
                       uint64_t tags, const uint8_t asset[32], uint32_t kind,
                       uint64_t *out)
{
    zwe_op op;
    zwe_status status;
    uint32_t slot;
    if (!s || !s->tx || !xform || !out)
        return ZAW_ERR_ARG;
    if (!zaw_xform_ok(xform) || !zaw_kind_ok(kind))
        return ZAW_ERR_ARG;
    memset(&op, 0, sizeof op);
    op.type = ZWE_CREATE;
    op.parent = parent;
    op.tags = tags | zaw_kind_tag(kind);
    zaw_xform_to_zwe(xform, &op.transform);
    if (asset)
        memcpy(op.asset.hash, asset, 32);
    status = zwe_tx_add(&s->world, &op, out);
    if (status != ZWE_OK)
        return zaw_map_zwe(status);
    slot = zaw_slot(s->world.staging, *out);
    if (slot >= ZAW_ENTS)
        return ZAW_ERR_STATE;
    memset(&s->meta_stage[slot], 0, sizeof s->meta_stage[slot]);
    s->meta_stage[slot].kind = kind;
    s->tx_created++;
    return ZAW_OK;
}

static zaw_meta *zaw_stage_meta(zaw_session *s, uint64_t handle)
{
    uint32_t slot = zaw_slot(s->world.staging, handle);
    if (slot >= ZAW_ENTS)
        return 0;
    return &s->meta_stage[slot];
}

static int zaw_fok(double v)
{
    return isfinite((float)v);
}

static int zaw_at_ok(double x, double y, double z, double sx, double sy, double sz)
{
    zaw_xform xf;
    zaw_at(&xf, x, y, z, sx, sy, sz);
    return zaw_xform_ok(&xf);
}

static int zaw_span_ok(double v)
{
    return zaw_fok(v) && v > 0.0;
}

static int zaw_floors_ok(const zaw_request *r)
{
    const double *p = r->xform.position;
    for (uint32_t i = 0; i < r->floors; ++i)
        if (!zaw_at_ok(p[0], p[1] + (double)i * r->floor_h, p[2],
                       r->footprint_x, r->floor_h, r->footprint_z))
            return 0;
    if (!zaw_at_ok(p[0], p[1] + (double)r->floors * r->floor_h, p[2],
                   r->footprint_x, r->roof_h, r->footprint_z))
        return 0;
    if (!r->doors)
        return 1;
    return zaw_at_ok(p[0], p[1], p[2] + r->footprint_z * 0.5, 1.0, 2.0, 0.2);
}

int zaw_building_ok(const zaw_request *r)
{
    if (!r || r->floors < 1 || r->floors > 4 || r->doors > 4)
        return 0;
    if (!zaw_span_ok(r->footprint_x) || !zaw_span_ok(r->footprint_z))
        return 0;
    if (!zaw_span_ok(r->floor_h) || !zaw_span_ok(r->roof_h))
        return 0;
    if (!zaw_xform_ok(&r->xform))
        return 0;
    return zaw_floors_ok(r);
}

static void zaw_note_building(zaw_session *s, uint64_t root, const zaw_request *r)
{
    zaw_meta *meta = zaw_stage_meta(s, root);
    uint32_t slot;
    if (!meta)
        return;
    meta->floors = r->floors;
    meta->doors = r->doors;
    meta->material = r->material;
    meta->footprint_x = (float)r->footprint_x;
    meta->footprint_z = (float)r->footprint_z;
    meta->floor_h = (float)r->floor_h;
    meta->roof_h = (float)r->roof_h;
    slot = zaw_slot(s->world.staging, root);
    memset(&s->mat_stage[slot], 0, sizeof s->mat_stage[slot]);
    s->mat_stage[slot].active = 1;
    s->mat_stage[slot].albedo[0] = (float)r->material / 8.f;
    s->mat_stage[slot].albedo[1] = s->mat_stage[slot].albedo[0];
    s->mat_stage[slot].albedo[2] = s->mat_stage[slot].albedo[0];
    s->mat_stage[slot].rough = 0.8f;
    s->mat_stage[slot].metal = 0.f;
}

static zaw_err zaw_place_floors(zaw_session *s, uint64_t root, const zaw_request *r)
{
    for (uint32_t i = 0; i < r->floors; ++i) {
        zaw_xform xf;
        uint64_t child = 0;
        uint8_t asset[32];
        zaw_err err;
        memset(asset, 0, sizeof asset);
        asset[0] = (uint8_t)r->material;
        zaw_at(&xf, r->xform.position[0], r->xform.position[1] + (double)i * r->floor_h,
               r->xform.position[2], r->footprint_x, r->floor_h, r->footprint_z);
        err = zaw_add_entity(s, root, &xf, r->tags, asset, ZAW_KIND_FLOOR, &child);
        if (err != ZAW_OK)
            return err;
        (void)child;
    }
    return ZAW_OK;
}

static zaw_err zaw_place_door(zaw_session *s, uint64_t root, const zaw_request *r)
{
    zaw_xform xf;
    uint64_t child = 0;
    uint8_t asset[32];
    if (!r->doors)
        return ZAW_OK;
    memset(asset, 0, sizeof asset);
    asset[0] = (uint8_t)r->material;
    zaw_at(&xf, r->xform.position[0], r->xform.position[1],
           r->xform.position[2] + r->footprint_z * 0.5, 1.0, 2.0, 0.2);
    return zaw_add_entity(s, root, &xf, r->tags, asset, ZAW_KIND_DOOR, &child);
}

static zaw_err zaw_place_roof(zaw_session *s, uint64_t root, const zaw_request *r)
{
    zaw_xform xf;
    uint64_t child = 0;
    uint8_t asset[32];
    memset(asset, 0, sizeof asset);
    asset[0] = (uint8_t)r->material;
    zaw_at(&xf, r->xform.position[0], r->xform.position[1] + (double)r->floors * r->floor_h,
           r->xform.position[2], r->footprint_x, r->roof_h, r->footprint_z);
    return zaw_add_entity(s, root, &xf, r->tags, asset, ZAW_KIND_ROOF, &child);
}

zaw_err zaw_op_place_building(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    uint32_t need;
    int opened = 0;
    uint64_t root = 0;
    uint8_t asset[32];
    zaw_err err;
    if (!zaw_building_ok(r))
        return ZAW_ERR_ARG;
    need = 2u + r->floors + (r->doors ? 1u : 0u);
    err = zaw_need(s, need, &opened);
    if (err != ZAW_OK)
        return err;
    memset(asset, 0, sizeof asset);
    asset[0] = (uint8_t)r->material;
    err = zaw_add_entity(s, 0, &r->xform, r->tags, asset, ZAW_KIND_BUILDING, &root);
    if (err == ZAW_OK)
        err = zaw_place_floors(s, root, r);
    if (err == ZAW_OK)
        err = zaw_place_door(s, root, r);
    if (err == ZAW_OK)
        err = zaw_place_roof(s, root, r);
    if (err != ZAW_OK) {
        if (opened)
            zaw_abort_tx(s);
        return err;
    }
    zaw_note_building(s, root, r);
    out->handle = root;
    out->count = need;
    out->created = s->tx_created;
    return ZAW_OK;
}

zaw_err zaw_op_spawn(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    int opened = 0;
    uint64_t handle = 0;
    zaw_err err;
    if (!zaw_xform_ok(&r->xform) || !zaw_kind_ok(r->kind))
        return ZAW_ERR_ARG;
    err = zaw_need(s, 1, &opened);
    if (err != ZAW_OK)
        return err;
    err = zaw_add_entity(s, 0, &r->xform, r->tags, r->asset, r->kind, &handle);
    if (err != ZAW_OK) {
        if (opened)
            zaw_abort_tx(s);
        return err;
    }
    out->handle = handle;
    out->count = 1;
    out->created = s->tx_created;
    return ZAW_OK;
}

uint32_t zaw_target(const zaw_session *s, uint64_t handle)
{
    return zaw_slot(zaw_view(s), handle);
}

zaw_err zaw_op_transform(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    zwe_op op;
    zwe_status status;
    uint32_t slot;
    int opened;
    zaw_err err;
    if (!zaw_xform_ok(&r->xform))
        return ZAW_ERR_ARG;
    slot = zaw_target(s, r->target);
    if (slot >= ZAW_ENTS)
        return ZAW_ERR_STALE;
    opened = !s->tx;
    err = zaw_ensure_tx(s);
    if (err != ZAW_OK)
        return err;
    if (s->world.tx_count >= s->world.transaction_cap)
        return zaw_tx_fail(s, opened, ZAW_ERR_CAPACITY);
    memset(&op, 0, sizeof op);
    op.type = ZWE_SET_TRANSFORM;
    op.entity = r->target;
    zaw_xform_to_zwe(&r->xform, &op.transform);
    status = zwe_tx_add(&s->world, &op, 0);
    if (status != ZWE_OK)
        return zaw_tx_fail(s, opened, zaw_map_zwe(status));
    s->tx_modified++;
    out->handle = r->target;
    out->modified = s->tx_modified;
    return ZAW_OK;
}

static double zaw_len(const zaw_vec3 *a, const zaw_vec3 *b)
{
    double dx = b->x - a->x;
    double dz = b->z - a->z;
    return sqrt(dx * dx + dz * dz);
}

static int zaw_seg_ok(const zaw_vec3 *a, const zaw_vec3 *b, double width)
{
    double dx = b->x - a->x;
    double dz = b->z - a->z;
    double len = sqrt(dx * dx + dz * dz);
    double mx = (a->x + b->x) * 0.5;
    double mz = (a->z + b->z) * 0.5;
    if (!zaw_fok(dx) || !zaw_fok(dz) || !zaw_fok(len) || !zaw_fok(mx) || !zaw_fok(mz))
        return 0;
    return zaw_at_ok(mx, b->y, mz, len, 0.2, width);
}

static int zaw_segs_ok(const zaw_request *r)
{
    for (uint32_t i = 1; i < r->point_count; ++i)
        if (!zaw_seg_ok(&r->points[i - 1], &r->points[i], r->width))
            return 0;
    return 1;
}

int zaw_road_ok(const zaw_request *r)
{
    if (!r || !r->points)
        return 0;
    if (r->point_count < 2 || r->point_count > ZAW_POINTS)
        return 0;
    if (!zaw_fok(r->width) || !(r->width > 0.0) || r->lanes < 1 || r->lanes > 4)
        return 0;
    for (uint32_t i = 0; i < r->point_count; ++i)
        if (!zaw_fok(r->points[i].x) || !zaw_fok(r->points[i].y) ||
            !zaw_fok(r->points[i].z))
            return 0;
    return zaw_segs_ok(r);
}

static void zaw_note_road(zaw_session *s, uint64_t root, const zaw_request *r)
{
    zaw_meta *meta = zaw_stage_meta(s, root);
    if (!meta)
        return;
    meta->lanes = r->lanes;
    meta->material = r->material;
    meta->width = (float)r->width;
    meta->npoints = r->point_count;
    for (uint32_t i = 0; i < r->point_count; ++i) {
        meta->px[i] = (float)r->points[i].x;
        meta->pz[i] = (float)r->points[i].z;
    }
}

static zaw_err zaw_road_segments(zaw_session *s, uint64_t root, const zaw_request *r)
{
    for (uint32_t i = 1; i < r->point_count; ++i) {
        double len = zaw_len(&r->points[i - 1], &r->points[i]);
        zaw_xform xf;
        uint64_t child = 0;
        uint8_t asset[32];
        zaw_err err;
        if (!(len > 0.0))
            return ZAW_ERR_ARG;
        memset(asset, 0, sizeof asset);
        asset[0] = (uint8_t)r->material;
        zaw_at(&xf, (r->points[i - 1].x + r->points[i].x) * 0.5, r->points[i].y,
               (r->points[i - 1].z + r->points[i].z) * 0.5, len, 0.2, r->width);
        err = zaw_add_entity(s, root, &xf, r->tags, asset, ZAW_KIND_SEGMENT, &child);
        if (err != ZAW_OK)
            return err;
    }
    return ZAW_OK;
}

zaw_err zaw_op_create_road(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    int opened = 0;
    uint64_t root = 0;
    zaw_xform xf;
    uint8_t asset[32];
    zaw_err err;
    uint32_t need;
    if (!zaw_road_ok(r))
        return ZAW_ERR_ARG;
    need = r->point_count;
    err = zaw_need(s, need, &opened);
    if (err != ZAW_OK)
        return err;
    memset(asset, 0, sizeof asset);
    asset[0] = (uint8_t)r->material;
    zaw_at(&xf, r->points[0].x, r->points[0].y, r->points[0].z, 1, 1, 1);
    err = zaw_add_entity(s, 0, &xf, r->tags, asset, ZAW_KIND_ROAD, &root);
    if (err == ZAW_OK)
        err = zaw_road_segments(s, root, r);
    if (err != ZAW_OK) {
        if (opened)
            zaw_abort_tx(s);
        return err;
    }
    zaw_note_road(s, root, r);
    out->handle = root;
    out->count = need;
    out->created = s->tx_created;
    return ZAW_OK;
}
