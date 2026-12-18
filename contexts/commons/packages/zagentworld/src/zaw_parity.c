/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaw_check.h"

#include <math.h>
#include <string.h>

static int dry_eq(zaw_session *s, zaw_request *r, zaw_err expect)
{
    zaw_result o;
    uint64_t digest = zaw_digest(s);
    int tx = zaw_t_tx(s);
    r->flags = ZAW_FLAG_DRY;
    if (zaw_execute(s, r, &o) != expect || zaw_digest(s) != digest || zaw_t_tx(s) != tx)
        return 0;
    r->flags = 0;
    return zaw_execute(s, r, &o) == expect;
}

static int parity_args(zaw_session *s)
{
    zaw_request r;
    zaw_vec3 pts[2];
    memset(pts, 0, sizeof pts);
    pts[0].x = NAN;
    pts[1].x = 1.0;
    zaw_t_req(&r, ZAW_OP_CREATE_ROAD);
    r.points = pts;
    r.point_count = 2;
    r.width = 2.0;
    r.lanes = 1;
    if (!dry_eq(s, &r, ZAW_ERR_ARG))
        return 0;
    pts[0].x = pts[1].x = 1.0;
    pts[0].z = pts[1].z = 1.0;
    if (!dry_eq(s, &r, ZAW_ERR_ARG))
        return 0;
    pts[1].x = 2.0;
    r.width = INFINITY;
    if (!dry_eq(s, &r, ZAW_ERR_ARG))
        return 0;
    zaw_t_req(&r, ZAW_OP_PAINT_TERRAIN);
    r.brush_x = 1;
    r.brush_z = 1;
    r.brush_r = 1;
    r.material = 1;
    r.height_delta = NAN;
    if (!dry_eq(s, &r, ZAW_ERR_ARG))
        return 0;
    r.height_delta = 1.0;
    r.material = 65536u;
    if (!dry_eq(s, &r, ZAW_ERR_ARG))
        return 0;
    zaw_t_req(&r, ZAW_OP_SET_MATERIAL);
    r.albedo[0] = 2.f;
    if (!dry_eq(s, &r, ZAW_ERR_ARG))
        return 0;
    zaw_t_req(&r, ZAW_OP_ANIMATE);
    r.cursor = NAN;
    if (!dry_eq(s, &r, ZAW_ERR_ARG))
        return 0;
    zaw_t_req(&r, ZAW_OP_SET_WEATHER);
    r.sun = 999.f;
    if (!dry_eq(s, &r, ZAW_ERR_ARG))
        return 0;
    zaw_t_req(&r, ZAW_OP_SIMULATE);
    if (!dry_eq(s, &r, ZAW_ERR_ARG))
        return 0;
    zaw_t_req(&r, ZAW_OP_COMMIT);
    return dry_eq(s, &r, ZAW_ERR_STATE);
}

static int parity_flow(zaw_session *s)
{
    zaw_request r;
    zaw_result o;
    zaw_t_req(&r, ZAW_OP_SPAWN);
    r.kind = ZAW_KIND_PROP;
    if (!dry_eq(s, &r, ZAW_OK))
        return 0;
    zaw_t_req(&r, ZAW_OP_COMMIT);
    if (!dry_eq(s, &r, ZAW_OK))
        return 0;
    if (!dry_eq(s, &r, ZAW_ERR_STATE))
        return 0;
    zaw_t_req(&r, ZAW_OP_SPAWN);
    r.kind = ZAW_KIND_PROP;
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return 0;
    zaw_t_req(&r, ZAW_OP_SIMULATE);
    r.ticks = 1;
    return dry_eq(s, &r, ZAW_ERR_STATE);
}

static int fill(zaw_session *s, uint32_t n, double base)
{
    for (uint32_t i = 0; i < n; ++i) {
        zaw_request r;
        zaw_result o;
        zaw_t_req(&r, ZAW_OP_SPAWN);
        r.kind = ZAW_KIND_PROP;
        r.xform.position[0] = base + (double)i;
        if (zaw_execute(s, &r, &o) != ZAW_OK)
            return 0;
    }
    return 1;
}

static int parity_cap(zaw_session *s)
{
    zaw_request r;
    zaw_vec3 pts[4];
    if (!fill(s, 38, 0.0))
        return 0;
    zaw_t_req(&r, ZAW_OP_PLACE_BUILDING);
    r.footprint_x = r.footprint_z = r.floor_h = r.roof_h = 1.0;
    r.floors = 1;
    if (!dry_eq(s, &r, ZAW_ERR_CAPACITY))
        return 0;
    memset(pts, 0, sizeof pts);
    pts[1].x = 1.0;
    pts[2].x = 2.0;
    pts[3].x = 3.0;
    zaw_t_req(&r, ZAW_OP_CREATE_ROAD);
    r.points = pts;
    r.point_count = 4;
    r.width = 1.0;
    r.lanes = 1;
    if (!dry_eq(s, &r, ZAW_ERR_CAPACITY))
        return 0;
    if (!fill(s, 2, 100.0))
        return 0;
    zaw_t_req(&r, ZAW_OP_SPAWN);
    r.kind = ZAW_KIND_PROP;
    return dry_eq(s, &r, ZAW_ERR_CAPACITY);
}

static int parity_undo(zaw_session *s)
{
    zaw_request r;
    for (int i = 0; i < 4; ++i)
        if (!zaw_t_cycle(s, i))
            return 0;
    zaw_t_req(&r, ZAW_OP_SPAWN);
    r.kind = ZAW_KIND_PROP;
    return dry_eq(s, &r, ZAW_ERR_CAPACITY);
}

int zaw_check_parity(void)
{
    zaw_session *s = zaw_t_fresh();
    if (!s || !parity_args(s))
        return 0;
    s = zaw_t_fresh();
    if (!s || !parity_flow(s))
        return 0;
    s = zaw_t_fresh();
    if (!s || !parity_cap(s))
        return 0;
    s = zaw_t_fresh();
    return s && parity_undo(s);
}
