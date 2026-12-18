/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaw_check.h"

#include <math.h>
#include <string.h>

static _Alignas(64) unsigned char g_mem[ZAW_SESSION_BYTES];

void zaw_t_req(zaw_request *r, zaw_op op)
{
    memset(r, 0, sizeof *r);
    r->op = op;
    r->grant_mask = ZAW_CAP_ALL;
    r->xform.rotation[3] = 1.0;
    r->xform.scale[0] = r->xform.scale[1] = r->xform.scale[2] = 1.0;
}

zaw_session *zaw_t_fresh(void)
{
    zaw_session *s = 0;
    if (zaw_init(g_mem, sizeof g_mem, &s) != ZAW_OK)
        return 0;
    return s;
}

int zaw_t_tx(zaw_session *s)
{
    zaw_request r;
    zaw_result o;
    zaw_t_req(&r, ZAW_OP_INSPECT);
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return -1;
    return (int)o.tx;
}

static int fail_closed(zaw_session *s, zaw_request *r, uint64_t digest)
{
    zaw_result o;
    if (zaw_execute(s, r, &o) == ZAW_OK)
        return 0;
    return zaw_t_tx(s) == 0 && zaw_digest(s) == digest;
}

static int b1_case(zaw_session *s, int kind)
{
    zaw_request r;
    uint64_t digest = zaw_digest(s);
    if (kind == 0) {
        zaw_t_req(&r, ZAW_OP_TRANSFORM);
        r.xform.scale[0] = 0.0;
    } else if (kind == 1) {
        zaw_t_req(&r, ZAW_OP_SET_WEATHER);
        r.sun = 999.f;
    } else if (kind == 2) {
        zaw_t_req(&r, ZAW_OP_SET_MATERIAL);
        r.albedo[0] = 2.f;
    } else if (kind == 3) {
        zaw_t_req(&r, ZAW_OP_ANIMATE);
        r.cursor = NAN;
        r.target = 1;
    } else {
        zaw_t_req(&r, ZAW_OP_PAINT_TERRAIN);
        r.brush_x = 1;
        r.brush_z = 1;
        r.brush_r = 1;
        r.material = 1;
        r.height_delta = NAN;
    }
    return fail_closed(s, &r, digest);
}

static int b1_recover(zaw_session *s)
{
    zaw_request r;
    zaw_result o;
    zaw_t_req(&r, ZAW_OP_SPAWN);
    r.kind = ZAW_KIND_PROP;
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return 0;
    zaw_t_req(&r, ZAW_OP_COMMIT);
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return 0;
    zaw_t_req(&r, ZAW_OP_UNDO);
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return 0;
    zaw_t_req(&r, ZAW_OP_SIMULATE);
    r.ticks = 1;
    return zaw_execute(s, &r, &o) == ZAW_OK && zaw_t_tx(s) == 0;
}

static int test_b1(void)
{
    zaw_session *s = zaw_t_fresh();
    if (!s)
        return 0;
    for (int i = 0; i < 5; ++i)
        if (!b1_case(s, i))
            return 0;
    return b1_recover(s);
}

int zaw_t_cycle(zaw_session *s, double x)
{
    zaw_request r;
    zaw_result o;
    zaw_t_req(&r, ZAW_OP_SPAWN);
    r.kind = ZAW_KIND_PROP;
    r.xform.position[0] = x;
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return 0;
    zaw_t_req(&r, ZAW_OP_COMMIT);
    return zaw_execute(s, &r, &o) == ZAW_OK;
}

static int test_b2(void)
{
    zaw_session *s = zaw_t_fresh();
    zaw_request r;
    zaw_result o;
    if (!s)
        return 0;
    for (int i = 0; i < 4; ++i)
        if (!zaw_t_cycle(s, i))
            return 0;
    zaw_t_req(&r, ZAW_OP_SPAWN);
    r.kind = ZAW_KIND_PROP;
    if (zaw_execute(s, &r, &o) != ZAW_ERR_CAPACITY || zaw_t_tx(s) != 0)
        return 0;
    zaw_t_req(&r, ZAW_OP_UNDO);
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return 0;
    zaw_t_req(&r, ZAW_OP_SIMULATE);
    r.ticks = 1;
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return 0;
    return zaw_t_cycle(s, 9.0);
}

static int staged(zaw_session *s, uint32_t *ents, uint32_t *created)
{
    zaw_request r;
    zaw_result o;
    zaw_t_req(&r, ZAW_OP_INSPECT);
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return 0;
    *ents = o.entities;
    *created = o.created;
    return 1;
}

static int test_b3(void)
{
    zaw_session *s = zaw_t_fresh();
    zaw_request r;
    zaw_result o;
    zaw_vec3 dup[2];
    uint32_t n0 = 0, c0 = 0, n1 = 0, c1 = 0;
    if (!s)
        return 0;
    zaw_t_req(&r, ZAW_OP_SPAWN);
    r.kind = ZAW_KIND_PROP;
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return 0;
    if (!staged(s, &n0, &c0) || n0 != 1 || c0 != 1)
        return 0;
    zaw_t_req(&r, ZAW_OP_PLACE_BUILDING);
    r.floors = 1;
    r.footprint_x = INFINITY;
    r.footprint_z = 2.0;
    r.floor_h = 1.0;
    r.roof_h = 1.0;
    if (zaw_execute(s, &r, &o) != ZAW_ERR_ARG)
        return 0;
    memset(dup, 0, sizeof dup);
    dup[0].x = dup[1].x = 1.0;
    dup[0].z = dup[1].z = 1.0;
    zaw_t_req(&r, ZAW_OP_CREATE_ROAD);
    r.points = dup;
    r.point_count = 2;
    r.width = 2.0;
    r.lanes = 1;
    if (zaw_execute(s, &r, &o) != ZAW_ERR_ARG)
        return 0;
    return staged(s, &n1, &c1) && n1 == n0 && c1 == c0;
}

static int place_small(zaw_session *s, double x)
{
    zaw_request r;
    zaw_result o;
    zaw_t_req(&r, ZAW_OP_PLACE_BUILDING);
    r.xform.position[0] = x;
    r.footprint_x = r.footprint_z = r.floor_h = r.roof_h = 1.0;
    r.floors = 1;
    return zaw_execute(s, &r, &o) == ZAW_OK;
}

static int dress_all(zaw_session *s)
{
    zaw_request q;
    zaw_result seen;
    uint64_t handles[40];
    zaw_t_req(&q, ZAW_OP_QUERY);
    q.query_min.x = q.query_min.y = q.query_min.z = -1.0;
    q.query_max.x = q.query_max.y = q.query_max.z = 80.0;
    q.out_handles = handles;
    q.out_cap = 40;
    if (zaw_execute(s, &q, &seen) != ZAW_OK || seen.count != 40)
        return 0;
    for (uint32_t i = 0; i < seen.count; ++i) {
        zaw_request r;
        zaw_result o;
        zaw_t_req(&r, ZAW_OP_SET_MATERIAL);
        r.target = handles[i];
        r.albedo[0] = r.albedo[1] = r.albedo[2] = 0.25f;
        r.rough = 0.5f;
        if (zaw_execute(s, &r, &o) != ZAW_OK)
            return 0;
        zaw_t_req(&r, ZAW_OP_ANIMATE);
        r.target = handles[i];
        r.clip = 1;
        r.cursor = 0.25f;
        if (zaw_execute(s, &r, &o) != ZAW_OK)
            return 0;
    }
    return 1;
}

static int test_b4(void)
{
    zaw_session *s = zaw_t_fresh();
    zaw_request r;
    zaw_result o;
    if (!s)
        return 0;
    for (int i = 0; i < 13; ++i)
        if (!place_small(s, i * 4.0))
            return 0;
    zaw_t_req(&r, ZAW_OP_SPAWN);
    r.kind = ZAW_KIND_PROP;
    r.xform.position[0] = 60.0;
    if (zaw_execute(s, &r, &o) != ZAW_OK || !dress_all(s))
        return 0;
    zaw_t_req(&r, ZAW_OP_COMMIT);
    if (zaw_execute(s, &r, &o) != ZAW_OK || o.entities != 40 || o.tx != 0)
        return 0;
    zaw_t_req(&r, ZAW_OP_UNDO);
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return 0;
    zaw_t_req(&r, ZAW_OP_INSPECT);
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return 0;
    return o.entities == 0 && o.tx == 0;
}

static int test_u2(void)
{
    zaw_session *s = zaw_t_fresh();
    zaw_request r;
    zaw_result o, before, after, cmp;
    uint64_t handle;
    if (!s)
        return 0;
    zaw_t_req(&r, ZAW_OP_SPAWN);
    r.kind = ZAW_KIND_PROP;
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return 0;
    handle = o.handle;
    zaw_t_req(&r, ZAW_OP_COMMIT);
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return 0;
    zaw_t_req(&r, ZAW_OP_CAPTURE);
    if (zaw_execute(s, &r, &before) != ZAW_OK)
        return 0;
    zaw_t_req(&r, ZAW_OP_TRANSFORM);
    r.target = handle;
    r.xform.position[0] = 200.0;
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return 0;
    zaw_t_req(&r, ZAW_OP_COMMIT);
    if (zaw_execute(s, &r, &o) != ZAW_OK)
        return 0;
    zaw_t_req(&r, ZAW_OP_CAPTURE);
    if (zaw_execute(s, &r, &after) != ZAW_OK)
        return 0;
    zaw_t_req(&r, ZAW_OP_COMPARE);
    r.target = before.snap;
    r.target_b = after.snap;
    if (zaw_execute(s, &r, &cmp) != ZAW_OK)
        return 0;
    return cmp.pose_sum == 2621440000u;
}

static int same_stage(zaw_session *s, uint64_t digest, uint32_t n, uint32_t c, int tx)
{
    uint32_t n1 = 0, c1 = 0;
    if (zaw_digest(s) != digest || zaw_t_tx(s) != tx)
        return 0;
    return staged(s, &n1, &c1) && n1 == n && c1 == c;
}

static int reject_both(zaw_session *s, zaw_request *r)
{
    zaw_result o;
    uint64_t digest = zaw_digest(s);
    uint32_t n = 0;
    uint32_t c = 0;
    int tx = zaw_t_tx(s);
    if (tx < 0 || !staged(s, &n, &c))
        return 0;
    r->flags = ZAW_FLAG_DRY;
    if (zaw_execute(s, r, &o) != ZAW_ERR_ARG || o.err != ZAW_ERR_ARG)
        return 0;
    if (!same_stage(s, digest, n, c, tx))
        return 0;
    r->flags = 0;
    if (zaw_execute(s, r, &o) != ZAW_ERR_ARG || o.err != ZAW_ERR_ARG)
        return 0;
    return same_stage(s, digest, n, c, tx);
}

static int narrow_spawn(zaw_session *s)
{
    zaw_request r;
    zaw_result o;
    zaw_t_req(&r, ZAW_OP_SPAWN);
    r.kind = ZAW_KIND_PROP;
    r.xform.position[0] = 1e39;
    if (!reject_both(s, &r))
        return 0;
    zaw_t_req(&r, ZAW_OP_COMMIT);
    return zaw_execute(s, &r, &o) == ZAW_ERR_STATE && zaw_t_tx(s) == 0;
}

static int narrow_road(zaw_session *s)
{
    zaw_request r;
    zaw_vec3 pts[2];
    memset(pts, 0, sizeof pts);
    pts[0].x = -2e38;
    pts[1].x = 2e38;
    zaw_t_req(&r, ZAW_OP_CREATE_ROAD);
    r.points = pts;
    r.point_count = 2;
    r.width = 2.0;
    r.lanes = 1;
    return reject_both(s, &r);
}

static int narrow_building(zaw_session *s)
{
    zaw_request r;
    zaw_t_req(&r, ZAW_OP_PLACE_BUILDING);
    r.floors = 4;
    r.floor_h = 1e38;
    r.footprint_x = r.footprint_z = r.roof_h = 1.0;
    return reject_both(s, &r);
}

static int test_narrow(void)
{
    zaw_session *s = zaw_t_fresh();
    return s && narrow_spawn(s) && narrow_road(s) && narrow_building(s);
}

int zaw_check_core(void)
{
    if (!test_b1() || !test_b2() || !test_b3() || !test_narrow())
        return 0;
    return test_b4() && test_u2();
}

int zaw_self_check(void)
{
    if (!zaw_check_core())
        return 0;
    return zaw_check_parity();
}
