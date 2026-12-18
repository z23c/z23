/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaw_internal.h"

#include <string.h>

static char g_json[2048];
static char g_scene[32768];

typedef struct zaw_ids {
    uint64_t house;
    uint64_t vehicle;
    uint64_t character;
} zaw_ids;

static void req_init(zaw_request *r, zaw_op op)
{
    memset(r, 0, sizeof *r);
    r->op = op;
    r->grant_mask = ZAW_CAP_ALL;
    r->xform.rotation[3] = 1.0;
    r->xform.scale[0] = r->xform.scale[1] = r->xform.scale[2] = 1.0;
}

static zaw_err call_op(zaw_session *s, zaw_request *r, zaw_result *o, int by_name)
{
    if (by_name) {
        r->name = zaw_op_name(r->op);
        r->op = ZAW_OP_NONE;
    }
    return zaw_execute(s, r, o);
}

static int names_roundtrip(void)
{
    for (uint32_t i = 1; i < ZAW_OP_COUNT; ++i) {
        const char *name = zaw_op_name((zaw_op)i);
        if (!name[0] || zaw_op_from_name(name) != (zaw_op)i)
            return 0;
    }
    return zaw_op_from_name("world.missing") == ZAW_OP_NONE;
}

static zaw_err demo_gate(zaw_session *s, zaw_demo_report *r)
{
    zaw_request q;
    zaw_result o;
    uint64_t before = zaw_digest(s);
    req_init(&q, ZAW_OP_NONE);
    q.grant_mask = ZAW_CAP_READ;
    q.name = "world.spawn";
    q.kind = ZAW_KIND_VEHICLE;
    if (zaw_execute(s, &q, &o) != ZAW_ERR_DENIED)
        return ZAW_ERR_STATE;
    req_init(&q, ZAW_OP_COMMIT);
    q.grant_mask = ZAW_CAP_READ;
    if (zaw_execute(s, &q, &o) != ZAW_ERR_DENIED)
        return ZAW_ERR_STATE;
    req_init(&q, ZAW_OP_INSPECT);
    q.grant_mask = ZAW_CAP_READ;
    if (zaw_execute(s, &q, &o) != ZAW_OK)
        return ZAW_ERR_STATE;
    req_init(&q, ZAW_OP_SPAWN);
    q.flags = ZAW_FLAG_DRY;
    q.kind = ZAW_KIND_VEHICLE;
    if (zaw_execute(s, &q, &o) != ZAW_OK || o.created != 1)
        return ZAW_ERR_STATE;
    if (zaw_digest(s) != before || zaw_count(s->world.entities) != 0)
        return ZAW_ERR_STATE;
    r->denied_ok = 1;
    r->dry_ok = 1;
    return ZAW_OK;
}

static void house_req(zaw_request *q, double x, uint32_t material)
{
    req_init(q, ZAW_OP_PLACE_BUILDING);
    q->xform.position[0] = x;
    q->footprint_x = 6.0;
    q->footprint_z = 8.0;
    q->floor_h = 3.0;
    q->roof_h = 2.0;
    q->floors = 2;
    q->doors = 1;
    q->material = material;
}

static zaw_err demo_site(zaw_session *s, int by_name, zaw_ids *id)
{
    static const zaw_vec3 road[] = {{3.0, 0.0, 4.0}, {18.0, 0.0, 4.0}};
    zaw_request q;
    zaw_result o;
    zaw_err err;
    house_req(&q, 0.0, 1);
    err = call_op(s, &q, &o, by_name);
    if (err != ZAW_OK)
        return err;
    id->house = o.handle;
    house_req(&q, 18.0, 2);
    err = call_op(s, &q, &o, by_name);
    if (err != ZAW_OK)
        return err;
    req_init(&q, ZAW_OP_CREATE_ROAD);
    q.points = road;
    q.point_count = 2;
    q.width = 4.0;
    q.lanes = 2;
    q.material = 2;
    err = call_op(s, &q, &o, by_name);
    if (err != ZAW_OK)
        return err;
    req_init(&q, ZAW_OP_PAINT_TERRAIN);
    q.brush_x = 8;
    q.brush_z = 8;
    q.brush_r = 1;
    q.height_delta = 1.0;
    q.material = 3;
    return call_op(s, &q, &o, by_name);
}

static zaw_err spawn_at(zaw_session *s, int by_name, zaw_kind kind, double x, double z,
                        uint8_t mark, uint64_t *handle)
{
    zaw_request q;
    zaw_result o;
    zaw_err err;
    req_init(&q, ZAW_OP_SPAWN);
    q.kind = kind;
    q.asset[0] = mark;
    q.xform.position[0] = x;
    q.xform.position[2] = z;
    err = call_op(s, &q, &o, by_name);
    if (err == ZAW_OK)
        *handle = o.handle;
    return err;
}

static zaw_err demo_actors(zaw_session *s, int by_name, zaw_ids *id)
{
    zaw_request q;
    zaw_result o;
    zaw_err err = spawn_at(s, by_name, ZAW_KIND_VEHICLE, 8.0, 4.0, 9, &id->vehicle);
    if (err != ZAW_OK)
        return err;
    err = spawn_at(s, by_name, ZAW_KIND_CHARACTER, 6.0, 6.0, 4, &id->character);
    if (err != ZAW_OK)
        return err;
    req_init(&q, ZAW_OP_TRANSFORM);
    q.target = id->vehicle;
    q.xform.position[0] = 14.0;
    q.xform.position[2] = 4.0;
    err = call_op(s, &q, &o, by_name);
    if (err != ZAW_OK)
        return err;
    req_init(&q, ZAW_OP_SET_MATERIAL);
    q.target = id->house;
    q.albedo[0] = 0.7f;
    q.albedo[1] = 0.3f;
    q.albedo[2] = 0.2f;
    q.rough = 0.4f;
    q.metal = 0.05f;
    err = call_op(s, &q, &o, by_name);
    if (err != ZAW_OK)
        return err;
    req_init(&q, ZAW_OP_SET_WEATHER);
    q.sun = 20.f;
    q.cloud = 0.6f;
    q.rain = 0.3f;
    q.fog = 0.1f;
    q.wind = 4.f;
    err = call_op(s, &q, &o, by_name);
    if (err != ZAW_OK)
        return err;
    req_init(&q, ZAW_OP_ANIMATE);
    q.target = id->character;
    q.clip = 2;
    q.cursor = 0.5f;
    return call_op(s, &q, &o, by_name);
}

static void save_preview(zaw_demo_report *r, const zaw_result *o, int record)
{
    if (!record)
        return;
    r->created = o->created;
    r->modified = o->modified;
    r->deleted = o->deleted;
    r->terrain_dirty = o->terrain_dirty;
    r->weather_dirty = o->weather_dirty;
    r->terrain_cells = o->count;
}

static zaw_err demo_commit(zaw_session *s, int by_name, zaw_demo_report *r, int record)
{
    zaw_request q;
    zaw_result o;
    zaw_err err;
    req_init(&q, ZAW_OP_PREVIEW_DIFF);
    err = call_op(s, &q, &o, by_name);
    if (err != ZAW_OK)
        return err;
    save_preview(r, &o, record);
    if (record)
        r->pre_entities = zaw_count(s->world.entities);
    if (record)
        r->digest_before = zaw_digest(s);
    req_init(&q, ZAW_OP_COMMIT);
    err = call_op(s, &q, &o, by_name);
    if (err != ZAW_OK)
        return err;
    if (!record)
        return ZAW_OK;
    r->digest_after = zaw_digest(s);
    r->entities = o.entities;
    r->scene_nodes = zscene_node_count(&s->scene);
    r->committed_sun_milli = zaw_milli_f(s->wx_live.sun);
    r->committed_height_milli = zaw_milli_f(s->ter_live[8u * ZAW_TW + 8u].height);
    return ZAW_OK;
}

static int demo_json(zaw_session *s, const zaw_result *inspect)
{
    size_t n = 0;
    size_t sn = 0;
    if (zaw_result_json(inspect, g_json, sizeof g_json, &n) != ZAW_OK)
        return 0;
    if (!strstr(g_json, "world.inspect") || !strstr(g_json, "\"err\":0"))
        return 0;
    if (!zscene_inspect_json(&s->scene, ZSCENE_NODE_NULL, g_scene, sizeof g_scene, &sn))
        return 0;
    if (!strstr(g_scene, "building") || !strstr(g_scene, "road"))
        return 0;
    return strstr(g_scene, "vehicle") != 0;
}

static void query_box(zaw_request *q)
{
    q->query_min.x = q->query_min.y = q->query_min.z = -1.0;
    q->query_max.x = q->query_max.y = q->query_max.z = 64.0;
    q->query_kind = ZAW_KIND_BUILDING;
    q->query_tags = ZAW_TAG_BUILDING;
}

static zaw_err demo_observe(zaw_session *s, int by_name, zaw_demo_report *r, int record)
{
    zaw_request q;
    zaw_result inspected, seen, before, after, cmp, sim;
    uint64_t handles[16];
    zaw_err err;
    uint64_t at_rest;
    req_init(&q, ZAW_OP_INSPECT);
    err = call_op(s, &q, &inspected, by_name);
    if (err != ZAW_OK)
        return err;
    req_init(&q, ZAW_OP_QUERY);
    query_box(&q);
    q.out_handles = handles;
    q.out_cap = 16;
    err = call_op(s, &q, &seen, by_name);
    if (err != ZAW_OK)
        return err;
    if (record)
        r->query_buildings = seen.count;
    req_init(&q, ZAW_OP_CAPTURE);
    err = call_op(s, &q, &before, by_name);
    if (err != ZAW_OK)
        return err;
    at_rest = zaw_hash_tick(s, 0);
    req_init(&q, ZAW_OP_SIMULATE);
    q.ticks = 30;
    err = call_op(s, &q, &sim, by_name);
    if (err != ZAW_OK)
        return err;
    req_init(&q, ZAW_OP_CAPTURE);
    err = call_op(s, &q, &after, by_name);
    if (err != ZAW_OK)
        return err;
    req_init(&q, ZAW_OP_COMPARE);
    q.target = before.snap;
    q.target_b = after.snap;
    err = call_op(s, &q, &cmp, by_name);
    if (err != ZAW_OK)
        return err;
    if (!record)
        return ZAW_OK;
    r->visible_before = before.visible;
    r->visible_after = after.visible;
    r->delta_entities = cmp.delta_entities;
    r->pose_sum = cmp.pose_sum;
    r->match_milli = cmp.match_milli;
    r->checksum_before = before.checksum;
    r->checksum_after = after.checksum;
    r->sim_changed = sim.checksum != at_rest;
    r->json_ok = (uint32_t)demo_json(s, &inspected);
    return ZAW_OK;
}

static zaw_err demo_undo(zaw_session *s, int by_name, zaw_demo_report *r, int record)
{
    zaw_request q;
    zaw_result o;
    zaw_err err;
    req_init(&q, ZAW_OP_UNDO);
    err = call_op(s, &q, &o, by_name);
    if (err != ZAW_OK)
        return err;
    if (!record)
        return ZAW_OK;
    r->digest_undo = zaw_digest(s);
    r->entities_undo = o.entities;
    r->scene_nodes_undo = zscene_node_count(&s->scene);
    r->undo_sun_milli = zaw_milli_f(s->wx_live.sun);
    r->undo_height_milli = zaw_milli_f(s->ter_live[8u * ZAW_TW + 8u].height);
    return ZAW_OK;
}

static zaw_err demo_pass(zaw_session *s, int by_name, zaw_demo_report *r, int record)
{
    zaw_ids id;
    zaw_err err;
    memset(&id, 0, sizeof id);
    err = demo_site(s, by_name, &id);
    if (err == ZAW_OK)
        err = demo_actors(s, by_name, &id);
    if (err == ZAW_OK)
        err = demo_commit(s, by_name, r, record);
    if (err == ZAW_OK)
        err = demo_observe(s, by_name, r, record);
    if (err == ZAW_OK)
        err = demo_undo(s, by_name, r, record);
    return err;
}

zaw_err zaw_run_neighborhood(zaw_demo_report *report)
{
    static _Alignas(64) unsigned char memory[ZAW_SESSION_BYTES];
    zaw_session *session = 0;
    zaw_demo_report local;
    uint64_t start;
    zaw_err err;
    if (!report)
        return ZAW_ERR_ARG;
    memset(report, 0, sizeof *report);
    memset(&local, 0, sizeof local);
    err = zaw_init(memory, sizeof memory, &session);
    if (err != ZAW_OK)
        return err;
    report->names_ok = (uint32_t)names_roundtrip();
    err = demo_gate(session, report);
    if (err != ZAW_OK)
        return err;
    start = zaw_digest(session);
    err = demo_pass(session, 0, &local, 0);
    if (err != ZAW_OK)
        return err;
    if (zaw_digest(session) != start || zaw_count(session->world.entities) != 0)
        return ZAW_ERR_STATE;
    report->opcode_undo_ok = 1;
    err = demo_pass(session, 1, report, 1);
    return err;
}
