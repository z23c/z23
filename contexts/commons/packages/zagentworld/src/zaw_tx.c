/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaw_internal.h"

#include <string.h>

static uint32_t zaw_free_slots(const zaw_session *s)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < ZAW_ENTS; ++i)
        if (!s->world.staging[i].live && s->world.staging[i].generation)
            ++n;
    return n;
}

static void zaw_load_domain(zaw_session *s, const zaw_meta *md, const zaw_mat *mt,
                            const zaw_anim *an, const zaw_cell *ter, zaw_weather wx)
{
    memcpy(s->meta_live, md, sizeof s->meta_live);
    memcpy(s->meta_stage, md, sizeof s->meta_stage);
    memcpy(s->mat_live, mt, sizeof s->mat_live);
    memcpy(s->mat_stage, mt, sizeof s->mat_stage);
    memcpy(s->anim_live, an, sizeof s->anim_live);
    memcpy(s->anim_stage, an, sizeof s->anim_stage);
    memcpy(s->ter_live, ter, sizeof s->ter_live);
    memcpy(s->ter_stage, ter, sizeof s->ter_stage);
    s->wx_live = wx;
    s->wx_stage = wx;
}

zaw_err zaw_ensure_tx(zaw_session *s)
{
    zwe_status status;
    if (!zaw_ready(s))
        return ZAW_ERR_ARG;
    if (s->tx)
        return ZAW_OK;
    if (s->undo_len >= ZAW_UNDO)
        return ZAW_ERR_CAPACITY;
    status = zwe_tx_begin(&s->world);
    if (status != ZWE_OK)
        return zaw_map_zwe(status);
    memcpy(s->meta_stage, s->meta_live, sizeof s->meta_stage);
    memcpy(s->mat_stage, s->mat_live, sizeof s->mat_stage);
    memcpy(s->anim_stage, s->anim_live, sizeof s->anim_stage);
    memcpy(s->ter_stage, s->ter_live, sizeof s->ter_stage);
    s->wx_stage = s->wx_live;
    s->tx = 1;
    s->tx_created = 0;
    s->tx_modified = 0;
    s->tx_deleted = 0;
    s->terrain_dirty = 0;
    s->weather_dirty = 0;
    s->stroke_n = 0;
    return ZAW_OK;
}

zaw_err zaw_tx_fail(zaw_session *s, int opened, zaw_err err)
{
    if (opened)
        zaw_abort_tx(s);
    return err;
}

zaw_err zaw_open_ok(const zaw_session *s)
{
    if (!s->tx && s->undo_len >= ZAW_UNDO)
        return ZAW_ERR_CAPACITY;
    return ZAW_OK;
}

void zaw_abort_tx(zaw_session *s)
{
    if (s->world.tx_active)
        zwe_tx_abort(&s->world);
    memcpy(s->meta_stage, s->meta_live, sizeof s->meta_stage);
    memcpy(s->mat_stage, s->mat_live, sizeof s->mat_stage);
    memcpy(s->anim_stage, s->anim_live, sizeof s->anim_stage);
    memcpy(s->ter_stage, s->ter_live, sizeof s->ter_stage);
    s->wx_stage = s->wx_live;
    s->tx = 0;
    s->tx_created = 0;
    s->tx_modified = 0;
    s->tx_deleted = 0;
    s->terrain_dirty = 0;
    s->weather_dirty = 0;
    s->stroke_n = 0;
}

uint32_t zaw_room(const zaw_session *s)
{
    uint32_t free_n = zaw_free_slots(s);
    uint32_t used = s->tx ? s->world.tx_count : 0;
    uint32_t left = s->world.transaction_cap - used;
    return free_n < left ? free_n : left;
}

uint32_t zaw_props_needed(const zaw_session *s)
{
    uint32_t n = 0;
    for (uint32_t i = 0; i < ZAW_ENTS; ++i) {
        if (!s->world.staging[i].live)
            continue;
        n += 2;
        if (s->mat_stage[i].active)
            n += 3;
        if (s->meta_stage[i].floors)
            n += 1;
        if (s->anim_stage[i].active)
            n += 1;
    }
    return n;
}

zaw_err zaw_need(zaw_session *s, uint32_t count, int *opened)
{
    zaw_err err;
    *opened = !s->tx;
    err = zaw_open_ok(s);
    if (err != ZAW_OK)
        return err;
    err = zaw_ensure_tx(s);
    if (err != ZAW_OK)
        return err;
    if (zaw_room(s) < count)
        return zaw_tx_fail(s, *opened, ZAW_ERR_CAPACITY);
    return ZAW_OK;
}

static zaw_err zaw_put_i64(struct zscene *scene, zscene_node_t node, const char *name, int64_t v)
{
    union zscene_prop_value value;
    memset(&value, 0, sizeof value);
    value.i64 = v;
    if (!zscene_prop_set(scene, node, name, ZSCENE_PROP_I64, &value))
        return ZAW_ERR_CAPACITY;
    return ZAW_OK;
}

static zaw_err zaw_put_f32(struct zscene *scene, zscene_node_t node, const char *name, float v)
{
    union zscene_prop_value value;
    memset(&value, 0, sizeof value);
    value.f32 = v;
    if (!zscene_prop_set(scene, node, name, ZSCENE_PROP_F32, &value))
        return ZAW_ERR_CAPACITY;
    return ZAW_OK;
}

static zaw_err zaw_put_vec(struct zscene *scene, zscene_node_t node, const char *name,
                           const float v[3])
{
    union zscene_prop_value value;
    memset(&value, 0, sizeof value);
    value.vec3[0] = v[0];
    value.vec3[1] = v[1];
    value.vec3[2] = v[2];
    if (!zscene_prop_set(scene, node, name, ZSCENE_PROP_VEC3, &value))
        return ZAW_ERR_CAPACITY;
    return ZAW_OK;
}

static void zaw_trs_from(const zwe_entity *e, float pos[3], float rot[4], float scl[3])
{
    for (int i = 0; i < 3; ++i) {
        pos[i] = (float)e->transform.position[i];
        scl[i] = (float)e->transform.scale[i];
    }
    for (int i = 0; i < 4; ++i)
        rot[i] = (float)e->transform.quaternion[i];
}

static zaw_err zaw_sync_extra(zaw_session *s, uint32_t slot, zscene_node_t node)
{
    zaw_err err = ZAW_OK;
    if (s->mat_live[slot].active) {
        err = zaw_put_vec(&s->scene, node, "albedo", s->mat_live[slot].albedo);
        if (err == ZAW_OK)
            err = zaw_put_f32(&s->scene, node, "rough", s->mat_live[slot].rough);
        if (err == ZAW_OK)
            err = zaw_put_f32(&s->scene, node, "metal", s->mat_live[slot].metal);
    }
    if (err == ZAW_OK && s->meta_live[slot].floors)
        err = zaw_put_i64(&s->scene, node, "floors", (int64_t)s->meta_live[slot].floors);
    if (err == ZAW_OK && s->anim_live[slot].active)
        err = zaw_put_i64(&s->scene, node, "clip", (int64_t)s->anim_live[slot].clip);
    return err;
}

static zaw_err zaw_sync_slot(zaw_session *s, uint32_t slot)
{
    const zwe_entity *e = &s->world.entities[slot];
    float pos[3], rot[4], scl[3];
    zscene_node_t node;
    zaw_err err;
    if (!e->live)
        return ZAW_OK;
    node = zscene_node_create(&s->scene, zaw_kind_name(s->meta_live[slot].kind), ZSCENE_NODE_NULL);
    if (!node)
        return ZAW_ERR_CAPACITY;
    s->scene_of[slot] = node;
    zaw_trs_from(e, pos, rot, scl);
    if (!zscene_node_set_local_trs(&s->scene, node, pos, rot, scl))
        return ZAW_ERR_ARG;
    err = zaw_put_i64(&s->scene, node, "kind", (int64_t)s->meta_live[slot].kind);
    if (err != ZAW_OK)
        return err;
    err = zaw_put_i64(&s->scene, node, "tags", (int64_t)e->tags);
    if (err != ZAW_OK)
        return err;
    return zaw_sync_extra(s, slot, node);
}

static zaw_err zaw_sync_parents(zaw_session *s)
{
    for (uint32_t i = 0; i < ZAW_ENTS; ++i) {
        uint32_t parent;
        if (!s->world.entities[i].live || !s->world.entities[i].parent)
            continue;
        parent = zaw_slot(s->world.entities, s->world.entities[i].parent);
        if (parent >= ZAW_ENTS)
            return ZAW_ERR_STATE;
        if (!zscene_node_reparent(&s->scene, s->scene_of[i], s->scene_of[parent]))
            return ZAW_ERR_STATE;
    }
    if (!zscene_update_world_transforms(&s->scene))
        return ZAW_ERR_STATE;
    return ZAW_OK;
}

static zaw_err zaw_rebuild(zaw_session *s)
{
    if (!zscene_init(&s->scene, s->scene_mem, sizeof s->scene_mem, ZAW_ENTS, ZAW_PROPS, 0))
        return ZAW_ERR_STATE;
    memset(s->scene_of, 0, sizeof s->scene_of);
    for (uint32_t i = 0; i < ZAW_ENTS; ++i) {
        zaw_err err = zaw_sync_slot(s, i);
        if (err != ZAW_OK)
            return err;
    }
    return zaw_sync_parents(s);
}

static void zaw_fill_tx(const zaw_session *s, zaw_result *out)
{
    out->created = s->tx_created;
    out->modified = s->tx_modified;
    out->deleted = s->tx_deleted;
    out->terrain_dirty = s->terrain_dirty;
    out->weather_dirty = s->weather_dirty;
    out->count = s->stroke_n;
    out->tx = s->tx;
    out->entities = zaw_count(zaw_view(s));
    out->digest = zaw_digest(s);
    zaw_bounds_of(zaw_view(s), out->bounds);
}

zaw_err zaw_op_preview(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    (void)r;
    zaw_fill_tx(s, out);
    return ZAW_OK;
}

static void zaw_capture_image(zaw_session *s, zaw_image *img)
{
    memset(img, 0, sizeof *img);
    memcpy(img->terrain, s->ter_live, sizeof img->terrain);
    memcpy(img->mat, s->mat_live, sizeof img->mat);
    memcpy(img->anim, s->anim_live, sizeof img->anim);
    memcpy(img->meta, s->meta_live, sizeof img->meta);
    memcpy(img->stroke, s->stroke, sizeof s->stroke);
    img->weather = s->wx_live;
    img->sim_tick = s->sim_tick;
    img->stroke_n = s->stroke_n;
}

static void zaw_apply_stage(zaw_session *s)
{
    memcpy(s->meta_live, s->meta_stage, sizeof s->meta_live);
    memcpy(s->mat_live, s->mat_stage, sizeof s->mat_live);
    memcpy(s->anim_live, s->anim_stage, sizeof s->anim_live);
    memcpy(s->ter_live, s->ter_stage, sizeof s->ter_live);
    s->wx_live = s->wx_stage;
}

static void zaw_clear_tx_flags(zaw_session *s)
{
    s->tx = 0;
    s->tx_created = 0;
    s->tx_modified = 0;
    s->tx_deleted = 0;
    s->terrain_dirty = 0;
    s->weather_dirty = 0;
    s->stroke_n = 0;
}

int zaw_tx_dirty(const zaw_session *s)
{
    if (s->tx_created || s->tx_modified || s->tx_deleted)
        return 1;
    return s->terrain_dirty || s->weather_dirty;
}

static zaw_err zaw_commit_guard(zaw_session *s)
{
    if (!s->tx || !zaw_tx_dirty(s))
        return ZAW_ERR_STATE;
    if (s->undo_len >= ZAW_UNDO || zaw_props_needed(s) > ZAW_PROPS)
        return zaw_tx_fail(s, 1, ZAW_ERR_CAPACITY);
    return ZAW_OK;
}

zaw_err zaw_op_commit(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    zaw_image *img;
    int use_zwe;
    zaw_err err;
    (void)r;
    err = zaw_commit_guard(s);
    if (err != ZAW_OK)
        return err;
    img = &s->undo[s->undo_len];
    zaw_capture_image(s, img);
    use_zwe = s->world.tx_count > 0;
    if (use_zwe) {
        zwe_status status = zwe_tx_commit(&s->world);
        if (status != ZWE_OK)
            return zaw_tx_fail(s, 1, zaw_map_zwe(status));
    } else if (s->world.tx_active) {
        zwe_tx_abort(&s->world);
    }
    img->has_zwe = (uint8_t)use_zwe;
    zaw_apply_stage(s);
    s->undo_len++;
    zaw_clear_tx_flags(s);
    err = zaw_rebuild(s);
    out->digest = zaw_digest(s);
    out->entities = zaw_count(s->world.entities);
    out->tx = 0;
    return err;
}

static void zaw_restore_image(zaw_session *s, const zaw_image *img)
{
    zaw_load_domain(s, img->meta, img->mat, img->anim, img->terrain, img->weather);
    zaw_clear_tx_flags(s);
    memcpy(s->stroke, img->stroke, sizeof s->stroke);
    s->stroke_n = img->stroke_n;
    s->sim_tick = img->sim_tick;
    s->snap_count = 0;
    memset(s->snaps, 0, sizeof s->snaps);
}

zaw_err zaw_op_undo(zaw_session *s, const zaw_request *r, zaw_result *out)
{
    const zaw_image *img;
    (void)r;
    if (s->tx || !s->undo_len)
        return ZAW_ERR_STATE;
    img = &s->undo[s->undo_len - 1];
    if (img->has_zwe) {
        zwe_status status = zwe_undo(&s->world);
        if (status != ZWE_OK)
            return zaw_map_zwe(status);
    }
    zaw_restore_image(s, img);
    s->undo_len--;
    zaw_err err = zaw_rebuild(s);
    out->digest = zaw_digest(s);
    out->entities = zaw_count(s->world.entities);
    out->count = img->stroke_n;
    return err;
}
