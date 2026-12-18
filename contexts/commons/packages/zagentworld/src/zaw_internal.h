/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAW_INTERNAL_H
#define ZAW_INTERNAL_H

#include "zagentworld/zagentworld.h"

#include "zcontract/zcontract.h"
#include "zscene/zscene.h"
#include "zworldedit/zworldedit.h"

#include <stdbool.h>

enum {
    ZAW_ENTS = 40,
    ZAW_TX = 48,
    ZAW_JCHANGES = 96,
    ZAW_JOURNAL = 8,
    ZAW_TW = 32,
    ZAW_TH = 32,
    ZAW_PROPS = 280,
    ZAW_SNAPS = 4,
    ZAW_FB = 16,
    ZAW_UNDO = 4,
    ZAW_STROKE = 64,
    ZAW_SCENE_BYTES = 196608,
    ZAW_POINTS = 4,
    ZAW_MAGIC = 0x5a415731u
};

typedef struct zaw_meta {
    uint32_t kind, floors, doors, lanes, npoints, material;
    float footprint_x, footprint_z, floor_h, roof_h, width;
    float px[ZAW_POINTS], pz[ZAW_POINTS];
} zaw_meta;

typedef struct zaw_mat {
    float albedo[3];
    float rough, metal;
    uint8_t active;
    uint8_t pad[3];
} zaw_mat;

typedef struct zaw_anim {
    uint32_t clip;
    float cursor;
    uint8_t active;
    uint8_t pad[3];
} zaw_anim;

typedef struct zaw_cell {
    float height;
    uint16_t material;
    uint16_t pad;
} zaw_cell;

typedef struct zaw_stroke {
    uint16_t x, z;
    float before_h;
    uint16_t before_m;
    uint16_t pad;
} zaw_stroke;

typedef struct zaw_weather {
    float sun, cloud, rain, fog, wind;
} zaw_weather;

typedef struct zaw_image {
    zaw_cell terrain[ZAW_TW * ZAW_TH];
    zaw_mat mat[ZAW_ENTS];
    zaw_anim anim[ZAW_ENTS];
    zaw_meta meta[ZAW_ENTS];
    zaw_stroke stroke[ZAW_STROKE];
    zaw_weather weather;
    uint32_t sim_tick, stroke_n;
    uint8_t has_zwe;
    uint8_t pad[3];
} zaw_image;

typedef struct zaw_snap {
    uint64_t checksum;
    uint32_t visible, tick;
    int64_t pose[ZAW_ENTS][3];
    uint8_t fb[ZAW_FB * ZAW_FB];
    uint8_t used;
    uint8_t pad[3];
} zaw_snap;

struct zaw_session {
    zwe_world world;
    zwe_entity entities[ZAW_ENTS];
    zwe_entity staging[ZAW_ENTS];
    zwe_change staged[ZAW_TX];
    zwe_change jchanges[ZAW_JCHANGES];
    zwe_journal_entry journal[ZAW_JOURNAL];
    struct zscene scene;
    _Alignas(64) unsigned char scene_mem[ZAW_SCENE_BYTES];
    zscene_node_t scene_of[ZAW_ENTS];
    zaw_meta meta_live[ZAW_ENTS];
    zaw_meta meta_stage[ZAW_ENTS];
    zaw_mat mat_live[ZAW_ENTS];
    zaw_mat mat_stage[ZAW_ENTS];
    zaw_anim anim_live[ZAW_ENTS];
    zaw_anim anim_stage[ZAW_ENTS];
    zaw_cell ter_live[ZAW_TW * ZAW_TH];
    zaw_cell ter_stage[ZAW_TW * ZAW_TH];
    zaw_stroke stroke[ZAW_STROKE];
    zaw_weather wx_live, wx_stage;
    zaw_image undo[ZAW_UNDO];
    uint32_t undo_len;
    zaw_snap snaps[ZAW_SNAPS];
    uint32_t snap_count, sim_tick, stroke_n;
    uint32_t tx_created, tx_modified, tx_deleted;
    uint8_t tx, terrain_dirty, weather_dirty;
    enum zcontract_lifecycle life;
    uint32_t magic;
};

typedef zaw_err (*zaw_fn)(zaw_session *, const zaw_request *, zaw_result *);

int zaw_ready(const zaw_session *s);
zaw_err zaw_fail(zaw_result *out, zaw_err err);
zaw_err zaw_map_zwe(zwe_status status);
int zaw_kind_ok(uint32_t kind);
const char *zaw_kind_name(uint32_t kind);
uint64_t zaw_kind_tag(uint32_t kind);
uint32_t zaw_count(const zwe_entity *table);
uint32_t zaw_slot(const zwe_entity *table, uint64_t handle);
const zwe_entity *zaw_view(const zaw_session *s);
const zaw_meta *zaw_meta_view(const zaw_session *s);
int zaw_xform_ok(const zaw_xform *xform);
void zaw_xform_to_zwe(const zaw_xform *xform, zwe_transform *out);
void zaw_bounds_add(double bounds[6], int *any, double x, double y, double z);
void zaw_bounds_of(const zwe_entity *table, double bounds[6]);

zaw_err zaw_ensure_tx(zaw_session *s);
void zaw_abort_tx(zaw_session *s);
zaw_err zaw_tx_fail(zaw_session *s, int opened, zaw_err err);
zaw_err zaw_open_ok(const zaw_session *s);
zaw_err zaw_need(zaw_session *s, uint32_t count, int *opened);
uint32_t zaw_room(const zaw_session *s);
uint32_t zaw_props_needed(const zaw_session *s);
int zaw_tx_dirty(const zaw_session *s);
zaw_err zaw_add_entity(zaw_session *s, uint64_t parent, const zaw_xform *xform,
                       uint64_t tags, const uint8_t asset[32], uint32_t kind,
                       uint64_t *out);
int zaw_building_ok(const zaw_request *request);
int zaw_road_ok(const zaw_request *request);
int zaw_paint_ok(const zaw_request *request);
int zaw_material_ok(const zaw_request *request);
uint32_t zaw_brush_count(const zaw_request *request);
int zaw_weather_ok(const zaw_request *request);
uint32_t zaw_target(const zaw_session *s, uint64_t handle);

zaw_err zaw_op_inspect(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_op_query(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_op_spawn(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_op_transform(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_op_place_building(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_op_create_road(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_op_paint(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_op_material(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_op_weather(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_op_animate(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_op_simulate(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_op_capture(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_op_compare(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_op_preview(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_op_commit(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_op_undo(zaw_session *s, const zaw_request *r, zaw_result *o);

zaw_err zaw_dry_inspect(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_dry_query(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_dry_spawn(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_dry_transform(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_dry_place(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_dry_road(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_dry_paint(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_dry_material(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_dry_weather(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_dry_animate(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_dry_simulate(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_dry_capture(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_dry_compare(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_dry_preview(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_dry_commit(zaw_session *s, const zaw_request *r, zaw_result *o);
zaw_err zaw_dry_undo(zaw_session *s, const zaw_request *r, zaw_result *o);

void zaw_pose(const zaw_session *s, uint32_t slot, uint32_t tick, double out[3]);
uint64_t zaw_hash_tick(const zaw_session *s, uint32_t tick);
uint32_t zaw_milli_f(float value);

#endif
