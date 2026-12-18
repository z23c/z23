/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZAGENTWORLD_H
#define ZAGENTWORLD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Caller-owned session storage. Align the buffer to 64 bytes. */
enum { ZAW_SESSION_BYTES = 524288 };

typedef enum zaw_err {
    ZAW_OK = 0,
    ZAW_ERR_ARG,
    ZAW_ERR_DENIED,
    ZAW_ERR_STATE,
    ZAW_ERR_NOT_FOUND,
    ZAW_ERR_CAPACITY,
    ZAW_ERR_STALE,
    ZAW_ERR_RANGE
} zaw_err;

typedef enum zaw_op {
    ZAW_OP_NONE = 0,
    ZAW_OP_INSPECT = 1,
    ZAW_OP_QUERY,
    ZAW_OP_SPAWN,
    ZAW_OP_TRANSFORM,
    ZAW_OP_PLACE_BUILDING,
    ZAW_OP_CREATE_ROAD,
    ZAW_OP_PAINT_TERRAIN,
    ZAW_OP_SET_MATERIAL,
    ZAW_OP_SET_WEATHER,
    ZAW_OP_ANIMATE,
    ZAW_OP_SIMULATE,
    ZAW_OP_CAPTURE,
    ZAW_OP_COMPARE,
    ZAW_OP_PREVIEW_DIFF,
    ZAW_OP_COMMIT,
    ZAW_OP_UNDO,
    ZAW_OP_COUNT
} zaw_op;

enum {
    ZAW_CAP_READ = 1u << 0,
    ZAW_CAP_SPAWN = 1u << 1,
    ZAW_CAP_MUTATE = 1u << 2,
    ZAW_CAP_TERRAIN = 1u << 3,
    ZAW_CAP_WEATHER = 1u << 4,
    ZAW_CAP_SIMULATE = 1u << 5,
    ZAW_CAP_CAPTURE = 1u << 6,
    ZAW_CAP_COMMIT = 1u << 7,
    ZAW_CAP_ALL = (1u << 8) - 1u
};

enum {
    ZAW_FLAG_DRY = 1u << 0,
    ZAW_FLAG_ADVANCE = 1u << 1
};

typedef enum zaw_kind {
    ZAW_KIND_PROP = 1,
    ZAW_KIND_BUILDING,
    ZAW_KIND_ROAD,
    ZAW_KIND_VEHICLE,
    ZAW_KIND_CHARACTER,
    ZAW_KIND_FLOOR,
    ZAW_KIND_DOOR,
    ZAW_KIND_ROOF,
    ZAW_KIND_SEGMENT
} zaw_kind;

enum {
    ZAW_TAG_BUILDING = 1u << 0,
    ZAW_TAG_ROAD = 1u << 1,
    ZAW_TAG_VEHICLE = 1u << 2,
    ZAW_TAG_CHARACTER = 1u << 3,
    ZAW_TAG_PROP = 1u << 4
};

typedef struct zaw_vec3 {
    double x, y, z;
} zaw_vec3;

/* rotation is an xyzw unit quaternion. scale components must be positive. */
typedef struct zaw_xform {
    double position[3];
    double rotation[4];
    double scale[3];
} zaw_xform;

typedef struct zaw_session zaw_session;

typedef struct zaw_request {
    zaw_op op;
    const char *name;
    uint32_t grant_mask;
    uint32_t flags;
    uint64_t target;
    uint64_t target_b;
    uint32_t kind;
    uint64_t tags;
    uint8_t asset[32];
    zaw_xform xform;
    double footprint_x, footprint_z, floor_h, roof_h;
    uint32_t floors, doors, material;
    const zaw_vec3 *points;
    uint32_t point_count;
    double width;
    uint32_t lanes;
    int32_t brush_x, brush_z;
    uint32_t brush_r;
    double height_delta;
    float albedo[3];
    float rough, metal;
    float sun, cloud, rain, fog, wind;
    uint32_t clip;
    float cursor;
    uint32_t ticks;
    zaw_vec3 query_min, query_max;
    uint32_t query_kind;
    uint64_t query_tags;
    uint64_t *out_handles;
    uint32_t out_cap;
} zaw_request;

typedef struct zaw_result {
    zaw_err err;
    zaw_op op;
    uint64_t handle;
    uint32_t count;
    uint32_t created, modified, deleted;
    uint32_t entities;
    uint64_t digest;
    uint64_t checksum;
    uint32_t visible;
    uint32_t tx;
    uint32_t terrain_dirty;
    uint32_t weather_dirty;
    int32_t delta_entities;
    uint32_t snap;
    uint32_t pose_sum;
    uint32_t match_milli;
    double bounds[6];
    double rms;
    double match;
    float weather[5];
} zaw_result;

/* Integers produced by the neighborhood acceptance run. */
enum {
    ZAW_DEMO_CREATED = 14,
    ZAW_DEMO_MODIFIED = 3,
    ZAW_DEMO_CELLS = 5,
    ZAW_DEMO_ENTITIES = 14,
    ZAW_DEMO_BUILDINGS = 2,
    ZAW_DEMO_SUN_COMMIT = 20000,
    ZAW_DEMO_SUN_UNDO = 45000,
    ZAW_DEMO_HEIGHT_COMMIT = 1000
};

typedef struct zaw_demo_report {
    uint64_t digest_before, digest_after, digest_undo;
    uint32_t created, modified, deleted;
    uint32_t terrain_dirty, weather_dirty, terrain_cells;
    uint32_t entities, query_buildings, scene_nodes;
    uint32_t entities_undo, scene_nodes_undo, pre_entities;
    uint32_t visible_before, visible_after;
    int32_t delta_entities;
    uint32_t pose_sum, match_milli;
    uint32_t denied_ok, dry_ok, names_ok, json_ok, opcode_undo_ok, sim_changed;
    uint32_t undo_sun_milli, undo_height_milli;
    uint32_t committed_sun_milli, committed_height_milli;
    uint64_t checksum_before, checksum_after;
} zaw_demo_report;

size_t zaw_session_size(void);
zaw_err zaw_init(void *memory, size_t bytes, zaw_session **out);
zaw_err zaw_execute(zaw_session *session, const zaw_request *request, zaw_result *out);
zaw_err zaw_result_json(const zaw_result *result, char *buf, size_t cap, size_t *out_len);
const char *zaw_op_name(zaw_op op);
zaw_op zaw_op_from_name(const char *name);
const char *zaw_err_name(zaw_err err);
uint64_t zaw_digest(const zaw_session *session);

/* Runs the neighborhood twice: opcodes, then canonical names. */
zaw_err zaw_run_neighborhood(zaw_demo_report *report);
int zaw_demo_accept(const zaw_demo_report *report);
uint64_t zaw_demo_digest(const zaw_demo_report *report);
int zaw_self_check(void);

#ifdef __cplusplus
}
#endif

#endif
