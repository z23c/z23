/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZINTERIOR_H
#define ZINTERIOR_H

#include <stdbool.h>
#include <stdint.h>

/* All lengths are millimetres. Boxes are axis-aligned, half-open on the
 * maximum side for overlap tests: touching faces do not overlap. */

#define ZINT_MIN_MM 4000
#define ZINT_MAX_MM 24000
#define ZINT_MAX_WALLS 8u
#define ZINT_MAX_FURNITURE 32u
#define ZINT_WALL_MM 200
#define ZINT_DOOR_WIDTH_MM 1800
#define ZINT_DOOR_HEIGHT_MM 2100
#define ZINT_HUMAN_HEIGHT_MM 1800
#define ZINT_CAPSULE_RADIUS_MM 350
#define ZINT_CELL_MM 100
#define ZINT_PAD_MM 600
#define ZINT_GRID_MAX 256u
#define ZINT_CELLS_MAX (ZINT_GRID_MAX * ZINT_GRID_MAX)

typedef enum zint_archetype {
    ZINT_HOUSE,
    ZINT_SHOP,
    ZINT_TAVERN,
    ZINT_OBSERVATORY,
    ZINT_WORKSHOP,
    ZINT_ARCHETYPE_COUNT
} zint_archetype;

typedef enum zint_prop {
    ZINT_SOFA,
    ZINT_TABLE,
    ZINT_CHAIR,
    ZINT_WALL_SCREEN,
    ZINT_DESK,
    ZINT_BOOKSHELF,
    ZINT_COUNTER,
    ZINT_BED,
    ZINT_LAMP,
    ZINT_PLANT,
    ZINT_PROP_COUNT
} zint_prop;

typedef enum zint_status {
    ZINT_OK = 0,
    ZINT_ERR_ARGS,
    ZINT_ERR_DIMENSION,
    ZINT_ERR_ARCHETYPE,
    ZINT_ERR_NO_DOOR_START,
    ZINT_ERR_NO_CENTER_PATH,
    ZINT_ERR_NO_SCREEN_PATH
} zint_status;

typedef struct zint_box {
    int32_t x0, y0, z0;
    int32_t x1, y1, z1;
} zint_box;

typedef struct zint_furniture {
    zint_box box;
    uint32_t kind;    /* zint_prop */
    uint32_t yaw_deg; /* facing direction: 0, 90, 180 or 270 */
} zint_furniture;

typedef struct zint_spec {
    uint32_t archetype; /* zint_archetype */
    uint32_t width_mm;  /* x extent of the outer footprint */
    uint32_t depth_mm;  /* y extent of the outer footprint */
    uint32_t height_mm; /* z extent of the outer walls */
    uint64_t seed;
} zint_spec;

typedef struct zint_layout {
    uint32_t archetype;
    uint32_t width_mm, depth_mm, height_mm;
    uint32_t wall_count;
    zint_box walls[ZINT_MAX_WALLS];
    uint32_t furniture_count;
    zint_furniture furniture[ZINT_MAX_FURNITURE];
    zint_box door;              /* clear front doorway opening */
    int32_t center_x, center_y; /* centre of the main room */
    int32_t view_x, view_y;     /* standing spot in front of the wall screen */
    uint32_t screen_index;      /* furniture index of the WALL_SCREEN */
} zint_layout;

/* Caller-owned scratch for the path validator; no heap is used. */
typedef struct zint_scratch {
    uint8_t state[ZINT_CELLS_MAX];  /* 0 free, 1 blocked, 2 reached */
    uint16_t queue[ZINT_CELLS_MAX];
} zint_scratch;

/* Fail-closed: on any error *out is zeroed and a non-OK status is returned. */
zint_status zint_generate(const zint_spec *spec, zint_layout *out);

/* True when a humanoid of radius_mm standing at (x, y) would touch geometry
 * within standing height. Invalid layouts and nonpositive radii report blocked. */
bool zint_point_blocked(const zint_layout *layout, int32_t x, int32_t y, int32_t radius_mm);

/* Requires the generated wall order, door, marks and mounted screen.
 * Grid BFS from just outside the front doorway. Succeeds only when both the
 * main-room centre and the viewing spot in front of the screen are reachable
 * by a capsule of ZINT_CAPSULE_RADIUS_MM. */
zint_status zint_validate_clear_path(const zint_layout *layout, zint_scratch *scratch);

bool zint_boxes_overlap(const zint_box *a, const zint_box *b);

/* FNV-1a-64 over the layout fields in a fixed order. */
uint64_t zint_digest(const zint_layout *layout);

#endif
