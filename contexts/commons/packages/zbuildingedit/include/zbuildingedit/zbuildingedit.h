/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBUILDINGEDIT_H
#define ZBUILDINGEDIT_H

#include <stddef.h>
#include <stdint.h>

enum {
    ZBE_MAX_STORIES = 32,
    ZBE_MAX_ROOMS = 32,
    ZBE_MAX_OPENINGS = 64,
    ZBE_MAX_STAIRS = 64
};

typedef enum { ZBE_FLAT, ZBE_GABLE, ZBE_HIP, ZBE_MANSARD } zbe_roof;
typedef enum {
    ZBE_LIVING, ZBE_KITCHEN, ZBE_BEDROOM, ZBE_BATH,
    ZBE_LOBBY, ZBE_OFFICE, ZBE_HALLWAY
} zbe_usage;
typedef enum { ZBE_X, ZBE_Z } zbe_axis;
typedef enum { ZBE_WEST, ZBE_EAST, ZBE_SOUTH, ZBE_NORTH } zbe_edge;
typedef enum { ZBE_DOOR, ZBE_WINDOW, ZBE_ARCHWAY } zbe_opening_kind;
typedef enum { ZBE_STAIR, ZBE_ELEVATOR } zbe_stair_kind;

typedef struct zbe_room {
    uint32_t room_id;
    zbe_usage usage;
    double x0, x1, z0, z1;
} zbe_room;

typedef struct zbe_opening {
    uint32_t room_id;
    zbe_edge edge;
    zbe_opening_kind kind;
    double offset_m, width_m, height_m, sill_height_m;
} zbe_opening;

typedef struct zbe_stair {
    unsigned lower_floor;
    uint32_t lower_room_id, upper_room_id;
    zbe_stair_kind kind;
    double x0, x1, z0, z1;
} zbe_stair;

typedef struct zbe_floor {
    unsigned room_count, opening_count;
    zbe_room rooms[ZBE_MAX_ROOMS];
    zbe_opening openings[ZBE_MAX_OPENINGS];
} zbe_floor;

typedef struct zbe_building {
    double width_m, depth_m, story_h_m, min_room_m;
    unsigned story_count, stair_count;
    zbe_roof roof;
    zbe_floor floors[ZBE_MAX_STORIES];
    zbe_stair stairs[ZBE_MAX_STAIRS];
} zbe_building;

typedef struct zbe_history {
    zbe_building *building;
    zbe_building *entries;
    size_t capacity, count, cursor;
} zbe_history;

typedef struct zbe_report {
    bool valid;
    double floor_area_m2, exterior_wall_area_m2, glazing_ratio;
    unsigned door_count, window_count, reachable_rooms, unreachable_rooms;
    uint64_t digest;
} zbe_report;

/* Each floor starts with one room numbered 1. Use disjoint storage for
 * the building, history, history entries and report. Initialize a new
 * history after initializing or externally replacing its building. */
bool zbe_init(zbe_building *, double width_m, double depth_m, double story_h_m,
              unsigned stories, zbe_roof, double min_room_m);
bool zbe_history_init(zbe_history *, zbe_building *, zbe_building *entries, size_t capacity);

/* Cut is a footprint coordinate. The low child keeps its ID and use;
 * the high child receives the supplied ID and use. IDs are local to a floor.
 * Draft edits require valid geometry; egress is evaluated by zbe_validate. */
bool zbe_split_room(zbe_building *, zbe_history *, unsigned floor, uint32_t room_id,
                    zbe_axis, double cut, uint32_t high_id, zbe_usage high_usage);
bool zbe_set_room_usage(zbe_building *, zbe_history *, unsigned floor, uint32_t room_id,
                        zbe_usage);
bool zbe_place_opening(zbe_building *, zbe_history *, unsigned floor, const zbe_opening *);
bool zbe_add_stair(zbe_building *, zbe_history *, const zbe_stair *);
bool zbe_set_stories(zbe_building *, zbe_history *, unsigned stories);
bool zbe_undo(zbe_building *, zbe_history *);
bool zbe_redo(zbe_building *, zbe_history *);

/* True means geometry and metrics were computed. Read report.valid for egress.
 * False clears a supplied report. */
bool zbe_validate(const zbe_building *, zbe_report *);

#endif
