/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZBUILD_H
#define ZBUILD_H

#include <stddef.h>
#include <stdint.h>

enum { ZBUILD_CAPACITY = 128, ZBUILD_DECAY = 20,
       ZBUILD_BLUEPRINT_MAX = 12 + 8 * ZBUILD_CAPACITY };

typedef enum {
    ZBUILD_FOUNDATION, ZBUILD_WALL, ZBUILD_FLOOR, ZBUILD_ROOF,
    ZBUILD_STAIR, ZBUILD_PILLAR, ZBUILD_KIND_COUNT
} zbuild_kind;

typedef enum {
    ZBUILD_EAST, ZBUILD_NORTH, ZBUILD_WEST, ZBUILD_SOUTH, ZBUILD_UP, ZBUILD_DOWN
} zbuild_face;

typedef struct {
    int16_t x, y, z;
    zbuild_kind kind;
    uint8_t yaw;
} zbuild_piece;

/* Start with {0}. Indices follow insertion order and shift on removal. */
typedef struct {
    zbuild_piece pieces[ZBUILD_CAPACITY];
    uint8_t stability[ZBUILD_CAPACITY];
    size_t count;
} zbuild_world;

const char *zbuild_kind_name(zbuild_kind kind);
bool zbuild_validate_place(const zbuild_world *world, zbuild_piece piece);
bool zbuild_place(zbuild_world *world, zbuild_piece piece);
/* Face is in anchor-local space. Search yaws starting at preferred_yaw. */
bool zbuild_snap_candidate(const zbuild_world *world, size_t anchor,
                           zbuild_face face, zbuild_kind kind,
                           unsigned preferred_yaw, zbuild_piece *out);
/* Recompute scores and discard unsupported pieces. The result is the collapse count. */
size_t zbuild_compute_stability(zbuild_world *world);
bool zbuild_remove(zbuild_world *world, size_t index);
bool zbuild_undo(zbuild_world *world);

/* Blueprint write reports the byte count, or zero when it cannot. A bad import leaves the world as it was. */
size_t zbuild_export_blueprint(const zbuild_world *world, uint8_t *data, size_t capacity);
bool zbuild_import_blueprint(zbuild_world *world, const uint8_t *data, size_t size);

#endif
