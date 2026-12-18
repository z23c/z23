/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZBE_INTERNAL_H
#define ZBE_INTERNAL_H

#include "zbuildingedit/zbuildingedit.h"

typedef struct {
    zbe_axis along;
    double line, lo, hi;
    bool exterior;
} zbe_wall;

typedef struct {
    double lo, hi, bottom, top;
} zbe_span;

bool zbe_story_count(unsigned count);
bool zbe_dimensions(const zbe_building *b);
bool zbe_geometry(const zbe_building *b);
int zbe_room_index(const zbe_floor *f, uint32_t id);
zbe_wall zbe_room_wall(const zbe_building *b, const zbe_room *r, zbe_edge edge);
zbe_span zbe_opening_span(zbe_wall wall, const zbe_opening *o);
int zbe_wall_neighbor(const zbe_building *b, const zbe_floor *f, const zbe_opening *o,
                      zbe_wall wall, zbe_span span);

#endif
