/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zbuild/zbuild.h"

#include <stdio.h>

int main(void)
{
    zbuild_world w = {0}, copy = {0};
    zbuild_piece wall;
    uint8_t data[ZBUILD_BLUEPRINT_MAX];
    if (!zbuild_place(&w, (zbuild_piece){0, 0, 0, ZBUILD_FOUNDATION, 1}) ||
        !zbuild_snap_candidate(&w, 0, ZBUILD_EAST, ZBUILD_WALL, 0, &wall) ||
        !zbuild_place(&w, wall))
        return 1;
    size_t n = zbuild_export_blueprint(&w, data, sizeof data);
    if (!zbuild_import_blueprint(&copy, data, n))
        return 1;
    printf("%zu bytes, %s at (%d,%d,%d), stability %d%%\n",
           n, zbuild_kind_name(wall.kind), wall.x, wall.y, wall.z, copy.stability[1]);
    if (!zbuild_undo(&copy) || !zbuild_remove(&w, 0))
        return 1;
    printf("After undo: %zu pieces. After foundation removal: %zu pieces.\n",
           copy.count, w.count);
    return 0;
}
