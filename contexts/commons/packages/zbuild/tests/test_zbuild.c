/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zbuild/zbuild.h"

#include <assert.h>
#include <string.h>

static zbuild_piece piece(int x, int z, zbuild_kind kind)
{
    return (zbuild_piece){(int16_t)x, 0, (int16_t)z, kind, 0};
}

static void snapping(void)
{
    zbuild_world w = {0};
    zbuild_piece a = piece(0, 0, ZBUILD_FOUNDATION), p;
    assert(!zbuild_undo(&w));
    assert(!zbuild_place(&w, piece(0, 1, ZBUILD_FOUNDATION)));
    assert(!zbuild_place(&w, piece(0, 0, ZBUILD_WALL)));
    a.yaw = 4;
    assert(!zbuild_place(&w, a));
    a.yaw = 1;
    assert(zbuild_place(&w, a));
    assert(!zbuild_place(&w, a));
    assert(!zbuild_snap_candidate(&w, 0, ZBUILD_EAST, ZBUILD_PILLAR, 0, &p));
    assert(zbuild_snap_candidate(&w, 0, ZBUILD_EAST, ZBUILD_WALL, 0, &p));
    assert(p.x == 0 && p.y == 1 && p.z == 0 && p.yaw == 1);
    assert(zbuild_place(&w, p));
    assert(!zbuild_snap_candidate(&w, 0, ZBUILD_EAST, ZBUILD_WALL, 0, &p));
    assert(zbuild_snap_candidate(&w, 1, ZBUILD_UP, ZBUILD_STAIR, 3, &p));
    assert(p.yaw == 3 && zbuild_place(&w, p));
    assert(zbuild_place(&w, piece(0, 1, ZBUILD_ROOF)));
    assert(!zbuild_place(&w, piece(0, 2, ZBUILD_PILLAR)));
    assert(!zbuild_remove(&w, w.count));
    assert(zbuild_remove(&w, 0) && w.count == 0);
}

static void span(void)
{
    zbuild_world w = {0};
    assert(zbuild_place(&w, piece(0, 0, ZBUILD_FOUNDATION)));
    for (int x = 1; x <= 4; ++x) {
        assert(zbuild_place(&w, piece(x, 0, ZBUILD_FLOOR)));
        assert(w.stability[x] == 100 - 20 * x);
    }
    assert(!zbuild_validate_place(&w, piece(5, 0, ZBUILD_FLOOR)));
    assert(zbuild_place(&w, piece(5, 0, ZBUILD_FOUNDATION)));
    assert(w.stability[4] == 80);
    assert(zbuild_undo(&w) && w.stability[4] == 20);
    assert(zbuild_remove(&w, 2) && w.count == 2);
    assert(w.stability[1] == 80);
}

static void bridge(void)
{
    zbuild_world w = {0}, dst = {0};
    uint8_t bytes[ZBUILD_BLUEPRINT_MAX], again[ZBUILD_BLUEPRINT_MAX];
    assert(zbuild_place(&w, piece(-2, 0, ZBUILD_FOUNDATION)));
    assert(zbuild_place(&w, piece(-2, 1, ZBUILD_FLOOR)));
    assert(zbuild_place(&w, piece(-1, 1, ZBUILD_FLOOR)));
    assert(zbuild_place(&w, piece(0, 1, ZBUILD_FLOOR)));
    assert(w.stability[3] == 60);
    assert(zbuild_place(&w, piece(0, 0, ZBUILD_FOUNDATION)));
    assert(w.stability[3] == 100);
    assert(zbuild_remove(&w, 0) && w.count == 4);
    assert(w.stability[0] == 60);
    size_t n = zbuild_export_blueprint(&w, bytes, sizeof bytes);
    assert(n == 44 && !zbuild_export_blueprint(&w, bytes, n - 1));
    assert(zbuild_import_blueprint(&dst, bytes, n));
    assert(dst.count == 4 && dst.pieces[0].x == -2 && dst.stability[0] == 60);
    assert(zbuild_export_blueprint(&dst, again, sizeof again) == n);
    assert(memcmp(bytes, again, n) == 0);
    assert(!zbuild_import_blueprint(&dst, bytes, n - 1));
    bytes[8] ^= 4;
    assert(!zbuild_import_blueprint(&dst, bytes, n));
    assert(dst.count == 4 && dst.stability[0] == 60);
    assert(zbuild_undo(&dst) && dst.count == 0);
}

static void malformed(void)
{
    zbuild_world dst = {0}, bad = {.count = 2};
    uint8_t data[ZBUILD_BLUEPRINT_MAX];
    assert(zbuild_place(&dst, piece(7, 0, ZBUILD_FOUNDATION)));
    bad.pieces[0] = piece(0, 0, ZBUILD_FOUNDATION);
    zbuild_piece invalid[] = {
        {0, 0, 0, ZBUILD_WALL, 0}, {1, 0, 0, ZBUILD_WALL, 4},
        {1, 0, 0, ZBUILD_KIND_COUNT, 0}, {2, 0, 0, ZBUILD_FLOOR, 0},
        {0, 0, -1, ZBUILD_FOUNDATION, 0}
    };
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i) {
        bad.pieces[1] = invalid[i];
        size_t n = zbuild_export_blueprint(&bad, data, sizeof data);
        assert(n == 28 && !zbuild_import_blueprint(&dst, data, n));
        assert(dst.count == 1 && dst.pieces[0].x == 7);
    }
}

static void bounds(void)
{
    zbuild_world w = {0};
    uint8_t data[ZBUILD_BLUEPRINT_MAX];
    zbuild_piece p = {INT16_MAX, INT16_MIN, 0, ZBUILD_FOUNDATION, 0};
    assert(zbuild_place(&w, p));
    assert(!zbuild_snap_candidate(&w, 0, ZBUILD_EAST, ZBUILD_FLOOR, 0, &p));
    assert(!zbuild_snap_candidate(&w, 0, ZBUILD_SOUTH, ZBUILD_FLOOR, 0, &p));
    for (int i = 1; i < ZBUILD_CAPACITY; ++i) {
        p.z = (int16_t)i;
        p.kind = ZBUILD_PILLAR;
        assert(zbuild_place(&w, p));
    }
    assert(!zbuild_place(&w, piece(0, 0, ZBUILD_FOUNDATION)));
    assert(zbuild_export_blueprint(&w, data, sizeof data) == sizeof data);
    assert(zbuild_import_blueprint(&w, data, sizeof data));
    assert(w.pieces[0].y == INT16_MIN && w.stability[w.count - 1] == 100);
    assert(zbuild_remove(&w, 0) && w.count == 0);
}

int main(void)
{
    snapping();
    span();
    bridge();
    malformed();
    bounds();
    return 0;
}
