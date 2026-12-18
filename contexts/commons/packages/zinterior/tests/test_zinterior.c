/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zinterior/zinterior.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static zint_scratch g_scratch;
static int g_failures;

static void expect(bool ok, const char *what, const zint_spec *s)
{
    if (ok) return;
    fprintf(stderr, "FAIL %s arch=%u %ux%ux%u seed=%" PRIu64 "\n", what, s->archetype,
            s->width_mm, s->depth_mm, s->height_mm, s->seed);
    ++g_failures;
}

static bool inside(const zint_box *b, const zint_spec *s)
{
    return b->x0 >= 0 && b->y0 >= 0 && b->z0 >= 0 && b->x1 <= (int32_t)s->width_mm &&
           b->y1 <= (int32_t)s->depth_mm && b->z1 <= (int32_t)s->height_mm;
}

static bool yaw_ok(uint32_t yaw)
{
    return yaw == 0u || yaw == 90u || yaw == 180u || yaw == 270u;
}

static void check_layout(const zint_layout *L, const zint_spec *s)
{
    expect(L->wall_count == ZINT_MAX_WALLS, "wall count", s);
    expect(L->furniture_count >= 1u && L->furniture_count <= ZINT_MAX_FURNITURE, "furniture count", s);
    expect(L->door.x0 == L->walls[0].x1 && L->door.x1 == L->walls[1].x0, "doorway is the south gap", s);
    expect(L->screen_index < L->furniture_count, "screen index", s);
    expect(L->furniture[L->screen_index].kind == ZINT_WALL_SCREEN, "screen kind", s);

    uint32_t screens = 0;
    for (uint32_t i = 0; i < L->furniture_count; ++i) {
        if (L->furniture[i].kind == ZINT_WALL_SCREEN) ++screens;
        expect(inside(&L->furniture[i].box, s), "furniture inside footprint", s);
        expect(yaw_ok(L->furniture[i].yaw_deg), "furniture yaw", s);
    }
    expect(screens == 1u, "exactly one wall screen", s);

    for (uint32_t i = 0; i < L->wall_count; ++i) {
        expect(inside(&L->walls[i], s), "wall inside footprint", s);
        for (uint32_t j = i + 1; j < L->wall_count; ++j) {
            expect(!zint_boxes_overlap(&L->walls[i], &L->walls[j]), "wall/wall overlap", s);
        }
        for (uint32_t f = 0; f < L->furniture_count; ++f) {
            expect(!zint_boxes_overlap(&L->walls[i], &L->furniture[f].box), "wall/furniture overlap", s);
        }
    }
    for (uint32_t i = 0; i < L->furniture_count; ++i) {
        for (uint32_t j = i + 1; j < L->furniture_count; ++j) {
            expect(!zint_boxes_overlap(&L->furniture[i].box, &L->furniture[j].box),
                   "furniture/furniture overlap", s);
        }
    }

    expect(L->door.x1 - L->door.x0 >= 1600, "doorway at least 1.6 m", s);
    expect(L->door.y0 == 0 && L->door.y1 == ZINT_WALL_MM, "doorway in front wall", s);
    for (uint32_t f = 0; f < L->furniture_count; ++f) {
        expect(!zint_boxes_overlap(&L->door, &L->furniture[f].box), "doorway clear of furniture", s);
    }
    expect(zint_validate_clear_path(L, &g_scratch) == ZINT_OK, "capsule path to centre and screen", s);
}

static void check_rejected(uint32_t arch, uint32_t w, uint32_t d, uint32_t h, zint_status want)
{
    zint_spec s = {arch, w, d, h, 1};
    zint_layout L;
    memset(&L, 0xAA, sizeof L);
    zint_status got = zint_generate(&s, &L);
    static const zint_layout ZERO;
    if (got != want || memcmp(&L, &ZERO, sizeof L) != 0) {
        fprintf(stderr, "FAIL rejection %ux%ux%u arch=%u status=%d\n", w, d, h, arch, (int)got);
        ++g_failures;
    }
}

/* Adds one blocking table at box and expects the named path to fail. */
static void check_sabotage(const zint_layout *base, zint_status want, zint_box box)
{
    zint_layout L = *base;
    if (L.furniture_count >= ZINT_MAX_FURNITURE) {
        fprintf(stderr, "FAIL sabotage needs a free furniture slot\n");
        ++g_failures;
        return;
    }
    L.furniture[L.furniture_count++] = (zint_furniture){box, ZINT_TABLE, 0};
    zint_status got = zint_validate_clear_path(&L, &g_scratch);
    if (got != want) {
        fprintf(stderr, "FAIL sabotage status=%d want=%d\n", (int)got, (int)want);
        ++g_failures;
    }
}

static void invalid(const zint_layout *l, const zint_spec *s, const char *field)
{
    expect(zint_validate_clear_path(l, &g_scratch) == ZINT_ERR_ARGS, field, s);
    expect(zint_point_blocked(l, 6000, 1000, 350), field, s);
}

static void check_inputs(void)
{
    const zint_spec s = {ZINT_HOUSE, 12001, 9001, 4000, 1};
    zint_layout base;
    expect(zint_generate(&s, &base) == ZINT_OK, "odd dimensions", &s);
    expect(zint_validate_clear_path(&base, &g_scratch) == ZINT_OK, "odd grid", &s);
    expect(!zint_point_blocked(&base, 6000, 1000, 350), "clear approach", &s);
    expect(!zint_point_blocked(&base, INT32_MIN, INT32_MIN, INT32_MAX), "far point", &s);
    expect(zint_point_blocked(&base, 6000, 1000, INT32_MIN), "negative radius", &s);
    expect(zint_point_blocked(&base, 6000, 1000, 0), "zero radius", &s);
    check_sabotage(&base, ZINT_ERR_NO_DOOR_START, (zint_box){5101, 0, 0, 5200, 200, 800});
    check_sabotage(&base, ZINT_ERR_NO_SCREEN_PATH,
                   (zint_box){500, base.view_y, 0, 600, base.view_y + 100, 1200});

    zint_layout l = base;
    l.wall_count = UINT32_MAX;
    invalid(&l, &s, "wall count");
    expect(zint_digest(&l) == 0, "digest wall bound", &s);
    l = base;
    l.furniture_count = UINT32_MAX;
    invalid(&l, &s, "prop count");
    expect(zint_digest(&l) == 0, "digest prop bound", &s);
    l = base;
    l.archetype = ZINT_ARCHETYPE_COUNT;
    invalid(&l, &s, "archetype");
    l = base;
    l.height_mm = ZINT_MIN_MM - 1;
    invalid(&l, &s, "height");
    l = base;
    l.width_mm = UINT32_MAX;
    invalid(&l, &s, "width");
    l = base;
    l.walls[6].x1 = INT32_MIN;
    invalid(&l, &s, "partition");
    l = base;
    l.door.z1--;
    invalid(&l, &s, "door");
    l = base;
    l.view_y = INT32_MAX;
    invalid(&l, &s, "view");
    l = base;
    l.screen_index = l.furniture_count;
    invalid(&l, &s, "screen index");
    l = base;
    l.furniture[0].yaw_deg = 270;
    invalid(&l, &s, "screen facing");
    l = base;
    l.furniture[l.furniture_count++] = l.furniture[0];
    invalid(&l, &s, "duplicate screen");
    zint_furniture *extra = &l.furniture[l.furniture_count - 1];
    extra->kind = ZINT_PROP_COUNT;
    invalid(&l, &s, "prop kind");
    extra->kind = ZINT_TABLE;
    extra->yaw_deg = 360;
    invalid(&l, &s, "prop yaw");
    extra->yaw_deg = 0;
    extra->box.x0 = extra->box.x1;
    invalid(&l, &s, "empty box");
}

int main(void)
{
    static const uint32_t FOOT[][3] = {
        {4000, 4000, 4000}, {6000, 8000, 4000}, {12000, 9000, 4500},
        {24000, 24000, 6000}, {4500, 7300, 4000}, {10000, 4000, 5000},
    };
    static const uint64_t SEEDS[] = {1, 0x5EEDu, 42, UINT64_C(0xFFFFFFFFFFFFFFFF)};
    uint64_t total = UINT64_C(14695981039346656037);
    uint32_t props[ZINT_ARCHETYPE_COUNT] = {0};

    for (uint32_t a = 0; a < ZINT_ARCHETYPE_COUNT; ++a) {
        for (size_t f = 0; f < sizeof FOOT / sizeof FOOT[0]; ++f) {
            for (size_t k = 0; k < sizeof SEEDS / sizeof SEEDS[0]; ++k) {
                zint_spec s = {a, FOOT[f][0], FOOT[f][1], FOOT[f][2], SEEDS[k]};
                zint_layout L, again;
                expect(zint_generate(&s, &L) == ZINT_OK, "generate", &s);
                expect(zint_generate(&s, &again) == ZINT_OK, "regenerate", &s);
                expect(zint_digest(&L) == zint_digest(&again), "deterministic digest", &s);
                check_layout(&L, &s);
                props[a] += L.furniture_count - 1u;
                total = (total ^ zint_digest(&L)) * UINT64_C(1099511628211);
                if (f == 0 && k == 0 && a == ZINT_HOUSE) {
                    /* A table on the centre cell blocks the centre itself. */
                    check_sabotage(&L, ZINT_ERR_NO_CENTER_PATH,
                                   (zint_box){L.center_x - 300, L.center_y - 300, 0,
                                              L.center_x + 300, L.center_y + 300, 1000});
                    /* A table 300-310 mm west of the view spot blocks that cell only;
                     * the centre stays 480 mm away and reachable. */
                    check_sabotage(&L, ZINT_ERR_NO_SCREEN_PATH,
                                   (zint_box){L.view_x - 310, L.view_y - 300, 0,
                                              L.view_x - 300, L.view_y + 300, 1000});
                    /* A full-width band between the doorway and the centre seals the
                     * main room, so the flood must not leak around it. */
                    check_sabotage(&L, ZINT_ERR_NO_CENTER_PATH,
                                   (zint_box){0, 700, 0, (int32_t)s.width_mm, 1000, 1000});
                    /* A table over the outside start cell: no door start. */
                    check_sabotage(&L, ZINT_ERR_NO_DOOR_START,
                                   (zint_box){L.door.x0 - 300, -700, 0, L.door.x1 + 300, -200, 1000});
                    /* A centre outside the footprint is refused as data. */
                    zint_layout bad = L;
                    bad.center_x = 100000;
                    expect(zint_validate_clear_path(&bad, &g_scratch) == ZINT_ERR_ARGS,
                           "tampered centre refused", &s);
                }
            }
        }
    }
    for (uint32_t a = 0; a < ZINT_ARCHETYPE_COUNT; ++a) {
        if (props[a] < 3u) {
            fprintf(stderr, "FAIL archetype %u placed only %u props\n", a, props[a]);
            ++g_failures;
        }
    }

    check_inputs();
    check_rejected(ZINT_HOUSE, 0, 6000, 3000, ZINT_ERR_DIMENSION);
    check_rejected(ZINT_HOUSE, 3999, 6000, 3000, ZINT_ERR_DIMENSION);
    check_rejected(ZINT_SHOP, 6000, 24001, 3000, ZINT_ERR_DIMENSION);
    check_rejected(ZINT_TAVERN, 6000, 6000, 30000, ZINT_ERR_DIMENSION);
    check_rejected(ZINT_ARCHETYPE_COUNT, 6000, 6000, 3000, ZINT_ERR_ARCHETYPE);
    static zint_layout dirty;
    static const zint_layout zero;
    memset(&dirty, 0xAA, sizeof dirty);
    if (zint_generate(NULL, &dirty) != ZINT_ERR_ARGS || memcmp(&dirty, &zero, sizeof dirty) != 0) {
        fprintf(stderr, "FAIL null spec must be refused and out zeroed\n");
        ++g_failures;
    }

    printf("%016" PRIx64 "\n", total);
    if (g_failures != 0) {
        fprintf(stderr, "%d failure(s)\n", g_failures);
        return 1;
    }
    return 0;
}
