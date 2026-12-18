/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/scenario.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint32_t g_ids[INST];
static struct zins_item g_items[INST];
static uint32_t g_cursor[ZBS_DRAW_BUCKETS], g_key[ZBS_DRAW_BUCKETS];
static zins_draw_indirect g_draw[ZBS_DRAW_BUCKETS];
static float g_hiz[21];
static struct zbs_instance g_origin[SCATTER];
static uint32_t g_saved;
static const struct zbs_tile *at(int32_t tx, int32_t tz)
{
    return zbs_find_tile(&g_stream, tx, tz);
}
static int expect_detail(int32_t tx, int32_t tz, uint32_t detail)
{
    const struct zbs_tile *tile = at(tx, tz);
    if (!tile || tile->detail != detail)
        return 1;
    return 0;
}
static int present(const struct zbs_tile *a, const struct zbs_tile *b, const struct zbs_tile *c,
                   const struct zbs_tile *d, const struct zbs_tile *e, const struct zbs_tile *f)
{
    return a && b && c && d && e && f;
}
static int near_ok(const struct zbs_tile *full, const struct zbs_tile *mid)
{
    if (!full->tree_count || !full->shrub_count || !full->hero_grass_count)
        return 1;
    if (full->impostor_count || mid->hero_grass_count || !mid->shrub_count)
        return 1;
    return 0;
}
static int far_ok(const struct zbs_tile *low, const struct zbs_tile *far,
                  const struct zbs_tile *lake, const struct zbs_tile *ridge)
{
    if (low->hero_grass_count || !low->tree_count)
        return 1;
    if (!far->impostor_count || far->hero_grass_count)
        return 1;
    if (lake->tree_count || ridge->tree_count)
        return 1;
    return 0;
}
static int forest_ok(void)
{
    const struct zbs_tile *full = at(2, 2);
    const struct zbs_tile *mid = at(3, 2);
    const struct zbs_tile *low = at(2, 0);
    const struct zbs_tile *far = at(0, 4);
    const struct zbs_tile *lake = at(0, 0);
    const struct zbs_tile *ridge = at(4, 4);
    if (!present(full, mid, low, far, lake, ridge))
        return 1;
    if (near_ok(full, mid) || far_ok(low, far, lake, ridge))
        return 1;
    return 0;
}
static int trees_clean(void)
{
    uint32_t i;
    for (i = 0; i < g_stream.instance_used; i++) {
        const struct zbs_instance *p = &g_inst[i];
        ztr_surface surface;
        double deg;
        if (p->kind != ZVG_KIND_TREE)
            continue;
        if (p->x < 64.f && p->z < 64.f)
            return 1;
        if (p->x >= 256.f && p->x < 320.f && p->z >= 256.f && p->z < 320.f)
            return 1;
        if (!ztr_sample(g_stream.world.terrain, p->x, p->z, &surface))
            return 1;
        deg = surface.slope * (180.0 / 3.141592653589793);
        if (surface.height < 5.0 || surface.height > 42.05 || deg > 26.05)
            return 1;
    }
    return 0;
}
static void save_origin(void)
{
    const struct zbs_tile *tile = at(2, 2);
    g_saved = tile->count;
    memcpy(g_origin, g_inst + tile->begin, g_saved * sizeof *g_origin);
}

static int same_origin(void)
{
    const struct zbs_tile *tile = at(2, 2);
    uint32_t i;
    if (!tile || tile->count != g_saved)
        return 1;
    for (i = 0; i < g_saved; i++) {
        const struct zbs_instance *p = &g_inst[tile->begin + i];
        const struct zbs_instance *saved = &g_origin[i];
        if (p->uid != saved->uid || p->species != saved->species ||
            memcmp(&p->x, &saved->x, sizeof p->x) ||
            memcmp(&p->y, &saved->y, sizeof p->y) ||
            memcmp(&p->z, &saved->z, sizeof p->z) ||
            memcmp(&p->scale, &saved->scale, sizeof p->scale) ||
            memcmp(&p->yaw, &saved->yaw, sizeof p->yaw) ||
            memcmp(&p->tilt, &saved->tilt, sizeof p->tilt) ||
            memcmp(&p->stiffness, &saved->stiffness, sizeof p->stiffness) ||
            memcmp(&p->gust_phase, &saved->gust_phase, sizeof p->gust_phase))
            return 1;
    }
    return 0;
}

static int impostor_draws_ok(const zins_output *out, uint32_t expect_slot)
{
    const zins_geometry *geo = &g_geo[ZVG_KIND_TREE * 4 + ZBS_LOD_IMPOSTOR];
    uint8_t lod[INST];
    uint32_t emitted = 0, seen = 0, slot_hits = 0;
    for (uint32_t i = 0; i < g_stream.instance_used; i++) {
        if (g_inst[i].lod <= ZBS_LOD_IMPOSTOR)
            lod[emitted++] = g_inst[i].lod;
    }
    for (uint32_t i = 0; i < out->draws; i++) {
        const zins_draw_indirect *draw = &out->draw[i];
        int impostor = out->draw_key[i] / 4 == ZBS_MESH_IMPOSTOR;
        if (impostor && (draw->index_count != geo->index_count ||
                         draw->first_index != geo->first_index ||
                         draw->vertex_offset != geo->vertex_offset))
            return 1;
        if (impostor && (out->draw_key[i] % 4) == expect_slot)
            slot_hits++;
        for (uint32_t j = 0; j < draw->instance_count; j++) {
            uint32_t id = out->ids[draw->first_instance + j];
            if (id >= emitted || (lod[id] == ZBS_LOD_IMPOSTOR) != impostor)
                return 1;
            seen += (uint32_t)impostor;
        }
    }
    return seen == 0 || slot_hits == 0;
}

static int sweep_impostor_slots(zins_view view, zins_output *out)
{
    static const float thresholds[4][3] = {
        {0.03f, 0.02f, 0.01f},
        {1.0e6f, 0.02f, 0.01f},
        {1.0e6f, 5.0e5f, 0.01f},
        {1.0e6f, 5.0e5f, 1.0e5f}
    };
    struct zbs_draw_stats stats;
    for (uint32_t slot = 0; slot < 4; slot++) {
        memcpy(view.lod_pixels, thresholds[slot], sizeof view.lod_pixels);
        if (zbs_pack(&g_stream, &view, out, &stats))
            return 1;
        if (!stats.impostor_count || impostor_draws_ok(out, slot))
            return 1;
    }
    return 0;
}

static int pack_ok(void)
{
    const zins_view view = {
        .x = 160.f, .y = 40.f, .z = 160.f, .near_z = 0.5f, .focal_pixels = 64.f,
        /* Slot 0 is the largest projected-size bucket; sweep exercises 0..3. */
        .lod_pixels = {0.03f, 0.02f, 0.01f},
        .plane = {
            {-1.f, 0.f, 0.f, 100000.f}, {1.f, 0.f, 0.f, 100000.f},
            {0.f, -1.f, 0.f, 100000.f}, {0.f, 1.f, 0.f, 100000.f},
            {0.f, 0.f, -1.f, 100000.f}, {0.f, 0.f, 1.f, 100000.f}
        },
        .side = 4, .hiz = g_hiz, .samples = 21
    };
    zins_output out = {
        .capacity = INST, .buckets = ZBS_DRAW_BUCKETS,
        .ids = g_ids, .items = g_items, .cursor = g_cursor,
        .draw_key = g_key, .draw = g_draw
    };
    struct zbs_stream empty = g_stream;
    struct zbs_draw_stats stats;
    if (!zins_build_hiz(g_hiz, 21, 4))
        return 1;
    if (zbs_pack(&g_stream, &view, &out, &stats))
        return 1;
    if (!stats.impostor_count || !stats.hero_grass_count || !stats.hero_tree_count)
        return 1;
    if (!stats.shrub_count || !out.draws || !out.visible)
        return 1;
    if (sweep_impostor_slots(view, &out))
        return 1;
    empty.tile_count = 0;
    empty.instance_used = 0;
    return zbs_pack(&empty, &view, &out, &stats) || out.draws || out.visible;
}
static int coherent(void)
{
    const struct zbs_tile *tile = at(2, 2);
    const struct zbs_instance *a;
    const struct zbs_instance *b;
    float dot;
    uint32_t i;
    if (!tile || tile->count < 2)
        return 1;
    a = &g_inst[tile->begin];
    b = 0;
    for (i = 1; i < tile->count; i++) {
        const struct zbs_instance *p = &g_inst[tile->begin + i];
        float dx = p->x - a->x;
        float dz = p->z - a->z;
        if (dx * dx + dz * dz < 400.f) {
            b = p;
            break;
        }
    }
    if (!b)
        return 1;
    dot = a->sway_x * b->sway_x + a->sway_z * b->sway_z;
    if (!(dot > 0.f))
        return 1;
    return 0;
}
static int gust_moved(void)
{
    const struct zbs_tile *tile = at(2, 2);
    uint32_t i;
    int changed = 0;
    if (!tile || tile->count != g_saved)
        return 1;
    for (i = 0; i < g_saved; i++) {
        const struct zbs_instance *p = &g_inst[tile->begin + i];
        if (p->x != g_origin[i].x || p->z != g_origin[i].z)
            return 1;
        if (p->sway_x != g_origin[i].sway_x || p->sway_z != g_origin[i].sway_z)
            changed = 1;
    }
    return changed ? 0 : 1;
}
static int rejects(void)
{
    struct zbs_world bad = g_stream.world;
    struct zbs_buffers buf = g_stream.buf;
    struct zbs_stream scratch;
    uint64_t before = zbs_digest(&g_stream);
    bad.tile_m = 0.f;
    if (zbs_stream_bind(&scratch, &bad, &buf) == ZBS_OK)
        return 1;
    bad = g_stream.world;
    bad.tile_m = NAN;
    if (zbs_stream_bind(&scratch, &bad, &buf) != ZBS_ERR_NAN)
        return 1;
    bad = g_stream.world;
    bad.radii.hysteresis_m = FLT_MAX;
    if (zbs_stream_bind(&scratch, &bad, &buf) != ZBS_ERR_RANGE)
        return 1;
    buf.tile_cap = 0;
    if (zbs_stream_bind(&scratch, &g_stream.world, &buf) != ZBS_ERR_CAPACITY)
        return 1;
    buf = g_stream.buf;
    buf.normal_y = buf.height;
    if (zbs_stream_bind(&scratch, &g_stream.world, &buf) != ZBS_ERR_ALIAS)
        return 1;
    if (zbs_update(0, 0, 0, 0, 0) != ZBS_ERR_NULL)
        return 1;
    if (zbs_update(&g_stream, NAN, 0, 0, 1) != ZBS_ERR_NAN)
        return 1;
    if (zbs_update(&g_stream, INFINITY, 40, 160, 1) != ZBS_ERR_NAN)
        return 1;
    if (zbs_digest(&g_stream) != before)
        return 1;
    return 0;
}
static int travel(void)
{
    if (scenario_update(NEIGHBOR))
        return 1;
    if (expect_detail(0, 4, ZBS_DETAIL_IMPOSTOR))
        return 1;
    if (scenario_update(EVICT))
        return 1;
    if (at(2, 2) || !at(8, 2))
        return 1;
    if (scenario_update(RELOAD))
        return 1;
    return same_origin();
}
static int open_world(void)
{
    if (bind_world())
        return 1;
    if (zbs_stream_bind(0, 0, 0) != ZBS_ERR_NULL)
        return 1;
    if (scenario_update(START))
        return 1;
    if (expect_detail(2, 2, ZBS_DETAIL_FULL) || expect_detail(3, 2, ZBS_DETAIL_MID))
        return 1;
    if (expect_detail(2, 0, ZBS_DETAIL_LOW) || expect_detail(0, 4, ZBS_DETAIL_IMPOSTOR))
        return 1;
    if (forest_ok() || trees_clean() || pack_ok())
        return 1;
    return 0;
}
static int round_trip(void)
{
    save_origin();
    if (coherent() || travel())
        return 1;
    if (scenario_update(GUST))
        return 1;
    if (gust_moved() || rejects())
        return 1;
    return 0;
}

static int wind_continuous(void)
{
    double before = g_stream.gust.value;
    if (zbs_update(&g_stream, 160, 40, 160, 4.001))
        return 1;
    if (!(g_stream.gust.value > before && g_stream.gust.value - before < 0.01))
        return 1;
    before = g_stream.gust.value;
    if (zbs_update(&g_stream, 160, 40, 160, 4.001) || g_stream.gust.value != before)
        return 1;
    for (uint32_t i = 0; i < g_stream.instance_used; i++) {
        const struct zbs_instance *p = &g_inst[i];
        if (p->lod == ZBS_LOD_HIDDEN && (p->sway_x || p->sway_y || p->sway_z))
            return 1;
    }
    return 0;
}

static int hysteresis_ok(void)
{
    /* Tile (2, 2) is centred at x=160, with a 40 m full threshold. */
    static const double x[] = {190, 210, 190, 210, 190};
    for (size_t i = 0; i < sizeof x / sizeof *x; i++) {
        if (zbs_update(&g_stream, x[i], 40, 160, g_stream.wind_time) ||
            expect_detail(2, 2, ZBS_DETAIL_FULL))
            return 1;
    }
    return zbs_update(&g_stream, 231, 40, 160, g_stream.wind_time) ||
        expect_detail(2, 2, ZBS_DETAIL_MID);
}

int main(void)
{
    /* Pinned after the two-compiler round trip of this neighborhood. */
    const uint64_t golden = UINT64_C(0x7a12d07176b81147);
    uint64_t digest;
    sculpt();
    if (open_world() || round_trip())
        return 1;
    digest = zbs_digest(&g_stream);
    if (wind_continuous() || hysteresis_ok())
        return 1;
    printf("%016" PRIx64 "\n", digest);
    if (digest != golden)
        return 1;
    return 0;
}
