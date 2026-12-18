/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zinterior/zinterior.h"
#include <string.h>

#define MARGIN_MM 200        /* prop clearance from any room wall */
#define GAP_MM 150           /* minimum gap between placed props */
#define JITTER_MM 150        /* seeded placement jitter per axis */
#define DOORWAY_MM 1200      /* partition doorway width */
#define DOORWAY_SHIFT_MM 800 /* seeded doorway offset from the centre line */
#define SCREEN_DEPTH_MM 120
#define SCREEN_W_MM 1400
#define SCREEN_Z0_MM 900
#define SCREEN_VIEW_MM 1500  /* standing distance in front of the screen */
#define APPROACH_HALF_MM 950 /* keep-clear lane in front of the doorway */
#define APPROACH_LEN_MM 1800
#define SPINE_HALF_MM 450    /* keep-clear east-west corridor through the centre line */
#define ZONE_PAD_MM 500
#define ZONE_FAR_MM 1000
#define OUTSIDE_MM 500       /* path start, outside the front wall */
#define CLEAR_MM (ZINT_CAPSULE_RADIUS_MM + ZINT_CELL_MM / 2)
#define NZONES 4u
#define IN_RANGE(v) ((v) >= ZINT_MIN_MM && (v) <= ZINT_MAX_MM)
#define FNV_BASIS UINT64_C(14695981039346656037)
#define FNV_PRIME UINT64_C(1099511628211)
typedef struct zint_slot {
    uint8_t archetype, kind, room; /* room: 0 main, 1 back */
    uint16_t fx, fy;               /* centre, per mille of the room span */
    uint16_t sx, sy, sz, yaw;      /* footprint and height before yaw */
} zint_slot;

static const zint_slot SLOTS[] = {
    {ZINT_HOUSE, ZINT_SOFA, 0, 850, 300, 2000, 900, 800, 270},
    {ZINT_HOUSE, ZINT_TABLE, 0, 600, 650, 1200, 800, 750, 0},
    {ZINT_HOUSE, ZINT_CHAIR, 0, 450, 700, 500, 500, 850, 0},
    {ZINT_HOUSE, ZINT_BOOKSHELF, 1, 100, 700, 900, 300, 1800, 90},
    {ZINT_HOUSE, ZINT_BED, 1, 700, 500, 1600, 2000, 600, 90},
    {ZINT_SHOP, ZINT_COUNTER, 0, 800, 700, 2000, 600, 1100, 0},
    {ZINT_SHOP, ZINT_CHAIR, 0, 500, 500, 500, 500, 850, 180},
    {ZINT_SHOP, ZINT_TABLE, 0, 300, 850, 900, 900, 750, 0},
    {ZINT_SHOP, ZINT_PLANT, 0, 950, 200, 400, 400, 1400, 0},
    {ZINT_SHOP, ZINT_COUNTER, 1, 300, 400, 2400, 600, 1100, 90},
    {ZINT_TAVERN, ZINT_TABLE, 0, 400, 650, 1200, 800, 750, 0},
    {ZINT_TAVERN, ZINT_TABLE, 0, 700, 850, 1200, 800, 750, 0},
    {ZINT_TAVERN, ZINT_CHAIR, 0, 750, 450, 500, 500, 850, 270},
    {ZINT_TAVERN, ZINT_COUNTER, 0, 900, 300, 2200, 600, 1100, 270},
    {ZINT_TAVERN, ZINT_SOFA, 1, 500, 500, 2000, 900, 800, 0},
    {ZINT_OBSERVATORY, ZINT_DESK, 0, 700, 800, 1400, 700, 760, 0},
    {ZINT_OBSERVATORY, ZINT_CHAIR, 0, 700, 600, 500, 500, 850, 180},
    {ZINT_OBSERVATORY, ZINT_LAMP, 0, 300, 450, 300, 300, 1600, 0},
    {ZINT_OBSERVATORY, ZINT_BED, 1, 600, 500, 1600, 2000, 600, 90},
    {ZINT_OBSERVATORY, ZINT_DESK, 1, 300, 600, 1400, 700, 760, 90},
    {ZINT_WORKSHOP, ZINT_DESK, 0, 800, 550, 1800, 800, 760, 270},
    {ZINT_WORKSHOP, ZINT_DESK, 0, 500, 850, 1800, 800, 760, 0},
    {ZINT_WORKSHOP, ZINT_COUNTER, 0, 900, 250, 2400, 600, 1000, 90},
    {ZINT_WORKSHOP, ZINT_BOOKSHELF, 1, 400, 500, 900, 300, 1800, 0},
    {ZINT_WORKSHOP, ZINT_COUNTER, 1, 700, 700, 2400, 600, 1000, 180},
};

typedef struct zint_geom {
    int32_t w, d, h;
    int32_t door_x0, door_x1;
    int32_t part_y0, part_y1; /* partition wall, along x */
    int32_t pass_x0, pass_x1; /* partition doorway */
    int32_t cx, cy, view_x;
    zint_box main_room, back_room;
    zint_box zones[NZONES]; /* keep-clear rectangles for props */
} zint_geom;

static zint_box box_of(int32_t x0, int32_t y0, int32_t z0, int32_t x1, int32_t y1, int32_t z1)
{
    zint_box b = {x0, y0, z0, x1, y1, z1};
    return b;
}

bool zint_boxes_overlap(const zint_box *a, const zint_box *b)
{
    return a->x0 < b->x1 && b->x0 < a->x1 && a->y0 < b->y1 && b->y0 < a->y1 &&
           a->z0 < b->z1 && b->z0 < a->z1;
}

/* Footprints of zone and b come within gap of each other in x and in y. */
static bool rect_near(const zint_box *zone, const zint_box *b, int32_t gap)
{
    return b->x0 < zone->x1 + gap && zone->x0 < b->x1 + gap &&
           b->y0 < zone->y1 + gap && zone->y0 < b->y1 + gap;
}

static uint64_t next_rand(uint64_t *state)
{
    uint64_t z = (*state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

static int32_t jitter(uint64_t *rng)
{
    return (int32_t)(next_rand(rng) % (2u * JITTER_MM + 1u)) - JITTER_MM;
}

static int32_t clamp32(int32_t v, int32_t lo, int32_t hi)
{
    return v < lo ? lo : (v > hi ? hi : v);
}

static void plan_geometry(const zint_spec *s, zint_geom *g, int32_t shift)
{
    const int32_t t = ZINT_WALL_MM;
    g->w = (int32_t)s->width_mm;
    g->d = (int32_t)s->depth_mm;
    g->h = (int32_t)s->height_mm;
    g->door_x0 = g->w / 2 - ZINT_DOOR_WIDTH_MM / 2;
    g->door_x1 = g->door_x0 + ZINT_DOOR_WIDTH_MM;
    g->pass_x0 = g->w / 2 + shift - DOORWAY_MM / 2;
    g->pass_x1 = g->pass_x0 + DOORWAY_MM;
    g->part_y0 = (g->d * 11) / 20 - t / 2;
    g->part_y1 = g->part_y0 + t;
    g->main_room = box_of(t + MARGIN_MM, t + MARGIN_MM, 0, g->w - t - MARGIN_MM,
                          g->part_y0 - MARGIN_MM, g->h);
    g->back_room = box_of(t + MARGIN_MM, g->part_y1 + MARGIN_MM, 0, g->w - t - MARGIN_MM,
                          g->d - t - MARGIN_MM, g->h);
    g->cx = g->w / 2;
    g->cy = (g->main_room.y0 + g->main_room.y1) / 2;
    g->view_x = t + SCREEN_DEPTH_MM + SCREEN_VIEW_MM;
    g->zones[0] = box_of(g->cx - APPROACH_HALF_MM, 0, 0, g->cx + APPROACH_HALF_MM,
                         APPROACH_LEN_MM, g->h);
    /* Keep-clear spine: props stay >= 400 mm off the centre line, so the capsule fits. */
    g->zones[1] = box_of(0, g->cy - SPINE_HALF_MM, 0, g->w, g->cy + SPINE_HALF_MM, g->h);
    g->zones[2] = box_of(t, g->cy - SCREEN_W_MM / 2 - ZONE_PAD_MM, 0, g->view_x + ZONE_PAD_MM,
                         g->cy + SCREEN_W_MM / 2 + ZONE_PAD_MM, g->h);
    g->zones[3] = box_of(g->pass_x0 - ZONE_PAD_MM, g->part_y0 - ZONE_FAR_MM, 0,
                         g->pass_x1 + ZONE_PAD_MM, g->part_y1 + ZONE_PAD_MM, g->h);
}

static void add_walls(zint_layout *out, const zint_geom *g)
{
    const int32_t w = g->w, d = g->d, h = g->h, t = ZINT_WALL_MM;
    const zint_box walls[ZINT_MAX_WALLS] = {
        box_of(0, 0, 0, g->door_x0, t, h),                            /* south, left of door */
        box_of(g->door_x1, 0, 0, w, t, h),                            /* south, right of door */
        box_of(g->door_x0, 0, ZINT_DOOR_HEIGHT_MM, g->door_x1, t, h), /* lintel */
        box_of(0, d - t, 0, w, d, h),                                 /* north */
        box_of(0, t, 0, t, d - t, h),                                 /* west */
        box_of(w - t, t, 0, w, d - t, h),                             /* east */
        box_of(t, g->part_y0, 0, g->pass_x0, g->part_y1, h),          /* partition, west */
        box_of(g->pass_x1, g->part_y0, 0, w - t, g->part_y1, h),      /* partition, east */
    };
    memcpy(out->walls, walls, sizeof walls);
    out->wall_count = ZINT_MAX_WALLS;
}

static bool place_prop(zint_layout *out, const zint_slot *s, const zint_box *room,
                       const zint_box *zones, uint64_t *rng)
{
    if (out->furniture_count >= ZINT_MAX_FURNITURE) return false;
    int32_t sx = s->sx, sy = s->sy;
    if (s->yaw == 90u || s->yaw == 270u) {
        const int32_t swap = sx;
        sx = sy;
        sy = swap;
    }
    const int32_t lo_x = room->x0 + sx / 2, hi_x = room->x1 - sx / 2;
    const int32_t lo_y = room->y0 + sy / 2, hi_y = room->y1 - sy / 2;
    if (lo_x > hi_x || lo_y > hi_y) return false;
    const int32_t cx = clamp32(lo_x + (int32_t)((int64_t)(hi_x - lo_x) * s->fx / 1000) +
                               jitter(rng), lo_x, hi_x);
    const int32_t cy = clamp32(lo_y + (int32_t)((int64_t)(hi_y - lo_y) * s->fy / 1000) +
                               jitter(rng), lo_y, hi_y);
    const zint_furniture f = {
        .box = box_of(cx - sx / 2, cy - sy / 2, 0, cx - sx / 2 + sx, cy - sy / 2 + sy, s->sz),
        .kind = s->kind,
        .yaw_deg = s->yaw,
    };
    for (uint32_t i = 0; i < NZONES; ++i) {
        if (rect_near(&zones[i], &f.box, 0)) return false;
    }
    for (uint32_t i = 0; i < out->furniture_count; ++i) {
        if (rect_near(&out->furniture[i].box, &f.box, GAP_MM)) return false;
    }
    out->furniture[out->furniture_count++] = f;
    return true;
}

static void set_structure(zint_layout *out, const zint_geom *g)
{
    add_walls(out, g);
    out->door = box_of(g->door_x0, 0, 0, g->door_x1, ZINT_WALL_MM, ZINT_DOOR_HEIGHT_MM);
    const zint_box sb = box_of(ZINT_WALL_MM, g->cy - SCREEN_W_MM / 2, SCREEN_Z0_MM,
                               ZINT_WALL_MM + SCREEN_DEPTH_MM, g->cy + SCREEN_W_MM / 2,
                               ZINT_HUMAN_HEIGHT_MM);
    out->furniture[0] = (zint_furniture){sb, ZINT_WALL_SCREEN, 90u};
    out->furniture_count = 1;
    out->center_x = g->cx;
    out->center_y = g->cy;
    out->view_x = g->view_x;
    out->view_y = g->cy;
}

static bool valid_dimensions(const zint_spec *s)
{
    return IN_RANGE(s->width_mm) && IN_RANGE(s->depth_mm) && IN_RANGE(s->height_mm);
}

zint_status zint_generate(const zint_spec *spec, zint_layout *out)
{
    if (!out) return ZINT_ERR_ARGS;
    memset(out, 0, sizeof *out);
    if (!spec) return ZINT_ERR_ARGS;
    if (spec->archetype >= ZINT_ARCHETYPE_COUNT) return ZINT_ERR_ARCHETYPE;
    if (!valid_dimensions(spec)) return ZINT_ERR_DIMENSION;
    uint64_t rng = spec->seed;
    zint_geom g;
    plan_geometry(spec, &g, ((int32_t)(next_rand(&rng) % 3u) - 1) * DOORWAY_SHIFT_MM);
    out->archetype = spec->archetype;
    out->width_mm = spec->width_mm;
    out->depth_mm = spec->depth_mm;
    out->height_mm = spec->height_mm;
    set_structure(out, &g);
    for (size_t k = 0; k < sizeof SLOTS / sizeof SLOTS[0]; ++k) {
        if (SLOTS[k].archetype != spec->archetype) continue;
        const zint_box *room = SLOTS[k].room ? &g.back_room : &g.main_room;
        (void)place_prop(out, &SLOTS[k], room, g.zones, &rng);
    }
    return ZINT_OK;
}

/* Only geometry that reaches standing height blocks a walking capsule. */
static bool blocks_point(const zint_box *b, int64_t x, int64_t y, int64_t r)
{
    if (b->z0 >= ZINT_HUMAN_HEIGHT_MM || b->z1 <= 0) return false;
    const int64_t dx = x < b->x0 ? b->x0 - x : (x > b->x1 ? x - b->x1 : 0);
    const int64_t dy = y < b->y0 ? b->y0 - y : (y > b->y1 ? y - b->y1 : 0);
    if (dx >= r || dy >= r) return false; /* Both squares now fit in 62 bits. */
    return dx * dx + dy * dy < r * r;
}

static bool point_blocked(const zint_layout *layout, int32_t x, int32_t y, int32_t radius_mm)
{
    for (uint32_t i = 0; i < layout->wall_count; ++i) {
        if (blocks_point(&layout->walls[i], x, y, radius_mm)) return true;
    }
    for (uint32_t i = 0; i < layout->furniture_count; ++i) {
        if (blocks_point(&layout->furniture[i].box, x, y, radius_mm)) return true;
    }
    return false;
}

static uint32_t grid_cells(uint32_t span_mm)
{
    return (span_mm + 2u * ZINT_PAD_MM + ZINT_CELL_MM - 1u) / ZINT_CELL_MM;
}

static int32_t cell_centre(uint32_t i)
{
    return (int32_t)i * ZINT_CELL_MM - ZINT_PAD_MM + ZINT_CELL_MM / 2;
}

/* Inputs are never below -ZINT_PAD_MM, so the division is exact. */
static uint32_t cell_of(int32_t v)
{
    return (uint32_t)((v + ZINT_PAD_MM) / ZINT_CELL_MM);
}

static void flood(zint_scratch *s, uint32_t nx, uint32_t ny, uint32_t start)
{
    static const int32_t di[4] = {1, -1, 0, 0}, dj[4] = {0, 0, 1, -1};
    uint32_t head = 0, tail = 0;
    s->state[start] = 2;
    s->queue[tail++] = (uint16_t)start;
    while (head < tail) {
        const uint32_t c = s->queue[head++];
        const int32_t i = (int32_t)(c % nx), j = (int32_t)(c / nx);
        for (uint32_t k = 0; k < 4u; ++k) {
            const int32_t ni = i + di[k], nj = j + dj[k];
            if (ni < 0 || nj < 0 || ni >= (int32_t)nx || nj >= (int32_t)ny) continue;
            const uint32_t n = (uint32_t)nj * nx + (uint32_t)ni;
            if (s->state[n] != 0) continue;
            s->state[n] = 2;
            s->queue[tail++] = (uint16_t)n;
        }
    }
}


static_assert(ZINT_CELLS_MAX - 1u <= UINT16_MAX, "queue must represent every cell");
static_assert(OUTSIDE_MM <= ZINT_PAD_MM, "outside start must be on grid");

static bool same_box(const zint_box *a, const zint_box *b)
{
    return a->x0 == b->x0 && a->y0 == b->y0 && a->z0 == b->z0 &&
           a->x1 == b->x1 && a->y1 == b->y1 && a->z1 == b->z1;
}


/* Recover the seeded partition offset without trusting any caller coordinates. */
static bool structure_valid(const zint_layout *l, zint_geom *g)
{
    const zint_spec s = {l->archetype, l->width_mm, l->depth_mm, l->height_mm, 0};
    if (s.archetype >= ZINT_ARCHETYPE_COUNT || !valid_dimensions(&s) ||
        l->wall_count != ZINT_MAX_WALLS) return false;
    const int64_t shift = (int64_t)l->walls[6].x1 + DOORWAY_MM / 2 - s.width_mm / 2u;
    if (shift != 0 && shift != DOORWAY_SHIFT_MM && shift != -DOORWAY_SHIFT_MM) return false;
    plan_geometry(&s, g, (int32_t)shift);
    zint_layout expected = {0};
    set_structure(&expected, g);
    for (uint32_t i = 0; i < ZINT_MAX_WALLS; ++i) {
        if (!same_box(&l->walls[i], &expected.walls[i])) return false;
    }
    return same_box(&l->door, &expected.door) && l->center_x == g->cx &&
           l->center_y == g->cy && l->view_x == g->view_x && l->view_y == g->cy &&
           same_box(&l->furniture[l->screen_index].box, &expected.furniture[0].box);
}

static bool inside(const zint_box *b, const zint_geom *g)
{
    return b->x0 >= 0 && b->x1 <= g->w && b->y0 >= 0 && b->y1 <= g->d &&
           b->z0 >= 0 && b->z1 <= g->h;
}

static bool valid_prop(const zint_furniture *f, bool screen)
{
    const zint_box *b = &f->box;
    return f->kind < ZINT_PROP_COUNT && f->yaw_deg < 360 && f->yaw_deg % 90 == 0 &&
           (f->kind == ZINT_WALL_SCREEN) == screen && (!screen || f->yaw_deg == 90) &&
           b->x0 < b->x1 && b->y0 < b->y1 && b->z0 < b->z1;
}

static zint_status inspect_layout(const zint_layout *l, zint_geom *g)
{
    if (!l || l->furniture_count > ZINT_MAX_FURNITURE || l->screen_index >= l->furniture_count ||
        !structure_valid(l, g)) return ZINT_ERR_ARGS;
    for (uint32_t i = 0; i < l->furniture_count; ++i) {
        const zint_furniture *f = &l->furniture[i];
        const zint_box *b = &f->box;
        if (!valid_prop(f, i == l->screen_index)) return ZINT_ERR_ARGS;
        if (!inside(b, g)) {
            /* Preserve the specific failure for an obstacle over the outside start. */
            if (blocks_point(b, cell_centre(cell_of(g->cx)), cell_centre(cell_of(-OUTSIDE_MM)),
                             CLEAR_MM)) return ZINT_ERR_NO_DOOR_START;
            return ZINT_ERR_ARGS;
        }
    }
    return ZINT_OK;
}

bool zint_point_blocked(const zint_layout *layout, int32_t x, int32_t y, int32_t radius_mm)
{
    zint_geom g;
    return radius_mm <= 0 || inspect_layout(layout, &g) != ZINT_OK ||
           point_blocked(layout, x, y, radius_mm);
}

static zint_status check_clearance(const zint_layout *l, const zint_geom *g)
{
    for (uint32_t i = 0; i < l->furniture_count; ++i) {
        if (i == l->screen_index) continue;
        const zint_box *b = &l->furniture[i].box;
        if (rect_near(&g->zones[0], b, 0) || rect_near(&g->zones[3], b, 0))
            return ZINT_ERR_NO_DOOR_START;
        if (rect_near(&g->zones[2], b, 0)) return ZINT_ERR_NO_SCREEN_PATH;
    }
    return ZINT_OK;
}

zint_status zint_validate_clear_path(const zint_layout *layout, zint_scratch *scratch)
{
    if (!scratch) return ZINT_ERR_ARGS;
    zint_geom g;
    const zint_status status = inspect_layout(layout, &g);
    if (status != ZINT_OK) return status;
    const uint32_t nx = grid_cells(layout->width_mm);
    const uint32_t ny = grid_cells(layout->depth_mm);
    if (nx > ZINT_GRID_MAX || ny > ZINT_GRID_MAX) return ZINT_ERR_ARGS;
    for (uint32_t j = 0; j < ny; ++j) {
        for (uint32_t i = 0; i < nx; ++i) {
            const bool hit = point_blocked(layout, cell_centre(i), cell_centre(j), CLEAR_MM);
            scratch->state[j * nx + i] = hit ? 1u : 0u;
        }
    }
    /* Start just outside the front doorway, centred on the opening. */
    const uint32_t start = cell_of(-OUTSIDE_MM) * nx + cell_of((int32_t)(layout->width_mm / 2u));
    if (scratch->state[start] != 0) return ZINT_ERR_NO_DOOR_START;
    flood(scratch, nx, ny, start);
    const uint32_t centre = cell_of(layout->center_y) * nx + cell_of(layout->center_x);
    if (scratch->state[centre] != 2) return ZINT_ERR_NO_CENTER_PATH;
    const uint32_t view = cell_of(layout->view_y) * nx + cell_of(layout->view_x);
    if (scratch->state[view] != 2) return ZINT_ERR_NO_SCREEN_PATH;
    return check_clearance(layout, &g);
}

static void mix_i64(uint64_t *h, int64_t v)
{
    for (unsigned k = 0; k < 8u; ++k) {
        *h ^= (uint8_t)((uint64_t)v >> (8u * k));
        *h *= FNV_PRIME;
    }
}

static void mix_box(uint64_t *h, const zint_box *b)
{
    const int64_t v[6] = {b->x0, b->y0, b->z0, b->x1, b->y1, b->z1};
    for (size_t i = 0; i < 6; ++i) mix_i64(h, v[i]);
}

uint64_t zint_digest(const zint_layout *layout)
{
    if (!layout || layout->wall_count > ZINT_MAX_WALLS ||
        layout->furniture_count > ZINT_MAX_FURNITURE) return 0;
    uint64_t h = FNV_BASIS;
    const int64_t head[] = {layout->archetype, layout->width_mm, layout->depth_mm, layout->height_mm, layout->wall_count};
    for (size_t i = 0; i < sizeof head / sizeof head[0]; ++i) mix_i64(&h, head[i]);
    for (uint32_t i = 0; i < layout->wall_count; ++i) mix_box(&h, &layout->walls[i]);
    mix_i64(&h, layout->furniture_count);
    for (uint32_t i = 0; i < layout->furniture_count; ++i) {
        mix_box(&h, &layout->furniture[i].box);
        mix_i64(&h, layout->furniture[i].kind);
        mix_i64(&h, layout->furniture[i].yaw_deg);
    }
    mix_box(&h, &layout->door);
    const int64_t tail[] = {layout->center_x, layout->center_y, layout->view_x, layout->view_y, layout->screen_index};
    for (size_t i = 0; i < sizeof tail / sizeof tail[0]; ++i) mix_i64(&h, tail[i]);
    return h;
}
