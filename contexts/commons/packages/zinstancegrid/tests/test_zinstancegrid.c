/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../app/qualification.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #expr); return false; \
} } while (0)

static qualification_storage world;
static bool seen[LOCAL_ROWS], front[LOCAL_ROWS];

static unsigned oracle_lod(const zigrid_instance *i, zigrid_view v)
{
    double x = (double)i->position.x - v.origin.x;
    double y = (double)i->position.y - v.origin.y;
    double z = (double)i->position.z - v.origin.z;
    double r = (double)i->radius * i->scale;
    if (hypot(hypot(x, y), z) - r > v.max_distance)
        return ZIGRID_LODS;
    for (unsigned j = 0; j < 6; ++j) {
        zins_plane p = v.plane[j];
        if ((p.x * x + p.y * y + p.z * z + p.d) / hypot(hypot(p.x, p.y), p.z) < -r)
            return ZIGRID_LODS;
    }
    double pixels = r * (2.0 * v.focal_pixels) / fmax(v.near_z, z * v.forward.z);
    if (pixels < v.min_pixels)
        return ZIGRID_LODS;
    return (unsigned)(pixels < v.lod_pixels[0]) +
           (unsigned)(pixels < v.lod_pixels[1]) + (unsigned)(pixels < v.lod_pixels[2]);
}

static bool match_draw(const zigrid *grid, zigrid_view view, const zins_output *out, uint32_t d)
{
    uint32_t key = out->draw_key[d];
    CHECK(key < KEYS && (!d || out->draw_key[d - 1] < key));
    zins_draw_indirect draw = out->draw[d];
    zins_geometry geo = qualification_geometry[key / ZIGRID_LODS / MATERIALS * ZIGRID_LODS +
                                               key % ZIGRID_LODS];
    CHECK(draw.index_count == geo.index_count && draw.first_index == geo.first_index);
    CHECK(draw.vertex_offset == geo.vertex_offset && draw.instance_count > 0);
    CHECK(draw.first_instance <= out->visible &&
          draw.instance_count <= out->visible - draw.first_instance);
    for (uint32_t j = 0; j < draw.instance_count; ++j) {
        uint32_t id = out->ids[draw.first_instance + j];
        CHECK(id < LOCAL_ROWS && !seen[id]);
        const zigrid_entry *entry = zigrid_frame_entry(grid, id);
        CHECK(entry && zigrid_get(grid, entry->handle) == entry);
        zigrid_instance i = entry->instance;
        unsigned lod = oracle_lod(&i, view);
        CHECK(lod < ZIGRID_LODS);
        CHECK(key == (i.mesh * MATERIALS + i.material) * ZIGRID_LODS + lod);
        seen[id] = true;
    }
    return true;
}

static bool match_oracle(const zigrid *grid, zigrid_view view, const zins_output *out)
{
    memset(seen, 0, sizeof seen);
    for (uint32_t i = 0; i < out->draws; ++i)
        CHECK(match_draw(grid, view, out, i));
    for (uint32_t i = 0; i < LOCAL_ROWS; ++i) {
        const zigrid_entry *entry = zigrid_frame_entry(grid, i);
        bool expected = entry && oracle_lod(&entry->instance, view) < ZIGRID_LODS;
        CHECK(seen[i] == expected);
    }
    return true;
}

static bool qualify(uint32_t total, struct zcontract_digest *digest)
{
    zigrid grid;
    zigrid_stats s;
    uint32_t resident;
    zigrid_view view = camera_view(1);
    zins_output out = frame_output(&world);
    CHECK(world_open(&grid, &world, total));
    CHECK(stream_local(&grid, &world, view.origin, &resident));
    CHECK(zigrid_frame(&grid, &view, qualification_geometry, &out, &s) == ZCONTRACT_OK);
    CHECK(counts_match(s, &out, total, resident));
    CHECK(match_oracle(&grid, view, &out));
    memcpy(front, seen, sizeof front);
    uint8_t hash[32];
    CHECK(zins_digest(&out, hash));
    CHECK(zcontract_digest_update(digest, hash, sizeof hash) == ZCONTRACT_OK);

    view = camera_view(-1);
    CHECK(zigrid_frame(&grid, &view, qualification_geometry, &out, &s) == ZCONTRACT_OK);
    CHECK(counts_match(s, &out, total, resident));
    CHECK(match_oracle(&grid, view, &out));
    for (uint32_t i = 0; i < LOCAL_ROWS; ++i)
        CHECK(!front[i] || !seen[i]);
    CHECK(zins_digest(&out, hash));
    CHECK(zcontract_digest_update(digest, hash, sizeof hash) == ZCONTRACT_OK);
    return true;
}

typedef struct {
    zigrid grid;
    zigrid_cell cells[3];
    zigrid_page pages[2];
    zigrid_entry entries[4];
    zigrid_slot slots[4];
} small_grid;

static const zcell_coord west = {0, 0, 0}, east = {1, 0, 0}, far = {2, 0, 0};

static zigrid_instance prop(float x)
{
    return (zigrid_instance){
        .position = {x, 2, 3}, .rotation = {1, 0, 0, 0}, .scale = 1, .radius = 1
    };
}

static zigrid_storage small_storage(small_grid *s)
{
    return (zigrid_storage){s->cells, s->pages, s->entries, s->slots, 3, 2, 2, 1, 1, 10};
}

static bool open_small(small_grid *s)
{
    s->cells[0] = (zigrid_cell){.coord = west, .authored_count = 1};
    s->cells[1] = (zigrid_cell){.coord = east, .authored_count = 1};
    s->cells[2] = (zigrid_cell){.coord = far};
    zigrid_storage store = small_storage(s);
    zigrid_instance a = prop(2), b = prop(12);
    CHECK(zigrid_init(&s->grid, &store) == ZCONTRACT_OK);
    CHECK(zigrid_load(&s->grid, west, &a, 1) == ZCONTRACT_OK);
    CHECK(zigrid_load(&s->grid, east, &b, 1) == ZCONTRACT_OK);
    return true;
}

static bool migrate(void)
{
    small_grid s = {0};
    CHECK(open_small(&s));
    zigrid *g = &s.grid;
    zcontract_handle moved, staying = zigrid_page_entries(g, west)[0].handle;
    zigrid_instance i = prop(8);
    CHECK(zigrid_add(g, &i, &moved) == ZCONTRACT_OK);
    CHECK(zigrid_resident(g, west)->bounds.max.x == 9);
    i = prop(18);
    CHECK(zigrid_move(g, moved, &i) == ZCONTRACT_OK);
    CHECK(zigrid_resident(g, west)->bounds.max.x == 3);
    CHECK(zigrid_resident(g, east)->bounds.max.x == 19);
    CHECK(zigrid_get(g, moved)->instance.position.x == 18);
    CHECK(zigrid_get(g, staying)->instance.position.x == 2);
    CHECK(g->authored_total == 3 && g->resident_count == 3);
    CHECK(zigrid_find(g, west)->authored_count == 1 && zigrid_find(g, east)->authored_count == 2);
    CHECK(zigrid_unload(g, east) == ZCONTRACT_DENIED);

    i = prop(16);
    CHECK(zigrid_move(g, moved, &i) == ZCONTRACT_OK);
    CHECK(zigrid_resident(g, east)->bounds.max.x == 17);
    zcontract_handle east_first = zigrid_page_entries(g, east)[0].handle;
    CHECK(zigrid_remove(g, east_first) == ZCONTRACT_OK);
    CHECK(zigrid_page_entries(g, east)[0].handle == moved && zigrid_get(g, moved));
    CHECK(zigrid_resident(g, east)->bounds.min.x == 15);

    CHECK(zigrid_mark_saved(g, east) == ZCONTRACT_OK);
    CHECK(zigrid_unload(g, east) == ZCONTRACT_OK);
    CHECK(g->authored_total == 2 && g->resident_count == 1 && !zigrid_get(g, moved));
    CHECK(zigrid_load(g, east, &i, 1) == ZCONTRACT_OK);
    CHECK(g->authored_total == 2 && g->resident_count == 2);
    CHECK(!zigrid_get(g, moved) && !zigrid_get(g, east_first));
    CHECK(zigrid_page_entries(g, east)[0].instance.position.x == 16);
    return true;
}

static bool bad_init(void)
{
    small_grid s = {0};
    zigrid_storage store = small_storage(&s);
    small_grid before;
    memcpy(&before, &s, sizeof s);
    CHECK(zigrid_init(NULL, &store) == ZCONTRACT_INVALID_ARG);
    CHECK(zigrid_init(&s.grid, NULL) == ZCONTRACT_INVALID_ARG);
    CHECK(zigrid_init(&s.grid, &store) == ZCONTRACT_INVALID_ARG); /* duplicate */
    store.cell_size = 0;
    CHECK(zigrid_init(&s.grid, &store) == ZCONTRACT_INVALID_ARG);
    store.cell_size = -10;
    CHECK(zigrid_init(&s.grid, &store) == ZCONTRACT_INVALID_ARG);
    store.cell_size = INFINITY;
    CHECK(zigrid_init(&s.grid, &store) == ZCONTRACT_INVALID_ARG);
    store = small_storage(&s);
    store.page_count = UINT32_MAX;
    CHECK(zigrid_init(&s.grid, &store) == ZCONTRACT_OVERFLOW);
    CHECK(memcmp(&before, &s, sizeof s) == 0);
    return true;
}

static bool bad_edits(void)
{
    small_grid s = {0};
    CHECK(open_small(&s));
    zigrid *g = &s.grid;
    zcontract_handle live = zigrid_page_entries(g, west)[0].handle;
    zcontract_handle removed = 0, output = UINT64_C(42);
    zigrid_instance i = prop(5);
    CHECK(zigrid_add(g, &i, &removed) == ZCONTRACT_OK);
    CHECK(zigrid_remove(g, removed) == ZCONTRACT_OK);
    i = prop(16);
    zcontract_handle extra;
    CHECK(zigrid_add(g, &i, &extra) == ZCONTRACT_OK);
    small_grid before;
    memcpy(&before, &s, sizeof s);
    CHECK(zigrid_load(g, far, NULL, 0) == ZCONTRACT_CAPACITY);
    CHECK(zigrid_load(g, west, NULL, 1) == ZCONTRACT_INVALID_ARG);
    CHECK(zigrid_add(g, &i, &output) == ZCONTRACT_CAPACITY);
    CHECK(zigrid_move(g, live, &i) == ZCONTRACT_CAPACITY);
    CHECK(zigrid_move(g, removed, &i) == ZCONTRACT_STALE_HANDLE);
    CHECK(zigrid_remove(g, removed) == ZCONTRACT_STALE_HANDLE);
    CHECK(zigrid_move(g, live, NULL) == ZCONTRACT_INVALID_ARG);
    CHECK(zigrid_add(g, NULL, &output) == ZCONTRACT_INVALID_ARG);
    CHECK(zigrid_add(g, &i, NULL) == ZCONTRACT_INVALID_ARG);
    i.position.x = NAN;
    CHECK(zigrid_add(g, &i, &output) == ZCONTRACT_INVALID_ARG);
    i.position.x = INFINITY;
    CHECK(zigrid_move(g, live, &i) == ZCONTRACT_INVALID_ARG);
    i = prop(3);
    i.scale = INFINITY;
    CHECK(zigrid_add(g, &i, &output) == ZCONTRACT_INVALID_ARG);
    i.scale = NAN;
    CHECK(zigrid_move(g, live, &i) == ZCONTRACT_INVALID_ARG);
    CHECK(output == UINT64_C(42) && memcmp(&before, &s, sizeof s) == 0);
    return true;
}

static bool bad_load(void)
{
    small_grid s = {0};
    CHECK(open_small(&s));
    zigrid *g = &s.grid;
    CHECK(zigrid_unload(g, east) == ZCONTRACT_OK);
    small_grid before;
    memcpy(&before, &s, sizeof s);
    zigrid_instance i = prop(5);
    CHECK(zigrid_load(g, east, &i, 1) == ZCONTRACT_OUT_OF_RANGE);
    i.position.x = NAN;
    CHECK(zigrid_load(g, east, &i, 1) == ZCONTRACT_INVALID_ARG);
    CHECK(memcmp(&before, &s, sizeof s) == 0);
    return true;
}

static bool bad_frames(void)
{
    small_grid s = {0};
    CHECK(open_small(&s));
    zigrid_view view = camera_view(1);
    zins_output out = frame_output(&world);
    zigrid_stats stats = {.visible_count = UINT32_MAX};
    out.draws = UINT32_MAX;
    out.cursor[0] = UINT32_MAX;
    CHECK(zigrid_frame(NULL, &view, qualification_geometry, &out, &stats) == ZCONTRACT_INVALID_ARG);
    CHECK(zigrid_frame(&s.grid, NULL, qualification_geometry, &out, &stats) == ZCONTRACT_INVALID_ARG);
    CHECK(zigrid_frame(&s.grid, &view, NULL, &out, &stats) == ZCONTRACT_INVALID_ARG);
    out.capacity = 1;
    CHECK(zigrid_frame(&s.grid, &view, qualification_geometry, &out, &stats) == ZCONTRACT_CAPACITY);
    out.capacity = LOCAL_ROWS;
    view.plane[0] = (zins_plane){0};
    CHECK(zigrid_frame(&s.grid, &view, qualification_geometry, &out, &stats) == ZCONTRACT_INVALID_ARG);
    view.plane[0] = (zins_plane){1, 0, 1, NAN};
    CHECK(zigrid_frame(&s.grid, &view, qualification_geometry, &out, &stats) == ZCONTRACT_INVALID_ARG);
    view.plane[0].d = INFINITY;
    CHECK(zigrid_frame(&s.grid, &view, qualification_geometry, &out, &stats) == ZCONTRACT_INVALID_ARG);
    CHECK(stats.visible_count == UINT32_MAX && out.draws == UINT32_MAX && out.cursor[0] == UINT32_MAX);
    return true;
}

static bool projection_precision(void)
{
    zigrid grid;
    zigrid_cell cell = {.coord = {1, 1, 0}, .authored_count = 1};
    zigrid_page page;
    zigrid_entry entry;
    zigrid_slot slot;
    zigrid_storage store = {&cell, &page, &entry, &slot, 1, 1, 1, 1, 1, 0x1p60};
    zigrid_instance i = prop(0);
    i.position = (struct zcol_vec3){0x1p60f, 0x1p60f, 0};
    CHECK(zigrid_init(&grid, &store) == ZCONTRACT_OK);
    CHECK(zigrid_load(&grid, cell.coord, &i, 1) == ZCONTRACT_OK);
    CHECK(page.bounds.min.x < i.position.x && page.bounds.max.x > i.position.x);
    zigrid_view view = {
        .origin = {-130, 0, 0}, .forward = {1, -1, 0}, .max_distance = 0x1p61f,
        .near_z = 1, .focal_pixels = 100, .lod_pixels = {8, 4, 2}, .min_pixels = 2
    };
    for (unsigned j = 0; j < 6; ++j)
        view.plane[j] = (zins_plane){0, 0, 1, 1};
    zins_output out = frame_output(&world);
    zigrid_stats stats;
    CHECK(zigrid_frame(&grid, &view, qualification_geometry, &out, &stats) == ZCONTRACT_OK);
    CHECK(stats.visible_count == 1);
    return true;
}

// A wide page can overflow a naive squared distance to its center.
static bool wide_page(zins_output *o, const zins_geometry *g)
{
    zins_bound b[] = {{{0,0,0,0}, 0, 10, 1, 0}, {{4e19f,0,0,0}, 0, 10, 1, 0}};
    uint64_t scratch[2];
    uint32_t order[2];
    zins_hull page;
    zins_pass v = {.mask=1, .bias=1, .far_distance=10};
    zins_stream s = {b, order, &page, g, 2, 2, 2, 1};
    CHECK(zigrid_visibility_pages(b, 2, 2, true, scratch, order, &page));
    CHECK(zins_classify(&s, &v, o));
    CHECK(o->visible == 1 && o->ids[0] == 0);
    s.fixed = 0;
    CHECK(zins_classify(&s, &v, o));
    CHECK(o->visible == 1 && o->ids[0] == 0);
    return true;
}

static bool visibility_pages(void)
{
    zins_bound b[] = {
        {{32,0,0,2}, 0, 100, 2, 0}, {{16,0,0,2}, 5, 36, 1, 0},
        {{0,0,0,1}, 0, 36, 1, 0}, {{0,0,0,3}, 0, 36, 1, 0},
        {{-10,0,0,1}, 0, 60, 1, 0}
    };
    uint64_t scratch[4];
    uint32_t order[4], expected[] = {2,3,1,0};
    zins_hull pages[2];
    CHECK(!zigrid_visibility_pages(b, 4, 0, false, scratch, order, pages));
    CHECK(zigrid_visibility_pages(b, 4, 3, false, scratch, order, pages));
    CHECK(!memcmp(order, expected, sizeof order));
    CHECK(pages[0].centers.radius >= 8 && pages[0].max_radius == 3);
    CHECK(pages[0].near_distance == 0 && pages[0].far_distance == 36);
    CHECK(pages[1].mask == 2 && b[0].sphere.x == 32);
    zins_sphere above = {.y=16};
    CHECK(zigrid_morton(above, false) == zigrid_morton(b[2].sphere, false));
    CHECK(zigrid_morton(above, true) == zigrid_morton(b[2].sphere, true)+2);

    zins_geometry g[] = {{12,0,0}, {9,12,-1}, {6,21,0}, {3,27,0}};
    zins_stream s = {b, order, pages, g, 5, 4, 3, 1};
    zins_pass v = {.mask=1, .bias=1, .lod={10,20,30}, .far_distance=50, .plane={{1,0,0,0}}};
    uint32_t ids[5], cursor[4], keys[4];
    struct zins_item items[5];
    zins_draw_indirect draw[4];
    zins_output o = {.capacity=5, .buckets=4, .ids=ids, .items=items, .cursor=cursor,
                     .draw_key=keys, .draw=draw};
    CHECK(zins_classify(&s, &v, &o));
    CHECK(o.clusters_skipped == 1 && o.tested == 4 && o.visible == 3);
    CHECK(ids[0] == 2 && ids[1] == 3 && ids[2] == 1);
    CHECK(draw[1].first_instance == 2 && draw[1].vertex_offset == -1);
    b[4].sphere.x = 30;
    CHECK(zins_classify(&s, &v, &o));
    CHECK(o.draws == 3 && keys[2] == 3 && ids[3] == 4 && o.submitted_triangles == 12);
    v.mask = 2;
    CHECK(zins_classify(&s, &v, &o));
    CHECK(o.visible == 1 && ids[0] == 0 && o.tested == 2);
    return wide_page(&o, g);
}

int main(void)
{
    if (!visibility_pages()) return 1;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    if (!qualify(100000, &digest) || !qualify(1000000, &digest) || !qualify(10000000, &digest))
        return 1;
    if (!migrate() || !bad_init() || !bad_edits() || !bad_load() || !bad_frames() ||
        !projection_precision())
        return 1;
    uint64_t value = zcontract_digest_finish(&digest);
    printf("%016" PRIx64 "\n", value);
    return value != UINT64_C(0x585f480ec9ee0cda);
}
