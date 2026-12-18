/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znb_internal.h"

static bool valid_config(const znb_config *c)
{
    return c && c->tiles_x > 0 && c->tiles_x <= ZNVM_GRID
        && c->tiles_y > 0 && c->tiles_y <= ZNVM_GRID
        && c->agent_radius_m >= 0 && c->agent_radius_m <= ZNB_WORLD_SIDE
        && c->agent_height_m > 0 && isfinite(c->agent_height_m)
        && c->max_slope_deg >= 0 && c->max_slope_deg < 90
        && c->max_climb_m >= 0 && isfinite(c->max_climb_m);
}

static size_t needed_edges(const znb_config *c)
{
    int tiles = c->tiles_x * c->tiles_y;
    int pairs = 2 * tiles - c->tiles_x - c->tiles_y;
    return (size_t)(tiles * ZNVM_POLYS * (ZNVM_POLYS - 1)
        + 2 * pairs * ZNVM_POLYS * ZNVM_POLYS);
}

static void init_cells(znb_cache *cache, size_t tiles)
{
    const zcell_config cells = {.cell_size = ZNVM_SIDE, .active_radius = ZNVM_SIDE,
        .load_radius = ZNVM_SIDE, .unload_radius = 2 * ZNVM_SIDE,
        .max_budget_bytes = ZNVM_TILES * sizeof(znvm_tile)};
    zcell_world_init(&cache->cells, &cells, cache->records, tiles);
    for (int y = 0; y < cache->config.tiles_y; ++y) {
        for (int x = 0; x < cache->config.tiles_x; ++x) {
            zcell_coord coord = {x, y, 0};
            zcell_admit(&cache->cells, coord, sizeof(znvm_tile));
            zcell_transition(&cache->cells, coord, ZCELL_RESIDENT);
            zcell_mark_dirty(&cache->cells, coord);
        }
    }
}

znb_status znb_init(znb_cache *cache, const znb_config *config, znvm_mesh *mesh,
                    struct znavgraph_graph *graph, struct znavgraph_node *nodes,
                    size_t node_capacity, struct znavgraph_edge *edges,
                    size_t edge_capacity, znb_obstacle_slot *obstacles,
                    size_t obstacle_capacity)
{
    if (!cache || !mesh || !graph || !nodes || !edges || !obstacles
        || !obstacle_capacity || obstacle_capacity > SIZE_MAX / sizeof *obstacles
        || !node_capacity || !edge_capacity || !valid_config(config))
        return ZNB_INVALID;
    size_t tiles = (size_t)(config->tiles_x * config->tiles_y);
    if (node_capacity < tiles * ZNVM_POLYS || edge_capacity < needed_edges(config))
        return ZNB_NO_SPACE;
    if (znavgraph_graph_init(graph, nodes, node_capacity, edges, edge_capacity, tiles)
        != ZNAVGRAPH_OK)
        return ZNB_INVALID;

    *cache = (znb_cache){
        .config = *config, .mesh = mesh, .graph = graph,
        .obstacles = obstacles, .obstacle_capacity = obstacle_capacity
    };
    memset(mesh, 0, sizeof *mesh);
    memset(obstacles, 0, obstacle_capacity * sizeof *obstacles);
    init_cells(cache, tiles);
    znb_graph_init(cache);
    return ZNB_OK;
}

/* Convert the first and last affected metre cells into tile coordinates. */
static void mark(znb_cache *cache, znb_box box, double margin, bool cylinder)
{
    double width = cache->config.tiles_x * ZNVM_SIDE;
    double height = cache->config.tiles_y * ZNVM_SIDE;
    double x0 = fmax(0, box.min.x - margin), x1 = fmin(width, box.max.x + margin);
    double y0 = fmax(0, box.min.y - margin), y1 = fmin(height, box.max.y + margin);
    if (x0 >= x1 || y0 >= y1)
        return;
    const zcell_config *cells = &cache->cells.config;
    zcell_coord first, last;
    if (zcell_coord_of(cells, (zcell_vec3){x0, y0, 0}, &first) != ZCELL_OK
        || zcell_coord_of(cells, (zcell_vec3){ceil(x1) - 1, ceil(y1) - 1, 0},
                          &last) != ZCELL_OK)
        return;
    for (int y = (int)first.y; y <= last.y; ++y)
        for (int x = (int)first.x; x <= last.x; ++x)
            if (!cylinder || znb_cylinder_hits(box, x * ZNVM_SIDE, y * ZNVM_SIDE,
                                               ZNVM_SIDE, margin))
                zcell_mark_dirty(&cache->cells, (zcell_coord){x, y, 0});
}

znb_status znb_mark_geometry(znb_cache *cache, const znb_box *bounds)
{
    if (!znb_live(cache) || !bounds || !znb_valid_box(*bounds))
        return ZNB_INVALID;
    double radius = cache->config.agent_radius_m;
    znb_box changed = *bounds;
    /* Grid-aligned vertical sheets belong to the cell on the positive side. */
    if (changed.min.x == changed.max.x)
        changed.max.x = floor(changed.max.x) + 1;
    if (changed.min.y == changed.max.y)
        changed.max.y = floor(changed.max.y) + 1;
    mark(cache, changed, ceil(radius), false);
    return ZNB_OK;
}

static bool active(const znb_obstacle *obstacle)
{
    return obstacle->kind != ZNB_DOOR || !obstacle->open;
}

static bool square(znb_box b)
{
    double x = b.max.x - b.min.x, y = b.max.y - b.min.y;
    return fabs(x - y) <= 1e-8 * fmax(x, y);
}

static bool valid_obstacle(const znb_obstacle *o)
{
    return o && (unsigned)o->kind <= ZNB_BUILDING && znb_valid_box(o->bounds)
        && o->bounds.min.x < o->bounds.max.x && o->bounds.min.y < o->bounds.max.y
        && o->bounds.min.z < o->bounds.max.z
        && (o->kind != ZNB_CYLINDER || square(o->bounds));
}

static bool same_point(znb_vec a, znb_vec b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

static bool same_obstacle(const znb_obstacle *a, const znb_obstacle *b)
{
    return a->kind == b->kind && active(a) == active(b)
        && same_point(a->bounds.min, b->bounds.min) && same_point(a->bounds.max, b->bounds.max);
}

static void mark_obstacle(znb_cache *cache, const znb_obstacle *o)
{
    if (active(o))
        mark(cache, o->bounds, cache->config.agent_radius_m, o->kind == ZNB_CYLINDER);
}

znb_status znb_set_obstacle(znb_cache *cache, size_t slot,
                            const znb_obstacle *obstacle)
{
    if (!znb_live(cache) || slot >= cache->obstacle_capacity || !valid_obstacle(obstacle))
        return ZNB_INVALID;
    znb_obstacle_slot *entry = &cache->obstacles[slot];
    if (entry->used && same_obstacle(&entry->obstacle, obstacle))
        return ZNB_OK;
    if (entry->used)
        mark_obstacle(cache, &entry->obstacle);
    mark_obstacle(cache, obstacle);
    *entry = (znb_obstacle_slot){.obstacle = *obstacle, .used = true};
    return ZNB_OK;
}

znb_status znb_set_door(znb_cache *cache, size_t slot, bool open)
{
    if (!znb_live(cache) || slot >= cache->obstacle_capacity)
        return ZNB_INVALID;
    znb_obstacle_slot *entry = &cache->obstacles[slot];
    if (!entry->used || entry->obstacle.kind != ZNB_DOOR)
        return ZNB_INVALID;
    if (entry->obstacle.open != open) {
        mark(cache, entry->obstacle.bounds, cache->config.agent_radius_m, false);
        entry->obstacle.open = open;
    }
    return ZNB_OK;
}

znb_status znb_remove_obstacle(znb_cache *cache, size_t slot)
{
    if (!znb_live(cache) || slot >= cache->obstacle_capacity || !cache->obstacles[slot].used)
        return ZNB_INVALID;
    mark_obstacle(cache, &cache->obstacles[slot].obstacle);
    cache->obstacles[slot] = (znb_obstacle_slot){0};
    return ZNB_OK;
}

bool znb_tile_dirty(const znb_cache *cache, int tx, int ty)
{
    if (!znb_live(cache) || !znb_inside(cache, tx, ty))
        return false;
    const zcell_record *record = zcell_find(&cache->cells, (zcell_coord){tx, ty, 0});
    return record && record->dirty;
}

static znb_status rebuild_tile(znb_cache *cache, const znb_geometry *geometry,
                               int tx, int ty, znb_workspace *work)
{
    znb_candidate *stage = &work->staged[0];
    znb_status status = znb_prepare(cache, geometry, tx, ty, work, stage);
    if (status == ZNB_OK)
        return znb_install(cache, stage);
    return status;
}

znb_status znb_bake_tile(znb_cache *cache, const znb_geometry *geometry,
                         int tx, int ty, znb_workspace *work)
{
    if (!znb_live(cache) || !work || !znb_inside(cache, tx, ty)
        || !znb_valid_geometry(geometry))
        return ZNB_INVALID;
    return rebuild_tile(cache, geometry, tx, ty, work);
}

znb_status znb_rebuild_dirty(znb_cache *cache, const znb_geometry *geometry,
                             size_t budget, znb_workspace *work, size_t *rebuilt)
{
    if (!rebuilt)
        return ZNB_INVALID;
    *rebuilt = 0;
    if (!znb_live(cache) || !work || !budget || !znb_valid_geometry(geometry))
        return ZNB_INVALID;
    znb_status first_failure = ZNB_OK;
    size_t capacity = cache->cells.capacity, start = cache->rebuild_cursor;
    for (size_t scanned = 0; scanned < capacity; ++scanned) {
        size_t slot = (start + scanned) % capacity;
        const zcell_record *record = &cache->records[slot];
        if (!record->dirty)
            continue;
        if (!budget)
            return first_failure;
        --budget;
        cache->rebuild_cursor = (slot + 1) % capacity;
        znb_status status = rebuild_tile(cache, geometry, (int)record->coord.x,
                                         (int)record->coord.y, work);
        if (status == ZNB_OK)
            ++*rebuilt;
        else if (first_failure == ZNB_OK)
            first_failure = status;
    }
    if (first_failure == ZNB_OK)
        cache->rebuild_cursor = 0;
    return first_failure;
}
