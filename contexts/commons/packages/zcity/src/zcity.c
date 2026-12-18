/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcity_internal.h"

#include <float.h>
#include <string.h>

uint32_t zcity_draw(uint64_t *state)
{
    uint64_t v = (*state += 0x9e3779b97f4a7c15ULL);
    v = (v ^ (v >> 30)) * 0xbf58476d1ce4e5b9ULL;
    v = (v ^ (v >> 27)) * 0x94d049bb133111ebULL;
    return (uint32_t)(v ^ (v >> 31));
}

static bool valid_config(const struct zcity_cfg *c)
{
    return c && c->grid_x >= 2 && c->grid_x <= 16 && c->grid_z >= 2 && c->grid_z <= 16
        && c->downtown_x < c->grid_x && c->downtown_z < c->grid_z
        && c->block_size_m >= 24 && c->block_size_m <= 10000
        && c->road_width_m >= 2 && c->road_width_m <= c->block_size_m / 2;
}

static uint32_t delta(uint32_t a, uint32_t b)
{
    return a > b ? a - b : b - a;
}

static enum zcity_zone zoning(const struct zcity_cfg *c, uint32_t x, uint32_t z,
                              uint64_t *seed)
{
    uint32_t d = delta(x, c->downtown_x) + delta(z, c->downtown_z);
    if (d == 0) return ZCITY_ZONE_COMMERCIAL;
    uint32_t r = zcity_draw(seed) % 10;
    if (d == 1 && r < 7) return ZCITY_ZONE_COMMERCIAL;
    if (r == 9) return ZCITY_ZONE_CIVIC;
    if (r < 2) return ZCITY_ZONE_PARK;
    if (d >= 3 && r < 5) return ZCITY_ZONE_INDUSTRIAL;
    return ZCITY_ZONE_RESIDENTIAL;
}

static bool develop(struct zcity_plan *p, uint32_t corner, uint32_t stride,
                    uint64_t *seed)
{
    uint32_t id = p->block_count - 1;
    const struct zcity_block *b = &p->blocks[id];
    uint32_t cols = b->parcel_count > 1 ? 2 : 1;
    uint32_t width = (b->max_x - b->min_x) / cols;
    uint32_t depth = (b->max_z - b->min_z) / (b->parcel_count / cols);
    for (uint32_t i = 0; i < b->parcel_count; ++i) {
        uint32_t x = b->min_x + (i % cols) * width;
        uint32_t z = b->min_z + (i / cols) * depth;
        uint32_t pad = 500 + zcity_draw(seed) % 501;
        uint32_t floors = (b->zone == ZCITY_ZONE_COMMERCIAL ? 6 : 2) + zcity_draw(seed) % 3;
        if (p->building_count == p->building_cap || p->room_cap - p->room_count < floors * 4)
            return false;
        uint32_t index = p->building_count++;
        p->buildings[index] = (struct zcity_building){
            id, x + pad, x + width - pad, z + pad, z + depth - pad,
            floors, floors * 3, b->zone, corner + i % cols + (i / cols) * stride
        };
        zcity_interiors(p, index);
    }
    return true;
}

static bool populate(const struct zcity_cfg *c, struct zcity_plan *p)
{
    uint64_t seed = c->seed;
    uint32_t pitch = (uint32_t)((double)c->block_size_m * 1000 + 0.5);
    uint32_t inset = (uint32_t)((double)c->road_width_m * 500 + 0.5);
    zcity_streets(c, p, pitch, &seed);
    for (uint32_t z = 0; z < c->grid_z; ++z) {
        for (uint32_t x = 0; x < c->grid_x; ++x) {
            enum zcity_zone zone = zoning(c, x, z, &seed);
            uint32_t parcels = zone == ZCITY_ZONE_COMMERCIAL ? 4 : 1 + zcity_draw(&seed) % 2;
            if (zone == ZCITY_ZONE_PARK) parcels = 0;
            p->blocks[p->block_count++] = (struct zcity_block){
                x * pitch + inset, (x + 1) * pitch - inset,
                z * pitch + inset, (z + 1) * pitch - inset, zone, parcels
            };
            if (parcels && !develop(p, z * (c->grid_x + 1) + x, c->grid_x + 1, &seed))
                return false;
        }
    }
    return true;
}

static bool fits(const struct zcity_cfg *c, const struct zcity_plan *p)
{
    return p->nodes && p->edges && p->blocks && p->buildings && p->rooms
        && p->node_cap >= (c->grid_x + 1) * (c->grid_z + 1)
        && p->edge_cap >= 2 * c->grid_x * c->grid_z + c->grid_x + c->grid_z
        && p->block_cap >= c->grid_x * c->grid_z;
}

bool zcity_generate(const struct zcity_cfg *c, struct zcity_plan *p)
{
    if (!p) return false;
    p->node_count = p->edge_count = p->block_count = p->building_count = p->room_count = 0;
    if (!valid_config(c) || !fits(c, p)) return false;
    struct zcity_plan next = *p;
    if (!populate(c, &next)) return false;
    *p = next;
    return true;
}

static bool valid_edge(const struct zcity_road_edge *e, uint32_t nodes)
{
    return e->from < nodes && e->to < nodes && e->length_mm && e->speed_m_s
        && e->lanes && e->bidirectional <= 1;
}

static bool roads_valid(const struct zcity_plan *p)
{
    if (!p || !p->nodes || !p->node_count || p->node_count > ZCITY_MAX_NODES
        || p->node_count > p->node_cap || p->edge_count > p->edge_cap
        || (p->edge_count && !p->edges)) return false;
    for (uint32_t i = 0; i < p->edge_count; ++i) {
        const struct zcity_road_edge *e = &p->edges[i];
        if (!valid_edge(e, p->node_count)) return false;
    }
    return true;
}

static uint32_t neighbor(const struct zcity_road_edge *e, uint32_t u)
{
    if (e->from == u) return e->to;
    if (e->bidirectional && e->to == u) return e->from;
    return UINT32_MAX;
}

bool zcity_validate_connectivity(const struct zcity_plan *p)
{
    if (!roads_valid(p) || p->building_count > p->building_cap
        || (p->building_count && !p->buildings)) return false;
    for (uint32_t i = 0; i < p->building_count; ++i)
        if (p->buildings[i].entrance_node >= p->node_count) return false;
    uint32_t queue[ZCITY_MAX_NODES] = {0}, tail = 1;
    bool seen[ZCITY_MAX_NODES] = {true};
    for (uint32_t head = 0; head < tail; ++head) {
        for (uint32_t i = 0; i < p->edge_count; ++i) {
            uint32_t v = neighbor(&p->edges[i], queue[head]);
            if (v != UINT32_MAX && !seen[v]) {
                seen[v] = true;
                queue[tail++] = v;
            }
        }
    }
    return tail == p->node_count;
}

static double fastest(const struct zcity_plan *p, uint32_t start, uint32_t goal,
                      uint32_t *prev)
{
    double dist[ZCITY_MAX_NODES];
    bool done[ZCITY_MAX_NODES] = {false};
    for (uint32_t i = 0; i < p->node_count; ++i) dist[i] = DBL_MAX;
    dist[start] = 0;
    for (;;) {
        double best = DBL_MAX;
        uint32_t u = UINT32_MAX;
        for (uint32_t i = 0; i < p->node_count; ++i) {
            if (!done[i] && dist[i] < best) {
                best = dist[i];
                u = i;
            }
        }
        if (u == UINT32_MAX || u == goal) return best;
        done[u] = true;
        for (uint32_t i = 0; i < p->edge_count; ++i) {
            const struct zcity_road_edge *e = &p->edges[i];
            uint32_t v = neighbor(e, u);
            if (v == UINT32_MAX) continue;
            double t = best + e->length_mm / (1000.0 * e->speed_m_s);
            if (t < dist[v]) {
                dist[v] = t;
                prev[v] = u;
            }
        }
    }
}

bool zcity_shortest_route(const struct zcity_plan *p, uint32_t start, uint32_t goal,
                          uint32_t *out, uint32_t cap, uint32_t *len, float *seconds)
{
    if (len) *len = 0;
    if (seconds) *seconds = 0;
    if (!len || !seconds || !out || !roads_valid(p)
        || start >= p->node_count || goal >= p->node_count) return false;
    uint32_t prev[ZCITY_MAX_NODES];
    double t = fastest(p, start, goal, prev);
    if (t == DBL_MAX) return false;
    uint32_t n = 1;
    for (uint32_t v = goal; v != start; v = prev[v]) ++n;
    if (n > cap) return false;
    *len = n;
    *seconds = (float)t;
    out[--n] = goal;
    while (n) {
        goal = prev[goal];
        out[--n] = goal;
    }
    return true;
}

/* Feed each field in little-endian order, independent of struct layout. */
static uint64_t words(uint64_t h, const uint32_t *values, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        for (unsigned shift = 0; shift < 32; shift += 8)
            h = (h ^ ((values[i] >> shift) & 255u)) * 1099511628211ULL;
    return h;
}

static bool readable(const struct zcity_plan *p)
{
    return roads_valid(p) && p->block_count <= p->block_cap
        && p->building_count <= p->building_cap && p->room_count <= p->room_cap
        && (!p->block_count || p->blocks) && (!p->building_count || p->buildings)
        && (!p->room_count || p->rooms);
}

uint64_t zcity_digest(const struct zcity_plan *p)
{
    if (!readable(p)) return 0;
    uint64_t h = words(14695981039346656037ULL, (uint32_t[]){
        p->node_count, p->edge_count, p->block_count, p->building_count, p->room_count}, 5);
    for (uint32_t i = 0; i < p->node_count; ++i)
        h = words(h, (uint32_t[]){p->nodes[i].x, p->nodes[i].z}, 2);
    for (uint32_t i = 0; i < p->edge_count; ++i) {
        const struct zcity_road_edge *e = &p->edges[i];
        h = words(h, (uint32_t[]){e->from, e->to, e->length_mm, e->speed_m_s,
                                  e->lanes, e->bidirectional}, 6);
    }
    for (uint32_t i = 0; i < p->block_count; ++i) {
        const struct zcity_block *b = &p->blocks[i];
        h = words(h, (uint32_t[]){b->min_x, b->max_x, b->min_z, b->max_z,
                                  b->zone, b->parcel_count}, 6);
    }
    for (uint32_t i = 0; i < p->building_count; ++i) {
        const struct zcity_building *b = &p->buildings[i];
        h = words(h, (uint32_t[]){b->block_id, b->min_x, b->max_x, b->min_z, b->max_z,
                                  b->floors, b->height_m, b->zone, b->entrance_node}, 9);
    }
    for (uint32_t i = 0; i < p->room_count; ++i) {
        const struct zcity_room *r = &p->rooms[i];
        h = words(h, (uint32_t[]){r->building_id, r->floor_index, r->min_x, r->max_x,
                                  r->min_z, r->max_z, r->room_kind, r->neighbor_mask}, 8);
    }
    return h;
}

static size_t decimal(char *out, uint64_t value)
{
    uint64_t place = 1;
    while (value / place >= 10) place *= 10;
    size_t n = 0;
    do {
        out[n++] = (char)('0' + value / place);
        value %= place;
        place /= 10;
    } while (place);
    return n;
}

bool zcity_summary_json(const struct zcity_plan *p, char *out, size_t cap)
{
    if (!out || !cap) return false;
    out[0] = 0;
    if (!readable(p)) return false;
    const char *keys[] = {"{\"nodes\":", ",\"edges\":", ",\"blocks\":", ",\"buildings\":",
                          ",\"rooms\":", ",\"digest\":\""};
    uint64_t values[] = {p->node_count, p->edge_count, p->block_count, p->building_count,
                         p->room_count, zcity_digest(p)};
    char buf[192]; /* Six keys, five ten-digit counts, twenty digest digits and suffix. */
    size_t n = 0;
    for (size_t i = 0; i < 6; ++i) {
        size_t k = strlen(keys[i]);
        memcpy(buf + n, keys[i], k);
        n += k;
        n += decimal(buf + n, values[i]);
    }
    memcpy(buf + n, "\"}", 3);
    if (cap < n + 3) return false;
    memcpy(out, buf, n + 3);
    return true;
}

static bool dimension(double mm)
{
    return mm >= 1 && mm <= 10000000 && (uint32_t)mm == mm;
}

static bool layout_valid(const struct zcity_layout_cfg *c, const struct zcity_layout *out)
{
    if (!c || !valid_config(&c->grid) || !fits(&c->grid, &out->plan)) return false;
    uint32_t x = c->grid.grid_x, z = c->grid.grid_z;
    return out->lots && out->lanes && out->lane_cap >= 2 * (2*x*z + x + z)
        && dimension(c->arterial_width_mm) && (uint32_t)c->arterial_width_mm % 4 == 0
        && dimension(c->sidewalk_mm) && dimension(c->setback_mm)
        && dimension(c->min_lot_w) && dimension(c->max_lot_w) && c->min_lot_w <= c->max_lot_w;
}

bool zcity_layout_generate(const struct zcity_layout_cfg *c, struct zcity_layout *out)
{
    if (!out) return false;
    struct zcity_plan *p = &out->plan;
    out->lane_count = out->lot_count = 0;
    p->node_count = p->edge_count = p->block_count = p->building_count = p->room_count = 0;
    if (!layout_valid(c, out)) return false;
    struct zcity_layout next = *out;
    if (!zcity_roads(c, &next)) return false;
    *out = next;
    return true;
}

uint64_t zcity_layout_digest(const struct zcity_layout *out)
{
    if (!out || !out->lanes || !out->lots || out->lane_count > out->lane_cap
        || out->lot_count > out->lot_cap || !readable(&out->plan)) return 0;
    uint64_t h = words(zcity_digest(&out->plan),
                       (uint32_t[]){out->lane_count, out->lot_count}, 2);
    for (uint32_t i = 0; i < out->lane_count; ++i) {
        const struct zcity_lane *l = &out->lanes[i];
        h = words(h, (uint32_t[]){l->from, l->to, l->width_mm, (uint32_t)l->x0,
            (uint32_t)l->z0, (uint32_t)l->x1, (uint32_t)l->z1, l->arterial}, 8);
    }
    for (uint32_t i = 0; i < out->lot_count; ++i) {
        const struct zcity_lot *l = &out->lots[i];
        h = words(h, (uint32_t[]){l->block_id, l->min_x, l->max_x, l->min_z, l->max_z,
            l->front, l->use, l->building_id, l->door_x, l->door_z, l->roof}, 11);
    }
    return h;
}
