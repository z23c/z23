/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcity/zcity.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

struct storage {
    struct zcity_road_node nodes[ZCITY_MAX_NODES];
    struct zcity_road_edge edges[ZCITY_MAX_EDGES];
    struct zcity_block blocks[ZCITY_MAX_BLOCKS];
    struct zcity_building buildings[ZCITY_MAX_BUILDINGS];
    struct zcity_room rooms[ZCITY_MAX_ROOMS];
};

static struct zcity_plan bind_storage(struct storage *s)
{
    return (struct zcity_plan){
        s->nodes, ZCITY_MAX_NODES, 0, s->edges, ZCITY_MAX_EDGES, 0,
        s->blocks, ZCITY_MAX_BLOCKS, 0, s->buildings, ZCITY_MAX_BUILDINGS, 0,
        s->rooms, ZCITY_MAX_ROOMS, 0
    };
}

static void floor_check(const struct zcity_room *r, const struct zcity_building *b,
                        uint32_t id, uint32_t f)
{
    assert(r[1].room_kind == ZCITY_ROOM_HALL);
    assert(r[2].room_kind == ZCITY_ROOM_STAIR);
    assert((r[0].room_kind == ZCITY_ROOM_LOBBY) == (f == 0));
    uint64_t area = 0;
    for (uint32_t i = 0; i < 4; ++i) {
        assert(r[i].building_id == id && r[i].floor_index == f);
        assert(r[i].min_x >= b->min_x && r[i].max_x <= b->max_x);
        assert(r[i].min_z >= b->min_z && r[i].max_z <= b->max_z);
        assert(r[i].min_x < r[i].max_x && r[i].min_z < r[i].max_z);
        assert(r[i].neighbor_mask == (i == 1 ? 13u : 2u));
        area += (uint64_t)(r[i].max_x - r[i].min_x) * (r[i].max_z - r[i].min_z);
        for (uint32_t j = 0; j < i; ++j)
            assert(r[i].max_x <= r[j].min_x || r[j].max_x <= r[i].min_x
                || r[i].max_z <= r[j].min_z || r[j].max_z <= r[i].min_z);
    }
    assert(area == (uint64_t)(b->max_x - b->min_x) * (b->max_z - b->min_z));
}

static void footprint(const struct zcity_plan *p, uint32_t i, uint32_t stride)
{
    const struct zcity_building *b = &p->buildings[i];
    assert(b->block_id < p->block_count);
    const struct zcity_block *k = &p->blocks[b->block_id];
    assert(b->zone == k->zone && b->zone != ZCITY_ZONE_PARK);
    assert(b->min_x > k->min_x && b->max_x < k->max_x);
    assert(b->min_z > k->min_z && b->max_z < k->max_z);
    assert(b->floors >= 2 && b->height_m == 3 * b->floors);
    uint32_t offset = b->entrance_node - (b->block_id + b->block_id / (stride - 1));
    assert(offset % stride <= 1 && offset / stride <= 1);
    for (uint32_t j = 0; j < i; ++j) {
        const struct zcity_building *a = &p->buildings[j];
        assert(a->max_x <= b->min_x || b->max_x <= a->min_x
            || a->max_z <= b->min_z || b->max_z <= a->min_z);
    }
}

static void geometry(const struct zcity_plan *p, const struct zcity_cfg *c)
{
    uint32_t pitch = (uint32_t)(c->block_size_m * 1000);
    uint32_t half = (uint32_t)(c->road_width_m * 500);
    uint32_t counts[ZCITY_MAX_BLOCKS] = {0}, n = 0;
    assert(zcity_validate_connectivity(p));
    assert(p->block_count == c->grid_x * c->grid_z);
    assert(p->blocks[c->downtown_z * c->grid_x + c->downtown_x].zone == ZCITY_ZONE_COMMERCIAL);
    for (uint32_t i = 0; i < p->building_count; ++i) {
        footprint(p, i, c->grid_x + 1);
        ++counts[p->buildings[i].block_id];
        for (uint32_t f = 0; f < p->buildings[i].floors; ++f) {
            assert(n + 4 <= p->room_count);
            floor_check(p->rooms + n, &p->buildings[i], i, f);
            n += 4;
        }
    }
    assert(n == p->room_count);
    for (uint32_t i = 0; i < p->block_count; ++i) {
        const struct zcity_block *k = &p->blocks[i];
        uint32_t x = (i % c->grid_x) * pitch, z = (i / c->grid_x) * pitch;
        assert(k->min_x == x + half && k->max_x == x + pitch - half);
        assert(k->min_z == z + half && k->max_z == z + pitch - half);
        assert(k->parcel_count == counts[i]);
    }
}

static void routes(const struct zcity_plan *p)
{
    uint32_t path[ZCITY_MAX_NODES], n;
    float total;
    assert(zcity_shortest_route(p, 0, p->node_count - 1, path, ZCITY_MAX_NODES, &n, &total));
    assert(path[0] == 0 && path[n-1] == p->node_count - 1);
    double sum = 0;
    for (uint32_t i = 1; i < n; ++i) {
        double before = sum;
        for (uint32_t j = 0; j < p->edge_count; ++j) {
            const struct zcity_road_edge *e = &p->edges[j];
            if ((e->from == path[i-1] && e->to == path[i])
                || (e->bidirectional && e->from == path[i] && e->to == path[i-1]))
                sum += e->length_mm / (1000.0 * e->speed_m_s);
        }
        assert(sum > before);
        float prefix;
        uint32_t tmp[ZCITY_MAX_NODES], len;
        assert(zcity_shortest_route(p, 0, path[i], tmp, ZCITY_MAX_NODES, &len, &prefix));
        assert(prefix == (float)sum);
    }
    assert(total == (float)sum);
}

static void directed(void)
{
    struct zcity_road_node nodes[3] = {{0}};
    struct zcity_road_edge edges[] = {
        {0, 2, 20000, 5, 1, 0}, {0, 1, 15000, 15, 1, 0}, {1, 2, 15000, 15, 1, 0}
    };
    struct zcity_plan p = {.nodes=nodes, .node_count=3, .node_cap=3,
                           .edges=edges, .edge_count=3, .edge_cap=3};
    uint32_t path[3], n;
    float t;
    assert(zcity_validate_connectivity(&p));
    assert(zcity_shortest_route(&p, 0, 2, path, 3, &n, &t));
    assert(n == 3 && path[1] == 1 && t == 2);
    assert(!zcity_shortest_route(&p, 0, 2, path, 2, &n, &t));
    assert(n == 0 && t == 0);
    assert(!zcity_shortest_route(&p, 2, 0, path, 3, &n, &t));
    assert(zcity_shortest_route(&p, 1, 1, path, 1, &n, &t));
    assert(n == 1 && t == 0 && path[0] == 1);
    p.edge_count = 1;
    assert(!zcity_validate_connectivity(&p));
    edges[0].to = 3;
    assert(!zcity_validate_connectivity(&p));
    assert(!zcity_shortest_route(&p, 0, 2, path, 3, &n, &t));
}

static void reject(struct zcity_cfg c, struct zcity_plan p)
{
    assert(!zcity_generate(&c, &p));
    assert(!p.node_count && !p.edge_count && !p.block_count);
    assert(!p.building_count && !p.room_count);
}

static void failures(struct zcity_cfg c, struct zcity_plan p)
{
    struct zcity_plan q = p;
    q.node_cap = p.node_count - 1;
    reject(c, q);
    q = p;
    q.edge_cap = p.edge_count - 1;
    reject(c, q);
    q = p;
    q.block_cap = p.block_count - 1;
    reject(c, q);
    q = p;
    q.building_cap = p.building_count - 1;
    reject(c, q);
    q = p;
    q.room_cap = p.room_count - 1;
    reject(c, q);
    p.buildings[0].entrance_node = p.node_count;
    assert(!zcity_validate_connectivity(&p));
    c.grid_x = 1;
    reject(c, p);
    c.grid_x = 17;
    reject(c, p);
    c.grid_x = 4;
    c.downtown_x = 4;
    reject(c, p);
    c.downtown_x = 0;
    c.road_width_m = INFINITY;
    reject(c, p);
    c.road_width_m = 10;
    c.block_size_m = NAN;
    reject(c, p);
}

int main(void)
{
    static struct storage a, b;
    struct zcity_plan p = bind_storage(&a), q = bind_storage(&b);
    struct zcity_cfg c = {197, 4, 4, 80, 12, 2, 2};
    assert(zcity_generate(&c, &p));
    assert(zcity_generate(&c, &q));
    /* Compare record bytes only on padding-less layouts. The canonical
     * field digest below applies on every ABI. */
    if (sizeof(enum zcity_zone) == sizeof(uint32_t)
        && sizeof(enum zcity_room_kind) == sizeof(uint32_t)
        && sizeof a == sizeof(uint32_t) * (2 * ZCITY_MAX_NODES + 6 * ZCITY_MAX_EDGES
            + 6 * ZCITY_MAX_BLOCKS + 9 * ZCITY_MAX_BUILDINGS + 8 * ZCITY_MAX_ROOMS))
        assert(memcmp(&a, &b, sizeof a) == 0);
    uint64_t digest = zcity_digest(&p);
    assert(digest == 968441086878074268ULL && digest == zcity_digest(&q));
    char json[192];
    assert(zcity_summary_json(&p, json, sizeof json));
    puts(json);
    assert(!zcity_summary_json(&p, json, strlen(json)));
    assert(!json[0]);
    geometry(&p, &c);
    routes(&p);
    failures(c, p);
    ++c.seed;
    assert(zcity_generate(&c, &q));
    assert(digest != zcity_digest(&q));
    assert(a.buildings[0].min_x != b.buildings[0].min_x);
    directed();
    for (uint32_t i = 2; i <= 16; ++i) {
        c = (struct zcity_cfg){i, i, i == 16 ? 16 : 18-i, 24, 12, i-1, 0};
        assert(zcity_generate(&c, &p));
        geometry(&p, &c);
    }
    routes(&p);
    return 0;
}
