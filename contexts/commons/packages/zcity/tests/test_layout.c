/* SPDX-License-Identifier: Apache-2.0 */
#include "zcity/zcity.h"
#include <assert.h>
#include <math.h>

static struct zcity_road_node nodes[289];
static struct zcity_road_edge edges[544];
static struct zcity_block blocks[256];
static struct zcity_building buildings[4096];
static struct zcity_room rooms[100000];
static struct zcity_lane lanes[1088];
static struct zcity_lot lots[4096];
static struct zcity_layout city = {
    {nodes, 289, 0, edges, 544, 0, blocks, 256, 0,
     buildings, 4096, 0, rooms, 100000, 0}, lanes, 1088, 0, lots, 4096, 0};
static const struct zcity_layout_cfg example = {{197, 4, 4, 80, 12, 2, 2},
                                                 16000, 2000, 12000, 22000, 1500};

static void traffic(const struct zcity_layout_cfg *c)
{
    assert(zcity_validate_connectivity(&city.plan));
    assert(city.lane_count == 2 * city.plan.edge_count);
    uint32_t degree[289] = {0};
    for (uint32_t i = 0; i < city.lane_count; ++i) {
        const struct zcity_lane l = lanes[i], back = lanes[i ^ 1];
        const struct zcity_road_edge e = edges[i / 2];
        assert(e.bidirectional && e.from != e.to);
        assert(l.from == (i % 2 ? e.to : e.from));
        assert(l.to == back.from);
        ++degree[l.from];
        int64_t x = nodes[l.from].x, z = nodes[l.from].z;
        int64_t dx = l.x1 - l.x0, dz = l.z1 - l.z0;
        assert(x + dx == nodes[l.to].x && z + dz == nodes[l.to].z);
        assert(dx * (l.z0 - z) - dz * (l.x0 - x) == (int64_t)e.length_mm * l.width_mm / 2);
        assert(l.width_mm == (l.arterial ? c->arterial_width_mm / 2 : 6000));
    }
    for (uint32_t i = 0; i < city.plan.node_count; ++i) {
        uint32_t x = i % (c->grid.grid_x + 1), z = i / (c->grid.grid_x + 1);
        uint32_t expected = 2 + (x && x < c->grid.grid_x) + (z && z < c->grid.grid_z);
        assert(degree[i] == expected);
    }
}

static void partition(const struct zcity_layout_cfg *c)
{
    uint32_t start = 0;
    for (uint32_t id = 0; id < city.plan.block_count; ++id) {
        struct zcity_block b = blocks[id];
        uint64_t area = 0;
        uint32_t end = start + b.parcel_count;
        assert(end <= city.lot_count);
        for (uint32_t i = start; i < end; ++i) {
            struct zcity_lot a = lots[i];
            assert(a.block_id == id);
            assert(a.min_x >= b.min_x && a.max_x <= b.max_x);
            assert(a.min_z >= b.min_z && a.max_z <= b.max_z);
            assert(a.front == ZCITY_NORTH ? a.min_z == b.min_z : a.max_z == b.max_z);
            uint32_t w = a.max_x - a.min_x;
            assert(w >= c->min_lot_w && w <= c->max_lot_w);
            area += (uint64_t)w * (a.max_z - a.min_z);
            for (uint32_t j = start; j < i; ++j) {
                struct zcity_lot other = lots[j];
                assert(a.max_x <= other.min_x || a.min_x >= other.max_x ||
                       a.max_z <= other.min_z || a.min_z >= other.max_z);
            }
        }
        assert(area == (uint64_t)(b.max_x - b.min_x) * (b.max_z - b.min_z));
        start = end;
    }
    assert(start == city.lot_count);
}

static void footprint(struct zcity_lot l, double s, uint32_t *room)
{
    struct zcity_building b = buildings[l.building_id];
    assert(b.block_id == l.block_id);
    assert(b.min_x == l.min_x + s && b.max_x == l.max_x - s);
    assert(b.min_z == l.min_z + s && b.max_z == l.max_z - s);
    assert(l.door_x > b.min_x && l.door_x < b.max_x);
    assert(l.door_z == (l.front == ZCITY_NORTH ? b.min_z : b.max_z));
    assert(*room + 4 * b.floors <= city.plan.room_count);
    struct zcity_room lobby = rooms[*room];
    assert(lobby.room_kind == ZCITY_ROOM_LOBBY);
    assert(l.door_z == (l.front == ZCITY_NORTH ? lobby.min_z : lobby.max_z));
    for (uint32_t i = 0; i < 4 * b.floors; ++i) {
        struct zcity_room r = rooms[(*room)++];
        assert(r.building_id == l.building_id && r.floor_index == i / 4);
        assert(r.min_x >= b.min_x && r.max_x <= b.max_x);
        assert(r.min_z >= b.min_z && r.max_z <= b.max_z);
        assert(r.max_x > r.min_x && r.max_z > r.min_z);
    }
}

static void skyline(const struct zcity_layout_cfg *c)
{
    uint32_t count[5] = {0}, height[5] = {0}, roofs = 0, room = 0, n = 0;
    for (uint32_t i = 0; i < city.lot_count; ++i) {
        struct zcity_lot l = lots[i];
        ++count[l.use];
        if (l.use == ZCITY_PARK_PLAZA) {
            assert(l.building_id == UINT32_MAX);
            continue;
        }
        assert(l.building_id == n++);
        footprint(l, c->setback_mm, &room);
        roofs |= 1u << l.roof;
        height[l.use] += buildings[l.building_id].height_m;
    }
    assert(room == city.plan.room_count && n == city.plan.building_count);
    for (unsigned i = 0; i < 5; ++i) assert(count[i]);
    assert(roofs == 15);
    unsigned t = ZCITY_DOWNTOWN_TOWER, h = ZCITY_RESIDENTIAL_HOUSE;
    assert(height[t] * count[h] > height[h] * count[t]);
}

static void reject(struct zcity_layout_cfg c, struct zcity_layout out)
{
    assert(!zcity_layout_generate(&c, &out));
    assert(!out.lot_count && !out.lane_count);
    assert(!out.plan.block_count && !out.plan.room_count && !out.plan.building_count);
    assert(!out.plan.edge_count && !out.plan.node_count);
    assert(!zcity_layout_digest(&out));
}

static void failures(void)
{
    struct zcity_layout_cfg c = example;
    double *dims[] = {&c.arterial_width_mm, &c.sidewalk_mm, &c.setback_mm,
                      &c.min_lot_w, &c.max_lot_w};
    const double bad[] = {0, -1, NAN, INFINITY, 1.5, 1e100};
    for (unsigned i = 0; i < 5; ++i)
        for (unsigned j = 0; j < 6; ++j) {
            c = example;
            *dims[i] = bad[j];
            reject(c, city);
        }
    c = example;
    c.min_lot_w = 21000;
    reject(c, city);
    c = example;
    c.setback_mm = 11000;
    reject(c, city);
    c = example;
    c.sidewalk_mm = 40000;
    reject(c, city);
    struct zcity_layout out;
    uint32_t *caps[] = {&out.lane_cap, &out.lot_cap, &out.plan.room_cap, &out.plan.building_cap};
    uint32_t counts[] = {city.lane_count, city.lot_count, city.plan.room_count,
                         city.plan.building_count};
    for (unsigned i = 0; i < 4; ++i) {
        out = city;
        *caps[i] = counts[i] - 1;
        reject(example, out);
    }
}

int main(void)
{
    assert(zcity_layout_generate(&example, &city));
    uint64_t digest = zcity_layout_digest(&city);
    assert(digest == 11504154410541587668ULL);
    traffic(&example);
    partition(&example);
    ++lots[0].door_x;
    assert(zcity_layout_digest(&city) != digest);
    assert(zcity_layout_generate(&example, &city));
    assert(zcity_layout_digest(&city) == digest);
    failures();
    struct zcity_layout_cfg c = example;
    c.grid.grid_x = 16;
    c.grid.grid_z = 13;
    c.grid.block_size_m = 80.003f;
    c.max_lot_w = 10100;
    c.min_lot_w = 8000;
    for (unsigned seed = 0; seed < 12; ++seed) {
        c.grid.seed = seed;
        assert(zcity_layout_generate(&c, &city));
        traffic(&c);
        partition(&c);
        skyline(&c);
    }
    return 0;
}
