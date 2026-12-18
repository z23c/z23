/* SPDX-License-Identifier: Apache-2.0 */
#include "zcity_internal.h"

static void road(struct zcity_plan *p, uint32_t a, uint32_t b, uint32_t pitch,
                 uint64_t *seed)
{
    uint32_t lanes = 1 + zcity_draw(seed) % 3;
    p->edges[p->edge_count++] = (struct zcity_road_edge){a, b, pitch, 5 + 5 * lanes, lanes, 1};
}

void zcity_streets(const struct zcity_cfg *c, struct zcity_plan *p, uint32_t pitch,
                    uint64_t *seed)
{
    uint32_t stride = c->grid_x + 1;
    for (uint32_t z = 0; z <= c->grid_z; ++z) {
        for (uint32_t x = 0; x <= c->grid_x; ++x) {
            uint32_t id = p->node_count++;
            p->nodes[id] = (struct zcity_road_node){x * pitch, z * pitch};
            if (x) road(p, id - 1, id, pitch, seed);
            if (z) road(p, id - stride, id, pitch, seed);
        }
    }
}

static uint32_t width(const struct zcity_layout_cfg *c, uint32_t street)
{
    return street % 2 ? (uint32_t)((double)c->grid.road_width_m * 250 + 0.5) * 4
                      : (uint32_t)c->arterial_width_mm;
}

static void lanes(const struct zcity_layout_cfg *c, struct zcity_layout *out,
                  struct zcity_road_edge *e)
{
    const struct zcity_road_node a = out->plan.nodes[e->from], b = out->plan.nodes[e->to];
    bool east = a.z == b.z;
    uint32_t stride = c->grid.grid_x + 1;
    uint32_t street = east ? e->from / stride : e->from % stride;
    bool arterial = street % 2 == 0;
    uint32_t w = width(c, street);
    e->speed_m_s = arterial ? 15 : 8;
    e->lanes = 2;
    int32_t dx = east ? 0 : -(int32_t)(w / 4), dz = east ? (int32_t)(w / 4) : 0;
    int32_t x = (int32_t)a.x, z = (int32_t)a.z, X = (int32_t)b.x, Z = (int32_t)b.z;
    out->lanes[out->lane_count++] = (struct zcity_lane){
        e->from, e->to, w / 2, x+dx, z+dz, X+dx, Z+dz, arterial};
    out->lanes[out->lane_count++] = (struct zcity_lane){
        e->to, e->from, w / 2, X-dx, Z-dz, x-dx, z-dz, arterial};
}

bool zcity_roads(const struct zcity_layout_cfg *c, struct zcity_layout *out)
{
    struct zcity_plan *p = &out->plan;
    uint32_t pitch = (uint32_t)((double)c->grid.block_size_m * 1000 + 0.5);
    uint32_t walk = (uint32_t)c->sidewalk_mm;
    if (width(c, 0) < width(c, 1) || width(c, 0) / 2 + width(c, 1) / 2 + 2 * walk >= pitch)
        return false;
    uint64_t seed = c->grid.seed;
    zcity_streets(&c->grid, p, pitch, &seed);
    for (uint32_t i = 0; i < p->edge_count; ++i) lanes(c, out, &p->edges[i]);
    for (uint32_t z = 0; z < c->grid.grid_z; ++z) {
        for (uint32_t x = 0; x < c->grid.grid_x; ++x) {
            uint32_t id = p->block_count++;
            p->blocks[id] = (struct zcity_block){
                x * pitch + width(c, x) / 2 + walk,
                (x+1) * pitch - width(c, x+1) / 2 - walk,
                z * pitch + width(c, z) / 2 + walk,
                (z+1) * pitch - width(c, z+1) / 2 - walk, 0, 0};
            if (!zcity_subdivide(c, out, id)) return false;
        }
    }
    return true;
}
