/* SPDX-License-Identifier: Apache-2.0 */
#include "zcity_internal.h"

void zcity_interiors(struct zcity_plan *p, uint32_t id)
{
    const struct zcity_building *b = &p->buildings[id];
    uint32_t x = b->min_x, X = b->max_x, mid = (x + X) / 2;
    uint32_t z = b->min_z, Z = b->max_z, third = (Z - z) / 3;
    enum zcity_room_kind use = b->zone == ZCITY_ZONE_RESIDENTIAL
        ? ZCITY_ROOM_UNIT : ZCITY_ROOM_OFFICE;
    for (uint32_t f = 0; f < b->floors; ++f) {
        struct zcity_room *r = p->rooms + p->room_count;
        r[0] = (struct zcity_room){id, f, x, X, z, z+third, f ? use : ZCITY_ROOM_LOBBY, 2};
        r[1] = (struct zcity_room){id, f, x, X, z+third, Z-third, ZCITY_ROOM_HALL, 13};
        r[2] = (struct zcity_room){id, f, x, mid, Z-third, Z, ZCITY_ROOM_STAIR, 2};
        r[3] = (struct zcity_room){id, f, mid, X, Z-third, Z, use, 2};
        p->room_count += 4;
    }
}

static enum zcity_use district(const struct zcity_cfg *g, uint32_t id, uint32_t roll)
{
    int x = (int)(id % g->grid_x) - (int)g->downtown_x;
    int z = (int)(id / g->grid_x) - (int)g->downtown_z;
    int d2 = x*x + z*z;
    if (!d2) return ZCITY_DOWNTOWN_TOWER;
    if (d2 <= 2) return ZCITY_MIDRISE_MIXED;
    if (roll % 8 == 0) return ZCITY_PARK_PLAZA;
    if (roll % 8 == 1) return ZCITY_INDUSTRIAL_HANGAR;
    return ZCITY_RESIDENTIAL_HOUSE;
}

static void face_south(struct zcity_plan *p, uint32_t first, const struct zcity_building *b)
{
    uint32_t sum = b->min_z + b->max_z;
    for (uint32_t i = first; i < p->room_count; ++i) {
        struct zcity_room *r = &p->rooms[i];
        uint32_t min = sum - r->max_z;
        r->max_z = sum - r->min_z;
        r->min_z = min;
    }
}

bool zcity_mass(const struct zcity_layout_cfg *c, struct zcity_layout *out,
                struct zcity_lot *l)
{
    static const enum zcity_zone zones[] = {
        ZCITY_ZONE_COMMERCIAL, ZCITY_ZONE_COMMERCIAL, ZCITY_ZONE_RESIDENTIAL,
        ZCITY_ZONE_PARK, ZCITY_ZONE_INDUSTRIAL};
    static const uint32_t base[] = {12, 5, 1, 0, 1};
    static const enum zcity_roof roofs[] = {
        ZCITY_STEPPED_TOWER, ZCITY_FLAT, ZCITY_GABLE, ZCITY_FLAT, ZCITY_FLAT};
    struct zcity_plan *p = &out->plan;
    uint32_t id = l->block_id, cols = c->grid.grid_x;
    uint64_t seed = c->grid.seed + id;
    l->use = district(&c->grid, id, zcity_draw(&seed));
    struct zcity_block *block = &p->blocks[id];
    block->zone = zones[l->use];
    l->building_id = UINT32_MAX;
    if (l->use == ZCITY_PARK_PLAZA) return true;
    seed ^= ((uint64_t)l->min_x << 32) | l->min_z;
    uint32_t floors = base[l->use] + zcity_draw(&seed) % 3;
    if (p->building_count == p->building_cap || p->room_cap - p->room_count < 4 * floors)
        return false;

    uint32_t s = (uint32_t)c->setback_mm;
    bool south = l->front == ZCITY_SOUTH;
    uint32_t corner = (id / cols + south) * (cols + 1) + id % cols;
    l->door_x = (l->min_x + l->max_x) / 2;
    if (l->door_x > (block->min_x + block->max_x) / 2) ++corner;
    l->building_id = p->building_count++;
    struct zcity_building *b = &p->buildings[l->building_id];
    *b = (struct zcity_building){id, l->min_x+s, l->max_x-s, l->min_z+s, l->max_z-s,
                                 floors, floors * 3, block->zone, corner};
    l->door_z = south ? b->max_z : b->min_z;
    l->roof = roofs[l->use];
    if (l->use == ZCITY_RESIDENTIAL_HOUSE && zcity_draw(&seed) % 2) l->roof = ZCITY_HIP;
    uint32_t first = p->room_count;
    zcity_interiors(p, l->building_id);
    if (south) face_south(p, first, b);
    return true;
}
