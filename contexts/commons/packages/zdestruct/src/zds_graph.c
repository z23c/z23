/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static bool overloaded(const struct zds_structure *s, const struct zds_bond *b,
                       v3 position, v3 impulse, double radius)
{
    if (b->broken)
        return false;
    v3 center = b->centroid, normal = b->normal;
    uint16_t id = s->cells[b->a].island_id;
    if (id) {
        const struct zds_island *body = &s->islands[id - 1];
        center = add(body->position, rotate(body->orientation, sub(center, body->centroid)));
        normal = rotate(body->orientation, normal);
    }
    double distance = norm(sub(center, position));
    if (distance > radius)
        return false;
    /* Soften the inverse-distance kernel at the center. Resolve the
     * attenuated impulse into normal and shear demand at the face. */
    double peak = fmax(fabs(impulse.x), fmax(fabs(impulse.y), fabs(impulse.z)));
    if (peak == 0.0)
        return false;
    v3 load = unit(unit(impulse, peak), 1.0 + distance / radius);
    double normal_load = dot(load, normal);
    double shear_load = norm(sub(load, scale(normal, normal_load)));
    return fabs(normal_load) + shear_load > b->strength / peak;
}

static uint64_t bit(size_t cell)
{
    return UINT64_C(1) << cell;
}

static uint64_t component(const uint64_t links[ZDS_MAX_CELLS], size_t count, uint64_t roots)
{
    uint16_t queue[ZDS_MAX_CELLS];
    size_t head = 0, tail = 0;
    uint64_t seen = roots;
    for (uint16_t i = 0; i < count; ++i)
        if (roots & bit(i))
            queue[tail++] = i;
    while (head < tail) {
        uint64_t next = links[queue[head++]] & ~seen;
        for (uint16_t i = 0; i < count && next; ++i) {
            if (next & bit(i)) {
                seen |= bit(i);
                next ^= bit(i);
                queue[tail++] = i;
            }
        }
    }
    return seen;
}

struct components {
    uint16_t parent[ZDS_MAX_CELLS];
    uint16_t fragment_count[ZDS_MAX_CELLS + 1];
    double mass[ZDS_MAX_CELLS];
};

static void assign(struct zds_structure *s, struct components *parts, uint64_t members,
                   uint16_t id, uint16_t parent)
{
    for (size_t i = 0; i < s->cell_count; ++i) {
        if (members & bit(i)) {
            s->cells[i].island_id = id;
            parts->mass[id - 1] += s->cells[i].mass;
        }
    }
    ++parts->fragment_count[parent];
    parts->parent[id - 1] = parent;
}

static void classify(struct zds_structure *s, struct components *parts)
{
    uint64_t links[ZDS_MAX_CELLS] = {0}, anchors = 0;
    for (size_t i = 0; i < s->bond_count; ++i) {
        const struct zds_bond *b = &s->bonds[i];
        if (!b->broken) {
            links[b->a] |= bit(b->b);
            links[b->b] |= bit(b->a);
        }
    }
    for (size_t i = 0; i < s->cell_count; ++i)
        if (s->cells[i].anchored)
            anchors |= bit(i);
    uint64_t seen = component(links, s->cell_count, anchors);
    for (size_t i = 0; i < s->cell_count; ++i) {
        if (seen & bit(i))
            continue;
        uint64_t members = component(links, s->cell_count, bit(i));
        uint16_t parent = s->cells[i].island_id;
        uint16_t id = parent && !parts->fragment_count[parent] ? parent : ++s->island_count;
        assign(s, parts, members, id, parent);
        seen |= members;
    }
}

static bool promote_fragments(struct zds_structure *s, const struct zds_structure *old,
                              const struct components *parts, v3 point, v3 impulse)
{
    double total = 0.0;
    for (size_t i = 0; i < s->island_count; ++i)
        if (parts->fragment_count[parts->parent[i]] > (parts->parent[i] != 0))
            total += parts->mass[i];
    if (!isfinite(total))
        return false;
    for (uint16_t i = 0; i < s->island_count; ++i) {
        uint16_t parent = parts->parent[i];
        if (parent && parts->fragment_count[parent] == 1)
            continue;
        const struct zds_island *body = parent ? &old->islands[parent - 1] : NULL;
        if (!zds_promote(s, i + 1, body, point, scale(impulse, parts->mass[i] / total)))
            return false;
    }
    return true;
}

enum zcontract_err zds_apply_impact(struct zds_structure *structure,
    const double impact_pos[3], const double impact_impulse[3], double radius_m,
    size_t *out_broken_bonds, size_t *out_new_islands)
{
    const struct zds_range ranges[] = {
        {structure, sizeof *structure}, {impact_pos, 3 * sizeof(double)},
        {impact_impulse, 3 * sizeof(double)}, {out_broken_bonds, sizeof *out_broken_bonds},
        {out_new_islands, sizeof *out_new_islands}
    };
    if (!zds_disjoint(ranges, sizeof ranges / sizeof ranges[0]) ||
        !zds_counts_valid(structure) || !zcontract_si_finite_mass(radius_m))
        return ZCONTRACT_INVALID_ARG;
    v3 position = vec(impact_pos), impulse = vec(impact_impulse);
    if (!finite_vec(position) || !finite_vec(impulse))
        return ZCONTRACT_INVALID_ARG;
    struct zds_structure candidate = *structure;
    size_t broken = 0;
    for (size_t i = 0; i < candidate.bond_count; ++i) {
        if (overloaded(structure, &candidate.bonds[i], position, impulse, radius_m)) {
            candidate.bonds[i].broken = true;
            ++broken;
        }
    }
    size_t added = 0;
    if (broken) {
        struct components parts = {0};
        classify(&candidate, &parts);
        if (!promote_fragments(&candidate, structure, &parts, position, impulse))
            return ZCONTRACT_OUT_OF_RANGE;
        added = candidate.island_count - structure->island_count;
        *structure = candidate;
    }
    *out_broken_bonds = broken;
    *out_new_islands = added;
    return ZCONTRACT_OK;
}
