/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <float.h>
#include <string.h>

static bool equal(v3 a, v3 b)
{
    return a.x == b.x && a.y == b.y && a.z == b.z;
}

static bool positive(v3 dimensions)
{
    return finite_vec(dimensions) && dimensions.x > 0.0 &&
           dimensions.y > 0.0 && dimensions.z > 0.0;
}

static bool valid_seeds(const double seeds[][3], size_t count, v3 lo, v3 hi)
{
    for (size_t i = 0; i < count; ++i) {
        v3 point = vec(seeds[i]);
        if (!finite_vec(point) || !equal(lower(point, hi), point) ||
            !equal(upper(point, lo), point))
            return false;
        for (size_t j = 0; j < i; ++j)
            if (equal(point, vec(seeds[j])))
                return false;
    }
    return true;
}

static void init_box(struct zds_mesh *m, v3 hi)
{
    static const uint16_t indices[] = {
        0, 4, 6, 2, 1, 3, 7, 5, 0, 1, 5, 4,
        2, 6, 7, 3, 0, 2, 3, 1, 4, 5, 7, 6
    };
    for (unsigned i = 0; i < 8; ++i)
        m->vertices[i] = (v3){i & 1u ? hi.x : 0.0, i & 2u ? hi.y : 0.0,
                              i & 4u ? hi.z : 0.0};
    for (uint16_t i = 0; i < 6; ++i)
        m->faces[i] = (struct zds_face){4 * i, 4, -1};
    memcpy(m->indices, indices, sizeof indices);
    m->vertex_count = 8;
    m->face_count = 6;
    m->index_count = 24;
}

static v3 bisector_normal(v3 a, v3 b)
{
    v3 delta = sub(b, a);
    double longest = fmax(fabs(delta.x), fmax(fabs(delta.y), fabs(delta.z)));
    delta = unit(delta, longest);
    return unit(delta, norm(delta));
}

static bool cut_cell(struct zds_mesh *mesh, const double seeds[][3], size_t count,
                     size_t a, v3 origin, double length)
{
    v3 seed = vec(seeds[a]);
    v3 local = unit(sub(seed, origin), length);
    for (uint16_t b = 0; b < count; ++b) {
        if (b == a)
            continue;
        v3 other = vec(seeds[b]);
        v3 mid = scale(add(local, unit(sub(other, origin), length)), 0.5);
        if (!zds_clip(mesh, mid, bisector_normal(seed, other), b))
            return false;
    }
    return true;
}

static bool add_bonds(struct zds_structure *s, const double seeds[][3],
                      size_t a, double length, double toughness)
{
    const struct zds_mesh *m = &s->cells[a].mesh;
    for (uint16_t i = 0; i < m->face_count; ++i) {
        struct zds_face f = m->faces[i];
        if (f.neighbor <= (int)a)
            continue;
        v3 center;
        double area = zds_contact(m, f, &center);
        if (area == 0.0)
            continue;
        area = (area * length) * length;
        double strength = area * toughness;
        if (!zcontract_si_finite_mass(strength))
            return false;
        s->bonds[s->bond_count++] = (struct zds_bond){
            .a = (uint16_t)a, .b = (uint16_t)f.neighbor,
            .centroid = add(s->domain_min, scale(center, length)),
            .normal = bisector_normal(vec(seeds[a]), vec(seeds[f.neighbor])),
            .area_ab = area, .strength = strength
        };
    }
    return true;
}

static bool edges_survive(const struct zds_mesh *mesh, const v3 placed[ZDS_MAX_VERTICES])
{
    for (uint16_t i = 0; i < mesh->face_count; ++i) {
        struct zds_face face = mesh->faces[i];
        const uint16_t *indices = mesh->indices + face.first_index;
        uint16_t previous = indices[face.count - 1];
        for (uint16_t j = 0; j < face.count; ++j) {
            uint16_t current = indices[j];
            if (equal(placed[previous], placed[current]) &&
                !equal(mesh->vertices[previous], mesh->vertices[current]))
                return false;
            previous = current;
        }
    }
    return true;
}

static bool place_mesh(struct zds_cell *c, v3 origin, double length, double height)
{
    struct zds_mesh *m = &c->mesh;
    v3 lo = m->vertices[0], hi = lo, placed[ZDS_MAX_VERTICES];
    for (uint16_t i = 0; i < m->vertex_count; ++i) {
        v3 v = m->vertices[i];
        lo = lower(lo, v);
        hi = upper(hi, v);
        placed[i] = add(origin, scale(v, length));
    }
    if (!edges_survive(m, placed))
        return false;
    memcpy(m->vertices, placed, m->vertex_count * sizeof *placed);
    c->min = add(origin, scale(lo, length));
    c->max = add(origin, scale(hi, length));
    c->anchored = lo.y <= 64.0 * DBL_EPSILON * height;
    return positive(sub(c->max, c->min));
}

static bool build_cells(struct zds_structure *s, const double seeds[][3], v3 dimensions,
                        double density, double toughness)
{
    double longest = fmax(dimensions.x, fmax(dimensions.y, dimensions.z));
    double length = scalbn(1.0, ilogb(longest));
    v3 hi = unit(dimensions, length);
    for (size_t a = 0; a < s->cell_count; ++a) {
        struct zds_cell *c = &s->cells[a];
        init_box(&c->mesh, hi);
        if (!cut_cell(&c->mesh, seeds, s->cell_count, a, s->domain_min, length) ||
            !zds_measure(c, s->domain_min, length, density) ||
            !add_bonds(s, seeds, a, length, toughness) ||
            !place_mesh(c, s->domain_min, length, hi.y))
            return false;
    }
    return true;
}

enum zcontract_err zds_voronoi_build(struct zds_structure *out,
    const double min[3], const double max[3], const double seeds[][3],
    size_t count, double density, double material_toughness)
{
    if (count < 2 || count > ZDS_MAX_CELLS ||
        !zcontract_si_finite_mass(density) || !zcontract_si_finite_mass(material_toughness))
        return ZCONTRACT_INVALID_ARG;
    const struct zds_range ranges[] = {
        {out, sizeof *out}, {min, sizeof *seeds}, {max, sizeof *seeds},
        {seeds, count * sizeof *seeds}
    };
    if (!zds_disjoint(ranges, sizeof ranges / sizeof ranges[0]))
        return ZCONTRACT_INVALID_ARG;
    v3 lo = vec(min), hi = vec(max), dimensions = sub(hi, lo);
    if (!positive(dimensions) || !valid_seeds(seeds, count, lo, hi))
        return ZCONTRACT_INVALID_ARG;
    struct zds_structure candidate = {.domain_min = lo, .domain_max = hi, .cell_count = count};
    if (!build_cells(&candidate, seeds, dimensions, density, material_toughness))
        return ZCONTRACT_OUT_OF_RANGE;
    *out = candidate;
    return ZCONTRACT_OK;
}
