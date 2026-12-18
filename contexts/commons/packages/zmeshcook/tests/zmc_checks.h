/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZMC_CHECKS_H
#define ZMC_CHECKS_H

#include "zmc_fixture.h"

static uint32_t visible[CLUSTERS];

static bool contains_sphere(const zsim_cluster *outer, const double center[3], double radius)
{
    const double *a = outer->center;
    double d = hypot(hypot(a[0]-center[0], a[1]-center[1]), a[2]-center[2]);
    return d + radius <= outer->radius;
}

static bool nested(uint32_t index)
{
    const struct zmc_group *p = groups+index;
    uint32_t triangles = 0;
    for (uint32_t i = 0; i < p->child_count; ++i) {
        uint32_t child = p->child[i];
        if (child >= index || groups[child].parent != index) return false;
        const struct zmc_group *c = groups + child;
        if (!contains_sphere(&p->bounds, c->bounds.center, c->bounds.radius) ||
            p->bounds.error < c->bounds.error + p->reduction_error) return false;
        triangles += c->triangle_count;
    }
    for (uint32_t i = 0; i < p->cluster_count; ++i) {
        const struct zml_bounds *c = &clusters[p->first_cluster+i].bounds;
        double center[] = {c->center[0], c->center[1], c->center[2]};
        if (!contains_sphere(&p->bounds, center, c->radius)) return false;
    }
    return !p->child_count || p->triangle_count <= triangles;
}

static bool verify_hierarchy(void)
{
    uint32_t total[ZMC_MAX_LEVELS] = {0}, covered = 0;
    if (mesh.level_count < 3 || mesh.root_count != 1) {
        fprintf(stderr, "levels %u roots %u\n", mesh.level_count, mesh.root_count);
        return false;
    }
    for (uint32_t i = 0; i < mesh.group_count; ++i) {
        const struct zmc_group *g = groups+i;
        if (!isfinite(g->bounds.error) || !isfinite(g->bounds.radius) || !nested(i) ||
            g->first_cluster != covered || g->level >= ZMC_MAX_LEVELS ||
            !g->cluster_count) {
            fprintf(stderr, "invalid group %u\n", i);
            return false;
        }
        covered += g->cluster_count;
        total[g->level] += g->triangle_count;
    }
    if (covered != mesh.cluster_count || total[0] != TRIANGLES) return false;
    for (uint32_t i = 1; i < mesh.level_count; ++i)
        if (!total[i] || total[i] >= total[i-1]) {
            fprintf(stderr, "level %u triangles %u after %u\n", i, total[i], total[i-1]);
            return false;
        }
    return true;
}

typedef bool (*zmc_check_cut_fn)(const uint32_t *cut, size_t count);

static bool verify_partition(const bool *selected)
{
    for (uint32_t i = 0; i < mesh.group_count; ++i) {
        if (groups[i].child_count) continue;
        unsigned hits = 0;
        for (uint32_t g = i; g != ZMC_NONE; g = groups[g].parent) hits += selected[g];
        if (hits != 1) return false;
    }
    return true;
}

static bool verify_sweep(zmc_check_cut_fn check)
{
    uint32_t previous = TRIANGLES, transitions = 0;
    zvm_view view = {.eye = {SIDE/2, SIDE/2, 1}, .scale = 720, .threshold = 0};
    for (unsigned step = 0; step < 112; ++step) {
        size_t count;
        if (!zmc_select_cut(&mesh, &view, visible, CLUSTERS, &count) || !count) return false;
        uint32_t triangles = 0;
        bool selected[GROUPS] = {0};
        for (size_t i = 0; i < count; ++i) {
            const struct zmc_cluster *c = clusters + visible[i];
            selected[c->group] = true;
            triangles += c->triangle_count;
        }
        if (!verify_partition(selected) || (check && !check(visible, count)) ||
            triangles > previous || (step == 0 && triangles != TRIANGLES)) return false;
        transitions += triangles < previous;
        previous = triangles;
        view.eye[2] *= 1.23f;
        view.threshold = 1;
    }
    return transitions >= 3 && previous == groups[mesh.group_count-1].triangle_count;
}

#endif
