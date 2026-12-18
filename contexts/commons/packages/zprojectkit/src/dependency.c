/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpk_internal.h"

#include <string.h>

int zpk_find_dependency(const zpk_project *project, const char *name)
{
    for (uint32_t i = 0; i < project->dependency_count; ++i)
        if (!strncmp(project->dependencies[i].name, name, ZPK_NAME_BYTES))
            return (int)i;
    return -1;
}

bool zpk_same_pin(const zpk_dependency *a, const zpk_dependency *b)
{
    return !strncmp(a->semver_range, b->semver_range, ZPK_SEMVER_BYTES) &&
           !memcmp(a->sha3, b->sha3, ZPK_HASH_BYTES) && a->content_hash == b->content_hash;
}

zpk_status zpk_project_ready(zpk_project *project, const void *input, size_t size)
{
    if (!zpk_project_valid(project) || !input ||
        zpk_overlap(project, sizeof *project, input, size))
        return ZPK_ERR_INVALID_ARGUMENT;
    if (project->descriptor.template == ZPK_TEMPLATE_NONE)
        return ZPK_ERR_STATE;
    return ZPK_OK;
}

static zpk_status validate(const zpk_dependency *dependency)
{
    if (!dependency || !zpk_name_valid(dependency->name) ||
        !zpk_hash_present(dependency->sha3) || !dependency->content_hash)
        return ZPK_ERR_INVALID_ARGUMENT;
    if (!zpk_semver_range_valid(dependency->semver_range))
        return ZPK_ERR_SEMVER;
    return ZPK_OK;
}

zpk_status zpk_add_dependency(zpk_project *project, const zpk_dependency *dependency)
{
    zpk_status status = zpk_project_ready(project, dependency, sizeof *dependency);
    if (status != ZPK_OK)
        return status;
    status = validate(dependency);
    if (status != ZPK_OK)
        return status;
    int found = zpk_find_dependency(project, dependency->name);
    if (found >= 0)
        return zpk_same_pin(&project->dependencies[found], dependency) ?
               ZPK_ERR_DUPLICATE : ZPK_ERR_CONFLICT;
    if (project->dependency_count == ZPK_MAX_DEPENDENCIES)
        return ZPK_ERR_CAPACITY;
    project->dependencies[project->dependency_count++] = *dependency;
    return ZPK_OK;
}

zpk_status zpk_update_dependency(zpk_project *project, const zpk_dependency *dependency)
{
    zpk_status status = zpk_project_ready(project, dependency, sizeof *dependency);
    if (status != ZPK_OK)
        return status;
    status = validate(dependency);
    if (status != ZPK_OK)
        return status;
    int found = zpk_find_dependency(project, dependency->name);
    if (found < 0)
        return ZPK_ERR_NOT_FOUND;
    project->dependencies[found] = *dependency;
    return ZPK_OK;
}

static bool reaches(const zpk_project *project, uint32_t current, uint32_t target,
                    bool *visited)
{
    if (current == target)
        return true;
    if (visited[current])
        return false;
    visited[current] = true;
    for (uint32_t i = 0; i < project->edge_count; ++i) {
        const zpk_dependency_edge *edge = &project->edges[i];
        if (strncmp(edge->parent, project->dependencies[current].name, ZPK_NAME_BYTES))
            continue;
        int child = zpk_find_dependency(project, edge->child);
        if (child >= 0 && reaches(project, (uint32_t)child, target, visited))
            return true;
    }
    return false;
}

static bool closes_cycle(const zpk_project *project, int parent, int child)
{
    if (parent == child)
        return true;
    if (child < 0)
        return false;
    bool visited[ZPK_MAX_DEPENDENCIES] = {0};
    return reaches(project, (uint32_t)child, (uint32_t)parent, visited);
}

zpk_status zpk_link_dependency(zpk_project *project, const char *parent, const char *child)
{
    if (!zpk_project_valid(project) || !zpk_name_valid(parent) || !zpk_name_valid(child))
        return ZPK_ERR_INVALID_ARGUMENT;
    if (project->descriptor.template == ZPK_TEMPLATE_NONE)
        return ZPK_ERR_STATE;
    int parent_index = zpk_find_dependency(project, parent);
    if (parent_index < 0)
        return ZPK_ERR_NOT_FOUND;
    int child_index = zpk_find_dependency(project, child);
    for (uint32_t i = 0; i < project->edge_count; ++i)
        if (!strncmp(project->edges[i].parent, parent, ZPK_NAME_BYTES) &&
            !strncmp(project->edges[i].child, child, ZPK_NAME_BYTES))
            return ZPK_ERR_DUPLICATE;
    if (closes_cycle(project, parent_index, child_index))
        return ZPK_ERR_CYCLE;
    if (project->edge_count == ZPK_MAX_DEPENDENCY_EDGES)
        return ZPK_ERR_CAPACITY;
    zpk_dependency_edge edge = {0};
    memcpy(edge.parent, parent, strlen(parent) + 1);
    memcpy(edge.child, child, strlen(child) + 1);
    project->edges[project->edge_count++] = edge;
    return ZPK_OK;
}
