/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpk_internal.h"

#include <string.h>

static void init_report(const zpk_project *project, zpk_audit_report *out)
{
    memset(out, 0, sizeof *out);
    out->dependency_count = project->dependency_count;
    out->edge_count = project->edge_count;
    out->asset_count = project->asset_count;
    out->module_count = project->module_count;
}

static bool cycle_visit(const zpk_project *project, uint32_t node, uint8_t *colors,
                        uint32_t *cycle_node)
{
    if (colors[node] == 1) {
        *cycle_node = node;
        return true;
    }
    if (colors[node] == 2)
        return false;
    colors[node] = 1;
    for (uint32_t i = 0; i < project->edge_count; ++i) {
        if (strncmp(project->edges[i].parent, project->dependencies[node].name,
                    ZPK_NAME_BYTES))
            continue;
        int child = zpk_find_dependency(project, project->edges[i].child);
        if (child >= 0 && cycle_visit(project, (uint32_t)child, colors, cycle_node))
            return true;
    }
    colors[node] = 2;
    return false;
}

static zpk_status check_cycles(const zpk_project *project, zpk_audit_report *out)
{
    uint8_t colors[ZPK_MAX_DEPENDENCIES] = {0};
    for (uint32_t i = 0; i < project->dependency_count; ++i) {
        uint32_t cycle_node = i;
        if (cycle_visit(project, i, colors, &cycle_node)) {
            const zpk_dependency *dep = &project->dependencies[cycle_node];
            return zpk_violation_status(out, ZPK_VIOLATION_DEPENDENCY_CYCLE, cycle_node,
                                        UINT32_MAX, dep->name, sizeof dep->name);
        }
    }
    return ZPK_OK;
}

static zpk_status check_dependencies(const zpk_project *project, zpk_audit_report *out)
{
    for (uint32_t i = 0; i < project->dependency_count; ++i) {
        const zpk_dependency *d = &project->dependencies[i];
        if (!zpk_name_valid(d->name) || !zpk_hash_present(d->sha3) || !d->content_hash)
            return zpk_violation_status(out, ZPK_VIOLATION_INVALID_DEPENDENCY, i,
                                        UINT32_MAX, d->name, sizeof d->name);
        if (!zpk_semver_range_valid(d->semver_range))
            return zpk_violation_status(out, ZPK_VIOLATION_INVALID_SEMVER, i,
                                        UINT32_MAX, d->name, sizeof d->name);
        for (uint32_t j = i + 1; j < project->dependency_count; ++j) {
            if (strncmp(d->name, project->dependencies[j].name, ZPK_NAME_BYTES))
                continue;
            zpk_violation_code code = zpk_same_pin(d, &project->dependencies[j]) ?
                ZPK_VIOLATION_DUPLICATE_DEPENDENCY : ZPK_VIOLATION_CONFLICTING_PIN;
            return zpk_violation_status(out, code, i, j, d->name, sizeof d->name);
        }
    }
    return ZPK_OK;
}

static zpk_status check_edges(const zpk_project *project, zpk_audit_report *out)
{
    for (uint32_t i = 0; i < project->edge_count; ++i) {
        const zpk_dependency_edge *edge = &project->edges[i];
        if (!zpk_name_valid(edge->parent) || !zpk_name_valid(edge->child) ||
            zpk_find_dependency(project, edge->parent) < 0 || zpk_find_dependency(project, edge->child) < 0)
            return zpk_violation_status(out, ZPK_VIOLATION_MISSING_DEPENDENCY, i,
                                        UINT32_MAX, edge->child, sizeof edge->child);
        for (uint32_t j = i + 1; j < project->edge_count; ++j)
            if (!strncmp(edge->parent, project->edges[j].parent, ZPK_NAME_BYTES) &&
                !strncmp(edge->child, project->edges[j].child, ZPK_NAME_BYTES))
                return zpk_violation_status(out, ZPK_VIOLATION_DUPLICATE_EDGE, i, j,
                                            edge->child, sizeof edge->child);
    }
    return check_cycles(project, out);
}

zpk_status zpk_dependency_audit(const zpk_project *project, zpk_audit_report *out)
{
    if (!zpk_project_valid(project) || !out ||
        zpk_overlap(project, sizeof *project, out, sizeof *out))
        return ZPK_ERR_INVALID_ARGUMENT;
    init_report(project, out);
    if (!zpk_descriptor_valid(&project->descriptor))
        return zpk_violation_status(out, ZPK_VIOLATION_INVALID_DESCRIPTOR, 0,
                                    UINT32_MAX, project->descriptor.name,
                                    sizeof project->descriptor.name);
    zpk_status status = check_dependencies(project, out);
    if (status == ZPK_OK)
        status = check_edges(project, out);
    return status;
}

static zpk_status check_asset(const zpk_project *project, uint32_t i, zpk_audit_report *out)
{
    const zpk_asset *asset = &project->assets[i];
    if (!zpk_asset_shape_valid(asset))
        return zpk_violation_status(out, ZPK_VIOLATION_INVALID_ASSET, i, UINT32_MAX,
                                    asset->path, sizeof asset->path);
    for (uint32_t j = i + 1; j < project->asset_count; ++j)
        if (!strncmp(asset->path, project->assets[j].path, ZPK_PATH_BYTES))
            return zpk_violation_status(out, ZPK_VIOLATION_DUPLICATE_ASSET, i, j,
                                        asset->path, sizeof asset->path);
    if (!asset->upstream_url_or_origin[0] || !asset->pinned_revision[0])
        return zpk_violation_status(out, ZPK_VIOLATION_MISSING_PROVENANCE, i,
                                    UINT32_MAX, asset->path, sizeof asset->path);
    if (asset->spdx_license == ZPK_LICENSE_UNKNOWN)
        return zpk_violation_status(out, ZPK_VIOLATION_UNKNOWN_LICENSE, i,
                                    UINT32_MAX, asset->path, sizeof asset->path);
    if (asset->spdx_license == ZPK_LICENSE_PROPRIETARY_FORBIDDEN)
        return zpk_violation_status(out, ZPK_VIOLATION_FORBIDDEN_LICENSE, i,
                                    UINT32_MAX, asset->path, sizeof asset->path);
    if (!zpk_hash_present(asset->declared_sha3) || !zpk_hash_present(asset->content_sha3) ||
        !asset->content_hash || memcmp(asset->declared_sha3, asset->content_sha3,
                                       ZPK_HASH_BYTES))
        return zpk_violation_status(out, ZPK_VIOLATION_HASH_MISMATCH, i,
                                    UINT32_MAX, asset->path, sizeof asset->path);
    return ZPK_OK;
}

static zpk_status check_modules(const zpk_project *project, zpk_audit_report *out)
{
    for (uint32_t i = 0; i < project->module_count; ++i) {
        const zpk_module *module = &project->modules[i];
        if (!zpk_module_valid(module))
            return zpk_violation_status(out, ZPK_VIOLATION_INVALID_MODULE, i,
                                        UINT32_MAX, module->path, sizeof module->path);
        for (uint32_t j = i + 1; j < project->module_count; ++j)
            if (!strncmp(module->path, project->modules[j].path, ZPK_PATH_BYTES))
                return zpk_violation_status(out, ZPK_VIOLATION_DUPLICATE_MODULE, i, j,
                                            module->path, sizeof module->path);
    }
    return ZPK_OK;
}

static unsigned char ascii_lower(unsigned char c)
{
    return c >= 'A' && c <= 'Z' ? (unsigned char)(c + ('a' - 'A')) : c;
}

static bool same_export_path(const char *a, const char *b)
{
    while (ascii_lower((unsigned char)*a) == ascii_lower((unsigned char)*b)) {
        if (!*a)
            return true;
        ++a;
        ++b;
    }
    return false;
}

static zpk_status check_export_paths(const zpk_project *project, zpk_audit_report *out)
{
    for (uint32_t i = 0; i < project->asset_count + project->module_count; ++i) {
        bool asset = i < project->asset_count;
        const char *path = asset ? project->assets[i].path :
                                   project->modules[i - project->asset_count].path;
        size_t capacity = asset ? sizeof project->assets[i].path :
                                  sizeof project->modules[0].path;
        if (same_export_path(path, ZPK_LOCKFILE_PATH) ||
            same_export_path(path, ZPK_PROVENANCE_PATH))
            return zpk_violation_status(out, ZPK_VIOLATION_DUPLICATE_EXPORT_PATH, i,
                                        UINT32_MAX, path, capacity);
        for (uint32_t j = i + 1; j < project->asset_count + project->module_count; ++j) {
            const char *other = j < project->asset_count ? project->assets[j].path :
                project->modules[j - project->asset_count].path;
            if (same_export_path(path, other))
                return zpk_violation_status(out, ZPK_VIOLATION_DUPLICATE_EXPORT_PATH,
                                            i, j, path, capacity);
        }
    }
    return ZPK_OK;
}

zpk_status zpk_audit(const zpk_project *project, zpk_audit_report *out)
{
    zpk_status status = zpk_dependency_audit(project, out);
    if (status != ZPK_OK)
        return status;
    for (uint32_t i = 0; i < project->asset_count; ++i) {
        status = check_asset(project, i, out);
        if (status != ZPK_OK)
            return status;
    }
    status = check_modules(project, out);
    return status == ZPK_OK ? check_export_paths(project, out) : status;
}
