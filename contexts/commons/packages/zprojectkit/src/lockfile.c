/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpk_internal.h"

#include <string.h>

bool zpk_emit_lockfile(const zpk_project *project, zpk_stream *stream)
{
    uint32_t indices[ZPK_MAX_DEPENDENCY_EDGES];
    if (!zpk_stream_write(stream, "ZPKL", 4) ||
        !zpk_stream_u32(stream, ZPK_FORMAT_VERSION) ||
        !zpk_stream_u32(stream, project->dependency_count) ||
        !zpk_stream_u32(stream, project->edge_count))
        return false;
    zpk_sort_dependencies(project, indices);
    for (uint32_t i = 0; i < project->dependency_count; ++i) {
        const zpk_dependency *d = &project->dependencies[indices[i]];
        if (!zpk_stream_text(stream, d->name, strlen(d->name)) ||
            !zpk_stream_write(stream, d->sha3, ZPK_HASH_BYTES) ||
            !zpk_stream_u64(stream, d->content_hash) ||
            !zpk_stream_text(stream, d->semver_range, strlen(d->semver_range)))
            return false;
    }
    zpk_sort_edges(project, indices);
    for (uint32_t i = 0; i < project->edge_count; ++i) {
        const zpk_dependency_edge *edge = &project->edges[indices[i]];
        if (!zpk_stream_text(stream, edge->parent, strlen(edge->parent)) ||
            !zpk_stream_text(stream, edge->child, strlen(edge->child)))
            return false;
    }
    return true;
}

bool zpk_emit_provenance(const zpk_project *project, zpk_stream *stream)
{
    uint32_t indices[ZPK_MAX_ASSETS];
    if (!zpk_stream_write(stream, "ZPKA", 4) ||
        !zpk_stream_u32(stream, project->asset_count))
        return false;
    zpk_sort_assets(project, indices);
    for (uint32_t i = 0; i < project->asset_count; ++i) {
        const zpk_asset *a = &project->assets[indices[i]];
        if (!zpk_stream_text(stream, a->path, strlen(a->path)) ||
            !zpk_stream_text(stream, a->upstream_url_or_origin,
                             strlen(a->upstream_url_or_origin)) ||
            !zpk_stream_text(stream, a->pinned_revision, strlen(a->pinned_revision)) ||
            !zpk_stream_u32(stream, (uint32_t)a->spdx_license) ||
            !zpk_stream_write(stream, a->declared_sha3, ZPK_HASH_BYTES) ||
            !zpk_stream_write(stream, a->content_sha3, ZPK_HASH_BYTES) ||
            !zpk_stream_u64(stream, a->content_hash))
            return false;
    }
    return true;
}

static zpk_status measure_lockfile(const zpk_project *project, size_t *size)
{
    zpk_audit_report report;
    zpk_status status = zpk_dependency_audit(project, &report);
    if (status != ZPK_OK)
        return status;
    zpk_stream stream = {.measure = true};
    if (!zpk_emit_lockfile(project, &stream))
        return ZPK_ERR_OVERFLOW;
    *size = stream.size;
    return ZPK_OK;
}

zpk_status zpk_lockfile_size(const zpk_project *project, size_t *out)
{
    if (!zpk_project_valid(project) || !out ||
        zpk_overlap(project, sizeof *project, out, sizeof *out))
        return ZPK_ERR_INVALID_ARGUMENT;
    size_t size;
    zpk_status status = measure_lockfile(project, &size);
    if (status == ZPK_OK)
        *out = size;
    return status;
}

zpk_status zpk_export_lockfile(const zpk_project *project, uint8_t *out,
                               size_t capacity, size_t *size_out)
{
    if (!zpk_project_valid(project) || !out || !capacity || !size_out ||
        zpk_overlap(project, sizeof *project, out, capacity) ||
        zpk_overlap(project, sizeof *project, size_out, sizeof *size_out) ||
        zpk_overlap(out, capacity, size_out, sizeof *size_out))
        return ZPK_ERR_INVALID_ARGUMENT;
    size_t required;
    zpk_status status = measure_lockfile(project, &required);
    if (status != ZPK_OK)
        return status;
    if (capacity < required)
        return ZPK_ERR_CAPACITY;
    zpk_stream stream = {.bytes = out, .capacity = capacity};
    if (!zpk_emit_lockfile(project, &stream) || stream.size != required)
        return ZPK_ERR_INTERNAL;
    *size_out = stream.size;
    return ZPK_OK;
}
