/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpk_internal.h"

#include <string.h>

bool zpk_stream_write(zpk_stream *stream, const void *bytes, size_t size)
{
    if (!stream || (!bytes && size) || size > SIZE_MAX - stream->size)
        return false;
    if (stream->digest) {
        if (zcontract_digest_update(stream->digest, bytes, size) != ZCONTRACT_OK)
            return false;
    } else if (!stream->measure) {
        if (!stream->bytes || stream->size > stream->capacity ||
            size > stream->capacity - stream->size)
            return false;
        if (size)
            memcpy(stream->bytes + stream->size, bytes, size);
    }
    stream->size += size;
    return true;
}

bool zpk_stream_u32(zpk_stream *stream, uint32_t value)
{
    uint8_t bytes[4];
    for (unsigned i = 0; i < 4; ++i)
        bytes[i] = (uint8_t)(value >> (i * 8));
    return zpk_stream_write(stream, bytes, sizeof bytes);
}

bool zpk_stream_u64(zpk_stream *stream, uint64_t value)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < 8; ++i)
        bytes[i] = (uint8_t)(value >> (i * 8));
    return zpk_stream_write(stream, bytes, sizeof bytes);
}

bool zpk_stream_text(zpk_stream *stream, const char *text, size_t length)
{
    return length <= UINT32_MAX && zpk_stream_u32(stream, (uint32_t)length) &&
           zpk_stream_write(stream, text, length);
}

static int dependency_compare(const zpk_project *p, uint32_t a, uint32_t b)
{
    return strcmp(p->dependencies[a].name, p->dependencies[b].name);
}

static int edge_compare(const zpk_project *p, uint32_t a, uint32_t b)
{
    int order = strcmp(p->edges[a].parent, p->edges[b].parent);
    return order ? order : strcmp(p->edges[a].child, p->edges[b].child);
}

static int asset_compare(const zpk_project *p, uint32_t a, uint32_t b)
{
    return strcmp(p->assets[a].path, p->assets[b].path);
}

static int module_compare(const zpk_project *p, uint32_t a, uint32_t b)
{
    return strcmp(p->modules[a].path, p->modules[b].path);
}

typedef int (*zpk_index_compare)(const zpk_project *, uint32_t, uint32_t);

static void sort_indices(const zpk_project *project, uint32_t *indices, uint32_t count,
                         zpk_index_compare compare)
{
    for (uint32_t i = 0; i < count; ++i)
        indices[i] = i;
    for (uint32_t i = 1; i < count; ++i) {
        uint32_t value = indices[i];
        uint32_t j = i;
        while (j && compare(project, indices[j - 1], value) > 0) {
            indices[j] = indices[j - 1];
            --j;
        }
        indices[j] = value;
    }
}

void zpk_sort_dependencies(const zpk_project *project, uint32_t *indices)
{
    sort_indices(project, indices, project->dependency_count, dependency_compare);
}

void zpk_sort_edges(const zpk_project *project, uint32_t *indices)
{
    sort_indices(project, indices, project->edge_count, edge_compare);
}

void zpk_sort_assets(const zpk_project *project, uint32_t *indices)
{
    sort_indices(project, indices, project->asset_count, asset_compare);
}

void zpk_sort_modules(const zpk_project *project, uint32_t *indices)
{
    sort_indices(project, indices, project->module_count, module_compare);
}

static int entry_compare(const zpk_export_entry *a, const zpk_export_entry *b)
{
    int order = strcmp(a->path, b->path);
    if (order)
        return order;
    if (a->kind != b->kind)
        return a->kind < b->kind ? -1 : 1;
    order = memcmp(a->sha3, b->sha3, ZPK_HASH_BYTES);
    if (order)
        return order;
    if (a->content_hash == b->content_hash)
        return 0;
    return a->content_hash < b->content_hash ? -1 : 1;
}

void zpk_sort_export_entries(zpk_export_entry *entries, size_t count)
{
    for (size_t i = 1; i < count; ++i) {
        zpk_export_entry value = entries[i];
        size_t j = i;
        while (j && entry_compare(&entries[j - 1], &value) > 0) {
            entries[j] = entries[j - 1];
            --j;
        }
        entries[j] = value;
    }
}
