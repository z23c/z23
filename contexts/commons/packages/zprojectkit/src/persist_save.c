/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "persist.h"

#include <string.h>

static bool put_split(zpers_record *record, uint32_t key, const char *text)
{
    size_t length = strlen(text);
    size_t first = length < ZPERS_BYTES_MAX ? length : ZPERS_BYTES_MAX;
    return zpk_put_bytes(record, key, text, first) &&
           zpk_put_bytes(record, key + 1, text + first, length - first);
}

bool zpk_encode_descriptor(const zpk_project *p, zpk_record_header header,
                           zpers_record *record)
{
    memset(record, 0, sizeof *record);
    const zpk_descriptor *d = &p->descriptor;
    return zpk_put_header(record, header) &&
           zpk_put_bytes(record, 10, d->name, strlen(d->name)) &&
           zpk_put_u64(record, 11, (uint32_t)d->template) &&
           zpk_put_u64(record, 12, d->engine_abi_major) &&
           zpk_put_u64(record, 13, d->engine_abi_minor) &&
           zpk_put_u64(record, 14, d->entry_world_cell) &&
           zpk_put_u64(record, 15, d->target_platforms) &&
           zpk_put_u64(record, 16, d->ram_budget_bytes) &&
           zpk_put_u64(record, 17, d->vram_budget_bytes);
}

bool zpk_encode_dependency(const zpk_dependency *d, zpk_record_header header,
                           zpers_record *record)
{
    memset(record, 0, sizeof *record);
    return zpk_put_header(record, header) &&
           zpk_put_bytes(record, 10, d->name, strlen(d->name)) &&
           zpk_put_bytes(record, 11, d->semver_range, strlen(d->semver_range)) &&
           zpk_put_bytes(record, 12, d->sha3, ZPK_HASH_BYTES) &&
           zpk_put_u64(record, 13, d->content_hash);
}

bool zpk_encode_edge(const zpk_dependency_edge *edge, zpk_record_header header,
                     zpers_record *record)
{
    memset(record, 0, sizeof *record);
    return zpk_put_header(record, header) &&
           zpk_put_bytes(record, 10, edge->parent, strlen(edge->parent)) &&
           zpk_put_bytes(record, 11, edge->child, strlen(edge->child));
}

bool zpk_encode_asset(const zpk_asset *a, zpk_record_header header, zpers_record *record)
{
    memset(record, 0, sizeof *record);
    return zpk_put_header(record, header) && put_split(record, 10, a->path) &&
           put_split(record, 12, a->upstream_url_or_origin) &&
           zpk_put_bytes(record, 14, a->pinned_revision, strlen(a->pinned_revision)) &&
           zpk_put_u64(record, 15, (uint32_t)a->spdx_license) &&
           zpk_put_bytes(record, 16, a->declared_sha3, ZPK_HASH_BYTES) &&
           zpk_put_bytes(record, 17, a->content_sha3, ZPK_HASH_BYTES) &&
           zpk_put_u64(record, 18, a->content_hash);
}

bool zpk_encode_module(const zpk_module *m, zpk_record_header header, zpers_record *record)
{
    memset(record, 0, sizeof *record);
    return zpk_put_header(record, header) && put_split(record, 10, m->path) &&
           zpk_put_bytes(record, 12, m->sha3, ZPK_HASH_BYTES) &&
           zpk_put_u64(record, 13, m->content_hash);
}

static zpk_record_header header_at(size_t index, size_t total, uint64_t digest, uint64_t kind)
{
    return (zpk_record_header){.kind = kind, .index = index, .total = total,
                               .state_digest = digest};
}

static zpk_status commit_one(zpers_slot *slot, bool encoded, zpers_record *record)
{
    if (!encoded)
        return ZPK_ERR_INTERNAL;
    return zpers_commit(slot, ZPK_FORMAT_VERSION, record, NULL, NULL) ?
           ZPK_OK : ZPK_ERR_STATE;
}

static zpk_status save_dependencies(const zpk_project *p, zpers_slot *slots,
                                    size_t total, uint64_t digest)
{
    uint32_t indices[ZPK_MAX_DEPENDENCIES];
    zpk_sort_dependencies(p, indices);
    for (uint32_t i = 0; i < p->dependency_count; ++i) {
        zpers_record record;
        size_t slot = 1u + i;
        bool ok = zpk_encode_dependency(&p->dependencies[indices[i]],
                                        header_at(slot, total, digest, ZPK_RECORD_DEPENDENCY),
                                        &record);
        zpk_status status = commit_one(&slots[slot], ok, &record);
        if (status != ZPK_OK)
            return status;
    }
    return ZPK_OK;
}

static zpk_status save_edges(const zpk_project *p, zpers_slot *slots,
                             size_t total, uint64_t digest)
{
    uint32_t indices[ZPK_MAX_DEPENDENCY_EDGES];
    zpk_sort_edges(p, indices);
    for (uint32_t i = 0; i < p->edge_count; ++i) {
        zpers_record record;
        size_t slot = 1u + p->dependency_count + i;
        bool ok = zpk_encode_edge(&p->edges[indices[i]],
                                  header_at(slot, total, digest, ZPK_RECORD_EDGE), &record);
        zpk_status status = commit_one(&slots[slot], ok, &record);
        if (status != ZPK_OK)
            return status;
    }
    return ZPK_OK;
}

static zpk_status save_content(const zpk_project *p, zpers_slot *slots,
                               size_t total, uint64_t digest)
{
    static_assert(ZPK_MAX_MODULES == ZPK_MAX_ASSETS, "Shared index array requires equal limits");
    uint32_t indices[ZPK_MAX_ASSETS];
    zpk_sort_assets(p, indices);
    size_t base = 1u + p->dependency_count + p->edge_count;
    for (uint32_t i = 0; i < p->asset_count; ++i) {
        zpers_record record;
        bool ok = zpk_encode_asset(&p->assets[indices[i]],
            header_at(base + i, total, digest, ZPK_RECORD_ASSET), &record);
        zpk_status status = commit_one(&slots[base + i], ok, &record);
        if (status != ZPK_OK)
            return status;
    }
    zpk_sort_modules(p, indices);
    base += p->asset_count;
    for (uint32_t i = 0; i < p->module_count; ++i) {
        zpers_record record;
        bool ok = zpk_encode_module(&p->modules[indices[i]],
            header_at(base + i, total, digest, ZPK_RECORD_MODULE), &record);
        zpk_status status = commit_one(&slots[base + i], ok, &record);
        if (status != ZPK_OK)
            return status;
    }
    return ZPK_OK;
}

zpk_status zpk_save_slots_required(const zpk_project *project, size_t *out)
{
    if (!zpk_project_valid(project) || !out ||
        zpk_overlap(project, sizeof *project, out, sizeof *out))
        return ZPK_ERR_INVALID_ARGUMENT;
    *out = 1u + project->dependency_count + project->edge_count +
           project->asset_count + project->module_count;
    return ZPK_OK;
}

zpk_status zpk_save(const zpk_project *project, zpers_slot *slots,
                    size_t slot_capacity, size_t *slot_count_out)
{
    if (!zpk_project_valid(project) || !slots || !slot_count_out ||
        slot_capacity > SIZE_MAX / sizeof *slots)
        return ZPK_ERR_INVALID_ARGUMENT;
    size_t bytes = slot_capacity * sizeof *slots;
    if (zpk_overlap(project, sizeof *project, slots, bytes) ||
        zpk_overlap(project, sizeof *project, slot_count_out, sizeof *slot_count_out) ||
        zpk_overlap(slots, bytes, slot_count_out, sizeof *slot_count_out))
        return ZPK_ERR_INVALID_ARGUMENT;
    size_t total;
    zpk_save_slots_required(project, &total);
    if (slot_capacity < total)
        return ZPK_ERR_CAPACITY;
    zpk_audit_report report;
    zpk_status status = zpk_audit(project, &report);
    if (status != ZPK_OK)
        return status;
    uint64_t digest = zpk_state_digest(project);
    if (!digest)
        return ZPK_ERR_INTERNAL;
    status = save_dependencies(project, slots, total, digest);
    if (status == ZPK_OK)
        status = save_edges(project, slots, total, digest);
    if (status == ZPK_OK)
        status = save_content(project, slots, total, digest);
    if (status != ZPK_OK)
        return status;
    zpers_record record;
    bool ok = zpk_encode_descriptor(project, header_at(0, total, digest,
                                                       ZPK_RECORD_DESCRIPTOR), &record);
    status = commit_one(&slots[0], ok, &record);
    if (status == ZPK_OK)
        *slot_count_out = total;
    return status;
}
