/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpk_internal.h"

#include "zassetgraph/zassetgraph.h"

#include <string.h>

static void copy_path(char *destination, const char *source)
{
    memcpy(destination, source, strlen(source) + 1);
}

static bool emit_descriptor(const zpk_project *project, size_t count, zpk_stream *stream)
{
    const zpk_descriptor *d = &project->descriptor;
    return zpk_stream_write(stream, "ZPKE", 4) &&
           zpk_stream_u32(stream, ZPK_FORMAT_VERSION) &&
           zpk_stream_text(stream, d->name, strlen(d->name)) &&
           zpk_stream_u32(stream, (uint32_t)d->template) &&
           zpk_stream_u32(stream, d->engine_abi_major) &&
           zpk_stream_u32(stream, d->engine_abi_minor) &&
           zpk_stream_u32(stream, d->entry_world_cell) &&
           zpk_stream_u32(stream, d->target_platforms) &&
           zpk_stream_u64(stream, d->ram_budget_bytes) &&
           zpk_stream_u64(stream, d->vram_budget_bytes) &&
           zpk_stream_u32(stream, (uint32_t)count);
}

static bool emit_entry(const zpk_export_entry *entry, zpk_stream *stream)
{
    return zpk_stream_u32(stream, (uint32_t)entry->kind) &&
           zpk_stream_text(stream, entry->path, strlen(entry->path)) &&
           zpk_stream_write(stream, entry->sha3, ZPK_HASH_BYTES) &&
           zpk_stream_u64(stream, entry->content_hash);
}

bool zpk_emit_export(const zpk_project *project, const zpk_export_entry *entries,
                     size_t entry_count, zpk_stream *stream)
{
    if (!emit_descriptor(project, entry_count, stream))
        return false;
    for (size_t i = 0; i < entry_count; ++i)
        if (!emit_entry(&entries[i], stream))
            return false;
    return true;
}

static void fill_entries(const zpk_project *project, zpk_export_entry *entries)
{
    static_assert(ZPK_MAX_MODULES == ZPK_MAX_ASSETS, "Shared index array requires equal limits");
    uint32_t indices[ZPK_MAX_ASSETS];
    size_t count = 0;
    zpk_sort_modules(project, indices);
    for (uint32_t i = 0; i < project->module_count; ++i) {
        const zpk_module *module = &project->modules[indices[i]];
        entries[count].kind = ZPK_EXPORT_CODE_MODULE;
        copy_path(entries[count].path, module->path);
        memcpy(entries[count].sha3, module->sha3, ZPK_HASH_BYTES);
        entries[count].content_hash = module->content_hash;
        ++count;
    }
    zpk_sort_assets(project, indices);
    for (uint32_t i = 0; i < project->asset_count; ++i) {
        const zpk_asset *asset = &project->assets[indices[i]];
        entries[count].kind = ZPK_EXPORT_COOKED_ASSET;
        copy_path(entries[count].path, asset->path);
        memcpy(entries[count].sha3, asset->content_sha3, ZPK_HASH_BYTES);
        entries[count].content_hash = asset->content_hash;
        ++count;
    }
    entries[count].kind = ZPK_EXPORT_LOCKFILE;
    copy_path(entries[count++].path, ZPK_LOCKFILE_PATH);
    entries[count].kind = ZPK_EXPORT_PROVENANCE;
    copy_path(entries[count++].path, ZPK_PROVENANCE_PATH);
    zpk_sort_export_entries(entries, count);
}

static zpk_export_entry *metadata(zpk_export_entry *entries, size_t count,
                                  zpk_export_kind kind)
{
    for (size_t i = 0; i < count; ++i)
        if (entries[i].kind == kind)
            return &entries[i];
    return NULL;
}

static uint64_t digest64(const void *bytes, size_t size)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    if (zcontract_digest_update(&digest, bytes, size) != ZCONTRACT_OK)
        return 0;
    return zcontract_digest_finish(&digest);
}

static bool measure(const zpk_project *project, const zpk_export_entry *entries,
                    size_t count, size_t *lock_size, size_t *prov_size, size_t *export_size)
{
    zpk_stream stream = {.measure = true};
    if (!zpk_emit_lockfile(project, &stream))
        return false;
    *lock_size = stream.size;
    stream = (zpk_stream){.measure = true};
    if (!zpk_emit_provenance(project, &stream))
        return false;
    *prov_size = stream.size;
    stream = (zpk_stream){.measure = true};
    if (!zpk_emit_export(project, entries, count, &stream))
        return false;
    *export_size = stream.size;
    return true;
}

static zpk_status required_bytes(const zpk_project *project, const zpk_export_entry *entries,
                                 size_t count, size_t capacity, size_t *lock_size,
                                 size_t *prov_size, size_t *export_size)
{
    if (!measure(project, entries, count, lock_size, prov_size, export_size))
        return ZPK_ERR_OVERFLOW;
    size_t required = *lock_size > *prov_size ? *lock_size : *prov_size;
    if (*export_size > required)
        required = *export_size;
    return capacity < required ? ZPK_ERR_CAPACITY : ZPK_OK;
}

static zpk_status hash_metadata(zpk_export_entry *lock, zpk_export_entry *prov,
                                const zpk_project *project, uint8_t *bytes, size_t capacity,
                                size_t lock_size, size_t prov_size)
{
    zpk_stream stream = {.bytes = bytes, .capacity = capacity};
    if (!zpk_emit_lockfile(project, &stream) || stream.size != lock_size ||
        zag_sha3_256(bytes, lock_size, lock->sha3) != ZAG_OK)
        return ZPK_ERR_INTERNAL;
    lock->content_hash = digest64(bytes, lock_size);
    if (!lock->content_hash)
        return ZPK_ERR_INTERNAL;
    stream = (zpk_stream){.bytes = bytes, .capacity = capacity};
    if (!zpk_emit_provenance(project, &stream) || stream.size != prov_size ||
        zag_sha3_256(bytes, prov_size, prov->sha3) != ZAG_OK)
        return ZPK_ERR_INTERNAL;
    prov->content_hash = digest64(bytes, prov_size);
    return prov->content_hash ? ZPK_OK : ZPK_ERR_INTERNAL;
}

static zpk_status validate_output(const zpk_project *project, zpk_export_entry *entries,
                                  size_t entry_capacity, uint8_t *bytes, size_t byte_capacity,
                                  zpk_export_manifest *out)
{
    if (!zpk_project_valid(project) || !entries || !bytes || !out ||
        zpk_overlap(project, sizeof *project, out, sizeof *out))
        return ZPK_ERR_INVALID_ARGUMENT;
    if (entry_capacity > SIZE_MAX / sizeof *entries)
        return ZPK_ERR_OVERFLOW;
    size_t entries_size = entry_capacity * sizeof *entries;
    if (zpk_overlap(project, sizeof *project, entries, entries_size) ||
        zpk_overlap(project, sizeof *project, bytes, byte_capacity) ||
        zpk_overlap(entries, entries_size, bytes, byte_capacity) ||
        zpk_overlap(entries, entries_size, out, sizeof *out) ||
        zpk_overlap(bytes, byte_capacity, out, sizeof *out))
        return ZPK_ERR_INVALID_ARGUMENT;
    return ZPK_OK;
}

static zpk_status finish_manifest(const zpk_project *project, zpk_export_entry *entries,
                                  size_t count, uint8_t *bytes, size_t capacity,
                                  size_t lock_size, size_t prov_size, size_t export_size,
                                  zpk_export_manifest *out)
{
    zpk_stream stream = {.bytes = bytes, .capacity = capacity};
    zpk_export_manifest next = {.entries = entries, .entry_count = count, .bytes = bytes,
                                .lockfile_bytes = lock_size, .provenance_bytes = prov_size};
    if (!zpk_emit_export(project, entries, count, &stream) || stream.size != export_size ||
        zag_sha3_256(bytes, stream.size, next.bundle_root_sha3) != ZAG_OK)
        return ZPK_ERR_INTERNAL;
    next.byte_count = stream.size;
    next.digest = digest64(bytes, stream.size);
    if (!next.digest)
        return ZPK_ERR_INTERNAL;
    *out = next;
    return ZPK_OK;
}

zpk_status zpk_build_export_manifest(const zpk_project *project,
                                     zpk_export_entry *entries, size_t entry_capacity,
                                     uint8_t *bytes, size_t byte_capacity,
                                     zpk_export_manifest *out)
{
    zpk_status status = validate_output(project, entries, entry_capacity, bytes,
                                        byte_capacity, out);
    if (status != ZPK_OK)
        return status;
    zpk_audit_report report;
    status = zpk_audit(project, &report);
    if (status != ZPK_OK) {
        if (status == ZPK_ERR_AUDIT)
            *out = (zpk_export_manifest){.violation = report.violation};
        return status;
    }
    size_t count = project->module_count + project->asset_count + 2u;
    if (entry_capacity < count)
        return ZPK_ERR_CAPACITY;
    memset(entries, 0, count * sizeof *entries);
    fill_entries(project, entries);
    size_t lock_size, prov_size, export_size;
    status = required_bytes(project, entries, count, byte_capacity,
                            &lock_size, &prov_size, &export_size);
    if (status != ZPK_OK)
        return status;
    zpk_export_entry *lock = metadata(entries, count, ZPK_EXPORT_LOCKFILE);
    zpk_export_entry *prov = metadata(entries, count, ZPK_EXPORT_PROVENANCE);
    if (!lock || !prov)
        return ZPK_ERR_INTERNAL;
    status = hash_metadata(lock, prov, project, bytes, byte_capacity, lock_size, prov_size);
    if (status != ZPK_OK)
        return status;
    return finish_manifest(project, entries, count, bytes, byte_capacity, lock_size,
                           prov_size, export_size, out);
}
