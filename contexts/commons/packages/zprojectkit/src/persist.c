/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "persist.h"

#include <string.h>

static bool digest_descriptor(const zpk_project *project, zpk_stream *stream)
{
    const zpk_descriptor *d = &project->descriptor;
    return zpk_stream_write(stream, "ZPKS", 4) &&
           zpk_stream_text(stream, d->name, strlen(d->name)) &&
           zpk_stream_u32(stream, (uint32_t)d->template) &&
           zpk_stream_u32(stream, d->engine_abi_major) &&
           zpk_stream_u32(stream, d->engine_abi_minor) &&
           zpk_stream_u32(stream, d->entry_world_cell) &&
           zpk_stream_u32(stream, d->target_platforms) &&
           zpk_stream_u64(stream, d->ram_budget_bytes) &&
           zpk_stream_u64(stream, d->vram_budget_bytes);
}

static bool digest_modules(const zpk_project *project, zpk_stream *stream)
{
    if (!zpk_stream_u32(stream, project->module_count))
        return false;
    uint32_t indices[ZPK_MAX_MODULES];
    zpk_sort_modules(project, indices);
    for (uint32_t i = 0; i < project->module_count; ++i) {
        const zpk_module *module = &project->modules[indices[i]];
        if (!zpk_stream_text(stream, module->path, strlen(module->path)) ||
            !zpk_stream_write(stream, module->sha3, ZPK_HASH_BYTES) ||
            !zpk_stream_u64(stream, module->content_hash))
            return false;
    }
    return true;
}

uint64_t zpk_state_digest(const zpk_project *project)
{
    if (!project)
        return 0;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    zpk_stream stream = {.digest = &digest};
    bool ok = digest_descriptor(project, &stream) && zpk_emit_lockfile(project, &stream) &&
              zpk_emit_provenance(project, &stream) && digest_modules(project, &stream);
    return ok ? zcontract_digest_finish(&digest) : 0;
}

bool zpk_put_u64(zpers_record *record, uint32_t key, uint64_t value)
{
    return zpers_put(record, (zpers_field){.key = key, .type = ZPERS_U64, .u64 = value});
}

bool zpk_put_bytes(zpers_record *record, uint32_t key, const void *bytes, size_t size)
{
    if (!record || (!bytes && size) || size > ZPERS_BYTES_MAX)
        return false;
    zpers_field field = {.key = key, .type = ZPERS_BYTES};
    field.bytes.len = size;
    if (size)
        memcpy(field.bytes.data, bytes, size);
    return zpers_put(record, field);
}

bool zpk_get_u64(const zpers_record *record, uint32_t key, uint64_t *out)
{
    const zpers_field *field = zpers_get(record, key);
    if (!field || field->type != ZPERS_U64 || !out)
        return false;
    *out = field->u64;
    return true;
}

bool zpk_get_bytes(const zpers_record *record, uint32_t key,
                   const uint8_t **bytes, size_t *size)
{
    const zpers_field *field = zpers_get(record, key);
    if (!field || field->type != ZPERS_BYTES || !bytes || !size)
        return false;
    *bytes = field->bytes.data;
    *size = field->bytes.len;
    return true;
}

bool zpk_put_header(zpers_record *record, zpk_record_header header)
{
    return record && header.kind && header.total && header.index < header.total &&
           zpk_put_u64(record, 0, header.kind) && zpk_put_u64(record, 1, header.index) &&
           zpk_put_u64(record, 2, header.total) && zpk_put_u64(record, 3, header.state_digest);
}

bool zpk_get_header(const zpers_record *record, zpk_record_header *out)
{
    return record && out && zpk_get_u64(record, 0, &out->kind) &&
           zpk_get_u64(record, 1, &out->index) && zpk_get_u64(record, 2, &out->total) &&
           zpk_get_u64(record, 3, &out->state_digest) && out->kind && out->total &&
           out->index < out->total;
}
