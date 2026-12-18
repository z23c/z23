/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztr3_internal.h"

#include <string.h>

bool ztr3_system_valid(const struct ztr3_system *s)
{
    return s && s->magic == ZTR3_MAGIC && s->volumes && s->pairs
        && s->volume_cap > 0 && s->pair_cap > 0
        && s->volume_count <= s->volume_cap && s->pair_count <= s->pair_cap;
}

size_t ztr3_volume_index(const struct ztr3_system *s, uint64_t id)
{
    for (uint32_t i = 0; i < s->volume_cap; ++i)
        if (s->volumes[i].live && s->volumes[i].desc.volume_id == id) return i;
    return SIZE_MAX;
}

size_t ztr3_pair_index(const struct ztr3_system *s, uint64_t volume_id,
                       uint64_t actor_id)
{
    for (uint32_t i = 0; i < s->pair_count; ++i) {
        const struct ztr3_pair *p = &s->pairs[i];
        if (p->volume_id == volume_id && p->actor_id == actor_id) return i;
    }
    return SIZE_MAX;
}

enum ztr3_status ztr3_init(struct ztr3_system *s, struct ztr3_volume *volumes,
                           uint32_t volume_cap, struct ztr3_pair *pairs,
                           uint32_t pair_cap)
{
    if (!s || !volumes || !pairs || !volume_cap || !pair_cap)
        return ZTR3_INVALID_ARG;
    memset(volumes, 0, (size_t)volume_cap * sizeof *volumes);
    memset(pairs, 0, (size_t)pair_cap * sizeof *pairs);
    *s = (struct ztr3_system){.volumes = volumes, .pairs = pairs,
        .volume_cap = volume_cap, .pair_cap = pair_cap, .magic = ZTR3_MAGIC};
    return ZTR3_OK;
}

static enum ztr3_status duplicate_id(const struct ztr3_system *s, uint64_t id)
{
    return ztr3_volume_index(s, id) == SIZE_MAX ? ZTR3_OK : ZTR3_DENIED;
}

enum ztr3_status ztr3_add(struct ztr3_system *s,
                          const struct ztr3_volume_desc *desc,
                          zcontract_handle *out_handle)
{
    if (!ztr3_system_valid(s) || !desc || !out_handle || !ztr3_desc_valid(desc))
        return ZTR3_INVALID_ARG;
    double offset[3];
    if (!ztr3_offset(desc, offset)) return ZTR3_INVALID_ARG;
    enum ztr3_status status = duplicate_id(s, desc->volume_id);
    if (status != ZTR3_OK) return status;
    uint32_t i = 0;
    while (i < s->volume_cap && (s->volumes[i].live || s->volumes[i].retired)) ++i;
    if (i == s->volume_cap) return ZTR3_CAPACITY;
    zcontract_handle handle = s->volumes[i].handle;
    if (!handle) handle = zcontract_handle_pack(i, 1, ZTR3_HANDLE_TYPE);
    if (!handle) return ZTR3_STALE_HANDLE;
    s->volumes[i] = (struct ztr3_volume){.desc = *desc, .handle = handle,
        .live = true, .armed = true};
    ++s->volume_count;
    *out_handle = handle;
    return ZTR3_OK;
}

enum ztr3_status ztr3_lookup(struct ztr3_system *s, zcontract_handle handle,
                             uint32_t *out_index)
{
    if (!ztr3_system_valid(s) || !out_index) return ZTR3_INVALID_ARG;
    struct zcontract_parts parts = zcontract_handle_unpack(handle);
    if (!zcontract_handle_is_valid(handle) || parts.type_tag != ZTR3_HANDLE_TYPE
        || parts.index >= s->volume_cap) return ZTR3_NOT_FOUND;
    const struct ztr3_volume *v = &s->volumes[parts.index];
    if (!v->live || v->handle != handle) return ZTR3_STALE_HANDLE;
    *out_index = parts.index;
    return ZTR3_OK;
}

enum ztr3_status ztr3_set_enabled(struct ztr3_system *s,
                                  zcontract_handle handle, bool enabled)
{
    uint32_t i;
    enum ztr3_status status = ztr3_lookup(s, handle, &i);
    if (status == ZTR3_OK) s->volumes[i].desc.enabled = enabled;
    return status;
}

enum ztr3_status ztr3_reset(struct ztr3_system *s, zcontract_handle handle)
{
    uint32_t index;
    enum ztr3_status status = ztr3_lookup(s, handle, &index);
    if (status != ZTR3_OK) return status;
    uint64_t id = s->volumes[index].desc.volume_id;
    for (uint32_t i = 0; i < s->pair_count;) {
        if (s->pairs[i].volume_id != id) {
            ++i;
            continue;
        }
        s->pairs[i] = s->pairs[--s->pair_count];
    }
    s->volumes[index].armed = true;
    return ZTR3_OK;
}

enum ztr3_status ztr3_remove(struct ztr3_system *s, zcontract_handle handle)
{
    uint32_t index;
    enum ztr3_status status = ztr3_lookup(s, handle, &index);
    if (status != ZTR3_OK) return status;
    uint64_t id = s->volumes[index].desc.volume_id;
    for (uint32_t i = 0; i < s->pair_count; ++i)
        if (s->pairs[i].volume_id == id) return ZTR3_DENIED;
    zcontract_handle next = s->volumes[index].handle;
    enum zcontract_err advanced = zcontract_handle_advance(&next);
    if (advanced != ZCONTRACT_OK && advanced != ZCONTRACT_OVERFLOW)
        return ZTR3_STALE_HANDLE;
    s->volumes[index].handle = next;
    s->volumes[index].live = false;
    s->volumes[index].armed = false;
    s->volumes[index].retired = next == 0;
    memset(&s->volumes[index].desc, 0, sizeof s->volumes[index].desc);
    --s->volume_count;
    return ZTR3_OK;
}

const char *ztr3_status_str(enum ztr3_status status)
{
    static const char *const names[] = {"ok", "invalid argument", "capacity",
        "not found", "stale handle", "denied", "overflow"};
    return (unsigned)status < sizeof names / sizeof names[0]
        ? names[status] : "unknown";
}
