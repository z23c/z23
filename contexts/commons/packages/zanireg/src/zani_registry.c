/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Record validation and the add, get and remove entry points. */
#include "zanireg_internal.h"

typedef int (*zanir_check_fn)(const struct zanireg *reg, const void *desc);
typedef void (*zanir_fill_fn)(void *slot, const void *desc);
typedef void (*zanir_load_fn)(const void *slot, void *out);

/* ---- morph-target sets ---- */

int zanir_morph_check(const struct zanireg *reg, const void *record)
{
    const struct zanireg_morph *desc = record;
    if (!zanir_find(reg, desc->skeleton, ZANIREG_KIND_SKELETON))
        return ZANIREG_ERR_HANDLE;
    if (desc->targets == 0 || !zanir_content_ok(&desc->content, false))
        return ZANIREG_ERR_RANGE;
    return ZANIREG_OK;
}

void zanir_morph_fill(void *raw, const void *record)
{
    const struct zanireg_morph *desc = record;
    struct zanir_morph *slot = raw;
    slot->bound.skeleton = desc->skeleton;
    slot->name = desc->name;
    slot->targets = desc->targets;
    slot->content = desc->content;
    zanir_hash_normalize(&slot->content);
}

static void zanir_morph_load(const void *raw, void *out_raw)
{
    const struct zanir_morph *slot = raw;
    struct zanireg_morph *out = out_raw;
    out->skeleton = slot->bound.skeleton;
    out->name = slot->name;
    out->targets = slot->targets;
    out->content = slot->content;
}

/* ---- material-binding slots ---- */

int zanir_material_check(const struct zanireg *reg, const void *record)
{
    const struct zanireg_material *desc = record;
    if (!zanir_find(reg, desc->skeleton, ZANIREG_KIND_SKELETON))
        return ZANIREG_ERR_HANDLE;
    if (!zanir_content_ok(&desc->content, true))
        return ZANIREG_ERR_RANGE;
    return ZANIREG_OK;
}

void zanir_material_fill(void *raw, const void *record)
{
    const struct zanireg_material *desc = record;
    struct zanir_material *slot = raw;
    slot->bound.skeleton = desc->skeleton;
    slot->name = desc->name;
    slot->layer = desc->layer;
    slot->content = desc->content;
    zanir_hash_normalize(&slot->content);
}

static void zanir_material_load(const void *raw, void *out_raw)
{
    const struct zanir_material *slot = raw;
    struct zanireg_material *out = out_raw;
    out->skeleton = slot->bound.skeleton;
    out->name = slot->name;
    out->layer = slot->layer;
    out->content = slot->content;
}

/* ---- clips ---- */

static int zanir_links_check(const struct zanireg *reg, zanireg_handle skeleton,
                             const zanireg_handle *links, uint32_t count,
                             enum zanireg_kind kind, uint32_t max)
{
    if (count > max)
        return ZANIREG_ERR_RANGE;
    for (uint32_t i = 0; i < count; ++i) {
        const struct zanir_bound *bound =
            (const struct zanir_bound *)zanir_find(reg, links[i], kind);
        if (!bound)
            return ZANIREG_ERR_HANDLE;
        if (bound->skeleton != skeleton)
            return ZANIREG_ERR_RANGE;
        for (uint32_t j = 0; j < i; ++j)
            if (links[j] == links[i])
                return ZANIREG_ERR_RANGE;
    }
    return ZANIREG_OK;
}

int zanir_clip_check(const struct zanireg *reg, const void *record)
{
    const struct zanireg_clip *desc = record;
    if (!zanir_find(reg, desc->skeleton, ZANIREG_KIND_SKELETON))
        return ZANIREG_ERR_HANDLE;
    if (desc->frames == 0 || desc->fps_milli == 0)
        return ZANIREG_ERR_RANGE;
    if ((desc->flags & ~ZANIREG_CLIP_FLAGS_MASK) != 0 || !zanir_content_ok(&desc->content, false))
        return ZANIREG_ERR_RANGE;
    int rc = zanir_links_check(reg, desc->skeleton, desc->morph, desc->morph_count,
                               ZANIREG_KIND_MORPH, ZANIREG_CLIP_MORPH_MAX);
    if (rc)
        return rc;
    return zanir_links_check(reg, desc->skeleton, desc->material, desc->material_count,
                             ZANIREG_KIND_MATERIAL, ZANIREG_CLIP_MATERIAL_MAX);
}

static void zanir_sort_links(zanireg_handle *links, uint32_t count)
{
    for (uint32_t i = 1; i < count; ++i) {
        zanireg_handle key = links[i];
        uint32_t j = i;
        while (j > 0 && zanireg_handle_index(links[j - 1]) > zanireg_handle_index(key)) {
            links[j] = links[j - 1];
            j--;
        }
        links[j] = key;
    }
}

static void zanir_copy_links(zanireg_handle *dst, const zanireg_handle *src, uint32_t count,
                             uint32_t max)
{
    memcpy(dst, src, (size_t)count * sizeof *dst);
    memset(dst + count, 0, (max - count) * sizeof *dst);
    zanir_sort_links(dst, count);
}

void zanir_clip_fill(void *raw, const void *record)
{
    const struct zanireg_clip *desc = record;
    struct zanir_clip *slot = raw;
    slot->skeleton = desc->skeleton;
    slot->frames = desc->frames;
    slot->fps_milli = desc->fps_milli;
    slot->flags = desc->flags;
    slot->morph_count = (uint8_t)desc->morph_count;
    slot->material_count = (uint8_t)desc->material_count;
    slot->content = desc->content;
    zanir_hash_normalize(&slot->content);
    zanir_copy_links(slot->morph, desc->morph, desc->morph_count, ZANIREG_CLIP_MORPH_MAX);
    zanir_copy_links(slot->material, desc->material, desc->material_count,
                     ZANIREG_CLIP_MATERIAL_MAX);
}

static void zanir_clip_load(const void *raw, void *out_raw)
{
    const struct zanir_clip *slot = raw;
    struct zanireg_clip *out = out_raw;
    out->skeleton = slot->skeleton;
    out->frames = slot->frames;
    out->fps_milli = slot->fps_milli;
    out->flags = slot->flags;
    out->content = slot->content;
    out->morph_count = slot->morph_count;
    out->material_count = slot->material_count;
    memcpy(out->morph, slot->morph, sizeof out->morph);
    memcpy(out->material, slot->material, sizeof out->material);
}

/* ---- generic record entry points ---- */

static int zanir_add_record(struct zanireg *reg, enum zanireg_kind kind, const void *desc,
                            size_t bytes, zanireg_handle *out, zanir_check_fn check,
                            zanir_fill_fn fill)
{
    int rc = zanir_check(reg);
    if (rc)
        return rc;
    if (!desc || !out || zanir_aliases(reg, desc, bytes) || zanir_aliases(reg, out, sizeof *out))
        return ZANIREG_ERR_ARG;
    rc = check(reg, desc);
    if (rc)
        return rc;
    unsigned table = (unsigned)kind - 1;
    uint32_t index = zanir_acquire(reg, table);
    if (index == reg->cap[table])
        return ZANIREG_ERR_FULL;
    struct zanir_slot *slot = zanir_slot(reg, table, index);
    fill(slot, desc);
    *out = zanir_handle(kind, slot->generation, index);
    return ZANIREG_OK;
}

static int zanir_get_record(const struct zanireg *reg, zanireg_handle handle,
                            enum zanireg_kind kind, void *out, size_t bytes, zanir_load_fn load)
{
    int rc = zanir_check(reg);
    if (rc)
        return rc;
    if (!out || zanir_aliases(reg, out, bytes))
        return ZANIREG_ERR_ARG;
    const struct zanir_slot *slot = zanir_find(reg, handle, kind);
    if (!slot)
        return ZANIREG_ERR_HANDLE;
    load(slot, out);
    return ZANIREG_OK;
}

int zanireg_morph_add(struct zanireg *reg, const struct zanireg_morph *desc, zanireg_handle *out)
{
    return zanir_add_record(reg, ZANIREG_KIND_MORPH, desc, sizeof *desc, out, zanir_morph_check,
                            zanir_morph_fill);
}

int zanireg_morph_get(const struct zanireg *reg, zanireg_handle handle, struct zanireg_morph *out)
{
    return zanir_get_record(reg, handle, ZANIREG_KIND_MORPH, out, sizeof *out, zanir_morph_load);
}

int zanireg_material_add(struct zanireg *reg, const struct zanireg_material *desc,
                         zanireg_handle *out)
{
    return zanir_add_record(reg, ZANIREG_KIND_MATERIAL, desc, sizeof *desc, out,
                            zanir_material_check, zanir_material_fill);
}

int zanireg_material_get(const struct zanireg *reg, zanireg_handle handle,
                         struct zanireg_material *out)
{
    return zanir_get_record(reg, handle, ZANIREG_KIND_MATERIAL, out, sizeof *out,
                            zanir_material_load);
}

int zanireg_clip_add(struct zanireg *reg, const struct zanireg_clip *desc, zanireg_handle *out)
{
    return zanir_add_record(reg, ZANIREG_KIND_CLIP, desc, sizeof *desc, out, zanir_clip_check,
                            zanir_clip_fill);
}

int zanireg_clip_get(const struct zanireg *reg, zanireg_handle handle, struct zanireg_clip *out)
{
    return zanir_get_record(reg, handle, ZANIREG_KIND_CLIP, out, sizeof *out, zanir_clip_load);
}

int zanireg_remove(struct zanireg *reg, zanireg_handle handle)
{
    int rc = zanir_check(reg);
    if (rc)
        return rc;
    enum zanireg_kind kind = zanireg_handle_kind(handle);
    if (!zanir_find(reg, handle, kind))
        return ZANIREG_ERR_HANDLE;
    if (kind != ZANIREG_KIND_CLIP && zanir_dependent_count(reg, handle) != 0)
        return ZANIREG_ERR_REFERENCED;
    zanir_release(reg, (unsigned)kind - 1, zanireg_handle_index(handle));
    return ZANIREG_OK;
}
