/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Dependency enumeration: what a record needs, and what needs a record. */
#include "zanireg_internal.h"

/* Handle sink that always counts and writes only what fits. */
struct zanir_sink {
    zanireg_handle *handles;
    size_t cap;
    size_t count;
};

static void zanir_sink_put(struct zanir_sink *sink, zanireg_handle handle)
{
    if (sink->count < sink->cap)
        sink->handles[sink->count] = handle;
    sink->count++;
}

static int zanir_sink_open(const struct zanireg *reg, zanireg_handle handle,
                           zanireg_handle *out, size_t cap, size_t *count, struct zanir_sink *sink)
{
    int rc = zanir_check(reg);
    if (rc)
        return rc;
    if (!count || (!out && cap) || cap > SIZE_MAX / sizeof(zanireg_handle))
        return ZANIREG_ERR_ARG;
    if (zanir_aliases(reg, count, sizeof *count)
        || zanir_aliases(reg, out, cap * sizeof(zanireg_handle)))
        return ZANIREG_ERR_ARG;
    if (!zanir_find(reg, handle, zanireg_handle_kind(handle)))
        return ZANIREG_ERR_HANDLE;
    *sink = (struct zanir_sink){ .handles = out, .cap = cap, .count = 0 };
    return ZANIREG_OK;
}

static int zanir_sink_close(const struct zanir_sink *sink, size_t *count)
{
    *count = sink->count;
    return sink->count <= sink->cap ? ZANIREG_OK : ZANIREG_ERR_NOSPACE;
}

/* Morph-target sets (table 1) or material-binding slots (table 2) that rest
 * on `skeleton`, in ascending slot order. */
static void zanir_put_bound(const struct zanireg *reg, unsigned table, zanireg_handle skeleton,
                            struct zanir_sink *sink)
{
    for (uint32_t index = 0; index < reg->cap[table]; ++index) {
        const struct zanir_bound *slot = (const struct zanir_bound *)zanir_cslot(reg, table, index);
        if (slot->slot.live == 1 && slot->skeleton == skeleton)
            zanir_sink_put(sink, zanir_handle((enum zanireg_kind)(table + 1), slot->slot.generation,
                                              index));
    }
}

static bool zanir_clip_names(const struct zanir_clip *clip, enum zanireg_kind kind,
                             zanireg_handle target)
{
    if (kind == ZANIREG_KIND_SKELETON)
        return clip->skeleton == target;
    const zanireg_handle *links = clip->morph;
    uint8_t count = clip->morph_count;
    if (kind == ZANIREG_KIND_MATERIAL) {
        links = clip->material;
        count = clip->material_count;
    }
    for (uint8_t i = 0; i < count; ++i)
        if (links[i] == target)
            return true;
    return false;
}

/* Clips in ascending slot order that name a record of `kind`. */
static void zanir_put_naming_clips(const struct zanireg *reg, enum zanireg_kind kind,
                                   zanireg_handle target, struct zanir_sink *sink)
{
    for (uint32_t index = 0; index < reg->cap[3]; ++index) {
        const struct zanir_clip *clip = (const struct zanir_clip *)zanir_cslot(reg, 3, index);
        if (clip->slot.live == 1 && zanir_clip_names(clip, kind, target))
            zanir_sink_put(sink, zanir_handle(ZANIREG_KIND_CLIP, clip->slot.generation, index));
    }
}

int zanireg_deps(const struct zanireg *reg, zanireg_handle handle, zanireg_handle *out,
                 size_t cap, size_t *count)
{
    struct zanir_sink sink;
    int rc = zanir_sink_open(reg, handle, out, cap, count, &sink);
    if (rc)
        return rc;
    enum zanireg_kind kind = zanireg_handle_kind(handle);
    if (kind == ZANIREG_KIND_MORPH || kind == ZANIREG_KIND_MATERIAL) {
        const struct zanir_bound *bound = (const struct zanir_bound *)zanir_find(reg, handle, kind);
        zanir_sink_put(&sink, bound->skeleton);
    }
    if (kind == ZANIREG_KIND_CLIP) {
        const struct zanir_clip *clip = (const struct zanir_clip *)zanir_find(reg, handle, kind);
        zanir_sink_put(&sink, clip->skeleton);
        for (uint8_t i = 0; i < clip->morph_count; ++i)
            zanir_sink_put(&sink, clip->morph[i]);
        for (uint8_t i = 0; i < clip->material_count; ++i)
            zanir_sink_put(&sink, clip->material[i]);
    }
    if (kind == ZANIREG_KIND_SKELETON) {
        zanir_put_bound(reg, 1, handle, &sink);
        zanir_put_bound(reg, 2, handle, &sink);
    }
    return zanir_sink_close(&sink, count);
}

int zanireg_dependents(const struct zanireg *reg, zanireg_handle handle, zanireg_handle *out,
                       size_t cap, size_t *count)
{
    struct zanir_sink sink;
    int rc = zanir_sink_open(reg, handle, out, cap, count, &sink);
    if (rc)
        return rc;
    enum zanireg_kind kind = zanireg_handle_kind(handle);
    if (kind == ZANIREG_KIND_SKELETON) {
        zanir_put_bound(reg, 1, handle, &sink);
        zanir_put_bound(reg, 2, handle, &sink);
    }
    if (kind != ZANIREG_KIND_CLIP)
        zanir_put_naming_clips(reg, kind, handle, &sink);
    return zanir_sink_close(&sink, count);
}

size_t zanir_dependent_count(const struct zanireg *reg, zanireg_handle handle)
{
    size_t count = 0;
    (void)zanireg_dependents(reg, handle, NULL, 0, &count);
    return count;
}
