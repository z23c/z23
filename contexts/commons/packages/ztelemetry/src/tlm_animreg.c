/* SPDX-License-Identifier: Apache-2.0 */
#include "ztlm_internal.h"
#include <math.h>

static bool valid(const ztlm_registry *reg)
{
    return reg && reg->slots && reg->cap && reg->cap <= UINT32_MAX &&
           reg->cap <= SIZE_MAX / sizeof *reg->slots;
}

bool ztlm_registry_init(ztlm_registry *reg, ztlm_slot *slots, size_t cap)
{
    ztlm_registry candidate = { slots, cap };
    if (!reg || !valid(&candidate))
        return false;
    for (size_t i = 0; i < cap; ++i)
        slots[i] = (ztlm_slot){ .generation = 1 };
    *reg = candidate;
    return true;
}

const ztlm_resource *ztlm_lookup(const ztlm_registry *reg, ztlm_handle h)
{
    if (!valid(reg) || h.index >= reg->cap || !h.generation)
        return NULL;
    const ztlm_slot *s = &reg->slots[h.index];
    if (s->generation != h.generation || s->resource.kind == ZTLM_EMPTY)
        return NULL;
    return &s->resource;
}

static bool acceptable(const ztlm_registry *reg, const ztlm_resource *r)
{
    const ztlm_resource *parent;
    switch (r->kind) {
    case ZTLM_SKELETON:
        return r->joint_count > 0;
    case ZTLM_CLIP:
        parent = ztlm_lookup(reg, r->clip.skeleton);
        return parent && parent->kind == ZTLM_SKELETON &&
               parent->joint_count == r->clip.joint_count &&
               isfinite(r->clip.duration_s) && r->clip.duration_s > 0;
    case ZTLM_MORPH:
        return r->target_count > 0;
    case ZTLM_MATERIAL:
        parent = ztlm_lookup(reg, r->binding.morph);
        return parent && parent->kind == ZTLM_MORPH;
    default:
        return false;
    }
}

bool ztlm_insert(ztlm_registry *reg, const ztlm_resource *r, ztlm_handle *out)
{
    if (!valid(reg) || !r || !out || !acceptable(reg, r))
        return false;
    for (size_t i = 0; i < reg->cap; ++i) {
        ztlm_slot *s = &reg->slots[i];
        if (s->resource.kind == ZTLM_EMPTY && s->generation) {
            s->resource = *r;
            *out = (ztlm_handle){ (uint32_t)i, s->generation };
            return true;
        }
    }
    return false;
}

static bool references(const ztlm_resource *r, ztlm_handle h)
{
    ztlm_handle ref;
    if (r->kind == ZTLM_CLIP)
        ref = r->clip.skeleton;
    else if (r->kind == ZTLM_MATERIAL)
        ref = r->binding.morph;
    else
        return false;
    return ref.index == h.index && ref.generation == h.generation;
}

bool ztlm_remove(ztlm_registry *reg, ztlm_handle h)
{
    if (!ztlm_lookup(reg, h))
        return false;
    for (size_t i = 0; i < reg->cap; ++i)
        if (references(&reg->slots[i].resource, h))
            return false;
    ztlm_slot *s = &reg->slots[h.index];
    s->resource = (ztlm_resource){0};
    /* Retire exhausted slots so stale handles cannot become valid again. */
    s->generation = h.generation == UINT32_MAX ? 0 : h.generation + 1;
    return true;
}
