/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static uint64_t slot(struct zshader_descriptor d)
{
    return (uint64_t)d.set << 32 | d.binding;
}

static bool valid_push(const struct zshader_layout *l)
{
    if (!l->push_size)
        return !l->push_offset && !l->push_stages;
    return l->push_stages && !(l->push_stages & ~l->stages) &&
           l->push_size <= UINT32_MAX - l->push_offset &&
           !((l->push_size | l->push_offset) & 3);
}

bool zs_layout_valid(const struct zshader_layout *l)
{
    if (!l->stages || l->stages > 255 || l->count > ZSHADER_MAX_BINDINGS || !valid_push(l))
        return false;
    for (uint32_t i = 0; i < l->count; ++i) {
        struct zshader_descriptor d = l->bindings[i];
        if (!d.type || d.type > ZSHADER_ACCELERATION_STRUCTURE || !d.count ||
            !d.stages || (d.stages & ~l->stages) ||
            (i && slot(l->bindings[i-1]) >= slot(d)))
            return false;
    }
    return true;
}

bool zs_insert(struct zshader_layout *l, struct zshader_descriptor d)
{
    uint32_t i = 0;
    while (i < l->count && slot(l->bindings[i]) < slot(d))
        ++i;
    struct zshader_descriptor *b = l->bindings+i;
    if (i < l->count && slot(*b) == slot(d)) {
        if (b->type != d.type || b->count != d.count || (b->stages & d.stages))
            return false;
        b->stages |= d.stages;
        return true;
    }
    if (l->count == ZSHADER_MAX_BINDINGS)
        return false;
    memmove(b+1, b, (l->count-i)*sizeof d);
    *b = d;
    ++l->count;
    return true;
}

static bool add_stage(struct zshader_layout *l, const struct zshader_layout *s)
{
    if (!zs_layout_valid(s) || (s->stages & (s->stages-1)) || (s->stages & l->stages))
        return false;
    l->stages |= s->stages;
    if (s->push_size) {
        uint32_t end = l->push_offset + l->push_size;
        if (!l->push_size || s->push_offset < l->push_offset)
            l->push_offset = s->push_offset;
        if (end < s->push_offset + s->push_size)
            end = s->push_offset + s->push_size;
        l->push_size = end - l->push_offset;
        l->push_stages |= s->push_stages;
    }
    for (uint32_t i = 0; i < s->count; ++i)
        if (!zs_insert(l, s->bindings[i]))
            return false;
    return true;
}

bool zshader_merge_stages(const struct zshader_module *modules, size_t count,
                          struct zshader_layout *out)
{
    if (!out)
        return false;
    *out = (struct zshader_layout){0};
    if (!modules || !count || count > 3)
        return false;
    struct zshader_layout l = {0};
    for (size_t i = 0; i < count; ++i)
        if (!add_stage(&l, &modules[i].layout))
            return false;
    switch (l.stages) {
    case ZSHADER_STAGE_VERT | ZSHADER_STAGE_FRAG:
    case ZSHADER_STAGE_TASK | ZSHADER_STAGE_MESH | ZSHADER_STAGE_FRAG:
    case ZSHADER_STAGE_COMP:
        *out = l;
        return true;
    default:
        return false;
    }
}
