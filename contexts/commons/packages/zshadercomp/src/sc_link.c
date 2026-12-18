/* SPDX-License-Identifier: Apache-2.0 */
#include "zsc_internal.h"

static bool valid_list(const void *items, size_t n)
{
    return n <= ZSC_MAX_ITEMS && (!n || items);
}

static uint64_t limit(zsc_varying v)
{
    return (uint64_t)v.location + (v.type == ZSC_MAT4 ? 4 : 1);
}

static enum zsc_status varyings(const zsc_varying *v, size_t n)
{
    if (!valid_list(v, n))
        return ZSC_ERR_INVALID;
    for (size_t i = 0; i < n; ++i) {
        if (!zsc_valid_type(v[i].type))
            return ZSC_ERR_TYPE;
        if (limit(v[i]) > (uint64_t)UINT32_MAX + 1)
            return ZSC_ERR_LOCATION;
        for (size_t j = 0; j < i; ++j)
            if (v[i].location < limit(v[j]) && v[j].location < limit(v[i]))
                return ZSC_ERR_DUPLICATE;
    }
    return ZSC_OK;
}

static enum zsc_status match_inputs(const zsc_pipeline *p)
{
    for (size_t i = 0; i < p->input_count; ++i) {
        size_t j = 0;
        while (j < p->output_count && p->outputs[j].location != p->inputs[i].location)
            ++j;
        if (j == p->output_count)
            return ZSC_ERR_LOCATION;
        if (p->outputs[j].type != p->inputs[i].type)
            return ZSC_ERR_TYPE;
    }
    return ZSC_OK;
}

static bool same_slot(zsc_binding a, zsc_binding b)
{
    return a.set == b.set && a.binding == b.binding;
}

static bool covers(uint32_t mask, uint32_t required)
{
    return required && (required & mask) == required;
}

static enum zsc_status validate_bindings(zsc_resources r, uint32_t stages)
{
    if (!valid_list(r.bindings, r.binding_count) || !valid_list(r.pushes, r.push_count))
        return ZSC_ERR_INVALID;
    for (size_t i = 0; i < r.binding_count; ++i) {
        zsc_binding b = r.bindings[i];
        if ((unsigned)b.kind > ZSC_IMAGE || !covers(stages, b.stage_mask))
            return ZSC_ERR_BINDING;
        for (size_t j = 0; j < i; ++j)
            if (same_slot(b, r.bindings[j]))
                return ZSC_ERR_DUPLICATE;
    }
    return ZSC_OK;
}

static enum zsc_status validate(zsc_resources r, uint32_t stages)
{
    enum zsc_status s = validate_bindings(r, stages);
    if (s != ZSC_OK)
        return s;
    for (size_t i = 0; i < r.push_count; ++i) {
        zsc_push a = r.pushes[i];
        if (!covers(stages, a.stage_mask) || !a.size || (a.offset | a.size) % 4 ||
            a.size > 128 || a.offset > 128 - a.size)
            return ZSC_ERR_PUSH;
        for (size_t j = 0; j < i; ++j) {
            zsc_push b = r.pushes[j];
            if (a.offset < b.offset + b.size && b.offset < a.offset + a.size)
                return ZSC_ERR_PUSH;
        }
    }
    return ZSC_OK;
}

static bool has_binding(zsc_resources r, zsc_binding b)
{
    for (size_t i = 0; i < r.binding_count; ++i) {
        zsc_binding t = r.bindings[i];
        if (same_slot(t, b) && t.kind == b.kind && covers(t.stage_mask, b.stage_mask))
            return true;
    }
    return false;
}

static bool has_push(zsc_resources r, zsc_push a)
{
    for (size_t i = 0; i < r.push_count; ++i) {
        zsc_push t = r.pushes[i];
        if (t.offset <= a.offset && t.offset + t.size >= a.offset + a.size &&
            covers(t.stage_mask, a.stage_mask))
            return true;
    }
    return false;
}

static enum zsc_status resources(const zsc_pipeline *p)
{
    enum zsc_status s = validate(p->required, p->stages);
    if (s != ZSC_OK)
        return s;
    s = validate(p->target, ZSC_VERTEX | ZSC_FRAGMENT | ZSC_COMPUTE);
    if (s != ZSC_OK)
        return s;
    for (size_t i = 0; i < p->required.binding_count; ++i)
        if (!has_binding(p->target, p->required.bindings[i]))
            return ZSC_ERR_BINDING;
    for (size_t i = 0; i < p->required.push_count; ++i)
        if (!has_push(p->target, p->required.pushes[i]))
            return ZSC_ERR_PUSH;
    return ZSC_OK;
}

enum zsc_status zsc_link(const zsc_pipeline *p)
{
    if (!p)
        return ZSC_ERR_INVALID;
    if (p->stages == ZSC_COMPUTE)
        return p->input_count || p->output_count ? ZSC_ERR_INVALID : resources(p);
    if (p->stages != (ZSC_VERTEX | ZSC_FRAGMENT))
        return ZSC_ERR_INVALID;
    enum zsc_status s = varyings(p->outputs, p->output_count);
    if (s == ZSC_OK)
        s = varyings(p->inputs, p->input_count);
    if (s == ZSC_OK)
        s = match_inputs(p);
    return s == ZSC_OK ? resources(p) : s;
}
