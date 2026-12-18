/* SPDX-License-Identifier: Apache-2.0 */
/* purpose: Validate reflected bindings and select a bounded quality policy. */
#include "zrc_internal.h"

static bool stages(uint32_t mask)
{
    return mask != 0 && !(mask & ~(ZRC_VERTEX | ZRC_FRAGMENT | ZRC_COMPUTE));
}

static bool descriptors_valid(const zrc_schema *s)
{
    for (uint32_t i = 0; i < s->descriptors; ++i) {
        zrc_descriptor d = s->descriptor[i];
        if (!stages(d.stages) || (unsigned)d.kind > ZRC_SAMPLER)
            return false;
        if (d.stride % 4 || (d.stride != 0) != (d.kind <= ZRC_STORAGE))
            return false;
        for (uint32_t j = 0; j < i; ++j)
            if (d.set == s->descriptor[j].set && d.binding == s->descriptor[j].binding)
                return false;
    }
    return true;
}

static bool overlaps(uint32_t a, uint32_t n, uint32_t b, uint32_t m)
{
    return a <= b ? b - a < n : a - b < m;
}

static bool pushes_valid(const zrc_schema *s)
{
    for (uint32_t i = 0; i < s->pushes; ++i) {
        zrc_push p = s->push[i];
        if (!stages(p.stages) || !p.size || p.size % 4 || p.offset % 4 ||
            p.offset > UINT32_MAX - p.size)
            return false;
        for (uint32_t j = 0; j < i; ++j)
            if (overlaps(p.offset, p.size, s->push[j].offset, s->push[j].size))
                return false;
    }
    return true;
}

static bool attributes_valid(const zrc_schema *s)
{
    static const uint32_t width[] = {4, 8, 12, 16, 4};
    for (uint32_t i = 0; i < s->attributes; ++i) {
        zrc_attribute a = s->attribute[i];
        if ((unsigned)a.format > ZRC_U32 || a.stride % 4 || a.offset % 4 ||
            a.offset > a.stride || width[a.format] > a.stride - a.offset)
            return false;
        for (uint32_t j = 0; j < i; ++j) {
            zrc_attribute b = s->attribute[j];
            if (a.location == b.location)
                return false;
            if (a.binding != b.binding)
                continue;
            if (a.stride != b.stride ||
                overlaps(a.offset, width[a.format], b.offset, width[b.format]))
                return false;
        }
    }
    return true;
}

static bool valid(const zrc_schema *s)
{
    return s && s->descriptors <= ZRC_MAX_DESCRIPTORS && s->pushes <= ZRC_MAX_PUSH &&
           s->attributes <= ZRC_MAX_ATTRIBUTES && descriptors_valid(s) &&
           pushes_valid(s) && attributes_valid(s);
}

static bool has_descriptor(const zrc_schema *s, zrc_descriptor d)
{
    for (uint32_t i = 0; i < s->descriptors; ++i) {
        zrc_descriptor b = s->descriptor[i];
        if (d.set == b.set && d.binding == b.binding)
            return d.kind == b.kind && d.stride == b.stride && d.stages == b.stages;
    }
    return false;
}

static bool has_push(const zrc_schema *s, zrc_push p)
{
    for (uint32_t i = 0; i < s->pushes; ++i) {
        zrc_push b = s->push[i];
        if (p.offset == b.offset)
            return p.size == b.size && p.stages == b.stages;
    }
    return false;
}

static bool has_attribute(const zrc_schema *s, zrc_attribute a)
{
    for (uint32_t i = 0; i < s->attributes; ++i) {
        zrc_attribute b = s->attribute[i];
        if (a.location == b.location)
            return a.binding == b.binding && a.offset == b.offset &&
                   a.stride == b.stride && a.format == b.format;
    }
    return false;
}

bool zrc_compatible(const zrc_schema *shader, const zrc_schema *pipeline)
{
    if (!valid(shader) || !valid(pipeline) || shader->descriptors != pipeline->descriptors ||
        shader->pushes != pipeline->pushes || shader->attributes != pipeline->attributes)
        return false;
    for (uint32_t i = 0; i < shader->descriptors; ++i)
        if (!has_descriptor(pipeline, shader->descriptor[i]))
            return false;
    for (uint32_t i = 0; i < shader->pushes; ++i)
        if (!has_push(pipeline, shader->push[i]))
            return false;
    for (uint32_t i = 0; i < shader->attributes; ++i)
        if (!has_attribute(pipeline, shader->attribute[i]))
            return false;
    return true;
}

static zrc_tier choose(const zrc_caps *c)
{
    if (!c->reversed_z || c->vram_mb < 2048 || c->max_texture_dim < 2048)
        return TIER_LOW_FALLBACK;
    if (!c->fp16 || !c->bindless || c->vram_mb < 6144 || c->max_texture_dim < 4096)
        return TIER_MEDIUM_RASTER;
    if (!c->hw_rt || !c->mesh_shader || c->vram_mb < 12288 || c->max_texture_dim < 8192)
        return TIER_HIGH_HYBRID;
    return TIER_ULTRA_RT;
}

bool zrc_select(const zrc_caps *caps, zrc_budget *out)
{
    if (!zrc_disjoint(caps, sizeof *caps, out, sizeof *out) ||
        !caps->vram_mb || !caps->max_texture_dim)
        return false;
    zrc_tier tier = choose(caps);
    uint32_t frame = 256u << tier, shadow = 1024u << tier;
    if (frame > caps->vram_mb)
        frame = caps->vram_mb;
    while (shadow > caps->max_texture_dim)
        shadow /= 2;
    *out = (zrc_budget){
        .tier = tier, .frame_mb = frame, .shadow_px = shadow,
        .probe_px = shadow >= 16 ? shadow / 16 : 1,
        .reflection_px = shadow >= 4 ? shadow / 4 : 1,
        .reversed_z = caps->reversed_z,
        .fp16 = tier >= TIER_HIGH_HYBRID, .bindless = tier >= TIER_HIGH_HYBRID,
        .hw_rt = tier >= TIER_HIGH_HYBRID && caps->hw_rt,
        .mesh_shader = tier == TIER_ULTRA_RT
    };
    return true;
}
