/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static uint64_t key(const unsigned char *p, size_t size)
{
    unsigned char digest[32];
    zs_sha3(p, size, digest);
    uint64_t value = zs_read(digest, 8);
    return value ? value : 1;
}

uint64_t zshader_variant_key(uint64_t shader_key, uint64_t features)
{
    unsigned char bytes[20] = "VAR1";
    zs_write(bytes+4, shader_key, 8);
    zs_write(bytes+12, features, 8);
    return shader_key ? key(bytes, sizeof bytes) : 0;
}

static bool order(const struct zshader_pipeline *s, uint32_t *indices)
{
    for (uint32_t i = 0; i < s->attribute_count; ++i) {
        uint32_t j = i, loc = s->attributes[i].location;
        while (j && s->attributes[indices[j-1]].location > loc) {
            indices[j] = indices[j-1];
            --j;
        }
        if (j && s->attributes[indices[j-1]].location == loc)
            return false;
        indices[j] = i;
    }
    return true;
}

static void emit(unsigned char **p, uint32_t value)
{
    zs_write(*p, value, 4);
    *p += 4;
}

uint64_t zshader_pso_key(const struct zshader_pipeline *s)
{
    uint32_t indices[ZSHADER_MAX_ATTRIBUTES];
    if (!s || !s->shader_key || s->attribute_count > ZSHADER_MAX_ATTRIBUTES ||
        s->target_count > ZSHADER_MAX_TARGETS || !zs_layout_valid(&s->layout) ||
        !order(s, indices))
        return 0;
    unsigned char bytes[4*(18 + ZSHADER_MAX_TARGETS + 6*ZSHADER_MAX_ATTRIBUTES +
                           5*ZSHADER_MAX_BINDINGS)] = "KEY1";
    zs_write(bytes+4, s->shader_key, 8);
    zs_write(bytes+12, s->features, 8);
    unsigned char *p = bytes+20;
    emit(&p, s->blend);
    emit(&p, s->depth);
    emit(&p, s->raster);
    emit(&p, s->topology);
    emit(&p, s->samples);
    emit(&p, s->depth_format);
    emit(&p, s->target_count);
    for (uint32_t i = 0; i < s->target_count; ++i)
        emit(&p, s->formats[i]);
    emit(&p, s->attribute_count);
    for (uint32_t i = 0; i < s->attribute_count; ++i) {
        struct zshader_attribute a = s->attributes[indices[i]];
        emit(&p, a.location);
        emit(&p, a.binding);
        emit(&p, a.format);
        emit(&p, a.offset);
        emit(&p, a.stride);
        emit(&p, a.divisor);
    }
    const struct zshader_layout *l = &s->layout;
    emit(&p, l->stages);
    emit(&p, l->push_offset);
    emit(&p, l->push_size);
    emit(&p, l->push_stages);
    emit(&p, l->count);
    for (uint32_t i = 0; i < l->count; ++i) {
        struct zshader_descriptor d = l->bindings[i];
        emit(&p, d.set);
        emit(&p, d.binding);
        emit(&p, d.type);
        emit(&p, d.count);
        emit(&p, d.stages);
    }
    return key(bytes, (size_t)(p-bytes));
}
