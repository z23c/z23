/* SPDX-License-Identifier: Apache-2.0 */
#include "gltf_internal.h"
#include <float.h>
static_assert(sizeof(float) == 4 && FLT_MANT_DIG == 24 && FLT_MAX_EXP == 128);
static uint32_t width(uint32_t type)
{
    switch (type) {
    case ZASSETIO_BYTE:
    case ZASSETIO_UBYTE:
        return 1;
    case ZASSETIO_SHORT:
    case ZASSETIO_USHORT:
        return 2;
    case ZASSETIO_UINT:
    case ZASSETIO_FLOAT:
        return 4;
    default:
        return 0;
    }
}
static bool valid_view(const Scene *s, const Accessor *a)
{
    if (!s->bin || !s->data.views || a->view >= s->count.views || !a->count)
        return false;
    const struct zassetio_gltf_view *v = &s->data.views[a->view];
    if (v->offset > s->bin_length || v->length > s->bin_length - v->offset || a->offset > v->length)
        return false;
    if (v->stride && (v->stride % 4 || v->stride > 252))
        return false;
    return (a->components >= 1 && a->components <= 4) || a->components == 16;
}
bool zio_layout(const Scene *s, const Accessor *a)
{
    uint32_t w = width(a->component_type);
    if (!w || !valid_view(s, a) || (a->normalized && w == 4))
        return false;
    const struct zassetio_gltf_view *v = &s->data.views[a->view];
    uint32_t size = w * a->components, step = v->stride ? v->stride : size;
    uint32_t left = v->length - a->offset;
    return !(a->offset % w) && !(v->offset % w) && step >= size && left >= size &&
           a->count - 1 <= (left - size) / step;
}
static const uint8_t *element(const Scene *s, const Accessor *a, uint32_t i)
{
    const struct zassetio_gltf_view *v = s->data.views + a->view;
    size_t step = v->stride ? v->stride : width(a->component_type) * a->components;
    return s->bin + v->offset + a->offset + i * step;
}
static uint32_t bits(const uint8_t *b, uint32_t w)
{
    if (w == 4)
        return zio_word(b);
    if (w == 2)
        return b[0] | (uint32_t)b[1] << 8;
    return *b;
}
static bool decode(const uint8_t *b, const Accessor *a, float *out)
{
    uint32_t w = width(a->component_type), u = bits(b, w);
    if (a->component_type == ZASSETIO_FLOAT) {
        if ((u & 0x7f800000) == 0x7f800000)
            return false;
        memcpy(out, &u, 4);
    } else if (a->component_type == ZASSETIO_BYTE || a->component_type == ZASSETIO_SHORT) {
        int sign = w == 1 ? 128 : 32768;
        int x = (int)u >= sign ? (int)u - 2 * sign : (int)u;
        *out = a->normalized ? (x == -sign ? -1.0f : (float)x / (sign - 1)) : (float)x;
    } else {
        *out = a->normalized ? (float)u / (w == 1 ? 255 : 65535) : (float)u;
    }
    return true;
}
static const Accessor *lookup(const Scene *s, uint32_t id)
{
    if (!s || !s->data.accessors || id >= s->count.accessors)
        return NULL;
    const Accessor *a = s->data.accessors + id;
    return zio_layout(s, a) ? a : NULL;
}
bool zassetio_gltf_read_floats(const Scene *s, uint32_t id, float *dst, size_t cap)
{
    const Accessor *a = lookup(s, id);
    if (!a || !dst || cap > SIZE_MAX / sizeof *dst || a->count > cap / a->components)
        return false;
    for (uint32_t i = 0; i < a->count; i++) {
        const uint8_t *b = element(s, a, i);
        for (uint32_t j = 0; j < a->components; j++)
            if (!decode(b + j * width(a->component_type), a, dst++))
                return false;
    }
    return true;
}
static bool indices(const Accessor *a)
{
    return a->components == 1 && !a->normalized &&
           (a->component_type == ZASSETIO_UBYTE || a->component_type == ZASSETIO_USHORT ||
            a->component_type == ZASSETIO_UINT);
}
bool zassetio_gltf_read_indices(const Scene *s, uint32_t id, uint32_t *dst, size_t cap)
{
    const Accessor *a = lookup(s, id);
    if (!a || !dst || !indices(a) || cap > SIZE_MAX / sizeof *dst || a->count > cap)
        return false;
    for (uint32_t i = 0; i < a->count; i++)
        dst[i] = bits(element(s, a, i), width(a->component_type));
    return true;
}
static bool finite_values(const Scene *s, const Accessor *a)
{
    if (a->component_type != ZASSETIO_FLOAT)
        return true;
    float x;
    for (uint32_t i = 0; i < a->count; i++) {
        const uint8_t *b = element(s, a, i);
        for (uint32_t j = 0; j < a->components; j++)
            if (!decode(b + j * 4, a, &x))
                return false;
    }
    return true;
}
static bool times(const Scene *s, const Accessor *a)
{
    if (a->component_type != ZASSETIO_FLOAT || a->components != 1 || s->data.views[a->view].stride)
        return false;
    float last = -1, x;
    for (uint32_t i = 0; i < a->count; i++) {
        if (!decode(element(s, a, i), a, &x) || x < 0 || x <= last)
            return false;
        last = x;
    }
    return true;
}
static bool draw(const Scene *s, const Primitive *p)
{
    uint32_t vertices = s->data.accessors[p->position].count, n = vertices;
    if (p->indices != NONE) {
        const Accessor *a = s->data.accessors + p->indices;
        if (!indices(a) || s->data.views[a->view].stride)
            return false;
        n = a->count;
        uint32_t w = width(a->component_type);
        for (uint32_t i = 0; i < n; i++) {
            uint32_t ix = bits(element(s, a, i), w);
            if (ix >= vertices || ix == (UINT32_MAX >> (32 - w * 8)))
                return false;
        }
    }
    static const uint32_t minimum[] = {1, 2, 2, 2, 3, 3, 3};
    return n >= minimum[p->mode] && (p->mode != 1 || n % 2 == 0) && (p->mode != 4 || n % 3 == 0);
}
static bool skin_indices(const Scene *s, const Node *n)
{
    if (n->skin == NONE)
        return true;
    const struct zassetio_gltf_mesh *m = s->data.meshes + n->mesh;
    uint32_t count = s->data.skins[n->skin].joint_count;
    for (uint32_t j = 0; j < m->primitive_count; j++) {
        const Primitive *p = s->data.primitives + m->first_primitive + j;
        if (p->joints_0 == NONE)
            return false;
        const Accessor *a = s->data.accessors + p->joints_0;
        uint32_t w = width(a->component_type);
        for (uint32_t i = 0; i < a->count; i++) {
            const uint8_t *b = element(s, a, i);
            for (unsigned k = 0; k < 4; k++)
                if (bits(b + k * w, w) >= count)
                    return false;
        }
    }
    return true;
}
bool zio_validate(const Scene *s)
{
    for (uint32_t i = 0; i < s->count.nodes; i++)
        if (!skin_indices(s, s->data.nodes + i))
            return false;
    for (uint32_t i = 0; i < s->count.accessors; i++)
        if (!finite_values(s, s->data.accessors + i))
            return false;
    for (uint32_t i = 0; i < s->count.primitives; i++)
        if (!draw(s, s->data.primitives + i))
            return false;
    for (uint32_t i = 0; i < s->count.samplers; i++)
        if (!times(s, s->data.accessors + s->data.samplers[i].input))
            return false;
    return true;
}
