/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static uint32_t length_of(const struct parser *v, instruction array)
{
    instruction n = v->ids[arg(array, 3)].def;
    if (opcode(n) != 43 || words(n) != 4)
        return 0;
    instruction type = v->ids[arg(n, 1)].def;
    if (opcode(type) != 21 || arg(type, 2) != 32 ||
        (arg(type, 3) && arg(n, 3) > INT32_MAX))
        return 0;
    return arg(n, 3);
}

static uint32_t image_kind(instruction image)
{
    unsigned dim = arg(image, 3), sampled = arg(image, 7);
    if (sampled != 1 && sampled != 2)
        return 0;
    if (dim == 6)
        return sampled == 2 ? ZSHADER_INPUT_ATTACHMENT : 0;
    if (dim == 5)
        return sampled == 1 ? ZSHADER_UNIFORM_TEXEL_BUFFER : ZSHADER_STORAGE_TEXEL_BUFFER;
    if (dim > 5)
        return 0;
    return sampled == 1 ? ZSHADER_SAMPLED_IMAGE : ZSHADER_STORAGE_IMAGE;
}

static uint32_t descriptor_type(const struct parser *v, unsigned id, unsigned storage)
{
    const struct symbol *s = &v->ids[id];
    unsigned op = opcode(s->def);
    if (storage == 12)
        return op == 30 && s->block ? ZSHADER_STORAGE_BUFFER : 0;
    if (storage == 2 && op == 30)
        return s->buffer ? ZSHADER_STORAGE_BUFFER : s->block ? ZSHADER_UNIFORM_BUFFER : 0;
    if (storage != 0)
        return 0;
    switch (op) {
    case 25: return image_kind(s->def);
    case 26: return ZSHADER_SAMPLER;
    case 27: return ZSHADER_COMBINED_IMAGE_SAMPLER;
    case 5341: return ZSHADER_ACCELERATION_STRUCTURE;
    default: return 0;
    }
}

static bool descriptor(struct parser *v, unsigned id, unsigned type, unsigned storage)
{
    struct zshader_layout *l = &v->result.layout;
    struct symbol *s = &v->ids[id];
    if (!s->has_set || !s->has_binding)
        return false;
    uint32_t count = 1;
    while (opcode(v->ids[type].def) == 28) {
        instruction array = v->ids[type].def;
        uint32_t n = length_of(v, array);
        if (!n || count > UINT32_MAX/n || !v->budget)
            return false;
        --v->budget;
        count *= n;
        type = arg(array, 2);
    }
    uint32_t kind = descriptor_type(v, type, storage);
    struct zshader_descriptor d = {s->set, s->binding, kind, count, l->stages};
    if (!kind || !zs_insert(l, d))
        return false;
    struct zshader_reflection *r = &v->result.reflection;
    size_t i = r->binding_count++;
    while (i && (l->bindings[i].set != d.set || l->bindings[i].binding != d.binding)) {
        r->bindings[i] = r->bindings[i-1];
        --i;
    }
    r->bindings[i] = (struct zshader_binding){d.set, d.binding, id};
    return true;
}

static uint32_t extent(struct parser *, unsigned, unsigned, uint32_t *);

struct member_layout {
    uint32_t offset, stride;
    bool row, column;
};

static struct member_layout member_info(const struct parser *v, unsigned id, unsigned index)
{
    struct member_layout m = {.offset = UINT32_MAX};
    for (unsigned j = 0; j < v->member_count; ++j) {
        instruction d = v->members[j];
        if (arg(d, 1) != id || arg(d, 2) != index)
            continue;
        switch (arg(d, 3)) {
        case 4: m.row = true; break;
        case 5: m.column = true; break;
        case 7: m.stride = arg(d, 4); break;
        case 35: m.offset = arg(d, 4); break;
        }
    }
    return m;
}

static uint32_t matrix_size(struct parser *v, instruction p, struct member_layout m)
{
    instruction vector = v->ids[arg(p, 2)].def;
    if (opcode(vector) != 23 || m.row == m.column || !m.stride)
        return 0;
    instruction scalar_type = v->ids[arg(vector, 2)].def;
    if (opcode(scalar_type) != 22)
        return 0;
    uint32_t rows = arg(vector, 3), cols = arg(p, 3);
    uint32_t count = m.row ? rows : cols;
    uint32_t width = m.row ? cols : rows;
    if (width > 4 || count > 4 || !width || !count)
        return 0;
    uint32_t size = width * (arg(scalar_type, 2)/8);
    if (size > m.stride || count-1 > (UINT32_MAX-size)/m.stride)
        return 0;
    return (count-1)*m.stride + size;
}

static uint32_t structure(struct parser *v, instruction p, unsigned depth, uint32_t *first)
{
    uint32_t end = 0;
    *first = UINT32_MAX;
    for (unsigned i = 2; i < words(p); ++i) {
        struct member_layout m = member_info(v, arg(p, 1), i-2);
        unsigned type = arg(p, i);
        instruction t = v->ids[type].def;
        uint32_t unused;
        uint32_t size = opcode(t) == 24 ? matrix_size(v, t, m) :
                        extent(v, type, depth+1, &unused);
        if (!size || m.offset < end || size > UINT32_MAX-m.offset)
            return 0;
        if (m.offset < *first)
            *first = m.offset;
        end = m.offset+size;
    }
    return end;
}

static uint32_t extent(struct parser *v, unsigned id, unsigned depth, uint32_t *first)
{
    if (depth > 16 || !v->budget)
        return 0;
    --v->budget;
    instruction p = v->ids[id].def;
    unsigned op = opcode(p);
    if (op == 30)
        return structure(v, p, depth, first);
    if (op == 21 || op == 22)
        return arg(p, 2)/8;
    if (op != 23 && op != 28)
        return 0;
    uint32_t size = extent(v, arg(p, 2), depth+1, first);
    uint32_t stride = op == 23 ? size : v->ids[id].stride;
    uint32_t n = op == 23 ? arg(p, 3) : length_of(v, p);
    if (!size || stride < size || !n || n-1 > (UINT32_MAX-size)/stride)
        return 0;
    return (n-1)*stride + size;
}

static bool variable(struct parser *v, unsigned id)
{
    struct symbol *s = &v->ids[id];
    instruction p = s->def, ptr = v->ids[arg(p, 1)].def;
    unsigned storage = arg(p, 3);
    if (opcode(ptr) != 32 || arg(ptr, 2) != storage)
        return false;
    unsigned type = arg(ptr, 3);
    if (storage == 0 || storage == 2 || storage == 12)
        return descriptor(v, id, type, storage);
    if (s->has_set || s->has_binding)
        return false;
    if (storage != 9)
        return true;
    struct zshader_layout *l = &v->result.layout;
    if (l->push_size || !v->ids[type].block)
        return false;
    uint32_t end = extent(v, type, 0, &l->push_offset);
    if (end <= l->push_offset)
        return false;
    l->push_size = end-l->push_offset;
    l->push_stages = l->stages;
    return true;
}

static bool member_valid(const struct parser *v, unsigned i)
{
    instruction m = v->members[i], p = v->ids[arg(m, 1)].def;
    if (opcode(p) != 30 || arg(m, 2) >= words(p)-2)
        return false;
    for (unsigned j = 0; j < i; ++j)
        if (!memcmp(m+4, v->members[j]+4, 12))
            return false;
    return true;
}

static bool scalar(instruction p)
{
    unsigned width = arg(p, 2);
    if (opcode(p) == 21) {
        if (arg(p, 3) > 1)
            return false;
        if (width == 8)
            return true;
    }
    return width == 16 || width == 32 || width == 64;
}

static bool typed_value(instruction p, unsigned type)
{
    unsigned op = opcode(p);
    bool value = op == 12 || (op >= 41 && op <= 46) || op == 55 || op == 57 ||
                 op == 61 || (op >= 79 && op <= 191) || op == 245;
    return value && arg(p, 1) == type;
}

static bool arithmetic(const struct parser *v, instruction p)
{
    unsigned op = opcode(p), type = arg(p, 1);
    instruction component = v->ids[type].def;
    if (opcode(component) == 23)
        component = v->ids[arg(component, 2)].def;
    bool floating = op == 129 || op == 131 || op == 133 || op == 136 || op >= 140;
    return opcode(component) == (floating ? 22u : 21u) &&
           typed_value(v->ids[arg(p, 3)].def, type) &&
           typed_value(v->ids[arg(p, 4)].def, type);
}

static bool valid_children(const struct parser *v, instruction p)
{
    unsigned op = opcode(p);
    unsigned start = op == 32 ? 3 : 2;
    unsigned stop = op == 30 || op == 33 ? words(p) : start+1;
    for (unsigned i = start; i < stop; ++i) {
        instruction child = v->ids[arg(p, i)].def;
        unsigned kind = opcode(child);
        if (op == 33 && i == 2 && kind == 19)
            continue;
        if (!child || child >= p || ((kind < 20 || kind > 32) && kind != 5341))
            return false;
    }
    return true;
}

static bool valid_type(const struct parser *v, instruction p)
{
    unsigned op = opcode(p);
    if (op == 27)
        return opcode(v->ids[arg(p, 2)].def) == 25;
    if (op == 21 || op == 22)
        return scalar(p);
    if (op == 23 || op == 24) {
        unsigned base = opcode(v->ids[arg(p, 2)].def);
        if (arg(p, 3) < 2 || arg(p, 3) > 4)
            return false;
        return op == 24 ? base == 23 : base >= 20 && base <= 22;
    }
    if (op == 43) {
        instruction t = v->ids[arg(p, 1)].def;
        return (opcode(t) == 21 || opcode(t) == 22) &&
               words(p) == (arg(t, 2) == 64 ? 5u : 4u);
    }
    return true;
}

static bool children(const struct parser *v, instruction p)
{
    switch (opcode(p)) {
    case 25: case 28: case 29: case 30: case 32: case 33:
        return valid_children(v, p);
    default:
        return true;
    }
}

static bool valid_symbol(struct parser *v, unsigned id)
{
    struct symbol *s = &v->ids[id];
    unsigned op = opcode(s->def);
    if (!op)
        return !s->referenced;
    if ((s->has_set || s->has_binding) && op != 59)
        return false;
    if ((s->block || s->buffer) && op != 30)
        return false;
    if (s->stride && op != 28 && op != 29)
        return false;
    if (op >= 128 && op <= 141)
        return arithmetic(v, s->def);
    if (op == 59)
        return variable(v, id);
    return valid_type(v, s->def);
}

bool zs_resources(struct parser *v)
{
    struct zshader_reflection *r = &v->result.reflection;
    for (unsigned i = 0; i < v->member_count; ++i)
        if (!member_valid(v, i))
            return false;
    for (unsigned i = 0; i < r->interface_count; ++i)
        if (opcode(v->ids[r->interfaces[i]].def) != 59)
            return false;
    for (unsigned i = 1; i < r->bound; ++i)
        if (!valid_symbol(v, i) || !children(v, v->ids[i].def) ||
            !zs_flow_symbol(v, &v->ids[i]))
            return false;
    return zs_layout_valid(&v->result.layout);
}
