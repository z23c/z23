/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static unsigned stage(uint32_t model)
{
    switch (model) {
    case 0: return ZSHADER_STAGE_VERT;
    case 4: return ZSHADER_STAGE_FRAG;
    case 5: return ZSHADER_STAGE_COMP;
    case 5267: case 5364: return ZSHADER_STAGE_TASK;
    case 5268: case 5365: return ZSHADER_STAGE_MESH;
    case 5313: return ZSHADER_STAGE_RAYGEN;
    case 5316: return ZSHADER_STAGE_CLOSEST_HIT;
    case 5317: return ZSHADER_STAGE_MISS;
    default: return 0;
    }
}

bool zs_reference(struct parser *v, uint32_t id)
{
    if (!id || id >= v->result.reflection.bound)
        return false;
    v->ids[id].referenced = true;
    return true;
}

static bool entry(struct parser *v, instruction p)
{
    struct zshader_reflection *r = &v->result.reflection;
    if (!v->memory || r->entry_id || !zs_entry_point(p, words(p), r, true) || !r->entry_name[0])
        return false;
    for (size_t i = 0; i < r->interface_count; ++i)
        for (size_t j = 0; j < i; ++j)
            if (r->interfaces[i] == r->interfaces[j])
                return false;
    v->result.layout.stages = stage(arg(p, 1));
    return v->result.layout.stages != 0;
}

static bool workgroup(const struct parser *v)
{
    return (v->result.layout.stages &
            (ZSHADER_STAGE_COMP | ZSHADER_STAGE_TASK | ZSHADER_STAGE_MESH)) != 0;
}

static bool other_mode(instruction p, unsigned m)
{
    if (m == 26 || m == 5270)
        return words(p) == 4 && arg(p, 3) != 0;
    return words(p) == 3 && (m == 7 || m == 9 || m == 12 || m == 14 ||
                              m == 15 || m == 16 || m == 27 || m == 5298);
}

static bool literal(struct symbol *s, unsigned d, instruction p)
{
    uint32_t value = arg(p, 3);
    if (d == 33 && !s->has_binding) {
        s->binding = value;
        s->has_binding = true;
    } else if (d == 34 && !s->has_set) {
        s->set = value;
        s->has_set = true;
    } else if (d == 6 && !s->stride) {
        s->stride = value;
        return value != 0;
    } else {
        return d == 1 || d == 11 || d == 30 || d == 31 || d == 32;
    }
    return true;
}

static bool flag(unsigned d)
{
    return d == 0 || d == 13 || d == 14 || d == 18 || d == 24 || d == 25;
}

static bool signature(struct parser *v)
{
    struct zshader_reflection *r = &v->result.reflection;
    if (v->function || !v->ended || !(r->capabilities & ZSHADER_SHADER) || workgroup(v) != !!r->workgroup_x)
        return false;
    instruction fn = v->ids[r->entry_id].def;
    if (opcode(fn) != 54)
        return false;
    instruction type = v->ids[arg(fn, 4)].def;
    return opcode(type) == 33 && words(type) == 3 && arg(type, 2) == arg(fn, 1) &&
           opcode(v->ids[arg(fn, 1)].def) == 19 && zs_resources(v);
}

static bool mode(struct parser *v, instruction p)
{
    struct zshader_reflection *r = &v->result.reflection;
    if (words(p) < 3 || !r->entry_id || arg(p, 1) != r->entry_id)
        return false;
    unsigned m = arg(p, 2);
    if (m == 17) {
        if (!workgroup(v) || words(p) != 6 || r->workgroup_x)
            return false;
        r->workgroup_x = arg(p, 3);
        r->workgroup_y = arg(p, 4);
        r->workgroup_z = arg(p, 5);
        return r->workgroup_x && r->workgroup_y && r->workgroup_z;
    }
    return other_mode(p, m);
}

static bool decorate(struct parser *v, instruction p)
{
    if (words(p) < 3 || !zs_reference(v, arg(p, 1)))
        return false;
    struct symbol *s = &v->ids[arg(p, 1)];
    unsigned d = arg(p, 2);
    if (d == 2 || d == 3) {
        if (words(p) != 3 || s->block || s->buffer)
            return false;
        s->block = d == 2;
        s->buffer = d == 3;
        return true;
    }
    if (words(p) == 3)
        return flag(d);
    return words(p) == 4 && literal(s, d, p);
}

static bool member(struct parser *v, instruction p)
{
    if (words(p) < 4 || v->member_count == MEMBER_LIMIT || !zs_reference(v, arg(p, 1)))
        return false;
    unsigned d = arg(p, 3);
    v->members[v->member_count++] = p;
    if (d == 4 || d == 5 || d == 24 || d == 25)
        return words(p) == 4;
    return words(p) == 5 && (d == 35 || d == 11 || d == 7);
}

/* Operand positions start at one. A tail denotes a run of IDs through the end. */
struct rule {
    unsigned op, min, max, result, id_mask, tail;
};
static const struct rule rules[] = {
    {19,2,2,1,0,0}, {20,2,2,1,0,0}, {21,4,4,1,0,0}, {22,3,3,1,0,0},
    {23,4,4,1,4,0}, {24,4,4,1,4,0}, {25,9,10,1,4,0}, {26,2,2,1,0,0},
    {27,3,3,1,4,0}, {28,4,4,1,12,0}, {29,3,3,1,4,0}, {30,2,258,1,0,2},
    {32,4,4,1,8,0}, {33,3,67,1,0,2}, {41,3,3,2,2,0}, {42,3,3,2,2,0},
    {43,4,5,2,2,0}, {44,4,67,2,2,3}, {46,3,3,2,2,0},
    {54,5,5,2,18,0}, {59,4,5,2,2,4}, {61,4,4,2,10,0}, {62,3,3,0,6,0},
    {65,5,68,2,2,3}, {66,5,68,2,2,3}, {80,4,67,2,2,3}, {81,5,68,2,10,0},
    {55,3,3,2,2,0}, {57,4,68,2,2,3}, {245,5,131,2,2,3},
    {12,5,69,2,10,5}, {79,6,69,2,26,0}, {82,6,69,2,26,0},
    {83,4,4,2,10,0}, {86,5,5,2,26,0}, {87,5,5,2,26,0},
    {248,2,2,1,0,0}, {5341,2,2,1,0,0}
};

static bool define(struct parser *v, instruction p, const struct rule *rule)
{
    unsigned n = words(p);
    if (n < rule->min || n > rule->max)
        return false;
    for (unsigned i = 1; i < n; ++i) {
        bool id = (i < 8 && (rule->id_mask & (1u << i))) ||
                  (rule->tail && i >= rule->tail);
        if (id && !zs_reference(v, arg(p, i)))
            return false;
    }
    if (rule->result) {
        unsigned id = arg(p, rule->result);
        if (!zs_reference(v, id) || v->ids[id].def)
            return false;
        v->ids[id].def = p;
    }
    return true;
}

bool zs_declaration(struct parser *v, instruction p)
{
    unsigned op = opcode(p);
    for (size_t i = 0; i < sizeof rules/sizeof rules[0]; ++i)
        if (op == rules[i].op)
            return define(v, p, &rules[i]);
    if ((op >= 109 && op <= 115) || (op >= 124 && op <= 127) || op == 168)
        return define(v, p, &(struct rule){op,4,4,2,10,0});
    if (op == 169)
        return define(v, p, &(struct rule){op,6,6,2,2,3});
    if ((op >= 128 && op <= 148) || (op >= 164 && op <= 191))
        return define(v, p, &(struct rule){op,5,5,2,2,3});
    return false;
}

static bool memory_model(struct parser *v, instruction p)
{
    if (v->memory || words(p) != 3 || arg(p, 1) || arg(p, 2) > 3)
        return false;
    v->memory = true;
    return true;
}

static bool string_operand(instruction p, unsigned start)
{
    if (words(p) <= start)
        return false;
    const unsigned char *bytes = p + start*4;
    size_t size = (words(p)-start)*4;
    const unsigned char *end = memchr(bytes, 0, size);
    if (!end || end < bytes+size-4 || !zs_utf8(bytes, (size_t)(end-bytes)))
        return false;
    while (++end < bytes+size)
        if (*end)
            return false;
    return true;
}

static bool metadata(struct parser *v, instruction p)
{
    unsigned op = opcode(p);
    switch (op) {
    case 3:
        if (words(p) == 3)
            return true;
        return words(p) >= 4 && zs_reference(v, arg(p, 3)) &&
               (words(p) == 4 || string_operand(p, 4));
    case 4: case 10: return string_operand(p, 1);
    case 5: case 6:
        return string_operand(p, op == 5 ? 2 : 3) && zs_reference(v, arg(p, 1));
    case 7: case 11:
        return string_operand(p, 2) && define(v, p, &(struct rule){op,3,65535,1,0,0});
    default: return false;
    }
}

static bool parse(struct parser *v, instruction p)
{
    if (v->function)
        return zs_body(v, p);
    if (v->ended || opcode(p) == 54)
        return zs_begin(v, p);
    switch (opcode(p)) {
    case 17: return zs_capability(p, words(p), &v->result.reflection.capabilities);
    case 14: return memory_model(v, p);
    case 15: return entry(v, p);
    case 16: return mode(v, p);
    case 71: return decorate(v, p);
    case 72: return member(v, p);
    default:
        if (opcode(p) < 14)
            return metadata(v, p);
        return (opcode(p) <= 46 || opcode(p) == 59 || opcode(p) == 5341) && zs_declaration(v, p);
    }
}

static bool validate(struct parser *v, instruction p, size_t size)
{
    struct zshader_reflection *r = &v->result.reflection;
    r->version = arg(p, 1);
    r->bound = arg(p, 3);
    if (arg(p, 0) != 0x07230203 || (r->version & 0xffff00ffu) != 0x10000 ||
        r->version > 0x10600 || !r->bound || r->bound > ID_LIMIT || arg(p, 4))
        return false;
    size_t left = size/4-5;
    p += 20;
    while (left) {
        unsigned n = words(p);
        if (!n || n > left || !parse(v, p))
            return false;
        p += 4*n;
        left -= n;
    }
    return signature(v);
}

bool zshader_spirv_validate(const void *bytes, size_t size, struct zshader_module *out)
{
    if (!out)
        return false;
    *out = (struct zshader_module){0};
    if (!bytes || size < 20 || size%4 || size > 4194304)
        return false;
    struct parser v = {.budget = 16384};
    if (!validate(&v, bytes, size))
        return false;
    *out = v.result;
    return true;
}
