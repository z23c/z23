/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

bool zs_begin(struct parser *v, instruction p)
{
    if (opcode(p) != 54 || !zs_declaration(v, p))
        return false;
    instruction type = v->ids[arg(p, 4)].def;
    if (opcode(type) != 33 || arg(type, 2) != arg(p, 1))
        return false;
    v->function = arg(p, 2);
    v->parameters = 0;
    v->label = v->terminated = v->merge = false;
    return true;
}

/* A forward branch claims its label in this function. Every claim must
 * resolve to an OpLabel with the same owner by the end of the module. */
static bool target(struct parser *v, unsigned id)
{
    if (!zs_reference(v, id))
        return false;
    struct symbol *s = &v->ids[id];
    if (s->label_owner && s->label_owner != v->function)
        return false;
    s->label_owner = v->function;
    return true;
}

static bool start_block(struct parser *v, instruction p)
{
    instruction fn = v->ids[v->function].def;
    instruction type = v->ids[arg(fn, 4)].def;
    if (!v->label && opcode(p) == 55) {
        if (!zs_declaration(v, p) || v->parameters >= words(type)-3)
            return false;
        return arg(type, 3+v->parameters++) == arg(p, 1);
    }
    if (v->terminated && opcode(p) == 56 && words(p) == 1) {
        v->ended = true;
        v->function = 0;
        return true;
    }
    if (v->parameters != words(type)-3 || opcode(p) != 248 || !zs_declaration(v, p))
        return false;
    v->label = true;
    v->terminated = false;
    return target(v, arg(p, 1));
}

static bool branch(struct parser *v, instruction p)
{
    if (opcode(p) == 249)
        return words(p) == 2 && target(v, arg(p, 1));
    return (words(p) == 4 || words(p) == 6) && zs_reference(v, arg(p, 1)) &&
           target(v, arg(p, 2)) && target(v, arg(p, 3));
}

static bool terminate(struct parser *v, instruction p)
{
    instruction fn = v->ids[v->function].def;
    bool empty = opcode(v->ids[arg(fn, 1)].def) == 19;
    switch (opcode(p)) {
    case 249: case 250: return branch(v, p);
    case 252: case 255: return words(p) == 1;
    case 253: return empty && words(p) == 1;
    case 254: return !empty && words(p) == 2 && zs_reference(v, arg(p, 1));
    default: return false;
    }
}

static bool merge(struct parser *v, instruction p)
{
    if (opcode(p) == 247)
        return words(p) == 3 && target(v, arg(p, 1));
    return words(p) == 4 && target(v, arg(p, 1)) && target(v, arg(p, 2));
}

static bool operation(struct parser *v, instruction p)
{
    unsigned op = opcode(p);
    if (op == 0)
        return words(p) == 1;
    if (op == 245) {
        if (words(p)%2 == 0 || !zs_declaration(v, p))
            return false;
        for (unsigned i = 4; i < words(p); i += 2)
            if (!target(v, arg(p, i)))
                return false;
        return true;
    }
    if (op == 12 || op == 57 || op == 59 || (op >= 61 && op <= 191))
        return zs_declaration(v, p);
    return false;
}

bool zs_body(struct parser *v, instruction p)
{
    unsigned op = opcode(p);
    if (!v->label || v->terminated)
        return start_block(v, p);
    if (v->merge && op != 249 && op != 250)
        return false;
    if (op == 246 || op == 247) {
        v->merge = true;
        return merge(v, p);
    }
    if (op >= 249 && op <= 255) {
        v->merge = false;
        v->terminated = true;
        return terminate(v, p);
    }
    return operation(v, p);
}

bool zs_flow_symbol(const struct parser *v, const struct symbol *s)
{
    instruction p = s->def;
    if (s->label_owner && opcode(p) != 248)
        return false;
    if (opcode(p) != 57)
        return true;
    instruction fn = v->ids[arg(p, 3)].def;
    if (opcode(fn) != 54 || arg(fn, 1) != arg(p, 1))
        return false;
    instruction type = v->ids[arg(fn, 4)].def;
    return opcode(type) == 33 && words(type)+1 == words(p);
}
