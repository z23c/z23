/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

enum { SAME = -1, VECTOR = -2, VALUE = -3 };
struct signature {
    int result;
    uint8_t count;
    int8_t input[ZMG_SURFACE_PORTS];
};

static const struct signature signatures[] = {
    [ZMG_CONST] = {.result = VALUE}, [ZMG_PARAM] = {.result = VALUE},
    [ZMG_UV] = {.result = ZMG_VEC2}, [ZMG_WORLD_POS] = {.result = ZMG_VEC3},
    [ZMG_WORLD_NORMAL] = {.result = ZMG_VEC3}, [ZMG_VIEW_DIR] = {.result = ZMG_VEC3},
    [ZMG_ADD] = {VALUE, 2, {SAME, SAME}},
    [ZMG_SUB] = {VALUE, 2, {SAME, SAME}},
    [ZMG_MUL] = {VALUE, 2, {SAME, SAME}},
    [ZMG_DIV] = {VALUE, 2, {SAME, SAME}},
    [ZMG_LERP] = {VALUE, 3, {SAME, SAME, ZMG_SCALAR}},
    [ZMG_CLAMP] = {VALUE, 3, {SAME, SAME, SAME}},
    [ZMG_POW] = {VALUE, 2, {SAME, SAME}},
    [ZMG_DOT] = {ZMG_SCALAR, 2, {VECTOR, VECTOR}},
    [ZMG_NORMALIZE] = {VECTOR, 1, {SAME}},
    [ZMG_FRESNEL] = {ZMG_SCALAR, 2, {ZMG_SCALAR, ZMG_SCALAR}},
    [ZMG_UV_TRANSFORM] = {ZMG_VEC2, 4, {ZMG_VEC2, ZMG_VEC2, ZMG_VEC2, ZMG_SCALAR}},
    [ZMG_CHECKER] = {ZMG_SCALAR, 1, {ZMG_VEC2}},
    [ZMG_NOISE] = {ZMG_SCALAR, 1, {ZMG_VEC2}},
    [ZMG_TEXTURE] = {VALUE, 1, {ZMG_VEC2}},
    [ZMG_TRIPLANAR] = {VALUE, 2, {ZMG_VEC3, ZMG_VEC3}},
    [ZMG_COLOR_CONVERT] = {ZMG_VEC3, 1, {ZMG_VEC3}},
    [ZMG_OUTPUT] = {ZMG_SURFACE, ZMG_SURFACE_PORTS, {
        [ZMG_BASE_COLOR] = ZMG_VEC4, [ZMG_METALLIC] = ZMG_SCALAR,
        [ZMG_ROUGHNESS] = ZMG_SCALAR, [ZMG_IOR] = ZMG_SCALAR,
        [ZMG_CLEARCOAT] = ZMG_SCALAR, [ZMG_CLEARCOAT_ROUGHNESS] = ZMG_SCALAR,
        [ZMG_SUBSURFACE] = ZMG_SCALAR, [ZMG_TRANSMISSION] = ZMG_SCALAR,
        [ZMG_ANISOTROPY] = ZMG_SCALAR, [ZMG_EMISSIVE] = ZMG_VEC3,
        [ZMG_NORMAL] = ZMG_VEC3, [ZMG_AO] = ZMG_SCALAR,
    }},
};

struct wiring {
    uint16_t head[ZMG_MAX_NODES];
    uint16_t next[ZMG_MAX_NODES * ZMG_SURFACE_PORTS + 1];
    uint8_t degree[ZMG_MAX_NODES];
};

static bool matches(zmg_type type, int required, zmg_type same)
{
    switch (required) {
    case SAME: return type == same;
    case VECTOR: return type >= ZMG_VEC2 && type <= ZMG_VEC4;
    case VALUE: return type >= ZMG_SCALAR && type <= ZMG_VEC4;
    default: return (int)type == required;
    }
}

static enum zcontract_err check_literal(const zmg_node *n, uint64_t *slots)
{
    if (!zmg_finite(n->value, n->type))
        return ZCONTRACT_INVALID_ARG;
    if (n->op == ZMG_CONST)
        return ZCONTRACT_OK;
    if (n->slot >= ZMG_MAX_PARAMETERS)
        return ZCONTRACT_OUT_OF_RANGE;
    uint64_t bit = UINT64_C(1) << n->slot;
    if (*slots & bit)
        return ZCONTRACT_INVALID_ARG;
    *slots |= bit;
    return ZCONTRACT_OK;
}

static enum zcontract_err check_node(const zmg_node *n, uint64_t *slots)
{
    if ((unsigned)n->op >= sizeof signatures / sizeof signatures[0])
        return ZCONTRACT_INVALID_ARG;
    if (!matches(n->type, signatures[n->op].result, n->type))
        return ZCONTRACT_INVALID_ARG;
    switch (n->op) {
    case ZMG_CONST: case ZMG_PARAM:
        return check_literal(n, slots);
    case ZMG_TEXTURE: case ZMG_TRIPLANAR:
        if (n->slot >= ZMG_MAX_TEXTURES || n->channel + (unsigned)n->type > 4)
            return ZCONTRACT_OUT_OF_RANGE;
        break;
    case ZMG_COLOR_CONVERT:
        if ((unsigned)n->from_space > ZRC_ACESCG || (unsigned)n->to_space > ZRC_ACESCG)
            return ZCONTRACT_OUT_OF_RANGE;
        break;
    default:
        break;
    }
    return ZCONTRACT_OK;
}

static enum zcontract_err wire_port(const zmg_node *nodes, size_t count,
                                   unsigned dst, unsigned port, struct wiring *w)
{
    const zmg_node *node = &nodes[dst];
    const struct signature *sig = &signatures[node->op];
    zmg_socket input = node->input[port];
    if (port >= sig->count)
        return input ? ZCONTRACT_INVALID_ARG : ZCONTRACT_OK;
    if (!input && node->op == ZMG_OUTPUT)
        return ZCONTRACT_OK;
    if (!input || input > count)
        return ZCONTRACT_NOT_FOUND;
    unsigned src = input - 1u;
    if (!matches(nodes[src].type, sig->input[port], node->type))
        return ZCONTRACT_INVALID_ARG;
    uint16_t edge = (uint16_t)(dst * ZMG_SURFACE_PORTS + port + 1);
    w->next[edge] = w->head[src];
    w->head[src] = edge;
    ++w->degree[dst];
    return ZCONTRACT_OK;
}

static enum zcontract_err wire(const zmg_node *nodes, size_t count,
                              struct wiring *w, zmg_socket *root)
{
    uint64_t slots = 0;
    for (unsigned i = 0; i < count; ++i) {
        const zmg_node *n = &nodes[i];
        enum zcontract_err err = check_node(n, &slots);
        if (err != ZCONTRACT_OK)
            return err;
        if (n->op == ZMG_OUTPUT) {
            if (*root)
                return ZCONTRACT_INVALID_ARG;
            *root = (zmg_socket)(i + 1);
        }
        for (unsigned p = 0; p < ZMG_SURFACE_PORTS; ++p) {
            err = wire_port(nodes, count, i, p, w);
            if (err != ZCONTRACT_OK)
                return err;
        }
        if (n->op == ZMG_DOT && nodes[n->input[0] - 1].type != nodes[n->input[1] - 1].type)
            return ZCONTRACT_INVALID_ARG;
    }
    return *root ? ZCONTRACT_OK : ZCONTRACT_NOT_FOUND;
}

static bool sort(struct wiring *w, size_t count, zmg_socket order[ZMG_MAX_NODES])
{
    unsigned end = 0;
    for (unsigned i = 0; i < count; ++i)
        if (!w->degree[i])
            order[end++] = (zmg_socket)i;
    for (unsigned i = 0; i < end; ++i) {
        for (uint16_t e = w->head[order[i]]; e; e = w->next[e]) {
            unsigned dst = (e - 1u) / ZMG_SURFACE_PORTS;
            if (--w->degree[dst] == 0)
                order[end++] = (zmg_socket)dst;
        }
    }
    return end == count;
}

static void canonicalize(zmg_graph *graph, const zmg_node *source, size_t count,
                         zmg_socket root, const zmg_socket *order)
{
    zmg_socket map[ZMG_MAX_NODES + 1] = {0};
    zmg_socket queue[ZMG_MAX_NODES] = {root};
    map[root] = graph->count = 1;
    for (unsigned i = 0; i < graph->count; ++i) {
        zmg_node *node = &graph->nodes[i];
        *node = source[queue[i] - 1];
        if (node->op == ZMG_PARAM)
            graph->parameters[node->slot] = (zmg_socket)(i + 1);
        for (unsigned p = 0; p < signatures[node->op].count; ++p) {
            zmg_socket socket = node->input[p];
            if (socket && !map[socket]) {
                queue[graph->count] = socket;
                map[socket] = ++graph->count;
            }
            node->input[p] = map[socket];
        }
    }
    unsigned used = 0;
    for (unsigned i = 0; i < count; ++i) {
        zmg_socket socket = map[order[i] + 1];
        if (socket)
            graph->order[used++] = socket;
    }
}

static enum zcontract_err check_ior(zmg_graph *graph)
{
    zmg_socket socket = graph->nodes[0].input[ZMG_IOR];
    if (!socket)
        return ZCONTRACT_OK;
    const zmg_node *ior = &graph->nodes[socket - 1];
    if (ior->op == ZMG_PARAM)
        graph->ior_parameter = socket;
    if ((ior->op == ZMG_PARAM || ior->op == ZMG_CONST) && ior->value.v[0] < 1)
        return ZCONTRACT_OUT_OF_RANGE;
    return ZCONTRACT_OK;
}

enum zcontract_err zmg_compile(const zmg_node *nodes, size_t count, zmg_graph *out)
{
    if (!nodes || !out || !count)
        return ZCONTRACT_INVALID_ARG;
    if (count > ZMG_MAX_NODES)
        return ZCONTRACT_CAPACITY;
    struct wiring w = {0};
    zmg_socket root = 0, order[ZMG_MAX_NODES];
    enum zcontract_err err = wire(nodes, count, &w, &root);
    if (err != ZCONTRACT_OK)
        return err;
    if (!sort(&w, count, order))
        return ZCONTRACT_CORRUPT;
    zmg_graph candidate = {0};
    canonicalize(&candidate, nodes, count, root, order);
    err = check_ior(&candidate);
    if (err != ZCONTRACT_OK)
        return err;
    zmg_pipeline(&candidate);
    *out = candidate;
    return ZCONTRACT_OK;
}
