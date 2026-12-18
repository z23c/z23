/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static void word(struct zcontract_digest *digest, uint32_t word)
{
    uint8_t bytes[4];
    for (unsigned i = 0; i < 4; ++i)
        bytes[i] = (uint8_t)(word >> (8 * i));
    (void)zcontract_digest_update(digest, bytes, sizeof bytes);
}

static bool active(const zmg_graph *graph, zmg_port port)
{
    zmg_socket socket = graph->nodes[0].input[port];
    return socket && (graph->nodes[socket - 1].op != ZMG_CONST ||
                      graph->nodes[socket - 1].value.v[0] != 0);
}

static uint32_t extensions(const zmg_graph *graph)
{
    uint32_t mask = graph->nodes[0].input[ZMG_IOR] ? ZMG_EXT_IOR : 0;
    if (active(graph, ZMG_CLEARCOAT))
        mask |= ZMG_EXT_CLEARCOAT;
    if (active(graph, ZMG_SUBSURFACE))
        mask |= ZMG_EXT_SUBSURFACE;
    if (active(graph, ZMG_TRANSMISSION))
        mask |= ZMG_EXT_TRANSMISSION;
    if (active(graph, ZMG_ANISOTROPY))
        mask |= ZMG_EXT_ANISOTROPY;
    return mask;
}

static void node_key(struct zcontract_digest *digest, const zmg_node *node)
{
    word(digest, (uint32_t)node->op);
    word(digest, (uint32_t)node->type);
    for (unsigned p = 0; p < ZMG_SURFACE_PORTS; ++p)
        word(digest, node->input[p]);
    switch (node->op) {
    case ZMG_TEXTURE: case ZMG_TRIPLANAR:
        word(digest, node->channel);
        word(digest, node->slot);
        break;
    case ZMG_PARAM: case ZMG_NOISE:
        word(digest, node->slot);
        break;
    case ZMG_COLOR_CONVERT:
        word(digest, (uint32_t)node->from_space);
        word(digest, (uint32_t)node->to_space);
        break;
    default:
        break;
    }
}

static void add_binding(struct zshader_reflection *reflection, uint32_t binding)
{
    reflection->bindings[reflection->binding_count++] =
        (struct zshader_binding){.set = 0, .binding = binding, .id = binding + 1};
}

void zmg_pipeline(zmg_graph *graph)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    word(&digest, UINT32_C(0x01474d5a)); /* ZMG, key format 1. */
    graph->extensions = extensions(graph);
    word(&digest, graph->extensions);
    word(&digest, graph->count);
    uint64_t textures = 0;
    bool values = false;
    for (unsigned i = 0; i < graph->count; ++i) {
        const zmg_node *node = &graph->nodes[i];
        node_key(&digest, node);
        if (node->op == ZMG_TEXTURE || node->op == ZMG_TRIPLANAR)
            textures |= UINT64_C(1) << node->slot;
        if (node->op == ZMG_PARAM || node->op == ZMG_CONST)
            values = true;
    }
    graph->pipeline_key = zcontract_digest_finish(&digest);
    graph->reflection.execution_model = ZSHADER_FRAGMENT;
    if (values)
        add_binding(&graph->reflection, 0);
    for (unsigned slot = 0; slot < ZMG_MAX_TEXTURES; ++slot)
        if (textures & (UINT64_C(1) << slot))
            add_binding(&graph->reflection, slot + 1);
}
