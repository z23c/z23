/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZVFX_SCENARIO_H
#define ZVFX_SCENARIO_H

#include "zvfxgraph/zvfxgraph.h"

static void demo_add(struct zvfx_graph *graph, const struct zvfx_node *node,
                     enum zvfx_err *status)
{
    if (*status == ZVFX_OK)
        *status = zvfx_graph_add_node(graph, node);
}

static enum zvfx_err zvfx_demo(uint64_t *digest, uint32_t *visible)
{
    static struct zvfx_node nodes[12];
    static struct zvfx_particle particles[256];
    static struct zvfx_ribbon_pt ribbons[4096];
    static struct zvfx_draw_inst instances[256];
    struct zvfx_graph graph;
    enum zvfx_err status = zvfx_graph_init(&graph, nodes, 12, particles, 256,
                                           ribbons, 4096);
    if (status != ZVFX_OK)
        return status;
    struct zvfx_node node = {
        .kind = ZVFX_NODE_EMIT_BURST,
        .u.emitter = {.shape = ZVFX_EMIT_CONE, .origin = {0, 1, 0},
                      .direction = {0, 1, 0}, .cone_angle = 0.45,
                      .speed_min = 3.0, .speed_max = 6.0,
                      .lifetime_min = 0.8, .lifetime_max = 1.4,
                      .size = 0.12, .color = {1.0, 0.6, 0.15, 0.8},
                      .seed = 17, .count = 32}
    };
    demo_add(&graph, &node, &status);
    node.kind = ZVFX_NODE_EMIT_RATE;
    node.u.emitter.shape = ZVFX_EMIT_SPHERE;
    node.u.emitter.origin[0] = 1.5;
    node.u.emitter.radius = 0.3;
    node.u.emitter.rate = 22.0;
    node.u.emitter.seed = 29;
    demo_add(&graph, &node, &status);
    node = (struct zvfx_node){.kind = ZVFX_NODE_FORCE_GRAVITY,
                              .u.gravity = {{0, -9.81, 0}}};
    demo_add(&graph, &node, &status);
    node = (struct zvfx_node){.kind = ZVFX_NODE_FORCE_DRAG,
                              .u.drag = {0.18, 0.035}};
    demo_add(&graph, &node, &status);
    node = (struct zvfx_node){.kind = ZVFX_NODE_FORCE_CURL,
                              .u.curl = {0.7, 0.9, 43}};
    demo_add(&graph, &node, &status);
    node = (struct zvfx_node){.kind = ZVFX_NODE_FORCE_VORTEX,
                              .u.vortex = {{0, 1, 0}, {0, 1, 0}, 1.2, 0.15}};
    demo_add(&graph, &node, &status);
    node = (struct zvfx_node){.kind = ZVFX_NODE_COLLIDE_PLANE,
                              .u.plane = {{0, 2, 0}, 0, 0.42, 0.2}};
    demo_add(&graph, &node, &status);
    node = (struct zvfx_node){.kind = ZVFX_NODE_COLOR_LIFE,
                              .u.color = {{1, 0.8, 0.25, 0.9},
                                          {0.3, 0.05, 0.8, 0}}};
    demo_add(&graph, &node, &status);
    node = (struct zvfx_node){.kind = ZVFX_NODE_RIBBON_TRAIL};
    demo_add(&graph, &node, &status);
    for (uint32_t step = 0; status == ZVFX_OK && step < 96; ++step) {
        struct zvfx_step_stats stats;
        status = zvfx_graph_step(&graph, 1.0 / 60.0, &stats);
    }
    const double camera[3] = {0, 4, 12}, forward[3] = {0, 0, -1};
    if (status == ZVFX_OK)
        status = zvfx_extract_sorted(&graph, camera, forward, instances, 256,
                                     visible);
    if (status == ZVFX_OK && !*visible)
        return ZVFX_CORRUPT;
    return status == ZVFX_OK ? zvfx_state_digest(&graph, digest) : status;
}

#endif
