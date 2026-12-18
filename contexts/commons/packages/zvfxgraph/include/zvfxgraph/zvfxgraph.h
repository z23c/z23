/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZVFXGRAPH_H
#define ZVFXGRAPH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZVFX_ABI_MAJOR 1u
#define ZVFX_ABI_MINOR 0u
#define ZVFX_CAPACITY_MAX (1u << 20)
#define ZVFX_NODE_CAPACITY_MAX 4096u
#define ZVFX_DT_MAX 1.0

/* Every rejected call preserves the graph and all caller outputs. */
enum zvfx_err {
    ZVFX_OK = 0,
    ZVFX_INVALID_ARG = 1,
    ZVFX_OUT_OF_RANGE = 2,
    ZVFX_CAPACITY = 3,
    ZVFX_NONFINITE = 4,
    ZVFX_ALIAS = 5,
    ZVFX_OVERFLOW = 6,
    ZVFX_CORRUPT = 7
};

enum zvfx_node_kind {
    ZVFX_NODE_EMIT_BURST = 0,
    ZVFX_NODE_EMIT_RATE = 1,
    ZVFX_NODE_FORCE_GRAVITY = 2,
    ZVFX_NODE_FORCE_DRAG = 3,
    ZVFX_NODE_FORCE_VORTEX = 4,
    ZVFX_NODE_FORCE_CURL = 5,
    ZVFX_NODE_COLLIDE_PLANE = 6,
    ZVFX_NODE_COLOR_LIFE = 7,
    ZVFX_NODE_RIBBON_TRAIL = 8
};

enum zvfx_emit_shape {
    ZVFX_EMIT_SPHERE = 0,
    ZVFX_EMIT_CONE = 1
};

struct zvfx_emitter {
    enum zvfx_emit_shape shape;
    double origin[3];
    double direction[3];       /* cone axis; ignored by the sphere shape */
    double radius;             /* sphere volume radius */
    double cone_angle;         /* cone half angle, in [0, pi] */
    double speed_min, speed_max;
    double lifetime_min, lifetime_max;
    double size;
    double color[4];           /* linear RGBA, each in [0, 1] */
    uint64_t seed;             /* SplitMix64 initial state */
    uint32_t count;            /* burst count */
    double rate;               /* rate particles per second, nonnegative */
};

struct zvfx_gravity { double acceleration[3]; };
struct zvfx_drag { double linear, quadratic; };
struct zvfx_vortex {
    double center[3], axis[3];
    double swirl, radial_pull; /* positive pull points toward the axis */
};
struct zvfx_curl {
    double strength, frequency; /* frequency must be positive */
    uint64_t seed;
};
struct zvfx_plane {
    double normal[3];           /* nonzero; normalized internally */
    double distance;            /* surface: dot(unit normal, p) = distance */
    double restitution, friction;
};
struct zvfx_color_life { double color0[4], color1[4]; };

struct zvfx_node {
    enum zvfx_node_kind kind;
    union {
        struct zvfx_emitter emitter;
        struct zvfx_gravity gravity;
        struct zvfx_drag drag;
        struct zvfx_vortex vortex;
        struct zvfx_curl curl;
        struct zvfx_plane plane;
        struct zvfx_color_life color;
        uint32_t ribbon;       /* reserved; must be zero */
    } u;
    /* Runtime fields are initialized by add_node and otherwise private. */
    uint64_t rng_state;
    double rate_fraction;
    bool burst_done;
};

struct zvfx_particle {
    double position[3], velocity[3];
    double color[4];
    double age, lifetime, size;
    uint64_t particle_id;
};

struct zvfx_ribbon_pt {
    double position[3], color[4];
    double size;
    uint64_t particle_id, sequence;
    uint32_t node_index;
};

struct zvfx_graph {
    uint32_t magic;
    struct zvfx_node *nodes;
    uint32_t node_cap, node_count;
    struct zvfx_particle *particles;
    uint32_t max_particles, particle_count;
    struct zvfx_ribbon_pt *ribbons;
    uint32_t max_ribbons, ribbon_count;
    uint64_t next_particle_id, step_count;
};

struct zvfx_step_stats {
    uint32_t emitted, expired, collisions, ribbon_points;
};

struct zvfx_draw_inst {
    float position[3], color[4];
    float size;
    double depth;
    uint64_t particle_id;
};

const char *zvfx_err_str(enum zvfx_err error);

/* Zero capacities are valid with null storage. All storage spans are disjoint. */
enum zvfx_err zvfx_graph_init(struct zvfx_graph *graph,
                              struct zvfx_node *nodes, uint32_t node_cap,
                              struct zvfx_particle *particles, uint32_t max_particles,
                              struct zvfx_ribbon_pt *ribbons, uint32_t max_ribbons);
/* The new node's index is the pre-call node_count. Nodes cannot be removed. */
enum zvfx_err zvfx_graph_add_node(struct zvfx_graph *graph,
                                  const struct zvfx_node *node);

/* Emit, apply forces in node order, integrate, collide, expire stably, color,
 * then append one point per live particle to each trail node. */
enum zvfx_err zvfx_graph_step(struct zvfx_graph *graph, double dt,
                              struct zvfx_step_stats *out_stats);

/* Only particles strictly in front of the camera are visible. Depth is the
 * signed dot product with the normalized forward axis. The farthest instance
 * is first; equal depths use ascending particle_id. */
enum zvfx_err zvfx_extract_sorted(const struct zvfx_graph *graph,
                                  const double camera_pos[3],
                                  const double camera_fwd[3],
                                  struct zvfx_draw_inst *out_inst,
                                  uint32_t out_cap, uint32_t *out_count);

/* Quantized FNV-1a-64. Values round to 1/4096, halfway away from zero;
 * either signed zero has the same encoding. Ribbons retain insertion order. */
enum zvfx_err zvfx_state_digest(const struct zvfx_graph *graph,
                                uint64_t *out_digest);

#endif
