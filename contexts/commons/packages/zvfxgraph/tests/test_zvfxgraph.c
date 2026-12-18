/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zvfxgraph/zvfxgraph.h"
#include "../app/scenario.h"

#undef NDEBUG
#include <assert.h>

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CAP 64u
#define RIB 512u
#define NODES 10u

struct fixture {
    struct zvfx_graph graph;
    struct zvfx_node nodes[NODES];
    struct zvfx_particle particles[CAP];
    struct zvfx_ribbon_pt ribbons[RIB];
    struct zvfx_step_stats stats;
    struct zvfx_draw_inst instances[CAP];
    uint32_t count;
    uint64_t digest;
};

static void bind(struct fixture *fixture)
{
    memset(fixture, 0, sizeof *fixture);
    assert(zvfx_graph_init(&fixture->graph, fixture->nodes, NODES,
                           fixture->particles, CAP, fixture->ribbons, RIB) == ZVFX_OK);
}

static struct zvfx_node emitter(enum zvfx_node_kind kind, uint32_t count)
{
    return (struct zvfx_node){
        .kind = kind,
        .u.emitter = {.shape = ZVFX_EMIT_SPHERE, .direction = {0, 1, 0},
                      .speed_min = 0, .speed_max = 0,
                      .lifetime_min = 5, .lifetime_max = 5, .size = 0.25,
                      .color = {1, 1, 1, 1}, .seed = 7, .count = count}
    };
}

static void add(struct fixture *fixture, struct zvfx_node node)
{
    assert(zvfx_graph_add_node(&fixture->graph, &node) == ZVFX_OK);
}

static void emit(struct fixture *fixture, uint32_t count)
{
    add(fixture, emitter(ZVFX_NODE_EMIT_BURST, count));
    assert(zvfx_graph_step(&fixture->graph, 0.01, &fixture->stats) == ZVFX_OK);
    assert(fixture->graph.particle_count == count);
}

static void clone(const struct fixture *source, struct fixture *target)
{
    bind(target);
    memcpy(target->nodes, source->nodes, sizeof target->nodes);
    memcpy(target->particles, source->particles, sizeof target->particles);
    memcpy(target->ribbons, source->ribbons, sizeof target->ribbons);
    target->graph = source->graph;
    target->graph.nodes = target->nodes;
    target->graph.particles = target->particles;
    target->graph.ribbons = target->ribbons;
}

static int near(double a, double b)
{
    return fabs(a - b) < 1e-12;
}

static void test_rate_and_determinism(void)
{
    struct fixture a, b;
    bind(&a);
    add(&a, emitter(ZVFX_NODE_EMIT_BURST, 3));
    struct zvfx_node rate = emitter(ZVFX_NODE_EMIT_RATE, 0);
    rate.u.emitter.rate = 20;
    add(&a, rate);
    for (unsigned i = 0; i < 8; ++i) {
        if (i == 2)
            clone(&a, &b);
        assert(zvfx_graph_step(&a.graph, 0.125, &a.stats) == ZVFX_OK);
        if (i >= 2)
            assert(zvfx_graph_step(&b.graph, 0.125, &b.stats) == ZVFX_OK);
        assert(a.stats.emitted == (i == 0 ? 5u : (i % 2 ? 3u : 2u)));
    }
    assert(a.graph.particle_count == 23);
    assert(a.nodes[1].rate_fraction == 0.0);
    assert(a.graph.node_count == b.graph.node_count);
    assert(a.graph.particle_count == b.graph.particle_count);
    assert(a.graph.next_particle_id == b.graph.next_particle_id);
    assert(a.graph.step_count == b.graph.step_count);
    assert(!memcmp(a.nodes, b.nodes, sizeof a.nodes));
    assert(!memcmp(a.particles, b.particles, sizeof a.particles));
    assert(zvfx_state_digest(&a.graph, &a.digest) == ZVFX_OK);
    assert(zvfx_state_digest(&b.graph, &b.digest) == ZVFX_OK);
    assert(a.digest == b.digest);
    b.particles[0].position[0] = -0.0;
    a.particles[0].position[0] = +0.0;
    assert(zvfx_state_digest(&a.graph, &a.digest) == ZVFX_OK);
    assert(zvfx_state_digest(&b.graph, &b.digest) == ZVFX_OK);
    assert(a.digest == b.digest);
}

static void test_forces_and_integration(void)
{
    struct fixture f;
    bind(&f);
    add(&f, emitter(ZVFX_NODE_EMIT_BURST, 1));
    struct zvfx_node gravity = {.kind = ZVFX_NODE_FORCE_GRAVITY,
                                .u.gravity = {{0, -10, 0}}};
    add(&f, gravity);
    assert(zvfx_graph_step(&f.graph, 0.1, NULL) == ZVFX_OK);
    assert(near(f.particles[0].velocity[1], -1));
    assert(near(f.particles[0].position[1], -0.1));

    bind(&f);
    emit(&f, 1);
    f.particles[0].velocity[0] = 3;
    f.particles[0].velocity[1] = 4;
    struct zvfx_node drag = {.kind = ZVFX_NODE_FORCE_DRAG, .u.drag = {2, 0.5}};
    add(&f, drag);
    assert(zvfx_graph_step(&f.graph, 0.1, NULL) == ZVFX_OK);
    assert(near(f.particles[0].velocity[0], 3 * exp(-0.45)));
    assert(near(f.particles[0].velocity[1], 4 * exp(-0.45)));

    bind(&f);
    emit(&f, 1);
    f.particles[0].position[0] = 1;
    struct zvfx_node vortex = {
        .kind = ZVFX_NODE_FORCE_VORTEX,
        .u.vortex = {{0, 0, 0}, {0, 0, 2}, 2, 0.5}
    };
    add(&f, vortex);
    assert(zvfx_graph_step(&f.graph, 0.1, NULL) == ZVFX_OK);
    assert(near(f.particles[0].velocity[0], -0.05));
    assert(near(f.particles[0].velocity[1], 0.2));
}

static void test_collision_and_color(void)
{
    struct fixture f;
    bind(&f);
    emit(&f, 1);
    f.particles[0].position[1] = 0.01;
    f.particles[0].velocity[0] = 4;
    f.particles[0].velocity[1] = -2;
    f.particles[0].age = 1;
    f.particles[0].lifetime = 2;
    struct zvfx_node plane = {
        .kind = ZVFX_NODE_COLLIDE_PLANE,
        .u.plane = {{0, 2, 0}, 0, 0.5, 0.25}
    };
    add(&f, plane);
    struct zvfx_node color = {
        .kind = ZVFX_NODE_COLOR_LIFE,
        .u.color = {{1, 1, 1, 1}, {0, 0.5, 0.25, 0}}
    };
    add(&f, color);
    assert(zvfx_graph_step(&f.graph, 0.5, &f.stats) == ZVFX_OK);
    assert(f.stats.collisions == 1);
    assert(near(f.particles[0].position[1], 0));
    assert(near(f.particles[0].velocity[0], 3));
    assert(near(f.particles[0].velocity[1], 1));
    assert(near(f.particles[0].color[0], 0.25));
    assert(near(f.particles[0].color[3], 0.25));
}

static void test_stable_expiry_and_ribbons(void)
{
    struct fixture f;
    bind(&f);
    emit(&f, 3);
    f.particles[1].lifetime = 0.05;
    struct zvfx_node trail = {.kind = ZVFX_NODE_RIBBON_TRAIL};
    add(&f, trail);
    add(&f, trail);
    uint64_t last_id = f.particles[2].particle_id;
    assert(zvfx_graph_step(&f.graph, 0.1, &f.stats) == ZVFX_OK);
    assert(f.stats.expired == 1 && f.stats.ribbon_points == 4);
    assert(f.graph.particle_count == 2 && f.graph.ribbon_count == 4);
    assert(f.particles[1].particle_id == last_id);
    assert(f.ribbons[0].particle_id == 1 && f.ribbons[1].particle_id == last_id);
    assert(f.ribbons[0].node_index == 1 && f.ribbons[2].node_index == 2);
    assert(f.ribbons[0].sequence == 1 && f.ribbons[3].sequence == 1);
    const struct zvfx_particle zero = {0};
    assert(!memcmp(&f.particles[2], &zero, sizeof zero));
    assert(zvfx_graph_step(&f.graph, 0.1, &f.stats) == ZVFX_OK);
    assert(f.graph.ribbon_count == 8 && f.ribbons[4].sequence == 2);
}

static void test_camera_sort(void)
{
    struct fixture f;
    bind(&f);
    emit(&f, 4);
    const double z[4] = {-1, -3, -3, 1};
    for (unsigned i = 0; i < 4; ++i)
        f.particles[i].position[2] = z[i];
    const double camera[3] = {0, 0, 0}, forward[3] = {0, 0, -2};
    assert(zvfx_extract_sorted(&f.graph, camera, forward, f.instances, CAP,
                               &f.count) == ZVFX_OK);
    assert(f.count == 3);
    assert(f.instances[0].particle_id == 2 && f.instances[0].depth == 3);
    assert(f.instances[1].particle_id == 3 && f.instances[1].depth == 3);
    assert(f.instances[2].particle_id == 1 && f.instances[2].depth == 1);
}

#define REJECT(call)                                                        \
    do {                                                                    \
        struct fixture snapshot = f;                                        \
        assert((call) != ZVFX_OK);                                          \
        assert(memcmp(&snapshot, &f, sizeof f) == 0);                       \
    } while (0)

static void test_fail_closed(void)
{
    struct fixture f;
    bind(&f);
    emit(&f, 2);
    REJECT(zvfx_graph_step(&f.graph, 0, &f.stats));
    REJECT(zvfx_graph_step(&f.graph, -1, &f.stats));
    REJECT(zvfx_graph_step(&f.graph, 1.01, &f.stats));
    REJECT(zvfx_graph_step(&f.graph, NAN, &f.stats));
    REJECT(zvfx_graph_step(&f.graph, INFINITY, &f.stats));
    REJECT(zvfx_graph_step(&f.graph, 0.1, (struct zvfx_step_stats *)f.particles));
    REJECT(zvfx_graph_add_node(&f.graph, NULL));
    struct zvfx_node bad = {.kind = ZVFX_NODE_COLLIDE_PLANE};
    REJECT(zvfx_graph_add_node(&f.graph, &bad));
    bad.u.plane.normal[1] = 1;
    bad.u.plane.restitution = 1.01;
    REJECT(zvfx_graph_add_node(&f.graph, &bad));
    bad.u.plane.restitution = 0.5;
    bad.u.plane.friction = -0.01;
    REJECT(zvfx_graph_add_node(&f.graph, &bad));
    REJECT(zvfx_state_digest(&f.graph, &f.graph.next_particle_id));
    REJECT(zvfx_state_digest(&f.graph, NULL));
    f.particles[0].position[2] = -1;
    f.particles[1].position[2] = -2;
    const double camera[3] = {0}, forward[3] = {0, 0, -1};
    REJECT(zvfx_extract_sorted(&f.graph, camera, forward, f.instances, 1,
                               &f.count));
    REJECT(zvfx_extract_sorted(&f.graph, camera, forward,
                               (struct zvfx_draw_inst *)f.particles, CAP,
                               &f.count));
    REJECT(zvfx_extract_sorted(&f.graph, camera, forward, f.instances, CAP,
                               &f.graph.particle_count));
    const double zero[3] = {0};
    REJECT(zvfx_extract_sorted(&f.graph, camera, zero, f.instances, CAP,
                               &f.count));
    struct zvfx_node trail = {.kind = ZVFX_NODE_RIBBON_TRAIL};
    add(&f, trail);
    f.graph.max_ribbons = 0;
    REJECT(zvfx_graph_step(&f.graph, 0.1, &f.stats));
}

static void test_fail_closed_corrupt_and_capacity(void)
{
    struct fixture f;
    bind(&f);
    emit(&f, 2);
    f.particles[0].velocity[2] = NAN;
    REJECT(zvfx_graph_step(&f.graph, 0.1, &f.stats));
    bind(&f);
    struct zvfx_node rate = emitter(ZVFX_NODE_EMIT_RATE, 0);
    rate.u.emitter.rate = CAP + 1.0;
    add(&f, rate);
    REJECT(zvfx_graph_step(&f.graph, 1, &f.stats));
    bind(&f);
    const struct zvfx_node gravity = {.kind = ZVFX_NODE_FORCE_GRAVITY};
    for (unsigned i = 0; i < NODES; ++i)
        add(&f, gravity);
    REJECT(zvfx_graph_add_node(&f.graph, &gravity));
    struct zvfx_graph uninitialized;
    memset(&uninitialized, 0xa5, sizeof uninitialized);
    assert(zvfx_graph_step(&uninitialized, 0.1, NULL) == ZVFX_CORRUPT);
    assert(zvfx_graph_step(NULL, 0.1, NULL) == ZVFX_INVALID_ARG);
}

static void test_golden(void)
{
    uint64_t digest = 0;
    uint32_t visible = 0;
    assert(zvfx_demo(&digest, &visible) == ZVFX_OK);
    printf("zvfxgraph golden=%016" PRIx64 " visible=%" PRIu32 "\n",
           digest, visible);
    assert(digest == UINT64_C(0x5d76c2844c5993af));
}

int main(void)
{
    test_rate_and_determinism();
    test_forces_and_integration();
    test_collision_and_color();
    test_stable_expiry_and_ribbons();
    test_camera_sort();
    test_fail_closed();
    test_fail_closed_corrupt_and_capacity();
    test_golden();
    puts("zvfxgraph: all tests passed");
    return 0;
}
