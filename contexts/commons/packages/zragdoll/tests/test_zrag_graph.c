/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zragdoll/zragdoll.h"

#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

typedef struct zrag_vec3 Vec;
static uint64_t digest = 14695981039346656037ULL;

static void hash_word(uint32_t word)
{
    for (int i = 0; i < 4; ++i) {
        digest ^= word & 255u;
        digest *= 1099511628211ULL;
        word >>= 8;
    }
}

static void hash_float(float value)
{
    uint32_t word;
    static_assert(sizeof word == sizeof value);
    memcpy(&word, &value, sizeof word);
    hash_word(word);
}

static void check_bone(Vec a, Vec b, double limit)
{
    double x = (double)b.x - (double)a.x;
    double y = (double)b.y - (double)a.y;
    double z = (double)b.z - (double)a.z;
    double len = sqrt(x*x + y*y + z*z);
    assert(fabs(len - 1) < 1e-4);
    assert(y / len >= limit - 1e-6);
}

static void test_fall(void)
{
    struct zrag_node nodes[] = {
        {{0, 2, 0}, {0, 2, 0}, {}, 1, 0.25f},
        {{1, 2, 0}, {1, 2, 0}, {}, 1, 0.25f},
        {{1, 3, 0}, {1, 3, 0}, {}, 1, 0.25f}
    };
    const struct zrag_joint joints[] = {
        {0, 1, 1, {0, 1, 0}, 0.8f}, {1, 2, 1, {0, 1, 0}, 0.9f}
    };
    struct zrag_body body = {nodes, 3, joints, 2};
    const float gravity[] = {0, -9.81f, 0};
    assert(zrag_validate(&body));
    bool contact = false;
    for (int frame = 0; frame < 60; ++frame) {
        assert(zrag_step(&body, 0, gravity, 1.0f / 60, 96));
        for (int i = 0; i < 3; ++i) {
            Vec p = nodes[i].pos;
            assert(p.y >= nodes[i].radius);
            hash_float(p.x);
            hash_float(p.y);
            hash_float(p.z);
        }
        contact |= nodes[0].pos.y == 0.25f;
        check_bone(nodes[0].pos, nodes[1].pos, joints[0].max_cone_cos);
        check_bone(nodes[1].pos, nodes[2].pos, joints[1].max_cone_cos);
    }
    assert(contact);
}

static void test_constraints(void)
{
    struct zrag_node nodes[] = {
        {{}, {}, {}, 0, 0.25f}, {{0, -1, 0}, {0, -1, 0}, {}, 1, 0.25f}
    };
    struct zrag_joint joint = {0, 1, 1, {0, 1, 0}, 0.5f};
    struct zrag_body body = {nodes, 2, &joint, 1};
    const float zero[3] = {};
    assert(zrag_step(&body, -2, zero, 1, 1));
    assert(nodes[0].pos.y == 0);
    check_bone(nodes[0].pos, nodes[1].pos, 0.5);
    nodes[1].pos = nodes[1].prev_pos = (Vec){};
    assert(zrag_step(&body, -2, zero, 1, 1));
    assert(nodes[1].pos.y == 1);
    body.joint_count = 0;
    nodes[1].pos = (Vec){1, 0, 0};
    assert(zrag_step(&body, 0, zero, 1, 1));
    assert(nodes[1].vel.x == 0.75f && nodes[1].vel.y == 0);
    assert(nodes[1].prev_pos.x == 1.25f);
}

static void test_blend(void)
{
    struct zrag_node node = {{4, 6, 8}, {2, 4, 6}, {2, 2, 2}, 1, 1};
    struct zrag_body body = {&node, 1, nullptr, 0};
    Vec pose = {2, -2, 0};
    assert(zrag_blend_pose(&body, &pose, 1));
    assert(node.pos.x == 4 && node.pos.y == 6 && node.pos.z == 8);
    assert(zrag_blend_pose(&body, &pose, 0.5f));
    assert(node.pos.x == 3 && node.pos.y == 2 && node.pos.z == 4);
    assert(node.prev_pos.x == 2 && node.vel.x == 1);
    assert(zrag_blend_pose(&body, &pose, 0));
    assert(node.pos.x == 2 && node.pos.y == -2 && node.pos.z == 0);
    assert(node.prev_pos.y == -2 && node.vel.x == 0);
}

static void test_invalid_body(void)
{
    struct zrag_node nodes[] = {{{}, {}, {}, 1, 1}, {{}, {}, {}, 1, 1}};
    struct zrag_joint j = {0, 1, 1, {1, 0, 0}, 1};
    struct zrag_body body = {nodes, 2, &j, 1};
    float gravity[3] = {};
    assert(!zrag_validate(nullptr));
    j.child = 0;
    assert(!zrag_validate(&body));
    j.child = 2;
    assert(!zrag_validate(&body));
    j.child = 1;
    j.rest_len = 0;
    assert(!zrag_validate(&body));
    j.rest_len = 1;
    j.max_cone_cos = 1.01f;
    assert(!zrag_validate(&body));
    j.max_cone_cos = -1;
    j.ref_axis.x = 0.5f;
    assert(!zrag_validate(&body));
    j.ref_axis.x = 1;
    nodes[1].radius = NAN;
    assert(!zrag_validate(&body));
    nodes[1].radius = 1;
    assert(!zrag_step(&body, 0, gravity, 0, 4));
    assert(!zrag_step(&body, 0, gravity, 1, 0));
    gravity[0] = NAN;
    assert(!zrag_step(&body, 0, gravity, 1, 4));
    gravity[0] = FLT_MAX;
    assert(!zrag_step(&body, 0, gravity, 2, 4));
    Vec pose[] = {{1, 2, 3}, {NAN, 0, 0}};
    assert(!zrag_blend_pose(&body, pose, 0));
    assert(!zrag_blend_pose(&body, pose, NAN));
    assert(nodes[0].pos.x == 0 && nodes[0].pos.y == 0);
    body.node_count = ZRAG_MAX_NODES + 1;
    assert(!zrag_validate(&body));
}

static void test_graph(void)
{
    const Vec centers[] = {{-2, 0, 0}, {-1, 0, 0}, {1, 0, 0}, {2, 0, 0}, {8, 0, 0}};
    struct zrag_bond bonds[] = {
        {1, 0, 2, false}, {1, 2, 3, false}, {2, 3, 10, false}, {4, 3, 0.1f, false}
    };
    const bool anchored[] = {false, true, false, false, false};
    uint16_t ids[5];
    struct zrag_fracture f = {5, anchored, bonds, 4, ids};
    uint32_t broken, count, detached;
    assert(zrag_fracture_compute_islands(&f, &count, &detached));
    assert(count == 1 && detached == 0);
    assert(zrag_fracture_apply_impulse(&f, centers, (Vec){}, 2, 8, &broken));
    assert(broken == 1 && bonds[1].broken);
    assert(!bonds[0].broken && !bonds[2].broken && !bonds[3].broken);
    hash_word(broken);
    assert(zrag_fracture_apply_impulse(&f, centers, (Vec){}, 2, 8, &broken));
    assert(broken == 0);
    assert(zrag_fracture_compute_islands(&f, &count, &detached));
    assert(count == 2 && detached == 3);
    for (int i = 0; i < 5; ++i) {
        assert(ids[i] == (i >= 2));
        hash_word(ids[i]);
    }
    f.bond_count = 0;
    assert(zrag_fracture_compute_islands(&f, &count, &detached));
    assert(count == 5 && detached == 4);
}

static void test_invalid_graph(void)
{
    Vec centers[] = {{}, {NAN, 0, 0}};
    struct zrag_bond bonds[] = {{0, 1, 1, false}, {1, 0, 1, false}};
    const bool anchored[2] = {};
    uint16_t ids[] = {7, 8};
    struct zrag_fracture f = {2, anchored, bonds, 2, ids};
    uint32_t count = 9, detached = 9;
    assert(!zrag_fracture_apply_impulse(&f, centers, (Vec){}, 1, 8, &count));
    assert(count == 0);
    centers[1].x = 0;
    assert(!zrag_fracture_apply_impulse(&f, centers, (Vec){}, 0, 8, &count));
    bonds[1].frag_a = 2;
    assert(!zrag_fracture_apply_impulse(&f, centers, (Vec){}, 1, 8, &count));
    assert(!bonds[0].broken && count == 0);
    assert(!zrag_fracture_compute_islands(&f, &count, &detached));
    assert(count == 0 && detached == 0 && ids[0] == 7);
    assert(!zrag_fracture_compute_islands(&f, nullptr, &detached));
}

int main(void)
{
    test_fall();
    test_constraints();
    test_blend();
    test_invalid_body();
    test_graph();
    test_invalid_graph();
    assert(digest == 0x3925c53080b70679ULL);
    printf("FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
