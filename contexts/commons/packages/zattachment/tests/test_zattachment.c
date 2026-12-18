/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "zattachment/zattachment.h"
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define GOLDEN UINT64_C(0xef7c292843493fd7)
#define OK(call) assert((call) == ZATT_OK)

typedef struct {
    zatt_registry reg;
    zatt_host hosts[16];
    zatt_socket sockets[16];
    zatt_binding_slot bindings[16];
} fixture;

static zatt_pose pose(double x, double y, double z, zatt_quat q, double scale)
{
    return (zatt_pose){{x, y, z}, q, scale};
}

static zatt_pose identity(void)
{
    return zatt_pose_identity();
}

static zatt_quat quat(double w, double x, double y, double z)
{
    return (zatt_quat){w, x, y, z};
}

static void init(fixture *f)
{
    memset(f, 0, sizeof *f);
    OK(zatt_registry_init(&f->reg, f->hosts, 16, f->sockets, 16, f->bindings, 16));
}

static zatt_host_id host(fixture *f, const char *name, uint64_t category, double mass)
{
    zatt_host_id id;
    OK(zatt_host_add(&f->reg, name, category, mass, identity(), &id));
    return id;
}

static zatt_socket_id socket(fixture *f, zatt_host_id h, const char *name,
                             uint64_t categories, double mass)
{
    zatt_socket_id id;
    OK(zatt_socket_add(&f->reg, h, name, ZATT_SOCKET_GENERIC, identity(),
                       categories, mass, true, &id));
    return id;
}

static zatt_binding attach(fixture *f, zatt_socket_id s, zatt_host_id h, zatt_pose p)
{
    zatt_binding b;
    OK(zatt_attach(&f->reg, s, h, p, &b));
    return b;
}

static void near(double a, double b)
{
    assert(fabs(a - b) < 1e-6);
}

static void near_pose(zatt_pose a, zatt_pose b)
{
    near(a.position.x, b.position.x); near(a.position.y, b.position.y);
    near(a.position.z, b.position.z); near(a.rotation.w, b.rotation.w);
    near(a.rotation.x, b.rotation.x); near(a.rotation.y, b.rotation.y);
    near(a.rotation.z, b.rotation.z); near(a.scale, b.scale);
    near(a.rotation.w * a.rotation.w + a.rotation.x * a.rotation.x +
         a.rotation.y * a.rotation.y + a.rotation.z * a.rotation.z, 1.0);
}

#include "test_edges.h"

static void feed(uint64_t *hash, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        *hash = (*hash ^ (value & 255u)) * UINT64_C(1099511628211);
        value >>= 8;
    }
}

static void feed_number(uint64_t *hash, double value)
{
    feed(hash, (uint64_t)(int64_t)llround(value * 1e6));
}

static void feed_pose(uint64_t *hash, zatt_pose p)
{
    feed_number(hash, p.position.x); feed_number(hash, p.position.y);
    feed_number(hash, p.position.z); feed_number(hash, p.rotation.w);
    feed_number(hash, p.rotation.x); feed_number(hash, p.rotation.y);
    feed_number(hash, p.rotation.z); feed_number(hash, p.scale);
}

static void chain_and_mass(uint64_t *hash)
{
    const double c = 0.70710678118654752440;
    zatt_quat qz = quat(c, 0, 0, c), qx = quat(c, c, 0, 0), qi = quat(1, 0, 0, 0);
    fixture f; init(&f);
    zatt_host_id car = host(&f, "car", ZATT_CATEGORY_VEHICLE, 1200);
    zatt_host_id driver = host(&f, "driver", ZATT_CATEGORY_CHARACTER, 80);
    zatt_host_id light = host(&f, "light", ZATT_CATEGORY_TOOL, 2.5);
    zatt_socket_id seat, hand;
    OK(zatt_socket_add(&f.reg, car, "seat", ZATT_VEHICLE_SEAT,
        pose(2, 0, 0, qi, 1), ZATT_CATEGORY_CHARACTER, 200, true, &seat));
    OK(zatt_socket_add(&f.reg, driver, "hand-r", ZATT_HAND_R,
        pose(1, 0, 0, qx, .5), ZATT_CATEGORY_TOOL, 10, true, &hand));
    (void)attach(&f, seat, driver, pose(1, 1, 0, qi, 1));
    (void)attach(&f, hand, light, pose(0, 2, 0, qi, 1));
    OK(zatt_host_set_pose(&f.reg, car, pose(10, 20, 30, qz, 2)));
    zatt_pose world;
    OK(zatt_eval_world(&f.reg, light, &world));
    near_pose(world, pose(8, 28, 32, quat(.5, .5, .5, .5), 1));
    double mass;
    OK(zatt_subtree_mass(&f.reg, car, &mass)); near(mass, 82.5);
    OK(zatt_subtree_mass(&f.reg, driver, &mass)); near(mass, 2.5);
    feed_pose(hash, world); feed_number(hash, 82.5);

    struct zscene scene;
    alignas(max_align_t) unsigned char storage[16384];
    size_t bytes = zscene_bytes_needed(3, 0, 24);
    assert(bytes && bytes <= sizeof storage);
    assert(zscene_init(&scene, storage, bytes, 3, 0, 24));
    zscene_node_t nodes[3];
    nodes[car] = zscene_node_create(&scene, "car", ZSCENE_NODE_NULL);
    nodes[driver] = zscene_node_create(&scene, "driver", ZSCENE_NODE_NULL);
    nodes[light] = zscene_node_create(&scene, "light", ZSCENE_NODE_NULL);
    OK(zatt_sync_scene(&f.reg, &scene, nodes, 3));
    assert(zscene_node_parent(&scene, nodes[light]) == nodes[driver]);
    float p[3], q[4], s[3];
    assert(zscene_node_get_world_trs(&scene, nodes[light], p, q, s));
    assert(fabsf(p[0] - 8) < 1e-5f && fabsf(p[1] - 28) < 1e-5f &&
           fabsf(p[2] - 32) < 1e-5f && fabsf(q[3] - .5f) < 1e-5f &&
           fabsf(s[0] - 1) < 1e-5f);
}

static void transfer_and_cycles(uint64_t *hash)
{
    fixture f; init(&f);
    zatt_host_id d = host(&f, "driver", ZATT_CATEGORY_CHARACTER, 70);
    zatt_host_id light = host(&f, "light", ZATT_CATEGORY_TOOL, 4);
    zatt_host_id other = host(&f, "other", ZATT_CATEGORY_TOOL, 1);
    zatt_socket_id hand = socket(&f, d, "hand", ZATT_CATEGORY_TOOL, 5);
    zatt_socket_id belt = socket(&f, d, "belt", ZATT_CATEGORY_TOOL, 5);
    zatt_socket_id small = socket(&f, d, "small", ZATT_CATEGORY_TOOL, 3);
    zatt_socket_id cargo = socket(&f, d, "cargo", ZATT_CATEGORY_CARGO, 50);
    zatt_binding binding = attach(&f, hand, light, identity());
    OK(zatt_transfer(&f.reg, binding, belt, pose(.25, 0, 0, quat(1,0,0,0), 1)));
    (void)attach(&f, hand, other, identity());
    zatt_host_id a = host(&f, "a", ZATT_CATEGORY_PROP, 1);
    zatt_host_id b = host(&f, "b", ZATT_CATEGORY_PROP, 1);
    zatt_host_id c = host(&f, "c", ZATT_CATEGORY_PROP, 1);
    zatt_socket_id sa = socket(&f, a, "sa", ZATT_CATEGORY_PROP, 10);
    zatt_socket_id sb = socket(&f, b, "sb", ZATT_CATEGORY_PROP, 10);
    zatt_socket_id sc = socket(&f, c, "sc", ZATT_CATEGORY_PROP, 10);
    zatt_socket_id self = socket(&f, a, "self", ZATT_CATEGORY_PROP, 10);
    zatt_binding b_binding = attach(&f, sa, b, identity());
    (void)attach(&f, sb, c, identity());
    fixture before = f;
    assert(zatt_transfer(&f.reg, binding, small, identity()) == ZATT_MASS);
    assert(memcmp(&before, &f, sizeof f) == 0);
    assert(zatt_transfer(&f.reg, binding, cargo, identity()) == ZATT_CATEGORY);
    assert(memcmp(&before, &f, sizeof f) == 0);
    assert(zatt_transfer(&f.reg, binding, hand, identity()) == ZATT_OCCUPIED);
    assert(memcmp(&before, &f, sizeof f) == 0);
    assert(zatt_transfer(&f.reg, b_binding, sc, identity()) == ZATT_CYCLE);
    assert(memcmp(&before, &f, sizeof f) == 0);
    zatt_binding rejected = UINT64_C(0x12345678);
    assert(zatt_attach(&f.reg, sc, a, identity(), &rejected) == ZATT_CYCLE);
    assert(rejected == UINT64_C(0x12345678) && memcmp(&before, &f, sizeof f) == 0);
    assert(zatt_attach(&f.reg, self, a, identity(), &rejected) == ZATT_CYCLE);
    assert(rejected == UINT64_C(0x12345678) && memcmp(&before, &f, sizeof f) == 0);
    zatt_pose world; OK(zatt_eval_world(&f.reg, light, &world));
    near(world.position.x, .25); feed_pose(hash, world);
    feed(hash, ZATT_MASS); feed(hash, ZATT_CATEGORY);
    feed(hash, ZATT_OCCUPIED); feed(hash, ZATT_CYCLE);
}

static void detach_and_aba(uint64_t *hash)
{
    const double c = 0.70710678118654752440;
    fixture f; init(&f);
    zatt_host_id car = host(&f, "car", ZATT_CATEGORY_VEHICLE, 900);
    zatt_host_id mug = host(&f, "mug", ZATT_CATEGORY_PROP, .4);
    zatt_socket_id surface;
    OK(zatt_socket_add(&f.reg, car, "surface", ZATT_FURNITURE_SURFACE,
        pose(1, 0, 0, quat(1,0,0,0), 1), ZATT_CATEGORY_PROP, 5, true, &surface));
    OK(zatt_host_set_pose(&f.reg, car, pose(5, -2, 7, quat(c,0,0,c), 1.5)));
    zatt_binding old = attach(&f, surface, mug, pose(0, 1, 0, quat(c,c,0,0), 1));
    zatt_pose expected, detached, current;
    OK(zatt_eval_world(&f.reg, mug, &expected));
    OK(zatt_detach(&f.reg, old, &detached));
    near_pose(detached, expected);
    OK(zatt_eval_world(&f.reg, mug, &current)); near_pose(current, expected);
    zatt_binding fresh = attach(&f, surface, mug, pose(0, 1, 0, quat(c,c,0,0), 1));
    assert(old != fresh && zcontract_handle_unpack(old).index ==
           zcontract_handle_unpack(fresh).index);
    fixture before = f;
    zatt_pose untouched = pose(99, 98, 97, quat(1,0,0,0), 1);
    assert(zatt_detach(&f.reg, old, &untouched) == ZATT_STALE_HANDLE);
    assert(memcmp(&before, &f, sizeof f) == 0);
    assert(zatt_transfer(&f.reg, old, surface, identity()) == ZATT_STALE_HANDLE);
    assert(memcmp(&before, &f, sizeof f) == 0);
    OK(zatt_eval_world(&f.reg, mug, &current)); near_pose(current, expected);
    feed_pose(hash, detached); feed(hash, old); feed(hash, fresh);
}

static void invalid_inputs(uint64_t *hash)
{
    fixture f; init(&f);
    zatt_host_id root = host(&f, "root", ZATT_CATEGORY_PROP, 1);
    zatt_host_id item = host(&f, "item", ZATT_CATEGORY_PROP, 1);
    zatt_host_id extra = host(&f, "extra", ZATT_CATEGORY_PROP, 1);
    zatt_socket_id target;
    OK(zatt_socket_add(&f.reg, root, "target", ZATT_SOCKET_GENERIC, identity(),
                       ZATT_CATEGORY_PROP, 20, false, &target));
    zatt_pose bad[] = {
        pose(NAN,0,0,quat(1,0,0,0),1), pose(0,INFINITY,0,quat(1,0,0,0),1),
        pose(0,0,0,quat(2,0,0,0),1), pose(0,0,0,quat(1,0,0,0),-1)
    };
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        fixture before = f; zatt_binding out = 77;
        assert(zatt_attach(&f.reg, target, item, bad[i], &out) != ZATT_OK);
        assert(out == 77 && memcmp(&before, &f, sizeof f) == 0);
        assert(zatt_host_set_pose(&f.reg, root, bad[i]) != ZATT_OK);
        assert(memcmp(&before, &f, sizeof f) == 0);
        feed(hash, i);
    }
    double bad_mass[] = {-1, NAN, INFINITY};
    for (unsigned i = 0; i < 3; ++i) {
        fixture before = f; zatt_host_id h = 77; zatt_socket_id s = 88;
        assert(zatt_host_add(&f.reg, "bad", 1, bad_mass[i], identity(), &h) != ZATT_OK);
        assert(h == 77 && memcmp(&before, &f, sizeof f) == 0);
        assert(zatt_socket_add(&f.reg, root, "bad", 0, identity(), 1,
                               bad_mass[i], true, &s) != ZATT_OK);
        assert(s == 88 && memcmp(&before, &f, sizeof f) == 0);
    }
    fixture before = f;
    assert(zatt_attach(NULL, target, item, identity(), &(zatt_binding){0}) == ZATT_INVALID_ARG);
    assert(zatt_attach(&f.reg, target, item, identity(), NULL) == ZATT_INVALID_ARG);
    assert(zatt_eval_world(&f.reg, item, NULL) == ZATT_INVALID_ARG);
    assert(zatt_transfer(&f.reg, 0, target, identity()) == ZATT_INVALID_ARG);
    assert(memcmp(&before, &f, sizeof f) == 0);
    f.reg.host_capacity = f.reg.host_count; before = f;
    zatt_host_id full_host = 77;
    assert(zatt_host_add(&f.reg, "full", 1, 1, identity(), &full_host) == ZATT_CAPACITY);
    assert(full_host == 77 && memcmp(&before, &f, sizeof f) == 0);
    f.reg.socket_capacity = f.reg.socket_count; before = f;
    zatt_socket_id full_socket = 88;
    assert(zatt_socket_add(&f.reg, root, "full", 0, identity(), 1, 1,
                           true, &full_socket) == ZATT_CAPACITY);
    assert(full_socket == 88 && memcmp(&before, &f, sizeof f) == 0);
    f.reg.binding_capacity = 1;
    zatt_binding live = attach(&f, target, item, identity()); before = f;
    zatt_binding full = 99;
    assert(zatt_attach(&f.reg, target, extra, identity(), &full) == ZATT_CAPACITY);
    assert(full == 99 && memcmp(&before, &f, sizeof f) == 0);
    assert(zatt_transfer(&f.reg, live, target, bad[0]) != ZATT_OK);
    assert(memcmp(&before, &f, sizeof f) == 0);
    zatt_pose detached; OK(zatt_detach(&f.reg, live, &detached)); before = f;
    assert(zatt_detach(&f.reg, live, &detached) == ZATT_STALE_HANDLE);
    assert(memcmp(&before, &f, sizeof f) == 0);
    feed(hash, ZATT_CAPACITY); feed(hash, ZATT_STALE_HANDLE);
}

static void depth_limit(uint64_t *hash)
{
    fixture f; init(&f);
    zatt_socket_id sockets[9];
    for (uint32_t i = 0; i < 10; ++i) {
        char name[2] = {(char)('a' + i), 0};
        zatt_host_id h = host(&f, name, ZATT_CATEGORY_PROP, 1);
        if (i < 9) sockets[i] = socket(&f, h, "s", ZATT_CATEGORY_PROP, 20);
    }
    for (uint32_t i = 1; i < 9; ++i) (void)attach(&f, sockets[i-1], i, identity());
    fixture before = f; zatt_binding rejected = 55;
    assert(zatt_attach(&f.reg, sockets[8], 9, identity(), &rejected) == ZATT_DEPTH);
    assert(rejected == 55 && memcmp(&before, &f, sizeof f) == 0);

    zatt_host_id leaf = host(&f, "leaf", ZATT_CATEGORY_PROP, 1);
    zatt_socket_id subtree = socket(&f, 9, "branch", ZATT_CATEGORY_PROP, 20);
    zatt_socket_id deep = socket(&f, 7, "deep", ZATT_CATEGORY_PROP, 20);
    zatt_socket_id shallow = socket(&f, 0, "shallow", ZATT_CATEGORY_PROP, 20);
    (void)attach(&f, subtree, leaf, identity());
    /* The subtree root would fit at depth 8, but its leaf would reach 9. */
    memcpy(&before, &f, sizeof f);
    assert(zatt_attach(&f.reg, deep, 9, identity(), &rejected) == ZATT_DEPTH);
    assert(rejected == 55 && memcmp(&before, &f, sizeof f) == 0);
    zatt_binding branch = attach(&f, shallow, 9, identity());
    memcpy(&before, &f, sizeof f);
    assert(zatt_transfer(&f.reg, branch, deep, identity()) == ZATT_DEPTH);
    assert(memcmp(&before, &f, sizeof f) == 0);
    feed(hash, ZATT_DEPTH);
}

int main(void)
{
    uint64_t digest = UINT64_C(14695981039346656037);
    chain_and_mass(&digest); transfer_and_cycles(&digest);
    detach_and_aba(&digest); invalid_inputs(&digest); depth_limit(&digest);
    scene_rollback(); scene_leaf_rotation();
    if (digest != GOLDEN) {
        fprintf(stderr, "golden=%016" PRIx64 "\n", digest);
        return 1;
    }
    printf("PASS fnv1a64=%016" PRIx64 "\n", digest);
    return 0;
}
