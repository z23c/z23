/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */

typedef struct {
    float position[3], rotation[4], scale[3];
} test_trs;

typedef struct {
    zscene_node_t parent;
    test_trs local, world;
} test_scene_node;

static test_scene_node read_scene_node(const struct zscene *scene, zscene_node_t node)
{
    test_scene_node result = {.parent = zscene_node_parent(scene, node)};
    assert(zscene_node_get_local_trs(scene, node, result.local.position,
                                     result.local.rotation, result.local.scale));
    assert(zscene_node_get_world_trs(scene, node, result.world.position,
                                     result.world.rotation, result.world.scale));
    return result;
}

static void same_trs(const test_trs *before, const test_trs *after)
{
    assert(memcmp(before->position, after->position, sizeof before->position) == 0);
    assert(memcmp(before->rotation, after->rotation, sizeof before->rotation) == 0);
    assert(memcmp(before->scale, after->scale, sizeof before->scale) == 0);
}

static void scene_rollback(void)
{
    fixture f;
    init(&f);
    zatt_host_id root = host(&f, "root", ZATT_CATEGORY_PROP, 1);
    zatt_host_id item = host(&f, "item", ZATT_CATEGORY_PROP, 1);
    zatt_socket_id target = socket(&f, root, "socket", ZATT_CATEGORY_PROP, 10);
    (void)attach(&f, target, item, pose(2, 3, 4, quat(1, 0, 0, 0), 1));
    OK(zatt_host_set_pose(&f.reg, root, pose(5, 6, 7, quat(1, 0, 0, 0), 2)));

    struct zscene scene;
    alignas(max_align_t) unsigned char storage[16384];
    assert(zscene_init(&scene, storage, sizeof storage, 3, 0, 24));
    zscene_node_t nodes[3];
    nodes[item] = zscene_node_create(&scene, "item", ZSCENE_NODE_NULL);
    nodes[root] = zscene_node_create(&scene, "root", nodes[item]);
    nodes[2] = zscene_node_create(&scene, "unmapped", nodes[root]);
    /* The unmapped child's world scale overflows after sync doubles its parent's scale. */
    assert(zscene_node_set_local_trs(&scene, nodes[2], (float[]){1, 2, 3},
                                    (float[]){0, 0, 0, 1}, (float[]){FLT_MAX, 1, 1}));
    assert(zscene_update_world_transforms(&scene));
    assert(zscene_node_count(&scene) == 3);
    test_scene_node before[3];
    for (size_t i = 0; i < 3; ++i)
        before[i] = read_scene_node(&scene, nodes[i]);

    assert(zatt_sync_scene(&f.reg, &scene, nodes, 2) == ZATT_NON_FINITE);
    assert(!scene.tx_active && zscene_node_count(&scene) == 3);
    for (size_t i = 0; i < 3; ++i) {
        test_scene_node after = read_scene_node(&scene, nodes[i]);
        assert(after.parent == before[i].parent);
        same_trs(&before[i].local, &after.local);
        same_trs(&before[i].world, &after.world);
    }
}

static void scene_leaf_rotation(void)
{
    fixture f;
    init(&f);
    zatt_host_id root = host(&f, "root", ZATT_CATEGORY_PROP, 1);
    zatt_host_id leaf = host(&f, "leaf", ZATT_CATEGORY_PROP, 1);
    zatt_socket_id target = socket(&f, root, "socket", ZATT_CATEGORY_PROP, 10);
    double unit = 1.0 / sqrt(30.0);
    (void)attach(&f, target, leaf, pose(0, 0, 0, quat(4*unit, unit, -2*unit, 3*unit), 1));

    struct zscene scene;
    alignas(max_align_t) unsigned char storage[16384];
    assert(zscene_init(&scene, storage, sizeof storage, 2, 0, 6));
    zscene_node_t nodes[2];
    nodes[root] = zscene_node_create(&scene, "root", ZSCENE_NODE_NULL);
    nodes[leaf] = zscene_node_create(&scene, "leaf", ZSCENE_NODE_NULL);
    OK(zatt_sync_scene(&f.reg, &scene, nodes, 2));
    test_scene_node synced = read_scene_node(&scene, nodes[leaf]);
    assert(synced.parent == nodes[root]);
    near(synced.world.rotation[0], unit);
    near(synced.world.rotation[1], -2*unit);
    near(synced.world.rotation[2], 3*unit);
    near(synced.world.rotation[3], 4*unit);
}
