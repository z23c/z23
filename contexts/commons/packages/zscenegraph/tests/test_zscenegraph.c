/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zscenegraph/zscenegraph.h"

#undef NDEBUG
#include <assert.h>

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { CAP = 24 };
typedef struct fixture {
    zsg_scene scene;
    zsg_node nodes[CAP];
    uint32_t traversal[CAP];
} fixture;

static void setup(fixture *f)
{
    assert(zsg_init(&f->scene, f->nodes, CAP, f->traversal, CAP));
}

static zsg_handle add(fixture *f, zsg_handle parent)
{
    zsg_handle result;
    assert(zsg_node_create(&f->scene, parent, &result));
    return result;
}

static zsg_trs make_trs(double x, double y, double z, double angle,
                        double sx, double sy, double sz)
{
    zsg_trs result = zsg_trs_identity();
    result.translation = (zsg_vec3){{x, y, z}};
    result.rotation = (zsg_quat){{0.0, 0.0, sin(angle * 0.5), cos(angle * 0.5)}};
    result.scale = (zsg_vec3){{sx, sy, sz}};
    return result;
}

static zsg_mat4 reference_local(zsg_trs trs)
{
    double c = cos(2.0 * asin(trs.rotation.v[2]));
    double s = sin(2.0 * asin(trs.rotation.v[2]));
    const double *t = trs.translation.v;
    const double *k = trs.scale.v;
    return (zsg_mat4){{c*k[0], -s*k[1], 0.0, t[0],
                       s*k[0], c*k[1], 0.0, t[1],
                       0.0, 0.0, k[2], t[2], 0.0, 0.0, 0.0, 1.0}};
}

static zsg_mat4 reference_multiply(zsg_mat4 a, zsg_mat4 b)
{
    zsg_mat4 result;
    for (size_t r = 0; r < 4; r++) {
        for (size_t c = 0; c < 4; c++) {
            result.m[r * 4 + c] = 0.0;
            for (size_t k = 0; k < 4; k++)
                result.m[r * 4 + c] += a.m[r * 4 + k] * b.m[k * 4 + c];
        }
    }
    return result;
}

static void close_matrix(zsg_mat4 actual, zsg_mat4 expected)
{
    for (size_t i = 0; i < 16; i++) assert(fabs(actual.m[i] - expected.m[i]) < 1e-11);
}

static uint64_t matrices(fixture *f)
{
    zsg_stats stats;
    assert(zsg_get_stats(&f->scene, &stats));
    return stats.matrix_updates;
}

static uint64_t bounds_updates(fixture *f)
{
    zsg_stats stats;
    assert(zsg_get_stats(&f->scene, &stats));
    return stats.bounds_updates;
}

static void test_deep_dirty(void)
{
    fixture f;
    setup(&f);
    zsg_handle chain[8];
    zsg_handle parent = ZSG_HANDLE_NULL;
    zsg_mat4 expected = {{1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1}};
    for (unsigned i = 0; i < 8; i++) {
        chain[i] = add(&f, parent);
        parent = chain[i];
        zsg_trs local = make_trs(0.5 * (i + 1), -0.25 * i, 0.75,
            0.125 * (i + 1), 1.0 + 0.1 * i, 0.75 + 0.05 * i, 1.25);
        assert(zsg_set_local(&f.scene, chain[i], &local));
        expected = reference_multiply(expected, reference_local(local));
    }
    zsg_handle branch = add(&f, chain[0]);
    assert(zsg_update_transforms(&f.scene) && matrices(&f) == 9);
    zsg_mat4 actual;
    assert(zsg_get_world(&f.scene, chain[7], &actual));
    close_matrix(actual, expected);
    assert(zsg_update_transforms(&f.scene) && matrices(&f) == 9);
    zsg_mat4 clean_branch, clean_top;
    assert(zsg_get_world(&f.scene, branch, &clean_branch));
    assert(zsg_get_world(&f.scene, chain[2], &clean_top));
    zsg_trs changed;
    assert(zsg_get_local(&f.scene, chain[3], &changed));
    changed.translation.v[0] += 1.5;
    assert(zsg_set_local(&f.scene, chain[3], &changed));
    assert(zsg_update_transforms(&f.scene) && matrices(&f) == 14);
    zsg_mat4 after;
    assert(zsg_get_world(&f.scene, branch, &after));
    assert(memcmp(&after, &clean_branch, sizeof(after)) == 0);
    assert(zsg_get_world(&f.scene, chain[2], &after));
    assert(memcmp(&after, &clean_top, sizeof(after)) == 0);
}

static void test_reparent(void)
{
    fixture f;
    setup(&f);
    zsg_handle a = add(&f, ZSG_HANDLE_NULL), b = add(&f, ZSG_HANDLE_NULL);
    zsg_handle x = add(&f, a), g = add(&f, x);
    zsg_trs ta = make_trs(10,0,0, 0.7, 2,2,2);
    zsg_trs tb = make_trs(-4,3,1, -0.4, 0.5,0.5,0.5);
    tb.rotation = (zsg_quat){{0.0, sin(-0.2), 0.0, cos(-0.2)}};
    zsg_trs tx = make_trs(1,2,0, 0.3, 1,1,1);
    tx.rotation = (zsg_quat){{sin(0.15), 0.0, 0.0, cos(0.15)}};
    zsg_trs tg = make_trs(0,1,2, -0.2, 1.5,1.5,1.5);
    assert(zsg_set_local(&f.scene,a,&ta) && zsg_set_local(&f.scene,b,&tb));
    assert(zsg_set_local(&f.scene,x,&tx) && zsg_set_local(&f.scene,g,&tg));
    assert(zsg_update_transforms(&f.scene));
    zsg_mat4 wx, wg;
    assert(zsg_get_world(&f.scene,x,&wx) && zsg_get_world(&f.scene,g,&wg));
    uint64_t digest;
    assert(zsg_digest(&f.scene,&digest));
    assert(!zsg_node_reparent(&f.scene,a,a,ZSG_REPARENT_PRESERVE_LOCAL));
    assert(!zsg_node_reparent(&f.scene,a,g,ZSG_REPARENT_PRESERVE_LOCAL));
    assert(!zsg_node_reparent(&f.scene,x,g,ZSG_REPARENT_PRESERVE_WORLD));
    uint64_t after_cycles;
    assert(zsg_digest(&f.scene,&after_cycles) && after_cycles == digest);
    assert(zsg_node_reparent(&f.scene,x,b,ZSG_REPARENT_PRESERVE_WORLD));
    assert(zsg_update_transforms(&f.scene));
    zsg_mat4 actual;
    assert(zsg_get_world(&f.scene,x,&actual));
    close_matrix(actual, wx);
    assert(zsg_get_world(&f.scene,g,&actual));
    close_matrix(actual, wg);
    zsg_trs local;
    assert(zsg_get_local(&f.scene,x,&local));
    assert(zsg_node_reparent(&f.scene,x,a,ZSG_REPARENT_PRESERVE_LOCAL));
    zsg_trs moved;
    assert(zsg_get_local(&f.scene,x,&moved));
    assert(memcmp(&local,&moved,sizeof(local)) == 0);
}

static void test_shear_rejected(void)
{
    fixture f;
    setup(&f);
    zsg_handle root = add(&f,ZSG_HANDLE_NULL), child = add(&f,root);
    zsg_trs a = make_trs(0,0,0, 0.7853981633974483, 2,1,1);
    zsg_trs b = make_trs(1,0,0, 0.7853981633974483, 1,1,1);
    assert(zsg_set_local(&f.scene,root,&a) && zsg_set_local(&f.scene,child,&b));
    assert(zsg_update_transforms(&f.scene));
    assert(!zsg_node_reparent(&f.scene,child,ZSG_HANDLE_NULL,
                              ZSG_REPARENT_PRESERVE_WORLD));
    zsg_handle parent;
    assert(zsg_node_parent(&f.scene,child,&parent));
    assert(parent.index == root.index && parent.generation == root.generation);
}

static void test_camera(void)
{
    fixture f;
    setup(&f);
    zsg_handle root = add(&f,ZSG_HANDLE_NULL), object = add(&f,root);
    zsg_trs a = make_trs(1.0e7,-1.0e7,4.0e6, 0,1,1,1);
    zsg_trs b = make_trs(1.25,0,0, 0,1,1,1);
    assert(zsg_set_local(&f.scene,root,&a) && zsg_set_local(&f.scene,object,&b));
    assert(zsg_update_transforms(&f.scene));
    double origin[3] = {1.0e7,-1.0e7,4.0e6};
    zsg_gpu_mat4 gpu;
    assert(zsg_camera_matrix(&f.scene,object,origin,&gpu));
    assert(gpu.m[12] == 1.25f && gpu.m[13] == 0.0f && gpu.m[14] == 0.0f);
    assert(fabs((double)gpu.m[12] - 1.25) < 1e-6);
    assert(gpu.m[0] == 1.0f && gpu.m[5] == 1.0f && gpu.m[10] == 1.0f);
}

static void close_bounds(zsg_aabb box, double lo, double hi)
{
    assert(box.valid && box.min[0] == lo && box.max[0] == hi);
    assert(box.min[1] == -2.0 && box.max[1] == 2.0);
    assert(box.min[2] == -2.0 && box.max[2] == 2.0);
}

static void test_bounds(void)
{
    fixture f;
    setup(&f);
    zsg_handle root = add(&f,ZSG_HANDLE_NULL), child = add(&f,root);
    zsg_trs a = make_trs(10,0,0, 0,2,2,2), b = make_trs(1,0,0, 0,1,1,1);
    zsg_aabb local = {{-1,-1,-1},{1,1,1},true};
    assert(zsg_set_local(&f.scene,root,&a) && zsg_set_local(&f.scene,child,&b));
    assert(zsg_set_local_bounds(&f.scene,child,&local));
    assert(!zsg_update_bounds(&f.scene));
    assert(zsg_update_transforms(&f.scene) && zsg_update_bounds(&f.scene));
    zsg_aabb world;
    assert(zsg_get_world_bounds(&f.scene,child,&world));
    close_bounds(world,10,14);
    assert(zsg_get_world_bounds(&f.scene,root,&world));
    close_bounds(world,10,14);
    assert(bounds_updates(&f) == 2);
    assert(zsg_update_transforms(&f.scene) && zsg_update_bounds(&f.scene));
    assert(bounds_updates(&f) == 2);
    b.translation.v[0] = 2;
    assert(zsg_set_local(&f.scene,child,&b));
    assert(zsg_update_transforms(&f.scene) && zsg_update_bounds(&f.scene));
    assert(zsg_get_world_bounds(&f.scene,root,&world));
    close_bounds(world,12,16);
    assert(bounds_updates(&f) == 4);
}

static void test_handles_full(void)
{
    fixture f;
    setup(&f);
    zsg_handle nodes[CAP];
    for (unsigned i = 0; i < CAP; i++) nodes[i] = add(&f,ZSG_HANDLE_NULL);
    zsg_handle unchanged = {123,456}, out = unchanged;
    assert(!zsg_node_create(&f.scene,ZSG_HANDLE_NULL,&out));
    assert(out.index == unchanged.index && out.generation == unchanged.generation);
    zsg_handle stale = nodes[5];
    assert(zsg_node_destroy(&f.scene,stale));
    assert(!zsg_node_exists(&f.scene,stale) && !zsg_node_destroy(&f.scene,stale));
    assert(!zsg_set_local(&f.scene,stale,&(zsg_trs){0}));
    zsg_handle replacement = add(&f,ZSG_HANDLE_NULL);
    assert(replacement.index == stale.index);
    assert(replacement.generation != stale.generation);
    assert(zsg_node_exists(&f.scene,replacement));
}

static void test_subtree_destroy(void)
{
    fixture f;
    setup(&f);
    zsg_handle root = add(&f,ZSG_HANDLE_NULL);
    zsg_handle child = add(&f,root), grandchild = add(&f,child);
    assert(zsg_node_destroy(&f.scene,root) && zsg_node_count(&f.scene) == 0);
    assert(!zsg_node_exists(&f.scene,child) && !zsg_node_exists(&f.scene,grandchild));
    zsg_handle again = add(&f,ZSG_HANDLE_NULL);
    assert(again.index == grandchild.index && again.generation != grandchild.generation);
}

static void test_validation(void)
{
    fixture f;
    setup(&f);
    assert(!zsg_init(&f.scene,f.nodes,CAP,(uint32_t *)f.nodes,CAP));
    assert(!zsg_init((zsg_scene *)f.nodes,f.nodes,CAP,f.traversal,CAP));
    zsg_handle node = add(&f,ZSG_HANDLE_NULL);
    zsg_trs original;
    assert(zsg_get_local(&f.scene,node,&original));
    zsg_trs bad = zsg_trs_identity();
    bad.translation.v[0] = NAN;
    assert(!zsg_set_local(&f.scene,node,&bad));
    bad = zsg_trs_identity();
    bad.scale.v[1] = INFINITY;
    assert(!zsg_set_local(&f.scene,node,&bad));
    bad = zsg_trs_identity();
    bad.rotation = (zsg_quat){{0,0,0,0}};
    assert(!zsg_set_local(&f.scene,node,&bad));
    bad.scale.v[0] = 0;
    assert(!zsg_set_local(&f.scene,node,&bad));
    zsg_trs current;
    assert(zsg_get_local(&f.scene,node,&current));
    assert(memcmp(&current,&original,sizeof(current)) == 0);
    assert(zsg_set_local(&f.scene,node,&f.nodes[node.index].local));
    assert(!zsg_set_local(&f.scene,node,NULL) && !zsg_get_local(&f.scene,node,NULL));
    zsg_handle invalid = {CAP,1};
    assert(!zsg_node_exists(&f.scene,invalid));
    invalid = node;
    invalid.generation++;
    assert(!zsg_node_exists(&f.scene,invalid));
    zsg_aabb box = {{1,0,0},{0,2,2},true};
    assert(!zsg_set_local_bounds(&f.scene,node,&box));
    box.min[0] = NAN;
    assert(!zsg_set_local_bounds(&f.scene,node,&box));
}

static void test_empty_digest(void)
{
    fixture f;
    setup(&f);
    uint64_t a, b;
    assert(zsg_update_transforms(&f.scene) && zsg_update_bounds(&f.scene));
    assert(matrices(&f) == 0 && bounds_updates(&f) == 0);
    assert(zsg_digest(&f.scene,&a) && zsg_digest(&f.scene,&b) && a == b);
    assert(!zsg_digest(&f.scene,NULL) && !zsg_digest(NULL,&a));
    assert(!zsg_update_transforms(NULL) && !zsg_node_parent(&f.scene,ZSG_HANDLE_NULL,NULL));
}

static void test_overflow_camera_guards(void)
{
    fixture f;
    setup(&f);
    zsg_handle root = add(&f,ZSG_HANDLE_NULL), child = add(&f,root);
    zsg_trs huge = make_trs(0,0,0,0,DBL_MAX,1,1);
    assert(zsg_set_local(&f.scene,root,&huge) && zsg_set_local(&f.scene,child,&huge));
    assert(!zsg_update_transforms(&f.scene));
    zsg_mat4 world;
    assert(!zsg_get_world(&f.scene,child,&world));
    fixture c;
    setup(&c);
    zsg_handle node = add(&c,ZSG_HANDLE_NULL);
    huge = make_trs(DBL_MAX,0,0,0,1,1,1);
    assert(zsg_set_local(&c.scene,node,&huge) && zsg_update_transforms(&c.scene));
    double origin[3] = {-DBL_MAX,0,0};
    zsg_gpu_mat4 gpu;
    memset(&gpu,0x5a,sizeof(gpu));
    zsg_gpu_mat4 before = gpu;
    assert(!zsg_camera_matrix(&c.scene,node,origin,&gpu));
    assert(memcmp(&gpu,&before,sizeof(gpu)) == 0);
    origin[0] = NAN;
    assert(!zsg_camera_matrix(&c.scene,node,origin,&gpu));
    assert(!zsg_camera_matrix(&c.scene,node,NULL,&gpu));
    assert(!zsg_camera_matrix(&c.scene,node,origin,NULL));
}

static void test_digest_repeatable(void)
{
    fixture a, b;
    setup(&a);
    setup(&b);
    zsg_handle ar = add(&a,ZSG_HANDLE_NULL), ac = add(&a,ar);
    zsg_handle br = add(&b,ZSG_HANDLE_NULL), bc = add(&b,br);
    zsg_trs trs = make_trs(3,4,5,0.25,2,3,4);
    assert(zsg_set_local(&a.scene,ac,&trs) && zsg_set_local(&b.scene,bc,&trs));
    assert(zsg_update_transforms(&a.scene) && zsg_update_transforms(&b.scene));
    assert(zsg_update_bounds(&a.scene) && zsg_update_bounds(&b.scene));
    uint64_t da, db, again;
    assert(zsg_digest(&a.scene,&da) && zsg_digest(&b.scene,&db) && da == db);
    assert(zsg_update_transforms(&a.scene) && zsg_digest(&a.scene,&again) && again == da);
    trs.translation.v[0]++;
    assert(zsg_set_local(&a.scene,ac,&trs) && zsg_update_transforms(&a.scene));
    assert(zsg_digest(&a.scene,&again) && again != da);
}

int main(void)
{
    test_deep_dirty(); test_reparent(); test_shear_rejected();
    test_camera(); test_bounds(); test_handles_full();
    test_subtree_destroy(); test_validation();
    test_empty_digest(); test_overflow_camera_guards(); test_digest_repeatable();
    puts("zscenegraph tests ok");
    return 0;
}
