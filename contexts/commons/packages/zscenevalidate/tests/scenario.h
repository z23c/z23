/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSV_SCENARIO_H
#define ZSV_SCENARIO_H

#include "zscenevalidate/zscenevalidate.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define ZSV_CHECK(condition) do {                                      \
    if (!(condition)) {                                                \
        fprintf(stderr, "line %d: %s\n", __LINE__, #condition);       \
        return false;                                                  \
    }                                                                  \
} while (0)

enum {
    ZSV_N_ROOT, ZSV_N_HOUSE_A, ZSV_N_HOUSE_B, ZSV_N_DOOR,
    ZSV_N_TARGET, ZSV_N_SEAT, ZSV_N_PORTAL, ZSV_N_WALL_A,
    ZSV_N_WALL_B, ZSV_N_FURNITURE, ZSV_N_PROP, ZSV_N_FLOOR,
    ZSV_N_COUNT
};

enum {
    ZSV_C_FLOOR, ZSV_C_WALL_A, ZSV_C_WALL_B,
    ZSV_C_FURNITURE, ZSV_C_PROP, ZSV_C_COUNT
};

struct zsv_fixture {
    unsigned char storage[8192];
    struct zscene scene;
    zag_node graph_nodes[16];
    zag_arc graph_arcs[16];
    uint32_t graph_work[40];
    zag_dag graph;
    zscene_node_t handle[ZSV_N_COUNT];
    zscene_node_t nodes[ZSV_N_COUNT];
    size_t node_count;
    struct zsv_asset_ref refs[4];
    struct zsv_link links[4];
    struct zsv_collider colliders[ZSV_C_COUNT];
};

struct zsv_scenario_result {
    struct zsv_report clean;
    struct zsv_report defective;
    struct zsv_report repaired;
    struct zsv_report truncated;
    struct zsv_issue issues[6];
    uint64_t digest;
};

static zscene_node_t zsv_add_node(struct zsv_fixture *f, const char *name,
                                  zscene_node_t parent, const float pos[3])
{
    zscene_node_t node = zscene_node_create(&f->scene, name, parent);
    if (node == ZSCENE_NODE_NULL)
        return node;
    if (!zscene_node_set_local_trs(&f->scene, node, pos,
                                   (float[]){0, 0, 0, 1}, (float[]){1, 1, 1}))
        return ZSCENE_NODE_NULL;
    f->handle[f->node_count] = node;
    f->nodes[f->node_count++] = node;
    return node;
}

static bool zsv_fixture_init(struct zsv_fixture *f)
{
    memset(f, 0, sizeof *f);
    ZSV_CHECK(zscene_bytes_needed(16, 0, 0) <= sizeof f->storage);
    ZSV_CHECK(zscene_init(&f->scene, f->storage, sizeof f->storage, 16, 0, 0));
    ZSV_CHECK(zag_dag_init(&f->graph, f->graph_nodes, 16, f->graph_arcs, 16,
                           f->graph_work, sizeof f->graph_work) == ZAG_OK);
    for (uint32_t i = 0; i < 8; i++) {
        zag_asset asset = {.asset_id = i, .version = 1, .kind = ZAG_KIND_MESH};
        ZSV_CHECK(zag_add_node(&f->graph, &asset) == ZAG_OK);
    }
    ZSV_CHECK(zsv_add_node(f, "neighborhood", ZSCENE_NODE_NULL,
                           (float[]){0, 0, 0}));
    ZSV_CHECK(zsv_add_node(f, "house-a", f->handle[ZSV_N_ROOT],
                           (float[]){-6, 0, 0}));
    ZSV_CHECK(zsv_add_node(f, "house-b", f->handle[ZSV_N_ROOT],
                           (float[]){6, 0, 0}));
    ZSV_CHECK(zsv_add_node(f, "door", f->handle[ZSV_N_HOUSE_A],
                           (float[]){0, 1, 0}));
    ZSV_CHECK(zsv_add_node(f, "door-target", f->handle[ZSV_N_HOUSE_B],
                           (float[]){0, 1, 0}));
    ZSV_CHECK(zsv_add_node(f, "seat", f->handle[ZSV_N_HOUSE_A],
                           (float[]){1, 0, 0}));
    ZSV_CHECK(zsv_add_node(f, "portal", f->handle[ZSV_N_HOUSE_B],
                           (float[]){0, 1, 1}));
    ZSV_CHECK(zsv_add_node(f, "wall-a", f->handle[ZSV_N_ROOT],
                           (float[]){-6.5f, 1.5f, 0}));
    ZSV_CHECK(zsv_add_node(f, "wall-b", f->handle[ZSV_N_ROOT],
                           (float[]){6.5f, 1.5f, 0}));
    ZSV_CHECK(zsv_add_node(f, "furniture", f->handle[ZSV_N_HOUSE_A],
                           (float[]){2, 0.5f, 3}));
    ZSV_CHECK(zsv_add_node(f, "prop", f->handle[ZSV_N_ROOT],
                           (float[]){0, 0.5f, 4.5f}));
    ZSV_CHECK(zsv_add_node(f, "floor", f->handle[ZSV_N_ROOT],
                           (float[]){0, -0.5f, 0}));
    ZSV_CHECK(f->node_count == ZSV_N_COUNT);
    ZSV_CHECK(zscene_update_world_transforms(&f->scene));
    f->refs[0] = (struct zsv_asset_ref){f->handle[ZSV_N_HOUSE_A], 0};
    f->refs[1] = (struct zsv_asset_ref){f->handle[ZSV_N_HOUSE_B], 1};
    f->refs[2] = (struct zsv_asset_ref){f->handle[ZSV_N_FURNITURE], 2};
    f->refs[3] = (struct zsv_asset_ref){f->handle[ZSV_N_PROP], 3};
    f->links[0] = (struct zsv_link){f->handle[ZSV_N_DOOR],
        f->handle[ZSV_N_TARGET], ZSV_LINK_DOOR};
    f->links[1] = (struct zsv_link){f->handle[ZSV_N_PORTAL],
        f->handle[ZSV_N_HOUSE_B], ZSV_LINK_PORTAL};
    f->links[2] = (struct zsv_link){f->handle[ZSV_N_SEAT],
        f->handle[ZSV_N_HOUSE_A], ZSV_LINK_SEAT};
    f->links[3] = (struct zsv_link){f->handle[ZSV_N_HOUSE_A],
        f->handle[ZSV_N_ROOT], ZSV_LINK_PARENT_BINDING};
    f->colliders[ZSV_C_FLOOR] = (struct zsv_collider){f->handle[ZSV_N_FLOOR],
        {{-20, -0.5f, -20}, {20, 0, 20}}, ZSV_COLLIDER_STATIC_SOLID};
    f->colliders[ZSV_C_WALL_A] = (struct zsv_collider){f->handle[ZSV_N_WALL_A],
        {{-7, 0, -1}, {-6, 3, 1}}, ZSV_COLLIDER_STATIC_SOLID};
    f->colliders[ZSV_C_WALL_B] = (struct zsv_collider){f->handle[ZSV_N_WALL_B],
        {{6, 0, -1}, {7, 3, 1}}, ZSV_COLLIDER_STATIC_SOLID};
    f->colliders[ZSV_C_FURNITURE] = (struct zsv_collider){f->handle[ZSV_N_FURNITURE],
        {{-4.5f, 0, 2.5f}, {-3.5f, 1, 3.5f}}, ZSV_COLLIDER_STATIC_SOLID};
    f->colliders[ZSV_C_PROP] = (struct zsv_collider){f->handle[ZSV_N_PROP],
        {{-0.5f, 0, 4}, {0.5f, 1, 5}},
        ZSV_COLLIDER_STATIC_SOLID | ZSV_COLLIDER_GROUNDED_PROP};
    return true;
}

static void zsv_fixture_clone(const struct zsv_fixture *source,
                              struct zsv_fixture *copy)
{
    *copy = *source;
    copy->scene.storage = copy->storage;
    copy->scene.nodes = copy->storage +
        ((unsigned char *)source->scene.nodes - source->storage);
    copy->scene.props = copy->storage +
        ((unsigned char *)source->scene.props - source->storage);
    copy->scene.edits = copy->storage +
        ((unsigned char *)source->scene.edits - source->storage);
    copy->graph.nodes = copy->graph_nodes;
    copy->graph.arcs = copy->graph_arcs;
    copy->graph.work = (void *)copy->graph_work;
}

static struct zsv_world zsv_fixture_world(const struct zsv_fixture *f)
{
    return (struct zsv_world){
        .scene = &f->scene, .assets = &f->graph,
        .nodes = f->nodes, .node_count = f->node_count,
        .asset_refs = f->refs, .asset_ref_count = 4,
        .links = f->links, .link_count = 4,
        .colliders = f->colliders, .collider_count = ZSV_C_COUNT
    };
}

static bool zsv_set_furniture_scale(struct zsv_fixture *f, float x)
{
    return zscene_node_set_local_trs(&f->scene, f->handle[ZSV_N_FURNITURE],
        (float[]){2, 0.5f, 3}, (float[]){0, 0, 0, 1}, (float[]){x, 1, 1});
}

static bool zsv_set_portal_position(struct zsv_fixture *f, float x)
{
    return zscene_node_set_local_trs(&f->scene, f->handle[ZSV_N_PORTAL],
        (float[]){x, 1, 1}, (float[]){0, 0, 0, 1}, (float[]){1, 1, 1});
}

static bool zsv_inject(struct zsv_fixture *f)
{
    f->refs[2].asset_id = 63;
    ZSV_CHECK(zscene_node_destroy(&f->scene, f->handle[ZSV_N_TARGET]));
    for (size_t i = ZSV_N_TARGET; i + 1 < f->node_count; i++)
        f->nodes[i] = f->nodes[i + 1];
    f->nodes[--f->node_count] = ZSCENE_NODE_NULL;
    ZSV_CHECK(zsv_set_furniture_scale(f, 0));
    ZSV_CHECK(zsv_set_portal_position(f, 60));
    f->colliders[ZSV_C_WALL_B].bounds =
        (struct zcol_aabb){{-6.75f, 0, -1}, {-6.25f, 3, 1}};
    f->colliders[ZSV_C_PROP].bounds.min.y = 2.5f;
    f->colliders[ZSV_C_PROP].bounds.max.y = 3.5f;
    return true;
}

static bool zsv_repair(struct zsv_fixture *f)
{
    f->refs[2].asset_id = 2;
    zscene_node_t target = zsv_add_node(f, "door-target-repaired",
        f->handle[ZSV_N_HOUSE_B], (float[]){0, 1, 0});
    ZSV_CHECK(target != ZSCENE_NODE_NULL);
    f->handle[ZSV_N_TARGET] = target;
    f->links[0].target = target;
    ZSV_CHECK(zsv_set_furniture_scale(f, 1));
    ZSV_CHECK(zsv_set_portal_position(f, 0));
    f->colliders[ZSV_C_WALL_B].bounds =
        (struct zcol_aabb){{6, 0, -1}, {7, 3, 1}};
    f->colliders[ZSV_C_PROP].bounds.min.y = 0;
    f->colliders[ZSV_C_PROP].bounds.max.y = 1;
    ZSV_CHECK(f->node_count == ZSV_N_COUNT);
    return true;
}

static bool zsv_defect_report_ok(const struct zsv_scenario_result *result)
{
    static const enum zsv_rule_id rules[6] = {
        ZSV_DEGENERATE_SCALE_OR_QUAT, ZSV_MISSING_ASSET_REF,
        ZSV_DANGLING_LINK, ZSV_OUT_OF_WORLD_BOUNDS,
        ZSV_SOLID_OVERLAP_ANOMALY, ZSV_FLOATING_PROP_WARNING
    };
    ZSV_CHECK(result->defective.total_errors == 5);
    ZSV_CHECK(result->defective.total_warnings == 1);
    ZSV_CHECK(result->defective.total_issues == 6);
    ZSV_CHECK(result->defective.returned_issues == 6);
    ZSV_CHECK(!result->defective.truncated && !result->defective.valid);
    for (size_t i = 0; i < 6; i++) {
        ZSV_CHECK(result->issues[i].rule_id == rules[i]);
        ZSV_CHECK(result->issues[i].severity ==
                  (i == 5 ? ZSV_WARNING : ZSV_ERROR));
        if (i)
            ZSV_CHECK(result->issues[i - 1].rule_id < result->issues[i].rule_id);
    }
    ZSV_CHECK(result->issues[0].measured_value == 0.0);
    ZSV_CHECK(result->issues[1].secondary_node_or_asset == 63);
    ZSV_CHECK(result->issues[4].measured_value == 0.75);
    ZSV_CHECK(result->issues[5].measured_value == 2.5);
    return true;
}

static bool zsv_rejections(struct zsv_fixture *f)
{
    struct zsv_world world = zsv_fixture_world(f);
    struct zsv_config config = zsv_config_default();
    struct zsv_issue issues[6];
    struct zsv_report report;
    struct zsv_fixture snapshot;
    memcpy(&snapshot, f, sizeof snapshot);
    ZSV_CHECK(zsv_validate(NULL, &config, issues, 6, &report) == ZCONTRACT_INVALID_ARG);
    ZSV_CHECK(zsv_validate(&world, NULL, issues, 6, &report) == ZCONTRACT_INVALID_ARG);
    ZSV_CHECK(zsv_validate(&world, &config, NULL, 1, &report) == ZCONTRACT_INVALID_ARG);
    ZSV_CHECK(zsv_validate(&world, &config, NULL, 0, &report) == ZCONTRACT_OK);
    ZSV_CHECK(report.total_errors == 5 && report.total_warnings == 1 &&
              report.truncated && !report.valid && report.returned_issues == 0);
    ZSV_CHECK(zsv_validate(&world, &config, issues, 6,
                           (struct zsv_report *)f->storage) == ZCONTRACT_INVALID_ARG);
    ZSV_CHECK(memcmp(&snapshot, f, sizeof snapshot) == 0);
    config.max_penetration = NAN;
    ZSV_CHECK(zsv_validate(&world, &config, issues, 6, &report) == ZCONTRACT_INVALID_ARG);
    ZSV_CHECK(!report.valid && report.total_issues == 0);
    config = zsv_config_default();
    config.floating_height = -1;
    ZSV_CHECK(zsv_validate(&world, &config, issues, 6, &report) == ZCONTRACT_INVALID_ARG);
    config = zsv_config_default();
    config.world_bounds.min.x = 51;
    ZSV_CHECK(zsv_validate(&world, &config, issues, 6, &report) == ZCONTRACT_INVALID_ARG);
    config = zsv_config_default();
    config.quat_tolerance = NAN;
    ZSV_CHECK(zsv_validate(&world, &config, issues, 6, &report) == ZCONTRACT_INVALID_ARG);
    union { struct zsv_report report; struct zsv_issue issue; } alias = {0};
    config = zsv_config_default();
    ZSV_CHECK(zsv_validate(&world, &config, &alias.issue, 1, &alias.report) ==
              ZCONTRACT_INVALID_ARG);
    config.rule_mask = ZSV_MASK_MISSING_ASSET_REF |
                       ZSV_MASK_FLOATING_PROP_WARNING;
    ZSV_CHECK(zsv_validate(&world, &config, issues, 6, &report) == ZCONTRACT_OK);
    ZSV_CHECK(report.total_errors == 1 && report.total_warnings == 1 &&
              report.total_issues == 2 && !report.valid);
    return true;
}

static void zsv_reverse_bytes(void *base, size_t count, size_t width)
{
    unsigned char *bytes = base;
    for (size_t i = 0; i < count / 2; i++) {
        unsigned char *a = bytes + i * width;
        unsigned char *b = bytes + (count - i - 1) * width;
        for (size_t j = 0; j < width; j++) {
            unsigned char byte = a[j];
            a[j] = b[j];
            b[j] = byte;
        }
    }
}

static bool zsv_permutation_ok(const struct zsv_fixture *source,
                               uint64_t expected_digest)
{
    struct zsv_fixture f;
    zsv_fixture_clone(source, &f);
    zsv_reverse_bytes(f.nodes, f.node_count, sizeof f.nodes[0]);
    zsv_reverse_bytes(f.refs, 4, sizeof f.refs[0]);
    zsv_reverse_bytes(f.links, 4, sizeof f.links[0]);
    zsv_reverse_bytes(f.colliders, ZSV_C_COUNT, sizeof f.colliders[0]);
    struct zsv_world world = zsv_fixture_world(&f);
    struct zsv_config config = zsv_config_default();
    struct zsv_issue issues[6];
    struct zsv_report report;
    ZSV_CHECK(zsv_validate(&world, &config, issues, 6, &report) == ZCONTRACT_OK);
    uint64_t digest;
    ZSV_CHECK(zsv_digest(issues, 6, &report, &digest) == ZCONTRACT_OK);
    ZSV_CHECK(digest == expected_digest);
    return true;
}

static bool zsv_nonfinite_case(const struct zsv_fixture *clean)
{
    struct zsv_fixture f;
    zsv_fixture_clone(clean, &f);
    ZSV_CHECK(zscene_node_set_local_trs(&f.scene, f.handle[ZSV_N_ROOT],
        (float[]){FLT_MAX, 0, 0}, (float[]){0, 0, 0, 1}, (float[]){1, 1, 1}));
    ZSV_CHECK(zscene_node_set_local_trs(&f.scene, f.handle[ZSV_N_HOUSE_A],
        (float[]){FLT_MAX, 0, 0}, (float[]){0, 0, 0, 1}, (float[]){1, 1, 1}));
    struct zsv_world world = zsv_fixture_world(&f);
    struct zsv_config config = zsv_config_default();
    config.rule_mask = ZSV_MASK_NON_FINITE_TRANSFORM;
    struct zsv_issue issues[ZSV_N_COUNT];
    struct zsv_report report;
    ZSV_CHECK(zsv_validate(&world, &config, issues, ZSV_N_COUNT, &report) ==
              ZCONTRACT_OK);
    ZSV_CHECK(!report.valid && report.total_errors > 0 &&
              report.returned_issues == report.total_issues);
    for (size_t i = 0; i < report.returned_issues; i++)
        ZSV_CHECK(issues[i].rule_id == ZSV_NON_FINITE_TRANSFORM);
    return true;
}

static bool zsv_fixture_unchanged(const struct zsv_fixture *a,
                                  const struct zsv_fixture *b)
{
    if (memcmp(a->storage, b->storage, sizeof a->storage) != 0)
        return false;
    if (memcmp(a->graph_nodes, b->graph_nodes, sizeof a->graph_nodes) != 0)
        return false;
    if (memcmp(a->graph_arcs, b->graph_arcs, sizeof a->graph_arcs) != 0)
        return false;
    if (memcmp(a->nodes, b->nodes, sizeof a->nodes) != 0)
        return false;
    if (memcmp(a->refs, b->refs, sizeof a->refs) != 0)
        return false;
    if (memcmp(a->links, b->links, sizeof a->links) != 0)
        return false;
    return memcmp(a->colliders, b->colliders, sizeof a->colliders) == 0;
}

static bool zsv_scenario_run(struct zsv_scenario_result *result)
{
    memset(result, 0, sizeof *result);
    struct zsv_fixture clean, defective;
    ZSV_CHECK(zsv_fixture_init(&clean));
    struct zsv_world clean_world = zsv_fixture_world(&clean);
    struct zsv_config config = zsv_config_default();
    struct zsv_issue issues[6];
    ZSV_CHECK(zsv_validate(&clean_world, &config, issues, 6, &result->clean) ==
              ZCONTRACT_OK);
    ZSV_CHECK(result->clean.total_errors == 0 && result->clean.total_warnings == 0 &&
              result->clean.valid && !result->clean.truncated);
    zsv_fixture_clone(&clean, &defective);
    ZSV_CHECK(zsv_inject(&defective));
    struct zsv_fixture snapshot;
    zsv_fixture_clone(&defective, &snapshot);
    struct zsv_world world = zsv_fixture_world(&defective);
    ZSV_CHECK(zsv_validate(&world, &config, result->issues, 6,
                           &result->defective) == ZCONTRACT_OK);
    ZSV_CHECK(zsv_fixture_unchanged(&defective, &snapshot));
    struct zsv_world bad_graph_world = world;
    zag_dag bad_graph = defective.graph;
    bad_graph.nodes = NULL;
    bad_graph.max_nodes = 16;
    bad_graph_world.assets = &bad_graph;
    struct zsv_report bad_rep;
    ZSV_CHECK(zsv_validate(&bad_graph_world, &config, issues, 6, &bad_rep) ==
              ZCONTRACT_INVALID_ARG);
    ZSV_CHECK(zsv_defect_report_ok(result));
    ZSV_CHECK(zsv_digest(result->issues, 6, &result->defective, &result->digest) ==
              ZCONTRACT_OK);
    ZSV_CHECK(zsv_permutation_ok(&defective, result->digest));
    ZSV_CHECK(zsv_validate(&world, &config, issues, 1, &result->truncated) ==
              ZCONTRACT_OK);
    ZSV_CHECK(result->truncated.truncated && result->truncated.total_errors == 5 &&
              result->truncated.total_warnings == 1 &&
              result->truncated.returned_issues == 1 &&
              issues[0].rule_id == ZSV_DEGENERATE_SCALE_OR_QUAT);
    ZSV_CHECK(zsv_rejections(&defective));
    ZSV_CHECK(zsv_repair(&defective));
    world = zsv_fixture_world(&defective);
    ZSV_CHECK(zsv_validate(&world, &config, issues, 6, &result->repaired) ==
              ZCONTRACT_OK);
    ZSV_CHECK(result->repaired.valid && result->repaired.total_errors == 0 &&
              result->repaired.total_warnings == 0);
    config.max_depth = 0;
    struct zsv_report depth_report;
    ZSV_CHECK(zsv_validate(&clean_world, &config, issues, 6, &depth_report) ==
              ZCONTRACT_OK);
    ZSV_CHECK(!depth_report.valid && depth_report.total_errors > 0);
    ZSV_CHECK(issues[0].rule_id == ZSV_EXCESSIVE_DEPTH);
    ZSV_CHECK(zsv_nonfinite_case(&clean));
    return true;
}

#endif
