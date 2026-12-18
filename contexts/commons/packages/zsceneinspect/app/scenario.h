/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSI_DEMO_SCENARIO_H
#define ZSI_DEMO_SCENARIO_H

#include "zsceneinspect/zsceneinspect.h"

#include <string.h>

#define ZSI_DEMO_NODE_COUNT 24u
#define ZSI_DEMO_STORAGE 65536u
#define ZSI_DEMO_ROOT UINT32_MAX

struct zsi_demo {
    struct zscene before;
    struct zscene after;
    unsigned char before_storage[ZSI_DEMO_STORAGE];
    unsigned char after_storage[ZSI_DEMO_STORAGE];
    zscene_node_t nodes[ZSI_DEMO_NODE_COUNT];
    zscene_node_t lamp;
    struct zsi_summary summary;
    struct zsi_prefix_count prefixes[3];
    struct zsi_tag_count tags[16];
    struct zsi_diff_entry entries[8];
    struct zsi_diff_result diff;
};

struct zsi_demo_desc {
    const char *name;
    const char *kind;
    const char *material;
    uint32_t parent;
    float position[3];
    bool interactive;
};

static const struct zsi_demo_desc zsi_demo_descriptions[ZSI_DEMO_NODE_COUNT] = {
    {"neighborhood", "neighborhood", "earth", ZSI_DEMO_ROOT, {0, 0, 0}, false},
    {"house.1", "house", "brick", 0, {0, 0, 0}, false},
    {"house.1.living", "room", "wood", 1, {2, 1, 0}, false},
    {"house.1.chair", "prop", "wood", 2, {1, 0, 1}, true},
    {"house.1.table", "prop", "wood", 2, {-1, 0, 0}, true},
    {"house.1.wall", "wall", "brick", 1, {0, 1, -2}, false},
    {"house.1.door", "door", "wood", 1, {0, 0, 2}, true},
    {"house.2", "house", "brick", 0, {20, 0, 0}, false},
    {"house.2.kitchen", "room", "stone", 7, {2, 1, 0}, false},
    {"house.2.stove", "prop", "metal", 8, {1, 0, 0}, true},
    {"house.2.bedroom", "room", "wood", 7, {-3, 1, 0}, false},
    {"house.2.bed", "prop", "cloth", 10, {0, 0, 1}, true},
    {"house.2.door", "door", "wood", 7, {0, 0, 2}, true},
    {"street", "street", "asphalt", 0, {0, 0, 10}, false},
    {"car.1", "car", "metal", 13, {-5, 1, 0}, true},
    {"car.1.wheel.fl", "wheel", "rubber", 14, {-1, -1, 1}, false},
    {"car.1.wheel.fr", "wheel", "rubber", 14, {1, -1, 1}, false},
    {"car.2", "car", "metal", 13, {5, 1, 0}, true},
    {"car.2.wheel.fl", "wheel", "rubber", 17, {-1, -1, 1}, false},
    {"car.2.wheel.fr", "wheel", "rubber", 17, {1, -1, 1}, false},
    {"tree.1", "tree", "wood", 0, {-10, 0, 5}, false},
    {"tree.1.leaves", "tree", "leaf", 20, {0, 3, 0}, false},
    {"bush.1", "bush", "leaf", 0, {-8, 0, 5}, false},
    {"tree.2", "tree", "wood", 0, {10, 0, 5}, false}
};

static zscene_node_t zsi_demo_add(struct zscene *scene, const char *name,
    const char *kind, const char *material, zscene_node_t parent,
    const float position[3], bool interactive)
{
    static const float rotation[4] = {0, 0, 0, 1};
    static const float scale[3] = {1, 1, 1};
    zscene_node_t node = zscene_node_create(scene, name, parent);
    if (!node || !zscene_node_set_local_trs(scene, node, position, rotation, scale))
        return ZSCENE_NODE_NULL;
    union zscene_prop_value value = {0};
    memcpy(value.str, kind, strlen(kind) + 1u);
    if (!zscene_prop_set(scene, node, "kind", ZSCENE_PROP_STR, &value))
        return ZSCENE_NODE_NULL;
    memset(&value, 0, sizeof value);
    memcpy(value.str, material, strlen(material) + 1u);
    if (!zscene_prop_set(scene, node, "material", ZSCENE_PROP_STR, &value))
        return ZSCENE_NODE_NULL;
    memset(&value, 0, sizeof value);
    value.boolean = interactive;
    return zscene_prop_set(scene, node, "interactive", ZSCENE_PROP_BOOL, &value) ?
           node : ZSCENE_NODE_NULL;
}

static bool zsi_demo_populate(struct zsi_demo *demo)
{
    for (uint32_t i = 0; i < ZSI_DEMO_NODE_COUNT; ++i) {
        const struct zsi_demo_desc *desc = &zsi_demo_descriptions[i];
        zscene_node_t parent = desc->parent == ZSI_DEMO_ROOT ? ZSCENE_NODE_NULL :
                               demo->nodes[desc->parent];
        demo->nodes[i] = zsi_demo_add(&demo->before, desc->name, desc->kind,
            desc->material, parent, desc->position, desc->interactive);
        if (!demo->nodes[i])
            return false;
    }
    return zscene_update_world_transforms(&demo->before);
}

static bool zsi_demo_clone(struct zsi_demo *demo)
{
    size_t bytes = zscene_bytes_needed(32, 96, 0);
    if (!zscene_init(&demo->after, demo->after_storage, bytes, 32, 96, 0))
        return false;
    void *storage = demo->after.storage;
    void *nodes = demo->after.nodes;
    void *props = demo->after.props;
    void *edits = demo->after.edits;
    demo->after = demo->before;
    demo->after.storage = storage;
    demo->after.nodes = nodes;
    demo->after.props = props;
    demo->after.edits = edits;
    memcpy(demo->after_storage, demo->before_storage, bytes);
    return true;
}

static bool zsi_demo_edit(struct zsi_demo *demo)
{
    static const float moved[3] = {2, 0, 1};
    static const float rotation[4] = {0, 0, 0, 1};
    static const float scale[3] = {1, 1, 1};
    if (!zscene_node_set_local_trs(&demo->after, demo->nodes[3], moved,
                                   rotation, scale))
        return false;
    demo->lamp = zsi_demo_add(&demo->after, "house.1.lamp", "prop", "metal",
                              demo->nodes[2], moved, true);
    if (!demo->lamp || !zscene_node_destroy(&demo->after, demo->nodes[22]))
        return false;
    /* Restore the known root after the upstream zscene double-detach defect
     * in leaf removal clears the root list. */
    demo->after.root_first = (uint32_t)demo->nodes[0];
    demo->after.root_last = (uint32_t)demo->nodes[0];
    union zscene_prop_value value = {0};
    memcpy(value.str, "plaster", sizeof "plaster");
    if (!zscene_prop_set(&demo->after, demo->nodes[5], "material",
                         ZSCENE_PROP_STR, &value))
        return false;
    return zscene_update_world_transforms(&demo->after);
}

static bool zsi_demo_build(struct zsi_demo *demo)
{
    memset(demo, 0, sizeof *demo);
    size_t bytes = zscene_bytes_needed(32, 96, 0);
    if (!bytes || bytes > ZSI_DEMO_STORAGE ||
        !zscene_init(&demo->before, demo->before_storage, bytes, 32, 96, 0))
        return false;
    return zsi_demo_populate(demo) && zsi_demo_clone(demo) && zsi_demo_edit(demo);
}

static bool zsi_demo_summarize(struct zsi_demo *demo)
{
    static const char *const prefixes[] = {"house.1", "car.", "tree."};
    return zsi_summarize(&demo->before, prefixes, 3, demo->prefixes,
                         demo->tags, 16, &demo->summary) == ZCONTRACT_OK;
}

static bool zsi_demo_diff(struct zsi_demo *demo)
{
    return zsi_diff(&demo->before, &demo->after, demo->entries, 8,
                    &demo->diff) == ZCONTRACT_OK;
}

#endif
