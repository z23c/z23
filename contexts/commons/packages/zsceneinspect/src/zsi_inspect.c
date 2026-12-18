/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsi_internal.h"

struct zsi_span {
    const void *data;
    size_t bytes;
};

static bool zsi_spans_disjoint(const struct zsi_span *spans, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        for (size_t j = i + 1u; j < count; ++j)
            if (!zsi_disjoint(spans[i].data, spans[i].bytes,
                              spans[j].data, spans[j].bytes))
                return false;
    return true;
}

static bool zsi_inspect_outputs(const struct zscene *s,
    const struct zsi_node_record *record, const struct zsi_trs *local,
    const struct zsi_property *properties, size_t property_capacity,
    const zscene_node_t *children, size_t child_capacity)
{
    struct zsi_span outputs[] = {
        {record, sizeof *record}, {local, sizeof *local},
        {properties, property_capacity * sizeof *properties},
        {children, child_capacity * sizeof *children}
    };
    for (size_t i = 0; i < sizeof outputs / sizeof outputs[0]; ++i)
        if (!zsi_scene_output(s, outputs[i].data, outputs[i].bytes))
            return false;
    return zsi_spans_disjoint(outputs, sizeof outputs / sizeof outputs[0]);
}

static enum zcontract_err zsi_inspect_args(const struct zscene *s,
    zscene_node_t handle, const struct zsi_node_record *record,
    const struct zsi_trs *local, const struct zsi_property *properties,
    size_t property_capacity, const zscene_node_t *children,
    size_t child_capacity, uint32_t *index)
{
    if (!record || !local || !properties || !children ||
        !property_capacity || !child_capacity ||
        property_capacity > SIZE_MAX / sizeof *properties ||
        child_capacity > SIZE_MAX / sizeof *children)
        return ZCONTRACT_INVALID_ARG;
    if (!zsi_scene_valid(s))
        return ZCONTRACT_CORRUPT;
    if (!zsi_lookup(s, handle, index))
        return ZCONTRACT_STALE_HANDLE;
    if (property_capacity < zsi_prop_count(s, *index) ||
        child_capacity < zsi_child_count(s, *index))
        return ZCONTRACT_CAPACITY;
    return zsi_inspect_outputs(s, record, local, properties, property_capacity,
        children, child_capacity) ? ZCONTRACT_OK : ZCONTRACT_INVALID_ARG;
}

enum zcontract_err zsi_inspect_node(const struct zscene *scene,
    zscene_node_t node, struct zsi_node_record *record, struct zsi_trs *local,
    struct zsi_property *properties, size_t property_capacity,
    zscene_node_t *children, size_t child_capacity)
{
    uint32_t index;
    enum zcontract_err status = zsi_inspect_args(scene, node, record, local,
        properties, property_capacity, children, child_capacity, &index);
    if (status != ZCONTRACT_OK)
        return status;
    struct zsi_node_record node_out;
    zsi_fill_record(scene, index, &node_out);
    struct zsi_raw_node raw_node = zsi_raw_node(scene, index);
    struct zsi_trs local_out = zsi_export_trs(&raw_node.local);
    uint32_t current = raw_node.prop_head;
    size_t count = 0;
    while (current != ZSI_NIL) {
        struct zsi_raw_prop raw = zsi_raw_prop(scene, current);
        struct zsi_property prop = {0};
        memcpy(prop.name, raw.name, strlen(raw.name) + 1u);
        prop.type = raw.type;
        prop.value = raw.value;
        properties[count++] = prop;
        current = raw.next;
    }
    current = zsi_raw_node(scene, index).first_child;
    count = 0;
    while (current != ZSI_NIL) {
        children[count++] = zsi_handle_at(scene, current);
        current = zsi_raw_node(scene, current).next_sibling;
    }
    *record = node_out;
    *local = local_out;
    return ZCONTRACT_OK;
}
