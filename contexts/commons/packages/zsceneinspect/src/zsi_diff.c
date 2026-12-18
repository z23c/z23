/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsi_internal.h"

struct zsi_diff_context {
    const struct zscene *before;
    const struct zscene *after;
    struct zsi_diff_entry *entries;
    size_t capacity;
    struct zsi_diff_result result;
    struct zcontract_digest digest;
};

static struct zsi_node_state zsi_state(const struct zscene *s, uint32_t i)
{
    struct zsi_node_state state = {0};
    if (i == ZSI_NIL)
        return state;
    struct zsi_raw_node node = zsi_raw_node(s, i);
    state.present = true;
    state.parent = node.parent == ZSI_NIL ? ZSCENE_NODE_NULL :
                   zsi_handle_at(s, node.parent);
    state.local = zsi_export_trs(&node.local);
    state.world = zsi_export_trs(&node.world);
    return state;
}

static zscene_node_t zsi_parent(const struct zscene *s, uint32_t i)
{
    uint32_t parent = zsi_raw_node(s, i).parent;
    return parent == ZSI_NIL ? ZSCENE_NODE_NULL : zsi_handle_at(s, parent);
}

static struct zsi_diff_entry zsi_node_entry(const struct zscene *before,
    const struct zscene *after, uint32_t bi, uint32_t ai, enum zsi_diff_kind kind)
{
    struct zsi_diff_entry entry = {0};
    const struct zscene *named = ai == ZSI_NIL ? before : after;
    uint32_t ni = ai == ZSI_NIL ? bi : ai;
    entry.kind = kind;
    entry.node = zsi_handle_at(named, ni);
    memcpy(entry.name, zsi_raw_node(named, ni).name,
           strlen(zsi_raw_node(named, ni).name) + 1u);
    entry.before = zsi_state(before, bi);
    entry.after = zsi_state(after, ai);
    return entry;
}

static void zsi_emit(struct zsi_diff_context *context,
                     const struct zsi_diff_entry *entry)
{
    if (context->result.count < context->capacity)
        context->entries[context->result.count++] = *entry;
    ++context->result.total;
    ++context->result.counts[(unsigned)entry->kind];
    zsi_digest_entry(&context->digest, entry);
}

static void zsi_emit_node(struct zsi_diff_context *context,
                          uint32_t bi, uint32_t ai, enum zsi_diff_kind kind)
{
    struct zsi_diff_entry entry = zsi_node_entry(context->before, context->after,
                                                 bi, ai, kind);
    zsi_emit(context, &entry);
}

static struct zsi_property_state zsi_property_state(const struct zsi_raw_prop *prop)
{
    struct zsi_property_state state = {0};
    if (!prop)
        return state;
    state.present = true;
    state.type = prop->type;
    state.value = prop->value;
    return state;
}

static void zsi_emit_prop(struct zsi_diff_context *context, uint32_t bi,
    uint32_t ai, const struct zsi_raw_prop *before,
    const struct zsi_raw_prop *after, const char *name)
{
    struct zsi_diff_entry entry = zsi_node_entry(context->before, context->after,
        bi, ai, ZSI_DIFF_PROP_CHANGED);
    memcpy(entry.property_name, name, strlen(name) + 1u);
    entry.before_property = zsi_property_state(before);
    entry.after_property = zsi_property_state(after);
    zsi_emit(context, &entry);
}

static void zsi_diff_props(struct zsi_diff_context *context, uint32_t bi, uint32_t ai)
{
    uint32_t bp = zsi_raw_node(context->before, bi).prop_head;
    uint32_t ap = zsi_raw_node(context->after, ai).prop_head;
    while (bp != ZSI_NIL || ap != ZSI_NIL) {
        struct zsi_raw_prop b = {0}, a = {0};
        if (bp != ZSI_NIL)
            b = zsi_raw_prop(context->before, bp);
        if (ap != ZSI_NIL)
            a = zsi_raw_prop(context->after, ap);
        int order = bp == ZSI_NIL ? 1 : ap == ZSI_NIL ? -1 : strcmp(b.name, a.name);
        const char *name = order <= 0 ? b.name : a.name;
        const struct zsi_raw_prop *before = order <= 0 ? &b : NULL;
        const struct zsi_raw_prop *after = order >= 0 ? &a : NULL;
        if (!before || !after || !zsi_prop_equal(before, after))
            zsi_emit_prop(context, bi, ai, before, after, name);
        if (order <= 0)
            bp = b.next;
        if (order >= 0)
            ap = a.next;
    }
}

static void zsi_compare_node(struct zsi_diff_context *context, uint32_t bi, uint32_t ai)
{
    struct zsi_raw_node before = zsi_raw_node(context->before, bi);
    struct zsi_raw_node after = zsi_raw_node(context->after, ai);
    if (zsi_parent(context->before, bi) != zsi_parent(context->after, ai))
        zsi_emit_node(context, bi, ai, ZSI_DIFF_REPARENTED);
    if (!zsi_trs_equal(&before.local, &after.local))
        zsi_emit_node(context, bi, ai, ZSI_DIFF_TRANSFORM_CHANGED);
    zsi_diff_props(context, bi, ai);
}

static enum zcontract_err zsi_diff_args(const struct zscene *before,
    const struct zscene *after, const struct zsi_diff_entry *entries,
    size_t capacity, const struct zsi_diff_result *out)
{
    if (!entries || !out || !capacity || capacity > SIZE_MAX / sizeof *entries)
        return ZCONTRACT_INVALID_ARG;
    if (!zsi_scene_valid(before) || !zsi_scene_valid(after))
        return ZCONTRACT_CORRUPT;
    size_t bytes = capacity * sizeof *entries;
    if (!zsi_scene_output(before, entries, bytes) ||
        !zsi_scene_output(after, entries, bytes) ||
        !zsi_scene_output(before, out, sizeof *out) ||
        !zsi_scene_output(after, out, sizeof *out) ||
        !zsi_disjoint(entries, bytes, out, sizeof *out))
        return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

enum zcontract_err zsi_diff(const struct zscene *before,
    const struct zscene *after, struct zsi_diff_entry *entries,
    size_t entry_capacity, struct zsi_diff_result *out)
{
    enum zcontract_err status = zsi_diff_args(before, after, entries,
                                               entry_capacity, out);
    if (status != ZCONTRACT_OK)
        return status;
    struct zsi_diff_context context = {.before = before, .after = after,
        .entries = entries, .capacity = entry_capacity};
    zcontract_digest_init(&context.digest);
    zcontract_digest_update(&context.digest, "zsi-diff-v1", 11u);
    for (uint32_t i = 0; i < before->max_nodes; ++i) {
        if (!zsi_raw_node(before, i).alive)
            continue;
        zscene_node_t handle = zsi_handle_at(before, i);
        uint32_t ai;
        if (!zsi_lookup(after, handle, &ai))
            zsi_emit_node(&context, i, ZSI_NIL, ZSI_DIFF_REMOVED);
        else
            zsi_compare_node(&context, i, ai);
    }
    for (uint32_t i = 0; i < after->max_nodes; ++i) {
        if (zsi_raw_node(after, i).alive &&
            !zsi_lookup(before, zsi_handle_at(after, i), NULL))
            zsi_emit_node(&context, ZSI_NIL, i, ZSI_DIFF_ADDED);
    }
    context.result.truncated = context.result.count < context.result.total;
    context.result.digest = zcontract_digest_finish(&context.digest);
    *out = context.result;
    return ZCONTRACT_OK;
}
