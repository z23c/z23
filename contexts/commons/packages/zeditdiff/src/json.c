/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static void json_key(struct zed_writer *writer, const char *key)
{
    zed_writer_json_string(writer, key);
    zed_writer_char(writer, ':');
}

static void json_u64(struct zed_writer *writer, const char *key, uint64_t value)
{
    json_key(writer, key);
    zed_writer_u64(writer, value);
}

static void json_size(struct zed_writer *writer, const char *key, size_t value)
{
    json_key(writer, key);
    zed_writer_size(writer, value);
}

static void json_bool(struct zed_writer *writer, bool value)
{
    zed_writer_text(writer, value ? "true" : "false");
}

static void json_array(struct zed_writer *writer, const double *values,
                       size_t count)
{
    zed_writer_char(writer, '[');
    for (size_t i = 0; i < count; ++i) {
        if (i)
            zed_writer_char(writer, ',');
        zed_writer_double(writer, values[i], 17);
    }
    zed_writer_char(writer, ']');
}

static void json_transform(struct zed_writer *writer,
                           const struct zed_transform *trs)
{
    zed_writer_char(writer, '{');
    json_key(writer, "position");
    json_array(writer, trs->position, 3);
    zed_writer_char(writer, ',');
    json_key(writer, "rotation");
    json_array(writer, trs->rotation, 4);
    zed_writer_char(writer, ',');
    json_key(writer, "scale");
    json_array(writer, trs->scale, 3);
    zed_writer_char(writer, '}');
}

static const char *prop_type_name(enum zscene_prop_type type)
{
    static const char *const names[] = {"bool", "i64", "f32", "vec3", "str"};
    return (unsigned)type <= ZSCENE_PROP_STR ? names[type] : "invalid";
}

static void json_prop_value(struct zed_writer *writer,
                            const struct zed_property *property)
{
    switch (property->type) {
    case ZSCENE_PROP_BOOL:
        json_bool(writer, property->value.boolean);
        break;
    case ZSCENE_PROP_I64:
        zed_writer_i64(writer, property->value.i64);
        break;
    case ZSCENE_PROP_F32:
        zed_writer_double(writer, property->value.f32, 9);
        break;
    case ZSCENE_PROP_VEC3:
        zed_writer_char(writer, '[');
        for (size_t i = 0; i < 3; ++i) {
            if (i)
                zed_writer_char(writer, ',');
            zed_writer_double(writer, property->value.vec3[i], 9);
        }
        zed_writer_char(writer, ']');
        break;
    case ZSCENE_PROP_STR:
        zed_writer_json_string(writer, property->value.str);
        break;
    default:
        break;
    }
}

static void json_property(struct zed_writer *writer,
                          const struct zed_property *property)
{
    zed_writer_char(writer, '{');
    json_key(writer, "key");
    zed_writer_json_string(writer, property->key);
    zed_writer_char(writer, ',');
    json_key(writer, "type");
    zed_writer_json_string(writer, prop_type_name(property->type));
    zed_writer_char(writer, ',');
    json_key(writer, "value");
    json_prop_value(writer, property);
    zed_writer_char(writer, '}');
}

static void json_asset(struct zed_writer *writer,
                       const struct zcontract_asset_id *asset)
{
    static const char hex[] = "0123456789abcdef";
    zed_writer_char(writer, '"');
    for (size_t i = 0; i < sizeof asset->sha3_256; ++i) {
        char pair[2] = {hex[asset->sha3_256[i] >> 4],
                        hex[asset->sha3_256[i] & 15]};
        zed_writer_bytes(writer, pair, sizeof pair, true);
    }
    zed_writer_char(writer, '"');
}

static void json_bounds(struct zed_writer *writer,
                        const struct zed_bounds *bounds)
{
    zed_writer_char(writer, '{');
    json_key(writer, "min");
    json_array(writer, bounds->min, 3);
    zed_writer_char(writer, ',');
    json_key(writer, "max");
    json_array(writer, bounds->max, 3);
    zed_writer_char(writer, '}');
}

static void json_entity(struct zed_writer *writer,
                        const struct zed_entity *entity)
{
    zed_writer_char(writer, '{');
    json_u64(writer, "id", entity->id);
    zed_writer_char(writer, ',');
    json_u64(writer, "parent_id", entity->parent_id);
    zed_writer_char(writer, ',');
    json_u64(writer, "kind", entity->kind);
    zed_writer_char(writer, ',');
    json_key(writer, "name");
    zed_writer_json_string(writer, entity->name);
    zed_writer_char(writer, ',');
    json_key(writer, "asset_id");
    json_asset(writer, &entity->asset_id);
    zed_writer_char(writer, ',');
    json_key(writer, "trs");
    json_transform(writer, &entity->trs);
    zed_writer_char(writer, ',');
    json_u64(writer, "material_id", entity->material_id);
    zed_writer_char(writer, ',');
    json_key(writer, "bounds");
    json_bounds(writer, &entity->bounds);
    zed_writer_char(writer, ',');
    json_u64(writer, "flags", entity->flags);
    zed_writer_char(writer, ',');
    json_key(writer, "props");
    zed_writer_char(writer, '[');
    for (uint32_t i = 0; i < entity->prop_count; ++i) {
        if (i)
            zed_writer_char(writer, ',');
        json_property(writer, &entity->props[i]);
    }
    zed_writer_text(writer, "]}");
}

static void json_old_new_u64(struct zed_writer *writer, const char *label,
                             uint64_t old_value, uint64_t new_value)
{
    json_u64(writer, label, old_value);
    zed_writer_char(writer, ',');
    char key[ZED_PROP_KEY_CAPACITY];
    key[0] = 'n';
    key[1] = 'e';
    key[2] = 'w';
    key[3] = '_';
    const char *suffix = label;
    if (suffix[0] == 'o' && suffix[1] == 'l' && suffix[2] == 'd' &&
        suffix[3] == '_')
        suffix += 4;
    size_t i = 0;
    while (suffix[i] && i + 4 < sizeof key) {
        key[i + 4] = suffix[i];
        ++i;
    }
    key[i + 4] = '\0';
    json_u64(writer, key, new_value);
}

static void json_op_payload(struct zed_writer *writer, const struct zed_op *op)
{
    switch (op->kind) {
    case ZED_OP_ADD_ENTITY:
    case ZED_OP_REMOVE_ENTITY:
        json_key(writer, "entity");
        json_entity(writer, &op->entity);
        break;
    case ZED_OP_REPARENT:
        json_old_new_u64(writer, "old_parent", op->old_parent, op->new_parent);
        break;
    case ZED_OP_TRANSFORM:
        json_key(writer, "old_trs");
        json_transform(writer, &op->old_trs);
        zed_writer_char(writer, ',');
        json_key(writer, "new_trs");
        json_transform(writer, &op->new_trs);
        break;
    case ZED_OP_SET_MATERIAL:
        json_old_new_u64(writer, "old_material", op->old_material,
                         op->new_material);
        break;
    case ZED_OP_SET_PROP:
        json_key(writer, "old_prop_present");
        json_bool(writer, op->old_prop_present);
        zed_writer_char(writer, ',');
        json_key(writer, "old_prop");
        if (op->old_prop_present)
            json_property(writer, &op->old_prop);
        else
            zed_writer_text(writer, "null");
        zed_writer_char(writer, ',');
        json_key(writer, "new_prop");
        json_property(writer, &op->new_prop);
        break;
    case ZED_OP_REMOVE_PROP:
        json_key(writer, "old_prop");
        json_property(writer, &op->old_prop);
        break;
    default:
        break;
    }
}

static void json_op(struct zed_writer *writer, const struct zed_op *op)
{
    zed_writer_char(writer, '{');
    json_u64(writer, "entity_id", op->entity_id);
    zed_writer_char(writer, ',');
    json_key(writer, "op_kind");
    zed_writer_json_string(writer, zed_op_name(op->kind));
    zed_writer_char(writer, ',');
    json_key(writer, "prop_key");
    zed_writer_json_string(writer, op->prop_key);
    zed_writer_char(writer, ',');
    json_op_payload(writer, op);
    zed_writer_char(writer, '}');
}

static void json_summary(struct zed_writer *writer,
                         const struct zed_diff_summary *summary)
{
    zed_writer_char(writer, '{');
    json_size(writer, "added", summary->added);
    zed_writer_char(writer, ',');
    json_size(writer, "removed", summary->removed);
    zed_writer_char(writer, ',');
    json_size(writer, "moved", summary->moved);
    zed_writer_char(writer, ',');
    json_size(writer, "reparented", summary->reparented);
    zed_writer_char(writer, ',');
    json_size(writer, "material_changes", summary->material_changes);
    zed_writer_char(writer, ',');
    json_size(writer, "prop_changes", summary->prop_changes);
    zed_writer_char(writer, '}');
}

static void emit_json(struct zed_writer *writer, const struct zed_diff *diff)
{
    zed_writer_char(writer, '{');
    json_key(writer, "schema");
    zed_writer_json_string(writer, "zed.diff.v1");
    zed_writer_char(writer, ',');
    json_key(writer, "digest");
    zed_writer_char(writer, '"');
    zed_writer_hex64(writer, diff->digest);
    zed_writer_char(writer, '"');
    zed_writer_char(writer, ',');
    json_size(writer, "total_ops", diff->total_ops);
    zed_writer_char(writer, ',');
    json_size(writer, "returned_ops", diff->returned_ops);
    zed_writer_char(writer, ',');
    json_key(writer, "truncated");
    json_bool(writer, diff->truncated);
    zed_writer_char(writer, ',');
    json_key(writer, "summary");
    json_summary(writer, &diff->summary);
    zed_writer_text(writer, ",\"ops\":[");
    for (size_t i = 0; i < diff->returned_ops; ++i) {
        if (i)
            zed_writer_char(writer, ',');
        json_op(writer, &diff->ops[i]);
    }
    zed_writer_text(writer, "]}");
}

enum zcontract_err zed_format_json(const struct zed_diff *diff,
                                   char *buf, size_t capacity,
                                   size_t *needed_len)
{
    enum zcontract_err err = zed_format_validate(diff, buf, capacity, needed_len);
    if (err != ZCONTRACT_OK)
        return err;
    struct zed_writer measure = {.buf = buf};
    emit_json(&measure, diff);
    if (measure.overflow)
        return ZCONTRACT_OVERFLOW;
    struct zed_writer output = {.buf = buf, .capacity = capacity};
    emit_json(&output, diff);
    zed_writer_finish(&output);
    *needed_len = measure.needed;
    return ZCONTRACT_OK;
}
