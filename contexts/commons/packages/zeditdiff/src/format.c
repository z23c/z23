/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

void zed_writer_hex64(struct zed_writer *writer, uint64_t value)
{
    static const char hex[] = "0123456789abcdef";
    char text[16];
    for (size_t i = 0; i < sizeof text; ++i)
        text[i] = hex[(value >> ((15u - i) * 4u)) & 15u];
    zed_writer_bytes(writer, text, sizeof text, true);
}

static bool input_alias(const struct zed_diff *diff, const char *buf,
                        size_t capacity, const size_t *needed)
{
    size_t ops_bytes = diff->op_capacity * sizeof *diff->ops;
    return zed_alias(buf, capacity, diff, sizeof *diff) ||
        zed_alias(buf, capacity, diff->ops, ops_bytes) ||
        zed_alias(needed, sizeof *needed, diff, sizeof *diff) ||
        zed_alias(needed, sizeof *needed, diff->ops, ops_bytes) ||
        zed_alias(needed, sizeof *needed, buf, capacity ? capacity : 1);
}

enum zcontract_err zed_format_validate(const struct zed_diff *diff,
                                       const char *buf, size_t capacity,
                                       const size_t *needed_len)
{
    if (!diff || !buf || !needed_len)
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err err = zed_diff_valid(diff, false);
    if (err != ZCONTRACT_OK)
        return err;
    return input_alias(diff, buf, capacity, needed_len) ?
        ZCONTRACT_INVALID_ARG : ZCONTRACT_OK;
}

static void human_value(struct zed_writer *writer,
                        const struct zed_property *property)
{
    switch (property->type) {
    case ZSCENE_PROP_BOOL:
        zed_writer_text(writer, property->value.boolean ? "true" : "false");
        break;
    case ZSCENE_PROP_I64:
        zed_writer_i64(writer, property->value.i64);
        break;
    case ZSCENE_PROP_F32:
        zed_writer_double(writer, property->value.f32, 9);
        break;
    case ZSCENE_PROP_VEC3:
        for (size_t i = 0; i < 3; ++i) {
            zed_writer_char(writer, i ? ',' : '[');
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

static void human_vector(struct zed_writer *writer, const double *values,
                         size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        zed_writer_char(writer, i ? ',' : '(');
        zed_writer_double(writer, values[i], 17);
    }
    zed_writer_char(writer, ')');
}

static void human_transform(struct zed_writer *writer,
                            const struct zed_transform *trs)
{
    human_vector(writer, trs->position, 3);
    zed_writer_char(writer, '/');
    human_vector(writer, trs->rotation, 4);
    zed_writer_char(writer, '/');
    human_vector(writer, trs->scale, 3);
}

static void human_whole(struct zed_writer *writer, const struct zed_op *op)
{
    zed_writer_text(writer, " name=");
    zed_writer_json_string(writer, op->entity.name);
    zed_writer_text(writer, " parent=");
    zed_writer_u64(writer, op->entity.parent_id);
    zed_writer_text(writer, " props=");
    zed_writer_size(writer, op->entity.prop_count);
}

static void human_prop(struct zed_writer *writer, const struct zed_op *op)
{
    zed_writer_text(writer, " key=");
    zed_writer_json_string(writer, op->prop_key);
    if (op->kind == ZED_OP_REMOVE_PROP) {
        zed_writer_text(writer, " old=");
        human_value(writer, &op->old_prop);
        return;
    }
    zed_writer_text(writer, " old=");
    if (op->old_prop_present)
        human_value(writer, &op->old_prop);
    else
        zed_writer_text(writer, "<absent>");
    zed_writer_text(writer, " new=");
    human_value(writer, &op->new_prop);
}

static void human_op(struct zed_writer *writer, const struct zed_op *op)
{
    zed_writer_text(writer, "  ");
    zed_writer_text(writer, zed_op_name(op->kind));
    zed_writer_text(writer, " entity=");
    zed_writer_u64(writer, op->entity_id);
    switch (op->kind) {
    case ZED_OP_ADD_ENTITY:
    case ZED_OP_REMOVE_ENTITY:
        human_whole(writer, op);
        break;
    case ZED_OP_REPARENT:
        zed_writer_text(writer, " parent=");
        zed_writer_u64(writer, op->old_parent);
        zed_writer_text(writer, " -> ");
        zed_writer_u64(writer, op->new_parent);
        break;
    case ZED_OP_TRANSFORM:
        zed_writer_char(writer, ' ');
        human_transform(writer, &op->old_trs);
        zed_writer_text(writer, " -> ");
        human_transform(writer, &op->new_trs);
        break;
    case ZED_OP_SET_MATERIAL:
        zed_writer_text(writer, " material=");
        zed_writer_u64(writer, op->old_material);
        zed_writer_text(writer, " -> ");
        zed_writer_u64(writer, op->new_material);
        break;
    case ZED_OP_SET_PROP:
    case ZED_OP_REMOVE_PROP:
        human_prop(writer, op);
        break;
    default:
        break;
    }
    zed_writer_char(writer, '\n');
}

static void human_summary(struct zed_writer *writer,
                          const struct zed_diff *diff)
{
    zed_writer_text(writer, "summary added=");
    zed_writer_size(writer, diff->summary.added);
    zed_writer_text(writer, " removed=");
    zed_writer_size(writer, diff->summary.removed);
    zed_writer_text(writer, " moved=");
    zed_writer_size(writer, diff->summary.moved);
    zed_writer_text(writer, " reparented=");
    zed_writer_size(writer, diff->summary.reparented);
    zed_writer_text(writer, " material_changes=");
    zed_writer_size(writer, diff->summary.material_changes);
    zed_writer_text(writer, " prop_changes=");
    zed_writer_size(writer, diff->summary.prop_changes);
    zed_writer_char(writer, '\n');
}

static void emit_human(struct zed_writer *writer, const struct zed_diff *diff)
{
    zed_writer_text(writer, "diff ");
    zed_writer_hex64(writer, diff->digest);
    zed_writer_text(writer, " total=");
    zed_writer_size(writer, diff->total_ops);
    zed_writer_text(writer, " returned=");
    zed_writer_size(writer, diff->returned_ops);
    zed_writer_text(writer, diff->truncated ? " truncated=true\n" :
                    " truncated=false\n");
    human_summary(writer, diff);
    for (size_t i = 0; i < diff->returned_ops; ++i)
        human_op(writer, &diff->ops[i]);
}

enum zcontract_err zed_format_human(const struct zed_diff *diff,
                                    char *buf, size_t capacity,
                                    size_t *needed_len)
{
    enum zcontract_err err = zed_format_validate(diff, buf, capacity, needed_len);
    if (err != ZCONTRACT_OK)
        return err;
    struct zed_writer measure = {.buf = buf};
    emit_human(&measure, diff);
    if (measure.overflow)
        return ZCONTRACT_OVERFLOW;
    struct zed_writer output = {.buf = buf, .capacity = capacity};
    emit_human(&output, diff);
    zed_writer_finish(&output);
    *needed_len = measure.needed;
    return ZCONTRACT_OK;
}
