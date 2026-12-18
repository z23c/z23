/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsi_internal.h"

struct zsi_writer {
    char *buffer;
    size_t capacity;
    size_t stored;
    size_t length;
    bool overflow;
};

static void zsi_w_bytes(struct zsi_writer *writer, const char *bytes, size_t count)
{
    size_t room = writer->capacity - 1u - writer->stored;
    size_t take = count < room ? count : room;
    memcpy(writer->buffer + writer->stored, bytes, take);
    writer->stored += take;
    writer->buffer[writer->stored] = '\0';
    if (count > SIZE_MAX - writer->length)
        writer->overflow = true;
    else
        writer->length += count;
}

static void zsi_w_text(struct zsi_writer *writer, const char *text)
{
    zsi_w_bytes(writer, text, strlen(text));
}

static void zsi_w_u32(struct zsi_writer *writer, uint32_t value)
{
    char digits[10];
    size_t count = 0;
    do {
        digits[count++] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value);
    for (size_t i = 0; i < count / 2u; ++i) {
        char swap = digits[i];
        digits[i] = digits[count - 1u - i];
        digits[count - 1u - i] = swap;
    }
    zsi_w_bytes(writer, digits, count);
}

static void zsi_w_handle(struct zsi_writer *writer, zscene_node_t handle)
{
    static const char hex[] = "0123456789abcdef";
    if (handle == ZSCENE_NODE_NULL) {
        zsi_w_text(writer, "null");
        return;
    }
    char text[18];
    text[0] = '"';
    for (size_t i = 0; i < 16u; ++i)
        text[i + 1u] = hex[(handle >> ((15u - i) * 4u)) & 15u];
    text[17] = '"';
    zsi_w_bytes(writer, text, sizeof text);
}

static void zsi_w_string(struct zsi_writer *writer, const char *text)
{
    static const char hex[] = "0123456789abcdef";
    zsi_w_text(writer, "\"");
    for (size_t i = 0; text[i]; ++i) {
        unsigned char c = (unsigned char)text[i];
        switch (c) {
        case '"': zsi_w_text(writer, "\\\""); break;
        case '\\': zsi_w_text(writer, "\\\\"); break;
        case '\b': zsi_w_text(writer, "\\b"); break;
        case '\f': zsi_w_text(writer, "\\f"); break;
        case '\n': zsi_w_text(writer, "\\n"); break;
        case '\r': zsi_w_text(writer, "\\r"); break;
        case '\t': zsi_w_text(writer, "\\t"); break;
        default:
            if (c < 0x20u) {
                char escape[6] = {'\\', 'u', '0', '0', hex[c >> 4], hex[c & 15u]};
                zsi_w_bytes(writer, escape, sizeof escape);
            } else {
                zsi_w_bytes(writer, (const char *)&text[i], 1u);
            }
            break;
        }
    }
    zsi_w_text(writer, "\"");
}

static void zsi_w_vector(struct zsi_writer *writer, struct zcol_vec3 vector)
{
    const float values[3] = {vector.x, vector.y, vector.z};
    zsi_w_text(writer, "[");
    for (size_t i = 0; i < 3u; ++i) {
        char number[64];
        if (i)
            zsi_w_text(writer, ",");
        zsi_float_text(number, values[i]);
        zsi_w_text(writer, number);
    }
    zsi_w_text(writer, "]");
}

static void zsi_w_bounds(struct zsi_writer *writer,
                         const struct zsi_summary *summary)
{
    if (!summary->has_world_aabb) {
        zsi_w_text(writer, "null");
        return;
    }
    zsi_w_text(writer, "{\"min\":");
    zsi_w_vector(writer, summary->world_aabb.min);
    zsi_w_text(writer, ",\"max\":");
    zsi_w_vector(writer, summary->world_aabb.max);
    zsi_w_text(writer, "}");
}

static void zsi_w_counted(struct zsi_writer *writer, const char *key_open,
                          const void *items, size_t stride, size_t count,
                          size_t count_offset)
{
    const uint8_t *base = items;
    zsi_w_text(writer, "[");
    for (size_t i = 0; i < count; ++i) {
        const uint8_t *row = base + i * stride;
        uint32_t item_count = 0;
        memcpy(&item_count, row + count_offset, sizeof item_count);
        if (i)
            zsi_w_text(writer, ",");
        zsi_w_text(writer, key_open);
        zsi_w_string(writer, (const char *)row);
        zsi_w_text(writer, ",\"count\":");
        zsi_w_u32(writer, item_count);
        zsi_w_text(writer, "}");
    }
    zsi_w_text(writer, "]");
}

static bool zsi_format_inputs_valid(const struct zsi_summary *summary,
    const struct zsi_prefix_count *counts, size_t prefix_count,
    const struct zsi_tag_count *tags)
{
    if ((prefix_count && !counts) || (summary->tag_count && !tags))
        return false;
    if (summary->has_world_aabb &&
        (!zsi_floats_finite(&summary->world_aabb.min.x, 3u) ||
         !zsi_floats_finite(&summary->world_aabb.max.x, 3u)))
        return false;
    for (size_t i = 0; i < prefix_count; ++i)
        if (!zsi_text_terminated(counts[i].prefix, sizeof counts[i].prefix))
            return false;
    for (uint32_t i = 0; i < summary->tag_count; ++i)
        if (!zsi_text_terminated(tags[i].value, sizeof tags[i].value))
            return false;
    return true;
}

static enum zcontract_err zsi_format_args(const struct zsi_summary *summary,
    const struct zsi_prefix_count *counts, size_t prefix_count,
    const struct zsi_tag_count *tags, const char *buffer, size_t capacity,
    const size_t *out_len, const size_t *out_required)
{
    if (!summary || !buffer || !capacity || !out_len || !out_required ||
        prefix_count > SIZE_MAX / sizeof *counts ||
        !zsi_format_inputs_valid(summary, counts, prefix_count, tags))
        return ZCONTRACT_INVALID_ARG;
    size_t pb = prefix_count * sizeof *counts;
    size_t tb = (size_t)summary->tag_count * sizeof *tags;
    if (!zsi_disjoint(summary, sizeof *summary, buffer, capacity) ||
        !zsi_disjoint(counts, pb, buffer, capacity) ||
        !zsi_disjoint(tags, tb, buffer, capacity) ||
        !zsi_disjoint(out_len, sizeof *out_len, buffer, capacity) ||
        !zsi_disjoint(out_required, sizeof *out_required, buffer, capacity) ||
        !zsi_disjoint(out_len, sizeof *out_len, out_required, sizeof *out_required))
        return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

static void zsi_w_summary(struct zsi_writer *writer,
    const struct zsi_summary *summary, const struct zsi_prefix_count *counts,
    size_t prefix_count, const struct zsi_tag_count *tags)
{
    zsi_w_text(writer, "{\"total_nodes\":");
    zsi_w_u32(writer, summary->total_nodes);
    zsi_w_text(writer, ",\"root_count\":");
    zsi_w_u32(writer, summary->root_count);
    zsi_w_text(writer, ",\"max_depth\":");
    zsi_w_u32(writer, summary->max_depth);
    zsi_w_text(writer, ",\"property_count\":");
    zsi_w_u32(writer, summary->property_count);
    zsi_w_text(writer, ",\"world_aabb\":");
    zsi_w_bounds(writer, summary);
    zsi_w_text(writer, ",\"deepest_node\":");
    zsi_w_handle(writer, summary->deepest_node);
    zsi_w_text(writer, ",\"largest_branch_node\":");
    zsi_w_handle(writer, summary->largest_branch_node);
    zsi_w_text(writer, ",\"largest_branch_size\":");
    zsi_w_u32(writer, summary->largest_branch_size);
    zsi_w_text(writer, ",\"tags\":");
    zsi_w_counted(writer, "{\"value\":", tags, sizeof *tags, summary->tag_count,
                  offsetof(struct zsi_tag_count, count));
    zsi_w_text(writer, ",\"total_tags\":");
    zsi_w_u32(writer, summary->total_tags);
    zsi_w_text(writer, ",\"tags_truncated\":");
    zsi_w_text(writer, summary->tags_truncated ? "true" : "false");
    zsi_w_text(writer, ",\"prefixes\":");
    zsi_w_counted(writer, "{\"prefix\":", counts, sizeof *counts, prefix_count,
                  offsetof(struct zsi_prefix_count, count));
    zsi_w_text(writer, "}");
}

enum zcontract_err zsi_format_summary(const struct zsi_summary *summary,
    const struct zsi_prefix_count *prefix_counts, size_t prefix_count,
    const struct zsi_tag_count *tags, char *buffer, size_t capacity,
    size_t *out_len, size_t *out_required)
{
    enum zcontract_err status = zsi_format_args(summary, prefix_counts,
        prefix_count, tags, buffer, capacity, out_len, out_required);
    if (status != ZCONTRACT_OK)
        return status;
    struct zsi_writer writer = {.buffer = buffer, .capacity = capacity};
    buffer[0] = '\0';
    zsi_w_summary(&writer, summary, prefix_counts, prefix_count, tags);
    size_t required = writer.overflow ? SIZE_MAX : writer.length;
    *out_len = writer.stored;
    *out_required = required;
    if (writer.overflow)
        return ZCONTRACT_OVERFLOW;
    return required < capacity ? ZCONTRACT_OK : ZCONTRACT_CAPACITY;
}
