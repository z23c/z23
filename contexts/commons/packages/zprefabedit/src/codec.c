/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <math.h>
#include <string.h>

enum {
    LIBRARY_RECORD = 0x5a504501,
    PREFAB_RECORD = 0x5a504502,
    HEADER_BYTES = 4,
    PREFAB_FIXED_BYTES = 7,
    FIELD_BYTES = 12,
    LINK_BYTES = 28,
    PREFAB_PAYLOAD_MAX = PREFAB_FIXED_BYTES + ZPE_NAME_MAX +
                         ZPE_MAX_FIELDS * FIELD_BYTES + ZPE_MAX_CHILDREN * LINK_BYTES
};

static size_t prefab_size(const zpe_prefab *p)
{
    return PREFAB_FIXED_BYTES + strlen(p->name) +
           FIELD_BYTES * p->local.count + LINK_BYTES * p->child_count;
}

size_t zpe_library_size(const zpe_editor *editor)
{
    const zpe_state *state = zpe_current(editor);
    if (!state)
        return 0;
    size_t bytes = ZPFB_RECORD_OVERHEAD + HEADER_BYTES;
    for (uint32_t i = 0; i < state->prefab_count; ++i)
        bytes += ZPFB_RECORD_OVERHEAD + prefab_size(&state->prefabs[i]);
    return bytes;
}

static int write_prefab(zpfb_writer *stream, const zpe_prefab *p)
{
    uint8_t buf[PREFAB_PAYLOAD_MAX];
    zpfb_writer w;
    zpfb_writer_init(&w, buf, sizeof buf);
    size_t name_bytes = strlen(p->name);
    zpfb_put_u32(&w, p->parent);
    zpfb_put_u8(&w, (uint8_t)name_bytes);
    zpfb_put_bytes(&w, p->name, name_bytes);
    zpfb_put_u8(&w, (uint8_t)p->local.count);
    for (uint32_t i = 0; i < p->local.count; ++i) {
        zpfb_put_u32(&w, p->local.items[i].key);
        zpfb_put_f64(&w, p->local.items[i].value);
    }
    zpfb_put_u8(&w, (uint8_t)p->child_count);
    for (uint32_t i = 0; i < p->child_count; ++i) {
        const zpe_link *link = &p->children[i];
        zpfb_put_u32(&w, link->target);
        for (uint32_t j = 0; j < 3; ++j)
            zpfb_put_f64(&w, link->offset[j] == 0.0 ? 0.0 : link->offset[j]);
    }
    if (w.status != ZPFB_OK)
        return w.status;
    return zpfb_write_record(stream, PREFAB_RECORD, buf, (uint32_t)w.len);
}

zpe_status zpe_library_write(const zpe_editor *editor, uint8_t *buf, size_t cap,
                              size_t *used)
{
    const zpe_state *state = zpe_current(editor);
    if (!state || !buf || !used)
        return ZCONTRACT_INVALID_ARG;
    if (cap < zpe_library_size(editor))
        return ZCONTRACT_CAPACITY;
    uint8_t header[HEADER_BYTES];
    zpfb_writer w, stream;
    zpfb_writer_init(&w, header, sizeof header);
    zpfb_put_u32(&w, state->prefab_count);
    zpfb_writer_init(&stream, buf, cap);
    if (zpfb_write_record(&stream, LIBRARY_RECORD, header, sizeof header) != ZPFB_OK)
        return ZCONTRACT_CORRUPT;
    for (uint32_t i = 0; i < state->prefab_count; ++i) {
        if (write_prefab(&stream, &state->prefabs[i]) != ZPFB_OK)
            return ZCONTRACT_CORRUPT;
    }
    *used = stream.len;
    return ZCONTRACT_OK;
}

static bool read_fields(zpfb_decoder *r, zpe_fields *fields)
{
    uint8_t count = 0;
    zpfb_get_u8(r, &count);
    if (count > ZPE_MAX_FIELDS)
        return false;
    uint32_t previous = 0;
    for (uint32_t i = 0; i < count; ++i) {
        zpe_field *field = &fields->items[i];
        zpfb_get_u32(r, &field->key);
        zpfb_get_f64(r, &field->value);
        if (r->status != ZPFB_OK || field->key <= previous || !isfinite(field->value))
            return false;
        if (field->value == 0.0)
            field->value = 0.0;
        previous = field->key;
    }
    fields->count = count;
    return r->status == ZPFB_OK;
}

static bool read_links(zpfb_decoder *r, zpe_prefab *p, uint32_t count)
{
    uint8_t children = 0;
    zpfb_get_u8(r, &children);
    if (children > ZPE_MAX_CHILDREN)
        return false;
    for (uint32_t i = 0; i < children; ++i) {
        zpe_link *link = &p->children[i];
        zpfb_get_u32(r, &link->target);
        for (uint32_t j = 0; j < 3; ++j)
            zpfb_get_f64(r, &link->offset[j]);
        if (link->target >= count || !zpe_offset_valid(link->offset))
            return false;
    }
    p->child_count = children;
    return r->status == ZPFB_OK;
}

static bool read_prefab(zpfb_decoder *stream, zpe_prefab *p, uint32_t count)
{
    zpfb_record record;
    if (zpfb_read_record(stream, &record) != ZPFB_OK || record.type_id != PREFAB_RECORD)
        return false;
    *p = (zpe_prefab){0};
    zpfb_decoder r;
    zpfb_decoder_init(&r, record.payload, record.payload_len);
    uint8_t name_bytes = 0;
    zpfb_get_u32(&r, &p->parent);
    zpfb_get_u8(&r, &name_bytes);
    if (name_bytes > ZPE_NAME_MAX || (p->parent != ZPE_NONE && p->parent >= count))
        return false;
    zpfb_get_bytes(&r, p->name, name_bytes);
    if (!zpe_name_valid(p->name) || strlen(p->name) != name_bytes)
        return false;
    return read_fields(&r, &p->local) && read_links(&r, p, count) && r.pos == r.cap;
}

static bool read_header(zpfb_decoder *stream, uint32_t *count)
{
    zpfb_record record;
    if (zpfb_read_record(stream, &record) != ZPFB_OK ||
        record.type_id != LIBRARY_RECORD || record.payload_len != HEADER_BYTES)
        return false;
    zpfb_decoder header;
    zpfb_decoder_init(&header, record.payload, record.payload_len);
    return zpfb_get_u32(&header, count) == ZPFB_OK;
}

zpe_status zpe_library_read(zpe_editor *editor, const uint8_t *buf, size_t size)
{
    zpe_state *state = zpe_draft(editor);
    if (!state || !buf)
        return ZCONTRACT_INVALID_ARG;
    if (state->prefab_count)
        return ZCONTRACT_DENIED;
    zpfb_decoder stream;
    uint32_t count;
    zpfb_decoder_init(&stream, buf, size);
    if (!read_header(&stream, &count))
        return ZCONTRACT_CORRUPT;
    if (count > ZPE_MAX_PREFABS)
        return ZCONTRACT_CAPACITY;
    if (count > ZCONTRACT_GENERATION_MAX - editor->generation)
        return ZCONTRACT_OVERFLOW;
    for (uint32_t i = 0; i < count; ++i) {
        if (!read_prefab(&stream, &state->prefabs[i], count))
            return ZCONTRACT_CORRUPT;
    }
    if (stream.pos != size)
        return ZCONTRACT_CORRUPT;
    state->prefab_count = count;
    zpe_status status = zpe_graph(state, true);
    if (status != ZCONTRACT_OK) {
        state->prefab_count = 0;
        return status;
    }
    for (uint32_t i = 0; i < count; ++i)
        state->prefabs[i].handle = zpe_new_handle(editor, i, ZPE_TEMPLATE_TAG);
    return ZCONTRACT_OK;
}
