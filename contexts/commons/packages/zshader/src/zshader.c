/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

enum {
    OP_ENTRY_POINT = 15, OP_EXECUTION_MODE = 16, OP_CAPABILITY = 17,
    OP_DECORATE = 71, MODE_LOCAL_SIZE = 17,
    DEC_BINDING = 33, DEC_DESCRIPTOR_SET = 34
};

struct decoration {
    struct zshader_binding value;
    bool has_set, has_binding;
};

static uint32_t word(const unsigned char *p, size_t index)
{
    p += index * 4;
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static bool valid_id(uint32_t id, uint32_t bound)
{
    return id != 0 && id < bound;
}

static bool utf8_prefix(unsigned lead, unsigned next)
{
    return !(lead == 0xe0 && next < 0xa0) && !(lead == 0xed && next >= 0xa0) &&
           !(lead == 0xf0 && next < 0x90) && !(lead == 0xf4 && next >= 0x90);
}

bool zs_utf8(const unsigned char *s, size_t size)
{
    for (size_t i = 0; i < size;) {
        unsigned lead = s[i++];
        if (lead < 0x80)
            continue;
        unsigned n = lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
        if (lead < 0xc2 || lead > 0xf4 || n > size - i)
            return false;
        if (!utf8_prefix(lead, s[i]))
            return false;
        for (unsigned j = 0; j < n; ++j)
            if ((s[i++] & 0xc0) != 0x80)
                return false;
    }
    return true;
}

static bool supported_stage(uint32_t model)
{
    return model == ZSHADER_VERTEX || model == ZSHADER_FRAGMENT ||
           model == ZSHADER_COMPUTE;
}

bool zs_entry_point(const unsigned char *p, size_t count,
                        struct zshader_reflection *r, bool extended)
{
    if (count < 4 || !valid_id(word(p, 2), r->bound))
        return false;
    const unsigned char *name = p + 12;
    const unsigned char *end = memchr(name, 0, (count - 3) * 4);
    if (!end || !zs_utf8(name, (size_t)(end - name)))
        return false;
    size_t len = (size_t)(end - name);
    size_t first_id = 4 + len / 4;
    for (const unsigned char *pad = end + 1; pad < p + first_id * 4; ++pad)
        if (*pad != 0)
            return false;
    for (size_t i = first_id; i < count; ++i)
        if (!valid_id(word(p, i), r->bound))
            return false;

    uint32_t model = word(p, 1);
    if (r->entry_id || (!extended && !supported_stage(model)))
        return true;
    if (len >= sizeof(r->entry_name) || count - first_id > ZSHADER_MAX_INTERFACES)
        return false;
    r->execution_model = (enum zshader_stage)model;
    r->entry_id = word(p, 2);
    memcpy(r->entry_name, name, len + 1);
    for (size_t i = first_id; i < count; ++i)
        r->interfaces[r->interface_count++] = word(p, i);
    return true;
}

static bool execution_mode(const unsigned char *p, size_t count,
                           struct zshader_reflection *r)
{
    if (count < 3 || !valid_id(word(p, 1), r->bound))
        return false;
    if (word(p, 2) != MODE_LOCAL_SIZE)
        return true;
    if (count != 6 || !word(p, 3) || !word(p, 4) || !word(p, 5))
        return false;
    if (word(p, 1) != r->entry_id)
        return true;
    if (r->execution_model != ZSHADER_COMPUTE || r->workgroup_x)
        return false;
    r->workgroup_x = word(p, 3);
    r->workgroup_y = word(p, 4);
    r->workgroup_z = word(p, 5);
    return true;
}

static bool decorate(const unsigned char *p, size_t count, uint32_t bound,
                     struct decoration *items, size_t *used)
{
    if (count < 3 || !valid_id(word(p, 1), bound))
        return false;
    uint32_t kind = word(p, 2);
    if (kind != DEC_DESCRIPTOR_SET && kind != DEC_BINDING)
        return true;
    if (count != 4)
        return false;
    uint32_t id = word(p, 1);
    size_t i = 0;
    while (i < *used && items[i].value.id != id)
        ++i;
    if (i == *used) {
        if (i == ZSHADER_MAX_BINDINGS)
            return false;
        items[i].value.id = id;
        ++*used;
    }
    bool *present = kind == DEC_DESCRIPTOR_SET ? &items[i].has_set : &items[i].has_binding;
    uint32_t *value = kind == DEC_DESCRIPTOR_SET ? &items[i].value.set : &items[i].value.binding;
    if (*present && *value != word(p, 3))
        return false;
    *present = true;
    *value = word(p, 3);
    return true;
}

bool zs_capability(const unsigned char *p, size_t count, uint32_t *flags)
{
    if (count != 2)
        return false;
    switch (word(p, 1)) {
    case 1: *flags |= ZSHADER_SHADER; break;
    case 9: *flags |= ZSHADER_FLOAT16; break;
    case 11: *flags |= ZSHADER_INT64; break;
    case 39: *flags |= ZSHADER_INT8; break;
    default: break;
    }
    return true;
}

static bool binding_before(struct zshader_binding a, struct zshader_binding b)
{
    if (a.set != b.set)
        return a.set < b.set;
    if (a.binding != b.binding)
        return a.binding < b.binding;
    return a.id < b.id;
}

static void collect_bindings(struct zshader_reflection *r,
                             const struct decoration *items, size_t used)
{
    for (size_t i = 0; i < used; ++i) {
        if (!items[i].has_set || !items[i].has_binding)
            continue;
        struct zshader_binding item = items[i].value;
        size_t j = r->binding_count++;
        while (j && binding_before(item, r->bindings[j - 1])) {
            r->bindings[j] = r->bindings[j - 1];
            --j;
        }
        r->bindings[j] = item;
    }
}

static bool reflect_stream(const unsigned char *p, size_t remaining,
                           struct zshader_reflection *r)
{
    struct decoration items[ZSHADER_MAX_BINDINGS] = {0};
    size_t used = 0;
    while (remaining) {
        uint32_t first = word(p, 0);
        size_t count = first >> 16;
        if (!count || count > remaining)
            return false;
        bool ok = true;
        switch (first & 0xffffu) {
        case OP_ENTRY_POINT: ok = zs_entry_point(p, count, r, false); break;
        case OP_EXECUTION_MODE: ok = execution_mode(p, count, r); break;
        case OP_CAPABILITY: ok = zs_capability(p, count, &r->capabilities); break;
        case OP_DECORATE: ok = decorate(p, count, r->bound, items, &used); break;
        default: break;
        }
        if (!ok)
            return false;
        remaining -= count;
        p += count * 4;
    }
    collect_bindings(r, items, used);
    return r->entry_id != 0 && (r->capabilities & ZSHADER_SHADER) != 0;
}

bool zshader_spirv_reflect(const void *bytes, size_t size,
                           struct zshader_reflection *out)
{
    if (!out)
        return false;
    *out = (struct zshader_reflection){0};
    if (!bytes || size < 20 || size % 4)
        return false;
    const unsigned char *p = bytes;
    uint32_t version = word(p, 1);
    uint32_t bound = word(p, 3);
    if (word(p, 0) != 0x07230203u || (version & 0xffff00ffu) != 0x00010000u ||
        version > 0x00010600u || !bound || word(p, 4))
        return false;
    struct zshader_reflection result = {.version = version, .bound = bound};
    if (!reflect_stream(p + 20, size / 4 - 5, &result))
        return false;
    *out = result;
    return true;
}

struct json_writer {
    char *next;
    size_t left;
};

static void json_put(struct json_writer *w, const char *fmt, ...)
{
    if (!w->left)
        return;
    va_list args;
    va_start(args, fmt);
    int count = vsnprintf(w->next, w->left, fmt, args);
    va_end(args);
    if (count < 0 || (size_t)count >= w->left) {
        w->left = 0;
        return;
    }
    w->next += count;
    w->left -= (size_t)count;
}

static void json_name(struct json_writer *w, const char *name, size_t length)
{
    for (size_t i = 0; i < length && w->left; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (c == '"' || c == '\\')
            json_put(w, "\\%c", c);
        else if (c < 0x20)
            json_put(w, "\\u%04x", (unsigned)c);
        else
            json_put(w, "%c", c);
    }
}

static void json_lists(struct json_writer *w, const struct zshader_reflection *r)
{
    json_put(w, "],\"interface_ids\":[");
    for (size_t i = 0; i < r->interface_count; ++i)
        json_put(w, "%s%" PRIu32, i ? "," : "", r->interfaces[i]);
    json_put(w, "],\"bindings\":[");
    for (size_t i = 0; i < r->binding_count; ++i) {
        const struct zshader_binding *b = &r->bindings[i];
        json_put(w, "%s{\"set\":%" PRIu32 ",\"binding\":%" PRIu32 ",\"id\":%" PRIu32 "}",
                 i ? "," : "", b->set, b->binding, b->id);
    }
    json_put(w, "]}");
}

bool zshader_reflect_json(const struct zshader_reflection *r, char *buf,
                         size_t capacity)
{
    if (!buf || !capacity)
        return false;
    buf[0] = '\0';
    if (!r || r->interface_count > ZSHADER_MAX_INTERFACES ||
        r->binding_count > ZSHADER_MAX_BINDINGS)
        return false;
    const char *end = memchr(r->entry_name, 0, sizeof(r->entry_name));
    if (!end || !zs_utf8((const unsigned char *)r->entry_name,
                      (size_t)(end - r->entry_name)))
        return false;
    struct json_writer w = {buf, capacity};
    json_put(&w, "{\"version\":%" PRIu32 ",\"execution_model\":%u,\"entry_name\":\"",
             r->version, (unsigned)r->execution_model);
    json_name(&w, r->entry_name, (size_t)(end - r->entry_name));
    json_put(&w, "\",\"capabilities\":%" PRIu32 ",\"workgroup_size\":[%" PRIu32
             ",%" PRIu32 ",%" PRIu32,
             r->capabilities, r->workgroup_x, r->workgroup_y, r->workgroup_z);
    json_lists(&w, r);
    if (w.left)
        return true;
    buf[0] = '\0';
    return false;
}
