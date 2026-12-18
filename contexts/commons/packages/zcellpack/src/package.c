/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcellpack_internal.h"

#include <string.h>

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get64(const uint8_t *p)
{
    return (uint64_t)get32(p) | ((uint64_t)get32(p + 4) << 32);
}

static int64_t get_i64(const uint8_t *p)
{
    uint64_t u = get64(p);
    if (u <= (uint64_t)INT64_MAX)
        return (int64_t)u;
    return -1 - (int64_t)(UINT64_MAX - u);
}

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *p, uint32_t v)
{
    for (unsigned i = 0; i < 4; ++i)
        p[i] = (uint8_t)(v >> (i * 8));
}

static void put64(uint8_t *p, uint64_t v)
{
    put32(p, (uint32_t)v);
    put32(p + 4, (uint32_t)(v >> 32));
}

static size_t padding(size_t size)
{
    return (ZCP_ALIGNMENT - size % ZCP_ALIGNMENT) % ZCP_ALIGNMENT;
}

static int grow(size_t *size, size_t amount)
{
    if (amount > UINT32_MAX - *size)
        return ZCP_ERR_OVERFLOW;
    *size += amount;
    return ZCP_OK;
}

int zcp_packed_size(const zcp_section sections[ZCP_SECTION_COUNT],
                    size_t hlod_size, size_t *size)
{
    if (size)
        *size = 0;
    if (!sections || !size || !hlod_size || hlod_size > sections[0].size ||
        hlod_size > UINT32_MAX)
        return ZCP_ERR_ARGUMENT;
    size_t total = ZCP_PREFIX_BYTES;
    for (size_t i = 0; i < ZCP_SECTION_COUNT; ++i) {
        int status = grow(&total, sections[i].size);
        if (status != ZCP_OK)
            return status;
        status = grow(&total, padding(total));
        if (status != ZCP_OK)
            return status;
    }
    *size = total;
    return ZCP_OK;
}

static void package_hash(const uint8_t *bytes, size_t size, zcp_digest out)
{
    static const uint8_t zero[32];
    zcp_sha3 sha;
    zcp_sha3_init(&sha);
    zcp_sha3_update(&sha, bytes, 40);
    zcp_sha3_update(&sha, zero, sizeof zero);
    zcp_sha3_update(&sha, bytes + 72, size - 72);
    zcp_sha3_final(&sha, out);
}

int zcp_pack(void *destination, size_t capacity, zcell_coord cell,
             const zcp_section sections[ZCP_SECTION_COUNT], size_t hlod_size,
             size_t *written)
{
    if (written)
        *written = 0;
    if (!destination || !written)
        return ZCP_ERR_ARGUMENT;
    if ((uintptr_t)destination % ZCP_ALIGNMENT != 0)
        return ZCP_ERR_ALIGNMENT;
    size_t total;
    int status = zcp_packed_size(sections, hlod_size, &total);
    if (status != ZCP_OK)
        return status;
    if (capacity < total)
        return ZCP_ERR_CAPACITY;
    for (size_t i = 0; i < ZCP_SECTION_COUNT; ++i)
        if (sections[i].size && !sections[i].data)
            return ZCP_ERR_ARGUMENT;

    uint8_t *bytes = destination;
    memset(bytes, 0, total);
    memcpy(bytes, "ZCPK", 4);
    put16(bytes + 4, ZCP_VERSION);
    put16(bytes + 6, ZCP_HEADER_BYTES);
    put32(bytes + 8, (uint32_t)total);
    put32(bytes + 12, ZCP_SECTION_COUNT);
    put64(bytes + 16, (uint64_t)cell.x);
    put64(bytes + 24, (uint64_t)cell.y);
    put64(bytes + 32, (uint64_t)cell.z);

    size_t offset = ZCP_PREFIX_BYTES;
    for (size_t i = 0; i < ZCP_SECTION_COUNT; ++i) {
        uint8_t *entry = bytes + ZCP_HEADER_BYTES + i * ZCP_ENTRY_BYTES;
        put32(entry, (uint32_t)i);
        put32(entry + 4, i == ZCP_GEOMETRY ? (uint32_t)hlod_size : 0);
        put64(entry + 8, offset);
        put64(entry + 16, sections[i].size);
        if (sections[i].size)
            memcpy(bytes + offset, sections[i].data, sections[i].size);
        offset += sections[i].size + padding(offset + sections[i].size);
    }
    package_hash(bytes, total, bytes + 40);
    *written = total;
    return ZCP_OK;
}

static int table_entry(const uint8_t *bytes, size_t size, size_t index,
                       size_t *cursor, zcp_view *view)
{
    const uint8_t *entry = bytes + ZCP_HEADER_BYTES + index * ZCP_ENTRY_BYTES;
    uint64_t offset = get64(entry + 8);
    uint64_t length = get64(entry + 16);
    uint32_t proxy = get32(entry + 4);
    if (get32(entry) != index || offset != *cursor || length > SIZE_MAX ||
        offset > size || length > size - (size_t)offset)
        return ZCP_ERR_BOUNDS;
    if (offset % ZCP_ALIGNMENT != 0)
        return ZCP_ERR_ALIGNMENT;
    if (index == ZCP_GEOMETRY) {
        if (!proxy || proxy > length)
            return ZCP_ERR_BOUNDS;
        view->hlod_size = proxy;
    } else if (proxy != 0) {
        return ZCP_ERR_FORMAT;
    }
    view->sections[index] = (zcp_section){bytes + (size_t)offset, (size_t)length};
    size_t end = (size_t)offset + (size_t)length;
    size_t next = end + padding(end);
    if (next > size)
        return ZCP_ERR_BOUNDS;
    for (size_t i = end; i < next; ++i)
        if (bytes[i] != 0)
            return ZCP_ERR_FORMAT;
    *cursor = next;
    return ZCP_OK;
}

static int validate_header(const uint8_t *bytes, size_t size)
{
    if (size < ZCP_HEADER_BYTES)
        return ZCP_ERR_BOUNDS;
    if (memcmp(bytes, "ZCPK", 4) != 0)
        return ZCP_ERR_FORMAT;
    if (get16(bytes + 4) != ZCP_VERSION)
        return ZCP_ERR_VERSION;
    if (get16(bytes + 6) != ZCP_HEADER_BYTES ||
        get32(bytes + 12) != ZCP_SECTION_COUNT || get64(bytes + 72) != 0)
        return ZCP_ERR_FORMAT;
    if (size < ZCP_PREFIX_BYTES || size > UINT32_MAX || get32(bytes + 8) != size)
        return ZCP_ERR_BOUNDS;
    return ZCP_OK;
}

static bool digest_matches(const uint8_t *bytes, const zcp_digest actual)
{
    unsigned different = 0;
    for (size_t i = 0; i < sizeof(zcp_digest); ++i)
        different |= actual[i] ^ bytes[40 + i];
    return different == 0;
}

int zcp_validate(const void *blob, size_t size, zcp_view *view)
{
    if (view)
        *view = (zcp_view){0};
    if (!blob || !view)
        return ZCP_ERR_ARGUMENT;
    if ((uintptr_t)blob % ZCP_ALIGNMENT != 0)
        return ZCP_ERR_ALIGNMENT;
    const uint8_t *bytes = blob;
    int status = validate_header(bytes, size);
    if (status != ZCP_OK)
        return status;
    zcp_view checked = {.bytes = bytes, .size = size};
    checked.cell = (zcell_coord){get_i64(bytes + 16), get_i64(bytes + 24),
                                get_i64(bytes + 32)};
    size_t cursor = ZCP_PREFIX_BYTES;
    for (size_t i = 0; i < ZCP_SECTION_COUNT; ++i) {
        status = table_entry(bytes, size, i, &cursor, &checked);
        if (status != ZCP_OK)
            return status;
    }
    if (cursor != size)
        return ZCP_ERR_BOUNDS;
    zcp_digest actual;
    package_hash(bytes, size, actual);
    if (!digest_matches(bytes, actual))
        return ZCP_ERR_DIGEST;
    memcpy(checked.content, actual, sizeof actual);
    *view = checked;
    return ZCP_OK;
}

int zcp_section_at(const zcp_view *view, zcp_section_id id,
                   zcp_section *section)
{
    if (section)
        *section = (zcp_section){0};
    if (!view || !view->bytes || !section || (unsigned)id >= ZCP_SECTION_COUNT)
        return ZCP_ERR_ARGUMENT;
    *section = view->sections[id];
    return ZCP_OK;
}

int zcp_hlod_at(const zcp_view *view, zcp_section *section)
{
    if (!view || !view->bytes || !section || !view->hlod_size)
        return ZCP_ERR_ARGUMENT;
    *section = (zcp_section){view->sections[ZCP_GEOMETRY].data, view->hlod_size};
    return ZCP_OK;
}

int zcp_unpack(const zcp_view *view, zcp_section_id id, void *destination,
               size_t capacity, size_t *written)
{
    if (written)
        *written = 0;
    zcp_section section;
    int status = zcp_section_at(view, id, &section);
    if (status != ZCP_OK || !written)
        return status == ZCP_OK ? ZCP_ERR_ARGUMENT : status;
    if (section.size && !destination)
        return ZCP_ERR_ARGUMENT;
    if (capacity < section.size)
        return ZCP_ERR_CAPACITY;
    if (section.size)
        memcpy(destination, section.data, section.size);
    *written = section.size;
    return ZCP_OK;
}

void zcp_chunk_id(const zcp_view *view, unsigned section, zcc_id out)
{
    uint8_t domain[4] = {'Z', 'C', 'P', (uint8_t)section};
    zcp_sha3 sha;
    zcp_sha3_init(&sha);
    zcp_sha3_update(&sha, domain, sizeof domain);
    zcp_sha3_update(&sha, view->content, sizeof view->content);
    zcp_sha3_update(&sha, view->sections[section].data,
                    view->sections[section].size);
    zcp_sha3_final(&sha, out);
}
