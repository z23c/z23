/* SPDX-License-Identifier: Apache-2.0 */
#include "zcontract/zcontract.h"

#include <string.h>

static int nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

enum zcontract_err zcontract_asset_id_from_hex(const char *hex, struct zcontract_asset_id *out)
{
    if (!hex || !out)
        return ZCONTRACT_INVALID_ARG;
    struct zcontract_asset_id id;
    for (size_t i = 0; i < sizeof id.sha3_256; ++i) {
        int high = nibble(*hex++);
        if (high < 0)
            return ZCONTRACT_CORRUPT;
        int low = nibble(*hex++);
        if (low < 0)
            return ZCONTRACT_CORRUPT;
        id.sha3_256[i] = (uint8_t)(high * 16 + low);
    }
    if (*hex)
        return ZCONTRACT_CORRUPT;
    *out = id;
    return ZCONTRACT_OK;
}

enum zcontract_err zcontract_asset_id_to_hex(const struct zcontract_asset_id *id,
                                             char *out, size_t capacity)
{
    if (!id || !out)
        return ZCONTRACT_INVALID_ARG;
    if (capacity < ZCONTRACT_ASSET_HEX_SIZE)
        return ZCONTRACT_CAPACITY;
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof id->sha3_256; ++i) {
        out[2*i] = digits[id->sha3_256[i] >> 4];
        out[2*i + 1] = digits[id->sha3_256[i] & 15];
    }
    out[64] = 0;
    return ZCONTRACT_OK;
}

bool zcontract_asset_id_equal(const struct zcontract_asset_id *a, const struct zcontract_asset_id *b)
{
    return a && b && memcmp(a->sha3_256, b->sha3_256, sizeof a->sha3_256) == 0;
}

bool zcontract_asset_id_is_zero(const struct zcontract_asset_id *id)
{
    return zcontract_asset_id_equal(id, &(struct zcontract_asset_id){0});
}

bool zcontract_schema_valid(const struct zcontract_schema_header *header)
{
    return header && header->schema_id && header->major && header->alignment &&
           !(header->alignment & (header->alignment - 1));
}

static void put32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        p[i] = (uint8_t)(value >> (8*i));
}

static uint32_t get32(const uint8_t *p)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value |= (uint32_t)p[i] << (8*i);
    return value;
}

enum zcontract_err zcontract_schema_encode(const struct zcontract_schema_header *header,
                                           uint8_t *out, size_t capacity)
{
    if (!out || !zcontract_schema_valid(header))
        return ZCONTRACT_INVALID_ARG;
    if (capacity < ZCONTRACT_SCHEMA_BYTES)
        return ZCONTRACT_CAPACITY;
    put32(out, header->schema_id);
    put32(out + 4, header->major | (uint32_t)header->minor << 16);
    put32(out + 8, header->payload_bytes);
    put32(out + 12, header->alignment);
    return ZCONTRACT_OK;
}

enum zcontract_err zcontract_schema_decode(const uint8_t *bytes, size_t size,
                                           struct zcontract_schema_header *out)
{
    if (!bytes || !out)
        return ZCONTRACT_INVALID_ARG;
    if (size < ZCONTRACT_SCHEMA_BYTES)
        return ZCONTRACT_CAPACITY;
    uint32_t version = get32(bytes + 4);
    struct zcontract_schema_header h = {
        get32(bytes), (uint16_t)version, (uint16_t)(version >> 16),
        get32(bytes + 8), get32(bytes + 12)
    };
    if (!zcontract_schema_valid(&h))
        return ZCONTRACT_CORRUPT;
    *out = h;
    return ZCONTRACT_OK;
}

static bool matches(const struct zcontract_schema_header *a, const struct zcontract_schema_header *b)
{
    return a->schema_id == b->schema_id && a->major == b->major && a->minor == b->minor &&
           a->payload_bytes == b->payload_bytes && a->alignment == b->alignment;
}

static bool overlaps(uintptr_t a, size_t an, uintptr_t b, size_t bn)
{
    return a <= b ? b - a < an : a - b < bn;
}

enum zcontract_err zcontract_plugin_migrate_tx(const struct zcontract_plugin_migration *plan,
                                               struct zcontract_schema_header *current,
                                               void *state, size_t capacity,
                                               void *scratch, size_t scratch_size)
{
    if (!plan || !plan->migrate || !state || !scratch || !current)
        return ZCONTRACT_INVALID_ARG;
    const struct zcontract_schema_header *src = &plan->source, *dst = &plan->target;
    if (!zcontract_schema_valid(src) || !zcontract_schema_valid(dst))
        return ZCONTRACT_INVALID_ARG;
    if (!matches(current, src))
        return ZCONTRACT_UNSUPPORTED;
    uint32_t need = src->payload_bytes > dst->payload_bytes ? src->payload_bytes : dst->payload_bytes;
    if (need > capacity || need > scratch_size)
        return ZCONTRACT_CAPACITY;
    uintptr_t mask = (src->alignment - 1) | (dst->alignment - 1);
    if ((((uintptr_t)state | (uintptr_t)scratch) & mask) ||
        overlaps((uintptr_t)state, capacity, (uintptr_t)scratch, need))
        return ZCONTRACT_INVALID_ARG;

    memcpy(scratch, state, src->payload_bytes);
    memset((unsigned char *)scratch + src->payload_bytes, 0, need - src->payload_bytes);
    enum zcontract_err result = plan->migrate(plan->context, scratch, src->payload_bytes,
                                             dst->payload_bytes);
    if (result == ZCONTRACT_OK) {
        memcpy(state, scratch, dst->payload_bytes);
        *current = *dst;
    }
    return result;
}
