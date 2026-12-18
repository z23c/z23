// SPDX-License-Identifier: Apache-2.0
#include "patch_internal.h"

#include <float.h>
#include <limits.h>
#include <string.h>

static_assert(CHAR_BIT == 8 && sizeof(double) == 8 && FLT_RADIX == 2
              && DBL_MANT_DIG == 53 && DBL_MAX_EXP == 1024,
              "Version 1 requires binary64 doubles");

enum { HEADER = 12, RECORD = 80, CHECKSUM = 8, VERSION = 1 };
static const uint8_t magic[] = {0x5a, 0x54, 0x50, 0x4c};

static void put_le(uint8_t *out, uint64_t value, size_t width)
{
    for (size_t i = 0; i < width; ++i) {
        out[i] = (uint8_t)value;
        value >>= 8;
    }
}

static uint64_t get_le(const uint8_t *in, size_t width)
{
    uint64_t value = 0;
    for (size_t i = width; i > 0; --i)
        value = (value << 8) | in[i - 1];
    return value;
}

static uint64_t checksum(const uint8_t *bytes, size_t size)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    zcontract_digest_update(&digest, bytes, size);
    return zcontract_digest_finish(&digest);
}

static size_t wire_size(size_t count)
{
    if (count > (SIZE_MAX - HEADER - CHECKSUM) / RECORD)
        return 0;
    return HEADER + count * RECORD + CHECKSUM;
}

size_t ztp_encoded_size(const ztp_layer *layer)
{
    return ztp_layer_valid(layer) ? wire_size(layer->count) : 0;
}

static void put_stamp(uint8_t *bytes, const ztp_stamp *stamp)
{
    const double fields[] = {
        stamp->p0.x, stamp->p0.y, stamp->p0.z, stamp->p1.x, stamp->p1.y, stamp->p1.z,
        stamp->radius_m, stamp->skirt_m, stamp->delta_y
    };
    put_le(bytes, (uint32_t)stamp->kind, 4);
    put_le(bytes + 4, stamp->material, 4);
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        uint64_t bits;
        memcpy(&bits, &fields[i], sizeof(bits));
        put_le(bytes + 8 + i * 8, bits, 8);
    }
}

size_t ztp_encode(const ztp_layer *layer, uint8_t *out, size_t capacity)
{
    const size_t size = ztp_encoded_size(layer);
    if (!out || !size || size > capacity)
        return 0;
    memcpy(out, magic, sizeof(magic));
    put_le(out + 4, VERSION, 4);
    put_le(out + 8, layer->count, 4);
    for (size_t i = 0; i < layer->count; ++i)
        put_stamp(out + HEADER + i * RECORD, &layer->entries[i].stamp);
    put_le(out + size - CHECKSUM, checksum(out, size - CHECKSUM), CHECKSUM);
    return size;
}

static bool get_stamp(const uint8_t *bytes, ztp_entry *entry)
{
    const uint64_t kind = get_le(bytes, 4);
    if (kind < ZTP_CRATER || kind > ZTP_PAINT_MATERIAL)
        return false;
    double fields[9];
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        const uint64_t bits = get_le(bytes + 8 + i * 8, 8);
        if ((bits & UINT64_C(0x7ff0000000000000)) == UINT64_C(0x7ff0000000000000))
            return false;
        memcpy(&fields[i], &bits, sizeof(bits));
    }
    const ztp_stamp stamp = {
        .kind = (ztp_kind)kind, .material = (uint32_t)get_le(bytes + 4, 4),
        .p0 = {fields[0], fields[1], fields[2]}, .p1 = {fields[3], fields[4], fields[5]},
        .radius_m = fields[6], .skirt_m = fields[7], .delta_y = fields[8]
    };
    return ztp_prepare_entry(&stamp, entry);
}

bool ztp_decode(ztp_layer *layer, const uint8_t *bytes, size_t size)
{
    if (!ztp_layer_valid(layer) || !bytes || size < HEADER + CHECKSUM
        || memcmp(bytes, magic, sizeof(magic)) != 0 || get_le(bytes + 4, 4) != VERSION)
        return false;
    const uint64_t count = get_le(bytes + 8, 4);
    if (count > layer->capacity || count > ZTP_HANDLE_LIMIT - layer->last_handle
        || wire_size((size_t)count) != size
        || get_le(bytes + size - CHECKSUM, CHECKSUM) != checksum(bytes, size - CHECKSUM))
        return false;
    for (size_t i = 0; i < count; ++i) {
        ztp_entry entry;
        if (!get_stamp(bytes + HEADER + i * RECORD, &entry))
            return false;
    }
    for (size_t i = 0; i < count; ++i) {
        get_stamp(bytes + HEADER + i * RECORD, &layer->entries[i]);
        layer->entries[i].handle = ztp_next_handle(layer);
    }
    layer->count = (size_t)count;
    return true;
}
