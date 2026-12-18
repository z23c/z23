/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Allocation-free redundant input bundle codec. */

#include "znetplay/znetplay.h"

#include "codec/cursor.h"
#include "util/crc32c.h"

#include <string.h>

static const uint8_t input_magic[] = {'Z', 'N', 'I'};

enum {
    INPUT_HEADER_BYTES = 10,
    INPUT_ENTRY_BYTES = 12,
    INPUT_HASH_FLAG = 1,
    INPUT_HASH_BYTES = 8,
    INPUT_CRC_BYTES = 4,
};

static_assert(ZNETPLAY_INPUT_BUNDLE_MAX_BYTES ==
              INPUT_HEADER_BYTES + INPUT_HASH_BYTES + INPUT_CRC_BYTES +
                  INPUT_ENTRY_BYTES * ZNETPLAY_INPUT_BUNDLE_MAX);
static_assert(ZNETPLAY_INPUT_BUNDLE_MAX_BYTES <= ZNETPLAY_DEFAULT_MTU);

static size_t bundle_wire_size(const struct znetplay_input_bundle *bundle)
{
    return INPUT_HEADER_BYTES + INPUT_ENTRY_BYTES * (size_t)bundle->count +
           (bundle->has_state_hash ? INPUT_HASH_BYTES : 0u) + INPUT_CRC_BYTES;
}

static bool inputs_strictly_ascending(const struct znetplay_input_bundle *bundle)
{
    for (size_t i = 1; i < bundle->count; ++i) {
        if (bundle->inputs[i].tick <= bundle->inputs[i - 1].tick) return false;
    }
    return true;
}

enum znetplay_status znetplay_input_bundle_encode(
    const struct znetplay_input_bundle *bundle, uint8_t *out, size_t out_cap,
    size_t *out_len)
{
    if (!bundle || !out || !out_len) return ZNETPLAY_ERR_ARG;
    if (bundle->count == 0u || bundle->count > ZNETPLAY_INPUT_BUNDLE_MAX)
        return ZNETPLAY_ERR_ARG;
    if (!inputs_strictly_ascending(bundle)) return ZNETPLAY_ERR_ORDER;

    size_t size = bundle_wire_size(bundle);
    if (out_cap < size) return ZNETPLAY_ERR_MTU;
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, out, size);
    zcl_codec_write_bytes(&w, input_magic, sizeof(input_magic));
    zcl_codec_write_u8(&w, ZNETPLAY_INPUT_BUNDLE_VERSION);
    zcl_codec_write_u8(&w, bundle->count);
    zcl_codec_write_u8(&w, bundle->has_state_hash ? INPUT_HASH_FLAG : 0u);
    zcl_codec_write_u32le(&w, bundle->confirmed_tick);
    if (bundle->has_state_hash) zcl_codec_write_u64le(&w, bundle->state_hash);
    for (size_t i = 0; i < bundle->count; ++i) {
        zcl_codec_write_u32le(&w, bundle->inputs[i].tick);
        zcl_codec_write_u64le(&w, bundle->inputs[i].input);
    }
    zcl_codec_write_u32le(&w, zcl_crc32c_sw(out, size - INPUT_CRC_BYTES));
    if (!zcl_codec_writer_finish(&w, out_len)) return ZNETPLAY_ERR_MTU;
    return ZNETPLAY_OK;
}

static bool read_bundle_header(struct zcl_codec_reader *r,
                               struct znetplay_input_bundle *bundle)
{
    const uint8_t *magic = zcl_codec_take(r, sizeof(input_magic));
    uint8_t version = 0, flags = 0;
    if (!magic || memcmp(magic, input_magic, sizeof(input_magic)) != 0 ||
        !zcl_codec_read_u8(r, &version) || version != ZNETPLAY_INPUT_BUNDLE_VERSION ||
        !zcl_codec_read_u8(r, &bundle->count) ||
        bundle->count == 0u || bundle->count > ZNETPLAY_INPUT_BUNDLE_MAX ||
        !zcl_codec_read_u8(r, &flags) || flags > INPUT_HASH_FLAG ||
        !zcl_codec_read_u32le(r, &bundle->confirmed_tick))
        return false;
    bundle->has_state_hash = flags == INPUT_HASH_FLAG;
    return true;
}

enum znetplay_status znetplay_input_bundle_decode(
    const uint8_t *packet, size_t packet_len, struct znetplay_input_bundle *out)
{
    if (!packet || !out) return ZNETPLAY_ERR_ARG;
    if (packet_len > ZNETPLAY_INPUT_BUNDLE_MAX_BYTES) return ZNETPLAY_ERR_WIRE;

    struct zcl_codec_reader r;
    struct znetplay_input_bundle bundle = {0};
    zcl_codec_reader_init(&r, packet, packet_len);
    if (!read_bundle_header(&r, &bundle) || packet_len != bundle_wire_size(&bundle))
        return ZNETPLAY_ERR_WIRE;
    if (bundle.has_state_hash) zcl_codec_read_u64le(&r, &bundle.state_hash);
    for (size_t i = 0; i < bundle.count; ++i) {
        zcl_codec_read_u32le(&r, &bundle.inputs[i].tick);
        zcl_codec_read_u64le(&r, &bundle.inputs[i].input);
    }
    uint32_t crc = 0;
    zcl_codec_read_u32le(&r, &crc);
    if (!zcl_codec_reader_finish(&r) ||
        crc != zcl_crc32c_sw(packet, packet_len - INPUT_CRC_BYTES) ||
        !inputs_strictly_ascending(&bundle))
        return ZNETPLAY_ERR_WIRE;

    *out = bundle;
    return ZNETPLAY_OK;
}
