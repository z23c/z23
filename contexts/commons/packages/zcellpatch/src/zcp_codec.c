/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcp_internal.h"

#include <string.h>

static void put_u64(uint8_t *out, uint64_t value, size_t width)
{
    for (size_t i = 0; i < width; ++i) out[i] = (uint8_t)(value >> (8 * i));
}

static uint64_t get_u64(const uint8_t *in, size_t width)
{
    uint64_t value = 0;
    for (size_t i = 0; i < width; ++i) value |= (uint64_t)in[i] << (8 * i);
    return value;
}

static void put_stamp(uint8_t *out, zcrdt_hlc stamp)
{
    put_u64(out, stamp.phys_ms, 8);
    put_u64(out + 8, stamp.logical, 8);
    put_u64(out + 16, stamp.peer_id, 8);
}

static zcrdt_hlc get_stamp(const uint8_t *in)
{
    return (zcrdt_hlc){.phys_ms = get_u64(in, 8),
                       .logical = get_u64(in + 8, 8),
                       .peer_id = get_u64(in + 16, 8)};
}

static void put_record(uint8_t *out, const zcp_patch *p)
{
    put_u64(out, p->delta.key, 8);
    put_u64(out + 8, p->delta.value, 8);
    put_stamp(out + 16, p->delta.reset);
    put_stamp(out + 40, p->delta.latest);
    for (size_t i = 0; i < ZCRDT_WRITERS; ++i)
        put_u64(out + 64 + i * 8, p->delta.increments[i], 8);
    size_t at = 128;
    for (size_t i = 0; i < 3; ++i) {
        uint64_t bits;
        memcpy(&bits, &p->transform.position[i], 8);
        put_u64(out + at + i * 8, bits, 8);
    }
    at += 24;
    for (size_t i = 0; i < 4; ++i) {
        uint64_t bits;
        memcpy(&bits, &p->transform.rotation[i], 8);
        put_u64(out + at + i * 8, bits, 8);
    }
    at += 32;
    for (size_t i = 0; i < 3; ++i) {
        uint64_t bits;
        memcpy(&bits, &p->transform.scale[i], 8);
        put_u64(out + at + i * 8, bits, 8);
    }
    put_u64(out + 208, p->structure, 8);
    put_u64(out + 216, p->property, 8);
    put_u64(out + 224, p->subject_id, 4);
    put_u64(out + 228, p->flags, 4);
    memcpy(out + 232, p->asset_hash, ZAG_HASH_LEN);
    put_u64(out + 264, p->delta.deleted, 8);
}

static void get_record(zcp_patch *p, const uint8_t *in)
{
    *p = (zcp_patch){0};
    p->delta.key = get_u64(in, 8);
    p->delta.value = get_u64(in + 8, 8);
    p->delta.reset = get_stamp(in + 16);
    p->delta.latest = get_stamp(in + 40);
    for (size_t i = 0; i < ZCRDT_WRITERS; ++i)
        p->delta.increments[i] = get_u64(in + 64 + i * 8, 8);
    size_t at = 128;
    for (size_t i = 0; i < 3; ++i) {
        uint64_t bits = get_u64(in + at + i * 8, 8);
        memcpy(&p->transform.position[i], &bits, 8);
    }
    at += 24;
    for (size_t i = 0; i < 4; ++i) {
        uint64_t bits = get_u64(in + at + i * 8, 8);
        memcpy(&p->transform.rotation[i], &bits, 8);
    }
    at += 32;
    for (size_t i = 0; i < 3; ++i) {
        uint64_t bits = get_u64(in + at + i * 8, 8);
        memcpy(&p->transform.scale[i], &bits, 8);
    }
    p->structure = get_u64(in + 208, 8);
    p->property = get_u64(in + 216, 8);
    p->subject_id = (uint32_t)get_u64(in + 224, 4);
    p->flags = (uint32_t)get_u64(in + 228, 4);
    memcpy(p->asset_hash, in + 232, ZAG_HASH_LEN);
    p->delta.deleted = get_u64(in + 264, 8) != 0;
    if (get_u64(in + 264, 8) > 1) p->flags = UINT32_MAX;
}

static bool header_valid(const zcp_overlay *o, const uint8_t *bytes, size_t length)
{
    if (get_u64(bytes + 8, 4) != ZCP_WIRE_HEADER ||
        get_u64(bytes + 12, 4) != ZCP_WIRE_RECORD ||
        get_u64(bytes + 16, 4) != length || get_u64(bytes + 120, 8) != 0)
        return false;
    size_t count = get_u64(bytes + 20, 4);
    if (count > o->capacity || count > ZCP_MAX_PATCHES ||
        length != ZCP_WIRE_HEADER + count * ZCP_WIRE_RECORD + ZAG_HASH_LEN)
        return false;
    zcell_coord coord = {.x = (int64_t)get_u64(bytes + 24, 8),
                         .y = (int64_t)get_u64(bytes + 32, 8),
                         .z = (int64_t)get_u64(bytes + 40, 8)};
    return zcp_coord_equal(coord, o->coord);
}

static zcp_status check_header(const zcp_overlay *o, const uint8_t *bytes, size_t length)
{
    if (length < ZCP_WIRE_HEADER + ZAG_HASH_LEN || length > ZCP_WIRE_BYTES)
        return ZCP_ERR_CORRUPT;
    uint8_t digest[ZAG_HASH_LEN];
    if (zag_sha3_256(bytes, length - ZAG_HASH_LEN, digest) != ZAG_OK)
        return ZCP_ERR_ASSET;
    if (memcmp(digest, bytes + length - ZAG_HASH_LEN, ZAG_HASH_LEN) ||
        memcmp(bytes, "ZCP1", 4)) return ZCP_ERR_CORRUPT;
    if (get_u64(bytes + 4, 4) != ZCP_OVERLAY_VERSION) return ZCP_ERR_UNSUPPORTED;
    if (!header_valid(o, bytes, length)) return ZCP_ERR_CORRUPT;
    if (memcmp(bytes + 48, o->base_hash, ZAG_HASH_LEN)) return ZCP_ERR_STALE_BASE;
    return ZCP_OK;
}

size_t zcp_encode(const zcp_overlay *o, uint8_t *out, size_t capacity)
{
    if (!zcp_overlay_valid(o) || !out) return 0;
    size_t length = ZCP_WIRE_HEADER + o->count * ZCP_WIRE_RECORD + ZAG_HASH_LEN;
    if (capacity < length) return 0;
    memset(out, 0, length);
    memcpy(out, "ZCP1", 4);
    put_u64(out + 4, ZCP_OVERLAY_VERSION, 4);
    put_u64(out + 8, ZCP_WIRE_HEADER, 4);
    put_u64(out + 12, ZCP_WIRE_RECORD, 4);
    put_u64(out + 16, length, 4);
    put_u64(out + 20, o->count, 4);
    put_u64(out + 24, (uint64_t)o->coord.x, 8);
    put_u64(out + 32, (uint64_t)o->coord.y, 8);
    put_u64(out + 40, (uint64_t)o->coord.z, 8);
    memcpy(out + 48, o->base_hash, ZAG_HASH_LEN);
    put_u64(out + 80, zcrdt_state_digest(&o->crdt), 8);
    put_stamp(out + 88, o->crdt.horizon);
    put_u64(out + 112, zcp_overlay_digest(o), 8);
    for (size_t i = 0; i < o->count; ++i)
        put_record(out + ZCP_WIRE_HEADER + i * ZCP_WIRE_RECORD, &o->patches[i]);
    if (zag_sha3_256(out, length - ZAG_HASH_LEN,
                     out + length - ZAG_HASH_LEN) != ZAG_OK) return 0;
    return length;
}

static zcp_status restore_crdt(zcp_overlay *next, zcrdt_hlc horizon,
                               const zcrdt_delta *records, size_t count,
                               uint64_t expected, uint64_t now_ms)
{
    zcrdt_state checkpoint = {.peer_id = next->crdt.peer_id,
                              .max_drift_ms = next->crdt.max_drift_ms,
                              .clock = horizon, .horizon = horizon, .count = count};
    for (size_t i = 0; i < count; ++i) {
        checkpoint.records[i] = records[i];
        if (zcrdt_hlc_cmp(records[i].latest, checkpoint.clock) > 0)
            checkpoint.clock = records[i].latest;
    }
    uint64_t digest = zcrdt_state_digest(&checkpoint);
    if (digest != expected) return ZCP_ERR_CORRUPT;
    zcrdt_state restored;
    if (zcrdt_init(&restored, next->crdt.peer_id,
                   next->crdt.max_drift_ms) != ZCRDT_OK) return ZCP_ERR_CRDT;
    zcrdt_status status = zcrdt_restore(&restored, horizon, records, count,
                                       digest, now_ms);
    if (status != ZCRDT_OK) return ZCP_ERR_CORRUPT;
    next->crdt = restored;
    return ZCP_OK;
}

static bool delta_equal(const zcrdt_delta *a, const zcrdt_delta *b)
{
    if (a->key != b->key || a->value != b->value || a->deleted != b->deleted ||
        zcrdt_hlc_cmp(a->reset, b->reset) || zcrdt_hlc_cmp(a->latest, b->latest))
        return false;
    for (size_t i = 0; i < ZCRDT_WRITERS; ++i)
        if (a->increments[i] != b->increments[i]) return false;
    return true;
}

static bool tombstone_epoch_valid(const zcp_overlay *next, const zcp_patch *p,
                                   zcrdt_hlc horizon, uint64_t now_ms, bool anchored)
{
    if (!p->delta.deleted) return true;
    if (!anchored) return zcrdt_hlc_cmp(p->delta.reset, horizon) > 0;
    /* Legacy merges could anchor a winning deletion above the horizon. */
    uint64_t ms = p->delta.reset.phys_ms;
    return ms <= now_ms || ms - now_ms <= next->crdt.max_drift_ms;
}

static zcp_status decode_records(zcp_overlay *next, const uint8_t *bytes,
                                 size_t count, zcrdt_hlc horizon, uint64_t now_ms)
{
    zcrdt_delta deltas[ZCP_MAX_PATCHES];
    size_t regular = 0;
    for (size_t i = 0; i < count; ++i) {
        zcp_patch *p = &next->patches[i];
        get_record(p, bytes + ZCP_WIRE_HEADER + i * ZCP_WIRE_RECORD);
        if (!zcp_patch_valid(next, p) || (i && next->patches[i - 1].delta.key >= p->delta.key))
            return ZCP_ERR_CORRUPT;
        bool anchored_record = (p->flags & ZCP_ANCHORED_TOMBSTONE) != 0;
        if (!tombstone_epoch_valid(next, p, horizon, now_ms, anchored_record))
            return ZCP_ERR_CORRUPT;
        if (!anchored_record) deltas[regular++] = p->delta;
    }
    zcp_status status = restore_crdt(next, horizon, deltas, regular,
                                     get_u64(bytes + 80, 8), now_ms);
    if (status != ZCP_OK) return status;
    for (size_t i = 0; i < count; ++i) {
        zcp_patch *p = &next->patches[i];
        if (p->flags & ZCP_ANCHORED_TOMBSTONE) {
            if (zcrdt_hlc_cmp(p->delta.latest, next->crdt.clock) > 0)
                next->crdt.clock = p->delta.latest;
            continue;
        }
        const zcrdt_delta *delta = zcrdt_find(&next->crdt, p->delta.key);
        if (!delta || !delta_equal(delta, &p->delta)) return ZCP_ERR_CORRUPT;
    }
    return ZCP_OK;
}

zcp_status zcp_decode(zcp_overlay *o, const uint8_t *bytes, size_t length,
                      uint64_t now_ms)
{
    if (!zcp_overlay_valid(o) || !bytes) return ZCP_ERR_ARG;
    zcp_status status = check_header(o, bytes, length);
    if (status != ZCP_OK) return status;
    zcp_patch decoded[ZCP_MAX_PATCHES];
    zcp_overlay next = *o;
    next.patches = decoded;
    next.count = get_u64(bytes + 20, 4);
    zcrdt_hlc horizon = get_stamp(bytes + 88);
    status = decode_records(&next, bytes, next.count, horizon, now_ms);
    if (status != ZCP_OK) return status;
    if (zcp_overlay_digest(&next) != get_u64(bytes + 112, 8)) return ZCP_ERR_CORRUPT;
    memcpy(o->patches, decoded, next.count * sizeof *decoded);
    o->count = next.count;
    o->crdt = next.crdt;
    return ZCP_OK;
}

size_t zcp_overlay_encode(const zcp_overlay *o, uint8_t *out, size_t capacity)
{
    return zcp_encode(o, out, capacity);
}

zcp_status zcp_overlay_decode(zcp_overlay *o, const uint8_t *bytes,
                              size_t length, uint64_t now_ms)
{
    return zcp_decode(o, bytes, length, now_ms);
}
