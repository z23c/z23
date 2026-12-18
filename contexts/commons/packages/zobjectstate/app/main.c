/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zobjectstate/zobjectstate.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define CAP 8u

static struct zobjectstate_object slots_a[CAP], slots_b[CAP];
static struct zobjectstate_store world, copy;
static uint8_t snapshot[4096], again[4096], delta[2048], legacy[256];
static uint64_t digest;

static void fold(uint64_t value)
{
    for (unsigned i = 0; i < 8; i++) {
        digest = (digest ^ (uint8_t)(value >> (8u * i))) * UINT64_C(1099511628211);
    }
}

static bool failed(zobjectstate_err err) { return err != ZCONTRACT_OK; }

static void put32(uint8_t *out, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) out[i] = (uint8_t)(value >> (8u * i));
}

static void put64(uint8_t *out, uint64_t value)
{
    put32(out, (uint32_t)value);
    put32(out + 4, (uint32_t)(value >> 32));
}

/* A schema 1 door: an angle and a locked flag, nothing else. */
static size_t legacy_door(uint8_t *out, uint64_t uid, zcontract_handle handle)
{
    zpers_record record = { 0 };
    zpers_field angle = { .key = ZOBJECTSTATE_DOOR_OPEN_ANGLE, .type = ZPERS_F64, .f64 = 0.5 };
    zpers_field locked = { .key = ZOBJECTSTATE_DOOR_LOCKED, .type = ZPERS_U64, .u64 = 1 };
    struct zcontract_digest checksum;
    (void)zpers_put(&record, angle);
    (void)zpers_put(&record, locked);
    put32(out, ZOBJECTSTATE_MAGIC_OBJECT);
    put32(out + 4, 1);
    put32(out + 8, 1);
    put32(out + 12, 0);
    put64(out + 16, 3);
    put64(out + 24, uid);
    put64(out + 32, handle);
    put64(out + 40, 3);
    put32(out + 48, ZOBJECTSTATE_DOOR);
    size_t payload = zpers_encode(&record, out + 56, ZPERS_PAYLOAD);
    put32(out + 52, (uint32_t)payload);
    size_t length = 56 + payload;
    zcontract_digest_init(&checksum);
    (void)zcontract_digest_update(&checksum, out, length);
    put64(out + length, zcontract_digest_finish(&checksum));
    return length + 8;
}

/* Four objects, a checkpoint, then a door and a lamp change. */
static bool build_world(zcontract_handle *door, zcontract_handle *lamp, size_t *lengths)
{
    zcontract_handle box = 0, sw = 0;
    if (failed(zobjectstate_init(&world, slots_a, CAP))) return false;
    if (failed(zobjectstate_register(&world, 1001, ZOBJECTSTATE_DOOR, door))) return false;
    if (failed(zobjectstate_register(&world, 1002, ZOBJECTSTATE_CONTAINER, &box))) return false;
    if (failed(zobjectstate_register(&world, 1003, ZOBJECTSTATE_SWITCH, &sw))) return false;
    if (failed(zobjectstate_register(&world, 1004, ZOBJECTSTATE_LIGHT, lamp))) return false;
    if (failed(zobjectstate_checkpoint(&world, NULL, NULL))) return false;
    if (failed(zobjectstate_set_f64(&world, *door, ZOBJECTSTATE_DOOR_OPEN_ANGLE, 1.25))) return false;
    if (failed(zobjectstate_set_u64(&world, *door, ZOBJECTSTATE_DOOR_LOCKED, 1))) return false;
    if (failed(zobjectstate_set_f64(&world, *lamp, ZOBJECTSTATE_LIGHT_INTENSITY, 0.8))) return false;
    printf("dirty objects: %zu of %zu\n", zobjectstate_dirty_count(&world), zobjectstate_count(&world));
    if (failed(zobjectstate_encode_snapshot(&world, snapshot, sizeof snapshot, &lengths[0]))) return false;
    if (failed(zobjectstate_encode_delta(&world, delta, sizeof delta, &lengths[1]))) return false;
    printf("snapshot %zu bytes, delta %zu bytes\n", lengths[0], lengths[1]);
    fold(lengths[0]);
    fold(lengths[1]);
    return true;
}

/* The snapshot loads into a zeroed store and re-encodes byte for byte. */
static bool reload_world(zcontract_handle door, zcontract_handle lamp, size_t snapshot_length)
{
    size_t again_length = 0;
    if (failed(zobjectstate_init(&copy, slots_b, CAP))) return false;
    if (failed(zobjectstate_decode_snapshot(&copy, snapshot, snapshot_length))) return false;
    if (failed(zobjectstate_encode_snapshot(&copy, again, sizeof again, &again_length))) return false;
    bool identical = again_length == snapshot_length && memcmp(snapshot, again, snapshot_length) == 0;
    bool same_handles = zobjectstate_find(&copy, 1001) == door && zobjectstate_find(&copy, 1004) == lamp;
    printf("restored handles: %s, bit-identical snapshot: %s\n", same_handles ? "yes" : "no",
           identical ? "yes" : "no");
    fold(identical);
    fold(same_handles);
    return true;
}

/* A schema 1 door record walks the registered steps up to schema 3. */
static bool upgrade_legacy_door(void)
{
    zcontract_handle upgraded = 0;
    zcontract_handle slot = zcontract_handle_pack(5, 1, ZOBJECTSTATE_DOOR);
    size_t legacy_length = legacy_door(legacy, 2001, slot);
    double angle = 0.0;
    uint8_t code[ZPERS_BYTES_MAX];
    size_t code_length = 0;
    if (failed(zobjectstate_decode_object(&copy, legacy, legacy_length, &upgraded))) return false;
    if (failed(zobjectstate_get_f64(&copy, upgraded, ZOBJECTSTATE_DOOR_OPEN_ANGLE, &angle))) return false;
    if (failed(zobjectstate_get_bytes(&copy, upgraded, ZOBJECTSTATE_DOOR_LOCK_CODE, code, sizeof code,
                                      &code_length))) {
        return false;
    }
    printf("schema 1 door upgraded: angle %.2f, lock code %.*s\n", angle, (int)code_length, code);
    fold(angle == 0.5);
    fold(code_length);
    for (size_t i = 0; i < code_length; i++) fold(code[i]);
    return true;
}

int main(void)
{
    zcontract_handle door = 0, lamp = 0;
    double angle = 0.0;
    size_t lengths[2] = { 0, 0 };
    if (!build_world(&door, &lamp, lengths)) return 1;
    if (!reload_world(door, lamp, lengths[0])) return 1;
    if (!upgrade_legacy_door()) return 1;
    if (failed(zobjectstate_remove(&world, door, NULL, NULL))) return 1;
    zobjectstate_err stale = zobjectstate_get_f64(&world, door, ZOBJECTSTATE_DOOR_OPEN_ANGLE, &angle);
    printf("stale handle rejected: %s\n", stale == ZCONTRACT_STALE_HANDLE ? "yes" : "no");
    fold(stale == ZCONTRACT_STALE_HANDLE);
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
