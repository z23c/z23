/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZOBJECTSTATE_HARDENING_CASES_H
#define ZOBJECTSTATE_HARDENING_CASES_H

static zpers_record hardening_light_record(void)
{
    zpers_record record = { 0 };
    zpers_field intensity = { .key = ZOBJECTSTATE_LIGHT_INTENSITY, .type = ZPERS_F64, .f64 = 0.5 };
    expect(zpers_put(&record, intensity), "build light record");
    return record;
}

static void trailing_record_bytes(void)
{
    struct zobjectstate_store store;
    struct zobjectstate_object slot[1];
    zpers_record record = hardening_light_record();
    zcontract_handle light = zcontract_handle_pack(0, 1, ZOBJECTSTATE_LIGHT);
    /* One field with an eight-byte value, plus one trailing byte. */
    uint8_t blob[ZOBJECTSTATE_HEADER_BYTES + ZOBJECTSTATE_ENTRY_BYTES + 15 + 1 + ZOBJECTSTATE_CHECKSUM_BYTES];
    size_t length = object_blob(work, ZOBJECTSTATE_SCHEMA_VERSION, 71, light, ZOBJECTSTATE_LIGHT, &record);
    expect(length + 1 == sizeof blob, "trailing-byte fixture length");
    memcpy(blob, work, sizeof blob - ZOBJECTSTATE_CHECKSUM_BYTES - 1);
    blob[sizeof blob - ZOBJECTSTATE_CHECKSUM_BYTES - 1] = 0xa5;
    reseal(blob, sizeof blob);
    ok(zobjectstate_init(&store, slot, 1), "init trailing-byte store");
    zcontract_handle result = 0;
    expect_err(zobjectstate_decode_object(&store, blob, sizeof blob, &result),
               ZCONTRACT_CORRUPT, "resealed object with trailing byte");
    expect(store.count == 0 && store.revision == 0 && result == 0 && memcmp(slot, zeros, sizeof slot) == 0,
           "trailing byte leaves the store and output untouched");
}

static void retired_slot_capacity(void)
{
    struct zobjectstate_store store;
    struct zobjectstate_object slots[2];
    zpers_record record = hardening_light_record();
    zcontract_handle max = zcontract_handle_pack(0, ZCONTRACT_GENERATION_MAX, ZOBJECTSTATE_LIGHT);
    zcontract_handle result = 0, live = 0;
    ok(zobjectstate_init(&store, slots, 2), "init retirement store");
    size_t length = object_blob(work, ZOBJECTSTATE_SCHEMA_VERSION, 71, max, ZOBJECTSTATE_LIGHT, &record);
    ok(zobjectstate_decode_object(&store, work, length, &result), "decode maximum generation");
    expect(result == max, "decoded handle reached maximum generation");
    ok(zobjectstate_remove(&store, result, NULL, NULL), "retire maximum generation slot");
    ok(zobjectstate_register(&store, 72, ZOBJECTSTATE_LIGHT, &live), "fill the last usable slot");
    expect(slots[0].retired && zcontract_handle_unpack(live).index == 1, "only one usable slot");

    size_t body = ZOBJECTSTATE_HEADER_BYTES + emit_entry(work + ZOBJECTSTATE_HEADER_BYTES, 72, live, 9,
                                                         ZOBJECTSTATE_LIGHT, &record);
    body += emit_entry(work + body, 73, max, 9, ZOBJECTSTATE_LIGHT, &record);
    length = seal(work, body, ZOBJECTSTATE_MAGIC_SNAPSHOT, ZOBJECTSTATE_SCHEMA_VERSION, 2, 9);
    struct zobjectstate_object before[2];
    memcpy(before, slots, sizeof before);
    uint64_t revision = store.revision;
    expect_err(zobjectstate_decode_snapshot(&store, work, length), ZCONTRACT_CAPACITY, "retired slot is unavailable");
    expect(store.count == 1 && store.revision == revision && memcmp(slots, before, sizeof before) == 0,
           "capacity failure leaves the live object and retired slot untouched");

    zpers_slot retired = slots[0].image;
    ok(zobjectstate_init(&store, slots, 1), "init retired recovery store");
    ok(zobjectstate_recover(&store, &retired, 1), "recover retired slot");
    expect_err(zobjectstate_register(&store, 74, ZOBJECTSTATE_LIGHT, &result),
               ZCONTRACT_CAPACITY, "recovery preserves retirement");
}

static void recover_released_generation(void)
{
    struct zobjectstate_store store;
    struct zobjectstate_object slot[1];
    zcontract_handle old = 0, fresh = 0;
    memset(&shadow[0], 0, sizeof shadow[0]);
    ok(zobjectstate_init(&store, slot, 1), "init generation store");
    ok(zobjectstate_register(&store, 71, ZOBJECTSTATE_LIGHT, &old), "register original light");
    ok(zobjectstate_checkpoint(&store, shadow_write, NULL), "checkpoint live light");
    ok(zobjectstate_remove(&store, old, shadow_write, NULL), "persist light removal");
    ok(zobjectstate_checkpoint(&store, shadow_write, NULL), "checkpoint after removal");
    ok(zobjectstate_init(&store, slot, 1), "restart after removal");
    ok(zobjectstate_recover(&store, shadow, 1), "recover vacant slot");
    ok(zobjectstate_register(&store, 72, ZOBJECTSTATE_LIGHT, &fresh), "register replacement light");
    expect(zcontract_handle_unpack(fresh).generation > zcontract_handle_unpack(old).generation,
           "replacement generation exceeds the removed handle generation");
    fold_u64(fresh);
    expect_err(zobjectstate_info(&store, old, &info), ZCONTRACT_STALE_HANDLE, "removed handle stays stale");
    ok(zobjectstate_checkpoint(&store, shadow_write, NULL), "checkpoint replacement light");
    ok(zobjectstate_init(&store, slot, 1), "restart after replacement");
    ok(zobjectstate_recover(&store, shadow, 1), "recover replacement light");
    expect(zobjectstate_find(&store, 72) == fresh, "replacement checkpoint supersedes tombstone banks");
}

static void recover_tombstone_schema(void)
{
    struct zobjectstate_store store;
    struct zobjectstate_object slot[1];
    zcontract_handle light = 0;
    ok(zobjectstate_init(&store, slot, 1), "init tombstone schema store");
    ok(zobjectstate_register(&store, 71, ZOBJECTSTATE_LIGHT, &light), "register light for schema test");
    ok(zobjectstate_remove(&store, light, NULL, NULL), "write tombstone for schema test");
    zpers_slot image = slot[0].image;
    zpers_snapshot snapshot;
    expect(zpers_load(&image, &snapshot), "load current tombstone");
    uint32_t future = ZOBJECTSTATE_SCHEMA_VERSION + 1;
    expect(zpers_commit(&image, future, &snapshot.record, NULL, NULL), "write future tombstone");
    ok(zobjectstate_init(&store, slot, 1), "init future recovery store");
    expect_err(zobjectstate_recover(&store, &image, 1), ZCONTRACT_UNSUPPORTED, "reject future tombstone");
    expect(store.count == 0 && store.revision == 0 && memcmp(slot, zeros, sizeof slot) == 0,
           "unsupported tombstone leaves the store untouched");

    zpers_record empty = { 0 };
    expect(zpers_commit(&image, future, &empty, NULL, NULL), "write empty future bank");
    ok(zobjectstate_recover(&store, &image, 1), "skip empty bank");
    ok(zobjectstate_register(&store, 72, ZOBJECTSTATE_LIGHT, &light), "register after empty bank");
    ok(zobjectstate_checkpoint(&store, NULL, NULL), "checkpoint after empty bank");
}

static void recover_duplicate_uids(void)
{
    struct zobjectstate_store store;
    struct zobjectstate_object slots[2];
    zpers_slot images[2];
    zcontract_handle first = 0, second = 0;
    ok(zobjectstate_init(&store, slots, 2), "init first image source");
    ok(zobjectstate_register(&store, 71, ZOBJECTSTATE_LIGHT, &first), "register uid in first slot");
    ok(zobjectstate_flush(&store, first, NULL, NULL), "write first image");
    images[0] = slots[0].image;
    ok(zobjectstate_init(&store, slots, 2), "init second image source");
    ok(zobjectstate_register(&store, 72, ZOBJECTSTATE_LIGHT, &first), "occupy first slot");
    ok(zobjectstate_register(&store, 71, ZOBJECTSTATE_LIGHT, &second), "register same uid in second slot");
    ok(zobjectstate_flush(&store, second, NULL, NULL), "write second image");
    images[1] = slots[1].image;

    ok(zobjectstate_init(&store, slots, 2), "init duplicate recovery store");
    expect_err(zobjectstate_recover(&store, images, 2), ZCONTRACT_CORRUPT, "duplicate recovery uid");
    expect(store.count == 0 && store.revision == 0 && memcmp(slots, zeros, sizeof slots) == 0,
           "duplicate recovery leaves all slots untouched");
}

static void hardening_scenarios(void)
{
    trailing_record_bytes();
    retired_slot_capacity();
    recover_released_generation();
    recover_tombstone_schema();
    recover_duplicate_uids();
}

#endif
