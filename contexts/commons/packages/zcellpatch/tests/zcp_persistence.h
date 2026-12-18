/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCP_PERSISTENCE_H
#define ZCP_PERSISTENCE_H

static void zcp_test_open_saved(zcp_scenario_runtime *runtime,
                                zcp_storage *storage, uint64_t peer)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    assert(!zcp_scenario_runtime_open(runtime, &f->base, peer));
    assert(zcp_reload(&runtime->overlay, runtime->patches, 16,
                      &runtime->cells, &f->base, storage, peer,
                      10000, 1000) == ZCP_OK);
}

static uint64_t zcp_test_compact(void)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    zcp_test_prepare();
    assert(!zcp_scenario_edits());
    zcrdt_hlc through = f->current.overlay.crdt.clock;
    assert(zcp_compact(&f->current.overlay, through, f->scratch_a, 16) == ZCP_OK);
    assert(!zcp_scenario_verify(&f->current.overlay));
    bool anchored = false;
    for (size_t i = 0; i < f->current.overlay.count; ++i) {
        const zcp_patch *patch = &f->current.overlay.patches[i];
        if (patch->delta.key == 400)
            anchored = patch->delta.deleted &&
                       (patch->flags & ZCP_ANCHORED_TOMBSTONE);
    }
    assert(anchored);
    uint64_t digest = zcp_overlay_digest(&f->current.overlay);
    zcp_scenario_runtime stale;
    assert(!zcp_scenario_runtime_open(&stale, &f->base, 2));
    assert(zcp_merge(&f->current.overlay, &stale.overlay,
                     f->scratch_a, 16, 1000, NULL) == ZCP_OK);
    assert(zcp_overlay_digest(&f->current.overlay) == digest);
    assert(f->current.overlay.dirty);
    assert(zcp_flush(&f->current.overlay, &f->storage) == ZCP_OK);
    return digest;
}

static void zcp_test_compact_reload(uint64_t digest)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    assert(zcp_evict(&f->current.overlay) == ZCP_OK);
    zcp_test_open_saved(&f->current, &f->storage, 3);
    assert(zcp_overlay_digest(&f->current.overlay) == digest);
    assert(!zcp_scenario_verify(&f->current.overlay));
}

static void zcp_test_migration(uint64_t digest)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    zpers_snapshot snapshot;
    assert(zpers_load(&f->storage.descriptor, &snapshot));
    assert(snapshot.schema_version == ZCP_SCHEMA_VERSION && snapshot.generation == 1);
    zpers_record record = {0};
    for (size_t i = 0; i < snapshot.record.count; ++i) {
        if (snapshot.record.fields[i].key == 4) continue;
        assert(zpers_put(&record, snapshot.record.fields[i]));
    }
    static zcp_storage legacy;
    memset(&legacy, 0, sizeof legacy);
    memcpy(legacy.payload[0], f->storage.payload[0], ZCP_WIRE_BYTES);
    assert(zpers_commit(&legacy.descriptor, 1, &record, NULL, NULL));
    zcp_scenario_runtime restored;
    zcp_test_open_saved(&restored, &legacy, 4);
    assert(zcp_overlay_digest(&restored.overlay) == digest);
}

static uint64_t zcp_test_second_generation(uint64_t first)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    zcp_mutation edit = {.operation = ZCP_PROPERTY, .entity_id = 300,
                         .property = 0x1234};
    edit.asset_hash[0] = 7;
    assert(zcp_edit(&f->current.overlay, &edit, 200, NULL) == ZCP_OK);
    uint64_t second = zcp_overlay_digest(&f->current.overlay);
    assert(second != first);
    assert(zcp_flush(&f->current.overlay, &f->storage) == ZCP_OK);
    zpers_snapshot snapshot;
    assert(zpers_load(&f->storage.descriptor, &snapshot));
    assert(snapshot.generation == 2);
    return second;
}

static void zcp_test_bank_fallback(uint64_t first)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    static zcp_storage two_bank;
    memcpy(&two_bank, &f->storage, sizeof two_bank);
    f->storage.descriptor.bank[1][0] = 0;
    zcp_scenario_runtime restored;
    zcp_test_open_saved(&restored, &f->storage, 5);
    assert(zcp_overlay_digest(&restored.overlay) == first);
    memcpy(&f->storage, &two_bank, sizeof two_bank);
    f->storage.payload[1][120] ^= 1;
    zcp_test_open_saved(&restored, &f->storage, 6);
    assert(zcp_overlay_digest(&restored.overlay) == first);
    zcp_mutation edit = {.operation = ZCP_PROPERTY, .entity_id = 300, .property = 7};
    assert(zcp_edit(&restored.overlay, &edit, 300, NULL) == ZCP_OK);
    uint64_t repaired = zcp_overlay_digest(&restored.overlay);
    assert(zcp_flush(&restored.overlay, &f->storage) == ZCP_OK);
    assert(!memcmp(f->storage.payload[0], two_bank.payload[0], ZCP_WIRE_BYTES));
    assert(!memcmp(f->storage.descriptor.bank[0], two_bank.descriptor.bank[0], ZPERS_BANK));
    zpers_snapshot snapshot;
    assert(zpers_load(&f->storage.descriptor, &snapshot) && snapshot.generation == 3);
    zcp_test_open_saved(&restored, &f->storage, 6);
    assert(zcp_overlay_digest(&restored.overlay) == repaired);
    f->storage.descriptor.bank[1][0] = 0;
    zcp_test_open_saved(&restored, &f->storage, 6);
    assert(zcp_overlay_digest(&restored.overlay) == first);
    f->storage = two_bank;
}

static void zcp_test_reload_failures(void)
{
    zcp_scenario_fixture *f = &zcp_scenario;
    zcp_scenario_runtime restored;
    assert(!zcp_scenario_runtime_open(&restored, &f->base, 7));
    uint64_t before = zcp_overlay_digest(&restored.overlay);
    const uint8_t new_bytes[] = "new base revision";
    zcp_base_cell bad = f->base;
    bad.bytes = new_bytes;
    bad.byte_count = sizeof new_bytes;
    assert(zag_sha3_256(bad.bytes, bad.byte_count, bad.base_hash) == ZAG_OK);
    assert(zcp_reload(&restored.overlay, restored.patches, 16,
                      &restored.cells, &bad, &f->storage, 7,
                      10000, 1000) == ZCP_ERR_STALE_BASE);
    assert(zcp_overlay_digest(&restored.overlay) == before);
    static zcp_storage damaged;
    damaged = f->storage;
    damaged.payload[0][120] ^= 1;
    damaged.payload[1][120] ^= 1;
    assert(zcp_reload(&restored.overlay, restored.patches, 16,
                      &restored.cells, &f->base, &damaged, 7,
                      10000, 1000) == ZCP_ERR_CORRUPT);
    assert(zcp_overlay_digest(&restored.overlay) == before);
}

static void zcp_test_persistence(void)
{
    uint64_t first = zcp_test_compact();
    zcp_test_compact_reload(first);
    zcp_test_migration(first);
    uint64_t second = zcp_test_second_generation(first);
    assert(second != first);
    zcp_test_bank_fallback(first);
    zcp_test_reload_failures();
}

#endif
