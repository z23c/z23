/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCP_HARDENING_H
#define ZCP_HARDENING_H

static void zcp_test_move_delete(void)
{
    zcp_test_prepare();
    zcp_scenario_fixture *f = &zcp_scenario;
    assert(!zcp_scenario_peer_edit(&f->current, 9));
    zcp_mutation edit = {.operation = ZCP_DELETE, .entity_id = 200};
    assert(zcp_edit(&f->current.overlay, &edit, 2001, NULL) == ZCP_OK);
    uint64_t digest = zcp_overlay_digest(&f->current.overlay);
    assert(zcp_flush(&f->current.overlay, &f->storage) == ZCP_OK);
    assert(zcp_evict(&f->current.overlay) == ZCP_OK);
    zcp_test_open_saved(&f->current, &f->storage, 7);
    assert(zcp_overlay_digest(&f->current.overlay) == digest);
    const zcp_patch *tombstone = &f->current.patches[0];
    const zcp_transform zero = {0};
    assert(tombstone->delta.deleted && tombstone->flags == 0 && !tombstone->subject_id);
    assert(!memcmp(&tombstone->transform, &zero, sizeof zero));
    assert(!memcmp(tombstone->asset_hash, (uint8_t[ZAG_HASH_LEN]){0}, ZAG_HASH_LEN));
    zcp_entity entity;
    bool present = true;
    assert(zcp_resolve(&f->current.overlay, 200, &entity, &present) == ZCP_OK && !present);
}

static void zcp_test_spawn_delete(void)
{
    zcp_test_prepare();
    zcp_scenario_fixture *f = &zcp_scenario;
    assert(!zcp_scenario_edits());
    zcp_mutation edit = {.operation = ZCP_DELETE, .entity_id = 500};
    assert(zcp_edit(&f->current.overlay, &edit, 104, NULL) == ZCP_OK);
    zcp_entity entity;
    bool present = true;
    assert(zcp_resolve(&f->current.overlay, 500, &entity, &present) == ZCP_OK && !present);
    assert(zcp_flush(&f->current.overlay, &f->storage) == ZCP_OK);
    zcp_test_open_saved(&f->a, &f->storage, 2);
    assert(zcp_resolve(&f->a.overlay, 500, &entity, &present) == ZCP_OK && !present);
    assert(zcp_compact(&f->a.overlay, f->a.overlay.crdt.clock, f->scratch_a, 16) == ZCP_OK);
    assert(f->a.overlay.count == 3);
    assert(zcp_resolve(&f->a.overlay, 500, &entity, &present) == ZCP_ERR_ENTITY && !present);
    assert(zcp_resolve(&f->a.overlay, 400, &entity, &present) == ZCP_OK && !present);
}

static void zcp_test_spawn_over_base_wire(void)
{
    zcp_test_prepare();
    zcp_scenario_fixture *f = &zcp_scenario;
    /* Build a well-formed spawn record using a base entity view without key 100. */
    zcp_base_cell missing = f->base;
    ++missing.entities;
    --missing.entity_count;
    assert(!zcp_scenario_runtime_open(&f->a, &missing, 2));
    zcp_mutation spawn = {.operation = ZCP_SPAWN, .entity_id = 100, .subject_id = 10,
                          .transform = zcp_identity_transform(), .asset_hash = {1}};
    assert(zcp_edit(&f->a.overlay, &spawn, 100, NULL) == ZCP_OK);
    size_t length = zcp_overlay_encode(&f->a.overlay, f->wire, sizeof f->wire);
    assert(length != 0);
    assert(zcp_overlay_decode(&f->current.overlay, f->wire, length, 100) == ZCP_ERR_CORRUPT);
    assert(f->current.overlay.count == 0);
}

static void zcp_test_compacted_spawn_merge(void)
{
    zcp_test_prepare();
    zcp_scenario_fixture *f = &zcp_scenario;
    assert(!zcp_scenario_runtime_open(&f->a, &f->base, 2));
    zcp_mutation edit = {.operation = ZCP_SPAWN, .entity_id = 500, .subject_id = 10,
                         .transform = zcp_identity_transform(), .asset_hash = {1}};
    assert(zcp_edit(&f->current.overlay, &edit, 100, NULL) == ZCP_OK);
    assert(zcp_merge(&f->a.overlay, &f->current.overlay, f->scratch_a, 16,
                     100, NULL) == ZCP_OK);
    edit.operation = ZCP_DELETE;
    assert(zcp_edit(&f->a.overlay, &edit, 200, NULL) == ZCP_OK);
    edit = (zcp_mutation){.operation = ZCP_PROPERTY, .entity_id = 200, .property = 9};
    assert(zcp_edit(&f->current.overlay, &edit, 300, NULL) == ZCP_OK);
    assert(zcp_compact(&f->current.overlay, f->current.overlay.crdt.clock,
                       f->scratch_a, 16) == ZCP_OK);
    assert(zcp_merge(&f->current.overlay, &f->a.overlay, f->scratch_a, 16,
                     300, &f->effects) == ZCP_OK);
    assert(f->current.overlay.count == 1 && f->effects.recook_count == 2 &&
           f->effects.light_count == 2);
    assert(zcp_merge(&f->a.overlay, &f->current.overlay, f->scratch_a, 16,
                     300, NULL) == ZCP_OK);
    assert(f->a.overlay.count == 1);
    assert(zcp_overlay_digest(&f->a.overlay) == zcp_overlay_digest(&f->current.overlay));
}

static void zcp_test_pruned_spawn_merge(void)
{
    zcp_test_prepare();
    zcp_scenario_fixture *f = &zcp_scenario;
    zcp_overlay *a = &f->current.overlay, *b = &f->a.overlay;
    zcp_overlay *baseline = &f->ab.overlay, *reverse = &f->ba.overlay;
    assert(!zcp_scenario_runtime_open(&f->a, &f->base, 2));
    assert(!zcp_scenario_runtime_open(&f->ab, &f->base, 3));
    assert(!zcp_scenario_runtime_open(&f->ba, &f->base, 4));
    zcp_mutation edit = {.operation = ZCP_MOVE, .entity_id = 200,
                         .transform = zcp_identity_transform()};
    edit.transform.position[0] = 42;
    assert(zcp_edit(a, &edit, 50, NULL) == ZCP_OK);
    edit = (zcp_mutation){.operation = ZCP_SPAWN, .entity_id = 500, .subject_id = 10,
                          .transform = zcp_identity_transform(), .asset_hash = {1}};
    assert(zcp_edit(a, &edit, 100, NULL) == ZCP_OK);
    assert(zcp_merge(b, a, f->scratch_a, 16, 100, NULL) == ZCP_OK);
    assert(zcp_merge(reverse, b, f->scratch_a, 16, 100, NULL) == ZCP_OK);
    edit.entity_id = 501;
    assert(zcp_edit(a, &edit, 150, NULL) == ZCP_OK);
    edit = (zcp_mutation){.operation = ZCP_DELETE, .entity_id = 500};
    assert(zcp_edit(a, &edit, 200, NULL) == ZCP_OK);
    zcrdt_hlc through = a->crdt.clock;
    assert(zcp_merge(baseline, a, f->scratch_a, 16, 200, NULL) == ZCP_OK);
    assert(zcp_merge(baseline, b, f->scratch_a, 16, 200, NULL) == ZCP_OK);
    zcp_entity entity, base_200, base_501;
    bool present, base_200_present, base_500_present, base_501_present;
    assert(zcp_resolve(baseline, 500, &entity, &base_500_present) == ZCP_OK && !base_500_present);
    assert(zcp_resolve(baseline, 200, &base_200, &base_200_present) == ZCP_OK && base_200_present);
    assert(zcp_resolve(baseline, 501, &base_501, &base_501_present) == ZCP_OK && base_501_present);
    assert(zcp_compact(baseline, through, f->scratch_a, 16) == ZCP_OK);
    assert(zcp_compact(a, through, f->scratch_a, 16) == ZCP_OK);
    assert(zcp_resolve(a, 500, &entity, &present) == ZCP_ERR_ENTITY && !present);

    assert(zcp_merge(reverse, a, f->scratch_a, 16, 200, NULL) == ZCP_OK);
    assert(zcp_merge(a, b, f->scratch_a, 16, 200, NULL) == ZCP_OK);
    zcp_overlay *merged[] = {a, reverse};
    for (size_t i = 0; i < sizeof merged / sizeof merged[0]; ++i) {
        assert(zcp_resolve(merged[i], 500, &entity, &present) == ZCP_ERR_ENTITY &&
               present == base_500_present);
        assert(zcp_resolve(merged[i], 200, &entity, &present) == ZCP_OK &&
               present == base_200_present &&
               memcmp(&entity, &base_200, sizeof entity) == 0);
        assert(entity.transform.position[0] == 42);
        assert(zcp_resolve(merged[i], 501, &entity, &present) == ZCP_OK &&
               present == base_501_present &&
               memcmp(&entity, &base_501, sizeof entity) == 0);
        /* Both merge orders, with one side compacted, digest-equal the baseline compacted at horizon 200. */
        assert(zcp_overlay_digest(merged[i]) == zcp_overlay_digest(baseline));
    }
}

static void zcp_test_legacy_anchor(void)
{
    zcp_test_prepare();
    zcp_scenario_fixture *f = &zcp_scenario;
    assert(!zcp_scenario_runtime_open(&f->a, &f->base, 2));
    zcp_mutation edit = {.operation = ZCP_DELETE, .entity_id = 100};
    assert(zcp_edit(&f->current.overlay, &edit, 100, NULL) == ZCP_OK);
    assert(zcp_compact(&f->current.overlay, f->current.overlay.crdt.clock,
                       f->scratch_a, 16) == ZCP_OK);
    assert(zcp_edit(&f->a.overlay, &edit, 200, NULL) == ZCP_OK);
    /* Reproduce the old wire state: an anchor from a newer generation. */
    f->current.patches[0].delta = f->a.patches[0].delta;
    f->current.overlay.crdt.clock = f->a.overlay.crdt.clock;
    assert(zcp_flush(&f->current.overlay, &f->storage) == ZCP_OK);
    zcp_test_open_saved(&f->b, &f->storage, 3);
    assert(zcrdt_hlc_cmp(f->b.overlay.crdt.clock, f->a.overlay.crdt.clock) == 0);
    assert(zcp_merge(&f->b.overlay, &f->a.overlay, f->scratch_a, 16, 200, NULL) == ZCP_OK);
    assert(zcp_merge(&f->a.overlay, &f->current.overlay, f->scratch_a, 16,
                     200, NULL) == ZCP_OK);
    assert(zcp_overlay_digest(&f->b.overlay) == zcp_overlay_digest(&f->a.overlay));
}

static void zcp_test_property_hash(void)
{
    zcp_test_prepare();
    zcp_scenario_fixture *f = &zcp_scenario;
    zcp_mutation edit = {.operation = ZCP_PROPERTY, .entity_id = 100, .property = 42};
    assert(zcp_edit(&f->current.overlay, &edit, 100, NULL) == ZCP_OK);
    zcp_entity entity;
    bool present;
    assert(zcp_resolve(&f->current.overlay, 100, &entity, &present) == ZCP_OK && present);
    assert(entity.property == 42 && !(f->current.patches[0].flags & ZCP_HAS_ASSET));
    assert(!memcmp(entity.asset_hash, f->entities[0].asset_hash, ZAG_HASH_LEN));
    edit.asset_hash[0] = 42;
    assert(zcp_edit(&f->current.overlay, &edit, 101, NULL) == ZCP_OK);
    edit.asset_hash[0] = 0;
    assert(zcp_edit(&f->current.overlay, &edit, 102, NULL) == ZCP_OK);
    assert(zcp_resolve(&f->current.overlay, 100, &entity, &present) == ZCP_OK && present);
    assert(entity.asset_hash[0] == 42);
}

static void zcp_test_newer_live_write(void)
{
    zcp_test_prepare();
    zcp_scenario_fixture *f = &zcp_scenario;
    assert(!zcp_scenario_runtime_open(&f->a, &f->base, 2));
    zcp_mutation edit = {.operation = ZCP_DELETE, .entity_id = 100};
    assert(zcp_edit(&f->current.overlay, &edit, 100, NULL) == ZCP_OK);
    assert(zcp_compact(&f->current.overlay, f->current.overlay.crdt.clock,
                       f->scratch_a, 16) == ZCP_OK);
    assert(f->current.patches[0].flags == ZCP_ANCHORED_TOMBSTONE);
    edit = (zcp_mutation){.operation = ZCP_STRUCTURE, .entity_id = 100, .structure = 42};
    assert(zcp_edit(&f->a.overlay, &edit, 200, NULL) == ZCP_OK);
    assert(zcp_merge(&f->a.overlay, &f->current.overlay, f->scratch_a, 16, 300, NULL) == ZCP_OK);
    assert(zcp_merge(&f->current.overlay, &f->a.overlay, f->scratch_a, 16, 300, NULL) == ZCP_OK);
    zcp_entity entity;
    bool present;
    assert(zcp_resolve(&f->current.overlay, 100, &entity, &present) == ZCP_OK && present);
    assert(entity.structure == 42);
    assert(zcp_overlay_digest(&f->current.overlay) == zcp_overlay_digest(&f->a.overlay));
}

static void zcp_test_effect_counts(void)
{
    const zcp_scenario_fixture *f = &zcp_scenario;
    assert(f->effects.recook_count == 3 && f->recook[0] == 10 &&
           f->recook[1] == 11 && f->recook[2] == 20);
    assert(f->effects.light_count == 2 && f->invalid[0].direct && !f->invalid[1].direct);
}

static void zcp_test_merge_effects(void)
{
    zcp_test_prepare();
    zcp_scenario_fixture *f = &zcp_scenario;
    assert(!zcp_scenario_runtime_open(&f->a, &f->base, 2));
    assert(!zcp_scenario_peer_edit(&f->a, 9));
    zcp_mutation edit = {.operation = ZCP_STRUCTURE, .entity_id = 100, .structure = 42};
    assert(zcp_edit(&f->a.overlay, &edit, 2001, NULL) == ZCP_OK);
    f->effects.light_capacity = 1;
    assert(zcp_merge(&f->current.overlay, &f->a.overlay, f->scratch_a, 16,
                     3000, &f->effects) == ZCP_ERR_FULL);
    assert(!f->current.overlay.count && !f->current.overlay.dirty && !f->current.records[0].dirty);
    assert(!f->effects.recook_count && !f->effects.light_count);
    f->effects.light_capacity = 2;
    assert(zcp_merge(&f->current.overlay, &f->a.overlay, f->scratch_a, 16,
                     3000, &f->effects) == ZCP_OK);
    zcp_test_effect_counts();
    assert(zcp_flush(&f->current.overlay, &f->storage) == ZCP_OK);
    uint64_t digest = zcp_overlay_digest(&f->current.overlay);
    assert(zcp_merge(&f->current.overlay, &f->a.overlay, f->scratch_a, 16,
                     3000, &f->effects) == ZCP_OK);
    assert(zcp_overlay_digest(&f->current.overlay) == digest);
    assert(!f->current.overlay.dirty && !f->current.records[0].dirty);
    assert(!f->effects.recook_count && !f->effects.light_count);
    edit.operation = ZCP_DELETE;
    assert(zcp_edit(&f->a.overlay, &edit, 2002, NULL) == ZCP_OK);
    assert(zcp_merge(&f->current.overlay, &f->a.overlay, f->scratch_a, 16,
                     3000, &f->effects) == ZCP_OK);
    assert(f->effects.recook_count == 2 && f->recook[0] == 10 && f->recook[1] == 11);
    assert(f->effects.light_count == 2);
}

static void zcp_test_corrupt_header(void)
{
    zcp_test_prepare();
    zcp_scenario_fixture *f = &zcp_scenario;
    assert(!zcp_scenario_edits());
    const size_t offsets[] = {16, 20, 24, 120};
    for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; ++i) {
        size_t length = zcp_overlay_encode(&f->current.overlay, f->wire, sizeof f->wire);
        assert(length > ZCP_WIRE_HEADER + ZAG_HASH_LEN);
        f->wire[offsets[i]] ^= 128;
        size_t payload = length - ZAG_HASH_LEN;
        assert(zag_sha3_256(f->wire, payload, f->wire + payload) == ZAG_OK);
        uint64_t before = zcp_overlay_digest(&f->current.overlay);
        assert(zcp_overlay_decode(&f->current.overlay, f->wire, length, 1000) == ZCP_ERR_CORRUPT);
        assert(zcp_overlay_digest(&f->current.overlay) == before);
    }
}

static void zcp_test_rejected_effects(void)
{
    zcp_test_prepare();
    zcp_scenario_fixture *f = &zcp_scenario;
    assert(zcell_transition(&f->current.cells, f->base.coord, ZCELL_EVICTING) == ZCELL_OK);
    zcp_mutation edit = {.operation = ZCP_STRUCTURE, .entity_id = 100, .structure = 42};
    f->recook[0] = 99;
    f->invalid[0].tile_id = 99;
    assert(zcp_edit(&f->current.overlay, &edit, 100, &f->effects) == ZCP_ERR_STATE);
    assert(f->effects.recook_count == 0 && f->effects.light_count == 0);
    assert(f->recook[0] == 99 && f->invalid[0].tile_id == 99);
}

static void zcp_test_eviction_failure(void)
{
    zcp_test_prepare();
    zcp_scenario_fixture *f = &zcp_scenario;
    assert(zcell_pin(&f->current.cells, f->base.coord) == ZCELL_OK);
    uint64_t digest = zcp_overlay_digest(&f->current.overlay);
    uint64_t resident = f->current.cells.resident_bytes;
    assert(zcp_evict(&f->current.overlay) == ZCP_ERR_STATE);
    assert(f->current.records[0].state == ZCELL_RESIDENT);
    assert(f->current.records[0].pin_count == 1 && f->current.cells.resident_bytes == resident);
    assert(zcp_overlay_digest(&f->current.overlay) == digest);
}

static void zcp_test_hardening(void)
{
    zcp_test_move_delete();
    zcp_test_spawn_delete();
    zcp_test_spawn_over_base_wire();
    zcp_test_compacted_spawn_merge();
    zcp_test_pruned_spawn_merge();
    zcp_test_legacy_anchor();
    zcp_test_property_hash();
    zcp_test_newer_live_write();
    zcp_test_merge_effects();
    zcp_test_corrupt_header();
    zcp_test_rejected_effects();
    zcp_test_eviction_failure();
}

#endif
