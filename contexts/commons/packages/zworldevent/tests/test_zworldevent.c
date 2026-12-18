/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <assert.h>
#include <math.h>
#include <string.h>

#define main district_demo_main
#include "../app/main.c"
#undef main

static uint64_t digest_of(const zweb_scheduler *world)
{
    uint64_t digest;
    assert(zweb_digest(world, &digest) == ZCONTRACT_OK);
    return digest;
}

static zweb_event event_at(const zweb_scheduler *world, zcontract_handle handle)
{
    zweb_event event;
    assert(zweb_get(world, handle, &event) == ZCONTRACT_OK);
    assert(event.handle == handle);
    return event;
}

static void check_state(const zweb_scheduler *world, zcontract_handle handle,
                        zweb_state state, uint32_t phase)
{
    zweb_event event = event_at(world, handle);
    assert(event.state == state);
    assert(event.phase == phase);
}

static void check_queries(const zweb_scheduler *world,
                          const zcontract_handle events[DISTRICT_EVENTS])
{
    zweb_event nearby[DISTRICT_EVENTS];
    size_t count;
    const zcell_coord approach = {4, 0, 0};
    const zcell_coord storm_edge = {7, 7, 0};
    const zcell_coord outside = {6, 7, 0};

    assert(zweb_query(world, approach, 0, NULL, 0, &count) == ZCONTRACT_OK);
    assert(count == 2);
    assert(zweb_query(world, approach, 0, nearby, 1, &count) == ZCONTRACT_OK);
    assert(count == 2);
    assert(nearby[0].handle == events[BRIDGE_ONE]);
    assert(nearby[0].state == ZWEB_ACTIVE);
    assert(zweb_query(world, approach, 0, nearby, DISTRICT_EVENTS, &count) == ZCONTRACT_OK);
    assert(count == 2);
    assert(nearby[1].handle == events[BRIDGE_TWO]);
    assert(nearby[1].state == ZWEB_SCHEDULED);

    assert(zweb_query(world, storm_edge, 0, nearby, DISTRICT_EVENTS, &count) == ZCONTRACT_OK);
    assert(count == 1);
    assert(nearby[0].handle == events[STORM]);
    assert(nearby[0].state == ZWEB_ACTIVE);
    assert(zweb_query(world, outside, 0, NULL, 0, &count) == ZCONTRACT_OK);
    assert(count == 0);
    assert(zweb_query(world, outside, 1, NULL, 0, &count) == ZCONTRACT_OK);
    assert(count == 1);
}

static void check_finish(const zweb_scheduler *world,
                         const zcontract_handle events[DISTRICT_EVENTS])
{
    assert(world->now == 36 * HOUR);
    zweb_event shop = event_at(world, events[SHOP]);
    assert(shop.state == ZWEB_ACTIVE);
    assert(shop.phase == 1);
    assert(shop.window == 32 * HOUR);
    assert(shop.recurrence == 1);
    assert(shop.completions == 1);
    check_state(world, events[BRIDGE_ONE], ZWEB_COMPLETED, 2);
    check_state(world, events[BRIDGE_TWO], ZWEB_COMPLETED, 1);
    check_state(world, events[STORM], ZWEB_COMPLETED, 2);
    check_state(world, events[FESTIVAL], ZWEB_COMPLETED, 1);
    check_state(world, events[SALE], ZWEB_CANCELLED, 1);
    assert(event_at(world, events[SALE]).completions == 0);
}

static void check_transition(const zweb_scheduler *world, zcontract_handle handle,
                             zweb_time at, zweb_state state)
{
    zweb_transition log[ZWEB_LOG];
    size_t count;
    assert(zweb_read_log(world, log, ZWEB_LOG, &count) == ZCONTRACT_OK);
    assert(count <= ZWEB_LOG);
    for (size_t i = 0; i < count; ++i) {
        if (i)
            assert(log[i - 1].at <= log[i].at);
        if (log[i].handle == handle && log[i].at == at && log[i].state == state)
            return;
    }
    assert(false);
}

static void check_city_log(const zweb_scheduler *world,
                           const zcontract_handle events[DISTRICT_EVENTS])
{
    check_transition(world, events[SHOP], 8 * HOUR, ZWEB_ACTIVE);
    check_transition(world, events[SHOP], 18 * HOUR, ZWEB_COMPLETED);
    check_transition(world, events[SHOP], 32 * HOUR, ZWEB_ACTIVE);
    check_transition(world, events[BRIDGE_ONE], 13 * HOUR, ZWEB_COMPLETED);
    check_transition(world, events[BRIDGE_TWO], 13 * HOUR, ZWEB_ACTIVE);
    check_transition(world, events[STORM], 11 * HOUR, ZWEB_ACTIVE);
    check_transition(world, events[FESTIVAL], 18 * HOUR, ZWEB_ACTIVE);
    check_transition(world, events[SALE], 14 * HOUR, ZWEB_CANCELLED);
}

static void advance_minutes(zweb_scheduler *world, zweb_time target)
{
    while (world->now < target)
        assert(zweb_step(world, MINUTE) == ZCONTRACT_OK);
    assert(world->now == target);
}

static void check_roundtrip(const zweb_scheduler *stepped, const zweb_scheduler *jumped,
                            uint64_t digest)
{
    zweb_store step_store = {0}, jump_store = {0};
    zweb_scheduler restored = {0};
    assert(zweb_save(stepped, &step_store, NULL, NULL) == ZCONTRACT_OK);
    assert(zweb_save(jumped, &jump_store, NULL, NULL) == ZCONTRACT_OK);
    assert(memcmp(step_store.blob, jump_store.blob, sizeof step_store.blob) == 0);
    assert(zweb_load(&restored, &jump_store) == ZCONTRACT_OK);
    assert(digest_of(&restored) == digest);

    assert(zweb_step(&restored, HOUR) == ZCONTRACT_OK);
    uint64_t later = digest_of(&restored);
    assert(later != digest);
    jump_store.blob[0][0] ^= 1;
    assert(zweb_load(&restored, &jump_store) == ZCONTRACT_CORRUPT);
    assert(digest_of(&restored) == later);
}

static uint64_t check_district(void)
{
    zweb_scheduler stepped, jumped;
    zcontract_handle step_events[DISTRICT_EVENTS], jump_events[DISTRICT_EVENTS];
    assert(district_init(&stepped, step_events) == ZCONTRACT_OK);
    assert(district_init(&jumped, jump_events) == ZCONTRACT_OK);

    advance_minutes(&stepped, 12 * HOUR);
    check_queries(&stepped, step_events);
    advance_minutes(&stepped, 14 * HOUR);
    check_state(&stepped, step_events[SALE], ZWEB_ACTIVE, 1);
    assert(zweb_cancel(&stepped, step_events[SALE]) == ZCONTRACT_OK);
    advance_minutes(&stepped, 36 * HOUR);
    assert(district_replay(&jumped, jump_events) == ZCONTRACT_OK);

    check_finish(&stepped, step_events);
    check_finish(&jumped, jump_events);
    check_city_log(&jumped, jump_events);
    uint64_t digest = digest_of(&stepped);
    assert(digest_of(&jumped) == digest);
    check_roundtrip(&stepped, &jumped, digest);
    return digest;
}

static void check_rejections(void)
{
    zweb_scheduler world;
    zcontract_handle events[DISTRICT_EVENTS], replacement;
    zweb_event result;
    assert(district_init(&world, events) == ZCONTRACT_OK);
    uint64_t before = digest_of(&world);
    assert(zweb_set_prerequisite(&world, events[BRIDGE_ONE], events[BRIDGE_TWO]) != ZCONTRACT_OK);
    assert(digest_of(&world) == before);

    assert(district_replay(&world, events) == ZCONTRACT_OK);
    before = digest_of(&world);
    assert(zweb_fast_forward(&world, 35 * HOUR) != ZCONTRACT_OK);
    assert(digest_of(&world) == before);

    assert(zweb_remove(&world, events[SALE]) == ZCONTRACT_OK);
    zweb_spec spec = {
        .start = 37 * HOUR, .duration = HOUR, .phases = 1,
        .archetype = ZWEB_EMERGENT_INTERACTION, .scope = ZWEB_LOCAL
    };
    assert(zweb_schedule(&world, &spec, &replacement) == ZCONTRACT_OK);
    assert(replacement != events[SALE]);
    before = digest_of(&world);
    assert(zweb_get(&world, events[SALE], &result) == ZCONTRACT_STALE_HANDLE);
    assert(zweb_cancel(&world, events[SALE]) == ZCONTRACT_STALE_HANDLE);
    assert(digest_of(&world) == before);
}

static void check_exclusion_and_phases(void)
{
    zweb_scheduler world;
    zcontract_handle slow, first, urgent;
    zweb_spec spec = {
        .start = 2, .duration = 10, .priority = 1, .exclusive_group = 1,
        .phases = 3, .archetype = ZWEB_EMERGENCY, .scope = ZWEB_LOCAL
    };
    assert(zweb_init(&world, 0) == ZCONTRACT_OK);
    assert(zweb_schedule(&world, &spec, &slow) == ZCONTRACT_OK);
    spec.priority = 2;
    spec.duration = 6;
    assert(zweb_schedule(&world, &spec, &first) == ZCONTRACT_OK);
    spec.start = 4;
    spec.priority = 3;
    spec.duration = 8;
    spec.phases = 1;
    assert(zweb_schedule(&world, &spec, &urgent) == ZCONTRACT_OK);

    assert(zweb_advance_to(&world, 2) == ZCONTRACT_OK);
    check_state(&world, slow, ZWEB_SCHEDULED, 0);
    check_state(&world, first, ZWEB_ACTIVE, 1);
    assert(zweb_advance_to(&world, 4) == ZCONTRACT_OK);
    check_state(&world, first, ZWEB_ACTIVE, 2);
    check_state(&world, urgent, ZWEB_SCHEDULED, 0);
    assert(zweb_advance_to(&world, 6) == ZCONTRACT_OK);
    check_state(&world, first, ZWEB_ACTIVE, 3);
    assert(zweb_advance_to(&world, 8) == ZCONTRACT_OK);
    check_state(&world, first, ZWEB_COMPLETED, 3);
    check_state(&world, urgent, ZWEB_ACTIVE, 1);
    assert(zweb_advance_to(&world, 12) == ZCONTRACT_OK);
    check_state(&world, slow, ZWEB_EXPIRED, 0);
    check_state(&world, urgent, ZWEB_COMPLETED, 1);

    /* Cancelling an active exclusive-group winner must settle waiting peers immediately. */
    zcontract_handle winner, waiter;
    zweb_spec ex = {
        .start = 20, .duration = 10, .priority = 2, .exclusive_group = 2,
        .phases = 1, .archetype = ZWEB_EMERGENCY, .scope = ZWEB_LOCAL
    };
    assert(zweb_schedule(&world, &ex, &winner) == ZCONTRACT_OK);
    ex.priority = 1;
    assert(zweb_schedule(&world, &ex, &waiter) == ZCONTRACT_OK);
    assert(zweb_advance_to(&world, 22) == ZCONTRACT_OK);
    check_state(&world, winner, ZWEB_ACTIVE, 1);
    check_state(&world, waiter, ZWEB_SCHEDULED, 0);
    assert(zweb_cancel(&world, winner) == ZCONTRACT_OK);
    check_state(&world, winner, ZWEB_CANCELLED, 1);
    check_state(&world, waiter, ZWEB_ACTIVE, 1);
}

static void check_clock_limits(void)
{
    zweb_scheduler world;
    zcontract_handle handle = 0;
    zweb_spec spec = {
        .start = UINT64_MAX - 2, .duration = NAN, .period = 1,
        .phases = 1, .archetype = ZWEB_TRANSIT_ARRIVAL, .scope = ZWEB_GLOBAL
    };
    assert(zweb_init(&world, spec.start) == ZCONTRACT_OK);
    uint64_t before = digest_of(&world);
    assert(zweb_schedule(&world, &spec, &handle) == ZCONTRACT_INVALID_ARG);
    spec.duration = INFINITY;
    assert(zweb_schedule(&world, &spec, &handle) == ZCONTRACT_INVALID_ARG);
    assert(zweb_schedule(&world, NULL, &handle) == ZCONTRACT_INVALID_ARG);
    assert(zweb_step(NULL, 1) == ZCONTRACT_INVALID_ARG);
    assert(handle == 0 && digest_of(&world) == before);
    spec.duration = 1;
    assert(zweb_schedule(&world, &spec, &handle) == ZCONTRACT_OK);
    assert(zweb_fast_forward(&world, UINT64_MAX) == ZCONTRACT_OK);
    check_state(&world, handle, ZWEB_COMPLETED, 1);
    assert(event_at(&world, handle).recurrence == 1);
    assert(event_at(&world, handle).completions == 2);
    before = digest_of(&world);
    assert(zweb_step(&world, 1) == ZCONTRACT_OVERFLOW);
    assert(digest_of(&world) == before);
}

static void check_wrapped_log(void)
{
    zweb_scheduler world, restored = {0};
    zweb_store store = {0};
    zcontract_handle handle;
    zweb_spec spec = {.duration = 1, .period = 1, .phases = 1, .scope = ZWEB_LOCAL};
    assert(zweb_init(&world, 0) == ZCONTRACT_OK);
    assert(zweb_schedule(&world, &spec, &handle) == ZCONTRACT_OK);
    assert(zweb_fast_forward(&world, 70) == ZCONTRACT_OK);
    assert(event_at(&world, handle).completions == 70);
    zweb_transition recent[2];
    size_t count;
    assert(zweb_read_log(&world, recent, 2, &count) == ZCONTRACT_OK);
    assert(count == ZWEB_LOG);
    assert(recent[0].state == ZWEB_SCHEDULED && recent[0].at == 70);
    assert(recent[1].state == ZWEB_ACTIVE && recent[1].at == 70);
    assert(zweb_save(&world, &store, NULL, NULL) == ZCONTRACT_OK);
    assert(zweb_load(&restored, &store) == ZCONTRACT_OK);
    assert(digest_of(&world) == digest_of(&restored));
}

static void check_invalid_snapshot(void)
{
    zweb_scheduler world;
    zweb_store store = {0};
    zcontract_handle handle;
    zweb_spec spec = {.duration = 4, .phases = 1, .exclusive_group = 1};
    assert(zweb_init(&world, 0) == ZCONTRACT_OK);
    assert(zweb_schedule(&world, &spec, &handle) == ZCONTRACT_OK);
    spec.exclusive_group = 2;
    assert(zweb_schedule(&world, &spec, &handle) == ZCONTRACT_OK);
    assert(zweb_advance_to(&world, 1) == ZCONTRACT_OK);
    assert(zweb_save(&world, &store, NULL, NULL) == ZCONTRACT_OK);
    uint64_t before = digest_of(&world);

    /* Version 1 header, first event row, then the second event's group. */
    enum { SECOND_GROUP = 24 + 128 + 80, LENGTH_KEY = 2, DIGEST_KEY = 3 };
    assert(store.blob[0][SECOND_GROUP] == 2);
    store.blob[0][SECOND_GROUP] = 1;
    zpers_snapshot snapshot;
    assert(zpers_load(&store.manifest, &snapshot));
    size_t length = (size_t)zpers_get(&snapshot.record, LENGTH_KEY)->u64;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    assert(zcontract_digest_update(&digest, store.blob[0], length) == ZCONTRACT_OK);
    assert(zpers_put(&snapshot.record, (zpers_field){
        .key = DIGEST_KEY, .type = ZPERS_U64, .u64 = zcontract_digest_finish(&digest)
    }));
    store.manifest = (zpers_slot){0};
    assert(zpers_commit(&store.manifest, snapshot.schema_version, &snapshot.record, NULL, NULL));
    assert(zweb_load(&world, &store) == ZCONTRACT_CORRUPT);
    assert(zweb_save(&world, &store, NULL, NULL) == ZCONTRACT_CORRUPT);
    assert(digest_of(&world) == before);
}

struct fault_store {
    zweb_store backing;
    bool reject_manifest_marker;
    bool rejected;
};

static bool fault_write(void *context, unsigned bank, size_t offset,
                        const uint8_t *data, size_t length)
{
    struct fault_store *device = context;
    bool manifest = bank < 2;
    size_t capacity = manifest ? ZPERS_BANK : ZWEB_BLOB_MAX;
    assert(bank < 4);
    assert(offset <= capacity);
    assert(length <= capacity - offset);
    if (device->reject_manifest_marker && manifest && offset == 0 &&
        length == 1 && data[0] != 0) {
        device->rejected = true;
        return false;
    }
    uint8_t *dest = manifest ? device->backing.manifest.bank[bank] : device->backing.blob[bank - 2];
    memcpy(dest + offset, data, length);
    return true;
}

static void check_failed_save(void)
{
    struct fault_store device = {0};
    zweb_store staging = {0};
    zweb_scheduler world, restored;
    assert(zweb_init(&world, 0) == ZCONTRACT_OK);
    uint64_t initial = digest_of(&world);
    assert(zweb_save(&world, &staging, fault_write, &device) == ZCONTRACT_OK);

    assert(zweb_advance_to(&world, HOUR) == ZCONTRACT_OK);
    uint64_t advanced = digest_of(&world);
    device.reject_manifest_marker = true;
    assert(zweb_save(&world, &staging, fault_write, &device) != ZCONTRACT_OK);
    assert(device.rejected);
    assert(digest_of(&world) == advanced);
    assert(zweb_load(&restored, &device.backing) == ZCONTRACT_OK);
    assert(digest_of(&restored) == initial);

    staging = device.backing;
    device.reject_manifest_marker = false;
    assert(zweb_save(&world, &staging, fault_write, &device) == ZCONTRACT_OK);
    assert(zweb_load(&restored, &device.backing) == ZCONTRACT_OK);
    assert(digest_of(&restored) == advanced);
}

int main(void)
{
    uint64_t digest = check_district();
    check_rejections();
    check_exclusion_and_phases();
    check_clock_limits();
    check_wrapped_log();
    check_invalid_snapshot();
    check_failed_save();
    assert(digest == UINT64_C(0xcd91886eb7371110));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
