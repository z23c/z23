/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znetsess/znetsess.h"
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#undef NDEBUG
#include <assert.h>

static struct znetsess_entity entity(uint64_t id, float x)
{
    return (struct znetsess_entity){.id = id, .region_id = 9, .position.x = x, .velocity.x = 1};
}
static int same_entity(struct znetsess_entity a, struct znetsess_entity b)
{
    return a.id == b.id && a.region_id == b.region_id && a.flags == b.flags &&
           a.position.x == b.position.x && a.position.y == b.position.y && a.position.z == b.position.z &&
           a.velocity.x == b.velocity.x && a.velocity.y == b.velocity.y && a.velocity.z == b.velocity.z;
}
static void test_authority(void)
{
    struct znetsess_lease leases[2], readback;
    struct znetsess_authority authority;
    struct znetsess_lease_token first, second, third;
    struct znetsess_entity state = entity(4, 12);
    assert(!znetsess_authority_init(0, leases, 2));
    assert(!znetsess_authority_init(&authority, 0, 2));
    assert(!znetsess_authority_init(&authority, leases, 0));
    assert(!znetsess_authority_init(&authority, leases, ZNETSESS_MAX_ENTITIES + 1));
    assert(!znetsess_authority_init((struct znetsess_authority *)leases, leases, 2));
    assert(znetsess_authority_init(&authority, leases, 2));
    assert(znetsess_lease_acquire(&authority, 4, 9, 10, 1, 5, &first));
    assert(first.generation == 1);
    assert(!znetsess_lease_acquire(&authority, 4, 9, 11, 2, 5, &second));
    assert(znetsess_lease_handoff(&authority, &first, 11, 2, 5, &second));
    assert(second.generation == 2 && second.owner_id == 11);
    assert(!znetsess_lease_write(&authority, &first, 3, &state));
    assert(znetsess_lease_write(&authority, &second, 3, &state));
    assert(znetsess_lease_read(&authority, 4, 9, &readback));
    assert(readback.state.position.x == 12);
    state.region_id = 8;
    assert(!znetsess_lease_write(&authority, &second, 4, &state));
    state.region_id = 9;
    state.position.x = NAN;
    assert(!znetsess_lease_write(&authority, &second, 4, &state));
    assert(!znetsess_lease_revoke(&authority, &first, 4));
    assert(znetsess_lease_revoke(&authority, &second, 4));
    assert(znetsess_lease_acquire(&authority, 4, 9, 12, 4, 2, &third));
    assert(third.generation == 4);
    assert(!znetsess_lease_write(&authority, &second, 5, &state));
    state.position.x = 15;
    assert(znetsess_lease_write(&authority, &third, 5, &state));
    assert(!znetsess_lease_write(&authority, &third, 6, &state));
    assert(!znetsess_lease_write(&authority, &third, 3, &state));
    assert(znetsess_lease_acquire(&authority, 5, 9, 12, 6, 2, &second));
    assert(!znetsess_lease_acquire(&authority, 6, 9, 12, 6, 2, &second));
    assert(!znetsess_lease_acquire(&authority, 7, 9, 12, UINT64_MAX, 1, &second));
    assert(!znetsess_lease_handoff(&authority, &third, 4, 6, 1, &second));
}
static void fill_snapshot(struct znetsess_snapshot_ring *ring, struct znetsess_entity *states,
                          uint64_t tick)
{
    states[0] = entity(7, (float)(tick - 10));
    assert(znetsess_snapshot_push(ring, tick, 100 - tick, states, 1));
}
static void test_snapshots(void)
{
    struct znetsess_snapshot frames[4];
    struct znetsess_entity storage[4], states[2], out;
    struct znetsess_snapshot_ring ring;
    uint64_t render = 99;
    float previous = -1;
    assert(!znetsess_snapshot_init(&ring, frames, 4, storage, 0));
    assert(!znetsess_snapshot_init(&ring, frames, 0, storage, 1));
    assert(znetsess_snapshot_init(&ring, frames, 4, storage, 1));
    fill_snapshot(&ring, states, 20); fill_snapshot(&ring, states, 10);
    fill_snapshot(&ring, states, 40); fill_snapshot(&ring, states, 30);
    assert(!znetsess_snapshot_push(&ring, 30, 1, states, 1));
    assert(!znetsess_render_tick(4, 5, &render) && render == 99);
    assert(znetsess_render_tick(40, 5, &render) && render == 35);
    for (uint64_t tick = 11; tick < 40; ++tick) {
        assert(znetsess_snapshot_interpolate(&ring, tick, 7, ZNETSESS_INTERPOLATE_LINEAR, &out));
        assert(fabsf(out.position.x - (float)(tick - 10)) < 0.0001f);
        assert(out.position.x >= previous);
        previous = out.position.x;
        assert(znetsess_snapshot_interpolate(&ring, tick, 7, ZNETSESS_INTERPOLATE_HERMITE, &out));
        assert(fabsf(out.position.x - (float)(tick - 10)) < 0.0001f);
    }
    assert(znetsess_snapshot_at(&ring, 30, 7, &out) && out.position.x == 20);
    assert(!znetsess_snapshot_interpolate(&ring, 9, 7, 0, &out));
    assert(!znetsess_snapshot_interpolate(&ring, 41, 7, 0, &out));
    assert(!znetsess_snapshot_interpolate(&ring, 20, 8, 0, &out));
    assert(!znetsess_snapshot_interpolate(&ring, 20, 7, 99, &out));
    assert(!znetsess_snapshot_push(&ring, 9, 1, states, 1));
    states[0].position.x = NAN;
    assert(!znetsess_snapshot_push(&ring, 50, 1, states, 1));
    states[0] = entity(7, FLT_MAX); states[0].velocity.x = -FLT_MAX;
    assert(znetsess_snapshot_push(&ring, 50, 1, states, 1));
    assert(!znetsess_snapshot_interpolate(&ring, 45, 7, ZNETSESS_INTERPOLATE_HERMITE, &out));
    assert(!znetsess_snapshot_at(&ring, 10, 7, &out));
    states[0] = entity(7, 50); states[1] = states[0];
    assert(!znetsess_snapshot_push(&ring, 60, 1, states, 2));
    assert(!znetsess_snapshot_push(&ring, 60, 1, 0, 1));
}
static void test_snapshot_alias(void)
{
    struct znetsess_snapshot frames[2];
    struct znetsess_entity storage[2], state = entity(1, 1), out;
    struct znetsess_snapshot_ring ring;
    assert(znetsess_snapshot_init(&ring, frames, 2, storage, 1));
    assert(znetsess_snapshot_push(&ring, 1, 1, &state, 1));
    state.position.x = 2;
    assert(znetsess_snapshot_push(&ring, 2, 2, &state, 1));
    assert(znetsess_snapshot_push(&ring, 3, 3, &storage[0], 1));
    assert(znetsess_snapshot_at(&ring, 3, 1, &out) && out.position.x == 1);
}
static void prediction_setup(struct znetsess_prediction *prediction,
                             struct znetsess_input_frame *frames, uint32_t bound)
{
    struct znetsess_entity initial = entity(3, 0);
    assert(znetsess_prediction_init(prediction, frames, 8, 0, bound));
    assert(znetsess_prediction_reset(prediction, 0, &initial));
}
static void test_prediction_match(void)
{
    struct znetsess_input_frame frames[8];
    struct znetsess_prediction prediction;
    struct znetsess_entity server = entity(3, 0), history[5], latest;
    struct znetsess_input input = {.move_x = 2, .flags = 6};
    struct znetsess_reconcile_report report;
    prediction_setup(&prediction, frames, 4);
    history[0] = server;
    for (uint64_t tick = 1; tick <= 4; ++tick) {
        assert(znetsess_prediction_push(&prediction, tick, tick, &input));
        assert(znetsess_step(&server, &input, &server));
        history[tick] = server;
        assert(same_entity(prediction.predicted, server));
    }
    latest = prediction.predicted;
    assert(znetsess_prediction_reconcile(&prediction, 2, 2, &history[2], &report));
    assert(!report.corrected && !report.rollback_ticks && !report.replayed_inputs);
    assert(prediction.count == 2 && prediction.rollback_count == 0);
    assert(same_entity(prediction.predicted, latest));
    assert(znetsess_prediction_reconcile(&prediction, 4, 4, &history[4], &report));
    assert(prediction.count == 0 && same_entity(prediction.predicted, latest));
}
static void test_rollback(void)
{
    struct znetsess_input_frame frames[8], saved[8];
    struct znetsess_prediction prediction;
    struct znetsess_input input = {.move_x = 1};
    struct znetsess_entity auth = entity(3, 100), expected;
    struct znetsess_reconcile_report report;
    prediction_setup(&prediction, frames, 2);
    for (uint64_t tick = 1; tick <= 4; ++tick)
        assert(znetsess_prediction_push(&prediction, tick, tick, &input));
    memcpy(saved, frames, sizeof frames);
    assert(!znetsess_prediction_reconcile(&prediction, 1, 1, &auth, &report));
    assert(!memcmp(saved, frames, sizeof frames) && prediction.rollback_count == 0);
    prediction.max_rollback_ticks = 3;
    expected = auth;
    for (uint64_t tick = 2; tick <= 4; ++tick)
        assert(znetsess_step(&expected, &input, &expected));
    assert(znetsess_prediction_reconcile(&prediction, 1, 1, &auth, &report));
    assert(report.corrected && report.rollback_ticks == 3);
    assert(report.replayed_inputs == 3 && prediction.count == 3);
    assert(prediction.last_rollback_ticks == 3 && prediction.rollback_count == 1);
    assert(same_entity(prediction.predicted, expected));
    for (size_t i = 0; i < 3; ++i) {
        assert(znetsess_step(&auth, &input, &auth));
        assert(same_entity(frames[i + 1].predicted, auth));
    }
    assert(!znetsess_prediction_reconcile(&prediction, 99, 99, &auth, &report));
}
static void test_prediction_guards(void)
{
    struct znetsess_input_frame frames[2];
    struct znetsess_prediction prediction;
    struct znetsess_entity initial = entity(1, FLT_MAX), out = entity(2, 4);
    struct znetsess_input input = {.move_x = INT32_MAX};
    assert(!znetsess_prediction_init(&prediction, frames, 0, 0, 1));
    assert(!znetsess_prediction_init(&prediction, 0, 2, 0, 1));
    assert(!znetsess_prediction_init(&prediction, frames, 2, NAN, 1));
    assert(!znetsess_prediction_init(&prediction, frames, 2, 0, 129));
    assert(znetsess_prediction_init(&prediction, frames, 2, 0, 1));
    assert(!znetsess_prediction_push(&prediction, 1, 1, &input));
    assert(znetsess_prediction_reset(&prediction, 0, &initial));
    assert(!znetsess_prediction_push(&prediction, 2, 1, &input));
    assert(!znetsess_prediction_push(&prediction, 1, 2, &input));
    initial.velocity.x = FLT_MAX;
    assert(!znetsess_step(&initial, &input, &out) && out.id == 2);
    initial.position.x = NAN;
    assert(!znetsess_step(&initial, &input, &out));
    assert(!znetsess_prediction_reset(&prediction, UINT64_MAX, &initial));
    initial = entity(1, 0); input.move_x = 0;
    assert(znetsess_prediction_reset(&prediction, 0, &initial));
    assert(znetsess_prediction_push(&prediction, 1, 1, &input));
    assert(znetsess_prediction_push(&prediction, 2, 2, &input));
    assert(!znetsess_prediction_push(&prediction, 3, 3, &input));
    assert(!znetsess_prediction_reconcile(&prediction, 1, 2, &initial, 0));
}
static void decode_packet(const uint8_t *packet, size_t size,
                          const struct znetsess_entity *first, const struct znetsess_entity *second)
{
    struct znetsess_entity out;
    uint64_t tick;
    size_t count, offset;
    assert(znetsess_packet_begin(packet, size, &tick, &count, &offset));
    assert(tick == 88 && count == 2);
    assert(znetsess_packet_next(packet, size, &offset, first, &out));
    assert(out.id == first->id);
    assert(znetsess_packet_next(packet, size, &offset, second, &out));
    assert(out.id == second->id && offset == size);
}
static void test_interest(void)
{
    struct znetsess_interest_item items[4];
    struct znetsess_entity baselines[4], decoded;
    struct znetsess_vec3 observer = {0};
    uint8_t packet[96], saved[48];
    size_t written = 9, selected = 9, consumed = 9;
    for (size_t i = 0; i < 4; ++i) {
        baselines[i] = entity(i + 1, 0); baselines[i].flags = i + 1;
        items[i].current = entity(i + 1, (float)(i + 1));
        items[i].current.flags = i + 1; items[i].baseline = &baselines[i];
    }
    items[1].baseline = 0; items[2].baseline = 0;
    memset(packet, 0xa5, sizeof packet);
    assert(znetsess_interest_write(88, observer, 5, items, 4, packet, 60, 60, &written, &selected));
    assert(written == 60 && selected == 2 && packet[60] == 0xa5);
    decode_packet(packet, written, &baselines[0], &baselines[3]);
    assert(znetsess_interest_write(88, observer, 5, items, 4, packet, 36, 36, &written, &selected));
    assert(written == 36 && selected == 1);
    assert(!znetsess_packet_begin(packet, written - 1, &(uint64_t){0}, &(size_t){0}, &(size_t){0}));
    items[1].current = baselines[1]; items[1].baseline = &baselines[1];
    items[2].current.position.x = 100;
    assert(znetsess_interest_write(88, observer, 5, items, 4, packet, 60, 60, &written, &selected));
    assert(selected == 2 && written == 60);
    assert(znetsess_interest_write(88, observer, 5, items, 4, packet, 96, 11, &written, &selected));
    assert(!written && !selected);
    assert(!znetsess_interest_write(88, observer, 5, items, 4, packet, 59, 60, &written, &selected));
    observer.x = NAN;
    assert(!znetsess_interest_write(88, observer, 5, items, 4, packet, 96, 60, &written, &selected));
    observer.x = 0;
    assert(!znetsess_interest_write(88, observer, NAN, items, 4, packet, 96, 60, &written, &selected));
    assert(znetsess_delta_encode(&items[0].current, &baselines[0], packet, 96, &written));
    memcpy(saved, packet, written);
    assert(!znetsess_delta_decode(packet, written - 1, &baselines[0], &decoded, &consumed) && consumed == 9);
    assert(znetsess_delta_decode(packet, written, &baselines[0], &decoded, &consumed));
    assert(consumed == written && same_entity(decoded, items[0].current));
    packet[20] = 0xff; packet[21] = 0xff; packet[22] = 0xff; packet[23] = 0x7f;
    assert(!znetsess_delta_decode(packet, written, &baselines[0], &decoded, &consumed));
    memcpy(packet, saved, written);
}
static void test_interest_alias(void)
{
    union { struct znetsess_interest_item items[2]; uint8_t bytes[128]; } storage;
    struct znetsess_vec3 observer = {0};
    size_t written, selected;
    storage.items[0].current = entity(1, 1); storage.items[0].baseline = 0;
    storage.items[1].current = entity(2, 2); storage.items[1].baseline = 0;
    assert(znetsess_interest_write(1, observer, 4, storage.items, 2,
                                   storage.bytes, 60, 60, &written, &selected));
    assert(written == 60 && selected == 1);
    assert(znetsess_packet_begin(storage.bytes, written, &(uint64_t){0}, &(size_t){0}, &(size_t){0}));
}

static void test_interest_baseline_alias(void)
{
    union { struct znetsess_entity baseline; uint8_t packet[84]; } storage;
    const struct znetsess_entity baseline = entity(2, 0);
    const struct znetsess_interest_item items[] = {
        {.current = entity(1, 1)},
        {.current = entity(2, 2), .baseline = &storage.baseline},
    };
    struct znetsess_entity out;
    size_t written, selected, offset = ZNETSESS_PACKET_HEADER_BYTES;
    storage.baseline = baseline;
    assert(znetsess_interest_write(1, (struct znetsess_vec3){0}, 2, items, 2,
                                   storage.packet, sizeof storage.packet,
                                   sizeof storage.packet, &written, &selected));
    assert(written == sizeof storage.packet && selected == 2);
    assert(znetsess_packet_next(storage.packet, written, &offset, NULL, &out));
    assert(same_entity(out, items[0].current));
    assert(znetsess_packet_next(storage.packet, written, &offset, &baseline, &out));
    assert(same_entity(out, items[1].current));
    assert(offset == written);
}

static void test_snapshot_capacity(const struct znetsess_entity *states)
{
    static struct znetsess_entity storage[ZNETSESS_MAX_ENTITIES];
    struct znetsess_snapshot frame;
    struct znetsess_snapshot_ring ring;
    struct znetsess_entity out;
    assert(znetsess_snapshot_init(&ring, &frame, 1, storage, ZNETSESS_MAX_ENTITIES));
    assert(znetsess_snapshot_push(&ring, 1, 1, states, 256));
    assert(frame.count == 256);
    assert(!znetsess_snapshot_push(&ring, 2, 2, states, 257));
    assert(ring.newest_tick == 1);
    assert(znetsess_snapshot_at(&ring, 1, 256, &out));
    assert(same_entity(out, states[255]));
}

static void test_interest_capacity(void)
{
    static union {
        struct znetsess_interest_item items[ZNETSESS_MAX_ENTITIES + 1];
        uint8_t packet[ZNETSESS_MAX_PACKET_BYTES];
    } storage;
    static uint8_t packet[ZNETSESS_MAX_PACKET_BYTES];
    static struct znetsess_entity decoded[ZNETSESS_MAX_ENTITIES + 1];
    struct znetsess_vec3 observer = {0};
    uint8_t small[ZNETSESS_PACKET_HEADER_BYTES + ZNETSESS_DELTA_MAX_BYTES] = {0};
    size_t written = 9, selected = 9, count, offset;
    uint64_t tick;

    for (size_t i = 0; i < ZNETSESS_MAX_ENTITIES; ++i)
        storage.items[i].current = entity(256 - i, (float)(256 - i));
    storage.items[256].current = entity(257, 257);
    assert(!znetsess_interest_write(1, observer, 257, storage.items, 257,
                                    small, sizeof small, sizeof small, &written, &selected));
    assert(written == 9 && selected == 9 && small[0] == 0);
    assert(znetsess_interest_write(1, observer, 0, storage.items, 256,
                                   small, sizeof small, sizeof small, &written, &selected));
    assert(selected == 0);
    assert(znetsess_interest_write(1, observer, 257, storage.items, 256,
                                   small, sizeof small, sizeof small, &written, &selected));
    assert(selected == 1);
    offset = ZNETSESS_PACKET_HEADER_BYTES;
    assert(znetsess_packet_next(small, written, &offset, NULL, &decoded[0]));
    assert(decoded[0].id == 1);

    assert(znetsess_interest_write(1, observer, 256, storage.items, 256,
                                   packet, sizeof packet, sizeof packet, &written, &selected));
    assert(selected == 256 && written == sizeof packet);
    assert(znetsess_interest_write(1, observer, 256, storage.items, 256,
                                   storage.packet, sizeof storage.packet,
                                   sizeof storage.packet, &written, &selected));
    assert(selected == 256 && written == sizeof storage.packet);
    assert(!memcmp(packet, storage.packet, written));
    assert(znetsess_packet_begin(storage.packet, written, &tick, &count, &offset));
    assert(tick == 1 && count == 256);
    for (size_t i = 0; i < count; ++i) {
        assert(znetsess_packet_next(storage.packet, written, &offset, NULL, &decoded[i]));
        assert(same_entity(decoded[i], entity(i + 1, (float)(i + 1))));
    }
    assert(offset == written);
    storage.packet[10] = 1; /* Change the little-endian count from 256 to 257. */
    assert(!znetsess_packet_begin(storage.packet, written, &tick, &count, &offset));
    assert(tick == 1 && count == 256 && offset == written);
    decoded[256] = entity(257, 257);
    test_snapshot_capacity(decoded);
}

struct fixture {
    struct znetsess_lease leases[4];
    struct znetsess_snapshot snapshots[4];
    struct znetsess_entity entities[8];
    struct znetsess_input_frame inputs[8];
    struct znetsess_session session;
};
static void fixture_init(struct fixture *fixture)
{
    const struct znetsess_config config = {
        .local_owner_id = 1, .interp_delay = 1, .epsilon = 0, .max_rollback_ticks = 4
    };
    const struct znetsess_storage storage = {
        fixture->leases, 4, fixture->snapshots, 4, fixture->entities, 2, fixture->inputs, 8
    };
    struct znetsess_entity initial = entity(1, 0);
    struct znetsess_input input = {.move_x = 1};
    memset(fixture, 0, sizeof *fixture);
    assert(znetsess_session_init(&fixture->session, &config, &storage));
    assert(znetsess_session_begin(&fixture->session, 50, 0, &initial));
    assert(znetsess_session_step(&fixture->session, 1, 1, &input));
}
static void test_session_digest(void)
{
    struct fixture a, b;
    struct znetsess_lease_token token;
    struct znetsess_entity states[2];
    struct znetsess_session copy;
    uint64_t da, db;
    fixture_init(&a); fixture_init(&b);
    assert(znetsess_lease_acquire(&a.session.authority, 2, 9, 3, 1, 8, &token));
    assert(znetsess_lease_acquire(&a.session.authority, 1, 9, 3, 1, 8, &token));
    assert(znetsess_lease_acquire(&b.session.authority, 1, 9, 3, 1, 8, &token));
    assert(znetsess_lease_acquire(&b.session.authority, 2, 9, 3, 1, 8, &token));
    states[0] = entity(1, 10); states[1] = entity(2, 20);
    assert(znetsess_session_ingest(&a.session, 3, 30, states, 2));
    assert(znetsess_session_ingest(&a.session, 2, 40, states, 2));
    assert(znetsess_session_ingest(&b.session, 2, 5, states, 2));
    assert(znetsess_session_ingest(&b.session, 3, 6, states, 2));
    assert(znetsess_session_digest(&a.session, &da));
    assert(znetsess_session_digest(&b.session, &db) && da == db);
    copy = a.session;
    assert(znetsess_session_digest(&copy, &db) && da == db);
    ++a.session.snapshots.frames[0].arrival_tick;
    assert(znetsess_session_digest(&a.session, &db) && da == db);
    ++a.session.prediction.predicted.flags;
    assert(znetsess_session_digest(&a.session, &db) && da != db);
    --a.session.prediction.predicted.flags;
    assert(znetsess_session_suspend(&a.session));
    assert(!znetsess_session_step(&a.session, 2, 2, &(struct znetsess_input){0}));
    assert(znetsess_session_ingest(&a.session, 4, 50, states, 2));
    assert(znetsess_session_resume(&a.session));
    assert(znetsess_session_step(&a.session, 2, 2, &(struct znetsess_input){0}));
    assert(znetsess_session_close(&a.session)); assert(!znetsess_session_close(&a.session));
    assert(!znetsess_session_digest(0, &db));
    printf("znetsess tests ok %016" PRIx64 "\n", da);
}
static void test_session_guards(void)
{
    struct fixture fixture;
    struct znetsess_config config = {.local_owner_id = 1, .max_rollback_ticks = 2};
    struct znetsess_storage storage;
    struct znetsess_entity initial = entity(1, 0);
    fixture_init(&fixture);
    storage = (struct znetsess_storage){
        fixture.leases, 4, fixture.snapshots, 4, fixture.entities, 2, fixture.inputs, 8
    };
    assert(!znetsess_session_init(0, &config, &storage));
    assert(!znetsess_session_init(&fixture.session, 0, &storage));
    storage.leases = (struct znetsess_lease *)&fixture.session;
    assert(!znetsess_session_init(&fixture.session, &config, &storage));
    storage.leases = fixture.leases; storage.snapshot_capacity = SIZE_MAX;
    assert(!znetsess_session_init(&fixture.session, &config, &storage));
    storage.snapshot_capacity = 4; config.local_owner_id = 0;
    assert(!znetsess_session_init(&fixture.session, &config, &storage));
    config.local_owner_id = 1; config.epsilon = INFINITY;
    assert(!znetsess_session_init(&fixture.session, &config, &storage));
    assert(!znetsess_session_begin(&fixture.session, 0, 0, &initial));
    assert(!znetsess_session_render(&fixture.session, 1, 0, &initial));
    assert(!znetsess_session_ingest(0, 1, 1, &initial, 1));
}
int main(void)
{
    test_authority(); test_snapshots(); test_snapshot_alias();
    test_prediction_match(); test_rollback(); test_prediction_guards();
    test_interest(); test_interest_alias(); test_interest_baseline_alias();
    test_interest_capacity();
    test_session_digest(); test_session_guards();
    return 0;
}
