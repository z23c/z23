/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Authoritative checkpoint recovery after rollback overflow. */

#include "test/test_core.h"
#include "znetplay/znetplay.h"

#ifndef ZCL_SKYCOMBAT_ABSENT
#include "../../../engine/modules/gamelink/src/directlink_channel_internal.h"
#include "../../../apps/skycombat/src/fly_snapshots.c"

static_assert(sizeof(struct fly_snapshot_tx) <= 12 * 1024);
static_assert(sizeof(struct fly_snapshot_rx) <= 28 * 1024);

enum { FLY_TEST_EPOCH = 73, FLY_TEST_PACKETS = 32 };

struct fly_test_packet {
    uint8_t bytes[FLY_SNAPSHOT_PACKET_BYTES];
    size_t len;
};

struct fly_test_link {
    struct fly_test_packet packets[FLY_TEST_PACKETS];
    size_t count, budget;
    struct directlink_channel *channel;
};

static bool fly_test_direct_enqueue(struct directlink_channel *ch, const uint8_t *bytes,
    size_t len)
{
    if (directlink_channel_enqueue(ch, bytes, len, DIRECTLINK_ONE_SHOT, 0, false) !=
        DIRECTLINK_CHANNEL_OK)
        return false;
    struct gamelink_delivery_queue *queue = &ch->recovery->queue;
    gamelink_delivery_clear(queue, gamelink_delivery_find(queue, queue->next_id));
    return true;
}

static bool fly_test_send(void *user, const uint8_t *bytes, size_t len)
{
    struct fly_test_link *link = user;
    if (link->count == FLY_TEST_PACKETS || len > link->budget ||
        len > sizeof(link->packets[0].bytes))
        return false;
    if (link->channel && !fly_test_direct_enqueue(link->channel, bytes, len))
        return false;
    struct fly_test_packet *packet = &link->packets[link->count++];
    memcpy(packet->bytes, bytes, len);
    packet->len = len;
    return true;
}

static enum znetplay_status fly_test_view(struct fly_snapshot *out, uint32_t tick,
    uint32_t offset)
{
    struct fly_snapshot_pose poses[FLY_SNAPSHOT_MAX_ENTITIES];
    for (size_t i = 0; i < FLY_SNAPSHOT_MAX_ENTITIES; ++i) {
        uint32_t id = offset + FLY_SNAPSHOT_MAX_ENTITIES - (uint32_t)i;
        poses[i] = (struct fly_snapshot_pose){
            .entity_id = id, .position = {(float)id, (float)tick, 0.125f},
            .velocity = {2.0f, -(float)tick, 0.0f}, .yaw = (float)tick,
            .hp = (uint16_t)(300u - tick), .team = 1, .flags = tick,
        };
    }
    return fly_snapshot_build(out, tick, poses, FLY_SNAPSHOT_MAX_ENTITIES);
}

static bool fly_test_same_view(const struct fly_snapshot *actual,
    const struct fly_snapshot *expected)
{
    if (!actual || actual->tick != expected->tick || actual->count != expected->count)
        return false;
    for (size_t i = 0; i < actual->count; ++i) {
        if (actual->entities[i].entity_id != expected->entities[i].entity_id ||
            znetplay_entity_diff_mask(&actual->entities[i], &expected->entities[i]) != 0)
            return false;
    }
    return true;
}

static enum fly_snapshot_receive fly_test_deliver(struct fly_snapshot_rx *rx,
    const struct fly_test_packet *packet)
{
    return fly_snapshot_receive(rx, packet->bytes, packet->len);
}

static bool fly_test_send_rest(struct fly_snapshot_tx *tx, struct fly_test_link *link)
{
    while (tx->sending) {
        if (fly_snapshot_send(tx, link->budget, fly_test_send, link) != ZNETPLAY_OK)
            return false;
    }
    return true;
}

static bool fly_test_publish(struct fly_snapshot_rx *rx, const struct fly_test_link *link,
    const struct fly_snapshot *previous, const struct fly_snapshot *target)
{
    for (size_t i = 0; i < link->count; ++i) {
        enum fly_snapshot_receive result = fly_test_deliver(rx, &link->packets[i]);
        if (i + 1 == link->count)
            return result == FLY_SNAPSHOT_PUBLISHED &&
                   fly_test_same_view(fly_snapshot_visible(rx, NULL), target);
        const struct fly_snapshot *visible = fly_snapshot_visible(rx, NULL);
        if (result != FLY_SNAPSHOT_PENDING ||
            (previous ? !fly_test_same_view(visible, previous) : visible != NULL))
            return false;
    }
    return false;
}

static int fly_test_quantization(void)
{
    int failures = 0;
    TEST_CASE("Flyover snapshots: stable ID sort and checked pose quantization") {
        struct fly_snapshot view;
        struct fly_snapshot_pose poses[2] = {
            {.entity_id = 20, .position = {-1.125f}, .velocity = {0.25f}, .hp = 95},
            {.entity_id = 3, .yaw = -1.0f, .pitch = 1.0f},
        };
        ASSERT_EQ(fly_snapshot_build(&view, 10, poses, 2), ZNETPLAY_OK);
        ASSERT_EQ(view.entities[0].entity_id, 3u);
        ASSERT_EQ(view.entities[1].entity_id, 20u);
        ASSERT_EQ(view.entities[1].pos_mm[0], -1125);
        ASSERT_EQ(view.entities[1].vel_mms[0], 250);
        ASSERT_EQ(view.entities[1].hp, 95u);
        uint16_t yaw;
        ASSERT_EQ(znetplay_quantize_angle_u16(-1.0f, &yaw), ZNETPLAY_OK);
        ASSERT_EQ(view.entities[0].yaw_u16, yaw);
        poses[0].entity_id = 3;
        ASSERT_EQ(fly_snapshot_build(&view, 11, poses, 2), ZNETPLAY_ERR_ORDER);
        poses[0].entity_id = 20;
        poses[1].velocity[2] = INFINITY;
        ASSERT_EQ(fly_snapshot_build(&view, 11, poses, 2), ZNETPLAY_ERR_NONFINITE);
        poses[1].velocity[2] = 3.0e6f;
        ASSERT_EQ(fly_snapshot_build(&view, 11, poses, 2), ZNETPLAY_ERR_CAPACITY);
        ASSERT_EQ(fly_snapshot_build(&view, 11, poses, FLY_SNAPSHOT_MAX_ENTITIES + 1u),
                  ZNETPLAY_ERR_CAPACITY);
        ASSERT_EQ(view.tick, 10u);
        ASSERT_EQ(view.entities[1].pos_mm[0], -1125);
        PASS();
    } TEST_END;
    return failures;
}

static bool fly_test_reject_gap(struct fly_snapshot_rx rx, const struct fly_test_link *link,
    const struct fly_snapshot *baseline, size_t missing, bool reorder)
{
    if (fly_test_deliver(&rx, &link->packets[0]) != FLY_SNAPSHOT_PENDING ||
        fly_test_deliver(&rx, &link->packets[0]) != FLY_SNAPSHOT_IGNORED)
        return false;
    for (size_t i = 1; i < missing; ++i) {
        if (fly_test_deliver(&rx, &link->packets[i]) != FLY_SNAPSHOT_PENDING)
            return false;
    }
    if (fly_test_deliver(&rx, &link->packets[missing + 1]) != FLY_SNAPSHOT_NEED_BASELINE)
        return false;
    if (reorder && fly_test_deliver(&rx, &link->packets[missing]) != FLY_SNAPSHOT_IGNORED)
        return false;
    for (size_t i = missing + 2; i < link->count; ++i) {
        if (fly_test_deliver(&rx, &link->packets[i]) != FLY_SNAPSHOT_IGNORED)
            return false;
    }
    return rx.needs_baseline && fly_test_same_view(fly_snapshot_visible(&rx, NULL), baseline);
}

static size_t fly_test_direct_budget(const struct directlink_channel *ch)
{
    return ch->recovery->pmtu.limit - gamelink_wire_v2_overhead(GAMELINK_V2_MAX_ACK_RANGES)
        - CHANNEL_DATA_HEADER;
}

static bool fly_test_reject_empty_more(const struct fly_test_packet *first)
{
    /* Keep the real ordinal and MORE cursor, but remove both record counts. */
    struct fly_test_packet empty = *first;
    empty.len = FLY_SNAPSHOT_ENVELOPE_BYTES + ZNETPLAY_HEADER_BYTES;
    memset(empty.bytes + empty.len - 4u, 0, 4u);
    struct fly_snapshot_rx rx = {.epoch = FLY_TEST_EPOCH};
    return fly_test_deliver(&rx, &empty) == FLY_SNAPSHOT_NEED_BASELINE &&
        !fly_snapshot_visible(&rx, NULL);
}

static int fly_test_fragment_recovery(void)
{
    int failures = 0;
    TEST_CASE("Flyover snapshots: shrink, drop, reorder and duplicate without partial publication") {
        struct fly_snapshot baseline, target;
        ASSERT_EQ(fly_test_view(&baseline, 30, 0), ZNETPLAY_OK);
        ASSERT_EQ(fly_test_view(&target, 31, FLY_SNAPSHOT_MAX_ENTITIES / 2), ZNETPLAY_OK);
        ASSERT_EQ(baseline.entities[0].entity_id, 1u);
        ASSERT_EQ(target.entities[0].entity_id, 65u);
        ASSERT_EQ(target.entities[target.count - 1].entity_id, 192u);

        struct fly_snapshot_tx tx = {.epoch = FLY_TEST_EPOCH};
        struct fly_snapshot_rx rx = {.epoch = FLY_TEST_EPOCH};
        struct fly_test_link link = {.budget = DIRECTLINK_CHANNEL_MAX_PAYLOAD};
        ASSERT_EQ(fly_snapshot_begin(&tx, &baseline, false), ZNETPLAY_ERR_ORDER);
        ASSERT_EQ(fly_snapshot_begin(&tx, &baseline, true), ZNETPLAY_OK);
        ASSERT(fly_test_send_rest(&tx, &link));
        ASSERT(fly_test_reject_empty_more(&link.packets[0]));
        ASSERT(fly_test_publish(&rx, &link, NULL, &baseline));
        struct fly_snapshot_ack ack;
        ASSERT(fly_snapshot_visible(&rx, &ack));
        ASSERT(fly_snapshot_acknowledge(&tx, ack));

        struct directlink_recovery recovery = {.pmtu.limit = GAMELINK_V2_UDP_CEILING};
        struct directlink_channel channel = {
            .state = DIRECTLINK_CHANNEL_OPEN, .recovery = &recovery,
            .link = {.open = true, .config.profile = GAMELINK_PROFILE_SHAKE256_V2,
                     .discovery.path = &recovery.pmtu},
        };
        link.count = 0;
        link.channel = &channel;
        link.budget = fly_test_direct_budget(&channel);
        size_t initial_budget = link.budget;
        ASSERT(initial_budget < gamelink_max_payload(&channel.link));
        ASSERT_EQ(fly_snapshot_begin(&tx, &target, false), ZNETPLAY_OK);
        ASSERT_EQ(fly_snapshot_send(&tx, initial_budget, fly_test_send, &link), ZNETPLAY_OK);
        ASSERT(tx.sending);
        size_t cursor = tx.next_index;

        recovery.pmtu.limit = 512;
        link.budget = fly_test_direct_budget(&channel);
        ASSERT(link.budget < initial_budget);
        ASSERT_EQ(directlink_channel_enqueue(&channel, link.packets[0].bytes,
            link.budget + 1, DIRECTLINK_ONE_SHOT, 0, false), DIRECTLINK_CHANNEL_TOO_LARGE);
        ASSERT_EQ(fly_snapshot_send(&tx, initial_budget, fly_test_send, &link), ZNETPLAY_ERR_NOT_FOUND);
        ASSERT_EQ(tx.next_index, cursor);
        ASSERT_EQ(tx.ordinal, 1u);
        ASSERT_EQ(fly_snapshot_send(&tx, FLY_SNAPSHOT_ENVELOPE_BYTES + ZNETPLAY_HEADER_BYTES,
                                   fly_test_send, &link), ZNETPLAY_ERR_MTU);
        ASSERT(fly_test_send_rest(&tx, &link));
        ASSERT(link.count >= 4);
        ASSERT(link.packets[0].len <= initial_budget);
        ASSERT(link.packets[0].len > link.budget);
        ASSERT(fly_test_same_view(&tx.baseline, &baseline));
        ASSERT(!fly_snapshot_acknowledge(&tx, ack));
        ASSERT_EQ(fly_snapshot_begin(&tx, &target, false), ZNETPLAY_ERR_ORDER);

        struct fly_snapshot_rx ordered = rx;
        ASSERT(fly_test_publish(&ordered, &link, &baseline, &target));
        ASSERT(fly_test_reject_gap(rx, &link, &baseline, link.count / 2, false));
        ASSERT(fly_test_reject_gap(rx, &link, &baseline, link.count - 2, true));

        /* A missing final fragment has no successor to expose the gap. */
        ASSERT_EQ(fly_test_deliver(&rx, &link.packets[0]), FLY_SNAPSHOT_PENDING);
        for (size_t i = 1; i + 1 < link.count; ++i) {
            ASSERT_EQ(fly_test_deliver(&rx, &link.packets[i]), FLY_SNAPSHOT_PENDING);
        }
        ASSERT(rx.scratch_count > FLY_SNAPSHOT_MAX_ENTITIES);
        ASSERT_EQ(fly_snapshot_require_baseline(&rx), FLY_SNAPSHOT_NEED_BASELINE);
        ASSERT_EQ(fly_test_deliver(&rx, &link.packets[link.count - 1]), FLY_SNAPSHOT_IGNORED);
        ASSERT(fly_test_same_view(fly_snapshot_visible(&rx, NULL), &baseline));

        link.count = 0;
        ASSERT_EQ(fly_snapshot_begin(&tx, &target, true), ZNETPLAY_OK);
        ASSERT(fly_test_send_rest(&tx, &link));
        ASSERT(fly_test_publish(&rx, &link, &baseline, &target));
        ASSERT(fly_snapshot_visible(&rx, &ack));
        ASSERT(fly_snapshot_acknowledge(&tx, ack));
        ASSERT(fly_test_same_view(&tx.baseline, &target));
        PASS();
    } TEST_END;
    return failures;
}

static int fly_entity_same(const struct znetplay_entity_state *a,
                           const struct znetplay_entity_state *b)
{
    if (a->entity_id != b->entity_id || a->flags != b->flags) return 0;
    for (size_t i = 0u; i < 3u; ++i) {
        if (a->pos_mm[i] != b->pos_mm[i] || a->vel_mms[i] != b->vel_mms[i])
            return 0;
    }
    if (a->yaw_u16 != b->yaw_u16 || a->pitch_u16 != b->pitch_u16) return 0;
    if (a->roll_u16 != b->roll_u16 || a->hp != b->hp || a->team != b->team)
        return 0;
    return 1;
}

static int fly_view_same(const struct fly_snapshot *a, const struct fly_snapshot *b)
{
    if (a->tick != b->tick || a->count != b->count) return 0;
    if (a->count > FLY_SNAPSHOT_MAX_ENTITIES) return 0;
    for (size_t i = 0u; i < a->count; ++i) {
        if (!fly_entity_same(&a->entities[i], &b->entities[i])) return 0;
    }
    return 1;
}

static int fly_test_pose_capacity(void)
{
    int failures = 0;
    TEST_CASE("znetplay snapshots: 256 poses refuse and leave the prior view") {
        static struct fly_snapshot prior;
        static struct fly_snapshot saved;
        static struct fly_snapshot_pose poses[256];
        memset(poses, 0, sizeof(poses));
        for (size_t i = 0u; i < 256u; ++i) {
            poses[i].entity_id = (uint32_t)(i + 1u);
            poses[i].position[0] = 1.0f;
        }
        ASSERT_EQ(fly_test_view(&prior, 4u, 10u), ZNETPLAY_OK);
        saved = prior;
        ASSERT_EQ(fly_snapshot_build(&prior, 5u, poses, 256u),
                  ZNETPLAY_ERR_CAPACITY);
        ASSERT(fly_view_same(&prior, &saved));
        PASS();
    } TEST_END;
    return failures;
}

static size_t fill_squad_poses(struct fly_snapshot_pose *poses, uint32_t special,
                               int include_special, float special_x,
                               uint16_t special_hp)
{
    size_t n = 0u;
    for (uint32_t id = 1u; id <= (uint32_t)FLY_SNAPSHOT_MAX_ENTITIES; ++id) {
        float x = (float)id;
        uint16_t hp = 100u;
        if (id == special && !include_special) continue;
        if (id == special) {
            x = special_x;
            hp = special_hp;
        }
        memset(&poses[n], 0, sizeof(poses[n]));
        poses[n].entity_id = id;
        poses[n].position[0] = x;
        poses[n].hp = hp;
        poses[n].team = 1u;
        n++;
    }
    return n;
}

static int view_has_id(const struct fly_snapshot *view, uint32_t id)
{
    if (!view) return 0;
    for (size_t i = 0u; i < view->count; ++i) {
        if (view->entities[i].entity_id == id) return 1;
    }
    return 0;
}

static int view_id_pose(const struct fly_snapshot *view, uint32_t id,
                        int32_t x_mm, uint16_t hp)
{
    if (!view) return -1;
    for (size_t i = 0u; i < view->count; ++i) {
        const struct znetplay_entity_state *e = &view->entities[i];
        if (e->entity_id != id) continue;
        if (e->pos_mm[0] != x_mm || e->hp != hp) return -2;
        return 0;
    }
    return -3;
}

static size_t record_span(uint8_t mask)
{
    size_t n = 5u;
    if (mask & ZNETPLAY_FIELD_POS) n += 12u;
    else if (mask & ZNETPLAY_FIELD_POS_DELTA) n += 6u;
    if (mask & ZNETPLAY_FIELD_VEL) n += 12u;
    if (mask & ZNETPLAY_FIELD_ROT) n += 6u;
    if (mask & ZNETPLAY_FIELD_HP) n += 2u;
    if (mask & ZNETPLAY_FIELD_TEAM) n += 1u;
    if (mask & ZNETPLAY_FIELD_FLAGS) n += 4u;
    return n;
}

static uint32_t read_u32le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static int find_spawn(const uint8_t *delta, size_t len, uint32_t id)
{
    uint16_t updates;
    size_t off;
    if (len < ZNETPLAY_HEADER_BYTES) return -1;
    updates = (uint16_t)((uint16_t)delta[18] | ((uint16_t)delta[19] << 8));
    off = ZNETPLAY_HEADER_BYTES;
    for (uint16_t u = 0u; u < updates; ++u) {
        uint32_t eid;
        uint8_t mask;
        size_t span;
        if (off + 5u > len) return -1;
        eid = read_u32le(delta + off);
        mask = delta[off + 4u];
        if (eid == id) {
            if ((mask & ZNETPLAY_REC_SPAWN) == 0u) return -2;
            return 0;
        }
        span = record_span(mask);
        if (off + span > len) return -1;
        off += span;
    }
    return -3;
}

static int link_has_spawn(const struct fly_test_link *link, uint32_t id)
{
    for (size_t i = 0u; i < link->count; ++i) {
        const struct fly_test_packet *packet = &link->packets[i];
        const uint8_t *delta;
        size_t len;
        if (packet->len <= FLY_SNAPSHOT_ENVELOPE_BYTES) continue;
        delta = packet->bytes + FLY_SNAPSHOT_ENVELOPE_BYTES;
        len = packet->len - FLY_SNAPSHOT_ENVELOPE_BYTES;
        if (find_spawn(delta, len, id) == 0) return 0;
    }
    return -1;
}

static int publish_view(struct fly_snapshot_tx *tx, struct fly_snapshot_rx *rx,
                        struct fly_test_link *link, const struct fly_snapshot *prev,
                        const struct fly_snapshot *target, bool full)
{
    link->count = 0u;
    if (fly_snapshot_begin(tx, target, full) != ZNETPLAY_OK) return -1;
    if (!fly_test_send_rest(tx, link)) return -2;
    if (!fly_test_publish(rx, link, prev, target)) return -3;
    return 0;
}

static int ack_visible(struct fly_snapshot_tx *tx, struct fly_snapshot_rx *rx,
                       const struct fly_snapshot *expect, size_t count)
{
    struct fly_snapshot_ack ack;
    const struct fly_snapshot *visible = fly_snapshot_visible(rx, &ack);
    if (!visible || visible->count != count) return -1;
    if (!fly_test_same_view(visible, expect)) return -2;
    if (!fly_snapshot_acknowledge(tx, ack)) return -3;
    return 0;
}

static int test_recovery_same_id_respawn(void)
{
    int failures = 0;
    TEST("znetplay snapshots: 128-entity despawn is acked, then same-ID respawn") {
        enum { k_id = 64u };
        static struct fly_snapshot_pose poses[FLY_SNAPSHOT_MAX_ENTITIES];
        static struct fly_snapshot base, gone, back;
        struct fly_snapshot_tx tx = {.epoch = FLY_TEST_EPOCH};
        struct fly_snapshot_rx rx = {.epoch = FLY_TEST_EPOCH};
        struct fly_test_link link = {.budget = DIRECTLINK_CHANNEL_MAX_PAYLOAD};
        const struct fly_snapshot *visible;
        size_t n = fill_squad_poses(poses, k_id, 1, 64.0f, 100u);
        ASSERT_EQ(n, 128u);
        ASSERT_EQ(fly_snapshot_build(&base, 10u, poses, n), ZNETPLAY_OK);
        ASSERT_EQ(publish_view(&tx, &rx, &link, NULL, &base, true), 0);
        ASSERT_EQ(ack_visible(&tx, &rx, &base, 128u), 0);
        visible = fly_snapshot_visible(&rx, NULL);
        ASSERT(visible);
        ASSERT_EQ(visible->count, 128u);

        n = fill_squad_poses(poses, k_id, 0, 0.0f, 0u);
        ASSERT_EQ(n, 127u);
        ASSERT_EQ(fly_snapshot_build(&gone, 11u, poses, n), ZNETPLAY_OK);
        ASSERT_EQ(publish_view(&tx, &rx, &link, &base, &gone, false), 0);
        visible = fly_snapshot_visible(&rx, NULL);
        ASSERT(visible);
        ASSERT_EQ(visible->count, 127u);
        ASSERT_EQ(view_has_id(visible, k_id), 0);
        ASSERT_EQ(ack_visible(&tx, &rx, &gone, 127u), 0);

        n = fill_squad_poses(poses, k_id, 1, 72.0f, 140u);
        ASSERT_EQ(n, 128u);
        ASSERT_EQ(fly_snapshot_build(&back, 12u, poses, n), ZNETPLAY_OK);
        link.count = 0u;
        ASSERT_EQ(fly_snapshot_begin(&tx, &back, false), ZNETPLAY_OK);
        ASSERT(fly_test_send_rest(&tx, &link));
        ASSERT_EQ(link_has_spawn(&link, k_id), 0);
        ASSERT(fly_test_publish(&rx, &link, &gone, &back));
        visible = fly_snapshot_visible(&rx, NULL);
        ASSERT(visible);
        ASSERT_EQ(visible->count, 128u);
        ASSERT_EQ(view_id_pose(visible, k_id, 72000, 140u), 0);
        PASS();
    } _test_next:;
    return failures;
}
#endif

static int advance_unconfirmed(struct znetplay_rollback *rb)
{
    for (uint32_t tick = 0; tick <= 90u; ++tick) {
        if (znetplay_rollback_save_state(rb, tick, &tick, sizeof(tick)) != ZNETPLAY_OK ||
            znetplay_rollback_record_local_input(rb, tick, 2u) != ZNETPLAY_OK)
            return 1;
        if (tick == 0u && znetplay_rollback_receive_remote_input(rb, 0u, 1u, 0u, NULL) != ZNETPLAY_OK)
            return 1;
        if (tick == 4u && znetplay_rollback_receive_remote_input(rb, 2u, 1u, 7u, NULL) != ZNETPLAY_OK)
            return 1;
    }
    return 0;
}

static int replay_through(struct znetplay_rollback *rb, uint32_t from,
                          uint32_t through, uint32_t *state)
{
    for (uint32_t tick = from; tick <= through; ++tick) {
        znetplay_input_t local = 0, remote = 0;
        if (znetplay_rollback_save_state(rb, tick, state, sizeof(*state)) != ZNETPLAY_OK ||
            znetplay_rollback_record_local_input(rb, tick, 2u) != ZNETPLAY_OK ||
            znetplay_rollback_get_input(rb, tick, 0u, &local, NULL) != ZNETPLAY_OK ||
            znetplay_rollback_get_input(rb, tick, 1u, &remote, NULL) != ZNETPLAY_OK)
            return 1;
        *state += (uint32_t)(local + remote);
    }
    return 0;
}

int znetplay_test_recovery(void);
int znetplay_test_recovery(void)
{
    int failures = 0;
#ifndef ZCL_SKYCOMBAT_ABSENT
    failures += fly_test_quantization() + fly_test_fragment_recovery() +
                fly_test_pose_capacity() + test_recovery_same_id_respawn();
#endif
    TEST("znetplay: recover after 90 unconfirmed ticks and converge after replay") {
        struct znetplay_rollback rb;
        uint32_t storage[ZNETPLAY_MAX_ROLLBACK_TICKS];
        ASSERT_EQ(znetplay_rollback_init(&rb, ZNETPLAY_MAX_ROLLBACK_TICKS, 2u, 0u,
                                         storage, sizeof(storage), sizeof(storage[0])), ZNETPLAY_OK);
        ASSERT_EQ(advance_unconfirmed(&rb), 0);

        struct znetplay_rollback_stats stats;
        ASSERT_EQ(znetplay_rollback_get_stats(&rb, &stats), ZNETPLAY_OK);
        ASSERT(stats.has_confirmed_tick);
        ASSERT_EQ(stats.confirmed_tick, 0u);
        ASSERT_EQ(stats.max_rollback_depth, 3u);
        ASSERT_EQ(rb.current_tick - stats.confirmed_tick, 90u);
        struct znetplay_rollback_event event;
        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 1u, 1u, 0u, &event),
                  ZNETPLAY_ERR_NOT_FOUND);
        /* One later confirmed input survives the rebase and can arrive again. */
        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 90u, 1u, 7u, &event), ZNETPLAY_OK);
        ASSERT(!event.rollback_needed);

        uint32_t state = 0;
        const uint32_t snapshot = 1000u;
        ASSERT_EQ(znetplay_rollback_recover_snapshot(&rb, UINT32_MAX, &snapshot,
                                                     sizeof(snapshot)), ZNETPLAY_ERR_ARG);
        ASSERT_EQ(znetplay_rollback_recover_snapshot(&rb, 88u, &snapshot, 1u), ZNETPLAY_ERR_ARG);
        ASSERT_EQ(znetplay_rollback_recover_snapshot(&rb, 88u, &snapshot, sizeof(snapshot)), ZNETPLAY_OK);
        ASSERT_EQ(znetplay_rollback_recover_snapshot(&rb, 87u, &snapshot, sizeof(snapshot)), ZNETPLAY_ERR_ORDER);
        ASSERT_EQ(znetplay_rollback_get_stats(&rb, &stats), ZNETPLAY_OK);
        ASSERT_EQ(stats.recovery_count, 1u);
        ASSERT_EQ(stats.confirmed_tick, 88u);
        ASSERT_EQ(stats.max_rollback_depth, 3u);
        ASSERT_EQ(znetplay_rollback_load_state(&rb, 87u, &state, sizeof(state)), ZNETPLAY_ERR_NOT_FOUND);
        ASSERT_EQ(znetplay_rollback_load_state(&rb, 89u, &state, sizeof(state)), ZNETPLAY_ERR_NOT_FOUND);
        ASSERT_EQ(znetplay_rollback_load_state(&rb, 88u, &state, sizeof(state)), ZNETPLAY_OK);
        ASSERT_EQ(state, snapshot);
        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 88u, 1u, 7u, &event), ZNETPLAY_ERR_NOT_FOUND);
        znetplay_input_t input = 99u;
        bool predicted = false;
        ASSERT_EQ(znetplay_rollback_get_input(&rb, 89u, 1u, &input, &predicted), ZNETPLAY_OK);
        ASSERT(predicted);
        ASSERT_EQ(input, 0u);

        ASSERT_EQ(replay_through(&rb, 89u, 92u, &state), 0);
        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 90u, 1u, 7u, &event), ZNETPLAY_OK);
        ASSERT(!event.rollback_needed);
        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 89u, 1u, 9u, &event), ZNETPLAY_OK);
        ASSERT(event.rollback_needed);
        ASSERT_EQ(event.resim_from_tick, 89u);
        ASSERT_EQ(znetplay_rollback_load_state(&rb, event.resim_from_tick, &state, sizeof(state)), ZNETPLAY_OK);
        ASSERT_EQ(replay_through(&rb, event.resim_from_tick, 92u, &state), 0);
        ASSERT_EQ(state, snapshot + 4u * 2u + 9u + 3u * 7u);
        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 91u, 1u, 7u, NULL), ZNETPLAY_OK);
        ASSERT_EQ(znetplay_rollback_receive_remote_input(&rb, 92u, 1u, 7u, NULL), ZNETPLAY_OK);

        ASSERT_EQ(znetplay_rollback_get_stats(&rb, &stats), ZNETPLAY_OK);
        ASSERT_EQ(stats.recovery_count, 1u);
        ASSERT_EQ(stats.rollback_count, 2u);
        ASSERT_EQ(stats.misprediction_count, 2u);
        ASSERT_EQ(stats.max_rollback_depth, 4u);
        ASSERT_EQ(stats.confirmed_tick, 92u);
        PASS();
    } _test_next:;
    return failures;
}
