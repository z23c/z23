/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcellhandoff/zcellhandoff.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { MEMBER_COUNT = 5, DRIVER_SLOT = 0 };

struct scenario {
    zch_island island;
    zch_region a, b, c;
    struct zsession_lobby sessions;
    zch_member expected[MEMBER_COUNT];
    zch_interaction interaction;
};

static void setup(struct scenario *s)
{
    s->a = (zch_region){ .id = 1, .peer = 11, .capacity = 8, .occupied = 1 };
    s->b = (zch_region){ .id = 2, .peer = 22, .cell = { 1, 0, 0 },
                         .capacity = 8, .occupied = 2 };
    s->c = (zch_region){ .id = 3, .peer = 33, .cell = { 2, 0, 0 },
                         .capacity = 5, .occupied = 5 };
    const zch_config config = {
        .grid = { .cell_size = 100, .active_radius = 90,
                  .load_radius = 100, .unload_radius = 200, .max_budget_bytes = 1024 },
        .replication = { .position = { 512, 18 }, .velocity = { 64, 14 } },
        .border_margin_m = 5
    };
    const enum zch_role roles[] = {
        ZCH_VEHICLE, ZCH_DRIVER, ZCH_PASSENGER, ZCH_PASSENGER, ZCH_CARGO
    };
    assert(zsession_init(&s->sessions, 3, 1000));
    for (size_t i = 0; i < MEMBER_COUNT; ++i) {
        zch_member *member = &s->expected[i];
        *member = (zch_member){
            .role = roles[i],
            .motion = { .position = {{ 102, 44.25 + (double)i, 48.125 }},
                        .velocity = {{ 20, 0, 0 }}, .rotation = {{ 0, 0, 0.6, 0.8 }},
                        .flags = (uint32_t)i + 1 }
        };
        assert(znw_own(&member->authority, 100 + i, s->a.peer, s->a.id, 5) == ZNW_OK);
        assert(znw_write(&member->authority, s->a.peer, 1, 900 + i) == ZNW_OK);
        if (i >= 1 && i <= 3) {
            size_t slot;
            member->player_id = 500 + i;
            member->seat = (uint32_t)i - 1;
            assert(zsession_join(&s->sessions, member->player_id, &slot));
            assert(slot == i - 1);
        }
    }
    s->interaction = (zch_interaction){
        .lock = zcontract_handle_pack(7, 3, 4), .actor_id = 102, .subject_id = 104,
        .elapsed_ticks = 6, .duration_ticks = 20
    };
    assert(zch_init(&s->island, &s->a, &config, &s->sessions,
                    s->expected, MEMBER_COUNT, &s->interaction, 1) == ZCONTRACT_OK);
    assert(s->a.occupied == 6);
}

static void move(struct scenario *s, double x)
{
    assert(s->island.phase == ZCH_IDLE);
    for (size_t i = 0; i < MEMBER_COUNT; ++i) {
        s->expected[i].motion.position.v[0] = x;
        s->island.members[i].motion.position.v[0] = x;
    }
}

static void check_interaction(const struct scenario *s)
{
    assert(s->island.interaction_count == 1);
    const zch_interaction *live = &s->island.interactions[0];
    assert(live->lock == s->interaction.lock);
    assert(live->actor_id == s->interaction.actor_id);
    assert(live->subject_id == s->interaction.subject_id);
    assert(live->elapsed_ticks == s->interaction.elapsed_ticks);
    assert(live->duration_ticks == s->interaction.duration_ticks);
}

static void check_members(const struct scenario *s, const zch_region *owner,
                          const zch_region *other, uint64_t epoch)
{
    assert(s->island.source == owner);
    assert(s->island.member_count == MEMBER_COUNT);
    for (size_t i = 0; i < MEMBER_COUNT; ++i) {
        const zch_member *live = &s->island.members[i], *expected = &s->expected[i];
        uint64_t id = expected->authority.entity_id;
        assert(live->authority.entity_id == id);
        assert(live->authority.region_id == owner->id);
        assert(live->authority.owner_peer_id == owner->peer);
        assert(live->authority.value == expected->authority.value);
        assert(live->authority.auth_epoch == epoch);
        assert(zch_is_authority(&s->island, id, owner->id, owner->peer, epoch));
        assert(!zch_is_authority(&s->island, id, other->id, other->peer, epoch));
        assert(live->role == expected->role);
        assert(live->player_id == expected->player_id);
        assert(live->seat == expected->seat);
        assert(memcmp(live->motion.position.v, expected->motion.position.v,
                      sizeof live->motion.position.v) == 0);
        assert(memcmp(live->motion.velocity.v, expected->motion.velocity.v,
                      sizeof live->motion.velocity.v) == 0);
        assert(memcmp(live->motion.rotation.v, expected->motion.rotation.v,
                      sizeof live->motion.rotation.v) == 0);
        assert(live->motion.flags == expected->motion.flags);
    }
    check_interaction(s);
}

static void check_pending(const struct scenario *s, enum zch_phase phase, size_t reserved)
{
    assert(s->island.phase == phase);
    assert(s->a.occupied == 6 && s->b.occupied == 2);
    assert(s->a.reserved == 0 && s->b.reserved == reserved);
    check_members(s, &s->a, &s->b, 1);
    for (size_t i = 0; i < MEMBER_COUNT; ++i)
        assert(!zch_is_authority(&s->island, s->expected[i].authority.entity_id,
                                 s->b.id, s->b.peer, 2));
}

static void check_tamper(struct scenario *s, const zch_envelope *wire)
{
    static zch_envelope tampered;
    tampered = *wire;
    assert(tampered.size > 1);
    tampered.bytes[tampered.size / 2] ^= 1;
    assert(zch_receive_offer(&s->island, &s->b, 102, &tampered) == ZCONTRACT_CORRUPT);
    check_pending(s, ZCH_OFFERED, 0);

    size_t payload = tampered.size - 4;
    uint32_t checksum = zrep_digest(tampered.bytes, payload);
    for (unsigned i = 0; i < 4; ++i)
        tampered.bytes[payload + i] = (uint8_t)(checksum >> (8 * i));
    assert(zch_receive_offer(&s->island, &s->b, 102, &tampered) == ZCONTRACT_CORRUPT);
    check_pending(s, ZCH_OFFERED, 0);
}

static void check_committed(struct scenario *s)
{
    assert(s->island.phase == ZCH_IDLE);
    assert(s->a.occupied == 1 && s->b.occupied == 7);
    assert(s->a.reserved == 0 && s->b.reserved == 0);
    check_members(s, &s->b, &s->a, 2);
    for (size_t i = 0; i < MEMBER_COUNT; ++i) {
        znw_entity *entity = &s->island.members[i].authority;
        assert(znw_write(entity, s->a.peer, 1, 0) == ZNW_ERR_NOT_OWNER);
        assert(znw_write(entity, s->b.peer, 1, 0) == ZNW_ERR_NOT_OWNER);
        assert(znw_write(entity, s->b.peer, 2, 900 + i) == ZNW_OK);
    }
}

static void transfer_to_b(struct scenario *s, zch_envelope *wire)
{
    assert(!zch_can_offer(&s->island, &s->b));
    assert(zch_begin_offer(&s->island, &s->b, 100, 104, 110, wire) == ZCONTRACT_DENIED);
    check_pending(s, ZCH_IDLE, 0);
    move(s, 105);
    assert(!zch_can_offer(&s->island, &s->b));
    move(s, 106);
    assert(zch_can_offer(&s->island, &s->b));
    assert(zch_begin_offer(&s->island, &s->b, 101, 104, 110, wire) == ZCONTRACT_OK);
    check_pending(s, ZCH_OFFERED, 0);
    check_tamper(s, wire);

    uint64_t player = s->expected[1].player_id;
    assert(zsession_disconnect(&s->sessions, DRIVER_SLOT, 12345, 101));
    assert(zch_receive_offer(&s->island, &s->b, 102, wire) == ZCONTRACT_OK);
    check_pending(s, ZCH_ACKED, MEMBER_COUNT);
    assert(zch_commit_handoff(&s->island, 109) == ZCONTRACT_DENIED);
    check_pending(s, ZCH_ACKED, MEMBER_COUNT);
    assert(!zch_expire(&s->island, 110));
    assert(zch_commit_handoff(&s->island, 110) == ZCONTRACT_OK);
    check_committed(s);

    size_t slot;
    assert(zsession_reconnect(&s->sessions, player, 12345, 111, &slot));
    assert(slot == DRIVER_SLOT && s->sessions.slots[slot].player_id == player);
}

static void reject_full_c(struct scenario *s)
{
    static zch_envelope wire;
    move(s, 206);
    assert(zch_can_offer(&s->island, &s->c));
    assert(zch_begin_offer(&s->island, &s->c, 120, 128, 130, &wire) == ZCONTRACT_OK);
    assert(zch_receive_offer(&s->island, &s->c, 121, &wire) == ZCONTRACT_CAPACITY);
    assert(s->island.phase == ZCH_OFFERED);
    assert(s->b.occupied == 7 && s->c.occupied == 5 && s->c.reserved == 0);
    check_members(s, &s->b, &s->c, 2);
    assert(zch_abort_handoff(&s->island) == ZCONTRACT_OK);
    assert(s->island.phase == ZCH_IDLE);
    assert(s->b.occupied == 7 && s->c.occupied == 5 && s->c.reserved == 0);
    check_members(s, &s->b, &s->c, 2);
}

static void expire_offers(void)
{
    static struct scenario s;
    static zch_envelope first, second;
    setup(&s);
    move(&s, 106);
    assert(zch_begin_offer(&s.island, &s.b, 20, 25, 30, &first) == ZCONTRACT_OK);
    assert(!zch_expire(&s.island, 24));
    assert(zch_expire(&s.island, 25));
    check_pending(&s, ZCH_IDLE, 0);
    assert(zch_begin_offer(&s.island, &s.b, 26, 29, 30, &second) == ZCONTRACT_OK);
    assert(zch_receive_offer(&s.island, &s.b, 27, &first) == ZCONTRACT_STALE_HANDLE);
    check_pending(&s, ZCH_OFFERED, 0);
    assert(zch_receive_offer(&s.island, &s.b, 27, &second) == ZCONTRACT_OK);
    check_pending(&s, ZCH_ACKED, MEMBER_COUNT);
    assert(zch_expire(&s.island, 31));
    check_pending(&s, ZCH_IDLE, 0);
}

static void reject_stale_member_epoch(void)
{
    static struct scenario s;
    static zch_envelope wire;
    setup(&s);
    move(&s, 106);
    assert(zch_begin_offer(&s.island, &s.b, 20, 25, 30, &wire) == ZCONTRACT_OK);
    assert(zch_receive_offer(&s.island, &s.b, 22, &wire) == ZCONTRACT_OK);

    /* Inject a changed generation on the last member to exercise staged commit. */
    znw_entity *cargo = &s.island.members[MEMBER_COUNT - 1].authority;
    ++cargo->auth_epoch;
    assert(zch_commit_handoff(&s.island, 30) == ZCONTRACT_STALE_HANDLE);
    assert(cargo->auth_epoch == 2);
    --cargo->auth_epoch;
    check_pending(&s, ZCH_ACKED, MEMBER_COUNT);
    assert(zch_abort_handoff(&s.island) == ZCONTRACT_OK);
    check_pending(&s, ZCH_IDLE, 0);
}

static void setup_full_members(zch_member *members, struct zsession_lobby *sessions,
                               const zch_region *source)
{
    assert(zsession_init(sessions, ZSESSION_MAX_PLAYERS, 1000));
    for (size_t i = 0; i <= ZCH_MAX_MEMBERS; ++i) {
        zch_member *member = &members[i];
        *member = (zch_member){
            .role = ZCH_CARGO,
            .motion = { .position = {{ 106, 50, 50 }}, .velocity = {{ 20, 0, 0 }},
                        .rotation = {{ 0, 0, 0, 1 }}, .flags = (uint32_t)i }
        };
        assert(znw_own(&member->authority, i + 1, source->peer, source->id, 5) == ZNW_OK);
        if (i > 0 && i < ZCH_MAX_MEMBERS - 1) {
            size_t slot;
            member->role = i == 1 ? ZCH_DRIVER : ZCH_PASSENGER;
            member->seat = (uint32_t)i - 1;
            member->player_id = i;
            assert(zsession_join(sessions, member->player_id, &slot));
        }
    }
    members[0].role = ZCH_VEHICLE;
}

static void transfer_full_island(void)
{
    static zch_member members[ZCH_MAX_MEMBERS + 1];
    static struct zsession_lobby sessions;
    static zch_island island;
    static zch_envelope wire;
    zch_interaction locks[ZCH_MAX_INTERACTIONS];
    zch_region a = { .id = 1, .peer = 11, .capacity = ZCH_MAX_MEMBERS * 3 };
    zch_region b = { .id = 2, .peer = 22, .cell = { 1, 0, 0 },
                     .capacity = ZCH_MAX_MEMBERS };
    const zch_config config = {
        .grid = { .cell_size = 100, .active_radius = 90,
                  .load_radius = 100, .unload_radius = 200, .max_budget_bytes = 1024 },
        .replication = { .position = { 512, 30 }, .velocity = { 64, 30 } },
        .border_margin_m = 5
    };
    setup_full_members(members, &sessions, &a);
    for (size_t i = 0; i < ZCH_MAX_INTERACTIONS; ++i)
        locks[i] = (zch_interaction){
            .lock = zcontract_handle_pack((uint32_t)i, 1, 1), .actor_id = i + 2,
            .subject_id = ZCH_MAX_MEMBERS, .elapsed_ticks = i, .duration_ticks = 40
        };
    assert(zch_init(&island, &a, &config, &sessions, members, ZCH_MAX_MEMBERS,
                    locks, ZCH_MAX_INTERACTIONS) == ZCONTRACT_OK);
    assert(zch_init(&island, &a, &config, &sessions, members, ZCH_MAX_MEMBERS + 1,
                    locks, ZCH_MAX_INTERACTIONS) == ZCONTRACT_INVALID_ARG);
    assert(island.member_count == ZCH_MAX_MEMBERS && island.source == &a);
    assert(island.phase == ZCH_IDLE && a.occupied == ZCH_MAX_MEMBERS);

    const size_t last = ZCH_MAX_MEMBERS - 1;
    island.members[last].motion.rotation = (zrep_rotation){0};
    assert(zch_begin_offer(&island, &b, 100, 104, 110, &wire) == ZCONTRACT_OUT_OF_RANGE);
    assert(island.phase == ZCH_IDLE && island.sequence == 0 && wire.size == 0);
    assert(island.members[0].authority.handoff_state == ZNW_OWNED && b.reserved == 0);
    assert(wire.bytes[0] == 0);
    island.members[last].motion.rotation = members[last].motion.rotation;

    assert(zch_begin_offer(&island, &b, 100, 104, 110, &wire) == ZCONTRACT_OK);
    assert(wire.size == ZCH_MAX_ENVELOPE && b.reserved == 0);
    assert(zch_receive_offer(&island, &b, 103, &wire) == ZCONTRACT_OK);
    assert(a.occupied == ZCH_MAX_MEMBERS && b.occupied == 0 && b.reserved == ZCH_MAX_MEMBERS);
    assert(zch_commit_handoff(&island, 110) == ZCONTRACT_OK);
    assert(island.phase == ZCH_IDLE && island.source == &b);
    assert(a.occupied == 0 && b.occupied == ZCH_MAX_MEMBERS && b.reserved == 0);
    for (size_t i = 0; i < ZCH_MAX_MEMBERS; ++i) {
        assert(zch_is_authority(&island, i + 1, b.id, b.peer, 2));
        assert(!zch_is_authority(&island, i + 1, a.id, a.peer, 1));
        assert(island.members[i].motion.flags == members[i].motion.flags);
    }
    assert(island.interaction_count == ZCH_MAX_INTERACTIONS);
    assert(island.interactions[ZCH_MAX_INTERACTIONS - 1].subject_id == ZCH_MAX_MEMBERS);
}

int main(void)
{
    static struct scenario s;
    static zch_envelope wire;
    setup(&s);
    transfer_to_b(&s, &wire);
    reject_full_c(&s);
    expire_offers();
    reject_stale_member_epoch();
    transfer_full_island();

    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    assert(zcontract_digest_update(&digest, wire.bytes, wire.size) == ZCONTRACT_OK);
    uint64_t golden = zcontract_digest_finish(&digest);
    assert(golden == UINT64_C(0xa2e84c34b58124c2));
    printf("%016" PRIx64 "\n", golden);
    return 0;
}
