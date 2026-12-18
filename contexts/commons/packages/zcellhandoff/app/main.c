/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcellhandoff/zcellhandoff.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

enum { MEMBER_COUNT = 5 };

static void expect(bool condition, const char *operation)
{
    if (!condition) {
        fprintf(stderr, "Handoff demo failed: %s\n", operation);
        exit(EXIT_FAILURE);
    }
}

static void set_position(zch_island *island, double x)
{
    for (size_t i = 0; i < island->member_count; ++i)
        island->members[i].motion.position.v[0] = x;
}

static void set_up(zch_island *island, zch_region *source, struct zsession_lobby *sessions)
{
    const zch_config config = {
        .grid = { .cell_size = 100, .active_radius = 90,
                  .load_radius = 100, .unload_radius = 200, .max_budget_bytes = 1024 },
        .replication = { .position = { 512, 18 }, .velocity = { 64, 14 } },
        .border_margin_m = 5
    };
    zch_member members[MEMBER_COUNT] = {
        { .role = ZCH_VEHICLE },
        { .role = ZCH_DRIVER, .player_id = 41 },
        { .role = ZCH_PASSENGER, .player_id = 42, .seat = 1 },
        { .role = ZCH_PASSENGER, .player_id = 43, .seat = 2 },
        { .role = ZCH_CARGO }
    };
    expect(zsession_init(sessions, 3, 1000), "initialize lobby");
    for (size_t i = 0; i < MEMBER_COUNT; ++i) {
        zch_member *member = &members[i];
        member->motion = (zrep_state){
            .position = {{ 102, 50, 50 }}, .velocity = {{ 20, 0, 0 }},
            .rotation = {{ 0, 0, 0, 1 }}
        };
        expect(znw_own(&member->authority, i + 1, source->peer, source->id, 5) == ZNW_OK,
               "initialize member authority");
        if (member->player_id) {
            size_t slot;
            expect(zsession_join(sessions, member->player_id, &slot), "join lobby");
        }
    }
    const zch_interaction interaction = { .lock = zcontract_handle_pack(1, 1, 1),
        .actor_id = 3, .subject_id = 5, .elapsed_ticks = 6, .duration_ticks = 20 };
    expect(zch_init(island, source, &config, sessions, members, MEMBER_COUNT,
                    &interaction, 1) == ZCONTRACT_OK, "initialize island");
}

static void cross_to_b(zch_island *island, zch_region *b)
{
    static zch_envelope wire;
    zch_region *a = island->source;
    expect(!zch_can_offer(island, b), "enforce border hysteresis");
    puts("At x=102 m, region A retains authority within the 5 m border margin.");

    set_position(island, 106);
    expect(zch_begin_offer(island, b, 101, 104, 110, &wire) == ZCONTRACT_OK, "offer to B");
    expect(zch_receive_offer(island, b, 102, &wire) == ZCONTRACT_OK, "reserve B's slots");
    expect(zch_is_authority(island, 1, a->id, a->peer, 1), "retain authority on A");
    expect(zch_commit_handoff(island, 109) == ZCONTRACT_DENIED, "enforce commit tick");
    printf("At x=106 m, B reserves %zu slots while A retains authority until tick 110.\n",
           b->reserved);

    expect(zch_commit_handoff(island, 110) == ZCONTRACT_OK, "activate B");
    const zch_member *vehicle = &island->members[0];
    const zch_interaction *interaction = &island->interactions[0];
    printf("B owns the car, driver, two passengers and cargo at epoch %" PRIu64
           ". Speed %.0f m/s. Interaction %" PRIu64 "/%" PRIu64 " ticks.\n",
           vehicle->authority.auth_epoch, vehicle->motion.velocity.v[0],
           interaction->elapsed_ticks, interaction->duration_ticks);
}

static void reject_c(zch_island *island, zch_region *c)
{
    static zch_envelope wire;
    set_position(island, 206);
    expect(zch_begin_offer(island, c, 120, 124, 130, &wire) == ZCONTRACT_OK, "offer to C");
    expect(zch_receive_offer(island, c, 121, &wire) == ZCONTRACT_CAPACITY, "reject full C");
    expect(zch_abort_handoff(island) == ZCONTRACT_OK, "abort offer to C");
    puts("C is full. B keeps the entire island.");
}

int main(void)
{
    zch_region a = { .id = 1, .peer = 11, .capacity = 8 };
    zch_region b = { .id = 2, .peer = 22, .cell = { 1, 0, 0 }, .capacity = 8 };
    zch_region c = { .id = 3, .peer = 33, .cell = { 2, 0, 0 }, .capacity = 5, .occupied = 5 };
    static struct zsession_lobby sessions;
    static zch_island island;
    set_up(&island, &a, &sessions);
    cross_to_b(&island, &b);
    reject_c(&island, &c);
    return EXIT_SUCCESS;
}
