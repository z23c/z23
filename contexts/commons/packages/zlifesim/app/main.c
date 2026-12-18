/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "neighborhood.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void show_neighborhood(const zls_world *world, const char *title)
{
    static const char *const names[NEIGHBOR_COUNT] = {
        "Ada", "Basil", "Cleo", "Dara", "Esme", "Finn"
    };
    static const char *const jobs[] = {
        [ZLS_SHOPKEEPER] = "shopkeeper", [ZLS_DRIVER] = "driver",
        [ZLS_MECHANIC] = "mechanic", [ZLS_CLERK] = "clerk",
        [ZLS_GUARD] = "guard", [ZLS_RESIDENT] = "resident"
    };
    static const char *const activities[] = {
        [ZLS_SLEEP] = "sleeping", [ZLS_COMMUTE] = "commuting",
        [ZLS_WORK] = "working", [ZLS_SHOP] = "shopping",
        [ZLS_SOCIALIZE] = "socializing", [ZLS_LEISURE] = "at leisure"
    };
    uint64_t clock = world->minute % ZLS_DAY;
    printf("\nDay %" PRIu64 ", %02" PRIu64 ":%02" PRIu64
           " | %s | treasury %" PRId64 " | shop stock %" PRIu32 "\n",
           world->minute / ZLS_DAY + 1, clock / 60, clock % 60, title, world->treasury,
           neighborhood_goods(&world->store.stock));
    for (size_t i = 0; i < world->count; ++i) {
        const zls_resident *r = &world->residents[i];
        printf("  %-5s %-10s %-11s at %3" PRIu32
               " | cash %3" PRId64 " | goods %2" PRIu32 " | ties %u | memories %u\n",
               names[r->profile.id - 1], jobs[r->profile.occupation], activities[r->activity],
               r->location, r->profile.wallet, neighborhood_goods(&r->profile.bag),
               (unsigned)r->relation_count, (unsigned)r->memory_count);
    }
    const zls_resident *ada = zls_find(world, 1);
    for (size_t i = 0; i < ada->relation_count; ++i) {
        if (ada->relations[i].other == 2)
            printf("  Ada's affinity for Basil is %d.\n", ada->relations[i].affinity);
    }
}

static bool same_state(const zls_world *left, const zls_world *right)
{
    uint8_t left_image[ZLS_SAVE_CAP], right_image[ZLS_SAVE_CAP];
    size_t size = zls_save(left, left_image, sizeof left_image);
    return size && zls_save(right, right_image, sizeof right_image) == size
           && memcmp(left_image, right_image, size) == 0;
}

static bool replay_six_hours(zls_world *world)
{
    zls_world minute_by_minute = *world;
    for (uint32_t i = 0; i < NEIGHBOR_CATCHUP; ++i) {
        if (!zls_advance_minutes(&minute_by_minute, 1)) return false;
    }
    return zls_advance_minutes(world, NEIGHBOR_CATCHUP) && same_state(world, &minute_by_minute);
}

static bool restore_world(zls_world *world)
{
    zls_journal journal = {0};
    zls_world restored = {0};
    if (!zls_checkpoint(&journal, world, NULL, NULL)) return false;
    if (!zls_restore(&restored, &journal) || !same_state(world, &restored)) return false;
    *world = restored;
    return true;
}

static bool run_demo(void)
{
    zls_world world;
    if (!neighborhood_init(&world)) return false;
    show_neighborhood(&world, "Morning at home");
    if (!zls_advance_minutes(&world, NEIGHBOR_COMMUTE - NEIGHBOR_START)) return false;
    show_neighborhood(&world, "Morning commute");
    if (!replay_six_hours(&world)) return false;
    show_neighborhood(&world, "Six-hour catch-up matches minute-by-minute replay");
    if (!zls_advance_minutes(&world, NEIGHBOR_MARKET - NEIGHBOR_COMMUTE - NEIGHBOR_CATCHUP))
        return false;
    show_neighborhood(&world, "Customers have shopped and wages have been paid");
    if (!zls_advance_minutes(&world, NEIGHBOR_EVENING - NEIGHBOR_MARKET)) return false;
    show_neighborhood(&world, "After conversations in the plaza");
    if (!zls_advance_minutes(&world, NEIGHBOR_END - NEIGHBOR_EVENING)) return false;
    if (!restore_world(&world)) return false;
    show_neighborhood(&world, "Restored district matches the saved state");
    return true;
}

int main(void)
{
    if (run_demo()) return 0;
    fputs("Neighborhood replay, checkpoint, or simulation failed.\n", stderr);
    return 1;
}
