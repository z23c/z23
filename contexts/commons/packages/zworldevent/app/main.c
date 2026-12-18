/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <zworldevent/zworldevent.h>

#include <inttypes.h>
#include <stdio.h>

#define MINUTE UINT64_C(60000)
#define HOUR (60 * MINUTE)

enum district_event { SHOP, BRIDGE_ONE, BRIDGE_TWO, STORM, FESTIVAL, SALE, DISTRICT_EVENTS };

static enum zcontract_err district_init(zweb_scheduler *world,
                                        zcontract_handle events[DISTRICT_EVENTS])
{
    zweb_spec specs[DISTRICT_EVENTS] = {
        [SHOP] = {
            .start = 8 * HOUR, .duration = 10 * HOUR, .period = 24 * HOUR,
            .phases = 1, .archetype = ZWEB_BUSINESS_HOURS, .scope = ZWEB_LOCAL
        },
        [BRIDGE_ONE] = {
            .center = {4, 0, 0}, .start = 11 * HOUR, .duration = 2 * HOUR,
            .phases = 2, .archetype = ZWEB_CONSTRUCTION_PHASE, .scope = ZWEB_LOCAL
        },
        [BRIDGE_TWO] = {
            .center = {4, 0, 0}, .start = 12 * HOUR, .duration = 4 * HOUR,
            .phases = 1, .archetype = ZWEB_CONSTRUCTION_PHASE, .scope = ZWEB_LOCAL
        },
        [STORM] = {
            .center = {10, 10, 0}, .radius = 3, .start = 11 * HOUR, .duration = 4 * HOUR,
            .phases = 2, .archetype = ZWEB_WEATHER_SHIFT, .scope = ZWEB_REGIONAL
        },
        [FESTIVAL] = {
            .center = {0, 1, 0}, .start = 18 * HOUR, .duration = 4 * HOUR,
            .phases = 1, .archetype = ZWEB_FESTIVAL, .scope = ZWEB_LOCAL
        },
        [SALE] = {
            .start = 10 * HOUR, .duration = 8 * HOUR,
            .phases = 1, .archetype = ZWEB_EMERGENT_INTERACTION, .scope = ZWEB_LOCAL
        }
    };

    enum zcontract_err rc = zweb_init(world, 0);
    for (size_t i = 0; rc == ZCONTRACT_OK && i < DISTRICT_EVENTS; ++i) {
        if (i == BRIDGE_TWO)
            specs[i].prerequisite = events[BRIDGE_ONE];
        rc = zweb_schedule(world, &specs[i], &events[i]);
    }
    return rc;
}

static enum zcontract_err district_replay(zweb_scheduler *world,
                                          const zcontract_handle events[DISTRICT_EVENTS])
{
    enum zcontract_err rc = zweb_fast_forward(world, 12 * HOUR);
    if (rc == ZCONTRACT_OK)
        rc = zweb_fast_forward(world, 14 * HOUR);
    if (rc == ZCONTRACT_OK)
        rc = zweb_cancel(world, events[SALE]);
    if (rc == ZCONTRACT_OK)
        rc = zweb_fast_forward(world, 36 * HOUR);
    return rc;
}

int main(void)
{
    zweb_scheduler world;
    zcontract_handle events[DISTRICT_EVENTS];
    uint64_t digest;
    enum zcontract_err rc = district_init(&world, events);

    if (rc == ZCONTRACT_OK)
        rc = district_replay(&world, events);
    if (rc == ZCONTRACT_OK)
        rc = zweb_digest(&world, &digest);
    if (rc != ZCONTRACT_OK) {
        fprintf(stderr, "World event replay failed (%d)\n", rc);
        return 1;
    }
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
