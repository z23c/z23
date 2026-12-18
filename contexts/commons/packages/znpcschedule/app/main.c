/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znpcschedule/znpcschedule.h"

#include <stdio.h>

int main(void)
{
    const zns_block blocks[] = {
        {0, 25200, 1, 0, 0, ZNS_SLEEP, ZNS_ALL_DAYS, 10, false},
        {25200, 27000, 2, 1800, 0, ZNS_COMMUTE, ZNS_ALL_DAYS, 10, true},
        {27000, 61200, 2, 0, 0, ZNS_WORK, ZNS_ALL_DAYS, 10, false},
        {61200, 75600, 3, 900, 0, ZNS_LEISURE, ZNS_ALL_DAYS, 10, true},
        {75600, 25200, 1, 0, 0, ZNS_SLEEP, ZNS_ALL_DAYS, 10, false}
    };
    const zns_schedule schedule = {blocks, sizeof blocks / sizeof *blocks, 4};
    zns_state commute;
    zns_state storm;
    if (zns_eval(&schedule, 42, 26100, ZNS_WEATHER_NONE, NULL, 0, &commute) != ZNS_OK)
        return 1;
    if (zns_eval(&schedule, 42, 64800, ZNS_WEATHER_SEVERE_STORM,
                 NULL, 0, &storm) != ZNS_OK)
        return 1;
    printf("commute origin=%u destination=%u progress=%.3f next=%d\n",
           commute.origin_location_id, commute.destination_location_id,
           commute.transit_progress, commute.next_activity_kind);
    printf("storm activity=%d location=%u sheltered=%d\n",
           storm.activity_kind, storm.location_id, storm.weather_sheltered);
    return 0;
}
