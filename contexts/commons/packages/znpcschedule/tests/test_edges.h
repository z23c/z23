/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
static void check_overnight(const zns_schedule *schedule, double time, uint64_t day,
                             double next_delay)
{
    zns_state state;
    assert(zns_eval(schedule, 1, time, 0, NULL, 0, &state) == ZNS_OK);
    assert(state.activity_kind == ZNS_SLEEP && state.location_id == HOME);
    assert(state.day_index == day);
    assert(state.origin_location_id == HOME && !state.in_transit);
    assert(state.next_activity_kind == ZNS_SLEEP && state.next_location_id == HOME);
    assert(state.time_until_next_sec == next_delay);
}

static void week_zero_overnight(void)
{
    zns_block block = {75600, 25200, HOME, 0, 0, ZNS_SLEEP, ZNS_ALL_DAYS, 10, false};
    const zns_schedule schedule = {&block, 1, SHELTER};
    check_overnight(&schedule, 0, UINT64_MAX, 75600);
    check_overnight(&schedule, ZNS_WEEK_SECONDS, 6, 75600);
    block.day_mask = ZNS_SUNDAY;
    check_overnight(&schedule, 0, UINT64_MAX, 6 * ZNS_DAY_SECONDS + 75600);
    check_overnight(&schedule, ZNS_WEEK_SECONDS, 6, 6 * ZNS_DAY_SECONDS + 75600);
}

static void week_zero_transit(void)
{
    const zns_block blocks[] = {
        {61200, 75600, WORK, 0, 0, ZNS_WORK, ZNS_SUNDAY, 10, false},
        {75600, 25200, HOME, 14400, 0, ZNS_SLEEP, ZNS_SUNDAY, 10, false}
    };
    const zns_schedule schedule = {blocks, COUNT(blocks), SHELTER};
    const double times[] = {0, ZNS_WEEK_SECONDS};
    for (size_t i = 0; i < COUNT(times); ++i) {
        zns_state state;
        assert(zns_eval(&schedule, 1, times[i], 0, NULL, 0, &state) == ZNS_OK);
        assert(state.activity_kind == ZNS_COMMUTE && state.in_transit);
        assert(state.origin_location_id == WORK && state.destination_location_id == HOME);
        assert(state.next_activity_kind == ZNS_SLEEP && state.next_location_id == HOME);
        assert(state.time_until_next_sec == 3600 && state.transit_progress == 0.75);
    }
}

static void cohort_gap(void)
{
    const zns_block block = {0, 25200, HOME, 0, 0, ZNS_SLEEP, ZNS_MONDAY, 10, false};
    const zns_block late = {25200, 75600, WORK, 0, 0, ZNS_WORK, ZNS_MONDAY, 10, false};
    const zns_schedule schedules[] = {{&block, 1, SHELTER}, {&late, 1, SHELTER}};
    const zns_resident people[] = {{1, &schedules[0]}, {2, &schedules[1]}};
    zns_state states[COUNT(people)];
    unsigned char before[sizeof states];
    uint64_t ids[] = {99, 98};
    size_t total = 77, returned = 88;

    memset(states, 0x5a, sizeof states);
    memcpy(before, states, sizeof states);
    assert(zns_step_cohort(people, COUNT(people), 1, 0, NULL, 0, states,
                           COUNT(states), &returned) == ZNS_NOT_FOUND);
    assert(returned == 88 && memcmp(states, before, sizeof states) == 0);
    assert(zns_query_location(people, COUNT(people), HOME, 1, 0, NULL, 0, ids, states,
                              COUNT(states), &total, &returned) == ZNS_NOT_FOUND);
    assert(total == 77 && returned == 88);
    assert(ids[0] == 99 && ids[1] == 98 && memcmp(states, before, sizeof states) == 0);
}

static void later_start_wins(void)
{
    const zns_block blocks[] = {
        {0, 25200, HOME, 0, 0, ZNS_SLEEP, ZNS_MONDAY, 10, false},
        {12600, 25200, WORK, 0, 0, ZNS_WORK, ZNS_MONDAY, 10, false}
    };
    const zns_schedule schedule = {blocks, COUNT(blocks), SHELTER};
    zns_state state;
    assert(zns_eval(&schedule, 1, 12600, 0, NULL, 0, &state) == ZNS_OK);
    assert(state.block_index == 1 && state.activity_kind == ZNS_WORK);
}

static void override_jitter_independence(void)
{
    const zns_block blocks[] = {
        {12600, 21600, WORK, 1800, 300, ZNS_WORK, ZNS_MONDAY, 10, false},
        {0, 7200, HOME, 0, 0, ZNS_SLEEP, ZNS_MONDAY, 10, false}
    };
    const zns_schedule schedule = {blocks, COUNT(blocks), SHELTER};
    zns_override event = {blocks[0], WORK};
    event.block.location_id = PARK;
    event.block.activity_kind = ZNS_EVENT;
    event.block.priority = 11;

    unsigned different = 0;
    for (uint64_t id = 1; id <= 8; ++id) {
        zns_state base, over;
        assert(zns_eval(&schedule, id, 13500, 0, NULL, 0, &base) == ZNS_OK);
        assert(zns_eval(&schedule, id, 13500, 0, &event, 1, &over) == ZNS_OK);
        assert(base.in_transit && base.block_index == 0);
        assert(over.in_transit && over.override_index == 0);
        assert(base.time_until_next_sec == 900 + zns_jitter(id, 0, 0, 300));
        assert(over.time_until_next_sec >= 600 && over.time_until_next_sec <= 1200);
        different += base.time_until_next_sec != over.time_until_next_sec;
    }
    assert(different > 0);
}
