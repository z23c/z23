/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "znpcschedule/znpcschedule.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define COUNT(a) (sizeof (a) / sizeof *(a))
enum { HOME = 1, WORK = 2, PARK = 3, MARKET = 4, COMMUNITY = 5, SHELTER = 6 };

#include "test_edges.h"

static zns_block city_blocks[] = {
    {0, 25200, HOME, 0, 0, ZNS_SLEEP, ZNS_ALL_DAYS, 10, false},
    {25200, 27000, WORK, 1800, 0, ZNS_COMMUTE, ZNS_WEEKDAYS, 10, true},
    {27000, 61200, WORK, 0, 0, ZNS_WORK, ZNS_WEEKDAYS, 10, false},
    {61200, 75600, PARK, 900, 0, ZNS_LEISURE, ZNS_WEEKDAYS, 10, true},
    {25200, 32400, HOME, 0, 0, ZNS_MEAL, ZNS_WEEKEND, 10, false},
    {32400, 39600, MARKET, 0, 0, ZNS_SHOP, ZNS_WEEKEND, 10, true},
    {39600, 64800, PARK, 0, 0, ZNS_LEISURE, ZNS_WEEKEND, 10, true},
    {64800, 75600, COMMUNITY, 0, 0, ZNS_SOCIAL, ZNS_WEEKEND, 10, false},
    {75600, 25200, HOME, 0, 0, ZNS_SLEEP, ZNS_ALL_DAYS, 10, false}
};
static const zns_schedule city = {city_blocks, COUNT(city_blocks), SHELTER};

static zns_state at(const zns_schedule *schedule, uint64_t id, unsigned day, double sec)
{
    zns_state state;
    assert(zns_eval(schedule, id, day * 86400.0 + sec, 0, NULL, 0, &state) == ZNS_OK);
    return state;
}

static zns_override festival(uint8_t priority)
{
    return (zns_override){
        .block = {43200, 46800, PARK, 0, 0, ZNS_EVENT, ZNS_MONDAY, priority, false},
        .target_location_id = ZNS_LOCATION_ANY
    };
}

static size_t query(const zns_resident people[], size_t count, uint32_t location,
                    double time, uint32_t weather, size_t capacity)
{
    uint64_t ids[32];
    zns_state states[32];
    size_t total = 99, returned = 99;
    zns_err error = zns_query_location(people, count, location, time, weather,
                                       NULL, 0, ids, states, capacity, &total, &returned);
    assert(error == (total > capacity ? ZNS_CAPACITY : ZNS_OK));
    assert(returned == (total < capacity ? total : capacity));
    for (size_t i = 0; i < returned; ++i)
        assert(ids[i] != 0 && states[i].time_until_next_sec >= 0);
    return total;
}

static void daily_routines(void)
{
    zns_resident people[32];
    zns_state states[32];
    uint64_t digest = ZNS_FNV_OFFSET;
    size_t returned;
    for (size_t i = 0; i < COUNT(people); ++i)
        people[i] = (zns_resident){1000 + i, &city};
    for (unsigned hour = 0; hour < 24; ++hour) {
        for (size_t i = 0; i < COUNT(people); ++i) {
            zns_state state = at(&city, people[i].resident_id, 0, hour * 3600.0);
            digest = zns_state_digest(&state, digest);
        }
    }
    printf("znpcschedule golden %016" PRIx64 "\n", digest);
    fflush(stdout);
    assert(digest == UINT64_C(0x508567aaaf4f2425));
    assert(zns_step_cohort(people, 32, 43200, 0, NULL, 0, states, 32, &returned) == ZNS_OK);
    assert(returned == 32);
    double previous = -1;
    for (uint32_t sec = 25200; sec < 27000; sec += 60) {
        zns_state state = at(&city, 1000, 0, sec);
        assert(state.activity_kind == ZNS_COMMUTE && state.in_transit);
        assert(state.origin_location_id == HOME && state.destination_location_id == WORK);
        assert(state.transit_progress >= previous && state.transit_progress <= 1);
        previous = state.transit_progress;
    }
    assert(previous > 0.96 && at(&city, 1000, 0, 27000).activity_kind == ZNS_WORK);
    assert(!at(&city, 1000, 0, 27000).in_transit);
    assert(at(&city, 1000, 0, 26100).next_activity_kind == ZNS_WORK);
    assert(at(&city, 1000, 0, 26100).time_until_next_sec == 900);
    assert(query(people, 32, WORK, 43200, 0, 8) == 32);
    assert(query(people, 32, WORK, 43200, 0, 32) == 32);
    assert(at(&city, 1000, 0, 64800).activity_kind == ZNS_LEISURE);
    assert(at(&city, 1000, 0, 82800).activity_kind == ZNS_SLEEP);
    assert(at(&city, 1000, 1, 23400).activity_kind == ZNS_SLEEP);
    assert(at(&city, 1000, 1, 23400).location_id == HOME);
    assert(query(people, 32, WORK, 6 * 86400.0 + 43200, 0, 32) == 0);
    assert(query(people, 32, MARKET, 6 * 86400.0 + 36000, 0, 32) == 32);
    assert(query(people, 32, PARK, 6 * 86400.0 + 43200, 0, 32) == 32);
    assert(at(&city, 1000, 6, 68400).activity_kind == ZNS_SOCIAL);
    const double boundaries[] = {0, 59, 60, 25199, 25200, 26999, 27000,
                                 61199, 61200, 75599, 75600, 86399};
    for (size_t i = 0; i < COUNT(boundaries); ++i)
        assert(at(&city, 1000, 0, boundaries[i]).time_until_next_sec >= 0);
}

static void jitter_storm_and_overrides(void)
{
    zns_block blocks[] = {
        {75600, 25200, HOME, 0, 0, ZNS_SLEEP, ZNS_ALL_DAYS, 10, false},
        {0, 25200, HOME, 0, 0, ZNS_SLEEP, ZNS_ALL_DAYS, 10, false},
        {25200, 61200, WORK, 1800, 300, ZNS_WORK, ZNS_WEEKDAYS, 10, false},
        {61200, 75600, PARK, 0, 0, ZNS_LEISURE, ZNS_WEEKDAYS, 10, true}
    };
    zns_schedule schedule = {blocks, COUNT(blocks), SHELTER};
    int32_t a = zns_jitter(11, 1, 2, 300), b = zns_jitter(22, 1, 2, 300);
    assert(a != b && a >= -300 && a <= 300 && b >= -300 && b <= 300);
    double arrival_a = 27000.0 + a, arrival_b = 27000.0 + b;
    zns_state first = at(&schedule, 11, 1, arrival_a);
    zns_state second = at(&schedule, 22, 1, arrival_b);
    zns_state repeated = at(&schedule, 11, 1, arrival_a);
    assert(first.activity_kind == ZNS_WORK && !first.in_transit);
    assert(second.activity_kind == ZNS_WORK && arrival_a != arrival_b);
    assert(!memcmp(&first, &repeated, sizeof first));
    assert(at(&schedule, 11, 1, arrival_a - 1).in_transit);
    assert(zns_jitter(11, 1, 2, 300) == a);

    zns_block keeper_blocks[COUNT(city_blocks)];
    memcpy(keeper_blocks, city_blocks, sizeof keeper_blocks);
    keeper_blocks[6].location_id = MARKET;
    keeper_blocks[6].activity_kind = ZNS_SHOP;
    keeper_blocks[6].outdoor_flag = false;
    zns_schedule keeper = {keeper_blocks, COUNT(keeper_blocks), SHELTER};
    zns_resident people[] = {{1, &city}, {2, &city}, {3, &keeper}};
    double noon = 6 * 86400.0 + 43200;
    zns_state clear = at(&city, 1, 6, 43200);
    const uint32_t storms[] = {ZNS_WEATHER_HEAVY_RAIN, ZNS_WEATHER_SEVERE_STORM};
    for (size_t i = 0; i < COUNT(storms); ++i) {
        zns_state sheltered;
        assert(zns_eval(&city, 1, noon, storms[i], NULL, 0, &sheltered) == ZNS_OK);
        assert(sheltered.activity_kind == ZNS_SHELTER && sheltered.weather_sheltered);
        assert(sheltered.location_id == SHELTER && !sheltered.in_transit);
        assert(query(people, 3, SHELTER, noon, storms[i], 3) == 2);
        assert(query(people, 3, MARKET, noon, storms[i], 3) == 1);
        assert(query(people, 3, PARK, noon, storms[i], 3) == 0);
        zns_state restored = at(&city, 1, 6, 43200);
        assert(!memcmp(&clear, &restored, sizeof clear));
    }
    zns_block original[COUNT(city_blocks)];
    memcpy(original, city_blocks, sizeof original);
    zns_override override = festival(9);
    zns_state state;
    assert(zns_eval(&city, 1, 43200, 0, &override, 1, &state) == ZNS_OK);
    assert(state.activity_kind == ZNS_WORK);
    override = festival(20);
    assert(zns_eval(&city, 1, 43200, 0, &override, 1, &state) == ZNS_OK);
    assert(state.activity_kind == ZNS_EVENT && state.location_id == PARK);
    assert(state.override_index == 0 && state.block_index == ZNS_INDEX_NONE);
    override.target_location_id = WORK;
    override.block.location_id = SHELTER;
    override.block.activity_kind = ZNS_SHELTER;
    assert(zns_eval(&city, 1, 43200, 0, &override, 1, &state) == ZNS_OK);
    assert(state.activity_kind == ZNS_SHELTER);
    zns_override pair[] = {festival(20), override};
    pair[1].block.priority = 21;
    assert(zns_eval(&city, 1, 43200, 0, pair, 2, &state) == ZNS_OK);
    assert(state.activity_kind == ZNS_SHELTER && state.override_index == 1);
    assert(!memcmp(original, city_blocks, sizeof original));
}

typedef struct {
    zns_schedule schedule;
    zns_block blocks[COUNT(city_blocks)];
    zns_override overrides[1];
    size_t count;
} destination;

static void decode_rejects(const uint8_t *data, size_t size)
{
    destination value, before;
    memset(&value, 0, sizeof value);
    value.schedule = (zns_schedule){value.blocks, 2, 42};
    value.count = 77;
    memcpy(&before, &value, sizeof value);
    assert(zns_deserialize(&value.schedule, value.blocks, COUNT(value.blocks),
                           value.overrides, 1, &value.count, data, size) != ZNS_OK);
    assert(!memcmp(&value, &before, sizeof value));
}

static void persistence(void)
{
    zns_override override = festival(20);
    uint8_t data[512], again[512];
    size_t size = 0, second_size = 0, override_count = 0;
    assert(zns_serialized_size(&city, 1, &size) == ZNS_OK);
    assert(size == ZNS_HEADER_BYTES + COUNT(city_blocks) * ZNS_BLOCK_BYTES + ZNS_OVERRIDE_BYTES);
    assert(zns_serialize(&city, &override, 1, data, sizeof data, &size) == ZNS_OK);
    zns_block blocks[COUNT(city_blocks)] = {0};
    zns_override overrides[1] = {0};
    zns_schedule restored = {0};
    assert(zns_deserialize(&restored, blocks, COUNT(blocks), overrides, 1,
                           &override_count, data, size) == ZNS_OK);
    assert(restored.block_count == city.block_count && override_count == 1);
    assert(restored.shelter_location_id == SHELTER);
    assert(!memcmp(blocks, city_blocks, sizeof blocks));
    assert(!memcmp(overrides, &override, sizeof overrides));
    assert(zns_serialize(&restored, overrides, 1, again, sizeof again, &second_size) == ZNS_OK);
    assert(size == second_size && !memcmp(data, again, size));
    for (size_t cut = 0; cut < size; ++cut)
        decode_rejects(data, cut);
    for (size_t i = 0; i < size; ++i) {
        data[i] ^= 1;
        decode_rejects(data, size);
        data[i] ^= 1;
    }
    data[size] = 0;
    decode_rejects(data, size + 1);

    zns_block invalid[7];
    for (size_t i = 0; i < COUNT(invalid); ++i)
        invalid[i] = city_blocks[2];
    invalid[0].start_sec = 86400;
    invalid[1].end_sec = 86400;
    invalid[2].day_mask = 0;
    invalid[3].day_mask = 128;
    invalid[4].activity_kind = (zns_activity)99;
    invalid[5].travel_duration_sec = 86400;
    invalid[6].punctuality_jitter_sec = 86400;
    for (size_t i = 0; i < COUNT(invalid); ++i) {
        zns_schedule bad = {&invalid[i], 1, SHELTER};
        zns_state state = at(&city, 1, 0, 43200), before = state;
        uint8_t bytes[64], original[64];
        size_t written = 55;
        memset(bytes, 0x5a, sizeof bytes);
        memcpy(original, bytes, sizeof bytes);
        assert(zns_eval(&bad, 1, 43200, 0, NULL, 0, &state) != ZNS_OK);
        assert(!memcmp(&state, &before, sizeof state));
        assert(zns_serialize(&bad, NULL, 0, bytes, sizeof bytes, &written) != ZNS_OK);
        assert(written == 55 && !memcmp(bytes, original, sizeof bytes));
    }
    const double times[] = {NAN, INFINITY, -INFINITY, -1};
    for (size_t i = 0; i < COUNT(times); ++i) {
        zns_state state = at(&city, 1, 0, 43200), before = state;
        assert(zns_eval(&city, 1, times[i], 0, NULL, 0, &state) == ZNS_OUT_OF_RANGE);
        assert(!memcmp(&state, &before, sizeof state));
    }
    zns_state null_state = at(&city, 1, 0, 43200), null_before = null_state;
    assert(zns_eval(NULL, 1, 43200, 0, NULL, 0, &null_state) == ZNS_INVALID_ARG);
    assert(zns_eval(&city, 1, 43200, 0, NULL, 0, NULL) == ZNS_INVALID_ARG);
    assert(zns_eval(&city, 1, 43200, 0, NULL, 1, &null_state) == ZNS_INVALID_ARG);
    assert(!memcmp(&null_state, &null_before, sizeof null_state));
    assert(zns_schedule_validate(NULL) == ZNS_INVALID_ARG);
    assert(zns_serialized_size(&city, 0, NULL) == ZNS_INVALID_ARG);
    assert(zns_serialize(&city, NULL, 0, NULL, 0, &size) == ZNS_INVALID_ARG);
    assert(zns_serialize(&city, NULL, 0, data, sizeof data, NULL) == ZNS_INVALID_ARG);
    decode_rejects(NULL, 0);
    union { zns_block block; uint8_t bytes[128]; } alias, alias_before;
    memset(&alias, 0, sizeof alias);
    alias.block = city_blocks[2];
    zns_schedule one = {&alias.block, 1, SHELTER};
    size_t written = 88;
    memcpy(&alias_before, &alias, sizeof alias);
    assert(zns_serialize(&one, NULL, 0, alias.bytes, sizeof alias.bytes, &written) == ZNS_ALIAS);
    assert(written == 88 && !memcmp(&alias, &alias_before, sizeof alias));
    uint8_t small[ZNS_HEADER_BYTES + ZNS_BLOCK_BYTES];
    zns_block single = city_blocks[2];
    one.blocks = &single;
    assert(zns_serialize(&one, NULL, 0, small, sizeof small, &written) == ZNS_OK);
    memcpy(alias.bytes, small, sizeof small);
    memcpy(&alias_before, &alias, sizeof alias);
    zns_schedule out = {0};
    assert(zns_deserialize(&out, &alias.block, 1, NULL, 0, &override_count,
                           alias.bytes, sizeof small) == ZNS_ALIAS);
    assert(!memcmp(&alias, &alias_before, sizeof alias));
}

int main(void)
{
    week_zero_overnight();
    week_zero_transit();
    cohort_gap();
    later_start_wins();
    override_jitter_independence();
    daily_routines();
    jitter_storm_and_overrides();
    persistence();
    puts("znpcschedule tests passed");
    return 0;
}
