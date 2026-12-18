/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zbuildingedit/zbuildingedit.h"

static zbe_building house, entries[20], before, middle, finished, saved_entries[20];
static zbe_history history;
static const zbe_stair stairs = {0, 1, 1, ZBE_STAIR, 1, 3, 2, 5};
static const zbe_opening front = {1, ZBE_SOUTH, ZBE_DOOR, 1, 1, 2, 0};
static const zbe_opening living = {2, ZBE_WEST, ZBE_ARCHWAY, 2, 1, 2, 0};
static const zbe_opening kitchen = {1, ZBE_EAST, ZBE_DOOR, 7, 1, 2, 0};
static const zbe_opening bath = {1, ZBE_EAST, ZBE_DOOR, 4, 1, 2, 0};
static const zbe_opening picture = {2, ZBE_SOUTH, ZBE_WINDOW, 2, 2, 1, 1};
static const zbe_opening back = {3, ZBE_NORTH, ZBE_WINDOW, 2, 2, 1, 1};

static zbe_report report(const zbe_building *b)
{
    zbe_report out;
    assert(zbe_validate(b, &out));
    return out;
}

static double room_area(const zbe_room *r)
{
    return (r->x1 - r->x0) * (r->z1 - r->z0);
}

static void init(unsigned stories, size_t capacity)
{
    assert(zbe_init(&house, 12, 10, 3, stories, ZBE_GABLE, 1));
    assert(zbe_history_init(&history, &house, entries, capacity));
}

static uint64_t author_house(void)
{
    init(2, 20);
    double original = room_area(&house.floors[0].rooms[0]);
    assert(zbe_split_room(&house, &history, 0, 1, ZBE_X, 4, 2, ZBE_LIVING));
    assert(zbe_split_room(&house, &history, 0, 2, ZBE_Z, 6, 3, ZBE_KITCHEN));
    const zbe_room *rooms = house.floors[0].rooms;
    assert(room_area(&rooms[0]) + room_area(&rooms[1]) + room_area(&rooms[2]) == original);
    assert(zbe_set_room_usage(&house, &history, 1, 1, ZBE_BEDROOM));
    assert(zbe_split_room(&house, &history, 1, 1, ZBE_X, 8, 2, ZBE_BATH));
    assert(zbe_place_opening(&house, &history, 0, &front));
    assert(zbe_place_opening(&house, &history, 0, &living));
    assert(zbe_place_opening(&house, &history, 1, &bath));
    assert(zbe_place_opening(&house, &history, 0, &picture));
    assert(zbe_place_opening(&house, &history, 0, &back));

    memcpy(&before, &house, sizeof house);
    assert(zbe_add_stair(&house, &history, &stairs));
    zbe_report incomplete = report(&house);
    assert(!incomplete.valid && incomplete.unreachable_rooms == 1);
    assert(incomplete.reachable_rooms == 4);
    memcpy(&middle, &house, sizeof house);

    assert(zbe_place_opening(&house, &history, 0, &kitchen));
    zbe_report out = report(&house);
    assert(out.valid && out.unreachable_rooms == 0 && out.reachable_rooms == 5);
    assert(out.floor_area_m2 == 240 && out.exterior_wall_area_m2 == 264);
    assert(out.glazing_ratio == 2.0 / 264.0 + 2.0 / 264.0);
    assert(out.door_count == 3 && out.window_count == 2);
    memcpy(&finished, &house, sizeof house);
    return out.digest;
}

typedef enum { OPENING, SPLIT, CONNECTOR, STORIES, INIT } operation;
typedef struct {
    operation op;
    unsigned floor;
    double value;
    const zbe_opening *opening;
    const zbe_stair *connector;
} invalid_edit;

static bool try_invalid(invalid_edit edit)
{
    switch (edit.op) {
    case OPENING: return zbe_place_opening(&house, &history, edit.floor, edit.opening);
    case SPLIT: return zbe_split_room(&house, &history, edit.floor, 1, ZBE_Z, edit.value,
                                     20, ZBE_OFFICE);
    case CONNECTOR: return zbe_add_stair(&house, &history, edit.connector);
    case STORIES: return zbe_set_stories(&house, &history, edit.floor);
    case INIT: return zbe_init(&house, edit.value, 10, 3, edit.floor, ZBE_FLAT, 1);
    }
    return false;
}

static void reject_edits(void)
{
    const zbe_opening overlap = {1, ZBE_SOUTH, ZBE_WINDOW, 1, 1, 1, 0.5};
    const zbe_opening opposite = {2, ZBE_WEST, ZBE_WINDOW, 2, 1, 1, 0.5};
    const zbe_opening corner = {1, ZBE_SOUTH, ZBE_WINDOW, 3, 2, 1, 1};
    const zbe_opening nan = {1, ZBE_SOUTH, ZBE_WINDOW, 1, NAN, 1, 0};
    const zbe_opening inf = {1, ZBE_SOUTH, ZBE_WINDOW, 2.5, 1, INFINITY, 0};
    const zbe_opening junction = {1, ZBE_EAST, ZBE_DOOR, 5.5, 1, 2, 0};
    const zbe_stair bad_landing = {0, 1, 1, ZBE_ELEVATOR, 3, 7, 1, 2};
    const zbe_stair bad_floor = {1, 1, 1, ZBE_STAIR, 1, 3, 2, 5};
    const invalid_edit invalid[] = {
        {OPENING, 0, 0, &overlap, NULL}, {OPENING, 0, 0, &opposite, NULL},
        {OPENING, 0, 0, &corner, NULL}, {OPENING, 0, 0, &nan, NULL},
        {OPENING, 0, 0, &inf, NULL}, {OPENING, 0, 0, NULL, NULL},
        {OPENING, 2, 0, &front, NULL}, {OPENING, 0, 0, &junction, NULL},
        {SPLIT, 0, 0.5, NULL, NULL}, {SPLIT, 0, NAN, NULL, NULL},
        {SPLIT, 0, 2.5, NULL, NULL}, {SPLIT, 32, 5, NULL, NULL},
        {CONNECTOR, 0, 0, NULL, NULL}, {CONNECTOR, 0, 0, NULL, &bad_landing},
        {CONNECTOR, 0, 0, NULL, &bad_floor}, {STORIES, 0, 0, NULL, NULL},
        {STORIES, 33, 0, NULL, NULL}, {INIT, 2, NAN, NULL, NULL},
        {INIT, 2, INFINITY, NULL, NULL}
    };
    memcpy(saved_entries, entries, sizeof entries);
    size_t cursor = history.cursor, count = history.count;
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i) {
        assert(!try_invalid(invalid[i]));
        assert(!memcmp(&house, &finished, sizeof house));
        assert(!memcmp(entries, saved_entries, sizeof entries));
        assert(history.cursor == cursor && history.count == count);
    }
    assert(!zbe_place_opening(NULL, &history, 0, &front));
    assert(!zbe_add_stair(&house, NULL, &stairs));
    assert(!zbe_validate(&house, NULL));
    assert(!memcmp(&house, &finished, sizeof house));
}

static void replay(uint64_t digest)
{
    assert(zbe_undo(&house, &history));
    assert(!memcmp(&house, &middle, sizeof house));
    assert(report(&house).digest == report(&middle).digest);
    assert(zbe_undo(&house, &history));
    assert(!memcmp(&house, &before, sizeof house));
    assert(report(&house).digest == report(&before).digest);
    assert(zbe_redo(&house, &history));
    assert(!memcmp(&house, &middle, sizeof house));
    assert(zbe_redo(&house, &history));
    assert(!memcmp(&house, &finished, sizeof house));
    assert(report(&house).digest == digest);
    assert(!zbe_redo(&house, &history));
}

static void reject_malformed(void)
{
    zbe_report out;
    memcpy(&house, &finished, sizeof house);
    house.floors[0].rooms[1].x0 = 3;
    assert(!zbe_validate(&house, &out) && out.digest == 0 && !out.valid);
    memcpy(&house, &finished, sizeof house);
    house.floors[1].rooms[1].x1 = 13;
    assert(!zbe_validate(&house, &out));
    memcpy(&house, &finished, sizeof house);
    house.floors[0].rooms[1].x1 = 11;
    assert(!zbe_validate(&house, &out));
    memcpy(&house, &finished, sizeof house);
    house.floors[0].opening_count = ZBE_MAX_OPENINGS + 1;
    assert(!zbe_validate(&house, &out));
    assert(!zbe_validate(NULL, &out));
}

static void floors_and_capacity(void)
{
    init(1, 4);
    assert(zbe_set_stories(&house, &history, 32));
    const zbe_stair lift = {0, 1, 1, ZBE_ELEVATOR, 6, 8, 1, 3};
    const zbe_opening side = {1, ZBE_WEST, ZBE_DOOR, 1, 1, 2, 0};
    assert(zbe_add_stair(&house, &history, &lift));
    assert(zbe_place_opening(&house, &history, 0, &side));
    assert(report(&house).unreachable_rooms == 30);
    memcpy(&before, &house, sizeof house);
    assert(zbe_set_stories(&house, &history, 1));
    assert(house.stair_count == 0 && report(&house).valid);
    memcpy(&middle, &house, sizeof house);
    assert(!zbe_set_stories(&house, &history, 2));
    assert(!memcmp(&house, &middle, sizeof house));
    assert(zbe_undo(&house, &history));
    assert(!memcmp(&house, &before, sizeof house));
    const zbe_opening far = {1, ZBE_SOUTH, ZBE_WINDOW, 8, 1, 1, 1};
    assert(zbe_place_opening(&house, &history, 0, &far));
    assert(!zbe_redo(&house, &history));
    memcpy(&finished, &house, sizeof house);
    assert(history.cursor == 4 && history.count == 4 && history.capacity == 4);
    assert(!zbe_place_opening(&house, &history, 0, &front));
    assert(history.cursor == 4 && history.count == 4 && history.capacity == 4);
    assert(memcmp(&house, &finished, sizeof house) == 0);
    assert(!zbe_split_room(&house, &history, 0, 1, ZBE_Z, 5, 9, ZBE_OFFICE));
    assert(history.cursor == 4 && history.count == 4 && history.capacity == 4);
    assert(memcmp(&house, &finished, sizeof house) == 0);
    assert(house.story_count == 32 && house.stair_count == 1);

    assert(zbe_history_init(&history, &house, entries, 4));
    assert(zbe_place_opening(&house, &history, 0, &front));
    assert(zbe_undo(&house, &history));
    assert(memcmp(&house, &finished, sizeof house) == 0);
    assert(zbe_split_room(&house, &history, 0, 1, ZBE_Z, 5, 9, ZBE_OFFICE));
}

static void relocate(void)
{
    init(2, 8);
    const zbe_opening far = {1, ZBE_SOUTH, ZBE_DOOR, 8, 1, 2, 0};
    const zbe_stair lift = {0, 1, 1, ZBE_ELEVATOR, 7, 9, 1, 3};
    assert(zbe_place_opening(&house, &history, 0, &far));
    assert(zbe_add_stair(&house, &history, &lift));
    assert(zbe_split_room(&house, &history, 0, 1, ZBE_X, 6, 2, ZBE_OFFICE));
    assert(house.floors[0].openings[0].room_id == 2);
    assert(house.floors[0].openings[0].offset_m == 2);
    assert(house.stairs[0].lower_room_id == 2 && report(&house).reachable_rooms == 2);
}

static void rounded_endpoints(void)
{
    assert(zbe_init(&house, 1, 1, 1, 1, ZBE_FLAT, 0.5));
    assert(zbe_history_init(&history, &house, entries, 1));
    const zbe_opening wide = {1, ZBE_WEST, ZBE_WINDOW, 0x1.fffffffffffffp-1, 0x1p-52, 0.5, 0};
    const zbe_opening tall = {1, ZBE_WEST, ZBE_WINDOW, 0, 0.5, 0x1p-52, 0x1.fffffffffffffp-1};
    memcpy(&before, &house, sizeof house);
    assert(!zbe_place_opening(&house, &history, 0, &wide));
    assert(!zbe_place_opening(&house, &history, 0, &tall));
    assert(!memcmp(&house, &before, sizeof house) && history.count == 0);

    assert(zbe_init(&house, 2, 2, 1, 1, ZBE_FLAT, 0.5));
    assert(zbe_history_init(&history, &house, entries, 4));
    assert(zbe_split_room(&house, &history, 0, 1, ZBE_X, 1, 2, ZBE_LIVING));
    assert(zbe_split_room(&house, &history, 0, 2, ZBE_Z, 1, 3, ZBE_HALLWAY));
    const zbe_opening junction = {1, ZBE_EAST, ZBE_DOOR, 0x1.fffffffffffffp-1, 0x1p-52, 0.5, 0};
    const zbe_opening north = {1, ZBE_WEST, ZBE_DOOR, 1, 0.5, 0.5, 0};
    const zbe_opening clash = {1, ZBE_WEST, ZBE_DOOR, 0x1.fffffffffffffp-1, 0x1p-52, 0.5, 0};
    assert(zbe_place_opening(&house, &history, 0, &north));
    memcpy(&before, &house, sizeof house);
    assert(!zbe_place_opening(&house, &history, 0, &junction));
    assert(!zbe_place_opening(&house, &history, 0, &clash));
    assert(!memcmp(&house, &before, sizeof house) && history.count == 3);
}

static void interior_window_egress(void)
{
    init(1, 8);
    const zbe_opening window = {1, ZBE_EAST, ZBE_WINDOW, 2, 1, 1, 1};
    assert(zbe_split_room(&house, &history, 0, 1, ZBE_X, 4, 2, ZBE_LIVING));
    assert(zbe_place_opening(&house, &history, 0, &front));
    assert(zbe_place_opening(&house, &history, 0, &window));
    zbe_report out = report(&house);
    assert(!out.valid && out.reachable_rooms == 1 && out.unreachable_rooms == 1);
    assert(zbe_undo(&house, &history));
    assert(zbe_place_opening(&house, &history, 0, &living));
    assert(report(&house).reachable_rooms == 2);
}

static void exterior_egress_seeds(void)
{
    init(2, 8);
    const zbe_opening arch = {1, ZBE_NORTH, ZBE_ARCHWAY, 1, 1, 2, 0};
    assert(zbe_add_stair(&house, &history, &stairs));
    assert(zbe_place_opening(&house, &history, 1, &front));
    zbe_report out = report(&house);
    assert(!out.valid && out.reachable_rooms == 0 && out.unreachable_rooms == 2);
    assert(zbe_undo(&house, &history));
    assert(zbe_place_opening(&house, &history, 0, &arch));
    out = report(&house);
    assert(!out.valid && out.reachable_rooms == 0 && out.unreachable_rooms == 2);
    assert(zbe_place_opening(&house, &history, 0, &front));
    assert(report(&house).reachable_rooms == 2);
}

static void assert_invalid_room_edit_unchanged(void)
{
    assert(memcmp(&house, &before, sizeof house) == 0);
    assert(memcmp(entries, saved_entries, sizeof entries) == 0);
    assert(history.cursor == 1 && history.count == 2);
}

static void reject_invalid_room_edits(void)
{
    init(1, 8);
    assert(zbe_split_room(&house, &history, 0, 1, ZBE_X, 4, 2, ZBE_LIVING));
    assert(zbe_set_room_usage(&house, &history, 0, 1, ZBE_OFFICE));
    assert(zbe_undo(&house, &history));
    memcpy(&before, &house, sizeof house);
    memcpy(saved_entries, entries, sizeof entries);

    const zbe_usage invalid_usage = (zbe_usage)(ZBE_HALLWAY + 1);
    assert(!zbe_split_room(&house, &history, 0, 1, ZBE_Z, 5, 2, ZBE_OFFICE));
    assert_invalid_room_edit_unchanged();
    assert(!zbe_set_room_usage(&house, &history, 0, 1, invalid_usage));
    assert_invalid_room_edit_unchanged();
    assert(!zbe_split_room(&house, &history, 0, 1, ZBE_Z, 5, 3, invalid_usage));
    assert_invalid_room_edit_unchanged();
}

int main(void)
{
    uint64_t digest = author_house();
    assert(digest == UINT64_C(0x32538b106730b49f));
    reject_edits();
    replay(digest);
    reject_malformed();
    floors_and_capacity();
    relocate();
    rounded_endpoints();
    interior_window_egress();
    exterior_egress_seeds();
    reject_invalid_room_edits();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
