// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
// Guillotine (BSP) floor partition in integer millimetres, plus room roles.
#include "zbld_internal.h"

int32_t zbld_to_mm(double metres)
{
    return (int32_t)(metres * 1000.0 + 0.5);
}

double zbld_to_m(int32_t mm)
{
    return mm / 1000.0;
}

struct zbld_box zbld_box_of(const struct zbld_rect *r)
{
    return (struct zbld_box){zbld_to_mm(r->x0), zbld_to_mm(r->y0),
                             zbld_to_mm(r->x1), zbld_to_mm(r->y1)};
}

struct zbld_rect zbld_rect_of(struct zbld_box b)
{
    return (struct zbld_rect){zbld_to_m(b.x0), zbld_to_m(b.y0),
                              zbld_to_m(b.x1), zbld_to_m(b.y1)};
}

// splitmix64: a layout fingerprint source, not a secret generator.
static uint64_t next(uint64_t *state)
{
    uint64_t z = (*state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static enum zbld_status push(struct zbld_job *j, struct zbld_box box, uint32_t floor,
                             enum zbld_role role)
{
    struct zbld_building *b = j->b;
    if (b->room_count >= b->store.room_cap || b->room_count >= ZBLD_MAX_ROOMS)
        return ZBLD_NO_CAPACITY;
    b->store.rooms[b->room_count++] = (struct zbld_room){zbld_rect_of(box), floor, role};
    return ZBLD_OK;
}

// A side over the maximum must split; a long thin room splits when it can.
static bool wants_split(const struct zbld_job *j, struct zbld_box box, bool *along_x)
{
    int32_t w = box.x1 - box.x0, d = box.y1 - box.y0;
    *along_x = w >= d;
    int32_t longer = *along_x ? w : d, shorter = *along_x ? d : w;
    if (longer > j->hi)
        return true;
    return longer >= 2 * j->lo && 2 * longer > 3 * shorter;
}

// Both halves keep at least lo, because a split side is at least 2 * lo.
static enum zbld_status subdivide(struct zbld_job *j, uint32_t index)
{
    for (;;) {
        struct zbld_room *room = &j->b->store.rooms[index];
        struct zbld_box box = zbld_box_of(&room->area);
        bool along_x;
        if (!wants_split(j, box, &along_x))
            return ZBLD_OK;
        int32_t from = along_x ? box.x0 : box.y0, to = along_x ? box.x1 : box.y1;
        uint64_t span = (uint64_t)(to - from - 2 * j->lo) + 1;
        int32_t cut = from + j->lo + (int32_t)(next(&j->rng) % span);
        struct zbld_box rest = box;
        if (along_x)
            box.x1 = rest.x0 = cut;
        else
            box.y1 = rest.y0 = cut;
        enum zbld_status status = push(j, rest, room->floor, room->role);
        if (status != ZBLD_OK)
            return status;
        room->area = zbld_rect_of(box);
    }
}

// Multi-floor plans reserve the same back-left stairwell on every floor.
enum zbld_status zbld_layout_floor(struct zbld_job *j, uint32_t floor)
{
    uint32_t first = j->b->room_count;
    struct zbld_box whole = {0, 0, j->width, j->depth};
    enum zbld_status status;
    if (j->b->params.floors > 1) {
        int32_t back = j->depth - j->stair_d;
        status = push(j, (struct zbld_box){0, back, j->stair_w, j->depth}, floor,
                      ZBLD_STAIRWELL);
        if (status == ZBLD_OK)
            status = push(j, (struct zbld_box){j->stair_w, back, j->width, j->depth},
                          floor, ZBLD_BEDROOM);
        whole.y1 = back;
        ++first;
    } else {
        status = ZBLD_OK;
    }
    if (status == ZBLD_OK)
        status = push(j, whole, floor, ZBLD_BEDROOM);
    for (uint32_t i = first; status == ZBLD_OK && i < j->b->room_count; ++i)
        status = subdivide(j, i);
    return status;
}

static int64_t area_of(const struct zbld_room *r)
{
    struct zbld_box b = zbld_box_of(&r->area);
    return (int64_t)(b.x1 - b.x0) * (b.y1 - b.y0);
}

static enum zbld_role by_shape(const struct zbld_room *r)
{
    struct zbld_box b = zbld_box_of(&r->area);
    int32_t w = b.x1 - b.x0, d = b.y1 - b.y0;
    if (4 * w >= 7 * d || 4 * d >= 7 * w) // narrow: 1.75 to 1 or longer
        return ZBLD_HALLWAY;
    return area_of(r) >= 16000000 ? ZBLD_ARCADE_ROOM : ZBLD_BEDROOM;
}

// The street is the y = 0 edge. The entry takes its widest frontage.
static uint32_t entry_room(const struct zbld_building *b, uint32_t first)
{
    uint32_t best = first;
    double widest = 0;
    for (uint32_t i = first; i < b->room_count; ++i) {
        const struct zbld_rect *r = &b->store.rooms[i].area;
        if (r->y0 == 0 && r->x1 - r->x0 > widest) {
            widest = r->x1 - r->x0;
            best = i;
        }
    }
    return best;
}

static void promote_largest(struct zbld_building *b, uint32_t first, enum zbld_role role,
                            bool *taken)
{
    uint32_t best = ZBLD_MAX_ROOMS;
    for (uint32_t i = first; i < b->room_count; ++i)
        if (!taken[i] && (best == ZBLD_MAX_ROOMS ||
                          area_of(&b->store.rooms[i]) > area_of(&b->store.rooms[best])))
            best = i;
    if (best != ZBLD_MAX_ROOMS) {
        b->store.rooms[best].role = role;
        taken[best] = true;
    }
}

void zbld_assign_roles(struct zbld_job *j, uint32_t first)
{
    struct zbld_building *b = j->b;
    bool taken[ZBLD_MAX_ROOMS] = {false};
    for (uint32_t i = first; i < b->room_count; ++i) {
        struct zbld_room *r = &b->store.rooms[i];
        if (r->role == ZBLD_STAIRWELL)
            taken[i] = true;
        else
            r->role = by_shape(r);
    }
    if (b->store.rooms[first].floor != 0)
        return;
    uint32_t entry = entry_room(b, first);
    b->store.rooms[entry].role = ZBLD_ENTRY_HALL;
    taken[entry] = true;
    promote_largest(b, first, ZBLD_LIVING_ROOM, taken);
    promote_largest(b, first, ZBLD_KITCHEN, taken);
}
