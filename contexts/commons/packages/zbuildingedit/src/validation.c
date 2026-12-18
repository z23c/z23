/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include "zcontract/zcontract.h"
#include <float.h>
#include <math.h>

enum {
    ROOM_SLOTS = ZBE_MAX_STORIES * ZBE_MAX_ROOMS,
    EDGE_SLOTS = ZBE_MAX_STORIES * ZBE_MAX_OPENINGS + ZBE_MAX_STAIRS
};

typedef struct {
    unsigned a, b;
} room_link;

typedef struct {
    room_link links[EDGE_SLOTS];
    unsigned queue[ROOM_SLOTS];
    bool seen[ROOM_SLOTS];
    unsigned link_count, tail;
} egress_graph;

static unsigned room_slot(unsigned floor, int index)
{
    return floor * ZBE_MAX_ROOMS + (unsigned)index;
}

static void visit(egress_graph *g, unsigned room)
{
    if (!g->seen[room]) {
        g->seen[room] = true;
        g->queue[g->tail++] = room;
    }
}

static void walk(egress_graph *g)
{
    for (unsigned head = 0; head < g->tail; ++head) {
        unsigned room = g->queue[head];
        for (unsigned i = 0; i < g->link_count; ++i) {
            room_link link = g->links[i];
            if (link.a == room)
                visit(g, link.b);
            if (link.b == room)
                visit(g, link.a);
        }
    }
}

static void opening_metrics(const zbe_building *b, unsigned story, egress_graph *g,
                            zbe_report *out)
{
    const zbe_floor *f = &b->floors[story];
    for (unsigned i = 0; i < f->opening_count; ++i) {
        const zbe_opening *o = &f->openings[i];
        int owner = zbe_room_index(f, o->room_id);
        zbe_wall wall = zbe_room_wall(b, &f->rooms[owner], o->edge);
        zbe_span span = zbe_opening_span(wall, o);
        if (o->kind == ZBE_WINDOW) {
            ++out->window_count;
            if (wall.exterior)
                out->glazing_ratio += (span.hi - span.lo) * (span.top - span.bottom) /
                                      out->exterior_wall_area_m2;
            continue;
        }
        if (o->kind == ZBE_DOOR)
            ++out->door_count;
        if (wall.exterior) {
            if (!story && o->kind == ZBE_DOOR)
                visit(g, room_slot(story, owner));
        } else {
            int neighbor = zbe_wall_neighbor(b, f, o, wall, span);
            g->links[g->link_count++] = (room_link){room_slot(story, owner),
                                                    room_slot(story, neighbor)};
        }
    }
}

static void connector_links(const zbe_building *b, egress_graph *g)
{
    for (unsigned i = 0; i < b->stair_count; ++i) {
        const zbe_stair *s = &b->stairs[i];
        unsigned floor = s->lower_floor;
        int lower = zbe_room_index(&b->floors[floor], s->lower_room_id);
        int upper = zbe_room_index(&b->floors[floor + 1], s->upper_room_id);
        g->links[g->link_count++] = (room_link){room_slot(floor, lower),
                                                room_slot(floor + 1, upper)};
    }
}

static void hash_word(struct zcontract_digest *digest, uint64_t word)
{
    uint8_t bytes[8];
    for (unsigned i = 0; i < sizeof bytes; ++i) {
        bytes[i] = (uint8_t)word;
        word >>= 8;
    }
    zcontract_digest_update(digest, bytes, sizeof bytes);
}

static void hash_coord(struct zcontract_digest *digest, double value)
{
    static_assert(FLT_RADIX == 2 && DBL_MANT_DIG == 53 && DBL_MAX_EXP == 1024);
    int exponent = 0;
    uint64_t mantissa = (uint64_t)(frexp(value, &exponent) * 0x1p53);
    hash_word(digest, mantissa);
    hash_word(digest, (uint64_t)exponent);
}

static void hash_floor(struct zcontract_digest *digest, const zbe_floor *f)
{
    hash_word(digest, f->room_count);
    hash_word(digest, f->opening_count);
    for (unsigned i = 0; i < f->room_count; ++i) {
        const zbe_room *r = &f->rooms[i];
        hash_word(digest, r->room_id);
        hash_word(digest, r->usage);
        hash_coord(digest, r->x0);
        hash_coord(digest, r->x1);
        hash_coord(digest, r->z0);
        hash_coord(digest, r->z1);
    }
    for (unsigned i = 0; i < f->opening_count; ++i) {
        const zbe_opening *o = &f->openings[i];
        hash_word(digest, o->room_id);
        hash_word(digest, o->edge);
        hash_word(digest, o->kind);
        hash_coord(digest, o->offset_m);
        hash_coord(digest, o->width_m);
        hash_coord(digest, o->height_m);
        hash_coord(digest, o->sill_height_m);
    }
}

static uint64_t blueprint_digest(const zbe_building *b)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    hash_coord(&digest, b->width_m);
    hash_coord(&digest, b->depth_m);
    hash_coord(&digest, b->story_h_m);
    hash_coord(&digest, b->min_room_m);
    hash_word(&digest, b->story_count);
    hash_word(&digest, b->roof);
    for (unsigned i = 0; i < b->story_count; ++i)
        hash_floor(&digest, &b->floors[i]);
    hash_word(&digest, b->stair_count);
    for (unsigned i = 0; i < b->stair_count; ++i) {
        const zbe_stair *s = &b->stairs[i];
        hash_word(&digest, s->lower_floor);
        hash_word(&digest, s->lower_room_id);
        hash_word(&digest, s->upper_room_id);
        hash_word(&digest, s->kind);
        hash_coord(&digest, s->x0);
        hash_coord(&digest, s->x1);
        hash_coord(&digest, s->z0);
        hash_coord(&digest, s->z1);
    }
    return zcontract_digest_finish(&digest);
}

bool zbe_validate(const zbe_building *b, zbe_report *out)
{
    if (!out)
        return false;
    *out = (zbe_report){0};
    if (!zbe_geometry(b))
        return false;
    out->floor_area_m2 = b->width_m * b->depth_m * b->story_count;
    out->exterior_wall_area_m2 = 2 * (b->width_m + b->depth_m) * b->story_h_m * b->story_count;
    egress_graph graph = {0};
    unsigned total_rooms = 0;
    for (unsigned i = 0; i < b->story_count; ++i) {
        total_rooms += b->floors[i].room_count;
        opening_metrics(b, i, &graph, out);
    }
    connector_links(b, &graph);
    walk(&graph);
    out->reachable_rooms = graph.tail;
    out->unreachable_rooms = total_rooms - graph.tail;
    out->valid = out->unreachable_rooms == 0;
    out->digest = blueprint_digest(b);
    return true;
}
