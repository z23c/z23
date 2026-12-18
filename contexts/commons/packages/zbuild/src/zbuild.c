/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zbuild/zbuild.h"

#include <string.h>

enum {
    ACROSS = (1 << ZBUILD_EAST) | (1 << ZBUILD_WEST),
    SIDES = 15, TOP = 1 << ZBUILD_UP, BASE = 1 << ZBUILD_DOWN
};

static const struct {
    const char *name;
    unsigned sockets;
} registry[ZBUILD_KIND_COUNT] = {
    [ZBUILD_FOUNDATION] = {"foundation", SIDES | TOP},
    [ZBUILD_WALL] = {"wall", ACROSS | TOP | BASE},
    [ZBUILD_FLOOR] = {"floor", SIDES | TOP | BASE},
    [ZBUILD_ROOF] = {"roof", SIDES | BASE},
    [ZBUILD_STAIR] = {"stair", ACROSS | TOP | BASE},
    [ZBUILD_PILLAR] = {"pillar", TOP | BASE}
};

static const int delta[6][3] = {
    {1,0,0}, {0,1,0}, {-1,0,0}, {0,-1,0}, {0,0,1}, {0,0,-1}
};

const char *zbuild_kind_name(zbuild_kind kind)
{
    return (unsigned)kind < ZBUILD_KIND_COUNT ? registry[kind].name : NULL;
}

static bool valid(zbuild_piece p)
{
    return zbuild_kind_name(p.kind) && p.yaw < 4 && p.z >= 0 &&
           (p.kind != ZBUILD_FOUNDATION || p.z == 0);
}

static bool socket_at(zbuild_piece p, unsigned face)
{
    unsigned local = face < 4 ? (face + 4 - p.yaw) % 4 : face;
    return valid(p) && (registry[p.kind].sockets & (1u << local)) != 0;
}

static bool matches(zbuild_piece a, unsigned face, zbuild_piece b)
{
    unsigned opposite = face < 4 ? (face + 2) % 4 : face ^ 1u;
    return socket_at(a, face) && socket_at(b, opposite);
}

static bool vacant(const zbuild_world *w, zbuild_piece p)
{
    for (size_t i = 0; i < w->count; ++i) {
        zbuild_piece q = w->pieces[i];
        if (q.x == p.x && q.y == p.y && q.z == p.z)
            return false;
    }
    return true;
}

static unsigned strength(zbuild_piece from, unsigned score, zbuild_piece to)
{
    for (unsigned face = 0; face <= ZBUILD_UP; ++face) {
        if ((long)from.x + delta[face][0] != to.x ||
            (long)from.y + delta[face][1] != to.y ||
            (long)from.z + delta[face][2] != to.z)
            continue;
        if (!matches(from, face, to))
            return 0;
        if (face == ZBUILD_UP)
            return score;
        return score > ZBUILD_DECAY ? score - ZBUILD_DECAY : 0;
    }
    return 0;
}

bool zbuild_validate_place(const zbuild_world *w, zbuild_piece p)
{
    if (!w || w->count >= ZBUILD_CAPACITY || !valid(p) || !vacant(w, p))
        return false;
    if (p.kind == ZBUILD_FOUNDATION)
        return true;
    for (size_t i = 0; i < w->count; ++i)
        if (strength(w->pieces[i], w->stability[i], p))
            return true;
    return false;
}

static bool adjacent(zbuild_piece a, unsigned face, zbuild_piece *p)
{
    long x = (long)a.x + delta[face][0];
    long y = (long)a.y + delta[face][1];
    long z = (long)a.z + delta[face][2];
    if (x < INT16_MIN || x > INT16_MAX || y < INT16_MIN || y > INT16_MAX ||
        z < 0 || z > INT16_MAX)
        return false;
    p->x = (int16_t)x;
    p->y = (int16_t)y;
    p->z = (int16_t)z;
    return true;
}

bool zbuild_snap_candidate(const zbuild_world *w, size_t anchor,
                           zbuild_face face, zbuild_kind kind,
                           unsigned preferred_yaw, zbuild_piece *out)
{
    if (!w || !out || anchor >= w->count || w->count >= ZBUILD_CAPACITY ||
        (unsigned)face > ZBUILD_DOWN || preferred_yaw > 3 || !zbuild_kind_name(kind))
        return false;
    zbuild_piece a = w->pieces[anchor], p = {.kind = kind};
    unsigned dir = face < 4 ? (face + a.yaw) % 4 : (unsigned)face;
    if (!adjacent(a, dir, &p))
        return false;
    for (unsigned i = 0; i < 4; ++i) {
        p.yaw = (preferred_yaw + i) % 4;
        if (matches(a, dir, p) && zbuild_validate_place(w, p)) {
            *out = p;
            return true;
        }
    }
    return false;
}

/* Each BFS layer collects all paths with the same horizontal cost.
   Upward edges extend the current queue; side edges seed the next layer. */
static void propagate(zbuild_world *w, unsigned score)
{
    size_t queue[ZBUILD_CAPACITY], head = 0, tail = 0;
    for (size_t i = 0; i < w->count; ++i)
        if (w->stability[i] == score)
            queue[tail++] = i;
    while (head < tail) {
        zbuild_piece p = w->pieces[queue[head++]];
        for (size_t i = 0; i < w->count; ++i) {
            if (w->stability[i] >= score)
                continue;
            unsigned next = strength(p, score, w->pieces[i]);
            if (next > w->stability[i])
                w->stability[i] = (uint8_t)next;
            if (next == score)
                queue[tail++] = i;
        }
    }
}

size_t zbuild_compute_stability(zbuild_world *w)
{
    if (!w || w->count > ZBUILD_CAPACITY)
        return 0;
    for (size_t i = 0; i < w->count; ++i)
        w->stability[i] = w->pieces[i].kind == ZBUILD_FOUNDATION &&
                          w->pieces[i].z == 0 ? 100 : 0;
    for (int score = 100; score > 0; score -= ZBUILD_DECAY)
        propagate(w, (unsigned)score);
    size_t kept = 0;
    for (size_t i = 0; i < w->count; ++i) {
        if (w->stability[i]) {
            w->pieces[kept] = w->pieces[i];
            w->stability[kept++] = w->stability[i];
        }
    }
    size_t lost = w->count - kept;
    w->count = kept;
    return lost;
}

bool zbuild_place(zbuild_world *w, zbuild_piece p)
{
    if (!zbuild_validate_place(w, p))
        return false;
    w->pieces[w->count++] = p;
    zbuild_compute_stability(w);
    return true;
}

bool zbuild_remove(zbuild_world *w, size_t index)
{
    if (!w || w->count > ZBUILD_CAPACITY || index >= w->count)
        return false;
    for (size_t i = index + 1; i < w->count; ++i)
        w->pieces[i - 1] = w->pieces[i];
    --w->count;
    zbuild_compute_stability(w);
    return true;
}

bool zbuild_undo(zbuild_world *w)
{
    return w && w->count && zbuild_remove(w, w->count - 1);
}

static uint32_t checksum(const uint8_t *data, size_t n)
{
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < n; ++i)
        hash = (uint32_t)((hash ^ data[i]) * 16777619u);
    return hash;
}

static void put32(uint8_t *data, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        data[i] = (uint8_t)(value >> (8 * i));
}

static uint32_t get32(const uint8_t *data)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value |= (uint32_t)data[i] << (8 * i);
    return value;
}

static void encode(uint8_t *data, zbuild_piece p)
{
    int16_t coords[] = {p.x, p.y, p.z};
    for (unsigned i = 0; i < 3; ++i) {
        data[2 * i] = (uint8_t)coords[i];
        data[2 * i + 1] = (uint8_t)((uint16_t)coords[i] >> 8);
    }
    data[6] = (uint8_t)p.kind;
    data[7] = p.yaw;
}

static int16_t coord(const uint8_t *data)
{
    long value = data[0] + 256L * data[1];
    return (int16_t)(value > INT16_MAX ? value - 65536L : value);
}

size_t zbuild_export_blueprint(const zbuild_world *w, uint8_t *data, size_t capacity)
{
    if (!w || !data || w->count > ZBUILD_CAPACITY)
        return 0;
    size_t size = 12 + 8 * w->count;
    if (capacity < size)
        return 0;
    memcpy(data, "ZBL1", 4);
    put32(data + 4, (uint32_t)w->count);
    for (size_t i = 0; i < w->count; ++i)
        encode(data + 8 + 8 * i, w->pieces[i]);
    put32(data + size - 4, checksum(data, size - 4));
    return size;
}

bool zbuild_import_blueprint(zbuild_world *w, const uint8_t *data, size_t size)
{
    if (!w || !data || size < 12 || size > ZBUILD_BLUEPRINT_MAX ||
        memcmp(data, "ZBL1", 4) != 0)
        return false;
    uint32_t count = get32(data + 4);
    if (count > ZBUILD_CAPACITY || size != 12 + 8 * count ||
        get32(data + size - 4) != checksum(data, size - 4))
        return false;
    zbuild_world tmp = {0};
    for (size_t i = 0; i < count; ++i) {
        const uint8_t *r = data + 8 + 8 * i;
        zbuild_piece p = {coord(r), coord(r + 2), coord(r + 4), (zbuild_kind)r[6], r[7]};
        if (!valid(p) || !vacant(&tmp, p))
            return false;
        tmp.pieces[tmp.count++] = p;
    }
    if (zbuild_compute_stability(&tmp))
        return false;
    *w = tmp;
    return true;
}
