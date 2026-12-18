// SPDX-License-Identifier: Apache-2.0
#include "zvsm_internal.h"

static bool valid(const zvsm_table *t, uint32_t level)
{
    return t && t->pages && t->origins && t->side && level < t->levels;
}

bool zvsm_init(zvsm_table *t, zvsm_page *pages, size_t count, zvsm_origin *origins, uint32_t levels,
               uint32_t side, uint32_t capacity, zvsm_vec sun)
{
    if (!t || !pages || !origins || !levels || !side || !capacity || side > INT32_MAX ||
        count / side / side < levels || !unit(sun, &sun))
        return false;
    size_t n = (size_t)side * side * levels;
    if (n > SIZE_MAX / sizeof(*pages))
        return false;
    for (size_t i = 0; i < n; ++i)
        pages[i] = (zvsm_page){};
    for (uint32_t i = 0; i < levels; ++i)
        origins[i] = (zvsm_origin){};
    *t = (zvsm_table){pages, origins, levels, side, capacity, 0, sun};
    return true;
}

bool zvsm_scroll(zvsm_table *t, uint32_t level, int32_t dx, int32_t dy)
{
    if (!valid(t, level))
        return false;
    int64_t x = (int64_t)t->origins[level].x + dx;
    int64_t y = (int64_t)t->origins[level].y + dy;
    int64_t limit = INT32_MAX - t->side + 1;
    if (x < INT32_MIN || y < INT32_MIN || x > limit || y > limit)
        return false;
    t->origins[level] = (zvsm_origin){(int32_t)x, (int32_t)y};
    return true;
}

static bool inside(const zvsm_table *t, uint32_t level, int32_t x, int32_t y)
{
    zvsm_origin o = t->origins[level];
    return x >= o.x && y >= o.y && (int64_t)x - o.x < t->side && (int64_t)y - o.y < t->side;
}

static size_t wrap(int32_t v, int64_t side)
{
    int64_t r = v % side;
    return (size_t)(r < 0 ? r + side : r);
}

static zvsm_page *slot(const zvsm_table *t, uint32_t level, int32_t x, int32_t y)
{
    if (!valid(t, level) || !inside(t, level, x, y))
        return NULL;
    size_t row = (size_t)level * t->side + wrap(y, t->side);
    return &t->pages[row * t->side + wrap(x, t->side)];
}

static bool matches(const zvsm_page *p, int32_t x, int32_t y)
{
    return p && (p->flags & ZVSM_RESIDENT) && p->x == x && p->y == y;
}

const zvsm_page *zvsm_lookup(const zvsm_table *t, uint32_t level, int32_t x, int32_t y)
{
    zvsm_page *p = slot(t, level, x, y);
    return matches(p, x, y) ? p : NULL;
}

/* Only a full pool with an empty target needs a victim search. */
static bool allocate(zvsm_table *t, zvsm_page *target)
{
    if (target->flags & ZVSM_RESIDENT)
        return true;
    if (t->used < t->capacity) {
        target->physical = t->used++;
        return true;
    }
    size_t area = (size_t)t->side * t->side;
    for (size_t i = 0; i < area * t->levels; ++i) {
        zvsm_page *p = &t->pages[i];
        if ((p->flags & ZVSM_RESIDENT) && !inside(t, (uint32_t)(i / area), p->x, p->y)) {
            target->physical = p->physical;
            *p = (zvsm_page){};
            return true;
        }
    }
    return false;
}

const zvsm_page *zvsm_request(zvsm_table *t, uint32_t level, int32_t x, int32_t y)
{
    zvsm_page *p = slot(t, level, x, y);
    if (!p)
        return NULL;
    if (!matches(p, x, y)) {
        if (!allocate(t, p))
            return NULL;
        *p = (zvsm_page){x, y, p->physical, ZVSM_RESIDENT | ZVSM_DIRTY_STATIC | ZVSM_DIRTY_DYNAMIC};
    }
    p->flags |= ZVSM_REQUESTED;
    return p;
}

bool zvsm_rendered(zvsm_table *t, uint32_t level, int32_t x, int32_t y)
{
    zvsm_page *p = slot(t, level, x, y);
    if (!matches(p, x, y) || !(p->flags & ZVSM_REQUESTED))
        return false;
    p->flags = ZVSM_RESIDENT;
    return true;
}

bool zvsm_invalidate(zvsm_table *t, uint32_t level, zvsm_origin first, zvsm_origin last,
                     uint32_t dirty)
{
    if (!valid(t, level) || first.x > last.x || first.y > last.y ||
        (dirty != ZVSM_DIRTY_DYNAMIC && dirty != ZVSM_DIRTY_STATIC))
        return false;
    /* Include parked pages so reversing a scroll cannot resurrect stale data. */
    size_t area = (size_t)t->side * t->side;
    for (size_t i = 0; i < area; ++i) {
        zvsm_page *p = &t->pages[level * area + i];
        if ((p->flags & ZVSM_RESIDENT) && p->x >= first.x && p->x <= last.x && p->y >= first.y &&
            p->y <= last.y)
            p->flags = (p->flags & ~ZVSM_REQUESTED) | dirty;
    }
    return true;
}

bool zvsm_sun(zvsm_table *t, zvsm_vec direction, double tolerance_radians)
{
    if (!valid(t, 0) || !unit(direction, &direction) ||
        !(tolerance_radians >= 0 && tolerance_radians <= acos(-1.0)))
        return false;
    double dx = direction.x - t->sun.x, dy = direction.y - t->sun.y;
    double dz = direction.z - t->sun.z;
    if (hypot(hypot(dx, dy), dz) <= 2 * sin(tolerance_radians / 2))
        return true;
    t->sun = direction;
    size_t count = (size_t)t->side * t->side * t->levels;
    for (size_t i = 0; i < count; ++i)
        if (t->pages[i].flags & ZVSM_RESIDENT)
            t->pages[i].flags = ZVSM_RESIDENT | ZVSM_DIRTY_STATIC | ZVSM_DIRTY_DYNAMIC;
    return true;
}
