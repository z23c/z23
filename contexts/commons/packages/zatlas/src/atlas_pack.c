// SPDX-License-Identifier: Apache-2.0
// purpose: Deterministic best-short-side-fit selection and maximal empty boxes.
#include "zatl_internal.h"

static uint32_t longest(zatl_placement p)
{
    return p.w > p.h ? p.w : p.h;
}

static bool before(zatl_placement a, zatl_placement b)
{
    if (longest(a) != longest(b))
        return longest(a) > longest(b);
    uint64_t aa = (uint64_t)a.w * a.h, ab = (uint64_t)b.w * b.h;
    return aa != ab ? aa > ab : a.id > b.id;
}

void zatl_sort(zatl_placement *items, size_t count)
{
    for (size_t i = 1; i < count; ++i) {
        zatl_placement value = items[i];
        size_t j = i;
        while (j && before(value, items[j - 1])) {
            items[j] = items[j - 1];
            --j;
        }
        items[j] = value;
    }
}

typedef struct {
    zatl_space box;
    uint32_t short_side, long_side;
    bool rotated;
} fit;

static bool better(fit a, fit b)
{
    if (a.short_side != b.short_side)
        return a.short_side < b.short_side;
    if (a.long_side != b.long_side)
        return a.long_side < b.long_side;
    if (a.box.y != b.box.y)
        return a.box.y < b.box.y;
    if (a.box.x != b.box.x)
        return a.box.x < b.box.x;
    return a.rotated < b.rotated;
}

static void consider(fit *best, zatl_space s, uint32_t w, uint32_t h, bool rotate)
{
    uint32_t dx = s.right - s.x, dy = s.bottom - s.y;
    if (w > dx || h > dy)
        return;
    dx -= w;
    dy -= h;
    fit candidate = {{s.x, s.y, s.x + w, s.y + h},
                     dx < dy ? dx : dy, dx > dy ? dx : dy, rotate};
    if (better(candidate, *best))
        *best = candidate;
}

static bool contains(zatl_space a, zatl_space b)
{
    return a.x <= b.x && a.y <= b.y && a.right >= b.right && a.bottom >= b.bottom;
}

static bool append(zatl_list *list, zatl_space s)
{
    if (list->used == list->cap)
        return false;
    list->items[list->used++] = s;
    return true;
}

// Strips may overlap each other, but none intersects the reserved box.
static bool split(zatl_list *list, zatl_space s, zatl_space b)
{
    if (s.x < b.x && !append(list, (zatl_space){s.x, s.y, b.x, s.bottom}))
        return false;
    if (s.y < b.y && !append(list, (zatl_space){s.x, s.y, s.right, b.y}))
        return false;
    if (s.right > b.right && !append(list, (zatl_space){b.right, s.y, s.right, s.bottom}))
        return false;
    if (s.bottom > b.bottom && !append(list, (zatl_space){s.x, b.bottom, s.right, s.bottom}))
        return false;
    return true;
}

static bool redundant(const zatl_list *list, size_t i)
{
    for (size_t j = 0; j < list->used; ++j)
        if (i != j && contains(list->items[j], list->items[i]))
            return true;
    return false;
}

static bool reserve(zatl_list *list, zatl_space b)
{
    zatl_space *items = list->items;
    for (size_t i = 0; i < list->used;) {
        zatl_space s = items[i];
        if (s.right <= b.x || s.bottom <= b.y || s.x >= b.right || s.y >= b.bottom) {
            ++i;
            continue;
        }
        items[i] = items[--list->used];
        if (!split(list, s, b))
            return false;
    }
    for (size_t i = 0; i < list->used;) {
        if (redundant(list, i))
            items[i] = items[--list->used];
        else
            ++i;
    }
    return true;
}

zatl_status zatl_place(zatl_list *list, zatl_config cfg, uint32_t page,
                       zatl_placement *p)
{
    uint32_t pad = cfg.gutter_px * 2;
    uint32_t w = p->w + pad, h = p->h + pad;
    fit best = {.short_side = UINT32_MAX};
    for (size_t i = 0; i < list->used; ++i) {
        consider(&best, list->items[i], w, h, false);
        if (cfg.allow_rotation && w != h)
            consider(&best, list->items[i], h, w, true);
    }
    if (best.short_side == UINT32_MAX)
        return ZATL_NO_SPACE;
    if (!reserve(list, best.box))
        return ZATL_SCRATCH_FULL;
    *p = (zatl_placement){p->id, best.box.x + cfg.gutter_px,
                          best.box.y + cfg.gutter_px, (best.rotated ? h : w) - pad,
                          (best.rotated ? w : h) - pad, page, best.rotated};
    return ZATL_OK;
}
