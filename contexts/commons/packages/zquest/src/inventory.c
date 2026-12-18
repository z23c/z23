/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zqst_internal.h"

const zqst_item *zqst_find_item(const zqst_inventory *inv, uint32_t id)
{
    for (uint32_t i = 0; id && i < inv->items; ++i)
        if (inv->item[i].id == id)
            return &inv->item[i];
    return nullptr;
}

static bool stack_sane(const zqst_inventory *inv, const zqst_stack *s)
{
    if (!s->count)
        return !s->item;
    const zqst_item *def = zqst_find_item(inv, s->item);
    return def && s->count <= def->max_stack;
}

bool zqst_inventory_sane(const zqst_inventory *inv)
{
    if (!inv || inv->items > ZQST_ITEMS || inv->bag_size > ZQST_BAG)
        return false;
    for (uint32_t i = 0; i < ZQST_BAG; ++i)
        if (!stack_sane(inv, &inv->bag[i]) ||
            (i >= inv->bag_size && inv->bag[i].count))
            return false;
    for (uint32_t i = 0; i < ZQST_EQUIP_SLOTS; ++i)
        if (inv->equipped[i] && !zqst_find_item(inv, inv->equipped[i]))
            return false;
    return true;
}

bool zqst_inventory_init(zqst_inventory *inv, uint32_t bag_size,
                         uint64_t weight_limit)
{
    if (!inv || !bag_size || bag_size > ZQST_BAG)
        return false;
    *inv = (zqst_inventory){.bag_size = bag_size, .weight_limit = weight_limit};
    return true;
}

bool zqst_item_define(zqst_inventory *inv, zqst_item item)
{
    if (!zqst_inventory_sane(inv) || inv->items == ZQST_ITEMS || !item.id ||
        !item.max_stack || item.slots >= (1u << ZQST_EQUIP_SLOTS) ||
        zqst_find_item(inv, item.id))
        return false;
    inv->item[inv->items++] = item;
    return true;
}

uint64_t zqst_inventory_weight(const zqst_inventory *inv)
{
    if (!zqst_inventory_sane(inv))
        return 0;
    uint64_t total = 0;
    for (uint32_t i = 0; i < inv->bag_size; ++i)
        if (inv->bag[i].count)
            total += (uint64_t)zqst_find_item(inv, inv->bag[i].item)->weight *
                     inv->bag[i].count;
    for (uint32_t i = 0; i < ZQST_EQUIP_SLOTS; ++i)
        if (inv->equipped[i])
            total += zqst_find_item(inv, inv->equipped[i])->weight;
    return total;
}

uint64_t zqst_inventory_count(const zqst_inventory *inv, uint32_t item)
{
    if (!zqst_inventory_sane(inv))
        return 0;
    uint64_t total = 0;
    for (uint32_t i = 0; i < inv->bag_size; ++i)
        if (inv->bag[i].item == item)
            total += inv->bag[i].count;
    return total;
}

/* Fills matching stacks, or empty slots when empty is true. */
static uint32_t pour(zqst_inventory *inv, const zqst_item *def, uint32_t n,
                     bool empty)
{
    for (uint32_t i = 0; n && i < inv->bag_size; ++i) {
        zqst_stack *s = &inv->bag[i];
        if (empty ? s->count != 0 : s->item != def->id)
            continue;
        uint32_t room = def->max_stack - s->count;
        uint32_t moved = n < room ? n : room;
        if (!moved)
            continue;
        s->item = def->id;
        s->count += moved;
        n -= moved;
    }
    return n;
}

/* Capacity only; callers own the weight check. */
static bool stow(zqst_inventory *inv, const zqst_item *def, uint32_t n)
{
    zqst_inventory next = *inv;
    if (pour(&next, def, pour(&next, def, n, false), true))
        return false;
    *inv = next;
    return true;
}

bool zqst_inventory_add(zqst_inventory *inv, uint32_t item, uint32_t count)
{
    if (!zqst_inventory_sane(inv) || !count)
        return false;
    const zqst_item *def = zqst_find_item(inv, item);
    if (!def)
        return false;
    uint64_t held = zqst_inventory_weight(inv);
    if (held > inv->weight_limit ||
        (uint64_t)def->weight * count > inv->weight_limit - held)
        return false;
    return stow(inv, def, count);
}

static void take(zqst_stack *s, uint32_t n)
{
    s->count -= n;
    if (!s->count)
        s->item = 0;
}

bool zqst_inventory_remove(zqst_inventory *inv, uint32_t item, uint32_t count)
{
    if (!item || !count || zqst_inventory_count(inv, item) < count)
        return false;
    for (uint32_t i = inv->bag_size; count && i-- > 0;) {
        zqst_stack *s = &inv->bag[i];
        if (s->item != item)
            continue;
        uint32_t n = count < s->count ? count : s->count;
        take(s, n);
        count -= n;
    }
    return true;
}

static bool occupied(const zqst_inventory *inv, uint32_t slot)
{
    return zqst_inventory_sane(inv) && slot < inv->bag_size &&
           inv->bag[slot].count;
}

bool zqst_inventory_split(zqst_inventory *inv, uint32_t from, uint32_t count)
{
    if (!occupied(inv, from) || !count || count >= inv->bag[from].count)
        return false;
    for (uint32_t i = 0; i < inv->bag_size; ++i) {
        if (inv->bag[i].count)
            continue;
        inv->bag[i] = (zqst_stack){inv->bag[from].item, count};
        take(&inv->bag[from], count);
        return true;
    }
    return false;
}

bool zqst_inventory_merge(zqst_inventory *inv, uint32_t from, uint32_t to)
{
    if (!occupied(inv, from) || !occupied(inv, to) || from == to ||
        inv->bag[from].item != inv->bag[to].item)
        return false;
    uint32_t room = zqst_find_item(inv, inv->bag[to].item)->max_stack -
                    inv->bag[to].count;
    uint32_t n = inv->bag[from].count < room ? inv->bag[from].count : room;
    if (!n)
        return false;
    inv->bag[to].count += n;
    take(&inv->bag[from], n);
    return true;
}

bool zqst_equip(zqst_inventory *inv, uint32_t from, zqst_equip_slot slot)
{
    if (!occupied(inv, from) || (uint32_t)slot >= ZQST_EQUIP_SLOTS)
        return false;
    const zqst_item *def = zqst_find_item(inv, inv->bag[from].item);
    if (!(def->slots & (1u << slot)))
        return false;
    zqst_inventory next = *inv;
    uint32_t old = next.equipped[slot];
    take(&next.bag[from], 1);
    next.equipped[slot] = def->id;
    if (old && !stow(&next, zqst_find_item(&next, old), 1))
        return false;
    *inv = next;
    return true;
}

bool zqst_unequip(zqst_inventory *inv, zqst_equip_slot slot)
{
    if (!zqst_inventory_sane(inv) || (uint32_t)slot >= ZQST_EQUIP_SLOTS ||
        !inv->equipped[slot])
        return false;
    zqst_inventory next = *inv;
    const zqst_item *def = zqst_find_item(&next, next.equipped[slot]);
    next.equipped[slot] = 0;
    if (!stow(&next, def, 1))
        return false;
    *inv = next;
    return true;
}

static uint64_t fold(uint64_t h, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i)
        h = (h ^ ((value >> (8 * i)) & 0xff)) * UINT64_C(0x100000001b3);
    return h;
}

static uint64_t fold_quests(uint64_t h, const zqst_quests *log)
{
    if (!zqst_quests_sane(log))
        return fold(h, 0);
    h = fold(fold(h, 1), log->count);
    for (uint32_t i = 0; i < log->count; ++i) {
        const zqst_quest *q = &log->quest[i];
        h = fold(fold(h, q->prerequisites[0]), q->prerequisites[1]);
        h = fold(fold(h, q->steps), (uint64_t)q->status);
        for (uint32_t s = 0; s < q->steps; ++s)
            h = fold(fold(h, q->required[s]), q->progress[s]);
    }
    return h;
}

static uint64_t fold_inventory(uint64_t h, const zqst_inventory *inv)
{
    if (!zqst_inventory_sane(inv))
        return fold(h, 0);
    h = fold(fold(fold(h, 1), inv->bag_size), inv->weight_limit);
    h = fold(h, inv->items);
    for (uint32_t i = 0; i < inv->items; ++i) {
        const zqst_item *d = &inv->item[i];
        h = fold(fold(h, d->id), d->max_stack);
        h = fold(fold(h, d->weight), d->slots);
    }
    for (uint32_t i = 0; i < inv->bag_size; ++i)
        h = fold(fold(h, inv->bag[i].item), inv->bag[i].count);
    for (uint32_t i = 0; i < ZQST_EQUIP_SLOTS; ++i)
        h = fold(h, inv->equipped[i]);
    return h;
}

uint64_t zqst_digest(const zqst_quests *log, const zqst_inventory *inv)
{
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    return fold_inventory(fold_quests(h, log), inv);
}
