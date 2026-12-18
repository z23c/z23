/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "zinventory/zinventory.h"

static uint32_t smaller(uint32_t a, uint32_t b)
{
    return a < b ? a : b;
}

static bool valid_bag(const zinv_bag *bag)
{
    if (!bag || bag->capacity > ZINV_SLOT_LIMIT)
        return false;
    for (size_t i = 0; i < bag->capacity; ++i) {
        const zinv_slot *slot = &bag->slots[i];
        if (slot->qty > slot->max_stack || (slot->qty && !slot->item_id))
            return false;
    }
    return true;
}

static bool add_slots(zinv_bag *bag, uint32_t id, uint32_t qty, uint32_t cap)
{
    for (size_t i = 0; i < bag->capacity && qty; ++i) {
        zinv_slot *slot = &bag->slots[i];
        if (!slot->qty || slot->item_id != id || slot->max_stack != cap)
            continue;
        uint32_t take = smaller(qty, cap - slot->qty);
        slot->qty += take;
        qty -= take;
    }
    for (size_t i = 0; i < bag->capacity && qty; ++i) {
        zinv_slot *slot = &bag->slots[i];
        if (slot->qty)
            continue;
        uint32_t take = smaller(qty, cap);
        *slot = (zinv_slot){id, take, cap};
        qty -= take;
    }
    return qty == 0;
}

static void deduct(zinv_slot *slot, uint32_t qty)
{
    slot->qty -= qty;
    if (!slot->qty)
        *slot = (zinv_slot){0};
}

static bool remove_slots(zinv_bag *bag, uint32_t id, uint32_t qty)
{
    if (!id || !qty)
        return false;
    for (size_t i = 0; i < bag->capacity && qty; ++i) {
        zinv_slot *slot = &bag->slots[i];
        if (slot->item_id != id || !slot->qty)
            continue;
        uint32_t take = smaller(qty, slot->qty);
        deduct(slot, take);
        qty -= take;
    }
    return qty == 0;
}

bool zinv_add(zinv_bag *bag, uint32_t item_id, uint32_t qty, uint32_t max_stack)
{
    if (!item_id || !qty || !max_stack || !valid_bag(bag))
        return false;
    zinv_bag next = *bag;
    if (!add_slots(&next, item_id, qty, max_stack))
        return false;
    *bag = next;
    return true;
}

bool zinv_remove(zinv_bag *bag, uint32_t item_id, uint32_t qty)
{
    if (!valid_bag(bag))
        return false;
    zinv_bag next = *bag;
    if (!remove_slots(&next, item_id, qty))
        return false;
    *bag = next;
    return true;
}

bool zinv_transfer(zinv_bag *src, zinv_bag *dst, uint32_t item_id, uint32_t qty)
{
    if (!item_id || !qty || !valid_bag(src) || !valid_bag(dst))
        return false;
    zinv_bag from = *src;
    if (src == dst)
        return remove_slots(&from, item_id, qty);

    zinv_bag to = *dst;
    for (size_t i = 0; i < from.capacity && qty; ++i) {
        zinv_slot *slot = &from.slots[i];
        if (slot->item_id != item_id || !slot->qty)
            continue;
        uint32_t take = smaller(qty, slot->qty);
        if (!add_slots(&to, item_id, take, slot->max_stack))
            return false;
        deduct(slot, take);
        qty -= take;
    }
    if (qty)
        return false;
    *src = from;
    *dst = to;
    return true;
}

bool zinv_craft(zinv_bag *bag, const zinv_recipe *recipe)
{
    if (!recipe || !recipe->input_count || recipe->input_count > ZINV_RECIPE_LIMIT)
        return false;
    if (!valid_bag(bag))
        return false;
    zinv_slot output = recipe->output;
    if (!output.item_id || !output.qty || !output.max_stack)
        return false;
    zinv_bag next = *bag;
    for (size_t i = 0; i < recipe->input_count; ++i) {
        zinv_ingredient input = recipe->inputs[i];
        if (!remove_slots(&next, input.item_id, input.qty))
            return false;
    }
    if (!add_slots(&next, output.item_id, output.qty, output.max_stack))
        return false;
    *bag = next;
    return true;
}

bool zcombat_resolve_hit(const zcombat_hit *hit, zcombat_result *result)
{
    if (!hit || !result || hit->armor_bp > 9500)
        return false;
    const uint64_t divisor = 100000000;
    uint64_t critical = (uint64_t)hit->base_damage * hit->crit_mult_bp;
    uint32_t unmitigated_bp = 10000 - hit->armor_bp;
    /* Split the product before scaling to preserve a single floor. */
    uint64_t damage = (critical / divisor) * unmitigated_bp
                      + (critical % divisor) * unmitigated_bp / divisor;

    uint32_t shield = damage < hit->shield_hp ? (uint32_t)damage : hit->shield_hp;
    damage -= shield;
    uint32_t health = damage < hit->health_hp ? (uint32_t)damage : hit->health_hp;
    *result = (zcombat_result){
        .shield_absorbed = shield,
        .health_damage = health,
        .overkill = damage - health,
        .killed = hit->health_hp != 0 && health == hit->health_hp,
    };
    return true;
}

bool zcombat_cooldown_ready(const zcombat_cooldown *cooldown, uint32_t now)
{
    if (!cooldown)
        return false;
    if (!cooldown->armed)
        return true;
    uint32_t elapsed = now - cooldown->started_at;
    return elapsed <= INT32_MAX && elapsed >= cooldown->duration;
}

bool zcombat_cooldown_start(zcombat_cooldown *cooldown, uint32_t now,
                           uint32_t duration)
{
    if (duration > INT32_MAX || !zcombat_cooldown_ready(cooldown, now))
        return false;
    *cooldown = (zcombat_cooldown){now, duration, true};
    return true;
}

static bool ranks_before(zteam_row a, zteam_row b)
{
    if (a.score != b.score)
        return a.score > b.score;
    if (a.objectives != b.objectives)
        return a.objectives > b.objectives;
    if (a.kills != b.kills)
        return a.kills > b.kills;
    return a.id < b.id;
}

bool zteam_set(zteam_board *board, zteam_row row)
{
    if (!board || board->count > ZTEAM_ROW_LIMIT)
        return false;
    size_t index = 0;
    while (index < board->count && board->rows[index].id != row.id)
        ++index;
    if (index == board->count) {
        if (board->count == ZTEAM_ROW_LIMIT)
            return false;
        ++board->count;
    }
    while (index > 0 && ranks_before(row, board->rows[index - 1])) {
        board->rows[index] = board->rows[index - 1];
        --index;
    }
    while (index + 1 < board->count && ranks_before(board->rows[index + 1], row)) {
        board->rows[index] = board->rows[index + 1];
        ++index;
    }
    board->rows[index] = row;
    return true;
}
