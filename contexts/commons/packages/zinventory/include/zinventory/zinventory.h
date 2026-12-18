/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef ZINVENTORY_H
#define ZINVENTORY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { ZINV_SLOT_LIMIT = 32, ZINV_RECIPE_LIMIT = 8, ZTEAM_ROW_LIMIT = 64 };

typedef struct {
    uint32_t item_id;
    uint32_t qty;
    uint32_t max_stack;
} zinv_slot;

typedef struct {
    size_t capacity;
    zinv_slot slots[ZINV_SLOT_LIMIT];
} zinv_bag;

typedef struct {
    uint32_t item_id;
    uint32_t qty;
} zinv_ingredient;

typedef struct {
    size_t input_count;
    zinv_ingredient inputs[ZINV_RECIPE_LIMIT];
    zinv_slot output;
} zinv_recipe;

bool zinv_add(zinv_bag *bag, uint32_t item_id, uint32_t qty, uint32_t max_stack);
bool zinv_remove(zinv_bag *bag, uint32_t item_id, uint32_t qty);
bool zinv_transfer(zinv_bag *src, zinv_bag *dst, uint32_t item_id, uint32_t qty);
bool zinv_craft(zinv_bag *bag, const zinv_recipe *recipe);

typedef struct {
    uint32_t base_damage;
    uint32_t armor_bp;
    uint32_t crit_mult_bp;
    uint32_t shield_hp;
    uint32_t health_hp;
} zcombat_hit;

typedef struct {
    uint32_t shield_absorbed;
    uint32_t health_damage;
    uint64_t overkill;
    bool killed;
} zcombat_result;

bool zcombat_resolve_hit(const zcombat_hit *hit, zcombat_result *result);

typedef struct {
    uint32_t started_at;
    uint32_t duration;
    bool armed;
} zcombat_cooldown;

bool zcombat_cooldown_ready(const zcombat_cooldown *cooldown, uint32_t now);
bool zcombat_cooldown_start(zcombat_cooldown *cooldown, uint32_t now,
                           uint32_t duration);

typedef struct {
    uint32_t id;
    uint32_t score;
    uint32_t kills;
    uint32_t deaths;
    uint32_t objectives;
} zteam_row;

typedef struct {
    size_t count;
    zteam_row rows[ZTEAM_ROW_LIMIT];
} zteam_board;

/* Insert or replace an absolute stat line. Rows remain in rank order. */
bool zteam_set(zteam_board *board, zteam_row row);

#endif
