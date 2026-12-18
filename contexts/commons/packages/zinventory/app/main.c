/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "zinventory/zinventory.h"

#include <stdio.h>
#include <string.h>

static bool inventory_ok(void)
{
    zinv_bag src = {.capacity = 2};
    zinv_bag dst = {.capacity = 1};
    const zinv_recipe recipe = {
        .input_count = 2, .inputs = {{1, 1}, {2, 1}}, .output = {3, 2, 4},
    };
    return zinv_add(&src, 1, 1, 4) && zinv_add(&src, 2, 1, 4)
           && zinv_craft(&src, &recipe) && zinv_transfer(&src, &dst, 3, 2)
           && src.slots[0].qty == 0 && dst.slots[0].qty == 2;
}

static bool match_ok(void)
{
    const zcombat_hit hit = {10, 0, 10000, 2, 7};
    zcombat_result result;
    zcombat_cooldown cooldown = {0};
    zteam_board board = {0};
    return zcombat_resolve_hit(&hit, &result) && result.killed
           && result.shield_absorbed == 2 && result.health_damage == 7
           && result.overkill == 1
           && zcombat_cooldown_start(&cooldown, UINT32_MAX, 2)
           && !zcombat_cooldown_ready(&cooldown, 0)
           && zcombat_cooldown_ready(&cooldown, 1)
           && zteam_set(&board, (zteam_row){.id = 2, .score = 1})
           && zteam_set(&board, (zteam_row){.id = 1, .score = 1})
           && board.rows[0].id == 1;
}

int main(int argc, char **argv)
{
    if (argc != 2 || strcmp(argv[1], "selftest") != 0) {
        fputs("usage: zinventory selftest\n", stderr);
        return 2;
    }
    if (!inventory_ok() || !match_ok()) {
        fputs("zinventory selftest failed\n", stderr);
        return 1;
    }
    return puts("zinventory selftest passed") < 0 || fflush(stdout) != 0;
}
