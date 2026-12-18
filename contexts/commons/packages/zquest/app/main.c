/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zquest/zquest.h"
#include <inttypes.h>
#include <stdio.h>

static bool mission(void)
{
    static zqst_quests log;
    static zqst_inventory bag;
    zqst_zones zones = {0};
    zqst_tracker player = {0};
    zqst_event events[ZQST_ZONES];
    uint32_t one = 1, hunt, door, n = 0;
    const float inside[3] = {0};
    if (!zqst_quest_add(&log, &one, 1, &hunt) ||
        !zqst_zone_add(&zones, &(zqst_zone){.half = {1, 1, 1}}, &door) ||
        !zqst_inventory_init(&bag, 4, 50) ||
        !zqst_item_define(&bag, (zqst_item){1, 1, 5, 1u << ZQST_RIGHT_HAND}) ||
        !zqst_inventory_add(&bag, 1, 1) || !zqst_equip(&bag, 0, ZQST_RIGHT_HAND) ||
        !zqst_zones_update(&zones, &player, inside, events, &n) || n != 1 ||
        !zqst_quest_start(&log, hunt) || !zqst_quest_progress(&log, hunt, 0, 1))
        return false;
    printf("Defeat Sifter-07 complete. State %016" PRIx64 "\n",
           zqst_digest(&log, &bag));
    return true;
}

int main(void)
{
    const zquest_graph story = {
        .objectives = 1, .nodes = 3, .choices = 2,
        .objective = {{.event = 7, .goal = 2}},
        .choice = {{.to = 1, .prerequisites = 1, .set_flags = 1}, {.to = 2}}
    };
    zquest_state player = {0};
    zecon_ledger ledger = {0};
    const zecon_shop shop = {.account = 1, .item = 1, .capacity = 5, .base = 3, .step = 1};
    ledger.balance[0][0] = 10;
    ledger.balance[1][1] = 5;
    if (!zecon_trade(&ledger, &shop, 0, ZECON_BUY, 2) ||
        !zquest_emit_event(&story, &player, 7, 2) ||
        !zquest_choose(&story, &player, 0) || !mission())
        return 1;
    printf("Market quest complete. Node %u, apples %" PRIu64 ", coins %" PRIu64 "\n",
           player.node, ledger.balance[0][1], ledger.balance[0][0]);
    return 0;
}
