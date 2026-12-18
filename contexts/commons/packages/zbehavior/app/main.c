/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zbehavior CLI.
 *
 *   zbehavior selftest
 *     one cardinal path, one behavior-tree tick, one utility pick.
 */

#include "zbehavior/zbehavior.h"

#include <stdio.h>
#include <string.h>

static enum zbt_status leaf_ok(const struct zbt_node *node, void *ctx)
{
    (void)node;
    int *hits = ctx;
    *hits += 1;
    return ZBT_SUCCESS;
}

static int selftest(void)
{
    uint8_t blocked[9] = {0, 1, 0, 0, 1, 0, 0, 0, 0};
    struct znav_grid grid = {3, 3, blocked, sizeof blocked};
    struct znav_cell cells[9];
    uint32_t heap[9];
    uint32_t path[16];
    if (znav_workspace_bytes(3, 3) == 0)
        return 1;
    struct znav_query query = {
        &grid, 0, 0, 2, 2, ZNAV_CARDINAL, false, cells, 9, heap, 9, path, 16
    };
    struct znav_result result;
    if (!znav_grid_find_path(&query, &result) || !result.found || result.cost != 40)
        return 1;

    struct zbt_node nodes[2];
    memset(nodes, 0, sizeof nodes);
    nodes[0].kind = ZBT_REPEAT_N;
    nodes[0].child_count = 1;
    nodes[0].aux = 2;
    nodes[1].kind = ZBT_LEAF;
    uint16_t child = 1;
    struct zbt_tree tree = {nodes, 2, &child, 1};
    uint8_t color[2];
    uint8_t depth[2];
    if (zbt_validate(&tree, color, depth, 2) != ZBT_OK)
        return 1;
    struct zbt_slot mem[2];
    memset(mem, 0, sizeof mem);
    int hits = 0;
    if (zbt_tick(&tree, mem, 2, leaf_ok, &hits) != ZBT_SUCCESS || hits != 2)
        return 1;

    struct zutil_consideration items[2] = {
        {1, 0, 10, 10000},
        {9, 0, 10, 10000},
    };
    struct zutil_action actions[2] = {{&items[0], 1}, {&items[1], 1}};
    struct zutil_choice choice = zutil_select_best(actions, 2);
    if (!choice.ok || choice.index != 1 || choice.score != 9000)
        return 1;
    printf("ok\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "selftest") == 0)
        return selftest();
    fprintf(stderr, "usage: zbehavior selftest\n");
    return 2;
}
