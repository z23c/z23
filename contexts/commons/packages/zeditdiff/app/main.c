/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zeditdiff/zeditdiff.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static struct zed_entity storage[2];
static struct zed_entity result_storage[2];
static struct zed_op operations[4];

static struct zed_entity house(void)
{
    struct zed_entity entity = {
        .id = 1, .kind = 2, .name = "house", .material_id = 10,
        .trs = {.rotation = {1.0, 0.0, 0.0, 0.0},
                .scale = {1.0, 1.0, 1.0}},
        .bounds = {.min = {-1.0, -1.0, -1.0}, .max = {1.0, 1.0, 1.0}}
    };
    return entity;
}

static int run(char *human, size_t human_cap, char *json, size_t json_cap)
{
    storage[0] = house();
    storage[1] = house();
    storage[1].trs.position[0] = 4.25;
    storage[1].material_id = 11;
    struct zed_world before = {.entities = storage, .entity_count = 1,
                               .entity_capacity = 1};
    struct zed_world after = {.entities = &storage[1], .entity_count = 1,
                              .entity_capacity = 1};
    struct zed_diff diff = {.ops = operations, .op_capacity = 4};
    struct zed_epsilon epsilon = {1e-6, 1e-6, 1e-6};
    if (zed_compute_diff(&before, &after, &epsilon, &diff) != ZCONTRACT_OK)
        return 1;
    struct zed_world result = {.entities = result_storage, .entity_capacity = 2};
    if (zed_apply_diff(&before, &diff, &result) != ZCONTRACT_OK)
        return 2;
    bool equal = false;
    if (zed_world_equal(&after, &result, &epsilon, &equal) != ZCONTRACT_OK ||
        !equal)
        return 3;
    size_t human_len, json_len;
    if (zed_format_human(&diff, human, human_cap, &human_len) != ZCONTRACT_OK ||
        zed_format_json(&diff, json, json_cap, &json_len) != ZCONTRACT_OK)
        return 4;
    if (printf("digest=%016" PRIx64 " ops=%zu\n%s\n%s\n", diff.digest,
               diff.total_ops, human, json) < 0 || fflush(stdout) != 0)
        return 5;
    return 0;
}

int main(void)
{
    static char human[2048];
    static char json[8192];
    memset(human, 0, sizeof human);
    memset(json, 0, sizeof json);
    return run(human, sizeof human, json, sizeof json);
}
