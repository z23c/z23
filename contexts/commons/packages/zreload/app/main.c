/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zreload/zreload.h"

#include <stdio.h>
#include <string.h>

typedef struct { uint32_t used; } v1;
typedef struct { uint32_t limit, used; } v2;
typedef struct { uint32_t used, limit, reserved; } v3;

static bool within_limit(const void *live, const zreload_schema *schema, void *context)
{
    (void)context;
    if (schema->revision == 2) {
        v2 state;
        memcpy(&state, live, sizeof state);
        return state.used <= state.limit;
    }
    v3 state;
    memcpy(&state, live, sizeof state);
    return state.used <= state.limit && state.reserved <= state.limit - state.used;
}

int main(void)
{
    const uint32_t limit = 10, reserved = 5;
    const zreload_field first[] = {
        {"used", offsetof(v1, used), sizeof(uint32_t), 1, NULL}
    };
    const zreload_field second[] = {
        {"limit", offsetof(v2, limit), sizeof(uint32_t), 1, &limit},
        {"used", offsetof(v2, used), sizeof(uint32_t), 1, NULL}
    };
    const zreload_field third[] = {
        {"used", offsetof(v3, used), sizeof(uint32_t), 1, NULL},
        {"limit", offsetof(v3, limit), sizeof(uint32_t), 1, NULL},
        {"reserved", offsetof(v3, reserved), sizeof(uint32_t), 1, &reserved}
    };
    const zreload_schema upgrade = {2, sizeof(v2), second, 2};
    const zreload_schema faulty = {3, sizeof(v3), third, 3};
    unsigned char live[sizeof(v3)] = {0}, backup[sizeof live], before[sizeof live];
    const v1 initial = {7};
    memcpy(live, &initial, sizeof initial);
    zreload_supervisor owner = {
        .active = {1, sizeof(v1), first, 1}, .live = live, .capacity = sizeof live,
        .backup = backup, .space = sizeof backup
    };

    if (zreload_apply(&owner, &upgrade, within_limit, NULL) != ZRELOAD_COMMITTED)
        return 1;
    v2 current;
    memcpy(&current, live, sizeof current);
    if (current.used != initial.used || current.limit != limit)
        return 1;
    puts("v1 -> v2 committed (7 of 10 slots used)");
    memcpy(before, live, sizeof live);
    if (zreload_apply(&owner, &faulty, within_limit, NULL) != ZRELOAD_INVARIANT_FAILED ||
        owner.active.revision != 2 || memcmp(before, live, sizeof live) != 0 ||
        owner.stats.commits != 1 || owner.stats.rollbacks != 1)
        return 1;
    puts("v2 -> v3 rejected (5 reservations exceed 3 slots), v2 restored bit-for-bit");
    return 0;
}
