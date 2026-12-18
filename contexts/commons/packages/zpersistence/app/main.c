/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zpersistence/zpersistence.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static bool add_level(zpers_record *r)
{
    return zpers_put(r, (zpers_field){ .key = 2, .type = ZPERS_U64, .u64 = 3 });
}

static bool add_bonus(zpers_record *r)
{
    const zpers_field *level = zpers_get(r, 2);
    return level && level->type == ZPERS_U64 &&
           zpers_put(r, (zpers_field){ .key = 3, .type = ZPERS_F64,
                                      .f64 = level->u64 * 0.5 });
}

static bool tear_body(void *context, unsigned bank, size_t offset,
                      const uint8_t *data, size_t len)
{
    zpers_slot *disk = context;
    memcpy(disk->bank[bank] + offset, data, offset ? len / 2 : len);
    return offset == 0;
}

static bool recover(zpers_slot *disk, zpers_snapshot *saved)
{
    zpers_record game = {0};
    if (!zpers_put(&game, (zpers_field){ .key = 1, .type = ZPERS_I64, .i64 = 42 }) ||
        !zpers_commit(disk, 1, &game, NULL, NULL))
        return false;

    zpers_slot cache = *disk;
    if (!zpers_put(&game, (zpers_field){ .key = 1, .type = ZPERS_I64, .i64 = 99 }) ||
        zpers_commit(&cache, 1, &game, tear_body, disk) || !zpers_load(disk, saved))
        return false;
    const zpers_field *score = zpers_get(&saved->record, 1);
    if (!score || score->type != ZPERS_I64 || score->i64 != 42)
        return false;
    printf("Recovered generation %" PRIu64 " after torn write, score %" PRId64 "\n",
           saved->generation, score->i64);

    return true;
}

int main(void)
{
    zpers_slot disk = {0};
    zpers_snapshot saved;
    if (!recover(&disk, &saved))
        return 1;
    zpers_migrator m = {0};
    if (!zpers_register(&m, (zpers_step){1, 2, add_level}) ||
        !zpers_register(&m, (zpers_step){2, 3, add_bonus}) ||
        !zpers_migrate(&m, &saved.record, saved.schema_version, 3) ||
        !zpers_commit(&disk, 3, &saved.record, NULL, NULL) || !zpers_load(&disk, &saved))
        return 1;
    const zpers_field *bonus = zpers_get(&saved.record, 3);
    if (!bonus || bonus->type != ZPERS_F64 || bonus->f64 != 1.5)
        return 1;
    printf("Migrated v1 -> v2 -> v%" PRIu32 ", bonus %.1f\n", saved.schema_version, bonus->f64);
    return 0;
}
