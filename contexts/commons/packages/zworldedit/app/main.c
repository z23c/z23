/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zworldedit/zworldedit.h"

#include <inttypes.h>
#include <stdio.h>

static int check(zwe_status status)
{
    if (status == ZWE_OK)
        return 0;
    fprintf(stderr, "zworldedit demo: status %d\n", (int)status);
    return 1;
}

int main(void)
{
    zwe_world world;
    zwe_entity entities[8], staging[8];
    zwe_change staged[8], changes[64];
    zwe_journal_entry journal[16];
    if (check(zwe_world_init(&world, entities, 8, staging, staged, 8,
                             changes, 64, journal, 16)))
        return 1;
    uint64_t original = zwe_world_digest(&world);
    if (check(zwe_tx_begin(&world)))
        return 1;
    zwe_op op = {.type = ZWE_CREATE, .transform = zwe_transform_identity()};
    op.tags = 1;
    zwe_handle root;
    if (check(zwe_tx_add(&world, &op, &root)))
        return 1;
    op.parent = root;
    op.transform.position[0] = 2.5;
    op.tags = 2;
    zwe_handle child;
    if (check(zwe_tx_add(&world, &op, &child)))
        return 1;
    op = (zwe_op){.type = ZWE_SET_TRANSFORM, .entity = child,
                  .transform = zwe_transform_identity()};
    op.transform.position[1] = 4.0;
    if (check(zwe_tx_add(&world, &op, NULL)))
        return 1;
    zwe_preview preview;
    if (check(zwe_tx_preview(&world, &preview)))
        return 1;
    printf("preview created=%" PRIu32 " modified=%" PRIu32
           " deleted=%" PRIu32 " live=%" PRIu32 "\n",
           preview.created, preview.modified, preview.deleted,
           zwe_world_entity_count(&world));
    if (check(zwe_tx_commit(&world)))
        return 1;
    uint64_t committed = zwe_world_digest(&world);
    printf("commit digest=%016" PRIx64 " live=%" PRIu32 "\n",
           committed, zwe_world_entity_count(&world));
    if (check(zwe_undo(&world)))
        return 1;
    printf("undo   digest=%016" PRIx64 " restored=%d\n",
           zwe_world_digest(&world), zwe_world_digest(&world) == original);
    if (check(zwe_redo(&world)))
        return 1;
    printf("redo   digest=%016" PRIx64 " restored=%d\n",
           zwe_world_digest(&world), zwe_world_digest(&world) == committed);
    return 0;
}
