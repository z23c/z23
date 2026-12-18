/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhotload/zhotload.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static zhotload_candidate candidate(uint64_t asset, uint64_t revision,
                                    uint8_t fill, uint64_t bytes)
{
    zhotload_candidate c = {
        .asset_id = asset, .revision_id = revision, .byte_size = bytes
    };
    memset(c.content_digest, fill, sizeof(c.content_digest));
    return c;
}

static bool valid(const zhotload_candidate *c, void *context)
{
    (void)context;
    return c->byte_size != 0;
}

int main(void)
{
    zhotload manager;
    zhotload_slot slots[2];
    zhotload_revision revisions[4];
    zhotload_candidate staged[2];
    zhotload_dependency dependencies[2];
    if (zhotload_init(&manager, slots, 2, revisions, 4, staged, 2,
                      dependencies, 2) != ZHOTLOAD_OK) return 1;
    zhotload_candidate mesh = candidate(1, 1, 0x11, 128);
    zhotload_candidate skin = candidate(2, 1, 0x21, 64);
    zhotload_dependency dependency = {
        .asset_id = mesh.asset_id, .revision_id = mesh.revision_id
    };
    memcpy(dependency.content_digest, mesh.content_digest,
           ZHOTLOAD_DIGEST_BYTES);
    skin.dependencies = &dependency;
    skin.dependency_count = 1;
    if (zhotload_tx_begin(&manager) != ZHOTLOAD_OK ||
        zhotload_stage(&manager, &skin) != ZHOTLOAD_OK ||
        zhotload_stage(&manager, &mesh) != ZHOTLOAD_OK ||
        zhotload_tx_validate(&manager, valid, NULL) != ZHOTLOAD_OK ||
        zhotload_tx_commit(&manager, 1, 1) != ZHOTLOAD_OK) return 1;
    mesh = candidate(1, 2, 0x12, 192);
    if (zhotload_tx_begin(&manager) != ZHOTLOAD_OK ||
        zhotload_stage(&manager, &mesh) != ZHOTLOAD_OK ||
        zhotload_tx_validate(&manager, valid, NULL) != ZHOTLOAD_OK ||
        zhotload_tx_commit(&manager, 2, 2) != ZHOTLOAD_OK) return 1;
    if (zhotload_rollback(&manager, 1, 3, 3) != ZHOTLOAD_OK) return 1;
    zhotload_view view;
    if (zhotload_lookup(&manager, 1, &view) != ZHOTLOAD_OK) return 1;
    if (printf("mesh revision=%" PRIu64 " bytes=%" PRIu64
               " world=%016" PRIx64 "\n", view.revision_id, view.byte_size,
               zhotload_table_digest(&manager)) < 0) return 1;
    return fflush(stdout) != 0;
}
