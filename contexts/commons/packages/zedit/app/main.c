/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Demo: create a small scene, preview a move, commit it, then undo.
 */
#include "zedit/zedit.h"

#include <inttypes.h>
#include <stdio.h>

static zedit_entity storage[8], scratch[8];
static zedit_op ops[4];
static zedit_delta deltas[16];

int main(void)
{
    zedit_world world;
    zedit_history history;
    zedit_tx tx;
    zedit_diff_summary diff;
    zedit_op op = {ZEDIT_OP_CREATE,
                   {.id = 1u, .rot_quat = {0, 0, 0, 1}, .scale = {1, 1, 1}}};
    if (zedit_world_init(&world, storage, 8u) != ZEDIT_OK ||
        zedit_history_init(&history, &world, deltas, 16u) != ZEDIT_OK ||
        zedit_tx_init(&tx, ops, 4u, scratch, 8u) != ZEDIT_OK ||
        zedit_tx_stage(&tx, &op) != ZEDIT_OK ||
        zedit_tx_commit(&world, &history, &tx, &diff) != ZEDIT_OK)
        return 1;
    uint64_t before = zedit_digest(&world);
    op.kind = ZEDIT_OP_SET_TRANSFORM;
    op.entity.generation = storage[0].generation;
    op.entity.pos[0] = 5.0;
    if (zedit_tx_stage(&tx, &op) != ZEDIT_OK ||
        zedit_tx_preview(&world, &tx, &diff) != ZEDIT_OK)
        return 1;
    printf("preview: moved=%u created=%u deleted=%u\n", (unsigned)diff.moved,
           (unsigned)diff.created, (unsigned)diff.deleted);
    if (zedit_tx_commit(&world, &history, &tx, &diff) != ZEDIT_OK ||
        zedit_undo(&world, &history) != ZEDIT_OK ||
        zedit_digest(&world) != before)
        return 1;
    printf("undo restored digest %016" PRIx64 "\n", before);
    return 0;
}
