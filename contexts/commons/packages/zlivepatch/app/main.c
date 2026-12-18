/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zlivepatch/zlivepatch.h"

#include <inttypes.h>
#include <stdio.h>

static bool valid_asset(const zlp_view *view, void *context)
{
    (void)context;
    return view->schema == 1 && view->data && view->size != 0;
}

int main(void)
{
    const unsigned char first[] = {1, 2, 3};
    const unsigned char second[] = {4, 5, 6, 7};
    zlp_slot slots[2];
    zlp_world world;
    zlp_staged staged[1];
    zlp_txn txn;
    zlp_view old_view, new_view;
    if (!zlp_init(&world, slots, 2))
        return 1;
    zlp_candidate initial = {.key = 1, .content_hash = zlp_digest(first, 3),
                             .content = first, .size = 3, .schema = 1,
                             .validate = valid_asset};
    if (zlp_begin(&txn, &world, staged, 1) != ZLP_OK ||
        zlp_stage(&txn, &initial) != ZLP_OK || zlp_commit(&txn) != ZLP_OK)
        return 1;
    zlp_handle old = zlp_active(&world, 1);
    if (!zlp_pin(&world, old))
        return 1;
    zlp_candidate next = {.key = 1, .content_hash = zlp_digest(second, 4),
                          .content = second, .size = 4, .schema = 1,
                          .validate = valid_asset};
    if (zlp_begin(&txn, &world, staged, 1) != ZLP_OK ||
        zlp_stage(&txn, &next) != ZLP_OK || zlp_commit(&txn) != ZLP_OK)
        return 1;
    if (!zlp_get(&world, old, &old_view) ||
        !zlp_get(&world, zlp_active(&world, 1), &new_view) ||
        !zlp_unpin(&world, old))
        return 1;
    printf("frame=%" PRIu64 " old=%zu new=%zu digest=%016" PRIx64 "\n",
           world.frame, old_view.size, new_view.size,
           zlp_digest(new_view.data, new_view.size));
    return 0;
}
