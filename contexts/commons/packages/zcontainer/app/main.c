/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcontainer/zcontainer.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zctr_registry world;
    static zpers_slot image[ZCTR_SAVE_SLOTS];
    const zctr_item_type food = {1, 0.25, 0.5, 0.01};
    const zctr_spec fridge = {4.0, 10.0, 25.0, 8};
    zcontract_handle handle;
    if (zctr_init(&world, &food, 1, 20.0) != ZCONTRACT_OK ||
        zctr_register(&world, 1, ZCTR_FRIDGE, 0, &fridge, &handle) != ZCONTRACT_OK ||
        zctr_stock(&world, handle, food.item_id, 4, 8, 1.0) != ZCONTRACT_OK ||
        zctr_step(&world, 10.0) != ZCONTRACT_OK ||
        zctr_save(&world, image, ZCTR_SAVE_SLOTS, NULL, NULL) != ZCONTRACT_OK) {
        fputs("Could not prepare the refrigerator save.\n", stderr);
        return 1;
    }

    const zctr_container *contents;
    if (zctr_load(&world, image, ZCTR_SAVE_SLOTS) != ZCONTRACT_OK ||
        zctr_lookup(&world, handle, &contents) != ZCONTRACT_OK) {
        fputs("Could not restore the refrigerator save.\n", stderr);
        return 1;
    }

    printf("Refrigerator %.1f C, %" PRIu32 " items, %.1f%% fresh, digest %016" PRIx64 "\n",
           contents->temp_c, contents->bag.slots[0].qty, contents->fresh[0] * 100.0,
           zctr_digest(&world));
    return 0;
}
