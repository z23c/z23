/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "scenario.h"
#include <inttypes.h>

int main(void)
{
    fixture scene;
    uint64_t texture, doorway;
    if (!setup(&scene) || !texture_and_history(&scene, &texture) ||
        !structural_move(&scene, &doorway)) return 1;
    printf("Texture and material impact %016" PRIx64 "\n", texture);
    printf("Doorway impact %016" PRIx64 "\n", doorway);
    printf("Scenario digest %016" PRIx64 "\n", scenario_digest(texture, doorway));
    return 0;
}
