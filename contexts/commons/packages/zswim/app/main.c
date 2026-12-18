/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "shoreline.h"

#include <inttypes.h>

int main(void)
{
    struct shoreline scene;
    if (!shore_entry(&scene))
        return 1;
    printf("Beach to surface swim: %016" PRIx64 "\n", zcontract_digest_finish(&scene.digest));
    if (!dive_and_recover(&scene))
        return 1;
    printf("Current, dive and recovery: %016" PRIx64 "\n", zcontract_digest_finish(&scene.digest));
    if (!splash_and_exit(&scene))
        return 1;
    printf("Splash and beach exit: %016" PRIx64 "\n", zcontract_digest_finish(&scene.digest));
    return 0;
}
