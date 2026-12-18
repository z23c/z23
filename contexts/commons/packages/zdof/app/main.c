/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/scene.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    uint64_t digest = zdof_scene_digest();
    if (digest == 0)
        return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
