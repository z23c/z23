/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/scene_fixture.h"

int main(void)
{
    static struct scene_fixture incremental, fresh;
    struct zcook_hash digest = scene_demo(&incremental, &fresh);
    scene_print_digest(&digest);
    return 0;
}
