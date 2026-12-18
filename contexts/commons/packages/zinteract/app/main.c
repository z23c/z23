/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../src/room.h"

#include <inttypes.h>
#include <stdio.h>

/* Prints the room digest pinned by tests/test_zinteract.c. */
int main(void)
{
    uint64_t digest = 0;
    if (zi_room_run(&digest) != 0) return 1;
    if (printf("%016" PRIx64 "\n", digest) < 0) return 1;
    return 0;
}
