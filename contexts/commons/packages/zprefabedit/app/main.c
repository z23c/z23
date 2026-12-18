/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/dining_set.inc"

int main(void)
{
    static fixture world;
    uint64_t digest = dining_digest(&world);
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
