/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "../tests/scenario.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zws_fixture fixture;
    if (!zws_fixture_init(&fixture))
        return 1;
    uint64_t digest = zws_index_digest(&fixture.index);
    if (printf("zwikisync_index_fnv1a64=%016" PRIx64 "\n", digest) < 0)
        return 2;
    return digest == ZWS_GOLDEN_DIGEST ? 0 : 3;
}
