/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcodeline/zcodeline.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    uint64_t digest = zcl_known_digest();
    if (digest == 0 || digest != UINT64_C(0x3c18033da149deee))
        return 1;
    if (printf("%016" PRIx64 "\n", digest) < 0)
        return 1;
    return 0;
}
