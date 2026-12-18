/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpngcodec/zpngcodec.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    uint8_t px[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 8, 7, 6};
    uint8_t enc[512], dec[12];
    struct zpng_info info;
    size_t n = 0;
    if (zpng_encode(px, 2, 2, 3, ZPNG_FILT_OPT, ZPNG_FIXED, enc, sizeof enc, &n) != ZPNG_OK)
        return 1;
    if (zpng_decode(enc, n, dec, sizeof dec, &info) != ZPNG_OK) return 1;
    if (memcmp(px, dec, sizeof px) != 0) return 1;
    if (printf("%016" PRIx64 "\n", zpng_fnv1a64(enc, n)) < 0) return 1;
    return 0;
}
