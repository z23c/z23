/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbcdecode/zbcdecode.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    static const uint8_t block[8] = {
        0x20, 0x08, 0x00, 0x00, 0xe4, 0x00, 0x00, 0x00
    };
    uint8_t rgba[64];
    int st = zbcdecode_decode_bc1_block(block, rgba);
    if (st != ZBCDECODE_OK)
        return 1;
    printf("%016" PRIx64 "\n", zbcdecode_digest(rgba, sizeof rgba));
    return 0;
}
