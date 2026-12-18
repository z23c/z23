/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zogg/zogg.h"

#include <inttypes.h>
#include <stdio.h>

int main(void) {
    static const uint8_t dig[9] = {
        '1', '2', '3', '4', '5', '6', '7', '8', '9'
    };
    static const uint8_t page[28] = {
        0x4f, 0x67, 0x67, 0x53, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x29, 0xd6, 0x40, 0x21,
        0x01, 0x00
    };
    uint32_t crc = 0;
    zogg_page pg;
    if (zogg_crc32(dig, 9, &crc) != ZOGG_OK)
        return 1;
    if (zogg_page_decode(page, 28, 1, &pg) != ZOGG_OK)
        return 1;
    if (printf("%08" PRIx32 " %08" PRIx32 "\n", crc, pg.crc) < 0)
        return 1;
    return 0;
}
