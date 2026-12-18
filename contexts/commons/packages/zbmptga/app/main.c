/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbmptga/zbmptga.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    uint8_t rgb[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
    uint8_t file[128], back[12];
    struct zbmptga_info info;
    size_t n = 0;
    if (zbmptga_bmp_encode(rgb, 4, 1, ZBMPTGA_RGB24, ZBMPTGA_BOTTOM_UP,
                           file, sizeof file, &n) != ZBMPTGA_OK)
        return 1;
    if (zbmptga_bmp_decode(file, n, back, sizeof back, &info) != ZBMPTGA_OK)
        return 1;
    if (info.width != 4u || memcmp(rgb, back, 12) != 0) return 1;
    if (zbmptga_tga_encode(rgb, 4, 1, ZBMPTGA_RGB24, 1, ZBMPTGA_TOP_DOWN,
                           file, sizeof file, &n) != ZBMPTGA_OK)
        return 1;
    if (zbmptga_tga_decode(file, n, back, sizeof back, &info) != ZBMPTGA_OK)
        return 1;
    if (memcmp(rgb, back, 12) != 0 || info.kind != ZBMPTGA_KIND_TGA_RLE)
        return 1;
    printf("%016" PRIx64 "\n", zbmptga_digest(file, n));
    return 0;
}
