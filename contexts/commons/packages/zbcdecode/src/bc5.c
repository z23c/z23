/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * BC5 dual-channel tile with reconstructed unit normal z.
 */
#include "zbcdecode/zbcdecode.h"

#include <math.h>

static void zbd_normal(uint8_t r, uint8_t g, float xyz[3])
{
    double nx = ((double)r / 255.0) * 2.0 - 1.0;
    double ny = ((double)g / 255.0) * 2.0 - 1.0;
    double disk = 1.0 - nx * nx - ny * ny;
    if (disk < 0.0)
        disk = 0.0;
    xyz[0] = (float)nx;
    xyz[1] = (float)ny;
    xyz[2] = (float)sqrt(disk);
}

int zbcdecode_decode_bc5_block(const uint8_t *block, float *xyz)
{
    uint8_t red[16];
    uint8_t green[16];
    unsigned i;
    int st;
    if (!block || !xyz)
        return ZBCDECODE_ERR_NULL;
    st = zbcdecode_decode_bc4_block(block, red);
    if (st != ZBCDECODE_OK)
        return st;
    st = zbcdecode_decode_bc4_block(block + 8, green);
    if (st != ZBCDECODE_OK)
        return st;
    for (i = 0; i < 16u; i++)
        zbd_normal(red[i], green[i], xyz + (size_t)i * 3u);
    return ZBCDECODE_OK;
}
