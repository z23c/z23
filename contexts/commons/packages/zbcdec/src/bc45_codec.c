/* SPDX-License-Identifier: Apache-2.0
 *
 * BC4 single-channel tile and BC5 two-channel normal tile.
 */
#include "zbcd_internal.h"

#include <math.h>

int zbcdec_decode_bc4_block(const uint8_t *block, uint8_t *channel)
{
    uint8_t pal[8];
    unsigned i;
    if (!block || !channel)
        return ZBCDEC_ERR_NULL;
    zbcd_bc4_palette(block[0], block[1], pal);
    for (i = 0; i < 16u; i++)
        channel[i] = pal[zbcd_bc4_index(block + 2, i)];
    return ZBCDEC_OK;
}

static void zbcd_normal(uint8_t r, uint8_t g, float xyz[3])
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

int zbcdec_decode_bc5_block(const uint8_t *block, float *xyz)
{
    uint8_t red[16];
    uint8_t green[16];
    unsigned i;
    int st;
    if (!block || !xyz)
        return ZBCDEC_ERR_NULL;
    st = zbcdec_decode_bc4_block(block, red);
    if (st != ZBCDEC_OK)
        return st;
    st = zbcdec_decode_bc4_block(block + 8, green);
    if (st != ZBCDEC_OK)
        return st;
    for (i = 0; i < 16u; i++)
        zbcd_normal(red[i], green[i], xyz + (size_t)i * 3u);
    return ZBCDEC_OK;
}
