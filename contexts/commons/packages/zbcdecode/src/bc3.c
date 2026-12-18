/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * BC3 tile: BC4 UNORM alpha followed by a four-color BC1 tile.
 */
#include "zbcd_internal.h"

int zbcdecode_decode_bc3_block(const uint8_t *block, uint8_t *rgba)
{
    uint8_t alpha[16];
    unsigned i;
    int st;
    if (!block || !rgba)
        return ZBCDECODE_ERR_NULL;
    st = zbcdecode_decode_bc4_block(block, alpha);
    if (st != ZBCDECODE_OK)
        return st;
    st = zbd_bc1_decode(block + 8, rgba, 1);
    if (st != ZBCDECODE_OK)
        return st;
    for (i = 0; i < 16u; i++)
        rgba[i * 4u + 3u] = alpha[i];
    return ZBCDECODE_OK;
}
