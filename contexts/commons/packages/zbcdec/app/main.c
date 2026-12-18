/* SPDX-License-Identifier: Apache-2.0
 *
 * Decode one BC1 tile and print its first texel plus the digest.
 */
#include "zbcdec/zbcdec.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    static const uint8_t block[8] = {
        0x20, 0x08, 0x00, 0x00, 0xe4, 0x00, 0x00, 0x00
    };
    uint8_t rgba[64];
    int st = zbcdec_decode_bc1_block(block, rgba);
    printf("status=%s r=%u g=%u b=%u a=%u digest=%016" PRIx64 "\n",
           zbcdec_status_str(st), rgba[0], rgba[1], rgba[2], rgba[3],
           zbcd_digest(rgba, st == ZBCDEC_OK ? sizeof rgba : 0u));
    return st == ZBCDEC_OK ? 0 : 1;
}
