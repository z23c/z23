/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zqoicodec/zqoicodec.h"

#include <stdio.h>

int main(void)
{
    uint8_t pix[3] = {255, 0, 0};
    uint8_t enc[32];
    uint8_t dec[4];
    zqoicodec_desc d = {1, 1, 3, 0};
    zqoicodec_desc got;
    size_t n = 0;
    size_t m = 0;
    int st = zqoicodec_encode(pix, &d, enc, sizeof enc, &n);

    if (st != ZQOI_OK)
        return 1;
    st = zqoicodec_decode(enc, n, dec, sizeof dec, 4, &got, &m);
    if (st != ZQOI_OK)
        return 1;
    if (n != 23u)
        return 1;
    if (dec[0] != 255u)
        return 1;
    if (dec[3] != 255u)
        return 1;
    if (m != 4u)
        return 1;
    printf("%s %lu %u %u\n", zqoicodec_status_name(st), (unsigned long)n, dec[0],
           got.channels);
    return 0;
}
