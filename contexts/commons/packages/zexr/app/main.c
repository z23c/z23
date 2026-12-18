/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zexr/zexr.h"

#include <stdio.h>

int main(void)
{
    struct zexr_view v, got;
    float pix[3] = {1.0f, -2.0f, 4.0f};
    float out[3];
    unsigned char buf[512];
    size_t n = 0;
    int rc;
    printf("%u\n", zexr_value(42u));
    rc = zexr_view_init(&v, 1, 1, ZEXR_RGB, ZEXR_HALF);
    if (rc != ZEXR_OK) return 1;
    rc = zexr_encode(pix, 3, &v, buf, sizeof buf, &n);
    if (rc != ZEXR_OK) return 1;
    rc = zexr_decode(buf, n, out, 3, &got);
    if (rc != ZEXR_OK) return 1;
    printf("%u %u\n", (unsigned)n, (unsigned)got.channels);
    return 0;
}
