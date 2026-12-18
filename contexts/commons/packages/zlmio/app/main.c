// SPDX-License-Identifier: Apache-2.0
#include "zlmio/zlmio.h"
#include <stdio.h>

int main(void)
{
    zlmi_tile tile = {ZLMI_RGB9E5, 16,16,3,4,1,1,128,{0}};
    float light[3] = {4,2,1}, restored[3];
    uint8_t buffer[ZLMI_HEADER+4], digest[32];
    size_t n = zlmi_encode(&tile, light, 3, buffer, sizeof buffer);
    if (!zlmi_decode(buffer, n, &tile, restored, 3))
        return 1;
    zlmi_zone zone = {{0,0,0}, {12,1,8}, {6,0,0}, 0.03f, 584};
    zlmi_instance items[256];
    size_t count = zlmi_scatter(&zone, items, 256);
    zlmi_digest(items, count, digest);
    printf("ZLM1 %zu bytes, RGB %g %g %g, %zu pieces, SHA3-256 ",
           n, restored[0], restored[1], restored[2], count);
    for (unsigned i = 0; i < 32; ++i)
        printf("%02x", (unsigned)digest[i]);
    puts("");
    return count == 256 ? 0 : 1;
}
