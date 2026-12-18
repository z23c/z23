// SPDX-License-Identifier: Apache-2.0
#include <zshadowvsm/zshadowvsm.h>
#include <stdio.h>

int main(void)
{
    const double depth[] = {2, 2, 2, 8, 8};
    zvsm_query q = {.depth = depth,
                    .count = 5,
                    .width = 5,
                    .height = 1,
                    .x = 2,
                    .search_radius = 2,
                    .receiver = 6,
                    .light_size = 2,
                    .texel = 1,
                    .normal = {0, 0, 1}};
    zvsm_result result;
    uint8_t digest[32];
    if (!zvsm_pcss(&q, &result) || !zvsm_digest(&result, digest)) {
        fputs("Shadow evaluation failed\n", stderr);
        return 1;
    }
    printf("blocker %g  penumbra %g  visibility %g\n", result.blocker, result.penumbra,
           result.visibility);
    for (size_t i = 0; i < sizeof digest; ++i)
        printf("%02x", (unsigned)digest[i]);
    putchar('\n');
    return 0;
}
