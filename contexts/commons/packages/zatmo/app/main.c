// SPDX-License-Identifier: Apache-2.0
#include "zatmo/zatmo.h"
#include <stdio.h>

int main(void)
{
    static zatm_rgb t[128*48], psi[33*16], f[33*16], sky[65*65];
    static zatm_sample fog[17*17*16];
    zatm_model m = {zatm_standard(), {t,128,48,128*48},
                    {psi,33,16,33*16}, {f,33,16,33*16}};
    zatm_camera camera = {6360, 0.8660254037844386, true};
    zatm_rgb sunset;
    uint8_t hash[32];
    if (!zatm_precompute(m) ||
        !zatm_transmittance(m, 6360, 0.034899496702501, &sunset) ||
        !zatm_skyview(m, camera, (zatm_grid){sky,65,65,65*65}) ||
        !zatm_aerial(m, camera, (zatm_volume){fog,17,17,16,17*17*16,100}) ||
        !zatm_digest(sky, 65*65, hash)) {
        fputs("Atmosphere precomputation failed\n", stderr);
        return 1;
    }
    zatm_rgb zenith = sky[64*65];
    printf("Zenith RGB %.8f %.8f %.8f\n", zenith.c[0], zenith.c[1], zenith.c[2]);
    printf("Sunset RGB %.8f %.8f %.8f\n", sunset.c[0], sunset.c[1], sunset.c[2]);
    printf("100 km horizon green transmission %.8f\n", fog[(15*17+8)*17].transmittance.c[1]);
    printf("Sky SHA3-256 ");
    for (size_t i = 0; i < sizeof hash; ++i)
        printf("%02x", (unsigned)hash[i]);
    puts("");
    return 0;
}
