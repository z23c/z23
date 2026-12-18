// SPDX-License-Identifier: Apache-2.0
#include <zsample/zsample.h>
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zsmp_vec3 h;
    double pdf;
    if (!zsmp_ggx_vndf((zsmp_vec3){0, 0, 1}, 0.2, 0.4,
                       zsmp_sobol_owen(1, 0, 42), zsmp_sobol_owen(1, 1, 42),
                       &h, &pdf)) return 1;
    printf("zsample %016" PRIx64 "  h=(%.6f, %.6f, %.6f)  pdf=%.6f\n",
           zsmp_digest(), h.x, h.y, h.z, pdf);
    return 0;
}
