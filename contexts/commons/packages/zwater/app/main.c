// SPDX-License-Identifier: Apache-2.0
#include "zwater/zwater.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zwtr_interface face = {{0.6, 0, -0.8}, {0, 0, 1}, 1, 1.333};
    zwtr_ray ray;
    zwtr_pool pool = {0, 0, 0, 2, 0.041, 3};
    zwtr_sample sample;
    if (!zwtr_refract(&face, &ray) || !zwtr_caustic(&pool, &sample))
        return 1;
    printf("R %.6f T %.6f focus %.6f foam %.6f digest %016" PRIx64 "\n",
           ray.R, ray.T, sample.intensity, sample.foam, zwtr_digest(&sample));
    for (int i = 0; i < 3; ++i) {
        zwtr_band band = {zwtr_pool_rgb[i], pool.depth, 0.2};
        zwtr_light light;
        if (!zwtr_absorb(&band, &light))
            return 1;
        printf("%c transmission %.6f scatter %.6f\n", "RGB"[i],
               light.transmission, light.scatter);
    }
    return 0;
}
