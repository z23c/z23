#include "zrestirgi/zrestirgi.h"
#include <stdio.h>

int main(void)
{
    zgi_sample a = {{0,0,2}, {0,0,-1}, 3}, b = {{1,0,2}, {0,0,-1}, 1};
    zgi_reservoir pixel = {0}, neighbor = {0}, result;
    if (!zgi_update(&pixel, &a, a.radiance, 0.5, 0.4)
        || !zgi_update(&neighbor, &b, b.radiance, 0.5, 0.8)) return 1;
    zgi_pair pair = {&neighbor, b.radiance, a.radiance, 1, 1, 0.6};
    if (!zgi_spatial(&result, &pixel, &pair, 1)) return 1;
    printf("W=%.6f  light=%.6f\n", result.W, result.W * result.y.radiance);
    return 0;
}
