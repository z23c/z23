/* Copyright 2026 Rhett Creighton.
 * Trace a blended solid and measure its lighting. */
#include "zvoxelsdf/zvoxelsdf.h"
#include <math.h>
#include <stdio.h>

static double scene(zv_vec p, const void *context)
{
    (void)context;
    double a = zv_sphere(p,(zv_vec){14,16,16},6);
    double b = zv_box(p,(zv_vec){20,16,16},(zv_vec){4,4,4});
    return zv_union(a,b,2);
}

int main(void)
{
    static uint32_t pages[64];
    static zv_brick pool[64];
    zv_grid g;
    zv_spec s = {4,4,4,pages,64,pool,64,scene,NULL,1};
    if (!zv_build(&g,s)) return 1;
    zv_ray ray = {{0,16,16},{1,0,0},0,31,1e-7,256};
    double t = zv_trace(&g,ray);
    zv_vec p = {t,16,16}, n = zv_normal(&g,p,0.5);
    zv_ray sun = {p,n,0.01,6,1e-7,256};
    double light = zv_shadow(&g,sun,8), ao = zv_ao(&g,p,n,4,32);
    if (!isfinite(t+light+ao)) return 1;
    printf("bricks %zu/64  hit %.6f  light %.4f  visibility %.4f\n",g.used,t,light,ao);
    return 0;
}
