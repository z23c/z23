/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zlightfield/zlightfield.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    enum { side=32 };
    static zl_texel atlas[side*side];
    static double mip[side*side/16];
    zl_volume volume;
    zl_vec center = {0};
    for (int k=0; k<side*side; ++k) {
        zl_vec d;
        zl_uv uv = {(k%side+0.5)/side,(k/side+0.5)/side};
        if (!zl_decode(uv,&d)) return 1;
        atlas[k] = (zl_texel){{0.5+0.5*d.x,0.3,0.7},{-d.x,-d.y,-d.z},2};
    }
    if (!zl_build(&volume,&center,1,side,atlas,side*side,mip,side*side/16)) return 1;
    zl_ray ray = {{0,0.4,0},{1,0,0},5,0.1};
    zl_hit h = zl_trace(&volume,ray);
    if (!h.contributors) return 1;
    printf("hit %.5f %.5f %.5f  rgb %.3f %.3f %.3f  %016" PRIx64 "\n",
           h.position.x,h.position.y,h.position.z,h.rgb.x,h.rgb.y,h.rgb.z,zl_digest(h));
    return 0;
}
