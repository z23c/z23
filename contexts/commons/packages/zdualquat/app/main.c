/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdualquat/zdualquat.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

int main(void)
{
    zdq_pose bones[2], halfway;
    const zdq_vertex wrist = {{1,0,0}, {1,0,0}};
    const double weights[] = {0.5, 0.5};
    zdq_vertex v;
    zdq_vec camera;
    uint64_t digest;
    if (!zdq_make((zdq_quat){1,0,0,0}, (zdq_vec){0}, &bones[0]) ||
        !zdq_make((zdq_quat){0,0,0,1}, (zdq_vec){0,0,2}, &bones[1]) ||
        !zdq_sclerp(bones[0], bones[1], 0.5, &halfway) ||
        !zdq_point(halfway, wrist.point, &camera) ||
        !zdq_skin(bones, 2, weights, 2, &wrist, 1, &v, 1) ||
        !zdq_digest(&v, 1, &digest)) return 1;
    printf("Screw midpoint (%.3f, %.3f, %.3f)  wrist radius %.4f  %016" PRIx64 "\n",
           camera.x, camera.y, camera.z, hypot(v.point.x,v.point.y), digest);
    return 0;
}
