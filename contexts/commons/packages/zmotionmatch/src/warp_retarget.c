/* SPDX-License-Identifier: Apache-2.0 */
#include "zmotionmatch/zmotionmatch.h"
#include <math.h>

zmm_root zmm_warp_root(zmm_root sample, zmm_root end, zmm_root target,
    double t0, double t1, double time)
{
    if (!(t1 > t0) || time <= t0) return sample;
    double u = fmin(1, (time-t0)/(t1-t0));
    double weight = u*u*u*(10 + u*(6*u-15));
    double angle = target.yaw - end.yaw;
    double turn = weight*atan2(sin(angle), cos(angle));
    double c = cos(turn), s = sin(turn);
    /* Rotate about the authored endpoint so post-window motion follows
       the new heading, including when the shortest turn crosses pi. */
    double x = sample.position.x-end.position.x;
    double z = sample.position.z-end.position.z;
    double v = 1-weight;
    return (zmm_root){{
        v*end.position.x + weight*target.position.x + c*x + s*z,
        v*end.position.y + weight*target.position.y + (sample.position.y-end.position.y),
        v*end.position.z + weight*target.position.z - s*x + c*z},
        sample.yaw + turn};
}

zmm_vector zmm_contact_local(zmm_root warped, zmm_vector plant)
{
    double c = cos(warped.yaw), s = sin(warped.yaw);
    double x = plant.x-warped.position.x, z = plant.z-warped.position.z;
    return (zmm_vector){c*x-s*z, plant.y-warped.position.y, s*x+c*z};
}

int zmm_retarget(double source_height, double target_height, zmm_vector root,
    const zmm_quat *local, size_t count, zmm_vector *scaled, zmm_quat *out)
{
    if (!scaled || (count && (!local || !out))) return 0;
    if (!(source_height > 0) || !(target_height > 0)) return 0;
    double ratio = target_height/source_height;
    if (!isfinite(ratio) || ratio <= 0) return 0;
    zmm_vector result = {root.x*ratio, root.y*ratio, root.z*ratio};
    if (!isfinite(result.x) || !isfinite(result.y) || !isfinite(result.z)) return 0;
    for (size_t i = 0; i < count; ++i)
        out[i] = zmm_quat_normalize(local[i]);
    *scaled = result;
    return 1;
}

zmm_vector zmm_retarget_foot(zmm_vector foot, double ratio,
    double source_floor, double target_floor)
{
    return (zmm_vector){foot.x*ratio, target_floor + (foot.y-source_floor), foot.z*ratio};
}
