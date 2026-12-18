/* SPDX-License-Identifier: Apache-2.0 */
#include "zanim_internal.h"

static zanim_trs inverse(zanim_trs pose)
{
    pose.r = conjugate(qnorm(pose.r));
    pose.t = quat_rot(pose.r, vscale(pose.t, -1));
    return pose;
}

int zanim_fk(const zanim_bone *bones, const zanim_trs *local, uint32_t count,
             zanim_trs *model, zanim_dq *palette)
{
    if (!local || !model || !palette || zanim_validate_skeleton(bones, count))
        return -1;
    /* Temporarily store bind models in the palette until all children
     * have consumed their parent. */
    for (uint32_t i = 0; i < count; ++i) {
        zanim_trs bind = bones[i].bind;
        if (!rigid(bind) || !rigid(local[i]))
            return -1;
        int32_t p = bones[i].parent_idx;
        if (p >= 0) {
            zanim_trs parent;
            if (zanim_dq_to_trs(palette[p], &parent))
                return -1;
            bind = mul_trs(parent, bind);
        }
        if (zanim_dq_from_trs(bind, &palette[i]))
            return -1;
    }
    if (zanim_eval_world_poses(bones, local, count, model))
        return -1;
    for (uint32_t i = 0; i < count; ++i) {
        zanim_trs bind;
        if (zanim_dq_to_trs(palette[i], &bind) ||
            zanim_dq_from_trs(mul_trs(model[i], inverse(bind)), &palette[i]))
            return -1;
    }
    return 0;
}

static zanim_trs apply_delta(zanim_trs base, zanim_trs layer, float w)
{
    zanim_quat delta = qslerp(qident(), qnorm(layer.r), w);
    base.r = qnorm(qmul(qnorm(base.r), delta));
    base.t = vadd(base.t, vscale(layer.t, w));
    return base;
}

static int valid_weight(float w)
{
    return w >= 0 && w <= 1;
}

int zanim_layer(const zanim_trs *base, const zanim_trs *layer, const float *mask,
                uint32_t count, float weight, bool additive, zanim_trs *out)
{
    if (!base || !layer || !mask || !out || !count || !valid_weight(weight))
        return -1;
    for (uint32_t i = 0; i < count; ++i) {
        if (!rigid(base[i]) || !rigid(layer[i]) || !valid_weight(mask[i]))
            return -1;
        float w = mask[i] * weight;
        if (!w)
            out[i] = base[i];
        else if (additive)
            out[i] = apply_delta(base[i], layer[i], w);
        else
            out[i] = lerp_trs(base[i], layer[i], w);
        if (!rigid(out[i]))
            return -1;
    }
    return 0;
}
