/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmp_internal.h"

int zmp_box_ok(const struct zmp_aabb *box)
{
    if (!box) return 0;
    if (!zmp_f_finite(box->min_x)) return 0;
    if (!zmp_f_finite(box->min_y)) return 0;
    if (!zmp_f_finite(box->min_z)) return 0;
    if (!zmp_f_finite(box->max_x)) return 0;
    if (!zmp_f_finite(box->max_y)) return 0;
    if (!zmp_f_finite(box->max_z)) return 0;
    if (box->max_x < box->min_x) return 0;
    if (box->max_y < box->min_y) return 0;
    if (box->max_z < box->min_z) return 0;
    return 1;
}

static int axis_inside(float p, float lo, float hi)
{
    if (!zmp_f_finite(p)) return 0;
    if (p < lo) return 0;
    if (p > hi) return 0;
    return 1;
}

static uint16_t quant_axis(float p, float lo, float hi)
{
    double ext = (double)hi - (double)lo;
    double t;
    if (!(ext > 0.0)) return 0;
    t = ((double)p - (double)lo) / ext;
    if (t <= 0.0) return 0;
    if (t >= 1.0) return 65535;
    return zmp_unorm((float)t);
}

static float dequant_axis(uint16_t code, float lo, float hi)
{
    double ext = (double)hi - (double)lo;
    if (!(ext > 0.0) || code == 0) return lo;
    if (code == 65535) return hi;
    return (float)((double)lo + ((double)code / 65535.0) * ext);
}

int zmp_pos_encode(const struct zmp_aabb *box, float x, float y, float z,
                   struct zmp_qpos *out)
{
    if (!box || !out) return ZMP_ERR_NULL;
    if (zmp_ranges_overlap(box, sizeof *box, out, sizeof *out))
        return ZMP_ERR_ALIAS;
    if (!zmp_box_ok(box)) return ZMP_ERR_RANGE;
    if (!axis_inside(x, box->min_x, box->max_x)) return ZMP_ERR_RANGE;
    if (!axis_inside(y, box->min_y, box->max_y)) return ZMP_ERR_RANGE;
    if (!axis_inside(z, box->min_z, box->max_z)) return ZMP_ERR_RANGE;
    out->x = quant_axis(x, box->min_x, box->max_x);
    out->y = quant_axis(y, box->min_y, box->max_y);
    out->z = quant_axis(z, box->min_z, box->max_z);
    return ZMP_OK;
}

int zmp_pos_decode(const struct zmp_aabb *box, const struct zmp_qpos *q,
                   struct zmp_vec3 *out)
{
    if (!box || !q || !out) return ZMP_ERR_NULL;
    if (zmp_ranges_overlap(q, sizeof *q, out, sizeof *out)) return ZMP_ERR_ALIAS;
    if (zmp_ranges_overlap(box, sizeof *box, out, sizeof *out))
        return ZMP_ERR_ALIAS;
    if (!zmp_box_ok(box)) return ZMP_ERR_RANGE;
    out->x = dequant_axis(q->x, box->min_x, box->max_x);
    out->y = dequant_axis(q->y, box->min_y, box->max_y);
    out->z = dequant_axis(q->z, box->min_z, box->max_z);
    return ZMP_OK;
}
