/* SPDX-License-Identifier: Apache-2.0 */
#include "zanim_internal.h"
/* Length of a finite vector. Scale by the max-abs component, then hypot,
 * so 1e20 stays finite and 1e-7 does not flush to zero. */
static double len3(double x, double y, double z)
{
    double m = fabs(x);
    double nx;
    double ny;
    double nz;
    if (fabs(y) > m)
        m = fabs(y);
    if (fabs(z) > m)
        m = fabs(z);
    if (!(m > 0.0) || !isfinite(m))
        return 0.0;
    nx = x / m;
    ny = y / m;
    nz = z / m;
    return m * hypot(nx, hypot(ny, nz));
}

static int ik_lengths(zanim_vec3 root, zanim_vec3 mid, zanim_vec3 tip,
                      double *l1, double *l2)
{
    *l1 = len3((double)mid.x - (double)root.x,
               (double)mid.y - (double)root.y,
               (double)mid.z - (double)root.z);
    *l2 = len3((double)tip.x - (double)mid.x,
               (double)tip.y - (double)mid.y,
               (double)tip.z - (double)mid.z);
    if (!(isfinite(*l1) && isfinite(*l2)))
        return 0;
    if (!(*l1 > 0.0) || !(*l2 > 0.0))
        return 0;
    return 1;
}

static zanim_vec3 ik_side(zanim_vec3 dir, zanim_vec3 pole_rel)
{
    zanim_vec3 axis;
    zanim_vec3 up;
    zanim_vec3 bend;
    zanim_vec3 fallback;
    axis.x = 0.f;
    axis.y = 0.f;
    axis.z = 1.f;
    up.x = 0.f;
    up.y = 1.f;
    up.z = 0.f;
    bend = vsub(pole_rel, vscale(dir, vdot(pole_rel, dir)));
    fallback = vcross(dir, axis);
    if (!(vlen(fallback) > 1e-6f))
        fallback = vcross(dir, up);
    if (!(vlen(fallback) > 1e-6f)) {
        fallback.x = 1.f;
        fallback.y = 0.f;
        fallback.z = 0.f;
    }
    return vnorm(bend, vnorm(fallback, axis));
}

/* Law of cosines on lengths scaled by their max-abs so tiny bones do not
 * take the cos = 0 fallback and huge reaches stay finite. */
static double law_cos(double l1, double reach, double l2)
{
    double m = l1;
    double a;
    double b;
    double r;
    double denom;
    double c;
    if (l2 > m)
        m = l2;
    if (reach > m)
        m = reach;
    if (!(m > 0.0) || !(reach > 0.0) || !isfinite(m))
        return 1.0;
    a = l1 / m;
    b = l2 / m;
    r = reach / m;
    denom = 2.0 * a * r;
    if (!(denom > 0.0) || !isfinite(denom))
        return 1.0;
    c = (a * a + r * r - b * b) / denom;
    if (!isfinite(c))
        return 1.0;
    if (c > 1.0)
        return 1.0;
    if (c < -1.0)
        return -1.0;
    return c;
}

static void ik_place(zanim_vec3 root, zanim_vec3 target, zanim_vec3 pole,
                     double l1, double l2, zanim_vec3 *out_mid, zanim_vec3 *out_tip)
{
    double dx = (double)target.x - (double)root.x;
    double dy = (double)target.y - (double)root.y;
    double dz = (double)target.z - (double)root.z;
    double dist = len3(dx, dy, dz);
    double max_r = l1 + l2;
    double min_r = fabs(l1 - l2);
    double reach = dist;
    double cos_a;
    double sin_a;
    double dirx;
    double diry;
    double dirz;
    zanim_vec3 dir;
    zanim_vec3 side;
    if (!isfinite(reach))
        reach = max_r;
    if (reach < min_r)
        reach = min_r;
    if (reach > max_r)
        reach = max_r;
    if (!(dist > 0.0) || !isfinite(dist)) {
        dirx = 0.0;
        diry = 0.0;
        dirz = 1.0;
    } else {
        dirx = dx / dist;
        diry = dy / dist;
        dirz = dz / dist;
    }
    cos_a = law_cos(l1, reach, l2);
    sin_a = sqrt(fmax(0.0, 1.0 - cos_a * cos_a));
    dir.x = (float)dirx;
    dir.y = (float)diry;
    dir.z = (float)dirz;
    side = ik_side(dir, vsub(pole, root));
    out_mid->x = (float)((double)root.x + dirx * cos_a * l1 + (double)side.x * sin_a * l1);
    out_mid->y = (float)((double)root.y + diry * cos_a * l1 + (double)side.y * sin_a * l1);
    out_mid->z = (float)((double)root.z + dirz * cos_a * l1 + (double)side.z * sin_a * l1);
    out_tip->x = (float)((double)root.x + dirx * reach);
    out_tip->y = (float)((double)root.y + diry * reach);
    out_tip->z = (float)((double)root.z + dirz * reach);
}

int zanim_solve_2bone_ik(zanim_vec3 root, zanim_vec3 mid, zanim_vec3 tip,
                         zanim_vec3 target, zanim_vec3 pole,
                         zanim_vec3 *out_mid, zanim_vec3 *out_tip)
{
    double l1;
    double l2;
    if (!out_mid || !out_tip)
        return -1;
    if (!vec3_ok(root) || !vec3_ok(mid) || !vec3_ok(tip))
        return -1;
    if (!vec3_ok(target) || !vec3_ok(pole))
        return -1;
    if (!ik_lengths(root, mid, tip, &l1, &l2))
        return -1;
    ik_place(root, target, pole, l1, l2, out_mid, out_tip);
    if (!vec3_ok(*out_mid) || !vec3_ok(*out_tip))
        return -1;
    return 0;
}
