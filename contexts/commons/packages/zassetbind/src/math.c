/* SPDX-License-Identifier: Apache-2.0 */
#include "zab_internal.h"

static float dot3(const float *a, const float *b)
{
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}

bool zab_quat_normalize(zanim_quat *q)
{
    float values[4];
    double n = 0;
    if (!q)
        return false;
    memcpy(values, q, sizeof values);
    for (unsigned i = 0; i < 4; ++i) {
        if (!isfinite(values[i]))
            return false;
        n += (double)values[i] * values[i];
    }
    if (!(n > 1e-20) || !isfinite(n))
        return false;
    n = sqrt(n);
    for (unsigned i = 0; i < 4; ++i)
        values[i] = (float)(values[i] / n);
    memcpy(q, values, sizeof values);
    return true;
}

static zanim_quat rotation_from_columns(const float m[16])
{
    zanim_quat q;
    float trace = m[0] + m[5] + m[10];
    if (trace > 0) {
        float s = sqrtf(trace + 1) * 2;
        q = (zanim_quat){(m[6] - m[9]) / s, (m[8] - m[2]) / s,
                         (m[1] - m[4]) / s, s / 4};
    } else if (m[0] > m[5] && m[0] > m[10]) {
        float s = sqrtf(1 + m[0] - m[5] - m[10]) * 2;
        q = (zanim_quat){s / 4, (m[4] + m[1]) / s,
                         (m[8] + m[2]) / s, (m[6] - m[9]) / s};
    } else if (m[5] > m[10]) {
        float s = sqrtf(1 + m[5] - m[0] - m[10]) * 2;
        q = (zanim_quat){(m[4] + m[1]) / s, s / 4,
                         (m[9] + m[6]) / s, (m[8] - m[2]) / s};
    } else {
        float s = sqrtf(1 + m[10] - m[0] - m[5]) * 2;
        q = (zanim_quat){(m[8] + m[2]) / s, (m[9] + m[6]) / s,
                         s / 4, (m[1] - m[4]) / s};
    }
    return q;
}

static bool matrix_finite(const float m[16])
{
    for (unsigned i = 0; i < 16; ++i)
        if (!isfinite(m[i]))
            return false;
    return true;
}

static bool orthogonal_columns(const float m[16])
{
    for (unsigned a = 0; a < 3; ++a)
        for (unsigned b = a + 1; b < 3; ++b)
            if (fabsf(dot3(m + a * 4, m + b * 4)) > 1e-4f)
                return false;
    return true;
}

static bool affine_header_ok(const float matrix[16])
{
    return matrix && matrix_finite(matrix) && fabsf(matrix[15] - 1) <= 1e-5f &&
           fabsf(matrix[3]) <= 1e-5f && fabsf(matrix[7]) <= 1e-5f &&
           fabsf(matrix[11]) <= 1e-5f;
}

static bool extract_axes(float m[16], float scale[3])
{
    for (unsigned c = 0; c < 3; ++c) {
        float *column = m + c * 4;
        float length = sqrtf(dot3(column, column));
        if (!(length > 1e-8f) || !isfinite(length))
            return false;
        scale[c] = length;
        for (unsigned r = 0; r < 3; ++r)
            column[r] /= length;
    }
    return orthogonal_columns(m);
}

bool zab_matrix_to_trs(const float matrix[16], zanim_trs *out)
{
    float m[16], scale[3];
    zanim_trs result = {0};
    if (!out || !affine_header_ok(matrix))
        return false;
    memcpy(m, matrix, sizeof m);
    result.t = (zanim_vec3){m[12], m[13], m[14]};
    if (!extract_axes(m, scale))
        return false;
    memcpy(&result.s, scale, sizeof scale);
    float cross[3] = {m[5] * m[10] - m[6] * m[9],
                      m[6] * m[8] - m[4] * m[10],
                      m[4] * m[9] - m[5] * m[8]};
    if (dot3(m, cross) < 0) {
        result.s.x = -result.s.x;
        for (unsigned r = 0; r < 3; ++r)
            m[r] = -m[r];
    }
    result.r = rotation_from_columns(m);
    if (!zab_quat_normalize(&result.r))
        return false;
    *out = result;
    return true;
}

static zsk_vec3 rotate(zanim_quat q, zsk_vec3 v)
{
    zsk_vec3 u = {q.x, q.y, q.z};
    zsk_vec3 t = {2 * (u.y * v.z - u.z * v.y),
                  2 * (u.z * v.x - u.x * v.z),
                  2 * (u.x * v.y - u.y * v.x)};
    zsk_vec3 cross = {u.y * t.z - u.z * t.y,
                      u.z * t.x - u.x * t.z,
                      u.x * t.y - u.y * t.x};
    return (zsk_vec3){v.x + q.w * t.x + cross.x,
                      v.y + q.w * t.y + cross.y,
                      v.z + q.w * t.z + cross.z};
}

zanim_trs zab_trs_multiply(zanim_trs parent, zanim_trs child)
{
    zsk_vec3 scaled = {child.t.x * parent.s.x,
                       child.t.y * parent.s.y, child.t.z * parent.s.z};
    zsk_vec3 translated = rotate(parent.r, scaled);
    zanim_trs out = {.t = {parent.t.x + translated.x,
                           parent.t.y + translated.y, parent.t.z + translated.z},
                     .s = {parent.s.x * child.s.x,
                           parent.s.y * child.s.y, parent.s.z * child.s.z}};
    zanim_quat a = parent.r, b = child.r;
    out.r = (zanim_quat){a.w * b.x + a.x * b.w + a.y * b.z - a.z * b.y,
                         a.w * b.y - a.x * b.z + a.y * b.w + a.z * b.x,
                         a.w * b.z + a.x * b.y - a.y * b.x + a.z * b.w,
                         a.w * b.w - a.x * b.x - a.y * b.y - a.z * b.z};
    (void)zab_quat_normalize(&out.r);
    return out;
}

bool zab_unit_scale(const zanim_vec3 *s)
{
    return s && fabsf(s->x - 1) < 1e-4f && fabsf(s->y - 1) < 1e-4f &&
           fabsf(s->z - 1) < 1e-4f;
}

zsk_vec3 zab_transform_point(zanim_trs transform, zsk_vec3 point)
{
    zsk_vec3 scaled = {point.x * transform.s.x,
                       point.y * transform.s.y, point.z * transform.s.z};
    zsk_vec3 out = rotate(transform.r, scaled);
    out.x += transform.t.x;
    out.y += transform.t.y;
    out.z += transform.t.z;
    return out;
}

zsk_vec3 zab_transform_normal(zanim_trs transform, zsk_vec3 normal)
{
    zsk_vec3 scaled = {normal.x / transform.s.x,
                       normal.y / transform.s.y, normal.z / transform.s.z};
    zsk_vec3 out = rotate(transform.r, scaled);
    float n = sqrtf(out.x * out.x + out.y * out.y + out.z * out.z);
    if (n > 1e-12f) {
        out.x /= n;
        out.y /= n;
        out.z /= n;
    }
    return out;
}
