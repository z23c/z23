/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: camera. */
#include "render_math.h"

static void mat4_zero(float *m)
{
    memset(m, 0, 16u * sizeof(float));
}

/* Max-abs scaling keeps a tiny or huge vector in the normal double range. */
static int cross_norm(float o[3], const float a[3], const float b[3])
{
    double cx = (double)a[1] * (double)b[2] - (double)a[2] * (double)b[1];
    double cy = (double)a[2] * (double)b[0] - (double)a[0] * (double)b[2];
    double cz = (double)a[0] * (double)b[1] - (double)a[1] * (double)b[0];
    return norm_from(o, cx, cy, cz);
}

static int look_at(float *view, const float eye[3], const float center[3],
                   const float up[3])
{
    float f[3], s[3], u[3];
    double tx, ty, tz;
    if (!norm_from(f, (double)center[0] - (double)eye[0], (double)center[1] - (double)eye[1],
                   (double)center[2] - (double)eye[2]))
        return 0;
    if (!cross_norm(s, f, up))
        return 0;
    if (!cross_norm(u, s, f))
        return 0;
    mat4_zero(view);
    view[0] = s[0];
    view[4] = s[1];
    view[8] = s[2];
    view[1] = u[0];
    view[5] = u[1];
    view[9] = u[2];
    view[2] = -f[0];
    view[6] = -f[1];
    view[10] = -f[2];
    tx = -((double)s[0] * eye[0] + (double)s[1] * eye[1] + (double)s[2] * eye[2]);
    ty = -((double)u[0] * eye[0] + (double)u[1] * eye[1] + (double)u[2] * eye[2]);
    tz = (double)f[0] * eye[0] + (double)f[1] * eye[1] + (double)f[2] * eye[2];
    if (!isfinite(tx) || !isfinite(ty) || !isfinite(tz))
        return 0;
    view[12] = (float)tx;
    view[13] = (float)ty;
    view[14] = (float)tz;
    view[15] = 1.f;
    return fin(view[12]) && fin(view[13]) && fin(view[14]);
}

static int entries_finite(const float *m)
{
    unsigned i;
    for (i = 0; i < 16u; i++) {
        if (!fin(m[i]))
            return 0;
    }
    return 1;
}

static int mul_mat(float *out, const float *a, const float *b)
{
    float t[16];
    unsigned col, row;
    for (col = 0; col < 4u; col++) {
        for (row = 0; row < 4u; row++) {
            double s = (double)a[row] * (double)b[col * 4u] +
                       (double)a[4u + row] * (double)b[col * 4u + 1u] +
                       (double)a[8u + row] * (double)b[col * 4u + 2u] +
                       (double)a[12u + row] * (double)b[col * 4u + 3u];
            if (!isfinite(s))
                return 0;
            t[col * 4u + row] = (float)s;
            if (!fin(t[col * 4u + row]))
                return 0;
        }
    }
    memcpy(out, t, sizeof t);
    return 1;
}

static int persp_args(float fov_y, float aspect, float zn, float zf)
{
    if (!fin(fov_y) || !fin(aspect) || !fin(zn) || !fin(zf))
        return 0;
    if (!(fov_y > 0.f) || !(fov_y < 3.14159265f))
        return 0;
    if (!(aspect > 0.f) || !(zn > 0.f) || !(zf > zn))
        return 0;
    return 1;
}

static int persp_coeffs(float fov_y, float aspect, float zn, float zf, double out[4])
{
    double half = tan((double)fov_y * 0.5);
    double f, span, num, sum;
    if (!isfinite(half) || !(half > 0.0))
        return 0;
    f = 1.0 / half;
    span = (double)zn - (double)zf;
    num = 2.0 * (double)zf * (double)zn;
    sum = (double)zf + (double)zn;
    if (!isfinite(f) || !(f > 0.0) || !isfinite(span) || !(span < 0.0))
        return 0;
    if (!isfinite(num) || !isfinite(sum) || num == 0.0)
        return 0;
    out[0] = f / (double)aspect;
    out[1] = f;
    out[2] = sum / span;
    out[3] = num / span;
    return 1;
}

static int coeffs_usable(const double c[4])
{
    unsigned i;
    for (i = 0; i < 4u; i++) {
        if (!isfinite(c[i]) || c[i] == 0.0)
            return 0;
    }
    return 1;
}

static int proj_perspective(float *m, float fov_y, float aspect, float zn, float zf)
{
    double c[4];
    if (!persp_args(fov_y, aspect, zn, zf) || !persp_coeffs(fov_y, aspect, zn, zf, c))
        return 0;
    if (!coeffs_usable(c))
        return 0;
    mat4_zero(m);
    m[0] = (float)c[0];
    m[5] = (float)c[1];
    m[10] = (float)c[2];
    m[11] = -1.f;
    m[14] = (float)c[3];
    return fin(m[0]) && fin(m[5]) && fin(m[10]) && fin(m[14]) && m[0] != 0.f && m[5] != 0.f;
}

static int ortho_span(float lo, float hi, double *span, double *mid)
{
    double s = (double)hi - (double)lo;
    if (!isfinite(s) || !(s > 0.0))
        return 0;
    *span = s;
    *mid = (double)hi + (double)lo;
    return isfinite(*mid);
}

static int ortho_finite(float l, float r, float b, float t, float zn, float zf)
{
    return fin(l) && fin(r) && fin(b) && fin(t) && fin(zn) && fin(zf);
}

static int scale_nonzero(const float *m)
{
    return fin(m[0]) && fin(m[5]) && fin(m[10]) && m[0] != 0.f && m[5] != 0.f && m[10] != 0.f &&
           fin(m[12]) && fin(m[13]) && fin(m[14]);
}

static int proj_ortho(float *m, float l, float r, float b, float t, float zn, float zf)
{
    double rl, tb, fn, ml, mt, mz;
    if (!ortho_finite(l, r, b, t, zn, zf))
        return 0;
    if (!ortho_span(l, r, &rl, &ml) || !ortho_span(b, t, &tb, &mt))
        return 0;
    if (!ortho_span(zn, zf, &fn, &mz))
        return 0;
    mat4_zero(m);
    m[0] = (float)(2.0 / rl);
    m[5] = (float)(2.0 / tb);
    m[10] = (float)(-2.0 / fn);
    m[12] = (float)(-ml / rl);
    m[13] = (float)(-mt / tb);
    m[14] = (float)(-mz / fn);
    m[15] = 1.f;
    return scale_nonzero(m);
}

static double det3(double a, double b, double c, double d, double e, double f, double g,
                   double h, double i)
{
    return a * (e * i - f * h) - b * (d * i - f * g) + c * (d * h - e * g);
}

/* Determinant of the already-narrowed column-major floats, in double. */
static double mat4_det(const float *m)
{
    double m00 = m[0], m01 = m[4], m02 = m[8], m03 = m[12];
    double m10 = m[1], m11 = m[5], m12 = m[9], m13 = m[13];
    double m20 = m[2], m21 = m[6], m22 = m[10], m23 = m[14];
    double m30 = m[3], m31 = m[7], m32 = m[11], m33 = m[15];
    return m00 * det3(m11, m12, m13, m21, m22, m23, m31, m32, m33) -
           m01 * det3(m10, m12, m13, m20, m22, m23, m30, m32, m33) +
           m02 * det3(m10, m11, m13, m20, m21, m23, m30, m31, m33) -
           m03 * det3(m10, m11, m12, m20, m21, m22, m30, m31, m32);
}

/* Rows 2 and 3 (0-based). All 2x2 minors zero means identical or collinear. */
static int rows23_dependent(const float *m)
{
    double a0 = m[2], a1 = m[6], a2 = m[10], a3 = m[14];
    double b0 = m[3], b1 = m[7], b2 = m[11], b3 = m[15];
    double minor[6];
    unsigned i;
    minor[0] = a0 * b1 - a1 * b0;
    minor[1] = a0 * b2 - a2 * b0;
    minor[2] = a0 * b3 - a3 * b0;
    minor[3] = a1 * b2 - a2 * b1;
    minor[4] = a1 * b3 - a3 * b1;
    minor[5] = a2 * b3 - a3 * b2;
    for (i = 0; i < 6u; i++) {
        if (!isfinite(minor[i]))
            return 1;
        if (minor[i] != 0.0)
            return 0;
    }
    return 1;
}

static int view_proj_usable(const float *m)
{
    double det = mat4_det(m);
    if (det == 0.0 || !isfinite(det) || rows23_dependent(m))
        return 0;
    return 1;
}

static int store_camera(zrender_camera *cam, const float *view, const float *proj)
{
    zrender_camera next;
    if (!entries_finite(view) || !entries_finite(proj))
        return 0;
    memcpy(next.view, view, sizeof next.view);
    memcpy(next.proj, proj, sizeof next.proj);
    if (!mul_mat(next.view_proj, proj, view))
        return 0;
    if (!entries_finite(next.view_proj) || !view_proj_usable(next.view_proj))
        return 0;
    *cam = next;
    return 1;
}

bool zrender_camera_perspective(zrender_camera *cam, float fov_y, float aspect,
                                float znear, float zfar, const float eye[3],
                                const float center[3], const float up[3])
{
    float view[16], proj[16];
    if (!cam || !fin3(eye) || !fin3(center) || !fin3(up))
        return false;
    if (!look_at(view, eye, center, up))
        return false;
    if (!proj_perspective(proj, fov_y, aspect, znear, zfar))
        return false;
    return store_camera(cam, view, proj);
}

bool zrender_camera_ortho(zrender_camera *cam, float left, float right,
                          float bottom, float top, float znear, float zfar,
                          const float eye[3], const float center[3],
                          const float up[3])
{
    float view[16], proj[16];
    if (!cam || !fin3(eye) || !fin3(center) || !fin3(up))
        return false;
    if (!look_at(view, eye, center, up))
        return false;
    if (!proj_ortho(proj, left, right, bottom, top, znear, zfar))
        return false;
    return store_camera(cam, view, proj);
}
