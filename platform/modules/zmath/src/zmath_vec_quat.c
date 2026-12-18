/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Implement scalar, vector, and quaternion operations for the Creator SDK. */
#include "../include/zmath/zmath.h"

#include <float.h>
#include <math.h>

static const double pi = 3.14159265358979323846;

static float narrow_float(double value)
{
    if (value > (double)FLT_MAX)
        return INFINITY;
    if (value < -(double)FLT_MAX)
        return -INFINITY;
    return (float)value;
}

static float finite_result(double value)
{
    return fabs(value) <= (double)FLT_MAX ? (float)value : 0.0f;
}

bool zmath_isfinite_f32(float x)
{
    return isfinite(x);
}

float zmath_clamp_f32(float x, float lower, float upper)
{
    if (!isfinite(lower) || !isfinite(upper))
        return 0.0f;
    if (lower > upper) {
        float swap = lower;
        lower = upper;
        upper = swap;
    }
    return fminf(fmaxf(x, lower), upper);
}

float zmath_lerp_f32(float a, float b, float t)
{
    if (!isfinite(a) || !isfinite(b) || !isfinite(t))
        return 0.0f;
    return a == b ? a : finite_result((1.0 - (double)t) * (double)a + (double)t * (double)b);
}

float zmath_smoothstep_f32(float edge0, float edge1, float x)
{
    if (!isfinite(edge0) || !isfinite(edge1) || isnan(x))
        return 0.0f;
    if (edge0 == edge1)
        return x >= edge0 ? 1.0f : 0.0f;
    double t = fmin(fmax(((double)x - (double)edge0) / ((double)edge1 - (double)edge0), 0.0), 1.0);
    return (float)(t * t * (3.0 - 2.0 * t));
}

float zmath_safe_div_f32(float numerator, float denominator)
{
    if (!isfinite(numerator) || !isfinite(denominator) || fabsf(denominator) < FLT_EPSILON)
        return 0.0f;
    return finite_result((double)numerator / (double)denominator);
}

float zmath_deg_to_rad(float degrees)
{
    return finite_result((double)degrees * (pi / 180.0));
}

float zmath_rad_to_deg(float radians)
{
    return finite_result((double)radians * (180.0 / pi));
}

float zmath_wrap_angle_rad(float radians)
{
    if (!isfinite(radians))
        return 0.0f;
    const float boundary = (float)pi;
    float angle = (float)remainder((double)radians, 2.0 * pi);
    return angle >= boundary ? -boundary : angle;
}

struct zvec2 zmath_vec2_add(struct zvec2 a, struct zvec2 b)
{
    return (struct zvec2){a.x + b.x, a.y + b.y};
}

struct zvec2 zmath_vec2_sub(struct zvec2 a, struct zvec2 b)
{
    return (struct zvec2){a.x - b.x, a.y - b.y};
}

struct zvec2 zmath_vec2_scale(struct zvec2 v, float scale)
{
    return (struct zvec2){v.x * scale, v.y * scale};
}

float zmath_vec2_dot(struct zvec2 a, struct zvec2 b)
{
    return narrow_float((double)a.x * (double)b.x + (double)a.y * (double)b.y);
}

float zmath_vec2_len_sq(struct zvec2 v)
{
    return zmath_vec2_dot(v, v);
}

static double vec2_length(struct zvec2 v)
{
    return sqrt((double)v.x * (double)v.x + (double)v.y * (double)v.y);
}

float zmath_vec2_len(struct zvec2 v)
{
    return narrow_float(vec2_length(v));
}

struct zvec2 zmath_vec2_normalize_safe(struct zvec2 v)
{
    if (!isfinite(v.x) || !isfinite(v.y))
        return (struct zvec2){0};
    double length = vec2_length(v);
    if (length == 0.0)
        return (struct zvec2){0};
    return (struct zvec2){(float)((double)v.x / length), (float)((double)v.y / length)};
}

struct zvec2 zmath_vec2_lerp(struct zvec2 a, struct zvec2 b, float t)
{
    return (struct zvec2){zmath_lerp_f32(a.x, b.x, t), zmath_lerp_f32(a.y, b.y, t)};
}

float zmath_vec2_distance(struct zvec2 a, struct zvec2 b)
{
    double dx = (double)a.x - (double)b.x;
    double dy = (double)a.y - (double)b.y;
    return narrow_float(sqrt(dx * dx + dy * dy));
}

struct zvec3 zmath_vec3_add(struct zvec3 a, struct zvec3 b)
{
    return (struct zvec3){a.x + b.x, a.y + b.y, a.z + b.z};
}

struct zvec3 zmath_vec3_sub(struct zvec3 a, struct zvec3 b)
{
    return (struct zvec3){a.x - b.x, a.y - b.y, a.z - b.z};
}

struct zvec3 zmath_vec3_scale(struct zvec3 v, float scale)
{
    return (struct zvec3){v.x * scale, v.y * scale, v.z * scale};
}

float zmath_vec3_dot(struct zvec3 a, struct zvec3 b)
{
    return narrow_float((double)a.x * (double)b.x + (double)a.y * (double)b.y +
                        (double)a.z * (double)b.z);
}

float zmath_vec3_len_sq(struct zvec3 v)
{
    return zmath_vec3_dot(v, v);
}

static double vec3_length(struct zvec3 v)
{
    return sqrt((double)v.x * (double)v.x + (double)v.y * (double)v.y + (double)v.z * (double)v.z);
}

float zmath_vec3_len(struct zvec3 v)
{
    return narrow_float(vec3_length(v));
}

struct zvec3 zmath_vec3_normalize_safe(struct zvec3 v)
{
    if (!isfinite(v.x) || !isfinite(v.y) || !isfinite(v.z))
        return (struct zvec3){0};
    double length = vec3_length(v);
    if (length == 0.0)
        return (struct zvec3){0};
    return (struct zvec3){
        (float)((double)v.x / length), (float)((double)v.y / length),
        (float)((double)v.z / length)
    };
}

struct zvec3 zmath_vec3_lerp(struct zvec3 a, struct zvec3 b, float t)
{
    return (struct zvec3){zmath_lerp_f32(a.x, b.x, t), zmath_lerp_f32(a.y, b.y, t), zmath_lerp_f32(a.z, b.z, t)};
}

float zmath_vec3_distance(struct zvec3 a, struct zvec3 b)
{
    double dx = (double)a.x - (double)b.x;
    double dy = (double)a.y - (double)b.y;
    double dz = (double)a.z - (double)b.z;
    return narrow_float(sqrt(dx * dx + dy * dy + dz * dz));
}

struct zvec4 zmath_vec4_add(struct zvec4 a, struct zvec4 b)
{
    return (struct zvec4){a.x + b.x, a.y + b.y, a.z + b.z, a.w + b.w};
}

struct zvec4 zmath_vec4_sub(struct zvec4 a, struct zvec4 b)
{
    return (struct zvec4){a.x - b.x, a.y - b.y, a.z - b.z, a.w - b.w};
}

struct zvec4 zmath_vec4_scale(struct zvec4 v, float scale)
{
    return (struct zvec4){v.x * scale, v.y * scale, v.z * scale, v.w * scale};
}

float zmath_vec4_dot(struct zvec4 a, struct zvec4 b)
{
    return narrow_float((double)a.x * (double)b.x + (double)a.y * (double)b.y +
                        (double)a.z * (double)b.z + (double)a.w * (double)b.w);
}

float zmath_vec4_len_sq(struct zvec4 v)
{
    return zmath_vec4_dot(v, v);
}

static double vec4_length(struct zvec4 v)
{
    return sqrt((double)v.x * (double)v.x + (double)v.y * (double)v.y +
                (double)v.z * (double)v.z + (double)v.w * (double)v.w);
}

float zmath_vec4_len(struct zvec4 v)
{
    return narrow_float(vec4_length(v));
}

struct zvec4 zmath_vec4_normalize_safe(struct zvec4 v)
{
    if (!isfinite(v.x) || !isfinite(v.y) || !isfinite(v.z) || !isfinite(v.w))
        return (struct zvec4){0};
    double length = vec4_length(v);
    if (length == 0.0)
        return (struct zvec4){0};
    return (struct zvec4){
        (float)((double)v.x / length), (float)((double)v.y / length),
        (float)((double)v.z / length), (float)((double)v.w / length)
    };
}

struct zvec4 zmath_vec4_lerp(struct zvec4 a, struct zvec4 b, float t)
{
    return (struct zvec4){zmath_lerp_f32(a.x, b.x, t), zmath_lerp_f32(a.y, b.y, t), zmath_lerp_f32(a.z, b.z, t), zmath_lerp_f32(a.w, b.w, t)};
}

float zmath_vec4_distance(struct zvec4 a, struct zvec4 b)
{
    double dx = (double)a.x - (double)b.x;
    double dy = (double)a.y - (double)b.y;
    double dz = (double)a.z - (double)b.z;
    double dw = (double)a.w - (double)b.w;
    return narrow_float(sqrt(dx * dx + dy * dy + dz * dz + dw * dw));
}

float zmath_vec2_cross(struct zvec2 a, struct zvec2 b)
{
    return narrow_float((double)a.x * (double)b.y - (double)a.y * (double)b.x);
}

struct zvec3 zmath_vec3_cross(struct zvec3 a, struct zvec3 b)
{
    return (struct zvec3){
        narrow_float((double)a.y * (double)b.z - (double)a.z * (double)b.y),
        narrow_float((double)a.z * (double)b.x - (double)a.x * (double)b.z),
        narrow_float((double)a.x * (double)b.y - (double)a.y * (double)b.x)
    };
}

static double det3(struct zvec3 a, struct zvec3 b, struct zvec3 c)
{
    return (double)a.x * ((double)b.y * (double)c.z - (double)b.z * (double)c.y)
         - (double)a.y * ((double)b.x * (double)c.z - (double)b.z * (double)c.x)
         + (double)a.z * ((double)b.x * (double)c.y - (double)b.y * (double)c.x);
}

struct zvec4 zmath_vec4_cross(struct zvec4 a, struct zvec4 b, struct zvec4 c)
{
    return (struct zvec4){
        narrow_float(-det3((struct zvec3){a.y, a.z, a.w}, (struct zvec3){b.y, b.z, b.w},
                           (struct zvec3){c.y, c.z, c.w})),
        narrow_float(det3((struct zvec3){a.x, a.z, a.w}, (struct zvec3){b.x, b.z, b.w},
                          (struct zvec3){c.x, c.z, c.w})),
        narrow_float(-det3((struct zvec3){a.x, a.y, a.w}, (struct zvec3){b.x, b.y, b.w},
                           (struct zvec3){c.x, c.y, c.w})),
        narrow_float(det3((struct zvec3){a.x, a.y, a.z}, (struct zvec3){b.x, b.y, b.z},
                          (struct zvec3){c.x, c.y, c.z}))
    };
}

struct zquat zmath_quat_identity(void)
{
    return (struct zquat){0, 0, 0, 1};
}

struct zquat zmath_quat_from_axis_angle(struct zvec3 axis, float radians)
{
    axis = zmath_vec3_normalize_safe(axis);
    if (zmath_vec3_len_sq(axis) == 0.0f || !isfinite(radians))
        return zmath_quat_identity();
    float sine = sinf(radians * 0.5f);
    return (struct zquat){axis.x * sine, axis.y * sine, axis.z * sine, cosf(radians * 0.5f)};
}

struct zquat zmath_quat_from_euler_xyz(struct zvec3 radians)
{
    if (!isfinite(radians.x) || !isfinite(radians.y) || !isfinite(radians.z))
        return zmath_quat_identity();
    struct zquat x = zmath_quat_from_axis_angle((struct zvec3){1, 0, 0}, radians.x);
    struct zquat y = zmath_quat_from_axis_angle((struct zvec3){0, 1, 0}, radians.y);
    struct zquat z = zmath_quat_from_axis_angle((struct zvec3){0, 0, 1}, radians.z);
    return zmath_quat_mul(z, zmath_quat_mul(y, x));
}

struct zquat zmath_quat_mul(struct zquat a, struct zquat b)
{
    return (struct zquat){
        a.w*b.x + a.x*b.w + a.y*b.z - a.z*b.y,
        a.w*b.y - a.x*b.z + a.y*b.w + a.z*b.x,
        a.w*b.z + a.x*b.y - a.y*b.x + a.z*b.w,
        a.w*b.w - a.x*b.x - a.y*b.y - a.z*b.z
    };
}

static struct zvec4 quat_vec4(struct zquat q)
{
    return (struct zvec4){q.x, q.y, q.z, q.w};
}

struct zquat zmath_quat_normalize_safe(struct zquat q)
{
    struct zvec4 unit = zmath_vec4_normalize_safe(quat_vec4(q));
    if (zmath_vec4_len_sq(unit) == 0.0f)
        return zmath_quat_identity();
    return (struct zquat){unit.x, unit.y, unit.z, unit.w};
}

struct zquat zmath_quat_conjugate(struct zquat q)
{
    return (struct zquat){-q.x, -q.y, -q.z, q.w};
}

struct zvec3 zmath_quat_rotate_vec3(struct zquat q, struct zvec3 v)
{
    return zmath_mat4_transform_dir(zmath_quat_to_mat4(q), v);
}

static float quat_shortest_arc(struct zquat *a, struct zquat *b)
{
    *a = zmath_quat_normalize_safe(*a);
    *b = zmath_quat_normalize_safe(*b);
    float dot = zmath_vec4_dot(quat_vec4(*a), quat_vec4(*b));
    if (dot < 0.0f)
        *b = (struct zquat){-b->x, -b->y, -b->z, -b->w};
    return fminf(fabsf(dot), 1.0f);
}

static struct zquat quat_blend(struct zquat a, struct zquat b, float wa, float wb)
{
    return zmath_quat_normalize_safe((struct zquat){
        wa*a.x + wb*b.x, wa*a.y + wb*b.y, wa*a.z + wb*b.z, wa*a.w + wb*b.w
    });
}

struct zquat zmath_quat_nlerp(struct zquat a, struct zquat b, float t)
{
    quat_shortest_arc(&a, &b);
    t = zmath_clamp_f32(t, 0.0f, 1.0f);
    return quat_blend(a, b, 1.0f - t, t);
}

struct zquat zmath_quat_slerp(struct zquat a, struct zquat b, float t)
{
    float dot = quat_shortest_arc(&a, &b);
    t = zmath_clamp_f32(t, 0.0f, 1.0f);
    if (dot > 0.9995f)
        return quat_blend(a, b, 1.0f - t, t);
    float angle = acosf(dot);
    float sine = sinf(angle);
    return quat_blend(a, b, sinf((1.0f - t) * angle) / sine, sinf(t * angle) / sine);
}

struct zmat4 zmath_quat_to_mat4(struct zquat q)
{
    q = zmath_quat_normalize_safe(q);
    float xx = 2*q.x*q.x, xy = 2*q.x*q.y, xz = 2*q.x*q.z;
    float yy = 2*q.y*q.y, yz = 2*q.y*q.z, zz = 2*q.z*q.z;
    float wx = 2*q.w*q.x, wy = 2*q.w*q.y, wz = 2*q.w*q.z;
    return (struct zmat4){{
        1 - (yy + zz), xy + wz, xz - wy, 0,
        xy - wz, 1 - (xx + zz), yz + wx, 0,
        xz + wy, yz - wx, 1 - (xx + yy), 0,
        0, 0, 0, 1
    }};
}
