/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Public Creator SDK types and functions for scalar math, vectors, transforms, and geometry. */
#ifndef ZMATH_ZMATH_H
#define ZMATH_ZMATH_H

#include <stdbool.h>
#include <stddef.h>

struct zvec2 { float x, y; };
struct zvec3 { float x, y, z; };
struct zvec4 { float x, y, z, w; };
struct zquat { float x, y, z, w; };
struct zmat4 { float m[16]; };
struct ztransform { struct zvec3 pos; struct zquat rot; struct zvec3 scale; };
struct zaabb { struct zvec3 min, max; };
struct zsphere { struct zvec3 center; float radius; };
struct zray { struct zvec3 origin, dir; };
struct zplane { struct zvec3 normal; float d; };

/* Nonfinite lerp inputs yield zero. Clamp maps NaN to the lower bound,
 * accepts reversed finite bounds and returns zero for nonfinite bounds.
 * Division returns zero for invalid inputs, |denominator| < FLT_EPSILON,
 * or an unrepresentable result. Wrap returns an angle in [-pi, pi). */
bool zmath_isfinite_f32(float x);
float zmath_clamp_f32(float x, float lower, float upper);
float zmath_lerp_f32(float a, float b, float t);
float zmath_smoothstep_f32(float edge0, float edge1, float x);
float zmath_safe_div_f32(float numerator, float denominator);
float zmath_deg_to_rad(float degrees);
float zmath_rad_to_deg(float radians);
float zmath_wrap_angle_rad(float radians);

struct zvec2 zmath_vec2_add(struct zvec2 a, struct zvec2 b);
struct zvec2 zmath_vec2_sub(struct zvec2 a, struct zvec2 b);
struct zvec2 zmath_vec2_scale(struct zvec2 v, float scale);
float zmath_vec2_dot(struct zvec2 a, struct zvec2 b);
float zmath_vec2_len(struct zvec2 v);
float zmath_vec2_len_sq(struct zvec2 v);
/* Zero or nonfinite input returns the zero vector. */
struct zvec2 zmath_vec2_normalize_safe(struct zvec2 v);
struct zvec2 zmath_vec2_lerp(struct zvec2 a, struct zvec2 b, float t);
float zmath_vec2_distance(struct zvec2 a, struct zvec2 b);

struct zvec3 zmath_vec3_add(struct zvec3 a, struct zvec3 b);
struct zvec3 zmath_vec3_sub(struct zvec3 a, struct zvec3 b);
struct zvec3 zmath_vec3_scale(struct zvec3 v, float scale);
float zmath_vec3_dot(struct zvec3 a, struct zvec3 b);
float zmath_vec3_len(struct zvec3 v);
float zmath_vec3_len_sq(struct zvec3 v);
/* Zero or nonfinite input returns the zero vector. */
struct zvec3 zmath_vec3_normalize_safe(struct zvec3 v);
struct zvec3 zmath_vec3_lerp(struct zvec3 a, struct zvec3 b, float t);
float zmath_vec3_distance(struct zvec3 a, struct zvec3 b);

struct zvec4 zmath_vec4_add(struct zvec4 a, struct zvec4 b);
struct zvec4 zmath_vec4_sub(struct zvec4 a, struct zvec4 b);
struct zvec4 zmath_vec4_scale(struct zvec4 v, float scale);
float zmath_vec4_dot(struct zvec4 a, struct zvec4 b);
float zmath_vec4_len(struct zvec4 v);
float zmath_vec4_len_sq(struct zvec4 v);
/* Zero or nonfinite input returns the zero vector. */
struct zvec4 zmath_vec4_normalize_safe(struct zvec4 v);
struct zvec4 zmath_vec4_lerp(struct zvec4 a, struct zvec4 b, float t);
float zmath_vec4_distance(struct zvec4 a, struct zvec4 b);

/* Signed 2D area, right-handed 3D cross, and the oriented 4D cross of
 * three vectors (cross(e1, e2, e3) = e4). */
float zmath_vec2_cross(struct zvec2 a, struct zvec2 b);
struct zvec3 zmath_vec3_cross(struct zvec3 a, struct zvec3 b);
struct zvec4 zmath_vec4_cross(struct zvec4 a, struct zvec4 b, struct zvec4 c);

struct zquat zmath_quat_identity(void);
struct zquat zmath_quat_from_axis_angle(struct zvec3 axis, float radians);
/* Active rotations about fixed axes in X, Y, Z order, in radians. */
struct zquat zmath_quat_from_euler_xyz(struct zvec3 radians);
struct zquat zmath_quat_mul(struct zquat a, struct zquat b);
/* Invalid or zero input returns identity. */
struct zquat zmath_quat_normalize_safe(struct zquat q);
struct zquat zmath_quat_conjugate(struct zquat q);
struct zvec3 zmath_quat_rotate_vec3(struct zquat q, struct zvec3 v);
/* Both interpolation functions follow the shortest arc and clamp t to [0, 1]. */
struct zquat zmath_quat_slerp(struct zquat a, struct zquat b, float t);
struct zquat zmath_quat_nlerp(struct zquat a, struct zquat b, float t);
struct zmat4 zmath_quat_to_mat4(struct zquat q);

/* Column-major storage, column vectors, right-handed view, OpenGL NDC.
 * Multiplication applies b before a. Transforms compose as T * R * S.
 * Degenerate view/projection parameters return identity. */
struct zmat4 zmath_mat4_identity(void);
struct zmat4 zmath_mat4_mul(struct zmat4 a, struct zmat4 b);
struct zmat4 zmath_mat4_translate(struct zvec3 translation);
struct zmat4 zmath_mat4_scale(struct zvec3 scale);
struct zmat4 zmath_mat4_rotate_quat(struct zquat rotation);
struct zmat4 zmath_mat4_from_transform(struct ztransform transform);
struct zmat4 zmath_mat4_perspective(float fovy, float aspect, float near_z, float far_z);
struct zmat4 zmath_mat4_orthographic(float left, float right, float bottom, float top,
                                     float near_z, float far_z);
struct zmat4 zmath_mat4_look_at(struct zvec3 eye, struct zvec3 target, struct zvec3 up);
/* Rejects singular matrices and numerically unreliable solves.
 * Failure leaves output untouched. */
bool zmath_mat4_invert_affine(struct zmat4 matrix, struct zmat4 *out);
bool zmath_mat4_invert(struct zmat4 matrix, struct zmat4 *out);
/* Points divide by homogeneous w when w is finite and nonzero.
 * Directions use the linear 3x3 block. */
struct zvec3 zmath_mat4_transform_point(struct zmat4 matrix, struct zvec3 point);
struct zvec3 zmath_mat4_transform_dir(struct zmat4 matrix, struct zvec3 direction);

/* Bounds skip nonfinite points. An empty or wholly invalid span yields a
 * box with reversed bounds. Contacts count as intersections. */
struct zaabb zmath_aabb_from_points(const struct zvec3 *points, size_t count);
bool zmath_aabb_intersects(struct zaabb a, struct zaabb b);
bool zmath_aabb_contains_point(struct zaabb box, struct zvec3 point);
bool zmath_sphere_intersects(struct zsphere a, struct zsphere b);
/* Hits return the first representable nonnegative parameter of origin + t * dir.
 * A ray inside an AABB returns zero; inside a sphere it hits the exit.
 * Distance output is optional and untouched on failure. Zero directions
 * and parallel planes (including coplanar rays) miss. Planes satisfy
 * dot(normal, point) + d = 0. */
bool zmath_ray_intersect_aabb(struct zray ray, struct zaabb box, float *t);
bool zmath_ray_intersect_sphere(struct zray ray, struct zsphere sphere, float *t);
bool zmath_ray_intersect_plane(struct zray ray, struct zplane plane, float *t);

/* Caller supplies count elements per span. Exact in-place aliasing works,
 * partial overlap is outside the contract. Empty spans may be null. */
void zmath_vec3_add_batch(struct zvec3 *out, const struct zvec3 *a,
                          const struct zvec3 *b, size_t count);
void zmath_mat4_transform_points_batch(struct zvec3 *out, struct zmat4 matrix,
                                       const struct zvec3 *points, size_t count);

#endif
