/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Build and invert transforms and test geometric bounds and ray intersections. */
#include "../include/zmath/zmath.h"

#include <float.h>
#include <math.h>

struct zmat4 zmath_mat4_identity(void)
{
    return (struct zmat4){{1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1}};
}

struct zmat4 zmath_mat4_mul(struct zmat4 a, struct zmat4 b)
{
    struct zmat4 result = {0};
    for (size_t col = 0; col < 4; ++col) {
        for (size_t row = 0; row < 4; ++row) {
            for (size_t k = 0; k < 4; ++k)
                result.m[4*col + row] += a.m[4*k + row] * b.m[4*col + k];
        }
    }
    return result;
}

struct zmat4 zmath_mat4_translate(struct zvec3 translation)
{
    struct zmat4 matrix = zmath_mat4_identity();
    matrix.m[12] = translation.x;
    matrix.m[13] = translation.y;
    matrix.m[14] = translation.z;
    return matrix;
}

struct zmat4 zmath_mat4_scale(struct zvec3 scale)
{
    return (struct zmat4){{scale.x, 0, 0, 0, 0, scale.y, 0, 0, 0, 0, scale.z, 0, 0, 0, 0, 1}};
}

struct zmat4 zmath_mat4_rotate_quat(struct zquat rotation)
{
    return zmath_quat_to_mat4(rotation);
}

struct zmat4 zmath_mat4_from_transform(struct ztransform transform)
{
    struct zmat4 matrix = zmath_quat_to_mat4(transform.rot);
    for (size_t row = 0; row < 3; ++row) {
        matrix.m[row] *= transform.scale.x;
        matrix.m[4 + row] *= transform.scale.y;
        matrix.m[8 + row] *= transform.scale.z;
    }
    matrix.m[12] = transform.pos.x;
    matrix.m[13] = transform.pos.y;
    matrix.m[14] = transform.pos.z;
    return matrix;
}

static bool store_matrix(const double elements[16], struct zmat4 *out)
{
    struct zmat4 result;
    for (size_t i = 0; i < 16; ++i) {
        if (!(fabs(elements[i]) <= (double)FLT_MAX))
            return false;
        result.m[i] = (float)elements[i];
    }
    *out = result;
    return true;
}

struct zmat4 zmath_mat4_perspective(float fovy, float aspect, float near_z, float far_z)
{
    struct zmat4 result = zmath_mat4_identity();
    if (!(fovy > 0.0f && (double)fovy < 3.14159265358979323846 &&
          aspect > 0.0f && isfinite(aspect) &&
          near_z > 0.0f && far_z > near_z && isfinite(far_z)))
        return result;
    double focal = 1.0 / tan(0.5 * (double)fovy);
    double depth = (double)near_z - (double)far_z;
    store_matrix((double[16]){
        [0] = focal / (double)aspect, [5] = focal, [10] = ((double)far_z + (double)near_z) / depth,
        [11] = -1.0, [14] = 2.0 * (double)far_z * (double)near_z / depth
    }, &result);
    return result;
}

struct zmat4 zmath_mat4_orthographic(float left, float right, float bottom, float top,
                                     float near_z, float far_z)
{
    struct zmat4 result = zmath_mat4_identity();
    double width = (double)right - (double)left;
    double height = (double)top - (double)bottom;
    double depth = (double)far_z - (double)near_z;
    if (!isfinite(width) || !isfinite(height) || !isfinite(depth) ||
        width == 0.0 || height == 0.0 || depth == 0.0)
        return result;
    store_matrix((double[16]){
        [0] = 2.0 / width, [5] = 2.0 / height, [10] = -2.0 / depth,
        [12] = -((double)right + (double)left) / width, [13] = -((double)top + (double)bottom) / height,
        [14] = -((double)far_z + (double)near_z) / depth, [15] = 1.0
    }, &result);
    return result;
}

static bool vec3_finite(struct zvec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static double dot3(struct zvec3 a, struct zvec3 b)
{
    return (double)a.x * (double)b.x + (double)a.y * (double)b.y + (double)a.z * (double)b.z;
}

struct zmat4 zmath_mat4_look_at(struct zvec3 eye, struct zvec3 target, struct zvec3 up)
{
    struct zmat4 result = zmath_mat4_identity();
    if (!vec3_finite(eye) || !vec3_finite(target))
        return result;

    double x = (double)eye.x - (double)target.x;
    double y = (double)eye.y - (double)target.y;
    double z = (double)eye.z - (double)target.z;
    double length = sqrt(x*x + y*y + z*z);
    if (length == 0.0)
        return result;
    struct zvec3 back = {(float)(x / length), (float)(y / length), (float)(z / length)};
    struct zvec3 right = zmath_vec3_normalize_safe(
        zmath_vec3_cross(zmath_vec3_normalize_safe(up), back));
    if (zmath_vec3_len_sq(right) == 0.0f)
        return result;
    struct zvec3 vertical = zmath_vec3_cross(back, right);
    store_matrix((double[16]){
        (double)right.x, (double)vertical.x, (double)back.x, 0,
        (double)right.y, (double)vertical.y, (double)back.y, 0,
        (double)right.z, (double)vertical.z, (double)back.z, 0,
        -dot3(right, eye), -dot3(vertical, eye), -dot3(back, eye), 1
    }, &result);
    return result;
}

static bool eliminate(double rows[4][8], size_t side)
{
    size_t width = side + 4;
    for (size_t col = 0; col < side; ++col) {
        size_t pivot = col;
        for (size_t row = col + 1; row < side; ++row) {
            if (fabs(rows[row][col]) > fabs(rows[pivot][col]))
                pivot = row;
        }
        double divisor = rows[pivot][col];
        if (divisor == 0.0 || !isfinite(divisor))
            return false;
        for (size_t k = 0; k < width; ++k) {
            double swap = rows[col][k];
            rows[col][k] = rows[pivot][k];
            rows[pivot][k] = swap;
        }
        for (size_t row = 0; row < side; ++row) {
            if (row == col)
                continue;
            double factor = rows[row][col] / divisor;
            rows[row][col] = 0.0;
            for (size_t k = col + 1; k < width; ++k)
                rows[row][k] -= factor * rows[col][k];
        }
        for (size_t k = col; k < width; ++k)
            rows[col][k] /= divisor;
    }
    return true;
}

/* Rounded elimination can leave nonzero pivots in a singular matrix.
 * Check the product of the solved blocks before narrowing to float. */
static bool inverse_residual_ok(struct zmat4 matrix, const double inverse[16], size_t side)
{
    for (size_t col = 0; col < side; ++col) {
        for (size_t row = 0; row < side; ++row) {
            double sum = 0.0;
            for (size_t k = 0; k < side; ++k)
                sum += (double)matrix.m[4*k + row] * inverse[4*col + k];
            if (!(fabs(sum - (row == col ? 1.0 : 0.0)) <= 0.001))
                return false;
        }
    }
    return true;
}

static bool invert_matrix(struct zmat4 matrix, struct zmat4 *out, size_t side)
{
    if (!out)
        return false;
    for (size_t i = 0; i < 16; ++i) {
        if (!isfinite(matrix.m[i]))
            return false;
    }

    /* An affine solve augments the linear block with [I | -translation]. */
    double rows[4][8] = {0};
    for (size_t row = 0; row < side; ++row) {
        for (size_t col = 0; col < side; ++col)
            rows[row][col] = (double)matrix.m[4*col + row];
        rows[row][side + row] = 1.0;
        if (side == 3)
            rows[row][6] = -(double)matrix.m[12 + row];
    }
    if (!eliminate(rows, side))
        return false;
    double result[16] = {[15] = 1.0};
    for (size_t col = 0; col < 4; ++col) {
        for (size_t row = 0; row < side; ++row)
            result[4*col + row] = rows[row][side + col];
    }
    return inverse_residual_ok(matrix, result, side) && store_matrix(result, out);
}

static bool affine_matrix(struct zmat4 matrix)
{
    return matrix.m[3] == 0.0f && matrix.m[7] == 0.0f &&
           matrix.m[11] == 0.0f && matrix.m[15] == 1.0f;
}

bool zmath_mat4_invert_affine(struct zmat4 matrix, struct zmat4 *out)
{
    return affine_matrix(matrix) && invert_matrix(matrix, out, 3);
}

bool zmath_mat4_invert(struct zmat4 matrix, struct zmat4 *out)
{
    return invert_matrix(matrix, out, affine_matrix(matrix) ? 3 : 4);
}

static float point_component(const struct zmat4 *matrix, struct zvec3 v, size_t row)
{
    return ((matrix->m[row] * v.x + matrix->m[row + 4] * v.y)
             + matrix->m[row + 8] * v.z) + matrix->m[row + 12];
}

struct zvec3 zmath_mat4_transform_point(struct zmat4 matrix, struct zvec3 point)
{
    struct zvec3 projected = {
        point_component(&matrix, point, 0),
        point_component(&matrix, point, 1),
        point_component(&matrix, point, 2)
    };
    float w = point_component(&matrix, point, 3);
    if (w != 0.0f && isfinite(w))
        return (struct zvec3){projected.x / w, projected.y / w, projected.z / w};
    return projected;
}

struct zvec3 zmath_mat4_transform_dir(struct zmat4 matrix, struct zvec3 direction)
{
    return (struct zvec3){
        matrix.m[0]*direction.x + matrix.m[4]*direction.y + matrix.m[8]*direction.z,
        matrix.m[1]*direction.x + matrix.m[5]*direction.y + matrix.m[9]*direction.z,
        matrix.m[2]*direction.x + matrix.m[6]*direction.y + matrix.m[10]*direction.z
    };
}

struct zaabb zmath_aabb_from_points(const struct zvec3 *points, size_t count)
{
    struct zaabb box = {{FLT_MAX, FLT_MAX, FLT_MAX}, {-FLT_MAX, -FLT_MAX, -FLT_MAX}};
    for (size_t i = 0; i < count; ++i) {
        struct zvec3 point = points[i];
        if (!vec3_finite(point))
            continue;
        box.min = (struct zvec3){
            fminf(box.min.x, point.x), fminf(box.min.y, point.y), fminf(box.min.z, point.z)
        };
        box.max = (struct zvec3){
            fmaxf(box.max.x, point.x), fmaxf(box.max.y, point.y), fmaxf(box.max.z, point.z)
        };
    }
    return box;
}

static bool ordered3(struct zvec3 low, struct zvec3 high)
{
    return low.x <= high.x && low.y <= high.y && low.z <= high.z;
}

static bool valid_box(struct zaabb box)
{
    return vec3_finite(box.min) && vec3_finite(box.max) && ordered3(box.min, box.max);
}

bool zmath_aabb_intersects(struct zaabb a, struct zaabb b)
{
    return valid_box(a) && valid_box(b) && ordered3(a.min, b.max) && ordered3(b.min, a.max);
}

bool zmath_aabb_contains_point(struct zaabb box, struct zvec3 point)
{
    return valid_box(box) && ordered3(box.min, point) && ordered3(point, box.max);
}

static bool valid_sphere(struct zsphere sphere)
{
    return vec3_finite(sphere.center) && isfinite(sphere.radius) && sphere.radius >= 0.0f;
}

static double sphere_constant(double x, double y, double z, double radius)
{
    x = fabs(x);
    y = fabs(y);
    z = fabs(z);
    if (y >= x && y >= z)
        return (y - radius)*(y + radius) + (x*x + z*z);
    if (z >= x)
        return (z - radius)*(z + radius) + (x*x + y*y);
    return (x - radius)*(x + radius) + (y*y + z*z);
}

bool zmath_sphere_intersects(struct zsphere a, struct zsphere b)
{
    if (!valid_sphere(a) || !valid_sphere(b))
        return false;
    double x = (double)a.center.x - (double)b.center.x;
    double y = (double)a.center.y - (double)b.center.y;
    double z = (double)a.center.z - (double)b.center.z;
    double radius = (double)a.radius + (double)b.radius;
    return x*x + y*y + z*z <= radius*radius;
}

static bool valid_ray(struct zray ray)
{
    return vec3_finite(ray.origin) && vec3_finite(ray.dir) &&
           (ray.dir.x != 0.0f || ray.dir.y != 0.0f || ray.dir.z != 0.0f);
}

static bool ray_hit(double value, float *t)
{
    if (!(value >= 0.0 && value <= (double)FLT_MAX))
        return false;
    if (t)
        *t = value == 0.0 ? 0.0f : (float)value;
    return true;
}

static bool clip_slab(float origin, float direction, float min, float max, double interval[2])
{
    if (direction == 0.0f)
        return origin >= min && origin <= max;
    double a = ((double)min - (double)origin) / (double)direction;
    double b = ((double)max - (double)origin) / (double)direction;
    interval[0] = fmax(interval[0], fmin(a, b));
    interval[1] = fmin(interval[1], fmax(a, b));
    return interval[0] <= interval[1];
}

bool zmath_ray_intersect_aabb(struct zray ray, struct zaabb box, float *t)
{
    double interval[2] = {0.0, (double)INFINITY};
    return valid_ray(ray) && valid_box(box) &&
           clip_slab(ray.origin.x, ray.dir.x, box.min.x, box.max.x, interval) &&
           clip_slab(ray.origin.y, ray.dir.y, box.min.y, box.max.y, interval) &&
           clip_slab(ray.origin.z, ray.dir.z, box.min.z, box.max.z, interval) &&
           ray_hit(interval[0], t);
}

bool zmath_ray_intersect_sphere(struct zray ray, struct zsphere sphere, float *t)
{
    if (!valid_ray(ray) || !valid_sphere(sphere))
        return false;
    double x = (double)ray.origin.x - (double)sphere.center.x;
    double y = (double)ray.origin.y - (double)sphere.center.y;
    double z = (double)ray.origin.z - (double)sphere.center.z;
    double dx = (double)ray.dir.x, dy = (double)ray.dir.y, dz = (double)ray.dir.z;
    double a = dx*dx + dy*dy + dz*dz;
    double b = x*dx + y*dy + z*dz;
    double cx = y*dz - z*dy, cy = z*dx - x*dz, cz = x*dy - y*dx;
    double radius = (double)sphere.radius;
    double discriminant = a*radius*radius - (cx*cx + cy*cy + cz*cz);
    double constant = sphere_constant(x, y, z, radius);
    if (discriminant == 0.0 && fabs(b) <= radius * sqrt(a))
        discriminant = fma(-a, constant, b*b);
    if (discriminant < 0.0)
        return false;
    double root = sqrt(discriminant);
    double q = -b - copysign(root, b);
    if (q == 0.0)
        return constant == 0.0 && ray_hit(0.0, t);
    double other = constant / q;
    double first = q / a;
    double entry = fmin(first, other);
    return ray_hit(entry >= 0.0 ? entry : fmax(first, other), t);
}

bool zmath_ray_intersect_plane(struct zray ray, struct zplane plane, float *t)
{
    if (!valid_ray(ray) || !vec3_finite(plane.normal) || !isfinite(plane.d))
        return false;
    double denominator = dot3(plane.normal, ray.dir);
    return denominator != 0.0 &&
           ray_hit(-(dot3(plane.normal, ray.origin) + (double)plane.d) / denominator, t);
}
