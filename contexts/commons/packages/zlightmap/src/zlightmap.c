/* SPDX-License-Identifier: Apache-2.0 */
#include "zlm_internal.h"

size_t zlm_size(zlm_tile t)
{
    if (t.x0 >= t.x1 || t.y0 >= t.y1 || t.x1 > t.width || t.y1 > t.height)
        return 0;
    uint64_t n = (uint64_t)(t.x1 - t.x0) * (t.y1 - t.y0);
    return n <= SIZE_MAX / sizeof(zlm_texel) ? (size_t)n : 0;
}
bool zlm_ok(zlm_buffer b)
{
    size_t n = zlm_size(b.tile);
    return n && b.data && b.capacity >= n;
}
bool zlm_disjoint(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x >= n : x - y >= m;
}
static bool bounded(vec a, double low, double high)
{
    return a.x >= low && a.y >= low && a.z >= low && a.x <= high && a.y <= high && a.z <= high;
}
static bool valid(const tri *t)
{
    if (!bounded(t->albedo, 0, 1) || !bounded(t->emission, 0, 1e12))
        return false;
    for (int i = 0; i < 3; i++) {
        zlm_vertex a = t->vertex[i];
        if (!bounded(a.pos, -1e9, 1e9) || !bounded(a.normal, -1e9, 1e9) ||
            !(dot(a.normal, a.normal) > 1e-20))
            return false;
        if (!(fabs(a.u) <= 1e6 && fabs(a.v) <= 1e6))
            return false;
    }
    vec n = face(t);
    if (dot(n, n) < 1e-24)
        return false;
    for (int i = 0; i < 3; i++)
        if (!(dot(n, t->vertex[i].normal) > 0))
            return false;
    return true;
}
bool zlm_check(zlm_scene s, zlm_tile t, void *out, size_t capacity, size_t stride)
{
    size_t n = zlm_size(t);
    if (!n || capacity < n || !out || !s.triangles || !s.count || s.count > SIZE_MAX / sizeof(tri))
        return false;
    if (!zlm_disjoint(s.triangles, s.count * sizeof(tri), out, n * stride))
        return false;
    for (size_t i = 0; i < s.count; i++)
        if (!valid(s.triangles + i))
            return false;
    return true;
}
/* Fixed byte order and no struct padding in this non-cryptographic checksum. */
static uint64_t fold(uint64_t h, uint64_t x)
{
    for (int i = 0; i < 8; i++, x >>= 8)
        h = (h ^ (x & 255)) * UINT64_C(1099511628211);
    return h;
}
uint64_t zlm_digest(zlm_buffer b)
{
    if (!zlm_ok(b))
        return 0;
    zlm_tile t = b.tile;
    uint32_t fields[] = {t.width, t.height, t.x0, t.y0, t.x1, t.y1};
    uint64_t h = UINT64_C(14695981039346656037);
    for (int i = 0; i < 6; i++)
        h = fold(h, fields[i]);
    for (size_t i = 0; i < zlm_size(t); i++) {
        for (int k = 0; k < 3; k++)
            h = fold(h, b.data[i].rgb[k]);
        h = fold(h, b.data[i].sample_count);
    }
    return h;
}
