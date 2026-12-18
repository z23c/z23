/* SPDX-License-Identifier: Apache-2.0 */
#include "zrep_internal.h"

static bool fits(size_t bytes, size_t bit, unsigned n)
{
    return n <= 32 && bytes <= SIZE_MAX / 8 && bit <= bytes * 8 && n <= bytes * 8 - bit;
}

bool zrep_put(uint8_t *data, size_t bytes, size_t *bit, unsigned n, uint32_t value)
{
    if (!fits(bytes, *bit, n) || (n < 32 && (value >> n))) return false;
    for (unsigned i = 0; i < n; ++i, ++*bit) {
        unsigned mask = 1u << (*bit % 8);
        uint8_t *p = data + *bit / 8;
        *p = (*p & ~mask) | ((value >> i & 1u) ? mask : 0);
    }
    return true;
}

bool zrep_get(const uint8_t *data, size_t bytes, size_t *bit, unsigned n, uint32_t *value)
{
    if (!fits(bytes, *bit, n)) return false;
    *value = 0;
    for (unsigned i = 0; i < n; ++i, ++*bit)
        *value |= (uint32_t)(data[*bit / 8] >> (*bit % 8) & 1) << i;
    return true;
}

bool zrep_valid_range(zrep_range r)
{
    return isfinite(r.limit) && r.limit > 0 && r.bits >= 1 && r.bits <= 30;
}

bool zrep_pack_vec(uint8_t *data, size_t bytes, size_t *bit, zrep_range r, zrep_vec v)
{
    if (!data || !bit || !zrep_valid_range(r)) return false;
    uint32_t levels = (1u << r.bits) - 1;
    for (int i = 0; i < 3; ++i)
        if (!(fabs(v.v[i]) <= r.limit)) return false;
    if (!fits(bytes, *bit, r.bits) || 3 * r.bits > bytes * 8 - *bit) return false;
    for (int i = 0; i < 3; ++i) {
        double x = (v.v[i] / r.limit + 1) * 0.5;
        if (!zrep_put(data, bytes, bit, r.bits, (uint32_t)round(x * levels))) return false;
    }
    return true;
}

bool zrep_unpack_vec(const uint8_t *data, size_t bytes, size_t *bit, zrep_range r, zrep_vec *v)
{
    if (!data || !bit || !v || !zrep_valid_range(r)) return false;
    size_t pos = *bit;
    zrep_vec tmp;
    for (int i = 0; i < 3; ++i) {
        uint32_t x;
        if (!zrep_get(data, bytes, &pos, r.bits, &x)) return false;
        tmp.v[i] = (2.0 * x / ((1u << r.bits) - 1) - 1) * r.limit;
    }
    *v = tmp;
    *bit = pos;
    return true;
}

bool zrep_normalize(zrep_rotation *q)
{
    double scale = 0;
    for (int i = 0; i < 4; ++i) {
        if (!isfinite(q->v[i])) return false;
        scale = fmax(scale, fabs(q->v[i]));
    }
    if (!scale) return false;
    for (int i = 0; i < 4; ++i) q->v[i] /= scale;
    double n = hypot(hypot(q->v[0], q->v[1]), hypot(q->v[2], q->v[3]));
    for (int i = 0; i < 4; ++i) q->v[i] /= n;
    return true;
}

/* One positive octant of the stereographic chart. Each block contains
 * corners and body centers. See README for the covering radius proof. */
typedef struct {
    double lo[3], step[3];
    unsigned cells[3], corners, total;
} block;

static block make_block(unsigned id)
{
    block b = {0};
    double r2 = 0;
    for (int i = 0; i < 3; ++i, id /= 6) {
        b.lo[i] = (id % 6) * 0.07;
        r2 += b.lo[i] * b.lo[i];
    }
    unsigned centers = 1;
    b.corners = 1;
    for (int i = 0; i < 3; ++i) {
        double x = b.lo[i];
        double width = fmin(0.07, sqrt(2 - r2 + x*x) - 1 - x);
        if (width <= 0) return b;
        b.cells[i] = (unsigned)ceil(width * 1125 / (1 + r2));
        b.step[i] = width / b.cells[i];
        centers *= b.cells[i];
        b.corners *= b.cells[i] + 1;
    }
    b.total = b.corners + centers;
    return b;
}

static unsigned nearest(block b, const double u[3])
{
    double d_corner = 0, d_center = 0;
    unsigned corner = 0, center = 0;
    for (int i = 2; i >= 0; --i) {
        double x = (u[i] - b.lo[i]) / b.step[i];
        x = fmin(b.cells[i], fmax(0, x));
        unsigned a = (unsigned)round(x);
        unsigned c = (unsigned)fmin(b.cells[i] - 1, floor(x));
        corner = corner * (b.cells[i] + 1) + a;
        center = center * b.cells[i] + c;
        double da = (x - a) * b.step[i], dc = (x - c - 0.5) * b.step[i];
        d_corner += da * da;
        d_center += dc * dc;
    }
    return d_corner <= d_center ? corner : b.corners + center;
}

bool zrep_pack_quat(zrep_rotation q, uint32_t *word)
{
    if (!word || !zrep_normalize(&q)) return false;
    unsigned k = 0;
    for (unsigned i = 1; i < 4; ++i)
        if (fabs(q.v[i]) > fabs(q.v[k])) k = i;
    double u[3];
    unsigned id = 0, signs = 0;
    for (int i = 2; i >= 0; --i) {
        double x = q.v[(k + 1 + i) % 4] * (q.v[k] < 0 ? -1 : 1);
        signs |= (unsigned)(x < 0) << (9 + 10*i);
        u[i] = fabs(x) / (1 + fabs(q.v[k]));
        id = id * 6 + (unsigned)(u[i] / 0.07);
    }
    block b = make_block(id);
    if (!b.total) return false;
    unsigned rank = nearest(b, u);
    for (unsigned i = 0; i < id; ++i) rank += make_block(i).total;
    *word = (k << 30) | signs;
    for (int i = 0; i < 3; ++i)
        *word |= ((rank >> (9*i)) & 511u) << (10*i);
    return true;
}

static void restore(block b, unsigned rank, uint32_t word, zrep_rotation *q)
{
    unsigned k = word >> 30;
    bool center = rank >= b.corners;
    if (center) rank -= b.corners;
    double r2 = 0, u[3];
    for (int i = 0; i < 3; ++i) {
        unsigned n = b.cells[i] + !center;
        u[i] = b.lo[i] + (rank % n + (center ? 0.5 : 0)) * b.step[i];
        rank /= n;
        r2 += u[i]*u[i];
    }
    double largest = (1 - r2) / (1 + r2);
    for (int i = 0; i < 3; ++i) {
        double x = 2 * u[i] / (1 + r2);
        /* Fold a chart overshoot back across the equality plane. */
        if (x > largest) {
            double tmp = x;
            x = largest;
            largest = tmp;
        }
        q->v[(k + 1 + i) % 4] = (word >> (9 + 10*i) & 1) ? -x : x;
    }
    q->v[k] = largest;
}

bool zrep_unpack_quat(uint32_t word, zrep_rotation *q)
{
    if (!q) return false;
    unsigned rank = 0;
    for (int i = 0; i < 3; ++i)
        rank |= ((word >> (10*i)) & 511u) << (9*i);
    for (unsigned i = 0; i < 216; ++i) {
        block b = make_block(i);
        if (rank < b.total) {
            restore(b, rank, word, q);
            return true;
        }
        rank -= b.total;
    }
    return false;
}
