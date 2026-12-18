/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

bool zds_disjoint(const struct zds_range *ranges, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        uintptr_t a = (uintptr_t)ranges[i].ptr;
        if (!ranges[i].ptr || ranges[i].size - 1 > UINTPTR_MAX - a)
            return false;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t b = (uintptr_t)ranges[j].ptr;
            if (a >= b ? a - b < ranges[j].size : b - a < ranges[i].size)
                return false;
        }
    }
    return true;
}

bool zds_counts_valid(const struct zds_structure *s)
{
    return s && s->cell_count >= 2 && s->cell_count <= ZDS_MAX_CELLS &&
           s->bond_count <= ZDS_MAX_BONDS && s->island_count <= s->cell_count;
}

static double determinant(v3 a, v3 b, v3 c)
{
    return dot(a, cross(b, c));
}

bool zds_tensor_valid(const double m[3][3])
{
    for (size_t i = 0; i < 3; ++i)
        if (!finite_vec(vec(m[i])))
            return false;
    double largest = fmax(m[0][0], fmax(m[1][1], m[2][2]));
    if (!(largest > 0.0))
        return false;
    v3 a = unit(vec(m[0]), largest);
    v3 b = unit(vec(m[1]), largest);
    v3 c = unit(vec(m[2]), largest);
    return a.x > 0.0 && a.x * b.y - a.y * a.y > 0.0 && determinant(a, b, c) > 0.0;
}

void zds_principal(const double m[3][3], double principal[3])
{
    double largest = fmax(m[0][0], fmax(m[1][1], m[2][2]));
    v3 a = unit(vec(m[0]), largest);
    v3 b = unit(vec(m[1]), largest);
    v3 c = unit(vec(m[2]), largest);
    double mean = (a.x + b.y + c.z) / 3.0;
    a.x -= mean;
    b.y -= mean;
    c.z -= mean;
    double spread = sqrt((dot(a, a) + dot(b, b) + dot(c, c)) / 6.0);
    if (spread == 0.0) {
        principal[0] = principal[1] = principal[2] = mean * largest;
        return;
    }
    double half_det = determinant(unit(a, spread), unit(b, spread), unit(c, spread)) / 2.0;
    double angle = acos(fmax(-1.0, fmin(1.0, half_det))) / 3.0;
    double high = mean + 2.0 * spread * cos(angle);
    double low = mean + 2.0 * spread * cos(angle + 2.0943951023931954923);
    principal[0] = fmax(0.0, low) * largest;
    principal[1] = fmax(0.0, 3.0 * mean - high - low) * largest;
    principal[2] = high * largest;
}

v3 zds_solve(const double m[3][3], v3 rhs)
{
    double largest = fmax(m[0][0], fmax(m[1][1], m[2][2]));
    v3 a = unit(vec(m[0]), largest);
    v3 b = unit(vec(m[1]), largest);
    v3 c = unit(vec(m[2]), largest);
    v3 cofactors = cross(b, c);
    double det = dot(a, cofactors);
    rhs = unit(rhs, largest);
    return unit((v3){dot(rhs, cofactors), dot(rhs, cross(c, a)),
                     dot(rhs, cross(a, b))}, det);
}
