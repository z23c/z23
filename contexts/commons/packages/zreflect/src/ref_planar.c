// SPDX-License-Identifier: Apache-2.0
#include "zref_internal.h"

static bool normalize(zref_plane p, double a[4])
{
    if (!zr_finite(p.n) || !isfinite(p.d)) return false;
    double scale = fmax(fabs(p.n.x),fmax(fabs(p.n.y),fabs(p.n.z)));
    if (scale == 0) return false;
    double x = p.n.x/scale, y = p.n.y/scale, z = p.n.z/scale;
    double length = sqrt(x*x+y*y+z*z);
    a[0] = x/length;
    a[1] = y/length;
    a[2] = z/length;
    a[3] = scale < 1 ? (p.d/length)/scale : (p.d/scale)/length;
    return isfinite(a[3]);
}

bool zref_mirror(zref_plane plane, zref_matrix *out)
{
    double a[4];
    if (!out || !normalize(plane,a)) return false;
    zref_matrix m = {0};
    for (int i = 0; i < 3; ++i)
        for (int j = 0; j < 4; ++j) {
            m.m[i][j] = (i == j)-2*a[i]*a[j];
            if (!isfinite(m.m[i][j])) return false;
        }
    m.m[3][3] = 1;
    *out = m;
    return true;
}

static bool eliminate(double a[4][5], int k)
{
    int pivot = k;
    for (int i = k+1; i < 4; ++i)
        if (fabs(a[i][k]) > fabs(a[pivot][k])) pivot = i;
    double div = a[pivot][k];
    if (div == 0 || !isfinite(div)) return false;
    for (int j = k; j < 5; ++j) {
        double v = a[pivot][j];
        a[pivot][j] = a[k][j];
        a[k][j] = v/div;
    }
    for (int i = 0; i < 4; ++i) {
        if (i == k) continue;
        double factor = a[i][k];
        for (int j = k; j < 5; ++j) a[i][j] -= factor*a[k][j];
    }
    return true;
}

bool zref_oblique(const zref_matrix *p, zref_plane plane, zref_matrix *out)
{
    double n[4], a[4][5];
    if (!p || !out || zr_overlap(p,sizeof(*p),out,sizeof(*out)) ||
        !normalize(plane,n)) return false;
    // Transform the plane as a covector by solving P^T q = n.
    for (int i = 0; i < 4; ++i) {
        for (int j = 0; j < 4; ++j) {
            if (!isfinite(p->m[j][i])) return false;
            a[i][j] = p->m[j][i];
        }
        a[i][4] = n[i];
    }
    for (int i = 0; i < 4; ++i)
        if (!eliminate(a,i)) return false;
    // Maximum q dot (x,y,1,1) over the four far corners.
    double far = fabs(a[0][4])+fabs(a[1][4])+a[2][4]+a[3][4];
    if (!isfinite(far) || far <= 0 || !(a[2][4] > 0)) return false;
    zref_matrix m = *p;
    for (int j = 0; j < 4; ++j) {
        m.m[2][j] = 2*(n[j]/far)-p->m[3][j];
        if (!isfinite(m.m[2][j])) return false;
    }
    *out = m;
    return true;
}
