/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

/* Each residual is exact under round-to-nearest. Force separate rounding
   even when the compiler contracts multiply and add expressions. */
static double two_sum(double a, double b, double *low)
{
    double s = a + b, t = s - a;
    *low = (a - (s - t)) + (b - t);
    return s;
}

static double high_part(double a)
{
    volatile double t = 134217729.0 * a;
    return t - (t - a);
}

static double two_product(double a, double b, double *low)
{
    double ah = high_part(a), bh = high_part(b);
    double al = a - ah, bl = b - bh;
    volatile double p = a*b, hh = ah*bh, lh = al*bh, hl = ah*bl, ll = al*bl;
    *low = ll - (((p - hh) - lh) - hl);
    return p;
}

static int grow(double *e, int n, double x)
{
    int k = 0;
    for (int i = 0; i < n; ++i) {
        double low;
        x = two_sum(x, e[i], &low);
        if (low != 0) e[k++] = low;
    }
    if (x != 0) e[k++] = x;
    return k;
}

static int accumulate(double *e, int n, double x, double y)
{
    double low;
    double high = two_product(x, y, &low);
    n = grow(e, n, low);
    return grow(e, n, high);
}

/* Six products for signed area, eight for squared distance. */
zd_area zd_det(zd_point a, zd_point b, zd_point c)
{
    zd_area r = {0};
    zd_point p[] = {a,b,c,a};
    for (int i = 0; i < 3; ++i) {
        r.n = accumulate(r.term, r.n, p[i].x, p[i+1].y);
        r.n = accumulate(r.term, r.n, -p[i].y, p[i+1].x);
    }
    return r;
}

static zd_area lift(zd_point a, zd_point d)
{
    zd_area r = {0};
    double x[] = {a.x,d.x,a.y,d.y};
    for (int i = 0; i < 4; ++i) {
        r.n = accumulate(r.term, r.n, x[i], x[i]);
        r.n = accumulate(r.term, r.n, -x[i], x[i^1]);
    }
    return r;
}

double zd_estimate(const zd_area *a)
{
    double s = 0;
    for (int i = 0; i < a->n; ++i) s += a->term[i];
    return s;
}

static int sign_of(double x)
{
    return (x > 0) - (x < 0);
}

int zd_orient2d(zd_point a, zd_point b, zd_point c)
{
    double p = (a.x-c.x)*(b.y-c.y), q = (a.y-c.y)*(b.x-c.x);
    if (fabs(p-q) > 0x1p-48 * (fabs(p)+fabs(q))) return sign_of(p-q);
    zd_area r = zd_det(a,b,c);
    return r.n ? sign_of(r.term[r.n-1]) : 0;
}

static int exact_circle(zd_point a, zd_point b, zd_point c, zd_point d)
{
    double e[3 * 16 * 12 * 2];
    int n = 0;
    zd_point p[] = {a,b,c,a,b};
    for (int k = 0; k < 3; ++k) {
        zd_area u = lift(p[k],d), v = zd_det(p[k+1],p[k+2],d);
        for (int i = 0; i < u.n; ++i)
            for (int j = 0; j < v.n; ++j)
                n = accumulate(e,n,u.term[i],v.term[j]);
    }
    return n ? sign_of(e[n-1]) : 0;
}

int zd_incircle(zd_point a, zd_point b, zd_point c, zd_point d)
{
    zd_point p[] = {a,b,c,a,b};
    double x[5], y[5], sum = 0, scale = 0;
    for (int i = 0; i < 5; ++i) {
        x[i] = p[i].x - d.x;
        y[i] = p[i].y - d.y;
    }
    for (int i = 0; i < 3; ++i) {
        double u = x[i+1]*y[i+2], v = y[i+1]*x[i+2];
        double r = x[i]*x[i] + y[i]*y[i];
        sum += r*(u-v);
        scale += r*(fabs(u)+fabs(v));
    }
    if (fabs(sum) > 0x1p-46 * scale) return sign_of(sum);
    return exact_circle(a,b,c,d);
}

/* Sum cyclic squared norms times the opposite coordinate difference. */
static double component(const zd_point p[5], bool vertical)
{
    double e[48];
    int n = 0;
    for (int i = 0; i < 3; ++i) {
        zd_area r = lift(p[i],(zd_point){0,0});
        double b = vertical ? -p[i+1].x : p[i+1].y;
        double c = vertical ? -p[i+2].x : p[i+2].y;
        for (int j = 0; j < r.n; ++j) {
            n = accumulate(e,n,r.term[j],b);
            n = accumulate(e,n,r.term[j],-c);
        }
    }
    double sum = 0;
    for (int i = 0; i < n; ++i) sum += e[i];
    return sum;
}

bool zd_circumcenter(const zd_mesh *m, int face, zd_point *out)
{
    if (!zd_ready(m) || !out || face < 0 || face >= m->faces ||
        zd_overlap(m,out,sizeof *out)) return false;
    const int *v = m->face[face].v;
    zd_point p[] = {m->site[v[0]],m->site[v[1]],m->site[v[2]],m->site[v[0]],m->site[v[1]]};
    zd_area det = zd_det(p[0],p[1],p[2]);
    double twice = 2 * zd_estimate(&det);
    if (twice == 0.0) return false;
    *out = (zd_point){component(p,false)/twice,component(p,true)/twice};
    return true;
}

zd_area zd_margin(zd_point p, zd_point a, zd_point b)
{
    zd_area r = {0};
    double x[] = {a.x,a.y}, y[] = {b.x,b.y}, q[] = {p.x,p.y};
    for (int i = 0; i < 2; ++i) {
        r.n = accumulate(r.term,r.n,y[i],y[i]);
        r.n = accumulate(r.term,r.n,-x[i],x[i]);
        r.n = accumulate(r.term,r.n,-2*q[i],y[i]);
        r.n = accumulate(r.term,r.n,2*q[i],x[i]);
    }
    return r;
}

double zd_intersection(const zd_area *s, const zd_area *t, double u, double v)
{
    if (u == v) return u;
    double e[64], sum = 0;
    int n = 0;
    for (int i = 0; i < s->n; ++i) n = accumulate(e,n,s->term[i],v);
    for (int i = 0; i < t->n; ++i) n = accumulate(e,n,t->term[i],-u);
    for (int i = 0; i < n; ++i) sum += e[i];
    return sum/(zd_estimate(s)-zd_estimate(t));
}
