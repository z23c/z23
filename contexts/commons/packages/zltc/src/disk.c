/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "math3.h"
#include <float.h>

typedef struct { vec x, y, z; double a, b; } cone;

/* Orthogonalize the dual cone by symmetric plane rotations. */
static void rotate(double m[3][3], vec axis[3], int i, int j)
{
    double h = m[i][j];
    if (h == 0) return;
    double d = (m[j][j]-m[i][i])/2;
    double t = h/(d+copysign(hypot(h,d),d));
    double c = 1/sqrt(1+t*t), s = t*c;
    int k = 3-i-j;
    double p = m[k][i], q = m[k][j];
    m[k][i] = m[i][k] = c*p-s*q;
    m[k][j] = m[j][k] = s*p+c*q;
    m[i][i] -= t*h;
    m[j][j] += t*h;
    m[i][j] = m[j][i] = 0;
    vec a = axis[i], b = axis[j];
    axis[i] = add(mul(a,c),mul(b,-s));
    axis[j] = add(mul(a,s),mul(b,c));
}

static cone principal(vec center, vec u, vec v)
{
    vec basis[3] = {{1,0,0},{0,1,0},{0,0,1}};
    double m[3][3];
    for (int i=0; i<3; ++i)
        for (int j=0; j<3; ++j)
            m[i][j] = dot(center,basis[i])*dot(center,basis[j])
                    - dot(u,basis[i])*dot(u,basis[j])
                    - dot(v,basis[i])*dot(v,basis[j]);
    for (int pass=0; pass<10; ++pass) {
        rotate(m,basis,0,1);
        rotate(m,basis,0,2);
        rotate(m,basis,1,2);
    }
    int k = m[0][0]>0 ? 0 : (m[1][1]>0 ? 1 : 2);
    int i = (k+1)%3, j = (k+2)%3;
    if (m[k][k]<=0 || m[i][i]>=0 || m[j][j]>=0) return (cone){};
    vec z = basis[k];
    if (dot(z,center)<0) z = mul(z,-1);
    return (cone){basis[i],cross(z,basis[i]),z,
                  sqrt(-m[i][i]/m[k][k]),sqrt(-m[j][j]/m[k][k])};
}

/* Primitive of 1 / (p + (q-p) x^2). */
static double primitive(double x, double p, double q)
{
    double r = (q-p)/p;
    if (fabs(r) < DBL_EPSILON) return x/p;
    double s = sqrt(fabs(r));
    return (r>0 ? atan(s*x) : atanh(s*x))/(p*s);
}

static vec point(cone e, double t)
{
    return add(e.z,add(mul(e.x,e.a*cos(t)),mul(e.y,e.b*sin(t))));
}

/* Integrate (r cross r')_z / dot(r,r) on the visible arc. */
static double arc(cone e, double lo, double hi)
{
    double a = 1+e.a*e.a, b = 1+e.b*e.b;
    double u = atan2(sqrt(b)*sin(lo),sqrt(a)*cos(lo));
    double v = atan2(sqrt(b)*sin(hi),sqrt(a)*cos(hi));
    double dc = primitive(sin(hi),a,b)-primitive(sin(lo),a,b);
    double ds = primitive(cos(lo),b,a)-primitive(cos(hi),b,a);
    vec p = point(e,hi), q = point(e,lo);
    p.z = q.z = 0;
    double close = atan2(cross(p,q).z,dot(p,q));
    return e.a*e.b*e.z.z*(v-u+(v<u ? 2*pi : 0))/sqrt(a*b)
           - e.b*e.x.z*dc - e.a*e.y.z*ds + close;
}

static double integrate(cone e)
{
    if (!(e.a>0 && e.b>0)) return 0;
    double x = e.a*e.x.z, y = e.b*e.y.z;
    double h = hypot(x,y);
    if (e.z.z <= -h) return 0;
    if (e.z.z >= h)
        return 2*pi*e.z.z*(e.a/hypot(1,e.a))*(e.b/hypot(1,e.b));
    double mid = atan2(y,x), half = acos(-e.z.z/h);
    return arc(e,mid-half,mid+half);
}

double zltc_disk(const zltc_lobe *l, vec c, vec u, vec v, zltc_side side)
{
    if (!usable(l,side) || !valid(c) || !valid(u) || !valid(v)) return 0;
    double facing = dot(c,cross(u,v));
    if (facing == 0 || (side == ZLTC_FRONT && facing > 0)) return 0;
    if (c.z <= -hypot(u.z,v.z)) return 0;
    cone e = principal(transform(l,c),transform(l,u),transform(l,v));
    return result(integrate(e),l->amplitude);
}
