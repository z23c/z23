/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <float.h>
#include <math.h>

typedef struct {
    zmp_matrix u, v;
    double s[3];
} spectrum;

static double dot(int d, const zmp_matrix a, int i, int j)
{
    double sum = 0;
    for (int k = 0; k < d; ++k) sum += a[k][i] * a[k][j];
    return sum;
}

static void rotate(int d, zmp_matrix a, int i, int j, double c, double s)
{
    for (int k = 0; k < d; ++k) {
        double x = a[k][i], y = a[k][j];
        a[k][i] = c*x - s*y;
        a[k][j] = s*x + c*y;
    }
}

/* One-sided Jacobi rotations maintain F V = U diag(s). */
static bool orthogonalize(int d, spectrum *a, int i, int j)
{
    double x = dot(d, a->u, i, i), y = dot(d, a->u, j, j);
    double z = dot(d, a->u, i, j);
    if (fabs(z) <= DBL_EPSILON * sqrt(x) * sqrt(y)) return false;
    double h = (y - x) * 0.5;
    double t = z / (h + copysign(hypot(h, z), h));
    double c = 1 / hypot(1, t);
    rotate(d, a->u, i, j, c, t*c);
    rotate(d, a->v, i, j, c, t*c);
    return true;
}

static double determinant(int d, const zmp_matrix a)
{
    double b = a[0][0]*a[1][1] - a[0][1]*a[1][0];
    if (d == 2) return b;
    return b*a[2][2] + a[2][0]*(a[0][1]*a[1][2] - a[0][2]*a[1][1])
        + a[2][1]*(a[0][2]*a[1][0] - a[0][0]*a[1][2]);
}

static bool decompose(int d, const zmp_matrix f, spectrum *a)
{
    *a = (spectrum){0};
    for (int i = 0; i < d; ++i) {
        a->v[i][i] = 1;
        for (int j = 0; j < d; ++j) a->u[i][j] = f[i][j];
    }
    if (!(determinant(d, f) > 0)) return false;
    for (int k = 0; k < 24; ++k) {
        bool changed = orthogonalize(d, a, 0, 1);
        if (d == 3) {
            changed |= orthogonalize(d, a, 0, 2);
            changed |= orthogonalize(d, a, 1, 2);
        }
        if (!changed) break;
        if (k == 23) return false;
    }
    for (int i = 0; i < d; ++i) {
        a->s[i] = sqrt(dot(d, a->u, i, i));
        if (!(a->s[i] > 0 && isfinite(a->s[i]))) return false;
        for (int j = 0; j < d; ++j) a->u[j][i] /= a->s[i];
    }
    return true;
}

static double product(int d, const double s[3])
{
    return s[0]*s[1]*(d == 3 ? s[2] : 1);
}

/* Project logarithmic principal strains onto the friction cone. */
static void granular(const zmp_config *q, double s[3])
{
    double shift = q->material == ZMP_MUD ? q->cohesion : 0;
    double e[3], trace = 0, norm = 0;
    for (int i = 0; i < q->dim; ++i) {
        e[i] = log(s[i]) - shift;
        trace += e[i];
    }
    double mean = trace / q->dim;
    for (int i = 0; i < q->dim; ++i) norm = hypot(norm, e[i] - mean);
    double sn = sin(q->friction);
    double alpha = sqrt(2.0/3.0)*2*sn/(3-sn);
    double limit = -alpha*(1 + q->dim*q->lambda/(2*q->mu))*trace;
    if (trace < 0 && norm <= limit) return;
    for (int i = 0; i < q->dim; ++i)
        s[i] = exp(shift + (trace >= 0 ? 0 : mean + (e[i]-mean)*limit/norm));
}

static bool project(const zmp_config *q, zmp_particle *p)
{
    spectrum a;
    int d = q->dim;
    if (!decompose(d, p->f, &a)) return false;
    double trial = product(d, a.s);
    if (q->material == ZMP_SNOW) {
        for (int i = 0; i < d; ++i)
            a.s[i] = fmax(1-q->theta_c, fmin(1+q->theta_s, a.s[i]));
    } else {
        granular(q, a.s);
    }
    p->jp *= trial / product(d, a.s);
    if (!(p->jp > 0 && isfinite(p->jp))) return false;
    double hard = zmp_hardening(q, p->jp);
    if (!(hard > 0 && isfinite(hard))) return false;
    for (int i = 0; i < d; ++i)
        for (int j = 0; j < d; ++j) {
            p->f[i][j] = 0;
            for (int k = 0; k < d; ++k)
                p->f[i][j] += a.u[i][k]*a.s[k]*a.v[j][k];
        }
    return true;
}

/* Kirchhoff stress in the left singular basis. */
static bool stress(const zmp_config *q, const zmp_particle *p, zmp_matrix tau)
{
    spectrum a;
    int d = q->dim;
    if (!decompose(d, p->f, &a)) return false;
    double jac = product(d, a.s);
    double hard = zmp_hardening(q, p->jp);
    if (!(hard > 0 && isfinite(hard))) return false;
    for (int k = 0; k < d; ++k) {
        double s = a.s[k];
        double t = q->material == ZMP_SNOW
            ? hard*(2*q->mu*s*(s-1) + q->lambda*jac*(jac-1))
            : 2*q->mu*log(s) + q->lambda*log(jac);
        if (!isfinite(t)) return false;
        for (int i = 0; i < d; ++i)
            for (int j = 0; j < d; ++j)
                tau[i][j] += t*a.u[i][k]*a.u[j][k];
    }
    return true;
}
