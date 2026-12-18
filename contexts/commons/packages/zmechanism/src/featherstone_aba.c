/* SPDX-License-Identifier: Apache-2.0 */
#include "zmechanism/zmechanism.h"
#include <math.h>

static double dot(int n, const double *a, const double *b) {
    double sum = 0;
    for (int i = 0; i < n; ++i) sum += a[i]*b[i];
    return sum;
}

static void add(int n, double *a, double scale, const double *b) {
    for (int i = 0; i < n; ++i) a[i] += scale*b[i];
}

static bool finite_array(int n, const double *x) {
    for (int i = 0; i < n; ++i)
        if (!isfinite(x[i])) return false;
    return true;
}

static bool valid_link(const zmech_link *l, int i) {
    if (l->parent < (i ? 0 : -1) || l->parent >= i) return false;
    if (!(l->mass > 0) || !isfinite(l->mass) || !finite_array(3, l->com)) return false;
    if (!finite_array(3, l->principal)) return false;
    for (int j = 0; j < 3; ++j)
        if (l->principal[j] < 0) return false;
    switch (l->kind) {
    case ZMECH_FREE: return i == 0;
    case ZMECH_SPHERICAL: return true;
    case ZMECH_REVOLUTE:
    case ZMECH_PRISMATIC: return fabs(dot(3, l->axis, l->axis)-1) < 1e-12;
    default: return false;
    }
}

static bool rotation(double R[3][3], const double q[4]) {
    double norm = dot(4, q, q);
    if (!(norm > 0) || !isfinite(norm)) return false;
    double s = 2/norm;
    for (int i = 0; i < 3; ++i) {
        int j = (i+1)%3, k = (i+2)%3;
        double a = q[i+1], b = q[j+1], c = q[k+1];
        R[i][i] = 1 - s*(b*b + c*c);
        R[i][j] = s*(a*b + q[0]*c);
        R[i][k] = s*(a*c - q[0]*b);
    }
    return true;
}

static bool pose(const zmech_link *l, const zmech_joint *j, zmech_body *b,
                 const double *gravity, double potential) {
    double r[3] = {0}, R[3][3], q[4] = {1};
    add(3, r, 1, l->offset);
    b->width = 1;
    b->S[0] = (zmech_vec){0};
    if (l->kind == ZMECH_REVOLUTE) {
        q[0] = cos(j->q[0]/2);
        add(3, q+1, sin(j->q[0]/2), l->axis);
        add(3, b->S[0].x, 1, l->axis);
    } else if (l->kind == ZMECH_PRISMATIC) {
        add(3, r, j->q[0], l->axis);
        add(3, b->S[0].x+3, 1, l->axis);
    } else {
        for (int k = 0; k < 4; ++k) q[k] = j->q[k];
        if (l->kind == ZMECH_FREE) add(3, r, 1, j->q+4);
        b->width = l->kind == ZMECH_FREE ? 6 : 3;
        for (int k = 0; k < b->width; ++k) {
            b->S[k] = (zmech_vec){0};
            b->S[k].x[k] = 1;
        }
    }
    if (!rotation(R, q) || !finite_array(3, r)) return false;
    b->X = zmech_transform(R, r);
    for (int k = 0; k < 3; ++k) b->gravity[k] = dot(3, R[k], gravity);
    b->potential = potential - dot(3, gravity, r);
    return isfinite(b->potential);
}

static bool prepare(const zmech_model *m, const zmech_state *s, zmech_workspace *w) {
    if (!m || !s || !w || m->count < 1 || m->count > ZMECH_MAX_LINKS) return false;
    for (int i = 0; i < m->count; ++i) {
        const zmech_link *l = &m->link[i];
        const zmech_joint *j = &s->joint[i];
        if (!valid_link(l, i)) return false;
        zmech_body *b = &w->body[i], *p = i ? &w->body[l->parent] : nullptr;
        if (!pose(l, j, b, p ? p->gravity : m->gravity, p ? p->potential : 0)) return false;
        zmech_vec relative = {0};
        for (int k = 0; k < b->width; ++k)
            add(6, relative.x, j->speed.x[k], b->S[k].x);
        b->v = p ? zmech_apply(&b->X, p->v) : (zmech_vec){0};
        add(6, b->v.x, 1, relative.x);
        b->c = zmech_motion_cross(b->v, relative);
        b->inertia = zmech_inertia(l->mass, l->com, l->principal);
        b->bias = zmech_force_cross(b->v, zmech_apply(&b->inertia, b->v));
        if (!finite_array(6, b->bias.x)) return false;
    }
    return true;
}

/* Accumulate X^T I X. Each child contributes once, including at forks. */
static void accumulate(zmech_mat *parent, const zmech_body *b) {
    zmech_mat tmp = {0};
    for (int i = 0; i < 6; ++i)
        for (int j = 0; j < 6; ++j)
            add(6, tmp.m[i], b->inertia.m[i][j], b->X.m[j]);
    for (int i = 0; i < 6; ++i)
        for (int j = 0; j < 6; ++j)
            add(6, parent->m[i], b->X.m[j][i], tmp.m[j]);
}

bool zmech_aba_composite(const zmech_model *m, const zmech_state *s, zmech_workspace *w) {
    if (!prepare(m, s, w)) return false;
    for (int i = m->count-1; i >= 0; --i) {
        for (int k = 0; k < 6; ++k)
            if (!finite_array(6, w->body[i].inertia.m[k])) return false;
        if (i) accumulate(&w->body[m->link[i].parent].inertia, &w->body[i]);
    }
    return true;
}

/* Scalar elimination of successive columns factors the coupled joint
 * block without forming its inverse. Back substitution reverses the order. */
static bool eliminate(zmech_body *b, const zmech_link *l) {
    for (int k = 0; k < b->width; ++k) {
        b->U[k] = zmech_apply(&b->inertia, b->S[k]);
        const double *U = b->U[k].x;
        double d = dot(6, b->S[k].x, U);
        if (!(d > 0) || !isfinite(d)) return false;
        b->d[k] = d;
        b->u[k] = l->effort.x[k] - dot(6, b->S[k].x, b->bias.x);
        for (int j = 0; j < 6; ++j)
            add(6, b->inertia.m[j], -U[j]/d, U);
        add(6, b->bias.x, b->u[k]/d, U);
    }
    return true;
}

bool zmech_aba_forward_dynamics(const zmech_model *m, const zmech_state *s,
                                zmech_workspace *w) {
    if (!prepare(m, s, w)) return false;
    for (int i = m->count-1; i >= 0; --i) {
        zmech_body *b = &w->body[i];
        if (!eliminate(b, &m->link[i])) return false;
        if (!i) break;
        zmech_body *p = &w->body[m->link[i].parent];
        accumulate(&p->inertia, b);
        zmech_vec force = zmech_apply(&b->inertia, b->c);
        add(6, force.x, 1, b->bias.x);
        for (int j = 0; j < 6; ++j)
            add(6, p->bias.x, force.x[j], b->X.m[j]);
    }
    zmech_vec base = {0};
    add(3, base.x+3, -1, m->gravity);
    for (int i = 0; i < m->count; ++i) {
        zmech_body *b = &w->body[i];
        b->a = zmech_apply(&b->X, i ? w->body[m->link[i].parent].a : base);
        add(6, b->a.x, 1, b->c.x);
        b->qdd = (zmech_vec){0};
        for (int k = b->width-1; k >= 0; --k) {
            double qdd = (b->u[k] - dot(6, b->U[k].x, b->a.x))/b->d[k];
            b->qdd.x[k] = qdd;
            add(6, b->a.x, qdd, b->S[k].x);
        }
        if (!finite_array(6, b->a.x)) return false;
    }
    return true;
}

bool zmech_aba_energy(const zmech_model *m, const zmech_state *s, zmech_workspace *w,
                      double *out) {
    if (!out) return false;
    *out = 0;
    if (!prepare(m, s, w)) return false;
    double energy = 0;
    for (int i = 0; i < m->count; ++i) {
        const zmech_body *b = &w->body[i];
        const zmech_link *l = &m->link[i];
        zmech_vec momentum = zmech_apply(&b->inertia, b->v);
        energy += .5*dot(6, b->v.x, momentum.x)
                + l->mass*(b->potential - dot(3, b->gravity, l->com));
    }
    if (!isfinite(energy)) return false;
    *out = energy;
    return true;
}

static zmech_joint derivative(const zmech_joint *j, const zmech_body *b,
                              double kick) {
    zmech_joint d = {.speed = b->qdd};
    zmech_vec v = j->speed;
    add(b->width, v.x, kick, b->qdd.x);
    if (b->width == 1) {
        d.q[0] = v.x[0];
        return d;
    }
    /* q' = q (0,omega)/2. Translation is integrated in world axes. */
    d.q[0] = -.5*dot(3, j->q+1, v.x);
    for (int i = 0; i < 3; ++i) {
        int a = (i+1)%3, c = (i+2)%3;
        d.q[i+1] = .5*(j->q[0]*v.x[i] + j->q[a+1]*v.x[c] - j->q[c+1]*v.x[a]);
        if (b->width == 6) add(3, d.q+4, v.x[i+3], b->X.m[i]);
    }
    return d;
}

static void increment(zmech_joint *j, const zmech_joint *d, double h, int width) {
    add(width == 1 ? 1 : width+1, j->q, h, d->q);
    add(width, j->speed.x, h, d->speed.x);
}

static bool normalize(zmech_joint *j, int width) {
    if (!finite_array(width, j->speed.x)) return false;
    if (width == 1) return isfinite(j->q[0]);
    double norm = sqrt(dot(4, j->q, j->q));
    if (!(norm > 0) || !isfinite(norm)) return false;
    for (int i = 0; i < 4; ++i) j->q[i] /= norm;
    return width != 6 || finite_array(3, j->q+4);
}

static bool valid_step(double dt, zmech_method method) {
    return dt > 0 && isfinite(dt) && (method == ZMECH_RK4 || method == ZMECH_SEMI_IMPLICIT);
}

bool zmech_aba_step(const zmech_model *m, zmech_state *s, zmech_workspace *w,
                    double dt, zmech_method method) {
    if (!s || !w || !valid_step(dt, method)) return false;
    const double weights[] = {1,2,2,1}, stages[] = {.5,.5,1};
    int passes = method == ZMECH_RK4 ? 4 : 1;
    w->sum = w->stage = *s;
    for (int k = 0; k < passes; ++k) {
        if (!zmech_aba_forward_dynamics(m, &w->stage, w)) return false;
        for (int i = 0; i < m->count; ++i) {
            int width = w->body[i].width;
            zmech_joint d = derivative(&w->stage.joint[i], &w->body[i], passes == 1 ? dt : 0);
            increment(&w->sum.joint[i], &d, passes == 1 ? dt : dt*(weights[k]/6), width);
            if (k+1 < passes) {
                w->stage.joint[i] = s->joint[i];
                increment(&w->stage.joint[i], &d, dt*stages[k], width);
            }
        }
    }
    for (int i = 0; i < m->count; ++i)
        if (!normalize(&w->sum.joint[i], w->body[i].width)) return false;
    *s = w->sum;
    return true;
}
