/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zkinematics/zkinematics.h"
#include <math.h>
#include <stdint.h>

enum { ROWS = 3*ZK_TASKS };
typedef struct {
    int rows, n;
    double j[ROWS][ZK_DOF], upper[ZK_DOF][ZK_DOF], rhs[ROWS], delta[ZK_DOF];
} system_data;

static double component(zk_vec v, int k)
{
    return k == 0 ? v.x : k == 1 ? v.y : v.z;
}


static bool append(system_data *s, const zk_body *b, const zk_task *t)
{
    zk_jacobian m;
    if (!zk_measure(b, t->joint, t->local, &m)) return false;
    s->n = m.dof;
    for (int k = 0; k < 3; ++k) {
        double w = component(t->weight, k), goal = component(t->target, k);
        if (!(w >= 0 && w <= 1e12 && fabs(goal) <= 1e12)) return false;
        if (!w) continue;
        int r = s->rows++;
        double factor = sqrt(w);
        s->rhs[r] = factor*(goal-component(m.point, k));
        for (int i = 0; i < s->n; ++i)
            s->j[r][i] = factor*component(m.linear[i], k);
    }
    return true;
}

/* Triangularize [lambda I; J] with right side [lambda p; e].
   The solution p + J^T (J J^T + lambda^2 I)^-1 (e - J p)
   includes the damped null-space projection of the posture step p. */
static void insert_row(system_data *s, double *row, double rhs)
{
    for (int i = 0; i < s->n; ++i) {
        if (row[i] == 0) continue;
        double *u = s->upper[i];
        double r = hypot(u[i],row[i]);
        double c = u[i]/r, t = row[i]/r;
        u[i] = r;
        for (int j = i+1; j < s->n; ++j) {
            double old = u[j];
            u[j] = c*old + t*row[j];
            row[j] = c*row[j] - t*old;
        }
        double old = s->delta[i];
        s->delta[i] = c*old + t*rhs;
        rhs = c*rhs - t*old;
    }
}

static bool solve(system_data *s, const zk_body *b, const zk_goals *g)
{
    int n = 0;
    for (int i = 0; i < b->count; ++i)
        for (int k = 0; k < b->joint[i].dof; ++k) {
            zk_angle a = b->joint[i].angle[k];
            s->upper[n][n] = g->damping;
            s->delta[n++] = g->damping*g->posture*(a.rest-a.q);
        }
    for (int i = 0; i < s->rows; ++i)
        insert_row(s,s->j[i],s->rhs[i]);
    double largest = g->max_step;
    for (int i = n-1; i >= 0; --i) {
        for (int j = i+1; j < n; ++j)
            s->delta[i] -= s->upper[i][j]*s->delta[j];
        s->delta[i] /= s->upper[i][i];
        if (!isfinite(s->delta[i])) return false;
        if (fabs(s->delta[i]) > largest) largest = fabs(s->delta[i]);
    }
    if (largest > g->max_step)
        for (int i = 0; i < n; ++i)
            s->delta[i] = (s->delta[i]/largest)*g->max_step;
    return true;
}

static bool options(const zk_goals *g)
{
    return g->count > 0 && g->count <= ZK_TASKS
        && g->damping >= 1e-12 && g->damping <= 1e12
        && g->posture >= 0 && g->posture <= 1
        && g->max_step > 0 && g->max_step <= 1e12;
}

bool zk_step(zk_body *b, const zk_goals *g)
{
    uintptr_t x = (uintptr_t)b, y = (uintptr_t)g;
    if (!b || !g || (x <= y ? y-x < sizeof *b : x-y < sizeof *g)) return false;
    if (!options(g)) return false;
    system_data s = {};
    for (int i = 0; i < g->count; ++i)
        if (!append(&s, b, &g->task[i])) return false;
    if (!s.rows || !solve(&s, b, g)) return false;
    int n = 0;
    for (int i = 0; i < b->count; ++i)
        for (int k = 0; k < b->joint[i].dof; ++k) {
            zk_angle *a = &b->joint[i].angle[k];
            double q = a->q+s.delta[n++];
            a->q = q < a->min ? a->min : q > a->max ? a->max : q;
        }
    return true;
}
