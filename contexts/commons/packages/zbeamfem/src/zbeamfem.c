/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "element.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

size_t zb_workspace(size_t nodes)
{
    if (!nodes || nodes > SIZE_MAX / 12) return 0;
    size_t n = 6 * nodes;
    if (n > SIZE_MAX / sizeof(double) / (n + 6)) return 0;
    return n * (n + 6);
}

static bool separate(const void *const ptr[4], const size_t bytes[4])
{
    for (int i = 0; i < 4; ++i) {
        uintptr_t a = (uintptr_t)ptr[i];
        if (!a || bytes[i] > UINTPTR_MAX - a) return false;
        for (int j = 0; j < i; ++j) {
            uintptr_t b = (uintptr_t)ptr[j];
            if (a < b + bytes[j] && b < a + bytes[i]) return false;
        }
    }
    return true;
}

static bool valid(const zb_node *nodes, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (nodes[i].restraints > ZB_FIXED) return false;
        for (int j = 0; j < 3; ++j)
            if (!isfinite(nodes[i].xyz[j])) return false;
        for (int j = 0; j < 6; ++j)
            if (!isfinite(nodes[i].load[j])) return false;
    }
    return true;
}

static double rotated(const zb_element *e, int i, int j)
{
    double sum = 0;
    for (int a = 0; a < 3; ++a)
        for (int b = 0; b < 3; ++b)
            sum += e->axes[a][i%3] * e->k[i-i%3+a][j-j%3+b] * e->axes[b][j%3];
    return sum;
}

static zb_status assemble(double *a, size_t n, const zb_node *nodes,
                          const zb_member *members, size_t total)
{
    for (size_t k = 0; k < total; ++k) {
        const zb_member *m = members + k;
        if (m->a >= n/6 || m->b >= n/6) return ZB_INVALID;
        if (m->removed) continue;
        zb_element e;
        zb_status status = zb_form(&e, nodes, m);
        if (status != ZB_OK) return status;
        for (int i = 0; i < 12; ++i) {
            for (int j = i; j < 12; ++j) {
                size_t x = e.index[i], y = e.index[j];
                double entry = a[x*n+y] + rotated(&e, i, j);
                if (!isfinite(entry)) return ZB_RANGE;
                a[x*n+y] = a[y*n+x] = entry;
            }
        }
    }
    return ZB_OK;
}

static void constrain(double *a, double *rhs, size_t n, const zb_node *nodes)
{
    for (size_t i = 0; i < n; ++i) {
        if (nodes[i/6].restraints & (1u << (i%6))) {
            for (size_t j = 0; j < n; ++j) a[i*n+j] = a[j*n+i] = 0;
            a[i*n+i] = 1;
            rhs[i] = 0;
        } else rhs[i] = nodes[i/6].load[i%6];
    }
}

static double dot(const double *x, const double *y, size_t n)
{
    double sum = 0;
    for (size_t i = 0; i < n; ++i) sum += x[i] * y[i];
    return sum;
}

/* Factor in the lower triangle, retaining the upper half for iteration. */
static zb_status check_rank(double *a, double *diag, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        double *row = a + i*n;
        for (size_t j = 0; j < i; ++j)
            row[j] = (row[j] - dot(row, a+j*n, j)) / diag[j];
        double pivot = row[i] - dot(row, row, i);
        if (!isfinite(pivot)) return ZB_RANGE;
        if (pivot <= 64 * DBL_EPSILON) return ZB_SINGULAR;
        diag[i] = sqrt(pivot);
    }
    for (size_t i = 0; i < n; ++i)
        for (size_t j = 0; j < i; ++j) a[i*n+j] = a[j*n+i];
    return ZB_OK;
}

/* Symmetric Jacobi preconditioning with D^(-1/2) on both sides. */
static zb_status scale_system(double *a, double *r, double *scale, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        if (a[i*n+i] <= 0) return ZB_SINGULAR;
        scale[i] = 1 / sqrt(a[i*n+i]);
        if (r[i] != 0 && r[i] * scale[i] == 0) return ZB_RANGE;
        r[i] *= scale[i];
        if (!isfinite(r[i])) return ZB_RANGE;
    }
    for (size_t i = 0; i < n; ++i)
        for (size_t j = i; j < n; ++j)
            a[j*n+i] = a[i*n+j] = a[i*n+j] * scale[i] * scale[j];
    return ZB_OK;
}

static zb_status pcg(const double *a, double *x, double *r, size_t n)
{
    double *p = r+n, *q = p+n;
    double rr = dot(r, r, n), target = rr * 1e-26;
    if (!isfinite(rr)) return ZB_RANGE;
    for (size_t i = 0; i < n; ++i) p[i] = r[i];
    for (size_t k = 0; k < 8*n && rr > target; ++k) {
        for (size_t i = 0; i < n; ++i) q[i] = dot(a+i*n, p, n);
        double pq = dot(p, q, n);
        if (!(pq > 0) || !isfinite(pq)) return ZB_RANGE;
        double alpha = rr / pq;
        for (size_t i = 0; i < n; ++i) {
            x[i] += alpha * p[i];
            r[i] -= alpha * q[i];
        }
        double next = dot(r, r, n);
        if (!isfinite(next)) return ZB_RANGE;
        for (size_t i = 0; i < n; ++i) p[i] = r[i] + (next / rr) * p[i];
        rr = next;
    }
    return rr <= target ? ZB_OK : ZB_CONVERGENCE;
}

static zb_status solve_system(double *work, size_t n, const zb_node *nodes)
{
    double *r = work+n, *scale = work+4*n, *a = work+6*n;
    constrain(a, r, n, nodes);
    zb_status status = scale_system(a, r, scale, n);
    if (status != ZB_OK) return status;
    status = check_rank(a, work+5*n, n);
    if (status != ZB_OK) return status;
    double magnitude = 0;
    for (size_t i = 0; i < n; ++i) magnitude = fmax(magnitude, fabs(r[i]));
    if (magnitude == 0) return ZB_OK;
    for (size_t i = 0; i < n; ++i) r[i] /= magnitude;
    status = pcg(a, work, r, n);
    if (status != ZB_OK) return status;
    for (size_t i = 0; i < n; ++i) {
        work[i] *= magnitude;
        work[i] *= scale[i];
        if (!isfinite(work[i])) return ZB_RANGE;
    }
    return ZB_OK;
}

static zb_status recover(const zb_node *nodes, const zb_member *members,
                         size_t total, const double *u, zb_result *results)
{
    for (size_t i = 0; i < total; ++i) {
        results[i] = (zb_result){0};
        if (members[i].removed) continue;
        zb_element e;
        zb_status status = zb_form(&e, nodes, members+i);
        if (status != ZB_OK) return status;
        status = zb_recover(&e, members+i, u, results+i);
        if (status != ZB_OK) return status;
    }
    return ZB_OK;
}

zb_status zb_solve(const zb_node *nodes, size_t count,
                   const zb_member *members, size_t total,
                   double *work, size_t doubles,
                   zb_result *results, size_t capacity)
{
    size_t required = zb_workspace(count);
    if (!required || doubles < required || !total || capacity < total)
        return ZB_INVALID;
    if (total > SIZE_MAX / sizeof(*members) || total > SIZE_MAX / sizeof(*results))
        return ZB_INVALID;
    const void *ptr[] = {nodes, members, work, results};
    size_t bytes[] = {count * sizeof(*nodes), total * sizeof(*members),
                      required * sizeof(*work), total * sizeof(*results)};
    if (!separate(ptr, bytes) || !valid(nodes, count)) return ZB_INVALID;
    for (size_t i = 0; i < required; ++i) work[i] = 0;
    size_t n = 6 * count;
    zb_status status = assemble(work+6*n, n, nodes, members, total);
    if (status != ZB_OK) return status;
    status = solve_system(work, n, nodes);
    if (status != ZB_OK) return status;
    return recover(nodes, members, total, work, results);
}
