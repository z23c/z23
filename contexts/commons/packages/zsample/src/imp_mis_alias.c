// SPDX-License-Identifier: Apache-2.0
#include "zsmp_internal.h"

static double weight(double a, double b, bool square)
{
    if (!isfinite(a) || !isfinite(b) || a < 0 || b < 0) return NAN;
    if (a == b) return 0.5;
    double r = a < b ? a / b : b / a;
    if (square) r *= r;
    double small = r / (1 + r);
    return a < b ? small : 1 - small;
}

double zsmp_mis_balance(double a, double b)
{
    return weight(a, b, false);
}

double zsmp_mis_power2(double a, double b)
{
    return weight(a, b, true);
}

static double maximum(const double *w, size_t n)
{
    double high = 0;
    for (size_t i = 0; i < n; i++) {
        if (!isfinite(w[i]) || w[i] < 0) return 0;
        if (w[i] > high) high = w[i];
    }
    return high;
}

bool zsmp_alias_build(const double *weights, size_t n, zsmp_bin *table, size_t *scratch)
{
    if (!weights || !table || !scratch || n > SIZE_MAX / sizeof *table) return false;
    double high = maximum(weights, n);
    if (!high) return false;
    long double sum = 0;
    for (size_t i = 0; i < n; i++) sum += (long double)weights[i] / high;

    // The two stacks grow inward from opposite ends of scratch.
    size_t low = 0, big = n;
    for (size_t i = 0; i < n; i++) {
        double p = ((long double)weights[i] / high) * n / sum;
        table[i] = (zsmp_bin){p, i};
        if (p < 1) scratch[low++] = i;
        else scratch[--big] = i;
    }
    while (low && big < n) {
        size_t i = scratch[--low], j = scratch[big++];
        table[i].alias = j;
        table[j].cutoff -= 1 - table[i].cutoff;
        if (table[j].cutoff < 1) scratch[low++] = j;
        else scratch[--big] = j;
    }
    while (low) table[scratch[--low]].cutoff = 1;
    while (big < n) table[scratch[big++]].cutoff = 1;
    return true;
}

size_t zsmp_alias_sample(const zsmp_bin *table, size_t n, double u)
{
    if (!table || !n || n > SIZE_MAX / sizeof *table || !unit(u)) return SIZE_MAX;
    double x = u * n;
    size_t i = (size_t)x;
    if (i >= n) return SIZE_MAX;
    zsmp_bin bin = table[i];
    if (!(bin.cutoff >= 0 && bin.cutoff <= 1) || bin.alias >= n) return SIZE_MAX;
    return x - i < bin.cutoff ? i : bin.alias;
}
