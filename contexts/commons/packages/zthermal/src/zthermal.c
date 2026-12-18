#include "zthermal/zthermal.h"

#include <float.h>
#include <math.h>

typedef long double vector[ZTHERMAL_MAX_NODES];

static bool positive(double x)
{
    return isfinite(x) && x > 0;
}

static bool valid_node(zthermal_node n)
{
    return isfinite(n.kelvin) && n.kelvin >= 0 && isfinite(n.source_w) &&
           isfinite(n.capacity_j_k) && n.capacity_j_k >= 0 &&
           (n.fixed || n.capacity_j_k > 0);
}

int zthermal_add_node(zthermal *net, double kelvin, double capacity,
                      double source, bool fixed)
{
    zthermal_node node = {kelvin, capacity, source, fixed};
    if (!net || net->nodes >= ZTHERMAL_MAX_NODES || !valid_node(node))
        return -1;
    net->node[net->nodes] = node;
    return (int)net->nodes++;
}

static bool endpoints(const zthermal *net, size_t a, size_t b)
{
    return net && net->nodes <= ZTHERMAL_MAX_NODES &&
           a < net->nodes && b < net->nodes && a != b;
}

static bool connect_nodes(zthermal *net, size_t a, size_t b,
                          long double coefficient, bool radiation)
{
    if (!endpoints(net, a, b) || net->links >= ZTHERMAL_MAX_LINKS ||
        !(coefficient > 0 && coefficient <= DBL_MAX))
        return false;
    double c = (double)coefficient;
    if (c == 0) return false;
    net->link[net->links++] = (zthermal_link){a, b, c, radiation};
    return true;
}

bool zthermal_conduction(zthermal *net, size_t a, size_t b,
                         double k, double area, double length)
{
    return positive(k) && positive(area) && positive(length) &&
           connect_nodes(net, a, b, (long double)k * area / length, false);
}

bool zthermal_convection(zthermal *net, size_t a, size_t b,
                         double h, double area)
{
    return positive(h) && positive(area) &&
           connect_nodes(net, a, b, (long double)h * area, false);
}

bool zthermal_radiation(zthermal *net, size_t a, size_t b,
                        double emissivity, double area)
{
    const long double sigma = 5.670374419e-8L;
    return positive(emissivity) && emissivity <= 1 && positive(area) &&
           connect_nodes(net, a, b, sigma * emissivity * area, true);
}

static bool valid(const zthermal *net)
{
    if (!net || !net->nodes || net->nodes > ZTHERMAL_MAX_NODES ||
        net->links > ZTHERMAL_MAX_LINKS)
        return false;
    for (size_t i = 0; i < net->nodes; ++i)
        if (!valid_node(net->node[i])) return false;
    for (size_t i = 0; i < net->links; ++i) {
        zthermal_link l = net->link[i];
        if (!endpoints(net, l.a, l.b) || !positive(l.coefficient)) return false;
    }
    return true;
}

static void temperatures(const zthermal *net, vector t)
{
    for (size_t i = 0; i < net->nodes; ++i)
        t[i] = net->node[i].kelvin;
}

/* Share a single signed flux between endpoints. Factor the fourth-power
   difference to preserve precision near equilibrium. Bound both endpoint
   derivatives by the slope at the hotter end of each radiative link. */
static bool balance(const zthermal *net, const vector t, vector power,
                    long double *limit)
{
    vector slope = {};
    for (size_t i = 0; i < net->nodes; ++i)
        power[i] = net->node[i].source_w;
    for (size_t i = 0; i < net->links; ++i) {
        zthermal_link l = net->link[i];
        long double a = t[l.a], b = t[l.b];
        long double g = l.coefficient, bound = g;
        if (l.radiation) {
            long double hot = a > b ? a : b;
            bound *= 4 * hot * hot * hot;
            g *= (a + b) * (a * a + b * b);
        }
        long double flux = g * (a - b);
        power[l.a] -= flux;
        power[l.b] += flux;
        slope[l.a] += bound;
        slope[l.b] += bound;
    }
    for (size_t i = 0; i < net->nodes; ++i) {
        if (net->node[i].fixed) {
            power[i] = 0;
            continue;
        }
        if (!isfinite(power[i]) || !isfinite(slope[i])) return false;
        if (slope[i] > 0) {
            long double dt = 0.25L * net->node[i].capacity_j_k / slope[i];
            if (dt < *limit) *limit = dt;
        }
    }
    return true;
}

bool zthermal_residual(const zthermal *net, double *watts)
{
    if (!watts || !valid(net)) return false;
    vector t = {}, power;
    long double peak = 0, limit = LDBL_MAX;
    temperatures(net, t);
    if (!balance(net, t, power, &limit)) return false;
    for (size_t i = 0; i < net->nodes; ++i)
        if (fabsl(power[i]) > peak) peak = fabsl(power[i]);
    if (peak > DBL_MAX) return false;
    *watts = (double)peak;
    return true;
}

bool zthermal_energy(const zthermal *net, double *joules)
{
    if (!joules || !valid(net)) return false;
    long double total = 0;
    for (size_t i = 0; i < net->nodes; ++i) {
        zthermal_node n = net->node[i];
        if (!n.fixed) total += (long double)n.capacity_j_k * n.kelvin;
    }
    if (!isfinite(total) || total > DBL_MAX) return false;
    *joules = (double)total;
    return true;
}

/* Each stage samples the complete network before updating any temperature.
   A hotter intermediate state can tighten the bound and force a retry. */
static bool trial(const zthermal *net, const vector t, vector next,
                  long double *dt)
{
    static const int weights[] = {1, 2, 2, 1};
    vector sum = {}, power;
    for (int stage = 0; stage < 4; ++stage) {
        long double limit = *dt;
        if (!balance(net, stage ? next : t, power, &limit)) return false;
        if (stage && limit < *dt) {
            *dt = limit * 0.9L;
            return false;
        }
        *dt = limit;
        for (size_t i = 0; i < net->nodes; ++i) {
            long double change = net->node[i].fixed ? 0 :
                *dt * power[i] / net->node[i].capacity_j_k;
            sum[i] += weights[stage] * change;
            long double offset = stage == 3 ? sum[i] / 6 :
                                 stage == 2 ? change : change / 2;
            next[i] = t[i] + offset;
            if (!(next[i] >= 0 && next[i] <= DBL_MAX)) {
                *dt *= 0.5L;
                return false;
            }
        }
    }
    return true;
}

bool zthermal_step(zthermal *net, double seconds)
{
    if (!valid(net) || !isfinite(seconds) || seconds < 0) return false;
    vector t = {}, next;
    temperatures(net, t);
    long double remaining = seconds, dt = remaining;
    for (unsigned attempt = 0; remaining > 0; ++attempt) {
        if (attempt >= 100000 || dt <= 0) return false;
        long double previous = dt;
        if (!trial(net, t, next, &dt)) {
            if (dt >= previous) return false;
            continue;
        }
        if (remaining - dt == remaining) return false;
        for (size_t i = 0; i < net->nodes; ++i)
            t[i] = next[i];
        remaining -= dt;
        dt = remaining;
    }
    for (size_t i = 0; i < net->nodes; ++i)
        net->node[i].kelvin = (double)t[i];
    return true;
}
