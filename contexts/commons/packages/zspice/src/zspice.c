// SPDX-License-Identifier: Apache-2.0
#include <zspice/zspice.h>
#include <math.h>

enum { size = ZSP_NODES + ZSP_ELEMENTS + 1 };
static const double vt = 0.02585;

typedef struct {
    double m[size][size + 1], x[size];
    unsigned n, branch[ZSP_ELEMENTS];
    double g[ZSP_ELEMENTS], offset[ZSP_ELEMENTS], bias[ZSP_ELEMENTS];
    bool on[ZSP_ELEMENTS];
} system_data;

static bool waveform(zsp_element e)
{
    return isfinite(e.high) && isfinite(e.delay) && e.delay >= 0 &&
           isfinite(e.period) && isfinite(e.width) &&
           e.width >= 0 && e.width <= e.period;
}

static bool valid(zsp_element e)
{
    if (e.a > ZSP_NODES || e.b > ZSP_NODES || e.a == e.b || !isfinite(e.value))
        return false;
    switch (e.kind) {
    case 'I': return true;
    case 'V': return waveform(e);
    case 'D': return e.value >= 0;
    case 'R': case 'L': case 'C': return e.value > 0;
    default: return false;
    }
}

static zsp_status append(zsp_circuit *c, zsp_element e)
{
    if (!c || !valid(e) || (e.kind == 'V' && e.period && !e.width))
        return ZSP_ERR_INVALID;
    if (c->count >= ZSP_ELEMENTS || (e.kind == 'V' && c->sources >= ZSP_SOURCES))
        return ZSP_ERR_CAPACITY;
    c->elements[c->count++] = e;
    c->sources += e.kind == 'V';
    return ZSP_OK;
}

zsp_status zsp_add(zsp_circuit *c, char kind, unsigned a, unsigned b, double value)
{
    return append(c, (zsp_element){.kind=kind, .a=a, .b=b, .value=value});
}

zsp_status zsp_add_pulse(zsp_circuit *c, unsigned a, unsigned b, double low,
                         double high, double delay, double width, double period)
{
    if (!(period > 0 && width > 0)) return ZSP_ERR_INVALID;
    return append(c, (zsp_element){'V', a, b, low, high, delay, width, period});
}

static bool ready(const zsp_circuit *c)
{
    if (!c || !c->count || c->count > ZSP_ELEMENTS || !isfinite(c->time) ||
        (c->method != ZSP_BE && c->method != ZSP_TRAP)) return false;
    unsigned sources = 0;
    for (unsigned i = 0; i < c->count; ++i) {
        zsp_element e = c->elements[i];
        if (!valid(e) || !isfinite(c->current[i]) ||
            !isfinite(c->voltage[e.a]) || !isfinite(c->voltage[e.b])) return false;
        sources += e.kind == 'V';
    }
    return sources == c->sources && sources <= ZSP_SOURCES;
}

static double drive(zsp_element e, double time)
{
    if (e.period && time >= e.delay && fmod(time - e.delay, e.period) < e.width)
        return e.high;
    return e.value;
}

// Current-form companion i = g*v + offset. Ground row and column are
// scratch only. The solve starts at index 1, with x[0] fixed at zero.
static void stamp(system_data *s, unsigned i, zsp_element e, double g, double offset)
{
    unsigned a = e.a, b = e.b;
    s->g[i] = g;
    s->offset[i] = offset;
    s->m[a][a] += g;
    s->m[b][b] += g;
    s->m[a][b] -= g;
    s->m[b][a] -= g;
    s->m[a][size] -= offset;
    s->m[b][size] += offset;
}

// Voltage-form branch v - r*i = rhs. This also models a DC short.
static void branch(system_data *s, unsigned i, zsp_element e, double r, double rhs)
{
    unsigned k = s->branch[i] = ++s->n;
    s->m[e.a][k] = s->m[k][e.a] = 1;
    s->m[e.b][k] = s->m[k][e.b] = -1;
    s->m[k][k] = -r;
    s->m[k][size] = rhs;
}

static void junction(system_data *s, unsigned i, zsp_element e)
{
    if (s->on[i]) {
        branch(s, i, e, 0, 0);
        return;
    }
    double u = s->bias[i] / vt;
    double g = e.value * exp(u) / vt;
    stamp(s, i, e, g, e.value * expm1(u) - g*s->bias[i]);
}

static double companion(zsp_element e, double rate)
{
    return (e.kind == 'L' || e.kind == 'C') ? e.value * rate : 0;
}

static void clear_matrix(system_data *s)
{
    s->n = ZSP_NODES;
    for (unsigned j = 0; j < size; ++j)
        for (unsigned k = 0; k <= size; ++k) s->m[j][k] = 0;
}

static double step_rate(double dt, bool trap)
{
    return dt ? (trap ? 2 : 1) / dt : 0;
}

static void build(system_data *s, const zsp_circuit *c, double dt)
{
    bool used[ZSP_NODES + 1] = {};
    bool trap = dt && c->method == ZSP_TRAP;
    double rate = step_rate(dt, trap);
    clear_matrix(s);
    double time = dt ? c->time + dt : 0;
    for (unsigned i = 0; i < c->count; ++i) {
        zsp_element e = c->elements[i];
        used[e.a] = used[e.b] = true;
        double v = c->voltage[e.a] - c->voltage[e.b];
        double h = companion(e, rate);
        s->branch[i] = 0;
        switch (e.kind) {
        case 'V': branch(s, i, e, 0, drive(e, time)); break;
        case 'L': branch(s, i, e, h, -h*c->current[i] - (trap ? v : 0)); break;
        case 'C': stamp(s, i, e, h, -h*v - (trap ? c->current[i] : 0)); break;
        case 'R': stamp(s, i, e, 1/e.value, 0); break;
        case 'I': stamp(s, i, e, 0, e.value); break;
        case 'D': junction(s, i, e); break;
        }
    }
    for (unsigned j = 1; j <= ZSP_NODES; ++j)
        if (!used[j]) s->m[j][j] = 1;
}

// Reject floating components even if roundoff leaves a tiny nonzero pivot.
static bool grounded(const system_data *s, const zsp_circuit *c, bool seen[])
{
    for (unsigned pass = 0; pass < ZSP_NODES; ++pass) {
        bool changed = false;
        for (unsigned i = 0; i < c->count; ++i) {
            zsp_element e = c->elements[i];
            if ((s->branch[i] || s->g[i]) && seen[e.a] != seen[e.b]) {
                seen[e.a] = seen[e.b] = true;
                changed = true;
            }
        }
        if (!changed) break;
    }
    for (unsigned i = 0; i < c->count; ++i)
        if (!seen[c->elements[i].a] || !seen[c->elements[i].b]) return false;
    return true;
}

static zsp_status eliminate(system_data *s)
{
    double (*m)[size + 1] = s->m;
    for (unsigned k = 1; k <= s->n; ++k) {
        unsigned p = k;
        for (unsigned j = k + 1; j <= s->n; ++j)
            if (fabs(m[j][k]) > fabs(m[p][k])) p = j;
        if (!isfinite(m[p][k])) return ZSP_ERR_NUMERIC;
        if (!m[p][k]) return ZSP_ERR_SINGULAR;
        for (unsigned j = k; j <= size; ++j) {
            double t = m[p][j];
            m[p][j] = m[k][j];
            m[k][j] = t;
        }
        for (unsigned j = k + 1; j <= s->n; ++j) {
            double f = m[j][k] / m[k][k];
            if (!f) continue;
            for (unsigned l = k + 1; l <= size; ++l) m[j][l] -= f*m[k][l];
        }
    }
    for (unsigned k = s->n; k; --k) {
        double y = m[k][size];
        for (unsigned j = k + 1; j <= s->n; ++j) y -= m[k][j]*s->x[j];
        s->x[k] = y / m[k][k];
        if (!isfinite(s->x[k])) return ZSP_ERR_NUMERIC;
    }
    return ZSP_OK;
}

// Change one constraint at a time. Prefer releasing reverse current,
// then close the most forward-biased junction, even for nearly tied inputs.
static bool switch_ideal(system_data *s, const zsp_circuit *c)
{
    unsigned pick = c->count;
    double largest = 1e-12;
    for (unsigned i = 0; i < c->count; ++i) {
        zsp_element e = c->elements[i];
        if (e.kind != 'D' || e.value) continue;
        double v = s->x[e.a] - s->x[e.b];
        if (s->on[i]) {
            if (s->x[s->branch[i]] < -1e-12) {
                s->on[i] = false;
                return true;
            }
        } else if (v > largest) {
            largest = v;
            pick = i;
        }
    }
    if (pick == c->count) return false;
    s->on[pick] = true;
    return true;
}

// Limit the junction linearization point, never the accepted current.
// Large reverse steps need no damping once the exponential is negligible.
static bool update(system_data *s, const zsp_circuit *c)
{
    bool changed = false;
    for (unsigned i = 0; i < c->count; ++i) {
        zsp_element e = c->elements[i];
        if (e.kind != 'D' || !e.value) continue;
        double v = s->x[e.a] - s->x[e.b];
        double old = s->bias[i];
        double next = fmax(-40*vt, fmin(v, fmax(old, 0) + 4*vt));
        if (fabs(next - old) > 1e-11) changed = true;
        s->bias[i] = next;
    }
    return changed || switch_ideal(s, c);
}

static zsp_status accept(zsp_circuit *c, const system_data *s, double dt)
{
    double currents[ZSP_ELEMENTS], balance[ZSP_NODES + 1] = {};
    double worst = 0;
    for (unsigned i = 0; i < c->count; ++i) {
        zsp_element e = c->elements[i];
        double v = s->x[e.a] - s->x[e.b];
        double a = s->branch[i] ? s->x[s->branch[i]] : s->g[i]*v + s->offset[i];
        if (e.kind == 'D' && e.value) {
            double model = e.value * expm1(v / vt);
            // A small absolute imbalance can mask an impossible reverse drive.
            if (fabs(model - a) > 1e-9 * fmax(e.value, fabs(model)))
                return ZSP_ERR_CONVERGENCE;
            a = model;
        }
        if (!isfinite(v) || !isfinite(a)) return ZSP_ERR_NUMERIC;
        currents[i] = a;
        balance[e.a] += a;
        balance[e.b] -= a;
    }
    for (unsigned j = 0; j <= ZSP_NODES; ++j) {
        if (!isfinite(balance[j])) return ZSP_ERR_NUMERIC;
        worst = fmax(worst, fabs(balance[j]));
    }
    if (worst >= 1e-6) return ZSP_ERR_CONVERGENCE;
    c->kcl_max = worst;
    c->time = dt ? c->time + dt : 0;
    for (unsigned j = 0; j <= ZSP_NODES; ++j) c->voltage[j] = s->x[j];
    unsigned n = 0;
    for (unsigned i = 0; i < c->count; ++i) {
        c->current[i] = currents[i];
        if (c->elements[i].kind == 'V') c->source_current[n++] = currents[i];
    }
    return ZSP_OK;
}

// A current-driven ideal diode may be the only path to ground.
static bool connect_ideal(system_data *s, const zsp_circuit *c, const bool seen[])
{
    for (unsigned i = 0; i < c->count; ++i) {
        zsp_element e = c->elements[i];
        if (e.kind == 'D' && !e.value && !s->on[i] && seen[e.a] != seen[e.b]) {
            s->on[i] = true;
            return true;
        }
    }
    return false;
}

static zsp_status solve(zsp_circuit *c, double dt)
{
    if (!ready(c)) return ZSP_ERR_INVALID;
    if (dt && (!isfinite(c->time + dt) || c->time + dt <= c->time))
        return ZSP_ERR_NUMERIC;
    system_data s = {};
    for (unsigned pass = 0; pass < 128; ++pass) {
        build(&s, c, dt);
        bool seen[ZSP_NODES + 1] = {true};
        if (!grounded(&s, c, seen)) {
            if (connect_ideal(&s, c, seen)) continue;
            return ZSP_ERR_SINGULAR;
        }
        zsp_status status = eliminate(&s);
        if (status != ZSP_OK) return status;
        if (!update(&s, c)) return accept(c, &s, dt);
    }
    return ZSP_ERR_CONVERGENCE;
}

zsp_status zsp_solve_dc(zsp_circuit *c)
{
    return solve(c, 0);
}

zsp_status zsp_step_transient(zsp_circuit *c, double dt)
{
    if (!isfinite(dt) || dt <= 0) return ZSP_ERR_INVALID;
    return solve(c, dt);
}
