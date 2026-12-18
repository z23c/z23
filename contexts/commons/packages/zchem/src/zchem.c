/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zchem/zchem.h"
#include <math.h>
#include <string.h>

static const zchem_element elements[] = {
    {"H",1,1.008}, {"He",2,4.0026}, {"Li",3,6.94}, {"Be",4,9.0122},
    {"B",5,10.81}, {"C",6,12.011}, {"N",7,14.007}, {"O",8,15.999},
    {"F",9,18.998}, {"Ne",10,20.180}, {"Na",11,22.990}, {"Mg",12,24.305},
    {"Al",13,26.982}, {"Si",14,28.085}, {"P",15,30.974}, {"S",16,32.065},
    {"Cl",17,35.45}, {"Ar",18,39.95}, {"K",19,39.098}, {"Ca",20,40.078},
    {"Sc",21,44.956}, {"Ti",22,47.867}, {"V",23,50.942}, {"Cr",24,51.996},
    {"Mn",25,54.938}, {"Fe",26,55.845}, {"Co",27,58.933}, {"Ni",28,58.693},
    {"Cu",29,63.546}, {"Zn",30,65.38}, {"Ga",31,69.723}, {"Ge",32,72.630},
    {"As",33,74.922}, {"Se",34,78.971}, {"Br",35,79.904}, {"Kr",36,83.798},
    {"Ag",47,107.87}, {"Sn",50,118.71}, {"I",53,126.90}, {"Ba",56,137.33},
    {"W",74,183.84}, {"Pt",78,195.08}, {"Au",79,196.97}, {"Hg",80,200.59},
    {"Pb",82,207.2}, {"U",92,238.03}
};

bool zchem_element_lookup(const char *symbol, zchem_element *out)
{
    if (!out) return false;
    *out = (zchem_element){0};
    if (!symbol) return false;
    for (size_t i = 0; i < sizeof elements / sizeof *elements; ++i) {
        if (strcmp(symbol, elements[i].symbol) == 0) {
            *out = elements[i];
            return true;
        }
    }
    return false;
}

static bool add_group(zchem_formula *sum, const zchem_formula *part, const char **p)
{
    uint32_t n = 0;
    if (**p == '0') return false;
    while (**p >= '0' && **p <= '9') {
        unsigned digit = (unsigned)(*(*p)++ - '0');
        if (n > (UINT32_MAX - digit) / 10) return false;
        n = n * 10 + digit;
    }
    if (!n) n = 1;
    for (unsigned i = 1; i <= ZCHEM_MAX_Z; ++i) {
        if (part->atoms[i] > (UINT32_MAX - sum->atoms[i]) / n) return false;
        sum->atoms[i] += n * part->atoms[i];
    }
    return true;
}

static bool parse_group(const char **p, unsigned depth, zchem_formula *sum)
{
    const char *start = *p;
    while (**p && **p != ')') {
        zchem_formula part = {0};
        if (**p == '(') {
            ++*p;
            if (depth == ZCHEM_MAX_DEPTH || !parse_group(p, depth + 1, &part))
                return false;
            if (**p != ')') return false;
            ++*p;
        } else {
            char symbol[3] = {*(*p)++, 0, 0};
            if (**p >= 'a' && **p <= 'z') symbol[1] = *(*p)++;
            zchem_element e;
            if (!zchem_element_lookup(symbol, &e)) return false;
            part.atoms[e.number] = 1;
        }
        if (!add_group(sum, &part, p)) return false;
    }
    return start != *p;
}

bool zchem_molar_mass(const char *formula, zchem_formula *out)
{
    if (!out) return false;
    *out = (zchem_formula){0};
    zchem_formula sum = {0};
    if (!formula || !parse_group(&formula, 0, &sum) || *formula) return false;
    for (size_t i = 0; i < sizeof elements / sizeof *elements; ++i)
        sum.grams_per_mol += sum.atoms[elements[i].number] * elements[i].weight;
    *out = sum;
    return true;
}

/* Bound inputs before arithmetic, including divisions by tiny quantities. */
static bool positive(double x)
{
    return isfinite(x) && x >= 1e-30 && x <= 1e30;
}

static bool amount(double x)
{
    return x == 0 || positive(x);
}

static bool weigh(zchem_term term, int64_t balance[], double *weight)
{
    zchem_formula f;
    if (term.coefficient <= 0 || term.coefficient > 1000000 ||
        !amount(term.moles) || (term.product && term.moles != 0) ||
        !zchem_molar_mass(term.formula, &f)) return false;
    int64_t scale = term.product ? term.coefficient : -term.coefficient;
    for (unsigned i = 1; i <= ZCHEM_MAX_Z; ++i)
        balance[i] += scale * f.atoms[i];
    *weight = f.grams_per_mol;
    return true;
}

static bool finish_reaction(const zchem_term *terms, size_t count, const double weights[],
                            zchem_solution *s)
{
    for (size_t i = 0; i < count; ++i) {
        double delta = s->extent * terms[i].coefficient;
        double left = terms[i].moles - delta;
        if (terms[i].moles / terms[i].coefficient == s->extent) left = 0;
        s->moles[i] = terms[i].product ? delta : left;
        if (s->moles[i] < 0) return false;
        s->grams[i] = s->moles[i] * weights[i];
        s->mass_out += s->grams[i];
    }
    return fabs(s->mass_in - s->mass_out) < 1e-12;
}

bool zchem_stoich_solve(const zchem_term *terms, size_t count, zchem_solution *out)
{
    if (!out) return false;
    *out = (zchem_solution){0};
    if (!terms || !count || count > ZCHEM_MAX_TERMS) return false;
    int64_t balance[ZCHEM_MAX_Z + 1] = {0};
    double weights[ZCHEM_MAX_TERMS];
    zchem_solution s = {.limiting = count};
    for (size_t i = 0; i < count; ++i) {
        if (!weigh(terms[i], balance, &weights[i])) return false;
        if (terms[i].product) continue;
        s.mass_in += weights[i] * terms[i].moles;
        double extent = terms[i].moles / terms[i].coefficient;
        if (s.limiting == count || extent < s.extent) {
            s.extent = extent;
            s.limiting = i;
        }
    }
    for (unsigned i = 1; i <= ZCHEM_MAX_Z; ++i)
        if (balance[i]) return false;
    if (!finish_reaction(terms, count, weights, &s)) return false;
    *out = s;
    return true;
}

static const double gas_r = 0.0831446261815324; /* L bar / (mol K) */

bool zchem_ideal_gas(double mol, double liters, double kelvin, zchem_gas *out)
{
    if (!out) return false;
    *out = (zchem_gas){0};
    if (!positive(mol) || !positive(liters) || !positive(kelvin)) return false;
    out->pressure_bar = gas_r * kelvin / (liters / mol);
    out->z = 1;
    return true;
}

bool zchem_vdw_pressure(const char *gas, double mol, double liters, double kelvin,
                        zchem_gas *out)
{
    static const struct { const char *name; double a, b; } gases[] = {
        {"H2O",5.536,0.03049}, {"CO2",3.600,0.04267},
        {"N2",1.370,0.03870}, {"CH4",2.283,0.04278}
    };
    if (!out) return false;
    *out = (zchem_gas){0};
    if (!gas || !positive(mol) || !positive(liters) || !positive(kelvin)) return false;
    double v = liters / mol;
    for (size_t i = 0; i < sizeof gases / sizeof *gases; ++i) {
        if (strcmp(gas, gases[i].name)) continue;
        double a = gases[i].a, b = gases[i].b;
        if (v <= b) return false;
        double p = gas_r * kelvin / (v - b) - a / (v * v);
        if (p <= 0) return false;
        *out = (zchem_gas){
            .pressure_bar = p, .z = p * v / (gas_r * kelvin),
            .critical_k = 8 * a / (27 * gas_r * b),
            .critical_bar = a / (27 * b * b), .critical_l_per_mol = 3 * b
        };
        return true;
    }
    return false;
}

bool zchem_arrhenius_k(double prefactor, double joules_per_mol, double kelvin, double *out)
{
    if (!out) return false;
    *out = 0;
    if (!amount(prefactor) || !amount(joules_per_mol) || !positive(kelvin)) return false;
    *out = prefactor * exp(-joules_per_mol / (8.31446261815324 * kelvin));
    return true;
}

/* Exponential of the A,B subsystem. The decay rates solve
   x^2 - (f+r+k)x + fk = 0. Use the product to recover the small root
   and the divided difference limit when both rates coincide. */
static zchem_batch evolve(zchem_batch x, double f, double r, double k, double t)
{
    double sum = f + r + k;
    double d = (k - f) + r;
    double gap = hypot(d, 2 * sqrt(f * r));
    double large = (gap + fabs(d)) / 2;
    double small = large == 0 ? 0 : f * r / large;
    double fast = (sum + gap) / 2;
    double slow = f * k / fast;
    double decay = exp(-slow * t);
    double integral = gap == 0 ? t : -expm1(-gap * t) / gap;
    double transient = exp(-gap * t);
    double a = decay * (x.a * (transient + (d >= 0 ? large : small) * integral) + x.b * r * integral);
    double b = decay * (x.b * (transient + (d >= 0 ? small : large) * integral) + x.a * f * integral);
    double ab = x.a + x.b;
    a = fmin(ab, fmax(0, a));
    b = k == 0 ? ab - a : fmin(ab - a, fmax(0, b));
    return (zchem_batch){a, b, x.c + ((ab - a) - b)};
}

bool zchem_reactor_step(zchem_batch initial, double forward, double reverse,
                        double onward, double seconds, zchem_batch *out)
{
    if (!out) return false;
    *out = (zchem_batch){0};
    if (!amount(initial.a) || !amount(initial.b) || !amount(initial.c)) return false;
    if (!amount(forward) || !amount(reverse) || !amount(onward) || !amount(seconds))
        return false;
    zchem_batch y = initial;
    if (seconds && forward + reverse + onward > 0)
        y = evolve(initial, forward, reverse, onward, seconds);
    double total = initial.a + initial.b + initial.c;
    if (fabs(total - (y.a + y.b + y.c)) >= 1e-12) return false;
    *out = y;
    return true;
}

static bool dissociation_ph(zchem_mode mode, double pk, double acid, double base, double *out)
{
    if (mode != ZCHEM_ACID && mode != ZCHEM_BASE) return false;
    double concentration = mode == ZCHEM_ACID ? acid : base;
    double other = mode == ZCHEM_ACID ? base : acid;
    if (!positive(concentration) || other != 0) return false;
    double k = pow(10, -pk);
    double ion = 2 * concentration / (1 + sqrt(1 + 4 * concentration / k));
    if (ion < 1e-7) return false; /* Water autoionization would dominate. */
    *out = mode == ZCHEM_ACID ? -log10(ion) : 14 + log10(ion);
    return true;
}

bool zchem_buffer_ph(zchem_mode mode, double pk, double acid, double base, double *out)
{
    if (!out) return false;
    *out = 0;
    if (!isfinite(pk) || pk < 0 || pk > 30) return false;
    if (mode != ZCHEM_BUFFER) return dissociation_ph(mode, pk, acid, base, out);
    if (!positive(acid) || !positive(base)) return false;
    *out = pk + log10(base / acid);
    return true;
}
