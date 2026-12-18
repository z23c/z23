/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zchem/zchem.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>

static void near(double x, double y)
{
    assert(fabs(x - y) < 1e-12);
}

static void formulas(void)
{
    zchem_element e;
    assert(zchem_element_lookup("U", &e));
    assert(e.number == 92);
    assert(!zchem_element_lookup("Xy", &e));
    assert(!e.number && !e.weight && !e.symbol[0]);
    zchem_formula m;
    assert(zchem_molar_mass("H2O", &m));
    near(m.grams_per_mol, 18.015);
    assert(zchem_molar_mass("Ca(OH)2", &m));
    assert(fabs(m.grams_per_mol - 74.093) < 0.02);
    assert(m.atoms[20] == 1 && m.atoms[8] == 2 && m.atoms[1] == 2);
    assert(zchem_molar_mass("Fe2(SO4)3", &m));
    assert(fabs(m.grams_per_mol - 399.88) < 0.02);
    assert(m.atoms[26] == 2 && m.atoms[16] == 3 && m.atoms[8] == 12);
    assert(zchem_molar_mass("C6H12O6", &m));
    near(m.grams_per_mol, 180.156);
    assert(zchem_molar_mass("K4(ON(SO3)2)2", &m));
    assert(m.atoms[8] == 14 && m.atoms[16] == 4);
}

static void malformed(void)
{
    const char *bad[] = {NULL, "", "()", "(H2O", "H)", "Xy2", "2H", "H0", "H01",
                         "H4294967296", "(H65536)65536", "H4294967295H"};
    zchem_formula m;
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        assert(zchem_molar_mass("H4294967295", &m));
        assert(!zchem_molar_mass(bad[i], &m));
        assert(!m.grams_per_mol && !m.atoms[1]);
    }
}

static void haber(void)
{
    zchem_term terms[] = {{"N2",1,2,false}, {"H2",3,3,false}, {"NH3",2,0,true}};
    zchem_solution s;
    assert(zchem_stoich_solve(terms, 3, &s));
    assert(s.limiting == 1);
    near(s.extent, 1);
    near(s.moles[0], 1);
    near(s.moles[1], 0);
    near(s.moles[2], 2);
    near(s.grams[2], 34.062);
    near(s.mass_in, s.mass_out);
    near(s.mass_out, 62.076);
    terms[0].moles = 0.5;
    assert(zchem_stoich_solve(terms, 3, &s));
    assert(s.limiting == 0);
    near(s.moles[1], 1.5);
    terms[2].coefficient = 1;
    assert(!zchem_stoich_solve(terms, 3, &s));
    assert(!s.mass_in && !s.extent && !s.grams[2]);
    terms[2].coefficient = -2;
    assert(!zchem_stoich_solve(terms, 3, &s));
    terms[2].coefficient = 2;
    terms[0].moles = NAN;
    assert(!zchem_stoich_solve(terms, 3, &s));
}

static void gases(void)
{
    zchem_gas g, ideal;
    const char *names[] = {"H2O","CO2","N2","CH4"};
    for (size_t i = 0; i < 4; ++i) {
        assert(zchem_ideal_gas(1, 1e8, 350, &ideal));
        assert(zchem_vdw_pressure(names[i], 1, 1e8, 350, &g));
        assert(fabs(g.pressure_bar / ideal.pressure_bar - 1) < 2e-9);
        assert(zchem_vdw_pressure(names[i], 1, g.critical_l_per_mol, g.critical_k, &g));
        near(g.z, 0.375);
        near(g.pressure_bar, g.critical_bar);
    }
    assert(zchem_ideal_gas(1, 0.5, 350, &ideal));
    assert(zchem_vdw_pressure("CO2", 1, 0.5, 350, &g));
    assert(g.pressure_bar < ideal.pressure_bar && g.z < 0.9);
    assert(zchem_vdw_pressure("CO2", 1, 0.05, 350, &g));
    assert(g.z > 1);
    assert(!zchem_vdw_pressure("CO2", 2, 0.08534, 350, &g));
    assert(!g.z && !g.pressure_bar && !g.critical_k);
    assert(!zchem_vdw_pressure("CO2", 1, 0.01, 350, &g));
    assert(!zchem_ideal_gas(1, 0, 350, &g));
    assert(!zchem_ideal_gas(1, 1, -1, &g));
    assert(!zchem_ideal_gas(NAN, 1, 350, &g));
}

static void kinetics(void)
{
    double rate;
    assert(zchem_arrhenius_k(2, 8.31446261815324 * 300, 300, &rate));
    near(rate, 2 / exp(1));
    assert(!zchem_arrhenius_k(1, 2, 0, &rate));
    near(rate, 0);
    assert(!zchem_arrhenius_k(-1, 2, 300, &rate));
    zchem_batch x = {1,0,0}, y;
    assert(zchem_reactor_step(x, 2, 1, 0, 20, &y));
    near(y.a + y.b, 1);
    near(y.b / y.a, 2);
    near(y.c, 0);
    assert(zchem_reactor_step(x, 1, 0, 1, 2, &y));
    near(y.a, exp(-2));
    near(y.b, 2 * exp(-2));
    near(y.c, 1 - 3 * exp(-2));
    assert(zchem_reactor_step(x, 2, 1, 2, 1, &y));
    near(y.b, 2 * (exp(-1) - exp(-4)) / 3);
    near(y.a + y.b + y.c, 1);
    assert(!zchem_reactor_step(x, 2, -1, 1, 1, &y));
    assert(!y.a && !y.b && !y.c);
    x.c = -1;
    assert(!zchem_reactor_step(x, 1, 1, 1, 1, &y));
}

static void acidity(void)
{
    double ph;
    assert(zchem_buffer_ph(ZCHEM_BUFFER, 4.756, 0.1, 0.1, &ph));
    near(ph, 4.756);
    assert(zchem_buffer_ph(ZCHEM_BUFFER, 4.756, 0.01, 0.1, &ph));
    near(ph, 5.756);
    assert(zchem_buffer_ph(ZCHEM_ACID, 2, 0.02, 0, &ph));
    near(ph, 2);
    assert(zchem_buffer_ph(ZCHEM_BASE, 2, 0, 0.02, &ph));
    near(ph, 12);
    assert(!zchem_buffer_ph(ZCHEM_BUFFER, 4, -1, 1, &ph));
    near(ph, 0);
    assert(!zchem_buffer_ph(ZCHEM_BASE, NAN, 0, 1, &ph));
    assert(!zchem_buffer_ph(ZCHEM_ACID, 7, 1e-12, 0, &ph));
    assert(!zchem_buffer_ph(ZCHEM_BASE, 7, 0, 1e-12, &ph));
}

static void nulls(void)
{
    assert(!zchem_element_lookup("H", NULL));
    assert(!zchem_molar_mass("H", NULL));
    assert(!zchem_stoich_solve(NULL, 1, NULL));
    assert(!zchem_ideal_gas(1, 1, 300, NULL));
    assert(!zchem_vdw_pressure(NULL, 1, 1, 300, NULL));
    assert(!zchem_arrhenius_k(1, 1, 300, NULL));
    assert(!zchem_reactor_step((zchem_batch){0}, 1, 1, 1, 1, NULL));
    assert(!zchem_buffer_ph(ZCHEM_ACID, 1, 1, 0, NULL));
}

int main(void)
{
    formulas();
    malformed();
    haber();
    gases();
    kinetics();
    acidity();
    nulls();
    puts("zchem tests passed");
    return 0;
}
