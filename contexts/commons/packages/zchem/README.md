# zchem

A standalone C23 chemistry library with fixed storage. Include `zchem/zchem.h`
and link `src/zchem.c` with the standard math library. From the package directory,
build the demonstration or the tests with

```sh
cc -std=c23 -Iinclude src/zchem.c app/main.c -lm -o demo
cc -std=c23 -Iinclude src/zchem.c tests/test_zchem.c -lm -o test
```

The demo hashes its formatted report bytes (including newlines) with FNV-1a-64.
Each API returns true on success. Supply a separate writable output object.
On failure every output field is zero. Null pointers fail. Strings must be
NUL-terminated and arrays must hold the specified number of entries.
Nonzero physical inputs other than pK must be finite and in [1e-30, 1e30].

## Formulas and reactions

Symbols are case-sensitive. Use positive decimal subscripts without leading
zeros and up to 32 nested parenthesis pairs, as in `K4(ON(SO3)2)2`. Each
element count must fit uint32_t. Charges, hydrate dots and spaces are unsupported.
The table covers H through Kr plus Ag, Sn, I, Ba, W, Pt, Au, Hg, Pb and U.
Masses in g/mol use [CIAAW abridged weights](https://ciaaw.org/abridged-atomic-weights.htm)
with sulfur fixed at [32.065 from the 2007 table](https://ciaaw.org/pubs/TSAW-2007.pdf)
to retain the extra digit in sulfate calculations.

Supply up to 16 terms with positive integer coefficients through 1,000,000.
Reactant moles may be zero. Products must start at zero. The solver checks
atom balance, takes the first minimum of moles divided by coefficient, and
returns extent in mol and final mol and g in input order. Successful solutions
have absolute mass discrepancy below 1e-12 g.

## Gas, kinetics and pH

Use mol, L and K, all strictly positive. Pressures are in bar. The ideal gas
has Z = 1 and zero critical fields. Real gases use the [tabulated van der Waals
parameters](https://en.wikipedia.org/wiki/Van_der_Waals_constants_(data_page))
for H2O, CO2, N2 and CH4. The model rejects molar volume at or below b and
nonpositive pressures. Critical values are predictions of this equation.

Arrhenius activation energy is in J/mol. Rate and prefactor share units.
The batch step solves A ⇌ B → C analytically for nonnegative first-order
rates in inverse seconds, concentrations in mol/L and elapsed seconds.
The three species represent equal-mass units. The absolute discrepancy in
total concentration must be below 1e-12 mol/L.

Use pK from 0 to 30. Buffer mode takes pKa and positive acid and conjugate
base concentrations in mol/L for Henderson–Hasselbalch. Acid and base modes
take pKa or pKb respectively and only the corresponding concentration
(set the other to zero). They solve the monoprotic dissociation quadratic
with pKw = 14, neglecting activity effects and water autoionization. Results
near neutrality are approximate. Calculated ion levels below 1e-7 M fail.
