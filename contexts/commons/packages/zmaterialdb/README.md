# zmaterialdb

A standalone ISO C23 catalog of physical engineering material properties in
strict SI units. The engineering catalog values here
describe mechanical, thermal, electrical and frictional behavior; a separate
runtime asset registry (below) covers rendering, contact and sound. Storage is
owned by the caller and the library performs no dynamic allocation.

## Catalog and units

The twelve immutable built-ins are `STEEL_A36`, `ALUMINUM_6061_T6`,
`TITANIUM_6AL4V`, `COPPER_C110`, `FR4_EPOXY`, `CONCRETE_30MPA`, `SPRUCE_DRY`,
`SILICON_MONO`, `RUBBER_TIRE`, `GLASS_SODA_LIME`, `WATER_20C` and `AIR_ISA_SL`.
Use `ZMDB_*` identifiers with `zmdb_lookup_by_id`, or exact case-sensitive names
with `zmdb_lookup_by_name`. Passing a null registry searches only built-ins.

Every scalar is a `double`. Density is kg/m³, elastic moduli and yield strength
are Pa, thermal conductivity is W/(m·K), specific heat is J/(kg·K), electrical
conductivity is S/m, thermal diffusivity returned by the helper is m²/s, and
specific strength is Pa/(kg/m³). Temperatures are K. Friction coefficients,
Poisson ratios and relative uncertainties are dimensionless; an uncertainty of
0.02 means 2%. Names have at most 31 bytes plus NUL and provenance has at most
47 bytes plus NUL.

Values are nominal reference values, primarily near 293 K, not design allowables
or specifications for a particular batch. The provenance field identifies the
reference family. Metal values follow ASM Handbook typical data; FR-4 follows
IPC-4101 laminate data; concrete follows Eurocode 2 C30 data; spruce follows the
Wood Handbook; water follows IAPWS-95; and sea-level air follows the 1976
International Standard Atmosphere. Composites, wood and other anisotropic
materials use effective scalar values. For brittle materials, zero yield means
that a ductile yield point is not applicable; for concrete it is the nominal
compressive strength. Fluids use zero for solid-only mechanical fields.

The temperature envelope states where this fixed-value record may be used. It
is not a melting-point or maximum-service-temperature claim. Properties do not
vary with temperature inside the envelope. Relative uncertainty describes the
catalog record and is not a guaranteed tolerance.

## Registry and queries

Declare a `zmdb_material` array and initialize a `zmdb_registry` with its address
and element count. `zmdb_register` validates and copies a custom material.
Custom identifiers must be at least `ZMDB_BUILTIN_COUNT`; identifiers and names
must be unique. Registration rejects non-finite values, nonpositive density,
invalid phase-specific mechanical values, Poisson ratios outside [0, 0.5) for
solids, inconsistent friction, invalid temperature ranges and missing text.
Registration failure leaves the registry unchanged.

`zmdb_query_filter` selects materials meeting the inclusive minimum yield and
maximum density whose validity envelope contains the full requested temperature
interval. It returns built-ins in identifier order followed by customs in
registration order. The caller supplies the result pointer array and its
capacity; the function clears that array and returns the number stored.

```c
const zmdb_material *matches[4];
const zmdb_query query = {
    .min_yield_pa = 250.0e6,
    .max_density_kg_m3 = 5000.0,
    .temp_min_k = 250.0,
    .temp_max_k = 450.0
};
size_t count = zmdb_query_filter(NULL, &query, matches, 4);
```

This aerospace example returns `ALUMINUM_6061_T6` and `TITANIUM_6AL4V`.

## Derived values and failure behavior

The helpers compute `E / (2 * (1 + nu))` for shear modulus,
`E / (3 * (1 - 2 * nu))` for bulk modulus, `k / (rho * cp)` for thermal
diffusivity, and `yield / density` for specific strength. Elastic helpers reject
liquids and gases. Specific strength also requires a positive solid yield
strength. A36 steel therefore has shear modulus about 76.923 GPa and bulk
modulus about 166.667 GPa.

`zmdb_validate_at_temp` returns whether the check itself was valid and writes
envelope membership to `out_ok`. Both endpoints are inclusive. An out-of-range
temperature gives a successful call with `out_ok == false`.

All pointer arguments are checked. Scalar helpers clear their output before
validation and return false with a zero output on any failure. Lookup misses
return null. Query failure and a query with no matches both return zero.
Initialization failure zeros the registry. Link with `-lm` for standard math.

## Runtime asset registry

`zmdb_db` couples PBR visual, contact-surface and acoustic data for game and
simulation assets. It is separate from the engineering catalog above and
uses caller-owned slot arrays with no heap allocation.

- Materials and textures use (index, generation) handles. Stale handles are
  refused; a slot with an exhausted generation is retired, not wrapped.
- `zmdb_material_swap` replaces a material under the same handle and bumps its
  revision. NaN or out-of-range input leaves the slot unchanged. Access must
  be serialized by the caller; the swap is all-or-nothing, not thread-safe.
- `zmdb_texture_swap` bumps the revision of the texture and of every material
  that binds it; `zmdb_texture_users` lists them. A bound texture cannot be
  destroyed.
- Twelve `ZMDB_SURFACE_*` presets are nominal tuning values.
  `zmdb_combine_contact` takes the geometric mean of each friction and the
  maximum restitution, and is commutative.
- `zmdb_digest` is an FNV-1a-64 determinism checksum. It is not a
  cryptographic hash. Texture content hashes are stored as given.

## Run locally

From this directory run (repeat with `gcc -O2`, and with `app/main.c` in place
of the test):

```sh
clang -std=c23 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/*.c \
  tests/test_zmaterialdb.c -lm -o /tmp/zmaterialdb-test
/tmp/zmaterialdb-test
```

The app hashes every built-in field, including fixed-size name and provenance
arrays, with FNV-1a-64. Integer fields and IEEE-754 binary64 bits are fed in
least-significant-byte-first order, so the digest does not depend on host byte
order. No struct padding is hashed. The verified Clang/GCC reference digest is
`53f6588585c026b2`.
