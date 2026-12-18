# zcenter

A standalone ISO C23 library for decentralized Learning Center manifests. It
links domain-tagged knowledge records, SHA3-256 package roots, prerequisite
chains, 3D world exhibits, and reproducible numerical experiments. Storage is
owned by the caller and the package performs no heap allocation.

## Evidence is explicit

`ZCT_EV_UNVERIFIED`, `ZCT_EV_ANALYTICAL`, and `ZCT_EV_REPRODUCED` describe the
evidence attached to each record. A model-generated assertion is not verified
knowledge merely because it appears in a manifest. Such an assertion starts as
`UNVERIFIED`; analytical derivation and independent reproduction are separate
claims represented by the other labels. A `REPRODUCED` record has a nonzero
32-byte package root. The library checks manifest structure and experiment
tolerances, but does not certify that a claim is true.

## Validation and queries

`zct_validate` checks positive center, knowledge, and exhibit identifiers;
unique knowledge and exhibit identifiers within a center; domain and evidence
enumerators; printable NUL-terminated ASCII text; finite coordinates and
experiment values; nonnegative finite tolerances; prerequisite references;
acyclic prerequisite chains; exhibit knowledge references; and reproduced
package roots. Arrays with zero elements may be null.

`zct_query_domain` validates the supplied centers, filters by item domain and
minimum evidence, and emits matching knowledge IDs in ascending order. Sorting
is independent of center and item order. Each matching item contributes one
ID, so equal IDs from distinct centers remain distinct entries.

`zct_resolve_prereqs` walks the single-parent prerequisite chain iteratively
and emits the root first and requested target last. It performs no recursion or
dynamic storage sizing.

All APIs clear their output count, result, ID storage, or available JSON
storage when refusing an operation. A null output count or result pointer is
also refused. An output array may be null when its capacity is zero.

## Experiments

`zct_run_exhibit` passes the exhibit's two parameters and caller context to the
callback. It rejects callback refusal and nonfinite observations or errors. A
completed run returns true and reports the observation, absolute error, and
whether `abs_err <= abs_tol`. A tolerance miss is therefore a completed run
with `within_tol == false`, not an API refusal.

The demo uses `0.5 * rho * v^2 * S * Cl` for lift, with wing area and lift
coefficient in its caller context. Its electronics exhibit computes the
capacitor share of a series RC voltage divider as `V * (1 - exp(-t/tau))`.

## Canonical JSON

`zct_export_manifest_json` emits one compact JSON object without trailing
whitespace. Members follow struct order: center identity, domain, name, three
anchor coordinates, `items`, then `exhibits`. Knowledge members are `id`,
`domain`, `evidence`, `prereq_id`, `title`, `summary`, and `pkg_root`. Exhibit
members are `id`, `knowledge_id`, three world coordinates, `param_a`,
`param_b`, `expected_val`, and `abs_tol`. Input array order is retained.

Domains and evidence levels use lowercase names. Package roots are 64 lowercase
hex characters. Quotes and backslashes in printable strings are JSON-escaped.
Finite doubles use `%.17g`; negative zero is normalized to `0`. The output is
NUL-terminated and `out_len` excludes that terminator. A buffer needs
`out_len + 1` bytes; shorter storage is cleared and refused.

## Build and run

From this directory:

```sh
clang -std=c23 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/zcenter.c tests/test_zcenter.c \
  -lm -o /tmp/zcenter-test-clang
/tmp/zcenter-test-clang
clang -std=c23 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/zcenter.c app/main.c \
  -lm -o /tmp/zcenter-demo-clang
/tmp/zcenter-demo-clang

gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -Iinclude src/zcenter.c tests/test_zcenter.c -lm -o /tmp/zcenter-test-gcc
/tmp/zcenter-test-gcc
gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -Iinclude src/zcenter.c app/main.c -lm -o /tmp/zcenter-demo-gcc
/tmp/zcenter-demo-gcc
```

The demo resolves both study chains, reproduces both exhibits, and exports both
manifests. Its digest is FNV-1a-64 over the aerospace JSON bytes followed by
the electronics JSON bytes, with no separator. The Clang and GCC reference is
`1caa654fd0616d1d`.
