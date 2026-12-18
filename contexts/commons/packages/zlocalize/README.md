# zlocalize

Game and UI localization in C23 with caller-owned storage and no allocation:
strict RFC 3629 UTF-8, a multi-locale string catalog with fallback, CLDR
plural categories for integers, and a `{name}` formatter.

API and contracts: `include/zlocalize/zlocalize.h`. Demo: `app/main.c`.

## Fallback

`es-MX` with default `en-US` searches `es-MX`, `es`, `en-US`, `en`, then
returns `ZLOC_E_MISSING_KEY`. Within one locale the wanted plural form is
tried before `ZLOC_OTHER`, and both before the parent locale.

## Plural rules

Integer operands only; no decimals or compact notation.

| Languages | Rule |
| --- | --- |
| en de nl sv nb da | one (1), other |
| es it ca | one (1), many (nonzero multiples of 1,000,000), other |
| fr | one (0, 1), many (nonzero multiples of 1,000,000), other |
| ru uk be | one (1, 21, 31; not 11), few (2-4, 22-24; not 12-14), many |
| pl | one (only 1), few (2-4, 22-24; not 12-14), many (including 21) |
| ar | zero, one, two, few (n%100 3-10), many (n%100 11-99), other |
| ja zh ko | other |

Any other language returns `ZLOC_E_LOCALE`.

## Limits

- Grapheme and column counts are approximations, not UAX 29 or UAX 11. Do not
  use them to split text in scripts with complex clusters.
- Catalog lookup is a linear scan; `zloc_digest` is quadratic in entries.
- `zloc_digest` is FNV-1a 64 for drift detection, not a cryptographic hash.
