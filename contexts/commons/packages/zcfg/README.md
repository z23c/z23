# zcfg

A C23 runtime configuration registry with caller-owned entry storage and no
external dependencies. Licensed under Apache-2.0.

Initialize a store with an array of struct zcg_entry and register each key
once. Keep that array alive and reserve it for the store. Keys contain 1–31
ASCII lowercase letters, digits, dots, underscores or hyphens. String values
hold up to 63 bytes, excluding ASCII controls and DEL. Numeric bounds are
inclusive and all doubles are finite.

Registration starts at revision zero. Changes set the sticky dirty flag and
increment the entry and store counters modulo 2^32. Reset uses the same
change rules. Positive and negative zero have distinct text representations.

## Text format

Serialization writes one key=value pair per LF-terminated line in ascending
byte order. The output capacity includes the final NUL, excluded from the
reported length. Provide separate input, output and registry storage.
Getter and serialization errors zero the supplied outputs.

Pass the exact byte length to zcg_apply_text. A final LF is optional.
Empty lines and lines beginning with # are ignored. Embedded NULs are
rejected. Strings preserve all bytes after the first equals sign, including
spaces, # and additional equals signs. Booleans use true and false.
Numbers use decimal digits with an optional leading minus. Doubles also
accept a fraction with digits after the point and a signed or unsigned
decimal exponent introduced by e or E. Numeric tokens span up to 127 bytes.
Double output uses DBL_DECIMAL_DIG significant digits with %g and a dot.

The parser checks all lines before applying assignments in order, including
repeated keys. Keep the input, locale and floating-point environment stable
during a call. Use round-to-nearest for round trips. The two passes use
constant scratch space. Lookup is linear and sorted serialization takes
quadratic time without rearranging the entries.

## Build

Run from the package directory.

```sh
cc -std=c23 -Iinclude src/zcfg.c tests/test_zcfg.c -lm -o test_zcfg
./test_zcfg
cc -std=c23 -Iinclude src/zcfg.c app/main.c -lm -o zcfg_demo
./zcfg_demo
```
