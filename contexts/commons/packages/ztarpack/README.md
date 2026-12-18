# ztarpack

Caller-owned POSIX ustar archive codec for reproducible asset bundles.
The caller owns every buffer. The codec keeps no heap of its own.

`ztarpack_pack` writes 512-byte ustar headers (`ustar` magic and version
`00`), octal mode, uid, gid, size, and mtime, block-padded payloads, and
a 1024-byte zero trailer. The header checksum is the unsigned sum of the
512 header bytes, counting the eight checksum bytes as spaces. It is
stored as six octal digits, a NUL, and a space.

`ZTARPACK_CANON` stores zero uid, gid, and mtime. Members are stored in
byte-wise path order, so archive bytes do not depend on input order.

`ztarpack_index` builds a zero-copy table. `ztarpack_extract` returns a
pointer into the archive. Paths that are absolute, contain a drive-letter
colon, a control byte, an empty segment, or a `..` segment are rejected.
Truncated input, a bad header checksum, an octal field that does not fit,
a repeated path, a NULL argument, and overlapping input and output are
rejected.

## Build

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/ztarpack.c tests/test_ztarpack.c -o test_ztarpack
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude \
  src/ztarpack.c app/main.c -o ztarpack
```

Apache-2.0.
