# zasset

Isolated C23 commons package: Quite OK Image codec, a content-addressed
asset table, a quest log, and a support-checked build grid.

Buffers and tables are caller-owned. The codec rejects a bad magic,
a zero dimension, a `w * h * 4` overflow, and a truncated stream without
writing `zasset_qoi_info`. Asset eviction skips pinned, referenced, and
depended-on slots. `zquest_advance` refuses unmet prerequisites and
counter overflow. `zbuild_count_unsupported` flood-fills from `y == 0`.

```sh
cc -std=c23 -O2 -Iinclude src/zasset.c tests/test_zasset.c -o test_zasset
cc -std=c23 -O2 -Iinclude src/zasset.c app/main.c -o zasset
./zasset selftest
```
