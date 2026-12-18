/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zchunkcomp/zchunkcomp.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest(const uint8_t *bytes, size_t n)
{
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < n; ++i)
        h = (h ^ bytes[i]) * UINT64_C(1099511628211);
    return h;
}

static uint32_t next_value(uint32_t *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    return *state;
}

/* Reproducible C23 lookup table with a mix of repeated syntax and data. */
static size_t table_source(uint8_t *dst)
{
    static const char prefix[] = "#include \"table.h\"\nconst unsigned long table[] = {\n";
    static const char hex[] = "0123456789abcdef";
    size_t n = sizeof prefix - 1;
    memcpy(dst, prefix, n);
    uint32_t state = 354;
    for (size_t i = 0; i < 8192; ++i) {
        uint32_t value = next_value(&state);
        dst[n++] = '0';
        dst[n++] = 'x';
        for (unsigned j = 0; j < 8; ++j)
            dst[n++] = hex[(value >> (4 * j)) & 15];
        dst[n++] = ',';
        dst[n++] = i % 8 == 7 ? '\n' : ' ';
    }
    memcpy(dst + n, "};\n", 3);
    return n + 3;
}

#define ENTRY(path, text) {path, (const uint8_t *)(text), sizeof(text) - 1}

static bool same_files(const zccmp_file *a, const zccmp_file *b, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        if (strcmp(a[i].path, b[i].path) || a[i].len != b[i].len ||
            memcmp(a[i].bytes, b[i].bytes, a[i].len)) return false;
    return true;
}

static bool sample(void)
{
    static uint8_t source[8192 * 12 + 128], archive[102400];
    static uint8_t frame[sizeof archive + ZCCMP_HEADER], buckets[106496], copy[sizeof archive];
    const zccmp_file files[] = {
        ENTRY("LICENSE", "SPDX-License-Identifier: Apache-2.0\n"),
        ENTRY("README.md", "# Lookup table\n"),
        ENTRY("app/main.c", "#include \"table.h\"\nint main(void) { return table[0] == 0; }\n"),
        ENTRY("include/table.h", "extern const unsigned long table[8192];\n"),
        {"src/table.c", source, table_source(source)},
        ENTRY("tests/test_table.c", "#include \"table.h\"\nstatic_assert(sizeof table > 0);\n"),
        ENTRY("zcode-package.json", "{\"name\":\"table/table\",\"language\":\"c23\"}\n")
    };
    size_t n, size, restored, count;
    zccmp_buckets stats;
    zccmp_file views[7];
    if (!zccmp_pack_files(files, 7, archive, sizeof archive, &n) ||
        !zccmp_compress(archive, n, frame, sizeof frame, &size) || frame[3] ||
        !zccmp_slice_buckets(frame, size, ZCCMP_SMALL, buckets, sizeof buckets, &stats))
        return false;
    if (stats.used_bytes != size || stats.padded_bytes != stats.count * ZCCMP_SMALL ||
        (stats.padded_bytes - size) * 100 >= stats.padded_bytes * 8) return false;
    if (!zccmp_decompress(buckets, size, copy, sizeof copy, &restored) ||
        restored != n || memcmp(archive, copy, n) ||
        !zccmp_unpack_files(copy, restored, views, 7, &count) || count != 7 ||
        !same_files(files, views, count)) return false;
    return printf("files=%zu archive=%zu efficiency=%zu/%zu fnv1a64=%016" PRIx64 "\n",
                  count, n, size, stats.padded_bytes, digest(buckets, stats.padded_bytes)) > 0;
}

static bool bypass(void)
{
    uint8_t input[4096], frame[4096 + ZCCMP_HEADER], restored[4096];
    uint32_t state = 354;
    for (size_t i = 0; i < sizeof input; ++i) input[i] = (uint8_t)next_value(&state);
    size_t size, n;
    return zccmp_compress(input, sizeof input, frame, sizeof frame, &size) &&
           size == sizeof frame && frame[3] == ZCCMP_RAW &&
           !memcmp(frame + ZCCMP_HEADER, input, sizeof input) &&
           zccmp_decompress(frame, size, restored, sizeof restored, &n) &&
           n == sizeof input && !memcmp(input, restored, n);
}

int main(void)
{
    if (!sample() || !bypass() || fflush(stdout)) {
        fputs("zchunkcomp round trip failed\n", stderr);
        return 1;
    }
    return 0;
}
