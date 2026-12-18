/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdelta/zdelta.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    const uint8_t a[] = "abc", b[] = "aXc!";
    uint8_t d[66], out[4];
    uint32_t needed, n, written;
    if (!zdelta_measure(a, 3, b, 4, &needed) ||
        !zdelta_compute(a, 3, b, 4, d, sizeof d, &n) || n != needed ||
        !zdelta_apply(a, 3, d, n, out, sizeof out, &written) ||
        written != 4 || memcmp(out, b, written)) {
        fputs("zdelta round trip failed\n", stderr);
        return 1;
    }
    uint64_t h = UINT64_C(14695981039346656037);
    for (uint32_t i = 0; i < n; ++i)
        h = (h ^ d[i]) * UINT64_C(1099511628211);
    printf("abc -> aXc! in %" PRIu32 " bytes, FNV-1a-64 %016" PRIx64 "\n", n, h);
    return 0;
}
