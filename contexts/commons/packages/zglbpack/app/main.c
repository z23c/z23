/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zglbpack/zglbpack.h"
#include <stdio.h>

int main(void)
{
    static const uint8_t json[] = {'{', '}'};
    static const uint8_t bin[] = {1, 2, 3, 4, 5};
    uint8_t dst[64];
    size_t n = 0;
    zglbpack_doc doc;
    int rc = zglbpack_pack(json, sizeof json, bin, sizeof bin, dst, sizeof dst, &n);
    if (rc != ZGLBPACK_OK) return 1;
    rc = zglbpack_parse(dst, n, 0, &doc);
    if (rc != ZGLBPACK_OK) return 1;
    if (doc.json_len != sizeof json || doc.bin_len != sizeof bin) return 1;
    printf("%zu\n", n);
    return 0;
}
