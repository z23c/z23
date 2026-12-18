/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zktx2/zktx2.h"

#include <stdio.h>

int main(void)
{
    zktx2_image image;
    if (zktx2_read(NULL, 0, &image) == ZKTX2_OK) return 1;
    printf("%u\n", zktx2_value(42u));
    return 0;
}
