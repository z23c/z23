/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zaffordance/zaffordance.h"
#include <stdio.h>

int main(void)
{
    size_t bytes = zaff_bytes_needed(4, 4);
    if (!bytes)
        return 1;
    printf("%zu bytes for four affordances and four claims\n", bytes);
    return 0;
}
