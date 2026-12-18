/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "fixture.h"
int main(void)
{
    uint64_t color = fixture_run(false, false);
    uint64_t depth = fixture_run(true, true);
    assert(color != depth);
    assert(depth == UINT64_C(0x1f5efb75de184cac));
    assert(depth == fixture_run(true, true));
    printf("%016" PRIx64 "\n", depth);
    return 0;
}
