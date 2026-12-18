// SPDX-License-Identifier: Apache-2.0
#include "zgpuplat/zgpuplat.h"
#include <stdio.h>

int main(void)
{
    bool ok = zgpl_qualify();
    puts(ok ? "zgpuplat PASS" : "zgpuplat FAIL");
    return ok ? 0 : 1;
}
