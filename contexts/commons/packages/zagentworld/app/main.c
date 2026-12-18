/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zagentworld/zagentworld.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zaw_demo_report report;
    if (zaw_run_neighborhood(&report) != ZAW_OK)
        return 1;
    if (!zaw_demo_accept(&report))
        return 2;
    if (printf("%016" PRIx64 "\n", zaw_demo_digest(&report)) < 0)
        return 3;
    return 0;
}
