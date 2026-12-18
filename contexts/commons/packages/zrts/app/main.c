/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zrts/zrts.h"
#include <stdio.h>
static struct zrts_world world;
int main(void)
{
    char report[192];
    if (!zrts_playtest_run(&world, 23) || !zrts_inspect_json(&world, report, sizeof report))
        return 1;
    return puts(report) < 0;
}
