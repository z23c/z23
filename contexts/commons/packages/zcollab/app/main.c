/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcollab/zcollab.h"

#include <stdio.h>

static bool show(const zcol_report *report)
{
    char json[1024];
    return zcol_report_json(report, json, sizeof(json)) < sizeof(json) && puts(json) >= 0;
}

int main(void)
{
    zcol_doc scene = {0};
    zcol_draft artist, designer;
    zcol_conflict conflict;
    zcol_report report;
    const char *color = "torch/light/color";
    if (!zcol_fork(&artist, &scene) || !zcol_fork(&designer, &scene) ||
        !zcol_set(&artist, color, 1, "red", 3) ||
        !zcol_set(&designer, "gate/lock/state", 1, "open", 4)) return 1;
    if (zcol_merge(&scene, &artist, &designer, ZCOL_POLICY_FAIL_ON_CONFLICT,
                   &scene, &conflict, 1, &report) != ZCOL_OK || !show(&report)) return 1;

    if (!zcol_fork(&artist, &scene) || !zcol_fork(&designer, &scene) ||
        !zcol_set(&artist, color, 1, "blue", 4) ||
        !zcol_set(&designer, color, 1, "gold", 4)) return 1;
    if (zcol_merge(&scene, &artist, &designer, ZCOL_POLICY_FAIL_ON_CONFLICT,
                   &scene, &conflict, 1, &report) != ZCOL_CONFLICT || !show(&report)) return 1;
    if (zcol_merge(&scene, &artist, &designer, ZCOL_POLICY_PREFER_OURS,
                   &scene, &conflict, 1, &report) != ZCOL_OK || !show(&report)) return 1;
    return 0;
}
