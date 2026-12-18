/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "scenarios.h"
#include <stdio.h>

static bool show(const char *label, const struct zhandik_request *r)
{
    struct zhandik_result out;
    enum zcontract_err error = zhandik_solve(r, &out);
    if (error != ZCONTRACT_OK) {
        fprintf(stderr, "%s %s\n", label, zcontract_err_str(error));
        return false;
    }
    printf("%s gap %.6f m, clearance %.6f m, saturated %d\n",
           label, out.max_gap_m, out.min_clearance_m, out.reach_saturated);
    for (unsigned i = 0; i < ZHANDIK_DIGITS; ++i) {
        zdq_vec p = out.tip_world[i];
        printf("  %u %.5f %.5f %.5f gap %.5f bend %.5f\n", i, p.x, p.y, p.z,
               out.tip_clearance_m[i], out.flexion_rad[i][0]);
    }
    return true;
}

int main(void)
{
    struct zhandik_request r = scenario(ZHANDIK_POWER_CYLINDER);
    if (!show("Right cylinder", &r)) return 1;
    r.side = ZHANDIK_LEFT;
    if (!show("Left cylinder", &r)) return 1;
    r = scenario(ZHANDIK_SPHERICAL);
    if (!show("Sphere", &r)) return 1;
    r = scenario(ZHANDIK_PRECISION_PINCH);
    if (!show("Pinch", &r)) return 1;
    r = scenario(ZHANDIK_FLAT_PALM);
    if (!show("Reachable panel", &r)) return 1;
    r.shoulder.y = .70;
    return show("Distant panel", &r) ? 0 : 1;
}
