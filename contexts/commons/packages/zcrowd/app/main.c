/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcrowd/zcrowd.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zcr_agent agents[2] = {
        {.x = -3, .pref_vx = 1, .radius = 0.4f, .max_speed = 1},
        {.x = 3, .pref_vx = -1, .radius = 0.4f, .max_speed = 1}
    }, scratch[2];
    const struct zcr_cfg cfg = {8, 2, 0, 0, 0};
    for (int i = 1; i <= 120; ++i) {
        if (!zcr_step_crowd(agents, 2, &cfg, 0.05f, scratch)) {
            fprintf(stderr, "Crowd step %d rejected\n", i);
            return 1;
        }
        if (i % 30 == 0)
            printf("%3d  (% .3f,% .3f)  (% .3f,% .3f)\n", i,
                   agents[0].x, agents[0].y, agents[1].x, agents[1].y);
    }
    printf("FNV-1a %016" PRIx64 "\n", zcr_crowd_digest(agents, 2));
    return 0;
}
