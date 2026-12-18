/* SPDX-License-Identifier: Apache-2.0 */
#include "zsimscale/zsimscale.h"

#include <stdio.h>

int main(void)
{
    zss_config config = zss_default_config();
    /* 10312 bytes: static, so main stays well inside a 16 KiB frame. */
    static zss_governor g;
    if (!zss_init(&g, &config)) return 1;
    puts("tick tier hero_hz npc_hz particles_pct lod_bias split");
    for (unsigned tick = 1; tick <= 160; ++tick) {
        bool crowded = tick <= 120;
        zss_pressure previous = g.tier;
        zss_shed_plan plan;
        if (!zss_step_governor(&g, crowded ? 32 : 10, crowded ? 500 : 50, 800) ||
            !zss_compute_shed_plan(&g, &plan))
            return 1;
        if (tick == 1 || previous != g.tier || tick == 120 || tick == 121)
            printf("%4u %4d %7u %6u %13u %8u %5d\n", tick, (int)g.tier,
                   plan.hero_hz, plan.npc_hz, plan.particle_budget_pct,
                   plan.distant_lod_bias, plan.recommend_cell_split);
    }
    return 0;
}
