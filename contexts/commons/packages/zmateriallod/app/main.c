/* SPDX-License-Identifier: Apache-2.0 */
#include <stdio.h>
#include "zmateriallod/zmateriallod.h"

int main(void)
{
    const zml_material paint = {
        .surface = {
            .base = {
                .base_color = {0.54f, 0.075f, 0.04f, 1},
                .metallic = 0.45f, .roughness = 0.23f, .reflectance = 0.55f,
                .normal_scale = 1, .ao_strength = 0.8f
            },
            .clearcoat = 0.8, .clearcoat_roughness = 0.22
        },
        .detail_normal_var = 0.08
    };
    zml_variant variants[4];
    for (int i = 0; i < 4; ++i)
        if (!zml_simplify(&paint, (zml_tier)i, &variants[i]))
            return 1;

    puts("Tier  ALU  Samples  Mean luminance  Drift from full");
    for (int i = 0; i < 4; ++i) {
        zml_drift drift;
        if (!zml_energy_drift(&variants[0], &variants[i], &drift))
            return 1;
        printf("%4d %4d %8d %15.6f %15.2f%%\n", i, variants[i].alu_ops,
               variants[i].tex_samples, drift.after, 100*drift.relative);
    }

    const double distance[] = {2, 24, 90, 260, 600};
    zml_tier state = ZML_TIER0_FULL;
    puts("Metres  Stable  Fine  Coarse  Coarse weight");
    for (unsigned i = 0; i < sizeof distance/sizeof *distance; ++i) {
        zml_view view = {distance[i], 768/distance[i], TIER_MEDIUM_RASTER};
        zml_selection selection;
        if (!zml_select_tier(&zml_default_policy, &view, &state, &selection))
            return 1;
        printf("%6.0f %7d %5d %7d %14.3f\n", distance[i], state, selection.fine,
               selection.coarse, selection.coarse_weight);
    }
    return 0;
}
