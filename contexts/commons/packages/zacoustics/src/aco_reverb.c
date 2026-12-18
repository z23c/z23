/* SPDX-License-Identifier: Apache-2.0 */
#include "zaco_internal.h"

bool zaco_preset(zaco_material material, zaco_spectrum *out)
{
    static const zaco_spectrum presets[] = {
        [ZACO_CARPET]        = {{.08, .57, .71, .73}},
        [ZACO_WOOD_PANEL]    = {{.25, .10, .08, .07}},
        [ZACO_DRYWALL]       = {{.29, .05, .07, .09}},
        [ZACO_CONCRETE_WET]  = {{.01, .015, .02, .025}},
        [ZACO_CERAMIC_TILE]  = {{.01, .01, .02, .025}},
        [ZACO_WATER_SURFACE] = {{.008, .01, .015, .02}}
    };
    if (!out || (unsigned)material >= sizeof presets / sizeof *presets) return false;
    *out = presets[material];
    return true;
}

bool zaco_rt60(const zaco_room *r, zaco_spectrum *seconds)
{
    if (!zaco_disjoint(r, sizeof *r, seconds, sizeof *seconds) ||
        !zaco_valid_room(r)) return false;
    zaco_point d = r->size;
    double area[] = {d.y * d.z, d.x * d.z, d.x * d.y};
    double s = 2 * (area[0] + area[1] + area[2]);
    double v = d.x * d.y * d.z;
    zaco_spectrum result;
    for (size_t i = 0; i < ZACO_BANDS; ++i) {
        double absorbed = 0, remaining = 0;
        for (size_t j = 0; j < ZACO_FACES; ++j) {
            double a = r->face[j].band[i];
            absorbed += area[j / 2] * a;
            remaining += area[j / 2] * (1 - a);
        }
        /* Preserve small losses and near-perfect absorption alike. */
        double log_r = absorbed < s / 2 ? log1p(-absorbed / s) : log(remaining / s);
        double loss = (-s * log_r) / (4 * v) + r->air_per_m.band[i];
        if (!isfinite(loss) || loss <= 0) return false;
        result.band[i] = (.161 / 4) / loss;
        if (!isfinite(result.band[i])) return false;
    }
    *seconds = result;
    return true;
}
