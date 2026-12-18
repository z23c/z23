/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "../tests/scenarios.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    scene_output results[SCENE_COUNT];
    size_t current;
    enum zcontract_err err = scene_run(results, &current);
    if (err != ZCONTRACT_OK) {
        fprintf(stderr, "%s evaluation failed (%s)\n", scene_cases[current].label,
                zcontract_err_str(err));
        return 1;
    }
    for (size_t i = 0; i < SCENE_COUNT; ++i) {
        const zmg_result *result = &results[i].result;
        printf("%s  key %016" PRIx64 "  RGB (%.4f %.4f %.4f)  metallic %.3f"
               "  roughness %.3f  IOR %.2f  clearcoat %.3f  transmission %.3f\n",
               scene_cases[i].label, results[i].key, (double)result->pbr.base_color[0],
               (double)result->pbr.base_color[1], (double)result->pbr.base_color[2],
               (double)result->pbr.metallic, (double)result->pbr.roughness, result->ior,
               result->clearcoat, result->transmission);
    }
    printf("Material digest %016" PRIx64 "\n", scene_digest(results));
    return 0;
}
