/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <inttypes.h>
#include <stdio.h>

#include "zmatinstance/zmatinstance.h"

int main(void)
{
    zmi_pool pool;
    zmi_template templates[1];
    zmi_instance instances[2];
    zmi_override_slot overrides[1];
    zmi_resolved paint = {
        .pbr = {
            .base_color = {0.25f, 0.25f, 0.25f, 1.0f}, .metallic = 0.5f,
            .roughness = 0.375f, .reflectance = 0.5f, .normal_scale = 1.0f,
            .ao_strength = 1.0f
        }
    };
    zcontract_handle base, taxi, worn;
    uint64_t key;
    if (zmi_pool_init(&pool, templates, 1, instances, 2, overrides, 1) != ZCONTRACT_OK ||
        zmi_template_create(&pool, &paint, &base) != ZCONTRACT_OK ||
        zmi_instance_create(&pool, base, &taxi) != ZCONTRACT_OK ||
        zmi_instance_create(&pool, taxi, &worn) != ZCONTRACT_OK)
        return 1;
    paint.pbr.base_color[0] = 0.75f;
    if (zmi_set_overrides(&pool, taxi, ZMI_BASE_COLOR, &paint) != ZCONTRACT_OK ||
        zmi_sort_key(&pool, worn, &key) != ZCONTRACT_OK)
        return 1;
    printf("%016" PRIx64 "\n", key);
    return 0;
}
