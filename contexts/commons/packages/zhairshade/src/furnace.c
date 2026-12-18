/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhairshade_internal.h"
#include <math.h>

enum zcontract_err zhs_furnace(const zhs_material *material, const zrc_vec3 *tangent,
                              const zrc_vec3 *light, zrc_vec3 *out)
{
    zrc_vec3 axis, toward_light;
    if (!out || !zhs_unit(tangent, &axis) || !zhs_unit(light, &toward_light))
        return ZCONTRACT_INVALID_ARG;

    zhs_model model;
    enum zcontract_err status = zhs_build_model(material, &model);
    if (status != ZCONTRACT_OK)
        return status;

    zhs_direction incoming = zhs_project(axis, toward_light);
    zhs_path first = zhs_trace(incoming.radial, model.ior);
    enum { BANDS = 1024 };
    const double step = ZHS_PI / BANDS;
    zrc_vec3 sum = {0};
    for (unsigned band = 0; band < BANDS; ++band) {
        double theta = -0.5 * ZHS_PI + (band + 0.5) * step;
        zhs_direction outgoing = {.theta = theta, .radial = cos(theta)};
        zrc_vec3 value = zhs_evaluate(&model, incoming, outgoing, first, true).total;
        sum.x += value.x * outgoing.radial;
        sum.y += value.y * outgoing.radial;
        sum.z += value.z * outgoing.radial;
    }
    *out = (zrc_vec3){sum.x * step, sum.y * step, sum.z * step};
    return ZCONTRACT_OK;
}
