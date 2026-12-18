/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zeyeshade/zeyeshade.h"
#include <math.h>
#include <stdio.h>

static zrc_vec3 toward(double degrees)
{
    double rad = degrees*0.017453292519943295;
    return (zrc_vec3){sin(rad), 0, cos(rad)};
}

static bool show_optics(const zes_material *m, zes_sample s)
{
    zes_result r;
    for (int deg = 0; deg <= 50; deg += 25) {
        s.view_dir = toward(deg);
        if (zes_evaluate(m, &s, &r) != ZCONTRACT_OK)
            return false;
        printf("View %2d degrees   iris U %.5f   Fresnel %.5f   albedo bound %.5f\n",
               deg, r.iris_u, r.cornea_fresnel, r.albedo_total);
    }
    s.view_dir = s.eye_forward;
    s.light_dir = (zrc_vec3){1,0,0};
    for (int side = -1; side <= 1; side += 2) {
        s.x = side*0.58;
        if (zes_evaluate(m, &s, &r) != ZCONTRACT_OK)
            return false;
        printf("Iris X %+.2f   caustic %.5f\n", s.x, r.iris_caustic);
    }
    return true;
}

static bool show_anatomy(const zes_material *m, zes_sample s)
{
    static const double luminance[] = {0.01, 0.1, 1, 10};
    zes_result r;
    s.pupil_dilation = 1;
    for (size_t i = 0; i < sizeof luminance/sizeof luminance[0]; ++i) {
        if (zes_adapt_pupil(luminance[i], 2, &s.pupil_dilation) != ZCONTRACT_OK ||
            zes_evaluate(m, &s, &r) != ZCONTRACT_OK)
            return false;
        printf("Ambient %5.2f cd/m^2   pupil radius %.3f mm   iris R %.5f   glint %.5f\n",
               luminance[i], 1000.0*r.pupil_radius_m, r.iris_diffuse.x, r.specular.x);
    }
    s.x = 1.2;
    s.light_dir = (zrc_vec3){1,0,0};
    if (zes_evaluate(m, &s, &r) != ZCONTRACT_OK)
        return false;
    printf("Sclera terminator RGB %.5f %.5f %.5f\n",
           r.sclera_diffuse.x, r.sclera_diffuse.y, r.sclera_diffuse.z);

    s.view_dir = (zrc_vec3){0};
    if (zes_evaluate(m, &s, &r) != ZCONTRACT_OUT_OF_RANGE || r.sclera_weight != 1)
        return false;
    puts("Invalid view rejected");
    return true;
}

int main(void)
{
    zes_material m;
    const zes_sample sample = {
        .eye_forward = {0,0,1}, .eye_right = {1,0,0}, .normal = {0,0,1},
        .view_dir = {0,0,1}, .light_dir = {0,0,1}, .light_rgb = {1,1,1},
    };
    return !(zes_material_preset(ZES_BLUE, &m) == ZCONTRACT_OK &&
             show_optics(&m, sample) && show_anatomy(&m, sample));
}
