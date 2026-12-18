// SPDX-License-Identifier: Apache-2.0
#include "zatm_internal.h"

static void sphere(zatm_model m, zatm_camera camera, zatm_rgb *psi, zatm_rgb *factor)
{
    enum { directions = 64 };
    zatm_rgb source = {0}, feedback = {0};
    for (int j = 0; j < directions; ++j) {
        double mu = 1 - 2 * (j + 0.5) / directions;
        zatm_ray ray = zatm_direction(camera, mu, j * ZATM_PI * (3 - sqrt(5)));
        zatm_state state = zatm_initial();
        zatm_march(m, ray, 0, zatm_exit(m.profile, ray.radius, mu), false, true, &state);
        for (int i = 0; i < 3; ++i) {
            source.c[i] += state.light.inscatter.c[i];
            feedback.c[i] += state.feedback.c[i];
        }
    }
    for (int i = 0; i < 3; ++i) {
        double f = zatm_clamp(feedback.c[i] / directions, 0, nextafter(0.99, 0));
        factor->c[i] = f;
        psi->c[i] = source.c[i] / directions / (1 - f);
    }
}

void zatm_fill_multiple(zatm_model m)
{
    zatm_grid g = m.psi;
    double thickness = m.profile.top - m.profile.ground;
    for (size_t y = 0; y < g.height; ++y) {
        double v = (double)y / (g.height - 1);
        double r = m.profile.ground + thickness * v * v;
        for (size_t x = 0; x < g.width; ++x) {
            double u = 2.0*x / (g.width - 1) - 1;
            size_t k = y*g.width + x;
            sphere(m, (zatm_camera){r, u*fabs(u), false}, &g.data[k], &m.factor.data[k]);
        }
    }
}
