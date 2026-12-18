/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zskinshader/zskinshader.h"
#include <stdio.h>

/* Prints one grazing and one frontal sample for each character model. */
int main(void)
{
    static const char *names[4] = {"skin", "eye", "hair", "cloth"};
    static bool (*const evals[4])(const struct zshd_surface *, zshd_rgb *) = {
        zshd_eval_skin, zshd_eval_eye, zshd_eval_hair, zshd_eval_cloth,
    };
    for (unsigned m = 0; m < 4u; ++m) {
        for (unsigned frontal = 0; frontal < 2u; ++frontal) {
            struct zshd_surface s = {0};
            s.n = (zshd_vec3){0.0f, 0.0f, 1.0f};
            s.v = (zshd_vec3){0.0f, 0.0f, 1.0f};
            s.l = frontal ? (zshd_vec3){0.0f, 0.0f, 1.0f} : (zshd_vec3){1.0f, 0.0f, 0.0f};
            s.t = (zshd_vec3){1.0f, 0.0f, 0.0f};
            s.albedo = (zshd_rgb){0.8f, 0.5f, 0.4f};
            s.light = (zshd_rgb){1.0f, 1.0f, 1.0f};
            s.roughness = 0.3f;
            s.f0 = 0.04f;
            s.sss = 1.0f;
            s.curvature = 0.5f;
            zshd_rgb out = {0};
            if (!evals[m](&s, &out)) return 1;
            printf("%s %s r=%u g=%u b=%u\n", names[m], frontal ? "frontal" : "grazing",
                   (unsigned)(out.r * 255.0f + 0.5f), (unsigned)(out.g * 255.0f + 0.5f),
                   (unsigned)(out.b * 255.0f + 0.5f));
        }
    }
    return zskinshader_value(0u);
}
