/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCURVE_H
#define ZCURVE_H

#include <stdbool.h>
#include <stdint.h>

/* Cubic Bezier, centripetal Catmull-Rom, arc-length lookup, transport frame, easing. */

struct zcv_vec3 {
    float x, y, z;
};

struct zcv_frame {
    struct zcv_vec3 pos, tangent, normal, binormal;
};

enum zcv_ease {
    ZCV_EASE_LINEAR = 0,
    ZCV_EASE_IN_QUAD = 1,
    ZCV_EASE_OUT_QUAD = 2,
    ZCV_EASE_IN_OUT_QUAD = 3,
    ZCV_EASE_IN_CUBIC = 4,
    ZCV_EASE_OUT_CUBIC = 5,
    ZCV_EASE_IN_OUT_CUBIC = 6,
    ZCV_EASE_SMOOTHSTEP = 7
};

struct zcv_arc_lut {
    uint32_t sample_count;
    float total_len;
    float *cum_len; /* caller-owned, sample_count entries */
};

bool zcv_bezier3_eval(const struct zcv_vec3 p[4], float t,
                      struct zcv_vec3 *out_pos, struct zcv_vec3 *out_tangent);

bool zcv_catmull_rom_eval(const struct zcv_vec3 p[4], float t,
                          struct zcv_vec3 *out_pos, struct zcv_vec3 *out_tangent);

bool zcv_bezier3_build_lut(const struct zcv_vec3 p[4], struct zcv_arc_lut *lut,
                           uint32_t sample_count);

bool zcv_arc_lut_param(const struct zcv_arc_lut *lut, float dist, float *out_t);

bool zcv_bezier3_frame(const struct zcv_vec3 p[4], float t,
                       struct zcv_vec3 up_hint, struct zcv_frame *out);

bool zcv_ease_eval(enum zcv_ease kind, float t, float *out_val);

#endif /* ZCURVE_H */
