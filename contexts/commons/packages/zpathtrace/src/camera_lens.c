/* SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <float.h>

static vec aperture(const struct view *view, double a, double b, double radius)
{
    if (a == 0 && b == 0)
        return (vec){0};
    bool horizontal = fabs(a) > fabs(b);
    double r = radius * (horizontal ? a : b);
    double angle = (acos(-1.0) / 4) * (horizontal ? b / a : 2 - a / b);
    return add(scale(unit(view->right), r * cos(angle)),
               scale(unit(view->up), r * sin(angle)));
}

static bool valid_lens(const struct zpt_lens *lens, float aspect)
{
    return lens && isfinite(lens->aperture_radius) && lens->aperture_radius >= 0 &&
           isfinite(lens->focus_distance) && lens->focus_distance > 0 &&
           isfinite(aspect) && aspect > 0;
}

static bool sample_ok(double u)
{
    return u >= 0 && u <= 1;
}

bool zpt_lens_ray(const struct zpt_camera *camera, const struct zpt_lens *lens,
                  float aspect, double x, double y, double u, double v,
                  double t, struct zpt_ray *out)
{
    struct view view;
    if (!out || !valid_lens(lens, aspect) || !camera_view(camera, aspect, &view) ||
        !(fabs(x) <= 1 && fabs(y) <= 1) || !sample_ok(u) || !sample_ok(v) || !sample_ok(t))
        return false;
    vec offset = aperture(&view, 2 * u - 1, 2 * v - 1, lens->aperture_radius);
    vec o = add(view.origin, offset);
    if (fabs(o.x) > FLT_MAX || fabs(o.y) > FLT_MAX || fabs(o.z) > FLT_MAX)
        return false;
    vec film = add(view.forward, add(scale(view.right, x), scale(view.up, y)));
    vec d = unit(sub(scale(film, lens->focus_distance), offset));
    *out = (struct zpt_ray){{o.x,o.y,o.z}, {d.x,d.y,d.z}, t};
    return true;
}
