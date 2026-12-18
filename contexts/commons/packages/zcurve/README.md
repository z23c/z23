# zcurve

Parametric spline and easing geometry for C23.

- Cubic Bezier position and derivative on `t` in `[0, 1]`.
- Centripetal Catmull-Rom span from the second control to the third.
- Caller-owned arc-length table and distance-to-parameter lookup.
- Right-handed orthonormal parallel-transport frame.
- Eight standard easing curves.
- No heap allocation and no dependencies beyond libc and libm.

## API

```c
#include <zcurve/zcurve.h>

struct zcv_vec3 p[4] = {
    {0.f, 0.f, 0.f}, {1.f, 0.f, 0.f}, {2.f, 0.f, 0.f}, {3.f, 0.f, 0.f}
};
struct zcv_vec3 pos, tangent;
zcv_bezier3_eval(p, 0.5f, &pos, &tangent);

float cum[64];
struct zcv_arc_lut lut = {.cum_len = cum};
zcv_bezier3_build_lut(p, &lut, 64);
float t;
zcv_arc_lut_param(&lut, lut.total_len * 0.5f, &t);

struct zcv_frame frame;
struct zcv_vec3 up = {0.f, 1.f, 0.f};
zcv_bezier3_frame(p, t, up, &frame);

float eased;
zcv_ease_eval(ZCV_EASE_SMOOTHSTEP, 0.5f, &eased);
```

## CLI

```sh
zcurve
```

Prints a midpoint on a unit segment, a smoothstep sample, and the arc length of that segment.

## License

Apache-2.0. See LICENSE.
