// SPDX-License-Identifier: Apache-2.0
#include "zfrx_internal.h"

static bool dimensions(zfrx_grid g)
{
    return g.nx && g.ny && g.nz && g.near_m > 0 && g.far_m > g.near_m &&
           isfinite(g.far_m) && g.nx <= SIZE_MAX/g.ny &&
           g.nz <= SIZE_MAX/sizeof(zfrx_cell)/(g.nx*g.ny);
}

bool zfrx_layout(zfrx_grid g, size_t count)
{
    return dimensions(g) && count == g.nx*g.ny*g.nz;
}

static double log_ratio(double a, double b)
{
    return b-a <= a ? log1p((b-a)/a) : log(b)-log(a);
}

double zfrx_depth(zfrx_grid g, double slice)
{
    if (!dimensions(g) || !positive_or_zero(slice) || slice > g.nz) return NAN;
    if (!slice) return g.near_m;
    if (slice == g.nz) return g.far_m;
    double u = slice/g.nz, span = log_ratio(g.near_m, g.far_m);
    return u < 0.5 ? g.near_m*exp(u*span/2)*exp(u*span/2)
                   : g.far_m*exp((u-1)*span/2)*exp((u-1)*span/2);
}

double zfrx_slice(zfrx_grid g, double depth)
{
    if (!dimensions(g) || !(depth >= g.near_m && depth <= g.far_m)) return NAN;
    return g.nz * (log_ratio(g.near_m, depth)/log_ratio(g.near_m, g.far_m));
}

static double length(zfrx_vec v)
{
    return hypot(hypot(v.x, v.y), v.z);
}

static zfrx_vec normalized(zfrx_vec v)
{
    double n = length(v);
    return (zfrx_vec){v.x/n, v.y/n, v.z/n};
}

static double dot(zfrx_vec a, zfrx_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static bool ordered(zfrx_vec a, zfrx_vec b)
{
    return a.x <= b.x && a.y <= b.y && a.z <= b.z;
}

static bool valid_light(zfrx_light l)
{
    if (!finite_vec(l.position) || !finite_vec(l.direction) ||
        !rgb(l.intensity) || !(fabs(l.cone_cos) <= 1)) return false;
    if (l.kind == ZFRX_POINT) return true;
    double n = length(l.direction);
    return (l.kind == ZFRX_SPOT || l.kind == ZFRX_SUN) && n > 0 && isfinite(n);
}

static bool valid_scene(zfrx_scene s)
{
    if (!positive_or_zero(s.density) || !(s.scale_height > 0) ||
        !isfinite(s.scale_height) || !unit(s.albedo) ||
        !isfinite(zfrx_mie(s.forward_g, s.backward_g, s.forward_weight, 0))) return false;
    for (size_t i = 0; i < s.box_count; ++i) {
        zfrx_box b = s.boxes[i];
        if (!finite_vec(b.min) || !finite_vec(b.max) || !ordered(b.min, b.max) ||
            !positive_or_zero(b.extinction)) return false;
    }
    for (size_t i = 0; i < s.light_count; ++i)
        if (!valid_light(s.lights[i])) return false;
    return true;
}

static bool separate(const void *p, size_t count, size_t size,
                     zfrx_cell *out, size_t bytes)
{
    return !count || (p && count <= SIZE_MAX/size && !overlaps(p, count*size, out, bytes));
}

static bool valid_history(zfrx_history h, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        size_t j = h.indices ? h.indices[i] : i;
        if (j != SIZE_MAX && (j >= n || !valid_cell(h.cells[j]))) return false;
    }
    return true;
}

static bool buffers(zfrx_scene s, zfrx_history h, zfrx_cell *out, size_t n)
{
    size_t bytes = n*sizeof *out;
    if (!separate(s.boxes, s.box_count, sizeof *s.boxes, out, bytes) ||
        !separate(s.lights, s.light_count, sizeof *s.lights, out, bytes) ||
        overlaps(s.context, s.context ? 1 : 0, out, bytes)) return false;
    if (!unit(h.weight) || !positive_or_zero(h.clamp)) return false;
    if (!h.cells) return !h.indices && !h.weight;
    if (overlaps(h.cells, bytes, out, bytes) ||
        (h.indices && overlaps(h.indices, n*sizeof(size_t), out, bytes))) return false;
    return valid_history(h, n);
}

static double density(zfrx_scene s, zfrx_vec p)
{
    double t = s.density * exp(-fmax(0, p.y)/s.scale_height);
    for (size_t i = 0; i < s.box_count; ++i) {
        zfrx_box b = s.boxes[i];
        if (ordered(b.min, p) && ordered(p, b.max)) t += b.extinction;
    }
    return t;
}

static double incident(zfrx_light l, zfrx_vec p, zfrx_vec *travel)
{
    if (l.kind == ZFRX_SUN) {
        *travel = normalized(l.direction);
        return 1;
    }
    zfrx_vec delta = add(p, scale(l.position, -1));
    double d = length(delta);
    if (!isfinite(d)) return NAN;
    if (d == 0) return 0;
    *travel = normalized(delta);
    if (l.kind == ZFRX_SPOT && dot(*travel, normalized(l.direction)) < l.cone_cos)
        return 0;
    return d > 1 ? (1/d)/d : 1;
}

static zfrx_cell sample_cell(zfrx_scene s, zfrx_vec p, zfrx_vec view)
{
    zfrx_cell c = {{0,0,0}, density(s, p)};
    for (size_t i = 0; i < s.light_count; ++i) {
        zfrx_light l = s.lights[i];
        zfrx_vec travel = {0};
        double a = incident(l, p, &travel);
        if (!a) continue;
        double v = s.visibility ? s.visibility(s.context, i, p) : 1;
        if (!unit(v)) return (zfrx_cell){{0,0,0}, NAN};
        double mu = fmax(-1, fmin(1, -dot(travel, view)));
        double phase = zfrx_mie(s.forward_g, s.backward_g, s.forward_weight, mu);
        double strength = c.extinction*s.albedo*a*v*phase;
        c.source = add(c.source, scale(l.intensity, strength));
    }
    return c;
}

static double blend(double now, double old, zfrx_history h)
{
    double delta = old-now;
    double step = h.weight*fmin(h.clamp, fabs(delta));
    // Avoid rounding past a finite endpoint near DBL_MAX.
    return step >= fabs(delta) ? old : now+copysign(step, delta);
}

static zfrx_cell temporal(zfrx_cell c, zfrx_history h, size_t i)
{
    if (!h.cells) return c;
    size_t j = h.indices ? h.indices[i] : i;
    if (j == SIZE_MAX) return c;
    zfrx_cell old = h.cells[j];
    return (zfrx_cell){{blend(c.source.x, old.source.x, h),
                        blend(c.source.y, old.source.y, h),
                        blend(c.source.z, old.source.z, h)},
                       blend(c.extinction, old.extinction, h)};
}

bool zfrx_inject(zfrx_grid g, zfrx_scene s, zfrx_history h, zfrx_cell *out, size_t n)
{
    if (!out || !zfrx_layout(g, n) || !buffers(s, h, out, n) || !valid_scene(s))
        return false;
    for (size_t k = 0; k < g.nz; ++k) {
        double a = zfrx_depth(g, k), b = zfrx_depth(g, k+1);
        if (!(b > a)) return false;
        for (size_t j = 0; j < g.ny*g.nx; ++j) {
            size_t i = k*g.nx*g.ny+j;
            zfrx_vec view = normalized((zfrx_vec){(2.0*(j%g.nx)+1)/g.nx-1,
                                                 (2.0*(j/g.nx)+1)/g.ny-1, 1});
            zfrx_cell c = sample_cell(s, scale(view, a+(b-a)/2), view);
            if (!valid_cell(c)) return false;
            out[i] = temporal(c, h, i);
        }
    }
    return true;
}
