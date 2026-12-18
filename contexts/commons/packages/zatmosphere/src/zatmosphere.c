/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zatmosphere/zatmosphere.h"

#include <float.h>
#include <math.h>

struct point { double x, y, z; };
struct column { double r, m; };
struct ray { struct point p, d; };
static const double pi = 3.14159265358979323846;

static struct point widen(struct zatm_vec3 v)
{
    return (struct point){v.x, v.y, v.z};
}

static double dot(struct point a, struct point b)
{
    return fma(a.x, b.x, fma(a.y, b.y, a.z*b.z));
}

static struct point along(struct ray ray, double t)
{
    return (struct point){ray.p.x + t*ray.d.x, ray.p.y + t*ray.d.y, ray.p.z + t*ray.d.z};
}

static bool normalize(struct point *v)
{
    double n = sqrt(dot(*v, *v));
    if (!isfinite(n) || n == 0) return false;
    v->x /= n;
    v->y /= n;
    v->z /= n;
    return true;
}

static bool clear_rgb(float rgb[3])
{
    if (rgb) rgb[0] = rgb[1] = rgb[2] = 0;
    return false;
}

static bool nonnegative(float x)
{
    return isfinite(x) && x >= 0;
}

static bool color_ok(const float rgb[3])
{
    return rgb && nonnegative(rgb[0]) && nonnegative(rgb[1]) && nonnegative(rgb[2]);
}

void zatm_earth_default(struct zatm_planet_cfg *out)
{
    if (out) *out = (struct zatm_planet_cfg){
        6360000, 6420000, {5.8e-6f, 13.5e-6f, 33.1e-6f}, 21e-6f, 0.76f,
        8000, 1200, 20, 0.00465f
    };
}

static bool planet_ok(const struct zatm_planet_cfg *c)
{
    return c && c->planet_radius_m > 0 && c->planet_radius_m < c->atmosphere_radius_m
        && isfinite(c->atmosphere_radius_m) && color_ok(c->rayleigh_coeff)
        && nonnegative(c->mie_coeff) && fabs(c->mie_g) < 1
        && c->rayleigh_scale_h > 0 && isfinite(c->rayleigh_scale_h)
        && c->mie_scale_h > 0 && isfinite(c->mie_scale_h)
        && nonnegative(c->sun_intensity) && c->sun_angular_radius_rad >= 0
        && c->sun_angular_radius_rad <= pi/2;
}

/* Only an inward ray crossing the surface is blocked. Rationalize the
 * near root to retain precision just above ground. */
static double ground(struct ray ray, double radius)
{
    double b = -dot(ray.p, ray.d);
    double c = fmax(0, dot(ray.p, ray.p) - radius*radius);
    double disc = b*b - c;
    if (b <= 0 || disc <= 0) return INFINITY;
    return c/(b + sqrt(disc));
}

static double shell(struct ray ray, double radius, double *start)
{
    double b = -dot(ray.p, ray.d);
    double disc = b*b + (radius*radius - dot(ray.p, ray.p));
    double half = sqrt(fmax(0, disc));
    *start = fmax(0, b - half);
    return fmax(0, b + half);
}

static struct column density(const struct zatm_planet_cfg *c, struct point p, double ds)
{
    double h = fmax(0, sqrt(dot(p, p)) - c->planet_radius_m);
    return (struct column){ds*exp(-h/c->rayleigh_scale_h), ds*exp(-h/c->mie_scale_h)};
}

static bool sunlight(const struct zatm_planet_cfg *c, struct ray ray, uint32_t count,
                     struct column *depth)
{
    if (isfinite(ground(ray, c->planet_radius_m))) return false;
    double start;
    double ds = shell(ray, c->atmosphere_radius_m, &start)/count;
    for (uint32_t i = 0; i < count; ++i) {
        struct column s = density(c, along(ray, (i + 0.5)*ds), ds);
        depth->r += s.r;
        depth->m += s.m;
    }
    return true;
}

static double transmission(const struct zatm_planet_cfg *c, int k, struct column depth)
{
    return exp(-c->rayleigh_coeff[k]*depth.r - c->mie_coeff*depth.m);
}

struct sky {
    struct point sun;
    struct column phase, depth;
    double light[3];
    uint32_t steps;
};

static void scatter(const struct zatm_planet_cfg *c, struct sky *sky, struct point p, double ds)
{
    struct column s = density(c, p, ds);
    struct column path = {sky->depth.r + s.r/2, sky->depth.m + s.m/2};
    sky->depth.r += s.r;
    sky->depth.m += s.m;
    if (!sunlight(c, (struct ray){p, sky->sun}, sky->steps, &path)) return;
    for (int k = 0; k < 3; ++k) {
        double source = sky->phase.r*c->rayleigh_coeff[k]*s.r + sky->phase.m*c->mie_coeff*s.m;
        sky->light[k] += source*transmission(c, k, path);
    }
}

static struct column phase(double mu, double g)
{
    double d = 1 + g*g - 2*g*mu;
    return (struct column){3*(1 + mu*mu)/(16*pi), (1 - g*g)/(4*pi*d*sqrt(d))};
}

static bool valid_steps(uint32_t n)
{
    return n >= 1 && n <= 64;
}

bool zatm_eval_sky(const struct zatm_planet_cfg *c, struct zatm_vec3 pos,
                   struct zatm_vec3 dir, struct zatm_vec3 sun, uint32_t views,
                   uint32_t suns, float rgb[3], float trans[3])
{
    clear_rgb(rgb);
    clear_rgb(trans);
    struct ray ray = {widen(pos), widen(dir)};
    struct sky sky = {.sun = widen(sun), .steps = suns};
    double radius = sqrt(dot(ray.p, ray.p));
    if (!rgb || !trans || !planet_ok(c) || !isfinite(radius) || radius < c->planet_radius_m
        || !normalize(&ray.d) || !normalize(&sky.sun) || !valid_steps(views)
        || !valid_steps(suns)) return false;

    double mu = fmax(-1, fmin(1, dot(ray.d, sky.sun)));
    sky.phase = phase(mu, c->mie_g);
    double start, end = shell(ray, c->atmosphere_radius_m, &start);
    double hit = ground(ray, c->planet_radius_m);
    double ds = fmax(0, fmin(end, hit) - start)/views;
    for (uint32_t i = 0; i < views; ++i)
        scatter(c, &sky, along(ray, start + (i + 0.5)*ds), ds);

    bool disk = !isfinite(hit) && mu >= cos(c->sun_angular_radius_rad);
    double t[3];
    for (int k = 0; k < 3; ++k) {
        t[k] = transmission(c, k, sky.depth);
        sky.light[k] = c->sun_intensity*(sky.light[k] + disk*t[k]);
        if (!(sky.light[k] <= FLT_MAX)) return false;
    }
    for (int k = 0; k < 3; ++k) {
        rgb[k] = (float)sky.light[k];
        trans[k] = (float)t[k];
    }
    return true;
}

static bool fog_ok(const struct zatm_fog_cfg *f)
{
    return f && nonnegative(f->density) && nonnegative(f->height_falloff)
        && isfinite(f->base_height_m) && color_ok(f->inscatter_color)
        && f->max_opacity >= 0 && f->max_opacity <= 1;
}

bool zatm_apply_height_fog(const struct zatm_fog_cfg *f, struct zatm_vec3 cam,
                           struct zatm_vec3 target, const float scene[3], float out[3])
{
    struct point delta = along((struct ray){widen(target), widen(cam)}, -1);
    double distance = sqrt(dot(delta, delta));
    if (!out || !fog_ok(f) || !color_ok(scene) || !isfinite(distance)) return clear_rgb(out);

    /* Integrate from the lower endpoint. Keeping the exponential separate
     * in log space avoids infinity times zero for very steep gradients. */
    double opacity = 0;
    if (distance > 0 && f->density > 0) {
        double slope = f->height_falloff*fabs(delta.y);
        double mean = slope == 0 ? 1 : -expm1(-slope)/slope;
        double altitude = fmin(cam.y, target.y) - f->base_height_m;
        double log_depth = log(f->density*distance*mean) - f->height_falloff*altitude;
        opacity = fmin(f->max_opacity, log_depth > 5 ? 1 : -expm1(-exp(log_depth)));
    }
    for (int k = 0; k < 3; ++k)
        out[k] = (float)((1 - opacity)*scene[k] + opacity*f->inscatter_color[k]);
    return true;
}

static bool cloud_ok(const struct zatm_cloud_cfg *c)
{
    return c && isfinite(c->bottom_alt_m) && isfinite(c->top_alt_m)
        && c->bottom_alt_m < c->top_alt_m && c->coverage >= 0 && c->coverage <= 1
        && nonnegative(c->density_scale) && isfinite(c->wind_offset_x)
        && isfinite(c->wind_offset_z);
}

static double cloud_density(const struct zatm_cloud_cfg *c, struct point p)
{
    double x = p.x + c->wind_offset_x, z = p.z + c->wind_offset_z;
    double h = (p.y - c->bottom_alt_m)/((double)c->top_alt_m - c->bottom_alt_m);
    double a = (c->seed*2654435761u & 65535u)*(2*pi/65536);
    double b = (c->seed >> 16)*(2*pi/65536);
    double field = 0.5 + 0.25*sin(x*0.003 + a + h)*cos(z*0.004 + b)
                 + 0.15*sin((x + z)*0.009 + b + h*5) + 0.1*cos(x*0.021 - z*0.018 + a);
    return fmax(0, 4*h*(1-h))*fmax(0, field + c->coverage - 1);
}

static double cloud_depth(const struct zatm_cloud_cfg *c, struct ray ray)
{
    if (c->coverage == 0 || c->density_scale == 0) return 0;
    double start = 0, length = 32000;
    if (ray.d.y == 0) {
        if (ray.p.y <= c->bottom_alt_m || ray.p.y >= c->top_alt_m) return 0;
    } else {
        double a = (c->bottom_alt_m - ray.p.y)/ray.d.y;
        double b = (c->top_alt_m - ray.p.y)/ray.d.y;
        start = fmax(0, fmin(a, b));
        length = fmin(length, fmax(a, b) - start);
    }
    if (length <= 0) return 0;
    double ds = length/32;
    double sum = 0;
    for (int i = 0; i < 32; ++i)
        sum += cloud_density(c, along(ray, start + (i + 0.5)*ds));
    return sum*ds*c->density_scale;
}

bool zatm_sample_cloud_layer(const struct zatm_cloud_cfg *c, struct zatm_vec3 origin,
                             struct zatm_vec3 dir, float *trans, float *light)
{
    if (trans) *trans = 0;
    if (light) *light = 0;
    struct ray ray = {widen(origin), widen(dir)};
    if (!trans || !light || !cloud_ok(c) || !isfinite(dot(ray.p, ray.p))
        || !normalize(&ray.d)) return false;
    double depth = cloud_depth(c, ray);
    double beer = exp(-depth);
    *trans = (float)beer;
    *light = (float)(2*beer*(-expm1(-2*depth)));
    return true;
}
