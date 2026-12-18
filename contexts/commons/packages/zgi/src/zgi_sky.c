/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Rayleigh and Mie single scattering, sun disk and fog. */
#include "zgi/zgi.h"

#include <math.h>

#define PI_F 3.14159265358979f
#define PLANET_M 6360000.0f
#define SHELL_M 6460000.0f
#define RAYLEIGH_H 8000.0f
#define MIE_H 1200.0f
#define MIE_BETA 3.996e-6f
#define MIE_EXT 4.44e-6f
#define MIE_G 0.76f
#define SUN_COS_OUTER 0.999986f
#define SUN_COS_INNER 0.999991f
#define SUN_DISK_GAIN 100.0f
#define VIEW_STEPS 24
#define SUN_STEPS 12
/* Far above any daylight; in-scatter and disk products stay finite below it. */
#define SKY_INPUT_MAX 1e6f

struct depth {
    float rayleigh, mie; /* density integrated along a path, metres */
};

static const struct zgi_vec3 k_rayleigh = {5.802e-6f, 13.558e-6f, 33.1e-6f};

static bool finite3(struct zgi_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool unit(struct zgi_vec3 v, struct zgi_vec3 *out)
{
    float len = sqrtf(zgi_dot(v, v));
    if (!isfinite(len) || !(len > 1e-6f))
        return false;
    *out = zgi_scale(v, 1.0f / len);
    return true;
}

bool zgi_sky_valid(const struct zgi_sky *s)
{
    return s && finite3(s->sun_dir) && isfinite(s->sun_irradiance) && s->sun_irradiance >= 0 &&
           isfinite(s->haze) && s->haze >= 0 && s->eye_height_m >= 0 && s->eye_height_m <= 50000.0f;
}

/* Working copy with a unit sun and bounded strengths, so 0 * inf cannot occur. */
static bool load_sky(const struct zgi_sky *sky, struct zgi_sky *s)
{
    if (!zgi_sky_valid(sky))
        return false;
    *s = *sky;
    s->sun_irradiance = fminf(s->sun_irradiance, SKY_INPUT_MAX);
    s->haze = fminf(s->haze, SKY_INPUT_MAX);
    return unit(sky->sun_dir, &s->sun_dir);
}

bool zgi_sky_init(struct zgi_sky *sky, float sun_elevation, float sun_azimuth)
{
    if (!sky)
        return false;
    *sky = (struct zgi_sky){0};
    if (!isfinite(sun_elevation) || !isfinite(sun_azimuth))
        return false;
    float flat = cosf(sun_elevation);
    sky->sun_dir = zgi_v3(flat * sinf(sun_azimuth), sinf(sun_elevation), flat * cosf(sun_azimuth));
    sky->sun_irradiance = 20.0f;
    sky->haze = 1.0f;
    sky->eye_height_m = 2.0f;
    return true;
}

/* Distance to a sphere about the planet centre; false when the ray misses. */
static bool sphere_hit(struct zgi_vec3 o, struct zgi_vec3 d, float radius, float *near_t,
                       float *far_t)
{
    /* Double keeps the difference of two planet-sized squares meaningful. */
    double b = (double)o.x * (double)d.x + (double)o.y * (double)d.y + (double)o.z * (double)d.z;
    double c = (double)o.x * (double)o.x + (double)o.y * (double)o.y + (double)o.z * (double)o.z -
               (double)radius * (double)radius;
    double disc = b * b - c;
    if (disc < 0)
        return false;
    double root = sqrt(disc);
    *near_t = (float)(-b - root);
    *far_t = (float)(-b + root);
    return true;
}

static bool hits_planet(struct zgi_vec3 o, struct zgi_vec3 d, float *t)
{
    float near_t, far_t;
    if (!sphere_hit(o, d, PLANET_M, &near_t, &far_t) || near_t <= 0)
        return false;
    *t = near_t;
    return true;
}

static struct depth density(struct zgi_vec3 p, float len)
{
    float h = fmaxf(0.0f, sqrtf(zgi_dot(p, p)) - PLANET_M);
    return (struct depth){expf(-h / RAYLEIGH_H) * len, expf(-h / MIE_H) * len};
}

static struct depth path_depth(struct zgi_vec3 o, struct zgi_vec3 d, float length)
{
    struct depth sum = {0, 0};
    float step = length / SUN_STEPS;
    for (int i = 0; i < SUN_STEPS; ++i) {
        struct depth s = density(zgi_add(o, zgi_scale(d, ((float)i + 0.5f) * step)), step);
        sum.rayleigh += s.rayleigh;
        sum.mie += s.mie;
    }
    return sum;
}

static struct zgi_vec3 extinction(struct depth d, float haze)
{
    float m = MIE_EXT * haze * d.mie;
    return zgi_v3(expf(-(k_rayleigh.x * d.rayleigh + m)), expf(-(k_rayleigh.y * d.rayleigh + m)),
                  expf(-(k_rayleigh.z * d.rayleigh + m)));
}

/* Transmittance from p to space toward the sun; black in the planet shadow. */
static struct zgi_vec3 sun_visibility(const struct zgi_sky *s, struct zgi_vec3 p, struct depth *d)
{
    float near_t, far_t;
    *d = (struct depth){0, 0};
    if (hits_planet(p, s->sun_dir, &near_t) || !sphere_hit(p, s->sun_dir, SHELL_M, &near_t, &far_t))
        return zgi_v3(0, 0, 0);
    *d = path_depth(p, s->sun_dir, far_t);
    return extinction(*d, s->haze);
}

static struct zgi_vec3 eye_pos(const struct zgi_sky *s)
{
    return zgi_v3(0, PLANET_M + fmaxf(s->eye_height_m, 1.0f), 0);
}

struct zgi_vec3 zgi_sun_at_eye(const struct zgi_sky *sky)
{
    struct zgi_sky s;
    struct depth d;
    if (!load_sky(sky, &s))
        return zgi_v3(0, 0, 0);
    return zgi_scale(sun_visibility(&s, eye_pos(&s), &d), s.sun_irradiance);
}

/* Separate Rayleigh and Mie in-scatter sums along the view ray. */
static void march(const struct zgi_sky *s, struct zgi_vec3 view, float length,
                  struct zgi_vec3 *rayleigh, struct zgi_vec3 *mie)
{
    struct zgi_vec3 o = eye_pos(s);
    struct depth seen = {0, 0};
    float prev = 0;
    for (int i = 0; i < VIEW_STEPS; ++i) {
        /* Quadratic spacing puts most samples in the dense air near the eye. */
        float f = (float)(i + 1) / VIEW_STEPS, next = length * f * f;
        float step = next - prev;
        struct zgi_vec3 p = zgi_add(o, zgi_scale(view, prev + 0.5f * step));
        struct depth here = density(p, step), to_sun;
        struct zgi_vec3 lit = sun_visibility(s, p, &to_sun);
        struct depth mid = {seen.rayleigh + 0.5f * here.rayleigh, seen.mie + 0.5f * here.mie};
        struct zgi_vec3 t = zgi_mul(lit, extinction(mid, s->haze));
        *rayleigh = zgi_add(*rayleigh, zgi_scale(t, here.rayleigh));
        *mie = zgi_add(*mie, zgi_scale(t, here.mie));
        seen.rayleigh += here.rayleigh;
        seen.mie += here.mie;
        prev = next;
    }
}

static struct zgi_vec3 scatter(const struct zgi_sky *s, struct zgi_vec3 view, float length)
{
    struct zgi_vec3 rayleigh = {0, 0, 0}, mie = {0, 0, 0};
    march(s, view, length, &rayleigh, &mie);
    float mu = zgi_dot(view, s->sun_dir), g2 = MIE_G * MIE_G;
    float phase_r = 3.0f / (16.0f * PI_F) * (1.0f + mu * mu);
    float base = fmaxf(1e-4f, 1.0f + g2 - 2.0f * MIE_G * mu);
    float phase_m = (1.0f - g2) / (4.0f * PI_F * base * sqrtf(base));
    struct zgi_vec3 sum = zgi_add(zgi_scale(zgi_mul(rayleigh, k_rayleigh), phase_r),
                                  zgi_scale(mie, MIE_BETA * s->haze * phase_m));
    return zgi_scale(sum, s->sun_irradiance);
}

static float sky_length(const struct zgi_sky *s, struct zgi_vec3 view, bool *ground)
{
    float near_t, far_t;
    *ground = hits_planet(eye_pos(s), view, &near_t);
    if (*ground)
        return near_t;
    return sphere_hit(eye_pos(s), view, SHELL_M, &near_t, &far_t) ? far_t : 0.0f;
}

static struct zgi_vec3 sun_disk(const struct zgi_sky *s, struct zgi_vec3 view)
{
    float mu = zgi_dot(view, s->sun_dir);
    if (mu <= SUN_COS_OUTER)
        return zgi_v3(0, 0, 0);
    float edge = fminf(1.0f, (mu - SUN_COS_OUTER) / (SUN_COS_INNER - SUN_COS_OUTER));
    struct depth d;
    struct zgi_vec3 t = sun_visibility(s, eye_pos(s), &d);
    return zgi_scale(t, s->sun_irradiance * SUN_DISK_GAIN * edge);
}

struct zgi_vec3 zgi_sky_eval(const struct zgi_sky *sky, struct zgi_vec3 view)
{
    struct zgi_sky s;
    struct zgi_vec3 v;
    if (!unit(view, &v) || !load_sky(sky, &s))
        return zgi_v3(0, 0, 0);
    bool ground;
    float length = sky_length(&s, v, &ground);
    struct zgi_vec3 out = scatter(&s, v, length);
    if (ground)
        return out;
    /* A faint constant night glow keeps the unlit sky above zero. */
    out = zgi_add(out, zgi_v3(0.0002f, 0.0003f, 0.0006f));
    return zgi_add(out, sun_disk(&s, v));
}

struct zgi_vec3 zgi_aerial_fog(const struct zgi_sky *sky, struct zgi_vec3 scene,
                               struct zgi_vec3 view, float distance_m)
{
    struct zgi_sky s;
    struct zgi_vec3 v;
    if (!unit(view, &v) || !isfinite(distance_m) || distance_m <= 0 || !load_sky(sky, &s))
        return scene;
    bool ground;
    float length = fminf(distance_m, sky_length(&s, v, &ground));
    struct depth d = path_depth(eye_pos(&s), v, length);
    return zgi_add(zgi_mul(scene, extinction(d, s.haze)), scatter(&s, v, length));
}
