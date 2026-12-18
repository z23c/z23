// SPDX-License-Identifier: Apache-2.0
#include "zatm_internal.h"

zatm_ray zatm_direction(zatm_camera camera, double mu, double azimuth)
{
    double sun = camera.sun_mu;
    double dot = mu*sun + sqrt((1-mu*mu)*(1-sun*sun))*cos(azimuth);
    return (zatm_ray){camera.radius, mu, sun, zatm_clamp(dot, -1, 1)};
}

zatm_state zatm_initial(void)
{
    return (zatm_state){.light.transmittance = {{1, 1, 1}}};
}

static zatm_rgb ambient(zatm_model m, double r, double sun)
{
    double u = copysign(sqrt(fabs(sun)), sun);
    double v = (r - m.profile.ground) / (m.profile.top - m.profile.ground);
    return zatm_bilerp(m.psi, (1+u)/2, sqrt(v));
}

static void step(zatm_model m, zatm_ray ray, double s, double ds,
                 bool multiple, bool isotropic, zatm_state *state)
{
    double r = sqrt(ray.radius*ray.radius + s*(s + 2*ray.radius*ray.mu));
    r = zatm_clamp(r, m.profile.ground, m.profile.top);
    double sun = zatm_clamp((ray.radius*ray.sun + s*ray.cosine)/r, -1, 1);
    zatm_rgb direct = zatm_solar(m, r, sun);
    zatm_rgb diffuse = multiple ? ambient(m, r, sun) : (zatm_rgb){0};
    zatm_medium v = zatm_density(m.profile, r - m.profile.ground);
    double c = ray.cosine;
    double pr = 3*(1+c*c)/(16*ZATM_PI);
    // For g = 0.8, use (1-g)^2 + 2g(1-c) to avoid forward cancellation.
    double pm = 0.36/(4*ZATM_PI*pow(0.04 + 1.6*(1-c), 1.5));
    if (isotropic)
        pr = pm = 1/(4*ZATM_PI);
    for (int i = 0; i < 3; ++i) {
        double ext = v.extinction.c[i];
        double scatter = v.r.c[i] + v.m.c[i];
        double single = direct.c[i] * (v.r.c[i]*pr + v.m.c[i]*pm);
        double *t = &state->light.transmittance.c[i];
        double weight = *t * (ext > 0 ? -expm1(-ds*ext)/ext : ds);
        state->light.inscatter.c[i] += weight * (single + diffuse.c[i]*scatter);
        state->feedback.c[i] += weight * scatter;
        *t *= exp(-ds*ext);
    }
}

// Keep quadrature cells fixed across distance queries, clipping only their
// integration lengths. This makes every query a prefix of the same integral.
void zatm_march(zatm_model m, zatm_ray ray, double start, double end,
                bool multiple, bool isotropic, zatm_state *state)
{
    if (end <= start)
        return;
    double length = zatm_exit(m.profile, ray.radius, ray.mu);
    int n = isotropic ? 48 : 128;
    int first = length > 0 ? (int)floor(fmin(1, start/length)*n) : n;
    for (int j = first; j < n; ++j) {
        double left = length*j/n, right = length*(j+1)/n;
        if (left >= end)
            break;
        double ds = fmin(end, right) - fmax(start, left);
        if (ds > 0)
            step(m, ray, (left+right)/2, ds, multiple, isotropic, state);
    }
}

static bool valid_camera(zatm_model m, zatm_camera camera)
{
    return zatm_valid(m) && camera.radius >= m.profile.ground &&
           camera.radius <= 1e8 && fabs(camera.sun_mu) <= 1;
}

// Shift an external camera to the first shell intersection.
static double enter(zatm_profile p, zatm_ray *ray)
{
    if (ray->radius <= p.top)
        return 0;
    if (ray->mu >= zatm_horizon(ray->radius, p.top))
        return INFINITY;
    double b = ray->radius*ray->mu;
    double c = (ray->radius-p.top)*(ray->radius+p.top);
    double root = sqrt(fmax(0, b*b-c));
    double distance = c/(-b+root);
    ray->sun = zatm_clamp((ray->radius*ray->sun + distance*ray->cosine)/p.top, -1, 1);
    ray->radius = p.top;
    ray->mu = zatm_clamp(-root/p.top, -1, 0);
    return distance;
}

static zatm_sample trace(zatm_model m, zatm_camera camera, zatm_ray ray, double d)
{
    zatm_state state = zatm_initial();
    double entry = enter(m.profile, &ray);
    if (entry < d)
        zatm_march(m, ray, 0, d-entry, camera.multiple, false, &state);
    return state.light;
}

bool zatm_trace(zatm_model m, zatm_camera camera, double mu, double azimuth,
                double distance, zatm_sample *out)
{
    if (!valid_camera(m, camera) || !zatm_output(m, out, sizeof *out) ||
        !(fabs(mu) <= 1 && isfinite(azimuth) && isfinite(distance) && distance >= 0))
        return false;
    *out = trace(m, camera, zatm_direction(camera, mu, azimuth), distance);
    return true;
}

static zatm_ray pixel(zatm_model m, zatm_camera camera, size_t x, size_t y,
                      size_t width, size_t height)
{
    double h = zatm_horizon(camera.radius, m.profile.ground);
    double t = 2.0*y/(height-1) - 1;
    double mu = h + t*fabs(t)*(t < 0 ? 1+h : 1-h);
    return zatm_direction(camera, zatm_clamp(mu, -1, 1), ZATM_PI*x/(width-1));
}

bool zatm_skyview(zatm_model m, zatm_camera camera, zatm_grid sky)
{
    if (!valid_camera(m, camera) || !zatm_shape(sky.width, sky.height, 1, sky.capacity) ||
        !zatm_output(m, sky.data, sky.width*sky.height*sizeof *sky.data))
        return false;
    for (size_t y = 0; y < sky.height; ++y)
        for (size_t x = 0; x < sky.width; ++x) {
            zatm_ray ray = pixel(m, camera, x, y, sky.width, sky.height);
            sky.data[y*sky.width+x] = trace(m, camera, ray, INFINITY).inscatter;
        }
    return true;
}

static void column(zatm_model m, zatm_camera camera, zatm_volume fog, size_t x, size_t y)
{
    zatm_state state = zatm_initial();
    zatm_ray ray = pixel(m, camera, x, y, fog.width, fog.height);
    double entry = enter(m.profile, &ray), previous = 0;
    for (size_t z = 0; z < fog.depth; ++z) {
        double t = (double)z/(fog.depth-1);
        double d = fmax(0, fog.distance*t*t-entry);
        zatm_march(m, ray, previous, d, camera.multiple, false, &state);
        fog.data[(z*fog.height+y)*fog.width+x] = state.light;
        previous = d;
    }
}

bool zatm_aerial(zatm_model m, zatm_camera camera, zatm_volume fog)
{
    if (!valid_camera(m, camera) || fog.depth < 2 ||
        !(fog.distance > 0 && isfinite(fog.distance)) ||
        !zatm_shape(fog.width, fog.height, fog.depth, fog.capacity) ||
        !zatm_output(m, fog.data, fog.width*fog.height*fog.depth*sizeof *fog.data))
        return false;
    for (size_t y = 0; y < fog.height; ++y)
        for (size_t x = 0; x < fog.width; ++x)
            column(m, camera, fog, x, y);
    return true;
}
