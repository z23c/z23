/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "eye_internal.h"

double zes_sag(double r, double curvature)
{
    return r*r/(curvature + sqrt((curvature-r)*(curvature+r)));
}

static double snell_cos(double cosine, double eta)
{
    return sqrt(1.0 - eta*eta*(1.0-cosine*cosine));
}

double zes_fresnel(double cosine, double ior)
{
    double cos_t = snell_cos(cosine, 1.0/ior);
    double s = (cosine-ior*cos_t)/(cosine+ior*cos_t);
    double p = (ior*cosine-cos_t)/(ior*cosine+cos_t);
    return 0.5*(s*s + p*p);
}

/* Isotropic GGX with height-correlated Smith visibility and exact Fresnel.
 * Perceptual roughness is squared, as in the base material evaluator. */
double zes_specular(zrc_vec3 n, zrc_vec3 v, zrc_vec3 l, double ior, double rough)
{
    double nv = zes_clamp01(zes_dot(n, v)), nl = zes_clamp01(zes_dot(n, l));
    if (nv == 0 || nl == 0)
        return 0;
    zrc_vec3 h = zes_unit(zes_add(v, l));
    zrc_vec3 cross = zes_cross(n, h);
    double alpha = rough*rough, a2 = alpha*alpha;
    double nh = zes_clamp01(zes_dot(n, h));
    double q = zes_dot(cross, cross) + a2*nh*nh;
    double gv = hypot(nv, alpha*sqrt(1.0-nv*nv));
    double gl = hypot(nl, alpha*sqrt(1.0-nl*nl));
    double visibility_cosine = 0.5/(gv + (nv/nl)*gl);
    return zes_fresnel(zes_clamp01(zes_dot(v, h)), ior) *
           (a2/(ZES_PI*q*q))*visibility_cosine;
}

static zrc_vec3 refract_in(zrc_vec3 n, zrc_vec3 exterior, double cosine, double eta)
{
    return zes_add(zes_scale(exterior, -eta),
                   zes_scale(n, eta*cosine-snell_cos(cosine, eta)));
}

static void illuminate(const zes_material *m, const zes_sample *s, zes_optics *o)
{
    double mu = zes_clamp01(zes_dot(s->eye_forward, s->light_dir));
    double eta = 1.0/m->cornea_ior;
    zrc_vec3 bitangent = zes_cross(s->eye_forward, s->eye_right);
    /* A representative ray enters on the lit side of the cap, where even
     * a light tangent to the apex can transmit. Project it onto the iris. */
    double ex = 0.30*zes_dot(s->light_dir, s->eye_right);
    double ey = 0.30*zes_dot(s->light_dir, bitangent);
    zrc_vec3 entry = zes_add(zes_scale(s->eye_right, ex), zes_scale(bitangent, ey));
    double radius = m->iris_radius_m*hypot(ex, ey);
    double slope = radius/m->cornea_radius_m;
    zrc_vec3 n = zes_add(zes_scale(entry, m->iris_radius_m/m->cornea_radius_m),
                         zes_scale(s->eye_forward, sqrt(1.0-slope*slope)));
    double incidence = zes_clamp01(zes_dot(n, s->light_dir));
    if (incidence == 0)
        return;
    double transmission = 1.0-zes_fresnel(incidence, m->cornea_ior);
    o->iris_light = transmission*mu;
    zrc_vec3 ray = refract_in(n, s->light_dir, incidence, eta);
    double axial = -zes_dot(ray, s->eye_forward);
    if (axial <= 0)
        return;
    double height = (m->iris_depth_m-zes_sag(radius, m->cornea_radius_m))/m->iris_radius_m;
    double dx = (o->x-ex)*axial - height*zes_dot(ray, s->eye_right);
    double dy = (o->y-ey)*axial - height*zes_dot(ray, bitangent);
    /* Paraxial convergence narrows the footprint in proportion to cap power. */
    double convergence = (1.0-eta)*m->iris_depth_m/m->cornea_radius_m;
    double width = axial*(1.0-convergence);
    double width2 = width*width;
    double footprint = width2/(width2 + 3.0*(dx*dx+dy*dy));
    o->caustic = transmission*convergence*(1.0-mu*mu)*footprint;
    o->iris_light += o->caustic;
}

zes_optics zes_trace(const zes_material *m, const zes_sample *s)
{
    zes_optics o = {.normal = s->normal, .x = s->x, .y = s->y};
    double radius = hypot(s->x, s->y);
    double inner = 1.0-0.5*m->limbus_width, outer = 1.0+0.5*m->limbus_width;
    o.coverage = 1.0-zes_smooth(inner, outer, radius);
    if (o.coverage == 0)
        return o;

    double height = m->iris_depth_m - zes_sag(radius*m->iris_radius_m, m->cornea_radius_m);
    double xr = s->x*m->iris_radius_m/m->cornea_radius_m;
    double yr = s->y*m->iris_radius_m/m->cornea_radius_m;
    zrc_vec3 bitangent = zes_cross(s->eye_forward, s->eye_right);
    zrc_vec3 radial = zes_add(zes_scale(s->eye_right, xr), zes_scale(bitangent, yr));
    o.normal = zes_unit(zes_add(radial, zes_scale(s->eye_forward, sqrt(1.0-xr*xr-yr*yr))));
    double nv = zes_clamp01(zes_dot(o.normal, s->view_dir));
    o.fresnel = zes_fresnel(nv, m->cornea_ior);
    o.specular = zes_specular(o.normal, s->view_dir, s->light_dir,
                             m->cornea_ior, m->cornea_roughness);
    if (nv == 0)
        return o;
    zrc_vec3 ray = refract_in(o.normal, s->view_dir, nv, 1.0/m->cornea_ior);
    double axial = -zes_dot(ray, s->eye_forward);
    if (axial <= 0)
        return o;

    /* Reject intersections beyond the blending ring before dividing by
     * a small axial component. Edge misses go straight to the sclera. */
    double x = s->x*axial + (height/m->iris_radius_m)*zes_dot(ray, s->eye_right);
    double y = s->y*axial + (height/m->iris_radius_m)*zes_dot(ray, bitangent);
    if (hypot(x, y) >= outer*axial)
        return o;
    o.x = x/axial;
    o.y = y/axial;
    o.iris_hit = true;
    illuminate(m, s, &o);
    return o;
}
