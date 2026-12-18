/* SPDX-License-Identifier: Apache-2.0 */
#include "zbp_internal.h"

struct ring { double height, radius; };
/* Measured profile, in metres, including the flat base and rounded crown. */
static const struct ring profile[] = {
    {0.0, 0.0252},
    {0.001, 0.02665},
    {0.0037, 0.02738},
    {0.005, 0.0279577},
    {0.01, 0.0303957},
    {0.012, 0.03135},
    {0.015, 0.0327365},
    {0.02, 0.0350617},
    {0.025, 0.0373769},
    {0.03, 0.03965},
    {0.035, 0.0418486},
    {0.037, 0.0427},
    {0.04, 0.0439614},
    {0.045, 0.0460262},
    {0.05, 0.0479838},
    {0.055, 0.0497649},
    {0.058, 0.05072},
    {0.06, 0.0513184},
    {0.065, 0.0527616},
    {0.07, 0.0541193},
    {0.075, 0.0553785},
    {0.08, 0.0565265},
    {0.085, 0.0575505},
    {0.088, 0.0581},
    {0.09, 0.058438},
    {0.095, 0.0591811},
    {0.1, 0.0597694},
    {0.105, 0.0601921},
    {0.11, 0.060438},
    {0.114, 0.0605},
    {0.115, 0.0604978},
    {0.12, 0.0604162},
    {0.125, 0.0601998},
    {0.13, 0.0598254},
    {0.135, 0.05927},
    {0.14, 0.0585233},
    {0.145, 0.0575884},
    {0.15, 0.0564618},
    {0.155, 0.05514},
    {0.16, 0.0536414},
    {0.165, 0.051998},
    {0.17, 0.0502266},
    {0.175, 0.0483443},
    {0.179, 0.04677},
    {0.18, 0.0463659},
    {0.185, 0.0442471},
    {0.19, 0.04201},
    {0.195, 0.0397167},
    {0.2, 0.0374288},
    {0.205, 0.0352084},
    {0.21, 0.0331173},
    {0.211, 0.03272},
    {0.215, 0.0311877},
    {0.22, 0.0293918},
    {0.225, 0.0277367},
    {0.23, 0.026231},
    {0.234, 0.02514},
    {0.235, 0.0248906},
    {0.237, 0.0244494},
    {0.24, 0.0239118},
    {0.245, 0.023256},
    {0.249, 0.02285},
    {0.25, 0.0227574},
    {0.255, 0.0224025},
    {0.26, 0.0222087},
    {0.261, 0.022187},
    {0.265, 0.02215},
    {0.27, 0.0221462},
    {0.274, 0.0222494},
    {0.275, 0.0223071},
    {0.278, 0.02259},
    {0.28, 0.0228662},
    {0.285, 0.0237457},
    {0.29, 0.0248329},
    {0.294, 0.0258},
    {0.295, 0.0260568},
    {0.3, 0.0275222},
    {0.305, 0.0291108},
    {0.31, 0.0305786},
    {0.313, 0.0313},
    {0.315, 0.0316968},
    {0.32, 0.0324323},
    {0.325, 0.0327879},
    {0.327, 0.03282},
    {0.33, 0.0327732},
    {0.335, 0.0323958},
    {0.337, 0.0321},
    {0.34, 0.0315438},
    {0.345, 0.0303923},
    {0.35, 0.02885},
    {0.355, 0.0267847},
    {0.36, 0.0242804},
    {0.362, 0.0232},
    {0.365, 0.0215007},
    {0.37, 0.0182823},
    {0.372, 0.0168},
    {0.375, 0.0142106},
    {0.378, 0.0108},
    {0.38, 0.00622},
    {0.3808, 0.00291},
    {0.381, 0.0},
};

#define RING_COUNT (sizeof(profile) / sizeof(profile[0]))

const double *zbp_pin_inertia(void)
{
    /* Integrate circular sections of the measured profile with linear axial
       density fitted to the supplied mass and COM. Units are kg m². */
    static const double inertia[] = {
        ZBP_PIN_IXX_KG_M2, ZBP_PIN_IYY_KG_M2, ZBP_PIN_IZZ_KG_M2
    };
    return inertia;
}

static vec support_between(const struct zbp_pin_state *pin, vec dir,
                           double from, double to, bool deck)
{
    vec local = unrot(pin->body.q, dir);
    double transverse = hypot(local.x, local.z);
    double best = -INFINITY;
    struct ring support = {0, 0};
    for (size_t i = 0; i < RING_COUNT; ++i) {
        struct ring ring = profile[i];
        if (ring.height < from || ring.height > to) continue;
        double projection = ring.height * local.y + ring.radius * transverse;
        if (projection <= best) continue;
        best = projection;
        support = ring;
    }
    double face = 0;
    if (transverse > 1e-12)
        face = support.radius / transverse;
    /* Within the base face, blend the centre of pressure near upright. */
    if (deck && support.height == 0 && local.y < -0.99)
        face *= fmin(1, transverse / 0.015);
    vec p = v(face * local.x, support.height - ZBP_PIN_COM_Y_M, face * local.z);
    return add(pin->body.pos, rot(pin->body.q, p));
}

vec zbp_pin_support(const struct zbp_pin_state *pin, vec dir)
{
    return support_between(pin, dir, 0, ZBP_PIN_HEIGHT_M, false);
}

void zbp_pin_deck_points(const struct zbp_pin_state *pin, vec points[3])
{
    vec down = v(0,-1,0);
    points[0] = support_between(pin, down, 0, 0.035, true);
    points[1] = support_between(pin, down, 0.037, 0.278, true);
    points[2] = support_between(pin, down, 0.280, ZBP_PIN_HEIGHT_M, true);
}

static void closest_segment(struct ring a, struct ring b, double r, double y,
                            struct ring *closest, double *best)
{
    double dh = b.height - a.height, dr = b.radius - a.radius;
    double t = clamp(((y - a.height)*dh + (r - a.radius)*dr) / (dh*dh + dr*dr), 0, 1);
    struct ring candidate = {a.height + t*dh, a.radius + t*dr};
    double dx = r - candidate.radius, dy = y - candidate.height;
    double d = dx*dx + dy*dy;
    if (d >= *best) return;
    *best = d;
    *closest = candidate;
}

static bool inside_profile(double y, double radial)
{
    if (!range(y, 0, ZBP_PIN_HEIGHT_M)) return false;
    for (size_t i = 1; i < RING_COUNT; ++i) {
        struct ring a = profile[i-1], b = profile[i];
        if (y > b.height) continue;
        double t = (y - a.height) / (b.height - a.height);
        return radial < a.radius + t * (b.radius - a.radius);
    }
    return false;
}

double zbp_pin_sphere(const struct zbp_pin_state *pin, vec centre, vec *point, vec *normal)
{
    vec local = unrot(pin->body.q, sub(centre, pin->body.pos));
    double h = local.y + ZBP_PIN_COM_Y_M, radial = hypot(local.x, local.z);
    struct ring closest = {0, fmin(radial, profile[0].radius)};
    double delta = radial - closest.radius;
    double best = h*h + delta*delta;
    for (size_t i = 1; i < RING_COUNT; ++i)
        closest_segment(profile[i-1], profile[i], radial, h, &closest, &best);
    vec meridian = unit_or(v(local.x,0,local.z), v(1,0,0));
    vec surface = add(scale(meridian, closest.radius), v(0,closest.height-ZBP_PIN_COM_Y_M,0));
    bool inside = inside_profile(h, radial);
    vec direction = unit_or(scale(sub(local, surface), inside ? -1 : 1), meridian);
    *point = add(pin->body.pos, rot(pin->body.q, surface));
    *normal = rot(pin->body.q, direction);
    return inside ? -sqrt(best) : sqrt(best);
}

/* Overlapping spheres fit inside the meridian. Their envelope supplies
   contact candidates and preserves the gap around each tapered neck. */
static const struct ring lobes[] = {
    {0.026, 0.026}, {0.050, 0.040}, {0.079, 0.052}, {0.112, 0.060},
    {0.141, 0.056}, {0.165, 0.047}, {0.195, 0.033}, {0.223, 0.025},
    {0.255, 0.021}, {0.280, 0.021}, {0.307, 0.026},
    {0.333, 0.030}, {0.354, 0.024}, {0.367, 0.013}
};

static double lobe_contacts(const struct zbp_pin_state *sampled,
                             const struct zbp_pin_state *surface, vec *point, vec *normal)
{
    vec up = rot(sampled->body.q, v(0,1,0));
    double nearest = 1;
    for (size_t i = 0; i < sizeof(lobes) / sizeof(lobes[0]); ++i) {
        vec centre = add(sampled->body.pos, scale(up, lobes[i].height - ZBP_PIN_COM_Y_M));
        if (norm(sub(centre, surface->body.pos)) > lobes[i].radius + 0.25) continue;
        vec p, n;
        double separation = zbp_pin_sphere(surface, centre, &p, &n) - lobes[i].radius;
        if (separation >= nearest) continue;
        nearest = separation;
        *point = p;
        *normal = n;
    }
    return nearest;
}

double zbp_pin_pair(const struct zbp_pin_state *a, const struct zbp_pin_state *b,
                    vec *point, vec *normal)
{
    /* Reject separated bounds before visiting the meridians. */
    vec up_a = rot(a->body.q, v(0,1,0));
    vec up_b = rot(b->body.q, v(0,1,0));
    vec ca = add(a->body.pos, scale(up_a, 0.0445));
    vec cb = add(b->body.pos, scale(up_b, 0.0445));
    vec d = sub(ca, cb);
    if (dot(d,d) > 0.386*0.386) return 1;

    /* Reject when the two full meridians separate along the centre
       direction, before testing the tapered portions individually. */
    vec n = unit_or(d, v(1,0,0));
    vec pa = zbp_pin_support(a, scale(n,-1));
    vec pb = zbp_pin_support(b, n);
    if (dot(sub(pa,pb), n) > 0) return 1;

    vec p2, n2;
    double ab = lobe_contacts(a, b, point, normal);
    double ba = lobe_contacts(b, a, &p2, &n2);
    if (ba >= ab) return ab;
    *point = p2;
    *normal = scale(n2, -1);
    return ba;
}
