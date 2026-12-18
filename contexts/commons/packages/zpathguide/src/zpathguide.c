/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpathguide/zpathguide.h"
#include <float.h>
#include <math.h>
#include <string.h>

static const double tau = 6.28318530717958647693;
static const double floor_mass = 0.03125;

static bool unit(double x)
{
    return x >= 0 && x <= 1;
}

static bool finite_vec(zpg_vec p)
{
    return isfinite(p.x) && isfinite(p.y) && isfinite(p.z);
}

zpg_vec zpg_direction(zpg_uv uv)
{
    if (!unit(uv.u) || !unit(uv.v)) return (zpg_vec){0};
    double z = 2 * uv.u - 1;
    double r = sqrt((1 - z) * (1 + z));
    double phi = uv.v == 1 ? 0 : tau * uv.v;
    return (zpg_vec){r * cos(phi), r * sin(phi), z};
}

zpg_uv zpg_coords(zpg_vec d)
{
    if (!finite_vec(d)) return (zpg_uv){-1, -1};
    double m = fmax(fabs(d.x), fmax(fabs(d.y), fabs(d.z)));
    if (!m) return (zpg_uv){-1, -1};
    double x = d.x / m, y = d.y / m, z = d.z / m;
    double v = x == 0 && y == 0 ? 0 : atan2(y, x) / tau;
    if (v < 0) v += 1;
    return (zpg_uv){0.5 * (1 + z / sqrt(x*x + y*y + z*z)), v == 1 ? 0 : v};
}

static double component(zpg_vec v, unsigned axis)
{
    return axis == 0 ? v.x : axis == 1 ? v.y : v.z;
}

static bool inside(zpg_vec a, zpg_vec p, zpg_vec b)
{
    return a.x <= p.x && p.x <= b.x && a.y <= p.y &&
           p.y <= b.y && a.z <= p.z && p.z <= b.z;
}

bool zpg_init(zpg_guide *g, zpg_vec lo, zpg_vec hi, uint64_t threshold)
{
    if (!g || !finite_vec(lo) || !finite_vec(hi) || !inside(lo, lo, hi)) return false;
    memset(g, 0, sizeof *g);
    g->threshold = threshold;
    g->used = 1;
    g->room[0].lo = lo;
    g->room[0].hi = hi;
    g->room[0].tree[0].used = g->room[0].tree[1].used = 1;
    return true;
}

static bool valid(const zpg_guide *g)
{
    return g && g->used && g->used <= ZPG_SPACE && g->frozen <= 1;
}

static unsigned locate(const zpg_guide *g, zpg_vec p)
{
    if (!valid(g) || !inside(g->room[0].lo, p, g->room[0].hi)) return ZPG_SPACE;
    unsigned i = 0;
    while (g->room[i].first) {
        unsigned a = g->room[i].axis;
        i = g->room[i].first;
        if (component(p, a) >= component(g->room[i].hi, a)) ++i;
    }
    return i;
}

static unsigned quadrant(zpg_uv *uv)
{
    unsigned x = uv->u >= 0.5, y = uv->v >= 0.5;
    uv->u = 2 * uv->u - x;
    uv->v = 2 * uv->v - y;
    return x + 2*y;
}

static void refine(zpg_tree *t, zpg_node *n)
{
    if (t->used + 4 > ZPG_QUADS || n->flux < t->node[0].flux * 0.01 ||
        n->flux < DBL_MIN * 4) return;
    n->first = t->used;
    for (unsigned k = 0; k < 4; ++k)
        t->node[t->used++] = (zpg_node){n->flux * 0.25, 0};
}

bool zpg_splat(zpg_guide *g, zpg_vec pos, zpg_vec dir, double flux)
{
    unsigned i = locate(g, pos);
    zpg_uv uv = zpg_coords(dir);
    if (i == ZPG_SPACE || uv.u < 0 || !isfinite(flux) || flux < 0) return false;
    zpg_room *r = &g->room[i];
    zpg_tree *t = &r->tree[1 - g->frozen];
    zpg_node *n = t->node;
    if (r->count == UINT64_MAX || flux > DBL_MAX / 4 - n->flux) return false;
    ++r->count;
    if (flux == 0) return true;
    for (unsigned depth = 0; ; ++depth) {
        bool leaf = !n->first;
        if (leaf && depth < ZPG_DEPTH) refine(t, n);
        n->flux += flux;
        if (!n->first) break;
        n = &t->node[n->first + quadrant(&uv)];
        if (leaf) {
            n->flux += flux;
            break;
        }
    }
    return true;
}

static void divide(zpg_guide *g, zpg_room *r)
{
    double longest = 0, cut = 0;
    unsigned axis = 0;
    for (unsigned a = 0; a < 3; ++a) {
        double l = component(r->lo, a), h = component(r->hi, a);
        double mid = l * 0.5 + h * 0.5;
        if (mid > l && mid < h && h * 0.5 - l * 0.5 > longest) {
            longest = h * 0.5 - l * 0.5;
            axis = a;
            cut = mid;
        }
    }
    if (!longest) return;
    zpg_room *left = &g->room[g->used], *right = left + 1;
    *left = *right = *r;
    double *upper[] = {&left->hi.x, &left->hi.y, &left->hi.z};
    double *lower[] = {&right->lo.x, &right->lo.y, &right->lo.z};
    *upper[axis] = *lower[axis] = cut;
    r->axis = axis;
    r->first = g->used;
    g->used += 2;
}

bool zpg_commit(zpg_guide *g)
{
    if (!valid(g)) return false;
    unsigned end = g->used;
    g->frozen ^= 1;
    for (unsigned i = 0; i < end; ++i) {
        zpg_room *r = &g->room[i];
        if (r->first) continue;
        zpg_tree *next = &r->tree[1 - g->frozen];
        *next = r->tree[g->frozen];
        for (unsigned k = 0; k < next->used; ++k) next->node[k].flux = 0;
        bool split = r->count > g->threshold;
        r->count = 0;
        if (split && g->used + 2 <= ZPG_SPACE) divide(g, r);
    }
    return true;
}

/* Each split picks a column then a row within that column. */
static double column(const zpg_node *c, unsigned x)
{
    return c[x].flux + c[x + 2].flux;
}

double zpg_pdf(const zpg_guide *g, zpg_vec pos, zpg_vec dir)
{
    unsigned i = locate(g, pos);
    zpg_uv uv = zpg_coords(dir);
    if (i == ZPG_SPACE || uv.u < 0) return 0;
    const zpg_tree *t = &g->room[i].tree[g->frozen];
    const zpg_node *n = t->node;
    double density = 1;
    while (n->first && n->flux > 0) {
        const zpg_node *c = &t->node[n->first];
        n = c + quadrant(&uv);
        density *= 4 * (n->flux / (column(c, 0) + column(c, 1)));
    }
    return (floor_mass + (1 - floor_mass) * density) / (2 * tau);
}

static unsigned pick(double *x, double a, double b)
{
    double p = a / (a + b);
    if (*x < p) {
        *x = fmin(nextafter(1.0, 0.0), *x / p);
        return 0;
    }
    *x = fmin(nextafter(1.0, 0.0), (*x - p) / (1 - p));
    return 1;
}

static double interior(double low, double width, double x)
{
    double point = low + width * x;
    if (point <= low) return low + 0x1p-50;
    if (point >= low + width) return low + width - 0x1p-50;
    return point;
}

zpg_sample_result zpg_sample(const zpg_guide *g, zpg_vec pos, zpg_uv random)
{
    unsigned i = locate(g, pos);
    if (i == ZPG_SPACE || !unit(random.u) || !unit(random.v) ||
        random.u == 1 || random.v == 1) return (zpg_sample_result){0};
    const zpg_tree *t = &g->room[i].tree[g->frozen];
    const zpg_node *n = t->node;
    double u = 0, v = 0, width = 1;
    if (pick(&random.u, floor_mass, 1 - floor_mass)) {
        while (n->first && n->flux > 0) {
            const zpg_node *c = &t->node[n->first];
            unsigned x = pick(&random.u, column(c, 0), column(c, 1));
            unsigned y = pick(&random.v, c[x].flux, c[x + 2].flux);
            n = c + x + 2*y;
            width *= 0.5;
            u += x * width;
            v += y * width;
        }
    }
    zpg_vec w = zpg_direction((zpg_uv){interior(u, width, random.u),
                                        interior(v, width, random.v)});
    return (zpg_sample_result){w, zpg_pdf(g, pos, w)};
}

zpg_choice zpg_select(double chance, double random)
{
    if (!unit(chance) || !unit(random) || random == 1) return ZPG_INVALID;
    return random < chance ? ZPG_GUIDE : ZPG_BSDF;
}

static bool density_ok(double x)
{
    return isfinite(x) && x >= 0;
}

double zpg_weight(zpg_choice choice, double chance, double guide, double bsdf)
{
    if (!unit(chance) || !density_ok(guide) || !density_ok(bsdf))
        return 0;
    if (choice != ZPG_GUIDE && choice != ZPG_BSDF) return 0;
    if (!chance || !guide) return choice == ZPG_BSDF && chance < 1 && bsdf > 0;
    if (chance == 1 || !bsdf) return choice == ZPG_GUIDE;
    int eg, eb, eq, er;
    double a = frexp(guide, &eg) * frexp(chance, &eq);
    double b = frexp(bsdf, &eb) * frexp(1 - chance, &er);
    int shift = (eg + eq) - (eb + er);
    if (shift < 0) a = ldexp(a, shift);
    else b = ldexp(b, -shift);
    return (choice == ZPG_GUIDE ? a : b) / (a + b);
}

static uint64_t mix(uint64_t h, uint64_t word)
{
    return (h ^ word) * UINT64_C(1099511628211);
}

static uint64_t bits(double x)
{
    uint64_t word;
    static_assert(sizeof word == sizeof x);
    memcpy(&word, &x, sizeof word);
    return word;
}

uint64_t zpg_digest(const zpg_guide *g)
{
    if (!valid(g)) return 0;
    uint64_t h = mix(UINT64_C(14695981039346656037), g->threshold);
    h = mix(mix(h, g->used), g->frozen);
    for (unsigned i = 0; i < g->used; ++i) {
        const zpg_room *r = &g->room[i];
        for (unsigned a = 0; a < 3; ++a) {
            h = mix(h, bits(component(r->lo, a)));
            h = mix(h, bits(component(r->hi, a)));
        }
        h = mix(mix(mix(h, r->first), r->axis), r->count);
        if (r->first) continue;
        for (unsigned b = 0; b < 2; ++b) {
            const zpg_tree *t = &r->tree[b];
            h = mix(h, t->used);
            for (unsigned j = 0; j < t->used; ++j)
                h = mix(mix(h, t->node[j].first), bits(t->node[j].flux));
        }
    }
    return h;
}
