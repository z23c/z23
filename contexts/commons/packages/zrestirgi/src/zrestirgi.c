#include "zrestirgi/zrestirgi.h"
#include <math.h>

static bool nonnegative(double x)
{
    return isfinite(x) && x >= 0;
}

static bool positive(double x)
{
    return isfinite(x) && x > 0;
}

static double dot(zgi_vec a, zgi_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static bool unit(zgi_vec v)
{
    return fabs(dot(v, v) - 1) <= 1e-10;
}

static bool sample_ok(zgi_sample y)
{
    return isfinite(y.point.x) && isfinite(y.point.y) && isfinite(y.point.z)
        && unit(y.normal) && nonnegative(y.radiance);
}

static bool valid(const zgi_reservoir *r)
{
    if (!r || !nonnegative(r->w_sum)) return false;
    if (!r->w_sum) return r->W == 0 && r->p_hat == 0;
    return r->M && positive(r->p_hat) && positive(r->W) && sample_ok(r->y)
        && r->W == r->w_sum / (double)r->M / r->p_hat;
}

static bool stream(zgi_reservoir *r, zgi_sample s, double target,
                   double w, uint64_t m, double u)
{
    if (!nonnegative(w) || !nonnegative(u) || u >= 1 || m > UINT64_MAX-r->M)
        return false;
    double sum = r->w_sum + w;
    if (!isfinite(sum)) return false;
    if (w > 0 && (!r->w_sum || u < w / sum)) {
        r->y = s;
        r->p_hat = target;
    }
    r->w_sum = sum;
    r->M += m;
    r->W = sum ? sum / (double)r->M / r->p_hat : 0;
    return !sum || positive(r->W);
}

bool zgi_update(zgi_reservoir *r, const zgi_sample *s, double target,
                double pdf, double u)
{
    if (!valid(r) || !s || s == &r->y || !sample_ok(*s)
        || !nonnegative(target) || !positive(pdf)) return false;
    zgi_reservoir next = *r;
    double w = target / pdf;
    if (target && !w) return false;
    if (!stream(&next, *s, target, w, 1, u)) return false;
    *r = next;
    return true;
}

static bool geometry(zgi_vec p, zgi_sample y, double *d2, double *cosine)
{
    zgi_vec v = {p.x-y.point.x, p.y-y.point.y, p.z-y.point.z};
    *d2 = dot(v, v);
    if (!positive(*d2)) return false;
    *cosine = fabs(dot(v, y.normal)) / sqrt(*d2);
    return isfinite(*cosine) && *cosine > 1e-10;
}

bool zgi_shift(zgi_vec q, zgi_vec r, zgi_sample y, double limit, double *J)
{
    double dq, dr, cq, cr;
    if (!J || !sample_ok(y) || !isfinite(limit) || limit < 1
        || !geometry(q, y, &dq, &cq) || !geometry(r, y, &dr, &cr))
        return false;
    double j = (cr / cq) * (dq / dr);
    if (!positive(j)) return false;
    *J = j > limit ? limit : j < 1/limit ? 1/limit : j;
    return true;
}

static bool pair_ok(const zgi_pair *p, const zgi_reservoir *base,
                    const zgi_reservoir *dst)
{
    return p->source != dst && p->source != base && valid(p->source)
        && p->source->M && nonnegative(p->here) && nonnegative(p->there)
        && positive(p->J_source) && positive(p->J_base)
        && nonnegative(p->u) && p->u < 1;
}

/* Split canonical confidence across pairs in proportion to source count.
   Convert both target functions to source solid angle before balancing. */
static bool balance(double canonical, double source, double J, double ratio,
                    bool take_source, double *share)
{
    double a = canonical * J * ratio;
    double sum = a + source;
    if (!positive(sum) || (canonical && !a)) return false;
    *share = (take_source ? source : a) / sum;
    return true;
}

static bool merge_pair(zgi_reservoir *out, const zgi_reservoir *base,
                       const zgi_pair *p, uint64_t neighbors, double *defense)
{
    const zgi_reservoir *s = p->source;
    double ratio = (double)base->M / (double)neighbors;
    double fraction = (double)s->M / (double)neighbors;
    double share, w = 0;
    if (base->W) {
        if (!balance(base->p_hat, p->there, p->J_base, ratio, false, &share))
            return false;
        *defense += fraction * share;
    }
    if (s->W && p->here) {
        if (!balance(p->here, s->p_hat, p->J_source, ratio, true, &share))
            return false;
        w = fraction * share * p->here * s->W * p->J_source
            * (double)(neighbors + base->M);
        if (!positive(w)) return false;
    }
    return stream(out, s->y, p->here, w, s->M, p->u);
}

static bool reuse_ok(const zgi_reservoir *dst, const zgi_reservoir *base)
{
    return dst && dst != base && valid(base) && base->M;
}

bool zgi_spatial(zgi_reservoir *dst, const zgi_reservoir *base,
                 const zgi_pair *pairs, size_t count)
{
    if (!reuse_ok(dst, base) || (!pairs && count))
        return false;
    if (!count) {
        *dst = *base;
        return true;
    }
    uint64_t total = base->M;
    for (size_t i = 0; i < count; ++i) {
        if (!pair_ok(&pairs[i], base, dst)
            || pairs[i].source->M > UINT64_MAX-total) return false;
        total += pairs[i].source->M;
    }
    zgi_reservoir out = {0};
    double defense = 0;
    for (size_t i = 0; i < count; ++i)
        if (!merge_pair(&out, base, &pairs[i], total-base->M, &defense))
            return false;
    double w = defense * base->p_hat * base->W * (double)total;
    if (base->W && !positive(w)) return false;
    if (!stream(&out, base->y, base->p_hat, w, base->M, pairs[0].u))
        return false;
    *dst = out;
    return true;
}

static bool surface_ok(zgi_surface s)
{
    return positive(s.depth) && unit(s.normal);
}

static bool compatible(zgi_surface now, zgi_surface past, double tolerance, double cosine)
{
    return surface_ok(now) && surface_ok(past) && nonnegative(tolerance)
        && fabs(cosine) <= 1 && fabs(now.depth-past.depth) <= tolerance
        && dot(now.normal, past.normal) >= cosine;
}

bool zgi_temporal(zgi_reservoir *dst, const zgi_reservoir *base,
                  const zgi_pair *history, uint64_t M_max,
                  zgi_surface now, zgi_surface past,
                  double depth_tolerance, double min_cosine)
{
    if (!reuse_ok(dst, base) || !history || !M_max
        || !pair_ok(history, base, dst)) return false;
    if (!compatible(now, past, depth_tolerance, min_cosine)) return false;
    zgi_reservoir old = *history->source;
    if (old.M > M_max) {
        old.w_sum *= (double)M_max / (double)old.M;
        old.M = M_max;
        if (old.W && !old.w_sum) return false;
        if (old.w_sum) old.W = old.w_sum / (double)old.M / old.p_hat;
    }
    zgi_pair pair = *history;
    pair.source = &old;
    return zgi_spatial(dst, base, &pair, 1);
}
