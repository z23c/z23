/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <float.h>

double zrp_norm(zs_vec v)
{
    return hypot(hypot(v.x, v.z), v.y);
}

zs_vec zrp_sub(zs_vec a, zs_vec b)
{
    return (zs_vec){a.x - b.x, a.y - b.y, a.z - b.z};
}

bool zrp_valid_segment(const zrp_network *n, size_t id)
{
    return n && n->segment_count <= ZRP_MAX_SEGMENTS && id < n->segment_count;
}

bool zrp_valid_train(const zrp_network *n, size_t id)
{
    return n && id < ZRP_MAX_TRAINS && n->trains[id].active;
}

bool zrp_valid_location(const zrp_network *n, zrp_location p)
{
    return zrp_valid_segment(n, p.segment) && isfinite(p.s) &&
           p.s >= 0 && p.s <= n->segments[p.segment].length;
}

enum zcontract_err zrp_init(zrp_network *n)
{
    if (!n) return ZCONTRACT_INVALID_ARG;
    *n = (zrp_network){0};
    return ZCONTRACT_OK;
}

static bool frozen(const zrp_network *n)
{
    for (size_t i = 0; i < ZRP_MAX_TRAINS; ++i)
        if (n->trains[i].active) return true;
    return false;
}

/* Test where either horizontal component of the quadratic tangent vanishes. */
static bool regular_root(zs_curve curve, double mid, double root, double floor)
{
    if (fabs(root) >= 0.5) return true;
    zs_sample s = zs_eval(curve, mid + root);
    return s.ok && hypot(s.d1.x, s.d1.z) > floor;
}

static double endpoint_tangent(double d1, double d2, double d3, double sign)
{
    return d1 + sign * 0.5 * d2 + 0.125 * d3;
}

static double horizontal_at_end(zs_sample s, double sign)
{
    return hypot(endpoint_tangent(s.d1.x, s.d2.x, s.d3.x, sign),
                 endpoint_tangent(s.d1.z, s.d2.z, s.d3.z, sign));
}

static bool regular_span(zs_curve curve, size_t span)
{
    double mid = (double)span + 0.5;
    zs_sample s = zs_eval(curve, mid);
    if (!s.ok) return false;
    bool x = fabs(s.d1.x) + fabs(s.d2.x) + fabs(s.d3.x) >=
             fabs(s.d1.z) + fabs(s.d2.z) + fabs(s.d3.z);
    double a = (x ? s.d3.x : s.d3.z) * 0.5;
    double b = x ? s.d2.x : s.d2.z;
    double c = x ? s.d1.x : s.d1.z;
    double scale = fmax(fabs(a), fmax(fabs(b), fabs(c)));
    if (!(scale > 0) || !isfinite(scale)) return false;
    double floor = scale * 1e-10;
    if (!(horizontal_at_end(s, -1) > floor) || !(horizontal_at_end(s, 1) > floor))
        return false;
    a /= scale;
    b /= scale;
    c /= scale;
    if (a == 0) return b == 0 || regular_root(curve, mid, -c / b, floor);
    double disc = b * b - 4 * a * c;
    if (disc < 0) return true;
    double q = -0.5 * (b + copysign(sqrt(disc), b));
    return regular_root(curve, mid, q / a, floor) &&
           (q == 0 || regular_root(curve, mid, c / q, floor));
}

static bool valid_spec(zrp_segment_spec s)
{
    return !s.curve.closed && !s.curve.weights &&
           isfinite(s.max_speed_mps) && s.max_speed_mps > 0 &&
           s.max_speed_mps <= ZRP_MAX_SPEED &&
           isfinite(s.gauge_m) && s.gauge_m >= 0 &&
           isfinite(s.cant_scale_m) && s.cant_scale_m >= 0 &&
           s.blocks > 0 && s.blocks <= ZRP_MAX_BLOCKS;
}

enum zcontract_err zrp_add_segment(zrp_network *n, zrp_segment_spec spec, size_t *id)
{
    if (!n || !id || !valid_spec(spec)) return ZCONTRACT_INVALID_ARG;
    if (n->segment_count >= ZRP_MAX_SEGMENTS || spec.curve.count > ZRP_LUT_NODES + 2)
        return ZCONTRACT_CAPACITY;
    if (frozen(n)) return ZCONTRACT_DENIED;
    size_t spans = zs_spans(spec.curve);
    if (!spans) return ZCONTRACT_INVALID_ARG;
    if (spans >= ZRP_LUT_NODES) return ZCONTRACT_CAPACITY;
    for (size_t i = 0; i < spans; ++i)
        if (!regular_span(spec.curve, i)) return ZCONTRACT_INVALID_ARG;
    if (spec.gauge_m == 0) spec.gauge_m = ZRP_STANDARD_GAUGE;
    zrp_segment candidate = {.spec = spec, .previous = ZRP_NONE,
                             .turnout = {{ZRP_NONE, ZRP_NONE}, ZRP_MAIN}};
    zs_table lut = zs_build(spec.curve, candidate.nodes, ZRP_LUT_NODES, ZRP_ARC_TOL);
    if (!lut.count) return ZCONTRACT_CAPACITY;
    candidate.node_count = lut.count;
    candidate.length = lut.nodes[lut.count - 1].s;
    if (candidate.length < 0.1 * spec.blocks || candidate.length > ZRP_MAX_LENGTH)
        return ZCONTRACT_OUT_OF_RANGE;
    n->segments[n->segment_count] = candidate;
    *id = n->segment_count++;
    return ZCONTRACT_OK;
}

enum zcontract_err zrp_sample(const zrp_network *n, zrp_location p, zrp_track_pose *out)
{
    if (!out || !zrp_valid_location(n, p)) return ZCONTRACT_INVALID_ARG;
    const zrp_segment *seg = &n->segments[p.segment];
    zs_table lut = {seg->spec.curve, seg->nodes, seg->node_count, ZRP_ARC_TOL};
    zs_sample s = zs_eval(lut.curve, zs_inverse(lut, p.s));
    if (!s.ok) return ZCONTRACT_INVALID_ARG;
    zs_frame level = zs_start(s.d1, (zs_vec){0, 1, 0});
    double speed = zrp_norm(s.d1);
    double kappa = zs_curvature(s);
    double lateral = (level.binormal.x * s.d2.x + level.binormal.z * s.d2.z) / speed / speed;
    if (!level.ok || !isfinite(kappa) || !isfinite(lateral)) return ZCONTRACT_INVALID_ARG;
    double sign = copysign(1, lateral);
    double scale = seg->spec.cant_scale_m;
    double lateral_limit = scale > DBL_MIN ? 0.35 / scale : DBL_MAX;
    double cant = fabs(lateral) > lateral_limit ? sign * 0.35 : lateral * scale;
    double c = cos(cant), r = sin(cant);
    zs_vec up = {level.normal.x * c + level.binormal.x * r,
                 level.normal.y * c + level.binormal.y * r,
                 level.normal.z * c + level.binormal.z * r};
    zs_frame banked = zs_start(level.tangent, up);
    *out = (zrp_track_pose){s.p, banked.tangent, banked.normal, banked.binormal, kappa, cant};
    return ZCONTRACT_OK;
}

static bool joinable(const zrp_network *n, size_t from, size_t to)
{
    if (!zrp_valid_segment(n, to)) return false;
    const zrp_segment *a = &n->segments[from], *b = &n->segments[to];
    if (b->previous != ZRP_NONE || a->spec.gauge_m != b->spec.gauge_m) return false;
    zrp_track_pose end, start;
    return zrp_sample(n, (zrp_location){from, a->length}, &end) == ZCONTRACT_OK &&
           zrp_sample(n, (zrp_location){to, 0}, &start) == ZCONTRACT_OK &&
           zrp_norm(zrp_sub(end.position, start.position)) <= 1e-6 &&
           zrp_norm(zrp_sub(end.forward, start.forward)) <= 1e-6;
}

static bool open_exit(const zrp_network *n, size_t from)
{
    return zrp_valid_segment(n, from) && n->segments[from].turnout.target[ZRP_MAIN] == ZRP_NONE;
}

enum zcontract_err zrp_connect(zrp_network *n, size_t from, size_t to)
{
    if (!open_exit(n, from) || !joinable(n, from, to)) return ZCONTRACT_INVALID_ARG;
    if (frozen(n)) return ZCONTRACT_DENIED;
    n->segments[from].turnout.target[ZRP_MAIN] = to;
    n->segments[to].previous = from;
    return ZCONTRACT_OK;
}

enum zcontract_err zrp_add_switch(zrp_network *n, size_t stem, size_t main, size_t diverging)
{
    if (main == diverging || !open_exit(n, stem) ||
        !joinable(n, stem, main) || !joinable(n, stem, diverging))
        return ZCONTRACT_INVALID_ARG;
    if (frozen(n)) return ZCONTRACT_DENIED;
    n->segments[stem].turnout = (zrp_switch){{main, diverging}, ZRP_MAIN};
    n->segments[main].previous = stem;
    n->segments[diverging].previous = stem;
    return ZCONTRACT_OK;
}

enum zcontract_err zrp_set_switch(zrp_network *n, size_t stem, zrp_branch branch)
{
    if (!zrp_valid_segment(n, stem) || (branch != ZRP_MAIN && branch != ZRP_DIVERGING))
        return ZCONTRACT_INVALID_ARG;
    zrp_segment *seg = &n->segments[stem];
    zrp_switch *sw = &seg->turnout;
    if (sw->target[ZRP_DIVERGING] == ZRP_NONE) return ZCONTRACT_INVALID_ARG;
    if (sw->selected == branch) return ZCONTRACT_OK;
    if (seg->owner[seg->spec.blocks - 1] || n->segments[sw->target[ZRP_MAIN]].owner[0] ||
        n->segments[sw->target[ZRP_DIVERGING]].owner[0])
        return ZCONTRACT_DENIED;
    sw->selected = branch;
    return ZCONTRACT_OK;
}
