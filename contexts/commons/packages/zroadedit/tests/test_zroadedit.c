/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zroadedit/zroadedit.h"

typedef struct {
    zre_network net;
    zre_node nodes[8];
    zre_segment segments[8];
    zre_history_entry history[20];
} fixture;

static void init(fixture *f, size_t nodes, size_t segments, size_t history)
{
    memset(f, 0, sizeof *f);
    assert(zre_init(&f->net, f->nodes, nodes, f->segments, segments, f->history, history));
}

static zre_id node(zre_network *net, double x, double y, double z)
{
    zre_id id;
    assert(zre_add_node(net, (zre_vec){x, y, z}, &id));
    return id;
}

static zre_id straight(zre_network *net, zre_id a, zre_id b, zre_template kind)
{
    zre_vec p = zre_find_node(net, a)->pos_xyz, q = zre_find_node(net, b)->pos_xyz;
    zre_vec t = {q.x-p.x, q.y-p.y, q.z-p.z};
    zre_id id;
    assert(zre_connect(net, a, b, t, t, kind, &id));
    return id;
}

static zre_report summary(const zre_network *net)
{
    zre_report result;
    zre_diagnostic diagnostic;
    assert(zre_validate(net, &result, &diagnostic, 0));
    return result;
}

static void near(double a, double b, double tolerance)
{
    assert(fabs(a-b) <= tolerance);
}

static void vec_near(zre_vec a, zre_vec b)
{
    near(a.x, b.x, 1e-10);
    near(a.y, b.y, 1e-10);
    near(a.z, b.z, 1e-10);
}

static uint64_t corridor(void)
{
    fixture f;
    init(&f, 8, 8, 20);
    zre_network *net = &f.net;
    zre_id west = node(net, -100, 0, 0), east = node(net, 100, 0, 0);
    zre_id road = straight(net, west, east, ZRE_ARTERIAL_4L);
    zre_vec p, tangent;
    assert(zre_eval(net, road, 0.5, &p, &tangent));
    zre_report before = summary(net);
    assert(before.valid);
    near(before.centerline_length_m, 200, 1e-4);

    zre_id mid, a, b;
    assert(zre_split_segment(net, road, 0.5, &mid, &a, &b));
    assert(!zre_find_segment(net, road));
    assert(zre_find_node(net, mid)->junction_kind == ZRE_CONTINUATION);
    near(summary(net).centerline_length_m, before.centerline_length_m, 1e-4);

    zre_vec p_a, p_b, t_a, t_b;
    assert(zre_eval(net, a, 1, &p_a, &t_a));
    assert(zre_eval(net, b, 0, &p_b, &t_b));
    vec_near(p_a, p);
    vec_near(p_b, p);
    vec_near(t_a, t_b);
    vec_near((zre_vec){2*t_a.x, 2*t_a.y, 2*t_a.z}, tangent);

    zre_id north = node(net, 0, 0, 100), south = node(net, 0, 0, -100);
    zre_id north_seg = straight(net, mid, north, ZRE_RESIDENTIAL_2L);
    assert(zre_find_node(net, mid)->junction_kind == ZRE_T_JUNCTION);
    zre_id south_seg = straight(net, mid, south, ZRE_RESIDENTIAL_2L);
    assert(zre_find_node(net, mid)->junction_kind == ZRE_CROSS_4WAY);
    zre_report cross = summary(net);
    assert(cross.valid && cross.junction_count == 1 && cross.diagnostic_count == 0);
    near(cross.lane_km, 1.2, 1e-12);

    zre_id spur = node(net, 97.81476007338057, 0, 20.79116908177593);
    zre_id illegal = straight(net, mid, spur, ZRE_RESIDENTIAL_2L);
    zre_report report;
    zre_diagnostic diagnostics[2];
    assert(zre_validate(net, &report, diagnostics, 2));
    assert(!report.valid && report.diagnostic_count == 1);
    const zre_diagnostic d = diagnostics[0];
    assert(d.issue == ZRE_ACUTE_ANGLE && d.node_id == mid && d.seg_id == b && d.other_seg_id == illegal);
    assert(zre_delete_segment(net, illegal) && summary(net).valid);
    assert(zre_delete_segment(net, south_seg));
    assert(zre_find_node(net, mid)->junction_kind == ZRE_T_JUNCTION);
    assert(zre_delete_segment(net, north_seg));
    assert(zre_find_node(net, mid)->junction_kind == ZRE_CONTINUATION);
    return cross.digest;
}

static void snapshot(const fixture *f, fixture *copy)
{
    memcpy(copy, f, sizeof *f);
}

static void same_graph(const fixture *f, const fixture *copy)
{
    assert(!memcmp(f->nodes, copy->nodes, sizeof f->nodes));
    assert(!memcmp(f->segments, copy->segments, sizeof f->segments));
    assert(f->net.last_node == copy->net.last_node && f->net.last_segment == copy->net.last_segment);
}

static void highway(void)
{
    fixture f, original, split, upgraded;
    init(&f, 8, 8, 20);
    zre_network *net = &f.net;
    zre_id west = node(net, -100, 0, 0), east = node(net, 100, 0, 0);
    zre_id road = straight(net, west, east, ZRE_ARTERIAL_4L);
    snapshot(&f, &original);
    uint64_t original_digest = summary(net).digest;

    zre_id mid, a, b;
    assert(zre_split_segment(net, road, 0.5, &mid, &a, &b));
    snapshot(&f, &split);
    zre_report pre_upgrade = summary(net);
    assert(zre_set_template(net, a, ZRE_HIGHWAY_6L));
    snapshot(&f, &upgraded);
    zre_report post_upgrade = summary(net);
    assert(post_upgrade.valid);
    near(pre_upgrade.lane_km, 0.8, 1e-12);
    near(post_upgrade.lane_km, 1.0, 1e-12);

    assert(zre_undo(net));
    same_graph(&f, &split);
    assert(summary(net).digest == pre_upgrade.digest);
    assert(zre_undo(net));
    same_graph(&f, &original);
    assert(summary(net).digest == original_digest);
    assert(zre_find_segment(net, road) && !zre_find_segment(net, a) && !zre_find_segment(net, b));
    assert(zre_redo(net));
    same_graph(&f, &split);
    assert(zre_redo(net));
    same_graph(&f, &upgraded);
    assert(summary(net).digest == post_upgrade.digest);
}

typedef enum {
    NULL_NET, NULL_OUTPUT, NAN_NODE, INF_TANGENT, ZERO_T, ONE_T, NAN_T, ALIASED_SPLIT,
    SELF_LOOP, UNKNOWN_NODE, UNKNOWN_SEGMENT, BAD_TEMPLATE, DUPLICATE, FULL_NODES,
    FULL_SEGMENTS, UNKNOWN_MOVE, NULL_REPORT, NULL_DIAGNOSTICS
} invalid_case;

static bool bad_inputs(invalid_case test, zre_network *net, zre_id *out);

static bool bad_edit(invalid_case test, fixture *f, zre_id *out)
{
    zre_network *net = &f->net;
    const zre_vec t = {10, 0, 0};
    zre_report report;
    zre_diagnostic diagnostic;
    switch (test) {
    case SELF_LOOP: return zre_connect(net, 1, 1, t, t, ZRE_ARTERIAL_4L, out);
    case UNKNOWN_NODE: return zre_connect(net, 1, 99, t, t, ZRE_ARTERIAL_4L, out);
    case UNKNOWN_SEGMENT: return zre_delete_segment(net, 99);
    case BAD_TEMPLATE: return zre_set_template(net, 1, (zre_template)100);
    case DUPLICATE: return zre_connect(net, 2, 1, t, t, ZRE_RAMP_1L, out);
    case FULL_NODES: return zre_add_node(net, t, out);
    case FULL_SEGMENTS: return zre_connect(net, 2, 3, t, t, ZRE_ARTERIAL_4L, out);
    case UNKNOWN_MOVE: return zre_move_node(net, 99, t);
    case NULL_REPORT: return zre_validate(net, nullptr, &diagnostic, 1);
    case NULL_DIAGNOSTICS: return zre_validate(net, &report, nullptr, 1);
    default: return bad_inputs(test, net, out);
    }
}

static bool bad_inputs(invalid_case test, zre_network *net, zre_id *out)
{
    switch (test) {
    case NULL_NET: return zre_add_node(nullptr, (zre_vec){0}, out);
    case NULL_OUTPUT: return zre_add_node(net, (zre_vec){0}, nullptr);
    case NAN_NODE: return zre_move_node(net, 1, (zre_vec){NAN, 0, 0});
    case INF_TANGENT: return zre_set_tangents(net, 1, (zre_vec){0, INFINITY, 0}, (zre_vec){10, 0, 0});
    case ZERO_T: return zre_split_segment(net, 1, 0, out, out+1, out+2);
    case ONE_T: return zre_split_segment(net, 1, 1, out, out+1, out+2);
    case NAN_T: return zre_split_segment(net, 1, NAN, out, out+1, out+2);
    case ALIASED_SPLIT: return zre_split_segment(net, 1, 0.5, out, out, out+2);
    default: return true;
    }
}

static void fail_closed(void)
{
    static const invalid_case cases[] = {
        NULL_NET, NULL_OUTPUT, NAN_NODE, INF_TANGENT, ZERO_T, ONE_T, NAN_T, ALIASED_SPLIT,
        SELF_LOOP, UNKNOWN_NODE, UNKNOWN_SEGMENT, BAD_TEMPLATE, DUPLICATE, FULL_NODES,
        FULL_SEGMENTS, UNKNOWN_MOVE, NULL_REPORT, NULL_DIAGNOSTICS
    };
    fixture f, saved;
    init(&f, 3, 1, 20);
    node(&f.net, 0, 0, 0);
    node(&f.net, 10, 0, 0);
    node(&f.net, 20, 0, 0);
    straight(&f.net, 1, 2, ZRE_ARTERIAL_4L);
    snapshot(&f, &saved);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        zre_id out[] = {99, 98, 97};
        assert(!bad_edit(cases[i], &f, out));
        assert(out[0] == 99 && out[1] == 98 && out[2] == 97);
        assert(!memcmp(&f, &saved, sizeof f));
    }
    init(&f, 3, 1, 20);
    node(&f.net, 0, 0, 0);
    node(&f.net, 10, 0, 0);
    straight(&f.net, 1, 2, ZRE_ARTERIAL_4L);
    snapshot(&f, &saved);
    zre_id mid, a, b;
    assert(!zre_split_segment(&f.net, 1, 0.5, &mid, &a, &b));
    assert(!memcmp(&f, &saved, sizeof f));
}

static void curved_split(void)
{
    fixture f;
    init(&f, 8, 8, 20);
    zre_network *net = &f.net;
    zre_id start = node(net, 0, 0, 0), end = node(net, 300, 4, 100);
    zre_vec t0 = {320, 5, 10}, t1 = {250, 0, 200};
    zre_id road;
    assert(zre_connect(net, start, end, t0, t1, ZRE_RESIDENTIAL_2L, &road));
    zre_report original = summary(net);
    assert(original.valid);

    const double t = 0.27;
    zre_vec left_p, left_t, right_p, right_t;
    assert(zre_eval(net, road, t*0.5, &left_p, &left_t));
    assert(zre_eval(net, road, t+(1-t)*0.5, &right_p, &right_t));
    zre_id mid, a, b;
    assert(zre_split_segment(net, road, t, &mid, &a, &b));
    zre_vec p, d;
    assert(zre_eval(net, a, 0.5, &p, &d));
    vec_near(p, left_p);
    vec_near(d, (zre_vec){t*left_t.x, t*left_t.y, t*left_t.z});
    assert(zre_eval(net, b, 0.5, &p, &d));
    vec_near(p, right_p);
    vec_near(d, (zre_vec){(1-t)*right_t.x, (1-t)*right_t.y, (1-t)*right_t.z});
    zre_report split = summary(net);
    assert(split.valid);
    near(original.centerline_length_m, split.centerline_length_m, 1e-4);
}

static void feasibility(void)
{
    fixture f;
    init(&f, 8, 8, 20);
    zre_network *net = &f.net;
    zre_id a = node(net, 0, 0, 0), b = node(net, 10, 0, 0);
    zre_id road = straight(net, a, b, ZRE_ARTERIAL_4L);
    assert(zre_set_tangents(net, road, (zre_vec){10, 0, 15}, (zre_vec){10, 0, -15}));
    zre_report report;
    zre_diagnostic diagnostics[4];
    assert(zre_validate(net, &report, diagnostics, 4));
    assert(!report.valid && report.diagnostic_count == 1);
    assert(diagnostics[0].issue == ZRE_TURN_RADIUS && diagnostics[0].seg_id == road);

    zre_id c = node(net, 100, 0, 20), d = node(net, 200, 20, 20);
    zre_id steep = straight(net, c, d, ZRE_HIGHWAY_6L);
    assert(zre_validate(net, &report, diagnostics, 1));
    assert(!report.valid && report.diagnostic_count == 2 && diagnostics[0].issue == ZRE_TURN_RADIUS);
    assert(zre_validate(net, &report, diagnostics, 4));
    assert(diagnostics[1].issue == ZRE_GRADE && diagnostics[1].seg_id == steep);

    /* Test graph diagnostics even though the edit API rejects these edges. */
    f.segments[1].start_node = f.segments[1].end_node;
    f.segments[2] = f.segments[0];
    f.segments[2].seg_id = 99;
    assert(zre_validate(net, &report, diagnostics, 4));
    assert(!report.valid && diagnostics[1].issue == ZRE_DUPLICATE_SEGMENT);
    assert(diagnostics[2].issue == ZRE_SELF_LOOP);
}

static void history_window(void)
{
    fixture f, save;
    init(&f, 8, 8, 2);
    zre_network *net = &f.net;
    zre_id a = node(net, 0, 0, 0), b = node(net, 10, 0, 0);
    straight(net, a, b, ZRE_RAMP_1L);
    assert(zre_set_roundabout(net, a, true));
    assert(zre_find_node(net, a)->junction_kind == ZRE_ROUNDABOUT);
    assert(zre_undo(net) && zre_undo(net));
    assert(zre_find_node(net, a)->junction_kind == ZRE_ENDPOINT);
    snapshot(&f, &save);
    assert(!zre_undo(net) && !memcmp(&f, &save, sizeof f));
    assert(zre_redo(net) && zre_redo(net));
    assert(zre_undo(net) && zre_move_node(net, a, (zre_vec){1, 0, 0}));
    snapshot(&f, &save);
    assert(!zre_redo(net) && !memcmp(&f, &save, sizeof f));
}

static void coordinate_precision(void)
{
    fixture f, saved;
    init(&f, 8, 8, 20);
    zre_network *net = &f.net;
    zre_id a = node(net, 0, 0, 0), b = node(net, 1e308, 0, 0);
    zre_id road = straight(net, a, b, ZRE_ARTERIAL_4L);
    zre_vec p, tangent;
    assert(zre_eval(net, road, 0.5, &p, &tangent));
    near(p.x / 1e308, 0.5, 1e-14);
    near(tangent.x / 1e308, 1, 1e-14);
    zre_report huge = summary(net);
    assert(huge.valid);
    near(huge.centerline_length_m / 1e308, 1, 1e-14);

    init(&f, 8, 8, 20);
    a = node(net, 1e16, 0, 0);
    b = node(net, nextafter(1e16, INFINITY), 0, 0);
    road = straight(net, a, b, ZRE_RESIDENTIAL_2L);
    snapshot(&f, &saved);
    zre_id mid = 99, left = 98, right = 97;
    assert(!zre_split_segment(net, road, 0.5, &mid, &left, &right));
    assert(!memcmp(&f, &saved, sizeof f));
    assert(mid == 99 && left == 98 && right == 97);
}

#include "test_edges.h"

int main(void)
{
    uint64_t digest = corridor();
    assert(digest == UINT64_C(0x80dfee782817085c));
    highway();
    fail_closed();
    curved_split();
    feasibility();
    history_window();
    coordinate_precision();
    test_edges();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
