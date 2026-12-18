/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZROAD_EDIT_TEST_EDGES_H
#define ZROAD_EDIT_TEST_EDGES_H

static void expect_clean(const zre_network *net)
{
    zre_report report = summary(net);
    assert(report.valid && report.diagnostic_count == 0);
}

static void expect_segment_issue(const zre_network *net, zre_id road, zre_issue issue)
{
    zre_report report;
    zre_diagnostic diagnostic;
    assert(zre_validate(net, &report, &diagnostic, 1));
    assert(!report.valid && report.diagnostic_count == 1);
    assert(diagnostic.issue == issue && diagnostic.seg_id == road);
    assert(diagnostic.node_id == 0 && diagnostic.other_seg_id == 0);
}

static zre_id spur_at_angle(zre_network *net, zre_id junction, double degrees)
{
    const double radians = degrees * (acos(-1.0) / 180);
    zre_id tip = node(net, 100*cos(radians), 0, 100*sin(radians));
    return straight(net, junction, tip, ZRE_RESIDENTIAL_2L);
}

static void angle_boundary(void)
{
    fixture f;
    init(&f, 8, 8, 20);
    zre_network *net = &f.net;
    zre_id junction = node(net, 0, 0, 0), east = node(net, 100, 0, 0);
    zre_id base = straight(net, east, junction, ZRE_RESIDENTIAL_2L);
    zre_id spur = spur_at_angle(net, junction, 29.5);

    zre_report report;
    zre_diagnostic diagnostic;
    assert(zre_validate(net, &report, &diagnostic, 1));
    assert(!report.valid && report.diagnostic_count == 1);
    assert(diagnostic.issue == ZRE_ACUTE_ANGLE && diagnostic.node_id == junction);
    assert(diagnostic.seg_id == base && diagnostic.other_seg_id == spur);

    assert(zre_delete_segment(net, spur));
    spur_at_angle(net, junction, 30.5);
    expect_clean(net);
}

static zre_id parabolic_road(fixture *f, double radius)
{
    init(f, 8, 8, 20);
    zre_network *net = &f->net;
    /* x = length*t, z = length*t*(1-t). The minimum radius is length/2 at t = 0.5. */
    const double length = 2 * radius;
    zre_id start = node(net, 0, 0, 0), end = node(net, length, 0, 0);
    zre_id road;
    assert(zre_connect(net, start, end, (zre_vec){length, 0, length},
                       (zre_vec){length, 0, -length}, ZRE_RESIDENTIAL_2L, &road));
    return road;
}

static void radius_boundary(void)
{
    fixture f;
    const double speed = 13.9; /* Residential design speed in m/s. */
    const double min_radius = speed * speed / 2.5;
    zre_id road = parabolic_road(&f, min_radius * 0.995);
    expect_segment_issue(&f.net, road, ZRE_TURN_RADIUS);
    parabolic_road(&f, min_radius * 1.005);
    expect_clean(&f.net);
}

static zre_id downhill_road(fixture *f, double grade)
{
    init(f, 8, 8, 20);
    zre_network *net = &f->net;
    /* The horizontal run is 100 m (60 m in X, 80 m in Z). Solve for |dy/ds|. */
    const double drop = 100 * grade / sqrt(1 - grade*grade);
    zre_id start = node(net, 0, 0, 0), end = node(net, 60, -drop, 80);
    return straight(net, start, end, ZRE_RESIDENTIAL_2L);
}

static void grade_boundary(void)
{
    fixture f;
    const double max_grade = 0.12;
    zre_id road = downhill_road(&f, max_grade + 0.002);
    expect_segment_issue(&f.net, road, ZRE_GRADE);

    road = downhill_road(&f, max_grade - 0.002);
    zre_vec tangent = zre_find_segment(&f.net, road)->tan_start;
    assert(fabs(tangent.y / tangent.x) > max_grade);
    expect_clean(&f.net);
}

static void bad_geometry(void)
{
    fixture f;
    init(&f, 8, 8, 20);
    zre_network *net = &f.net;
    /* Distinct nodes at the same position give a zero-length centerline. */
    zre_id start = node(net, 0, 0, 0), end = node(net, 0, 0, 0);
    zre_id road = straight(net, start, end, ZRE_RESIDENTIAL_2L);
    expect_segment_issue(net, road, ZRE_BAD_GEOMETRY);
}

static void roundabout_count(void)
{
    fixture f;
    init(&f, 8, 8, 20);
    zre_network *net = &f.net;
    zre_id start = node(net, 0, 0, 0), end = node(net, 100, 0, 0);
    straight(net, start, end, ZRE_RESIDENTIAL_2L);
    assert(summary(net).junction_count == 0);
    assert(zre_set_roundabout(net, start, true));
    zre_report report = summary(net);
    assert(report.valid && report.junction_count == 1);
}

static void branch_id_reuse(void)
{
    fixture f;
    init(&f, 8, 8, 20);
    zre_network *net = &f.net;
    zre_id start = node(net, 0, 0, 0), old_end = node(net, 100, 0, 0);
    zre_id old_road = straight(net, start, old_end, ZRE_RESIDENTIAL_2L);
    uint64_t old_digest = summary(net).digest;

    assert(zre_undo(net) && zre_undo(net));
    assert(!zre_find_node(net, old_end) && !zre_find_segment(net, old_road));
    zre_id new_end = node(net, 0, 0, 100);
    assert(new_end == old_end);
    assert(!zre_redo(net));
    zre_id new_road = straight(net, start, new_end, ZRE_RESIDENTIAL_2L);
    assert(new_road == old_road);
    zre_report report = summary(net);
    assert(report.valid && report.digest != old_digest);
}

static void test_edges(void)
{
    angle_boundary();
    radius_boundary();
    grade_boundary();
    bad_geometry();
    roundabout_count();
    branch_id_reuse();
}

#endif
