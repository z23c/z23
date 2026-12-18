/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>

#include "zrailpath/zrailpath.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const zs_vec inlet[] = {{0, 0, 0}, {40, 0, 0}};
static const zs_vec curve[] = {{40, 0, 0}, {48, 0, 0}, {52, 0, 8}, {60, 0, 8}};
static const zs_vec mainline[] = {{60, 0, 8}, {200, 0, 8}};
static const zs_vec siding[] = {{60, 0, 8}, {70, 0, 8}, {78, 0, 18}, {90, 0, 25}};
static const zs_vec straight[] = {{0, 0, 0}, {400, 0, 0}};
static const zs_vec reduced[] = {{400, 0, 0}, {600, 0, 0}};
static const zs_vec uphill[] = {{0, 0, 0}, {200, 10, 0}};

static double dot(zs_vec a, zs_vec b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static zs_vec cross(zs_vec a, zs_vec b)
{
    return (zs_vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                    a.x * b.y - a.y * b.x};
}

static double separation(zs_vec a, zs_vec b)
{
    return hypot(hypot(a.x - b.x, a.y - b.y), a.z - b.z);
}

static void digest_value(struct zcontract_digest *digest, int64_t value)
{
    uint64_t bits = (uint64_t)value;
    uint8_t bytes[8];
    for (unsigned i = 0; i < 8; ++i) bytes[i] = (uint8_t)(bits >> (8 * i));
    assert(zcontract_digest_update(digest, bytes, sizeof(bytes)) == ZCONTRACT_OK);
}

static size_t segment(zrp_network *n, const zs_vec *p, size_t count, unsigned blocks, double speed)
{
    zrp_segment_spec spec = {{.points = p, .count = count,
                              .kind = count == 2 ? ZS_CENTRIPETAL : ZS_CLAMPED},
                             speed, 0, 2, blocks};
    size_t id;
    assert(zrp_add_segment(n, spec, &id) == ZCONTRACT_OK);
    assert(n->segments[id].spec.gauge_m == ZRP_STANDARD_GAUGE);
    return id;
}

static zrp_train_spec consist(size_t count)
{
    zrp_train_spec spec = {.car_count = count, .gap_m = 0.75, .mass_kg = 90000,
                           .traction_n = 132000, .davis_a = 1200, .davis_b = 30, .davis_c = 5,
                           .service_mps2 = 1.2, .emergency_mps2 = 2};
    for (size_t i = 0; i < count; ++i) spec.cars[i] = (zrp_car_spec){9, 6};
    return spec;
}

static double station(const zrp_network *n, zrp_location p)
{
    double s = p.s;
    for (size_t id = n->segments[p.segment].previous; id != ZRP_NONE; id = n->segments[id].previous)
        s += n->segments[id].length;
    return s;
}

static void check_bogie(const zrp_network *n, zrp_location p, zs_vec position)
{
    const zrp_segment *seg = &n->segments[p.segment];
    double u = zs_project(seg->spec.curve, position, 16);
    zs_sample nearest = zs_eval(seg->spec.curve, u);
    assert(nearest.ok && separation(nearest.p, position) < 1e-4);
}

static void check_car(const zrp_network *n, const zrp_train *train, size_t i)
{
    const zrp_car_pose *c = &train->cars[i];
    check_bogie(n, c->front, c->front_position);
    check_bogie(n, c->rear, c->rear_position);
    assert(fabs(station(n, c->front) - station(n, c->rear) - 6) < 1e-9);
    if (i) {
        double gap = station(n, train->cars[i - 1].rear) - station(n, c->front) - 3;
        assert(fabs(gap - train->spec.gap_m) < 1e-9);
    }
    assert(separation(cross(c->forward, c->up_banked), c->right) < 1e-12);
    assert(fabs(dot(c->forward, c->up_banked)) < 1e-12);
    assert(fabs(dot(c->forward, c->forward) - 1) < 1e-12);
    assert(fabs(dot(c->up_banked, c->up_banked) - 1) < 1e-12);
    assert(fabs(dot(c->right, c->right) - 1) < 1e-12);
}

static void check_bank(const zrp_network *n, size_t id, struct zcontract_digest *digest)
{
    const zrp_segment *seg = &n->segments[id];
    zrp_track_pose start, end;
    assert(zrp_sample(n, (zrp_location){id, 1}, &start) == ZCONTRACT_OK);
    assert(zrp_sample(n, (zrp_location){id, seg->length - 1}, &end) == ZCONTRACT_OK);
    assert(start.cant_rad * end.cant_rad < 0);
    assert(start.kappa > 0 && end.kappa > 0);
    assert(fabs(fabs(start.cant_rad) - 2 * start.kappa) < 1e-12);
    assert(fabs(fabs(end.cant_rad) - 2 * end.kappa) < 1e-12);
    assert(start.up_banked.z * end.up_banked.z < 0);
    digest_value(digest, llround(start.cant_rad * 1e6));
    digest_value(digest, llround(end.cant_rad * 1e6));
}

static void run_branch(zrp_network *n, size_t train, size_t target, size_t stem,
                       struct zcontract_digest *digest)
{
    bool spanning = false;
    for (unsigned tick = 0; tick < 300; ++tick) {
        assert(zrp_step(n, train, (zrp_controls){.throttle = 1}, 0.1) == ZCONTRACT_OK);
        const zrp_train *t = &n->trains[train];
        for (size_t i = 0; i < 3; ++i) check_car(n, t, i);
        if (t->head.segment != target) continue;
        if (t->cars[2].rear.segment == stem && !spanning) {
            zrp_network before;
            memcpy(&before, n, sizeof(before));
            zrp_branch other = n->segments[stem].turnout.selected == ZRP_MAIN ?
                               ZRP_DIVERGING : ZRP_MAIN;
            assert(zrp_set_switch(n, stem, other) == ZCONTRACT_DENIED);
            assert(memcmp(n, &before, sizeof(*n)) == 0);
            spanning = true;
        }
        if (t->cars[2].rear.segment == target) {
            assert(spanning);
            digest_value(digest, (int64_t)target);
            digest_value(digest, llround(t->head.s * 1e4));
            digest_value(digest, llround(t->cars[1].center.z * 1e4));
            return;
        }
    }
    assert(false);
}

static void branching(struct zcontract_digest *digest)
{
    zrp_network n;
    assert(zrp_init(&n) == ZCONTRACT_OK);
    size_t a = segment(&n, inlet, 2, 4, 22);
    size_t b = segment(&n, curve, 4, 3, 18);
    size_t m = segment(&n, mainline, 2, 14, 20);
    size_t d = segment(&n, siding, 4, 6, 10);
    assert(zrp_connect(&n, a, b) == ZCONTRACT_OK);
    assert(zrp_add_switch(&n, b, m, d) == ZCONTRACT_OK);
    check_bank(&n, b, digest);
    zrp_network before;
    memcpy(&before, &n, sizeof(n));
    size_t rejected = ZRP_NONE;
    assert(zrp_place(&n, consist(1), (zrp_location){d, 9}, &rejected) == ZCONTRACT_DENIED);
    assert(rejected == ZRP_NONE && memcmp(&n, &before, sizeof(n)) == 0);
    size_t train;
    assert(zrp_place(&n, consist(3), (zrp_location){a, 33}, &train) == ZCONTRACT_OK);
    run_branch(&n, train, m, b, digest);
    for (unsigned i = 0; i < 300; ++i) {
        assert(zrp_step(&n, train, (zrp_controls){.throttle = -1}, 0.1) == ZCONTRACT_OK);
        const zrp_train *t = &n.trains[train];
        if (t->head.segment == b) {
            assert(t->velocity_mps < 0 && t->cars[2].rear.segment == a);
            break;
        }
        assert(i < 299);
    }
    assert(zrp_remove(&n, train) == ZCONTRACT_OK);
    assert(zrp_set_switch(&n, b, ZRP_DIVERGING) == ZCONTRACT_OK);
    assert(zrp_place(&n, consist(3), (zrp_location){a, 33}, &train) == ZCONTRACT_OK);
    run_branch(&n, train, d, b, digest);
}

static void signaling(struct zcontract_digest *digest)
{
    zrp_network n;
    assert(zrp_init(&n) == ZCONTRACT_OK);
    size_t track = segment(&n, straight, 2, 4, 32);
    size_t a, b;
    assert(zrp_place(&n, consist(1), (zrp_location){track, 240}, &a) == ZCONTRACT_OK);
    assert(zrp_place(&n, consist(1), (zrp_location){track, 30}, &b) == ZCONTRACT_OK);
    zrp_aspect aspect;
    assert(zrp_signal(&n, track, 2, ZRP_FORWARD, &aspect) == ZCONTRACT_OK && aspect == ZRP_RED);
    assert(zrp_signal(&n, track, 1, ZRP_FORWARD, &aspect) == ZCONTRACT_OK && aspect == ZRP_YELLOW);
    assert(zrp_signal(&n, track, 3, ZRP_REVERSE, &aspect) == ZCONTRACT_OK && aspect == ZRP_YELLOW);
    bool slowed = false;
    for (unsigned i = 0; i < 700; ++i) {
        double before = n.trains[b].velocity_mps;
        assert(zrp_step(&n, b, (zrp_controls){.throttle = 1}, 0.1) == ZCONTRACT_OK);
        const zrp_train *t = &n.trains[b];
        assert(t->head.s < 200 && n.segments[track].owner[2] == a + 1);
        assert(n.trains[a].head.s == 240 && n.trains[a].velocity_mps == 0);
        assert(before - t->velocity_mps <= 0.121);
        if (t->atp && before - t->velocity_mps > 0.01 && t->velocity_mps > 0)
            slowed = true;
        if (t->velocity_mps == 0 && slowed) break;
        assert(i < 699);
    }
    assert(n.trains[b].head.s > 199.8);
    double stopped = n.trains[b].head.s;
    assert(zrp_step(&n, b, (zrp_controls){.throttle = 1}, 2) == ZCONTRACT_OK);
    assert(n.trains[b].head.s == stopped && n.trains[b].velocity_mps == 0);
    digest_value(digest, llround(stopped * 1e4));
    assert(zrp_remove(&n, a) == ZCONTRACT_OK);
    assert(zrp_signal(&n, track, 2, ZRP_FORWARD, &aspect) == ZCONTRACT_OK && aspect == ZRP_GREEN);
    assert(zrp_step(&n, b, (zrp_controls){.throttle = 1}, 4) == ZCONTRACT_OK);
    assert(n.trains[b].head.s > 200);
}

static void speed_and_grade(void)
{
    zrp_network n;
    assert(zrp_init(&n) == ZCONTRACT_OK);
    size_t flat = segment(&n, straight, 2, 4, 36);
    size_t slow = segment(&n, reduced, 2, 2, 8);
    size_t grade = segment(&n, uphill, 2, 2, 36);
    assert(zrp_connect(&n, flat, slow) == ZCONTRACT_OK);
    size_t train;
    assert(zrp_place(&n, consist(1), (zrp_location){flat, 25}, &train) == ZCONTRACT_OK);
    for (unsigned i = 0; i < 55; ++i) {
        assert(zrp_step(&n, train, (zrp_controls){.throttle = 1}, 1) == ZCONTRACT_OK);
        if (n.trains[train].head.segment == slow)
            assert(n.trains[train].velocity_mps <= 8.00001);
    }
    assert(n.trains[train].head.segment == slow);
    assert(zrp_remove(&n, train) == ZCONTRACT_OK);
    assert(zrp_place(&n, consist(1), (zrp_location){grade, 70}, &train) == ZCONTRACT_OK);
    assert(zrp_step(&n, train, (zrp_controls){0}, 1) == ZCONTRACT_OK);
    assert(n.trains[train].velocity_mps < -0.4);
    assert(zrp_step(&n, train, (zrp_controls){.emergency = true}, 1) == ZCONTRACT_OK);
    assert(n.trains[train].velocity_mps == 0);
    assert(zrp_remove(&n, train) == ZCONTRACT_OK);
    zrp_train_spec powerful = consist(1);
    powerful.traction_n = 900000;
    assert(zrp_place(&n, powerful, (zrp_location){flat, 30}, &train) == ZCONTRACT_OK);
    assert(zrp_step(&n, train, (zrp_controls){.throttle = 1, .emergency = true}, 1) == ZCONTRACT_OK);
    assert(n.trains[train].head.s == 30 && n.trains[train].velocity_mps == 0);
}

static void invalid(void)
{
    zrp_network n, before;
    assert(zrp_init(nullptr) == ZCONTRACT_INVALID_ARG);
    assert(zrp_init(&n) == ZCONTRACT_OK);
    size_t track = segment(&n, straight, 2, 4, 32);
    size_t train;
    assert(zrp_place(&n, consist(1), (zrp_location){track, 30}, &train) == ZCONTRACT_OK);
    memcpy(&before, &n, sizeof(n));
    const struct { size_t id; zrp_controls controls; double dt; } cases[] = {
        {train, {NAN, 0, false}, 0.1}, {train, {0, INFINITY, false}, 0.1},
        {train, {1, 0, false}, 0}, {train, {1, 0, false}, NAN},
        {train, {1, 0, false}, INFINITY}, {train, {0, 2, false}, 1},
        {train, {2, 0, false}, 1}, {ZRP_MAX_TRAINS, {.throttle = 0}, 1}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        assert(zrp_step(&n, cases[i].id, cases[i].controls, cases[i].dt) == ZCONTRACT_INVALID_ARG);
        assert(memcmp(&n, &before, sizeof(n)) == 0);
    }
    size_t id = ZRP_NONE;
    const zrp_location invalid_heads[] = {{track, NAN}, {track, INFINITY}, {12, 0}, {track, -1}};
    for (size_t i = 0; i < sizeof(invalid_heads) / sizeof(invalid_heads[0]); ++i)
        assert(zrp_place(&n, consist(1), invalid_heads[i], &id) == ZCONTRACT_INVALID_ARG);
    assert(zrp_place(&n, consist(1), (zrp_location){track, 30}, &id) == ZCONTRACT_DENIED);
    assert(zrp_place(&n, consist(1), (zrp_location){track, 2}, &id) == ZCONTRACT_OUT_OF_RANGE);
    zrp_train_spec oversized = consist(1);
    oversized.car_count = ZRP_MAX_CARS + 1;
    assert(zrp_place(&n, oversized, (zrp_location){track, 30}, &id) == ZCONTRACT_CAPACITY);
    assert(zrp_set_switch(&n, 40, ZRP_DIVERGING) == ZCONTRACT_INVALID_ARG);
    assert(zrp_set_switch(&n, track, (zrp_branch)5) == ZCONTRACT_INVALID_ARG);
    assert(zrp_connect(&n, track, 99) == ZCONTRACT_INVALID_ARG);
    assert(zrp_step(nullptr, train, (zrp_controls){0}, 1) == ZCONTRACT_INVALID_ARG);
    assert(id == ZRP_NONE && memcmp(&n, &before, sizeof(n)) == 0);
    n.trains[train].velocity_mps = INFINITY;
    memcpy(&before, &n, sizeof(n));
    assert(zrp_step(&n, train, (zrp_controls){0}, 1) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(&n, &before, sizeof(n)) == 0);
}

static void invalid_track(void)
{
    zrp_network n, before;
    assert(zrp_init(&n) == ZCONTRACT_OK);
    memcpy(&before, &n, sizeof(n));
    const zs_vec duplicates[] = {{0, 0, 0}, {0, 0, 0}};
    const zs_vec cusp[] = {{0, 0, 0}, {1, 0, 0}, {-1, 0, 0}, {0, 0, 0}};
    const zs_vec nonfinite[] = {{0, 0, 0}, {INFINITY, 0, 0}};
    const zs_curve curves[] = {
        {duplicates, 2, ZS_CENTRIPETAL, false, nullptr, nullptr},
        {cusp, 4, ZS_CLAMPED, false, nullptr, nullptr},
        {nonfinite, 2, ZS_CENTRIPETAL, false, nullptr, nullptr}
    };
    for (size_t i = 0; i < sizeof(curves) / sizeof(curves[0]); ++i) {
        size_t id = ZRP_NONE;
        assert(zrp_add_segment(&n, (zrp_segment_spec){curves[i], 20, 0, 1, 2}, &id) ==
               ZCONTRACT_INVALID_ARG);
        assert(id == ZRP_NONE && memcmp(&n, &before, sizeof(n)) == 0);
    }
    for (size_t i = 0; i < ZRP_MAX_SEGMENTS; ++i) segment(&n, straight, 2, 2, 20);
    memcpy(&before, &n, sizeof(n));
    size_t id = ZRP_NONE;
    const zrp_segment_spec extra = {{.points = straight, .count = 2}, 20, 0, 1, 2};
    assert(zrp_add_segment(&n, extra, &id) == ZCONTRACT_CAPACITY);
    assert(id == ZRP_NONE && memcmp(&n, &before, sizeof(n)) == 0);
}

int main(void)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    branching(&digest);
    signaling(&digest);
    speed_and_grade();
    invalid();
    invalid_track();
    uint64_t result = zcontract_digest_finish(&digest);
    assert(result == UINT64_C(0x3918ab9a6eabc5a9));
    printf("%016" PRIx64 "\n", result);
    return 0;
}
