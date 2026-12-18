// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "zbuilding/zbuilding.h"

#include <assert.h>
#include <inttypes.h>
#include <locale.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zbld_cases.h"

static void near(double actual, double expected)
{
    assert(fabs(actual - expected) < 1e-8);
}

static void expect(const struct zbuilding_report *r, enum zbuilding_code code, int room, int id)
{
    for (int i = 0; i < r->count; ++i) {
        const struct zbuilding_violation *v = &r->items[i];
        if (v->code == code && v->room == room && v->element == id)
            return;
    }
    assert(false);
}

static void house(void)
{
    struct zbuilding_plan p;
    zbuilding_example_house(&p);
    struct zbuilding_report r;
    assert(zbuilding_validate_code(&p, &r));
    assert(!r.count);
    for (int i = 0; i < p.rooms; ++i)
        assert(r.reaches_exit[i]);
    near(r.daylight_ratio[4], .1);
    struct zbuilding_quantities q;
    assert(zbuilding_bill_of_quantities(&p, &q));
    near(q.floor_m2, 96);
    near(q.glazing_m2, 7.2);
    near(q.net_wall_m2, 76 * 2.6 - 4.6 * 2.1 - 7.2);
    near(q.volume_m3[ZB_CONCRETE], 96 * .15 + 8 * .09 * 2.88);
    near(q.volume_m3[ZB_TIMBER], 4.8 + (20 * 2.6 - 3.6 * 2.1) * .1);
    near(q.volume_m3[ZB_MASONRY], (56 * 2.6 - 2.1 - 7.2) * .2);
    near(q.mass_kg, 94259.04);
    struct zbuilding_loads l;
    assert(zbuilding_compute_loads(&p, &l));
    assert(l.safety_factor > 1.5);
    near(l.live_kn[1], 48 * 1.92);
    near(l.dead_kn[0] + l.dead_kn[1], q.mass_kg * .00981);
    for (int i = 0; i < 4; ++i) {
        near(l.axial_kn[1][i], (l.dead_kn[1] + l.live_kn[1]) / 4);
        near(l.axial_kn[0][i], l.axial_kn[1][i] + (l.dead_kn[0] + l.live_kn[0]) / 4);
        near(l.bearing_kpa[i], l.axial_kn[0][i] / 2);
    }
    near(l.safety_factor * l.peak_kpa, 300);
}

static void uneven_grid(void)
{
    struct zbuilding_plan p;
    zbuilding_example_house(&p);
    p.nx = 3;
    p.x[1] = 2;
    p.x[2] = 8;
    p.use = ZB_OFFICE;
    p.beams = 1;
    p.beam[0] = (struct zbuilding_beam){1, 6, .1, .2, ZB_STEEL};
    struct zbuilding_loads l;
    assert(zbuilding_compute_loads(&p, &l));
    near(l.live_kn[0], 48 * 2.40);
    double self = .09 * 2.88 * 2400 * .00981;
    near(l.axial_kn[1][1] - self, 4 * (l.axial_kn[1][0] - self));
    double total = 0;
    for (int i = 0; i < 6; ++i)
        total += l.axial_kn[0][i];
    near(total, (94259.04 + 4 * .09 * 2.88 * 2400 + .12 * 7850) * .00981 + 96 * 2.4);
}

static void defects(void)
{
    struct zbuilding_plan p;
    zbuilding_example_house(&p);
    p.opening[0].width = .65;
    p.stair[0].riser = .24;
    p.opening[4].blocked = true;
    --p.openings;
    p.soil_capacity = 50;
    struct zbuilding_report r;
    assert(zbuilding_validate_code(&p, &r));
    assert(r.count == 9);
    expect(&r, ZB_DOOR_WIDTH, 2, 0);
    expect(&r, ZB_RISER, 2, 0);
    expect(&r, ZB_BLONDEL, 2, 0);
    expect(&r, ZB_NO_EXIT, 5, 5);
    expect(&r, ZB_DAYLIGHT, 5, 5);
    for (int i = 0; i < 4; ++i)
        expect(&r, ZB_BEARING, -1, i);
    p.opening[0].blocked = true;
    assert(zbuilding_validate_code(&p, &r));
    for (int i = 0; i < p.rooms; ++i)
        expect(&r, ZB_NO_EXIT, i, i);
}

static void boundaries(void)
{
    struct zbuilding_plan p;
    zbuilding_example_house(&p);
    struct zbuilding_report r;
    p.opening[1].width = .813;
    p.opening[5].width = 1.6;
    p.stair[0] = (struct zbuilding_stair){2, 3, .10, .40, 2.03, .914};
    assert(zbuilding_validate_code(&p, &r) && !r.count);
    p.stair[0] = (struct zbuilding_stair){2, 3, .197, .266, 2.03, .914};
    assert(zbuilding_validate_code(&p, &r) && !r.count);
    p.use = ZB_ASSEMBLY;
    p.opening[2].width = .914;
    p.stair[0].tread = .25;
    p.stair[0].headroom = 2;
    p.room[0].width = 1;
    p.room[0].height = 2;
    assert(zbuilding_validate_code(&p, &r));
    assert(r.count == 8);
    expect(&r, ZB_DOOR_WIDTH, 0, 1);
    expect(&r, ZB_TREAD, 2, 0);
    expect(&r, ZB_HEADROOM, 2, 0);
    expect(&r, ZB_GUARD, 2, 0);
    expect(&r, ZB_MIN_AREA, 0, 0);
    expect(&r, ZB_CEILING, 0, 0);
    struct zbuilding_loads l;
    assert(zbuilding_compute_loads(&p, &l));
    near(l.live_kn[0], 48 * 4.79);
}

static void cleared(const void *data, size_t n)
{
    const unsigned char *bytes = data;
    for (size_t i = 0; i < n; ++i)
        assert(!bytes[i]);
}

static void invalid(const struct zbuilding_plan *p)
{
    struct zbuilding_report r;
    struct zbuilding_quantities q;
    struct zbuilding_loads l;
    char buf[512];
    memset(&r, 1, sizeof r);
    memset(&q, 1, sizeof q);
    memset(&l, 1, sizeof l);
    memset(buf, 1, sizeof buf);
    assert(!zbuilding_validate_code(p, &r));
    assert(!zbuilding_compute_loads(p, &l));
    assert(!zbuilding_bill_of_quantities(p, &q));
    assert(!zbuilding_format_json(p, buf, sizeof buf));
    cleared(&r, sizeof r);
    cleared(&l, sizeof l);
    cleared(&q, sizeof q);
    cleared(buf, sizeof buf);
}

static void errors(void)
{
    struct zbuilding_plan p;
    zbuilding_example_house(&p);
    invalid(NULL);
    assert(!zbuilding_validate_code(&p, NULL));
    assert(!zbuilding_compute_loads(&p, NULL));
    assert(!zbuilding_bill_of_quantities(&p, NULL));
    assert(!zbuilding_format_json(&p, NULL, 10));
    p.room[1].width = NAN;
    invalid(&p);
    p.room[1].width = -1;
    invalid(&p);
    zbuilding_example_house(&p);
    p.wall[0].other = p.rooms;
    invalid(&p);
    zbuilding_example_house(&p);
    p.opening[8].wall = -1;
    invalid(&p);
    zbuilding_example_house(&p);
    p.stair[0].upper = 64;
    invalid(&p);
    zbuilding_example_house(&p);
    p.nx = INT32_MAX;
    invalid(&p);
    zbuilding_example_house(&p);
    p.rooms = 65;
    invalid(&p);
    zbuilding_example_house(&p);
    p.opening[8].width = INFINITY;
    invalid(&p);
}

int main(void)
{
    house();
    uneven_grid();
    defects();
    boundaries();
    errors();
    zbld_cases();
    struct zbuilding_plan p;
    zbuilding_example_house(&p);
    char canonical[1024], buf[1024];
    assert(zbuilding_format_json(&p, canonical, sizeof canonical));
    assert(strstr(canonical, "\"net_wall_m2\":180.740000,"));
    assert(setlocale(LC_ALL, ""));
    if (strstr(setlocale(LC_NUMERIC, NULL), "de_DE"))
        assert(!strcmp(localeconv()->decimal_point, ","));
    size_t n = strlen(canonical);
    memset(buf, 1, sizeof buf);
    assert(!zbuilding_format_json(&p, buf, n));
    cleared(buf, n);
    assert(zbuilding_format_json(&p, buf, n + 1));
    assert(!strcmp(canonical, buf));
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < n; ++i)
        hash = (hash ^ (unsigned char)buf[i]) * UINT64_C(1099511628211);
    printf("FNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}
