/* SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <zbowlphys/zbowlphys.h>
#include "zbp_validation.h"

#define TICKS_PER_SECOND 480
#define DEG_PER_RAD 57.29577951308232

static struct zbp_ball_spec spec_for(double mass)
{
    struct zbp_ball_spec spec;
    assert(zbp_ball_spec_default(&spec) == ZCONTRACT_OK);
    spec.mass_kg = mass;
    assert(zbp_ball_spec_inertia(&spec) == ZCONTRACT_OK);
    return spec;
}

static void launch(struct zbp_world *w, enum zbp_oil_preset oil, double mass,
                   struct zbp_release r)
{
    struct zbp_ball_spec spec = spec_for(mass);
    assert(zbp_world_init(w, oil) == ZCONTRACT_OK);
    assert(zbp_ball_release(w, &spec, &r) == ZCONTRACT_OK);
}

static void advance(struct zbp_world *w, double dt)
{
    size_t count = 9;
    assert(zbp_world_step(w, dt, NULL, 0, &count) == ZCONTRACT_OK);
    assert(count == 0);
}

static double vertical_energy(const struct zbp_ball_state *b)
{
    double depth = fmax(0, b->spec.radius_m - b->body.pos.y);
    double vy = b->body.vel.y;
    return b->spec.mass_kg * (vy*vy/2 + 9.80665*b->body.pos.y) +
           1e6*depth*depth*sqrt(depth);
}

static void bounce(void)
{
    struct zbp_world w;
    launch(&w, ZBP_OIL_DRY, 6.804, (struct zbp_release){.start_board=20,.speed_mps=8});
    w.ball.body.pos.y = 0.45;
    w.ball.body.vel.z = 0;
    double energy = vertical_energy(&w.ball), previous_vy = 0, apex[3] = {0};
    unsigned apices = 0, bounces = 0;
    double first_impulse = 0;
    for (unsigned i = 0; i < 4*TICKS_PER_SECOND; ++i) {
        struct zbp_event events[4];
        size_t count;
        assert(zbp_world_step(&w, ZBP_SUBSTEP_S, events, 4, &count) == ZCONTRACT_OK);
        for (size_t j = 0; j < count; ++j) {
            assert(events[j].type == ZBP_EVT_BOUNCE && events[j].impulse_ns > 0);
            assert(events[j].board == 20 && events[j].pos[1] == 0);
            if (bounces++ == 0) first_impulse = events[j].impulse_ns;
        }
        double next = vertical_energy(&w.ball), vy = w.ball.body.vel.y;
        assert(next <= energy + 1e-6);
        energy = next;
        if (previous_vy > 0 && vy <= 0 && apices < 3)
            apex[apices++] = w.ball.body.pos.y;
        previous_vy = vy;
    }
    assert(apices == 3 && apex[0] > apex[1] && apex[1] > apex[2] && apex[2] > ZBP_BALL_RADIUS_M);
    assert(bounces >= 3 && fabs(w.ball.body.pos.y - ZBP_BALL_RADIUS_M) < 0.001);
    assert(fabs(w.ball.body.vel.y) < 1e-3 && zbp_world_settled(&w));
    printf("bounce count=%u peaks=%.5f/%.5f/%.5f m first=%.4f N*s rest=%.6f m\n",
           bounces, apex[0], apex[1], apex[2], first_impulse, w.ball.body.pos.y);
}

static void fast_loft(void)
{
    struct zbp_ball_spec spec = spec_for(2.72);
    spec.board_damping = 4;
    spec.restitution = 0.32;
    for (int i = 0; i < 3; ++i) {
        struct zbp_world w;
        struct zbp_release r = {.start_board=20,.speed_mps=12,.loft_deg=45,
                                .loft_height_m=0.78 + i*0.01};
        assert(zbp_world_init(&w, ZBP_OIL_DRY) == ZCONTRACT_OK);
        assert(zbp_ball_release(&w, &spec, &r) == ZCONTRACT_OK);
        double energy = vertical_energy(&w.ball);
        unsigned impacts = 0;
        for (int j = 0; j < 960 && w.ball.body.pos.z < 17; ++j) {
            advance(&w, ZBP_SUBSTEP_S);
            assert(vertical_energy(&w.ball) <= energy + 1e-5);
            if (w.ball.in_contact) ++impacts;
        }
        assert(impacts > 0);
    }
}

struct track {
    double hook_z, hook_x, roll_z, roll_slip, deviation10, deviation18, skid_vx;
    double lateral_after_hook;
    bool skidded;
};

static struct track follow(struct zbp_world *w, double stop_z, double nominal_vx)
{
    struct track path = {0};
    double origin = w->ball.body.pos.x;
    double direction = w->ball.body.vel.x / w->ball.body.vel.z;
    for (unsigned i = 0; i < 4*TICKS_PER_SECOND && w->ball.body.pos.z < stop_z; ++i) {
        advance(w, ZBP_SUBSTEP_S);
        const struct zbp_ball_state *ball = &w->ball;
        double z = ball->body.pos.z;
        if (ball->phase == ZBP_PHASE_SKID && z < 10) path.skidded = true;
        if (z < 4) path.skid_vx = fmax(path.skid_vx, fabs(ball->body.vel.x - nominal_vx));
        if (ball->phase == ZBP_PHASE_HOOK && path.hook_z == 0) {
            path.hook_z = z;
            path.hook_x = ball->body.pos.x;
        }
        if (ball->phase == ZBP_PHASE_ROLL && path.roll_z == 0) {
            path.roll_z = z;
            path.roll_slip = ball->slip_mps;
        }
        double deviation = origin + z*direction - ball->body.pos.x;
        if (z <= 10) path.deviation10 = deviation;
        path.deviation18 = deviation;
        if (path.hook_z > 0) path.lateral_after_hook = path.hook_x - ball->body.pos.x;
    }
    return path;
}

static struct track pattern(enum zbp_oil_preset oil, double rpm)
{
    struct zbp_world w;
    struct zbp_release r = {6,0,8,1.5,0,rpm,60,8,35};
    if (rpm == 0) r = (struct zbp_release){.start_board=15,.speed_mps=8};
    launch(&w, oil, 6.804, r);
    return follow(&w, 17.9, w.ball.body.vel.x);
}

static void hook_and_oil_contrast(void)
{
    struct track house = pattern(ZBP_OIL_HOUSE_40FT, 350);
    struct track dry = pattern(ZBP_OIL_DRY, 350);
    struct track long_oil = pattern(ZBP_OIL_LONG_46FT, 350);
    struct track straight = pattern(ZBP_OIL_HOUSE_40FT, 0);
    assert(house.skidded && house.skid_vx < 0.16);
    assert(house.hook_z > 11.7 && house.hook_z < 12.5);
    assert(house.roll_z > house.hook_z && house.roll_z < 17.9 && house.roll_slip < 0.15);
    assert(house.lateral_after_hook > 0.25 && fabs(straight.deviation18) < 0.01);
    assert(straight.hook_z == 0);
    assert(dry.hook_z > 0 && dry.hook_z+8 < long_oil.hook_z);
    assert(dry.deviation10 > long_oil.deviation10 + 0.25);
    printf("hook house=%.4f m roll=%.4f m slip=%.4f m/s lateral=%.4f m straight=%.5f m\n",
           house.hook_z, house.roll_z, house.roll_slip, house.lateral_after_hook, straight.deviation18);
    printf("contrast dry/long hook=%.4f/%.4f m lateral-at-10m=%.4f/%.4f m\n",
           dry.hook_z, long_oil.hook_z, dry.deviation10, long_oil.deviation10);
}

static double board15(const struct zbp_world *w, double from, double to)
{
    double sum = 0;
    for (int row = (int)ceil(from/ZBP_FOOT_M); row <= (int)floor(to/ZBP_FOOT_M); ++row)
        sum += w->oil.film_um[row][14];
    return sum;
}

static void ledger(const struct zbp_world *w)
{
    const struct zbp_lane_oil *o = &w->oil;
    double sum = 0;
    for (unsigned row = 0; row < ZBP_OIL_ZONES; ++row)
        for (unsigned col = 0; col < ZBP_OIL_BOARDS; ++col)
            sum += o->film_um[row][col];
    assert(fabs(sum - o->total_oil_lane) < 1e-6);
    assert(fabs(o->total_oil_initial - sum - o->total_oil_absorbed - o->total_oil_on_ball) < 1e-6);
}

static void carrydown(void)
{
    struct zbp_world w;
    struct zbp_ball_spec spec = spec_for(6.804);
    spec.rg_diff_m = spec.psa_diff_m = 0;
    assert(zbp_ball_spec_inertia(&spec) == ZCONTRACT_OK);
    assert(zbp_world_init(&w, ZBP_OIL_HOUSE_40FT) == ZCONTRACT_OK);
    struct zbp_release r = {.start_board=15,.speed_mps=8,.rev_rpm=350,.axis_rotation_deg=2};
    double front_start = board15(&w,3,10), back_start = board15(&w,12.5,15);
    double first_hook = 0, first_x = 0, front15 = 0, back15 = 0, final_hook = 0;
    for (unsigned shot = 1; shot <= 16; ++shot) {
        assert(zbp_ball_release(&w, &spec, &r) == ZCONTRACT_OK);
        struct track path = follow(&w, 15.8, 0);
        assert(!w.ball.gutter && w.ball.body.pos.z >= 15.8);
        ledger(&w);
        if (shot == 1) { first_hook = path.hook_z; first_x = w.ball.body.pos.x; }
        if (shot == 15) { front15 = board15(&w,3,10); back15 = board15(&w,12.5,15); }
        if (shot == 16) final_hook = path.hook_z;
    }
    assert(front15 < front_start - 1 && back15 > back_start + 1);
    assert(first_hook > 11.7 && final_hook > 0 && fabs(final_hook - first_hook) > 0.2);
    assert(fabs(w.ball.body.pos.x - first_x) > 0.001 && w.oil.total_oil_absorbed > 0);
    printf("carrydown board15 front=%.3f->%.3f back=%.3f->%.3f hook1/16=%.4f/%.4f m\n",
           front_start, front15, back_start, back15, first_hook, final_hook);
}

static double airborne_flare(bool asymmetric)
{
    struct zbp_world w;
    struct zbp_ball_spec spec = spec_for(6.804);
    if (!asymmetric) spec.rg_diff_m = spec.psa_diff_m = 0;
    assert(zbp_ball_spec_inertia(&spec) == ZCONTRACT_OK);
    struct zbp_release r = {15,0.7,8,0,0,350,60,8,35};
    assert(zbp_world_init(&w, ZBP_OIL_DRY) == ZCONTRACT_OK);
    assert(zbp_ball_release(&w, &spec, &r) == ZCONTRACT_OK);
    for (unsigned i = 0; i < 6; ++i) advance(&w, 0.05);
    assert(w.ball.phase == ZBP_PHASE_AIRBORNE);
    return w.ball.flare_deg;
}

struct pin_metrics {
    unsigned ball_hits, pairs, kicks, messengers;
    double entry_deg, headpin_deflection;
    unsigned rebounded;
};

static void record(struct pin_metrics *m, struct zbp_event ev, struct zbp_body before,
                   struct zbp_body after)
{
    if (ev.type == ZBP_EVT_PIN_HIT) {
        if (m->ball_hits++ == 0)
            m->entry_deg = fabs(atan2(before.vel.x, before.vel.z) * DEG_PER_RAD);
        if (ev.body_b == 1 && m->headpin_deflection == 0)
            m->headpin_deflection = fabs(after.vel.x - before.vel.x);
    } else if (ev.type == ZBP_EVT_PIN_PIN) {
        ++m->pairs;
        if (m->rebounded & ((1u << ev.body_a) | (1u << ev.body_b))) ++m->messengers;
    } else if (ev.type == ZBP_EVT_KICKBACK) {
        ++m->kicks;
        m->rebounded |= 1u << ev.body_a;
    }
}

static struct pin_metrics play(struct zbp_world *w)
{
    struct pin_metrics m = {0};
    double last_event = 0;
    for (unsigned i = 0; i < 7*TICKS_PER_SECOND; ++i) {
        struct zbp_event events[64];
        size_t count;
        struct zbp_body before = w->ball.body;
        assert(zbp_world_step(w, ZBP_SUBSTEP_S, events, 64, &count) == ZCONTRACT_OK);
        for (size_t j = 0; j < count; ++j) {
            assert(events[j].time_s >= last_event);
            last_event = events[j].time_s;
            record(&m, events[j], before, w->ball.body);
        }
        if (zbp_world_settled(w)) break;
    }
    return m;
}

static unsigned mass_hit(double mass, double *deflection)
{
    struct zbp_world w;
    launch(&w, ZBP_OIL_DRY, mass, (struct zbp_release){15,0,8,-5,0,0,0,0,0});
    w.ball.body.pos.x = 0.115;
    w.ball.body.pos.z = 17.9;
    w.ball.body.omega.x = w.ball.body.vel.z / ZBP_BALL_RADIUS_M;
    w.ball.body.omega.z = -w.ball.body.vel.x / ZBP_BALL_RADIUS_M;
    *deflection = play(&w).headpin_deflection;
    return ZBP_PIN_COUNT - zbp_world_standing(&w);
}

static void strike(void)
{
    double heavy, light;
    unsigned heavy_pins = mass_hit(7.25, &heavy), light_pins = mass_hit(2.72, &light);
    assert(heavy > 0 && heavy < light && heavy_pins >= light_pins);
    printf("mass heavy/light lateral-deflection=%.5f/%.5f m/s pins=%u/%u\n",
           heavy, light, heavy_pins, light_pins);

    struct zbp_world w;
    launch(&w, ZBP_OIL_HOUSE_40FT, 6.804, (struct zbp_release){10,0,8,2.3,0,350,46,8,35});
    struct pin_metrics m = play(&w);
    assert(m.entry_deg >= 4 && m.entry_deg <= 6 && m.ball_hits && m.pairs && m.kicks);
    assert(m.messengers > 0 && zbp_world_settled(&w));
    assert(w.knocked_mask == 0x3ff && zbp_world_standing(&w) == 0);
    uint64_t digest = zbp_world_digest(&w);
    printf("strike entry=%.4f deg pins=10 ball-pin=%u pin-pin=%u kickback=%u rebounds-to-pins=%u digest=%016" PRIx64 "\n",
           m.entry_deg, m.ball_hits, m.pairs, m.kicks, m.messengers, digest);
    assert(digest == UINT64_C(0x11ec58d6f1e8c9cf));
}

static void gutter(void)
{
    struct zbp_world w;
    launch(&w, ZBP_OIL_HOUSE_40FT, 6.804, (struct zbp_release){2,0,8,5,0,0,0,0,0});
    unsigned entries = 0, hits = 0;
    double low = INFINITY, previous_y = w.ball.body.pos.y;
    for (unsigned i = 0; i < 5*TICKS_PER_SECOND && !w.ball.pit; ++i) {
        struct zbp_event events[8];
        size_t count;
        assert(zbp_world_step(&w,ZBP_SUBSTEP_S,events,8,&count) == ZCONTRACT_OK);
        for (size_t j = 0; j < count; ++j) {
            if (events[j].type == ZBP_EVT_GUTTER) ++entries;
            if (events[j].type == ZBP_EVT_PIN_HIT) ++hits;
        }
        if (w.ball.gutter) {
            assert(w.ball.body.pos.x >= ZBP_LANE_WIDTH_M/2);
            assert(fabs(w.ball.body.pos.y - previous_y) < 0.012);
            low = fmin(low, w.ball.body.pos.y);
        }
        previous_y = w.ball.body.pos.y;
    }
    assert(entries == 1 && w.ball.pit && low < 0.06 && hits == 0 && zbp_world_standing(&w) == 10);
    printf("gutter entries=%u minimum-center=%.5f m pins=0\n", entries, low);
}

int main(void)
{
    bounce();
    fast_loft();
    hook_and_oil_contrast();
    carrydown();
    double asym = airborne_flare(true), symmetric = airborne_flare(false);
    assert(asym > 1 && symmetric < 1e-8);
    printf("torque-free flare asymmetric/spherical=%.5f/%.5f deg\n", asym, symmetric);
    strike();
    gutter();
    validation();
    rack_and_time();
    return 0;
}
