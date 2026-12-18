/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zracing/zracing.h"

#include <stddef.h>
#include <stdint.h>

enum {
    ZRACING_TURN = 65536,
    ZRACING_Q15 = 32767,
    ZRACING_WHEELBASE_MM = 2600,
    ZRACING_TRACK_MM = 1500,
    ZRACING_SAVE_MAGIC = 0x5A524143u
};

static int32_t iabs32(int32_t v)
{
    return v < 0 ? -v : v;
}

static int32_t iclamp(int32_t v, int32_t lo, int32_t hi)
{
    if (v < lo) return lo;
    return v > hi ? hi : v;
}

static int32_t iwrap_turn(int32_t a)
{
    a %= ZRACING_TURN;
    if (a < 0) a += ZRACING_TURN;
    return a;
}

static int32_t zsin_q15(int32_t a)
{
    int sign = 1;
    int64_t x, x2, x3, x5, x7, s;
    int32_t out;

    a = iwrap_turn(a);
    if (a >= 32768) {
        a -= 32768;
        sign = -1;
    }
    if (a > 16384) a = 32768 - a;
    x = (int64_t)a * 52707178 / 32768;
    x2 = x * x / (1 << 24);
    x3 = x2 * x / (1 << 24);
    x5 = x3 * x2 / (1 << 24);
    x7 = x5 * x2 / (1 << 24);
    s = x - x3 / 6 + x5 / 120 - x7 / 5040;
    out = (int32_t)(s >> 9);
    if (out > ZRACING_Q15) out = ZRACING_Q15;
    if (out < -ZRACING_Q15) out = -ZRACING_Q15;
    return sign * out;
}

static int32_t zcos_q15(int32_t a)
{
    return zsin_q15(a + 16384);
}

static int32_t ztan_q15(int32_t a)
{
    int32_t c = zcos_q15(a);
    int32_t s = zsin_q15(a);
    if (c > -64 && c < 64) {
        if (c < 0) c = -64;
        else c = 64;
    }
    return (int32_t)(((int64_t)s * ZRACING_Q15) / c);
}

static int32_t zatan_unit(int32_t t_q15)
{
    int neg = 0;
    int64_t z, z2, num;
    if (t_q15 < 0) {
        neg = 1;
        t_q15 = -t_q15;
    }
    if (t_q15 > ZRACING_Q15) t_q15 = ZRACING_Q15;
    z = t_q15;
    z2 = z * z / ZRACING_Q15;
    num = (z * 8192) / ZRACING_Q15;
    num += ((ZRACING_Q15 - z) * z / ZRACING_Q15) * 1400 / ZRACING_Q15;
    (void)z2;
    if (num > 8192) num = 8192;
    return neg ? (int32_t)(-num) : (int32_t)num;
}

static int32_t zatan2_turn(int32_t y, int32_t x)
{
    int32_t ax = iabs32(x);
    int32_t ay = iabs32(y);
    int32_t ang;
    if (x == 0 && y == 0) return 0;
    if (ax >= ay) {
        int32_t t = ax == 0 ? 0 : (int32_t)(((int64_t)ay * ZRACING_Q15) / ax);
        ang = zatan_unit(t);
    } else {
        int32_t t = ay == 0 ? 0 : (int32_t)(((int64_t)ax * ZRACING_Q15) / ay);
        ang = 16384 - zatan_unit(t);
    }
    if (x < 0 && y >= 0) ang = 32768 - ang;
    else if (x < 0 && y < 0) ang = 32768 + ang;
    else if (x >= 0 && y < 0) ang = ZRACING_TURN - ang;
    return iwrap_turn(ang);
}

static uint32_t isqrt_u64(uint64_t x)
{
    uint64_t op = x;
    uint64_t res = 0;
    uint64_t one = 1ull << 62;
    while (one > op) one >>= 2;
    while (one != 0) {
        if (op >= res + one) {
            op -= res + one;
            res = (res >> 1) + one;
        } else {
            res >>= 1;
        }
        one >>= 2;
    }
    return (uint32_t)res;
}

static uint32_t zcrc32(const uint8_t *data, size_t n)
{
    uint32_t crc = 0xFFFFFFFFu;
    size_t i;
    int b;
    for (i = 0; i < n; i++) {
        crc ^= data[i];
        for (b = 0; b < 8; b++) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static void wr_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr_u32(uint8_t *p, uint32_t v)
{
    for (size_t i = 0; i < sizeof v; ++i) {
        p[i] = (uint8_t)v;
        v >>= 8;
    }
}

static uint16_t rd_u16(const uint8_t *p)
{
    uint16_t v = 0;
    for (size_t i = sizeof v; i > 0; --i)
        v = (uint16_t)((v << 8) | p[i - 1]);
    return v;
}

static uint32_t rd_u32(const uint8_t *p)
{
    return (uint32_t)rd_u16(p) | ((uint32_t)rd_u16(p + 2) << 16);
}

static uint32_t sector_hash(uint32_t seed, uint32_t sector)
{
    uint32_t x = seed ^ (sector * 0x9E3779B9u);
    x ^= x >> 16;
    x *= 0x7FEB352Du;
    x ^= x >> 15;
    x *= 0x846CA68Bu;
    x ^= x >> 16;
    return x;
}

void zracing_tune_default(zracing_tune *tune)
{
    if (!tune) return;
    tune->aero = 400;
    tune->grip = 700;
    tune->engine_power = 220;
    tune->suspension_stiffness = 500;
    tune->mass = 1200;
}

int zracing_tune_valid(const zracing_tune *tune)
{
    if (!tune) return 0;
    if (tune->aero < ZRACING_AERO_MIN || tune->aero > ZRACING_AERO_MAX) return 0;
    if (tune->grip < ZRACING_GRIP_MIN || tune->grip > ZRACING_GRIP_MAX) return 0;
    if (tune->engine_power < ZRACING_POWER_MIN || tune->engine_power > ZRACING_POWER_MAX)
        return 0;
    if (tune->suspension_stiffness < ZRACING_STIFF_MIN
        || tune->suspension_stiffness > ZRACING_STIFF_MAX)
        return 0;
    if (tune->mass < ZRACING_MASS_MIN || tune->mass > ZRACING_MASS_MAX) return 0;
    return 1;
}

static int cp_index(int i)
{
    int n = ZRACING_CP;
    i %= n;
    if (i < 0) i += n;
    return i;
}

static void sample_spline(const zracing_world *world, int32_t progress, zracing_cp *out)
{
    int seg = progress / ZRACING_TURN;
    int32_t t = progress % ZRACING_TURN;
    const zracing_cp *p0;
    const zracing_cp *p1;
    const zracing_cp *p2;
    const zracing_cp *p3;
    int64_t tt, t2, t3;
    int axis;
    int32_t pts[4][3];
    int32_t result[3];

    if (seg >= ZRACING_CP) seg = cp_index(seg);
    if (t < 0) t = 0;
    p0 = &world->cp[cp_index(seg - 1)];
    p1 = &world->cp[cp_index(seg)];
    p2 = &world->cp[cp_index(seg + 1)];
    p3 = &world->cp[cp_index(seg + 2)];
    pts[0][0] = p0->x; pts[0][1] = p0->y; pts[0][2] = p0->z;
    pts[1][0] = p1->x; pts[1][1] = p1->y; pts[1][2] = p1->z;
    pts[2][0] = p2->x; pts[2][1] = p2->y; pts[2][2] = p2->z;
    pts[3][0] = p3->x; pts[3][1] = p3->y; pts[3][2] = p3->z;
    tt = t;
    t2 = tt * tt / ZRACING_TURN;
    t3 = t2 * tt / ZRACING_TURN;
    for (axis = 0; axis < 3; axis++) {
        int64_t p0v = pts[0][axis];
        int64_t p1v = pts[1][axis];
        int64_t p2v = pts[2][axis];
        int64_t p3v = pts[3][axis];
        int64_t v = (2 * p1v)
            + ((-p0v + p2v) * tt) / ZRACING_TURN
            + ((2 * p0v - 5 * p1v + 4 * p2v - p3v) * t2) / ZRACING_TURN
            + ((-p0v + 3 * p1v - 3 * p2v + p3v) * t3) / ZRACING_TURN;
        v /= 2;
        if (v > 2000000000ll) v = 2000000000ll;
        if (v < -2000000000ll) v = -2000000000ll;
        result[axis] = (int32_t)v;
    }
    out->x = result[0];
    out->y = result[1];
    out->z = result[2];
}

static int32_t measure_sector(const zracing_world *world, int seg)
{
    zracing_cp prev, cur;
    int k;
    int64_t len = 0;
    int32_t base = seg * ZRACING_TURN;
    sample_spline(world, base, &prev);
    for (k = 1; k <= 8; k++) {
        int64_t dx, dy;
        sample_spline(world, base + k * (ZRACING_TURN / 8), &cur);
        dx = (int64_t)cur.x - prev.x;
        dy = (int64_t)cur.y - prev.y;
        len += (int64_t)isqrt_u64((uint64_t)(dx * dx + dy * dy));
        prev = cur;
    }
    if (len < 1000) len = 1000;
    if (len > 2000000000ll) len = 2000000000ll;
    return (int32_t)len;
}

static void build_track(zracing_world *world)
{
    int i;
    for (i = 0; i < ZRACING_CP; i++) {
        int32_t ang = i * (ZRACING_TURN / ZRACING_CP);
        int32_t wob = zsin_q15(ang * 3);
        int32_t rad = 28000 + (int32_t)(((int64_t)wob * 4500) / ZRACING_Q15);
        int32_t elev = (int32_t)(((int64_t)zsin_q15(ang * 2) * 1800) / ZRACING_Q15);
        world->cp[i].x = (int32_t)(((int64_t)rad * zcos_q15(ang)) / ZRACING_Q15);
        world->cp[i].y = (int32_t)(((int64_t)rad * zsin_q15(ang)) / ZRACING_Q15);
        world->cp[i].z = elev;
    }
    for (i = 0; i < ZRACING_CP; i++)
        world->sector_len[i] = measure_sector(world, i);
}

static void place_car(zracing_world *world, int index)
{
    zracing_car *car = &world->cars[index];
    zracing_cp a, b;
    int32_t prog;
    car->progress = (int32_t)((index % ZRACING_CP) * ZRACING_TURN + 64);
    prog = car->progress;
    sample_spline(world, prog, &a);
    sample_spline(world, prog + 512, &b);
    car->x = a.x;
    car->y = a.y;
    car->z = a.z;
    car->heading = zatan2_turn(b.y - a.y, b.x - a.x);
    car->speed = 0;
    car->rpm = 800;
    car->slip = 0;
    car->lateral = 0;
    car->steer_inner = 0;
    car->steer_outer = 0;
    car->wheel[0] = car->wheel[1] = car->wheel[2] = car->wheel[3] = 400;
    car->accel = 0;
    car->lap_ticks = 0;
    car->best_lap = 0;
    car->penalty = 0;
    car->lap = 0;
    car->checkpoint = (uint16_t)(index % ZRACING_CP);
    car->shortcut_rejects = 0;
    car->off_track = 0;
    car->visited = (uint16_t)(1u << (index % ZRACING_CP));
    car->gear = 0;
}

int zracing_world_init(zracing_world *world, uint32_t seed, int racers)
{
    int i;
    if (!world) return -1;
    if (racers < 1 || racers > ZRACING_MAX_RACERS) return -1;
    for (i = 0; i < (int)sizeof(*world); i++)
        ((uint8_t *)world)[i] = 0;
    world->seed = seed ? seed : 1u;
    world->racer_count = racers;
    build_track(world);
    for (i = 0; i < racers; i++) {
        zracing_tune_default(&world->tunes[i]);
        place_car(world, i);
    }
    world->career.tier = 1;
    return 0;
}

int zracing_set_input(zracing_world *world, int car, zracing_input input)
{
    if (!world || car < 0 || car >= world->racer_count) return -1;
    input.throttle = (int16_t)iclamp(input.throttle, -1000, 1000);
    input.steer = (int16_t)iclamp(input.steer, -1000, 1000);
    input.brake = (int16_t)iclamp(input.brake, 0, 1000);
    world->inputs[car] = input;
    return 0;
}

int zracing_set_tune(zracing_world *world, int car, const zracing_tune *tune)
{
    if (!world || !tune || car < 0 || car >= world->racer_count) return -1;
    if (!zracing_tune_valid(tune)) return -1;
    world->tunes[car] = *tune;
    return 0;
}

int zracing_sample_sector(const zracing_world *world, int sector, zracing_sector *out)
{
    zracing_cp p, ahead, back;
    int32_t base, dx1, dy1, dx2, dy2;
    int64_t cross, mag;
    int32_t curv;
    uint32_t h;
    if (!world || !out) return -1;
    if (sector < 0 || sector >= ZRACING_CP) return -1;
    base = sector * ZRACING_TURN + ZRACING_TURN / 2;
    sample_spline(world, base, &p);
    sample_spline(world, base - ZRACING_TURN / 8, &back);
    sample_spline(world, base + ZRACING_TURN / 8, &ahead);
    dx1 = p.x - back.x;
    dy1 = p.y - back.y;
    dx2 = ahead.x - p.x;
    dy2 = ahead.y - p.y;
    cross = (int64_t)dx1 * dy2 - (int64_t)dy1 * dx2;
    mag = (int64_t)isqrt_u64((uint64_t)((int64_t)dx1 * dx1 + (int64_t)dy1 * dy1));
    mag *= (int64_t)isqrt_u64((uint64_t)((int64_t)dx2 * dx2 + (int64_t)dy2 * dy2));
    if (mag < 1) mag = 1;
    curv = (int32_t)(cross * 1000 / mag);
    h = sector_hash(world->seed, (uint32_t)sector);
    out->index = sector;
    out->x = p.x;
    out->y = p.y;
    out->z = p.z;
    out->curvature = curv;
    out->banking = iclamp(curv / 6 + (int32_t)(h % 700u) - 350, -4000, 4000);
    out->elevation = p.z;
    out->half_width = ZRACING_HALF_WIDTH_MM + (int32_t)(h % 400u);
    out->checkpoint = 1;
    return 0;
}

int zracing_stream_window(const zracing_world *world, int car,
                          zracing_sector *out, int cap)
{
    int center, n, i;
    if (!world || !out || car < 0 || car >= world->racer_count || cap < 1) return -1;
    center = world->cars[car].progress / ZRACING_TURN;
    if (center >= ZRACING_CP) center = cp_index(center);
    n = cap < ZRACING_WINDOW ? cap : ZRACING_WINDOW;
    for (i = 0; i < n; i++) {
        int seg = cp_index(center - n / 2 + i);
        if (zracing_sample_sector(world, seg, &out[i]) != 0) return -1;
    }
    return n;
}

static void reject_shortcut(zracing_car *car)
{
    car->shortcut_rejects = (uint16_t)(car->shortcut_rejects + 1);
    car->progress = (int32_t)car->checkpoint * ZRACING_TURN;
    car->penalty += 60;
}

static void finish_lap(zracing_world *world, zracing_car *car)
{
    uint32_t lap_time = car->lap_ticks + car->penalty;
    car->lap = (uint16_t)(car->lap + 1);
    if (car->best_lap == 0 || lap_time < car->best_lap) car->best_lap = lap_time;
    zracing_progress_note_lap(&world->career, lap_time);
    car->visited = 1u;
    car->lap_ticks = 0;
    car->penalty = 0;
}

static void advance_checkpoint(zracing_world *world, zracing_car *car, int expect)
{
    car->checkpoint = (uint16_t)expect;
    car->visited = (uint16_t)(car->visited | (uint16_t)(1u << expect));
    if (expect == 0 && car->visited == (uint16_t)((1u << ZRACING_CP) - 1u))
        finish_lap(world, car);
}

static void note_checkpoints(zracing_world *world, zracing_car *car, int32_t prev)
{
    int prev_s = cp_index(prev / ZRACING_TURN);
    int now_s = cp_index(car->progress / ZRACING_TURN);
    int expect = cp_index((int)car->checkpoint + 1);
    int delta = now_s - prev_s;
    int crossed;
    if (delta < 0) delta += ZRACING_CP;
    if (delta > 1 || (now_s != (int)car->checkpoint && now_s != expect)) {
        reject_shortcut(car);
        return;
    }
    crossed = prev_s == (int)car->checkpoint && now_s == expect && delta == 1;
    if (crossed && car->speed > 0) {
        advance_checkpoint(world, car, expect);
        return;
    }
    if (now_s == expect && car->speed <= 0) reject_shortcut(car);
}

static void derive_pose(const zracing_world *world, zracing_car *car)
{
    zracing_cp p, ahead;
    int32_t tx, ty, nx, ny;
    int32_t mag;
    int32_t prog = car->progress;
    if (prog < 0) prog = 0;
    if (prog >= ZRACING_CP * ZRACING_TURN) prog %= ZRACING_CP * ZRACING_TURN;
    sample_spline(world, prog, &p);
    sample_spline(world, prog + 400, &ahead);
    tx = ahead.x - p.x;
    ty = ahead.y - p.y;
    mag = (int32_t)isqrt_u64((uint64_t)((int64_t)tx * tx + (int64_t)ty * ty));
    if (mag < 1) mag = 1;
    nx = -ty;
    ny = tx;
    car->x = p.x + (int32_t)(((int64_t)nx * car->lateral) / mag);
    car->y = p.y + (int32_t)(((int64_t)ny * car->lateral) / mag);
    car->z = p.z;
    car->heading = zatan2_turn(ty, tx);
}

static int32_t wheel_angle(int64_t radius)
{
    int32_t t;
    if (radius < 400) radius = 400;
    t = (int32_t)((int64_t)ZRACING_WHEELBASE_MM * ZRACING_Q15 / radius);
    return zatan_unit((int32_t)iclamp(t, 0, ZRACING_Q15));
}

static int32_t apply_steering(zracing_car *car, int16_t steer)
{
    int32_t delta = (int32_t)steer * 3600 / 1000;
    int32_t mag;
    int sign;
    int64_t radius, inner_r, outer_r;
    if (delta > -30 && delta < 30) {
        car->steer_inner = delta;
        car->steer_outer = delta;
        return delta;
    }
    mag = iabs32(ztan_q15(delta));
    if (mag < 40) {
        car->steer_inner = delta;
        car->steer_outer = delta;
        return delta;
    }
    sign = delta < 0 ? -1 : 1;
    radius = (int64_t)ZRACING_WHEELBASE_MM * ZRACING_Q15 / mag;
    inner_r = radius - (int64_t)ZRACING_TRACK_MM / 2;
    outer_r = radius + (int64_t)ZRACING_TRACK_MM / 2;
    car->steer_inner = sign * wheel_angle(inner_r);
    car->steer_outer = sign * wheel_angle(outer_r);
    return (car->steer_inner + car->steer_outer) / 2;
}

static void load_ratios(int32_t *ratios)
{
    ratios[0] = 340;
    ratios[1] = 250;
    ratios[2] = 190;
    ratios[3] = 155;
    ratios[4] = 130;
    ratios[5] = 110;
}

static void shift_gear(zracing_car *car, const int32_t *ratios, int32_t *ratio, int32_t *rpm)
{
    if (*rpm > 7200 && car->gear + 1 < ZRACING_GEARS) {
        car->gear = (uint8_t)(car->gear + 1);
    } else if (*rpm < 2400 && car->gear > 0 && car->speed > 0) {
        car->gear = (uint8_t)(car->gear - 1);
    } else {
        return;
    }
    *ratio = ratios[car->gear];
    *rpm = (int32_t)(((int64_t)iabs32(car->speed) * *ratio) / 1000);
}

static void apply_power(zracing_car *car, const zracing_tune *tune,
                        zracing_input in, int32_t mass)
{
    int32_t ratios[ZRACING_GEARS];
    int32_t ratio, rpm, curve, force, drag, accel;
    load_ratios(ratios);
    if (car->gear >= ZRACING_GEARS) car->gear = (uint8_t)(ZRACING_GEARS - 1);
    ratio = ratios[car->gear];
    rpm = (int32_t)(((int64_t)iabs32(car->speed) * ratio) / 1000);
    if (rpm < 800) rpm = 800;
    if (rpm > 9000) rpm = 9000;
    shift_gear(car, ratios, &ratio, &rpm);
    if (rpm < 800) rpm = 800;
    if (rpm > 9000) rpm = 9000;
    car->rpm = rpm;
    curve = 1000 - iabs32(rpm - 4600) / 6;
    if (curve < 120) curve = 120;
    force = (int32_t)(((int64_t)tune->engine_power * curve / 100) * ratio / 180);
    force = (int32_t)(((int64_t)force * in.throttle) / 1000);
    if (force < 0) force = 0;
    drag = (int32_t)(((int64_t)tune->aero * car->speed / 1000) * (car->speed / 1000) / 8);
    accel = (int32_t)(((int64_t)force * 1000) / mass) - drag;
    accel -= (int32_t)in.brake * 12;
    accel -= 250;
    car->accel = accel;
    car->speed += accel / ZRACING_HZ;
    if (car->speed < 0) car->speed = 0;
    if (car->speed > 90000) car->speed = 90000;
}

static int sector_index(const zracing_car *car)
{
    int sec_i = car->progress / ZRACING_TURN;
    if (sec_i < 0 || sec_i >= ZRACING_CP) sec_i = cp_index(sec_i);
    return sec_i;
}

static void load_one_wheel(zracing_car *car, const zracing_sector *sec,
                           int32_t stiff, int i)
{
    int front = i < 2;
    int left = (i & 1) == 0;
    int32_t load_long = car->accel / 20;
    int32_t load_lat = car->slip / 10;
    int32_t bank = sec->banking;
    int32_t comp = 420;
    comp += front ? load_long : -load_long;
    comp += left ? (load_lat + bank / 8) : -(load_lat + bank / 8);
    comp = (int32_t)(((int64_t)comp * 500) / stiff);
    comp += sec->elevation / 30;
    car->wheel[i] = iclamp(comp, 0, 1000);
}

static void apply_suspension(zracing_world *world, zracing_car *car, const zracing_tune *tune)
{
    zracing_sector sec;
    int32_t stiff = tune->suspension_stiffness;
    int i;
    int sec_i = sector_index(car);
    if (zracing_sample_sector(world, sec_i, &sec) != 0) return;
    if (stiff < 1) stiff = 1;
    for (i = 0; i < 4; i++) load_one_wheel(car, &sec, stiff, i);
}

static int32_t contact_grip(const zracing_car *car, int32_t grip)
{
    int32_t contact = 0;
    int i;
    for (i = 0; i < 4; i++) contact += 1000 - iabs32(car->wheel[i] - 400);
    if (contact < 400) contact = 400;
    grip = (int32_t)(((int64_t)grip * contact) / 4000);
    if (grip < 40) grip = 40;
    return grip;
}

static void apply_slip(zracing_car *car, int32_t steer_ang, int32_t grip)
{
    int32_t demand = (int32_t)(((int64_t)iabs32(steer_ang) * car->speed) / 40000);
    if (demand > grip) {
        int32_t excess = demand - grip;
        int sign = steer_ang < 0 ? -1 : 1;
        car->slip += sign * (excess / 3);
        car->speed -= excess / 30;
        if (car->speed < 0) car->speed = 0;
    } else {
        car->slip = car->slip * 3 / 4;
    }
    car->slip = iclamp(car->slip, -20000, 20000);
    car->lateral += car->slip / 8;
    car->lateral = (int32_t)(((int64_t)car->lateral * 980) / 1000);
}

static void advance_along(zracing_world *world, zracing_car *car)
{
    int sec_i = sector_index(car);
    int32_t along = car->speed / ZRACING_HZ;
    int32_t add;
    if (iabs32(car->slip) > 200)
        along = (int32_t)(((int64_t)along * 900) / (900 + iabs32(car->slip) / 10));
    if (world->sector_len[sec_i] < 1) world->sector_len[sec_i] = 1;
    add = (int32_t)(((int64_t)along * ZRACING_TURN) / world->sector_len[sec_i]);
    car->progress += add;
    if (car->progress >= ZRACING_CP * ZRACING_TURN)
        car->progress -= ZRACING_CP * ZRACING_TURN;
    if (car->progress < 0) car->progress += ZRACING_CP * ZRACING_TURN;
}

static void clamp_lateral(zracing_world *world, zracing_car *car)
{
    zracing_sector sec;
    int sec_i = sector_index(car);
    if (zracing_sample_sector(world, sec_i, &sec) != 0) return;
    if (iabs32(car->lateral) > sec.half_width) {
        car->off_track = 1;
        car->lateral = car->lateral > 0 ? sec.half_width : -sec.half_width;
        car->speed = car->speed * 4 / 5;
        car->penalty += 1;
    } else {
        car->off_track = 0;
    }
}

static void step_one(zracing_world *world, int index)
{
    zracing_car *car = &world->cars[index];
    const zracing_tune *tune = &world->tunes[index];
    zracing_input in = world->inputs[index];
    int32_t prev = car->progress;
    int32_t mass = tune->mass;
    int32_t steer_ang;
    if (mass <= 0) mass = ZRACING_MASS_MIN;
    steer_ang = apply_steering(car, in.steer);
    apply_power(car, tune, in, mass);
    apply_suspension(world, car, tune);
    apply_slip(car, steer_ang, contact_grip(car, tune->grip));
    advance_along(world, car);
    if (world->authoritative_nudge && index == 0 && world->tick == 100)
        car->lateral += 2000;
    note_checkpoints(world, car, prev);
    clamp_lateral(world, car);
    derive_pose(world, car);
    car->lap_ticks += 1;
}

void zracing_step_car(zracing_world *world, int car)
{
    if (!world || car < 0 || car >= world->racer_count) return;
    step_one(world, car);
}

void zracing_step(zracing_world *world)
{
    int i;
    uint64_t h;
    if (!world) return;
    for (i = 0; i < world->racer_count; i++) step_one(world, i);
    world->tick += 1;
    h = world->digest_acc ^ (0x100000001B3ull * (uint64_t)world->tick);
    for (i = 0; i < world->racer_count; i++) {
        h ^= (uint64_t)(uint32_t)world->cars[i].x * 0x9E3779B185EBCA87ull;
        h *= 0x100000001B3ull;
        h ^= (uint64_t)(uint32_t)world->cars[i].y;
        h *= 0x100000001B3ull;
        h ^= (uint64_t)(uint32_t)world->cars[i].speed;
        h *= 0x100000001B3ull;
        h ^= (uint64_t)(uint32_t)world->cars[i].progress;
    }
    world->digest_acc = h;
}

int zracing_follow_input(const zracing_world *world, int car, zracing_input *out)
{
    zracing_cp p, ahead;
    int32_t want, err, steer;
    const zracing_car *c;
    if (!world || !out || car < 0 || car >= world->racer_count) return -1;
    c = &world->cars[car];
    sample_spline(world, c->progress, &p);
    sample_spline(world, c->progress + 700, &ahead);
    want = zatan2_turn(ahead.y - p.y, ahead.x - p.x);
    err = want - c->heading;
    if (err > 32768) err -= ZRACING_TURN;
    if (err < -32768) err += ZRACING_TURN;
    err -= c->lateral / 40;
    steer = iclamp(err / 4, -1000, 1000);
    out->steer = (int16_t)steer;
    out->throttle = 1000;
    out->brake = 0;
    if (iabs32(c->lateral) > ZRACING_HALF_WIDTH_MM / 2) out->throttle = 700;
    return 0;
}

void zracing_progress_note_lap(zracing_progress *prog, uint32_t lap_ticks)
{
    uint32_t tier;
    if (!prog || lap_ticks == 0) return;
    if (prog->best_lap == 0 || lap_ticks < prog->best_lap) prog->best_lap = lap_ticks;
    if (prog->xp < 4000000000u) prog->xp += 250;
    prog->races = (uint16_t)(prog->races + 1u);
    tier = 1u + prog->xp / 1000u;
    if (tier > 50u) tier = 50u;
    prog->tier = (uint16_t)tier;
}

static int progress_tier_ok(const zracing_progress *prog)
{
    uint32_t expect;
    if (!prog) return 0;
    expect = 1u + prog->xp / 1000u;
    if (expect > 50u) expect = 50u;
    return prog->tier == (uint16_t)expect;
}

int zracing_save_write(const zracing_progress *prog, uint8_t *out, size_t out_cap)
{
    uint32_t crc;
    if (!prog || !out || out_cap < (size_t)ZRACING_SAVE_BYTES) return -1;
    if (!progress_tier_ok(prog)) return -1;
    wr_u32(out + 0, ZRACING_SAVE_MAGIC);
    wr_u32(out + 4, prog->best_lap);
    wr_u32(out + 8, prog->xp);
    wr_u16(out + 12, prog->tier);
    wr_u16(out + 14, prog->races);
    wr_u32(out + 16, 0);
    crc = zcrc32(out, 20);
    wr_u32(out + 20, crc);
    return 0;
}

int zracing_save_read(const uint8_t *in, size_t in_len, zracing_progress *prog)
{
    uint32_t crc, got;
    zracing_progress tmp;
    if (!in || !prog || in_len != (size_t)ZRACING_SAVE_BYTES) return -1;
    if (rd_u32(in + 0) != ZRACING_SAVE_MAGIC) return -1;
    if ((in[16] | in[17] | in[18] | in[19]) != 0) return -1;
    got = rd_u32(in + 20);
    crc = zcrc32(in, 20);
    if (crc != got) return -1;
    tmp.best_lap = rd_u32(in + 4);
    tmp.xp = rd_u32(in + 8);
    tmp.tier = rd_u16(in + 12);
    tmp.races = rd_u16(in + 14);
    if (!progress_tier_ok(&tmp)) return -1;
    *prog = tmp;
    return 0;
}

uint64_t zracing_digest(const zracing_world *world)
{
    uint64_t h = 14695981039346656037ull;
    int i;
    if (!world) return 0;
    h ^= world->seed;
    h *= 0x100000001B3ull;
    h ^= world->tick;
    h *= 0x100000001B3ull;
    h ^= world->digest_acc;
    for (i = 0; i < world->racer_count; i++) {
        const zracing_car *c = &world->cars[i];
        h ^= (uint64_t)(uint32_t)c->x;
        h *= 0x100000001B3ull;
        h ^= (uint64_t)(uint32_t)c->y;
        h *= 0x100000001B3ull;
        h ^= (uint64_t)(uint32_t)c->z;
        h *= 0x100000001B3ull;
        h ^= (uint64_t)(uint32_t)c->heading;
        h *= 0x100000001B3ull;
        h ^= (uint64_t)(uint32_t)c->speed;
        h *= 0x100000001B3ull;
        h ^= (uint64_t)(uint32_t)c->progress;
        h *= 0x100000001B3ull;
        h ^= c->lap;
        h *= 0x100000001B3ull;
        h ^= c->checkpoint;
        h *= 0x100000001B3ull;
        h ^= (uint64_t)(uint32_t)c->lateral;
        h *= 0x100000001B3ull;
    }
    return h;
}

int zracing_ghost_begin(zracing_ghost *ghost, const zracing_world *world, int car)
{
    if (!ghost || !world || car < 0 || car >= world->racer_count) return -1;
    ghost->seed = world->seed;
    ghost->count = 0;
    ghost->tune = world->tunes[car];
    return 0;
}

int zracing_ghost_push(zracing_ghost *ghost, zracing_input input)
{
    if (!ghost || ghost->count >= ZRACING_GHOST_CAP) return -1;
    ghost->frames[ghost->count] = input;
    ghost->count += 1;
    return 0;
}

uint64_t zracing_ghost_play(const zracing_ghost *ghost, zracing_world *scratch)
{
    uint32_t i;
    zracing_car pose0;
    if (!ghost || !scratch) return 0;
    if (ghost->count > (uint32_t)ZRACING_GHOST_CAP) return 0;
    if (!zracing_tune_valid(&ghost->tune)) return 0;
    if (zracing_world_init(scratch, ghost->seed, 1) != 0) return 0;
    if (scratch->tick != 0 || scratch->racer_count != 1) return 0;
    pose0 = scratch->cars[0];
    if (zracing_set_tune(scratch, 0, &ghost->tune) != 0) return 0;
    scratch->cars[0] = pose0;
    for (i = 0; i < ghost->count; i++) {
        if (zracing_set_input(scratch, 0, ghost->frames[i]) != 0) return 0;
        zracing_step(scratch);
    }
    return zracing_digest(scratch);
}

static int append_ch(char *buf, size_t cap, size_t *n, char c)
{
    if (*n + 1 >= cap) return -1;
    buf[*n] = c;
    *n += 1;
    return 0;
}

static int append_raw(char *buf, size_t cap, size_t *n, const char *s)
{
    while (*s) {
        if (append_ch(buf, cap, n, *s) != 0) return -1;
        s++;
    }
    return 0;
}

static int append_u32(char *buf, size_t cap, size_t *n, uint32_t u)
{
    char tmp[16];
    int k = 0;
    int i;
    if (u == 0) return append_ch(buf, cap, n, '0');
    while (u && k < 16) {
        tmp[k++] = (char)('0' + (u % 10u));
        u /= 10u;
    }
    for (i = k - 1; i >= 0; i--) {
        if (append_ch(buf, cap, n, tmp[i]) != 0) return -1;
    }
    return 0;
}

static int append_i32(char *buf, size_t cap, size_t *n, int32_t v)
{
    uint32_t u;
    if (v < 0) {
        if (append_ch(buf, cap, n, '-') != 0) return -1;
        u = (uint32_t)(-(int64_t)v);
    } else {
        u = (uint32_t)v;
    }
    return append_u32(buf, cap, n, u);
}

static int emit_nums(char *buf, size_t cap, size_t *n, const char *const *pres,
                     const int *is_u, const uint32_t *uv, const int32_t *sv, int count)
{
    int i;
    for (i = 0; i < count; i++) {
        if (append_raw(buf, cap, n, pres[i]) != 0) return -1;
        if (is_u[i]) {
            if (append_u32(buf, cap, n, uv[i]) != 0) return -1;
        } else if (append_i32(buf, cap, n, sv[i]) != 0) {
            return -1;
        }
    }
    return 0;
}

static void fill_inspect(const zracing_world *world, const zracing_car *c,
                         const zracing_sector *sec, const char **pres, int *is_u,
                         uint32_t *uv, int32_t *sv)
{
    pres[0] = "{\"tick\":"; is_u[0] = 1; uv[0] = world->tick;
    pres[1] = ",\"racers\":"; is_u[1] = 0; sv[1] = world->racer_count;
    pres[2] = ",\"seed\":"; is_u[2] = 1; uv[2] = world->seed;
    pres[3] = ",\"car0\":{\"x\":"; is_u[3] = 0; sv[3] = c->x;
    pres[4] = ",\"y\":"; is_u[4] = 0; sv[4] = c->y;
    pres[5] = ",\"z\":"; is_u[5] = 0; sv[5] = c->z;
    pres[6] = ",\"speed\":"; is_u[6] = 0; sv[6] = c->speed;
    pres[7] = ",\"rpm\":"; is_u[7] = 0; sv[7] = c->rpm;
    pres[8] = ",\"gear\":"; is_u[8] = 0; sv[8] = c->gear;
    pres[9] = ",\"lap\":"; is_u[9] = 0; sv[9] = c->lap;
    pres[10] = ",\"checkpoint\":"; is_u[10] = 0; sv[10] = c->checkpoint;
    pres[11] = ",\"off\":"; is_u[11] = 0; sv[11] = c->off_track;
    pres[12] = ",\"slip\":"; is_u[12] = 0; sv[12] = c->slip;
    pres[13] = ",\"wheels\":["; is_u[13] = 0; sv[13] = c->wheel[0];
    pres[14] = ","; is_u[14] = 0; sv[14] = c->wheel[1];
    pres[15] = ","; is_u[15] = 0; sv[15] = c->wheel[2];
    pres[16] = ","; is_u[16] = 0; sv[16] = c->wheel[3];
    pres[17] = "]},\"sector\":{\"index\":"; is_u[17] = 0; sv[17] = sec->index;
    pres[18] = ",\"curvature\":"; is_u[18] = 0; sv[18] = sec->curvature;
    pres[19] = ",\"banking\":"; is_u[19] = 0; sv[19] = sec->banking;
    pres[20] = ",\"elevation\":"; is_u[20] = 0; sv[20] = sec->elevation;
    pres[21] = ",\"half_width\":"; is_u[21] = 0; sv[21] = sec->half_width;
    pres[22] = "},\"xp\":"; is_u[22] = 1; uv[22] = world->career.xp;
    pres[23] = ",\"tier\":"; is_u[23] = 0; sv[23] = world->career.tier;
}

int zracing_inspect_json(const zracing_world *world, char *buf, size_t cap)
{
    size_t n = 0;
    zracing_sector sec;
    const zracing_car *c;
    const char *pres[24];
    int is_u[24];
    uint32_t uv[24];
    int32_t sv[24];
    int i;
    if (!world || !buf || cap < 2 || world->racer_count < 1) return -1;
    for (i = 0; i < 24; i++) {
        is_u[i] = 0;
        uv[i] = 0;
        sv[i] = 0;
    }
    c = &world->cars[0];
    if (zracing_sample_sector(world, cp_index(c->progress / ZRACING_TURN), &sec) != 0)
        return -1;
    fill_inspect(world, c, &sec, pres, is_u, uv, sv);
    if (emit_nums(buf, cap, &n, pres, is_u, uv, sv, 24) != 0) return -1;
    if (append_raw(buf, cap, &n, "}") != 0) return -1;
    if (n >= cap) return -1;
    buf[n] = 0;
    return (int)n;
}

static int hist_slot(uint32_t tick)
{
    return (int)(tick % ZRACING_HIST);
}

int zracing_net_init(zracing_net *net, uint32_t seed)
{
    int i;
    if (!net) return -1;
    for (i = 0; i < (int)sizeof(*net); i++)
        ((uint8_t *)net)[i] = 0;
    if (zracing_world_init(&net->server, seed, 1) != 0) return -1;
    if (zracing_world_init(&net->client, seed, 1) != 0) return -1;
    net->server.authoritative_nudge = 1;
    net->rng = seed ? seed : 1u;
    net->loss_percent = ZRACING_LOSS_PERCENT;
    net->delay_ticks = ZRACING_DELAY_TICKS;
    net->render_x = net->client.cars[0].x;
    net->render_y = net->client.cars[0].y;
    return 0;
}

static int packet_dropped(zracing_net *net)
{
    uint32_t r = net->rng;
    r = r * 1664525u + 1013904223u;
    net->rng = r;
    return (int)(r % 100u) < net->loss_percent;
}

static int srv_input_at(const zracing_net *net, uint32_t tick, zracing_input *out)
{
    int slot = hist_slot(tick);
    if (!net->srv_have[slot] || net->srv_tick[slot] != tick) return 0;
    *out = net->srv_in[slot];
    return 1;
}

static int srv_gap_too_wide(const zracing_net *net, uint32_t need)
{
    uint32_t newest = 0;
    int found = 0;
    int i;
    for (i = 0; i < ZRACING_HIST; i++) {
        if (!net->srv_have[i]) continue;
        if (!found || net->srv_tick[i] > newest) {
            newest = net->srv_tick[i];
            found = 1;
        }
    }
    if (found && newest > need && (newest - need) > (uint32_t)ZRACING_REDUNDANCY)
        return 1;
    if (net->wall > need && (net->wall - need) >= (uint32_t)ZRACING_REDUNDANCY)
        return 1;
    return 0;
}

static zracing_input neutral_input(void)
{
    zracing_input z;
    z.throttle = 0;
    z.steer = 0;
    z.brake = 0;
    return z;
}

static zracing_input srv_hold_or_zero(const zracing_net *net, uint32_t need)
{
    zracing_input held = neutral_input();
    uint32_t best = 0;
    int have = 0;
    int i;
    for (i = 0; i < ZRACING_HIST; i++) {
        if (!net->srv_have[i] || net->srv_tick[i] > need) continue;
        if (!have || net->srv_tick[i] >= best) {
            best = net->srv_tick[i];
            held = net->srv_in[i];
            have = 1;
        }
    }
    if (!have) return held;
    if (need > best && (need - best) > (uint32_t)ZRACING_REDUNDANCY)
        return neutral_input();
    return held;
}

static void server_catch_up(zracing_net *net)
{
    int guard = 0;
    while (guard < ZRACING_HIST && net->server.tick <= net->wall) {
        uint32_t need = net->server.tick;
        zracing_input in;
        guard++;
        if (!srv_input_at(net, need, &in)) {
            if (!srv_gap_too_wide(net, need)) break;
            in = srv_hold_or_zero(net, need);
        }
        net->server.inputs[0] = in;
        zracing_step(&net->server);
    }
}

static void remember_client(zracing_net *net)
{
    int slot = hist_slot(net->client.tick);
    net->hist[slot] = net->client.cars[0];
    net->hist_tick[slot] = net->client.tick;
    net->hist_valid[slot] = 1;
    net->hist_career[slot] = net->client.career;
    net->hist_digest[slot] = net->client.digest_acc;
}

static int car_pose_diff(const zracing_car *local, const zracing_car *auth)
{
    if (local->x != auth->x || local->y != auth->y) return 1;
    if (local->lateral != auth->lateral || local->progress != auth->progress) return 1;
    if (local->speed != auth->speed) return 1;
    return 0;
}

static int career_diff(const zracing_progress *a, const zracing_progress *b)
{
    if (a->xp != b->xp || a->best_lap != b->best_lap) return 1;
    if (a->tier != b->tier || a->races != b->races) return 1;
    return 0;
}

static void apply_auth(zracing_net *net, const zracing_state_pkt *pkt)
{
    net->client.cars[0] = pkt->car;
    net->client.career = pkt->career;
    net->client.digest_acc = pkt->digest_acc;
    net->client.tick = pkt->tick;
}

static int inputs_span(const zracing_net *net, uint32_t from, uint32_t to)
{
    uint32_t t;
    if (from > to) return 1;
    for (t = from; t <= to; t++) {
        int is = hist_slot(t);
        if (!net->in_valid[is] || net->in_tick[is] != t) return 0;
    }
    return 1;
}

static int history_ready(const zracing_net *net, uint32_t tick)
{
    int slot = hist_slot(tick);
    if (tick > net->client.tick) return 0;
    if (net->client.tick - tick >= (uint32_t)ZRACING_HIST) return 0;
    if (!net->hist_valid[slot] || net->hist_tick[slot] != tick) return 0;
    return inputs_span(net, tick, net->wall);
}

static int replay_inputs(zracing_net *net)
{
    int guard = 0;
    while (net->client.tick <= net->wall && guard < ZRACING_HIST) {
        uint32_t idx = net->client.tick;
        int is = hist_slot(idx);
        guard++;
        if (!net->in_valid[is] || net->in_tick[is] != idx) return -1;
        net->client.inputs[0] = net->in_hist[is];
        zracing_step(&net->client);
        remember_client(net);
    }
    return 0;
}

static int snapshot_stale(const zracing_net *net, uint32_t tick)
{
    if (!net->have_auth) return 0;
    return tick <= net->last_auth_tick;
}

static void mark_auth(zracing_net *net, uint32_t tick)
{
    net->have_auth = 1;
    net->last_auth_tick = tick;
}

static void clear_client_hist(zracing_net *net)
{
    int i;
    for (i = 0; i < ZRACING_HIST; i++) net->hist_valid[i] = 0;
}

static zracing_input input_or_neutral(const zracing_net *net, uint32_t tick)
{
    int is = hist_slot(tick);
    if (net->in_valid[is] && net->in_tick[is] == tick) return net->in_hist[is];
    return neutral_input();
}

static void step_remember(zracing_net *net, zracing_input in)
{
    net->client.inputs[0] = in;
    zracing_step(&net->client);
    remember_client(net);
}

static void resync_expired(zracing_net *net, const zracing_state_pkt *pkt)
{
    uint32_t target = net->wall;
    clear_client_hist(net);
    apply_auth(net, pkt);
    remember_client(net);
    while (net->client.tick <= target)
        step_remember(net, input_or_neutral(net, net->client.tick));
    mark_auth(net, pkt->tick);
    net->rollbacks += 1;
}

static int state_mismatch(const zracing_net *net, const zracing_state_pkt *pkt)
{
    int slot = hist_slot(pkt->tick);
    if (car_pose_diff(&net->hist[slot], &pkt->car)) return 1;
    if (career_diff(&net->hist_career[slot], &pkt->career)) return 1;
    if (net->hist_digest[slot] != pkt->digest_acc) return 1;
    return 0;
}

static void client_reconcile(zracing_net *net, const zracing_state_pkt *pkt)
{
    if (!pkt || pkt->tick > net->client.tick) return;
    if (snapshot_stale(net, pkt->tick)) return;
    if (!history_ready(net, pkt->tick)) {
        resync_expired(net, pkt);
        return;
    }
    mark_auth(net, pkt->tick);
    if (!state_mismatch(net, pkt)) return;
    apply_auth(net, pkt);
    remember_client(net);
    if (replay_inputs(net) != 0) resync_expired(net, pkt);
    else net->rollbacks += 1;
}

static void enqueue_input(zracing_net *net)
{
    int i;
    zracing_input_pkt pkt;
    pkt.due_tick = net->wall + (uint32_t)net->delay_ticks;
    pkt.end_tick = net->wall;
    pkt.count = 0;
    pkt.live = 1;
    for (i = ZRACING_REDUNDANCY - 1; i >= 0; i--) {
        uint32_t t;
        int hs;
        if ((uint32_t)i > net->wall) continue;
        t = net->wall - (uint32_t)i;
        hs = hist_slot(t);
        if (!net->in_valid[hs] || net->in_tick[hs] != t) continue;
        pkt.recent[pkt.count] = net->in_hist[hs];
        pkt.count += 1;
    }
    net->sent += 1;
    if (packet_dropped(net)) {
        net->dropped += 1;
        return;
    }
    for (i = 0; i < ZRACING_PKT_Q; i++) {
        if (!net->in_q[i].live) {
            net->in_q[i] = pkt;
            return;
        }
    }
}

static void enqueue_state(zracing_net *net)
{
    int i;
    zracing_state_pkt st;
    if (net->server.tick == 0) return;
    st.due_tick = net->wall + (uint32_t)net->delay_ticks;
    st.tick = net->server.tick;
    st.car = net->server.cars[0];
    st.career = net->server.career;
    st.digest_acc = net->server.digest_acc;
    st.live = 1;
    net->sent += 1;
    if (packet_dropped(net)) {
        net->dropped += 1;
        return;
    }
    for (i = 0; i < ZRACING_PKT_Q; i++) {
        if (!net->st_q[i].live) {
            net->st_q[i] = st;
            return;
        }
    }
}

static void deliver_inputs(zracing_net *net)
{
    int i, k;
    for (i = 0; i < ZRACING_PKT_Q; i++) {
        if (!net->in_q[i].live || net->in_q[i].due_tick > net->wall) continue;
        for (k = 0; k < net->in_q[i].count; k++) {
            uint32_t t = net->in_q[i].end_tick - (uint32_t)(net->in_q[i].count - 1 - k);
            int hs = hist_slot(t);
            net->srv_in[hs] = net->in_q[i].recent[k];
            net->srv_tick[hs] = t;
            net->srv_have[hs] = 1;
        }
        net->in_q[i].live = 0;
    }
}

static void deliver_states(zracing_net *net)
{
    int i;
    for (i = 0; i < ZRACING_PKT_Q; i++) {
        if (!net->st_q[i].live || net->st_q[i].due_tick > net->wall) continue;
        client_reconcile(net, &net->st_q[i]);
        net->st_q[i].live = 0;
    }
}

static void correct_render(zracing_net *net, int32_t pred_x, int32_t pred_y)
{
    int32_t dx, dy, stepx, stepy, mag;
    net->err_x += net->client.cars[0].x - pred_x;
    net->err_y += net->client.cars[0].y - pred_y;
    dx = net->err_x;
    dy = net->err_y;
    stepx = iclamp(dx, -ZRACING_CORR_MAX_MM, ZRACING_CORR_MAX_MM);
    stepy = iclamp(dy, -ZRACING_CORR_MAX_MM, ZRACING_CORR_MAX_MM);
    net->err_x -= stepx;
    net->err_y -= stepy;
    net->render_x = net->client.cars[0].x - net->err_x;
    net->render_y = net->client.cars[0].y - net->err_y;
    mag = iabs32(stepx) > iabs32(stepy) ? iabs32(stepx) : iabs32(stepy);
    net->last_render_step = mag;
    if (mag > net->max_render_step) net->max_render_step = mag;
}

void zracing_net_tick(zracing_net *net, zracing_input input)
{
    int slot;
    int32_t pred_x, pred_y;
    if (!net) return;
    input.throttle = (int16_t)iclamp(input.throttle, -1000, 1000);
    input.steer = (int16_t)iclamp(input.steer, -1000, 1000);
    input.brake = (int16_t)iclamp(input.brake, 0, 1000);
    slot = hist_slot(net->wall);
    net->in_hist[slot] = input;
    net->in_tick[slot] = net->wall;
    net->in_valid[slot] = 1;
    net->client.inputs[0] = input;
    zracing_step(&net->client);
    remember_client(net);
    enqueue_input(net);
    enqueue_state(net);
    deliver_inputs(net);
    server_catch_up(net);
    pred_x = net->client.cars[0].x;
    pred_y = net->client.cars[0].y;
    deliver_states(net);
    correct_render(net, pred_x, pred_y);
    net->wall += 1;
}

static int pose_same(const zracing_car *h, const zracing_car *s)
{
    if (h->x != s->x || h->y != s->y || h->z != s->z) return 0;
    if (h->lateral != s->lateral || h->progress != s->progress) return 0;
    if (h->speed != s->speed || h->slip != s->slip) return 0;
    return 1;
}

static int meta_same(const zracing_car *h, const zracing_car *s)
{
    if (h->gear != s->gear || h->lap != s->lap || h->checkpoint != s->checkpoint) return 0;
    if (h->rpm != s->rpm || h->heading != s->heading) return 0;
    return 1;
}

int zracing_net_caught_up(const zracing_net *net)
{
    uint32_t t;
    int slot;
    if (!net || net->server.tick == 0 || net->client.tick < net->server.tick) return 0;
    if (net->client.tick - net->server.tick > (uint32_t)net->delay_ticks + 2u) return 0;
    t = net->server.tick;
    slot = hist_slot(t);
    if (!net->hist_valid[slot] || net->hist_tick[slot] != t) return 0;
    if (!pose_same(&net->hist[slot], &net->server.cars[0])) return 0;
    if (!meta_same(&net->hist[slot], &net->server.cars[0])) return 0;
    return 1;
}
