/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Synchronous lane stepping and the determinism digest.
 */
#include "ztrf_internal.h"

#include <string.h>

/* Slack that keeps a held gap at or above s0 after rounding. */
static const double hold_slack = 1.0e-7;
/* Smaller corrections are standstill creep, not braking: not counted. */
static const double counted_hold = 1.0e-3;

bool ztrf_overlaps(const void *a, size_t alen, const void *b, size_t blen)
{
    uintptr_t x = (uintptr_t)a;
    uintptr_t y = (uintptr_t)b;

    return x < y + blen && y < x + alen;
}

bool ztrf_car_ok(const struct ztrf_car *car)
{
    return ztrf_within(car->pos, -ZTRF_MAX_POS, ZTRF_MAX_POS) &&
           ztrf_within(car->speed, 0.0, ZTRF_MAX_SPEED) &&
           ztrf_within(car->length, 0.1, ZTRF_MAX_LENGTH);
}

static int check_cars(const struct ztrf_car *cars, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        if (!ztrf_car_ok(&cars[i]))
            return ZTRF_E_RANGE;
        if (i > 0u && cars[i - 1u].pos - cars[i - 1u].length < cars[i].pos)
            return ZTRF_E_ORDER;
    }
    return ZTRF_OK;
}

static int check_lane(const struct ztrf_idm_params *p,
                      const struct ztrf_car *cars, size_t n,
                      const struct ztrf_gate *gate,
                      const struct ztrf_report *report)
{
    size_t bytes = n * sizeof *cars;

    if (ztrf_overlaps(cars, bytes, p, sizeof *p) ||
        (gate != NULL && ztrf_overlaps(cars, bytes, gate, sizeof *gate)))
        return ZTRF_E_ALIAS;
    if (report != NULL &&
        (ztrf_overlaps(report, sizeof *report, cars, bytes) ||
         ztrf_overlaps(report, sizeof *report, p, sizeof *p) ||
         (gate != NULL &&
          ztrf_overlaps(report, sizeof *report, gate, sizeof *gate))))
        return ZTRF_E_ALIAS;
    if (!ztrf_params_ok(p) || (gate != NULL && !ztrf_gate_ok(gate)))
        return ZTRF_E_RANGE;
    return check_cars(cars, n);
}

/* The car ahead: its state before and after this step. */
struct ahead {
    struct ztrf_car was;
    struct ztrf_car now;
};

static double command(const struct ztrf_idm_params *p,
                      const struct ztrf_car *car, const struct ahead *lead,
                      const struct ztrf_gate *stop)
{
    double a;

    if (lead != NULL) {
        struct ztrf_leader l = { lead->was.pos - lead->was.length - car->pos,
                                 lead->was.speed };
        a = ztrf_idm_raw(p, car->speed, &l);
    } else {
        a = ztrf_idm_raw(p, car->speed, NULL);
    }
    if (stop != NULL) {
        struct ztrf_leader line = { stop->stop_pos - car->pos, 0.0 };
        /* A car resting on the line stays put without a phantom jolt. */
        double b = line.gap <= 0.0 && car->speed <= 0.0
                       ? 0.0
                       : ztrf_idm_raw(p, car->speed, &line);
        a = b < a ? b : a;
    }
    return a;
}

/* Constant-acceleration update that stops at rest instead of reversing. */
static struct ztrf_car integrate(struct ztrf_car car, double a, double dt)
{
    double next = car.speed + a * dt;

    if (next < 0.0) {
        car.pos += car.speed * car.speed / (-2.0 * a);
        car.speed = 0.0;
    } else {
        car.pos += 0.5 * (car.speed + next) * dt;
        car.speed = next < ZTRF_MAX_SPEED ? next : ZTRF_MAX_SPEED;
    }
    return car;
}

/* Never let next pass limit; a car already beyond it just stands. */
static bool hold_at(const struct ztrf_car *was, struct ztrf_car *next,
                    double limit, double speed)
{
    if (next->pos <= limit)
        return false;
    bool material = next->pos - limit > counted_hold;
    next->pos = limit > was->pos ? limit : was->pos;
    next->speed = next->speed < speed ? next->speed : speed;
    return material;
}

static void advance(const struct ztrf_idm_params *p, struct ztrf_car *car,
                    struct ahead *lead, bool has_lead,
                    const struct ztrf_gate *gate, double dt,
                    struct ztrf_report *sum)
{
    const struct ztrf_car was = *car;
    const struct ztrf_gate *stop =
        gate != NULL && ztrf_must_stop(p, &was, gate) ? gate : NULL;
    double a = command(p, &was, has_lead ? lead : NULL, stop);
    struct ztrf_car next = integrate(was, a, dt);
    bool held = false;

    if (stop != NULL)
        held = hold_at(&was, &next, stop->stop_pos, 0.0);
    if (has_lead) {
        double rear = lead->now.pos - lead->now.length;
        held |= hold_at(&was, &next, rear - p->s0 - hold_slack,
                        lead->now.speed);
        if (rear - next.pos < sum->min_gap)
            sum->min_gap = rear - next.pos;
    }
    sum->clamps += held;
    if (-a > sum->max_decel)
        sum->max_decel = -a;
    *lead = (struct ahead){ was, next };
    *car = next;
}

int ztrf_lane_step(const struct ztrf_idm_params *p, struct ztrf_car *cars,
                   size_t n, const struct ztrf_gate *gate, double dt,
                   struct ztrf_report *report)
{
    if (p == NULL || cars == NULL)
        return ZTRF_E_NULL;
    if (n > ZTRF_MAX_CARS || !(dt > 0.0 && dt <= ZTRF_MAX_DT))
        return ZTRF_E_RANGE;
    int rc = check_lane(p, cars, n, gate, report);
    if (rc != ZTRF_OK)
        return rc;

    struct ztrf_report sum = { ZTRF_NO_GAP, 0.0, 0u };
    struct ahead lead = { 0 };
    for (size_t i = 0; i < n; ++i)
        advance(p, &cars[i], &lead, i > 0u, gate, dt, &sum);
    if (report != NULL)
        *report = sum;
    return ZTRF_OK;
}

static uint64_t mix_word(uint64_t h, uint64_t word)
{
    for (int shift = 0; shift < 64; shift += 8) {
        h ^= (word >> shift) & UINT64_C(0xff);
        h *= UINT64_C(0x100000001b3);
    }
    return h;
}

static uint64_t mix_real(uint64_t h, double value)
{
    uint64_t bits;

    static_assert(sizeof bits == sizeof value, "64-bit double required");
    memcpy(&bits, &value, sizeof bits);
    return mix_word(h, bits);
}

int ztrf_digest(const struct ztrf_car *cars, size_t n,
                const struct ztrf_signal *sig, uint64_t *digest)
{
    if (cars == NULL || digest == NULL)
        return ZTRF_E_NULL;
    if (n > ZTRF_MAX_CARS)
        return ZTRF_E_RANGE;
    if (ztrf_overlaps(digest, sizeof *digest, cars, n * sizeof *cars) ||
        (sig != NULL &&
         ztrf_overlaps(digest, sizeof *digest, sig, sizeof *sig)))
        return ZTRF_E_ALIAS;

    uint64_t h = mix_word(UINT64_C(0xcbf29ce484222325), n);
    for (size_t i = 0; i < n; ++i) {
        if (!ztrf_car_ok(&cars[i]))
            return ZTRF_E_RANGE;
        h = mix_real(h, cars[i].pos);
        h = mix_real(h, cars[i].speed);
        h = mix_real(h, cars[i].length);
    }
    if (sig != NULL) {
        h = mix_word(h, sig->phase);
        h = mix_real(h, sig->elapsed);
    }
    *digest = h;
    return ZTRF_OK;
}
