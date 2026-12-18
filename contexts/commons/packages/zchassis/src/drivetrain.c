/* SPDX-License-Identifier: Apache-2.0 */
#include "dynamics.h"
#include <math.h>

struct zchassis_coupe zchassis_sports_coupe(void)
{
    return (struct zchassis_coupe){
        .car = zchassis_default(), .idle_rpm = 900, .peak_torque_rpm = 4200,
        .redline_rpm = 7200, .torque = {235, 425, 325},
        .ratio = {3.95, 2.55, 1.61, 1.32, 1, .78}, .reverse = -3.6,
        .final_drive = 4, .layout = ZC_RWD, .automatic = true,
        .abs_enabled = true, .tcs = true, .esc = true
    };
}

struct zchassis_motion zchassis_start(const struct zchassis_coupe *c, double speed)
{
    struct zchassis_motion s = {0};
    if (!c || !(c->car.radius > 0) || !(fabs(speed) <= 300))
        return s;
    s.body.vx = speed;
    s.gear = speed < 0 ? -1 : 1;
    s.rpm = c->idle_rpm;
    for (int i = 0; i < 4; ++i) {
        s.body.omega[i] = speed / c->car.radius;
        s.body.rotor[i] = s.tread[i].temperature = 20;
    }
    return s;
}

static double engine(const struct zchassis_coupe *c, double rpm, double throttle)
{
    double knots[] = {c->idle_rpm, c->peak_torque_rpm, c->redline_rpm};
    int i = rpm >= knots[1];
    double t = (rpm - knots[i]) / (knots[i + 1] - knots[i]);
    double torque = c->torque[i] + t * (c->torque[i + 1] - c->torque[i]);
    double drag = 55 * (rpm - knots[0]) / (knots[2] - knots[0]);
    if (rpm >= knots[2])
        return -drag;
    return throttle * torque - (1 - throttle) * drag;
}

static bool calibration(const struct zchassis_coupe *c)
{
    if (!(c->idle_rpm > 0 && c->idle_rpm < c->peak_torque_rpm
          && c->peak_torque_rpm < c->redline_rpm && c->redline_rpm <= 30000
          && c->reverse < 0 && c->reverse >= -20 && c->final_drive > 0
          && c->final_drive <= 20) || (unsigned)c->layout > ZC_AWD)
        return false;
    for (int i = 0; i < 6; ++i)
        if (!(c->ratio[i] > 0 && c->ratio[i] <= 20))
            return false;
    return true;
}

static double reduction(const struct zchassis_coupe *c, int gear)
{
    if (gear == 0)
        return 0;
    return c->final_drive * (gear < 0 ? c->reverse : c->ratio[gear - 1]);
}

static void automatic(const struct zchassis_coupe *c, struct zchassis_motion *s, double shaft)
{
    if (!c->automatic || s->gear <= 0 || s->engagement < .99)
        return;
    double rpm = shaft * reduction(c, s->gear);
    if (rpm > .93 * c->redline_rpm && s->gear < 6) {
        ++s->gear;
        s->engagement = 0;
    } else if (rpm < .36 * c->redline_rpm && s->gear > 1
               && shaft * reduction(c, s->gear - 1) < .85 * c->redline_rpm) {
        --s->gear;
        s->engagement = 0;
    }
}

bool zc_transmit(const struct zchassis_coupe *c, const struct zchassis_controls *input,
                 struct zchassis_motion *s, double dt)
{
    if (!calibration(c))
        return false;
    double front = c->layout == ZC_AWD ? .5 : (c->layout == ZC_FWD);
    const double *w = s->body.omega;
    double shaft = 4.774648293 * (front * (w[0] + w[1]) + (1 - front) * (w[2] + w[3]));
    automatic(c, s, shaft);
    double ratio = reduction(c, s->gear);
    double throttle = input->pedals.throttle;
    double coupled = fmax(c->idle_rpm, shaft * ratio);
    double free_rpm = c->idle_rpm + throttle * (c->redline_rpm - c->idle_rpm);
    s->engagement = fmin(1 - input->clutch_pedal, s->engagement + dt * 8);
    double clutch = ratio == 0 ? 0 : s->engagement;
    /* Slip at launch lets the engine run above shaft speed. */
    double launch = c->idle_rpm + throttle * .32 * (c->peak_torque_rpm - c->idle_rpm);
    double target = clutch * fmax(launch, coupled) + (1 - clutch) * free_rpm;
    if (c->automatic && s->gear > 1 && input->clutch_pedal == 0)
        target = coupled;
    s->rpm += fmax(-45000 * dt, fmin(16000 * dt, target - s->rpm));
    s->rpm = fmin(c->redline_rpm, fmax(c->idle_rpm, s->rpm));
    double torque = .93 * ratio * clutch * engine(c, s->rpm, throttle);
    for (int i = 0; i < 4; i += 2) {
        struct zchassis_pair p;
        s->drive[i] = s->drive[i + 1] = 0;
        double share = i == 0 ? front : 1 - front;
        if (share == 0)
            continue;
        if (!zchassis_diff_split(c->car.diff, torque * share, w[i], w[i + 1], &p))
            return false;
        s->drive[i] = p.left;
        s->drive[i + 1] = p.right;
    }
    return true;
}
