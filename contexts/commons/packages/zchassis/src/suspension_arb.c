/* SPDX-License-Identifier: Apache-2.0 */
#include "dynamics.h"
#include <math.h>

/* Effective wheel rates with a rising link motion ratio in compression.
 * The last quarter of bump travel adds a continuous quadratic stop. */
static double link_force(const struct zchassis_car *c, double displacement, double speed)
{
    double bump = fmax(0, displacement / c->travel);
    double stop = fmax(0, bump - .75);
    double ratio = 1 + .08 * bump;
    double damping = c->damping * (speed > 0 ? .85 : 1.15);
    return ratio * ratio * (c->spring * displacement + damping * speed)
         + 12 * c->spring * c->travel * stop * stop;
}

static void distribute(struct zchassis_state *s, double total, double mean)
{
    double sum = 0;
    for (int i = 0; i < 4; ++i) {
        s->load[i] = fmax(0, total / 4 + s->load[i] - mean);
        sum += s->load[i];
    }
    for (int i = 0; i < 4; ++i)
        s->load[i] *= total / sum;
}

bool zc_links(const struct zchassis_car *c, const struct zchassis_road *road,
              struct zchassis_state *s, double dt)
{
    double bump[4], mean = 0;
    for (int i = 0; i < 4; ++i) {
        if (!(fabs(road->compression[i]) <= 10 && fabs(road->velocity[i]) <= 100))
            return false;
        double x = (i < 2 ? -.5 : .5) * c->wheelbase;
        double y = (i % 2 ? .5 : -.5) * c->track;
        double travel = road->compression[i] + x * s->pitch + y * s->roll;
        double velocity = road->velocity[i] + x * s->pitch_rate + y * s->roll_rate;
        bump[i] = fmin(c->travel, fmax(-c->travel, travel));
        s->load[i] = link_force(c, bump[i], velocity);
        mean += s->load[i] / 4;
    }
    for (int i = 0; i < 4; ++i)
        s->load[i] += c->bar[i / 2] * (bump[i] - bump[i ^ 1]);
    distribute(s, c->mass * 9.81 + s->aero_load, mean);

    const double *f = s->load;
    double roll = (f[1] + f[3] - f[0] - f[2]) * c->track / 2;
    double pitch = (f[2] + f[3] - f[0] - f[1]) * c->wheelbase / 2;
    s->roll_rate += dt * (s->ay * c->cg_height - roll / c->mass) / .45;
    s->pitch_rate += dt * (s->ax * c->cg_height - pitch / c->mass) / 1.4;
    s->roll += dt * s->roll_rate;
    s->pitch += dt * s->pitch_rate;
    return fabs(s->roll) < 2 && fabs(s->pitch) < 2;
}
