// SPDX-License-Identifier: Apache-2.0
#include "zbowl_internal.h"

bool zbowl_pattern(zb_lane *lane, zb_pattern p)
{
    if (!lane || (unsigned)p > ZB_LONG_45FT)
        return false;
    const double end[] = {41, 40, 35, 45};
    for (int j = 0; j < ZB_ROWS; ++j) {
        double taper = fmin(1, fmax(0, (end[p] - j) / 4));
        for (int i = 0; i < ZB_BOARDS; ++i) {
            double wall = fmin(1, fmax(0, (15 - fabs(i - 19.0)) / 5));
            double load = p == ZB_HOUSE_SHOT ? 0.08 + 0.92 * wall : 1;
            lane->film[j][i] = load * taper;
        }
    }
    return true;
}

typedef struct {
    int i, j;
    double weight[4];
} patch;

static patch locate(double x, double z)
{
    double u = fmin(38, fmax(0, (x / ZB_WIDTH + 0.5) * ZB_BOARDS - 0.5));
    double v = fmin(60, z * 60 / ZB_LENGTH);
    int i = (int)fmin(37, u), j = (int)fmin(59, v);
    u -= i;
    v -= j;
    return (patch){i, j, {(1 - u) * (1 - v), u * (1 - v), (1 - u) * v, u * v}};
}

double zbowl_oil(const zb_lane *lane, double x, double z)
{
    if (!lane || !(fabs(x) <= ZB_WIDTH / 2 && z >= 0 && z <= ZB_LENGTH))
        return NAN;
    patch p = locate(x, z);
    double film = 0;
    for (int k = 0; k < 4; ++k) {
        double f = lane->film[p.j + k / 2][p.i + k % 2];
        if (!(f >= 0 && f <= 1))
            return NAN;
        film += p.weight[k] * f;
    }
    return fmin(1, film);
}

double zbowl_mu(double film)
{
    if (!(film >= 0 && film <= 1))
        return NAN;
    return 0.04 + 0.24 * (1 - film);
}

// Conservative exchange in normalized cell volumes, including absorbed oil.
void zb_transfer(zb_lane *lane, zb_state *s, zb_vec position, int ring, double dt)
{
    patch p = locate(position.x, position.z);
    double release = s->rings[ring] * (1 - exp(-6 * dt));
    for (int k = 0; k < 4; ++k) {
        double *cell = &lane->film[p.j + k / 2][p.i + k % 2];
        double pickup = *cell * p.weight[k] * (1 - exp(-2 * dt));
        double drop = fmin(1 - *cell, release * p.weight[k]);
        *cell = (*cell - pickup) + drop;
        s->rings[ring] += 0.65 * pickup - drop;
        s->absorbed += 0.35 * pickup;
    }
    s->rings[ring] = fmax(0, s->rings[ring]);
    s->carried = 0;
    for (int i = 0; i < 33; ++i)
        s->carried += s->rings[i];
}
