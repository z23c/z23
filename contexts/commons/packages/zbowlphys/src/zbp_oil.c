/* SPDX-License-Identifier: Apache-2.0 */
#include "zbp_internal.h"

enum zcontract_err zbp_oil_reset(struct zbp_lane_oil *oil, enum zbp_oil_preset preset)
{
    static const double feet[] = {40, 42, 35, 46, 0};
    if (!oil || preset < ZBP_OIL_HOUSE_40FT || preset > ZBP_OIL_DRY)
        return ZCONTRACT_INVALID_ARG;
    *oil = (struct zbp_lane_oil){0};
    for (int row = 0; row < ZBP_OIL_ZONES; ++row) {
        double length = clamp((feet[preset] - row) / 2, 0, 1);
        double taper = 1 - 0.10 * row / ZBP_OIL_ZONES;
        for (int col = 0; col < ZBP_OIL_BOARDS; ++col) {
            double offset = fabs(col - 19.0);
            double wall = preset == ZBP_OIL_SPORT_FLAT_42FT ? 1 :
                0.13 + 0.87 * clamp((19.5 - offset) / 9.0, 0, 1);
            double film = 23 * length * taper * wall;
            oil->film_um[row][col] = film;
            oil->total_oil_initial += film;
        }
    }
    oil->total_oil_lane = oil->total_oil_initial;
    return ZCONTRACT_OK;
}

bool zbp_oil_valid(const struct zbp_lane_oil *oil)
{
    const double totals[] = {oil->total_oil_initial, oil->total_oil_lane,
                             oil->total_oil_absorbed, oil->total_oil_on_ball};
    for (size_t i = 0; i < sizeof(totals) / sizeof(totals[0]); ++i)
        if (!range(totals[i], -1e-7, 1e9)) return false;
    double sum = 0;
    for (int row = 0; row < ZBP_OIL_ZONES; ++row)
        for (int col = 0; col < ZBP_OIL_BOARDS; ++col) {
            double film = oil->film_um[row][col];
            if (!range(film, 0, 1e5)) return false;
            sum += film;
        }
    double balance = oil->total_oil_lane + oil->total_oil_absorbed + oil->total_oil_on_ball;
    double tolerance = 1e-7 + 1e-10 * oil->total_oil_initial;
    return fabs(balance - oil->total_oil_initial) <= tolerance &&
           fabs(sum - oil->total_oil_lane) <= tolerance;
}

struct patch {
    double *cells[4];
    double weight[4];
};

static struct patch contact_patch(struct zbp_lane_oil *oil, vec pos)
{
    double x = clamp(board(pos.x) - 1, 0, ZBP_OIL_BOARDS - 1);
    double z = clamp(pos.z / ZBP_FOOT_M, 0, ZBP_OIL_ZONES - 1);
    int col = (int)fmin(x, ZBP_OIL_BOARDS - 2);
    int row = (int)fmin(z, ZBP_OIL_ZONES - 2);
    double u = x - col, t = z - row;
    return (struct patch){
        {&oil->film_um[row][col], &oil->film_um[row][col + 1],
         &oil->film_um[row + 1][col], &oil->film_um[row + 1][col + 1]},
        {(1-u)*(1-t), u*(1-t), (1-u)*t, u*t}
    };
}

static double exchange(struct patch patch, double amount)
{
    double moved = 0;
    for (int i = 0; i < 4; ++i) {
        double delta = fmin(*patch.cells[i], amount * patch.weight[i]);
        *patch.cells[i] -= delta;
        moved += delta;
    }
    return moved;
}

double zbp_oil_touch(struct zbp_world *w, double load, double slip_distance, double distance)
{
    struct zbp_lane_oil *oil = &w->oil;
    struct zbp_ball_state *ball = &w->ball;
    if (!range(ball->body.pos.z, 0, ZBP_HEADPIN_Z_M)) return 0;
    struct patch patch = contact_patch(oil, ball->body.pos);
    double here = 0;
    for (int i = 0; i < 4; ++i)
        here += *patch.cells[i] * patch.weight[i];

    double absorbed = exchange(patch, here * fmin(1, ball->spec.absorb_rate * load * slip_distance));
    double fresh = 0;
    for (int i = 0; i < 4; ++i)
        fresh += patch.weight[i] * *patch.cells[i];
    double transport = (fresh - ball->carried_oil_um) *
                       fmin(1, ball->spec.carrydown_rate * distance);
    double carried = exchange(patch, transport);
    ball->carried_oil_um = fmax(0, ball->carried_oil_um + carried);
    oil->total_oil_on_ball += carried;
    oil->total_oil_lane -= absorbed + carried;
    oil->total_oil_absorbed += absorbed;
    return here;
}
