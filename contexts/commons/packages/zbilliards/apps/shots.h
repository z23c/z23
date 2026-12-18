// SPDX-License-Identifier: Apache-2.0
#ifndef ZBIL_SHOTS_H
#define ZBIL_SHOTS_H
#include <math.h>
#include <zbilliards/zbilliards.h>
typedef struct zbil_world Game;
typedef struct zbil_shot_input Shot;

static Shot cue(double speed, double side, double top) {
    return (Shot){.speed_mps = speed,
                  .tip_offset_x = side,
                  .tip_offset_y = top,
                  .cue_mass_kg = .54,
                  .shaft_endmass_kg = .009,
                  .chalk_factor = 1,
                  .called_ball = -1,
                  .called_pocket = -1};
}

static void isolate(Game *w, int count) {
    zbil_init(w, ZBIL_MODE_EIGHTBALL, 17);
    for (int i = count; i < w->ball_count; i++)
        w->balls[i].pocketed = true;
}

static double straight(Game *w, double top) {
    isolate(w, 2);
    w->balls[1].pos[0] = w->balls[0].pos[0] + .18;
    w->balls[1].pos[1] = w->balls[0].pos[1];
    Shot shot = cue(5, 0, top);
    zbil_strike(w, &shot);
    zbil_step(w, .04);
    double x = w->balls[0].pos[0];
    zbil_step(w, .36);
    return w->balls[0].pos[0] - x;
}

static double curve(Game *w) {
    isolate(w, 1);
    Shot shot = cue(3, .5, 0);
    shot.elevation_rad = 55 * acos(-1) / 180;
    zbil_strike(w, &shot);
    double x = w->balls[0].pos[0], y = w->balls[0].pos[1];
    double slope = w->balls[0].vel[1] / w->balls[0].vel[0];
    zbil_step(w, .7);
    return w->balls[0].pos[1] - y - slope * (w->balls[0].pos[0] - x);
}

static double rebound(double spin) {
    Game w;
    isolate(&w, 1);
    struct zbil_ball *b = w.balls;
    b->pos[1] = w.table.radius + .001;
    b->vel[0] = 1;
    b->vel[1] = -2;
    b->omega[2] = spin;
    w.in_progress = true;
    zbil_step(&w, .001);
    return atan2(b->vel[0], b->vel[1]) * 180 / acos(-1);
}

static double deflection(double angle, double spin) {
    Game w;
    isolate(&w, 2);
    struct zbil_ball *a = w.balls, *b = a + 1;
    a->vel[0] = 2;
    a->omega[2] = spin / w.table.radius;
    b->pos[0] = a->pos[0] + 2 * w.table.radius * cos(angle) + .002;
    b->pos[1] = a->pos[1] + 2 * w.table.radius * sin(angle);
    w.in_progress = true;
    zbil_step(&w, .0011);
    return (atan2(b->vel[1], b->vel[0]) - angle) * 180 / acos(-1);
}

// Set up a straight pot into the far middle pocket.
static bool pot(Game *w, int id) {
    double x = w->table.length / 2;
    w->balls[id].pos[0] = x;
    w->balls[id].pos[1] = w->table.width - .18;
    w->balls[0].pos[0] = x;
    w->balls[0].pos[1] = w->table.width - .36;
    Shot s = cue(1.4, 0, 0);
    s.aim_yaw_rad = acos(-1) / 2;
    s.called_ball = id;
    s.called_pocket = 4;
    if (!zbil_strike(w, &s))
        return false;
    zbil_step(w, 20);
    return !w->in_progress && w->report.points_scored == w->balls[id].value;
}
#endif
