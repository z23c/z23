// SPDX-License-Identifier: Apache-2.0
#include "../apps/shots.h"
#include <assert.h>
#include <stdio.h>

static void spin_tests(void) {
    Game w;
    assert(straight(&w, -.5) < 0);
    assert(w.report.first_hit_ball == 1 && w.balls[0].vel[0] < -.5);
    assert(straight(&w, .5) > 0);
    assert(w.report.first_hit_ball == 1 && w.balls[0].vel[0] > .5);
    assert(curve(&w) > .08);
    assert(!w.report.rail_contacts && w.balls[0].pos[2] == 0);
    assert(rebound(-100) - rebound(100) > 6);
    double angle = acos(-1) / 6, cut = deflection(angle, 0);
    assert(cut < -.5 && fabs(deflection(angle, 1)) < fabs(cut) * .25);
    assert(deflection(0, 1) > 1 && deflection(0, -1) < -1);
    isolate(&w, 1);
    Shot s = cue(3, .85, 0);
    assert(zbil_strike(&w, &s) && w.report.miscue);
    assert(!zbil_step(&w, .01) && w.report.foul);
}

static void jaw_test(double offset, bool clean) {
    Game w;
    zbil_init(&w, ZBIL_MODE_SNOOKER, 12);
    struct zbil_ball *b = w.balls + 1;
    b->pos[0] = w.table.length / 2 + offset;
    b->pos[1] = .1;
    b->vel[1] = -4;
    b->vel[0] = offset * 5;
    w.report.first_hit_ball = 1;
    w.in_progress = true;
    zbil_step(&w, .06);
    assert(b->pocketed == clean);
    if (!clean)
        assert(w.report.rail_contacts && b->vel[1] > 0);
}

static void event(Game *w, int hit, int id, bool scratch) {
    w->in_progress = true;
    w->report = (struct zbil_shot_report){
        .first_hit_ball = hit, .cue_scratched = scratch, .rail_contacts = 1, .winner = UINT8_MAX};
    w->called_ball = id;
    w->called_pocket = 3;
    if (id) {
        w->balls[id].pocketed = true;
        w->balls[id].pocket_idx = 3;
        w->report.potted_ids[0] = id;
        w->report.potted_count = 1;
    }
    zbil_resolve_shot(w);
}

static void snooker(void) {
    Game w;
    zbil_init(&w, ZBIL_MODE_SNOOKER, 3);
    assert(w.ball_count == 22 && !zbil_place_cue_ball(&w, .8, .9));
    assert(zbil_place_cue_ball(&w, .55, .9));
    assert(pot(&w, 1) && w.target == ZBIL_EXPECT_COLOR);
    assert(pot(&w, 21) && w.current_break == 8);
    assert(!w.balls[21].pocketed && fabs(w.balls[21].pos[0] - 3.245) < 1e-10);
    event(&w, 21, 0, false);
    assert(w.report.foul_points == 7 && w.scores[1] == 7 && !w.current_break);
    zbil_rack(&w, 1);
    for (int i = 1; i <= 15; i++) {
        event(&w, i, i, false);
        event(&w, 21, 21, false);
    }
    assert(w.target == ZBIL_COLORS_SEQUENCE);
    for (int id = 16; id <= 21; id++) {
        assert(w.next_color == id - 14);
        event(&w, id, id, false);
        assert(w.balls[id].pocketed);
    }
    assert(w.highest_break == 147 && w.scores[0] == 147);
    assert(w.report.frame_over && w.report.winner == 0);
}

static void final_black(void) {
    Game w;
    zbil_init(&w, ZBIL_MODE_SNOOKER, 1);
    for (int i = 1; i < 21; i++)
        w.balls[i].pocketed = true;
    w.target = ZBIL_COLORS_SEQUENCE;
    w.next_color = 7;
    w.break_shot = false;
    Game foul = w;
    event(&foul, 0, 0, false);
    assert(foul.report.frame_over && foul.report.winner == 1 && foul.scores[1] == 7);

    w.scores[0] = 7;
    double spot = w.balls[21].pos[0];
    w.balls[0].pos[0] = spot;
    w.balls[21].pos[0] -= .3;
    event(&w, 0, 0, false);
    assert(w.report.foul_points == 7 && w.scores[0] == w.scores[1]);
    assert(!w.report.frame_over && w.report.winner == UINT8_MAX && w.active_player == 1);
    assert(w.awaiting_placement && w.report.ball_in_hand && w.next_color == 7);
    assert(!w.balls[21].pocketed && w.balls[21].pos[0] == spot);
    assert(zbil_place_cue_ball(&w, .55, .9));
    event(&w, 21, 21, false);
    assert(w.report.frame_over && w.report.winner == 1);
}

static void nine(void) {
    Game w;
    zbil_init(&w, ZBIL_MODE_NINEBALL, 12);
    assert(w.ball_count == 10 && w.balls[1].pos[0] < w.balls[9].pos[0]);
    event(&w, 2, 9, false);
    assert(w.report.foul && w.report.ball_in_hand && !w.balls[9].pocketed);
    assert(!zbil_place_cue_ball(&w, w.balls[1].pos[0], w.balls[1].pos[1]));
    assert(zbil_place_cue_ball(&w, 1.2, .5));
    event(&w, 1, 9, false);
    assert(w.report.frame_over && w.report.winner == 1);
    zbil_rack(&w, 1);
    for (int i = 0; i < 5; i++)
        event(&w, 2, 0, false);
    assert(w.report.frame_over && w.report.winner == 1);
}

static void eight(void) {
    Game w;
    zbil_init(&w, ZBIL_MODE_EIGHTBALL, 1);
    assert(!zbil_place_cue_ball(&w, 1, .4));
    event(&w, 11, 0, false);
    assert(w.report.foul && w.kitchen);
    assert(zbil_place_cue_ball(&w, .3, .4));
    event(&w, 1, 1, false);
    assert(w.groups[1] == ZBIL_SOLIDS && w.groups[0] == ZBIL_STRIPES);
    Game early = w;
    event(&early, 8, 8, false);
    assert(early.report.frame_over && early.report.winner == 0);
    for (int i = 2; i <= 7; i++)
        event(&w, i, i, false);
    Game scratch = w;
    event(&scratch, 8, 8, true);
    assert(scratch.report.frame_over && scratch.report.winner == 0);
    event(&w, 8, 8, false);
    assert(w.report.frame_over && w.report.winner == 1);
    zbil_rack(&w, 1);
    w.rail_mask = 30;
    event(&w, 11, 0, false);
    assert(!w.report.foul && w.groups[0] == ZBIL_OPEN);
}

static void eight_multi_pot(int extra) {
    Game w;
    zbil_init(&w, ZBIL_MODE_EIGHTBALL, 1);
    w.break_shot = false;
    event(&w, 1, 1, false);
    w.in_progress = true;
    w.called_ball = 2;
    w.report = (struct zbil_shot_report){
        .first_hit_ball = 2, .potted_ids = {2, extra}, .potted_count = 2, .winner = UINT8_MAX};
    w.balls[2].pocketed = w.balls[extra].pocketed = true;
    w.balls[2].pocket_idx = w.called_pocket;
    w.balls[extra].pocket_idx = 4;
    zbil_resolve_shot(&w);
    assert(!w.report.foul && !w.report.ball_in_hand && !w.report.frame_over);
    assert(w.balls[2].pocketed && w.balls[extra].pocketed);
    assert(w.report.turn_continues == (extra == 3));
    assert(w.active_player == (extra == 9));
}

static void rack_placement(void) {
    Game w;
    zbil_init(&w, ZBIL_MODE_EIGHTBALL, 1);
    w.table.baulk_line = .1;
    zbil_rack(&w, 1);
    assert(w.awaiting_placement && w.balls[0].pocketed);
    assert(zbil_place_cue_ball(&w, .05, .4));
    assert(!w.awaiting_placement && !w.balls[0].pocketed);
}

static void finite_state(const Game *w) {
    for (int i = 0; i < w->ball_count; i++) {
        const struct zbil_ball *b = w->balls + i;
        double norm = 0;
        for (int j = 0; j < 4; j++)
            norm += b->quat[j] * b->quat[j];
        assert(fabs(norm - 1) < 1e-12 && b->pos[2] >= 0);
        for (int j = 0; j < 3; j++) {
            assert(isfinite(b->pos[j]) && isfinite(b->vel[j]) && isfinite(b->omega[j]));
        }
    }
}

static void replay(enum zbil_game_mode mode) {
    Game a, b;
    zbil_init(&a, mode, 73);
    zbil_init(&b, mode, 73);
    Shot s = cue(9, .12, .15);
    assert(zbil_strike(&a, &s) && zbil_strike(&b, &s));
    for (int k = 0; k < 7200 && a.in_progress; k++) {
        zbil_step(&a, 1. / 120);
        zbil_step(&b, 1. / 120);
        finite_state(&a);
        assert(zbil_state_digest(&a) == zbil_state_digest(&b));
    }
    assert(!a.in_progress && a.report.first_hit_ball);
}

static void jump_out(void) {
    Game w;
    zbil_init(&w, ZBIL_MODE_NINEBALL, 42);
    Shot s = cue(8, 0, 0);
    s.aim_yaw_rad = -acos(-1) / 2;
    s.elevation_rad = .7;
    assert(zbil_strike(&w, &s));
    assert(!zbil_step(&w, .5));
    assert(w.report.cue_scratched && w.report.foul && w.report.off_table_mask == 1);
    assert(w.report.ball_in_hand && !w.report.potted_count);
    zbil_rack(&w, 7);
    w.balls[9].pos[0] = 1;
    w.balls[9].pos[1] = .05;
    w.balls[9].pos[2] = .09;
    w.balls[9].vel[1] = -2;
    w.in_progress = true;
    w.report.first_hit_ball = 1;
    assert(!zbil_step(&w, .1));
    assert(w.report.foul && !w.report.frame_over && !w.report.potted_count);
    assert(w.report.off_table_mask == (1u << 9) && !w.balls[9].pocketed);
}

int main(void) {
    spin_tests();
    jump_out();
    jaw_test(0, true);
    jaw_test(.028, false);
    snooker();
    final_black();
    nine();
    eight();
    eight_multi_pot(3);
    eight_multi_pot(9);
    rack_placement();
    for (int mode = 0; mode < 3; mode++)
        replay(mode);
    puts("All cue-sports checks passed.");
}
