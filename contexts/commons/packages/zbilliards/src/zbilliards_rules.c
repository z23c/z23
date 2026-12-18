// SPDX-License-Identifier: Apache-2.0
#include "internal.h"
#include <stdio.h>

static void win(World *w, int player) {
    w->report.frame_over = true;
    w->report.winner = player;
    w->report.turn_continues = false;
    w->report.ball_in_hand = false;
}

static bool reds(const World *w) {
    for (int i = 1; i <= 15; i++)
        if (!w->balls[i].pocketed)
            return true;
    return false;
}

static int on_ball(const World *w) {
    if (w->target == ZBIL_EXPECT_RED)
        return 1;
    if (w->target == ZBIL_COLORS_SEQUENCE)
        return w->next_color;
    if (w->called_ball >= 16 && w->called_ball <= 21)
        return w->called_ball - 14;
    int value = w->balls[w->report.first_hit_ball].value;
    return value >= 2 ? value : 0;
}

static void snooker_events(World *w, int on) {
    Report *p = &w->report;
    int first = w->balls[p->first_hit_ball].value;
    int penalty = fmax(4, fmax(on, first));
    for (int id = 16; id <= 21; id++)
        if (p->off_table_mask & (1u << id))
            penalty = fmax(penalty, id - 14);
    if (!on || first != on)
        p->foul = true;
    for (int i = 0; i < p->potted_count; i++) {
        int value = w->balls[p->potted_ids[i]].value;
        if (value != on)
            p->foul = true;
        penalty = fmax(penalty, value);
    }
    if (p->foul) {
        p->foul_points = penalty;
        w->scores[1 - w->active_player] += penalty;
        p->ball_in_hand = p->cue_scratched;
    } else {
        p->points_scored = on * p->potted_count;
        w->scores[w->active_player] += p->points_scored;
        w->current_break += p->points_scored;
        if (w->current_break > w->highest_break)
            w->highest_break = w->current_break;
    }
    p->turn_continues = p->points_scored > 0;
    if (!p->turn_continues)
        w->current_break = 0;
}

static void final_black(World *w) {
    // WPBSA Section 3 Rule 4(a)-(b): a pot or foul ends the frame unless tied.
    if (w->scores[0] != w->scores[1]) {
        win(w, w->scores[1] > w->scores[0]);
        return;
    }
    w->balls[0].pocketed = true; // In hand, so it cannot obstruct the black spot.
    zbil_respot(w, 21);
    w->report.turn_continues = false;
    w->report.ball_in_hand = true;
    w->current_break = 0;
}

static void snooker_rules(World *w) {
    Report *p = &w->report;
    int on = on_ball(w);
    snooker_events(w, on);
    if (w->target == ZBIL_COLORS_SEQUENCE && on == 7 && (p->foul || p->points_scored)) {
        final_black(w);
        return;
    }
    if (w->target != ZBIL_COLORS_SEQUENCE || p->foul) {
        for (int id = 21; id >= 16; id--) {
            if (w->balls[id].value < w->next_color)
                continue;
            if (w->balls[id].pocketed)
                zbil_respot(w, id);
        }
    }
    if (w->target == ZBIL_COLORS_SEQUENCE) {
        if (p->points_scored)
            w->next_color++;
    } else if (on == 1 && p->points_scored)
        w->target = ZBIL_EXPECT_COLOR;
    else
        w->target = reds(w) ? ZBIL_EXPECT_RED : ZBIL_COLORS_SEQUENCE;
}

static bool potted(const Report *p, int id) {
    for (int i = 0; i < p->potted_count; i++)
        if (p->potted_ids[i] == id)
            return true;
    return false;
}

static void nine_rules(World *w) {
    Report *p = &w->report;
    int player = w->active_player;
    if (p->first_hit_ball != w->lowest_ball)
        p->foul = true;
    if (p->foul) {
        if (potted(p, 9) || (p->off_table_mask & (1u << 9)))
            zbil_respot(w, 9);
        p->ball_in_hand = true;
        if (++w->consecutive_fouls[player] >= 3)
            win(w, 1 - player);
    } else {
        w->consecutive_fouls[player] = 0;
        if (potted(p, 9))
            win(w, player);
        else
            p->turn_continues = p->potted_count > 0;
    }
    for (int i = 1; i <= 9; i++) {
        if (!w->balls[i].pocketed) {
            w->lowest_ball = i;
            break;
        }
    }
}

static enum zbil_group group(int id) {
    if (id == 8 || id == 0)
        return ZBIL_OPEN;
    return id < 8 ? ZBIL_SOLIDS : ZBIL_STRIPES;
}

static bool cleared(const World *w, enum zbil_group own) {
    if (own == ZBIL_OPEN)
        return false;
    for (int i = 1; i <= 15; i++) {
        if (group(i) != own)
            continue;
        if ((w->report.off_table_mask & (1u << i)) || !w->balls[i].pocketed ||
            potted(&w->report, i))
            return false;
    }
    return true;
}

static bool called(const World *w) {
    int id = w->called_ball;
    return id > 0 && id < 16 && w->called_pocket >= 0 && w->called_pocket < 6 &&
           potted(&w->report, id) && w->balls[id].pocket_idx == w->called_pocket;
}

static void eight_break(World *w) {
    Report *p = &w->report;
    if (potted(p, 8) || (p->off_table_mask & (1u << 8)))
        zbil_respot(w, 8);
    p->turn_continues = !p->foul && p->potted_count > 0;
    p->ball_in_hand = p->foul;
    w->kitchen = p->foul;
}

static bool only_own_group(const Report *p, enum zbil_group own) {
    for (int i = 0; i < p->potted_count; i++)
        if (group(p->potted_ids[i]) != own)
            return false;
    return true;
}

static void eight_rules(World *w) {
    Report *p = &w->report;
    int player = w->active_player;
    enum zbil_group own = w->groups[player];
    bool ready = cleared(w, own);
    int first = p->first_hit_ball;
    if (ready)
        p->foul |= first != 8;
    else if (own == ZBIL_OPEN)
        p->foul |= first == 8;
    else
        p->foul |= group(first) != own;
    if (potted(p, 8) || (p->off_table_mask & (1u << 8))) {
        bool legal = ready && !p->foul && w->called_ball == 8 && called(w);
        win(w, legal ? player : 1 - player);
        return;
    }
    p->ball_in_hand = p->foul;
    if (p->foul || !called(w))
        return;
    if (own == ZBIL_OPEN) {
        own = group(w->called_ball);
        w->groups[player] = own;
        w->groups[1 - player] = own == ZBIL_SOLIDS ? ZBIL_STRIPES : ZBIL_SOLIDS;
    }
    p->turn_continues = only_own_group(p, own);
}

static void pool_rules(World *w) {
    Report *p = &w->report;
    w->kitchen = false;
    if (!p->potted_count) {
        int count = 0;
        for (uint32_t mask = w->rail_mask; mask; mask &= mask - 1)
            count++;
        if (w->break_shot ? count < 4 : !p->rail_contacts)
            p->foul = true;
    }
    if (w->mode == ZBIL_MODE_NINEBALL)
        nine_rules(w);
    else if (w->break_shot)
        eight_break(w);
    else
        eight_rules(w);
}

void zbil_resolve_shot(World *w) {
    if (!w->in_progress)
        return;
    Report *p = &w->report;
    p->foul = p->off_table_mask != 0 || p->cue_scratched || !p->first_hit_ball;
    if (w->mode == ZBIL_MODE_SNOOKER)
        snooker_rules(w);
    else
        pool_rules(w);
    w->in_progress = false;
    w->break_shot = false;
    w->awaiting_placement = p->ball_in_hand;
    if (!p->turn_continues && !p->frame_over)
        w->active_player ^= 1;
    snprintf(p->summary, sizeof p->summary, "%s, first %u, potted %u, points %u, penalty %u",
             p->frame_over       ? "frame over"
             : p->foul           ? "foul"
             : p->turn_continues ? "continue"
                                 : "turn ends",
             p->first_hit_ball, p->potted_count, p->points_scored, p->foul_points);
}
