// SPDX-License-Identifier: Apache-2.0
#ifndef ZBILLIARDS_H
#define ZBILLIARDS_H
#include <stdint.h>

enum zbil_game_mode { ZBIL_MODE_SNOOKER = 0, ZBIL_MODE_NINEBALL = 1, ZBIL_MODE_EIGHTBALL = 2 };
enum zbil_kind { ZBIL_CUE, ZBIL_RED, ZBIL_COLOR, ZBIL_SOLID, ZBIL_STRIPE, ZBIL_EIGHT, ZBIL_NINE };
enum zbil_target { ZBIL_EXPECT_RED, ZBIL_EXPECT_COLOR, ZBIL_COLORS_SEQUENCE };
enum zbil_group { ZBIL_OPEN, ZBIL_SOLIDS, ZBIL_STRIPES };
struct zbil_table_cfg {
    double length, width, radius, mass, corner_mouth, side_mouth, baulk_line, d_radius;
    double mu_slide, mu_roll, mu_spin, nap_bias, e_bb, mu_bb, e_cushion, mu_cushion, nose_ratio,
        e_slate;
    bool rounded;
};
struct zbil_ball {
    double pos[3], vel[3], omega[3], quat[4];
    uint8_t id, kind, value;
    bool pocketed;
    int8_t pocket_idx;
    bool sliding;
};
struct zbil_shot_input {
    double aim_yaw_rad, speed_mps, tip_offset_x, tip_offset_y, elevation_rad;
    double cue_mass_kg, shaft_endmass_kg, chalk_factor;
    int8_t called_ball, called_pocket;
};
struct zbil_shot_report {
    bool miscue;
    double squirt_rad;
    uint8_t first_hit_ball, rail_contacts, potted_count, potted_ids[22];
    bool cue_scratched, foul;
    uint32_t off_table_mask;
    uint8_t foul_points, points_scored;
    bool turn_continues, ball_in_hand, frame_over;
    uint8_t winner;
    char summary[128];
};
struct zbil_world {
    struct zbil_table_cfg table;
    struct zbil_ball balls[22];
    enum zbil_game_mode mode;
    uint8_t ball_count, active_player;
    unsigned scores[2], current_break, highest_break;
    enum zbil_target target;
    uint8_t next_color;
    enum zbil_group groups[2];
    uint8_t lowest_ball, consecutive_fouls[2];
    bool in_progress, break_shot, kitchen, awaiting_placement;
    int8_t called_ball, called_pocket;
    uint32_t rail_mask;
    struct zbil_shot_report report;
};
void zbil_init(struct zbil_world *w, enum zbil_game_mode mode, uint32_t seed);
void zbil_rack(struct zbil_world *w, uint32_t seed);
bool zbil_place_cue_ball(struct zbil_world *w, double x, double y);
bool zbil_strike(struct zbil_world *w, const struct zbil_shot_input *shot);
bool zbil_step(struct zbil_world *w, double seconds);
void zbil_resolve_shot(struct zbil_world *w);
uint64_t zbil_state_digest(const struct zbil_world *w);
#endif
