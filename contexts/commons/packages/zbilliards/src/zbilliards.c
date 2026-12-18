// SPDX-License-Identifier: Apache-2.0
#include "internal.h"
#include <stddef.h>

// Replay checksum only. Mix individual fields to exclude padding bytes.
static uint64_t mix(uint64_t h, const void *data, size_t n) {
    const unsigned char *bytes = data;
    for (size_t i = 0; i < n; i++)
        h = (h ^ bytes[i]) * UINT64_C(1099511628211);
    return h;
}
#define MIX(field) h = mix(h, &(field), sizeof(field))
uint64_t zbil_state_digest(const World *w) {
    uint64_t h = UINT64_C(14695981039346656037);
    const Table *t = &w->table;
    const Report *p = &w->report;
    MIX(t->length);
    MIX(t->width);
    MIX(t->radius);
    MIX(t->mass);
    MIX(t->corner_mouth);
    MIX(t->side_mouth);
    MIX(t->baulk_line);
    MIX(t->d_radius);
    MIX(t->mu_slide);
    MIX(t->mu_roll);
    MIX(t->mu_spin);
    MIX(t->nap_bias);
    MIX(t->e_bb);
    MIX(t->mu_bb);
    MIX(t->e_cushion);
    MIX(t->mu_cushion);
    MIX(t->nose_ratio);
    MIX(t->e_slate);
    MIX(t->rounded);
    MIX(w->mode);
    MIX(w->ball_count);
    MIX(w->active_player);
    MIX(w->scores);
    MIX(w->current_break);
    MIX(w->highest_break);
    MIX(w->target);
    MIX(w->next_color);
    MIX(w->groups);
    MIX(w->lowest_ball);
    MIX(w->consecutive_fouls);
    MIX(w->in_progress);
    MIX(w->break_shot);
    MIX(w->kitchen);
    MIX(w->awaiting_placement);
    MIX(w->called_ball);
    MIX(w->called_pocket);
    MIX(w->rail_mask);
    for (int i = 0; i < w->ball_count; i++) {
        const Ball *b = w->balls + i;
        MIX(b->pos);
        MIX(b->vel);
        MIX(b->omega);
        MIX(b->quat);
        MIX(b->id);
        MIX(b->kind);
        MIX(b->value);
        MIX(b->pocketed);
        MIX(b->pocket_idx);
        MIX(b->sliding);
    }
    MIX(p->miscue);
    MIX(p->squirt_rad);
    MIX(p->first_hit_ball);
    MIX(p->rail_contacts);
    MIX(p->potted_count);
    MIX(p->potted_ids);
    MIX(p->cue_scratched);
    MIX(p->off_table_mask);
    MIX(p->foul);
    MIX(p->foul_points);
    MIX(p->points_scored);
    MIX(p->turn_continues);
    MIX(p->ball_in_hand);
    MIX(p->frame_over);
    MIX(p->winner);
    MIX(p->summary);
    return h;
}
