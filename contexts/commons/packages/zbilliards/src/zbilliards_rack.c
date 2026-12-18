// SPDX-License-Identifier: Apache-2.0
#include "internal.h"

static Table defaults(bool snooker) {
    return (Table){.length = snooker ? 3.569 : 2.540,
                   .width = snooker ? 1.778 : 1.270,
                   .radius = snooker ? .02625 : .028575,
                   .mass = snooker ? .142 : .170,
                   .corner_mouth = snooker ? .086 : .114,
                   .side_mouth = snooker ? .086 : .127,
                   .baulk_line = snooker ? .737 : .635,
                   .d_radius = snooker ? .292 : 0,
                   .mu_slide = .21,
                   .mu_roll = snooker ? .013 : .011,
                   .mu_spin = .038,
                   .nap_bias = snooker ? .045 : 0,
                   .e_bb = .95,
                   .mu_bb = .055,
                   .e_cushion = .83,
                   .mu_cushion = .19,
                   .nose_ratio = .635,
                   .e_slate = .32,
                   .rounded = snooker};
}

static void spot(const Table *t, int value, double *x, double *y) {
    *x = t->baulk_line;
    *y = t->width / 2;
    switch (value) {
    case 2:
        *y -= t->d_radius;
        break;
    case 3:
        *y += t->d_radius;
        break;
    case 5:
        *x = t->length / 2;
        break;
    case 6:
        *x = .75 * t->length;
        break;
    case 7:
        *x = t->length - .324;
        break;
    }
}

static bool clear(const World *w, int id, double x, double y) {
    for (int i = 0; i < w->ball_count; i++) {
        const Ball *b = w->balls + i;
        if (i != id && !b->pocketed && hypot(x - b->pos[0], y - b->pos[1]) <= 2 * w->table.radius)
            return false;
    }
    return true;
}

static bool line(const World *w, int id, double *x, double y, int direction) {
    double diameter = 2 * w->table.radius;
    for (int pass = 0; pass <= w->ball_count; pass++) {
        double start = *x;
        for (int i = 0; i < w->ball_count; i++) {
            const Ball *b = w->balls + i;
            double dy = y - b->pos[1];
            if (i == id || b->pocketed || hypot(*x - b->pos[0], dy) > diameter)
                continue;
            *x = b->pos[0] + direction * (sqrt(fmax(0, diameter * diameter - dy * dy)) + 1e-9);
        }
        if (*x == start)
            return *x >= diameter / 2 && *x <= w->table.length - diameter / 2;
    }
    return false;
}

void zbil_respot(World *w, int id) {
    Ball *b = w->balls + id;
    double x = .75 * w->table.length, y = w->table.width / 2;
    if (w->mode == ZBIL_MODE_SNOOKER) {
        spot(&w->table, b->value, &x, &y);
        for (int v = 7; v >= 2 && !clear(w, id, x, y); v--)
            spot(&w->table, v, &x, &y);
        if (!clear(w, id, x, y))
            spot(&w->table, b->value, &x, &y);
    }
    double start = x;
    if (!line(w, id, &x, y, 1)) {
        x = start;
        if (!line(w, id, &x, y, -1))
            return;
    }
    *b = (Ball){.id = id,
                .kind = b->kind,
                .value = b->value,
                .pos = {x, y, 0},
                .quat = {1},
                .pocket_idx = -1};
}

bool zbil_place_cue_ball(World *w, double x, double y) {
    const Table *t = &w->table;
    double r = t->radius;
    if (w->in_progress || w->report.frame_over || !(w->awaiting_placement || w->break_shot))
        return false;
    if (!(x >= r && x <= t->length - r && y >= r && y <= t->width - r))
        return false;
    if (w->mode == ZBIL_MODE_SNOOKER) {
        if (x > t->baulk_line || hypot(x - t->baulk_line, y - t->width / 2) > t->d_radius)
            return false;
    } else if (w->kitchen && x >= t->baulk_line)
        return false;
    if (!clear(w, 0, x, y))
        return false;
    w->balls[0] = (Ball){.pos = {x, y, 0}, .quat = {1}, .pocket_idx = -1};
    w->awaiting_placement = false;
    return true;
}

static void order(uint8_t *ids, enum zbil_game_mode mode, uint32_t seed) {
    for (int i = 0; i < 15; i++)
        ids[i] = i + 1;
    if (mode == ZBIL_MODE_SNOOKER)
        return;
    if (mode == ZBIL_MODE_EIGHTBALL) {
        ids[4] = 8;
        ids[7] = 5;
        ids[10] = 1;
        ids[0] = 11;
        return;
    }
    for (int i = 7; i > 1; i--) {
        seed = 1664525u * seed + 1013904223u;
        int j = 1 + (seed >> 8) % i;
        uint8_t tmp = ids[j];
        ids[j] = ids[i];
        ids[i] = tmp;
    }
    ids[8] = ids[4];
    ids[4] = 9;
}

static int kind(enum zbil_game_mode mode, int id) {
    if (mode == ZBIL_MODE_SNOOKER)
        return ZBIL_RED;
    if (mode == ZBIL_MODE_NINEBALL && id == 9)
        return ZBIL_NINE;
    if (mode == ZBIL_MODE_EIGHTBALL && id == 8)
        return ZBIL_EIGHT;
    return id <= 8 ? ZBIL_SOLID : ZBIL_STRIPE;
}

void zbil_rack(World *w, uint32_t seed) {
    enum zbil_game_mode mode = w->mode;
    Table t = w->table;
    bool snooker = mode == ZBIL_MODE_SNOOKER, nine = mode == ZBIL_MODE_NINEBALL;
    *w = (World){.mode = mode,
                 .table = t,
                 .ball_count = snooker ? 22 : (nine ? 10 : 16),
                 .next_color = 2,
                 .lowest_ball = 1,
                 .break_shot = true,
                 .kitchen = !snooker,
                 .called_ball = -1,
                 .called_pocket = -1,
                 .report.winner = UINT8_MAX};
    uint8_t ids[15];
    order(ids, mode, seed);
    double apex = .75 * t.length + (snooker ? 2 * t.radius + .001 : 0);
    int index = 0;
    for (int row = 0; row < 5; row++) {
        int count = nine && row > 2 ? 5 - row : row + 1;
        for (int col = 0; col < count; col++) {
            int id = ids[index++];
            w->balls[id] = (Ball){.id = id,
                                  .kind = kind(mode, id),
                                  .value = snooker ? 1 : id,
                                  .pos = {apex + row * sqrt(3) * t.radius,
                                          t.width / 2 + (2 * col - count + 1) * t.radius, 0},
                                  .quat = {1},
                                  .pocket_idx = -1};
        }
    }
    for (int i = 16; i < w->ball_count; i++) {
        Ball *b = w->balls + i;
        *b = (Ball){.id = i, .kind = ZBIL_COLOR, .value = i - 14, .quat = {1}, .pocket_idx = -1};
        spot(&t, b->value, b->pos, b->pos + 1);
    }
    if (!zbil_place_cue_ball(w, t.baulk_line - .12, t.width / 2)) {
        w->balls[0].pocketed = true;
        w->awaiting_placement = true;
    }
}

void zbil_init(World *w, enum zbil_game_mode mode, uint32_t seed) {
    *w = (World){.table = defaults(mode == ZBIL_MODE_SNOOKER), .mode = mode};
    zbil_rack(w, seed);
}
