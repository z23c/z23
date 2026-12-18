/* SPDX-License-Identifier: Apache-2.0 */
#include "zrep_internal.h"

static void player_reset(struct zreplay_player *player) {
    uint32_t speed = player->speed;
    const uint8_t *buf = player->buf;
    uint32_t len = player->len;
    uint32_t frames = player->frame_count;
    uint32_t every = player->keyframe_every;
    uint16_t rate = player->tick_rate;
    uint64_t seed = player->seed;
    uint64_t digest = player->digest;
    memset(player, 0, sizeof *player);
    player->buf = buf;
    player->len = len;
    player->pos = (uint32_t)ZREPLAY_HEADER_BYTES;
    player->speed = speed;
    player->frame_count = frames;
    player->keyframe_every = every;
    player->tick_rate = rate;
    player->seed = seed;
    player->digest = digest;
}

int zreplay_player_open(struct zreplay_player *player, const uint8_t *buf,
                        uint32_t len) {
    struct zreplay_info info;
    int rc;
    if (player == NULL) {
        return ZREPLAY_ERR_ARG;
    }
    rc = zreplay_validate_stream(buf, len, &info);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    memset(player, 0, sizeof *player);
    player->buf = buf;
    player->len = len;
    player->pos = (uint32_t)ZREPLAY_HEADER_BYTES;
    player->speed = 1;
    player->frame_count = info.frame_count;
    player->keyframe_every = info.keyframe_every;
    player->tick_rate = info.tick_rate;
    player->seed = info.seed;
    player->digest = info.digest;
    return ZREPLAY_OK;
}

int zreplay_player_set_speed(struct zreplay_player *player, uint32_t speed) {
    if (player == NULL || player->buf == NULL) {
        return ZREPLAY_ERR_ARG;
    }
    if (speed == 0 || speed > (uint32_t)ZREPLAY_SPEED_MAX) {
        return ZREPLAY_ERR_ARG;
    }
    player->speed = speed;
    return ZREPLAY_OK;
}

static void fill_frame(const struct zreplay_player *player,
                       struct zreplay_frame *out) {
    memset(out, 0, sizeof *out);
    out->tick = player->tick;
    out->buttons = player->cur.buttons;
    out->axis_x = player->cur.axis_x;
    out->axis_y = player->cur.axis_y;
    out->state_hash = player->cur_hash;
    if (player->have_marker && player->last_marker_tick == player->tick) {
        out->marker = player->last_marker;
    }
    if (player->have_key && player->last_key_tick == player->tick) {
        out->at_keyframe = 1;
        out->key_hash = player->last_key_hash;
    }
}

static int take_key(struct zreplay_player *player) {
    int rc = span(player->pos, player->len, 13); if (rc != ZREPLAY_OK) return rc;
    player->last_key_tick = peek_u32(player->buf + player->pos + 1); player->last_key_hash = peek_u64(player->buf + player->pos + 5); player->have_key = 1; player->pos += 13; return ZREPLAY_OK;
}

static int take_mark(struct zreplay_player *player) {
    int rc = span(player->pos, player->len, 7); if (rc != ZREPLAY_OK) return rc;
    player->last_marker = peek_u16(player->buf + player->pos + 1); player->last_marker_tick = peek_u32(player->buf + player->pos + 3); player->have_marker = 1; player->pos += 7; return ZREPLAY_OK;
}

static int absorb_side(struct zreplay_player *player) {
    while (player->pos < player->len) {
        uint8_t op = player->buf[player->pos];
        int rc;
        if (op == (uint8_t)ZREPLAY_OP_KEY) {
            rc = take_key(player);
        } else if (op == (uint8_t)ZREPLAY_OP_MRK) {
            rc = take_mark(player);
        } else {
            return ZREPLAY_OK;
        }
        if (rc != ZREPLAY_OK) {
            return rc;
        }
    }
    return ZREPLAY_OK;
}

static int take_lit(struct zreplay_player *player) {
    int rc = span(player->pos, player->len, 17);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    load_input(player->buf + player->pos + 1, &player->cur);
    player->cur_hash = peek_u64(player->buf + player->pos + 9);
    player->have_cur = 1;
    player->repeat = 1;
    player->pos += 17;
    return ZREPLAY_OK;
}

static int take_rle(struct zreplay_player *player) {
    uint8_t n;
    int rc = span(player->pos, player->len, 18);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    n = player->buf[player->pos + 1];
    if (n < 2) {
        return ZREPLAY_ERR_FORMAT;
    }
    load_input(player->buf + player->pos + 2, &player->cur);
    player->cur_hash = peek_u64(player->buf + player->pos + 10);
    player->have_cur = 1;
    player->repeat = n;
    player->pos += 18;
    return ZREPLAY_OK;
}

static int take_dlt(struct zreplay_player *player) {
    int8_t dx;
    int8_t dy;
    int rc = span(player->pos, player->len, 11);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    if (!player->have_cur) {
        return ZREPLAY_ERR_FORMAT;
    }
    dx = (int8_t)player->buf[player->pos + 1];
    dy = (int8_t)player->buf[player->pos + 2];
    rc = apply_delta(&player->cur, dx, dy);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    player->cur_hash = peek_u64(player->buf + player->pos + 3);
    player->repeat = 1;
    player->pos += 11;
    return ZREPLAY_OK;
}

static int take_input(struct zreplay_player *player) {
    uint8_t op;
    if (player->pos >= player->len) {
        return ZREPLAY_END;
    }
    op = player->buf[player->pos];
    if (op == (uint8_t)ZREPLAY_OP_LIT) {
        return take_lit(player);
    }
    if (op == (uint8_t)ZREPLAY_OP_RLE) {
        return take_rle(player);
    }
    if (op == (uint8_t)ZREPLAY_OP_DLT) {
        return take_dlt(player);
    }
    return ZREPLAY_ERR_FORMAT;
}

static int pull_input(struct zreplay_player *player) {
    while (player->pos < player->len) {
        uint8_t op = player->buf[player->pos];
        int rc;
        if (op == (uint8_t)ZREPLAY_OP_KEY || op == (uint8_t)ZREPLAY_OP_MRK) {
            rc = absorb_side(player);
            if (rc != ZREPLAY_OK) {
                return rc;
            }
            continue;
        }
        return take_input(player);
    }
    return ZREPLAY_END;
}

static int emit_current(struct zreplay_player *player,
                        struct zreplay_frame *out) {
    if (player->repeat == 0) {
        return ZREPLAY_ERR_FORMAT;
    }
    player->repeat--;
    if (player->repeat == 0) {
        int rc = absorb_side(player);
        if (rc != ZREPLAY_OK) {
            return rc;
        }
    }
    fill_frame(player, out);
    if (player->tick == UINT32_MAX) {
        return ZREPLAY_ERR_FORMAT;
    }
    player->tick++;
    return ZREPLAY_OK;
}

static int step_one(struct zreplay_player *player, struct zreplay_frame *out) {
    if (player->repeat == 0) {
        int rc = pull_input(player);
        if (rc != ZREPLAY_OK) {
            return rc;
        }
    }
    return emit_current(player, out);
}

int zreplay_player_step(struct zreplay_player *player,
                        struct zreplay_frame *out) {
    struct zreplay_frame fr;
    uint32_t i = 0;
    if (player == NULL || out == NULL || player->buf == NULL) {
        return ZREPLAY_ERR_ARG;
    }
    if (player->speed == 0) {
        return ZREPLAY_ERR_ARG;
    }
    while (i < player->speed) {
        int rc = step_one(player, &fr);
        if (rc != ZREPLAY_OK) {
            return rc;
        }
        i++;
    }
    *out = fr;
    return ZREPLAY_OK;
}

int zreplay_player_scrub(struct zreplay_player *player, uint32_t tick,
                         struct zreplay_frame *out) {
    struct zreplay_frame fr;
    if (player == NULL || out == NULL || player->buf == NULL) {
        return ZREPLAY_ERR_ARG;
    }
    if (tick >= player->frame_count) {
        return ZREPLAY_ERR_RANGE;
    }
    player_reset(player);
    while (player->tick <= tick) {
        int rc = step_one(player, &fr);
        if (rc != ZREPLAY_OK) {
            return rc;
        }
        if (fr.tick == tick) {
            *out = fr;
            return ZREPLAY_OK;
        }
    }
    return ZREPLAY_ERR_FORMAT;
}

int zreplay_player_seek_keyframe(struct zreplay_player *player,
                                 uint32_t index, struct zreplay_frame *out) {
    uint32_t tick = 0;
    int rc;
    if (player == NULL || out == NULL || player->buf == NULL) {
        return ZREPLAY_ERR_ARG;
    }
    rc = zrp_find_key_tick(player->buf, player->len, index, &tick);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    rc = zreplay_player_scrub(player, tick, out);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    if (!out->at_keyframe) {
        return ZREPLAY_ERR_FORMAT;
    }
    return ZREPLAY_OK;
}

static void frame_input(const struct zreplay_frame *fr,
                        struct zreplay_input *in) {
    in->buttons = fr->buttons;
    in->axis_x = fr->axis_x;
    in->axis_y = fr->axis_y;
}

int zreplay_verify_checksum(const uint8_t *buf, uint32_t len,
                            zreplay_observe_fn fn, void *ctx,
                            uint32_t *diverge_tick) {
    struct zreplay_player player;
    int rc;
    if (fn == NULL) {
        return ZREPLAY_ERR_ARG;
    }
    rc = zreplay_player_open(&player, buf, len);
    if (rc != ZREPLAY_OK) {
        return rc;
    }
    while (player.tick < player.frame_count) {
        struct zreplay_frame fr;
        struct zreplay_input in;
        uint64_t live = 0;
        uint32_t seen = player.tick;
        int obs;
        rc = step_one(&player, &fr);
        if (rc == ZREPLAY_OK && player.tick != seen + 1u) {
            return ZREPLAY_ERR_FORMAT;
        }
        if (rc != ZREPLAY_OK) {
            return rc;
        }
        frame_input(&fr, &in);
        obs = fn(ctx, fr.tick, &in, &live);
        if (obs != 0) {
            return ZREPLAY_ERR_ARG;
        }
        if (live != fr.state_hash) {
            if (diverge_tick != NULL) {
                *diverge_tick = fr.tick;
            }
            return ZREPLAY_ERR_DESYNC;
        }
    }
    return ZREPLAY_OK;
}
