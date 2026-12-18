/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZREPLAY_H
#define ZREPLAY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZREPLAY_MAGIC = 0x3150525Au, /* 'Z','R','P','1' little-endian */
    ZREPLAY_VERSION = 1,
    ZREPLAY_HEADER_BYTES = 36,
    ZREPLAY_SPEED_MAX = 16,
    ZREPLAY_OK = 0,
    ZREPLAY_ERR_ARG = 1,
    ZREPLAY_ERR_NOSPACE = 2,
    ZREPLAY_ERR_FORMAT = 3,
    ZREPLAY_ERR_DIGEST = 4,
    ZREPLAY_ERR_RANGE = 5,
    ZREPLAY_ERR_DESYNC = 6,
    ZREPLAY_END = 7
};

struct zreplay_input {
    uint32_t buttons;
    int16_t axis_x;
    int16_t axis_y;
};

struct zreplay_frame {
    uint32_t tick;
    uint32_t buttons;
    int16_t axis_x;
    int16_t axis_y;
    uint16_t marker;
    uint8_t at_keyframe;
    uint8_t reserved;
    uint64_t state_hash;
    uint64_t key_hash;
};

struct zreplay_info {
    uint16_t version;
    uint16_t tick_rate;
    uint32_t frame_count;
    uint32_t keyframe_every;
    uint32_t payload_bytes;
    uint64_t seed;
    uint64_t digest;
};

/* Value types: the caller owns buf for the recorder's whole life. */
struct zreplay_recorder {
    uint8_t *buf;
    uint32_t cap;
    uint32_t len;
    uint16_t tick_rate;
    uint32_t keyframe_every;
    uint32_t frames;
    uint32_t run;
    uint64_t seed;
    uint64_t pend_hash;
    struct zreplay_input pend;
    struct zreplay_input last;
    int active;
    int pend_on;
    int last_on;
    int failed;
};

struct zreplay_player {
    const uint8_t *buf;
    uint32_t len;
    uint32_t pos;
    uint32_t tick;
    uint32_t speed;
    uint32_t repeat;
    uint32_t frame_count;
    uint32_t keyframe_every;
    uint32_t last_key_tick;
    uint32_t last_marker_tick;
    uint16_t tick_rate;
    uint16_t last_marker;
    uint64_t seed;
    uint64_t digest;
    uint64_t cur_hash;
    uint64_t last_key_hash;
    struct zreplay_input cur;
    int have_cur;
    int have_key;
    int have_marker;
};

typedef int (*zreplay_observe_fn)(void *ctx, uint32_t tick,
                                  const struct zreplay_input *in,
                                  uint64_t *state_hash);

uint64_t zreplay_fnv1a64(const void *data, uint32_t len);
int zreplay_recorder_init(struct zreplay_recorder *rec, uint8_t *buf,
                          uint32_t cap, uint16_t tick_rate, uint64_t seed,
                          uint32_t keyframe_every);
int zreplay_recorder_tick(struct zreplay_recorder *rec,
                          const struct zreplay_input *in,
                          uint64_t state_hash);
int zreplay_recorder_marker(struct zreplay_recorder *rec, uint16_t tag);
int zreplay_recorder_finish(struct zreplay_recorder *rec, uint32_t *out_len);

int zreplay_validate_stream(const uint8_t *buf, uint32_t len,
                            struct zreplay_info *info);

int zreplay_player_open(struct zreplay_player *player, const uint8_t *buf,
                        uint32_t len);
int zreplay_player_set_speed(struct zreplay_player *player, uint32_t speed);
int zreplay_player_step(struct zreplay_player *player,
                        struct zreplay_frame *out);
int zreplay_player_scrub(struct zreplay_player *player, uint32_t tick,
                         struct zreplay_frame *out);
int zreplay_player_seek_keyframe(struct zreplay_player *player,
                                 uint32_t index, struct zreplay_frame *out);

int zreplay_verify_checksum(const uint8_t *buf, uint32_t len,
                            zreplay_observe_fn fn, void *ctx,
                            uint32_t *diverge_tick);

typedef struct {
    uint32_t start, input;
} zrp_run;

typedef struct {
    zrp_run *runs;
    size_t run_capacity;
    uint64_t *hashes;
    size_t hash_capacity;
    uint8_t *frames;
    size_t frame_bytes;
} zrp_storage;

/* Read-only after initialization except through the API. */
typedef struct {
    zrp_storage storage;
    uint32_t interval, state_bytes, ticks, run_count;
} zrp_log;

typedef struct {
    uint32_t tick, input, run_index;
    uint64_t hash;
    const uint8_t *frame; /* null between keyframes */
} zrp_event;

typedef bool (*zrp_restore_fn)(void *context, const uint8_t *state, size_t bytes);
typedef bool (*zrp_step_fn)(void *context, uint32_t tick, uint32_t input);

/* UINT32_MAX means no difference. For unequal lengths the shorter side's
 * missing values are zero. Input and state differences are independent. */
typedef struct {
    uint32_t first_divergent_tick, first_input_tick;
    uint64_t left_hash, right_hash;
    uint32_t left_input, right_input;
} zrp_report;

bool zrp_init(zrp_log *log, zrp_storage storage, uint32_t interval, uint32_t state_bytes);
/* Supply state_bytes canonical post-step bytes separate from log storage. */
bool zrp_append(zrp_log *log, uint32_t input, const void *state);
bool zrp_inspect(const zrp_log *log, uint32_t tick, zrp_event *event);
bool zrp_seek(const zrp_log *log, uint32_t tick, void *context,
              zrp_restore_fn restore, zrp_step_fn step, uint32_t *steps);
bool zrp_diff(const zrp_log *left, const zrp_log *right, zrp_report *report);

uint64_t zrp_digest(const zrp_log *log);
size_t zrp_wire_size(const zrp_log *log);
bool zrp_serialize(const zrp_log *log, uint8_t *out, size_t capacity);
/* Decode into initialized storage with matching interval and state width. */
bool zrp_deserialize(zrp_log *log, const uint8_t *data, size_t size);

#ifdef __cplusplus
}
#endif

#endif
