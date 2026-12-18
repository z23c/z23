/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#ifndef ZSESSION_H
#define ZSESSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Player ceiling: lobby slots, match queue entries (half per team) and
 * voice-mix sources. */
enum { ZSESSION_MAX_PLAYERS = 256, ZSESSION_VOICE_FRAME_SAMPLES = 160,
       ZSESSION_VOICE_MAX_DEPTH = 256, ZPERSIST_HEADER_SIZE = 20 };

enum zsession_state {
    ZSESSION_OPEN, ZSESSION_COUNTDOWN, ZSESSION_IN_GAME, ZSESSION_CLOSED
};

struct zsession_slot {
    uint64_t player_id, token, disconnected_at;
    bool connected, ready;
};

struct zsession_lobby {
    struct zsession_slot slots[ZSESSION_MAX_PLAYERS];
    size_t capacity, host_slot;
    uint64_t grace_ms, countdown_start, countdown_ms;
    enum zsession_state state;
};

bool zsession_init(struct zsession_lobby *lobby, size_t capacity, uint64_t grace_ms);
bool zsession_join(struct zsession_lobby *lobby, uint64_t player_id, size_t *slot);
bool zsession_leave(struct zsession_lobby *lobby, size_t slot);
bool zsession_ready(struct zsession_lobby *lobby, size_t slot, bool ready);
bool zsession_kick(struct zsession_lobby *lobby, size_t host, size_t slot);
bool zsession_countdown(struct zsession_lobby *lobby, size_t host,
                        uint64_t now_ms, uint64_t duration_ms);
bool zsession_close(struct zsession_lobby *lobby, size_t host);
void zsession_tick(struct zsession_lobby *lobby, uint64_t now_ms);
/* Supply a fresh, unpredictable nonzero token on each disconnect. */
bool zsession_disconnect(struct zsession_lobby *lobby, size_t slot,
                         uint64_t token, uint64_t now_ms);
bool zsession_reconnect(struct zsession_lobby *lobby, uint64_t player_id,
                        uint64_t token, uint64_t now_ms, size_t *slot);

struct zsession_waiter {
    uint64_t player_id;
    uint32_t skill, latency_ms;
};

struct zsession_match {
    uint64_t teams[2][ZSESSION_MAX_PLAYERS / 2];
};

/* Read the waiting queue without consuming it. Each entry has a unique player ID. */
bool zsession_matchmake(const struct zsession_waiter *queue, size_t count,
                        size_t team_size, uint32_t max_latency_ms,
                        uint32_t max_skill_gap, struct zsession_match *match);

struct zsession_voice_slot {
    int16_t pcm[ZSESSION_VOICE_FRAME_SAMPLES];
    bool occupied;
};

struct zsession_voice_jitter_buf {
    struct zsession_voice_slot *slots;
    size_t head, min_depth, max_depth, target_depth, playout_depth, span;
    uint32_t next_seq, newest_seq, period_us, jitter_us;
    uint64_t newest_arrival_us;
    bool primed, started;
    int16_t last_sample;
};

enum zsession_voice_playout { ZSESSION_VOICE_WAIT, ZSESSION_VOICE_FRAME, ZSESSION_VOICE_CONCEALED };

bool zsession_voice_jitter_init(struct zsession_voice_jitter_buf *buffer, struct zsession_voice_slot *slots,
                        size_t min_depth, size_t max_depth, uint32_t period_us);
bool zsession_voice_jitter_insert(struct zsession_voice_jitter_buf *buffer, uint32_t seq,
                          uint64_t arrival_us, const int16_t *pcm);
enum zsession_voice_playout zsession_voice_jitter_pop(struct zsession_voice_jitter_buf *buffer, int16_t *pcm);
uint8_t zsession_voice_ulaw_encode(int16_t pcm);
int16_t zsession_voice_ulaw_decode(uint8_t code);

struct zsession_voice_source {
    const int16_t *pcm;
    uint16_t left_q15, right_q15;
};

/* Gains 0..32768 map to 0..1. Interleaved stereo output must be disjoint from PCM inputs. */
bool zsession_voice_mix(const struct zsession_voice_source *sources, size_t count, int16_t *stereo);

struct zpersist_view {
    uint32_t version, payload_len;
    const uint8_t *payload;
};

bool zpersist_pack(uint8_t *out, size_t cap, size_t *out_len,
                   uint32_t version, const uint8_t *payload, size_t payload_len);
bool zpersist_unpack(const uint8_t *in, size_t in_len, struct zpersist_view *view);

typedef bool zpersist_transform(uint8_t *payload, size_t *len, size_t cap);
struct zpersist_step {
    uint32_t from_version, to_version;
    zpersist_transform *transform;
};
struct zpersist_plan {
    const struct zpersist_step *entries;
    uint8_t *scratch;
    size_t scratch_cap;
};

/* Scratch is disposable and disjoint from buf, out_len and the plan. */
bool zpersist_migrate(uint8_t *buf, size_t len, size_t cap, size_t *out_len,
                      uint32_t target_ver, const struct zpersist_plan *steps,
                      size_t step_count);

struct zliveops_sample {
    uint32_t frame_us, rtt_us, errors, disconnects;
};

struct zliveops_window {
    struct zliveops_sample *samples;
    size_t capacity, count, next;
    uint64_t errors, disconnects;
};

struct zliveops_percentiles { uint32_t p50, p95, p99; };

struct zliveops_slo {
    struct zliveops_percentiles frame_us, rtt_us;
    uint64_t errors, disconnects;
};

enum zliveops_grade { ZLIVEOPS_HEALTHY, ZLIVEOPS_DEGRADED, ZLIVEOPS_CRITICAL };

struct zliveops_report {
    struct zliveops_percentiles frame_us, rtt_us;
    uint64_t errors, disconnects;
    enum zliveops_grade grade;
};

bool zliveops_init(struct zliveops_window *window, struct zliveops_sample *samples,
                   size_t capacity);
void zliveops_record(struct zliveops_window *window, struct zliveops_sample sample);
/* Scratch holds at least window->count entries and is disjoint from sample storage. */
bool zliveops_measure(const struct zliveops_window *window,
                      const struct zliveops_slo *healthy, const struct zliveops_slo *critical,
                      uint32_t *scratch, size_t scratch_count, struct zliveops_report *report);

#endif
