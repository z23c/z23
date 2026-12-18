/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Sans-IO snapshot delta compression, transform quantization,
 * deterministic interest filtering, and rollback prediction netcode. */

#ifndef ZCL_ZNETPLAY_H
#define ZCL_ZNETPLAY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ── Wire & Bounds Constants ─────────────────────────────────────────── */

/* Matches GAMELINK_MAX_PAYLOAD (1200 bytes) for single-datagram IPv6 MTU. */
#define ZNETPLAY_DEFAULT_MTU 1200u
#define ZNETPLAY_WIRE_VERSION 2u
#define ZNETPLAY_HEADER_BYTES 22u
/* Worst-case single entity update record: 4 (id) + 1 (mask) + 37 (fields). */
#define ZNETPLAY_MAX_RECORD_BYTES 42u
#define ZNETPLAY_MAX_ENTITIES_PER_SNAPSHOT 4096u
#define ZNETPLAY_INTEREST_MAX_KEEP 512u

/* Packet header flags (upper bits reserved and rejected fail-closed). */
#define ZNETPLAY_PKT_FULL 0x01u
#define ZNETPLAY_PKT_MORE 0x02u
#define ZNETPLAY_PKT_CONTINUATION 0x04u
#define ZNETPLAY_PKT_VALID_MASK 0x07u

/* Entity field change-mask bits. */
#define ZNETPLAY_FIELD_POS 0x01u
#define ZNETPLAY_FIELD_VEL 0x02u
#define ZNETPLAY_FIELD_ROT 0x04u
#define ZNETPLAY_FIELD_HP 0x08u
#define ZNETPLAY_FIELD_TEAM 0x10u
#define ZNETPLAY_FIELD_FLAGS 0x20u
/* Compact lossless int16 millimeter delta vs baseline (mutually exclusive with POS). */
#define ZNETPLAY_FIELD_POS_DELTA 0x40u
#define ZNETPLAY_FIELD_ALL 0x3Fu
/* Record flag bit indicating newly spawned entity not present in baseline. */
#define ZNETPLAY_REC_SPAWN 0x80u

/* Rollback ring bounds. */
#define ZNETPLAY_MAX_ROLLBACK_TICKS 64u
#define ZNETPLAY_MAX_PLAYERS 8u

/* ── Status Vocabulary ───────────────────────────────────────────────── */

enum znetplay_status {
    ZNETPLAY_OK = 0,
    ZNETPLAY_ERR_ARG,
    ZNETPLAY_ERR_NONFINITE,
    ZNETPLAY_ERR_MTU,
    ZNETPLAY_ERR_ORDER,
    ZNETPLAY_ERR_WIRE,
    ZNETPLAY_ERR_CAPACITY,
    ZNETPLAY_ERR_NOT_FOUND,
};

const char *znetplay_status_label(enum znetplay_status status);

/* ── Fixed-Point / Quantized Transform Helpers ───────────────────────── */

/* Quantize finite position value clamped to [min_val, max_val] onto
 * symmetric int16 range [-32767, +32767]. Refuses NaN/Inf fail-closed. */
enum znetplay_status znetplay_quantize_pos_i16(float value, float min_val,
                                               float max_val, int16_t *out);

/* Dequantize int16 position back onto [min_val, max_val]. Refuses NaN/Inf. */
enum znetplay_status znetplay_dequantize_pos_i16(int16_t q, float min_val,
                                                 float max_val, float *out);

/* Quantize finite angle in radians (wrapped modulo 2*pi) onto [0, 65535].
 * Refuses NaN/Inf fail-closed. */
enum znetplay_status znetplay_quantize_angle_u16(float radians, uint16_t *out);

/* Dequantize uint16 angle onto [0, 2*pi) radians. */
enum znetplay_status znetplay_dequantize_angle_u16(uint16_t q, float *out);

/* ── Canonical Entity Replication State ──────────────────────────────── */

struct znetplay_entity_state {
    uint32_t entity_id;
    uint32_t flags;
    int32_t pos_mm[3];
    int32_t vel_mms[3];
    uint16_t yaw_u16;
    uint16_t pitch_u16;
    uint16_t roll_u16;
    uint16_t hp;
    uint8_t team;
    uint8_t pad;
};

/* Compute field change mask between baseline and target entity (same id). */
uint8_t znetplay_entity_diff_mask(const struct znetplay_entity_state *baseline,
                                  const struct znetplay_entity_state *target);

/* ── Snapshot Delta Codec (Bounded MTU + Continuation Cursor) ────────── */

struct znetplay_delta_encode_result {
    size_t bytes_written;
    size_t next_index;     /* pass as start_index for next packet while more */
    uint16_t update_count;
    uint16_t despawn_count;
    bool more;             /* true when additional packets are required */
};

struct znetplay_delta_header {
    uint8_t version;
    uint8_t pkt_flags;
    uint32_t baseline_tick;
    uint32_t target_tick;
    uint32_t next_index;
    uint16_t update_count;
    uint16_t despawn_count;
    bool more;
};

/* Encode changed fields and despawned IDs from baseline -> target into `out`
 * bounded by `out_cap` (caller typically passes ZNETPLAY_DEFAULT_MTU = 1200).
 * Both `baseline` and `target` MUST be sorted by strictly ascending entity_id.
 * Pass `start_index = 0` for the first packet; while `out_res->more` is true,
 * call again with `start_index = out_res->next_index`. */
enum znetplay_status znetplay_delta_encode(
    const struct znetplay_entity_state *baseline, size_t baseline_count,
    const struct znetplay_entity_state *target, size_t target_count,
    uint32_t baseline_tick, uint32_t target_tick, size_t start_index,
    uint8_t *out, size_t out_cap,
    struct znetplay_delta_encode_result *out_res);

/* Decode one delta packet onto `baseline` (sorted by strictly ascending
 * entity_id) and write the resulting sorted snapshot into `out_entities`.
 * `out_entities` MUST NOT alias `baseline`. To apply a multi-packet split,
 * feed each decoded output snapshot as the baseline for the next packet until
 * `out_hdr->more == false`. Strictly fail-closed on malformed wire bytes. */
enum znetplay_status znetplay_delta_decode(
    const struct znetplay_entity_state *baseline, size_t baseline_count,
    const uint8_t *packet, size_t packet_len,
    struct znetplay_entity_state *out_entities, size_t out_cap,
    size_t *out_count, struct znetplay_delta_header *out_hdr);

/* ── Deterministic Interest Filter ───────────────────────────────────── */

struct znetplay_interest_item {
    struct znetplay_entity_state state;
    uint16_t priority; /* higher value = higher replication priority */
    uint16_t pad;
};

struct znetplay_interest_config {
    int32_t viewer_pos_mm[3];
    uint64_t max_dist_sq_mm2; /* 0 = unlimited distance */
    size_t max_entities;      /* 0 = derive solely from mtu_budget_bytes/out_cap */
    size_t mtu_budget_bytes;  /* 0 = no byte cap; else caps K by worst-case size */
    bool sort_by_entity_id;   /* false: priority/dist order; true: ascending id */
};

/* Select the highest-priority, closest entities within distance & budget caps.
 * Total order: priority DESC, dist_sq ASC, entity_id ASC. */
enum znetplay_status znetplay_filter_interest(
    const struct znetplay_interest_item *items, size_t item_count,
    const struct znetplay_interest_config *cfg,
    struct znetplay_entity_state *out_entities, size_t out_cap,
    size_t *out_count);

/* ── Redundant Tick Inputs ───────────────────────────────────────────── */

typedef uint64_t znetplay_input_t;

#define ZNETPLAY_INPUT_BUNDLE_VERSION 1u
#define ZNETPLAY_INPUT_BUNDLE_MAX 8u
#define ZNETPLAY_INPUT_BUNDLE_MAX_BYTES (22u + 12u * ZNETPLAY_INPUT_BUNDLE_MAX)

struct znetplay_tick_input {
    uint32_t tick;
    znetplay_input_t input;
};

struct znetplay_input_bundle {
    uint32_t confirmed_tick;
    uint64_t state_hash; /* hash of the canonical state at confirmed_tick */
    bool has_state_hash;
    uint8_t count;
    struct znetplay_tick_input inputs[ZNETPLAY_INPUT_BUNDLE_MAX];
};

/* Wire: "ZNI", version, count, flags (bit 0: hash present), confirmed_tick,
 * optional state_hash, then count (tick, input) pairs, then CRC32C of all
 * preceding bytes. Multibyte fields are little-endian. Ticks are strictly
 * ascending with the current input last. Decode leaves out unchanged on error. */
enum znetplay_status znetplay_input_bundle_encode(
    const struct znetplay_input_bundle *bundle, uint8_t *out, size_t out_cap,
    size_t *out_len);
enum znetplay_status znetplay_input_bundle_decode(
    const uint8_t *packet, size_t packet_len, struct znetplay_input_bundle *out);

/* ── Deterministic Rollback / Prediction Ring ────────────────────────── */

struct znetplay_tick_slot {
    uint32_t tick;
    bool occupied;
    bool has_state;
    znetplay_input_t confirmed_input[ZNETPLAY_MAX_PLAYERS];
    bool input_confirmed[ZNETPLAY_MAX_PLAYERS];
    znetplay_input_t predicted_input[ZNETPLAY_MAX_PLAYERS];
    bool input_predicted[ZNETPLAY_MAX_PLAYERS];
};

struct znetplay_rollback_event {
    bool rollback_needed;
    uint32_t resim_from_tick;
};

struct znetplay_rollback_stats {
    uint64_t rollback_count;       /* requests emitted, even without out_event */
    uint32_t max_rollback_depth;   /* simulation ticks to replay, inclusive */
    uint64_t recovery_count;
    uint64_t misprediction_count;
    uint32_t confirmed_tick;
    bool has_confirmed_tick;
};

struct znetplay_rollback {
    uint32_t max_rollback_ticks;
    uint32_t player_count;
    uint32_t local_player;
    size_t state_size;
    uint8_t *state_storage;
    uint32_t current_tick;
    bool has_current_tick;
    uint32_t confirmed_tick;
    bool has_confirmed_tick;
    uint32_t snapshot_tick;
    bool has_snapshot;
    struct znetplay_rollback_stats stats;
    znetplay_input_t last_confirmed_input[ZNETPLAY_MAX_PLAYERS];
    uint32_t last_confirmed_tick[ZNETPLAY_MAX_PLAYERS];
    bool has_last_confirmed[ZNETPLAY_MAX_PLAYERS];
    znetplay_input_t evicted_confirmed_input[ZNETPLAY_MAX_PLAYERS];
    uint32_t evicted_confirmed_tick[ZNETPLAY_MAX_PLAYERS];
    bool has_evicted_confirmed[ZNETPLAY_MAX_PLAYERS];
    struct znetplay_tick_slot slots[ZNETPLAY_MAX_ROLLBACK_TICKS];
};

/* Initialize rollback ring with caller-owned checkpoint buffer of size
 * >= max_rollback_ticks * state_size. Zero internal heap allocations. */
enum znetplay_status znetplay_rollback_init(
    struct znetplay_rollback *rb, uint32_t max_rollback_ticks,
    uint32_t player_count, uint32_t local_player, void *state_storage,
    size_t state_storage_bytes, size_t state_size);

/* Save pre-tick state checkpoint for `tick`. */
enum znetplay_status znetplay_rollback_save_state(
    struct znetplay_rollback *rb, uint32_t tick, const void *state,
    size_t state_size);

/* Load the pre-tick checkpoint, or the post-tick state at a recovery tick. */
enum znetplay_status znetplay_rollback_load_state(
    const struct znetplay_rollback *rb, uint32_t tick, void *out_state,
    size_t out_size);

/* Record authoritative local player input for `tick` and advance current_tick. */
enum znetplay_status znetplay_rollback_record_local_input(
    struct znetplay_rollback *rb, uint32_t tick, znetplay_input_t input);

/* Retrieve input for `player` at `tick` (confirmed if available, else predicted
 * from last confirmed input and recorded for misprediction detection). */
enum znetplay_status znetplay_rollback_get_input(
    struct znetplay_rollback *rb, uint32_t tick, uint32_t player,
    znetplay_input_t *out_input, bool *out_is_predicted);

/* Apply authoritative remote input for `player` at `tick`. Detects misprediction
 * whenever confirmed input differs from predicted input at tick <= current_tick,
 * reporting `out_event->rollback_needed = true` and exact `resim_from_tick`. */
enum znetplay_status znetplay_rollback_receive_remote_input(
    struct znetplay_rollback *rb, uint32_t tick, uint32_t player,
    znetplay_input_t input, struct znetplay_rollback_event *out_event);

/* Install the post-tick authoritative state and resume at authoritative_tick
 * + 1. Reject UINT32_MAX and snapshots older than the confirmed frontier.
 * Keep in-window confirmed inputs after the snapshot, clear predictions and checkpoints,
 * and reject inputs at or before the snapshot tick. */
enum znetplay_status znetplay_rollback_recover_snapshot(
    struct znetplay_rollback *rb, uint32_t authoritative_tick, const void *state,
    size_t state_size);

/* Return cumulative counters and the current confirmed frontier. */
enum znetplay_status znetplay_rollback_get_stats(
    const struct znetplay_rollback *rb, struct znetplay_rollback_stats *out);

#endif /* ZCL_ZNETPLAY_H */
