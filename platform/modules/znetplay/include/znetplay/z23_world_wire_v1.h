/* Purpose: Public packet types and bounded ZMW1 codec API. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#ifndef Z23_WORLD_WIRE_V1_H
#define Z23_WORLD_WIRE_V1_H

#include "znetplay/znetplay.h"

#define ZMW1_WIRE_VERSION 1u
#define ZMW1_HEADER_BYTES 32u
#define ZMW1_MAX_UDP_BYTES 1200u
#define ZMW1_GAMELINK_OVERHEAD 50u
#define ZMW1_MAX_APP_BYTES 1150u
#define ZMW1_MAX_SNAPSHOT_ROWS 22u
#define ZMW1_SNAPSHOT_SCRATCH_ROWS 44u
#define ZMW1_COOKIE_BYTES 16u
#define ZMW1_FLAG_ALIVE (1u << 0)
#define ZMW1_SPAWN_GENERATION_SHIFT 16u
#define ZMW1_SPAWN_GENERATION_MASK UINT32_C(0xffff0000)

enum zmw1_kind {
    ZMW1_HELLO = 1, ZMW1_JOIN = 2, ZMW1_JOIN_ACK = 3, ZMW1_INPUT = 4,
    ZMW1_STATE_REPORT = 5, ZMW1_WORLD_SNAPSHOT = 6, ZMW1_EVENT = 7,
    ZMW1_HEARTBEAT = 8, ZMW1_PING = 9, ZMW1_PONG = 10, ZMW1_LEAVE = 11,
};

enum zmw1_join_status {
    ZMW1_JOIN_OK = 0, ZMW1_JOIN_FULL = 1,
    ZMW1_JOIN_BAD_REVISION = 2, ZMW1_JOIN_BAD_MAP = 3,
};

enum zmw1_event_code {
    ZMW1_EVENT_HIT = 1, ZMW1_EVENT_KO = 2,
    ZMW1_EVENT_RING = 3, ZMW1_EVENT_RESPAWN = 4,
    ZMW1_EVENT_ARCH_PASS = 5, ZMW1_EVENT_CELL_HANDOFF = 6,
    ZMW1_EVENT_WORLD_ENV = 7, ZMW1_EVENT_TEAM_SCORE = 8,
};

enum zmw1_drone_cmd {
    ZMW1_DRONE_FOLLOW = 0, ZMW1_DRONE_FORM_UP = 1, ZMW1_DRONE_PROTECT = 2,
    ZMW1_DRONE_DEFEND = 3, ZMW1_DRONE_REGROUP = 4, ZMW1_DRONE_RTB = 5,
};

enum zmw1_aircraft_kind {
    ZMW1_AIRCRAFT_REDSHIFT = 0, ZMW1_AIRCRAFT_KESTREL = 1,
};

enum zmw1_leave_reason {
    ZMW1_LEAVE_NORMAL = 0, ZMW1_LEAVE_SHUTDOWN = 1, ZMW1_LEAVE_TIMEOUT = 2,
};

enum zmw1_team {
    ZMW1_TEAM_UNASSIGNED = 0, ZMW1_TEAM_RED = 1, ZMW1_TEAM_BLUE = 2,
};

struct zmw1_input {
    int16_t roll_mrad;
    int16_t pitch_mrad;
    uint16_t throttle_permille;
    bool boost;
    bool fire;
    uint8_t drone_cmd;
    bool autopilot_active;
};

bool zmw1_pack_input(const struct zmw1_input *input, znetplay_input_t *out);
bool zmw1_unpack_input(znetplay_input_t packed, struct zmw1_input *out);

struct zmw1_header {
    enum zmw1_kind kind;
    uint32_t world_epoch;
    uint64_t session_id;
    uint64_t seq;
};

struct zmw1_hello {
    uint32_t sim_revision;
    uint32_t map_id;
    uint64_t client_nonce;
    uint8_t cookie[ZMW1_COOKIE_BYTES];
};

struct zmw1_join_ack {
    uint64_t client_nonce;
    uint32_t entity_id;
    uint32_t server_tick;
    uint32_t seed;
    uint32_t map_id;
    uint32_t sim_revision;
    uint16_t sim_hz;
    uint8_t snapshot_hz;
    uint8_t status;
    /* Packed into the 16-bit header flags when status == ZMW1_JOIN_OK
     * (bits 0..1 = assigned_team, bits 2..3 = aircraft_kind); 0 otherwise. */
    uint8_t assigned_team;
    uint8_t aircraft_kind;
};

struct zmw1_input_body {
    uint32_t ack_snapshot;
    struct znetplay_input_bundle bundle;
};

struct zmw1_state_report {
    uint32_t ack_snapshot;
    uint32_t compared_tick;
    uint32_t position_error_mm;
};

struct zmw1_snapshot_prefix {
    uint32_t snapshot_id;
    uint32_t baseline_id;
    uint32_t input_through_tick;
    uint32_t self_speed_mms;
    int32_t self_roll_rate_urads;
    int32_t self_load_ppm;
};

struct zmw1_snapshot {
    struct zmw1_snapshot_prefix prefix;
    const uint8_t *delta;
    size_t delta_len;
};

struct zmw1_event {
    uint32_t event_id;
    uint32_t tick;
    uint32_t actor;
    uint32_t target;
    uint32_t object;
    uint32_t value;
    uint8_t code;
};

struct zmw1_ping {
    uint64_t token;
    uint64_t sent_monotonic_us;
};

struct zmw1_packet {
    struct zmw1_header header;
    union {
        struct zmw1_hello hello;  /* HELLO and JOIN */
        struct zmw1_join_ack join_ack;
        struct zmw1_input_body input;
        struct zmw1_state_report state_report;
        struct zmw1_snapshot snapshot;
        struct zmw1_event event;
        uint32_t ack_snapshot;   /* HEARTBEAT */
        struct zmw1_ping ping;    /* PING and PONG */
        uint16_t leave_reason;
    } body;
};

struct zmw1_rows {
    const struct znetplay_entity_state *entities;
    size_t count;
};

/* Raw snapshot packets carry already encoded ZNP v2 bytes. The caller supplies
 * the sorted rows selected by baseline_id, or (struct zmw1_rows){0} for full
 * snapshots. Other kinds ignore baseline. On decode, the raw delta borrows
 * the datagram buffer. Failed decode leaves out unchanged. Encode requires
 * disjoint input/output buffers and sets out_len only on success. */
enum znetplay_status zmw1_encode(const struct zmw1_packet *packet,
    struct zmw1_rows baseline, uint8_t *out, size_t out_cap, size_t *out_len);
enum znetplay_status zmw1_decode(const uint8_t *datagram, size_t len,
    struct zmw1_rows baseline, struct zmw1_packet *out);

/* Snapshot convenience API. Encode uses only the header and snapshot prefix
 * from packet and builds the delta from sorted rows and the supplied ticks.
 * Decode returns the raw packet and its reconstructed rows. Decode leaves
 * all outputs unchanged on failure. */
enum znetplay_status zmw1_encode_snapshot(const struct zmw1_packet *packet,
    struct zmw1_rows baseline, struct zmw1_rows target,
    uint32_t baseline_tick, uint32_t target_tick,
    uint8_t *out, size_t out_cap, size_t *out_len);
enum znetplay_status zmw1_decode_snapshot(const uint8_t *datagram, size_t len,
    struct zmw1_rows baseline, struct zmw1_packet *out,
    struct znetplay_entity_state *out_entities, size_t out_cap, size_t *out_count);

/* Initialize with {0}. Rejected sequences leave the window unchanged. */
struct zmw1_replay_window {
    uint64_t highest_seq;
    uint64_t mask;
};

bool zmw1_replay_accept(struct zmw1_replay_window *window, uint64_t seq);

#endif /* Z23_WORLD_WIRE_V1_H */
