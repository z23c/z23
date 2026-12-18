/* Purpose: Encode and validate version 1 multiplayer datagrams without I/O. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "znetplay/z23_world_wire_v1.h"

#include "codec/cursor.h"

enum {
    SNAPSHOT_PREFIX_BYTES = 24u,
    SNAPSHOT_DELTA_CAP = ZMW1_MAX_APP_BYTES - ZMW1_HEADER_BYTES - SNAPSHOT_PREFIX_BYTES,
    DELTA_FLAGS_OFFSET = 4u,
};

static const uint8_t wire_magic[] = {'Z', 'M', 'W', '1'};

static_assert(ZMW1_MAX_APP_BYTES + ZMW1_GAMELINK_OVERHEAD == ZMW1_MAX_UDP_BYTES);
static_assert(ZMW1_SNAPSHOT_SCRATCH_ROWS == 2u * ZMW1_MAX_SNAPSHOT_ROWS);
static_assert(ZNETPLAY_HEADER_BYTES +
              ZMW1_MAX_SNAPSHOT_ROWS * (ZNETPLAY_MAX_RECORD_BYTES + 4u) <=
              SNAPSHOT_DELTA_CAP);

static bool input_valid(const struct zmw1_input *input)
{
    return input->roll_mrad >= -3800 && input->roll_mrad <= 3800 &&
           input->pitch_mrad >= -1200 && input->pitch_mrad <= 1200 &&
           input->throttle_permille <= 1000u &&
           input->drone_cmd <= ZMW1_DRONE_RTB;
}

bool zmw1_pack_input(const struct zmw1_input *input, znetplay_input_t *out)
{
    if (!input || !out || !input_valid(input)) return false;
    *out = (uint64_t)(uint16_t)input->roll_mrad |
           ((uint64_t)(uint16_t)input->pitch_mrad << 16u) |
           ((uint64_t)input->throttle_permille << 32u) |
           ((uint64_t)input->boost << 48u) | ((uint64_t)input->fire << 49u) |
           ((uint64_t)input->drone_cmd << 50u) |
           ((uint64_t)input->autopilot_active << 53u);
    return true;
}

static int16_t input_axis(uint16_t bits)
{
    int32_t value = bits;
    if (value > INT16_MAX) value -= 65536;
    return (int16_t)value;
}

bool zmw1_unpack_input(znetplay_input_t packed, struct zmw1_input *out)
{
    if (!out || packed >> 54u) return false;
    struct zmw1_input input = {
        .roll_mrad = input_axis((uint16_t)packed),
        .pitch_mrad = input_axis((uint16_t)(packed >> 16u)),
        .throttle_permille = (uint16_t)(packed >> 32u),
        .boost = ((packed >> 48u) & 1u) != 0u,
        .fire = ((packed >> 49u) & 1u) != 0u,
        .drone_cmd = (uint8_t)((packed >> 50u) & 7u),
        .autopilot_active = ((packed >> 53u) & 1u) != 0u,
    };
    if (!input_valid(&input)) return false;
    *out = input;
    return true;
}

bool zmw1_replay_accept(struct zmw1_replay_window *window, uint64_t seq)
{
    if (!window || seq == 0u) return false;
    if (seq > window->highest_seq) {
        uint64_t advance = seq - window->highest_seq;
        window->mask = advance < 64u ? (window->mask << advance) | 1u : 1u;
        window->highest_seq = seq;
        return true;
    }
    uint64_t age = window->highest_seq - seq;
    if (age >= 64u) return false;
    uint64_t bit = UINT64_C(1) << age;
    if (window->mask & bit) return false;
    window->mask |= bit;
    return true;
}

static bool header_valid(const struct zmw1_header *header)
{
    if (header->kind < ZMW1_HELLO || header->kind > ZMW1_LEAVE) return false;
    return header->kind != ZMW1_HELLO ||
           (header->world_epoch == 0u && header->session_id == 0u && header->seq == 0u);
}

static uint16_t packet_header_flags(const struct zmw1_packet *packet)
{
    if (packet->header.kind != ZMW1_JOIN_ACK ||
        packet->body.join_ack.status != ZMW1_JOIN_OK)
        return 0u;
    return (uint16_t)((packet->body.join_ack.assigned_team & 3u) |
                      ((packet->body.join_ack.aircraft_kind & 3u) << 2u));
}

static bool join_ack_valid(const struct zmw1_join_ack *ack)
{
    if (ack->status > ZMW1_JOIN_BAD_MAP) return false;
    if (ack->status != ZMW1_JOIN_OK)
        return ack->assigned_team == 0u && ack->aircraft_kind == 0u;
    return ack->assigned_team <= ZMW1_TEAM_BLUE &&
           ack->aircraft_kind <= ZMW1_AIRCRAFT_KESTREL;
}

static bool decode_join_ack_flags(uint16_t flags, struct zmw1_join_ack *ack)
{
    if (ack->status != ZMW1_JOIN_OK) return flags == 0u;
    if (flags >> 4u) return false;
    ack->assigned_team = (uint8_t)(flags & 3u);
    ack->aircraft_kind = (uint8_t)((flags >> 2u) & 3u);
    return join_ack_valid(ack);
}

static void write_header(struct zcl_codec_writer *w,
                         const struct zmw1_header *header,
                         uint16_t flags, uint16_t body_bytes)
{
    zcl_codec_write_bytes(w, wire_magic, sizeof(wire_magic));
    zcl_codec_write_u8(w, ZMW1_WIRE_VERSION);
    zcl_codec_write_u8(w, (uint8_t)header->kind);
    zcl_codec_write_u16le(w, flags);
    zcl_codec_write_u16le(w, body_bytes);
    zcl_codec_write_u16le(w, 0u);
    zcl_codec_write_u32le(w, header->world_epoch);
    zcl_codec_write_u64le(w, header->session_id);
    zcl_codec_write_u64le(w, header->seq);
}

static bool read_header(struct zcl_codec_reader *r, struct zmw1_header *header,
                        uint16_t *out_flags)
{
    uint8_t magic[sizeof(wire_magic)] = {0};
    uint8_t version = 0u, kind = 0u;
    uint16_t flags = 0u, body_bytes = 0u, reserved = 0u;
    zcl_codec_read_bytes(r, magic, sizeof(magic));
    zcl_codec_read_u8(r, &version);
    zcl_codec_read_u8(r, &kind);
    zcl_codec_read_u16le(r, &flags);
    zcl_codec_read_u16le(r, &body_bytes);
    zcl_codec_read_u16le(r, &reserved);
    zcl_codec_read_u32le(r, &header->world_epoch);
    zcl_codec_read_u64le(r, &header->session_id);
    zcl_codec_read_u64le(r, &header->seq);
    header->kind = (enum zmw1_kind)kind;
    *out_flags = flags;
    for (size_t i = 0; i < sizeof(magic); ++i) {
        if (magic[i] != wire_magic[i]) return false;
    }
    bool flags_ok = (header->kind == ZMW1_JOIN_ACK) ? (flags >> 4u == 0u) : (flags == 0u);
    return version == ZMW1_WIRE_VERSION && flags_ok && reserved == 0u &&
           body_bytes == zcl_codec_reader_remaining(r) && header_valid(header);
}

static void write_hello(struct zcl_codec_writer *w, const struct zmw1_hello *body)
{
    zcl_codec_write_u32le(w, body->sim_revision);
    zcl_codec_write_u32le(w, body->map_id);
    zcl_codec_write_u64le(w, body->client_nonce);
    zcl_codec_write_bytes(w, body->cookie, sizeof(body->cookie));
}

static void read_hello(struct zcl_codec_reader *r, struct zmw1_hello *body)
{
    zcl_codec_read_u32le(r, &body->sim_revision);
    zcl_codec_read_u32le(r, &body->map_id);
    zcl_codec_read_u64le(r, &body->client_nonce);
    zcl_codec_read_bytes(r, body->cookie, sizeof(body->cookie));
}

static void write_join_ack(struct zcl_codec_writer *w, const struct zmw1_join_ack *body)
{
    zcl_codec_write_u64le(w, body->client_nonce);
    zcl_codec_write_u32le(w, body->entity_id);
    zcl_codec_write_u32le(w, body->server_tick);
    zcl_codec_write_u32le(w, body->seed);
    zcl_codec_write_u32le(w, body->map_id);
    zcl_codec_write_u32le(w, body->sim_revision);
    zcl_codec_write_u16le(w, body->sim_hz);
    zcl_codec_write_u8(w, body->snapshot_hz);
    zcl_codec_write_u8(w, body->status);
}

static bool read_join_ack(struct zcl_codec_reader *r, uint16_t flags,
                          struct zmw1_join_ack *body)
{
    zcl_codec_read_u64le(r, &body->client_nonce);
    zcl_codec_read_u32le(r, &body->entity_id);
    zcl_codec_read_u32le(r, &body->server_tick);
    zcl_codec_read_u32le(r, &body->seed);
    zcl_codec_read_u32le(r, &body->map_id);
    zcl_codec_read_u32le(r, &body->sim_revision);
    zcl_codec_read_u16le(r, &body->sim_hz);
    zcl_codec_read_u8(r, &body->snapshot_hz);
    zcl_codec_read_u8(r, &body->status);
    body->assigned_team = 0u;
    body->aircraft_kind = 0u;
    return body->status <= ZMW1_JOIN_BAD_MAP && decode_join_ack_flags(flags, body);
}

static bool bundle_valid(const struct znetplay_input_bundle *bundle)
{
    if (bundle->confirmed_tick || bundle->has_state_hash ||
        bundle->count == 0u || bundle->count > ZNETPLAY_INPUT_BUNDLE_MAX)
        return false;
    for (size_t i = 0; i < bundle->count; ++i) {
        struct zmw1_input input;
        if (!zmw1_unpack_input(bundle->inputs[i].input, &input)) return false;
    }
    return true;
}

static enum znetplay_status write_input(struct zcl_codec_writer *w,
                                       const struct zmw1_input_body *body)
{
    uint8_t bytes[ZNETPLAY_INPUT_BUNDLE_MAX_BYTES];
    size_t len = 0u;
    if (!bundle_valid(&body->bundle)) return ZNETPLAY_ERR_ARG;
    enum znetplay_status rc =
        znetplay_input_bundle_encode(&body->bundle, bytes, sizeof(bytes), &len);
    if (rc != ZNETPLAY_OK) return rc;
    zcl_codec_write_u32le(w, body->ack_snapshot);
    zcl_codec_write_bytes(w, bytes, len);
    return ZNETPLAY_OK;
}

static bool read_input(struct zcl_codec_reader *r, struct zmw1_input_body *body)
{
    if (!zcl_codec_read_u32le(r, &body->ack_snapshot)) return false;
    size_t len = zcl_codec_reader_remaining(r);
    const uint8_t *bytes = zcl_codec_take(r, len);
    return znetplay_input_bundle_decode(bytes, len, &body->bundle) == ZNETPLAY_OK &&
           bundle_valid(&body->bundle);
}

static void write_report(struct zcl_codec_writer *w, const struct zmw1_state_report *body)
{
    zcl_codec_write_u32le(w, body->ack_snapshot);
    zcl_codec_write_u32le(w, body->compared_tick);
    zcl_codec_write_u32le(w, body->position_error_mm);
}

static void read_report(struct zcl_codec_reader *r, struct zmw1_state_report *body)
{
    zcl_codec_read_u32le(r, &body->ack_snapshot);
    zcl_codec_read_u32le(r, &body->compared_tick);
    zcl_codec_read_u32le(r, &body->position_error_mm);
}

static bool event_code_valid(uint8_t code)
{
    return code >= ZMW1_EVENT_HIT && code <= ZMW1_EVENT_TEAM_SCORE;
}

static void write_event(struct zcl_codec_writer *w, const struct zmw1_event *body)
{
    zcl_codec_write_u32le(w, body->event_id);
    zcl_codec_write_u32le(w, body->tick);
    zcl_codec_write_u32le(w, body->actor);
    zcl_codec_write_u32le(w, body->target);
    zcl_codec_write_u32le(w, body->object);
    zcl_codec_write_u32le(w, body->value);
    zcl_codec_write_u8(w, body->code);
    zcl_codec_write_u8(w, 0u);
    zcl_codec_write_u16le(w, 0u);
}

static bool read_event(struct zcl_codec_reader *r, struct zmw1_event *body)
{
    uint8_t reserved_first = 0u;
    uint16_t reserved_tail = 0u;
    zcl_codec_read_u32le(r, &body->event_id);
    zcl_codec_read_u32le(r, &body->tick);
    zcl_codec_read_u32le(r, &body->actor);
    zcl_codec_read_u32le(r, &body->target);
    zcl_codec_read_u32le(r, &body->object);
    zcl_codec_read_u32le(r, &body->value);
    zcl_codec_read_u8(r, &body->code);
    zcl_codec_read_u8(r, &reserved_first);
    zcl_codec_read_u16le(r, &reserved_tail);
    return event_code_valid(body->code) && reserved_first == 0u && reserved_tail == 0u;
}

static bool read_leave(struct zcl_codec_reader *r, uint16_t *reason)
{
    uint16_t reserved = 0u;
    zcl_codec_read_u16le(r, reason);
    zcl_codec_read_u16le(r, &reserved);
    return *reason <= ZMW1_LEAVE_TIMEOUT && reserved == 0u;
}

static void write_snapshot(struct zcl_codec_writer *w, const struct zmw1_snapshot *body)
{
    const struct zmw1_snapshot_prefix *p = &body->prefix;
    zcl_codec_write_u32le(w, p->snapshot_id);
    zcl_codec_write_u32le(w, p->baseline_id);
    zcl_codec_write_u32le(w, p->input_through_tick);
    zcl_codec_write_u32le(w, p->self_speed_mms);
    zcl_codec_write_i32le(w, p->self_roll_rate_urads);
    zcl_codec_write_i32le(w, p->self_load_ppm);
    zcl_codec_write_bytes(w, body->delta, body->delta_len);
}

static void read_snapshot(struct zcl_codec_reader *r, struct zmw1_snapshot *body)
{
    struct zmw1_snapshot_prefix *p = &body->prefix;
    zcl_codec_read_u32le(r, &p->snapshot_id);
    zcl_codec_read_u32le(r, &p->baseline_id);
    zcl_codec_read_u32le(r, &p->input_through_tick);
    zcl_codec_read_u32le(r, &p->self_speed_mms);
    zcl_codec_read_i32le(r, &p->self_roll_rate_urads);
    zcl_codec_read_i32le(r, &p->self_load_ppm);
    body->delta_len = zcl_codec_reader_remaining(r);
    body->delta = zcl_codec_take(r, body->delta_len);
}

static bool rows_valid(struct zmw1_rows rows)
{
    if (rows.count > ZMW1_MAX_SNAPSHOT_ROWS || (rows.count && !rows.entities))
        return false;
    for (size_t i = 0; i < rows.count; ++i) {
        const struct znetplay_entity_state *entity = &rows.entities[i];
        if (entity->team > ZMW1_TEAM_BLUE ||
            (entity->flags & ~(ZMW1_SPAWN_GENERATION_MASK | ZMW1_FLAG_ALIVE)))
            return false;
    }
    return true;
}

static bool baseline_valid(const struct zmw1_snapshot_prefix *prefix,
                           struct zmw1_rows baseline)
{
    return (prefix->baseline_id != 0u || baseline.count == 0u) &&
           rows_valid(baseline);
}

static enum znetplay_status apply_snapshot(const struct zmw1_snapshot *snapshot,
    struct zmw1_rows baseline, struct znetplay_entity_state *scratch, size_t *count)
{
    if (!baseline_valid(&snapshot->prefix, baseline)) return ZNETPLAY_ERR_ARG;
    if (!snapshot->delta || snapshot->delta_len < ZNETPLAY_HEADER_BYTES ||
        snapshot->delta_len > SNAPSHOT_DELTA_CAP)
        return ZNETPLAY_ERR_WIRE;

    uint8_t flags = snapshot->prefix.baseline_id == 0u ? ZNETPLAY_PKT_FULL : 0u;
    if (snapshot->delta[DELTA_FLAGS_OFFSET] != flags) return ZNETPLAY_ERR_WIRE;

    /* ZNP emits the merged rows before applying despawns. */
    if (znetplay_delta_decode(baseline.entities, baseline.count, snapshot->delta,
                              snapshot->delta_len, scratch, ZMW1_SNAPSHOT_SCRATCH_ROWS,
                              count, NULL) != ZNETPLAY_OK)
        return ZNETPLAY_ERR_WIRE;
    struct zmw1_rows result = {scratch, *count};
    return rows_valid(result) ? ZNETPLAY_OK : ZNETPLAY_ERR_WIRE;
}

static bool fixed_values_valid(const struct zmw1_packet *packet)
{
    switch (packet->header.kind) {
    case ZMW1_JOIN_ACK: return join_ack_valid(&packet->body.join_ack);
    case ZMW1_EVENT: return event_code_valid(packet->body.event.code);
    case ZMW1_LEAVE: return packet->body.leave_reason <= ZMW1_LEAVE_TIMEOUT;
    default: return true;
    }
}

static enum znetplay_status write_body(struct zcl_codec_writer *w,
                                      const struct zmw1_packet *packet)
{
    switch (packet->header.kind) {
    case ZMW1_HELLO:
    case ZMW1_JOIN: write_hello(w, &packet->body.hello); break;
    case ZMW1_JOIN_ACK: write_join_ack(w, &packet->body.join_ack); break;
    case ZMW1_INPUT: return write_input(w, &packet->body.input);
    case ZMW1_STATE_REPORT: write_report(w, &packet->body.state_report); break;
    case ZMW1_WORLD_SNAPSHOT: write_snapshot(w, &packet->body.snapshot); break;
    case ZMW1_EVENT: write_event(w, &packet->body.event); break;
    case ZMW1_HEARTBEAT: zcl_codec_write_u32le(w, packet->body.ack_snapshot); break;
    case ZMW1_PING:
    case ZMW1_PONG:
        zcl_codec_write_u64le(w, packet->body.ping.token);
        zcl_codec_write_u64le(w, packet->body.ping.sent_monotonic_us);
        break;
    case ZMW1_LEAVE:
        zcl_codec_write_u16le(w, packet->body.leave_reason);
        zcl_codec_write_u16le(w, 0u);
        break;
    }
    return ZNETPLAY_OK;
}

static bool read_body(struct zcl_codec_reader *r, uint16_t flags,
                      struct zmw1_packet *packet)
{
    switch (packet->header.kind) {
    case ZMW1_HELLO:
    case ZMW1_JOIN: read_hello(r, &packet->body.hello); break;
    case ZMW1_JOIN_ACK: return read_join_ack(r, flags, &packet->body.join_ack);
    case ZMW1_INPUT: return read_input(r, &packet->body.input);
    case ZMW1_STATE_REPORT: read_report(r, &packet->body.state_report); break;
    case ZMW1_WORLD_SNAPSHOT: read_snapshot(r, &packet->body.snapshot); break;
    case ZMW1_EVENT: return read_event(r, &packet->body.event);
    case ZMW1_HEARTBEAT: zcl_codec_read_u32le(r, &packet->body.ack_snapshot); break;
    case ZMW1_PING:
    case ZMW1_PONG:
        zcl_codec_read_u64le(r, &packet->body.ping.token);
        zcl_codec_read_u64le(r, &packet->body.ping.sent_monotonic_us);
        break;
    case ZMW1_LEAVE: return read_leave(r, &packet->body.leave_reason);
    }
    return true;
}

static enum znetplay_status write_packet(const struct zmw1_packet *packet,
                                        uint8_t *out, size_t cap, size_t *out_len)
{
    if (!out || !out_len || !header_valid(&packet->header) || !fixed_values_valid(packet))
        return ZNETPLAY_ERR_ARG;
    if (cap < ZMW1_HEADER_BYTES) return ZNETPLAY_ERR_MTU;
    if (cap > ZMW1_MAX_APP_BYTES) cap = ZMW1_MAX_APP_BYTES;

    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, out + ZMW1_HEADER_BYTES, cap - ZMW1_HEADER_BYTES);
    enum znetplay_status rc = write_body(&w, packet);
    if (rc != ZNETPLAY_OK) return rc;
    size_t body_len = 0u;
    if (!zcl_codec_writer_finish(&w, &body_len)) return ZNETPLAY_ERR_MTU;

    zcl_codec_writer_init(&w, out, ZMW1_HEADER_BYTES);
    write_header(&w, &packet->header, packet_header_flags(packet), (uint16_t)body_len);
    size_t header_len = 0u;
    if (!zcl_codec_writer_finish(&w, &header_len)) return ZNETPLAY_ERR_MTU;
    *out_len = header_len + body_len;
    return ZNETPLAY_OK;
}

static enum znetplay_status read_packet(const uint8_t *datagram, size_t len,
                                       struct zmw1_packet *packet)
{
    if (!datagram) return ZNETPLAY_ERR_ARG;
    if (len < ZMW1_HEADER_BYTES || len > ZMW1_MAX_APP_BYTES) return ZNETPLAY_ERR_WIRE;
    struct zcl_codec_reader r;
    uint16_t flags = 0u;
    zcl_codec_reader_init(&r, datagram, len);
    if (!read_header(&r, &packet->header, &flags) || !read_body(&r, flags, packet) ||
        !zcl_codec_reader_finish(&r))
        return ZNETPLAY_ERR_WIRE;
    return ZNETPLAY_OK;
}

static enum znetplay_status validate_snapshot(const struct zmw1_snapshot *snapshot,
                                              struct zmw1_rows baseline)
{
    struct znetplay_entity_state scratch[ZMW1_SNAPSHOT_SCRATCH_ROWS];
    size_t count = 0u;
    return apply_snapshot(snapshot, baseline, scratch, &count);
}

enum znetplay_status zmw1_encode(const struct zmw1_packet *packet,
    struct zmw1_rows baseline, uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!packet) return ZNETPLAY_ERR_ARG;
    if (packet->header.kind == ZMW1_WORLD_SNAPSHOT) {
        enum znetplay_status rc = validate_snapshot(&packet->body.snapshot, baseline);
        if (rc != ZNETPLAY_OK) return rc;
    }
    return write_packet(packet, out, out_cap, out_len);
}

enum znetplay_status zmw1_decode(const uint8_t *datagram, size_t len,
    struct zmw1_rows baseline, struct zmw1_packet *out)
{
    if (!out) return ZNETPLAY_ERR_ARG;
    struct zmw1_packet packet = {0};
    enum znetplay_status rc = read_packet(datagram, len, &packet);
    if (rc != ZNETPLAY_OK) return rc;
    if (packet.header.kind == ZMW1_WORLD_SNAPSHOT) {
        rc = validate_snapshot(&packet.body.snapshot, baseline);
        if (rc != ZNETPLAY_OK) return rc;
    }
    *out = packet;
    return ZNETPLAY_OK;
}

enum znetplay_status zmw1_encode_snapshot(const struct zmw1_packet *packet,
    struct zmw1_rows baseline, struct zmw1_rows target,
    uint32_t baseline_tick, uint32_t target_tick,
    uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!packet || packet->header.kind != ZMW1_WORLD_SNAPSHOT) return ZNETPLAY_ERR_ARG;
    const struct zmw1_snapshot_prefix *prefix = &packet->body.snapshot.prefix;
    if (!baseline_valid(prefix, baseline) || !rows_valid(target)) return ZNETPLAY_ERR_ARG;

    uint8_t delta[SNAPSHOT_DELTA_CAP];
    struct znetplay_delta_encode_result result;
    enum znetplay_status rc = znetplay_delta_encode(baseline.entities, baseline.count,
        target.entities, target.count, baseline_tick, target_tick, 0u,
        delta, sizeof(delta), &result);
    if (rc != ZNETPLAY_OK) return rc;
    if (result.more || result.next_index != 0u) return ZNETPLAY_ERR_MTU;

    /* ZNP's encoder infers FULL from row count. ZMW1 uses baseline identity. */
    if (prefix->baseline_id != 0u) delta[DELTA_FLAGS_OFFSET] = 0u;
    struct zmw1_packet encoded = {
        .header = packet->header,
        .body.snapshot = {*prefix, delta, result.bytes_written},
    };
    return write_packet(&encoded, out, out_cap, out_len);
}

enum znetplay_status zmw1_decode_snapshot(const uint8_t *datagram, size_t len,
    struct zmw1_rows baseline, struct zmw1_packet *out,
    struct znetplay_entity_state *out_entities, size_t out_cap, size_t *out_count)
{
    if (!out || !out_count || (!out_entities && out_cap)) return ZNETPLAY_ERR_ARG;
    struct zmw1_packet packet = {0};
    enum znetplay_status rc = read_packet(datagram, len, &packet);
    if (rc != ZNETPLAY_OK) return rc;
    if (packet.header.kind != ZMW1_WORLD_SNAPSHOT) return ZNETPLAY_ERR_WIRE;

    struct znetplay_entity_state scratch[ZMW1_SNAPSHOT_SCRATCH_ROWS];
    size_t count = 0u;
    rc = apply_snapshot(&packet.body.snapshot, baseline, scratch, &count);
    if (rc != ZNETPLAY_OK) return rc;
    if (count > out_cap) return ZNETPLAY_ERR_CAPACITY;
    for (size_t i = 0; i < count; ++i) out_entities[i] = scratch[i];
    *out_count = count;
    *out = packet;
    return ZNETPLAY_OK;
}
