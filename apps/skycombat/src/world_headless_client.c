/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
/* Purpose: Drive and qualify the Sky Combat world protocol with UDP pilots. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET world_socket;
#define WORLD_BAD_SOCKET INVALID_SOCKET
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int world_socket;
#define WORLD_BAD_SOCKET (-1)
#endif

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "codec/cursor.h"
#include "sky_combat/world_aoi.h"
#include "sky_combat/world_flight.h"
#include "sky_combat/world_metrics.h"
#include "sky_combat/world_roster.h"
#include "sky_combat/world_server.h"
#include "znetplay/z23_world_wire_v1.h"

enum {
    DEFAULT_MAP = 1,
    USEC_PER_SECOND = 1000000,
    HANDSHAKE_RETRY_US = 250000,
    HANDSHAKE_TIMEOUT_US = 5000000,
    REORDER_DELAY_US = 24000,
    DATAGRAM_QUEUE_CAP = 64,
    RECEIVE_BUDGET = 64,
    INPUT_TICKS = 4,
    MIN_INPUT_LEAD = 3,
    PENDING_PINGS = 4,
    TURN_TEST_ROLL_U16 = 1800, /* Approximately ten degrees of bank. */
    TURN_TEST_YAW_U16 = 300,  /* Approximately 1.6 degrees of heading change. */
    MAX_RUN_SECONDS = 3600
};

struct options {
    const char *host, *status_path, *report_path;
    unsigned port, clients, seconds, loss_pct, reorder_pct, rtt_ms, turn_test, map_id;
    unsigned json;
};

struct queued_datagram {
    uint64_t due_us, arrived_us;
    size_t len;
    uint8_t bytes[ZMW1_MAX_APP_BYTES];
};

struct datagram_queue {
    size_t count;
    struct queued_datagram packets[DATAGRAM_QUEUE_CAP];
};

enum pilot_state { SEND_HELLO, SEND_JOIN, JOINED, REJECTED };

struct pilot {
    world_socket socket;
    enum pilot_state state;
    struct zmw1_hello hello;
    uint32_t rng, entity, epoch, next_tick, snapshot_id;
    uint8_t team;
    unsigned index, remote_seen;
    uint16_t first_yaw;
    bool need_full, saw_self, saw_turn, sent_input, measured_rtt;
    uint64_t session, seq, tick_us, retry_us, ping_us, ping_token;
    uint64_t smoothed_rtt_us;
    struct zmw1_ping pending[PENDING_PINGS];
    struct zmw1_replay_window received;
    struct world_view_snapshot views[WORLD_AOI_HISTORY_SIZE];
    struct datagram_queue inbound, outbound;
};

struct qualification {
    unsigned joined, peak_lead;
    uint64_t snapshots, decode_errors, baseline_recoveries, queue_drops;
    uint64_t tx_bytes, rx_bytes, elapsed_us;
    uint64_t *rtts;
    size_t rtt_count, rtt_cap;
};

static struct pilot pilots[WORLD_AOI_MAX_PLAYERS];

static uint64_t monotonic_us(void)
{
#ifdef _WIN32
    LARGE_INTEGER frequency, count;
    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&count);
    uint64_t ticks = (uint64_t)count.QuadPart, hz = (uint64_t)frequency.QuadPart;
    return ticks / hz * USEC_PER_SECOND + ticks % hz * USEC_PER_SECOND / hz;
#else
    struct timespec ts = {0};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * USEC_PER_SECOND + (uint64_t)ts.tv_nsec / 1000u;
#endif
}

static void pause_loop(void)
{
#ifdef _WIN32
    Sleep(1);
#else
    nanosleep(&(struct timespec){.tv_nsec = 1000000L}, NULL);
#endif
}

static bool socket_init(void)
{
#ifdef _WIN32
    WSADATA info;
    return WSAStartup(MAKEWORD(2, 2), &info) == 0;
#else
    return true;
#endif
}

static void socket_cleanup(void)
{
#ifdef _WIN32
    WSACleanup();
#endif
}

static void socket_close(world_socket fd)
{
#ifdef _WIN32
    closesocket(fd);
#else
    close(fd);
#endif
}

static bool socket_nonblocking(world_socket fd)
{
#ifdef _WIN32
    u_long value = 1;
    return ioctlsocket(fd, FIONBIO, &value) == 0;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

static world_socket connect_pilot(const struct sockaddr_in *server)
{
    world_socket fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd == WORLD_BAD_SOCKET) return fd;
    if (connect(fd, (const struct sockaddr *)server, sizeof(*server)) == 0 &&
        socket_nonblocking(fd)) return fd;
    socket_close(fd);
    return WORLD_BAD_SOCKET;
}

static bool option_uint(const char *value, unsigned min, unsigned max, unsigned *out)
{
    if (value[0] < '0' || value[0] > '9') return false;
    char *end = NULL;
    errno = 0;
    unsigned long n = strtoul(value, &end, 10);
    if (errno != 0 || *end || n < min || n > max) return false;
    *out = (unsigned)n;
    return true;
}

static bool parse_option(struct options *options, const char *arg)
{
    const struct {
        const char *prefix, **out;
    } strings[] = {
        {"--host=", &options->host},
        {"--status-json=", &options->status_path},
        {"--json-report=", &options->report_path}
    };
    for (size_t i = 0; i < sizeof(strings) / sizeof(strings[0]); ++i) {
        size_t len = strlen(strings[i].prefix);
        if (strncmp(arg, strings[i].prefix, len) == 0 && arg[len]) {
            *strings[i].out = arg + len;
            return true;
        }
    }
    if (strcmp(arg, "--turn-test") == 0) {
        options->turn_test = 1;
        return true;
    }
    struct {
        const char *prefix;
        unsigned min, max, *out;
    } numbers[] = {
        {"--port=", 1, 65535, &options->port},
        {"--clients=", 1, WORLD_AOI_MAX_PLAYERS, &options->clients},
        {"--seconds=", 1, MAX_RUN_SECONDS, &options->seconds},
        {"--loss-pct=", 0, 100, &options->loss_pct},
        {"--reorder-pct=", 0, 100, &options->reorder_pct},
        {"--rtt-ms=", 0, 1000, &options->rtt_ms},
        {"--turn-test=", 0, 1, &options->turn_test},
        {"--json=", 0, 1, &options->json},
        {"--map-id=", 1, UINT32_MAX, &options->map_id}
    };
    for (size_t i = 0; i < sizeof(numbers) / sizeof(numbers[0]); ++i) {
        size_t len = strlen(numbers[i].prefix);
        if (strncmp(arg, numbers[i].prefix, len) == 0)
            return option_uint(arg + len, numbers[i].min, numbers[i].max, numbers[i].out);
    }
    return false;
}

static void usage(FILE *out)
{
    fputs("Usage: z23-world-headless [--host=127.0.0.1] [--port=23256]\n"
          "  [--clients=2] [--seconds=10] [--loss-pct=0] [--reorder-pct=0]\n"
          "  [--rtt-ms=0] [--turn-test=0] [--map-id=1] [--status-json=PATH]\n"
          "  [--json=0] [--json-report=PATH]\n", out);
}

static uint32_t random_next(struct pilot *p)
{
    p->rng ^= p->rng << 13u;
    p->rng ^= p->rng >> 17u;
    p->rng ^= p->rng << 5u;
    return p->rng;
}

static bool packet_lost(struct pilot *p, const struct options *options)
{
    return options->loss_pct != 0 && random_next(p) % 100u < options->loss_pct;
}

static uint64_t packet_delay(struct pilot *p, const struct options *options)
{
    uint64_t delay = options->rtt_ms * 500u;
    if (options->reorder_pct != 0 && random_next(p) % 100u < options->reorder_pct)
        delay += REORDER_DELAY_US;
    return delay;
}

static void enqueue(struct datagram_queue *queue, const uint8_t *data, size_t len,
                    uint64_t now, uint64_t delay, struct qualification *q)
{
    if (queue->count == DATAGRAM_QUEUE_CAP) {
        ++q->queue_drops;
        return;
    }
    struct queued_datagram *packet = &queue->packets[queue->count++];
    packet->due_us = now + delay;
    packet->arrived_us = now;
    packet->len = len;
    memcpy(packet->bytes, data, len);
}

static bool is_newer(uint32_t candidate, uint32_t reference)
{
    uint32_t difference = candidate - reference;
    return difference != 0u && difference < UINT32_C(0x80000000);
}

static struct zmw1_packet session_packet(struct pilot *p, enum zmw1_kind kind)
{
    return (struct zmw1_packet){.header = {kind, p->epoch, p->session, ++p->seq}};
}

static void send_encoded(struct pilot *p, const uint8_t *data, size_t len,
                         struct qualification *q)
{
    if (send(p->socket, (const char *)data, (int)len, 0) == (int)len)
        q->tx_bytes += len;
}

static void transmit(struct pilot *p, const struct zmw1_packet *packet, uint64_t now,
                     const struct options *options, struct qualification *q)
{
    uint8_t bytes[ZMW1_MAX_APP_BYTES];
    size_t len;
    if (zmw1_encode(packet, (struct zmw1_rows){0}, bytes, sizeof(bytes), &len) != ZNETPLAY_OK) {
        ++q->decode_errors;
        return;
    }
    if (packet_lost(p, options)) return;
    uint64_t delay = packet_delay(p, options);
    if (delay != 0u) enqueue(&p->outbound, bytes, len, now, delay, q);
    else send_encoded(p, bytes, len, q);
}

static bool valid_aircraft(const struct znetplay_entity_state *row)
{
    bool alive = (row->flags & ZMW1_FLAG_ALIVE) != 0;
    return row->entity_id != 0 && row->hp <= WORLD_ROSTER_MAX_HP &&
           alive == (row->hp > 0) && (row->flags & ZMW1_SPAWN_GENERATION_MASK) != 0 &&
           (row->team == ZMW1_TEAM_RED || row->team == ZMW1_TEAM_BLUE);
}

static unsigned angle_magnitude(uint16_t angle)
{
    return angle <= UINT16_MAX / 2u ? angle : UINT16_MAX + 1u - angle;
}

static bool validate_view(struct pilot *p, const struct world_view_snapshot *view)
{
    const struct znetplay_entity_state *self = NULL;
    unsigned remotes = 0;
    for (size_t i = 0; i < view->count; ++i) {
        const struct znetplay_entity_state *row = &view->entities[i];
        if (!valid_aircraft(row)) return false;
        if (row->entity_id == p->entity) self = row;
        else ++remotes;
    }
    if (!self || self->team != p->team) return false;
    if (remotes > p->remote_seen) p->remote_seen = remotes;
    if (!p->saw_self) {
        p->first_yaw = self->yaw_u16;
        p->saw_self = true;
    }
    if (p->sent_input && angle_magnitude(self->roll_u16) >= TURN_TEST_ROLL_U16 &&
        angle_magnitude((uint16_t)(self->yaw_u16 - p->first_yaw)) >= TURN_TEST_YAW_U16)
        p->saw_turn = true;
    return true;
}

struct snapshot_envelope {
    uint32_t epoch, id, baseline, baseline_tick, target_tick;
    uint64_t session, sequence;
};

/* Select the required view before calling the decoder. Validate the fixed
 * envelope here as well, so a malformed datagram is not a baseline miss. */
static bool read_snapshot_envelope(const uint8_t *data, size_t len,
                                   struct snapshot_envelope *out)
{
    struct zcl_codec_reader r;
    zcl_codec_reader_init(&r, data, len);
    const uint8_t *magic = zcl_codec_take(&r, 6);
    static const uint8_t snapshot_magic[] = {'Z', 'M', 'W', '1',
                                              ZMW1_WIRE_VERSION, ZMW1_WORLD_SNAPSHOT};
    if (!magic || memcmp(magic, snapshot_magic, sizeof(snapshot_magic)) != 0) return false;
    uint16_t flags, bytes, reserved;
    zcl_codec_read_u16le(&r, &flags);
    zcl_codec_read_u16le(&r, &bytes);
    zcl_codec_read_u16le(&r, &reserved);
    zcl_codec_read_u32le(&r, &out->epoch);
    zcl_codec_read_u64le(&r, &out->session);
    zcl_codec_read_u64le(&r, &out->sequence);
    if (r.error != ZCL_CODEC_OK || flags || reserved || bytes != zcl_codec_reader_remaining(&r))
        return false;
    zcl_codec_read_u32le(&r, &out->id);
    zcl_codec_read_u32le(&r, &out->baseline);
    zcl_codec_take(&r, 16u); /* Remaining snapshot prefix. */
    const uint8_t *delta = zcl_codec_take(&r, 6u);
    if (!delta || memcmp(delta, "ZNP", 3u) != 0 || delta[3] != ZNETPLAY_WIRE_VERSION ||
        delta[4] != (out->baseline == 0u ? ZNETPLAY_PKT_FULL : 0u) || delta[5] != 0u)
        return false;
    zcl_codec_read_u32le(&r, &out->baseline_tick);
    zcl_codec_read_u32le(&r, &out->target_tick);
    return r.error == ZCL_CODEC_OK && out->id != 0u;
}

static void apply_view(struct pilot *p, const struct world_view_snapshot *view,
                       const struct snapshot_envelope *wire, uint64_t arrived)
{
    struct world_view_snapshot *slot = &p->views[view->snapshot_id % WORLD_AOI_HISTORY_SIZE];
    if (slot->snapshot_id == 0u || is_newer(view->snapshot_id, slot->snapshot_id)) *slot = *view;
    if (p->snapshot_id && !is_newer(view->snapshot_id, p->snapshot_id)) return;
    p->snapshot_id = view->snapshot_id;
    p->next_tick = view->tick + 1u;
    p->tick_us = arrived;
    if (wire->baseline == 0u) p->need_full = false;
}

static bool decode_view(struct pilot *p, const uint8_t *data, size_t len, uint64_t arrived,
                        struct qualification *q)
{
    struct snapshot_envelope wire;
    if (!read_snapshot_envelope(data, len, &wire)) return false;
    if (p->state != JOINED || wire.session != p->session || wire.epoch != p->epoch) return true;
    if (!zmw1_replay_accept(&p->received, wire.sequence)) return true;

    struct zmw1_rows rows = {0};
    if (wire.baseline) {
        const struct world_view_snapshot *b = &p->views[wire.baseline % WORLD_AOI_HISTORY_SIZE];
        if (b->snapshot_id != wire.baseline) {
            if ((!p->snapshot_id || is_newer(wire.id, p->snapshot_id)) && !p->need_full) {
                p->need_full = true;
                ++q->baseline_recoveries;
            }
            return true;
        }
        if (wire.baseline_tick != b->tick) return false;
        rows = (struct zmw1_rows){b->entities, b->count};
    }

    struct zmw1_packet packet;
    struct world_view_snapshot view = {.snapshot_id = wire.id, .tick = wire.target_tick};
    if (zmw1_decode_snapshot(data, len, rows, &packet, view.entities, ZMW1_MAX_SNAPSHOT_ROWS,
                             &view.count) != ZNETPLAY_OK || !validate_view(p, &view))
        return false;
    apply_view(p, &view, &wire, arrived);
    ++q->snapshots;
    return true;
}

static void handle_hello(struct pilot *p, const struct zmw1_hello *hello, uint64_t now)
{
    static const uint8_t zero_cookie[ZMW1_COOKIE_BYTES] = {0};
    if (p->state > SEND_JOIN || hello->client_nonce != p->hello.client_nonce ||
        hello->sim_revision != p->hello.sim_revision || hello->map_id != p->hello.map_id ||
        memcmp(hello->cookie, zero_cookie, sizeof(zero_cookie)) == 0) return;
    if (p->state == SEND_HELLO) p->retry_us = now;
    memcpy(p->hello.cookie, hello->cookie, sizeof(p->hello.cookie));
    p->state = SEND_JOIN;
}

static bool handle_join_ack(struct pilot *p, const struct zmw1_packet *packet, uint64_t arrived,
                            struct qualification *q)
{
    const struct zmw1_join_ack *ack = &packet->body.join_ack;
    if (p->state != SEND_JOIN || ack->client_nonce != p->hello.client_nonce) return true;
    if (ack->status != ZMW1_JOIN_OK) {
        fprintf(stderr, "World join rejected for pilot %u (status %u)\n", p->index + 1, ack->status);
        p->state = REJECTED;
        return true;
    }
    if (!packet->header.session_id || !packet->header.world_epoch || !ack->entity_id ||
        ack->sim_revision != p->hello.sim_revision || ack->map_id != p->hello.map_id ||
        ack->sim_hz != WORLD_FLIGHT_HZ || ack->snapshot_hz == 0 ||
        ack->assigned_team == ZMW1_TEAM_UNASSIGNED)
        return false;

    p->epoch = packet->header.world_epoch;
    p->session = packet->header.session_id;
    p->entity = ack->entity_id;
    p->team = ack->assigned_team;
    p->next_tick = ack->server_tick;
    p->tick_us = arrived;
    p->state = JOINED;
    ++q->joined;
    return true;
}

static void record_pong(struct pilot *p, const struct zmw1_ping *pong, struct qualification *q)
{
    uint64_t now = monotonic_us();
    struct zmw1_ping *sent = &p->pending[pong->token % PENDING_PINGS];
    if (!sent->token || sent->token != pong->token ||
        sent->sent_monotonic_us != pong->sent_monotonic_us || now < sent->sent_monotonic_us)
        return;
    uint64_t sample = now - sent->sent_monotonic_us;
    p->smoothed_rtt_us = p->measured_rtt ? (7u * p->smoothed_rtt_us + sample + 4u) / 8u : sample;
    p->measured_rtt = true;
    if (q->rtt_count < q->rtt_cap) q->rtts[q->rtt_count++] = sample;
    sent->token = 0;
}

static void receive_packet(struct pilot *p, const uint8_t *data, size_t len,
                           uint64_t arrived, uint64_t now, struct qualification *q)
{
    if (len >= 6u && data[5] == ZMW1_WORLD_SNAPSHOT) {
        if (!decode_view(p, data, len, arrived, q)) ++q->decode_errors;
        return;
    }
    struct zmw1_packet packet;
    if (zmw1_decode(data, len, (struct zmw1_rows){0}, &packet) != ZNETPLAY_OK) {
        ++q->decode_errors;
        return;
    }
    switch (packet.header.kind) {
    case ZMW1_HELLO:
        handle_hello(p, &packet.body.hello, now);
        break;
    case ZMW1_JOIN_ACK:
        if (!handle_join_ack(p, &packet, arrived, q)) ++q->decode_errors;
        break;
    case ZMW1_PONG:
        if (p->state == JOINED && packet.header.world_epoch == p->epoch &&
            packet.header.session_id == p->session)
            record_pong(p, &packet.body.ping, q);
        break;
    default:
        break;
    }
}

static void read_socket(struct pilot *p, uint64_t now, const struct options *options,
                        struct qualification *q)
{
    for (unsigned i = 0; i < RECEIVE_BUDGET; ++i) {
        uint8_t data[UINT16_MAX]; /* Every IPv4 UDP payload fits on both socket APIs. */
        int n = (int)recv(p->socket, (char *)data, (int)sizeof(data), 0);
        if (n < 0) return;
        q->rx_bytes += (unsigned)n;
        if (packet_lost(p, options)) continue;
        if (n > (int)ZMW1_MAX_APP_BYTES) {
            ++q->decode_errors;
            continue;
        }
        uint64_t delay = packet_delay(p, options);
        if (delay) enqueue(&p->inbound, data, (size_t)n, now, delay, q);
        else receive_packet(p, data, (size_t)n, now, now, q);
    }
}

static void release_due(struct pilot *p, struct datagram_queue *queue, uint64_t now,
                        bool ingress, struct qualification *q)
{
    size_t remaining = 0;
    for (size_t i = 0; i < queue->count; ++i) {
        struct queued_datagram *packet = &queue->packets[i];
        if (packet->due_us > now) {
            if (remaining != i) queue->packets[remaining] = *packet;
            ++remaining;
        } else if (ingress) {
            receive_packet(p, packet->bytes, packet->len, packet->arrived_us, now, q);
        } else {
            send_encoded(p, packet->bytes, packet->len, q);
        }
    }
    queue->count = remaining;
}

static znetplay_input_t flight_input(const struct pilot *p, uint32_t tick, bool turn_test)
{
    uint32_t phase = tick + p->index * 23u;
    int turn = (int)(phase % 280u) - 140;
    struct zmw1_input input = {
        .roll_mrad = (int16_t)(turn_test ? 1200 + (int)(p->index % 4u) * 100 : turn * 4),
        .pitch_mrad = (int16_t)((int)(phase % 90u) - 45),
        .throttle_permille = (uint16_t)(560u + p->index % 21u * 13u),
        .boost = phase % 240u < 8u,
        .fire = phase % 19u == 0u,
        .drone_cmd = (uint8_t)((phase / 120u) % (ZMW1_DRONE_RTB + 1u)),
        .autopilot_active = (phase / 60u) % 3u == 0u
    };
    znetplay_input_t packed = 0;
    (void)zmw1_pack_input(&input, &packed);
    return packed;
}

static uint64_t one_way_ticks(uint64_t rtt_us)
{
    const uint64_t round_trip_tick_us = 2u * USEC_PER_SECOND;
    return (rtt_us * WORLD_FLIGHT_HZ + round_trip_tick_us - 1u) / round_trip_tick_us;
}

static uint32_t target_tick(const struct pilot *p, uint64_t now, uint64_t simulated_one_way,
                            uint64_t rtt_us, uint64_t desired_lead, unsigned lead)
{
    /* The tick anchor records socket receipt. Elapsed time already includes
     * inbound impairment after receipt, so only add estimated network transit. */
    uint64_t elapsed = now - p->tick_us;
    if (rtt_us / 2u > simulated_one_way) elapsed += rtt_us / 2u - simulated_one_way;
    uint32_t server_next = p->next_tick + (uint32_t)(elapsed * WORLD_FLIGHT_HZ / USEC_PER_SECOND);
    /* If transit consumes the whole window, project forward before applying
     * the capped lead. The server checks admission when the datagram arrives. */
    if (desired_lead > lead) server_next += (uint32_t)(desired_lead - lead);
    return server_next + lead;
}

static void send_inputs(struct pilot *p, uint64_t now, const struct options *options,
                        struct qualification *q)
{
    const uint32_t ack = p->need_full ? 0u : p->snapshot_id;
    if (options->turn_test && (!p->measured_rtt || !p->saw_self)) {
        struct zmw1_packet heartbeat = session_packet(p, ZMW1_HEARTBEAT);
        heartbeat.body.ack_snapshot = ack;
        transmit(p, &heartbeat, now, options, q);
        return;
    }
    const uint64_t simulated_one_way = options->rtt_ms * 500u;
    const uint64_t rtt_us = p->measured_rtt ? p->smoothed_rtt_us : 2u * simulated_one_way;
    uint64_t desired_lead = one_way_ticks(rtt_us) + 2u;
    if (desired_lead < MIN_INPUT_LEAD) desired_lead = MIN_INPUT_LEAD;
    unsigned lead = desired_lead > WORLD_SERVER_MAX_FUTURE_LEAD
                      ? WORLD_SERVER_MAX_FUTURE_LEAD : (unsigned)desired_lead;
    if (lead > q->peak_lead) q->peak_lead = lead;
    struct zmw1_packet packet = session_packet(p, ZMW1_INPUT);
    struct zmw1_input_body *body = &packet.body.input;
    body->ack_snapshot = ack;
    body->bundle.count = INPUT_TICKS;
    uint32_t first_tick = target_tick(p, now, simulated_one_way, rtt_us, desired_lead, lead);
    /* Keep four overlapping commands at the horizon by including earlier
     * ticks when the tail would exceed the window. */
    unsigned last_lead = lead + INPUT_TICKS - 1u;
    if (last_lead > WORLD_SERVER_MAX_FUTURE_LEAD)
        first_tick -= last_lead - WORLD_SERVER_MAX_FUTURE_LEAD;
    /* The codec requires ordinary unsigned ordering at the server tick wrap. */
    if (first_tick > UINT32_MAX - (INPUT_TICKS - 1u)) first_tick = UINT32_MAX - (INPUT_TICKS - 1u);
    for (unsigned i = 0; i < INPUT_TICKS; ++i) {
        uint32_t tick = first_tick + i;
        body->bundle.inputs[i] = (struct znetplay_tick_input){
            tick, flight_input(p, tick, options->turn_test != 0)
        };
    }
    p->sent_input = true;
    transmit(p, &packet, now, options, q);
}

static void poll_pilot(struct pilot *p, uint64_t now, bool frame, const struct options *options,
                       struct qualification *q)
{
    release_due(p, &p->outbound, now, false, q);
    release_due(p, &p->inbound, now, true, q);
    read_socket(p, now, options, q);
    if (p->state == JOINED) {
        if (frame) send_inputs(p, now, options, q);
        if (now < p->ping_us) return;
        struct zmw1_packet ping = session_packet(p, ZMW1_PING);
        uint64_t sent_us = monotonic_us();
        ping.body.ping = (struct zmw1_ping){++p->ping_token, sent_us};
        p->pending[p->ping_token % PENDING_PINGS] = ping.body.ping;
        p->ping_us = sent_us + USEC_PER_SECOND;
        transmit(p, &ping, sent_us, options, q);
    } else if (p->state != REJECTED && now >= p->retry_us) {
        enum zmw1_kind kind = p->state == SEND_HELLO ? ZMW1_HELLO : ZMW1_JOIN;
        struct zmw1_packet request = {.header.kind = kind, .body.hello = p->hello};
        p->retry_us = now + HANDSHAKE_RETRY_US;
        transmit(p, &request, now, options, q);
    }
}

static bool run_ready(const struct options *options, const struct qualification *q,
                      uint64_t now, uint64_t join_deadline, uint64_t *turn_deadline)
{
    if (q->joined != options->clients) return now >= join_deadline;
    if (!options->turn_test) return true;
    if (*turn_deadline == 0u) *turn_deadline = now + HANDSHAKE_TIMEOUT_US;
    if (now >= *turn_deadline) return true;
    for (unsigned i = 0; i < options->clients; ++i)
        if (!pilots[i].saw_turn) return false;
    return true;
}

static void run_pilots(const struct options *options, struct qualification *q)
{
    uint64_t start = monotonic_us();
    uint64_t join_deadline = start + HANDSHAKE_TIMEOUT_US;
    uint64_t duration = options->seconds * UINT64_C(1000000);
    uint64_t end = 0, next_frame = 0, turn_deadline = 0;
    for (uint64_t now = start; end == 0 || now < end; now = monotonic_us()) {
        if (end == 0 && run_ready(options, q, now, join_deadline, &turn_deadline))
            end = now + duration;
        bool frame = now >= next_frame;
        if (frame) {
            uint64_t frame_index = (now - start) * WORLD_FLIGHT_HZ / USEC_PER_SECOND;
            next_frame = start + ((frame_index + 1u) * USEC_PER_SECOND + WORLD_FLIGHT_HZ - 1u) /
                                 WORLD_FLIGHT_HZ;
        }
        for (unsigned i = 0; i < options->clients; ++i) {
            struct pilot *p = &pilots[i];
            if (now >= join_deadline && p->state < JOINED) p->state = REJECTED;
            poll_pilot(p, now, frame, options, q);
        }
        pause_loop();
    }
}

static int compare_rtt(const void *left, const void *right)
{
    uint64_t a = *(const uint64_t *)left, b = *(const uint64_t *)right;
    return (a > b) - (a < b);
}

static uint64_t percentile(const struct qualification *q, unsigned percent)
{
    if (q->rtt_count == 0) return 0;
    return q->rtts[(q->rtt_count * percent + 99u) / 100u - 1u];
}

static unsigned close_pilots(unsigned count, struct qualification *q)
{
    unsigned remote_min = ZMW1_MAX_SNAPSHOT_ROWS;
    for (unsigned i = 0; i < count; ++i) {
        struct pilot *p = &pilots[i];
        if (p->state == JOINED) {
            struct zmw1_packet leave = session_packet(p, ZMW1_LEAVE);
            uint8_t data[ZMW1_MAX_APP_BYTES];
            size_t len;
            /* Send orderly teardown even when the simulated link drops traffic. */
            if (zmw1_encode(&leave, (struct zmw1_rows){0}, data, sizeof(data), &len) == ZNETPLAY_OK)
                send_encoded(p, data, len, q);
        }
        socket_close(p->socket);
        if (p->remote_seen < remote_min) remote_min = p->remote_seen;
    }
    return count == 0 ? 0 : remote_min;
}

static unsigned open_pilots(const struct options *options, const struct sockaddr_in *server)
{
    uint64_t nonce = monotonic_us();
    unsigned i = 0;
    for (; i < options->clients; ++i) {
        struct pilot *p = &pilots[i];
        p->socket = connect_pilot(server);
        if (p->socket == WORLD_BAD_SOCKET) break;
        p->index = i;
        p->rng = UINT32_C(0x9e3779b9) * (i + 1u);
        p->hello = (struct zmw1_hello){
            .sim_revision = WORLD_SERVER_SIM_REVISION, .map_id = options->map_id,
            .client_nonce = nonce + i + 1u
        };
    }
    return i;
}

struct summary {
    unsigned remote_min, turns;
    uint64_t p50, p95, p99;
};

static bool write_report_file(const char *path, const char *json, int n, size_t capacity)
{
    if (n > 0 && (size_t)n < capacity && world_metrics_write_atomic(path, json, (size_t)n))
        return true;
    fprintf(stderr, "Could not write world headless report to %s\n", path);
    return false;
}

static void report_text(const struct options *options, const struct qualification *q,
                        struct summary s)
{
    printf("MMO_HEADLESS_QUAL clients=%u joined=%u snapshots=%" PRIu64 " remote_seen_min=%u"
           " baseline_recoveries=%" PRIu64 " rtt_p50_us=%" PRIu64 " rtt_p95_us=%" PRIu64
           " rtt_p99_us=%" PRIu64 " decode_errors=%" PRIu64 " queue_drops=%" PRIu64
           " turn_observed=%u\n",
           options->clients, q->joined, q->snapshots, s.remote_min, q->baseline_recoveries,
           s.p50, s.p95, s.p99, q->decode_errors, q->queue_drops, s.turns);
}

static bool report_status(const struct options *options, const struct qualification *q,
                          struct summary s)
{
    char json[1024];
    int n = snprintf(json, sizeof(json),
        "{\"schema\":\"zcl.mmo_headless_qual.v1\",\"clients\":%u,\"joined\":%u,"
        "\"snapshots\":%" PRIu64 ",\"remote_seen_min\":%u,\"baseline_recoveries\":%" PRIu64
        ",\"rtt_p50_us\":%" PRIu64 ",\"rtt_p95_us\":%" PRIu64 ",\"rtt_p99_us\":%" PRIu64
        ",\"decode_errors\":%" PRIu64 ",\"queue_drops\":%" PRIu64 ",\"rtt_samples\":%zu,"
        "\"turn_observed\":%u}\n",
        options->clients, q->joined, q->snapshots, s.remote_min, q->baseline_recoveries,
        s.p50, s.p95, s.p99, q->decode_errors, q->queue_drops, q->rtt_count, s.turns);
    return write_report_file(options->status_path, json, n, sizeof(json));
}

static void process_usage(uint64_t *rss_kib, double *cpu_ms)
{
    *rss_kib = 0;
    *cpu_ms = 0;
#ifndef _WIN32
    struct rusage stats;
    if (getrusage(RUSAGE_SELF, &stats) != 0) return;
    *rss_kib = (uint64_t)stats.ru_maxrss;
#ifdef __APPLE__
    *rss_kib /= 1024u; /* Darwin reports bytes. */
#endif
    *cpu_ms = ((double)stats.ru_utime.tv_sec + (double)stats.ru_stime.tv_sec) * 1000.0 +
              ((double)stats.ru_utime.tv_usec + (double)stats.ru_stime.tv_usec) / 1000.0;
#endif
}

static bool report_json(const struct options *options, const struct qualification *q,
                        struct summary s)
{
    uint64_t rss_kib;
    double cpu_ms;
    process_usage(&rss_kib, &cpu_ms);
    /* Count UDP payload at the socket boundary and average over the entire run. */
    double kbps_per_byte = q->elapsed_us ? 8000.0 / (double)q->elapsed_us : 0.0;
    char json[1024];
    int n = snprintf(json, sizeof(json),
        "{\"schema\":\"zcl.mmo_qual.v1\",\"clients\":%u,\"joined\":%u,"
        "\"snapshots\":%" PRIu64 ",\"decode_errors\":%" PRIu64 ",\"remote_seen_min\":%u,"
        "\"turns_observed\":%u,\"rtt_p50_ms\":%.3f,\"rtt_p95_ms\":%.3f,\"rtt_p99_ms\":%.3f,"
        "\"tx_bytes\":%" PRIu64 ",\"rx_bytes\":%" PRIu64 ",\"tx_kbps\":%.3f,\"rx_kbps\":%.3f,"
        "\"adaptive_lead_ticks\":%u,\"rss_kib\":%" PRIu64 ",\"cpu_ms\":%.3f,\"elapsed_ms\":%.3f}\n",
        options->clients, q->joined, q->snapshots, q->decode_errors, s.remote_min, s.turns,
        s.p50 / 1000.0, s.p95 / 1000.0, s.p99 / 1000.0, q->tx_bytes, q->rx_bytes,
        q->tx_bytes * kbps_per_byte, q->rx_bytes * kbps_per_byte, q->peak_lead, rss_kib,
        cpu_ms, q->elapsed_us / 1000.0);
    bool file_ok = !options->report_path ||
                   write_report_file(options->report_path, json, n, sizeof(json));
    if (!options->json) return file_ok;
    if (n > 0 && (size_t)n < sizeof(json) && fputs(json, stdout) != EOF && fflush(stdout) == 0)
        return file_ok;
    fputs("Could not write world headless JSON to stdout\n", stderr);
    return false;
}

static bool report(const struct options *options, struct qualification *q, unsigned remote_min)
{
    struct summary s = {.remote_min = remote_min};
    for (unsigned i = 0; i < options->clients; ++i)
        if (pilots[i].saw_turn) ++s.turns;
    qsort(q->rtts, q->rtt_count, sizeof(*q->rtts), compare_rtt);
    s.p50 = percentile(q, 50);
    s.p95 = percentile(q, 95);
    s.p99 = percentile(q, 99);
    if (!options->json) report_text(options, q, s);
    bool json_ok = !(options->json || options->report_path) || report_json(options, q, s);
    bool status_ok = !options->status_path || report_status(options, q, s);
    return json_ok && status_ok && (!options->turn_test || s.turns == q->joined);
}

static int qualify(const struct options *options)
{
    uint64_t start = monotonic_us();
    struct sockaddr_in server = {.sin_family = AF_INET, .sin_port = htons((uint16_t)options->port)};
    if (inet_pton(AF_INET, options->host, &server.sin_addr) != 1) {
        fprintf(stderr, "Expected an IPv4 address for --host, got %s\n", options->host);
        return EXIT_FAILURE;
    }
    const unsigned warmup_seconds = 2u * HANDSHAKE_TIMEOUT_US / USEC_PER_SECOND;
    struct qualification q = {.rtt_cap = (options->seconds + warmup_seconds + 2u) * options->clients};
    q.rtts = calloc(q.rtt_cap, sizeof(*q.rtts));
    if (!q.rtts) {
        fputs("Could not allocate world headless RTT samples\n", stderr);
        return EXIT_FAILURE;
    }
    unsigned open = open_pilots(options, &server);
    if (open == options->clients) run_pilots(options, &q);
    else fprintf(stderr, "Could not open UDP socket for pilot %u\n", open + 1u);
    unsigned remote_min = close_pilots(open, &q);
    q.elapsed_us = monotonic_us() - start;
    bool written = report(options, &q, remote_min);
    free(q.rtts);
    return written && q.joined == options->clients && q.snapshots != 0 && q.decode_errors == 0 &&
           q.rtt_count != 0 && (options->clients == 1 || remote_min != 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}

int main(int argc, char **argv)
{
    struct options options = {
        .host = "127.0.0.1", .port = 23256, .clients = 2, .seconds = 10, .map_id = DEFAULT_MAP
    };
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--help") == 0) {
            usage(stdout);
            return EXIT_SUCCESS;
        }
        if (!parse_option(&options, argv[i])) {
            fprintf(stderr, "Invalid argument %s\n", argv[i]);
            usage(stderr);
            return EXIT_FAILURE;
        }
    }
    if (!socket_init()) {
        fputs("Could not initialize sockets\n", stderr);
        return EXIT_FAILURE;
    }
    int result = qualify(&options);
    socket_cleanup();
    return result;
}
