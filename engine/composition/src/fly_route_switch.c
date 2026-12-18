/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Carry one authenticated match across independently keyed routes. */
#include "config/fly_route_switch.h"

#include "codec/cursor.h"

/* Session, epoch and sequence are followed by the sender's route generation,
 * its most recently seen peer generation, and the echo-request byte. */
enum { ROUTE_ENVELOPE = 37 };

static size_t route_budget(const struct fly_route_switch *s, enum fly_route_active route)
{
    if (route == FLY_ROUTE_DISCONNECTED)
        return 0;
    const struct fly_game_link_owner *owner = &s->paired->owner;
    const struct gamelink *link = route == FLY_ROUTE_DIRECT
        ? &s->direct->channel.link : &s->paired->link;
    if (!link->open)
        return 0;

    size_t wire_max = route == FLY_ROUTE_DIRECT
        ? GAMELINK_MAX_DATAGRAM : link->config.udp_ceiling;
    if (link->discovery.path)
        wire_max = link->discovery.path->limit;
    size_t overhead = wire_max - gamelink_max_payload(link);
    if (route == FLY_ROUTE_DIRECT)
        ++overhead; /* DirectLink v1 data type */
    size_t live = owner->udp_payload_limit(owner->ctx, link->peer_addr, link->peer_port);
    if (live > wire_max)
        live = wire_max;
    overhead += ROUTE_ENVELOPE;
    return live > overhead ? live - overhead : 0;
}

static enum fly_route_active route_select(struct fly_route_switch *s)
{
    enum fly_route_active candidate = fly_direct_session_status(s->direct).route.active;
    if (candidate == FLY_ROUTE_DIRECT) {
        if (route_budget(s, candidate) >= s->min_payload)
            return FLY_ROUTE_DIRECT;
        /* Stop answering direct keepalives. A peer with a larger outgoing
         * budget must be able to detect the failed path and fall back too. */
        (void)fly_direct_session_step(s->direct, false);
    }
    if (s->direct->snapshot.approved_available &&
        route_budget(s, FLY_ROUTE_APPROVED) >= s->min_payload)
        return FLY_ROUTE_APPROVED;
    return FLY_ROUTE_DISCONNECTED;
}

bool fly_route_switch_init(struct fly_route_switch *s, struct fly_game_link *paired,
    struct fly_direct_session *direct, uint64_t match, uint32_t epoch, size_t min_payload)
{
    if (!s || !paired || !paired->link.open || !paired->owner.udp_payload_limit ||
        !direct || !match || direct->match != match || !epoch || !min_payload)
        return false;
    *s = (struct fly_route_switch){
        .paired = paired, .direct = direct, .session_id = paired->link.session_id,
        .epoch = epoch, .min_payload = min_payload, .sampled_ns = -1,
    };
    (void)fly_direct_session_step(direct, false);
    s->status.active = route_select(s);
    s->status.payload_budget = route_budget(s, s->status.active);
    return true;
}

void fly_route_switch_stall(struct fly_route_switch *s, bool stalled)
{
    const clock_iface_t *clock = s->direct->owner.clock;
    int64_t now = clock->now_monotonic_ns(clock->self);
    if (now >= 0 && now >= s->sampled_ns) {
        if (s->stalled && s->sampled_ns >= 0)
            s->status.traffic[s->status.active].stalled_ns +=
                (uint64_t)(now - s->sampled_ns);
        s->sampled_ns = now;
    }
    s->stalled = stalled;
}

struct route_ingress {
    struct fly_route_switch *switcher;
    fly_route_receive_fn receive;
    void *ctx;
};

static void route_receive(struct route_ingress *in, enum fly_route_active from,
    const uint8_t *bytes, size_t len)
{
    struct fly_route_switch *s = in->switcher;
    s->status.traffic[from].received_bytes += len;
    if (from != s->status.active || len < ROUTE_ENVELOPE)
        return;

    uint64_t session = 0, seq = 0, generation = 0, echo = 0;
    uint32_t epoch = 0;
    uint8_t ask = 0;
    struct zcl_codec_reader r;
    zcl_codec_reader_init(&r, bytes, len);
    (void)zcl_codec_read_u64le(&r, &session);
    (void)zcl_codec_read_u32le(&r, &epoch);
    (void)zcl_codec_read_u64le(&r, &seq);
    (void)zcl_codec_read_u64le(&r, &generation);
    (void)zcl_codec_read_u64le(&r, &echo);
    (void)zcl_codec_read_u8(&r, &ask);
    if (session != s->session_id || epoch != s->epoch || seq <= s->received ||
        generation < s->peer_generation)
        return;
    s->received = seq;
    s->peer_generation = generation;
    s->echo_pending |= ask != 0;
    /* A packet from an earlier visit to the same transport can carry a
     * previously unseen sequence. Admit data only after the peer has seen
     * this visit's generation. Boundary probes may advance the echo. */
    if (echo == s->status.switches) {
        s->awaiting_echo = false;
        if (len > ROUTE_ENVELOPE)
            in->receive(in->ctx, bytes + ROUTE_ENVELOPE, len - ROUTE_ENVELOPE);
    }
}

static void route_paired_receive(void *ctx, uint64_t seq, const uint8_t *bytes, size_t len)
{
    (void)seq; /* Transport sequence is local to the paired link. */
    route_receive(ctx, FLY_ROUTE_APPROVED, bytes, len);
}

static void route_direct_receive(void *ctx, const uint8_t *bytes, size_t len)
{
    route_receive(ctx, FLY_ROUTE_DIRECT, bytes, len);
}

static enum gamelink_status route_send(struct fly_route_switch *s,
    const uint8_t *bytes, size_t len, bool ask);

static void route_echo(struct fly_route_switch *s, bool ask)
{
    if ((ask || s->echo_pending) && route_send(s, NULL, 0, ask) == GAMELINK_OK)
        s->echo_pending = false;
}

void fly_route_switch_poll(struct fly_route_switch *s, fly_route_receive_fn receive, void *ctx)
{
    struct route_ingress ingress = {.switcher = s, .receive = receive, .ctx = ctx};
    (void)fly_direct_session_poll(s->direct, route_direct_receive, &ingress);
    if (s->direct->snapshot.approved_available)
        (void)gamelink_poll(&s->paired->link, route_paired_receive, &ingress);
    route_echo(s, false);
}

void fly_route_switch_boundary(struct fly_route_switch *s, bool request_direct,
    fly_route_receive_fn receive, void *ctx)
{
    (void)fly_direct_session_step(s->direct, request_direct);
    /* Pump confirmation and liveness before committing the next selection. */
    struct route_ingress ingress = {.switcher = s, .receive = receive, .ctx = ctx};
    (void)fly_direct_session_poll(s->direct, route_direct_receive, &ingress);
    fly_route_switch_stall(s, s->stalled);
    enum fly_route_active next = route_select(s);
    if (s->status.active != next) {
        ++s->status.switches;
        s->awaiting_echo = true;
    }
    s->status.active = next;
    s->status.payload_budget = route_budget(s, next);
    route_echo(s, s->awaiting_echo && next != FLY_ROUTE_DISCONNECTED);
}

static enum gamelink_status route_send_direct(struct fly_direct_session *direct,
    const uint8_t *bytes, size_t len)
{
    switch (fly_direct_session_send(direct, bytes, len)) {
    case DIRECTLINK_CHANNEL_OK: return GAMELINK_OK;
    case DIRECTLINK_CHANNEL_TOO_LARGE: return GAMELINK_TOO_LARGE;
    case DIRECTLINK_CHANNEL_POLICY_REFUSED: return GAMELINK_POLICY_REFUSED;
    default: return GAMELINK_SEND_FAILED;
    }
}

static bool route_approved(const struct fly_route_switch *s)
{
    const struct fly_direct_session *direct = s->direct;
    struct fly_route_match match = {0};
    struct directlink_policy peer = {0};
    unsigned available = 0;
    direct->owner.read(direct->owner.ctx, direct->match, &match, &peer, &available);
    return match.approved_available;
}

static enum gamelink_status route_send(struct fly_route_switch *s,
    const uint8_t *bytes, size_t len, bool ask)
{
    enum fly_route_active route = s->status.active;
    if (route == FLY_ROUTE_DISCONNECTED ||
        (route == FLY_ROUTE_APPROVED && !route_approved(s)))
        return GAMELINK_SEND_FAILED;
    s->status.payload_budget = route_budget(s, route);
    if (!s->status.payload_budget || len > s->status.payload_budget ||
        len > GAMELINK_DPLPMTUD_MAX - ROUTE_ENVELOPE)
        return GAMELINK_TOO_LARGE;
    if (s->sent == UINT64_MAX)
        return GAMELINK_SEND_FAILED;

    uint8_t packet[GAMELINK_DPLPMTUD_MAX];
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, packet, sizeof packet);
    zcl_codec_write_u64le(&w, s->session_id);
    zcl_codec_write_u32le(&w, s->epoch);
    zcl_codec_write_u64le(&w, ++s->sent);
    zcl_codec_write_u64le(&w, s->status.switches);
    zcl_codec_write_u64le(&w, s->peer_generation);
    zcl_codec_write_u8(&w, ask);
    zcl_codec_write_bytes(&w, bytes, len);
    size_t size = 0;
    if (!zcl_codec_writer_finish(&w, &size))
        return GAMELINK_SEND_FAILED;
    enum gamelink_status result = route == FLY_ROUTE_DIRECT
        ? route_send_direct(s->direct, packet, size)
        : gamelink_send(&s->paired->link, packet, size, NULL);
    if (result == GAMELINK_OK)
        s->status.traffic[route].sent_bytes += size;
    return result;
}

enum gamelink_status fly_route_switch_send(struct fly_route_switch *s,
    const uint8_t *bytes, size_t len)
{
    return route_send(s, bytes, len, false);
}
