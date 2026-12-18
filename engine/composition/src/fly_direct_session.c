/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Connect paired Flyover offers to the confirmed direct channel. */
#include "config/fly_direct_session.h"
#include "base/cleanse.h"

static const uint8_t zero_id[32];

static int64_t session_now(const struct fly_direct_session *s)
{
    const clock_iface_t *clock = s->owner.clock;
    int64_t ns = clock->now_monotonic_ns(clock->self);
    return ns < 0 ? -1 : ns / INT64_C(1000000);
}

static bool same_peer(const struct directlink_peer *a, const struct directlink_peer *b)
{
    return a->scope == b->scope && memcmp(a->identity, b->identity, 32) == 0;
}

static void retire_attempt(struct fly_direct_session *s)
{
    directlink_channel_close(&s->channel);
    memory_cleanse(&s->channel, sizeof s->channel);
    s->channel.state = DIRECTLINK_CHANNEL_CLOSED;
    memory_cleanse(&s->handoff, sizeof s->handoff);
    memory_cleanse(&s->remote_offer, sizeof s->remote_offer);
    s->waiting = false;
    s->have_offer = false;
    s->deadline_ms = 0;
    s->path = DIRECTLINK_PATH_NONE;
}

static void publish_route(struct fly_direct_session *s, struct fly_route_status_record route)
{
    enum fly_route_active previous = s->status.route.active;
    if (route.active != previous) {
        s->status.route_changes++;
        if (route.active == FLY_ROUTE_DISCONNECTED)
            s->status.continuity_breaks++;
    }
    s->status.route = route;
}

static void read_route(void *ctx, uint64_t match, struct fly_route_match *out)
{
    struct fly_direct_session *s = ctx;
    s->snapshot = (struct fly_route_match){0};
    s->peer_policy = (struct directlink_policy){0};
    s->available = 0;
    s->owner.read(s->owner.ctx, match, &s->snapshot, &s->peer_policy, &s->available);
    *out = s->snapshot;
}

static void withdraw_route(void *ctx, uint64_t match)
{
    struct fly_direct_session *s = ctx;
    (void)match;
    retire_attempt(s);
}

static bool is_direct(enum directlink_path path)
{
    return path == DIRECTLINK_PATH_LAN || path == DIRECTLINK_PATH_WAN;
}

static enum directlink_path selected_path(const struct fly_direct_session *s)
{
    return directlink_negotiate(&s->snapshot.policy, &s->peer_policy,
                               &s->snapshot.peer, s->available).path;
}

static bool current_attempt(const struct fly_direct_session *s)
{
    return s->path != DIRECTLINK_PATH_NONE;
}

static bool channel_allowed(void *ctx)
{
    const struct fly_direct_session *s = ctx;
    int64_t now = session_now(s);
    return now >= s->last_now_ms && (s->channel.state == DIRECTLINK_CHANNEL_OPEN ||
                                    now < s->deadline_ms);
}

/* Keep learned UDP sources within the same IPv4 scope as the paired offer.
 * The underlying channel can also discover peer-reflexive addresses. */
static bool udp_allowed(const struct fly_direct_session *s, const uint8_t ip[4],
                        uint16_t port)
{
    if (!port)
        return false;
    if (s->path == DIRECTLINK_PATH_LAN)
        return ip[0] == 10 || (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) ||
               (ip[0] == 192 && ip[1] == 168);
    struct directlink_addr addr = {.family = DIRECTLINK_V4, .port = port};
    memcpy(addr.ip, ip, 4);
    return directlink_addr_classify(&addr) == DIRECTLINK_ADDR_PUBLIC;
}

static int direct_send(void *ctx, const uint8_t ip[4], uint16_t port,
                       const void *bytes, size_t len)
{
    const struct fly_direct_session *s = ctx;
    return udp_allowed(s, ip, port)
        ? s->owner.net.send(s->owner.net.ctx, ip, port, bytes, len) : -1;
}

static int direct_recv(void *ctx, void *bytes, size_t cap, uint8_t ip[4], uint16_t *port)
{
    const struct fly_direct_session *s = ctx;
    int n = s->owner.net.recv(s->owner.net.ctx, bytes, cap, ip, port);
    return n > 0 && !udp_allowed(s, ip, *port) ? 0 : n;
}

static bool handoff_matches(const struct fly_direct_session *s,
                            const struct fly_direct_handoff *h, const uint8_t *id,
                            enum directlink_path path, int64_t now)
{
    const struct directlink_peer *peer = &s->snapshot.peer;
    return h->deadline_ms > now && h->scope == peer->scope &&
           memcmp(h->peer_id, peer->identity, 32) == 0 &&
           memcmp(h->local_id, zero_id, 32) != 0 &&
           memcmp(h->local_id, h->peer_id, 32) != 0 &&
           memcmp(h->attempt_id, zero_id, sizeof h->attempt_id) != 0 &&
           memcmp(h->attempt_id, s->last_attempt, sizeof h->attempt_id) != 0 &&
           (!id || memcmp(h->attempt_id, id, sizeof h->attempt_id) == 0) &&
           h->handshake_len >= DIRECTLINK_CHANNEL_HANDSHAKE_MIN &&
           h->handshake_len <= sizeof h->handshake_secret &&
           directlink_negotiate(&h->local_policy, &h->peer_policy,
                                peer, s->available).path == path;
}

static bool stage_attempt(struct fly_direct_session *s, enum directlink_path path,
                          const uint8_t *id, int64_t now)
{
    if (s->attempts >= FLY_DIRECT_MAX_ATTEMPTS)
        return false;
    struct fly_direct_handoff handoff = {0};
    bool acquired = s->owner.handoff(s->owner.ctx, s->match, id, &handoff);
    if (acquired)
        s->attempts++;
    bool valid = acquired && handoff_matches(s, &handoff, id, path, now);
    if (valid) {
        retire_attempt(s);
        s->handoff = handoff;
    }
    memory_cleanse(&handoff, sizeof handoff);
    if (!valid)
        return false;

    s->bound_peer = s->snapshot.peer;
    memcpy(s->last_attempt, s->handoff.attempt_id, sizeof s->last_attempt);
    s->path = path;
    s->waiting = true;
    int64_t latest = now + DIRECTLINK_OFFER_TTL_MAX_MS;
    s->deadline_ms = s->handoff.deadline_ms < latest ? s->handoff.deadline_ms : latest;
    return true;
}

static bool transmit_offer(struct fly_direct_session *s, int64_t now)
{
    if (now >= s->deadline_ms)
        return false;
    const struct fly_direct_handoff *h = &s->handoff;
    struct directlink_offer offer = {.ttl_ms = (uint32_t)(s->deadline_ms - now)};
    memcpy(offer.session_id, h->attempt_id, sizeof offer.session_id);
    if (h->candidate_count > DIRECTLINK_OFFER_CANDIDATES_MAX)
        return false;
    for (size_t i = 0; i < h->candidate_count; i++) {
        if (h->candidate[i].addr.family == DIRECTLINK_V4 &&
            udp_allowed(s, h->candidate[i].addr.ip, h->candidate[i].addr.port))
            offer.candidate[offer.candidate_count++] = h->candidate[i];
    }
    uint8_t bytes[DIRECTLINK_OFFER_MAX_BYTES];
    size_t len;
    return directlink_offer_encode_bilateral(&s->snapshot.policy, &s->peer_policy,
        &s->snapshot.peer, s->available, &offer, bytes, sizeof bytes, &len, NULL)
        == DIRECTLINK_OK &&
        s->owner.transmit_offer(s->owner.ctx, s->match, h->peer_id, bytes, len);
}

static void open_channel(struct fly_direct_session *s)
{
    struct fly_direct_handoff *h = &s->handoff;
    struct directlink_channel_config config = {
        .secrets = {.scope = h->scope, .handshake = h->handshake_secret,
                    .handshake_len = h->handshake_len},
        .initiator = s->initiator,
        .net = {.send = direct_send, .recv = direct_recv, .ctx = s},
        .clock = s->owner.clock,
        .policy = &s->snapshot.policy,
        .peer = &s->snapshot.peer,
        .direct_allowed = channel_allowed,
        .direct_allowed_ctx = s,
    };
    memcpy(config.secrets.psk, h->pairing_secret, sizeof config.secrets.psk);
    memcpy(config.secrets.attempt, h->attempt_id, sizeof config.secrets.attempt);
    memcpy(config.secrets.initiator_id, s->initiator ? h->local_id : h->peer_id, 32);
    memcpy(config.secrets.responder_id, s->initiator ? h->peer_id : h->local_id, 32);
    for (size_t i = 0; i < s->remote_offer.candidate_count; i++) {
        const struct directlink_addr *addr = &s->remote_offer.candidate[i].addr;
        if (addr->family == DIRECTLINK_V4)
            config.remote[config.remote_count++] = *addr;
    }
    enum directlink_channel_status opened = directlink_channel_open(&s->channel, &config);
    memory_cleanse(&s->handoff, sizeof s->handoff);
    memory_cleanse(&s->remote_offer, sizeof s->remote_offer);
    s->waiting = false;
    if (opened != DIRECTLINK_CHANNEL_OK)
        retire_attempt(s);
}

static void advance_setup(struct fly_direct_session *s, int64_t now)
{
    if (s->waiting && s->have_offer && now - s->received_ms >= s->remote_offer.start_delay_ms)
        open_channel(s);
}

static enum directlink_channel_state candidate_state(const struct fly_direct_session *s)
{
    if (s->waiting || (!s->initiator && !current_attempt(s) &&
                       s->attempts < FLY_DIRECT_MAX_ATTEMPTS))
        return DIRECTLINK_CHANNEL_PUNCHING;
    return directlink_channel_state(&s->channel);
}

static bool attempt_expired(const struct fly_direct_session *s,
                            enum directlink_path path, int64_t now)
{
    enum directlink_channel_state state = directlink_channel_state(&s->channel);
    return current_attempt(s) && (s->path != path || state == DIRECTLINK_CHANNEL_FALLBACK ||
        (state != DIRECTLINK_CHANNEL_OPEN && now >= s->deadline_ms));
}

static bool peer_changed(const struct fly_direct_session *s, const struct directlink_peer *peer)
{
    return memcmp(s->bound_peer.identity, zero_id, 32) != 0 &&
           !same_peer(&s->bound_peer, peer);
}

/* The C01 callbacks run synchronously on the owning node event loop. Use the
 * same check for ingress and data admission, without starting another probe. */
static enum directlink_channel_state evaluate_candidate(struct fly_direct_session *s,
    const struct directlink_peer *peer, bool advance)
{
    int64_t now = session_now(s);
    enum directlink_path path = selected_path(s);
    if (now < s->last_now_ms || !is_direct(path) || peer_changed(s, peer)) {
        retire_attempt(s);
        return DIRECTLINK_CHANNEL_CLOSED;
    }
    s->last_now_ms = now;
    if (attempt_expired(s, path, now)) {
        retire_attempt(s);
        return candidate_state(s);
    }
    if (advance && s->initiator && !current_attempt(s) &&
        stage_attempt(s, path, NULL, now) && !transmit_offer(s, now))
        retire_attempt(s);
    if (advance)
        advance_setup(s, now);
    return candidate_state(s);
}

static enum directlink_channel_state observe(void *ctx, uint64_t match,
    const struct directlink_policy *policy, const struct directlink_peer *peer)
{
    (void)match;
    (void)policy;
    return evaluate_candidate(ctx, peer, false);
}

static enum directlink_channel_state advance(void *ctx, uint64_t match,
    const struct directlink_policy *policy, const struct directlink_peer *peer)
{
    (void)match;
    (void)policy;
    return evaluate_candidate(ctx, peer, true);
}

static void refresh(struct fly_direct_session *s, bool step)
{
    const struct fly_route_owner owner = {
        .ctx = s, .read = read_route, .withdraw = withdraw_route,
        .candidate = step ? advance : observe,
    };
    publish_route(s, fly_route_policy_update(&owner, s->match, s->requested));
}

bool fly_direct_session_init(struct fly_direct_session *s,
    const struct fly_direct_session_owner *owner, uint64_t match, bool initiator)
{
    if (!s || !owner || !match || !owner->read || !owner->handoff ||
        !owner->transmit_offer || !owner->net.send || !owner->net.recv ||
        !owner->clock || !owner->clock->now_monotonic_ns)
        return false;
    memset(s, 0, sizeof *s);
    s->owner = *owner;
    s->match = match;
    s->initiator = initiator;
    s->status.route.refusal = DIRECTLINK_REFUSE_INVALID;
    directlink_replay_init(&s->replay);
    return true;
}

struct fly_direct_session_status fly_direct_session_status(const struct fly_direct_session *s)
{
    return s ? s->status : (struct fly_direct_session_status){0};
}

struct fly_direct_session_status fly_direct_session_step(struct fly_direct_session *s,
                                                         bool request_direct)
{
    if (s && s->match) {
        s->requested = request_direct;
        refresh(s, true);
    }
    return fly_direct_session_status(s);
}

static enum directlink_status accept_offer(struct fly_direct_session *s,
                                           const struct directlink_offer *offer)
{
    bool same = current_attempt(s) &&
        memcmp(offer->session_id, s->last_attempt, sizeof s->last_attempt) == 0;
    if (!same && s->initiator)
        return DIRECTLINK_ERR_FIELD;
    if (same && s->have_offer)
        return DIRECTLINK_ERR_REPLAY;

    int64_t now = s->last_now_ms;
    enum directlink_status result = directlink_replay_admit(&s->replay,
        &s->snapshot.peer, offer, now);
    if (result != DIRECTLINK_OK)
        return result;
    if (!same && !stage_attempt(s, selected_path(s), offer->session_id, now))
        return DIRECTLINK_ERR_POLICY;

    int64_t expiry = now + offer->ttl_ms;
    if (expiry < s->deadline_ms)
        s->deadline_ms = expiry;
    if (now + offer->start_delay_ms >= s->deadline_ms ||
        (!same && !transmit_offer(s, now))) {
        retire_attempt(s);
        return DIRECTLINK_ERR_FIELD;
    }
    s->received_ms = now;
    s->remote_offer = *offer;
    s->have_offer = true;
    return DIRECTLINK_OK;
}

enum directlink_status fly_direct_session_on_offer(struct fly_direct_session *s,
    const uint8_t peer_id[32], const uint8_t *bytes, size_t len)
{
    if (!s || !s->match)
        return DIRECTLINK_ERR_ARGUMENT;
    refresh(s, false);
    if (!peer_id || memcmp(peer_id, zero_id, 32) == 0 ||
        memcmp(peer_id, s->snapshot.peer.identity, 32) != 0)
        return DIRECTLINK_ERR_ARGUMENT;
    if (s->status.route.direct != FLY_ROUTE_DIRECT_PENDING &&
        s->status.route.direct != FLY_ROUTE_DIRECT_CONFIRMED)
        return DIRECTLINK_ERR_POLICY;
    struct directlink_offer offer;
    enum directlink_status result = directlink_offer_decode_bilateral(&s->snapshot.policy,
        &s->peer_policy, &s->snapshot.peer, s->available, bytes, len, &offer, NULL);
    if (result != DIRECTLINK_OK)
        return result;
    result = accept_offer(s, &offer);
    refresh(s, false);
    return result;
}

enum directlink_channel_status fly_direct_session_send(
    struct fly_direct_session *s, const uint8_t *payload, size_t len)
{
    if (!s || !s->match)
        return DIRECTLINK_CHANNEL_NOT_OPEN;
    refresh(s, false);
    if (s->status.route.active != FLY_ROUTE_DIRECT)
        return DIRECTLINK_CHANNEL_NOT_OPEN;
    enum directlink_channel_status result = directlink_channel_send(&s->channel, payload, len);
    if (result == DIRECTLINK_CHANNEL_REKEY)
        retire_attempt(s);
    refresh(s, false);
    return result;
}

size_t fly_direct_session_poll(struct fly_direct_session *s,
                               directlink_channel_recv_fn receive, void *user)
{
    if (!s || !s->match)
        return 0;
    refresh(s, false);
    enum directlink_channel_state state = directlink_channel_state(&s->channel);
    if (state != DIRECTLINK_CHANNEL_PUNCHING && state != DIRECTLINK_CHANNEL_CONFIRMING &&
        state != DIRECTLINK_CHANNEL_OPEN)
        return 0;
    size_t delivered = directlink_channel_poll(&s->channel, receive, user);
    refresh(s, false);
    return delivered;
}

void fly_direct_session_close(struct fly_direct_session *s)
{
    if (!s || !s->match)
        return;
    retire_attempt(s);
    s->match = 0;
    s->requested = false;
    publish_route(s, (struct fly_route_status_record){.refusal = DIRECTLINK_REFUSE_INVALID});
}
