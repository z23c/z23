/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * directlink punch state machine. The datagram format and the acceptance
 * rules are stated in gamelink/directlink_punch.h. */

#include "gamelink/directlink_punch.h"

#include "base/cleanse.h"
#include "codec/cursor.h"
#include "crypto/hmac_sha3.h"
#include "gamelink_internal.h"
#include "net/netbase.h"

#include <string.h>

#define PROBE_VERSION 1u
#define PROBE_TYPE_PROBE 1u
#define PROBE_TYPE_REPLY 2u
#define PROBE_MAC_INPUT_BYTES 26u

static const uint8_t k_probe_magic[3] = {'Z', 'D', 'P'};

const char *directlink_outcome_label(enum directlink_outcome outcome)
{
    switch (outcome) {
    case DIRECTLINK_OUTCOME_PENDING: return "pending";
    case DIRECTLINK_OUTCOME_DIRECT: return "direct";
    case DIRECTLINK_OUTCOME_FALLBACK_TO_ONION: return "fallback_to_onion";
    }
    return "unknown";
}

static void probe_mac(const uint8_t key[32], const uint8_t *msg,
                      uint8_t out[DIRECTLINK_PROBE_MAC_BYTES])
{
    struct hmac_sha3_256_ctx ctx;
    unsigned char full[HMAC_SHA3_256_OUTPUT_SIZE];
    hmac_sha3_256_init(&ctx, key, 32);
    hmac_sha3_256_write(&ctx, msg, PROBE_MAC_INPUT_BYTES);
    hmac_sha3_256_finalize(&ctx, full);
    memcpy(out, full, DIRECTLINK_PROBE_MAC_BYTES);
    memset(full, 0, sizeof full);
}

static bool probe_build(const struct directlink_punch *p, uint8_t type,
                        uint32_t seq, uint8_t out[DIRECTLINK_PROBE_BYTES])
{
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, out, DIRECTLINK_PROBE_BYTES);
    if (!zcl_codec_write_bytes(&w, k_probe_magic, sizeof k_probe_magic) ||
        !zcl_codec_write_u8(&w, PROBE_VERSION) || !zcl_codec_write_u8(&w, type) ||
        !zcl_codec_write_u8(&w, p->cfg.initiator ? 1u : 0u) ||
        !zcl_codec_write_bytes(&w, p->cfg.session_id,
                               sizeof p->cfg.session_id) ||
        !zcl_codec_write_u32le(&w, seq))
        return false;
    uint8_t mac[DIRECTLINK_PROBE_MAC_BYTES];
    probe_mac(p->cfg.key, out, mac);
    return zcl_codec_write_bytes(&w, mac, sizeof mac);
}

static bool punch_policy_allows(const struct directlink_punch *p)
{
    if (netbase_onlynet_onion())
        return false;
    if (p && p->revoked)
        return false;
    if (p && p->cfg.direct_allowed &&
        !p->cfg.direct_allowed(p->cfg.direct_allowed_ctx))
        return false;
    return true;
}

void directlink_punch_revoke(struct directlink_punch *p)
{
    if (!p)
        return;
    p->revoked = true;
    memory_cleanse(p->cfg.key, sizeof p->cfg.key);
    if (p->state == DIRECTLINK_PUNCH_WAITING ||
        p->state == DIRECTLINK_PUNCH_PROBING ||
        p->state == DIRECTLINK_PUNCH_SUCCEEDED) {
        p->state = DIRECTLINK_PUNCH_FAILED;
        p->outcome = DIRECTLINK_OUTCOME_FALLBACK_TO_ONION;
        if (p->ops.now_ms)
            p->finished_ms = p->ops.now_ms(p->ops.ctx);
    }
}

static bool send_datagram(struct directlink_punch *p,
                          const struct directlink_addr *to, uint8_t type,
                          uint32_t seq)
{
    if (!punch_policy_allows(p)) {
        directlink_punch_revoke(p);
        return false;
    }
    uint8_t wire[DIRECTLINK_PROBE_BYTES];
    if (!probe_build(p, type, seq, wire) ||
        !p->ops.send(p->ops.ctx, to, wire, sizeof wire)) {
        p->stats.send_failures++;
        return false;
    }
    if (type == PROBE_TYPE_PROBE)
        p->stats.probes_sent++;
    else
        p->stats.replies_sent++;
    return true;
}

static bool remote_valid(const struct directlink_punch_config *cfg)
{
    for (size_t i = 0; i < cfg->remote_count; i++) {
        enum directlink_addr_class cls = directlink_addr_classify(&cfg->remote[i]);
        if (cfg->remote[i].port == 0 || cls == DIRECTLINK_ADDR_INVALID)
            return false;
        if (!cfg->allow_internal && cls != DIRECTLINK_ADDR_PUBLIC)
            return false;
    }
    return true;
}

static bool timing_valid(const struct directlink_punch_config *cfg)
{
    if (cfg->start_delay_ms < 0 ||
        cfg->start_delay_ms > (int64_t)DIRECTLINK_OFFER_DELAY_MAX_MS)
        return false;
    if (cfg->interval_ms != 0 &&
        (cfg->interval_ms < DIRECTLINK_PUNCH_INTERVAL_MIN_MS ||
         cfg->interval_ms > DIRECTLINK_PUNCH_INTERVAL_MAX_MS))
        return false;
    if (cfg->max_rounds > DIRECTLINK_PUNCH_ROUNDS_MAX ||
        cfg->reply_grace_ms < 0 ||
        cfg->reply_grace_ms > DIRECTLINK_PUNCH_GRACE_MAX_MS ||
        cfg->keepalive_ms < 0)
        return false;
    return true;
}

static bool config_valid(const struct directlink_punch_ops *ops,
                         const struct directlink_punch_config *cfg)
{
    if (!ops || !cfg || !ops->send || !ops->now_ms || cfg->remote_count == 0 ||
        cfg->remote_count > DIRECTLINK_OFFER_CANDIDATES_MAX)
        return false;
    return timing_valid(cfg) && remote_valid(cfg);
}

static void apply_defaults(struct directlink_punch_config *c)
{
    if (c->interval_ms <= 0)
        c->interval_ms = DIRECTLINK_PUNCH_DEFAULT_INTERVAL_MS;
    if (c->max_rounds == 0)
        c->max_rounds = DIRECTLINK_PUNCH_DEFAULT_ROUNDS;
    if (c->reply_grace_ms <= 0)
        c->reply_grace_ms = DIRECTLINK_PUNCH_DEFAULT_GRACE_MS;
    if (c->keepalive_ms <= 0)
        c->keepalive_ms = DIRECTLINK_PUNCH_DEFAULT_KEEPALIVE_MS;
}

bool directlink_punch_start(struct directlink_punch *punch,
                            const struct directlink_punch_ops *ops,
                            const struct directlink_punch_config *cfg)
{
    if (!punch || !config_valid(ops, cfg))
        return false;
    memset(punch, 0, sizeof *punch);
    if (netbase_onlynet_onion() ||
        (cfg->direct_allowed && !cfg->direct_allowed(cfg->direct_allowed_ctx))) {
        punch->revoked = true;
        punch->state = DIRECTLINK_PUNCH_FAILED;
        punch->outcome = DIRECTLINK_OUTCOME_FALLBACK_TO_ONION;
        return false;
    }
    punch->ops = *ops;
    punch->cfg = *cfg;
    apply_defaults(&punch->cfg);
    int64_t now = ops->now_ms(ops->ctx);
    if (now < 0 || now > INT64_MAX - DIRECTLINK_OFFER_DELAY_MAX_MS -
            (DIRECTLINK_PUNCH_ROUNDS_MAX + 1) * DIRECTLINK_PUNCH_INTERVAL_MAX_MS -
            DIRECTLINK_PUNCH_GRACE_MAX_MS) {
        directlink_punch_revoke(punch);
        return false;
    }
    punch->start_at_ms = now + punch->cfg.start_delay_ms;
    punch->next_send_ms = punch->start_at_ms;
    punch->deadline_ms = punch->start_at_ms +
                         (int64_t)punch->cfg.max_rounds * punch->cfg.interval_ms +
                         punch->cfg.reply_grace_ms;
    punch->state = DIRECTLINK_PUNCH_WAITING;
    return true;
}

static void probe_target(struct directlink_punch *p, size_t slot,
                         const struct directlink_addr *to, int64_t now)
{
    uint32_t seq = p->next_seq++;
    if (send_datagram(p, to, PROBE_TYPE_PROBE, seq)) {
        p->elapsed_ms[seq] = (uint32_t)(now - p->start_at_ms);
        p->target_plus_one[seq] = (uint8_t)(slot + 1);
    }
}

/* A new mapping can use its first turn on the next tick. Port changes
 * inherit both the pacing clock and the attempt count of the host. */
static void probe_learned(struct directlink_punch *p, int64_t now)
{
    for (size_t i = 0; i < p->learned_count; i++) {
        if (now < p->learned_due[i] || p->learned_attempts[i] >= p->round)
            continue;
        probe_target(p, p->cfg.remote_count + i, &p->learned[i], now);
        p->learned_attempts[i]++;
        p->learned_due[i] = now + p->cfg.interval_ms;
    }
}

static void finish_selection(struct directlink_punch *p, int64_t now)
{
    p->state = DIRECTLINK_PUNCH_SUCCEEDED;
    p->outcome = DIRECTLINK_OUTCOME_DIRECT;
    p->finished_ms = now;
}

void directlink_punch_tick(struct directlink_punch *p)
{
    if (!p || (p->state != DIRECTLINK_PUNCH_WAITING &&
               p->state != DIRECTLINK_PUNCH_PROBING))
        return;
    if (!punch_policy_allows(p)) {
        directlink_punch_revoke(p);
        return;
    }
    int64_t now = p->ops.now_ms(p->ops.ctx);
    if (p->verified) {
        if (now >= p->select_at_ms)
            finish_selection(p, now);
        return;
    }
    if (now >= p->deadline_ms) {
        p->state = DIRECTLINK_PUNCH_FAILED;
        p->outcome = DIRECTLINK_OUTCOME_FALLBACK_TO_ONION;
        p->finished_ms = now;
        return;
    }
    if (p->state == DIRECTLINK_PUNCH_WAITING && now >= p->start_at_ms)
        p->state = DIRECTLINK_PUNCH_PROBING;
    if (p->state == DIRECTLINK_PUNCH_PROBING && p->round < p->cfg.max_rounds &&
        now >= p->next_send_ms) {
        for (size_t i = 0; i < p->cfg.remote_count; i++)
            probe_target(p, i, &p->cfg.remote[i], now);
        p->round++;
        p->next_send_ms = now + p->cfg.interval_ms;
    }
    if (p->state == DIRECTLINK_PUNCH_PROBING)
        probe_learned(p, now);
}

struct probe_view {
    uint8_t type;
    uint32_t seq;
};

/* Parse and authenticate one datagram. On false the matching drop counter has
 * been raised. */
static bool probe_accept(struct directlink_punch *p, const uint8_t *bytes,
                         size_t len, struct probe_view *view)
{
    if (!bytes || len != DIRECTLINK_PROBE_BYTES ||
        !gamelink_ct_equal(bytes, k_probe_magic, sizeof k_probe_magic) ||
        bytes[3] != PROBE_VERSION ||
        (bytes[4] != PROBE_TYPE_PROBE && bytes[4] != PROBE_TYPE_REPLY) ||
        bytes[5] > 1u) {
        p->stats.dropped_malformed++;
        return false;
    }
    if (!gamelink_ct_equal(bytes + 6, p->cfg.session_id,
                           sizeof p->cfg.session_id)) {
        p->stats.dropped_session++;
        return false;
    }
    uint8_t mac[DIRECTLINK_PROBE_MAC_BYTES];
    probe_mac(p->cfg.key, bytes, mac);
    if (!gamelink_ct_equal(mac, bytes + PROBE_MAC_INPUT_BYTES, sizeof mac)) {
        p->stats.dropped_mac++;
        return false;
    }
    if ((bytes[5] == 1u) == p->cfg.initiator) {
        p->stats.dropped_role++;
        return false;
    }
    view->type = bytes[4];
    struct zcl_codec_reader seq_reader;
    zcl_codec_reader_init(&seq_reader, bytes + 22, 4);
    return zcl_codec_read_u32le(&seq_reader, &view->seq);
}

/* Whether a datagram source may be answered and learned under the scope. */
static bool source_allowed(const struct directlink_punch *p,
                           const struct directlink_addr *from)
{
    enum directlink_addr_class cls = directlink_addr_classify(from);
    if (from->port == 0 || cls == DIRECTLINK_ADDR_INVALID)
        return false;
    return cls == DIRECTLINK_ADDR_PUBLIC ||
           (p->cfg.allow_internal && cls == DIRECTLINK_ADDR_PRIVATE);
}

/* A valid probe from an address outside the target lists becomes a target
 * while the punch is still running. Loopback sources are never learned. */
static void learn_source(struct directlink_punch *p,
                         const struct directlink_addr *from, uint32_t seq)
{
    if (p->state == DIRECTLINK_PUNCH_SUCCEEDED || p->verified)
        return;
    for (size_t i = 0; i < p->cfg.remote_count; i++)
        if (directlink_addr_equal(from, &p->cfg.remote[i]))
            return;
    size_t i = 0;
    while (i < p->learned_count && !directlink_addr_same_host(from, &p->learned[i]))
        i++;
    if (i == DIRECTLINK_PUNCH_LEARNED_MAX)
        return;
    if (i == p->learned_count) {
        p->learned_count++;
        p->stats.learned++;
    } else if (seq <= p->learned_seq[i]) {
        return;
    }
    p->learned_seq[i] = seq;
    if (!directlink_addr_equal(from, &p->learned[i])) {
        p->learned[i] = *from;
        p->learned_first[i] = p->next_seq;
    }
}

static const struct directlink_addr *pending_target(
    const struct directlink_punch *p, uint32_t seq)
{
    if (seq >= p->next_seq || !p->target_plus_one[seq])
        return NULL;
    size_t slot = p->target_plus_one[seq] - 1u;
    if (slot < p->cfg.remote_count)
        return &p->cfg.remote[slot];
    slot -= p->cfg.remote_count;
    return seq >= p->learned_first[slot] ? &p->learned[slot] : NULL;
}

/* Same-tick sends cannot beat the first arrival. Only wait for a different
 * outstanding path whose current age is below the best measured RTT. */
static bool can_improve(const struct directlink_punch *p, int64_t now)
{
    for (uint32_t n = p->next_seq; n > 0; n--) {
        uint32_t seq = n - 1;
        if (now - p->start_at_ms - p->elapsed_ms[seq] >= p->best_rtt_ms)
            continue;
        const struct directlink_addr *to = pending_target(p, seq);
        if (to && !directlink_addr_equal(to, &p->working))
            return true;
    }
    return false;
}

static void rank_reply(struct directlink_punch *p,
                       const struct directlink_addr *from, int64_t now, int64_t rtt)
{
    if (!p->verified) {
        p->select_at_ms = now + DIRECTLINK_PUNCH_INTERVAL_MIN_MS;
        if (p->select_at_ms > p->deadline_ms)
            p->select_at_ms = p->deadline_ms;
    }
    if (!p->verified || rtt < p->best_rtt_ms) {
        p->working = *from;
        p->best_rtt_ms = rtt;
        p->verified = true;
    }
    if (!can_improve(p, now))
        finish_selection(p, now);
}

static void accept_reply(struct directlink_punch *p,
                         const struct directlink_addr *from, uint32_t seq)
{
    const struct directlink_addr *to = pending_target(p, seq);
    if (p->state != DIRECTLINK_PUNCH_PROBING || !to ||
        !directlink_addr_equal(to, from)) {
        p->stats.dropped_unsolicited++;
        return;
    }
    if (!source_allowed(p, from)) {
        p->stats.dropped_source++;
        return;
    }
    int64_t now = p->ops.now_ms(p->ops.ctx);
    int64_t sent = p->start_at_ms + p->elapsed_ms[seq];
    if (now < sent || now >= p->deadline_ms ||
        (p->verified && now >= p->select_at_ms)) {
        p->stats.dropped_unsolicited++;
        return;
    }
    p->target_plus_one[seq] = 0;
    rank_reply(p, from, now, now - sent);
}

static void answer_probe(struct directlink_punch *p,
                         const struct directlink_addr *from, uint32_t seq)
{
    if (!source_allowed(p, from)) {
        p->stats.dropped_source++;
        return;
    }
    if (p->stats.replies_sent >= DIRECTLINK_PUNCH_REPLY_BUDGET) {
        p->stats.dropped_budget++;
        return;
    }
    uint8_t mask = (uint8_t)(1u << (seq % 8u));
    if (seq >= DIRECTLINK_PUNCH_PROBES_MAX || (p->seen[seq / 8u] & mask)) {
        p->stats.dropped_unsolicited++;
        return;
    }
    p->seen[seq / 8u] |= mask;
    send_datagram(p, from, PROBE_TYPE_REPLY, seq);
    if (!p->revoked)
        learn_source(p, from, seq);
}

void directlink_punch_on_datagram(struct directlink_punch *p,
                                  const struct directlink_addr *from,
                                  const uint8_t *bytes, size_t len)
{
    if (!p || !from || (p->state != DIRECTLINK_PUNCH_PROBING &&
                        p->state != DIRECTLINK_PUNCH_WAITING &&
                        p->state != DIRECTLINK_PUNCH_SUCCEEDED))
        return;
    if (!punch_policy_allows(p)) {
        directlink_punch_revoke(p);
        return;
    }
    if (p->ops.now_ms(p->ops.ctx) >= p->deadline_ms)
        return;
    struct probe_view view;
    if (!probe_accept(p, bytes, len, &view))
        return;
    if (view.type == PROBE_TYPE_PROBE)
        answer_probe(p, from, view.seq);
    else
        accept_reply(p, from, view.seq);
}

bool directlink_punch_result(const struct directlink_punch *p,
                             struct directlink_addr *remote)
{
    if (!p || !remote || p->outcome != DIRECTLINK_OUTCOME_DIRECT ||
        !punch_policy_allows(p))
        return false;
    *remote = p->working;
    return true;
}

int64_t directlink_punch_keepalive_ms(const struct directlink_punch *p)
{
    return p ? p->cfg.keepalive_ms : 0;
}
