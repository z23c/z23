/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: bounded allocation-free status snapshots and visual telemetry. */
#include "sky_combat/node_telemetry.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

struct sky_json_span {
    const char *ptr;
    size_t len;
};

enum sky_json_kind {
    SKY_JSON_OTHER,
    SKY_JSON_NUMBER,
    SKY_JSON_BOOL
};

struct sky_json_token {
    enum sky_json_kind kind;
    struct sky_json_span span;
    bool boolean;
};

enum sky_json_key {
    SKY_KEY_TIP = 1u,
    SKY_KEY_PEERS = 2u,
    SKY_KEY_GAP = 4u,
    SKY_KEY_HEALTHY = 8u
};

struct sky_json_parser {
    const char *cur;
    const char *end;
    uint64_t tip;
    uint64_t gap;
    uint32_t peers;
    bool healthy;
    unsigned seen;
};

static void sky_json_ws(struct sky_json_parser *p)
{
    while (p->cur < p->end && (*p->cur == ' ' || *p->cur == '\t' ||
           *p->cur == '\n' || *p->cur == '\r')) ++p->cur;
}

static bool sky_json_hex(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
        (c >= 'A' && c <= 'F');
}

static bool sky_json_string(struct sky_json_parser *p, struct sky_json_span *span)
{
    if (p->cur >= p->end || *p->cur != '"') return false;
    span->ptr = ++p->cur;
    for (;;) {
        if (p->cur >= p->end) return false;
        unsigned char c = (unsigned char)*p->cur++;
        if (c == '"') {
            span->len = (size_t)((p->cur - 1) - span->ptr);
            return true;
        }
        if (c < 0x20u) return false;
        if (c != '\\') continue;
        if (p->cur >= p->end) return false;
        char escape = *p->cur++;
        if (escape == 'u') {
            for (unsigned i = 0; i < 4u; ++i) {
                if (p->cur >= p->end || !sky_json_hex(*p->cur)) return false;
                ++p->cur;
            }
        } else if (escape == '\0' || !strchr("\"\\/bfnrt", escape)) return false;
    }
}

static bool sky_json_digits(struct sky_json_parser *p)
{
    const char *start = p->cur;
    while (p->cur < p->end && *p->cur >= '0' && *p->cur <= '9') ++p->cur;
    return p->cur != start;
}

static bool sky_json_exponent(struct sky_json_parser *p)
{
    if (p->cur >= p->end || (*p->cur != 'e' && *p->cur != 'E')) return true;
    ++p->cur;
    if (p->cur < p->end && (*p->cur == '+' || *p->cur == '-')) ++p->cur;
    return sky_json_digits(p);
}

static bool sky_json_number(struct sky_json_parser *p, struct sky_json_span *span)
{
    span->ptr = p->cur;
    if (p->cur < p->end && *p->cur == '-') ++p->cur;
    if (p->cur >= p->end) return false;
    if (*p->cur == '0') ++p->cur;
    else if (!sky_json_digits(p)) return false;
    if (p->cur < p->end && *p->cur == '.') {
        ++p->cur;
        if (!sky_json_digits(p)) return false;
    }
    if (!sky_json_exponent(p)) return false;
    span->len = (size_t)(p->cur - span->ptr);
    return true;
}

static bool sky_json_literal(struct sky_json_parser *p, const char *word, size_t len)
{
    if ((size_t)(p->end - p->cur) < len || memcmp(p->cur, word, len) != 0)
        return false;
    p->cur += len;
    return true;
}

static bool sky_json_value(struct sky_json_parser *p, unsigned depth,
                           struct sky_json_token *token);

static bool sky_json_array(struct sky_json_parser *p, unsigned depth)
{
    struct sky_json_token token;
    ++p->cur;
    sky_json_ws(p);
    if (p->cur < p->end && *p->cur == ']') {
        ++p->cur;
        return true;
    }
    for (;;) {
        if (!sky_json_value(p, depth + 1u, &token)) return false;
        sky_json_ws(p);
        if (p->cur >= p->end) return false;
        char delimiter = *p->cur++;
        if (delimiter == ']') return true;
        if (delimiter != ',') return false;
        sky_json_ws(p);
    }
}

static bool sky_span_equal(struct sky_json_span span, const char *text, size_t len)
{
    return span.len == len && memcmp(span.ptr, text, len) == 0;
}

static enum sky_json_key sky_json_key(struct sky_json_span span)
{
    if (sky_span_equal(span, "tip", 3u)) return SKY_KEY_TIP;
    if (sky_span_equal(span, "peers", 5u)) return SKY_KEY_PEERS;
    if (sky_span_equal(span, "gap", 3u)) return SKY_KEY_GAP;
    if (sky_span_equal(span, "healthy", 7u)) return SKY_KEY_HEALTHY;
    return 0;
}

static bool sky_span_u64(struct sky_json_span span, uint64_t *value)
{
    uint64_t result = 0;
    if (!span.len) return false;
    for (size_t i = 0; i < span.len; ++i) {
        if (span.ptr[i] < '0' || span.ptr[i] > '9') return false;
        uint64_t digit = (uint64_t)(span.ptr[i] - '0');
        if (result > (UINT64_MAX - digit) / 10u) return false;
        result = result * 10u + digit;
    }
    *value = result;
    return true;
}

static bool sky_json_capture(struct sky_json_parser *p, enum sky_json_key key,
                             const struct sky_json_token *token)
{
    uint64_t value;
    if (!key) return true;
    if (p->seen & (unsigned)key) return false;
    if (key == SKY_KEY_HEALTHY) {
        if (token->kind != SKY_JSON_BOOL) return false;
        p->healthy = token->boolean;
    } else {
        if (token->kind != SKY_JSON_NUMBER || !sky_span_u64(token->span, &value))
            return false;
        if (key == SKY_KEY_TIP) p->tip = value;
        if (key == SKY_KEY_PEERS) {
            if (value > UINT32_MAX) return false;
            p->peers = (uint32_t)value;
        }
        if (key == SKY_KEY_GAP) p->gap = value;
    }
    p->seen |= (unsigned)key;
    return true;
}

static bool sky_json_object(struct sky_json_parser *p, unsigned depth)
{
    ++p->cur;
    sky_json_ws(p);
    if (p->cur < p->end && *p->cur == '}') {
        ++p->cur;
        return true;
    }
    for (;;) {
        struct sky_json_span key_span;
        struct sky_json_token token;
        if (!sky_json_string(p, &key_span)) return false;
        sky_json_ws(p);
        if (p->cur >= p->end || *p->cur++ != ':') return false;
        if (!sky_json_value(p, depth + 1u, &token) ||
            !sky_json_capture(p, sky_json_key(key_span), &token)) return false;
        sky_json_ws(p);
        if (p->cur >= p->end) return false;
        char delimiter = *p->cur++;
        if (delimiter == '}') return true;
        if (delimiter != ',') return false;
        sky_json_ws(p);
    }
}

static bool sky_json_value(struct sky_json_parser *p, unsigned depth,
                           struct sky_json_token *token)
{
    struct sky_json_span ignored;
    *token = (struct sky_json_token){0};
    sky_json_ws(p);
    if (p->cur >= p->end || depth > 12u) return false;
    if (*p->cur == '{') return sky_json_object(p, depth);
    if (*p->cur == '[') return sky_json_array(p, depth);
    if (*p->cur == '"') return sky_json_string(p, &ignored);
    if (*p->cur == '-' || (*p->cur >= '0' && *p->cur <= '9')) {
        token->kind = SKY_JSON_NUMBER;
        return sky_json_number(p, &token->span);
    }
    if (*p->cur == 't') {
        token->kind = SKY_JSON_BOOL;
        token->boolean = true;
        return sky_json_literal(p, "true", 4u);
    }
    if (*p->cur == 'f') {
        token->kind = SKY_JSON_BOOL;
        return sky_json_literal(p, "false", 5u);
    }
    return *p->cur == 'n' && sky_json_literal(p, "null", 4u);
}

void sky_node_telemetry_init(struct sky_node_telemetry *t)
{
    if (!t) return;
    *t = (struct sky_node_telemetry){
        .offline = true, .core_glow = 0.35f,
        .allied_relay_satellites = 4u, .firewall_shield_strength = 0.35f,
        .firewall_integrity_pct = 35u, .relay_level = 4.0f
    };
}

bool sky_node_telemetry_parse_json(struct sky_node_telemetry *t,
                                   const char *json, size_t len)
{
    if (!t || !json || !len || len > SKY_NODE_TELEMETRY_JSON_MAX) return false;
    struct sky_json_parser p = {.cur = json, .end = json + len};
    struct sky_json_token token;
    sky_json_ws(&p);
    if (p.cur >= p.end || *p.cur != '{' ||
        !sky_json_value(&p, 0u, &token)) return false;
    sky_json_ws(&p);
    if (p.cur != p.end || p.seen != 15u) return false;
    struct sky_node_telemetry next = *t;
    next.tip_height = p.tip;
    next.peer_count = p.peers;
    next.sync_gap = p.gap;
    next.healthy = p.healthy;
    next.offline = false;
    *t = next;
    return true;
}

static float sky_approach(float value, float target, float limit)
{
    float delta = target - value;
    if (delta > limit) delta = limit;
    if (delta < -limit) delta = -limit;
    return value + delta;
}

static void sky_node_telemetry_update_glow(struct sky_node_telemetry *t,
                                           float elapsed)
{
    t->glow_phase += elapsed * 0.25f;
    t->glow_phase -= floorf(t->glow_phase);
    float triangle = t->glow_phase < 0.5f ? t->glow_phase * 2.0f :
        (1.0f - t->glow_phase) * 2.0f;
    t->core_glow = (t->offline ? 0.35f : 0.55f) + 0.05f * triangle;
    if (!t->offline) t->core_glow += 0.4f * t->core_pulse;
}

void sky_node_telemetry_step(struct sky_node_telemetry *t, float dt)
{
    if (!t || !isfinite(dt) || dt < 0.0f) return;
    float pulse = dt >= 1.5f ? 0.0f : t->core_pulse - dt / 1.5f;
    if (pulse < 0.0f) pulse = 0.0f;
    if (t->tip_height > t->last_step_tip) pulse = 1.0f;
    t->last_step_tip = t->tip_height;
    t->core_pulse = pulse;
    float elapsed = dt > 60.0f ? 60.0f : dt;
    float target = t->offline ? 4.0f :
        (float)(t->peer_count > SKY_NODE_TELEMETRY_MAX_RELAYS ?
        SKY_NODE_TELEMETRY_MAX_RELAYS : t->peer_count);
    t->relay_level = sky_approach(t->relay_level, target, elapsed * 32.0f);
    t->allied_relay_satellites = (uint32_t)(t->relay_level + 0.5f);
    t->firewall_shield_strength = t->offline ? 0.35f :
        (t->healthy && t->sync_gap == 0u ? 1.0f : 0.6f);
    t->firewall_integrity_pct = (unsigned)(t->firewall_shield_strength * 100.0f + 0.5f);
    sky_node_telemetry_update_glow(t, elapsed);
}

bool sky_node_telemetry_format_hud(const struct sky_node_telemetry *t,
                                   char *buf, size_t cap)
{
    char line[96];
    if (!t || !buf || !cap) return false;
    int written = t->offline ?
        snprintf(line, sizeof(line), "NODE OFFLINE | SIMULATED CORE") :
        snprintf(line, sizeof(line), "NODE TIP #%llu | PEERS %u | FIREWALL %u%%",
                 (unsigned long long)t->tip_height, (unsigned)t->peer_count,
                 t->firewall_integrity_pct);
    if (written < 0 || (size_t)written >= sizeof(line) || (size_t)written >= cap)
        return false;
    memcpy(buf, line, (size_t)written + 1u);
    return true;
}
