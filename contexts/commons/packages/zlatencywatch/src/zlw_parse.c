/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zlatencywatch/zlatencywatch.h"

#include <string.h>

struct cursor {
    const unsigned char *at, *end;
};

static unsigned peek(const struct cursor *c)
{
    return c->at < c->end ? *c->at : 0;
}

static bool take(struct cursor *c, unsigned ch)
{
    if (peek(c) != ch)
        return false;
    ++c->at;
    return true;
}

static void space(struct cursor *c)
{
    while (peek(c) == ' ' || peek(c) == '\t')
        ++c->at;
}

static bool literal(struct cursor *c, const char *s)
{
    size_t n = strlen(s);
    if ((size_t)(c->end - c->at) < n || memcmp(c->at, s, n))
        return false;
    c->at += n;
    return true;
}

static int hex_value(unsigned ch)
{
    if (ch >= '0' && ch <= '9')
        return (int)(ch - '0');
    ch |= 32u;
    return ch >= 'a' && ch <= 'f' ? (int)(ch - 'a' + 10u) : -1;
}

static bool hex_quad(struct cursor *c, unsigned *value)
{
    *value = 0;
    for (unsigned i = 0; i < 4; ++i) {
        int digit = hex_value(peek(c));
        if (digit < 0)
            return false;
        *value = *value * 16u + (unsigned)digit;
        ++c->at;
    }
    return true;
}

static bool escape(struct cursor *c, unsigned *value)
{
    const char *escapes = "\"\\/bfnrt";
    const char decoded[] = "\"\\/\b\f\n\r\t";
    unsigned ch = peek(c);
    if (!ch)
        return false;
    ++c->at;
    if (ch != 'u') {
        const char *match = strchr(escapes, (int)ch);
        if (!match)
            return false;
        *value = (unsigned char)decoded[match - escapes];
        return true;
    }
    if (!hex_quad(c, value))
        return false;
    if (*value >= 0xdc00u && *value <= 0xdfffu)
        return false;
    if (*value >= 0xd800u && *value <= 0xdbffu) {
        unsigned low;
        return literal(c, "\\u") && hex_quad(c, &low) &&
               low >= 0xdc00u && low <= 0xdfffu;
    }
    return true;
}

static bool utf8_tail(struct cursor *c, unsigned lead)
{
    if (lead < 0xc2u || lead > 0xf4u)
        return false;
    unsigned n = lead < 0xe0u ? 1 : lead < 0xf0u ? 2 : 3;
    unsigned first = peek(c);
    if ((lead == 0xe0u && first < 0xa0u) ||
        (lead == 0xedu && first > 0x9fu) ||
        (lead == 0xf0u && first < 0x90u) ||
        (lead == 0xf4u && first > 0x8fu))
        return false;
    while (n--) {
        if ((peek(c) & 0xc0u) != 0x80u)
            return false;
        ++c->at;
    }
    return true;
}

#define KEY_CAP 32u

/* Only ASCII keys can match a metric, including keys using Unicode escapes. */
static bool string(struct cursor *c, char key[KEY_CAP])
{
    size_t n = 0;
    if (!take(c, '"'))
        return false;
    while (!take(c, '"')) {
        unsigned value = peek(c);
        if (value < 32u)
            return false;
        ++c->at;
        if (value == '\\') {
            if (!escape(c, &value))
                return false;
        } else if (value >= 128u && !utf8_tail(c, value))
            return false;
        if (key && n < KEY_CAP - 1)
            key[n++] = (value >= 32u && value < 128u) ? (char)value : '?';
    }
    if (key)
        key[n] = '\0';
    return true;
}

static bool digit(unsigned ch)
{
    return ch >= '0' && ch <= '9';
}

static bool digits(struct cursor *c)
{
    if (!digit(peek(c)))
        return false;
    do {
        ++c->at;
    } while (digit(peek(c)));
    return true;
}

static bool number(struct cursor *c)
{
    (void)take(c, '-');
    if (!take(c, '0') && !digits(c))
        return false;
    if (take(c, '.') && !digits(c))
        return false;
    if (!take(c, 'e') && !take(c, 'E'))
        return true;
    if (!take(c, '+'))
        (void)take(c, '-');
    return digits(c);
}

static bool scalar(struct cursor *c)
{
    switch (peek(c)) {
    case '"': return string(c, NULL);
    case 't': return literal(c, "true");
    case 'f': return literal(c, "false");
    case 'n': return literal(c, "null");
    default: return number(c);
    }
}

static bool unsigned_number(struct cursor *c, uint64_t *out)
{
    if (take(c, '0')) {
        *out = 0;
        return !digit(peek(c));
    }
    if (!digit(peek(c)))
        return false;
    uint64_t value = 0;
    do {
        unsigned d = peek(c) - '0';
        if (value > (UINT64_MAX - d) / 10u)
            return false;
        value = value * 10u + d;
        ++c->at;
    } while (digit(peek(c)));
    *out = value;
    return true;
}

struct metric {
    const char *name;
    uint32_t bit;
    size_t offset;
};

#define STAGE_FIELD(name, stage) \
    {name, 1u << ZLW_STAGE_##stage, offsetof(struct zlw_sample, stage_us[ZLW_STAGE_##stage])}
#define AUX_FIELD(name, flag, member) \
    {name, ZLW_HAS_##flag, offsetof(struct zlw_sample, member)}

static const struct metric metrics[] = {
    STAGE_FIELD("request_ack_us", REQUEST_ACK),
    STAGE_FIELD("preview_us", PREVIEW),
    STAGE_FIELD("codegen_us", CODEGEN),
    STAGE_FIELD("compile_us", COMPILE),
    STAGE_FIELD("link_us", LINK),
    STAGE_FIELD("delivery_us", DELIVERY),
    STAGE_FIELD("shadow_verify_us", SHADOW_VERIFY),
    STAGE_FIELD("frame_swap_us", FRAME_SWAP),
    STAGE_FIELD("swap_us", FRAME_SWAP),
    STAGE_FIELD("r1_proof_us", R1_PROOF),
    STAGE_FIELD("proof_us", R1_PROOF),
    AUX_FIELD("activation_us", ACTIVATION, activation_us),
    AUX_FIELD("total_us", TOTAL, total_us),
    AUX_FIELD("build_total_us", BUILD_TOTAL, build_total_us),
    AUX_FIELD("frame_p99_us", FRAME_P99, frame_p99_us),
    AUX_FIELD("rollback_count", ROLLBACK_COUNT, rollback_count),
};

static bool value_field(struct cursor *c, struct zlw_sample *sample, const char *key)
{
    for (size_t i = 0; i < sizeof metrics / sizeof metrics[0]; ++i) {
        const struct metric *metric = &metrics[i];
        if (strcmp(key, metric->name))
            continue;
        uint64_t value;
        if ((sample->present & metric->bit) || !unsigned_number(c, &value))
            return false;
        memcpy((unsigned char *)sample + metric->offset, &value, sizeof value);
        sample->present |= metric->bit;
        return true;
    }
    return scalar(c);
}

static bool object(struct cursor *c, struct zlw_sample *sample)
{
    space(c);
    if (!take(c, '{'))
        return false;
    do {
        char key[KEY_CAP];
        space(c);
        if (!string(c, key))
            return false;
        space(c);
        if (!take(c, ':'))
            return false;
        space(c);
        if (!value_field(c, sample, key))
            return false;
        space(c);
    } while (take(c, ','));
    if (!take(c, '}'))
        return false;
    space(c);
    return c->at == c->end;
}

bool zlw_ingest_jsonl_line(struct zlw_watch *watch, const char *line, size_t len)
{
    if (!watch || !line || !len || len > ZLW_JSONL_MAX)
        return false;
    if (line[len - 1] == '\n')
        --len;
    if (len && line[len - 1] == '\r')
        --len;
    struct cursor c = {(const unsigned char *)line, (const unsigned char *)line + len};
    struct zlw_sample sample = {0};
    return object(&c, &sample) && zlw_ingest_sample(watch, &sample);
}
