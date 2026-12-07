/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Process-local Agent REST capability minting and offline attenuation. */
#include "httpserver_request.h"

#include "base/hex.h"
#include "core/random.h"
#include "crypto/hmac_sha3.h"
#include "support/cleanse.h"
#include "zbase64/zbase64.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define CAP_PREFIX "zcap1_"
#define CAP_DOMAIN "z23.zcap.v1|"
#define CAP_PAYLOAD_SIZE 332
#define CAP_MAX_CAVEATS 8
#define CAP_ALL_FIELDS 15u

static unsigned char root_key[32];
static bool root_ready;

struct cap_chain {
    char payload[CAP_PAYLOAD_SIZE];
    unsigned char tag[32];
    struct rpc_http_cap cap;
    size_t count;
};

void rpc_http_cap_start(void)
{
    GetRandBytes(root_key, sizeof(root_key));
    root_ready = true;
}

void rpc_http_cap_stop(void)
{
    root_ready = false;
    memory_cleanse(root_key, sizeof(root_key));
}

bool rpc_http_cap_path_matches(const char *prefix, const char *path)
{
    size_t len = strlen(prefix);
    return len == 0 || (strncmp(prefix, path, len) == 0 &&
        (path[len] == '\0' || path[len] == '/' || prefix[len - 1] == '/'));
}

static bool cap_text(const char *s, size_t capacity, const char *alphabet)
{
    size_t len = strnlen(s, capacity);
    return len < capacity && strspn(s, alphabet) == len;
}

static bool cap_strings_valid(const struct rpc_http_cap *cap)
{
    const char *id = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~";
    const char *path = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~/";
    return cap_text(cap->agent_id, sizeof(cap->agent_id), id) &&
           cap_text(cap->path_prefix, sizeof(cap->path_prefix), path) &&
           (!cap->path_prefix[0] || cap->path_prefix[0] == '/');
}

static void cap_mac(unsigned char tag[32], const unsigned char key[32],
                    bool base, const char *text, size_t len)
{
    struct hmac_sha3_256_ctx hmac;
    hmac_sha3_256_init(&hmac, key, 32);
    if (base)
        hmac_sha3_256_write(&hmac, (const unsigned char *)CAP_DOMAIN, sizeof(CAP_DOMAIN) - 1);
    hmac_sha3_256_write(&hmac, (const unsigned char *)text, len);
    hmac_sha3_256_finalize(&hmac, tag);
    memory_cleanse(&hmac, sizeof(hmac));
}

static bool cap_number(const char *text, unsigned radix, uint64_t *out)
{
    uint64_t value = 0;
    if (!*text || (*text == '0' && text[1]))
        return false;
    for (; *text; ++text) {
        int digit = zcl_hex_nibble(*text, false);
        if (digit < 0 || (unsigned)digit >= radix)
            return false;
        unsigned n = (unsigned)digit;
        if (value > (UINT64_MAX - n) / radix)
            return false;
        value = value * radix + n;
    }
    *out = value;
    return true;
}

static bool cap_copy_text(char *dest, size_t capacity, const char *text)
{
    size_t len = strnlen(text, capacity);
    if (len == capacity)
        return false;
    memcpy(dest, text, len + 1);
    return true;
}

static unsigned cap_field(char *field, struct rpc_http_cap *cap)
{
    uint64_t exp;
    if (strncmp(field, "caps=", 5) == 0 && cap_number(field + 5, 16, &cap->caps))
        return RPC_HTTP_CAP_MASK;
    if (strncmp(field, "exp=", 4) == 0 && cap_number(field + 4, 10, &exp) && exp <= INT64_MAX) {
        cap->expires_at = (int64_t)exp;
        return RPC_HTTP_CAP_EXP;
    }
    if (strncmp(field, "agent=", 6) == 0 &&
        cap_copy_text(cap->agent_id, sizeof(cap->agent_id), field + 6))
        return RPC_HTTP_CAP_AGENT;
    if (strncmp(field, "path=", 5) == 0 &&
        cap_copy_text(cap->path_prefix, sizeof(cap->path_prefix), field + 5))
        return RPC_HTTP_CAP_PATH;
    return 0;
}

static unsigned cap_fields(char *text, struct rpc_http_cap *cap)
{
    unsigned fields = 0;
    for (;;) {
        char *next = strchr(text, ';');
        if (next)
            *next++ = '\0';
        unsigned bit = cap_field(text, cap);
        if (bit <= fields)
            return 0;
        fields |= bit;
        if (!next)
            return cap_strings_valid(cap) ? fields : 0;
        text = next;
    }
}

static bool cap_agent_narrows(const char *current, const char *next)
{
    return *next && (!*current || strcmp(current, next) == 0);
}

static bool cap_narrow(struct rpc_http_cap *cap, const struct rpc_http_cap *limit,
                       unsigned fields)
{
    if ((fields & RPC_HTTP_CAP_MASK) && (limit->caps & ~cap->caps))
        return false;
    if ((fields & RPC_HTTP_CAP_EXP) && (limit->expires_at < 0 || limit->expires_at > cap->expires_at))
        return false;
    if ((fields & RPC_HTTP_CAP_AGENT) &&
        !cap_agent_narrows(cap->agent_id, limit->agent_id))
        return false;
    if ((fields & RPC_HTTP_CAP_PATH) &&
        !rpc_http_cap_path_matches(cap->path_prefix, limit->path_prefix))
        return false;
    if (fields & RPC_HTTP_CAP_MASK)
        cap->caps &= limit->caps;
    if (fields & RPC_HTTP_CAP_EXP)
        cap->expires_at = limit->expires_at;
    if (fields & RPC_HTTP_CAP_AGENT)
        memcpy(cap->agent_id, limit->agent_id, sizeof(cap->agent_id));
    if (fields & RPC_HTTP_CAP_PATH)
        memcpy(cap->path_prefix, limit->path_prefix, sizeof(cap->path_prefix));
    return true;
}

static bool cap_decode(const char *token, struct cap_chain *chain)
{
    if (!token || strnlen(token, RPC_HTTP_CAP_TOKEN_SIZE) >= RPC_HTTP_CAP_TOKEN_SIZE ||
        strncmp(token, CAP_PREFIX, sizeof(CAP_PREFIX) - 1) != 0)
        return false;
    const char *encoded = token + sizeof(CAP_PREFIX) - 1;
    const char *dot = strchr(encoded, '.');
    size_t len;
    if (!dot || !zcl_hex_decode_lower(dot + 1, chain->tag, sizeof(chain->tag)) ||
        !zbase64url_decode(encoded, (size_t)(dot - encoded),
                          (unsigned char *)chain->payload, sizeof(chain->payload) - 1, &len) ||
        memchr(chain->payload, '\0', len))
        return false;
    chain->payload[len] = '\0';
    return true;
}

static bool cap_segment(struct cap_chain *chain, const char *text, size_t len,
                        unsigned char *tag, bool base)
{
    char copy[CAP_PAYLOAD_SIZE];
    memcpy(copy, text, len);
    copy[len] = '\0';
    struct rpc_http_cap fields = {0};
    unsigned present = base && strncmp(copy, "v=1;", 4) != 0 ? 0 :
        cap_fields(copy + (base ? 4 : 0), &fields);
    bool ok = base ? present == CAP_ALL_FIELDS : present && cap_narrow(&chain->cap, &fields, present);
    if (ok && base)
        chain->cap = fields;
    if (ok && tag)
        cap_mac(tag, base ? root_key : tag, base, text, len);
    memory_cleanse(copy, sizeof(copy));
    return ok;
}

static bool cap_parse(struct cap_chain *chain, unsigned char *tag)
{
    const char *text = chain->payload;
    for (;;) {
        const char *end = strchr(text, '|');
        size_t len = end ? (size_t)(end - text) : strlen(text);
        if (chain->count > CAP_MAX_CAVEATS ||
            !cap_segment(chain, text, len, tag, chain->count == 0))
            return false;
        if (!end)
            return true;
        ++chain->count;
        text = end + 1;
    }
}

static bool cap_encode(const struct cap_chain *chain, char out[RPC_HTTP_CAP_TOKEN_SIZE])
{
    const size_t prefix = sizeof(CAP_PREFIX) - 1;
    memcpy(out, CAP_PREFIX, prefix);
    if (!zbase64url_encode((const unsigned char *)chain->payload, strlen(chain->payload),
                         out + prefix, RPC_HTTP_CAP_TOKEN_SIZE - prefix - 64))
        return false;
    size_t pos = strlen(out);
    while (out[pos - 1] == '=')
        --pos;
    out[pos++] = '.';
    zcl_hex_encode(chain->tag, sizeof(chain->tag), out + pos);
    return true;
}

bool rpc_http_cap_mint(const struct rpc_http_cap *cap, char out[RPC_HTTP_CAP_TOKEN_SIZE])
{
    if (!root_ready || (cap->caps & ~RPC_REST_ZCAP_CAPS) || cap->expires_at < 0 ||
        !cap_strings_valid(cap))
        return false;
    struct cap_chain chain = {0};
    int len = snprintf(chain.payload, sizeof(chain.payload),
        "v=1;caps=%" PRIx64 ";exp=%" PRId64 ";agent=%s;path=%s",
        cap->caps, cap->expires_at, cap->agent_id, cap->path_prefix);
    bool ok = len > 0 && (size_t)len < sizeof(chain.payload);
    if (ok) {
        cap_mac(chain.tag, root_key, true, chain.payload, (size_t)len);
        ok = cap_encode(&chain, out);
    }
    memory_cleanse(&chain, sizeof(chain));
    return ok;
}

static bool cap_append(struct cap_chain *chain, const struct rpc_http_cap *limit,
                       unsigned fields)
{
    char mask[17] = "", exp[21] = "";
    if (fields & RPC_HTTP_CAP_MASK)
        snprintf(mask, sizeof(mask), "%" PRIx64, limit->caps);
    if (fields & RPC_HTTP_CAP_EXP)
        snprintf(exp, sizeof(exp), "%" PRId64, limit->expires_at);
    const char *names[] = {"caps", "exp", "agent", "path"};
    const char *values[] = {mask, exp, limit->agent_id, limit->path_prefix};
    size_t len = strlen(chain->payload);
    char *segment = chain->payload + len + 1;
    size_t used = 0, capacity = sizeof(chain->payload) - len - 1;
    for (unsigned i = 0; i < 4; ++i) {
        if (!(fields & (1u << i)))
            continue;
        int n = snprintf(segment + used, capacity - used, "%s%s=%s",
                         used ? ";" : "", names[i], values[i]);
        if (n < 0 || (size_t)n >= capacity - used)
            return false;
        used += (size_t)n;
    }
    chain->payload[len] = '|';
    cap_mac(chain->tag, chain->tag, false, segment, used);
    return true;
}

bool rpc_http_cap_attenuate(const char *token, const struct rpc_http_cap *limits,
                           unsigned fields, char out[RPC_HTTP_CAP_TOKEN_SIZE])
{
    struct cap_chain chain = {0};
    bool ok = fields && !(fields & ~CAP_ALL_FIELDS) && cap_strings_valid(limits) &&
        cap_decode(token, &chain) && cap_parse(&chain, NULL) &&
        chain.count < CAP_MAX_CAVEATS && cap_narrow(&chain.cap, limits, fields) &&
        cap_append(&chain, limits, fields) && cap_encode(&chain, out);
    memory_cleanse(&chain, sizeof(chain));
    return ok;
}

bool rpc_http_cap_verify(const char *token, int64_t now, struct rpc_http_cap *cap)
{
    struct cap_chain chain = {0};
    unsigned char tag[32] = {0};
    bool ok = root_ready && cap_decode(token, &chain) && cap_parse(&chain, tag);
    unsigned diff = 0;
    for (size_t i = 0; i < sizeof(tag); ++i)
        diff |= tag[i] ^ chain.tag[i];
    ok = ok && diff == 0 && now >= 0 && now <= chain.cap.expires_at;
    if (ok) {
        chain.cap.caps &= RPC_REST_ZCAP_CAPS;
        *cap = chain.cap;
    }
    memory_cleanse(tag, sizeof(tag));
    memory_cleanse(&chain, sizeof(chain));
    return ok;
}
