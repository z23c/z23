/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Encode transport-neutral app offers and bind explicit route consent. */
#include "vcs/app_offer.h"
#include "json/json.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#include <stdio.h>
#include <string.h>

#define AOFF2_COUNT(a) (sizeof(a) / sizeof((a)[0]))

/* Shared DNS and package-name label grammar. */
static bool aoff2_label(const char *s, size_t n, size_t limit)
{
    if (!n || n > limit || s[0] == '-' || s[n - 1] == '-')
        return false;
    for (size_t i = 0; i < n; ++i)
        if ((s[i] < 'a' || s[i] > 'z') && (s[i] < '0' || s[i] > '9') && s[i] != '-')
            return false;
    return true;
}

static bool aoff2_name(const char *s)
{
    const char *slash = strchr(s, '/');
    if (!slash)
        return false;
    return aoff2_label(s, (size_t)(slash - s), VCS_PACKAGE_RELEASE_NAME_HALF_MAX)
        && aoff2_label(slash + 1, strlen(slash + 1),
                       VCS_PACKAGE_RELEASE_NAME_HALF_MAX);
}

static bool aoff2_port(const char *s, unsigned *port)
{
    size_t n = strlen(s);
    if (!n || n > 5)
        return false;
    unsigned value = 0;
    for (size_t i = 0; i < n; ++i) {
        if ((s[i] < '0' || s[i] > '9'))
            return false;
        value = 10u * value + (unsigned)(s[i] - '0');
    }
    *port = value;
    return value >= 1u && value <= 65535u;
}

/* Reserve numeric final labels for IP parsing. This excludes historical
 * inet_aton forms, including single integers, octal and hex components. */
static bool aoff2_numeric_tail(const char *s)
{
    if (s[0] == '0' && s[1] == 'x')
        return s[2] && strspn(s + 2, "0123456789abcdef") == strlen(s + 2);
    return strspn(s, "0123456789") == strlen(s);
}

static bool aoff2_dns(char *host)
{
    size_t n = strlen(host);
    if (!n || n > 253)
        return false;
    for (size_t i = 0; i < n; ++i)
        if (host[i] >= 'A' && host[i] <= 'Z')
            host[i] = (char)(host[i] + ('a' - 'A'));

    const char *label = host;
    const char *dot;
    while ((dot = strchr(label, '.')) != NULL) {
        if (!aoff2_label(label, (size_t)(dot - label), 63))
            return false;
        label = dot + 1;
    }
    return aoff2_label(label, strlen(label), 63)
        && strcmp(label, "onion") != 0 && !aoff2_numeric_tail(label);
}

/* Enforce decimal IPv4 dotted quad. An invalid numeric host also fails
 * the DNS final-label rule. */
static bool aoff2_host(char *host)
{
    struct in_addr ip;
    if (inet_pton(AF_INET, host, &ip) != 1)
        return aoff2_dns(host);
    char canonical[INET_ADDRSTRLEN];
    return inet_ntop(AF_INET, &ip, canonical, sizeof(canonical))
        && strcmp(host, canonical) == 0;
}

/* Render IPv6 ourselves so mapped addresses and zero-run ties have
 * identical wire spellings across host libraries. Use dotted decimal
 * for IPv4-mapped addresses and hexadecimal words everywhere else. */
static size_t aoff2_zero_run(const unsigned words[8], size_t *begin)
{
    size_t longest = 1;
    *begin = 8;
    for (size_t i = 0; i < 8;) {
        size_t start = i;
        while (i < 8 && !words[i])
            ++i;
        if (i - start > longest) {
            longest = i - start;
            *begin = start;
        }
        if (i < 8)
            ++i;
    }
    return longest;
}

static bool aoff2_ipv6(const char *s, char out[INET6_ADDRSTRLEN])
{
    struct in6_addr ip;
    if (strchr(s, '%') || inet_pton(AF_INET6, s, &ip) != 1)
        return false;
    const unsigned char *b = ip.s6_addr;
    static const unsigned char mapped[12] = { [10] = 255, [11] = 255 };
    if (memcmp(b, mapped, sizeof(mapped)) == 0) {
        int n = snprintf(out, INET6_ADDRSTRLEN, "::ffff:%u.%u.%u.%u",
                         (unsigned)b[12], (unsigned)b[13],
                         (unsigned)b[14], (unsigned)b[15]);
        return n > 0 && n < INET6_ADDRSTRLEN;
    }
    unsigned words[8];
    for (size_t i = 0; i < 8; ++i)
        words[i] = ((unsigned)b[2 * i] << 8) | b[2 * i + 1];
    size_t begin, used = 0;
    size_t run = aoff2_zero_run(words, &begin);
    for (size_t i = 0; i < 8;) {
        if (i == begin) {
            out[used++] = ':';
            out[used++] = ':';
            i += run;
            continue;
        }
        if (used && out[used - 1] != ':')
            out[used++] = ':';
        int n = snprintf(out + used, INET6_ADDRSTRLEN - used, "%x", words[i++]);
        if (n <= 0 || (size_t)n >= INET6_ADDRSTRLEN - used)
            return false;
        used += (size_t)n;
    }
    out[used] = '\0';
    return true;
}

static bool aoff2_render_tcp(char *input, char *out, size_t cap)
{
    char *colon = strrchr(input, ':');
    unsigned port;
    if (!colon || !aoff2_port(colon + 1, &port))
        return false;
    *colon = '\0';
    int n;
    if (input[0] == '[') {
        size_t len = strlen(input);
        char ip[INET6_ADDRSTRLEN];
        if (len < 3 || input[len - 1] != ']')
            return false;
        input[len - 1] = '\0';
        if (!aoff2_ipv6(input + 1, ip))
            return false;
        n = snprintf(out, cap, "[%s]:%u", ip, port);
    } else {
        if (!aoff2_host(input))
            return false;
        n = snprintf(out, cap, "%s:%u", input, port);
    }
    return n > 0 && (size_t)n < cap;
}

bool vcs_app_tcp_endpoint_v2(const char *text, size_t len, char *out, size_t cap)
{
    char input[ZCL_APP_OFFER_V2_ENDPOINT_MAX + 1u];
    if (!out || !cap)
        return false;
    if (text && len && len < sizeof(input) && !memchr(text, 0, len)) {
        memcpy(input, text, len);
        input[len] = '\0';
        if (aoff2_render_tcp(input, out, cap))
            return true;
    }
    out[0] = '\0';
    return false;
}

#define AOFF2_TERMINATED(member) (memchr((member), 0, sizeof(member)) != NULL)

bool vcs_app_route_valid_v2(const struct zcl_app_offer_route_v2 *r)
{
    if (!r || !AOFF2_TERMINATED(r->transport) ||
        !AOFF2_TERMINATED(r->endpoint) || !AOFF2_TERMINATED(r->peer_identity))
        return false;
    if (strcmp(r->transport, "tor") == 0) {
        const char *port = strchr(r->endpoint, ':');
        return !r->peer_identity[0] && vcs_app_offer_peer_is_onion(r->endpoint)
            && (!port || port[1] != '0');
    }
    char canonical[sizeof(r->endpoint)];
    return strcmp(r->transport, "tcp") == 0
        && vcs_app_offer_hex_valid(r->peer_identity, 32)
        && vcs_app_tcp_endpoint_v2(r->endpoint, strlen(r->endpoint),
                                   canonical, sizeof(canonical))
        && strcmp(canonical, r->endpoint) == 0;
}

#define AOFF2_HEX(member, bytes) \
    (AOFF2_TERMINATED(member) && vcs_app_offer_hex_valid((member), (bytes)))

static bool aoff2_package(const struct zcl_app_offer_v2 *o)
{
    return AOFF2_TERMINATED(o->name) && aoff2_name(o->name)
        && AOFF2_HEX(o->root, 32) && AOFF2_HEX(o->publisher, 33)
        && AOFF2_HEX(o->carrier, 32) && AOFF2_HEX(o->sha256, 32);
}

bool zcl_app_offer_valid_v2(const struct zcl_app_offer_v2 *o)
{
    return o && o->size >= 1 && o->size <= (int64_t)ZCL_APP_OFFER_SIZE_MAX
        && aoff2_package(o) && vcs_app_route_valid_v2(&o->route);
}

bool zcl_app_offer_format_v2(const struct zcl_app_offer_v2 *o,
                             char *out, size_t cap)
{
    if (!out || !cap)
        return false;
    out[0] = '\0';
    if (!zcl_app_offer_valid_v2(o))
        return false;
    /* Every interpolated string has a restricted ASCII grammar. */
    int n = snprintf(out, cap,
        "{\"schema\":\"" ZCL_APP_OFFER_V2_SCHEMA "\",\"name\":\"%s\","
        "\"root\":\"%s\",\"publisher\":\"%s\",\"carrier\":\"%s\","
        "\"sha256\":\"%s\",\"size\":%lld,\"transport\":\"%s\","
        "\"endpoint\":\"%s\",\"peer_identity\":\"%s\"}",
        o->name, o->root, o->publisher, o->carrier, o->sha256,
        (long long)o->size, o->route.transport, o->route.endpoint,
        o->route.peer_identity);
    if (n > 0 && (size_t)n < cap && (size_t)n <= ZCL_APP_OFFER_TEXT_MAX)
        return true;
    out[0] = '\0';
    return false;
}

struct aoff2_slot {
    const char *key;
    char *dst;
    size_t capacity;
};

static bool aoff2_decode_string(const struct json_value *v,
                                const struct aoff2_slot *slot)
{
    if (v->type != JSON_STR)
        return false;
    const char *s = json_get_str(v);
    if (!s)
        return false;
    size_t len = strlen(s);
    if (len >= slot->capacity)
        return false;
    memcpy(slot->dst, s, len + 1);
    return true;
}

/* The JSON reader retains repeated members. Check cardinality AND consume
 * each required key once, irrespective of member order. */
static bool aoff2_members(const struct json_value *doc, struct zcl_app_offer_v2 *o)
{
    char schema[sizeof(ZCL_APP_OFFER_V2_SCHEMA)];
#define AOFF2_SLOT(key, member) {key, member, sizeof(member)}
    const struct aoff2_slot slots[] = {
        AOFF2_SLOT("schema", schema), AOFF2_SLOT("name", o->name),
        AOFF2_SLOT("root", o->root), AOFF2_SLOT("publisher", o->publisher),
        AOFF2_SLOT("carrier", o->carrier), AOFF2_SLOT("sha256", o->sha256),
        AOFF2_SLOT("transport", o->route.transport),
        AOFF2_SLOT("endpoint", o->route.endpoint),
        AOFF2_SLOT("peer_identity", o->route.peer_identity)
    };
#undef AOFF2_SLOT
    if (doc->type != JSON_OBJ || doc->num_children != AOFF2_COUNT(slots) + 1)
        return false;
    const struct json_value *size = json_get(doc, "size");
    if (!size || size->type != JSON_INT)
        return false;
    o->size = json_get_int(size);
    for (size_t i = 0; i < AOFF2_COUNT(slots); ++i) {
        const struct json_value *v = json_get(doc, slots[i].key);
        if (!v || !aoff2_decode_string(v, &slots[i]))
            return false;
    }
    return strcmp(schema, ZCL_APP_OFFER_V2_SCHEMA) == 0;
}

bool zcl_app_offer_parse_v2(const char *text, size_t len,
                            struct zcl_app_offer_v2 *offer)
{
    if (!offer)
        return false;
    memset(offer, 0, sizeof(*offer));
    if (!text || !len || len > ZCL_APP_OFFER_TEXT_MAX || memchr(text, 0, len))
        return false;
    struct zcl_app_offer_v2 parsed = {0};
    struct json_value doc;
    bool ok = json_read(&doc, text, len) && aoff2_members(&doc, &parsed)
        && zcl_app_offer_valid_v2(&parsed);
    json_free(&doc);
    if (ok)
        *offer = parsed;
    return ok;
}

bool vcs_app_publish_plan_v2(const char *copy, const char *datadir,
                             const char *path, const char *share_plan,
                             const struct zcl_app_offer_route_v2 *route,
                             uint8_t out[32])
{
    if (!out)
        return false;
    memset(out, 0, 32);
    if (!copy || !copy[0] || !datadir || !datadir[0] || !path || !path[0]
        || !vcs_app_offer_hex_valid(share_plan, 32) || !vcs_app_route_valid_v2(route))
        return false;
    const char *parts[] = {
        copy, datadir, path, share_plan, ZCL_APP_OFFER_V2_SCHEMA,
        route->transport, route->endpoint, route->peer_identity,
        "publish-signed-offer-v2"
    };
    vcs_app_plan_hash("zcl.app_publish.plan.v2", parts, AOFF2_COUNT(parts), out);
    return true;
}

static bool aoff2_get_plan_impl(const char *domain, const char *purpose,
                                const struct zcl_app_offer_v2 *offer,
                                const char *post_id, const char *post_host,
                                const char *receive_plan, const char *datadir,
                                const char *token, uint8_t out[32])
{
    if (!out)
        return false;
    memset(out, 0, 32);
    char wire[ZCL_APP_OFFER_TEXT_MAX + 1u];
    if (!vcs_app_offer_hex_valid(post_id, 32) || !vcs_app_offer_hex_valid(post_host, 32)
        || !vcs_app_offer_hex_valid(receive_plan, 32) || !datadir || !datadir[0]
        || !vcs_app_offer_hex_valid(token, 16)
        || !zcl_app_offer_format_v2(offer, wire, sizeof(wire)))
        return false;
    const char *parts[] = {
        post_id, post_host, wire, receive_plan, datadir, token,
        "public-rebuild-report-v1", purpose
    };
    vcs_app_plan_hash(domain, parts, AOFF2_COUNT(parts), out);
    return true;
}

bool vcs_app_get_plan_v3(const struct zcl_app_offer_v2 *offer,
                         const char *post_id, const char *post_host,
                         const char *receive_plan, const char *datadir,
                         const char *token, uint8_t out[32])
{
    return aoff2_get_plan_impl("zcl.app_get.plan.v3",
                               "receive-and-pin-locally-v1", offer, post_id,
                               post_host, receive_plan, datadir, token, out);
}

bool vcs_app_get_recurring_plan_v2(const struct zcl_app_offer_v2 *offer,
                                   const char *post_id, const char *post_host,
                                   const char *receive_plan, const char *datadir,
                                   const char *token, uint8_t out[32])
{
    return aoff2_get_plan_impl("zcl.app_get.plan.v4",
                               "pin-and-recurring-public-host-v2", offer,
                               post_id, post_host, receive_plan, datadir,
                               token, out);
}
