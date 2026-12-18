/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Pin legacy offer bytes, canonical v2 routes, the z23://app/offer
 * QR URI codec, app.get URI intake and consent hashes. */
#include "command/native_app_offer.h"
#include "json/json.h"
#include "net/acme_b64url.h"
#include "platform/private_directory.h"
#include "platform/temp_directory.h"
#include "vcs/app_offer.h"
#include <stdio.h>
#include <string.h>

#define AOFF2_A16 "aaaaaaaaaaaaaaaa"
#define AOFF2_B16 "bbbbbbbbbbbbbbbb"
#define AOFF2_HASH AOFF2_A16 AOFF2_A16 AOFF2_A16 AOFF2_A16
#define AOFF2_PUB AOFF2_B16 AOFF2_B16 AOFF2_B16 AOFF2_B16 "bb"
#define AOFF2_TOKEN "cccccccccccccccccccccccccccccccc"
#define AOFF2_ONION AOFF2_A16 AOFF2_A16 AOFF2_A16 "aaaaaaaa.onion"
#define AOFF2_COMMON \
    "\"name\":\"org/pkg\",\"root\":\"" AOFF2_HASH "\",\"publisher\":\"" \
    AOFF2_PUB "\",\"carrier\":\"" AOFF2_HASH "\",\"sha256\":\"" AOFF2_HASH "\""
#define AOFF2_TCP \
    "\"transport\":\"tcp\",\"endpoint\":\"host:80\",\"peer_identity\":\"" AOFF2_HASH "\""
#define AOFF2_SCHEMA "\"schema\":\"zcl.app_offer.v2\""
#define AOFF2_PREFIX "{" AOFF2_SCHEMA "," AOFF2_COMMON ","
#define AOFF2_WIRE AOFF2_PREFIX "\"size\":1," AOFF2_TCP "}"
#define AOFF2_OLD "{\"schema\":\"zcl.app_offer.v1\"," AOFF2_COMMON \
                  ",\"size\":1,\"onion\":\"" AOFF2_ONION "\"}"

#define AOFF2_CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "app offer v2 line %d: %s\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

#define AOFF2_CLEANUP_CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "app offer v2 line %d: %s\n", __LINE__, #condition); \
        goto cleanup; \
    } \
} while (0)

static bool aoff2_digest_is(const uint8_t digest[32], const char *hex)
{
    static const char digits[] = "0123456789abcdef";
    char actual[65];
    for (size_t i = 0; i < 32; ++i) {
        actual[2 * i] = digits[digest[i] >> 4];
        actual[2 * i + 1] = digits[digest[i] & 15];
    }
    actual[64] = '\0';
    return strcmp(actual, hex) == 0;
}

static int aoff2_legacy_tests(void)
{
    struct zcl_app_offer old;
    struct zcl_app_offer_v2 newer;
    char wire[sizeof(AOFF2_OLD)];
    uint8_t digest[32];
    AOFF2_CHECK(zcl_app_offer_parse(AOFF2_OLD, sizeof(AOFF2_OLD) - 1, &old));
    AOFF2_CHECK(zcl_app_offer_format(&old, wire, sizeof(wire)));
    AOFF2_CHECK(memcmp(wire, AOFF2_OLD, sizeof(wire)) == 0);
    AOFF2_CHECK(vcs_app_get_recurring_plan(&old, AOFF2_HASH, AOFF2_HASH,
                  AOFF2_HASH, "/d", AOFF2_TOKEN, digest));
    AOFF2_CHECK(aoff2_digest_is(digest,
        "7373230d8ec91f5d2c737e8ab36fadb3bd04deb3d970d427c642504a3a887a5b"));
    const char *parts[] = {"pkg", "/d", "/s", AOFF2_HASH, AOFF2_ONION};
    vcs_app_plan_hash("zcl.app_publish.plan.v1", parts, 5, digest);
    AOFF2_CHECK(aoff2_digest_is(digest,
        "865dbddc0bd39de5d819cecc9c9d22e406a03ab9d9757371f3123e31250cd26e"));
    AOFF2_CHECK(!zcl_app_offer_parse(AOFF2_WIRE, sizeof(AOFF2_WIRE) - 1, &old));
    AOFF2_CHECK(!zcl_app_offer_parse_v2(AOFF2_OLD, sizeof(AOFF2_OLD) - 1, &newer));
    return 0;
}

static int aoff2_round_trip_tests(void)
{
    static const char reordered[] =
        "{" AOFF2_TCP "," AOFF2_COMMON ",\"size\":1," AOFF2_SCHEMA "}";
    static const char tor[] = AOFF2_PREFIX "\"size\":1,\"transport\":\"tor\","
        "\"endpoint\":\"" AOFF2_ONION ":65535\",\"peer_identity\":\"\"}";
    struct zcl_app_offer_v2 offer;
    char wire[ZCL_APP_OFFER_TEXT_MAX + 1u];
    AOFF2_CHECK(zcl_app_offer_parse_v2(reordered, sizeof(reordered) - 1, &offer));
    AOFF2_CHECK(zcl_app_offer_format_v2(&offer, wire, sizeof(AOFF2_WIRE)));
    AOFF2_CHECK(strcmp(wire, AOFF2_WIRE) == 0);
    AOFF2_CHECK(!zcl_app_offer_format_v2(&offer, wire, sizeof(AOFF2_WIRE) - 1));
    AOFF2_CHECK(wire[0] == 0);
    AOFF2_CHECK(zcl_app_offer_parse_v2(tor, sizeof(tor) - 1, &offer));
    AOFF2_CHECK(zcl_app_offer_format_v2(&offer, wire, sizeof(wire)));
    AOFF2_CHECK(strcmp(wire, tor) == 0);
    struct zcl_app_offer_row row;
    AOFF2_CHECK(zcl_app_offer_parse_row(&row, AOFF2_WIRE, sizeof(AOFF2_WIRE) - 1));
    AOFF2_CHECK(row.has_v2 && !row.offer.onion[0]);
    AOFF2_CHECK(!strcmp(row.offer.root, row.offer_v2.root));
    AOFF2_CHECK(!strcmp(row.offer_v2.route.transport, "tcp"));
    AOFF2_CHECK(zcl_app_offer_parse_row(&row, tor, sizeof(tor) - 1));
    AOFF2_CHECK(row.has_v2 && !strcmp(row.offer.onion, row.offer_v2.route.endpoint));
    AOFF2_CHECK(zcl_app_offer_parse_row(&row, AOFF2_OLD, sizeof(AOFF2_OLD) - 1));
    AOFF2_CHECK(!row.has_v2);
    offer.route.peer_identity[0] = 'a';
    AOFF2_CHECK(!zcl_app_offer_valid_v2(&offer));
    return 0;
}

static int aoff2_bad_wire_tests(void)
{
    static const char *const bad[] = {
        AOFF2_PREFIX "\"size\":1," AOFF2_TCP ",\"extra\":1}",
        AOFF2_PREFIX "\"size\":1,\"size\":2," AOFF2_TCP "}",
        AOFF2_PREFIX "\"size\":1,\"transport\":\"tcp\",\"endpoint\":\"host:80\","
                     "\"endpoint\":\"other:80\"}",
        AOFF2_PREFIX "\"size\":\"1\"," AOFF2_TCP "}",
        AOFF2_PREFIX "\"size\":1.0," AOFF2_TCP "}",
        AOFF2_PREFIX "\"size\":5242881," AOFF2_TCP "}",
        AOFF2_PREFIX AOFF2_TCP "}",
        AOFF2_PREFIX "\"size\":1," AOFF2_TCP ",\"onion\":\"" AOFF2_ONION "\"}",
        AOFF2_PREFIX "\"size\":1,\"transport\":\"tcp\",\"endpoint\":\"h\\u0000:1\","
                     "\"peer_identity\":\"" AOFF2_HASH "\"}",
        AOFF2_PREFIX "\"size\":1,\"transport\":\"tcp\",\"endpoint\":\"host:80\","
                     "\"peer_identity\":\"\"}",
        AOFF2_PREFIX "\"size\":1,\"transport\":\"tcp\",\"endpoint\":\"Host:80\","
                     "\"peer_identity\":\"" AOFF2_HASH "\"}"
    };
    struct zcl_app_offer_v2 offer;
    unsigned char zero[sizeof(offer)] = {0};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        memset(&offer, 0xa5, sizeof(offer));
        AOFF2_CHECK(!zcl_app_offer_parse_v2(bad[i], strlen(bad[i]), &offer));
        AOFF2_CHECK(memcmp(&offer, zero, sizeof(offer)) == 0);
    }
    static const char nul[] = AOFF2_WIRE "\0ignored";
    AOFF2_CHECK(!zcl_app_offer_parse_v2(nul, sizeof(nul) - 1, &offer));
    AOFF2_CHECK(memcmp(&offer, zero, sizeof(offer)) == 0);
    return 0;
}

static int aoff2_endpoint_tests(void)
{
    static const char *const bad[] = {
        "127.1:80", "0177.0.0.1:80", "0x7f000001:80", "256.0.0.1:80",
        "::1:80", "[fe80::1%eth0]:80", "h.onion:80", "H.ONION.:80",
        "host.:80", "-h:80", "h-:80", "a..b:80", "https://h:80",
        "user@h:80", "h:80/x", "h :80", "h:80\n", "h:+80", "h:0", "h:65536"
    };
    static const struct { const char *input, *canonical; } good[] = {
        {"Example.COM:00080", "example.com:80"},
        {"127.0.0.1:1", "127.0.0.1:1"},
        {"[2001:0DB8:0:0:1:0:0:1]:65535", "[2001:db8::1:0:0:1]:65535"},
        {"[0:0:0:0:0:0:0:0]:1", "[::]:1"},
        {"[::ffff:c000:201]:443", "[::ffff:192.0.2.1]:443"}
    };
    char out[ZCL_APP_OFFER_V2_ENDPOINT_MAX + 1u];
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        AOFF2_CHECK(!vcs_app_tcp_endpoint_v2(bad[i], strlen(bad[i]), out, sizeof(out)));
        AOFF2_CHECK(out[0] == 0);
    }
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); ++i) {
        AOFF2_CHECK(vcs_app_tcp_endpoint_v2(good[i].input, strlen(good[i].input),
                                           out, sizeof(out)));
        AOFF2_CHECK(strcmp(out, good[i].canonical) == 0);
    }
    return 0;
}

static bool aoff2_test_plans(const struct zcl_app_offer_v2 *o,
                             uint8_t publish[32], uint8_t get[32])
{
    return vcs_app_publish_plan_v2("pkg", "/d", "/s", AOFF2_HASH,
                                   &o->route, publish)
        && vcs_app_get_plan_v3(o, AOFF2_HASH, AOFF2_HASH, AOFF2_HASH,
                               "/d", AOFF2_TOKEN, get);
}

static int aoff2_mutation_tests(void)
{
    struct zcl_app_offer_v2 o;
    uint8_t publish[32], get[32], p[32], g[32];
    AOFF2_CHECK(zcl_app_offer_parse_v2(AOFF2_WIRE, sizeof(AOFF2_WIRE) - 1, &o));
    AOFF2_CHECK(aoff2_test_plans(&o, publish, get));
    AOFF2_CHECK(aoff2_digest_is(publish,
        "d874edf786b8fc826794e59598721ba70ee5092b8cfb22e08f3840441f570b51"));
    AOFF2_CHECK(aoff2_digest_is(get,
        "1b6fa129bea861c4c19e2d08a8427dd285e5660d06a472085e7b0de3938a492d"));

    char *fields[] = {o.name, o.root, o.publisher, o.carrier, o.sha256,
                      o.route.endpoint, o.route.peer_identity};
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        char saved = *fields[i];
        *fields[i] = 'd';
        AOFF2_CHECK(aoff2_test_plans(&o, p, g));
        AOFF2_CHECK(memcmp(g, get, 32) != 0);
        AOFF2_CHECK((memcmp(p, publish, 32) != 0) == (i >= 5));
        *fields[i] = saved;
    }
    ++o.size;
    AOFF2_CHECK(aoff2_test_plans(&o, p, g));
    AOFF2_CHECK(memcmp(g, get, 32) != 0);
    uint8_t rec[32], rec2[32];
    AOFF2_CHECK(vcs_app_get_recurring_plan_v2(&o, AOFF2_HASH, AOFF2_HASH,
        AOFF2_HASH, "/d", AOFF2_TOKEN, rec));
    AOFF2_CHECK(memcmp(rec, g, 32) != 0);
    --o.size;
    AOFF2_CHECK(vcs_app_get_recurring_plan_v2(&o, AOFF2_HASH, AOFF2_HASH,
        AOFF2_HASH, "/d", AOFF2_TOKEN, rec2));
    AOFF2_CHECK(memcmp(rec2, rec, 32) != 0);
    AOFF2_CHECK(memcmp(rec2, get, 32) != 0);
    return 0;
}

static int aoff2_bounds_tests(void)
{
    struct zcl_app_offer_v2 o;
    AOFF2_CHECK(zcl_app_offer_parse_v2(AOFF2_WIRE, sizeof(AOFF2_WIRE) - 1, &o));
    o.route.peer_identity[0] = 'A';
    AOFF2_CHECK(!vcs_app_route_valid_v2(&o.route));
    AOFF2_CHECK(!zcl_app_offer_valid_v2(&o));
    memset(o.route.peer_identity, 'a', sizeof(o.route.peer_identity));
    AOFF2_CHECK(!zcl_app_offer_valid_v2(&o));
    o.route.peer_identity[64] = 0;
    memset(o.name, 'a', sizeof(o.name));
    AOFF2_CHECK(!zcl_app_offer_valid_v2(&o));

    char endpoint[ZCL_APP_OFFER_V2_ENDPOINT_MAX + 1u];
    memset(endpoint, 'a', 253);
    endpoint[63] = endpoint[127] = endpoint[191] = '.';
    memcpy(endpoint + 253, ":65535", 7);
    AOFF2_CHECK(vcs_app_tcp_endpoint_v2(endpoint, 259, endpoint, sizeof(endpoint)));
    endpoint[63] = 'a';
    AOFF2_CHECK(!vcs_app_tcp_endpoint_v2(endpoint, 259, endpoint, sizeof(endpoint)));
    AOFF2_CHECK(endpoint[0] == 0);
    return 0;
}

static int aoff2_legacy_bounds_tests(void)
{
    struct zcl_app_offer good;
    AOFF2_CHECK(zcl_app_offer_parse(AOFF2_OLD, sizeof(AOFF2_OLD) - 1, &good));
    struct { size_t offset, size; } fields[] = {
#define AOFF2_FIELD(f) {offsetof(struct zcl_app_offer, f), sizeof(good.f)}
        AOFF2_FIELD(name), AOFF2_FIELD(root), AOFF2_FIELD(publisher),
        AOFF2_FIELD(carrier), AOFF2_FIELD(sha256),
        /* Poison trailing padding too so ASan detects a scan past onion. */
        {offsetof(struct zcl_app_offer, onion),
         sizeof(good) - offsetof(struct zcl_app_offer, onion)}
#undef AOFF2_FIELD
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        struct zcl_app_offer bad = good;
        memset((unsigned char *)&bad + fields[i].offset, 'a', fields[i].size);
        char wire[ZCL_APP_OFFER_TEXT_MAX + 1u];
        AOFF2_CHECK(!zcl_app_offer_valid(&bad));
        AOFF2_CHECK(!zcl_app_offer_format(&bad, wire, sizeof(wire)));
        AOFF2_CHECK(wire[0] == 0);
    }
    return 0;
}

static int aoff2_uri_tests(void)
{
    /* AOFF2_OLD is 436 bytes: 436 % 3 == 1, so its base64url payload is
     * 582 chars ending in one two-character group (582 % 4 == 2) whose
     * second character carries two data bits and four pad bits. */
    static const char *const bad[] = {
        "z23://app/offer?offer",
        "z23://app/offer?offers=ew",
        "z23://App/offer?offer=ew",
        "z23://app/offers?offer=ew",
        "z23://apps/offer?offer=ew",
        "https://app/offer?offer=ew",
        " z23://app/offer?offer=ew",
        "z23://app/offer?offer=ew ",
        "z23://app/offer?offer=ew\t",
        "z23://app/offer?offer=ew\n",
        "z23://app/offer?offer=ew&foo=bar",
        "z23://app/offer?offer=ew&",
        "z23://app/offer?offer=ew#x",
        "z23://app/offer?offer=ew%",
        "z23://app/offer?offer=ew+",
        "z23://app/offer?offer=ew/",
        "z23://app/offer?offer=",      /* empty payload */
        "z23://app/offer?offer=A",     /* 1 mod 4: no whole byte */
        "z23://app/offer?offer=ewA",   /* "{\0": NUL inside the payload */
        "z23://app/offer?offer=AAAA",  /* three NUL bytes */
        "z23://app/offer?offer=ew",    /* "{": not a valid offer */
        "z23://app/offer?offer=e30",   /* "{}": not a valid offer */
        AOFF2_OLD                      /* a raw offer is not a URI */
    };
    static const char reordered[] =
        "{\"schema\":\"zcl.app_offer.v1\",\"root\":\"" AOFF2_HASH
        "\",\"name\":\"org/pkg\",\"publisher\":\"" AOFF2_PUB
        "\",\"carrier\":\"" AOFF2_HASH "\",\"sha256\":\"" AOFF2_HASH
        "\",\"size\":1,\"onion\":\"" AOFF2_ONION "\"}";
    static const char nul_input[] = "z23://app/offer?offer=ew\0junk";
    const size_t prefix_len = sizeof(ZCL_APP_OFFER_URI_PREFIX) - 1u;
    const size_t old_len = sizeof(AOFF2_OLD) - 1u;
    const size_t payload_len = (old_len * 4u + 2u) / 3u;
    char uri[ZCL_APP_OFFER_URI_MAX];
    char scratch[ZCL_APP_OFFER_URI_MAX + 1u];
    char text[ZCL_APP_OFFER_TEXT_MAX + 1u];
    struct zcl_app_offer direct, via;
    unsigned char zero[sizeof(via)] = {0};

    /* Round trip: format -> unwrap -> the exact original offer text. */
    AOFF2_CHECK(zcl_app_offer_uri_format(AOFF2_OLD, uri, sizeof(uri)));
    AOFF2_CHECK(strlen(uri) == prefix_len + payload_len);
    AOFF2_CHECK(strncmp(uri, ZCL_APP_OFFER_URI_PREFIX, prefix_len) == 0);
    AOFF2_CHECK(strpbrk(uri + prefix_len, "=&# \t\n") == NULL);
    AOFF2_CHECK(zcl_app_offer_uri_unwrap(uri, text, sizeof(text)));
    AOFF2_CHECK(strcmp(text, AOFF2_OLD) == 0);

    /* The same struct, parsed from raw text or from the wrapped URI. */
    AOFF2_CHECK(zcl_app_offer_parse(AOFF2_OLD, old_len, &direct));
    AOFF2_CHECK(zcl_app_offer_parse_text_or_uri(AOFF2_OLD, old_len, &via));
    AOFF2_CHECK(memcmp(&direct, &via, sizeof(direct)) == 0);
    AOFF2_CHECK(zcl_app_offer_parse_text_or_uri(uri, strlen(uri), &via));
    AOFF2_CHECK(memcmp(&direct, &via, sizeof(direct)) == 0);
    AOFF2_CHECK(via.size == 1);
    AOFF2_CHECK(strcmp(via.name, "org/pkg") == 0);

    /* Strict refusals, each leaving out[0] cleared. */
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        text[0] = 'X';
        AOFF2_CHECK(!zcl_app_offer_uri_unwrap(bad[i], text, sizeof(text)));
        AOFF2_CHECK(text[0] == 0);
    }
    AOFF2_CHECK(!zcl_app_offer_uri_unwrap(NULL, text, sizeof(text)));
    AOFF2_CHECK(!zcl_app_offer_uri_unwrap(uri, NULL, sizeof(text)));
    AOFF2_CHECK(!zcl_app_offer_uri_unwrap(uri, text, 0));

    /* '=' padding is refused, even in the standard padded spelling. */
    AOFF2_CHECK(snprintf(scratch, sizeof(scratch), "%s==", uri) > 0);
    AOFF2_CHECK(!zcl_app_offer_uri_unwrap(scratch, text, sizeof(text)));
    AOFF2_CHECK(text[0] == 0);

    /* Non-canonical trailing bits: flip only the pad bits of the final
     * two-character group, so a lenient decoder would still read the exact
     * same valid offer and only the strict rule can refuse it. */
    AOFF2_CHECK(payload_len % 4u == 2u);
    memcpy(scratch, uri, strlen(uri) + 1u);
    AOFF2_CHECK(scratch[strlen(scratch) - 1u] == 'Q');
    scratch[strlen(scratch) - 1u] = 'R';
    AOFF2_CHECK(!zcl_app_offer_uri_unwrap(scratch, text, sizeof(text)));
    AOFF2_CHECK(text[0] == 0);

    /* A payload longer than any encodable offer is refused. */
    memcpy(scratch, ZCL_APP_OFFER_URI_PREFIX, prefix_len);
    memset(scratch + prefix_len, 'A',
           (ZCL_APP_OFFER_TEXT_MAX * 4u + 2u) / 3u + 1u);
    scratch[prefix_len + (ZCL_APP_OFFER_TEXT_MAX * 4u + 2u) / 3u + 1u] = '\0';
    AOFF2_CHECK(!zcl_app_offer_uri_unwrap(scratch, text, sizeof(text)));

    /* Buffer bounds: one byte short is a refusal, exact fit is not. */
    AOFF2_CHECK(!zcl_app_offer_uri_unwrap(uri, text, old_len));
    AOFF2_CHECK(zcl_app_offer_uri_unwrap(uri, text, old_len + 1u));
    AOFF2_CHECK(strcmp(text, AOFF2_OLD) == 0);
    AOFF2_CHECK(!zcl_app_offer_uri_format(AOFF2_OLD, scratch, strlen(uri)));
    AOFF2_CHECK(zcl_app_offer_uri_format(AOFF2_OLD, scratch,
                                         strlen(uri) + 1u));
    AOFF2_CHECK(strcmp(scratch, uri) == 0);

    /* format refuses NULL, empty, invalid and non-canonical offers. */
    AOFF2_CHECK(!zcl_app_offer_uri_format(NULL, scratch, sizeof(scratch)));
    AOFF2_CHECK(!zcl_app_offer_uri_format("", scratch, sizeof(scratch)));
    AOFF2_CHECK(!zcl_app_offer_uri_format("{}", scratch, sizeof(scratch)));
    AOFF2_CHECK(!zcl_app_offer_uri_format(AOFF2_WIRE, scratch, sizeof(scratch)));
    AOFF2_CHECK(!zcl_app_offer_uri_format(AOFF2_OLD, NULL, sizeof(scratch)));
    AOFF2_CHECK(!zcl_app_offer_uri_format(AOFF2_OLD, scratch, 0));
    AOFF2_CHECK(scratch[0] == 0);
    /* A reordered offer parses but is not the canonical spelling. */
    AOFF2_CHECK(zcl_app_offer_parse(reordered, sizeof(reordered) - 1u, &via));
    AOFF2_CHECK(!zcl_app_offer_uri_format(reordered, scratch, sizeof(scratch)));
    AOFF2_CHECK(scratch[0] == 0);

    /* text_or_uri: raw text, valid URIs, and refusals with a zeroed offer. */
    AOFF2_CHECK(!zcl_app_offer_parse_text_or_uri(nul_input,
                  sizeof(nul_input) - 1u, &via));
    AOFF2_CHECK(memcmp(&via, zero, sizeof(via)) == 0);
    AOFF2_CHECK(!zcl_app_offer_parse_text_or_uri(NULL, 0, &via));
    AOFF2_CHECK(!zcl_app_offer_parse_text_or_uri(AOFF2_OLD, 0, &via));
    AOFF2_CHECK(!zcl_app_offer_parse_text_or_uri("z23://app/offer?offer=ew",
                  strlen("z23://app/offer?offer=ew"), &via));
    AOFF2_CHECK(!zcl_app_offer_parse_text_or_uri(AOFF2_WIRE,
                  sizeof(AOFF2_WIRE) - 1u, &via));
    AOFF2_CHECK(snprintf(scratch, sizeof(scratch), "%s=", uri) > 0);
    AOFF2_CHECK(!zcl_app_offer_parse_text_or_uri(scratch, strlen(scratch), &via));
    AOFF2_CHECK(memcmp(&via, zero, sizeof(via)) == 0);
    return 0;
}

static int aoff2_uri_canon_and_overlap_tests(void)
{
    static const char reordered[] =
        "{\"schema\":\"zcl.app_offer.v1\",\"root\":\"" AOFF2_HASH
        "\",\"name\":\"org/pkg\",\"publisher\":\"" AOFF2_PUB
        "\",\"carrier\":\"" AOFF2_HASH "\",\"sha256\":\"" AOFF2_HASH
        "\",\"size\":1,\"onion\":\"" AOFF2_ONION "\"}";
    char buf[ZCL_APP_OFFER_URI_MAX + 64u];
    char out[ZCL_APP_OFFER_TEXT_MAX + 1u];
    size_t prefix_len = sizeof(ZCL_APP_OFFER_URI_PREFIX) - 1u;
    /* Non-canonical (reordered) offer wrapped as base64url must be refused. */
    memcpy(buf, ZCL_APP_OFFER_URI_PREFIX, prefix_len);
    AOFF2_CHECK(acme_b64url_encode(reordered, sizeof(reordered) - 1u,
                                   buf + prefix_len,
                                   sizeof(buf) - prefix_len) > 0);
    AOFF2_CHECK(!zcl_app_offer_uri_unwrap(buf, out, sizeof(out)));
    AOFF2_CHECK(out[0] == 0);
    /* In-place overlapping format and unwrap (out == in) round-trip cleanly. */
    AOFF2_CHECK(snprintf(buf, sizeof(buf), "%s", AOFF2_OLD) > 0);
    AOFF2_CHECK(zcl_app_offer_uri_format(buf, buf, sizeof(buf)));
    AOFF2_CHECK(strncmp(buf, ZCL_APP_OFFER_URI_PREFIX, prefix_len) == 0);
    AOFF2_CHECK(zcl_app_offer_uri_unwrap(buf, buf, sizeof(buf)));
    AOFF2_CHECK(strcmp(buf, AOFF2_OLD) == 0);
    return 0;
}

extern void zcl_native_handle_app_get(const struct zcl_command_request *,
                                      struct zcl_command_reply *);
extern void zcl_native_handle_app_get_readonly(const struct zcl_command_request *,
                                               struct zcl_command_reply *);
extern void zcl_test_app_get_plan_hook(bool (*)(const struct zcl_app_offer_row *,
    const char *, const struct json_value *, const char *, int64_t,
    struct zcl_command_reply *));
extern void zcl_test_app_get_rows_hook(bool (*)(struct zcl_app_offer_row *, size_t *));

static unsigned aoff2_transport_calls;
static unsigned aoff2_plan_calls;
static char aoff2_plan_token[33];
static char aoff2_datadir[PLATFORM_TEMP_PATH_MAX];

static bool aoff2_intake_call(const char *path, const struct json_value *input,
                              struct zcl_command_reply *out)
{
    (void)path;
    (void)input;
    zcl_command_reply_init(out, "zcl.test.app_offer_uri.v1");
    ++aoff2_transport_calls;
    return false;
}

static bool aoff2_rows_hook(struct zcl_app_offer_row *row, size_t *count)
{
    if (!zcl_app_offer_parse(AOFF2_OLD, sizeof(AOFF2_OLD) - 1u, &row->offer)) return false;
    (void)snprintf(row->post_id, sizeof(row->post_id), "%s", AOFF2_HASH);
    (void)snprintf(row->host, sizeof(row->host), "%s", AOFF2_HASH);
    row->created_at = 1;
    *count = 1;
    return true;
}

/* The newer Tor row is selected before TCP preference moves it to slot 1. */
#define AOFF2_OTHER_HASH AOFF2_B16 AOFF2_B16 AOFF2_B16 AOFF2_B16
#define AOFF2_OTHER_TCP(name) "{" AOFF2_SCHEMA ",\"name\":\"" name \
    "\",\"root\":\"" AOFF2_OTHER_HASH "\",\"publisher\":\"" AOFF2_PUB \
    "\",\"carrier\":\"" AOFF2_OTHER_HASH "\",\"sha256\":\"" AOFF2_OTHER_HASH \
    "\",\"size\":1," AOFF2_TCP "}"

static bool aoff2_mixed_rows(struct zcl_app_offer_row *rows, size_t *count,
                             const char *tcp)
{
    if (!aoff2_rows_hook(rows, count) ||
        !zcl_app_offer_parse_row(&rows[1], tcp, strlen(tcp)))
        return false;
    rows[0].created_at = 2;
    rows[1].created_at = 1;
    memcpy(rows[1].post_id, AOFF2_OTHER_HASH, sizeof(AOFF2_OTHER_HASH));
    memcpy(rows[1].host, AOFF2_OTHER_HASH, sizeof(AOFF2_OTHER_HASH));
    *count = 2;
    return true;
}

static bool aoff2_other_app(struct zcl_app_offer_row *rows, size_t *count)
{
    return aoff2_mixed_rows(rows, count, AOFF2_OTHER_TCP("org/other"));
}

static bool aoff2_other_root(struct zcl_app_offer_row *rows, size_t *count)
{
    return aoff2_mixed_rows(rows, count, AOFF2_OTHER_TCP("org/pkg"));
}

static bool aoff2_plan_hook(const struct zcl_app_offer_row *row, const char *datadir,
    const struct json_value *input, const char *token, int64_t timeout,
    struct zcl_command_reply *out)
{
    (void)input;
    (void)timeout;
    ++aoff2_plan_calls;
    if (strcmp(datadir, aoff2_datadir) || strcmp(row->offer.name, "org/pkg") ||
        strcmp(row->offer.root, AOFF2_HASH) || strcmp(row->offer.publisher, AOFF2_PUB))
        return false;
    (void)snprintf(aoff2_plan_token, sizeof(aoff2_plan_token), "%s", token);
    return json_push_kv_str(&out->data, "name", row->offer.name) &&
           json_push_kv_str(&out->data, "package_root", row->offer.root) &&
           json_push_kv_str(&out->data, "publisher_fingerprint", row->offer.publisher) &&
           json_push_kv_str(&out->data, "offer_id", row->post_id) &&
           json_push_kv_str(&out->data, "token", token) &&
           json_push_kv_bool(&out->data, "executed", false);
}

static bool aoff2_uri_refused(const char *uri, const char *conflict, bool readonly)
{
    struct json_value input;
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply;
    json_init(&input);
    json_set_object(&input);
    zcl_command_reply_init(&reply, "zcl.test.app_offer_uri.v1");
    unsigned calls = aoff2_transport_calls;
    bool built = json_push_kv_str(&input, "uri", uri) &&
                 (!conflict || json_push_kv_str(&input, conflict, AOFF2_HASH));
    if (built) {
        if (readonly) zcl_native_handle_app_get_readonly(&request, &reply);
        else zcl_native_handle_app_get(&request, &reply);
    }
    bool ok = built && reply.status == ZCL_COMMAND_STATUS_FAILED &&
              !strcmp(reply.error.code, "BAD_INPUT") && !reply.error.mutated &&
              aoff2_transport_calls == calls;
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

static int aoff2_get_uri_refusal_tests(void)
{
    int result = 1;
    char uri[ZCL_APP_OFFER_URI_MAX];
    char changed[ZCL_APP_OFFER_URI_MAX];
    AOFF2_CHECK(zcl_app_offer_uri_format(AOFF2_OLD, uri, sizeof(uri)));
    aoff2_transport_calls = 0;
    zcl_app_offer_set_call(aoff2_intake_call);
    const char *bad[] = {"", AOFF2_OLD, "https://app/offer?offer=ew",
        ZCL_APP_OFFER_URI_PREFIX, "z23://app/offer?offer=ew"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
        AOFF2_CLEANUP_CHECK(aoff2_uri_refused(bad[i], NULL, false));
    (void)snprintf(changed, sizeof(changed), "%s==", uri);
    AOFF2_CLEANUP_CHECK(aoff2_uri_refused(changed, NULL, false));
    memcpy(changed, uri, strlen(uri) + 1u);
    changed[strlen(changed) - 1u] = 'R';
    AOFF2_CLEANUP_CHECK(aoff2_uri_refused(changed, NULL, false));
    static const char reordered[] =
        "{\"schema\":\"zcl.app_offer.v1\",\"root\":\"" AOFF2_HASH
        "\",\"name\":\"org/pkg\",\"publisher\":\"" AOFF2_PUB
        "\",\"carrier\":\"" AOFF2_HASH "\",\"sha256\":\"" AOFF2_HASH
        "\",\"size\":1,\"onion\":\"" AOFF2_ONION "\"}";
    size_t prefix = sizeof(ZCL_APP_OFFER_URI_PREFIX) - 1u;
    memcpy(changed, ZCL_APP_OFFER_URI_PREFIX, prefix);
    AOFF2_CLEANUP_CHECK(acme_b64url_encode(reordered, sizeof(reordered) - 1u,
        changed + prefix, sizeof(changed) - prefix) > 0);
    AOFF2_CLEANUP_CHECK(aoff2_uri_refused(changed, NULL, false));
    const char *keys[] = {"name", "root", "publisher", "offer_id"};
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i)
        AOFF2_CLEANUP_CHECK(aoff2_uri_refused(uri, keys[i], false));
    AOFF2_CLEANUP_CHECK(aoff2_uri_refused(uri, NULL, true));
    result = 0;
cleanup:
    zcl_app_offer_set_call(NULL);
    return result;
}

enum aoff2_selection { AOFF2_SINGLE_URI, AOFF2_MIXED_URI, AOFF2_BY_NAME, AOFF2_BY_ROOT };

static int aoff2_get_plan_tests(enum aoff2_selection selection)
{
    int result = 1;
    char uri[ZCL_APP_OFFER_URI_MAX];
    AOFF2_CHECK(zcl_app_offer_uri_format(AOFF2_OLD, uri, sizeof(uri)));
    AOFF2_CHECK(platform_temp_directory_create("z23-aoff2-", aoff2_datadir,
                                               sizeof(aoff2_datadir)));
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.app_offer_uri.v1");
    aoff2_transport_calls = 0;
    aoff2_plan_calls = 0;
    zcl_app_offer_set_call(aoff2_intake_call);
    zcl_test_app_get_rows_hook(selection == AOFF2_SINGLE_URI ? aoff2_rows_hook :
        selection == AOFF2_BY_NAME ? aoff2_other_app : aoff2_other_root);
    zcl_test_app_get_plan_hook(aoff2_plan_hook);
    AOFF2_CLEANUP_CHECK(json_push_kv_str(&input, "datadir", aoff2_datadir));
    if (selection == AOFF2_SINGLE_URI || selection == AOFF2_MIXED_URI)
        AOFF2_CLEANUP_CHECK(json_push_kv_str(&input, "uri", uri));
    else
        AOFF2_CLEANUP_CHECK(json_push_kv_str(&input, "name", "org/pkg"));
    if (selection == AOFF2_BY_ROOT)
        AOFF2_CLEANUP_CHECK(json_push_kv_str(&input, "root", AOFF2_HASH) &&
                            json_push_kv_str(&input, "publisher", AOFF2_PUB));
    zcl_native_handle_app_get(&request, &reply);
    AOFF2_CLEANUP_CHECK(reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
    AOFF2_CLEANUP_CHECK(aoff2_plan_calls == 1);
    AOFF2_CLEANUP_CHECK(!strcmp(json_get_str(json_get(&reply.data, "offer_id")), AOFF2_HASH));
    AOFF2_CLEANUP_CHECK(!strcmp(json_get_str(json_get(&reply.data, "name")), "org/pkg"));
    AOFF2_CLEANUP_CHECK(!strcmp(json_get_str(json_get(&reply.data, "package_root")), AOFF2_HASH));
    AOFF2_CLEANUP_CHECK(!strcmp(json_get_str(json_get(&reply.data, "publisher_fingerprint")), AOFF2_PUB));
    AOFF2_CLEANUP_CHECK(!strcmp(json_get_str(json_get(&reply.data, "token")), aoff2_plan_token));
    AOFF2_CLEANUP_CHECK(strlen(aoff2_plan_token) == 32 && aoff2_transport_calls == 0);
    result = 0;
cleanup:
    zcl_test_app_get_plan_hook(NULL);
    zcl_test_app_get_rows_hook(NULL);
    zcl_app_offer_set_call(NULL);
    zcl_command_reply_free(&reply);
    json_free(&input);
    if (!platform_private_directory_remove_empty(aoff2_datadir)) {
        fprintf(stderr, "app offer v2: temporary directory cleanup failed\n");
        result = 1;
    }
    return result;
}

int test_app_offer_v2(void);
int test_app_offer_v2(void)
{
    return aoff2_legacy_tests() + aoff2_round_trip_tests()
         + aoff2_bad_wire_tests() + aoff2_endpoint_tests()
         + aoff2_uri_tests() + aoff2_uri_canon_and_overlap_tests()
         + aoff2_mutation_tests() + aoff2_get_uri_refusal_tests()
         + aoff2_get_plan_tests(AOFF2_SINGLE_URI) + aoff2_get_plan_tests(AOFF2_MIXED_URI)
         + aoff2_get_plan_tests(AOFF2_BY_NAME) + aoff2_get_plan_tests(AOFF2_BY_ROOT)
         + aoff2_bounds_tests() + aoff2_legacy_bounds_tests();
}
