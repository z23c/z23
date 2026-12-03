/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Pin legacy offer bytes, canonical v2 routes and consent hashes. */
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

int test_app_offer_v2(void);
int test_app_offer_v2(void)
{
    return aoff2_legacy_tests() + aoff2_round_trip_tests()
         + aoff2_bad_wire_tests() + aoff2_endpoint_tests()
         + aoff2_mutation_tests() + aoff2_bounds_tests()
         + aoff2_legacy_bounds_tests();
}
