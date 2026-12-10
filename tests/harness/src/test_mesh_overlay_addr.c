/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * mesh_overlay_addr - the deterministic overlay IPv4/IPv6 derivation, the
 * collision-checked peer alias table, the unified resolver and the
 * in-memory mesh_names codec (engine/services/src/mesh_overlay_addr.c),
 * plus the MESH_STREAM_SERVICES_MAX cap that admits the upcoming "ip",
 * "ping", "c23cc" and "compute" stream services.
 * make t-fast-exact ONLY=mesh_overlay_addr
 */

#include "test/test_core.h"

#include "config/mesh_stream.h"
#include "services/mesh_overlay_addr.h"
#include "base/hex.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <string.h>

/* One-line refusal assertion: not ok, and the exact error code. */
#define REFUSES(call, want_code) do { \
    struct zcl_result r_ = (call); \
    ASSERT(!r_.ok); \
    ASSERT_EQ(r_.code, (want_code)); \
} while (0)

/* Distinct fixed identities: every assert below is deterministic. */
static void test_fill_key(uint8_t k[32], uint8_t seed)
{
    for (size_t i = 0; i < 32; i++)
        k[i] = (uint8_t)(seed + 3u * (uint8_t)i);
}

/* Byte 0 differs (unique 8-hex prefixes); last byte breaks ties. */
static void test_fill_pid(uint8_t p[32], uint8_t first, uint8_t last)
{
    memset(p, 0, 32);
    p[0] = first;
    p[31] = last;
}

static void test_upper_hex(char *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (s[i] >= 'a' && s[i] <= 'f')
            s[i] = (char)(s[i] - 'a' + 'A');
}

/* The one shared identity set: keys A/B/C and pairing ids A/B/C/P/Q. */
struct test_ids {
    uint8_t ka[32], kb[32], kc[32];
    uint8_t pa[32], pb[32], pc[32], pp[32], pq[32];
};

static void test_ids_fill(struct test_ids *ids)
{
    test_fill_key(ids->ka, 1);
    test_fill_key(ids->kb, 0x41);
    test_fill_key(ids->kc, 0x81);
    test_fill_pid(ids->pa, 0x11, 1);
    test_fill_pid(ids->pb, 0x22, 2);
    test_fill_pid(ids->pc, 0x33, 3);
    /* P and Q share their first two bytes, so an 8-hex prefix of either
     * matches both and only the full 64-hex id tells them apart */
    memset(ids->pp, 0, 32);
    memset(ids->pq, 0, 32);
    ids->pp[0] = 0x44u; ids->pp[1] = 0x44u; ids->pp[31] = 0x0au;
    ids->pq[0] = 0x44u; ids->pq[1] = 0x44u; ids->pq[31] = 0x0bu;
}

static int test_derivation(void)
{
    int failures = 0;
    struct test_ids ids;
    struct mesh_overlay_ip ip, other;
    uint8_t digest[SHA3_256_OUTPUT_SIZE];
    static const char domain[] = "z23.mesh.overlay.ip.v1";
    uint8_t input[sizeof domain - 1u + 32u];
    static const struct mesh_overlay_ip zero_ip;
    static const uint8_t zeros[32];

    TEST("derivation is the documented sha3 mapping, refusals zero out") {
        test_ids_fill(&ids);
        bool ok = mesh_overlay_derive_ip(ids.ka, &ip);
        ASSERT(ok);
        memcpy(input, domain, sizeof domain - 1u);
        memcpy(input + sizeof domain - 1u, ids.ka, 32);
        zcl_sha3_256(input, sizeof input, digest);
        ASSERT(ip.ipv4[0] == 100u &&
               ip.ipv4[1] == (uint8_t)(64u + (digest[0] & 63u)) &&
               ip.ipv4[2] == digest[1] &&
               ip.ipv4[3] == (uint8_t)(((uint32_t)digest[2] % 254u) + 1u));
        ASSERT(ip.ipv6[0] == 0xfdu && ip.ipv6[1] == 0x7au &&
               memcmp(ip.ipv6 + 4, digest + 4, 12) == 0);
        ASSERT(mesh_overlay_is_cgnat(ip.ipv4));
        ASSERT(mesh_overlay_is_ula_z23(ip.ipv6));
        ASSERT(ip.ipv4[3] != 0u && ip.ipv4[3] != 255u);
        char text[16];
        ASSERT(mesh_overlay_format_ipv4(ip.ipv4, text, sizeof text));
        ASSERT(strcmp(text, "100.64.0.1") != 0);
        ok = mesh_overlay_derive_ip(ids.kb, &other);
        ASSERT(ok && memcmp(ip.ipv6, other.ipv6, 16) != 0);
        ok = mesh_overlay_derive_ip(zeros, &ip);
        ASSERT(!ok && memcmp(&ip, &zero_ip, sizeof ip) == 0);
        ASSERT(!mesh_overlay_derive_ip(NULL, &ip));
        ASSERT(!mesh_overlay_derive_ip(ids.ka, NULL));
        bool pok = mesh_overlay_parse_ipv4("100.64.0.0", ip.ipv4);
        ASSERT(pok && mesh_overlay_is_cgnat(ip.ipv4));
        pok = mesh_overlay_parse_ipv4("100.127.255.254", ip.ipv4);
        ASSERT(pok && mesh_overlay_is_cgnat(ip.ipv4));
        pok = mesh_overlay_parse_ipv4("100.128.0.1", ip.ipv4);
        ASSERT(pok && !mesh_overlay_is_cgnat(ip.ipv4));
        ASSERT(!mesh_overlay_is_cgnat(NULL));
        pok = mesh_overlay_parse_ipv6("fd7a:23::1", ip.ipv6);
        ASSERT(pok && mesh_overlay_is_ula_z23(ip.ipv6));
        pok = mesh_overlay_parse_ipv6("fd7a:24::1", ip.ipv6);
        ASSERT(pok && !mesh_overlay_is_ula_z23(ip.ipv6));
        pok = mesh_overlay_parse_ipv6("fe80::1", ip.ipv6);
        ASSERT(pok && !mesh_overlay_is_ula_z23(ip.ipv6));
        ASSERT(!mesh_overlay_is_ula_z23(NULL));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ipv4_text(void)
{
    int failures = 0;
    uint8_t a[4];
    char text[16];
    static const char *bad[] = {
        "01.2.3.4", "1.2.3.04", "256.1.1.1", "1.2.3", "1.2.3.4.5",
        "1.2.3.", ".1.2.3.4", "1.2.3.a", "", " 1.2.3.4", "1..2.3",
        "1.2.3.4\n", "1234.1.1.1",
    };

    TEST("ipv4 strict parse, format, and refusals") {
        bool ok = mesh_overlay_parse_ipv4("100.87.14.201", a);
        ASSERT(ok && a[0] == 100 && a[1] == 87 && a[2] == 14 && a[3] == 201);
        ASSERT(mesh_overlay_parse_ipv4("0.0.0.0", a));
        ASSERT(mesh_overlay_parse_ipv4("255.255.255.255", a));
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            ok = mesh_overlay_parse_ipv4(bad[i], a);
            ASSERT(!ok);
            ASSERT(a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0);
        }
        ASSERT(!mesh_overlay_parse_ipv4(NULL, a));
        uint8_t v[4] = { 100, 87, 14, 201 };
        ASSERT(mesh_overlay_format_ipv4(v, text, sizeof text));
        ASSERT_STR_EQ(text, "100.87.14.201");
        uint8_t hi[4] = { 255, 255, 255, 255 };
        ASSERT(mesh_overlay_format_ipv4(hi, text, sizeof text));
        ASSERT_STR_EQ(text, "255.255.255.255");
        char tiny[15];
        memset(tiny, 'Q', sizeof tiny);
        ASSERT(!mesh_overlay_format_ipv4(hi, tiny, sizeof tiny));
        ASSERT_EQ(tiny[0], '\0'); /* refusal empties the buffer */
        ASSERT(!mesh_overlay_format_ipv4(NULL, text, sizeof text));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ipv6_parse(void)
{
    int failures = 0;
    uint8_t v6[16], full[16];
    static const uint8_t zeros[16];
    static const char *bad[] = {
        "", ":", ":::", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7",
        "1:2:3:4:5:6:7:8:", ":1:2:3:4:5:6:7:8", "1::2::3", "12345::",
        "::ffff:1.2.3.4", "1:2:3:4:5:6:7:8g", " 1:2:3:4:5:6:7:8",
        "1:2:3:4:5:6:7::8",
    };

    TEST("ipv6 parse: full, compressed, case, and refusals") {
        bool ok = mesh_overlay_parse_ipv6(
            "fd7a:0023:0000:0000:0000:0000:0000:0001", v6);
        ASSERT(ok && v6[0] == 0xfd && v6[3] == 0x23 && v6[15] == 1);
        ok = mesh_overlay_parse_ipv6("fd7a:23::1", full);
        ASSERT(ok && memcmp(v6, full, 16) == 0);
        ok = mesh_overlay_parse_ipv6("::", v6);
        ASSERT(ok && memcmp(v6, zeros, 16) == 0);
        ok = mesh_overlay_parse_ipv6("::1", v6);
        ASSERT(ok && v6[15] == 1);
        ok = mesh_overlay_parse_ipv6("1::", v6);
        ASSERT(ok && v6[1] == 1);
        ok = mesh_overlay_parse_ipv6("FD7A:0023::ABCD", v6);
        ASSERT(ok && v6[3] == 0x23 && v6[15] == 0xcd);
        ok = mesh_overlay_parse_ipv6("0001:0:0:0:0:0:0:1", v6);
        ASSERT(ok && v6[1] == 1 && v6[15] == 1);
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            ok = mesh_overlay_parse_ipv6(bad[i], v6);
            ASSERT(!ok);
            ASSERT(memcmp(v6, zeros, 16) == 0);
        }
        ASSERT(!mesh_overlay_parse_ipv6(NULL, v6));
        PASS();
    } _test_next:;
    return failures;
}

static int test_ipv6_format(void)
{
    int failures = 0;
    uint8_t v6[16], again[16];
    char text[46];

    TEST("ipv6 format is canonical rfc5952 and round-trips") {
        bool ok = mesh_overlay_parse_ipv6(
            "fd7a:0023:0000:0000:0000:0000:0000:0001", v6);
        ASSERT(ok);
        ASSERT(mesh_overlay_format_ipv6(v6, text, sizeof text));
        ASSERT_STR_EQ(text, "fd7a:23::1");
        ok = mesh_overlay_parse_ipv6("::", v6);
        ASSERT(ok);
        ASSERT(mesh_overlay_format_ipv6(v6, text, sizeof text));
        ASSERT_STR_EQ(text, "::");
        ok = mesh_overlay_parse_ipv6("0:0:1:0:0:0:0:1", v6);
        ASSERT(ok);
        ASSERT(mesh_overlay_format_ipv6(v6, text, sizeof text));
        ASSERT_STR_EQ(text, "0:0:1::1");
        ok = mesh_overlay_parse_ipv6("1:2:3:0:5:6:7:8", v6);
        ASSERT(ok);
        ASSERT(mesh_overlay_format_ipv6(v6, text, sizeof text));
        ASSERT_STR_EQ(text, "1:2:3:0:5:6:7:8");
        ok = mesh_overlay_parse_ipv6("1:0:0:2:3:0:0:4", v6);
        ASSERT(ok);
        ASSERT(mesh_overlay_format_ipv6(v6, text, sizeof text));
        ASSERT_STR_EQ(text, "1::2:3:0:0:4");
        ok = mesh_overlay_parse_ipv6(text, again);
        ASSERT(ok && memcmp(v6, again, 16) == 0);
        ok = mesh_overlay_parse_ipv6("1234:5678:9abc:def0:1122:3344:5566:7788", v6);
        ASSERT(ok);
        ASSERT(mesh_overlay_format_ipv6(v6, text, sizeof text));
        ASSERT_STR_EQ(text, "1234:5678:9abc:def0:1122:3344:5566:7788");
        char tiny[39];
        memset(tiny, 'Q', sizeof tiny);
        ASSERT(!mesh_overlay_format_ipv6(v6, tiny, sizeof tiny));
        ASSERT_EQ(tiny[0], '\0'); /* refusal empties the buffer */
        ASSERT(!mesh_overlay_format_ipv6(NULL, text, sizeof text));
        PASS();
    } _test_next:;
    return failures;
}

static int test_table_add(void)
{
    int failures = 0;
    struct test_ids ids;
    struct mesh_overlay_table t;
    static const uint8_t zeros[32];

    TEST("alias labels and the table's refusal matrix") {
        ASSERT(mesh_overlay_alias_valid("a") && mesh_overlay_alias_valid("ab-cd") &&
               mesh_overlay_alias_valid("a1-b2") && mesh_overlay_alias_valid("0") &&
               mesh_overlay_alias_valid("ab--cd") &&
               mesh_overlay_alias_valid("a23456789012345678901234567890"));
        ASSERT(!mesh_overlay_alias_valid("a2345678901234567890123456789012") &&
               !mesh_overlay_alias_valid("") && !mesh_overlay_alias_valid("-a") &&
               !mesh_overlay_alias_valid("a-") && !mesh_overlay_alias_valid("Abc") &&
               !mesh_overlay_alias_valid("ab_cd") && !mesh_overlay_alias_valid("ab.cd") &&
               !mesh_overlay_alias_valid(NULL));
        test_ids_fill(&ids);
        mesh_overlay_table_init(&t);
        ASSERT(t.count == 0);
        struct zcl_result r = mesh_overlay_table_add(&t, ids.pa, ids.ka, "alpha");
        ASSERT(r.ok);
        ASSERT_EQ(t.count, 1u);
        ASSERT_STR_EQ(t.entries[0].alias, "alpha");
        r = mesh_overlay_table_add(&t, ids.pb, ids.kb, "Bravo");
        ASSERT(r.ok);
        ASSERT_STR_EQ(t.entries[1].alias, "bravo");
        REFUSES(mesh_overlay_table_add(&t, ids.pa, ids.kc, "charlie"),
                MESH_OVERLAY_ERR_PAIRING_ID_TAKEN);
        REFUSES(mesh_overlay_table_add(&t, ids.pc, ids.ka, "charlie"),
                MESH_OVERLAY_ERR_PUBKEY_TAKEN);
        REFUSES(mesh_overlay_table_add(&t, zeros, ids.kc, NULL),
                MESH_OVERLAY_ERR_BAD_ARGUMENT);
        REFUSES(mesh_overlay_table_add(&t, ids.pc, zeros, NULL),
                MESH_OVERLAY_ERR_BAD_ARGUMENT);
        REFUSES(mesh_overlay_table_add(NULL, ids.pc, ids.kc, NULL),
                MESH_OVERLAY_ERR_BAD_ARGUMENT);
        REFUSES(mesh_overlay_table_add(&t, ids.pc, ids.kc, "ALPHA"),
                MESH_OVERLAY_ERR_ALIAS_TAKEN);
        REFUSES(mesh_overlay_table_add(&t, ids.pc, ids.kc, "not valid!"),
                MESH_OVERLAY_ERR_ALIAS_INVALID);
        REFUSES(mesh_overlay_table_add(&t, ids.pc, ids.kc, "-nope"),
                MESH_OVERLAY_ERR_ALIAS_INVALID);
        ASSERT_EQ(t.count, 2u); /* refusals committed nothing */
        r = mesh_overlay_table_add(&t, ids.pc, ids.kc, NULL);
        ASSERT(r.ok);
        ASSERT_EQ(t.count, 3u);
        ASSERT(t.entries[2].alias[0] == '\0');
        PASS();
    } _test_next:;
    return failures;
}

static int test_table_collide(void)
{
    int failures = 0;
    struct test_ids ids;
    struct mesh_overlay_table t;
    struct mesh_overlay_ip ip;

    TEST("table add refuses ipv4 and ipv6 collisions fail-closed") {
        test_ids_fill(&ids);
        mesh_overlay_table_init(&t);
        struct zcl_result r = mesh_overlay_table_add(&t, ids.pa, ids.ka, NULL);
        ASSERT(r.ok);
        /* decoy identity already holding KEY_C's derived addresses */
        ASSERT(mesh_overlay_derive_ip(ids.kc, &ip));
        t.entries[1].ip = ip;
        memcpy(t.entries[1].pairing_id, ids.pb, 32);
        memcpy(t.entries[1].noise_pubkey, ids.kb, 32);
        t.entries[1].alias[0] = '\0';
        t.count = 2;
        REFUSES(mesh_overlay_table_add(&t, ids.pc, ids.kc, "gamma"),
                MESH_OVERLAY_ERR_IPV4_COLLISION);
        /* decoy with only the ipv6 half matching: its ipv4 is unreachable
         * (first octet 9), so the ipv4 gate passes and ipv6 fires */
        t.entries[1].ip.ipv4[0] = 9u;
        REFUSES(mesh_overlay_table_add(&t, ids.pc, ids.kc, NULL),
                MESH_OVERLAY_ERR_IPV6_COLLISION);
        ASSERT_EQ(t.count, 2u);
        PASS();
    } _test_next:;
    return failures;
}

static int test_table_full(void)
{
    int failures = 0;
    struct mesh_overlay_table full;
    uint8_t pid[32], key[32];

    TEST("the table refuses entry 65") {
        mesh_overlay_table_init(&full);
        for (size_t i = 0; i < MESH_OVERLAY_TABLE_MAX; i++) {
            memset(pid, 0, 32);
            memset(key, 0, 32);
            pid[0] = (uint8_t)(i + 1u);
            key[31] = (uint8_t)(i + 1u);
            struct zcl_result r = mesh_overlay_table_add(&full, pid, key, NULL);
            ASSERT(r.ok);
        }
        ASSERT_EQ(full.count, (size_t)MESH_OVERLAY_TABLE_MAX);
        pid[0] = 200u;
        key[31] = 200u;
        REFUSES(mesh_overlay_table_add(&full, pid, key, NULL),
                MESH_OVERLAY_ERR_TABLE_FULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_resolve_lookup(void)
{
    int failures = 0;
    struct test_ids ids;
    struct mesh_overlay_table t;
    char v4[16], v6[46], hex[65];

    TEST("resolve: alias, suffixes, ids, prefixes, addresses") {
        test_ids_fill(&ids);
        mesh_overlay_table_init(&t);
        struct zcl_result r = mesh_overlay_table_add(&t, ids.pa, ids.ka,
                                                     "alpha");
        ASSERT(r.ok);
        r = mesh_overlay_table_add(&t, ids.pb, ids.kb, NULL);
        ASSERT(r.ok);
        const struct mesh_overlay_entry *e = mesh_overlay_resolve(&t, "alpha", NULL);
        ASSERT(e == &t.entries[0]);
        ASSERT(mesh_overlay_resolve(&t, "ALPHA", NULL) == &t.entries[0]);
        ASSERT(mesh_overlay_resolve(&t, "alpha.mesh", NULL) == &t.entries[0]);
        ASSERT(mesh_overlay_resolve(&t, "Alpha.Z23", NULL) == &t.entries[0]);
        ASSERT(mesh_overlay_resolve(&t, "nope", NULL) == NULL);
        ASSERT(mesh_overlay_resolve(&t, "", NULL) == NULL);
        ASSERT(mesh_overlay_resolve(NULL, "alpha", NULL) == NULL);
        ASSERT(mesh_overlay_resolve(&t, NULL, NULL) == NULL);
        ASSERT(mesh_overlay_format_ipv4(t.entries[0].ip.ipv4, v4, sizeof v4));
        ASSERT(mesh_overlay_resolve(&t, v4, NULL) == &t.entries[0]);
        ASSERT(mesh_overlay_format_ipv6(t.entries[0].ip.ipv6, v6, sizeof v6));
        ASSERT(mesh_overlay_resolve(&t, v6, NULL) == &t.entries[0]);
        zcl_hex_encode(ids.pa, 32, hex);
        ASSERT(mesh_overlay_resolve(&t, hex, NULL) == &t.entries[0]);
        test_upper_hex(hex, 64);
        ASSERT(mesh_overlay_resolve(&t, hex, NULL) == &t.entries[0]);
        ASSERT(mesh_overlay_resolve(&t, "22000000", NULL) == &t.entries[1]);
        ASSERT(mesh_overlay_resolve(&t, "11000000", NULL) == &t.entries[0]);
        ASSERT(mesh_overlay_resolve(&t, "1234567", NULL) == NULL);
        static const uint8_t zero_pid[32];
        zcl_hex_encode(zero_pid, 32, hex);
        ASSERT(mesh_overlay_resolve(&t, hex, NULL) == NULL);
        ASSERT(mesh_overlay_resolve(&t, "1.2.3.4", NULL) == NULL);
        ASSERT(mesh_overlay_resolve(&t, "not an address!", NULL) == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_resolve_ambiguous(void)
{
    int failures = 0;
    struct test_ids ids;
    struct mesh_overlay_table t;
    char hex_p[65], hex_q[65];
    bool ambiguous = true;

    TEST("a shared prefix is ambiguous, an exact alias wins") {
        test_ids_fill(&ids);
        mesh_overlay_table_init(&t);
        struct zcl_result r = mesh_overlay_table_add(&t, ids.pp, ids.ka, NULL);
        ASSERT(r.ok);
        r = mesh_overlay_table_add(&t, ids.pq, ids.kb, NULL);
        ASSERT(r.ok);
        ASSERT(mesh_overlay_resolve(&t, "44440000", &ambiguous) == NULL);
        ASSERT(ambiguous);
        ASSERT(mesh_overlay_resolve(&t, "44440000", NULL) == NULL);
        ambiguous = true;
        ASSERT(mesh_overlay_resolve(&t, "99999999", &ambiguous) == NULL);
        ASSERT(!ambiguous);
        /* only the full 64-hex id splits P from Q */
        zcl_hex_encode(ids.pp, 32, hex_p);
        zcl_hex_encode(ids.pq, 32, hex_q);
        ASSERT(strcmp(hex_p, hex_q) != 0);
        ASSERT(mesh_overlay_resolve(&t, hex_p, NULL) == &t.entries[0]);
        ASSERT(mesh_overlay_resolve(&t, hex_q, NULL) == &t.entries[1]);
        /* an alias that looks like a prefix wins over the prefix scan */
        r = mesh_overlay_table_add(&t, ids.pc, ids.kc, "44440000");
        ASSERT(r.ok);
        ASSERT(mesh_overlay_resolve(&t, "44440000", &ambiguous) ==
               &t.entries[2]);
        ASSERT(!ambiguous);
        ASSERT(mesh_overlay_find_by_ipv4(&t, t.entries[0].ip.ipv4) ==
               &t.entries[0]);
        ASSERT(mesh_overlay_find_by_ipv6(&t, t.entries[1].ip.ipv6) ==
               &t.entries[1]);
        uint8_t elsewhere[4] = { 1, 2, 3, 4 };
        ASSERT(mesh_overlay_find_by_ipv4(&t, elsewhere) == NULL);
        ASSERT(mesh_overlay_find_by_ipv4(NULL, elsewhere) == NULL);
        ASSERT(mesh_overlay_find_by_ipv6(NULL, t.entries[0].ip.ipv6) == NULL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_aliases_roundtrip(void)
{
    int failures = 0;
    struct test_ids ids;
    struct mesh_overlay_table t;
    char hex_a[65], hex_b[65], text[512], out[512], want[512];
    size_t out_len = 0;

    TEST("mesh_names parse applies, ignores stale rows, formats back") {
        test_ids_fill(&ids);
        zcl_hex_encode(ids.pa, 32, hex_a);
        zcl_hex_encode(ids.pb, 32, hex_b);
        mesh_overlay_table_init(&t);
        struct zcl_result r = mesh_overlay_table_add(&t, ids.pa, ids.ka, NULL);
        ASSERT(r.ok);
        r = mesh_overlay_table_add(&t, ids.pb, ids.kb, NULL);
        ASSERT(r.ok);
        uint8_t stale[32];
        memset(stale, 0, 32);
        stale[31] = 0xffu;
        char hex_stale[65];
        zcl_hex_encode(stale, 32, hex_stale);
        int n = snprintf(text, sizeof text,
                         "# mesh names\n%s alpha\n%s bravo\r\n"
                         "%s stale\n",
                         hex_a, hex_b, hex_stale);
        ASSERT(n > 0 && (size_t)n < sizeof text);
        r = mesh_overlay_aliases_parse(text, (size_t)n, &t);
        ASSERT(r.ok);
        ASSERT_STR_EQ(t.entries[0].alias, "alpha");
        ASSERT_STR_EQ(t.entries[1].alias, "bravo");
        r = mesh_overlay_aliases_parse(NULL, 0, &t);
        ASSERT(r.ok);
        r = mesh_overlay_aliases_format(&t, out, sizeof out, &out_len);
        ASSERT(r.ok);
        int wn = snprintf(want, sizeof want, "%s alpha\n%s bravo\n",
                          hex_a, hex_b);
        ASSERT_STR_EQ(out, want);
        ASSERT_EQ(out_len, (size_t)wn);
        REFUSES(mesh_overlay_aliases_format(&t, out, (size_t)wn, &out_len),
                MESH_OVERLAY_ERR_BUFFER);
        r = mesh_overlay_aliases_format(&t, out, (size_t)wn + 1u, &out_len);
        ASSERT(r.ok && out_len == (size_t)wn);
        mesh_overlay_table_init(&t);
        r = mesh_overlay_aliases_format(&t, out, sizeof out, &out_len);
        ASSERT(r.ok && out_len == 0u && out[0] == '\0');
        PASS();
    } _test_next:;
    return failures;
}

static int test_aliases_refuse(void)
{
    int failures = 0;
    struct test_ids ids;
    struct mesh_overlay_table t;
    char hex_a[65], hex_f[65], upper[65], line[192], text[512];

    TEST("mesh_names refuses malformed and duplicate lines fail-closed") {
        test_ids_fill(&ids);
        zcl_hex_encode(ids.pa, 32, hex_a);
        mesh_overlay_table_init(&t);
        struct zcl_result r = mesh_overlay_table_add(&t, ids.pa, ids.ka, NULL);
        ASSERT(r.ok);
        r = mesh_overlay_table_add(&t, ids.pb, ids.kb, NULL);
        ASSERT(r.ok);
        static const char short_id[] = "deadbeef alpha\n";
        REFUSES(mesh_overlay_aliases_parse(short_id, strlen(short_id), &t),
                MESH_OVERLAY_ERR_ALIAS_LINE_MALFORMED);
        int n = snprintf(line, sizeof line, "%salpha\n", hex_a);
        ASSERT(n > 0);
        REFUSES(mesh_overlay_aliases_parse(line, (size_t)n, &t),
                MESH_OVERLAY_ERR_ALIAS_LINE_MALFORMED);
        /* non-canonical uppercase pairing id is refused: this id spells
         * ab..cd, so the fold has real letters to reject */
        uint8_t pf[32];
        memset(pf, 0, 32);
        pf[0] = 0xabu;
        pf[31] = 0xcdu;
        zcl_hex_encode(pf, 32, hex_f);
        memcpy(upper, hex_f, 65);
        test_upper_hex(upper, 64);
        char upline[80];
        n = snprintf(upline, sizeof upline, "%s a\n", upper);
        ASSERT(n > 0);
        REFUSES(mesh_overlay_aliases_parse(upline, (size_t)n, &t),
                MESH_OVERLAY_ERR_ALIAS_LINE_MALFORMED);
        /* an invalid alias is refused even for a stale pairing id */
        n = snprintf(line, sizeof line, "%s -bad\n", hex_f);
        REFUSES(mesh_overlay_aliases_parse(line, (size_t)n, &t),
                MESH_OVERLAY_ERR_ALIAS_INVALID);
        /* A second line renaming an entry is refused without applying the first. */
        const struct mesh_overlay_table before = t;
        n = snprintf(text, sizeof text, "%s alpha\n%s beta\n", hex_a, hex_a);
        REFUSES(mesh_overlay_aliases_parse(text, (size_t)n, &t),
                MESH_OVERLAY_ERR_ALIAS_TAKEN);
        ASSERT(memcmp(&t, &before, sizeof(t)) == 0);
        /* an alias another entry already carries is refused */
        char hex_b[65];
        zcl_hex_encode(ids.pb, 32, hex_b);
        n = snprintf(text, sizeof text, "%s alpha\n%s alpha\n", hex_a, hex_b);
        REFUSES(mesh_overlay_aliases_parse(text, (size_t)n, &t),
                MESH_OVERLAY_ERR_ALIAS_TAKEN);
        ASSERT(memcmp(&t, &before, sizeof(t)) == 0);
        REFUSES(mesh_overlay_aliases_parse(text, (size_t)n, NULL),
                MESH_OVERLAY_ERR_BAD_ARGUMENT);
        n = snprintf(text, sizeof text, "%s alpha\n%s", hex_a, short_id);
        ASSERT(n > 0 && (size_t)n < sizeof(text));
        REFUSES(mesh_overlay_aliases_parse(text, (size_t)n, &t),
                MESH_OVERLAY_ERR_ALIAS_LINE_MALFORMED);
        ASSERT(memcmp(&t, &before, sizeof(t)) == 0);
        n = snprintf(text, sizeof text, "%s alpha\n%s beta%cgarbage\n",
                     hex_a, hex_b, 0);
        ASSERT(n > 0 && (size_t)n < sizeof(text));
        REFUSES(mesh_overlay_aliases_parse(text, (size_t)n, &t),
                MESH_OVERLAY_ERR_ALIAS_LINE_MALFORMED);
        ASSERT(memcmp(&t, &before, sizeof(t)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_aliases_reject_invalid_comments(void)
{
    int failures = 0;
    TEST("mesh_names rejects malformed comments without applying preceding aliases") {
        struct test_ids ids;
        test_ids_fill(&ids);
        struct mesh_overlay_table t;
        mesh_overlay_table_init(&t);
        ASSERT(mesh_overlay_table_add(&t, ids.pa, ids.ka, "existing").ok);
        ASSERT(mesh_overlay_table_add(&t, ids.pb, ids.kb, NULL).ok);
        const struct mesh_overlay_table before = t;
        char hex_b[65], text[256];
        zcl_hex_encode(ids.pb, 32, hex_b);

        int n = snprintf(text, sizeof(text), "%s bravo\n#%100s\n", hex_b, "x");
        ASSERT(n > 0 && (size_t)n < sizeof(text));
        REFUSES(mesh_overlay_aliases_parse(text, (size_t)n, &t),
                MESH_OVERLAY_ERR_ALIAS_LINE_MALFORMED);
        ASSERT(memcmp(&t, &before, sizeof(t)) == 0);

        n = snprintf(text, sizeof(text), "%s bravo\n#before%cafter\n", hex_b, 0);
        ASSERT(n > 0 && (size_t)n < sizeof(text));
        REFUSES(mesh_overlay_aliases_parse(text, (size_t)n, &t),
                MESH_OVERLAY_ERR_ALIAS_LINE_MALFORMED);
        ASSERT(memcmp(&t, &before, sizeof(t)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_stream_cap(void)
{
    int failures = 0;

    TEST("the stream service registry holds the overlay service slots") {
        ASSERT(MESH_STREAM_SERVICES_MAX == 24u);
        PASS();
    } _test_next:;
    return failures;
}

int test_mesh_overlay_addr(void)
{
    int failures = 0;

    failures += test_derivation();
    failures += test_ipv4_text();
    failures += test_ipv6_parse();
    failures += test_ipv6_format();
    failures += test_table_add();
    failures += test_table_collide();
    failures += test_table_full();
    failures += test_resolve_lookup();
    failures += test_resolve_ambiguous();
    failures += test_aliases_roundtrip();
    failures += test_aliases_refuse();
    failures += test_aliases_reject_invalid_comments();
    failures += test_stream_cap();
    printf("=== mesh_overlay_addr: %d failures ===\n", failures);
    return failures;
}
