/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcharmail/zcharmail.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x); return 1; } } while (0)

static uint64_t digest = UINT64_C(14695981039346656037);
static struct zcm_box box;
static struct zcm_message msg, got;
static struct zcm_envelope env, bad;
static const uint8_t key[ZCM_KEY_LEN] = { 7, 1, 2, 3 };
static const uint8_t other[ZCM_KEY_LEN] = { 8, 1, 2, 3 };

static void fold(const void *p, size_t n)
{
    const uint8_t *b = p;
    for (size_t i = 0; i < n; ++i)
        digest = (digest ^ b[i]) * UINT64_C(1099511628211);
}

static bool all_zero(const void *p, size_t n)
{
    const uint8_t *b = p;
    for (size_t i = 0; i < n; ++i)
        if (b[i]) return false;
    return true;
}

static bool contains(const uint8_t *hay, size_t n, const char *needle)
{
    size_t m = strlen(needle);
    for (size_t i = 0; i + m <= n; ++i)
        if (memcmp(hay + i, needle, m) == 0) return true;
    return false;
}

/* NIST SP 800-185 KMAC256 sample 4 pins the sponge and its framing. */
static int test_kmac_known_answer(void)
{
    static const uint8_t want[64] = {
        0x20,0xc5,0x70,0xc3,0x13,0x46,0xf7,0x03,0xc9,0xac,0x36,0xc6,0x1c,0x03,0xcb,0x64,
        0xc3,0x97,0x0d,0x0c,0xfc,0x78,0x7e,0x9b,0x79,0x59,0x9d,0x27,0x3a,0x68,0xd2,0xf7,
        0xf6,0x9d,0x4c,0xc3,0xde,0x9d,0x10,0x4a,0x35,0x16,0x89,0xf2,0x7c,0xf6,0xf5,0x95,
        0x1f,0x01,0x03,0xf3,0x3f,0x4f,0x24,0x87,0x10,0x24,0xd9,0xc2,0x77,0x73,0xa8,0xdd };
    uint8_t k[32], data[4] = { 0, 1, 2, 3 }, out[64];
    for (unsigned i = 0; i < 32; ++i) k[i] = (uint8_t)(0x40 + i);
    CHECK(zcm_kmac256(k, 32, data, 4, "My Tagged Application", false, out, 64));
    CHECK(memcmp(out, want, 64) == 0);
    CHECK(!zcm_kmac256(NULL, 1, data, 4, "", false, out, 64));
    CHECK(all_zero(out, sizeof out));
    return 0;
}

static int test_address(void)
{
    uint8_t id[32], back[32];
    char addr[ZCM_ADDR_CAP], broken[ZCM_ADDR_CAP + 1];
    for (unsigned i = 0; i < 32; ++i) id[i] = (uint8_t)(i * 9 + 1);
    CHECK(zcm_addr_format(id, addr));
    CHECK(strlen(addr) == 74 && strncmp(addr, "z23char://010a13", 16) == 0);
    CHECK(zcm_addr_parse(addr, back) && memcmp(id, back, 32) == 0);
    fold(addr, sizeof addr);
    static const struct { size_t at; char c; } cases[] = {
        { 0, 'y' }, { 10, 'g' }, { 13, 'A' }, { 73, '\0' }, { 74, '0' } };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        memset(broken, 0, sizeof broken);
        memcpy(broken, addr, sizeof addr);
        broken[cases[i].at] = cases[i].c;
        memset(back, 0xee, sizeof back);
        CHECK(!zcm_addr_parse(broken, back) && all_zero(back, sizeof back));
    }
    CHECK(!zcm_addr_parse("z23char://", back) && !zcm_addr_parse(NULL, back));
    return 0;
}

static void compose(uint64_t seq, const char *to_game)
{
    static const struct zcm_message fixture = {
        .from_game = "openworld",
        .sent_unix_s = UINT64_C(1800000000),
        .subject = "Meet at the north gate",
        .body = "Bring the lantern and the map fragment.",
    };
    size_t len = strlen(to_game);
    if (len >= sizeof msg.to_game)
        abort();
    msg = fixture;
    memcpy(msg.to_game, to_game, len + 1);
    memset(msg.from_id, 0xa1, 32);
    memset(msg.to_id, 0xb2, 32);
    msg.msg_seq = seq;
    msg.assets[0].has_asset = true;
    msg.assets[0].asset_kind = ZCM_ASSET_VIDEO;
    memset(msg.assets[0].asset_root, 0x5c, 32);
    msg.assets[1].has_asset = true;
    msg.assets[1].asset_kind = ZCM_ASSET_MODEL_GLB;
    memset(msg.assets[1].asset_root, 0x6d, 32);
}

static bool refused(const uint8_t *k, const struct zcm_envelope *e)
{
    memset(&got, 0xee, sizeof got);
    return !zcm_open(k, e, &got) && all_zero(&got, sizeof got);
}

static int test_seal_open(void)
{
    char uri[ZCM_ASSET_URI_CAP + 1];
    compose(1, "skycombat");
    CHECK(msg.privacy_mode == ZCM_MODE_PRIVATE);
    CHECK(zcm_seal(key, &msg, &env));
    CHECK(!contains(env.payload, sizeof env.payload, "north gate"));
    CHECK(!contains(env.payload, sizeof env.payload, "lantern"));
    CHECK(!contains(env.payload, sizeof env.payload, "\x5c\x5c\x5c\x5c\x5c\x5c\x5c\x5c"));
    CHECK(zcm_open(key, &env, &got));
    CHECK(strcmp(got.subject, msg.subject) == 0 && strcmp(got.body, msg.body) == 0);
    CHECK(strcmp(got.from_game, "openworld") == 0);
    CHECK(strcmp(got.to_game, "skycombat") == 0);
    CHECK(got.msg_seq == 1 && got.sent_unix_s == msg.sent_unix_s);
    CHECK(memcmp(got.from_id, msg.from_id, 32) == 0);
    for (unsigned i = 0; i < ZCM_MAX_ASSETS; ++i) {
        CHECK(got.assets[i].has_asset);
        CHECK(got.assets[i].asset_kind == msg.assets[i].asset_kind);
        CHECK(memcmp(got.assets[i].asset_root, msg.assets[i].asset_root, 32) == 0);
    }
    CHECK(zcm_asset_uri(got.assets[0].asset_root, uri));
    CHECK(strncmp(uri, "z23://asset/5c5c", 16) == 0 && strlen(uri) == 76);
    fold(env.nonce, sizeof env.nonce);
    fold(env.payload, sizeof env.payload);
    fold(env.tag, sizeof env.tag);
    return 0;
}

/* Flip one bit in every authenticated field of the sealed envelope. */
static int test_tamper(void)
{
    CHECK(refused(other, &env));
    uint8_t *fields[] = { bad.from_id, bad.to_id, (uint8_t *)bad.from_game,
        (uint8_t *)bad.to_game, &bad.privacy_mode, bad.nonce, bad.payload,
        bad.payload + ZCM_PAYLOAD_LEN - 1, bad.tag, bad.tag + 31 };
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i) {
        bad = env;
        *fields[i] ^= 1;
        CHECK(refused(key, &bad));
    }
    bad = env;
    bad.sent_unix_s ^= 1;
    CHECK(refused(key, &bad));
    bad = env;
    bad.msg_seq ^= 1;
    CHECK(refused(key, &bad));
    return 0;
}

static int test_refused_seals(void)
{
    static const char *const games[] = { "", "Sky", "a b", "**" };
    for (size_t i = 0; i < sizeof games / sizeof games[0]; ++i) {
        compose(2, games[i]);
        memset(&bad, 0xee, sizeof bad);
        CHECK(!zcm_seal(key, &msg, &bad) && all_zero(&bad, sizeof bad));
    }
    compose(2, "skycombat");
    memcpy(msg.from_game, "*", sizeof "*");
    CHECK(!zcm_seal(key, &msg, &bad));
    compose(2, "skycombat");
    memset(msg.subject, 'x', sizeof msg.subject);
    CHECK(!zcm_seal(key, &msg, &bad) && all_zero(&bad, sizeof bad));
    compose(2, "skycombat");
    msg.assets[1].asset_kind = ZCM_ASSET_QUEST_INVITE + 1;
    CHECK(!zcm_seal(key, &msg, &bad) && all_zero(&bad, sizeof bad));
    compose(2, "skycombat");
    msg.assets[1].has_asset = false;
    CHECK(!zcm_seal(key, &msg, &bad));
    compose(2, "skycombat");
    msg.privacy_mode = 2;
    CHECK(!zcm_seal(key, &msg, &bad));
    return 0;
}

/* The same sequence with different text must not reuse the keystream. */
static int test_sequence_reuse(void)
{
    compose(1, "skycombat");
    msg.body[0] = 'T';
    CHECK(zcm_seal(key, &msg, &bad));
    CHECK(memcmp(bad.nonce, env.nonce, sizeof env.nonce) != 0);
    CHECK(memcmp(bad.payload, env.payload, 32) != 0);
    return 0;
}

static int test_mailbox(void)
{
    static uint8_t allow[1][ZCM_ID_LEN];
    size_t idx[ZCM_BOX_CAP];
    memset(allow[0], 0xa1, 32);
    CHECK(zcm_box_init(&box, env.to_id, (const uint8_t (*)[ZCM_ID_LEN])allow, 1));
    CHECK(zcm_box_deliver(&box, key, &env));
    CHECK(!zcm_box_deliver(&box, key, &env) && box.count == 1);
    CHECK(!zcm_box_deliver(&box, other, &env));
    compose(2, "*");
    CHECK(zcm_seal(key, &msg, &bad) && zcm_box_deliver(&box, key, &bad));
    compose(3, "tabletop");
    CHECK(zcm_seal(key, &msg, &bad) && zcm_box_deliver(&box, key, &bad));
    CHECK(zcm_box_filter_game(&box, "skycombat", idx, ZCM_BOX_CAP) == 2);
    CHECK(idx[0] == 0 && idx[1] == 1);
    CHECK(strcmp(box.msg[idx[0]].subject, "Meet at the north gate") == 0);
    CHECK(box.msg[idx[0]].assets[0].has_asset);
    CHECK(zcm_box_mark_read(&box, 0) && !zcm_box_mark_read(&box, 3));
    CHECK(zcm_box_filter_game(&box, "skycombat", idx, ZCM_BOX_CAP) == 1);
    CHECK(idx[0] == 1);
    CHECK(!zcm_box_deliver(&box, key, &env)); /* read mail still blocks replay */
    memset(msg.from_id, 0xcc, 32);
    CHECK(zcm_seal(key, &msg, &bad) && !zcm_box_deliver(&box, key, &bad));
    compose(4, "*");
    memset(msg.to_id, 0xdd, 32);
    CHECK(zcm_seal(key, &msg, &bad) && !zcm_box_deliver(&box, key, &bad));
    CHECK(box.count == 3);
    return 0;
}

static int test_board_and_capacity(void)
{
    static const uint8_t nobody[1][ZCM_ID_LEN];
    uint8_t owner[32];
    memset(owner, 0xb2, 32);
    CHECK(zcm_box_init(&box, owner, nobody, 0));
    CHECK(!zcm_box_deliver(&box, key, &env));
    CHECK(zcm_box_init(&box, owner, NULL, 0));
    compose(9, "*");
    memset(msg.to_id, 0, 32);
    CHECK(zcm_seal(key, &msg, &bad) && !zcm_box_deliver(&box, key, &bad));
    msg.privacy_mode = ZCM_MODE_PUBLIC_BOARD;
    CHECK(zcm_seal(key, &msg, &bad));
    CHECK(contains(bad.payload, sizeof bad.payload, "lantern"));
    CHECK(zcm_box_deliver(&box, key, &bad));
    fold(bad.tag, sizeof bad.tag);
    for (uint64_t seq = 100; box.count < ZCM_BOX_CAP; ++seq) {
        compose(seq, "skycombat");
        CHECK(zcm_seal(key, &msg, &bad) && zcm_box_deliver(&box, key, &bad));
    }
    compose(999, "skycombat");
    CHECK(zcm_seal(key, &msg, &bad) && !zcm_box_deliver(&box, key, &bad));
    return 0;
}

int main(void)
{
    if (test_kmac_known_answer() || test_address() || test_seal_open() ||
        test_tamper() || test_refused_seals() || test_sequence_reuse() ||
        test_mailbox() || test_board_and_capacity())
        return 1;
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
