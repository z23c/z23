/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Tests for the pure half of the remote command channel
 * (engine/controllers/src/remote_command_request.c; design in
 * docs/work/REMOTE_COMMAND_CHANNEL.md): the "RCX" request parser and the
 * leaf classifier over the compiled permit table.
 *
 *  1. THE PARSER, byte by byte: a hand-built frame round-trips every field;
 *     every typed result is produced by the one byte or length that causes
 *     it, in the documented check order; the largest frame that fits one
 *     file-service frame parses and one byte more does not.
 *  2. THE CLASSIFIER, against the REAL table (read through rcx_class_table,
 *     never a copy): the three refusals each with their typed reason;
 *     expiry, revocation and node binding each with their own detail; an
 *     unknown leaf and an unremotable leaf indistinguishable; every row
 *     classifying to its declared class.
 *  3. THE MIRRORS: RCX_LEAF_MAX equals the registry's path bound and every
 *     registered path satisfies the leaf rule; RCX_REQUEST_MAX_SIZE equals
 *     the frame payload bound.
 *
 * Not asserted: anything about a socket, a listener, a dispatcher or
 * storage — none exists for this channel yet. */

#include "test/test_core.h"

#include "config/command_catalog.h"
#include "controllers/remote_command_request.h"
#include "kernel/command_registry.h"
#include "net/file_service.h"

#include <stdio.h>
#include <string.h>

#define RCX_T_CAP_ID "0123456789abcdef0123456789abcdef"
#define RCX_T_LEAF "core.status"
#define RCX_T_INPUT "{\"a\":1}"
#define RCX_T_INPUT_LEN 7u
/* A registered leaf with no permit row (pinned the same way by
 * test_onion_remote_status): the never_remote case. */
#define RCX_T_NEVER_LEAF "core.network.onion.remote-status"
/* An owner_capability leaf and a second one, for the name check. */
#define RCX_T_OWNER_LEAF "dev.hotswap.apply"
#define RCX_T_OWNER_LEAF_B "ops.logs"
/* The longest leaf in the table. */
#define RCX_T_LONG_LEAF "zcode.workspace.source.bundle.fetch"
#define RCX_T_LEN(s) (sizeof(s) - 1)
#define RCX_T_NOW 2000

/* Const data, not state: this node, and another node that differs in one
 * byte. A live capability in these tests expires at 2001 and is bound to
 * k_node. */
static const uint8_t k_node[RCX_NODE_ID_SIZE] = {
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
};
static const uint8_t k_other_node[RCX_NODE_ID_SIZE] = {
    2, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
};

static void rcx_t_live_cap(struct rcx_capability *cap)
{
    memset(cap, 0, sizeof *cap);
    memcpy(cap->id, RCX_T_CAP_ID, RCX_CAPABILITY_ID_HEX_LEN);
    memcpy(cap->node_id, k_node, RCX_NODE_ID_SIZE);
    cap->expires_at = RCX_T_NOW + 1;
    cap->revoked = false;
    cap->leaf_count = 0;
}

static void rcx_t_names(struct rcx_capability *cap, const char *leaf)
{
    cap->leaf_count = 1;
    snprintf(cap->leaves[0], RCX_LEAF_MAX, "%s", leaf);
}

/* Build a frame from its fields with explicit lengths, so a test can also
 * build a frame that lies: leaf_len is how many bytes of `leaf` to copy, so
 * it must never exceed what `leaf` holds. input == NULL leaves the input
 * bytes untouched (the caller fills a large one). Returns the byte count
 * the frame claims: 42 + leaf_len + input_len.
 *
 * The integers are placed byte by byte on purpose: the parser reads them
 * through base/serialize_le.h, and a builder that went through the same
 * codec could not tell a wrong offset from a wrong codec. */
static uint32_t rcx_t_build(uint8_t *buf, const char *cap_id,
                            const char *leaf, uint16_t leaf_len,
                            const char *input, uint32_t input_len)
{
    memcpy(buf, RCX_WIRE_TAG, 3);
    buf[3] = (uint8_t)RCX_WIRE_VERSION;
    memcpy(buf + 4, cap_id, RCX_CAPABILITY_ID_HEX_LEN);
    buf[36] = (uint8_t)(leaf_len & 0xff);
    buf[37] = (uint8_t)(leaf_len >> 8);
    memcpy(buf + 38, leaf, leaf_len);
    buf[38 + leaf_len] = (uint8_t)(input_len & 0xff);
    buf[39 + leaf_len] = (uint8_t)((input_len >> 8) & 0xff);
    buf[40 + leaf_len] = (uint8_t)((input_len >> 16) & 0xff);
    buf[41 + leaf_len] = (uint8_t)((input_len >> 24) & 0xff);
    if (input)
        memcpy(buf + 42 + leaf_len, input, input_len);
    return 42u + leaf_len + input_len;
}

/* The reference frame: cap id, "core.status", {"a":1}. */
static uint32_t rcx_t_frame(uint8_t *buf)
{
    return rcx_t_build(buf, RCX_T_CAP_ID, RCX_T_LEAF,
                       (uint16_t)RCX_T_LEN(RCX_T_LEAF), RCX_T_INPUT,
                       RCX_T_INPUT_LEN);
}

/* ── 1. The parser ──────────────────────────────────────────────────── */

static int rcx_case_round_trip(void)
{
    int failures = 0;
    TEST("remote_command_request: a hand-built frame round-trips every field") {
        uint8_t buf[64];
        uint32_t len = rcx_t_frame(buf);
        struct rcx_request req;
        memset(&req, 0x5a, sizeof req);
        ASSERT_EQ(len, 60u);
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req), (int)RCX_PARSE_OK);
        ASSERT_STR_EQ(req.capability_id, RCX_T_CAP_ID);
        ASSERT_STR_EQ(req.leaf, RCX_T_LEAF);
        ASSERT_EQ(req.input_len, RCX_T_INPUT_LEN);
        /* The input is not copied: it points into the payload, after the
         * input length field. */
        ASSERT(req.input == buf + 42 + RCX_T_LEN(RCX_T_LEAF));
        ASSERT(memcmp(req.input, RCX_T_INPUT, RCX_T_INPUT_LEN) == 0);
        /* The strings are terminated inside the struct, not borrowed. */
        ASSERT(req.capability_id[RCX_CAPABILITY_ID_HEX_LEN] == '\0');
        ASSERT(req.leaf[RCX_T_LEN(RCX_T_LEAF)] == '\0');

        /* A flat agent-contract name and no input at all is well-formed;
         * the registry's own "input must be one JSON object" refusal
         * handles an empty input at dispatch. */
        len = rcx_t_build(buf, RCX_T_CAP_ID, "agent", 5, "", 0);
        ASSERT_EQ(len, 47u);
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req), (int)RCX_PARSE_OK);
        ASSERT_STR_EQ(req.leaf, "agent");
        ASSERT_EQ(req.input_len, 0u);
        ASSERT(req.input == buf + 47);

        /* A length-prefixed input may carry any bytes, NUL included. */
        len = rcx_t_build(buf, RCX_T_CAP_ID, "agent", 5, "{}\0{}", 5);
        ASSERT_EQ(len, 52u);
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req), (int)RCX_PARSE_OK);
        ASSERT_EQ(req.input_len, 5u);
        ASSERT(memcmp(req.input, "{}\0{}", 5) == 0);

        /* The capability id is not read as hex: any 32 bytes are carried
         * through verbatim, and an id this node does not hold is absent
         * whatever its bytes. */
        char raw_id[RCX_CAPABILITY_ID_HEX_LEN];
        for (size_t i = 0; i < RCX_CAPABILITY_ID_HEX_LEN; i++)
            raw_id[i] = (char)(0x80 + i);
        len = rcx_t_build(buf, raw_id, "agent", 5, "", 0);
        ASSERT_EQ(len, 47u);
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req), (int)RCX_PARSE_OK);
        ASSERT(memcmp(req.capability_id, raw_id, RCX_CAPABILITY_ID_HEX_LEN) == 0);
        ASSERT_STR_EQ(req.leaf, "agent");
    } _test_next: ;
    return failures;
}

static int rcx_case_too_short(void)
{
    int failures = 0;
    TEST("remote_command_request: too short — the prefix, then each declared length") {
        uint8_t buf[64];
        uint32_t len = rcx_t_frame(buf);
        struct rcx_request req;
        /* Every truncation of the 38-byte prefix is TOO_SHORT; byte 37, the
         * high byte of the leaf length, is the last of them. */
        for (uint32_t n = 0; n < RCX_REQUEST_PREFIX_SIZE; n++)
            ASSERT_EQ((int)rcx_parse_request(buf, n, &req),
                      (int)RCX_PARSE_TOO_SHORT);
        /* The leaf length says 11 but the frame ends after 5 leaf bytes. */
        ASSERT_EQ((int)rcx_parse_request(buf, RCX_REQUEST_PREFIX_SIZE + 5, &req),
                  (int)RCX_PARSE_TOO_SHORT);
        /* The leaf is whole but only 3 of the input length's 4 bytes are
         * (bytes 49..51 present, byte 52 absent). */
        ASSERT_EQ((int)rcx_parse_request(buf, 52, &req),
                  (int)RCX_PARSE_TOO_SHORT);
        /* The input length says 7 but the frame carries 6 input bytes. */
        ASSERT_EQ((int)rcx_parse_request(buf, len - 1, &req),
                  (int)RCX_PARSE_TOO_SHORT);
        /* One byte more at each boundary is exactly OK. */
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req), (int)RCX_PARSE_OK);
        /* The tag is read before the length: a short frame with a wrong
         * tag is TOO_SHORT, never BAD_TAG. */
        buf[0] = 'X';
        ASSERT_EQ((int)rcx_parse_request(buf, 37, &req),
                  (int)RCX_PARSE_TOO_SHORT);
    } _test_next: ;
    return failures;
}

static int rcx_case_bad_tag(void)
{
    int failures = 0;
    TEST("remote_command_request: bad tag — each of the three tag bytes, read before the version") {
        uint8_t buf[64];
        uint32_t len = rcx_t_frame(buf);
        struct rcx_request req;
        for (int i = 0; i < 3; i++) {
            uint8_t save = buf[i];
            buf[i] = (uint8_t)(save == 'X' ? 'Y' : 'X');
            ASSERT_EQ((int)rcx_parse_request(buf, len, &req),
                      (int)RCX_PARSE_BAD_TAG);
            buf[i] = save;
        }
        /* The file service's own five tags are refused by name, never
         * misread as a command request. */
        static const char *const others[] = { "ROM", "RMF", "RLS", "ALL", "RNG" };
        for (size_t i = 0; i < sizeof others / sizeof others[0]; i++) {
            memcpy(buf, others[i], 3);
            ASSERT_EQ((int)rcx_parse_request(buf, len, &req),
                      (int)RCX_PARSE_BAD_TAG);
        }
        /* Lowercase, and a NUL or a wrong letter as the third byte. */
        memcpy(buf, "rcx", 3);
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req), (int)RCX_PARSE_BAD_TAG);
        rcx_t_frame(buf);
        buf[2] = 0;
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req), (int)RCX_PARSE_BAD_TAG);
        buf[2] = 'x';
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req), (int)RCX_PARSE_BAD_TAG);
        /* A bad tag and a bad version: the tag is the one named. */
        rcx_t_frame(buf);
        buf[0] = 'X';
        buf[3] = 9;
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req), (int)RCX_PARSE_BAD_TAG);
    } _test_next: ;
    return failures;
}

static int rcx_case_bad_version(void)
{
    int failures = 0;
    TEST("remote_command_request: bad version — byte 3 is anything but 1") {
        uint8_t buf[64];
        uint32_t len = rcx_t_frame(buf);
        struct rcx_request req;
        static const uint8_t versions[] = { 0, 2, 0x7f, 0x80, 0xff };
        for (size_t i = 0; i < sizeof versions / sizeof versions[0]; i++) {
            buf[3] = versions[i];
            ASSERT_EQ((int)rcx_parse_request(buf, len, &req),
                      (int)RCX_PARSE_BAD_VERSION);
        }
        buf[3] = (uint8_t)RCX_WIRE_VERSION;
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req), (int)RCX_PARSE_OK);
        /* The version is read after the tag and before every length: a
         * wrong version on a frame with a bad leaf is BAD_VERSION. */
        buf[3] = 2;
        buf[36] = 0x80;
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req),
                  (int)RCX_PARSE_BAD_VERSION);
    } _test_next: ;
    return failures;
}

static int rcx_case_leaf_too_long(void)
{
    int failures = 0;
    TEST("remote_command_request: leaf too long — the length prefix at or over RCX_LEAF_MAX") {
        /* 127 bytes is the longest canonical leaf (RCX_LEAF_MAX - 1). */
        char longest[RCX_LEAF_MAX];
        memset(longest, 'a', RCX_LEAF_MAX - 1);
        longest[RCX_LEAF_MAX - 1] = '\0';
        uint8_t buf[42 + RCX_LEAF_MAX + RCX_T_INPUT_LEN];
        struct rcx_request req;
        uint32_t len = rcx_t_build(buf, RCX_T_CAP_ID, longest,
                                   (uint16_t)(RCX_LEAF_MAX - 1), RCX_T_INPUT,
                                   RCX_T_INPUT_LEN);
        ASSERT_EQ(len, 42u + RCX_LEAF_MAX - 1 + RCX_T_INPUT_LEN);
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req), (int)RCX_PARSE_OK);
        ASSERT_STR_EQ(req.leaf, longest);

        /* One byte more, 128 = 0x0080 LE: bytes 36..37 say 0x80, 0x00. The
         * 128 leaf bytes are copied from a buffer that holds them. */
        uint8_t over[RCX_LEAF_MAX];
        memset(over, 'a', sizeof over);
        len = rcx_t_build(buf, RCX_T_CAP_ID, (const char *)over,
                          RCX_LEAF_MAX, RCX_T_INPUT, RCX_T_INPUT_LEN);
        ASSERT_EQ(buf[36], 0x80);
        ASSERT_EQ(buf[37], 0x00);
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req),
                  (int)RCX_PARSE_LEAF_TOO_LONG);

        /* Larger claims are patched into the length field of a frame whose
         * leaf bytes are 4: the length is judged before the bytes. */
        len = rcx_t_build(buf, RCX_T_CAP_ID, "core", 4, "", 0);
        ASSERT_EQ(len, 46u);
        /* 0xffff: bytes 36..37 say 0xff, 0xff. */
        buf[36] = 0xff;
        buf[37] = 0xff;
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req),
                  (int)RCX_PARSE_LEAF_TOO_LONG);
        /* 200: bytes 36..37 say 0xc8, 0x00, with no leaf bytes present. */
        buf[36] = 0xc8;
        buf[37] = 0x00;
        ASSERT_EQ((int)rcx_parse_request(buf, RCX_REQUEST_PREFIX_SIZE, &req),
                  (int)RCX_PARSE_LEAF_TOO_LONG);
        /* ... while a 127-byte claim with no leaf bytes is TOO_SHORT: the
         * length is inside the bound, so the bytes are what is missing. */
        buf[36] = 127;
        ASSERT_EQ((int)rcx_parse_request(buf, RCX_REQUEST_PREFIX_SIZE, &req),
                  (int)RCX_PARSE_TOO_SHORT);
        /* 0x0100 (256): the high byte alone crosses the bound. */
        buf[36] = 0x00;
        buf[37] = 0x01;
        ASSERT_EQ((int)rcx_parse_request(buf, RCX_REQUEST_PREFIX_SIZE, &req),
                  (int)RCX_PARSE_LEAF_TOO_LONG);
    } _test_next: ;
    return failures;
}

static int rcx_case_leaf_invalid(void)
{
    int failures = 0;
    TEST("remote_command_request: leaf not a canonical dotted name is refused, never looked up") {
        uint8_t buf[42 + 64 + RCX_T_INPUT_LEN];
        struct rcx_request req;
        /* Each is one defect of the registry's path rule. */
        static const struct { const char *leaf; const char *why; } bad[] = {
            { "", "empty" },
            { "Core.status", "uppercase" },
            { "core.Status", "uppercase after the dot" },
            { "core..status", "empty token" },
            { ".core.status", "leading dot" },
            { "core.status.", "trailing dot" },
            { "core.st atus", "space" },
            { "core.status/x", "slash" },
            { "1core", "digit at a token start" },
            { "_core", "underscore at a token start" },
            { "-core", "hyphen at a token start" },
            { "core;status", "semicolon" },
            { " core", "leading space" },
            { "core status", "internal space" },
            { "core.status!", "punctuation" },
            { "core.stat\xc3s", "non-ascii byte" },
        };
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            uint32_t len = rcx_t_build(buf, RCX_T_CAP_ID, bad[i].leaf,
                                       (uint16_t)strlen(bad[i].leaf),
                                       RCX_T_INPUT, RCX_T_INPUT_LEN);
            printf("\n    %s: ", bad[i].why);
            ASSERT_EQ((int)rcx_parse_request(buf, len, &req),
                      (int)RCX_PARSE_LEAF_INVALID);
        }
        /* An embedded NUL is length-delimited: 11 wire bytes, "core", a
         * NUL, "status". The parser copies all 11 and judges all 11 — a
         * C-string reader would see the valid name "core". */
        uint32_t len = rcx_t_build(buf, RCX_T_CAP_ID, "core\0status", 11,
                                   RCX_T_INPUT, RCX_T_INPUT_LEN);
        ASSERT_EQ(len, 60u);
        printf("\n    embedded NUL: ");
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req),
                  (int)RCX_PARSE_LEAF_INVALID);
        /* A NUL that ends the name inside the declared length is still a
         * byte of it: "core", a NUL, 5 bytes in all. */
        len = rcx_t_build(buf, RCX_T_CAP_ID, "core\0", 5, RCX_T_INPUT,
                          RCX_T_INPUT_LEN);
        ASSERT_EQ(len, 54u);
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req),
                  (int)RCX_PARSE_LEAF_INVALID);

        /* And the rule accepts what the registry accepts: both surfaces the
         * class table covers, every token shape. */
        static const char *const good[] = {
            "a", "core", "core.status", "core.status.brief",
            "ops.debug.rom_seed.status", "fleet.steer.wiki-find",
            "ops.telemetry.runtime.resources", "agent", "getnodelog",
            RCX_T_LONG_LEAF, "a1", "a-1_2", "a.b.c.d.e",
        };
        for (size_t i = 0; i < sizeof good / sizeof good[0]; i++) {
            len = rcx_t_build(buf, RCX_T_CAP_ID, good[i],
                              (uint16_t)strlen(good[i]), RCX_T_INPUT,
                              RCX_T_INPUT_LEN);
            ASSERT_EQ((int)rcx_parse_request(buf, len, &req), (int)RCX_PARSE_OK);
            ASSERT_STR_EQ(req.leaf, good[i]);
        }
        /* The leaf is judged before the input: a bad leaf with no input
         * length field at all is LEAF_INVALID, not TOO_SHORT. */
        len = rcx_t_build(buf, RCX_T_CAP_ID, "Core", 4, "", 0);
        ASSERT_EQ(len, 46u);
        ASSERT_EQ((int)rcx_parse_request(buf, 42, &req), (int)RCX_PARSE_LEAF_INVALID);
    } _test_next: ;
    return failures;
}

static int rcx_case_input_too_large(void)
{
    int failures = 0;
    TEST("remote_command_request: input too large — over one frame, by plen or by the declared input length") {
        /* The largest frame that fits: 42 + 1 ("a") + 65453 = 65496 =
         * FS_MAX_PAYLOAD. The input length is 65453 = 0x0000ffad, LE in
         * bytes 39..42; one more, 65497, is 0x0000ffd9 and 65496 is
         * 0x0000ffd8. */
        static uint8_t big[RCX_REQUEST_MAX_SIZE + 1];
        struct rcx_request req;
        uint32_t len = rcx_t_build(big, RCX_T_CAP_ID, "a", 1, NULL,
                                   RCX_REQUEST_MAX_SIZE - 43);
        ASSERT_EQ(len, RCX_REQUEST_MAX_SIZE);
        ASSERT_EQ(big[39], 0xad);
        ASSERT_EQ(big[40], 0xff);
        ASSERT_EQ(big[41], 0x00);
        ASSERT_EQ(big[42], 0x00);
        memset(big + 43, 'x', RCX_REQUEST_MAX_SIZE - 43);
        ASSERT_EQ((int)rcx_parse_request(big, len, &req), (int)RCX_PARSE_OK);
        ASSERT_EQ(req.input_len, RCX_REQUEST_MAX_SIZE - 43);
        ASSERT_EQ(req.input[0], 'x');
        ASSERT_EQ(req.input[RCX_REQUEST_MAX_SIZE - 44], 'x');

        /* One byte more of payload is over the bound whatever the bytes. */
        big[len] = 0;
        ASSERT_EQ((int)rcx_parse_request(big, len + 1, &req),
                  (int)RCX_PARSE_INPUT_TOO_LARGE);
        /* The largest u32 plen a caller could pass. */
        ASSERT_EQ((int)rcx_parse_request(big, 0xffffffffu, &req),
                  (int)RCX_PARSE_INPUT_TOO_LARGE);

        /* A declared input length of 65497 could never fit one frame,
         * whatever plen says: bytes 39..42 say 0xd9, 0xff, 0x00, 0x00. */
        len = rcx_t_build(big, RCX_T_CAP_ID, "a", 1, "", 0);
        ASSERT_EQ(len, 43u);
        big[39] = 0xd9;
        big[40] = 0xff;
        big[41] = 0x00;
        big[42] = 0x00;
        ASSERT_EQ((int)rcx_parse_request(big, len, &req),
                  (int)RCX_PARSE_INPUT_TOO_LARGE);
        /* And the largest u32. */
        big[39] = 0xff;
        big[40] = 0xff;
        big[41] = 0xff;
        big[42] = 0xff;
        ASSERT_EQ((int)rcx_parse_request(big, len, &req),
                  (int)RCX_PARSE_INPUT_TOO_LARGE);
        /* The length is judged before the bytes: 65497 claimed with 100
         * input bytes present is TOO_LARGE, not TOO_SHORT. All four bytes
         * are written, so the value is the one named. */
        big[39] = 0xd9;
        big[40] = 0xff;
        big[41] = 0x00;
        big[42] = 0x00;
        ASSERT_EQ((int)rcx_parse_request(big, 43 + 100, &req),
                  (int)RCX_PARSE_INPUT_TOO_LARGE);
        /* 65496 declared is inside the bound and is merely short here. */
        big[39] = 0xd8;
        ASSERT_EQ((int)rcx_parse_request(big, 43 + 100, &req),
                  (int)RCX_PARSE_TOO_SHORT);
        /* ... and declared with nothing after it. */
        ASSERT_EQ((int)rcx_parse_request(big, len, &req), (int)RCX_PARSE_TOO_SHORT);
    } _test_next: ;
    return failures;
}

static int rcx_case_trailing_bytes(void)
{
    int failures = 0;
    TEST("remote_command_request: trailing bytes — anything after the declared input") {
        uint8_t buf[64];
        uint32_t len = rcx_t_frame(buf);
        struct rcx_request req;
        buf[len] = 0xee;
        ASSERT_EQ((int)rcx_parse_request(buf, len + 1, &req),
                  (int)RCX_PARSE_TRAILING_BYTES);
        buf[len + 1] = 0xee;
        ASSERT_EQ((int)rcx_parse_request(buf, len + 2, &req),
                  (int)RCX_PARSE_TRAILING_BYTES);
        /* The same frame without those bytes is OK. */
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req), (int)RCX_PARSE_OK);
        /* A frame with no input and one stray byte. */
        len = rcx_t_build(buf, RCX_T_CAP_ID, "agent", 5, "", 0);
        ASSERT_EQ(len, 47u);
        ASSERT_EQ((int)rcx_parse_request(buf, len + 1, &req),
                  (int)RCX_PARSE_TRAILING_BYTES);
        /* A stray NUL is still a byte. */
        buf[len] = 0;
        ASSERT_EQ((int)rcx_parse_request(buf, len + 1, &req),
                  (int)RCX_PARSE_TRAILING_BYTES);
        /* A declared input length one short of the bytes present. */
        rcx_t_frame(buf);
        buf[49] = 6;
        ASSERT_EQ((int)rcx_parse_request(buf, 60, &req),
                  (int)RCX_PARSE_TRAILING_BYTES);
    } _test_next: ;
    return failures;
}

static int rcx_case_lie_short(void)
{
    int failures = 0;
    TEST("remote_command_request: a leaf length that lies short is never accepted") {
        /* Build the reference frame, then say the leaf is 4 bytes ("core").
         * The parser then reads the input length from bytes 42..45, which
         * are ".", "s", "t", "a": 0x6174732e, far over one frame. Refused
         * by a later check, by name, and nothing is run. */
        uint8_t buf[64];
        uint32_t len = rcx_t_frame(buf);
        struct rcx_request req;
        buf[36] = 4;
        ASSERT_EQ(buf[42], '.');
        ASSERT_EQ(buf[43], 's');
        ASSERT_EQ(buf[44], 't');
        ASSERT_EQ(buf[45], 'a');
        ASSERT_EQ((int)rcx_parse_request(buf, len, &req),
                  (int)RCX_PARSE_INPUT_TOO_LARGE);
        /* ... and with the extra bytes cut off so the input length is
         * small, the surplus is trailing bytes. */
        uint32_t len4 = rcx_t_build(buf, RCX_T_CAP_ID, "core", 4, "", 0);
        ASSERT_EQ(len4, 46u);
        buf[46] = 0;
        ASSERT_EQ((int)rcx_parse_request(buf, 47, &req),
                  (int)RCX_PARSE_TRAILING_BYTES);
        /* The honest frame with the same leaf length parses, and names
         * exactly "core". */
        ASSERT_EQ((int)rcx_parse_request(buf, len4, &req), (int)RCX_PARSE_OK);
        ASSERT_STR_EQ(req.leaf, "core");
        ASSERT_EQ(req.input_len, 0u);
    } _test_next: ;
    return failures;
}

static int rcx_case_bad_arg(void)
{
    int failures = 0;
    TEST("remote_command_request: NULL payload or NULL out is a caller defect; a refusal leaves out zeroed") {
        uint8_t buf[64];
        uint32_t len = rcx_t_frame(buf);
        struct rcx_request req;
        struct rcx_request zero;
        memset(&zero, 0, sizeof zero);
        ASSERT_EQ((int)rcx_parse_request(NULL, len, &req), (int)RCX_PARSE_BAD_ARG);
        ASSERT_EQ((int)rcx_parse_request(NULL, 0, &req), (int)RCX_PARSE_BAD_ARG);
        ASSERT_EQ((int)rcx_parse_request(buf, len, NULL), (int)RCX_PARSE_BAD_ARG);
        /* NULL out with a NULL payload is still BAD_ARG, and crashes
         * nothing. */
        ASSERT_EQ((int)rcx_parse_request(NULL, 0, NULL), (int)RCX_PARSE_BAD_ARG);
        /* *out is zeroed before the first check, so even BAD_ARG leaves it
         * clean, and every refusal after it does too. */
        memset(&req, 0x5a, sizeof req);
        ASSERT_EQ((int)rcx_parse_request(NULL, len, &req), (int)RCX_PARSE_BAD_ARG);
        ASSERT(memcmp(&req, &zero, sizeof req) == 0);

        static const enum rcx_parse_result results[] = {
            RCX_PARSE_TOO_SHORT, RCX_PARSE_BAD_TAG, RCX_PARSE_BAD_VERSION,
            RCX_PARSE_LEAF_TOO_LONG, RCX_PARSE_LEAF_INVALID,
            RCX_PARSE_INPUT_TOO_LARGE, RCX_PARSE_TRAILING_BYTES,
        };
        for (size_t i = 0; i < sizeof results / sizeof results[0]; i++) {
            memset(&req, 0x5a, sizeof req);
            enum rcx_parse_result got;
            switch (results[i]) {
            case RCX_PARSE_TOO_SHORT:
                got = rcx_parse_request(buf, 10, &req);
                break;
            case RCX_PARSE_BAD_TAG:
                buf[0] = 'X';
                got = rcx_parse_request(buf, len, &req);
                buf[0] = 'R';
                break;
            case RCX_PARSE_BAD_VERSION:
                buf[3] = 2;
                got = rcx_parse_request(buf, len, &req);
                buf[3] = (uint8_t)RCX_WIRE_VERSION;
                break;
            case RCX_PARSE_LEAF_TOO_LONG:
                buf[36] = 0x80;
                got = rcx_parse_request(buf, len, &req);
                buf[36] = (uint8_t)RCX_T_LEN(RCX_T_LEAF);
                break;
            case RCX_PARSE_LEAF_INVALID:
                buf[38] = 'C';
                got = rcx_parse_request(buf, len, &req);
                buf[38] = 'c';
                break;
            case RCX_PARSE_INPUT_TOO_LARGE:
                /* bytes 49..52: the input length, over one frame. */
                buf[49] = 0xff;
                buf[50] = 0xff;
                buf[51] = 0xff;
                buf[52] = 0xff;
                got = rcx_parse_request(buf, len, &req);
                rcx_t_frame(buf);
                break;
            case RCX_PARSE_TRAILING_BYTES:
                buf[len] = 0xee;
                got = rcx_parse_request(buf, len + 1, &req);
                break;
            default:
                got = RCX_PARSE_BAD_ARG;
                break;
            }
            printf("\n    %s: ", rcx_parse_result_name(results[i]));
            ASSERT_EQ((int)got, (int)results[i]);
            ASSERT(memcmp(&req, &zero, sizeof req) == 0);
        }
    } _test_next: ;
    return failures;
}

/* ── 2. The classifier ──────────────────────────────────────────────── */

static int rcx_case_absent(void)
{
    int failures = 0;
    TEST("remote_command_request: a NULL capability is remote_capability_absent, before the leaf is read") {
        enum rcx_refusal why = RCX_REFUSAL_LEAF_NOT_NAMED;
        const char *detail = "stale";
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, RCX_T_LEN(RCX_T_LEAF), NULL,
                                         k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_ABSENT);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_NO_CAPABILITY);
        ASSERT_STR_EQ(detail, "no live capability for the presented id");
        ASSERT_STR_EQ(rcx_refusal_reason(RCX_REFUSE_ABSENT),
                      "remote_capability_absent");
        ASSERT_STR_EQ(rcx_refusal_name(why), "no_capability");
        /* The capability is checked first: without one, an unknown leaf and
         * an unremotable leaf are still ABSENT, and teach nothing. */
        ASSERT_EQ((int)rcx_classify_leaf("no.such.leaf", 12, NULL, k_node,
                                         RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_ABSENT);
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_NEVER_LEAF, RCX_T_LEN(RCX_T_NEVER_LEAF),
                                         NULL, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_ABSENT);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_NO_CAPABILITY);
        ASSERT_STR_EQ(detail, "no live capability for the presented id");
        /* Not even the node or the clock can turn it into another verdict. */
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, RCX_T_LEN(RCX_T_LEAF), NULL,
                                         NULL, -1, &why, &detail),
                  (int)RCX_REFUSE_ABSENT);
        /* Out-parameters are optional. */
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, RCX_T_LEN(RCX_T_LEAF), NULL,
                                         k_node, RCX_T_NOW, NULL, NULL),
                  (int)RCX_REFUSE_ABSENT);
    } _test_next: ;
    return failures;
}

static int rcx_case_invalid(void)
{
    int failures = 0;
    TEST("remote_command_request: expired, revoked and wrong-node are remote_capability_invalid, each with its own detail") {
        struct rcx_capability cap;
        enum rcx_refusal why;
        const char *detail;
        const size_t n = RCX_T_LEN(RCX_T_LEAF);
        rcx_t_live_cap(&cap);

        /* Expired: one second past, exactly now, and the forbidden 0. */
        cap.expires_at = RCX_T_NOW - 1;
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, n, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_INVALID);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_EXPIRED);
        ASSERT_STR_EQ(detail, "capability expired");
        ASSERT_STR_EQ(rcx_refusal_reason(RCX_REFUSE_INVALID),
                      "remote_capability_invalid");
        ASSERT_STR_EQ(rcx_refusal_name(why), "expired");
        cap.expires_at = RCX_T_NOW;
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, n, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_INVALID);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_EXPIRED);
        cap.expires_at = 0;
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, n, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_INVALID);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_EXPIRED);
        cap.expires_at = -1;
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, n, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_INVALID);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_EXPIRED);
        /* One second left is live. */
        cap.expires_at = RCX_T_NOW + 1;
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, n, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_ALLOW);

        /* Revoked, with a future expiry. */
        rcx_t_live_cap(&cap);
        cap.revoked = true;
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, n, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_INVALID);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_REVOKED);
        ASSERT_STR_EQ(detail, "capability revoked");
        ASSERT_STR_EQ(rcx_refusal_name(why), "revoked");
        /* Expired and revoked names expiry first: the design table's order. */
        cap.expires_at = RCX_T_NOW - 1;
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, n, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_INVALID);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_EXPIRED);

        /* Bound to another node: one differing byte is enough. */
        rcx_t_live_cap(&cap);
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, n, &cap, k_other_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_INVALID);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_WRONG_NODE);
        ASSERT_STR_EQ(detail, "capability bound to another node");
        ASSERT_STR_EQ(rcx_refusal_name(why), "wrong_node");
        /* A capability bound elsewhere, presented here. */
        memcpy(cap.node_id, k_other_node, RCX_NODE_ID_SIZE);
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, n, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_INVALID);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_WRONG_NODE);
        /* ... and the matching pair is live. */
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, n, &cap, k_other_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_ALLOW);
        /* No node identity to bind to refuses the same way. */
        rcx_t_live_cap(&cap);
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, n, &cap, NULL, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_INVALID);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_WRONG_NODE);
        /* Revoked and wrong node names revocation: still the table's order. */
        cap.revoked = true;
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, n, &cap, k_other_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_INVALID);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_REVOKED);

        /* An invalid capability is refused before the leaf is read: an
         * unknown leaf, and one the capability names, are still INVALID. */
        rcx_t_live_cap(&cap);
        cap.expires_at = 1;
        rcx_t_names(&cap, RCX_T_OWNER_LEAF);
        ASSERT_EQ((int)rcx_classify_leaf("no.such.leaf", 12, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_INVALID);
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_OWNER_LEAF, RCX_T_LEN(RCX_T_OWNER_LEAF),
                                         &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_INVALID);
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_NEVER_LEAF, RCX_T_LEN(RCX_T_NEVER_LEAF),
                                         &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_INVALID);
        ASSERT_STR_EQ(detail, "capability expired");

        /* The detail never carries the capability's contents: not its id,
         * not a leaf it names. */
        rcx_t_live_cap(&cap);
        cap.revoked = true;
        rcx_t_names(&cap, RCX_T_OWNER_LEAF);
        (void)rcx_classify_leaf(RCX_T_OWNER_LEAF, RCX_T_LEN(RCX_T_OWNER_LEAF), &cap,
                                k_node, RCX_T_NOW, &why, &detail);
        ASSERT(strstr(detail, RCX_T_CAP_ID) == NULL);
        ASSERT(strstr(detail, RCX_T_OWNER_LEAF) == NULL);

        /* A live capability bound to this node reaches a read_only leaf, and
         * the out-parameters say so. */
        rcx_t_live_cap(&cap);
        why = RCX_REFUSAL_LEAF_NOT_NAMED;
        detail = "stale";
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, n, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_ALLOW);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_NONE);
        ASSERT(detail == NULL);
        ASSERT_STR_EQ(rcx_refusal_name(why), "none");
        ASSERT(rcx_refusal_reason(RCX_ALLOW) == NULL);
        /* Out-parameters are optional. */
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, n, &cap, k_node, RCX_T_NOW, NULL, NULL),
                  (int)RCX_ALLOW);
    } _test_next: ;
    return failures;
}

static int rcx_case_leaf_refused(void)
{
    int failures = 0;
    TEST("remote_command_request: remote_leaf_refused — unknown and unremotable are one text; owner_capability needs its name") {
        struct rcx_capability cap;
        enum rcx_refusal why;
        const char *detail;
        const char *unknown_detail;
        const size_t owner_len = RCX_T_LEN(RCX_T_OWNER_LEAF);
        rcx_t_live_cap(&cap);

        /* An unknown leaf. */
        ASSERT_EQ((int)rcx_classify_leaf("no.such.leaf", 12, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_LEAF);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_LEAF_NOT_REMOTABLE);
        ASSERT_STR_EQ(detail, "leaf is not remotable; no capability widens it");
        ASSERT_STR_EQ(rcx_refusal_reason(RCX_REFUSE_LEAF), "remote_leaf_refused");
        ASSERT_STR_EQ(rcx_refusal_name(why), "leaf_not_remotable");
        unknown_detail = detail;

        /* A VALID capability naming a never_remote leaf — the grant the
         * design says mint refuses — is refused on the leaf, with the same
         * code, and byte-identical text: nothing tells the two apart. */
        rcx_t_names(&cap, RCX_T_NEVER_LEAF);
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_NEVER_LEAF, RCX_T_LEN(RCX_T_NEVER_LEAF),
                                         &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_LEAF);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_LEAF_NOT_REMOTABLE);
        ASSERT(strcmp(unknown_detail, detail) == 0);
        ASSERT(unknown_detail == detail);
        ASSERT_STR_EQ(rcx_refusal_reason(RCX_REFUSE_LEAF), "remote_leaf_refused");
        /* The never_remote leaf stays refused whatever else the capability
         * names. */
        rcx_t_names(&cap, RCX_T_OWNER_LEAF);
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_NEVER_LEAF, RCX_T_LEN(RCX_T_NEVER_LEAF),
                                         &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_LEAF);
        ASSERT(strcmp(unknown_detail, detail) == 0);

        /* An owner_capability leaf the capability does not name. */
        rcx_t_live_cap(&cap);
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_OWNER_LEAF, owner_len, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_LEAF);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_LEAF_NOT_NAMED);
        ASSERT_STR_EQ(detail, "leaf requires a capability that names it");
        ASSERT_STR_EQ(rcx_refusal_reason(RCX_REFUSE_LEAF), "remote_leaf_refused");
        ASSERT_STR_EQ(rcx_refusal_name(why), "leaf_not_named");
        /* Naming a different owner_capability leaf is still not naming it. */
        rcx_t_names(&cap, RCX_T_OWNER_LEAF_B);
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_OWNER_LEAF, owner_len, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_LEAF);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_LEAF_NOT_NAMED);
        /* A prefix, a suffix or a glob never names it: never a pattern. */
        static const char *const not_names[] = {
            "dev.hotswap", "dev.hotswap.appl", "dev.hotswap.apply.extra",
            "dev.hotswap.*", "dev.*", "*", "dev.hotswap.apply ",
            " DEV.HOTSWAP.APPLY", "dev.hotswap.apply\n",
        };
        for (size_t i = 0; i < sizeof not_names / sizeof not_names[0]; i++) {
            rcx_t_names(&cap, not_names[i]);
            printf("\n    not a name: \"%s\": ", not_names[i]);
            ASSERT_EQ((int)rcx_classify_leaf(RCX_T_OWNER_LEAF, owner_len, &cap, k_node, RCX_T_NOW, &why, &detail),
                      (int)RCX_REFUSE_LEAF);
            ASSERT_EQ((int)why, (int)RCX_REFUSAL_LEAF_NOT_NAMED);
        }
        /* Naming it exactly is allowed — and only the leaf that runs is the
         * one classified: the same capability is still refused another
         * owner_capability leaf. */
        rcx_t_names(&cap, RCX_T_OWNER_LEAF);
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_OWNER_LEAF, owner_len, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_ALLOW);
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_OWNER_LEAF_B, RCX_T_LEN(RCX_T_OWNER_LEAF_B),
                                         &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_LEAF);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_LEAF_NOT_NAMED);
        /* The name list is a list: the second row names the second leaf. */
        cap.leaf_count = 2;
        snprintf(cap.leaves[1], RCX_LEAF_MAX, "%s", RCX_T_OWNER_LEAF_B);
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_OWNER_LEAF_B, RCX_T_LEN(RCX_T_OWNER_LEAF_B),
                                         &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_ALLOW);
        /* A leaf_count past the array never widens: the rows that exist
         * are read, nothing past them, and a count alone grants nothing. */
        rcx_t_live_cap(&cap);
        cap.leaf_count = RCX_CAPABILITY_LEAVES_MAX + 5;
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_OWNER_LEAF_B, RCX_T_LEN(RCX_T_OWNER_LEAF_B),
                                         &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_LEAF);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_LEAF_NOT_NAMED);
        rcx_t_names(&cap, RCX_T_OWNER_LEAF);
        cap.leaf_count = RCX_CAPABILITY_LEAVES_MAX + 5;
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_OWNER_LEAF, owner_len, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_ALLOW);
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_OWNER_LEAF_B, RCX_T_LEN(RCX_T_OWNER_LEAF_B),
                                         &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_LEAF);
        /* The last row of the array is a row like any other. */
        rcx_t_live_cap(&cap);
        snprintf(cap.leaves[RCX_CAPABILITY_LEAVES_MAX - 1], RCX_LEAF_MAX, "%s",
                 RCX_T_OWNER_LEAF_B);
        cap.leaf_count = RCX_CAPABILITY_LEAVES_MAX;
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_OWNER_LEAF_B, RCX_T_LEN(RCX_T_OWNER_LEAF_B),
                                         &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_ALLOW);
        /* read_only needs no name. */
        rcx_t_live_cap(&cap);
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_LEAF, RCX_T_LEN(RCX_T_LEAF), &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_ALLOW);
        /* A non-canonical leaf is no leaf at all: refused as unknown, even
         * when the capability names that exact string. */
        rcx_t_names(&cap, "Core.Status");
        ASSERT_EQ((int)rcx_classify_leaf("Core.Status", 12, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_LEAF);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_LEAF_NOT_REMOTABLE);
        ASSERT(strcmp(unknown_detail, detail) == 0);
        /* No leaf at all. */
        ASSERT_EQ((int)rcx_classify_leaf("", 0, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_LEAF);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_LEAF_NOT_REMOTABLE);
        ASSERT_EQ((int)rcx_classify_leaf(NULL, 0, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_LEAF);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_LEAF_NOT_REMOTABLE);
        /* A length that cuts a real leaf short names no leaf. */
        ASSERT_EQ((int)rcx_classify_leaf(RCX_T_OWNER_LEAF, owner_len - 1, &cap, k_node, RCX_T_NOW, &why, &detail),
                  (int)RCX_REFUSE_LEAF);
        ASSERT_EQ((int)why, (int)RCX_REFUSAL_LEAF_NOT_REMOTABLE);
    } _test_next: ;
    return failures;
}

static int rcx_case_table(void)
{
    int failures = 0;
    TEST("remote_command_request: every row of the compiled class table classifies to its declared class") {
        size_t n = 0;
        const struct rcx_class_row *rows = rcx_class_table(&n);
        ASSERT(rows != NULL);
        /* 112 rows today. A floor, so a hollow include cannot pass. */
        ASSERT(n >= 100);
        ASSERT(rcx_class_table(NULL) == rows);
        int read_only = 0, owner = 0;
        for (size_t i = 0; i < n; i++) {
            const char *leaf = rows[i].leaf;
            size_t len = strlen(leaf);
            printf("\n    %s (%d): ", leaf, (int)rows[i].cls);
            /* A row is a canonical leaf, found once, by its own lookup. */
            ASSERT(len > 0 && len < RCX_LEAF_MAX);
            ASSERT(rcx_leaf_name_valid(leaf, len));
            ASSERT(rcx_class_find(leaf, len) == &rows[i]);
            ASSERT(rcx_class_find(leaf, len - 1) != &rows[i]);
            for (size_t j = i + 1; j < n; j++)
                ASSERT(strcmp(leaf, rows[j].leaf) != 0);
            /* Permitting rows state their reason. */
            if (rows[i].cls != REMOTE_CLASS_NEVER)
                ASSERT(rows[i].reason && rows[i].reason[0]);

            /* A live capability naming exactly this leaf, and one naming
             * nothing: the declared class decides between them. */
            struct rcx_capability named, silent;
            enum rcx_refusal why = RCX_REFUSAL_NONE;
            const char *detail = NULL;
            rcx_t_live_cap(&named);
            rcx_t_names(&named, leaf);
            rcx_t_live_cap(&silent);
            enum rcx_verdict v_named =
                rcx_classify_leaf(leaf, len, &named, k_node, RCX_T_NOW, &why, &detail);
            enum rcx_verdict v_silent =
                rcx_classify_leaf(leaf, len, &silent, k_node, RCX_T_NOW, &why, &detail);
            switch (rows[i].cls) {
            case REMOTE_CLASS_READ_ONLY:
                read_only++;
                ASSERT_EQ((int)v_named, (int)RCX_ALLOW);
                ASSERT_EQ((int)v_silent, (int)RCX_ALLOW);
                break;
            case REMOTE_CLASS_OWNER_CAPABILITY:
                owner++;
                ASSERT_EQ((int)v_named, (int)RCX_ALLOW);
                ASSERT_EQ((int)v_silent, (int)RCX_REFUSE_LEAF);
                ASSERT_EQ((int)why, (int)RCX_REFUSAL_LEAF_NOT_NAMED);
                ASSERT_STR_EQ(rcx_refusal_reason(RCX_REFUSE_LEAF), "remote_leaf_refused");
                break;
            case REMOTE_CLASS_NEVER:
                ASSERT_EQ((int)v_named, (int)RCX_REFUSE_LEAF);
                ASSERT_EQ((int)v_silent, (int)RCX_REFUSE_LEAF);
                ASSERT_EQ((int)why, (int)RCX_REFUSAL_LEAF_NOT_REMOTABLE);
                break;
            default:
                ASSERT(0 && "a row with a class outside enum rcx_class");
                break;
            }
        }
        /* Both permitting classes are present, and the leaves the design
         * argues over are where it says. */
        ASSERT(read_only > 0 && owner > 0);
        ASSERT_EQ((int)rcx_class_find("core.status", 11)->cls, (int)REMOTE_CLASS_READ_ONLY);
        ASSERT_EQ((int)rcx_class_find(RCX_T_OWNER_LEAF, RCX_T_LEN(RCX_T_OWNER_LEAF))->cls,
                  (int)REMOTE_CLASS_OWNER_CAPABILITY);
        ASSERT_EQ((int)rcx_class_find(RCX_T_OWNER_LEAF_B, RCX_T_LEN(RCX_T_OWNER_LEAF_B))->cls,
                  (int)REMOTE_CLASS_OWNER_CAPABILITY);
        ASSERT_EQ((int)rcx_class_find(RCX_T_LONG_LEAF, RCX_T_LEN(RCX_T_LONG_LEAF))->cls,
                  (int)REMOTE_CLASS_OWNER_CAPABILITY);
        /* A leaf with no row is NEVER: NULL from the lookup, refused by the
         * classifier. */
        ASSERT(rcx_class_find(RCX_T_NEVER_LEAF, RCX_T_LEN(RCX_T_NEVER_LEAF)) == NULL);
        ASSERT(rcx_class_find("no.such.leaf", 12) == NULL);
        ASSERT(rcx_class_find(NULL, 0) == NULL);
        /* Lookup is exact: case and length. */
        ASSERT(rcx_class_find("Core.Status", 11) == NULL);
        ASSERT(rcx_class_find("core.statu", 10) == NULL);
        ASSERT(rcx_class_find("core.statusx", 12) == NULL);
    } _test_next: ;
    return failures;
}

/* ── 3. The mirrors ────────────────────────────────────────────────── */

static int rcx_case_mirrors(void)
{
    int failures = 0;
    TEST("remote_command_request: the leaf rule is the registry's path rule and the size bound is one frame") {
        ASSERT_EQ((unsigned long)RCX_LEAF_MAX, (unsigned long)ZCL_COMMAND_MAX_PATH);
        ASSERT_EQ((unsigned long)RCX_REQUEST_MAX_SIZE, (unsigned long)FS_MAX_PAYLOAD);
        ASSERT_EQ((unsigned long)RCX_REQUEST_MAX_SIZE, 65496ul);
        ASSERT_EQ((unsigned long)RCX_REQUEST_PREFIX_SIZE, 38ul);
        ASSERT_EQ((unsigned long)RCX_CAPABILITY_ID_HEX_LEN, 32ul);
        /* Every registered path, branches included, satisfies the leaf
         * rule, so no registered leaf can be refused as malformed — and
         * the registry is not empty, so the loop means something. */
        const struct zcl_command_registry *reg = zcl_command_catalog();
        ASSERT(reg != NULL);
        ASSERT(reg->count > 0);
        size_t checked = 0;
        bool saw_core_status = false;
        for (size_t i = 0; i < reg->count; i++) {
            const char *path = reg->commands[i].path;
            ASSERT(rcx_leaf_name_valid(path, strlen(path)));
            saw_core_status = saw_core_status || strcmp(path, "core.status") == 0;
            checked++;
        }
        ASSERT_EQ(checked, reg->count);
        ASSERT(saw_core_status);

        /* One stable token per code, and the design's three reasons byte
         * for byte. */
        ASSERT_STR_EQ(rcx_parse_result_name(RCX_PARSE_OK), "ok");
        ASSERT_STR_EQ(rcx_parse_result_name(RCX_PARSE_BAD_ARG), "bad_arg");
        ASSERT_STR_EQ(rcx_parse_result_name(RCX_PARSE_TOO_SHORT), "too_short");
        ASSERT_STR_EQ(rcx_parse_result_name(RCX_PARSE_BAD_TAG), "bad_tag");
        ASSERT_STR_EQ(rcx_parse_result_name(RCX_PARSE_BAD_VERSION), "bad_version");
        ASSERT_STR_EQ(rcx_parse_result_name(RCX_PARSE_LEAF_TOO_LONG), "leaf_too_long");
        ASSERT_STR_EQ(rcx_parse_result_name(RCX_PARSE_LEAF_INVALID), "leaf_invalid");
        ASSERT_STR_EQ(rcx_parse_result_name(RCX_PARSE_INPUT_TOO_LARGE), "input_too_large");
        ASSERT_STR_EQ(rcx_parse_result_name(RCX_PARSE_TRAILING_BYTES), "trailing_bytes");
        ASSERT_STR_EQ(rcx_parse_result_name((enum rcx_parse_result)(RCX_PARSE_TRAILING_BYTES + 1)), "unknown");
        ASSERT_STR_EQ(rcx_parse_result_name((enum rcx_parse_result)-1), "unknown");
        ASSERT_STR_EQ(rcx_refusal_name(RCX_REFUSAL_NONE), "none");
        ASSERT_STR_EQ(rcx_refusal_name(RCX_REFUSAL_NO_CAPABILITY), "no_capability");
        ASSERT_STR_EQ(rcx_refusal_name(RCX_REFUSAL_EXPIRED), "expired");
        ASSERT_STR_EQ(rcx_refusal_name(RCX_REFUSAL_REVOKED), "revoked");
        ASSERT_STR_EQ(rcx_refusal_name(RCX_REFUSAL_WRONG_NODE), "wrong_node");
        ASSERT_STR_EQ(rcx_refusal_name(RCX_REFUSAL_LEAF_NOT_REMOTABLE), "leaf_not_remotable");
        ASSERT_STR_EQ(rcx_refusal_name(RCX_REFUSAL_LEAF_NOT_NAMED), "leaf_not_named");
        ASSERT_STR_EQ(rcx_refusal_name((enum rcx_refusal)(RCX_REFUSAL_LEAF_NOT_NAMED + 1)), "unknown");
        ASSERT_STR_EQ(rcx_refusal_reason(RCX_REFUSE_ABSENT), "remote_capability_absent");
        ASSERT_STR_EQ(rcx_refusal_reason(RCX_REFUSE_INVALID), "remote_capability_invalid");
        ASSERT_STR_EQ(rcx_refusal_reason(RCX_REFUSE_LEAF), "remote_leaf_refused");
        /* The three reasons are distinct tokens. */
        ASSERT(strcmp(rcx_refusal_reason(RCX_REFUSE_ABSENT), rcx_refusal_reason(RCX_REFUSE_INVALID)) != 0);
        ASSERT(strcmp(rcx_refusal_reason(RCX_REFUSE_INVALID), rcx_refusal_reason(RCX_REFUSE_LEAF)) != 0);
    } _test_next: ;
    return failures;
}

static int rcx_case_unterminated_scope(void)
{
    struct rcx_capability cap;
    /* Include trailing padding so an unbounded scan cannot stop there. */
    memset(&cap, 'x', sizeof cap);
    memcpy(cap.node_id, k_node, sizeof cap.node_id);
    cap.expires_at = RCX_T_NOW + 1;
    cap.revoked = false;
    cap.leaf_count = RCX_CAPABILITY_LEAVES_MAX;
    enum rcx_refusal why;
    const size_t len = RCX_T_LEN(RCX_T_OWNER_LEAF);
    int failures = 0;
    TEST("remote_command_request: unterminated scope rows stay bounded") {
        ASSERT_EQ(rcx_classify_leaf(RCX_T_OWNER_LEAF, len, &cap, k_node,
                                   RCX_T_NOW, &why, NULL), RCX_REFUSE_LEAF);
        ASSERT_EQ(why, RCX_REFUSAL_LEAF_NOT_NAMED);
        /* Matching bytes without a terminator must still refuse. */
        char *last = cap.leaves[RCX_CAPABILITY_LEAVES_MAX - 1];
        memcpy(last, RCX_T_OWNER_LEAF, len);
        ASSERT_EQ(rcx_classify_leaf(RCX_T_OWNER_LEAF, len, &cap, k_node,
                                   RCX_T_NOW, &why, NULL), RCX_REFUSE_LEAF);
        last[len] = '\0';
        ASSERT_EQ(rcx_classify_leaf(RCX_T_OWNER_LEAF, len, &cap, k_node,
                                   RCX_T_NOW, &why, NULL), RCX_ALLOW);
        ASSERT_EQ(why, RCX_REFUSAL_NONE);
        last[len - 1] = '\0';
        ASSERT_EQ(rcx_classify_leaf(RCX_T_OWNER_LEAF, len, &cap, k_node,
                                   RCX_T_NOW, &why, NULL), RCX_REFUSE_LEAF);
    } _test_next: ;
    return failures;
}

int test_remote_command_request(void)
{
    printf("\n=== remote_command_request (RCX parser + leaf classifier) tests ===\n");
    int failures = 0;

    failures += rcx_case_round_trip();
    failures += rcx_case_too_short();
    failures += rcx_case_bad_tag();
    failures += rcx_case_bad_version();
    failures += rcx_case_leaf_too_long();
    failures += rcx_case_leaf_invalid();
    failures += rcx_case_input_too_large();
    failures += rcx_case_trailing_bytes();
    failures += rcx_case_lie_short();
    failures += rcx_case_bad_arg();
    failures += rcx_case_absent();
    failures += rcx_case_invalid();
    failures += rcx_case_leaf_refused();
    failures += rcx_case_unterminated_scope();
    failures += rcx_case_table();
    failures += rcx_case_mirrors();

    printf("=== remote_command_request: %d failure(s) ===\n", failures);
    return failures;
}
