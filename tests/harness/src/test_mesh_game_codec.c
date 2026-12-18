/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Check the established game frame codec and refusal bounds. */
#include "test/test_core.h"
#include "config/boot_mesh_game.h"
#include <string.h>

static void game_hello(struct mesh_game_frame *out, const uint8_t zid[32])
{
    memset(out, 0, sizeof(*out));
    out->kind = MESH_GAME_KIND_HELLO;
    memcpy(out->body.hello.zid, zid, 32);
    memset(out->body.hello.roster_digest, 0xa5, 32);
}

static void game_roster(struct mesh_game_frame *out, const uint8_t zid[32],
                        uint8_t rows)
{
    memset(out, 0, sizeof(*out));
    out->kind = MESH_GAME_KIND_ROSTER;
    memcpy(out->body.roster.zid, zid, 32);
    out->body.roster.asset_count = 2u; /* airship, escort */
    out->body.roster.row_count = rows;
    for (uint8_t i = 0; i < rows; i++) {
        memset(out->body.roster.rows[i].noise_fingerprint, (int)(i + 1u), 32);
        out->body.roster.rows[i].reachable = (i == 0);
        out->body.roster.rows[i].assets[0] = (i == 0) ? 1u : 0u;
    }
}

static void game_match_open(struct mesh_game_frame *out, uint8_t airships)
{
    memset(out, 0, sizeof(*out));
    out->kind = MESH_GAME_KIND_MATCH_OPEN;
    out->body.match_open.seed = UINT64_C(0x5eed);
    out->body.match_open.airships = airships;
}

static void game_match_state(struct mesh_game_frame *out, uint32_t tick,
                             uint8_t airships)
{
    memset(out, 0, sizeof(*out));
    out->kind = MESH_GAME_KIND_MATCH_STATE;
    out->body.match_state.tick = tick;
    out->body.match_state.airships = airships;
    for (uint8_t i = 0; i < airships; i++)
        memset(out->body.match_state.poses[i], (int)i, MESH_GAME_POSE_BYTES);
}

static_assert(6u + 32u * MESH_GAME_POSE_BYTES == 2054u,
              "32 airships encode to 2054 bytes");

static int test_mesh_game_airship_bounds(void)
{
    int failures = 0;
    TEST("mesh game: 32-airship compose is 2054 bytes, empty round-trips, "
         "count 255 overflows") {
        struct mesh_game_frame in, out;
        uint8_t wire[MESH_GAME_FRAME_MAX];
        size_t len;

        game_match_state(&in, 7u, 32u);
        len = mesh_game_compose(&in, wire, sizeof(wire));
        ASSERT_EQ(len, (size_t)2054);
        ASSERT_EQ(mesh_game_parse(wire, len, &out), MESH_GAME_OK);
        ASSERT_EQ(out.body.match_state.airships, (uint8_t)32);
        ASSERT_EQ(out.body.match_state.tick, (uint32_t)7);
        ASSERT(memcmp(out.body.match_state.poses[31],
                      in.body.match_state.poses[31], MESH_GAME_POSE_BYTES) == 0);

        game_match_state(&in, 9u, 0u);
        len = mesh_game_compose(&in, wire, sizeof(wire));
        ASSERT_EQ(len, (size_t)6);
        ASSERT_EQ(mesh_game_parse(wire, len, &out), MESH_GAME_OK);
        ASSERT_EQ(out.body.match_state.airships, (uint8_t)0);
        ASSERT_EQ(out.body.match_state.tick, (uint32_t)9);

        wire[5] = 255u;
        ASSERT_EQ(mesh_game_parse(wire, len, &out), MESH_GAME_STATE_OVERFLOW);
        PASS();
    }

_test_next:
    return failures;
}

int test_mesh_game_codec(void);
int test_mesh_game_codec(void)
{
    int failures = 0;
    uint8_t zid[32];
    memset(zid, 0x77, sizeof(zid));
    TEST("mesh game: every frame kind survives compose and parse, and a "
         "truncated body is refused rather than half-read") {
        struct mesh_game_frame in, out;
        uint8_t wire[MESH_GAME_FRAME_MAX];
        size_t len;

        game_hello(&in, zid);
        len = mesh_game_compose(&in, wire, sizeof(wire));
        ASSERT_EQ(len, (size_t)65);
        ASSERT_EQ(mesh_game_parse(wire, len, &out), MESH_GAME_OK);
        ASSERT(memcmp(out.body.hello.zid, in.body.hello.zid, 32) == 0);
        ASSERT(memcmp(out.body.hello.roster_digest,
                      in.body.hello.roster_digest, 32) == 0);
        ASSERT_EQ(mesh_game_parse(wire, len - 1u, &out), MESH_GAME_MALFORMED);

        game_roster(&in, zid, 3u);
        len = mesh_game_compose(&in, wire, sizeof(wire));
        ASSERT(len != 0);
        ASSERT_EQ(mesh_game_parse(wire, len, &out), MESH_GAME_OK);
        ASSERT_EQ(out.body.roster.row_count, (uint8_t)3);
        ASSERT(out.body.roster.rows[0].reachable);
        ASSERT(!out.body.roster.rows[1].reachable);
        ASSERT_EQ(out.body.roster.rows[0].assets[0], (uint8_t)1);
        ASSERT_EQ(mesh_game_parse(wire, len - 1u, &out), MESH_GAME_MALFORMED);
        /* An asset vocabulary that is not this build's is named, never
         * read as a shorter row. */
        wire[33] = (uint8_t)(MESH_GAME_ASSET_MAX + 1u);
        ASSERT_EQ(mesh_game_parse(wire, len, &out),
                  MESH_GAME_ASSET_VOCABULARY);

        game_match_open(&in, 5u);
        len = mesh_game_compose(&in, wire, sizeof(wire));
        ASSERT_EQ(len, (size_t)10);
        ASSERT_EQ(mesh_game_parse(wire, len, &out), MESH_GAME_OK);
        ASSERT_EQ(out.body.match_open.seed, UINT64_C(0x5eed));
        ASSERT_EQ(out.body.match_open.airships, (uint8_t)5);

        game_match_state(&in, 42u, 4u);
        len = mesh_game_compose(&in, wire, sizeof(wire));
        ASSERT_EQ(len, (size_t)6 + 4u * MESH_GAME_POSE_BYTES);
        ASSERT_EQ(mesh_game_parse(wire, len, &out), MESH_GAME_OK);
        ASSERT_EQ(out.body.match_state.tick, (uint32_t)42);
        ASSERT_EQ(out.body.match_state.airships, (uint8_t)4);
        ASSERT(memcmp(out.body.match_state.poses[3], in.body.match_state.poses[3],
                      MESH_GAME_POSE_BYTES) == 0);
        /* A state frame claiming more airships than the wire can carry is
         * named before a single pose is copied. */
        wire[5] = (uint8_t)(MESH_GAME_AIRSHIPS_MAX + 1u);
        ASSERT_EQ(mesh_game_parse(wire, len, &out), MESH_GAME_STATE_OVERFLOW);

        memset(&in, 0, sizeof(in));
        in.kind = MESH_GAME_KIND_MATCH_CLOSE;
        in.body.match_close.reason_len = 5u;
        memcpy(in.body.match_close.reason, "spent", 5);
        len = mesh_game_compose(&in, wire, sizeof(wire));
        ASSERT_EQ(len, (size_t)7);
        ASSERT_EQ(mesh_game_parse(wire, len, &out), MESH_GAME_OK);
        ASSERT(strcmp(out.body.match_close.reason, "spent") == 0);

        wire[0] = 0x00;
        ASSERT_EQ(mesh_game_parse(wire, len, &out), MESH_GAME_UNKNOWN_KIND);
        ASSERT(strcmp(mesh_game_refusal_string(MESH_GAME_STATE_OVERFLOW),
                      "game_state_overflow") == 0);
        PASS();
    }

_test_next:
    return failures + test_mesh_game_airship_bounds();
}
