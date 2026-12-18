/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: The `game` stream service: the codec for its five frames and
 * the session that admits them in order (see the header). The stream owns
 * the framing, the table, the credit and the tick; this owns the shape of
 * what rides inside and the named end of anything that does not fit. */

// one-result-type-ok:closed-security-verdict — parse and the admission
// steps return one bounded verdict a caller must branch on; no diagnostic
// text crosses the wire, only the refusal token.

#include "config/boot_mesh_game.h"

#include "base/serialize_le.h"

#include <string.h>


/* The asset vocabulary this build carries, counted from the rule table
 * itself. A table that grows past the wire's bound stops the build here
 * rather than truncating a fleet's escorts on the wire. */
enum {
    MESH_GAME_LOCAL_ASSETS = 0
#define AIRSHIP_ASSET(name_) +1
#include "../fleet_airship_rules.def"
#undef AIRSHIP_ASSET
};
static_assert(MESH_GAME_LOCAL_ASSETS > 0,
              "the airship rule table declares no asset for a roster to carry");
static_assert(MESH_GAME_LOCAL_ASSETS <= (int)MESH_GAME_ASSET_MAX,
              "engine/composition/fleet_airship_rules.def declares more assets "
              "than one game roster row can carry; raise MESH_GAME_ASSET_MAX "
              "and the wire contract together");


/* ── Frame codec ─────────────────────────────────────────────────────── */

const char *mesh_game_refusal_string(enum mesh_game_refusal reason)
{
    switch (reason) {
    case MESH_GAME_OK:
        return "game_ok";
    case MESH_GAME_UNKNOWN_KIND:
        return "game_unknown_kind";
    case MESH_GAME_MALFORMED:
        return "game_malformed";
    case MESH_GAME_SEQUENCE:
        return "game_sequence";
    case MESH_GAME_HELLO_IDENTITY_MISMATCH:
        return "game_hello_identity_mismatch";
    case MESH_GAME_ROSTER_IDENTITY_MISMATCH:
        return "game_roster_identity_mismatch";
    case MESH_GAME_ROSTER_OVERFLOW:
        return "game_roster_overflow";
    case MESH_GAME_ASSET_VOCABULARY:
        return "game_asset_vocabulary";
    case MESH_GAME_STATE_OVERFLOW:
        return "game_state_overflow";
    case MESH_GAME_PEER_UNPAIRED:
        return "game_peer_unpaired";
    case MESH_GAME_ROUTE_PENDING:
        return "game_route_pending";
    case MESH_GAME_PEER_OFFLINE:
        return "game_peer_offline";
    case MESH_GAME_UNAVAILABLE:
        return "game_unavailable";
    }
    return "game_unavailable";
}

static size_t game_roster_bytes(const struct mesh_game_roster *roster)
{
    return 35u + (size_t)roster->row_count * (33u + roster->asset_count);
}

static size_t game_compose_hello(const struct mesh_game_frame *frame,
                                 uint8_t *out, size_t cap)
{
    size_t used = 1;

    if (cap < 65u)
        return 0;
    memcpy(out + used, frame->body.hello.zid, 32);
    memcpy(out + used + 32u, frame->body.hello.roster_digest, 32);
    return 65u;
}

static size_t game_compose_roster(const struct mesh_game_roster *r,
                                  uint8_t *out, size_t cap)
{
    size_t used = 1;

    if (r->row_count > MESH_GAME_ROSTER_ROWS_MAX ||
        r->asset_count > MESH_GAME_ASSET_MAX || cap < game_roster_bytes(r))
        return 0;
    memcpy(out + used, r->zid, 32);
    used += 32u;
    out[used++] = r->asset_count;
    out[used++] = r->row_count;
    for (uint8_t i = 0; i < r->row_count; i++) {
        memcpy(out + used, r->rows[i].noise_fingerprint, 32);
        used += 32u;
        out[used++] = r->rows[i].reachable ? 1u : 0u;
        memcpy(out + used, r->rows[i].assets, r->asset_count);
        used += r->asset_count;
    }
    return used;
}

static size_t game_compose_match_open(const struct mesh_game_frame *frame,
                                      uint8_t *out, size_t cap)
{
    size_t used = 1;

    if (cap < 10u || frame->body.match_open.airships > MESH_GAME_AIRSHIPS_MAX)
        return 0;
    zcl_write_u64_le(out + used, frame->body.match_open.seed);
    out[used + 8u] = frame->body.match_open.airships;
    return 10u;
}

static size_t game_compose_match_state(const struct mesh_game_match_state *s,
                                       uint8_t *out, size_t cap)
{
    size_t used = 1;
    size_t need = 6u + (size_t)s->airships * MESH_GAME_POSE_BYTES;

    if (s->airships > MESH_GAME_AIRSHIPS_MAX || cap < need)
        return 0;
    zcl_write_u32_le(out + used, s->tick);
    used += 4u;
    out[used++] = s->airships;
    for (uint8_t i = 0; i < s->airships; i++) {
        memcpy(out + used, s->poses[i], MESH_GAME_POSE_BYTES);
        used += MESH_GAME_POSE_BYTES;
    }
    return used;
}

static size_t game_compose_match_close(const struct mesh_game_frame *frame,
                                       uint8_t *out, size_t cap)
{
    size_t used = 1;
    uint8_t len = frame->body.match_close.reason_len;

    if (len > MESH_GAME_REASON_MAX || cap < (size_t)len + 2u)
        return 0;
    out[used++] = len;
    memcpy(out + used, frame->body.match_close.reason, len);
    return used + len;
}

size_t mesh_game_compose(const struct mesh_game_frame *frame, uint8_t *out,
                         size_t cap)
{
    size_t used = 0;

    if (!frame || !out)
        return 0;
    /* Each composer checks the kind's own bounds before it writes, so the
     * kind byte goes in only once a frame is known to fit. */
    switch (frame->kind) {
    case MESH_GAME_KIND_HELLO:
        used = game_compose_hello(frame, out, cap);
        break;
    case MESH_GAME_KIND_ROSTER:
        used = game_compose_roster(&frame->body.roster, out, cap);
        break;
    case MESH_GAME_KIND_MATCH_OPEN:
        used = game_compose_match_open(frame, out, cap);
        break;
    case MESH_GAME_KIND_MATCH_STATE:
        used = game_compose_match_state(&frame->body.match_state, out, cap);
        break;
    case MESH_GAME_KIND_MATCH_CLOSE:
        used = game_compose_match_close(frame, out, cap);
        break;
    }
    if (used)
        out[0] = (uint8_t)frame->kind;
    return used;
}

static enum mesh_game_refusal game_parse_hello(const uint8_t *in, size_t len,
                                               struct mesh_game_frame *out)
{
    size_t at = 1;

    if (len != 65u)
        return MESH_GAME_MALFORMED;
    out->kind = MESH_GAME_KIND_HELLO;
    memcpy(out->body.hello.zid, in + at, 32);
    memcpy(out->body.hello.roster_digest, in + at + 32u, 32);
    return MESH_GAME_OK;
}

static enum mesh_game_refusal game_parse_roster(const uint8_t *in, size_t len,
                                                struct mesh_game_frame *out)
{
    struct mesh_game_roster *r = &out->body.roster;
    size_t at = 1;

    if (len < 35u)
        return MESH_GAME_MALFORMED;
    out->kind = MESH_GAME_KIND_ROSTER;
    memcpy(r->zid, in + at, 32);
    at += 32u;
    r->asset_count = in[at++];
    r->row_count = in[at++];
    if (r->asset_count != (uint8_t)MESH_GAME_LOCAL_ASSETS)
        return MESH_GAME_ASSET_VOCABULARY;
    if (r->row_count > MESH_GAME_ROSTER_ROWS_MAX)
        return MESH_GAME_ROSTER_OVERFLOW;
    if (len != game_roster_bytes(r))
        return MESH_GAME_MALFORMED;
    for (uint8_t i = 0; i < r->row_count; i++) {
        memcpy(r->rows[i].noise_fingerprint, in + at, 32);
        at += 32u;
        /* Compose writes 0 or 1; any other byte is a second wire form. */
        if (in[at] > 1u)
            return MESH_GAME_MALFORMED;
        r->rows[i].reachable = in[at++] == 1u;
        memcpy(r->rows[i].assets, in + at, r->asset_count);
        at += r->asset_count;
    }
    return MESH_GAME_OK;
}

static enum mesh_game_refusal game_parse_match_open(const uint8_t *in,
                                                    size_t len,
                                                    struct mesh_game_frame *out)
{
    size_t at = 1;

    if (len != 10u)
        return MESH_GAME_MALFORMED;
    out->kind = MESH_GAME_KIND_MATCH_OPEN;
    out->body.match_open.seed = zcl_read_u64_le(in + at);
    out->body.match_open.airships = in[at + 8u];
    if (out->body.match_open.airships > MESH_GAME_AIRSHIPS_MAX)
        return MESH_GAME_STATE_OVERFLOW;
    return MESH_GAME_OK;
}

static enum mesh_game_refusal game_parse_match_state(const uint8_t *in,
                                                     size_t len,
                                                     struct mesh_game_frame *out)
{
    struct mesh_game_match_state *s = &out->body.match_state;
    size_t at = 1;

    if (len < 6u)
        return MESH_GAME_MALFORMED;
    out->kind = MESH_GAME_KIND_MATCH_STATE;
    s->tick = zcl_read_u32_le(in + at);
    at += 4u;
    s->airships = in[at++];
    if (s->airships > MESH_GAME_AIRSHIPS_MAX)
        return MESH_GAME_STATE_OVERFLOW;
    if (len != 6u + (size_t)s->airships * MESH_GAME_POSE_BYTES)
        return MESH_GAME_MALFORMED;
    for (uint8_t i = 0; i < s->airships; i++) {
        memcpy(s->poses[i], in + at, MESH_GAME_POSE_BYTES);
        at += MESH_GAME_POSE_BYTES;
    }
    return MESH_GAME_OK;
}

static enum mesh_game_refusal game_parse_match_close(const uint8_t *in,
                                                     size_t len,
                                                     struct mesh_game_frame *out)
{
    struct mesh_game_match_close *c = &out->body.match_close;
    size_t at = 1;

    if (len < 2u)
        return MESH_GAME_MALFORMED;
    out->kind = MESH_GAME_KIND_MATCH_CLOSE;
    c->reason_len = in[at++];
    if (c->reason_len > MESH_GAME_REASON_MAX ||
        len != (size_t)c->reason_len + 2u)
        return MESH_GAME_MALFORMED;
    memcpy(c->reason, in + at, c->reason_len);
    c->reason[c->reason_len] = '\0';
    return MESH_GAME_OK;
}

static enum mesh_game_refusal game_parse_kind(const uint8_t *in, size_t len,
                                               struct mesh_game_frame *out)
{
    switch (in[0]) {
    case MESH_GAME_KIND_HELLO:
        return game_parse_hello(in, len, out);
    case MESH_GAME_KIND_ROSTER:
        return game_parse_roster(in, len, out);
    case MESH_GAME_KIND_MATCH_OPEN:
        return game_parse_match_open(in, len, out);
    case MESH_GAME_KIND_MATCH_STATE:
        return game_parse_match_state(in, len, out);
    case MESH_GAME_KIND_MATCH_CLOSE:
        return game_parse_match_close(in, len, out);
    default:
        break;
    }
    return MESH_GAME_UNKNOWN_KIND;
}

enum mesh_game_refusal mesh_game_parse(const uint8_t *in, size_t len,
                                       struct mesh_game_frame *out)
{
    if (!out)
        return MESH_GAME_MALFORMED;
    memset(out, 0, sizeof(*out));
    if (!in || len < 1u)
        return MESH_GAME_MALFORMED;
    enum mesh_game_refusal reason = game_parse_kind(in, len, out);
    /* One exit for every refusal: no half-written field is left behind. */
    if (reason != MESH_GAME_OK)
        memset(out, 0, sizeof(*out));
    return reason;
}
