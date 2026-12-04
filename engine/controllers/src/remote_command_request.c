/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * remote_command_request — the pure request parser and leaf classifier of
 * the remote command channel. The contract is in
 * controllers/remote_command_request.h; this file holds the one compiled
 * copy of engine/composition/remote_command_classes.def and the pure
 * decisions over it. No socket, clock, allocation or dispatch here. */

#include "controllers/remote_command_request.h"

#include "base/serialize_le.h"

#include <string.h>

/* ── The compiled class table ─────────────────────────────────────────
 * The permit table, included as data under the contract its own header
 * states: a consumer defines REMOTE_COMMAND_CLASS(leaf, class, reason) and
 * the three class tokens, and each row is two string literals and one
 * token — anything else fails to compile here, so a malformed row cannot
 * reach a node. The table is read only; a leaf it does not name is
 * REMOTE_CLASS_NEVER, which rcx_class_find reports as NULL. */
#define REMOTE_COMMAND_CLASS(leaf, cls, reason) { leaf, cls, reason },
static const struct rcx_class_row rcx_rows[] = {
#include "../../composition/remote_command_classes.def"
};
#undef REMOTE_COMMAND_CLASS

#define RCX_ROW_COUNT (sizeof rcx_rows / sizeof rcx_rows[0])

const struct rcx_class_row *rcx_class_table(size_t *count)
{
    if (count)
        *count = RCX_ROW_COUNT;
    return rcx_rows;
}

const struct rcx_class_row *rcx_class_find(const char *leaf, size_t len)
{
    if (!leaf)
        return NULL;
    for (size_t i = 0; i < RCX_ROW_COUNT; i++)
        if (strlen(rcx_rows[i].leaf) == len &&
            memcmp(rcx_rows[i].leaf, leaf, len) == 0)
            return &rcx_rows[i];
    return NULL;
}

/* ── Leaf names ─────────────────────────────────────────────────────── */

static bool rcx_token_char(unsigned char c, bool token_start)
{
    if (token_start)
        return c >= 'a' && c <= 'z';
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' ||
           c == '-';
}

bool rcx_leaf_name_valid(const char *leaf, size_t len)
{
    if (!leaf || len == 0 || len >= RCX_LEAF_MAX)
        return false;
    bool token_start = true;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)leaf[i];
        if (c == '.') {
            if (token_start)
                return false;
            token_start = true;
            continue;
        }
        if (!rcx_token_char(c, token_start))
            return false; // raw-return-ok:predicate value, nothing failed
        token_start = false;
    }
    return !token_start;
}

/* ── The parser ─────────────────────────────────────────────────────── */
/* ── The parser ─────────────────────────────────────────────────────── */
/* Integers are read with the one shared codec, base/serialize_le.h. */

/* The tail after the leaf: [input_len(4, LE)][input(M)]. plen >=
 * after_leaf on entry. Sets out->input and out->input_len only on
 * RCX_PARSE_OK; the body's caller publishes *out only on OK, so a refusal
 * hands back nothing. */
static enum rcx_parse_result rcx_parse_input(const uint8_t *payload,
                                             uint32_t plen,
                                             uint32_t after_leaf,
                                             struct rcx_request *out)
{
    if (plen - after_leaf < 4)
        return RCX_PARSE_TOO_SHORT;
    uint32_t input_len = zcl_read_u32_le(payload + after_leaf);
    uint32_t body = after_leaf + 4;
    if (input_len > RCX_REQUEST_MAX_SIZE)
        return RCX_PARSE_INPUT_TOO_LARGE;
    if (plen - body < input_len)
        return RCX_PARSE_TOO_SHORT;
    if (plen - body > input_len)
        return RCX_PARSE_TRAILING_BYTES;
    out->input = payload + body;
    out->input_len = input_len;
    return RCX_PARSE_OK;
}

/* The leaf and the tail after it: [leaf(N)][input_len(4, LE)][input(M)].
 * plen >= the 38-byte prefix on entry, and the tag and version are already
 * judged. Fills *out only on RCX_PARSE_OK, so a refusal leaves it zeroed. */
static enum rcx_parse_result rcx_parse_body(const uint8_t *payload,
                                            uint32_t plen,
                                            struct rcx_request *out)
{
    uint32_t leaf_len = zcl_read_u16_le(payload + 36);
    if (leaf_len >= RCX_LEAF_MAX)
        return RCX_PARSE_LEAF_TOO_LONG;
    if (plen - RCX_REQUEST_PREFIX_SIZE < leaf_len)
        return RCX_PARSE_TOO_SHORT;
    memcpy(out->leaf, payload + RCX_REQUEST_PREFIX_SIZE, leaf_len);
    out->leaf[leaf_len] = '\0';
    if (!rcx_leaf_name_valid(out->leaf, leaf_len))
        return RCX_PARSE_LEAF_INVALID;
    memcpy(out->capability_id, payload + 4, RCX_CAPABILITY_ID_HEX_LEN);
    out->capability_id[RCX_CAPABILITY_ID_HEX_LEN] = '\0';
    return rcx_parse_input(payload, plen, RCX_REQUEST_PREFIX_SIZE + leaf_len,
                           out);
}

enum rcx_parse_result rcx_parse_request(const uint8_t *payload, uint32_t plen,
                                        struct rcx_request *out)
{
    if (out)
        memset(out, 0, sizeof *out);
    if (!payload || !out)
        return RCX_PARSE_BAD_ARG;
    if (plen > RCX_REQUEST_MAX_SIZE)
        return RCX_PARSE_INPUT_TOO_LARGE;
    if (plen < RCX_REQUEST_PREFIX_SIZE)
        return RCX_PARSE_TOO_SHORT;
    if (memcmp(payload, RCX_WIRE_TAG, 3) != 0)
        return RCX_PARSE_BAD_TAG;
    if (payload[3] != RCX_WIRE_VERSION)
        return RCX_PARSE_BAD_VERSION;
    /* Parsed into a local and published only whole: a refused request hands
     * back nothing, neither stale fields nor the bytes it managed to read. */
    struct rcx_request parsed;
    memset(&parsed, 0, sizeof parsed);
    enum rcx_parse_result result = rcx_parse_body(payload, plen, &parsed);
    if (result != RCX_PARSE_OK)
        return result;
    *out = parsed;
    return RCX_PARSE_OK;
}

static const char *const k_rcx_parse_names[] = {
    "ok", "bad_arg", "too_short", "bad_tag", "bad_version",
    "leaf_too_long", "leaf_invalid", "input_too_large", "trailing_bytes",
};
_Static_assert(sizeof k_rcx_parse_names / sizeof k_rcx_parse_names[0] ==
                   RCX_PARSE_TRAILING_BYTES + 1,
               "rcx_parse_result gained a value without a name");

const char *rcx_parse_result_name(enum rcx_parse_result result)
{
    if ((unsigned)result >=
        sizeof k_rcx_parse_names / sizeof k_rcx_parse_names[0])
        return "unknown";
    return k_rcx_parse_names[result];
}

/* ── The classifier ─────────────────────────────────────────────────── */

/* Static refusal details. None carries a capability's contents. */
static const char k_rcx_absent[] =
    "no live capability for the presented id";
static const char k_rcx_invalid[] =
    "This access permission is not valid. Ask the node owner for a new one.";
static const char k_rcx_expired[] = "capability expired";
static const char k_rcx_revoked[] = "capability revoked";
static const char k_rcx_wrong_node[] = "capability bound to another node";
/* ONE text for a leaf with no row and a leaf that is REMOTE_CLASS_NEVER:
 * the two must stay indistinguishable to the caller, or the refusal hands
 * over a map of the command surface. */
static const char k_rcx_not_remotable[] =
    "leaf is not remotable; no capability widens it";
static const char k_rcx_not_named[] =
    "leaf requires a capability that names it";

static enum rcx_verdict rcx_refuse(enum rcx_verdict verdict,
                                   enum rcx_refusal why, const char *detail,
                                   enum rcx_refusal *out_why,
                                   const char **out_detail)
{
    if (out_why)
        *out_why = why;
    if (out_detail)
        *out_detail = detail;
    return verdict;
}

static const char *rcx_invalid_detail(enum rcx_refusal why)
{
    switch (why) {
    case RCX_REFUSAL_EXPIRED:
        return k_rcx_expired;
    case RCX_REFUSAL_REVOKED:
        return k_rcx_revoked;
    case RCX_REFUSAL_WRONG_NODE:
        return k_rcx_wrong_node;
    default:
        return k_rcx_invalid;
    }
}

/* Point two: is the capability live for THIS node at THIS time? First
 * failing check wins. A NULL node_id has nothing to bind to and refuses. */
static enum rcx_refusal rcx_capability_check(const struct rcx_capability *cap,
                                             const uint8_t node_id[RCX_NODE_ID_SIZE],
                                             int64_t now_utc)
{
    if (cap->expires_at <= now_utc)
        return RCX_REFUSAL_EXPIRED;
    if (cap->revoked)
        return RCX_REFUSAL_REVOKED;
    if (!node_id ||
        memcmp(cap->node_id, node_id, RCX_NODE_ID_SIZE) != 0)
        return RCX_REFUSAL_WRONG_NODE;
    return RCX_REFUSAL_NONE;
}

/* Point three, the owner_capability half: does `leaves` name this leaf
 * exactly? Never a glob; a leaf_count past the array never widens. */
static bool rcx_capability_names(const struct rcx_capability *cap,
                                 const char *leaf, size_t len)
{
    uint8_t n = cap->leaf_count;
    if ((unsigned)n > RCX_CAPABILITY_LEAVES_MAX)
        n = RCX_CAPABILITY_LEAVES_MAX;
    for (uint8_t i = 0; i < n; i++)
        if (len < sizeof cap->leaves[i] &&
            cap->leaves[i][len] == '\0' &&
            memcmp(cap->leaves[i], leaf, len) == 0)
            return true;
    return false;
}

enum rcx_verdict rcx_classify_leaf(const char *leaf, size_t len,
                                   const struct rcx_capability *cap,
                                   const uint8_t node_id[RCX_NODE_ID_SIZE],
                                   int64_t now_utc,
                                   enum rcx_refusal *why,
                                   const char **detail)
{
    if (why)
        *why = RCX_REFUSAL_NONE;
    if (detail)
        *detail = NULL;
    if (!cap)
        return rcx_refuse(RCX_REFUSE_ABSENT, RCX_REFUSAL_NO_CAPABILITY,
                          k_rcx_absent, why, detail);
    enum rcx_refusal invalid = rcx_capability_check(cap, node_id, now_utc);
    if (invalid != RCX_REFUSAL_NONE)
        return rcx_refuse(RCX_REFUSE_INVALID, invalid,
                          rcx_invalid_detail(invalid), why, detail);
    const struct rcx_class_row *row = rcx_class_find(leaf, len);
    if (!row || row->cls == REMOTE_CLASS_NEVER)
        return rcx_refuse(RCX_REFUSE_LEAF, RCX_REFUSAL_LEAF_NOT_REMOTABLE,
                          k_rcx_not_remotable, why, detail);
    if (row->cls == REMOTE_CLASS_OWNER_CAPABILITY &&
        !rcx_capability_names(cap, leaf, len))
        return rcx_refuse(RCX_REFUSE_LEAF, RCX_REFUSAL_LEAF_NOT_NAMED,
                          k_rcx_not_named, why, detail);
    return RCX_ALLOW;
}

const char *rcx_refusal_reason(enum rcx_verdict verdict)
{
    switch (verdict) {
    case RCX_REFUSE_ABSENT:
        return "remote_capability_absent";
    case RCX_REFUSE_INVALID:
        return "remote_capability_invalid";
    case RCX_REFUSE_LEAF:
        return "remote_leaf_refused";
    default:
        return NULL;
    }
}

static const char *const k_rcx_refusal_names[] = {
    "none", "no_capability", "expired", "revoked", "wrong_node",
    "leaf_not_remotable", "leaf_not_named",
};
_Static_assert(sizeof k_rcx_refusal_names / sizeof k_rcx_refusal_names[0] ==
                   RCX_REFUSAL_LEAF_NOT_NAMED + 1,
               "rcx_refusal gained a value without a name");

const char *rcx_refusal_name(enum rcx_refusal why)
{
    if ((unsigned)why >=
        sizeof k_rcx_refusal_names / sizeof k_rcx_refusal_names[0])
        return "unknown";
    return k_rcx_refusal_names[why];
}
