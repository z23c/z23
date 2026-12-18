/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: The fleet board/wiki post codec and gossip frames. See the header.
 *
 * Everything here is total and allocation-free. A decode either fills the
 * whole post or zeroes it and names one refusal; there is no half-decoded
 * state a caller could mistake for a post. */

#include "session/fleet_board_proto.h"
#include "session/fleet_board_proto_pq.h"

#include "base/hex.h"
#include "base/serialize_le.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"

#include <stdatomic.h>
#include <string.h>

static_assert(sizeof(FLEET_BOARD_POST_V2_DOMAIN) ==
                  sizeof(FLEET_BOARD_POST_V1_DOMAIN),
              "post domain decoding requires equal v1 and v2 lengths");

static _Atomic int g_board_crypto_policy = FLEET_BOARD_CRYPTO_COMPAT;

void fleet_board_crypto_policy_set(enum fleet_board_crypto_policy policy)
{
    int normalized = (policy == FLEET_BOARD_CRYPTO_COMPAT)
        ? FLEET_BOARD_CRYPTO_COMPAT
        : FLEET_BOARD_CRYPTO_PQ_ONLY;
    atomic_store_explicit(&g_board_crypto_policy, normalized,
                          memory_order_release);
}

enum fleet_board_crypto_policy fleet_board_crypto_policy_get(void)
{
    int raw = atomic_load_explicit(&g_board_crypto_policy, memory_order_acquire);
    return (raw == FLEET_BOARD_CRYPTO_COMPAT)
        ? FLEET_BOARD_CRYPTO_COMPAT
        : FLEET_BOARD_CRYPTO_PQ_ONLY;
}

static const uint8_t k_zero_id[FLEET_BOARD_ID_BYTES] = {0};

/* Bounded string length. Written out rather than reached for through a
 * feature-test macro: every field here is a fixed array, and the codec must
 * behave the same on every target. */
static size_t fb_strnlen(const char *s, size_t cap)
{
    size_t n = 0;
    while (n < cap && s[n])
        n++;
    return n;
}

/* One fixed phrase per refusal, as a table rather than a switch: this
 * vocabulary only ever grows, and a switch grew a branch per value. The
 * static_assert keeps exactly the safety -Wswitch gave — a value appended
 * to the enum with no row here leaves the array the size it already was,
 * and the build stops. */
static const char *const k_result_strings[] = {
    [FLEET_BOARD_OK]            = "ok",
    [FLEET_BOARD_ERR_ARGS]      = "missing argument",
    [FLEET_BOARD_ERR_KIND]      = "unknown post kind",
    [FLEET_BOARD_ERR_SCOPE]     = "unknown post scope",
    [FLEET_BOARD_ERR_ROOM]      =
        "room is required for a public post, forbidden otherwise, and "
        "must be [a-z0-9-] within 32 bytes",
    [FLEET_BOARD_ERR_AGENT]     = "agent name too long or unprintable",
    [FLEET_BOARD_ERR_SLUG]      = "slug is not [a-z0-9-] within 64 bytes",
    [FLEET_BOARD_ERR_TITLE]     = "title too long or unprintable",
    [FLEET_BOARD_ERR_RECEIPT]   = "receipt too long or unprintable",
    [FLEET_BOARD_ERR_TEXT]      =
        "text is empty, over the kind's byte limit, or holds a control "
        "character other than tab and newline (a carriage return is one)",
    [FLEET_BOARD_ERR_TTL]       = "ttl is zero or over the ceiling",
    [FLEET_BOARD_ERR_FUTURE]    = "created_at is in the future",
    [FLEET_BOARD_ERR_EXPIRED]   = "post has expired",
    [FLEET_BOARD_ERR_TRUNCATED] = "wire bytes end early",
    [FLEET_BOARD_ERR_TRAILING]  = "wire bytes carry trailing data",
    [FLEET_BOARD_ERR_CAPACITY]  = "output buffer too small",
    [FLEET_BOARD_ERR_BUSY]      = "board database transaction is busy",
    [FLEET_BOARD_ERR_ID]        = "id does not match the bytes",
    [FLEET_BOARD_ERR_SIGNATURE] = "signature does not verify",
    [FLEET_BOARD_ERR_ROLE]      =
        "the key that signed it holds no role granting this post kind on "
        "this node",
    [FLEET_BOARD_ERR_QUOTA]     =
        "this signing key has reached its public-post limit for recent "
        "posts or stored posts; wait for the posting window or stored posts to expire",
    [FLEET_BOARD_ERR_STORAGE]   =
        "the post could not be saved; check the node log for the database "
        "error before trying again",
    [FLEET_BOARD_ERR_WIKI_QUOTA] =
        "this signing key has posted too many wiki revisions recently; "
        "wait for the posting window to pass before trying again",
    [FLEET_BOARD_ERR_WIKI_FULL] =
        "this signing key has reached its stored wiki revision limit; "
        "no replaced or expired revision can be removed, or this revision "
        "is older than the saved page; submit a newer revision or wait for expiry",
};
static_assert(sizeof k_result_strings / sizeof k_result_strings[0] ==
                  (size_t)FLEET_BOARD_ERR_WIKI_FULL + 1u,
              "every fleet_board_result value needs its own fixed phrase");

const char *fleet_board_result_string(enum fleet_board_result r)
{
    size_t i = (size_t)r;
    if (i >= sizeof k_result_strings / sizeof k_result_strings[0] ||
        !k_result_strings[i])
        return "unknown refusal";
    return k_result_strings[i];
}

static const char *const k_kind_names[FLEET_BOARD_KIND__COUNT] = {
    "none", "problem", "need", "offer", "claim", "result", "note", "wiki",
    "agents", "bundle",
};

const char *fleet_board_kind_name(uint8_t kind)
{
    if (kind == 0 || kind >= FLEET_BOARD_KIND__COUNT)
        return "unknown";
    return k_kind_names[kind];
}

bool fleet_board_kind_from_name(const char *name, uint8_t *out)
{
    if (!name || !out)
        return false;
    for (uint8_t i = 1; i < FLEET_BOARD_KIND__COUNT; i++) {
        if (strcmp(name, k_kind_names[i]) == 0) {
            *out = i;
            return true;
        }
    }
    return false;
}

uint32_t fleet_board_text_max(uint8_t kind)
{
    return kind == FLEET_BOARD_KIND_WIKI || kind == FLEET_BOARD_KIND_BUNDLE
               ? (uint32_t)FLEET_BOARD_WIKI_TEXT_MAX
               : (uint32_t)FLEET_BOARD_TEXT_MAX;
}

static const char *const k_scope_names[FLEET_BOARD_SCOPE__COUNT] = {
    "public", "public", "fleet",
};

const char *fleet_board_scope_name(uint8_t scope)
{
    if (scope >= FLEET_BOARD_SCOPE__COUNT)
        return "unknown";
    return k_scope_names[scope];
}

bool fleet_board_scope_from_name(const char *name, uint8_t *out)
{
    if (!name || !out)
        return false;
    if (strcmp(name, "public") == 0) {
        *out = FLEET_BOARD_SCOPE_PUBLIC;
        return true;
    }
    if (strcmp(name, "fleet") == 0) {
        *out = FLEET_BOARD_SCOPE_FLEET;
        return true;
    }
    return false;
}

/* Rooms and slugs share an alphabet: both are lowercase URL path segments. */
static bool fb_name_valid(const char *name, size_t cap)
{
    if (!name)
        return false;
    size_t n = fb_strnlen(name, cap + 1u);
    if (n == 0 || n > cap)
        return false;
    if (name[0] == '-' || name[n - 1] == '-')
        return false;
    for (size_t i = 0; i < n; i++) {
        char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
            return false;
    }
    return true;
}

bool fleet_board_room_valid(const char *room)
{
    return fb_name_valid(room, FLEET_BOARD_ROOM_MAX);
}

const char *fleet_board_room_name(const struct fleet_board_post *post)
{
    if (!post || !post->room[0])
        return FLEET_BOARD_ROOM_DEFAULT;
    return post->room;
}

uint32_t fleet_board_default_ttl(const struct fleet_board_post *post)
{
    if (post && post->kind == FLEET_BOARD_KIND_NEED &&
        post->scope == FLEET_BOARD_SCOPE_PUBLIC &&
        strcmp(post->room, FLEET_BOARD_ROOM_CONTRIB) == 0)
        return (uint32_t)FLEET_BOARD_TTL_MAX;
    return (uint32_t)FLEET_BOARD_TTL_DEFAULT;
}

/* Printable-ASCII plus tab and newline. Board text is read by people and by
 * line-oriented scripts, so a control byte or a raw NUL inside the signed
 * bytes is a refusal rather than something a renderer has to survive. */
static bool fb_text_ok(const char *s, size_t len, bool allow_newline)
{
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\t' || (allow_newline && c == '\n'))
            continue;
        if (c < 0x20 || c == 0x7f)
            return false;
    }
    return true;
}

bool fleet_board_slug_valid(const char *slug)
{
    return fb_name_valid(slug, FLEET_BOARD_SLUG_MAX);
}

void fleet_board_id_to_hex(const uint8_t id[32], char out[65])
{
    zcl_hex_encode(id, 32, out);
}

bool fleet_board_id_from_hex(const char *hex, uint8_t out[32])
{
    return zcl_hex_decode(hex, out, 32);
}

/* Kind, scope, room and ttl: the fixed fields every post carries. Each
 * helper below returns the first refusal its fields earn, in the order the
 * fields were signed, or FLEET_BOARD_OK. */
static enum fleet_board_result fb_post_validate_header(
    const struct fleet_board_post *post)
{
    if (post->kind == 0 || post->kind >= FLEET_BOARD_KIND__COUNT)
        return FLEET_BOARD_ERR_KIND;
    if (post->scope >= FLEET_BOARD_SCOPE__COUNT)
        return FLEET_BOARD_ERR_SCOPE;
    /* The legacy scope has no per-key quota, so it carries no bundles. */
    if (post->kind == FLEET_BOARD_KIND_BUNDLE &&
        post->scope == FLEET_BOARD_SCOPE_LEGACY_PUBLIC)
        return FLEET_BOARD_ERR_SCOPE;
    /* The room is signed addressing, so its presence rule is exact: a public
     * post must name its room, and any other scope must carry an empty one —
     * a fleet post with a room name would leak the room's existence into the
     * signed bytes, and a legacy post with one could never have been signed. */
    size_t room_len = fb_strnlen(post->room, sizeof(post->room));
    if (post->scope == FLEET_BOARD_SCOPE_PUBLIC) {
        if (!fleet_board_room_valid(post->room))
            return FLEET_BOARD_ERR_ROOM;
    } else if (room_len != 0) {
        return FLEET_BOARD_ERR_ROOM;
    }
    if (post->ttl == 0 || post->ttl > (uint32_t)FLEET_BOARD_TTL_MAX)
        return FLEET_BOARD_ERR_TTL;
    return FLEET_BOARD_OK;
}

/* Agent and receipt: two bounded, printable, single-line strings. */
static enum fleet_board_result fb_post_validate_agent_receipt(
    const struct fleet_board_post *post)
{
    size_t agent_len = fb_strnlen(post->agent, sizeof(post->agent));
    if (agent_len > FLEET_BOARD_AGENT_MAX ||
        !fb_text_ok(post->agent, agent_len, false))
        return FLEET_BOARD_ERR_AGENT;

    size_t receipt_len = fb_strnlen(post->receipt, sizeof(post->receipt));
    if (receipt_len > FLEET_BOARD_RECEIPT_MAX ||
        !fb_text_ok(post->receipt, receipt_len, false))
        return FLEET_BOARD_ERR_RECEIPT;
    return FLEET_BOARD_OK;
}

/* Wiki addressing: a wiki revision carries a slug and a title. */
static enum fleet_board_result fb_post_validate_wiki_fields(
    const struct fleet_board_post *post)
{
    /* A wiki revision is addressed by its slug; without one there is no
     * page for `wiki read` to resolve and the revision is unreachable. */
    if (!fleet_board_slug_valid(post->slug))
        return FLEET_BOARD_ERR_SLUG;
    size_t title_len = fb_strnlen(post->title, sizeof(post->title));
    if (title_len == 0 || title_len > FLEET_BOARD_TITLE_MAX ||
        !fb_text_ok(post->title, title_len, false))
        return FLEET_BOARD_ERR_TITLE;
    return FLEET_BOARD_OK;
}

/* Non-wiki addressing: slug, title and supersedes must all be empty. */
static enum fleet_board_result fb_post_validate_plain_fields(
    const struct fleet_board_post *post)
{
    size_t slug_len = fb_strnlen(post->slug, sizeof(post->slug));
    size_t title_len = fb_strnlen(post->title, sizeof(post->title));
    if (slug_len != 0)
        return FLEET_BOARD_ERR_SLUG;
    if (title_len != 0)
        return FLEET_BOARD_ERR_TITLE;
    if (memcmp(post->supersedes, k_zero_id, sizeof(k_zero_id)) != 0)
        return FLEET_BOARD_ERR_SLUG;
    return FLEET_BOARD_OK;
}

/* One base64 symbol's six bits, or -1. The standard alphabet only. */
static int fb_b64_value(unsigned char c)
{
    static const char alpha[65] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (c == 0) return -1;
    const char *hit = strchr(alpha, (int)c);
    return hit ? (int)(hit - alpha) : -1;
}

/* One quartet with `symbols` data symbols (4, or 3 or 2 before padding) into
 * symbols-1 bytes. False on a byte outside the alphabet, or when the bits
 * the padding discards are not zero: 2 symbols carry 12 bits for 1 byte and
 * 3 carry 18 for 2, and two texts must never decode to the same bytes. */
static bool fb_b64_quartet(const char *q, size_t symbols, uint8_t out[3])
{
    uint32_t acc = 0;
    for (size_t k = 0; k < 4; k++) {
        int v = k < symbols ? fb_b64_value((unsigned char)q[k]) : 0;
        if (v < 0)
            return false;
        acc = (acc << 6) | (uint32_t)v;
    }
    uint32_t spare = symbols == 2u ? 0xffffu : symbols == 3u ? 0xffu : 0u;
    if ((acc & spare) != 0)
        return false;
    out[0] = (uint8_t)(acc >> 16);
    out[1] = (uint8_t)(acc >> 8);
    out[2] = (uint8_t)acc;
    return true;
}

/* Canonical base64 only: whole quartets, '=' in the last one or two places
 * of the last quartet and nowhere else. `out` NULL validates and reports the
 * length without writing. */
static bool fb_b64_decode(const char *text, size_t len, uint8_t *out,
                          size_t cap, size_t *out_len)
{
    if (len == 0 || len % 4u != 0)
        return false;
    size_t pad = text[len - 1] == '=' ? (text[len - 2] == '=' ? 2u : 1u) : 0u;
    size_t raw = len / 4u * 3u - pad;
    if (out && cap < raw)
        return false;
    size_t w = 0;
    for (size_t i = 0; i < len; i += 4) {
        size_t symbols = i + 4 == len ? 4u - pad : 4u;
        uint8_t b[3];
        if (!fb_b64_quartet(text + i, symbols, b))
            return false;
        if (out)
            memcpy(out + w, b, symbols - 1u);
        w += symbols - 1u;
    }
    *out_len = raw;
    return true;
}

bool fleet_board_bundle_decode(const char *text, size_t len, uint8_t *out,
                               size_t out_capacity, size_t *out_len)
{
    size_t raw = 0;
    if (!text || !out_len || len > (size_t)FLEET_BOARD_WIKI_TEXT_MAX ||
        !fb_b64_decode(text, len, out, out_capacity, &raw))
        return false;
    *out_len = raw;
    return true;
}

/* Text: non-empty, within the kind's ceiling, no embedded NUL, printable. */
static enum fleet_board_result fb_post_validate_text(
    const struct fleet_board_post *post)
{
    if (post->text_len == 0 || post->text_len > fleet_board_text_max(post->kind))
        return FLEET_BOARD_ERR_TEXT;
    if (post->text_len != fb_strnlen(post->text, sizeof(post->text)))
        return FLEET_BOARD_ERR_TEXT;
    if (!fb_text_ok(post->text, post->text_len, true))
        return FLEET_BOARD_ERR_TEXT;
    /* A bundle is nothing without the post it belongs to, and every node
     * must agree on that, so the rule lives here and not in one RPC. */
    static const uint8_t no_ref[FLEET_BOARD_ID_BYTES] = {0};
    if (post->kind == FLEET_BOARD_KIND_BUNDLE &&
        memcmp(post->ref, no_ref, sizeof(no_ref)) == 0)
        return FLEET_BOARD_ERR_TEXT;
    size_t raw = 0;
    if (post->kind == FLEET_BOARD_KIND_BUNDLE &&
        !fleet_board_bundle_decode(post->text, post->text_len, NULL, 0, &raw))
        return FLEET_BOARD_ERR_TEXT;
    return FLEET_BOARD_OK;
}

enum fleet_board_result fleet_board_post_validate(
    const struct fleet_board_post *post)
{
    if (!post)
        return FLEET_BOARD_ERR_ARGS;
    enum fleet_board_result r = fb_post_validate_header(post);
    if (r != FLEET_BOARD_OK)
        return r;
    r = fb_post_validate_agent_receipt(post);
    if (r != FLEET_BOARD_OK)
        return r;
    if (post->kind == FLEET_BOARD_KIND_WIKI)
        r = fb_post_validate_wiki_fields(post);
    else
        r = fb_post_validate_plain_fields(post);
    if (r != FLEET_BOARD_OK)
        return r;
    return fb_post_validate_text(post);
}

/* A tiny append cursor. Every writer checks capacity first, so a short buffer
 * can never produce a partly written body that still hashes to something. */
struct fb_cursor {
    uint8_t *p;
    size_t cap;
    size_t used;
    bool overflow;
};

static void fb_put(struct fb_cursor *c, const void *src, size_t n)
{
    if (c->used + n < c->used || c->used + n > c->cap) {
        c->overflow = true;
        c->used += n;
        return;
    }
    if (n && src)
        memcpy(c->p + c->used, src, n);
    c->used += n;
}

static void fb_put_u8(struct fb_cursor *c, uint8_t v) { fb_put(c, &v, 1); }

static void fb_put_u16(struct fb_cursor *c, uint16_t v)
{
    uint8_t b[2];
    zcl_write_u16_le(b, v);
    fb_put(c, b, sizeof(b));
}

static void fb_put_u32(struct fb_cursor *c, uint32_t v)
{
    uint8_t b[4];
    zcl_write_u32_le(b, v);
    fb_put(c, b, sizeof(b));
}

static void fb_put_u64(struct fb_cursor *c, uint64_t v)
{
    uint8_t b[8];
    zcl_write_u64_le(b, v);
    fb_put(c, b, sizeof(b));
}

/* Length-framed string: u16 length then the bytes, never a NUL terminator.
 * Framing every variable field means no two distinct posts can share a body. */
static void fb_put_str16(struct fb_cursor *c, const char *s, size_t n)
{
    fb_put_u16(c, (uint16_t)n);
    fb_put(c, s, n);
}

enum fleet_board_result fleet_board_post_canonical(
    const struct fleet_board_post *post, uint8_t *out, size_t out_capacity,
    size_t *out_len)
{
    if (!post || !out_len)
        return FLEET_BOARD_ERR_ARGS;
    enum fleet_board_result shape = fleet_board_post_validate(post);
    if (shape != FLEET_BOARD_OK)
        return shape;

    struct fb_cursor c = {.p = out, .cap = out ? out_capacity : 0};
    /* The domain is written WITH its NUL so no domain can prefix another.
     * The scope chooses the layout: a legacy post re-encodes the exact v1
     * bytes it was signed over; anything signed today carries its scope and
     * room inside the v2 body, so a relaying node can neither widen a fleet
     * post to a public room nor move a public post out of its room without
     * breaking the signature. */
    bool v2 = post->scope != FLEET_BOARD_SCOPE_LEGACY_PUBLIC;
    if (v2)
        fb_put(&c, FLEET_BOARD_POST_V2_DOMAIN, sizeof(FLEET_BOARD_POST_V2_DOMAIN));
    else
        fb_put(&c, FLEET_BOARD_POST_V1_DOMAIN, sizeof(FLEET_BOARD_POST_V1_DOMAIN));
    fb_put_u8(&c, post->kind);
    fb_put_u64(&c, post->created_at);
    fb_put_u32(&c, post->ttl);
    fb_put(&c, post->ref, FLEET_BOARD_ID_BYTES);
    fb_put(&c, post->host_pubkey, FLEET_BOARD_PUBKEY_BYTES);
    if (v2) {
        fb_put_u8(&c, post->scope);
        fb_put_str16(&c, post->room, fb_strnlen(post->room, sizeof(post->room)));
    }
    fb_put_str16(&c, post->agent, fb_strnlen(post->agent, sizeof(post->agent)));
    fb_put_str16(&c, post->slug, fb_strnlen(post->slug, sizeof(post->slug)));
    fb_put_str16(&c, post->title, fb_strnlen(post->title, sizeof(post->title)));
    fb_put(&c, post->supersedes, FLEET_BOARD_ID_BYTES);
    fb_put_str16(&c, post->receipt,
                 fb_strnlen(post->receipt, sizeof(post->receipt)));
    fb_put_u32(&c, post->text_len);
    fb_put(&c, post->text, post->text_len);

    /* A NULL/zero buffer is the size query: out_len is still exact and the
     * refusal is the ordinary short-buffer one, so a caller that only wants
     * the encoded size needs no buffer and no special case. */
    *out_len = c.used;
    return c.overflow ? FLEET_BOARD_ERR_CAPACITY : FLEET_BOARD_OK;
}

enum fleet_board_result fleet_board_post_compute_id(
    const struct fleet_board_post *post, uint8_t out_id[32])
{
    if (!post || !out_id)
        return FLEET_BOARD_ERR_ARGS;
    uint8_t body[FLEET_BOARD_BODY_MAX];
    size_t body_len = 0;
    enum fleet_board_result r =
        fleet_board_post_canonical(post, body, sizeof(body), &body_len);
    if (r != FLEET_BOARD_OK)
        return r;
    sha3_256(body, body_len, out_id);
    return FLEET_BOARD_OK;
}

/* The signature commits to the id, and the id commits to every signed byte,
 * so signing the id signs the post exactly once. */
static void fb_signing_digest(const uint8_t id[32], uint8_t out[32])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)FLEET_BOARD_POST_V1_SIG_DOMAIN,
                   sizeof(FLEET_BOARD_POST_V1_SIG_DOMAIN));
    sha3_256_write(&ctx, id, 32);
    sha3_256_finalize(&ctx, out);
}

enum fleet_board_result fleet_board_post_sign(
    struct fleet_board_post *post, const uint8_t secret_seed[32],
    const uint8_t host_pubkey[32])
{
    if (!post || !secret_seed || !host_pubkey)
        return FLEET_BOARD_ERR_ARGS;
    if (post->pq_signature_len ||
        fleet_board_crypto_policy_get() != FLEET_BOARD_CRYPTO_COMPAT)
        return FLEET_BOARD_ERR_SIGNATURE;
    memcpy(post->host_pubkey, host_pubkey, FLEET_BOARD_PUBKEY_BYTES);
    enum fleet_board_result r = fleet_board_post_compute_id(post, post->id);
    if (r != FLEET_BOARD_OK)
        return r;
    uint8_t digest[32];
    fb_signing_digest(post->id, digest);
    ed25519_sign(post->signature, digest, sizeof(digest), secret_seed,
                 host_pubkey);
    return FLEET_BOARD_OK;
}

static void fb_attach_pq(struct fleet_board_post *post,
                         const struct fleet_board_post_pq *pq)
{
    *post = pq->post;
    memcpy(post->pq_signature, pq->pq_signature, sizeof(post->pq_signature));
    post->pq_signature_len = sizeof(post->pq_signature);
}

enum fleet_board_result fleet_board_post_sign_pq(
    struct fleet_board_post *post,
    const uint8_t secret[ZCL_SLHDSA_SHAKE_128S_SECRET_KEY_SIZE])
{
    if (!post || !secret)
        return FLEET_BOARD_ERR_ARGS;
    struct fleet_board_post_pq pq = {.post = *post};
    enum fleet_board_result r =
        fleet_board_post_pq_sign(&pq, secret, secret + FLEET_BOARD_PQ_PUBKEY_BYTES);
    if (r == FLEET_BOARD_OK)
        fb_attach_pq(post, &pq);
    return r;
}

static enum fleet_board_result fb_unpack_pq(const struct fleet_board_post *post,
                                            struct fleet_board_post_pq *pq)
{
    if (post->pq_signature_len != sizeof(post->pq_signature))
        return FLEET_BOARD_ERR_SIGNATURE;
    pq->post = *post;
    memcpy(pq->pq_signature, post->pq_signature, sizeof(pq->pq_signature));
    return FLEET_BOARD_OK;
}

static enum fleet_board_result fb_verify_pq(const struct fleet_board_post *post)
{
    struct fleet_board_post_pq pq;
    enum fleet_board_result r = fb_unpack_pq(post, &pq);
    return r == FLEET_BOARD_OK ? fleet_board_post_pq_verify(&pq) : r;
}

/* Verify an already-computed identity without re-encoding the body. */
static enum fleet_board_result fb_verify_signed_id(
    const struct fleet_board_post *post, const uint8_t id[32])
{
    /* Identity before cryptography: a mismatched id is a cheap refusal and
     * spends no curve arithmetic on a peer's chosen bytes. */
    if (memcmp(id, post->id, FLEET_BOARD_ID_BYTES) != 0)
        return FLEET_BOARD_ERR_ID;
    uint8_t digest[32];
    fb_signing_digest(id, digest);
    if (!ed25519_verify(post->signature, digest, sizeof(digest),
                        post->host_pubkey))
        return FLEET_BOARD_ERR_SIGNATURE;
    return FLEET_BOARD_OK;
}

enum fleet_board_result fleet_board_post_verify(
    const struct fleet_board_post *post)
{
    if (!post)
        return FLEET_BOARD_ERR_ARGS;
    if (post->pq_signature_len)
        return fb_verify_pq(post);
    if (fleet_board_crypto_policy_get() != FLEET_BOARD_CRYPTO_COMPAT)
        return FLEET_BOARD_ERR_SIGNATURE;
    uint8_t id[32];
    enum fleet_board_result r = fleet_board_post_compute_id(post, id);
    if (r != FLEET_BOARD_OK)
        return r;
    return fb_verify_signed_id(post, id);
}

enum fleet_board_result fleet_board_post_check_time(
    const struct fleet_board_post *post, int64_t now)
{
    if (!post)
        return FLEET_BOARD_ERR_ARGS;
    if (post->ttl == 0 || post->ttl > (uint32_t)FLEET_BOARD_TTL_MAX)
        return FLEET_BOARD_ERR_TTL;
    if (post->created_at > (uint64_t)INT64_MAX)
        return FLEET_BOARD_ERR_FUTURE;
    int64_t created = (int64_t)post->created_at;
    if (created > now + FLEET_BOARD_FUTURE_SKEW_MAX)
        return FLEET_BOARD_ERR_FUTURE;
    /* Wiki revisions are durable signed history. A fresh peer must still
     * reconstruct them after the original publisher and its TTL disappear. */
    if (post->kind != FLEET_BOARD_KIND_WIKI &&
        created + (int64_t)post->ttl <= now)
        return FLEET_BOARD_ERR_EXPIRED;
    return FLEET_BOARD_OK;
}

static enum fleet_board_result fb_encode_pq(
    const struct fleet_board_post *post, uint8_t *out, size_t cap,
    size_t *len, bool framed)
{
    struct fleet_board_post_pq pq;
    enum fleet_board_result r = fb_unpack_pq(post, &pq);
    if (r != FLEET_BOARD_OK) {
        *len = 0;
        return r;
    }
    return framed ? fleet_board_frame_encode_pq_post(&pq, out, cap, len)
                  : fleet_board_post_pq_encode(&pq, out, cap, len);
}

enum fleet_board_result fleet_board_post_encode(
    const struct fleet_board_post *post, uint8_t *out, size_t out_capacity,
    size_t *out_len)
{
    if (!post || !out_len)
        return FLEET_BOARD_ERR_ARGS;
    if (post->pq_signature_len)
        return fb_encode_pq(post, out, out_capacity, out_len, false);
    size_t body_len = 0;
    enum fleet_board_result r =
        fleet_board_post_canonical(post, out, out_capacity, &body_len);
    if (r != FLEET_BOARD_OK) {
        *out_len = body_len + FLEET_BOARD_SIG_BYTES;
        return r;
    }
    if (body_len + FLEET_BOARD_SIG_BYTES > out_capacity) {
        *out_len = body_len + FLEET_BOARD_SIG_BYTES;
        return FLEET_BOARD_ERR_CAPACITY;
    }
    memcpy(out + body_len, post->signature, FLEET_BOARD_SIG_BYTES);
    *out_len = body_len + FLEET_BOARD_SIG_BYTES;
    return FLEET_BOARD_OK;
}

/* Read cursor mirroring fb_cursor. `bad` latches, so one short read poisons
 * the whole decode instead of letting later fields read stale memory. */
struct fb_reader {
    const uint8_t *p;
    size_t len;
    size_t pos;
    bool bad;
};

static bool fb_take(struct fb_reader *r, void *dst, size_t n)
{
    if (r->bad || r->pos + n < r->pos || r->pos + n > r->len) {
        r->bad = true;
        return false;
    }
    if (n && dst)
        memcpy(dst, r->p + r->pos, n);
    r->pos += n;
    return true;
}

static uint8_t fb_take_u8(struct fb_reader *r)
{
    uint8_t v = 0;
    (void)fb_take(r, &v, 1);
    return v;
}

static uint16_t fb_take_u16(struct fb_reader *r)
{
    uint8_t b[2] = {0};
    (void)fb_take(r, b, sizeof(b));
    return zcl_read_u16_le(b);
}

static uint32_t fb_take_u32(struct fb_reader *r)
{
    uint8_t b[4] = {0};
    (void)fb_take(r, b, sizeof(b));
    return zcl_read_u32_le(b);
}

static uint64_t fb_take_u64(struct fb_reader *r)
{
    uint8_t b[8] = {0};
    (void)fb_take(r, b, sizeof(b));
    return zcl_read_u64_le(b);
}

/* Length-framed string into a fixed field. A length over the field's capacity
 * is a decode refusal, never a silent truncation: truncating would change the
 * bytes and therefore the id, and the post would then fail its own check for
 * the wrong reason. */
static bool fb_take_str16(struct fb_reader *r, char *dst, size_t dst_capacity)
{
    uint16_t n = fb_take_u16(r);
    if (r->bad || (size_t)n >= dst_capacity) {
        r->bad = true;
        return false;
    }
    if (!fb_take(r, dst, n))
        return false;
    dst[n] = '\0';
    return true;
}

static enum fleet_board_result fb_decode_post_domain(
    struct fb_reader *r, struct fleet_board_post *out, bool *v2)
{
    /* Both domains are the same length, so one fixed read decides the layout;
     * an unrecognized domain is the same refusal an unknown kind earns. */
    char domain[sizeof(FLEET_BOARD_POST_V1_DOMAIN)] = {0};
    if (!fb_take(r, domain, sizeof(domain)))
        return FLEET_BOARD_ERR_TRUNCATED;
    if (memcmp(domain, FLEET_BOARD_POST_V2_DOMAIN, sizeof(domain)) == 0) {
        *v2 = true;
    } else if (memcmp(domain, FLEET_BOARD_POST_V1_DOMAIN, sizeof(domain)) == 0) {
        *v2 = false;
        out->scope = FLEET_BOARD_SCOPE_LEGACY_PUBLIC;
    } else {
        return FLEET_BOARD_ERR_KIND;
    }
    return FLEET_BOARD_OK;
}

/* The signed fields in body order. Nothing is checked here: a short read
 * latches `bad` in the reader and the caller refuses the whole decode. */
static void fb_decode_post_fields(
    struct fb_reader *r, struct fleet_board_post *out, bool v2)
{
    out->kind = fb_take_u8(r);
    out->created_at = fb_take_u64(r);
    out->ttl = fb_take_u32(r);
    (void)fb_take(r, out->ref, FLEET_BOARD_ID_BYTES);
    (void)fb_take(r, out->host_pubkey, FLEET_BOARD_PUBKEY_BYTES);
    if (v2) {
        out->scope = fb_take_u8(r);
        (void)fb_take_str16(r, out->room, sizeof(out->room));
    }
    (void)fb_take_str16(r, out->agent, sizeof(out->agent));
    (void)fb_take_str16(r, out->slug, sizeof(out->slug));
    (void)fb_take_str16(r, out->title, sizeof(out->title));
    (void)fb_take(r, out->supersedes, FLEET_BOARD_ID_BYTES);
    (void)fb_take_str16(r, out->receipt, sizeof(out->receipt));
    out->text_len = fb_take_u32(r);
}

/* The last two reads, text then signature, still behind the latch so a
 * poisoned reader writes nothing further into the post. */
static void fb_decode_post_text_and_signature(
    struct fb_reader *r, struct fleet_board_post *out)
{
    if (!r->bad && out->text_len >= sizeof(out->text))
        r->bad = true;
    if (!r->bad && fb_take(r, out->text, out->text_len))
        out->text[out->text_len] = '\0';
    if (!r->bad)
        (void)fb_take(r, out->signature, FLEET_BOARD_SIG_BYTES);
}

/* Shape, id, signature: the decode is total, so a post that fails any of
 * these leaves the caller a zeroed post and the refusal that stopped it. */
static enum fleet_board_result fb_decode_post_self_check(
    struct fleet_board_post *out)
{
    enum fleet_board_result shape = fleet_board_post_validate(out);
    if (shape != FLEET_BOARD_OK) {
        memset(out, 0, sizeof(*out));
        return shape;
    }
    enum fleet_board_result r_id = fleet_board_post_compute_id(out, out->id);
    if (r_id != FLEET_BOARD_OK) {
        memset(out, 0, sizeof(*out));
        return r_id;
    }
    enum fleet_board_result r_sig = FLEET_BOARD_ERR_SIGNATURE;
    if (fleet_board_crypto_policy_get() == FLEET_BOARD_CRYPTO_COMPAT)
        r_sig = fb_verify_signed_id(out, out->id);
    if (r_sig != FLEET_BOARD_OK) {
        memset(out, 0, sizeof(*out));
        return r_sig;
    }
    return FLEET_BOARD_OK;
}

static enum fleet_board_result fb_decode_legacy(
    const uint8_t *wire, size_t wire_len, struct fleet_board_post *out)
{
    struct fb_reader r = {.p = wire, .len = wire_len};
    bool v2 = false;
    enum fleet_board_result dom = fb_decode_post_domain(&r, out, &v2);
    if (dom != FLEET_BOARD_OK) {
        memset(out, 0, sizeof(*out));
        return dom;
    }
    fb_decode_post_fields(&r, out, v2);
    fb_decode_post_text_and_signature(&r, out);
    if (r.bad) {
        memset(out, 0, sizeof(*out));
        return FLEET_BOARD_ERR_TRUNCATED;
    }
    if (r.pos != r.len) {
        memset(out, 0, sizeof(*out));
        return FLEET_BOARD_ERR_TRAILING;
    }

    return fb_decode_post_self_check(out);
}

enum fleet_board_result fleet_board_post_decode(
    const uint8_t *wire, size_t wire_len, struct fleet_board_post *out)
{
    if (!out)
        return FLEET_BOARD_ERR_ARGS;
    memset(out, 0, sizeof(*out));
    if (!wire)
        return FLEET_BOARD_ERR_ARGS;
    if (wire_len < sizeof(FLEET_BOARD_POST_PQ_V1_DOMAIN) ||
        memcmp(wire, FLEET_BOARD_POST_PQ_V1_DOMAIN,
               sizeof(FLEET_BOARD_POST_PQ_V1_DOMAIN)) != 0)
        return fb_decode_legacy(wire, wire_len, out);
    struct fleet_board_post_pq pq;
    enum fleet_board_result r = fleet_board_post_pq_decode(wire, wire_len, &pq);
    if (r == FLEET_BOARD_OK)
        fb_attach_pq(out, &pq);
    return r;
}

/* ── frames ─────────────────────────────────────────────────────────── */

bool fleet_board_frame_is_board(const uint8_t *wire, size_t wire_len)
{
    return wire && wire_len >= FLEET_BOARD_FRAME_MAGIC_BYTES + 1 &&
           memcmp(wire, FLEET_BOARD_FRAME_MAGIC,
                  FLEET_BOARD_FRAME_MAGIC_BYTES) == 0;
}

uint8_t fleet_board_frame_type(const uint8_t *wire, size_t wire_len)
{
    if (!fleet_board_frame_is_board(wire, wire_len))
        return 0;
    return wire[FLEET_BOARD_FRAME_MAGIC_BYTES];
}

enum fleet_board_result fleet_board_frame_encode_ids(
    uint8_t type, const uint8_t (*ids)[32], size_t count, uint8_t *out,
    size_t out_capacity, size_t *out_len)
{
    if (!out || !out_len ||
        (type != FLEET_BOARD_FRAME_INV && type != FLEET_BOARD_FRAME_GET))
        return FLEET_BOARD_ERR_ARGS;
    if (count > FLEET_BOARD_FRAME_IDS_MAX || (count && !ids))
        return FLEET_BOARD_ERR_ARGS;
    struct fb_cursor c = {.p = out, .cap = out_capacity};
    fb_put(&c, FLEET_BOARD_FRAME_MAGIC, FLEET_BOARD_FRAME_MAGIC_BYTES);
    fb_put_u8(&c, type);
    fb_put_u16(&c, (uint16_t)count);
    for (size_t i = 0; i < count; i++)
        fb_put(&c, ids[i], 32);
    *out_len = c.used;
    return c.overflow ? FLEET_BOARD_ERR_CAPACITY : FLEET_BOARD_OK;
}

static enum fleet_board_result fb_decode_ids_payload(
    struct fb_reader *r, uint8_t (*ids)[32], size_t ids_capacity,
    size_t *count_out)
{
    uint16_t count = fb_take_u16(r);
    if (r->bad)
        return FLEET_BOARD_ERR_TRUNCATED;
    if (count > FLEET_BOARD_FRAME_IDS_MAX || (size_t)count > ids_capacity)
        return FLEET_BOARD_ERR_CAPACITY;
    for (uint16_t i = 0; i < count; i++) {
        if (!fb_take(r, ids[i], 32))
            return FLEET_BOARD_ERR_TRUNCATED;
    }
    if (r->pos != r->len)
        return FLEET_BOARD_ERR_TRAILING;
    *count_out = count;
    return FLEET_BOARD_OK;
}

enum fleet_board_result fleet_board_frame_decode_ids(
    const uint8_t *wire, size_t wire_len, uint8_t *type_out,
    uint8_t (*ids)[32], size_t ids_capacity, size_t *count_out)
{
    if (!wire || !type_out || !count_out || (ids_capacity > 0 && !ids))
        return FLEET_BOARD_ERR_ARGS;
    *count_out = 0;
    if (!fleet_board_frame_is_board(wire, wire_len))
        return FLEET_BOARD_ERR_TRUNCATED;
    struct fb_reader r = {.p = wire, .len = wire_len};
    (void)fb_take(&r, NULL, FLEET_BOARD_FRAME_MAGIC_BYTES);
    uint8_t type = fb_take_u8(&r);
    if (type != FLEET_BOARD_FRAME_INV && type != FLEET_BOARD_FRAME_GET)
        return FLEET_BOARD_ERR_KIND;
    enum fleet_board_result result =
        fb_decode_ids_payload(&r, ids, ids_capacity, count_out);
    if (result == FLEET_BOARD_OK)
        *type_out = type;
    return result;
}

enum fleet_board_result fleet_board_frame_encode_post(
    const struct fleet_board_post *post, uint8_t *out, size_t out_capacity,
    size_t *out_len)
{
    if (!post || !out || !out_len)
        return FLEET_BOARD_ERR_ARGS;
    if (post->pq_signature_len)
        return fb_encode_pq(post, out, out_capacity, out_len, true);
    if (out_capacity < FLEET_BOARD_FRAME_MAGIC_BYTES + 1)
        return FLEET_BOARD_ERR_CAPACITY;
    memcpy(out, FLEET_BOARD_FRAME_MAGIC, FLEET_BOARD_FRAME_MAGIC_BYTES);
    out[FLEET_BOARD_FRAME_MAGIC_BYTES] = FLEET_BOARD_FRAME_POST;
    size_t header = FLEET_BOARD_FRAME_MAGIC_BYTES + 1;
    size_t body_len = 0;
    enum fleet_board_result r = fleet_board_post_encode(
        post, out + header, out_capacity - header, &body_len);
    *out_len = header + body_len;
    return r;
}

enum fleet_board_result fleet_board_frame_decode_post(
    const uint8_t *wire, size_t wire_len, struct fleet_board_post *out)
{
    if (!wire || !out)
        return FLEET_BOARD_ERR_ARGS;
    memset(out, 0, sizeof(*out));
    if (!fleet_board_frame_is_pq(wire, wire_len)) {
        if (fleet_board_frame_type(wire, wire_len) != FLEET_BOARD_FRAME_POST)
            return FLEET_BOARD_ERR_KIND;
        size_t header = FLEET_BOARD_FRAME_MAGIC_BYTES + 1;
        return fb_decode_legacy(wire + header, wire_len - header, out);
    }
    struct fleet_board_post_pq pq;
    enum fleet_board_result r = fleet_board_frame_decode_pq_post(wire, wire_len, &pq);
    if (r == FLEET_BOARD_OK)
        fb_attach_pq(out, &pq);
    return r;
}

void fleet_board_chain_step(const uint8_t previous[32], const uint8_t id[32],
                            uint8_t out_chain[32])
{
    if (!out_chain)
        return;
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const unsigned char *)FLEET_BOARD_CHAIN_V1_DOMAIN,
                   sizeof(FLEET_BOARD_CHAIN_V1_DOMAIN));
    sha3_256_write(&ctx, previous ? previous : k_zero_id, 32);
    sha3_256_write(&ctx, id ? id : k_zero_id, 32);
    sha3_256_finalize(&ctx, out_chain);
}
