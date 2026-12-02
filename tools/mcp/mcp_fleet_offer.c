/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: turn a verified board offer into inert fetch arguments. */
#include "mcp_fleet_offer.h"
#include "mcp_rpc.h"
#include "base/hex.h"
#include "command/native_fleet_bundle.h"
#include "platform/time_compat.h"
#include "session/fleet_board_proto.h"
#include "vcs/bundle_carry.h"
#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct offer_fields { char root[65], sha[65], peer[128]; int64_t size; unsigned seen; };

static bool field_string(const struct json_value *row, const char *key, char *out, size_t cap)
{
    const char *s = json_get_str(json_get(row, key));
    if (!s || strlen(s) >= cap) return false;
    memcpy(out, s, strlen(s) + 1);
    return true;
}

static bool signed_hex(const struct json_value *row, const char *key, uint8_t *out, size_t n)
{
    const char *s = json_get_str(json_get(row, key));
    return s && zcl_hex_decode_lower(s, out, n);
}

static bool optional_string(const struct json_value *row, const char *key, char *out, size_t cap)
{
    return !json_get(row, key) || field_string(row, key, out, cap);
}

static bool post_type_time(const struct json_value *row, struct fleet_board_post *p)
{
    char kind[32], scope[32];
    const struct json_value *created = json_get(row, "created_at"), *ttl = json_get(row, "ttl");
    if (!field_string(row, "kind", kind, sizeof kind) ||
        !field_string(row, "scope", scope, sizeof scope) ||
        !fleet_board_kind_from_name(kind, &p->kind) || p->kind != FLEET_BOARD_KIND_OFFER ||
        !fleet_board_scope_from_name(scope, &p->scope) || p->scope != FLEET_BOARD_SCOPE_FLEET ||
        !created || created->type != JSON_INT || json_get_int(created) < 0 ||
        !ttl || ttl->type != JSON_INT || json_get_int(ttl) < 0 || json_get_int(ttl) > UINT32_MAX)
        return false;
    p->created_at = (uint64_t)json_get_int(created);
    p->ttl = (uint32_t)json_get_int(ttl);
    return true;
}

static bool post_strings(const struct json_value *row, struct fleet_board_post *p)
{
    if (!optional_string(row, "room", p->room, sizeof p->room) ||
        !optional_string(row, "agent", p->agent, sizeof p->agent) ||
        !optional_string(row, "receipt", p->receipt, sizeof p->receipt) ||
        !optional_string(row, "slug", p->slug, sizeof p->slug) ||
        !optional_string(row, "title", p->title, sizeof p->title) ||
        !field_string(row, "text", p->text, sizeof p->text)) return false;
    p->text_len = (uint32_t)strlen(p->text);
    const struct json_value *text_len = json_get(row, "text_len");
    return !text_len || (text_len->type == JSON_INT && json_get_int(text_len) == p->text_len);
}

static bool post_signature_fields(const struct json_value *row, const char *id,
                                  struct fleet_board_post *p)
{
    const char *sup = json_get_str(json_get(row, "supersedes"));
    uint8_t requested[32];
    return signed_hex(row, "id", p->id, 32) && signed_hex(row, "ref", p->ref, 32) &&
        signed_hex(row, "host", p->host_pubkey, 32) &&
        signed_hex(row, "signature", p->signature, 64) &&
        (!sup || !*sup || zcl_hex_decode_lower(sup, p->supersedes, 32)) &&
        id && zcl_hex_decode_lower(id, requested, sizeof requested) &&
        memcmp(requested, p->id, sizeof requested) == 0;
}

static bool verify_post(const struct json_value *row, const char *id, struct fleet_board_post *p)
{
    memset(p, 0, sizeof(*p));
    if (!post_type_time(row, p) || !post_strings(row, p) ||
        !post_signature_fields(row, id, p)) return false;
    return fleet_board_post_verify(p) == FLEET_BOARD_OK &&
        fleet_board_post_check_time(p, platform_time_wall_unix()) == FLEET_BOARD_OK;
}

static bool offer_size(struct offer_fields *f, const char *value, size_t len)
{
    if ((f->seen & 4) || !len || len > 7) return false;
    int64_t size = 0;
    for (size_t i = 0; i < len; i++) {
        if (value[i] < '0' || value[i] > '9') return false;
        size = size * 10 + value[i] - '0';
    }
    if (size < 1 || size > VCS_BUNDLE_MAX_BYTES) return false;
    f->size = size; f->seen |= 4; return true;
}

static bool offer_key(const char *s, size_t len, const char *key)
{
    return strlen(key) == len && memcmp(s, key, len) == 0;
}

/* The onion alias does not inherit peer's authenticated Noise grammar. */
static bool offer_peer_alias_valid(const char *key, size_t key_len, const char *value)
{
    return !offer_key(key, key_len, "onion") || zcl_fleet_bundle_peer_is_onion(value);
}

static bool offer_token(struct offer_fields *f, const char *s, size_t n)
{
    if (n >= 2 && s[0] == '-' && s[1] == '-') { s += 2; n -= 2; }
    const char *eq = memchr(s, '=', n);
    if (!eq) return true;
    size_t k = (size_t)(eq - s), len = n - k - 1;
    char *dst = NULL; size_t cap = 0; unsigned bit = 0;
    if (offer_key(s, k, "root")) { dst = f->root; cap = sizeof f->root; bit = 1; }
    else if (offer_key(s, k, "sha256") || offer_key(s, k, "bundle_sha256"))
        { dst = f->sha; cap = sizeof f->sha; bit = 2; }
    else if (offer_key(s, k, "peer") || offer_key(s, k, "onion"))
        { dst = f->peer; cap = sizeof f->peer; bit = 8; }
    else if (offer_key(s, k, "size")) return offer_size(f, eq + 1, len);
    else return true;
    if ((f->seen & bit) || !len || len >= cap) return false;
    memcpy(dst, eq + 1, len); dst[len] = '\0'; f->seen |= bit;
    return bit != 8 || offer_peer_alias_valid(s, k, dst);
}

static bool offer_parse(const char *text, struct offer_fields *f)
{
    memset(f, 0, sizeof(*f));
    for (const char *p = text; *p;) {
        while (*p && isspace((unsigned char)*p)) p++;
        const char *start = p;
        while (*p && !isspace((unsigned char)*p)) p++;
        if (p != start && !offer_token(f, start, (size_t)(p - start))) return false;
    }
    uint8_t hash[32];
    return (f->seen & 7) == 7 && zcl_hex_decode_lower(f->root, hash, 32) &&
        zcl_hex_decode_lower(f->sha, hash, 32) &&
        (!(f->seen & 8) || zcl_fleet_bundle_peer_is_onion(f->peer) ||
         zcl_fleet_bundle_peer_is_noise(f->peer, NULL));
}

bool mcp_fleet_offer_verify(const struct json_value *row, const char *id,
                            struct mcp_fleet_offer *offer)
{
    struct fleet_board_post post;
    struct offer_fields f;
    if (!verify_post(row, id, &post) || !offer_parse(post.text, &f))
        return false;
    memcpy(offer->id, id, sizeof offer->id);
    zcl_hex_encode(post.host_pubkey, 32, offer->signer);
    memcpy(offer->root, f.root, sizeof f.root);
    memcpy(offer->sha, f.sha, sizeof f.sha);
    memcpy(offer->peer, f.peer, sizeof f.peer);
    offer->size = f.size;
    return true;
}

static void offer_comparison(struct mcp_buf *reply, const struct mcp_fleet_offer *a,
                             const struct mcp_fleet_offer *b)
{
    bool same_bundle = strcmp(a->root, b->root) == 0 && strcmp(a->sha, b->sha) == 0 &&
        a->size == b->size;
    mcp_buf_str(reply, ",\"comparison\":{\"post_id\":"); mcp_buf_json_str(reply, b->id);
    mcp_buf_str(reply, ",\"signer\":"); mcp_buf_json_str(reply, b->signer);
    mcp_buf_str(reply, strcmp(a->signer, b->signer) == 0 ?
        ",\"same_signer\":true" : ",\"same_signer\":false");
    mcp_buf_str(reply, same_bundle ? ",\"same_bundle\":true}" : ",\"same_bundle\":false}");
}

bool mcp_fleet_offer_prepare(const struct mcp_fleet_offer *offer,
                             const struct mcp_fleet_offer *comparison,
                             const char *out, struct mcp_buf *reply)
{
    if (!out || out[0] != '/') return false;
    mcp_buf_str(reply, "{\"ok\":true,\"post_id\":"); mcp_buf_json_str(reply, offer->id);
    mcp_buf_str(reply, ",\"signer\":"); mcp_buf_json_str(reply, offer->signer);
    mcp_buf_str(reply, ",\"tool\":\"z23_run\",\"arguments\":{\"path\":\"fleet.bundle.fetch\",\"input\":{\"root\":");
    mcp_buf_json_str(reply, offer->root); mcp_buf_str(reply, ",\"sha256\":"); mcp_buf_json_str(reply, offer->sha);
    char size[32]; (void)snprintf(size, sizeof size, ",\"size\":%lld,\"out\":", (long long)offer->size);
    mcp_buf_str(reply, size); mcp_buf_json_str(reply, out);
    if (offer->peer[0]) { mcp_buf_str(reply, ",\"peer\":"); mcp_buf_json_str(reply, offer->peer); }
    mcp_buf_str(reply, "}}");
    if (comparison) offer_comparison(reply, offer, comparison);
    mcp_buf_str(reply, "}");
    return !reply->oom;
}
