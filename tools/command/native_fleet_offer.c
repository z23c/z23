/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: turn a verified board offer into inert fetch arguments. */
#include "command/native_fleet_offer.h"
#include "command/native_command.h"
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

struct offer_fields {
    char root[65], sha[65], peer[128], commit[41], base[41], lane[49];
    int64_t size;
    unsigned seen;
};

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

static bool post_type_time(const struct json_value *row, struct fleet_board_post *p,
                           const char *expected)
{
    char kind[32], scope[32];
    const struct json_value *created = json_get(row, "created_at"), *ttl = json_get(row, "ttl");
    if (!field_string(row, "kind", kind, sizeof kind) ||
        !field_string(row, "scope", scope, sizeof scope) ||
        !fleet_board_kind_from_name(kind, &p->kind) || p->kind != FLEET_BOARD_KIND_OFFER ||
        !fleet_board_scope_from_name(scope, &p->scope) || strcmp(scope, expected) ||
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

static bool verify_post(const struct json_value *row, const char *id, const char *scope,
                        const char *host, struct fleet_board_post *p)
{
    uint8_t pin[32];
    if (!scope) scope = "fleet";
    if ((strcmp(scope, "fleet") && strcmp(scope, "public")) ||
        (host && !zcl_hex_decode_lower(host, pin, sizeof pin))) return false;
    memset(p, 0, sizeof(*p));
    if (!post_type_time(row, p, scope) || !post_strings(row, p) ||
        !post_signature_fields(row, id, p)) return false;
    if (host && memcmp(pin, p->host_pubkey, sizeof pin)) return false;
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

struct offer_field { const char *name; size_t offset, cap; unsigned bit; };
#define OFFER_FIELD(name_, member_, bit_) \
    { name_, offsetof(struct offer_fields, member_), sizeof(((struct offer_fields *)0)->member_), bit_ }
static const struct offer_field offer_fields[] = {
    OFFER_FIELD("root", root, 1), OFFER_FIELD("bundle_root", root, 1),
    OFFER_FIELD("sha256", sha, 2), OFFER_FIELD("bundle_sha256", sha, 2),
    OFFER_FIELD("peer", peer, 8), OFFER_FIELD("onion", peer, 8),
    OFFER_FIELD("commit", commit, 16), OFFER_FIELD("base", base, 32),
    OFFER_FIELD("lane", lane, 64)
};
#undef OFFER_FIELD

static const struct offer_field *offer_find(const char *key, size_t n)
{
    for (size_t i = 0; i < sizeof offer_fields / sizeof offer_fields[0]; i++)
        if (offer_key(key, n, offer_fields[i].name)) return &offer_fields[i];
    return NULL;
}

static bool offer_value(const struct offer_field *field, const char **value, size_t *len)
{
    if (!field || field->bit != 1 || !*len || (*value)[0] != '"') return true;
    if (*len < 2 || (*value)[*len - 1] != '"') return false;
    (*value)++; *len -= 2;
    return true;
}

static bool offer_token(struct offer_fields *f, const char *s, size_t n)
{
    if (n >= 2 && s[0] == '-' && s[1] == '-') { s += 2; n -= 2; }
    const char *eq = memchr(s, '=', n);
    if (!eq) return true;
    size_t k = (size_t)(eq - s), len = n - k - 1;
    const struct offer_field *field = offer_find(s, k);
    bool size = offer_key(s, k, "size");
    if (!field && !size) return true;
    const char *value = eq + 1;
    if (!offer_value(field, &value, &len)) return false;
    if (size) return offer_size(f, value, len);
    if ((f->seen & field->bit) || !len || len >= field->cap) return false;
    char *dst = (char *)f + field->offset;
    memcpy(dst, value, len); dst[len] = '\0'; f->seen |= field->bit;
    return field->bit != 8 || offer_peer_alias_valid(s, k, dst);
}

static bool offer_lane(const char *s)
{
    size_t n = strlen(s);
    if (!n || n > 48) return false;
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= '0' && s[i] <= '9') ||
              (i && s[i] == '-'))) return false;
    return true;
}

static bool offer_ready_lane(const char *text, char ready[49])
{
    if (strncmp(text, "READY ", 6)) return false;
    const char *start = text + 6, *end = start;
    while (*end && !isspace((unsigned char)*end) && *end != ':') end++;
    size_t n = (size_t)(end - start);
    if (!n || n > 48) return false;
    if (*end != ':') {
        while (isspace((unsigned char)*end)) end++;
        if (*end != '|') return false;
    }
    memcpy(ready, start, n); ready[n] = '\0';
    return offer_lane(ready);
}

static bool offer_source_pins(const char *text, struct offer_fields *f)
{
    char ready[49] = {0};
    uint8_t hash[20];
    if ((f->seen & 16) && !zcl_hex_decode_lower(f->commit, hash, sizeof hash)) return false;
    if ((f->seen & 32) && !zcl_hex_decode_lower(f->base, hash, sizeof hash)) return false;
    if ((f->seen & 64) && !offer_lane(f->lane)) return false;
    if (offer_ready_lane(text, ready)) {
        if ((f->seen & 64) && strcmp(ready, f->lane)) return false;
        memcpy(f->lane, ready, sizeof ready);
    }
    if (!(f->commit[0] && f->base[0] && f->lane[0]))
        f->commit[0] = f->base[0] = f->lane[0] = '\0';
    return true;
}

static bool offer_transport_valid(const struct offer_fields *f)
{
    uint8_t hash[32];
    return (f->seen & 7) == 7 && zcl_hex_decode_lower(f->root, hash, 32) &&
        zcl_hex_decode_lower(f->sha, hash, 32) &&
        (!(f->seen & 8) || zcl_fleet_bundle_peer_is_onion(f->peer) ||
         zcl_fleet_bundle_peer_is_noise(f->peer, NULL));
}

static const char *offer_native_header_end(const char *text)
{
    const char *end = strchr(text, '\n');
    return !strncmp(text, "READY root=", 11) && end &&
           !strncmp(end, "\nNote: ", 7) ? end : NULL;
}

static bool offer_parse(const char *text, struct offer_fields *f, const char **error)
{
    /* Native senders put complete pins on one header line and preserve the
     * user's free text after this signed boundary. Legacy offers still scan
     * their whole text, including when their first line lacks source pins. */
    enum { COMPLETE_HEADER_PINS = 1 | 2 | 4 | 16 | 32 | 64 };
    const char *end = offer_native_header_end(text);
    memset(f, 0, sizeof(*f));
    for (const char *p = text; *p;) {
        while (*p && isspace((unsigned char)*p) && p != end) p++;
        if (p == end) {
            if ((f->seen & COMPLETE_HEADER_PINS) == COMPLETE_HEADER_PINS) break;
            end = NULL;
            continue;
        }
        const char *start = p;
        while (*p && !isspace((unsigned char)*p)) p++;
        if (p != start && !offer_token(f, start, (size_t)(p - start))) return false;
    }
    if (!(f->seen & 4)) {
        if (error) *error = "OFFER_MISSING_SIZE";
        return false;
    }
    return offer_source_pins(text, f) && offer_transport_valid(f);
}

bool zcl_fleet_offer_verify(const struct json_value *row, const char *id,
                            const char *scope, const char *host,
                            struct zcl_fleet_offer *offer, const char **error)
{
    struct fleet_board_post post;
    struct offer_fields f;
    memset(offer, 0, sizeof(*offer));
    if (error) *error = "INVALID_FLEET_OFFER";
    if (!verify_post(row, id, scope, host, &post) || !offer_parse(post.text, &f, error))
        return false;
    memcpy(offer->id, id, sizeof offer->id);
    zcl_hex_encode(post.host_pubkey, 32, offer->signer);
    (void)snprintf(offer->scope, sizeof offer->scope, "%s", fleet_board_scope_name(post.scope));
    memcpy(offer->root, f.root, sizeof f.root);
    memcpy(offer->sha, f.sha, sizeof f.sha);
    memcpy(offer->peer, f.peer, sizeof f.peer);
    memcpy(offer->commit, f.commit, sizeof f.commit);
    memcpy(offer->base, f.base, sizeof f.base);
    memcpy(offer->lane, f.lane, sizeof f.lane);
    offer->size = f.size;
    if (error) *error = NULL;
    return true;
}

bool zcl_fleet_offer_manifest(const struct zcl_fleet_offer *offer, struct json_value *out)
{
    return offer->commit[0] && offer->base[0] && offer->lane[0] &&
        json_push_kv_str(out, "schema", "zcl.dev_land_offer.v1") &&
        json_push_kv_str(out, "commit", offer->commit) &&
        json_push_kv_str(out, "base", offer->base) &&
        json_push_kv_str(out, "bundle_sha256", offer->sha) &&
        json_push_kv_str(out, "lane", offer->lane);
}


static void inspect_fail(struct zcl_command_reply *reply, const char *code, const char *message)
{
    json_free(&reply->data); json_init(&reply->data); json_set_object(&reply->data);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
        code, "verify", false, false, message, "fleet.board.inspect_offer");
}

static bool inspect_selectors(const struct json_value *input, const char **scope, const char **host)
{
    const struct json_value *scope_v = json_get(input, "scope"), *host_v = json_get(input, "host");
    *scope = scope_v ? json_get_str(scope_v) : NULL;
    *host = host_v ? json_get_str(host_v) : NULL;
    return !(scope_v && scope_v->type != JSON_STR) && !(host_v && host_v->type != JSON_STR);
}

static bool inspect_output(const struct zcl_fleet_offer *offer, struct json_value *out)
{
    struct json_value manifest;
    json_init(&manifest); json_set_object(&manifest);
    bool ok = json_push_kv_str(out, "post_id", offer->id) &&
        json_push_kv_str(out, "signer", offer->signer) &&
        json_push_kv_str(out, "scope", offer->scope) &&
        json_push_kv_str(out, "root", offer->root) &&
        json_push_kv_str(out, "sha256", offer->sha) &&
        json_push_kv_int(out, "size", offer->size) &&
        json_push_kv_str(out, "peer", offer->peer);
    if (offer->commit[0]) ok = ok && zcl_fleet_offer_manifest(offer, &manifest) &&
        json_push_kv(out, "manifest", &manifest);
    json_free(&manifest);
    return ok;
}

void zcl_native_handle_fleet_board_inspect_offer(const struct zcl_command_request *request,
                                                struct zcl_command_reply *reply)
{
    const char *id = json_get_str(json_get(request->input, "id")), *scope, *host;
    if (!inspect_selectors(request->input, &scope, &host)) {
        inspect_fail(reply, "BAD_ARGUMENT",
            "The scope or host value has the wrong type. Supply scope and host as text strings."); return;
    }
    zcl_native_handle_fleet_board_show(request, reply);
    if (reply->status != ZCL_COMMAND_STATUS_PASSED) return;
    struct zcl_fleet_offer offer;
    const char *error;
    if (!zcl_fleet_offer_verify(&reply->data, id, scope, host, &offer, &error)) {
        inspect_fail(reply, error, !strcmp(error, "OFFER_MISSING_SIZE") ?
            "signed offer is missing size=<bundle bytes>; announced is a peer count, not a byte size" :
            "expected a current signed offer with matching scope/signer and unambiguous pins");
        return;
    }
    struct json_value out;
    json_init(&out); json_set_object(&out);
    bool ok = inspect_output(&offer, &out);
    if (ok) { json_free(&reply->data); reply->data = out; json_init(&out); }
    else inspect_fail(reply, "OFFER_PROJECTION_FAILED", "cannot copy verified offer pins");
    json_free(&out);
}
