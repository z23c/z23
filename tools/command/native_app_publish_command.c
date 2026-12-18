/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: publish a planned signed app copy through the existing board and carrier. */
#include "command/native_command.h"
#include "command/native_app_compose.h"
#include "command/native_app_offer.h"
#include "command/native_app_publish_command.h"
#include "command/native_app_network_link.h"
#include "command/native_app_share_command.h"
#include "command/app_selection.h"
#include "command/native_fleet_bundle.h"
#include "command/native_zcode_package_copy.h"
#include "encoding/qr.h"
#include "json/json.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "platform/rng.h"
#include "platform/private_directory.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#define AP_COMMAND "app.publish"
#define AP_PATH 4400
struct ap_state {
    const struct zcl_command_request *request;
    const struct json_value *input;
    struct zcl_command_reply *reply;
    const char *name, *datadir;
    char dir[AP_PATH], path[AP_PATH], token[33], share_plan[65];
    char share_name[160], root[65], publisher[67], onion[ZCL_APP_OFFER_ONION_MAX + 1u], host[63];
    char planned_name[160], planned_publisher[67];
    uint8_t plan[32];
    struct zcl_app_offer_route_v2 tcp;
    bool has_tcp;
    bool makes_key, saves_first;
};

static bool ap_component(const char *s)
{
    if (!s || !*s || *s == '.') return false;
    for (; *s; s++)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') ||
              (*s >= '0' && *s <= '9') || *s == '-' || *s == '_'))
            return false;
    return true;
}

static bool ap_cleanup(struct ap_state *s, bool mutated)
{
    bool removed = unlink(s->path) == 0 || errno == ENOENT;
    if (removed && rmdir(s->dir) == 0) return true;
    zcl_package_copy_fail(s->reply, "TEMP_CLEANUP_FAILED", mutated,
                          "private publish directory could not be removed", s->dir);
    return false;
}

static bool ap_token(struct ap_state *s)
{
    const char *given = zcl_package_copy_str(s->input, "token");
    uint8_t random[16];
    if (zcl_package_copy_confirmed(s->input)) {
        if (!given || strlen(given) != 32 || !zcl_hex_decode_lower(given, random, sizeof(random))) {
            zcl_package_copy_fail(s->reply, "BAD_TOKEN", false, "To confirm publication, provide the exact token from the publish plan.", AP_COMMAND);
            return false;
        }
        (void)snprintf(s->token, sizeof(s->token), "%s", given);
    } else {
        if (!rng_host_fill(random, sizeof(random))) {
            zcl_package_copy_fail(s->reply, "RNG_UNAVAILABLE", false, "A secure publish token could not be created. Try preparing the publish plan again.", AP_COMMAND);
            return false;
        }
        zcl_hex_encode(random, sizeof(random), s->token);
    }
    int n = ap_component(s->name) ? snprintf(s->dir, sizeof(s->dir), "%s/.app-publish-%s", s->datadir, s->token) : -1;
    if (n <= 0 || (size_t)n >= sizeof(s->dir) ||
        snprintf(s->path, sizeof(s->path), "%s/share.z23share", s->dir) >= (int)sizeof(s->path)) {
        zcl_package_copy_fail(s->reply, "BAD_COPY", false, "Check the copy name and data directory: the name is invalid or the publish path is too long.", AP_COMMAND);
        return false;
    }
    return true;
}

static bool ap_tcp_route(struct ap_state *s)
{
    const char *endpoint = zcl_package_copy_str(s->input, "endpoint");
    const char *identity = zcl_package_copy_str(s->input, "peer_identity");
    if (!endpoint && !identity) return true;
    char auto_id[65] = {0};
    if (endpoint && !identity && zcl_app_offer_local_noise_identity(auto_id))
        identity = auto_id;
    bool valid = endpoint && identity && vcs_app_offer_hex_valid(identity, 32) &&
        vcs_app_tcp_endpoint_v2(endpoint, strlen(endpoint), s->tcp.endpoint,
                                sizeof(s->tcp.endpoint));
    if (!valid) {
        zcl_package_copy_fail(s->reply, "BAD_ROUTE", false,
            "endpoint requires a 32-byte peer_identity or an active local Noise identity", AP_COMMAND);
        return false;
    }
    (void)snprintf(s->tcp.transport, sizeof(s->tcp.transport), "tcp");
    (void)snprintf(s->tcp.peer_identity, sizeof(s->tcp.peer_identity), "%s", identity);
    s->has_tcp = vcs_app_route_valid_v2(&s->tcp);
    if (s->has_tcp) return true;
    zcl_package_copy_fail(s->reply, "BAD_ROUTE", false,
        "the paired Noise/TCP route is not canonical", AP_COMMAND);
    return false;
}

static bool ap_onion(struct ap_state *s)
{
    bool ok = false;
    bool ready = zcl_app_offer_local_endpoint(s->host, s->onion, &ok);
    if (!ready && ok && s->has_tcp) {
        s->host[0] = s->onion[0] = '\0';
        return true;
    }
    if (!ready) zcl_package_copy_fail(s->reply, "ONION_UNAVAILABLE", false,
        ok ? "node onion publication is not ready" : "node onion status is unavailable", AP_COMMAND);
    return ready || (ok && s->has_tcp);
}

static bool ap_share_input(struct ap_state *s, struct json_value *in, bool confirm)
{
    const char *kv[] = {"copy", s->name, "datadir", s->datadir, "output", s->path};
    bool ok = zcl_app_input(in, kv, 6);
    if (confirm) ok = ok && json_push_kv_str(in, "plan_id", s->share_plan) &&
                            json_push_kv_bool(in, "confirm", true);
    return ok;
}

/* share-copy and bundle.verify classify the exact tree via app_copy_build. */
static bool ap_build_metadata(struct ap_state *s, const struct zcl_command_reply *inner)
{
    const char *mode = zcl_app_inner_str(inner, "build_mode");
    return !mode || (json_push_kv_str(&s->reply->data, "build_mode", mode) &&
        json_push_kv_bool(&s->reply->data, "cross_device_portable", !strcmp(mode, "recipe")));
}

static void ap_v1_plan(const struct ap_state *s, uint8_t out[32])
{
    const char *parts[] = {s->name, s->datadir, s->path, s->share_plan, s->onion};
    zcl_app_plan_id("zcl.app_publish.plan.v1", parts, 5, out);
}

static bool ap_bind_plan(struct ap_state *s)
{
    if (!s->has_tcp) {
        ap_v1_plan(s, s->plan);
        return true;
    }
    if (!s->onion[0])
        return vcs_app_publish_plan_v2(s->name, s->datadir, s->path,
                                       s->share_plan, &s->tcp, s->plan);
    uint8_t legacy[32], tcp[32];
    ap_v1_plan(s, legacy);
    if (!vcs_app_publish_plan_v2(s->name, s->datadir, s->path,
                                 s->share_plan, &s->tcp, tcp)) return false;
    char legacy_hex[65], tcp_hex[65];
    zcl_hex_encode(legacy, sizeof(legacy), legacy_hex);
    zcl_hex_encode(tcp, sizeof(tcp), tcp_hex);
    const char *parts[] = {legacy_hex, tcp_hex, "publish-multi-route-v1"};
    zcl_app_plan_id("zcl.app_publish.plan.multi.v1", parts, 3, s->plan);
    return true;
}

static bool ap_plan(struct ap_state *s)
{
    struct json_value in;
    struct zcl_command_reply inner;
    bool built = ap_share_input(s, &in, false);
    bool ok = zcl_app_inner_call_built("app.share-copy", &in, built, &inner);
    const char *p = ok ? zcl_app_inner_str(&inner, "plan_id") : NULL;
    if (!p || strlen(p) != 64) {
        if (ok) zcl_package_copy_fail(s->reply, "MALFORMED_INNER", false, "share plan omitted its plan id", AP_COMMAND);
        else zcl_app_inner_fail(s->reply, &inner, false);
        zcl_command_reply_free(&inner); return false;
    }
    (void)snprintf(s->share_plan, sizeof(s->share_plan), "%s", p);
    s->makes_key = json_get_bool_or(&inner.data, "makes_key", false);
    s->saves_first = json_get_bool_or(&inner.data, "saves_first", false);
    const char *planned_name = zcl_app_inner_str(&inner, "publishes_as");
    const char *planned_publisher = zcl_app_inner_str(&inner, "publisher_fingerprint");
    if (planned_name) (void)snprintf(s->planned_name, sizeof(s->planned_name), "%s", planned_name);
    if (planned_publisher) (void)snprintf(s->planned_publisher, sizeof(s->planned_publisher), "%s", planned_publisher);
    ok = zcl_package_copy_confirmed(s->input) || ap_build_metadata(s, &inner);
    zcl_command_reply_free(&inner);
    if (!ok) {
        zcl_package_copy_fail(s->reply, "ALLOC", false, "cannot describe publish build metadata", AP_COMMAND);
        return false;
    }
    if (ap_bind_plan(s)) return true;
    zcl_package_copy_fail(s->reply, "OFFER_INVALID", false,
                          "the selected publication route is invalid", AP_COMMAND);
    return false;
}

static bool ap_plan_route_fields(struct ap_state *s)
{
    struct json_value *d = &s->reply->data;
    const char *schema = !s->has_tcp ? ZCL_APP_OFFER_SCHEMA :
        s->onion[0] ? "zcl.app_offer.multi.v1" : ZCL_APP_OFFER_V2_SCHEMA;
    return json_push_kv_str(d, "offer_schema", schema) &&
        (!s->has_tcp || (json_push_kv_str(d, "endpoint", s->tcp.endpoint) &&
            json_push_kv_str(d, "peer_identity", s->tcp.peer_identity)));
}

static bool ap_plan_reply(struct ap_state *s)
{
    struct json_value *d = &s->reply->data;
    return json_push_kv_str(d, "room", "apps") &&
           ap_plan_route_fields(s) &&
           json_push_kv_str(d, "token", s->token) &&
           json_push_kv_bool(d, "makes_key", s->makes_key) &&
           json_push_kv_bool(d, "saves_first", s->saves_first) &&
           (!s->planned_name[0] || json_push_kv_str(d, "publishes_as", s->planned_name)) &&
           (!s->planned_publisher[0] || json_push_kv_str(d, "publisher_fingerprint", s->planned_publisher)) &&
           zcl_package_copy_push_root(d, "plan_id", s->plan) &&
           json_push_kv_bool(d, "executed", false);
}

static bool ap_share(struct ap_state *s)
{
    struct json_value in;
    struct zcl_command_reply inner;
    bool built = ap_share_input(s, &in, true);
    bool ok = zcl_app_inner_call_built("app.share-copy", &in, built, &inner);
    const char *name = ok ? zcl_app_inner_str(&inner, "name") : NULL;
    const char *root = ok ? zcl_app_inner_str(&inner, "package_root") : NULL;
    const char *pub = ok ? zcl_app_inner_str(&inner, "publisher_fingerprint") : NULL;
    if (!name || !root || !pub || strlen(name) >= sizeof(s->share_name) ||
        strlen(root) != 64 || strlen(pub) != 66) {
        if (ok) zcl_package_copy_fail(s->reply, "MALFORMED_INNER", true, "share omitted its signed identity", AP_COMMAND);
        else zcl_app_inner_fail(s->reply, &inner, false);
        zcl_command_reply_free(&inner); return false;
    }
    (void)snprintf(s->share_name, sizeof(s->share_name), "%s", name);
    (void)snprintf(s->root, sizeof(s->root), "%s", root);
    (void)snprintf(s->publisher, sizeof(s->publisher), "%s", pub);
    zcl_command_reply_free(&inner); return true;
}

static bool ap_verify(struct ap_state *s)
{
    struct json_value in;
    struct zcl_command_reply inner;
    const char *kv[] = {"file", s->path};
    bool built = zcl_app_input(&in, kv, 2);
    bool ok = zcl_app_inner_call_built("zcode.package.bundle.verify", &in, built, &inner);
    const char *root = ok ? zcl_app_inner_str(&inner, "package_root") : NULL;
    const char *pub = ok ? zcl_app_inner_str(&inner, "publisher_fingerprint") : NULL;
    if (!root || !pub || strcmp(s->root, root) || strcmp(s->publisher, pub)) {
        if (ok) zcl_package_copy_fail(s->reply, "IDENTITY_MISMATCH", true, "signed share identity differs from the share result", AP_COMMAND);
        else zcl_app_inner_fail(s->reply, &inner, true);
        ok = false;
    } else if (!ap_build_metadata(s, &inner)) {
        zcl_package_copy_fail(s->reply, "ALLOC", true, "cannot describe verified build metadata", AP_COMMAND);
        ok = false;
    }
    zcl_command_reply_free(&inner); return ok;
}

static bool ap_carrier_fields(struct ap_state *s, struct zcl_app_offer *offer,
                              const struct zcl_command_reply *inner)
{
    const char *carrier = zcl_app_inner_str(inner, "root");
    const char *sha = zcl_app_inner_str(inner, "sha256");
    const char *onion = zcl_app_inner_str(inner, "onion");
    const struct json_value *sz = json_get(&inner->data, "size");
    if (!carrier || strlen(carrier) != 64 || !sha || strlen(sha) != 64 ||
        (s->onion[0] && onion && strcmp(onion, s->host) && strcmp(onion, s->onion)) ||
        !sz || sz->type != JSON_INT)
        return false;
    (void)snprintf(offer->carrier, sizeof(offer->carrier), "%s", carrier);
    (void)snprintf(offer->sha256, sizeof(offer->sha256), "%s", sha);
    (void)snprintf(offer->onion, sizeof(offer->onion), "%s", s->onion);
    offer->size = json_get_int(sz);
    return true;
}

static bool ap_noise_matches(const struct ap_state *s,
                             const struct zcl_command_reply *inner)
{
    if (!s->has_tcp) return true;
    char expected[71];
    (void)snprintf(expected, sizeof(expected), "noise:%s", s->tcp.peer_identity);
    const char *noise = zcl_app_inner_str(inner, "noise_peer");
    const char *endpoint = zcl_app_inner_str(inner, "endpoint");
    return noise && endpoint && !strcmp(noise, expected) &&
        !strcmp(endpoint, s->tcp.endpoint);
}

static void ap_offer_common(const struct ap_state *s, struct zcl_app_offer *offer)
{
    (void)snprintf(offer->name, sizeof(offer->name), "%s", s->share_name);
    (void)snprintf(offer->root, sizeof(offer->root), "%s", s->root);
    (void)snprintf(offer->publisher, sizeof(offer->publisher), "%s", s->publisher);
}

static bool ap_offer_v2(const struct ap_state *s, const struct zcl_app_offer *offer,
                        char text[ZCL_APP_OFFER_TEXT_MAX + 1u])
{
    struct zcl_app_offer_v2 out = {.size = offer->size, .route = s->tcp};
    (void)snprintf(out.name, sizeof(out.name), "%s", offer->name);
    (void)snprintf(out.root, sizeof(out.root), "%s", offer->root);
    (void)snprintf(out.publisher, sizeof(out.publisher), "%s", offer->publisher);
    (void)snprintf(out.carrier, sizeof(out.carrier), "%s", offer->carrier);
    (void)snprintf(out.sha256, sizeof(out.sha256), "%s", offer->sha256);
    return zcl_app_offer_format_v2(&out, text, ZCL_APP_OFFER_TEXT_MAX + 1u);
}

static bool ap_offer(struct ap_state *s, char text[ZCL_APP_OFFER_TEXT_MAX + 1u],
                     char tcp_text[ZCL_APP_OFFER_TEXT_MAX + 1u])
{
    struct json_value in;
    struct zcl_command_reply inner;
    const char *kv[] = {"file", s->path};
    bool built = zcl_app_input(&in, kv, 2);
    if (built && s->has_tcp)
        built = json_push_kv_str(&in, "endpoint", s->tcp.endpoint);
    bool ok = built && zcl_app_offer_call(ZCL_APP_OFFER_BUNDLE_OFFER, &in, &inner);
    json_free(&in);
    if (!built) zcl_command_reply_init(&inner, "zcl.app_publish.inner.v1");
    struct zcl_app_offer offer = {0};
    if (!ok || !ap_carrier_fields(s, &offer, &inner) || !ap_noise_matches(s, &inner)) {
        if (ok) zcl_package_copy_fail(s->reply, "MALFORMED_INNER", true, "carrier omitted required offer or route fields", AP_COMMAND);
        else zcl_app_inner_fail(s->reply, &inner, true);
        zcl_command_reply_free(&inner); return false;
    }
    ap_offer_common(s, &offer);
    ok = (!s->onion[0] || zcl_app_offer_format(&offer, text, ZCL_APP_OFFER_TEXT_MAX + 1u)) &&
        (!s->has_tcp || ap_offer_v2(s, &offer, tcp_text));
    zcl_command_reply_free(&inner);
    if (!ok) zcl_package_copy_fail(s->reply, "OFFER_INVALID", true, "carrier returned an invalid offer", AP_COMMAND);
    return ok;
}

static bool ap_next(char *out, size_t cap, const char *name, const char *root,
                    const char *publisher, const char *id)
{
    int n = snprintf(out, cap, "z23 app get %s --root=%s --publisher=%s --offer=%s",
                     name, root, publisher, id);
    return n >= 0 && (size_t)n < cap;
}

#ifdef ZCL_TESTING
bool zcl_test_app_publish_next(char *out, size_t cap, const char *name, const char *root,
                               const char *publisher, const char *id);
bool zcl_test_app_publish_next(char *out, size_t cap, const char *name, const char *root,
                               const char *publisher, const char *id)
{
    return ap_next(out, cap, name, root, publisher, id);
}
#endif

static bool ap_public_link(const struct ap_state *s, const char *id, char link[160])
{
    int n = snprintf(link, 160, "http://%s/board/apps/v1/%s", s->host, id);
    struct app_network_link parsed;
    return n > 0 && n < 160 && app_network_link_parse(link, &parsed) &&
        parsed.exact && !strcmp(parsed.post_id, id);
}
static size_t ap_qr_allowance(const struct zcl_command_request *request)
{
    if (request && request->success_data_budget_provided)
        return request->success_data_budget;
    size_t budget = ZCL_COMMAND_LARGE_LIST_BUDGET;
    if (request && request->spec && request->spec->budget_bytes > 0)
        budget = (size_t)request->spec->budget_bytes;
    return budget > 1024u ? budget - 1024u : 0u;
}

static bool ap_qr_extra_fits(const struct zcl_command_request *request,
                             const struct zcl_command_reply *reply,
                             const struct json_value *extra)
{
    size_t extra_bytes = json_write(extra, NULL, 0);
    size_t have = json_write(&reply->data, NULL, 0);
    size_t need = extra_bytes > 0 ? have + extra_bytes - 1u : SIZE_MAX;
    return extra_bytes >= 2u && have > 2u && need <= ap_qr_allowance(request);
}

static void ap_qr_note(const struct zcl_command_request *request,
                       struct zcl_command_reply *reply, const char *why)
{
    struct json_value extra;
    json_init(&extra);
    json_set_object(&extra);
    bool fits = json_push_kv_str(&extra, "qr_error", why) &&
                ap_qr_extra_fits(request, reply, &extra);
    json_free(&extra);
    if (fits)
        (void)json_push_kv_str(&reply->data, "qr_error", why);
}

static const char *ap_qr_stage_attach(struct ap_state *s, const char *text,
                                      const struct qr_matrix *matrix)
{
    size_t capacity = qr_matrix_terminal_capacity(matrix);
    char *ascii = zcl_reply_alloc(s->reply, capacity, "app.qr_terminal");
    if (!qr_matrix_render_terminal(matrix, ascii, capacity))
        return "qr_reply_allocation_failed";
    struct json_value staged;
    json_init(&staged);
    if (!json_copy_checked(&staged, &s->reply->data)) {
        json_free(&staged);
        return "qr_reply_allocation_failed";
    }
    bool built = json_push_kv_str(&staged, "qr_payload", text) &&
                 json_push_kv_int(&staged, "qr_modules", (int64_t)matrix->width) &&
                 json_push_kv_str(&staged, "qr_ascii", ascii);
    size_t total = built ? json_write(&staged, NULL, 0) : 0;
    if (!built || total < 2u) {
        json_free(&staged);
        return "qr_reply_allocation_failed";
    }
    if (total > ap_qr_allowance(s->request)) {
        json_free(&staged);
        return "qr_reply_exceeds_budget";
    }
    json_free(&s->reply->data);
    s->reply->data = staged;
    return NULL;
}

/* Presentation only. A failed code leaves the published post in place. */
static void ap_qr_attach(struct ap_state *s, const char *text)
{
    if (s->reply->status != ZCL_COMMAND_STATUS_PASSED ||
        !json_get_bool(json_get(s->input, "qr")))
        return;
    char uri[ZCL_APP_OFFER_URI_MAX];
    if (!zcl_app_offer_uri_format(text, uri, sizeof(uri)) ||
        strlen(uri) > ZCL_QR_MAX_PAYLOAD) {
        ap_qr_note(s->request, s->reply, "qr_payload_out_of_bounds");
        return;
    }
    struct qr_matrix matrix;
    char error[128];
    error[0] = '\0';
    if (!qr_matrix_encode(uri, &matrix, error, sizeof(error))) {
        ap_qr_note(s->request, s->reply, error[0] ? error : "qr_encode_failed");
        return;
    }
    const char *why = ap_qr_stage_attach(s, uri, &matrix);
    qr_matrix_free(&matrix);
    if (why)
        ap_qr_note(s->request, s->reply, why);
}

static bool ap_post_fields(struct ap_state *s, const char *id, const char *next, const char *link)
{
    return json_push_kv_str(&s->reply->data, "public_link", link) &&
        json_push_kv_str(&s->reply->data, "name", s->share_name) &&
        json_push_kv_str(&s->reply->data, "post_id", id) &&
        json_push_kv_str(&s->reply->data, "package_root", s->root) &&
        json_push_kv_str(&s->reply->data, "publisher_fingerprint", s->publisher) &&
        json_push_kv_str(&s->reply->data, "next", next) &&
        json_push_kv_bool(&s->reply->data, "executed", true);
}
static void ap_describe_post(struct ap_state *s, const struct zcl_command_reply *inner)
{
    const char *id = zcl_app_inner_str(inner, "id"); uint8_t decoded[32];
    if (!id || !zcl_hex_decode_lower(id, decoded, sizeof(decoded))) {
        zcl_package_copy_fail(s->reply, "PUBLISH_OUTCOME_UNKNOWN", true,
            "board post returned no valid post id; the offer may exist", AP_COMMAND); return;
    }
    char next[512], link[160];
    if (!ap_next(next, sizeof(next), s->share_name, s->root, s->publisher, id) ||
        !ap_public_link(s, id, link)) {
        zcl_package_copy_fail(s->reply, "RESULT_UNAVAILABLE", true,
            "offer was posted but its link or continuation could not be described", id); return;
    }
    if (!ap_post_fields(s, id, next, link))
        zcl_package_copy_fail(s->reply, "ALLOC", true, "offer was posted but its result could not be described", AP_COMMAND);
}
static void ap_post(struct ap_state *s, const char *text)
{
    struct json_value in;
    struct zcl_command_reply inner;
    const char *kv[] = {"kind", "offer", "scope", "public", "room", "apps", "text", text};
    bool built = zcl_app_input(&in, kv, 8) && json_push_kv_int(&in, "ttl", 86400);
    bool ok = built && zcl_app_offer_call(ZCL_APP_OFFER_BOARD_POST, &in, &inner);
    json_free(&in);
    if (!built) zcl_command_reply_init(&inner, "zcl.app_publish.inner.v1");
    if (!ok) zcl_app_inner_fail(s->reply, &inner, true);
    else ap_describe_post(s, &inner);
    zcl_command_reply_free(&inner);
}

static bool ap_tcp_primary_fields(struct ap_state *s, const char *next)
{
    return json_push_kv_str(&s->reply->data, "name", s->share_name) &&
        json_push_kv_str(&s->reply->data, "package_root", s->root) &&
        json_push_kv_str(&s->reply->data, "publisher_fingerprint", s->publisher) &&
        json_push_kv_str(&s->reply->data, "next", next) &&
        json_push_kv_bool(&s->reply->data, "executed", true);
}

static bool ap_tcp_route_fields(struct ap_state *s, const char *id, bool primary)
{
    return json_push_kv_str(&s->reply->data, primary ? "post_id" : "tcp_post_id", id) &&
        json_push_kv_str(&s->reply->data, primary ? "offer_schema" : "tcp_offer_schema",
                         ZCL_APP_OFFER_V2_SCHEMA) &&
        json_push_kv_str(&s->reply->data, "endpoint", s->tcp.endpoint) &&
        json_push_kv_str(&s->reply->data, "peer_identity", s->tcp.peer_identity);
}

static bool ap_tcp_result(struct ap_state *s, const struct zcl_command_reply *inner,
                          bool primary)
{
    const char *id = zcl_app_inner_str(inner, "id");
    uint8_t decoded[32];
    char next[512];
    if (!id || !zcl_hex_decode_lower(id, decoded, sizeof(decoded)) ||
        (primary && !ap_next(next, sizeof(next), s->share_name, s->root,
                             s->publisher, id))) {
        zcl_package_copy_fail(s->reply, "PUBLISH_OUTCOME_UNKNOWN", true,
            "TCP offer returned no valid post id; the offer may exist", AP_COMMAND);
        return false;
    }
    bool ok = ap_tcp_route_fields(s, id, primary);
    if (primary) ok = ok && ap_tcp_primary_fields(s, next);
    if (ok) return true;
    zcl_package_copy_fail(s->reply, "ALLOC", true,
                          "TCP offer result could not be described", AP_COMMAND);
    return false;
}

static void ap_post_tcp(struct ap_state *s, const char *text, bool primary)
{
    struct json_value in;
    struct zcl_command_reply inner;
    const char *kv[] = {"kind", "offer", "scope", "public", "room", "apps", "text", text};
    bool built = zcl_app_input(&in, kv, 8) && json_push_kv_int(&in, "ttl", 86400);
    bool ok = built && zcl_app_offer_call(ZCL_APP_OFFER_BOARD_POST, &in, &inner);
    json_free(&in);
    if (!built) zcl_command_reply_init(&inner, "zcl.app_publish.inner.v1");
    if (!ok) zcl_app_inner_fail(s->reply, &inner, true);
    else (void)ap_tcp_result(s, &inner, primary);
    zcl_command_reply_free(&inner);
}

static void ap_post_routes(struct ap_state *s, const char *text, const char *tcp_text)
{
    if (!s->has_tcp) {
        ap_post(s, text);
        return;
    }
    if (!s->onion[0]) {
        ap_post_tcp(s, tcp_text, true);
        return;
    }
    ap_post(s, text);
    if (s->reply->status == ZCL_COMMAND_STATUS_PASSED)
        ap_post_tcp(s, tcp_text, false);
}

static bool ap_snapshot_view(struct app_confirm *v, const struct zcl_app_share_identity *id,
                             const char *onion, char *why, size_t cap)
{
    zcl_present_model_init_v1(&v->model, ZCL_PRESENT_MODEL_STATUS_CARD);
    v->window_title = "Publish this saved version";
    (void)snprintf(v->model.request_id, sizeof(v->model.request_id), "app-publish-snapshot");
    (void)snprintf(v->model.title, sizeof(v->model.title), "Publish publicly?");
    (void)snprintf(v->model.summary, sizeof(v->model.summary), "Review all pages before publishing.");
    v->model.action_count = 4;
    app_confirm_action(&v->model.actions[0], ZCL_PRESENT_ACTION_CANCEL, "cancel", "Cancel");
    app_confirm_action(&v->model.actions[1], ZCL_PRESENT_ACTION_SELECT, "back", "Back");
    app_confirm_action(&v->model.actions[2], ZCL_PRESENT_ACTION_SELECT, "next", "Next");
    app_confirm_action(&v->model.actions[3], ZCL_PRESENT_ACTION_CONFIRM, "publish", "Publish");
    return app_confirm_field(&v->model, "App: ", id->name) &&
        app_confirm_field(&v->model, "Version: ", id->semver) &&
        app_confirm_field(&v->model, "Saved version: ", id->version) &&
        app_confirm_field(&v->model, "Package: ", id->package) &&
        app_confirm_field(&v->model, "Publisher: ", id->publisher) &&
        app_confirm_field(&v->model, "Release: ", id->release) &&
        app_confirm_field(&v->model, "Endpoint: ", onion) &&
        app_confirm_field(&v->model, "Public: ", "Sign and pin this saved version; post an offer to the public apps board for 24 hours.") &&
        app_confirm_prepare(v, why, cap);
}

static void ap_snapshot_facts(struct zcl_command_reply *reply,
    const struct zcl_app_share_identity *id, bool post_attempted)
{
    struct json_value *facts = NULL;
    for (size_t i = 0; i < reply->data.num_children; ++i)
        if (!strcmp(reply->data.keys[i], "failure_facts")) facts = &reply->data.children[i];
    if (!facts) {
        struct json_value empty; json_init(&empty); json_set_object(&empty);
        bool ok = json_push_kv(&reply->data, "failure_facts", &empty); json_free(&empty);
        if (ok) facts = &reply->data.children[reply->data.num_children - 1];
    }
    bool complete = facts && facts->type == JSON_OBJ &&
        json_push_kv_str(facts, "release_id", id->release) &&
        json_push_kv_str(facts, "version", id->version) &&
        json_push_kv_str(facts, "package_root", id->package) &&
        json_push_kv_str(facts, "publisher_fingerprint", id->publisher) &&
        json_push_kv_str(facts, "board_status", post_attempted ? "unknown" : "not_attempted");
    if (!complete) (void)snprintf(reply->error.evidence, sizeof(reply->error.evidence),
        "Signed release %.64s; some recovery facts could not be encoded.", id->release);
}

static void ap_snapshot_execute(struct ap_state *s, struct zcl_app_share_session *share,
    const struct zcl_app_share_identity *id)
{
    struct zcl_command_reply *reply = s->reply;
    if (!platform_private_directory_create(s->dir)) {
        zcl_package_copy_fail(reply, "TEMP_UNAVAILABLE", false, "Cannot create private publish directory", AP_COMMAND);
        return;
    }
    struct zcl_command_reply inner; zcl_command_reply_init(&inner, "zcl.app_share.v1");
    zcl_app_share_commit(share, &inner);
    bool shared = inner.status == ZCL_COMMAND_STATUS_PASSED;
    if (!shared) app_confirm_forward_failure(reply, &inner);
    if (shared) {
        (void)snprintf(s->share_name, sizeof(s->share_name), "%s", id->name);
        (void)snprintf(s->root, sizeof(s->root), "%s", id->package);
        (void)snprintf(s->publisher, sizeof(s->publisher), "%s", id->publisher);
    }
    zcl_command_reply_free(&inner);
    char text[ZCL_APP_OFFER_TEXT_MAX + 1u];
    bool offered = shared && ap_verify(s) && ap_offer(s, text, NULL);
    bool cleaned = ap_cleanup(s, shared || reply->error.mutated);
    bool post_attempted = cleaned && offered;
    if (post_attempted) ap_post(s, text);
    if (shared && reply->status != ZCL_COMMAND_STATUS_PASSED)
        ap_snapshot_facts(reply, id, post_attempted);
}

static bool ap_snapshot_confirm(struct ap_state *s, const struct zcl_app_share_identity *id,
    struct app_confirm *view, app_confirm_presenter presenter, void *context)
{
    struct zcl_command_reply *reply = s->reply;
    char why[256] = {0};
    if (strlen(id->name) >= sizeof(s->share_name) || strlen(id->package) != 64 || strlen(id->publisher) != 66) {
        zcl_package_copy_fail(reply, "SHARE_PLAN_INVALID", false, "Saved identity cannot be published", AP_COMMAND);
        return false;
    }
    if (!view || !ap_snapshot_view(view, id, s->onion, why, sizeof(why)) ||
        !app_confirm_show(view, presenter, context, why, sizeof(why))) {
        zcl_package_copy_fail(reply, "CONFIRMATION_UNAVAILABLE", false, "Cannot display the exact publish plan", AP_COMMAND);
        return false;
    }
    if (!view->confirmed) {
        if (!json_push_kv_str(&reply->data, "status", "canceled"))
            zcl_package_copy_fail(reply, "ALLOC", false, "Cannot describe cancellation", AP_COMMAND);
        return false;
    }
    char old_onion[sizeof(s->onion)], old_host[sizeof(s->host)];
    (void)snprintf(old_onion, sizeof(old_onion), "%s", s->onion);
    (void)snprintf(old_host, sizeof(old_host), "%s", s->host);
    if (!ap_onion(s)) return false;
    if (strcmp(old_onion, s->onion) || strcmp(old_host, s->host)) {
        zcl_package_copy_fail(reply, "PLAN_MISMATCH", false, "Publication endpoint changed; review again", AP_COMMAND);
        return false;
    }
    return true;
}

void zcl_native_app_publish_snapshot(const char *name, const struct app_selection *selection,
    struct zcl_command_reply *reply, app_confirm_presenter presenter, void *context)
{
    if (!reply || !selection) return;
    /* The private path needs only a safe component; the selection authority
     * below validates the real route, which may contain a kept: prefix. */
    struct ap_state s = {.reply = reply, .name = "snapshot", .datadir = selection->datadir};
    if (!ap_onion(&s) || !ap_token(&s)) return;
    struct zcl_app_share_session *share = zcl_app_share_prepare(name, s.path, selection, reply);
    if (!share) return;
    struct zcl_app_share_identity id; zcl_app_share_identity(share, &id);
    struct app_confirm *view = zcl_calloc(1, sizeof(*view), "app-publish-view");
    if (ap_snapshot_confirm(&s, &id, view, presenter, context)) ap_snapshot_execute(&s, share, &id);
    if (view) { app_confirm_free(view); free(view); }
    zcl_app_share_dispose(share);
}

static void ap_confirmed(struct ap_state *s)
{
    if (!zcl_package_copy_plan_matches(s->input, s->plan, s->reply, AP_COMMAND)) return;
    if (!platform_private_directory_create(s->dir)) {
        zcl_package_copy_fail(s->reply, "TEMP_UNAVAILABLE", false, "cannot create private publish directory", AP_COMMAND);
        return;
    }
    bool shared = ap_share(s);
    char text[ZCL_APP_OFFER_TEXT_MAX + 1u], tcp_text[ZCL_APP_OFFER_TEXT_MAX + 1u];
    bool offered = shared && ap_verify(s) && ap_offer(s, text, tcp_text);
    if (!ap_cleanup(s, shared || s->reply->error.mutated) || !offered) return;
    ap_post_routes(s, text, tcp_text);
    if (!s->has_tcp) {
        ap_qr_attach(s, text);
        return;
    }
    if (s->reply->status == ZCL_COMMAND_STATUS_PASSED && json_get_bool(json_get(s->input, "qr")))
        ap_qr_note(s->request, s->reply, "qr_tcp_offer_unsupported");
}

void zcl_native_handle_app_publish(const struct zcl_command_request *request,
                                   struct zcl_command_reply *reply)
{
    struct ap_state s = {.request = request, .input = request ? request->input : NULL,
                         .reply = reply};
    s.name = zcl_package_copy_str(s.input, "copy");
    s.datadir = zcl_package_copy_datadir(s.input, reply, AP_COMMAND);
    if (!s.datadir || !ap_tcp_route(&s) || !ap_onion(&s) || !ap_token(&s) || !ap_plan(&s)) return;
    if (!zcl_package_copy_confirmed(s.input)) {
        if (!ap_plan_reply(&s)) zcl_package_copy_fail(reply, "ALLOC", false, "cannot describe publish plan", AP_COMMAND);
        return;
    }
    ap_confirmed(&s);
}
