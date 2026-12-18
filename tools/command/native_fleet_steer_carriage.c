/* purpose: bounded read-only evidence for fleet steer directive carriage. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "base/hex.h"
#include "command/native_command.h"
#include "command/native_devagent.h"
#include "command/native_fleet_presence.h"
#include "controllers/rpc_client.h"
#include "json/json.h"
#include "platform/state_root.h"
#include "platform/time_compat.h"
#include "session/fleet_board_proto.h"
#include "util/log_macros.h"

#if !defined(_WIN32)
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool zcl_fmc_board_post_verify(const struct json_value *item);
bool zcl_fmc_retired_land_marker(const char *path);
bool zcl_fmc_export_refs(struct json_value *refs);
const char *zcl_fmc_export_box(const struct json_value *refs, const char *ref);
void zcl_fmc_carriage_read(struct json_value *out, int64_t deadline);
const char *zcl_fmc_carriage_fault(const struct json_value *out);
const char *zcl_fmc_stale_class(bool exported, const struct json_value *carriage, bool live);
extern bool zcl_presence_receiver_role(const char *receiver, char *role, size_t cap);
const char *zcl_fmc_presence_value(const char *name, long long last_seen, long long now);
bool zcl_fmc_stale_message(char *out, size_t cap, const char *ref, const char *to,
                           long long age, const char *state,
                           const struct json_value *carriage, bool behind);

static bool export_line(struct json_value *refs, const char *line, const char *resident)
{
    char dir[4], ref[80], box[40], extra;
    if (sscanf(line, "%3s %79s %39s %c", dir, ref, box, &extra) != 3 ||
        strcmp(dir, "out") || !strcmp(box, resident))
        return true;
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    bool ok = json_push_kv_str(&row, "ref", ref) &&
              json_push_kv_str(&row, "box", box) && json_push_back(refs, &row);
    json_free(&row);
    return ok;
}

#define FMC_EXPORT_REFS_MAX_BYTES (2u * 1024u * 1024u)

static bool export_read(FILE *f, struct json_value *refs, const char *resident)
{
    char line[256];
    size_t bytes = 0;
    bool ok = true;
    while (ok && fgets(line, sizeof(line), f)) {
        size_t len = strlen(line);
        bytes += len;
        if (bytes > FMC_EXPORT_REFS_MAX_BYTES || !len || line[len - 1] != '\n') {
            ok = false;
            break;
        }
        ok = export_line(refs, line, resident);
    }
    if (ferror(f))
        ok = false;
    if (fclose(f) != 0)
        ok = false;
    return ok;
}

/* The receiver appends only complete bounded rows. A truncated read proves
 * nothing: do not mistake an incomplete ledger for an empty one. */
bool zcl_fmc_export_refs(struct json_value *refs)
{
    char root[4096], path[4160];
    char resident[64] = "", workspace[4096] = "", resident_path[4160];
    json_set_array(refs);
    if (!platform_state_root_existing(root, sizeof(root)))
        return false;
    int rp = snprintf(resident_path, sizeof(resident_path), "%s/receive/resident.state", root);
    if (rp > 0 && (size_t)rp < sizeof(resident_path))
        (void)zcl_devagent_receive_resident_observe(resident_path, resident, sizeof(resident),
                                                   workspace, sizeof(workspace));
    int n = snprintf(path, sizeof(path), "%s/receive/boardmail.refs", root);
    if (n <= 0 || (size_t)n >= sizeof(path))
        return false;
    FILE *f = fopen(path, "rb");
    if (!f)
        return true;
    bool ok = export_read(f, refs, resident);
    if (!ok) {
        LOG_WARN("fleet.steer", "Could not read all boardmail export references. Check earlier errors and file access, then retry.");
        json_set_array(refs);
    }
    return ok;
}

const char *zcl_fmc_export_box(const struct json_value *refs, const char *ref)
{
    for (size_t i = 0; i < json_size(refs); i++) {
        const struct json_value *row = json_at(refs, i);
        const char *r = json_get_str(json_get(row, "ref"));
        if (r && !strcmp(r, ref))
            return json_get_str(json_get(row, "box"));
    }
    return NULL;
}

static bool carriage_rpc(const char *method, const char *params, int64_t deadline,
                         struct json_value *out, bool *expired)
{
    *expired = platform_time_monotonic_ms() >= deadline;
    if (*expired) return false;
    struct zcl_native_rpc_target target;
    zcl_native_rpc_target_enter(&target, ZCL_NATIVE_RPC_CARRY);
    zcl_native_bridge_ensure_rpc();
    char *raw = node_rpc_call_until(method, params, 100, deadline);
    zcl_native_rpc_target_leave(&target);
    bool ok = raw && json_read(out, raw, strlen(raw)) && out->type == JSON_OBJ;
    const struct json_value *code = ok ? json_get(json_get(out, "error"), "code") : NULL;
    *expired = code && code->type == JSON_INT &&
               json_get_int(code) == NODE_RPC_DEADLINE_EXPIRED;
    free(raw);
    return ok;
}

static bool carriage_board_ok(const struct json_value *board)
{
    const struct json_value *ok = json_get(board, "ok");
    return ok && ok->type == JSON_BOOL && json_get_bool(ok);
}

static bool carriage_skips(struct json_value *out, const struct json_value *c)
{
    const struct json_value *skips = json_get(json_get(c, "push_out"), "skipped");
    struct json_value result, push;
    json_init(&result);
    json_init(&push);
    json_set_object(&result);
    json_set_object(&push);
    bool ok = true;
    for (size_t i = 0; skips && skips->type == JSON_OBJ && i < skips->num_children; i++) {
        const struct json_value *v = &skips->children[i];
        if (v->type == JSON_INT && json_get_int(v) != 0)
            ok = ok && json_push_kv(&result, skips->keys[i], v);
    }
    ok = ok && json_push_kv(&push, "skipped", &result) &&
         json_push_kv(out, "push_out", &push);
    json_free(&result);
    json_free(&push);
    return ok;
}

static const char *carriage_unavailable(bool board_ok, bool dht_ok,
                                        const struct json_value *board,
                                        const struct json_value *dht)
{
    const struct json_value *c = json_get(board, "carriage");
    const struct json_value *enabled = json_get(dht, "enabled");
    const struct json_value *observed = json_get(dht, "observed");
    if (!board_ok || !carriage_board_ok(board))
        return "board status read failed";
    if (!c || c->type != JSON_OBJ)
        return "node status has no carriage object";
    if (!dht_ok || !enabled || enabled->type != JSON_BOOL ||
        (observed && (observed->type != JSON_BOOL || !json_get_bool(observed))))
        return "DHT state read failed";
    return NULL;
}

/* A wake round is process-wide evidence. It cannot establish delivery or
 * a fault for an individual directive. Older nodes may omit the stage. */
static bool carriage_wake(struct json_value *out, const struct json_value *wake)
{
    if (!wake || wake->type != JSON_OBJ)
        return true;
    static const char *const counters[] = {"news", "no_target", "sent", "send_failed"};
    struct json_value snapshot;
    json_init(&snapshot);
    json_set_object(&snapshot);
    bool ok = true;
    for (size_t i = 0; i < sizeof counters / sizeof counters[0]; ++i) {
        const struct json_value *v = json_get(wake, counters[i]);
        if (v && v->type == JSON_INT && json_get_int(v) >= 0)
            ok = ok && json_push_kv(&snapshot, counters[i], v);
    }
    const char *stage = json_get_str(json_get(wake, "last_selection"));
    if (stage && stage[0] && strlen(stage) <= 32 &&
        strspn(stage, "abcdefghijklmnopqrstuvwxyz_") == strlen(stage))
        ok = ok && json_push_kv_str(&snapshot, "last_selection", stage);
    if (snapshot.num_children)
        ok = ok && json_push_kv(out, "wake", &snapshot);
    json_free(&snapshot);
    return ok;
}

static bool carriage_project(struct json_value *out, const struct json_value *c,
                             const struct json_value *dht, const char *why)
{
    bool ok = true;
    if (c && c->type == JSON_OBJ) {
        const struct json_value *peers = json_get(c, "peers");
        if (peers && peers->type == JSON_ARR) ok = json_push_kv(out, "peers", peers);
        ok = ok && carriage_skips(out, c);
        ok = ok && carriage_wake(out, json_get(c, "wake"));
    }
    if (dht && dht->type == JSON_OBJ) ok = ok && json_push_kv(out, "dht", dht);
    if (why) ok = ok && json_push_kv_str(out, "unavailable", why);
    return ok;
}

void zcl_fmc_carriage_read(struct json_value *out, int64_t deadline)
{
    struct json_value board, identity;
    json_init(&board);
    json_init(&identity);
    json_set_object(out);
    bool board_expired = false, dht_expired = false;
    /* An older node may ignore the projection and spend the remaining
     * budget verifying the chain. Capture local DHT evidence first. */
    bool dht_ok = carriage_rpc("dumpstate", "[\"machine_identity\"]", deadline, &identity, &dht_expired);
    bool board_ok = carriage_rpc("fleet_board", "[{\"op\":\"status\",\"carriage_only\":true}]",
                                 deadline, &board, &board_expired);
    const struct json_value *c = json_get(&board, "carriage");
    const struct json_value *dht = json_get(json_get(&identity, "state"), "authenticated_dht");
    const char *why = carriage_unavailable(board_ok, dht_ok, &board, dht);
    if (board_expired || dht_expired)
        why = "observation deadline exhausted";
    if (!carriage_project(out, c, dht, why))
        LOG_WARN("fleet.steer", "carriage evidence projection incomplete");
    json_free(&board);
    json_free(&identity);
}

const char *zcl_fmc_carriage_fault(const struct json_value *out)
{
    const struct json_value *dht = json_get(out, "dht");
    const struct json_value *enabled = json_get(dht, "enabled");
    if (json_get(out, "unavailable"))
        return NULL;
    if (enabled && enabled->type == JSON_BOOL && !json_get_bool(enabled))
        return "local dht disabled";
    const struct json_value *peers = json_get(out, "peers");
    if (!peers || peers->type != JSON_ARR || !json_size(peers))
        return NULL;
    const char *fault = NULL;
    for (size_t i = 0; i < json_size(peers); i++) {
        const char *reason = json_get_str(json_get(json_at(peers, i), "last_skip_reason"));
        if (!reason || !reason[0] || !strcmp(reason, "none") ||
            !strcmp(reason, "not_due_yet") || !strcmp(reason, "pull_in_flight"))
            return NULL;
        fault = reason;
    }
    return fault;
}

const char *zcl_fmc_stale_class(bool exported, const struct json_value *carriage, bool live)
{
    if (exported && zcl_fmc_carriage_fault(carriage))
        return "carriage_blocked";
    if (live || (exported && json_get(carriage, "unavailable")))
        return "overdue";
    return "no_receiver";
}

const char *zcl_fmc_presence_value(const char *name, long long last_seen, long long now)
{
    char role[33];
    struct zcl_presence_rec rec;
    if (name && zcl_presence_receiver_role(name, role, sizeof(role)) &&
        zcl_presence_rec_load(role, &rec) && rec.beat > last_seen)
        last_seen = rec.beat;
    if (last_seen < 0)
        return "none";
    return now - last_seen < 120 ? "fresh" : "stale";
}

static const char *carriage_text(const struct json_value *v, const char *key)
{
    const char *s = json_get_str(json_get(v, key));
    return s && s[0] ? s : NULL;
}

bool zcl_fmc_stale_message(char *out, size_t cap, const char *ref, const char *to,
                           long long age, const char *state,
                           const struct json_value *carriage, bool behind)
{
    char cause[192];
    const char *next = "fleet.steer.evidence";
    const char *unavailable = carriage_text(carriage, "unavailable");
    if (!strcmp(state, "no_receiver")) {
        (void)snprintf(cause, sizeof(cause), "no receiver presence on record since it was sent");
        next = "dev agent mail post a same-ref closure note or start a receiver";
    } else if (!strcmp(state, "carriage_blocked")) {
        const char *fault = zcl_fmc_carriage_fault(carriage);
        const char *reason = carriage_text(json_get(carriage, "dht"), "disabled_reason");
        if (fault && !strcmp(fault, "local dht disabled")) {
            (void)snprintf(cause, sizeof(cause),
                           "exported to the board, this box cannot carry to it: local dht disabled (%.96s)",
                           reason ? reason : "unknown");
            next = "zcode.network.delegate";
        } else
            (void)snprintf(cause, sizeof(cause),
                           "exported to the board, this box cannot carry to it: all peers blocked (%.96s)",
                           fault ? fault : "unknown");
    } else if (!strcmp(state, "refused")) {
        (void)snprintf(cause, sizeof(cause),
                       "receiver posted an authenticated refusal after %lld s", age);
        next = "dev agent mail post a same-ref closure note or resend with a new ref";
    } else if (!unavailable && !strcmp(state, "overdue")) {
        (void)snprintf(cause, sizeof(cause),
                       "receiver showed liveness but has not answered after %lld s", age);
    } else {
        (void)snprintf(cause, sizeof(cause),
                       "no receiver evidence after %lld s (threshold 120 s)%s%.80s",
                       age, unavailable ? "; carriage evidence unavailable: " : "",
                       unavailable ? unavailable : "");
    }
    int n = snprintf(out, cap, "directive %.64s to %.48s: %s%s; next=%s",
                     ref, to, cause,
                     behind ? "; row sits behind this box's board mail export" : "", next);
    return n > 0 && (size_t)n < cap;
}

static const char *board_field(const struct json_value *post, const char *name)
{
    const struct json_value *v = json_get(post, name);
    return v && v->type == JSON_STR ? json_get_str(v) : NULL;
}

static bool board_copy(char *dst, size_t cap, const char *src)
{
    if (!src || strlen(src) >= cap) return false;
    memcpy(dst, src, strlen(src) + 1);
    return true;
}

/* Verify the exact signed fleet-scope fields before using board evidence. */
static bool board_numbers(const struct json_value *item, struct fleet_board_post *p,
                          const char *text)
{
    const struct json_value *created = json_get(item, "created_at");
    const struct json_value *ttl = json_get(item, "ttl"), *len = json_get(item, "text_len");
    if (!created || created->type != JSON_INT || json_get_int(created) < 0 ||
        !ttl || ttl->type != JSON_INT || json_get_int(ttl) < 0 ||
        (uint64_t)json_get_int(ttl) > UINT32_MAX || !len || len->type != JSON_INT ||
        json_get_int(len) < 0 || (uint64_t)json_get_int(len) != strlen(text)) return false;
    p->created_at = (uint64_t)json_get_int(created);
    p->ttl = (uint32_t)json_get_int(ttl);
    p->text_len = (uint32_t)json_get_int(len);
    return true;
}

static bool board_identity(const struct json_value *item, struct fleet_board_post *p)
{
    const char *id = board_field(item, "id"), *ref = board_field(item, "ref");
    const char *host = board_field(item, "host"), *sig = board_field(item, "signature");
    return id && ref && host && sig &&
        zcl_hex_decode_lower(id, p->id, sizeof(p->id)) &&
        zcl_hex_decode_lower(ref, p->ref, sizeof(p->ref)) &&
        zcl_hex_decode_lower(host, p->host_pubkey, sizeof(p->host_pubkey)) &&
        zcl_hex_decode_lower(sig, p->signature, sizeof(p->signature));
}

static bool board_signed_room(const struct json_value *item, struct fleet_board_post *p)
{
    const struct json_value *room = json_get(item, "signed_room");
    return !room || (room->type == JSON_STR &&
        board_copy(p->room, sizeof(p->room), json_get_str(room)));
}

bool zcl_fmc_board_post_verify(const struct json_value *item)
{
    struct fleet_board_post p = {0};
    const char *kind = board_field(item, "kind"), *scope = board_field(item, "scope");
    const char *text = board_field(item, "text"), *agent = board_field(item, "agent");
    const char *receipt = board_field(item, "receipt");
    if (!kind || !scope || strcmp(scope, "fleet") || !text || !agent) return false;
    return fleet_board_kind_from_name(kind, &p.kind) &&
        fleet_board_scope_from_name(scope, &p.scope) &&
        board_copy(p.agent, sizeof(p.agent), agent) &&
        board_copy(p.receipt, sizeof(p.receipt), receipt ? receipt : "") &&
        board_copy(p.text, sizeof(p.text), text) && board_numbers(item, &p, text) &&
        board_signed_room(item, &p) &&
        board_identity(item, &p) && fleet_board_post_verify(&p) == FLEET_BOARD_OK;
}


#if !defined(_WIN32) && defined(O_NOFOLLOW)
static bool marker_read(int fd, char *bytes, size_t size)
{
    size_t used = 0;
    while (used < size) {
        ssize_t n = read(fd, bytes + used, size - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        used += (size_t)n;
    }
    char extra; ssize_t n;
    do { n = read(fd, &extra, 1); } while (n < 0 && errno == EINTR);
    return n == 0;
}
#endif

/* This exact local marker records the intentionally retired R2 queue. */
bool zcl_fmc_retired_land_marker(const char *path)
{
#if defined(_WIN32) || !defined(O_NOFOLLOW)
    (void)path;
    return false;
#else
    static const char marker[] = "RETIRED 2026-10-22: r2 runs no land queue. The single land queue is on r1; see ~/.local/state/z23/dev/land-archive-20261022/RETIRED.txt\n";
    if (!path) return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st;
    char bytes[sizeof(marker)];
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_size == (off_t)(sizeof(marker) - 1);
    ok = ok && marker_read(fd, bytes, sizeof(marker) - 1);
    ok = ok && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
         st.st_size == (off_t)(sizeof(marker) - 1);
    if (close(fd) != 0) ok = false;
    return ok && !memcmp(bytes, marker, sizeof(marker) - 1);
#endif
}
