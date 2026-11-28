/* purpose: bounded read-only evidence for fleet steer directive carriage. */
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "command/native_command.h"
#include "command/native_devagent.h"
#include "command/native_fleet_presence.h"
#include "controllers/rpc_client.h"
#include "json/json.h"
#include "platform/state_root.h"
#include "util/log_macros.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static bool export_read(FILE *f, struct json_value *refs, const char *resident)
{
    char line[256];
    size_t bytes = 0;
    bool ok = true;
    while (ok && fgets(line, sizeof(line), f)) {
        size_t len = strlen(line);
        bytes += len;
        if (bytes > 256u * 1024u || !len || line[len - 1] != '\n') {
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
        LOG_WARN("fleet.steer", "boardmail export references unavailable or incomplete");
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
                         struct json_value *out)
{
    zcl_native_bridge_ensure_rpc();
    char *raw = node_rpc_call_until(method, params, 100, deadline);
    bool ok = raw && json_read(out, raw, strlen(raw)) && out->type == JSON_OBJ;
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

void zcl_fmc_carriage_read(struct json_value *out, int64_t deadline)
{
    struct json_value board, identity;
    json_init(&board);
    json_init(&identity);
    json_set_object(out);
    bool board_ok = carriage_rpc("fleet_board", "[{\"op\":\"status\"}]", deadline, &board);
    bool dht_ok = carriage_rpc("dumpstate", "[\"machine_identity\"]", deadline, &identity);
    const struct json_value *c = json_get(&board, "carriage");
    const struct json_value *dht = json_get(json_get(&identity, "state"), "authenticated_dht");
    const char *why = carriage_unavailable(board_ok, dht_ok, &board, dht);
    bool ok = true;
    if (c && c->type == JSON_OBJ) {
        const struct json_value *peers = json_get(c, "peers");
        if (peers && peers->type == JSON_ARR)
            ok = json_push_kv(out, "peers", peers);
        ok = ok && carriage_skips(out, c);
    }
    if (dht && dht->type == JSON_OBJ)
        ok = ok && json_push_kv(out, "dht", dht);
    if (why)
        ok = ok && json_push_kv_str(out, "unavailable", why);
    if (!ok)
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
