/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: fleet.doctor - one read-only answer to "where is this node in
 *          fleet setup and what do I run next?".
 *
 * It composes reads that already exist and nothing else: the running node's
 * peer list and machine-identity capsule over the one-shot JSON-RPC client,
 * and fleet status, the fleet.machines roster, the fleet.nodes.table pairing
 * store and the fleet board wiki list. It never writes, never opens a key file
 * itself, and prints public fingerprints only: an unknown field of any source
 * is dropped, never copied. Every source is bounded: the node calls share one
 * six-second deadline, rosters and pairings are capped at 64 rows, the wiki
 * count at the board's own 256.
 *
 * OUTPUT (zcl.fleet_doctor.v1)
 *   schema, state (worst check state), next (first non-empty next command),
 *   checks[] {name, state, detail, next, warning?, informational?}, connected_peers,
 *   hybrid_peers, machines_total, machines_truncated, machines[] (names),
 *   pairings_total, pairings[] {peer_master_fingerprint, state, expires_at},
 *   wiki_pages, noise_fingerprint_sha3,
 *   local_arch, local_gpu_available, local_gpu_count, local_gpu_vram_mb,
 *   pcn_compute {gpu_available, gpu_count, gpu_vendor, gpu_vram_mb,
 *   route_policy_default, arch?}.
 *
 * state is ok | missing | blocked | unknown. A check that needs the running
 * node is "blocked" while no node answers, never guessed. The mail,
 * roster_gate and board_carriage rows (the board pull lane's totals and why
 * each paired peer was last not pulled, from `fleet board status`) only
 * inform, as do compute (canonical architecture and local GPU readiness from
 * the local fleet.vitals.table row) and pcn_compute (composed from
 * fleet.vitals.read, with route_policy_default onion_only). None of them moves
 * the top-level state or next. */

#include "command/native_command.h"
#include "command/native_fleet.h"

#include "config/command_catalog.h"
#include "controllers/network_controller.h"
#include "controllers/rpc_client.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/time_compat.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FD_ROWS_MAX 64
#define FD_NODE_BUDGET_MS 6000
#define FD_CONNECT_MS 1000
#define FD_WARN_SECONDS (24 * 3600)
#define FD_TEXT 256

#define FD_NEXT_NODE "z23 core status"
#define FD_NEXT_IDENTITY "z23 ops mesh identity"
#define FD_NEXT_ENROL "z23 fleet invite --name=<box>"
#define FD_NEXT_DELEGATE "z23 zcode network delegate"
#define FD_NEXT_DELEGATE_MISSING "anchor the master key first (z23 core identity anchor, once the node folds it), then z23 zcode network delegate with seed_file while the node runs"
#define FD_NEXT_PAIR "z23 ops mesh pair plan --peer=<addr-or-fingerprint-prefix>"
#define FD_NEXT_ROSTER "z23 ops mesh roster"
#define FD_NEXT_MAIL "z23-dev dev agent mail"
#define FD_NEXT_WIKI "z23 fleet wiki write"
#define FD_NEXT_COMPUTE "z23 fleet vitals read"
#define FD_ROUTE_DEFAULT "onion_only"

struct fd_sub {
    struct json_value args;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
    bool ran;
};

struct fd_ctx {
    int64_t now;
    int64_t deadline;
    bool node_up;
    int64_t peers;
    int64_t hybrid;
    bool ident_seen;
    bool noise_enabled;
    bool identity_loaded;
    bool dht_observed;
    bool dht_enabled;
    char dht_reason[96];
    char fingerprint[65];
    char gate_mode[16];     /* "" while the node did not report its gate */
    bool gate_scope;
    bool gate_enforcing;
    struct fd_sub machines;
    struct fd_sub pairs;
    int64_t active_pairs;
    int64_t soonest_pair;
    bool mixed_pairing;
    struct fd_sub compute;
    struct fd_sub local_vitals;
    int64_t wiki_pages;
    bool wiki_ok;
    bool carriage_ok;
    bool have_board_push;
    int64_t push_queued, push_opened, push_committed;
    int64_t roster_wakes_without_target;
    char carriage[FD_TEXT]; /* the board pull lane, one line */
    int worst;
    char next[FD_TEXT];
};

/* ── JSON readers that never trust a source's shape ──────────────────── */

static const char *fd_str(const struct json_value *obj, const char *key)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    return v && v->type == JSON_STR ? json_get_str(v) : "";
}

static int64_t fd_int(const struct json_value *obj, const char *key,
                      int64_t dflt)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    return v && v->type == JSON_INT ? json_get_int(v) : dflt;
}

static bool fd_bool(const struct json_value *obj, const char *key)
{
    const struct json_value *v = obj ? json_get(obj, key) : NULL;
    return v && v->type == JSON_BOOL && json_get_bool(v);
}

static bool fd_hex64(const char *s)
{
    if (strlen(s) != 64)
        return false;
    for (size_t i = 0; i < 64; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
            return false;
    return true;
}

/* One node call under the shared deadline. The parsed value is the bare
 * JSON-RPC result; false when nothing parseable came back. */
static bool fd_rpc(const struct fd_ctx *ctx, const char *method,
                   const char *params, struct json_value *out)
{
    char *raw = node_rpc_call_until(method, params, FD_CONNECT_MS,
                                    ctx->deadline);
    if (!raw)
        return false;
    json_init(out);
    bool parsed = json_read(out, raw, strlen(raw));
    free(raw);
    if (!parsed)
        json_free(out);
    return parsed;
}

/* ── sources ─────────────────────────────────────────────────────────── */

/* getpeerinfo answers an array when a node is up; anything else (a
 * connection stub, an auth error) means no node answered. */
static void fd_gather_peers(struct fd_ctx *ctx)
{
    struct json_value body;
    const char *hybrid = network_peer_transport_name(PEER_TRANSPORT_NOISE_XXHFS);
    if (!fd_rpc(ctx, "getpeerinfo", "[]", &body))
        return;
    if (body.type == JSON_ARR) {
        ctx->node_up = true;
        ctx->peers = (int64_t)body.num_children;
        for (size_t i = 0; i < body.num_children; i++)
            if (strcmp(fd_str(&body.children[i], "transport"), hybrid) == 0)
                ctx->hybrid++;
    }
    json_free(&body);
}

static void fd_read_dht(struct fd_ctx *ctx, const struct json_value *state)
{
    const struct json_value *dht = json_get(state, "authenticated_dht");
    ctx->dht_observed = fd_bool(dht, "observed");
    ctx->dht_enabled = fd_bool(dht, "enabled");
    (void)snprintf(ctx->dht_reason, sizeof(ctx->dht_reason), "%s",
                   fd_str(dht, "disabled_reason"));
}

static void fd_gather_identity(struct fd_ctx *ctx)
{
    struct json_value body;
    if (!ctx->node_up ||
        !fd_rpc(ctx, "dumpstate", "[\"machine_identity\"]", &body))
        return;
    const struct json_value *state = json_get(&body, "state");
    const struct json_value *transport =
        state ? json_get(state, "transport") : NULL;
    if (state && state->type == JSON_OBJ && transport) {
        ctx->ident_seen = fd_bool(transport, "observed");
        ctx->noise_enabled = fd_bool(transport, "noise_enabled");
        ctx->identity_loaded = fd_bool(transport, "identity_loaded");
        const char *fp = fd_str(transport, "local_noise_fingerprint_sha3");
        if (fd_hex64(fp))
            (void)snprintf(ctx->fingerprint, sizeof(ctx->fingerprint), "%s", fp);
        fd_read_dht(ctx, state);
    }
    json_free(&body);
}

/* -fleetrostergate is a flag of the running node, so only it can say. */
static void fd_gather_gate(struct fd_ctx *ctx)
{
    struct json_value body;
    if (!ctx->node_up || !fd_rpc(ctx, "fleetstatus", "[]", &body))
        return;
    (void)snprintf(ctx->gate_mode, sizeof(ctx->gate_mode), "%s",
                   fd_str(&body, "roster_gate"));
    ctx->gate_scope = fd_bool(&body, "member");
    ctx->gate_enforcing = fd_bool(&body, "roster_enforcing");
    json_free(&body);
}

static void fd_gather_wiki(struct fd_ctx *ctx)
{
    struct json_value body;
    if (!ctx->node_up ||
        !fd_rpc(ctx, "fleet_board", "[{\"op\":\"wiki_list\"}]", &body))
        return;
    const struct json_value *ret = json_get(&body, "returned");
    if (fd_bool(&body, "ok") && ret && ret->type == JSON_INT) {
        ctx->wiki_ok = true;
        ctx->wiki_pages = json_get_int(ret);
    }
    json_free(&body);
}

/* Appends "<peer>=<reason or ok>" for each pull-lane peer that fits. */
static void fd_carriage_peers(struct fd_ctx *ctx, const struct json_value *c)
{
    const struct json_value *peers = json_get(c, "peers");
    size_t used = strlen(ctx->carriage);
    for (size_t i = 0; peers && peers->type == JSON_ARR &&
                       i < peers->num_children && used < sizeof(ctx->carriage);
         i++) {
        const struct json_value *p = &peers->children[i];
        const char *why = fd_str(p, "last_skip_reason");
        int n = snprintf(ctx->carriage + used, sizeof(ctx->carriage) - used,
                         "%s%s=%s", i ? ", " : " Peers: ", fd_str(p, "peer"),
                         why[0] ? why : "ok");
        if (n < 0)
            break;
        used += (size_t)n;
    }
}

/* The node's own account of the board pull lane (fleet_board status):
 * totals, then why each peer was last not pulled. */
static void fd_gather_carriage(struct fd_ctx *ctx)
{
    struct json_value body;
    if (!ctx->node_up ||
        !fd_rpc(ctx, "fleet_board", "[{\"op\":\"status\"}]", &body))
        return;
    const struct json_value *c = json_get(&body, "carriage");
    const struct json_value *t = c ? json_get(c, "totals") : NULL;
    const struct json_value *push = c ? json_get(c, "push_out") : NULL;
    if (fd_bool(&body, "ok") && push && push->type == JSON_OBJ) {
        ctx->have_board_push = true;
        ctx->push_queued = fd_int(push, "queued", -1);
        ctx->push_opened = fd_int(push, "opened", -1);
        ctx->push_committed = fd_int(json_get(push, "receipt"), "committed", -1);
    }
    if (fd_bool(&body, "ok") && t && t->type == JSON_OBJ) {
        ctx->carriage_ok = true;
        ctx->roster_wakes_without_target = fd_int(json_get(c, "wake"), "no_target", 0);
        (void)snprintf(ctx->carriage, sizeof(ctx->carriage),
                       "Board pulls %lld, answers %lld, stored %lld, "
                       "refused %lld.",
                       (long long)fd_int(t, "pulls", 0),
                       (long long)fd_int(t, "answers", 0),
                       (long long)fd_int(t, "stored", 0),
                       (long long)fd_int(t, "refused", 0));
        fd_carriage_peers(ctx, c);
    }
    json_free(&body);
}

static void fd_sub_local_vitals(struct json_value *args)
{
    struct json_value machines;
    struct json_value local;
    json_init(&machines);
    json_init(&local);
    json_set_array(&machines);
    json_set_object(&local);
    (void)json_push_kv_str(&local, "label", "local");
    (void)json_push_kv_bool(&local, "local", true);
    (void)json_push_back(&machines, &local);
    (void)json_push_kv(args, "machines", &machines);
    json_free(&local);
    json_free(&machines);
}

/* Runs one sibling leaf in-process with its own spec, exactly as dispatch
 * would, and keeps the reply for the check that reads it. */
static void fd_sub_run(struct fd_sub *s, const struct zcl_command_request *parent,
                       const char *path, const char *schema, int64_t limit)
{
    json_init(&s->args);
    json_set_object(&s->args);
    memset(&s->request, 0, sizeof(s->request));
    zcl_command_reply_init(&s->reply, schema);
    const char *datadir = fd_str(parent ? parent->input : NULL, "datadir");
    if (limit > 0)
        (void)json_push_kv_int(&s->args, "limit", limit);
    if (datadir[0] && strcmp(path, "fleet.nodes.table") == 0)
        (void)json_push_kv_str(&s->args, "datadir", datadir);
    if (strcmp(path, "fleet.vitals.table") == 0)
        fd_sub_local_vitals(&s->args);
    s->request.input = &s->args;
    s->request.context = parent ? parent->context : NULL;
    s->request.view = "normal";
    s->request.spec = zcl_command_registry_find(zcl_command_catalog(), path,
                                                NULL);
    if (!s->request.spec || !s->request.spec->handler)
        return;
    s->request.spec->handler(&s->request, &s->reply);
    s->ran = true;
}

static void fd_sub_free(struct fd_sub *s)
{
    zcl_command_reply_free(&s->reply);
    json_free(&s->args);
}

static bool fd_sub_ok(const struct fd_sub *s)
{
    return s->ran && s->reply.status == ZCL_COMMAND_STATUS_PASSED;
}

/* ── check assembly ──────────────────────────────────────────────────── */

static int fd_rank(const char *state)
{
    if (strcmp(state, "blocked") == 0)
        return 3;
    if (strcmp(state, "missing") == 0)
        return 2;
    if (strcmp(state, "unknown") == 0)
        return 1;
    return 0;
}

static void fd_check(struct fd_ctx *ctx, struct json_value *checks,
                     const char *name, const char *state, const char *detail,
                     const char *next, const char *warning)
{
    /* Informational rows are shown and never rolled into state or next. */
    bool info = strcmp(name, "mail") == 0 || strcmp(name, "roster_gate") == 0 ||
                strcmp(name, "board_carriage") == 0 ||
                strcmp(name, "compute") == 0 ||
                strcmp(name, "pcn_compute") == 0;
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    (void)json_push_kv_str(&row, "name", name);
    (void)json_push_kv_str(&row, "state", state);
    (void)json_push_kv_str(&row, "detail", detail);
    (void)json_push_kv_str(&row, "next", next);
    if (info)
        (void)json_push_kv_bool(&row, "informational", true);
    if (warning && warning[0])
        (void)json_push_kv_str(&row, "warning", warning);
    (void)json_push_back(checks, &row);
    json_free(&row);
    if (info)
        return;
    if (fd_rank(state) > ctx->worst)
        ctx->worst = fd_rank(state);
    if (!ctx->next[0] && next[0])
        (void)snprintf(ctx->next, sizeof(ctx->next), "%s", next);
}

/* A check that needs the running node, while none answers. */
static bool fd_needs_node(struct fd_ctx *ctx, struct json_value *checks,
                          const char *name)
{
    if (ctx->node_up)
        return false;
    fd_check(ctx, checks, name, "blocked",
             "This check needs a response from the selected node. Check its "
             "status and RPC connection settings, then retry.", FD_NEXT_NODE,
             NULL);
    return true;
}

static void fd_check_node(struct fd_ctx *ctx, struct json_value *checks)
{
    if (ctx->node_up)
        fd_check(ctx, checks, "node", "ok", "A node is running and answered.",
                 "", NULL);
    else
        fd_check(ctx, checks, "node", "blocked",
                 "No node answered; start the node, then inspect it.",
                 FD_NEXT_NODE, NULL);
}

static void fd_check_identity(struct fd_ctx *ctx, struct json_value *checks)
{
    if (fd_needs_node(ctx, checks, "identity"))
        return;
    if (ctx->identity_loaded && ctx->fingerprint[0])
        fd_check(ctx, checks, "identity", "ok",
                 "This node has a Noise identity; its public fingerprint is "
                 "in noise_fingerprint_sha3.",
                 "", NULL);
    else
        fd_check(ctx, checks, "identity", "missing",
                 "This node has no loaded Noise identity yet.",
                 FD_NEXT_IDENTITY, NULL);
}

static void fd_check_membership(struct fd_ctx *ctx, struct json_value *checks)
{
    const struct json_value *d = &ctx->machines.reply.data;
    char detail[FD_TEXT];
    if (!fd_sub_ok(&ctx->machines)) {
        fd_check(ctx, checks, "membership", "blocked",
                 "This box could not read its fleet roster.",
                 "z23 fleet machines", NULL);
        return;
    }
    int64_t total = fd_int(d, "total", 0);
    if (fd_bool(d, "joined") || total > 0) {
        (void)snprintf(detail, sizeof(detail),
                       "In a fleet: %s, %lld machine(s) on this roster.",
                       fd_bool(d, "joined") ? "this box joined one"
                                            : "this box is the manager",
                       (long long)total);
        fd_check(ctx, checks, "membership", "ok", detail, "", NULL);
        return;
    }
    fd_check(ctx, checks, "membership", "missing",
             "This box is not in a fleet and has admitted no machine.",
             FD_NEXT_ENROL, NULL);
}

/* Fleet scope with a gate that decides nothing is the case worth a warning: an
 * operator otherwise learns it only from one log line at start. */
static void fd_check_roster_gate(struct fd_ctx *ctx, struct json_value *checks)
{
    if (fd_needs_node(ctx, checks, "roster_gate"))
        return;
    if (!ctx->gate_mode[0]) {
        fd_check(ctx, checks, "roster_gate", "unknown",
                 "The node did not report its fleet roster gate.", "", NULL);
    } else if (!ctx->gate_scope) {
        fd_check(ctx, checks, "roster_gate", "ok",
                 "This node trusts no fleet root, so it has no fleet scope to "
                 "gate.", "", NULL);
    } else if (ctx->gate_enforcing) {
        fd_check(ctx, checks, "roster_gate", "ok",
                 "Fleet scope is on and the roster gate is enforcing.", "",
                 NULL);
    } else if (strcmp(ctx->gate_mode, "off") == 0) {
        fd_check(ctx, checks, "roster_gate", "ok",
                 "Fleet scope is on and -fleetrostergate=0 turned the roster "
                 "gate off.", "",
                 "fleet posts follow pairing and role only, and roster "
                 "revocations are not enforced; restart without "
                 "-fleetrostergate=0 to enforce them");
    } else if (strcmp(ctx->gate_mode, "on") == 0) {
        fd_check(ctx, checks, "roster_gate", "ok",
                 "Fleet scope is on and -fleetrostergate is set, but no "
                 "sealed roster row is held, so the roster gate admits every "
                 "paired peer with a role.", "",
                 "fleet posts follow pairing and role only until a sealed "
                 "roster row arrives; the manager's node publishes the roster "
                 "within about 30 seconds, so check that the manager runs "
                 "with -fleetrostergate and has admitted machines");
    } else {
        fd_check(ctx, checks, "roster_gate", "ok",
                 "Fleet scope is on and no sealed roster row is held, so the "
                 "roster gate admits every paired peer with a role.", "",
                 "fleet posts follow pairing and role only; run the manager "
                 "with -fleetrostergate to publish the roster");
    }
}

static bool fd_matching_peer(const char **live, size_t nlive,
                             const char **held, size_t nheld)
{
    for (size_t i = 0; i < nlive; ++i)
        for (size_t j = 0; j < nheld; ++j)
            if (strcmp(live[i], held[j]) == 0)
                return true;
    return false;
}

static bool fd_record_active_pair(struct fd_ctx *ctx, const struct json_value *p)
{
    if (strcmp(fd_str(p, "state"), "active") != 0)
        return false;
    int64_t at = fd_int(p, "expires_at", 0);
    ctx->active_pairs++;
    if (at > 0 && (!ctx->soonest_pair || at < ctx->soonest_pair))
        ctx->soonest_pair = at;
    return true;
}

/* The table groups by master. Roster standing checks the Noise peer across
 * every master, so an active row does not cancel a hold on that peer. */
static void fd_pair_summary(struct fd_ctx *ctx)
{
    const struct json_value *rows = json_get(&ctx->pairs.reply.data, "rows");
    const char *live[FD_ROWS_MAX], *held[FD_ROWS_MAX];
    size_t nlive = 0, nheld = 0;
    for (size_t i = 0; rows && rows->type == JSON_ARR && i < rows->num_children;
         i++) {
        const struct json_value *ps = json_get(&rows->children[i], "pairings");
        for (size_t j = 0; ps && ps->type == JSON_ARR && j < ps->num_children;
             j++) {
            const struct json_value *p = &ps->children[j];
            const char *noise = fd_str(p, "peer_noise_fingerprint");
            bool active = fd_record_active_pair(ctx, p);
            if (!*noise || nlive + nheld >= FD_ROWS_MAX)
                continue;
            /* fleet.nodes.table admits only active, expired or revoked. */
            if (active) live[nlive++] = noise;
            else held[nheld++] = noise;
        }
    }
    ctx->mixed_pairing = fd_matching_peer(live, nlive, held, nheld);
}

static void fd_delegation_warning(const struct fd_ctx *ctx, char *out,
                                  size_t cap)
{
    int64_t soonest = ctx->soonest_pair;
    out[0] = '\0';
    if (soonest > 0 && soonest - ctx->now < FD_WARN_SECONDS) {
        int64_t left = soonest - ctx->now;
        (void)snprintf(out, cap,
                       "The soonest active pairing expires in %lld hour(s); "
                       "renew the delegation before then.",
                       (long long)(left > 0 ? left / 3600 : 0));
    }
}

static void fd_check_delegation(struct fd_ctx *ctx, struct json_value *checks)
{
    char warning[FD_TEXT], detail[FD_TEXT];
    if (fd_needs_node(ctx, checks, "delegation"))
        return;
    if (!ctx->dht_observed) {
        fd_check(ctx, checks, "delegation", "unknown",
                 "The node did not report its ZID delegation state.",
                 FD_NEXT_DELEGATE, NULL);
        return;
    }
    if (!ctx->dht_enabled) {
        if (strcmp(ctx->dht_reason, "DELEGATION_expired") == 0) {
            fd_check(ctx, checks, "delegation", "missing",
                     "The node reports that its ZID delegation has expired.",
                     FD_NEXT_DELEGATE, NULL);
            return;
        }
        (void)snprintf(detail, sizeof(detail),
                       "No ZID delegation is loaded (%s).",
                       ctx->dht_reason[0] ? ctx->dht_reason : "DHT is off");
        fd_check(ctx, checks, "delegation", "missing", detail,
                 FD_NEXT_DELEGATE_MISSING, NULL);
        return;
    }
    fd_delegation_warning(ctx, warning, sizeof(warning));
    fd_check(ctx, checks, "delegation", "ok",
             "A ZID delegation is loaded; no read exposes its own expiry, so "
             "the warning follows the soonest active pairing.",
             "", warning);
}

static void fd_check_transport(struct fd_ctx *ctx, struct json_value *checks)
{
    char detail[FD_TEXT];
    if (fd_needs_node(ctx, checks, "transport"))
        return;
    if (!ctx->noise_enabled) {
        fd_check(ctx, checks, "transport", "missing",
                 "Noise hybrid transport is off on this node.",
                 FD_NEXT_IDENTITY, NULL);
        return;
    }
    (void)snprintf(detail, sizeof(detail),
                   "Noise hybrid transport is on; %lld of %lld connected "
                   "peer(s) use it.",
                   (long long)ctx->hybrid, (long long)ctx->peers);
    fd_check(ctx, checks, "transport", "ok", detail, "", NULL);
}

static void fd_check_pairing(struct fd_ctx *ctx, struct json_value *checks)
{
    const struct fd_sub *s = &ctx->pairs;
    char detail[FD_TEXT];
    if (!fd_sub_ok(s)) {
        const char *code = s->reply.error.code;
        if (strstr(code, "TOO_LARGE"))
            fd_check(ctx, checks, "pairing", "unknown",
                     "More than 64 pairings are recorded; page them instead.",
                     FD_NEXT_ROSTER, NULL);
        else
            fd_check(ctx, checks, "pairing", "missing",
                     "This box has no mesh pairing store yet.", FD_NEXT_PAIR,
                     NULL);
        return;
    }
    int64_t total = fd_int(&s->reply.data, "pairing_count", 0);
    int64_t active = ctx->active_pairs;
    if (active > 0) {
        (void)snprintf(detail, sizeof(detail),
                       "%lld pairing(s) recorded, %lld active.",
                       (long long)total, (long long)active);
        fd_check(ctx, checks, "pairing", "ok", detail, "",
                 ctx->mixed_pairing
                     ? "An active pairing shares a Noise peer with an expired or "
                       "revoked pairing. This blocks roster fallback for that peer. "
                       "Review the records with z23 fleet nodes table."
                     : NULL);
        return;
    }
    fd_check(ctx, checks, "pairing", "missing",
             total > 0 ? "Every recorded pairing is expired or revoked."
                       : "No machine is paired with this node.",
             FD_NEXT_PAIR, NULL);
}

/* A pairing store that exists but cannot be read is refused by name, never
 * folded into a check: only an absent store, a missing datadir or an
 * over-large table are states the doctor reports. */
static bool fd_pairing_unreadable(const struct fd_ctx *ctx)
{
    const char *code = ctx->pairs.reply.error.code;
    if (fd_sub_ok(&ctx->pairs) || !ctx->pairs.ran)
        return false;
    return !(strstr(code, "TOO_LARGE") || strstr(code, "UNAVAILABLE") ||
             strstr(code, "DATADIR"));
}

static void fd_check_mail(struct fd_ctx *ctx, struct json_value *checks)
{
    fd_check(ctx, checks, "mail", "unknown",
             "The agent mail store is a developer tool, not part of the "
             "product binary, so it is not read here.",
             FD_NEXT_MAIL, NULL);
}

static void fd_check_wiki(struct fd_ctx *ctx, struct json_value *checks)
{
    char detail[FD_TEXT];
    if (fd_needs_node(ctx, checks, "wiki"))
        return;
    if (!ctx->wiki_ok) {
        fd_check(ctx, checks, "wiki", "unknown",
                 "The node did not answer the wiki list.", "z23 fleet wiki list",
                 NULL);
        return;
    }
    (void)snprintf(detail, sizeof(detail), "This node holds %lld wiki page(s).",
                   (long long)ctx->wiki_pages);
    if (ctx->wiki_pages > 0)
        fd_check(ctx, checks, "wiki", "ok", detail, "", NULL);
    else
        fd_check(ctx, checks, "wiki", "missing", detail, FD_NEXT_WIKI, NULL);
}

/* Informational: what the board pull lane did, for "my note never arrived".
 * It never moves the state or next. */
static void fd_check_board_carriage(struct fd_ctx *ctx,
                                    struct json_value *checks)
{
    /* With no node there is no pull lane to report; the node row already
     * says so, and a second blocked row would only repeat it. */
    if (!ctx->node_up)
        return;
    if (!ctx->carriage_ok) {
        fd_check(ctx, checks, "board_carriage", "unknown",
                 "The node did not report its board pull lane.",
                 "z23 fleet board status", NULL);
        return;
    }
    char warning[FD_TEXT] = "";
    if (ctx->roster_wakes_without_target > 0)
        (void)snprintf(warning, sizeof(warning),
                       "Since startup, %lld board wake rounds found no eligible roster session. "
                       "Check the enrolled peer's onion route and Noise connection.",
                       (long long)ctx->roster_wakes_without_target);
    fd_check(ctx, checks, "board_carriage", "ok", ctx->carriage,
             "z23 fleet board status", warning);
}

/* ── bounded row lists ───────────────────────────────────────────────── */

static void fd_push_machines(const struct fd_ctx *ctx, struct json_value *out)
{
    struct json_value names;
    const struct json_value *rows = json_get(&ctx->machines.reply.data,
                                             "machines");
    json_init(&names);
    json_set_array(&names);
    for (size_t i = 0; rows && rows->type == JSON_ARR &&
                       i < rows->num_children && i < FD_ROWS_MAX; i++) {
        struct json_value name;
        json_init(&name);
        json_set_str(&name, fd_str(json_get(&rows->children[i], "verified"),
                                   "name"));
        (void)json_push_back(&names, &name);
        json_free(&name);
    }
    (void)json_push_kv(out, "machines", &names);
    json_free(&names);
}

static void fd_push_pair_row(struct json_value *list, const char *fingerprint,
                             const struct json_value *pairing)
{
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    (void)json_push_kv_str(&row, "peer_master_fingerprint", fingerprint);
    (void)json_push_kv_str(&row, "state", fd_str(pairing, "state"));
    (void)json_push_kv_int(&row, "expires_at", fd_int(pairing, "expires_at", 0));
    (void)json_push_back(list, &row);
    json_free(&row);
}

static void fd_push_pairings(const struct fd_ctx *ctx, struct json_value *out)
{
    struct json_value list;
    const struct json_value *rows = json_get(&ctx->pairs.reply.data, "rows");
    size_t emitted = 0;
    json_init(&list);
    json_set_array(&list);
    for (size_t i = 0; rows && rows->type == JSON_ARR && i < rows->num_children;
         i++) {
        const struct json_value *ps = json_get(&rows->children[i], "pairings");
        const char *fp = fd_str(&rows->children[i], "peer_master_fingerprint");
        for (size_t j = 0; ps && ps->type == JSON_ARR &&
                           j < ps->num_children && emitted < FD_ROWS_MAX; j++) {
            fd_push_pair_row(&list, fp, &ps->children[j]);
            emitted++;
        }
    }
    (void)json_push_kv(out, "pairings", &list);
    json_free(&list);
}

/* GPU facts copied from a fleet.vitals.read reply. vram_int is false when
 * that leaf sent JSON null (it has no positive VRAM byte count). */
struct fd_pcn {
    bool ok;
    bool available;
    bool vram_int;
    int64_t count;
    int64_t vram;
    char vendor[16];
    char arch[32];
};

static bool fd_pcn_arch_clean(const char *raw)
{
    size_t n = strlen(raw);
    if (n == 0 || n > 31)
        return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
            return false;
    }
    return true;
}

static void fd_pcn_vendor(char *out, size_t cap, const char *raw)
{
    size_t i = 0;
    if (!raw || raw[0] == '\0') {
        (void)snprintf(out, cap, "none");
        return;
    }
    while (raw[i] != '\0' && i + 1 < cap) {
        unsigned char c = (unsigned char)raw[i];
        if (c <= 32 || c > 126) {
            (void)snprintf(out, cap, "other");
            return;
        }
        out[i] = (char)c;
        i++;
    }
    if (raw[i] != '\0') {
        (void)snprintf(out, cap, "other");
        return;
    }
    out[i] = '\0';
}

static void fd_pcn_load(const struct fd_sub *s, struct fd_pcn *out)
{
    const struct json_value *data;
    const struct json_value *vram;
    memset(out, 0, sizeof(*out));
    (void)snprintf(out->vendor, sizeof(out->vendor), "none");
    if (!fd_sub_ok(s))
        return;
    out->ok = true;
    data = &s->reply.data;
    out->available = fd_bool(data, "gpu_available");
    out->count = fd_int(data, "gpu_count", 0);
    if (out->count < 0)
        out->count = 0;
    fd_pcn_vendor(out->vendor, sizeof(out->vendor), fd_str(data, "gpu_vendor"));
    const char *arch = fd_str(data, "arch");
    if (fd_pcn_arch_clean(arch))
        (void)snprintf(out->arch, sizeof(out->arch), "%s", arch);
    vram = json_get(data, "gpu_vram_mb");
    if (vram && vram->type == JSON_INT) {
        out->vram_int = true;
        out->vram = json_get_int(vram);
    }
}

static void fd_pcn_detail(const struct fd_pcn *p, char *out, size_t cap)
{
    if (!p->ok) {
        (void)snprintf(out, cap, "gpu=unknown; route_policy_default=%s",
                       FD_ROUTE_DEFAULT);
        return;
    }
    if (!p->available || p->count == 0) {
        (void)snprintf(out, cap, "gpu=none; route_policy_default=%s",
                       FD_ROUTE_DEFAULT);
        return;
    }
    if (!p->vram_int || p->vram <= 0)
        (void)snprintf(out, cap,
                       "gpu=%s (%lldx, vram unknown); route_policy_default=%s",
                       p->vendor, (long long)p->count, FD_ROUTE_DEFAULT);
    else
        (void)snprintf(out, cap,
                       "gpu=%s (%lldx, %lld MiB); route_policy_default=%s",
                       p->vendor, (long long)p->count, (long long)p->vram,
                       FD_ROUTE_DEFAULT);
}

static void fd_check_pcn_compute(struct fd_ctx *ctx, struct json_value *checks)
{
    struct fd_pcn facts;
    char detail[FD_TEXT];
    fd_pcn_load(&ctx->compute, &facts);
    fd_pcn_detail(&facts, detail, sizeof(detail));
    fd_check(ctx, checks, "pcn_compute", facts.ok ? "ok" : "unknown", detail,
             FD_NEXT_COMPUTE, NULL);
}

static void fd_push_pcn_null(struct json_value *obj, const char *key)
{
    struct json_value null = {0};
    json_set_null(&null);
    (void)json_push_kv(obj, key, &null);
    json_free(&null);
}

static void fd_pcn_fill(struct json_value *obj, const struct fd_pcn *facts)
{
    json_init(obj);
    json_set_object(obj);
    (void)json_push_kv_bool(obj, "gpu_available", facts->available);
    (void)json_push_kv_int(obj, "gpu_count", facts->count);
    (void)json_push_kv_str(obj, "gpu_vendor", facts->vendor);
    if (facts->vram_int)
        (void)json_push_kv_int(obj, "gpu_vram_mb", facts->vram);
    else
        fd_push_pcn_null(obj, "gpu_vram_mb");
    (void)json_push_kv_str(obj, "route_policy_default", FD_ROUTE_DEFAULT);
    if (facts->arch[0])
        (void)json_push_kv_str(obj, "arch", facts->arch);
}

static void fd_push_pcn_compute(const struct fd_ctx *ctx, struct json_value *out)
{
    struct fd_pcn facts;
    struct json_value obj;
    fd_pcn_load(&ctx->compute, &facts);
    fd_pcn_fill(&obj, &facts);
    (void)json_push_kv(out, "pcn_compute", &obj);
    json_free(&obj);
}

static const struct json_value *fd_local_vitals_row(const struct fd_sub *s)
{
    const struct json_value *rows;
    const struct json_value *row;
    if (!fd_sub_ok(s))
        return NULL;
    rows = json_get(&s->reply.data, "rows");
    if (!rows || rows->type != JSON_ARR || rows->num_children != 1)
        return NULL;
    row = &rows->children[0];
    if (strcmp(fd_str(row, "source"), "local") != 0 ||
        !fd_bool(row, "reachable"))
        return NULL;
    return row;
}

static void fd_local_compute_load(const struct fd_sub *s, struct fd_pcn *facts)
{
    const struct json_value *row = fd_local_vitals_row(s);
    struct fd_sub local;
    memset(&local, 0, sizeof(local));
    if (!row) {
        fd_pcn_load(&local, facts);
        return;
    }
    local.ran = true;
    local.reply.status = ZCL_COMMAND_STATUS_PASSED;
    local.reply.data = *row;
    fd_pcn_load(&local, facts);
}

static void fd_local_compute_detail(const struct fd_sub *s,
                                    const struct fd_pcn *facts,
                                    char *out, size_t cap)
{
    const char *arch = facts->arch[0] ? facts->arch : "unknown";
    const char *vendor = facts->vendor[0] ? facts->vendor : "other";
    if (!facts->ok) {
        const char *why = s->reply.error.code;
        (void)snprintf(out, cap, "local vitals unavailable: %s",
                       why && why[0] ? why : "no reachable local row");
    } else if (!facts->available || facts->count == 0) {
        (void)snprintf(out, cap, "arch=%s gpu=none", arch);
    } else if (!facts->vram_int || facts->vram < 0) {
        (void)snprintf(out, cap, "arch=%s gpu=%lldx %s (VRAM unknown)", arch,
                       (long long)facts->count, vendor);
    } else {
        (void)snprintf(out, cap, "arch=%s gpu=%lldx %s (%lld MB)", arch,
                       (long long)facts->count, vendor,
                       (long long)facts->vram);
    }
}

static void fd_check_local_compute(struct fd_ctx *ctx,
                                   struct json_value *checks)
{
    struct fd_pcn facts;
    char detail[FD_TEXT];
    fd_local_compute_load(&ctx->local_vitals, &facts);
    fd_local_compute_detail(&ctx->local_vitals, &facts, detail, sizeof(detail));
    fd_check(ctx, checks, "compute", facts.ok ? "ok" : "unknown", detail,
             "", NULL);
}

static void fd_push_local_compute(const struct fd_ctx *ctx,
                                  struct json_value *out)
{
    struct fd_pcn facts;
    bool vram_known;
    fd_local_compute_load(&ctx->local_vitals, &facts);
    (void)json_push_kv_str(out, "local_arch", facts.arch);
    (void)json_push_kv_bool(out, "local_gpu_available", facts.available);
    (void)json_push_kv_int(out, "local_gpu_count", facts.count);
    vram_known = facts.ok && facts.available && facts.count > 0 &&
                 facts.vram_int && facts.vram >= 0;
    if (vram_known)
        (void)json_push_kv_int(out, "local_gpu_vram_mb", facts.vram);
    else
        fd_push_pcn_null(out, "local_gpu_vram_mb");
}

#ifdef ZCL_TESTING
bool zcl_fleet_doctor_test_pcn(bool passed, const struct json_value *data,
                               char *detail, size_t detail_cap,
                               struct json_value *object)
{
    struct fd_sub sub;
    struct fd_pcn facts;
    if (!detail || !object)
        return false;
    memset(&sub, 0, sizeof(sub));
    sub.ran = passed;
    sub.reply.status = passed ? ZCL_COMMAND_STATUS_PASSED
                              : ZCL_COMMAND_STATUS_FAILED;
    if (data)
        sub.reply.data = *data;
    fd_pcn_load(&sub, &facts);
    fd_pcn_detail(&facts, detail, detail_cap);
    fd_pcn_fill(object, &facts);
    return facts.ok;
}
#endif

static void fd_emit(struct fd_ctx *ctx, struct json_value *checks,
                    struct json_value *out)
{
    static const char *const states[] = { "ok", "unknown", "missing",
                                          "blocked" };
    const struct json_value *m = &ctx->machines.reply.data;
    (void)json_push_kv_str(out, "schema", "zcl.fleet_doctor.v1");
    (void)json_push_kv_str(out, "state", states[ctx->worst]);
    (void)json_push_kv_str(out, "next", ctx->next);
    (void)json_push_kv(out, "checks", checks);
    if (ctx->have_board_push) {
        struct json_value push;
        json_init(&push);
        json_set_object(&push);
        (void)json_push_kv_int_or_null(&push, "queued", ctx->push_queued >= 0, ctx->push_queued);
        (void)json_push_kv_int_or_null(&push, "opened", ctx->push_opened >= 0, ctx->push_opened);
        (void)json_push_kv_int_or_null(&push, "committed_receipts", ctx->push_committed >= 0, ctx->push_committed);
        (void)json_push_kv(out, "board_push", &push);
        json_free(&push);
    }
    (void)json_push_kv_int(out, "connected_peers", ctx->peers);
    (void)json_push_kv_int(out, "hybrid_peers", ctx->hybrid);
    (void)json_push_kv_int(out, "machines_total", fd_int(m, "total", 0));
    (void)json_push_kv_bool(out, "machines_truncated", fd_bool(m, "truncated"));
    fd_push_machines(ctx, out);
    (void)json_push_kv_int(out, "pairings_total",
                           fd_int(&ctx->pairs.reply.data, "pairing_count", 0));
    fd_push_pairings(ctx, out);
    (void)json_push_kv_int(out, "wiki_pages", ctx->wiki_ok ? ctx->wiki_pages : 0);
    (void)json_push_kv_str(out, "noise_fingerprint_sha3", ctx->fingerprint);
    fd_push_local_compute(ctx, out);
    fd_push_pcn_compute(ctx, out);
}

static void fd_run_checks(const struct zcl_command_request *request,
                          struct zcl_command_reply *reply)
{
    struct fd_ctx ctx;
    struct json_value checks;
    if (!reply)
        return;
    memset(&ctx, 0, sizeof(ctx));
    ctx.now = platform_time_wall_unix();
    zcl_native_bridge_ensure_rpc();
    ctx.deadline = platform_time_monotonic_ms() + FD_NODE_BUDGET_MS;
    fd_gather_peers(&ctx);
    fd_gather_identity(&ctx);
    fd_gather_gate(&ctx);
    fd_gather_wiki(&ctx);
    fd_gather_carriage(&ctx);
    fd_sub_run(&ctx.machines, request, "fleet.machines", "zcl.fleet.machines.v1",
               FD_ROWS_MAX);
    fd_sub_run(&ctx.pairs, request, "fleet.nodes.table",
               "zcl.fleet_nodes_table.v1", 0);
    if (fd_pairing_unreadable(&ctx)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_FAILED,
                               "FLEET_DOCTOR_PAIRING_UNREADABLE", "read",
                               false, false,
                               "the mesh pairing store exists but cannot be "
                               "read; inspect it with `z23 ops mesh pair "
                               "list`",
                               ctx.pairs.reply.error.code);
        fd_sub_free(&ctx.machines);
        fd_sub_free(&ctx.pairs);
        return;
    }
    fd_sub_run(&ctx.compute, request, "fleet.vitals.read",
               "zcl.fleet_vitals_read.v1", 0);
    fd_sub_run(&ctx.local_vitals, request, "fleet.vitals.table",
               "zcl.fleet_vitals_table.v1", 0);
    json_init(&checks);
    json_set_array(&checks);
    fd_check_node(&ctx, &checks);
    fd_check_identity(&ctx, &checks);
    fd_check_membership(&ctx, &checks);
    fd_check_roster_gate(&ctx, &checks);
    fd_pair_summary(&ctx);
    fd_check_delegation(&ctx, &checks);
    fd_check_transport(&ctx, &checks);
    fd_check_pairing(&ctx, &checks);
    fd_check_mail(&ctx, &checks);
    fd_check_wiki(&ctx, &checks);
    fd_check_board_carriage(&ctx, &checks);
    fd_check_pcn_compute(&ctx, &checks);
    fd_check_local_compute(&ctx, &checks);
    fd_emit(&ctx, &checks, &reply->data);
    json_free(&checks);
    fd_sub_free(&ctx.machines);
    fd_sub_free(&ctx.pairs);
    fd_sub_free(&ctx.compute);
    fd_sub_free(&ctx.local_vitals);
}

void zcl_native_handle_fleet_doctor(const struct zcl_command_request *request,
                                    struct zcl_command_reply *reply)
{
    /* Keep the default RPC probes and the local pairing read on the same
     * release node. Leave an explicitly selected store or RPC target alone. */
    struct zcl_native_rpc_target target = {0};
    if (!fd_str(request ? request->input : NULL, "datadir")[0])
        zcl_native_rpc_target_enter(&target, ZCL_NATIVE_RPC_PROBE);
    fd_run_checks(request, reply);
    zcl_native_rpc_target_leave(&target);
}
