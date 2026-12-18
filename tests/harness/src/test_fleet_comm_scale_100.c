/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Isolated 100-agent scaling benchmark and regression harness for Slice 49:
 *   - 4 isolated boxes x 25 concurrent agents = 100 concurrent agents
 *   - Real SQLite node_db instances per box
 *   - Real zcl_devagent_mail_brief_presence() / zcl_devagent_mail_brief_window()
 *   - Real db_fleet_board_post_ingest_detail() / db_fleet_board_fleet_after()
 *     / db_fleet_board_reclaim_expired()
 *   - Real zcl_devagent_boardmail_export() / import() / admit()
 *   - Real zcl_fmc_export_refs() (2 MiB carriage refs observation cap)
 *   - Real fleet_board_roster_targets() (hoisted O(1) pairing snapshot)
 *   - Deterministic virtual clock; runs in < 5 seconds wall time. */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/test_core.h"

#include "base/frame.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "command/native_command.h"
#include "command/native_devagent.h"
#include "command/native_fleet.h"
#include "config/boot_fleet_board.h"
#include "config/boot_fleet_roster.h"
#include "config/command_catalog.h"
#include "controllers/rpc_client.h"
#include "fleet_enrol.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "models/database.h"
#include "models/fleet_board_post.h"
#include "models/mesh_pairing.h"
#include "net/onion_v3_address.h"
#include "platform/clock.h"
#include "platform/time_compat.h"
#include "session/fleet_board_proto.h"
#include "test/fleet_board_two_node_fixture.h"
#include "util/fleet_role_check.h"
#include "util/fleet_roster_check.h"
#include "../../../engine/composition/src/boot_fleet_board_roster_internal.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

int test_fleet_comm_scale_100(void);
extern bool zcl_fmc_export_refs(struct json_value *refs);
extern const char *zcl_fmc_export_box(const struct json_value *refs,
                                      const char *ref);

#if !defined(_WIN32)

#define SCALE_BOXES 4
#define SCALE_AGENTS_PER_BOX 25
#define SCALE_TOTAL_AGENTS (SCALE_BOXES * SCALE_AGENTS_PER_BOX)
#define SCALE_OP_BYTE 0x55u
#define SCALE_ROGUE_BYTE 0x7fu
#define SCALE_BASE_UNIX INT64_C(1790000000)
#define SCALE_DURABLE_TTL 604800u
#define SCALE_PRESENCE_TTL 300u
#define SCALE_STREAMS_TEST 32u

struct scale_box {
    char name[16];
    char state[1200];
    char db_path[1280];
    char maildir[1280];
    char recvdir[1280];
    char epoch[33];
    uint8_t box_seed[32];
    uint8_t box_pub[32];
    uint8_t signer_seed[32];
    uint8_t signer_pub[32];
    char signer_hex[65];
    char grant_id[128];
    struct node_db ndb;
    bool db_open;
    int64_t peer_cursor[SCALE_BOXES];
    struct zcl_boardmail_retry retry;
    struct zcl_boardmail_checkpoint published;
};

struct scale_metrics {
    unsigned durable_sent;
    unsigned durable_delivered;
    unsigned roles_observed;
    unsigned overflow_senders_kept;
    unsigned streams_merged;
    unsigned partition_caught_up;
    int64_t reclaimed_expired;
    unsigned forged_admitted;
    int64_t wall_ms;
};

static struct {
    char base[1024];
    char saved_xdg[4096];
    bool had_xdg;
    int active;
    bool partitioned[SCALE_BOXES];
    struct scale_box box[SCALE_BOXES];
    const clock_iface_t *real_clock;
    int64_t now_s;
    struct scale_metrics m;
} g_sc;

static int64_t sc_clock_mono(void *self)
{
    (void)self;
    return g_sc.now_s * INT64_C(1000000000);
}

static int64_t sc_clock_wall(void *self)
{
    (void)self;
    return g_sc.now_s * INT64_C(1000);
}

static const clock_iface_t g_sc_clock = {
    .now_monotonic_ns = sc_clock_mono,
    .now_wall_ms = sc_clock_wall,
};

static void sc_use(int box)
{
    g_sc.active = box;
    setenv("XDG_STATE_HOME", g_sc.box[box].state, 1);
}

static void sc_rmdir_tree(const char *path)
{
    DIR *d = opendir(path);
    struct dirent *ent;
    if (!d)
        return;
    while ((ent = readdir(d)) != NULL) {
        char child[1536];
        struct stat st;
        if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, ".."))
            continue;
        int n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child))
            continue;
        if (lstat(child, &st) == 0 && S_ISDIR(st.st_mode))
            sc_rmdir_tree(child);
        else
            (void)unlink(child);
    }
    (void)closedir(d);
    (void)rmdir(path);
}

static bool sc_mkdir_p(const char *dir)
{
    char tmp[1400];
    int n = snprintf(tmp, sizeof(tmp), "%s", dir);
    if (n <= 0 || (size_t)n >= sizeof(tmp))
        return false;
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
            return false;
        *p = '/';
    }
    return mkdir(tmp, 0700) == 0 || errno == EEXIST;
}

static bool sc_append_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "ab");
    if (!f)
        return false;
    size_t len = strlen(text);
    bool ok = fwrite(text, 1, len, f) == len;
    if (fclose(f) != 0)
        ok = false;
    return ok;
}

/* ── SQLite-backed fleet_board RPC hook ─────────────────────────────────── */

static void sc_render_post(struct json_value *o,
                           const struct db_fleet_board_post *row)
{
    char id_hex[65], ref_hex[65], host_hex[65], sig_hex[129];
    zcl_hex_encode(row->post.id, sizeof(row->post.id), id_hex);
    zcl_hex_encode(row->post.ref, sizeof(row->post.ref), ref_hex);
    zcl_hex_encode(row->post.host_pubkey, sizeof(row->post.host_pubkey),
                   host_hex);
    zcl_hex_encode(row->post.signature, sizeof(row->post.signature), sig_hex);
    (void)json_push_kv_str(o, "id", id_hex);
    (void)json_push_kv_str(o, "kind",
                           fleet_board_kind_name(row->post.kind));
    (void)json_push_kv_int(o, "created_at", (int64_t)row->post.created_at);
    (void)json_push_kv_int(o, "ttl", (int64_t)row->post.ttl);
    (void)json_push_kv_int(o, "expires_at",
                           (int64_t)row->post.created_at +
                               (int64_t)row->post.ttl);
    (void)json_push_kv_str(o, "ref", ref_hex);
    (void)json_push_kv_str(o, "host", host_hex);
    (void)json_push_kv_str(o, "signature", sig_hex);
    (void)json_push_kv_str(o, "agent", row->post.agent);
    (void)json_push_kv_str(o, "scope",
                           fleet_board_scope_name(row->post.scope));
    (void)json_push_kv_str(o, "text", row->post.text);
    (void)json_push_kv_str(o, "receipt", row->post.receipt);
    (void)json_push_kv_int(o, "arrival", row->arrival);
}

static void sc_rpc_refuse(struct json_value *out, const char *code,
                          const char *quota_reason)
{
    (void)json_push_kv_bool(out, "ok", false);
    (void)json_push_kv_str(out, "code", code);
    if (quota_reason && quota_reason[0])
        (void)json_push_kv_str(out, "quota_reason", quota_reason);
}

static void sc_rpc_post(struct scale_box *b, const struct json_value *in,
                        struct json_value *out)
{
    struct fleet_board_post post;
    const char *text = json_get_str(json_get(in, "text"));
    const char *agent = json_get_str(json_get(in, "agent"));
    const char *receipt = json_get_str(json_get(in, "receipt"));
    int64_t created = json_get_int(json_get(in, "created_at"));
    int64_t ttl = json_get_int(json_get(in, "ttl"));
    if (!text || strlen(text) > FLEET_BOARD_TEXT_MAX) {
        sc_rpc_refuse(out, "TEXT_TOO_LONG", NULL);
        return;
    }
    if (created <= 0)
        created = g_sc.now_s;
    if (ttl <= 0)
        ttl = (int64_t)SCALE_DURABLE_TTL;
    fb_test_compose(&post, FLEET_BOARD_KIND_NOTE, agent ? agent : "", text,
                    (uint64_t)created, (uint32_t)ttl);
    fb_test_scope(&post, FLEET_BOARD_SCOPE_FLEET, "");
    if (receipt && receipt[0])
        (void)snprintf(post.receipt, sizeof(post.receipt), "%s", receipt);
    if (fleet_board_post_sign(&post, b->signer_seed, b->signer_pub) !=
        FLEET_BOARD_OK) {
        sc_rpc_refuse(out, "BOARD_REFUSED", NULL);
        return;
    }
    bool stored = false;
    enum fleet_board_quota_cause cause = FLEET_BOARD_QUOTA_NONE;
    enum fleet_board_result res = db_fleet_board_post_ingest_detail(
        &b->ndb, &post, g_sc.now_s, &stored, &cause);
    if (res != FLEET_BOARD_OK) {
        sc_rpc_refuse(out, "BOARD_REFUSED",
                      fleet_board_quota_cause_name(cause));
        return;
    }
    char id_hex[65];
    zcl_hex_encode(post.id, sizeof(post.id), id_hex);
    (void)json_push_kv_bool(out, "ok", true);
    (void)json_push_kv_str(out, "id", id_hex);
}

static bool sc_page_visit(const struct db_fleet_board_post *row, void *ctx)
{
    struct json_value *arr = (struct json_value *)ctx;
    struct json_value item;
    json_init(&item);
    json_set_object(&item);
    sc_render_post(&item, row);
    bool ok = json_push_back(arr, &item);
    json_free(&item);
    return ok;
}

static void sc_rpc_page(struct scale_box *b, const struct json_value *in,
                        struct json_value *out)
{
    int64_t after = json_get_int(json_get(in, "after"));
    int64_t limit = json_get_int(json_get(in, "limit"));
    if (limit <= 0 || limit > 64)
        limit = 32;
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    int64_t scanned = after;
    int n = db_fleet_board_fleet_after(&b->ndb, g_sc.now_s, after,
                                       (unsigned)limit, sc_page_visit, &arr,
                                       &scanned);
    if (n < 0) {
        json_free(&arr);
        sc_rpc_refuse(out, "BOARD_REFUSED", NULL);
        return;
    }
    (void)json_push_kv_bool(out, "ok", true);
    (void)json_push_kv(out, "posts", &arr);
    json_free(&arr);
    (void)json_push_kv_int(out, "scanned", scanned);
    (void)json_push_kv_str(out, "epoch", b->epoch);
}

static void sc_rpc_show(struct scale_box *b, const struct json_value *in,
                        struct json_value *out)
{
    const char *id_str = json_get_str(json_get(in, "id"));
    uint8_t id[32];
    struct db_fleet_board_post row;
    if (!id_str || !zcl_hex_decode_lower(id_str, id, sizeof(id)) ||
        !db_fleet_board_post_find(&b->ndb, id, &row)) {
        sc_rpc_refuse(out, "NOT_FOUND", NULL);
        return;
    }
    (void)json_push_kv_bool(out, "ok", true);
    sc_render_post(out, &row);
}

static char *sc_rpc(const char *method, const char *params)
{
    struct json_value arr, out;
    json_init(&arr);
    json_init(&out);
    json_set_object(&out);
    if (strcmp(method, "fleet_board") == 0 &&
        json_read(&arr, params, strlen(params)) && json_size(&arr) == 1) {
        const struct json_value *in = json_at(&arr, 0);
        const char *op = json_get_str(json_get(in, "op"));
        struct scale_box *b = &g_sc.box[g_sc.active];
        if (op && strcmp(op, "post") == 0)
            sc_rpc_post(b, in, &out);
        else if (op && strcmp(op, "fleet_page") == 0)
            sc_rpc_page(b, in, &out);
        else if (op && strcmp(op, "show") == 0)
            sc_rpc_show(b, in, &out);
        else
            (void)json_push_kv_str(&out, "error", "unknown op");
    } else {
        (void)json_push_kv_str(&out, "error", "unsupported method");
    }
    size_t len = json_write(&out, NULL, 0);
    char *wire = malloc(len + 1);
    if (wire)
        (void)json_write(&out, wire, len + 1);
    json_free(&arr);
    json_free(&out);
    return wire;
}

/* ── cluster setup, mail & carriage helpers ─────────────────────────────── */

struct sc_call {
    struct json_value input;
    struct zcl_command_request req;
    struct zcl_command_reply reply;
};

static void sc_begin(struct sc_call *c, const char *path, const char *schema)
{
    json_init(&c->input);
    json_set_object(&c->input);
    memset(&c->req, 0, sizeof(c->req));
    c->req.input = &c->input;
    c->req.spec = zcl_command_registry_find(zcl_command_catalog(), path, NULL);
    c->req.view = "normal";
    zcl_command_reply_init(&c->reply, schema);
}

static void sc_end(struct sc_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

static bool sc_mint_grant(const char *label, const char *peer, char *id_out,
                          size_t cap)
{
    struct sc_call c;
    sc_begin(&c, "fleet.steer.grant", "zcl.fleet_steer_grant.v1");
    (void)json_push_kv_str(&c.input, "action", "mint");
    (void)json_push_kv_str(&c.input, "scopes", "send");
    (void)json_push_kv_str(&c.input, "label", label);
    if (peer)
        (void)json_push_kv_str(&c.input, "peer", peer);
    zcl_native_handle_fleet_steer_grant(&c.req, &c.reply);
    bool ok = c.reply.status == ZCL_COMMAND_STATUS_PASSED;
    if (ok && id_out)
        (void)snprintf(id_out, cap, "%s",
                       json_get_str(json_get(&c.reply.data, "id")));
    sc_end(&c);
    return ok;
}

static bool sc_roster_line(int box_idx, char *out, size_t cap)
{
    uint8_t op_seed[32], op_pub[32];
    uint8_t invite_wire[FLEET_ENROL_INVITE_WIRE_MAX];
    uint8_t receipt_wire[FLEET_ENROL_RECEIPT_WIRE_MAX];
    char token[FLEET_ENROL_MACHINE_TEXT_MAX];
    char receipt[FLEET_ENROL_MACHINE_TEXT_MAX];
    struct fleet_invite invite;
    struct fleet_receipt parsed;
    struct fleet_signing_key signer;
    struct fleet_box_facts facts;
    size_t invite_len = 0, receipt_len = 0;
    const char *why = NULL;
    struct scale_box *b = &g_sc.box[box_idx];
    memset(&facts, 0, sizeof(facts));
    (void)snprintf(facts.os, sizeof(facts.os), "Linux");
    fb_test_identity(SCALE_OP_BYTE, op_seed, op_pub);
    memcpy(signer.seed, b->signer_seed, 32);
    memcpy(signer.pubkey, b->signer_pub, 32);
    return fleet_invite_mint(b->name, 24, "", op_seed, op_pub,
                             SCALE_BASE_UNIX, token, sizeof(token), &invite,
                             &why) &&
           fleet_invite_parse(token, &invite, invite_wire, sizeof(invite_wire),
                              &invite_len, &why) &&
           fleet_receipt_mint(invite_wire, invite_len, "", &facts, "",
                              b->box_seed, b->box_pub, &signer, receipt,
                              sizeof(receipt), &why) &&
           fleet_receipt_parse(receipt, &parsed, receipt_wire,
                               sizeof(receipt_wire), &receipt_len, &why) &&
           fleet_machine_mint(receipt_wire, receipt_len, SCALE_BASE_UNIX,
                              (uint16_t)(FLEET_ENROL_PORT_FIRST + box_idx),
                              op_seed, op_pub, out, cap, &why);
}

static bool sc_open_boxes(void)
{
    for (int i = 0; i < SCALE_BOXES; i++) {
        struct scale_box *b = &g_sc.box[i];
        char root[1200];
        (void)snprintf(b->name, sizeof(b->name), "box-%d", i);
        (void)snprintf(root, sizeof(root), "%s/box-%d", g_sc.base, i);
        (void)snprintf(b->state, sizeof(b->state), "%s", root);
        (void)snprintf(b->db_path, sizeof(b->db_path), "%s/board.db", root);
        (void)snprintf(b->maildir, sizeof(b->maildir),
                       "%s/z23/dev/mail", root);
        (void)snprintf(b->recvdir, sizeof(b->recvdir),
                       "%s/z23/dev/receive", root);
        (void)snprintf(b->epoch, sizeof(b->epoch),
                       "0000000000000000000000000000000%d", i + 1);
        fb_test_identity((uint8_t)(0x41u + i), b->box_seed, b->box_pub);
        fb_test_identity((uint8_t)(0x61u + i), b->signer_seed, b->signer_pub);
        zcl_hex_encode(b->signer_pub, 32, b->signer_hex);
        if (!sc_mkdir_p(b->maildir) || !sc_mkdir_p(b->recvdir) ||
            !node_db_open(&b->ndb, ":memory:"))
            return false;
        b->db_open = true;
    }
    return true;
}

static bool sc_enroll_one_box(int b, const uint8_t op_pub[32],
                              char lines[][FLEET_ENROL_MACHINE_TEXT_MAX])
{
    const char *why = NULL;
    char local_label[32];
    sc_use(b);
    if (!fleet_enrol_operator_write(op_pub, &why))
        return false;
    for (int j = 0; j < SCALE_BOXES; j++) {
        if (!fleet_roster_append(lines[j], &why))
            return false;
    }
    (void)snprintf(local_label, sizeof(local_label), "sender-box-%d", b);
    if (!sc_mint_grant(local_label, NULL, g_sc.box[b].grant_id,
                       sizeof(g_sc.box[b].grant_id)))
        return false;
    for (int p = 0; p < SCALE_BOXES; p++) {
        char peer_label[32];
        if (p == b)
            continue;
        (void)snprintf(peer_label, sizeof(peer_label), "sender-box-%d", p);
        if (!sc_mint_grant(peer_label, g_sc.box[p].name, NULL, 0))
            return false;
    }
    return true;
}

static bool sc_cluster_open(void)
{
    memset(&g_sc, 0, sizeof(g_sc));
    const char *cur = getenv("XDG_STATE_HOME");
    if (cur && cur[0]) {
        g_sc.had_xdg = true;
        (void)snprintf(g_sc.saved_xdg, sizeof(g_sc.saved_xdg), "%s", cur);
    }
    if (!test_mkdtemp(g_sc.base, sizeof(g_sc.base), "z23_scale100"))
        return false;
    g_sc.now_s = SCALE_BASE_UNIX;
    g_sc.real_clock = clock_default();
    clock_set_default(&g_sc_clock);
    zcl_fleet_role_checker_install_permissive_for_testing();
    node_rpc_client_set_test_hook(sc_rpc);

    uint8_t op_seed[32], op_pub[32];
    fb_test_identity(SCALE_OP_BYTE, op_seed, op_pub);
    if (!sc_open_boxes())
        return false;

    char lines[SCALE_BOXES][FLEET_ENROL_MACHINE_TEXT_MAX];
    for (int i = 0; i < SCALE_BOXES; i++) {
        if (!sc_roster_line(i, lines[i], sizeof(lines[i])))
            return false;
    }
    for (int b = 0; b < SCALE_BOXES; b++) {
        if (!sc_enroll_one_box(b, op_pub, lines))
            return false;
    }
    return true;
}

static void sc_cluster_close(void)
{
    node_rpc_client_set_test_hook(NULL);
    zcl_fleet_role_checker_install(NULL);
    if (g_sc.real_clock)
        clock_set_default(g_sc.real_clock);
    for (int i = 0; i < SCALE_BOXES; i++) {
        if (g_sc.box[i].db_open) {
            node_db_close(&g_sc.box[i].ndb);
            g_sc.box[i].db_open = false;
        }
    }
    if (g_sc.had_xdg)
        setenv("XDG_STATE_HOME", g_sc.saved_xdg, 1);
    else
        unsetenv("XDG_STATE_HOME");
    if (g_sc.base[0])
        sc_rmdir_tree(g_sc.base);
}

static bool sc_mail_post(int box, const char *from, const char *to,
                         const char *kind, const char *ref, const char *body)
{
    struct sc_call c;
    sc_use(box);
    sc_begin(&c, "dev.agent.mail", "zcl.agent_mail.v1");
    (void)json_push_kv_str(&c.input, "action", "post");
    (void)json_push_kv_str(&c.input, "from", from);
    (void)json_push_kv_str(&c.input, "to", to);
    (void)json_push_kv_str(&c.input, "kind", kind);
    (void)json_push_kv_str(&c.input, "ref", ref);
    (void)json_push_kv_str(&c.input, "body", body);
    zcl_native_handle_dev_agent_mail(&c.req, &c.reply);
    bool ok = c.reply.status == ZCL_COMMAND_STATUS_PASSED;
    sc_end(&c);
    return ok;
}

static void sc_export_box(int box, struct rcv_beat_stats *st)
{
    struct scale_box *b = &g_sc.box[box];
    struct zcl_boardmail_ctx c = {
        .receiver = b->name,
        .recvdir = b->recvdir,
        .maildir = b->maildir,
        .retry = &b->retry,
        .published = &b->published,
        .dry = false,
    };
    sc_use(box);
    zcl_devagent_boardmail_export(&c, st);
}

static bool sc_import_box(int box, struct rcv_beat_stats *st)
{
    struct scale_box *b = &g_sc.box[box];
    struct zcl_boardmail_ctx c = {
        .receiver = b->name,
        .recvdir = b->recvdir,
        .maildir = b->maildir,
        .retry = &b->retry,
        .published = &b->published,
        .dry = false,
    };
    sc_use(box);
    return zcl_devagent_boardmail_import(&c, st);
}

struct sc_carry_ctx {
    struct node_db *dst;
    size_t newly_stored;
};

static bool sc_carry_visit(const struct db_fleet_board_post *row, void *ctx)
{
    struct sc_carry_ctx *c = (struct sc_carry_ctx *)ctx;
    bool stored = false;
    enum fleet_board_quota_cause cause = FLEET_BOARD_QUOTA_NONE;
    if (db_fleet_board_post_ingest_detail(c->dst, &row->post, g_sc.now_s,
                                          &stored, &cause) == FLEET_BOARD_OK &&
        stored) {
        c->newly_stored++;
    }
    return true;
}

static bool sc_import_drain_all(struct rcv_beat_stats *st)
{
    for (int round = 0; round < 16; round++) {
        long long before = st->board_in;
        for (int b = 0; b < SCALE_BOXES; b++) {
            if (!sc_import_box(b, st))
                return false;
        }
        if (st->board_in == before)
            return true;
    }
    return true;
}

/* Incremental SQLite-to-SQLite replication using persisted arrival cursors. */
static size_t sc_carry_pair(int src_idx, int dst_idx)
{
    if (g_sc.partitioned[src_idx] || g_sc.partitioned[dst_idx])
        return 0;
    struct scale_box *src = &g_sc.box[src_idx];
    struct scale_box *dst = &g_sc.box[dst_idx];
    struct sc_carry_ctx ctx = {.dst = &dst->ndb, .newly_stored = 0};
    for (;;) {
        int64_t scanned = dst->peer_cursor[src_idx];
        int n = db_fleet_board_fleet_after(&src->ndb, g_sc.now_s,
                                           dst->peer_cursor[src_idx], 32u,
                                           sc_carry_visit, &ctx, &scanned);
        if (n <= 0 || scanned <= dst->peer_cursor[src_idx])
            break;
        dst->peer_cursor[src_idx] = scanned;
    }
    return ctx.newly_stored;
}

static size_t sc_carry_all(void)
{
    size_t total = 0;
    for (int s = 0; s < SCALE_BOXES; s++) {
        for (int d = 0; d < SCALE_BOXES; d++) {
            if (s != d)
                total += sc_carry_pair(s, d);
        }
    }
    return total;
}

/* Parse one inbox.<peer>.jsonl stream, verifying FIFO order & admitting rows. */
static bool sc_verify_inbox_stream(int dst_box, int src_box,
                                   const char *ref_prefix,
                                   unsigned expected_count,
                                   unsigned *admitted_out)
{
    char path[1400];
    (void)snprintf(path, sizeof(path), "%s/inbox.%s.jsonl",
                   g_sc.box[dst_box].maildir, g_sc.box[src_box].name);
    FILE *f = fopen(path, "rb");
    if (!f)
        return expected_count == 0;
    char line[4096];
    long long last_seq = -1;
    unsigned matched = 0;
    bool ok = true;
    sc_use(dst_box);
    while (fgets(line, sizeof(line), f)) {
        struct json_value row;
        json_init(&row);
        if (!json_read(&row, line, strlen(line)) || row.type != JSON_OBJ) {
            json_free(&row);
            ok = false;
            break;
        }
        const char *ref = json_get_str(json_get(&row, "ref"));
        if (!ref || strncmp(ref, ref_prefix, strlen(ref_prefix)) != 0) {
            json_free(&row);
            continue;
        }
        long long seq = json_get_int(json_get(&row, "seq"));
        if (seq <= last_seq) {
            ok = false;
            json_free(&row);
            break;
        }
        last_seq = seq;
        struct zcl_boardmail_row br = {
            .seq = seq,
            .ts = json_get_str(json_get(&row, "ts")),
            .from = json_get_str(json_get(&row, "from")),
            .to = json_get_str(json_get(&row, "to")),
            .kind = json_get_str(json_get(&row, "kind")),
            .body = json_get_str(json_get(&row, "body")),
            .ref = ref,
            .sender_binding = json_get_str(json_get(&row, "sender_binding")),
            .board_post = json_get_str(json_get(&row, "board_post")),
            .board_signer = json_get_str(json_get(&row, "board_signer")),
        };
        struct zcl_boardmail_decision d;
        zcl_devagent_boardmail_admit(&br, g_sc.box[dst_box].name, &d);
        if (d.verdict != ZCL_BOARDMAIL_ADMIT) {
            ok = false;
            json_free(&row);
            break;
        }
        matched++;
        json_free(&row);
    }
    (void)fclose(f);
    if (admitted_out)
        *admitted_out += matched;
    return ok && matched == expected_count;
}

/* ── presence callback for 100-agent lookbehind verification ────────────── */

struct sc_pres_obs {
    unsigned total_lines;
    unsigned roles_seen;
    unsigned senders_seen;
    bool saw_overflow_role;
    bool saw_derived_role;
    bool role_seen[SCALE_TOTAL_AGENTS];
};

static void sc_pres_cb(const char *line, void *ctx)
{
    struct sc_pres_obs *o = (struct sc_pres_obs *)ctx;
    struct json_value v;
    json_init(&v);
    if (!json_read(&v, line, strlen(line)) || v.type != JSON_OBJ) {
        json_free(&v);
        return;
    }
    o->total_lines++;
    const char *ref = json_get_str(json_get(&v, "ref"));
    const char *from = json_get_str(json_get(&v, "from"));
    if (from && from[0])
        o->senders_seen++;
    if (ref && strncmp(ref, "presence-ag-", 12) == 0) {
        unsigned idx = (unsigned)strtoul(ref + 12, NULL, 10);
        if (idx < SCALE_TOTAL_AGENTS && !o->role_seen[idx]) {
            o->role_seen[idx] = true;
            o->roles_seen++;
        }
    } else if (ref && strcmp(ref, "presence-over-256") == 0) {
        o->saw_overflow_role = true;
    } else if (ref &&
               strcmp(ref, "presence-r-0123456789abcd-fedcba98765432") == 0) {
        o->saw_derived_role = true;
    }
    json_free(&v);
}

/* ── Case 1: 100-agent presence storm + durable traffic + cap lifts ─────── */

static bool sc_seed_presence_and_overflow(void)
{
    char storm_path[1400], over_path[1400];
    (void)snprintf(storm_path, sizeof(storm_path), "%s/inbox.storm.jsonl",
                   g_sc.box[0].maildir);
    (void)snprintf(over_path, sizeof(over_path), "%s/inbox.overflow.jsonl",
                   g_sc.box[0].maildir);

    /* 100 agents: older + newer presence notes each. */
    for (unsigned i = 0; i < SCALE_TOTAL_AGENTS; i++) {
        char row[512];
        (void)snprintf(row, sizeof(row),
            "{\"seq\":%u,\"ts\":\"2026-12-13T00:00:01Z\",\"from\":\"ag-%03u\","
            "\"to\":\"*\",\"kind\":\"note\",\"body\":\"presence.v1; role=ag-%03u;"
            " phase=idle\",\"ref\":\"presence-ag-%03u\"}\n"
            "{\"seq\":%u,\"ts\":\"2026-12-13T00:01:00Z\",\"from\":\"ag-%03u\","
            "\"to\":\"*\",\"kind\":\"note\",\"body\":\"presence.v1; role=ag-%03u;"
            " phase=active\",\"ref\":\"presence-ag-%03u\"}\n",
            i * 2u + 1u, i, i, i, i * 2u + 2u, i, i, i);
        if (!sc_append_file(storm_path, row))
            return false;
    }

    /* 270 distinct senders (> ZCL_DEVAGENT_MAIL_PRESENCE_FROMS = 256):
     * 100 tracked roles + 1 derived receiver-role alias (Hole A) +
     * 1 tracked third-party helper posting an older presence-over-256 (Hole B)
     * + 154 padding senders + 14 overflow senders. */
    for (unsigned i = 0; i < SCALE_TOTAL_AGENTS; i++) {
        char row[256];
        (void)snprintf(row, sizeof(row),
            "{\"seq\":%u,\"ts\":\"2026-12-13T00:02:00Z\",\"from\":\"ag-%03u\","
            "\"to\":\"*\",\"kind\":\"note\",\"body\":\"presence.v1; role=ag-%03u;"
            " phase=active\",\"ref\":\"presence-ag-%03u\"}\n",
            i + 1u, i, i, i);
        if (!sc_append_file(over_path, row))
            return false;
    }
    /* Hole A: tracked derived receiver role r-<14 hex>-<14 hex> must be
     * withheld from roles[] and blanked in froms[] on overflow. */
    if (!sc_append_file(over_path,
            "{\"seq\":101,\"ts\":\"2026-08-01T00:00:00Z\","
            "\"from\":\"r-0123456789abcd-fedcba98765432\",\"to\":\"*\","
            "\"kind\":\"note\",\"body\":\"presence.v1; role=r-0123456789abcd-fedcba98765432; phase=active\","
            "\"ref\":\"presence-r-0123456789abcd-fedcba98765432\"}\n"))
        return false;
    /* Hole B: tracked third-party sender posts an OLDER presence-over-256 row
     * superseded later in roles[] by over-256's own row; must still be blanked
     * once over-256 is pruned on overflow. */
    if (!sc_append_file(over_path,
            "{\"seq\":102,\"ts\":\"2026-08-01T00:00:00Z\",\"from\":\"pad-101\","
            "\"to\":\"*\",\"kind\":\"note\",\"body\":\"presence.v1; role=over-256; phase=active\","
            "\"ref\":\"presence-over-256\"}\n"))
        return false;
    for (unsigned i = SCALE_TOTAL_AGENTS + 2u;
         i < ZCL_DEVAGENT_MAIL_PRESENCE_FROMS; i++) {
        char row[256];
        (void)snprintf(row, sizeof(row),
            "{\"seq\":%u,\"ts\":\"2026-12-13T00:02:01Z\",\"from\":\"pad-%03u\","
            "\"to\":\"*\",\"kind\":\"note\",\"body\":\"status\",\"ref\":\"pad-%03u\"}\n",
            i + 1u, i, i);
        if (!sc_append_file(over_path, row))
            return false;
    }
    /* Sender #257 posts stale presence + fresh chatter; must NOT abort scan
     * and must NOT emit stale presence-over-256 without its fresh row. */
    if (!sc_append_file(over_path,
            "{\"seq\":9001,\"ts\":\"2026-09-01T00:00:00Z\",\"from\":\"over-256\","
            "\"to\":\"*\",\"kind\":\"note\",\"body\":\"presence.v1; role=over-256;"
            " phase=active\",\"ref\":\"presence-over-256\"}\n"
            "{\"seq\":9002,\"ts\":\"2099-01-01T00:00:00Z\",\"from\":\"over-256\","
            "\"to\":\"*\",\"kind\":\"note\",\"body\":\"alive\",\"ref\":\"chatter\"}\n"))
        return false;
    for (unsigned i = 1; i < 14; i++) {
        char row[256];
        (void)snprintf(row, sizeof(row),
            "{\"seq\":%u,\"ts\":\"2026-12-13T00:03:00Z\",\"from\":\"over-%03u\","
            "\"to\":\"*\",\"kind\":\"note\",\"body\":\"extra\",\"ref\":\"ov-%03u\"}\n",
            9100u + i, 256u + i, i);
        if (!sc_append_file(over_path, row))
            return false;
    }
    return true;
}

static bool sc_verify_streams_cap(void)
{
    /* Verify DVM_STREAMS_MAX = 64 with 32 peer streams on box-1. */
    sc_use(1);
    for (unsigned s = 0; s < SCALE_STREAMS_TEST; s++) {
        char path[1400], row[256];
        (void)snprintf(path, sizeof(path), "%s/inbox.peer-%02u.jsonl",
                       g_sc.box[1].maildir, s);
        (void)snprintf(row, sizeof(row),
            "{\"seq\":%u,\"ts\":\"2026-12-13T00:05:%02uZ\",\"from\":\"peer-%02u\","
            "\"to\":\"box-1\",\"kind\":\"note\",\"body\":\"ok\",\"ref\":\"s-%02u\"}\n",
            s + 1u, s % 60u, s, s);
        if (!sc_append_file(path, row))
            return false;
    }
    struct sc_call c;
    sc_begin(&c, "dev.agent.mail", "zcl.agent_mail.v1");
    (void)json_push_kv_str(&c.input, "action", "pull");
    (void)json_push_kv_int(&c.input, "since", 0);
    zcl_native_handle_dev_agent_mail(&c.req, &c.reply);
    bool ok = c.reply.status == ZCL_COMMAND_STATUS_PASSED;
    const struct json_value *sources = json_get(&c.reply.data, "sources");
    const char *next = json_get_str(json_get(&c.reply.data, "next_since"));
    ok = ok && sources && json_size(sources) >= SCALE_STREAMS_TEST &&
         next && zcl_devagent_mail_cursor_valid(next);
    if (ok)
        g_sc.m.streams_merged = (unsigned)json_size(sources);
    sc_end(&c);
    return ok;
}

static bool sc_verify_refs_cap(void)
{
    /* Verify zcl_fmc_export_refs() reads a 4,096-row (> 256 KiB) boardmail.refs. */
    sc_use(0);
    char refs_path[1400];
    (void)snprintf(refs_path, sizeof(refs_path), "%s/boardmail.refs",
                   g_sc.box[0].recvdir);
    FILE *f = fopen(refs_path, "wb");
    if (!f)
        return false;
    for (unsigned i = 0; i < 4096u; i++) {
        (void)fprintf(f,
            "out scale-ref-%05u-compacted-ledger-entry-padding-00000000000000 box-1\n",
            i);
    }
    if (fclose(f) != 0)
        return false;
    struct json_value refs;
    json_init(&refs);
    bool refs_ok = zcl_fmc_export_refs(&refs);
    const char *last_box = refs_ok
        ? zcl_fmc_export_box(
              &refs,
              "scale-ref-04095-compacted-ledger-entry-padding-00000000000000")
        : NULL;
    bool ok = refs_ok && json_size(&refs) == 4096u &&
              last_box && strcmp(last_box, "box-1") == 0;
    json_free(&refs);
    /* Remove the large test refs file so subsequent export steps start clean. */
    (void)unlink(refs_path);
    return ok;
}

static bool sc_verify_streams_and_refs_caps(void)
{
    return sc_verify_streams_cap() && sc_verify_refs_cap();
}

static int sc_case_storm_and_durable(void)
{
    int failures = 0;
    TEST("scale100: 4x25 presence storm, 100% durable delivery, cap lifts") {
        struct rcv_beat_stats st = {0};
        unsigned expected[SCALE_BOXES][SCALE_BOXES] = {{0}};

        /* Wave 1: 4 boxes x 25 agents = 100 durable cross-box directives +
         * 10 ephemeral presence board posts per box (40 total). */
        for (int b = 0; b < SCALE_BOXES; b++) {
            char sender[32];
            (void)snprintf(sender, sizeof(sender), "sender-box-%d", b);
            for (int a = 0; a < SCALE_AGENTS_PER_BOX; a++) {
                int dst = (b + 1 + (a % (SCALE_BOXES - 1))) % SCALE_BOXES;
                char ref[48], body[96];
                (void)snprintf(ref, sizeof(ref), "dir-b%d-a%02d", b, a);
                (void)snprintf(body, sizeof(body),
                               "directive from box-%d agent-%02d", b, a);
                ASSERT(sc_mail_post(b, sender, g_sc.box[dst].name,
                                    "directive", ref, body));
                expected[dst][b]++;
                g_sc.m.durable_sent++;
            }
            sc_export_box(b, &st);
            /* Also ingest 10 ephemeral presence board posts per box. */
            for (int p = 0; p < 10; p++) {
                struct fleet_board_post post;
                char text[128];
                bool stored = false;
                enum fleet_board_quota_cause cause = FLEET_BOARD_QUOTA_NONE;
                (void)snprintf(text, sizeof(text),
                    "{\"kind\":\"note\",\"ref\":\"presence-b%d-a%02d\","
                    "\"body\":\"presence.v1; role=b%d-a%02d; phase=active\"}",
                    b, p, b, p);
                fb_test_compose(&post, FLEET_BOARD_KIND_NOTE, "dev.agent.mail",
                                text, (uint64_t)g_sc.now_s, SCALE_PRESENCE_TTL);
                fb_test_scope(&post, FLEET_BOARD_SCOPE_FLEET, "");
                ASSERT_EQ(fleet_board_post_sign(&post, g_sc.box[b].signer_seed,
                                                g_sc.box[b].signer_pub),
                          FLEET_BOARD_OK);
                ASSERT_EQ(db_fleet_board_post_ingest_detail(
                              &g_sc.box[b].ndb, &post, g_sc.now_s, &stored,
                              &cause),
                          FLEET_BOARD_OK);
                ASSERT(stored);
            }
        }

        /* Replicate across all 4 SQLite boards and drain all import pages. */
        ASSERT(sc_carry_all() > 0);
        ASSERT(sc_import_drain_all(&st));

        /* Re-gossip and re-import must deliver zero duplicates. */
        ASSERT_EQ(sc_carry_all(), (size_t)0);
        long long in_before = st.board_in;
        for (int b = 0; b < SCALE_BOXES; b++)
            ASSERT(sc_import_box(b, &st));
        ASSERT_EQ(st.board_in, in_before);

        /* Verify 100/100 directives admitted in exact FIFO order. */
        unsigned admitted = 0;
        for (int dst = 0; dst < SCALE_BOXES; dst++) {
            for (int src = 0; src < SCALE_BOXES; src++) {
                if (src == dst)
                    continue;
                ASSERT(sc_verify_inbox_stream(dst, src, "dir-",
                                              expected[dst][src], &admitted));
            }
        }
        ASSERT_EQ(admitted, (unsigned)SCALE_TOTAL_AGENTS);
        g_sc.m.durable_delivered += admitted;

        /* Wave 2: 100 durable results back to origin boxes (25/box). */
        unsigned expected_res[SCALE_BOXES][SCALE_BOXES] = {{0}};
        for (int b = 0; b < SCALE_BOXES; b++) {
            char sender[32];
            (void)snprintf(sender, sizeof(sender), "sender-box-%d", b);
            for (int a = 0; a < SCALE_AGENTS_PER_BOX; a++) {
                int dst = (b + 1 + (a % (SCALE_BOXES - 1))) % SCALE_BOXES;
                char ref[48], body[96];
                (void)snprintf(ref, sizeof(ref), "res-b%d-a%02d", b, a);
                (void)snprintf(body, sizeof(body), "result ok from box-%d", b);
                ASSERT(sc_mail_post(b, sender, g_sc.box[dst].name,
                                    "result", ref, body));
                expected_res[dst][b]++;
                g_sc.m.durable_sent++;
            }
            sc_export_box(b, &st);
        }
        ASSERT(sc_carry_all() > 0);
        ASSERT(sc_import_drain_all(&st));
        unsigned res_admitted = 0;
        for (int dst = 0; dst < SCALE_BOXES; dst++) {
            for (int src = 0; src < SCALE_BOXES; src++) {
                if (src == dst)
                    continue;
                ASSERT(sc_verify_inbox_stream(dst, src, "res-",
                                              expected_res[dst][src],
                                              &res_admitted));
            }
        }
        ASSERT_EQ(res_admitted, (unsigned)SCALE_TOTAL_AGENTS);
        g_sc.m.durable_delivered += res_admitted;
        ASSERT_EQ(g_sc.m.durable_delivered, g_sc.m.durable_sent);

        /* Verify 100/100 presence roles + graceful >256 sender overflow. */
        ASSERT(sc_seed_presence_and_overflow());
        sc_use(0);
        struct stat sb;
        char storm_path[1400], over_path[1400];
        (void)snprintf(storm_path, sizeof(storm_path), "%s/inbox.storm.jsonl",
                       g_sc.box[0].maildir);
        (void)snprintf(over_path, sizeof(over_path), "%s/inbox.overflow.jsonl",
                       g_sc.box[0].maildir);
        struct zcl_frame fr = {0};
        struct sc_pres_obs obs = {0};
        ASSERT(stat(storm_path, &sb) == 0);
        ASSERT(zcl_devagent_mail_brief_presence(&fr, "inbox.storm.jsonl",
                                                (long long)sb.st_size,
                                                sc_pres_cb, &obs));
        ASSERT_EQ(obs.roles_seen, (unsigned)SCALE_TOTAL_AGENTS);
        ASSERT_EQ(obs.senders_seen, (unsigned)SCALE_TOTAL_AGENTS);
        g_sc.m.roles_observed = obs.roles_seen;
        zcl_frame_free(&fr);

        memset(&obs, 0, sizeof(obs));
        ASSERT(stat(over_path, &sb) == 0);
        ASSERT(zcl_devagent_mail_brief_presence(&fr, "inbox.overflow.jsonl",
                                                (long long)sb.st_size,
                                                sc_pres_cb, &obs));
        ASSERT_EQ(obs.roles_seen, (unsigned)SCALE_TOTAL_AGENTS);
        ASSERT_EQ(obs.senders_seen, ZCL_DEVAGENT_MAIL_PRESENCE_FROMS);
        ASSERT(!obs.saw_overflow_role);
        ASSERT(!obs.saw_derived_role);
        g_sc.m.overflow_senders_kept = obs.senders_seen;
        zcl_frame_free(&fr);

        /* Verify 32-stream merge (DVM_STREAMS_MAX=64) & >256 KiB refs read. */
        ASSERT(sc_verify_streams_and_refs_caps());
        PASS();
    } _test_next:;
    return failures;
}

/* ── Case 2: 60s machine partition + catch-up + expired reclaim ─────────── */

static int sc_case_partition_and_reclaim(void)
{
    int failures = 0;
    TEST("scale100: 60s box-2 partition heals without cursor reset + reclaim") {
        struct rcv_beat_stats st = {0};
        /* Advance past 600s window so boxes have fresh burst headroom. */
        g_sc.now_s += 610;
        int64_t saved_cur[SCALE_BOXES];
        for (int b = 0; b < SCALE_BOXES; b++)
            saved_cur[b] = g_sc.box[2].peer_cursor[b];

        /* Sever box-2 for 60 simulated seconds. */
        g_sc.partitioned[2] = true;
        unsigned part_sent = 0;
        int senders[3] = {0, 1, 3};
        for (int step = 0; step < 6; step++) {
            g_sc.now_s += 10;
            for (int k = 0; k < 3; k++) {
                int s = senders[k];
                char from[32], ref[48], body[96];
                (void)snprintf(from, sizeof(from), "sender-box-%d", s);
                (void)snprintf(ref, sizeof(ref), "part-b%d-s%02d", s, step);
                (void)snprintf(body, sizeof(body), "during partition step %d",
                               step);
                ASSERT(sc_mail_post(s, from, "box-2", "directive", ref, body));
                part_sent++;
                g_sc.m.durable_sent++;
            }
        }
        for (int k = 0; k < 3; k++)
            sc_export_box(senders[k], &st);

        /* Replicate while partitioned: box-2 must receive nothing. */
        (void)sc_carry_all();
        ASSERT(sc_import_box(2, &st));
        for (int k = 0; k < 3; k++)
            ASSERT_EQ(g_sc.box[2].peer_cursor[senders[k]],
                      saved_cur[senders[k]]);

        /* Heal box-2 at +60s and catch up incrementally (zero cursor reset). */
        g_sc.partitioned[2] = false;
        ASSERT(sc_carry_all() >= part_sent);
        ASSERT(sc_import_drain_all(&st));
        unsigned caught = 0;
        for (int k = 0; k < 3; k++) {
            int s = senders[k];
            ASSERT(g_sc.box[2].peer_cursor[s] > saved_cur[s]);
            ASSERT(sc_verify_inbox_stream(2, s, "part-", 6u, &caught));
        }
        ASSERT_EQ(caught, part_sent);
        g_sc.m.partition_caught_up = caught;
        g_sc.m.durable_delivered += caught;

        /* Advance past ephemeral TTL + 600s reclaim guard; reclaim expired. */
        g_sc.now_s += 750;
        int64_t total_reclaimed = 0;
        for (int b = 0; b < SCALE_BOXES; b++) {
            int64_t removed = 0;
            ASSERT_EQ(db_fleet_board_reclaim_expired(&g_sc.box[b].ndb,
                                                     g_sc.now_s, &removed),
                      FLEET_BOARD_RECLAIM_DONE);
            ASSERT(removed > 0);
            total_reclaimed += removed;
        }
        g_sc.m.reclaimed_expired = total_reclaimed;
        PASS();
    } _test_next:;
    return failures;
}

/* ── Case 3: Adversarial auth & signature injection mid-storm ───────────── */

static int sc_case_adversarial_injection(void)
{
    int failures = 0;
    TEST("scale100: adversarial forged/unenrolled/tampered rows refused") {
        unsigned forged_admitted = 0;
        struct fleet_board_post post;
        bool stored = false;
        enum fleet_board_quota_cause cause = FLEET_BOARD_QUOTA_NONE;

        /* 1-3: Tampered text after signing -> must refuse. */
        for (int i = 0; i < 3; i++) {
            fb_test_compose(&post, FLEET_BOARD_KIND_NOTE, "attacker",
                            "legit-text", (uint64_t)g_sc.now_s, 3600u);
            fb_test_scope(&post, FLEET_BOARD_SCOPE_FLEET, "");
            ASSERT_EQ(fleet_board_post_sign(&post, g_sc.box[0].signer_seed,
                                            g_sc.box[0].signer_pub),
                      FLEET_BOARD_OK);
            post.text[0] = 'X';
            if (db_fleet_board_post_ingest_detail(&g_sc.box[0].ndb, &post,
                                                  g_sc.now_s, &stored,
                                                  &cause) == FLEET_BOARD_OK)
                forged_admitted++;
        }
        /* 4-5: Forged signature bytes -> must refuse. */
        for (int i = 0; i < 2; i++) {
            fb_test_compose(&post, FLEET_BOARD_KIND_NOTE, "attacker",
                            "bad-sig-text", (uint64_t)g_sc.now_s, 3600u);
            fb_test_scope(&post, FLEET_BOARD_SCOPE_FLEET, "");
            ASSERT_EQ(fleet_board_post_sign(&post, g_sc.box[1].signer_seed,
                                            g_sc.box[1].signer_pub),
                      FLEET_BOARD_OK);
            post.signature[0] ^= 0xffu;
            if (db_fleet_board_post_ingest_detail(&g_sc.box[0].ndb, &post,
                                                  g_sc.now_s, &stored,
                                                  &cause) == FLEET_BOARD_OK)
                forged_admitted++;
        }
        /* 6: Expired post -> must refuse. */
        fb_test_compose(&post, FLEET_BOARD_KIND_NOTE, "attacker",
                        "expired-text", (uint64_t)(g_sc.now_s - 4000), 60u);
        fb_test_scope(&post, FLEET_BOARD_SCOPE_FLEET, "");
        ASSERT_EQ(fleet_board_post_sign(&post, g_sc.box[0].signer_seed,
                                        g_sc.box[0].signer_pub),
                  FLEET_BOARD_OK);
        if (db_fleet_board_post_ingest_detail(&g_sc.box[0].ndb, &post,
                                              g_sc.now_s, &stored,
                                              &cause) == FLEET_BOARD_OK)
            forged_admitted++;

        /* 7: Unsigned boardmail row -> RECEIVE_PEER_UNSIGNED. */
        sc_use(0);
        struct zcl_boardmail_row bad_row = {
            .seq = 1, .ts = "2026-12-13T00:00:00Z", .from = "sender-box-1",
            .to = "box-0", .kind = "directive", .body = "forged",
            .ref = "forged-1", .board_post = "not-hex",
            .board_signer = "not-hex",
        };
        struct zcl_boardmail_decision d;
        zcl_devagent_boardmail_admit(&bad_row, "box-0", &d);
        if (d.verdict == ZCL_BOARDMAIL_ADMIT)
            forged_admitted++;
        ASSERT_EQ(d.verdict, ZCL_BOARDMAIL_REFUSE);

        /* 8: Unenrolled signer -> RECEIVE_PEER_UNENROLLED. */
        uint8_t rogue_seed[32], rogue_pub[32];
        char rogue_hex[65], rogue_id[65];
        fb_test_identity(SCALE_ROGUE_BYTE, rogue_seed, rogue_pub);
        zcl_hex_encode(rogue_pub, 32, rogue_hex);
        const char *rogue_line =
            "{\"seq\":1,\"ts\":\"2026-12-13T00:00:00Z\",\"from\":\"sender-box-1\","
            "\"to\":\"box-0\",\"kind\":\"directive\",\"body\":\"rogue\","
            "\"ref\":\"forged-2\"}";
        fb_test_compose(&post, FLEET_BOARD_KIND_NOTE, "dev.agent.mail",
                        rogue_line, (uint64_t)g_sc.now_s, 3600u);
        fb_test_scope(&post, FLEET_BOARD_SCOPE_FLEET, "");
        ASSERT_EQ(fleet_board_post_sign(&post, rogue_seed, rogue_pub),
                  FLEET_BOARD_OK);
        ASSERT_EQ(db_fleet_board_post_ingest_detail(&g_sc.box[0].ndb, &post,
                                                    g_sc.now_s, &stored,
                                                    &cause),
                  FLEET_BOARD_OK);
        zcl_hex_encode(post.id, 32, rogue_id);
        bad_row.body = "rogue";
        bad_row.ref = "forged-2";
        bad_row.board_post = rogue_id;
        bad_row.board_signer = rogue_hex;
        zcl_devagent_boardmail_admit(&bad_row, "box-0", &d);
        if (d.verdict == ZCL_BOARDMAIL_ADMIT)
            forged_admitted++;
        ASSERT_EQ(d.verdict, ZCL_BOARDMAIL_REFUSE);

        /* 9: Enrolled signer + ungranted sender -> RECEIVE_PEER_UNGRANTED. */
        const char *ungranted_line =
            "{\"seq\":2,\"ts\":\"2026-12-13T00:00:00Z\",\"from\":\"ungranted-x\","
            "\"to\":\"box-0\",\"kind\":\"directive\",\"body\":\"hijack\","
            "\"ref\":\"forged-3\"}";
        fb_test_compose(&post, FLEET_BOARD_KIND_NOTE, "dev.agent.mail",
                        ungranted_line, (uint64_t)g_sc.now_s, 3600u);
        fb_test_scope(&post, FLEET_BOARD_SCOPE_FLEET, "");
        ASSERT_EQ(fleet_board_post_sign(&post, g_sc.box[1].signer_seed,
                                        g_sc.box[1].signer_pub),
                  FLEET_BOARD_OK);
        ASSERT_EQ(db_fleet_board_post_ingest_detail(&g_sc.box[0].ndb, &post,
                                                    g_sc.now_s, &stored,
                                                    &cause),
                  FLEET_BOARD_OK);
        zcl_hex_encode(post.id, 32, rogue_id);
        bad_row.seq = 2;
        bad_row.from = "ungranted-x";
        bad_row.body = "hijack";
        bad_row.ref = "forged-3";
        bad_row.board_post = rogue_id;
        bad_row.board_signer = g_sc.box[1].signer_hex;
        zcl_devagent_boardmail_admit(&bad_row, "box-0", &d);
        if (d.verdict == ZCL_BOARDMAIL_ADMIT)
            forged_admitted++;
        ASSERT_EQ(d.verdict, ZCL_BOARDMAIL_REFUSE);

        /* 10: Tampered mail body vs signed board post -> POST_MISMATCH. */
        bad_row.body = "tampered-body";
        zcl_devagent_boardmail_admit(&bad_row, "box-0", &d);
        if (d.verdict == ZCL_BOARDMAIL_ADMIT)
            forged_admitted++;
        ASSERT_EQ(d.verdict, ZCL_BOARDMAIL_REFUSE);

        g_sc.m.forged_admitted = forged_admitted;
        ASSERT_EQ(forged_admitted, 0u);
        PASS();
    } _test_next:;
    return failures;
}

/* ── Case 4: Hoisted O(1) pairing snapshot in fleet_board_roster_targets ── */

static uint8_t g_sc_roster_root[32];
static uint8_t g_sc_roster_member[32];

static bool sc_roster_root_cb(uint8_t out[32], bool *present, bool *manager,
                              void *ctx)
{
    (void)ctx;
    memcpy(out, g_sc_roster_root, 32);
    *present = true;
    *manager = false;
    return true;
}

static bool sc_roster_verify_cb(const char *line, const uint8_t root[32],
                                enum zcl_fleet_root_state state, bool require,
                                uint8_t signer[32], uint8_t box[32],
                                bool *sealed, const char **why, void *ctx)
{
    (void)line;
    (void)root;
    (void)state;
    (void)require;
    (void)ctx;
    memcpy(signer, g_sc_roster_member, 32);
    memcpy(box, g_sc_roster_member, 32);
    if (sealed)
        *sealed = true;
    if (why)
        *why = NULL;
    return true;
}

static void sc_roster_head_cb(const uint8_t root[32],
                              struct zcl_fleet_head *out, void *ctx)
{
    (void)root;
    (void)ctx;
    memset(out, 0, sizeof(*out));
    out->state = ZCL_FLEET_HEAD_NONE;
}

static bool sc_roster_each_cb(void (*visit)(const char *line, void *user),
                              void *user, void *ctx)
{
    (void)visit;
    (void)user;
    (void)ctx;
    return true;
}

static int sc_case_roster_hoist(void)
{
    int failures = 0;
    struct fbw w;
    struct node_db empty_pairings;
    bool empty_open = false;
    memset(&w, 0, sizeof(w));
    memset(&empty_pairings, 0, sizeof(empty_pairings));
    bool opened = fbw_open(&w);
    TEST("scale100: fleet_board_roster_targets hoists pairing snapshot O(1)") {
        ASSERT(opened);
        zcl_fleet_role_checker_install_permissive_for_testing();
        uint8_t seed[32], targets[4][32], tr[32] = {0};
        fb_test_identity(0x31u, seed, g_sc_roster_root);
        fb_test_identity(0x32u, seed, g_sc_roster_member);

        /* Seed one valid roster line on w.b so carriage is armed & open. */
        struct fleet_board_post post;
        fb_test_compose(&post, FLEET_BOARD_KIND_NOTE, BOOT_FLEET_ROSTER_AGENT,
                        "roster-line-stub", (uint64_t)FBW_NOW, 3600u);
        fb_test_scope(&post, FLEET_BOARD_SCOPE_FLEET, "");
        ASSERT_EQ(fleet_board_post_sign(&post, seed, g_sc_roster_member),
                  FLEET_BOARD_OK);
        bool stored = false;
        ASSERT_EQ(db_fleet_board_post_ingest(&w.b, &post, FBW_NOW, &stored),
                  FLEET_BOARD_OK);

        /* Put BOTH established peers on the learned roster and clear pairings
         * so both pass onion/learned checks and hit pairing_snapshot_held(). */
        static const struct zcl_fleet_roster_provider prov = {
            .root = sc_roster_root_cb,
            .verify = sc_roster_verify_cb,
            .head = sc_roster_head_cb,
            .each_line = sc_roster_each_cb,
            .name = "scale100-roster-hoist",
        };
        zcl_fleet_roster_provider_install(&prov);
        fleet_board_roster_forget();
        boot_fleet_roster_invalidate();
        struct noise_transport_snapshot snap_a = {0}, snap_b = {0};
        ASSERT(p2p_node_noise_snapshot(w.asker, &snap_a) && snap_a.established);
        ASSERT(p2p_node_noise_snapshot(w.answerer, &snap_b) &&
               snap_b.established);
        fleet_board_roster_learn(snap_a.remote_static, g_sc_roster_member,
                                 tr, 1);
        fleet_board_roster_learn(snap_b.remote_static, g_sc_roster_member,
                                 tr, 1);

        /* Open a fresh empty pairings DB so neither peer is held. */
        empty_open = node_db_open(&empty_pairings, ":memory:");
        ASSERT(empty_open);

        /* Fail the 2nd allocation of "fleet_board_roster_rows": with the O(1)
         * hoist, 2 roster-matched peers allocate it ONLY ONCE so both select! */
        zcl_alloc_fault_fail_nth("fleet_board_roster_rows", 2);
        struct roster_targets scan = fleet_board_roster_targets(
            &w.svc, &empty_pairings, &w.b, FBW_NOW, targets, 4);
        zcl_alloc_fault_clear();

        ASSERT_EQ(scan.stage, ROSTER_SELECTED);
        ASSERT_EQ(scan.count, (size_t)2);
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    if (empty_open)
        node_db_close(&empty_pairings);
    zcl_fleet_role_checker_install(NULL);
    zcl_fleet_roster_provider_install(NULL);
    fleet_board_roster_forget();
    boot_fleet_roster_invalidate();
    fbw_close(&w);
    return failures;
}

#endif /* !defined(_WIN32) */

int test_fleet_comm_scale_100(void)
{
    int failures = 0;
#if !defined(_WIN32)
    int64_t t0_ms = platform_time_monotonic_ms();
    if (!sc_cluster_open()) {
        sc_cluster_close();
        printf("test_fleet_comm_scale_100: cluster setup FAILED\n");
        return 1;
    }
    failures += sc_case_storm_and_durable();
    failures += sc_case_partition_and_reclaim();
    failures += sc_case_adversarial_injection();
    sc_cluster_close();
    failures += sc_case_roster_hoist();

    int64_t t1_ms = platform_time_monotonic_ms();
    g_sc.m.wall_ms = t1_ms >= t0_ms ? (t1_ms - t0_ms) : 0;
    int64_t denom_ms = g_sc.m.wall_ms > 0 ? g_sc.m.wall_ms : 1;
    int64_t throughput =
        ((int64_t)g_sc.m.durable_delivered * INT64_C(1000)) / denom_ms;
    printf("fleet_comm_scale_100 summary: wall_ms=%lld durable_sent=%u "
           "durable_delivered=%u roles_observed=%u overflow_senders_kept=%u "
           "streams_merged=%u partition_caught_up=%u reclaimed_expired=%lld "
           "forged_admitted=%u throughput_msg_per_s=%lld\n",
           (long long)g_sc.m.wall_ms, g_sc.m.durable_sent,
           g_sc.m.durable_delivered, g_sc.m.roles_observed,
           g_sc.m.overflow_senders_kept, g_sc.m.streams_merged,
           g_sc.m.partition_caught_up, (long long)g_sc.m.reclaimed_expired,
           g_sc.m.forged_admitted, (long long)throughput);
    TEST("scale100: full benchmark completes within 5000 ms wall budget") {
        ASSERT(g_sc.m.wall_ms < 5000);
        PASS();
    } _test_next:;
#endif
    if (failures == 0)
        printf("test_fleet_comm_scale_100: all passed\n");
    else
        printf("test_fleet_comm_scale_100: %d FAILED\n", failures);
    return failures;
}
