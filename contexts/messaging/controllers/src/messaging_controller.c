/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ZCL Messaging RPC controller.
 *
 * Commands:
 *   msg_send   — send P2P message to a connected peer
 *   msg_inbox  — list messages (all or unread only)
 *   msg_read   — mark message as read, return content */

#include "platform/time_compat.h"
#include "net/zmsg.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "net/connman.h"
#include "controllers/network_controller.h"
#include "controllers/wallet_private_broadcast.h"
#include "sapling/params_init.h"     /* sapling_params_loaded (diagnostics) */
#include "sapling/sapling_prover.h"  /* prover readiness = can we send on-chain */
#include "chain/chainparams.h"
#include "controllers/name_resolver.h"
#include "models/shared_validators.h"
#include "models/zmsg.h"
#include "net/netbase.h"
#include "encoding/utilstrencodings.h"
#include "json/json.h"
#include "rpc/server.h"
#include "models/database.h"
#include "crypto/sha3.h"
#include "core/serialize.h"
#include "views/format_helpers.h"
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <inttypes.h>
#include "util/log_macros.h"

/* ── Context ────────────────────────────────────────────────────── */

static struct node_db *g_msg_ndb = NULL;
static struct connman *g_msg_connman = NULL;

void rpc_msg_set_state(struct node_db *ndb, struct connman *cm)
{
    g_msg_ndb = ndb;
    g_msg_connman = cm;
}

/* z_sendmany RPC handler (contexts/wallet/controllers/src/wallet_shielded_send.c). The
 * on-chain ZMSG send composes this exact machinery (coin selection, Sapling
 * output proof, binding sig, relay) rather than duplicating proof construction
 * — declared here to avoid pulling the heavy wallet-internal header. */
bool rpc_z_sendmany(const struct json_value *params, bool help,
                    struct json_value *result);

/* ── Helpers ────────────────────────────────────────────────────── */

static bool msg_text_empty(const char *text)
{
    return !text || !text[0];
}

static size_t msg_body_len(const char *body)
{
    return body ? strlen(body) : 0;
}

static bool msg_body_fits(const char *body, struct json_value *result)
{
    if (strnlen(body, sizeof(((struct zmsg_message *)0)->body)) >=
        sizeof(((struct zmsg_message *)0)->body)) {
        json_set_str(result, "Message body is too long");
        LOG_FAIL("zmsg", "message body exceeds storage capacity");
    }
    return true;
}

static bool msg_to_json(const struct zmsg_message *msg, struct json_value *obj)
{
    json_set_object(obj);
    char hex[65];
    HexStr(msg->msg_id, 32, false, hex, sizeof(hex));
    return json_push_kv_str(obj, "msg_id", hex) &&
           json_push_kv_str(obj, "direction",
                            msg->direction == ZMSG_OUTBOUND ? "outbound" : "inbound") &&
           json_push_kv_str(obj, "channel",
                            msg->channel == ZMSG_CHANNEL_P2P ? "p2p" : "onchain") &&
           json_push_kv_str(obj, "sender", msg->sender) &&
           json_push_kv_str(obj, "recipient", msg->recipient) &&
           json_push_kv_str(obj, "body", msg->body) &&
           json_push_kv_int(obj, "timestamp", msg->timestamp) &&
           json_push_kv_bool(obj, "read", msg->read);
}

/* ── msg_send (on-chain channel) ────────────────────────────────── */

static bool msg_onchain_recipient_valid(const char *to_addr)
{
    return zcl_validate_sapling_address(to_addr);
}

static bool msg_onchain_body_len_valid(size_t blen)
{
    return blen != 0 && blen <= ZMSG_MEMO_MAX_PAYLOAD;
}

static bool msg_onchain_memo_encode(uint8_t *memo, const uint8_t *body,
                                    size_t blen, bool has_reply,
                                    uint8_t *reply_to)
{
    return zmsg_memo_encode(memo, body, blen, has_reply ? reply_to : NULL);
}

/* Compose z_sendmany: ["<from>", [{address,amount,memo_hex}]]. */
static void msg_onchain_compose_sendmany(struct json_value *zparams,
                                         const char *from_addr,
                                         const char *to_addr,
                                         const char *memohex)
{
    json_set_array(zparams);
    struct json_value jfrom = {0};
    json_set_str(&jfrom, from_addr);
    json_push_back(zparams, &jfrom);
    json_free(&jfrom);
    struct json_value jarr = {0};
    json_set_array(&jarr);
    struct json_value jrec = {0};
    json_set_object(&jrec);
    json_push_kv_str(&jrec, "address", to_addr);
    json_push_kv_int(&jrec, "amount", ZMSG_ONCHAIN_DUST_ZAT);
    json_push_kv_str(&jrec, "memo_hex", memohex);
    json_push_back(&jarr, &jrec);
    json_free(&jrec);
    json_push_back(zparams, &jarr);
    json_free(&jarr);
}

static bool msg_onchain_store_and_report(const char *to_addr, const char *body,
                                         struct json_value *sub,
                                         struct json_value *result)
{
    const char *txid_hex = json_get_str(sub);   /* success => txid string */

    /* Store our outbound copy. */
    struct zmsg_message m;
    memset(&m, 0, sizeof(m));
    m.direction = ZMSG_OUTBOUND;
    m.channel = ZMSG_CHANNEL_ONCHAIN;
    m.timestamp = (int64_t)platform_time_wall_time_t();
    snprintf(m.sender, sizeof(m.sender), "self");
    snprintf(m.recipient, sizeof(m.recipient), "%s", to_addr);
    snprintf(m.body, sizeof(m.body), "%s", body);
    if (txid_hex && zcl_is_hex_string(txid_hex, 64))
        (void)ParseHex(txid_hex, m.txid, 32);
    zmsg_compute_id(&m, m.msg_id);
    zmsg_store_add(&m);
    if (g_msg_ndb)
        db_zmsg_save(g_msg_ndb, &m);

    json_set_object(result);
    char idhex[65];
    HexStr(m.msg_id, 32, false, idhex, sizeof(idhex));
    json_push_kv_str(result, "msg_id", idhex);
    json_push_kv_str(result, "channel", "onchain");
    json_push_kv_str(result, "recipient", to_addr);
    if (txid_hex)
        json_push_kv_str(result, "txid", txid_hex);
    /* In private wallet broadcast mode the transaction may be waiting for a
     * connected onion peer: accepted, not sent. */
    struct uint256 sent_id;
    bool held = false;
    if (txid_hex && zcl_is_hex_string(txid_hex, 64)) {
        uint256_set_hex(&sent_id, txid_hex);
        held = wallet_private_broadcast_is_held(&sent_id);
    }
    json_push_kv_str(result, "status", held ? "held" : "sent");
    if (held)
        json_push_kv_str(result, "note",
                         "Held: not handed to an onion peer yet (it waits "
                         "for its delay or for a connected peer); do not "
                         "send the message again.");
    json_free(sub);
    printf("zmsg: %s on-chain message to %s\n", held ? "held" : "sent",
           to_addr);
    return true;
}

/* Build + broadcast a shielded tx carrying the message in the Sapling memo,
 * by composing z_sendmany. Fails CLOSED (clear error body) when the Sapling
 * prover params are not loaded or the funding address / recipient is bad. */
static bool msg_send_onchain(const char *to_addr, const char *body,
                             const char *from_addr, const char *reply_hex,
                             struct json_value *result)
{
    /* On-chain ZMSG rides a shielded transaction, so it needs BOTH the params
     * on disk and a proving backend in the build. Checking only the params
     * would report ready on a build with no proving backend (params load fine
     * there; only proving is absent) and then fail deep in the stack with a
     * vaguer message. */
    if (!sapling_proving_available()) {
        char err[320];
        snprintf(err, sizeof(err),
                 "On-chain ZMSG unavailable: cannot build a shielded "
                 "transaction (backend=%s, status=%s)",
                 zclassic_sapling_prover_backend(),
                 zclassic_sapling_prover_status());
        json_set_str(result, err);
        LOG_FAIL("zmsg",
                 "msg_send onchain: prover not ready: backend=%s status=%s "
                 "params_loaded=%d",
                 zclassic_sapling_prover_backend(),
                 zclassic_sapling_prover_status(),
                 (int)sapling_params_loaded());
    }
    if (!msg_onchain_recipient_valid(to_addr)) {
        json_set_str(result,
            "On-chain ZMSG requires a shielded (zs1...) recipient address");
        LOG_FAIL("zmsg", "msg_send onchain: recipient is not a z-address");
    }
    if (msg_text_empty(from_addr)) {
        json_set_str(result,
            "On-chain ZMSG requires a from_address (4th arg) to fund the "
            "dust output");
        LOG_FAIL("zmsg", "msg_send onchain: missing from_address");
    }
    size_t blen = msg_body_len(body);
    if (!msg_onchain_body_len_valid(blen)) {
        json_set_str(result,
            "Message empty or exceeds on-chain ZMSG payload max (474 bytes)");
        LOG_FAIL("zmsg", "msg_send onchain: body len=%zu out of range", blen);
    }

    uint8_t reply_to[32];
    bool has_reply = false;
    if (!msg_text_empty(reply_hex)) {
        if (!zcl_is_hex_string(reply_hex, 64)) {
            json_set_str(result, "Invalid reply_to (64-char hex msg_id)");
            LOG_FAIL("zmsg", "msg_send onchain: bad reply_to hex");
        }
        (void)ParseHex(reply_hex, reply_to, 32);
        has_reply = true;
    }

    uint8_t memo[ZMSG_MEMO_LEN];
    if (!msg_onchain_memo_encode(memo, (const uint8_t *)body, blen,
                                 has_reply, reply_to)) {
        json_set_str(result, "Failed to encode ZMSG memo");
        LOG_FAIL("zmsg", "msg_send onchain: memo encode failed");
    }
    char memohex[ZMSG_MEMO_LEN * 2 + 1];
    HexStr(memo, ZMSG_MEMO_LEN, false, memohex, sizeof(memohex));

    struct json_value zparams = {0};
    msg_onchain_compose_sendmany(&zparams, from_addr, to_addr, memohex);

    struct json_value sub = {0};
    bool ok = rpc_z_sendmany(&zparams, false, &sub);
    json_free(&zparams);
    if (!ok) {
        const char *emsg = json_get_str(&sub);
        char buf[256];
        snprintf(buf, sizeof(buf), "on-chain ZMSG send failed: %s",
                 emsg ? emsg : "(no detail)");
        json_set_str(result, buf);
        json_free(&sub);
        LOG_FAIL("zmsg", "msg_send onchain: z_sendmany rejected");
    }
    return msg_onchain_store_and_report(to_addr, body, &sub, result);
}

/* ── msg_send ───────────────────────────────────────────────────── */

static bool msg_p2p_transmit(struct p2p_node *target,
                              const struct zmsg_message *msg)
{
    struct byte_stream os;
    stream_init(&os, 512);
    bool ok = zmsg_serialize(msg, &os);
    if (ok) {
        ok = p2p_node_begin_message(target, MSG_ZMSG,
                                    g_msg_connman->params->pchMessageStart);
        if (ok) {
            /* The write API is void; end checks its sticky stream error
             * and releases cs_send on both success and refusal. */
            p2p_node_write_message_data(target, os.data, os.size);
            ok = p2p_node_end_message(target);
        }
    }
    stream_free(&os);
    return ok;
}

static bool msg_p2p_deliver(struct p2p_node *target, const char *recipient,
                            const char *body, struct json_value *result)
{
    struct zmsg_message msg;
    memset(&msg, 0, sizeof(msg));
    msg.direction = ZMSG_OUTBOUND;
    msg.channel = ZMSG_CHANNEL_P2P;
    msg.timestamp = (int64_t)platform_time_wall_time_t();
    snprintf(msg.sender, sizeof(msg.sender), "self");
    snprintf(msg.recipient, sizeof(msg.recipient), "%s", recipient);
    snprintf(msg.body, sizeof(msg.body), "%s", body);
    zmsg_compute_id(&msg, msg.msg_id);

    if (!msg_p2p_transmit(target, &msg)) {
        json_set_str(result, "Message serialization or P2P send failed");
        LOG_FAIL("zmsg", "msg_send: P2P transmission failed");
    }
    if (g_msg_ndb && !db_zmsg_save(g_msg_ndb, &msg)) {
        json_set_str(result, "Message sent but local message save failed");
        LOG_ERROR("zmsg", "msg_send: durable save failed after P2P send");
        return false;
    }
    zmsg_store_add(&msg);

    json_set_object(result);
    char hex[65];
    HexStr(msg.msg_id, 32, false, hex, sizeof(hex));
    json_push_kv_str(result, "msg_id", hex);
    json_push_kv_int(result, "peer_id", target->id);
    json_push_kv_str(result, "channel", "p2p");
    json_push_kv_str(result, "status", "sent");
    LOG_INFO("zmsg", "event=message_sent msg_id=%s peer_id=%lld "
             "body_bytes=%zu",
             hex, (long long)target->id, strlen(msg.body));
    return true;
}

static bool msg_send_p2p(const struct json_value *params,
                         struct json_value *result)
{
    const struct json_value *peer = json_at(params, 0);
    if (!peer || peer->type != JSON_INT) {
        json_set_str(result, "Peer ID must be an integer");
        return false;
    }
    int64_t peer_id = json_get_int(peer);
    const char *body = json_get_str(json_at(params, 1));
    if (msg_text_empty(body)) {
        json_set_str(result, "Empty message");
        return false;
    }
    if (!msg_body_fits(body, result))
        LOG_FAIL("zmsg", "msg_send: oversized message body refused");
    if (!g_msg_connman || !g_msg_connman->params) {
        json_set_str(result, "Network not available");
        return false;
    }

    struct p2p_node *target = NULL;
    zcl_mutex_lock(&g_msg_connman->manager.cs_nodes);
    for (size_t i = 0; i < g_msg_connman->manager.num_nodes; i++) {
        struct p2p_node *node = g_msg_connman->manager.nodes[i];
        if (node->id == peer_id && !node->disconnect) {
            target = node;
            break;
        }
    }
    if (!target) {
        zcl_mutex_unlock(&g_msg_connman->manager.cs_nodes);
        json_set_str(result, "Peer not found or disconnected");
        return false;
    }

    char recipient[64];
    snprintf(recipient, sizeof(recipient), "peer:%lld", (long long)peer_id);
    bool ok = msg_p2p_deliver(target, recipient, body, result);
    zcl_mutex_unlock(&g_msg_connman->manager.cs_nodes);
    return ok;
}

static bool msg_send_onion(const char *onion, const char *recipient,
                           const char *body, struct json_value *result)
{
    if (!g_msg_connman || !g_msg_connman->params) {
        json_set_str(result, "Network not available; message not sent");
        return false;
    }
    struct net_service service;
    if (!lookup_onion(onion, &service, g_msg_connman->manager.default_port)) {
        json_set_str(result, "Resolved onion endpoint is invalid; message not sent");
        return false;
    }

    struct p2p_node *target = NULL;
    zcl_mutex_lock(&g_msg_connman->manager.cs_nodes);
    for (size_t i = 0; i < g_msg_connman->manager.num_nodes; i++) {
        struct p2p_node *node = g_msg_connman->manager.nodes[i];
        if (!node->disconnect && net_service_eq(&node->addr.svc, &service)) {
            target = node;
            break;
        }
    }
    if (!target) {
        zcl_mutex_unlock(&g_msg_connman->manager.cs_nodes);
        json_set_str(result, "Resolved onion peer is not connected; message not sent");
        return false;
    }
    bool ok = msg_p2p_deliver(target, recipient, body, result);
    zcl_mutex_unlock(&g_msg_connman->manager.cs_nodes);
    return ok;
}

static bool rpc_msg_send(const struct json_value *params, bool help,
                         struct json_value *result)
{
    if (help || !params || json_size(params) < 2) {
        json_set_str(result,
            "msg_send recipient \"message\" [channel] [from_address] [reply_to]\n"
            "\nSend a message. Two channels:\n"
            "  p2p (default) — instant, free, to a connected peer\n"
            "  onchain       — permanent, shielded Sapling memo transaction\n"
            "\nArguments:\n"
            "1. recipient    (p2p: number peer ID | onchain: zs1... address)\n"
            "2. message      (string) Message text (onchain max 474 bytes)\n"
            "3. channel      (string, optional) \"p2p\" (default) or \"onchain\"\n"
            "4. from_address (string) onchain only: funding z/t address (required)\n"
            "5. reply_to     (string, optional) onchain only: 64-hex parent msg_id\n"
            "\nResult: message ID and delivery/broadcast status.\n");
        return true;
    }

    /* Channel selection — P2P is the default (backward compatible). */
    const char *channel_str = json_size(params) >= 3
                                  ? json_get_str(json_at(params, 2)) : NULL;
    if (channel_str && strcmp(channel_str, "onchain") == 0) {
        const char *to_addr = json_get_str(json_at(params, 0));
        const char *body = json_get_str(json_at(params, 1));
        const char *from_addr = json_size(params) >= 4
                                    ? json_get_str(json_at(params, 3)) : NULL;
        const char *reply_hex = json_size(params) >= 5
                                    ? json_get_str(json_at(params, 4)) : NULL;
        return msg_send_onchain(to_addr, body, from_addr, reply_hex, result);
    }
    if (channel_str && strcmp(channel_str, "p2p") != 0) {
        json_set_str(result, "Invalid channel (expected \"p2p\" or \"onchain\")");
        LOG_FAIL("zmsg", "msg_send: invalid channel '%s'", channel_str);
    }

    return msg_send_p2p(params, result);
}

/* ── msg_inbox ──────────────────────────────────────────────────── */

/* The inbox serves a bounded newest-first window. The legacy RPC remains a
 * bare array. The index RPC discloses the exact size of the same snapshot. */
#define MSG_INBOX_WINDOW 50

static bool msg_inbox_window(bool unread_only, struct zmsg_message *msgs,
                             size_t *shown, int64_t *total)
{
    if (g_msg_ndb)
        return db_zmsg_inbox_window(g_msg_ndb, msgs, MSG_INBOX_WINDOW,
                                    unread_only, shown, total);
    return zmsg_store_inbox_window(msgs, MSG_INBOX_WINDOW, unread_only,
                                   shown, total);
}

static bool msg_inbox_unread_only(const struct json_value *params)
{
    if (!params || json_size(params) == 0)
        return false;
    const struct json_value *arg0 = json_at(params, 0);
    return json_get_bool(arg0) ||
           (arg0 && arg0->type == JSON_INT && json_get_int(arg0) != 0);
}

static bool msg_inbox_array(const struct zmsg_message *msgs, size_t count,
                            struct json_value *result)
{
    json_set_array(result);
    for (size_t i = 0; i < count; i++) {
        struct json_value entry = {0};
        if (!msg_to_json(&msgs[i], &entry) || !json_push_back(result, &entry)) {
            json_free(&entry);
            json_set_str(result, "Message inbox JSON construction failed");
            LOG_FAIL("zmsg", "inbox JSON construction failed at row %zu", i);
        }
        json_free(&entry);
    }
    return true;
}

static bool rpc_msg_inbox(const struct json_value *params, bool help,
                          struct json_value *result)
{
    if (help) {
        json_set_str(result,
            "msg_inbox [unread_only=false]\n"
            "\nList messages in the inbox, newest first.\n"
            "\nArguments:\n"
            "1. unread_only (bool, optional) Only show unread messages\n"
            "\nResult: [...]\n"
            "\nReturns the legacy bounded newest-first message array. Use "
            "msg_inbox_index to distinguish a complete result from a "
            "truncated window.\n");
        return true;
    }

    struct zmsg_message msgs[MSG_INBOX_WINDOW];
    size_t shown = 0;
    int64_t total = 0;
    if (!msg_inbox_window(msg_inbox_unread_only(params), msgs, &shown,
                          &total)) {
        json_set_str(result, "Message inbox is unavailable");
        LOG_FAIL("zmsg", "legacy inbox snapshot failed");
    }
    return msg_inbox_array(msgs, shown, result);
}

static bool rpc_msg_inbox_index(const struct json_value *params, bool help,
                                struct json_value *result)
{
    if (help) {
        json_set_str(result,
            "msg_inbox_index [unread_only=false]\n"
            "\nList an exact bounded inbox snapshot, newest first.\n"
            "\nResult: { messages: [...], shown: n, total: m }\n"
            "\nshown < total means the bounded window was truncated.\n");
        return true;
    }

    struct zmsg_message msgs[MSG_INBOX_WINDOW];
    size_t shown = 0;
    int64_t total = 0;
    if (!msg_inbox_window(msg_inbox_unread_only(params), msgs, &shown,
                          &total)) {
        json_set_str(result, "Message inbox index is unavailable");
        LOG_FAIL("zmsg", "indexed inbox snapshot failed");
    }

    json_set_object(result);
    struct json_value arr = {0};
    if (!msg_inbox_array(msgs, shown, &arr) ||
        !json_push_kv(result, "messages", &arr) ||
        !json_push_kv_int(result, "shown", (int64_t)shown) ||
        !json_push_kv_int(result, "total", total)) {
        json_free(&arr);
        json_set_str(result, "Message inbox index JSON construction failed");
        LOG_FAIL("zmsg", "indexed inbox JSON construction failed");
    }
    json_free(&arr);
    return true;
}

/* ── msg_read ───────────────────────────────────────────────────── */

/* Model-owned tri-state operation: -1 store failure, 0 absent, 1 marked.
 * Kept local to this controller/model slice; the bool model API remains. */
int db_zmsg_mark_read_status(struct node_db *ndb, const uint8_t msg_id[32]);

static bool rpc_msg_read(const struct json_value *params, bool help,
                         struct json_value *result)
{
    if (help || !params || json_size(params) < 1) {
        json_set_str(result,
            "msg_read \"msg_id\"\n"
            "\nMark a message as read and return its content.\n"
            "\nArguments:\n"
            "1. msg_id (string) 64-char hex message ID\n");
        return true;
    }

    const char *hex = json_get_str(json_at(params, 0));
    if (!zcl_is_hex_string(hex, 64)) {
        json_set_str(result, "Invalid msg_id (64-char hex)");
        return false;
    }

    uint8_t msg_id[32];
    (void)ParseHex(hex, msg_id, 32);  /* hex already validated by zcl_is_hex_string */

    int persistent = g_msg_ndb ? db_zmsg_mark_read_status(g_msg_ndb, msg_id) : 0;
    if (persistent < 0) {
        char error[256];
        snprintf(error, sizeof(error),
                 "msg_read: persistent read mark failed for msg_id=%s; "
                 "restore a writable message store before retrying.", hex);
        json_set_str(result, error);
        LOG_FAIL("zmsg", "%s", error);
    }
    bool cached = zmsg_store_mark_read(msg_id);
    if (!cached && persistent == 0) {
        json_set_str(result, "Message not found");
        return false;
    }

    json_set_object(result);
    json_push_kv_str(result, "msg_id", hex);
    json_push_kv_str(result, "status", "read");
    return true;
}

/* ── msg_send_named ─────────────────────────────────────────────── */

static const char *msg_named_target_type(int target_type)
{
    if (target_type == ZNAM_TYPE_ONION) return "onion";
    if (target_type == ZNAM_TYPE_ZADDR) return "z-address";
    if (target_type == ZNAM_TYPE_TADDR) return "t-address";
    return "unknown";
}

static bool msg_named_error(enum name_resolve_status status,
                            struct json_value *result)
{
    char error[320];
    snprintf(error, sizeof(error), "%s: %s",
             name_resolve_status_code(status),
             name_resolve_status_message(status));
    json_set_str(result, error);
    return false;
}

static void msg_named_metadata(struct json_value *result,
                               const struct name_resolution *resolved)
{
    char reg_txid[65], update_txid[65];
    HexStr(resolved->entry.reg_txid, 32, false, reg_txid, sizeof(reg_txid));
    HexStr(resolved->entry.last_update_txid, 32, false,
           update_txid, sizeof(update_txid));
    json_push_kv_bool(result, "resolved", true);
    json_push_kv_str(result, "resolved_name", resolved->entry.name);
    json_push_kv_str(result, "resolved_to", resolved->value);
    json_push_kv_str(result, "target_type",
                     msg_named_target_type(resolved->matched_type));
    json_push_kv_int(result, "resolution_height", resolved->resolved_height);
    json_push_kv_int(result, "confirmations", resolved->confirmations);
    json_push_kv_int(result, "registration_height", resolved->entry.reg_height);
    json_push_kv_int(result, "expiry_height", resolved->entry.expiry_height);
    json_push_kv_str(result, "registration_txid", reg_txid);
    json_push_kv_str(result, "last_update_txid", update_txid);
}

static bool msg_named_dispatch(const struct name_resolution *resolved,
                               const char *body, const char *from_address,
                               const char *reply_to, const char *recipient,
                               struct json_value *result)
{
    if (resolved->matched_type == ZNAM_TYPE_ZADDR)
        return msg_send_onchain(resolved->value, body, from_address,
                                reply_to, result);
    if (resolved->matched_type == ZNAM_TYPE_ONION)
        return msg_send_onion(resolved->value, recipient, body, result);
    json_set_str(result,
        "NAME_NO_SUCH_TARGET: named messaging requires a z-address or onion target");
    return false;
}

static bool rpc_msg_send_named(const struct json_value *params, bool help,
                               struct json_value *result)
{
    if (help || !params || json_size(params) < 2) {
        json_set_str(result,
            "msg_send_named \"name\" \"message\" [from_address] [reply_to]\n"
            "\nResolve and send through the name's exact active target.\n"
            "Onion targets send only to that connected peer. Z-address targets\n"
            "send a shielded memo and require from_address. No queue is invented.\n");
        return true;
    }

    const char *name = json_get_str(json_at(params, 0));
    const char *body = json_get_str(json_at(params, 1));
    const char *from_address = json_size(params) >= 3
        ? json_get_str(json_at(params, 2)) : NULL;
    const char *reply_to = json_size(params) >= 4
        ? json_get_str(json_at(params, 3)) : NULL;
    if (msg_text_empty(name) || msg_text_empty(body)) {
        json_set_str(result, "name and message required");
        return false;
    }
    if (!msg_body_fits(body, result))
        LOG_FAIL("zmsg", "msg_send_named: oversized message body refused");

    struct name_resolution resolved;
    enum name_resolve_status status = name_resolve(g_msg_ndb, name, 0, &resolved);
    if (status != NAME_RESOLVE_OK)
        return msg_named_error(status, result);

    char recipient[sizeof(((struct zmsg_message *)0)->recipient)];
    int len = snprintf(recipient, sizeof(recipient), "%s (%s)",
                       resolved.entry.name, resolved.value);
    if (len < 0 || (size_t)len >= sizeof(recipient)) {
        json_set_str(result, "Resolved recipient identity is too long");
        return false;
    }
    if (!msg_named_dispatch(&resolved, body, from_address, reply_to,
                            recipient, result))
        return false;
    msg_named_metadata(result, &resolved);
    return true;
}

/* ── REST API ───────────────────────────────────────────────────── */

bool api_msg_inbox(struct json_value *result)
{
    return rpc_msg_inbox(NULL, false, result);
}

bool api_msg_inbox_index(struct json_value *result)
{
    return rpc_msg_inbox_index(NULL, false, result);
}

/* ── Diagnostics: `ops state --subsystem=messaging` ──────────────────
 *
 * See CLAUDE.md "Adding state introspection". Reports the two ZMSG channels'
 * live readiness (off-chain P2P is always available but plaintext on the wire;
 * the on-chain Sapling-memo channel needs the prover params loaded), whether
 * the controller is wired to a node_db + connman, ZMSG wire counters owned by
 * the message processor, and the in-memory inbox store occupancy. No SQLite
 * scan — these are atomic loads plus one bounded store-mutex acquire, so this
 * is safe on the health-rollup hot path. */
bool messaging_dump_state_json(struct json_value *out, const char *key)
{
    (void)key;
    if (!out)
        return false;
    json_set_object(out);

    bool db_open = g_msg_ndb != NULL;
    bool net_up = g_msg_connman != NULL;
    struct msg_processor *mp = rpc_net_get_msg_processor();
    struct msg_zmsg_stats transport;
    msg_processor_get_zmsg_stats(mp, &transport);
    /* READY means a shielded tx can actually be built: params on disk AND a
     * proving backend compiled into this binary. Reporting only the former
     * advertised a channel that cannot send on a build with no proving
     * backend. */
    bool onchain_ready = sapling_proving_available();

    json_push_kv_bool(out, "controller_wired", db_open && net_up);
    json_push_kv_bool(out, "db_open", db_open);
    json_push_kv_bool(out, "network_available", net_up);
    json_push_kv_bool(out, "p2p_channel_available", true);
    json_push_kv_bool(out, "transport_telemetry_wired", mp != NULL);
    json_push_kv_int(out, "frames_received",
                     (int64_t)transport.frames_received);
    json_push_kv_int(out, "messages_accepted",
                     (int64_t)transport.messages_accepted);
    json_push_kv_int(out, "duplicates", (int64_t)transport.duplicates);
    json_push_kv_int(out, "acknowledgements_received",
                     (int64_t)transport.acknowledgements_received);
    json_push_kv_int(out, "last_received_unix",
                     transport.last_received_unix);
    json_push_kv_int(out, "last_ack_unix", transport.last_ack_unix);
    json_push_kv_bool(out, "onchain_channel_ready", onchain_ready);
    json_push_kv_bool(out, "sapling_params_loaded", sapling_params_loaded());
    json_push_kv_str(out, "onchain_prover_backend",
                     zclassic_sapling_prover_backend());
    json_push_kv_str(out, "onchain_prover_status",
                     zclassic_sapling_prover_status());
    json_push_kv_int(out, "inbox_store_count", (int64_t)zmsg_store_count());
    json_push_kv_int(out, "inbox_store_cap", (int64_t)ZMSG_MAX_STORED);
    json_push_kv_int(out, "onchain_memo_max_bytes",
                     (int64_t)ZMSG_MEMO_MAX_PAYLOAD);

    diag_push_health(out, true,
                     onchain_ready
                         ? "messaging ready (p2p + on-chain)"
                         : "messaging ready (p2p only; on-chain send needs "
                           "a Sapling proving backend)");
    return true;
}

/* ── Registration ───────────────────────────────────────────────── */

void register_msg_rpc_commands(struct rpc_table *t)
{
    struct rpc_command cmds[] = {
        { "messaging", "msg_send",       rpc_msg_send,       true },
        { "messaging", "msg_send_named", rpc_msg_send_named, true },
        { "messaging", "msg_inbox",      rpc_msg_inbox,      true },
        { "messaging", "msg_inbox_index", rpc_msg_inbox_index, true },
        { "messaging", "msg_read",       rpc_msg_read,       true },
    };
    for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++)
        rpc_table_must_append(t, &cmds[i]);
}
