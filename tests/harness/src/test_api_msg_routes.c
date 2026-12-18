/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * API messaging routes: the /api/messages inbox index object. The inbox
 * serves a bounded newest-first window, so the result is an object rather than
 * a bare array (which would report a truncated inbox as the whole inbox).
 * Pinned here:
 *   - the result is {messages, shown, total};
 *   - shown counts the window's rows and total counts the same store
 *     under the same filter, so shown < total is a truthful window
 *     disclosure, never a mismatch between two stores;
 *   - an inbox that fits renders no discrepancy to disclose;
 *   - the unread filter arrives through the RPC surface and the totals
 *     follow it;
 *   - with no node.db wired, the in-memory store answers and counts its
 *   - with no node.db wired, the in-memory store answers and counts its
 *     own rows;
 */

#include "test/api_test_fixtures.h"
#include "base/safe_alloc.h"
#include "controllers/messaging_controller.h"
#include "models/database.h"
#include "models/zmsg.h"
#include "net/zmsg.h"
#include "net/netbase.h"
#include "chain/chainparams.h"
#include <limits.h>

static int64_t msg_size_clock(void *self)
{
    (void)self;
    return 1700000300000LL;
}

static bool msg_send_size_accepted(bool called, const struct json_value *result,
                                   struct node_db *ndb, const char *body,
                                   size_t length, int stored, int memory)
{
    struct zmsg_message rows[4] = {0};
    bool ok = called && result->type == JSON_OBJ;
    ok &= db_zmsg_count(ndb, false) == stored + 1;
    int count = db_zmsg_list(ndb, rows, 4, false);
    bool exact = false;
    for (int i = 0; i < count; i++)
        exact |= memcmp(rows[i].body, body, length + 1) == 0;
    ok &= exact && zmsg_store_count() == memory + 1;
    return ok;
}

/* Size refusal takes precedence even without a network or name database. */
static bool msg_send_size_unwired(const struct rpc_command *cmd,
                                  const struct json_value *params)
{
    rpc_msg_set_state(NULL, NULL);
    struct json_value result = {0};
    bool called = cmd->actor(params, false, &result);
    bool ok = !called && result.type == JSON_STR &&
              strstr(json_get_str(&result), "too long") != NULL;
    json_free(&result);
    return ok;
}

static bool msg_send_size_case(const struct rpc_command *cmd, bool named,
                               struct node_db *ndb, struct p2p_node *peer,
                               size_t length, bool multibyte)
{
    char body[sizeof(((struct zmsg_message *)0)->body) + 2];
    /* Distinct bytes prevent ID collisions across actors and cases. */
    memset(body, named ? 'n' : 'p', length);
    body[0] = multibyte ? 'm' : 'a';
    if (multibyte) {
        body[length - 2] = (char)0xc3;
        body[length - 1] = (char)0xa9;
    }
    body[length] = '\0';
    struct json_value params = {0}, arg = {0}, result = {0};
    json_set_array(&params);
    if (named) json_set_str(&arg, "sizeprobe");
    else json_set_int(&arg, 7);
    json_push_back(&params, &arg);
    json_set_str(&arg, body);
    json_push_back(&params, &arg);
    if (!named) {
        json_set_str(&arg, "p2p");
        json_push_back(&params, &arg);
    }
    json_free(&arg);
    int stored = db_zmsg_count(ndb, false), memory = zmsg_store_count();
    size_t sent = peer->send_size;
    bool disconnected = peer->disconnect;
    bool called = cmd->actor(&params, false, &result);
    bool ok;
    if (length >= sizeof(((struct zmsg_message *)0)->body)) {
        ok = !called && result.type == JSON_STR &&
             strstr(json_get_str(&result), "too long") != NULL;
        ok &= db_zmsg_count(ndb, false) == stored;
        ok &= zmsg_store_count() == memory && peer->send_size == sent;
        ok &= peer->disconnect == disconnected;
        ok &= msg_send_size_unwired(cmd, &params);
    } else {
        ok = msg_send_size_accepted(called, &result, ndb, body, length,
                                    stored, memory);
        ok &= named || peer->send_size > sent;
    }
    json_free(&params);
    json_free(&result);
    return ok;
}

/* Each case gets a fresh peer: sending on the inert socket disconnects it. */
static bool msg_send_size_fixture(const struct rpc_command *cmd, bool named,
                                  size_t length, bool multibyte)
{
    struct node_db ndb = {0};
    struct connman cm = {0};
    struct net_address addr;
    struct p2p_node *peer = NULL;
    struct znam_entry entry = {0};
    snprintf(entry.name, sizeof(entry.name), "sizeprobe");
    snprintf(entry.owner_address, sizeof(entry.owner_address), "owner");
    snprintf(entry.target_value, sizeof(entry.target_value),
             "kfs4ogq3dtwseahgzz2grizug2wiwey2jhxmmnjeuqh64rs7fkl666qd.onion");
    entry.target_type = ZNAM_TYPE_ONION;
    memset(entry.reg_txid, 0x63, sizeof(entry.reg_txid));
    memset(entry.last_update_txid, 0x63, sizeof(entry.last_update_txid));
    entry.reg_height = 1;
    entry.expiry_height = 100;
    bool ok = node_db_open(&ndb, ":memory:") && db_znam_save(&ndb, &entry) &&
              api_test_save_model_block(&ndb, 1, 0x63);
    bool network = api_test_init_connman_peer(&cm, &addr, &peer, 0);
    cm.params = chain_params_get();
    cm.manager.default_port = 8033;
    ok &= network && cm.params != NULL && peer &&
          lookup_onion(entry.target_value, &peer->addr.svc, 8033);
    rpc_msg_set_state(&ndb, &cm);
    if (ok) {
        peer->id = 7;
        ok = msg_send_size_case(cmd, named, &ndb, peer, length, multibyte);
    }
    rpc_msg_set_state(NULL, NULL);
    rpc_net_set_connman(NULL);
    net_manager_free(&cm.manager);
    node_db_close(&ndb);
    return ok;
}

int api_msg_send_size_focused_tests(void)
{
    static const clock_iface_t clock = {
        .now_monotonic_ns = msg_size_clock, .now_wall_ms = msg_size_clock
    };
    const clock_iface_t *saved_clock = clock_default();
    clock_set_default(&clock);
    struct rpc_table table;
    rpc_table_init(&table);
    register_msg_rpc_commands(&table);
    const char *names[] = {"msg_send", "msg_send_named"};
    size_t cap = sizeof(((struct zmsg_message *)0)->body);
    const size_t lengths[] = {cap - 1, cap, cap + 1, cap, cap - 1};
    bool ok = true;
    for (size_t actor = 0; actor < 2; actor++) {
        const struct rpc_command *cmd = rpc_table_find(&table, names[actor]);
        if (!cmd) { ok = false; break; }
        for (size_t i = 0; i < 5; i++) {
            bool passed = msg_send_size_fixture(cmd, actor == 1,
                                                lengths[i], i >= 3);
            printf("api: %s body bytes=%zu multibyte=%d... %s\n",
                   names[actor], lengths[i], i >= 3, passed ? "OK" : "FAIL");
            ok &= passed;
        }
    }
    clock_set_default(saved_clock);
    return ok ? 0 : 1;
}

/* Seed one inbound inbox row. Fields satisfy db_zmsg_validate; ids are
 * unique per index (zmsg_compute_id would also do — the store dedups on
 * them either way). */
static bool seed_inbox_row(struct node_db *ndb, int i, bool read)
{
    struct zmsg_message m;
    memset(&m, 0, sizeof(m));
    m.direction = ZMSG_INBOUND;
    m.channel = ZMSG_CHANNEL_P2P;
    m.timestamp = 1700000000 + i;
    snprintf(m.sender, sizeof(m.sender), "peer%03d", i);
    snprintf(m.recipient, sizeof(m.recipient), "self");
    snprintf(m.body, sizeof(m.body), "inbox probe %03d", i);
    memset(m.msg_id, (uint8_t)(i + 1), sizeof(m.msg_id));
    m.read = read;
    return db_zmsg_save(ndb, &m);
}

/* Fault seam payload: the count step dies, the list step does not. */
static int zmsg_count_step_interrupted(void *stmt)
{
    (void)stmt;
    return SQLITE_INTERRUPT;
}

/* Call the registered exact-window inbox RPC with one bool arg. */
static bool call_msg_inbox_index_arg(bool unread_only, bool use_bool,
                                    struct json_value *result)
{
    struct rpc_table t;
    rpc_table_init(&t);
    register_msg_rpc_commands(&t);
    const struct rpc_command *cmd = rpc_table_find(&t, "msg_inbox_index");
    if (!cmd)
        return false;
    struct json_value params = {0}, arg = {0};
    json_set_array(&params);
    if (use_bool) {
        json_set_bool(&arg, unread_only);
        json_push_back(&params, &arg);
    } else if (unread_only) {
        json_set_int(&arg, 1);
        json_push_back(&params, &arg);
    }
    json_free(&arg);
    bool ok = cmd->actor(&params, false, result);
    json_free(&params);
    return ok;
}

static bool call_msg_inbox_index(bool unread_only, struct json_value *result)
{
    return call_msg_inbox_index_arg(unread_only, false, result);
}

static int message_peer_id_type_report(void)
{
    struct rpc_table table;
    struct json_value params = {0}, arg = {0}, result = {0};
    rpc_table_init(&table);
    register_msg_rpc_commands(&table);
    const struct rpc_command *cmd = rpc_table_find(&table, "msg_send");
    rpc_msg_set_state(NULL, NULL);
    json_set_array(&params);
    json_set_real(&arg, 7.5);
    bool ready = json_push_back(&params, &arg);
    json_set_str(&arg, "peer id validation");
    ready &= json_push_back(&params, &arg);
    bool ok = ready && cmd && !cmd->actor(&params, false, &result) &&
              strcmp(json_get_str(&result), "Peer ID must be an integer") == 0;
    json_free(&params);
    json_free(&arg);
    json_free(&result);
    printf("api: noninteger message peer ID refused... %s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static bool message_inbox_json_fault(bool indexed)
{
    struct json_value result = {0};
    zcl_alloc_fault_fail_next("json_set_str");
    bool called = indexed ? api_msg_inbox_index(&result) : api_msg_inbox(&result);
    zcl_alloc_fault_clear();
    bool ok = !called && result.type == JSON_STR &&
              strstr(json_get_str(&result), "JSON construction failed") != NULL;
    json_free(&result);
    return ok;
}

/* Read messages/shown/total out of an inbox result. */
static bool inbox_counts(const struct json_value *root, int *shown,
                         int *total, size_t *rows)
{
    const struct json_value *messages = json_get(root, "messages");
    if (!messages || messages->type != JSON_ARR)
        return false;
    *rows = json_size(messages);
    const struct json_value *shown_v = json_get(root, "shown");
    const struct json_value *total_v = json_get(root, "total");
    *shown = shown_v ? (int)json_get_int(shown_v) : -1;
    *total = total_v ? (int)json_get_int(total_v) : -1;
    return true;
}

static bool named_message_sent(struct node_db *ndb,
                               const struct json_value *result, int before)
{
    const char *onion =
        "kfs4ogq3dtwseahgzz2grizug2wiwey2jhxmmnjeuqh64rs7fkl666qd.onion";
    const char *status = json_get_str(json_get(result, "status"));
    const char *resolved_name = json_get_str(json_get(result, "resolved_name"));
    const char *resolved_to = json_get_str(json_get(result, "resolved_to"));
    char recipient[256];
    snprintf(recipient, sizeof(recipient), "alice (%s)", onion);
    struct zmsg_message row = {0};
    return status && strcmp(status, "sent") == 0 &&
           resolved_name && strcmp(resolved_name, "alice") == 0 &&
           resolved_to && strcmp(resolved_to, onion) == 0 &&
           json_get_int(json_get(result, "resolution_height")) == 1 &&
           json_get_int(json_get(result, "confirmations")) == 1 &&
           zmsg_store_count() == before + 1 && db_zmsg_count(ndb, false) == 1 &&
           db_zmsg_list(ndb, &row, 1, false) == 1 &&
           strcmp(row.body, "hello") == 0 &&
           strcmp(row.recipient, recipient) == 0;
}

struct named_delivery_fixture {
    struct node_db ndb;
    struct connman cm;
    struct net_address addr;
    struct p2p_node *peer;
    struct znam_entry entry;
    struct json_value params, arg, result;
    struct rpc_table table;
    const struct rpc_command *cmd;
};

static bool named_delivery_open(struct named_delivery_fixture *f)
{
    memset(f, 0, sizeof(*f));
    rpc_table_init(&f->table);
    register_msg_rpc_commands(&f->table);
    f->cmd = rpc_table_find(&f->table, "msg_send_named");
    snprintf(f->entry.name, sizeof(f->entry.name), "alice");
    snprintf(f->entry.owner_address, sizeof(f->entry.owner_address), "fixture-owner");
    f->entry.target_type = ZNAM_TYPE_ONION;
    snprintf(f->entry.target_value, sizeof(f->entry.target_value),
             "kfs4ogq3dtwseahgzz2grizug2wiwey2jhxmmnjeuqh64rs7fkl666qd.onion");
    memset(f->entry.reg_txid, 0x43, sizeof(f->entry.reg_txid));
    memset(f->entry.last_update_txid, 0x43, sizeof(f->entry.last_update_txid));
    f->entry.reg_height = 1;
    f->entry.expiry_height = 100;
    bool ready = node_db_open(&f->ndb, ":memory:") &&
                 db_znam_save(&f->ndb, &f->entry) &&
                 api_test_save_model_block(&f->ndb, 1, 0x43);
    ready &= api_test_init_connman_peer(&f->cm, &f->addr, &f->peer, 0) &&
             f->peer && lookup_onion(f->entry.target_value, &f->peer->addr.svc, 8033);
    f->cm.params = chain_params_get();
    f->cm.manager.default_port = 8033;
    return ready && f->cm.params && f->cmd;
}

static bool named_delivery_args(struct named_delivery_fixture *f)
{
    json_set_array(&f->params);
    json_set_str(&f->arg, "@alice.zcl");
    bool ok = json_push_back(&f->params, &f->arg);
    json_set_str(&f->arg, "hello");
    return ok && json_push_back(&f->params, &f->arg);
}

static bool named_delivery_query_result(struct named_delivery_fixture *f,
                                        bool called, int before, size_t sent)
{
    const char *error = json_get_str(&f->result);
    return !called && f->result.type == JSON_STR && error &&
           strstr(error, "Message sent but local message save failed") &&
           f->peer->send_size > sent && zmsg_store_count() == before &&
           db_zmsg_count(&f->ndb, false) == 0;
}

static void named_delivery_close(struct named_delivery_fixture *f)
{
    json_free(&f->result);
    json_free(&f->arg);
    json_free(&f->params);
    rpc_msg_set_state(NULL, NULL);
    rpc_net_set_connman(NULL);
    net_manager_free(&f->cm.manager);
    node_db_close(&f->ndb);
}

static bool named_message_save_test(bool query_only)
{
    struct named_delivery_fixture f;
    bool ready = named_delivery_open(&f) && named_delivery_args(&f);
    if (ready && query_only)
        ready = sqlite3_exec(f.ndb.db, "PRAGMA query_only=ON", NULL, NULL,
                             NULL) == SQLITE_OK;
    int before = zmsg_store_count();
    size_t sent = f.peer ? f.peer->send_size : 0;
    rpc_msg_set_state(&f.ndb, &f.cm);
    bool called = ready && f.cmd && f.cmd->actor(&f.params, false, &f.result);
    bool ok = ready && f.cmd && f.peer;
    if (query_only)
        ok = ok && named_delivery_query_result(&f, called, before, sent);
    else
        ok = ok && called && f.peer->send_size > sent &&
             named_message_sent(&f.ndb, &f.result, before);
    named_delivery_close(&f);
    return ok;
}

static int named_message_save_report(bool query_only)
{
    printf("api: named message %s... ", query_only ?
           "reports sent message whose local save failed" :
           "sends and stores one durable local copy");
    bool ok = named_message_save_test(query_only);
    printf("%s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static bool named_seed(struct node_db *ndb, const char *name, uint8_t type,
                       const char *value, int32_t expiry)
{
    struct znam_entry entry = {0};
    snprintf(entry.name, sizeof(entry.name), "%s", name);
    snprintf(entry.owner_address, sizeof(entry.owner_address), "owner");
    entry.target_type = type;
    snprintf(entry.target_value, sizeof(entry.target_value), "%s", value);
    memset(entry.reg_txid, 0x44, sizeof(entry.reg_txid));
    memset(entry.last_update_txid, 0x44, sizeof(entry.last_update_txid));
    entry.reg_height = 1;
    entry.expiry_height = expiry;
    return db_znam_save(ndb, &entry);
}

static bool named_rpc_refusal(const struct rpc_command *cmd,
                              struct node_db *ndb, const char *name,
                              const char *expected, int cached)
{
    struct json_value params = {0}, arg = {0}, result = {0};
    json_set_array(&params);
    json_set_str(&arg, name);
    bool ok = json_push_back(&params, &arg);
    json_set_str(&arg, "must not send");
    ok &= json_push_back(&params, &arg);
    bool called = ok && cmd->actor(&params, false, &result);
    const char *error = json_get_str(&result);
    ok &= !called && result.type == JSON_STR && error &&
          strncmp(error, expected, strlen(expected)) == 0;
    ok &= zmsg_store_count() == cached && db_zmsg_count(ndb, false) == 0;
    json_free(&result);
    json_free(&arg);
    json_free(&params);
    return ok;
}

static int named_message_fail_closed_report(void)
{
    struct node_db ndb = {0};
    struct rpc_table table;
    rpc_table_init(&table);
    register_msg_rpc_commands(&table);
    const struct rpc_command *cmd = rpc_table_find(&table, "msg_send_named");
    const char *onion =
        "kfs4ogq3dtwseahgzz2grizug2wiwey2jhxmmnjeuqh64rs7fkl666qd.onion";
    const char *other =
        "motlbjlm5gwxnvjn52d2kz4xijsuli5qm2h263zbqqxhcvtnrejqqead.onion";
    bool ok = node_db_open(&ndb, ":memory:") &&
              api_test_save_model_block(&ndb, 100, 0x44) && cmd;
    ok &= named_seed(&ndb, "expired", ZNAM_TYPE_ZADDR, "zs1Expired", 100);
    ok &= named_seed(&ndb, "revoked", ZNAM_TYPE_ONION, onion, 101);
    ok &= named_seed(&ndb, "ambiguous", ZNAM_TYPE_ONION, onion, 101);
    ok &= db_znam_addr_save(&ndb, "ambiguous", ZNAM_TYPE_ONION, other);
    ok &= sqlite3_exec(ndb.db,
        "UPDATE znam_names SET target_type=0,target_value='' "
        "WHERE name='revoked'", NULL, NULL, NULL) == SQLITE_OK;
    rpc_msg_set_state(&ndb, NULL);
    int cached = zmsg_store_count();
    ok &= named_rpc_refusal(cmd, &ndb, "missing", "NAME_ABSENT", cached);
    ok &= named_rpc_refusal(cmd, &ndb, "expired", "NAME_EXPIRED", cached);
    ok &= named_rpc_refusal(cmd, &ndb, "revoked", "NAME_REVOKED", cached);
    ok &= named_rpc_refusal(cmd, &ndb, "ambiguous", "NAME_AMBIGUOUS", cached);
    rpc_msg_set_state(NULL, NULL);
    node_db_close(&ndb);
    printf("api: named messaging rejects unsafe names without storing... %s\n",
           ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static bool message_read_result(bool called, const struct json_value *result,
                                const char *hex, bool query_only)
{
    if (query_only) {
        const char *error = json_get_str(result);
        return !called && result->type == JSON_STR && error &&
               strstr(error, hex) && strstr(error, "persistent read mark failed") &&
               strstr(error, "restore a writable message store before retrying") &&
               json_get(result, "status") == NULL;
    }
    const char *id = json_get_str(json_get(result, "msg_id"));
    const char *status = json_get_str(json_get(result, "status"));
    return called && result->type == JSON_OBJ && id && status &&
           strcmp(id, hex) == 0 && strcmp(status, "read") == 0;
}

static int message_read_report(bool query_only)
{
    const char *hex =
        "4242424242424242424242424242424242424242424242424242424242424242";
    struct node_db ndb = {0};
    struct rpc_table table;
    struct json_value params = {0}, arg = {0}, result = {0};
    rpc_table_init(&table);
    register_msg_rpc_commands(&table);
    const struct rpc_command *cmd = rpc_table_find(&table, "msg_read");
    /* Index 65 seeds an unread row whose 32 ID bytes are all 0x42. */
    bool ready = node_db_open(&ndb, ":memory:") && seed_inbox_row(&ndb, 65, false);
    struct zmsg_message cached = {0};
    ready = ready && db_zmsg_list(&ndb, &cached, 1, false) == 1;
    /* The failed durable mark must leave the delivery cache unread too. */
    (void)zmsg_store_add(&cached);
    int unread_before = zmsg_store_count_unread();
    json_set_array(&params);
    json_set_str(&arg, hex);
    ready = ready && json_push_back(&params, &arg);
    if (ready && query_only)
        ready = sqlite3_exec(ndb.db, "PRAGMA query_only=ON", NULL, NULL,
                             NULL) == SQLITE_OK;
    rpc_msg_set_state(&ndb, NULL);
    bool called = ready && cmd && cmd->actor(&params, false, &result);
    bool ok = ready && cmd;
    ok &= message_read_result(called, &result, hex, query_only);
    struct zmsg_message row = {0};
    ok &= db_zmsg_list(&ndb, &row, 1, false) == 1;
    ok &= row.read == !query_only;
    ok &= zmsg_store_count_unread() == unread_before - (int)!query_only;
    uint8_t expected_id[32];
    memset(expected_id, 0x42, sizeof(expected_id));
    ok &= memcmp(row.msg_id, expected_id, sizeof(expected_id)) == 0;
    json_free(&result);
    json_free(&arg);
    json_free(&params);
    rpc_msg_set_state(NULL, NULL);
    node_db_close(&ndb);
    printf("api: message read %s... %s\n", query_only ?
           "refuses failed persistent mark" : "marks durable row read",
           ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static bool message_unterminated_fields(struct node_db *ndb,
                                         const struct zmsg_message *original)
{
    struct zmsg_message row;
    struct ar_errors errors;
    bool ok = true;
    for (int field = 0; field < 3; field++) {
        row = *original;
        if (field == 0) memset(row.sender, 's', sizeof(row.sender));
        if (field == 1) memset(row.recipient, 'r', sizeof(row.recipient));
        if (field == 2) memset(row.body, 'b', sizeof(row.body));
        ok &= !db_zmsg_validate(&row, &errors) && !db_zmsg_save(ndb, &row);
    }
    return ok;
}

static bool message_duplicate_preserved(struct node_db *ndb,
                                         const struct zmsg_message *original)
{
    struct zmsg_message row = *original;
    /* A replay must preserve the first durable row, including its read mark. */
    bool ok = db_zmsg_mark_read(ndb, original->msg_id);
    snprintf(row.body, sizeof(row.body), "replacement must not win");
    ok &= db_zmsg_save(ndb, &row) && db_zmsg_count(ndb, false) == 1;
    ok &= db_zmsg_list(ndb, &row, 1, false) == 1 && row.read &&
          strcmp(row.body, original->body) == 0;
    return ok;
}

static bool message_missing_read(struct node_db *ndb,
                                  const struct zmsg_message *original,
                                  bool cache_only)
{
    uint8_t absent[32];
    memset(absent, cache_only ? 0xe3 : 0xe4, sizeof(absent));
    bool ok = !db_zmsg_mark_read(ndb, absent);
    struct zmsg_message row = *original;
    memcpy(row.msg_id, absent, sizeof(absent));
    if (cache_only) ok &= zmsg_store_add(&row);
    int unread = zmsg_store_count_unread();
    struct rpc_table table;
    struct json_value params = {0}, arg = {0}, result = {0};
    rpc_table_init(&table);
    register_msg_rpc_commands(&table);
    const struct rpc_command *read = rpc_table_find(&table, "msg_read");
    json_set_array(&params);
    json_set_str(&arg, cache_only ?
        "e3e3e3e3e3e3e3e3" "e3e3e3e3e3e3e3e3"
        "e3e3e3e3e3e3e3e3" "e3e3e3e3e3e3e3e3" :
        "e4e4e4e4e4e4e4e4" "e4e4e4e4e4e4e4e4"
        "e4e4e4e4e4e4e4e4" "e4e4e4e4e4e4e4e4");
    ok &= json_push_back(&params, &arg);
    rpc_msg_set_state(ndb, NULL);
    bool called = read && read->actor(&params, false, &result);
    ok &= read && called == cache_only;
    ok &= result.type == (cache_only ? JSON_OBJ : JSON_STR);
    ok &= zmsg_store_count_unread() == unread - (cache_only ? 1 : 0);
    rpc_msg_set_state(NULL, NULL);
    json_free(&params);
    json_free(&arg);
    json_free(&result);
    return ok;
}

static bool message_malformed_rows(struct node_db *ndb,
                                    const struct zmsg_message *original)
{
    struct zmsg_message rows[2];
    bool ok = true;
    /* SQLite TEXT containing embedded NUL or excess bytes is not a valid row. */
    const char *bad[] = {
        "UPDATE zmsg_messages SET sender=CAST(x'610062' AS TEXT) WHERE timestamp=1700000019",
        "UPDATE zmsg_messages SET recipient=CAST(x'610062' AS TEXT) WHERE timestamp=1700000019",
        "UPDATE zmsg_messages SET body=CAST(x'610062' AS TEXT) WHERE timestamp=1700000019",
        "UPDATE zmsg_messages SET sender=printf('%05000d',0) WHERE timestamp=1700000019",
        "UPDATE zmsg_messages SET recipient=printf('%05000d',0) WHERE timestamp=1700000019",
        "UPDATE zmsg_messages SET body=printf('%05000d',0) WHERE timestamp=1700000019"
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        ok &= seed_inbox_row(ndb, 18, false);
        ok &= sqlite3_exec(ndb->db, bad[i], NULL, NULL, NULL) == SQLITE_OK;
        ok &= db_zmsg_list(ndb, rows, 2, false) == 1;
        ok &= strcmp(rows[0].sender, "peer018") == 0;
        ok &= sqlite3_exec(ndb->db, "DELETE FROM zmsg_messages", NULL, NULL, NULL) == SQLITE_OK;
        ok &= db_zmsg_save(ndb, original);
    }
    return ok;
}

static int message_sql_interrupt(void *ctx)
{
    (void)ctx;
    return 1;
}

static bool message_list_sql_errors(struct node_db *ndb)
{
    struct zmsg_message row;
    sqlite3_progress_handler(ndb->db, 1, message_sql_interrupt, NULL);
    bool ok = db_zmsg_list(ndb, &row, 1, false) == -1;
    sqlite3_progress_handler(ndb->db, 0, NULL, NULL);
    ok &= sqlite3_exec(ndb->db, "DROP TABLE zmsg_messages", NULL, NULL, NULL) == SQLITE_OK;
    ok &= db_zmsg_list(ndb, &row, 1, false) == -1;
    return ok;
}

static int message_model_boundaries_report(void)
{
    struct node_db ndb = {0};
    struct zmsg_message original = {0}, row;
    bool ok = node_db_open(&ndb, ":memory:") && seed_inbox_row(&ndb, 19, false);
    ok &= db_zmsg_list(&ndb, &original, 1, false) == 1;
    ok &= db_zmsg_list(&ndb, &row, (size_t)INT_MAX + 1, false) == -1;
    ok &= message_unterminated_fields(&ndb, &original);
    ok &= message_duplicate_preserved(&ndb, &original);
    ok &= message_missing_read(&ndb, &original, false);
    ok &= message_missing_read(&ndb, &original, true);
    ok &= message_malformed_rows(&ndb, &original);
    ok &= message_list_sql_errors(&ndb);
    node_db_close(&ndb);
    printf("api: message model bounds and durable replay... %s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static int message_p2p_refusal_report(void)
{
    struct node_db ndb = {0};
    struct connman cm = {0};
    struct net_address addr;
    struct p2p_node *peer = NULL;
    struct rpc_table table;
    struct json_value params = {0}, arg = {0}, result = {0};
    rpc_table_init(&table);
    register_msg_rpc_commands(&table);
    const struct rpc_command *cmd = rpc_table_find(&table, "msg_send");
    bool ready = node_db_open(&ndb, ":memory:");
    ready &= api_test_init_connman_peer(&cm, &addr, &peer, 0);
    cm.params = chain_params_get();
    ready &= cmd && peer && cm.params;
    json_set_array(&params);
    json_set_int(&arg, 7);
    ready &= json_push_back(&params, &arg);
    json_set_str(&arg, "queue refusal fixture");
    ready &= json_push_back(&params, &arg);
    int before = zmsg_store_count();
    rpc_msg_set_state(&ndb, &cm);
    if (ready) {
        peer->id = 7;
        peer->send_size = net_send_peer_bytes_hard_cap();
    }
    bool called = ready && cmd->actor(&params, false, &result);
    bool ok = ready && !called && result.type == JSON_STR &&
              zmsg_store_count() == before && db_zmsg_count(&ndb, false) == 0;
    if (peer) peer->send_size = 0;
    rpc_msg_set_state(NULL, NULL);
    rpc_net_set_connman(NULL);
    net_manager_free(&cm.manager);
    node_db_close(&ndb);
    json_free(&params);
    json_free(&arg);
    json_free(&result);
    printf("api: refused p2p queue leaves no local message... %s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static size_t inbox_route_response(bool ok, const char *path,
                                   uint8_t *resp, size_t cap,
                                   const char **body)
{
    size_t n = ok ? api_handle_request("GET", path, NULL, 0, resp, cap) : 0;
    resp[n < cap ? n : cap - 1] = '\0';
    *body = api_test_body(resp, n, cap);
    return n;
}

static bool fitting_inbox_empty_window(struct node_db *ndb,
                                       struct zmsg_message *model_rows,
                                       size_t *model_shown,
                                       int64_t *model_total)
{
    bool ok = node_db_open(ndb, ":memory:") && ndb->open;
    ok = ok && db_zmsg_inbox_window(
        ndb, model_rows, 2, false, model_shown, model_total) &&
        *model_shown == 0 && *model_total == 0;
    return ok;
}

static bool fitting_inbox_newest_senders(bool ok,
                                         const struct zmsg_message *rows)
{
    return ok &&
           strcmp(rows[0].sender, "peer002") == 0 &&
           strcmp(rows[1].sender, "peer001") == 0;
}

static bool fitting_inbox_seeded_window(bool ok, struct node_db *ndb,
                                        struct zmsg_message *model_rows,
                                        size_t *model_shown,
                                        int64_t *model_total)
{
    for (int i = 0; ok && i < 3; i++)
        ok = seed_inbox_row(ndb, i, false);
    ok = ok && db_zmsg_count(ndb, false) == 3;
    ok = ok && db_zmsg_inbox_window(
        ndb, model_rows, 2, false, model_shown, model_total) &&
        *model_shown == 2 && *model_total == 3;
    ok = fitting_inbox_newest_senders(ok, model_rows);
    ok = ok && db_zmsg_inbox_window(
        ndb, NULL, 0, false, model_shown, model_total) &&
        *model_shown == 0 && *model_total == 3;
    return ok;
}

static bool fitting_inbox_index_http(bool ok, uint8_t *resp, size_t cap,
                                     struct json_value *root,
                                     int *shown, int *total, size_t *rows)
{
    const char *body = NULL;
    size_t n = inbox_route_response(ok, "/api/messages/index", resp, cap,
                                    &body);
    json_init(root);
    ok = ok && n > 0 &&
         strstr((char *)resp, "HTTP/1.1 200 OK") != NULL &&
         body && json_read(root, body, strlen(body));
    *shown = -1;
    *total = -1;
    *rows = 0;
    ok = ok && inbox_counts(root, shown, total, rows);
    ok = ok && *rows == 3 && *shown == 3 && *total == 3;
    json_free(root);
    return ok;
}

static size_t fitting_inbox_v1_array(bool *ok, uint8_t *resp, size_t cap,
                                     struct json_value *root)
{
    const char *body = NULL;
    size_t n = inbox_route_response(*ok, "/api/messages", resp, cap, &body);
    json_init(root);
    *ok = *ok && n > 0 && body &&
          json_read(root, body, strlen(body)) &&
          root->type == JSON_ARR && json_size(root) == 3;
    json_free(root);
    return n;
}

static bool truncated_inbox_seed(struct node_db *ndb)
{
    bool ok = node_db_open(ndb, ":memory:") && ndb->open;
    /* Two more rows than the controller's 50-row window. */
    for (int i = 0; ok && i < 52; i++)
        ok = seed_inbox_row(ndb, i, false);
    return ok;
}

static bool truncated_inbox_window(bool ok, struct json_value *root,
                                   size_t *rows, int *shown, int *total)
{
    bool called = ok && call_msg_inbox_index(false, root);
    *shown = -1;
    *total = -1;
    *rows = 0;
    ok = called && inbox_counts(root, shown, total, rows);
    /* Newest first: the window keeps the tail of the seed range. */
    ok = ok && *rows == 50 && *shown == 50 && *total == 52;
    const struct json_value *messages =
        ok ? json_get(root, "messages") : NULL;
    const struct json_value *newest =
        messages ? json_at(messages, 0) : NULL;
    ok = ok && newest &&
         strcmp(json_get_str(json_get(newest, "sender")),
                "peer051") == 0;
    return ok;
}

static bool unread_filter_model(struct node_db *ndb)
{
    bool ok = node_db_open(ndb, ":memory:") && ndb->open;
    for (int i = 0; ok && i < 5; i++)
        ok = seed_inbox_row(ndb, i, i >= 3);   /* last two read */
    struct zmsg_message unread_rows[5];
    size_t unread_shown = 0;
    int64_t unread_total = 0;
    ok = ok && db_zmsg_inbox_window(
        ndb, unread_rows, 5, true, &unread_shown, &unread_total) &&
        unread_shown == 3 && unread_total == 3 &&
        strcmp(unread_rows[0].sender, "peer002") == 0;
    return ok;
}

static bool inbox_index_matches(bool ok, bool unread_only,
                                struct json_value *root,
                                size_t *rows, int *shown, int *total,
                                size_t want_rows, int want_shown,
                                int want_total)
{
    bool called = ok && call_msg_inbox_index(unread_only, root);
    ok = called && inbox_counts(root, shown, total, rows);
    ok = ok && *rows == want_rows && *shown == want_shown &&
         *total == want_total;
    json_free(root);
    return ok;
}

static bool unread_filter_rpc(bool ok, struct json_value *root,
                              size_t *rows, int *shown, int *total)
{
    *shown = -1;
    *total = -1;
    *rows = 0;
    ok = inbox_index_matches(ok, true, root, rows, shown, total, 3, 3, 3);
    ok = ok && call_msg_inbox_index_arg(true, true, root) &&
         inbox_counts(root, shown, total, rows) &&
         *rows == 3 && *shown == 3 && *total == 3;
    json_free(root);
    *root = (struct json_value){0};
    return inbox_index_matches(ok, false, root, rows, shown, total, 5, 5, 5);
}

static bool store_fallback_served_rows(size_t *rows, int *shown, int *total,
                                       int *before_unread)
{
    rpc_msg_set_state(NULL, NULL);
    int before_all = zmsg_store_count();
    *before_unread = zmsg_store_count_unread();

    struct zmsg_message m;
    memset(&m, 0, sizeof(m));
    m.direction = ZMSG_INBOUND;
    m.channel = ZMSG_CHANNEL_P2P;
    m.timestamp = 1700000100;
    snprintf(m.sender, sizeof(m.sender), "fallbackA");
    snprintf(m.recipient, sizeof(m.recipient), "self");
    snprintf(m.body, sizeof(m.body), "fallback probe A");
    memset(m.msg_id, 0x71, sizeof(m.msg_id));
    bool ok = zmsg_store_add(&m);
    memset(m.msg_id, 0x72, sizeof(m.msg_id));
    snprintf(m.sender, sizeof(m.sender), "fallbackB");
    snprintf(m.body, sizeof(m.body), "fallback probe B");
    ok = ok && zmsg_store_add(&m);

    struct json_value root = {0};
    bool called = ok && api_msg_inbox_index(&root);
    *shown = -1;
    *total = -1;
    *rows = 0;
    ok = called && inbox_counts(&root, shown, total, rows);
    ok = ok && *total == before_all + 2 &&
         *rows == (size_t)(50 < before_all + 2 ? 50 : before_all + 2) &&
         (int)*rows == *shown;
    json_free(&root);
    return ok;
}

static bool unreadable_snapshot_seed(struct node_db *seeded,
                                     int no_db, int closed)
{
    bool ok = no_db == -1 && closed == -1;
    ok = ok && node_db_open(seeded, ":memory:") && seeded->open;
    for (int i = 0; ok && i < 3; i++)
        ok = seed_inbox_row(seeded, i, false);
    return ok;
}

static bool unreadable_snapshot_fault(struct node_db *seeded)
{
    rpc_msg_set_state(seeded, NULL);
    db_zmsg_test_set_window_step(zmsg_count_step_interrupted);
    struct json_value root = {0};
    bool called = api_msg_inbox_index(&root);
    db_zmsg_test_set_window_step(NULL);
    bool ok = !called && root.type == JSON_STR &&
              strstr(json_get_str(&root), "unavailable") != NULL;
    json_free(&root);
    rpc_msg_set_state(NULL, NULL);

    /* The atomic model API never returns partial rows or stale
     * counters when its one statement is interrupted. */
    struct zmsg_message window[2];
    memset(window, 0xA5, sizeof(window));
    struct zmsg_message zero_window[2] = {0};
    size_t window_rows = 7;
    int64_t window_total = 7;
    db_zmsg_test_set_window_step(zmsg_count_step_interrupted);
    bool window_ok = db_zmsg_inbox_window(
        seeded, window, 2, false, &window_rows, &window_total);
    db_zmsg_test_set_window_step(NULL);
    ok = !window_ok && window_rows == 0 && window_total == 0 &&
         memcmp(window, zero_window, sizeof(window)) == 0;
    return ok;
}

int api_msg_routes_focused_tests(void)
{
    int failures = 0;

    failures += message_model_boundaries_report();
    failures += message_p2p_refusal_report();
    failures += message_peer_id_type_report();

    failures += named_message_save_report(true);
    failures += named_message_save_report(false);
    failures += named_message_fail_closed_report();
    failures += message_read_report(true);
    failures += message_read_report(false);

    /* ── Fitting inbox: the window holds everything ──────────────── */
    printf("api: /api/messages/index returns the inbox index object... ");
    {
        struct node_db ndb;
        memset(&ndb, 0, sizeof(ndb));
        struct zmsg_message model_rows[2];
        size_t model_shown = 99;
        int64_t model_total = -1;
        bool ok = fitting_inbox_empty_window(&ndb, model_rows, &model_shown,
                                             &model_total);
        ok = fitting_inbox_seeded_window(ok, &ndb, model_rows, &model_shown,
                                         &model_total);

        rpc_msg_set_state(&ndb, NULL);
        uint8_t resp[16384];
        struct json_value root;
        int shown = -1, total = -1;
        size_t rows = 0;
        ok = fitting_inbox_index_http(ok, resp, sizeof(resp), &root,
                                      &shown, &total, &rows);
        /* The established v1 route remains a bare array for callers that
         * predate the exact-window index contract. */
        size_t n = fitting_inbox_v1_array(&ok, resp, sizeof(resp), &root);
        ok = ok && message_inbox_json_fault(false) &&
             message_inbox_json_fault(true);
        rpc_msg_set_state(NULL, NULL);
        node_db_close(&ndb);
        if (ok) printf("OK\n");
        else { printf("FAIL (n=%zu rows=%zu shown=%d total=%d)\n",
                      n, rows, shown, total); failures++; }
    }

    /* ── Over-window: shown names the window, total names the inbox ── */
    printf("api: truncated inbox discloses shown vs total... ");
    {
        struct node_db ndb;
        memset(&ndb, 0, sizeof(ndb));
        bool ok = truncated_inbox_seed(&ndb);
        rpc_msg_set_state(&ndb, NULL);
        struct json_value root = {0};
        int shown = -1, total = -1;
        size_t rows = 0;
        ok = truncated_inbox_window(ok, &root, &rows, &shown, &total);
        json_free(&root);
        rpc_msg_set_state(NULL, NULL);
        node_db_close(&ndb);
        if (ok) printf("OK\n");
        else { printf("FAIL (rows=%zu shown=%d total=%d)\n",
                      rows, shown, total); failures++; }
    }

    /* ── Unread filter: totals follow the filter, not the window ──── */
    printf("api: msg_inbox_index totals track the unread filter... ");
    {
        struct node_db ndb;
        memset(&ndb, 0, sizeof(ndb));
        bool ok = unread_filter_model(&ndb);
        rpc_msg_set_state(&ndb, NULL);
        struct json_value root = {0};
        int shown = -1, total = -1;
        size_t rows = 0;
        ok = unread_filter_rpc(ok, &root, &rows, &shown, &total);
        rpc_msg_set_state(NULL, NULL);
        node_db_close(&ndb);
        if (ok) printf("OK\n");
        else { printf("FAIL (rows=%zu shown=%d total=%d)\n",
                      rows, shown, total); failures++; }
    }

    /* ── No db: the in-memory store answers and counts its own ────── */
    printf("api: store fallback counts the rows it serves... ");
    {
        int shown = -1, total = -1;
        size_t rows = 0;
        int before_unread = 0;
        bool ok = store_fallback_served_rows(&rows, &shown, &total,
                                             &before_unread);
        /* The unread view's total is the store's own unread count. */
        struct json_value root = {0};
        bool called = ok && call_msg_inbox_index(true, &root);
        ok = called && inbox_counts(&root, &shown, &total, &rows);
        ok = ok && total == before_unread + 2;
        json_free(&root);
        if (ok) printf("OK\n");
        else { printf("FAIL (rows=%zu shown=%d total=%d)\n",
                      rows, shown, total); failures++; }
    }

    /* ── Fail closed: an unreadable snapshot is never partial ────── */
    printf("api: unreadable inbox snapshot fails closed... ");
    {
        int no_db = db_zmsg_count(NULL, false);
        struct node_db ndb;
        memset(&ndb, 0, sizeof(ndb));
        ndb.db = NULL;
        ndb.open = false;
        int closed = db_zmsg_count(&ndb, false);
        /* End to end: the index refuses a statement fault instead of
         * returning rows with an invented or separately sampled total. */
        struct node_db seeded;
        memset(&seeded, 0, sizeof(seeded));
        bool ok = unreadable_snapshot_seed(&seeded, no_db, closed);
        if (ok)
            ok = unreadable_snapshot_fault(&seeded);
        node_db_close(&seeded);
        if (ok) printf("OK\n");
        else { printf("FAIL (no_db=%d closed=%d)\n", no_db, closed);
               failures++; }
    }

    return failures;
}
