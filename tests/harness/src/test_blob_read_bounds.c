/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "test/test_core.h"

#include "models/database.h"
#include "models/file_offer.h"
#include "models/swap_contract.h"
#include "models/znam.h"
#include "models/zmsg.h"

#include <sqlite3.h>
#include <stdio.h>
#include <string.h>

static bool exec_sql(sqlite3 *db, const char *sql)
{
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "test_blob_read_bounds sql failed: %s\n",
                err ? err : sqlite3_errmsg(db));
        sqlite3_free(err);
        return false;
    }
    return true;
}

static bool seed_blob_bounds_rows(sqlite3 *db, bool ok)
{
    ok = ok && exec_sql(db,
        "INSERT INTO file_offers"
        "(root_hash,filename,size_bytes,num_chunks,price_per_mb,"
        "z_addr,peer_ip,peer_port,last_seen,ttl)"
        " VALUES(X'aa','bad.dat',100,1,0,NULL,X'0102',8033,2,1)");
    ok = ok && exec_sql(db,
        "INSERT INTO file_offers"
        "(root_hash,filename,size_bytes,num_chunks,price_per_mb,"
        "z_addr,peer_ip,peer_port,last_seen,ttl)"
        " VALUES("
        "X'1111111111111111111111111111111111111111111111111111111111111111',"
        "'good.dat',100,1,0,"
        "X'22222222222222222222222222222222222222222222222222222222222222222222222222222222222222',"
        "X'33333333333333333333333333333333',8033,1,1)");
    ok = ok && exec_sql(db,
        "INSERT INTO zswp_contracts"
        "(swap_id,role,state,chain,secret_hash,secret,amount,locktime,"
        "my_address,counter_address,funding_txid,funding_vout,"
        "redeem_script,redeem_script_len,p2sh_address,created_at)"
        " VALUES('bad',0,0,0,X'aa',X'bb',1,960,"
        "'me','them',X'cc',0,X'deadbeef',64,'p2sh',2)");
    ok = ok && exec_sql(db,
        "INSERT INTO zswp_contracts"
        "(swap_id,role,state,chain,secret_hash,secret,amount,locktime,"
        "my_address,counter_address,funding_txid,funding_vout,"
        "redeem_script,redeem_script_len,p2sh_address,created_at)"
        " VALUES('good',0,0,0,"
        "X'4444444444444444444444444444444444444444444444444444444444444444',"
        "NULL,1,960,'me','them',"
        "X'5555555555555555555555555555555555555555555555555555555555555555',"
        "0,X'76a91488ac',5,'p2sh',1)");
    ok = ok && exec_sql(db,
        "INSERT INTO znam_names"
        "(name,owner_address,target_type,target_value,"
        "reg_txid,reg_height,last_update_txid)"
        " VALUES('bad','owner',1,'target',X'aa',2,X'bb')");
    ok = ok && exec_sql(db,
        "INSERT INTO znam_names"
        "(name,owner_address,target_type,target_value,"
        "reg_txid,reg_height,last_update_txid)"
        " VALUES('good','owner',1,'target',"
        "X'6666666666666666666666666666666666666666666666666666666666666666',"
        "1,"
        "X'7777777777777777777777777777777777777777777777777777777777777777')");
    ok = ok && exec_sql(db,
        "INSERT INTO zmsg_messages"
        "(msg_id,direction,channel,sender,recipient,body,"
        "timestamp,txid,read)"
        " VALUES(X'aa',0,1,'sender','recipient','body',2,X'bb',0)");
    ok = ok && exec_sql(db,
        "INSERT INTO zmsg_messages"
        "(msg_id,direction,channel,sender,recipient,body,"
        "timestamp,txid,read)"
        " VALUES("
        "X'8888888888888888888888888888888888888888888888888888888888888888',"
        "0,1,'sender','recipient','body',1,NULL,0)");
    return ok;
}

static bool check_swap_contract_rows(struct node_db *ndb, bool ok)
{
    struct swap_contract swap;
    memset(&swap, 0xff, sizeof(swap));
    ok = ok && !db_swap_find(ndb, "bad", &swap);
    struct swap_contract swaps[2];
    memset(swaps, 0xff, sizeof(swaps));
    int swap_count = ok ? db_swap_list(ndb, swaps, 2, -1) : 0;
    ok = ok && swap_count == 1;
    ok = ok && strcmp(swaps[0].swap_id, "good") == 0;
    return ok;
}

static bool check_znam_model_validation(void)
{
    struct ar_callbacks *names = db_znam_entry_callbacks();
    struct ar_callbacks *text = db_znam_text_callbacks();
    struct ar_callbacks *addr = db_znam_addr_callbacks();
    bool ok = names != text && text != addr && names != addr;
    ok &= names->n_after_save == 1 && text->n_after_save == 1 &&
          addr->n_after_save == 1;
    ok &= names->after_save[0] && text->after_save[0] && addr->after_save[0];
    ok &= names->after_save[0] != text->after_save[0] &&
          text->after_save[0] != addr->after_save[0] &&
          names->after_save[0] != addr->after_save[0];

    struct ar_errors errors;
    struct znam_entry e = {.owner_address = "owner", .target_value = "target",
                           .target_type = ZNAM_TYPE_BTC, .reg_txid = {1}};
    struct znam_text_record t = {.name = "name", .key = "k"};
    struct znam_addr_record a = {.name = "name", .coin_type = ZNAM_TYPE_BTC,
                                  .address = "address"};
    memset(e.name, 'n', sizeof(e.name));
    ok &= !db_znam_entry_validate(&e, &errors);
    memset(t.name, 'n', sizeof(t.name));
    ok &= !db_znam_text_validate(&t, &errors);
    memset(a.name, 'n', sizeof(a.name));
    ok &= !db_znam_addr_validate(&a, &errors);

    strcpy(t.name, "name");
    strcpy(a.name, "name");
    t.key[1] = 'k';
    t.key[0] = '\0';
    a.address[0] = '\0';
    ok &= !db_znam_text_validate(&t, &errors);
    ok &= !db_znam_addr_validate(&a, &errors);
    return ok;
}

static bool check_znam_failed_bind(struct node_db *ndb)
{
    char value[ZNAM_TEXT_VAL_MAX + 1];
    memset(value, 'v', sizeof(value) - 1);
    value[sizeof(value) - 1] = '\0';
    bool ok = db_znam_text_save(ndb, "name", "key", "original");
    int limit = sqlite3_limit(ndb->db, SQLITE_LIMIT_LENGTH, 100);
    ok &= !db_znam_text_save(ndb, "name", "key", value);
    ok &= db_znam_text_count(ndb, value) == -1;
    ok &= db_znam_addr_count(ndb, value) == -1;
    sqlite3_limit(ndb->db, SQLITE_LIMIT_LENGTH, limit);
    char got[16];
    ok &= db_znam_text_get(ndb, "name", "key", got, sizeof(got)) &&
          strcmp(got, "original") == 0;
    return ok;
}

static bool check_zmsg_save_validation(struct node_db *ndb)
{
    struct zmsg_message m = {.msg_id = {1}, .direction = ZMSG_INBOUND,
                             .channel = ZMSG_CHANNEL_P2P,
                             .sender = "sender", .recipient = "recipient",
                             .body = "body"};
    struct ar_errors errors;
    m.sender[0] = '\0';
    bool ok = !db_zmsg_validate(&m, &errors);
    m.sender[0] = 's';
    m.recipient[0] = '\0';
    ok &= !db_zmsg_validate(&m, &errors);
    m.recipient[0] = 'r';
    m.body[0] = '\0';
    ok &= !db_zmsg_validate(&m, &errors);
    memset(m.body, 'x', 256);
    m.body[256] = '\0';
    int count = db_zmsg_count(ndb, false);
    int limit = sqlite3_limit(ndb->db, SQLITE_LIMIT_LENGTH, 128);
    ok &= !db_zmsg_save(ndb, &m);
    sqlite3_limit(ndb->db, SQLITE_LIMIT_LENGTH, limit);
    ok &= count >= 0 && db_zmsg_count(ndb, false) == count;
    ok &= db_zmsg_save(ndb, &m) && db_zmsg_save(ndb, &m);
    return ok && db_zmsg_count(ndb, false) == count + 1;
}

static bool check_zmsg_scalar_widths(struct node_db *ndb)
{
    struct zmsg_message row;
    if (!exec_sql(ndb->db, "UPDATE zmsg_messages SET direction=4294967296"))
        return false;
    bool ok = db_zmsg_list(ndb, &row, 1, false) == 0;
    if (!exec_sql(ndb->db, "UPDATE zmsg_messages SET direction=0,channel=4294967297"))
        return false;
    ok &= db_zmsg_list(ndb, &row, 1, false) == 0;
    return ok && exec_sql(ndb->db, "UPDATE zmsg_messages SET channel=1,read=4294967296") &&
           db_zmsg_list(ndb, &row, 1, false) == 1 && row.read &&
           db_zmsg_list(ndb, &row, 1, true) == 0;
}

static bool check_zmsg_memo_ingest(struct node_db *ndb)
{
    uint8_t memo[ZMSG_MEMO_LEN], txid[32] = {0x23};
    uint8_t payload[] = {'a', 0, 'b'};
    int cached = zmsg_store_count();
    if (!zmsg_memo_encode(memo, payload, sizeof(payload), NULL)) return false;
    bool ok = !zmsg_ingest_onchain_note(NULL, memo, txid);
    if (!zmsg_memo_encode(memo, NULL, 0, NULL)) return false;
    ok &= !zmsg_ingest_onchain_note(NULL, memo, txid);
    ok &= zmsg_store_count() == cached;

    uint8_t full[ZMSG_MEMO_MAX_PAYLOAD];
    memset(full, 'p', sizeof(full));
    if (!zmsg_memo_encode(memo, full, sizeof(full), NULL)) return false;
    struct node_db closed = {0};
    ok &= !zmsg_ingest_onchain_note(&closed, memo, txid);
    ok &= zmsg_store_count() == cached;
    ok &= zmsg_ingest_onchain_note(ndb, memo, txid);
    struct zmsg_message row;
    return ok && db_zmsg_list(ndb, &row, 1, false) == 1 &&
           strlen(row.body) == sizeof(full) &&
           memcmp(row.body, full, sizeof(full)) == 0;
}

static int check_model_regressions(void)
{
    struct node_db ndb = {0};
    bool callbacks = check_znam_model_validation();
    if (!node_db_open(&ndb, ":memory:")) return 1;
    bool znam_bind = check_znam_failed_bind(&ndb);
    bool zmsg_save = check_zmsg_save_validation(&ndb);
    bool zmsg_width = zmsg_save && check_zmsg_scalar_widths(&ndb);
    bool zmsg_memo = check_zmsg_memo_ingest(&ndb);
    node_db_close(&ndb);
    if (callbacks && znam_bind && zmsg_save && zmsg_width && zmsg_memo)
        return 0;
    fprintf(stderr, "model checks: callbacks=%d znam_bind=%d zmsg_save=%d zmsg_width=%d zmsg_memo=%d\n",
            callbacks, znam_bind, zmsg_save, zmsg_width, zmsg_memo);
    return 1;
}

int test_blob_read_bounds(void)
{
    int failures = check_model_regressions();
    printf("blob_read_bounds: malformed fixed blobs fail closed via model APIs... ");
    {
        struct node_db ndb;
        memset(&ndb, 0, sizeof(ndb));
        bool ok = node_db_open(&ndb, ":memory:");

        ok = seed_blob_bounds_rows(ndb.db, ok);

        struct file_offer offers[2];
        memset(offers, 0xff, sizeof(offers));
        int offer_count = ok ? db_file_offer_list(&ndb, offers, 2) : 0;
        ok = ok && offer_count == 1;
        ok = ok && strcmp(offers[0].filename, "good.dat") == 0;
        ok = check_swap_contract_rows(&ndb, ok);
        struct znam_entry znams[2];
        memset(znams, 0xff, sizeof(znams));
        ok = ok && !db_znam_find(&ndb, "bad", &znams[0]);
        int znam_count = ok ? db_znam_list(&ndb, znams, 2) : 0;
        ok = ok && znam_count == 1;
        ok = ok && strcmp(znams[0].name, "good") == 0;
        struct zmsg_message msgs[2];
        memset(msgs, 0xff, sizeof(msgs));
        int msg_count = ok ? db_zmsg_list(&ndb, msgs, 2, false) : 0;
        ok = ok && msg_count == 1;
        ok = ok && strcmp(msgs[0].sender, "sender") == 0;

        node_db_close(&ndb);

        if (ok) {
            printf("OK\n");
        } else {
            printf("FAIL\n");
            failures++;
        }
    }

    return failures;
}
