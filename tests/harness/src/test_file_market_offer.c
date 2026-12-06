/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Seller offer plan/commit, idempotency, custody, and wire-roundtrip tests. */

#include "test/test_core.h"

#include "chain/chainparams.h"
#include "controllers/store_buyer_controller.h"
#include "crypto/sha3.h"
#include "json/json.h"
#include "rpc/server.h"
#include "services/store_buyer.h"
#include "models/database.h"
#include "models/file_offer.h"
#include "models/market_content.h"
#include "models/market_seller_key.h"
#include "net/file_market.h"
#include "platform/time_compat.h"
#include "sapling/sapling.h"
#include "services/file_market_content_service.h"
#include "services/file_market_offer_service.h"
#include "wallet/wallet_lock.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define OFFER_CHECK(label, condition) do {                          \
    printf("file_market offer: %s... ", (label));                   \
    if (condition) printf("OK\n");                                  \
    else { printf("FAIL\n"); failures++; }                          \
} while (0)

struct offer_fixture {
    bool endpoint_ok;
    bool payee_ok;
    bool announce_ok;
    bool onion_ok;
    int announcements;
    uint8_t onion_pubkey[32];
    uint8_t wire[FILE_MARKET_OFFER_WIRE_BYTES_MAX];
    size_t wire_len;
};

static bool offer_write_file(const char *path, const uint8_t *data,
                             size_t size)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    size_t done = 0;
    while (done < size) {
        ssize_t wrote = write(fd, data + done, size - done);
        if (wrote < 0 && errno == EINTR)
            continue;
        if (wrote <= 0) {
            close(fd);
            return false;
        }
        done += (size_t)wrote;
    }
    return close(fd) == 0;
}

static struct zcl_result offer_endpoint(void *opaque, uint8_t peer_ip[16],
                                        uint16_t *peer_port)
{
    struct offer_fixture *f = opaque;
    if (!f || !f->endpoint_ok)
        return ZCL_ERR(-1, "fixture endpoint unavailable");
    memset(peer_ip, 0, 16);
    peer_ip[15] = 1;
    *peer_port = 18034;
    return ZCL_OK;
}

static struct zcl_result offer_payee(void *opaque, uint8_t z_addr_out[43])
{
    struct offer_fixture *f = opaque;
    struct jub_point payment_key;
    if (!f || !f->payee_ok)
        return ZCL_ERR(-1, "fixture payee unavailable");
    for (uint8_t d = 1; ; d++) {
        memset(z_addr_out, 0, 43);
        z_addr_out[0] = d;
        if (sapling_diversifier_to_gd(&payment_key, z_addr_out))
            break;
        if (d == UINT8_MAX)
            return ZCL_ERR(-2, "fixture diversifier exhausted");
    }
    jub_to_bytes(z_addr_out + 11, &payment_key);
    return ZCL_OK;
}

static struct zcl_result offer_onion_endpoint(void *opaque,
                                              uint8_t onion_pubkey_out[32])
{
    struct offer_fixture *f = opaque;
    if (!f || !f->onion_ok)
        return ZCL_ERR(-1, "fixture onion endpoint unavailable");
    memcpy(onion_pubkey_out, f->onion_pubkey, 32);
    return ZCL_OK;
}

static bool offer_announce(void *opaque, const uint8_t *wire, size_t wire_len)
{
    struct offer_fixture *f = opaque;
    if (!f || !f->announce_ok || wire_len > sizeof(f->wire))
        return false;
    memcpy(f->wire, wire, wire_len);
    f->wire_len = wire_len;
    f->announcements++;
    return true;
}

static void offer_runtime(struct market_offer_runtime *rt,
                          struct node_db *ndb, struct offer_fixture *f,
                          const uint8_t genesis[32], int64_t now_unix)
{
    memset(rt, 0, sizeof(*rt));
    rt->node_db = ndb;
    rt->endpoint = offer_endpoint;
    rt->endpoint_ctx = f;
    rt->payee = offer_payee;
    rt->payee_ctx = f;
    rt->announce = offer_announce;
    rt->announce_ctx = f;
    rt->onion_endpoint = offer_onion_endpoint;
    rt->onion_endpoint_ctx = f;
    rt->prefer_onion = false;
    memcpy(rt->network_genesis, genesis, 32);
    rt->now_unix = now_unix;
}

static bool offer_write_content_fixtures(const char *filepath,
                                        const char *second_path,
                                        const uint8_t *payload,
                                        size_t payload_size)
{
    return offer_write_file(filepath, payload, payload_size) &&
        offer_write_file(second_path, payload, payload_size - 1);
}

static bool offer_open_wallet_database(bool files_ready,
                                      const struct chain_params *params,
                                      struct node_db *ndb,
                                      const char *dbpath)
{
    return files_ready && params && node_db_open(ndb, dbpath) &&
        wallet_lock_unlock(NULL, NULL, "market-offer-test").ok;
}

static bool offer_plan_matches(const struct zcl_result *r,
                              const struct market_offer_view *plan,
                              const uint8_t expected_root[32],
                              size_t payload_size, int64_t now,
                              const struct offer_fixture *fixture)
{
    return r->ok && memcmp(plan->root_hash, expected_root, 32) == 0 &&
        plan->size_bytes == payload_size && plan->num_chunks == 1 &&
        plan->price_per_mb == 1200 && plan->total_zat > 0 &&
        strcmp(plan->filename, "offer.bin") == 0 &&
        plan->expires_unix == now + FILE_MARKET_OFFER_MAX_LIFETIME_SECS &&
        !plan->idempotent_replay && !plan->announced &&
        fixture->announcements == 0;
}

static bool offer_refused_with_code(const struct zcl_result *r, int code)
{
    return !r->ok && r->code == code;
}

static bool offer_commit_sealed(const struct zcl_result *r,
                               struct node_db *ndb,
                               const struct market_offer_view *committed,
                               struct file_offer *persisted,
                               const uint8_t genesis[32], int64_t now,
                               const uint8_t expected_root[32])
{
    return r->ok &&
        db_file_offer_find_by_id(ndb, committed->offer_id, persisted) &&
        file_offer_auth_verify_at(persisted, genesis, now) ==
            FILE_OFFER_AUTH_OK &&
        memcmp(persisted->root_hash, expected_root, 32) == 0 &&
        persisted->price_per_mb == 1200;
}

static bool offer_commit_announced(bool persisted_ok,
                                  const struct market_offer_view *committed,
                                  const struct offer_fixture *fixture)
{
    return persisted_ok && committed->announced &&
        !committed->idempotent_replay && fixture->announcements == 1 &&
        fixture->wire_len == FILE_MARKET_OFFER_WIRE_BYTES;
}

static bool offer_served_payload(
    const struct zcl_result *load,
    const struct file_market_delivery_chunk *served,
    const uint8_t *payload, size_t payload_size)
{
    return load->ok && served->size == payload_size &&
        memcmp(served->data, payload, payload_size) == 0;
}

static bool offer_wire_roundtrip(enum file_offer_auth_error decoded_err,
                                const struct file_offer *decoded,
                                const struct market_offer_view *committed,
                                enum file_market_offer_ingest ingest,
                                const struct file_offer *ingested)
{
    return decoded_err == FILE_OFFER_AUTH_OK &&
        memcmp(decoded->offer_id, committed->offer_id, 32) == 0 &&
        decoded->price_per_mb == 1200 &&
        strcmp(decoded->filename, "offer.bin") == 0 &&
        (ingest == FILE_MARKET_INGEST_NEW ||
         ingest == FILE_MARKET_INGEST_DEDUP) &&
        memcmp(ingested->offer_id, committed->offer_id, 32) == 0;
}

static bool offer_live_replay(const struct zcl_result *r,
                             const struct market_offer_view *replayed,
                             const struct market_offer_view *committed,
                             const struct offer_fixture *fixture)
{
    return r->ok && replayed->idempotent_replay && !replayed->announced &&
        memcmp(replayed->offer_id, committed->offer_id, 32) == 0 &&
        fixture->announcements == 1;
}

static bool offer_restart_reuses_seller(
    const struct zcl_result *r,
    const struct market_offer_view *second_view,
    const struct market_offer_view *committed)
{
    return r->ok && !second_view->idempotent_replay &&
        memcmp(second_view->seller_pubkey, committed->seller_pubkey,
               32) == 0 &&
        memcmp(second_view->offer_id, committed->offer_id, 32) != 0;
}

static bool offer_fresh_endpoint_commit(
    const struct zcl_result *r, const struct market_offer_view *view,
    const struct market_offer_view *other, uint8_t endpoint_type,
    size_t wire_len, size_t expected_wire_len)
{
    return r->ok && !view->idempotent_replay &&
        view->endpoint_type == endpoint_type &&
        memcmp(view->offer_id, other->offer_id, 32) != 0 &&
        wire_len == expected_wire_len;
}

static bool offer_v2_wire_roundtrip(const struct offer_fixture *fixture,
                                   const struct market_offer_view *onion_view,
                                   const uint8_t genesis[32], int64_t now)
{
    struct file_offer v2_decoded;
    return file_offer_auth_decode(fixture->wire, fixture->wire_len,
                                  &v2_decoded) == FILE_OFFER_AUTH_OK &&
        v2_decoded.auth_version == FILE_MARKET_OFFER_VERSION_V2 &&
        v2_decoded.endpoint_type == FILE_MARKET_ENDPOINT_ONION &&
        memcmp(v2_decoded.onion_pubkey, fixture->onion_pubkey, 32) == 0 &&
        v2_decoded.peer_port == 0 &&
        memcmp(v2_decoded.offer_id, onion_view->offer_id, 32) == 0 &&
        file_offer_auth_verify_at(&v2_decoded, genesis, now) ==
            FILE_OFFER_AUTH_OK;
}

static bool offer_v2_persisted(struct node_db *ndb,
                              const struct market_offer_view *onion_view,
                              const struct offer_fixture *fixture)
{
    struct file_offer v2_persisted;
    return db_file_offer_find_by_id(ndb, onion_view->offer_id,
                                    &v2_persisted) &&
        v2_persisted.auth_version == FILE_MARKET_OFFER_VERSION_V2 &&
        v2_persisted.endpoint_type == FILE_MARKET_ENDPOINT_ONION &&
        memcmp(v2_persisted.onion_pubkey, fixture->onion_pubkey, 32) == 0;
}

static bool offer_v1_decodes_beside_v2(const struct file_offer *persisted)
{
    uint8_t v1_wire[FILE_MARKET_OFFER_WIRE_BYTES];
    struct file_offer v1_roundtrip;
    return file_offer_auth_encode(persisted, v1_wire) ==
            FILE_OFFER_AUTH_OK &&
        file_offer_auth_decode(v1_wire, sizeof(v1_wire), &v1_roundtrip) ==
            FILE_OFFER_AUTH_OK &&
        v1_roundtrip.auth_version == FILE_MARKET_OFFER_VERSION &&
        v1_roundtrip.endpoint_type == FILE_MARKET_ENDPOINT_CLEARNET &&
        memcmp(v1_roundtrip.offer_id, persisted->offer_id, 32) == 0;
}

/* The wire with its name field changed, decoded: one signed meaning has exactly
 * one encoding, so an honest offer's other forms are refused as FILENAME. */
static bool offer_name_patch_refused(const uint8_t *wire, size_t wire_len,
                                     size_t patch_at, uint8_t value,
                                     size_t len_at, uint8_t name_len)
{
    uint8_t copy[FILE_MARKET_OFFER_WIRE_BYTES_MAX];
    struct file_offer out;
    if (wire_len > sizeof(copy))
        return false;
    memcpy(copy, wire, wire_len);
    copy[patch_at] = value;
    copy[len_at] = name_len;
    memset(&out, 0xCC, sizeof(out));
    enum file_offer_auth_error error = file_offer_auth_decode(copy, wire_len, &out);
    static const struct file_offer zero;
    return error == FILE_OFFER_AUTH_ERR_FILENAME &&
        memcmp(&out, &zero, sizeof(out)) == 0;
}

static bool offer_name_field_canonical(const uint8_t *wire, size_t wire_len,
                                       size_t after_name,
                                       const char *name)
{
    size_t len = strlen(name);
    size_t at = wire_len - after_name - 255;
    if (wire[at - 1] != (uint8_t)len || memcmp(wire + at, name, len) != 0 ||
        len >= 254)
        return false;
    size_t len_at = at - 1;
    struct file_offer plain;
    return file_offer_auth_decode(wire, wire_len, &plain) == FILE_OFFER_AUTH_OK &&
        offer_name_patch_refused(wire, wire_len, at + len, 0xFF, len_at,
                                 (uint8_t)len) &&
        offer_name_patch_refused(wire, wire_len, at + 254, 0x01, len_at,
                                 (uint8_t)len) &&
        offer_name_patch_refused(wire, wire_len, at + len, 0, len_at,
                                 (uint8_t)(len + 1)) &&
        offer_name_patch_refused(wire, wire_len, at + 1, 0, len_at,
                                 (uint8_t)len);
}

/* A name that fills the field has no padding, and still decodes. */
static bool offer_full_name_decodes(const struct file_offer *persisted)
{
    uint8_t wire[FILE_MARKET_OFFER_WIRE_BYTES];
    struct file_offer offer = *persisted;
    struct file_offer out;
    memset(offer.filename, 'a', 255);
    offer.filename[255] = '\0';
    return file_offer_auth_encode(&offer, wire) == FILE_OFFER_AUTH_OK &&
        file_offer_auth_decode(wire, sizeof(wire), &out) == FILE_OFFER_AUTH_OK &&
        strlen(out.filename) == 255;
}

static bool offer_ingest_keeps_identity(enum file_market_offer_ingest ingest,
                                       const struct file_offer *ingested,
                                       const uint8_t offer_id[32])
{
    return (ingest == FILE_MARKET_INGEST_NEW ||
            ingest == FILE_MARKET_INGEST_DEDUP) &&
        memcmp(ingested->offer_id, offer_id, 32) == 0;
}

static bool offer_onion_replay(const struct zcl_result *r,
                              const struct market_offer_view *replay,
                              const struct market_offer_view *onion_view)
{
    return r->ok && replay->idempotent_replay &&
        memcmp(replay->offer_id, onion_view->offer_id, 32) == 0;
}

static bool offer_onion_outage_refused(const struct zcl_result *r,
                                      int announcements,
                                      int announcements_before)
{
    return !r->ok && r->code == -14 /* ONION_ENDPOINT_UNAVAILABLE */ &&
        announcements == announcements_before;
}

static int offer_timestamp_bounds_tests(
    const struct market_offer_runtime *runtime,
    const struct market_offer_request *request)
{
    int failures = 0;
    struct market_offer_runtime rt = *runtime;
    struct market_offer_view plan;
    rt.now_unix = INT64_MAX - FILE_MARKET_OFFER_MAX_LIFETIME_SECS;
    struct zcl_result r = file_market_offer_plan(&rt, request, &plan);
    OFFER_CHECK("largest safe timestamp expires exactly at INT64_MAX",
                r.ok && plan.expires_unix == INT64_MAX);
    rt.now_unix++;
    r = file_market_offer_plan(&rt, request, &plan);
    OFFER_CHECK("first overflowing expiry timestamp is refused",
                !r.ok && r.code == -1 &&
                strstr(r.message, "offer lifetime") != NULL);
    rt.now_unix = INT64_MAX;
    r = file_market_offer_plan(&rt, request, &plan);
    OFFER_CHECK("INT64_MAX observation time is refused",
                !r.ok && r.code == -1 &&
                strstr(r.message, "offer lifetime") != NULL);
    return failures;
}

/* storebuy_* id arguments must be JSON integers: a real (2.9), a string
 * ("7") or a missing/null id may never be coerced into some other id. */
static bool offer_storebuy_refuses_id(const struct rpc_table *table,
                                      const char *name,
                                      struct json_value *params)
{
    const struct rpc_command *command = rpc_table_find(table, name);
    struct json_value result = {0};
    bool called = command && command->actor &&
                  command->actor(params, false, &result);
    const char *code = json_get_str(json_get(&result, "code"));
    const char *detail = json_get_str(json_get(&result, "detail"));
    bool refused = called && !json_get_bool(json_get(&result, "ok")) &&
        strcmp(code, store_buyer_status_code(STORE_BUYER_ERR_ARGS)) == 0 &&
        strstr(detail, "must be an integer") != NULL;
    json_free(&result);
    return refused;
}

static int offer_storebuy_integer_id_tests(void)
{
    int failures = 0;
    struct rpc_table table;
    rpc_table_init(&table);
    register_store_buyer_rpc_commands(&table);
    rpc_store_buyer_set_state("/nonexistent-z23-storebuy-id-test");
    static const struct { const char *name; size_t id_at; size_t argc; } cmds[] = {
        { "storebuy_order", 0, 2 }, { "storebuy_remote_order", 1, 3 },
        { "storebuy_pay", 0, 2 }, { "storebuy_status", 0, 1 },
        { "storebuy_collect", 0, 1 },
    };
    for (size_t c = 0; c < sizeof(cmds) / sizeof(cmds[0]); c++) {
        for (int kind = 0; kind < 3; kind++) {
            struct json_value params = {0}, id = {0}, filler = {0};
            json_set_array(&params);
            json_set_str(&filler, "x");
            for (size_t i = 0; i < cmds[c].argc; i++) {
                if (i == cmds[c].id_at) {
                    if (kind == 0) json_set_real(&id, 2.9);
                    else if (kind == 1) json_set_str(&id, "7");
                    else json_set_real(&id, 1e30);
                    json_push_back(&params, &id);
                } else {
                    json_push_back(&params, &filler);
                }
            }
            char label[96];
            snprintf(label, sizeof(label), "%s refuses non-integer id (kind %d)",
                     cmds[c].name, kind);
            OFFER_CHECK(label,
                        offer_storebuy_refuses_id(&table, cmds[c].name, &params));
            json_free(&params);
            json_free(&id);
            json_free(&filler);
        }
    }
    rpc_store_buyer_set_state(NULL);
    return failures;
}

int file_market_offer_tests(void)
{
    int failures = 0;
    failures += offer_storebuy_integer_id_tests();
    enum { PAYLOAD_SIZE = 9001 };
    uint8_t payload[PAYLOAD_SIZE];
    for (size_t i = 0; i < sizeof(payload); i++)
        payload[i] = (uint8_t)(i * 31u + 7u);

    char dir[256], dbpath[320], filepath[320], second_path[320];
    test_make_tmpdir(dir, sizeof(dir), "file_market_offer", "origin");
    snprintf(dbpath, sizeof(dbpath), "%s/node.db", dir);
    snprintf(filepath, sizeof(filepath), "%s/offer.bin", dir);
    snprintf(second_path, sizeof(second_path), "%s/second.bin", dir);
    bool files_ready = offer_write_content_fixtures(filepath, second_path,
                                                    payload, sizeof(payload));
    OFFER_CHECK("private content fixtures written", files_ready);

    const struct chain_params *params = chain_params_get();
    struct node_db ndb;
    memset(&ndb, 0, sizeof(ndb));
    wallet_lock_reset_for_test();
    wallet_lock_note_encrypted_at_rest();
    bool ready = offer_open_wallet_database(files_ready, params, &ndb, dbpath);
    OFFER_CHECK("database and encrypted wallet fixture", ready);
    if (!ready) {
        if (ndb.open) node_db_close(&ndb);
        wallet_lock_reset_for_test();
        test_cleanup_tmpdir(dir);
        return failures;
    }

    const uint8_t *genesis = params->consensus.hashGenesisBlock.data;
    int64_t now = (int64_t)platform_time_wall_time_t();
    struct offer_fixture fixture;
    memset(&fixture, 0, sizeof(fixture));
    fixture.endpoint_ok = true;
    fixture.payee_ok = true;
    fixture.announce_ok = true;
    struct market_offer_runtime rt;
    offer_runtime(&rt, &ndb, &fixture, genesis, now);
    struct market_offer_request request;
    memset(&request, 0, sizeof(request));
    request.filepath = filepath;
    request.price_per_mb_zat = 1200;
    failures += offer_timestamp_bounds_tests(&rt, &request);

    struct market_offer_view plan;
    struct zcl_result r = file_market_offer_plan(&rt, &request, &plan);
    uint8_t expected_root[32], chunk[32];
    sha3_256(payload, sizeof(payload), chunk);
    sha3_256(chunk, 32, expected_root);
    OFFER_CHECK("plan hashes and prices without an offer identity",
        offer_plan_matches(&r, &plan, expected_root, sizeof(payload), now,
                           &fixture));

    struct market_offer_request bad = request;
    bad.filepath = "no-such-file.bin";
    r = file_market_offer_plan(&rt, &bad, &plan);
    OFFER_CHECK("missing file refused with named code",
        offer_refused_with_code(&r, -2 /* CONTENT_UNAVAILABLE */));
    bad = request;
    bad.price_per_mb_zat = 0;
    r = file_market_offer_plan(&rt, &bad, &plan);
    OFFER_CHECK("zero price refused with named code",
        offer_refused_with_code(&r, -6 /* PRICE_INVALID */));

    struct market_offer_view committed;
    r = file_market_offer_commit(&rt, &request, &committed);
    struct file_offer persisted;
    bool persisted_ok = offer_commit_sealed(&r, &ndb, &committed, &persisted,
                                            genesis, now, expected_root);
    OFFER_CHECK("commit seals, persists, binds, and announces",
        offer_commit_announced(persisted_ok, &committed, &fixture));
    if (!persisted_ok)
        goto cleanup;

    struct file_market_delivery_chunk served;
    struct zcl_result load = file_market_content_load_chunk(
        &ndb, committed.offer_id, 0, &served);
    OFFER_CHECK("committed content binding serves exact bytes",
        offer_served_payload(&load, &served, payload, sizeof(payload)));
    free(served.data);

    struct file_offer decoded;
    enum file_offer_auth_error decoded_err =
        file_offer_auth_decode(fixture.wire, fixture.wire_len, &decoded);
    struct file_offer ingested;
    enum file_market_offer_ingest ingest = file_market_ingest_offer_wire(
        fixture.wire, fixture.wire_len, genesis, 99, now, &ingested);
    OFFER_CHECK("announced wire round-trips through decode and ingest",
        offer_wire_roundtrip(decoded_err, &decoded, &committed, ingest,
                             &ingested));

    struct market_offer_view replayed;
    r = file_market_offer_commit(&rt, &request, &replayed);
    OFFER_CHECK("re-commit of the same live offer replays idempotently",
        offer_live_replay(&r, &replayed, &committed, &fixture));

    node_db_close(&ndb);
    memset(&ndb, 0, sizeof(ndb));
    bool reopened = node_db_open(&ndb, dbpath);
    offer_runtime(&rt, &ndb, &fixture, genesis, now);
    struct market_offer_request second = request;
    second.filepath = second_path;
    struct market_offer_view second_view;
    r = reopened ? file_market_offer_commit(&rt, &second, &second_view)
                 : ZCL_ERR(-1, "database reopen failed");
    OFFER_CHECK("restart reuses the owner seller key for a new offer",
        offer_restart_reuses_seller(&r, &second_view, &committed));

    fixture.endpoint_ok = false;
    struct market_offer_view refused;
    struct market_offer_request third = second;
    third.price_per_mb_zat = 42;
    r = file_market_offer_commit(&rt, &third, &refused);
    OFFER_CHECK("unknown own endpoint refuses before signing",
        offer_refused_with_code(&r, -7 /* ENDPOINT_UNKNOWN */));
    fixture.endpoint_ok = true;
    fixture.payee_ok = false;
    r = file_market_offer_commit(&rt, &third, &refused);
    OFFER_CHECK("missing wallet payee refuses before signing",
        offer_refused_with_code(&r, -8 /* PAYEE_UNAVAILABLE */));
    fixture.payee_ok = true;

    wallet_lock_reset_for_test();
    r = file_market_offer_commit(&rt, &third, &refused);
    OFFER_CHECK("locked wallet refuses at the seller-key custody gate",
        offer_refused_with_code(&r, -9 /* SELLER_KEY_UNAVAILABLE */));
    wallet_lock_note_encrypted_at_rest();
    ZCL_IGNORE_RESULT(wallet_lock_unlock(NULL, NULL, "market-offer-test"),
        "post-custody-gate re-unlock; a failure surfaces in the next use");

    /* ── v2 onion-endpoint offers ─────────────────────────────── */
    OFFER_CHECK("clearnet commit reports the clearnet endpoint kind",
        committed.endpoint_type == FILE_MARKET_ENDPOINT_CLEARNET);

    memset(fixture.onion_pubkey, 0xAB, sizeof(fixture.onion_pubkey));
    fixture.onion_ok = true;
    rt.prefer_onion = true;
    struct market_offer_view onion_view;
    r = file_market_offer_commit(&rt, &request, &onion_view);
    OFFER_CHECK("onion-preferred commit signs a fresh v2 onion-endpoint offer",
        offer_fresh_endpoint_commit(&r, &onion_view, &committed,
                                    FILE_MARKET_ENDPOINT_ONION,
                                    fixture.wire_len,
                                    FILE_MARKET_OFFER_WIRE_BYTES_V2));
    if (!r.ok)
        goto cleanup;

    OFFER_CHECK("v2 wire round-trips with the onion endpoint committed",
        offer_v2_wire_roundtrip(&fixture, &onion_view, genesis, now));

    OFFER_CHECK("v2 offer persists and reloads by offer_id",
        offer_v2_persisted(&ndb, &onion_view, &fixture));

    OFFER_CHECK("v1 wires keep decoding beside v2 (dual decode)",
        offer_v1_decodes_beside_v2(&persisted));

    uint8_t name_v1_wire[FILE_MARKET_OFFER_WIRE_BYTES];
    OFFER_CHECK("a v1 name field has one accepted form",
        file_offer_auth_encode(&persisted, name_v1_wire) == FILE_OFFER_AUTH_OK &&
        offer_name_field_canonical(name_v1_wire, sizeof(name_v1_wire), 64,
                                   persisted.filename));
    OFFER_CHECK("a v2 name field has one accepted form",
        offer_name_field_canonical(fixture.wire, fixture.wire_len, 64 + 33,
                                   persisted.filename));
    OFFER_CHECK("a name that fills the field still decodes",
        offer_full_name_decodes(&persisted));

    uint8_t v3_wire[FILE_MARKET_OFFER_WIRE_BYTES_V2];
    memcpy(v3_wire, fixture.wire, sizeof(v3_wire));
    v3_wire[8] = 3; /* auth_version LE at offset 8 */
    struct file_offer dropped;
    OFFER_CHECK("unknown offer version drops with the named version error",
        file_offer_auth_decode(v3_wire, sizeof(v3_wire), &dropped) ==
            FILE_OFFER_AUTH_ERR_VERSION);
    OFFER_CHECK("old nodes drop the longer v2 wire by size",
        file_offer_auth_decode(fixture.wire, FILE_MARKET_OFFER_WIRE_BYTES,
                               &dropped) == FILE_OFFER_AUTH_ERR_WIRE_SIZE);

    struct file_offer v2_ingested;
    enum file_market_offer_ingest v2_ingest = file_market_ingest_offer_wire(
        fixture.wire, fixture.wire_len, genesis, 100, now, &v2_ingested);
    OFFER_CHECK("v2 wire ingests from gossip with its identity intact",
        offer_ingest_keeps_identity(v2_ingest, &v2_ingested,
                                    onion_view.offer_id));

    struct market_offer_view onion_replay;
    r = file_market_offer_commit(&rt, &request, &onion_replay);
    OFFER_CHECK("re-commit of the live onion offer replays idempotently",
        offer_onion_replay(&r, &onion_replay, &onion_view));

    struct market_offer_view clearnet_again;
    rt.prefer_onion = false;
    r = file_market_offer_commit(&rt, &request, &clearnet_again);
    OFFER_CHECK("flipping back to clearnet never replays the onion offer",
        offer_fresh_endpoint_commit(&r, &clearnet_again, &onion_view,
                                    FILE_MARKET_ENDPOINT_CLEARNET,
                                    fixture.wire_len,
                                    FILE_MARKET_OFFER_WIRE_BYTES));

    rt.prefer_onion = true;
    fixture.onion_ok = false;
    int announcements_before = fixture.announcements;
    struct market_offer_view onion_refused;
    r = file_market_offer_commit(&rt, &request, &onion_refused);
    OFFER_CHECK("onion endpoint outage refuses by name, never downgrades",
        offer_onion_outage_refused(&r, fixture.announcements,
                                   announcements_before));
    fixture.onion_ok = true;
    rt.prefer_onion = false;

cleanup:
    node_db_close(&ndb);
    wallet_lock_reset_for_test();
    test_cleanup_tmpdir(dir);
    return failures;
}
