/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Mining controller unit tests — RPC registration, edge cases. */

#include "test/test_core.h"
#include "test/test_block_map.h"
#include "controllers/ballot_network.h"
#include "controllers/mining_controller.h"
#include "controllers/blockchain_controller.h"
#include "controllers/sovereignty_controller.h"
#include "services/miner_signal_catalog_pin.h"
#include "base/hex.h"
#include "core/serialize.h"
#include "core/hash.h"
#include "crypto/common.h"
#include "mining/miner.h"
#include "keys/key_io.h"
#include "script/standard.h"
#include "primitives/transaction.h"
#include "primitives/transaction_v6_decode.h"
#include "chain/chainparams.h"
#include "chain/pow.h"
#include "core/arith_uint256.h"
#include "jobs/reducer_frontier.h"
#include "storage/coins_kv.h"
#include "storage/coins_view_kv.h"
#include "storage/progress_store.h"
#include "util/timedata.h"
#include "util/blocker.h"
#include "consensus/validation.h"
#include "rpc/client.h"
#include <sqlite3.h>
#include <string.h>

#define MT_CHECK(name, expr) do { \
    printf("mining: %s... %s\n", name, (expr) ? "OK" : (failures++, "FAIL")); \
} while (0)

void rpc_mining_test_set_hooks(void (*on_template)(void *),
    bool (*submit)(struct block *, struct validation_state *, void *), void *ctx);
bool rpc_mining_test_template_data(const struct transaction *, struct json_value *, struct uint256 *);
bool rpc_mining_test_template_transactions(const struct block_template *, struct json_value *);
bool rpc_mining_test_v6_parent_allowed(const struct block *, const struct chain_params *,
                                       const struct block_index *);

static int mining_ballot_network_selection(void)
{
    int failures = 0;
    chain_params_select(CHAIN_MAIN);
    const struct chain_params *main_params = chain_params_get();
    MT_CHECK("mainnet remains ineligible for ballots", !ballot_network_eligible(main_params));
    chain_params_select(CHAIN_TESTNET);
    MT_CHECK("ordinary testnet remains eligible for ballots",
             ballot_network_eligible(chain_params_get()));
    chain_params_select(CHAIN_REGTEST);
    MT_CHECK("ordinary regtest remains eligible for ballots",
             ballot_network_eligible(chain_params_get()));
    MT_CHECK("research profile selects for ballot routing",
             chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD));
    const struct chain_research_descriptor *selected = chain_research_profile_current();
    MT_CHECK("selected descriptor and exact chain are ballot eligible",
             selected && chain_params_get() == selected->chain &&
             ballot_network_eligible(selected->chain));
    MT_CHECK("selected descriptor does not authorize a foreign chain",
             !ballot_network_eligible(main_params) && !ballot_network_eligible(NULL));
    chain_params_select(CHAIN_MAIN);
    return failures;
}

static int mining_legacy_version_six_data(void)
{
    int failures = 0;
    struct transaction tx;
    transaction_init(&tx);
    tx.version = IRONWOOD_TX_VERSION;
    struct byte_stream legacy;
    stream_init(&legacy, 0);
    struct json_value entry = {0};
    json_set_object(&entry);
    struct uint256 hash, expected;
    chain_params_select(CHAIN_MAIN);
    struct block block = { .vtx = &tx, .num_vtx = 1 };
    struct block_index parent = {0};
    MT_CHECK("legacy version six is not gated as Ironwood", rpc_mining_test_v6_parent_allowed(&block,
        chain_params_get(), &parent));
    bool ready = transaction_serialize(&tx, &legacy);
    if (ready) hash256(legacy.data, legacy.size, expected.data);
    bool rendered = rpc_mining_test_template_data(&tx, &entry, &hash);
    const char *data = json_get_str(json_get(&entry, "data"));
    char hex[256] = {0};
    if (ready && legacy.size * 2 + 1 <= sizeof hex) zcl_hex_encode(legacy.data, legacy.size, hex);
    MT_CHECK("legacy non-overwintered version six retains template serialization", ready && rendered &&
        data && !strcmp(data, hex) && uint256_eq(&hash, &expected));
    json_free(&entry);
    stream_free(&legacy);
    transaction_free(&tx);
    return failures;
}

static int mining_v6_render_case(struct transaction *tx, const uint8_t *wire, size_t wire_len)
{
    int failures = 0;
    static char expected[2 * 9313 + 1];
    struct json_value entry = {0};
    struct uint256 hash, original;
    uint256_set_null(&hash);
    original = hash;
    json_set_object(&entry);
    chain_params_select(CHAIN_MAIN);
    struct block block = { .vtx = tx, .num_vtx = 1 };
    struct block_index parent = {0};
    MT_CHECK("ordinary network refuses v6 template data",
        !rpc_mining_test_template_data(tx, &entry, &hash) &&
        json_size(&entry) == 0 && uint256_eq(&hash, &original));
    MT_CHECK("select private profile for funded v6 template", chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD));
    MT_CHECK("unbound parent refuses v6 mining even on private profile",
        !rpc_mining_test_v6_parent_allowed(&block, chain_params_get(), &parent));
    const struct chain_research_descriptor *rel2 =
        chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD_RELEASE2);
    MT_CHECK("ironwood-rel2 allows v6 mining when release branch is bound",
        rel2 && rel2->release && rel2->release->signing_branch_id != 0 &&
        rpc_mining_test_v6_parent_allowed(&block, rel2->chain, &parent));
    zcl_hex_encode(wire, wire_len, expected);
    bool rendered = rpc_mining_test_template_data(tx, &entry, &hash);
    struct uint256 expected_id;
    uint256_set_hex(&expected_id, "9b9eac775e6a0f7b5eef6d946dbb1ca9dcc338124b507c9ef53729b6ab41545a");
    const char *data = json_get_str(json_get(&entry, "data"));
    MT_CHECK("funded v6 template returns exact wire and canonical txid", rendered && data &&
        !strcmp(data, expected) && uint256_eq(&hash, &expected_id));
    json_free(&entry);
    json_set_object(&entry);
    tx->ironwood_value_balance ^= 1;
    MT_CHECK("stale v6 model refuses template output",
        !rpc_mining_test_template_data(tx, &entry, &hash) && json_size(&entry) == 0);
    tx->ironwood_value_balance ^= 1;
    json_free(&entry);
    chain_params_select(CHAIN_MAIN);
    return failures;
}

static int mining_private_v6_data(void)
{
    int failures = 0;
    static uint8_t wire[9313];
    FILE *f = fopen("tests/fixtures/ironwood/postnu63-h1-reward-spend.v6", "rb");
    bool loaded = f && fread(wire, 1, sizeof wire, f) == sizeof wire && fgetc(f) == EOF && !ferror(f);
    if (f && fclose(f)) loaded = false;
    struct transaction tx;
    transaction_init(&tx);
    struct byte_stream in;
    stream_init_from_data(&in, wire, sizeof wire);
    bool decoded = loaded && transaction_v6_decode_prefix(&tx, &in, sizeof wire) && !stream_remaining(&in);
    MT_CHECK("funded v6 fixture decodes", decoded);
    if (decoded) failures += mining_v6_render_case(&tx, wire, sizeof wire);
    transaction_free(&tx);
    return failures;
}

struct mining_failure_fixture {
    struct main_state *ms;
    struct block_index *next;
    int built, submitted;
    char accepted_hash[65];
    const char *reason, *debug;
};

static void mining_count_template(void *ctx)
{
    ((struct mining_failure_fixture *)ctx)->built++;
}

static bool mining_fail_second_submit(struct block *block,
                                       struct validation_state *state, void *ctx)
{
    struct mining_failure_fixture *f = ctx;
    if (++f->submitted == 1) {
        struct uint256 hash;
        block_get_hash(block, &hash);
        uint256_get_hex(&hash, f->accepted_hash);
        return active_chain_move_window_tip(&f->ms->chain_active, f->next);
    }
    if (f->reason)
        return validation_state_invalid(state, false, REJECT_INVALID, f->reason, f->debug);
    return validation_state_error(state, "fixture-second-submit");
}

static bool mining_cli_failure_visible(const struct json_value *error, const char *hash)
{
    struct json_value envelope = {0}, null = {0};
    char raw[4096], rendered[4096] = {0};
    json_set_object(&envelope);
    json_set_null(&null);
    bool ok = json_push_kv(&envelope, "error", error) && json_push_kv(&envelope, "result", &null);
    size_t n = ok ? json_write(&envelope, raw, sizeof(raw)) : sizeof(raw);
    FILE *out = tmpfile(), *err = tmpfile();
    if (n >= sizeof(raw) || !out || !err) ok = false;
    if (ok) {
        ok = rpc_cli_print_json_result(raw, out, err) == 1;
        rewind(err);
        size_t got = fread(rendered, 1, sizeof(rendered) - 1, err);
        rendered[got] = '\0';
        ok = ok && strstr(rendered, hash) && strstr(rendered, "13") &&
             strstr(rendered, "code -1") &&
             strstr(rendered, "fixture-second-submit");
    }
    if (out) fclose(out);
    if (err) fclose(err);
    json_free(&null);
    json_free(&envelope);
    return ok;
}

static int mining_partial_failure(struct rpc_table *table, struct main_state *ms,
                                  struct block_index *ancestors)
{
    int failures = 0;
    struct mining_failure_fixture f = { .ms = ms, .next = &ancestors[12] };
    struct json_value params = {0}, out = {0};
    const char *raw = "[3,\"tmQMh5UwwJGfi53XvgjVZjTGo6SzZGVz6Q6\"]";
    bool ready = json_read(&params, raw, strlen(raw));
    rpc_mining_test_set_hooks(mining_count_template, mining_fail_second_submit, &f);
    bool ok = ready && rpc_table_execute(table, "generatetoaddress", &params, &out);
    rpc_mining_test_set_hooks(NULL, NULL, NULL);
    const struct json_value *hashes = json_get(&out, "hashes");
    const char *reason = json_get_str(json_get(&out, "message"));
    MT_CHECK("second submit failure retains one accepted hash and never builds third",
        !ok && hashes && json_size(hashes) == 1 && f.built == 2 &&
        f.submitted == 2 && json_get_int(json_get(&out, "height")) == 13 &&
        strstr(reason, "fixture-second-submit"));
    MT_CHECK("partial failure message and CLI show accepted hash height and reason",
        json_get_int(json_get(&out, "code")) == -1 && hashes &&
        !strcmp(json_get_str(json_at(hashes, 0)), f.accepted_hash) &&
        f.accepted_hash[0] && strstr(reason, f.accepted_hash) &&
        strstr(reason, "13") && strstr(reason, "code -1") &&
        mining_cli_failure_visible(&out, f.accepted_hash));
    json_free(&params);
    json_free(&out);
    active_chain_move_window_tip(&ms->chain_active, &ancestors[11]);
    return failures;
}

static bool mining_frontier_case(struct rpc_table *table, struct main_state *ms,
                                 struct block_index *ancestors, const char *debug,
                                 bool expect_blocker)
{
    struct mining_failure_fixture f = { .ms = ms, .next = &ancestors[12],
        .reason = "block-not-finalized-by-reducer", .debug = debug };
    struct json_value params = {0}, out = {0};
    const char *raw = "[3,\"tmQMh5UwwJGfi53XvgjVZjTGo6SzZGVz6Q6\"]";
    bool ready = json_read(&params, raw, strlen(raw));
    rpc_mining_test_set_hooks(mining_count_template, mining_fail_second_submit, &f);
    bool ok = ready && rpc_table_execute(table, "generatetoaddress", &params, &out);
    rpc_mining_test_set_hooks(NULL, NULL, NULL);
    const char *message = json_get_str(json_get(&out, "message"));
    const struct json_value *hashes = json_get(&out, "hashes");
    bool included = message && strstr(message, "utxo_apply.ironwood: Ironwood at height 12 awaits supported research profile");
    bool result = !ok && message && strstr(message, "block-not-finalized-by-reducer") &&
        json_get_int(json_get(&out, "code")) == -1 &&
        json_get_int(json_get(&out, "height")) == 13 && hashes && json_size(hashes) == 1 &&
        f.accepted_hash[0] && strstr(message, f.accepted_hash) && included == expect_blocker;
    json_free(&params); json_free(&out);
    active_chain_move_window_tip(&ms->chain_active, &ancestors[11]);
    return result;
}

static int mining_ironwood_failure(struct rpc_table *table, struct main_state *ms,
                                   struct block_index *ancestors)
{
    int failures = 0;
    const char *debug = "h=13 tf_cursor=12 tf_published=12 ua_cursor=12 ua_ok=0 tf_hash_witness=0 tf_blocked=at_utxo_frontier";
    struct blocker_record blocker;
    blocker_clear("utxo_apply.ironwood");
    MT_CHECK("absent Ironwood blocker preserves normal failure",
             mining_frontier_case(table, ms, ancestors, debug, false));
    blocker_clear("utxo_apply.ironwood_bootstrap");
    bool alias = blocker_init(&blocker, "utxo_apply.ironwood_bootstrap", "utxo_apply", BLOCKER_TRANSIENT,
                              "unrelated bootstrap") && blocker_set(&blocker) >= 0;
    bool set = blocker_init(&blocker, "utxo_apply.ironwood", "utxo_apply", BLOCKER_TRANSIENT,
                            "Ironwood at height 12 awaits supported research profile") &&
               blocker_set(&blocker) >= 0;
    MT_CHECK("active matching Ironwood blocker reaches mining RPC with prefix collision", alias && set &&
             mining_frontier_case(table, ms, ancestors, debug, true));
    MT_CHECK("other finalization cause stays unchanged", set &&
             mining_frontier_case(table, ms, ancestors,
                "h=13 ua_cursor=12 tf_blocked=successor_pending", false));
    MT_CHECK("unrelated frontier height stays unchanged", set &&
             mining_frontier_case(table, ms, ancestors,
                "h=13 ua_cursor=11 tf_blocked=at_utxo_frontier", false));
    MT_CHECK("prefixed debug token stays unchanged", set &&
             mining_frontier_case(table, ms, ancestors,
                "h=13 bad_ua_cursor=12 tf_blocked=at_utxo_frontier", false));
    MT_CHECK("suffixed frontier token stays unchanged", set &&
             mining_frontier_case(table, ms, ancestors,
                "h=13 ua_cursor=12 tf_blocked=at_utxo_frontier_extra", false));
    MT_CHECK("ambiguous cursor stays unchanged", set &&
             mining_frontier_case(table, ms, ancestors,
                "h=13 ua_cursor=12 ua_cursor=11 tf_blocked=at_utxo_frontier", false));
    blocker_clear("utxo_apply.ironwood");
    blocker_clear("utxo_apply.ironwood_bootstrap");
    return failures;
}

static bool mining_test_gbt(struct rpc_table *table, struct json_value *out)
{
    struct json_value params = {0};
    json_set_array(&params);
    bool ok = rpc_table_execute(table, "getblocktemplate", &params, out);
    json_free(&params);
    return ok;
}

static bool mining_ballot_call(struct rpc_table *table, const char *catalog,
                               const char *bitmap, struct json_value *out)
{
    struct json_value params = {0}, item = {0};
    json_set_array(&params);
    json_set_str(&item, catalog);
    bool built = json_push_back(&params, &item);
    json_set_str(&item, bitmap);
    built = built && json_push_back(&params, &item);
    json_free(&item);
    bool ok = built && rpc_table_execute(table, "createballotoutput", &params, out);
    json_free(&params);
    return ok;
}

static int mining_ballot_cases(void)
{
    int failures = 0;
    struct rpc_table table;
    rpc_table_init(&table);
    register_mining_rpc_commands(&table);
    struct json_value out = {0};
    const char *catalog = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const char *bitmap = "0100000000000000000000000000000000000000000000000000000000000080";
    bool ok = mining_ballot_call(&table, catalog, bitmap, &out);
    const char *script = json_get_str(json_get(&out, "scriptPubKey"));
    MT_CHECK("ballot exact script and zero value", ok && script &&
        strcmp(script, "6a455a32335601"
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        "0100000000000000000000000000000000000000000000000000000000000080") == 0 &&
        json_get(&out, "value") && json_get_int(json_get(&out, "value")) == 0);
    json_set_null(&out);
    MT_CHECK("ballot rejects short digest", !mining_ballot_call(&table, "00", bitmap, &out));
    json_set_null(&out);
    MT_CHECK("ballot rejects nonhex bitmap", !mining_ballot_call(&table, catalog,
        "z100000000000000000000000000000000000000000000000000000000000080", &out));
    json_set_null(&out);
    return failures;
}

static int mining_check_gbt(struct rpc_table *table, struct block_index *parent,
                            bool future)
{
    int failures = 0;
    struct json_value out = {0};
    int64_t before = GetAdjustedTime();
    bool ok = mining_test_gbt(table, &out);
    int64_t after = GetAdjustedTime();
    int64_t curtime = json_get_int(json_get(&out, "curtime"));
    int64_t minimum = block_index_get_median_time_past(parent) + 1;
    MT_CHECK("GBT executes through registered RPC with mint authority", ok);
    MT_CHECK("GBT time respects parent median floor", ok && curtime >= minimum);
    MT_CHECK("GBT chooses exact future floor or preserves current clock",
        ok && (future ? curtime == minimum : curtime >= before && curtime <= after));
    char parent_hex[65], bits[16];
    uint256_get_hex(parent->phashBlock, parent_hex);
    const char *previous = json_get_str(json_get(&out, "previousblockhash"));
    MT_CHECK("GBT parent, height and minimum name one parent",
        ok && previous && strcmp(previous, parent_hex) == 0 &&
        json_get_int(json_get(&out, "height")) == parent->nHeight + 1 &&
        json_get_int(json_get(&out, "mintime")) == minimum);
    struct block_header header;
    block_header_init(&header);
    header.nTime = (uint32_t)curtime;
    snprintf(bits, sizeof(bits), "%08x", GetNextWorkRequired(parent, &header, &chain_params_get()->consensus));
    const char *actual_bits = json_get_str(json_get(&out, "bits"));
    MT_CHECK("GBT difficulty matches refreshed timestamp and same parent",
        ok && actual_bits && strcmp(bits, actual_bits) == 0);
    json_free(&out);
    return failures;
}

static bool mining_test_authority(sqlite3 *db, int height)
{
    uint8_t txid[32] = {0x43};
    return coins_kv_ensure_schema(db) && coins_kv_add(db, txid, 0, 5000, 10, true, NULL, 0) &&
        sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK &&
        coins_kv_set_applied_height_in_tx(db, height + 1) &&
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK &&
        coins_kv_mark_migration_complete(db) && coins_kv_mark_self_folded(db);
}

static bool mining_slots_call(struct rpc_table *table, const char *raw,
                              struct json_value *out)
{
    struct json_value params = {0};
    bool ok = json_read(&params, raw, strlen(raw)) &&
              rpc_table_execute(table, "getblocktemplate", &params, out);
    json_free(&params);
    return ok;
}

static bool mining_slots_refused(struct rpc_table *table, const char *raw,
                                 const char *message)
{
    struct json_value out = {0};
    bool ok = mining_slots_call(table, raw, &out);
    bool refused = !ok && out.type == JSON_STR && strstr(json_get_str(&out), message);
    json_free(&out);
    return refused;
}

static bool mining_slots_pin(struct miner_signal_catalog_pin *pin)
{
    static const char manifest[] =
        "[\"1111111111111111111111111111111111111111111111111111111111111111\",12,5,"
        "[[\"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\",18],"
        "[\"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\",19]]]";
    struct json_value doc = {0};
    bool ok = json_read(&doc, manifest, sizeof(manifest) - 1) &&
        miner_signal_catalog_pin_parse(json_at(&doc, 0), json_at(&doc, 1),
            json_at(&doc, 2), json_at(&doc, 3),
            chain_params_get()->consensus.hashGenesisBlock.data, pin).ok;
    json_free(&doc);
    return ok;
}

#include "mining_batch_fixture.h"

static bool mining_coinbase_decode(const struct json_value *result,
                                   struct transaction *tx)
{
    const struct json_value *cb = json_get(result, "coinbasetxn");
    const char *hex = cb ? json_get_str(json_get(cb, "data")) : NULL;
    uint8_t raw[8192];
    transaction_init(tx);
    if (!hex || strlen(hex) % 2 || strlen(hex) / 2 > sizeof(raw) ||
        !zcl_hex_decode(hex, raw, strlen(hex) / 2)) return false;
    struct byte_stream s;
    stream_init_from_data(&s, raw, strlen(hex) / 2);
    bool ok = transaction_deserialize(tx, &s) && !stream_remaining(&s);
    if (!ok) transaction_free(tx);
    return ok;
}

static bool mining_ballot_output(const struct transaction *legacy,
                                 const struct transaction *vote,
                                 const struct miner_signal_catalog_pin *pin)
{
    static const uint8_t prefix[] = {0x6a, 0x45, 'Z', '2', '3', 'V', 1};
    if (!legacy->num_vout || vote->num_vout != legacy->num_vout + 1) return false;
    for (size_t i = 0; i < legacy->num_vout; i++) {
        const struct tx_out *a = &legacy->vout[i], *b = &vote->vout[i];
        if (a->value != b->value || a->script_pub_key.size != b->script_pub_key.size ||
            memcmp(a->script_pub_key.data, b->script_pub_key.data, a->script_pub_key.size))
            return false;
    }
    const struct tx_out *out = &vote->vout[vote->num_vout - 1];
    const uint8_t *p = out->script_pub_key.data;
    uint8_t bitmap[32] = {3};
    return out->value == 0 && out->script_pub_key.size == 71 &&
           !memcmp(p, prefix, sizeof(prefix)) && !memcmp(p + 7, pin->digest, 32) &&
           !memcmp(p + 39, bitmap, sizeof(bitmap));
}

static int mining_guarded_slots(struct rpc_table *table,
                                const struct miner_signal_catalog_pin *pin)
{
    int failures = 0;
    const char *form = "[{\"ballotslots\":{\"catalog\":\"%s\",\"slots\":[0,1]}}]";
    char digest[65], request[160];
    zcl_hex_encode(pin->digest, sizeof(pin->digest), digest);
    snprintf(request, sizeof(request), form, digest);
    struct json_value plain = {0}, guarded = {0};
    bool ok = mining_slots_call(table, "[{\"ballotslots\":[0,1]}]", &plain) &&
              mining_slots_call(table, request, &guarded);
    const char *a = json_get_str(json_get(json_get(&plain, "coinbasetxn"), "data"));
    const char *b = json_get_str(json_get(json_get(&guarded, "coinbasetxn"), "data"));
    MT_CHECK("miner-pinned request produces identical voting coinbase", ok && *a && !strcmp(a, b));
    json_free(&plain); json_free(&guarded);
    digest[0] = digest[0] == '0' ? '1' : '0';
    snprintf(request, sizeof(request), form, digest);
    MT_CHECK("different miner pin refuses a voting template",
             mining_slots_refused(table, request, "differs from node pin"));
    MT_CHECK("missing miner pin refuses the object form", mining_slots_refused(table,
             "[{\"ballotslots\":{\"slots\":[0,1]}}]", "Expected ballotslots object"));
    return failures;
}

static bool mining_encode_address(const struct tx_destination *dest, char *out, size_t size)
{
    const struct chain_params *cp = chain_params_get();
    size_t pk_len = 0, sc_len = 0;
    const unsigned char *pk = chain_params_base58_prefix(cp, B58_PUBKEY_ADDRESS, &pk_len);
    const unsigned char *sc = chain_params_base58_prefix(cp, B58_SCRIPT_ADDRESS, &sc_len);
    return encode_destination(dest, pk, pk_len, sc, sc_len, out, size);
}

static int mining_payout_refusals(struct rpc_table *table, const char *main_addr, bool main_ok)
{
    int failures = 0;
    char request[320];
    struct mining_failure_fixture f = {0};
    rpc_mining_test_set_hooks(mining_count_template, NULL, &f);
    snprintf(request, sizeof request, "[{\"payoutaddress\":\"%s\"}]", main_addr);
    MT_CHECK("wrong-network payout refuses before work", main_ok &&
             mining_slots_refused(table, request, "invalid address") && f.built == 0);
    MT_CHECK("non-string payout refuses before work",
             mining_slots_refused(table, "[{\"payoutaddress\":42}]", "must be a string") && f.built == 0);
    MT_CHECK("malformed payout refuses before work",
             mining_slots_refused(table, "[{\"payoutaddress\":\"bad\"}]", "invalid address") && f.built == 0);
    rpc_mining_test_set_hooks(NULL, NULL, NULL);
    return failures;
}

static int mining_payout_cases(struct rpc_table *table, const struct miner_signal_catalog_pin *pin)
{
    int failures = 0;
    struct tx_destination dest = { .type = DEST_KEY_ID };
    for (size_t i = 0; i < sizeof dest.id.key.id.data; ++i) dest.id.key.id.data[i] = (uint8_t)(0xa0 + i);
    char main_addr[128] = {0}, reg_addr[128] = {0}, request[320], digest[65];
    zcl_hex_encode(pin->digest, sizeof pin->digest, digest);
    chain_params_select(CHAIN_MAIN);
    bool main_ok = mining_encode_address(&dest, main_addr, sizeof main_addr);
    chain_params_select(CHAIN_REGTEST);
    bool reg_ok = mining_encode_address(&dest, reg_addr, sizeof reg_addr);
    failures += mining_payout_refusals(table, main_addr, main_ok);
    struct json_value plain = {0}, voted = {0}; struct transaction a, b;
    snprintf(request, sizeof request, "[{\"payoutaddress\":\"%s\"}]", reg_addr);
    bool a_ok = reg_ok && mining_slots_call(table, request, &plain) && mining_coinbase_decode(&plain, &a);
    snprintf(request, sizeof request, "[{\"payoutaddress\":\"%s\",\"ballotslots\":{\"catalog\":\"%s\",\"slots\":[0,1]}}]", reg_addr, digest);
    bool b_ok = reg_ok && mining_slots_call(table, request, &voted) && mining_coinbase_decode(&voted, &b);
    struct script expected; script_init(&expected); script_for_destination(&expected, &dest);
    MT_CHECK("payout script and ballot preserve all coinbase values", a_ok && b_ok && a.num_vout &&
        a.vout[0].script_pub_key.size == expected.size &&
        !memcmp(a.vout[0].script_pub_key.data, expected.data, expected.size) && mining_ballot_output(&a, &b, pin));
    if (a_ok) transaction_free(&a);
    if (b_ok) transaction_free(&b);
    json_free(&plain); json_free(&voted);
    return failures;
}

static int mining_slots_inside(struct rpc_table *table,
                               const struct miner_signal_catalog_pin *pin)
{
    int failures = 0;
    /* Pin existing behavior: absent catalog is rejected without a production change. */
    struct json_value missing_params = {0}, missing_result = {0};
    const char *missing = "[1,\"tmQMh5UwwJGfi53XvgjVZjTGo6SzZGVz6Q6\",{\"slots\":[0],\"extra\":0}]";
    int before = reducer_frontier_provable_tip_cached();
    bool parsed = json_read(&missing_params, missing, strlen(missing));
    bool missing_refused = parsed && !rpc_table_execute(table, "generatetoaddress",
                                                         &missing_params, &missing_result);
    MT_CHECK("missing request catalog field refuses without changing height",
        missing_refused && missing_result.type == JSON_STR &&
        strstr(json_get_str(&missing_result), "Expected ballotslots object") &&
        reducer_frontier_provable_tip_cached() == before);
    json_free(&missing_params);
    json_free(&missing_result);
    struct json_value legacy = {0}, voted = {0};
    struct transaction a, b;
    bool a_ok = mining_test_gbt(table, &legacy) && mining_coinbase_decode(&legacy, &a);
    bool b_ok = mining_slots_call(table, "[{\"ballotslots\":[0,1]}]", &voted) &&
                mining_coinbase_decode(&voted, &b);
    MT_CHECK("legacy template coinbase decodes", a_ok);
    MT_CHECK("ballot template coinbase preserves payouts and appends bound zero vote",
             a_ok && b_ok && mining_ballot_output(&a, &b, pin));
    if (a_ok) transaction_free(&a);
    if (b_ok) transaction_free(&b);
    json_free(&legacy); json_free(&voted);
    MT_CHECK("duplicate slots rejected", mining_slots_refused(table,
             "[{\"ballotslots\":[0,0]}]", "Repeated ballot slot"));
    MT_CHECK("invalid slot rejected", mining_slots_refused(table,
             "[{\"ballotslots\":[2]}]", "Slot outside pinned catalog"));
    MT_CHECK("negative slot rejected", mining_slots_refused(table,
             "[{\"ballotslots\":[-1]}]", "Slot outside pinned catalog"));
    MT_CHECK("fractional slot rejected", mining_slots_refused(table,
             "[{\"ballotslots\":[1.5]}]", "Expected an integer ballot slot"));
    return failures;
}

static int mining_crossing_window(struct rpc_table *table, struct main_state *ms,
                                  struct block_index *ancestors)
{
    int failures = 0;
    struct json_value params = {0}, out = {0};
    const char *raw = "[3,\"tmQMh5UwwJGfi53XvgjVZjTGo6SzZGVz6Q6\",[0]]";
    active_chain_move_window_tip(&ms->chain_active, &ancestors[14]);
    reducer_frontier_provable_tip_set(14);
    bool ready = mining_test_authority(progress_store_db(), 14) &&
                 json_read(&params, raw, strlen(raw));
    bool refused = ready && !rpc_table_execute(table, "generatetoaddress", &params, &out);
    MT_CHECK("crossing ballot window refuses before mining and names last height",
        refused && out.type == JSON_STR && strstr(json_get_str(&out), "window") &&
        strstr(json_get_str(&out), "16") &&
        active_chain_height(&ms->chain_active) == 14 &&
        reducer_frontier_provable_tip_cached() == 14);
    json_free(&params);
    json_free(&out);
    params = (struct json_value){0};
    out = (struct json_value){0};
    active_chain_move_window_tip(&ms->chain_active, &ancestors[10]);
    reducer_frontier_provable_tip_set(10);
    ready = mining_test_authority(progress_store_db(), 10) &&
            json_read(&params, raw, strlen(raw));
    refused = ready && !rpc_table_execute(table, "generatetoaddress", &params, &out);
    MT_CHECK("ballot before window refuses and names last height",
        refused && out.type == JSON_STR && strstr(json_get_str(&out), "window") &&
        strstr(json_get_str(&out), "16") && active_chain_height(&ms->chain_active) == 10);
    json_free(&params);
    json_free(&out);
    return failures;
}

static int mining_no_node_pin(struct rpc_table *table, struct main_state *ms)
{
    int failures = 0;
    struct mining_failure_fixture f = {0};
    struct json_value params = {0}, out = {0};
    const char *raw = "[1,\"tmQMh5UwwJGfi53XvgjVZjTGo6SzZGVz6Q6\",[0]]";
    struct block_index *tip = active_chain_tip(&ms->chain_active);
    struct uint256 hash = *tip->phashBlock;
    int height = active_chain_height(&ms->chain_active);
    bool ready = json_read(&params, raw, strlen(raw));
    rpc_mining_test_set_hooks(mining_count_template, NULL, &f);
    bool refused = ready && !rpc_table_execute(table, "generatetoaddress", &params, &out);
    rpc_mining_test_set_hooks(NULL, NULL, NULL);
    struct block_index *after = active_chain_tip(&ms->chain_active);
    MT_CHECK("missing node ballot pin refuses before template with unchanged tip",
        refused && out.type == JSON_STR &&
        strstr(json_get_str(&out), "No ballot catalog pinned for the selected network") &&
        f.built == 0 && active_chain_height(&ms->chain_active) == height &&
        after && after->phashBlock && uint256_eq(after->phashBlock, &hash));
    json_free(&params);
    json_free(&out);
    return failures;
}

static int mining_slots_cases(struct rpc_table *table, struct main_state *ms,
                              struct block_index *ancestors)
{
    int failures = 0;
    const char *request = "[{\"ballotslots\":[0,1]}]";
    struct miner_signal_catalog_pin pin = {0};
    struct json_value no_pin = {0}, pinned = {0};
    rpc_blockchain_set_ballot_catalog_pin(NULL);
    failures += mining_no_node_pin(table, ms);
    bool legacy_ok = mining_test_gbt(table, &no_pin);
    MT_CHECK("ballot request requires a pin", mining_slots_refused(table, request,
             "No ballot catalog pinned for the selected network"));
    bool parsed = mining_slots_pin(&pin);
    MT_CHECK("real parsed catalog pin", parsed);
    if (!parsed) { json_free(&no_pin); return failures; }
    rpc_blockchain_set_ballot_catalog_pin(&pin);
    bool pinned_ok = mining_test_gbt(table, &pinned);
    const struct json_value *a = json_get(&no_pin, "coinbasetxn");
    const struct json_value *b = json_get(&pinned, "coinbasetxn");
    const char *acb = a ? json_get_str(json_get(a, "data")) : NULL;
    const char *bcb = b ? json_get_str(json_get(b, "data")) : NULL;
    MT_CHECK("absent option preserves legacy coinbase with pinned catalog",
             legacy_ok && pinned_ok && acb && bcb && !strcmp(acb, bcb));
    json_free(&no_pin); json_free(&pinned);
    MT_CHECK("ballot before window refused", mining_slots_refused(table, request,
             "Template height outside the pinned voting window"));
    active_chain_move_window_tip(&ms->chain_active, &ancestors[11]);
    reducer_frontier_provable_tip_set(11);
    MT_CHECK("ballot mint authority", mining_test_authority(progress_store_db(), 11));
    failures += mining_partial_failure(table, ms, ancestors);
    failures += mining_ironwood_failure(table, ms, ancestors);
    failures += mining_slots_inside(table, &pin);
    failures += mining_payout_cases(table, &pin);
    failures += mining_guarded_slots(table, &pin);
    failures += mining_crossing_window(table, ms, ancestors);
    active_chain_move_window_tip(&ms->chain_active, &ancestors[17]);
    reducer_frontier_provable_tip_set(17);
    MT_CHECK("post-window mint authority", mining_test_authority(progress_store_db(), 17));
    MT_CHECK("ballot after window refused", mining_slots_refused(table, request,
             "Template height outside the pinned voting window"));
    rpc_blockchain_set_ballot_catalog_pin(NULL);
    active_chain_move_window_tip(&ms->chain_active, &ancestors[10]);
    reducer_frontier_provable_tip_set(10);
    MT_CHECK("restore mint authority", mining_test_authority(progress_store_db(), 10));
    return failures;
}

static int mining_template_time_cases(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "mining", "template-time");
    bool opened = progress_store_open(dir);
    MT_CHECK("isolated progress store opens", opened);
    if (!opened) { test_cleanup_tmpdir(dir); return failures; }
    reducer_frontier_provable_tip_set(10);
    MT_CHECK("real mint authority fixture", mining_test_authority(progress_store_db(), 10));
    char reason[96];
    MT_CHECK("mint authority guard allows fixture", sovereignty_guard_allow("mint", reason, sizeof(reason)));
    chain_params_select(CHAIN_REGTEST);
    struct main_state ms;
    main_state_init(&ms);
    struct tx_mempool pool;
    tx_mempool_init(&pool, 0);
    struct coins_view_kv backing;
    coins_view_kv_init(&backing);
    struct coins_view_cache cache;
    coins_view_cache_init(&cache, &backing.view);
    struct block_index ancestors[18];
    struct arith_uint256 limit;
    uint256_to_arith(&limit, &chain_params_get()->consensus.powLimit);
    uint32_t future_time = (uint32_t)(GetAdjustedTime() + 3600);
    for (int h = 0; h < 18; h++) {
        block_index_init(&ancestors[h]);
        ancestors[h].hashBlock.data[0] = (uint8_t)(h + 1);
        ancestors[h].phashBlock = &ancestors[h].hashBlock;
        ancestors[h].nHeight = h;
        ancestors[h].nBits = arith_uint256_get_compact(&limit, false);
        ancestors[h].nTime = future_time;
        ancestors[h].pprev = h ? &ancestors[h - 1] : NULL;
        test_block_map_insert(&ms.map_block_index, ancestors[h].phashBlock, &ancestors[h]);
    }
    active_chain_move_window_tip(&ms.chain_active, &ancestors[10]);
    rpc_mining_set_state(&ms, &pool, &cache);
    struct rpc_table table;
    rpc_table_init(&table);
    register_mining_rpc_commands(&table);
    set_rpc_warmup_finished();
    failures += mining_slots_cases(&table, &ms, ancestors);
    failures += mining_check_gbt(&table, &ancestors[10], true);
    for (int h = 0; h < 11; h++) ancestors[h].nTime = (uint32_t)(GetAdjustedTime() - 3600);
    failures += mining_check_gbt(&table, &ancestors[10], false);
    /* Deliberately synthetic index timing makes the time-dependent regtest
     * difficulty branch observable. This is template assembly, not a claim
     * that these cached ancestors passed contextual header validation. */
    for (int h = 0; h < 18; h++) {
        ancestors[h].nTime = future_time;
        ancestors[h].nBits = 0x1f07ffff;
    }
    ancestors[17].nTime = (uint32_t)(GetAdjustedTime() - 100);
    active_chain_move_window_tip(&ms.chain_active, &ancestors[17]);
    reducer_frontier_provable_tip_set(17);
    MT_CHECK("difficulty branch mint authority fixture", mining_test_authority(progress_store_db(), 17));
    struct block_header raw, refreshed;
    block_header_init(&raw);
    block_header_init(&refreshed);
    raw.nTime = (uint32_t)GetAdjustedTime();
    refreshed.nTime = future_time + 1;
    MT_CHECK("fixture time refresh changes required difficulty",
        GetNextWorkRequired(&ancestors[17], &raw, &chain_params_get()->consensus) !=
        GetNextWorkRequired(&ancestors[17], &refreshed, &chain_params_get()->consensus));
    failures += mining_check_gbt(&table, &ancestors[17], true);
    for (int h = 0; h < 18; h++) ancestors[h].nTime = UINT32_MAX;
    struct json_value out = {0};
    MT_CHECK("GBT refuses unrepresentable parent median plus one", !mining_test_gbt(&table, &out));
    json_free(&out);
    rpc_mining_set_state(NULL, NULL, NULL);
    coins_view_cache_free(&cache);
    tx_mempool_free(&pool);
    main_state_free(&ms);
    reducer_frontier_provable_tip_set(-1);
    progress_store_close();
    chain_params_select(CHAIN_MAIN);
    test_cleanup_tmpdir(dir);
    return failures;
}

static bool mining_rate_call(struct rpc_table *t, const char *name, const char *args, int64_t expected)
{
    struct json_value p = {0}, out = {0};
    bool ok = json_read(&p, args, strlen(args)) && rpc_table_execute(t, name, &p, &out) &&
        out.type == JSON_INT && json_get_int(&out) == expected;
    json_free(&p);
    json_free(&out);
    return ok;
}

static int mining_rate_extra(struct rpc_table *t, struct block_index *blocks)
{
    int failures = 0;
    const struct rpc_command *alias = rpc_table_find(t, "getnetworkhashps");
    struct json_value args = {0}, out = {0};
    json_set_array(&args);
    bool ok = alias && alias->actor(&args, true, &out);
    const char *help = json_get_str(&out);
    MT_CHECK("network hash alias help names deprecation and defaults", ok && help &&
        strstr(help, "getnetworkhashps") && strstr(help, "DEPRECATED") &&
        strstr(help, "120") && strstr(help, "-1"));
    json_free(&args);
    json_free(&out);
    args = (struct json_value){0};
    out = (struct json_value){0};
    json_read(&args, "[2147483648]", 12);
    MT_CHECK("network rate rejects out of range", !rpc_table_execute(t, "getnetworksolps", &args, &out));
    json_free(&args);
    json_free(&out);
    blocks[0].nTime = 100; blocks[1].nTime = 140;
    blocks[2].nTime = 110; blocks[3].nTime = 120;
    MT_CHECK("network rate uses min and max timestamps", mining_rate_call(t, "getnetworksolps", "[3,3]", 38));
    return failures;
}


static bool mining_refuses(struct rpc_table *t, const char *name, const char *args,
                           const char *message)
{
    struct json_value p = {0}, out = {0};
    bool ok = json_read(&p, args, strlen(args)) && !rpc_table_execute(t, name, &p, &out);
    const char *got = json_get_str(&out);
    ok = ok && got && strcmp(got, message) == 0;
    json_free(&p);
    json_free(&out);
    return ok;
}

/* Wire-width and malformed-hex refusals: a height above INT32_MAX must not
 * truncate onto a small height, and submitblock must not decode a valid hex
 * prefix of a string that carries bad characters or an odd nibble. */
static int mining_wire_bounds(struct rpc_table *t)
{
    int failures = 0;
    MT_CHECK("getblocksubsidy refuses a height that truncates to 1",
             mining_refuses(t, "getblocksubsidy", "[4294967297]",
                            "height must be in 0..2147483647"));
    MT_CHECK("getblocksubsidy refuses a negative height",
             mining_refuses(t, "getblocksubsidy", "[-1]",
                            "height must be in 0..2147483647"));
    MT_CHECK("submitblock refuses odd-length hex",
             mining_refuses(t, "submitblock", "[\"abc\"]", "Block decode failed"));
    MT_CHECK("submitblock refuses a bad-character suffix",
             mining_refuses(t, "submitblock", "[\"0000zz\"]", "Block decode failed"));
    return failures;
}

static int mining_rate_cases(void)
{
    int failures = 0;
    struct main_state ms;
    main_state_init(&ms);
    struct block_index blocks[4];
    for (int i = 0; i < 4; i++) {
        block_index_init(&blocks[i]);
        blocks[i].nHeight = i;
        blocks[i].nTime = (uint32_t)(100 + i * 10);
        blocks[i].pprev = i ? &blocks[i - 1] : NULL;
        arith_uint256_set_u64(&blocks[i].nChainWork, (uint64_t)(i * i * 170));
    }
    active_chain_move_window_tip(&ms.chain_active, &blocks[3]);
    rpc_mining_set_state(&ms, NULL, NULL);
    reducer_frontier_provable_tip_set(3);
    struct rpc_table t;
    rpc_table_init(&t);
    register_mining_rpc_commands(&t);
    MT_CHECK("network solutions default", mining_rate_call(&t, "getnetworksolps", "[]", 51));
    MT_CHECK("network hash alias and height", mining_rate_call(&t, "getnetworkhashps", "[1,2]", 51));
    MT_CHECK("network averaging window", mining_rate_call(&t, "getnetworksolps", "[-1,1]", 17));
    MT_CHECK("genesis rate zero", mining_rate_call(&t, "getnetworksolps", "[32,0]", 0));
    reducer_frontier_provable_tip_set(2);
    MT_CHECK("network rate uses provable tip", mining_rate_call(&t, "getnetworksolps", "[]", 34));
    reducer_frontier_provable_tip_set(3);
    struct json_value args = {0}, out = {0};
    json_read(&args, "[1,1]", 5);
    ms.chain_active.chain[1] = NULL;
    MT_CHECK("missing historical slot unavailable", !rpc_table_execute(&t, "getnetworksolps", &args, &out));
    ms.chain_active.chain[1] = &blocks[1];
    json_free(&args);
    json_free(&out);
    failures += mining_rate_extra(&t, blocks);
    failures += mining_wire_bounds(&t);
    blocks[0].nTime = blocks[1].nTime = blocks[2].nTime = blocks[3].nTime;
    MT_CHECK("equal times rate zero", mining_rate_call(&t, "getnetworksolps", "[]", 0));
    rpc_mining_set_state(NULL, NULL, NULL);
    reducer_frontier_provable_tip_set(-1);
    main_state_free(&ms);
    return failures;
}


static bool mining_h1_wire_check(struct block_template *tmpl, uint32_t header, uint32_t group)
{
    struct transaction *cb = &tmpl->block.vtx[0];
    struct byte_stream wire; stream_init(&wire, 256);
    struct uint256 fresh;
    struct transaction decoded; transaction_init(&decoded);
    bool ok = transaction_serialize(cb, &wire) && !wire.error && wire.size >= 8;
    if (ok) {
        ok = ReadLE32(wire.data) == header;
        if (group) ok = ok && ReadLE32(wire.data + 4) == group;
    }
    if (ok) {
        struct byte_stream input; stream_init_from_data(&input, wire.data, wire.size);
        ok = transaction_deserialize(&decoded, &input) && !stream_remaining(&input) &&
            decoded.overwintered == (group != 0) && decoded.version_group_id == group &&
            transaction_hash_serialized(cb, &fresh) && uint256_eq(&fresh, &cb->hash) &&
            uint256_eq(&fresh, &tmpl->block.header.hashMerkleRoot);
    }
    transaction_free(&decoded); stream_free(&wire);
    return ok;
}

/* A real template at H1 uses the selected epoch shape. The normal miner
 * updates extranonce before solving; check the final wire and Merkle root. */
static bool mining_h1_wire_case(int32_t overwinter, int32_t sapling,
                                uint32_t header, uint32_t group)
{
    struct chain_params cp = *chain_params_get();
    cp.consensus.vUpgrades[UPGRADE_OVERWINTER].nActivationHeight = overwinter;
    cp.consensus.vUpgrades[UPGRADE_SAPLING].nActivationHeight = sapling;
    struct main_state ms; main_state_init(&ms);
    struct tx_mempool pool; tx_mempool_init(&pool, 0);
    struct coins_view_kv backing;
    if (!coins_view_kv_init(&backing)) { tx_mempool_free(&pool); main_state_free(&ms); return false; }
    struct coins_view_cache cache; coins_view_cache_init(&cache, &backing.view);
    struct block_index parent; block_index_init(&parent);
    parent.nHeight = 0; parent.hashBlock.data[0] = 1;
    parent.phashBlock = &parent.hashBlock;
    struct arith_uint256 limit; uint256_to_arith(&limit, &cp.consensus.powLimit);
    parent.nBits = arith_uint256_get_compact(&limit, false);
    parent.nTime = (uint32_t)GetAdjustedTime();
    active_chain_move_window_tip(&ms.chain_active, &parent);
    struct script script; script_init(&script);
    struct block_template *tmpl = create_new_block(&script, &ms, &cache, &pool, &cp);
    bool ok = tmpl && tmpl->block.num_vtx == 1;
    if (ok) {
        unsigned nonce = 0;
        increment_extra_nonce(&tmpl->block, &parent, &nonce);
        ok = mining_h1_wire_check(tmpl, header, group);
    }
    if (tmpl) { block_template_free(tmpl); free(tmpl); }
    coins_view_cache_free(&cache); tx_mempool_free(&pool); main_state_free(&ms);
    return ok;
}

static int mining_h1_wire_cases(void)
{
    int failures = 0;
    MT_CHECK("H1 pre-Overwinter coinbase wire and merkle", mining_h1_wire_case(2, 2, 1, 0));
    MT_CHECK("H1 Overwinter coinbase wire and merkle", mining_h1_wire_case(0, 2, 0x80000003u, 0x03c48270u));
    MT_CHECK("H1 Sapling coinbase wire and merkle", mining_h1_wire_case(0, 0, 0x80000004u, 0x892f2085u));
    return failures;
}

static bool depends_eq(const struct json_value *txs, size_t idx,
                       const int64_t *want, size_t want_n)
{
    const struct json_value *d = txs ? json_get(json_at(txs, idx), "depends")
                                     : NULL;
    if (!d || json_size(d) != want_n)
        return false;
    for (size_t i = 0; i < want_n; i++)
        if (json_get_int(json_at(d, i)) != want[i])
            return false;
    return true;
}

static int mining_template_depends_cases(void)
{
    int failures = 0;
    struct transaction vtx[4];
    for (int i = 0; i < 4; i++) {
        transaction_init(&vtx[i]);
        vtx[i].version = 1;
    }
    /* vtx[0] coinbase, vtx[1] parent A, vtx[2] child of A, vtx[3] spends A(x2) + child B */
    transaction_alloc(&vtx[0], 1, 1);
    transaction_alloc(&vtx[1], 1, 2);
    memset(vtx[1].vin[0].prevout.hash.data, 0x11, 32);
    vtx[1].vout[0].value = 1000;
    vtx[1].vout[1].value = 2000;
    transaction_compute_hash(&vtx[1]);
    struct uint256 parent_a_id = vtx[1].hash;
    /* Leave vtx[1].hash zeroed to prove depends[] resolves via authoritative
     * wire hash computed by mining_template_data(), not cached .hash. */
    uint256_set_null(&vtx[1].hash);

    transaction_alloc(&vtx[2], 1, 1);
    vtx[2].vin[0].prevout.hash = parent_a_id;
    vtx[2].vin[0].prevout.n = 0;
    vtx[2].vout[0].value = 900;
    transaction_compute_hash(&vtx[2]);

    transaction_alloc(&vtx[3], 3, 1);
    vtx[3].vin[0].prevout.hash = parent_a_id;
    vtx[3].vin[0].prevout.n = 1;
    vtx[3].vin[1].prevout.hash = vtx[2].hash;
    vtx[3].vin[1].prevout.n = 0;
    vtx[3].vin[2].prevout.hash = parent_a_id;
    vtx[3].vin[2].prevout.n = 0;
    vtx[3].vout[0].value = 500;
    transaction_compute_hash(&vtx[3]);

    int64_t fees[4] = { 0, 100, 100, 100 };
    unsigned int sigops[4] = { 0, 1, 1, 2 };
    struct block_template tmpl = {
        .block = { .vtx = vtx, .num_vtx = 4 },
        .tx_fees = fees,
        .tx_sig_ops = sigops,
        .num_entries = 4,
    };
    struct json_value res = {0};
    json_set_object(&res);
    bool ok = rpc_mining_test_template_transactions(&tmpl, &res);
    const struct json_value *txs = json_get(&res, "transactions");
    static const int64_t w1[] = { 1 };
    static const int64_t w2[] = { 1, 2 };
    MT_CHECK("getblocktemplate emits 1-based deduplicated depends[] for tx chains",
             ok && txs && json_size(txs) == 3 &&
             depends_eq(txs, 0, NULL, 0) &&
             depends_eq(txs, 1, w1, 1) &&
             depends_eq(txs, 2, w2, 2));
    json_free(&res);
    for (int i = 0; i < 4; i++)
        transaction_free(&vtx[i]);
    return failures;
}

static void mining_make_op1_tx(struct transaction *tx,
                               const struct uint256 *prev_hash,
                               int64_t value, uint32_t expiry_height)
{
    uint8_t op1[] = {0x51};
    transaction_init(tx);
    transaction_alloc(tx, 1, 1);
    tx->vin[0].prevout.hash = *prev_hash;
    tx->vin[0].prevout.n = 0;
    tx->vout[0].value = value;
    tx->expiry_height = expiry_height;
    script_set(&tx->vout[0].script_pub_key, op1, 1);
    transaction_compute_hash(tx);
}

static bool mining_seed_utxo(struct coins_view_cache *coins,
                             const struct uint256 *txid, int64_t value,
                             int height, bool is_coinbase)
{
    uint8_t op1[] = {0x51};
    struct coins_cache_entry *ce = coins_view_cache_modify_new(coins, txid);
    if (!ce) return false;
    coins_alloc(&ce->coins, 1);
    ce->coins.vout[0].value = value;
    script_set(&ce->coins.vout[0].script_pub_key, op1, 1);
    ce->coins.height = height;
    ce->coins.is_coinbase = is_coinbase;
    return true;
}

static bool mining_add_entry(struct tx_mempool *pool,
                             const struct transaction *tx,
                             int64_t fee, bool no_deps, bool spends_cb)
{
    struct mempool_entry e;
    mempool_entry_init(&e, tx, fee, 1700000000, 0, 200, no_deps, spends_cb, 0);
    bool added = tx_mempool_add_unchecked(pool, &tx->hash, &e);
    mempool_entry_free(&e);
    return added;
}

static bool mining_check_topological_template(struct main_state *ms,
                                              struct coins_view_cache *coins,
                                              struct tx_mempool *pool,
                                              const struct uint256 *p_hash,
                                              const struct uint256 *c_hash)
{
    uint8_t op1[] = {0x51};
    struct script cb_spk;
    script_init(&cb_spk);
    script_set(&cb_spk, op1, 1);
    chain_params_select(CHAIN_REGTEST);
    struct block_template *bt = create_new_block(
        &cb_spk, ms, coins, pool, chain_params_get());
    bool ok = bt != NULL && bt->block.num_vtx == 3 &&
              uint256_eq(&bt->block.vtx[1].hash, p_hash) &&
              uint256_eq(&bt->block.vtx[2].hash, c_hash) &&
              bt->tx_fees[0] == -(2 * COIN_VALUE);
    if (bt) {
        block_template_free(bt);
        free(bt);
    }
    chain_params_select(CHAIN_MAIN);
    return ok;
}

static int mining_topological_chain_cases(void)
{
    int failures = 0;
    struct main_state ms;
    main_state_init(&ms);
    struct block_index parent = {0};
    struct uint256 prev_hash, root_utxo, immature_cb, dummy_in;
    memset(prev_hash.data, 0x42, 32);
    memset(root_utxo.data, 0x11, 32);
    memset(immature_cb.data, 0x22, 32);
    memset(dummy_in.data, 0x33, 32);
    parent.phashBlock = &prev_hash;
    parent.nHeight = 200;
    parent.nTime = 1700000000;
    parent.nBits = 0x2007ffffu;

    struct tx_mempool pool;
    tx_mempool_init(&pool, 0);
    struct coins_view null_view = {0};
    struct coins_view_cache coins;
    coins_view_cache_init(&coins, &null_view);

    bool ok = active_chain_install_tip_slot(&ms.chain_active, &parent) &&
              mining_seed_utxo(&coins, &root_utxo, 10 * COIN_VALUE, 1, false) &&
              mining_seed_utxo(&coins, &immature_cb, 10 * COIN_VALUE, 150, true);

    /* Removing dummy swap-moves child ahead of parent in pool.entries[] so
     * create_new_block MUST emit parent before child topologically. */
    struct transaction tx_dummy, tx_p, tx_c, tx_exp, tx_imm;
    mining_make_op1_tx(&tx_dummy, &dummy_in, COIN_VALUE, 0);
    mining_make_op1_tx(&tx_p, &root_utxo, 9 * COIN_VALUE, 0);
    mining_make_op1_tx(&tx_c, &tx_p.hash, 8 * COIN_VALUE, 0);
    mining_make_op1_tx(&tx_exp, &tx_c.hash, 7 * COIN_VALUE, 200);
    mining_make_op1_tx(&tx_imm, &immature_cb, 9 * COIN_VALUE, 0);

    ok = ok && mining_add_entry(&pool, &tx_dummy, 0, true, false);
    ok = ok && mining_add_entry(&pool, &tx_p, COIN_VALUE, true, false);
    ok = ok && mining_add_entry(&pool, &tx_c, COIN_VALUE, false, false);
    tx_mempool_remove(&pool, &tx_dummy.hash);
    ok = ok && mining_add_entry(&pool, &tx_exp, COIN_VALUE, false, false);
    ok = ok && mining_add_entry(&pool, &tx_imm, COIN_VALUE, true, true);
    ok = ok && pool.num_entries >= 2 &&
         uint256_eq(&pool.entries[0].tx.hash, &tx_c.hash);
    if (ok)
        ok = mining_check_topological_template(&ms, &coins, &pool,
                                               &tx_p.hash, &tx_c.hash);

    transaction_free(&tx_dummy);
    transaction_free(&tx_p);
    transaction_free(&tx_c);
    transaction_free(&tx_exp);
    transaction_free(&tx_imm);
    coins_view_cache_free(&coins);
    tx_mempool_free(&pool);
    main_state_free(&ms);
    MT_CHECK("topological chain ordering + skips expired and immature", ok);
    return failures;
}

int test_mining(void)
{
    int failures = 0;
    failures += mining_ballot_network_selection();
    failures += mining_legacy_version_six_data();
    failures += mining_private_v6_data();
    failures += mining_template_depends_cases();
    failures += mining_topological_chain_cases();

    printf("mining: register_mining_rpc_commands accepts table... ");
    {
        struct rpc_table t;
        rpc_table_init(&t);
        register_mining_rpc_commands(&t);
        /* Should have registered at least getblocktemplate, getmininginfo,
         * getnetworkhashps, generate, setgenerate */
        bool ok = (t.num_commands >= 3);
        if (ok) printf("OK (%zu commands)\n", t.num_commands);
        else { printf("FAIL (%zu commands)\n", t.num_commands); failures++; }
    }

    printf("mining: getmininginfo registered... ");
    {
        struct rpc_table t;
        rpc_table_init(&t);
        register_mining_rpc_commands(&t);
        bool found = false;
        for (size_t i = 0; i < t.num_commands; i++) {
            if (strcmp(t.commands[i].name, "getmininginfo") == 0) {
                found = true;
                break;
            }
        }
        if (found) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    printf("mining: getblocktemplate registered... ");
    {
        struct rpc_table t;
        rpc_table_init(&t);
        register_mining_rpc_commands(&t);
        bool found = false;
        for (size_t i = 0; i < t.num_commands; i++) {
            if (strcmp(t.commands[i].name, "getblocktemplate") == 0) {
                found = true;
                break;
            }
        }
        if (found) printf("OK\n");
        else { printf("FAIL\n"); failures++; }
    }

    failures += mining_h1_wire_cases() + mining_template_time_cases() + mining_ballot_cases() + mining_rate_cases();
#if !defined(_WIN32)
    MT_CHECK("three accepted ballot blocks each carry their vote", mining_batch_real_node());
#endif
    return failures;
}
