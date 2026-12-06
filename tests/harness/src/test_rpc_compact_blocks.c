/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Disk-backed getcompactblocks coverage, called from test_rpc_safety. All
 * blocks, transactions and chain state are local fixtures. */

#include "test/test_core.h"

#include "base/hex.h"
#include "chain/chain.h"
#include "../../../engine/controllers/src/blockchain_controller_compact_blocks.h"
#include "controllers/blockchain_controller.h"
#include "core/uint256.h"
#include "jobs/reducer_frontier.h"
#include "json/json.h"
#include "primitives/block.h"
#include "rpc/server.h"
#include "storage/disk_block_io.h"
#include "util/safe_alloc.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define RCB_CHECK(name, expr) do {                              \
    printf("rpc_compact_blocks: %s... ", (name));             \
    if (expr) { printf("OK\n"); }                              \
    else { printf("FAIL\n"); failures++; }                     \
} while (0)

struct rcb_fixture {
    char dir[256];
    struct main_state ms;
    struct block bodies[2];
    struct uint256 hashes[2];
    struct block_index *indices[2];
    struct rpc_table table;
    bool ms_ready;
    bool ok;
};

static bool rcb_transparent_tx(struct transaction *tx, int height)
{
    transaction_init(tx);
    tx->version = 2;
    if (!transaction_alloc(tx, 1, 1))
        return false;
    tx->vin[0].prevout.n = UINT32_MAX;
    tx->vin[0].sequence = UINT32_MAX;
    tx->vout[0].value = 1000 + height;
    transaction_compute_hash(tx);
    return true;
}

static bool rcb_sapling_tx(struct transaction *tx)
{
    transaction_init(tx);
    tx->overwintered = true;
    tx->version = SAPLING_TX_VERSION;
    tx->version_group_id = SAPLING_VERSION_GROUP_ID;
    tx->expiry_height = 2;
    tx->v_shielded_spend = zcl_calloc(1, sizeof(*tx->v_shielded_spend),
                                      "rpc_compact_blocks.spend");
    tx->v_shielded_output = zcl_calloc(1, sizeof(*tx->v_shielded_output),
                                       "rpc_compact_blocks.output");
    if (!tx->v_shielded_spend || !tx->v_shielded_output)
        return false;
    tx->num_shielded_spend = 1;
    tx->num_shielded_output = 1;
    struct spend_description *spend = &tx->v_shielded_spend[0];
    struct output_description *output = &tx->v_shielded_output[0];
    for (size_t i = 0; i < 32; i++) {
        spend->nullifier.data[i] = (uint8_t)(0x10 + i);
        output->cm.data[i] = (uint8_t)(0x40 + i);
        output->ephemeral_key.data[i] = (uint8_t)(0x60 + i);
    }
    for (size_t i = 0; i < sizeof(output->enc_ciphertext); i++)
        output->enc_ciphertext[i] = (uint8_t)i;
    transaction_compute_hash(tx);
    return true;
}

static bool rcb_body_build(struct block *body, int height,
                           const struct uint256 *prev,
                           const struct transaction *sapling)
{
    block_init(body);
    body->header.nVersion = 4;
    body->header.nTime = 1700000000u + (uint32_t)height * 150u;
    body->header.nBits = 0x2000ffff;
    body->header.nSolutionSize = MAX_SOLUTION_SIZE;
    memset(body->header.nSolution, 0x5a + height, MAX_SOLUTION_SIZE);
    if (prev)
        body->header.hashPrevBlock = *prev;
    for (size_t i = 0; i < 32; i++)
        body->header.hashFinalSaplingRoot.data[i] =
            (uint8_t)(0x80 + height * 32 + i);

    struct transaction transparent;
    if (!rcb_transparent_tx(&transparent, height))
        return false;
    size_t count = sapling ? 2 : 1;
    body->vtx = zcl_calloc(count, sizeof(*body->vtx), "rpc_compact_blocks.vtx");
    bool ok = body->vtx != NULL;
    if (ok) {
        body->num_vtx = count;
        for (size_t i = 0; i < count; i++)
            transaction_init(&body->vtx[i]);
        ok = transaction_copy(&body->vtx[0], &transparent);
    }
    if (ok && sapling)
        ok = transaction_copy(&body->vtx[1], sapling);
    transaction_free(&transparent);
    return ok;
}

static bool rcb_body_persist(struct rcb_fixture *fx, int height)
{
    struct block *body = &fx->bodies[height];
    block_get_hash(body, &fx->hashes[height]);
    struct disk_block_pos pos;
    disk_block_pos_init(&pos);
    const unsigned char msg_start[4] = {0x24, 0xe9, 0x27, 0x64};
    if (!write_block_to_disk(body, &pos, fx->dir, msg_start))
        return false;
    struct block_index *index = chainstate_insert_block_index(
        (struct chainstate *)&fx->ms, &fx->hashes[height]);
    if (!index)
        return false;
    fx->indices[height] = index;
    index->nHeight = height;
    index->pprev = height ? fx->indices[height - 1] : NULL;
    index->nVersion = body->header.nVersion;
    index->nTime = body->header.nTime;
    index->nBits = body->header.nBits;
    index->hashFinalSaplingRoot = body->header.hashFinalSaplingRoot;
    index->nTx = body->num_vtx;
    index->nChainTx = height ? fx->indices[height - 1]->nChainTx + body->num_vtx
                             : body->num_vtx;
    block_index_disk_pos_store(index, pos.nFile, pos.nPos);
    block_index_status_fetch_or(index, BLOCK_HAVE_DATA | BLOCK_VALID_SCRIPTS);
    return true;
}

static bool rcb_fixture_setup(struct rcb_fixture *fx)
{
    memset(fx, 0, sizeof(*fx));
    test_reset_shared_globals();
    test_make_tmpdir(fx->dir, sizeof(fx->dir), "rpc_compact_blocks", "disk");
    main_state_init(&fx->ms);
    fx->ms_ready = true;
    rpc_table_init(&fx->table);

    struct transaction sapling;
    bool ok = rcb_sapling_tx(&sapling);
    if (ok)
        ok = rcb_body_build(&fx->bodies[0], 0, NULL, NULL);
    if (ok)
        ok = rcb_body_persist(fx, 0);
    if (ok)
        ok = rcb_body_build(&fx->bodies[1], 1, &fx->hashes[0], &sapling);
    if (ok)
        ok = rcb_body_persist(fx, 1);
    if (ok)
        ok = active_chain_move_window_tip(&fx->ms.chain_active, fx->indices[1]);
    transaction_free(&sapling);
    if (!ok)
        return false;

    reducer_frontier_provable_tip_set(1);
    rpc_blockchain_set_state(&fx->ms, NULL, fx->dir);
    register_blockchain_rpc_commands(&fx->table);
    set_rpc_warmup_finished();
    fx->ok = true;
    return true;
}

static bool rcb_call(struct rcb_fixture *fx, int64_t start, int64_t end,
                     struct json_value *result)
{
    struct json_value params = {0};
    struct json_value value = {0};
    json_set_array(&params);
    json_set_int(&value, start);
    bool ok = json_push_back(&params, &value);
    json_set_int(&value, end);
    ok = json_push_back(&params, &value) && ok;
    if (ok)
        ok = rpc_table_execute(&fx->table, "getcompactblocks", &params, result);
    json_free(&value);
    json_free(&params);
    return ok;
}

static bool rcb_string_is(const struct json_value *object, const char *key,
                          const char *expected)
{
    const char *actual = json_get_str(json_get(object, key));
    return actual && strcmp(actual, expected) == 0;
}

static bool rcb_int_is(const struct json_value *object, const char *key,
                       int64_t expected)
{
    const struct json_value *value = json_get(object, key);
    return value && value->type == JSON_INT && json_get_int(value) == expected;
}

static bool rcb_header_matches(const struct rcb_fixture *fx, int height,
                               const struct json_value *row)
{
    char hash[65];
    char prev[65];
    char root[65];
    uint256_get_hex(&fx->hashes[height], hash);
    uint256_get_hex(&fx->bodies[height].header.hashPrevBlock, prev);
    uint256_get_hex(&fx->bodies[height].header.hashFinalSaplingRoot, root);
    return rcb_int_is(row, "height", height) &&
        rcb_string_is(row, "hash", hash) &&
        rcb_string_is(row, "prev_hash", prev) &&
        rcb_int_is(row, "time", fx->bodies[height].header.nTime) &&
        rcb_string_is(row, "sapling_root", root);
}

static bool rcb_spend_matches(const struct json_value *tx)
{
    const struct json_value *spends = json_get(tx, "spends");
    const struct json_value *row = spends && json_size(spends) == 1
        ? json_at(spends, 0) : NULL;
    char nf[65];
    zcl_hex_encode((const uint8_t[]){
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 32, nf);
    return row && rcb_string_is(row, "nf", nf);
}

static bool rcb_output_matches(const struct rcb_fixture *fx,
                               const struct json_value *tx)
{
    const struct json_value *outputs = json_get(tx, "outputs");
    const struct json_value *row = outputs && json_size(outputs) == 1
        ? json_at(outputs, 0) : NULL;
    if (!row)
        return false;
    const struct output_description *output =
        &fx->bodies[1].vtx[1].v_shielded_output[0];
    char cmu[65];
    char epk[65];
    char ciphertext[2 * ZCL_COMPACT_CIPHERTEXT_PREFIX_BYTES + 1];
    zcl_hex_encode(output->cm.data, 32, cmu);
    zcl_hex_encode(output->ephemeral_key.data, 32, epk);
    zcl_hex_encode(output->enc_ciphertext,
                   ZCL_COMPACT_CIPHERTEXT_PREFIX_BYTES, ciphertext);
    const char *actual = json_get_str(json_get(row, "ciphertext"));
    return rcb_string_is(row, "cmu", cmu) &&
        rcb_string_is(row, "epk", epk) && actual &&
        strlen(actual) == 2 * ZCL_COMPACT_CIPHERTEXT_PREFIX_BYTES &&
        strcmp(actual, ciphertext) == 0;
}

static int rcb_check_success(struct rcb_fixture *fx)
{
    int failures = 0;
    struct json_value result = {0};
    bool accepted = rcb_call(fx, 0, 1, &result);
    const struct json_value *first = json_at(&result, 0);
    const struct json_value *second = json_at(&result, 1);
    const struct json_value *vtx = json_get(second, "vtx");
    const struct json_value *tx = vtx && json_size(vtx) == 1
        ? json_at(vtx, 0) : NULL;
    char txid[65];
    uint256_get_hex(&fx->bodies[1].vtx[1].hash, txid);

    RCB_CHECK("two verified blocks returned",
              accepted && result.type == JSON_ARR && json_size(&result) == 2);
    RCB_CHECK("transparent block header exact", rcb_header_matches(fx, 0, first));
    RCB_CHECK("transparent-only block has empty vtx",
              json_get(first, "vtx") && json_size(json_get(first, "vtx")) == 0);
    RCB_CHECK("Sapling block header exact", rcb_header_matches(fx, 1, second));
    RCB_CHECK("only Sapling transaction retained at block index one",
              tx && rcb_int_is(tx, "index", 1) && rcb_string_is(tx, "txid", txid));
    RCB_CHECK("nullifier exact wire bytes", tx && rcb_spend_matches(tx));
    RCB_CHECK("cmu epk and 52-byte ciphertext exact",
              tx && rcb_output_matches(fx, tx));
    RCB_CHECK("success respects method response cap",
              json_write(&result, NULL, 0) <= ZCL_COMPACT_BLOCKS_MAX_RESPONSE_BYTES);
    json_free(&result);
    return failures;
}

static bool rcb_refusal_is(struct json_value *result, int code,
                           const char *message)
{
    return result->type == JSON_OBJ && rcb_int_is(result, "code", code) &&
        rcb_string_is(result, "message", message) &&
        rcb_string_is(result, "method", "getcompactblocks");
}

static int rcb_check_refusals(struct rcb_fixture *fx)
{
    int failures = 0;
    struct json_value result = {0};
    bool accepted = rcb_call(fx, -1, 0, &result);
    RCB_CHECK("negative start rejected with typed error",
              !accepted && rcb_refusal_is(&result, RPC_INVALID_PARAMS,
                                          "Block heights must be non-negative"));
    json_free(&result);

    json_init(&result);
    accepted = rcb_call(fx, 1, 0, &result);
    RCB_CHECK("inverted range rejected with typed error",
              !accepted && rcb_refusal_is(&result, RPC_INVALID_PARAMS,
                                          "End height must not be below start height"));
    json_free(&result);

    json_init(&result);
    accepted = rcb_call(fx, 0, 100, &result);
    RCB_CHECK("101-block range rejected before chain lookup",
              !accepted && rcb_refusal_is(&result, RPC_INVALID_PARAMS,
                                          "Compact block range exceeds 100 blocks"));
    json_free(&result);

    json_init(&result);
    accepted = rcb_call(fx, 0, 2, &result);
    RCB_CHECK("height above provable tip rejected",
              !accepted && rcb_refusal_is(&result, RPC_INVALID_PARAMS,
                                          "Block height above provable tip"));
    json_free(&result);

    json_init(&result);
    block_index_status_clear_bits(fx->indices[1], BLOCK_HAVE_DATA);
    accepted = rcb_call(fx, 0, 1, &result);
    block_index_status_fetch_or(fx->indices[1], BLOCK_HAVE_DATA);
    RCB_CHECK("missing body rejects whole response without partial blocks",
              !accepted && rcb_refusal_is(&result, RPC_INTERNAL_ERROR,
                                          "Block body unavailable at height 1") &&
              json_get(&result, "vtx") == NULL);
    json_free(&result);
    return failures;
}

static int rcb_fixture_cleanup(struct rcb_fixture *fx)
{
    rpc_blockchain_set_state(NULL, NULL, NULL);
    reducer_frontier_provable_tip_reset();
    if (fx->ms_ready)
        main_state_free(&fx->ms);
    for (size_t i = 0; i < 2; i++)
        block_free(&fx->bodies[i]);
    bool ok = test_rm_rf_recursive(fx->dir) == 0;
    test_reset_shared_globals();
    return ok ? 0 : 1;
}

int rcb_run_tests(void);
int rcb_run_tests(void)
{
    int failures = 0;
    static struct rcb_fixture fx;
    bool setup = rcb_fixture_setup(&fx);
    RCB_CHECK("isolated disk-backed chain fixture", setup);
    if (setup) {
        failures += rcb_check_success(&fx);
        failures += rcb_check_refusals(&fx);
    }
    failures += rcb_fixture_cleanup(&fx);
    return failures;
}
