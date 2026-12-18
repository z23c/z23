/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: render public Sprout and Sapling descriptions for beta15 wallet RPCs.
 */
#include "controllers/transaction_controller_internal.h"
#include "base/hex.h"

static bool put_hash(struct json_value *row, const char *key, const struct uint256 *hash)
{
    char text[65];
    uint256_get_hex(hash, text);
    return json_push_kv_str(row, key, text);
}

static bool put_bytes(struct json_value *row, const char *key, const uint8_t *bytes, size_t size)
{
    char text[2 * ZC_SAPLING_ENCCIPHERTEXT_SIZE + 1];
    if (size > (sizeof(text) - 1) / 2) return false;
    zcl_hex_encode(bytes, size, text);
    return json_push_kv_str(row, key, text);
}

static bool append_text(struct json_value *list, const char *text)
{
    struct json_value value = {0};
    json_set_str(&value, text);
    bool ok = value.type == JSON_STR && json_push_back(list, &value);
    json_free(&value);
    return ok;
}

static bool put_hashes(struct json_value *row, const char *key, const struct uint256 *hashes, size_t count)
{
    struct json_value list = {0};
    json_set_array(&list);
    bool ok = true;
    for (size_t i = 0; ok && i < count; i++) {
        char text[65];
        uint256_get_hex(&hashes[i], text);
        ok = append_text(&list, text);
    }
    ok = ok && json_push_kv(row, key, &list);
    json_free(&list);
    return ok;
}

static bool put_ciphertexts(struct json_value *row, const struct js_description *js)
{
    struct json_value list = {0};
    json_set_array(&list);
    bool ok = true;
    for (size_t i = 0; ok && i < ZC_NUM_JS_OUTPUTS; i++) {
        char text[2 * ZC_SPROUT_CIPHERTEXT_SIZE + 1];
        zcl_hex_encode(js->ciphertexts[i], sizeof(js->ciphertexts[i]), text);
        ok = append_text(&list, text);
    }
    ok = ok && json_push_kv(row, "ciphertexts", &list);
    json_free(&list);
    return ok;
}

static bool render_joinsplit(struct json_value *row, const struct js_description *js)
{
    return json_push_kv_fixed8(row, "vpub_old", js->vpub_old) &&
           json_push_kv_fixed8(row, "vpub_new", js->vpub_new) &&
           put_hash(row, "anchor", &js->anchor) &&
           put_hashes(row, "nullifiers", js->nullifiers, ZC_NUM_JS_INPUTS) &&
           put_hashes(row, "commitments", js->commitments, ZC_NUM_JS_OUTPUTS) &&
           put_hash(row, "onetimePubKey", &js->ephemeral_key) &&
           put_hash(row, "randomSeed", &js->random_seed) &&
           put_hashes(row, "macs", js->macs, ZC_NUM_JS_INPUTS) &&
           put_bytes(row, "proof", js->proof, js->use_groth ? GROTH_PROOF_SIZE : PHGR_PROOF_SIZE) &&
           put_ciphertexts(row, js);
}

bool rpc_push_joinsplit_descriptions(struct json_value *result, const struct transaction *tx)
{
    struct json_value list = {0};
    json_set_array(&list);
    bool ok = true;
    for (size_t i = 0; ok && i < tx->num_joinsplit; i++) {
        struct json_value row = {0};
        json_set_object(&row);
        ok = render_joinsplit(&row, &tx->v_joinsplit[i]) && json_push_back(&list, &row);
        json_free(&row);
    }
    ok = ok && json_push_kv(result, "vjoinsplit", &list);
    json_free(&list);
    return ok;
}

static bool render_spend(struct json_value *row, const struct spend_description *spend)
{
    return put_hash(row, "cv", &spend->cv) &&
           put_hash(row, "anchor", &spend->anchor) &&
           put_hash(row, "nullifier", &spend->nullifier) &&
           put_hash(row, "rk", &spend->rk) &&
           put_bytes(row, "proof", spend->zkproof, sizeof(spend->zkproof)) &&
           put_bytes(row, "spendAuthSig", spend->spend_auth_sig, sizeof(spend->spend_auth_sig));
}

static bool render_output(struct json_value *row, const struct output_description *output)
{
    return put_hash(row, "cv", &output->cv) &&
           put_hash(row, "cmu", &output->cm) &&
           put_hash(row, "ephemeralKey", &output->ephemeral_key) &&
           put_bytes(row, "encCiphertext", output->enc_ciphertext, sizeof(output->enc_ciphertext)) &&
           put_bytes(row, "outCiphertext", output->out_ciphertext, sizeof(output->out_ciphertext)) &&
           put_bytes(row, "proof", output->zkproof, sizeof(output->zkproof));
}

static bool put_descriptions(struct json_value *result, const struct transaction *tx, bool spends)
{
    struct json_value list = {0};
    json_set_array(&list);
    size_t count = spends ? tx->num_shielded_spend : tx->num_shielded_output;
    bool ok = true;
    for (size_t i = 0; ok && i < count; i++) {
        struct json_value row = {0};
        json_set_object(&row);
        ok = spends ? render_spend(&row, &tx->v_shielded_spend[i]) :
                      render_output(&row, &tx->v_shielded_output[i]);
        ok = ok && json_push_back(&list, &row);
        json_free(&row);
    }
    ok = ok && json_push_kv(result, spends ? "vShieldedSpend" : "vShieldedOutput", &list);
    json_free(&list);
    return ok;
}

bool rpc_push_sapling_descriptions(struct json_value *result, const struct transaction *tx)
{
    return put_descriptions(result, tx, true) && put_descriptions(result, tx, false) &&
           ((!tx->num_shielded_spend && !tx->num_shielded_output) ||
            put_bytes(result, "bindingSig", tx->binding_sig, sizeof(tx->binding_sig)));
}
