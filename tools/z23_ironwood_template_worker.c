/* purpose: Solve private Ironwood templates while preserving transaction bytes and order. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "base/hex.h"
#include "base/serialize_le.h"
#include "bloom/merkle.h"
#include "base/safe_alloc.h"
#include "chain/chainparams.h"
#include "core/serialize.h"
#include "core/hash.h"
#include "crypto/equihash.h"
#include "json/json.h"
#include "mining/miner.h"
#include "primitives/block.h"
#include "primitives/transaction_v6_decode.h"
#include "validation/main_constants.h"
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { TEMPLATE_LIMIT = 16000000 };
volatile sig_atomic_t g_shutdown_requested = 0;

static bool read_template(const char *path, struct json_value *json)
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    char *buf = zcl_malloc(TEMPLATE_LIMIT + 1, "template JSON");
    if (!buf) { fclose(f); return false; }
    size_t n = fread(buf, 1, TEMPLATE_LIMIT + 1, f);
    bool ok = n <= TEMPLATE_LIMIT && !ferror(f) && feof(f);
    if (fclose(f)) ok = false;
    if (ok) ok = json_read(json, buf, n);
    free(buf);
    return ok;
}

static bool legacy_template_txid(const struct transaction *tx, uint8_t *raw,
                                 size_t size, struct uint256 *id)
{
    struct byte_stream encoded;
    stream_init(&encoded, 256);
    bool ok = transaction_serialize(tx, &encoded) && !encoded.error &&
              encoded.size == size && !memcmp(encoded.data, raw, size);
    stream_free(&encoded);
    if (ok) hash256(raw, size, id->data);
    return ok;
}

/* The node owns contextual admission. The solver verifies the advertised txid
 * and carries the exact framed bytes through to its solved result. */
static bool template_txid(uint8_t *raw, size_t size, bool first, struct uint256 *id)
{
    struct transaction tx;
    transaction_init(&tx);
    struct byte_stream in;
    stream_init_from_data(&in, raw, size);
    bool v6 = size >= 8 && zcl_read_u32_le(raw) == (UINT32_C(0x80000000) | IRONWOOD_TX_VERSION) &&
              zcl_read_u32_le(raw + 4) == IRONWOOD_VERSION_GROUP_ID;
    bool ok = v6 ? transaction_v6_decode_prefix(&tx, &in, size) : transaction_deserialize(&tx, &in);
    ok = ok && !in.error && !stream_remaining(&in) && transaction_is_coinbase(&tx) == first;
    if (ok && first && !v6) ok = tx.num_vout > 0;
    if (ok) {
        if (v6) *id = tx.hash;
        else ok = legacy_template_txid(&tx, raw, size, id);
    }
    transaction_free(&tx);
    return ok;
}

static bool hex_hash(const char *s, struct uint256 *out)
{
    uint8_t check[32];
    if (!s || strlen(s) != 64 || !zcl_hex_decode(s, check, sizeof check)) return false;
    uint256_set_hex(out, s);
    return true;
}

static bool integer(const struct json_value *obj, const char *key, int64_t min,
                    int64_t max, int64_t *out)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type != JSON_INT || v->val.i < min || v->val.i > max) return false;
    *out = v->val.i;
    return true;
}

static bool template_header(const struct json_value *obj, struct block *block, int *height)
{
    int64_t h, version, time;
    const char *bits = json_get_str(json_get(obj, "bits"));
    if (!integer(obj, "height", 1, INT_MAX, &h) ||
        !integer(obj, "version", 4, 4, &version) ||
        !integer(obj, "curtime", 0, UINT32_MAX, &time) || !bits || strlen(bits) != 8 ||
        !hex_hash(json_get_str(json_get(obj, "previousblockhash")), &block->header.hashPrevBlock) ||
        !hex_hash(json_get_str(json_get(obj, "finalsaplingroothash")), &block->header.hashFinalSaplingRoot)) return false;
    uint8_t check[4];
    if (!zcl_hex_decode(bits, check, sizeof check)) return false;
    errno = 0;
    char *end = NULL;
    unsigned long nbits = strtoul(bits, &end, 16);
    if (errno || !end || *end || nbits > UINT32_MAX) return false;
    block->header.nVersion = (int32_t)version;
    block->header.nTime = (uint32_t)time;
    block->header.nBits = (uint32_t)nbits;
    *height = (int)h;
    return true;
}

static bool append_entry(const struct json_value *entry, bool first,
                         struct byte_stream *body, struct uint256 *id)
{
    const char *hex = json_get_str(json_get(entry, "data"));
    if (!hex) return false;
    size_t chars = strlen(hex);
    size_t size = chars / 2;
    if (!size || chars % 2 || size > body->capacity - body->size) return false;
    uint8_t *raw = body->data + body->size;
    if (!zcl_hex_decode(hex, raw, size) || !template_txid(raw, size, first, id)) return false;
    const struct json_value *hash = json_get(entry, "hash");
    if (!first || hash) {
        struct uint256 claimed;
        if (!hex_hash(json_get_str(hash), &claimed) || !uint256_eq(&claimed, id)) return false;
    }
    body->size += size;
    return true;
}

static bool template_body(const struct json_value *obj, size_t limit,
                          struct byte_stream *body, struct uint256 *root)
{
    const struct json_value *txs = json_get(obj, "transactions");
    const struct json_value *cb = json_get(obj, "coinbasetxn");
    if (!txs || txs->type != JSON_ARR || !cb || cb->type != JSON_OBJ) return false;
    size_t extra = json_size(txs);
    /* Even an empty legacy transaction requires ten wire bytes. */
    if (extra >= limit / 10) return false;
    size_t count = extra + 1;
    struct uint256 *ids = zcl_calloc(count, sizeof *ids, "template Merkle leaves");
    if (!ids) return false;
    bool ok = stream_write_compact_size(body, count) && append_entry(cb, true, body, ids);
    for (size_t i = 0; ok && i < extra; ++i)
        ok = append_entry(json_at(txs, i), false, body, &ids[i + 1]);
    if (ok) {
        bool mutated = false;
        *root = merkle_root_mutated_in_place(ids, count, &mutated);
        ok = !mutated;
    }
    free(ids);
    return ok;
}

static bool write_block(const struct block *block, int height, const struct byte_stream *body,
                        size_t limit)
{
    struct byte_stream out;
    stream_init(&out, 256);
    bool ok = block_header_serialize(&block->header, &out) && out.size <= limit &&
              body->size <= limit - out.size && stream_write(&out, body->data, body->size);
    if (ok) {
        for (size_t i = 0; i < out.size; ++i) if (printf("%02x", out.data[i]) < 0) { ok = false; break; }
        if (putchar('\n') == EOF || fflush(stdout)) ok = false;
    }
    if (ok) {
        struct uint256 hash;
        char hex[65];
        block_header_get_hash(&block->header, &hash);
        uint256_get_hex(&hash, hex);
        fprintf(stderr, "height=%d hash=%s bytes=%zu\n", height, hex, out.size);
    }
    stream_free(&out);
    return ok;
}

static bool solve_template(const struct json_value *json)
{
    const struct json_value *obj = json_get(json, "result");
    int64_t limit = MAX_BLOCK_SIZE;
    if (json_get(obj, "sizelimit") && !integer(obj, "sizelimit", 1, MAX_BLOCK_SIZE, &limit)) return false;
    struct block block;
    block_init(&block);
    int height = 0;
    if (!template_header(obj, &block, &height)) return false;
    const struct chain_params *params = chain_params_get();
    struct equihash_params pow;
    equihash_params_init(&pow, chain_params_equihash_n(params, height), chain_params_equihash_k(params, height));
    size_t header_size = BLOCK_HEADER_SIZE + compact_size_sizeof(pow.solution_width) + pow.solution_width;
    if (header_size >= (size_t)limit) return false;
    size_t room = (size_t)limit - header_size;
    struct byte_stream body;
    stream_init(&body, room);
    bool ok = body.data && template_body(obj, room, &body, &block.header.hashMerkleRoot) &&
              mine_block_pow(&block, height, chain_params_get(), 0) &&
              write_block(&block, height, &body, (size_t)limit);
    stream_free(&body);
    block_free(&block);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: z23_ironwood_template_worker TEMPLATE.json\n"); return 2; }
    struct json_value json = {0};
    bool ok = read_template(argv[1], &json) && chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD) &&
              solve_template(&json);
    if (!ok) fprintf(stderr, "Ironwood template worker: invalid template or solve failed\n");
    json_free(&json);
    return ok ? 0 : 1;
}
