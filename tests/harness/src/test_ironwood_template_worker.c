/* purpose: Check exact private template solving and unsupported input refusal. */
/* H216 public template, SHA256 2a25d673b08163dd4f2cba77e4afb7f4aaff9b00c23ae76415154ce6bd93b734. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "test/test_core.h"
#include "base/hex.h"
#include "bloom/merkle.h"
#include "chain/chainparams.h"
#include "chain/pow.h"
#include "core/serialize.h"
#include "domain/consensus/equihash.h"
#include "json/json.h"
#include "primitives/block.h"
#include "primitives/transaction_v6_decode.h"
#include "util/spawn.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool read_fixture(const char *path, char *text, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    size_t n = fread(text, 1, cap - 1, f);
    bool ok = !ferror(f) && feof(f);
    if (fclose(f)) ok = false;
    text[n] = '\0';
    return ok;
}

#if defined(_WIN32)
static int capture_worker(const char *const argv[], char *output, size_t cap)
{
    int status = test_spawn_capture_env_public(argv, NULL, output, cap);
    if (status == 0) {
        char *end = strchr(output, '\n');
        if (!end) return -1;
        if (end > output && end[-1] == '\r') --end;
        *end = '\0';
        return 0;
    }
    if (status == 1 && (!strcmp(output, "Ironwood template worker: invalid template or solve failed\n") ||
                        !strcmp(output, "Ironwood template worker: invalid template or solve failed\r\n"))) {
        output[0] = '\0';
        return 1;
    }
    return -1;
}
#else
static int capture_worker(const char *const argv[], char *output, size_t cap)
{
    struct zcl_spawn_binary_observation obs = {0};
    struct zcl_result result = zcl_spawn_capture_binary(argv, output, cap - 1, 120000, &obs);
    if (!obs.exit_observed || obs.timed_out || obs.overflow || !obs.eof || obs.output_len >= cap) return -1;
    size_t n = obs.output_len;
    if (n && output[n - 1] == '\n') --n;
    output[n] = '\0';
    if (result.ok && obs.exit_code == 0) return 0;
    return obs.exit_code == 1 ? 1 : -1;
}
#endif

static int run_worker(const char *path, char *output, size_t cap)
{
    if (!output || cap < 2) return -1;
    output[0] = '\0';
    const char *const argv[] = {"build/bin/z23_ironwood_template_worker", path, NULL};
    return capture_worker(argv, output, cap);
}

static bool check_coinbase(const struct block *b, const char *fixture)
{
    struct json_value root = {0};
    bool ok = json_read(&root, fixture, strlen(fixture));
    const struct json_value *obj = json_get(&root, "result");
    const char *expected = json_get_str(json_get(json_get(obj, "coinbasetxn"), "data"));
    struct byte_stream tx;
    stream_init(&tx, 256);
    uint8_t raw[2048];
    size_t expected_len = expected ? strlen(expected) : 0;
    if (ok) ok = expected_len && expected_len % 2 == 0 && expected_len <= sizeof raw * 2 &&
        zcl_hex_decode(expected, raw, expected_len / 2) && transaction_serialize(&b->vtx[0], &tx) &&
        tx.size == expected_len / 2 && !memcmp(tx.data, raw, tx.size);
    stream_free(&tx); json_free(&root);
    return ok;
}

static const char coinbase_parent[] = "004a13de2db21655e8ae14b60261046de5eef4e5daca9f80c6532f2079df71a5";

static bool check_block_proof(const struct block *b, const struct uint256 *second,
                              const char *parent_hash)
{
    struct uint256 root_hash, prev, block_hash;
    if (b->vtx[0].version == IRONWOOD_TX_VERSION) root_hash = b->vtx[0].hash;
    else if (!transaction_hash_serialized(&b->vtx[0], &root_hash)) return false;
    if (second) {
        struct uint256 leaves[] = {root_hash, *second};
        root_hash = compute_merkle_root(leaves, 2);
    }
    bool ok = uint256_eq(&root_hash, &b->header.hashMerkleRoot);
    uint256_set_hex(&prev, parent_hash);
    if (ok) ok = uint256_eq(&prev, &b->header.hashPrevBlock) &&
        chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD);
    bool equihash = false;
    if (ok) {
        block_header_get_hash(&b->header, &block_hash);
        ok = domain_consensus_verify_equihash_solution(&b->header, &chain_params_get()->consensus, &equihash).ok &&
             equihash && CheckProofOfWork(block_hash, b->header.nBits, &chain_params_get()->consensus);
    }
    chain_params_select(CHAIN_MAIN);
    return ok;
}

static bool check_block(const char *hex, const char *fixture)
{
    size_t n = strlen(hex);
    if (!n || n % 2 || n > 8192) return false;
    uint8_t bytes[4096];
    if (!zcl_hex_decode(hex, bytes, n / 2)) return false;
    struct byte_stream s;
    stream_init_from_data(&s, bytes, n / 2);
    struct block b = {0};
    bool ok = block_deserialize(&b, &s) && !s.error && !stream_remaining(&s) && b.num_vtx == 1 &&
        check_coinbase(&b, fixture) && check_block_proof(&b, NULL, coinbase_parent);
    block_free(&b);
    return ok;
}

static bool write_mutation(const char *text, const char *needle, const char *replacement,
                            const char *path)
{
    const char *p = strstr(text, needle);
    if (!p) return false;
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool ok = fwrite(text, 1, (size_t)(p - text), f) == (size_t)(p - text) &&
        fputs(replacement, f) >= 0 && fputs(p + strlen(needle), f) >= 0;
    if (fclose(f)) ok = false;
    return ok;
}

static bool reject_mutation(const char *text, const char *needle, const char *replacement,
                            const char *path)
{
    char output[8192];
    return write_mutation(text, needle, replacement, path) &&
           run_worker(path, output, sizeof output) == 1 && !output[0];
}

/* Validate the result independently from the worker. The second transaction
 * is opaque to legacy block_deserialize, so read its original bytes directly. */
static bool check_funded_block(const char *hex, const uint8_t wire[9313], const char *id)
{
    uint8_t bytes[11000];
    size_t len = strlen(hex);
    if (!len || len % 2 || len / 2 > sizeof bytes || !zcl_hex_decode(hex, bytes, len / 2)) return false;
    struct byte_stream s;
    stream_init_from_data(&s, bytes, len / 2);
    struct block b = {0};
    struct transaction cb;
    transaction_init(&cb);
    struct uint256 second;
    uint256_set_hex(&second, id);
    uint64_t count;
    b.vtx = &cb;
    bool ok = block_header_deserialize(&b.header, &s) && stream_read_compact_size(&s, &count) &&
        count == 2 && transaction_deserialize(&cb, &s) && transaction_is_coinbase(&cb) &&
        stream_remaining(&s) == 9313 && !memcmp(s.data + s.read_pos, wire, 9313) &&
        check_block_proof(&b, &second, coinbase_parent);
    transaction_free(&cb);
    return ok;
}

enum { V6_COINBASE_WIRE_SIZE = 6054 };
static bool write_v6_coinbase_template(const char *fixture, const char *path,
                                       uint8_t *wire)
{
    FILE *f = fopen("tests/fixtures/ironwood/direct-reward-note.v6", "rb");
    bool ok = f && fread(wire, 1, V6_COINBASE_WIRE_SIZE, f) == V6_COINBASE_WIRE_SIZE &&
        fgetc(f) == EOF && !ferror(f);
    if (f && fclose(f) != 0) ok = false;
    const char *marker = strstr(fixture, "\"coinbasetxn\":{\"data\":\"");
    size_t marker_len = strlen("\"coinbasetxn\":{\"data\":\"");
    const char *suffix = marker ? strchr(marker + marker_len, '\"') : NULL;
    if (!ok || !suffix) return false;
    char data[V6_COINBASE_WIRE_SIZE * 2 + 1];
    zcl_hex_encode(wire, V6_COINBASE_WIRE_SIZE, data);
    f = fopen(path, "wb");
    size_t prefix = (size_t)(marker - fixture) + marker_len;
    ok = f && fwrite(fixture, 1, prefix, f) == prefix &&
        fwrite(data, 1, sizeof data - 1, f) == sizeof data - 1 &&
        fwrite(suffix, 1, strlen(suffix), f) == strlen(suffix);
    if (f && fclose(f) != 0) ok = false;
    return ok;
}

static bool check_v6_coinbase_block(const char *output, const uint8_t wire[6054])
{
    uint8_t bytes[8192];
    size_t size = strlen(output);
    if (!size || size % 2 || size / 2 > sizeof bytes ||
        !zcl_hex_decode(output, bytes, size / 2)) return false;
    struct byte_stream input;
    stream_init_from_data(&input, bytes, size / 2);
    struct block block = {0};
    struct transaction cb;
    transaction_init(&cb);
    block.vtx = &cb;
    uint64_t count = 0;
    bool ok = block_header_deserialize(&block.header, &input) &&
        stream_read_compact_size(&input, &count) && count == 1 &&
        stream_remaining(&input) == 6054;
    const uint8_t *emitted = input.data + input.read_pos;
    ok = ok && transaction_v6_decode_prefix(&cb, &input, 6054) &&
        !input.error && !stream_remaining(&input) && transaction_is_coinbase(&cb) &&
        !memcmp(emitted, wire, 6054) && check_block_proof(&block, NULL, coinbase_parent);
    transaction_free(&cb);
    return ok;
}

static bool v6_coinbase_template(const char *fixture, const char *path)
{
    char output[16384];
    uint8_t wire[6054];
    if (!write_v6_coinbase_template(fixture, path, wire)) {
        fprintf(stderr, "v6 template creation failed\n");
        return false;
    }
    int status = run_worker(path, output, sizeof output);
    if (status) {
        fprintf(stderr, "v6 template worker status=%d\n", status);
        return false;
    }
    if (!check_v6_coinbase_block(output, wire)) {
        fprintf(stderr, "v6 emitted block verification failed bytes=%zu\n", strlen(output) / 2);
        return false;
    }
    return true;
}

static bool funded_template(const char *fixture, const char *path)
{
    static const char id[] = "9b9eac775e6a0f7b5eef6d946dbb1ca9dcc338124b507c9ef53729b6ab41545a";
    uint8_t wire[9313];
    FILE *f = fopen("tests/fixtures/ironwood/postnu63-h1-reward-spend.v6", "rb");
    if (!f) return false;
    bool ok = fread(wire, 1, sizeof wire, f) == sizeof wire && fgetc(f) == EOF && !ferror(f);
    if (fclose(f) || !ok) return false;
    char hex[sizeof wire * 2 + 1], entry[19000], output[22001];
    zcl_hex_encode(wire, sizeof wire, hex);
    int n = snprintf(entry, sizeof entry, "\"transactions\":[{\"hash\":\"%s\",\"data\":\"%s\"}]", id, hex);
    if (n <= 0 || (size_t)n >= sizeof entry || !write_mutation(fixture, "\"transactions\":[]", entry, path)) return false;
    if (run_worker(path, output, sizeof output) || !check_funded_block(output, wire, id)) return false;
    char *hash = strstr(entry, id);
    if (!hash) return false;
    *hash = '0';
    return reject_mutation(fixture, "\"transactions\":[]", entry, path);
}

/* An isolated node admitted this signed spend, issued the template and
 * confirmed the mined block after restart. Check the transaction identities
 * and proof independently so alternate valid nonce searches remain usable. */
static bool funded_v4_template(void)
{
    static const char path[] = "tests/fixtures/ironwood/gbt-funded-v4-template.json";
    static const char parent[] = "06fa8b5bb4d58f587fdbbabcc7c794bff6952ad160b1aba00f11df7f9692a416";
    char fixture[2048], output[2048];
    uint8_t bytes[497];
    if (!read_fixture(path, fixture, sizeof fixture) || run_worker(path, output, sizeof output) ||
        strlen(output) != 2 * sizeof bytes || !zcl_hex_decode(output, bytes, sizeof bytes))
        return false;
    struct byte_stream s;
    stream_init_from_data(&s, bytes, sizeof bytes);
    struct block block = {0};
    struct uint256 txid, expected;
    uint256_set_hex(&expected, "3553b56a668ee2f387cbdb003372c78f38beb9df6ff39accc822fd04b5f1f21f");
    bool ok = block_deserialize(&block, &s) && !s.error && !stream_remaining(&s) &&
        block.num_vtx == 2 && check_coinbase(&block, fixture) &&
        transaction_hash_serialized(&block.vtx[1], &txid) && uint256_eq(&txid, &expected) &&
        check_block_proof(&block, &txid, parent);
    block_free(&block);
    return ok;
}

int test_ironwood_template_worker(void)
{
    char fixture[4096], output[8192], dir[512], path[600];
    bool ok = funded_v4_template() &&
        read_fixture("tests/fixtures/ironwood/gbt-coinbase-template.json", fixture, sizeof fixture) &&
        run_worker("tests/fixtures/ironwood/gbt-coinbase-template.json", output, sizeof output) == 0 &&
        check_block(output, fixture) && test_mkdtemp(dir, sizeof dir, "ironwood_gbt");
    if (ok) {
        snprintf(path, sizeof path, "%s/with'quote.json", dir);
        ok = v6_coinbase_template(fixture, path) &&
             funded_template(fixture, path) &&
             reject_mutation(fixture, "\"transactions\":[]", "\"transactions\":[{}]", path) &&
             reject_mutation(fixture, "\"version\":4", "\"version\":5", path) &&
             reject_mutation(fixture, "200f0f0f", "200f0f0g", path) &&
             reject_mutation(fixture, "\"height\":216", "\"height\":0", path);
        remove(path);
        test_cleanup_tmpdir(dir);
    }
    if (!ok) fprintf(stderr, "Ironwood template worker fixture failed\n");
    return ok ? 0 : 1;
}
