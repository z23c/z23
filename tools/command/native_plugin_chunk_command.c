/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: pack signed chunk stores and admit pinned images to bounded RAM. */
#include "native_plugin_common.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "blobmerkle/zchk.h"
#include "json/json.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "platform/time_compat.h"
#include "plugin/plugin_chunk.h"
#include "rvemu/rvemu_chunk_gate.h"
#include "sha3/sha3.h"
#include "util/path_util.h"
#include <stdio.h>
#include <string.h>

enum { LIMIT = RVEMU_CHUNK_MAX, BLOCK = PLUGIN_CHUNK_DEFAULT, MAX_BYTES = LIMIT * BLOCK };
typedef struct zcl_command_request Request;
typedef struct zcl_command_reply Reply;

/* Manifest v1: mode, count, ordered storage hashes, signed candidate.
 * Separate private file: locator, key, salt and tag per bucket. */
struct bundle {
    uint8_t manifest[2 + LIMIT * 32 + FPROOF_WIRE_MAX], secrets[LIMIT][128];
    uint8_t stored[MAX_BYTES], plain[MAX_BYTES], ram[MAX_BYTES], root[32];
    char paths[LIMIT][80];
    struct rvemu_chunk chunks[LIMIT];
    struct rvemu_chunk_capsule image;
    struct fproof_pin pins[3];
    size_t total;
    bool public_mode;
};

static size_t pccli_read_file(const char *path, void *buf, size_t cap, bool secret)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!path || !platform_private_file_open_observation(path, &file)) return 0;
    uint64_t n;
    bool ok = (!secret || platform_private_file_validate_owner_private(&file)) &&
        platform_private_file_size(&file, &n) && n && n <= cap &&
        platform_private_file_read_at(&file, buf, n, 0);
    platform_private_file_close(&file);
    return ok ? (size_t)n : 0;
}

static bool pccli_save(const char *path, const void *data, size_t n, Reply *r)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!path || !platform_private_file_create(path, &file)) return false;
    r->error.mutated = true;
    bool ok = platform_private_file_write_at(&file, data, n, 0) &&
              platform_private_file_flush(&file);
    platform_private_file_close(&file);
    return ok;
}

static struct fproof_id pccli_identifier(const char *s)
{
    struct fproof_id id = {0};
    if (s && strlen(s) <= sizeof id.bytes) {
        id.len = (uint16_t)strlen(s);
        memcpy(id.bytes, s, id.len);
    }
    return id;
}

static size_t pccli_seal(struct bundle *b)
{
    size_t off = 0;
    for (size_t pos = 0; pos < b->total; pos += ZCHK_MAX_PAYLOAD) {
        size_t n = b->total - pos;
        if (n > ZCHK_MAX_PAYLOAD) n = ZCHK_MAX_PAYLOAD;
        struct zchk_cap cap;
        uint8_t *row = b->secrets[pos / ZCHK_MAX_PAYLOAD];
        size_t len = zchk_seal(NULL, b->plain + pos, n, b->stored + off, BLOCK, row + 96, &cap);
        if (!len) return 0;
        memcpy(row, cap.h, 32);
        memcpy(row + 32, cap.key, 32);
        memcpy(row + 64, cap.salt, 32);
        memory_cleanse(&cap, sizeof cap);
        off += len;
    }
    return off;
}

static bool pccli_open_part(struct bundle *b, unsigned i, size_t size)
{
    struct rvemu_chunk *c = &b->chunks[i];
    c->bytes = b->stored + i * BLOCK;
    c->size = size;
    if (b->public_mode) return true;
    const uint8_t *row = b->secrets[i];
    struct zchk_cap cap = {0};
    memcpy(cap.h, row, 32);
    memcpy(cap.key, row + 32, 32);
    memcpy(cap.salt, row + 64, 32);
    uint8_t *out = b->plain + i * BLOCK;
    bool ok = zchk_open(&cap, c->bytes, size, row + 96, out, BLOCK, &c->size);
    memory_cleanse(&cap, sizeof cap);
    c->bytes = out;
    return ok && c->size != 0;
}

/* The public image uses the store's canonical paths. Salt private image
 * paths so the signed execution root cannot serve as a plaintext oracle. */
static bool pccli_image_root(struct bundle *b, const char *dir)
{
    struct bmerk_item items[LIMIT];
    uint8_t work[LIMIT][32];
    struct bmerk_result result;
    b->total = 0;
    for (unsigned i = 0; i < b->image.count; ++i) {
        char hex[65], leaf[80], path[4096];
        const uint8_t *hash = b->manifest + 2 + 32 * i;
        zcl_hex_encode(hash, 32, hex);
        if (snprintf(leaf, sizeof leaf, "chunks/%s", hex) != 71 ||
            !zcl_path_join(path, sizeof path, dir, leaf)) return false;
        uint8_t *data = b->stored + i * BLOCK;
        size_t n = pccli_read_file(path, data, BLOCK, false);
        if (!n || (i + 1 < b->image.count && n != BLOCK)) return false;
        zcl_sha3_256(data, n, work[i]);
        if (memcmp(hash, work[i], 32) || !pccli_open_part(b, i, n)) return false;
        struct rvemu_chunk *c = &b->chunks[i];
        b->total += c->size;
        hex[0] = 0;
        if (!b->public_mode) zcl_hex_encode(b->secrets[i] + 64, 32, hex);
        int len = snprintf(b->paths[i], sizeof b->paths[i], "chunk/%06u%s", i, hex);
        if (len <= 0 || (size_t)len >= sizeof b->paths[i]) return false;
        c->item.path = (const uint8_t *)b->paths[i];
        c->item.path_len = (size_t)len;
        zcl_sha3_256(c->bytes, c->size, c->item.blob_sha3);
        items[i] = c->item;
    }
    if (!bmerk_root(items, b->image.count, work, LIMIT, &result)) return false;
    memcpy(b->image.root, result.root, 32);
    return true;
}

static bool pccli_storage_root(struct bundle *b)
{
    struct bmerk_item items[LIMIT];
    uint8_t work[LIMIT][32];
    struct bmerk_result result;
    for (unsigned i = 0; i < b->image.count; ++i) {
        if (snprintf(b->paths[i], sizeof b->paths[i], "chunk/%06u", i) != 12) return false;
        items[i].path = (const uint8_t *)b->paths[i];
        items[i].path_len = 12;
        memcpy(items[i].blob_sha3, b->manifest + 2 + 32 * i, 32);
    }
    if (!bmerk_root(items, b->image.count, work, LIMIT, &result)) return false;
    return memcmp(result.root, b->root, 32) == 0;
}

static size_t pccli_input(const Request *q, struct bundle *b)
{
    const char *mode = plg_str(q, "mode");
    b->public_mode = mode && !strcmp(mode, "public-gaming");
    if (json_get(q->input, "mode") && (!mode || (!b->public_mode && strcmp(mode, "private"))))
        return 0;
    b->total = pccli_read_file(plg_str(q, "file"), b->plain,
                         b->public_mode ? MAX_BYTES : LIMIT * ZCHK_MAX_PAYLOAD, false);
    return b->public_mode ? b->total : pccli_seal(b);
}

static bool pccli_pack(const Request *q, Reply *r, struct bundle *b, const uint8_t *sk)
{
    const char *dir = plg_str(q, "out");
    char path[4096];
    if (!dir || !*dir || !zcl_path_join(path, sizeof path, dir, "manifest")) return false;
    size_t n = pccli_input(q, b);
    if (!n) return false;
    b->image.count = (n + BLOCK - 1) / BLOCK;
    if (!b->public_mode && !pccli_save(plg_str(q, "zchk_key"), b->secrets, b->image.count * 128, r))
        return false;
    if (!platform_private_directory_create(dir)) return false;
    r->error.mutated = true;
    struct plugin_chunk_capsule c = {.name = "image", .version = "v1", .target_arch = "rv64"};
    uint8_t hashes[LIMIT][32];
    if (plugin_chunk_pack_bytes(dir, b->public_mode ? b->plain : b->stored, n, &c, hashes, LIMIT) != PC_OK)
        return false;
    memcpy(b->root, c.binary_chunk_root, 32);
    b->manifest[0] = b->public_mode;
    b->manifest[1] = (uint8_t)c.chunk_count;
    memcpy(b->manifest + 2, hashes, c.chunk_count * 32);
    if (!pccli_image_root(b, dir)) return false;
    struct fproof_object obj = {.kind = FPROOF_CANDIDATE, .candidate.author_model = pccli_identifier("author")};
    memcpy(obj.pk, sk + FPROOF_PK, FPROOF_PK);
    memcpy(obj.candidate_root, b->image.root, 32);
    size_t header = 2 + c.chunk_count * 32, len;
    zcl_sha3_256(b->manifest, header, obj.candidate.base_commit);
    return fproof_sign(&obj, sk, b->manifest + header, FPROOF_WIRE_MAX, &len) &&
           pccli_save(path, b->manifest, header + len, r);
}

static bool pccli_manifest(const Request *q, struct bundle *b, struct fproof_policy *policy)
{
    char path[4096];
    const char *dir = plg_str(q, "dir");
    if (!dir || !*dir || !zcl_path_join(path, sizeof path, dir, "manifest") ||
        !zcl_hex_decode(plg_str(q, "root"), b->root, 32) ||
        !zcl_hex_decode(plg_str(q, "public_key"), b->pins[0].pk, FPROOF_PK)) return false;
    size_t n = pccli_read_file(path, b->manifest, sizeof b->manifest, false);
    b->image.count = b->manifest[1];
    size_t header = 2 + b->image.count * 32;
    if (b->manifest[0] > 1 || !b->image.count || b->image.count > LIMIT || n <= header) return false;
    b->public_mode = b->manifest[0] != 0;
    if (!b->public_mode && pccli_read_file(plg_str(q, "zchk_key"), b->secrets, sizeof b->secrets, true)
        != b->image.count * 128) return false;
    b->image.candidate = (struct fproof_wire){b->manifest + header, n - header};
    zcl_sha3_256(b->manifest, header, policy->base_commit);
    return pccli_storage_root(b);
}

static bool pccli_verify(const Request *q, struct bundle *b, struct fproof_policy *policy)
{
    if (!pccli_manifest(q, b, policy)) return false;
    struct fproof_object obj;
    if (fproof_verify(b->image.candidate, &obj) != FPROOF_OK || obj.kind != FPROOF_CANDIDATE ||
        memcmp(obj.pk, b->pins[0].pk, FPROOF_PK) ||
        memcmp(obj.candidate.base_commit, policy->base_commit, 32)) return false;
    return pccli_image_root(b, plg_str(q, "dir")) && !memcmp(obj.candidate_root, b->image.root, 32);
}

static unsigned pccli_number(const char *s)
{
    unsigned n = 0;
    if (!s || *s == '0') return 0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9' || n > 100000) return 0;
        n = n * 10 + (unsigned)(*s - '0');
    }
    return n <= 1000000 ? n : 0;
}

static unsigned pccli_budget(const Request *q, struct fproof_wire receipt, struct fproof_policy *p)
{
    const struct json_value *v = json_get(q->input, "max_steps");
    int64_t limit = v && v->type == JSON_INT ? json_get_int(v) : pccli_number(plg_str(q, "max_steps"));
    struct fproof_object obj;
    if (limit < 1 || limit > 1000000 || fproof_verify(receipt, &obj) != FPROOF_OK ||
        obj.kind != FPROOF_RECEIPT) return 0;
    p->gate_name = obj.receipt.gate_name;
    char gate[FPROOF_ID_MAX + 1] = {0};
    memcpy(gate, p->gate_name.bytes, p->gate_name.len);
    unsigned steps = strncmp(gate, "rv64.", 5) ? 0 : pccli_number(gate + 5);
    return steps <= limit ? steps : 0;
}

static bool pccli_admit(const Request *q, struct bundle *b, struct rvemu_chunk_policy *policy,
                  struct rvemu_chunk_mount *mount, unsigned *steps)
{
    uint8_t wires[2][FPROOF_WIRE_MAX], leaf[32];
    struct fproof_wire evidence[] = {
        {wires[0], pccli_read_file(plg_str(q, "receipt"), wires[0], FPROOF_WIRE_MAX, false)},
        {wires[1], pccli_read_file(plg_str(q, "audit"), wires[1], FPROOF_WIRE_MAX, false)}
    };
    struct fproof_policy *p = &policy->factory;
    *steps = pccli_budget(q, evidence[0], p);
    if (!*steps || !zcl_hex_decode(plg_str(q, "runner"), b->pins[1].pk, FPROOF_PK) ||
        !zcl_hex_decode(plg_str(q, "auditor"), b->pins[2].pk, FPROOF_PK)) return false;
    b->pins[0].roles = FPROOF_AUTHOR;
    b->pins[0].model = pccli_identifier("author");
    b->pins[0].family = pccli_identifier(plg_str(q, "author_family"));
    b->pins[1].roles = FPROOF_RUNNER;
    b->pins[1].model = b->pins[1].family = pccli_identifier("runner");
    b->pins[2].roles = FPROOF_AUDITOR;
    b->pins[2].model = pccli_identifier("auditor");
    b->pins[2].family = pccli_identifier(plg_str(q, "auditor_family"));
    p->pins = b->pins;
    p->pin_count = 3;
    p->min_auditors = p->min_runners = p->min_platforms = 1;
    memcpy(p->candidate_root, b->image.root, 32);
    memcpy(p->exact_blob_merkle, b->image.root, 32);
    struct zcl_mmb_tree tree;
    struct zcl_mmb_proof proof;
    zcl_mmb_tree_init(&tree);
    zcl_mmb_hash_leaf(b->image.root, 32, leaf);
    bool ok = zcl_mmb_tree_append(&tree, leaf) && zcl_mmb_proof_build(&tree, 0, &proof);
    if (ok) zcl_mmb_tree_root(&tree, policy->mmb_root);
    zcl_mmb_tree_free(&tree);
    b->image.proof = &proof;
    b->image.chunks = b->chunks;
    b->image.requested = policy->allowed = RVEMU_CHUNK_EXEC;
    b->image.evidence = evidence;
    b->image.evidence_count = 2;
    return ok && rvemu_chunk_gate_admit(mount, b->ram, MAX_BYTES, &b->image, policy);
}

static void pccli_refuse(Reply *r, const char *code, const char *why)
{
    zcl_command_reply_fail(r, ZCL_COMMAND_STATUS_FAILED, ZCL_COMMAND_EXIT_INVALID,
                           code, "chunk", false, r->error.mutated, why, "");
}

static bool pccli_reply(Reply *r, struct bundle *b, uint64_t start)
{
    uint64_t verified = platform_time_monotonic_ns();
    char root[65];
    zcl_hex_encode(b->root, 32, root);
    json_set_object(&r->data);
    return json_push_kv_bool(&r->data, "ok", true) && json_push_kv_str(&r->data, "root", root) &&
        json_push_kv_int(&r->data, "chunk_count", b->image.count) &&
        json_push_kv_int(&r->data, "total_bytes", b->total) &&
        json_push_kv_str(&r->data, "mode", b->public_mode ? "public-gaming" : "private") &&
        (!start || json_push_kv_int(&r->data, "verify_us", (verified - start) / 1000));
}

void zcl_native_handle_plugin_chunk_pack(const struct zcl_command_request *q, struct zcl_command_reply *r)
{
    struct bundle *b = zcl_reply_alloc(r, sizeof *b, "chunk.bundle");
    if (!b) { pccli_refuse(r, "CHUNK_MEMORY", "Cannot allocate bounded image buffers."); return; }
    uint8_t sk[FPROOF_SK];
    bool ok = pccli_read_file(plg_str(q, "key"), sk, sizeof sk, true) == sizeof sk && pccli_pack(q, r, b, sk);
    memory_cleanse(sk, sizeof sk);
    if (!ok) pccli_refuse(r, "CHUNK_PACK", "Check input, mode, private signing key and fresh output paths.");
    else if (!pccli_reply(r, b, 0)) pccli_refuse(r, "CHUNK_REPLY", "Cannot encode chunk result.");
    memory_cleanse(b, sizeof *b);
}

void zcl_native_handle_plugin_chunk_verify(const struct zcl_command_request *q, struct zcl_command_reply *r)
{
    struct bundle *b = zcl_reply_alloc(r, sizeof *b, "chunk.bundle");
    if (!b) { pccli_refuse(r, "CHUNK_MEMORY", "Cannot allocate bounded image buffers."); return; }
    uint64_t start = platform_time_monotonic_ns();
    struct fproof_policy policy = {0};
    if (!pccli_verify(q, b, &policy))
        pccli_refuse(r, "CHUNK_VERIFY", "Check manifest, root, pinned key, private capability and chunk bytes.");
    else if (!pccli_reply(r, b, start)) pccli_refuse(r, "CHUNK_REPLY", "Cannot encode chunk result.");
    memory_cleanse(b, sizeof *b);
}

void zcl_native_handle_plugin_chunk_run(const struct zcl_command_request *q, struct zcl_command_reply *r)
{
    struct bundle *b = zcl_reply_alloc(r, sizeof *b, "chunk.bundle");
    if (!b) { pccli_refuse(r, "CHUNK_MEMORY", "Cannot allocate bounded image buffers."); return; }
    struct rvemu_chunk_policy policy = {0};
    struct rvemu_chunk_mount mount;
    unsigned steps = 0;
    uint64_t start = platform_time_monotonic_ns();
    if (!pccli_verify(q, b, &policy.factory))
        pccli_refuse(r, "CHUNK_VERIFY", "Check manifest, root, pinned key, private capability and chunk bytes.");
    else if (!pccli_admit(q, b, &policy, &mount, &steps))
        pccli_refuse(r, "CHUNK_ADMISSION", "Check signed budget, runner receipt, independent audit and pins.");
    else {
        uint64_t end = platform_time_monotonic_ns();
        struct rvemu_chunk_result result = rvemu_chunk_gate_run(&mount, steps);
        uint64_t us = (platform_time_monotonic_ns() - end) / 1000;
        if (result.fault != RVEMU_CHUNK_OK) { pccli_refuse(r, "CHUNK_FAULT", "Guest fault or fuel exhausted."); goto done; }
        bool ok = pccli_reply(r, b, 0) && json_push_kv_int(&r->data, "verify_us", (end - start) / 1000) &&
             json_push_kv_int(&r->data, "exit_code", result.exit_code) &&
             json_push_kv_int(&r->data, "steps_executed", result.steps) &&
             json_push_kv_int(&r->data, "exec_us", us);
        if (!ok) pccli_refuse(r, "CHUNK_REPLY", "Cannot encode chunk result.");
    }
done:
    memory_cleanse(b, sizeof *b);
}
