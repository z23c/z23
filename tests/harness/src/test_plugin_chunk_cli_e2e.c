/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: exercise chunk commands through the native registry with real signatures. */
#include "test/test_core.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "config/command_catalog.h"
#include "factoryproof/factoryproof.h"
#include "json/json.h"
#include "mcp/mcp_policy.h"
#include "platform/private_file.h"
#include "platform/rng.h"
#include "platform/temp_directory.h"
#include "slhdsa/slhdsa.h"
#include "util/path_util.h"
#include <stdio.h>
#include <string.h>

struct cli_fixture {
    char temp[PLATFORM_TEMP_PATH_MAX], key[600], file[600], dir[600], cap[600];
    char receipt[600], audit[600], root[65], keys[3][97];
    uint8_t pk[3][FPROOF_PK], sk[3][FPROOF_SK];
    struct json_value reply;
    bool gaming;
};

static bool cli_write(const char *path, const void *data, size_t len)
{
    struct platform_private_file f;
    platform_private_file_init(&f);
    if (!platform_private_file_create(path, &f)) return false;
    bool ok = platform_private_file_write_at(&f, data, len, 0);
    platform_private_file_close(&f);
    return ok;
}

static bool cli_flip(const char *path, long offset)
{
    FILE *fp = fopen(path, "r+b");
    if (!fp) return false;
    int c;
    bool ok = !fseek(fp, offset, SEEK_SET) && (c = fgetc(fp)) != EOF &&
              !fseek(fp, offset, SEEK_SET) && fputc(c ^ 1, fp) != EOF;
    return fclose(fp) == 0 && ok;
}

static bool cli_random(void *unused, uint8_t *out, size_t n)
{
    (void)unused;
    return rng_host_fill(out, n);
}

static bool cli_setup(struct cli_fixture *f)
{
    for (unsigned i = 0; i < 3; ++i) {
        if (zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, cli_random, NULL, f->pk[i],
                FPROOF_PK, f->sk[i], FPROOF_SK) != ZCL_SLHDSA_OK) return false;
        zcl_hex_encode(f->pk[i], FPROOF_PK, f->keys[i]);
    }
    return zcl_path_join(f->key, sizeof f->key, f->temp, "key") &&
           zcl_path_join(f->cap, sizeof f->cap, f->temp, "cap") &&
           zcl_path_join(f->receipt, sizeof f->receipt, f->temp, "receipt") &&
           zcl_path_join(f->audit, sizeof f->audit, f->temp, "audit") &&
           cli_write(f->key, f->sk[0], FPROOF_SK);
}

static bool cli_evidence(struct cli_fixture *f)
{
    struct fproof_object objects[2] = {
        {.kind = FPROOF_RECEIPT, .receipt = {.host_os = {4, "test"}, .host_arch = {4, "rv64"},
            .gate_name = {6, "rv64.2"}, .verdict = 1}},
        {.kind = FPROOF_AUDIT, .audit = {.auditor_model = {7, "auditor"}, .verdict = 1}}
    };
    for (unsigned i = 0; i < 2; ++i) {
        struct fproof_object *obj = &objects[i];
        uint8_t wire[FPROOF_WIRE_MAX];
        size_t n;
        if (!zcl_hex_decode(f->root, obj->candidate_root, 32)) return false;
        memcpy(obj->pk, f->pk[i + 1], FPROOF_PK);
        if (i) memcpy(obj->audit.exact_blob_merkle, obj->candidate_root, 32);
        else memcpy(obj->receipt.output_digest, obj->candidate_root, 32);
        if (!fproof_sign(obj, f->sk[i + 1], wire, sizeof wire, &n) ||
            !cli_write(i ? f->audit : f->receipt, wire, n)) return false;
    }
    return true;
}

static bool cli_call(struct cli_fixture *f, const char *path, struct json_value *input, const char *error)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec = zcl_command_registry_find(reg, path, NULL);
    struct zcl_command_context ctx = {.registry = reg, .granted_capabilities = UINT64_MAX,
                                      .authority_ceiling = ZCL_COMMAND_AUTH_OWNER};
    struct mcp_refusal why = {0};
    bool permitted = mcp_policy_allows(spec, reg, input, &why);
    enum zcl_command_exit code;
    char out[8192] = {0};
    size_t n = spec ? zcl_command_registry_execute_json(reg, spec, &ctx, input, false,
        path, "normal", 0, 0, NULL, out, sizeof out, &code) : 0;
    json_free(input);
    json_free(&f->reply);
    json_init(&f->reply);
    if (permitted != (strcmp(path, "plugin.chunk.pack") != 0)) return false;
    if (!n || !json_read(&f->reply, out, n)) return false;
    const struct json_value *data = json_get(&f->reply, "data");
    bool ok = error ? code != ZCL_COMMAND_EXIT_OK &&
        !strcmp(json_get_str(json_get(json_get(&f->reply, "error"), "code")), error) &&
        !json_get(data, "steps_executed") :
        code == ZCL_COMMAND_EXIT_OK && json_get_bool(json_get(data, "ok"));
    if (!ok) fprintf(stderr, "%s\n", out);
    return ok;
}

static bool cli_pack(struct cli_fixture *f, const uint8_t *image, size_t n)
{
    if (!zcl_path_join(f->dir, sizeof f->dir, f->temp, f->gaming ? "public" : "private") ||
        !zcl_path_join(f->file, sizeof f->file, f->temp, f->gaming ? "guest" : "payload") ||
        !cli_write(f->file, image, n)) return false;
    struct json_value in;
    json_init(&in);
    json_set_object(&in);
    json_push_kv_str(&in, "file", f->file);
    json_push_kv_str(&in, "out", f->dir);
    json_push_kv_str(&in, "key", f->key);
    if (f->gaming) json_push_kv_str(&in, "mode", "public-gaming");
    else json_push_kv_str(&in, "zchk_key", f->cap);
    if (!cli_call(f, "plugin.chunk.pack", &in, NULL)) return false;
    const struct json_value *d = json_get(&f->reply, "data");
    const char *root = json_get_str(json_get(d, "root"));
    if (strlen(root) != 64) return false;
    memcpy(f->root, root, sizeof f->root);
    return json_get_int(json_get(d, "total_bytes")) == (int64_t)n &&
           json_get_int(json_get(d, "chunk_count")) == (f->gaming ? 1 : 2) &&
           !strcmp(json_get_str(json_get(d, "mode")), f->gaming ? "public-gaming" : "private");
}

static bool cli_check(struct cli_fixture *f, int steps, const char *error)
{
    struct json_value in;
    json_init(&in);
    json_set_object(&in);
    json_push_kv_str(&in, "dir", f->dir);
    json_push_kv_str(&in, "root", f->root);
    json_push_kv_str(&in, "public_key", f->keys[0]);
    if (!f->gaming) json_push_kv_str(&in, "zchk_key", f->cap);
    if (steps) {
        json_push_kv_int(&in, "max_steps", steps);
        json_push_kv_str(&in, "receipt", f->receipt);
        json_push_kv_str(&in, "audit", f->audit);
        json_push_kv_str(&in, "runner", f->keys[1]);
        json_push_kv_str(&in, "auditor", f->keys[2]);
        json_push_kv_str(&in, "author_family", "alpha");
        json_push_kv_str(&in, "auditor_family", "beta");
    }
    if (!cli_call(f, steps ? "plugin.chunk.run" : "plugin.chunk.verify", &in, error)) return false;
    if (error) return true;
    const struct json_value *d = json_get(&f->reply, "data");
    return json_get(d, "verify_us") && json_get_int(json_get(d, "verify_us")) >= 0 &&
        (!steps || (json_get_int(json_get(d, "exit_code")) == 42 &&
         json_get_int(json_get(d, "steps_executed")) == 1 && json_get(d, "exec_us")));
}

static bool flip_chunk(struct cli_fixture *f)
{
    char path[720], hex[65];
    uint8_t hash[32];
    if (!zcl_path_join(path, sizeof path, f->dir, "manifest")) return false;
    FILE *fp = fopen(path, "rb");
    if (!fp) return false;
    bool ok = !fseek(fp, 2, SEEK_SET) && fread(hash, 1, 32, fp) == 32;
    if (fclose(fp) || !ok) return false;
    zcl_hex_encode(hash, 32, hex);
    int n = snprintf(path, sizeof path, "%s/chunks/%s", f->dir, hex);
    return n > 0 && (size_t)n < sizeof path && cli_flip(path, 0);
}

int test_plugin_chunk_cli_e2e(void)
{
    int failures = 0;
    struct cli_fixture f = {0};
    static const uint8_t payload[65530] = {1, 2, 3};
    const uint8_t guest[] = {0x13, 0x05, 0xa0, 0x02, 0x73, 0, 0, 0};
    char manifest[640];
    json_init(&f.reply);
    TEST("plugin_chunk_cli_e2e: private buckets and signed bounded RV64 admission") {
        ASSERT(platform_temp_directory_create("chunk-cli-", f.temp, sizeof f.temp));
        ASSERT(cli_setup(&f));
        ASSERT(cli_pack(&f, payload, sizeof payload));
        ASSERT(cli_check(&f, 0, NULL));
        ASSERT(cli_flip(f.cap, 32));
        ASSERT(cli_check(&f, 0, "CHUNK_VERIFY"));
        ASSERT(cli_flip(f.cap, 32));
        ASSERT(flip_chunk(&f));
        ASSERT(cli_check(&f, 0, "CHUNK_VERIFY"));
        f.gaming = true;
        ASSERT(cli_pack(&f, guest, sizeof guest));
        ASSERT(cli_check(&f, 0, NULL));
        ASSERT(cli_evidence(&f));
        char saved = f.root[0];
        f.root[0] = saved == '0' ? '1' : '0';
        ASSERT(cli_check(&f, 2, "CHUNK_VERIFY"));
        f.root[0] = saved;
        saved = f.keys[0][0];
        f.keys[0][0] = saved == '0' ? '1' : '0';
        ASSERT(cli_check(&f, 0, "CHUNK_VERIFY"));
        f.keys[0][0] = saved;
        ASSERT(cli_flip(f.audit, 256));
        ASSERT(cli_check(&f, 2, "CHUNK_ADMISSION"));
        ASSERT(cli_flip(f.audit, 256));
        ASSERT(cli_check(&f, 1, "CHUNK_ADMISSION"));
        ASSERT(cli_check(&f, 2, NULL));
        ASSERT(zcl_path_join(manifest, sizeof manifest, f.dir, "manifest"));
        ASSERT(cli_flip(manifest, 256));
        ASSERT(cli_check(&f, 2, "CHUNK_VERIFY"));
        ASSERT(cli_flip(manifest, 256));
        ASSERT(flip_chunk(&f));
        ASSERT(cli_check(&f, 2, "CHUNK_VERIFY"));
        PASS();
    } _test_next:;
    json_free(&f.reply);
    memory_cleanse(f.sk, sizeof f.sk);
    if (*f.temp && test_rm_rf_recursive(f.temp) != 0) ++failures;
    return failures;
}
