/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Sign and verify the pinned offline contributor pledge. */
#include "native_fleet_contrib.h"
#include "native_command.h"

#include "base/cleanse.h"
#include "base/hex.h"
#include "crypto/sha256.h"
#include "platform/clock.h"
#include "platform/positioned_file.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "platform/rng.h"
#include "platform/state_root.h"
#include "slhdsa/slhdsa.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define GRANT_SCHEMA "zcl.contrib_license_grant.v1"
#define GRANT_LICENSE "Apache-2.0"
#define GRANT_DCO "1.1"
#define GRANT_LEAF "apache2-grant.json"
#define GRANT_KEY_LEAF "contributor.slhdsa"
#define GRANT_SIG_ALG "slh-dsa-shake-128s"
#define GRANT_PARAM ZCL_SLHDSA_SHAKE_128S
#define GRANT_NEXT "z23 fleet contrib agree --name=\"Your Name\" --accept_apache_2_0=true"

enum { GRANT_PATH_CAP = 4096, GRANT_PAYLOAD_CAP = 512 };

static void grant_hash(const void *bytes, size_t len, char hex[65])
{
    struct sha256_ctx sha;
    uint8_t digest[SHA256_OUTPUT_SIZE];
    sha256_init(&sha);
    sha256_write(&sha, bytes, len);
    sha256_finalize(&sha, digest);
    zcl_hex_encode(digest, sizeof(digest), hex);
}

static void grant_text_hash(char hex[65])
{
    grant_hash(ZCL_CONTRIB_APACHE2_PLEDGE,
               sizeof(ZCL_CONTRIB_APACHE2_PLEDGE) - 1, hex);
}

static size_t grant_payload(const struct zcl_contrib_grant *grant,
                            uint8_t out[GRANT_PAYLOAD_CAP])
{
    static const char prefix[] =
        GRANT_SCHEMA "\0" GRANT_LICENSE "\0" GRANT_DCO "\0" "irrevocable=true" "\0" GRANT_SIG_ALG;
    memcpy(out, prefix, sizeof(prefix));
    size_t available = GRANT_PAYLOAD_CAP - sizeof(prefix);
    int n = snprintf((char *)out + sizeof(prefix), available,
                     "%s%c%s%c%" PRId64 "%c%s%c%s",
                     grant->grant_text_sha256, 0, grant->pubkey, 0,
                     grant->agreed_at_unix, 0, grant->name, 0, grant->email);
    return n >= 0 && (size_t)n < available ? sizeof(prefix) + (size_t)n : 0;
}

static bool grant_printable(const char *text, unsigned char minimum)
{
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p)
        if (*p < minimum || *p > 0x7e) return false;
    return true;
}

static bool grant_name_valid(const char *name)
{
    size_t len = name ? strlen(name) : 0;
    return len > 0 && len <= 96 && name[0] != ' ' &&
           name[len - 1] != ' ' && grant_printable(name, ' ');
}

static bool grant_email_valid(const char *email)
{
    if (!email) return false;
    size_t len = strlen(email);
    return len == 0 || (len >= 3 && len <= 128 &&
                        strchr(email, '@') && grant_printable(email, '!'));
}

static bool grant_name_input(const char *name, char out[97])
{
    if (!name) return false;
    name += strspn(name, " ");
    size_t len = strlen(name);
    while (len > 0 && name[len - 1] == ' ') --len;
    if (len > 96) return false;
    memcpy(out, name, len);
    out[len] = '\0';
    return grant_name_valid(out);
}

static bool grant_matches(const struct json_value *receipt, const char *key,
                          const char *expected)
{
    const char *value = json_get_str(json_get(receipt, key));
    return value && strcmp(value, expected) == 0;
}

static const char *grant_check_constants(const struct json_value *receipt)
{
    if (!grant_matches(receipt, "schema", GRANT_SCHEMA))
        return "GRANT_BAD_SCHEMA";
    if (!grant_matches(receipt, "license", GRANT_LICENSE))
        return "GRANT_BAD_LICENSE";
    if (!grant_matches(receipt, "dco_version", GRANT_DCO))
        return "GRANT_BAD_DCO";
    if (!grant_matches(receipt, "sig_alg", GRANT_SIG_ALG))
        return "GRANT_BAD_SIG_ALG";
    const struct json_value *irrevocable = json_get(receipt, "irrevocable");
    if (!irrevocable || irrevocable->type != JSON_BOOL || !irrevocable->val.b)
        return "GRANT_NOT_IRREVOCABLE";
    char hash[65];
    grant_text_hash(hash);
    if (!grant_matches(receipt, "grant_text_sha256", hash))
        return "GRANT_BAD_TEXT_HASH";
    return NULL;
}

static const char *grant_check_seal(const struct json_value *receipt,
                                     struct zcl_contrib_grant *grant,
                                     const uint8_t pubkey[ZCL_SLHDSA_SHAKE_128S_PUBLIC_KEY_SIZE])
{
    uint8_t payload[GRANT_PAYLOAD_CAP];
    size_t len = grant_payload(grant, payload);
    if (!len) return "GRANT_BAD_FIELDS";
    grant_hash(payload, len, grant->grant_sha256);
    if (!grant_matches(receipt, "grant_sha256", grant->grant_sha256))
        return "GRANT_BAD_HASH";
    uint8_t signature[ZCL_SLHDSA_SHAKE_128S_SIGNATURE_SIZE];
    const char *sig = json_get_str(json_get(receipt, "sig"));
    if (!zcl_hex_decode_lower(sig, signature, sizeof(signature)) ||
        zcl_slhdsa_verify(GRANT_PARAM, pubkey, ZCL_SLHDSA_SHAKE_128S_PUBLIC_KEY_SIZE,
                          payload, len, NULL, 0, signature, sizeof(signature)) != ZCL_SLHDSA_OK)
        return "GRANT_BAD_SIGNATURE";
    grant_hash(signature, sizeof(signature), grant->sig_sha256);
    return NULL;
}

static const char *grant_check_receipt(const struct json_value *receipt,
                                        struct zcl_contrib_grant *grant)
{
    if (receipt->type != JSON_OBJ) return "GRANT_BAD_JSON";
    const char *why = grant_check_constants(receipt);
    if (why) return why;

    /* Twelve required members plus twelve successful field lookups excludes
     * duplicate and additional keys, including escaped duplicates. */
    if (json_size(receipt) != 12) return "GRANT_BAD_FIELDS";
    const char *name = json_get_str(json_get(receipt, "name"));
    const struct json_value *email_value = json_get(receipt, "email");
    const char *email = json_get_str(email_value);
    const char *pub = json_get_str(json_get(receipt, "pubkey"));
    const struct json_value *at = json_get(receipt, "agreed_at_unix");
    uint8_t pubkey[ZCL_SLHDSA_SHAKE_128S_PUBLIC_KEY_SIZE];
    if (!grant_name_valid(name) || !email_value || email_value->type != JSON_STR ||
        !grant_email_valid(email) ||
        !at || at->type != JSON_INT || at->val.i <= 0 ||
        !zcl_hex_decode_lower(pub, pubkey, sizeof(pubkey)))
        return "GRANT_BAD_FIELDS";
    memcpy(grant->name, name, strlen(name) + 1);
    memcpy(grant->email, email, strlen(email) + 1);
    memcpy(grant->pubkey, pub, sizeof(grant->pubkey));
    grant->agreed_at_unix = at->val.i;
    grant_text_hash(grant->grant_text_sha256);
    return grant_check_seal(receipt, grant, pubkey);
}

const char *zcl_contrib_grant_verify_json(const char *raw, size_t len,
                                         struct zcl_contrib_grant *out)
{
    struct json_value receipt = {0};
    if (!raw || len == 0 || len > ZCL_CONTRIB_GRANT_JSON_MAX ||
        !json_read(&receipt, raw, len))
        return "GRANT_BAD_JSON";
    struct zcl_contrib_grant grant = {0};
    const char *why = grant_check_receipt(&receipt, &grant);
    json_free(&receipt);
    if (!why && out) *out = grant;
    return why;
}

static bool grant_join(char *out, size_t cap, const char *root, const char *leaf)
{
    if (!out || !cap || !root || !root[0]) return false;
    int n = snprintf(out, cap, "%s/%s", root, leaf);
    return n > 0 && (size_t)n < cap;
}

static bool grant_directory(char *out, size_t cap, bool create)
{
    char root[GRANT_PATH_CAP];
    bool found = create ? platform_state_root(root, sizeof(root))
                        : platform_state_root_existing(root, sizeof(root));
    if (!found)
        return false;
    return grant_join(out, cap, root, "contrib");
}

bool zcl_contrib_grant_default_path(char *out, size_t cap)
{
    char dir[GRANT_PATH_CAP];
    return grant_directory(dir, sizeof(dir), false) &&
           grant_join(out, cap, dir, GRANT_LEAF);
}

static bool grant_path_valid(const char *path)
{
    if (!path || !path[0] || strlen(path) >= GRANT_PATH_CAP) return false;
    for (const unsigned char *p = (const unsigned char *)path; *p; ++p)
        if (*p < 0x20 || *p == 0x7f) return false;
    for (const char *part = path; *part;) {
        size_t len = strcspn(part, "/\\");
        if (len == 2 && memcmp(part, "..", 2) == 0) return false;
#ifdef _WIN32
        if (len && (part[len - 1] == ' ' || part[len - 1] == '.')) return false;
#endif
        part += len;
        if (*part) ++part;
    }
    return true;
}

const char *zcl_contrib_grant_read(const char *path, struct zcl_contrib_grant *grant,
                                  char *raw, size_t *len)
{
    char scratch[ZCL_CONTRIB_GRANT_JSON_MAX];
    if (!raw) raw = scratch;
    struct platform_positioned_file file;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path))
        return platform_private_path_absent(path) ? "GRANT_NOT_FOUND" : "GRANT_BAD_JSON";
    struct platform_positioned_file_snapshot before, after;
    bool complete = platform_positioned_file_snapshot(&file, &before) &&
                    before.size > 0 && before.size <= ZCL_CONTRIB_GRANT_JSON_MAX &&
                    platform_positioned_file_read(&file, raw, (size_t)before.size, 0)
                        == (int64_t)before.size &&
                    platform_positioned_file_snapshot(&file, &after) &&
                    platform_positioned_file_snapshot_equal(&before, &after);
    platform_positioned_file_close(&file);
    if (!complete) return "GRANT_BAD_JSON";
    const char *why = zcl_contrib_grant_verify_json(raw, (size_t)before.size, grant);
    if (!why && len) *len = (size_t)before.size;
    return why;
}

static bool grant_receipt_fields(struct json_value *data,
                                 const struct zcl_contrib_grant *grant)
{
    return json_push_kv_str(data, "schema", GRANT_SCHEMA) &&
           json_push_kv_str(data, "license", GRANT_LICENSE) &&
           json_push_kv_str(data, "dco_version", GRANT_DCO) &&
           json_push_kv_bool(data, "irrevocable", true) &&
           json_push_kv_str(data, "name", grant->name) &&
           json_push_kv_str(data, "email", grant->email) &&
           json_push_kv_str(data, "pubkey", grant->pubkey) &&
           json_push_kv_str(data, "sig_alg", GRANT_SIG_ALG) &&
           json_push_kv_int(data, "agreed_at_unix", grant->agreed_at_unix) &&
           json_push_kv_str(data, "grant_text_sha256", grant->grant_text_sha256) &&
           json_push_kv_str(data, "grant_sha256", grant->grant_sha256);
}

static bool grant_trailers(struct json_value *data,
                           const struct zcl_contrib_grant *grant)
{
    char signoff[256], license[96];
    if (grant->email[0])
        (void)snprintf(signoff, sizeof(signoff), "Signed-off-by: %s <%s>",
                       grant->name, grant->email);
    else
        (void)snprintf(signoff, sizeof(signoff), "Signed-off-by: %s", grant->name);
    (void)snprintf(license, sizeof(license),
                   "License-Grant: " GRANT_LICENSE " " GRANT_SCHEMA ":%.16s",
                   grant->grant_sha256);
    return json_push_kv_str(data, "signed_off_by", signoff) &&
           json_push_kv_str(data, "license_grant_trailer", license);
}

static bool grant_stage(const char *path, const void *raw, size_t len, bool replace)
{
    char resolved[GRANT_PATH_CAP], parent[GRANT_PATH_CAP], temporary[48];
    uint8_t nonce[12];
    if (!platform_private_destination_resolve(path, resolved, sizeof(resolved),
                                              parent, sizeof(parent)) ||
        !rng_fill(nonce, sizeof(nonce))) return false;
    memcpy(temporary, ".contrib-grant-", sizeof(".contrib-grant-") - 1);
    zcl_hex_encode(nonce, sizeof(nonce), temporary + sizeof(".contrib-grant-") - 1);

    struct platform_private_staging staging;
    platform_private_staging_init(&staging);
    if (!platform_private_staging_create(&staging, parent, temporary)) return false;
    bool ok = platform_private_file_write_at(&staging.file, raw, len, 0);
    if (ok && replace)
        ok = platform_private_staging_replace(&staging, GRANT_LEAF);
    else if (ok) {
        char staged_path[GRANT_PATH_CAP];
        bool already_exists = false;
        /* Exports are new files so an arbitrary output path cannot clobber
         * an unrelated file, including the local signing key. */
        ok = grant_join(staged_path, sizeof(staged_path), parent, temporary) &&
             platform_private_file_publish_no_clobber(&staging.file, staged_path,
                                                       resolved, &already_exists) &&
             !already_exists &&
             platform_private_parent_flush(parent);
    }
    if (!ok) (void)platform_private_staging_retire(&staging);
    platform_private_staging_close(&staging);
    return ok;
}

static bool grant_key_random(void *context, uint8_t *out, size_t len)
{
    (void)context;
    return rng_host_fill(out, len);
}

static bool grant_key_load(uint8_t secret[ZCL_SLHDSA_SHAKE_128S_SECRET_KEY_SIZE])
{
    char dir[GRANT_PATH_CAP], path[GRANT_PATH_CAP];
    if (!grant_directory(dir, sizeof(dir), true) ||
        !platform_private_directory_ensure(dir) ||
        !grant_join(path, sizeof(path), dir, GRANT_KEY_LEAF))
        return false;

    if (platform_private_path_absent(path)) {
        uint8_t pubkey[ZCL_SLHDSA_SHAKE_128S_PUBLIC_KEY_SIZE];
        if (zcl_slhdsa_keygen(GRANT_PARAM, grant_key_random, NULL, pubkey, sizeof(pubkey),
                              secret, ZCL_SLHDSA_SHAKE_128S_SECRET_KEY_SIZE) != ZCL_SLHDSA_OK)
            return false;
        if (grant_stage(path, secret, ZCL_SLHDSA_SHAKE_128S_SECRET_KEY_SIZE, false))
            return true;
        /* Another process may have published its key first. Use the retained key. */
    }

    struct platform_private_file file;
    if (!platform_private_file_open_observation(path, &file)) return false;
    uint64_t size;
    bool ok = platform_private_file_validate_owner_private(&file) &&
              platform_private_file_size(&file, &size) &&
              size == ZCL_SLHDSA_SHAKE_128S_SECRET_KEY_SIZE &&
              platform_private_file_read_at(&file, secret, (size_t)size, 0);
    platform_private_file_close(&file);
    return ok;
}

static bool grant_sign(struct zcl_contrib_grant *grant,
                       uint8_t sig[ZCL_SLHDSA_SHAKE_128S_SIGNATURE_SIZE])
{
    uint8_t secret[ZCL_SLHDSA_SHAKE_128S_SECRET_KEY_SIZE] = {0};
    bool ok = grant_key_load(secret);
    if (ok) {
        uint8_t payload[GRANT_PAYLOAD_CAP];
        /* FIPS 205 encodes SK as SK.seed || SK.prf || PK.seed || PK.root. */
        const size_t pk_size = ZCL_SLHDSA_SHAKE_128S_PUBLIC_KEY_SIZE;
        const uint8_t *pubkey = secret + sizeof(secret) - pk_size;
        zcl_hex_encode(pubkey, pk_size, grant->pubkey);
        size_t len = grant_payload(grant, payload);
        ok = len && zcl_slhdsa_sign_deterministic(
                 GRANT_PARAM, secret, sizeof(secret), payload, len, NULL, 0,
                 sig, ZCL_SLHDSA_SHAKE_128S_SIGNATURE_SIZE) == ZCL_SLHDSA_OK &&
             zcl_slhdsa_verify(GRANT_PARAM, pubkey, pk_size, payload, len, NULL, 0,
                                sig, ZCL_SLHDSA_SHAKE_128S_SIGNATURE_SIZE) == ZCL_SLHDSA_OK;
        if (ok) {
            grant_hash(payload, len, grant->grant_sha256);
            grant_hash(sig, ZCL_SLHDSA_SHAKE_128S_SIGNATURE_SIZE, grant->sig_sha256);
        }
    }
    memory_cleanse(secret, sizeof(secret));
    return ok;
}

static void grant_fail(struct zcl_command_reply *reply, const char *code,
                        const char *message, const char *evidence)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, "execute",
                           false, false, message, evidence);
}

static void grant_show_pledge(struct json_value *data)
{
    char hash[65];
    grant_text_hash(hash);
    (void)json_push_kv_str(data, "pledge", ZCL_CONTRIB_APACHE2_PLEDGE);
    (void)json_push_kv_str(data, "grant_text_sha256", hash);
    (void)json_push_kv_str(data, "license", GRANT_LICENSE);
    (void)json_push_kv_str(data, "dco_version", GRANT_DCO);
    (void)json_push_kv_str(data, "next_command", GRANT_NEXT);
}

static bool grant_agree_path(const struct json_value *input, char *path, size_t cap,
                             bool *replace, struct zcl_command_reply *reply)
{
    const struct json_value *value = json_get(input, "out");
    *replace = value == NULL;
    if (value) {
        const char *out = json_get_str(value);
        if (grant_path_valid(out) && strlen(out) < cap) {
            memcpy(path, out, strlen(out) + 1);
            return true;
        }
        grant_fail(reply, "BAD_OUT", "Supply a non-empty output path without traversal.", NULL);
        return false;
    }
    char dir[GRANT_PATH_CAP];
    if (grant_directory(dir, sizeof(dir), true) &&
        platform_private_directory_ensure(dir) &&
        grant_join(path, cap, dir, GRANT_LEAF)) return true;
    grant_fail(reply, "GRANT_WRITE_FAILED", "Cannot prepare the private contributor directory.", NULL);
    return false;
}

static bool grant_agree_fields(const struct json_value *input,
                               struct zcl_contrib_grant *grant,
                               struct zcl_command_reply *reply)
{
    const struct json_value *accept = json_get(input, "accept_apache_2_0");
    if (!accept || accept->type != JSON_BOOL || !accept->val.b) {
        struct json_value facts = {0};
        json_set_object(&facts);
        grant_show_pledge(&facts);
        (void)json_push_kv(&reply->data, "failure_facts", &facts);
        json_free(&facts);
        grant_fail(reply, "AGREE_REQUIRED", "Read and explicitly accept the pledge.", NULL);
        return false;
    }
    if (!grant_name_input(json_get_str(json_get(input, "name")), grant->name)) {
        grant_fail(reply, "BAD_NAME", "Supply a name of 1 to 96 printable ASCII characters.", NULL);
        return false;
    }
    const struct json_value *value = json_get(input, "email");
    const char *email = value ? json_get_str(value) : "";
    if ((value && value->type != JSON_STR) || !grant_email_valid(email)) {
        grant_fail(reply, "BAD_EMAIL", "Supply an empty email or 3 to 128 printable ASCII characters with @ and no spaces.", NULL);
        return false;
    }
    memcpy(grant->email, email, strlen(email) + 1);
    return true;
}

static bool grant_agree_reply(struct json_value *data, const char *path,
                              const struct zcl_contrib_grant *grant)
{
    char board[176];
    (void)snprintf(board, sizeof(board), "%s signed the " GRANT_LICENSE
                   " + DCO " GRANT_DCO " pledge (grant %.16s).",
                   grant->name, grant->grant_sha256);
    return json_push_kv_bool(data, "agreed", true) &&
           json_push_kv_str(data, "receipt_path", path) &&
           json_push_kv_str(data, "pledge", ZCL_CONTRIB_APACHE2_PLEDGE) &&
           grant_trailers(data, grant) &&
           json_push_kv_str(data, "board_post_line", board);
}

void zcl_native_handle_fleet_contrib_agree(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    struct zcl_contrib_grant grant = {0};
    const struct json_value *input = request ? request->input : NULL;
    if (!grant_agree_fields(input, &grant, reply)) return;
    char path[GRANT_PATH_CAP];
    bool replace;
    if (!grant_agree_path(input, path, sizeof(path), &replace, reply)) return;

    grant.agreed_at_unix = clock_now_wall_ms() / 1000;
    grant_text_hash(grant.grant_text_sha256);
    uint8_t sig[ZCL_SLHDSA_SHAKE_128S_SIGNATURE_SIZE];
    if (grant.agreed_at_unix <= 0 || !grant_sign(&grant, sig)) {
        grant_fail(reply, "GRANT_SIGN_FAILED", "Cannot sign the pledge with the local contributor key.", NULL);
        return;
    }
    char raw[ZCL_CONTRIB_GRANT_JSON_MAX], hex[2 * sizeof(sig) + 1];
    zcl_hex_encode(sig, sizeof(sig), hex);
    struct json_value receipt = {0};
    json_set_object(&receipt);
    bool ready = grant_receipt_fields(&receipt, &grant) && json_push_kv_str(&receipt, "sig", hex);
    size_t len = ready ? json_write(&receipt, raw, sizeof(raw)) : sizeof(raw);
    json_free(&receipt);
    struct json_value *data = &reply->data;
    ready = grant_receipt_fields(data, &grant) &&
            json_push_kv_str(data, "sig_sha256", grant.sig_sha256);
    if (!ready || !grant_agree_reply(data, path, &grant) || len >= sizeof(raw) ||
        !grant_stage(path, raw, len, replace)) {
        json_set_object(data);
        grant_fail(reply, "GRANT_WRITE_FAILED", "Cannot save the private receipt. Use a new path for an export.", NULL);
    }
}

static const char *grant_read_path(const struct json_value *input, bool status,
                                   char *path, size_t cap)
{
    const struct json_value *value = json_get(input, "file");
    if (value) {
        const char *file = json_get_str(value);
        if (file && file[0] && strlen(file) < cap) return file;
    } else if (status && zcl_contrib_grant_default_path(path, cap)) {
        return path;
    }
    return NULL;
}

static bool grant_verified_reply(struct json_value *data, const char *path,
                                 const struct zcl_contrib_grant *grant, bool status)
{
    return grant_receipt_fields(data, grant) && grant_trailers(data, grant) &&
           json_push_kv_bool(data, "verified", true) &&
           json_push_kv_str(data, "sig_sha256", grant->sig_sha256) &&
           json_push_kv_str(data, "receipt_path", path) &&
           (!status || json_push_kv_bool(data, "agreed", true));
}

static void grant_read_reply(const struct zcl_command_request *request,
                             struct zcl_command_reply *reply, bool status)
{
    char path[GRANT_PATH_CAP];
    const struct json_value *input = request ? request->input : NULL;
    const char *file = grant_read_path(input, status, path, sizeof(path));
    if (!file && !(status && !json_get(input, "file"))) {
        grant_fail(reply, "GRANT_BAD_FIELDS", "Cannot resolve a receipt path.", NULL);
        return;
    }
    struct zcl_contrib_grant grant = {0};
    const char *why = file ? zcl_contrib_grant_read(file, &grant, NULL, NULL) : "GRANT_NOT_FOUND";
    struct json_value *data = &reply->data;
    if (status && why && strcmp(why, "GRANT_NOT_FOUND") == 0) {
        (void)json_push_kv_bool(data, "agreed", false);
        if (file) (void)json_push_kv_str(data, "receipt_path", file);
        grant_show_pledge(data);
        return;
    }
    if (why) {
        grant_fail(reply, why, "Cannot verify the contributor license receipt.", NULL);
        return;
    }
    if (!grant_verified_reply(data, file, &grant, status))
        grant_fail(reply, "GRANT_BAD_FIELDS", "Cannot render the verification result.", NULL);
}

void zcl_native_handle_fleet_contrib_status(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    grant_read_reply(request, reply, true);
}

void zcl_native_handle_fleet_contrib_verify(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    grant_read_reply(request, reply, false);
}
