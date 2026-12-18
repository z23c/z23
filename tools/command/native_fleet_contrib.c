/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Sign and verify the pinned offline contributor pledge. */
#include "native_fleet_contrib.h"
#include "native_command.h"
#include "native_fleet_bundle.h"
#include "platform/directory_compat.h"
#include "platform/path_compat.h"
#include "session/fleet_board_proto.h"
#include "vcs/bundle_carry.h"
#include "zbase64/zbase64.h"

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
#include "util/spawn.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include "native_dev_fleet_internal.h"
#include <direct.h>
#endif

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
    if (n < 0 || (size_t)n >= available) return 0;
    /* An empty github leaves the bytes identical so legacy grants verify;
     * a handle is one more NUL-separated field. */
    size_t len = sizeof(prefix) + (size_t)n, handle = strlen(grant->github);
    if (!handle) return len;
    if (len + handle >= GRANT_PAYLOAD_CAP) return 0;
    out[len] = 0;
    memcpy(out + len + 1, grant->github, handle);
    return len + handle + 1;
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

bool zcl_contrib_grant_auto_accept_enabled(bool explicit_flag)
{
    const char *accept = getenv("ZCL_CONTRIB_ACCEPT_APACHE_2_0");
    return explicit_flag || (accept && strcmp(accept, "1") == 0);
}

static bool grant_git_read(const char *key, char raw[512])
{
#ifdef _WIN32
    const char *const args[] = {"config", "--get", key, NULL};
    char cwd[GRANT_PATH_CAP];
    bool truncated;
    if (!_getcwd(cwd, sizeof(cwd)) ||
        zcl_dev_fleet_git_capture(cwd, args, raw, 512, &truncated) != 0 || truncated)
        return false;
    size_t len = strlen(raw);
    return len && raw[len - 1] == '\n';
#else
    const char *const argv[] = {"git", "config", "--null", "--get", key, NULL};
    struct zcl_spawn_binary_observation capture;
    return zcl_spawn_capture_binary(argv, raw, 512, 2000, &capture).ok &&
           capture.output_len != 0 &&
           memchr(raw, '\0', capture.output_len) == raw + capture.output_len - 1;
#endif
}

static const char *grant_git_default(const char *key, char raw[512])
{
    if (!grant_git_read(key, raw)) return "";
    const char *space = " \t\r\n\v\f";
    char *start = raw + strspn(raw, space);
    size_t len = strlen(start);
    while (len && strchr(space, start[len - 1])) --len;
    start[len] = '\0';
    return start;
}

static const char *grant_attribution(const char *explicit_value,
                                     const char *env_value, const char *key,
                                     char raw[512])
{
    if (explicit_value) return explicit_value;
    return env_value ? env_value : grant_git_default(key, raw);
}

static const char *grant_resolve_fields(const char *name, const char *email,
                                        struct zcl_contrib_grant *grant)
{
    char raw[512];
    name = grant_attribution(name, getenv("ZCL_CONTRIB_NAME"), "user.name", raw);
    if (!grant_name_input(name, grant->name)) return "BAD_NAME";

    email = grant_attribution(email, getenv("ZCL_CONTRIB_EMAIL"), "user.email", raw);
    if (!grant_email_valid(email)) return "BAD_EMAIL";
    memcpy(grant->email, email, strlen(email) + 1);
    return NULL;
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
     * duplicate and additional keys, including escaped duplicates; the
     * optional github helper admits only a valid thirteenth member. */
    if (!zcl_contrib_receipt_github(receipt, grant)) return "GRANT_BAD_FIELDS";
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
           (!grant->github[0] || json_push_kv_str(data, "github", grant->github)) &&
           json_push_kv_str(data, "pubkey", grant->pubkey) &&
           json_push_kv_str(data, "sig_alg", GRANT_SIG_ALG) &&
           json_push_kv_int(data, "agreed_at_unix", grant->agreed_at_unix) &&
           json_push_kv_str(data, "grant_text_sha256", grant->grant_text_sha256) &&
           json_push_kv_str(data, "grant_sha256", grant->grant_sha256);
}

static bool grant_trailers(struct json_value *data,
                           const struct zcl_contrib_grant *grant)
{
    char signoff[256], license[96], coauthor[256];
    if (grant->email[0]) {
        (void)snprintf(signoff, sizeof(signoff), "Signed-off-by: %s <%s>",
                       grant->name, grant->email);
        /* Name and email are verified printable ASCII: no control bytes. */
        (void)snprintf(coauthor, sizeof(coauthor), "Co-authored-by: %s <%s>",
                       grant->name, grant->email);
    } else
        (void)snprintf(signoff, sizeof(signoff), "Signed-off-by: %s", grant->name);
    (void)snprintf(license, sizeof(license),
                   "License-Grant: " GRANT_LICENSE " " GRANT_SCHEMA ":%.16s",
                   grant->grant_sha256);
    return json_push_kv_str(data, "signed_off_by", signoff) &&
           json_push_kv_str(data, "license_grant_trailer", license) &&
           (!grant->email[0] ||
            json_push_kv_str(data, "co_authored_by_trailer", coauthor));
}

static bool grant_stage(const char *path, const void *raw, size_t len, bool replace,
                        bool *occupied)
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
        /* Initial receipts, keys and exports must never clobber a file. */
        ok = grant_join(staged_path, sizeof(staged_path), parent, temporary) &&
             platform_private_file_publish_no_clobber(&staging.file, staged_path,
                                                       resolved, &already_exists) &&
             !already_exists &&
             platform_private_parent_flush(parent);
        if (occupied) *occupied = already_exists;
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
        if (grant_stage(path, secret, ZCL_SLHDSA_SHAKE_128S_SECRET_KEY_SIZE, false, NULL))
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

static bool grant_prepare_default(char path[GRANT_PATH_CAP])
{
    char dir[GRANT_PATH_CAP];
    return grant_directory(dir, sizeof(dir), true) &&
           platform_private_directory_ensure(dir) &&
           grant_join(path, GRANT_PATH_CAP, dir, GRANT_LEAF);
}

static const char *grant_lookup_default(char path[GRANT_PATH_CAP],
                                         struct zcl_contrib_grant *grant)
{
    return zcl_contrib_grant_default_path(path, GRANT_PATH_CAP)
        ? zcl_contrib_grant_read(path, grant, NULL, NULL) : "GRANT_NOT_FOUND";
}

static const char *grant_create(const char *path, struct zcl_contrib_grant *grant,
                                 bool replace, bool *occupied)
{
    grant->agreed_at_unix = clock_now_wall_ms() / 1000;
    grant_text_hash(grant->grant_text_sha256);
    uint8_t sig[ZCL_SLHDSA_SHAKE_128S_SIGNATURE_SIZE];
    if (grant->agreed_at_unix <= 0 || !grant_sign(grant, sig))
        return "GRANT_SIGN_FAILED";

    char raw[ZCL_CONTRIB_GRANT_JSON_MAX], hex[2 * sizeof(sig) + 1];
    zcl_hex_encode(sig, sizeof(sig), hex);
    struct json_value receipt = {0};
    json_set_object(&receipt);
    bool ready = grant_receipt_fields(&receipt, grant) && json_push_kv_str(&receipt, "sig", hex);
    size_t len = ready ? json_write(&receipt, raw, sizeof(raw)) : sizeof(raw);
    json_free(&receipt);
    if (!len || len >= sizeof(raw) || !grant_stage(path, raw, len, replace, occupied))
        return "GRANT_WRITE_FAILED";
    return NULL;
}

const char *zcl_contrib_grant_ensure_auto(bool explicit_flag, const char *name,
                                          const char *email, struct zcl_contrib_grant *out,
                                          bool *auto_created)
{
    if (auto_created) *auto_created = false;
    char path[GRANT_PATH_CAP];
    struct zcl_contrib_grant grant = {0};
    const char *why = grant_lookup_default(path, &grant);
    if (why && strcmp(why, "GRANT_NOT_FOUND") == 0) {
        if (!zcl_contrib_grant_auto_accept_enabled(explicit_flag)) return "AGREE_REQUIRED";
        why = grant_resolve_fields(name, email, &grant);
        if (why) return why;
        if (!grant_prepare_default(path)) return "GRANT_WRITE_FAILED";
        bool occupied = false;
        why = grant_create(path, &grant, false, &occupied);
        if (occupied) why = zcl_contrib_grant_read(path, &grant, NULL, NULL);
        if (!why && !occupied && auto_created) *auto_created = true;
    }
    if (!why && out) *out = grant;
    return why;
}

static const char *grant_input_attribution(const struct json_value *input, const char *key,
                                            const char *invalid)
{
    const struct json_value *value = json_get(input, key);
    if (!value) return NULL;
    return value->type == JSON_STR ? json_get_str(value) : invalid;
}

static const char *grant_agree_default(char path[GRANT_PATH_CAP],
                                       struct zcl_contrib_grant *grant)
{
    struct zcl_contrib_grant previous;
    const char *why = grant_lookup_default(path, &previous);
    if (why && strcmp(why, "GRANT_NOT_FOUND") != 0) return why;
    /* Without an explicit handle the standing one is kept, so a repeat agree
     * never silently strips the signed GitHub attribution. */
    if (!why && !grant->github[0])
        memcpy(grant->github, previous.github, sizeof(grant->github));
    if (!why && strcmp(grant->name, previous.name) == 0 &&
        strcmp(grant->email, previous.email) == 0 &&
        strcmp(grant->github, previous.github) == 0) {
        *grant = previous;
        return NULL;
    }
    if (!grant_prepare_default(path)) return "GRANT_WRITE_FAILED";
    return grant_create(path, grant, why == NULL, NULL);
}

static const char *grant_agree_save(const struct json_value *input, bool explicit_flag,
                                    char path[GRANT_PATH_CAP],
                                    struct zcl_contrib_grant *grant)
{
    const char *name = grant_input_attribution(input, "name", "");
    const char *email = grant_input_attribution(input, "email", " ");
    const struct json_value *output = json_get(input, "out");
    const struct json_value *github = json_get(input, "github");
    bool github_given = false;
    const char *why = zcl_contrib_github_resolve(github, grant->github, &github_given);
    if (why) return why;
    /* An explicit --github skips the environment auto path so it binds. */
    if (!output && !github_given &&
        (!explicit_flag || zcl_contrib_grant_auto_accept_enabled(false))) {
        const char *auto_why = zcl_contrib_grant_ensure_auto(explicit_flag, name, email, grant, NULL);
        if (!auto_why && !zcl_contrib_grant_default_path(path, GRANT_PATH_CAP))
            return "GRANT_WRITE_FAILED";
        return auto_why;
    }
    if (!zcl_contrib_grant_auto_accept_enabled(explicit_flag)) return "AGREE_REQUIRED";
    why = grant_resolve_fields(name, email, grant);
    if (why) return why;
    if (output) {
        const char *out = json_get_str(output);
        if (!grant_path_valid(out)) return "BAD_OUT";
        memcpy(path, out, strlen(out) + 1);
        return grant_create(path, grant, false, NULL);
    }

    return grant_agree_default(path, grant);
}

static void grant_agree_refuse(struct zcl_command_reply *reply)
{
    struct json_value facts = {0};
    json_set_object(&facts);
    grant_show_pledge(&facts);
    (void)json_push_kv(&reply->data, "failure_facts", &facts);
    json_free(&facts);
    grant_fail(reply, "AGREE_REQUIRED", "Read and explicitly accept the pledge.", NULL);
}

static const char *grant_agree_error(const char *code)
{
    if (strcmp(code, "BAD_NAME") == 0)
        return "Pass --name=\"Your Name\", set ZCL_CONTRIB_NAME, or configure git config user.name. Use 1 to 96 printable ASCII characters.";
    if (strcmp(code, "BAD_EMAIL") == 0)
        return "Supply an empty email or 3 to 128 printable ASCII characters with @ and no spaces.";
    if (strcmp(code, "BAD_GITHUB") == 0)
        return "Use --github=<handle>: 1 to 39 ASCII letters, digits or hyphens; no leading, trailing or double hyphen.";
    if (strcmp(code, "BAD_OUT") == 0)
        return "Supply a non-empty output path without traversal.";
    if (strcmp(code, "GRANT_SIGN_FAILED") == 0)
        return "Cannot sign the pledge with the local contributor key.";
    if (strcmp(code, "GRANT_WRITE_FAILED") == 0)
        return "Cannot save the private receipt. Use a new path for an export.";
    return "Cannot verify the existing contributor license receipt.";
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
    const struct json_value *input = request ? request->input : NULL;
    const struct json_value *accept = json_get(input, "accept_apache_2_0");
    if (accept && (accept->type != JSON_BOOL || !accept->val.b)) {
        grant_agree_refuse(reply);
        return;
    }
    char path[GRANT_PATH_CAP];
    struct zcl_contrib_grant grant = {0};
    const char *why = grant_agree_save(input, accept != NULL, path, &grant);
    if (why && strcmp(why, "AGREE_REQUIRED") == 0) {
        grant_agree_refuse(reply);
        return;
    }
    if (why) {
        grant_fail(reply, why, grant_agree_error(why), NULL);
        return;
    }
    struct json_value *data = &reply->data;
    if (!grant_receipt_fields(data, &grant) ||
        !json_push_kv_str(data, "sig_sha256", grant.sig_sha256) ||
        !grant_agree_reply(data, path, &grant)) {
        json_set_object(data);
        grant_fail(reply, "GRANT_BAD_FIELDS", "Cannot render the contributor receipt.", NULL);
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

static void grant_path_reply(const char *file, struct zcl_command_reply *reply, bool status)
{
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
    grant_path_reply(file, reply, status);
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

static const char *contrib_arg(const struct json_value *input, const char *key)
{
    const struct json_value *value = json_get(input, key);
    return value && value->type == JSON_STR ? json_get_str(value) : NULL;
}

static bool contrib_hex(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static bool contrib_ref(const char *ref, size_t min)
{
    if (!ref) return false;
    size_t len = strlen(ref);
    if (len < min || len > 64 || (len == 64 && strspn(ref, "0") == len)) return false;
    for (size_t i = 0; i < len; i++)
        if (!contrib_hex(ref[i])) return false;
    return true;
}

static void contrib_lower_ref(char out[65], const char *ref)
{
    size_t i = 0;
    for (; ref && ref[i]; i++) {
        char c = ref[i];
        out[i] = c >= 'A' && c <= 'F' ? (char)(c + ('a' - 'A')) : c;
    }
    out[i] = '\0';
}

static bool contrib_ascii(const char *text, size_t max)
{
    if (!text) return true;
    if (strlen(text) > max) return false;
    for (; *text; text++)
        if ((unsigned char)*text < 32 || (unsigned char)*text > 126) return false;
    return true;
}

static const char *contrib_room(const struct json_value *input)
{
    const char *room = contrib_arg(input, "room");
    return room ? room : FLEET_BOARD_ROOM_CONTRIB;
}

static bool contrib_grant_id(struct zcl_command_reply *reply, char id[65],
                             char credit[288])
{
    char path[GRANT_PATH_CAP];
    struct zcl_contrib_grant grant = {0};
    const char *why = zcl_contrib_grant_default_path(path, sizeof(path))
                          ? zcl_contrib_grant_read(path, &grant, NULL, NULL)
                          : "GRANT_NOT_FOUND";
    bool verified = !why && contrib_ref(grant.grant_sha256, 64);
    if (verified) {
        memcpy(id, grant.grant_sha256, 65);
        zcl_contrib_grant_credit(credit, 288, &grant);
    }
    if (!verified)
        grant_fail(reply, "GRANT_REQUIRED",
                   "A valid standing Apache-2.0 grant is required. Run z23 fleet contrib agree.",
                   "fleet.contrib.status");
    return verified;
}

struct contrib_submission {
    char path[4096];
    char ref[65];
    char sha[65];
    char grant[65];
    char credit[288];
    const char *room;
    const char *card;
    const char *summary;
    const uint8_t *bytes;
    size_t size;
    bool dry_run;
    bool inline_post;
};

static bool contrib_bundle_path(const char *path, char *out, size_t cap)
{
    if (!path) return false;
    size_t len = strlen(path);
    if (len < 7 || strcmp(path + len - 7, ".bundle")) return false;
    if (platform_path_is_absolute(path)) {
        if (len >= cap) return false;
        memcpy(out, path, len + 1);
        return true;
    }
#ifdef _WIN32
    if (path[0] == '/' || path[0] == '\\' || strchr(path, ':')) return false;
#endif
    char cwd[4096];
    if (!platform_directory_canonical_real(".", cwd, sizeof(cwd))) return false;
    int n = snprintf(out, cap, "%s/%s", cwd, path);
    return n > 0 && (size_t)n < cap;
}

static bool contrib_submission_args(struct contrib_submission *sub,
                                    const struct json_value *in)
{
    const char *ref = contrib_arg(in, "ref");
    sub->card = contrib_arg(in, "card");
    sub->summary = contrib_arg(in, "summary");
    sub->room = contrib_room(in);
    sub->dry_run = json_get_bool(json_get(in, "dry_run"));
    if (!ref && contrib_ref(sub->card, 64)) ref = sub->card;
    if (ref && !contrib_ref(ref, 64)) return false;
    contrib_lower_ref(sub->ref, ref);
    return fleet_board_room_valid(sub->room) &&
           contrib_ascii(sub->card, 240) && contrib_ascii(sub->summary, 240) &&
           contrib_bundle_path(contrib_arg(in, "bundle"), sub->path, sizeof(sub->path));
}

static bool contrib_bundle_read(struct contrib_submission *sub,
                                struct zcl_command_reply *reply)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_open_observation(sub->path, &file)) return false;
    uint64_t size = 0, after = 0;
    uint8_t *bytes = NULL;
    if (platform_private_file_size(&file, &size) && size && size <= VCS_BUNDLE_MAX_BYTES)
        bytes = zcl_reply_alloc(reply, (size_t)size, "contrib-bundle");
    bool ok = bytes && platform_private_file_read_at(&file, bytes, (size_t)size, 0) &&
              platform_private_file_size(&file, &after) && size == after;
    platform_private_file_close(&file);
    if (!ok) return false;
    sub->bytes = bytes;
    sub->size = (size_t)size;
    sub->inline_post = size <= FLEET_BOARD_BUNDLE_RAW_MAX && sub->ref[0];
    grant_hash(bytes, sub->size, sub->sha);
    return true;
}

static bool contrib_result_str(struct json_value *data, const char *key, const char *text)
{
    return !text || !*text || json_push_kv_str(data, key, text);
}

static bool contrib_watch_next(struct json_value *data, const char *ref, const char *room)
{
    char command[160];
    int n = snprintf(command, sizeof(command), "z23 contrib watch --ref %s%s%s", ref,
                     strcmp(room, FLEET_BOARD_ROOM_CONTRIB) ? " --room " : "",
                     strcmp(room, FLEET_BOARD_ROOM_CONTRIB) ? room : "");
    return n > 0 && (size_t)n < sizeof(command) && json_push_kv_str(data, "next", command);
}

static bool contrib_submit_data(struct json_value *data, const struct contrib_submission *sub)
{
    return json_push_kv_str(data, "bundle_sha256", sub->sha) &&
           json_push_kv_int(data, "bundle_bytes", (int64_t)sub->size) &&
           json_push_kv_str(data, "grant_id", sub->grant) &&
           contrib_result_str(data, "credit", sub->credit) &&
           json_push_kv_str(data, "room", sub->room) &&
           json_push_kv_bool(data, "dry_run", sub->dry_run) &&
           json_push_kv_str(data, "transport", sub->inline_post ? "inline_board_post" : "package_swarm") &&
           contrib_result_str(data, "ref", sub->ref) &&
           contrib_result_str(data, "card", sub->card) &&
           contrib_result_str(data, "summary", sub->summary);
}

static bool contrib_post(struct zcl_command_reply *reply, const struct contrib_submission *sub,
                         const char *kind, const char *text, const char *receipt)
{
    struct json_value input = {0}, body = {0};
    json_set_object(&input);
    bool built = json_push_kv_str(&input, "op", "post") &&
                 json_push_kv_str(&input, "scope", "public") &&
                 json_push_kv_str(&input, "room", sub->room) &&
                 json_push_kv_str(&input, "kind", kind) &&
                 json_push_kv_str(&input, "text", text) &&
                 json_push_kv_str(&input, "receipt", receipt) &&
                 contrib_result_str(&input, "ref", sub->ref);
    bool posted = built && zcl_contrib_board_call(reply, &input, &body);
    const char *id = contrib_arg(&body, "id");
    bool ok = posted && contrib_ref(id, 64) && json_push_kv_str(&reply->data, "post_id", id) &&
              contrib_watch_next(&reply->data, id, sub->room);
    if (!ok && reply->status == ZCL_COMMAND_STATUS_PASSED)
        grant_fail(reply, "POST_RESULT_FAILED", "Could not build the board request or read its post ID.", NULL);
    if (posted && !ok) reply->error.mutated = true;
    json_free(&body);
    json_free(&input);
    return ok;
}

static void contrib_inline(struct zcl_command_reply *reply, const struct contrib_submission *sub)
{
    size_t cap = zbase64_encode_len(sub->size) + 1;
    char *text = zcl_reply_alloc(reply, cap, "contrib-inline-base64");
    if (!text || !zbase64_encode(sub->bytes, sub->size, text, cap)) {
        grant_fail(reply, "BUNDLE_ENCODING_FAILED", "Could not encode the inline bundle.", NULL);
        return;
    }
    char receipt[FLEET_BOARD_RECEIPT_MAX + 1];
    snprintf(receipt, sizeof(receipt), "Apache-2.0 grant=%s sha256=%s size=%zu",
             sub->grant, sub->sha, sub->size);
    (void)contrib_post(reply, sub, "bundle", text, receipt);
}

/* Keep caller text from introducing extra READY coordinate tokens. */
static void contrib_offer_note(char *out, size_t cap, const char *text)
{
    size_t i = 0;
    for (; text && text[i] && i + 1 < cap; ++i)
        out[i] = text[i] == '=' ? ':' : text[i];
    out[i] = 0;
}

static bool contrib_offer_text(char *text, size_t cap, const struct contrib_submission *sub,
                               const struct json_value *data)
{
    const char *root = contrib_arg(data, "root");
    const char *sha = contrib_arg(data, "sha256");
    const char *onion = contrib_arg(data, "onion");
    const char *noise = contrib_arg(data, "noise_peer");
    if (!contrib_ref(root, 64) || !sha || strcmp(sha, sub->sha) ||
        json_get_int(json_get(data, "size")) != (int64_t)sub->size) return false;
    const char *peer = NULL;
    if (zcl_fleet_bundle_peer_is_onion(onion)) peer = onion;
    else if (zcl_fleet_bundle_peer_is_noise(noise, NULL)) peer = noise;
    char card[241], summary[241], credit[288];
    contrib_offer_note(card, sizeof(card), sub->card);
    contrib_offer_note(summary, sizeof(summary), sub->summary);
    contrib_offer_note(credit, sizeof(credit), sub->credit);
    int n = snprintf(text, cap, "READY root=%s sha256=%s size=%zu%s%s%s%s%s%s%s%s",
                     root, sub->sha, sub->size, peer ? " peer=" : "", peer ? peer : "",
                     card[0] ? "\nCard: " : "", card, summary[0] ? "\nSummary: " : "", summary,
                     credit[0] ? "\ncredit: " : "", credit);
    return n > 0 && (size_t)n < cap;
}

static void contrib_swarm(struct zcl_command_reply *reply, const struct contrib_submission *sub)
{
    struct zcl_command_reply offer;
    zcl_command_reply_init(&offer, "zcl.fleet_bundle_offer.v1");
    zcl_native_fleet_bundle_offer_checked(sub->path, sub->sha, &offer);
    if (offer.status != ZCL_COMMAND_STATUS_PASSED) {
        reply->status = offer.status;
        reply->exit_code = offer.exit_code;
        reply->error = offer.error;
    } else {
        char text[1024], receipt[128];
        snprintf(receipt, sizeof(receipt), "Apache-2.0 grant=%s", sub->grant);
        if (!contrib_offer_text(text, sizeof(text), sub, &offer.data) ||
            !json_push_kv_str(&reply->data, "package_root", contrib_arg(&offer.data, "root"))) {
            grant_fail(reply, "OFFER_RESULT_FAILED", "Could not confirm the pinned package coordinates.", NULL);
            reply->error.mutated = true;
        } else if (!contrib_post(reply, sub, sub->ref[0] ? "offer" : "need", text, receipt)) {
            reply->error.mutated = true;
        }
    }
    zcl_command_reply_free(&offer);
}

void zcl_native_handle_fleet_contrib_submit(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    struct contrib_submission sub = {0};
    if (!contrib_grant_id(reply, sub.grant, sub.credit)) return;
    if (!contrib_submission_args(&sub, request->input)) {
        grant_fail(reply, "BAD_SUBMISSION",
                   "Use a .bundle path, a valid room, a 64-hex ref, and printable ASCII card and summary (up to 240 bytes).", NULL);
        return;
    }
    if (!contrib_bundle_read(&sub, reply)) {
        grant_fail(reply, "BUNDLE_UNREADABLE",
                   "Use a readable regular .bundle file (1 byte to 5 MiB). Symlinks are refused.", NULL);
        return;
    }
    if (!contrib_submit_data(&reply->data, &sub) ||
        (sub.dry_run && sub.ref[0] && !contrib_watch_next(&reply->data, sub.ref, sub.room))) {
        grant_fail(reply, "RESULT_BUILD_FAILED", "Could not build the submission response.", NULL);
        return;
    }
    if (sub.dry_run) return;
    if (sub.inline_post) contrib_inline(reply, &sub);
    else contrib_swarm(reply, &sub);
}

enum contrib_state {
    CONTRIB_NOT_FOUND, CONTRIB_SUBMITTED, CONTRIB_REVIEWED, CONTRIB_REFUSED, CONTRIB_LANDED
};

static bool contrib_commit_token(const char *text)
{
    const char *begin = text;
    while (*text) {
        if (!contrib_hex(*text)) {
            ++text;
            continue;
        }
        const char *start = text;
        while (contrib_hex(*text)) ++text;
        size_t n = (size_t)(text - start);
        if ((n == 40 || n == 64) && strspn(start, "0") != n &&
            (start == begin || strchr(" =:\t\r\n([", start[-1])) &&
            (*text == '\0' || strchr(" \t\r\n,;)]", *text))) return true;
    }
    return false;
}

static bool contrib_landed_marker(const char *text)
{
    if (!text) return false;
    size_t marker = strncmp(text, "LANDED RECEIPT", 14) == 0 ? 14u :
                    strncmp(text, "LAND", 4) == 0 ? 4u : 0u;
    return marker && text[marker] && strchr(" :\t\r\n", text[marker]) &&
           contrib_commit_token(text + marker);
}

static bool contrib_refused_marker(const char *text)
{
    if (!text) return false;
    if (strncmp(text, "intake ", 7) == 0) text += 7;
    return strncmp(text, "REFUSE(", 7) == 0;
}

static enum contrib_state contrib_post_state(const struct json_value *post)
{
    const char *kind = contrib_arg(post, "kind");
    if (!kind) return CONTRIB_SUBMITTED;
    if (!strcmp(kind, "claim")) return CONTRIB_REVIEWED;
    if (strcmp(kind, "result")) return CONTRIB_SUBMITTED;
    const char *receipt = contrib_arg(post, "receipt");
    const char *text = contrib_arg(post, "text");
    if (contrib_refused_marker(receipt) || contrib_refused_marker(text)) return CONTRIB_REFUSED;
    if (contrib_landed_marker(receipt) || contrib_landed_marker(text)) return CONTRIB_LANDED;
    return CONTRIB_REVIEWED;
}

struct contrib_watch {
    char ref[65];
    char resolved[65];
    const char *room;
    size_t limit;
    size_t matches;
    enum contrib_state state;
    struct json_value latest;
};

static bool contrib_latest(struct contrib_watch *watch, const struct json_value *post)
{
    if (watch->latest.type == JSON_OBJ) return true;
    json_set_object(&watch->latest);
    const char *kind = contrib_arg(post, "kind");
    const char *text = contrib_arg(post, "text");
    if (kind && !strcmp(kind, "bundle")) text = "Inline bundle";
    char preview[241];
    size_t n = text ? strlen(text) : 0;
    if (n >= sizeof(preview)) {
        n = sizeof(preview) - 1;
        while (((unsigned char)text[n] & 0xc0u) == 0x80u) --n;
    }
    if (n) memcpy(preview, text, n);
    preview[n] = 0;
    return json_push_kv_str(&watch->latest, "id", contrib_arg(post, "id")) &&
           contrib_result_str(&watch->latest, "ref", contrib_arg(post, "ref")) &&
           contrib_result_str(&watch->latest, "kind", kind) &&
           contrib_result_str(&watch->latest, "text", preview) &&
           contrib_result_str(&watch->latest, "receipt", contrib_arg(post, "receipt"));
}

static bool contrib_watch_post(struct contrib_watch *watch, const struct json_value *post)
{
    const char *id = contrib_arg(post, "id");
    const char *ref = contrib_arg(post, "ref");
    size_t len = strlen(watch->ref);
    if (!contrib_ref(id, 64)) return false;
    bool is_reply = contrib_ref(ref, 64) && !strncmp(ref, watch->ref, len);
    if (!is_reply && strncmp(id, watch->ref, len)) return true;
    const char *target = is_reply ? ref : id;
    if (watch->resolved[0] && strcmp(watch->resolved, target)) return false;
    memcpy(watch->resolved, target, sizeof(watch->resolved));
    watch->matches++;
    enum contrib_state state = is_reply ? contrib_post_state(post) : CONTRIB_SUBMITTED;
    if (state > watch->state) watch->state = state;
    return !is_reply || contrib_latest(watch, post);
}

static bool contrib_watch_page(struct contrib_watch *watch, struct zcl_command_reply *reply,
                              size_t remaining, const char *before, struct json_value *body)
{
    struct json_value in = {0};
    json_set_object(&in);
    bool built = json_push_kv_str(&in, "op", "list") &&
                 json_push_kv_str(&in, "scope", "public") &&
                 json_push_kv_str(&in, "room", watch->room) &&
                 json_push_kv_int(&in, "limit", (int64_t)remaining) &&
                 contrib_result_str(&in, "before", before);
    bool ok = built && zcl_contrib_board_call(reply, &in, body);
    json_free(&in);
    return ok;
}

static bool contrib_watch_rows(struct contrib_watch *watch, const struct json_value *posts,
                              size_t remaining)
{
    if (!posts || posts->type != JSON_ARR || posts->num_children > remaining) return false;
    for (size_t i = 0; i < posts->num_children; i++)
        if (!contrib_watch_post(watch, json_at(posts, i))) return false;
    return true;
}

static bool contrib_watch_scan(struct contrib_watch *watch, struct zcl_command_reply *reply)
{
    size_t remaining = watch->limit;
    char before[65] = "";
    while (remaining) {
        struct json_value body = {0};
        bool called = contrib_watch_page(watch, reply, remaining, before, &body);
        const struct json_value *posts = json_get(&body, "posts");
        const struct json_value *more = json_get(&body, "has_more");
        bool ok = called && more && more->type == JSON_BOOL &&
                  contrib_watch_rows(watch, posts, remaining);
        if (ok) remaining -= posts->num_children;
        if (!json_get_bool(more)) remaining = 0;
        if (ok && remaining) {
            const char *id = contrib_arg(&body, "next_id");
            ok = posts->num_children > 0 && contrib_ref(id, 64) && strcmp(before, id);
            if (ok) memcpy(before, id, sizeof(before));
        }
        json_free(&body);
        if (!ok) return false;
    }
    return true;
}

static bool contrib_watch_data(struct zcl_command_reply *reply, const struct contrib_watch *watch)
{
    static const char *const states[] = {"not_found", "submitted", "reviewed", "refused", "landed"};
    struct json_value *data = &reply->data;
    return json_push_kv_str(data, "ref", watch->ref) &&
           json_push_kv_str(data, "room", watch->room) &&
           json_push_kv_str(data, "state", states[watch->state]) &&
           json_push_kv_int(data, "matches", (int64_t)watch->matches) &&
           json_push_kv(data, "latest_reply", &watch->latest) &&
           contrib_watch_next(data, watch->ref, watch->room);
}

void zcl_native_handle_fleet_contrib_watch(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const char *ref = contrib_arg(request->input, "ref");
    const char *room = contrib_room(request->input);
    const struct json_value *limit = json_get(request->input, "limit");
    int64_t count = limit ? json_get_int(limit) : 20;
    if (!contrib_ref(ref, 8) || !fleet_board_room_valid(room) || count < 1 || count > 100) {
        grant_fail(reply, "BAD_WATCH", "Use 8 to 64 hex digits for ref, a valid room and a limit of 1 to 100.", NULL);
        return;
    }
    struct contrib_watch watch = {.room = room, .limit = (size_t)count};
    contrib_lower_ref(watch.ref, ref);
    bool ok = contrib_watch_scan(&watch, reply) && contrib_watch_data(reply, &watch);
    if (!ok && reply->status == ZCL_COMMAND_STATUS_PASSED)
        grant_fail(reply, "WATCH_RESULT_FAILED", "Could not read or render the contribution board page.", NULL);
    json_free(&watch.latest);
}
