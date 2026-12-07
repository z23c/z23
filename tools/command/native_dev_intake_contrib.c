/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fail-closed public contrib bundle and license admission. */
#include "command/native_dev_intake_contrib.h"

#include "native_fleet_contrib.h"
#include "base/hex.h"
#include "crypto/sha256.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "platform/temp_directory.h"
#include "session/fleet_board_proto.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define IC_PREFIX "Apache-2.0"

static bool ic_hex64(const char *text, size_t len)
{
    uint8_t decoded[32];
    char copy[65];
    if (len != 64) return false;
    memcpy(copy, text, len);
    copy[len] = '\0';
    return zcl_hex_decode_lower(copy, decoded, sizeof(decoded));
}

static bool ic_copy_hex(char out[65], const char *text, size_t len)
{
    if (!ic_hex64(text, len)) return false;
    memcpy(out, text, len);
    out[len] = '\0';
    return true;
}

static bool ic_size(const char *text, size_t len, size_t *out)
{
    size_t value = 0;
    if (!len || len > 5) return false;
    for (size_t i = 0; i < len; ++i) {
        if (text[i] < '0' || text[i] > '9') return false;
        value = value * 10u + (size_t)(text[i] - '0');
    }
    if (!value || value > FLEET_BOARD_BUNDLE_RAW_MAX) return false;
    *out = value;
    return true;
}

static bool ic_key(const char *text, size_t len, const char *key,
                   const char **value, size_t *value_len)
{
    size_t key_len = strlen(key);
    if (len <= key_len || memcmp(text, key, key_len) != 0 ||
        text[key_len] != '=') return false;
    *value = text + key_len + 1;
    *value_len = len - key_len - 1;
    return true;
}

static const char *ic_meta_token(struct zcl_dev_intake_contrib_meta *meta,
                                 const char *text, size_t len)
{
    const char *value;
    size_t value_len;
    if (ic_key(text, len, "grant", &value, &value_len))
        return !meta->grant[0] && ic_copy_hex(meta->grant, value, value_len)
             ? NULL : "license_grant_malformed";
    if (ic_key(text, len, "contributor", &value, &value_len))
        return !meta->contributor[0] &&
               ic_copy_hex(meta->contributor, value, value_len)
             ? NULL : "license_grant_malformed";
    if (ic_key(text, len, "sha256", &value, &value_len))
        return !meta->sha256[0] && ic_copy_hex(meta->sha256, value, value_len)
             ? NULL : "bundle_sha_invalid";
    if (ic_key(text, len, "size", &value, &value_len)) {
        if (meta->has_size || !ic_size(value, value_len, &meta->size))
            return "bundle_size_invalid";
        meta->has_size = true;
        return NULL;
    }
    return "bundle_receipt_invalid";
}

const char *zcl_dev_intake_contrib_parse(
    const char *receipt, bool volunteer,
    struct zcl_dev_intake_contrib_meta *meta)
{
    memset(meta, 0, sizeof(*meta));
    meta->required = volunteer;
    if (!receipt || !receipt[0])
        return volunteer ? "license_grant_missing" : NULL;
    size_t prefix = sizeof(IC_PREFIX) - 1;
    if (strncmp(receipt, IC_PREFIX, prefix) != 0 ||
        (receipt[prefix] && receipt[prefix] != ' '))
        return "bundle_receipt_invalid";
    const char *at = receipt + prefix;
    while (*at) {
        const char *end;
        ++at;
        end = strchr(at, ' ');
        size_t len = end ? (size_t)(end - at) : strlen(at);
        const char *why = ic_meta_token(meta, at, len);
        if (why) return why;
        at = end ? end : at + len;
    }
    if (volunteer && !meta->grant[0]) return "license_grant_missing";
    if (meta->contributor[0] && !meta->grant[0])
        return "license_grant_malformed";
    return NULL;
}

static void ic_hash(const uint8_t *bytes, size_t len, char hex[65])
{
    struct sha256_ctx sha;
    uint8_t digest[SHA256_OUTPUT_SIZE];
    sha256_init(&sha);
    sha256_write(&sha, bytes, len);
    sha256_finalize(&sha, digest);
    zcl_hex_encode(digest, sizeof(digest), hex);
}

static const char *ic_decode(const char *text, uint8_t *raw, size_t *len)
{
    size_t wanted = 0;
    if (!text || !fleet_board_bundle_decode(text, strlen(text), NULL, 0, &wanted))
        return "bundle_base64";
    if (!wanted || wanted > FLEET_BOARD_BUNDLE_RAW_MAX)
        return "bundle_too_large";
    if (!fleet_board_bundle_decode(text, strlen(text), raw,
                                   FLEET_BOARD_BUNDLE_RAW_MAX, len))
        return "bundle_base64";
    return NULL;
}

static const char *ic_coordinates(const struct zcl_dev_intake_contrib_meta *meta,
                                  const uint8_t *raw, size_t len,
                                  struct zcl_dev_intake_contrib_result *result)
{
    ic_hash(raw, len, result->sha256);
    result->size = len;
    if (meta->sha256[0] && strcmp(meta->sha256, result->sha256) != 0)
        return "bundle_sha_mismatch";
    if (meta->has_size && meta->size != len) return "bundle_size_mismatch";
    return NULL;
}

static const char *ic_grant(const struct zcl_dev_intake_contrib_meta *meta,
                            const char *raw, size_t len,
                            struct zcl_dev_intake_contrib_result *result)
{
    if (!meta->grant[0]) return NULL;
    if (!raw) return "license_grant_missing";
    struct zcl_contrib_grant grant = {0};
    const char *why = zcl_contrib_grant_verify_json(raw, len, &grant);
    if (why) {
        if (strcmp(why, "GRANT_BAD_SIGNATURE") == 0)
            return "license_grant_bad_signature";
        if (strcmp(why, "GRANT_BAD_HASH") == 0)
            return "license_grant_bad_hash";
        return "license_grant_malformed";
    }
    if (strcmp(meta->grant, grant.grant_sha256) != 0)
        return "license_grant_binding";
    if (meta->contributor[0] &&
        strcmp(meta->contributor, grant.pubkey) != 0)
        return "license_grant_contributor";
    memcpy(result->contributor, grant.pubkey, sizeof(result->contributor));
    return NULL;
}

static bool ic_paths(char *destination, size_t destination_cap,
                     const char *bundle_dir, const char *sha,
                     const char *staging, char *file, size_t file_cap)
{
    int out = snprintf(destination, destination_cap, "%s/%s.bundle", bundle_dir, sha);
    int staged = snprintf(file, file_cap, "%s/bundle", staging);
    return out > 0 && (size_t)out < destination_cap &&
           staged > 0 && (size_t)staged < file_cap;
}

static bool ic_write(const char *staging, const char *file,
                     const char *destination, const uint8_t *raw, size_t len)
{
    struct platform_private_staging stage;
    platform_private_staging_init(&stage);
    if (!platform_private_staging_create(&stage, staging, "bundle")) return false;
    bool exists = false;
    bool ok = platform_private_file_write_at(&stage.file, raw, len, 0) &&
              platform_private_file_flush(&stage.file) &&
              platform_private_file_publish_no_clobber(&stage.file, file,
                                                       destination, &exists);
    if ((!ok || exists) && !platform_private_staging_retire(&stage)) ok = false;
    platform_private_staging_close(&stage);
    return ok;
}

static bool ic_publish(const char *bundle_dir, const uint8_t *raw, size_t len,
                       const char *sha, char *destination, size_t destination_cap)
{
    char staging[PLATFORM_TEMP_PATH_MAX] = "";
    char file[PLATFORM_TEMP_PATH_MAX + 16];
    if (!platform_temp_directory_create_under(bundle_dir, ".contrib-", staging,
                                              sizeof(staging)) ||
        !ic_paths(destination, destination_cap, bundle_dir, sha,
                  staging, file, sizeof(file))) {
        if (staging[0]) (void)platform_private_directory_remove_empty(staging);
        return false;
    }
    bool ok = ic_write(staging, file, destination, raw, len);
    if (!platform_private_directory_remove_empty(staging)) ok = false;
    return ok;
}

const char *zcl_dev_intake_contrib_stage(
    const char *bundle_dir, const char *text,
    const struct zcl_dev_intake_contrib_meta *meta,
    const char *grant_raw, size_t grant_len,
    char *destination, size_t destination_cap,
    struct zcl_dev_intake_contrib_result *result)
{
    uint8_t raw[FLEET_BOARD_BUNDLE_RAW_MAX];
    size_t len = 0;
    memset(result, 0, sizeof(*result));
    const char *why = ic_decode(text, raw, &len);
    if (!why) why = ic_coordinates(meta, raw, len, result);
    if (!why && meta->required && !grant_raw) why = "license_grant_missing";
    if (!why) why = ic_grant(meta, grant_raw, grant_len, result);
    if (!why && !ic_publish(bundle_dir, raw, len, result->sha256,
                            destination, destination_cap))
        why = "bundle_stage_failed";
    return why;
}

static bool ic_prefix(const char *path, const char *prefix)
{
    size_t len = strlen(prefix);
    if (!len || prefix[len - 1] != '/') return strcmp(path, prefix) == 0;
    return strncmp(path, prefix, len) == 0 ||
           (strlen(path) == len - 1 && strncmp(path, prefix, len - 1) == 0);
}

bool zcl_dev_intake_contrib_restricted(const char *path)
{
    static const char *const paths[] = {
        "core/", "engine/reducer/", "contexts/wallet/", ".gitmodules",
        ".githooks/", ".github/", ".claude/", "Makefile", "tools/dev/",
        "tools/lint/", "vendor/"
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i)
        if (ic_prefix(path, paths[i])) return true;
    return false;
}
