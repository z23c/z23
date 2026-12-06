/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: adversarial public contrib intake cases for the dev_intake leaf. */
#ifndef ZCL_TEST_DEV_INTAKE_CONTRIB_H
#define ZCL_TEST_DEV_INTAKE_CONTRIB_H

#include "test/test_dev_intake_fixture.h"

#include "command/native_dev_intake_contrib.h"
#include "command/native_fleet_contrib.h"
#include "platform/private_file.h"
#include "platform/time_compat.h"
#include "session/fleet_board_proto.h"
#include "zbase64/zbase64.h"

#include <sys/stat.h>
#include <unistd.h>

#define DC_SCHEMA "zcl.contrib_license_grant.v1"

struct dc {
    struct zcl_contrib_grant grant;
    char raw[ZCL_CONTRIB_GRANT_JSON_MAX];
    size_t len;
    uint8_t seed[32], pk[32];
    char card[65];
};

static bool dc_grant_make(struct di *d, struct dc *c)
{
    char path[1024];
    bool created = false;
    memset(c, 0, sizeof(*c));
    di_signer(c->seed, c->pk, 0x63);
    memset(c->card, '2', 64);
    di_env_on(d);
    const char *why = zcl_contrib_grant_ensure_auto(
        true, "Public Volunteer", "", &c->grant, &created);
    if (!why && !zcl_contrib_grant_default_path(path, sizeof(path)))
        why = "GRANT_NOT_FOUND";
    if (!why)
        why = zcl_contrib_grant_read(path, &c->grant, c->raw, &c->len);
    di_env_off();
    return !why && c->len <= FLEET_BOARD_WIKI_TEXT_MAX;
}

static bool dc_inline(struct di *d, const char *sha,
                      char *text, size_t cap, size_t *size)
{
    char path[1000];
    uint8_t raw[FLEET_BOARD_BUNDLE_RAW_MAX];
    struct platform_private_file file;
    uint64_t got = 0;
    (void)snprintf(path, sizeof(path), "%s/%s.bundle", d->bdir, sha);
    platform_private_file_init(&file);
    bool ok = platform_private_file_open_observation(path, &file);
    if (ok) ok = platform_private_file_size(&file, &got) && got && got <= sizeof(raw);
    if (ok) ok = platform_private_file_read_at(&file, raw, (size_t)got, 0);
    platform_private_file_close(&file);
    if (!ok || !zbase64_encode(raw, (size_t)got, text, cap)) return false;
    *size = (size_t)got;
    return unlink(path) == 0;
}

static void dc_bundle(struct di *d, struct json_value *arr, struct dc *c,
                      const char *sha, const char *declared_sha,
                      const char *text, size_t size, const char *extra)
{
    char receipt[FLEET_BOARD_RECEIPT_MAX + 1];
    (void)snprintf(receipt, sizeof(receipt),
                   "Apache-2.0 grant=%s sha256=%s size=%zu%s",
                   c->grant.grant_sha256, declared_sha, size, extra ? extra : "");
    struct di_spec post = {
        .slot = 0, .at = (uint64_t)platform_time_wall_unix(), .text = text,
        .receipt = receipt, .kind = FLEET_BOARD_KIND_BUNDLE, .ref = c->card,
        .seed = c->seed, .pk = c->pk, .room = "contrib", .scope = "public"
    };
    (void)sha;
    di_post_s(d, arr, &post);
}

static void dc_grant(struct di *d, struct json_value *arr, struct dc *c,
                     const char *raw, const char *slug)
{
    struct di_spec post = {
        .slot = 1, .at = (uint64_t)platform_time_wall_unix() + 1,
        .text = raw ? raw : c->raw, .receipt = "", .kind = FLEET_BOARD_KIND_WIKI,
        .ref = d->ids[0], .seed = c->seed, .pk = c->pk, .room = "contrib",
        .scope = "public", .slug = slug ? slug : c->grant.grant_sha256,
        .title = DC_SCHEMA
    };
    di_post_s(d, arr, &post);
}

static bool dc_verdict(struct di *d, struct json_value *arr,
                       const char *wanted, const char *sha, bool staged)
{
    static char dump[65536];
    struct zcl_command_reply reply;
    bool ok = di_write_posts(d, arr);
    json_free(arr);
    if (!ok) return false;
    di_run(d, false, &reply, dump, sizeof(dump));
    ok = strstr(dump, wanted) != NULL;
    if (strcmp(wanted, "ACCEPT_FOR_QUEUE") != 0)
        ok = ok && strstr(dump, "ACCEPT_FOR_QUEUE") == NULL;
    else
        ok = ok && strstr(dump, "\"license_grant\":\"verified\"") != NULL;
    zcl_command_reply_free(&reply);
    char path[1000];
    (void)snprintf(path, sizeof(path), "%s/%s.bundle", d->bdir, sha);
    struct stat st;
    if (!staged) return ok && access(path, F_OK) != 0;
    return ok && stat(path, &st) == 0 && (st.st_mode & 0777) == 0600;
}

static int dc_valid(struct di *d, struct dc *c)
{
    int failures = 0;
    struct json_value arr;
    char sha[65], text[FLEET_BOARD_WIKI_TEXT_MAX + 1];
    size_t size = 0;
    TEST("intake: a signed public inline bundle and grant are admitted") {
        ASSERT(di_bundle(d, "public-ok", "src/public.c", "int public;\n", sha));
        ASSERT(dc_inline(d, sha, text, sizeof(text), &size));
        json_init(&arr);
        json_set_array(&arr);
        dc_bundle(d, &arr, c, sha, sha, text, size, NULL);
        dc_grant(d, &arr, c, NULL, NULL);
        ASSERT(dc_verdict(d, &arr, "ACCEPT_FOR_QUEUE", sha, true));
        json_init(&arr);
        json_set_array(&arr);
        dc_bundle(d, &arr, c, sha, sha, text, size, NULL);
        dc_grant(d, &arr, c, NULL, NULL);
        ASSERT(dc_verdict(d, &arr, "ACCEPT_FOR_QUEUE", sha, true));
        PASS();
    }
_test_next:;
    return failures;
}

static int dc_missing(struct di *d, struct dc *c)
{
    int failures = 0;
    struct json_value arr;
    char sha[65], text[FLEET_BOARD_WIKI_TEXT_MAX + 1];
    size_t size = 0;
    TEST("intake: a missing public grant refuses before staging") {
        ASSERT(di_bundle(d, "public-missing", "src/missing.c", "int missing;\n", sha));
        ASSERT(dc_inline(d, sha, text, sizeof(text), &size));
        json_init(&arr);
        json_set_array(&arr);
        dc_bundle(d, &arr, c, sha, sha, text, size, NULL);
        ASSERT(dc_verdict(d, &arr, "REFUSE(license_grant_missing)", sha, false));
        PASS();
    }
_test_next:;
    return failures;
}

static int dc_tampered(struct di *d, struct dc *c)
{
    int failures = 0;
    struct json_value arr;
    char sha[65], text[FLEET_BOARD_WIKI_TEXT_MAX + 1];
    char raw[ZCL_CONTRIB_GRANT_JSON_MAX];
    size_t size = 0;
    TEST("intake: a tampered SLH-DSA grant refuses before staging") {
        ASSERT(di_bundle(d, "public-tamper", "src/tamper.c", "int tamper;\n", sha));
        ASSERT(dc_inline(d, sha, text, sizeof(text), &size));
        memcpy(raw, c->raw, c->len + 1);
        char *sig = strstr(raw, "\"sig\":\"");
        ASSERT(sig != NULL);
        sig[7] = sig[7] == '0' ? '1' : '0';
        json_init(&arr);
        json_set_array(&arr);
        dc_bundle(d, &arr, c, sha, sha, text, size, NULL);
        dc_grant(d, &arr, c, raw, NULL);
        ASSERT(dc_verdict(d, &arr, "REFUSE(license_grant_bad_signature)", sha, false));
        PASS();
    }
_test_next:;
    return failures;
}

static int dc_bad_base64(struct di *d, struct dc *c)
{
    int failures = 0;
    struct json_value arr;
    char sha[65], text[FLEET_BOARD_WIKI_TEXT_MAX + 1];
    size_t size = 0;
    TEST("intake: malformed inline Base64 refuses before staging") {
        ASSERT(di_bundle(d, "public-base64", "src/base64.c", "int base64;\n", sha));
        ASSERT(dc_inline(d, sha, text, sizeof(text), &size));
        text[0] = '!';
        json_init(&arr);
        json_set_array(&arr);
        dc_bundle(d, &arr, c, sha, sha, text, size, NULL);
        dc_grant(d, &arr, c, NULL, NULL);
        ASSERT(dc_verdict(d, &arr, "REFUSE(bad_signature)", sha, false));
        struct zcl_dev_intake_contrib_meta meta = {0};
        struct zcl_dev_intake_contrib_result result;
        char destination[1000] = "";
        const char *why = zcl_dev_intake_contrib_stage(
            d->bdir, text, &meta, NULL, 0, destination, sizeof(destination), &result);
        ASSERT(why != NULL);
        ASSERT_STR_EQ(why, "bundle_base64");
        ASSERT(destination[0] == '\0');
        PASS();
    }
_test_next:;
    return failures;
}

static int dc_bad_sha(struct di *d, struct dc *c)
{
    int failures = 0;
    struct json_value arr;
    char sha[65], text[FLEET_BOARD_WIKI_TEXT_MAX + 1];
    size_t size = 0;
    TEST("intake: an inline SHA-256 mismatch refuses before staging") {
        ASSERT(di_bundle(d, "public-sha", "src/sha.c", "int sha;\n", sha));
        ASSERT(dc_inline(d, sha, text, sizeof(text), &size));
        json_init(&arr);
        json_set_array(&arr);
        dc_bundle(d, &arr, c, sha,
                  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                  text, size, NULL);
        dc_grant(d, &arr, c, NULL, NULL);
        ASSERT(dc_verdict(d, &arr, "REFUSE(bundle_sha_mismatch)", sha, false));
        PASS();
    }
_test_next:;
    return failures;
}

static int dc_bad_size(struct di *d, struct dc *c)
{
    int failures = 0;
    struct json_value arr;
    char sha[65], text[FLEET_BOARD_WIKI_TEXT_MAX + 1];
    size_t size = 0;
    TEST("intake: an inline size mismatch refuses before staging") {
        ASSERT(di_bundle(d, "public-size", "src/size.c", "int size;\n", sha));
        ASSERT(dc_inline(d, sha, text, sizeof(text), &size));
        json_init(&arr);
        json_set_array(&arr);
        dc_bundle(d, &arr, c, sha, sha, text, size + 1, NULL);
        dc_grant(d, &arr, c, NULL, NULL);
        ASSERT(dc_verdict(d, &arr, "REFUSE(bundle_size_mismatch)", sha, false));
        PASS();
    }
_test_next:;
    return failures;
}

static int dc_binding(struct di *d, struct dc *c)
{
    int failures = 0;
    struct json_value arr;
    char sha[65], text[FLEET_BOARD_WIKI_TEXT_MAX + 1];
    size_t size = 0;
    TEST("intake: a grant bound to another grant id refuses before staging") {
        ASSERT(di_bundle(d, "public-binding", "src/binding.c", "int binding;\n", sha));
        ASSERT(dc_inline(d, sha, text, sizeof(text), &size));
        struct dc altered = *c;
        memcpy(altered.grant.grant_sha256,
               "4444444444444444444444444444444444444444444444444444444444444444", 65);
        json_init(&arr);
        json_set_array(&arr);
        dc_bundle(d, &arr, &altered, sha, sha, text, size, NULL);
        dc_grant(d, &arr, &altered, NULL, NULL);
        ASSERT(dc_verdict(d, &arr, "REFUSE(license_grant_binding)", sha, false));
        PASS();
    }
_test_next:;
    return failures;
}

static int dc_contributor(struct di *d, struct dc *c)
{
    int failures = 0;
    struct json_value arr;
    char sha[65], text[FLEET_BOARD_WIKI_TEXT_MAX + 1];
    size_t size = 0;
    TEST("intake: a different declared contributor key refuses before staging") {
        ASSERT(di_bundle(d, "public-key", "src/key.c", "int key;\n", sha));
        ASSERT(dc_inline(d, sha, text, sizeof(text), &size));
        json_init(&arr);
        json_set_array(&arr);
        dc_bundle(d, &arr, c, sha, sha, text, size,
                  " contributor=5555555555555555555555555555555555555555555555555555555555555555");
        dc_grant(d, &arr, c, NULL, NULL);
        ASSERT(dc_verdict(d, &arr, "REFUSE(license_grant_contributor)", sha, false));
        PASS();
    }
_test_next:;
    return failures;
}

static int dc_restricted(struct di *d, struct dc *c)
{
    int failures = 0;
    static const char *const paths[] = {
        "Makefile", ".gitmodules", "core/public.c", "tools/dev/public.c"
    };
    static const char *const lanes[] = {
        "public-makefile", "public-modules", "public-core", "public-dev"
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        struct json_value arr;
        char sha[65], text[FLEET_BOARD_WIKI_TEXT_MAX + 1], wanted[1200];
        size_t size = 0;
        TEST("intake: public volunteer self-edits name their restricted path") {
            ASSERT(di_bundle(d, lanes[i], paths[i], "int hostile;\n", sha));
            ASSERT(dc_inline(d, sha, text, sizeof(text), &size));
            json_init(&arr);
            json_set_array(&arr);
            dc_bundle(d, &arr, c, sha, sha, text, size, NULL);
            dc_grant(d, &arr, c, NULL, NULL);
            (void)snprintf(wanted, sizeof(wanted),
                           "REFUSE(restricted_path: %s)", paths[i]);
            ASSERT(dc_verdict(d, &arr, wanted, sha, true));
            PASS();
        }
    }
_test_next:;
    return failures;
}

static int test_dev_intake_contrib_cases(struct di *d)
{
    struct dc c;
    if (!dc_grant_make(d, &c)) {
        printf("public contrib grant fixture FAILED\n");
        return 1;
    }
    int failures = dc_valid(d, &c);
    failures += dc_missing(d, &c);
    failures += dc_tampered(d, &c);
    failures += dc_bad_base64(d, &c);
    failures += dc_bad_sha(d, &c);
    failures += dc_bad_size(d, &c);
    failures += dc_binding(d, &c);
    failures += dc_contributor(d, &c);
    failures += dc_restricted(d, &c);
    return failures;
}

#endif
