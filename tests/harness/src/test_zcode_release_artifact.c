/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "test/test_core.h"
#include "test/public_shape_fixture.h"
#include "sha3/sha3.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "base/serialize_le.h"
#include "command/native_zcode_release_artifact_command.h"
#include "config/command_catalog.h"
#include "platform/private_file.h"
#include "base/safe_alloc.h"
#include "slhdsa/slhdsa_envelope.h"
#include "util/util.h"
#include "vcs/release_artifact.h"
#include "vcs/package_public_shape.h"
#include "vcs/package_service.h"
#include "vcs/package_swarm_node.h"

static const uint8_t artifact_program[] = {0x7f, 'E', 'L', 'F', 0, 1, 2, 0xff};
static const uint8_t artifact_license[] = TEST_LICENSE_TEXT_MIT;

static struct vcs_release_artifact artifact_labels(void)
{
    return (struct vcs_release_artifact){
        .name = "z23", .version = "1.0.0", .os = "linux", .arch = "x86_64",
        .abi = "gnu", .isa = "x86-64-v3", .size = sizeof(artifact_program)
    };
}

static int artifact_codec_tests(void)
{
    int failures = 0;
    struct vcs_release_artifact a = artifact_labels(), parsed;
    uint8_t *wire = NULL;
    size_t len = 0;
    TEST_CASE("release artifact canonical metadata rejects alternate encodings") {
        sha3_256(artifact_program, sizeof(artifact_program), a.program_digest);
        ASSERT(vcs_release_artifact_serialize(&a, &wire, &len));
        ASSERT(vcs_release_artifact_parse(wire, len, &parsed));
        ASSERT_EQ(parsed.size, sizeof(artifact_program));
        ASSERT(memcmp(a.program_digest, parsed.program_digest, 32) == 0);
        uint8_t altered[VCS_RELEASE_ARTIFACT_METADATA_MAX + 128u];
        ASSERT(len + 100u < sizeof(altered));
        memcpy(altered, wire, len);
        altered[len] = ' ';
        ASSERT(!vcs_release_artifact_parse(altered, len + 1u, &parsed));
        memcpy(altered, wire, len);
        altered[4] = 0;
        ASSERT(!vcs_release_artifact_parse(altered, len, &parsed));
        memcpy(altered, wire, len);
        altered[4] = 0xff;
        ASSERT(!vcs_release_artifact_parse(altered, len, &parsed));
        static const char *const extra[] = {
            ",\"name\":\"z23\"}", ",\"unknown\":1}",
            ",\"size\":18446744073709551616}"
        };
        for (size_t i = 0; i < sizeof(extra) / sizeof(extra[0]); ++i) {
            memcpy(altered, wire, len - 1u);
            size_t suffix = strlen(extra[i]);
            memcpy(altered + len - 1u, extra[i], suffix);
            ASSERT(!vcs_release_artifact_parse(altered, len - 1u + suffix,
                &parsed));
        }
        memcpy(altered, wire, len);
        char *size = strstr((char *)wire, "\"size\":8");
        ASSERT(size != NULL);
        size_t pos = (size_t)(size - (char *)wire) + strlen("\"size\":");
        memcpy(altered + pos, "18446744073709551616", 20);
        memcpy(altered + pos + 20, wire + pos + 1, len - pos - 1u);
        ASSERT(!vcs_release_artifact_parse(altered, len + 19u, &parsed));
        memset(a.os, 'x', sizeof(a.os));
        uint8_t *invalid = NULL;
        size_t invalid_len = 0;
        ASSERT(!vcs_release_artifact_serialize(&a, &invalid, &invalid_len));
        ASSERT(invalid == NULL && invalid_len == 0);
    } TEST_END
    free(wire);
    return failures;
}

static int artifact_root_tests(void)
{
    int failures = 0;
    struct vcs_release_artifact a = artifact_labels();
    struct vcs_package_manifest first, second;
    vcs_package_manifest_init(&first);
    vcs_package_manifest_init(&second);
    uint8_t root[32], changed[32], program[sizeof(artifact_program)];
    memcpy(program, artifact_program, sizeof(program));
    TEST_CASE("release artifact root binds program and declared target") {
        ASSERT(vcs_release_artifact_prepare(&a, program, sizeof(program),
            artifact_license, sizeof(artifact_license) - 1u, &first, root));
        a.size = UINT64_MAX;
        memset(a.program_digest, 0x33, 32);
        ASSERT(vcs_release_artifact_prepare(&a, program, sizeof(program),
            artifact_license, sizeof(artifact_license) - 1u, &second, changed));
        ASSERT(memcmp(root, changed, 32) == 0);
        vcs_package_manifest_free(&second);
        program[7] ^= 1;
        ASSERT(vcs_release_artifact_prepare(&a, program, sizeof(program),
            artifact_license, sizeof(artifact_license) - 1u, &second, changed));
        ASSERT(memcmp(root, changed, 32) != 0);
        vcs_package_manifest_free(&second);
        snprintf(a.isa, sizeof(a.isa), "%s", "baseline");
        ASSERT(vcs_release_artifact_prepare(&a, artifact_program,
            sizeof(artifact_program), artifact_license,
            sizeof(artifact_license) - 1u, &second, changed));
        ASSERT(memcmp(root, changed, 32) != 0);
    } TEST_END
    vcs_package_manifest_free(&first);
    vcs_package_manifest_free(&second);
    return failures;
}

static uint64_t artifact_score(const uint8_t key[33], void *ctx)
{
    (void)key;
    (void)ctx;
    return 100;
}

static bool artifact_public_want_refuses(struct vcs_swarm_engine *engine,
    const uint8_t root[32], const uint8_t chunk_hash[32], uint8_t kind)
{
    struct vcs_package_swarm_message want = {0};
    want.type = VCS_PACKAGE_SWARM_WANT;
    memcpy(want.body.want.package_root, root, 32);
    want.body.want.object_kind = kind;
    want.body.want.request_id = (uint64_t)kind;
    if (kind == VCS_PACKAGE_SWARM_OBJECT_CHUNK)
        memcpy(want.body.want.expected_hash, chunk_hash, 32);
    want.body.want.file_index = kind == VCS_PACKAGE_SWARM_OBJECT_MANIFEST
        ? UINT32_MAX : 1u;
    want.body.want.chunk_index = kind == VCS_PACKAGE_SWARM_OBJECT_MANIFEST
        ? UINT32_MAX : 0u;
    uint8_t frame[256];
    size_t frame_len = 0;
    if (!vcs_package_swarm_serialize(&want, frame, sizeof(frame), &frame_len))
        return false;
    struct vcs_swarm_frame_result r = vcs_swarm_engine_handle_frame(engine,
        77, frame, frame_len, 20500, kind);
    bool ok = r.reply == NULL && r.reply_len == 0 && !r.disconnect_peer &&
        r.penalty == VCS_SWARM_PENALTY_NONE && r.rule != NULL &&
        strcmp(r.rule, "no-verified-release") == 0;
    free(r.reply);
    return ok;
}

static bool artifact_public_refuses(struct vcs_package_store *store,
    const char *datadir, const uint8_t root[32], const uint8_t chunk_hash[32])
{
    char directory[1200];
    int n = snprintf(directory, sizeof(directory), "%s/zcode", datadir);
    if (n <= 0 || (size_t)n >= sizeof(directory)) return false;
    struct vcs_service_book *book = vcs_service_book_load(directory);
    struct vcs_swarm_engine *engine = book
        ? vcs_swarm_engine_create(store, book, directory, artifact_score, NULL)
        : NULL;
    uint8_t key[33] = {2};
    key[32] = 7;
    bool ok = engine && vcs_swarm_engine_peer_add(engine, 77, key) &&
        vcs_swarm_engine_announce_to(engine, 77) == 0;
    for (uint8_t kind = VCS_PACKAGE_SWARM_OBJECT_MANIFEST; ok &&
        kind <= VCS_PACKAGE_SWARM_OBJECT_CHUNK; ++kind)
        ok = artifact_public_want_refuses(engine, root, chunk_hash, kind);
    vcs_swarm_engine_free(engine);
    vcs_service_book_free(book);
    return ok;
}

static int artifact_store_tests(void)
{
    int failures = 0;
    char datadir[1024];
    test_make_tmpdir(datadir, sizeof(datadir), "zcode_release_artifact", "cas");
    struct vcs_package_store *store = vcs_package_store_open(datadir,
        VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    struct vcs_release_artifact a = artifact_labels(), verified;
    uint8_t root[32], repeated[32], *program = NULL;
    size_t program_len = 0;
    TEST_CASE("release artifact CAS admission is exact idempotent and private") {
        ASSERT(store != NULL);
        ASSERT(vcs_release_artifact_prepare(&a, artifact_program,
            sizeof(artifact_program), artifact_license,
            sizeof(artifact_license) - 1u, &manifest, root));
        ASSERT(vcs_release_artifact_admit(store, &a, artifact_program,
            sizeof(artifact_program), artifact_license,
            sizeof(artifact_license) - 1u, root));
        ASSERT(vcs_release_artifact_admit(store, &a, artifact_program,
            sizeof(artifact_program), artifact_license,
            sizeof(artifact_license) - 1u, repeated));
        ASSERT(memcmp(root, repeated, 32) == 0);
        ASSERT(vcs_release_artifact_verify(store, root, &verified, &program,
            &program_len));
        ASSERT_EQ(program_len, sizeof(artifact_program));
        ASSERT(memcmp(program, artifact_program, program_len) == 0);
        free(program); program = NULL;
        struct vcs_package_public_verdict verdict;
        ASSERT(vcs_package_public_shape_classify(store, root, &verdict) ==
            VCS_PACKAGE_PUBLIC_REFUSED);
        ASSERT(artifact_public_refuses(store, datadir, root, manifest.files[1].chunk_hashes));
        vcs_package_store_close(store);
        store = vcs_package_store_open(datadir,
            VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
        ASSERT(store != NULL);
        ASSERT(vcs_release_artifact_verify(store, root, &verified, &program,
            &program_len));
        ASSERT_EQ(program_len, sizeof(artifact_program));
        ASSERT(memcmp(program, artifact_program, program_len) == 0);
    } TEST_END
    free(program);
    vcs_package_manifest_free(&manifest);
    vcs_package_store_close(store);
    test_rm_rf_recursive(datadir);
    return failures;
}

static int artifact_partial_tests(void)
{
    int failures = 0;
    char datadir[1024];
    test_make_tmpdir(datadir, sizeof(datadir), "zcode_release_artifact", "partial");
    struct vcs_package_store *store = vcs_package_store_open(datadir, VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
    struct vcs_release_artifact a = artifact_labels(), verified;
    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    uint8_t root[32], admitted[32], *wire = NULL, *program = NULL;
    size_t wire_len = 0, program_len = 0;
    TEST_CASE("incomplete and quota-refused carriers cannot verify as complete") {
        ASSERT(store != NULL);
        ASSERT(vcs_release_artifact_prepare(&a, artifact_program,
            sizeof(artifact_program), artifact_license,
            sizeof(artifact_license) - 1u, &manifest, root));
        ASSERT(vcs_package_manifest_serialize(&manifest, &wire, &wire_len));
        ASSERT(vcs_package_store_put_manifest(store, wire, wire_len, admitted)
            == VCS_PACKAGE_STORE_OK);
        ASSERT(memcmp(root, admitted, 32) == 0);
        ASSERT(!vcs_release_artifact_verify(store, root, &verified, &program,
            &program_len));
        ASSERT(program == NULL && program_len == 0);
        vcs_package_store_close(store);
        store = vcs_package_store_open(datadir, 0);
        ASSERT(store != NULL);
        ASSERT(!vcs_release_artifact_admit(store, &a, artifact_program,
            sizeof(artifact_program), artifact_license,
            sizeof(artifact_license) - 1u, admitted));
        uint8_t zero[32] = {0};
        ASSERT(memcmp(admitted, zero, 32) == 0);
        struct vcs_package_store_status status;
        ASSERT(vcs_package_store_package_status(store, root, &status));
        ASSERT(!status.complete);
    } TEST_END
    free(wire);
    free(program);
    vcs_package_manifest_free(&manifest);
    vcs_package_store_close(store);
    test_rm_rf_recursive(datadir);
    return failures;
}

static int artifact_chunk_test(void)
{
    int failures = 0;
    char datadir[1024];
    test_make_tmpdir(datadir, sizeof(datadir), "zcode_release_artifact", "chunks");
    struct vcs_package_store *store = vcs_package_store_open(datadir,
        VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
    size_t len = VCS_PACKAGE_CHUNK_BYTES + 1u;
    uint8_t *source = zcl_malloc(len, "release-artifact-test-chunks"), *readback = NULL;
    size_t readback_len = 0;
    struct vcs_release_artifact a = artifact_labels(), verified;
    uint8_t root[32];
    TEST_CASE("release artifact reconstructs across exact chunk boundary") {
        ASSERT(store != NULL && source != NULL);
        for (size_t i = 0; i < len; ++i) source[i] = (uint8_t)(i * 13u);
        ASSERT(vcs_release_artifact_admit(store, &a, source, len,
            artifact_license, sizeof(artifact_license) - 1u, root));
        ASSERT(vcs_release_artifact_verify(store, root, &verified, &readback,
            &readback_len));
        ASSERT_EQ(readback_len, len);
        ASSERT(memcmp(source, readback, len) == 0);
        ASSERT_EQ(verified.size, len);
    } TEST_END
    free(source);
    free(readback);
    vcs_package_store_close(store);
    test_rm_rf_recursive(datadir);
    return failures;
}

static int artifact_corruption_test(uint32_t index)
{
    int failures = 0;
    char datadir[1024];
    test_make_tmpdir(datadir, sizeof(datadir), "zcode_release_artifact",
        index == 1 ? "bad-program" : "bad-metadata");
    struct vcs_package_store *store = vcs_package_store_open(datadir,
        VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
    struct vcs_release_artifact a = artifact_labels(), verified;
    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    uint8_t root[32], prepared[32], *readback = NULL;
    size_t readback_len = 0;
    TEST_CASE("stored program or metadata corruption refuses verified artifact") {
        ASSERT(store != NULL);
        ASSERT(vcs_release_artifact_admit(store, &a, artifact_program,
            sizeof(artifact_program), artifact_license,
            sizeof(artifact_license) - 1u, root));
        ASSERT(vcs_release_artifact_prepare(&a, artifact_program,
            sizeof(artifact_program), artifact_license,
            sizeof(artifact_license) - 1u, &manifest, prepared));
        ASSERT(memcmp(root, prepared, 32) == 0);
        char hex[65], path[1200];
        zcl_hex_encode(manifest.files[index].chunk_hashes, 32, hex);
        int n = snprintf(path, sizeof(path), "%s/zcode/cas/sha3/%.2s/%s",
            datadir, hex, hex);
        ASSERT(n > 0 && (size_t)n < sizeof(path));
        vcs_package_store_close(store); store = NULL;
        FILE *file = fopen(path, "r+b");
        ASSERT(file != NULL);
        int byte = fgetc(file);
        bool changed = byte != EOF && fseek(file, 0, SEEK_SET) == 0 &&
            fputc(byte ^ 1, file) != EOF;
        int closed = fclose(file);
        ASSERT(changed && closed == 0);
        store = vcs_package_store_open(datadir,
            VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
        ASSERT(store != NULL);
        ASSERT(!vcs_release_artifact_verify(store, root, &verified, &readback,
            &readback_len));
        ASSERT(readback == NULL && readback_len == 0);
    } TEST_END
    free(readback);
    vcs_package_manifest_free(&manifest);
    vcs_package_store_close(store);
    test_rm_rf_recursive(datadir);
    return failures;
}

static bool artifact_write_snapshot(const char *path, const uint8_t *bytes,
    size_t len)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    bool ok = platform_private_file_create_locked(path, &file) &&
        platform_private_file_write_at(&file, bytes, len, 0) &&
        platform_private_file_flush(&file);
    platform_private_file_close(&file);
    return ok;
}

static bool artifact_command_input(struct json_value *input, const char *datadir,
    const char *program_path, const char *license_path)
{
    uint8_t digest[32];
    char program_hex[65], license_hex[65];
    sha3_256(artifact_program, sizeof(artifact_program), digest);
    zcl_hex_encode(digest, 32, program_hex);
    sha3_256(artifact_license, sizeof(artifact_license) - 1u, digest);
    zcl_hex_encode(digest, 32, license_hex);
    json_set_object(input);
    bool ok = json_push_kv_str(input, "name", "z23") &&
        json_push_kv_str(input, "version", "1.0.0") &&
        json_push_kv_str(input, "os", "linux") &&
        json_push_kv_str(input, "arch", "x86_64") &&
        json_push_kv_str(input, "abi", "gnu") &&
        json_push_kv_str(input, "isa", "x86-64-v3") &&
        json_push_kv_str(input, "program_file", program_path) &&
        json_push_kv_str(input, "program_sha3_256", program_hex) &&
        json_push_kv_str(input, "license_file", license_path) &&
        json_push_kv_str(input, "license_sha3_256", license_hex) &&
        (!datadir || json_push_kv_str(input, "datadir", datadir));
    return ok;
}

static bool artifact_command_call(const struct json_value *input, bool admit,
    const char *expected_error, uint8_t root[32])
{
    struct zcl_command_request request = {.input = input};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.zcode_release_artifact.v1");
    if (admit) zcl_native_handle_zcode_release_artifact_admit(&request, &reply);
    else zcl_native_handle_zcode_release_artifact_prepare(&request, &reply);
    bool ok;
    if (expected_error) {
        ok = reply.status == ZCL_COMMAND_STATUS_FAILED &&
            strcmp(reply.error.code, expected_error) == 0 &&
            reply.error.mutated == (strcmp(expected_error, "ARTIFACT_ADMISSION_REFUSED") == 0) &&
            json_size(&reply.data) == 0;
    } else {
        const char *hex = json_get_str(json_get(&reply.data, "manifest_root"));
        const char *stage = json_get_str(json_get(&reply.data, "stage"));
        ok = reply.status == ZCL_COMMAND_STATUS_PASSED &&
            reply.exit_code == ZCL_COMMAND_EXIT_OK && reply.error.mutated == admit && hex &&
            zcl_hex_decode_lower(hex, root, 32) && stage &&
            strcmp(stage, admit ? "admitted" : "prepared") == 0;
    }
    zcl_command_reply_free(&reply);
    return ok;
}

static bool artifact_registry_denied(const struct json_value *envelope,
    enum zcl_command_exit code)
{
    const struct json_value *error = json_get(envelope, "error");
    const char *error_code = json_get_str(json_get(error, "code"));
    const char *status = json_get_str(json_get(envelope, "status"));
    const struct json_value *mutated = json_get(error, "mutated");
    return code == ZCL_COMMAND_EXIT_DENIED && error_code &&
        strcmp(error_code, "AUTHORITY_DENIED") == 0 && status &&
        strcmp(status, "blocked") == 0 && mutated &&
        mutated->type == JSON_BOOL && !json_get_bool(mutated);
}

static bool artifact_registry_success(const struct json_value *envelope,
    enum zcl_command_exit code, bool admit, uint8_t root[32])
{
    const struct json_value *data = json_get(envelope, "data");
    const char *hex = json_get_str(json_get(data, "manifest_root"));
    const char *stage = json_get_str(json_get(data, "stage"));
    return code == ZCL_COMMAND_EXIT_OK && hex &&
        zcl_hex_decode_lower(hex, root, 32) && stage &&
        strcmp(stage, admit ? "admitted" : "prepared") == 0;
}

static bool artifact_registry_call(const struct json_value *input, bool admit,
    enum zcl_command_authority ceiling, bool denied, uint8_t root[32])
{
    const struct zcl_command_registry *registry = zcl_command_catalog();
    const struct zcl_command_spec *spec = zcl_command_registry_find(registry,
        admit ? "zcode.release.artifact.admit" : "zcode.release.artifact.prepare", NULL);
    if (!spec) return false;
    struct zcl_command_context context = {.registry = registry,
        .granted_capabilities = UINT64_MAX, .authority_ceiling = ceiling};
    char wire[16384];
    enum zcl_command_exit code = ZCL_COMMAND_EXIT_INTERNAL;
    size_t len = zcl_command_registry_execute_json(registry, spec, &context,
        input, false, spec->path, "normal", 0, 0, NULL, wire, sizeof(wire), &code);
    struct json_value envelope = {0};
    bool ok = len > 0 && len < sizeof(wire) &&
        json_read(&envelope, wire, len);
    ok = ok && (denied ? artifact_registry_denied(&envelope, code) :
        artifact_registry_success(&envelope, code, admit, root));
    if (!ok) fprintf(stderr, "artifact registry dispatch code=%d response=%.512s\n",
        (int)code, len ? wire : "no response");
    json_free(&envelope);
    return ok;
}

static int artifact_authority_test(void)
{
    int failures = 0;
    char directory[1024], program_path[1200], license_path[1200], datadir[1200];
    char cas_directory[1400];
    test_make_tmpdir(directory, sizeof(directory), "zcode_release_artifact", "authority");
    snprintf(program_path, sizeof(program_path), "%s/program", directory);
    snprintf(license_path, sizeof(license_path), "%s/LICENSE", directory);
    snprintf(datadir, sizeof(datadir), "%s/store", directory);
    snprintf(cas_directory, sizeof(cas_directory), "%s/zcode", datadir);
    struct json_value input = {0};
    struct vcs_package_store *store = NULL;
    struct vcs_release_artifact verified;
    uint8_t prepared[32], admitted[32], *program = NULL;
    size_t program_len = 0;
    TEST_CASE("artifact registry requires operator authority before creating CAS") {
        ASSERT(artifact_write_snapshot(program_path, artifact_program,
            sizeof(artifact_program)));
        ASSERT(artifact_write_snapshot(license_path, artifact_license,
            sizeof(artifact_license) - 1u));
        ASSERT(mkdir(datadir, 0700) == 0);
        ASSERT(artifact_command_input(&input, NULL, program_path, license_path));
        ASSERT(artifact_registry_call(&input, false,
            ZCL_COMMAND_AUTH_OPERATOR, false, prepared));
        ASSERT(json_push_kv_str(&input, "datadir", datadir));
        struct stat st;
        ASSERT(stat(cas_directory, &st) != 0 && errno == ENOENT);
        for (int ceiling = ZCL_COMMAND_AUTH_PUBLIC;
             ceiling < ZCL_COMMAND_AUTH_OPERATOR; ++ceiling) {
            ASSERT(artifact_registry_call(&input, true,
                (enum zcl_command_authority)ceiling, true, admitted));
            ASSERT(stat(cas_directory, &st) != 0 && errno == ENOENT);
        }
        ASSERT(artifact_registry_call(&input, true,
            ZCL_COMMAND_AUTH_OPERATOR, false, admitted));
        ASSERT(memcmp(prepared, admitted, 32) == 0);
        store = vcs_package_store_open(datadir, VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
        ASSERT(store != NULL);
        ASSERT(vcs_release_artifact_verify(store, admitted, &verified, &program,
            &program_len));
        ASSERT_EQ(program_len, sizeof(artifact_program));
        ASSERT(memcmp(program, artifact_program, program_len) == 0);
    } TEST_END
    free(program);
    vcs_package_store_close(store);
    json_free(&input);
    test_rm_rf_recursive(directory);
    return failures;
}

static int artifact_direct_schema_test(const char *program_path,
    const char *license_path, const char *datadir)
{
    int failures = 0;
    TEST_CASE("direct artifact handlers reject undeclared inputs before effects") {
        const char *keys[] = {"program_hex", "license_hex"};
        for (size_t i = 0; i < 2; ++i) {
            for (unsigned admit = 0; admit < 2; ++admit) {
                struct json_value input = {0};
                uint8_t root[32];
                ASSERT(artifact_command_input(&input, admit ? datadir : NULL,
                    program_path, license_path));
                ASSERT(json_push_kv_str(&input, keys[i], "00"));
                ASSERT(artifact_command_call(&input, admit != 0,
                    "ARTIFACT_INPUT_REFUSED", root));
                json_free(&input);
            }
        }
        struct json_value input = {0};
        uint8_t root[32];
        ASSERT(artifact_command_input(&input, datadir, program_path, license_path));
        ASSERT(artifact_command_call(&input, false, "ARTIFACT_INPUT_REFUSED", root));
        struct stat st;
        ASSERT(stat(datadir, &st) != 0 && errno == ENOENT);
        json_free(&input);
    } TEST_END
    return failures;
}

static int artifact_command_test(void)
{
    int failures = 0;
    char directory[1024], program_path[1200], license_path[1200], datadir[1200];
    test_make_tmpdir(directory, sizeof(directory), "zcode_release_artifact", "command");
    snprintf(program_path, sizeof(program_path), "%s/program", directory);
    snprintf(license_path, sizeof(license_path), "%s/LICENSE", directory);
    snprintf(datadir, sizeof(datadir), "%s/store", directory);
    struct json_value input = {0};
    uint8_t prepared[32], admitted[32];
    TEST_CASE("native artifact preparation does not create CAS and admission reads back exact root") {
        ASSERT(artifact_write_snapshot(program_path, artifact_program,
            sizeof(artifact_program)));
        ASSERT(artifact_write_snapshot(license_path, artifact_license,
            sizeof(artifact_license) - 1u));
        failures += artifact_direct_schema_test(program_path, license_path, datadir);
        ASSERT(artifact_command_input(&input, NULL, program_path, license_path));
        ASSERT(artifact_registry_call(&input, false,
            ZCL_COMMAND_AUTH_OWNER, false, prepared));
        ASSERT(artifact_command_call(&input, false, NULL, admitted));
        ASSERT(memcmp(prepared, admitted, 32) == 0);
        ASSERT(json_push_kv_str(&input, "datadir", datadir));
        struct stat st;
        ASSERT(stat(datadir, &st) != 0 && errno == ENOENT);
        zcl_alloc_fault_fail_next("release-artifact-reply-hex");
        ASSERT(artifact_command_call(&input, true, "ARTIFACT_OUTPUT_REFUSED", admitted));
        zcl_alloc_fault_clear();
        ASSERT(stat(datadir, &st) != 0 && errno == ENOENT);
        ASSERT(mkdir(datadir, 0700) == 0);
        const char *zero_quota[] = {"z23-test", "-packagequota=0"};
        ParseParameters(2, zero_quota);
        ASSERT(artifact_command_call(&input, true, "ARTIFACT_ADMISSION_REFUSED", admitted));
        const char *reset[] = {"z23-test"};
        ParseParameters(1, reset);
        ASSERT(artifact_command_call(&input, true, NULL, admitted));
        ASSERT(memcmp(prepared, admitted, 32) == 0);
        ASSERT(artifact_registry_call(&input, true,
            ZCL_COMMAND_AUTH_OWNER, false, admitted));
        ASSERT(memcmp(prepared, admitted, 32) == 0);
        json_free(&input);
        ASSERT(artifact_command_input(&input, NULL, program_path, license_path));
        struct json_value *digest = (struct json_value *)json_get(&input,
            "program_sha3_256");
        ASSERT(digest != NULL);
        json_set_str(digest,
            "0000000000000000000000000000000000000000000000000000000000000000");
        ASSERT(artifact_command_call(&input, false, "ARTIFACT_INPUT_REFUSED", prepared));
    } TEST_END
    zcl_alloc_fault_clear();
    const char *reset[] = {"z23-test"};
    ParseParameters(1, reset);
    json_free(&input);
    test_rm_rf_recursive(directory);
    return failures;
}

static int artifact_metadata_mismatch_test(bool wrong_size)
{
    int failures = 0;
    char datadir[1024];
    test_make_tmpdir(datadir, sizeof(datadir), "zcode_release_artifact",
        wrong_size ? "wrong-size" : "wrong-digest");
    struct vcs_package_store *store = vcs_package_store_open(datadir,
        VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
    struct vcs_release_artifact a = artifact_labels(), verified;
    sha3_256(artifact_program, sizeof(artifact_program), a.program_digest);
    if (wrong_size) ++a.size;
    else a.program_digest[0] ^= 1;
    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    uint8_t *metadata = NULL, *wire = NULL, *program = NULL, root[32];
    size_t metadata_len = 0, wire_len = 0, program_len = 0;
    TEST_CASE("hash-consistent carrier refuses wrong whole-program metadata") {
        ASSERT(store != NULL);
        ASSERT(vcs_release_artifact_serialize(&a, &metadata, &metadata_len));
        ASSERT(vcs_package_content_add_file(&manifest, "LICENSE",
            VCS_PACKAGE_MODE_FILE, artifact_license, sizeof(artifact_license) - 1u));
        ASSERT(vcs_package_content_add_file(&manifest, VCS_RELEASE_ARTIFACT_PROGRAM_PATH,
            VCS_PACKAGE_MODE_EXECUTABLE, artifact_program, sizeof(artifact_program)));
        ASSERT(vcs_package_content_add_file(&manifest, VCS_RELEASE_ARTIFACT_METADATA_PATH,
            VCS_PACKAGE_MODE_FILE, metadata, metadata_len));
        ASSERT(vcs_package_manifest_serialize(&manifest, &wire, &wire_len));
        ASSERT(vcs_package_store_put_manifest(store, wire, wire_len, root) ==
            VCS_PACKAGE_STORE_OK);
        ASSERT(vcs_package_content_put_file(store, root, "LICENSE", artifact_license,
            sizeof(artifact_license) - 1u) == VCS_PACKAGE_STORE_OK);
        ASSERT(vcs_package_content_put_file(store, root, VCS_RELEASE_ARTIFACT_PROGRAM_PATH,
            artifact_program, sizeof(artifact_program)) == VCS_PACKAGE_STORE_OK);
        ASSERT(vcs_package_content_put_file(store, root, VCS_RELEASE_ARTIFACT_METADATA_PATH,
            metadata, metadata_len) == VCS_PACKAGE_STORE_OK);
        struct vcs_package_store_status status;
        ASSERT(vcs_package_store_package_status(store, root, &status) && status.complete);
        ASSERT(!vcs_release_artifact_verify(store, root, &verified, &program, &program_len));
        ASSERT(program == NULL && program_len == 0);
    } TEST_END
    free(metadata);
    free(wire);
    free(program);
    vcs_package_manifest_free(&manifest);
    vcs_package_store_close(store);
    test_rm_rf_recursive(datadir);
    return failures;
}

/* ---- Signed release claims: SLH-DSA-SHAKE-192s ---- */

/* One backing object for every aliased argument, so a refused call touches
 * only bytes the caller owns. Claims end at byte 264; the offsets used below
 * for keys, lengths and outputs sit clear of them. */
union artifact_pq_arena {
    max_align_t align;
    struct vcs_release_artifact_pq art;
    uint8_t bytes[VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES + 1024u];
};

struct artifact_pq_edit {
    size_t at;
    uint8_t value;
    size_t count;
};

/* Where the alias test lays its signed wire inside the arena. */
enum { artifact_pq_wire_at = 272u };

/* Public ACVP keyGen SHAKE-192s tcId 51 test material. */
static bool artifact_pq_fixture_key(uint8_t sk[VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES])
{
    return zcl_hex_decode_lower(
        "8732621860e9a6e1887be55f7af692b98eb4c10b2599f94a"
        "d5cc9d6470d8b21136158e8b1710f1fbe03eced37ed4ac68"
        "53fc64d46d7e1653ebbb36ed5fbc12c6e7cef3cb756482c8"
        "c620452e864e8497e1b38a7b04449219acd9e4393f9c88ef",
        sk, VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES);
}

static struct vcs_release_artifact_pq artifact_pq_labels(const uint8_t *pk)
{
    struct vcs_release_artifact_pq a = {
        .artifact_bytes = UINT64_C(0x0102030405060708),
        .released_at_unix = UINT64_C(0x70000001),
        .release_flags = VCS_RELEASE_ARTIFACT_PQ_FLAG_REPRODUCED |
            VCS_RELEASE_ARTIFACT_PQ_FLAG_PRERELEASE,
        .version_tag = "1.2.3-rc.1",
        .target_triple = "x86_64-unknown-linux-gnu"
    };
    memset(a.source_root, 0x11, sizeof a.source_root);
    memset(a.artifact_sha3, 0x22, sizeof a.artifact_sha3);
    memset(a.manifest_root, 0x33, sizeof a.manifest_root);
    memcpy(a.publisher_pk, pk, sizeof a.publisher_pk);
    return a;
}

/* Truncates rather than overrun the terminator slot; callers that care about
 * the length assert it afterwards. */
static void artifact_pq_set_label(char *dst, size_t cap, const char *text)
{
    size_t n = strlen(text);
    memset(dst, 0, cap);
    memcpy(dst, text, n < cap ? n : cap - 1u);
}

/* The public half of a secret key, copied into its own buffer. */
static void artifact_pq_public_half(uint8_t pk[VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES],
    const uint8_t sk[VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES])
{
    memcpy(pk, sk + VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES - VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES,
        VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES);
}

/* Sign with a separate public key buffer, as the contract requires. */
static bool artifact_pq_signed(const uint8_t sk[VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES],
    const struct vcs_release_artifact_pq *a, uint8_t *wire, size_t *len)
{
    uint8_t pk[VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES];
    artifact_pq_public_half(pk, sk);
    return vcs_release_artifact_pq_sign(a, pk, sk, wire,
        VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES, len);
}

static bool artifact_pq_same_claims(const struct vcs_release_artifact_pq *a,
    const struct vcs_release_artifact_pq *b)
{
    return memcmp(a->source_root, b->source_root, sizeof a->source_root) == 0 &&
        memcmp(a->artifact_sha3, b->artifact_sha3, sizeof a->artifact_sha3) == 0 &&
        memcmp(a->manifest_root, b->manifest_root, sizeof a->manifest_root) == 0 &&
        memcmp(a->publisher_pk, b->publisher_pk, sizeof a->publisher_pk) == 0 &&
        a->artifact_bytes == b->artifact_bytes &&
        a->released_at_unix == b->released_at_unix &&
        a->release_flags == b->release_flags &&
        memcmp(a->version_tag, b->version_tag, sizeof a->version_tag) == 0 &&
        memcmp(a->target_triple, b->target_triple, sizeof a->target_triple) == 0;
}

static bool artifact_pq_filled(const uint8_t *bytes, size_t len, uint8_t value)
{
    for (size_t i = 0; i < len; ++i)
        if (bytes[i] != value) return false;
    return true;
}

/* The wire layout restated by offset, independent of the codec. */
static void artifact_pq_expected_payload(uint8_t *p,
    const struct vcs_release_artifact_pq *a)
{
    memset(p, 0, VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES);
    memcpy(p, VCS_RELEASE_ARTIFACT_PQ_MAGIC, sizeof(VCS_RELEASE_ARTIFACT_PQ_MAGIC) - 1u);
    zcl_write_u16_le(p + 7, (uint16_t)VCS_RELEASE_ARTIFACT_PQ_VERSION);
    zcl_write_u16_le(p + 9, (uint16_t)ZCL_SLHDSA_ENV_SHAKE_192S);
    memcpy(p + 11, a->source_root, sizeof a->source_root);
    memcpy(p + 43, a->artifact_sha3, sizeof a->artifact_sha3);
    memcpy(p + 75, a->manifest_root, sizeof a->manifest_root);
    memcpy(p + 107, a->publisher_pk, sizeof a->publisher_pk);
    zcl_write_u64_le(p + 155, a->artifact_bytes);
    zcl_write_u64_le(p + 163, a->released_at_unix);
    zcl_write_u32_le(p + 171, a->release_flags);
    memcpy(p + 175, a->version_tag, sizeof a->version_tag);
    memcpy(p + 207, a->target_triple, sizeof a->target_triple);
}

/* Raw SLH-DSA check of a signature over a payload under a domain: an oracle
 * that shares nothing with the verify path under test. */
static bool artifact_pq_raw_signature_ok(const char *domain, const uint8_t *payload,
    const uint8_t *pk, const uint8_t *signature)
{
    uint8_t digest[32];
    return zcl_slhdsa_envelope_digest(ZCL_SLHDSA_ENV_SHAKE_192S, domain, payload,
               VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES, digest) &&
        zcl_slhdsa_verify(ZCL_SLHDSA_SHAKE_192S, pk, VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES,
            digest, sizeof digest, NULL, 0, signature,
            VCS_RELEASE_ARTIFACT_PQ_SIGNATURE_BYTES) == ZCL_SLHDSA_OK;
}

/* Sign must refuse and leave the wire-sized output and the length as held. */
static bool artifact_pq_sign_refused(const struct vcs_release_artifact_pq *a,
    const uint8_t *pk, const uint8_t *sk,
    uint8_t out[VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES], size_t out_cap, size_t *out_len)
{
    memset(out, 0xa5, VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES);
    *out_len = 0x5a5a;
    if (vcs_release_artifact_pq_sign(a, pk, sk, out, out_cap, out_len))
        return false;
    return *out_len == 0x5a5a &&
        artifact_pq_filled(out, VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES, 0xa5);
}

/* Verify must refuse and leave the caller's claims exactly as held. */
static bool artifact_pq_verify_refused(const uint8_t *wire, size_t len,
    const uint8_t *pin, struct vcs_release_artifact_pq *out)
{
    memset(out, 0xa5, sizeof *out);
    if (vcs_release_artifact_pq_verify(wire, len, pin, out))
        return false;
    return artifact_pq_filled((const uint8_t *)out, sizeof *out, 0xa5);
}

/* A publisher-side signer that skips our validation: a genuine signature
 * over whatever payload the test lays down. */
static bool artifact_pq_forge(uint8_t *wire, const uint8_t *payload,
    const uint8_t sk[VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES])
{
    size_t signature_len = 0;
    memcpy(wire, payload, VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES);
    return zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_RELEASE_ARTIFACT_PQ_DOMAIN, wire, VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES,
        sk, VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES,
        wire + VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES,
        VCS_RELEASE_ARTIFACT_PQ_SIGNATURE_BYTES, &signature_len) &&
        signature_len == VCS_RELEASE_ARTIFACT_PQ_SIGNATURE_BYTES;
}

/* The forged signature must be genuine, so only the body rules refuse it. */
static bool artifact_pq_forged_refused(const uint8_t *wire, const uint8_t *pk,
    struct vcs_release_artifact_pq *out)
{
    const uint8_t *signature = wire + VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES;
    if (!artifact_pq_raw_signature_ok(VCS_RELEASE_ARTIFACT_PQ_DOMAIN, wire, pk, signature))
        return false;
    return artifact_pq_verify_refused(wire, VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES, NULL, out);
}

/* Sign with the arena's own claims must refuse and change no arena byte. */
static bool artifact_pq_sign_refused_in_place(union artifact_pq_arena *arena,
    const uint8_t *pk, const uint8_t *sk, uint8_t *out, size_t out_cap, size_t *out_len)
{
    union artifact_pq_arena before;
    before = *arena;
    if (vcs_release_artifact_pq_sign(&arena->art, pk, sk, out, out_cap, out_len))
        return false;
    return memcmp(arena, &before, sizeof before) == 0;
}

/* Verify of the wire the arena holds must refuse and change no arena byte,
 * whether the claims sink lies inside the wire or the pin inside the claims. */
static bool artifact_pq_arena_untouched_by_verify(union artifact_pq_arena *arena,
    const uint8_t *pin, struct vcs_release_artifact_pq *out)
{
    union artifact_pq_arena before;
    before = *arena;
    if (vcs_release_artifact_pq_verify(arena->bytes + artifact_pq_wire_at,
            VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES, pin, out))
        return false;
    return memcmp(arena, &before, sizeof before) == 0;
}

static int artifact_pq_roundtrip_test(void)
{
    int failures = 0;
    uint8_t sk[VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES], pk[VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES];
    uint8_t wire[VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES], again[VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES];
    uint8_t roomy[VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES + 64u];
    size_t len = 0, again_len = 0;
    struct vcs_release_artifact_pq a, padded, edge, decoded;
    const size_t claims_end = offsetof(struct vcs_release_artifact_pq, target_triple) +
        VCS_RELEASE_ARTIFACT_PQ_TARGET_MAX;
    TEST_CASE("pq release artifact signs reproducibly and verifies back to the same claims") {
        ASSERT(artifact_pq_fixture_key(sk));
        artifact_pq_public_half(pk, sk);
        a = artifact_pq_labels(pk);
        ASSERT(artifact_pq_signed(sk, &a, wire, &len));
        ASSERT_EQ(len, sizeof wire);
        /* Struct padding is never signed: dirty tail bytes give the same wire. */
        padded = a;
        memset((uint8_t *)&padded + claims_end, 0xa5, sizeof padded - claims_end);
        ASSERT(artifact_pq_signed(sk, &padded, again, &again_len));
        ASSERT_EQ(again_len, len);
        ASSERT(memcmp(wire, again, sizeof wire) == 0);
        memset(&decoded, 0xa5, sizeof decoded);
        ASSERT(vcs_release_artifact_pq_verify(wire, len, NULL, &decoded));
        ASSERT(artifact_pq_same_claims(&decoded, &a));
        memset(&decoded, 0, sizeof decoded);
        ASSERT(vcs_release_artifact_pq_verify(wire, len, pk, &decoded));
        ASSERT(artifact_pq_same_claims(&decoded, &a));
        pk[47] ^= 1;
        ASSERT(artifact_pq_verify_refused(wire, len, pk, &decoded));
        pk[47] ^= 1;
        /* The longest labels round trip; a roomier buffer reports the exact length
         * and keeps every byte beyond the wire. */
        edge = a;
        artifact_pq_set_label(edge.version_tag, sizeof edge.version_tag,
            "0123456789012345678901234567891");
        artifact_pq_set_label(edge.target_triple, sizeof edge.target_triple,
            "aarch64-unknown-linux-gnu-x86_64-pc-windows-msvc-x86_64-unknown");
        ASSERT_EQ(strlen(edge.version_tag), VCS_RELEASE_ARTIFACT_PQ_VERSION_TAG_MAX - 1u);
        ASSERT_EQ(strlen(edge.target_triple), VCS_RELEASE_ARTIFACT_PQ_TARGET_MAX - 1u);
        memset(roomy, 0xa5, sizeof roomy);
        ASSERT(vcs_release_artifact_pq_sign(&edge, pk, sk, roomy, sizeof roomy, &len));
        ASSERT_EQ(len, sizeof wire);
        ASSERT(artifact_pq_filled(roomy + len, sizeof roomy - len, 0xa5));
        ASSERT(vcs_release_artifact_pq_verify(roomy, len, NULL, &decoded));
        ASSERT(artifact_pq_same_claims(&decoded, &edge));
    } TEST_END
    memory_cleanse(sk, sizeof sk);
    return failures;
}

static int artifact_pq_layout_test(void)
{
    int failures = 0;
    uint8_t sk[VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES], pk[VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES];
    uint8_t wire[VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES], expected[VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES];
    uint8_t *signature = wire + VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES;
    size_t len = 0;
    struct vcs_release_artifact_pq a;
    TEST_CASE("pq release artifact wire is byte-exact and signed under its own domain") {
        ASSERT(artifact_pq_fixture_key(sk));
        artifact_pq_public_half(pk, sk);
        a = artifact_pq_labels(pk);
        ASSERT(artifact_pq_signed(sk, &a, wire, &len));
        ASSERT_EQ(VCS_RELEASE_ARTIFACT_PQ_HEADER_BYTES, 11u);
        ASSERT_EQ(VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES, 271u);
        ASSERT_EQ(VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES, 48u);
        ASSERT_EQ(VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES, 96u);
        ASSERT_EQ(VCS_RELEASE_ARTIFACT_PQ_SIGNATURE_BYTES, 16224u);
        ASSERT_EQ(len, 16495u);
        ASSERT_EQ(VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES, len);
        artifact_pq_expected_payload(expected, &a);
        ASSERT(memcmp(wire, expected, sizeof expected) == 0);
        ASSERT(artifact_pq_raw_signature_ok(VCS_RELEASE_ARTIFACT_PQ_DOMAIN, expected, pk,
            signature));
        /* The same signature proves nothing under a neighbouring domain. */
        ASSERT(!artifact_pq_raw_signature_ok("z23.commons.release_artifact.pq.v2", expected, pk,
            signature));
    } TEST_END
    memory_cleanse(sk, sizeof sk);
    return failures;
}

static int artifact_pq_sign_refusals_test(void)
{
    int failures = 0;
    uint8_t sk[VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES], bad_key[VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES];
    uint8_t pk[VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES], bad_pk[VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES];
    uint8_t out[VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES];
    size_t len = 0;
    struct vcs_release_artifact_pq a, bad;
    TEST_CASE("pq release artifact signing refuses bad claims keys capacity and arguments") {
        ASSERT(artifact_pq_fixture_key(sk));
        artifact_pq_public_half(pk, sk);
        a = artifact_pq_labels(pk);
        bad = a; memset(bad.source_root, 0, sizeof bad.source_root);
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; memset(bad.artifact_sha3, 0, sizeof bad.artifact_sha3);
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; memset(bad.manifest_root, 0, sizeof bad.manifest_root);
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; memset(bad.publisher_pk, 0, sizeof bad.publisher_pk);
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; bad.artifact_bytes = 0;
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; bad.release_flags = 0x80000000u;
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; bad.release_flags = UINT32_MAX;
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        /* version_tag: 1..31 bytes of [A-Za-z0-9._-], NUL, then zeros */
        bad = a; artifact_pq_set_label(bad.version_tag, sizeof bad.version_tag, "");
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; memset(bad.version_tag, 'v', sizeof bad.version_tag);
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; bad.version_tag[4] = '/';
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; bad.version_tag[4] = '+';
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; bad.version_tag[4] = ' ';
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; bad.version_tag[4] = (char)0xff;
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; bad.version_tag[20] = 1;
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        /* target_triple: 1..63 bytes of [a-z0-9_-], non-empty hyphen-separated parts */
        bad = a; artifact_pq_set_label(bad.target_triple, sizeof bad.target_triple, "");
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; memset(bad.target_triple, 't', sizeof bad.target_triple);
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; bad.target_triple[0] = 'X';
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; bad.target_triple[4] = '.';
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; bad.target_triple[4] = '/';
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; bad.target_triple[40] = 1;
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; artifact_pq_set_label(bad.target_triple, sizeof bad.target_triple, "-linux");
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; artifact_pq_set_label(bad.target_triple, sizeof bad.target_triple, "x86_64-");
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        bad = a; artifact_pq_set_label(bad.target_triple, sizeof bad.target_triple, "x86_64--linux");
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        /* the claims, the public key and the secret's public half must agree */
        bad = a; bad.publisher_pk[0] ^= 1;
        ASSERT(artifact_pq_sign_refused(&bad, pk, sk, out, sizeof out, &len));
        memcpy(bad_pk, pk, sizeof bad_pk);
        bad_pk[0] ^= 1;
        ASSERT(artifact_pq_sign_refused(&a, bad_pk, sk, out, sizeof out, &len));
        /* capacity, a wrapping extent, and every null argument */
        ASSERT(artifact_pq_sign_refused(&a, pk, sk, out, sizeof out - 1u, &len));
        ASSERT(artifact_pq_sign_refused(&a, pk, sk, out, 0, &len));
        ASSERT(artifact_pq_sign_refused(&a, pk, sk, out, SIZE_MAX, &len));
        /* Wrapped input spans must be refused before claims or keys are read. */
        ASSERT(artifact_pq_sign_refused(
            (const struct vcs_release_artifact_pq *)(uintptr_t)(UINTPTR_MAX - 7u),
            pk, sk, out, sizeof out, &len));
        ASSERT(artifact_pq_sign_refused(&a,
            (const uint8_t *)(uintptr_t)(UINTPTR_MAX - 7u), sk,
            out, sizeof out, &len));
        ASSERT(artifact_pq_sign_refused(&a, pk,
            (const uint8_t *)(uintptr_t)(UINTPTR_MAX - 7u),
            out, sizeof out, &len));
        ASSERT(!vcs_release_artifact_pq_sign(NULL, pk, sk, out, sizeof out, &len));
        ASSERT(!vcs_release_artifact_pq_sign(&a, NULL, sk, out, sizeof out, &len));
        ASSERT(!vcs_release_artifact_pq_sign(&a, pk, NULL, out, sizeof out, &len));
        ASSERT(!vcs_release_artifact_pq_sign(&a, pk, sk, NULL, sizeof out, &len));
        ASSERT(!vcs_release_artifact_pq_sign(&a, pk, sk, out, sizeof out, NULL));
        ASSERT_EQ(len, 0x5a5a);
        ASSERT(artifact_pq_filled(out, sizeof out, 0xa5));
        /* A secret whose private half is corrupted still names the right public
         * key, so only the self-check can refuse the signature it produces. */
        memcpy(bad_key, sk, sizeof bad_key);
        bad_key[0] ^= 1;
        ASSERT(artifact_pq_sign_refused(&a, pk, bad_key, out, sizeof out, &len));
    } TEST_END
    memory_cleanse(sk, sizeof sk);
    memory_cleanse(bad_key, sizeof bad_key);
    return failures;
}

static int artifact_pq_verify_refusals_test(void)
{
    int failures = 0;
    uint8_t sk[VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES], pin[VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES];
    uint8_t wire[VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES];
    uint8_t copy[VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES + 16u];
    size_t len = 0;
    struct vcs_release_artifact_pq a, decoded;
    /* First and last byte of every field, both ends of the signature. */
    static const size_t bound[] = {
        0, 6, 7, 8, 9, 10, 11, 42, 43, 74, 75, 106, 107, 154, 155, 162, 163, 170,
        171, 174, 175, 206, 207, 270, 271, 272, 9000, 16494 };
    TEST_CASE("pq release artifact verification refuses altered truncated and re-pinned wires") {
        ASSERT(artifact_pq_fixture_key(sk));
        artifact_pq_public_half(pin, sk);
        a = artifact_pq_labels(pin);
        ASSERT(artifact_pq_signed(sk, &a, wire, &len));
        for (size_t i = 0; i < sizeof bound / sizeof bound[0]; ++i) {
            memcpy(copy, wire, sizeof wire);
            copy[bound[i]] ^= 1;
            ASSERT(artifact_pq_verify_refused(copy, len, pin, &decoded));
        }
        /* One bit is enough, even where the field is only zero padding. */
        memcpy(copy, wire, sizeof wire);
        copy[205] ^= 1;
        ASSERT(artifact_pq_verify_refused(copy, len, pin, &decoded));
        copy[205] ^= 1;
        copy[260] ^= 1;
        ASSERT(artifact_pq_verify_refused(copy, len, NULL, &decoded));
        /* No truncation, no missing signature, no trailing byte, no absurd length. */
        copy[sizeof wire] = 0;
        ASSERT(artifact_pq_verify_refused(wire, len - 1u, pin, &decoded));
        ASSERT(artifact_pq_verify_refused(wire, VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES, pin,
            &decoded));
        ASSERT(artifact_pq_verify_refused(copy, len + 1u, pin, &decoded));
        ASSERT(artifact_pq_verify_refused(wire, 0, pin, &decoded));
        ASSERT(artifact_pq_verify_refused(wire, SIZE_MAX, pin, &decoded));
        /* The right pin passes; a null wire or claims sink is refused. */
        memset(&decoded, 0, sizeof decoded);
        ASSERT(vcs_release_artifact_pq_verify(wire, len, pin, &decoded));
        ASSERT(artifact_pq_same_claims(&decoded, &a));
        ASSERT(!vcs_release_artifact_pq_verify(NULL, len, pin, &decoded));
        ASSERT(!vcs_release_artifact_pq_verify(wire, len, pin, NULL));
    } TEST_END
    memory_cleanse(sk, sizeof sk);
    return failures;
}

static int artifact_pq_forged_test(void)
{
    int failures = 0;
    uint8_t sk[VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES], pk[VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES];
    uint8_t forged[VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES];
    uint8_t payload[VCS_RELEASE_ARTIFACT_PQ_PAYLOAD_BYTES];
    struct vcs_release_artifact_pq a, decoded;
    /* Offsets follow the wire layout; each edit breaks exactly one rule. */
    static const struct artifact_pq_edit edits[] = {
        {0u, 'z', 1u},        /* magic */
        {7u, 2u, 1u},         /* version */
        {9u, 2u, 1u},         /* signature parameter set */
        {11u, 0u, 32u},       /* zero source root */
        {155u, 0u, 8u},       /* zero artifact bytes */
        {174u, 0x80u, 1u},    /* flag outside the known mask */
        {195u, 1u, 1u},       /* byte after the version tag's NUL */
        {207u, 'X', 1u}       /* uppercase target */
    };
    TEST_CASE("pq release artifact verification refuses genuinely signed broken claims") {
        ASSERT(artifact_pq_fixture_key(sk));
        artifact_pq_public_half(pk, sk);
        a = artifact_pq_labels(pk);
        for (size_t i = 0; i < sizeof edits / sizeof edits[0]; ++i) {
            artifact_pq_expected_payload(payload, &a);
            memset(payload + edits[i].at, edits[i].value, edits[i].count);
            ASSERT(artifact_pq_forge(forged, payload, sk));
            ASSERT(artifact_pq_forged_refused(forged, pk, &decoded));
        }
        /* Unforged, the same hand-built payload verifies: the edits are what refuse. */
        artifact_pq_expected_payload(payload, &a);
        ASSERT(artifact_pq_forge(forged, payload, sk));
        ASSERT(vcs_release_artifact_pq_verify(forged, sizeof forged, pk, &decoded));
        ASSERT(artifact_pq_same_claims(&decoded, &a));
    } TEST_END
    memory_cleanse(sk, sizeof sk);
    return failures;
}

static int artifact_pq_alias_test(void)
{
    int failures = 0;
    uint8_t sk[VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES], pk[VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES];
    uint8_t wire[VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES], out[VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES];
    size_t len = 0;
    union artifact_pq_arena arena;
    struct vcs_release_artifact_pq a, decoded;
    TEST_CASE("pq release artifact refuses aliased and wrapped buffers without touching them") {
        ASSERT(artifact_pq_fixture_key(sk));
        artifact_pq_public_half(pk, sk);
        a = artifact_pq_labels(pk);
        memset(&arena, 0, sizeof arena);
        arena.art = a;
        uint8_t *const key_in_arena = arena.bytes + 300u;
        uint8_t *const secret_in_arena = arena.bytes + 400u;
        uint8_t *const out_in_arena = arena.bytes + artifact_pq_wire_at;
        uint8_t *const past_wire = arena.bytes + VCS_RELEASE_ARTIFACT_PQ_WIRE_BYTES + 300u;
        const uint8_t *const wire_in_arena = out_in_arena;
        memcpy(key_in_arena, pk, sizeof pk);
        memcpy(secret_in_arena, sk, sizeof sk);
        memcpy(past_wire, sk, sizeof sk);
        ASSERT(artifact_pq_signed(sk, &arena.art, wire, &len));
        /* output over the claims, the key, the secret or the length */
        ASSERT(artifact_pq_sign_refused_in_place(&arena, pk, sk, arena.bytes + 64u,
            sizeof wire, &len));
        ASSERT(artifact_pq_sign_refused_in_place(&arena, key_in_arena, sk, out_in_arena,
            sizeof wire, &len));
        ASSERT(artifact_pq_sign_refused_in_place(&arena, pk, secret_in_arena, out_in_arena,
            sizeof wire, &len));
        ASSERT(artifact_pq_sign_refused_in_place(&arena, pk, sk, out_in_arena, sizeof wire,
            (size_t *)(void *)(arena.bytes + 352u)));
        /* the whole capacity counts, not only the bytes the wire would use */
        ASSERT(artifact_pq_sign_refused_in_place(&arena, pk, past_wire, out_in_arena,
            sizeof arena.bytes - artifact_pq_wire_at, &len));
        /* one buffer inside another: the key in the secret, or in the claims */
        ASSERT(artifact_pq_sign_refused_in_place(&arena,
            secret_in_arena + VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES, secret_in_arena,
            out, sizeof out, &len));
        ASSERT(artifact_pq_sign_refused_in_place(&arena, arena.art.publisher_pk, sk, out,
            sizeof out, &len));
        /* the length inside the secret, or inside the claims */
        ASSERT(artifact_pq_sign_refused_in_place(&arena, pk, secret_in_arena, out, sizeof out,
            (size_t *)(void *)secret_in_arena));
        ASSERT(artifact_pq_sign_refused_in_place(&arena, pk, sk, out, sizeof out,
            (size_t *)(void *)(arena.bytes + 8u)));
        /* a capacity that wraps its address, and a missing length */
        ASSERT(artifact_pq_sign_refused(&arena.art, pk, sk, out, SIZE_MAX, &len));
        ASSERT(!vcs_release_artifact_pq_sign(&arena.art, pk, sk, out, sizeof out, NULL));
        /* With the exact capacity the same buffers are disjoint and sign in place. */
        ASSERT(vcs_release_artifact_pq_sign(&arena.art, pk, past_wire, out_in_arena,
            sizeof wire, &len));
        ASSERT_EQ(len, sizeof wire);
        ASSERT(memcmp(out_in_arena, wire, sizeof wire) == 0);
        /* A pin read out of the wire itself would only compare the embedded key
         * with itself. */
        ASSERT(artifact_pq_verify_refused(wire_in_arena, sizeof wire,
            wire_in_arena + 107u, &decoded));
        /* A pin inside the claims sink aliases it, though it holds the right key. */
        memcpy(arena.bytes + 16u, pk, sizeof pk);
        ASSERT(artifact_pq_arena_untouched_by_verify(&arena, arena.bytes + 16u, &arena.art));
        /* Nothing changed, so the same wire still verifies with a separate pin. */
        ASSERT(vcs_release_artifact_pq_verify(wire_in_arena, sizeof wire, pk, &decoded));
        ASSERT(artifact_pq_same_claims(&decoded, &a));
        /* Claims written inside the wire would corrupt it. */
        ASSERT(artifact_pq_arena_untouched_by_verify(&arena, NULL,
            (struct vcs_release_artifact_pq *)(void *)(arena.bytes + artifact_pq_wire_at + 16u)));
    } TEST_END
    memory_cleanse(sk, sizeof sk);
    memory_cleanse(&arena, sizeof arena);
    return failures;
}

static int artifact_pq_digest_binding_test(void)
{
    int failures = 0;
    uint8_t sk[VCS_RELEASE_ARTIFACT_PQ_SECRET_BYTES], pk[VCS_RELEASE_ARTIFACT_PQ_KEY_BYTES];
    uint8_t source[32], sha3[32];
    char endless[256];
    struct vcs_release_artifact_pq a, invalid;
    TEST_CASE("pq release artifact digest binding is exact in source artifact and target") {
        ASSERT(artifact_pq_fixture_key(sk));
        artifact_pq_public_half(pk, sk);
        a = artifact_pq_labels(pk);
        memcpy(source, a.source_root, sizeof source);
        memcpy(sha3, a.artifact_sha3, sizeof sha3);
        ASSERT(vcs_release_artifact_pq_matches_digest(&a, source, sha3,
            "x86_64-unknown-linux-gnu"));
        ASSERT(!vcs_release_artifact_pq_matches_digest(&a, source, sha3, NULL));
        ASSERT(!vcs_release_artifact_pq_matches_digest(&a, NULL, sha3,
            "x86_64-unknown-linux-gnu"));
        ASSERT(!vcs_release_artifact_pq_matches_digest(&a, source, NULL,
            "x86_64-unknown-linux-gnu"));
        ASSERT(!vcs_release_artifact_pq_matches_digest(NULL, source, sha3,
            "x86_64-unknown-linux-gnu"));
        source[31] ^= 1;
        ASSERT(!vcs_release_artifact_pq_matches_digest(&a, source, sha3,
            "x86_64-unknown-linux-gnu"));
        source[31] ^= 1;
        sha3[0] ^= 1;
        ASSERT(!vcs_release_artifact_pq_matches_digest(&a, source, sha3,
            "x86_64-unknown-linux-gnu"));
        sha3[0] ^= 1;
        ASSERT(!vcs_release_artifact_pq_matches_digest(&a, source, sha3, ""));
        ASSERT(!vcs_release_artifact_pq_matches_digest(&a, source, sha3, "x86_64-unknown-linux"));
        ASSERT(!vcs_release_artifact_pq_matches_digest(&a, source, sha3,
            "x86_64-unknown-linux-gnu2"));
        ASSERT(!vcs_release_artifact_pq_matches_digest(&a, source, sha3,
            "X86_64-unknown-linux-gnu"));
        /* An expectation with no NUL is compared no further than the label. */
        memset(endless, 'x', sizeof endless);
        ASSERT(!vcs_release_artifact_pq_matches_digest(&a, source, sha3, endless));
        /* Broken claims never match, even when the three digests do. */
        invalid = a;
        invalid.version_tag[0] = '\0';
        ASSERT(!vcs_release_artifact_pq_matches_digest(&invalid, source, sha3,
            "x86_64-unknown-linux-gnu"));
        invalid = a;
        invalid.release_flags = 0x80000000u;
        ASSERT(!vcs_release_artifact_pq_matches_digest(&invalid, source, sha3,
            "x86_64-unknown-linux-gnu"));
        invalid = a;
        invalid.artifact_bytes = 0;
        ASSERT(!vcs_release_artifact_pq_matches_digest(&invalid, source, sha3,
            "x86_64-unknown-linux-gnu"));
    } TEST_END
    memory_cleanse(sk, sizeof sk);
    return failures;
}

int test_zcode_release_artifact(void)
{
    return artifact_codec_tests() + artifact_root_tests() + artifact_store_tests()
        + artifact_partial_tests() + artifact_chunk_test()
        + artifact_corruption_test(1) + artifact_corruption_test(2)
        + artifact_command_test() + artifact_authority_test()
        + artifact_metadata_mismatch_test(false)
        + artifact_metadata_mismatch_test(true)
        + artifact_pq_roundtrip_test() + artifact_pq_layout_test()
        + artifact_pq_sign_refusals_test() + artifact_pq_verify_refusals_test()
        + artifact_pq_forged_test() + artifact_pq_alias_test()
        + artifact_pq_digest_binding_test();
}
