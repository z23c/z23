#include "base/serialize_le.h"
/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "command/native_command.h"
#include "command/native_zcode_package_copy.h"
#include "config/command_catalog.h"
#include "config/runtime.h"
#include "base/hex.h"
#include "chain/chainparams.h"
#include "platform/file_metadata.h"
#include "platform/path_compat.h"
#include "platform/private_directory.h"
#include "platform/temp_directory.h"
#include "plugin/plugin_dist.h"
#include "plugin/plugin_pack.h"
#include "vcs/package_prepare.h"
#include "vcs/vcs.h"

#include <windows.h>
#include <sddl.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define CHECK(e) do { if (!(e)) { \
    fprintf(stderr, "line %d: %s (Win32 %lu)\n", __LINE__, #e, \
            (unsigned long)GetLastError()); return false; \
} } while (0)

/* The standalone binary binds only the two inner leaves used by share-copy.
 * Registry dispatch, plan/confirm, persistence and signing are production code. */
const struct zcl_command_registry *zcl_command_catalog(void)
{
    static const struct zcl_command_spec commands[] = {
        {.path = "zcode.package.version.save", .input_keys = "dir,plan_id,confirm",
         .input_schema = "zcl.zcode_package_version_save.input.v1",
         .output_schema = "zcl.zcode_package_version_save.v1",
         .handler = zcl_native_handle_zcode_package_version_save},
        {.path = "zcode.package.bundle.sign",
         .input_keys = "dir,datadir,output,reward_address,day,plan_id,confirm,version,expected_publisher_pubkey,pq_key_file",
         .input_schema = "zcl.zcode_package_sign.input.v1",
         .output_schema = "zcl.zcode_package_sign.v1",
         .handler = zcl_native_handle_zcode_package_bundle_sign},
    };
    static const struct zcl_command_registry registry = {commands, 2};
    return &registry;
}

const char *zcl_native_command_datadir(void) { return NULL; }
enum chain_network zcl_native_command_network(void) { return CHAIN_MAIN; }
struct node_db *app_runtime_node_db(void) { return NULL; }
bool app_runtime_node_db_handle_open(const struct node_db *db) { return db != NULL; }

struct fixture {
    char root[PLATFORM_TEMP_PATH_MAX];
    char scratch[MAX_PATH], home[MAX_PATH], key[MAX_PATH], data[MAX_PATH];
    char copy[MAX_PATH], out[MAX_PATH], share[MAX_PATH], implicit[MAX_PATH];
    char junction[MAX_PATH], bad_share[MAX_PATH];
    struct zcl_package_adopt_record adopted;
};

static bool path_join(char dst[MAX_PATH], const char *parent, const char *leaf)
{
    int n = snprintf(dst, MAX_PATH, "%s\\%s", parent, leaf);
    return n > 0 && n < MAX_PATH;
}

static bool make_dir(char dst[MAX_PATH], const char *parent, const char *leaf)
{
    return path_join(dst, parent, leaf) && platform_private_directory_create(dst);
}

static bool write_file(const char *root, const char *leaf, const char *body)
{
    char path[MAX_PATH];
    CHECK(path_join(path, root, leaf));
    FILE *file = fopen(path, "wb");
    CHECK(file);
    bool wrote = fputs(body, file) >= 0;
    return fclose(file) == 0 && wrote;
}

static bool prepare_recipe(const struct fixture *f)
{
    static const char metadata[] =
        "{\"schema\":1,\"name\":\"origin/tinyprog\",\"semver\":\"0.1.0\","
        "\"language\":\"c23\",\"license\":\"Apache-2.0\",\"include_dir\":\"include\","
        "\"source_dir\":\"src\",\"dependencies\":[],\"programs\":[\"app/main.c\"]}\n";
    char include[MAX_PATH], src[MAX_PATH], app[MAX_PATH];
    return make_dir(include, f->copy, "include") && make_dir(src, f->copy, "src") &&
        make_dir(app, f->copy, "app") &&
        write_file(f->copy, "zcode-package.json", metadata) &&
        write_file(include, "tiny.h", "int tiny(void);\n") &&
        write_file(src, "tiny.c", "int tiny(void) { return 0; }\n") &&
        write_file(app, "main.c", "int main(void) { return 0; }\n");
}

static bool fixture_dirs(struct fixture *f)
{
    char copies[MAX_PATH], license[MAX_PATH], volume[MAX_PATH], filesystem[32];
    CHECK(platform_temp_directory_create("z23-share-test-", f->root, sizeof(f->root)));
    CHECK(GetVolumePathNameA(f->root, volume, MAX_PATH));
    CHECK(GetVolumeInformationA(volume, NULL, 0, NULL, NULL, NULL, filesystem, sizeof(filesystem)));
    CHECK(!strcmp(filesystem, "NTFS"));
    CHECK(make_dir(f->scratch, f->root, "scratch") && make_dir(f->home, f->root, "owner"));
    CHECK(make_dir(f->data, f->root, "data") && make_dir(copies, f->data, "copies"));
    CHECK(make_dir(f->copy, copies, "tinyprog-1") && make_dir(f->out, f->root, "output"));
    CHECK(path_join(license, f->copy, "LICENSE") && CopyFileA("LICENSE", license, TRUE));
    CHECK(path_join(f->key, f->home, ".z23\\zcode_publisher.key"));
    CHECK(path_join(f->share, f->out, "explicit.z23share"));
    CHECK(path_join(f->implicit, f->out, "tinyprog-1.z23share"));
    CHECK(path_join(f->junction, f->root, "redirect"));
    CHECK(path_join(f->bad_share, f->junction, "nested\\bad.z23share"));
    return prepare_recipe(f);
}

static bool publish_parent(struct fixture *f, struct vcs_package_prepared *p)
{
    uint8_t *wire = NULL;
    size_t len = 0;
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.parent.v1");
    bool ok = vcs_package_release_serialize(&p->release, &wire, &len) == VCS_PACKAGE_RELEASE_OK;
    const struct zcl_native_local_publication publication = {
        .datadir = f->data, .source_directory = f->copy,
        .release_wire = wire, .release_wire_len = len, .owner_local = true,
        .manifest_wire = p->manifest_wire, .manifest_wire_len = p->manifest_wire_len,
        .recipe_wire = p->recipe_wire, .recipe_wire_len = p->recipe_wire_len,
    };
    if (ok) zcl_native_zcode_local_publication_commit(&publication, &reply);
    ok = ok && reply.status == ZCL_COMMAND_STATUS_PASSED;
    if (!ok) fprintf(stderr, "parent publication: %s %s %s\n",
                     reply.error.code, reply.error.message, reply.error.evidence);
    zcl_command_reply_free(&reply);
    free(wire);
    return ok;
}

static bool seed_parent(struct fixture *f)
{
    char path[MAX_PATH], pubhex[PLUGIN_HEX_PUBLIC_KEY + 1], detail[256] = "";
    struct plugin_dist_published why;
    struct vcs_package_prepare_options opts = {
        .dir = f->copy, .chain_id = "zclassic-main", .publisher_sequence = 1, .reward_address = "",
    };
    CHECK(path_join(path, f->root, "origin.key") && plugin_keygen(path, pubhex) == PLUGIN_OK);
    CHECK(plugin_dist_release_key_sign(path, NULL, opts.publisher_pubkey, NULL, &why) == PLUGIN_DIST_OK);
    struct vcs_package_prepared p;
    vcs_package_prepared_init(&p);
    bool ok = vcs_package_prepare(&opts, &p, detail, sizeof(detail)) == VCS_PACKAGE_PREPARE_OK &&
        plugin_dist_release_key_sign(path, p.signing_digest, opts.publisher_pubkey,
                                     p.release.signature, &why) == PLUGIN_DIST_OK && publish_parent(f, &p);
    if (!ok) fprintf(stderr, "parent preparation: %s\n", detail);
    memcpy(f->adopted.release_id, p.signing_digest, 32);
    memcpy(f->adopted.package_root, p.package_root, 32);
    memcpy(f->adopted.publisher_pubkey, opts.publisher_pubkey, sizeof(opts.publisher_pubkey));
    vcs_package_prepared_free(&p);
    return DeleteFileA(path) && ok;
}

static bool save_and_adopt(struct fixture *f)
{
    char release[65], task[sizeof(ZCL_PACKAGE_COPY_FORK_PREFIX) + 64];
    uint8_t saved[32];
    zcl_hex_encode(f->adopted.release_id, 32, release);
    (void)snprintf(task, sizeof(task), "%s%s", ZCL_PACKAGE_COPY_FORK_PREFIX, release);
    const struct vcs_snapshot_meta fork = {.phase = ZCL_PACKAGE_COPY_FORK_PHASE, .task_ref = task};
    const struct vcs_snapshot_meta save = {.phase = ZCL_PACKAGE_COPY_SAVE_PHASE};
    struct vcs_repo *repo = vcs_open(f->copy);
    CHECK(repo);
    bool ok = vcs_snapshot(repo, &fork, f->adopted.root_commit) == VCS_OK &&
        write_file(f->copy, "app\\main.c", "int main(void) { return 7; }\n") &&
        vcs_snapshot(repo, &save, saved) == VCS_OK && memcmp(saved, f->adopted.root_commit, 32) != 0;
    vcs_close(repo);
    memcpy(f->adopted.name, "tinyprog-1", sizeof("tinyprog-1"));
    f->adopted.adopted_at = 1;
    return ok && zcl_package_adopt_record_save(f->data, &f->adopted);
}

static const char *field(const struct zcl_command_reply *reply, const char *name)
{
    const char *value = json_get_str(json_get(&reply->data, name));
    return value ? value : "";
}

static void report_reply(const struct zcl_command_reply *reply)
{
    fprintf(stderr, "%s %s %s\n", reply->error.code, reply->error.message, reply->error.evidence);
}

static bool call_share(const struct fixture *f, const char *copy, const char *out,
    bool confirm, const char *plan, struct zcl_command_reply *reply)
{
    struct json_value in;
    json_init(&in);
    json_set_object(&in);
    zcl_command_reply_init(reply, "zcl.app_share_copy.v1");
    bool ok = json_push_kv_str(&in, "copy", copy) && json_push_kv_str(&in, "datadir", f->data) &&
        (!out || json_push_kv_str(&in, "output", out)) &&
        (!confirm || json_push_kv_bool(&in, "confirm", true)) &&
        (!plan || json_push_kv_str(&in, "plan_id", plan));
    struct zcl_command_request request = {.input = &in};
    if (ok) zcl_native_handle_app_share_copy(&request, reply);
    json_free(&in);
    return ok;
}

static bool refusal(const struct fixture *f, const char *out, bool confirm,
                    const char *plan, const char *code)
{
    struct zcl_command_reply reply;
    bool ok = call_share(f, f->copy, out, confirm, plan, &reply) &&
        reply.status != ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated &&
        !strcmp(reply.error.code, code);
    if (!ok) report_reply(&reply);
    zcl_command_reply_free(&reply);
    return ok;
}

static bool plan_share(const struct fixture *f, const char *copy, const char *out,
    const char *expected, char plan[65])
{
    uint8_t digest[32];
    char canonical[MAX_PATH], planned[MAX_PATH];
    struct zcl_command_reply reply;
    bool ok = call_share(f, copy, out, false, NULL, &reply) &&
        reply.status == ZCL_COMMAND_STATUS_PASSED && !strcmp(field(&reply, "stage"), "plan") &&
        !strcmp(field(&reply, "build_mode"), "recipe") &&
        strlen(field(&reply, "plan_id")) == 64 && zcl_hex_decode_lower(field(&reply, "plan_id"), digest, 32) &&
        platform_file_shape_read(expected) == PLATFORM_FILE_SHAPE_MISSING &&
        platform_file_shape_read(f->key) == PLATFORM_FILE_SHAPE_MISSING;
    ok = ok && platform_path_identity(canonical, sizeof(canonical), expected) &&
        platform_path_identity(planned, sizeof(planned), field(&reply, "output")) &&
        !_stricmp(canonical, planned);
    if (ok) memcpy(plan, field(&reply, "plan_id"), 65);
    else report_reply(&reply);
    zcl_command_reply_free(&reply);
    return ok;
}

static bool confirm_share(const struct fixture *f, const char *plan, char root[65], char publisher[67])
{
    struct zcl_command_reply reply;
    bool called = call_share(f, f->copy, f->share, true, plan, &reply);
    const struct json_value *opens = json_get(&reply.data, "opens_now");
    bool ok = called && reply.status == ZCL_COMMAND_STATUS_PASSED &&
        !strcmp(field(&reply, "stage"), "commit") && !strcmp(field(&reply, "share_file"), f->share) &&
        !strcmp(field(&reply, "build_mode"), "recipe") && opens && opens->type == JSON_BOOL &&
        !json_get_bool(opens) && strstr(field(&reply, "build_note"), "UNSUPPORTED") &&
        strstr(field(&reply, "next"), "open explicit.z23share") &&
        strlen(field(&reply, "package_root")) == 64 && strlen(field(&reply, "publisher_fingerprint")) == 66;
    if (ok) {
        memcpy(root, field(&reply, "package_root"), 65);
        memcpy(publisher, field(&reply, "publisher_fingerprint"), 67);
    } else report_reply(&reply);
    zcl_command_reply_free(&reply);
    return ok;
}

static bool verify_carrier(const char *path, const char *root, const char *publisher)
{
    struct json_value in;
    struct zcl_command_reply reply;
    json_init(&in);
    json_set_object(&in);
    zcl_command_reply_init(&reply, "zcl.test.bundle_verify.v1");
    bool ok = json_push_kv_str(&in, "file", path);
    const struct zcl_command_request request = {.input = &in};
    if (ok) zcl_native_handle_zcode_package_bundle_verify(&request, &reply);
    if (root) {
        ok = ok && reply.status == ZCL_COMMAND_STATUS_PASSED &&
            !strcmp(field(&reply, "package_root"), root) &&
            !strcmp(field(&reply, "publisher_fingerprint"), publisher);
    } else {
        ok = ok && reply.status != ZCL_COMMAND_STATUS_PASSED &&
            !strcmp(reply.error.code, "BUNDLE_REFUSED") &&
            !strcmp(reply.error.evidence, "the signed release envelope does not verify");
    }
    if (!ok) report_reply(&reply);
    zcl_command_reply_free(&reply);
    json_free(&in);
    return ok;
}

static bool corrupt_signature(const char *path)
{
    /* The release is the first length-prefixed field after magic/version.
     * Its last byte is part of the compact signature. */
    FILE *file = fopen(path, "r+b");
    CHECK(file);
    uint8_t length[4];
    bool ok = fseek(file, 12, SEEK_SET) == 0 && fread(length, 1, sizeof(length), file) == sizeof(length);
    if (ok) {
        uint32_t n = zcl_read_u32_le(length);
        ok = n >= 64 && n <= VCS_PACKAGE_RELEASE_MAX_WIRE_BYTES && fseek(file, 15L + n, SEEK_SET) == 0;
    }
    int byte = ok ? fgetc(file) : EOF;
    ok = byte != EOF && fseek(file, -1, SEEK_CUR) == 0 && fputc(byte ^ 1, file) != EOF;
    return fclose(file) == 0 && ok;
}

/* Junctions exercise reparse refusal without requiring symlink privileges. */
static bool make_junction(const char *path, const char *target)
{
    wchar_t absolute[MAX_PATH];
    CHECK(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, target, -1, absolute, MAX_PATH) > 0);
    CHECK(CreateDirectoryA(path, NULL));
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    CHECK(h != INVALID_HANDLE_VALUE);
    struct {
        DWORD tag;
        USHORT length, reserved, sub_offset, sub_length, print_offset, print_length;
        wchar_t names[2 * MAX_PATH + 4];
    } data = {.tag = IO_REPARSE_TAG_MOUNT_POINT};
    size_t n = wcslen(absolute);
    wmemcpy(data.names, L"\\??\\", 4);
    wmemcpy(data.names + 4, absolute, n + 1);
    wmemcpy(data.names + n + 5, absolute, n + 1);
    data.sub_length = (USHORT)((n + 4) * sizeof(wchar_t));
    data.print_offset = data.sub_length + sizeof(wchar_t);
    data.print_length = (USHORT)(n * sizeof(wchar_t));
    data.length = 8 + data.print_offset + data.print_length + sizeof(wchar_t);
    DWORD transferred;
    bool ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, &data,
        (DWORD)data.length + 8, NULL, 0, &transferred, NULL) != 0;
    return CloseHandle(h) && ok;
}

static bool reject_junction(const struct fixture *f, const char *plan)
{
    char nested[MAX_PATH], escaped[MAX_PATH];
    CHECK(make_dir(nested, f->out, "nested") && make_junction(f->junction, f->out));
    bool ok = refusal(f, f->bad_share, true, plan, "OUTPUT_UNAVAILABLE") &&
        path_join(escaped, nested, "bad.z23share") &&
        platform_file_shape_read(escaped) == PLATFORM_FILE_SHAPE_MISSING;
    return RemoveDirectoryA(f->junction) && RemoveDirectoryA(nested) && ok;
}

static bool reject_insecure_key(const struct fixture *f, const char *plan)
{
    char store[MAX_PATH], public_hex[PLUGIN_HEX_PUBLIC_KEY + 1];
    CHECK(make_dir(store, f->home, ".z23") && plugin_keygen(f->key, public_hex) == PLUGIN_OK);
    PSECURITY_DESCRIPTOR acl = NULL;
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;FA;;;WD)",
        SDDL_REVISION_1, &acl, NULL));
    bool ok = SetFileSecurityA(f->key, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, acl) &&
        refusal(f, f->share, true, plan, "PUBLISHER_KEY_REFUSED");
    LocalFree(acl);
    return DeleteFileA(f->key) && ok;
}

static bool reject_junction_key(const struct fixture *f, const char *plan)
{
    char key[MAX_PATH], public_hex[PLUGIN_HEX_PUBLIC_KEY + 1];
    uint8_t publisher[VCS_PACKAGE_RELEASE_PUBKEY_BYTES];
    struct plugin_dist_published detail;
    CHECK(plugin_keygen(f->key, public_hex) == PLUGIN_OK);
    CHECK(plugin_dist_release_key_sign(f->key, NULL, publisher, NULL, &detail) == PLUGIN_DIST_OK);
    /* Equivalent to mklink /J redirect owner. The key's immediate parent
     * (.z23) is a real directory and the reparse point is one level earlier. */
    CHECK(make_junction(f->junction, f->home));
    CHECK(path_join(key, f->junction, ".z23\\zcode_publisher.key"));
    CHECK(plugin_dist_release_key_sign(key, NULL, publisher, NULL, &detail) == PLUGIN_DIST_ERR_RELEASE);
    CHECK(strstr(detail.detail, plugin_status_code(PLUGIN_ERR_KEY_INSECURE)));
    CHECK(_putenv_s("HOME", f->junction) == 0);
    bool refused = refusal(f, f->share, true, plan, "PUBLISHER_KEY_UNAVAILABLE");
    bool restored = _putenv_s("HOME", f->home) == 0;
    bool removed = RemoveDirectoryA(f->junction) && DeleteFileA(f->key);
    return refused && restored && removed &&
        platform_file_shape_read(f->share) == PLATFORM_FILE_SHAPE_MISSING;
}

static void forward_slashes(char *path)
{
    for (char *p = path; *p; ++p) if (*p == '\\') *p = '/';
}

static bool plan_checks(const struct fixture *f, char plan[65])
{
    char slash_copy[MAX_PATH], slash_output[MAX_PATH], probe[65];
    memcpy(slash_copy, f->copy, strlen(f->copy) + 1);
    memcpy(slash_output, f->share, strlen(f->share) + 1);
    forward_slashes(slash_copy);
    forward_slashes(slash_output);
    CHECK(plan_share(f, slash_copy, slash_output, f->share, probe));
    CHECK(plan_share(f, "tinyprog-1", NULL, f->implicit, probe));
    CHECK(plan_share(f, f->copy, f->share, f->share, plan));
    CHECK(refusal(f, f->share, true, NULL, "PLAN_ID_REQUIRED"));
    CHECK(refusal(f, f->share, true, "invalid", "PLAN_MISMATCH"));
    CHECK(reject_junction(f, plan) && reject_insecure_key(f, plan));
    return reject_junction_key(f, plan);
}

static bool reject_nonlocal_outputs(const struct fixture *f)
{
    char parent[MAX_PATH];
    CHECK(path_join(parent, f->out, "..\\out.z23share"));
    CHECK(refusal(f, parent, false, NULL, "BAD_OUTPUT"));
    return refusal(f, "\\\\server\\share\\out.z23share", false, NULL, "BAD_OUTPUT");
}

static unsigned entry_count(const char *directory, const char *pattern)
{
    char search[MAX_PATH];
    if (!path_join(search, directory, pattern)) return UINT_MAX;
    WIN32_FIND_DATAA entry;
    HANDLE find = FindFirstFileA(search, &entry);
    if (find == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_FILE_NOT_FOUND ? 0 : UINT_MAX;
    unsigned count = 0;
    do {
        if (strcmp(entry.cFileName, ".") && strcmp(entry.cFileName, "..")) ++count;
    } while (FindNextFileA(find, &entry));
    bool finished = GetLastError() == ERROR_NO_MORE_FILES;
    return FindClose(find) && finished ? count : UINT_MAX;
}

static bool remove_fixture(const char *path)
{
    DWORD attrs = GetFileAttributesA(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return GetLastError() == ERROR_FILE_NOT_FOUND;
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) return DeleteFileA(path) != 0;
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) return RemoveDirectoryA(path) != 0;
    char child[MAX_PATH];
    CHECK(path_join(child, path, "*"));
    WIN32_FIND_DATAA entry;
    HANDLE find = FindFirstFileA(child, &entry);
    CHECK(find != INVALID_HANDLE_VALUE);
    bool ok = true;
    do {
        if (!strcmp(entry.cFileName, ".") || !strcmp(entry.cFileName, "..")) continue;
        ok = path_join(child, path, entry.cFileName) && remove_fixture(child) && ok;
    } while (FindNextFileA(find, &entry));
    bool finished = GetLastError() == ERROR_NO_MORE_FILES;
    return FindClose(find) && finished && ok && RemoveDirectoryA(path);
}

static unsigned temp_leftovers(const struct fixture *f)
{
    unsigned counts[] = {
        entry_count(f->scratch, "*"), entry_count(f->out, "*"),
        entry_count(f->copy, "*.tmp*"), entry_count(f->copy, ".zvcs\\objects\\tmp\\*"),
        entry_count(f->data, "zcode\\staging\\*"),
    };
    unsigned total = 0;
    for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); ++i) {
        if (counts[i] == UINT_MAX) return UINT_MAX;
        total += counts[i];
    }
    return total;
}

#ifdef ZCL_TESTING
static bool uncertain_share(const struct fixture *f)
{
    char plan[65];
    struct zcl_command_reply reply;
    CHECK(call_share(f, f->copy, f->share, false, NULL, &reply));
    bool planned = reply.status == ZCL_COMMAND_STATUS_PASSED &&
        strlen(field(&reply, "plan_id")) == 64;
    if (planned) memcpy(plan, field(&reply, "plan_id"), sizeof(plan));
    else report_reply(&reply);
    zcl_command_reply_free(&reply);
    CHECK(planned);

    platform_directory_child_move_test_fail_durability_once();
    bool ok = call_share(f, f->copy, f->share, true, plan, &reply) &&
        reply.status == ZCL_COMMAND_STATUS_FAILED && reply.error.mutated &&
        !strcmp(reply.error.code, "SHARE_FILE_OUTCOME_UNKNOWN") &&
        strstr(reply.error.message, "Reconcile the output") &&
        platform_file_shape_read(f->share) == PLATFORM_FILE_SHAPE_REGULAR;
    if (!ok) report_reply(&reply);
    zcl_command_reply_free(&reply);
    return ok && DeleteFileA(f->share);
}
#endif

static bool exercise(struct fixture *f)
{
    char plan[65], root[65], publisher[67];
    CHECK(seed_parent(f) && save_and_adopt(f));
    CHECK(reject_nonlocal_outputs(f));
    CHECK(plan_checks(f, plan) && confirm_share(f, plan, root, publisher));
    CHECK(verify_carrier(f->share, root, publisher));
    CHECK(refusal(f, f->share, true, plan, "OUTPUT_EXISTS"));
    /* Exercise the atomic writer's no-clobber cleanup independently of the plan. */
    CHECK(zcl_native_source_bundle_write_exclusive(f->share, (const uint8_t *)"wrong", 5) ==
        PLATFORM_DIRECTORY_EXISTS);
    CHECK(corrupt_signature(f->share) && verify_carrier(f->share, NULL, NULL));
    CHECK(DeleteFileA(f->share));
#ifdef ZCL_TESTING
    CHECK(uncertain_share(f));
#endif
    return true;
}

static bool fixture_run(bool forward, unsigned *leftovers)
{
    struct fixture f = {0};
    char cwd[MAX_PATH], tmp[MAX_PATH];
    CHECK(GetCurrentDirectoryA(MAX_PATH, cwd) > 0);
    DWORD tmp_len = GetEnvironmentVariableA("TMP", tmp, MAX_PATH);
    CHECK(tmp_len < MAX_PATH);
    bool ok = fixture_dirs(&f);
    if (ok && forward) {
        forward_slashes(f.copy);
        forward_slashes(f.share);
    }
    ok = ok && SetCurrentDirectoryA(f.out) &&
        _putenv_s("HOME", f.home) == 0 && SetEnvironmentVariableA("TMP", f.scratch) && exercise(&f);
    *leftovers = ok ? temp_leftovers(&f) : UINT_MAX;
    bool restored = SetCurrentDirectoryA(cwd) && SetEnvironmentVariableA("TMP", tmp_len ? tmp : NULL);
    bool cleaned = !f.root[0] || remove_fixture(f.root);
    return ok && restored && cleaned;
}

int main(void)
{
    DWORD before = 0, after = 0;
    unsigned leftovers = UINT_MAX;
    chain_params_select(CHAIN_MAIN);
    if (!fixture_run(false, &leftovers) || leftovers) {
        fprintf(stderr, "one-shot warmup failed (temp leftovers %u)\n", leftovers);
        return 1;
    }
    if (!GetProcessHandleCount(GetCurrentProcess(), &before)) return 1;
    bool ok = fixture_run(true, &leftovers);
    if (!GetProcessHandleCount(GetCurrentProcess(), &after)) return 1;
    long delta = (long)after - (long)before;
    bool passed = ok && delta == 0 && leftovers == 0;
    printf("app_share_copy (NTFS): %s, handle delta = %ld, temp leftovers = %u\n",
           passed ? "PASS" : "FAIL", delta, leftovers);
    return passed ? 0 : 1;
}
