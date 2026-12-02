/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Windows acceptance for the node datadir's owner-private boundary. */
#include "chain/chainparams.h"
#include "main_research.h"
#include "main_cli_dispatch.h"
#include "platform/directory_transaction.h"
#include "platform/private_directory.h"
#include "util/util.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "platform/directory_compat.h"
#include "platform/windows_path.h"
#include "platform/os_proc.h"
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

static bool path_concat(char *out, size_t out_size, const char *left,
                        const char *right)
{
    size_t left_size = strlen(left);
    size_t right_size = strlen(right);
    if (left_size >= out_size || right_size >= out_size - left_size)
        return false;
    memcpy(out, left, left_size);
    memcpy(out + left_size, right, right_size + 1u);
    return true;
}

static int fail(const char *message)
{
    fprintf(stderr, "datadir_privacy_acceptance: %s\n", message);
    return 1;
}

static bool create_datadir_fixture(char *root, char *permissive,
                                   char *private_path, char *network)
{
    char temp[MAX_PATH], leaf[64];
    DWORD temp_size = GetTempPathA(sizeof(temp), temp);
    int leaf_size = snprintf(leaf, sizeof(leaf), "z23-datadir-%lu-%llu",
                             (unsigned long)GetCurrentProcessId(),
                             (unsigned long long)GetTickCount64());
    if (!temp_size || temp_size >= sizeof(temp) || leaf_size <= 0 ||
        (size_t)leaf_size >= sizeof(leaf) ||
        !path_concat(root, MAX_PATH, temp, leaf) ||
        !path_concat(permissive, MAX_PATH, root, "\\permissive") ||
        !path_concat(private_path, MAX_PATH, root, "\\private") ||
        !path_concat(network, MAX_PATH, private_path, "\\testnet3") ||
        !CreateDirectoryA(root, NULL))
        return false;
    return true;
}

static bool remove_datadir_fixture(const char *network,
                                   const char *private_path,
                                   const char *permissive, const char *root)
{
    if (!RemoveDirectoryA(network) || !RemoveDirectoryA(private_path) ||
        !RemoveDirectoryA(permissive) || !RemoveDirectoryA(root))
        return false;
    return true;
}

static bool research_directory_matches(enum chain_research_profile id, const char *root)
{
    if (!chain_research_profile_select(id))
        return false;
    const char *child = BaseParams()->strDataDir;
    char selected[MAX_PATH], suffix[MAX_PATH], actual[MAX_PATH], option[MAX_PATH + 10];
    if (!path_concat(suffix, sizeof(suffix), "\\", child) ||
        !path_concat(selected, sizeof(selected), root, suffix) ||
        !path_concat(option, sizeof(option), "-datadir=", selected) ||
        !SetDataDir(selected))
        return false;
    GetDataDir(true, actual, sizeof(actual));
    if (strcmp(actual, selected))
        return false;
    const char *argv[] = { "z23", option };
    ClearDataDirCache();
    ParseParameters(2, argv);
    GetDataDir(true, actual, sizeof(actual));
    return !strcmp(actual, selected) && RemoveDirectoryA(selected);
}

static bool fixture_identity(const char *profile, const struct chain_research_descriptor *descriptor)
{
    struct platform_directory_transaction directory;
    platform_directory_transaction_init(&directory);
    if (!platform_private_directory_ensure(profile) ||
        !platform_directory_transaction_open(&directory, profile)) return false;
    bool ok = main_research_identity_in(&directory, descriptor);
    platform_directory_transaction_close(&directory);
    return ok;
}

static bool fixture_remove_profile(const char *profile)
{
    char marker[MAX_PATH + 128];
    return path_concat(marker, sizeof(marker), profile, "\\.z23-research-profile") &&
           DeleteFileA(marker) && RemoveDirectoryA(profile);
}

static bool fixture_stage_identity(const char *profile, const struct chain_research_descriptor *release)
{
    struct platform_directory_transaction dir;
    struct platform_directory_child file;
    platform_directory_transaction_init(&dir);
    platform_directory_child_init(&file);
    /* Empty or locked pending bytes are left for the original writer. */
    static const char expected[] = "z23-research-profile:ironwood-release2:v1\n";
    bool staged = platform_directory_transaction_open(&dir, profile) &&
                  platform_directory_child_create(&dir, ".z23-research-profile.pending", &file) &&
                  !fixture_identity(profile, release) &&
                  platform_directory_child_try_lock(&file) &&
                  platform_directory_child_write_exact(&file, expected, sizeof(expected) - 1, 0) &&
                  platform_directory_child_flush(&file) && !fixture_identity(profile, release);
    platform_directory_child_close(&file);
    platform_directory_transaction_close(&dir);
    return staged;
}

static bool fixture_reopen(const char *path, const struct chain_research_descriptor *selected,
                           const struct chain_research_descriptor *other)
{
    char pending[MAX_PATH + 128];
    return fixture_identity(path, selected) && fixture_identity(path, selected) &&
           !fixture_identity(path, other) &&
           path_concat(pending, sizeof(pending), path, "\\.z23-research-profile.pending") &&
           GetFileAttributesA(pending) == INVALID_FILE_ATTRIBUTES && fixture_remove_profile(path);
}

static bool fixture_wrong_marker_spelling(const char *path, const struct chain_research_descriptor *profile)
{
    char marker[MAX_PATH + 64], upper[MAX_PATH + 64], temporary[MAX_PATH + 64];
    return path_concat(marker, sizeof(marker), path, "\\.z23-research-profile") &&
           path_concat(upper, sizeof(upper), path, "\\.Z23-RESEARCH-PROFILE") &&
           path_concat(temporary, sizeof(temporary), path, "\\rename-marker") &&
           fixture_identity(path, profile) && MoveFileA(marker, temporary) && MoveFileA(temporary, upper) &&
           !fixture_identity(path, profile) && DeleteFileA(upper) && RemoveDirectoryA(path);
}

static bool research_identity_cases(const char *root)
{
    char profile[MAX_PATH], foreign[MAX_PATH];
    const struct chain_research_descriptor *release = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD_RELEASE2);
    const struct chain_research_descriptor *other = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    return path_concat(profile, sizeof(profile), root, "\\identity") &&
           path_concat(foreign, sizeof(foreign), profile, "\\foreign") &&
           platform_private_directory_create(profile) && CreateDirectoryA(foreign, NULL) &&
           !fixture_identity(profile, release) && RemoveDirectoryA(foreign) &&
           fixture_stage_identity(profile, release) && !fixture_identity(profile, other) &&
           fixture_reopen(profile, release, other) && fixture_reopen(profile, other, release) &&
           fixture_wrong_marker_spelling(profile, release);
}

static bool fixture_profile_root(char *root, size_t cap)
{
    /* TEMP may legitimately be writable by another local account. Exercise
     * the positive startup path beneath the qualified account profile. */
    char suffix[72];
    const char *home = getenv("USERPROFILE");
    int length = snprintf(suffix, sizeof(suffix), "\\z23-profile-fixture-%lu-%llu",
                          (unsigned long)GetCurrentProcessId(), (unsigned long long)GetTickCount64());
    return home && length > 0 && (size_t)length < sizeof(suffix) &&
           path_concat(root, cap, home, suffix) && platform_private_directory_create(root);
}

static bool unicode_profile_case(int argc, char **argv, bool explicit_parent, const char *parent)
{
    struct main_research_selection selection = {
        .profile = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD_RELEASE2),
        .selector_index = 1, .datadir_index = explicit_parent ? 2 : 0
    };
    char path[4096], canonical[4096], expected[4096];
    const char *suffix = explicit_parent ? "/ironwood-release2" : "/.zclassic-c23-ironwood-release2";
    if (!main_research_native_datadir(argc, argv, &selection) ||
        !platform_directory_canonical_real(parent, canonical, sizeof(canonical)) ||
        !path_concat(expected, sizeof(expected), canonical, suffix)) return false;
    bool ok = main_research_path(argc, argv, &selection, path, sizeof(path)) &&
              !strcmp(path + 9, expected) && main_research_bind_storage(path + 9, &selection);
    platform_directory_path_pin_close(&selection.pin);
    return ok;
}

static bool unicode_next_generation(void)
{
    wchar_t generation[2];
    if (GetEnvironmentVariableW(L"Z23_DATADIR_FIXTURE_GENERATION", generation, 2))
        return !wcscmp(generation, L"2");
    if (!SetEnvironmentVariableW(L"Z23_DATADIR_FIXTURE_GENERATION", L"2")) return false;
    HANDLE child = (HANDLE)os_proc_windows_start_self_original();
    if (!child) return false;
    DWORD code = 1;
    bool ok = WaitForSingleObject(child, 15000) == WAIT_OBJECT_0 &&
              GetExitCodeProcess(child, &code) && code == 0;
    CloseHandle(child);
    return ok;
}

static bool unicode_cli_input(int argc, char **argv, const char *expected)
{
    char *original = argv[2], *storage = NULL;
    char datadir[512];
    bool ok = !cli_windows_datadir_args(argc, argv, &storage) &&
              ArgvDataDir(argc, (const char *const *)argv, datadir, sizeof(datadir)) &&
              !strcmp(datadir, expected);
    argv[2] = original;
    free(storage);
    return ok;
}
static bool unicode_profile_child(int argc, char **argv)
{
    struct main_research_selection selection = { .datadir_index = 2 };
    if (!main_research_native_datadir(argc, argv, &selection) ||
        !strstr(selection.original_datadir_arg, "\xe6\x9d\x8e Jos\xc3\xa9")) return false;
    const char *parent = selection.original_datadir_arg + strlen("--datadir=");
    wchar_t wide[32768];
    if (!unicode_cli_input(argc, argv, parent) || !platform_windows_wide_path(parent, wide) ||
        !unicode_profile_case(argc, argv, true, parent))
        return false;
    if (!SetEnvironmentVariableW(L"USERPROFILE", wide + 4) ||
        !SetEnvironmentVariableW(L"HOME", NULL) ||
        !unicode_profile_case(argc, argv, false, parent)) return false;
    return SetEnvironmentVariableW(L"HOME", wide + 4) &&
           SetEnvironmentVariableW(L"USERPROFILE", L"Z:\\missing-fixture") &&
           unicode_profile_case(argc, argv, false, parent) && unicode_next_generation();
}

static bool unicode_profile_remove(const char *parent)
{
    wchar_t wide[32768];
    static const char *const children[] = { "\\ironwood-release2", "\\.zclassic-c23-ironwood-release2" };
    for (size_t i = 0; i < 2; ++i) {
        char child[4096], marker[4096];
        if (!path_concat(child, sizeof(child), parent, children[i]) ||
            !path_concat(marker, sizeof(marker), child, "\\.z23-research-profile") ||
            !platform_windows_wide_path(marker, wide) || !DeleteFileW(wide) ||
            !platform_windows_wide_path(child, wide) || !RemoveDirectoryW(wide)) return false;
    }
    return platform_windows_wide_path(parent, wide) && RemoveDirectoryW(wide);
}

static bool unicode_profile_run(const char *root)
{
    wchar_t image[32768], wide[32768], option[32768];
    char parent[4096];
    DWORD length = GetModuleFileNameW(NULL, image, 32768);
    if (!length || length >= 32768 ||
        !path_concat(parent, sizeof(parent), root, "\\\xe6\x9d\x8e Jos\xc3\xa9") ||
        !platform_private_directory_create(parent) || !platform_windows_wide_path(parent, wide) ||
        swprintf(option, 32768, L"\"--datadir=%ls\"", wide + 4) <= 0) return false;
    const wchar_t *args[] = { L"datadir_privacy", L"--unicode-profile-child", option, NULL };
    if (_wspawnv(_P_WAIT, image, args) != 0) return false;
    return unicode_profile_remove(parent);
}

static bool fixture_pins_survive_binding(char *option, const char *parent,
                                        const char *renamed, char *selected, size_t capacity)
{
    char *argv[] = {"z23", "-testnet-profile=ironwood-testnet", option};
    struct main_research_selection selection = {
        .profile = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD_RELEASE2),
        .selector_index = 1, .datadir_index = 2
    };
    bool prepared = main_research_path(3, argv, &selection, selected, capacity);
    bool parent_pinned = prepared && selection.directory_missing && !MoveFileA(parent, renamed);
    bool untouched = parent_pinned && GetFileAttributesA(selected + 9) == INVALID_FILE_ATTRIBUTES;
    bool bound = untouched && main_research_bind_storage(selected + 9, &selection);
    bool ok = bound && !MoveFileA(selected + 9, renamed);
    if (!ok) fprintf(stderr, "research binding fixture: prepare=%d parent=%d untouched=%d bind=%d pin=%d\n",
                     prepared, parent_pinned, untouched, bound, ok);
    platform_directory_path_pin_close(&selection.pin);
    return ok;
}

static bool research_path_binding(void)
{
    char root[MAX_PATH], parent[MAX_PATH], renamed[MAX_PATH], option[MAX_PATH + 10], selected[MAX_PATH + 64];
    return fixture_profile_root(root, sizeof(root)) &&
           path_concat(parent, sizeof(parent), root, "\\selected-parent") &&
           path_concat(renamed, sizeof(renamed), root, "\\renamed") &&
           path_concat(option, sizeof(option), "-datadir=", parent) &&
           platform_private_directory_create(parent) &&
           fixture_pins_survive_binding(option, parent, renamed, selected, sizeof(selected)) &&
           unicode_profile_run(root) && fixture_remove_profile(selected + 9) &&
           RemoveDirectoryA(parent) && RemoveDirectoryA(root);
}

static bool research_concurrent_first_start(void)
{
    char root[MAX_PATH], option[MAX_PATH + 10], selected[MAX_PATH + 64];
    if (!fixture_profile_root(root, sizeof(root)) ||
        !path_concat(option, sizeof(option), "-datadir=", root)) return false;
    char *argv[] = {"z23", "-testnet-profile=ironwood-testnet", option};
    struct main_research_selection first = {
        .profile = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD_RELEASE2),
        .datadir_index = 2, .selector_index = 1
    };
    /* Another node completed initialization after our config lookup. Its
     * marker is valid, but we must restart and read its configuration. */
    bool ok = main_research_path(3, argv, &first, selected, sizeof(selected)) &&
              first.directory_missing && fixture_identity(selected + 9, first.profile) &&
              !main_research_bind_storage(selected + 9, &first);
    platform_directory_path_pin_close(&first.pin);
    return ok && fixture_remove_profile(selected + 9) && RemoveDirectoryA(root);
}

static int verify_profile_startup(const char *root)
{
    if (!research_identity_cases(root))
        return fail("research profile identity initialization, refusal or recovery failed");
    if (!research_path_binding())
        return fail("research startup lost its directory between selection and binding");
    if (!research_concurrent_first_start())
        return fail("research startup accepted a child that appeared after checking for its config");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "--unicode-profile-child"))
        return unicode_profile_child(argc, argv) ? 0 : fail("Unicode research input");
    char root[MAX_PATH], permissive[MAX_PATH];
    char private_path[MAX_PATH], network[MAX_PATH];
    if (!create_datadir_fixture(root, permissive, private_path, network))
        return fail("fixture creation failed");

    SelectBaseParams(CHAIN_TESTNET);
    if (!CreateDirectoryA(permissive, NULL) || SetDataDir(permissive))
        return fail("SetDataDir accepted an inherited broad ACL");
    if (!platform_private_directory_create(private_path)) {
        RemoveDirectoryA(permissive);
        RemoveDirectoryA(root);
        fputs("datadir_privacy_acceptance: REFUSE: runtime cannot prove "
              "native SID/DACL semantics\n", stderr);
        return 77;
    }
    if (!platform_private_directory_ensure(private_path))
        return fail("private fixture revalidation failed");
    if (!SetDataDir(private_path))
        return fail("SetDataDir refused a private directory");

    if (!research_directory_matches(CHAIN_RESEARCH_IRONWOOD, root) ||
        !research_directory_matches(CHAIN_RESEARCH_IRONWOOD_RELEASE2, root))
        return fail("selected research directory changed when resolved for the network");
    if (verify_profile_startup(root)) return 1;
    chain_params_select(CHAIN_MAIN);
    SetDataDir("");
    ClearDataDirCache();
    if (!remove_datadir_fixture(network, private_path, permissive, root))
        return fail("fixture cleanup failed");
    puts("datadir_privacy_acceptance: PASS");
    return 0;
}
#else
typedef int datadir_privacy_windows_acceptance_not_built;
#endif
