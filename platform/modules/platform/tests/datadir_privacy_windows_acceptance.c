/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Windows acceptance for the node datadir's owner-private boundary. */
#include "chain/chainparams.h"
#include "platform/private_directory.h"
#include "util/util.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <stdio.h>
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

int main(void)
{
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
