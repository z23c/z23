/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Read the existing store release cursor without recovery or writes. */
#include "package_store_priv.h"
#include "platform/file_metadata.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "vcs/package_accept.h"

#include <stdio.h>

static bool observer_chain_valid(const char *root)
{
    char marker[STORE_PATH_MAX];
    int n = snprintf(marker, sizeof(marker), "%s/chain-binding.v1", root);
    if (n <= 0 || (size_t)n >= sizeof(marker)) return false;
    struct platform_file_metadata metadata;
    if (platform_file_metadata_read(marker, &metadata) == PLATFORM_FILE_METADATA_MISSING)
        return true;
    struct vcs_package_store identity = {0};
    (void)snprintf(identity.root, sizeof(identity.root), "%s", root);
    return store_chain_matches(&identity);
}

static enum vcs_package_publisher_observe_result observer_read(
    const char *root, const uint8_t publisher[33], bool *found,
    uint64_t *sequence, uint8_t release_id[32])
{
    if (!observer_chain_valid(root)) return VCS_PACKAGE_PUBLISHER_UNAVAILABLE;
    struct vcs_package_accept *projection = store_readonly_release_projection(root);
    if (!projection) return VCS_PACKAGE_PUBLISHER_UNAVAILABLE;
    *found = vcs_package_accept_lookup(projection, publisher, sequence, release_id);
    vcs_package_accept_free(projection);
    return VCS_PACKAGE_PUBLISHER_OBSERVED;
}

enum vcs_package_publisher_observe_result vcs_package_store_observe_publisher(
    const char *datadir, const uint8_t publisher[33], bool *found,
    uint64_t *sequence, uint8_t release_id[32])
{
    if (!datadir || !publisher || !found || !sequence || !release_id)
        return VCS_PACKAGE_PUBLISHER_UNAVAILABLE;
    char root[STORE_PATH_MAX], lock_path[STORE_PATH_MAX];
    int n = snprintf(root, sizeof(root), "%s/zcode", datadir);
    if (n <= 0 || (size_t)n >= sizeof(root)) return VCS_PACKAGE_PUBLISHER_UNAVAILABLE;
    n = snprintf(lock_path, sizeof(lock_path), "%s/store-process.lock", root);
    if (n <= 0 || (size_t)n >= sizeof(lock_path)) return VCS_PACKAGE_PUBLISHER_UNAVAILABLE;
    uintptr_t dir;
    if (!platform_private_directory_open_validated_traverse(root, &dir))
        return VCS_PACKAGE_PUBLISHER_UNAVAILABLE;
    struct platform_private_file lock;
    platform_private_file_init(&lock);
    enum platform_observation_result observed = platform_private_file_observe(lock_path, &lock);
    enum vcs_package_publisher_observe_result result = VCS_PACKAGE_PUBLISHER_UNAVAILABLE;
    if (observed == PLATFORM_OBSERVATION_OK)
        result = observer_read(root, publisher, found, sequence, release_id);
    else if (observed == PLATFORM_OBSERVATION_BUSY)
        result = VCS_PACKAGE_PUBLISHER_BUSY;
    platform_private_file_close(&lock);
    platform_private_directory_close(dir);
    return result;
}
