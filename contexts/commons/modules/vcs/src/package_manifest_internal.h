/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Private manifest construction for package preparation. */
#ifndef ZCL_VCS_PACKAGE_MANIFEST_INTERNAL_H
#define ZCL_VCS_PACKAGE_MANIFEST_INTERNAL_H

#include "vcs/package_manifest.h"

/* One zero-initialized builder per walk or selection. Only prepare_manifest_add
 * may change it until the caller takes or frees the completed manifest. */
struct prepare_manifest {
    struct vcs_package_manifest manifest;
    uint64_t bytes;
    uint64_t chunks;
};

bool prepare_manifest_add(struct prepare_manifest *builder, const char *path,
                          uint32_t mode, uint64_t size,
                          const uint8_t *chunk_hashes, uint32_t chunk_count);

#endif /* ZCL_VCS_PACKAGE_MANIFEST_INTERNAL_H */
