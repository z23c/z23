/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: directory barriers for one verified source import. */

#ifndef ZCL_VCS_OBJECT_IMPORT_INTERNAL_H
#define ZCL_VCS_OBJECT_IMPORT_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Only exact hits can defer their directory barriers. Keep this on the
 * importing stack and finish it before publishing the tree or success. */
struct vcs_object_import {
    const char *workspace;
    bool pending[256];
};

bool vcs_object_import_blob(struct vcs_object_import *batch,
                            const uint8_t *bytes, size_t len,
                            const uint8_t expected[32],
                            bool *reused, bool *repaired);
bool vcs_object_import_finish(const struct vcs_object_import *batch);

#endif
