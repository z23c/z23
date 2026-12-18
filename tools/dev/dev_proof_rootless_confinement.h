/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Declare the child-only proof confinement policy and entry points. */
#ifndef ZCL_DEV_PROOF_ROOTLESS_CONFINEMENT_H
#define ZCL_DEV_PROOF_ROOTLESS_CONFINEMENT_H

#include <stdbool.h>
#include <stddef.h>

enum zcl_dev_proof_rootless_backend {
    ZCL_DEV_PROOF_ROOTLESS_NONE = 0,
    ZCL_DEV_PROOF_ROOTLESS_LANDLOCK = 1,
    ZCL_DEV_PROOF_ROOTLESS_SEATBELT = 2,
};

struct zcl_dev_proof_rootless_policy {
    const char *scratch_rw_dir;
    const char *const *ro_dirs;
    size_t ro_count;
    bool allow_exec;
    const char *extra_rw_dir; /* Optional second private scratch directory. */
    const char *const *additional_rw_dirs;
    size_t additional_rw_count;
    /* Read/execute source tree with separately granted writable descendants. */
    const char *worktree_ro_dir;
    /* The last ro_data_count entries in ro_dirs may be regular files and
     * carry read access only. */
    size_t ro_data_count;
    bool isolate_git_config;
};

enum zcl_dev_proof_rootless_backend zcl_dev_proof_rootless_backend(void);
const char *zcl_dev_proof_rootless_backend_name(enum zcl_dev_proof_rootless_backend b);

/* Exercise the kernel in a disposable child without changing caller policy. */
bool zcl_dev_proof_rootless_available(void);

/* One-way. Call in a freshly forked, single-threaded child with only the
 * intended descriptors and mappings inherited. Use disjoint, trusted grant
 * trees with stable mount topology and no RW aliases of protected files.
 * Seatbelt also requires stable canonical pathnames. On false, report why
 * and exit the child immediately. Setup may have partially restricted it. */
bool zcl_dev_proof_rootless_confine_child(
    const struct zcl_dev_proof_rootless_policy *policy, char *why, size_t why_cap);

#endif
