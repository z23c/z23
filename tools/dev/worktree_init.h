/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Bootstrap one lane worktree from its canonical checkout. */

#ifndef ZCL_WORKTREE_INIT_H
#define ZCL_WORKTREE_INIT_H

#include <stddef.h>

/* Copy vendor archives and headers from the checkout that owns this
 * worktree's git common dir, arm this worktree's hooks, and require the
 * link prerequisites. 0 when the report ends with "done". 1 when a vendor
 * or prerequisite check fails. The make install-hooks status otherwise. */
int zcl_worktree_init(const char *worktree);

/* Configure a standalone package lane at the worktree root. Includes
 * zcontract when tracked in HEAD, and populates a fresh --no-checkout lane.
 * Returns 0 on success, nonzero on invalid input or a Git failure. */
int worktree_init_apply_sparse_packages(const char *worktree,
                                        const char *const *pkgs, size_t count);

#endif
