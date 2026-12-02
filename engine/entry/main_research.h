/* purpose: Select and authenticate research profile datadirs. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_ENTRY_MAIN_RESEARCH_H
#define ZCL_ENTRY_MAIN_RESEARCH_H

#include "chain/chainparams.h"
#if defined(_WIN32)
#include "platform/directory_transaction.h"
#endif
#include <stdbool.h>
#include <stddef.h>

/* Resolve research storage before config lookup or dispatch. */
struct main_research_selection {
    const struct chain_research_descriptor *profile;
    int selector_index;
    int datadir_index;
    bool directory_missing;
#if defined(_WIN32)
    /* Original Windows -datadir in UTF-8, before deriving the selected child. */
    char original_datadir_arg[4096];
    struct platform_directory_path_pin pin;
#endif
};

bool main_research_path(int argc, char **argv,
    struct main_research_selection *selection, char *arg, size_t capacity);
bool main_research_unselected_ok(int argc, char **argv);
#if defined(_WIN32)
bool main_research_native_datadir(int argc, char **argv, struct main_research_selection *selection);
bool main_research_parsed_dir_ok(const struct main_research_selection *selection,
                                 const char *selected_path);
bool main_research_identity_in(struct platform_directory_transaction *directory,
    const struct chain_research_descriptor *profile);
#else
bool main_research_identity(const char *path,
    const struct chain_research_descriptor *profile);
#endif
bool main_research_bind_storage(const char *path, struct main_research_selection *selection);

#endif
