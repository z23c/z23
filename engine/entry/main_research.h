/* purpose: Select and authenticate research profile datadirs. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_ENTRY_MAIN_RESEARCH_H
#define ZCL_ENTRY_MAIN_RESEARCH_H

#include "chain/chainparams.h"
#include <stdbool.h>
#include <stddef.h>

/* Resolve research storage before config lookup or dispatch. */
struct main_research_selection {
    const struct chain_research_descriptor *profile;
    int selector_index;
    int datadir_index;
};

bool main_research_path(int argc, char **argv,
    const struct main_research_selection *selection, char *arg, size_t capacity);
bool main_research_unselected_ok(int argc, char **argv);
#if defined(_WIN32)
bool main_research_parsed_dir_ok(const struct main_research_selection *selection);
#else
bool main_research_identity(const char *path,
    const struct chain_research_descriptor *profile);
#endif

#endif
