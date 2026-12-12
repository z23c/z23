/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: private seam between the watcher shell (devloop_watch.c) and its
 * pure edit-classification core (devloop_watch_classify.c). Only those two
 * files and the HOT_FORK story adapter devloop_watch_classification_core_v1
 * include it. */
#ifndef ZCL_TOOLS_DEV_DEVLOOP_WATCH_CLASSIFY_H
#define ZCL_TOOLS_DEV_DEVLOOP_WATCH_CLASSIFY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* True when `path` names a C translation unit (ends in lowercase ".c"). */
bool zcl_devloop_watch_c_source(const char *path);

/* Require canonical, repository-relative C paths outside the sealed core. */
bool zcl_devloop_watch_epoch_all_c(const char *const *paths,
                                   size_t path_count);

/* Supplement the planner filter for config inputs and embedded editor suffixes. */
bool zcl_devloop_watch_input(const char *path, bool planned);

/* A queued mutation fences the foreground even before hashing succeeds. */
bool zcl_devloop_watch_result_current(uint64_t running, uint64_t latest,
                                      bool queued);

/* Yield the active cycle when a newer edit, exact commit, or request hint
 * has arrived. The watcher observes these inputs; this core only decides. */
bool zcl_devloop_watch_should_yield(bool changed, bool commit_preempts,
                                    bool request_hint_changed);

/* Writes the shared two-level component ("tools/dev") of `files` to `out`,
 * "mixed" when they differ, or the bare name of a root-level file. */
void zcl_devloop_watch_component_for_files(const char *const *files,
                                           size_t count, char out[128]);

#if defined(ZCL_TESTING) && !defined(_WIN32)
bool zcl_devloop_watch_generation_selftest(const char *root);
#endif

#endif /* ZCL_TOOLS_DEV_DEVLOOP_WATCH_CLASSIFY_H */
