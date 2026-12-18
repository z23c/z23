/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: in-process harvest source for the feeder command. */
#ifndef ZCL_NATIVE_DEV_CONTRIB_FEEDER_HARVEST_H
#define ZCL_NATIVE_DEV_CONTRIB_FEEDER_HARVEST_H

#include <stddef.h>

struct zcl_command_reply;

/* Scans repo with the contrib harvest scanner, projects the cards onto the
 * feeder's card keys, and returns a reply-owned NUL-terminated
 * zcl.contrib_backlog.v1 buffer in *len. *count receives the harvested card
 * count. max_cards is 1..64. repo is validated with the exact
 * dev.fleet.contrib.harvest path-safety checks first. Returns NULL with why
 * set (bad_harvest, no_memory, harvest_too_large) and nothing written. */
char *zcl_dev_contrib_feeder_harvest_text(struct zcl_command_reply *reply,
                                          const char *repo, int max_cards,
                                          size_t *len, int *count,
                                          const char **why);

#endif
