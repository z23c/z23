/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: landing width storage and speculative proof assignment interface. */
#ifndef ZCL_DEV_LAND_SPEC_RUNNER_H
#define ZCL_DEV_LAND_SPEC_RUNNER_H

#include <stdbool.h>
#include <stddef.h>

struct json_value;

bool dl_spec_width_store(const char *land, size_t width);
size_t dl_spec_width_load(const char *land);
size_t dl_train_width_parse(const char *text);
bool dl_spec_remote_plan(const struct json_value *pins,
                         const struct json_value *bundle, const char *local,
                         const char *base, const char *tree,
                         struct json_value *out);

#endif
