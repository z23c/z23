/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: bounded public contrib bundle admission helpers. */
#ifndef ZCL_NATIVE_DEV_INTAKE_CONTRIB_H
#define ZCL_NATIVE_DEV_INTAKE_CONTRIB_H

#include <stdbool.h>
#include <stddef.h>

struct zcl_dev_intake_contrib_meta {
    char grant[65];
    char contributor[65];
    char sha256[65];
    size_t size;
    bool has_size;
    bool required;
};

struct zcl_dev_intake_contrib_result {
    char sha256[65];
    char contributor[65];
    size_t size;
};

/* Return NULL on success or a static intake refusal reason. */
const char *zcl_dev_intake_contrib_parse(
    const char *receipt, bool volunteer,
    struct zcl_dev_intake_contrib_meta *meta);

/* Decode, verify and privately publish one inline bundle. No file is created
 * before Base64, coordinates and any required license grant have passed. */
const char *zcl_dev_intake_contrib_stage(
    const char *bundle_dir, const char *text,
    const struct zcl_dev_intake_contrib_meta *meta,
    const char *grant_raw, size_t grant_len,
    char *destination, size_t destination_cap,
    struct zcl_dev_intake_contrib_result *result);

/* The extra pre-build policy for an unallowlisted public volunteer. */
bool zcl_dev_intake_contrib_restricted(const char *path);

#endif
