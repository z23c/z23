/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Strict, allocation-free SemVer 2.0 parsing and range evaluation.
 */
#ifndef ZCL_UTIL_SEMVER_H
#define ZCL_UTIL_SEMVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZCL_SEMVER_PRE_MAX 64u
#define ZCL_SEMVER_BUILD_MAX 64u

struct zcl_semver {
    uint32_t major, minor, patch;
    char prerelease[ZCL_SEMVER_PRE_MAX];
    char build[ZCL_SEMVER_BUILD_MAX];
};

/* Failure clears *out when non-NULL. Metadata arrays include the terminator. */
bool zcl_semver_parse(const char *str, struct zcl_semver *out);
/* Inputs must be valid versions. Returns -1, 0 or 1; build is ignored. */
int zcl_semver_compare(const struct zcl_semver *a, const struct zcl_semver *b);
/* Validates bounded metadata and reports bytes excluding NUL. Failure sets
 * *out_len to zero when supplied and empties out when capacity permits. */
bool zcl_semver_format(const struct zcl_semver *v, char *out, size_t cap,
                       size_t *out_len);
/* Comma-separated AND clauses, trimmed only of SP/HTAB. Bare, =, ==, >,
 * >=, <, <=, ^ and ~ require full strict targets. Every clause is validated,
 * even after a mismatch. Caret increments the first nonzero core component
 * (patch for 0.0.x); tilde increments minor. Overflow is invalid.
 * A prerelease candidate is eligible per clause only when its target has a
 * prerelease with the same core, or an exact operator matches precedence.
 * Invalid expressions return false and clear *out_match. */
bool zcl_semver_satisfies(const struct zcl_semver *v, const char *expr,
                          bool *out_match);

#endif /* ZCL_UTIL_SEMVER_H */
