/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Resolve and verify portable contributor license receipts. */
#ifndef ZCL_NATIVE_FLEET_CONTRIB_H
#define ZCL_NATIVE_FLEET_CONTRIB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZCL_CONTRIB_APACHE2_PLEDGE \
    "I certify (DCO 1.1) that I authored my contributions to Z23 or have " \
    "the legal right to submit them under Apache License 2.0 with no " \
    "proprietary or incompatible copyleft code. I grant a perpetual, " \
    "worldwide, non-exclusive, no-charge, royalty-free, irrevocable " \
    "copyright and patent license under Apache License 2.0 (LICENSE " \
    "Sections 2, 3, and 5) so Z23 stays open source and free with " \
    "attribution to me."

enum { ZCL_CONTRIB_GRANT_JSON_MAX = 17408 };

struct zcl_contrib_grant {
    char name[97];
    char email[129];
    char pubkey[65];
    int64_t agreed_at_unix;
    char grant_text_sha256[65];
    char grant_sha256[65];
    char sig_sha256[65];
};

/* Returns NULL on success and a static GRANT_* code on refusal.
 * Optional out is filled only on success. The embedded key is self-asserted. */
const char *zcl_contrib_grant_verify_json(const char *raw, size_t len,
                                         struct zcl_contrib_grant *out);

/* Read and verify one file snapshot. On success, optional len receives the
 * length of the verified bytes in raw (capacity ZCL_CONTRIB_GRANT_JSON_MAX).
 * raw may be NULL when only the decoded grant is needed. */
const char *zcl_contrib_grant_read(const char *path, struct zcl_contrib_grant *out,
                                  char *raw, size_t *len);

/* Resolve the default receipt path without creating any directory. */
bool zcl_contrib_grant_default_path(char *out, size_t cap);

bool zcl_contrib_grant_auto_accept_enabled(bool explicit_flag);

/* Reuse the verified default receipt or create it after opt-in. NULL
 * attribution arguments use environment and Git defaults. Returns NULL on
 * success or a static error code. Both output arguments are optional. */
const char *zcl_contrib_grant_ensure_auto(bool explicit_flag, const char *name,
                                          const char *email, struct zcl_contrib_grant *out,
                                          bool *auto_created);

struct json_value;
struct zcl_command_reply;
bool zcl_contrib_board_call(struct zcl_command_reply *reply,
                            struct json_value *input, struct json_value *body);

#endif
