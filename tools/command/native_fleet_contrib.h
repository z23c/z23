/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Resolve and verify portable contributor license receipts. */
#ifndef ZCL_NATIVE_FLEET_CONTRIB_H
#define ZCL_NATIVE_FLEET_CONTRIB_H

#include "json/json.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ZCL_CONTRIB_APACHE2_PLEDGE \
    "I certify (DCO 1.1) that I authored my contributions to Z23 or have " \
    "the legal right to submit them under Apache License 2.0 with no " \
    "proprietary or incompatible copyleft code. I grant a perpetual, " \
    "worldwide, non-exclusive, no-charge, royalty-free, irrevocable " \
    "copyright and patent license under Apache License 2.0 (LICENSE " \
    "Sections 2, 3, and 5) so Z23 stays open source and free with " \
    "attribution to me."

enum { ZCL_CONTRIB_GRANT_JSON_MAX = 17408, ZCL_CONTRIB_GITHUB_MAX = 39 };

struct zcl_contrib_grant {
    char name[97];
    char email[129];
    char github[40];
    char pubkey[65];
    int64_t agreed_at_unix;
    char grant_text_sha256[65];
    char grant_sha256[65];
    char sig_sha256[65];
};

/* A bare GitHub handle: 1 to ZCL_CONTRIB_GITHUB_MAX ASCII letters, digits
 * or hyphens, never leading, trailing or doubled. */
static inline bool zcl_contrib_github_valid(const char *handle)
{
    size_t len = 0;
    while (handle[len]) {
        char c = handle[len++];
        bool plain = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    (c >= '0' && c <= '9');
        if (plain) continue;
        if (c != '-' || len == 1 || !handle[len] || handle[len] == '-')
            return false;
    }
    return len >= 1 && len <= ZCL_CONTRIB_GITHUB_MAX;
}

/* Resolve one optional github input node: a leading '@' is stripped, an
 * empty value clears the handle and any other value must be valid. A NULL
 * node is an absent key. Returns NULL or a static refusal code. */
static inline const char *zcl_contrib_github_resolve(
    const struct json_value *value, char out[40], bool *given)
{
    const char *handle = json_get_str(value);
    *given = value != NULL;
    out[0] = '\0';
    if (!value) return NULL;
    if (value->type != JSON_STR) return "BAD_GITHUB";
    if (handle[0] == '@') ++handle;
    if (handle[0] && !zcl_contrib_github_valid(handle)) return "BAD_GITHUB";
    if (handle[0]) memcpy(out, handle, strlen(handle) + 1);
    return NULL;
}

/* The optional github member of a receipt: when present it must be a valid
 * bare handle string and the only allowed thirteenth member. Copies the
 * verified handle into the grant; reports a malformed member shape. */
static inline bool zcl_contrib_receipt_github(const struct json_value *receipt,
                                              struct zcl_contrib_grant *grant)
{
    const struct json_value *github = json_get(receipt, "github");
    const char *handle = json_get_str(github);
    if (json_size(receipt) != (github ? 13 : 12)) return false;
    if (github && (github->type != JSON_STR || !zcl_contrib_github_valid(handle)))
        return false;
    if (github) memcpy(grant->github, handle, strlen(handle) + 1);
    return true;
}

/* One copy-paste credit line for the contrib handoff: the verified name,
 * email and GitHub handle for the maintainer's Co-authored-by trailer.
 * Empty when the grant carries neither email nor handle. */
static inline void zcl_contrib_grant_credit(char *out, size_t cap,
                                            const struct zcl_contrib_grant *grant)
{
    out[0] = '\0';
    if (grant->email[0] && grant->github[0])
        (void)snprintf(out, cap, "%s <%s> (github: @%s)",
                       grant->name, grant->email, grant->github);
    else if (grant->email[0])
        (void)snprintf(out, cap, "%s <%s>", grant->name, grant->email);
    else if (grant->github[0])
        (void)snprintf(out, cap, "%s (github: @%s)", grant->name, grant->github);
}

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
