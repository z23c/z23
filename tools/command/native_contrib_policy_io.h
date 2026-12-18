/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: private policy.json read and 0600 replace, plus reply fields. */
#ifndef ZCL_NATIVE_CONTRIB_POLICY_IO_H
#define ZCL_NATIVE_CONTRIB_POLICY_IO_H

#include "native_contrib_policy_sim.h"

#include "kernel/command_registry.h"

#include <stddef.h>
#include <string.h>

static inline void zcl_contrib_policy_tok(char *tok, size_t cap, const char *text)
{
    size_t n;
    if (!tok || cap == 0) return;
    n = text ? strlen(text) : 0;
    if (n >= cap) n = cap - 1;
    if (n) memcpy(tok, text, n);
    tok[n] = '\0';
}

/* 0 on success. Failures write a short token into tok. */
int zcl_contrib_policy_resolve_dir(const char *state_dir, char *dst, size_t cap,
                                   char *tok, size_t tcap);
int zcl_contrib_policy_dir_gate(const char *dir, int allow_absent,
                                char *tok, size_t cap);
int zcl_contrib_policy_load(const char *dir, struct zcl_contrib_policy_doc *doc,
                            int *absent, char *tok, size_t cap);
int zcl_contrib_policy_store(const char *dir,
                             const struct zcl_contrib_policy_doc *doc,
                             char *tok, size_t cap);
int zcl_contrib_policy_read(const char *path, char *buf, size_t cap, size_t *n);

int zcl_contrib_policy_emit(struct zcl_command_reply *reply, const char *action,
                            const char *source, int dry, int wrote,
                            const struct zcl_contrib_policy_doc *doc,
                            const char *summary);
int zcl_contrib_policy_emit_cards(struct json_value *data,
                                  const struct zcl_contrib_policy_pick *picks,
                                  size_t n);

#endif
