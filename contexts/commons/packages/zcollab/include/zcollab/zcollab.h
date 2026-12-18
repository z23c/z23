/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCOLLAB_H
#define ZCOLLAB_H

#include <stddef.h>
#include <stdint.h>

enum { ZCOL_CAPACITY = 32, ZCOL_KEY_MAX = 95, ZCOL_VALUE_MAX = 64 };

typedef struct zcol_value {
    bool present;
    uint8_t type, size;
    uint8_t bytes[ZCOL_VALUE_MAX];
} zcol_value;

typedef struct zcol_entry {
    char key[ZCOL_KEY_MAX + 1];
    zcol_value value;
} zcol_entry;

typedef struct zcol_doc {
    uint64_t version;
    size_t count;
    zcol_entry entries[ZCOL_CAPACITY];
} zcol_doc;

typedef struct zcol_draft {
    uint64_t base_version, base_digest;
    size_t count;
    zcol_entry edits[ZCOL_CAPACITY]; /* absent value means DELETE */
} zcol_draft;

typedef enum zcol_kind {
    ZCOL_MODIFY_MODIFY, ZCOL_MODIFY_DELETE, ZCOL_DELETE_MODIFY
} zcol_kind;

typedef struct zcol_conflict {
    char key[ZCOL_KEY_MAX + 1];
    zcol_kind kind;
    zcol_value base, ours, theirs;
} zcol_conflict;

typedef enum zcol_policy {
    ZCOL_POLICY_FAIL_ON_CONFLICT, ZCOL_POLICY_PREFER_OURS, ZCOL_POLICY_PREFER_THEIRS
} zcol_policy;

typedef enum zcol_status {
    ZCOL_OK, ZCOL_INVALID, ZCOL_STALE, ZCOL_CONFLICT, ZCOL_FULL, ZCOL_VERSION_LIMIT
} zcol_status;

typedef struct zcol_report {
    zcol_status status;
    uint64_t version, digest;
    size_t changes, conflicts, recorded;
    const zcol_conflict *items;
} zcol_report;

/* Start with zcol_doc doc = {0}. Treat initialized fields as read-only. */
uint64_t zcol_digest(const zcol_doc *doc);
const zcol_value *zcol_get(const zcol_doc *doc, const char *key);
bool zcol_fork(zcol_draft *draft, const zcol_doc *base);
bool zcol_set(zcol_draft *draft, const char *key, uint8_t type,
              const void *bytes, size_t size);
bool zcol_delete(zcol_draft *draft, const char *key);

/* Output may alias base. Keep conflict storage alive for the report. */
zcol_status zcol_merge(const zcol_doc *base, const zcol_draft *ours,
                       const zcol_draft *theirs, zcol_policy policy,
                       zcol_doc *out, zcol_conflict *items, size_t capacity,
                       zcol_report *report);
/* Returns bytes required excluding NUL. Short buffers receive an empty string. */
size_t zcol_report_json(const zcol_report *report, char *out, size_t capacity);

#endif
