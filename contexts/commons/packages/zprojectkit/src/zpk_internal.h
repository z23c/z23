/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPK_INTERNAL_H
#define ZPK_INTERNAL_H

#include "zprojectkit/zprojectkit.h"
#include "zcontract/zcontract.h"

#define ZPK_STATE_VALUE UINT32_C(0x5a504b31)
#define ZPK_FORMAT_VERSION UINT32_C(1)
#define ZPK_TARGET_MASK (ZPK_TARGET_DESKTOP_64 | ZPK_TARGET_MOBILE_64 | \
                         ZPK_TARGET_HEADLESS_64)

typedef struct zpk_stream {
    uint8_t *bytes;
    size_t capacity;
    size_t size;
    bool measure;
    struct zcontract_digest *digest;
} zpk_stream;

size_t zpk_text_length(const char *text, size_t capacity);
bool zpk_text_valid(const char *text, size_t capacity, bool allow_empty);
bool zpk_name_valid(const char *name);
bool zpk_path_valid(const char *path);
bool zpk_hash_present(const uint8_t hash[ZPK_HASH_BYTES]);
bool zpk_overlap(const void *a, size_t a_size, const void *b, size_t b_size);
bool zpk_project_valid(const zpk_project *project);
bool zpk_descriptor_valid(const zpk_descriptor *descriptor);
bool zpk_dependency_valid(const zpk_dependency *dependency);
bool zpk_asset_shape_valid(const zpk_asset *asset);
bool zpk_module_valid(const zpk_module *module);

bool zpk_stream_write(zpk_stream *stream, const void *bytes, size_t size);
bool zpk_stream_u32(zpk_stream *stream, uint32_t value);
bool zpk_stream_u64(zpk_stream *stream, uint64_t value);
bool zpk_stream_text(zpk_stream *stream, const char *text, size_t length);

void zpk_sort_dependencies(const zpk_project *project, uint32_t *indices);
void zpk_sort_edges(const zpk_project *project, uint32_t *indices);
void zpk_sort_assets(const zpk_project *project, uint32_t *indices);
void zpk_sort_modules(const zpk_project *project, uint32_t *indices);
void zpk_sort_export_entries(zpk_export_entry *entries, size_t count);

bool zpk_emit_lockfile(const zpk_project *project, zpk_stream *stream);
bool zpk_emit_provenance(const zpk_project *project, zpk_stream *stream);
bool zpk_emit_export(const zpk_project *project, const zpk_export_entry *entries,
                     size_t entry_count, zpk_stream *stream);

zpk_status zpk_dependency_audit(const zpk_project *project, zpk_audit_report *out);
int zpk_find_dependency(const zpk_project *project, const char *name);
bool zpk_same_pin(const zpk_dependency *a, const zpk_dependency *b);
zpk_status zpk_project_ready(zpk_project *project, const void *input, size_t size);
uint64_t zpk_state_digest(const zpk_project *project);
zpk_status zpk_violation_status(zpk_audit_report *out, zpk_violation_code code,
                                uint32_t index, uint32_t related, const char *subject,
                                size_t subject_capacity);

#endif
