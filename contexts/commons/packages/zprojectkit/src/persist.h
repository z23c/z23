/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPK_PERSIST_H
#define ZPK_PERSIST_H

#include "zpk_internal.h"

enum {
    ZPK_RECORD_DESCRIPTOR = 1,
    ZPK_RECORD_DEPENDENCY = 2,
    ZPK_RECORD_EDGE = 3,
    ZPK_RECORD_ASSET = 4,
    ZPK_RECORD_MODULE = 5
};

typedef struct zpk_record_header {
    uint64_t kind;
    uint64_t index;
    uint64_t total;
    uint64_t state_digest;
} zpk_record_header;

bool zpk_put_u64(zpers_record *record, uint32_t key, uint64_t value);
bool zpk_put_bytes(zpers_record *record, uint32_t key, const void *bytes, size_t size);
bool zpk_get_u64(const zpers_record *record, uint32_t key, uint64_t *out);
bool zpk_get_bytes(const zpers_record *record, uint32_t key,
                   const uint8_t **bytes, size_t *size);
bool zpk_put_header(zpers_record *record, zpk_record_header header);
bool zpk_get_header(const zpers_record *record, zpk_record_header *out);

bool zpk_encode_descriptor(const zpk_project *project, zpk_record_header header,
                           zpers_record *record);
bool zpk_encode_dependency(const zpk_dependency *dependency, zpk_record_header header,
                           zpers_record *record);
bool zpk_encode_edge(const zpk_dependency_edge *edge, zpk_record_header header,
                     zpers_record *record);
bool zpk_encode_asset(const zpk_asset *asset, zpk_record_header header,
                      zpers_record *record);
bool zpk_encode_module(const zpk_module *module, zpk_record_header header,
                       zpers_record *record);

bool zpk_decode_descriptor(const zpers_record *record, zpk_descriptor *out);
bool zpk_decode_dependency(const zpers_record *record, zpk_dependency *out);
bool zpk_decode_edge(const zpers_record *record, zpk_dependency_edge *out);
bool zpk_decode_asset(const zpers_record *record, zpk_asset *out);
bool zpk_decode_module(const zpers_record *record, zpk_module *out);

#endif
