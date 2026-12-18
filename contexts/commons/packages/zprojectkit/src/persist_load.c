/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "persist.h"

static bool load_header(const zpers_slot *slot, zpers_snapshot *snapshot,
                        zpk_record_header *header)
{
    return zpers_load(slot, snapshot) && snapshot->schema_version == ZPK_FORMAT_VERSION &&
           zpk_get_header(&snapshot->record, header);
}

static zpk_status load_descriptor(zpk_project *project, const zpers_snapshot *snapshot)
{
    zpk_descriptor descriptor;
    if (!zpk_decode_descriptor(&snapshot->record, &descriptor))
        return ZPK_ERR_CORRUPT;
    return zpk_scaffold(project, &descriptor) == ZPK_OK ? ZPK_OK : ZPK_ERR_CORRUPT;
}

static zpk_status load_entity(zpk_project *project, const zpers_snapshot *snapshot,
                              uint64_t kind)
{
    zpk_status status = ZPK_ERR_CORRUPT;
    if (kind == ZPK_RECORD_DEPENDENCY) {
        zpk_dependency value;
        if (zpk_decode_dependency(&snapshot->record, &value))
            status = zpk_add_dependency(project, &value);
    } else if (kind == ZPK_RECORD_EDGE) {
        zpk_dependency_edge value;
        if (zpk_decode_edge(&snapshot->record, &value))
            status = zpk_link_dependency(project, value.parent, value.child);
    } else if (kind == ZPK_RECORD_ASSET) {
        zpk_asset value;
        if (zpk_decode_asset(&snapshot->record, &value))
            status = zpk_add_asset(project, &value);
    } else if (kind == ZPK_RECORD_MODULE) {
        zpk_module value;
        if (zpk_decode_module(&snapshot->record, &value))
            status = zpk_add_module(project, &value);
    }
    return status == ZPK_OK ? ZPK_OK : ZPK_ERR_CORRUPT;
}

static zpk_status validate_arguments(zpk_project *project, const zpers_slot *slots,
                                     size_t slot_count)
{
    if (!zpk_project_valid(project) || !slots || !slot_count ||
        slot_count > ZPK_MAX_SAVE_SLOTS || slot_count > SIZE_MAX / sizeof *slots)
        return ZPK_ERR_INVALID_ARGUMENT;
    if (zpk_overlap(project, sizeof *project, slots, slot_count * sizeof *slots))
        return ZPK_ERR_INVALID_ARGUMENT;
    return ZPK_OK;
}

static zpk_status load_record(zpk_project *project, const zpers_slot *slot, size_t index,
                              size_t total, uint64_t *digest, uint64_t *previous_kind)
{
    zpers_snapshot snapshot;
    zpk_record_header header;
    if (!load_header(slot, &snapshot, &header) || header.index != index ||
        header.total != total || (index && header.state_digest != *digest))
        return ZPK_ERR_CORRUPT;
    zpk_status status;
    if (index == 0) {
        if (header.kind != ZPK_RECORD_DESCRIPTOR)
            return ZPK_ERR_CORRUPT;
        *digest = header.state_digest;
        status = load_descriptor(project, &snapshot);
    } else {
        if (header.kind < *previous_kind || header.kind > ZPK_RECORD_MODULE)
            return ZPK_ERR_CORRUPT;
        *previous_kind = header.kind;
        status = load_entity(project, &snapshot, header.kind);
    }
    return status == ZPK_OK ? ZPK_OK : ZPK_ERR_CORRUPT;
}

zpk_status zpk_load(zpk_project *project, const zpers_slot *slots, size_t slot_count)
{
    zpk_status status = validate_arguments(project, slots, slot_count);
    if (status != ZPK_OK)
        return status;
    zpk_project next;
    zpk_project_init(&next);
    uint64_t digest = 0;
    uint64_t previous_kind = ZPK_RECORD_DESCRIPTOR;
    for (size_t i = 0; i < slot_count; ++i) {
        status = load_record(&next, &slots[i], i, slot_count, &digest, &previous_kind);
        if (status != ZPK_OK)
            return status;
    }
    zpk_audit_report report;
    if (!digest || zpk_audit(&next, &report) != ZPK_OK || zpk_state_digest(&next) != digest)
        return ZPK_ERR_CORRUPT;
    *project = next;
    return ZPK_OK;
}
