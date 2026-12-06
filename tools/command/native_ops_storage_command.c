/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: read-only logical byte inventory for the selected node datadir. */

#include "command/native_command.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/directory_compat.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum storage_bucket {
    CONSENSUS_DB, PROGRESS_KV, NODE_DB, BLOCK_INDEX, EVENT_LOG,
    BLOCKS_DIR, BUNDLES_DIR, PREINSTALL, OTHER, WAL, TOTAL, STORAGE_BUCKETS
};

static const struct {
    const char *key;
    const char *label;
} storage_fields[STORAGE_BUCKETS] = {
    [CONSENSUS_DB] = {"consensus_db_bytes", "Consensus DB"},
    [PROGRESS_KV] = {"progress_kv_bytes", "Progress KV"},
    [NODE_DB] = {"node_db_bytes", "Node DB"},
    [BLOCK_INDEX] = {"block_index_bytes", "Block index"},
    [EVENT_LOG] = {"event_log_bytes", "Event log"},
    [BLOCKS_DIR] = {"blocks_dir_bytes", "Blocks"},
    [BUNDLES_DIR] = {"bundles_dir_bytes", "Bundles"},
    [PREINSTALL] = {"reclaimable_preinstall_bytes", "Preinstall backups"},
    [OTHER] = {"other_bytes", "Other"},
    [WAL] = {"wal_total_bytes", "WAL (included above)"},
    [TOTAL] = {"total_bytes", "Total"},
};

static bool starts_with(const char *name, const char *prefix)
{
    return strncmp(name, prefix, strlen(prefix)) == 0;
}

static bool ends_with(const char *name, const char *suffix)
{
    size_t n = strlen(name), s = strlen(suffix);
    return n >= s && strcmp(name + n - s, suffix) == 0;
}

static bool database_file(const char *name, const char *base)
{
    if (!starts_with(name, base))
        return false;
    const char *rest = name + strlen(base);
    return !*rest || strcmp(rest, "-wal") == 0 || strcmp(rest, "-shm") == 0;
}

static enum storage_bucket root_bucket(const char *name)
{
    if (database_file(name, "consensus.db")) return CONSENSUS_DB;
    if (database_file(name, "progress.kv")) return PROGRESS_KV;
    if (database_file(name, "node.db")) return NODE_DB;
    if (starts_with(name, "block_index_projection.db") ||
        starts_with(name, ".block_index.snapshot") ||
        strcmp(name, ".block_index.arena") == 0 ||
        strcmp(name, "block_index.bin") == 0)
        return BLOCK_INDEX;
    if (starts_with(name, "event_log.dat")) return EVENT_LOG;
    if (starts_with(name, "consensus.db.preinstall.")) return PREINSTALL;
    if (starts_with(name, "consensus-state-bundle-") &&
        ends_with(name, ".sqlite"))
        return BUNDLES_DIR;
    return OTHER;
}

static bool count_files(const struct platform_directory_list *files,
                        enum storage_bucket fixed, uint64_t bytes[])
{
    for (size_t i = 0; i < files->count; i++) {
        const struct platform_directory_entry *entry = &files->entries[i];
        if (!entry->snapshot_valid || entry->size > INT64_MAX - bytes[TOTAL])
            return false;
        enum storage_bucket bucket = fixed == OTHER
            ? root_bucket(entry->name) : fixed;
        bytes[TOTAL] += entry->size;
        bytes[bucket] += entry->size;
        if (ends_with(entry->name, "-wal"))
            bytes[WAL] += entry->size;
    }
    return true;
}

static bool has_conflicting_child_file(
    const struct platform_directory_list *files,
    const struct platform_directory_child_files *children, size_t child_count)
{
    for (size_t i = 0; i < files->count; i++)
        for (size_t j = 0; j < child_count; j++)
            if (strcmp(files->entries[i].name, children[j].name) == 0)
                return true;
    return false;
}

static bool inventory(const char *root, uint64_t bytes[])
{
    struct platform_directory_list files = {0};
    struct platform_directory_child_files children[] = {
        {.name = "blocks"}, {.name = "bundles"},
    };
    bool ok = platform_directory_inventory(root, &files, children, 2) &&
              !has_conflicting_child_file(&files, children, 2) &&
              count_files(&files, OTHER, bytes) &&
              count_files(&children[0].files, BLOCKS_DIR, bytes) &&
              count_files(&children[1].files, BUNDLES_DIR, bytes);
    platform_directory_list_free(&files);
    platform_directory_list_free(&children[0].files);
    platform_directory_list_free(&children[1].files);
    return ok;
}

static bool storage_report(struct json_value *data, const uint64_t bytes[])
{
    char screen[768];
    size_t used = 0;
    for (size_t i = 0; i < STORAGE_BUCKETS; i++) {
        int length = snprintf(screen + used, sizeof(screen) - used,
                              "%-22s %20" PRIu64 " B\n",
                              storage_fields[i].label, bytes[i]);
        if (length < 0 || (size_t)length >= sizeof(screen) - used ||
            !json_push_kv_int(data, storage_fields[i].key, (int64_t)bytes[i]))
            return false;
        used += (size_t)length;
    }
    return json_push_kv_str(data, "screen", screen);
}

void zcl_native_handle_ops_storage_summary(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    const struct json_value *arg = json_get(request->input, "datadir");
    const char *root = arg ? json_get_str(arg) : zcl_native_command_datadir();
    uint64_t bytes[STORAGE_BUCKETS] = {0};
    if (!root || !*root || !inventory(root, bytes)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
            ZCL_COMMAND_EXIT_FAILED, "STORAGE_SCAN_FAILED", "execute", false,
            false, "Cannot inventory the datadir. Check the path and read "
            "access, and use a path without symlinks or reparse points.",
            "ops.storage.summary");
        return;
    }
    if (!storage_report(&reply->data, bytes)) {
        json_free(&reply->data);
        json_set_object(&reply->data);
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
            ZCL_COMMAND_EXIT_FAILED, "STORAGE_REPORT_FAILED", "execute", false,
            false, "Cannot encode the datadir inventory.", "ops.storage.summary");
    }
}
