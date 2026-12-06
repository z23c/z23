/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Verified private staging, atomic inbox publication, and listing. */
#include "boot_mesh_drop_internal.h"

#include "base/hex.h"
#include "crypto/sha256.h"
#include "platform/directory_transaction.h"
#include "platform/private_directory.h"
#include "session/mesh_private_object_crypto.h"
#include "util/safe_alloc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DROP_PATH_CAP 4096u

struct drop_store_paths {
    char base[DROP_PATH_CAP];
    char stage[DROP_PATH_CAP];
    char inbox[DROP_PATH_CAP];
};

static bool drop_path_join(char *out, size_t cap, const char *parent,
                           const char *leaf)
{
    int wrote = snprintf(out, cap, "%s/%s", parent, leaf);
    return wrote > 0 && (size_t)wrote < cap;
}

static bool drop_store_paths(const char *datadir, struct drop_store_paths *paths)
{
    return datadir && datadir[0] && paths &&
        drop_path_join(paths->base, sizeof(paths->base), datadir, "mesh_drops") &&
        drop_path_join(paths->stage, sizeof(paths->stage), paths->base, "stage") &&
        drop_path_join(paths->inbox, sizeof(paths->inbox), paths->base, "inbox");
}

bool mesh_drop_store_prepare(const char *datadir)
{
    struct drop_store_paths paths;
    return drop_store_paths(datadir, &paths) &&
        platform_private_directory_ensure(paths.base) &&
        platform_private_directory_ensure(paths.stage) &&
        platform_private_directory_ensure(paths.inbox);
}

static bool drop_open_dir(const char *path,
                          struct platform_directory_transaction *dir)
{
    platform_directory_transaction_init(dir);
    return platform_directory_transaction_open(dir, path);
}

static void drop_final_leaf(char *leaf, size_t cap, const uint8_t digest[32],
                            const char *name)
{
    char hex[65];
    zcl_hex_encode(digest, 32, hex);
    (void)snprintf(leaf, cap, "%s--%s", hex, name);
}

static bool drop_final_leaf_valid(const char *leaf)
{
    if (!leaf || strlen(leaf) < 67 || leaf[64] != '-' || leaf[65] != '-')
        return false;
    uint8_t digest[32];
    char hex[65];
    memcpy(hex, leaf, 64);
    hex[64] = '\0';
    return zcl_hex_decode_lower(hex, digest, 32) &&
        mesh_drop_name_valid(leaf + 66);
}

static bool drop_inbox_measure(struct platform_directory_transaction *inbox,
                               const char *replacement, uint64_t incoming,
                               bool *room)
{
    struct platform_directory_names names = {0};
    if (!platform_directory_transaction_list_regular(inbox, &names))
        return false;
    bool ok = true;
    uint64_t bytes = 0;
    size_t count = 0;
    for (size_t i = 0; ok && i < names.count; i++) {
        struct platform_directory_child file;
        struct platform_directory_child_info info;
        platform_directory_child_init(&file);
        ok = platform_directory_child_open(inbox, names.items[i], &file) &&
            platform_directory_child_info(&file, &info) &&
            info.current_user_only && info.link_count == 1 &&
            bytes <= MESH_DROP_MAX_INBOX_BYTES - info.size;
        if (ok) {
            bytes += info.size;
            count++;
            if (strcmp(names.items[i], replacement) == 0) {
                bytes -= info.size;
                count--;
            }
        }
        platform_directory_child_close(&file);
    }
    platform_directory_names_free(&names);
    *room = ok && count < MESH_DROP_MAX_INBOX_ITEMS &&
        incoming <= MESH_DROP_MAX_INBOX_BYTES - bytes;
    return ok;
}

bool mesh_drop_store_has_room(const char *datadir,
                              const struct mesh_drop_open *open)
{
    struct drop_store_paths paths;
    struct platform_directory_transaction inbox;
    if (!open || !drop_store_paths(datadir, &paths) ||
        !drop_open_dir(paths.inbox, &inbox))
        return false;
    char final[256];
    drop_final_leaf(final, sizeof(final), open->sha256, open->name);
    bool room = false;
    bool ok = drop_inbox_measure(&inbox, final, open->offer.object_size_bytes,
                                 &room);
    platform_directory_transaction_close(&inbox);
    return ok && room;
}

static void drop_stage_leaf(char *leaf, size_t cap,
                            const struct mesh_drop_open *open,
                            const char *suffix)
{
    uint8_t transfer_id[32];
    char hex[65] = {0};
    if (mesh_private_object_offer_transfer_id_v1(&open->offer, transfer_id) ==
        MESH_PRIVATE_OBJECT_PROTO_OK)
        zcl_hex_encode(transfer_id, 32, hex);
    (void)snprintf(leaf, cap, "mpos-%s.%s", hex, suffix);
    memset(transfer_id, 0, sizeof(transfer_id));
}

struct drop_publish_io {
    struct platform_directory_transaction stage;
    struct platform_directory_transaction inbox;
    struct platform_directory_child input;
    struct platform_directory_child output;
    uint8_t *sealed;
    uint8_t *plain;
};

static void drop_publish_io_close(struct drop_publish_io *io)
{
    platform_directory_child_close(&io->input);
    platform_directory_child_close(&io->output);
    platform_directory_transaction_close(&io->stage);
    platform_directory_transaction_close(&io->inbox);
    if (io->sealed) memset(io->sealed, 0, MESH_PRIVATE_OBJECT_CHUNK_BYTES);
    if (io->plain) memset(io->plain, 0, MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES);
    free(io->sealed);
    free(io->plain);
}

static bool drop_publish_open(struct drop_publish_io *io,
                              const struct drop_store_paths *paths,
                              const struct mesh_drop_open *open)
{
    char stage_leaf[96], temporary[96];
    drop_stage_leaf(stage_leaf, sizeof(stage_leaf), open, "data");
    drop_stage_leaf(temporary, sizeof(temporary), open, "incoming");
    platform_directory_transaction_init(&io->stage);
    platform_directory_transaction_init(&io->inbox);
    platform_directory_child_init(&io->input);
    platform_directory_child_init(&io->output);
    if (!drop_open_dir(paths->stage, &io->stage) ||
        !drop_open_dir(paths->inbox, &io->inbox) ||
        !platform_directory_child_open(&io->stage, stage_leaf, &io->input))
        return false;
    (void)platform_directory_child_unlink(&io->inbox, temporary, true);
    io->sealed = zcl_calloc(1, MESH_PRIVATE_OBJECT_CHUNK_BYTES,
                            "mesh_drop_publish_sealed");
    io->plain = zcl_calloc(1, MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES,
                           "mesh_drop_publish_plain");
    return io->sealed && io->plain &&
        platform_directory_child_create(&io->inbox, temporary, &io->output);
}

static bool drop_publish_chunk(struct drop_publish_io *io,
                               const struct mesh_drop_open *open,
                               const uint8_t target_secret[32], uint32_t index,
                               struct sha256_ctx *sha)
{
    uint32_t plain_len = 0, sealed_len = 0;
    if (mesh_private_object_chunk_shape_v1(&open->offer, index, &plain_len,
                                           &sealed_len) !=
        MESH_PRIVATE_OBJECT_CHUNK_OK)
        return false;
    uint64_t sealed_offset = (uint64_t)index * MESH_PRIVATE_OBJECT_CHUNK_BYTES;
    uint64_t plain_offset = (uint64_t)index *
        MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES;
    size_t opened_len = 0;
    bool ok = platform_directory_child_read_exact(&io->input, io->sealed,
            sealed_len, sealed_offset) &&
        mesh_private_object_chunk_open_v1(&open->offer, target_secret, index,
            io->sealed, sealed_len, io->plain,
            MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES, &opened_len) ==
            MESH_PRIVATE_OBJECT_CHUNK_OK && opened_len == plain_len;
    if (ok) sha256_write(sha, io->plain, plain_len);
    return ok && platform_directory_child_write_exact(
        &io->output, io->plain, plain_len, plain_offset);
}

static bool drop_publish_move(struct drop_publish_io *io,
                              const struct mesh_drop_open *open,
                              const uint8_t digest[32], bool *existed)
{
    if (memcmp(digest, open->sha256, 32) != 0 ||
        !platform_directory_child_flush(&io->output))
        return false;
    char final[256];
    drop_final_leaf(final, sizeof(final), digest, open->name);
    struct platform_directory_child prior;
    platform_directory_child_init(&prior);
    *existed = platform_directory_child_open(&io->inbox, final, &prior);
    platform_directory_child_close(&prior);
    enum platform_directory_result moved =
        platform_directory_child_move_between(&io->inbox, &io->output,
                                              &io->inbox, final, false);
    return moved == PLATFORM_DIRECTORY_OK;
}

bool mesh_drop_store_publish(const char *datadir,
                             const struct mesh_drop_open *open,
                             const uint8_t target_secret[32], char *final_path,
                             size_t final_path_cap, bool *existed)
{
    struct drop_store_paths paths;
    if (!open || !target_secret || !final_path || !existed ||
        !drop_store_paths(datadir, &paths))
        return false;
    *existed = false;
    struct drop_publish_io io = {0};
    bool ok = drop_publish_open(&io, &paths, open);
    struct sha256_ctx sha;
    sha256_init(&sha);
    for (uint32_t i = 0; ok && i < open->offer.chunk_count; i++)
        ok = drop_publish_chunk(&io, open, target_secret, i, &sha);
    uint8_t digest[32] = {0};
    if (ok) sha256_finalize(&sha, digest);
    if (ok) ok = drop_publish_move(&io, open, digest, existed);
    if (ok) {
        char final[256];
        drop_final_leaf(final, sizeof(final), digest, open->name);
        ok = drop_path_join(final_path, final_path_cap, paths.inbox, final);
    }
    if (!ok && strncmp(io.output.leaf, "mpos-", 5) == 0)
        (void)platform_directory_child_unlink(&io.inbox, io.output.leaf, true);
    drop_publish_io_close(&io);
    memset(digest, 0, sizeof(digest));
    return ok;
}

bool mesh_drop_store_abandon(const char *final_path)
{
    if (!final_path) return false;
    const char *slash = strrchr(final_path, '/');
    if (!slash || !drop_final_leaf_valid(slash + 1)) return false;
    char parent[DROP_PATH_CAP];
    size_t len = (size_t)(slash - final_path);
    if (len == 0 || len >= sizeof(parent)) return false;
    memcpy(parent, final_path, len);
    parent[len] = '\0';
    struct platform_directory_transaction inbox;
    if (!drop_open_dir(parent, &inbox)) return false;
    bool ok = platform_directory_child_unlink(&inbox, slash + 1, false);
    platform_directory_transaction_close(&inbox);
    return ok;
}

bool mesh_drop_store_finish_stage(const char *datadir,
                                  const struct mesh_drop_open *open)
{
    struct drop_store_paths paths;
    struct platform_directory_transaction stage;
    if (!open || !drop_store_paths(datadir, &paths) ||
        !drop_open_dir(paths.stage, &stage))
        return false;
    char data[96], journal[96], lock[96];
    drop_stage_leaf(data, sizeof(data), open, "data");
    drop_stage_leaf(journal, sizeof(journal), open, "journal");
    drop_stage_leaf(lock, sizeof(lock), open, "lock");
    bool ok = platform_directory_child_unlink(&stage, data, false) &&
        platform_directory_child_unlink(&stage, journal, false) &&
        platform_directory_child_unlink(&stage, lock, false);
    platform_directory_transaction_close(&stage);
    return ok;
}

static bool drop_inbox_row(struct platform_directory_transaction *inbox,
                           const char *leaf, const char *root,
                           struct json_value *row)
{
    struct platform_directory_child file;
    struct platform_directory_child_info info;
    platform_directory_child_init(&file);
    bool ok = platform_directory_child_open(inbox, leaf, &file) &&
        platform_directory_child_info(&file, &info) &&
        info.current_user_only && info.link_count == 1;
    platform_directory_child_close(&file);
    if (!ok) return false;
    char path[DROP_PATH_CAP];
    char hex[65];
    memcpy(hex, leaf, 64);
    hex[64] = '\0';
    if (!drop_path_join(path, sizeof(path), root, leaf)) return false;
    json_set_object(row);
    json_push_kv_str(row, "name", leaf + 66);
    json_push_kv_str(row, "sha256", hex);
    json_push_kv_str(row, "path", path);
    json_push_kv_int(row, "size", (int64_t)info.size);
    json_push_kv_int(row, "received_at", info.modified_seconds);
    return true;
}

bool mesh_drop_store_inbox_json(const char *datadir, struct json_value *out)
{
    struct drop_store_paths paths;
    struct platform_directory_transaction inbox;
    struct platform_directory_names names = {0};
    platform_directory_transaction_init(&inbox);
    if (!out || !drop_store_paths(datadir, &paths) ||
        !mesh_drop_store_prepare(datadir) || !drop_open_dir(paths.inbox, &inbox) ||
        !platform_directory_transaction_list_regular(&inbox, &names)) {
        platform_directory_names_free(&names);
        platform_directory_transaction_close(&inbox);
        return false;
    }
    size_t valid = 0, skipped = 0;
    for (size_t i = 0; i < names.count; i++) {
        if (drop_final_leaf_valid(names.items[i])) valid++;
        else skipped++;
    }
    json_set_object(out);
    json_push_kv_bool(out, "ok", true);
    json_push_kv_str(out, "schema", "zcl.mesh.drop.inbox.v1");
    json_push_kv_str(out, "inbox", paths.inbox);
    json_push_kv_int(out, "total", (int64_t)valid);
    json_push_kv_int(out, "returned", (int64_t)(valid < MESH_DROP_MAX_INBOX_ITEMS
        ? valid : MESH_DROP_MAX_INBOX_ITEMS));
    json_push_kv_int(out, "skipped", (int64_t)skipped);
    json_push_kv_bool(out, "truncated", valid > MESH_DROP_MAX_INBOX_ITEMS);
    struct json_value rows;
    json_init(&rows);
    json_set_array(&rows);
    size_t emitted = 0;
    bool ok = true;
    for (size_t i = 0; ok && i < names.count && emitted < MESH_DROP_MAX_INBOX_ITEMS;
         i++) {
        if (!drop_final_leaf_valid(names.items[i])) continue;
        struct json_value row;
        json_init(&row);
        ok = drop_inbox_row(&inbox, names.items[i], paths.inbox, &row) &&
            json_push_back(&rows, &row);
        json_free(&row);
        emitted++;
    }
    json_push_kv(out, "items", &rows);
    json_free(&rows);
    platform_directory_names_free(&names);
    platform_directory_transaction_close(&inbox);
    return ok;
}
