/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: The fleet carriage lane's durable pull cursors: one fixed-width
 * record per peer, read once per process and written when it changes. A file
 * that does not add up is refused whole and the pull starts again from the
 * beginning, which dedupe by post id keeps correct.
 */

#include "boot_fleet_board_cursor_internal.h"

#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "platform/positioned_file.h"
#include "platform/private_file.h"
#include "platform/rng.h"
#include "util/log_macros.h"
#include "util/sync.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* One durable cursor record. Fixed width so a short or long file is
 * refused whole and the pull starts again from the beginning, which
 * dedupe by post id keeps correct. */
#define BOARD_CURSOR_MAGIC "FBc1"
#define BOARD_CURSOR_REC (4u + 32u + FLEET_BOARD_FLEET_EPOCH_BYTES + 32u)
#define BOARD_CURSOR_WIRE_MAX (8u + FLEET_BOARD_FLEET_CURSOR_SLOTS * BOARD_CURSOR_REC)

struct board_cursor_disk {
    size_t len; /* 0 = no confirmed on-disk image */
    char path[1200];
    uint8_t wire[BOARD_CURSOR_WIRE_MAX];
};

static struct board_cursor_disk g_cursor_disk;
static zcl_mutex_t g_cursor_io_lock;
static zcl_once_t g_cursor_io_once = ZCL_ONCE_INIT;

static void board_cursor_io_init(void)
{
    zcl_mutex_init(&g_cursor_io_lock);
}

static void board_cursor_io_lock(void)
{
    (void)zcl_once_call(&g_cursor_io_once, board_cursor_io_init);
    zcl_mutex_lock(&g_cursor_io_lock);
}

void board_cursor_disk_reset(void)
{
    board_cursor_io_lock();
    g_cursor_disk.len = 0;
    zcl_mutex_unlock(&g_cursor_io_lock);
}

static void board_cursor_pack(const struct board_cursor *c, uint8_t *out)
{
    out[0] = c->epoch_known ? 1u : 0u;
    out[1] = c->sweep_active ? 1u : 0u;
    out[2] = c->sweep_turn ? 1u : 0u;
    out[3] = 0;
    memcpy(out + 4, c->peer_box_id, 32);
    memcpy(out + 36, c->epoch, FLEET_BOARD_FLEET_EPOCH_BYTES);
    zcl_write_u64_be(out + 36 + FLEET_BOARD_FLEET_EPOCH_BYTES,
                     (uint64_t)c->next);
    zcl_write_u64_be(out + 44 + FLEET_BOARD_FLEET_EPOCH_BYTES,
                     (uint64_t)c->carry_min);
    zcl_write_u64_be(out + 52 + FLEET_BOARD_FLEET_EPOCH_BYTES,
                     (uint64_t)c->sweep_pos);
    zcl_write_u64_be(out + 60 + FLEET_BOARD_FLEET_EPOCH_BYTES,
                     (uint64_t)c->sweep_end);
}

static bool board_cursor_unpack(const uint8_t *in, struct board_cursor *out)
{
    uint64_t next = zcl_read_u64_be(in + 36 + FLEET_BOARD_FLEET_EPOCH_BYTES);
    uint64_t carry = zcl_read_u64_be(in + 44 + FLEET_BOARD_FLEET_EPOCH_BYTES);
    uint64_t spos = zcl_read_u64_be(in + 52 + FLEET_BOARD_FLEET_EPOCH_BYTES);
    uint64_t send = zcl_read_u64_be(in + 60 + FLEET_BOARD_FLEET_EPOCH_BYTES);
    if (next > (uint64_t)INT64_MAX || carry > (uint64_t)INT64_MAX ||
        spos > (uint64_t)INT64_MAX || send > (uint64_t)INT64_MAX)
        return false;
    memset(out, 0, sizeof *out);
    out->used = true;
    out->epoch_known = in[0] != 0;
    out->sweep_active = in[1] != 0;
    out->sweep_turn = in[2] != 0;
    memcpy(out->peer_box_id, in + 4, 32);
    memcpy(out->epoch, in + 36, FLEET_BOARD_FLEET_EPOCH_BYTES);
    out->next = (int64_t)next;
    out->carry_min = (int64_t)carry;
    out->sweep_pos = (int64_t)spos;
    out->sweep_end = (int64_t)send;
    return true;
}

static bool board_cursor_save(const char *path, const uint8_t *buf, size_t bytes)
{
    char resolved[4096], parent[4096], leaf[64];
    uint8_t nonce[16];
    struct platform_private_staging staging;
    if (!platform_private_destination_resolve(path, resolved, sizeof resolved,
                                              parent, sizeof parent) ||
        !rng_fill(nonce, sizeof nonce))
        return false;
    memcpy(leaf, ".board-cursor-", 14);
    for (size_t i = 0; i < sizeof nonce; i++)
        (void)snprintf(leaf + 14 + i * 2, 3, "%02x", nonce[i]);
    const char *destination = resolved + strlen(parent);
    if (*destination == '/' || *destination == '\\')
        destination++;
    platform_private_staging_init(&staging);
    bool ok = platform_private_staging_create(&staging, parent, leaf) &&
              platform_private_file_write_at(&staging.file, buf, bytes, 0) &&
              platform_private_file_authority_flush(&staging.file) &&
              platform_private_staging_replace(&staging, destination);
    if (!ok && staging.file.native != UINTPTR_MAX)
        (void)platform_private_staging_retire(&staging);
    platform_private_staging_close(&staging);
    return ok;
}

static size_t board_cursor_encode(const struct board_cursor *rows, size_t n,
                                  uint8_t *out)
{
    memcpy(out, BOARD_CURSOR_MAGIC, 4);
    zcl_write_u32_be(out + 4, (uint32_t)n);
    for (size_t i = 0; i < n; i++)
        board_cursor_pack(&rows[i], out + 8u + i * BOARD_CURSOR_REC);
    return 8u + n * BOARD_CURSOR_REC;
}

static void board_cursor_warn(const char *path)
{
    LOG_WARN("fleet.board", "Board sync progress could not be saved; "
             "some posts may be checked again after restart. Check free "
             "disk space and write access: path=%s", path);
}

void board_cursor_write(const char *path, const struct board_cursor *rows,
                        size_t n)
{
    uint8_t *buf = zcl_malloc(8u + n * BOARD_CURSOR_REC, "fleet-board-cursors");
    if (!buf)
        return;
    board_cursor_io_lock();
    g_cursor_disk.len = 0;
    bool saved = board_cursor_save(path, buf, board_cursor_encode(rows, n, buf));
    zcl_mutex_unlock(&g_cursor_io_lock);
    if (!saved)
        board_cursor_warn(path);
    free(buf);
}

void board_cursor_sync(const char *path, const struct board_cursor *rows,
                       size_t n)
{
    uint8_t wire[BOARD_CURSOR_WIRE_MAX];
    struct board_cursor_disk *disk = &g_cursor_disk;
    if (n > FLEET_BOARD_FLEET_CURSOR_SLOTS) {
        board_cursor_disk_reset();
        board_cursor_warn(path);
        return;
    }
    size_t bytes = board_cursor_encode(rows, n, wire);
    board_cursor_io_lock();
    if (disk->len == bytes && strcmp(disk->path, path) == 0 &&
        memcmp(disk->wire, wire, bytes) == 0) {
        zcl_mutex_unlock(&g_cursor_io_lock);
        return;
    }
    disk->len = 0;
    bool saved = board_cursor_save(path, wire, bytes);
    size_t path_bytes = strlen(path) + 1;
    if (saved && path_bytes <= sizeof disk->path) {
        memcpy(disk->path, path, path_bytes);
        memcpy(disk->wire, wire, bytes);
        disk->len = bytes;
    }
    zcl_mutex_unlock(&g_cursor_io_lock);
    if (!saved)
        board_cursor_warn(path);
}

size_t board_cursor_read(const char *path, struct board_cursor *out,
                         size_t cap)
{
    struct platform_positioned_file file;
    uint8_t head[8];
    uint8_t *buf = NULL;
    uint64_t size = 0;
    uint32_t count = 0;
    bool ok = false;
    platform_positioned_file_init(&file);
    if (!platform_positioned_file_open(&file, path))
        return 0;
    ok = platform_positioned_file_size(&file, &size) && size >= 8 &&
         platform_positioned_file_read(&file, head, 8, 0) == 8;
    if (ok) {
        count = zcl_read_u32_be(head + 4);
        ok = memcmp(head, BOARD_CURSOR_MAGIC, 4) == 0 && count <= cap &&
             size == 8u + (uint64_t)count * BOARD_CURSOR_REC;
    }
    if (ok && count > 0) {
        buf = zcl_malloc((size_t)count * BOARD_CURSOR_REC,
                         "fleet-board-cursors");
        ok = buf && platform_positioned_file_read(
                        &file, buf, (size_t)count * BOARD_CURSOR_REC, 8) ==
                        (int64_t)((size_t)count * BOARD_CURSOR_REC);
    }
    platform_positioned_file_close(&file);
    if (!ok) {
        free(buf);
        LOG_WARN("fleet.board",
                 "fleet pull cursor file was unreadable; pulls start again");
        return 0;
    }
    for (uint32_t i = 0; i < count; i++) {
        if (!board_cursor_unpack(buf + (size_t)i * BOARD_CURSOR_REC, &out[i])) {
            memset(out, 0, (size_t)i * sizeof(*out));
            free(buf);
            LOG_WARN("fleet.board", "fleet pull cursor file has an invalid "
                     "record; inspect the file. Pulls start again from zero");
            return 0;
        }
    }
    free(buf);
    return count;
}


/* The seen stamp that makes a row the newest: one past the largest held. */
static void board_cursor_touch(struct board_cursor *rows, size_t n,
                               struct board_cursor *c)
{
    uint64_t top = 0;
    for (size_t i = 0; i < n; i++) {
        if (rows[i].seen > top)
            top = rows[i].seen;
    }
    c->seen = top + 1u;
}

struct board_cursor *board_cursor_find(struct board_cursor *rows, size_t n,
                                       const uint8_t box_id[32], bool create)
{
    struct board_cursor *pick = NULL;
    for (size_t i = 0; i < n; i++) {
        if (rows[i].used && memcmp(rows[i].peer_box_id, box_id, 32) == 0) {
            board_cursor_touch(rows, n, &rows[i]);
            return &rows[i];
        }
        /* A free slot beats any used one; among used, the idlest. */
        if (!pick || (pick->used && (!rows[i].used || rows[i].seen < pick->seen)))
            pick = &rows[i];
    }
    if (!create || !pick)
        return NULL;
    memset(pick, 0, sizeof *pick);
    pick->used = true;
    memcpy(pick->peer_box_id, box_id, 32);
    board_cursor_touch(rows, n, pick);
    return pick;
}

void board_cursor_arm_sweeps(struct board_cursor *rows, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (!rows[i].used || rows[i].next <= 0)
            continue;
        rows[i].sweep_active = true;
        rows[i].sweep_pos = 0;
        rows[i].sweep_end = rows[i].next;
    }
}
