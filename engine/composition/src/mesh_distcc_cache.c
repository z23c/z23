/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Bounded RAM LRU + optional owner-private disk exact-compile cache
 * for remote "c23cc" TU worker responses (<datadir>/distcc_cache/<hex>.resp).
 *
 * LOCK ORDER: g_cache_mu is strictly a leaf lock. Never perform filesystem I/O
 * or directory scans while holding g_cache_mu; snapshot g_disk_dir under lock
 * and perform atomic staging / observation reads lock-free.
 */
#include "mesh_distcc_internal.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#if !defined(_WIN32)
#define MDC_RAM_MAX_ENTRIES     256u
#define MDC_RAM_MAX_BYTES       (64u * 1024u * 1024u)
#define MDC_DISK_MAX_ENTRIES    1024u
#define MDC_DISK_MAX_BYTES      (256u * 1024u * 1024u)
#define MDC_DISK_PRUNE_EVERY    32u
#define MDC_DISK_PRUNE_CAP      2048u

struct mdc_ram_slot {
    bool used;
    uint8_t key[32];
    uint8_t *wire;
    size_t wire_len;
    uint64_t last_use;
};

struct mdc_disk_entry {
    char name[128];
    uint64_t size;
    int64_t mtime_sec;
};

static zcl_once_t g_cache_once = ZCL_ONCE_INIT;
static zcl_mutex_t g_cache_mu;
static struct mdc_ram_slot g_ram[MDC_RAM_MAX_ENTRIES];
static size_t g_ram_bytes = 0;
static uint32_t g_ram_entries = 0;
static uint64_t g_ram_clock = 0;
static uint64_t g_hits = 0;
static uint64_t g_misses = 0;
static uint64_t g_disk_writes = 0;
static char g_disk_dir[3840];

static void mdcc_once_init(void)
{
    zcl_mutex_init(&g_cache_mu);
}

static void mdcc_init(void)
{
    (void)zcl_once_call(&g_cache_once, mdcc_once_init);
}

static size_t mdc_ram_pick_victim_locked(void)
{
    size_t victim = 0;
    bool have = false;
    for (size_t i = 0; i < MDC_RAM_MAX_ENTRIES; i++) {
        if (!g_ram[i].used)
            continue;
        if (!have || g_ram[i].last_use < g_ram[victim].last_use) {
            victim = i;
            have = true;
        }
    }
    return victim;
}

static size_t mdc_ram_evict_one_locked(void)
{
    size_t v = mdc_ram_pick_victim_locked();
    if (!g_ram[v].used)
        return v;
    g_ram_bytes = (g_ram_bytes >= g_ram[v].wire_len)
                      ? (g_ram_bytes - g_ram[v].wire_len)
                      : 0;
    free(g_ram[v].wire);
    memset(&g_ram[v], 0, sizeof(g_ram[v]));
    if (g_ram_entries > 0)
        g_ram_entries--;
    return v;
}

/* Takes ownership of wire; frees wire if already cached or over cap. */
static void mdc_ram_insert_locked(const uint8_t key[32], uint8_t *wire,
                                  size_t wire_len)
{
    if (!wire || wire_len == 0 || wire_len > MESH_DISTCC_CACHE_MAX_ITEM_BYTES) {
        free(wire);
        return;
    }
    size_t empty = MDC_RAM_MAX_ENTRIES;
    for (size_t i = 0; i < MDC_RAM_MAX_ENTRIES; i++) {
        if (g_ram[i].used && memcmp(g_ram[i].key, key, 32u) == 0) {
            g_ram[i].last_use = ++g_ram_clock;
            free(wire);
            return;
        }
        if (!g_ram[i].used && empty == MDC_RAM_MAX_ENTRIES)
            empty = i;
    }
    while (g_ram_bytes + wire_len > MDC_RAM_MAX_BYTES && g_ram_bytes > 0)
        (void)mdc_ram_evict_one_locked();
    if (empty == MDC_RAM_MAX_ENTRIES) {
        for (size_t i = 0; i < MDC_RAM_MAX_ENTRIES; i++) {
            if (!g_ram[i].used) {
                empty = i;
                break;
            }
        }
    }
    if (empty == MDC_RAM_MAX_ENTRIES)
        empty = mdc_ram_evict_one_locked();
    g_ram[empty].used = true;
    memcpy(g_ram[empty].key, key, 32u);
    g_ram[empty].wire = wire;
    g_ram[empty].wire_len = wire_len;
    g_ram[empty].last_use = ++g_ram_clock;
    g_ram_bytes += wire_len;
    g_ram_entries++;
}

static bool mdc_validate_wire_resp(const uint8_t *buf, size_t len)
{
    struct vcs_dist_wire_resp resp;
    if (!vcs_dist_wire_resp_decode(buf, len, &resp))
        return false;
    return resp.status == VCS_DIST_STATUS_OK && resp.exit_code == 0 &&
           resp.elapsed_ms == 0 && resp.confinement_mask != 0;
}

static bool mdc_format_disk_leaf(const uint8_t key[32], char leaf[80])
{
    char hex[65];
    zcl_hex_encode(key, 32u, hex);
    int n = snprintf(leaf, 80u, "%s.resp", hex);
    return n > 0 && (size_t)n < 80u;
}

static bool mdc_format_disk_path(const char *dir, const uint8_t key[32],
                                 char path[4096])
{
    char leaf[80];
    if (!mdc_format_disk_leaf(key, leaf))
        return false;
    int n = snprintf(path, 4096u, "%s/%s", dir, leaf);
    return n > 0 && (size_t)n < 4096u;
}

static bool mdc_disk_read_verified(const char *dir, const uint8_t key[32],
                                   uint8_t **wire_out, size_t *wire_len_out)
{
    *wire_out = NULL;
    *wire_len_out = 0;
    char path[4096];
    if (!mdc_format_disk_path(dir, key, path))
        return false;
    struct platform_private_file pf;
    platform_private_file_init(&pf);
    if (!platform_private_file_open_observation(path, &pf))
        return false;
    uint64_t sz = 0;
    bool valid_meta = platform_private_file_validate_owner_private(&pf) &&
                      platform_private_file_size(&pf, &sz) && sz > 0 &&
                      sz <= MESH_DISTCC_CACHE_MAX_ITEM_BYTES;
    if (!valid_meta) {
        platform_private_file_close(&pf);
        (void)unlink(path);
        return false;
    }
    uint8_t *buf = zcl_malloc((size_t)sz, "mesh_distcc_disk_hit");
    if (!buf) {
        platform_private_file_close(&pf);
        return false;
    }
    bool read_ok = platform_private_file_read_at(&pf, buf, (size_t)sz, 0);
    platform_private_file_close(&pf);
    if (!read_ok || !mdc_validate_wire_resp(buf, (size_t)sz)) {
        free(buf);
        (void)unlink(path);
        return false;
    }
    *wire_out = buf;
    *wire_len_out = (size_t)sz;
    return true;
}

static int mdc_cmp_mtime_asc(const void *a, const void *b)
{
    const struct mdc_disk_entry *ea = a;
    const struct mdc_disk_entry *eb = b;
    int cmp = (ea->mtime_sec > eb->mtime_sec) - (ea->mtime_sec < eb->mtime_sec);
    if (cmp == 0)
        cmp = (eb->size > ea->size) - (eb->size < ea->size);
    return cmp != 0 ? cmp : strcmp(ea->name, eb->name);
}

static bool mdc_is_resp_name(const char *name)
{
    size_t n = strlen(name);
    return n == 69u && strcmp(name + 64u, ".resp") == 0;
}

static size_t mdc_disk_scan(const char *dir, struct mdc_disk_entry *items,
                            bool reap_tmp, uint64_t *total_bytes_out)
{
    *total_bytes_out = 0;
    DIR *dp = opendir(dir);
    if (!dp)
        return 0;
    size_t count = 0;
    uint64_t total_bytes = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        char full[4096];
        int n = snprintf(full, sizeof(full), "%s/%s", dir, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(full))
            continue;
        if (strncmp(de->d_name, "tmp.", 4u) == 0) {
            if (reap_tmp)
                (void)unlink(full);
            continue;
        }
        if (!mdc_is_resp_name(de->d_name) || count >= MDC_DISK_PRUNE_CAP)
            continue;
        struct stat st;
        if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        (void)snprintf(items[count].name, sizeof(items[count].name), "%s",
                       de->d_name);
        items[count].size = (uint64_t)st.st_size;
        items[count].mtime_sec = (int64_t)st.st_mtime;
        total_bytes += items[count].size;
        count++;
    }
    (void)closedir(dp);
    *total_bytes_out = total_bytes;
    return count;
}

static void mdc_disk_evict(const char *dir, struct mdc_disk_entry *items,
                           size_t count, uint64_t total_bytes)
{
    qsort(items, count, sizeof(*items), mdc_cmp_mtime_asc);
    size_t target_entries = (MDC_DISK_MAX_ENTRIES * 3u) / 4u;
    uint64_t target_bytes = (MDC_DISK_MAX_BYTES * 3u) / 4u;
    size_t rem = count;
    for (size_t i = 0; i < count; i++) {
        if (rem <= target_entries && total_bytes <= target_bytes)
            break;
        char full[4096];
        int n = snprintf(full, sizeof(full), "%s/%s", dir, items[i].name);
        if (n > 0 && (size_t)n < sizeof(full))
            (void)unlink(full);
        rem--;
        total_bytes = (total_bytes >= items[i].size)
                          ? (total_bytes - items[i].size)
                          : 0;
    }
}

static void mdc_disk_prune(const char *dir, bool reap_tmp)
{
    struct mdc_disk_entry *items = zcl_calloc(
        MDC_DISK_PRUNE_CAP, sizeof(*items), "mesh_distcc_prune");
    if (!items)
        return;
    uint64_t total_bytes = 0;
    size_t count = mdc_disk_scan(dir, items, reap_tmp, &total_bytes);
    if (count > MDC_DISK_MAX_ENTRIES || total_bytes > MDC_DISK_MAX_BYTES)
        mdc_disk_evict(dir, items, count, total_bytes);
    free(items);
}

static void mdc_disk_write(const char *dir, const uint8_t key[32],
                           const uint8_t *wire, size_t wire_len,
                           uint64_t write_seq)
{
    if (!platform_private_directory_ensure(dir))
        return;
    char dest_leaf[80], tmp_leaf[128];
    if (!mdc_format_disk_leaf(key, dest_leaf))
        return;
    int tn = snprintf(tmp_leaf, sizeof(tmp_leaf), "tmp.%lld.%llu",
                      (long long)getpid(), (unsigned long long)write_seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_leaf))
        return;
    struct platform_private_staging st;
    platform_private_staging_init(&st);
    if (!platform_private_staging_create(&st, dir, tmp_leaf))
        return;
    bool ok = platform_private_file_write_at(&st.file, wire, wire_len, 0) &&
              platform_private_file_flush(&st.file) &&
              platform_private_staging_replace(&st, dest_leaf);
    if (!ok)
        (void)platform_private_staging_retire(&st);
    platform_private_staging_close(&st);
    if (ok && (write_seq % MDC_DISK_PRUNE_EVERY) == 0)
        mdc_disk_prune(dir, false);
}

static bool mdc_snapshot_disk_dir(char out[3840])
{
    out[0] = '\0';
    zcl_mutex_lock(&g_cache_mu);
    bool have = g_disk_dir[0] != '\0';
    if (have)
        (void)snprintf(out, 3840u, "%s", g_disk_dir);
    zcl_mutex_unlock(&g_cache_mu);
    return have;
}
#endif

void mesh_distcc_cache_set_dir(const char *dir)
{
#if !defined(_WIN32)
    mdcc_init();
    char clean[3840];
    clean[0] = '\0';
    if (dir && dir[0] != '\0') {
        int n = snprintf(clean, sizeof(clean), "%s", dir);
        if (n <= 0 || (size_t)n >= sizeof(clean))
            clean[0] = '\0';
    }
    zcl_mutex_lock(&g_cache_mu);
    (void)snprintf(g_disk_dir, sizeof(g_disk_dir), "%s", clean);
    zcl_mutex_unlock(&g_cache_mu);
    if (clean[0] != '\0' && platform_private_directory_ensure(clean))
        mdc_disk_prune(clean, true);
#else
    (void)dir;
#endif
}

static bool mdc_cache_lookup(const uint8_t key[32], bool count_miss,
                              uint8_t **wire_out, size_t *wire_len_out)
{
    *wire_out = NULL;
    *wire_len_out = 0;
#if !defined(_WIN32)
    mdcc_init();
    zcl_mutex_lock(&g_cache_mu);
    for (size_t i = 0; i < MDC_RAM_MAX_ENTRIES; i++) {
        if (!g_ram[i].used || memcmp(g_ram[i].key, key, 32u) != 0)
            continue;
        uint8_t *copy = zcl_malloc(g_ram[i].wire_len, "mesh_distcc_cache_hit");
        if (!copy) {
            zcl_mutex_unlock(&g_cache_mu);
            return false;
        }
        memcpy(copy, g_ram[i].wire, g_ram[i].wire_len);
        g_ram[i].last_use = ++g_ram_clock;
        g_hits++;
        *wire_out = copy;
        *wire_len_out = g_ram[i].wire_len;
        zcl_mutex_unlock(&g_cache_mu);
        return true;
    }
    char dir[3840];
    bool have_dir = g_disk_dir[0] != '\0';
    if (have_dir)
        (void)snprintf(dir, sizeof(dir), "%s", g_disk_dir);
    zcl_mutex_unlock(&g_cache_mu);

    if (have_dir) {
        uint8_t *disk_wire = NULL;
        size_t disk_len = 0;
        if (mdc_disk_read_verified(dir, key, &disk_wire, &disk_len)) {
            uint8_t *ram_copy = zcl_malloc(disk_len, "mesh_distcc_ram_promote");
            if (ram_copy)
                memcpy(ram_copy, disk_wire, disk_len);
            zcl_mutex_lock(&g_cache_mu);
            if (ram_copy)
                mdc_ram_insert_locked(key, ram_copy, disk_len);
            g_hits++;
            zcl_mutex_unlock(&g_cache_mu);
            *wire_out = disk_wire;
            *wire_len_out = disk_len;
            return true;
        }
    }

    if (count_miss) {
        zcl_mutex_lock(&g_cache_mu);
        g_misses++;
        zcl_mutex_unlock(&g_cache_mu);
    }
#else
    (void)key;
    (void)count_miss;
#endif
    return false;
}

bool mesh_distcc_cache_lookup(const uint8_t key[32], uint8_t **wire_out,
                              size_t *wire_len_out)
{
    return mdc_cache_lookup(key, true, wire_out, wire_len_out);
}

bool mesh_distcc_cache_lookup_legacy(const uint8_t key[32], uint8_t **wire_out,
                                     size_t *wire_len_out)
{
    return mdc_cache_lookup(key, false, wire_out, wire_len_out);
}

void mesh_distcc_cache_store(const uint8_t key[32], uint8_t *wire,
                             size_t wire_len)
{
#if !defined(_WIN32)
    if (!wire || wire_len == 0 || wire_len > MESH_DISTCC_CACHE_MAX_ITEM_BYTES) {
        free(wire);
        return;
    }
    mdcc_init();
    char dir[3840];
    bool have_dir = mdc_snapshot_disk_dir(dir);
    uint8_t *disk_copy = NULL;
    uint64_t seq = 0;
    if (have_dir) {
        disk_copy = zcl_malloc(wire_len, "mesh_distcc_disk_copy");
        if (disk_copy)
            memcpy(disk_copy, wire, wire_len);
    }

    zcl_mutex_lock(&g_cache_mu);
    mdc_ram_insert_locked(key, wire, wire_len);
    if (disk_copy)
        seq = ++g_disk_writes;
    zcl_mutex_unlock(&g_cache_mu);

    if (disk_copy) {
        mdc_disk_write(dir, key, disk_copy, wire_len, seq);
        free(disk_copy);
    }
#else
    (void)key;
    (void)wire_len;
    free(wire);
#endif
}

void mesh_distcc_cache_clear_ram(void)
{
#if !defined(_WIN32)
    mdcc_init();
    zcl_mutex_lock(&g_cache_mu);
    for (size_t i = 0; i < MDC_RAM_MAX_ENTRIES; i++) {
        free(g_ram[i].wire);
        memset(&g_ram[i], 0, sizeof(g_ram[i]));
    }
    g_ram_bytes = 0;
    g_ram_entries = 0;
    g_ram_clock = 0;
    zcl_mutex_unlock(&g_cache_mu);
#endif
}

void mesh_distcc_cache_clear_all(void)
{
#if !defined(_WIN32)
    mdcc_init();
    zcl_mutex_lock(&g_cache_mu);
    for (size_t i = 0; i < MDC_RAM_MAX_ENTRIES; i++) {
        free(g_ram[i].wire);
        memset(&g_ram[i], 0, sizeof(g_ram[i]));
    }
    g_ram_bytes = 0;
    g_ram_entries = 0;
    g_ram_clock = 0;
    g_hits = 0;
    g_misses = 0;
    g_disk_writes = 0;
    g_disk_dir[0] = '\0';
    zcl_mutex_unlock(&g_cache_mu);
#endif
}

void mesh_distcc_cache_get_stats(uint64_t *hits_out, uint64_t *misses_out,
                                 uint64_t *bytes_out, uint32_t *entries_out)
{
    if (hits_out)
        *hits_out = 0;
    if (misses_out)
        *misses_out = 0;
    if (bytes_out)
        *bytes_out = 0;
    if (entries_out)
        *entries_out = 0;
#if !defined(_WIN32)
    mdcc_init();
    zcl_mutex_lock(&g_cache_mu);
    if (hits_out)
        *hits_out = g_hits;
    if (misses_out)
        *misses_out = g_misses;
    if (bytes_out)
        *bytes_out = (uint64_t)g_ram_bytes;
    if (entries_out)
        *entries_out = g_ram_entries;
    zcl_mutex_unlock(&g_cache_mu);
#endif
}
