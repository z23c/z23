/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Stat-keyed bundle manifest cache and snapshot builder for
 *          state_offer_service.c. */

#include "state_offer_service_internal.h"

#include "config/consensus_state_snapshot_install.h"
#include "config/state_offer_service.h"
#include "net/rom_seed.h"
#include "storage/consensus_state_bundle_codec.h"
#include "util/log_macros.h"
#include "util/path_leaf.h"
#include "util/thread_registry.h"

#include <stdatomic.h>
#if !defined(_WIN32)
#include <fcntl.h>
#include <unistd.h>
#endif
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#ifdef ZCL_TESTING
static _Atomic uint32_t g_test_opens;
static state_offer_service_test_reader_fn g_test_reader;
#endif

static int sosvc_open_receipt_datadir_fd(const char *datadir)
{
#ifdef _WIN32
    (void)datadir;
    return -1;
#else
    if (!datadir || !datadir[0])
        return -1;
    return open(datadir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
#endif
}

static bool sosvc_read_manifest(const char *datadir, const char *path,
                                int32_t *out_height,
                                uint8_t out_block_hash[32],
                                uint8_t out_receipt_id[32])
{
#ifdef ZCL_TESTING
    atomic_fetch_add(&g_test_opens, 1);
    if (g_test_reader)
        return g_test_reader(path, out_height, out_block_hash, out_receipt_id);
#endif
    struct consensus_state_artifact_evidence *evidence = NULL;
    struct consensus_state_bundle_manifest manifest;
    memset(&manifest, 0, sizeof(manifest));
    int dir_fd = sosvc_open_receipt_datadir_fd(datadir);
    struct zcl_result r = consensus_state_artifact_evidence_open_verified(
        path, dir_fd, &evidence, &manifest, NULL, NULL, NULL);
#if !defined(_WIN32)
    if (dir_fd >= 0)
        (void)close(dir_fd);
#endif
    if (evidence)
        consensus_state_artifact_evidence_free(evidence);
    if (!r.ok || manifest.height <= 0)
        return false;
    *out_height = manifest.height;
    memcpy(out_block_hash, manifest.block_hash, 32);
    memcpy(out_receipt_id, manifest.artifact_digest, 32);
    return true;
}

bool sosvc_manifest_artifact_path(const char *datadir, char *out, size_t out_sz,
                                  const char *filename)
{
    if (!datadir || !datadir[0])
        return false;
    int n = snprintf(out, out_sz, "%s/%s", datadir, filename);
    return n > 0 && (size_t)n < out_sz;
}

struct sosvc_file_id {
    uint64_t dev;
    uint64_t ino;
    int64_t size;
    int64_t mtime_sec;
    int64_t mtime_nsec;
};

static bool sosvc_file_id_read(const char *path, struct sosvc_file_id *id)
{
    struct stat st;
    if (stat(path, &st) != 0)
        return false;
    id->dev = (uint64_t)st.st_dev;
    id->ino = (uint64_t)st.st_ino;
    id->size = (int64_t)st.st_size;
    id->mtime_sec = (int64_t)st.st_mtime;
#ifdef _WIN32
    id->mtime_nsec = 0;
#else
    id->mtime_nsec = (int64_t)st.st_mtim.tv_nsec;
#endif
    return true;
}

struct sosvc_manifest_cache {
    bool used;
    char filename[ROM_SEED_NAME_MAX];
    uint8_t whole_sha3[32];
    uint8_t chunk_root[32];
    uint64_t size_bytes;
    struct sosvc_file_id id;
    int32_t height;
    uint8_t block_hash[32];
    uint8_t receipt_id[32];
};

static struct sosvc_manifest_cache g_mcache[STATE_OFFER_MAX_PER_PEER];
static struct sosvc_manifest_cache g_mcache_next[STATE_OFFER_MAX_PER_PEER];

void sosvc_manifest_cache_reset(void)
{
    memset(g_mcache, 0, sizeof(g_mcache));
    memset(g_mcache_next, 0, sizeof(g_mcache_next));
}

void sosvc_manifest_cache_commit(void)
{
    memcpy(g_mcache, g_mcache_next, sizeof(g_mcache));
}

static bool sosvc_cache_key_matches(const struct sosvc_manifest_cache *c,
                                    const struct rom_artifact *a,
                                    const struct sosvc_file_id *id)
{
    return c->used && strcmp(c->filename, a->filename) == 0 &&
           sosvc_digest_eq(c->whole_sha3, a->whole_sha3) &&
           sosvc_digest_eq(c->chunk_root, a->chunk_root) &&
           c->size_bytes == a->size_bytes && c->id.dev == id->dev &&
           c->id.ino == id->ino && c->id.size == id->size &&
           c->id.mtime_sec == id->mtime_sec &&
           c->id.mtime_nsec == id->mtime_nsec;
}

static const struct sosvc_manifest_cache *
sosvc_cache_find(const struct rom_artifact *a, const struct sosvc_file_id *id)
{
    for (size_t i = 0; i < STATE_OFFER_MAX_PER_PEER; i++)
        if (sosvc_cache_key_matches(&g_mcache[i], a, id))
            return &g_mcache[i];
    return NULL;
}

static bool sosvc_artifact_eligible(const struct rom_artifact *a)
{
    return a->used && a->kind == ROM_ARTIFACT_CONSENSUS_BUNDLE &&
           a->chunk_size == ROM_SEED_CHUNK_SIZE && a->num_chunks != 0 &&
           zcl_path_leaf(a->filename)[0] != '\0' &&
           strlen(zcl_path_leaf(a->filename)) < STATE_OFFER_NAME_MAX;
}

enum sosvc_resolve {
    SOSVC_RESOLVE_FAILED,
    SOSVC_RESOLVE_CACHED,
    SOSVC_RESOLVE_OPENED,
    SOSVC_RESOLVE_ABORT
};

static enum sosvc_resolve sosvc_resolve_manifest(
    const char *datadir, const struct rom_artifact *a, const char *path,
    bool (*abort_fn)(void), struct sosvc_manifest_cache *next)
{
    struct sosvc_file_id id;
    bool have_stat = sosvc_file_id_read(path, &id);
    const struct sosvc_manifest_cache *hit =
        have_stat ? sosvc_cache_find(a, &id) : NULL;
    if (hit) {
        *next = *hit;
        return SOSVC_RESOLVE_CACHED;
    }
    if (thread_registry_shutdown_requested() || (abort_fn && abort_fn()))
        return SOSVC_RESOLVE_ABORT;
    memset(next, 0, sizeof(*next));
    if (!sosvc_read_manifest(datadir, path, &next->height, next->block_hash,
                             next->receipt_id))
        return SOSVC_RESOLVE_FAILED;
    next->used = have_stat;
    snprintf(next->filename, sizeof(next->filename), "%s", a->filename);
    memcpy(next->whole_sha3, a->whole_sha3, 32);
    memcpy(next->chunk_root, a->chunk_root, 32);
    next->size_bytes = a->size_bytes;
    if (have_stat)
        next->id = id;
    return SOSVC_RESOLVE_OPENED;
}

static void sosvc_fill_artifact(struct sosvc_artifact *s,
                                const struct rom_artifact *a,
                                const struct sosvc_manifest_cache *m)
{
    memset(s, 0, sizeof(*s));
    s->used = true;
    s->bundle_height = m->height;
    memcpy(s->header_hash, m->block_hash, 32);
    memcpy(s->content_digest, a->whole_sha3, 32);
    memcpy(s->chunk_root, a->chunk_root, 32);
    memcpy(s->producer_receipt_id, m->receipt_id, 32);
    s->content_bytes = a->size_bytes;
    s->num_chunks = a->num_chunks;
    s->chunk_size = a->chunk_size;
    const char *name = zcl_path_leaf(a->filename);
    s->filename_len = (uint16_t)strlen(name);
    memcpy(s->filename, name, s->filename_len);
}

int sosvc_manifest_build_snapshot(const char *datadir,
                                  bool (*abort_fn)(void),
                                  struct sosvc_artifact out_build[STATE_OFFER_MAX_PER_PEER],
                                  struct sosvc_refresh_tally *t)
{
    static struct rom_artifact artifacts[ROM_SEED_MAX_ARTIFACTS];
    memset(artifacts, 0, sizeof(artifacts));
    memset(out_build, 0, sizeof(struct sosvc_artifact) * STATE_OFFER_MAX_PER_PEER);
    memset(g_mcache_next, 0, sizeof(g_mcache_next));
    int n = rom_seed_list(artifacts, ROM_SEED_MAX_ARTIFACTS);
    for (int i = 0; i < n && t->built < STATE_OFFER_MAX_PER_PEER; i++) {
        const struct rom_artifact *a = &artifacts[i];
        char path[1024];
        if (!sosvc_artifact_eligible(a) ||
            !sosvc_manifest_artifact_path(datadir, path, sizeof(path), a->filename))
            continue;
        struct sosvc_manifest_cache *next = &g_mcache_next[t->built];
        enum sosvc_resolve r = sosvc_resolve_manifest(datadir, a, path, abort_fn, next);
        if (r == SOSVC_RESOLVE_ABORT) {
            t->aborted = true;
            break;
        }
        if (r == SOSVC_RESOLVE_FAILED) {
            LOG_INFO(SOSVC_SUBSYS,
                     "holding '%s' but '%s' does not open as a bundle "
                     "manifest — not offered (a bundle we cannot describe is "
                     "one we must not advertise)", a->filename, path);
            continue;
        }
        sosvc_fill_artifact(&out_build[t->built], a, next);
        t->built++;
        if (r == SOSVC_RESOLVE_CACHED)
            t->cached++;
        else
            t->opened++;
    }
    return n;
}

#ifdef ZCL_TESTING
void state_offer_service_test_set_manifest_reader(state_offer_service_test_reader_fn fn)
{
    g_test_reader = fn;
}

uint32_t state_offer_service_test_manifest_opens(void)
{
    return atomic_load(&g_test_opens);
}
#endif
