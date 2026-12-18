/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * boot_consensus_bundle_marker.c — the durable "a sovereign consensus bundle is
 * installed in this datadir" marker. Written by boot_install_consensus_bundle
 * after a successful atomic activation; read by boot_snapshot_failure_memory to
 * refuse re-loading a borrowed starter-pack seed over the installed state.
 *
 * Contract in config/boot_consensus_bundle_marker.h. */

#include "config/boot_consensus_bundle_marker.h"

#include "platform/file_metadata.h"
#include "platform/private_file.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static bool marker_path(char *out, size_t cap, const char *datadir)
{
    if (!out || cap == 0 || !datadir || !datadir[0])
        return false;
    /* The separator is chosen BEFORE the call: _FORTIFY_SOURCE makes
     * snprintf a macro, and a preprocessor directive between a macro's
     * parentheses is undefined behaviour. */
#if defined(_WIN32)
    const char *fmt = "%s\\%s";
#else
    const char *fmt = "%s/%s";
#endif
    int n = snprintf(out, cap, fmt,
                     datadir,
                     BOOT_CONSENSUS_BUNDLE_MARKER_NAME);
    return n > 0 && (size_t)n < cap;
}

static _Atomic uint64_t g_marker_staging_sequence;

static bool marker_write_args_valid(const char *datadir,
                                    const uint8_t artifact_digest[32])
{
    return datadir && datadir[0] && artifact_digest;
}

static void marker_encode_digest_hex(const uint8_t artifact_digest[32],
                                     char digest_hex[65])
{
    for (int i = 0; i < 32; i++)
        snprintf(digest_hex + i * 2, 3, "%02x", artifact_digest[i]);
}

static bool marker_body_length_valid(int body_len, size_t capacity)
{
    return body_len > 0 && (size_t)body_len < capacity;
}

static bool marker_create_staging_file(const char *resolved_path,
                                       char *tmp_path, size_t tmp_cap,
                                       struct platform_private_file *staging)
{
    platform_private_file_init(staging);
    bool created = false;
    for (unsigned attempt = 0; attempt < 16 && !created; ++attempt) {
        uint64_t sequence = atomic_fetch_add_explicit(
            &g_marker_staging_sequence, 1, memory_order_relaxed);
        int tn = snprintf(tmp_path, tmp_cap, "%s.tmp.%lld.%llu",
                          resolved_path,
                          (long long)platform_time_realtime_us(),
                          (unsigned long long)sequence);
        if (tn <= 0 || (size_t)tn >= tmp_cap) break;
        created = platform_private_file_create(tmp_path, staging);
    }
    return created;
}

static bool marker_commit_staging_file(struct platform_private_file *staging,
                                       char *body, int body_len,
                                       char *tmp_path, char *resolved_path)
{
    if (!platform_private_file_write_at(staging, body, (size_t)body_len, 0) ||
        !platform_private_file_flush(staging) ||
        !platform_private_file_replace(staging, tmp_path, resolved_path)) {
        (void)platform_private_file_retire(staging, tmp_path);
        platform_private_file_close(staging);
        return false;
    }
    return true;
}

bool boot_consensus_bundle_marker_write(const char *datadir, int32_t height,
                                        const uint8_t artifact_digest[32])
{
    if (!marker_write_args_valid(datadir, artifact_digest))
        LOG_FAIL("install_consensus_bundle",
                 "marker write: missing datadir or artifact digest");

    char final_path[1200];
    char resolved_path[1200];
    char parent[1200];
    char tmp_path[1280];
    if (!marker_path(final_path, sizeof(final_path), datadir))
        LOG_FAIL("install_consensus_bundle",
                 "marker write: datadir path too long (%s)", datadir);
    if (!platform_private_destination_resolve(
            final_path, resolved_path, sizeof(resolved_path), parent,
            sizeof(parent)))
        LOG_FAIL("install_consensus_bundle",
                 "marker write: unsafe/non-canonical datadir path (%s)",
                 datadir);

    char digest_hex[65];
    marker_encode_digest_hex(artifact_digest, digest_hex);

    char body[256];
    int body_len = snprintf(body, sizeof(body),
                            "zclassic23-consensus-bundle-installed v1\n"
                            "height=%d\n"
                            "artifact_digest=%s\n"
                            "installed_unix=%lld\n",
                            height, digest_hex,
                            (long long)time(NULL)); // platform-ok: human-facing install timestamp, not consensus timing
    if (!marker_body_length_valid(body_len, sizeof(body)))
        LOG_FAIL("install_consensus_bundle",
                 "marker write: body encoding failed");

    struct platform_private_file staging;
    if (!marker_create_staging_file(resolved_path, tmp_path, sizeof(tmp_path),
                                    &staging))
        LOG_FAIL("install_consensus_bundle",
                 "marker write: unique private staging failed: %s",
                 strerror(errno));

    if (!marker_commit_staging_file(&staging, body, body_len, tmp_path,
                                    resolved_path))
        LOG_FAIL("install_consensus_bundle",
                 "marker write: durable replace failed: %s", strerror(errno));
    if (!platform_private_parent_flush(parent))
        LOG_FAIL("install_consensus_bundle",
                 "marker write: parent durability failed: %s", strerror(errno));
    LOG_INFO("install_consensus_bundle",
             "consensus-bundle-installed marker written: %s (height=%d "
             "artifact_digest=%s)", resolved_path, height, digest_hex);
    return true;
}

bool boot_consensus_bundle_marker_exists(const char *datadir)
{
    char path[1200];
    if (!marker_path(path, sizeof(path), datadir))
        return false;
    struct platform_file_metadata metadata;
    return platform_file_metadata_read(path, &metadata) ==
           PLATFORM_FILE_METADATA_OK;
}

static bool marker_parse_height(const char *line, int32_t *height)
{
    if (strncmp(line, "height=", 7) != 0)
        return false;
    if (line[7] < '0' || line[7] > '9')
        return false;
    errno = 0;
    char *end = NULL;
    long long value = strtoll(line + 7, &end, 10);
    if (errno == ERANGE || value < 0 || value > INT32_MAX)
        return false;
    if (*end != '\0' && *end != '\n' && *end != '\r')
        return false;
    *height = (int32_t)value;
    return true;
}

bool boot_consensus_bundle_marker_height(const char *datadir, int32_t *height)
{
    char path[1200];
    if (!height || !marker_path(path, sizeof(path), datadir))
        return false;
    FILE *fp = fopen(path, "r"); // platform-ok: bounded read of our own small marker
    if (!fp)
        return false;
    char line[256];
    bool found = false;
    int lines = 0;
    while (!found && lines++ < 8 && fgets(line, sizeof(line), fp)) {
        found = marker_parse_height(line, height);
    }
    fclose(fp);
    return found;
}

static bool marker_timestamp_complete(const char *body, size_t size, size_t at)
{
    size_t start = at;
    while (at < size && body[at] >= '0' && body[at] <= '9')
        ++at;
    return at > start && at + 1 == size && body[at] == '\n';
}

bool boot_consensus_bundle_marker_matches(const char *datadir, int32_t height,
                                         const uint8_t artifact_digest[32])
{
    char path[1200], body[257], expected[224], hex[65];
    if (!artifact_digest || height < 0 ||
        !marker_path(path, sizeof(path), datadir))
        return false;
    FILE *fp = fopen(path, "r"); // platform-ok: bounded installed-marker read
    if (!fp)
        return false;
    size_t size = fread(body, 1, sizeof(body), fp);
    bool readable = !ferror(fp) && size < sizeof(body);
    fclose(fp);
    if (!readable)
        return false;
    body[size] = '\0';
    for (size_t i = 0; i < 32; ++i)
        snprintf(hex + i * 2, 3, "%02x", artifact_digest[i]);
    int n = snprintf(expected, sizeof(expected),
                     "zclassic23-consensus-bundle-installed v1\n"
                     "height=%d\nartifact_digest=%s\ninstalled_unix=",
                     height, hex);
    if (n <= 0 || (size_t)n >= sizeof(expected) || size <= (size_t)n ||
        memcmp(body, expected, (size_t)n) != 0)
        return false;
    return marker_timestamp_complete(body, size, (size_t)n);
}
