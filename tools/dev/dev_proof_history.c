/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: bounded read-only history of native proof failure archives. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "dev_proof.h"
#include "platform/directory_compat.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "sha3/sha3.h"
#include "test_group_catalog.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static bool history_positive(const char *text, int64_t *value)
{
    if (!text[0]) return false;
    for (const char *p = text; *p; p++)
        if (*p < '0' || *p > '9') return false;
    errno = 0;
    char *end = NULL;
    long long parsed = strtoll(text, &end, 10);
    if (errno || end == text || *end || parsed <= 0 || parsed > INT64_MAX) return false;
    *value = (int64_t)parsed;
    return true;
}

static bool request_oid(const char *text)
{
    size_t n = strlen(text);
    uint8_t decoded[32];
    return (n == 40 || n == 64) && zcl_hex_decode_lower(text, decoded, n / 2);
}

static bool request_roots(char *const *lines, struct zcl_dev_proof_request *out)
{
    for (size_t i = 0; i < 6; i++) {
        uint8_t decoded[32];
        if (strlen(lines[5 + i]) != 64 ||
            !zcl_hex_decode_lower(lines[5 + i], decoded, sizeof(decoded))) return false;
        memcpy(out->source.roots[i], lines[5 + i], 65);
    }
    out->source.present = true;
    return true;
}

static bool request_v2_lines(const char *text, size_t size,
    char copy[ZCL_DEV_PROOF_REQUEST_MAX], char *lines[11])
{
    if (!text || !size || size >= ZCL_DEV_PROOF_REQUEST_MAX ||
        memchr(text, 0, size) || text[size - 1] != '\n') return false;
    memcpy(copy, text, size); copy[size] = 0;
    char *next = copy;
    for (size_t i = 0; i < 11; i++) {
        lines[i] = next;
        char *nl = strchr(next, '\n');
        if (!nl) return false;
        *nl = 0; next = nl + 1;
    }
    return !*next;
}

bool zcl_dev_proof_request_decode(const char *text, size_t size,
    struct zcl_dev_proof_request *out)
{
    if (out) memset(out, 0, sizeof(*out));
    if (!out) return false;
    char copy[ZCL_DEV_PROOF_REQUEST_MAX], *lines[11];
    if (!request_v2_lines(text, size, copy, lines)) return false;
    struct zcl_dev_proof_request parsed = {0};
    if (strcmp(lines[0], "zcl.dev_proof_request.v2") ||
        !request_oid(lines[1]) || !request_oid(lines[2]) ||
        !history_positive(lines[3], &parsed.wall) ||
        !history_positive(lines[4], &parsed.monotonic) ||
        !request_roots(lines, &parsed)) return false;
    memcpy(parsed.local, lines[1], strlen(lines[1]) + 1);
    memcpy(parsed.base, lines[2], strlen(lines[2]) + 1);
    *out = parsed;
    return true;
}

static bool dp_binding_leaf(const char *leaf)
{
    size_t n = strcspn(leaf, "-");
    if (n != 40 && n != 64) return false;
    return strlen(leaf) == 2 * n + 8 && leaf[2 * n + 1] == '.' &&
        strspn(leaf, "0123456789abcdef") == n &&
        strspn(leaf + n + 1, "0123456789abcdef") == n &&
        strspn(leaf + 2 * n + 2, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == 6;
}

static bool dp_binding_tail(const char *tail, char attempt[144], char request[65], size_t payload)
{
    char decimal[32], canonical[384]; int used = 0;
    if (sscanf(tail, "\nzcl.dev_proof_failure_binding.v1\nattempt=%143[^\n]\n"
        "request_sha3=%64[^\n]\npayload_bytes=%31[^\n]\n%n", attempt, request, decimal, &used) != 3 ||
        !used || tail[used] || !dp_binding_leaf(attempt)) return false;
    if (strlen(request) != 64 || strspn(request, "0123456789abcdef") != 64 || !payload) return false;
    int n = snprintf(canonical, sizeof(canonical), "\nzcl.dev_proof_failure_binding.v1\n"
        "attempt=%s\nrequest_sha3=%s\npayload_bytes=%zu\n", attempt, request, payload);
    return n > 0 && n < (int)sizeof(canonical) && strcmp(canonical, tail) == 0;
}

int zcl_dev_proof_failure_binding_decode(const char *text, size_t size,
    char attempt[144], char request_sha3[65], size_t *payload_size)
{
    static const char marker[] = "\nzcl.dev_proof_failure_binding.v1\n";
    char record[2049];
    if (!text || !attempt || !request_sha3 || !payload_size || size > 2048 || memchr(text, 0, size)) return -1;
    memcpy(record, text, size); record[size] = 0;
    char *tail = strstr(record, marker);
    if (!tail) return 0;
    if (strstr(tail + 1, marker)) return -1;
    size_t payload = (size_t)(tail - record);
    if (!dp_binding_tail(tail, attempt, request_sha3, payload)) return -1;
    *payload_size = payload;
    return 1;
}

static bool history_priority_component_valid(const char *p, size_t n)
{
    if (!n || (n == 1 && p[0] == '.') ||
        (n == 2 && p[0] == '.' && p[1] == '.')) return false;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)p[i] < 0x20 || (unsigned char)p[i] == 0x7f) return false;
    return true;
}

static bool history_priority_path_valid(const char *path)
{
    if (!path || !*path || *path == '/' || strlen(path) >= 4096) return false;
    const char *p = path;
    while (*p) {
        size_t n = strcspn(p, "/");
        if (!history_priority_component_valid(p, n)) return false;
        p += n;
        if (*p && !*++p) return false;
    }
    return true;
}

static bool history_priority_name(const char *digest, char id[ZCL_TEST_GROUP_FULL_MAX])
{
    const char *name = digest + 5;
    size_t n = strcspn(name, ":\r\n ");
    if (!n || n >= ZCL_TEST_GROUP_FULL_MAX || name[n] != ':') return false;
    memcpy(id, name, n); id[n] = '\0';
    return zcl_test_group_catalog_contains(id);
}

bool zcl_dev_proof_history_test_group(const struct zcl_dev_proof_history_failure *failure,
    char *out, size_t cap)
{
    if (!out || !cap) return false;
    out[0] = '\0';
    char id[ZCL_TEST_GROUP_FULL_MAX];
    if (!failure || !failure->attempt_binding_valid ||
        failure->classification != ZCL_PROOF_HISTORY_FAILURE ||
        !memchr(failure->digest, '\0', sizeof(failure->digest)) ||
        strncmp(failure->digest, "test ", 5) ||
        !history_priority_name(failure->digest, id) || strlen(id) >= cap)
        return false;
    memcpy(out, id, strlen(id) + 1);
    return true;
}

static bool history_priority_group_args(const struct zcl_dev_proof_history_failure *failure,
    const char *const *selected, size_t count, const char *out, size_t cap)
{
    return failure && out && cap && count <= 4096 && (!count || selected);
}

enum zcl_failure_priority_match zcl_dev_proof_failure_priority_group(
    const struct zcl_dev_proof_history_failure *failure,
    const char *const *selected, size_t selected_count,
    char *group_out, size_t cap)
{
    if (!history_priority_group_args(failure, selected, selected_count, group_out, cap))
        return ZCL_FAILURE_PRIORITY_INVALID;
    group_out[0] = '\0';
    if (!memchr(failure->digest, '\0', sizeof(failure->digest)))
        return ZCL_FAILURE_PRIORITY_INVALID;
    if (failure->classification != ZCL_PROOF_HISTORY_FAILURE ||
        strncmp(failure->digest, "test ", 5) != 0)
        return ZCL_FAILURE_PRIORITY_NO_MATCH;
    char id[ZCL_TEST_GROUP_FULL_MAX];
    if (!history_priority_name(failure->digest, id) || strlen(id) >= cap)
        return ZCL_FAILURE_PRIORITY_INVALID;
    for (size_t i = 0; i < selected_count; i++)
        if (selected[i] && strcmp(selected[i], id) == 0) {
            if (!failure->attempt_binding_valid) return ZCL_FAILURE_PRIORITY_INVALID;
            memcpy(group_out, id, strlen(id) + 1);
            return ZCL_FAILURE_PRIORITY_MATCH;
        }
    return ZCL_FAILURE_PRIORITY_NO_MATCH;
}

static bool history_priority_intersects(const char *const *a, size_t na,
                                        const char *const *b, size_t nb)
{
    for (size_t i = 0; i < na; i++)
        for (size_t j = 0; j < nb; j++)
            if (strcmp(a[i], b[j]) == 0) return true;
    return false;
}

static bool history_priority_paths_valid(const char *const *paths, size_t n)
{
    if (n > 4096 || (n && !paths)) return false;
    for (size_t i = 0; i < n; i++)
        if (!history_priority_path_valid(paths[i])) return false;
    return true;
}

enum zcl_failure_priority_match zcl_dev_proof_failure_priority_match(
    const struct zcl_dev_proof_history_failure *failure,
    const char *const *historical_paths, size_t historical_count,
    const char *const *changed_paths, size_t changed_count,
    const char *const *selected_groups, size_t selected_count,
    char *group_out, size_t group_cap)
{
    if (group_out && group_cap) group_out[0] = '\0';
    if (!failure || !group_out || !group_cap || selected_count > 4096 ||
        (selected_count && !selected_groups) ||
        !history_priority_paths_valid(historical_paths, historical_count) ||
        !history_priority_paths_valid(changed_paths, changed_count))
        return ZCL_FAILURE_PRIORITY_INVALID;
    enum zcl_failure_priority_match match = zcl_dev_proof_failure_priority_group(
        failure, selected_groups, selected_count, group_out, group_cap);
    if (match != ZCL_FAILURE_PRIORITY_MATCH) return match;
    if (history_priority_intersects(historical_paths, historical_count,
                                    changed_paths, changed_count)) return match;
    group_out[0] = '\0';
    return ZCL_FAILURE_PRIORITY_NO_MATCH;
}
#if !defined(_WIN32)
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#define HISTORY_ENTRIES_MAX 4096u

static bool history_private(const struct stat *st, bool directory)
{
    return st->st_uid == geteuid() &&
           (st->st_mode & (S_IWGRP | S_IWOTH)) == 0 &&
           (directory ? S_ISDIR(st->st_mode) : S_ISREG(st->st_mode));
}

static int history_directory(int parent, const char *leaf)
{
    int fd = openat(parent, leaf, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    struct stat st;
    if (fd < 0) return -1;
    if (fstat(fd, &st) == 0 && history_private(&st, true)) return fd;
    (void)close(fd);
    errno = EINVAL;
    return -1;
}

static bool history_read(int fd, char *text, size_t size)
{
    size_t used = 0;
    while (used < size) {
        ssize_t n = read(fd, text + used, size - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        used += (size_t)n;
    }
    char extra;
    return read(fd, &extra, 1) == 0 && memchr(text, 0, size) == NULL;
}

static bool history_text_shape(const char *text, size_t size)
{
    for (size_t i = 0; i < size; i++) {
        unsigned char c = (unsigned char)text[i];
        if ((c < 32 && c != '\n' && c != '\t') || c == 127) return false;
    }
    return true;
}

/* 1 complete text, 0 absent, -1 unsafe/malformed. No path from record bytes. */
static int history_text(int parent, const char *leaf, char *text, size_t cap)
{
    int fd = openat(parent, leaf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && history_private(&st, false) &&
              st.st_size > 0 && (uint64_t)st.st_size < cap;
    if (ok) ok = history_read(fd, text, (size_t)st.st_size) &&
                 history_text_shape(text, (size_t)st.st_size);
    (void)close(fd);
    if (!ok) return -1;
    text[(size_t)st.st_size] = 0;
    return 1;
}

static bool history_pair_leaf(const char *leaf,
                              struct zcl_dev_proof_history_failure *out)
{
    size_t n = strcspn(leaf, "-");
    if (n != 40 && n != 64) return false;
    size_t len = strlen(leaf);
    if (len != 2 * n + 8 || leaf[2 * n + 1] != '.') return false;
    static const char hex[] = "0123456789abcdef";
    static const char suffix[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    if (strspn(leaf, hex) != n || strspn(leaf + n + 1, hex) != n ||
        strspn(leaf + 2 * n + 2, suffix) != 6) return false;
    memcpy(out->local, leaf, n);
    memcpy(out->base, leaf + n + 1, n);
    memcpy(out->attempt, leaf, len + 1);
    return true;
}

static void history_hash(const char *domain, const char *text, char out[65])
{
    struct sha3_256_ctx sha;
    uint8_t digest[32];
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, strlen(domain) + 1);
    sha3_256_write(&sha, (const uint8_t *)text, strlen(text));
    sha3_256_finalize(&sha, digest);
    zcl_hex_encode(digest, sizeof(digest), out);
}

static bool history_lines(char *text, char **lines, size_t count)
{
    char *next = text;
    for (size_t i = 0; i < count; i++) {
        lines[i] = next;
        char *nl = strchr(next, '\n');
        if (!nl) return false;
        *nl = 0;
        next = nl + 1;
    }
    return !*next;
}

static bool history_request(int fd, struct zcl_dev_proof_history_failure *out,
                             char root[65], char observation_root[65])
{
    char text[ZCL_DEV_PROOF_REQUEST_MAX], *lines[5];
    if (history_text(fd, "request", text, sizeof(text)) != 1) return false;
    history_hash("zcl.dev_proof_failure_recorded.request.v1", text, root);
    history_hash("zcl.dev_proof_failure_observed.request.v1", text, observation_root);
    if (strncmp(text, "zcl.dev_proof_request.v2\n", 25) == 0) {
        struct zcl_dev_proof_request request;
        if (!zcl_dev_proof_request_decode(text, strlen(text), &request) ||
            strcmp(request.local, out->local) || strcmp(request.base, out->base)) return false;
        out->request_started_unix = request.wall;
        out->request_started_monotonic_us = request.monotonic;
        out->request_source = request.source;
        return true;
    }
    if (strlen(text) >= 320) return false; /* retain the legacy v1 byte ceiling */
    return history_lines(text, lines, 5) &&
           strcmp(lines[0], "zcl.dev_proof_request.v1") == 0 &&
           strcmp(lines[1], out->local) == 0 &&
           strcmp(lines[2], out->base) == 0 &&
           history_positive(lines[3], &out->request_started_unix) &&
           history_positive(lines[4], &out->request_started_monotonic_us);
}

static bool history_time_fields(char *text, const char *schema,
                                 const char *wall_key, const char *mono_key, char *values[7])
{
    char *lines[8];
    const char *const keys[] = {"attempt=", "local=", "base=", "request_sha3=",
        "failure_sha3=", wall_key, mono_key};
    if (!history_lines(text, lines, 8) ||
        strcmp(lines[0], schema) != 0) return false;
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        size_t n = strlen(keys[i]);
        if (strncmp(lines[i + 1], keys[i], n) != 0) return false;
        values[i] = lines[i + 1] + n;
    }
    return true;
}

static bool history_time_binding(char *const values[7],
    const struct zcl_dev_proof_history_failure *out,
    const char *request, const char *failure, int64_t *wall, int64_t *mono)
{
    /* Equal-to-computed roots also pins exact 64-character lowercase hex. */
    return strcmp(values[0], out->attempt) == 0 &&
           strcmp(values[1], out->local) == 0 && strcmp(values[2], out->base) == 0 &&
           strcmp(values[3], request) == 0 && strcmp(values[4], failure) == 0 &&
           history_positive(values[5], wall) && history_positive(values[6], mono) &&
           *wall >= out->request_started_unix && *mono >= out->request_started_monotonic_us;
}

static void history_time(int logs, struct zcl_dev_proof_history_failure *out,
                          const char *request, const char *failure)
{
    char text[1024], *values[7];
    int result = history_text(logs, "failure-time.v1", text, sizeof(text));
    if (result == 0) return;
    out->time_state = ZCL_PROOF_HISTORY_TIME_UNUSABLE;
    int64_t wall, mono;
    if (result != 1 || !history_time_fields(text, "zcl.dev_proof_failure_recorded.v1",
        "recorded_unix=", "recorded_monotonic_us=", values) ||
        !history_time_binding(values, out, request, failure, &wall, &mono)) return;
    out->time_state = ZCL_PROOF_HISTORY_TIME_BOUND_RECORDING;
    out->recorded_unix = wall;
    out->recorded_monotonic_us = mono;
}

static void history_observation(int logs, struct zcl_dev_proof_history_failure *out,
                                 const char *request, const char *failure)
{
    char text[1024], *values[7];
    int result = history_text(logs, "failure-observed.v1", text, sizeof(text));
    if (result == 0) return;
    out->observation_state = ZCL_PROOF_HISTORY_OBSERVATION_UNUSABLE;
    int64_t wall, mono;
    /* An observer must not launder corrupt producer metadata into timed use. */
    if (out->time_state == ZCL_PROOF_HISTORY_TIME_UNUSABLE || result != 1 ||
        !history_time_fields(text, "zcl.dev_proof_failure_observed.v1",
            "observed_upper_unix=", "observed_upper_monotonic_us=", values) ||
        !history_time_binding(values, out, request, failure, &wall, &mono)) return;
    out->observation_state = ZCL_PROOF_HISTORY_OBSERVATION_BOUND_UPPER;
    out->observed_upper_unix = wall;
    out->observed_upper_monotonic_us = mono;
}

static bool history_failure(char *text, struct zcl_dev_proof_history_failure *out)
{
    size_t first = strcspn(text, "\n");
    if (!first || first >= sizeof(out->reason)) return false;
    /* The native writer accepts contextual reason text, not a token enum. */
    if (memchr(text, '\t', first) != NULL) return false;
    memcpy(out->reason, text, first);
    const char *digest = text[first] ? text + first + 1 : "";
    memcpy(out->digest, digest, strlen(digest) + 1);
    if (zcl_dev_proof_failure_interrupted(out->reason))
        out->classification = ZCL_PROOF_HISTORY_INTERRUPTED;
    else if (strcmp(out->reason, "proof_producer_source_mismatch") == 0 ||
             strcmp(out->reason, "proof_producer_source_id_unavailable") == 0)
        out->classification = ZCL_PROOF_HISTORY_NO_VERDICT;
    else
        out->classification = ZCL_PROOF_HISTORY_FAILURE;
    return true;
}

static bool history_archive(int logs, char *text, struct zcl_dev_proof_history_failure *out,
    const char request[65], const char observed_request[65])
{
    char failure[65], observed_failure[65], bound_attempt[144], bound_request[65]; size_t payload;
    history_hash("zcl.dev_proof_failure_recorded.failure.v1", text, failure);
    memcpy(out->request_sha3, request, sizeof(out->request_sha3));
    memcpy(out->archive_sha3, failure, sizeof(out->archive_sha3));
    history_time(logs, out, request, failure);
    history_hash("zcl.dev_proof_failure_observed.failure.v1", text, observed_failure);
    history_observation(logs, out, observed_request, observed_failure);
    if (zcl_dev_proof_failure_binding_decode(text, strlen(text), bound_attempt, bound_request, &payload) == 1 &&
        strcmp(bound_attempt, out->attempt) == 0 && strcmp(bound_request, request) == 0) {
        out->attempt_binding_valid = true;
        text[payload] = 0; /* metadata never becomes learned gate evidence */
    }
    return history_failure(text, out);
}

static int history_attempt(int parent, const char *leaf,
                           struct zcl_dev_proof_history_failure *out)
{
    /* Only exact native mkdtemp names qualify; unrelated entries are ignored. */
    if (!history_pair_leaf(leaf, out)) return 0;
    int fd = history_directory(parent, leaf);
    if (fd < 0) return -1;
    int logs = history_directory(fd, "logs");
    if (logs < 0) {
        int error = errno;
        (void)close(fd);
        return error == ENOENT ? 0 : -1;
    }
    char text[2049], request[65], observed_request[65];
    int result = history_text(logs, "failure.txt", text, sizeof(text));
    if (result == 1) {
        if (!history_request(fd, out, request, observed_request) ||
            !history_archive(logs, text, out, request, observed_request)) result = -1;
    }
    (void)close(logs);
    (void)close(fd);
    return result;
}

static enum zcl_dev_proof_history_result history_walk(int fd,
    bool (*visit)(const struct zcl_dev_proof_history_failure *, void *), void *context)
{
    DIR *dir = fdopendir(fd);
    if (!dir) { (void)close(fd); return ZCL_PROOF_HISTORY_UNAVAILABLE; }
    size_t count = 0;
    enum zcl_dev_proof_history_result result = ZCL_PROOF_HISTORY_COMPLETE;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            if (errno) result = ZCL_PROOF_HISTORY_UNAVAILABLE;
            break;
        }
        if (++count > HISTORY_ENTRIES_MAX) { result = ZCL_PROOF_HISTORY_LIMIT; break; }
        struct zcl_dev_proof_history_failure record = {0};
        int read_result = history_attempt(dirfd(dir), entry->d_name, &record);
        if (read_result < 0) { result = ZCL_PROOF_HISTORY_INVALID; break; }
        if (read_result == 1 && !visit(&record, context)) {
            result = ZCL_PROOF_HISTORY_LIMIT;
            break;
        }
    }
    (void)closedir(dir);
    return result;
}
static enum zcl_dev_proof_history_result history_store(const char *canonical_root,
                                                       int *store)
{
    *store = -1;
    char actual[PATH_MAX];
    if (!canonical_root ||
        !platform_directory_canonical_real(canonical_root, actual, sizeof(actual)) ||
        strcmp(actual, canonical_root) != 0) return ZCL_PROOF_HISTORY_INVALID;
    int fd = open(canonical_root, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0) return ZCL_PROOF_HISTORY_UNAVAILABLE;
    const char *parts[] = {".cache", "zcl-dev-proof", "attempts"};
    for (size_t i = 0; i < sizeof(parts) / sizeof(parts[0]); i++) {
        int next = history_directory(fd, parts[i]);
        int error = errno;
        (void)close(fd);
        if (next < 0) return error == ENOENT ? ZCL_PROOF_HISTORY_COMPLETE
                                           : ZCL_PROOF_HISTORY_INVALID;
        fd = next;
    }
    *store = fd;
    return ZCL_PROOF_HISTORY_COMPLETE;
}

static int history_advisory_compare(const void *a, const void *b)
{
    return strcmp(a, b);
}

static enum zcl_dev_proof_history_result history_advisory_list(
    DIR *dir, char (*leaves)[144], size_t *count)
{
    size_t scanned = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) return errno ? ZCL_PROOF_HISTORY_UNAVAILABLE : ZCL_PROOF_HISTORY_COMPLETE;
        if (++scanned > HISTORY_ENTRIES_MAX) return ZCL_PROOF_HISTORY_LIMIT;
        struct zcl_dev_proof_history_failure item = {0};
        if (!history_pair_leaf(entry->d_name, &item)) continue;
        memcpy(leaves[(*count)++], item.attempt, sizeof(item.attempt));
    }
}

static enum zcl_dev_proof_history_result history_advisory_walk(
    int fd, bool (*visit)(const struct zcl_dev_proof_history_failure *, void *),
    void *context, size_t *ignored)
{
    DIR *dir = fdopendir(fd);
    if (!dir) { close(fd); return ZCL_PROOF_HISTORY_UNAVAILABLE; }
    char (*leaves)[144] = zcl_calloc(HISTORY_ENTRIES_MAX, sizeof(*leaves), "priority history");
    if (!leaves) { closedir(dir); return ZCL_PROOF_HISTORY_UNAVAILABLE; }
    size_t count = 0;
    enum zcl_dev_proof_history_result result = history_advisory_list(dir, leaves, &count);
    if (result == ZCL_PROOF_HISTORY_COMPLETE) {
        qsort(leaves, count, sizeof(*leaves), history_advisory_compare);
        for (size_t i = 0; i < count; i++) {
            struct zcl_dev_proof_history_failure record = {0};
            int r = history_attempt(dirfd(dir), leaves[i], &record);
            if (r < 0) { (*ignored)++; continue; }
            if (r == 1 && !visit(&record, context)) { result = ZCL_PROOF_HISTORY_LIMIT; break; }
        }
    }
    free(leaves); closedir(dir);
    return result;
}
#endif

enum zcl_dev_proof_history_result zcl_dev_proof_history_failures(
    const char *canonical_root,
    bool (*visit)(const struct zcl_dev_proof_history_failure *, void *), void *context)
{
#if defined(_WIN32)
    (void)canonical_root; (void)visit; (void)context;
    return ZCL_PROOF_HISTORY_UNAVAILABLE;
#else
    if (!visit) return ZCL_PROOF_HISTORY_INVALID;
    int fd;
    enum zcl_dev_proof_history_result result = history_store(canonical_root, &fd);
    return result == ZCL_PROOF_HISTORY_COMPLETE && fd >= 0
        ? history_walk(fd, visit, context) : result;
#endif
}

enum zcl_dev_proof_history_result zcl_dev_proof_history_advisory(
    const char *canonical_root,
    bool (*visit)(const struct zcl_dev_proof_history_failure *, void *),
    void *context, size_t *ignored)
{
    if (ignored) *ignored = 0;
#if defined(_WIN32)
    (void)canonical_root; (void)visit; (void)context;
    return ZCL_PROOF_HISTORY_UNAVAILABLE;
#else
    if (!visit || !ignored) return ZCL_PROOF_HISTORY_INVALID;
    int fd;
    enum zcl_dev_proof_history_result result = history_store(canonical_root, &fd);
    return result == ZCL_PROOF_HISTORY_COMPLETE && fd >= 0
        ? history_advisory_walk(fd, visit, context, ignored) : result;
#endif
}

bool zcl_dev_proof_history_failure_read(const char *canonical_root,
    const char *attempt, struct zcl_dev_proof_history_failure *out)
{
#if defined(_WIN32)
    (void)canonical_root; (void)attempt; (void)out;
    return false;
#else
    if (!attempt || !out) return false;
    memset(out, 0, sizeof(*out));
    if (!history_pair_leaf(attempt, out)) return false;
    int fd;
    if (history_store(canonical_root, &fd) != ZCL_PROOF_HISTORY_COMPLETE || fd < 0) return false;
    int result = history_attempt(fd, attempt, out);
    (void)close(fd);
    return result == 1;
#endif
}

bool zcl_dev_proof_history_failure_read_from(const char *attempts_dir,
    const char *attempt, struct zcl_dev_proof_history_failure *out)
{
#if defined(_WIN32)
    (void)attempts_dir; (void)attempt; (void)out;
    return false;
#else
    char actual[PATH_MAX];
    struct stat st;
    if (!attempts_dir || !attempt || !out ||
        !platform_directory_canonical_real(attempts_dir, actual, sizeof(actual)))
        return false;
    memset(out, 0, sizeof(*out));
    if (!history_pair_leaf(attempt, out)) return false;
    int fd = open(actual, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0) return false;
    bool valid = fstat(fd, &st) == 0 && history_private(&st, true) &&
                 history_attempt(fd, attempt, out) == 1;
    (void)close(fd);
    return valid;
#endif
}
