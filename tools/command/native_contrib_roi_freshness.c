/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: rank a volunteer job by needle density, and refuse a claim
 * when an owned blob drifted, the interface pin drifted, or a hot
 * path is still inside its soft lease. Pure C23, no allocation. */
#include "command/native_contrib_roi_freshness.h"

#include "base/hex.h"
#include "command/native_contrib_schema.h"
#include "sha3/sha3.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(_WIN32)
#include <windows.h>
#endif

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif
#ifndef O_BINARY
#define O_BINARY 0
#endif

enum {
    ROI_PATCH_S = 1200,
    ROI_VERIFY_S = 300,
    ROI_PENALTY_CAP = 30000,
    ROI_FILE_MAX = 512 * 1024,
    ROI_CHUNK = 4096,
    ROI_PIN_MAX = 8
};

static void roi_text(char *dst, size_t cap, const char *src)
{
    size_t i = 0;
    if (!dst || cap == 0) return;
    if (!src) src = "";
    while (src[i] != '\0' && i + 1u < cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static void roi_fail(struct zcl_contrib_freshness_report *out, const char *why)
{
    if (!out) return;
    out->fresh = false;
    roi_text(out->reason, sizeof out->reason, why ? why : "fail");
}

uint32_t zcl_contrib_compute_roi_score(uint32_t needle_weight,
                                       uint32_t mission_urgency_bps,
                                       uint32_t historical_land_bps,
                                       uint32_t est_tokens,
                                       uint32_t contention_penalty_bps)
{
    uint32_t urg, land, tok, cont;
    uint64_t num, den, q;
    if (needle_weight == 0u) return 0u;
    if (mission_urgency_bps < 5000u) urg = 5000u;
    else if (mission_urgency_bps > 20000u) urg = 20000u;
    else urg = mission_urgency_bps;
    if (historical_land_bps < 1000u) land = 1000u;
    else if (historical_land_bps > 10000u) land = 10000u;
    else land = historical_land_bps;
    tok = est_tokens < 500u ? 500u : est_tokens;
    cont = contention_penalty_bps > 30000u ? 30000u : contention_penalty_bps;
    num = (uint64_t)needle_weight * (uint64_t)urg;
    num *= (uint64_t)land;
    den = (uint64_t)tok * (10000ull + (uint64_t)cont);
    q = num / den;
    if (q > (uint64_t)UINT32_MAX) return UINT32_MAX;
    return (uint32_t)q;
}

static size_t roi_trim_slash(const char *s, size_t n)
{
    while (n > 1 && (s[n - 1] == '/' || s[n - 1] == '\\')) n--;
    return n;
}

static bool roi_join(char *out, size_t cap, const char *root, const char *rel)
{
    size_t n;
    size_t m;
    size_t i;
    if (!out || !root || !rel) return false;
    n = roi_trim_slash(root, strlen(root));
    m = strlen(rel);
    if (n == 0 || m == 0) return false;
    if (n + 2 >= cap) return false;
    if (m >= cap - n - 1) return false;
    for (i = 0; i < n; i++) out[i] = root[i];
    out[n] = '/';
    for (i = 0; i < m; i++) out[n + 1 + i] = rel[i];
    out[n + 1 + m] = '\0';
    return true;
}

static int roi_open(const char *path, struct zcl_contrib_freshness_report *out)
{
#if !defined(_WIN32)
    struct stat st;
    int fd = -1;
    memset(&st, 0, sizeof st);
    if (lstat(path, &st) != 0)
        return roi_fail(out, "missing_file"), -1;
    if (S_ISLNK(st.st_mode)) return roi_fail(out, "symlink"), -1;
    if (!S_ISREG(st.st_mode)) return roi_fail(out, "not_regular"), -1;
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return roi_fail(out, errno == ELOOP ? "symlink" : "open_failed"), -1;
    return fd;
#else
    DWORD attrs = GetFileAttributesA(path);
    int fd = -1;
    if (attrs == INVALID_FILE_ATTRIBUTES)
        return roi_fail(out, "missing_file"), -1;
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        return roi_fail(out, "symlink"), -1;
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0)
        return roi_fail(out, "not_regular"), -1;
    fd = open(path, O_RDONLY | O_BINARY);
    if (fd < 0) return roi_fail(out, "open_failed"), -1;
    return fd;
#endif
}

static bool roi_hash_fd(int fd, char hex[65],
                        struct zcl_contrib_freshness_report *out)
{
    struct stat st;
    struct sha3_256_ctx ctx;
    unsigned char chunk[ROI_CHUNK];
    unsigned char dig[SHA3_256_OUTPUT_SIZE];
    uint64_t left = 0;
    memset(&st, 0, sizeof st);
    memset(chunk, 0, sizeof chunk);
    memset(dig, 0, sizeof dig);
    memset(hex, 0, 65);
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
        return roi_fail(out, "not_regular"), false;
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)ROI_FILE_MAX)
        return roi_fail(out, "too_large"), false;
    left = (uint64_t)st.st_size;
    sha3_256_init(&ctx);
    while (left > 0) {
        size_t want = left > (uint64_t)ROI_CHUNK ? (size_t)ROI_CHUNK
                                                 : (size_t)left;
        ssize_t n = read(fd, chunk, want);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 || (uint64_t)n > left)
            return roi_fail(out, "read_failed"), false;
        sha3_256_write(&ctx, chunk, (size_t)n);
        left -= (uint64_t)n;
    }
    sha3_256_finalize(&ctx, dig);
    zcl_hex_encode(dig, sizeof dig, hex);
    return true;
}

static bool roi_hex64(const char *got, const char *exp)
{
    size_t i;
    if (!got || !exp) return false;
    for (i = 0; i < 64; i++) {
        if (got[i] == '\0' || got[i] != exp[i]) return false;
    }
    return got[64] == '\0' && exp[64] == '\0';
}

static bool roi_one(const char *root, const struct zcl_contrib_file_pin *pin,
                    struct zcl_contrib_freshness_report *out)
{
    char full[PATH_MAX];
    char hex[65];
    int fd = -1;
    bool ok = false;
    memset(full, 0, sizeof full);
    memset(hex, 0, sizeof hex);
    if (!pin || !zcl_contrib_path_ok(pin->rel_path))
        return roi_fail(out, "bad_path"), false;
    if (!roi_join(full, sizeof full, root, pin->rel_path))
        return roi_fail(out, "bad_path"), false;
    fd = roi_open(full, out);
    if (fd < 0) return false;
    ok = roi_hash_fd(fd, hex, out);
    if (close(fd) != 0) return roi_fail(out, "read_failed"), false;
    if (!ok) return false;
    if (!roi_hex64(hex, pin->expected_blob_sha3_hex))
        return roi_fail(out, "blob_drifted"), false;
    return true;
}

static bool roi_span(const char *a, const char *b, size_t n)
{
    size_t i;
    if (!a || !b) return false;
    for (i = 0; i < n; i++) {
        if (a[i] != b[i]) return false;
        if (a[i] == '\0') return true;
    }
    return false;
}

static bool roi_iface(const char *expect, const char *local,
                      struct zcl_contrib_freshness_report *out)
{
    if (!expect || expect[0] == '\0') return true;
    if (!local || !roi_span(expect, local, 65))
        return roi_fail(out, "iface_drifted"), false;
    return true;
}

static bool roi_root(const char *root, struct zcl_contrib_freshness_report *out)
{
    struct stat st;
    memset(&st, 0, sizeof st);
    if (!root || root[0] == '\0') return roi_fail(out, "bad_root"), false;
    if (stat(root, &st) != 0 || !S_ISDIR(st.st_mode))
        return roi_fail(out, "bad_root"), false;
    return true;
}

bool zcl_contrib_check_freshness(const char *repo_root,
                                 const struct zcl_contrib_file_pin *pins,
                                 size_t pin_count,
                                 const char *expected_iface_sha3_hex,
                                 const char *local_iface_sha3_hex,
                                 struct zcl_contrib_freshness_report *out)
{
    size_t i;
    if (!out) return false;
    memset(out, 0, sizeof *out);
    out->first_drifted_index = SIZE_MAX;
    if (!repo_root || !pins || pin_count < 1u ||
        pin_count > (size_t)ROI_PIN_MAX)
        return roi_fail(out, "bad_args"), false;
    if (!roi_root(repo_root, out)) return false;
    for (i = 0; i < pin_count; i++) {
        if (!roi_one(repo_root, &pins[i], out)) {
            out->first_drifted_index = i;
            return false;
        }
        out->files_checked++;
    }
    if (!roi_iface(expected_iface_sha3_hex, local_iface_sha3_hex, out))
        return false;
    out->fresh = true;
    roi_text(out->reason, sizeof out->reason, "fresh");
    return true;
}

static bool roi_age_under(int64_t claimed, int64_t now, int64_t window)
{
    if (claimed > now) return false;
    if (claimed >= 0) return now - claimed < window;
    if (now < 0) return now - claimed < window;
    if (claimed < -window) return false;
    return now < window + claimed;
}

static bool roi_owned(const char *rel, const char *const *owned, size_t n)
{
    size_t i;
    if (!rel || rel[0] == '\0') return false;
    for (i = 0; i < n; i++) {
        if (owned[i] && strcmp(owned[i], rel) == 0) return true;
    }
    return false;
}

static int roi_lease_kind(const struct zcl_contrib_lease_entry *e, int64_t now)
{
    int64_t window = ROI_PATCH_S;
    if (!e) return 0;
    if (e->is_verify_role) window = ROI_VERIFY_S;
    if (!roi_age_under(e->claimed_at_unix, now, window)) return 0;
    if (e->is_verify_role) return 2;
    return 1;
}

static void roi_bump(uint32_t *n)
{
    if (*n < UINT32_MAX) *n += 1u;
}

static uint32_t roi_penalty(uint32_t patches, uint32_t rejects)
{
    uint64_t sum = (uint64_t)patches * 10000ull;
    sum += (uint64_t)rejects * 5000ull;
    if (sum > (uint64_t)ROI_PENALTY_CAP) return (uint32_t)ROI_PENALTY_CAP;
    return (uint32_t)sum;
}

bool zcl_contrib_eval_contention(const char *const *owned_paths,
                                 size_t owned_count,
                                 const struct zcl_contrib_lease_entry *leases,
                                 size_t lease_count,
                                 uint32_t rebase_rejects_6h,
                                 int64_t now_unix,
                                 struct zcl_contrib_contention_state *out)
{
    size_t i;
    if (!out) return false;
    memset(out, 0, sizeof *out);
    out->verify_slot_available = true;
    if (owned_count > 0 && !owned_paths) return false;
    if (lease_count > 0 && !leases) return false;
    for (i = 0; i < lease_count; i++) {
        int kind = 0;
        if (!roi_owned(leases[i].rel_path, owned_paths, owned_count))
            continue;
        kind = roi_lease_kind(&leases[i], now_unix);
        if (kind == 1) roi_bump(&out->active_patch_claims);
        if (kind == 2) roi_bump(&out->active_verify_claims);
    }
    out->rebase_rejects_6h = rebase_rejects_6h;
    out->patch_lease_blocked = out->active_patch_claims > 0u;
    out->verify_slot_available = out->active_verify_claims < 2u;
    out->contention_penalty_bps =
        roi_penalty(out->active_patch_claims, rebase_rejects_6h);
    return true;
}
