/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: verify zcl.contrib_verdict.v1 rows against local git history. */
#include "command/native_contrib_verify.h"
#include "command/native_contrib_probe.h"
#include "command/native_contrib_spawn.h"

#include <string.h>
#include <sys/stat.h>

static const char k_card[] = "abcdefghijklmnopqrstuvwxyz0123456789-";
static const char k_ref[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-";

enum { CV_GIT_MS = 10000 };

struct cv_flags {
    int key;
    int card;
    int sub;
};

static bool cv_hex_span(const char *s, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        char c = s[i];
        if (c < '0' || (c > '9' && c < 'a') || c > 'f') return false;
    }
    return true;
}

static bool cv_hex_n(const char *s, size_t n)
{
    if (!s) return false;
    if (strlen(s) != n) return false;
    return cv_hex_span(s, n);
}

static bool cv_card_span(const char *s, size_t n)
{
    size_t i;
    if (n < 3 || n > 64) return false;
    for (i = 0; i < n; i++) {
        if (!strchr(k_card, s[i])) return false;
    }
    return true;
}

static bool cv_put_hex(const char *v, size_t n, size_t want, char *dst, int *flag)
{
    if (n != want) return false;
    if (!cv_hex_span(v, want)) return false;
    if (*flag) return memcmp(dst, v, want) == 0;
    memcpy(dst, v, want);
    dst[want] = '\0';
    *flag = 1;
    return true;
}

static bool cv_put_card(const char *v, size_t n, char *dst, int *flag)
{
    if (!cv_card_span(v, n)) return false;
    if (*flag) return strlen(dst) == n && memcmp(dst, v, n) == 0;
    memcpy(dst, v, n);
    dst[n] = '\0';
    *flag = 1;
    return true;
}

static int cv_prefix(const char *p, size_t n, const char *name, size_t *at)
{
    size_t k = strlen(name);
    if (n < k || memcmp(p, name, k) != 0) return 0;
    *at = k;
    return 1;
}

static bool cv_apply(const char *p, size_t n, char *key, char *card, char *sub,
                     struct cv_flags *f)
{
    size_t at = 0;
    if (n && p[n - 1] == '\r') n--;
    if (cv_prefix(p, n, "Z23-Contrib-Key: ", &at))
        return cv_put_hex(p + at, n - at, 16, key, &f->key);
    if (cv_prefix(p, n, "Z23-Card: ", &at))
        return cv_put_card(p + at, n - at, card, &f->card);
    if (cv_prefix(p, n, "Z23-Submission-Sha256: ", &at))
        return cv_put_hex(p + at, n - at, 64, sub, &f->sub);
    return true;
}

bool zcl_contrib_parse_commit_trailers(const char *commit_msg, char key_fp16[17],
                                      char card_id[65], char submission_sha256[65])
{
    struct cv_flags f;
    const char *p;
    if (!commit_msg || !key_fp16 || !card_id || !submission_sha256) return false;
    memset(&f, 0, sizeof f);
    key_fp16[0] = '\0';
    card_id[0] = '\0';
    submission_sha256[0] = '\0';
    p = commit_msg;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        if (!cv_apply(p, n, key_fp16, card_id, submission_sha256, &f)) return false;
        if (!nl) break;
        p = nl + 1;
    }
    if (!f.key || !f.card) {
        key_fp16[0] = '\0';
        card_id[0] = '\0';
        submission_sha256[0] = '\0';
        return false;
    }
    return true;
}

static bool cv_controls(const char *s)
{
    const unsigned char *p;
    if (!s) return true;
    for (p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20 || *p == 0x7f) return true;
    }
    return false;
}

static const char *cv_cut(const char *p)
{
    const char *slash = strchr(p, '/');
    const char *back = strchr(p, '\\');
    if (!slash) return back;
    if (!back) return slash;
    return slash < back ? slash : back;
}

static bool cv_dotdot(const char *s)
{
    const char *p;
    if (!s) return true;
    p = s;
    while (*p) {
        const char *cut = cv_cut(p);
        size_t n = cut ? (size_t)(cut - p) : strlen(p);
        if (n == 2 && p[0] == '.' && p[1] == '.') return true;
        if (!cut) return false;
        p = cut + 1;
    }
    return false;
}

static bool cv_repo_ok(const char *root)
{
    struct stat st;
    if (!root || root[0] == '\0' || root[0] == '-') return false;
    if (strlen(root) > 512) return false;
    if (cv_controls(root) || cv_dotdot(root)) return false;
    if (stat(root, &st) != 0) return false;
    return S_ISDIR(st.st_mode);
}

static bool cv_ref_body(const char *s)
{
    const unsigned char *p;
    for (p = (const unsigned char *)s; *p; p++) {
        if (!strchr(k_ref, (char)*p)) return false;
    }
    return true;
}

static bool cv_ref_ok(const char *ref)
{
    if (!ref || ref[0] == '\0' || ref[0] == '-') return false;
    if (strstr(ref, "..")) return false;
    if (strstr(ref, "@{")) return false;
    if (strlen(ref) > 255) return false;
    return cv_ref_body(ref);
}

static const char *cv_ref_or_head(const char *ref)
{
    if (!ref || ref[0] == '\0') return "HEAD";
    return ref;
}

static bool cv_spawn(const char *git, const char *repo, const char *op, const char *a,
                     const char *b, const char *c, struct zcl_contrib_capture *cap)
{
    char *argv[8];
    argv[0] = (char *)git;
    argv[1] = "-C";
    argv[2] = (char *)repo;
    argv[3] = (char *)op;
    argv[4] = (char *)a;
    argv[5] = (char *)b;
    argv[6] = (char *)c;
    argv[7] = NULL;
    if (zcl_contrib_spawn_capture(git, argv, NULL, CV_GIT_MS, cap) != 0) return false;
    if (!cap->spawned || cap->timed_out) return false;
    return true;
}

static enum zcl_contrib_verify_code cv_ancestor(const char *git, const char *repo,
                                               const char *commit, const char *ref)
{
    struct zcl_contrib_capture cap;
    if (!cv_spawn(git, repo, "merge-base", "--is-ancestor", commit, ref, &cap))
        return ZCL_CVER_GIT_ERROR;
    if (cap.exit_code != 0) return ZCL_CVER_NOT_ANCESTOR;
    return ZCL_CVER_OK;
}

static enum zcl_contrib_verify_code cv_match(const struct zcl_contrib_verdict *v,
                                            const char *msg)
{
    char key[17], card[65], sub[65];
    if (!zcl_contrib_parse_commit_trailers(msg, key, card, sub))
        return ZCL_CVER_MISSING_TRAILERS;
    if (memcmp(key, v->claimant_pubkey, 16) != 0) return ZCL_CVER_KEY_MISMATCH;
    if (strcmp(card, v->card_id) != 0) return ZCL_CVER_CARD_MISMATCH;
    if (sub[0] && strcmp(sub, v->submission_sha256) != 0)
        return ZCL_CVER_SUBMISSION_MISMATCH;
    return ZCL_CVER_OK;
}

static enum zcl_contrib_verify_code cv_show(const char *git, const char *repo,
                                           const struct zcl_contrib_verdict *v)
{
    struct zcl_contrib_capture cap;
    if (!cv_spawn(git, repo, "show", "-s", "--format=%B", v->landed_commit, &cap))
        return ZCL_CVER_GIT_ERROR;
    if (cap.exit_code != 0) return ZCL_CVER_GIT_ERROR;
    if (cap.out_len + 1 >= ZCL_CONTRIB_CAPTURE_CAP) return ZCL_CVER_GIT_ERROR;
    return cv_match(v, cap.out_buf);
}

enum zcl_contrib_verify_code zcl_contrib_verify_verdict_commit(
    const char *repo_root, const char *target_ref, const struct zcl_contrib_verdict *verdict)
{
    char git[512];
    const char *ref;
    enum zcl_contrib_verify_code anc;
    if (!verdict) return ZCL_CVER_GIT_ERROR;
    if (verdict->status != ZCL_CONTRIB_STATUS_LANDED) return ZCL_CVER_NOT_LANDED;
    if (!cv_hex_n(verdict->landed_commit, 40)) return ZCL_CVER_INVALID_COMMIT;
    if (!cv_hex_n(verdict->claimant_pubkey, 64)) return ZCL_CVER_KEY_MISMATCH;
    if (!cv_repo_ok(repo_root)) return ZCL_CVER_GIT_ERROR;
    ref = cv_ref_or_head(target_ref);
    if (!cv_ref_ok(ref)) return ZCL_CVER_GIT_ERROR;
    if (zcl_contrib_probe_resolve("git", NULL, NULL, git, sizeof git) != ZCL_CONTRIB_RESOLVE_OK)
        return ZCL_CVER_GIT_ERROR;
    anc = cv_ancestor(git, repo_root, verdict->landed_commit, ref);
    if (anc != ZCL_CVER_OK) return anc;
    return cv_show(git, repo_root, verdict);
}
