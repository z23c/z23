/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fail-closed signed HTTPS job feed verification. Signature
 *          checks reuse Z23's policy-gated proof-signature wrapper
 *          (Ed25519 under the process COMPAT policy, refused under
 *          PQ_ONLY) and base/hex.h; the job schema reuses
 *          zcl_contrib_job_parse. No crypto is duplicated here. */
#include "command/native_contrib_feed_verify.h"
#include "base/hex.h"
#include "json/json.h"
#include "vcs/proof_signature.h"

#include <string.h>

/* Rejection classes map one-to-one onto the stats counters. */
enum fv_reject {
    FV_ACCEPT = 0,
    FV_MALFORMED,
    FV_UNPINNED,
    FV_BAD_SIG,
    FV_EXPIRED
};

/* Feed jobs never own consensus, custody, contribution-gate or agent-config
 * trees, whatever the signed payload claims. */
static const char *const k_denied[] = {
    "core/", "engine/reducer/", "contexts/wallet/", ".github/", ".claude/"
};

static size_t *fv_slot(struct zcl_contrib_feed_verify_stats *st,
                       enum fv_reject r)
{
    if (r == FV_UNPINNED) return &st->rejected_unpinned;
    if (r == FV_BAD_SIG) return &st->rejected_bad_sig;
    if (r == FV_EXPIRED) return &st->rejected_expired;
    return &st->rejected_malformed;
}

/* One forbidden byte anywhere in the URL: whitespace, controls, DEL,
 * non-ASCII, userinfo '@', fragment '#' or a backslash. */
static bool fv_url_bad(unsigned char c)
{
    return c < 0x21 || c > 0x7e || c == '@' || c == '#' || c == '\\';
}

bool zcl_contrib_feed_url_ok(const char *url)
{
    static const char k_scheme[] = "https://";
    const unsigned char *p;
    size_t host = 0;
    if (!url || strlen(url) > 255) return false;
    if (strncmp(url, k_scheme, sizeof k_scheme - 1) != 0) return false;
    p = (const unsigned char *)url;
    while (*p) {
        if (fv_url_bad(*p)) return false;
        p++;
    }
    p = (const unsigned char *)url + sizeof k_scheme - 1;
    while (*p && *p != '/' && *p != '?' && *p != ':') {
        host++;
        p++;
    }
    return host > 0;
}

/* ETag token body: printable ASCII, no quote, 1..63 bytes. */
static bool fv_etag_token_ok(const char *s, size_t n)
{
    size_t i;
    if (n < 1 || n > 63) return false;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x21 || c > 0x7e || c == '"') return false;
    }
    return true;
}

bool zcl_contrib_feed_etag_sanitize(const char *raw, char *out, size_t cap)
{
    const char *s;
    size_t n, tok;
    if (!out) return false;
    out[0] = '\0';
    if (!raw) return false;
    n = strlen(raw);
    if (n < 3) return false;
    s = raw;
    if (raw[0] == 'W' && raw[1] == '/' && raw[2] == '"') {
        s = raw + 3;
        n -= 3;
    } else if (raw[0] == '"') {
        s = raw + 1;
        n -= 1;
    } else {
        return false;
    }
    if (n < 2 || s[n - 1] != '"') return false;
    tok = n - 1;
    if (!fv_etag_token_ok(s, tok) || tok + 1 > cap) return false;
    memcpy(out, s, tok);
    out[tok] = '\0';
    return true;
}

static bool fv_pinned(const char *pub, const char *const *pinned, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (pinned[i] && strcmp(pub, pinned[i]) == 0) return true;
    }
    return false;
}

static const char *fv_str(const struct json_value *obj, const char *key)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type != JSON_STR || !v->val.s) return NULL;
    return v->val.s;
}

static bool fv_fields(const struct json_value *entry, const char **pub,
                      const char **sig_hex, const char **payload)
{
    if (!entry || entry->type != JSON_OBJ) return false;
    *pub = fv_str(entry, "maintainer_pubkey");
    *sig_hex = fv_str(entry, "maintainer_sig");
    *payload = fv_str(entry, "signed_payload");
    return *pub && *sig_hex && *payload;
}

/* Pin check first, then one signature verify over the exact payload bytes
 * through the process-wide proof-signature policy (Ed25519 verdict under
 * COMPAT; a PQ_ONLY operator refuses legacy feed signatures fail-closed). */
static bool fv_sig_ok(const char *pub, const char *sig_hex,
                      const char *payload)
{
    uint8_t pk[32];
    uint8_t sig[64];
    if (!zcl_hex_decode_lower(pub, pk, 32)) return false;
    if (strlen(sig_hex) != 128) return false;
    if (!zcl_hex_decode_lower(sig_hex, sig, 64)) return false;
    return vcs_proof_signature_verify(sig, (const uint8_t *)payload,
                                      strlen(payload), pk);
}

static bool fv_payload_job(const char *payload, struct zcl_contrib_job *out)
{
    struct json_value doc;
    char err[80];
    bool ok;
    json_init(&doc);
    ok = json_read(&doc, payload, strlen(payload)) &&
         zcl_contrib_job_parse(&doc, out, err, sizeof err);
    json_free(&doc);
    return ok;
}

/* The flat form: job fields live beside the envelope keys, so the strict
 * parser sees them through a filtered copy carrying the 14 job keys only. */
static bool fv_flat_job(const struct json_value *entry,
                        struct zcl_contrib_job *out)
{
    static const char *const k_fields[] = {
        "card_id", "area", "difficulty", "base_commit", "owned_paths",
        "test_group", "offload_ok", "lease_ttl_s", "max_attempts",
        "est_tokens", "reserved_for", "summary", "focus_ranges", "expires_at"
    };
    struct json_value obj;
    char err[80];
    bool ok;
    size_t i;
    json_init(&obj);
    json_set_object(&obj);
    for (i = 0; i < sizeof k_fields / sizeof k_fields[0]; i++) {
        const struct json_value *v = json_get(entry, k_fields[i]);
        if (v && !json_push_kv(&obj, k_fields[i], v)) {
            json_free(&obj);
            return false;
        }
    }
    ok = json_size(&obj) > 0 &&
         zcl_contrib_job_parse(&obj, out, err, sizeof err);
    json_free(&obj);
    return ok;
}

/* The declared form: nested "job" object, or the flat fields above. */
static bool fv_declared_job(const struct json_value *entry,
                            struct zcl_contrib_job *out)
{
    const struct json_value *nested = json_get(entry, "job");
    char err[80];
    if (nested) {
        if (nested->type != JSON_OBJ) return false;
        return zcl_contrib_job_parse(nested, out, err, sizeof err);
    }
    return fv_flat_job(entry, out);
}

static bool fv_job_paths_ok(const struct zcl_contrib_job *job)
{
    size_t i, p;
    for (i = 0; i < job->owned_path_count; i++) {
        for (p = 0; p < sizeof k_denied / sizeof k_denied[0]; p++) {
            if (strncmp(job->owned_paths[i], k_denied[p],
                        strlen(k_denied[p])) == 0)
                return false;
        }
    }
    return true;
}

/* Signature first, then strict parse of both forms, then freshness and the
 * path fence. Every refusal names its class for the caller's stats. */
static enum fv_reject fv_check_entry(const struct json_value *entry,
                                     const char *const *pinned,
                                     size_t pinned_count, int64_t now_unix,
                                     struct zcl_contrib_job *out)
{
    const char *pub;
    const char *sig_hex;
    const char *payload;
    struct zcl_contrib_job signed_job;
    struct zcl_contrib_job declared_job;
    if (!fv_fields(entry, &pub, &sig_hex, &payload)) return FV_MALFORMED;
    if (!fv_pinned(pub, pinned, pinned_count)) return FV_UNPINNED;
    if (!fv_sig_ok(pub, sig_hex, payload)) return FV_BAD_SIG;
    if (!fv_payload_job(payload, &signed_job)) return FV_MALFORMED;
    if (!fv_declared_job(entry, &declared_job)) return FV_MALFORMED;
    if (memcmp(&signed_job, &declared_job, sizeof signed_job) != 0)
        return FV_MALFORMED;
    if (signed_job.expires_at <= now_unix) return FV_EXPIRED;
    if (!fv_job_paths_ok(&signed_job)) return FV_MALFORMED;
    *out = signed_job;
    return FV_ACCEPT;
}

static bool fv_each(const struct json_value *jobs,
                    const char *const *pinned, size_t pinned_count,
                    int64_t now_unix, struct zcl_contrib_job *out_jobs,
                    size_t out_cap, size_t *out_count,
                    struct zcl_contrib_feed_verify_stats *st)
{
    size_t i;
    for (i = 0; i < jobs->num_children; i++) {
        struct zcl_contrib_job job;
        enum fv_reject r;
        st->total_seen++;
        r = fv_check_entry(json_at(jobs, i), pinned, pinned_count, now_unix,
                           &job);
        if (r == FV_ACCEPT) {
            if (*out_count >= out_cap) return false;
            out_jobs[(*out_count)++] = job;
            st->accepted++;
        } else {
            (*fv_slot(st, r))++;
        }
    }
    return true;
}

/* The body is exactly { "jobs": [ ... ] } — one key, no duplicates. */
static bool fv_jobs_array(const struct json_value *doc,
                          const struct json_value **jobs)
{
    const struct json_value *v;
    if (!doc || doc->type != JSON_OBJ) return false;
    if (doc->num_children != 1) return false;
    v = json_get(doc, "jobs");
    if (!v || v->type != JSON_ARR) return false;
    *jobs = v;
    return true;
}

bool zcl_contrib_feed_verify_jobs_json(const char *body, size_t body_len,
                                       const char *const *pinned_pubkeys,
                                       size_t pinned_count, int64_t now_unix,
                                       struct zcl_contrib_job *out_jobs,
                                       size_t out_cap, size_t *out_count,
                                       struct zcl_contrib_feed_verify_stats *stats)
{
    struct json_value doc;
    const struct json_value *jobs = NULL;
    bool ok;
    if (!stats || !out_count) return false;
    memset(stats, 0, sizeof *stats);
    *out_count = 0;
    if (!body || body_len == 0 || body_len > ZCL_CONTRIB_FEED_MAX_BYTES)
        return false;
    if (!pinned_pubkeys || pinned_count == 0) return false;
    if (out_cap > 0 && !out_jobs) return false;
    if (memchr(body, '\0', body_len) != NULL) return false;
    json_init(&doc);
    if (!json_read(&doc, body, body_len) || !fv_jobs_array(&doc, &jobs)) {
        json_free(&doc);
        return false;
    }
    ok = fv_each(jobs, pinned_pubkeys, pinned_count, now_unix, out_jobs,
                 out_cap, out_count, stats);
    json_free(&doc);
    return ok;
}
