/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fail-closed proofs for the signed HTTPS volunteer job feed
 *          verifier: URL admission, ETag sanitizing and maintainer
 *          signature verification over known-answer vectors produced by
 *          Z23's own keygen and signing. No filesystem, network or
 *          process reach. */
#include "command/native_contrib_feed_verify.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* KAT vectors from fixed seeds through Z23's keygen and signing, verified
 * here through the module's proof-signature path. K_PIN is the pinned
 * maintainer; K_ROGUE signs correctly but was never pinned. */
#define K_PIN "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664"
#define K_ROGUE "3c3ed146bdb4bfdef9678ce75be949e24597bd44afb34271843359013c455379"
#define K_SIG_FRESH "47307a125f7ba240ef6876cdea3e2a2920b34c80bc1f2cfe14d46ff20fc2c6b90b817f2a1013808af1e6b091b254fe1bb0706b4f79254f678aad341df8382909"
#define K_SIG_ROGUE "9b64159a233880230da48040445afde00a64b221e26befc69ddc0464850d33760b8d42a8d35d2aed8370da9627617a51266791c2e6902387b8262ef13d96a10b"
#define K_SIG_EXPIRED "78fa8f4ba5472b203bfb091118aaf3de589f0787f2b30b3e5426361e36ae3d99bc8e951aa7ed9ace9dfa70397db73d988eaa798f39643b705159394342998f0e"
#define K_SIG_EQUAL_NOW "d4d2ea498ca436e4ad3cf1ef8a8a0c7cab626970f433af07dd2b371c7d4f269323cc8bd90a36bd4bf7770b227a0cc67e1d010ff3581a9172f4fcee642b686b06"
#define K_SIG_CORE "d7f91181aff779ebb15c96c9e74b646ff3827c97bd9f70f58995760e7b5af039a0c2ba770182b38295560f061e8d7d9e0fd02a04d57ee351cdbebefe405b260a"
#define K_SIG_GITHUB "486d4f25e9ef81ed8250c015e3655d3519e9761dfe2da4329f9a7883970cbd8bb429f9746ccefcd2e810fe240ee87423a4f8f3158d10e859838dca72e28dec04"
#define K_SIG_CLAUDE "bcebf8d89cfd2066323219577e83df7a671dcd8068bd0011bed600927c30e0298c073a4858e0dd0d9c14de6bc3df91f911362700c7c935436224cba535087a0b"
#define K_SIG_TAMPER1 "338dd40468172bb6ed3361aed214c596a49121df6d5e691d035e4bec1f0b0de8fd0336073083e8e4239cbe4b2f395e65ee80e60e2fcc74f00598096aa8482004"

#define JBASE "0123456789abcdef0123456789abcdef01234567"
#define FEED_NOW 2000000000
#define JOB_PATH "tools/command/native_contrib_feed_verify.c"

static int g_fail;

#define CK(name, expr)                                                          \
    do {                                                                        \
        int ok_ = (expr) ? 1 : 0;                                               \
        if (!ok_) g_fail++;                                                     \
        printf("contrib_feed_verify: %s %s\n", ok_ ? "OK  " : "FAIL", (name));  \
    } while (0)

static void esc_json(char *dst, size_t cap, const char *s)
{
    size_t o = 0;
    for (; *s && o + 2 < cap; s++) {
        if (*s == '"' || *s == '\\') dst[o++] = '\\';
        dst[o++] = *s;
    }
    dst[o] = '\0';
}

/* Byte-exact canonical payloads the KAT signatures were produced over. */
static int job_json(char *dst, size_t cap, int64_t expires, const char *path)
{
    return snprintf(dst, cap,
        "{\"card_id\":\"card-1\",\"area\":\"cli-ux\",\"difficulty\":\"M\","
        "\"base_commit\":\"%s\",\"owned_paths\":[\"%s\"],"
        "\"test_group\":\"feed_probe\",\"offload_ok\":true,"
        "\"lease_ttl_s\":900,\"max_attempts\":3,\"est_tokens\":1000,"
        "\"reserved_for\":\"\",\"summary\":\"Verify the signed feed.\","
        "\"focus_ranges\":[\"native_contrib_feed_verify.c:1-9\"],"
        "\"expires_at\":%lld}",
        JBASE, path, (long long)expires);
}

/* Entry with the declared job (nested or flat interior) and the exact bytes
 * the signature covers as signed_payload; pass the same pointer twice for
 * an honest entry. */
static int wrap_nested(char *dst, size_t cap, const char *declared,
                       const char *signed_job, const char *pub_hex,
                       const char *sig_hex)
{
    char esc[1024];
    esc_json(esc, sizeof esc, signed_job);
    return snprintf(dst, cap,
        "{\"job\":%s,\"maintainer_pubkey\":\"%s\","
        "\"maintainer_sig\":\"%s\",\"signed_payload\":\"%s\"}",
        declared, pub_hex, sig_hex, esc);
}

static int wrap_flat(char *dst, size_t cap, const char *declared,
                     const char *signed_job, const char *pub_hex,
                     const char *sig_hex)
{
    char esc[1024];
    esc_json(esc, sizeof esc, signed_job);
    return snprintf(dst, cap,
        "%.*s,\"maintainer_pubkey\":\"%s\",\"maintainer_sig\":\"%s\","
        "\"signed_payload\":\"%s\"}",
        (int)strlen(declared) - 1, declared, pub_hex, sig_hex, esc);
}

static int wrap_feed(char *dst, size_t cap, const char *entries)
{
    return snprintf(dst, cap, "{\"jobs\":[%s]}", entries);
}

static bool job_shape_ok(const struct zcl_contrib_job *j, int64_t expires)
{
    return j->owned_path_count == 1 && j->expires_at == expires &&
           strcmp(j->card_id, "card-1") == 0 &&
           strcmp(j->base_commit, JBASE) == 0 &&
           strcmp(j->owned_paths[0], JOB_PATH) == 0 &&
           strcmp(j->test_group, "feed_probe") == 0;
}

static bool feed_result(bool ok, const struct zcl_contrib_feed_verify_stats *st,
                        size_t count, size_t want_count, size_t want_acc,
                        size_t want_seen)
{
    return ok && count == want_count && st->accepted == want_acc &&
           st->total_seen == want_seen;
}

/* Hard refusals copy nothing and leave the stats zeroed. */
static bool feed_refused(bool ok, size_t count,
                         const struct zcl_contrib_feed_verify_stats *st)
{
    return !ok && count == 0 && st->total_seen == 0 && st->accepted == 0;
}

/* Fail-closed partial copy: the call fails but earlier work stands. */
static bool feed_partial(bool ok, const struct zcl_contrib_feed_verify_stats *st,
                         size_t count, size_t want_count, size_t want_acc,
                         size_t want_seen)
{
    return !ok && count == want_count && st->accepted == want_acc &&
           st->total_seen == want_seen;
}

static bool etag_is(const char *raw, const char *want)
{
    char tok[ZCL_CONTRIB_FEED_ETAG_CAP];
    return zcl_contrib_feed_etag_sanitize(raw, tok, sizeof tok) &&
           strcmp(tok, want) == 0;
}

static bool etag_refused(const char *raw)
{
    char tok[ZCL_CONTRIB_FEED_ETAG_CAP];
    tok[0] = 'x';
    if (zcl_contrib_feed_etag_sanitize(raw, tok, sizeof tok)) return false;
    return tok[0] == '\0';
}

static void urls(void)
{
    CK("url live feed", zcl_contrib_feed_url_ok("https://z23.sh/api/v1/contrib/jobs"));
    CK("url bare host", zcl_contrib_feed_url_ok("https://z23.sh"));
    CK("url port", zcl_contrib_feed_url_ok("https://z23.sh:443/api/v1/contrib/jobs"));
    CK("url query", zcl_contrib_feed_url_ok("https://z23.sh/api?limit=1"));
    CK("url http refused", !zcl_contrib_feed_url_ok("http://z23.sh/api/v1/contrib/jobs"));
    CK("url file refused", !zcl_contrib_feed_url_ok("file:///etc/passwd"));
    CK("url scheme case refused", !zcl_contrib_feed_url_ok("HTTPS://z23.sh/api/v1/contrib/jobs"));
    CK("url userinfo refused", !zcl_contrib_feed_url_ok("https://maintainer@z23.sh/api/v1/contrib/jobs"));
    CK("url crlf refused", !zcl_contrib_feed_url_ok("https://z23.sh/j\r\nX-Injected: 1"));
    CK("url newline refused", !zcl_contrib_feed_url_ok("https://z23.sh/jo\nbs"));
    CK("url space refused", !zcl_contrib_feed_url_ok("https://z23 .sh/jobs"));
    CK("url tab refused", !zcl_contrib_feed_url_ok("https://z23.sh\t/jobs"));
    CK("url empty host refused", !zcl_contrib_feed_url_ok("https:///api/v1/contrib/jobs"));
    CK("url bare scheme refused", !zcl_contrib_feed_url_ok("https://"));
    CK("url colon host refused", !zcl_contrib_feed_url_ok("https://:443/x"));
    CK("url fragment refused", !zcl_contrib_feed_url_ok("https://z23.sh/jobs#frag"));
    CK("url backslash refused", !zcl_contrib_feed_url_ok("https:\\\\z23.sh\\jobs"));
    CK("url null refused", !zcl_contrib_feed_url_ok(NULL));
    CK("url overlong refused", !zcl_contrib_feed_url_ok(
        "https://z23.sh/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
}

static void etags(void)
{
    CK("etag quoted", etag_is("\"caf9623158761aa8\"", "caf9623158761aa8"));
    CK("etag weak", etag_is("W/\"abc123\"", "abc123"));
    CK("etag 63 token", etag_is(
        "\"6f1c9d0e8b2a4709f5f6bcb03b2b78dbad93e5c81ec86a99c04e75cffe5b9e7\"",
        "6f1c9d0e8b2a4709f5f6bcb03b2b78dbad93e5c81ec86a99c04e75cffe5b9e7"));
    CK("etag 64 token refused", etag_refused(
        "\"7f1c9d0e8b2a4709f5f6bcb03b2b78dbad93e5c81ec86a99c04e75cffe5b9e71\""));
    CK("etag crlf refused", etag_refused("\"tok\rien\""));
    CK("etag lf refused", etag_refused("\"a\nb\""));
    CK("etag inner quote refused", etag_refused("\"a\"b\""));
    CK("etag unquoted refused", etag_refused("abc123"));
    CK("etag open quote refused", etag_refused("\"abc"));
    CK("etag empty token refused", etag_refused("\"\""));
    CK("etag weak empty refused", etag_refused("W/\"\""));
    CK("etag null refused", etag_refused(NULL));
    {
        char tok[4];
        CK("etag small cap refused", !zcl_contrib_feed_etag_sanitize(
            "\"caf9623158761aa8\"", tok, sizeof tok) && tok[0] == '\0');
    }
}

/* One classified run: the whole expected stat vector asserted in place. */
static void feed_run(const char *body, size_t len, const char *pin,
                     int64_t now, bool want_ok, size_t want_seen,
                     size_t want_acc, size_t want_unpinned, size_t want_bad,
                     size_t want_exp, size_t want_mal, size_t want_count,
                     const char *label)
{
    struct zcl_contrib_feed_verify_stats st;
    struct zcl_contrib_job jobs[8];
    const char *pins[1] = { pin };
    size_t count = 999;
    bool ok = zcl_contrib_feed_verify_jobs_json(body, len, pins, 1, now,
                                                jobs, 8, &count, &st);
    CK(label, ok == want_ok && count == want_count &&
              st.total_seen == want_seen && st.accepted == want_acc &&
              st.rejected_unpinned == want_unpinned &&
              st.rejected_bad_sig == want_bad &&
              st.rejected_expired == want_exp &&
              st.rejected_malformed == want_mal);
}

static void signed_feed_cases(void)
{
    char job[900];
    char twin[900];
    char entry[2100];
    char body[8300];
    struct zcl_contrib_feed_verify_stats st;
    struct zcl_contrib_job got[8];
    const char *pins[1] = { K_PIN };
    size_t count = 0;
    bool ok;

    job_json(job, sizeof job, FEED_NOW + 3600, JOB_PATH);
    wrap_nested(entry, sizeof entry, job, job, K_PIN, K_SIG_FRESH);
    wrap_feed(body, sizeof body, entry);
    ok = zcl_contrib_feed_verify_jobs_json(body, strlen(body), pins, 1,
                                           FEED_NOW, got, 8, &count, &st);
    CK("nested accepted", feed_result(ok, &st, count, 1, 1, 1) &&
                           job_shape_ok(&got[0], FEED_NOW + 3600));

    wrap_flat(entry, sizeof entry, job, job, K_PIN, K_SIG_FRESH);
    wrap_feed(body, sizeof body, entry);
    count = 0;
    ok = zcl_contrib_feed_verify_jobs_json(body, strlen(body), pins, 1,
                                           FEED_NOW, got, 8, &count, &st);
    CK("flat accepted", feed_result(ok, &st, count, 1, 1, 1) &&
                        job_shape_ok(&got[0], FEED_NOW + 3600));

    /* One byte of the signed payload differs from what was signed. */
    job_json(twin, sizeof twin, FEED_NOW + 3601, JOB_PATH);
    wrap_nested(entry, sizeof entry, twin, twin, K_PIN, K_SIG_FRESH);
    wrap_feed(body, sizeof body, entry);
    feed_run(body, strlen(body), K_PIN, FEED_NOW, true, 1, 0, 0, 1, 0, 0, 0,
             "tampered rejected bad sig");
    wrap_nested(entry, sizeof entry, twin, twin, K_PIN, K_SIG_TAMPER1);
    wrap_feed(body, sizeof body, entry);
    feed_run(body, strlen(body), K_PIN, FEED_NOW, true, 1, 1, 0, 0, 0, 0, 1,
             "tampered payload own sig accepted");

    /* Valid signature from an unpinned maintainer. */
    wrap_nested(entry, sizeof entry, job, job, K_ROGUE, K_SIG_ROGUE);
    wrap_feed(body, sizeof body, entry);
    feed_run(body, strlen(body), K_PIN, FEED_NOW, true, 1, 0, 1, 0, 0, 0, 0,
             "unpinned rejected");

    /* Expired: strictly past, and exactly now. */
    job_json(twin, sizeof twin, FEED_NOW - 1, JOB_PATH);
    wrap_nested(entry, sizeof entry, twin, twin, K_PIN, K_SIG_EXPIRED);
    wrap_feed(body, sizeof body, entry);
    feed_run(body, strlen(body), K_PIN, FEED_NOW, true, 1, 0, 0, 0, 1, 0, 0,
             "expired rejected");
    job_json(twin, sizeof twin, FEED_NOW, JOB_PATH);
    wrap_nested(entry, sizeof entry, twin, twin, K_PIN, K_SIG_EQUAL_NOW);
    wrap_feed(body, sizeof body, entry);
    feed_run(body, strlen(body), K_PIN, FEED_NOW, true, 1, 0, 0, 0, 1, 0, 0,
             "expires equal to now rejected");

    /* Signed jobs owning sealed trees: malformed, never accepted. */
    job_json(twin, sizeof twin, FEED_NOW + 3600, "core/unseal.md");
    wrap_nested(entry, sizeof entry, twin, twin, K_PIN, K_SIG_CORE);
    wrap_feed(body, sizeof body, entry);
    feed_run(body, strlen(body), K_PIN, FEED_NOW, true, 1, 0, 0, 0, 0, 1, 0,
             "core path rejected");
    job_json(twin, sizeof twin, FEED_NOW + 3600, ".github/workflows/x.yml");
    wrap_nested(entry, sizeof entry, twin, twin, K_PIN, K_SIG_GITHUB);
    wrap_feed(body, sizeof body, entry);
    feed_run(body, strlen(body), K_PIN, FEED_NOW, true, 1, 0, 0, 0, 0, 1, 0,
             "github path rejected");
    job_json(twin, sizeof twin, FEED_NOW + 3600, ".claude/skills/x");
    wrap_nested(entry, sizeof entry, twin, twin, K_PIN, K_SIG_CLAUDE);
    wrap_feed(body, sizeof body, entry);
    feed_run(body, strlen(body), K_PIN, FEED_NOW, true, 1, 0, 0, 0, 0, 1, 0,
             "claude path rejected");

    /* Nested job disagrees with the signed payload. */
    job_json(twin, sizeof twin, FEED_NOW + 7200, JOB_PATH);
    wrap_nested(entry, sizeof entry, twin, job, K_PIN, K_SIG_FRESH);
    wrap_feed(body, sizeof body, entry);
    feed_run(body, strlen(body), K_PIN, FEED_NOW, true, 1, 0, 0, 0, 0, 1, 0,
             "declared job disagrees");
}

static void envelope_cases(void)
{
    char job[900];
    char twin[900];
    char esc[1024];
    char entry[2100];
    char bad_entry[2100];
    char rogue_entry[2100];
    char exp_entry[2100];
    char body[8300];
    struct zcl_contrib_feed_verify_stats st;
    struct zcl_contrib_job got[8];
    const char *pins[1] = { K_PIN };
    size_t count = 0;
    bool ok;

    job_json(job, sizeof job, FEED_NOW + 3600, JOB_PATH);
    wrap_nested(entry, sizeof entry, job, job, K_PIN, K_SIG_FRESH);

    /* Envelope without any declared job form. */
    esc_json(esc, sizeof esc, job);
    snprintf(twin, sizeof twin,
             "{\"maintainer_pubkey\":\"%s\",\"maintainer_sig\":\"%s\","
             "\"signed_payload\":\"%s\"}", K_PIN, K_SIG_FRESH, esc);
    wrap_feed(body, sizeof body, twin);
    feed_run(body, strlen(body), K_PIN, FEED_NOW, true, 1, 0, 0, 0, 0, 1, 0,
             "no declared job rejected");

    wrap_feed(body, sizeof body, "\"oops\"");
    feed_run(body, strlen(body), K_PIN, FEED_NOW, true, 1, 0, 0, 0, 0, 1, 0,
             "non-object entry rejected");

    /* Wrong-typed envelope field. */
    snprintf(body, sizeof body,
             "{\"jobs\":[{\"maintainer_pubkey\":1,\"maintainer_sig\":\"%s\","
             "\"signed_payload\":\"%s\"}]}", K_SIG_FRESH, esc);
    feed_run(body, strlen(body), K_PIN, FEED_NOW, true, 1, 0, 0, 0, 0, 1, 0,
             "non-string pubkey rejected");

    /* Out-cap smaller than the accepted set fails closed, never drops. */
    wrap_feed(body, sizeof body, entry);
    ok = zcl_contrib_feed_verify_jobs_json(body, strlen(body), pins, 1,
                                           FEED_NOW, got, 0, &count, &st);
    CK("out cap zero refused", feed_partial(ok, &st, count, 0, 0, 1));
    snprintf(body, sizeof body, "{\"jobs\":[%s,%s]}", entry, entry);
    ok = zcl_contrib_feed_verify_jobs_json(body, strlen(body), pins, 1,
                                           FEED_NOW, got, 1, &count, &st);
    CK("out cap one partial", feed_partial(ok, &st, count, 1, 1, 2));
    CK("out jobs null refused", !zcl_contrib_feed_verify_jobs_json(
        body, strlen(body), pins, 1, FEED_NOW, NULL, 4, &count, &st));

    /* Mixed feed: one entry per rejection class plus one accepted. */
    job_json(twin, sizeof twin, FEED_NOW + 3601, JOB_PATH);
    wrap_nested(bad_entry, sizeof bad_entry, twin, twin, K_PIN, K_SIG_FRESH);
    wrap_nested(rogue_entry, sizeof rogue_entry, job, job, K_ROGUE,
                K_SIG_ROGUE);
    job_json(twin, sizeof twin, FEED_NOW - 1, JOB_PATH);
    wrap_nested(exp_entry, sizeof exp_entry, twin, twin, K_PIN,
                K_SIG_EXPIRED);
    snprintf(body, sizeof body, "{\"jobs\":[%s,%s,%s,%s,\"junk\"]}", entry,
             bad_entry, rogue_entry, exp_entry);
    feed_run(body, strlen(body), K_PIN, FEED_NOW, true, 5, 1, 1, 1, 1, 1, 1,
             "mixed feed stats");
}

static void body_refusals(void)
{
    static char big[ZCL_CONTRIB_FEED_MAX_BYTES + 8];
    char nul_body[32];
    char job[900];
    char entry[2100];
    char body[8300];
    struct zcl_contrib_feed_verify_stats st;
    struct zcl_contrib_job got[8];
    const char *pins[1] = { K_PIN };
    size_t count = 0;
    bool ok;

    job_json(job, sizeof job, FEED_NOW + 3600, JOB_PATH);
    wrap_nested(entry, sizeof entry, job, job, K_PIN, K_SIG_FRESH);
    wrap_feed(body, sizeof body, entry);

    ok = zcl_contrib_feed_verify_jobs_json(body, 0, pins, 1, FEED_NOW, got,
                                           8, &count, &st);
    CK("empty body refused", feed_refused(ok, count, &st));
    ok = zcl_contrib_feed_verify_jobs_json(NULL, 10, pins, 1, FEED_NOW, got,
                                           8, &count, &st);
    CK("null body refused", feed_refused(ok, count, &st));
    ok = zcl_contrib_feed_verify_jobs_json(body, strlen(body), NULL, 1,
                                           FEED_NOW, got, 8, &count, &st);
    CK("no pins refused", feed_refused(ok, count, &st));
    ok = zcl_contrib_feed_verify_jobs_json(body, strlen(body), pins, 0,
                                           FEED_NOW, got, 8, &count, &st);
    CK("zero pins refused", feed_refused(ok, count, &st));
    ok = zcl_contrib_feed_verify_jobs_json(body, strlen(body), pins, 1,
                                           FEED_NOW, got, 8, &count, NULL);
    CK("null stats refused", !ok);
    ok = zcl_contrib_feed_verify_jobs_json(body, strlen(body), pins, 1,
                                           FEED_NOW, got, 8, NULL, &st);
    CK("null count refused", !ok);

    /* Embedded NUL: the terminator is part of body_len. */
    memcpy(nul_body, "{\"jobs\":", 8);
    nul_body[8] = '\0';
    memcpy(nul_body + 9, "]}", 2);
    ok = zcl_contrib_feed_verify_jobs_json(nul_body, 11, pins, 1, FEED_NOW,
                                           got, 8, &count, &st);
    CK("embedded nul refused", feed_refused(ok, count, &st));

    /* One byte past the 256 KiB cap fails before any parse. */
    memset(big, 'a', sizeof big - 1);
    big[sizeof big - 1] = '\0';
    ok = zcl_contrib_feed_verify_jobs_json(big, ZCL_CONTRIB_FEED_MAX_BYTES + 1,
                                           pins, 1, FEED_NOW, got, 8, &count,
                                           &st);
    CK("oversized refused", feed_refused(ok, count, &st));
    ok = zcl_contrib_feed_verify_jobs_json(body, strlen(body), pins, 1,
                                           FEED_NOW, got, 8, &count, &st);
    CK("cap boundary accepted", feed_result(ok, &st, count, 1, 1, 1));

    /* Broken or wrong-shaped bodies. */
    ok = zcl_contrib_feed_verify_jobs_json("{\"jobs\":", 8, pins, 1,
                                           FEED_NOW, got, 8, &count, &st);
    CK("bad json refused", feed_refused(ok, count, &st));
    ok = zcl_contrib_feed_verify_jobs_json("[]", 2, pins, 1, FEED_NOW, got,
                                           8, &count, &st);
    CK("top array refused", feed_refused(ok, count, &st));
    ok = zcl_contrib_feed_verify_jobs_json("{\"cards\":[]}", 13, pins, 1,
                                           FEED_NOW, got, 8, &count, &st);
    CK("missing jobs refused", feed_refused(ok, count, &st));
    ok = zcl_contrib_feed_verify_jobs_json("{\"jobs\":{}}", 11, pins, 1,
                                           FEED_NOW, got, 8, &count, &st);
    CK("jobs not array refused", feed_refused(ok, count, &st));
    ok = zcl_contrib_feed_verify_jobs_json("{\"jobs\":[],\"now\":1}", 19,
                                           pins, 1, FEED_NOW, got, 8, &count,
                                           &st);
    CK("extra top key refused", feed_refused(ok, count, &st));
    ok = zcl_contrib_feed_verify_jobs_json("{\"jobs\":[]}", 11, pins, 1,
                                           FEED_NOW, got, 8, &count, &st);
    CK("empty feed ok", feed_result(ok, &st, count, 0, 0, 0));
}

int test_contrib_feed_verify(void)
{
    g_fail = 0;
    urls();
    etags();
    signed_feed_cases();
    envelope_cases();
    body_refusals();
    printf("contrib_feed_verify: %s (%d)\n", g_fail ? "FAIL" : "OK", g_fail);
    return g_fail;
}
