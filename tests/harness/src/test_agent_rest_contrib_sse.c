/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Contributor verdict ring, JSONL tail, and /api/v1/events frames. */

#include "test/windows_compat.h"
#include "test/test_core.h"

#include "config/boot_agent_rest.h"
#include "config/boot_agent_rest_contrib_sse.h"
#include "rpc/httpserver.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <direct.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

static struct boot_contrib_verdict_frame g_got[256];

static void fill_key(char *dst, char bit)
{
    memset(dst, bit, 64);
    dst[64] = '\0';
}

static void frame_set(struct boot_contrib_verdict_frame *frame, const char *key, int n)
{
    memset(frame, 0, sizeof *frame);
    snprintf(frame->card_id, sizeof frame->card_id, "card-%d", n);
    snprintf(frame->contributor_key, sizeof frame->contributor_key, "%s", key);
    snprintf(frame->outcome, sizeof frame->outcome, "landed");
    snprintf(frame->reason_code, sizeof frame->reason_code, "r%d", n);
    snprintf(frame->landed_commit, sizeof frame->landed_commit, "%040d", n);
    frame->decided_at_unix = 1700000000 + n;
    frame->tier = 2;
    frame->rank = n;
}

static bool make_dir(const char *path)
{
#if defined(_WIN32)
    return _mkdir(path) == 0 || errno == EEXIST;
#else
    return mkdir(path, 0700) == 0 || errno == EEXIST;
#endif
}

static bool write_bytes(const char *path, const void *data, size_t n, bool append)
{
    FILE *fp = fopen(path, append ? "ab" : "wb");
    if (!fp)
        return false;
    bool ok = fwrite(data, 1, n, fp) == n;
    return fclose(fp) == 0 && ok;
}

static bool verdict_line(char *out, size_t cap, const char *card, const char *key,
                         const char *outcome)
{
    int n = snprintf(out, cap,
        "{\"card_id\":\"%s\",\"contributor_key\":\"%s\",\"outcome\":\"%s\","
        "\"reason_code\":\"ok\",\"landed_commit\":"
        "\"0123456789abcdef0123456789abcdef01234567\","
        "\"tier\":1,\"rank\":1,\"decided_at_unix\":1710000000}\n",
        card, key, outcome);
    return n > 0 && (size_t)n < cap;
}

static int test_ring(void)
{
    int failures = 0;
    TEST("ring replays after_seq and drops the oldest past 256") {
        char key[65];
        struct boot_contrib_verdict_frame in;
        size_t n = 0;
        boot_contrib_sse_test_reset();
        fill_key(key, 'a');
        for (int i = 0; i < 260; i++) {
            frame_set(&in, key, i);
            ASSERT(boot_contrib_sse_publish(&in));
        }
        ASSERT(boot_contrib_sse_drain(0, NULL, g_got, 256, &n));
        ASSERT_EQ(n, (size_t)256);
        ASSERT_EQ(g_got[0].seq, UINT64_C(5));
        ASSERT_EQ(g_got[255].seq, UINT64_C(260));
        ASSERT_STR_EQ(g_got[0].card_id, "card-4");
        ASSERT_STR_EQ(g_got[255].card_id, "card-259");
        ASSERT_EQ(g_got[0].rank, 4);
        ASSERT_EQ(g_got[255].rank, 259);
        ASSERT(boot_contrib_sse_drain(250, "", g_got, 256, &n));
        ASSERT_EQ(n, (size_t)10);
        ASSERT_EQ(g_got[0].seq, UINT64_C(251));
        ASSERT_EQ(g_got[9].seq, UINT64_C(260));
        ASSERT(boot_contrib_sse_drain(UINT64_MAX, NULL, g_got, 256, &n));
        ASSERT_EQ(n, (size_t)0);
        char json[1600];
        ASSERT(boot_contrib_sse_format_data(&g_got[0], json, sizeof json));
        ASSERT(strstr(json, "\"schema\":\"zcl.contrib_verdict_sse.v1\""));
        ASSERT(strstr(json, "\"seq\":251"));
        ASSERT(!boot_contrib_sse_format_data(&g_got[0], json, 8));
        PASS();
    } _test_next:;
    return failures;
}

static int test_filter(void)
{
    int failures = 0;
    TEST("drain keeps only the requested contributor key") {
        char key_a[65], key_b[65];
        struct boot_contrib_verdict_frame in;
        size_t n = 0;
        boot_contrib_sse_test_reset();
        fill_key(key_a, 'a');
        fill_key(key_b, 'b');
        for (int i = 0; i < 5; i++) {
            frame_set(&in, i < 3 ? key_a : key_b, i);
            ASSERT(boot_contrib_sse_publish(&in));
        }
        ASSERT(boot_contrib_sse_drain(0, key_a, g_got, 8, &n));
        ASSERT_EQ(n, (size_t)3);
        ASSERT_STR_EQ(g_got[0].contributor_key, key_a);
        ASSERT_STR_EQ(g_got[2].contributor_key, key_a);
        ASSERT(boot_contrib_sse_drain(0, key_b, g_got, 8, &n));
        ASSERT_EQ(n, (size_t)2);
        ASSERT_STR_EQ(g_got[0].card_id, "card-3");
        ASSERT_STR_EQ(g_got[1].card_id, "card-4");
        ASSERT(boot_contrib_sse_drain(0, "", g_got, 8, &n));
        ASSERT_EQ(n, (size_t)5);
        PASS();
    } _test_next:;
    return failures;
}

static int test_escape(void)
{
    int failures = 0;
    TEST("publish keeps printable ASCII and format escapes it") {
        char key[65], json[1024];
        struct boot_contrib_verdict_frame in;
        size_t n = 0;
        boot_contrib_sse_test_reset();
        fill_key(key, 'c');
        frame_set(&in, key, 1);
        memcpy(in.card_id, "a\"b\\c", 5);
        in.card_id[5] = '\n';
        in.card_id[6] = 'd';
        in.card_id[7] = '\0';
        snprintf(in.outcome, sizeof in.outcome, "needs_changes");
        ASSERT(boot_contrib_sse_publish(&in));
        ASSERT(boot_contrib_sse_drain(0, NULL, g_got, 1, &n));
        ASSERT_EQ(n, (size_t)1);
        ASSERT_STR_EQ(g_got[0].card_id, "a\"b\\cd");
        ASSERT_STR_EQ(g_got[0].outcome, "needs_changes");
        ASSERT(boot_contrib_sse_format_data(&g_got[0], json, sizeof json));
        ASSERT(strstr(json, "\"card_id\":\"a\\\"b\\\\cd\""));
        ASSERT(strstr(json, "\"outcome\":\"needs_changes\""));
        PASS();
    } _test_next:;
    return failures;
}

static int test_tail(void)
{
    int failures = 0;
    TEST("tail appends once, fails closed on NUL, and resets on rotation") {
        char dir[512], path[576], path2[576], line[640], second[640], key[65];
        uint64_t off = 0, off2 = 0, old_seq = 0;
        size_t n = 0;
        boot_contrib_sse_test_reset();
        fill_key(key, 'd');
        ASSERT(test_mkdtemp(dir, sizeof dir, "contrib_sse"));
        ASSERT(snprintf(path, sizeof path, "%s/verdicts.jsonl", dir) > 0);
        ASSERT(verdict_line(line, sizeof line, "one", key, "landed"));
        ASSERT(write_bytes(path, line, strlen(line), false));
        ASSERT(boot_contrib_sse_poll_verdicts_file(path, &off));
        ASSERT(off > 0);
        ASSERT(boot_contrib_sse_drain(0, NULL, g_got, 8, &n));
        ASSERT_EQ(n, (size_t)1);
        ASSERT_STR_EQ(g_got[0].card_id, "one");
        ASSERT(boot_contrib_sse_poll_verdicts_file(path, &off));
        ASSERT(boot_contrib_sse_drain(g_got[0].seq, NULL, g_got, 8, &n));
        ASSERT_EQ(n, (size_t)0);
        ASSERT(verdict_line(line, sizeof line, "two", key, "rejected"));
        ASSERT(write_bytes(path, line, strlen(line), true));
        ASSERT(boot_contrib_sse_poll_verdicts_file(path, &off));
        ASSERT(boot_contrib_sse_drain(1, NULL, g_got, 8, &n));
        ASSERT_EQ(n, (size_t)1);
        ASSERT_STR_EQ(g_got[0].card_id, "two");
        ASSERT_STR_EQ(g_got[0].outcome, "rejected");
        char bad[] = {'{', '"', 'x', '"', ':', '"', 'y', '"', '\0', '}', '\n'};
        ASSERT(write_bytes(path, bad, sizeof bad, true));
        ASSERT(verdict_line(line, sizeof line, "hidden", key, "landed"));
        ASSERT(write_bytes(path, line, strlen(line), true));
        ASSERT(!boot_contrib_sse_poll_verdicts_file(path, &off));
        ASSERT(boot_contrib_sse_drain(2, NULL, g_got, 8, &n));
        ASSERT_EQ(n, (size_t)0);
        ASSERT(write_bytes(path, "", 0, false));
        ASSERT(boot_contrib_sse_poll_verdicts_file(path, &off));
        ASSERT_EQ(off, UINT64_C(0));
        ASSERT(snprintf(path2, sizeof path2, "%s/rot.jsonl", dir) > 0);
        ASSERT(verdict_line(line, sizeof line, "old", key, "landed"));
        ASSERT(write_bytes(path2, line, strlen(line), false));
        ASSERT(boot_contrib_sse_poll_verdicts_file(path2, &off2));
        ASSERT(boot_contrib_sse_drain(2, NULL, g_got, 8, &n));
        ASSERT_EQ(n, (size_t)1);
        old_seq = g_got[0].seq;
        ASSERT(remove(path2) == 0);
        char burn[576];
        ASSERT(snprintf(burn, sizeof burn, "%s/burn.jsonl", dir) > 0);
        ASSERT(write_bytes(burn, "x", 1, false));
        ASSERT(verdict_line(line, sizeof line, "new-a", key, "landed"));
        ASSERT(verdict_line(second, sizeof second, "new-b", key, "needs_changes"));
        ASSERT(write_bytes(path2, line, strlen(line), false));
        ASSERT(write_bytes(path2, second, strlen(second), true));
        ASSERT(boot_contrib_sse_poll_verdicts_file(path2, &off2));
        ASSERT(boot_contrib_sse_drain(old_seq, NULL, g_got, 8, &n));
        ASSERT_EQ(n, (size_t)2);
        ASSERT_STR_EQ(g_got[0].card_id, "new-a");
        ASSERT_STR_EQ(g_got[1].card_id, "new-b");
#if !defined(_WIN32)
        char link[576];
        uint64_t loff = 0;
        ASSERT(snprintf(link, sizeof link, "%s/link.jsonl", dir) > 0);
        ASSERT(symlink(path2, link) == 0);
        ASSERT(!boot_contrib_sse_poll_verdicts_file(link, &loff));
#endif
        PASS();
    } _test_next:;
    return failures;
}

struct sse_cap {
    char buf[16384];
    size_t len;
    int calls;
    int writes;
    int need;
    int limit;
    const char *needle;
};

static int count_occ(const char *hay, const char *needle)
{
    int n = 0;
    size_t len;
    if (!hay || !needle || !needle[0])
        return 0;
    len = strlen(needle);
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += len)
        n++;
    return n;
}

static bool cap_alive(void *ctx)
{
    struct sse_cap *cap = ctx;
    cap->calls++;
    if (cap->need > 0 && count_occ(cap->buf, cap->needle) >= cap->need)
        return false;
    return cap->calls < cap->limit;
}

static bool cap_write(void *ctx, const char *data, size_t n)
{
    struct sse_cap *cap = ctx;
    if (cap->len + n >= sizeof cap->buf)
        return false;
    memcpy(cap->buf + cap->len, data, n);
    cap->len += n;
    cap->buf[cap->len] = '\0';
    cap->writes++;
    return true;
}

static int run_stream(const char *query, const char *datadir, int64_t last_id,
                      struct sse_cap *cap, int need, const char *needle)
{
    struct rpc_http_rest_request req = {0};
    struct rpc_http_rest_response resp = {0};
    struct rpc_http_rest_stream stream = {
        .ctx = cap, .alive = cap_alive, .write = cap_write,
    };
    req.method = "GET";
    req.path = RPC_HTTP_REST_EVENTS;
    req.query = query ? query : "";
    req.datadir = datadir;
    req.caps = RPC_REST_CAP_PUBLIC_READ;
    req.principal = RPC_REST_PRINCIPAL_PUBLIC;
    req.last_event_id = last_id;
    if (!boot_agent_rest_events(&req, &resp) || !resp.stream)
        return -1;
    memset(cap, 0, sizeof *cap);
    cap->need = need;
    cap->needle = needle;
    cap->limit = 16;
    resp.stream(&req, &stream);
    free(resp.body);
    return 0;
}

static int reject_query(const char *query, const char *message)
{
    struct rpc_http_rest_request req = {0};
    struct rpc_http_rest_response resp = {0};
    req.method = "GET";
    req.path = RPC_HTTP_REST_EVENTS;
    req.query = query;
    req.caps = RPC_REST_CAP_PUBLIC_READ;
    req.principal = RPC_REST_PRINCIPAL_PUBLIC;
    if (!boot_agent_rest_events(&req, &resp))
        return 1;
    if (resp.status_code != 400 || resp.stream || !resp.body ||
        !strstr(resp.body, "INVALID_QUERY") || !strstr(resp.body, message)) {
        free(resp.body);
        return 1;
    }
    free(resp.body);
    return 0;
}

static int test_http_reject(void)
{
    int failures = 0;
    char upper[65], query[220];
    TEST("malformed event query is 400 INVALID_QUERY") {
        fill_key(upper, 'A');
        ASSERT_EQ(reject_query("key=zzzz", "64 lowercase hex"), 0);
        ASSERT(snprintf(query, sizeof query, "key=%s", upper) > 0);
        ASSERT_EQ(reject_query(query, "64 lowercase hex"), 0);
        fill_key(upper, 'a');
        ASSERT(snprintf(query, sizeof query, "key=%s&key=%s", upper, upper) > 0);
        ASSERT_EQ(reject_query(query, "duplicate query parameter"), 0);
        ASSERT_EQ(reject_query("after_seq=nope", "non-negative integer"), 0);
        ASSERT_EQ(reject_query("after_seq", "non-negative integer"), 0);
        ASSERT_EQ(reject_query("after_seq=%", "non-negative integer"), 0);
        ASSERT_EQ(reject_query("after_seq=1&after_seq=2", "duplicate query parameter"), 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_http_stream(void)
{
    int failures = 0;
    char saved[4096];
    const char *env_old = getenv("Z23_CONTRIB_VERDICTS_FILE");
    saved[0] = '\0';
    if (env_old && env_old[0]) snprintf(saved, sizeof saved, "%s", env_old);
    (void)unsetenv("Z23_CONTRIB_VERDICTS_FILE");
    TEST("events stream emits contrib_verdict and honors key and after_seq") {
        char dir[512], nested[576], path[640], envfile[640], line[640];
        char key_a[65], key_b[65], query[160];
        struct sse_cap cap;
        boot_contrib_sse_test_reset();
        fill_key(key_a, 'e');
        fill_key(key_b, 'f');
        ASSERT(test_mkdtemp(dir, sizeof dir, "contrib_sse_http"));
        ASSERT(snprintf(nested, sizeof nested, "%s/contrib", dir) > 0);
        ASSERT(make_dir(nested));
        ASSERT(snprintf(path, sizeof path, "%s/verdicts.jsonl", nested) > 0);
        ASSERT(verdict_line(line, sizeof line, "keep", key_a, "landed"));
        ASSERT(write_bytes(path, line, strlen(line), false));
        ASSERT(verdict_line(line, sizeof line, "drop", key_b, "rejected"));
        ASSERT(write_bytes(path, line, strlen(line), true));
        ASSERT_EQ(run_stream("", dir, 0, &cap, 2, "event: contrib_verdict\n"), 0);
        ASSERT(strstr(cap.buf, "event: contrib_verdict\n"));
        ASSERT(strstr(cap.buf, "\"schema\":\"zcl.contrib_verdict_sse.v1\""));
        ASSERT(strstr(cap.buf, "\"card_id\":\"keep\""));
        ASSERT(strstr(cap.buf, "\"card_id\":\"drop\""));
        ASSERT(snprintf(query, sizeof query, "key=%s", key_a) > 0);
        boot_contrib_sse_test_reset();
        ASSERT_EQ(run_stream(query, dir, 0, &cap, 1, "event: contrib_verdict\n"), 0);
        ASSERT(strstr(cap.buf, "\"card_id\":\"keep\""));
        ASSERT(!strstr(cap.buf, "\"card_id\":\"drop\""));
        boot_contrib_sse_test_reset();
        ASSERT_EQ(run_stream("after_seq=1", dir, 0, &cap, 1, "event: contrib_verdict\n"), 0);
        ASSERT(!strstr(cap.buf, "\"card_id\":\"keep\""));
        ASSERT(strstr(cap.buf, "\"card_id\":\"drop\""));
        ASSERT(strstr(cap.buf, "id: 2\n"));
        boot_contrib_sse_test_reset();
        ASSERT_EQ(run_stream("", dir, 1, &cap, 1, "event: contrib_verdict\n"), 0);
        ASSERT(!strstr(cap.buf, "\"card_id\":\"keep\""));
        ASSERT(strstr(cap.buf, "\"card_id\":\"drop\""));
        boot_contrib_sse_test_reset();
        ASSERT_EQ(run_stream("event=status", dir, 0, &cap, 1, "event: chain\n"), 0);
        ASSERT(!strstr(cap.buf, "event: contrib_verdict\n"));
        ASSERT(strstr(cap.buf, "event: chain\n"));
        boot_contrib_sse_test_reset();
        ASSERT_EQ(run_stream("event=contrib_verdict", dir, 0, &cap, 2,
                             "event: contrib_verdict\n"), 0);
        ASSERT_EQ(count_occ(cap.buf, "event: contrib_verdict\n"), 2);
        ASSERT_EQ(run_stream("", dir, 0, &cap, 4, "event: contrib_verdict\n"), 0);
        ASSERT_EQ(count_occ(cap.buf, "event: contrib_verdict\n"), 2);
        ASSERT_EQ(count_occ(cap.buf, "\"seq\":1"), 1);
        ASSERT_EQ(count_occ(cap.buf, "\"seq\":2"), 1);
        ASSERT(!strstr(cap.buf, "\"seq\":3"));
        {
            size_t n = 0;
            ASSERT(boot_contrib_sse_drain(0, NULL, g_got, 8, &n));
            ASSERT_EQ(n, (size_t)2);
            ASSERT_EQ(g_got[0].seq, UINT64_C(1));
            ASSERT_EQ(g_got[1].seq, UINT64_C(2));
        }
        ASSERT_EQ(run_stream("after_seq=2", dir, 0, &cap, 1, "event: chain\n"), 0);
        ASSERT_EQ(count_occ(cap.buf, "event: contrib_verdict\n"), 0);
        /* The operator env override wins over the datadir verdicts file. */
        boot_contrib_sse_test_reset();
        ASSERT(snprintf(envfile, sizeof envfile, "%s/env.jsonl", nested) > 0);
        ASSERT(verdict_line(line, sizeof line, "envwin", key_a, "landed"));
        ASSERT(write_bytes(envfile, line, strlen(line), false));
        ASSERT(setenv("Z23_CONTRIB_VERDICTS_FILE", envfile, 1) == 0);
        ASSERT_EQ(run_stream("", dir, 0, &cap, 1, "event: contrib_verdict\n"), 0);
        ASSERT(strstr(cap.buf, "\"card_id\":\"envwin\""));
        ASSERT(!strstr(cap.buf, "\"card_id\":\"keep\""));
        ASSERT(!strstr(cap.buf, "\"card_id\":\"drop\""));
        ASSERT(unsetenv("Z23_CONTRIB_VERDICTS_FILE") == 0);
        PASS();
    } _test_next:;
    /* Restore even when a mid-block assertion jumped to the label. */
    (void)unsetenv("Z23_CONTRIB_VERDICTS_FILE");
    if (saved[0]) (void)setenv("Z23_CONTRIB_VERDICTS_FILE", saved, 1);
    return failures;
}

int test_agent_rest_contrib_sse(void)
{
    int failures = 0;
    failures += test_ring();
    failures += test_filter();
    failures += test_escape();
    failures += test_tail();
    failures += test_http_reject();
    failures += test_http_stream();
    return failures;
}
