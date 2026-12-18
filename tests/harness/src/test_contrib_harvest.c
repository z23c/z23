/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: focused checks for the deterministic contrib harvest scanner. */
#include "test/test_core.h"
#include "command/native_dev_contrib_harvest.h"

#include "base/hex.h"
#include "json/json.h"
#include "platform/directory_compat.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <string.h>

extern int contrib_harvest_cli_cases(void);
#if !defined(_WIN32)
#include <unistd.h>
#endif

static int hv_join(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s/%s", a, b);
    if (n < 0 || (size_t)n >= cap) return 1;
    return 0;
}

static int hv_write(const char *path, const char *body)
{
    FILE *f = fopen(path, "wb");
    size_t n;
    if (!f) return 1;
    n = strlen(body);
    if (fwrite(body, 1, n, f) != n) {
        fclose(f);
        return 1;
    }
    if (fclose(f) != 0) return 1;
    return 0;
}

static int hv_dir(const char *root, const char *rel)
{
    char p[512];
    if (hv_join(p, sizeof p, root, rel)) return 1;
    if (!platform_directory_ensure(p, 0700)) return 1;
    return 0;
}

static int hv_dirs_a(const char *root)
{
    if (hv_dir(root, "core")) return 1;
    if (hv_dir(root, "contexts")) return 1;
    if (hv_dir(root, "contexts/wallet")) return 1;
    if (hv_dir(root, "contexts/commons")) return 1;
    if (hv_dir(root, "contexts/commons/corpus")) return 1;
    if (hv_dir(root, "tools")) return 1;
    return 0;
}

static int hv_dirs_b(const char *root)
{
    if (hv_dir(root, "docs")) return 1;
    if (hv_dir(root, "platform")) return 1;
    if (hv_dir(root, "platform/adapters")) return 1;
    if (hv_dir(root, "build")) return 1;
    if (hv_dir(root, "vendor")) return 1;
    if (hv_dir(root, "vendor/x")) return 1;
    return 0;
}

static int hv_put(const char *root, const char *rel, const char *body)
{
    char path[512];
    if (hv_join(path, sizeof path, root, rel)) return 1;
    return hv_write(path, body);
}

static int hv_ifs(char *dst, size_t cap, int count, size_t *used)
{
    int i;
    for (i = 0; i < count; i++) {
        int w = snprintf(dst + *used, cap - *used, "    if (x) return 1;\n");
        if (w < 0 || (size_t)w >= cap - *used) return 1;
        *used += (size_t)w;
    }
    return 0;
}

static int hv_complex_body(char *dst, size_t cap)
{
    size_t u = 0;
    int w = snprintf(dst, cap, "int kept(int x) {\n");
    if (w < 0 || (size_t)w >= cap) return 1;
    u = (size_t)w;
    if (hv_ifs(dst, cap, 17, &u)) return 1;
    w = snprintf(dst + u, cap - u,
                 "    return 0;\n}\nint drop(int x) {\n"
                 "    /* if if if */\n"
                 "    const char *s = \"if for while && ?:\";\n"
                 "    (void)s;\n");
    if (w < 0 || (size_t)u + (size_t)w >= cap) return 1;
    u += (size_t)w;
    if (hv_ifs(dst, cap, 14, &u)) return 1;
    w = snprintf(dst + u, cap - u, "    return 0;\n}\n");
    if (w < 0 || (size_t)u + (size_t)w >= cap) return 1;
    return 0;
}

static int hv_seed_restricted(const char *root, const char *body)
{
    if (hv_put(root, "core/foo.c", body)) return 1;
    if (hv_put(root, "contexts/wallet/w.c", body)) return 1;
    if (hv_put(root, "contexts/commons/corpus/c.c", body)) return 1;
    if (hv_put(root, "build/b.c", body)) return 1;
    if (hv_put(root, "vendor/x/v.c", body)) return 1;
    return 0;
}

static int hv_seed_eligible(const char *root, const char *body)
{
    if (hv_put(root, "tools/demo_complex.c", body)) return 1;
    if (hv_put(root, "tools/demo_posix.c",
               "int p(void) {\n    setenv(\"A\", \"B\", 1);\n    return 0;\n}\n"))
        return 1;
    if (hv_put(root, "tools/demo_guarded.c",
               "#ifndef _WIN32\n"
               "int g(void) { setenv(\"A\", \"B\", 1); return 0; }\n"
               "#endif\n"))
        return 1;
    if (hv_put(root, "platform/adapters/skip.c",
               "int a(void) {\n    setenv(\"A\", \"B\", 1);\n    return 0;\n}\n"))
        return 1;
    if (hv_put(root, "docs/demo.md",
               "# demo\n\n<!-- claim: symbol-present foo missing/file.c -->\n"))
        return 1;
    return 0;
}

static size_t hv_scan(const char *root, struct zcl_harvest_card *cards,
                      size_t cap, const char *const *ex, size_t exn)
{
    struct zcl_harvest_options o;
    memset(&o, 0, sizeof o);
    o.repo_root = root;
    o.exclude_fingerprints = ex;
    o.exclude_count = exn;
    return zcl_harvest_scan(&o, cards, cap);
}

static int hv_eq(const char *got, const char *want)
{
    if (!got || !want) return 1;
    return strcmp(got, want) != 0;
}

static int hv_hex64(const char *s)
{
    size_t i;
    if (!s || strlen(s) != 64) return 1;
    for (i = 0; i < 64; i++) {
        char ch = s[i];
        int dig = ch >= '0' && ch <= '9';
        int lo = ch >= 'a' && ch <= 'f';
        if (!dig && !lo) return 1;
    }
    return 0;
}

static int hv_fp_ok(const struct zcl_harvest_card *c)
{
    char pre[512];
    unsigned char dig[32];
    char hex[65];
    int n = snprintf(pre, sizeof pre, "%s\n%s\n%s\nv1",
                     zcl_harvest_signal_name(c->signal), c->owned_path,
                     c->symbol);
    if (n < 0 || (size_t)n >= sizeof pre) return 1;
    zcl_sha3_256((const unsigned char *)pre, (size_t)n, dig);
    zcl_hex_encode(dig, 32, hex);
    if (strcmp(hex, c->fingerprint) != 0) return 1;
    if (hv_hex64(c->fingerprint)) return 1;
    if (strncmp(c->card_id, "hv-", 3) != 0) return 1;
    if (strncmp(c->card_id + 3, c->fingerprint, 59) != 0) return 1;
    if (c->card_id[62] != '\0') return 1;
    return 0;
}

static const struct zcl_harvest_card *hv_by(const struct zcl_harvest_card *c,
                                           size_t n, const char *path)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (strcmp(c[i].owned_path, path) == 0) return &c[i];
    return NULL;
}

static int hv_check_kept(const struct zcl_harvest_card *c)
{
    if (!c) return 1;
    if (c->signal != ZCL_HARVEST_COMPLEXITY_SPLIT) return 1;
    if (hv_eq(c->symbol, "kept")) return 1;
    if (hv_eq(c->focus_range, "tools/demo_complex.c:1-20")) return 1;
    if (hv_eq(c->difficulty, "M")) return 1;
    if (hv_eq(c->area, "cli-ux")) return 1;
    if (hv_eq(c->test_group, "contrib_harvest")) return 1;
    if (c->priority != 32 || c->metric_value != 18) return 1;
    if (c->est_tokens != 2160 || !c->offload_ok) return 1;
    return hv_fp_ok(c);
}

static int hv_check_posix(const struct zcl_harvest_card *c)
{
    if (!c) return 1;
    if (c->signal != ZCL_HARVEST_PORTABILITY_HYGIENE) return 1;
    if (hv_eq(c->symbol, "setenv")) return 1;
    if (hv_eq(c->area, "win32-portability")) return 1;
    if (hv_eq(c->difficulty, "S")) return 1;
    if (hv_eq(c->focus_range, "tools/demo_posix.c:2-2")) return 1;
    if (c->priority != 15 || c->metric_value != 2) return 1;
    if (c->est_tokens != 500 || !c->offload_ok) return 1;
    return hv_fp_ok(c);
}

static int hv_check_doc(const struct zcl_harvest_card *c)
{
    if (!c) return 1;
    if (c->signal != ZCL_HARVEST_DOC_CLAIM_DRIFT) return 1;
    if (hv_eq(c->symbol, "foo")) return 1;
    if (hv_eq(c->area, "docs-claims")) return 1;
    if (hv_eq(c->difficulty, "S")) return 1;
    if (hv_eq(c->owned_path, "docs/demo.md")) return 1;
    if (hv_eq(c->focus_range, "docs/demo.md:3-3")) return 1;
    if (c->priority != 10 || c->metric_value != 3) return 1;
    if (c->est_tokens != 400 || !c->offload_ok) return 1;
    return hv_fp_ok(c);
}

static int hv_order(const struct zcl_harvest_card *c, size_t n)
{
    if (n != 3) return 1;
    if (c[0].priority > c[1].priority) return 1;
    if (c[1].priority > c[2].priority) return 1;
    if (hv_eq(c[0].owned_path, "docs/demo.md")) return 1;
    if (hv_eq(c[1].owned_path, "tools/demo_posix.c")) return 1;
    if (hv_eq(c[2].owned_path, "tools/demo_complex.c")) return 1;
    return 0;
}

static int hv_no_fp(const struct zcl_harvest_card *c, size_t n, const char *fp)
{
    size_t i;
    for (i = 0; i < n; i++)
        if (strcmp(c[i].fingerprint, fp) == 0) return 1;
    return 0;
}

/* Excluding the winning fingerprint drops that card. The same file still
 * has one lower-priority finding, so the rescan keeps one card for it. */
static int hv_excluded_gone(const char *root, const char *fp)
{
    struct zcl_harvest_card cards[8];
    const char *ex[1];
    const struct zcl_harvest_card *drop;
    size_t n;
    ex[0] = fp;
    n = hv_scan(root, cards, 8, ex, 1);
    if (n != 3 || hv_no_fp(cards, n, fp)) return 1;
    drop = hv_by(cards, n, "tools/demo_complex.c");
    if (!drop || hv_eq(drop->symbol, "drop")) return 1;
    if (hv_eq(drop->focus_range, "tools/demo_complex.c:21-40")) return 1;
    if (drop->metric_value != 15 || drop->priority != 35) return 1;
    if (hv_eq(drop->difficulty, "S")) return 1;
    return hv_fp_ok(drop);
}

static int hv_schema(const char *buf, size_t n)
{
    struct json_value v;
    const struct json_value *arr;
    const char *schema;
    int bad = 1;
    json_init(&v);
    if (!json_read(&v, buf, strlen(buf))) {
        json_free(&v);
        return 1;
    }
    schema = json_get_str(json_get(&v, "schema"));
    arr = json_get(&v, "cards");
    if (schema && strcmp(schema, "zcl.contrib_backlog.v1") == 0 &&
        arr && arr->type == JSON_ARR && arr->num_children == n)
        bad = 0;
    json_free(&v);
    return bad;
}

static int hv_json_ok(const struct zcl_harvest_card *cards, size_t n)
{
    char buf[16384];
    if (!zcl_harvest_format_backlog_json(cards, n, buf, sizeof buf)) return 1;
    if (!strstr(buf, "\"schema\":\"zcl.contrib_backlog.v1\"")) return 1;
    return hv_schema(buf, n);
}

static int hv_quote_round(void)
{
    struct zcl_harvest_card c;
    char buf[4096];
    struct json_value v;
    const struct json_value *one;
    const char *sum;
    const char *want = "say \"hi\" \\ path";
    memset(&c, 0, sizeof c);
    memcpy(c.card_id, "hv-quote", 8);
    c.signal = ZCL_HARVEST_COVERAGE_GAP;
    c.offload_ok = true;
    snprintf(c.summary, sizeof c.summary, "%s", want);
    if (!zcl_harvest_format_backlog_json(&c, 1, buf, sizeof buf)) return 1;
    json_init(&v);
    if (!json_read(&v, buf, strlen(buf))) {
        json_free(&v);
        return 1;
    }
    one = json_at(json_get(&v, "cards"), 0);
    sum = one ? json_get_str(json_get(one, "summary")) : NULL;
    if (!sum || strcmp(sum, want) != 0) {
        json_free(&v);
        return 1;
    }
    json_free(&v);
    return 0;
}

static int hv_json_bounds(void)
{
    struct zcl_harvest_card c;
    char buf[8];
    memset(&c, 0, sizeof c);
    c.signal = ZCL_HARVEST_COVERAGE_GAP;
    buf[0] = 'x';
    if (zcl_harvest_format_backlog_json(&c, 1, buf, sizeof buf)) return 1;
    if (buf[0] != '\0') return 1;
    if (zcl_harvest_format_backlog_json(NULL, 1, buf, sizeof buf)) return 1;
    if (zcl_harvest_format_backlog_json(&c, 1, NULL, 8)) return 1;
    return 0;
}

static int hv_miss(const struct zcl_harvest_card *c, int sig, const char *sym)
{
    if (!c || (int)c->signal != sig || hv_eq(c->symbol, sym)) return 1;
    return 0;
}

static int hv_link(const char *root)
{
#if !defined(_WIN32)
    char a[512];
    char b[512];
    if (hv_join(a, sizeof a, root, "tools/alias.c")) return 1;
    if (hv_join(b, sizeof b, root, "tools/demo_posix.c")) return 1;
    if (symlink(b, a) != 0) return 1;
    if (hv_join(a, sizeof a, root, "tools/linked")) return 1;
    if (hv_join(b, sizeof b, root, "tools")) return 1;
    if (symlink(b, a) != 0) return 1;
    return hv_put(root, "docs/link.md",
                  "<!-- claim: symbol-present alias tools/alias.c -->\n");
#else
    (void)root;
    return 0;
#endif
}

static int hv_link_cards(const struct zcl_harvest_card *cards, size_t n)
{
#if !defined(_WIN32)
    size_t i;
    if (hv_miss(hv_by(cards, n, "docs/link.md"),
                ZCL_HARVEST_DOC_CLAIM_DRIFT, "alias"))
        return 1;
    for (i = 0; i < n; i++) {
        if (strcmp(cards[i].owned_path, "tools/alias.c") == 0) return 1;
        if (strstr(cards[i].owned_path, "linked")) return 1;
    }
#else
    (void)cards;
    (void)n;
#endif
    return 0;
}

/* commons area, a trailing-slash doc target, and a skipped symlink. */
static int hv_regress(const char *root, const char *body)
{
    struct zcl_harvest_card cards[8];
    const struct zcl_harvest_card *c;
    size_t n;
    if (hv_put(root, "contexts/commons/demo.c", body)) return 1;
    if (hv_put(root, "docs/trail.md",
               "<!-- claim: symbol-present slash docs/ -->\n"))
        return 1;
    if (hv_link(root)) return 1;
    n = hv_scan(root, cards, 8, NULL, 0);
    c = hv_by(cards, n, "contexts/commons/demo.c");
    if (!c || hv_eq(c->area, "commons-packages")) return 1;
    if (hv_miss(hv_by(cards, n, "docs/trail.md"),
                ZCL_HARVEST_DOC_CLAIM_DRIFT, "slash"))
        return 1;
    return hv_link_cards(cards, n);
}

static void hv_dump(const struct zcl_harvest_card *c, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        printf("card %zu sig=%d pri=%d m=%d path=%s sym=%s focus=%s\n",
               i, (int)c[i].signal, c[i].priority, c[i].metric_value,
               c[i].owned_path, c[i].symbol, c[i].focus_range);
}

int test_contrib_harvest(void)
{
    char root[512];
    char body[4096];
    struct zcl_harvest_card cards[8];
    const struct zcl_harvest_card *kept;
    size_t n;
    int failures = 0;
    if (!test_mkdtemp(root, sizeof root, "hv")) return 1;
    if (hv_complex_body(body, sizeof body)) return 1;
    if (hv_dirs_a(root) || hv_dirs_b(root)) return 1;
    if (hv_seed_restricted(root, body) || hv_seed_eligible(root, body)) return 1;
    n = hv_scan(root, cards, 8, NULL, 0);
    failures += hv_order(cards, n);
    kept = hv_by(cards, n, "tools/demo_complex.c");
    failures += hv_check_kept(kept);
    failures += hv_check_posix(hv_by(cards, n, "tools/demo_posix.c"));
    failures += hv_check_doc(hv_by(cards, n, "docs/demo.md"));
    if (kept) failures += hv_excluded_gone(root, kept->fingerprint);
    else failures += 1;
    failures += hv_json_ok(cards, n);
    failures += hv_quote_round();
    failures += hv_json_bounds();
    failures += hv_regress(root, body);
    failures += contrib_harvest_cli_cases();
    if (failures == 0)
        printf("test_contrib_harvest: all passed\n");
    else {
        printf("test_contrib_harvest: %d FAILED (%zu cards)\n", failures, n);
        hv_dump(cards, n);
    }
    return failures;
}
