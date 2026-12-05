/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the `z23 app` front door's one-scan cross-device conveniences,
 * proven on the door's own inner-call seam (zcl_test_app_front_door_inner)
 * so they stand alone without the leaf's URI and QR halves:
 *   - `app get z23://app/offer?offer=...` asks the leaf by `uri` (never
 *     `name` or `offer_id`) in the plan AND the confirm, keeping plan_id,
 *     token and --yes semantics;
 *   - `app publish COPY --qr --yes` adds `qr` to the confirm half only,
 *     renders qr_ascii and qr_payload after the done summary, and a
 *     qr_error as one qr_note line that never fails the publish;
 *   - `app publish COPY --yes` without --qr sends the exact same requests
 *     and prints the exact same lines even when the leaf returns QR
 *     fields anyway (byte-identical);
 *   - `--qr` on any other front-door verb is a clean usage refusal that
 *     reaches no leaf at all. */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "test/test_core.h"
#include "test/app_seed_fixture.h"

#include "command/cli_confirm.h"
#include "command/native_app_front_door.h"
#include "command/native_app_offer.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#if defined(_WIN32)
int test_app_front_door_qr(void);
int test_app_front_door_qr(void)
{
    printf("app front door qr... SKIP (capturing the door's human lines "
           "needs POSIX descriptors)\n");
    return 0;
}
#else

#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* native_app_front_door.c: the door's inner-leaf seam (ZCL_TESTING). */
extern void zcl_test_app_front_door_inner(
    bool (*fn)(const char *path, const struct json_value *input,
               struct zcl_command_reply *out));

#define FQ_WIRE 1024
#define FQ_OUT (8u * 1024u)
/* One scanned offer URI: the exact prefix the door detects. */
#define FQ_URI ZCL_APP_OFFER_URI_PREFIX "abc"
/* The plan identity the stubbed leaf hands back: 64-hex plan, 32-char
 * token, 64-hex offer, 66-hex fingerprint, 64-hex package root. */
#define FQ_PLAN \
    "11111111" "11111111" "11111111" "11111111" \
    "11111111" "11111111" "11111111" "11111111"
#define FQ_TOKEN "22222222" "22222222" "22222222" "22222222"
#define FQ_OFFER \
    "33333333" "33333333" "33333333" "33333333" \
    "33333333" "33333333" "33333333" "33333333"
#define FQ_FP \
    "44444444" "44444444" "44444444" "44444444" \
    "44444444" "44444444" "44444444" "44444444" "44"
#define FQ_ROOT \
    "55555555" "55555555" "55555555" "55555555" \
    "55555555" "55555555" "55555555" "55555555"

struct fq_mock {
    int calls;              /* plan then confirm: 0, 1 */
    char path[2][32];       /* inner leaf path of each call */
    char wire[2][FQ_WIRE];  /* serialized request JSON of each call */
    size_t wire_len[2];
    /* what the confirm half returns for publish's --qr request */
    const char *qr_ascii, *qr_payload, *qr_error;
    const char *build_mode;
};

static struct fq_mock g_fq;

static const struct zcl_command_spec *fq_spec(const char *path)
{
    return zcl_command_registry_find(zcl_command_catalog(), path, NULL);
}

static void fq_reset(void)
{
    memset(&g_fq, 0, sizeof(g_fq));
}

static bool fq_push_all(struct zcl_command_reply *out, const char *const *kv)
{
    for (size_t i = 0; kv[i]; i += 2)
        if (!json_push_kv_str(&out->data, kv[i], kv[i + 1]))
            return false;
    return true;
}

static bool fq_plan(struct zcl_command_reply *out, bool get)
{
    static const char *const get_plan[] = {
        "plan_id", FQ_PLAN, "token", FQ_TOKEN, "offer_id", FQ_OFFER,
        "name", "stub/tinyapp", "semver", "0.1.0", "publisher", "k00112233445566",
        "publisher_fingerprint", FQ_FP, "package_root", FQ_ROOT,
        "copy", "tinyapp-1", NULL,
    };
    static const char *const pub_plan[] = {
        "plan_id", FQ_PLAN, "token", FQ_TOKEN, "copy_name", "mycopy", NULL,
    };
    return fq_push_all(out, get ? get_plan : pub_plan);
}

static bool fq_confirm(struct zcl_command_reply *out, bool get)
{
    static const char *const get_done[] = {
        "copy", "tinyapp-1", "next", "z23 app open tinyapp-1", NULL,
    };
    static const char *const pub_done[] = {
        "copy", "mycopy", "post_id", "b0435c", "public_link",
        ZCL_APP_OFFER_URI_PREFIX "pub0", "next", "z23 app get stub/tinyapp",
        NULL,
    };
    if (!fq_push_all(out, get ? get_done : pub_done))
        return false;
    if (g_fq.qr_error && !json_push_kv_str(&out->data, "qr_error", g_fq.qr_error))
        return false;
    if (g_fq.qr_payload && !json_push_kv_str(&out->data, "qr_payload", g_fq.qr_payload))
        return false;
    if (g_fq.qr_ascii && !json_push_kv_str(&out->data, "qr_ascii", g_fq.qr_ascii))
        return false;
    return true;
}

/* The stubbed leaf: PASS with the scripted half's data, having recorded the
 * exact request the door composed. A third call (there is none) refuses. */
static bool fq_inner(const char *path, const struct json_value *input,
                     struct zcl_command_reply *out)
{
    zcl_command_reply_init(out, "zcl.test.app_front_door_qr.v1");
    if (g_fq.calls >= 2)
        return false;
    int at = g_fq.calls++;
    (void)snprintf(g_fq.path[at], sizeof(g_fq.path[at]), "%s", path);
    g_fq.wire_len[at] = json_write(input, g_fq.wire[at], FQ_WIRE);
    bool get = strcmp(path, "app.get") == 0;
    bool ok = at == 0 ? fq_plan(out, get) : fq_confirm(out, get);
    if (ok && g_fq.build_mode)
        ok = json_push_kv_str(&out->data, "build_mode", g_fq.build_mode) &&
             json_push_kv_bool(&out->data, "cross_device_portable",
                               strcmp(g_fq.build_mode, "recipe") == 0);
    if (!ok)
        out->status = ZCL_COMMAND_STATUS_FAILED;
    return out->status == ZCL_COMMAND_STATUS_PASSED;
}

struct fq_run {
    bool handled;
    int rc;
    char text[FQ_OUT];
};

static bool fq_build_lines(const char *text, const char *line, const char *result)
{
    const char *plan = strstr(text, "\n  build: ");
    const char *done = strstr(text, result);
    const char *commit = done ? strstr(done, "\n  build: ") : NULL;
    size_t len = strlen(line);
    return plan && commit && plan < done && !strncmp(plan, line, len) &&
        strstr(plan + 1, "\n  build: ") == commit && !strncmp(commit, line, len) &&
        !strstr(commit + 1, "\n  build: ");
}

/* One `z23 app VERB TARGET [flags]` as the CLI dispatches it, with the
 * door's human lines captured off stdout. `consumed` is 3: "z23 app VERB". */
static bool fq_try(const struct zcl_command_spec *spec, const char *const *words,
                   size_t count, const char *datadir, struct fq_run *run)
{
    FILE *cap = tmpfile();
    if (!cap)
        return false;
    (void)fflush(stdout);
    int saved = dup(STDOUT_FILENO);
    if (saved < 0 || dup2(fileno(cap), STDOUT_FILENO) < 0) {
        if (saved >= 0)
            close(saved);
        (void)fclose(cap);
        return false;
    }
    run->rc = -1;
    run->handled = zcl_app_front_door_try(spec, words, count, 3, datadir,
                                          &run->rc);
    (void)fflush(stdout);
    bool ok = dup2(saved, STDOUT_FILENO) >= 0;
    close(saved);
    rewind(cap);
    size_t n = fread(run->text, 1, sizeof(run->text) - 1u, cap);
    run->text[n] = '\0';
    if (fclose(cap) != 0)
        ok = false;
    return ok;
}

/* Called with the signed board and carrier fixture in test_app_get.c. */
int test_app_front_door_qr_receive(const char *payload, const char *datadir, bool recipe);
int test_app_front_door_qr_receive(const char *payload, const char *datadir, bool recipe)
{
    int failures = 0;
    const char *words[] = {"z23", "app", "get", payload, "--yes"};
    struct fq_run run;
    TEST("app publish QR payload drives app get through real plan, confirm and open") {
        ASSERT(fq_try(fq_spec("app.get"), words, 5, datadir, &run));
        long pid = asf_door_pid(run.text);
        bool opened = pid > 0 ? asf_alive_then_stop(pid) : recipe;
        if (run.rc != 0)
            printf("%s", run.text);
        ASSERT(run.handled);
        ASSERT_EQ(run.rc, 0);
        ASSERT(opened && (pid > 0) != recipe);
        ASSERT(fq_build_lines(run.text, recipe ? "\n  build: recipe (cross-device portable)\n" :
                              "\n  build: makefile (host-dependent)\n",
                              recipe ? "\ndone: z23 app get " : "\nopened "));
        PASS();
    } _test_next:;
    return failures;
}

/* ── request-wire inspection ─────────────────────────────────────────── */

static bool fq_wire_ok(int call, struct json_value *doc)
{
    return g_fq.wire_len[call] < FQ_WIRE &&
           json_read(doc, g_fq.wire[call], g_fq.wire_len[call]) &&
           doc->type == JSON_OBJ;
}

static bool fq_wire_absent(int call, const char *key)
{
    struct json_value doc;
    bool ok = false;
    json_init(&doc);
    if (fq_wire_ok(call, &doc))
        ok = json_get(&doc, key) == NULL;
    json_free(&doc);
    return ok;
}

static bool fq_wire_true(int call, const char *key)
{
    struct json_value doc;
    const struct json_value *v = NULL;
    bool ok = false;
    json_init(&doc);
    if (fq_wire_ok(call, &doc)) {
        v = json_get(&doc, key);
        ok = v && v->type == JSON_BOOL && json_get_bool(v);
    }
    json_free(&doc);
    return ok;
}

/* ── cases ───────────────────────────────────────────────────────────── */

static int fq_get_uri(void)
{
    int failures = 0;
    char datadir[512] = "";
    char want[FQ_WIRE];
    const char *words[] = {"z23", "app", "get", FQ_URI, "--yes"};
    struct fq_run run;
    zcl_test_app_front_door_inner(fq_inner);
    TEST("app get z23://app/offer?offer=...: the door asks the leaf by uri, "
         "never name, and the plan and confirm both complete") {
        ASSERT_EQ(strlen(FQ_PLAN), 64u);
        ASSERT_EQ(strlen(FQ_TOKEN), 32u);
        ASSERT_EQ(strlen(FQ_OFFER), 64u);
        ASSERT_EQ(strlen(FQ_FP), 66u);
        ASSERT_EQ(strlen(FQ_ROOT), 64u);
        ASSERT(fq_spec("app.get") != NULL);
        ASSERT(test_mkdtemp(datadir, sizeof(datadir), "app_front_door_qr") != NULL);
        fq_reset();
        g_fq.build_mode = "makefile";
        ASSERT(fq_try(fq_spec("app.get"), words, 5, datadir, &run));
        ASSERT(run.handled);
        ASSERT_EQ(run.rc, 0);
        ASSERT_EQ(g_fq.calls, 2);
        ASSERT_STR_EQ(g_fq.path[0], "app.get");
        ASSERT_STR_EQ(g_fq.path[1], "app.get");
        int n = snprintf(want, sizeof(want),
                         "{\"uri\":\"%s\",\"datadir\":\"%s\"}", FQ_URI, datadir);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof(want));
        ASSERT_STR_EQ(g_fq.wire[0], want);
        ASSERT(fq_wire_absent(0, "name"));
        n = snprintf(want, sizeof(want),
                     "{\"uri\":\"%s\",\"datadir\":\"%s\",\"plan_id\":\"%s\","
                     "\"confirm\":true,\"token\":\"%s\"}",
                     FQ_URI, datadir, FQ_PLAN, FQ_TOKEN);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof(want));
        ASSERT_STR_EQ(g_fq.wire[1], want);
        ASSERT(fq_wire_absent(1, "name"));
        ASSERT(fq_wire_absent(1, "offer_id"));
        ASSERT(fq_wire_true(1, "confirm"));
        ASSERT(strstr(run.text, "done: z23 app get ") != NULL);
        ASSERT(strstr(run.text, FQ_URI) != NULL);
        ASSERT(fq_build_lines(run.text, "\n  build: makefile (host-dependent)\n", "\ndone: "));
        PASS();
    } _test_next:;
    zcl_test_app_front_door_inner(NULL);
    if (datadir[0])
        (void)test_rm_rf_recursive(datadir);
    return failures;
}

static int fq_get_name(void)
{
    int failures = 0;
    char datadir[512] = "";
    char want[FQ_WIRE];
    const char *words[] = {"z23", "app", "get", "tinyapp", "--yes"};
    struct fq_run run;
    zcl_test_app_front_door_inner(fq_inner);
    TEST("app get tinyapp: a plain name still asks the leaf by name, "
         "never uri") {
        ASSERT(fq_spec("app.get") != NULL);
        ASSERT(test_mkdtemp(datadir, sizeof(datadir), "app_front_door_qr") != NULL);
        fq_reset();
        ASSERT(fq_try(fq_spec("app.get"), words, 5, datadir, &run));
        ASSERT(run.handled);
        ASSERT_EQ(run.rc, 0);
        ASSERT_EQ(g_fq.calls, 2);
        int n = snprintf(want, sizeof(want),
                         "{\"name\":\"tinyapp\",\"datadir\":\"%s\"}", datadir);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof(want));
        ASSERT_STR_EQ(g_fq.wire[0], want);
        ASSERT(fq_wire_absent(0, "uri"));
        n = snprintf(want, sizeof(want),
                     "{\"name\":\"tinyapp\",\"datadir\":\"%s\",\"plan_id\":\"%s\","
                     "\"confirm\":true,\"token\":\"%s\",\"offer_id\":\"%s\"}",
                     datadir, FQ_PLAN, FQ_TOKEN, FQ_OFFER);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof(want));
        ASSERT_STR_EQ(g_fq.wire[1], want);
        ASSERT(fq_wire_absent(1, "uri"));
        ASSERT(strstr(run.text, "done: z23 app get tinyapp") != NULL);
        PASS();
    } _test_next:;
    zcl_test_app_front_door_inner(NULL);
    if (datadir[0])
        (void)test_rm_rf_recursive(datadir);
    return failures;
}

static int fq_publish_qr(void)
{
    int failures = 0;
    char datadir[512] = "";
    char want[FQ_WIRE];
    const char *words[] = {"z23", "app", "publish", "mycopy", "--qr", "--yes"};
    struct fq_run run;
    zcl_test_app_front_door_inner(fq_inner);
    TEST("app publish mycopy --qr --yes: qr rides the confirm half only and "
         "the door renders the QR the leaf returned") {
        ASSERT(fq_spec("app.publish") != NULL);
        ASSERT(test_mkdtemp(datadir, sizeof(datadir), "app_front_door_qr") != NULL);
        fq_reset();
        g_fq.qr_payload = ZCL_APP_OFFER_URI_PREFIX "pub0";
        g_fq.qr_ascii = "###\n# #\n###";
        g_fq.build_mode = "recipe";
        ASSERT(fq_try(fq_spec("app.publish"), words, 6, datadir, &run));
        ASSERT(run.handled);
        ASSERT_EQ(run.rc, 0);
        ASSERT_EQ(g_fq.calls, 2);
        ASSERT_STR_EQ(g_fq.path[0], "app.publish");
        ASSERT_STR_EQ(g_fq.path[1], "app.publish");
        int n = snprintf(want, sizeof(want),
                         "{\"copy\":\"mycopy\",\"datadir\":\"%s\"}", datadir);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof(want));
        ASSERT_STR_EQ(g_fq.wire[0], want);
        ASSERT(fq_wire_absent(0, "qr"));
        n = snprintf(want, sizeof(want),
                     "{\"copy\":\"mycopy\",\"datadir\":\"%s\",\"plan_id\":\"%s\","
                     "\"confirm\":true,\"token\":\"%s\",\"qr\":true}",
                     datadir, FQ_PLAN, FQ_TOKEN);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof(want));
        ASSERT_STR_EQ(g_fq.wire[1], want);
        ASSERT(fq_wire_true(1, "qr"));
        ASSERT(strstr(run.text, "done: z23 app publish mycopy") != NULL);
        ASSERT(strstr(run.text, "  copy: mycopy\n") != NULL);
        ASSERT(fq_build_lines(run.text, "\n  build: recipe (cross-device portable)\n", "\ndone: "));
        ASSERT(strstr(run.text,
                      "  qr_payload: " ZCL_APP_OFFER_URI_PREFIX "pub0\n") != NULL);
        ASSERT(strstr(run.text,
                      "  qr_ascii: scan with z23 app get on the other "
                      "device\n  ###\n  # #\n  ###\n") != NULL);
        PASS();
    } _test_next:;
    zcl_test_app_front_door_inner(NULL);
    if (datadir[0])
        (void)test_rm_rf_recursive(datadir);
    return failures;
}

static int fq_publish_qr_error(void)
{
    int failures = 0;
    char datadir[512] = "";
    const char *words[] = {"z23", "app", "publish", "mycopy", "--qr", "--yes"};
    struct fq_run run;
    zcl_test_app_front_door_inner(fq_inner);
    TEST("app publish --qr with a qr_error: one qr_note line, and the "
         "publish itself still succeeds") {
        ASSERT(fq_spec("app.publish") != NULL);
        ASSERT(test_mkdtemp(datadir, sizeof(datadir), "app_front_door_qr") != NULL);
        fq_reset();
        g_fq.qr_error = "the offer does not fit one code";
        g_fq.build_mode = "none";
        ASSERT(fq_try(fq_spec("app.publish"), words, 6, datadir, &run));
        ASSERT(run.handled);
        ASSERT_EQ(run.rc, 0);
        ASSERT_EQ(g_fq.calls, 2);
        ASSERT(fq_wire_true(1, "qr"));
        ASSERT(strstr(run.text, "done: z23 app publish mycopy") != NULL);
        ASSERT(strstr(run.text,
                      "  qr_note: the offer does not fit one code\n") != NULL);
        ASSERT(strstr(run.text, "qr_payload") == NULL);
        ASSERT(strstr(run.text, "qr_ascii") == NULL);
        ASSERT(fq_build_lines(run.text, "\n  build: none (source-only)\n", "\ndone: "));
        PASS();
    } _test_next:;
    zcl_test_app_front_door_inner(NULL);
    if (datadir[0])
        (void)test_rm_rf_recursive(datadir);
    return failures;
}

static int fq_publish_no_qr(void)
{
    int failures = 0;
    char datadir[512] = "";
    char want[FQ_WIRE];
    const char *words[] = {"z23", "app", "publish", "mycopy", "--yes"};
    struct fq_run plain, leaf_returned_qr;
    zcl_test_app_front_door_inner(fq_inner);
    TEST("app publish mycopy --yes without --qr: the same requests and the "
         "same output, even when the leaf returns QR fields anyway") {
        ASSERT(fq_spec("app.publish") != NULL);
        ASSERT(test_mkdtemp(datadir, sizeof(datadir), "app_front_door_qr") != NULL);
        fq_reset();
        ASSERT(fq_try(fq_spec("app.publish"), words, 5, datadir, &plain));
        ASSERT(plain.handled);
        ASSERT_EQ(plain.rc, 0);
        ASSERT_EQ(g_fq.calls, 2);
        int n = snprintf(want, sizeof(want),
                         "{\"copy\":\"mycopy\",\"datadir\":\"%s\"}", datadir);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof(want));
        ASSERT_STR_EQ(g_fq.wire[0], want);
        n = snprintf(want, sizeof(want),
                     "{\"copy\":\"mycopy\",\"datadir\":\"%s\",\"plan_id\":\"%s\","
                     "\"confirm\":true,\"token\":\"%s\"}",
                     datadir, FQ_PLAN, FQ_TOKEN);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof(want));
        ASSERT_STR_EQ(g_fq.wire[1], want);
        ASSERT(fq_wire_absent(1, "qr"));

        fq_reset();
        g_fq.qr_payload = ZCL_APP_OFFER_URI_PREFIX "pub0";
        g_fq.qr_ascii = "###\n# #\n###";
        g_fq.qr_error = "ignored without --qr";
        ASSERT(fq_try(fq_spec("app.publish"), words, 5, datadir,
                      &leaf_returned_qr));
        ASSERT(leaf_returned_qr.handled);
        ASSERT_EQ(leaf_returned_qr.rc, 0);
        ASSERT_EQ(g_fq.calls, 2);
        ASSERT_STR_EQ(leaf_returned_qr.text, plain.text);
        ASSERT(strstr(leaf_returned_qr.text, "qr_") == NULL);
        PASS();
    } _test_next:;
    zcl_test_app_front_door_inner(NULL);
    if (datadir[0])
        (void)test_rm_rf_recursive(datadir);
    return failures;
}

static int fq_publish_plan_only(void)
{
    int failures = 0;
    char datadir[512] = "";
    char want[FQ_WIRE];
    const char *words[] = {"z23", "app", "publish", "mycopy", "--qr"};
    struct fq_run run;
    zcl_test_app_front_door_inner(fq_inner);
    TEST("app publish mycopy --qr with no terminal: the plan carries no qr "
         "and the pasted retry keeps the flag") {
        ASSERT(fq_spec("app.publish") != NULL);
        ASSERT(test_mkdtemp(datadir, sizeof(datadir), "app_front_door_qr") != NULL);
        fq_reset();
        ASSERT(fq_try(fq_spec("app.publish"), words, 5, datadir, &run));
        ASSERT(run.handled);
        ASSERT_EQ(run.rc, 0);
        ASSERT_EQ(g_fq.calls, 1);
        int n = snprintf(want, sizeof(want),
                         "{\"copy\":\"mycopy\",\"datadir\":\"%s\"}", datadir);
        ASSERT(n > 0);
        ASSERT((size_t)n < sizeof(want));
        ASSERT_STR_EQ(g_fq.wire[0], want);
        ASSERT(fq_wire_absent(0, "qr"));
        ASSERT(strstr(run.text, "nothing changed (no terminal to ask)") != NULL);
        ASSERT(strstr(run.text, "app publish mycopy --qr --yes") != NULL);
        PASS();
    } _test_next:;
    zcl_test_app_front_door_inner(NULL);
    if (datadir[0])
        (void)test_rm_rf_recursive(datadir);
    return failures;
}

static int fq_qr_refused(void)
{
    int failures = 0;
    char datadir[512] = "";
    const char *get[] = {"z23", "app", "get", "tinyapp", "--qr"};
    const char *open[] = {"z23", "app", "open", "tinyapp-1", "--qr"};
    struct fq_run run;
    zcl_test_app_front_door_inner(fq_inner);
    TEST("--qr on get or open: a clean usage refusal that reaches no leaf") {
        ASSERT(fq_spec("app.get") != NULL);
        ASSERT(fq_spec("app.open") != NULL);
        ASSERT(test_mkdtemp(datadir, sizeof(datadir), "app_front_door_qr") != NULL);
        fq_reset();
        ASSERT(fq_try(fq_spec("app.get"), get, 5, datadir, &run));
        ASSERT(run.handled);
        ASSERT_EQ(run.rc, (int)ZCL_COMMAND_EXIT_INVALID);
        ASSERT_EQ(g_fq.calls, 0);
        ASSERT(strstr(run.text, "z23 app get: --qr is for publish; try: "
                                "z23 app publish <copy> --qr") != NULL);
        fq_reset();
        ASSERT(fq_try(fq_spec("app.open"), open, 5, datadir, &run));
        ASSERT(run.handled);
        ASSERT_EQ(run.rc, (int)ZCL_COMMAND_EXIT_INVALID);
        ASSERT_EQ(g_fq.calls, 0);
        ASSERT(strstr(run.text, "z23 app open: --qr is for publish; try: "
                                "z23 app publish <copy> --qr") != NULL);
        PASS();
    } _test_next:;
    zcl_test_app_front_door_inner(NULL);
    if (datadir[0])
        (void)test_rm_rf_recursive(datadir);
    return failures;
}

int test_app_front_door_qr(void);
int test_app_front_door_qr(void)
{
    int failures = 0;
    failures += fq_get_uri();
    failures += fq_get_name();
    failures += fq_publish_qr();
    failures += fq_publish_qr_error();
    failures += fq_publish_no_qr();
    failures += fq_publish_plan_only();
    failures += fq_qr_refused();
    return failures;
}

#endif /* !_WIN32 */
