/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* purpose: Exercise native owner receive confirmation without executing shared code. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "test/test_core.h"
#include "command/native_app_receive_command.h"
#include "command/native_app_receive_copy.h"
#include "command/native_app_confirm.h"
#include "command/native_app_library_command.h"
#include "command/native_app_receive_preview.h"
#include "command/native_app_receive_flow.h"
#include "command/native_app_receive_job.h"
#include "command/native_app_host_browser.h"
#include "command/native_app_compose.h"
#include "command/app_copy_build.h"
#include "command/native_app_offer.h"
#include "controllers/rpc_client.h"
#include "command/app_selection.h"
#include "presentation/canvas.h"
#include "command/native_command.h"
#include "command/native_zcode_package_bundle.h"
#include "command/native_zcode_package_copy.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "crypto/sha256.h"
#include "config/command_catalog.h"
#include "config/boot_app_host.h"
#include "json/json.h"
#include "plugin/plugin_pack.h"
#include "plugin/plugin_dist.h"
#include "vcs/package_prepare.h"
#include "vcs/package_release.h"
#include "vcs/package_share.h"
#include "vcs/bundle_carry.h"
#include "vcs/package_store.h"
#include "vcs/vcs.h"
#include "util/file_tree_ops.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32) && defined(ZCL_TESTING)
#include <sys/stat.h>
#include <dirent.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <time.h>
#include "base/cleanse.h"
#include "platform/time_compat.h"
#include "slhdsa/slhdsa_kat.h"
#define ABC_PATH 900
struct abc_world { char root[512], src[600]; };
static bool abc_put(const char *dir, const char *rel, const char *text)
{
    char path[ABC_PATH];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, rel);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    size_t len = strlen(text);
    bool written = fwrite(text, 1, len, f) == len;
    return fclose(f) == 0 && written;
}

static const char k_makefile[] =
    "APP_CFLAGS = -std=c2x -O2 -Iinclude\n"
    ".PHONY: app print-app-closure\n"
    "print-app-closure:\n"
    "\t@printf '%s\\n' Makefile include/boost.h src/main.c\n"
    "app:\n"
    "\t@echo run >> $(APP_OUT)/../make-runs\n"
    "\tcc $(APP_CFLAGS) -MD -MF $(APP_OUT)/main.d -c src/main.c "
    "-o $(APP_OUT)/main.o\n"
    "\tcc -o $(APP_OUT)/app $(APP_OUT)/main.o\n";

static const char k_meta[] =
    "{\n  \"schema\": 1,\n  \"name\": \"stub/tinyapp\",\n"
    "  \"semver\": \"0.1.0\",\n  \"language\": \"c23\",\n"
    "  \"license\": \"Apache-2.0\",\n  \"include_dir\": \"include\",\n"
    "  \"source_dir\": \"src\",\n  \"dependencies\": []\n}\n";

static bool abc_license(const char *dir)
{
    char path[ABC_PATH];
    int n = snprintf(path, sizeof(path), "%s/LICENSE", dir);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    return zcl_tree_copy("apps/skycombat/LICENSE", path, 0, NULL, NULL).ok;
}

static const char k_main[] = "int main(void) { return 0; }\n";

static bool abc_stub_source(struct abc_world *w)
{
    static const char *const dirs[] = {"include", "src"};
    if (mkdir(w->src, 0700) != 0 || !abc_license(w->src)) return false;
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
        char dir[ABC_PATH];
        int n = snprintf(dir, sizeof(dir), "%s/%s", w->src, dirs[i]);
        if (n < 0 || (size_t)n >= sizeof(dir) || mkdir(dir, 0700) != 0) return false;
    }
    return abc_put(w->src, "zcode-package.json", k_meta) &&
           abc_put(w->src, "Makefile", k_makefile) &&
           abc_put(w->src, "include/boost.h", "#define BOOST 1\n") &&
           abc_put(w->src, "src/main.c", k_main);
}


struct receive_fixture {
    struct abc_world world;
    char datadir[900], destination[900], file[900], alternate[900], backup[900], key[900];
    char publisher[67], package[65], release[65], pq_signer[65];
    const char *release_namespace, *chain_id;
    const char *parent_release_hex; /* non-zero parent root, when set */
};
static bool rt_bundle(struct receive_fixture *f, const char *output, uint64_t sequence)
{
    struct vcs_package_prepare_options options = {
        .dir = f->world.src, .publisher_sequence = sequence,
        .reward_address = "", .chain_id = f->chain_id ? f->chain_id : "zclassic-main",
    };
    struct plugin_dist_published why;
    struct vcs_package_prepared prepared;
    vcs_package_prepared_init(&prepared);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    uint8_t tree[32];
    char detail[256] = {0};
    bool ok = plugin_dist_release_key_sign(f->key, NULL, options.publisher_pubkey, NULL, &why) == PLUGIN_DIST_OK &&
        vcs_package_prepare(&options, &prepared, detail, sizeof(detail)) == VCS_PACKAGE_PREPARE_OK;
    if (ok && f->release_namespace) {
        (void)snprintf(prepared.release.name, sizeof(prepared.release.name), "%s", f->release_namespace);
        ok = vcs_package_release_id(&prepared.release, prepared.signing_digest) == VCS_PACKAGE_RELEASE_OK;
    }
    if (ok && f->parent_release_hex) {
        prepared.release.has_parent = true;
        ok = zcl_hex_decode_lower(f->parent_release_hex,
                                  prepared.release.parent_root, 32) &&
             vcs_package_release_id(&prepared.release,
                                    prepared.signing_digest) == VCS_PACKAGE_RELEASE_OK;
    }
    ok = ok && plugin_dist_release_key_sign(f->key, prepared.signing_digest,
            options.publisher_pubkey, prepared.release.signature, &why) == PLUGIN_DIST_OK &&
        vcs_package_release_serialize(&prepared.release, &wire, &wire_len) == VCS_PACKAGE_RELEASE_OK &&
        vcs_tree_capture_path(f->world.src, tree) == VCS_OK;
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.receive.v1");
    const struct zcl_package_bundle_wires wires = {
        .release = wire, .release_len = wire_len,
        .manifest = prepared.manifest_wire, .manifest_len = prepared.manifest_wire_len,
        .recipe = prepared.recipe_wire, .recipe_len = prepared.recipe_wire_len,
    };
    if (ok) ok = zcl_package_bundle_write(output, f->world.src, tree, &wires, &reply);
    if (ok && sequence == 1) {
        zcl_hex_encode(prepared.release.publisher_pubkey, 33, f->publisher);
        zcl_hex_encode(prepared.package_root, 32, f->package);
        zcl_hex_encode(prepared.signing_digest, 32, f->release);
    }
    zcl_command_reply_free(&reply);
    free(wire);
    vcs_package_prepared_free(&prepared);
    return ok;
}
static bool rt_setup(struct receive_fixture *f)
{
    memset(f, 0, sizeof(*f));
    if (!test_mkdtemp(f->world.root, sizeof(f->world.root), "app_receive")) return false;
    (void)snprintf(f->world.src, sizeof(f->world.src), "%s/source", f->world.root);
    (void)snprintf(f->datadir, sizeof(f->datadir), "%s/bob-data", f->world.root);
    (void)snprintf(f->destination, sizeof(f->destination), "%s/bob-copy", f->world.root);
    (void)snprintf(f->file, sizeof(f->file), "%s/first.z23share", f->world.root);
    (void)snprintf(f->alternate, sizeof(f->alternate), "%s/second.z23share", f->world.root);
    (void)snprintf(f->backup, sizeof(f->backup), "%s/first.saved", f->world.root);
    (void)snprintf(f->key, sizeof(f->key), "%s/sender.key", f->world.root);
    char publisher[PLUGIN_HEX_PUBLIC_KEY + 1];
    return abc_stub_source(&f->world) && plugin_keygen(f->key, publisher) == PLUGIN_OK &&
        rt_bundle(f, f->file, 1) &&
        abc_put(f->world.src, "src/main.c", "int main(void) { return 1; }\n") &&
        rt_bundle(f, f->alternate, 2);
}
enum rt_decision { RT_CANCEL, RT_CLOSE, RT_EARLY, RT_HEADLESS, RT_PAINT_FAIL,
    RT_CANCEL_AFTER, RT_CLOSE_AFTER, RT_STALE, RT_CONFIRM, RT_DOWNGRADE };
struct rt_presenter {
    struct receive_fixture *fixture;
    enum rt_decision decision;
    bool observed, visited, swapped;
    bool early_guided;/* refused confirm redraws and jumps to the first unseen page */
};
static bool rt_absent(const struct receive_fixture *f);
static bool rt_action(const struct zcl_present_window_live_view_v1 *live,
    unsigned index, bool *close, bool *redraw)
{
    struct zcl_present_input_v1 input = {.key = ZCL_PRESENT_INPUT_TEXT, .character = '1' + index};
    uint32_t focus = UINT32_MAX, action = UINT32_MAX;
    if (!live->input(live->owner.context, &input, &focus, &action) || action != index) return false;
    struct zcl_present_window_event_v1 event = {.outcome = ZCL_PRESENT_WINDOW_ACTION, .action_index = action};
    live->owner.update(live->owner.context, &event, true, redraw, close);
    return true;
}
static bool rt_field(const struct zcl_present_model_v1 *m, const char *label, const char *expected)
{
    char actual[4400] = {0};
    size_t used = 0;
    bool found = false;
    for (uint32_t i = 0; i < m->item_count; ++i) {
        const char *text = m->items[i].value;
        if (!found) {
            if (strncmp(text, label, strlen(label))) continue;
            text += strlen(label); found = true;
        } else {
            if (strncmp(text, "  ", 2)) break;
            text += 2;
        }
        size_t len = strlen(text);
        if (len >= sizeof(actual) - used) return false;
        memcpy(actual + used, text, len + 1); used += len;
    }
    return found && !strcmp(actual, expected);
}
static bool rt_finish(struct rt_presenter *p, const struct zcl_present_window_live_view_v1 *live)
{
    bool close = false, redraw = false;
    if (p->decision == RT_STALE || p->decision == RT_DOWNGRADE) {
        if (rename(p->fixture->file, p->fixture->backup)) return false;
        p->swapped = true;
        if (rename(p->fixture->alternate, p->fixture->file)) return false;
    }
    if (!rt_action(live, 3, &close, &redraw) || !close) return false;
    if (p->decision == RT_CANCEL_AFTER) return rt_action(live, 0, &close, &redraw) && close;
    if (p->decision == RT_CLOSE_AFTER) {
        struct zcl_present_window_event_v1 event = {.outcome = ZCL_PRESENT_WINDOW_DISMISSED};
        live->owner.update(live->owner.context, &event, true, &redraw, &close);
    }
    return p->decision != RT_PAINT_FAIL;
}
static bool rt_copy_guidance(const struct zcl_present_model_v1 *m)
{
    const char *summary = "Review a new editable copy. Resume in My Apps > More options > Discover apps > Review received copies.";
    struct zcl_present_model_v1 old = *m;
    uint32_t before = 0, after = 0; char why[128];
    (void)snprintf(old.summary, sizeof(old.summary), "Review all pages. Nothing runs now.");
    return zcl_present_model_page_count_v1(&old, &before, why, sizeof(why)) &&
        zcl_present_model_page_count_v1(m, &after, why, sizeof(why)) && before == after &&
        !strcmp(m->summary, summary) &&
        zcl_present_canvas_text_width(summary, strlen(summary), 15u) <= 636u &&
        m->action_count == 4 && !strcmp(m->actions[0].id, "cancel") &&
        !strcmp(m->actions[1].id, "back") && !strcmp(m->actions[2].id, "next") &&
        !strcmp(m->actions[3].id, "receive") &&
        rt_field(m, "Permission: ", "Allow future requested builds and runs of this exact publisher and package. Receiving this copy runs nothing.");
}
static bool rt_signer_display(const struct zcl_present_model_v1 *m, const char *signer)
{
    if (!signer[0]) return true;
    for (uint32_t i = 0; i < m->item_count; ++i) {
        const char *line = m->items[i].value;
        if (zcl_present_canvas_text_width(line, strlen(line), 16u) > 636u) return false;
    }
    return rt_field(m, "SLH-DSA signer: ", signer) &&
        rt_field(m, "Trust: ", "Check the publisher, package root and SLH-DSA signer with the sender before confirming.");
}
static bool rt_observe(struct rt_presenter *p, const struct zcl_present_model_v1 *m,
    const struct zcl_present_window_pages_v1 *pages, uint32_t *count, char *why, size_t cap)
{
    return rt_copy_guidance(m) && pages && pages->page_count == 1 && pages->pages->pixels && !m->exact_root[0] &&
        zcl_present_model_page_count_v1(m, count, why, cap) && *count > 1 &&
        rt_field(m, "Publisher: ", p->fixture->publisher) &&
        rt_signer_display(m, p->fixture->pq_signer) &&
        rt_field(m, "Release: ", p->fixture->release) &&
        rt_field(m, "Package: ", p->fixture->package) &&
        rt_field(m, "Destination: ", p->fixture->destination) &&
        rt_field(m, "Parent release: ", "None (first release)") &&
        rt_field(m, "Changes: ", "No parent to compare");
}
/* real-clock: existing native commit is joined by its owner; this presenter
 * only polls its completion and never enters storage/JSON on the worker. */
static bool rt_progress_present(const struct zcl_present_model_v1 *m,
    const struct zcl_present_window_pages_v1 *pages, const struct zcl_present_window_live_view_v1 *live)
{
    if (strcmp(m->title, "Receiving your copy") || pages->page_count != 1 || !pages->pages[0].pixels) return false;
    int64_t end = platform_time_monotonic_ms() + 5000;
    do {
        bool redraw = false, close = false;
        live->owner.update(live->owner.context, NULL, false, &redraw, &close);
        if (close) return true;
        platform_sleep_ms(1); /* real-clock: poll actual native commit completion */
    } while (platform_time_monotonic_ms() < end);
    return false;
}
/* Press the confirm action on a multi-page consent: the refusal must guide
 * (redraw, first unseen page marked visited) and the remaining Next presses
 * start from the page the refusal landed on. */
static bool rt_page_through(struct rt_presenter *p,
    const struct zcl_present_window_live_view_v1 *live, uint32_t count)
{
    bool close = false, redraw = false;
    if (!rt_action(live, 3, &close, &redraw) || close) return false;
    if (p->decision == RT_EARLY) {
        const struct app_confirm *w = live->owner.context;
        p->early_guided = redraw && !w->confirmed &&
            w->page_index == 1 && (w->visited & 3u) == 3u;
        return true;
    }
    for (uint32_t i = 2; i < count; ++i)
        if (!rt_action(live, 2, &close, &redraw) || close || !redraw) return false;
    return true;
}
static bool rt_present(void *context, const struct zcl_present_model_v1 *m,
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    if (!strcmp(m->request_id, "receive-copy")) return rt_progress_present(m, pages, live);
    struct rt_presenter *p = context;
    uint32_t count = 0;
    p->observed = rt_observe(p, m, pages, &count, why, cap);
    if (!p->observed || !rt_absent(p->fixture) || p->decision == RT_HEADLESS) return false;
    bool close = false, redraw = false;
    if (p->decision == RT_CANCEL) return rt_action(live, 0, &close, &redraw) && close;
    if (p->decision == RT_CLOSE) {
        struct zcl_present_window_event_v1 event = {.outcome = ZCL_PRESENT_WINDOW_DISMISSED};
        live->owner.update(live->owner.context, &event, true, &redraw, &close);
        return close;
    }
    if (!rt_page_through(p, live, count)) return false;
    if (p->decision == RT_EARLY) return p->early_guided;
    p->visited = true;
    return rt_finish(p, live);
}
static bool rt_input(struct json_value *input, const struct receive_fixture *f)
{
    json_init(input); json_set_object(input);
    return json_push_kv_str(input, "file", f->file) &&
        json_push_kv_str(input, "datadir", f->datadir) &&
        json_push_kv_str(input, "destination", f->destination) &&
        json_push_kv_int(input, "day", 20400);
}
static bool rt_absent(const struct receive_fixture *f)
{
    struct stat st;
    return lstat(f->destination, &st) != 0 && errno == ENOENT &&
        lstat(f->datadir, &st) != 0 && errno == ENOENT;
}
static bool rt_failed_with(const struct zcl_command_reply *reply, const char *code)
{
    return reply->status != ZCL_COMMAND_STATUS_PASSED && !strcmp(reply->error.code, code);
}
static bool rt_seal_matches(const struct json_value *data, const char *expected)
{
    const struct json_value *sealed = json_get(data, "pq_verified");
    const struct json_value *executed = json_get(data, "executed");
    const struct json_value *signer = json_get(data, "pq_signer_fingerprint");
    if (!sealed || sealed->type != JSON_BOOL || !executed || executed->type != JSON_BOOL ||
        json_get_bool(executed)) return false;
    if (!expected[0]) return !json_get_bool(sealed) && !signer;
    return json_get_bool(sealed) && signer && signer->type == JSON_STR &&
        !strcmp(json_get_str(signer), expected);
}
static bool rt_expected_reply(const struct rt_presenter *p, const struct zcl_command_reply *reply)
{
    if (p->decision == RT_HEADLESS || p->decision == RT_PAINT_FAIL)
        return rt_failed_with(reply, "CONFIRMATION_UNAVAILABLE");
    if (p->decision == RT_STALE) return rt_failed_with(reply, "PLAN_MISMATCH");
    if (p->decision == RT_DOWNGRADE) return rt_failed_with(reply, "BUNDLE_REFUSED");
    if (p->decision == RT_CONFIRM)
        return p->visited && reply->status == ZCL_COMMAND_STATUS_PASSED && reply->error.mutated &&
            rt_seal_matches(&reply->data, p->fixture->pq_signer);
    const char *status = json_get_str(json_get(&reply->data, "status"));
    return reply->status == ZCL_COMMAND_STATUS_PASSED && status && !strcmp(status, "canceled");
}
static bool rt_attempt(struct receive_fixture *f, enum rt_decision decision)
{
    struct json_value input;
    json_init(&input);
    if (!rt_input(&input, f)) { json_free(&input); return false; }
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    struct rt_presenter p = {.fixture = f, .decision = decision};
    zcl_test_app_receive_run(&request, &reply, rt_present, &p);
    bool ok = p.observed && rt_expected_reply(&p, &reply);
    if (decision == RT_EARLY) ok = ok && p.early_guided;
    if (decision != RT_CONFIRM) ok = ok && !reply.error.mutated && rt_absent(f);
    if (p.swapped) {
        if (rename(f->file, f->alternate) || rename(f->backup, f->file)) ok = false;
    }
    zcl_command_reply_free(&reply); json_free(&input);
    return ok;
}
static bool rt_expected_identity(struct receive_fixture *f, unsigned mismatch)
{
    struct app_receive_identity expected;
    if (!zcl_hex_decode_lower(f->release, expected.release_id, sizeof(expected.release_id)) ||
        !zcl_hex_decode_lower(f->package, expected.package_root, sizeof(expected.package_root)) ||
        !zcl_hex_decode_lower(f->publisher, expected.publisher, sizeof(expected.publisher))) return false;
    if (mismatch == 1) expected.release_id[0] ^= 1;
    if (mismatch == 2) expected.package_root[0] ^= 1;
    if (mismatch == 3) expected.publisher[0] ^= 1;
    struct json_value input; json_init(&input);
    if (!rt_input(&input, f)) { json_free(&input); return false; }
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    struct rt_presenter p = {.fixture = f, .decision = RT_CANCEL};
    zcl_test_app_receive_expected(&request, &reply, &expected, rt_present, &p);
    bool ok = !reply.error.mutated && rt_absent(f) &&
        (mismatch ? !p.observed && rt_failed_with(&reply, "RECEIVE_IDENTITY_MISMATCH") :
                    p.observed && rt_expected_reply(&p, &reply));
    zcl_command_reply_free(&reply); json_free(&input); return ok;
}
static bool rt_received_trust(const struct receive_fixture *f, const struct zcl_package_copy *copy)
{
    struct zcl_package_receive_trust trust;
    uint8_t root[32], publisher[33];
    return zcl_hex_decode_lower(f->release, root, 32) &&
        !memcmp(copy->parent_release, root, 32) &&
        zcl_package_receive_trust_read(f->datadir, copy->fork_version, root, &trust) &&
        zcl_hex_decode_lower(f->publisher, publisher, 33) && !memcmp(trust.publisher, publisher, 33) &&
        zcl_hex_decode_lower(f->package, root, 32) && !memcmp(trust.package_root, root, 32);
}
static bool rt_received_source(const struct receive_fixture *f, bool ok)
{
    char path[1000], bytes[128];
    int n = snprintf(path, sizeof(path), "%s/src/main.c", f->destination);
    FILE *file = n > 0 && (size_t)n < sizeof(path) ? fopen(path, "rb") : NULL;
    size_t got = file ? fread(bytes, 1, sizeof(bytes), file) : 0;
    ok = ok && file && !ferror(file) && got == strlen(k_main) && !memcmp(bytes, k_main, got);
    if (file && fclose(file)) ok = false;
    return ok;
}
static bool rt_received(const struct receive_fixture *f)
{
    struct zcl_package_copy copy;
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.receive.v1");
    bool opened = zcl_package_copy_open_selected_as(f->destination, ZCL_PACKAGE_COPY_READ,
        &copy, &reply, "test", NULL);
    bool ok = opened && rt_received_trust(f, &copy);
    if (opened) zcl_package_copy_close(&copy);
    ok = rt_received_source(f, ok);
    zcl_command_reply_free(&reply);
    return ok;
}

static bool rr_verify(const char *path, const struct receive_fixture *f,
                      const uint8_t tree[32], uint8_t carrier[32], uint8_t sha[32])
{
    size_t len = 0; uint8_t *bytes = zcl_native_source_bundle_read(path, &len);
    struct vcs_package_share share = {0}; const char *why = NULL;
    uint8_t publisher[33], package[32], release[32];
    bool ok = bytes && zcl_hex_decode_lower(f->publisher, publisher, 33) &&
        zcl_hex_decode_lower(f->package, package, 32) && zcl_hex_decode_lower(f->release, release, 32) &&
        vcs_package_share_load(&share, bytes, len, &why) && vcs_package_share_check_source(&share, &why) &&
        !memcmp(share.release.publisher_pubkey, publisher, 33) && !memcmp(share.release.package_root, package, 32) &&
        !memcmp(share.release_id, release, 32) && !memcmp(share.tree, tree, 32) &&
        vcs_bundle_root_of(bytes, len, carrier) == VCS_BUNDLE_OK;
    if (ok) { struct sha256_ctx hash; sha256_init(&hash); sha256_write(&hash, bytes, len); sha256_finalize(&hash, sha); }
    vcs_package_share_cleanup(&share); free(bytes); return ok;
}
/* Derive the edited tree's real package root; it must not replace the
 * received parent package when offering the original. */
static bool rr_edited_package(const struct receive_fixture *f, uint8_t root[32])
{
    struct vcs_package_prepare_options options = {
        .dir = f->destination, .publisher_sequence = 1,
        .reward_address = "", .chain_id = "zclassic-main",
    };
    struct vcs_package_prepared prepared; vcs_package_prepared_init(&prepared);
    char why[256] = {0}; uint8_t original[32];
    bool ok = zcl_hex_decode_lower(f->publisher, options.publisher_pubkey, 33) &&
        zcl_hex_decode_lower(f->package, original, 32) &&
        vcs_package_prepare(&options, &prepared, why, sizeof(why)) == VCS_PACKAGE_PREPARE_OK &&
        memcmp(prepared.package_root, original, 32);
    if (ok) memcpy(root, prepared.package_root, 32);
    vcs_package_prepared_free(&prepared); return ok;
}
static bool rr_reconstruct(const struct receive_fixture *f, const char *path,
                           uint8_t carrier[32], uint8_t sha[32])
{
    struct zcl_package_copy copy = {0}; struct app_selection selection = {0};
    struct app_received_original original = {0}; uint8_t tree[32];
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.test.reconstruct.v1");
    bool opened = zcl_package_copy_open_as(f->destination, ZCL_PACKAGE_COPY_READ, &copy, &reply, "test");
    bool ok = opened && strlen(f->destination) < sizeof(selection.copy) && strlen(f->datadir) < sizeof(selection.datadir) &&
        rr_edited_package(f, selection.package);
    if (ok) {
        (void)snprintf(selection.copy, sizeof(selection.copy), "%s", f->destination);
        (void)snprintf(selection.datadir, sizeof(selection.datadir), "%s", f->datadir);
        memcpy(selection.fork, copy.fork_version, 32); memcpy(selection.parent, copy.parent_release, 32);
        memcpy(selection.version, copy.head_version, 32); memcpy(tree, copy.fork_tree, 32);
    }
    if (opened) zcl_package_copy_close(&copy);
    if (ok) ok = app_received_original_stage(&selection, path, &original, &reply) &&
        rr_verify(path, f, tree, carrier, sha) && !memcmp(carrier, original.carrier, 32) &&
        !memcmp(sha, original.sha256, 32);
    zcl_command_reply_free(&reply); return ok;
}
static bool rr_edit_saved(struct receive_fixture *f)
{
    struct zcl_package_copy copy = {0}; struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.reconstruct.v1");
    bool opened = zcl_package_copy_open_as(f->destination, ZCL_PACKAGE_COPY_CHECKED, &copy, &reply, "test");
    uint8_t version[32]; struct vcs_snapshot_meta meta = {.phase = ZCL_PACKAGE_COPY_SAVE_PHASE};
    bool ok = opened && abc_put(f->destination, "src/main.c", "int main(void) { return 7; }\n") &&
        vcs_snapshot(copy.repo, &meta, version) == VCS_OK && memcmp(version, copy.fork_version, 32);
    if (opened) zcl_package_copy_close(&copy);
    zcl_command_reply_free(&reply); return ok;
}
static bool rr_recipe_path(const struct receive_fixture *f, char *path, size_t cap)
{
    uint8_t release_id[32], id[32]; struct vcs_package_release release;
    if (!zcl_hex_decode_lower(f->release, release_id, 32) ||
        zcl_package_copy_find_release(f->datadir, release_id, &release, id) != ZCL_PACKAGE_COPY_FOUND) return false;
    char hex[65]; zcl_hex_encode(release.recipe_root, 32, hex);
    int n = snprintf(path, cap, "%s/zcode/recipes/%s", f->datadir, hex);
    return n > 0 && (size_t)n < cap;
}
static bool rr_head_differs(const struct receive_fixture *f)
{
    struct zcl_package_copy copy = {0}; struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.reconstruct.v1");
    bool opened = zcl_package_copy_open_as(f->destination, ZCL_PACKAGE_COPY_READ, &copy, &reply, "test");
    bool ok = opened && memcmp(copy.head_tree, copy.fork_tree, 32);
    if (opened) zcl_package_copy_close(&copy);
    zcl_command_reply_free(&reply); return ok;
}
static bool rr_host_verify(const struct receive_fixture *f, const char *path,
                           const uint8_t carrier[32], const uint8_t sha[32])
{
    size_t len = 0; uint8_t *bytes = zcl_native_source_bundle_read(path, &len), actual[32];
    struct vcs_package_store *store = vcs_package_store_open(f->datadir, VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
    struct zcl_app_offer offer = {0}; uint64_t generation = 0;
    (void)snprintf(offer.name, sizeof(offer.name), "%s", "stub/tinyapp");
    (void)snprintf(offer.root, sizeof(offer.root), "%s", f->package);
    (void)snprintf(offer.publisher, sizeof(offer.publisher), "%s", f->publisher);
    (void)snprintf(offer.onion, sizeof(offer.onion), "%s", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:29135");
    zcl_hex_encode(carrier, 32, offer.carrier); zcl_hex_encode(sha, 32, offer.sha256); offer.size = len;
    bool ok = bytes && store && vcs_bundle_put_to_no_evict(store, bytes, len, actual) == VCS_BUNDLE_OK &&
        !memcmp(actual, carrier, 32) && !boot_app_host_verify_carrier(store, &offer, &generation) &&
        vcs_package_store_pin(store, carrier, true) == VCS_PACKAGE_STORE_OK &&
        boot_app_host_verify_carrier(store, &offer, &generation) && generation > 0;
    if (store && vcs_package_store_pin(store, carrier, false) != VCS_PACKAGE_STORE_OK) ok = false;
    if (store) vcs_package_store_close(store);
    free(bytes); return ok;
}
struct rr_ui { bool seen, file_seen, reached; };
static bool rr_library_present(void *context, const struct zcl_present_model_v1 *model,
    const char *copy, struct zcl_present_window_event_v1 *event, char *why, size_t cap)
{
    (void)copy; (void)why; (void)cap; struct rr_ui *state = context;
    if (!strcmp(model->request_id, "library-more-share-options")) {
        state->reached = true;
        for (uint32_t i = 0; i < model->action_count; ++i)
            if (!strcmp(model->actions[i].id, "share-original")) state->seen = true;
            else if (!strcmp(model->actions[i].id, "save-original")) state->file_seen = true;
        if (!state->seen) {
            printf("share-original missing from %s:", model->request_id);
            for (uint32_t i = 0; i < model->action_count; ++i) printf(" %s", model->actions[i].id);
            putchar('\n');
        }
        return false; /* stop the fixture before any owner action */
    }
    const char *wanted = !strcmp(model->request_id, "library-home") ? "myapps" :
        !strcmp(model->request_id, "library-share-options") ? "more-sharing" : "choose";
    for (uint32_t i = 0; i < model->action_count; ++i)
        if (!strcmp(model->actions[i].id, "share")) wanted = "share";
    event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
    event->outcome = ZCL_PRESENT_WINDOW_ACTION;
    for (uint32_t i = 0; i < model->action_count; ++i)
        if (!strcmp(model->actions[i].id, wanted)) { event->action_index = i; return true; }
    return false;
}
static bool rr_library_setup(struct receive_fixture *f, struct app_launch_env *env,
                             struct app_selection *saved)
{
    struct app_selection selection = {0};
    int n = snprintf(env->state_dir, sizeof(env->state_dir), "%s/app-state", f->world.root);
    if (n <= 0 || (size_t)n >= sizeof(env->state_dir) || mkdir(env->state_dir, 0700)) return false;
    char copy_path[PATH_MAX], data_path[PATH_MAX];
    if (!realpath(f->destination, copy_path) || !realpath(f->datadir, data_path) ||
        strlen(copy_path) >= sizeof(selection.copy) || strlen(data_path) >= sizeof(selection.datadir)) return false;
    memcpy(selection.copy, copy_path, strlen(copy_path) + 1);
    memcpy(selection.datadir, data_path, strlen(data_path) + 1);
    (void)snprintf(selection.app, sizeof(selection.app), "%s", "kept:received-fixture");
    struct zcl_package_copy copy = {0}; struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.library.v1");
    bool opened = zcl_package_copy_open_as(selection.copy, ZCL_PACKAGE_COPY_READ, &copy, &reply, "test");
    if (opened) {
        memcpy(selection.fork, copy.fork_version, 32); memcpy(selection.parent, copy.parent_release, 32);
        memcpy(selection.version, copy.head_version, 32); zcl_package_copy_close(&copy);
    }
    bool ok = opened && rr_edited_package(f, selection.package);
    memset(selection.env, 1, 32); memset(selection.dependencies, 2, 32);
    memset(selection.record, 3, 32); memset(selection.image, 4, 32);
    ok = ok && app_selection_save(env->state_dir, 0, &selection, saved) == APP_SELECTION_OK;
    zcl_command_reply_free(&reply); return ok;
}
static unsigned rr_mode;
static bool rr_cancel_case(const struct app_selection *selection);
static bool rr_library_route(const struct app_launch_env *env, const struct app_selection *saved, unsigned mode);
static bool rr_null_presenter_case(const struct app_selection *selection);
static bool rr_file_cases(struct receive_fixture *f, const struct app_selection *selection);
static bool rr_file_route(struct receive_fixture *f, const struct app_launch_env *env, const struct app_selection *saved);
static bool rr_library_has_original(struct receive_fixture *f, bool *reached)
{
    *reached = false;
    struct app_launch_env env = {0}; struct app_selection saved;
    bool ok = rr_library_setup(f, &env, &saved);
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.library.v1");
    struct rr_ui state = {0};
    if (ok) zcl_test_app_library_run(&env, &reply, rr_library_present, &state);
    *reached = state.reached;
    if (!state.reached) printf("share-original menu not reached: setup=%d code=%s\n", ok, reply.error.code);
    zcl_command_reply_free(&reply);
    ok = ok && state.seen && state.file_seen && rr_library_route(&env, &saved, 0);
    for (rr_mode = 0; ok && rr_mode < 5; ++rr_mode) ok = rr_cancel_case(&saved);
    ok = ok && rr_file_cases(f, &saved);
    ok = ok && rr_file_route(f, &env, &saved);
    ok = ok && rr_null_presenter_case(&saved);
    ok = ok && rr_library_route(&env, &saved, 7);
    ok = ok && rr_library_route(&env, &saved, 6);
    return ok && state.seen;
}
/* Exercise the registered leaf with a deterministic node response.  No node
 * identity, carrier store or network is changed by this presenter control. */
static unsigned rr_plans, rr_pins, rr_commits;
#define RR_HOST "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
static char *rr_host_commit(const char *offer)
{
    ++rr_commits; struct zcl_app_offer parsed = {0}; char wire[400];
    bool ok = rr_mode == 3 && zcl_app_offer_parse(offer, strlen(offer), &parsed);
    int n = ok ? snprintf(wire, sizeof(wire), "{\"ok\":true,\"host\":\"%s\",\"carrier\":\"%s\",\"generation\":1,\"enabled\":true,\"due_at\":1,\"pending\":true,\"executed\":true}", RR_HOST, parsed.carrier) : -1;
    return n > 0 && (size_t)n < sizeof(wire) ? strdup(wire) : NULL;
}
static char *rr_host_rpc(const char *method, const char *params)
{
    if (strcmp(method, "fleet_board")) return NULL;
    struct json_value request; json_init(&request);
    if (!json_read(&request, params, strlen(params))) { json_free(&request); return NULL; }
    const struct json_value *input = json_at(&request, 0);
    const char *op = json_get_str(json_get(input, "op"));
    const char *offer = json_get_str(json_get(input, "offer"));
    const char *release = json_get_str(json_get(input, "release_id"));
    const char *datadir = json_get_str(json_get(input, "datadir"));
    if (strcmp(op, "app_host_local")) {
        json_free(&request); return NULL;
    }
    if (rr_mode == 5) { ++rr_plans; json_free(&request); return NULL; }
    if (json_get_bool(json_get(input, "confirm"))) {
        char *result = rr_host_commit(offer); json_free(&request); return result;
    }
    bool enabled = rr_mode == 4 && rr_plans == 0;
    const char *identity = rr_mode == 4 ? RR_HOST : "absent";
    const char *generation = rr_mode == 4 ? (enabled ? "7" : "8") : "0";
    const char *parts[] = {offer, release, datadir, identity, generation, enabled ? "enabled" : "disabled"};
    uint8_t digest[32]; char plan[65], wire[256];
    zcl_app_plan_id("zcl.app_host.local.v1", parts, 6, digest); zcl_hex_encode(digest, 32, plan);
    int n = snprintf(wire, sizeof(wire), "{\"ok\":true,\"plan_id\":\"%s\",\"identity\":\"%s\",\"generation\":%s,\"already_enabled\":%s,\"executed\":false}", plan, identity, generation, enabled ? "true" : "false");
    ++rr_plans; json_free(&request);
    return n > 0 && (size_t)n < sizeof(wire) ? strdup(wire) : NULL;
}
static bool rr_no_pin(const char *path, const struct json_value *input, struct zcl_command_reply *reply)
{
    ++rr_pins; zcl_command_reply_init(reply, "zcl.test.pin.v1");
    if (strcmp(path, ZCL_APP_OFFER_BUNDLE_OFFER)) return false;
    size_t size = 0; uint8_t *bytes = zcl_native_source_bundle_read(json_get_str(json_get(input, "file")), &size);
    uint8_t root[32], digest[32]; char root_hex[65], sha_hex[65];
    bool ok = bytes && vcs_bundle_root_of(bytes, size, root) == VCS_BUNDLE_OK;
    if (ok) { struct sha256_ctx sha; sha256_init(&sha); sha256_write(&sha, bytes, size); sha256_finalize(&sha, digest); }
    if (ok) { zcl_hex_encode(root, 32, root_hex); zcl_hex_encode(digest, 32, sha_hex); }
    free(bytes);
    return ok && json_push_kv_str(&reply->data, "root", root_hex) &&
        json_push_kv_str(&reply->data, "sha256", sha_hex) && json_push_kv_int(&reply->data, "size", (int64_t)size);
}
static bool rr_selection_current(void *context, struct zcl_command_reply *reply)
{ (void)context; (void)reply; return rr_mode != 2; }
static bool rr_cancel_original(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages, const struct zcl_present_window_live_view_v1 *live,
    char *why, size_t cap)
{
    (void)pages; (void)why; (void)cap;
    bool *seen = context;
    bool result = !strcmp(model->request_id, "library-host-original-result");
    if (!result && strcmp(model->request_id, "library-host-original")) return false;
    *seen = true; bool redraw = false, close = false;
    struct zcl_present_window_event_v1 event = {.outcome = ZCL_PRESENT_WINDOW_ACTION, .action_index = 2};
    uint32_t count = 0;
    if (rr_mode && !zcl_present_model_page_count_v1(model, &count, why, cap)) return false;
    for (uint32_t i = 1; rr_mode && i < count; ++i) {
        live->owner.update(live->owner.context, &event, false, &redraw, &close);
        if (close) return false;
    }
    event.action_index = rr_mode ? 3 : 0;
    live->owner.update(live->owner.context, &event, false, &redraw, &close); return close;
}
static bool rr_case_early(bool ok, bool mutated)
{
    if (rr_mode == 0) return ok && rr_plans == 1 && rr_pins == 0 && rr_commits == 0 && !mutated;
    if (rr_mode == 1) return !ok && rr_plans == 1 && rr_pins == 1 && rr_commits == 1 && mutated;
    return !ok && rr_plans == 1 && rr_pins == 0 && rr_commits == 0 && !mutated;
}
static bool rr_case_counts(bool ok, bool mutated)
{
    if (rr_mode < 3) return rr_case_early(ok, mutated);
    if (rr_mode == 3) return ok && rr_plans == 1 && rr_pins == 1 && rr_commits == 1 && mutated;
    return !ok && rr_plans == 2 && rr_pins == 0 && rr_commits == 0 && !mutated;
}
static bool rr_cancel_case(const struct app_selection *selection)
{
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.test.original-host.v1");
    bool seen = false, canceled = false; rr_plans = rr_pins = rr_commits = 0;
    node_rpc_client_set_test_hook(rr_host_rpc); zcl_app_offer_set_call(rr_no_pin);
    bool ok = app_host_original_run(selection, rr_selection_current, NULL, rr_cancel_original, &seen, &canceled, &reply);
    zcl_app_offer_set_call(NULL); node_rpc_client_set_test_hook(NULL);
    ok = seen && canceled == (rr_mode == 0) && rr_case_counts(ok, reply.error.mutated);
    zcl_command_reply_free(&reply); return ok;
}
static bool rr_null_presenter_case(const struct app_selection *selection)
{
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.test.original-host.v1");
    bool canceled = false; rr_mode = 5; rr_plans = rr_pins = rr_commits = 0;
    node_rpc_client_set_test_hook(rr_host_rpc); zcl_app_offer_set_call(rr_no_pin);
    bool ok = app_host_original_run(selection, rr_selection_current, NULL, NULL, NULL, &canceled, &reply);
    zcl_app_offer_set_call(NULL); node_rpc_client_set_test_hook(NULL);
    ok = !ok && !canceled && rr_plans == 1 && rr_pins == 0 && rr_commits == 0 && !reply.error.mutated;
    zcl_command_reply_free(&reply); return ok;
}
struct rr_route { struct rr_ui ui; bool confirmed, fail_notice; const struct app_launch_env *env; const struct app_selection *saved; struct receive_fixture *fixture; const char *expected_path; };
static bool rr_tamper_stage(const char *datadir)
{
    DIR *dir = opendir(datadir); if (!dir) return false;
    char path[PATH_MAX] = {0}; unsigned matches = 0; struct dirent *entry;
    while ((entry = readdir(dir))) if (!strncmp(entry->d_name, ".app-get-", 9)) {
        int n = snprintf(path, sizeof(path), "%s/%s/offer.z23share", datadir, entry->d_name);
        if (n <= 0 || (size_t)n >= sizeof(path)) { closedir(dir); return false; }
        ++matches;
    }
    if (closedir(dir) || matches != 1) { printf("tamper stage matches=%u\n", matches); return false; }
    if (chmod(path, 0600)) return false; /* fixture owns this private staged file */
    FILE *file = fopen(path, "r+b"); if (!file) { printf("tamper open errno=%d\n", errno); return false; }
    int byte = fgetc(file); bool ok = byte != EOF && fseek(file, 0, SEEK_SET) == 0 && fputc(byte ^ 1, file) != EOF;
    return fclose(file) == 0 && ok;
}
struct rr_file_presenter { struct receive_fixture *fixture; const struct app_selection *selection; bool shown; };
static bool rr_file_present(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages, const struct zcl_present_window_live_view_v1 *live,
    char *why, size_t cap)
{
    (void)pages; struct rr_file_presenter *p = context;
    p->shown = !strcmp(model->request_id, "library-original-file") &&
        rt_field(model, "Original publisher: ", p->fixture->publisher) &&
        rt_field(model, "Original release: ", p->fixture->release) &&
        rt_field(model, "Original package: ", p->fixture->package);
    if (!p->shown || (rr_mode == 4 && !rr_tamper_stage(p->selection->datadir))) return false;
    bool redraw = false, close = false; uint32_t count = 0;
    if (!zcl_present_model_page_count_v1(model, &count, why, cap)) return false;
    struct zcl_present_window_event_v1 e = {.outcome = ZCL_PRESENT_WINDOW_ACTION, .action_index = 2};
    for (uint32_t i = 1; i < count; ++i) {
        live->owner.update(live->owner.context, &e, false, &redraw, &close);
        if (close) return false;
    }
    e.action_index = rr_mode == 0 ? 0 : 3;
    live->owner.update(live->owner.context, &e, false, &redraw, &close); return close;
}
static bool rr_file_verify(struct receive_fixture *f, const char *path, const struct zcl_command_reply *reply)
{
    struct zcl_package_copy copy = {0}; struct zcl_command_reply inspect;
    zcl_command_reply_init(&inspect, "zcl.test.original-file.inspect.v1");
    bool opened = zcl_package_copy_open_as(f->destination, ZCL_PACKAGE_COPY_READ, &copy, &inspect, "test");
    uint8_t carrier[32], sha[32]; char carrier_hex[65], sha_hex[65];
    bool ok = opened && rr_verify(path, f, copy.fork_tree, carrier, sha);
    if (opened) zcl_package_copy_close(&copy);
    if (ok) { zcl_hex_encode(carrier, 32, carrier_hex); zcl_hex_encode(sha, 32, sha_hex);
        const char *got_carrier = zcl_package_copy_str(&reply->data, "carrier"), *got_sha = zcl_package_copy_str(&reply->data, "sha256");
        ok = got_carrier && got_sha && !strcmp(got_carrier, carrier_hex) && !strcmp(got_sha, sha_hex); }
    zcl_command_reply_free(&inspect); return ok;
}
static bool rr_file_collision(const char *path, bool create)
{
    if (create) { FILE *file = fopen(path, "wb"); if (!file) return false;
        bool ok = fputs("existing", file) >= 0; return fclose(file) == 0 && ok; }
    char buf[16] = {0}; FILE *file = fopen(path, "rb");
    bool ok = file && fread(buf, 1, 8, file) == 8 && !memcmp(buf, "existing", 8);
    if (file) fclose(file);
    return ok;
}
static bool rr_file_outcome(unsigned mode, const char *path, bool result, bool canceled,
    const struct zcl_command_reply *reply)
{
    if (mode == 0) return result && canceled && !reply->error.mutated && access(path, F_OK) != 0;
    if (mode == 1) return result && !canceled && reply->error.mutated;
    if (result || canceled || reply->error.mutated) return false;
    if (mode == 3) return !strcmp(reply->error.code, "OUTPUT_EXISTS") && rr_file_collision(path, false);
    const char *code = mode == 5 ? "OUTPUT_UNAVAILABLE" : "ORIGINAL_CHANGED";
    return !strcmp(reply->error.code, code) && access(path, F_OK) != 0;
}
static bool rr_file_path(struct receive_fixture *f, unsigned mode, char *path, size_t cap)
{
    char parent[1100], home[1100];
    if (mode == 5) {
        int p = snprintf(parent, sizeof(parent), "%s/unsafe-parent", f->world.root);
        int h = snprintf(home, sizeof(home), "%s/home", parent);
        if (p <= 0 || (size_t)p >= sizeof(parent) || h <= 0 || (size_t)h >= sizeof(home) ||
            mkdir(parent, 0700) || chmod(parent, 0775) || mkdir(home, 0700)) return false;
    }
    int n = mode == 5 ? snprintf(path, cap, "%s/original.z23share", home) :
        snprintf(path, cap, "%s/original-%u.z23share", f->world.root, mode);
    return n > 0 && (size_t)n < cap && (mode != 3 || rr_file_collision(path, true));
}
static bool rr_file_case(struct receive_fixture *f, const struct app_selection *selection, unsigned mode)
{
    char path[1100];
    if (!rr_file_path(f, mode, path, sizeof(path))) return false;
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.test.original-file.v1");
    struct rr_file_presenter p = {.fixture = f, .selection = selection}; bool canceled = false;
    rr_mode = mode;
    bool result = app_original_file_run(selection, path, rr_selection_current, NULL, rr_file_present, &p, &canceled, &reply);
    bool ok = (mode == 5 ? !p.shown && strstr(reply.error.next_action, "private folder") : p.shown) &&
        rr_file_outcome(mode, path, result, canceled, &reply);
    if (!ok) printf("original file mode=%u shown=%d result=%d canceled=%d code=%s action=%s\n",
                    mode, p.shown, result, canceled, reply.error.code, reply.error.next_action);
    if (mode == 1 && ok) ok = rr_file_verify(f, path, &reply);
    zcl_command_reply_free(&reply); return ok;
}
static bool rr_file_missing_original(struct receive_fixture *f, const struct app_selection *selection)
{
    char recipe[1100], saved[1120], output[1100];
    if (!rr_recipe_path(f, recipe, sizeof(recipe))) return false;
    int n = snprintf(saved, sizeof(saved), "%s.saved", recipe);
    int m = snprintf(output, sizeof(output), "%s/missing-original.z23share", f->world.root);
    if (n <= 0 || (size_t)n >= sizeof(saved) || m <= 0 || (size_t)m >= sizeof(output) || rename(recipe, saved)) return false;
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.test.original-file.v1");
    struct rr_file_presenter p = {.fixture = f, .selection = selection}; bool canceled = false;
    bool result = app_original_file_run(selection, output, rr_selection_current, NULL, rr_file_present, &p, &canceled, &reply);
    bool restored = rename(saved, recipe) == 0;
    bool ok = restored && !result && !p.shown && !canceled && !reply.error.mutated &&
        !strcmp(reply.error.code, "ORIGINAL_UNAVAILABLE") && strstr(reply.error.next_action, "trusted sender") &&
        access(output, F_OK) != 0;
    zcl_command_reply_free(&reply); return ok;
}
static bool rr_file_cases(struct receive_fixture *f, const struct app_selection *selection)
{
    for (unsigned i = 0; i < 6; ++i) if (!rr_file_case(f, selection, i)) return false;
    return rr_file_missing_original(f, selection);
}
static bool rr_route_present(void *context, const struct zcl_present_model_v1 *model,
    const char *copy, struct zcl_present_window_event_v1 *event, char *why, size_t cap)
{
    struct rr_route *route = context;
    if (strcmp(model->request_id, "library-more-share-options"))
        return rr_library_present(&route->ui, model, copy, event, why, cap);
    event->struct_size = sizeof(*event); event->abi_version = ZCL_PRESENT_ABI_V1;
    if (route->confirmed) { event->outcome = ZCL_PRESENT_WINDOW_DISMISSED; return true; }
    event->outcome = ZCL_PRESENT_WINDOW_ACTION;
    for (uint32_t i = 0; i < model->action_count; ++i)
        if (!strcmp(model->actions[i].id, rr_mode == 8 ? "save-original" : "share-original")) { event->action_index = i; return true; }
    return false;
}
static bool rr_expected_path(const struct zcl_present_model_v1 *model, const char *path)
{
    if (!path) return true;
    struct zcl_present_model_v1 expected;
    zcl_present_model_init_v1(&expected, ZCL_PRESENT_MODEL_STATUS_CARD);
    if (!app_confirm_path(&expected, "Save to: ", path)) return false;
    unsigned start = 0;
    while (start < model->item_count && strncmp(model->items[start].value, "Save to: ", 9)) ++start;
    if (start + expected.item_count > model->item_count) return false;
    for (uint32_t i = 0; i < expected.item_count; ++i)
        if (strcmp(model->items[start + i].value, expected.items[i].value)) return false;
    return true;
}
static bool rr_route_confirm(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages, const struct zcl_present_window_live_view_v1 *live,
    char *why, size_t cap)
{
    struct rr_route *route = context;
    if (rr_mode == 8 && !strcmp(model->request_id, "library-original-file")) {
        if (!rr_expected_path(model, route->expected_path)) return false;
        struct rr_file_presenter p = {.fixture = route->fixture, .selection = route->saved};
        bool ok = rr_file_present(&p, model, pages, live, why, cap);
        route->confirmed = p.shown; return ok;
    }
    if (rr_mode == 8 && !strcmp(model->request_id, "library-share-result")) {
        if (route->fail_notice) return false;
        bool redraw = false, close = false;
        struct zcl_present_window_event_v1 e = {.outcome = ZCL_PRESENT_WINDOW_ACTION, .action_index = 0};
        live->owner.update(live->owner.context, &e, false, &redraw, &close); return close;
    }
    if (rr_mode == 7 && !rr_tamper_stage(route->saved->datadir)) return false;
    if (rr_mode == 6) {
        struct app_selection changed = *route->saved, written;
        changed.image[0] ^= 1;
        if (app_selection_save(route->env->state_dir, route->saved->revision, &changed, &written) != APP_SELECTION_OK)
            return false;
    }
    return rr_cancel_original(&route->confirmed, model, pages, live, why, cap);
}
static bool rr_file_route_home(const char *home, bool unsafe_home)
{
    return (!unsafe_home || (mkdir(home, 0700) == 0 && chmod(home, 0775) == 0)) &&
        setenv("HOME", home, 1) == 0;
}
static bool rr_file_route_restore(const char *home)
{ return home ? setenv("HOME", home, 1) == 0 : unsetenv("HOME") == 0; }
static bool rr_file_route_verify(struct receive_fixture *f, const char *path)
{
    struct zcl_package_copy source = {0}; struct zcl_command_reply inspect;
    zcl_command_reply_init(&inspect, "zcl.test.original-file-route.inspect.v1");
    bool opened = zcl_package_copy_open_as(f->destination, ZCL_PACKAGE_COPY_READ, &source, &inspect, "test");
    uint8_t carrier[32], sha[32];
    bool ok = opened && rr_verify(path, f, source.fork_tree, carrier, sha);
    if (opened) zcl_package_copy_close(&source);
    zcl_command_reply_free(&inspect); return ok;
}
static bool rr_file_route_result(struct receive_fixture *f, const char *path,
    const struct rr_route *route, const struct zcl_command_reply *reply, bool fail_notice)
{
    bool ok = route->confirmed && rr_file_route_verify(f, path);
    if (fail_notice) return ok && reply->status != ZCL_COMMAND_STATUS_PASSED && reply->error.mutated &&
        !strcmp(reply->error.code, "PRESENTATION_FAILED") &&
        strstr(reply->error.message, "displayed destination") && !strstr(reply->error.message, "home folder");
    return ok && reply->status == ZCL_COMMAND_STATUS_PASSED;
}
static bool rr_file_route_once(struct receive_fixture *f, const struct app_launch_env *env,
    const struct app_selection *saved, bool unsafe_home, bool fail_notice)
{
    const char *old = getenv("HOME"); char *copy = old ? strdup(old) : NULL;
    char home[1100], path[1100], release[65]; zcl_hex_encode(saved->parent, 32, release);
    int h = snprintf(home, sizeof(home), "%s/unsafe-save-home", f->world.root);
    int n = snprintf(path, sizeof(path), "%s/z23-share-%.12s-%u.z23share",
                     unsafe_home ? saved->datadir : f->world.root, release, fail_notice ? 1u : 0u);
    if ((old && !copy) || h <= 0 || (size_t)h >= sizeof(home) || n <= 0 || (size_t)n >= sizeof(path) ||
        !rr_file_route_home(unsafe_home ? home : f->world.root, unsafe_home && !fail_notice)) { free(copy); return false; }
    struct rr_route route = {.env = env, .saved = saved, .fixture = f, .expected_path = path, .fail_notice = fail_notice}; struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.original-file-route.v1"); rr_mode = 8;
    zcl_test_app_library_native_at(env, NULL, NULL, &reply, rr_route_present, &route, rr_route_confirm);
    bool ok = rr_file_route_result(f, path, &route, &reply, fail_notice);
    if (!ok) printf("original file route unsafe_home=%d confirmed=%d code=%s\n", unsafe_home, route.confirmed, reply.error.code);
    zcl_command_reply_free(&reply);
    if (!rr_file_route_restore(copy)) ok = false;
    free(copy); return ok;
}
static bool rr_file_route_blocked(struct receive_fixture *f, const struct app_launch_env *env,
    const struct app_selection *saved)
{
    const char *old = getenv("HOME"); char *copy = old ? strdup(old) : NULL;
    char home[1100]; int n = snprintf(home, sizeof(home), "%s/unsafe-save-home", f->world.root);
    if ((old && !copy) || n <= 0 || (size_t)n >= sizeof(home) || setenv("HOME", home, 1)) { free(copy); return false; }
    if (chmod(saved->datadir, 0775)) { (void)rr_file_route_restore(copy); free(copy); return false; }
    struct rr_route route = {.env = env, .saved = saved, .fixture = f}; struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.original-file-route.v1"); rr_mode = 8;
    zcl_test_app_library_native_at(env, NULL, NULL, &reply, rr_route_present, &route, rr_route_confirm);
    bool ok = !route.confirmed && !reply.error.mutated && !strcmp(reply.error.code, "OUTPUT_UNAVAILABLE") &&
        strstr(reply.error.message, "Restore private access to your app profile");
    if (chmod(saved->datadir, 0700)) ok = false;
    if (!rr_file_route_restore(copy)) ok = false;
    zcl_command_reply_free(&reply); free(copy); return ok;
}
static bool rr_file_route(struct receive_fixture *f, const struct app_launch_env *env, const struct app_selection *saved)
{ return rr_file_route_once(f, env, saved, false, false) && rr_file_route_once(f, env, saved, true, false) &&
    rr_file_route_once(f, env, saved, true, true) && rr_file_route_blocked(f, env, saved); }
static bool rr_library_route(const struct app_launch_env *env, const struct app_selection *saved, unsigned mode)
{
    struct rr_route route = {.env = env, .saved = saved}; struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.library-route.v1");
    rr_mode = mode; rr_plans = rr_pins = rr_commits = 0;
    node_rpc_client_set_test_hook(rr_host_rpc); zcl_app_offer_set_call(rr_no_pin);
    zcl_test_app_library_native_at(env, NULL, NULL, &reply, rr_route_present, &route, rr_route_confirm);
    zcl_app_offer_set_call(NULL); node_rpc_client_set_test_hook(NULL);
    bool ok = route.confirmed && rr_plans == 1 && rr_pins == 0 && rr_commits == 0 && !reply.error.mutated;
    if (mode == 6 || mode == 7) ok = ok && reply.status != ZCL_COMMAND_STATUS_PASSED;
    if (!ok) printf("original route mode=%u confirmed=%d plans=%u pins=%u commits=%u mutated=%d status=%d code=%s\n",
                    mode, route.confirmed, rr_plans, rr_pins, rr_commits, reply.error.mutated, reply.status, reply.error.code);
    zcl_command_reply_free(&reply); return ok;
}
/* File-only defaults use the command binding, never the sender's identity.
 * All artifacts and HOME are isolated; existing explicit-path cases remain. */
enum rd_change { RD_UNCHANGED, RD_COLLISION, RD_PARENT_LINK };
struct rd_presenter { struct rt_presenter native; enum rd_change change; };
static bool rd_absent_path(const char *path)
{
    struct stat st;
    return lstat(path, &st) != 0 && errno == ENOENT;
}
static bool rd_no_extra_effects(const struct receive_fixture *f)
{
    static const char *const names[] = {"bob-home/.z23/zcode_publisher.key", "bob-home/.config", "make-runs", "unused-binding"};
    for (size_t i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
        char path[1100];
        int n = snprintf(path, sizeof(path), "%s/%s", f->world.root, names[i]);
        if (n <= 0 || (size_t)n >= sizeof(path) || !rd_absent_path(path)) return false;
    }
    return true;
}
static bool rd_collision(struct receive_fixture *f)
{
    char parent[1100];
    int n = snprintf(parent, sizeof(parent), "%s/copies", f->datadir);
    return n > 0 && (size_t)n < sizeof(parent) && mkdir(f->datadir, 0700) == 0 &&
        mkdir(parent, 0700) == 0 && mkdir(f->destination, 0700) == 0;
}
static bool rd_present(void *context, const struct zcl_present_model_v1 *m,
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    if (!strcmp(m->request_id, "receive-copy")) return rt_progress_present(m, pages, live);
    struct rd_presenter *p = context;
    if (!rt_present(&p->native, m, pages, live, why, cap)) return false;
    if (p->change == RD_COLLISION) return rd_collision(p->native.fixture);
    if (p->change == RD_PARENT_LINK)
        return symlink(p->native.fixture->world.src, p->native.fixture->datadir) == 0;
    return true;
}
static bool rd_invoke(struct receive_fixture *f, struct json_value *args,
    struct rd_presenter *p, struct zcl_command_reply *reply)
{
    const char *home = getenv("HOME");
    char *old_home = home ? strdup(home) : NULL;
    const char *bound = zcl_native_command_datadir();
    char *old_dir = strdup(bound ? bound : "");
    int port = zcl_native_command_rpc_port();
    char private_home[1100], unused_binding[1100];
    int n = snprintf(private_home, sizeof(private_home), "%s/bob-home", f->world.root);
    bool ok = old_dir && (!home || old_home) && n > 0 && (size_t)n < sizeof(private_home);
    int b = snprintf(unused_binding, sizeof(unused_binding), "%s/unused-binding", f->world.root);
    ok = ok && b > 0 && (size_t)b < sizeof(unused_binding);
    if (ok) ok = setenv("HOME", private_home, 1) == 0;
    if (ok) {
        zcl_native_bridge_bind_rpc(json_get(args, "datadir") ? unused_binding : f->datadir, 0);
        struct zcl_command_request request = {.input = args};
        zcl_test_app_receive_run(&request, reply, rd_present, p);
        zcl_native_bridge_bind_rpc(old_dir, port);
        int restored = home ? setenv("HOME", old_home, 1) : unsetenv("HOME");
        ok = restored == 0;
    }
    free(old_dir); free(old_home); return ok;
}
static bool rd_setup(struct receive_fixture *f, bool explicit_destination)
{
    if (!rt_setup(f)) return false;
    char root[PATH_MAX];
    if (!realpath(f->world.root, root)) return false;
    int n = snprintf(f->datadir, sizeof(f->datadir), "%s/bob-data", root);
    if (n <= 0 || (size_t)n >= sizeof(f->datadir)) return false;
    n = snprintf(f->destination, sizeof(f->destination), "%s/%s", root,
        explicit_destination ? "bob-copy" : "bob-data/copies/tinyapp-1");
    return n > 0 && (size_t)n < sizeof(f->destination);
}
static bool rd_args(struct json_value *args, const struct receive_fixture *f, unsigned overrides)
{
    json_init(args); json_set_object(args);
    return json_push_kv_str(args, "file", f->file) &&
        (!(overrides & 1u) || json_push_kv_str(args, "datadir", f->datadir)) &&
        (!(overrides & 2u) || json_push_kv_str(args, "destination", f->destination));
}
static bool rd_home_setup(struct receive_fixture *f)
{
    if (!rd_setup(f, false)) return false;
    char root[PATH_MAX], home[PATH_MAX];
    if (!realpath(f->world.root, root)) return false;
    int n = snprintf(home, sizeof(home), "%s/bob-home", root);
    if (n <= 0 || (size_t)n >= sizeof(home) || mkdir(home, 0755) != 0 || chmod(home, 0755) != 0) return false;
    n = snprintf(f->datadir, sizeof(f->datadir), "%s/.z23", home);
    if (n <= 0 || (size_t)n >= sizeof(f->datadir)) return false;
    n = snprintf(f->destination, sizeof(f->destination), "%s/copies/tinyapp-1", f->datadir);
    return n > 0 && (size_t)n < sizeof(f->destination);
}
static bool rd_home_mode(const struct receive_fixture *f, mode_t mode)
{
    char home[1100]; struct stat info;
    int n = snprintf(home, sizeof(home), "%s/bob-home", f->world.root);
    return n > 0 && (size_t)n < sizeof(home) && lstat(home, &info) == 0 &&
        S_ISDIR(info.st_mode) && (info.st_mode & 0777) == mode;
}
static bool rd_collision_refused(const struct receive_fixture *f, const struct zcl_command_reply *reply)
{
    char second[1100], trust[1100]; struct stat st;
    (void)snprintf(second, sizeof(second), "%s/copies/tinyapp-2", f->datadir);
    (void)snprintf(trust, sizeof(trust), "%s/zcode", f->datadir);
    return rt_failed_with(reply, "DESTINATION_EXISTS") && !reply->error.mutated &&
        lstat(f->destination, &st) == 0 && S_ISDIR(st.st_mode) &&
        rd_absent_path(second) && rd_absent_path(trust);
}
static bool rd_result(struct receive_fixture *f, struct rd_presenter *p,
    const struct zcl_command_reply *reply)
{
    if (!p->native.observed || !rd_no_extra_effects(f)) return false;
    if (p->change == RD_COLLISION) return rd_collision_refused(f, reply);
    if (p->change == RD_PARENT_LINK) {
        char copies[1100]; (void)snprintf(copies, sizeof(copies), "%s/copies", f->world.src);
        return rt_failed_with(reply, "UNSAFE_RECEIVE_PARENT") && !reply->error.mutated && rd_absent_path(copies);
    }
    if (!rt_expected_reply(&p->native, reply)) return false;
    if (p->native.decision != RT_CONFIRM) return !reply->error.mutated && rt_absent(f);
    const struct json_value *executed = json_get(&reply->data, "executed");
    const char *destination = zcl_package_copy_str(&reply->data, "destination");
    return executed && executed->type == JSON_BOOL && !json_get_bool(executed) &&
        destination && !strcmp(destination, f->destination) && rt_received(f);
}
static bool rd_attempt(struct receive_fixture *f, enum rt_decision decision,
    unsigned overrides, enum rd_change change)
{
    struct json_value args; struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    struct rd_presenter p = {.native = {.fixture = f, .decision = decision}, .change = change};
    bool ok = rd_args(&args, f, overrides);
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "app.receive", NULL);
    char why[256];
    ok = ok && spec && zcl_command_registry_input_validate(spec, &args, why, sizeof(why));
    ok = ok && rd_invoke(f, &args, &p, &reply) && rd_result(f, &p, &reply);
    if (!ok) printf("file-only receive: decision=%d overrides=%u observed=%d code=%s message=%s\n",
        decision, overrides, p.native.observed, reply.error.code, reply.error.message);
    if (p.native.swapped && (rename(f->file, f->alternate) || rename(f->backup, f->file))) ok = false;
    zcl_command_reply_free(&reply); json_free(&args); return ok;
}
static int rd_defaults(void)
{
    int failures = 0; struct receive_fixture f;
    TEST("file-only receive plans first use without writes and confirms the frozen default path") {
        ASSERT(rd_home_setup(&f));
        for (enum rt_decision d = RT_CANCEL; d < RT_CONFIRM; ++d) {
            ASSERT(rd_attempt(&f, d, 0, RD_UNCHANGED));
            ASSERT(rd_home_mode(&f, 0755));
        }
        ASSERT(rd_attempt(&f, RT_CONFIRM, 0, RD_UNCHANGED));
        ASSERT(rd_home_mode(&f, 0755));
        struct stat info;
        ASSERT(lstat(f.datadir, &info) == 0 && S_ISDIR(info.st_mode) && (info.st_mode & 0777) == 0700);
        PASS();
    } _test_next:;
    return failures;
}
static int rd_overrides(void)
{
    int failures = 0; struct receive_fixture f;
    TEST("receive accepts independent path overrides and never repicks after displayed collision") {
        for (unsigned overrides = 1; overrides <= 3; ++overrides) {
            ASSERT(rd_setup(&f, (overrides & 2u) != 0));
            ASSERT(rd_attempt(&f, RT_CONFIRM, overrides, RD_UNCHANGED));
        }
        ASSERT(rd_setup(&f, false));
        ASSERT(rd_attempt(&f, RT_CONFIRM, 0, RD_COLLISION));
        ASSERT(rd_setup(&f, false));
        ASSERT(rd_attempt(&f, RT_CONFIRM, 0, RD_PARENT_LINK));
        PASS();
    } _test_next:;
    return failures;
}
static bool rd_refused(struct receive_fixture *f, struct json_value *args, const char *code)
{
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    struct rd_presenter p = {.native = {.fixture = f, .decision = RT_CONFIRM}};
    bool ok = rd_invoke(f, args, &p, &reply) && !p.native.observed &&
        rt_failed_with(&reply, code) && !reply.error.mutated && rd_no_extra_effects(f);
    if (!ok) printf("file-only refusal: want=%s actual=%s observed=%d\n", code, reply.error.code, p.native.observed);
    zcl_command_reply_free(&reply); return ok;
}
static bool rd_bad_input(struct receive_fixture *f, const char *tail)
{
    char wire[2200];
    int n = snprintf(wire, sizeof(wire), "{\"file\":\"%s\",%s}", f->file, tail);
    struct json_value args; json_init(&args);
    bool ok = n > 0 && (size_t)n < sizeof(wire) && json_read(&args, wire, (size_t)n) &&
        rd_refused(f, &args, "BAD_INPUT") && rt_absent(f);
    json_free(&args); return ok;
}
static int rd_inputs(void)
{
    int failures = 0; struct receive_fixture f;
    static const char *const bad[] = {"\"datadir\":null", "\"datadir\":\"\"", "\"datadir\":\"relative\"",
        "\"destination\":false", "\"destination\":\"\"", "\"destination\":\"relative\"",
        "\"confirm\":true", "\"trust_publisher\":\"x\"", "\"trust_root\":\"x\"",
        "\"trust_pq_signer\":\"x\"", "\"pq_verified\":true", "\"pq_signer_fingerprint\":\"x\"",
        "\"file\":\"/duplicate\"", "\"day\":-1", "\"day\":false"};
    TEST("file-only receive rejects malformed and injected authority instead of defaulting it") {
        ASSERT(rd_setup(&f, false));
        for (size_t i = 0; i < sizeof(bad)/sizeof(bad[0]); ++i) ASSERT(rd_bad_input(&f, bad[i]));
        struct json_value args; json_init(&args); json_set_object(&args);
        bool missing = rd_refused(&f, &args, "BAD_INPUT") && rt_absent(&f);
        json_free(&args); ASSERT(missing);
        PASS();
    } _test_next:;
    return failures;
}
/* The default parent is an admission boundary even when pick_name reports
 * ENOTDIR as missing. Existing symlinks, files and permissive dirs refuse. */
static bool rd_unsafe(struct receive_fixture *f, unsigned which)
{
    char path[1100];
    (void)snprintf(path, sizeof(path), "%s/copies", f->datadir);
    if (which == 0) return symlink(f->world.src, f->datadir) == 0;
    if (which == 1) return abc_put(f->world.root, "bob-data", "not a directory\n");
    if (mkdir(f->datadir, 0700)) return false;
    if (which == 2) return chmod(f->datadir, 0777) == 0;
    return symlink(f->world.src, path) == 0;
}
static int rd_parents(void)
{
    int failures = 0; struct receive_fixture f;
    TEST("default receive refuses unsafe parents without following links or creating trust") {
        for (unsigned which = 0; which < 4; ++which) {
            ASSERT(rd_setup(&f, false)); ASSERT(rd_unsafe(&f, which));
            struct json_value args; bool built = rd_args(&args, &f, 0);
            bool refused = built && rd_refused(&f, &args, "UNSAFE_RECEIVE_PARENT");
            json_free(&args); ASSERT(refused);
            char trust[1100]; (void)snprintf(trust, sizeof(trust), "%s/zcode", f.world.src);
            ASSERT(rd_absent_path(trust));
        }
        PASS();
    } _test_next:;
    return failures;
}

static bool rd_home_refused(struct receive_fixture *f)
{
    struct json_value args;
    bool ok = rd_args(&args, f, 0) && rd_refused(f, &args, "UNSAFE_RECEIVE_PARENT");
    char child[1100];
    int n = snprintf(child, sizeof(child), "%s/bob-home/.z23", f->world.root);
    ok = ok && n > 0 && (size_t)n < sizeof(child) && rd_absent_path(child);
    json_free(&args); return ok;
}
static int rd_home_permissions(void)
{
    int failures = 0; struct receive_fixture f;
    static const mode_t modes[] = {0775, 0777};
    TEST("file-only first use refuses group/world writable HOME without creating datadir") {
        for (size_t i = 0; i < sizeof(modes)/sizeof(modes[0]); ++i) {
            ASSERT(rd_home_setup(&f));
            char home[1100]; int n = snprintf(home, sizeof(home), "%s/bob-home", f.world.root);
            ASSERT(n > 0 && (size_t)n < sizeof(home) && chmod(home, modes[i]) == 0);
            ASSERT(rd_home_refused(&f) && rd_home_mode(&f, modes[i]));
        }
        PASS();
    } _test_next:;
    return failures;
}
static bool rd_alias_datadir(struct receive_fixture *f, unsigned which)
{
    char home[1100], link[1100];
    int n = snprintf(home, sizeof(home), "%s/bob-home", f->world.root);
    int m = snprintf(link, sizeof(link), "%s/home-alias", f->world.root);
    if (n <= 0 || (size_t)n >= sizeof(home) || m <= 0 || (size_t)m >= sizeof(link)) return false;
    if (which == 1 && symlink(home, link) != 0) return false;
    const char *base = which == 1 ? link : home;
    const char *suffix = which == 0 ? "./.z23" : which == 1 ? ".z23" : ".z23/bad:leaf";
    n = snprintf(f->datadir, sizeof(f->datadir), "%s/%s", base, suffix);
    return n > 0 && (size_t)n < sizeof(f->datadir);
}
static int rd_home_aliases(void)
{
    int failures = 0; struct receive_fixture f;
    TEST("default path aliases refuse explicitly and every missing component is checked before writes") {
        for (unsigned which = 0; which < 3; ++which) {
            ASSERT(rd_home_setup(&f) && rd_alias_datadir(&f, which));
            ASSERT(rd_home_refused(&f) && rd_home_mode(&f, 0755));
        }
        PASS();
    } _test_next:;
    return failures;
}

/* Long escaped POSIX paths fit the filesystem and raw input limits, but their
 * complete committed receipt must fit before optional preview can be offered. */
static bool rpb_paths(struct receive_fixture *f)
{
    char parent[850], leaf[129];
    int n = snprintf(parent, sizeof(parent), "%s", f->world.root);
    if (n <= 0 || (size_t)n >= sizeof(parent)) return false;
    memset(leaf, 1, sizeof(leaf) - 1); leaf[0] = 'p'; leaf[sizeof(leaf) - 1] = 0;
    for (unsigned i = 0; i < 5; ++i) {
        size_t at = strlen(parent);
        n = snprintf(parent + at, sizeof(parent) - at, "/%s", leaf);
        if (n <= 0 || (size_t)n >= sizeof(parent) - at || mkdir(parent, 0700)) return false;
    }
    n = snprintf(f->datadir, sizeof(f->datadir), "%s/data", parent);
    if (n <= 0 || (size_t)n >= sizeof(f->datadir)) return false;
    n = snprintf(f->destination, sizeof(f->destination), "%s/copy", parent);
    return n > 0 && (size_t)n < sizeof(f->destination);
}
static bool rpb_no_window(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    (void)model; (void)pages; (void)live; (void)why; (void)cap;
    ++*(unsigned *)context;
    return false;
}
static bool rpb_attempt(struct receive_fixture *f, int preview)
{
    struct json_value input; json_init(&input);
    bool ok = rt_input(&input, f);
    if (ok && preview >= 0) ok = json_push_kv_bool(&input, "preview", preview != 0);
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "app.receive", NULL);
    char why[256] = {0}; unsigned calls = 0;
    ok = ok && spec && zcl_command_registry_input_validate(spec, &input, why, sizeof(why));
    if (ok) {
        struct zcl_command_request request = {.input = &input, .spec = spec, .invoked_name = "app.receive"};
        zcl_test_app_receive_run(&request, &reply, rpb_no_window, &calls);
        const char *code = preview == 1 ? "PREVIEW_RECEIPT_TOO_LARGE" : "CONFIRMATION_UNAVAILABLE";
        ok = rt_failed_with(&reply, code) && !reply.error.mutated && rt_absent(f);
        if (preview == 1) ok = ok && calls == 0;
    }
    json_free(&input); zcl_command_reply_free(&reply); return ok;
}
static bool rpb_short_cancel(struct receive_fixture *f)
{
    struct json_value input; json_init(&input);
    bool ok = rt_input(&input, f) && json_push_kv_bool(&input, "preview", true);
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    struct rt_presenter p = {.fixture = f, .decision = RT_CANCEL};
    if (ok) {
        struct zcl_command_request request = {.input = &input};
        zcl_test_app_receive_run(&request, &reply, rt_present, &p);
        ok = p.observed && rt_expected_reply(&p, &reply) && !reply.error.mutated && rt_absent(f);
    }
    json_free(&input); zcl_command_reply_free(&reply); return ok;
}
static int rpb_receipt_reserve(void)
{
    int failures = 0; struct receive_fixture f = {0};
    TEST("preview bounds escaped receipt before any receive write; default receive is unaffected") {
        ASSERT(rt_setup(&f));
        ASSERT(rpb_short_cancel(&f));
        ASSERT(rpb_paths(&f));
        ASSERT(rpb_attempt(&f, 1));
        ASSERT(rpb_attempt(&f, 0));
        ASSERT(rpb_attempt(&f, -1));
        ASSERT(rt_absent(&f));
        PASS();
    } _test_next:;
    return failures;
}

static bool rbb_allowance(const struct zcl_command_spec *spec, size_t budget, size_t *usable)
{
    struct zcl_command_reply probe; zcl_command_reply_init(&probe, "zcl.app_receive.v1");
    struct zcl_command_budget_fixture fixture = {.budget_bytes = budget};
    char wire[16385]; size_t bytes = 0;
    bool ok = zcl_command_registry_test_success_budget(spec, &probe, &fixture, usable,
                                                        wire, sizeof(wire), &bytes);
    zcl_command_reply_free(&probe); return ok;
}
static bool rbb_attempt(struct receive_fixture *f, bool preview, size_t budget, bool measured, bool allowed)
{
    struct json_value input; json_init(&input);
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "app.receive", NULL);
    size_t usable = 0;
    bool ok = spec && rt_input(&input, f) && json_push_kv_bool(&input, "preview", preview) &&
        (!measured || rbb_allowance(spec, budget, &usable));
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    unsigned calls = 0;
    if (ok) {
        struct zcl_command_request request = {.input = &input, .spec = spec, .budget_bytes = budget,
            .success_data_budget_provided = measured, .success_data_budget = usable};
        zcl_test_app_receive_run(&request, &reply, rpb_no_window, &calls);
        const char *code = allowed ? "CONFIRMATION_UNAVAILABLE" : measured ? "BUDGET_TOO_SMALL" : "BUDGET_UNAVAILABLE";
        ok = rt_failed_with(&reply, code) && calls == (allowed ? 1u : 0u) &&
            !reply.error.mutated && rt_absent(f);
    }
    zcl_command_reply_free(&reply); json_free(&input); return ok;
}
static bool rbb_receipt_boundary(const struct zcl_command_spec *spec,
                                 const struct zcl_command_reply *reply, size_t threshold)
{
    struct json_value projected; json_init(&projected);
    bool ok = json_copy_checked(&projected, &reply->data) &&
        json_push_kv_str(&projected, "continuation", "received") &&
        json_push_kv_bool(&projected, "continuation_executed", false) &&
        json_push_kv_bool(&projected, "receive_progress_ui_failed", false);
    size_t size = ok ? json_write(&projected, NULL, 0) : 0, at = 0, below = 0;
    ok = ok && size && rbb_allowance(spec, threshold, &at) &&
        rbb_allowance(spec, threshold - 1u, &below) && size <= at && size > below;
    json_free(&projected); return ok;
}
static bool rbb_wire_identity(const struct json_value *data, const struct receive_fixture *f)
{
    const char *destination = zcl_package_copy_str(data, "destination");
    const char *release = zcl_package_copy_str(data, "release_id");
    const char *package = zcl_package_copy_str(data, "package_root");
    return destination && release && package && !strcmp(destination, f->destination) &&
        !strcmp(release, f->release) && !strcmp(package, f->package);
}
static bool rbb_committed_wire(struct receive_fixture *f, size_t threshold)
{
    struct json_value input; json_init(&input);
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "app.receive", NULL);
    size_t usable = 0;
    bool ok = spec && rt_input(&input, f) && rbb_allowance(spec, 16384u, &usable);
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    struct rt_presenter presenter = {.fixture = f, .decision = RT_CONFIRM};
    if (ok) {
        struct zcl_command_request request = {.input = &input, .spec = spec, .budget_bytes = 16384u,
            .success_data_budget_provided = true, .success_data_budget = usable};
        zcl_test_app_receive_run(&request, &reply, rt_present, &presenter);
        ok = presenter.observed && rt_expected_reply(&presenter, &reply) && rt_received(f) &&
            rbb_receipt_boundary(spec, &reply, threshold);
    }
    struct zcl_command_budget_fixture fixture = {.budget_bytes = 16384u};
    char wire[16385];
    size_t bytes = ok ? zcl_command_registry_test_reply_wire_fixture(zcl_command_catalog(), spec,
        &reply, &fixture, wire, sizeof(wire)) : 0;
    struct json_value doc; json_init(&doc);
    ok = ok && bytes && bytes <= 16384u && json_read(&doc, wire, bytes);
    ok = ok && rbb_wire_identity(json_get(&doc, "data"), f);
    json_free(&doc); zcl_command_reply_free(&reply); json_free(&input); return ok;
}
static bool rbb_boundary(struct receive_fixture *f, size_t *threshold)
{
    size_t low = 512u, high = 16384u;
    while (high - low > 1u) {
        size_t middle = low + (high - low) / 2u;
        if (rbb_attempt(f, false, middle, true, false)) low = middle;
        else if (rbb_attempt(f, false, middle, true, true)) high = middle;
        else return false;
    }
    *threshold = high;
    size_t preview = high + APP_RECEIVE_CONTINUATION_RESERVE;
    return rbb_attempt(f, false, low, true, false) && rbb_attempt(f, false, high, true, true) &&
        rbb_attempt(f, true, preview - 1u, true, false) && rbb_attempt(f, true, preview, true, true);
}
static int rbb_receive_budget(void)
{
    int failures = 0; struct receive_fixture f = {0}; size_t threshold = 0;
    TEST("signed receive refuses insufficient measured reply budget before confirmation") {
        ASSERT(rt_setup(&f));
        ASSERT(rbb_attempt(&f, false, 512u, true, false));
        ASSERT(rbb_attempt(&f, true, 512u, true, false));
        ASSERT(rbb_attempt(&f, false, 512u, false, false));
        ASSERT(rbb_attempt(&f, false, 16384u, true, true));
        ASSERT(rbb_attempt(&f, true, 16384u, true, true));
        ASSERT(rbb_boundary(&f, &threshold));
        ASSERT(rbb_committed_wire(&f, threshold));
        PASS();
    } _test_next:;
    return failures;
}

/* real-clock: bounded conditions observe an actual commit thread; no sleep
 * constitutes acceptance. Every presenter path releases the blocked worker. */
enum rp_case { RP_NORMAL, RP_CLOSE, RP_UI_FAIL, RP_PARTIAL, RP_ALLOC, RP_START, RP_PREPARE };
struct rp_fixture {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    bool entered, released, finished, observed, waited;
    unsigned calls;
    enum rp_case mode;
};
static bool rp_wait(struct rp_fixture *f, const bool *flag)
{
    struct timespec end;
    if (clock_gettime(CLOCK_REALTIME, &end) != 0) return false;
    end.tv_sec += 5;
    while (!*flag)
        if (pthread_cond_timedwait(&f->cond, &f->mutex, &end) != 0) return false;
    return true;
}
static void rp_worker(void *context, const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    struct rp_fixture *f = context;
    pthread_mutex_lock(&f->mutex);
    ++f->calls; f->entered = true; pthread_cond_broadcast(&f->cond);
    f->waited = rp_wait(f, &f->released);
    pthread_mutex_unlock(&f->mutex);
    void *allocation = zcl_calloc(1, 1, "receive-progress-fixture");
    free(allocation); /* Worker-local failure counter must override PASSED. */
    bool saved = json_push_kv_str(&reply->data, "stage", "commit") &&
        json_push_kv_str(&reply->data, "destination", zcl_package_copy_str(request->input, "destination")) &&
        json_push_kv_str(&reply->data, "trust_record", "/fixture/trust") &&
        json_push_kv_bool(&reply->data, "executed", false);
    reply->error.mutated = true;
    if (!saved) zcl_package_copy_fail(reply, "OUT_OF_MEMORY", true, "fixture receipt", "receive progress");
    if (f->mode == RP_PARTIAL)
        zcl_package_copy_fail(reply, "FIXTURE_PARTIAL", true, "saved before controlled refusal", "receive progress");
    pthread_mutex_lock(&f->mutex);
    f->finished = true; pthread_cond_broadcast(&f->cond);
    pthread_mutex_unlock(&f->mutex);
}
static bool rp_pending(struct rp_fixture *f, const struct zcl_present_model_v1 *m,
    const struct zcl_present_window_pages_v1 *pages, const struct zcl_present_window_live_view_v1 *live)
{
    bool redraw = false, close = true;
    live->owner.update(live->owner.context, NULL, false, &redraw, &close);
    bool ok = !close && !redraw && !strcmp(m->title, "Receiving your copy") &&
        pages->page_count == 1 && pages->pages[0].pixels;
    if (f->mode == RP_CLOSE) {
        live->owner.update(live->owner.context, NULL, true, &redraw, &close);
        ok = ok && !close && redraw && !strcmp(m->summary, "Finishing your copy");
    }
    return ok;
}
static bool rp_present(void *context, const struct zcl_present_model_v1 *m,
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    (void)why; (void)cap;
    struct rp_fixture *f = context;
    pthread_mutex_lock(&f->mutex);
    bool entered = rp_wait(f, &f->entered);
    pthread_mutex_unlock(&f->mutex);
    bool ok = entered && rp_pending(f, m, pages, live);
    pthread_mutex_lock(&f->mutex);
    f->observed = ok; f->released = true; pthread_cond_broadcast(&f->cond);
    pthread_mutex_unlock(&f->mutex);
    return ok && f->mode != RP_UI_FAIL;
}
static bool rp_text(const struct json_value *data, const char *key, const char *expected)
{
    const char *value = zcl_package_copy_str(data, key);
    return value && !strcmp(value, expected);
}
static bool rp_saved(const struct rp_fixture *f, const struct zcl_command_reply *reply)
{
    const struct json_value *executed = json_get(&reply->data, "executed");
    return f->calls == 1 && f->finished && f->waited && f->observed && reply->error.mutated &&
        rp_text(&reply->data, "destination", "/fixture/received-copy") &&
        rp_text(&reply->data, "trust_record", "/fixture/trust") &&
        executed && executed->type == JSON_BOOL && !json_get_bool(executed);
}
static bool rp_not_started(const struct rp_fixture *f, const struct zcl_command_reply *reply, bool offer)
{
    return !offer && !f->calls && !reply->error.mutated &&
        reply->status != ZCL_COMMAND_STATUS_PASSED && !json_get(&reply->data, "destination");
}
static bool rp_retained(const struct rp_fixture *f, const struct zcl_command_reply *reply, bool offer)
{
    const struct json_value *executed = json_get(&reply->data, "continuation_executed");
    const struct json_value *ui_failed = json_get(&reply->data, "receive_progress_ui_failed");
    return !offer && rp_text(&reply->data, "continuation", "received") &&
        executed && executed->type == JSON_BOOL && !json_get_bool(executed) &&
        ui_failed && ui_failed->type == JSON_BOOL && json_get_bool(ui_failed) == (f->mode == RP_UI_FAIL);
}
static bool rp_result(const struct rp_fixture *f, const struct zcl_command_reply *reply, bool offer)
{
    if (f->mode == RP_START || f->mode == RP_PREPARE) return rp_not_started(f, reply, offer);
    if (!rp_saved(f, reply)) return false;
    if (f->mode == RP_PARTIAL) return !offer && rt_failed_with(reply, "FIXTURE_PARTIAL");
    if (f->mode == RP_ALLOC) return !offer && rt_failed_with(reply, "OUT_OF_MEMORY");
    if (reply->status != ZCL_COMMAND_STATUS_PASSED) return false;
    if (f->mode == RP_NORMAL) return offer && !json_get(&reply->data, "continuation");
    return rp_retained(f, reply, offer);
}
static bool rp_run(enum rp_case mode)
{
    struct rp_fixture f = {.mode = mode};
    if (pthread_mutex_init(&f.mutex, NULL) != 0) return false;
    if (pthread_cond_init(&f.cond, NULL) != 0) { pthread_mutex_destroy(&f.mutex); return false; }
    struct json_value input; json_init(&input); json_set_object(&input);
    bool ok = json_push_kv_str(&input, "destination", "/fixture/received-copy");
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    const struct app_commit_progress_test_hooks hooks = {
        .commit = rp_worker, .context = &f, .refuse_start = mode == RP_START,
        .worker_alloc_label = mode == RP_ALLOC ? "receive-progress-fixture" : NULL,
    };
    if (mode == RP_PREPARE) zcl_alloc_fault_fail_next("receive-copy/progress");
    bool offer = ok && zcl_test_app_receive_progress(&request, &reply, rp_present, &f, &hooks);
    zcl_alloc_fault_clear();
    ok = ok && rp_result(&f, &reply, offer);
    zcl_command_reply_free(&reply); json_free(&input);
    if (pthread_cond_destroy(&f.cond) != 0) ok = false;
    if (pthread_mutex_destroy(&f.mutex) != 0) ok = false;
    return ok;
}
static int rp_cases(void)
{
    int failures = 0;
    TEST("receive commit progress joins normal/close/UI-failed/partial/TLS-failed work and refuses prestart without mutation") {
        for (int mode = RP_NORMAL; mode <= RP_PREPARE; ++mode)
            ASSERT(rp_run((enum rp_case)mode));
        PASS();
    } _test_next:;
    return failures;
}

static bool rt_wrap_value(const char *value, bool words)
{
    struct zcl_present_model_v1 m;
    zcl_present_model_init_v1(&m, ZCL_PRESENT_MODEL_STATUS_CARD);
    if (!app_confirm_field(&m, "Text: ", value) || !rt_field(&m, "Text: ", value)) return false;
    size_t offset = 0, total = strlen(value);
    for (uint32_t i = 0; i < m.item_count; ++i) {
        const char *line = m.items[i].value, *part = line + (i ? 2 : 6);
        size_t n = strlen(part);
        if (!n || n > 40 || zcl_present_canvas_text_width(line, strlen(line), 16u) > 636u) return false;
        offset += n;
        if (words && offset < total && part[n - 1] != ' ' && value[offset] != ' ') return false;
    }
    return offset == total;
}
static int rt_wrap_cases(void)
{
    int failures = 0;
    TEST("confirmation wrapping preserves words, spaces and every long-identifier byte") {
        ASSERT(rt_wrap_value("Allow future requested builds and runs of this exact publisher and package. Receiving this copy runs nothing.", true));
        ASSERT(rt_wrap_value("  A path with  repeated spaces /fixture/My games/blue plane %shared.z23share  ", true));
        ASSERT(rt_wrap_value("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", false));
        ASSERT(rt_wrap_value("WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW", false));
        ASSERT(rt_wrap_value("short", true));
        PASS();
    } _test_next:;
    return failures;
}
struct rb_notice { unsigned calls; bool headless, valid, unreadable; const char *summary; };
static bool rb_fields_fit(const struct zcl_present_model_v1 *model)
{
    bool received = false, request = false;
    for (uint32_t i = 0; i < model->item_count; ++i) {
        if (zcl_present_canvas_text_width(model->items[i].value,
                strlen(model->items[i].value), 16u) > 636u) return false;
        if (!strcmp(model->items[i].value, "Nothing was received.")) received = true;
        if (!strcmp(model->items[i].value, "Ask the sender for a new file.")) request = true;
    }
    return received && request;
}
static bool rb_present(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    (void)pages; (void)why; (void)cap;
    struct rb_notice *n = context;
    n->calls++;
    n->valid = !strcmp(model->request_id, "receive-refused") && model->action_count == 1 &&
        !strcmp(model->title, n->unreadable ? "Could not read this share" : "Could not verify this share") &&
        rb_fields_fit(model) &&
        !strcmp(model->actions[0].label, "Close") && strstr(model->summary,
            n->summary ? n->summary : n->unreadable ? "64 MiB" : "could not be verified");
    if (n->headless) return false;
    bool close = false, redraw = false;
    return rt_action(live, 0, &close, &redraw) && close;
}
static bool rb_corrupt(struct receive_fixture *f)
{
    FILE *in = fopen(f->file, "rb"), *out = fopen(f->backup, "wb");
    bool ok = in && out && fseek(in, 0, SEEK_END) == 0;
    long size = ok ? ftell(in) : -1;
    ok = ok && size > 5 && fseek(in, 0, SEEK_SET) == 0;
    for (long i = 0; ok && i < size; ++i) {
        int byte = fgetc(in);
        ok = byte != EOF && fputc(i == size - 5 ? byte ^ 1 : byte, out) != EOF;
    }
    if (in && fclose(in) != 0) ok = false;
    if (out && fclose(out) != 0) ok = false;
    if (ok) (void)snprintf(f->file, sizeof(f->file), "%s", f->backup);
    return ok;
}
static bool rb_case(struct receive_fixture *f, bool preview, bool headless, bool unreadable)
{
    struct json_value input;
    if (!rt_input(&input, f)) return false;
    bool ok = json_push_kv_bool(&input, "preview", preview);
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    struct rb_notice n = {.headless = headless, .unreadable = unreadable};
    if (ok) zcl_test_app_receive_run(&request, &reply, rb_present, &n);
    ok = ok && rt_failed_with(&reply, unreadable ? "BUNDLE_UNREADABLE" : "BUNDLE_REFUSED") && !reply.error.mutated && rt_absent(f) &&
        n.calls == (preview ? 1u : 0u) && (!preview || n.valid);
    zcl_command_reply_free(&reply); json_free(&input); return ok;
}
void zcl_test_app_receive_refusal(const struct zcl_command_request *,
    const struct zcl_command_reply *, app_confirm_presenter, void *);
static bool rb_reasons(void)
{
    static const char *const evidence[] = {"recipe-root-mismatch",
        "the signed release envelope does not verify", "untrusted package text"};
    static const char *const summary[] = {"The build recipe does not match the signed release.",
        "The release signature could not be verified.", "The share file could not be verified."};
    struct json_value input; json_init(&input); json_set_object(&input);
    if (!json_push_kv_bool(&input, "preview", true)) { json_free(&input); return false; }
    struct zcl_command_request request = {.input = &input};
    bool ok = true;
    for (size_t i = 0; i < 3 && ok; ++i) {
        struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
        (void)snprintf(reply.error.code, sizeof(reply.error.code), "BUNDLE_REFUSED");
        (void)snprintf(reply.error.evidence, sizeof(reply.error.evidence), "%s", evidence[i]);
        struct rb_notice n = {.summary = summary[i]};
        zcl_test_app_receive_refusal(&request, &reply, rb_present, &n);
        ok = n.calls == 1 && n.valid && !strcmp(reply.error.code, "BUNDLE_REFUSED") &&
             !strcmp(reply.error.evidence, evidence[i]);
        zcl_command_reply_free(&reply);
    }
    json_free(&input); return ok;
}
static bool rb_nested(struct receive_fixture *f)
{
    struct app_receive_identity expected;
    if (!zcl_hex_decode_lower(f->release, expected.release_id, sizeof(expected.release_id)) ||
        !zcl_hex_decode_lower(f->package, expected.package_root, sizeof(expected.package_root)) ||
        !zcl_hex_decode_lower(f->publisher, expected.publisher, sizeof(expected.publisher))) return false;
    struct json_value input;
    if (!rt_input(&input, f)) return false;
    bool ok = json_push_kv_bool(&input, "preview", true);
    struct zcl_command_request request = {.input = &input};
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    struct rb_notice n = {0};
    if (ok) zcl_test_app_receive_expected(&request, &reply, &expected, rb_present, &n);
    ok = ok && n.calls == 0 && rt_failed_with(&reply, "BUNDLE_REFUSED") &&
         !reply.error.mutated && rt_absent(f);
    zcl_command_reply_free(&reply); json_free(&input); return ok;
}
static int rb_cases(void)
{
    int failures = 0;
    TEST("preview refusal presents a close-only notice and preserves the original failure") {
        struct receive_fixture f;
        ASSERT(rt_setup(&f));
        ASSERT(rt_attempt(&f, RT_CANCEL));
        ASSERT(rb_corrupt(&f));
        ASSERT(rb_reasons());
        ASSERT(rb_nested(&f));
        ASSERT(rb_case(&f, true, false, false));
        ASSERT(rb_case(&f, true, true, false));
        ASSERT(rb_case(&f, false, false, false));
        ASSERT(unlink(f.file) == 0);
        ASSERT(rb_case(&f, true, false, true));
        ASSERT(rb_case(&f, true, true, true));
        ASSERT(rb_case(&f, false, false, true));
        PASS();
    } _test_next:;
    return failures;
}
static int rg_cases(void)
{
    int failures = 0;
    TEST("refused confirm guides to the first unvisited consent page instead of a silent no-op") {
        struct receive_fixture f;
        ASSERT(rt_setup(&f));
        ASSERT(rt_attempt(&f, RT_EARLY));
        PASS();
    } _test_next:;
    return failures;
}
static int rr_cases(void)
{
    int failures = 0;
    TEST("received copy reconstructs a verified original from its immutable fork") {
        struct receive_fixture r = {0}; char output[1100], recipe[1100], saved[1100];
        uint8_t carrier[32], sha[32];
        ASSERT(rt_setup(&r)); ASSERT(rt_attempt(&r, RT_CONFIRM)); ASSERT(rt_received(&r));
        ASSERT(unlink(r.file) == 0 && unlink(r.alternate) == 0);
        ASSERT(unlink(r.key) == 0 && test_rm_rf_recursive(r.world.src) == 0);
        ASSERT(rr_edit_saved(&r)); ASSERT(rr_head_differs(&r));
        ASSERT(snprintf(output, sizeof(output), "%s/reconstructed.z23share", r.world.root) > 0);
        ASSERT(rr_recipe_path(&r, recipe, sizeof(recipe)));
        ASSERT(snprintf(saved, sizeof(saved), "%s.saved", recipe) > 0);
        ASSERT(rename(recipe, saved) == 0);
        ASSERT(!rr_reconstruct(&r, output, carrier, sha));
        FILE *bad = fopen(recipe, "wb"); ASSERT(bad); ASSERT(fputs("bad", bad) >= 0); ASSERT(fclose(bad) == 0);
        ASSERT(!rr_reconstruct(&r, output, carrier, sha));
        ASSERT(unlink(output) == 0 || errno == ENOENT);
        ASSERT(unlink(recipe) == 0 && rename(saved, recipe) == 0);
        ASSERT(rr_reconstruct(&r, output, carrier, sha));
        ASSERT(rr_host_verify(&r, output, carrier, sha));
        bool reached = false; bool original = rr_library_has_original(&r, &reached);
        ASSERT(reached); ASSERT(original);
        PASS();
    } _test_next:;
    return failures;
}
#if defined(ZCL_TESTING)
void app_receive_flow_test_notice(struct zcl_command_reply *reply, bool adopted,
    app_confirm_presenter presenter, void *context);
struct rloc_probe { const char *encoded, *expected_message; bool shown; };
static bool rloc_matches(const struct rloc_probe *probe, const char *message,
                         const char *location, bool message_found, bool collecting)
{
    return message_found && (!probe->expected_message ||
        !strcmp(message, probe->expected_message)) && (!probe->encoded ? !collecting :
        collecting && !strcmp(location, probe->encoded));
}
static bool rloc_present(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    struct rloc_probe *probe = context;
    (void)pages; (void)why; (void)cap;
    char location[4096] = "", message[256] = "";
    bool collecting = false, in_message = false, message_found = false;
    for (uint32_t i = 0; i < model->item_count; ++i) {
        const char *line = model->items[i].value;
        if (!strncmp(line, "Message excerpt: ", 17)) {
            in_message = true; message_found = true; line += 17;
        } else if (!strncmp(line, "Copy location: ", 15)) {
            in_message = false; collecting = true; line += 15;
        }
        else if (collecting && !strncmp(line, "  ", 2)) line += 2;
        else if (in_message && !strncmp(line, "  ", 2)) line += 2;
        else if (collecting) return false;
        else continue;
        char *out = collecting ? location : message;
        size_t limit = collecting ? sizeof(location) : sizeof(message);
        size_t used = strlen(out), n = strlen(line);
        if (n >= limit - used) return false;
        memcpy(out + used, line, n + 1);
    }
    probe->shown = rloc_matches(probe, message, location, message_found, collecting);
    bool close = false, redraw = false;
    return rt_action(live, 0, &close, &redraw) && close;
}
static bool rloc_case(const char *path, const char *encoded, bool adopted)
{
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    json_set_object(&reply.data);
    bool ok = !path || json_push_kv_str(&reply.data, adopted ? "copy" : "destination", path);
    zcl_package_copy_fail(&reply, "PREVIEW_FAILED", true, "Original error", "fixture");
    struct rloc_probe probe = {.encoded = encoded, .expected_message = "Original error"};
    if (ok) app_receive_flow_test_notice(&reply, adopted, rloc_present, &probe);
    ok = ok && probe.shown && reply.error.mutated &&
        !strcmp(reply.error.code, "PREVIEW_FAILED") && !strcmp(reply.error.message, "Original error");
    zcl_command_reply_free(&reply);
    return ok;
}
bool app_receive_flow_test_ready_choices(struct zcl_command_reply *reply,
    app_confirm_presenter presenter, void *context, bool adopted, bool confined);
struct rbrief_probe { unsigned shown; bool adopted, confined; };
static bool rbrief_warning(const struct zcl_present_model_v1 *model, bool confined)
{
    if (confined) return true;
    if (model->item_count < 3) return false;
    for (unsigned i = 0; i < 3; ++i) {
        const char *line = model->items[i].value;
        if (zcl_present_canvas_text_width(line, strlen(line), 16u) > 636u) return false;
    }
    return rt_field(model, "Build sandbox: ", "Unavailable on this host.") &&
        rt_field(model, "Instructions: ", "May run with your permissions.") &&
        rt_field(model, "Before building: ", "Continue only if you trust the source.");
}
static bool rbrief_actions(const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages, bool ready, uint32_t *count,
    char *why, size_t cap)
{
    return pages && model->action_count == 4 && !strcmp(model->actions[0].label, "Close") &&
        !strcmp(model->actions[3].label, ready ? "Build and preview" : "Keep this version") &&
        zcl_present_model_page_count_v1(model, count, why, cap) && *count > 0;
}
static bool rbrief_present(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    struct rbrief_probe *probe = context;
    static const char version[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    uint32_t count = 0;
    bool ready = probe->shown++ == 0;
    bool ok = rbrief_actions(model, pages, ready, &count, why, cap);
    if (ready) ok = ok && count == 1 && model->item_count == (probe->confined ? 2u : 5u) &&
        rt_field(model, probe->adopted ? "Personal copy: " : "Received copy: ", "copy\\x20name") &&
        rt_field(model, "Saved version prefix: ", "0123456789ab") &&
        rbrief_warning(model, probe->confined);
    else ok = ok && rt_field(model, probe->adopted ? "Personal copy: " : "App: ",
        probe->adopted ? "/private/long/path/copy name" : "fixture-app") &&
        rt_field(model, "Saved version: ", version);
    bool close = false, redraw = false;
    return ok && rt_action(live, 0, &close, &redraw) && close;
}
static bool rbrief_case(bool adopted, const char *name, bool confined)
{
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    json_set_object(&reply.data);
    bool ok = json_push_kv_str(&reply.data, adopted ? "copy" : "destination", "/private/long/path/copy name") &&
        json_push_kv_str(&reply.data, "name", name) &&
        json_push_kv_str(&reply.data, "version", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    struct rbrief_probe probe = {.adopted = adopted, .confined = confined};
    if (ok) ok = app_receive_flow_test_ready_choices(&reply, rbrief_present, &probe, adopted, confined);
    ok = ok && probe.shown == 2 &&
        !strcmp(json_get_str(json_get(&reply.data, adopted ? "copy" : "destination")), "/private/long/path/copy name") &&
        !strcmp(json_get_str(json_get(&reply.data, "version")), "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    zcl_command_reply_free(&reply); return ok;
}
static bool rbrief_invalid(const char *path, const char *version)
{
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    json_set_object(&reply.data);
    bool ok = (!path || json_push_kv_str(&reply.data, "destination", path)) &&
        (!version || json_push_kv_str(&reply.data, "version", version));
    struct rbrief_probe probe = {0};
    if (ok) ok = !app_receive_flow_test_ready_choices(&reply, rbrief_present, &probe, false, true) &&
        probe.shown == 0 && !strcmp(reply.error.code, "CONTINUATION_UNAVAILABLE");
    zcl_command_reply_free(&reply); return ok;
}
static bool rbrief_bad_app(void)
{
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    json_set_object(&reply.data);
    bool ok = json_push_kv_str(&reply.data, "destination", "/private/copy name") &&
        json_push_kv_str(&reply.data, "name", "publisher/") &&
        json_push_kv_str(&reply.data, "version", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    struct rbrief_probe probe = {0};
    if (ok) ok = !app_receive_flow_test_ready_choices(&reply, rbrief_present, &probe, false, true) &&
        probe.shown == 1 && !strcmp(reply.error.code, "CONTINUATION_UNAVAILABLE");
    zcl_command_reply_free(&reply); return ok;
}
static int rbrief_cases(void)
{
    int failures = 0;
    TEST("ready choices preserve exact identity and reject invalid received inputs") {
        ASSERT(rbrief_case(true, "fixture-app", true)); ASSERT(rbrief_case(false, "publisher/fixture-app", true));
        ASSERT(rbrief_case(false, "fixture-app", false)); ASSERT(rbrief_case(true, "fixture-app", false));
        const char *valid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        ASSERT(rbrief_bad_app()); ASSERT(rbrief_invalid(NULL, valid)); ASSERT(rbrief_invalid("", valid));
        ASSERT(rbrief_invalid("/private/", valid)); ASSERT(rbrief_invalid("/private/copy", NULL));
        ASSERT(rbrief_invalid("/private/copy", "not-a-version"));
        ASSERT(rbrief_invalid("/private/copy", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeF"));
        PASS();
    } _test_next:;
    return failures;
}
static int rloc_cases(void)
{
    int failures = 0;
    TEST("receive failure shows retained location without hiding the error") {
        ASSERT(rloc_case("/retained/a b\\c\303\251", "/retained/a\\x20b\\\\c\\xc3\\xa9", false));
        ASSERT(rloc_case("/retained/adopted", "/retained/adopted", true));
        ASSERT(rloc_case(NULL, NULL, false));
        char long_path[4096]; memset(long_path, 'x', sizeof(long_path) - 1);
        long_path[sizeof(long_path) - 1] = 0;
        ASSERT(rloc_case(long_path, NULL, false));
        PASS();
    } _test_next:;
    return failures;
}
void app_receive_flow_test_notice_reveal(struct zcl_command_reply *reply, bool adopted, bool draft,
    app_confirm_presenter presenter, void *context, bool (*revealer)(void *, const char *));
enum rreveal_mode { RREVEAL_CLOSE, RREVEAL_EARLY, RREVEAL_SHOW, RREVEAL_FAIL, RREVEAL_UNAVAILABLE };
struct rreveal_probe {
    enum rreveal_mode mode;
    const char *path;
    unsigned calls, windows;
    bool available, exact, failure_notice, actions_ok;
};
static bool rreveal_open(void *context, const char *path)
{
    struct rreveal_probe *p = context;
    ++p->calls; p->exact = p->path && !strcmp(p->path, path);
    return p->mode != RREVEAL_FAIL;
}
static bool rreveal_visit(const struct zcl_present_window_live_view_v1 *live, uint32_t count)
{
    for (uint32_t i = 1; i < count; ++i) {
        bool close = false, redraw = false;
        if (!rt_action(live, 2, &close, &redraw) || close || !redraw) return false;
    }
    return true;
}
bool app_receive_flow_test_retry_notice(struct zcl_command_reply *reply,
                                       app_confirm_presenter presenter, void *context);
struct rtry_notice { bool choose, shown; };
static bool rtry_notice_present(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    struct rtry_notice *p = context; (void)pages;
    uint32_t count = 0; bool close = false, redraw = false;
    p->shown = !strcmp(model->actions[3].label, "Try build again") &&
        strstr(model->summary, "Fix the build tools") != NULL;
    if (!p->shown || !zcl_present_model_page_count_v1(model, &count, why, cap)) return false;
    if (p->choose && !rreveal_visit(live, count)) return false;
    return rt_action(live, p->choose ? 3 : 0, &close, &redraw) && close;
}
static bool rtry_notice_case(bool choose)
{
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    json_set_object(&reply.data);
    zcl_package_copy_fail(&reply, "PREVIEW_FAILED", true, "Tools unavailable", "fixture");
    struct rtry_notice p = {.choose = choose};
    bool requested = app_receive_flow_test_retry_notice(&reply, rtry_notice_present, &p);
    bool ok = p.shown && requested == choose && reply.error.mutated &&
        !strcmp(reply.error.code, "PREVIEW_FAILED");
    zcl_command_reply_free(&reply); return ok;
}
static bool rreveal_failure_view(struct rreveal_probe *p, const struct zcl_present_model_v1 *model,
                                 const struct zcl_present_window_live_view_v1 *live)
{
    bool error = false, location = false;
    for (uint32_t i = 0; i < model->item_count; ++i) {
        if (strstr(model->items[i].value, "Original error:")) error = true;
        if (strstr(model->items[i].value, "Copy location:")) location = true;
    }
    p->failure_notice = strstr(model->summary, "Could not open") &&
        !strcmp(model->actions[3].label, "Close") && error && location;
    bool close = false, redraw = false;
    return rt_action(live, 0, &close, &redraw) && close;
}
static bool rreveal_present_action(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    struct rreveal_probe *p = context; (void)pages;
    ++p->windows;
    if (p->windows == 2) return rreveal_failure_view(p, model, live);
    p->available = strcmp(model->actions[3].label, "Close") != 0;
    if (p->mode == RREVEAL_UNAVAILABLE) return false;
    uint32_t count = 0; bool close = false, redraw = false;
    if (!zcl_present_model_page_count_v1(model, &count, why, cap)) return false;
    if (p->mode == RREVEAL_EARLY) {
        if (count < 2 || !rt_action(live, 3, &close, &redraw) || close || !redraw) return false;
        return rt_action(live, 0, &close, &redraw) && close;
    }
    if (p->mode == RREVEAL_CLOSE) {
        if (!rreveal_visit(live, count)) return false;
        return rt_action(live, 0, &close, &redraw) && close;
    }
    return rreveal_visit(live, count) && rt_action(live, 3, &close, &redraw) && close;
}
static bool rreveal_present(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    struct rreveal_probe *p = context;
    bool ok = rreveal_present_action(context, model, pages, live, why, cap);
    p->actions_ok = p->actions_ok && ok;
    return ok;
}
static bool rreveal_observed(const struct rreveal_probe *p, bool available, unsigned calls)
{
    unsigned windows = p->mode == RREVEAL_FAIL ? 2u : 1u;
    return p->windows == windows && p->available == available &&
        (p->mode == RREVEAL_UNAVAILABLE ? !p->actions_ok : p->actions_ok) &&
        p->calls == calls && (!calls || p->exact) &&
        (p->mode != RREVEAL_FAIL || p->failure_notice);
}
static bool rreveal_result(const struct zcl_command_reply *reply, const struct rreveal_probe *p,
                           bool adopted, bool available, unsigned calls)
{
    return rreveal_observed(p, available, calls) && reply->error.mutated &&
        !strcmp(reply->error.code, "PREVIEW_FAILED") &&
        !strcmp(reply->error.message, "Original error: the saved copy remains unchanged and the operation was not repeated automatically.") &&
        !strcmp(json_get_str(json_get(&reply->data, "package_root")), "retained-package") &&
        (!p->path || !strcmp(json_get_str(json_get(&reply->data, adopted ? "copy" : "destination")), p->path));
}
static bool rreveal_case(const char *path, bool adopted, bool draft, enum rreveal_mode mode,
                         bool available, unsigned calls)
{
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    json_set_object(&reply.data);
    bool ok = !path || json_push_kv_str(&reply.data, adopted ? "copy" : "destination", path);
    ok = ok && json_push_kv_str(&reply.data, "name", "draft") &&
        json_push_kv_str(&reply.data, "version", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef") &&
        json_push_kv_str(&reply.data, "package_root", "retained-package");
    zcl_package_copy_fail(&reply, "PREVIEW_FAILED", true,
        "Original error: the saved copy remains unchanged and the operation was not repeated automatically.", "fixture");
    struct rreveal_probe p = {.mode = mode, .path = path, .actions_ok = true};
    if (ok) app_receive_flow_test_notice_reveal(&reply, adopted, draft, rreveal_present, &p, rreveal_open);
    ok = ok && rreveal_result(&reply, &p, adopted, available, calls);
    zcl_command_reply_free(&reply); return ok;
}
static int rreveal_cases(void)
{
    int failures = 0;
    TEST("failure notice reveals only on explicit confirmed action") {
#if defined(__APPLE__) || defined(__linux__)
        const char *path = "/retained/a b\\c\303\251";
        ASSERT(rreveal_case(path, false, false, RREVEAL_CLOSE, true, 0));
        char paged[421]; memset(paged, 'p', sizeof(paged) - 1);
        paged[0] = '/'; paged[sizeof(paged) - 1] = 0;
        ASSERT(rreveal_case(paged, false, false, RREVEAL_EARLY, true, 0));
        ASSERT(rreveal_case(paged, false, false, RREVEAL_SHOW, true, 1));
        ASSERT(rreveal_case(paged, false, false, RREVEAL_CLOSE, true, 0));
        ASSERT(rreveal_case(path, false, false, RREVEAL_SHOW, true, 1));
        ASSERT(rreveal_case(path, true, false, RREVEAL_SHOW, true, 1));
        ASSERT(rreveal_case(path, false, false, RREVEAL_FAIL, true, 1));
        ASSERT(rreveal_case(path, false, false, RREVEAL_UNAVAILABLE, true, 0));
        ASSERT(rreveal_case(path, false, true, RREVEAL_SHOW, false, 0));
#endif
        ASSERT(rreveal_case("relative", false, false, RREVEAL_SHOW, false, 0));
        ASSERT(rreveal_case("/", false, false, RREVEAL_SHOW, false, 0));
        ASSERT(rreveal_case("/retained/", false, false, RREVEAL_SHOW, false, 0));
        ASSERT(rreveal_case(NULL, false, false, RREVEAL_SHOW, false, 0));
        char long_path[4098]; memset(long_path, 'x', sizeof(long_path) - 1);
        long_path[0] = '/'; long_path[sizeof(long_path) - 1] = 0;
        ASSERT(rreveal_case(long_path, false, false, RREVEAL_SHOW, false, 0));
        PASS();
    } _test_next:;
    return failures;
}
#endif
bool app_receive_flow_test_retry_evidence(const struct app_receive_job_result *result,
                                          const struct json_value *wire);
bool app_receive_flow_test_retry_gate(const struct app_receive_job_result *result,
                                      const struct json_value *wire, unsigned flags);
bool app_receive_flow_test_retry_fit(struct zcl_command_reply *reply,
                                    const struct json_value *operations, size_t budget);
bool app_receive_flow_test_retry_report(struct zcl_command_reply *reply,
    const struct json_value *prior, const struct app_receive_job_result results[3],
    const struct json_value *wire, bool failed);
static bool rtry_pad(struct json_value *object, size_t size)
{
    if (!json_push_kv_str(object, "padding", "")) return false;
    size_t have = json_write(object, NULL, 0);
    if (!have || have > size || size - have > 4096u) return false;
    char fill[4097]; memset(fill, 'x', size - have); fill[size - have] = 0;
    json_set_str(&object->children[object->num_children - 1], fill);
    return json_write(object, NULL, 0) == size;
}
static bool rtry_max_wire(struct json_value *wire)
{
    static const char *const names[] = {"stage", "version", "package_root", "plan_id",
        "record_id", "image_sha3", "name", "ready_basis", "start_token", "mapped_proof"};
    static const char *const scalars[] = {"ready", "pid", "executed", "selection_revision"};
    char text[65], message[192]; memset(text, 'a', 64); text[64] = 0;
    memset(message, '"', sizeof(message) - 1); message[sizeof(message) - 1] = 0;
    struct json_value data, error; json_init(&data); json_set_object(&data);
    json_init(&error); json_set_object(&error);
    bool ok = true;
    for (size_t i = 0; ok && i < sizeof(names) / sizeof(names[0]); ++i)
        ok = json_push_kv_str(&data, names[i], text);
    for (size_t i = 0; ok && i < sizeof(scalars) / sizeof(scalars[0]); ++i)
        ok = json_push_kv_int(&data, scalars[i], INT64_MIN);
    ok = ok && json_push_kv_bool(&data, "make_ran", false) &&
        json_push_kv_bool(&data, "cache_hit", false) &&
        json_push_kv_str(&error, "message", message) && json_push_kv(wire, "data", &data) &&
        json_push_kv(wire, "error", &error) && json_push_kv_str(wire, "status", text);
    json_free(&error); json_free(&data); return ok;
}
/* Conservative serialization bound; these simultaneous maximum worker
 * fields do not assert that a real successful worker can produce them. */
static bool rbb_ordinary_maximum(bool failed)
{
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    struct json_value worker; json_init(&worker); json_set_object(&worker);
    bool ok = rtry_pad(&reply.data, 2048u) && rtry_max_wire(&worker);
    size_t receipt = json_write(&reply.data, NULL, 0);
    struct app_receive_job_result results[3] = {0};
    for (size_t i = 0; i < 3; ++i) {
        results[i].capture_status = INT_MIN; results[i].evidence.exit_code = INT_MIN;
        results[i].evidence.stderr_len = 128; results[i].evidence.stderr_observed = INT64_MAX;
        memset(results[i].evidence.stderr_tail, 0xff, 128);
    }
    ok = ok && app_receive_flow_test_ordinary_report(&reply, results, &worker, failed);
    size_t total = json_write(&reply.data, NULL, 0);
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "app.receive", NULL);
    struct zcl_command_budget_fixture fixture = {.budget_bytes = 14000u};
    char output[16385]; size_t usable = 0, bytes = 0;
    ok = ok && total >= receipt && total - receipt <= APP_RECEIVE_CONTINUATION_RESERVE && spec &&
        zcl_command_registry_test_success_budget(spec, &reply, &fixture, &usable, output, sizeof(output), &bytes) &&
        total <= usable && bytes && bytes <= fixture.budget_bytes;
    json_free(&worker); zcl_command_reply_free(&reply); return ok;
}
static bool rbuild_observed(const struct json_value *op, const char *key, int expected)
{
    const struct json_value *v = json_get(op, key);
    if (expected < 0) return !v;
    return v && v->type == JSON_BOOL && json_get_bool(v) == (expected != 0);
}
static bool rbuild_observation(const char *text, int made, int hit)
{
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    struct json_value worker; json_init(&worker);
    struct app_receive_job_result results[3] = {0};
    bool ok = json_read(&worker, text, strlen(text)) &&
        app_receive_flow_test_ordinary_report(&reply, results, &worker, false);
    const struct json_value *op = json_at(json_get(&reply.data, "operations"), 1);
    ok = ok && rbuild_observed(op, "make_ran", made) && rbuild_observed(op, "cache_hit", hit);
    json_free(&worker); zcl_command_reply_free(&reply); return ok;
}
static int rbuild_observations(void)
{
    int failures = 0;
    TEST("receive receipt distinguishes builds, cache hits and missing build evidence") {
        ASSERT(rbuild_observation("{\"data\":{\"make_ran\":true,\"cache_hit\":false}}", 1, 0));
        ASSERT(rbuild_observation("{\"data\":{\"make_ran\":false,\"cache_hit\":true}}", 0, 1));
        ASSERT(rbuild_observation("{\"data\":{}}", -1, -1));
        ASSERT(rbuild_observation("{\"data\":{\"make_ran\":1,\"cache_hit\":\"false\"}}", -1, -1));
        ASSERT(rbuild_observation("{\"error\":{\"facts\":{\"make_ran\":true,\"cache_hit\":false}}}", 1, 0));
        PASS();
    } _test_next:;
    return failures;
}
static bool rtry_large_rejected(void)
{
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    struct json_value prior, operations; json_init(&prior); json_set_object(&prior);
    json_init(&operations); json_set_array(&operations);
    bool ok = rtry_pad(&reply.data, 4096u) && rtry_pad(&prior, 2046u) &&
        json_push_back(&operations, &prior) && json_write(&operations, NULL, 0) == 2048u &&
        !app_receive_flow_test_retry_fit(&reply, &operations, 16384u);
    json_free(&operations); json_free(&prior); zcl_command_reply_free(&reply);
    return ok;
}
static bool rtry_budget_setup(struct zcl_command_reply *reply, struct json_value *prior,
                              struct json_value *operations, size_t data_size, size_t prior_size)
{
    return rtry_pad(&reply->data, data_size) &&
        json_push_kv_str(prior, "error_code", "ENV_UNAVAILABLE") &&
        json_push_kv_bool(prior, "error_mutated", false) && rtry_pad(prior, prior_size - 2u) &&
        json_push_back(operations, prior) && json_write(operations, NULL, 0) == prior_size;
}
static bool rtry_budget_edge(struct zcl_command_reply *reply, const struct json_value *ops, size_t threshold)
{
    return app_receive_flow_test_retry_fit(reply, ops, threshold) &&
        !app_receive_flow_test_retry_fit(reply, ops, threshold - 1u) &&
        !app_receive_flow_test_retry_fit(reply, ops, 0);
}
static bool rtry_budget_wire(struct zcl_command_reply *reply, const struct zcl_command_spec *spec,
                             const struct zcl_command_budget_fixture *fixture, size_t *usable)
{
    char output[16385]; size_t bytes = 0;
    return spec && zcl_command_registry_test_success_budget(spec, reply, fixture,
        usable, output, sizeof(output), &bytes) && bytes > 0 &&
        bytes <= (fixture->budget_bytes ? fixture->budget_bytes : 16384u);
}
static bool rtry_budget_case(bool failed, bool smaller)
{
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    struct json_value prior, operations, worker; json_init(&prior); json_set_object(&prior);
    json_init(&operations); json_set_array(&operations); json_init(&worker); json_set_object(&worker);
    size_t receipt_size = smaller ? 1024u : 2048u, prior_size = smaller ? 512u : 1024u;
    size_t threshold = receipt_size + 2u * prior_size + 10240u;
    bool ok = rtry_budget_setup(&reply, &prior, &operations, receipt_size, prior_size) &&
        rtry_budget_edge(&reply, &operations, threshold);
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "app.receive", NULL);
    struct zcl_command_budget_fixture fixture = {.authority_evidence = "fixture:\"\\\n",
        .debited_zat = INT64_MAX, .remaining_zat = INT64_MAX, .elapsed_us = INT64_MAX,
        .budget_bytes = smaller ? 14000u : 0, .presented = true, .alias = true};
    size_t usable = 0;
    if (smaller) ok = ok && rtry_budget_wire(&reply, spec, &fixture, &usable) &&
        app_receive_flow_test_retry_fit(&reply, &operations, usable);
    ok = ok && json_push_kv_str(&prior, "retry_choice", "try_again");
    struct app_receive_job_result results[3] = {0};
    for (size_t i = 0; i < 3; ++i) {
        results[i].capture_status = INT_MIN; results[i].evidence.exit_code = INT_MIN;
        results[i].evidence.stderr_len = 128; results[i].evidence.stderr_observed = INT64_MAX;
        memset(results[i].evidence.stderr_tail, 0xff, 128);
    }
    ok = ok && rtry_max_wire(&worker) &&
        app_receive_flow_test_retry_report(&reply, &prior, results, &worker, failed) &&
        json_write(&reply.data, NULL, 0) <= threshold;
    usable = 0;
    ok = ok && rtry_budget_wire(&reply, spec, &fixture, &usable);
    json_free(&worker); json_free(&operations); json_free(&prior); zcl_command_reply_free(&reply);
    return ok;
}
static bool rtry_wire(const char *text, struct json_value *wire)
{
    json_init(wire); return json_read(wire, text, strlen(text));
}
static bool rtry_wire_matrix(const struct app_receive_job_result *result)
{
    static const char *const cases[] = {
        "{\"command\":\"app.build\",\"ok\":false,\"status\":\"failed\",\"error\":{\"code\":\"ENV_UNAVAILABLE\",\"mutated\":false}}",
        "{\"command\":\"app.open\",\"ok\":false,\"status\":\"failed\",\"error\":{\"code\":\"ENV_UNAVAILABLE\",\"mutated\":false}}",
        "{\"command\":\"app.build\",\"ok\":false,\"status\":\"failed\",\"error\":{\"code\":\"ENV_UNAVAILABLE\",\"mutated\":true}}",
        "{\"command\":\"app.build\",\"ok\":false,\"status\":\"failed\",\"error\":{\"code\":\"ENV_UNAVAILABLE\"}}",
        "{\"command\":\"app.build\",\"ok\":false,\"status\":\"failed\",\"error\":{\"code\":\"OTHER\",\"mutated\":false}}",
        "{\"command\":\"app.build\",\"ok\":true,\"status\":\"failed\",\"error\":{\"code\":\"ENV_UNAVAILABLE\",\"mutated\":false}}",
        "{\"command\":\"app.build\",\"ok\":false,\"status\":\"passed\",\"error\":{\"code\":\"ENV_UNAVAILABLE\",\"mutated\":false}}"
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        struct json_value wire;
        bool ok = rtry_wire(cases[i], &wire) &&
            app_receive_flow_test_retry_evidence(result, &wire) == (i == 0);
        json_free(&wire);
        if (!ok) return false;
    }
    return true;
}
static bool rtry_transport_matrix(struct app_receive_job_result result, const struct json_value *wire)
{
    if (!app_receive_flow_test_retry_evidence(&result, wire)) return false;
    result.evidence.timed_out = true;
    if (app_receive_flow_test_retry_evidence(&result, wire)) return false;
    result.evidence.timed_out = false; result.evidence.stdout_truncated = true;
    if (app_receive_flow_test_retry_evidence(&result, wire)) return false;
    result.evidence.stdout_truncated = false; result.evidence.exit_observed = false;
    if (app_receive_flow_test_retry_evidence(&result, wire)) return false;
    result.evidence.exit_observed = true; result.evidence.stderr_complete = false;
    if (app_receive_flow_test_retry_evidence(&result, wire)) return false;
    result.evidence.stderr_complete = true; result.evidence.stdout_complete = false;
    if (app_receive_flow_test_retry_evidence(&result, wire)) return false;
    result.evidence.stdout_complete = true; result.evidence.exit_code = 1;
    return !app_receive_flow_test_retry_evidence(&result, wire);
}
static int rtry_matrix(void)
{
    int failures = 0; struct json_value wire;
    static const char text[] = "{\"command\":\"app.build\",\"ok\":false,\"status\":\"failed\",\"error\":{\"code\":\"ENV_UNAVAILABLE\",\"mutated\":false}}";
    TEST("retry classification requires complete nonmutating build failure") {
        struct app_receive_job_result result = {.capture_status = 2, .stdout_len = sizeof(text) - 1,
            .evidence = {.exit_observed = true, .exit_code = 2, .stdout_complete = true, .stderr_complete = true}};
        ASSERT(rtry_wire(text, &wire));
        ASSERT(rtry_wire_matrix(&result) && rtry_transport_matrix(result, &wire));
        ASSERT(app_receive_flow_test_retry_gate(&result, &wire, 0));
        for (unsigned flag = 1; flag <= 2048; flag <<= 1)
            ASSERT(!app_receive_flow_test_retry_gate(&result, &wire, flag));
        ASSERT(rtry_notice_case(false) && rtry_notice_case(true));
        ASSERT(rtry_budget_case(false, false) && rtry_budget_case(true, false));
        ASSERT(rtry_budget_case(false, true) && rtry_budget_case(true, true));
        ASSERT(rtry_large_rejected());
        json_free(&wire); PASS();
    } _test_next:;
    return failures;
}
#if defined(__linux__)
enum rdiag_mode { RDIAG_CLOSE, RDIAG_UNAVAILABLE, RDIAG_PRIOR_CLOSE, RDIAG_MISMATCH, RDIAG_CONTINUE, RDIAG_ALL_CONTINUE };
struct rdiag_presenter { unsigned progress, choices, recoveries, keep_choices; enum rdiag_mode mode; struct rloc_probe location; };
static bool rloc_encode(const char *path, char *out, size_t cap)
{
    size_t used = 0;
    for (const unsigned char *p = (const unsigned char *)path; *p; ++p) {
        char atom[5]; size_t n = 1;
        if (*p == '\\') { atom[0] = '\\'; atom[1] = '\\'; n = 2; }
        else if (*p <= 32 || *p > 126) {
            atom[0] = '\\'; atom[1] = 'x'; zcl_hex_encode(p, 1, atom + 2); n = 4;
        } else atom[0] = (char)*p;
        if (n >= cap - used) return false;
        memcpy(out + used, atom, n); used += n;
    }
    out[used] = 0; return true;
}
static bool rdiag_choose(const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_live_view_v1 *live)
{
    bool close = false, redraw = false; uint32_t count = 0; char why[128];
    if (!zcl_present_model_page_count_v1(model, &count, why, sizeof(why))) return false;
    for (uint32_t i = 1; i < count; ++i)
        if (!rt_action(live, 2, &close, &redraw) || close || !redraw) return false;
    return rt_action(live, 3, &close, &redraw) && close;
}
static bool rdiag_progress(struct rdiag_presenter *p,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    ++p->progress;
    if (p->mode == RDIAG_ALL_CONTINUE) {
        if (cap) { memset(why, '"', cap - 1); why[cap - 1] = 0; }
        return false;
    }
    if (p->progress == 2) {
        if (p->mode == RDIAG_PRIOR_CLOSE) {
            bool redraw = false, close = false;
            live->owner.update(live->owner.context, NULL, true, &redraw, &close);
        }
        if (cap > 1) { memset(why, 'x', cap - 1); why[1] = '\n'; why[cap - 1] = 0; }
        return false;
    }
    int64_t end = platform_time_monotonic_ms() + 30000;
    do {
        bool redraw = false, close = false;
        live->owner.update(live->owner.context, NULL, false, &redraw, &close);
        if (close) return true;
        platform_sleep_ms(1); /* real-clock: observe the actual worker */
    } while (platform_time_monotonic_ms() < end);
    return false;
}
static bool rdiag_present(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    struct rdiag_presenter *p = context;
    (void)pages;
    if (!strcmp(model->title, "Your copy is ready")) {
        ++p->choices; return rdiag_choose(model, live);
    }
    if (!strcmp(model->title, "Operation result retained")) {
        ++p->recoveries;
        if (p->mode == RDIAG_UNAVAILABLE) return false;
        if (p->mode == RDIAG_MISMATCH || p->mode == RDIAG_CONTINUE || p->mode == RDIAG_ALL_CONTINUE) return rdiag_choose(model, live);
        bool close = false, redraw = false;
        return rt_action(live, 0, &close, &redraw) && close;
    }
    if (!strcmp(model->title, "The next step did not finish")) {
        return rloc_present(&p->location, model, pages, live, why, cap);
    }
    if (!strcmp(model->title, "Preview opened")) {
        ++p->keep_choices; return rdiag_choose(model, live);
    }
    return rdiag_progress(p, live, why, cap);
}
static bool rdiag_failure(const struct json_value *second)
{
    const char *phase = json_get_str(json_get(second, "progress_failure_phase"));
    const char *error = json_get_str(json_get(second, "progress_error"));
    const char *stage = json_get_str(json_get(second, "stage"));
    const char *record = json_get_str(json_get(second, "record_id"));
    return phase && !strcmp(phase, "presenter") && error && strlen(error) == 255 &&
        error[0] == 'x' && error[1] == '?' && error[254] == 'x' &&
        stage && record && strlen(record) == 64;
}
static bool rdiag_recovery(const struct json_value *second, const struct rdiag_presenter *p)
{
    const char *decision = json_get_str(json_get(second, "progress_recovery"));
    const char *expected = p->mode == RDIAG_UNAVAILABLE ? "unavailable" :
        p->mode == RDIAG_MISMATCH ? "continue" : "close";
    return p->mode == RDIAG_PRIOR_CLOSE ? !json_get(second, "progress_recovery") && p->recoveries == 0 :
        decision && !strcmp(decision, expected) && p->recoveries == 1;
}
static bool rdiag_progress_result(const struct json_value *first, const struct json_value *second,
                                  const struct rdiag_presenter *p)
{
    return p->choices == 1 && p->progress == 2 && !json_get(first, "progress_error") &&
        json_get_bool(json_get(first, "progress_displayed")) &&
        !json_get_bool(json_get(second, "progress_displayed")) && rdiag_failure(second) && rdiag_recovery(second, p);
}
static bool rdiag_result(const struct zcl_command_reply *reply, const struct rdiag_presenter *p)
{
    const struct json_value *data = &reply->data, *ops = json_get(data, "operations");
    if (!ops || ops->type != JSON_ARR || json_size(ops) != 2) return false;
    const struct json_value *first = json_at(ops, 0), *second = json_at(ops, 1);
    const char *code = json_get_str(json_get(json_get(data, "continuation_error"), "code"));
    return rbuild_observed(second, "make_ran", 1) && rbuild_observed(second, "cache_hit", 0) &&
        rdiag_progress_result(first, second, p) &&
        code && !strcmp(code, p->mode == RDIAG_MISMATCH ? "PREVIEW_BUILD_MISMATCH" : "PROGRESS_UNAVAILABLE") && !json_get(data, "kept") &&
        !json_get_bool(json_get(data, "continuation_executed")) &&
        (p->mode == RDIAG_PRIOR_CLOSE || p->location.shown) && p->keep_choices == 0;
}
static void rdiag_debug(const struct zcl_command_reply *reply, const struct rdiag_presenter *p)
{
    const struct json_value *data = &reply->data, *ops = json_get(data, "operations");
    const struct json_value *second = ops && json_size(ops) > 1 ? json_at(ops, 1) : NULL;
    const char *code = json_get_str(json_get(json_get(data, "continuation_error"), "code"));
    const char *decision = json_get_str(json_get(second, "progress_recovery"));
    fprintf(stderr, "RECEIVE_RECOVERY mode=%d choices=%u progress=%u recovery=%u ops=%zu code=%s decision=%s close_notice=%d diagnostic=%d\n",
        p->mode, p->choices, p->progress, p->recoveries, ops ? json_size(ops) : 0,
        code ? code : "(none)", decision ? decision : "(none)",
        json_get_bool(json_get(second, "close_notice_failed")), rdiag_failure(second));
}
static bool rdiag_wrapper(const struct receive_fixture *f, const char *image, char *path, size_t cap)
{
    int n = snprintf(path, cap, "%s/receive-worker", f->world.root);
    if (n <= 0 || (size_t)n >= cap || strchr(image, '\'')) return false;
    FILE *file = fopen(path, "w");
    if (!file) return false;
    int wrote = fprintf(file, "#!/bin/sh\n'%s' \"$@\" | sed 's/\"stage\":\"commit\"/\"stage\":\"wrong\"/'\n", image);
    int closed = fclose(file);
    return wrote > 0 && closed == 0 && chmod(path, 0700) == 0;
}
static int rdiag_case(enum rdiag_mode mode)
{
    int failures = 0; struct receive_fixture f = {0}; char image[PATH_MAX];
    struct json_value input; json_init(&input);
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    TEST("receive retains bounded progress failure after successful build without opening") {
        ASSERT(realpath("build/bin/z23-dev", image));
        ASSERT(rt_setup(&f) && rt_input(&input, &f));
        struct zcl_command_request request = {.input = &input};
        struct rt_presenter receive = {.fixture = &f, .decision = RT_CONFIRM};
        zcl_test_app_receive_run(&request, &reply, rt_present, &receive);
        ASSERT(rt_expected_reply(&receive, &reply));
        char encoded[PATH_MAX * 4];
        const char *destination = json_get_str(json_get(&reply.data, "destination"));
        ASSERT(destination && rloc_encode(destination, encoded, sizeof(encoded)));
        char before_destination[PATH_MAX], before_version[65], before_package[65];
        const char *version = json_get_str(json_get(&reply.data, "version"));
        const char *package = json_get_str(json_get(&reply.data, "package_root"));
        ASSERT(version && package && strlen(destination) < sizeof(before_destination));
        ASSERT(strlen(version) == 64 && strlen(package) == 64);
        strcpy(before_destination, destination); strcpy(before_version, version);
        strcpy(before_package, package);
        struct rdiag_presenter presenter = {.mode = mode, .location = {.encoded = encoded}};
        char wrapper[PATH_MAX];
        ASSERT(mode != RDIAG_MISMATCH || rdiag_wrapper(&f, image, wrapper, sizeof(wrapper)));
        zcl_native_bridge_ensure_rpc();
        char old_dir[PATH_MAX]; (void)snprintf(old_dir, sizeof(old_dir), "%s", zcl_native_command_datadir());
        int old_port = zcl_native_command_rpc_port();
        zcl_native_bridge_bind_rpc(f.datadir, 39461);
        app_receive_flow_run_test(f.datadir, &reply, rdiag_present, &presenter,
                                  mode == RDIAG_MISMATCH ? wrapper : image);
        zcl_native_bridge_bind_rpc(old_dir, old_port);
        const struct json_value *error = json_get(&reply.data, "continuation_error");
        ASSERT(json_get_str(json_get(&reply.data, "destination")) &&
            !strcmp(json_get_str(json_get(&reply.data, "destination")), before_destination));
        ASSERT(json_get_str(json_get(&reply.data, "version")) &&
            !strcmp(json_get_str(json_get(&reply.data, "version")), before_version));
        ASSERT(json_get_str(json_get(&reply.data, "package_root")) &&
            !strcmp(json_get_str(json_get(&reply.data, "package_root")), before_package));
        if (mode != RDIAG_PRIOR_CLOSE) {
            ASSERT(json_get_bool(json_get(error, "received_copy_retained")));
            ASSERT(!json_get_bool(json_get(error, "automatic_retry")));
        }
        bool result = rdiag_result(&reply, &presenter);
        if (!result) rdiag_debug(&reply, &presenter);
        ASSERT(result);
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply); json_free(&input); return failures;
}
#endif
/* ── app.build build-form routing (recipe vs make fragment) ──────────── */

static const char k_meta_program[] =
    "{\n  \"schema\": 1,\n  \"name\": \"stub/tinyprog\",\n"
    "  \"semver\": \"0.1.0\",  \"language\": \"c23\",\n"
    "  \"license\": \"Apache-2.0\",  \"include_dir\": \"include\",\n"
    "  \"source_dir\": \"src\",  \"dependencies\": [],\n"
    "  \"programs\": [\"app/main.c\"]\n}\n";
static const char k_meta_tasks[] =
    "{\n  \"schema\": 1,\n  \"name\": \"ztasks/ztasks\",\n"
    "  \"semver\": \"0.1.0\",  \"language\": \"c23\",\n"
    "  \"license\": \"Apache-2.0\",  \"include_dir\": \"include\",\n"
    "  \"source_dir\": \"src\",  \"dependencies\": [],\n"
    "  \"programs\": [\"app/main.c\"]\n}\n";

/* One stub source tree's directories: the shared include/ and src/, plus
 * app/ when the variant declares a program. */
static bool abc_stub_dirs(struct abc_world *w, bool programs)
{
    static const char *const dirs[] = {"include", "src"};
    if (mkdir(w->src, 0700) != 0 || !abc_license(w->src)) return false;
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
        char dir[ABC_PATH];
        int n = snprintf(dir, sizeof(dir), "%s/%s", w->src, dirs[i]);
        if (n < 0 || (size_t)n >= sizeof(dir) || mkdir(dir, 0700) != 0) return false;
    }
    if (!programs) return true;
    char dir[ABC_PATH];
    int n = snprintf(dir, sizeof(dir), "%s/app", w->src);
    return n >= 0 && (size_t)n < sizeof(dir) && mkdir(dir, 0700) == 0;
}

/* One stub source tree in all three build forms this card distinguishes:
 * a make fragment (the original path), a zcode recipe with programs (the
 * package-lifecycle path), and neither (a fail-closed refusal). */
static bool abc_stub_variant(struct abc_world *w, bool makefile, bool programs)
{
    if (!abc_stub_dirs(w, programs)) return false;
    bool ok = abc_put(w->src, "zcode-package.json",
                      programs ? k_meta_program : k_meta) &&
        abc_put(w->src, "include/boost.h", "#define BOOST 1\n") &&
        /* A program package's translation units hold one main(), in app/:
         * src/ is the library the program links, as the verifier links it. */
        abc_put(w->src, "src/main.c",
                programs ? "int tinyprog_value(void) { return 7; }\n" : k_main);
    if (ok && programs) ok = abc_put(w->src, "app/main.c", k_main);
    if (ok && makefile) ok = abc_put(w->src, "Makefile", k_makefile);
    return ok;
}

static bool rt_setup_form(struct receive_fixture *f, bool makefile, bool programs)
{
    memset(f, 0, sizeof(*f));
    if (!test_mkdtemp(f->world.root, sizeof(f->world.root), "app_receive")) return false;
    (void)snprintf(f->world.src, sizeof(f->world.src), "%s/source", f->world.root);
    (void)snprintf(f->datadir, sizeof(f->datadir), "%s/bob data'quote", f->world.root);
    (void)snprintf(f->destination, sizeof(f->destination), "%s/bob-copy", f->world.root);
    (void)snprintf(f->file, sizeof(f->file), "%s/first.z23share", f->world.root);
    (void)snprintf(f->alternate, sizeof(f->alternate), "%s/second.z23share", f->world.root);
    (void)snprintf(f->backup, sizeof(f->backup), "%s/first.saved", f->world.root);
    (void)snprintf(f->key, sizeof(f->key), "%s/sender.key", f->world.root);
    char publisher[PLUGIN_HEX_PUBLIC_KEY + 1];
    return abc_stub_variant(&f->world, makefile, programs) &&
        plugin_keygen(f->key, publisher) == PLUGIN_OK &&
        rt_bundle(f, f->file, 1);
}

/* Use the same signed release, tree and publisher for both seals and for
 * the unsealed control. Only the share envelope changes during review. */
static bool rt_seal(const struct receive_fixture *f, const char *output,
                    uint8_t variant, char signer[65])
{
    size_t len = 0;
    uint8_t *bytes = zcl_native_source_bundle_read(f->alternate, &len);
    if (!bytes) return false;
    struct vcs_package_share share;
    const char *why = NULL;
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.receive.v1");
    uint8_t seed[72] = {variant}, pk[appb_key_size], sk[appb_secret_size], fingerprint[32];
    bool ok = vcs_package_share_load(&share, bytes, len, &why) &&
        zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_192S, seed, sizeof(seed),
            pk, sizeof(pk), sk, sizeof(sk)) == ZCL_SLHDSA_OK &&
        zcl_package_bundle_write_pq(output, f->world.src, share.tree, &share.wires, sk, &reply);
    memory_cleanse(sk, sizeof(sk));
    if (ok) {
        appb_publisher_fingerprint(pk, fingerprint);
        zcl_hex_encode(fingerprint, sizeof(fingerprint), signer);
    }
    zcl_command_reply_free(&reply);
    vcs_package_share_cleanup(&share);
    free(bytes);
    return ok;
}
static int rt_sealed_case(void)
{
    int failures = 0;
    struct receive_fixture f = {0};
    TEST("app.receive requires review of the full SLH-DSA signer and rejects a replaced seal") {
        char other[sizeof(f.alternate)], signer[65];
        ASSERT(rt_setup_form(&f, true, false));
        ASSERT(rename(f.file, f.alternate) == 0);
        ASSERT(rt_seal(&f, f.file, 1, f.pq_signer));
        ASSERT(rt_attempt(&f, RT_CANCEL));
        ASSERT(rt_attempt(&f, RT_EARLY));
        ASSERT(rt_attempt(&f, RT_DOWNGRADE));
        int n = snprintf(other, sizeof(other), "%s/other.z23share", f.world.root);
        ASSERT(n > 0 && (size_t)n < sizeof(other));
        ASSERT(rt_seal(&f, other, 2, signer) && strcmp(signer, f.pq_signer));
        memcpy(f.alternate, other, (size_t)n + 1u);
        ASSERT(rt_attempt(&f, RT_STALE));
        ASSERT(rt_attempt(&f, RT_CONFIRM));
        ASSERT(rt_received(&f));
        PASS();
    } _test_next:;
    if (f.world.root[0] && test_rm_rf_recursive(f.world.root) != 0) ++failures;
    return failures;
}

static bool rt_setup_tasks(struct receive_fixture *f)
{
    memset(f, 0, sizeof(*f));
    if (!test_mkdtemp(f->world.root, sizeof(f->world.root), "app_receive")) return false;
    (void)snprintf(f->world.src, sizeof(f->world.src), "%s/source", f->world.root);
    (void)snprintf(f->datadir, sizeof(f->datadir), "%s/bob-data", f->world.root);
    (void)snprintf(f->destination, sizeof(f->destination), "%s/bob-copy", f->world.root);
    (void)snprintf(f->file, sizeof(f->file), "%s/first.z23share", f->world.root);
    (void)snprintf(f->alternate, sizeof(f->alternate), "%s/second.z23share", f->world.root);
    (void)snprintf(f->backup, sizeof(f->backup), "%s/first.saved", f->world.root);
    (void)snprintf(f->key, sizeof(f->key), "%s/sender.key", f->world.root);
    char publisher[PLUGIN_HEX_PUBLIC_KEY + 1];
    return abc_stub_dirs(&f->world, true) &&
        abc_put(f->world.src, "zcode-package.json", k_meta_tasks) &&
        abc_put(f->world.src, "include/boost.h", "#define BOOST 1\n") &&
        abc_put(f->world.src, "src/main.c", "int ztasks_value(void) { return 7; }\n") &&
        abc_put(f->world.src, "app/main.c", k_main) &&
        plugin_keygen(f->key, publisher) == PLUGIN_OK && rt_bundle(f, f->file, 1);
}

static bool rz_text(const struct zcl_command_reply *reply, const char *key,
                    const char *want)
{
    const char *got = json_get_str(json_get(&reply->data, key));
    return got && !strcmp(got, want);
}

static bool rz_root(const struct zcl_command_reply *reply, const char *key,
                    const char *want)
{
    const char *got = json_get_str(json_get(&reply->data, key));
    return got && strlen(got) == 64 && !strcmp(got, want);
}

/* The commit reply's build identity: built through the recipe form, no make
 * ran, nothing executed, and the installed program is named. */
static bool rz_commit_fields(const struct zcl_command_reply *built,
                             const struct receive_fixture *f)
{
    const char *program = json_get_str(json_get(&built->data, "program"));
    const char *receipt = json_get_str(json_get(&built->data, "receipt_id"));
    const char *digest = json_get_str(json_get(&built->data, "artifact_sha3"));
    return built->status == ZCL_COMMAND_STATUS_PASSED &&
        rz_text(built, "stage", "commit") &&
        rz_text(built, "recipe_program", "bin/tinyprog") &&
        rz_root(built, "package_root", f->package) &&
        json_get_bool(json_get(&built->data, "recipe_build")) &&
        !json_get_bool(json_get(&built->data, "make_ran")) &&
        !json_get_bool(json_get(&built->data, "executed")) &&
        program && !strcmp(program, "bin/tinyprog") &&
        receipt && strlen(receipt) == 64 &&
        digest && strlen(digest) == 64;
}

/* The tasks preview offer candidate mirrors the verified receipt exactly. */
static bool rz_commit_offer(const struct zcl_command_reply *built,
                            const struct receive_fixture *f)
{
    const char *receipt = json_get_str(json_get(&built->data, "receipt_id"));
    const char *digest = json_get_str(json_get(&built->data, "artifact_sha3"));
    return rz_root(built, "preview_root", f->package) &&
        rz_root(built, "preview_receipt", receipt) &&
        rz_text(built, "preview_program", "bin/tinyprog") &&
        rz_text(built, "artifact_sha3", digest);
}

/* The recipe plan: the routing is visible, the package root matches the
 * received release, and a plan_id is returned for confirm. */
static bool rz_plan_fields(const struct zcl_command_reply *reply,
                           const struct receive_fixture *f, char plan[65])
{
    const char *plan_id = json_get_str(json_get(&reply->data, "plan_id"));
    bool ok = reply->status == ZCL_COMMAND_STATUS_PASSED &&
        rz_text(reply, "stage", "plan") &&
        rz_text(reply, "recipe_program", "bin/tinyprog") &&
        rz_root(reply, "package_root", f->package) &&
        json_get_bool(json_get(&reply->data, "recipe_build")) &&
        plan_id && strlen(plan_id) == 64;
    if (ok) memcpy(plan, plan_id, 65);
    return ok;
}

static int rz_build_case(bool makefile, bool programs)
{
    int failures = 0;
    struct receive_fixture f = {0};
    struct json_value input; json_init(&input);
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    TEST(programs ? "app.build routes a no-Makefile program release through "
                    "the zcode package lifecycle"
                  : "app.build refuses a copy with neither Makefile nor a "
                    "zcode recipe with programs") {
        ASSERT(rt_setup_form(&f, makefile, programs));
        ASSERT(rt_attempt(&f, RT_CONFIRM));
        ASSERT(rt_input(&input, &f) &&
            json_push_kv_str(&input, "copy", f.destination) &&
            json_push_kv_int(&input, "now_unix", 20400));
        struct zcl_command_request request = {.input = &input};
        zcl_native_handle_app_build(&request, &reply);
        if (!programs) {
            ASSERT(rt_failed_with(&reply, "NO_BUILD_FORM"));
            const char *message = reply.error.message;
            ASSERT(message && strstr(message, "Makefile") &&
                strstr(message, "zcode recipe"));
            PASS();
        } else {
            char plan[65];
            ASSERT(rz_plan_fields(&reply, &f, plan));
            ASSERT(json_push_kv_str(&input, "plan_id", plan) &&
                json_push_kv_bool(&input, "confirm", true));
            struct zcl_command_reply built;
            zcl_command_reply_init(&built, "zcl.app_receive.v1");
            zcl_native_handle_app_build(&request, &built);
            bool ok = rz_commit_fields(&built, &f) && rz_commit_offer(&built, &f);
            if (!ok)
                fprintf(stderr, "RECIPE_BUILD status=%d code=%s msg=%s why=%s stage=%s\n",
                    built.status, built.error.code, built.error.message,
                    built.error.evidence,
                    json_get_str(json_get(&built.data, "stage")));
            ASSERT(ok);
            PASS();
        }
    } _test_next:;
    zcl_command_reply_free(&reply); json_free(&input); return failures;
}

/* The share open opens the kept recipe install to a preview (nothing
 * spawned, so no pid and nothing settled), binds the exact installed
 * identity to the build, and retains both the recipe build evidence and
 * the outer preview offer with its app invoke next action. */
static bool rz_open_observed(const struct json_value *observation,
                             const struct receive_fixture *f)
{
    const struct json_value *data = json_get(observation, "data");
    const char *digest = json_get_str(json_get(data, "image_sha3"));
    const char *stage = json_get_str(json_get(data, "stage"));
    const char *root = json_get_str(json_get(data, "package_root"));
    return data && stage && !strcmp(stage, "commit") && root &&
        !strcmp(root, f->package) && digest && strlen(digest) == 64 &&
        json_get_bool(json_get(data, "executed")) &&
        !json_get_bool(json_get(data, "settled_alive"));
}
/* The build evidence carries the recipe contract: the routing, the bin/
 * program and the tasks preview candidate bound to the received release. */
static bool rz_open_build_offer(const struct json_value *build,
                                const struct receive_fixture *f)
{
    const char *program = json_get_str(json_get(build, "recipe_program"));
    const char *offer = json_get_str(json_get(build, "preview_program"));
    const char *root = json_get_str(json_get(build, "preview_root"));
    return build && json_get_bool(json_get(build, "recipe_build")) &&
        program && offer && root && f->package[0] &&
        !strcmp(program, "bin/tinyprog") && !strcmp(offer, "bin/tinyprog") &&
        strlen(root) == 64 && !strcmp(root, f->package);
}
static bool rz_hint_fields(const struct json_value *input, const struct receive_fixture *f,
                           const char *receipt, const char *program, const char *digest)
{
    const char *dir = json_get_str(json_get(input, "datadir"));
    const char *root = json_get_str(json_get(input, "package_root"));
    const char *r = json_get_str(json_get(input, "receipt_id"));
    const char *prog = json_get_str(json_get(input, "program"));
    const char *hash = json_get_str(json_get(input, "artifact_sha3"));
    const char *text = json_get_str(json_get(input, "input_text"));
    return dir && !strcmp(dir, f->datadir) && root && !strcmp(root, f->package) &&
        r && !strcmp(r, receipt) && prog && !strcmp(prog, program) && hash &&
        !strcmp(hash, digest) && text && !strcmp(text, "list") &&
        json_get_bool(json_get(input, "accept_execution"));
}

static bool rz_hint_identity(const char *next, const struct receive_fixture *f,
                             const char *receipt, const char *program, const char *digest)
{
    const char *p = strstr(next, " --input\\=");
    if (!p) return false;
    p += strlen(" --input\\=");
    char wire[2 * APP_COPY_BUILD_PATH + 1024]; size_t n = 0;
    while (*p && *p != 32 && n + 1 < sizeof(wire)) {
        if (*p == 92 && !*++p) return false;
        wire[n++] = *p++;
    }
    wire[n] = 0;
    struct json_value input = {0};
    bool ok = json_read(&input, wire, n);
    if (ok) ok = rz_hint_fields(&input, f, receipt, program, digest);
    json_free(&input); return ok;
}

static bool rz_open_preview_offer(const struct zcl_command_reply *reply,
                                  const struct receive_fixture *f,
                                  const char *digest)
{
    const char *root = json_get_str(json_get(&reply->data, "preview_root"));
    const char *receipt = json_get_str(json_get(&reply->data, "preview_receipt"));
    const char *program = json_get_str(json_get(&reply->data, "preview_program"));
    const char *artifact = json_get_str(json_get(&reply->data, "artifact_sha3"));
    const char *next = json_get_str(json_get(&reply->data, "next"));
    return root && !strcmp(root, f->package) && receipt && strlen(receipt) == 64 &&
        program && !strcmp(program, "bin/tinyprog") &&
        artifact && !strcmp(artifact, digest) && next &&
        strstr(next, "app invoke package") && strstr(next, f->package) &&
        rz_hint_identity(next, f, receipt, program, digest);
}

static bool rz_open_offer(const struct zcl_command_reply *reply,
                          const struct receive_fixture *f)
{
    const struct json_value *open = json_get(&reply->data, "open_observation");
    const struct json_value *build = json_get(&reply->data, "build");
    const struct json_value *pid = json_get(&reply->data, "pid");
    const char *digest = json_get_str(json_get(&reply->data, "image_sha3"));
    const char *opened = json_get_str(json_get(json_get(open, "data"),
                                               "image_sha3"));
    return reply->status == ZCL_COMMAND_STATUS_PASSED &&
        json_get_bool(json_get(&reply->data, "executed")) &&
        json_get_bool(json_get(&reply->data, "build_matches_open")) &&
        (!pid || (pid->type == JSON_INT && json_get_int(pid) == 0)) &&
        rz_open_observed(open, f) && rz_open_build_offer(build, f) &&
        digest && opened && !strcmp(digest, opened) &&
        rz_open_preview_offer(reply, f, digest);
}

static bool rz_receive_file(struct receive_fixture *f, const char *path,
                            struct zcl_command_reply *reply)
{
    struct json_value input; json_init(&input); json_set_object(&input);
    bool ok = json_push_kv_str(&input, "file", path) &&
        json_push_kv_str(&input, "destination", f->destination) &&
        json_push_kv_str(&input, "datadir", f->datadir);
    struct zcl_command_request request = {.input = &input};
    if (ok) zcl_native_handle_app_receive_copy(&request, reply);
    const char *id = json_get_str(json_get(&reply->data, "plan_id"));
    char plan[65] = {0};
    if (reply->status == ZCL_COMMAND_STATUS_PASSED && id && strlen(id) == 64)
        memcpy(plan, id, 65);
    ok = plan[0] && json_push_kv_str(&input, "plan_id", plan) &&
        json_push_kv_bool(&input, "confirm", true);
    zcl_command_reply_free(reply);
    zcl_command_reply_init(reply, "zcl.app_receive_open.v1");
    if (ok) zcl_native_handle_app_receive_copy(&request, reply);
    json_free(&input);
    return reply->status == ZCL_COMMAND_STATUS_PASSED;
}

static int rz_competing_release_case(void)
{
    int failures = 0;
    struct receive_fixture f = {0};
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive_open.v1");
    TEST("Tasks receive refuses to build a competing release for one root") {
        ASSERT(rt_setup_tasks(&f));
        char original_key[900], second_key[900], publisher[PLUGIN_HEX_PUBLIC_KEY + 1];
        (void)snprintf(original_key, sizeof(original_key), "%s", f.key);
        (void)snprintf(second_key, sizeof(second_key), "%s/competitor.key", f.world.root);
        ASSERT(plugin_keygen(second_key, publisher) == PLUGIN_OK);
        (void)snprintf(f.key, sizeof(f.key), "%s", second_key);
        f.release_namespace = "competitor/ztasks";
        ASSERT(rt_bundle(&f, f.alternate, 2));
        f.release_namespace = NULL;
        (void)snprintf(f.key, sizeof(f.key), "%s", original_key);
        ASSERT(rz_receive_file(&f, f.alternate, &reply));
        zcl_command_reply_free(&reply);
        zcl_command_reply_init(&reply, "zcl.app_receive_open.v1");
        ASSERT(!rz_receive_file(&f, f.file, &reply));
        ASSERT_STR_EQ(reply.error.code, "RELEASE_IDENTITY_MISMATCH");
        ASSERT(!json_get_bool(json_get(&reply.data, "preview_offered")));
        ASSERT(!json_get_bool(json_get(&reply.data, "executed")));
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply);
    return failures;
}

/* Use the actual build, a fresh read-only open plan, and the committed
 * preview. Change one identity at a time while keeping the same package
 * and version, including a different receipt for byte-identical output. */
static bool rz_open_binding(const struct zcl_command_reply *reply, const struct receive_fixture *f)
{
    const struct json_value *build = json_get(&reply->data, "build");
    const char *kv[] = {"copy", zcl_app_inner_str(reply, "copy"), "datadir", f->datadir};
    struct json_value in;
    struct zcl_command_reply run;
    bool ok = zcl_app_inner_call_built("app.run.copy", &in, zcl_app_input(&in, kv, 4), &run);
    const char *offer[] = {"preview_root", "preview_receipt", "preview_program", "artifact_sha3"};
    for (size_t i = 0; ok && i < sizeof(offer) / sizeof(offer[0]); ++i) {
        const struct json_value *v = json_get(&reply->data, offer[i]);
        ok = v && json_push_kv(&run.data, offer[i], v);
    }
    ok = ok && zcl_test_receive_recipe_matches(build, &run.data, true) &&
        zcl_test_receive_recipe_matches(build, &run.data, false);
    static const struct { const char *key; bool plan; } changes[] = {
        {"plan_id", true}, {"recipe_program", true}, {"image_sha3", true},
        {"recipe_root", false}, {"preview_receipt", false}, {"preview_program", false},
        {"artifact_sha3", false}
    };
    for (size_t i = 0; ok && i < sizeof(changes) / sizeof(changes[0]); ++i) {
        struct json_value changed = {0};
        const char *key = changes[i].key;
        struct json_value *v = json_copy_checked(&changed, &run.data) ? json_get_mut(&changed, key) : NULL;
        if (v) json_set_str(v, strstr(key, "program") ? "bin/probe" : f->release);
        ok = zcl_package_copy_str(&changed, key) &&
            !zcl_test_receive_recipe_matches(build, &changed, changes[i].plan);
        json_free(&changed);
    }
    zcl_command_reply_free(&run);
    return ok;
}

/* `z23 app open FILE.z23share` of a recipe-form release: the receive/open
 * launch stage completes to the kept install's preview, never a
 * spawn-and-wait window wait. */
static int rz_open_case(void)
{
    int failures = 0;
    struct receive_fixture f = {0};
    struct json_value input; json_init(&input);
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive_open.v1");
    TEST("app.receive-copy opens a recipe-form share to the preview offer") {
        char plan[65] = {0};
        ASSERT(rt_setup_form(&f, false, true));
        ASSERT(rt_input(&input, &f));
        struct zcl_command_request request = {.input = &input};
        zcl_native_handle_app_receive_copy(&request, &reply);
        const char *id = json_get_str(json_get(&reply.data, "plan_id"));
        ASSERT(reply.status == ZCL_COMMAND_STATUS_PASSED && id && strlen(id) == 64);
        memcpy(plan, id, 64);
        ASSERT(json_push_kv_str(&input, "plan_id", plan) &&
            json_push_kv_bool(&input, "confirm", true));
        zcl_command_reply_free(&reply);
        zcl_command_reply_init(&reply, "zcl.app_receive_open.v1");
        zcl_native_handle_app_receive_copy(&request, &reply);
        if (!rz_open_offer(&reply, &f))
            fprintf(stderr, "RECIPE_OPEN status=%d code=%s msg=%s\n",
                reply.status, reply.error.code, reply.error.message);
        ASSERT(rz_open_offer(&reply, &f));
        ASSERT(rz_open_binding(&reply, &f));
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply); json_free(&input); return failures;
}

struct rt_sequence_view { bool consent, notice; };
static bool rt_sequence_present(void *context, const struct zcl_present_model_v1 *m,
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    struct rt_sequence_view *view = context;
    if (!strcmp(m->request_id, "receive-copy")) return rt_progress_present(m, pages, live);
    if (!strcmp(m->request_id, "receive-stale")) {
        view->notice = strstr(m->summary, "newer release") && strstr(m->summary, "updated share");
        bool close = false, redraw = false;
        return rt_action(live, 0, &close, &redraw) && close;
    }
    uint32_t count = 0; struct rt_presenter p = {.decision = RT_CONFIRM};
    if (!zcl_present_model_page_count_v1(m, &count, why, cap) || count < 2 ||
        !rt_page_through(&p, live, count)) return false;
    view->consent = true;
    return rt_finish(&p, live);
}
static bool rt_sequence_attempt(struct receive_fixture *f, const char *file,
    const char *destination, struct rt_sequence_view *view, struct zcl_command_reply *reply)
{
    struct json_value input; json_init(&input); json_set_object(&input);
    bool ok = json_push_kv_str(&input, "file", file) &&
        json_push_kv_str(&input, "datadir", f->datadir) &&
        json_push_kv_str(&input, "destination", destination) && json_push_kv_int(&input, "day", 20400);
    struct zcl_command_request request = {.input = &input};
    if (ok) zcl_test_app_receive_run(&request, reply, rt_sequence_present, view);
    json_free(&input); return ok;
}
static bool rt_sequence_trust(const char *copy_path, const char *datadir,
    struct zcl_package_receive_trust *trust)
{
    struct zcl_package_copy copy;
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.test.receive.v1");
    bool opened = zcl_package_copy_open_selected_as(copy_path, ZCL_PACKAGE_COPY_READ, &copy, &reply, "test", NULL);
    bool ok = opened && zcl_package_receive_trust_read(datadir, copy.fork_version, copy.parent_release, trust);
    if (opened) zcl_package_copy_close(&copy);
    zcl_command_reply_free(&reply); return ok;
}
static int rt_stale_sequence_case(void)
{
    int failures = 0; struct receive_fixture f;
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    TEST("older signed release is refused with an actionable native notice") {
        ASSERT(rt_setup(&f));
        char newer[900]; ASSERT(snprintf(newer, sizeof(newer), "%s/newer-copy", f.world.root) > 0);
        struct rt_sequence_view first = {0}, stale = {0};
        ASSERT(rt_sequence_attempt(&f, f.alternate, newer, &first, &reply));
        ASSERT(first.consent && !first.notice && reply.status == ZCL_COMMAND_STATUS_PASSED && reply.error.mutated);
        struct zcl_package_receive_trust before = {0}, after = {0};
        ASSERT(rt_sequence_trust(newer, f.datadir, &before));
        zcl_command_reply_free(&reply); zcl_command_reply_init(&reply, "zcl.app_receive.v1");
        ASSERT(rt_sequence_attempt(&f, f.file, f.destination, &stale, &reply));
        ASSERT(stale.consent && stale.notice && rt_failed_with(&reply, "RECEIVE_STORE_REFUSED") && !reply.error.mutated);
        ASSERT(strstr(reply.error.evidence, "stale-publisher-sequence"));
        struct stat st; ASSERT(lstat(f.destination, &st) != 0 && errno == ENOENT);
        ASSERT(lstat(newer, &st) == 0 && S_ISDIR(st.st_mode));
        ASSERT(rt_sequence_trust(newer, f.datadir, &after) && !memcmp(&before, &after, sizeof(before)));
        zcl_command_reply_free(&reply); zcl_command_reply_init(&reply, "zcl.app_receive.v1");
        struct rt_sequence_view missing = {0};
        ASSERT(rt_sequence_attempt(&f, f.backup, f.destination, &missing, &reply));
        ASSERT(!missing.notice && !missing.consent && reply.status != ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated);
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply); return failures;
}

static int rt_wrong_network_case(void)
{
    int failures = 0; struct receive_fixture f;
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    TEST("a share for another network names the profile mismatch") {
        ASSERT(rt_setup(&f));
        f.chain_id = "zclassic-regtest";
        ASSERT(rt_bundle(&f, f.backup, 1));
        struct rt_sequence_view wrong = {0};
        bool attempted = rt_sequence_attempt(&f, f.backup, f.destination, &wrong, &reply);
        ASSERT(attempted && wrong.consent && !wrong.notice);
        ASSERT(rt_failed_with(&reply, "RECEIVE_STORE_REFUSED") && !reply.error.mutated);
        ASSERT(strstr(reply.error.message, "network") && strstr(reply.error.message, "profile"));
        ASSERT(rt_absent(&f));
        zcl_command_reply_free(&reply); zcl_command_reply_init(&reply, "zcl.app_receive.v1");
        struct rt_sequence_view matching = {0};
        ASSERT(rt_sequence_attempt(&f, f.file, f.destination, &matching, &reply));
        ASSERT(matching.consent && reply.status == ZCL_COMMAND_STATUS_PASSED && reply.error.mutated);
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply); return failures;
}

static int rz_plan_identity_case(void)
{
    int failures = 0;
    const char *keys[] = {"publisher_fingerprint", "release_id", "package_root"};
    TEST("receive plan must match every verified identity field") {
        for (unsigned scenario = 0; scenario < 10; ++scenario) {
            struct zcl_command_reply a, b, result;
            zcl_command_reply_init(&a, "test.verify");
            zcl_command_reply_init(&b, "test.plan");
            zcl_command_reply_init(&result, "test.result");
            ASSERT(json_push_kv_bool(&a.data, "pq_verified", false));
            ASSERT(json_push_kv_bool(&b.data, "pq_verified", false));
            ASSERT(json_push_kv_str(&b.data, "plan_id", "plan"));
            for (unsigned i = 0; i < 3; ++i) {
                if (scenario != 1 + i) ASSERT(json_push_kv_str(&a.data, keys[i], "same"));
                if (scenario != 4 + i) ASSERT(json_push_kv_str(&b.data, keys[i], scenario == 7 + i ? "different" : "same"));
            }
            bool same = zcl_test_receive_plan_accept(&a, &b, &result);
            ASSERT(same == (scenario == 0));
            if (!same) {
                ASSERT_STR_EQ(result.error.code, "RELEASE_IDENTITY_MISMATCH");
                ASSERT(!result.error.mutated);
            }
            zcl_command_reply_free(&a); zcl_command_reply_free(&b);
            zcl_command_reply_free(&result);
        }
        PASS();
    } _test_next:;
    return failures;
}

/* The plan reply's cross-device portability metadata, as a client reads it
 * before anything is kept: build_mode and cross_device_portable name the
 * build form the confirm will route, and customized is a real JSON bool
 * that is true only when the verified release names a parent root. */
static const char *rz_portability_note(const char *mode)
{
    if (strcmp(mode, "recipe") == 0)
        return "recipe: builds portably on Linux, macOS and Windows with Z23";
    if (strcmp(mode, "makefile") == 0)
        return "makefile: requires a compatible host build toolchain on the "
               "receiving device";
    return "none: neither Makefile nor recipe with buildable programs found";
}

static bool rz_plan_portability_ok(const struct zcl_command_reply *reply,
                                   const char *mode, bool portable,
                                   bool customized)
{
    const struct json_value *d = &reply->data;
    const struct json_value *customized_v = json_get(d, "customized");
    const struct json_value *portable_v = json_get(d, "cross_device_portable");
    const char *stage = json_get_str(json_get(d, "stage"));
    const char *note = json_get_str(json_get(d, "cross_device_note"));
    return reply->status == ZCL_COMMAND_STATUS_PASSED && stage &&
        strcmp(stage, "plan") == 0 &&
        customized_v && customized_v->type == JSON_BOOL &&
        json_get_bool(customized_v) == customized &&
        portable_v && portable_v->type == JSON_BOOL &&
        json_get_bool(portable_v) == portable &&
        !strcmp(json_get_str(json_get(d, "build_mode")), mode) &&
        note && strcmp(note, rz_portability_note(mode)) == 0;
}

static bool rz_plan_portability(struct receive_fixture *f, const char *mode,
                                bool portable, bool customized)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    bool ran = rt_input(&input, f);
    struct zcl_command_request request = {.input = &input};
    if (ran) zcl_native_handle_app_receive_copy(&request, &reply);
    bool ok = ran && rz_plan_portability_ok(&reply, mode, portable, customized);
    if (!ok)
        printf("  [portability status=%d code=%s stage=%s mode=%s]\n",
               reply.status, reply.error.code,
               json_get_str(json_get(&reply.data, "stage")),
               json_get_str(json_get(&reply.data, "build_mode")));
    zcl_command_reply_free(&reply);
    json_free(&input);
    return ok;
}

/* The verify leaf's own reply names the build mode of its single verified
 * read of the file: the plan's classification comes from that reply and
 * never from a second opening of the file after it, so no swap between
 * the verify and the plan can make the two disagree. */
static bool rz_verify_mode(const struct receive_fixture *f, const char *mode)
{
    struct json_value in;
    struct zcl_command_reply reply;
    json_init(&in);
    json_set_object(&in);
    zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    bool ok = json_push_kv_str(&in, "file", f->file) &&
        zcl_app_inner_call("zcode.package.bundle.verify", &in, &reply, NULL) &&
        reply.status == ZCL_COMMAND_STATUS_PASSED &&
        strcmp(json_get_str(json_get(&reply.data, "build_mode")), mode) == 0;
    if (!ok)
        printf("  [verify mode=%s code=%s]\n",
               json_get_str(json_get(&reply.data, "build_mode")),
               reply.error.code);
    zcl_command_reply_free(&reply);
    json_free(&in);
    return ok;
}

/* The makefile-form fixture whose release names a non-zero parent root: a
 * customized derivative rather than an unmodified original. */
static bool rt_setup_parented(struct receive_fixture *f)
{
    if (!rt_setup_form(f, true, true)) return false;
    f->parent_release_hex =
        "2222222222222222222222222222222222222222222222222222222222222222";
    int n = rt_bundle(f, f->alternate, 1)
        ? snprintf(f->file, sizeof(f->file), "%s", f->alternate) : -1;
    return n > 0 && (size_t)n < sizeof(f->file);
}

static int rz_portability_case(void)
{
    int failures = 0;
    struct receive_fixture f = {0};
    TEST("receive-copy plan reports cross-device portability and customization") {
        ASSERT(rt_setup_form(&f, true, true));
        ASSERT(rz_plan_portability(&f, "makefile", false, false));
        ASSERT(rz_verify_mode(&f, "makefile"));
        ASSERT(test_rm_rf_recursive(f.world.root) == 0);
        memset(&f, 0, sizeof(f));
        ASSERT(rt_setup_form(&f, false, true));
        ASSERT(rz_plan_portability(&f, "recipe", true, false));
        ASSERT(rz_verify_mode(&f, "recipe"));
        ASSERT(test_rm_rf_recursive(f.world.root) == 0);
        memset(&f, 0, sizeof(f));
        /* No Makefile and a recipe with no programs: neither build form,
         * so nothing is claimed portable. */
        ASSERT(rt_setup_form(&f, false, false));
        ASSERT(rz_plan_portability(&f, "none", false, false));
        ASSERT(rz_verify_mode(&f, "none"));
        ASSERT(test_rm_rf_recursive(f.world.root) == 0);
        memset(&f, 0, sizeof(f));
        /* A lowercase "makefile" without a recipe does not match app.build's
         * exact root "Makefile" rule, so verify and receive-copy agree with
         * app.build (NO_BUILD_FORM) and report "none". */
        ASSERT(rt_setup_form(&f, false, false) &&
               abc_put(f.world.src, "makefile", k_makefile));
        int moved = rt_bundle(&f, f.alternate, 2)
            ? snprintf(f.file, sizeof(f.file), "%s", f.alternate) : -1;
        ASSERT(moved > 0 && (size_t)moved < sizeof(f.file));
        ASSERT(rz_plan_portability(&f, "none", false, false));
        ASSERT(rz_verify_mode(&f, "none"));
        ASSERT(test_rm_rf_recursive(f.world.root) == 0);
        memset(&f, 0, sizeof(f));
        ASSERT(rt_setup_parented(&f));
        ASSERT(rz_plan_portability(&f, "makefile", false, true));
        PASS();
    } _test_next:;
    if (f.world.root[0] && test_rm_rf_recursive(f.world.root) != 0) ++failures;
    return failures;
}

int test_app_receive(void)
{
    int failures = rz_plan_identity_case();
    failures += rt_sealed_case();
    failures += rz_portability_case();
    failures += rt_wrap_cases();
    failures += rb_cases();
    failures += rt_stale_sequence_case();
    failures += rt_wrong_network_case();
    struct receive_fixture f;
    TEST("app.receive requires all-page native confirmation and rechecks the exact signed file") {
        ASSERT(rt_setup(&f));
        for (unsigned mismatch = 0; mismatch <= 3; ++mismatch)
            ASSERT(rt_expected_identity(&f, mismatch));
        for (enum rt_decision d = RT_CANCEL; d < RT_CONFIRM; ++d)
            ASSERT(rt_attempt(&f, d));
        ASSERT(rt_attempt(&f, RT_CONFIRM));
        ASSERT(rt_received(&f));
        PASS();
    } _test_next:;
    failures += rg_cases();
    failures += rr_cases();
    failures += rp_cases();
    failures += rpb_receipt_reserve();
    failures += rbb_receive_budget();
    failures += rd_defaults();
    failures += rd_overrides();
    failures += rd_inputs();
    failures += rd_parents();
    failures += rd_home_permissions();
    failures += rd_home_aliases();
    failures += rbrief_cases();
    failures += rloc_cases();
    failures += rreveal_cases();
    failures += rtry_matrix();
    failures += rbuild_observations();
    if (!rbb_ordinary_maximum(false) || !rbb_ordinary_maximum(true)) ++failures;
#if defined(__linux__)
    failures += rdiag_case(RDIAG_CLOSE);
#endif
    failures += rz_build_case(false, true);
    failures += rz_build_case(false, false);
    failures += rz_competing_release_case();
    failures += rz_open_case();
    /* Native harness owns fixture retirement; preserve failed state for diagnosis. */
    return failures;
}
/* Real Linux native window, over the actual stdio MCP adapter. No package
 * code is executed. Display/processes belong exclusively to this fixture. */
#if defined(__linux__) && defined(ZCL_TESTING)
#include "command/native_app_launch.h"
#include "platform/process_lifecycle.h"
#include "platform/time_compat.h"
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <dirent.h>
#include <signal.h>
#include <sys/wait.h>

#include "test/app_ui_fixture.h"
struct ru_env { const char *key; char *saved; };
struct ru_run {
    struct app_ui_child display, server, driver;
    int input, output;
    char display_name[32], driver_image[PATH_MAX], line[65536];
    const struct receive_fixture *fixture;
    bool file_only;
    bool cli_default;
};
static bool ru_read_line(int fd, char *out, size_t cap, int timeout)
{
    size_t used = 0;
    int64_t end = platform_time_monotonic_ms() + timeout;
    while (used + 1 < cap) {
        int64_t left = end - platform_time_monotonic_ms();
        if (left <= 0) return false;
        struct pollfd p = {.fd = fd, .events = POLLIN};
        int ready = poll(&p, 1, (int)left);
        if (ready < 0 && errno == EINTR) continue;
        char c;
        if (ready <= 0 || read(fd, &c, 1) != 1) return false;
        if (c == '\n') { out[used] = 0; return true; }
        out[used++] = c;
    }
    return false;
}
static bool ru_write(int fd, const char *text)
{
    size_t len = strlen(text), at = 0;
    int64_t end = platform_time_monotonic_ms() + 5000;
    while (at < len) {
        int64_t left = end - platform_time_monotonic_ms();
        if (left <= 0) return false;
        struct pollfd p = {.fd = fd, .events = POLLOUT};
        int ready = poll(&p, 1, (int)left);
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0) return false;
        ssize_t n = write(fd, text + at, len - at);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n <= 0) return false;
        at += (size_t)n;
    }
    return true;
}
static int ru_log(const struct ru_run *r, const char *name)
{
    char path[1100];
    int n = snprintf(path, sizeof(path), "%s/%s", r->fixture->world.root, name);
    return n > 0 && (size_t)n < sizeof(path) ? open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600) : -1;
}
static bool ru_xvfb(struct ru_run *r)
{
    int fd[2];
    if (!app_ui_pipe(fd)) return false;
    int log = ru_log(r, "native-window-xvfb.log");
    /* Keep one server across gaps between short-lived dialog/driver clients.
     * Cleanup owns its lifetime; Xvfb must not reset when the last client closes.
     * displayfd on stdout is the private readiness pipe. */
    const char *argv[] = {"/usr/bin/Xvfb", "-displayfd", "1", "-nolisten", "tcp", "-noreset",
        "-screen", "0", "1280x800x24", NULL};
    bool ok = log >= 0 && app_ui_spawn(&r->display, argv, log, fd[1], log);
    close(fd[1]); if (log >= 0) close(log);
    char number[12];
    ok = ok && ru_read_line(fd[0], number, sizeof(number), 15000);
    close(fd[0]);
    if (!ok || !number[0]) return false;
    for (const char *p = number; *p; ++p) if (*p < '0' || *p > '9') return false;
    int n = snprintf(r->display_name, sizeof(r->display_name), ":%s", number);
    return n > 0 && (size_t)n < sizeof(r->display_name) && app_ui_image_live(&r->display) &&
        setenv("DISPLAY", r->display_name, 1) == 0 && unsetenv("WAYLAND_DISPLAY") == 0;
}
static bool ru_server(struct ru_run *r)
{
    int in[2], out[2]; char image[PATH_MAX];
    if (!realpath("build/bin/z23-dev", image) || !app_ui_pipe(in)) return false;
    if (!app_ui_pipe(out)) { close(in[0]); close(in[1]); return false; }
    int log = ru_log(r, "native-window-mcp.log");
    char binding[sizeof(r->fixture->datadir) + 16];
    int n = snprintf(binding, sizeof(binding), "--datadir=%s", r->fixture->datadir);
    const char *argv[] = {image, "mcp", "serve", r->file_only ? binding : NULL, NULL};
    bool ok = n > 0 && (size_t)n < sizeof(binding) && log >= 0 &&
        app_ui_spawn(&r->server, argv, in[0], out[1], log);
    close(in[0]); close(out[1]); if (log >= 0) close(log);
    r->input = in[1]; r->output = out[0];
    return ok && fcntl(r->input, F_SETFL, O_NONBLOCK) == 0;
}
static bool ru_initialize(struct ru_run *r)
{
    static const char init[] = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"receive-window-test\",\"version\":\"1\"}}}\n";
    if (!ru_write(r->input, init) || !ru_read_line(r->output, r->line, sizeof(r->line), 15000)) return false;
    struct json_value doc; json_init(&doc);
    bool ok = json_read(&doc, r->line, strlen(r->line)) && json_get(json_get(&doc, "result"), "serverInfo");
    json_free(&doc);
    return ok && app_ui_image_live(&r->server) && ru_write(r->input,
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n");
}
static bool ru_request_fields(const struct ru_run *r, int id,
    struct json_value *args, struct json_value *params, struct json_value *req)
{
    const struct receive_fixture *f = r->fixture;
    bool ok = json_push_kv_str(args, "file", f->file);
    if (!r->file_only) ok = ok && json_push_kv_str(args, "datadir", f->datadir) &&
        json_push_kv_str(args, "destination", f->destination);
    ok = ok && json_push_kv_str(params, "name", "apps_receive") && json_push_kv(params, "arguments", args);
    return ok && json_push_kv_str(req, "jsonrpc", "2.0") && json_push_kv_int(req, "id", id) &&
        json_push_kv_str(req, "method", "tools/call") && json_push_kv(req, "params", params);
}
static bool ru_request(struct ru_run *r, int id)
{
    struct json_value args, params, req;
    json_init(&args); json_init(&params); json_init(&req);
    json_set_object(&args); json_set_object(&params); json_set_object(&req);
    bool ok = ru_request_fields(r, id, &args, &params, &req);
    char wire[8192]; size_t n = ok ? json_write(&req, wire, sizeof(wire) - 1) : 0;
    if (n && n < sizeof(wire) - 1) { wire[n++] = '\n'; wire[n] = 0; ok = ru_write(r->input, wire); }
    else ok = false;
    json_free(&req); json_free(&params); json_free(&args); return ok;
}
static bool ru_driver(struct ru_run *r, const char *action, bool pixels)
{
    int log = ru_log(r, "native-window-driver.log");
    const char *argv[] = {r->driver_image, "--title=Receive this app copy?", action,
        "--timeout-ms=5000", pixels ? "--expect-pixels-change" : NULL, NULL};
    bool ok = log >= 0 && app_ui_spawn(&r->driver, argv, log, log, log);
    if (log >= 0) close(log);
    uint32_t code = UINT32_MAX;
    ok = ok && app_ui_wait(&r->driver, 7000, &code) == PLATFORM_PROCESS_WAIT_EXITED && code == 0;
    bool stopped = app_ui_stop(&r->driver);
    return ok && stopped;
}
/* The title is unique on this fixture's display; no shared desktop is ever
 * addressed. Driver count checks bracket all physical keyboard actions. */
static bool ru_window(struct ru_run *r, bool exists)
{
    return ru_driver(r, exists ? "--expect-count=1" : "--expect-count=0", false);
}
/* Before consent, the 0755 operator HOME remains empty and unchanged; it is
 * distinct from the missing private app datadir beneath it. */
static bool ru_home_unchanged(const struct ru_run *r)
{
    if (!r->file_only) return true;
    const char *home = getenv("HOME"); struct stat st;
    if (!home || lstat(home, &st) != 0 || !S_ISDIR(st.st_mode) || (st.st_mode & 0777) != 0755) return false;
    DIR *dir = opendir(home);
    if (!dir) return false;
    bool empty = true; struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) { empty = false; break; }
    }
    bool ok = empty && errno == 0;
    return closedir(dir) == 0 && ok;
}
static bool ru_pending(struct ru_run *r)
{
    struct pollfd p = {.fd = r->output, .events = POLLIN};
    int rc; do { rc = poll(&p, 1, 0); } while (rc < 0 && errno == EINTR);
    return rc == 0 && app_ui_image_live(&r->server) && rt_absent(r->fixture) && ru_home_unchanged(r);
}
static bool ru_pages(struct ru_run *r, uint32_t count)
{
    /* Live input starts unfocused; first Tab selects Cancel=0. */
    if (!ru_driver(r, "--key=tab", true)) return false;
    /* Three more Tabs reach Confirm=3. */
    for (unsigned i = 0; i < 3; ++i) if (!ru_driver(r, "--key=tab", true)) return false;
    /* The refused confirm now guides: it jumps to the first unseen page, so
     * the pixels change instead of the window sitting silent. */
    if (!ru_driver(r, "--key=enter", true) || !ru_window(r, true) || !ru_pending(r)) return false;
    /* From Confirm, wrap Cancel -> Back -> Next. Enter keeps Next focus.
     * The refused confirm already landed on page 1, so the remaining
     * Next presses cover pages 2..count-1. */
    for (unsigned i = 0; i < 3; ++i) if (!ru_driver(r, "--key=tab", true)) return false;
    for (uint32_t page = 2; page < count; ++page)
        if (!ru_driver(r, "--key=enter", true) || !ru_pending(r)) return false;
    return ru_driver(r, "--key=tab", true) && ru_driver(r, "--key=enter", false);
}
static const char *ru_string(const struct json_value *d, const char *key)
{
    const char *s = json_get_str(json_get(d, key)); return s ? s : "";
}
static bool ru_directory_mode(const char *path, mode_t mode)
{
    struct stat st;
    return path && lstat(path, &st) == 0 && S_ISDIR(st.st_mode) &&
        (st.st_mode & 07777) == mode;
}
static bool ru_committed_modes(const struct ru_run *r)
{
    if (!r->file_only) return true;
    char copies[sizeof(r->fixture->datadir) + 16];
    int n = snprintf(copies, sizeof(copies), "%s/copies", r->fixture->datadir);
    return n > 0 && (size_t)n < sizeof(copies) &&
        ru_directory_mode(getenv("HOME"), 0755) &&
        ru_directory_mode(r->fixture->datadir, 0700) && ru_directory_mode(copies, 0700);
}
static bool ru_commit_data(const struct ru_run *r, const struct json_value *d)
{
    const struct receive_fixture *f = r->fixture;
    const struct json_value *executed = json_get(d, "executed");
    return executed && executed->type == JSON_BOOL && !json_get_bool(executed) &&
        !strcmp(ru_string(d, "stage"), "commit") &&
        !strcmp(ru_string(d, "release_id"), f->release) && !strcmp(ru_string(d, "package_root"), f->package) &&
        !strcmp(ru_string(d, "publisher_fingerprint"), f->publisher) &&
        !strcmp(ru_string(d, "destination"), f->destination) && ru_string(d, "trust_record")[0] && rt_received(f);
}
static bool ru_reply_decode(const struct json_value *outer, int id, struct json_value *inner)
{
    const struct json_value *result = json_get(outer, "result");
    const struct json_value *error = json_get(result, "isError"), *reply_id = json_get(outer, "id");
    const char *text = json_get_str(json_get(json_at(json_get(result, "content"), 0), "text"));
    return reply_id && reply_id->type == JSON_INT && reply_id->val.i == id &&
        error && error->type == JSON_BOOL && !json_get_bool(error) && text &&
        json_read(inner, text, strlen(text)) && !strcmp(ru_string(inner, "status"), "passed");
}
static bool ru_result(struct ru_run *r, int id, bool committed)
{
    if (!ru_read_line(r->output, r->line, sizeof(r->line), 15000)) return false;
    struct json_value outer, inner; json_init(&outer); json_init(&inner);
    bool ok = json_read(&outer, r->line, strlen(r->line)) && ru_reply_decode(&outer, id, &inner);
    const struct json_value *data = json_get(&inner, "data");
    if (ok) ok = committed ? ru_commit_data(r, data) :
        (!strcmp(ru_string(data, "status"), "canceled") && rt_absent(r->fixture) && ru_home_unchanged(r));
    printf("APP_RECEIVE_UI id=%d committed=%d result=%s\n", id, committed, r->line);
    json_free(&inner); json_free(&outer);
    return ok && ru_window(r, false);
}
struct ru_count { struct rt_presenter present; uint32_t count; };
static bool ru_count_cancel(void *context, const struct zcl_present_model_v1 *m,
    const struct zcl_present_window_pages_v1 *pages, const struct zcl_present_window_live_view_v1 *live,
    char *why, size_t cap)
{
    struct ru_count *c = context;
    return zcl_present_model_page_count_v1(m, &c->count, why, cap) &&
        rt_present(&c->present, m, pages, live, why, cap);
}
static bool ru_page_count(struct receive_fixture *f, uint32_t *count)
{
    struct json_value input;
    json_init(&input);
    if (!rt_input(&input, f)) { json_free(&input); return false; }
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.test.receive-count.v1");
    struct zcl_command_request req = {.input = &input};
    struct ru_count c = {.present = {.fixture = f, .decision = RT_CANCEL}};
    zcl_test_app_receive_run(&req, &reply, ru_count_cancel, &c);
    bool ok = c.present.observed && c.count > 1 && c.count <= ZCL_PRESENT_MODEL_PAGES_MAX &&
        reply.status == ZCL_COMMAND_STATUS_PASSED && !reply.error.mutated &&
        !strcmp(ru_string(&reply.data, "status"), "canceled") && rt_absent(f);
    *count = c.count;
    zcl_command_reply_free(&reply); json_free(&input); return ok;
}
static bool ru_env_save(struct ru_env *env, size_t count, size_t *saved)
{
    *saved = 0;
    for (size_t i = 0; i < count; ++i) {
        const char *s = getenv(env[i].key); env[i].saved = s ? strdup(s) : NULL;
        if (s && !env[i].saved) return false;
        *saved = i + 1;
    }
    return true;
}
static bool ru_env_restore(struct ru_env *env, size_t count)
{
    bool ok = true;
    for (size_t i = 0; i < count; ++i) {
        int rc = env[i].saved ? setenv(env[i].key, env[i].saved, 1) : unsetenv(env[i].key);
        if (rc) ok = false;
        free(env[i].saved);
    }
    return ok;
}
static bool ru_environment(struct receive_fixture *f)
{
    const char *keys[] = {"HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "XDG_CACHE_HOME", "XDG_DATA_HOME"};
    const char *names[] = {"home", "config", "state", "runtime", "cache", "data"};
    for (size_t i = 0; i < sizeof(keys)/sizeof(keys[0]); ++i) {
        char path[1100]; int n = snprintf(path, sizeof(path), "%s/%s", f->world.root, names[i]);
        if (n <= 0 || (size_t)n >= sizeof(path) || mkdir(path, 0700) != 0 || setenv(keys[i], path, 1) != 0) return false;
    }
    return unsetenv("XAUTHORITY") == 0 && setenv("ZCL_CLI_TEST_NO_SERVICE_LOOKUP", "1", 1) == 0;
}
static bool ru_file_only_setup(struct receive_fixture *f)
{
    const char *home = getenv("HOME");
    if (!home || chmod(home, 0755) != 0) return false;
    int n = snprintf(f->datadir, sizeof(f->datadir), "%s/private-app-data", home);
    if (n <= 0 || (size_t)n >= sizeof(f->datadir) || n > 511) return false;
    n = snprintf(f->destination, sizeof(f->destination), "%s/copies/tinyapp-1", f->datadir);
    return n > 0 && (size_t)n < sizeof(f->destination) && rt_absent(f);
}
static bool ru_cleanup(struct ru_run *r)
{
    if (r->input >= 0) close(r->input);
    if (r->output >= 0) close(r->output);
    r->input = r->output = -1;
    bool driver = app_ui_stop(&r->driver), server = app_ui_stop(&r->server), display = app_ui_stop(&r->display);
    return driver && server && display;
}
/* Direct exec, not a shell or the positional receive/build/run shortcut.
 * --json is only a response control; datadir is a private fixture override. */
static bool ru_cli_option(char *out, size_t cap, const char *key, const char *value)
{
    int n = snprintf(out, cap, "--%s=%s", key, value);
    return n > 0 && (size_t)n < cap;
}
static bool ru_cli_start(struct ru_run *r)
{
    int out[2]; char image[PATH_MAX];
    char file[sizeof(r->fixture->file) + 8], datadir[sizeof(r->fixture->datadir) + 16];
    if (!ru_cli_option(file, sizeof(file), "file", r->fixture->file) ||
        !ru_cli_option(datadir, sizeof(datadir), "datadir", r->fixture->datadir) ||
        !realpath("build/bin/z23-dev", image) || !app_ui_pipe(out)) return false;
    int log = ru_log(r, "native-window-cli.log");
    int input = open("/dev/null", O_RDONLY | O_CLOEXEC);
    const char *argv[] = {image, "app", "receive", file, "--json",
        r->cli_default ? NULL : datadir, NULL};
    bool ok = log >= 0 && input >= 0 && app_ui_spawn(&r->server, argv, input, out[1], log);
    close(out[1]); if (log >= 0) close(log); if (input >= 0) close(input);
    r->output = out[0];
    return ok;
}
static bool ru_budget_cli_start(struct ru_run *r)
{
    int out[2]; char image[PATH_MAX];
    char file[sizeof(r->fixture->file) + 8], datadir[sizeof(r->fixture->datadir) + 16];
    if (!ru_cli_option(file, sizeof(file), "file", r->fixture->file) ||
        !ru_cli_option(datadir, sizeof(datadir), "datadir", r->fixture->datadir) ||
        !realpath("build/bin/z23-dev", image) || !app_ui_pipe(out)) return false;
    int log = ru_log(r, "receive-budget-cli.log"), input = open("/dev/null", O_RDONLY | O_CLOEXEC);
    const char *argv[] = {image, "app", "receive", file, datadir, "--preview", "--budget-bytes=2048", "--json", NULL};
    bool ok = log >= 0 && input >= 0 && app_ui_spawn(&r->server, argv, input, out[1], log);
    close(out[1]); if (log >= 0) close(log); if (input >= 0) close(input);
    r->output = out[0]; return ok;
}
static bool ru_budget_cli_result(struct ru_run *r)
{
    if (!ru_read_line(r->output, r->line, sizeof(r->line), 15000)) return false;
    struct json_value doc; json_init(&doc);
    bool ok = json_read(&doc, r->line, strlen(r->line));
    const struct json_value *error = json_get(&doc, "error"), *mutated = json_get(error, "mutated");
    ok = ok && !strcmp(ru_string(error, "code"), "BUDGET_TOO_SMALL") && mutated &&
        mutated->type == JSON_BOOL && !json_get_bool(mutated) && rt_absent(r->fixture);
    uint32_t code = 0;
    bool exited = app_ui_wait(&r->server, 5000, &code) == PLATFORM_PROCESS_WAIT_EXITED && code != 0;
    json_free(&doc); return ok && exited && ru_window(r, false);
}
static int ru_budget_cli_case(void)
{
    int failures = 0; size_t saved = 0;
    struct ru_env env[] = {{"HOME", NULL}, {"XDG_CONFIG_HOME", NULL}, {"XDG_STATE_HOME", NULL},
        {"XDG_RUNTIME_DIR", NULL}, {"XDG_CACHE_HOME", NULL}, {"XDG_DATA_HOME", NULL},
        {"DISPLAY", NULL}, {"WAYLAND_DISPLAY", NULL}, {"XAUTHORITY", NULL}, {"ZCL_CLI_TEST_NO_SERVICE_LOOKUP", NULL}};
    struct receive_fixture f = {0}; struct ru_run r = {.input = -1, .output = -1, .fixture = &f};
    TEST("CLI preview refuses an insufficient measured budget before native confirmation") {
        ASSERT(ru_env_save(env, sizeof(env)/sizeof(env[0]), &saved));
        ASSERT(rt_setup(&f) && ru_environment(&f));
        ASSERT(realpath("build/bin/native_ui_driver", r.driver_image) && ru_xvfb(&r));
        ASSERT(ru_budget_cli_start(&r) && ru_budget_cli_result(&r));
        PASS();
    } _test_next:;
    bool clean = ru_cleanup(&r);
    if (!ru_env_restore(env, saved) || !clean) ++failures;
    return failures;
}
static bool ru_cli_no_build(const struct ru_run *r)
{
    char path[sizeof(r->fixture->datadir) + 16];
    int n = snprintf(path, sizeof(path), "%s/app_build", r->fixture->datadir);
    return n > 0 && (size_t)n < sizeof(path) && rd_absent_path(path);
}
static bool ru_cli_result(struct ru_run *r, bool committed)
{
    if (!ru_read_line(r->output, r->line, sizeof(r->line), 15000)) return false;
    struct json_value reply; json_init(&reply);
    bool ok = json_read(&reply, r->line, strlen(r->line)) &&
        !strcmp(ru_string(&reply, "command"), "app.receive") &&
        !strcmp(ru_string(&reply, "status"), "passed");
    const struct json_value *success = json_get(&reply, "ok");
    ok = ok && success && success->type == JSON_BOOL && json_get_bool(success);
    const struct json_value *data = json_get(&reply, "data");
    if (ok) ok = committed ? ru_commit_data(r, data) :
        (!strcmp(ru_string(data, "status"), "canceled") && rt_absent(r->fixture) && ru_home_unchanged(r));
    printf("APP_RECEIVE_UI transport=cli committed=%d result=%s\n", committed, r->line);
    json_free(&reply);
    uint32_t code = UINT32_MAX;
    bool exited = app_ui_wait(&r->server, 5000, &code) == PLATFORM_PROCESS_WAIT_EXITED && code == 0;
    close(r->output); r->output = -1;
    return ok && exited && ru_window(r, false) && ru_cli_no_build(r);
}
static bool ru_cli_filename(struct receive_fixture *f)
{
    char path[sizeof(f->file)];
    int n = snprintf(path, sizeof(path), "%s/space %% \"quote\" 'single' $(touch PWNED);literal.z23share", f->world.root);
    if (n <= 0 || (size_t)n >= sizeof(path) || rename(f->file, path) != 0) return false;
    memcpy(f->file, path, (size_t)n + 1);
    return true;
}
static bool ru_transport_start(struct ru_run *r, bool cli)
{
    return cli || (ru_server(r) && ru_initialize(r));
}
static bool ru_transport_request(struct ru_run *r, bool cli, int id)
{
    return cli ? ru_cli_start(r) : ru_request(r, id);
}
static bool ru_transport_result(struct ru_run *r, bool cli, int id, bool committed)
{
    return cli ? ru_cli_result(r, committed) : ru_result(r, id, committed);
}

static bool ru_cli_default_setup(struct receive_fixture *f)
{
    const char *home = getenv("HOME");
    if (!home || unsetenv("ZCL_DATADIR") != 0) return false;
    /* z23-dev startup uses ZCL_CLI_DEFAULT_DATADIR under ZCL_DEV_BUILD.
     * This is an expectation only: no input or bridge binding is installed. */
    int n = snprintf(f->datadir, sizeof(f->datadir), "%s/.zclassic-c23-dev", home);
    if (n <= 0 || (size_t)n >= sizeof(f->datadir)) return false;
    n = snprintf(f->destination, sizeof(f->destination), "%s/copies/tinyapp-1", f->datadir);
    return n > 0 && (size_t)n < sizeof(f->destination) && rt_absent(f);
}
/* Preserve mode setup order; each failed setup still aborts before display
 * or child launch and flows through ru_case cleanup. */
static bool ru_case_modes(struct receive_fixture *f, bool file_only,
    bool cli, bool cli_default)
{
    if (cli && !ru_cli_filename(f)) return false;
    if (file_only && !ru_file_only_setup(f)) return false;
    return !cli_default || ru_cli_default_setup(f);
}
static int ru_case(bool file_only, bool cli, bool cli_default)
{
    int failures = 0; size_t saved = 0;
    struct ru_env env[] = {{"HOME", NULL}, {"XDG_CONFIG_HOME", NULL}, {"XDG_STATE_HOME", NULL},
        {"XDG_RUNTIME_DIR", NULL}, {"XDG_CACHE_HOME", NULL}, {"XDG_DATA_HOME", NULL},
        {"DISPLAY", NULL}, {"WAYLAND_DISPLAY", NULL},
        {"XAUTHORITY", NULL}, {"ZCL_CLI_TEST_NO_SERVICE_LOOKUP", NULL}, {"ZCL_DATADIR", NULL}};
    struct receive_fixture f = {0};
    struct ru_run r = {.input = -1, .output = -1, .fixture = &f, .file_only = file_only, .cli_default = cli_default};
    struct sigaction old_pipe, ignore_pipe = {.sa_handler = SIG_IGN}; bool signal_saved = false;
    uint32_t pages = 0;
    printf("APP_RECEIVE_UI transport=%s request=%s default_home=%d\n", cli ? "cli" : "mcp", file_only ? "file-only" : "explicit-paths", cli_default);
    TEST("actual MCP or typed CLI receive uses native Xvfb confirmation, cancel and exact trusted checkout") {
        ASSERT(ru_env_save(env, sizeof(env)/sizeof(env[0]), &saved));
        ASSERT(sigemptyset(&ignore_pipe.sa_mask) == 0 && sigaction(SIGPIPE, &ignore_pipe, &old_pipe) == 0);
        signal_saved = true;
        ASSERT(rt_setup(&f));
        ASSERT(ru_environment(&f));
        ASSERT(ru_case_modes(&f, file_only, cli, cli_default));
        ASSERT(ru_home_unchanged(&r));
        ASSERT(ru_page_count(&f, &pages));
        ASSERT(ru_home_unchanged(&r));
        ASSERT(realpath("build/bin/native_ui_driver", r.driver_image));
        ASSERT(ru_xvfb(&r));
        ASSERT(ru_transport_start(&r, cli));
        ASSERT(ru_transport_request(&r, cli, 2) && ru_window(&r, true) && ru_pending(&r));
        ASSERT(ru_driver(&r, "--key=enter", false)); /* initial Cancel */
        ASSERT(ru_transport_result(&r, cli, 2, false));
        ASSERT(ru_transport_request(&r, cli, 3) && ru_window(&r, true) && ru_pending(&r));
        ASSERT(ru_pages(&r, pages));
        ASSERT(ru_transport_result(&r, cli, 3, true));
        ASSERT(ru_committed_modes(&r));
        PASS();
    } _test_next:;
    bool clean = ru_cleanup(&r);
    if (signal_saved && sigaction(SIGPIPE, &old_pipe, NULL) != 0) clean = false;
    if (!ru_env_restore(env, saved)) clean = false;
    printf("APP_RECEIVE_UI request=%s fixture=%s display=%s pages=%u cleanup=%d\n",
        file_only ? "file-only" : "explicit-paths", f.world.root, r.display_name, pages, clean);
    if (!clean) failures++;
    return failures;
}
/* Reuse the real-game journey's subreaper reconciliation. Before launching
 * CLI, require no unrelated direct children. After stopping CLI, adopted
 * workers must match the fixed trusted CLI/make/shell images. Unknown live
 * children are reported, never signaled. No competing fixture child reaper. */
#include <sys/prctl.h>
static bool ruf_children(pid_t pids[32], size_t *count)
{
    char path[96], text[4096]; *count = 0;
    (void)snprintf(path, sizeof(path), "/proc/self/task/%ld/children", (long)getpid());
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, text, sizeof(text) - 1); bool closed = close(fd) == 0;
    if (!closed || n < 0 || (size_t)n == sizeof(text) - 1) return false;
    text[n] = 0; char *cursor = text;
    while (*cursor) {
        while (*cursor == ' ') ++cursor;
        if (!*cursor) break;
        char *end = NULL; errno = 0; long value = strtol(cursor, &end, 10);
        if (errno || end == cursor || value <= 1 || value > INT_MAX || *count == 32) return false;
        pids[(*count)++] = (pid_t)value; cursor = end;
    }
    return true;
}
static bool ruf_child_baseline(const struct ru_run *r)
{
    pid_t pids[32]; size_t count;
    if (!ruf_children(pids, &count)) return false;
    for (size_t i = 0; i < count; ++i)
        if (pids[i] != r->display.pid && pids[i] != r->driver.pid) return false;
    return true;
}
static bool ruf_adopted_stop(pid_t pid, const struct ru_run *r)
{
    struct app_ui_child child = {.pid = pid};
    if (!app_proc_identity(pid, child.image, &child.token))
        return app_ui_reaped_identity_failure(&child); /* enumerated direct child */
    char make[PATH_MAX], shell[PATH_MAX];
    if (!realpath("/usr/bin/make", make) || !realpath("/bin/sh", shell)) return false;
    if (!child.token || (strcmp(child.image, r->server.image) &&
        strcmp(child.image, make) && strcmp(child.image, shell))) return false;
    return app_ui_stop(&child); /* Rechecks executable+token before each signal. */
}
static bool ruf_workers_stop(struct ru_run *r)
{
    /* Stopping each direct adopted owner can expose another generation.
     * Bound scans; overflow/unknown/remaining children cannot be cleanup1. */
    for (unsigned pass = 0; pass < 8; ++pass) {
        pid_t pids[32]; size_t count; bool found = false;
        if (!ruf_children(pids, &count)) return false;
        for (size_t i = 0; i < count; ++i) {
            if (pids[i] == r->display.pid || pids[i] == r->driver.pid) continue;
            found = true;
            if (!ruf_adopted_stop(pids[i], r)) {
                char image[APP_LAUNCH_PATH_MAX] = {0}; uint64_t token = 0;
                bool observed = app_proc_identity(pids[i], image, &token);
                fprintf(stderr, "RECEIVE_CLEANUP unresolved pid=%ld observed=%d token=%llu image=%s\n",
                    (long)pids[i], observed, (unsigned long long)token, image);
                return false;
            }
        }
        if (!found) return true;
    }
    return false;
}
static bool ruf_cleanup(struct ru_run *r, bool custody, int old_subreaper)
{
    bool server = app_ui_stop(&r->server);
    bool workers = custody && server && ruf_workers_stop(r);
    bool direct = ru_cleanup(r);
    bool empty = custody && ruf_child_baseline(r);
    /* If descendants remain, retain subreaper mode and report failure rather
     * than relinquishing custody or claiming that direct-child cleanup sufficed. */
    bool restored = !custody || (workers && empty && prctl(PR_SET_CHILD_SUBREAPER, old_subreaper) == 0);
    fprintf(stderr, "RECEIVE_CLEANUP custody=%d server=%d workers=%d direct=%d empty=%d restored=%d\n",
        custody, server, workers, direct, empty, restored);
    return server && direct && (!custody || (workers && empty)) && restored;
}
/* Optional continuation is qualified through the shipping typed CLI and real
 * private windows. No injected presenter authorizes these operations. */
enum ruf_case { RUF_CLOSE, RUF_INVALID, RUF_BUILD_FAILURE, RUF_CUSTODY_FAILURE, RUF_PROGRESS_CLOSE, RUF_PROGRESS_CLOSE_OK, RUF_PLAN_CLOSE };
static bool ruf_stage(const char *stage, bool ok)
{
    if (!ok) fprintf(stderr, "RECEIVE_FLOW_STAGE failed=%s\n", stage);
    return ok;
}
static void ruf_log_evidence(const struct ru_run *r, const char *name,
                             const char *label, off_t start, bool tail);
/* A bounded failure-only snapshot: process names and wait channels, never
 * command lines, environments, or fixture contents. */
static bool ruf_proc_read(long pid, long tid, const char *leaf, char *out, size_t cap)
{
    char path[128];
    int n = snprintf(path, sizeof(path), "/proc/%ld/task/%ld/%s", pid, tid, leaf);
    if (n <= 0 || (size_t)n >= sizeof(path) || cap < 2) return false;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    ssize_t got = read(fd, out, cap - 1);
    bool ok = close(fd) == 0 && got >= 0 && (size_t)got < cap - 1;
    if (!ok) return false;
    out[got] = 0;
    while (got > 0 && (out[got - 1] == '\n' || out[got - 1] == '\r')) out[--got] = 0;
    return true;
}
static void ruf_proc_task(long pid, long tid, const char *kind)
{
    char name[128] = "<unavailable>", wait[128] = "<unavailable>";
    (void)ruf_proc_read(pid, tid, "comm", name, sizeof(name));
    (void)ruf_proc_read(pid, tid, "wchan", wait, sizeof(wait));
    fprintf(stderr, "RECEIVE_PROC kind=%s pid=%ld tid=%ld comm=%s wchan=%s\n", kind, pid, tid, name, wait);
}
static void ruf_proc_children(long pid, long tid)
{
    char children[512];
    if (!ruf_proc_read(pid, tid, "children", children, sizeof(children))) {
        fprintf(stderr, "RECEIVE_PROC children pid=%ld tid=%ld unavailable_or_truncated\n", pid, tid);
        return;
    }
    char *at = children;
    for (unsigned count = 0; *at && count < 8; ++count) {
        char *end; errno = 0; long child = strtol(at, &end, 10);
        if (end == at || errno || child <= 1 || child > INT_MAX) break;
        ruf_proc_task(child, child, "child");
        at = end;
    }
}
static void ruf_cli_failure(struct ru_run *r)
{
    int saved_errno = errno;
    bool verified = app_ui_image_live(&r->server);
    fprintf(stderr, "RECEIVE_PROC cli_pid=%ld identity_verified=%d\n", (long)r->server.pid, verified);
    if (verified) {
        char path[64];
        (void)snprintf(path, sizeof(path), "/proc/%ld/task", (long)r->server.pid);
        DIR *dir = opendir(path);
        if (dir) {
            struct dirent *ent; unsigned count = 0;
            while (count < 16 && (ent = readdir(dir)) != NULL) {
                char *end; errno = 0; long tid = strtol(ent->d_name, &end, 10);
                if (end == ent->d_name || *end || errno || tid <= 0 || tid > INT_MAX) continue;
                ruf_proc_task((long)r->server.pid, tid, "thread");
                ruf_proc_children((long)r->server.pid, tid);
                ++count;
            }
            if (count == 16) fprintf(stderr, "RECEIVE_PROC threads_at_limit=16\n");
            (void)closedir(dir);
        } else fprintf(stderr, "RECEIVE_PROC tasks=unavailable\n");
    }
    ruf_log_evidence(r, "receive-flow-cli.log", "RECEIVE_FLOW_CLI_TAIL", 0, true);
    errno = saved_errno;
}
static void ruf_display_failure(struct ru_run *r)
{
    int saved_errno = errno;
    const char *display = getenv("DISPLAY");
    bool equal = display && !strcmp(display, r->display_name);
    char proc[64], exe[PATH_MAX];
    (void)snprintf(proc, sizeof(proc), "/proc/%ld/exe", (long)r->display.pid);
    ssize_t n = readlink(proc, exe, sizeof(exe) - 1);
    if (n >= 0) exe[n] = '\0';
    bool image_match = n >= 0 && !strcmp(exe, r->display.image);
    siginfo_t info = {0};
    int rc = waitid(P_PID, (id_t)r->display.pid, &info, WEXITED | WNOHANG | WNOWAIT);
    int wait_errno = rc < 0 ? errno : 0;
    fprintf(stderr, "RECEIVE_FLOW_DISPLAY equal=%d image_match=%d wait_rc=%d wait_errno=%d observed=%d code=%d status=%d\n",
        equal, image_match, rc, wait_errno, info.si_pid != 0, info.si_code, info.si_status);
    ruf_log_evidence(r, "native-window-xvfb.log", "RECEIVE_XVFB_TAIL", 0, true);
    errno = saved_errno;
}
/* Capture this invocation, or the bounded tail of a long-lived server log,
 * before cleanup retires the fixture and another invocation appends output. */
static void ruf_log_evidence(const struct ru_run *r, const char *name,
                             const char *label, off_t start, bool tail)
{
    char path[1100], buf[4096];
    int n = snprintf(path, sizeof(path), "%s/%s", r->fixture->world.root, name);
    int fd = n > 0 && (size_t)n < sizeof(path) ? open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW) : -1;
    struct stat st;
    if (fd < 0 || start < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < start) {
        fprintf(stderr, "%s unavailable\n", label);
        if (fd >= 0) close(fd);
        return;
    }
    off_t available = st.st_size - start;
    size_t want = available > (off_t)sizeof(buf) ? sizeof(buf) : (size_t)available;
    off_t offset = tail ? st.st_size - (off_t)want : start;
    ssize_t got = pread(fd, buf, want, offset); int saved = errno; close(fd);
    if (got < 0) { fprintf(stderr, "%s read_error=%d\n", label, saved); return; }
    fprintf(stderr, "%s bytes=%zd available=%lld truncated=%d offset=%lld\n",
        label, got, (long long)available, (off_t)got < available, (long long)offset);
    if (got > 0) (void)fwrite(buf, 1, (size_t)got, stderr);
    fputc('\n', stderr);
}
static bool ruf_driver(struct ru_run *r, const char *title, const char *action, bool pixels)
{
    char option[160];
    if (!ru_cli_option(option, sizeof(option), "title", title)) return false;
    int log = ru_log(r, "receive-flow-driver.log");
    off_t start = log >= 0 ? lseek(log, 0, SEEK_END) : -1;
    const char *argv[] = {r->driver_image, option, action, "--timeout-ms=5000",
        pixels ? "--expect-pixels-change" : NULL, NULL};
    bool ok = log >= 0 && app_ui_spawn(&r->driver, argv, log, log, log);
    if (log >= 0) close(log);
    uint32_t code = UINT32_MAX;
    int waited = -1; /* no wait when spawn failed */
    if (ok) { waited = (int)app_ui_wait(&r->driver, 7000, &code); ok = waited == PLATFORM_PROCESS_WAIT_EXITED && code == 0; }
    bool stopped = app_ui_stop(&r->driver);
    if (!ok || !stopped) {
        fprintf(stderr, "--- evidence receive-ui-driver ---\nRECEIVE_FLOW_DRIVER title=%s action=%s wait=%d exit=%u stopped=%d\n",
            title, action, waited, code, stopped);
        ruf_log_evidence(r, "receive-flow-driver.log", "RECEIVE_FLOW_DRIVER_OUTPUT", start, false);
        ruf_display_failure(r);
        ruf_cli_failure(r);
        fputs("--- end evidence ---\n", stderr);
    }
    return ok && stopped;
}
static bool ruf_cli(struct ru_run *r, enum ruf_case which)
{
    int out[2]; char image[PATH_MAX];
    char file[sizeof(r->fixture->file) + 8], datadir[sizeof(r->fixture->datadir) + 16];
    if (!ru_cli_option(file, sizeof(file), "file", r->fixture->file) ||
        !ru_cli_option(datadir, sizeof(datadir), "datadir", r->fixture->datadir) ||
        !realpath("build/bin/z23-dev", image) || !app_ui_pipe(out)) return false;
    int log = ru_log(r, "receive-flow-cli.log");
    int in = open("/dev/null", O_RDONLY | O_CLOEXEC);
    const char *argv[] = {image, "app", "receive", file, datadir,
        which == RUF_INVALID ? "--preview=not-a-boolean" : "--preview", "--json", NULL};
    bool ok = log >= 0 && in >= 0 && app_ui_spawn(&r->server, argv, in, out[1], log);
    close(out[1]); if (log >= 0) close(log); if (in >= 0) close(in);
    r->output = out[0]; return ok;
}
static bool ruf_unbuildable(struct receive_fixture *f)
{
    char makefile[ABC_PATH];
    int n = snprintf(makefile, sizeof(makefile), "%s/Makefile", f->world.src);
    if (n <= 0 || (size_t)n >= sizeof(makefile) || unlink(makefile)) return false;
    n = snprintf(f->file, sizeof(f->file), "%s/no-make.z23share", f->world.root);
    /* Re-sign the selected source, not a post-receive mutable-copy sabotage.
     * rt_setup's later source was return1; restore the exact k_main oracle. */
    return n > 0 && (size_t)n < sizeof(f->file) && abc_put(f->world.src, "src/main.c", k_main) &&
        rt_bundle(f, f->file, 1);
}
static bool ruf_empty_directory(const char *path)
{
    DIR *dir = path ? opendir(path) : NULL;
    if (!dir) return false;
    bool empty = true; struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..")) { empty = false; break; }
    }
    bool ok = empty && errno == 0;
    return closedir(dir) == 0 && ok;
}
/* Derive the native choice's page count from its exact model and the actual
 * received saved version, never from an assumed number of Tab presses. */
static bool ruf_choice_count(const struct receive_fixture *f, uint32_t *count)
{
    struct zcl_package_copy copy = {0}; struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.receive-flow.v1");
    bool opened = zcl_package_copy_open_selected_as(f->destination, ZCL_PACKAGE_COPY_READ,
        &copy, &reply, "receive-flow-test", NULL);
    char version[65]; zcl_hex_encode(copy.selected_version, 32, version);
    struct app_confirm *view = zcl_calloc(1, sizeof(*view), "receive-flow-test/model");
    bool ok = opened && view;
    if (ok) {
        zcl_present_model_init_v1(&view->model, ZCL_PRESENT_MODEL_STATUS_CARD);
        (void)snprintf(view->model.request_id, sizeof(view->model.request_id), "received-app");
        (void)snprintf(view->model.title, sizeof(view->model.title), "Your copy is ready");
        (void)snprintf(view->model.summary, sizeof(view->model.summary),
            "Build and run this received version to preview it. Keep remains a separate choice.");
        view->model.action_count = 4;
        app_confirm_action(&view->model.actions[0], ZCL_PRESENT_ACTION_CANCEL, "close", "Close");
        app_confirm_action(&view->model.actions[1], ZCL_PRESENT_ACTION_SELECT, "back", "Back");
        app_confirm_action(&view->model.actions[2], ZCL_PRESENT_ACTION_SELECT, "next", "Next");
        app_confirm_action(&view->model.actions[3], ZCL_PRESENT_ACTION_CONFIRM, "continue", "Build and preview");
        char why[128];
        ok = app_confirm_field(&view->model, "App: ", "stub/tinyapp") &&
            app_confirm_field(&view->model, "Saved version: ", version) &&
            zcl_present_model_page_count_v1(&view->model, count, why, sizeof(why));
    }
    free(view); zcl_package_copy_close(&copy); zcl_command_reply_free(&reply);
    return ok && *count > 0 && *count <= ZCL_PRESENT_MODEL_PAGES_MAX;
}
static bool ruf_choose_build(struct ru_run *r)
{
    static const char title[] = "Your copy is ready";
    uint32_t count = 0;
    if (!ruf_choice_count(r->fixture, &count)) return false;
    /* Initially unfocused: Close -> Back -> Next. */
    for (unsigned i = 0; i < 3; ++i)
        if (!ruf_driver(r, title, "--key=tab", true)) return false;
    for (uint32_t page = 1; page < count; ++page)
        if (!ruf_driver(r, title, "--key=enter", true)) return false;
    return ruf_driver(r, title, "--key=tab", true) && ruf_driver(r, title, "--key=enter", false);
}
static bool ruf_bool(const struct json_value *data, const char *key, bool expected)
{
    const struct json_value *v = json_get(data, key);
    return v && v->type == JSON_BOOL && json_get_bool(v) == expected;
}
static bool ruf_failed_operation(const struct json_value *data)
{
    const struct json_value *ops = json_get(data, "operations");
    if (!ops || ops->type != JSON_ARR || json_size(ops) != 1) return false;
    const struct json_value *op = json_at(ops, 0);
    const struct json_value *code = json_get(op, "exit_code");
    return ruf_bool(op, "exit_observed", true) &&
        code && code->type == JSON_INT && json_get_int(code) != 0 &&
        ruf_bool(op, "stdout_complete", true) && ruf_bool(op, "stdout_truncated", false) &&
        ruf_bool(op, "result_is_summary", true) && ruf_bool(op, "result_parsed", true) &&
        !json_get(op, "result") && !strcmp(ru_string(op, "status"), "failed") &&
        strstr(ru_string(op, "error_excerpt"), "Makefile") != NULL;
}
static bool ruf_stderr_summary(const struct json_value *data)
{
    const struct json_value *op = json_at(json_get(data, "operations"), 0);
    const struct json_value *omitted = json_get(op, "stderr_bytes_omitted");
    const struct json_value *hex = json_get(op, "stderr_tail_hex");
    if (!omitted || omitted->type != JSON_INT || json_get_int(omitted) < 0 ||
        !hex || hex->type != JSON_STR) return false;
    const char *text = json_get_str(hex); size_t n = strlen(text);
    if (n > 256 || n % 2) return false;
    for (size_t i = 0; i < n; ++i)
        if (!strchr("0123456789abcdef", text[i])) return false;
    return true;
}
static bool ruf_no_outputs(const struct ru_run *r, enum ruf_case which)
{
    if (!ruf_empty_directory(getenv("XDG_STATE_HOME"))) return false;
    if (which != RUF_BUILD_FAILURE) return ru_cli_no_build(r);
    /* A failed plan may create and retire selected-source scratch, but must
     * not publish a built image or record, or launch an application. */
    char images[1024], records[1024];
    int a = snprintf(images, sizeof(images), "%s/app_build/images", r->fixture->datadir);
    int b = snprintf(records, sizeof(records), "%s/app_build/records", r->fixture->datadir);
    return a > 0 && (size_t)a < sizeof(images) && b > 0 && (size_t)b < sizeof(records) &&
        rd_absent_path(images) && rd_absent_path(records);
}
static bool ruf_closed_data(const struct json_value *reply, const struct json_value *data)
{
    const struct json_value *ops = json_get(data, "operations");
    return ruf_bool(reply, "ok", true) && !strcmp(ru_string(reply, "status"), "passed") &&
        !strcmp(ru_string(data, "continuation"), "received") &&
        ruf_bool(data, "continuation_executed", false) &&
        ops && ops->type == JSON_ARR && json_size(ops) == 0;
}
static bool ruf_invalid_data(const struct ru_run *r, const struct json_value *reply)
{
    return ruf_bool(reply, "ok", false) && strcmp(ru_string(reply, "status"), "passed") &&
        !strcmp(ru_string(json_get(reply, "error"), "code"), "INVALID_INPUT") &&
        strstr(ru_string(json_get(reply, "error"), "message"), "preview") &&
        rt_absent(r->fixture) && ru_home_unchanged(r);
}
static bool ruf_failed_data(const struct json_value *reply, const struct json_value *data)
{
    const struct json_value *error = json_get(data, "continuation_error");
    return ruf_bool(reply, "ok", true) && !strcmp(ru_string(reply, "status"), "passed") &&
        !strcmp(ru_string(data, "continuation"), "failed") &&
        ruf_bool(data, "continuation_executed", false) &&
        !strcmp(ru_string(error, "code"), "PREVIEW_WORKER_FAILED") &&
        ruf_bool(error, "received_copy_retained", true) && ruf_bool(error, "automatic_retry", false) &&
        ruf_failed_operation(data) && ruf_stderr_summary(data);
}
static bool ruf_reply_data(struct ru_run *r, enum ruf_case which, const struct json_value *reply)
{
    const struct json_value *data = json_get(reply, "data"), *success = json_get(reply, "ok");
    if (!success || success->type != JSON_BOOL || strcmp(ru_string(reply, "command"), "app.receive")) return false;
    if (which == RUF_INVALID) return ruf_invalid_data(r, reply);
    if (!ru_commit_data(r, data) || !ru_committed_modes(r)) return false;
    if (which == RUF_BUILD_FAILURE) return ruf_failed_data(reply, data);
    return ruf_closed_data(reply, data);
}
static bool ruf_result(struct ru_run *r, enum ruf_case which)
{
    if (!ru_read_line(r->output, r->line, sizeof(r->line), 15000)) return false;
    struct json_value reply; json_init(&reply);
    bool ok = json_read(&reply, r->line, strlen(r->line)) && ruf_reply_data(r, which, &reply);
    printf("APP_RECEIVE_FLOW case=%d reply=%s\n", which, r->line);
    json_free(&reply);
    uint32_t code = UINT32_MAX;
    bool exited = app_ui_wait(&r->server, 5000, &code) == PLATFORM_PROCESS_WAIT_EXITED &&
        ((which != RUF_INVALID && code == 0) || (which == RUF_INVALID && code != 0));
    close(r->output); r->output = -1;
    return ok && exited && ru_window(r, false) &&
        ruf_driver(r, "Your copy is ready", "--expect-count=0", false) &&
        ruf_driver(r, "The next step did not finish", "--expect-count=0", false) &&
        ruf_no_outputs(r, which);
}
static bool ruf_gate_bundle(struct receive_fixture *f, bool success)
{
    /* Existing app_build_copy FIFO pattern. No compilation occurs before the
     * handshake; cleanup test intentionally interrupts this blocked recipe. */
    char makefile[2048];
    int n = snprintf(makefile, sizeof(makefile), "%s"
        ".PHONY: before\napp: before\nbefore:\n"
        "\t@printf R > $(APP_OUT)/../flow-ready\n"
        "\t@read ack < $(APP_OUT)/../flow-go\n"
        "\t@%s\n", k_makefile, success ? "true" : "false");
    if (n <= 0 || (size_t)n >= sizeof(makefile)) return false;
    n = snprintf(f->file, sizeof(f->file), "%s/gated.z23share", f->world.root);
    return n > 0 && (size_t)n < sizeof(f->file) &&
        abc_put(f->world.src, "src/main.c", k_main) && abc_put(f->world.src, "Makefile", makefile) &&
        rt_bundle(f, f->file, 1);
}
static bool ruf_gate_open(const struct receive_fixture *f, int gate[2])
{
    struct zcl_package_copy copy = {0}; struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.receive-flow.v1");
    bool ok = zcl_package_copy_open_selected_as(f->destination, ZCL_PACKAGE_COPY_READ,
        &copy, &reply, "receive-flow-gate", NULL);
    char hex[65], work[1100], ready[1150], go[1150];
    zcl_hex_encode(copy.fork_version, 32, hex);
    int n = snprintf(work, sizeof(work), "%s/app_build/work/%s", f->datadir, hex);
    ok = ok && n > 0 && (size_t)n < sizeof(work) && zcl_mkdir_p(work, 0700).ok;
    zcl_package_copy_close(&copy); zcl_command_reply_free(&reply);
    if (!ok) return false;
    (void)snprintf(ready, sizeof(ready), "%s/flow-ready", work);
    (void)snprintf(go, sizeof(go), "%s/flow-go", work);
    if (mkfifo(ready, 0600) || mkfifo(go, 0600)) return false;
    gate[0] = open(ready, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    gate[1] = open(go, O_RDWR | O_NONBLOCK | O_CLOEXEC);
    return gate[0] >= 0 && gate[1] >= 0;
}
static bool ruf_gate_failure(struct ru_run *r, int gate[2])
{
    if (!ruf_gate_open(r->fixture, gate) || !ruf_choose_build(r)) return false;
    struct pollfd event = {.fd = gate[0], .events = POLLIN};
    int ready; do { ready = poll(&event, 1, 30000); } while (ready < 0 && errno == EINTR);
    char byte = 0;
    if (ready != 1 || read(gate[0], &byte, 1) != 1 || byte != 'R') return false;
    /* The fixture's make child is now blocked waiting for our FIFO, not a
     * wall-clock guess. Force the driver's error branch and hand live CLI /
     * build-worker/make/shell custody to the normal failure cleanup below. */
    return app_ui_image_live(&r->server) &&
        !ruf_driver(r, "Deliberately absent cleanup-control window", "--expect-count=1", false);
}
/* Close is deferred while a real make child is held by the existing FIFO.
 * The driver's escape means WM_DELETE_WINDOW, not a physical Escape key. */
static bool rfp_wait_ready(struct ru_run *r, int gate[2])
{
    if (!ruf_gate_open(r->fixture, gate) || !ruf_choose_build(r)) return false;
    struct pollfd event = {.fd = gate[0], .events = POLLIN};
    int ready; do { ready = poll(&event, 1, 30000); } while (ready < 0 && errno == EINTR);
    char byte = 0;
    return ready == 1 && read(gate[0], &byte, 1) == 1 && byte == 'R';
}
static bool rfp_pin_receipt(const struct receive_fixture *f, struct zcl_package_copy *pins)
{
    /* Only immutable identity fields survive; no live VCS handle is shared. */
    memset(pins, 0, sizeof(*pins));
    struct zcl_package_copy copy = {0}; struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.receive-progress.v1");
    bool opened = zcl_package_copy_open_selected_as(f->destination, ZCL_PACKAGE_COPY_READ,
        &copy, &reply, "receive-progress", NULL);
    bool ok = opened && rt_received_trust(f, &copy);
    if (ok) {
        memcpy(pins->fork_version, copy.fork_version, 32);
        memcpy(pins->parent_release, copy.parent_release, 32);
    }
    if (opened) zcl_package_copy_close(&copy);
    zcl_command_reply_free(&reply); return ok;
}
static bool rfp_blocked_close(struct ru_run *r, int gate[2])
{
    struct zcl_package_copy pins;
    if (!rfp_pin_receipt(r->fixture, &pins)) return false;
    if (!rfp_wait_ready(r, gate)) return false;
    if (!ruf_driver(r, "Building your app", "--key=escape", true) ||
        !ruf_driver(r, "Building your app", "--expect-count=1", false)) return false;
    struct pollfd output = {.fd = r->output, .events = POLLIN};
    int pending; do { pending = poll(&output, 1, 0); } while (pending < 0 && errno == EINTR);
    /* Build holds commits.log: inspect immutable trust and unchanged bytes,
     * not a competing history handle. rfp_result/ru_commit_data reopens and
     * validates the full receipt once the worker has completed. */
    bool live = app_ui_image_live(&r->server);
    bool trust = rt_received_trust(r->fixture, &pins);
    bool source = rt_received_source(r->fixture, true);
    fprintf(stderr, "RECEIVE_PROGRESS blocked pending=%d revents=%d live=%d trust=%d source=%d\n",
        pending, output.revents, live, trust, source);
    return pending == 0 && live && trust && source;
}
static bool rfp_operation(const struct json_value *op, const char *stage, bool failed)
{
    const struct json_value *code = json_get(op, "exit_code");
    if (!code || code->type != JSON_INT) return false;
    bool exit_ok = failed ? json_get_int(code) != 0 : json_get_int(code) == 0;
    return exit_ok && !strcmp(ru_string(op, "operation"), stage) &&
        !strcmp(ru_string(op, "status"), failed ? "failed" : "passed") &&
        ruf_bool(op, "exit_observed", true) && ruf_bool(op, "timed_out", false) &&
        ruf_bool(op, "stdout_complete", true) && ruf_bool(op, "stdout_truncated", false) &&
        ruf_bool(op, "progress_displayed", true) && ruf_bool(op, "close_notice_failed", false);
}
static bool rfp_data(struct ru_run *r, const struct json_value *reply)
{
    const struct json_value *data = json_get(reply, "data"), *ops = json_get(data, "operations");
    const struct json_value *error = json_get(data, "continuation_error");
    return ruf_bool(reply, "ok", true) && !strcmp(ru_string(reply, "status"), "passed") &&
        !strcmp(ru_string(reply, "command"), "app.receive") && ru_commit_data(r, data) &&
        !strcmp(ru_string(data, "continuation"), "failed") && ruf_bool(data, "continuation_executed", false) &&
        !strcmp(ru_string(error, "code"), "PREVIEW_WORKER_FAILED") &&
        ruf_bool(error, "received_copy_retained", true) && ruf_bool(error, "automatic_retry", false) &&
        ops && ops->type == JSON_ARR && json_size(ops) == 2 && !json_get(data, "kept");
}
static bool rfp_no_publication(const struct ru_run *r)
{
    static const char *const names[] = {"images", "records"};
    if (!ruf_empty_directory(getenv("XDG_STATE_HOME"))) return false;
    for (size_t i = 0; i < 2; ++i) {
        char path[1024]; int n = snprintf(path, sizeof(path), "%s/app_build/%s", r->fixture->datadir, names[i]);
        if (n <= 0 || (size_t)n >= sizeof(path)) return false;
        if (!rd_absent_path(path) && !ruf_empty_directory(path)) return false;
    }
    return true;
}
static bool rfp_result(struct ru_run *r)
{
    if (!ru_read_line(r->output, r->line, sizeof(r->line), 15000)) return false;
    struct json_value reply; json_init(&reply);
    bool ok = json_read(&reply, r->line, strlen(r->line)) && rfp_data(r, &reply);
    const struct json_value *ops = json_get(json_get(&reply, "data"), "operations");
    ok = ok && rfp_operation(json_at(ops, 0), "Checking the received version", false) &&
        rfp_operation(json_at(ops, 1), "Building your app", true);
    printf("APP_RECEIVE_PROGRESS_CLOSE reply=%s\n", r->line);
    json_free(&reply);
    uint32_t code = UINT32_MAX;
    bool exited = app_ui_wait(&r->server, 5000, &code) == PLATFORM_PROCESS_WAIT_EXITED && code == 0;
    close(r->output); r->output = -1;
    return ok && exited && ru_committed_modes(r) && rfp_no_publication(r);
}
static bool rfp_actions(struct ru_run *r, int gate[2])
{
    if (!rfp_blocked_close(r, gate)) return false;
    /* Release exactly one blocked recipe; its maintained final false produces
     * the visible failure. No retry, kill, cancellation or command rerun. */
    ssize_t sent; do { sent = write(gate[1], "go\n", 3); } while (sent < 0 && errno == EINTR);
    if (sent != 3) return false;
    return ruf_driver(r, "The next step did not finish", "--expect-count=1", false) &&
        ruf_driver(r, "Building your app", "--expect-count=0", false) &&
        ruf_driver(r, "The next step did not finish", "--key=enter", false) &&
        rfp_result(r) && ruf_driver(r, "The next step did not finish", "--expect-count=0", false);
}
static bool rfp_bundle(struct receive_fixture *f, enum ruf_case which)
{
    if (which == RUF_PLAN_CLOSE) {
        char makefile[2048];
        int n = snprintf(makefile, sizeof(makefile), "%s\nprint-app-closure: slow-plan\n"
            ".PHONY: slow-plan\nslow-plan:\n\t@sleep 10\n", k_makefile);
        if (n <= 0 || (size_t)n >= sizeof(makefile)) return false;
        n = snprintf(f->file, sizeof(f->file), "%s/slow-plan.z23share", f->world.root);
        return n > 0 && (size_t)n < sizeof(f->file) &&
            abc_put(f->world.src, "src/main.c", k_main) &&
            abc_put(f->world.src, "Makefile", makefile) && rt_bundle(f, f->file, 1);
    }
    if (which == RUF_CUSTODY_FAILURE || which == RUF_PROGRESS_CLOSE || which == RUF_PROGRESS_CLOSE_OK)
        return ruf_gate_bundle(f, which == RUF_PROGRESS_CLOSE_OK);
    return true;
}
static bool rfp_success_data(struct ru_run *r, const struct json_value *reply, size_t count)
{
    const struct json_value *data = json_get(reply, "data"), *ops = json_get(data, "operations");
    bool ok = ruf_bool(reply, "ok", true) && ru_commit_data(r, data) &&
        !strcmp(ru_string(data, "continuation"), "received") &&
        ruf_bool(data, "continuation_executed", false) && !json_get(data, "kept") &&
        ops && ops->type == JSON_ARR && json_size(ops) == count &&
        rfp_operation(json_at(ops, 0), "Checking the received version", false);
    if (ok && count == 2) ok = rfp_operation(json_at(ops, 1), "Building your app", false);
    return ok;
}
static bool rfp_success_reply(struct ru_run *r, size_t count)
{
    if (!ru_read_line(r->output, r->line, sizeof(r->line), 30000)) return false;
    struct json_value reply; json_init(&reply);
    bool ok = json_read(&reply, r->line, strlen(r->line)) && rfp_success_data(r, &reply, count);
    json_free(&reply);
    uint32_t code = UINT32_MAX;
    bool exited = app_ui_wait(&r->server, 5000, &code) == PLATFORM_PROCESS_WAIT_EXITED && code == 0;
    close(r->output); r->output = -1;
    return ok && exited && ru_committed_modes(r);
}
static bool rfp_success_actions(struct ru_run *r, int gate[2])
{
    if (!rfp_blocked_close(r, gate)) return false;
    ssize_t sent; do { sent = write(gate[1], "go\n", 3); } while (sent < 0 && errno == EINTR);
    return sent == 3 && rfp_success_reply(r, 2) && ruf_empty_directory(getenv("XDG_STATE_HOME")) &&
        ruf_driver(r, "Opening the built version", "--expect-count=0", false) &&
        ruf_driver(r, "Preview opened", "--expect-count=0", false);
}
static bool rfp_plan_close(struct ru_run *r)
{
    if (!ruf_choose_build(r) ||
        !ruf_driver(r, "Checking the received version", "--key=escape", true)) return false;
    struct pollfd output = {.fd = r->output, .events = POLLIN};
    int pending; do { pending = poll(&output, 1, 0); } while (pending < 0 && errno == EINTR);
    return pending == 0 && app_ui_image_live(&r->server) && rfp_success_reply(r, 1) &&
        rfp_no_publication(r) && ruf_driver(r, "Building your app", "--expect-count=0", false);
}
static bool ruf_progress_actions(struct ru_run *r, enum ruf_case which, int gate[2])
{
    switch (which) {
    case RUF_CUSTODY_FAILURE: return ruf_stage("custody_failure", ruf_gate_failure(r, gate));
    case RUF_PROGRESS_CLOSE: return ruf_stage("progress_close_failure", rfp_actions(r, gate));
    case RUF_PROGRESS_CLOSE_OK: return ruf_stage("progress_close_success", rfp_success_actions(r, gate));
    case RUF_PLAN_CLOSE: return ruf_stage("plan_close", rfp_plan_close(r));
    default: return false;
    }
}

static bool ruf_actions(struct ru_run *r, enum ruf_case which, uint32_t pages, int gate[2])
{
    if (!ruf_stage("cli_start", ruf_cli(r, which))) return false;
    if (which == RUF_INVALID) return ruf_stage("invalid_result", ruf_result(r, which));
    if (!ruf_stage("consent_window", ru_window(r, true)) || !ruf_stage("consent_pending", ru_pending(r)) ||
        !ruf_stage("consent_pages", ru_pages(r, pages)) ||
        !ruf_stage("copy_ready_window", ruf_driver(r, "Your copy is ready", "--expect-count=1", false)) ||
        !ruf_stage("received_copy", rt_received(r->fixture))) return false;
    if (which >= RUF_CUSTODY_FAILURE) return ruf_progress_actions(r, which, gate);
    if (which == RUF_CLOSE) {
        if (!ruf_stage("close_copy", ruf_driver(r, "Your copy is ready", "--key=enter", false))) return false;
    } else {
        if (!ruf_stage("choose_build", ruf_choose_build(r)) ||
            !ruf_stage("failure_notice", ruf_driver(r, "The next step did not finish", "--expect-count=1", false)) ||
            !ruf_stage("close_failure_notice", ruf_driver(r, "The next step did not finish", "--key=enter", false))) return false;
    }
    return ruf_stage("result", ruf_result(r, which));
}
static void rfp_failure_wire(struct ru_run *r)
{
    if (r->output < 0) return;
    struct pollfd p = {.fd = r->output, .events = POLLIN};
    int ready; do { ready = poll(&p, 1, 0); } while (ready < 0 && errno == EINTR);
    fprintf(stderr, "RECEIVE_PROGRESS failed-output ready=%d revents=%d\n", ready, p.revents);
    if (ready <= 0 || !(p.revents & POLLIN)) return;
    r->line[0] = 0;
    bool complete = ru_read_line(r->output, r->line, sizeof(r->line), 250);
    fprintf(stderr, "RECEIVE_PROGRESS failed-output complete=%d wire=%s\n",
        complete, complete ? r->line : "<incomplete line; bounded capture expired>");
}
static int ruf_case_run(enum ruf_case which)
{
    int failures = 0; size_t saved = 0;
    struct ru_env env[] = {{"HOME", NULL}, {"XDG_CONFIG_HOME", NULL}, {"XDG_STATE_HOME", NULL},
        {"XDG_RUNTIME_DIR", NULL}, {"XDG_CACHE_HOME", NULL}, {"XDG_DATA_HOME", NULL},
        {"DISPLAY", NULL}, {"WAYLAND_DISPLAY", NULL}, {"XAUTHORITY", NULL},
        {"ZCL_CLI_TEST_NO_SERVICE_LOOKUP", NULL}, {"ZCL_DATADIR", NULL}};
    struct receive_fixture f = {0};
    struct ru_run r = {.input = -1, .output = -1, .fixture = &f, .file_only = true};
    struct sigaction old_pipe, ignore_pipe = {.sa_handler = SIG_IGN}; bool signal_saved = false;
    int old_subreaper = 0, gate[2] = {-1, -1}; bool custody = false;
    uint32_t pages = 0;
    TEST("typed CLI preview opt-in preserves committed Receive on Close and visible build failure") {
        ASSERT(ru_env_save(env, sizeof(env)/sizeof(env[0]), &saved));
        ASSERT(sigemptyset(&ignore_pipe.sa_mask) == 0 && sigaction(SIGPIPE, &ignore_pipe, &old_pipe) == 0);
        signal_saved = true;
        ASSERT(rt_setup(&f));
        ASSERT(which != RUF_BUILD_FAILURE || ruf_unbuildable(&f));
        ASSERT(rfp_bundle(&f, which));
        ASSERT(ru_environment(&f) && ru_file_only_setup(&f));
        ASSERT(ru_page_count(&f, &pages) && ru_home_unchanged(&r));
        ASSERT(realpath("build/bin/native_ui_driver", r.driver_image));
        ASSERT(ru_xvfb(&r));
        ASSERT(ruf_child_baseline(&r));
        ASSERT(prctl(PR_GET_CHILD_SUBREAPER, &old_subreaper) == 0);
        ASSERT(prctl(PR_SET_CHILD_SUBREAPER, 1) == 0);
        custody = true;
        ASSERT(ruf_actions(&r, which, pages, gate));
        PASS();
    } _test_next:;
    if (failures) rfp_failure_wire(&r);
    bool clean = ruf_cleanup(&r, custody, old_subreaper);
    if (gate[0] >= 0) close(gate[0]);
    if (gate[1] >= 0) close(gate[1]);
    if (signal_saved && sigaction(SIGPIPE, &old_pipe, NULL) != 0) clean = false;
    if (!ru_env_restore(env, saved)) clean = false;
    printf("APP_RECEIVE_FLOW case=%d fixture=%s cleanup=%d\n", which, f.world.root, clean);
    if (!clean) failures++;
    return failures;
}
/* Actual tiny-app continuation. Native dialogs are real; app readiness uses
 * the maintained kept-route alive contract, not a rendered-game claim. */
#include "command/app_selection.h"
#include "command/app_image.h"
static const char rus_main[] =
    "#define _POSIX_C_SOURCE 200809L\n#include <stdio.h>\n#include <unistd.h>\n"
    "int main(void){puts(\"RECEIVE-FLOW-ALIVE\");fflush(stdout);for(;;)pause();}\n";
static const char rus_dirty[] = "#error unsaved live source must never be built\n";
struct rus_identity {
    char version[65], route[33], image[65], record[65], image_path[PATH_MAX];
    uint8_t fork[32];
    struct app_launch_env env;
    struct app_ui_child running;
};
static bool rus_bundle(struct receive_fixture *f)
{
    int n = snprintf(f->file, sizeof(f->file), "%s/alive.z23share", f->world.root);
    return n > 0 && (size_t)n < sizeof(f->file) && abc_put(f->world.src, "src/main.c", rus_main) &&
        rt_bundle(f, f->file, 1);
}
static bool rus_source(const struct receive_fixture *f, const char *expected)
{
    char path[1024], bytes[256];
    int n = snprintf(path, sizeof(path), "%s/src/main.c", f->destination);
    if (n <= 0 || (size_t)n >= sizeof(path)) return false;
    FILE *file = fopen(path, "rb"); if (!file) return false;
    size_t got = fread(bytes, 1, sizeof(bytes), file);
    bool ok = !ferror(file) && feof(file) && got == strlen(expected) && !memcmp(bytes, expected, got);
    return fclose(file) == 0 && ok;
}
static bool rus_received(struct receive_fixture *f, struct rus_identity *id, bool first)
{
    struct zcl_package_copy copy = {0}; struct zcl_command_reply reply;
    zcl_command_reply_init(&reply, "zcl.test.receive-success.v1");
    bool ok = zcl_package_copy_open_selected_as(f->destination, ZCL_PACKAGE_COPY_READ,
        &copy, &reply, "receive-success", first ? NULL : id->version);
    char version[65]; zcl_hex_encode(copy.head_version, 32, version);
    if (ok && first) {
        memcpy(id->version, version, sizeof(version)); memcpy(id->fork, copy.fork_version, 32);
    }
    ok = ok && !strcmp(version, id->version) && !memcmp(id->fork, copy.fork_version, 32) &&
        rt_received_trust(f, &copy);
    zcl_package_copy_close(&copy); zcl_command_reply_free(&reply);
    return ok && rus_source(f, first ? rus_main : rus_dirty);
}
static bool rus_wait_keep_window(struct ru_run *r)
{
    int64_t begin = platform_time_monotonic_ms();
    int log = ru_log(r, "receive-success-driver.log");
    int log_errno = log < 0 ? errno : 0;
    off_t start = log >= 0 ? lseek(log, 0, SEEK_END) : -1;
    const char *argv[] = {r->driver_image, "--title=Preview opened", "--expect-count=1",
        "--timeout-ms=30000", NULL};
    bool spawned = log >= 0 && app_ui_spawn(&r->driver, argv, log, log, log);
    int spawn_errno = log >= 0 && !spawned ? errno : 0;
    if (log >= 0) close(log);
    uint32_t code = UINT32_MAX;
    int waited = spawned ? (int)app_ui_wait(&r->driver, 32000, &code) : -1;
    bool ok = spawned && waited == PLATFORM_PROCESS_WAIT_EXITED && code == 0;
    bool stopped = app_ui_stop(&r->driver);
    if (!ok || !stopped) {
        int64_t end = platform_time_monotonic_ms();
        fputs("--- evidence receive-ui-preview ---\n", stderr);
        fprintf(stderr, "RECEIVE_PREVIEW_WAIT log=%d log_errno=%d spawned=%d spawn_errno=%d wait=%d exit=%u elapsed_ms=%lld cleanup=%d\n",
                log >= 0, log_errno, spawned, spawn_errno, waited, code,
                (long long)(begin > 0 && end >= begin ? end - begin : -1), stopped);
        ruf_log_evidence(r, "receive-success-driver.log", "RECEIVE_PREVIEW_DRIVER_OUTPUT", start, false);
        ruf_log_evidence(r, "receive-flow-cli.log", "RECEIVE_PREVIEW_CLI_OUTPUT", 0, false);
        ruf_display_failure(r);
        fputs("--- end evidence ---\n", stderr);
    }
    return ok && stopped;
}
static bool rus_keep_pages(const struct rus_identity *id, uint32_t *count)
{
    struct app_confirm *view = zcl_calloc(1, sizeof(*view), "receive-success/model");
    if (!view) return false;
    zcl_present_model_init_v1(&view->model, ZCL_PRESENT_MODEL_STATUS_CARD);
    (void)snprintf(view->model.request_id, sizeof(view->model.request_id), "received-app");
    (void)snprintf(view->model.title, sizeof(view->model.title), "Preview opened");
    (void)snprintf(view->model.summary, sizeof(view->model.summary),
        "Check the app before choosing Keep. Closing leaves your received copy available.");
    view->model.action_count = 4;
    app_confirm_action(&view->model.actions[0], ZCL_PRESENT_ACTION_CANCEL, "close", "Close");
    app_confirm_action(&view->model.actions[1], ZCL_PRESENT_ACTION_SELECT, "back", "Back");
    app_confirm_action(&view->model.actions[2], ZCL_PRESENT_ACTION_SELECT, "next", "Next");
    app_confirm_action(&view->model.actions[3], ZCL_PRESENT_ACTION_CONFIRM, "continue", "Keep this version");
    char why[128];
    bool ok = app_confirm_field(&view->model, "App: ", "stub/tinyapp") &&
        app_confirm_field(&view->model, "Saved version: ", id->version) &&
        zcl_present_model_page_count_v1(&view->model, count, why, sizeof(why));
    free(view); return ok && *count > 0 && *count <= ZCL_PRESENT_MODEL_PAGES_MAX;
}
static bool rus_keep_action(struct ru_run *r, const struct rus_identity *id, bool keep)
{
    if (!keep) return ruf_driver(r, "Preview opened", "--key=enter", false);
    uint32_t count = 0;
    if (!rus_keep_pages(id, &count)) return false;
    for (unsigned i = 0; i < 3; ++i)
        if (!ruf_driver(r, "Preview opened", "--key=tab", true)) return false;
    for (uint32_t page = 1; page < count; ++page)
        if (!ruf_driver(r, "Preview opened", "--key=enter", true)) return false;
    return ruf_driver(r, "Preview opened", "--key=tab", true) &&
        ruf_driver(r, "Preview opened", "--key=enter", false);
}
static bool rus_routes(const struct rus_identity *id, bool kept)
{
    struct app_selection_routes routes;
    if (app_selection_routes_load(id->env.state_dir, &routes) != APP_SELECTION_OK) return false;
    return kept ? routes.count == 1 && !strcmp(routes.names[0], id->route) : routes.count == 0;
}
static bool rus_read(struct ru_run *r, const char *command, struct json_value *reply)
{
    json_init(reply);
    bool got = ru_read_line(r->output, r->line, sizeof(r->line), 15000);
    uint32_t code = UINT32_MAX;
    bool exited = app_ui_wait(&r->server, 5000, &code) == PLATFORM_PROCESS_WAIT_EXITED && code == 0;
    close(r->output); r->output = -1;
    if (!got || !exited) return false;
    printf("APP_RECEIVE_SUCCESS command=%s wire=%s\n", command, r->line);
    return json_read(reply, r->line, strlen(r->line)) && !strcmp(ru_string(reply, "command"), command) &&
        !strcmp(ru_string(reply, "status"), "passed") && ruf_bool(reply, "ok", true);
}
static bool rus_root(const struct json_value *d, const char *key, char out[65])
{
    const char *s = ru_string(d, key); uint8_t root[32];
    if (strlen(s) != 64 || !zcl_hex_decode_lower(s, root, 32)) return false;
    memcpy(out, s, 65); return true;
}
static bool rus_operation(const struct json_value *op, const struct receive_fixture *f,
    const struct rus_identity *id)
{
    const struct json_value *code = json_get(op, "exit_code");
    return code && code->type == JSON_INT && json_get_int(code) == 0 &&
        ruf_bool(op, "exit_observed", true) && ruf_bool(op, "stdout_complete", true) &&
        ruf_bool(op, "stdout_truncated", false) && ruf_bool(op, "result_parsed", true) &&
        !strcmp(ru_string(op, "status"), "passed") &&
        !strcmp(ru_string(op, "version"), id->version) && !strcmp(ru_string(op, "package_root"), f->package);
}
static bool rus_process(const struct json_value *d, struct rus_identity *id)
{
    const struct json_value *pid = json_get(d, "pid");
    const char *start = ru_string(d, "start_token"); char *end = NULL; errno = 0;
    unsigned long long token = strtoull(start, &end, 10);
    if (!pid || pid->type != JSON_INT || json_get_int(pid) <= 1 || json_get_int(pid) > INT_MAX ||
        errno || !*start || !end || *end || !token) return false;
    id->running.pid = (pid_t)json_get_int(pid); id->running.token = token;
    (void)snprintf(id->running.image, sizeof(id->running.image), "%s", id->image_path);
    return app_ui_image_live(&id->running) && ruf_bool(d, "ready", true) &&
        !strcmp(ru_string(d, "ready_basis"), "alive") && ru_string(d, "mapped_proof")[0];
}
static bool rus_image(const struct receive_fixture *f, struct rus_identity *id, const struct json_value *built)
{
    if (!rus_root(built, "image_sha3", id->image) || !rus_root(built, "record_id", id->record)) return false;
    int n = snprintf(id->image_path, sizeof(id->image_path), "%s/app_build/images/%s", f->datadir, id->image);
    if (n <= 0 || (size_t)n >= sizeof(id->image_path)) return false;
    struct app_image_build captured = {0}; char hex[65];
    if (!app_image_capture(id->image_path, &captured).ok) return false;
    zcl_hex_encode(captured.image_sha3, 32, hex); return !strcmp(hex, id->image);
}
static bool rus_opened_summary(struct rus_identity *id, const struct json_value *opened)
{
    const char *route = ru_string(opened, "name");
    if (!app_selection_route_valid(route) || strlen(route) >= sizeof(id->route)) return false;
    memcpy(id->route, route, strlen(route) + 1);
    return !strcmp(ru_string(opened, "image_sha3"), id->image) &&
        !strcmp(ru_string(opened, "record_id"), id->record) && rus_process(opened, id);
}
static bool rus_kept_receipt(const struct json_value *d, const struct rus_identity *id, bool keep)
{
    const struct json_value *kept = json_get(d, "kept");
    if (!keep) return !kept;
    const struct json_value *revision = json_get(kept, "selection_revision");
    return revision && revision->type == JSON_INT && json_get_int(revision) == 1 &&
        !strcmp(ru_string(kept, "name"), id->route) &&
        !strcmp(ru_string(kept, "version"), id->version) &&
        !strcmp(ru_string(kept, "image_sha3"), id->image) &&
        !strcmp(ru_string(kept, "record_id"), id->record);
}
static bool rus_receipt(struct ru_run *r, struct rus_identity *id, bool keep, const struct json_value *reply)
{
    const struct receive_fixture *f = r->fixture;
    const struct json_value *d = json_get(reply, "data"), *ops = json_get(d, "operations");
    if (!ops || ops->type != JSON_ARR || json_size(ops) != 3) return false;
    for (size_t i = 0; i < 3; ++i) if (!rus_operation(json_at(ops, i), f, id)) return false;
    const struct json_value *built = json_at(ops, 1), *opened = json_at(ops, 2);
    if (!rus_image(f, id, built)) return false;
    return !strcmp(ru_string(built, "stage"), "commit") &&
        rus_opened_summary(id, opened) &&
        !strcmp(ru_string(d, "continuation"), keep ? "kept" : "previewed") &&
        ruf_bool(d, "continuation_executed", true) && !json_get(d, "continuation_error") &&
        rus_kept_receipt(d, id, keep);
}
static bool rus_original_receipt(const struct receive_fixture *f, const struct rus_identity *id,
    const struct json_value *reply)
{
    const struct json_value *d = json_get(reply, "data");
    return ruf_bool(d, "executed", false) && !strcmp(ru_string(d, "stage"), "commit") &&
        !strcmp(ru_string(d, "release_id"), f->release) && !strcmp(ru_string(d, "package_root"), f->package) &&
        !strcmp(ru_string(d, "publisher_fingerprint"), f->publisher) &&
        !strcmp(ru_string(d, "destination"), f->destination) &&
        !strcmp(ru_string(d, "version"), id->version) && ru_string(d, "trust_record")[0];
}
static bool rus_selection_record(const struct receive_fixture *f, const struct app_selection *s)
{
    char store[1024]; int n = snprintf(store, sizeof(store), "%s/app_build/records", f->datadir);
    struct app_image_build rec; bool hit = false; uint8_t root[32];
    if (n <= 0 || (size_t)n >= sizeof(store) ||
        !app_image_build_load(store, s->package, s->env, s->dependencies, &rec, &hit).ok || !hit) return false;
    return app_image_build_id(&rec, root).ok && !memcmp(root, s->record, 32) &&
        !memcmp(rec.image_sha3, s->image, 32);
}
static bool rus_selection(const struct receive_fixture *f, const struct rus_identity *id)
{
    struct app_selection s; uint8_t root[32];
    if (app_selection_load(id->env.state_dir, id->route, &s) != APP_SELECTION_OK || s.revision != 1) return false;
    if (strcmp(s.copy, f->destination) || strcmp(s.datadir, f->datadir) || memcmp(s.fork, id->fork, 32)) return false;
    const char *values[] = {id->version, f->package, f->release, id->image, id->record};
    const uint8_t *roots[] = {s.version, s.package, s.parent, s.image, s.record};
    for (size_t i = 0; i < sizeof(values)/sizeof(values[0]); ++i)
        if (!zcl_hex_decode_lower(values[i], root, 32) || memcmp(root, roots[i], 32)) return false;
    return rus_selection_record(f, &s);
}
static bool rus_cli(struct ru_run *r, const char *verb, const char *route)
{
    int out[2]; char image[PATH_MAX], datadir[1024];
    if (!realpath("build/bin/z23-dev", image) ||
        !ru_cli_option(datadir, sizeof(datadir), "datadir", r->fixture->datadir) || !app_ui_pipe(out)) return false;
    int log = ru_log(r, "receive-success-cli.log"), in = open("/dev/null", O_RDONLY | O_CLOEXEC);
    const char *argv[] = {image, "app", verb, datadir, "--json", route, NULL};
    bool ok = log >= 0 && in >= 0 && app_ui_spawn(&r->server, argv, in, out[1], log);
    close(out[1]); if (log >= 0) close(log); if (in >= 0) close(in);
    r->output = out[0]; return ok;
}
static bool rus_list(struct ru_run *r, const struct rus_identity *id)
{
    struct json_value reply; json_init(&reply);
    bool ok = rus_cli(r, "list", NULL) && rus_read(r, "app.list", &reply);
    const struct json_value *list = json_get(json_get(&reply, "data"), "launchable");
    size_t found = 0;
    if (!list || list->type != JSON_ARR) ok = false;
    else for (size_t i = 0; i < json_size(list); ++i) {
        const struct json_value *row = json_at(list, i);
        if (strcmp(ru_string(row, "id"), id->route)) continue;
        ++found;
        ok = ok && !strcmp(ru_string(row, "source"), "kept") &&
            !strcmp(ru_string(row, "validation"), "required-on-open");
    }
    json_free(&reply); return ok && found == 1;
}
static bool rus_reopened(struct ru_run *r, struct rus_identity *id, const struct json_value *reply)
{
    const struct json_value *d = json_get(reply, "data");
    return !strcmp(ru_string(d, "name"), id->route) &&
        !strcmp(ru_string(d, "version"), id->version) &&
        !strcmp(ru_string(d, "package_root"), r->fixture->package) &&
        !strcmp(ru_string(d, "image_sha3"), id->image) &&
        !strcmp(ru_string(d, "record_id"), id->record) &&
        !strcmp(ru_string(d, "image_path"), id->image_path) && rus_process(d, id);
}
static bool rus_reopen(struct ru_run *r, struct rus_identity *id)
{
    /* End the preview first; the new CLI must resolve only the kept route. */
    if (!app_ui_stop(&id->running)) return false;
    struct json_value reply; json_init(&reply);
    bool ok = rus_cli(r, "open", id->route) && rus_read(r, "app.open", &reply) &&
        rus_reopened(r, id, &reply);
    json_free(&reply);
    bool stopped = app_ui_stop(&id->running); return ok && stopped;
}
/* Only adopted direct descendants in this isolated fixture qualify. A live
 * image must be the fixture's content-addressed build image, checked by bytes,
 * PID start token and executable again by ru_stop. Unknown children fail closed. */
static bool rus_owned_image(const struct ru_run *r, const char *image)
{
    char prefix[1024], canonical[PATH_MAX], hex[65]; uint8_t root[32];
    int n = snprintf(prefix, sizeof(prefix), "%s/app_build/images/", r->fixture->datadir);
    if (n <= 0 || (size_t)n >= sizeof(prefix) || strncmp(image, prefix, (size_t)n)) return false;
    const char *tail = image + n;
    if (strlen(tail) != 64 || !zcl_hex_decode_lower(tail, root, 32) ||
        !realpath(image, canonical) || strcmp(canonical, image)) return false;
    struct app_image_build rec = {0};
    if (!app_image_capture(image, &rec).ok) return false;
    zcl_hex_encode(rec.image_sha3, 32, hex); return !strcmp(hex, tail);
}
static bool rus_adopted_stop(pid_t pid, const struct ru_run *r)
{
    struct app_ui_child child = {.pid = pid};
    if (!app_proc_identity(pid, child.image, &child.token)) return app_ui_reaped_identity_failure(&child);
    if (child.token && rus_owned_image(r, child.image)) return app_ui_stop(&child);
    return ruf_adopted_stop(pid, r); /* Existing fixed CLI/make/shell custody. */
}
static bool rus_workers_stop(struct ru_run *r)
{
    for (unsigned pass = 0; pass < 8; ++pass) {
        pid_t pids[32]; size_t count; bool found = false;
        if (!ruf_children(pids, &count)) return false;
        for (size_t i = 0; i < count; ++i) {
            if (pids[i] == r->display.pid || pids[i] == r->driver.pid) continue;
            found = true;
            if (!rus_adopted_stop(pids[i], r)) return false;
        }
        if (!found) return true;
    }
    return false;
}
static bool rus_cleanup(struct ru_run *r, bool custody, int old_subreaper)
{
    bool server = app_ui_stop(&r->server);
    bool workers = custody && server && rus_workers_stop(r);
    bool direct = ru_cleanup(r);
    bool empty = custody && ruf_child_baseline(r);
    bool restored = !custody || (workers && empty && prctl(PR_SET_CHILD_SUBREAPER, old_subreaper) == 0);
    return server && direct && (!custody || (workers && empty)) && restored;
}
static bool rus_start(struct ru_run *r, struct receive_fixture *f, struct rus_identity *id, uint32_t pages)
{
    if (!ruf_stage("success_cli", ruf_cli(r, RUF_CLOSE)) || !ruf_stage("success_consent_window", ru_window(r, true)) ||
        !ruf_stage("success_consent_pending", ru_pending(r)) || !ruf_stage("success_consent_pages", ru_pages(r, pages)) ||
        !ruf_stage("success_copy_ready", ruf_driver(r, "Your copy is ready", "--expect-count=1", false))) return false;
    char why[256];
    return ruf_stage("success_received", rus_received(f, id, true)) &&
        ruf_stage("success_launch_env", app_launch_env_from_process(&id->env, why, sizeof(why))) &&
        ruf_stage("success_routes", rus_routes(id, false)) && ruf_stage("success_dirty", abc_put(f->destination, "src/main.c", rus_dirty)) &&
        ruf_stage("success_choose_build", ruf_choose_build(r)) && ruf_stage("success_preview_window", rus_wait_keep_window(r));
}
static bool rus_after_reply(struct ru_run *r, struct receive_fixture *f, struct rus_identity *id, bool keep)
{
    if (!ru_committed_modes(r) || !rus_received(f, id, false) || !rus_routes(id, keep)) return false;
    if (!ruf_driver(r, "Preview opened", "--expect-count=0", false)) return false;
    if (!keep) return app_ui_stop(&id->running);
    return rus_selection(f, id) && rus_list(r, id) && rus_reopen(r, id) &&
        rus_selection(f, id) && rus_received(f, id, false);
}
static bool rus_finish(struct ru_run *r, struct receive_fixture *f, struct rus_identity *id, bool keep)
{
    if (!rus_routes(id, false) || !rus_keep_action(r, id, keep)) return false;
    struct json_value reply; json_init(&reply);
    bool ok = rus_read(r, "app.receive", &reply) && rus_original_receipt(f, id, &reply) &&
        rus_receipt(r, id, keep, &reply);
    json_free(&reply);
    return ok && rus_after_reply(r, f, id, keep);
}
static int rus_case(bool keep)
{
    int failures = 0; size_t saved = 0;
    struct ru_env env[] = {{"HOME", NULL}, {"XDG_CONFIG_HOME", NULL}, {"XDG_STATE_HOME", NULL},
        {"XDG_RUNTIME_DIR", NULL}, {"XDG_CACHE_HOME", NULL}, {"XDG_DATA_HOME", NULL},
        {"DISPLAY", NULL}, {"WAYLAND_DISPLAY", NULL}, {"XAUTHORITY", NULL},
        {"ZCL_CLI_TEST_NO_SERVICE_LOOKUP", NULL}, {"ZCL_DATADIR", NULL}};
    struct receive_fixture f = {0}; struct rus_identity id = {0};
    struct ru_run r = {.input = -1, .output = -1, .fixture = &f, .file_only = true};
    struct sigaction old_pipe, ignore_pipe = {.sa_handler = SIG_IGN}; bool signal_saved = false;
    int old_subreaper = 0; bool custody = false; uint32_t pages = 0;
    TEST("received saved version builds and previews; Close does not Keep, explicit Keep lists and reopens") {
        ASSERT(ru_env_save(env, sizeof(env)/sizeof(env[0]), &saved));
        ASSERT(sigemptyset(&ignore_pipe.sa_mask) == 0 && sigaction(SIGPIPE, &ignore_pipe, &old_pipe) == 0);
        signal_saved = true;
        ASSERT(rt_setup(&f) && rus_bundle(&f));
        ASSERT(ru_environment(&f) && ru_file_only_setup(&f));
        ASSERT(ru_page_count(&f, &pages) && ru_home_unchanged(&r));
        ASSERT(realpath("build/bin/native_ui_driver", r.driver_image));
        ASSERT(ru_xvfb(&r) && ruf_child_baseline(&r));
        ASSERT(prctl(PR_GET_CHILD_SUBREAPER, &old_subreaper) == 0);
        ASSERT(prctl(PR_SET_CHILD_SUBREAPER, 1) == 0);
        custody = true;
        ASSERT(rus_start(&r, &f, &id, pages));
        ASSERT(rus_finish(&r, &f, &id, keep));
        PASS();
    } _test_next:;
    bool clean = rus_cleanup(&r, custody, old_subreaper);
    if (signal_saved && sigaction(SIGPIPE, &old_pipe, NULL) != 0) clean = false;
    if (!ru_env_restore(env, saved)) clean = false;
    printf("APP_RECEIVE_SUCCESS keep=%d fixture=%s version=%s image=%s cleanup=%d\n",
        keep, f.world.root, id.version, id.image, clean);
    if (!clean) failures++;
    return failures;
}
static bool rdiag_all_progress(const struct json_value *ops)
{
    for (size_t i = 0; i < 3; ++i) {
        const struct json_value *op = json_at(ops, i);
        const char *error = ru_string(op, "progress_error");
        if (!ruf_bool(op, "progress_displayed", false) || strlen(error) != 255 || error[0] != '"' ||
            error[254] != '"' || strcmp(ru_string(op, "progress_recovery"), "continue")) return false;
    }
    return true;
}
static bool rdiag_all_result(const struct json_value *data, const struct json_value *ops,
                             const struct rdiag_presenter *p)
{
    return rdiag_all_progress(ops) && p->choices == 1 && p->recoveries == 3 && p->keep_choices == 1 && p->progress == 3 &&
        !strcmp(ru_string(data, "continuation"), "kept") && json_get(data, "kept") &&
        ruf_bool(data, "continuation_executed", true);
}
static bool rdiag_single_result(const struct json_value *data, const struct json_value *ops,
                                const struct rdiag_presenter *p)
{
    const struct json_value *second = json_at(ops, 1), *third = json_at(ops, 2);
    return p->choices == 1 && p->recoveries == 1 && p->keep_choices == 1 && p->progress == 3 &&
        rdiag_failure(second) && !strcmp(ru_string(second, "progress_recovery"), "continue") &&
        !strcmp(ru_string(second, "stage"), "commit") && !strcmp(ru_string(second, "status"), "passed") &&
        !strcmp(ru_string(data, "continuation"), "kept") && json_get(data, "kept") &&
        ruf_bool(data, "continuation_executed", true) && ruf_bool(third, "progress_displayed", true);
}
static bool rdiag_success_result(const struct zcl_command_reply *reply, const struct rdiag_presenter *p)
{
    const struct json_value *data = &reply->data, *ops = json_get(data, "operations");
    if (!ops || ops->type != JSON_ARR || json_size(ops) != 3) return false;
    return p->mode == RDIAG_ALL_CONTINUE ? rdiag_all_result(data, ops, p) : rdiag_single_result(data, ops, p);
}
static bool rdiag_selection_roots(const struct receive_fixture *f, const struct json_value *kept,
                                  const struct app_selection *selection)
{
    uint8_t root[32];
    return zcl_hex_decode_lower(f->release, root, sizeof(root)) && !memcmp(selection->parent, root, sizeof(root)) &&
        zcl_hex_decode_lower(ru_string(kept, "image_sha3"), root, sizeof(root)) && !memcmp(selection->image, root, sizeof(root)) &&
        zcl_hex_decode_lower(ru_string(kept, "record_id"), root, sizeof(root)) && !memcmp(selection->record, root, sizeof(root));
}
static bool rdiag_success_identity(const struct receive_fixture *f, const struct zcl_command_reply *reply,
                                   const char *version)
{
    const struct json_value *kept = json_get(&reply->data, "kept");
    const char *name = ru_string(kept, "name");
    struct app_launch_env env; struct app_selection selection; char why[256] = {0}; uint8_t root[32];
    bool ok = !strcmp(ru_string(&reply->data, "version"), version) &&
        !strcmp(ru_string(&reply->data, "package_root"), f->package) &&
        !strcmp(ru_string(kept, "version"), version) && app_launch_env_from_process(&env, why, sizeof(why)) &&
        app_selection_load(env.state_dir, name, &selection) == APP_SELECTION_OK &&
        !strcmp(selection.copy, f->destination) && zcl_hex_decode_lower(version, root, sizeof(root)) &&
        !memcmp(selection.version, root, sizeof(root)) && !memcmp(selection.fork, root, sizeof(root)) &&
        zcl_hex_decode_lower(f->package, root, sizeof(root)) &&
        !memcmp(selection.package, root, sizeof(root));
    return ok && rdiag_selection_roots(f, kept, &selection);
}
static bool rdiag_success_budget(struct zcl_command_reply *reply, size_t receipt)
{
    size_t total = json_write(&reply->data, NULL, 0), usable = 0, bytes = 0;
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), "app.receive", NULL);
    struct zcl_command_budget_fixture fixture = {.budget_bytes = 16384u}; char wire[16385];
    return total >= receipt && total - receipt <= APP_RECEIVE_CONTINUATION_RESERVE && spec &&
        zcl_command_registry_test_success_budget(spec, reply, &fixture, &usable, wire, sizeof(wire), &bytes) &&
        total <= usable && bytes && bytes <= fixture.budget_bytes;
}
static void rdiag_success_debug(const struct zcl_command_reply *reply, const struct rdiag_presenter *p)
{
    const struct json_value *data = &reply->data, *ops = json_get(data, "operations");
    const struct json_value *second = json_at(ops, 1), *third = json_at(ops, 2);
    const struct json_value *error = json_get(data, "continuation_error");
    fprintf(stderr, "RECEIVE_RECOVERY_SUCCESS choices=%u recovery=%u keep_choices=%u progress=%u ops=%zu continuation=%s code=%s message=%.160s second_stage=%s second_status=%s third_status=%s third_error=%.160s\n",
        p->choices, p->recoveries, p->keep_choices, p->progress, json_size(ops),
        ru_string(data, "continuation"), ru_string(error, "code"), ru_string(error, "message_excerpt"),
        ru_string(second, "stage"), ru_string(second, "status"), ru_string(third, "status"),
        ru_string(third, "error_excerpt"));
}
static int rdiag_success(bool all)
{
    int failures = 0, old_subreaper = 0; size_t saved = 0; bool custody = false;
    struct ru_env env[] = {{"HOME", NULL}, {"XDG_CONFIG_HOME", NULL}, {"XDG_STATE_HOME", NULL},
        {"XDG_RUNTIME_DIR", NULL}, {"XDG_CACHE_HOME", NULL}, {"XDG_DATA_HOME", NULL},
        {"DISPLAY", NULL}, {"WAYLAND_DISPLAY", NULL}, {"XAUTHORITY", NULL},
        {"ZCL_CLI_TEST_NO_SERVICE_LOOKUP", NULL}};
    struct receive_fixture f = {0}; struct ru_run r = {.input = -1, .output = -1, .fixture = &f};
    struct json_value input; json_init(&input);
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    TEST("continue after a progress failure previews and separately keeps the built version") {
        char image[PATH_MAX];
        ASSERT(ru_env_save(env, sizeof(env)/sizeof(env[0]), &saved));
        ASSERT(rt_setup(&f) && rus_bundle(&f) && ru_environment(&f));
        ASSERT(realpath("build/bin/z23-dev", image) && ru_xvfb(&r) && ruf_child_baseline(&r));
        ASSERT(prctl(PR_GET_CHILD_SUBREAPER, &old_subreaper) == 0 && prctl(PR_SET_CHILD_SUBREAPER, 1) == 0);
        custody = true;
        ASSERT(rt_input(&input, &f));
        struct zcl_command_request request = {.input = &input};
        struct rt_presenter receive = {.fixture = &f, .decision = RT_CONFIRM};
        zcl_test_app_receive_run(&request, &reply, rt_present, &receive);
        bool received = rt_expected_reply(&receive, &reply);
        if (!received) fprintf(stderr, "RECEIVE_RECOVERY setup observed=%d visited=%d status=%d code=%s\n",
            receive.observed, receive.visited, reply.status, reply.error.code);
        ASSERT(received);
        struct rus_identity identity = {0};
        ASSERT(rus_received(&f, &identity, true) && !strcmp(identity.version, ru_string(&reply.data, "version")));
        size_t receipt = json_write(&reply.data, NULL, 0);
        char version[65]; (void)snprintf(version, sizeof(version), "%s", ru_string(&reply.data, "version"));
        struct rdiag_presenter presenter = {.mode = all ? RDIAG_ALL_CONTINUE : RDIAG_CONTINUE};
        zcl_native_bridge_ensure_rpc();
        char old_dir[PATH_MAX]; (void)snprintf(old_dir, sizeof(old_dir), "%s", zcl_native_command_datadir());
        int old_port = zcl_native_command_rpc_port();
        zcl_native_bridge_bind_rpc(f.datadir, 39461);
        app_receive_flow_run_test(f.datadir, &reply, rdiag_present, &presenter, image);
        zcl_native_bridge_bind_rpc(old_dir, old_port);
        bool result = rdiag_success_result(&reply, &presenter);
        if (!result) rdiag_success_debug(&reply, &presenter);
        ASSERT(result);
        ASSERT(rdiag_success_identity(&f, &reply, version));
        ASSERT(rdiag_success_budget(&reply, receipt));
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply); json_free(&input);
    bool clean = rus_cleanup(&r, custody, old_subreaper);
    if (!ru_env_restore(env, saved) || !clean) ++failures;
    return failures;
}
/* Deterministic real-X11 controls for the included maintained UI driver.
 * Reuse this group's private display and exact direct-child custody. */
struct rtry_presenter { unsigned choices, retries, previews; bool actions_ok, cancel_retry, stale, repeat; const char *trust_path; };
static bool rtry_progress(const struct zcl_present_window_live_view_v1 *live)
{
    int64_t end = platform_time_monotonic_ms() + 30000;
    do {
        bool redraw = false, close = false;
        live->owner.update(live->owner.context, NULL, false, &redraw, &close);
        if (close) return true;
        platform_sleep_ms(1);
    } while (platform_time_monotonic_ms() < end);
    return false;
}
static bool rtry_failure_choice(struct rtry_presenter *p, const struct zcl_present_model_v1 *model,
                                const struct zcl_present_window_live_view_v1 *live)
{
    ++p->retries;
    if (p->cancel_retry || ((p->stale || p->repeat) && p->retries > 1)) {
        bool close = false, redraw = false;
        bool expected = p->retries == 1 ? !strcmp(model->actions[3].label, "Try build again") :
            strcmp(model->actions[3].label, "Try build again") != 0;
        return expected && rt_action(live, 0, &close, &redraw) && close;
    }
    bool ok = !strcmp(model->actions[3].label, "Try build again") && rdiag_choose(model, live);
    if (ok && p->stale) ok = p->trust_path && unlink(p->trust_path) == 0;
    return ok;
}
static bool rtry_present(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    struct rtry_presenter *p = context; (void)pages; (void)why; (void)cap;
    bool ok;
    if (!strcmp(model->title, "Your copy is ready")) {
        ++p->choices; ok = rdiag_choose(model, live);
    } else if (!strcmp(model->title, "The next step did not finish")) {
        ok = rtry_failure_choice(p, model, live);
    } else if (!strcmp(model->title, "Preview opened")) {
        ++p->previews; bool close = false, redraw = false;
        ok = rt_action(live, 0, &close, &redraw) && close;
    } else ok = rtry_progress(live);
    p->actions_ok = p->actions_ok && ok;
    return ok;
}
static bool rtry_wrapper(const struct receive_fixture *f, const char *image, char *path, size_t cap, bool repeat)
{
    char marker[PATH_MAX];
    int n = snprintf(path, cap, "%s/retry-worker", f->world.root);
    int m = snprintf(marker, sizeof(marker), "%s/retry-plan-seen", f->world.root);
    if (n <= 0 || (size_t)n >= cap || m <= 0 || (size_t)m >= sizeof(marker) ||
        strchr(image, '\'') || strchr(marker, '\'')) return false;
    FILE *out = fopen(path, "w"); if (!out) return false;
    static const char failure[] = "{\"command\":\"app.build\",\"ok\":false,\"status\":\"failed\",\"error\":{\"code\":\"ENV_UNAVAILABLE\",\"mutated\":false,\"message\":\"Tools unavailable\"}}";
    int written = fprintf(out, "#!/bin/sh\nbuild=0; confirm=0\nfor arg do case \"$arg\" in build) build=1;; *'\"confirm\":true'*) confirm=1;; esac; done\nif [ \"$build\" = 1 ] && [ \"$confirm\" = 0 ] && { [ ! -e '%s' ] || [ %u = 1 ]; }; then : > '%s'; printf '%%s\\n' '%s'; exit 2; fi\nexec '%s' \"$@\"\n", marker, repeat ? 1u : 0u, marker, failure, image);
    int closed = fclose(out);
    return written > 0 && closed == 0 && chmod(path, 0700) == 0;
}
static bool rtry_selection_absent(const struct json_value *open)
{
    struct app_launch_env env; struct app_selection selection; char why[256] = {0};
    const char *name = ru_string(open, "name");
    return name[0] && app_launch_env_from_process(&env, why, sizeof(why)) &&
        app_selection_load(env.state_dir, name, &selection) == APP_SELECTION_ABSENT;
}
static bool rtry_operations(const struct json_value *ops, const struct json_value *initial)
{
    if (!ops || json_size(ops) != 4 || !initial) return false;
    const struct json_value *first = json_at(ops, 0), *plan = json_at(ops, 1);
    const struct json_value *built = json_at(ops, 2), *opened = json_at(ops, 3);
    const struct json_value *mutated = json_get(initial, "error_mutated");
    return first && mutated && mutated->type == JSON_BOOL && !json_get_bool(mutated) &&
        !strcmp(ru_string(first, "error_code"), "ENV_UNAVAILABLE") &&
        !strcmp(ru_string(initial, "retry_choice"), "try_again") &&
        !strcmp(ru_string(plan, "stage"), "plan") && !strcmp(ru_string(built, "stage"), "commit") &&
        rtry_selection_absent(opened);
}
static bool rtry_result(const struct zcl_command_reply *reply, const struct rtry_presenter *p,
                        const char *version, const char *package)
{
    const struct json_value *data = &reply->data, *ops = json_get(data, "operations");
    const struct json_value *initial = json_get(data, "initial_retry_failure");
    return p->actions_ok && p->choices == 2 && p->retries == 1 && p->previews == 1 &&
        rtry_operations(ops, initial) &&
        !strcmp(ru_string(data, "version"), version) && !strcmp(ru_string(data, "package_root"), package) &&
        !strcmp(ru_string(data, "continuation"), "previewed") &&
        ruf_bool(data, "continuation_executed", true) && !json_get(data, "kept");
}
static bool rtry_stale_result(const struct zcl_command_reply *reply, const struct rtry_presenter *p,
                              const char *version, const char *package)
{
    const struct json_value *data = &reply->data, *error = json_get(data, "continuation_error");
    const struct json_value *initial = json_get(data, "initial_retry_failure");
    return p->actions_ok && p->choices == 1 && p->retries == 2 && p->previews == 0 &&
        !strcmp(ru_string(initial, "error_code"), "ENV_UNAVAILABLE") &&
        !strcmp(ru_string(error, "code"), "PREVIEW_COPY_REFUSED") &&
        !strcmp(ru_string(data, "version"), version) && !strcmp(ru_string(data, "package_root"), package) &&
        !strcmp(ru_string(data, "continuation"), "failed") &&
        !json_get_bool(json_get(data, "continuation_executed")) && !json_get(data, "kept");
}
static bool rtry_second_result(const struct zcl_command_reply *reply, const struct rtry_presenter *p,
                               const char *version, const char *package)
{
    const struct json_value *data = &reply->data, *ops = json_get(data, "operations");
    const struct json_value *initial = json_get(data, "initial_retry_failure");
    return p->actions_ok && p->choices == 2 && p->retries == 2 && p->previews == 0 &&
        ops && json_size(ops) == 2 && !strcmp(ru_string(initial, "retry_choice"), "try_again") &&
        !strcmp(ru_string(data, "version"), version) && !strcmp(ru_string(data, "package_root"), package) &&
        !strcmp(ru_string(data, "continuation"), "failed") && !json_get(data, "kept");
}
static int rtry_success(bool stale, bool repeat)
{
    int failures = 0, old_subreaper = 0; size_t saved = 0; bool custody = false;
    struct ru_env env[] = {{"HOME", NULL}, {"XDG_CONFIG_HOME", NULL}, {"XDG_STATE_HOME", NULL},
        {"XDG_RUNTIME_DIR", NULL}, {"XDG_CACHE_HOME", NULL}, {"XDG_DATA_HOME", NULL},
        {"DISPLAY", NULL}, {"WAYLAND_DISPLAY", NULL}, {"XAUTHORITY", NULL},
        {"ZCL_CLI_TEST_NO_SERVICE_LOOKUP", NULL}};
    struct receive_fixture f = {0}; struct ru_run r = {.input = -1, .output = -1, .fixture = &f};
    struct json_value input; json_init(&input);
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    TEST("one explicit retry preserves Receive and previews without Keep") {
        char image[PATH_MAX], wrapper[PATH_MAX], version[65], package[65];
        ASSERT(ru_env_save(env, sizeof(env)/sizeof(env[0]), &saved));
        ASSERT(rt_setup(&f) && rus_bundle(&f) && ru_environment(&f));
        ASSERT(realpath("build/bin/z23-dev", image) && ru_xvfb(&r) && ruf_child_baseline(&r));
        ASSERT(prctl(PR_GET_CHILD_SUBREAPER, &old_subreaper) == 0 && prctl(PR_SET_CHILD_SUBREAPER, 1) == 0);
        custody = true; ASSERT(rt_input(&input, &f));
        struct zcl_command_request request = {.input = &input};
        struct rt_presenter receive = {.fixture = &f, .decision = RT_CONFIRM};
        zcl_test_app_receive_run(&request, &reply, rt_present, &receive);
        ASSERT(rt_expected_reply(&receive, &reply));
        ASSERT(strlen(ru_string(&reply.data, "version")) == 64 && strlen(ru_string(&reply.data, "package_root")) == 64);
        strcpy(version, ru_string(&reply.data, "version")); strcpy(package, ru_string(&reply.data, "package_root"));
        ASSERT(rtry_wrapper(&f, image, wrapper, sizeof(wrapper), repeat));
        char trust[PATH_MAX];
        ASSERT(strlen(ru_string(&reply.data, "trust_record")) < sizeof(trust));
        strcpy(trust, ru_string(&reply.data, "trust_record"));
        struct rtry_presenter presenter = {.actions_ok = true, .stale = stale, .repeat = repeat, .trust_path = trust};
        zcl_native_bridge_ensure_rpc();
        char old_dir[PATH_MAX]; (void)snprintf(old_dir, sizeof(old_dir), "%s", zcl_native_command_datadir());
        int old_port = zcl_native_command_rpc_port(); zcl_native_bridge_bind_rpc(f.datadir, 39461);
        app_receive_flow_run_test(f.datadir, &reply, rtry_present, &presenter, wrapper);
        zcl_native_bridge_bind_rpc(old_dir, old_port);
        ASSERT(stale ? rtry_stale_result(&reply, &presenter, version, package) : repeat ?
            rtry_second_result(&reply, &presenter, version, package) : rtry_result(&reply, &presenter, version, package));
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply); json_free(&input);
    bool clean = rus_cleanup(&r, custody, old_subreaper);
    if (!ru_env_restore(env, saved) || !clean) ++failures;
    return failures;
}
static bool rud_one(struct ru_run *r, const char *mode, uint32_t expected)
{
    int log = ru_log(r, "driver-readiness.log");
    const char *args[] = {r->driver_image, mode, NULL};
    bool ok = log >= 0 && app_ui_spawn(&r->driver, args, log, log, log);
    if (log >= 0) close(log);
    uint32_t code = UINT32_MAX;
    ok = ok && app_ui_wait(&r->driver, 5000, &code) == PLATFORM_PROCESS_WAIT_EXITED && code == expected;
    bool stopped = app_ui_stop(&r->driver);
    printf("UI_DRIVER_READINESS mode=%s exit=%u expected=%u cleanup=%d\n", mode, code, expected, stopped);
    return ok && stopped;
}
static bool rud_cases(struct ru_run *r)
{
    static const char *const modes[] = {"delayed", "unmapped", "unchanged", "unexpected", "race",
        "name-race", "tree-race", "name-unexpected", "keys", "replaced", "not-replaced", "click",
        "focus-delayed", "focus-never", "focus-unexpected", "close-unmapped"};
    bool ok = true;
    for (size_t i = 0; i < sizeof(modes)/sizeof(modes[0]); ++i) {
        bool passed = rud_one(r, modes[i], (i == 3 || i == 7 || i == 14) ? 77u : 0u);
        ok = passed && ok;
    }
    return ok;
}

static int rud_readiness(void)
{
    int failures = 0; size_t saved = 0;
    struct ru_env env[] = {{"HOME", NULL}, {"XDG_CONFIG_HOME", NULL}, {"XDG_STATE_HOME", NULL},
        {"XDG_RUNTIME_DIR", NULL}, {"XDG_CACHE_HOME", NULL}, {"XDG_DATA_HOME", NULL},
        {"DISPLAY", NULL}, {"WAYLAND_DISPLAY", NULL}, {"XAUTHORITY", NULL},
        {"ZCL_CLI_TEST_NO_SERVICE_LOOKUP", NULL}};
    struct receive_fixture f = {0};
    struct ru_run r = {.input = -1, .output = -1, .fixture = &f};
    TEST("native UI driver waits for drawable readiness without weakening pixel assertions") {
        ASSERT(ru_env_save(env, sizeof(env)/sizeof(env[0]), &saved));
        ASSERT(test_mkdtemp(f.world.root, sizeof(f.world.root), "ui_driver_readiness"));
        ASSERT(ru_environment(&f));
        ASSERT(realpath("build/bin/native_ui_driver_readiness", r.driver_image));
        ASSERT(ru_xvfb(&r));
        ASSERT(rud_cases(&r));
        PASS();
    } _test_next:;
    bool clean = ru_cleanup(&r);
    if (!ru_env_restore(env, saved)) clean = false;
    printf("UI_DRIVER_READINESS fixture=%s display=%s cleanup=%d\n", f.world.root, r.display_name, clean);
    if (!clean) ++failures;
    /* Retained log distinguishes driver rejection from fixture/setup failure. */
    return failures;
}

struct rtasks_presenter { unsigned ready, progress, offered; };
static bool rtasks_present(void *context, const struct zcl_present_model_v1 *model,
    const struct zcl_present_window_pages_v1 *pages,
    const struct zcl_present_window_live_view_v1 *live, char *why, size_t cap)
{
    (void)pages; (void)why; (void)cap;
    struct rtasks_presenter *p = context;
    if (!strcmp(model->title, "Your copy is ready")) { ++p->ready; return rdiag_choose(model, live); }
    if (!strcmp(model->title, "Tasks update ready")) {
        ++p->offered; bool close = false, redraw = false;
        return strstr(model->summary, "not running or kept") && rt_action(live, 0, &close, &redraw) && close;
    }
    if (!strcmp(model->title, "The next step did not finish") || !strcmp(model->title, "Preview opened")) return false;
    ++p->progress; int64_t end = platform_time_monotonic_ms() + 120000;
    do {
        bool redraw = false, close = false;
        live->owner.update(live->owner.context, NULL, false, &redraw, &close);
        if (close) return true;
        platform_sleep_ms(1);
    } while (platform_time_monotonic_ms() < end);
    return false;
}
static bool rtasks_offer_identity(const struct receive_fixture *f, const struct zcl_command_reply *reply)
{
    const struct json_value *offer = json_get(json_get(&reply->data, "preview_offer"), "data");
    const char *root = json_get_str(json_get(offer, "preview_root"));
    const char *receipt = json_get_str(json_get(offer, "preview_receipt"));
    const char *program = json_get_str(json_get(offer, "preview_program"));
    const struct json_value *operations = json_get(&reply->data, "operations");
    const char *built_receipt = json_get_str(json_get(json_at(operations, 1), "record_id"));
    return root && !strcmp(root, f->package) && receipt && built_receipt &&
        !strcmp(receipt, built_receipt) && program && !strcmp(program, "bin/ztasks");
}
static bool rtasks_offer_result(const struct receive_fixture *f, const struct zcl_command_reply *reply,
                                const struct rtasks_presenter *p)
{
    const char *state = json_get_str(json_get(&reply->data, "continuation"));
    const struct json_value *executed = json_get(&reply->data, "continuation_executed");
    return reply->status == ZCL_COMMAND_STATUS_PASSED && p->ready == 1 && p->progress == 2 && p->offered == 1 &&
        rtasks_offer_identity(f, reply) && state && !strcmp(state, "preview_offered") &&
        json_get_bool(json_get(&reply->data, "preview_offered")) &&
        executed && executed->type == JSON_BOOL && !json_get_bool(executed) && !json_get(&reply->data, "kept");
}
static bool rtasks_build_identity(struct json_value *data, const struct receive_fixture *f,
                                  const struct zcl_command_reply *reply, const char *receipt)
{
    const struct json_value *ops = json_get(&reply->data, "operations");
    const struct json_value *built = json_at(ops, 1);
    const char *version = json_get_str(json_get(&reply->data, "version"));
    const char *image = json_get_str(json_get(built, "image_sha3"));
    const char *record = json_get_str(json_get(built, "record_id"));
    return version && image && record && json_push_kv_str(data, "copy", f->destination) &&
        json_push_kv_str(data, "version", version) && json_push_kv_str(data, "package_root", f->package) &&
        json_push_kv_str(data, "preview_root", f->package) && json_push_kv_str(data, "receipt_id", record) &&
        json_push_kv_str(data, "preview_receipt", receipt) && json_push_kv_str(data, "record_id", record) &&
        json_push_kv_str(data, "image_sha3", image) && json_push_kv_str(data, "artifact_sha3", image);
}
static bool rtasks_build_envelope(struct json_value *wire, const struct receive_fixture *f,
                                  const struct zcl_command_reply *reply, const char *receipt)
{
    struct json_value data; json_init(&data); json_set_object(&data); json_init(wire); json_set_object(wire);
    bool ok = rtasks_build_identity(&data, f, reply, receipt) && json_push_kv_str(&data, "stage", "commit") &&
        json_push_kv_bool(&data, "executed", false) && json_push_kv_bool(&data, "make_ran", false) &&
        json_push_kv_bool(&data, "recipe_build", true) && json_push_kv_str(&data, "program", "bin/ztasks") &&
        json_push_kv_str(&data, "preview_program", "bin/ztasks") && json_push_kv_str(wire, "command", "app.build") &&
        json_push_kv_str(wire, "status", "passed") && json_push_kv_bool(wire, "ok", true) && json_push_kv(wire, "data", &data);
    json_free(&data); return ok;
}
static bool rtasks_receipt_mismatch(const struct receive_fixture *f, struct zcl_command_reply *reply)
{
    const struct json_value *ops = json_get(&reply->data, "operations");
    const char *receipt = json_get_str(json_get(json_at(ops, 1), "record_id"));
    if (!receipt || strlen(receipt) != 64) return false;
    struct app_receive_preview *preview = NULL;
    struct zcl_command_reply check; zcl_command_reply_init(&check, "zcl.app_receive.v1");
    bool ok = app_receive_preview_create(&reply->data, f->datadir, &preview, &check);
    struct json_value wire; json_init(&wire);
    if (ok) ok = rtasks_build_envelope(&wire, f, reply, receipt) &&
        app_receive_preview_bind_tasks_build(preview, &wire, &check);
    json_free(&wire);
    char wrong[65]; memcpy(wrong, receipt, 65); wrong[63] = wrong[63] == '0' ? '1' : '0';
    if (ok) ok = rtasks_build_envelope(&wire, f, reply, wrong) &&
        !app_receive_preview_bind_tasks_build(preview, &wire, &check) &&
        !strcmp(check.error.code, "PREVIEW_BUILD_MISMATCH");
    json_free(&wire); app_receive_preview_close(preview); zcl_command_reply_free(&check); return ok;
}
static int rtasks_offer_case(void)
{
    int failures = 0; size_t saved = 0;
    struct ru_env env[] = {{"HOME", NULL}, {"XDG_CONFIG_HOME", NULL}, {"XDG_STATE_HOME", NULL},
        {"XDG_RUNTIME_DIR", NULL}, {"XDG_CACHE_HOME", NULL}, {"XDG_DATA_HOME", NULL},
        {"XAUTHORITY", NULL}, {"ZCL_CLI_TEST_NO_SERVICE_LOOKUP", NULL}};
    struct receive_fixture f = {0}; struct json_value input; json_init(&input);
    struct zcl_command_reply reply; zcl_command_reply_init(&reply, "zcl.app_receive.v1");
    TEST("received Tasks recipe offers verified update without executing or keeping") {
        char image[PATH_MAX];
        ASSERT(ru_env_save(env, sizeof(env)/sizeof(env[0]), &saved));
        ASSERT(rt_setup_tasks(&f) && ru_environment(&f) && realpath("build/bin/z23-dev", image));
        ASSERT(rt_input(&input, &f));
        struct zcl_command_request request = {.input = &input};
        struct rt_presenter receive = {.fixture = &f, .decision = RT_CONFIRM};
        zcl_test_app_receive_run(&request, &reply, rt_present, &receive);
        ASSERT(rt_expected_reply(&receive, &reply));
        struct rtasks_presenter presenter = {0};
        zcl_native_bridge_ensure_rpc();
        char old[PATH_MAX]; (void)snprintf(old, sizeof(old), "%s", zcl_native_command_datadir());
        int port = zcl_native_command_rpc_port(); zcl_native_bridge_bind_rpc(f.datadir, 39461);
        app_receive_flow_run_test(f.datadir, &reply, rtasks_present, &presenter, image);
        zcl_native_bridge_bind_rpc(old, port);
        ASSERT(rtasks_offer_result(&f, &reply, &presenter));
        ASSERT(rtasks_receipt_mismatch(&f, &reply));
        PASS();
    } _test_next:;
    zcl_command_reply_free(&reply); json_free(&input);
    if (f.world.root[0] && test_rm_rf_recursive(f.world.root) != 0) ++failures;
    if (!ru_env_restore(env, saved)) ++failures;
    return failures;
}
int test_app_receive_ui(void)
{
    if (access("/usr/bin/Xvfb", X_OK) != 0) { puts("SKIP (app_receive_ui requires Linux Xvfb)"); return 0; }
    int failures = rtasks_offer_case();
    failures += rdiag_case(RDIAG_CLOSE);
    failures += rtry_success(false, false);
    failures += rtry_success(true, false);
    failures += rtry_success(false, true);
    failures += rdiag_case(RDIAG_UNAVAILABLE);
    failures += rdiag_case(RDIAG_PRIOR_CLOSE);
    failures += rdiag_case(RDIAG_MISMATCH);
    failures += rdiag_success(false);
    failures += rdiag_success(true);
    failures += rud_readiness();
    failures += ru_budget_cli_case();
    failures += ru_case(false, false, false);
    failures += ru_case(true, false, false);
    failures += ru_case(true, true, false);
    failures += ru_case(true, true, true);
    failures += ruf_case_run(RUF_CLOSE);
    failures += ruf_case_run(RUF_INVALID);
    failures += ruf_case_run(RUF_BUILD_FAILURE);
    failures += ruf_case_run(RUF_CUSTODY_FAILURE);
    failures += ruf_case_run(RUF_PROGRESS_CLOSE);
    failures += ruf_case_run(RUF_PROGRESS_CLOSE_OK);
    failures += ruf_case_run(RUF_PLAN_CLOSE);
    failures += rus_case(false);
    return failures + rus_case(true);
}
#else
int test_app_receive_ui(void)
{
    puts("SKIP (app_receive_ui requires Linux Xvfb and native test seams)"); return 0;
}
#endif
#else
int test_app_receive(void)
{
    printf("SKIP (app_receive requires POSIX native presenter fixtures)\n");
    return 0;
}
int test_app_receive_ui(void)
{
    puts("SKIP (app_receive_ui requires Linux Xvfb and native test seams)"); return 0;
}
#endif
