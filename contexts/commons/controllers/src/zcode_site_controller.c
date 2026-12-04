/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ZCODE Library HTML site controller. See
 * controllers/zcode_site_controller.h for the route list and the truth /
 * safe-downloading discipline. Rendering lives in
 * contexts/commons/views/src/zcode_view{,_pages}.c; this file owns routing, the
 * projection reads, and the CAS download path.
 *
 * Every read goes through the SAME contexts/commons/modules/vcs projections the zcode.* typed
 * commands call (package_index, the persisted release/manifest wires, the
 * reward ledger, the rank projection, the badge store, the node-global
 * swarm engine) — a one-shot CLI and this site render the same facts,
 * and there is no website database. */

#include "controllers/zcode_site_controller.h"
#include "site_route_internal.h"

#include "views/zcode_view.h"

#include "base/hex.h"
#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "util/template.h" /* html_escape */
#include "util/util.h"     /* GetDataDir */
#include "vcs/package_attest.h"
#include "vcs/package_badge.h"
#include "vcs/package_contributor.h"
#include "vcs/package_index.h"
#include "vcs/package_manifest.h"
#include "vcs/package_rank.h"
#include "vcs/package_release.h"
#include "vcs/package_reward.h"
#include "vcs/package_swarm_node.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ZS_LOG "zcode.site"

/* Bounded attestation dir scan (mirrors ZC_VERIFY_MAX_SCAN in
 * tools/command/native_zcode_command.c). */
#define ZS_ATTEST_MAX_SCAN 256u

/* ── small helpers ────────────────────────────────────────────────── */

static bool zs_path_eq(const char *path, const char *want)
{
    return path && strcmp(path, want) == 0;
}

static bool zs_copy_route_segment(char *out, size_t out_size,
                                  const char *input)
{
    size_t len = strcspn(input, "/");
    if (len == 0 || len >= out_size)
        return false;
    memcpy(out, input, len);
    out[len] = '\0';
    return true;
}

/* views/zcode_view.c copies an attachment name into safe_name[80]. */
#define ZS_ATTACHMENT_NAME_MAX 79u

/* One decoded percent-byte, or 0 when the pair is missing or not hex. */
static int zs_percent_byte(const char *src, size_t srclen, size_t si,
                           unsigned char *out)
{
    int hi, lo;
    if (si + 2 >= srclen)
        return 0;
    hi = zcl_hex_nibble(src[si + 1], true);
    lo = zcl_hex_nibble(src[si + 2], true);
    if (hi < 0 || lo < 0)
        return 0;
    *out = (unsigned char)((hi << 4) | lo);
    return 1;
}

/* Percent/`+` decode. (size_t)-1 when the decoded form does not fit, src is
 * missing, or a decoded byte is NUL (a C string would silently drop the
 * tail). Invalid % sequences stay literal, matching the previous decoder. */
static size_t zs_url_decode(char *dst, size_t dstmax, const char *src,
                            size_t srclen)
{
    size_t di = 0;
    if (!dst || dstmax == 0)
        return (size_t)-1;
    if (!src) {
        dst[0] = '\0';
        return srclen == 0 ? 0 : (size_t)-1;
    }
    for (size_t si = 0; si < srclen; si++) {
        unsigned char c = (unsigned char)src[si];
        if (c == '%' && zs_percent_byte(src, srclen, si, &c))
            si += 2;
        else if (c == '+')
            c = ' ';
        if (c == 0 || di >= dstmax - 1) {
            dst[0] = '\0';
            return (size_t)-1;
        }
        dst[di++] = (char)c;
    }
    dst[di] = '\0';
    return di;
}

/* One q= parameter, matched at a '&' boundary. 0 = absent or empty,
 * 1 = keyword stored, -1 = rejected (too long, embedded NUL, bad buffer).
 * strstr("q=") is wrong: "req=" and "xq=" contain that substring. */
static int zs_query_keyword(const char *query, char *out, size_t outmax)
{
    const char *p;
    if (!out || outmax < 2)
        return -1;
    out[0] = '\0';
    if (!query)
        return 0;
    p = query;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t len = amp ? (size_t)(amp - p) : strlen(p);
        if (len >= 2 && p[0] == 'q' && p[1] == '=') {
            size_t n = zs_url_decode(out, outmax, p + 2, len - 2);
            if (n == (size_t)-1)
                return -1;
            return n > 0 ? 1 : 0;
        }
        p = amp ? amp + 1 : p + len;
    }
    return 0;
}

/* Operator hex may be any case. On-disk names are lowercase encode output. */
static bool zs_canonical_hex(const char *text, size_t nbytes,
                             char *out, size_t out_cap)
{
    uint8_t raw[33];
    if (!text || !out || nbytes == 0 || nbytes > sizeof(raw))
        return false;
    if (out_cap < nbytes * 2u + 1u)
        return false;
    bool decoded = zcl_hex_decode(text, raw, nbytes);
    if (!decoded)
        return false;
    zcl_hex_encode(raw, nbytes, out);
    return true;
}

/* Manifest attachment name: full root plus the .manifest suffix, inside
 * the view's 79-byte filename budget. -1 when it would be truncated. */
static int zs_manifest_filename(const char *root_hex, char *out, size_t cap)
{
    int n;
    if (!root_hex || !out || cap == 0)
        return -1;
    n = snprintf(out, cap, "zcode-%s.manifest", root_hex);
    if (n <= 0 || (size_t)n >= cap || (size_t)n > ZS_ATTACHMENT_NAME_MAX)
        return -1;
    return n;
}

/* Read one bounded file fully (allocates *out; caller frees). False when
 * missing, unreadable, empty, or over cap (trailing bytes = not the exact
 * object) — the zc_read_object discipline from the publish command. */
static bool zs_read_object(const char *path, size_t cap, uint8_t **out,
                           size_t *out_len)
{
    *out = NULL;
    *out_len = 0;
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    uint8_t *buf = zcl_malloc(cap, "zs_read_object");
    if (!buf) {
        fclose(f);
        return false;
    }
    size_t len = fread(buf, 1, cap, f);
    if (len == cap)
        (void)fgetc(f); /* Distinguish an exact-cap object from an extra byte. */
    bool ok = !ferror(f) && feof(f) && len > 0;
    fclose(f);
    if (!ok) {
        free(buf);
        return false;
    }
    *out = buf;
    *out_len = len;
    return true;
}

/* A minimal styled error page for capacity/integrity failures (the named
 * honest failure — never a truncated payload or a silent 0). */
static size_t zs_simple_error(const char *status, const char *title,
                              const char *detail, uint8_t *resp, size_t max)
{
    char safe_title[128], safe_detail[256];
    html_escape(safe_title, sizeof(safe_title), title ? title : "error");
    html_escape(safe_detail, sizeof(safe_detail), detail ? detail : "");
    char body[2048];
    int n = snprintf(body, sizeof(body),
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<title>%s</title></head><body><main id='content'>"
        "<h1>%s</h1><p>%s</p>"
        "<p><a href='/zcode'>&larr; ZCODE Library</a></p>"
        "</main></body></html>",
        safe_title, safe_title, safe_detail);
    if (n < 0)
        n = 0;
    /* snprintf returns the would-be length; clamp to the bytes stored. */
    if (n >= (int)sizeof(body))
        n = (int)sizeof(body) - 1;
    return zcode_error_response(status, body, (size_t)n, resp, max);
}

/* Resolve the datadir: the explicit argument wins; NULL resolves through
 * GetDataDir(true) (the HTTPS listener carries no datadir context). */
static bool zs_datadir(const char *datadir, char out[4400])
{
    if (datadir && datadir[0]) {
        int n = snprintf(out, 4400, "%s", datadir);
        return n > 0 && n < 4400;
    }
    GetDataDir(true, out, 4400);
    return out[0] != '\0';
}

/* ── /zcode ─────────────────────────────────────────────────────────── */

static size_t zs_handle_index(const char *zcode_dir, uint8_t *resp,
                              size_t max)
{
    /* A missing releases directory is an empty index object. NULL is a
     * failed read; rendering it as zero packages would look like a library
     * that has nothing published. */
    struct vcs_package_index *index = vcs_package_index_build(zcode_dir);
    if (!index)
        return zs_simple_error("500 Internal Server Error",
                               "index unavailable",
                               "the package index could not be built",
                               resp, max);
    size_t packages = vcs_package_index_count(index);
    vcs_package_index_free(index);
    uint64_t facts = 0;
    struct vcs_reward_ledger *ledger = vcs_reward_ledger_load(zcode_dir);
    if (ledger) {
        facts = (uint64_t)vcs_reward_ledger_fact_count(ledger);
        vcs_reward_ledger_free(ledger);
    }
    size_t badges = 0;
    struct vcs_badge_store *store = vcs_badge_store_load(zcode_dir);
    if (store) {
        badges = vcs_badge_store_badge_count(store);
        vcs_badge_store_free(store);
    }
    return zcode_view_index(packages, facts, badges,
                            vcs_swarm_engine_global() != NULL, resp, max);
}

/* ── /zcode/packages ────────────────────────────────────────────────── */

static size_t zs_handle_packages(const char *zcode_dir, const char *query,
                                 uint8_t *resp, size_t max)
{
    char keyword[64];
    int keyword_rc = zs_query_keyword(query, keyword, sizeof(keyword));
    struct vcs_package_index *index;
    if (keyword_rc < 0)
        return zs_simple_error("400 Bad Request", "search query rejected",
                               "q must be one parameter of at most 63 decoded "
                               "bytes and must not contain a NUL",
                               resp, max);
    index = vcs_package_index_build(zcode_dir);
    if (!index)
        return zs_simple_error("500 Internal Server Error",
                               "Package list unavailable",
                               "We could not load the package list. Please try again.",
                               resp, max);
    struct vcs_package_search search = {0};
    if (keyword_rc > 0)
        search.keyword = keyword;
    const struct vcs_package_index_entry *rows[ZCODE_VIEW_MAX_ROWS];
    size_t total = vcs_package_index_search(index, &search, rows,
                                            ZCODE_VIEW_MAX_ROWS);
    size_t rendered = total < ZCODE_VIEW_MAX_ROWS ? total
                                                  : ZCODE_VIEW_MAX_ROWS;
    size_t scanned = vcs_package_index_count(index);
    size_t n = zcode_view_packages(rows, rendered, total, scanned,
                                   keyword[0] ? keyword : NULL, resp, max);
    vcs_package_index_free(index);
    return n;
}

/* One attestation wire file under the attestations dir: true when it parses
 * and names the package root. The bounded scan in zs_scan_attestations owns
 * the counting; *a is written only when the file is read. */
static bool zs_attest_names_root(const char *dir, const char *name,
                                 const uint8_t root[32],
                                 struct vcs_package_attest *a)
{
    char apath[4800];
    int an = snprintf(apath, sizeof(apath), "%s/%s", dir, name);
    if (an < 0 || (size_t)an >= sizeof(apath))
        return false;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    bool parsed = false;
    if (zs_read_object(apath, VCS_PACKAGE_ATTEST_MAX_WIRE_BYTES, &wire,
                       &wire_len)) {
        parsed = vcs_package_attest_parse(wire, wire_len, a) ==
                 VCS_PACKAGE_ATTEST_OK;
        free(wire);
    }
    return parsed && memcmp(a->package_root, root, 32) == 0;
}

/* Verifier attestations naming this root (bounded scan; parse, filter by
 * package root — quorum evaluation stays with zcode.package.verify, this
 * page lists the attestation facts). The caller zeroes the three counters;
 * at most ZCODE_VIEW_MAX_ATTESTS matches are kept in attests. */
static void zs_scan_attestations(const char *zcode_dir,
                                 const uint8_t root[32],
                                 struct vcs_package_attest *attests,
                                 size_t *shown, size_t *matching,
                                 size_t *scanned)
{
    char path[4500];
    snprintf(path, sizeof(path), "%s/attestations", zcode_dir);
    DIR *dir = opendir(path);
    if (!dir)
        return;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        uint8_t scratch[32];
        if (!zcl_hex_decode_lower(ent->d_name, scratch, 32))
            continue;
        if (*scanned == ZS_ATTEST_MAX_SCAN)
            break;
        (*scanned)++;
        struct vcs_package_attest a;
        if (!zs_attest_names_root(path, ent->d_name, root, &a))
            continue;
        (*matching)++;
        if (*shown < ZCODE_VIEW_MAX_ATTESTS)
            attests[(*shown)++] = a;
    }
    closedir(dir);
}

/* The local swarm view: how many peers currently advertise the root; -1
 * when no swarm engine runs or it has no status for the root. */
static long zs_swarm_advertisers(const uint8_t root[32])
{
    long advertisers = -1;
    struct vcs_swarm_engine *engine = vcs_swarm_engine_global();
    if (engine) {
        struct vcs_swarm_download_status st;
        if (vcs_swarm_engine_download_status(engine, root, &st))
            advertisers = (long)st.advertisers;
    }
    return advertisers;
}

/* ── /zcode/package/<root> ──────────────────────────────────────────── */

static size_t zs_handle_package(const char *zcode_dir, const char *root_hex,
                                uint8_t *resp, size_t max)
{
    uint8_t root[32];
    if (!zcl_hex_decode(root_hex, root, 32))
        return zcode_view_package_not_found(root_hex, resp, max);

    struct vcs_package_index *index = vcs_package_index_build(zcode_dir);
    if (!index)
        return zs_simple_error("500 Internal Server Error",
                               "index unavailable",
                               "the package index could not be built",
                               resp, max);
    const struct vcs_package_index_entry *entry =
        vcs_package_index_find_root(index, root);
    if (!entry) {
        vcs_package_index_free(index);
        return zcode_view_package_not_found(root_hex, resp, max);
    }
    struct vcs_package_index_entry entry_copy = *entry;
    vcs_package_index_free(index);

    /* The persisted signed envelope (the publisher-signature surface). */
    struct vcs_package_release release;
    bool release_ok = false;
    char path[4500];
    snprintf(path, sizeof(path), "%s/releases/%s", zcode_dir,
             entry_copy.release_id_hex);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (zs_read_object(path, VCS_PACKAGE_RELEASE_MAX_WIRE_BYTES, &wire,
                       &wire_len)) {
        release_ok = vcs_package_release_parse(wire, wire_len, &release) ==
                     VCS_PACKAGE_RELEASE_OK;
        free(wire);
    }

    /* The persisted manifest (the bounded file page). */
    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    bool manifest_ok = false;
    if (entry_copy.manifest_present) {
        snprintf(path, sizeof(path), "%s/manifests/%s", zcode_dir,
                 entry_copy.package_root_hex);
        wire = NULL;
        wire_len = 0;
        if (zs_read_object(path, VCS_PACKAGE_MANIFEST_MAX_WIRE_BYTES, &wire,
                           &wire_len)) {
            manifest_ok = vcs_package_manifest_parse(wire, wire_len,
                                                     &manifest);
            free(wire);
        }
    }

    /* Verifier attestations and the local swarm view (see the helpers). */
    struct vcs_package_attest attests[ZCODE_VIEW_MAX_ATTESTS];
    size_t attest_shown = 0, attest_matching = 0, attest_scanned = 0;
    zs_scan_attestations(zcode_dir, root, attests, &attest_shown,
                         &attest_matching, &attest_scanned);
    long advertisers = zs_swarm_advertisers(root);

    struct zcode_view_package_input in = {
        .entry = &entry_copy,
        .release = release_ok ? &release : NULL,
        .manifest = manifest_ok ? &manifest : NULL,
        .files_shown = manifest_ok
            ? (manifest.count < ZCODE_VIEW_MAX_FILES ? manifest.count
                                                     : ZCODE_VIEW_MAX_FILES)
            : 0,
        .attestations = attests,
        .attest_shown = attest_shown,
        .attest_matching = attest_matching,
        .attest_scanned = attest_scanned,
        .swarm_advertisers = advertisers,
    };
    size_t n = zcode_view_package(&in, resp, max);
    vcs_package_manifest_free(&manifest);
    return n;
}

/* Earned badges for one publisher (the operator policy lens when
 * configured). *total counts every earned badge, *shown the rows written to
 * badges[]. Returns whether the policy lens applied. */
static bool zs_publisher_badges(const char *zcode_dir,
                                const uint8_t pubkey[33],
                                struct vcs_badge badges[ZCODE_VIEW_MAX_ROWS],
                                size_t *shown, size_t *total)
{
    bool policy_ok = false;
    *total = 0;
    *shown = 0;
    struct vcs_badge_store *bstore = vcs_badge_store_load(zcode_dir);
    if (bstore) {
        struct vcs_badge_policy policy;
        policy_ok = vcs_badge_policy_load(zcode_dir, &policy);
        *total = vcs_badge_store_contributor_badges(
            bstore, policy_ok ? &policy : NULL, pubkey, badges,
            ZCODE_VIEW_MAX_ROWS);
        *shown = *total < ZCODE_VIEW_MAX_ROWS ? *total : ZCODE_VIEW_MAX_ROWS;
        vcs_badge_store_free(bstore);
    }
    return policy_ok;
}

/* ── /zcode/publisher/<pubkey> ──────────────────────────────────────── */

static size_t zs_handle_publisher(const char *zcode_dir,
                                  const char *publisher_hex, uint8_t *resp,
                                  size_t max)
{
    char canonical[67];
    uint8_t pubkey[33];
    if (!zcl_hex_decode(publisher_hex, pubkey, 33))
        return zcode_view_publisher_not_found(publisher_hex, resp, max);
    zcl_hex_encode(pubkey, 33, canonical);
    publisher_hex = canonical;

    struct vcs_package_index *index = vcs_package_index_build(zcode_dir);
    if (!index)
        return zs_simple_error("500 Internal Server Error",
                               "index unavailable",
                               "the package index could not be built",
                               resp, max);
    struct vcs_zcode_contributor contributor;
    if (!vcs_zcode_contributor_from_index(index, publisher_hex,
                                          &contributor)) {
        vcs_package_index_free(index);
        return zcode_view_publisher_not_found(publisher_hex, resp, max);
    }
    struct vcs_package_search search = {0};
    search.publisher = publisher_hex;
    const struct vcs_package_index_entry *pkgs[ZCODE_VIEW_MAX_ROWS];
    size_t pkgs_total = vcs_package_index_search(index, &search, pkgs,
                                                 ZCODE_VIEW_MAX_ROWS);
    size_t pkgs_shown = pkgs_total < ZCODE_VIEW_MAX_ROWS
        ? pkgs_total : ZCODE_VIEW_MAX_ROWS;
    /* The search hands back pointers INTO the index's entry array, which
     * the free below releases — take value copies first, the same way
     * zs_handle_package does. The entry struct is fixed arrays and scalars
     * with no owned pointers, so assignment is a complete copy. */
    struct vcs_package_index_entry pkg_rows[ZCODE_VIEW_MAX_ROWS];
    for (size_t i = 0; i < pkgs_shown; i++) {
        pkg_rows[i] = *pkgs[i];
        pkgs[i] = &pkg_rows[i];
    }
    vcs_package_index_free(index);

    /* ZCODE Score: the settled reward-ledger totals (a separate fact from
     * the simulated token tally; never a balance). */
    struct vcs_reward_contributor_totals totals;
    struct vcs_reward_ledger *ledger = vcs_reward_ledger_load(zcode_dir);
    bool have_ledger = ledger != NULL;
    if (ledger)
        vcs_reward_contributor_totals(ledger, pubkey, &totals);

    /* All-time rank (the same projection zcode.leaderboard.all renders). */
    struct vcs_rank_entry rank_entry;
    bool ranked = false;
    if (ledger) {
        struct vcs_rank_window window;
        if (vcs_rank_window_for(VCS_RANK_PERIOD_ALL_TIME,
                                vcs_rank_day_from_unix(
                                    platform_time_wall_unix()),
                                &window)) {
            struct vcs_rank_projection *proj =
                vcs_rank_projection_build(ledger, &window);
            if (proj) {
                ranked = vcs_rank_contributor(proj, VCS_RANK_CATEGORY_OVERALL,
                                              pubkey, &rank_entry);
                vcs_rank_projection_free(proj);
            }
        }
    }
    if (ledger)
        vcs_reward_ledger_free(ledger);

    /* Earned badges (the operator policy lens when configured). */
    struct vcs_badge badges[ZCODE_VIEW_MAX_ROWS];
    size_t badges_total = 0, badges_shown = 0;
    bool policy_ok = zs_publisher_badges(zcode_dir, pubkey, badges,
                                         &badges_shown, &badges_total);

    struct zcode_view_publisher_input in = {
        .contributor = &contributor,
        .totals = have_ledger ? &totals : NULL,
        .rank = ranked ? &rank_entry : NULL,
        .badges = badges,
        .badges_shown = badges_shown,
        .badges_total = badges_total,
        .badge_policy = policy_ok,
        .packages = pkgs,
        .packages_shown = pkgs_shown,
        .packages_total = pkgs_total,
    };
    return zcode_view_publisher(&in, resp, max);
}

/* ── /zcode/leaderboard ─────────────────────────────────────────────── */

static size_t zs_handle_leaderboard(const char *zcode_dir,
                                    const char *period_str, uint8_t *resp,
                                    size_t max)
{
    enum vcs_rank_period period;
    if (zs_path_eq(period_str, "daily"))
        period = VCS_RANK_PERIOD_DAILY;
    else if (zs_path_eq(period_str, "weekly"))
        period = VCS_RANK_PERIOD_WEEKLY;
    else if (zs_path_eq(period_str, "monthly"))
        period = VCS_RANK_PERIOD_MONTHLY;
    else if (zs_path_eq(period_str, "all"))
        period = VCS_RANK_PERIOD_ALL_TIME;
    else
        return zcode_view_route_not_found(period_str, resp, max);

    struct vcs_rank_window window;
    if (!vcs_rank_window_for(period,
                             vcs_rank_day_from_unix(
                                 platform_time_wall_unix()),
                             &window))
        return zs_simple_error("500 Internal Server Error",
                               "window unavailable",
                               "the period window could not be computed",
                               resp, max);
    struct vcs_reward_ledger *ledger = vcs_reward_ledger_load(zcode_dir);
    if (!ledger)
        return zs_simple_error("500 Internal Server Error",
                               "ledger unavailable",
                               "the reward ledger could not be replayed",
                               resp, max);
    struct vcs_rank_projection *proj =
        vcs_rank_projection_build(ledger, &window);
    vcs_reward_ledger_free(ledger);
    if (!proj)
        return zs_simple_error("500 Internal Server Error",
                               "projection unavailable",
                               "the rank projection could not be built",
                               resp, max);
    struct vcs_rank_entry rows[VCS_RANK_MAX_PAGE_ROWS];
    size_t total = vcs_rank_table(proj, VCS_RANK_CATEGORY_OVERALL, rows,
                                  VCS_RANK_MAX_PAGE_ROWS);
    size_t shown = total < VCS_RANK_MAX_PAGE_ROWS ? total
                                                  : VCS_RANK_MAX_PAGE_ROWS;
    size_t n = zcode_view_leaderboard(
        period, &window, rows, shown, total,
        vcs_rank_projection_facts_used(proj),
        vcs_rank_projection_facts_dropped(proj),
        vcs_rank_projection_truncated(proj), resp, max);
    vcs_rank_projection_free(proj);
    return n;
}

/* ── /zcode/badges ──────────────────────────────────────────────────── */

static size_t zs_handle_badges(const char *zcode_dir, uint8_t *resp,
                               size_t max)
{
    struct vcs_badge_store *store = vcs_badge_store_load(zcode_dir);
    if (!store)
        return zs_simple_error("500 Internal Server Error",
                               "badge store unavailable",
                               "the badge store could not be replayed",
                               resp, max);
    struct vcs_badge_policy policy;
    bool policy_ok = vcs_badge_policy_load(zcode_dir, &policy);

    /* Rows: recognized badges when the operator policy lens is configured,
     * every signature-valid wire otherwise (the page says which). */
    struct vcs_badge badges[ZCODE_VIEW_MAX_BADGES];
    size_t shown = 0, total = 0;
    size_t count = vcs_badge_store_badge_count(store);
    for (size_t i = 0; i < count; i++) {
        const struct vcs_badge *b = vcs_badge_store_at(store, i);
        if (!b)
            continue;
        if (policy_ok && !vcs_badge_recognized(b, &policy))
            continue;
        total++;
        if (shown < ZCODE_VIEW_MAX_BADGES)
            badges[shown++] = *b;
    }
    size_t n = zcode_view_badges(badges, shown, total, policy_ok,
                                 vcs_badge_store_corrupt_count(store),
                                 vcs_badge_store_truncated(store),
                                 resp, max);
    vcs_badge_store_free(store);
    return n;
}

/* ── /zcode/download ────────────────────────────────────────────────── */

/* Serve the manifest wire as an attachment. */
static size_t zs_download_manifest(const char *zcode_dir,
                                   const char *root_hex, uint8_t *resp,
                                   size_t max)
{
    char path[4500];
    int n = snprintf(path, sizeof(path), "%s/manifests/%s", zcode_dir,
                     root_hex);
    if (n < 0 || (size_t)n >= sizeof(path))
        return zcode_view_package_not_found(root_hex, resp, max);
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (!zs_read_object(path, VCS_PACKAGE_MANIFEST_MAX_WIRE_BYTES, &wire,
                        &wire_len))
        return zcode_view_package_not_found(root_hex, resp, max);
    char filename[80];
    if (zs_manifest_filename(root_hex, filename, sizeof(filename)) < 0) {
        free(wire);
        return zs_simple_error("500 Internal Server Error",
                               "download name too long",
                               "the manifest filename does not fit the "
                               "attachment header; nothing was sent",
                               resp, max);
    }
    size_t written = zcode_download_response(wire, wire_len, filename,
                                             resp, max);
    free(wire);
    if (written == 0)
        return zs_simple_error("503 Service Unavailable",
                               "response capacity exceeded",
                               "the manifest does not fit this transport's "
                               "response budget; nothing was sent",
                               resp, max);
    return written;
}

/* Load the manifest-committed hash for one coordinate. */
static bool zs_chunk_hash(const char *zcode_dir, const char *root_hex,
                          unsigned long file_index, unsigned long chunk_index,
                          uint8_t committed[32])
{
    char path[4500];
    int pn = snprintf(path, sizeof(path), "%s/manifests/%s", zcode_dir,
                      root_hex);
    if (pn <= 0 || (size_t)pn >= sizeof(path))
        return false;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    struct vcs_package_manifest manifest;
    vcs_package_manifest_init(&manifest);
    bool parsed = false;
    if (zs_read_object(path, VCS_PACKAGE_MANIFEST_MAX_WIRE_BYTES, &wire,
                       &wire_len)) {
        parsed = vcs_package_manifest_parse(wire, wire_len, &manifest);
        free(wire);
    }
    bool valid = parsed && file_index < manifest.count &&
                 chunk_index < manifest.files[file_index].chunk_count;
    if (valid)
        memcpy(committed, manifest.files[file_index].chunk_hashes + chunk_index * 32, 32);
    vcs_package_manifest_free(&manifest);
    return valid;
}

/* Takes ownership of verified bytes, including on an output refusal. */
static size_t zs_chunk_response(uint8_t *bytes, size_t bytes_len,
                                const char *root_hex, unsigned long file_index,
                                unsigned long chunk_index, bool sliced,
                                size_t offset, uint8_t *resp, size_t max)
{
    char filename[80];
    int fn = snprintf(filename, sizeof(filename),
                      "zcode-chunk-%.8s-%lu-%lu.bin",
                      root_hex ? root_hex : "", file_index, chunk_index);
    if (fn <= 0 || (size_t)fn >= sizeof(filename) ||
        (size_t)fn > ZS_ATTACHMENT_NAME_MAX) {
        free(bytes);
        return zs_simple_error("500 Internal Server Error",
                               "download name too long",
                               "the chunk filename does not fit the "
                               "attachment header; nothing was sent",
                               resp, max);
    }
    if (sliced && offset >= bytes_len) {
        free(bytes);
        return zcode_view_package_not_found(root_hex, resp, max);
    }
    size_t take = sliced ? bytes_len - offset : bytes_len;
    if (sliced && take > 48u * 1024u)
        take = 48u * 1024u;
    size_t written = zcode_download_response(bytes + offset, take, filename,
                                             resp, max);
    free(bytes);
    if (!written)
        return zs_simple_error("503 Service Unavailable",
                               "response capacity exceeded",
                               "the chunk does not fit this transport's "
                               "response budget; fetch it via the swarm "
                               "instead — nothing was sent", resp, max);
    return written;
}

/* Serve one chunk as an attachment, rehashed against the manifest-
 * committed SHA3-256 before a single byte is emitted (the store's
 * rehash-on-read discipline). */
static bool zs_parse_index(const char *s, unsigned long max, unsigned long *out)
{
    if (!s || s[0] < '0' || s[0] > '9')
        return false;
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 10);
    if (errno == ERANGE || !end || *end != '\0' || v > max)
        return false;
    *out = v;
    return true;
}

static size_t zs_download_chunk(const char *zcode_dir, const char *root_hex,
                                const char *file_str,
                                const char *chunk_str, bool sliced,
                                size_t offset, uint8_t *resp,
                                size_t max)
{
    unsigned long file_index, chunk_index;
    if (!zs_parse_index(file_str, 1000000UL, &file_index) ||
        !zs_parse_index(chunk_str, 64UL, &chunk_index))
        return zcode_view_package_not_found(root_hex, resp, max);

    /* The manifest is the chunk-hash authority. */
    char path[4500];
    uint8_t committed[32];
    if (!zs_chunk_hash(zcode_dir, root_hex, file_index, chunk_index, committed))
        return zcode_view_package_not_found(root_hex, resp, max);

    /* Read the CAS object named by the committed hash. */
    char hash_hex[65];
    zcl_hex_encode(committed, 32, hash_hex);
    int pn = snprintf(path, sizeof(path), "%s/cas/sha3/%02x/%s", zcode_dir,
             committed[0], hash_hex);
    if (pn < 0 || (size_t)pn >= sizeof(path))
        return zcode_view_package_not_found(root_hex, resp, max);
    uint8_t *bytes = NULL;
    size_t bytes_len = 0;
    if (!zs_read_object(path, VCS_PACKAGE_CHUNK_BYTES, &bytes, &bytes_len))
        return zs_simple_error("404 Not Found", "chunk not hosted",
                               "the chunk is committed by the manifest but "
                               "not present in this node's CAS",
                               resp, max);

    /* Rehash-on-read: serve only bytes that hash to the committed value. */
    uint8_t actual[32];
    if (!vcs_package_chunk_hash(bytes, bytes_len, actual) ||
        memcmp(actual, committed, 32) != 0) {
        free(bytes);
        LOG_ERROR(ZS_LOG, "CAS integrity failure serving %s chunk %lu/%lu: "
                "stored bytes do not hash to the committed value",
                root_hex, file_index, chunk_index);
        return zs_simple_error("500 Internal Server Error",
                               "CAS integrity failure",
                               "the stored chunk bytes do not hash to the "
                               "manifest-committed value; nothing was sent",
                               resp, max);
    }

    return zs_chunk_response(bytes, bytes_len, root_hex, file_index, chunk_index,
                             sliced, offset, resp, max);
}

static size_t zs_handle_download(const char *zcode_dir, const char *rest,
                                 uint8_t *resp, size_t max)
{
    /* rest: "<64hex>" (manifest) or "<64hex>/<file>/<chunk>" (chunk). */
    char root_hex[80];
    if (!zs_copy_route_segment(root_hex, sizeof(root_hex), rest))
        return zcode_view_package_not_found("invalid", resp, max);
    const char *slash = strchr(rest, '/');

    char canonical[65];
    if (!zs_canonical_hex(root_hex, 32, canonical, sizeof(canonical)))
        return zcode_view_package_not_found(root_hex, resp, max);

    if (!slash)
        return zs_download_manifest(zcode_dir, canonical, resp, max);

    /* Chunk form: the remainder must be exactly <file>/<chunk>. */
    const char *file_str = slash + 1;
    char coords[64];
    if (strlen(file_str) >= sizeof(coords))
        return zcode_view_package_not_found(root_hex, resp, max);
    memcpy(coords, file_str, strlen(file_str) + 1);
    char *csep = strchr(coords, '/');
    if (!csep)
        return zcode_view_package_not_found(root_hex, resp, max);
    *csep = '\0';
    const char *chunk_str = csep + 1;
    if (strchr(chunk_str, '/') || !coords[0] || !chunk_str[0])
        return zcode_view_package_not_found(root_hex, resp, max);
    return zs_download_chunk(zcode_dir, canonical, coords, chunk_str, false,
                             0, resp, max);
}

/* The slice coordinates have one unambiguous spelling. The bound also
 * prevents arithmetic overflow before any file is read. */
static bool zs_slice_number(const char *s, size_t limit, size_t *out)
{
    size_t n = 0;
    if (!s[0] || (s[0] == '0' && s[1]))
        return false;
    for (size_t i = 0; s[i]; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
        unsigned digit = (unsigned)(s[i] - '0');
        /* digit > limit underflows the unsigned subtraction below. */
        if (digit > limit || n > (limit - digit) / 10u)
            return false;
        n = n * 10u + digit;
    }
    *out = n;
    return true;
}

static size_t zs_slice_request(const char *zcode_dir, const char *rest,
                               uint8_t *resp, size_t max)
{
    char route[160];
    if (strlen(rest) >= sizeof(route))
        return zcode_view_package_not_found("invalid", resp, max);
    memcpy(route, rest, strlen(rest) + 1);
    char *parts[5];
    parts[0] = route;
    for (size_t i = 1; i < 5; i++) {
        char *slash = strchr(parts[i - 1], '/');
        if (!slash)
            return zcode_view_package_not_found("invalid", resp, max);
        *slash = 0;
        parts[i] = slash + 1;
    }
    char canonical[65];
    size_t file, chunk, offset;
    if (!zs_canonical_hex(parts[0], 32, canonical, sizeof(canonical)) ||
        strcmp(parts[3], "slice") ||
        !zs_slice_number(parts[1], 1000000u, &file) ||
        !zs_slice_number(parts[2], 64u, &chunk) ||
        !zs_slice_number(parts[4], VCS_PACKAGE_CHUNK_BYTES - 1u, &offset))
        return zcode_view_package_not_found("invalid", resp, max);
    return zs_download_chunk(zcode_dir, canonical, parts[1], parts[2], true,
                             offset, resp, max);
}

/* Offset just past the first CRLFCRLF, or 0. Scans only the written bytes. */
static size_t zs_header_end(const uint8_t *resp, size_t n)
{
    size_t i;
    if (!resp || n < 4)
        return 0;
    for (i = 0; i + 3 < n; i++) {
        if (resp[i] == '\r' && resp[i + 1] == '\n' &&
            resp[i + 2] == '\r' && resp[i + 3] == '\n')
            return i + 4;
    }
    return 0;
}

static size_t zs_slice_route(const char *method, const char *path,
                             const char *route, const char *zcode_dir, size_t body_len,
                             uint8_t *resp, size_t max)
{
    bool head = method && strcmp(method, "HEAD") == 0;
    size_t n;
    size_t prefix;
    if ((!head && (!method || strcmp(method, "GET"))) || strchr(path, '?') || body_len)
        n = zcode_view_package_not_found("invalid", resp, max);
    else
        n = zs_slice_request(zcode_dir, route + 16, resp, max);
    if (!head || !n)
        return n;
    /* A missing terminator used to return 0 after strstr walked off. */
    prefix = zs_header_end(resp, n);
    if (prefix == 0)
        return zs_simple_error("500 Internal Server Error",
                               "response headers incomplete",
                               "HEAD could not find the header "
                               "terminator; nothing was sent",
                               resp, max);
    return prefix;
}

/* The index, the package list, one package and one publisher. Sets *n and
 * returns true when the route is one of these. */
static bool zs_route_catalog(const char *zcode_dir, const char *route,
                             const char *query, uint8_t *resp, size_t max,
                             size_t *n)
{
    if (zs_path_eq(route, "/zcode") || zs_path_eq(route, "/zcode/")) {
        *n = zs_handle_index(zcode_dir, resp, max);
        return true;
    }
    if (zs_path_eq(route, "/zcode/packages") ||
        zs_path_eq(route, "/zcode/packages/") ||
        zs_path_eq(route, "/zcode/contexts/commons/packages/")) {
        *n = zs_handle_packages(zcode_dir, query, resp, max);
        return true;
    }
    if (strncmp(route, "/zcode/package/", 15) == 0) {
        const char *root_hex = route + 15;
        char rh[80];
        if (!zs_copy_route_segment(rh, sizeof(rh), root_hex))
            *n = zcode_view_package_not_found("invalid", resp, max);
        else
            *n = zs_handle_package(zcode_dir, rh, resp, max);
        return true;
    }
    if (strncmp(route, "/zcode/publisher/", 17) == 0) {
        const char *pub_hex = route + 17;
        char ph[80];
        if (!zs_copy_route_segment(ph, sizeof(ph), pub_hex))
            *n = zcode_view_route_not_found(route, resp, max);
        else
            *n = zs_handle_publisher(zcode_dir, ph, resp, max);
        return true;
    }
    return false;
}

/* The leaderboard, the badges and the downloads. Sets *n and returns true
 * when the route is one of these. */
static bool zs_route_scores(const char *zcode_dir, const char *route,
                            uint8_t *resp, size_t max, size_t *n)
{
    if (zs_path_eq(route, "/zcode/leaderboard") ||
        zs_path_eq(route, "/zcode/leaderboard/")) {
        *n = zcode_view_leaderboard_index(resp, max);
        return true;
    }
    if (strncmp(route, "/zcode/leaderboard/", 19) == 0) {
        const char *period = route + 19;
        char ps[24];
        if (!zs_copy_route_segment(ps, sizeof(ps), period))
            *n = zcode_view_route_not_found(route, resp, max);
        else
            *n = zs_handle_leaderboard(zcode_dir, ps, resp, max);
        return true;
    }
    if (zs_path_eq(route, "/zcode/badges") ||
        zs_path_eq(route, "/zcode/badges/")) {
        *n = zs_handle_badges(zcode_dir, resp, max);
        return true;
    }
    if (strncmp(route, "/zcode/download/", 16) == 0) {
        *n = zs_handle_download(zcode_dir, route + 16, resp, max);
        return true;
    }
    return false;
}

/* ── router ─────────────────────────────────────────────────────────── */

size_t zcode_site_handle_request(const char *method, const char *path,
                                 const uint8_t *body, size_t body_len,
                                 uint8_t *response, size_t response_max,
                                 const char *datadir)
{
    (void)method;  /* read-only surface: GET and HEAD render identically */
    (void)body;
    (void)body_len;
    if (!path || !response)
        return 0;

    /* Split the route from the query string (bounded copy). */
    char route[1024];
    const char *query = site_split_route(path, route, sizeof(route));

    /* Public onboarding is compiled content, independent of private stores. */
    if (zs_path_eq(route, "/zcode/develop") ||
        zs_path_eq(route, "/zcode/develop/"))
        return zcode_view_develop(response, response_max);

    char dd[4400];
    if (!zs_datadir(datadir, dd))
        return zs_simple_error("500 Internal Server Error",
                               "datadir unavailable",
                               "no data directory is configured",
                               response, response_max);
    char zcode_dir[4400];
    int zn = snprintf(zcode_dir, sizeof(zcode_dir), "%s/zcode", dd);
    if (zn < 0 || (size_t)zn >= sizeof(zcode_dir))
        return zs_simple_error("500 Internal Server Error",
                               "datadir too long",
                               "the datadir path exceeds the route budget",
                               response, response_max);

    if (strncmp(route, "/zcode/download/", 16) == 0 &&
        strstr(route + 16, "/slice"))
        return zs_slice_route(method, path, route, zcode_dir, body_len,
                              response, response_max);

    size_t n = 0;
    if (zs_route_catalog(zcode_dir, route, query, response, response_max,
                         &n))
        return n;
    if (zs_route_scores(zcode_dir, route, response, response_max, &n))
        return n;
    return zcode_view_route_not_found(route, response, response_max);
}

#ifdef ZCL_TESTING
int zcode_site_test_query_keyword(const char *query, char *out, size_t cap)
{
    return zs_query_keyword(query, out, cap);
}

bool zcode_site_test_canonical_hex(const char *text, size_t nbytes,
                                   char *out, size_t out_cap)
{
    return zs_canonical_hex(text, nbytes, out, out_cap);
}

int zcode_site_test_manifest_filename(const char *root_hex, char *out,
                                      size_t cap)
{
    return zs_manifest_filename(root_hex, out, cap);
}

bool zcode_site_test_slice_number(const char *text, size_t limit, size_t *out)
{
    if (!text || !out)
        return false;
    return zs_slice_number(text, limit, out);
}

size_t zcode_site_test_header_end(const uint8_t *resp, size_t n)
{
    return zs_header_end(resp, n);
}
#endif
