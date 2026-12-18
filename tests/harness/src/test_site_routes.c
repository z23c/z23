/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_site_routes — the site route registry (net/site_routes.def) gate.
 *
 * The def is the single inventory of the app MVC web mounts; the onion
 * and HTTPS dispatch chains, the ratelimit classifier, and both site
 * navs all expand it. This group pins the contract without
 * string-scraping any .c file — every assertion reads the generated
 * tables (core/modules/net/src/site_routes.c) or calls the real classifier:
 *
 *   1. Dispatch order: the def rows, in order, are exactly the pinned
 *      (id, prefix) list — store, /n/, /names, zcode, board, wiki, metaverse,
 *      blog, yardsale, /market/chunk, /observation.json, /install.sh.
 *   2. Every row's cost class is a valid onion_route_class, and the
 *      per-row classes are pinned at their current values (names_gateway
 *      EXPENSIVE with the "name-gateway" puzzle key, everything else
 *      CHEAP with no key).
 *   3. Method flags: the POST surface is onion-only by construction — the
 *      pinned POST-flagged set is {store, names, yardsale}, store,
 *      market_chunk and observation are the mounts absent from the HTTPS
 *      expansion (observation is a peer-to-peer document served to
 *      nodes, never to a browser), and
 *      the HTTPS-served POST rows (names, yardsale) carry
 *      F_HTTPS|F_POST_ONION, i.e. GET only on that listener (it 405s
 *      non-GET/HEAD before dispatch).
 *   4. apps/<app>/app.def ZCL_APP_WEB_MOUNT correspondence, both
 *      directions:
 *      blog and yardsale each mount exactly the prefix of their def row;
 *      social's "/" mount is the documented manifest-only exception (the
 *      "/" front door is node chrome, serve_landing_page, not an app
 *      runtime route) and is asserted to have NO row. The app_id column
 *      (the /directory.json "apps" advertisement set) is pinned to
 *      exactly {blog, yardsale}, each cross-checked against its app.def's
 *      ZCL_APP_ONION(true).
 *   5. Byte-exact nav/grid pins: both generated nav tables, the landing
 *      app grid, the SITE_GLOBAL_NAV literal twin contract, and the
 *      zcl_site_onion_nav_emit() output (the former ONION_GLOBAL_NAV).
 *   6. Classifier agreement: onion_route_classify() on each row's prefix
 *      returns the row's cost class and key, and the hand-written
 *      EXPENSIVE specials above the def expansion still fire. */

#include "test/test_core.h"

#include "config/runtime.h"
#include "controllers/board_site_controller.h"
#include "controllers/wiki_site_controller.h"
#include "net/onion_ratelimit.h"
#include "net/site_routes.h"
#include "models/database.h"
#include "views/site_layout.h"

#include <stdio.h>
#include <string.h>

#define SR_CHECK(name, expr) do {                                   \
    printf("site_routes: %s... ", (name));                          \
    if (expr) { printf("OK\n"); }                                   \
    else { printf("FAIL\n"); failures++; }                          \
} while (0)

/* ── Pinned expectations ─────────────────────────────────────────────── */

static const struct { const char *id; const char *prefix; } k_rows[] = {
    { "store",         "/store"        },
    { "names_gateway", "/n/"           },
    { "names",         "/names"        },
    { "zcode",         "/zcode"        },
    { "board",         "/board"        },
    { "wiki",          "/wiki"         },
    { "metaverse",     "/metaverse"    },
    { "blog",          "/blog"         },
    { "yardsale",      "/yardsale"     },
    { "market_chunk",  "/market/chunk" },
    { "observation",   "/observation.json" },
    { "install_sh",    "/install.sh"   },
};
#define K_ROW_COUNT (sizeof(k_rows) / sizeof(k_rows[0]))

/* Both navs carry the same app set — the wayfinding contract is that the
 * two transports never disagree about the map of the world. */
static const struct zcl_site_nav_link k_nav_app[] = {
    { "/explorer",  "Explorer",  "explorer"  },
    { "/names",     "Names",     "names"     },
    { "/store",     "Store",     "store"     },
    { "/blog",      "Blog",      "blog"      },
    { "/metaverse", "Metaverse", "metaverse" },
    { "/yardsale",  "Yardsale",  "yardsale"  },
    { "/zcode",     "Zcode",     "zcode"     },
    { "/directory", "Directory", "directory" },
};

static const struct zcl_site_nav_link k_nav_onion[] = {
    { "/explorer",  "Explorer",  "explorer"  },
    { "/names",     "Names",     "names"     },
    { "/store",     "Store",     "store"     },
    { "/blog",      "Blog",      "blog"      },
    { "/metaverse", "Metaverse", "metaverse" },
    { "/yardsale",  "Yardsale",  "yardsale"  },
    { "/zcode",     "Zcode",     "zcode"     },
    { "/directory", "Directory", "directory" },
};

static const struct zcl_site_grid_entry k_grid[] = {
    { "/explorer", "Explorer",
      "REST-style chain, block, transaction, address, and token reads." },
    { "/store", "Store",
      "Commerce and token purchase flows hosted directly on the node." },
    { "/blog", "Blog",
      "Static site hosting from your datadir over the onion service." },
    { "/yardsale", "Yardsale",
      "Signed for-sale-by-owner token signs; buyers settle directly with "
      "sellers." },
    { "/zcode", "Zcode",
      "Packages, publishers, rankings, and downloads from the on-node "
      "ZCODE library." },
    { "/directory", "Directory",
      "On-chain discovered peer/app directory for the Tor-only network." },
    { "/status", "Status API",
      "Machine-readable node, sync, and onion reachability status." },
};

/* The former ONION_GLOBAL_NAV literal, byte-exact. */
static const char k_onion_nav_html[] =
    "<header class='site-top'>"
    "<a class='brand' href='/'>"
    "<span class='glyph' aria-hidden='true'>Z</span>"
    "<span>Z23</span></a>"
    "<nav aria-label='Site'>"
    "<a href='/explorer'>Explorer</a>"
    "<a href='/names'>Names</a>"
    "<a href='/store'>Store</a>"
    "<a href='/blog'>Blog</a>"
    "<a href='/metaverse'>Metaverse</a>"
    "<a href='/yardsale'>Yardsale</a>"
    "<a href='/zcode'>Zcode</a>"
    "<a href='/directory'>Directory</a>"
    "</nav></header>";

/* ── Small helpers ───────────────────────────────────────────────────── */

static const struct zcl_site_route *sr_find(const char *id)
{
    for (size_t i = 0; i < g_zcl_site_routes_count; i++)
        if (strcmp(g_zcl_site_routes[i].id, id) == 0)
            return &g_zcl_site_routes[i];
    return NULL;
}

static size_t sr_count_prefix(const char *prefix)
{
    size_t n = 0;
    for (size_t i = 0; i < g_zcl_site_routes_count; i++)
        if (strcmp(g_zcl_site_routes[i].prefix, prefix) == 0)
            n++;
    return n;
}

static bool sr_nav_eq(const struct zcl_site_nav_link *got, size_t got_n,
                      const struct zcl_site_nav_link *want, size_t want_n)
{
    if (got_n != want_n) return false;
    for (size_t i = 0; i < want_n; i++)
        if (strcmp(got[i].href, want[i].href) != 0 ||
            strcmp(got[i].label, want[i].label) != 0 ||
            strcmp(got[i].id, want[i].id) != 0)
            return false;
    return true;
}

/* Extract the ZCL_APP_WEB_MOUNT("...") value from an app.def, or return
 * false when absent/unreadable. Tests run from the repository root. */
static bool sr_app_mount(const char *def_path, char *out, size_t out_max)
{
    FILE *f = fopen(def_path, "r");
    if (!f) return false; // raw-return-ok:fixture-read-fails-closed
    char line[512];
    bool found = false;
    const char *key = "ZCL_APP_WEB_MOUNT(\"";
    const size_t key_len = strlen(key);
    while (fgets(line, sizeof(line), f)) {
        const char *p = strstr(line, key);
        if (!p) continue;
        p += key_len;
        const char *end = strchr(p, '"');
        if (!end) break;
        size_t len = (size_t)(end - p);
        if (len >= out_max) break;
        memcpy(out, p, len);
        out[len] = '\0';
        found = true;
        break;
    }
    fclose(f);
    return found;
}

/* True when the app.def declares ZCL_APP_ONION(true). */
static bool sr_app_onion_enabled(const char *def_path)
{
    FILE *f = fopen(def_path, "r");
    if (!f) return false; // raw-return-ok:fixture-read-fails-closed
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "ZCL_APP_ONION(true)")) {
            found = true;
            break;
        }
    }
    fclose(f);
    return found;
}

static bool sr_dispatch_order_pinned(void)
{
    bool order_ok = g_zcl_site_routes_count == K_ROW_COUNT;
    for (size_t i = 0; i < K_ROW_COUNT && order_ok; i++)
        order_ok = strcmp(g_zcl_site_routes[i].id, k_rows[i].id) == 0 &&
                   strcmp(g_zcl_site_routes[i].prefix, k_rows[i].prefix) == 0;
    return order_ok;
}

static bool sr_cost_classes_valid(void)
{
    bool cost_ok = true;
    for (size_t i = 0; i < g_zcl_site_routes_count; i++) {
        enum onion_route_class c = g_zcl_site_routes[i].cost;
        if (c != ONION_ROUTE_STATIC && c != ONION_ROUTE_CHEAP &&
            c != ONION_ROUTE_EXPENSIVE)
            cost_ok = false;
    }
    return cost_ok;
}

static bool sr_names_gateway_expensive(void)
{
    return sr_find("names_gateway") &&
           sr_find("names_gateway")->cost == ONION_ROUTE_EXPENSIVE &&
           strcmp(sr_find("names_gateway")->route_key,
                  "name-gateway") == 0;
}

static bool sr_other_rows_cheap(void)
{
    bool others_cheap = true;
    for (size_t i = 0; i < g_zcl_site_routes_count; i++)
        if (strcmp(g_zcl_site_routes[i].id, "names_gateway") != 0 &&
            (g_zcl_site_routes[i].cost != ONION_ROUTE_CHEAP ||
             g_zcl_site_routes[i].route_key[0] != '\0'))
            others_cheap = false;
    return others_cheap;
}

static bool sr_flags_within_mask(void)
{
    bool flags_ok = true;
    for (size_t i = 0; i < g_zcl_site_routes_count; i++)
        if (g_zcl_site_routes[i].flags & ~ZCL_SITE_F_ALL)
            flags_ok = false;
    return flags_ok;
}

static bool sr_post_onion_set_exact(void)
{
    bool post_set_ok = true;
    for (size_t i = 0; i < g_zcl_site_routes_count; i++) {
        const char *id = g_zcl_site_routes[i].id;
        bool want_post = strcmp(id, "store") == 0 ||
                         strcmp(id, "names") == 0 ||
                         strcmp(id, "yardsale") == 0;
        bool has_post =
            (g_zcl_site_routes[i].flags & ZCL_SITE_F_POST_ONION) != 0;
        if (want_post != has_post)
            post_set_ok = false;
    }
    return post_set_ok;
}

static bool sr_https_set_exact(void)
{
    bool https_set_ok = true;
    for (size_t i = 0; i < g_zcl_site_routes_count; i++) {
        const char *id = g_zcl_site_routes[i].id;
        bool want_https = strcmp(id, "store") != 0 &&
                          strcmp(id, "market_chunk") != 0 &&
                          strcmp(id, "observation") != 0;
        bool has_https =
            (g_zcl_site_routes[i].flags & ZCL_SITE_F_HTTPS) != 0;
        if (want_https != has_https)
            https_set_ok = false;
    }
    return https_set_ok;
}

static bool sr_onion_only_row_flags(void)
{
    return sr_find("store") && sr_find("market_chunk") &&
           sr_find("observation") &&
           !(sr_find("store")->flags & ZCL_SITE_F_HTTPS) &&
           !(sr_find("market_chunk")->flags & ZCL_SITE_F_HTTPS) &&
           !(sr_find("observation")->flags & ZCL_SITE_F_HTTPS) &&
           (sr_find("market_chunk")->flags &
            (ZCL_SITE_F_PREFIX_GUARD | ZCL_SITE_F_FAIL_CLOSED)) ==
               (ZCL_SITE_F_PREFIX_GUARD | ZCL_SITE_F_FAIL_CLOSED) &&
           (sr_find("observation")->flags &
            (ZCL_SITE_F_PREFIX_GUARD | ZCL_SITE_F_FAIL_CLOSED)) ==
               (ZCL_SITE_F_PREFIX_GUARD | ZCL_SITE_F_FAIL_CLOSED);
}

static bool sr_https_post_rows_get_only(void)
{
    return sr_find("names") && sr_find("yardsale") &&
           (sr_find("names")->flags &
            (ZCL_SITE_F_HTTPS | ZCL_SITE_F_POST_ONION)) ==
               (ZCL_SITE_F_HTTPS | ZCL_SITE_F_POST_ONION) &&
           (sr_find("yardsale")->flags &
            (ZCL_SITE_F_HTTPS | ZCL_SITE_F_POST_ONION)) ==
               (ZCL_SITE_F_HTTPS | ZCL_SITE_F_POST_ONION) &&
           sr_find("store") &&
           !(sr_find("store")->flags & ZCL_SITE_F_HTTPS);
}

static bool sr_app_def_mounts_match(void)
{
    static const struct { const char *app; const char *def_path; } k_apps[] = {
        { "blog",     "contexts/commons/apps/blog/app.def"     },
        { "social",   "contexts/commons/apps/social/app.def"   },
        { "yardsale", "contexts/commons/apps/yardsale/app.def" },
    };
    bool mounts_ok = true;
    for (size_t i = 0; i < sizeof(k_apps) / sizeof(k_apps[0]); i++) {
        char mount[128];
        if (!sr_app_mount(k_apps[i].def_path, mount, sizeof(mount))) {
            mounts_ok = false;
            break;
        }
        size_t n_rows = sr_count_prefix(mount);
        if (strcmp(k_apps[i].app, "social") == 0) {
            /* Documented manifest-only exception: social declares a "/"
             * web mount, but "/" is the node's chrome landing page
             * (serve_landing_page) — no runtime route may claim it. */
            if (strcmp(mount, "/") != 0 || n_rows != 0)
                mounts_ok = false;
            continue;
        }
        /* 1:1: exactly one row, and it is the row named for the app. */
        const struct zcl_site_route *r = sr_find(k_apps[i].app);
        if (n_rows != 1 || !r || strcmp(r->prefix, mount) != 0)
            mounts_ok = false;
    }
    return mounts_ok;
}

static bool sr_app_rows_match_defs(void)
{
    bool reverse_ok = (sr_count_prefix("/") == 0);
    for (size_t i = 0; i < g_zcl_site_routes_count && reverse_ok; i++) {
        const char *id = g_zcl_site_routes[i].id;
        if (strcmp(id, "blog") == 0 || strcmp(id, "yardsale") == 0) {
            char mount[128];
            char path[128];
            snprintf(path, sizeof(path),
                     "contexts/commons/apps/%s/app.def", id);
            if (!sr_app_mount(path, mount, sizeof(mount)) ||
                strcmp(mount, g_zcl_site_routes[i].prefix) != 0)
                reverse_ok = false;
        }
    }
    return reverse_ok;
}

static bool sr_app_id_column_pinned(void)
{
    bool appcol_ok = true;
    for (size_t i = 0; i < g_zcl_site_routes_count; i++) {
        const struct zcl_site_route *r = &g_zcl_site_routes[i];
        const char *want = NULL;
        if (strcmp(r->id, "blog") == 0) want = "blog";
        if (strcmp(r->id, "yardsale") == 0) want = "yardsale";
        if (!want) {
            if (r->app_id != NULL)
                appcol_ok = false;
            continue;
        }
        if (!r->app_id || strcmp(r->app_id, want) != 0) {
            appcol_ok = false;
            continue;
        }
        char path[128];
        snprintf(path, sizeof(path),
                 "contexts/commons/apps/%s/app.def", r->app_id);
        if (!sr_app_onion_enabled(path))
            appcol_ok = false;
    }
    return appcol_ok;
}

static bool sr_landing_grid_pinned(void)
{
    bool grid_ok = g_zcl_site_app_grid_count ==
                   sizeof(k_grid) / sizeof(k_grid[0]);
    for (size_t i = 0; i < sizeof(k_grid) / sizeof(k_grid[0]) && grid_ok;
         i++)
        grid_ok = strcmp(g_zcl_site_app_grid[i].href, k_grid[i].href) == 0 &&
                  strcmp(g_zcl_site_app_grid[i].label, k_grid[i].label) == 0 &&
                  strcmp(g_zcl_site_app_grid[i].desc, k_grid[i].desc) == 0;
    return grid_ok;
}

static bool sr_emitted_nav_matches(size_t nav_len, const char *nav_buf,
                                   const char *want)
{
    return nav_len == strlen(want) && strcmp(nav_buf, want) == 0;
}

static bool sr_active_class_marks_blog(const char *nav_buf)
{
    return strstr(nav_buf, "<a href='/blog' class='active'>Blog</a>") &&
           !strstr(nav_buf, "<a href='/store' class='active'>");
}

static bool sr_classify_rows_match(void)
{
    char key[32];
    bool classify_ok = true;
    for (size_t i = 0; i < g_zcl_site_routes_count; i++) {
        char probe[64];
        snprintf(probe, sizeof(probe), "%s", g_zcl_site_routes[i].prefix);
        size_t plen = strlen(probe);
        if (plen > 1 && probe[plen - 1] == '/')
            snprintf(probe + plen, sizeof(probe) - plen, "x");
        key[0] = '\1'; /* sentinel: classify must reset it */
        enum onion_route_class got =
            onion_route_classify("GET", probe, key);
        if (got != g_zcl_site_routes[i].cost ||
            strcmp(key, g_zcl_site_routes[i].route_key) != 0)
            classify_ok = false;
    }
    return classify_ok;
}

static bool sr_store_order_post_expensive(char key[32])
{
    return onion_route_classify("POST", "/store/orders", key) ==
               ONION_ROUTE_EXPENSIVE &&
           strcmp(key, "store-order") == 0;
}

static bool sr_search_specials_expensive(char key[32])
{
    return onion_route_classify("GET", "/search", key) ==
               ONION_ROUTE_EXPENSIVE &&
           strcmp(key, "search-hostname") == 0 &&
           onion_route_classify("GET", "/explorer/search", NULL) ==
               ONION_ROUTE_EXPENSIVE;
}

static bool sr_chrome_static_unaffected(char key[32])
{
    return onion_route_classify("GET", "/", key) == ONION_ROUTE_STATIC &&
           onion_route_classify("GET", "/status", NULL) ==
               ONION_ROUTE_STATIC &&
           onion_route_classify("GET", "/explorer/style.css", NULL) ==
               ONION_ROUTE_STATIC;
}

static bool sr_names_gateway_registry_split(char key[32])
{
    return onion_route_classify("GET", "/n/somename", key) ==
               ONION_ROUTE_EXPENSIVE &&
           strcmp(key, "name-gateway") == 0 &&
           onion_route_classify("GET", "/names", key) ==
               ONION_ROUTE_CHEAP &&
           key[0] == '\0';
}

/* ── The group ───────────────────────────────────────────────────────── */

size_t yardsale_test_render_index(struct node_db *ndb, uint8_t *out,
                                  size_t cap);

static bool sr_yardsale_tiny_buffers(void)
{
    const size_t caps[] = {0, 1, 8, 16};
    struct node_db ndb = {0};
    for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
        uint8_t buf[18];
        memset(buf, 0xa5, sizeof(buf));
        size_t cap = caps[i];
        size_t n = yardsale_test_render_index(&ndb, buf + 1, cap);
        if (buf[0] != 0xa5 || buf[cap + 1] != 0xa5)
            return false;
        if (cap == 0) {
            if (n != 0) return false;
        } else if (n != cap - 1 || buf[n + 1] != 0 ||
                   strlen((char *)buf + 1) != n) {
            return false;
        }
    }
    return true;
}

static bool sr_yardsale_section_boundaries(void)
{
    struct node_db ndb = {0};
    uint8_t full[4096], box[4098];
    size_t total = yardsale_test_render_index(&ndb, full, sizeof(full));
    if (total >= sizeof(full) - 1 ||
        strstr((char *)full, "Known sellers") == NULL ||
        strstr((char *)full, "</body></html>") == NULL)
        return false;
    for (size_t cap = 1; cap <= total + 1; cap++) {
        memset(box, 0xa5, sizeof(box));
        size_t n = yardsale_test_render_index(&ndb, box + 1, cap);
        if (n != cap - 1 || box[0] != 0xa5 || box[cap + 1] != 0xa5 ||
            box[n + 1] != 0 || memcmp(box + 1, full, n) != 0)
            return false;
    }
    return true;
}

static bool sr_board_exact_room(void)
{
    struct node_db db = {0};
    if (!node_db_open(&db, ":memory:"))
        return false;
    struct db_service service = {.node_db = &db, .started = true};
    struct app_runtime_context runtime = {.db_service = &service};
    app_runtime_set_current(&runtime);
    uint8_t resp[32768];
    size_t n = board_site_handle_request("GET", "/board/room/general",
                                         NULL, 0, resp, sizeof(resp), NULL);
    bool ok = n > 0 && strstr((char *)resp, "200 OK");
    n = board_site_handle_request("GET", "/board/room/general/extra",
                                  NULL, 0, resp, sizeof(resp), NULL);
    ok = ok && n > 0 && strstr((char *)resp, "404 Not Found");
    app_runtime_set_current(NULL);
    node_db_close(&db);
    return ok;
}

static bool sr_board_error_document(void)
{
    uint8_t resp[16384];
    size_t n = board_site_handle_request("POST", "/board", NULL, 0,
                                         resp, sizeof(resp), NULL);
    return n > 0 && strstr((char *)resp, "405 Method Not Allowed") &&
           strstr((char *)resp, "<h1>Read-only board</h1>") &&
           strstr((char *)resp, "</body></html>");
}

static bool sr_wiki_route_limit(void)
{
    char path[300];
    uint8_t resp[4096];
    memset(path, 'a', sizeof(path) - 1);
    path[sizeof(path) - 1] = '\0';
    memcpy(path, "/wiki/", sizeof("/wiki/") - 1);
    size_t n = wiki_site_handle_request("HEAD", path, NULL, 0, resp,
                                        sizeof(resp), NULL);
    return n >= 4 && strstr((char *)resp, "414 URI Too Long") &&
           memcmp(resp + n - 4, "\r\n\r\n", 4) == 0;
}

int test_site_routes(void)
{
    printf("\n=== site route registry tests ===\n");
    int failures = 0;
    SR_CHECK("board room routes consume the whole path", sr_board_exact_room());
    SR_CHECK("board error responses contain complete HTML", sr_board_error_document());
    SR_CHECK("oversized wiki paths get a bounded error", sr_wiki_route_limit());

    /* 1. Pinned dispatch order. */
    SR_CHECK("registry row count", g_zcl_site_routes_count == K_ROW_COUNT);
    bool order_ok = sr_dispatch_order_pinned();
    SR_CHECK("dispatch order pinned (store,/n/,/names,zcode,board,wiki,metaverse,"
             "blog,yardsale,/market/chunk,/observation.json,/install.sh)",
             order_ok);

    /* 2. Cost classes valid + pinned; route keys pinned. */
    bool cost_ok = sr_cost_classes_valid();
    SR_CHECK("every cost class valid", cost_ok);
    SR_CHECK("names_gateway EXPENSIVE + name-gateway key",
             sr_names_gateway_expensive());
    bool others_cheap = sr_other_rows_cheap();
    SR_CHECK("all other rows CHEAP with no route key", others_cheap);

    /* 3. Method flags. */
    bool flags_ok = sr_flags_within_mask();
    SR_CHECK("flags within the known mask", flags_ok);

    bool post_set_ok = sr_post_onion_set_exact();
    SR_CHECK("POST-onion set is exactly {store, names, yardsale}",
             post_set_ok);

    /* The HTTPS expansion serves every row except the onion-only store
     * and market_chunk mounts; the POST-flagged rows it does serve
     * (names, yardsale) are GET/HEAD-only there by the listener-wide 405
     * gate — POST exists only in the onion dispatch. */
    bool https_set_ok = sr_https_set_exact();
    SR_CHECK("HTTPS set is every row except store, market_chunk and "
             "observation", https_set_ok);
    SR_CHECK("onion-only rows carry no HTTPS bit",
             sr_onion_only_row_flags());
    SR_CHECK("HTTPS-served POST rows are GET-only there (F_HTTPS|"
             "F_POST_ONION, no https-POST bit exists)",
             sr_https_post_rows_get_only());

    /* 4. apps/<app>/app.def mount correspondence, both directions. */
    bool mounts_ok = sr_app_def_mounts_match();
    SR_CHECK("app.def mounts 1:1 with rows (social \"/\" = documented "
             "exception)", mounts_ok);
    /* Reverse: no row may sit on a mount some app.def declares under a
     * different app id, and no row claims "/". */
    bool reverse_ok = sr_app_rows_match_defs();
    SR_CHECK("rows named for apps mount their app.def prefix; no row "
             "claims \"/\"", reverse_ok);

    /* 4b. The app_id column: exactly the mounted app-catalog Apps carry
     * their id (blog, yardsale — the set served as "apps" on this node's
     * /directory.json self row), and every one of them declares
     * ZCL_APP_ONION(true) in its app.def, so the advertisement can never
     * drift from the catalog. social declares ONION(true) but has no row
     * (the documented "/" exception) and so advertises nothing. */
    bool appcol_ok = sr_app_id_column_pinned();
    SR_CHECK("app_id column is exactly {blog, yardsale}, each ZCL_APP_"
             "ONION(true) in its app.def", appcol_ok);

    /* 5. Byte-exact nav/grid pins. */
    SR_CHECK("app-side nav table",
             sr_nav_eq(g_zcl_site_nav_app, g_zcl_site_nav_app_count,
                       k_nav_app, sizeof(k_nav_app) / sizeof(k_nav_app[0])));
    SR_CHECK("onion nav table",
             sr_nav_eq(g_zcl_site_nav_onion, g_zcl_site_nav_onion_count,
                       k_nav_onion,
                       sizeof(k_nav_onion) / sizeof(k_nav_onion[0])));
    bool grid_ok = sr_landing_grid_pinned();
    SR_CHECK("landing app grid", grid_ok);

    char nav_buf[1024];
    size_t nav_len = site_emit_global_nav(nav_buf, sizeof(nav_buf), NULL);
    SR_CHECK("SITE_GLOBAL_NAV literal twin",
             sr_emitted_nav_matches(nav_len, nav_buf, SITE_GLOBAL_NAV));
    nav_len = zcl_site_onion_nav_emit(nav_buf, sizeof(nav_buf));
    SR_CHECK("onion nav emitter byte-identical to the former "
             "ONION_GLOBAL_NAV",
             sr_emitted_nav_matches(nav_len, nav_buf, k_onion_nav_html));
    /* The active-class path still marks exactly the matching link. */
    nav_len = site_emit_global_nav(nav_buf, sizeof(nav_buf), "blog");
    SR_CHECK("active class emission intact",
             sr_active_class_marks_blog(nav_buf));

    /* 6. Classifier agreement: each row's prefix classifies to the row's
     * own class and key, and the hand-written specials above the def
     * expansion still fire. */
    bool classify_ok = sr_classify_rows_match();
    SR_CHECK("classify(prefix) == row cost + key for every row",
             classify_ok);
    char key[32];
    key[0] = '\0';
    SR_CHECK("store order POST special still EXPENSIVE",
             sr_store_order_post_expensive(key));
    key[0] = '\0';
    SR_CHECK("store order GET stays CHEAP (method-sensitive)",
             onion_route_classify("GET", "/store/orders", key) ==
                 ONION_ROUTE_CHEAP);
    key[0] = '\0';
    SR_CHECK("search specials still EXPENSIVE",
             sr_search_specials_expensive(key));
    key[0] = '\0';
    SR_CHECK("chrome STATIC set unaffected",
             sr_chrome_static_unaffected(key));
    key[0] = '\0';
    SR_CHECK("names gateway vs registry split",
             sr_names_gateway_registry_split(key));

    SR_CHECK("yardsale bounded index buffers", sr_yardsale_tiny_buffers());
    SR_CHECK("yardsale section truncation boundaries", sr_yardsale_section_boundaries());
    if (failures == 0)
        printf("site_routes: all checks passed\n");
    return failures;
}
