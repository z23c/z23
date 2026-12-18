/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Explorer /contrib view. Same document header as the other explorer
 * pages (no Content-Security-Policy header, same-origin stylesheet,
 * inline script). Browser text from the API is assigned with
 * textContent only. */

#include "views/explorer_chrome.h"
#include "views/explorer_contrib_view_priv.h"
#include "views/explorer_pages_view.h"

#include <string.h>

static size_t cv_add(char *b, size_t max, size_t off, const char *s)
{
    size_t n;

    if (!b || !s || off >= max)
        return max;
    n = strlen(s);
    if (n >= max - off)
        return max;
    memcpy(b + off, s, n);
    b[off + n] = '\0';
    return off + n;
}

/* Truncation drops the closing tag, so a short buffer cannot pass. */
static size_t cv_nav(char *b, size_t max, size_t off)
{
    size_t room;
    size_t nav;

    if (!b || off >= max)
        return max;
    room = max - off;
    nav = explorer_emit_nav(b + off, room, "contrib");
    if (nav < 6 || nav >= room ||
        memcmp(b + off + nav - 6, "</nav>", 6) != 0)
        return max;
    return off + nav;
}

static const char k_markup[] =
    "<div class='content' id='content'>"
    "<h1 id='contrib-hero'>Volunteer compute</h1>"
    "<p class='muted'>Zero-friction live telemetry for this node. "
    "The page reads the public contrib routes. A live event stream "
    "updates at once; otherwise the board refreshes every 15 seconds.</p>"
    "<h2>Zero-friction quickstart</h2>"
    "<ol id='contrib-quickstart'>"
    "<li><h3>1. Probe</h3>"
    "<p>z23 contrib probe detects 7 AI drivers automatically: "
    "grok, opencode/GLM, codex, claude, agy, ollama, and custom. "
    "It also picks a hardware tier: patch-only-offload on a "
    "lightweight or laptop machine (under 8 cores, under 8192 MiB "
    "free RAM, or no C23 compiler) and local-verify on a full "
    "build machine.</p>"
    "<pre><code>z23 contrib probe</code></pre>"
    "<button type='button' class='btn secondary' "
    "data-copy='z23 contrib probe'>Copy</button></li>"
    "<li><h3>2. Init</h3>"
    "<p>z23 contrib init writes a private worker policy. Pass a "
    "handle and the pinned maintainer key. Mode auto follows the "
    "probe tier (patch-only-offload or local-verify). On Linux, "
    "pass --systemd_unit_out and --systemd_timer_out to also write "
    "a set-and-forget z23-contrib-autopilot.service user unit with "
    "Restart=always and its matching timer. On macOS, pass "
    "--launchd_plist_out to write a set-and-forget LaunchAgent "
    "plist that keeps autopilot running. On Windows, pass "
    "--windows_task_xml_out and register the task with "
    "schtasks /Create /TN Z23ContribAutopilot /XML. "
    "Add --from_node=true when a local node is running so the "
    "tick needs no board.json. Print and share impact any time "
    "with z23 contrib card (add --format=markdown for Markdown). "
    "One command joins a mission. cpu-only is zero AI keys needed. "
    "Simulate the compiled weights before the worker starts.</p>"
    "<pre><code>z23 contrib init</code></pre>"
    "<pre><code>z23 contrib init --preset=cpu-only</code></pre>"
    "<pre><code>z23 contrib init --mission=windows-exe</code></pre>"
    "<pre><code>z23 contrib init --mission=fresh-sync-2x</code></pre>"
    "<pre><code>z23 contrib policy --action=simulate</code></pre>"
    "<pre><code>z23 contrib init --windows_task_xml_out=C:/z23/z23-contrib-autopilot.xml</code></pre>"
    "<pre><code>schtasks /Create /TN Z23ContribAutopilot /XML C:/z23/z23-contrib-autopilot.xml</code></pre>"
    "<pre><code>z23 contrib card</code></pre>"
    "<button type='button' class='btn secondary' "
    "data-copy='z23 contrib init --preset=cpu-only'>Copy cpu-only</button> "
    "<button type='button' class='btn secondary' "
    "data-copy='z23 contrib init --mission=windows-exe'>Copy windows-exe</button> "
    "<button type='button' class='btn secondary' "
    "data-copy='z23 contrib init --mission=fresh-sync-2x'>Copy fresh-sync-2x</button> "
    "<button type='button' class='btn secondary' "
    "data-copy='z23 contrib policy --action=simulate'>Copy simulate</button></li>"
    "<li><h3>3. Autopilot</h3>"
    "<p>z23 contrib autopilot keeps taking the next open card. It "
    "reads the public contrib board cards (z23 fleet board list "
    "--scope=public --room=contrib) from the board.json snapshot "
    "at ~/.local/state/z23/contrib, automatically fails over "
    "across ready AI drivers when one hits a quota or failure, "
    "and reports live progress via z23 contrib me.</p>"
    "<pre><code>z23 contrib autopilot</code></pre>"
    "<button type='button' class='btn secondary' "
    "data-copy='z23 contrib autopilot'>Copy</button></li>"
    "<li><h3>4. Watch live</h3>"
    "<p>z23 contrib me prints an instant live terminal telemetry "
    "scorecard: rank, landed slices, accept rate, streak, and "
    "tier progress.</p>"
    "<pre><code>z23 contrib me</code></pre>"
    "<button type='button' class='btn secondary' "
    "data-copy='z23 contrib me'>Copy</button></li>"
    "</ol>";
static const char k_markup_b[] =
    "<p id='cv-copy-status' class='muted'></p>"
    "<section id='cv-missions'>"
    "<h2>Active Z23 Engineering Missions</h2>"
    "<style>"
    "#cv-missions .cv-bar{height:8px;background:#d8dee6;"
    "border-radius:4px;overflow:hidden;max-width:28rem}"
    "#cv-missions .cv-bar>div{height:8px;background:#1f7a4d}"
    "#cv-missions article{margin:0 0 1rem}"
    "#cv-me-badge:not([hidden]){display:block;margin:.5rem 0;max-width:100%}"
    "</style>"
    "<p id='cv-missions-status' class='muted'>loading</p>"
    "<div id='cv-missions-list'></div>"
    "</section>"
    "<h2>Live verdicts</h2>"
    "<p id='cv-sse-status' class='muted'>connecting</p>"
    "<ul id='cv-ticker'></ul>"
    "<h2>Leaderboard</h2>"
    "<p id='cv-board-status' class='muted'>loading</p>"
    "<div id='cv-totals' class='stats-row'></div>"
    "<table class='block-table'><thead><tr>"
    "<th>rank</th><th>handle</th><th>contributor_key</th><th>tier</th>"
    "<th>landed_slices</th><th>first_try_pct</th>"
    "<th>median_turnaround_s</th><th>assertions_added</th>"
    "<th>defects_resolved</th><th>areas_distinct</th>"
    "</tr></thead><tbody id='cv-board'></tbody></table>"
    "<h3>Global area progress</h3>"
    "<ul id='cv-global-areas'></ul>"
    "<h2>My stats</h2>"
    "<form id='cv-me-form' action='#'>"
    "<label for='cv-key'>64-hex pubkey</label>"
    "<input id='cv-key' class='num-mono' maxlength='64' "
    "autocomplete='off' spellcheck='false' autocapitalize='off' "
    "inputmode='text'>"
    "<button type='submit' class='btn' id='cv-lookup'>Lookup</button>"
    "<button type='button' class='btn secondary' id='cv-copy-link'>"
    "Copy profile link</button>"
    "<label><input id='cv-save' type='checkbox' style='width:auto'> "
    "Remember this key in this browser</label>"
    "</form>"
    "<p id='cv-me-status' class='muted'></p>"
    "<dl id='cv-me'>"
    "<img id='cv-me-badge' alt='Z23 Verified Contributor Badge' hidden>"
    "<button type='button' class='btn secondary' id='cv-copy-badge'>"
    "Copy Badge Markdown</button>"
    "</dl>"
    "<h3>Driver breakdown</h3>"
    "<ul id='cv-drivers'></ul>"
    "<h3>Area impact</h3>"
    "<ul id='cv-areas'></ul>"
    "<h2>Open jobs</h2>"
    "<p class='muted'>Each row shows card_id, summary (title), "
    "difficulty (tier), area, and owned_paths. The tier control "
    "sends tier_max. difficulty is S, M, or L.</p>"
    "<label for='cv-area'>area</label>"
    "<select id='cv-area'>"
    "<option value=''>all</option>"
    "<option value='crypto-tests'>crypto-tests</option>"
    "<option value='codecs-parsers'>codecs-parsers</option>"
    "<option value='commons-packages'>commons-packages</option>"
    "<option value='cli-ux'>cli-ux</option>"
    "<option value='rest-api'>rest-api</option>"
    "<option value='docs-claims'>docs-claims</option>"
    "<option value='win32-portability'>win32-portability</option>"
    "<option value='review-audit'>review-audit</option>"
    "</select>"
    "<label for='cv-tier'>tier</label>"
    "<select id='cv-tier'>"
    "<option value='2'>2</option>"
    "<option value='1'>1</option>"
    "<option value='0'>0</option>"
    "</select>"
    "<p id='cv-jobs-status' class='muted'>loading</p>"
    "<table class='block-table'><thead><tr>"
    "<th>card_id</th><th>summary</th><th>difficulty</th>"
    "<th>area</th><th>owned_paths</th>"
    "</tr></thead><tbody id='cv-jobs'></tbody></table>"
    "</div>";

/* Script text lives in explorer_contrib_view_js.c. */
static const char *const k_js[] = {
    explorer_contrib_js_a,
    explorer_contrib_js_b,
    explorer_contrib_js_c,
    explorer_contrib_js_d,
    explorer_contrib_js_e,
    explorer_contrib_js_f
};

size_t explorer_view_contrib_page(uint8_t *r, size_t max)
{
    char *b;
    size_t off;
    size_t i;

    if (!r || max < 2)
        return 0;
    b = (char *)r;
    b[0] = '\0';
    off = cv_add(b, max, 0, EXPLORER_HEADER("Volunteer Compute - Z23"));
    off = cv_nav(b, max, off);
    off = cv_add(b, max, off, k_markup);
    off = cv_add(b, max, off, k_markup_b);
    for (i = 0; i < sizeof k_js / sizeof k_js[0]; i++)
        off = cv_add(b, max, off, k_js[i]);
    off = cv_add(b, max, off, EXPLORER_FOOTER);
    if (off >= max || off < 14)
        return 0;
    if (memcmp(b + off - 14, "</body></html>", 14) != 0)
        return 0;
    return off;
}
