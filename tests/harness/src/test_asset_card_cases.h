/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 *
 * Command Center card cases for the storage_housekeeping group, included
 * after test_asset_health_cases.h: its avh_card_* helpers (the sample
 * status, the rendered/has/lacks predicates) are reused here, and this file
 * adds what the upgraded /wallet/node card shows beyond that header's cases:
 * the FLEET ASSET HOLDERS table, the swarm line's p95 latency and pull tally,
 * the remedy under every active issue, and the proof that a full card (eight
 * holders, eight issues, every field at its widest) fits the card buffer.
 * Every case renders straight from a struct; no vault is read and no socket
 * is opened, exactly as the page itself renders.
 */

#ifndef ZCL_TEST_ASSET_CARD_CASES_H
#define ZCL_TEST_ASSET_CARD_CASES_H

#include <inttypes.h>
#include <string.h>

/* One holder row as the controller records it from a receipt. */
static void avc_holder(struct wallet_view_asset_vault_status *st, int index,
                       const char *name, const char *host, const char *endpoint,
                       int64_t age, int stale, int drifted)
{
    struct wallet_view_asset_vault_peer *row = &st->peer_rows[index];
    snprintf(row->name, sizeof(row->name), "%s", name);
    snprintf(row->host, sizeof(row->host), "%s", host);
    snprintf(row->endpoint, sizeof(row->endpoint), "%s", endpoint);
    row->collection_count = 3;
    row->age_seconds = age;
    row->stale = stale;
    row->drifted = drifted;
}

/* A text field at its widest plain text: cap-1 copies of `fill`. */
static void avc_wide_text(char *out, size_t cap, char fill)
{
    memset(out, fill, cap - 1);
    out[cap - 1] = '\0';
}

/* Four holders covering every freshness form and every status pill. */
static void avc_holders(struct wallet_view_asset_vault_status *st)
{
    st->peer_count = 4;
    st->peer_rows_count = 4;
    avc_holder(st, 0, "holder-a", "holder-a.example", "203.0.113.7:22330",
               300, 0, 0);
    avc_holder(st, 1, "holder-b", "holder-b.example", "", 7200, 0, 0);
    avc_holder(st, 2, "holder-c", "holder-c.example", "203.0.113.9:22330",
               30 * 3600, 1, 1);
    avc_holder(st, 3, "holder-d", "holder-d.example", "203.0.113.11:22330",
               -1, 1, 0);
}

/* Every holder row names its peer, where it is reached, and its status. */
static bool avc_holder_rows(const char *html)
{
    return avh_card_has(html,
               "FLEET ASSET HOLDERS",
               "<th>Peer</th><th>Endpoint / Host</th>"
               "<th>Collections</th><th>Freshness</th><th>Status</th>",
               ">holder-a</td><td style='font-size:13px'>203.0.113.7:22330"
               "</td><td style='font-size:13px'>3</td>"
               "<td style='font-size:13px;color:#888'>5m ago</td>"
               "<td><span class='pill pill-synced'>OK</span></td></tr>",
               ">holder-b</td><td style='font-size:13px'>holder-b.example</td>",
               "color:#888'>2h ago</td><td><span class='pill pill-synced'>OK<",
               ">holder-c</td><td style='font-size:13px'>203.0.113.9:22330<",
               "color:#888'>stale, 30h ago</td><td><span class='pill pill-send'>"
               "DRIFT</span>",
               ">holder-d</td>", "color:#888'>undated</td>"
               "<td><span class='pill pill-pending'>STALE</span>",
               AVH_END);
}

static int avc_case_holders(struct wallet_view_asset_vault_status *st,
                            char *html)
{
    size_t len;
    int failures = 0;
    avc_holders(st);
    len = wv_render_asset_vault_section(html, AVH_CARD_CAP, st);
    SHK_CHECK("card: the holder table lists every receipt with freshness and status",
              avh_card_rendered(len, html) && avc_holder_rows(html));
    st->peer_count = 2;
    st->peer_rows_count = 0;
    len = wv_render_asset_vault_section(html, AVH_CARD_CAP, st);
    SHK_CHECK("card: no holder table without a recorded receipt",
              avh_card_rendered(len, html) &&
              avh_card_lacks(html, "FLEET ASSET HOLDERS"));
    /* Untrusted text in a holder row must never reach the page raw. */
    st->peer_rows_count = 2;
    avc_holder(st, 0, "holder-a", "", "<script>alert(1)</script>", 300, 0, 0);
    avc_holder(st, 1, "holder-b", "a&b\"c", "", 7200, 0, 0);
    len = wv_render_asset_vault_section(html, AVH_CARD_CAP, st);
    SHK_CHECK("card: holder endpoints and hosts are HTML-escaped",
              avh_card_rendered(len, html) &&
              avh_card_has(html, "FLEET ASSET HOLDERS",
                           "&lt;script&gt;alert(1)&lt;/script&gt;",
                           "a&amp;b&quot;c", AVH_END) &&
              avh_card_lacks(html, "<script>") && avh_card_lacks(html, "a&b"));
    return failures;
}

/* The swarm line carries the last pull's p95 chunk latency and pull tally;
 * its serve-error tail appears only once a serve error was recorded. */
static int avc_case_swarm_line(struct wallet_view_asset_vault_status *st,
                               char *html)
{
    size_t len;
    int failures = 0;
    st->last_pull_p95_chunk_ms = 41;
    st->pulls_total = 4;
    st->pulls_failed = 1;
    st->serve_errors = 0;
    len = wv_render_asset_vault_section(html, AVH_CARD_CAP, st);
    SHK_CHECK("card: the swarm line shows p95 latency and the pull tally",
              avh_card_rendered(len, html) &&
              avh_card_has(html, "12.50 Mbps last pull &middot; p95 41 ms "
                         "&middot; 4 pull(s), 1 failed &middot; "
                         "served 4.0 KiB in 9 chunk(s)", AVH_END) &&
              avh_card_lacks(html, "serve error(s)"));
    st->serve_errors = 3;
    len = wv_render_asset_vault_section(html, AVH_CARD_CAP, st);
    SHK_CHECK("card: serve errors join the swarm line once recorded",
              avh_card_rendered(len, html) &&
              avh_card_has(html, "fetched 1.5 MiB &middot; 0 failover(s)",
                         "0 corrupt rejection(s) &middot; 3 serve error(s)",
                         AVH_END));
    return failures;
}

/* One listed issue carrying `remedy`; NULL leaves the remedy empty. */
static void avc_one_issue(struct wallet_view_asset_vault_status *st,
                          const char *remedy)
{
    struct wallet_view_asset_vault_issue *issue = &st->issues[0];
    st->state = WV_ASSET_VAULT_CRITICAL;
    st->issue_count = 1;
    st->issues_listed = 1;
    snprintf(issue->severity, sizeof(issue->severity), "critical");
    snprintf(issue->code, sizeof(issue->code), "ASSET_PEER_ROOT_DRIFT");
    snprintf(issue->collection, sizeof(issue->collection), "kit");
    snprintf(issue->message, sizeof(issue->message),
             "1 peer receipt(s), holder-c first, hold a different merkle root");
    snprintf(issue->remedy, sizeof(issue->remedy), "%s", remedy ? remedy : "");
}

static int avc_case_remedies(struct wallet_view_asset_vault_status *st,
                             char *html)
{
    size_t len;
    int failures = 0;
    avc_one_issue(st, "Compare the two receipts and ingest the stale holder "
                      "again from the trusted source.");
    len = wv_render_asset_vault_section(html, AVH_CARD_CAP, st);
    SHK_CHECK("card: an active issue shows its remedy under the message",
              avh_card_rendered(len, html) &&
              avh_card_has(html, "ACTIVE HEALTH ISSUES",
                           "hold a different merkle root"
                           "<div style='color:#60a5fa;margin-top:2px'>Remedy: "
                           "Compare the two receipts and ingest the stale "
                           "holder again from the trusted source.</div>",
                           AVH_END));
    avc_one_issue(st, "Run <verify> on \"that\" & the peer's holder");
    len = wv_render_asset_vault_section(html, AVH_CARD_CAP, st);
    SHK_CHECK("card: a remedy is HTML-escaped",
              avh_card_rendered(len, html) &&
              avh_card_has(html, "Remedy: Run &lt;verify&gt; on &quot;that&quot; "
                         "&amp; the peer&#39;s holder", AVH_END) &&
              avh_card_lacks(html, "<verify>"));
    avc_one_issue(st, NULL);
    len = wv_render_asset_vault_section(html, AVH_CARD_CAP, st);
    SHK_CHECK("card: an issue without a remedy shows no remedy line",
              avh_card_rendered(len, html) && avh_card_lacks(html, "Remedy:"));
    return failures;
}

/* The widest card the struct can describe: every holder row and every issue
 * row at full width, and every swarm counter at its largest value. */
static void avc_fill_full(struct wallet_view_asset_vault_status *st)
{
    char name[WV_ASSET_VAULT_NAME_MAX], host[WV_ASSET_VAULT_NAME_MAX];
    char endpoint[WV_ASSET_VAULT_NAME_MAX];
    avh_card_sample(st);
    st->state = WV_ASSET_VAULT_CRITICAL;
    st->peer_count = WV_ASSET_VAULT_PEER_MAX;
    st->peer_rows_count = WV_ASSET_VAULT_PEER_MAX;
    avc_wide_text(name, sizeof(name), 'n');
    avc_wide_text(host, sizeof(host), 'h');
    avc_wide_text(endpoint, sizeof(endpoint), 'e');
    for (int i = 0; i < WV_ASSET_VAULT_PEER_MAX; i++)
        avc_holder(st, i, name, host, endpoint, 300 + i, 0, 0);
    st->issue_count = WV_ASSET_VAULT_ISSUE_MAX;
    st->issues_listed = WV_ASSET_VAULT_ISSUE_MAX;
    for (int i = 0; i < WV_ASSET_VAULT_ISSUE_MAX; i++) {
        struct wallet_view_asset_vault_issue *issue = &st->issues[i];
        snprintf(issue->severity, sizeof(issue->severity), "%s",
                 i == 0 ? "critical" : "warning");
        avc_wide_text(issue->code, sizeof(issue->code), 'A');
        avc_wide_text(issue->collection, sizeof(issue->collection), 'c');
        avc_wide_text(issue->message, sizeof(issue->message), 'm');
        avc_wide_text(issue->remedy, sizeof(issue->remedy), 'r');
    }
    st->served_chunks = INT64_MAX;
    st->served_bytes = INT64_MAX;
    st->pulls_total = INT64_MAX;
    st->pulls_failed = INT64_MAX;
    st->fetched_bytes = INT64_MAX;
    st->failovers = INT64_MAX;
    st->corrupt_rejections = INT64_MAX;
    st->serve_errors = INT64_MAX;
    st->last_pull_p95_chunk_ms = INT64_MAX;
}

/* The last issue's remedy line as the card must end with it. */
static void avc_full_tail(char *out, size_t cap)
{
    char remedy[WV_ASSET_VAULT_TEXT_MAX];
    avc_wide_text(remedy, sizeof(remedy), 'r');
    snprintf(out, cap, "Remedy: %s</div>", remedy);
}

/* The last occurrence of `needle` in `hay`: every full-card issue carries
 * the same remedy, so only the last one proves the card's end is intact. */
static const char *avc_last_str(const char *hay, const char *needle)
{
    const char *found = NULL, *next = strstr(hay, needle);
    while (next) {
        found = next;
        next = strstr(next + 1, needle);
    }
    return found;
}

/* A full card renders whole into exactly the card buffer, guards intact and
 * its last remedy complete; one byte less refuses the card, never truncates. */
static int avc_case_full(void)
{
    struct {
        uint64_t before;
        char out[WV_ASSET_VAULT_CARD];
        uint64_t after;
    } tight;
    struct wallet_view_asset_vault_status st;
    char tail[WV_ASSET_VAULT_TEXT_MAX + 32];
    const char *found;
    size_t len;
    int failures = 0;
    avc_fill_full(&st);
    avc_full_tail(tail, sizeof(tail));
    memset(&tight, 0x5a, sizeof(tight));
    len = wv_render_asset_vault_section(tight.out, sizeof(tight.out), &st);
    found = avc_last_str(tight.out, tail);
    SHK_CHECK("card: 8 full holder rows and 8 full issue rows never truncate",
              len > 0 && len == strlen(tight.out) &&
              tight.before == UINT64_C(0x5a5a5a5a5a5a5a5a) &&
              tight.after == UINT64_C(0x5a5a5a5a5a5a5a5a) &&
              tight.out[len] == '\0' &&
              avh_card_has(tight.out, "FLEET ASSET HOLDERS",
                           "ACTIVE HEALTH ISSUES", AVH_END) &&
              found && len - (size_t)(found - tight.out) - strlen(tail) < 64);
    SHK_CHECK("card: one byte short refuses the full card instead of truncating",
              wv_render_asset_vault_section(tight.out, len, &st) == 0 &&
              tight.out[0] == '\0');
    return failures;
}

/* The pure card cases over one sample status. */
static int shk_case_asset_card(void)
{
    struct wallet_view_asset_vault_status st;
    static char html[AVH_CARD_CAP];
    int failures = 0;
    avh_card_sample(&st);
    failures += avc_case_holders(&st, html);
    failures += avc_case_swarm_line(&st, html);
    failures += avc_case_remedies(&st, html);
    failures += avc_case_full();
    return failures;
}

#endif /* ZCL_TEST_ASSET_CARD_CASES_H */
