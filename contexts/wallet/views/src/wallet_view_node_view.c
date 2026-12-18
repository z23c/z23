/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Wallet node-page view: the peer table and the P2P asset vault card for
 * /wallet/node. The controller fetches rows and vault facts through read-only
 * seams; this file owns the HTML and uses TMPL_NODE_PEER_ROW for each peer
 * row. The vault card lists the fleet's asset holders and every active health
 * issue with its remedy. */

#include "views/wallet_view_node_view.h"
#include "views/wallet_templates_gen.h"
#include "util/template.h"
#include "util/log_macros.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* The peer addr/subver are escaped here to preserve the prior
 * behaviour. html_escape comes from util/template.h. */
size_t wv_render_peer_table(char *out, size_t outmax,
                            const struct wallet_view_peer_row *peers, int n)
{
    size_t pt = 0;
    if (!out || outmax == 0) {
        LOG_RETURN(0, "wallet_view", "peer table: missing output capacity");
    }

    int written = snprintf(out, outmax,
        "<div class='overflow-x'>"
        "<table><tr><th>Address</th><th>Dir</th>"
        "<th>Version</th><th>Height</th></tr>");
    if (written < 0 || (size_t)written >= outmax) goto too_small;
    pt = (size_t)written;

    int peer_shown = 0;
    for (int i = 0; peers && i < n && outmax - pt > 400; i++) {
        char esc_addr[128], esc_sub[64], sh_s[16];
        html_escape(esc_addr, sizeof(esc_addr), peers[i].addr);
        html_escape(esc_sub, sizeof(esc_sub), peers[i].subver);
        snprintf(sh_s, sizeof(sh_s), "%d", peers[i].starting_height);

        struct template_var tv[] = {
            { "addr",      esc_addr },
            { "dir_class", peers[i].inbound ? "pill-z" : "pill-t" },
            { "direction", peers[i].inbound ? "In" : "Out" },
            { "subver",    esc_sub },
            { "height",    sh_s },
        };
        pt += template_render(TMPL_NODE_PEER_ROW, tv, 5,
            out + pt, outmax - pt);
        peer_shown++;
    }
    if (peer_shown == 0) {
        int n2 = snprintf(out + pt, outmax - pt,
            "<tr><td colspan='4' style='color:#888;text-align:center;"
            "padding:16px'>Connecting to network...</td></tr>");
        if (n2 < 0 || (size_t)n2 >= outmax - pt) goto too_small;
        pt += (size_t)n2;
    }
    int n3 = snprintf(out + pt, outmax - pt, "</table></div>");
    if (n3 < 0 || (size_t)n3 >= outmax - pt) goto too_small;
    pt += (size_t)n3;
    out[pt] = '\0';
    return pt;

too_small:
    out[0] = '\0';
    LOG_RETURN(0, "wallet_view", "peer table: output capacity %zu is insufficient", outmax);
}

/* ── P2P asset vault card ─────────────────────────────────────
 * Each section helper returns the bytes it wrote into its window, or 0 when
 * the section does not fit; the caller treats 0 as "the card does not fit".
 * Every text field is HTML-escaped before it reaches a format string. */

#define WV_AV_ESCAPED(n) ((n) * 6u + 1u) /* html_escape's widest expansion */
#define WV_AV_GIB INT64_C(1073741824)
#define WV_AV_DISK_CRIT (5 * WV_AV_GIB)
#define WV_AV_DISK_WARN (20 * WV_AV_GIB)
/* The swarm line at its widest: every counter at its widest with a byte
 * size in it. */
#define WV_AV_SWARM_CAP 512
#define WV_AV_FRESH_CAP 48

/* Bytes as "512 B", "1.5 KiB", "20.3 MiB" (IEC, one decimal from KiB up).
 * A negative count was never measured and reads "unavailable". */
static void wv_av_bytes(char *out, size_t cap, int64_t bytes)
{
    static const char *const k_unit[] = { "B", "KiB", "MiB", "GiB", "TiB" };
    uint64_t n = bytes > 0 ? (uint64_t)bytes : 0;
    uint64_t scale = 1;
    size_t unit = 0;
    if (bytes < 0) {
        snprintf(out, cap, "unavailable");
        return;
    }
    while (unit < 4 && n / scale >= 1024u) {
        scale *= 1024u;
        unit++;
    }
    if (unit == 0)
        snprintf(out, cap, "%" PRIu64 " %s", n, k_unit[unit]);
    else
        snprintf(out, cap, "%" PRIu64 ".%" PRIu64 " %s", n / scale,
                 (n % scale) * 10u / scale, k_unit[unit]);
}

static const char *wv_av_label(const struct wallet_view_asset_vault_status *st)
{
    switch (st->state) {
    case WV_ASSET_VAULT_HEALTHY:  return "Healthy";
    case WV_ASSET_VAULT_DEGRADED: return "Degraded";
    case WV_ASSET_VAULT_CRITICAL: return "Critical";
    default:                      return "Not Configured";
    }
}

static const char *wv_av_color(const struct wallet_view_asset_vault_status *st)
{
    switch (st->state) {
    case WV_ASSET_VAULT_HEALTHY:  return "#34d399";
    case WV_ASSET_VAULT_DEGRADED: return "#fbbf24";
    case WV_ASSET_VAULT_CRITICAL: return "#f87171";
    default:                      return "#888";
    }
}

/* No vault directory here: the grey card, naming the resolved path when the
 * controller could give one. */
static size_t wv_av_absent(char *out, size_t cap, const char *vault)
{
    char esc_vault[WV_AV_ESCAPED(WV_ASSET_VAULT_PATH_MAX)];
    char note[WV_AV_ESCAPED(WV_ASSET_VAULT_PATH_MAX) + 96];
    int n;
    html_escape(esc_vault, sizeof(esc_vault), vault);
    if (vault && vault[0])
        snprintf(note, sizeof(note),
                 "No asset vault at %s. Run z23 ops storage assets ingest to "
                 "create one.",
                 esc_vault);
    else
        snprintf(note, sizeof(note), "No asset vault on this machine.");
    n = snprintf(out, cap,
        "<h3>P2P Asset Vault &amp; Swarm Health</h3>"
        "<div style='background:#111;border:1px solid #1e1e1e;"
        "border-radius:10px;padding:16px;margin:8px 0'>"
        "<div style='display:flex;align-items:center;gap:8px'>"
        "<div style='width:8px;height:8px;border-radius:50%%;background:#888'></div>"
        "<span style='color:#888;font-weight:700;font-size:14px'>"
        "Not Configured</span></div>"
        "<div style='color:#555;font-size:13px;margin-top:8px'>%s</div></div>",
        note);
    return n < 0 || (size_t)n >= cap ? 0 : (size_t)n;
}

/* The card frame with its status badge; the caller closes the div. */
static size_t wv_av_header(char *out, size_t cap,
                           const struct wallet_view_asset_vault_status *st)
{
    char esc_vault[WV_AV_ESCAPED(WV_ASSET_VAULT_PATH_MAX)];
    const char *color = wv_av_color(st);
    int n;
    html_escape(esc_vault, sizeof(esc_vault), st->vault);
    n = snprintf(out, cap,
        "<h3>P2P Asset Vault &amp; Swarm Health</h3>"
        "<div style='background:linear-gradient(135deg,#0a1428,#1a0a28);"
        "border:1px solid #2a1a3a;border-radius:10px;padding:16px;margin:8px 0'>"
        "<div style='display:flex;align-items:center;gap:8px;margin-bottom:8px'>"
        "<div style='width:8px;height:8px;border-radius:50%%;background:%s'></div>"
        "<span style='color:%s;font-weight:700;font-size:14px'>%s</span>"
        "<span style='margin-left:auto;color:#666;font-size:12px'>%s</span></div>",
        color, color, wv_av_label(st), esc_vault);
    return n < 0 || (size_t)n >= cap ? 0 : (size_t)n;
}

static const char *wv_av_disk_color(int64_t free_bytes)
{
    if (free_bytes < 0)
        return "#888";
    if (free_bytes < WV_AV_DISK_CRIT)
        return "#f87171";
    return free_bytes < WV_AV_DISK_WARN ? "#fbbf24" : "#60a5fa";
}

/* Collections, unique blobs, stored bytes and free space on the volume. */
static size_t wv_av_stats(char *out, size_t cap,
                          const struct wallet_view_asset_vault_status *st)
{
    char blobs[32], size[32], disk[32];
    const char *disk_color = wv_av_disk_color(st->disk_free_bytes);
    int n;
    snprintf(blobs, sizeof(blobs), "%" PRId64, st->unique_blobs);
    wv_av_bytes(size, sizeof(size), st->dedup_blob_bytes);
    wv_av_bytes(disk, sizeof(disk), st->disk_free_bytes);
    n = snprintf(out, cap,
        "<div class='stats' style='margin-bottom:12px'>"
        "<div class='stat' style='border-left:3px solid #34d399'>"
        "<div class='n'>%d</div><div class='l'>Collections</div></div>"
        "<div class='stat' style='border-left:3px solid #a78bfa'>"
        "<div class='n' style='color:#a78bfa'>%s</div>"
        "<div class='l'>Unique Blobs</div></div>"
        "<div class='stat' style='border-left:3px solid #fbbf24'>"
        "<div class='n' style='color:#fbbf24'>%s</div>"
        "<div class='l'>Storage Size</div></div>"
        "<div class='stat' style='border-left:3px solid %s'>"
        "<div class='n' style='color:%s'>%s</div>"
        "<div class='l'>Disk Free</div></div>"
        "</div>",
        st->collection_count, blobs, size, disk_color, disk_color, disk);
    return n < 0 || (size_t)n >= cap ? 0 : (size_t)n;
}

/* The serve-error tail of the swarm line, only once one was recorded. */
static void wv_av_serve_tail(char *out, size_t cap, int64_t serve_errors)
{
    if (serve_errors > 0)
        snprintf(out, cap, " &middot; %" PRId64 " serve error(s)", serve_errors);
    else
        out[0] = '\0';
}

/* The swarm line of the detail grid: the last pull's throughput and p95 chunk
 * latency, the pull tally, then what this node served, fetched and rejected. */
static void wv_av_swarm_line(char *out, size_t cap,
                             const struct wallet_view_asset_vault_status *st)
{
    char served[32], fetched[32], tail[64];
    int64_t mbps = st->last_pull_mbps_x100 > 0 ? st->last_pull_mbps_x100 : 0;
    wv_av_bytes(served, sizeof(served), st->served_bytes);
    wv_av_bytes(fetched, sizeof(fetched), st->fetched_bytes);
    wv_av_serve_tail(tail, sizeof(tail), st->serve_errors);
    snprintf(out, cap,
        "%" PRId64 ".%02" PRId64 " Mbps last pull &middot; p95 %" PRId64
        " ms &middot; %" PRId64 " pull(s), %" PRId64
        " failed &middot; served %s in %" PRId64
        " chunk(s) &middot; fetched %s &middot; %" PRId64
        " failover(s) &middot; %" PRId64 " corrupt rejection(s)%s",
        mbps / 100, mbps % 100, st->last_pull_p95_chunk_ms, st->pulls_total,
        st->pulls_failed, served, st->served_chunks, fetched,
        st->failovers, st->corrupt_rejections, tail);
}

/* Replica picture, host-GC protection and swarm counters. */
static size_t wv_av_details(char *out, size_t cap,
                            const struct wallet_view_asset_vault_status *st)
{
    char swarm[WV_AV_SWARM_CAP];
    int n;
    if (st->has_telemetry)
        wv_av_swarm_line(swarm, sizeof(swarm), st);
    else
        snprintf(swarm, sizeof(swarm), "No swarm telemetry recorded yet");
    n = snprintf(out, cap,
        "<div class='detail-grid'>"
        "<div class='lbl'>Fleet Replicas</div>"
        "<div class='val'>floor %d &middot; %d peer receipt(s) &middot; "
        "%d under-replicated</div>"
        "<div class='lbl'>Host GC</div><div class='val'>%s</div>"
        "<div class='lbl'>Swarm Telemetry</div><div class='val'%s>%s</div>"
        "</div>",
        st->min_replicas, st->peer_count, st->under_replicated_count,
        st->protected_by_host_gc ? "Protected by ops.host.gc"
                                 : "Outside $HOME/.z23/assets: not protected",
        st->has_telemetry ? "" : " style='color:#666'", swarm);
    return n < 0 || (size_t)n >= cap ? 0 : (size_t)n;
}

/* ── Fleet asset holders ───────────────────────────────────────
 * One row per peer receipt the controller recorded. */

/* How old the receipt is: "5m ago", "3h ago", "stale, 30h ago" once the
 * controller judged it stale, or "undated" when it carries no timestamp. */
static void wv_av_freshness(char *out, size_t cap,
                            const struct wallet_view_asset_vault_peer *row)
{
    int64_t age = row->age_seconds;
    if (age < 0)
        snprintf(out, cap, "undated");
    else if (row->stale)
        snprintf(out, cap, "stale, %" PRId64 "h ago", age / 3600);
    else if (age >= 3600)
        snprintf(out, cap, "%" PRId64 "h ago", age / 3600);
    else
        snprintf(out, cap, "%" PRId64 "m ago", age / 60);
}

/* The status pill: a drifted holder outranks a stale one, and a holder that
 * is neither is OK. One verdict picks the class and its label together. */
static void wv_av_holder_pill(const struct wallet_view_asset_vault_peer *row,
                              const char **cls, const char **label)
{
    if (row->drifted) {
        *cls = "pill-send";
        *label = "DRIFT";
    } else if (row->stale) {
        *cls = "pill-pending";
        *label = "STALE";
    } else {
        *cls = "pill-synced";
        *label = "OK";
    }
}

/* Where the holder can be reached: its swarm endpoint when the receipt names
 * one, else its host name. */
static const char *wv_av_holder_where(const struct wallet_view_asset_vault_peer *row)
{
    if (row->endpoint[0])
        return row->endpoint;
    return row->host[0] ? row->host : "none";
}

/* One holder row; name and endpoint are escaped here. */
static size_t wv_av_holder_row(char *out, size_t cap,
                               const struct wallet_view_asset_vault_peer *row)
{
    char esc_name[WV_AV_ESCAPED(WV_ASSET_VAULT_NAME_MAX)];
    char esc_where[WV_AV_ESCAPED(WV_ASSET_VAULT_NAME_MAX)];
    char fresh[WV_AV_FRESH_CAP];
    const char *cls, *label;
    int n;
    html_escape(esc_name, sizeof(esc_name), row->name);
    html_escape(esc_where, sizeof(esc_where), wv_av_holder_where(row));
    wv_av_freshness(fresh, sizeof(fresh), row);
    wv_av_holder_pill(row, &cls, &label);
    n = snprintf(out, cap,
        "<tr><td class='hash' style='font-size:13px'>%s</td>"
        "<td style='font-size:13px'>%s</td>"
        "<td style='font-size:13px'>%d</td>"
        "<td style='font-size:13px;color:#888'>%s</td>"
        "<td><span class='pill %s'>%s</span></td></tr>",
        esc_name, esc_where, row->collection_count, fresh, cls, label);
    return n < 0 || (size_t)n >= cap ? 0 : (size_t)n;
}

/* The holder table: a title, one row per recorded receipt, in order. */
static size_t wv_av_holders(char *out, size_t cap,
                            const struct wallet_view_asset_vault_status *st)
{
    size_t pt, n;
    int w = snprintf(out, cap,
        "<div style='color:#aaa;font-size:12px;font-weight:600;margin-top:12px'>"
        "FLEET ASSET HOLDERS</div>"
        "<div class='overflow-x'><table><tr><th>Peer</th><th>Endpoint / Host</th>"
        "<th>Collections</th><th>Freshness</th><th>Status</th></tr>");
    if (w < 0 || (size_t)w >= cap)
        return 0;
    pt = (size_t)w;
    for (int i = 0; i < st->peer_rows_count && i < WV_ASSET_VAULT_PEER_MAX; i++) {
        n = wv_av_holder_row(out + pt, cap - pt, &st->peer_rows[i]);
        if (n == 0)
            return 0;
        pt += n;
    }
    w = snprintf(out + pt, cap - pt, "</table></div>");
    return w < 0 || (size_t)w >= cap - pt ? 0 : pt + (size_t)w;
}

/* ── Active health issues ───────────────────────────────────── */

/* The remedy under the message, as its own muted line; empty when the
 * controller gave none. `esc_remedy` is the already-escaped remedy. */
static void wv_av_remedy_line(char *out, size_t cap, const char *esc_remedy,
                              bool present)
{
    if (present)
        snprintf(out, cap,
                 "<div style='color:#60a5fa;margin-top:2px'>Remedy: %s</div>",
                 esc_remedy);
    else
        out[0] = '\0';
}

/* One issue row; all five text fields are escaped here. */
static size_t wv_av_issue_row(char *out, size_t cap,
                              const struct wallet_view_asset_vault_issue *issue)
{
    char esc_severity[WV_AV_ESCAPED(16)];
    char esc_code[WV_AV_ESCAPED(WV_ASSET_VAULT_CODE_MAX)];
    char esc_collection[WV_AV_ESCAPED(WV_ASSET_VAULT_NAME_MAX)];
    char esc_message[WV_AV_ESCAPED(WV_ASSET_VAULT_TEXT_MAX)];
    char esc_remedy[WV_AV_ESCAPED(WV_ASSET_VAULT_TEXT_MAX)];
    char remedy_line[WV_AV_ESCAPED(WV_ASSET_VAULT_TEXT_MAX) + 64];
    int n;
    html_escape(esc_severity, sizeof(esc_severity), issue->severity);
    html_escape(esc_code, sizeof(esc_code), issue->code);
    html_escape(esc_collection, sizeof(esc_collection), issue->collection);
    html_escape(esc_message, sizeof(esc_message), issue->message);
    html_escape(esc_remedy, sizeof(esc_remedy), issue->remedy);
    wv_av_remedy_line(remedy_line, sizeof(remedy_line), esc_remedy,
                      issue->remedy[0] != '\0');
    n = snprintf(out, cap,
        "<tr><td><span class='pill %s'>%s</span></td>"
        "<td class='hash' style='font-size:13px'>%s</td>"
        "<td style='font-size:13px'>%s</td>"
        "<td style='font-size:13px'>%s%s</td></tr>",
        strcmp(issue->severity, "critical") == 0 ? "pill-bad" : "pill-warn",
        esc_severity, esc_code, esc_collection, esc_message, remedy_line);
    return n < 0 || (size_t)n >= cap ? 0 : (size_t)n;
}

/* The clean line shown when the audit found nothing. */
static size_t wv_av_clean_line(char *out, size_t cap)
{
    int w = snprintf(out, cap,
        "<div style='color:#666;font-size:13px;margin-top:12px'>"
        "No active health issues.</div>");
    return w < 0 || (size_t)w >= cap ? 0 : (size_t)w;
}

/* The issues title and, when the listing is capped, the line that says so. */
static size_t wv_av_issue_title(char *out, size_t cap,
                                const struct wallet_view_asset_vault_status *st)
{
    size_t pt;
    int w = snprintf(out, cap,
        "<div style='color:#aaa;font-size:12px;font-weight:600;margin-top:12px'>"
        "ACTIVE HEALTH ISSUES</div>");
    if (w < 0 || (size_t)w >= cap)
        return 0;
    pt = (size_t)w;
    if (st->issue_count <= st->issues_listed)
        return pt;
    w = snprintf(out + pt, cap - pt,
        "<div style='color:#666;font-size:12px'>Showing %d of %d; run "
        "z23 ops storage assets health for the full audit.</div>",
        st->issues_listed, st->issue_count);
    return w < 0 || (size_t)w >= cap - pt ? 0 : pt + (size_t)w;
}

static size_t wv_av_table_open(char *out, size_t cap)
{
    int w = snprintf(out, cap,
        "<div class='overflow-x'><table><tr><th>Severity</th><th>Code</th>"
        "<th>Collection</th><th>Detail</th></tr>");
    return w < 0 || (size_t)w >= cap ? 0 : (size_t)w;
}

static size_t wv_av_table_close(char *out, size_t cap)
{
    int w = snprintf(out, cap, "</table></div>");
    return w < 0 || (size_t)w >= cap ? 0 : (size_t)w;
}

/* The detail grid, then the holder table when the controller recorded any
 * receipt. 0 when either section does not fit. */
static size_t wv_av_picture(char *out, size_t cap,
                            const struct wallet_view_asset_vault_status *st)
{
    size_t pt = wv_av_details(out, cap, st);
    if (pt == 0)
        return 0;
    if (st->peer_rows_count > 0) {
        size_t n = wv_av_holders(out + pt, cap - pt, st);
        if (n == 0)
            return 0;
        pt += n;
    }
    return pt;
}

/* The issues table, or the clean line when the audit found nothing. */
static size_t wv_av_issues(char *out, size_t cap,
                           const struct wallet_view_asset_vault_status *st)
{
    size_t pt = 0, n;
    if (st->issue_count <= 0)
        return wv_av_clean_line(out, cap);
    n = wv_av_issue_title(out, cap, st);
    if (n == 0)
        return 0;
    pt = n;
    n = wv_av_table_open(out + pt, cap - pt);
    if (n == 0)
        return 0;
    pt += n;
    for (int i = 0; i < st->issues_listed && i < WV_ASSET_VAULT_ISSUE_MAX; i++) {
        n = wv_av_issue_row(out + pt, cap - pt, &st->issues[i]);
        if (n == 0)
            return 0;
        pt += n;
    }
    n = wv_av_table_close(out + pt, cap - pt);
    return n == 0 ? 0 : pt + n;
}


size_t wv_render_asset_vault_section(char *out, size_t outmax,
                                     const struct wallet_view_asset_vault_status *st)
{
    size_t pt = 0, n;
    int w;
    if (!out || outmax == 0) {
        LOG_RETURN(0, "wallet_view", "asset vault card: missing output capacity");
    }
    if (!st || st->state == WV_ASSET_VAULT_ABSENT) {
        n = wv_av_absent(out, outmax, st ? st->vault : NULL);
        if (n == 0)
            goto too_small;
        return n;
    }
    n = wv_av_header(out, outmax, st);
    if (n == 0)
        goto too_small;
    pt = n;
    n = wv_av_stats(out + pt, outmax - pt, st);
    if (n == 0)
        goto too_small;
    pt += n;
    n = wv_av_picture(out + pt, outmax - pt, st);
    if (n == 0)
        goto too_small;
    pt += n;
    n = wv_av_issues(out + pt, outmax - pt, st);
    if (n == 0)
        goto too_small;
    pt += n;
    w = snprintf(out + pt, outmax - pt, "</div>");
    if (w < 0 || (size_t)w >= outmax - pt)
        goto too_small;
    return pt + (size_t)w;

too_small:
    out[0] = '\0';
    LOG_RETURN(0, "wallet_view", "asset vault card: output capacity %zu is insufficient", outmax);
}
