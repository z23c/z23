/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: Human terminal cards for `z23 core network status`
 * (zcl.network_status.v1), `z23 core network onion status`
 * (zcl.onion_status.v1), `z23 core chain mempool status`
 * (zcl.mempool_status.v1) and `z23 core network peers latency`
 * (zcl.peer_latency.v1). Canonical JSON stays byte-identical: only an
 * ok:true envelope carrying the matching schema renders, and a machine
 * caller or a short buffer returns 0 so the caller prints the canonical
 * JSON. Untrusted strings are sanitized to printable ASCII 0x20..0x7e;
 * a value wider than the terminal wraps at the value column instead of
 * truncating, so an onion address is never cut, while a table cell
 * wider than its column is clipped with "..." so a row never runs past
 * the terminal width. Latency numbers print with one decimal, never
 * float noise, and a null or negative one reads "-". Machine telemetry
 * (relayfee scientific notation, service bitmasks, stream semantics,
 * peer_id and raw version numbers, _page descriptors) never reaches a
 * card. This file allocates nothing.
 */

#include "command/cli_render_priv.h"

#include "command/cli_render.h"
#include "json/json.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

/* Terminal columns for a card, clamped the way the status cards do. */
static int net_width(const struct zcl_cli_render_env *e)
{
    return e->width >= 40 && e->width <= 240 ? e->width : 80;
}

/* Sanitized copy into dst: a byte outside printable ASCII reads '?'. */
static void net_copy(char *dst, size_t cap, const char *src, size_t room)
{
    size_t used = 0;

    if (!dst || cap == 0)
        return;
    if (cap - 1u < room)
        room = cap - 1u;
    while (src && src[used] != '\0' && used < room) {
        unsigned char c = (unsigned char)src[used];

        dst[used] = c < 0x20u || c > 0x7eu ? '?' : (char)c;
        used++;
    }
    dst[used] = '\0';
}

/* The card's first line, bold when the terminal allows ANSI. */
static void net_head(struct buf *b, const struct zcl_cli_render_env *e,
                     const char *text)
{
    if (e->ansi)
        buf_printf(b, "\033[1m%s\033[0m\n", text);
    else
        buf_printf(b, "%s\n", text);
}

/* "  <label padded to 10>  <value>": the value starts at column 14.
 * The value is built by the caller from literals and integers. */
static void net_row(struct buf *b, const char *label, const char *value)
{
    buf_printf(b, "  %-10s  %s\n", label, value);
}

/* "  <label padded to 10>  <value>" for untrusted text: a value wider
 * than the value column continues on the next line at the same column,
 * wrapped and sanitized, never truncated. */
static void net_row_wrap(struct buf *b, const char *label, const char *value,
                         int width)
{
    char chunk[240];
    size_t room = width > 16 ? (size_t)(width - 14) : 2u;
    size_t i = 0;

    if (room >= sizeof(chunk))
        room = sizeof(chunk) - 1u;
    buf_printf(b, "  %-10s  ", label);
    while (value && value[i] != '\0') {
        size_t n = 0;

        while (n < room && value[i + n] != '\0') {
            unsigned char c = (unsigned char)value[i + n];

            chunk[n] = c < 0x20u || c > 0x7eu ? '?' : (char)c;
            n++;
        }
        if (i > 0)
            buf_printf(b, "\n%14s", "");
        buf_printf(b, "%.*s", (int)n, chunk);
        i += n;
    }
    buf_printf(b, "\n");
}

/* The data object of an ok:true envelope whose data_schema names schema,
 * or NULL for any other shape: the caller falls back to canonical JSON. */
static const struct json_value *net_doc(const struct json_value *root,
                                        const char *schema)
{
    const struct json_value *data;

    if (!root || root->type != JSON_OBJ)
        return NULL;
    if (!json_get_bool(json_get(root, "ok")))
        return NULL;
    if (strcmp(json_get_str(json_get(root, "data_schema")), schema) != 0)
        return NULL;
    data = json_get(root, "data");
    if (!data || data->type != JSON_OBJ)
        return NULL;
    return data;
}

/* The single next-command footer: a fixed literal, no untrusted text. */
static void net_next(struct buf *b, const char *cmd)
{
    buf_printf(b, "next: %s\n", cmd);
}

/* Saturating add: corrupt counters cannot wrap the eviction total. */
static int64_t net_add_sat(int64_t a, int64_t b)
{
    if (a > 0 && b > INT64_MAX - a)
        return INT64_MAX;
    if (a < 0 && b < INT64_MIN - a)
        return INT64_MIN;
    return a + b;
}

/* -- zcl.network_status.v1 card --------------------------------------- */

/* "Network: <n> peers (<in> in, <out> out)", peer singular at one. */
static void net_status_head(struct buf *b,
                            const struct zcl_cli_render_env *e,
                            const struct json_value *d)
{
    int64_t conns = json_get_int(json_get(d, "connections"));
    char line[96];

    (void)snprintf(line, sizeof(line), "Network: %" PRId64 " peer%s (%"
                   PRId64 " in, %" PRId64 " out)", conns,
                   conns == 1 ? "" : "s",
                   json_get_int(json_get(d, "inbound_connections")),
                   json_get_int(json_get(d, "outbound_connections")));
    net_head(b, e, line);
}

/* The clients row: how many peers speak the Z23 protocol. */
static void net_clients_row(struct buf *b, const struct json_value *d)
{
    char value[64];

    (void)snprintf(value, sizeof(value), "%" PRId64 " Z23, %" PRId64
                   " legacy", json_get_int(json_get(d, "zclassic23_peers")),
                   json_get_int(json_get(d, "legacy_compatible_peers")));
    net_row(b, "clients", value);
}

/* The node row: the user agent this node advertises, falling back to
 * the plain subversion when the advertised string is empty. */
static void net_node_row(struct buf *b, int width,
                         const struct json_value *d)
{
    const char *subver = json_get_str(json_get(d, "advertised_subver"));
    const char *plain = json_get_str(json_get(d, "subversion"));
    const char *shown = subver[0] ? subver : plain;

    net_row_wrap(b, "node", shown[0] ? shown : "-", width);
}

/* The listen row: the first advertised local address when there is one,
 * "enabled" for a listener without an address, "off" when the node is
 * not listening. */
static void net_listen_row(struct buf *b, int width,
                           const struct json_value *d)
{
    const struct json_value *addrs = json_get(d, "localaddresses");
    const struct json_value *first = addrs && addrs->type == JSON_ARR
        ? json_at(addrs, 0) : NULL;
    const char *addr = first ? json_get_str(json_get(first, "address")) : "";
    int64_t port = first ? json_get_int(json_get(first, "port")) : 0;
    char value[112];

    if (!json_get_bool(json_get(d, "listening"))) {
        net_row(b, "listen", "off");
        return;
    }
    if (!addr[0] || port <= 0) {
        net_row(b, "listen", "enabled");
        return;
    }
    (void)snprintf(value, sizeof(value), "%s:%" PRId64, addr, port);
    net_row_wrap(b, "listen", value, width);
}

static void net_status_card(struct buf *b,
                            const struct zcl_cli_render_env *e,
                            const struct json_value *d)
{
    net_status_head(b, e, d);
    net_clients_row(b, d);
    net_node_row(b, net_width(e), d);
    net_listen_row(b, net_width(e), d);
    net_next(b, "z23 core network peers list");
}

/* -- zcl.onion_status.v1 card ----------------------------------------- */

/* "Tor onion: <phase>": "disabled" only when nobody asked for Tor,
 * "ready" only when every readiness bit agrees, and the document's own
 * bootstrap state otherwise, "starting" when empty and "degraded"
 * instead of a "ready" a readiness bit contradicts. */
static void onion_head(struct buf *b, const struct zcl_cli_render_env *e,
                       const struct json_value *d)
{
    bool tor_in_config = json_get_bool(json_get(d, "tor_enabled")) ||
                         json_get_bool(json_get(d, "tor_requested"));
    bool ready = json_get_bool(json_get(d, "tor_ready")) &&
                 json_get_bool(json_get(d, "onion_service_ready")) &&
                 json_get_bool(json_get(d, "dial_ready"));
    char state[24];
    char line[48];

    net_copy(state, sizeof(state),
             json_get_str(json_get(d, "bootstrap_state")),
             sizeof(state) - 1u);
    if (!tor_in_config)
        (void)snprintf(line, sizeof(line), "Tor onion: disabled");
    else if (ready)
        (void)snprintf(line, sizeof(line), "Tor onion: ready");
    else if (!state[0])
        (void)snprintf(line, sizeof(line), "Tor onion: starting");
    else if (strcmp(state, "ready") == 0)
        (void)snprintf(line, sizeof(line), "Tor onion: degraded");
    else
        (void)snprintf(line, sizeof(line), "Tor onion: %s", state);
    net_head(b, e, line);
}

/* The address row: the published onion address, only when there is one,
 * wrapped (never truncated) when the terminal is narrow. */
static void onion_address_row(struct buf *b, int width,
                              const struct json_value *d)
{
    const char *addr = json_get_str(json_get(d, "onion_address"));

    if (addr[0])
        net_row_wrap(b, "address", addr, width);
}

/* The routing row, only when Tor is part of this node's setup. */
static void onion_routing_row(struct buf *b, bool tor_in_config,
                              const struct json_value *d)
{
    char value[64];

    if (!tor_in_config)
        return;
    (void)snprintf(value, sizeof(value), "outbound %s, P2P %s",
                   json_get_bool(json_get(d, "dial_ready")) ? "ready"
                                                            : "waiting",
                   json_get_bool(json_get(d, "p2p_publish_ready"))
                       ? "published" : "pending");
    net_row(b, "routing", value);
}

/* The streams row, when the envelope carries the outbound counters. */
static void onion_streams_row(struct buf *b, const struct json_value *d)
{
    const struct json_value *s = json_get(d, "outbound_streams");
    char value[96];

    if (!s || s->type != JSON_OBJ)
        return;
    (void)snprintf(value, sizeof(value), "%" PRId64 " bridges up (%"
                   PRId64 " circuits, %" PRId64 " dials)",
                   json_get_int(json_get(s, "bridge_up")),
                   json_get_int(json_get(s, "circuit_ready")),
                   json_get_int(json_get(s, "dial_started")));
    net_row(b, "streams", value);
}

static void onion_card(struct buf *b, const struct zcl_cli_render_env *e,
                       const struct json_value *d)
{
    bool tor_in_config = json_get_bool(json_get(d, "tor_enabled")) ||
                         json_get_bool(json_get(d, "tor_requested"));

    onion_head(b, e, d);
    onion_address_row(b, net_width(e), d);
    onion_routing_row(b, tor_in_config, d);
    onion_streams_row(b, d);
    net_next(b, "z23 core network status");
}

/* -- zcl.mempool_status.v1 card --------------------------------------- */

/* "Mempool: empty (0 pending transactions)" at zero, else the live
 * count with its byte total. */
static void mempool_head(struct buf *b, const struct zcl_cli_render_env *e,
                         const struct json_value *d)
{
    int64_t size = json_get_int(json_get(d, "size"));
    char line[80];

    if (size == 0)
        (void)snprintf(line, sizeof(line),
                       "Mempool: empty (0 pending transactions)");
    else
        (void)snprintf(line, sizeof(line), "Mempool: %" PRId64 " pending "
                       "%s (%" PRId64 " bytes)", size,
                       size == 1 ? "transaction" : "transactions",
                       json_get_int(json_get(d, "bytes")));
    net_head(b, e, line);
}

/* The activity row: added, mined and the folded eviction count (direct
 * removals, branch removals and clears). */
static void mempool_activity_row(struct buf *b,
                                 const struct json_value *d)
{
    int64_t evicted = net_add_sat(
        net_add_sat(json_get_int(json_get(d, "removed_direct_total")),
                    json_get_int(json_get(d, "removed_for_branch_total"))),
        json_get_int(json_get(d, "cleared_total")));
    char value[96];

    (void)snprintf(value, sizeof(value), "%" PRId64 " added, %" PRId64
                   " mined, %" PRId64 " removed",
                   json_get_int(json_get(d, "added_total")),
                   json_get_int(json_get(d, "removed_for_block_total")),
                   evicted);
    net_row(b, "activity", value);
}

static void mempool_card(struct buf *b, const struct zcl_cli_render_env *e,
                         const struct json_value *d)
{
    mempool_head(b, e, d);
    mempool_activity_row(b, d);
    net_next(b, "z23 core chain tip");
}

/* -- zcl.peer_latency.v1 card ----------------------------------------- */

/* A finite non-negative measurement: a whole ping count or a real, both
 * printed in the table; null, absent, negative and non-finite values
 * are not measurements and read "-". */
static bool lat_value(const struct json_value *v, double *out)
{
    if (!v)
        return false;
    if (v->type == JSON_INT) {
        if (v->val.i < 0)
            return false;
        *out = (double)v->val.i;
        return true;
    }
    if (v->type != JSON_REAL || !isfinite(v->val.d) || v->val.d < 0.0)
        return false;
    *out = v->val.d;
    return true;
}

/* Column plan for the peer table: the direction and numeric columns are
 * fixed (5 + 9 + 9 + 9 after the 2-space indent), ADDR takes up to 28
 * and the client column spends what the terminal has left. A terminal
 * too narrow for a client column drops it; net_width() keeps the width
 * at 40..240, so ADDR always keeps at least six columns. */
struct lat_cols {
    size_t addr;   /* ADDR column, >= 6 */
    size_t client; /* CLIENT column, 0 when dropped */
};

static void lat_cols(struct lat_cols *c, int width)
{
    size_t avail = (size_t)width - 34u;

    if (avail >= 34u) {
        c->addr = 28u;
        c->client = avail - 28u;
    } else if (avail >= 12u) {
        c->addr = avail - 6u;
        c->client = 6u;
    } else if (avail >= 6u) {
        c->addr = avail;
        c->client = 0;
    } else {
        c->addr = 6u;
        c->client = 0;
    }
}

/* A table cell from untrusted text: empty reads "-", bytes outside
 * printable ASCII read '?', and text wider than its column keeps its
 * head and ends "..." so the row never passes the terminal width. */
static void lat_cell(char *dst, size_t cap, const char *src, size_t col)
{
    size_t room = col;

    if (cap < 2u)
        return;
    if (cap - 1u < room)
        room = cap - 1u;
    if (!src || !src[0]) {
        (void)snprintf(dst, cap, "-");
        return;
    }
    if (strlen(src) > room && room > 3u) {
        net_copy(dst, cap, src, room - 3u);
        (void)snprintf(dst + strlen(dst), cap - strlen(dst), "...");
        return;
    }
    net_copy(dst, cap, src, room);
}

/* One latency cell: "<x.x>ms" rounded to one decimal for a finite
 * non-negative measurement -- never a second decimal or float noise --
 * and "-" without one. A value too wide for the fixed nine-column field
 * reads "-" rather than break the alignment. */
static void lat_ms_cell(char *dst, size_t cap, const struct json_value *v)
{
    double ms;

    (void)snprintf(dst, cap, "-");
    if (!lat_value(v, &ms))
        return;
    (void)snprintf(dst, cap, "%.1fms", ms);
    if (strlen(dst) > 9u)
        (void)snprintf(dst, cap, "-");
}

/* The measured count: items carrying a ping or average measurement. */
static size_t lat_measured(const struct json_value *items, size_t total)
{
    size_t measured = 0;
    double ms;

    for (size_t i = 0; i < total; i++) {
        const struct json_value *it = json_at(items, i);

        if (!it || it->type != JSON_OBJ)
            continue;
        if (lat_value(json_get(it, "ping_ms"), &ms) ||
            lat_value(json_get(it, "avg_latency_ms"), &ms))
            measured++;
    }
    return measured;
}

/* "Peer latency: <n> peers (<m> measured)", singular at one; zero
 * peers is its own connected line. */
static void lat_headline(struct buf *b, const struct zcl_cli_render_env *e,
                         size_t total, size_t measured)
{
    char line[64];

    if (total == 0)
        (void)snprintf(line, sizeof(line),
                       "Peer latency: 0 peers connected");
    else
        (void)snprintf(line, sizeof(line), "Peer latency: %zu peer%s "
                       "(%zu measured)", total, total == 1 ? "" : "s",
                       measured);
    net_head(b, e, line);
}

/* One row: the sanitized address, the direction, the three latency
 * cells and the sanitized client. */
static void lat_row(struct buf *b, const struct lat_cols *c,
                    const struct json_value *it)
{
    char addr[32], ping[24], min[24], avg[24], client[240];
    const char *dir = json_get_bool(json_get(it, "inbound")) ? "in" : "out";

    lat_cell(addr, sizeof(addr), json_get_str(json_get(it, "addr")),
             c->addr);
    lat_ms_cell(ping, sizeof(ping), json_get(it, "ping_ms"));
    lat_ms_cell(min, sizeof(min), json_get(it, "min_ping_ms"));
    lat_ms_cell(avg, sizeof(avg), json_get(it, "avg_latency_ms"));
    if (c->client) {
        lat_cell(client, sizeof(client),
                 json_get_str(json_get(it, "subver")), c->client);
        buf_printf(b, "  %-*s%-5s%-9s%-9s%-9s%s\n", (int)c->addr, addr,
                   dir, ping, min, avg, client);
    } else {
        buf_printf(b, "  %-*s%-5s%-9s%-9s%s\n", (int)c->addr, addr, dir,
                   ping, min, avg);
    }
}

/* The aligned table: header, the rows the budget allows, then the more
 * footer. Every line stays inside the terminal width by construction:
 * the cells are clipped to their columns before printing. */
static void lat_table(struct buf *b, const struct zcl_cli_render_env *e,
                      const struct json_value *items, size_t total)
{
    struct lat_cols c;
    char head[80];
    size_t rows = e->max_rows > 0 && e->max_rows < 12 ? e->max_rows : 12;
    size_t shown, i;

    lat_cols(&c, net_width(e));
    if (c.client)
        (void)snprintf(head, sizeof(head), "  %-*s%-5s%-9s%-9s%-9s%s",
                       (int)c.addr, "ADDR", "DIR", "PING", "MIN", "AVG",
                       "CLIENT");
    else
        (void)snprintf(head, sizeof(head), "  %-*s%-5s%-9s%-9s%s",
                       (int)c.addr, "ADDR", "DIR", "PING", "MIN", "AVG");
    net_head(b, e, head);
    shown = total < rows ? total : rows;
    for (i = 0; i < shown; i++)
        lat_row(b, &c, json_at(items, i));
    if (shown < total)
        buf_printf(b, "  ... (%zu more, use --json)\n", total - shown);
}

/* The whole card: headline, table, and the one next command; the empty
 * list points at the network status card instead. Machine telemetry
 * (peer_id, raw version numbers, _page descriptors) never appears. */
static void peer_latency_card(struct buf *b,
                              const struct zcl_cli_render_env *e,
                              const struct json_value *d)
{
    const struct json_value *items = json_get(d, "items");
    size_t total;

    if (!items || items->type != JSON_ARR)
        return;
    total = items->num_children;
    lat_headline(b, e, total, lat_measured(items, total));
    if (total == 0) {
        net_next(b, "z23 core network status");
        return;
    }
    lat_table(b, e, items, total);
    net_next(b, "z23 core network peers list");
}

/* -- shared entry ------------------------------------------------------ */

/* Fail-closed card entry: machines, error envelopes, foreign schemas,
 * non-object data and short buffers return 0; out is untouched on
 * refusal and cleared when the built card did not fit. */
static size_t net_card(const struct json_value *root,
                       const struct zcl_cli_render_env *env,
                       char *out, size_t cap, const char *schema,
                       void (*build)(struct buf *,
                                     const struct zcl_cli_render_env *,
                                     const struct json_value *))
{
    struct buf b = {.p = out, .cap = cap, .len = 0, .overflow = false};
    const struct json_value *data;

    if (!env || !env->human || !out || cap == 0)
        return 0;
    data = net_doc(root, schema);
    if (!data)
        return 0;
    out[0] = '\0';
    build(&b, env, data);
    if (b.overflow) {
        out[0] = '\0';
        return 0;
    }
    return b.len;
}

size_t zcl_cli_render_network_status(const struct json_value *root,
                                     const struct zcl_cli_render_env *env,
                                     char *out, size_t cap)
{
    return net_card(root, env, out, cap, "zcl.network_status.v1",
                    net_status_card);
}

size_t zcl_cli_render_onion_status(const struct json_value *root,
                                   const struct zcl_cli_render_env *env,
                                   char *out, size_t cap)
{
    return net_card(root, env, out, cap, "zcl.onion_status.v1", onion_card);
}

size_t zcl_cli_render_mempool_status(const struct json_value *root,
                                     const struct zcl_cli_render_env *env,
                                     char *out, size_t cap)
{
    return net_card(root, env, out, cap, "zcl.mempool_status.v1",
                    mempool_card);
}

size_t zcl_cli_render_peer_latency(const struct json_value *root,
                                   const struct zcl_cli_render_env *env,
                                   char *out, size_t cap)
{
    const struct json_value *data = net_doc(root, "zcl.peer_latency.v1");
    const struct json_value *items = data ? json_get(data, "items") : NULL;

    if (!items || items->type != JSON_ARR)
        return 0;
    return net_card(root, env, out, cap, "zcl.peer_latency.v1",
                    peer_latency_card);
}

/* The network-room card chain: network status, onion status, mempool
 * status, peer latency -- first matching schema wins. */
size_t zcl_cli_render_net_card(const struct json_value *root,
                               const struct zcl_cli_render_env *env,
                               char *out, size_t cap)
{
    typedef size_t (*net_card_fn)(const struct json_value *,
                                  const struct zcl_cli_render_env *,
                                  char *, size_t);
    static const net_card_fn k_cards[] = {
        zcl_cli_render_network_status,
        zcl_cli_render_onion_status,
        zcl_cli_render_mempool_status,
        zcl_cli_render_peer_latency,
    };

    for (size_t i = 0; i < sizeof(k_cards) / sizeof(k_cards[0]); i++) {
        size_t n = k_cards[i](root, env, out, cap);
        if (n > 0)
            return n;
    }
    return 0;
}
